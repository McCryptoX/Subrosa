//! Persistent encrypted offline delivery queue with exponential backoff + jitter.

use std::{future::Future, pin::Pin};

use rand::RngExt;
use tracing::warn;

use crate::{
    crypto::{
        PqTransportPublicKey, encode_wire, seal_pq_envelope, jit_envelope_bytes,
    },
    engine::WireEnvelope,
    error::Result,
    storage::{ContactDeviceRecord, OutboundQueueItem, Storage},
    transport::{EndpointHandle, SubrosaTransport},
};

/// Maximum retry attempts before marking an outbound envelope permanently failed.
pub const MAX_RETRY_ATTEMPTS: u32 = 12;

/// Delivery failure classification for retry scheduling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryError {
    /// Transient transport/network failure eligible for exponential backoff retry.
    Transient(&'static str),
    /// Permanent protocol/endpoint failure (no further retries).
    Permanent(&'static str),
}

impl DeliveryError {
    /// Returns a sanitized short error code suitable for encrypted local storage.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Transient(c) | Self::Permanent(c) => c,
        }
    }
}

/// Asynchronous sender abstraction allowing deterministic mock tests and live Tor delivery.
pub trait FrameSender: Send + Sync {
    /// Sends a 4-KB-aligned encrypted wire frame to a peer `.onion` endpoint.
    fn send_padded_frame<'a>(
        &'a self,
        endpoint: &'a EndpointHandle,
        padded_frame: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = std::result::Result<(), DeliveryError>> + Send + 'a>>;
}

impl FrameSender for SubrosaTransport {
    fn send_padded_frame<'a>(
        &'a self,
        endpoint: &'a EndpointHandle,
        padded_frame: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = std::result::Result<(), DeliveryError>> + Send + 'a>> {
        Box::pin(async move {
            match self.send_frame(endpoint, padded_frame).await {
                Ok(()) => Ok(()),
                Err(
                    crate::error::SubrosaError::Padding(_)
                    | crate::error::SubrosaError::InvalidEndpoint,
                ) => {
                    Err(DeliveryError::Permanent("invalid_frame_or_endpoint"))
                }
                Err(_) => Err(DeliveryError::Transient("transport_unreachable")),
            }
        })
    }
}

/// Summary of one outbound queue processing pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct QueueBatchStats {
    /// Number of due items attempted.
    pub attempted: usize,
    /// Items acknowledged by recipient.
    pub acked: usize,
    /// Items rescheduled with exponential backoff.
    pub retried: usize,
    /// Items transitioned to `failed_permanent`.
    pub failed_permanent: usize,
}

/// Computes bounded exponential backoff (`min(2^attempt * 2, 300) + jitter_s`).
#[must_use]
pub fn compute_retry_delay_secs(attempt: u32, jitter_byte: u8) -> i64 {
    let shift = attempt.min(8);
    let base = 2u64.saturating_mul(1u64 << shift).min(300);
    let jitter = u64::from(jitter_byte % 5);
    i64::try_from(base.saturating_add(jitter)).unwrap_or(300)
}

/// Returns whether an outbound item gives up after [`MAX_RETRY_ATTEMPTS`] transient failures.
///
/// User text messages fail visibly and can be retried from the UI, and invitation answers
/// target an invite listener that may be gone for good. Protocol control frames (commits,
/// welcomes, reconnects, key updates, read receipts) have no retry path in the UI: dropping
/// one after a longer peer outage would leave MLS groups or outer transport keys permanently
/// out of sync, so they keep retrying at the capped backoff interval until acknowledged or the
/// target device is revoked.
#[must_use]
pub fn retry_budget_applies(envelope_kind: &str, related_message_id: Option<&String>) -> bool {
    related_message_id.is_some() || envelope_kind == "invite_accept"
}

/// Prepared outbound frame paired with an already-validated target endpoint (or permanent failure reason).
#[derive(Debug, Clone)]
pub enum PreparedTarget {
    /// Target device is active and has a validated `.onion` endpoint.
    Ready(EndpointHandle),
    /// Target device is missing, revoked, or malformed and must fail permanently.
    Invalid(&'static str),
}

/// Prepared outbound work item ready for lock-free async transmission.
#[derive(Debug, Clone)]
pub struct PreparedOutboundItem {
    /// Queue row ID.
    pub queue_id: String,
    /// Target device ID (used e.g. for revoking one-time `invite-hop:` devices on ACK).
    pub target_device_id: String,
    /// Envelope type (`invite_accept`, `welcome`, `reconnect`, `application`, etc.).
    pub envelope_kind: String,
    /// Optional related message ID.
    pub related_message_id: Option<String>,
    /// Prior attempt count.
    pub attempt_count: u32,
    /// 4-KB-aligned encrypted frame.
    pub padded_payload: Vec<u8>,
    /// Resolved target endpoint or permanent error.
    pub target: PreparedTarget,
}

/// Outcome of sending one prepared item over the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundAttemptResult {
    /// Recipient acknowledged receipt of the frame.
    Acked,
    /// Transient transport failure eligible for backoff retry.
    Transient(&'static str),
    /// Permanent failure requiring no further retries.
    Permanent(&'static str),
}

/// Phase A of non-blocking queue flush: claims up to `limit` due items as `in_flight`
/// without holding any database lock across network I/O.
///
/// # Errors
/// Returns [`crate::error::SubrosaError::Storage`] on `SQLCipher` errors.
pub fn prepare_due_outbound_batch(
    storage: &Storage,
    now_unix: i64,
    limit: i64,
) -> Result<Vec<PreparedOutboundItem>> {
    let due_items = storage.list_due_outbound_limited(now_unix, limit)?;
    let mut prepared = Vec::with_capacity(due_items.len());
    for item in due_items {
        // Never allow application messages to overtake an unacknowledged handshake/reconnect
        // in the same conversation, so the peer establishes the group before receiving texts.
        if item.envelope_kind == "application"
            && storage.has_unacked_handshake(&item.conversation_id)?
        {
            continue;
        }
        let (target, padded_payload) = match storage.get_contact_device(&item.target_device_id)? {
            None => (PreparedTarget::Invalid("unknown_target_device"), item.padded_payload),
            Some(dev) if dev.status != "active" => (
                PreparedTarget::Invalid("target_device_revoked"),
                item.padded_payload,
            ),
            Some(dev) => match EndpointHandle::parse(&dev.endpoint_handle) {
                Ok(ep) => match prepare_payload(&dev, &item.padded_payload) {
                    Ok(sealed) => (PreparedTarget::Ready(ep), sealed),
                    Err(code) => (PreparedTarget::Invalid(code), item.padded_payload),
                },
                Err(_) => (
                    PreparedTarget::Invalid("invalid_endpoint"),
                    item.padded_payload,
                ),
            },
        };
        if matches!(target, PreparedTarget::Ready(_)) {
            storage.update_outbound_state(
                &item.queue_id,
                "in_flight",
                item.attempt_count,
                now_unix,
                None,
                now_unix,
            )?;
        }
        prepared.push(PreparedOutboundItem {
            queue_id: item.queue_id,
            target_device_id: item.target_device_id,
            envelope_kind: item.envelope_kind,
            related_message_id: item.related_message_id,
            attempt_count: item.attempt_count,
            padded_payload,
            target,
        });
    }
    Ok(prepared)
}

pub(crate) fn prepare_payload(
    device: &ContactDeviceRecord,
    payload: &[u8],
) -> std::result::Result<Vec<u8>, &'static str> {
    let Some(wire) =
        jit_envelope_bytes(payload).map_err(|_| "invalid_queue_payload")?
    else {
        if payload.first() == Some(&2) {
            return Err("unsupported_queued_wire_version");
        }
        return Ok(payload.to_vec());
    };
    let converted;
    let wire = if wire.first() == Some(&b'{') {
        // Earlier JIT entries stored JSON inside SQLCipher. Convert them at delivery.
        let legacy: WireEnvelope =
            serde_json::from_slice(wire).map_err(|_| "invalid_queue_payload")?;
        converted = encode_wire(&legacy).map_err(|_| "invalid_queue_payload")?;
        converted.as_slice()
    } else {
        wire
    };
    let recipient_pk = PqTransportPublicKey {
        mlkem1024_ek: device.transport_pubkey_mlkem1024.clone(),
        x25519_pk: device
            .transport_pubkey_x25519
            .as_slice()
            .try_into()
            .map_err(|_| "invalid_target_key")?,
    };
    seal_pq_envelope(&recipient_pk, wire).map_err(|_| "invalid_queue_payload")
}

/// Phase C of non-blocking queue flush: commits ACK, retry backoff, or permanent failure.
///
/// # Errors
/// Returns [`crate::error::SubrosaError::Storage`] on `SQLCipher` errors.
pub fn finalize_outbound_batch(
    storage: &Storage,
    outcomes: &[(PreparedOutboundItem, OutboundAttemptResult)],
    now_unix: i64,
) -> Result<QueueBatchStats> {
    let transaction = storage
        .connection()
        .unchecked_transaction()
        .map_err(|err| crate::error::SubrosaError::Storage(err.to_string()))?;
    let mut stats = QueueBatchStats::default();
    for (item, outcome) in outcomes {
        let exists: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbound_queue WHERE queue_id=?)", [&item.queue_id], |r| r.get(0),
        )?;
        if !exists {
            continue;
        }
        stats.attempted += 1;
        match outcome {
            OutboundAttemptResult::Acked => {
                storage.purge_acked_outbound(&item.queue_id)?;
                if let Some(ref msg_id) = item.related_message_id {
                    storage.mark_message_delivered(msg_id, now_unix)?;
                }
                if item.target_device_id.starts_with("invite-hop:") {
                    storage.revoke_invite_hop_device(&item.target_device_id)?;
                }
                stats.acked += 1;
            }
            OutboundAttemptResult::Permanent(code) => {
                storage.update_outbound_state(
                    &item.queue_id,
                    "failed_permanent",
                    item.attempt_count + 1,
                    now_unix,
                    Some(code),
                    now_unix,
                )?;
                if let Some(ref msg_id) = item.related_message_id {
                    storage.update_message_delivery_status(msg_id, "failed")?;
                }
                stats.failed_permanent += 1;
            }
            OutboundAttemptResult::Transient(code) => {
                let next_attempts = item.attempt_count + 1;
                if next_attempts >= MAX_RETRY_ATTEMPTS
                    && retry_budget_applies(&item.envelope_kind, item.related_message_id.as_ref())
                {
                    storage.update_outbound_state(
                        &item.queue_id,
                        "failed_permanent",
                        next_attempts,
                        now_unix,
                        Some(code),
                        now_unix,
                    )?;
                    if let Some(ref msg_id) = item.related_message_id {
                        storage.update_message_delivery_status(msg_id, "failed")?;
                    }
                    stats.failed_permanent += 1;
                } else {
                    let jitter: u8 = rand::rng().random();
                    let delay = compute_retry_delay_secs(item.attempt_count, jitter);
                    warn!(
                        attempt = next_attempts,
                        delay_secs = delay,
                        code = code,
                        "rescheduling outbound frame"
                    );
                    storage.update_outbound_state(
                        &item.queue_id,
                        "pending",
                        next_attempts,
                        now_unix + delay,
                        Some(code),
                        now_unix,
                    )?;
                    stats.retried += 1;
                }
            }
        }
    }
    transaction
        .commit()
        .map_err(|err| crate::error::SubrosaError::Storage(err.to_string()))?;
    Ok(stats)
}

/// Processes all due `pending` outbound queue entries (`next_retry_at <= now_unix`).
///
/// # Errors
/// Returns [`crate::error::SubrosaError::Storage`] on `SQLCipher` errors.
pub async fn process_due_queue_items(
    storage: &Storage,
    sender: &dyn FrameSender,
    now_unix: i64,
) -> Result<QueueBatchStats> {
    let due_items: Vec<OutboundQueueItem> = storage.list_due_outbound(now_unix)?;
    let mut stats = QueueBatchStats::default();
    for item in &due_items {
        deliver_single_queue_item(storage, sender, item, now_unix, &mut stats).await?;
    }
    Ok(stats)
}

async fn deliver_single_queue_item(
    storage: &Storage,
    sender: &dyn FrameSender,
    item: &OutboundQueueItem,
    now_unix: i64,
    stats: &mut QueueBatchStats,
) -> Result<()> {
    stats.attempted += 1;
    let Some(contact_dev) = storage.get_contact_device(&item.target_device_id)? else {
        return fail_permanent(storage, item, "unknown_target_device", now_unix, stats);
    };
    if contact_dev.status != "active" {
        storage.update_outbound_state(
            &item.queue_id,
            "failed_permanent",
            item.attempt_count + 1,
            now_unix,
            Some("target_device_revoked"),
            now_unix,
        )?;
        stats.failed_permanent += 1;
        return Ok(());
    }
    let Ok(endpoint) = EndpointHandle::parse(&contact_dev.endpoint_handle) else {
        return fail_permanent(storage, item, "invalid_endpoint", now_unix, stats);
    };

    let payload = match prepare_payload(&contact_dev, &item.padded_payload) {
        Ok(payload) => payload,
        Err(code) => return fail_permanent(storage, item, code, now_unix, stats),
    };

    storage.update_outbound_state(
        &item.queue_id,
        "in_flight",
        item.attempt_count,
        now_unix,
        None,
        now_unix,
    )?;

    match sender.send_padded_frame(&endpoint, &payload).await {
        Ok(()) => {
            storage.update_outbound_state(
                &item.queue_id,
                "acked",
                item.attempt_count + 1,
                now_unix,
                None,
                now_unix,
            )?;
            if let Some(ref msg_id) = item.related_message_id {
                storage.mark_message_delivered(msg_id, now_unix)?;
            }
            stats.acked += 1;
        }
        Err(DeliveryError::Permanent(code)) => {
            return fail_permanent(storage, item, code, now_unix, stats);
        }
        Err(DeliveryError::Transient(code)) => {
            let next_attempts = item.attempt_count + 1;
            if next_attempts >= MAX_RETRY_ATTEMPTS
                && retry_budget_applies(&item.envelope_kind, item.related_message_id.as_ref())
            {
                return fail_permanent(storage, item, code, now_unix, stats);
            }
            let jitter: u8 = rand::rng().random();
            let delay = compute_retry_delay_secs(item.attempt_count, jitter);
            warn!(
                attempt = next_attempts,
                delay_secs = delay,
                code = code,
                "rescheduling outbound frame"
            );
            storage.update_outbound_state(
                &item.queue_id,
                "pending",
                next_attempts,
                now_unix + delay,
                Some(code),
                now_unix,
            )?;
            stats.retried += 1;
        }
    }
    Ok(())
}

fn fail_permanent(
    storage: &Storage,
    item: &OutboundQueueItem,
    code: &str,
    now_unix: i64,
    stats: &mut QueueBatchStats,
) -> Result<()> {
    storage.update_outbound_state(
        &item.queue_id,
        "failed_permanent",
        item.attempt_count + 1,
        now_unix,
        Some(code),
        now_unix,
    )?;
    if let Some(ref msg_id) = item.related_message_id {
        storage.update_message_delivery_status(msg_id, "failed")?;
    }
    stats.failed_permanent += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use secrecy::SecretBox;

    use super::*;
    use crate::storage::{ContactDeviceRecord, ContactRecord, ConversationRecord, MessageRecord};

    struct MockSender {
        mode: AtomicUsize,
    }

    impl FrameSender for MockSender {
        fn send_padded_frame<'a>(
            &'a self,
            _endpoint: &'a EndpointHandle,
            _padded_frame: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = std::result::Result<(), DeliveryError>> + Send + 'a>>
        {
            Box::pin(async move {
                match self.mode.load(Ordering::SeqCst) {
                    0 => Ok(()),
                    1 => Err(DeliveryError::Transient("peer_offline")),
                    _ => Err(DeliveryError::Permanent("bad_frame")),
                }
            })
        }
    }

    #[tokio::test]
    async fn offline_queue_handles_ack_retry_and_permanent_failure() -> Result<()> {
        let storage = Storage::open_in_memory(&SecretBox::new(Box::new([0x55u8; 32])))?;
        storage.upsert_contact(&ContactRecord {
            account_id: "acc-bob".into(),
            display_name: "Bob".into(),
            local_alias: None,
            root_signing_pubkey: vec![1; 32],
            last_device_cert_seq: 1,
            trust_state: "verified".into(),
            created_at: 1,
            updated_at: 1,
        })?;
        storage.upsert_contact_device(&ContactDeviceRecord {
            device_id: "dev-bob".into(),
            account_id: "acc-bob".into(),
            signing_pubkey_ed25519: vec![1; 32],
            transport_pubkey_x25519: vec![2; 32],
            transport_pubkey_mlkem1024: vec![3; 1568],
            endpoint_handle: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion".into(),
            status: "active".into(),
            device_cert_bytes: None,
            last_seen_at: None,
            added_at: 1,
        })?;
        storage.upsert_conversation(&ConversationRecord {
            conversation_id: "conv-1".into(),
            mls_group_id: vec![7, 7],
            ui_kind: "direct".into(),
            title: Some("Bob".into()),
            ciphersuite_id: 0x004D,
            current_epoch: 1,
            epoch_authenticator: None,
            head_commit_id: None,
            state: "active".into(),
            created_at: 1,
            updated_at: 1,
        })?;
        storage.insert_message(&MessageRecord {
            message_id: "msg-1".into(),
            conversation_id: "conv-1".into(),
            sender_account_id: "acc-alice".into(),
            sender_device_id: "dev-alice".into(),
            mls_epoch: 1,
            mls_generation: 0,
            lamport_clock: 1,
            body_text: "hi".into(),
            delivery_status: "queued".into(),
            created_at: 1,
            received_at: 1,
            delivered_at: None,
            read_at: None,
        })?;
        storage.enqueue_outbound(&OutboundQueueItem {
            queue_id: "q-1".into(),
            conversation_id: "conv-1".into(),
            target_device_id: "dev-bob".into(),
            related_message_id: Some("msg-1".into()),
            envelope_kind: "application".into(),
            padded_payload: vec![0u8; 4096],
            state: "pending".into(),
            attempt_count: 0,
            next_retry_at: 10,
            last_error_code: None,
            created_at: 1,
            updated_at: 1,
        })?;

        // 1. Transient failure -> rescheduled with exponential backoff
        let sender = MockSender {
            mode: AtomicUsize::new(1),
        };
        let s1 = process_due_queue_items(&storage, &sender, 10).await?;
        assert_eq!(s1.retried, 1);
        assert_eq!(storage.list_due_outbound(10)?, Vec::new());

        // 2. Later retry succeeds -> acked + message marked delivered
        sender.mode.store(0, Ordering::SeqCst);
        let s2 = process_due_queue_items(&storage, &sender, 100).await?;
        assert_eq!(s2.acked, 1);
        let msgs = storage.list_messages("conv-1")?;
        assert_eq!(msgs[0].delivery_status, "delivered");
        Ok(())
    }

    #[test]
    fn control_frames_keep_retrying_after_long_outage() -> Result<()> {
        let storage = seed_handshake_test_storage()?;
        let base = OutboundQueueItem {
            queue_id: "q-key-update".into(),
            conversation_id: "conv-1".into(),
            target_device_id: "dev-bob".into(),
            related_message_id: None,
            envelope_kind: "application".into(),
            padded_payload: vec![0u8; 4096],
            state: "in_flight".into(),
            attempt_count: MAX_RETRY_ATTEMPTS - 1,
            next_retry_at: 1,
            last_error_code: None,
            created_at: 1,
            updated_at: 1,
        };
        let text = OutboundQueueItem {
            queue_id: "q-text".into(),
            related_message_id: Some("msg-1".into()),
            ..base.clone()
        };
        let invite_accept = OutboundQueueItem {
            queue_id: "q-invite".into(),
            envelope_kind: "invite_accept".into(),
            ..base.clone()
        };
        for item in [&base, &text, &invite_accept] {
            storage.enqueue_outbound(item)?;
        }
        let prepared = |item: &OutboundQueueItem| PreparedOutboundItem {
            queue_id: item.queue_id.clone(),
            target_device_id: item.target_device_id.clone(),
            envelope_kind: item.envelope_kind.clone(),
            related_message_id: item.related_message_id.clone(),
            attempt_count: item.attempt_count,
            padded_payload: item.padded_payload.clone(),
            target: PreparedTarget::Invalid("unused"),
        };
        let outcomes: Vec<_> = [&base, &text, &invite_accept]
            .into_iter()
            .map(|item| {
                (
                    prepared(item),
                    OutboundAttemptResult::Transient("transport_unreachable"),
                )
            })
            .collect();
        let stats = finalize_outbound_batch(&storage, &outcomes, 100)?;
        assert_eq!(stats.retried, 1);
        assert_eq!(stats.failed_permanent, 2);
        let due = storage.list_due_outbound(i64::MAX)?;
        assert_eq!(
            due.iter().map(|i| i.queue_id.as_str()).collect::<Vec<_>>(),
            vec!["q-key-update"]
        );
        Ok(())
    }

    #[test]
    fn retry_backoff_is_bounded() {
        assert_eq!(compute_retry_delay_secs(0, 0), 2);
        assert_eq!(compute_retry_delay_secs(3, 0), 16);
        assert_eq!(compute_retry_delay_secs(20, 4), 304);
    }

    fn seed_handshake_test_storage() -> Result<Storage> {
        let storage = Storage::open_in_memory(&SecretBox::new(Box::new([0x44u8; 32])))?;
        storage.upsert_contact(&ContactRecord {
            account_id: "acc-bob".into(),
            display_name: "Bob".into(),
            local_alias: None,
            root_signing_pubkey: vec![1; 32],
            last_device_cert_seq: 1,
            trust_state: "verified".into(),
            created_at: 1,
            updated_at: 1,
        })?;
        for dev_id in ["invite-hop:1", "dev-bob"] {
            storage.upsert_contact_device(&ContactDeviceRecord {
                device_id: dev_id.into(),
                account_id: "acc-bob".into(),
                signing_pubkey_ed25519: vec![1; 32],
                transport_pubkey_x25519: vec![2; 32],
                transport_pubkey_mlkem1024: vec![3; 1568],
                endpoint_handle: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"
                    .into(),
                status: "active".into(),
                device_cert_bytes: None,
                last_seen_at: None,
                added_at: 1,
            })?;
        }
        storage.upsert_conversation(&ConversationRecord {
            conversation_id: "conv-1".into(),
            mls_group_id: vec![7, 7],
            ui_kind: "direct".into(),
            title: Some("Bob".into()),
            ciphersuite_id: 0x004D,
            current_epoch: 1,
            epoch_authenticator: None,
            head_commit_id: None,
            state: "active".into(),
            created_at: 1,
            updated_at: 1,
        })?;
        storage.insert_message(&MessageRecord {
            message_id: "msg-1".into(),
            conversation_id: "conv-1".into(),
            sender_account_id: "acc-alice".into(),
            sender_device_id: "dev-alice".into(),
            mls_epoch: 1,
            mls_generation: 0,
            lamport_clock: 1,
            body_text: "hello".into(),
            delivery_status: "queued".into(),
            created_at: 2,
            received_at: 2,
            delivered_at: None,
            read_at: None,
        })?;
        Ok(storage)
    }

    #[test]
    fn application_messages_wait_for_unacked_handshake_and_recover() -> Result<()> {
        let storage = seed_handshake_test_storage()?;

        // Enqueue an application message first (even earlier next_retry_at) and a handshake second.
        storage.enqueue_outbound(&OutboundQueueItem {
            queue_id: "q-app".into(),
            conversation_id: "conv-1".into(),
            target_device_id: "dev-bob".into(),
            related_message_id: Some("msg-1".into()),
            envelope_kind: "application".into(),
            padded_payload: vec![0u8; 4096],
            state: "pending".into(),
            attempt_count: 0,
            next_retry_at: 5,
            last_error_code: None,
            created_at: 2,
            updated_at: 2,
        })?;
        storage.enqueue_outbound(&OutboundQueueItem {
            queue_id: "q-hs".into(),
            conversation_id: "conv-1".into(),
            target_device_id: "invite-hop:1".into(),
            related_message_id: None,
            envelope_kind: "invite_accept".into(),
            padded_payload: vec![1u8; 4096],
            state: "pending".into(),
            attempt_count: 0,
            next_retry_at: 10,
            last_error_code: None,
            created_at: 3,
            updated_at: 3,
        })?;

        // Batch 1 at t=10: only handshake is prepared; application waits until handshake ACKs.
        let batch1 = prepare_due_outbound_batch(&storage, 10, 16)?;
        assert_eq!(batch1.len(), 1);
        assert_eq!(batch1[0].queue_id, "q-hs");

        // Even if q-hs stays stale in_flight, recovering stale items resets it back to pending.
        storage.recover_stale_in_flight(15, 20)?;
        assert_eq!(storage.count_pending_outbound()?, 2);
        let batch2 = prepare_due_outbound_batch(&storage, 20, 16)?;
        assert_eq!(batch2.len(), 1);
        assert_eq!(batch2[0].queue_id, "q-hs");

        // Handshake gets transient failure -> pushed out via backoff -> reset_pending_backoff unblocks it.
        finalize_outbound_batch(
            &storage,
            &[(batch2[0].clone(), OutboundAttemptResult::Transient("offline"))],
            20,
        )?;
        assert_eq!(prepare_due_outbound_batch(&storage, 20, 16)?.len(), 0);
        storage.reset_pending_backoff(21)?;
        let batch3 = prepare_due_outbound_batch(&storage, 21, 16)?;
        assert_eq!(batch3.len(), 1);
        assert_eq!(batch3[0].queue_id, "q-hs");

        // ACK handshake -> temporary invite-hop device revoked & application message released!
        finalize_outbound_batch(
            &storage,
            &[(batch3[0].clone(), OutboundAttemptResult::Acked)],
            22,
        )?;
        let hop_dev = storage
            .get_contact_device("invite-hop:1")?
            .ok_or_else(|| crate::error::SubrosaError::Storage("missing hop device".into()))?;
        assert_eq!(hop_dev.status, "revoked");

        let batch4 = prepare_due_outbound_batch(&storage, 22, 16)?;
        assert_eq!(batch4.len(), 1);
        assert_eq!(batch4[0].queue_id, "q-app");
        Ok(())
    }
}
