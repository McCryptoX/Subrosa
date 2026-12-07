//! MLS-authentifizierte Freigaben und befristete Empfangsschlüssel.

use super::super::{
    InboundAction, MlsService, OutboundQueueItem, PqTransportKeypair, PqTransportPublicKey,
    ProcessedMlsEvent, Result, SubrosaEngine, SubrosaError, SubrosaMlsProvider, Uuid, WireEnvelope,
    current_unix_ts, decode_wire, encode_wire, pack_jit_outbound_payload,
};
use crate::relay_capsule::RETENTION;
use rand::Rng;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512_256};
use zeroize::Zeroizing;

const PROTOCOL_VERSION: u8 = 1;
const RECEIVE_CAPABILITY: u8 = 1;
const RENEWAL_LEAD: i64 = 2 * 86_400;

#[derive(Clone, Debug)]
pub(super) struct Peer {
    pub chat: String,
    pub device: String,
    pub account: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Locator {
    pub account: String,
    pub key: Option<[u8; 32]>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Announcement {
    pub starts_at: i64,
    pub bits: u8,
    #[serde(with = "serde_bytes")]
    pub mlkem: Vec<u8>,
    pub x25519: [u8; 32],
    pub holders: Vec<Locator>,
}

impl Announcement {
    pub(super) fn usable(&self, now: i64, control: bool) -> bool {
        self.starts_at <= now
            && now
                < self
                    .starts_at
                    .saturating_add(RETENTION * if control { 2 } else { 1 })
    }

    pub(super) fn public_key(&self) -> PqTransportPublicKey {
        PqTransportPublicKey {
            mlkem1024_ek: self.mlkem.clone(),
            x25519_pk: self.x25519,
        }
    }

    fn validate(&self, local_account: &str, now: i64) -> Result<()> {
        let distinct = self
            .holders
            .iter()
            .map(|h| &h.account)
            .collect::<std::collections::BTreeSet<_>>();
        if self.bits > 12
            || self.mlkem.len() != crate::crypto::MLKEM1024_EK_LEN
            || self.holders.len() > 5
            || distinct.len() != self.holders.len()
            || self.starts_at > now.saturating_add(RETENTION)
            || !self
                .holders
                .iter()
                .all(|h| h.account.len() <= 128 && h.key.is_none() == (h.account == local_account))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub(super) enum Control {
    Policy {
        time: i64,
        version: u8,
        capabilities: u8,
        lease: Option<Announcement>,
    },
    Received {
        digest: [u8; 32],
    },
}

pub(super) fn invalid() -> SubrosaError {
    SubrosaError::Rejected("Ungültiger Vorgang bei der Kreis-Zustellung.")
}

impl SubrosaEngine {
    pub(super) fn relay_contacts(&self) -> Result<Vec<Peer>> {
        let mut stmt = self.storage.connection().prepare_cached(
            "SELECT c.conversation_id, peer.device_id, peer.account_id
             FROM conversations c
             JOIN conversation_members own ON own.conversation_id=c.conversation_id
             JOIN conversation_members peer ON peer.conversation_id=c.conversation_id
             JOIN contact_devices device ON device.device_id=peer.device_id AND device.account_id=peer.account_id
             JOIN contacts contact ON contact.account_id=peer.account_id
             WHERE c.ui_kind='direct' AND c.state='active' AND own.device_id=?1
               AND own.membership_state='active' AND peer.device_id<>?1 AND peer.membership_state='active'
               AND device.status='active' AND contact.trust_state='verified'
               AND (SELECT count(*) FROM conversation_members WHERE conversation_id=c.conversation_id AND membership_state='active')=2
             ORDER BY c.conversation_id"
        )?;
        let rows = stmt.query_map([self.local_device_id()], |row| {
            Ok(Peer {
                chat: row.get(0)?,
                device: row.get(1)?,
                account: row.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(super) fn relay_pair(&self, chat: &str) -> Result<Peer> {
        self.relay_contacts()?
            .into_iter()
            .find(|peer| peer.chat == chat)
            .ok_or_else(invalid)
    }

    pub(super) fn allows_relay(&self, peer: &Peer) -> Result<bool> {
        Ok(self.storage.connection().query_row(
            "SELECT enabled=1 AND NOT EXISTS(SELECT 1 FROM relay_exclusions WHERE account_id=?)
             FROM relay_settings WHERE id=1",
            [&peer.account],
            |row| row.get(0),
        )?)
    }

    pub(super) fn relay_policy(&self, peer: &Peer) -> Result<Option<Announcement>> {
        let bytes: Option<Vec<u8>> = self
            .storage
            .connection()
            .query_row(
                "SELECT announcement FROM relay_peer_policy WHERE device_id=? AND enabled=1",
                [&peer.device],
                |row| row.get(0),
            )
            .optional()?;
        bytes.as_deref().map(decode_wire).transpose()
    }

    pub(super) fn relay_policy_at(
        &self,
        peer: &Peer,
        now: i64,
        control: bool,
    ) -> Result<Option<Announcement>> {
        if let Some(policy) = self
            .relay_policy(peer)?
            .filter(|lease| lease.usable(now, control))
        {
            return Ok(Some(policy));
        }
        let bytes: Option<Vec<u8>> = self
            .storage
            .connection()
            .query_row(
                "SELECT prior_announcement FROM relay_peer_policy WHERE device_id=? AND enabled=1",
                [&peer.device],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?
            .flatten();
        let lease = bytes
            .as_deref()
            .map(decode_wire::<Announcement>)
            .transpose()?;
        Ok(lease.filter(|lease| lease.usable(now, control)))
    }

    pub(super) fn relay_decode(
        &self,
        peer: &Peer,
        kind: u8,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let Some((&tag, mls)) = ciphertext.split_first() else {
            return Err(invalid());
        };
        if tag != kind {
            return Err(invalid());
        }
        let conv = self
            .storage
            .get_conversation(&peer.chat)?
            .ok_or_else(invalid)?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let mut group = MlsService::load_group(&provider, &conv.mls_group_id)?;
        let ProcessedMlsEvent::ApplicationMessage {
            plaintext,
            sender_identity,
            ..
        } = MlsService::process_incoming(&provider, &mut group, mls, &|_| false)?
        else {
            return Err(invalid());
        };
        let plaintext = Zeroizing::new(plaintext);
        if sender_identity != peer.device.as_bytes() || plaintext.first() != Some(&tag) {
            return Err(invalid());
        }
        Ok(plaintext)
    }

    pub(super) fn relay_enqueue<T: Serialize>(
        &self,
        peer: &Peer,
        kind: u8,
        body: &T,
    ) -> Result<String> {
        let conv = self
            .storage
            .get_conversation(&peer.chat)?
            .ok_or_else(invalid)?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let mut group = MlsService::load_group(&provider, &conv.mls_group_id)?;
        let signer = Self::load_own_mls_signer(&provider, &group)?;
        let encoded = Zeroizing::new(encode_wire(body)?);
        let mut plaintext = Zeroizing::new(vec![kind]);
        plaintext.extend_from_slice(&encoded);
        let mut ciphertext = vec![kind];
        ciphertext.extend(MlsService::encrypt_application_message(
            &provider, &mut group, &signer, &plaintext,
        )?);
        let envelope = WireEnvelope::relay_message(kind, peer.chat.clone(), ciphertext)?;
        let id = Uuid::new_v4().to_string();
        let now = current_unix_ts();
        self.storage.enqueue_outbound(&OutboundQueueItem {
            queue_id: id.clone(),
            conversation_id: peer.chat.clone(),
            target_device_id: peer.device.clone(),
            related_message_id: None,
            envelope_kind: "application".into(),
            padded_payload: pack_jit_outbound_payload(&encode_wire(&envelope)?)?,
            state: "pending".into(),
            attempt_count: 0,
            next_retry_at: now,
            last_error_code: None,
            created_at: now,
            updated_at: now,
        })?;
        Ok(id)
    }

    pub(in crate::engine) fn relay_seen(&self, digest: &[u8], now: i64) -> Result<bool> {
        Ok(self.storage.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM relay_processed WHERE digest=? AND expires_at>?)",
            params![digest, now],
            |row| row.get(0),
        )?)
    }

    pub(in crate::engine) fn relay_record(&self, digest: &[u8], now: i64) -> Result<()> {
        self.storage.connection().execute(
            "INSERT INTO relay_processed VALUES(?,?) ON CONFLICT(digest)
             DO UPDATE SET expires_at=MAX(expires_at,excluded.expires_at)",
            params![digest, now.saturating_add(RETENTION * 2)],
        )?;
        Ok(())
    }

    pub(in crate::engine) fn receive_relay_control(
        &self,
        chat: &str,
        ciphertext: &[u8],
        cached: bool,
    ) -> Result<InboundAction> {
        let peer = self.relay_pair(chat)?;
        let db = self.storage.connection();
        let now = current_unix_ts();
        let mut h = Sha512_256::new();
        h.update(chat.as_bytes());
        h.update(ciphertext);
        let digest = h.finalize();
        let tx = db.unchecked_transaction()?;
        if self.relay_seen(&digest, now)? {
            return Ok(InboundAction::RelayUpdated);
        }
        let kind = match ciphertext.first() {
            Some(kind @ (1 | 4)) => *kind,
            _ => return Err(invalid()),
        };
        let plaintext = self.relay_decode(&peer, kind, ciphertext)?;
        let control: Control = decode_wire(&plaintext[1..])?;
        match control {
            Control::Policy {
                time,
                version,
                capabilities,
                lease,
            } if kind == 1 => {
                self.store_relay_policy(
                    &peer,
                    time,
                    version,
                    capabilities,
                    lease.as_ref(),
                    cached,
                    now,
                )?;
            }
            Control::Received { digest } if kind == 4 => {
                self.confirm_relay_receipt(&peer, &digest, now)?;
            }
            _ => return Err(invalid()),
        }
        self.relay_record(&digest, now)?;
        tx.commit()?;
        Ok(InboundAction::RelayUpdated)
    }

    #[allow(clippy::too_many_arguments)]
    fn store_relay_policy(
        &self,
        peer: &Peer,
        time: i64,
        version: u8,
        capabilities: u8,
        lease: Option<&Announcement>,
        cached: bool,
        now: i64,
    ) -> Result<()> {
        let db = self.storage.connection();
        if version != PROTOCOL_VERSION
            || capabilities != RECEIVE_CAPABILITY
            || time <= 0
            || time > now.saturating_add(300).saturating_mul(1000)
        {
            return Err(invalid());
        }
        if let Some(announcement) = lease {
            announcement.validate(&self.local_account.account_id, now)?;
        }
        let old = self.relay_policy(peer)?;
        if cached && old.is_none() {
            return Err(invalid());
        }
        let old_encoded = match (lease, old.as_ref()) {
            (Some(current), Some(old)) if old.starts_at < current.starts_at => {
                Some(Zeroizing::new(encode_wire(old)?))
            }
            _ => None,
        };
        let encoded = lease.map(encode_wire).transpose()?.map(Zeroizing::new);
        db.execute(
            "INSERT INTO relay_peer_policy(device_id,sent_at,enabled,announcement,prior_announcement) VALUES(?,?,?,?,?)
             ON CONFLICT(device_id) DO UPDATE SET sent_at=excluded.sent_at, enabled=excluded.enabled,
                 announcement=excluded.announcement,
                 prior_announcement=CASE WHEN excluded.enabled=0 THEN NULL
                   ELSE COALESCE(excluded.prior_announcement,relay_peer_policy.prior_announcement) END
             WHERE excluded.sent_at>relay_peer_policy.sent_at OR
             (excluded.sent_at=relay_peer_policy.sent_at AND excluded.enabled=0)",
            params![peer.device,time,lease.is_some(),encoded.as_deref(),old_encoded.as_deref()],
        )?;
        Ok(())
    }

    pub(super) fn relay_rotate(&self, now: i64) -> Result<i64> {
        let db = self.storage.connection();
        let latest: Option<i64> =
            db.query_row("SELECT max(starts_at) FROM relay_keys", [], |row| {
                row.get(0)
            })?;
        let start = if let Some(latest) = latest {
            if latest.saturating_add(RETENTION - RENEWAL_LEAD) > now {
                return Ok(latest);
            }
            now.max(latest.saturating_add(RETENTION))
        } else {
            now
        };
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(seed.as_mut());
        db.execute(
            "INSERT INTO relay_keys(starts_at,seed,bits) SELECT ?,?,bucket_bits FROM relay_settings WHERE id=1",
            params![start, seed.as_slice()],
        )?;
        Ok(start)
    }

    pub(super) fn relay_key(&self, start: i64) -> Result<PqTransportKeypair> {
        let seed = Zeroizing::new(self.storage.connection().query_row(
            "SELECT seed FROM relay_keys WHERE starts_at=?",
            [start],
            |row| row.get::<_, [u8; 32]>(0),
        )?);
        PqTransportKeypair::from_device_seed(&seed)
    }

    pub(super) fn announce_relay(&self, peer: &Peer, start: i64) -> Result<String> {
        let db = self.storage.connection();
        let bits = db.query_row(
            "SELECT bits FROM relay_keys WHERE starts_at=?",
            [start],
            |row| row.get(0),
        )?;
        let key = self.relay_key(start)?;
        let mut stmt = db.prepare_cached(
            "SELECT account_id FROM relay_holders JOIN contacts USING(account_id)
             WHERE trust_state='verified' AND NOT EXISTS(SELECT 1 FROM relay_exclusions e WHERE e.account_id=contacts.account_id)
             ORDER BY account_id"
        )?;
        let holders = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut locators = Vec::new();
        for holder in holders {
            let holder = holder?;
            let saved = self.relay_bucket_key(start, &holder)?;
            locators.push(Locator {
                key: (peer.account != holder).then_some(*saved),
                account: holder,
            });
        }
        self.send_policy(
            peer,
            Some(Announcement {
                starts_at: start,
                bits,
                mlkem: key.public_key().mlkem1024_ek.clone(),
                x25519: key.public_key().x25519_pk,
                holders: locators,
            }),
        )
    }

    pub(super) fn relay_bucket_key(&self, start: i64, holder: &str) -> Result<Zeroizing<[u8; 32]>> {
        let db = self.storage.connection();
        let stored = db
            .query_row(
                "SELECT key FROM relay_bucket_keys WHERE starts_at=? AND holder_id=?",
                params![start, holder],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(key) = stored {
            return Ok(Zeroizing::new(key));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(key.as_mut());
        db.execute(
            "INSERT INTO relay_bucket_keys VALUES(?,?,?)",
            params![start, holder, key.as_slice()],
        )?;
        Ok(key)
    }

    pub(super) fn send_policy(&self, peer: &Peer, lease: Option<Announcement>) -> Result<String> {
        self.relay_enqueue(
            peer,
            1,
            &Control::Policy {
                time: policy_time(),
                version: PROTOCOL_VERSION,
                capabilities: RECEIVE_CAPABILITY,
                lease,
            },
        )
    }

    fn confirm_relay_receipt(&self, peer: &Peer, digest: &[u8], now: i64) -> Result<()> {
        let db = self.storage.connection();
        let matched: Option<(String, Option<String>)> = db.query_row(
            "SELECT q.queue_id,q.related_message_id FROM relay_sent r JOIN outbound_queue q USING(queue_id)
             WHERE q.target_device_id=? AND r.digest=?",
            params![peer.device, digest], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        if let Some((id, message)) = matched {
            self.storage.purge_acked_outbound(&id)?;
            if let Some(id) = message {
                self.storage.mark_message_delivered(&id, now)?;
                db.execute(
                    "INSERT OR IGNORE INTO relay_message_receipts VALUES(?)",
                    [&id],
                )?;
            }
        }
        Ok(())
    }
}

fn policy_time() -> i64 {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    i64::try_from(ms).unwrap_or(i64::MAX)
}
