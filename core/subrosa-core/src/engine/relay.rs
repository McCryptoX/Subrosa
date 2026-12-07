mod exchange;
mod policy;
mod poll;
mod preferences;
mod receive;

use super::{Result, SubrosaEngine, WireEnvelope, current_unix_ts};
use crate::relay_capsule::RETENTION;
use rusqlite::{OptionalExtension, params};

impl WireEnvelope {
    fn relay_message(kind: u8, conversation_id: String, ciphertext: Vec<u8>) -> Result<Self> {
        match kind {
            1 | 4 => Ok(Self::RelayControlV1 {
                conversation_id,
                ciphertext,
            }),
            2 => Ok(Self::RelayDepositV1 {
                conversation_id,
                ciphertext,
            }),
            3 => Ok(Self::RelayFetchV1 {
                conversation_id,
                ciphertext,
            }),
            _ => Err(policy::invalid()),
        }
    }
}

impl SubrosaEngine {
    pub(super) fn relay_checkpoint(&self) -> Result<()> {
        self.storage
            .connection()
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                r.get::<_, i64>(0)
            })?;
        Ok(())
    }

    pub(crate) fn maintain_relay_announcements(&self) -> Result<()> {
        let now = current_unix_ts();
        let db = self.storage.connection();
        let tx = db.unchecked_transaction()?;
        let keys_removed = db.execute(
            "DELETE FROM relay_keys WHERE starts_at<=?",
            [now - RETENTION * 2],
        )?;
        let objects_removed = db.execute(
            "DELETE FROM relay_objects WHERE expires_at<=?1 OR (complete=0 AND partial_until<=?1)",
            [now],
        )?;
        db.execute("DELETE FROM relay_processed WHERE expires_at<=?", [now])?;
        let (enabled, changed_at): (bool, i64) = db.query_row(
            "SELECT enabled,changed_at FROM relay_settings WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let start = if enabled { self.relay_rotate(now)? } else { 0 };
        let mut sent = 0;
        for peer in self.relay_contacts()? {
            let allowed = self.allows_relay(&peer)?;
            let previous: Option<(bool, i64, i64)> = db
                .query_row(
                    "SELECT enabled,starts_at,changed_at FROM relay_publications WHERE device_id=?",
                    [&peer.device],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if !allowed && !previous.is_some_and(|(on, _, _)| on) {
                continue;
            }
            if previous == Some((allowed, start, changed_at)) {
                continue;
            }
            let queue = if allowed {
                self.announce_relay(&peer, start)?
            } else {
                self.send_policy(&peer, None)?
            };
            if allowed {
                db.execute("INSERT INTO relay_policy_outbox VALUES(?)", [&queue])?;
            }
            if previous.is_some() {
                db.execute(
                    "INSERT INTO relay_cacheable_controls(queue_id,revocation) VALUES(?,?)",
                    params![queue, !allowed],
                )?;
            }
            db.execute(
                "INSERT INTO relay_publications VALUES(?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET
                 enabled=excluded.enabled, starts_at=excluded.starts_at, changed_at=excluded.changed_at",
                params![peer.device,allowed,start,changed_at],
            )?;
            sent += 1;
            if sent == 8 {
                break;
            }
        }
        db.execute("DELETE FROM relay_receipts_sent WHERE expires_at<=?", [now])?;
        self.schedule_relay(now)?;
        tx.commit()?;
        if keys_removed != 0 || objects_removed != 0 {
            self.relay_checkpoint()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::{deliver_due_frames, init_test_engine, setup_paired_verified_chat};
    use sha2::{Digest, Sha512_256};

    #[test]
    fn chosen_holder_gets_every_bucket_key_except_its_own() -> Result<()> {
        let a = tempfile::tempdir()?;
        let b = tempfile::tempdir()?;
        let c = tempfile::tempdir()?;
        let (mut owner, _) = init_test_engine(a.path(), "A", 'a')?;
        let (mut holder, ep_b) = init_test_engine(b.path(), "B", 'b')?;
        let (mut sender, ep_c) = init_test_engine(c.path(), "C", 'c')?;
        let (holder_chat, _) = setup_paired_verified_chat(&mut owner, &mut holder, &ep_b)?;
        let (sender_chat, _) = setup_paired_verified_chat(&mut owner, &mut sender, &ep_c)?;
        let db = owner.storage.connection();
        db.execute("UPDATE relay_settings SET enabled=1", [])?;
        db.execute(
            "INSERT INTO relay_holders VALUES(?)",
            [holder.local_account_id()],
        )?;
        owner.maintain_relay_announcements()?;
        assert_eq!(deliver_due_frames(&owner, &[&holder, &sender])?, 2);
        let holder_peer = holder.relay_pair(&holder_chat)?;
        let sender_peer = sender.relay_pair(&sender_chat)?;
        let holder_policy = holder
            .relay_policy(&holder_peer)?
            .ok_or_else(policy::invalid)?;
        let sender_policy = sender
            .relay_policy(&sender_peer)?
            .ok_or_else(policy::invalid)?;
        assert_eq!(holder_policy.holders.len(), 1);
        assert!(holder_policy.holders[0].key.is_none());
        assert!(sender_policy.holders[0].key.is_some());
        Ok(())
    }

    fn deliver_peer(sender: &SubrosaEngine, target: &SubrosaEngine) -> Result<()> {
        for item in sender.storage().list_due_outbound(i64::MAX)? {
            if item.target_device_id == target.local_device_id() {
                let frame = sender.seal_outbound_item_payload(&item)?;
                target.process_incoming_wire_frame(&frame)?;
                sender.storage().purge_acked_outbound(&item.queue_id)?;
            }
        }
        Ok(())
    }

    fn connect_circle(
        alice: &SubrosaEngine,
        bob: &SubrosaEngine,
        carol: &SubrosaEngine,
    ) -> Result<()> {
        for engine in [alice, bob, carol] {
            engine
                .storage
                .connection()
                .execute("UPDATE relay_settings SET enabled=1", [])?;
            engine.maintain_relay_announcements()?;
        }
        for (sender, target) in [
            (alice, bob),
            (alice, carol),
            (bob, alice),
            (bob, carol),
            (carol, alice),
            (carol, bob),
        ] {
            deliver_peer(sender, target)?;
        }

        Ok(())
    }

    #[test]
    fn holder_refuses_deposit_without_remote_consent() -> Result<()> {
        let a = tempfile::tempdir()?;
        let b = tempfile::tempdir()?;
        let (mut sender, _) = init_test_engine(a.path(), "A", 'a')?;
        let (mut holder, ep) = init_test_engine(b.path(), "B", 'b')?;
        let (chat, _) = setup_paired_verified_chat(&mut sender, &mut holder, &ep)?;
        holder
            .storage
            .connection()
            .execute("UPDATE relay_settings SET enabled=1", [])?;
        let peer = sender.relay_pair(&chat)?;
        let now = current_unix_ts();
        let bytes = vec![3; 4096];
        sender.relay_enqueue(
            &peer,
            2,
            &exchange::Deposit::Put {
                id: uuid::Uuid::new_v4(),
                bucket: crate::relay_capsule::Bucket::derive(&[0; 32], now.div_euclid(86400), 0)?,
                total: bytes.len(),
                expires_at: now + 60,
                digest: Sha512_256::digest(&bytes).into(),
                offset: 0,
                bytes,
            },
        )?;
        let row = sender.storage().list_due_outbound(i64::MAX)?.remove(0);
        let frame = sender.seal_outbound_item_payload(&row)?;
        assert!(holder.process_incoming_wire_frame(&frame).is_err());
        let count: i64 = holder.storage.connection().query_row(
            "SELECT count(*) FROM relay_objects",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(count, 0);
        Ok(())
    }

    #[test]
    fn offline_text_and_renewal_use_same_holder_without_direct_delivery() -> Result<()> {
        let a = tempfile::tempdir()?;
        let b = tempfile::tempdir()?;
        let c = tempfile::tempdir()?;
        let (mut alice, _) = init_test_engine(a.path(), "A", 'a')?;
        let (mut bob, ep_b) = init_test_engine(b.path(), "B", 'b')?;
        let (mut carol, ep_c) = init_test_engine(c.path(), "C", 'c')?;
        let (chat, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;
        setup_paired_verified_chat(&mut alice, &mut carol, &ep_c)?;
        setup_paired_verified_chat(&mut bob, &mut carol, &ep_c)?;
        bob.storage.connection().execute(
            "INSERT INTO relay_holders VALUES(?)",
            [carol.local_account_id()],
        )?;
        connect_circle(&alice, &bob, &carol)?;

        let id = alice.queue_text_message(&chat, "Nur über den Halter")?;
        let now = current_unix_ts();
        let initial = alice.storage().list_due_outbound(i64::MAX)?;
        let message = initial
            .into_iter()
            .find(|q| q.related_message_id.as_ref() == Some(&id))
            .ok_or_else(policy::invalid)?;
        let direct = alice.seal_outbound_item_payload(&message)?;

        let alice_peer = alice.relay_pair(&chat)?;
        let alice_old = alice.relay_rotate(now)?;
        let alice_new = alice_old + 60;
        alice.storage.connection().execute(
            "INSERT INTO relay_keys(starts_at,seed) VALUES(?,?)",
            params![alice_new, [44u8; 32]],
        )?;
        let renewal = alice.announce_relay(&alice_peer, alice_new)?;
        alice.storage.connection().execute(
            "INSERT INTO relay_cacheable_controls(queue_id) VALUES(?)",
            [&renewal],
        )?;
        bob.storage.connection().execute(
            "UPDATE relay_peer_policy SET sent_at=0 WHERE device_id=?",
            [alice.local_device_id()],
        )?;
        for queued in [&message.queue_id, &renewal] {
            alice.storage.update_outbound_state(
                queued,
                "pending",
                3,
                now,
                Some("transport_unreachable"),
                now,
            )?;
        }
        for _ in 0..5 {
            alice.maintain_relay_announcements()?;
            deliver_peer(&alice, &carol)?;
            deliver_peer(&carol, &alice)?;
        }
        assert_eq!(bob.storage().list_messages(&chat)?.len(), 0);
        let bob_peer = bob.relay_pair(&chat)?;
        assert_eq!(
            bob.relay_policy(&bob_peer)?
                .ok_or_else(policy::invalid)?
                .starts_at,
            alice_old
        );
        for _ in 0..4 {
            bob.maintain_relay_announcements()?;
            deliver_peer(&bob, &carol)?;
            deliver_peer(&carol, &bob)?;
            bob.process_relay_inbox(current_unix_ts())?;
        }
        assert_eq!(
            bob.relay_policy(&bob_peer)?
                .ok_or_else(policy::invalid)?
                .starts_at,
            alice_new
        );
        let still_current = bob
            .relay_policy_at(&bob_peer, now, false)?
            .ok_or_else(policy::invalid)?;
        assert_eq!(still_current.starts_at, alice_old);
        let next = bob
            .relay_policy_at(&bob_peer, alice_new, false)?
            .ok_or_else(policy::invalid)?;
        assert_eq!(next.starts_at, alice_new);
        bob.process_incoming_wire_frame(&direct)?;
        let received = bob.storage().list_messages(&chat)?;
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].body_text, "Nur über den Halter");
        deliver_peer(&bob, &alice)?;
        assert_eq!(
            alice
                .storage()
                .get_message(&id)?
                .ok_or_else(policy::invalid)?
                .delivery_status,
            "delivered"
        );
        Ok(())
    }
}
