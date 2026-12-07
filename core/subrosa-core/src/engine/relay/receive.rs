//! Führt vollständig abgerufene Kapseln dem normalen MLS-Empfang zu.

use super::{
    policy::{Control, invalid},
    poll::cacheable,
};
use crate::{
    crypto::{decode_wire, encode_wire},
    engine::{InboundAction, SubrosaEngine, WireEnvelope},
    error::Result,
    relay_capsule::{RETENTION, RelayCapsule},
};
use rusqlite::params;
use sha2::{Digest, Sha512_256};

impl SubrosaEngine {
    pub(crate) fn process_relay_inbox(&self, now: i64) -> Result<()> {
        let db = self.storage.connection();
        let mut stmt = db.prepare_cached(
            "SELECT starts_at FROM relay_keys WHERE starts_at>?1 AND starts_at<=?2 ORDER BY starts_at DESC LIMIT 2",
        )?;
        let starts = stmt
            .query_map(params![now - RETENTION * 2, now], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let keys = starts
            .into_iter()
            .map(|start| self.relay_key(start))
            .collect::<Result<Vec<_>>>()?;
        let mut stmt=db.prepare_cached(
            "SELECT holder,seq,digest,bytes,opened FROM relay_incoming WHERE complete=1 AND expires_at>?1 AND retry_at<=?1
             ORDER BY retry_at,seq LIMIT 8"
        )?;
        let rows = stmt
            .query_map([now], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, [u8; 32]>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let minute = now.div_euclid(60);
        db.execute("DELETE FROM relay_trial_window WHERE minute<?", [minute])?;
        let mut remaining = 128u32.saturating_sub(db.query_row(
            "SELECT COALESCE((SELECT count FROM relay_trial_window WHERE minute=?),0)",
            [minute],
            |r| r.get(0),
        )?);
        for (holder, seq, digest, bytes, decoded) in rows {
            let capsule = if let Some(decoded) = decoded {
                decode_wire::<RelayCapsule>(&zeroize::Zeroizing::new(decoded))?
            } else {
                if remaining < 2 {
                    break;
                }
                remaining -= 2;
                db.execute("INSERT INTO relay_trial_window VALUES(?,2) ON CONFLICT(minute) DO UPDATE SET count=count+2",[minute])?;
                let opened = (<[u8; 32]>::from(Sha512_256::digest(&bytes)) == digest)
                    .then(|| {
                        keys.iter().find_map(|key| {
                            RelayCapsule::open(key, &bytes, self.local_device_id(), now).ok()
                        })
                    })
                    .flatten();
                let Some(capsule) = opened else {
                    db.execute(
                        "DELETE FROM relay_incoming WHERE holder=? AND seq=?",
                        params![holder, seq],
                    )?;
                    continue;
                };
                let encoded = zeroize::Zeroizing::new(encode_wire(&capsule)?);
                db.execute(
                    "UPDATE relay_incoming SET opened=?,bytes=X'' WHERE holder=? AND seq=?",
                    params![encoded.as_slice(), holder, seq],
                )?;
                capsule
            };
            match self.apply_relay_capsule(&capsule, now) {
                Ok(()) => {
                    db.execute(
                        "DELETE FROM relay_incoming WHERE holder=? AND seq=?",
                        params![holder, seq],
                    )?;
                }
                Err(_) => {
                    db.execute(
                        "UPDATE relay_incoming SET retry_at=? WHERE holder=? AND seq=?",
                        params![now + 60, holder, seq],
                    )?;
                }
            }
        }
        Ok(())
    }

    fn apply_relay_capsule(&self, capsule: &RelayCapsule, now: i64) -> Result<()> {
        let peer = self
            .relay_contacts()?
            .into_iter()
            .find(|peer| peer.device == capsule.sender_device)
            .ok_or_else(invalid)?;
        let envelope: WireEnvelope = decode_wire(&capsule.wire)?;
        if !cacheable(&envelope, true) {
            return Err(invalid());
        }
        let (policy, ack) = match &envelope {
            WireEnvelope::RelayControlV1 {
                conversation_id,
                ciphertext,
            } => {
                if *conversation_id != peer.chat {
                    return Err(invalid());
                }
                (
                    ciphertext.first() == Some(&1),
                    ciphertext.first() == Some(&4),
                )
            }
            WireEnvelope::ApplicationText {
                sender_device_id, ..
            }
            | WireEnvelope::Commit {
                sender_device_id, ..
            } if *sender_device_id != peer.device => return Err(invalid()),
            _ => (false, false),
        };
        if !self.allows_relay(&peer)? && !policy {
            return Err(invalid());
        }
        let action = self.process_wire_payload(&capsule.wire, 0, true)?;
        if matches!(action, InboundAction::ForkDetected(_)) {
            return Err(invalid());
        }
        if !ack && self.allows_relay(&peer)? {
            let db = self.storage.connection();
            let tx = db.unchecked_transaction()?;
            let digest: [u8; 32] = Sha512_256::digest(&capsule.wire).into();
            let exists: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM relay_receipts_sent WHERE digest=? AND expires_at>?)",
                params![digest, now],
                |r| r.get(0),
            )?;
            if !exists {
                let queue = self.relay_enqueue(&peer, 4, &Control::Received { digest })?;
                db.execute(
                    "INSERT INTO relay_cacheable_controls(queue_id) VALUES(?)",
                    [queue],
                )?;
                db.execute("INSERT INTO relay_receipts_sent VALUES(?,?) ON CONFLICT(digest) DO UPDATE SET expires_at=excluded.expires_at",
                    params![digest,now+RETENTION])?;
            }
            tx.commit()?;
        }
        Ok(())
    }
}
