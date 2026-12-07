//! Begrenztes Weiterreichen, Abrufen und Einreihen ausstehender Kapseln.

use super::{
    exchange::{Deposit, Fetch, PART, PageRow},
    policy::{Announcement, Peer, invalid},
};
use crate::{
    crypto::{decode_wire, jit_envelope_bytes},
    engine::{SubrosaEngine, WireEnvelope},
    error::Result,
    relay_capsule::{Bucket, CLOCK_SKEW, MAX_CAPSULE, RETENTION, RelayCapsule},
};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha512_256};
use uuid::Uuid;

const PAGE: usize = 8 * PART;

impl SubrosaEngine {
    pub(super) fn schedule_relay(&self, now: i64) -> Result<()> {
        let db = self.storage.connection();
        db.execute(
            "DELETE FROM outbound_queue WHERE queue_id IN
                    (SELECT queue_id FROM relay_network_queue WHERE expires_at<=?)",
            [now],
        )?;
        db.execute("DELETE FROM relay_incoming WHERE expires_at<=?", [now])?;
        db.execute(
            "DELETE FROM relay_rate WHERE minute<?",
            [now.div_euclid(60) - 1],
        )?;
        let peers = self.relay_contacts()?;
        self.prepare_replicas(&peers, now)?;
        self.send_relay_pieces(&peers, now)?;
        self.poll_holders(&peers, now)?;
        Ok(())
    }

    fn prepare_replicas(&self, peers: &[Peer], now: i64) -> Result<()> {
        let db = self.storage.connection();
        let mut stmt = db.prepare_cached(
            "SELECT queue_id,target_device_id,padded_payload,EXISTS(SELECT 1 FROM relay_cacheable_controls c WHERE c.queue_id=q.queue_id),
                COALESCE((SELECT revocation FROM relay_cacheable_controls WHERE queue_id=q.queue_id),0)
             FROM outbound_queue q WHERE attempt_count>=3 AND last_error_code='transport_unreachable'
               AND state IN ('pending','failed_permanent')
               AND NOT EXISTS(SELECT 1 FROM relay_sent r WHERE r.queue_id=q.queue_id)
               AND NOT EXISTS(SELECT 1 FROM relay_network_queue n WHERE n.queue_id=q.queue_id)
               AND NOT EXISTS(SELECT 1 FROM relay_retry_scan r WHERE r.queue_id=q.queue_id AND r.next_at>?1)
             ORDER BY last_error_code,updated_at,queue_id LIMIT 24"
        )?;
        let rows = stmt.query_map([now], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, bool>(3)?,
                r.get::<_, bool>(4)?,
            ))
        })?;
        for row in rows {
            let (id, target, payload, control, revocation) = row?;
            db.execute("INSERT INTO relay_retry_scan VALUES(?,?) ON CONFLICT(queue_id) DO UPDATE SET next_at=excluded.next_at",params![id,now+120])?;
            let Some(peer) = peers.iter().find(|peer| peer.device == target) else {
                continue;
            };
            if !self.allows_relay(peer)? && !revocation {
                continue;
            }
            let Some(policy) = self.relay_policy_at(peer, now, control)? else {
                continue;
            };
            let Ok(Some(wire)) = jit_envelope_bytes(&payload) else {
                continue;
            };
            let Ok(envelope) = decode_wire::<WireEnvelope>(wire) else {
                continue;
            };
            if !cacheable(&envelope, control) {
                continue;
            }
            self.replicate(&id, peer, &policy, peers, wire, now, revocation)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn replicate(
        &self,
        id: &str,
        peer: &Peer,
        policy: &Announcement,
        peers: &[Peer],
        wire: &[u8],
        now: i64,
        revocation: bool,
    ) -> Result<()> {
        let db = self.storage.connection();
        let mut routes = Vec::new();
        for locator in &policy.holders {
            let Some(key) = &locator.key else {
                continue;
            };
            let Some(holder) = peers
                .iter()
                .find(|candidate| candidate.account == locator.account)
            else {
                continue;
            };
            if self.allowed_relay_holder(holder, revocation)?
                && self.relay_policy(holder)?.is_some()
            {
                routes.push((
                    holder,
                    Bucket::derive(key, now.div_euclid(86_400), policy.bits)?,
                ));
            }
        }
        if routes.is_empty() {
            return Ok(());
        }
        let expires_at = (now + RETENTION).min(policy.starts_at + RETENTION * 2);
        let capsule = RelayCapsule {
            sender_device: self.local_device_id().into(),
            target_device: peer.device.clone(),
            expires_at,
            wire: wire.to_vec(),
        }
        .seal(&policy.public_key())?;
        let digest: [u8; 32] = Sha512_256::digest(wire).into();
        db.execute(
            "INSERT INTO relay_sent VALUES(?,?,?,?,?)",
            params![id, digest, capsule, expires_at, now.div_euclid(86_400)],
        )?;
        for (holder, bucket) in routes {
            db.execute("INSERT INTO relay_replica(queue_id,holder_device,object,bits,bucket,next_try) VALUES(?,?,?,?,?,?)",
                params![id,holder.device,Uuid::new_v4().to_string(),bucket.bits,bucket.number,now])?;
        }
        Ok(())
    }

    fn allowed_relay_holder(&self, holder: &Peer, revocation: bool) -> Result<bool> {
        if revocation {
            return Ok(self.storage.connection().query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM relay_exclusions WHERE account_id=?)",
                [&holder.account],
                |row| row.get(0),
            )?);
        }
        self.allows_relay(holder)
    }

    fn send_relay_pieces(&self, peers: &[Peer], now: i64) -> Result<()> {
        let db = self.storage.connection();
        let mut stmt = db.prepare_cached(
            "SELECT r.queue_id,r.holder_device,r.object,r.bits,r.bucket,r.offset,s.capsule,s.expires_at,s.day,q.target_device_id
             FROM relay_replica r JOIN relay_sent s USING(queue_id) JOIN outbound_queue q USING(queue_id)
             WHERE r.complete=0 AND r.next_try<=?1 AND s.expires_at>?1 AND q.last_error_code IS NOT 'paused_membership_changed'
               AND r.object=(SELECT active.object FROM relay_replica active
                   JOIN relay_sent pending ON pending.queue_id=active.queue_id
                   WHERE active.holder_device=r.holder_device AND active.complete=0 AND pending.expires_at>?1
                   ORDER BY (active.expected>0) DESC,active.next_try,active.queue_id LIMIT 1)
             ORDER BY r.next_try,r.queue_id LIMIT 8",
        )?;
        let rows = stmt.query_map([now], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, u8>(3)?,
                r.get::<_, u16>(4)?,
                r.get::<_, usize>(5)?,
                r.get::<_, Vec<u8>>(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get::<_, String>(9)?,
            ))
        })?;
        for row in rows {
            let (id, device, object, bits, number, offset, capsule, expires_at, day, target) = row?;
            let Some(holder) = peers.iter().find(|p| p.device == device) else {
                continue;
            };
            let Some(recipient) = peers.iter().find(|p| p.device == target) else {
                continue;
            };
            let revocation: bool = db.query_row(
                "SELECT COALESCE((SELECT revocation FROM relay_cacheable_controls WHERE queue_id=?),0)",
                [&id], |r|r.get(0),
            )?;
            if !self.allowed_relay_holder(holder, revocation)?
                || (!self.allows_relay(recipient)? && !revocation)
                || self.relay_policy(holder)?.is_none()
                || self.relay_policy(recipient)?.is_none()
            {
                continue;
            }
            let Some(rest) = capsule.get(offset..) else {
                return Err(invalid());
            };
            if rest.is_empty() {
                continue;
            }
            let end = rest.len().min(PART);
            let request = Deposit::Put {
                id: Uuid::parse_str(&object).map_err(|_| invalid())?,
                bucket: Bucket { day, bits, number },
                total: capsule.len(),
                expires_at,
                digest: Sha512_256::digest(&capsule).into(),
                offset,
                bytes: rest[..end].to_vec(),
            };
            self.queue_relay_exchange(holder, 2, &request, now)?;
            db.execute("UPDATE relay_replica SET expected=?,next_try=? WHERE queue_id=? AND holder_device=?",
                params![offset+end,now+120,id,device])?;
        }
        Ok(())
    }

    pub(super) fn queue_relay_exchange<T: serde::Serialize>(
        &self,
        peer: &Peer,
        kind: u8,
        payload: &T,
        now: i64,
    ) -> Result<()> {
        let id = self.relay_enqueue(peer, kind, payload)?;
        self.storage.connection().execute(
            "INSERT INTO relay_network_queue VALUES(?,?)",
            params![id, now + 120],
        )?;
        Ok(())
    }

    fn poll_holders(&self, peers: &[Peer], now: i64) -> Result<()> {
        let db = self.storage.connection();
        let active: usize = db.query_row(
            "SELECT count(*) FROM relay_poll WHERE request IS NOT NULL AND deadline>?",
            [now],
            |r| r.get(0),
        )?;
        let bits = db
            .query_row(
                "SELECT bucket_bits FROM relay_settings WHERE enabled=1",
                [],
                |r| r.get::<_, u8>(0),
            )
            .optional()?;
        let Some(_) = bits else {
            return Ok(());
        };
        let mut slots = 2usize.saturating_sub(active);
        let mut order = Vec::new();
        for holder in peers {
            let priority: i64 = db.query_row(
                "SELECT COALESCE((SELECT next_at FROM relay_poll WHERE holder=?),0)",
                [&holder.account],
                |r| r.get(0),
            )?;
            order.push((priority, holder));
        }
        order.sort_by_key(|(priority, _)| *priority);
        for (_, holder) in order {
            if slots == 0 {
                break;
            }
            if !self.allows_relay(holder)? || self.relay_policy(holder)?.is_none() {
                continue;
            }
            let selected: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM relay_holders WHERE account_id=?)",
                [&holder.account],
                |r| r.get(0),
            )?;
            if !selected {
                continue;
            }
            db.execute(
                "INSERT OR IGNORE INTO relay_poll(holder) VALUES(?)",
                [&holder.account],
            )?;
            let (seq,offset): (i64,usize)=match db.query_row(
                "SELECT seq,offset FROM relay_poll WHERE holder=?1 AND next_at<=?2 AND (request IS NULL OR deadline<=?2)",
                params![holder.account,now],|r|Ok((r.get(0)?,r.get(1)?)),
            ).optional()?{Some(cursor)=>cursor,None=>continue};
            let buckets = self.relay_buckets(&holder.account, now)?;
            if buckets.is_empty() {
                continue;
            }
            let requests: usize = db.query_row(
                "SELECT count(*) FROM relay_poll WHERE round_at>?",
                [now - 60],
                |r| r.get(0),
            )?;
            let (round_at, pages): (i64, usize) = db.query_row(
                "SELECT round_at,pages FROM relay_poll WHERE holder=?",
                [&holder.account],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if round_at <= now - 60 && requests >= 4 {
                continue;
            }
            let pages = if round_at <= now - 60 { 0 } else { pages };
            if pages >= 8 {
                continue;
            }
            let id = Uuid::new_v4();
            self.queue_relay_exchange(
                holder,
                3,
                &Fetch::Get {
                    id,
                    buckets,
                    seq,
                    offset,
                },
                now,
            )?;
            db.execute("UPDATE relay_poll SET request=?,deadline=?,next_at=?,round_at=?,pages=? WHERE holder=?",
                params![id.to_string(),now+120,now+15,if pages==0{now}else{round_at},pages+1,holder.account])?;
            slots -= 1;
        }
        Ok(())
    }

    fn relay_buckets(&self, holder: &str, now: i64) -> Result<Vec<Bucket>> {
        let db = self.storage.connection();
        let mut stmt = db.prepare_cached(
            "SELECT starts_at,bits FROM relay_keys WHERE starts_at>?1 AND starts_at<=?2 ORDER BY starts_at DESC LIMIT 2",
        )?;
        let keys = stmt.query_map(params![now - RETENTION * 2, now], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, u8>(1)?))
        })?;
        let mut buckets = Vec::new();
        let today = now.div_euclid(86_400);
        for start in keys {
            let (start, bits) = start?;
            let key = self.relay_bucket_key(start, holder)?;
            for day in today - 14..=today + 1 {
                if day >= start.div_euclid(86_400) {
                    let bucket = Bucket::derive(&key, day, bits)?;
                    if !buckets.contains(&bucket) {
                        buckets.push(bucket);
                    }
                }
            }
        }
        Ok(buckets)
    }

    pub(super) fn accept_relay_page(
        &self,
        peer: &Peer,
        id: Uuid,
        epoch: Uuid,
        row: Option<PageRow>,
        high: i64,
        now: i64,
    ) -> Result<()> {
        let db = self.storage.connection();
        let cursor: Option<(i64,usize,String)> = db.query_row(
            "SELECT seq,offset,epoch FROM relay_poll WHERE holder=? AND request=? AND deadline>?",
            params![peer.account,id.to_string(),now],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
        ).optional()?;
        let Some((seq, offset, previous_epoch)) = cursor else {
            return Ok(());
        };
        let epoch = epoch.to_string();
        if !previous_epoch.is_empty() && previous_epoch != epoch {
            db.execute(
                "DELETE FROM relay_incoming WHERE holder=? AND complete=0",
                [&peer.account],
            )?;
            db.execute(
                "UPDATE relay_poll SET seq=0,offset=0,request=NULL,epoch=? WHERE holder=?",
                params![epoch, peer.account],
            )?;
            return Ok(());
        }
        let (next_seq, next_offset, delay) = if let Some(row) = row {
            if row.seq <= 0
                || row.seq < seq
                || (row.seq == seq && offset == 0)
                || row.seq > high
                || row.offset != if row.seq == seq { offset } else { 0 }
                || row.total > MAX_CAPSULE
                || row.offset >= row.total
                || row.bytes.is_empty()
                || row.bytes.len() > PAGE
                || row.bytes.len() > row.total - row.offset
                || row.expires_at <= now
                || row.expires_at > now + RETENTION + CLOCK_SKEW
            {
                return Err(invalid());
            }
            let next = self.save_relay_piece(peer, &row)?;
            (row.seq, next, 0)
        } else {
            db.execute(
                "DELETE FROM relay_incoming WHERE holder=? AND complete=0",
                [&peer.account],
            )?;
            (seq.max(high), 0, 60)
        };
        db.execute(
            "UPDATE relay_poll SET seq=?,offset=?,request=NULL,epoch=?,next_at=? WHERE holder=?",
            params![next_seq, next_offset, epoch, now + delay, peer.account],
        )?;
        Ok(())
    }

    fn save_relay_piece(&self, holder: &Peer, row: &PageRow) -> Result<usize> {
        let db = self.storage.connection();
        let next = row.offset + row.bytes.len();
        if row.offset == 0 {
            db.execute(
                "DELETE FROM relay_incoming WHERE holder=? AND complete=0",
                [&holder.account],
            )?;
            let reserved: usize = db.query_row(
                "SELECT COALESCE(sum(total),0) FROM relay_incoming",
                [],
                |r| r.get(0),
            )?;
            if reserved + row.total > 2 * 1024 * 1024 {
                return Err(invalid());
            }
            db.execute(
                "INSERT INTO relay_incoming(holder,seq,total,expires_at,digest,bytes,complete) VALUES(?,?,?,?,?,X'',0)",
                params![
                    holder.account,
                    row.seq,
                    row.total,
                    row.expires_at,
                    row.digest
                ],
            )?;
        }
        if db.execute(
            "UPDATE relay_incoming SET bytes=CAST(bytes||? AS BLOB),complete=?
            WHERE holder=? AND seq=? AND length(bytes)=? AND total=? AND digest=?",
            params![
                row.bytes,
                next == row.total,
                holder.account,
                row.seq,
                row.offset,
                row.total,
                row.digest
            ],
        )? != 1
        {
            return Err(invalid());
        }
        Ok(if next == row.total { 0 } else { next })
    }
}

pub(super) fn cacheable(envelope: &WireEnvelope, control: bool) -> bool {
    matches!(
        envelope,
        WireEnvelope::ApplicationText { .. }
            | WireEnvelope::Commit { .. }
            | WireEnvelope::ReadReceipt { .. }
            | WireEnvelope::MessageDelete { .. }
    ) || (control && matches!(envelope, WireEnvelope::RelayControlV1 { .. }))
}
