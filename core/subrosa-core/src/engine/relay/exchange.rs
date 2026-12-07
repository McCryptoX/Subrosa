//! Begrenzte Ablage- und Abrufoperationen zwischen Kreis-Kontakten.

use super::policy::{Peer, invalid};
use crate::{
    crypto::decode_wire,
    engine::{InboundAction, SubrosaEngine},
    error::Result,
    relay_capsule::{Bucket, CLOCK_SKEW, MAX_CAPSULE, RETENTION},
    storage::current_unix_ts,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512_256};
use uuid::Uuid;

pub(super) const PART: usize = 24 * 1024;
const PAGE: usize = 8 * PART;

#[derive(Serialize, Deserialize)]
pub(super) enum Deposit {
    Put {
        id: Uuid,
        bucket: Bucket,
        total: usize,
        expires_at: i64,
        digest: [u8; 32],
        offset: usize,
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
    },
    Stored {
        id: Uuid,
        offset: usize,
        complete: bool,
    },
}

#[derive(Serialize, Deserialize)]
pub(super) enum Fetch {
    Get {
        id: Uuid,
        buckets: Vec<Bucket>,
        seq: i64,
        offset: usize,
    },
    Page {
        id: Uuid,
        epoch: Uuid,
        row: Option<PageRow>,
        high: i64,
    },
}

#[derive(Serialize, Deserialize)]
pub(super) struct PageRow {
    pub seq: i64,
    pub total: usize,
    pub expires_at: i64,
    pub digest: [u8; 32],
    pub offset: usize,
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}

impl SubrosaEngine {
    pub(in crate::engine) fn receive_relay_exchange(
        &self,
        chat: &str,
        kind: u8,
        ciphertext: &[u8],
    ) -> Result<InboundAction> {
        let peer = self.relay_pair(chat)?;
        if !self.allows_relay(&peer)? || self.relay_policy(&peer)?.is_none() {
            return Err(invalid());
        }
        let db = self.storage.connection();
        let now = current_unix_ts();
        let tx = db.unchecked_transaction()?;
        let mut h = Sha512_256::new();
        h.update(chat.as_bytes());
        h.update(ciphertext);
        let digest = h.finalize();
        if self.relay_seen(&digest, now)? {
            return Ok(InboundAction::RelayUpdated);
        }
        let plaintext = self.relay_decode(&peer, kind, ciphertext)?;
        match kind {
            2 => self.receive_relay_deposit(&peer, decode_wire(&plaintext[1..])?, now)?,
            3 => self.receive_relay_fetch(&peer, decode_wire(&plaintext[1..])?, now)?,
            _ => return Err(invalid()),
        }
        self.relay_record(&digest, now)?;
        tx.commit()?;
        Ok(InboundAction::RelayUpdated)
    }

    fn receive_relay_deposit(&self, peer: &Peer, message: Deposit, now: i64) -> Result<()> {
        let db = self.storage.connection();
        match message {
            Deposit::Put {
                id,
                bucket,
                total,
                expires_at,
                digest,
                offset,
                bytes,
            } => {
                if !valid_bucket(bucket, now)
                    || !(4096..=MAX_CAPSULE).contains(&total)
                    || !total.is_multiple_of(4096)
                    || expires_at <= now
                    || expires_at.saturating_sub(now) > RETENTION + CLOCK_SKEW
                    || bytes.is_empty()
                    || bytes.len() > PART
                    || offset > total
                    || bytes.len() > total - offset
                {
                    return Err(invalid());
                }
                let (offset, complete) = store_chunk(
                    db,
                    &peer.account,
                    id,
                    bucket,
                    total,
                    expires_at.min(now + RETENTION),
                    &digest,
                    offset,
                    &bytes,
                    now,
                )?;
                self.queue_relay_exchange(
                    peer,
                    2,
                    &Deposit::Stored {
                        id,
                        offset,
                        complete,
                    },
                    now,
                )?;
            }
            Deposit::Stored {
                id,
                offset,
                complete,
            } => {
                db.execute(
                    "UPDATE relay_replica SET offset=?1, complete=?2, next_try=?3
                     WHERE object=?4 AND holder_device=?5 AND offset<?1 AND expected=?1
                     AND (?2=0 OR ?1=(SELECT length(capsule) FROM relay_sent WHERE queue_id=relay_replica.queue_id))",
                    params![offset,complete,now,id.to_string(),peer.device],
                )?;
            }
        }
        Ok(())
    }

    fn receive_relay_fetch(&self, peer: &Peer, message: Fetch, now: i64) -> Result<()> {
        let db = self.storage.connection();
        match message {
            Fetch::Get {
                id,
                buckets,
                seq,
                offset,
            } => {
                if buckets.is_empty()
                    || buckets.len() > 32
                    || seq < 0
                    || offset > MAX_CAPSULE
                    || !buckets.iter().all(|bucket| valid_bucket(*bucket, now))
                {
                    return Err(invalid());
                }
                let epoch = cache_epoch(db)?;
                let minute = now.div_euclid(60);
                let used: usize = db.query_row(
                    "SELECT COALESCE(sum(requests),0) FROM relay_rate WHERE minute=?",
                    [minute],
                    |r| r.get(0),
                )?;
                let member_used: usize = db.query_row(
                    "SELECT COALESCE(sum(requests),0) FROM relay_rate WHERE minute=? AND account=?",
                    params![minute, peer.account],
                    |r| r.get(0),
                )?;
                if used >= 64 || member_used >= 16 {
                    return Err(invalid());
                }
                db.execute("INSERT INTO relay_rate VALUES(?,?,1) ON CONFLICT(account,minute) DO UPDATE SET requests=requests+1",params![peer.account,minute])?;
                let high: i64 =
                    db.query_row("SELECT high FROM relay_cache_epoch WHERE id=1", [], |row| {
                        row.get(0)
                    })?;
                let row = fetch_row(db, &buckets, seq, offset, now)?;
                self.queue_relay_exchange(
                    peer,
                    3,
                    &Fetch::Page {
                        id,
                        epoch,
                        row,
                        high,
                    },
                    now,
                )?;
            }
            Fetch::Page {
                id,
                epoch,
                row,
                high,
            } => self.accept_relay_page(peer, id, epoch, row, high, now)?,
        }
        Ok(())
    }
}

fn valid_bucket(bucket: Bucket, now: i64) -> bool {
    let today = now.div_euclid(86_400);
    (today - 14..=today + 1).contains(&bucket.day)
        && bucket.bits <= 12
        && u32::from(bucket.number) < (1u32 << bucket.bits)
}

fn cache_epoch(db: &Connection) -> Result<Uuid> {
    let saved: Option<String> = db
        .query_row("SELECT value FROM relay_cache_epoch WHERE id=1", [], |r| {
            r.get(0)
        })
        .optional()?;
    if let Some(value) = saved {
        return Uuid::parse_str(&value).map_err(|_| invalid());
    }
    let id = Uuid::new_v4();
    db.execute(
        "INSERT INTO relay_cache_epoch(id,value) VALUES(1,?)",
        [id.to_string()],
    )?;
    Ok(id)
}

#[allow(clippy::too_many_arguments)]
fn store_chunk(
    db: &Connection,
    depositor: &str,
    id: Uuid,
    bucket: Bucket,
    total: usize,
    expires_at: i64,
    digest: &[u8; 32],
    offset: usize,
    bytes: &[u8],
    now: i64,
) -> Result<(usize, bool)> {
    let object = id.to_string();
    let existing: Option<(usize, bool)> = db
        .query_row(
            "SELECT length(bytes),complete FROM relay_objects WHERE depositor=?1 AND object_id=?2
         AND digest=?3 AND total=?4 AND day=?5 AND bits=?6 AND bucket=?7 AND expires_at>?8",
            params![
                depositor,
                object,
                digest,
                total,
                bucket.day,
                bucket.bits,
                bucket.number,
                now
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let previous = match existing {
        Some((len, complete)) if offset < len || complete => return Ok((len, complete)),
        Some((len, _)) => len,
        None if offset == 0 => {
            make_room(db, depositor, total, now)?;
            db.execute(
                "INSERT INTO relay_objects(depositor,object_id,day,bits,bucket,expires_at,total,digest,bytes,partial_until)
                 VALUES(?,?,?,?,?,?,?,?,X'',?)",
                params![depositor,object,bucket.day,bucket.bits,bucket.number,expires_at,total,digest,now+600],
            )?;
            0
        }
        None => return Err(invalid()),
    };
    if offset != previous {
        return Err(invalid());
    }
    let next = offset + bytes.len();
    let complete = next == total;
    db.execute(
        "UPDATE relay_objects SET bytes=CAST(bytes||? AS BLOB),complete=?
         WHERE depositor=? AND object_id=?",
        params![bytes, complete, depositor, object],
    )?;
    if complete {
        let stored: Vec<u8> = db.query_row(
            "SELECT bytes FROM relay_objects WHERE depositor=? AND object_id=?",
            params![depositor, object],
            |row| row.get(0),
        )?;
        if &<[u8; 32]>::from(Sha512_256::digest(&stored)) != digest {
            return Err(invalid());
        }
        cache_epoch(db)?;
        db.execute("UPDATE relay_cache_epoch SET high=high+1 WHERE id=1", [])?;
        db.execute(
            "UPDATE relay_objects SET published_seq=(SELECT high FROM relay_cache_epoch WHERE id=1)
             WHERE depositor=? AND object_id=?",
            params![depositor, object],
        )?;
    }
    Ok((next, complete))
}

fn make_room(db: &Connection, account: &str, total: usize, now: i64) -> Result<()> {
    db.execute(
        "DELETE FROM relay_objects WHERE expires_at<=?1 OR (complete=0 AND partial_until<=?1)",
        [now],
    )?;
    let limit: usize = db.query_row(
        "SELECT cache_bytes FROM relay_settings WHERE id=1",
        [],
        |r| r.get(0),
    )?;
    let quota = limit / 20;
    if total > quota {
        return Err(invalid());
    }
    // Erst der Einlieferer, danach das gesamte Profil. Reservierte Bytes zählen mit.
    db.execute(
        "DELETE FROM relay_objects WHERE seq IN (
           SELECT seq FROM (
             SELECT seq, sum(total) OVER (ORDER BY seq DESC) AS bytes
             FROM relay_objects WHERE depositor=?1
           ) WHERE bytes>?2
         )",
        params![account, quota - total],
    )?;
    db.execute(
        "DELETE FROM relay_objects WHERE seq IN (
           SELECT seq FROM (SELECT seq,sum(total) OVER (ORDER BY seq DESC) AS bytes FROM relay_objects)
           WHERE bytes>?1
         )",[limit-total],
    )?;
    Ok(())
}

fn fetch_row(
    db: &Connection,
    buckets: &[Bucket],
    seq: i64,
    offset: usize,
    now: i64,
) -> Result<Option<PageRow>> {
    let mut best: Option<i64> = None;
    for bucket in buckets {
        let found: Option<i64> = db.query_row(
            "SELECT min(published_seq) FROM relay_objects
             WHERE complete=1 AND day=? AND bits=? AND bucket=? AND published_seq>=? AND expires_at>?",
            params![bucket.day,bucket.bits,bucket.number,seq.saturating_add(i64::from(offset==0)),now],
            |r| r.get(0),
        )?;
        if let Some(found) = found {
            best = Some(best.map_or(found, |n| n.min(found)));
        }
    }
    let Some(found) = best else {
        return Ok(None);
    };
    let offset = if found == seq { offset } else { 0 };
    let row = db.query_row(
        "SELECT total,expires_at,digest,substr(bytes,?2,?3)
         FROM relay_objects WHERE published_seq=?1",
        params![found, offset + 1, PAGE],
        |r| {
            Ok(PageRow {
                seq: found,
                total: r.get(0)?,
                expires_at: r.get(1)?,
                digest: r.get(2)?,
                offset,
                bytes: r.get(3)?,
            })
        },
    )?;
    Ok(Some(row))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Storage;
    use secrecy::SecretBox;

    #[test]
    fn capsule_becomes_visible_only_after_verified_complete_deposit() -> Result<()> {
        let db = Storage::open_in_memory(&SecretBox::new(Box::new([1; 32])))?;
        db.connection().execute(
            "INSERT INTO contacts(account_id,display_name,root_signing_pubkey,trust_state,created_at,updated_at)
             VALUES('a','A',X'00','verified',0,0)",
            [],
        )?;
        let db = db.connection();
        let now = 86_400;
        let bucket = Bucket::derive(&[1; 32], 1, 6)?;
        let other_bucket = Bucket {
            number: bucket.number ^ 1,
            ..bucket
        };
        let capsule = vec![3; 4096];
        let digest: [u8; 32] = Sha512_256::digest(&capsule).into();
        let id = Uuid::new_v4();
        let expires_at = now + 30;
        assert_eq!(
            store_chunk(
                db,
                "a",
                id,
                bucket,
                4096,
                expires_at,
                &digest,
                0,
                &capsule[..2048],
                now
            )?,
            (2048, false)
        );
        assert!(fetch_row(db, &[bucket], 0, 0, now)?.is_none());
        assert_eq!(
            store_chunk(
                db,
                "a",
                id,
                bucket,
                4096,
                expires_at,
                &digest,
                2048,
                &capsule[2048..],
                now
            )?,
            (4096, true)
        );
        assert!(fetch_row(db, &[other_bucket], 0, 0, now)?.is_none());
        assert!(fetch_row(db, &[bucket], 0, 0, expires_at)?.is_none());
        let row = fetch_row(db, &[bucket], 0, 0, now)?.ok_or_else(invalid)?;
        assert_eq!(row.bytes, capsule);
        assert!(fetch_row(db, &[bucket], row.seq, 0, now)?.is_none());
        Ok(())
    }
    #[test]
    fn depositor_quota_evicts_oldest_object_and_preserves_sequence() -> Result<()> {
        let db = Storage::open_in_memory(&SecretBox::new(Box::new([2; 32])))?;
        let db = db.connection();
        db.execute(
            "INSERT INTO contacts(account_id,display_name,root_signing_pubkey,trust_state,created_at,updated_at)
             VALUES('a','A',X'00','verified',0,0)",[],
        )?;
        db.execute("UPDATE relay_settings SET cache_bytes=1048576", [])?;
        let now = 86400;
        let bucket = Bucket::derive(&[1; 32], 1, 6)?;
        let bytes = vec![7; 28672];
        let digest = Sha512_256::digest(&bytes).into();
        for _ in 0..2 {
            let id = Uuid::new_v4();
            store_chunk(
                db,
                "a",
                id,
                bucket,
                bytes.len(),
                now + 60,
                &digest,
                0,
                &bytes[..PART],
                now,
            )?;
            store_chunk(
                db,
                "a",
                id,
                bucket,
                bytes.len(),
                now + 60,
                &digest,
                PART,
                &bytes[PART..],
                now,
            )?;
        }
        let count: i64 = db.query_row("SELECT count(*) FROM relay_objects", [], |r| r.get(0))?;
        assert_eq!(count, 1);
        assert_eq!(
            fetch_row(db, &[bucket], 0, 0, now)?
                .ok_or_else(invalid)?
                .seq,
            2
        );
        Ok(())
    }
    #[test]
    fn five_hundred_depositors_keep_cache_within_the_profile_budget() -> Result<()> {
        let db = Storage::open_in_memory(&SecretBox::new(Box::new([3; 32])))?;
        let db = db.connection();
        db.execute_batch(
            "UPDATE relay_settings SET cache_bytes=1048576;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<500)
             INSERT INTO contacts(account_id,display_name,root_signing_pubkey,trust_state,created_at,updated_at)
             SELECT printf('c%d',i),'Test',X'00','verified',0,0 FROM n;",
        )?;
        let now = 86_400;
        let bytes = vec![1; 4096];
        let digest = Sha512_256::digest(&bytes).into();
        for index in 1..=500 {
            let bucket = Bucket {
                day: 1,
                bits: 6,
                number: index % 64,
            };
            store_chunk(
                db,
                &format!("c{index}"),
                Uuid::new_v4(),
                bucket,
                bytes.len(),
                now + 60,
                &digest,
                0,
                &bytes,
                now,
            )?;
        }
        let (total, first, last) = db.query_row(
            "SELECT sum(total),min(published_seq),max(published_seq) FROM relay_objects",
            [],
            |r| {
                Ok((
                    r.get::<_, usize>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )?;
        assert_eq!((total, first, last), (1_048_576, 245, 500));
        Ok(())
    }
}
