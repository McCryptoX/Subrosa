//! Profilbezogene Auswahl und Quoten des Kreis-Caches.

use crate::{
    api::{RelayContactDto, RelaySettingsDto},
    engine::SubrosaEngine,
    error::{Result, SubrosaError},
};
use rusqlite::params;
use std::collections::BTreeSet;

impl SubrosaEngine {
    pub(crate) fn relay_settings(&self) -> Result<RelaySettingsDto> {
        let db = self.storage.connection();
        let (enabled, cache_mib, bucket_bits) = db.query_row(
            "SELECT enabled,cache_bytes/1048576,bucket_bits FROM relay_settings WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let peers = self
            .relay_contacts()?
            .into_iter()
            .map(|p| p.account)
            .collect::<BTreeSet<_>>();
        let mut stmt = db.prepare_cached(
            "SELECT account_id,COALESCE(local_alias,display_name),
             EXISTS(SELECT 1 FROM relay_holders WHERE relay_holders.account_id=contacts.account_id),
             EXISTS(SELECT 1 FROM relay_exclusions WHERE relay_exclusions.account_id=contacts.account_id)
             FROM contacts WHERE trust_state='verified' ORDER BY COALESCE(local_alias,display_name),account_id",
        )?;
        let contacts = stmt
            .query_map([], |r| {
                Ok(RelayContactDto {
                    account_id: r.get(0)?,
                    name: r.get(1)?,
                    holder: r.get(2)?,
                    excluded: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let contacts = contacts
            .into_iter()
            .filter(|contact| peers.contains(&contact.account_id))
            .collect();
        Ok(RelaySettingsDto {
            enabled,
            cache_mib,
            bucket_bits,
            contacts,
        })
    }

    pub(crate) fn save_relay_settings(
        &self,
        enabled: bool,
        cache_mib: u32,
        bucket_bits: u8,
        holders: &[String],
        excluded: &[String],
    ) -> Result<()> {
        if !(1..=1024).contains(&cache_mib) || bucket_bits > 12 {
            return Err(SubrosaError::Rejected(
                "Der Cache muss zwischen 1 und 1.024 MiB liegen. Erlaubt sind 0 bis 12 Bucket-Bits.",
            ));
        }
        let eligible = self
            .relay_contacts()?
            .into_iter()
            .map(|p| p.account)
            .collect::<BTreeSet<_>>();
        let holders = holders.iter().collect::<BTreeSet<_>>();
        let excluded = excluded.iter().collect::<BTreeSet<_>>();
        if holders.len() > 5
            || !holders.is_disjoint(&excluded)
            || holders.union(&excluded).any(|id| !eligible.contains(*id))
        {
            return Err(SubrosaError::Rejected(
                "Wähle höchstens fünf verifizierte Kontakte mit Direktchat als Halter.",
            ));
        }
        let db = self.storage.connection();
        let tx = db.unchecked_transaction()?;
        tx.execute("UPDATE relay_settings SET enabled=?,cache_bytes=?,bucket_bits=?,changed_at=changed_at+1 WHERE id=1",
            params![enabled,u64::from(cache_mib)*1_048_576,bucket_bits])?;
        tx.execute("DELETE FROM relay_holders", [])?;
        tx.execute("DELETE FROM relay_exclusions", [])?;
        for holder in holders {
            tx.execute("INSERT INTO relay_holders VALUES(?)", [holder])?;
        }
        for account in excluded {
            tx.execute("INSERT INTO relay_exclusions VALUES(?)", [account])?;
        }
        tx.execute(
            "DELETE FROM outbound_queue WHERE queue_id IN (SELECT queue_id FROM relay_policy_outbox)
             AND (?1=0 OR EXISTS(SELECT 1 FROM contact_devices d JOIN relay_exclusions e USING(account_id)
                                   WHERE d.device_id=outbound_queue.target_device_id))",
            [enabled],
        )?;
        tx.execute(
            "DELETE FROM relay_objects WHERE seq IN (
                SELECT seq FROM (
                    SELECT seq,sum(total) OVER (PARTITION BY depositor ORDER BY seq DESC) AS bytes
                    FROM relay_objects
                ) WHERE bytes>?1
            )",
            [u64::from(cache_mib) * 1_048_576 / 20],
        )?;
        tx.execute(
            "DELETE FROM relay_objects WHERE seq IN (
                SELECT seq FROM (SELECT seq,sum(total) OVER (ORDER BY seq DESC) AS bytes FROM relay_objects)
                WHERE bytes>?1
            )", [u64::from(cache_mib)*1_048_576],
        )?;
        tx.execute(
            "DELETE FROM relay_poll WHERE holder NOT IN(SELECT account_id FROM relay_holders)",
            [],
        )?;
        tx.execute(
            "DELETE FROM relay_incoming WHERE holder NOT IN(SELECT account_id FROM relay_holders)",
            [],
        )?;
        tx.commit()?;
        self.relay_checkpoint()?;
        Ok(())
    }
}
