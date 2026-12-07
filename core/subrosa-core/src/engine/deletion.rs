//! Löschen für alle Teilnehmer.
//!
//! Eine Löschanweisung ist eine MLS-Anwendungsnachricht. Im Chat zu zweit darf jedes
//! Mitglied jede Nachricht und den ganzen Verlauf löschen, in Gruppen nur die eigenen
//! Nachrichten. Noch nicht verschickte Kopien werden aus der Warteschlange entfernt.
//! Gelöscht wird spurlos: `secure_delete` überschreibt freie Seiten, danach wird das WAL
//! zurückgeschrieben und geleert. Trifft die Anweisung vor der Nachricht ein, verwirft ein
//! Grabstein die Nachricht bei ihrer Ankunft.

use super::{
    BTreeSet, Deserialize, InboundAction, MlsService, OutboundQueueItem, ProcessedMlsEvent,
    Result, Serialize, SubrosaEngine, SubrosaError, SubrosaMlsProvider, Uuid, WireEnvelope,
    current_unix_ts, decode_wire, encode_wire, pack_jit_outbound_payload,
};
use rusqlite::{OptionalExtension, params};

/// Grabsteine verfallen nach 30 Tagen.
pub const TOMBSTONE_TTL_SECS: i64 = 30 * 24 * 60 * 60;
/// Höchstzahl Nachrichten pro Löschanweisung; hält den Frame in der 40-KiB-Klasse.
const MAX_IDS: usize = 200;

#[derive(Serialize, Deserialize)]
struct DeletePayload {
    message_ids: Vec<String>,
    clear_chat: bool,
    #[serde(default)]
    clear_through: Option<i64>,
}

impl SubrosaEngine {
    fn is_direct_chat(&self, chat: &str) -> Result<bool> {
        let conv = self
            .storage
            .get_conversation(chat)?
            .ok_or(SubrosaError::Rejected("Unbekannter Chat."))?;
        Ok(conv.ui_kind == "direct")
    }

    /// Entfernt Nachrichten und verwirft weitere Kopien aus der Warteschlange.
    fn erase_messages(&self, chat: &str, ids: &[String]) -> Result<usize> {
        let db = self.storage.connection();
        let mut removed = 0;
        for id in ids {
            db.execute(
                "DELETE FROM outbound_queue WHERE related_message_id IN
                 (SELECT message_id FROM messages WHERE message_id=?1 AND conversation_id=?2)",
                params![id, chat],
            )?;
            removed += db.execute(
                "DELETE FROM messages WHERE conversation_id=? AND message_id=?",
                params![chat, id],
            )?;
        }
        Ok(removed)
    }

    pub(super) fn cleared_through(&self, chat: &str) -> Result<Option<i64>> {
        Ok(self.storage.connection().query_row(
            "SELECT cleared_through FROM conversations WHERE conversation_id=?",
            [chat], |row| row.get(0),
        )?)
    }

    fn clear_through(&self, chat: &str, cutoff: i64) -> Result<usize> {
        let db = self.storage.connection();
        db.execute(
            "UPDATE conversations SET cleared_through=MAX(COALESCE(cleared_through,0),?2)
             WHERE conversation_id=?1", params![chat,cutoff],
        )?;
        db.execute(
            "DELETE FROM outbound_queue WHERE related_message_id IN
             (SELECT message_id FROM messages WHERE conversation_id=?1 AND created_at<=?2)",
             params![chat,cutoff],
        )?;
        let removed = db.execute(
            "DELETE FROM messages WHERE conversation_id=?1 AND created_at<=?2",
            params![chat,cutoff],
        )?;
        db.execute(
            "DELETE FROM file_transfers WHERE chat=?1 AND created_at<=?2",
            params![chat,cutoff],
        )?;
        Ok(removed)
    }

    /// Schreibt das WAL zurück und leert es, damit gelöschte Seiten nicht dort überleben.
    fn checkpoint_after_delete(&self) {
        let result = self
            .storage
            .connection()
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        if let Err(err) = result {
            tracing::warn!(error = %err, "wal checkpoint after delete failed");
        }
    }

    /// Löscht Nachrichten nur auf diesem Gerät.
    ///
    /// # Errors
    /// Meldet Datenbankfehler.
    pub fn delete_messages_locally(&self, chat: &str, ids: &[String]) -> Result<usize> {
        let removed = {
            let tx = self.storage.connection().unchecked_transaction()?;
            let mut removed = 0;
            for id in ids {
                removed += tx.execute(
                    "DELETE FROM messages WHERE conversation_id = ?1 AND message_id = ?2",
                    params![chat, id],
                )?;
            }
            tx.commit()?;
            removed
        };
        self.checkpoint_after_delete();
        Ok(removed)
    }

    /// Löscht Nachrichten oder, mit `clear`, den ganzen Verlauf bei allen Teilnehmern.
    ///
    /// # Errors
    /// In Gruppen nur eigene Nachrichten; den Verlauf leeren nur im Chat zu zweit.
    pub fn delete_for_everyone(&self, chat: &str, ids: &[String], clear: bool) -> Result<usize> {
        let direct = self.is_direct_chat(chat)?;
        if clear && !direct {
            return Err(SubrosaError::Rejected(
                "Den Verlauf für alle leeren geht nur im Chat zu zweit.",
            ));
        }
        if ids.len() > MAX_IDS {
            return Err(SubrosaError::Rejected(
                "Bitte höchstens 200 Nachrichten auf einmal löschen.",
            ));
        }
        if !direct {
            for id in ids {
                let own = self
                    .storage
                    .get_message(id)?
                    .is_none_or(|m| m.sender_device_id == self.local_device.device_id);
                if !own {
                    return Err(SubrosaError::Rejected(
                        "In Gruppen lassen sich nur eigene Nachrichten für alle löschen.",
                    ));
                }
            }
        }
        let removed = {
            let tx = self.storage.connection().unchecked_transaction()?;
            let cutoff = if clear {
                let now = current_unix_ts();
                let newest: Option<i64> = tx.query_row(
                    "SELECT max(created_at) FROM messages WHERE conversation_id=?",
                    [chat], |row| row.get(0),
                )?;
                Some(now.max(newest.unwrap_or(now).min(now + 300)))
            } else {
                None
            };
            let removed = match cutoff {
                Some(cutoff) => self.clear_through(chat, cutoff)?,
                None => self.erase_messages(chat, ids)?,
            };
            self.send_delete(
                chat,
                &DeletePayload {
                    message_ids: if clear { Vec::new() } else { ids.to_vec() },
                    clear_chat: clear,
                    clear_through: cutoff,
                },
            )?;
            tx.commit()?;
            removed
        };
        self.checkpoint_after_delete();
        Ok(removed)
    }

    fn send_delete(&self, chat: &str, payload: &DeletePayload) -> Result<()> {
        let conv = self.storage.get_conversation(chat)?.ok_or(SubrosaError::Rejected("Unbekannter Chat."))?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let mut group = MlsService::load_group(&provider, &conv.mls_group_id)?;
        let signer = Self::load_own_mls_signer(&provider, &group)?;
        let ciphertext = MlsService::encrypt_application_message(
            &provider,
            &mut group,
            &signer,
            &encode_wire(payload)?,
        )?;
        let wire = encode_wire(&WireEnvelope::MessageDelete {
            conversation_id: chat.to_owned(),
            ciphertext,
        })?;
        let targets: BTreeSet<String> = self
            .storage
            .list_active_members(chat)?
            .into_iter()
            .map(|m| m.device_id)
            .filter(|d| *d != self.local_device.device_id)
            .collect();
        let now = current_unix_ts();
        for device in targets {
            if self
                .storage
                .get_contact_device(&device)?
                .is_none_or(|d| d.status != "active")
            {
                continue;
            }
            self.storage.enqueue_outbound(&OutboundQueueItem {
                queue_id: format!("q-{}", Uuid::new_v4()),
                conversation_id: chat.to_owned(),
                target_device_id: device,
                related_message_id: None,
                envelope_kind: "application".into(),
                padded_payload: pack_jit_outbound_payload(&wire)?,
                state: "pending".into(),
                attempt_count: 0,
                next_retry_at: now,
                last_error_code: None,
                created_at: now,
                updated_at: now,
            })?;
        }
        Ok(())
    }

    pub(super) fn handle_inbound_delete(
        &self,
        provider: &SubrosaMlsProvider<'_>,
        chat: &str,
        ciphertext: &[u8],
        digest: &[u8],
    ) -> Result<InboundAction> {
        let conv = self
            .storage
            .get_conversation(chat)?
            .ok_or_else(|| SubrosaError::Storage("unknown conversation".into()))?;
        let tx = self.storage.connection().unchecked_transaction()?;
        let mut group = MlsService::load_group(provider, &conv.mls_group_id)?;
        let ProcessedMlsEvent::ApplicationMessage {
            plaintext,
            sender_identity,
            ..
        } = MlsService::process_incoming(provider, &mut group, ciphertext, &|_| false)?
        else {
            return Err(SubrosaError::Mls("expected delete application message".into()));
        };
        let requester = String::from_utf8(sender_identity)
            .map_err(|_| SubrosaError::Serialization("invalid delete sender"))?;
        if !self
            .storage
            .list_active_members(chat)?
            .iter()
            .any(|m| m.device_id == requester)
        {
            return Err(SubrosaError::Mls("delete from non-member".into()));
        }
        let payload: DeletePayload = decode_wire(&plaintext)?;
        if payload.message_ids.len() > MAX_IDS {
            return Err(SubrosaError::Serialization("too many deleted messages"));
        }
        let direct = conv.ui_kind == "direct";
        {
            if payload.clear_chat {
                if direct {
                    let now = current_unix_ts();
                    let cutoff = payload.clear_through.unwrap_or(now);
                    if cutoff <= 0 || cutoff > now + 300 {
                        return Err(SubrosaError::Serialization("invalid clear timestamp"));
                    }
                    self.clear_through(chat, cutoff)?;
                }
            } else {
                let now = current_unix_ts();
                for id in &payload.message_ids {
                    match self.storage.get_message(id)? {
                        Some(m) if m.conversation_id == chat
                            && (direct || m.sender_device_id == requester) =>
                        {
                            self.erase_messages(chat, std::slice::from_ref(id))?;
                        }
                        Some(_) => {}
                        None => {
                            tx.execute(
                                "INSERT OR IGNORE INTO message_tombstones VALUES (?1, ?2, ?3, ?4)",
                                params![id, chat, requester, now],
                            )?;
                        }
                    }
                }
            }
        }
        self.relay_record(digest, current_unix_ts())?;
        tx.commit()?;
        self.checkpoint_after_delete();
        Ok(InboundAction::MessagesDeleted(chat.to_owned()))
    }

    /// Prüft, ob eine eintreffende Nachricht schon gelöscht wurde, und verbraucht den Grabstein.
    pub(super) fn consume_tombstone(
        &self,
        chat: &str,
        message_id: &str,
        sender_device_id: &str,
    ) -> Result<bool> {
        let db = self.storage.connection();
        let Some(requester): Option<String> = db
            .query_row(
                "SELECT requester FROM message_tombstones WHERE message_id = ?1 AND conversation_id = ?2",
                params![message_id, chat],
                |r| r.get(0),
            )
            .optional()?
        else {
            return Ok(false);
        };
        Ok(self.is_direct_chat(chat)? || requester == sender_device_id)
    }
}
