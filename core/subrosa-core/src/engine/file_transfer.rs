//! Dateitransfer im Direktchat, Protokoll v2.
//!
//! Angebot, Anforderungen, Dateischlüssel und Prüfsummen laufen als authentifizierte
//! MLS-Anwendungsnachrichten. Der Empfänger bestätigt die lückenlos gespeicherten Teile.
//! Der Sender hält höchstens [`WINDOW`] unbestätigte Teile in der Warteschlange.
//! Jeder gespeicherte Teil entsteht zusammen mit der zugehörigen Antwort in einer
//! `SQLCipher`-Transaktion. Wiederholte Frames erkennt `file_frame_receipts`.
//!
//! Große Dateien werden in Etappen zu je [`BATCH`] Teilen vorbereitet und exportiert.
//! Zwischen den Etappen gibt der Aufrufer die Profilsperre frei, damit Nachrichten
//! weiterlaufen.

use super::{
    Deserialize, Digest, MlsService, OutboundQueueItem, ProcessedMlsEvent, Result, Rng, Serialize,
    Sha512_256, SubrosaEngine, SubrosaError, SubrosaMlsProvider, Uuid, WireEnvelope,
    current_unix_ts, decode_wire, encode_wire, pack_jit_outbound_payload,
};
use crate::api::FileTransferDto;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{fs::File, io::Read, path::Path};
use tracing::warn;
use zeroize::Zeroizing;

/// Höchstgröße einer Datei.
pub const LIMIT: u64 = 100 * 1024 * 1024;
/// Klartextgröße eines Teils. Ein Teil passt samt MLS- und Hüllen-Overhead in 40 KiB.
pub const PART: u64 = 24 * 1024;
/// Höchstens so viele Teile sind unbestätigt unterwegs.
const WINDOW: u64 = 16;
/// Der Empfänger bestätigt nach so vielen lückenlos gespeicherten Teilen.
const ACK_EVERY: u64 = 8;
/// Teile pro Etappe beim Vorbereiten und Exportieren (1,5 MiB).
pub const BATCH: u64 = 64;

/// SHA-512/256 einer Datei oder eines Teils, bzw. ein AES-256-Schlüssel.
pub type Hash = [u8; 32];

#[derive(Serialize, Deserialize)]
struct Packet {
    id: Uuid,
    action: Action,
}

#[derive(Serialize, Deserialize)]
enum Action {
    Offer {
        name: String,
        mime: String,
        size: u64,
        hash: Hash,
        key: Hash,
    },
    /// Alle Teile unterhalb des Index liegen beim Empfänger.
    Request(u64),
    Part {
        index: u64,
        hash: Hash,
        #[serde(with = "serde_bytes")]
        sealed: Vec<u8>,
    },
    Finish,
    Decline,
    Cancel,
}

/// Ein verschlüsselter Teil, fertig zum Speichern.
#[derive(Debug)]
pub struct SealedPart {
    index: u64,
    digest: Hash,
    sealed: Vec<u8>,
}

/// Gespeicherter Zustand einer Übertragung.
struct Transfer {
    outgoing: bool,
    state: String,
    size: u64,
    next: u64,
    acked: u64,
    key: Option<Zeroizing<Vec<u8>>>,
}

impl Transfer {
    fn key(&self) -> Result<Zeroizing<Hash>> {
        let bytes = self.key.as_ref().ok_or_else(invalid)?;
        Ok(Zeroizing::new(
            bytes.as_slice().try_into().map_err(|_| invalid())?,
        ))
    }
}

fn invalid() -> SubrosaError {
    SubrosaError::Serialization("invalid file transfer")
}

/// Anzahl der Teile; auch eine leere Datei hat einen (leeren) Teil.
#[must_use]
pub fn part_count(size: u64) -> u64 {
    size.div_ceil(PART).max(1)
}

fn length(size: u64, index: u64) -> Result<usize> {
    if size > LIMIT || index >= part_count(size) {
        return Err(invalid());
    }
    usize::try_from((size - index * PART).min(PART)).map_err(|_| invalid())
}

fn crypt(
    encrypt: bool,
    key: &Hash,
    id: Uuid,
    index: u64,
    size: u64,
    input: &[u8],
) -> Result<Vec<u8>> {
    let len = length(size, index)?;
    if input.len() != len + if encrypt { 0 } else { 16 } {
        return Err(invalid());
    }
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&index.to_be_bytes());
    let mut aad = id.as_bytes().to_vec();
    aad.extend(size.to_be_bytes());
    aad.extend(index.to_be_bytes());
    let payload = Payload {
        msg: input,
        aad: &aad,
    };
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::from(nonce);
    if encrypt {
        cipher.encrypt(&nonce, payload)
    } else {
        cipher.decrypt(&nonce, payload)
    }
    .map_err(|_| invalid())
}

/// Entschlüsselt einen gespeicherten Teil.
///
/// # Errors
/// Meldet manipulierte oder falsch zugeordnete Teile.
pub fn open_part(
    key: &Hash,
    id: Uuid,
    index: u64,
    size: u64,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(crypt(false, key, id, index, size, sealed)?))
}

/// Liest bis zu [`BATCH`] Teile ab `first` und verschlüsselt sie, ohne Datenbankzugriff.
/// Am Dateiende prüft die Funktion, dass die Datei nicht gewachsen ist.
///
/// # Errors
/// Meldet Lesefehler und eine während des Lesens veränderte Datei.
pub fn seal_parts(
    file: &mut File,
    key: &Hash,
    id: Uuid,
    size: u64,
    first: u64,
    full: &mut Sha512_256,
) -> Result<Vec<SealedPart>> {
    let total = part_count(size);
    let end = first.saturating_add(BATCH).min(total);
    let mut parts = Vec::new();
    for index in first..end {
        let mut plain = Zeroizing::new(vec![0; length(size, index)?]);
        file.read_exact(&mut plain).map_err(|_| changed_file())?;
        full.update(&*plain);
        parts.push(SealedPart {
            index,
            digest: Sha512_256::digest(&*plain).into(),
            sealed: crypt(true, key, id, index, size, &plain)?,
        });
    }
    if end == total && file.read(&mut [0])? != 0 {
        return Err(changed_file());
    }
    Ok(parts)
}

const fn changed_file() -> SubrosaError {
    SubrosaError::FileTransfer("Die Datei wurde während der Vorbereitung verändert.")
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !matches!(name, "." | "..")
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

fn valid_mime(mime: &str) -> bool {
    mime.len() <= 127
        && mime.contains('/')
        && mime
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/.+-_".contains(&b))
}

fn check_space(db: &Connection, bytes: u64) -> Result<()> {
    let path = db.path().ok_or_else(invalid)?;
    if fs2::available_space(Path::new(path).parent().ok_or_else(invalid)?)?
        < bytes.saturating_mul(2).saturating_add(1024 * 1024)
    {
        return Err(SubrosaError::FileTransfer("Zu wenig freier Speicherplatz."));
    }
    Ok(())
}

impl SubrosaEngine {
    fn file_peer(&self, chat: &str) -> Result<String> {
        let conv = self.storage.get_conversation(chat)?.ok_or_else(invalid)?;
        let members = self.storage.list_active_members(chat)?;
        if conv.ui_kind != "direct"
            || conv.state != "active"
            || members.len() != 2
            || !members
                .iter()
                .any(|m| m.device_id == self.local_device.device_id)
        {
            return Err(invalid());
        }
        let peer = members
            .into_iter()
            .find(|m| m.device_id != self.local_device.device_id)
            .ok_or_else(invalid)?;
        if self
            .storage
            .get_contact_device(&peer.device_id)?
            .is_none_or(|d| d.status != "active")
        {
            return Err(invalid());
        }
        Ok(peer.device_id)
    }

    fn transfer(
        &self,
        id: &str,
        filter: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Option<Transfer>> {
        let mut all: Vec<&dyn rusqlite::ToSql> = vec![&id];
        all.extend_from_slice(args);
        Ok(self
            .storage
            .connection()
            .query_row(
                &format!(
                    "SELECT outgoing,state,size,next_part,acked_part,file_key
                     FROM file_transfers WHERE id=?1 {filter}"
                ),
                all.as_slice(),
                |r| {
                    Ok(Transfer {
                        outgoing: r.get(0)?,
                        state: r.get(1)?,
                        size: r.get(2)?,
                        next: r.get(3)?,
                        acked: r.get(4)?,
                        key: r.get::<_, Option<Vec<u8>>>(5)?.map(Zeroizing::new),
                    })
                },
            )
            .optional()?)
    }

    /// Verschlüsselt alle Pakete mit einem einzigen Laden der MLS-Gruppe und reiht sie ein.
    fn send_file_packets(&self, chat: &str, id: Uuid, actions: Vec<Action>) -> Result<()> {
        if actions.is_empty() {
            return Ok(());
        }
        let peer = self.file_peer(chat)?;
        let conv = self.storage.get_conversation(chat)?.ok_or_else(invalid)?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let mut group = MlsService::load_group(&provider, &conv.mls_group_id)?;
        let signer = Self::load_own_mls_signer(&provider, &group)?;
        let now = current_unix_ts();
        for action in actions {
            let payload = Zeroizing::new(encode_wire(&Packet { id, action })?);
            let ciphertext =
                MlsService::encrypt_application_message(&provider, &mut group, &signer, &payload)?;
            let wire = encode_wire(&WireEnvelope::FileV1 {
                conversation_id: chat.into(),
                ciphertext,
            })?;
            if wire.len() + crate::crypto::ENVELOPE_OVERHEAD_LEN + 4 > 40 * 1024 {
                return Err(SubrosaError::Padding("oversize file frame"));
            }
            let queue_id = Uuid::new_v4().to_string();
            self.storage.enqueue_outbound(&OutboundQueueItem {
                queue_id: queue_id.clone(),
                conversation_id: chat.into(),
                target_device_id: peer.clone(),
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
            self.storage.connection().execute(
                "INSERT INTO file_queue VALUES(?,?)",
                params![queue_id, id.to_string()],
            )?;
        }
        Ok(())
    }

    /// Verwirft noch nicht verschickte Frames einer Übertragung.
    fn drop_queued(&self, ident: &str) -> Result<()> {
        self.storage.connection().execute(
            "DELETE FROM outbound_queue WHERE state='pending'
             AND queue_id IN (SELECT queue_id FROM file_queue WHERE transfer=?)",
            [ident],
        )?;
        Ok(())
    }

    /// Legt eine Übertragung im Zustand `preparing` an und liefert ID und Dateischlüssel.
    ///
    /// # Errors
    /// Meldet ungeeignete Chats, Dateinamen, Größen und zu wenig Speicherplatz.
    pub(crate) fn begin_file_offer(
        &self,
        chat: &str,
        name: &str,
        mime: &str,
        size: u64,
    ) -> Result<(Uuid, Zeroizing<Hash>)> {
        let peer = self.file_peer(chat)?;
        if !valid_name(name) {
            return Err(SubrosaError::FileTransfer(
                "Dieser Dateiname wird nicht unterstützt.",
            ));
        }
        if size > LIMIT {
            return Err(SubrosaError::FileTransfer(
                "Die Datei darf höchstens 100 MiB groß sein.",
            ));
        }
        let mime = if valid_mime(mime) {
            mime
        } else {
            "application/octet-stream"
        };
        let db = self.storage.connection();
        check_space(db, size)?;
        let id = Uuid::new_v4();
        let mut key = Zeroizing::new([0; 32]);
        rand::rng().fill_bytes(key.as_mut());
        db.execute(
            "INSERT INTO file_transfers(id,chat,peer,outgoing,name,mime,size,digest,file_key,state,created_at)
             VALUES(?,?,?,1,?,?,?,X'',?,'preparing',?)",
            params![id.to_string(), chat, peer, name, mime, size, key.as_slice(), current_unix_ts()],
        )?;
        Ok((id, key))
    }

    /// Speichert eine Etappe vorbereiteter Teile.
    ///
    /// # Errors
    /// Meldet eine abgebrochene Vorbereitung oder eine Lücke.
    pub(crate) fn store_file_parts(&self, id: Uuid, parts: &[SealedPart]) -> Result<()> {
        let ident = id.to_string();
        let tx = self.storage.connection().unchecked_transaction()?;
        let t = self
            .transfer(&ident, "AND outgoing=1 AND state='preparing'", &[])?
            .ok_or(SubrosaError::FileTransfer("Die Übertragung wurde abgebrochen."))?;
        let mut next = t.next;
        for part in parts {
            if part.index != next {
                return Err(invalid());
            }
            tx.execute(
                "INSERT INTO file_parts VALUES(?,?,?,?)",
                params![ident, part.index, part.digest, part.sealed],
            )?;
            next += 1;
        }
        tx.execute(
            "UPDATE file_transfers SET next_part=? WHERE id=?",
            params![next, ident],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Schließt die Vorbereitung ab und schickt das Angebot.
    ///
    /// # Errors
    /// Meldet eine unvollständige oder abgebrochene Vorbereitung.
    pub(crate) fn publish_file_offer(&self, id: Uuid, hash: Hash) -> Result<()> {
        let ident = id.to_string();
        let db = self.storage.connection();
        let tx = db.unchecked_transaction()?;
        let (chat, name, mime): (String, String, String) = tx
            .query_row(
                "SELECT chat,name,mime FROM file_transfers WHERE id=? AND outgoing=1 AND state='preparing'",
                [&ident],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or(SubrosaError::FileTransfer("Die Übertragung wurde abgebrochen."))?;
        let t = self.transfer(&ident, "", &[])?.ok_or_else(invalid)?;
        if t.next != part_count(t.size) {
            return Err(invalid());
        }
        tx.execute(
            "UPDATE file_transfers SET digest=?, state='offered', next_part=0 WHERE id=?",
            params![hash, ident],
        )?;
        self.send_file_packets(
            &chat,
            id,
            vec![Action::Offer {
                name,
                mime,
                size: t.size,
                hash,
                key: *t.key()?,
            }],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Verwirft eine nicht abgeschlossene Vorbereitung.
    ///
    /// # Errors
    /// Meldet Datenbankfehler.
    pub(crate) fn discard_file_offer(&self, id: Uuid) -> Result<()> {
        self.storage.connection().execute(
            "DELETE FROM file_transfers WHERE id=? AND state='preparing'",
            [id.to_string()],
        )?;
        Ok(())
    }

    /// Nimmt ein Angebot an oder lehnt es ab.
    ///
    /// # Errors
    /// Das Angebot muss noch offen sein.
    pub(crate) fn answer_file(&self, id: Uuid, accept: bool) -> Result<()> {
        let db = self.storage.connection();
        let tx = db.unchecked_transaction()?;
        let (chat, size, peer): (String, u64, String) = tx
            .query_row(
                "SELECT chat,size,peer FROM file_transfers WHERE id=? AND outgoing=0 AND state='offered'",
                [id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or(SubrosaError::FileTransfer("Das Angebot ist nicht mehr offen."))?;
        if self.file_peer(&chat)? != peer {
            return Err(invalid());
        }
        if accept {
            check_space(db, size)?;
            tx.execute(
                "UPDATE file_transfers SET state='active' WHERE id=?",
                [id.to_string()],
            )?;
        } else {
            tx.execute(
                "UPDATE file_transfers SET state='declined', file_key=NULL WHERE id=?",
                [id.to_string()],
            )?;
        }
        self.send_file_packets(
            &chat,
            id,
            vec![if accept {
                Action::Request(0)
            } else {
                Action::Decline
            }],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Bricht eine laufende Übertragung ab und entfernt sie samt Daten aus dem Profil.
    ///
    /// # Errors
    /// Meldet Datenbankfehler.
    pub(crate) fn remove_file(&self, id: Uuid) -> Result<()> {
        let ident = id.to_string();
        let db = self.storage.connection();
        let Some((chat, outgoing, state)): Option<(String, bool, String)> = db
            .query_row(
                "SELECT chat,outgoing,state FROM file_transfers WHERE id=?",
                [&ident],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
        else {
            return Ok(());
        };
        let tx = db.unchecked_transaction()?;
        self.drop_queued(&ident)?;
        let notice = match state.as_str() {
            "offered" if !outgoing => Some(Action::Decline),
            "offered" | "active" => Some(Action::Cancel),
            _ => None,
        };
        if let Some(action) = notice
            && let Err(err) = self.send_file_packets(&chat, id, vec![action])
        {
            // Ohne aktiven Chat lässt sich die Gegenseite nicht mehr erreichen.
            warn!(error = %err, "file cancel notice not queued");
        }
        tx.execute("DELETE FROM file_transfers WHERE id=?", [&ident])?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn receive_file_frame(
        &self,
        chat: &str,
        ciphertext: &[u8],
        digest: &[u8],
    ) -> Result<()> {
        let peer = self.file_peer(chat)?;
        let db = self.storage.connection();
        let tx = db.unchecked_transaction()?;
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM file_frame_receipts WHERE digest=?)",
            [digest],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(());
        }
        let conv = self.storage.get_conversation(chat)?.ok_or_else(invalid)?;
        let provider = SubrosaMlsProvider::new(db)?;
        let mut group = MlsService::load_group(&provider, &conv.mls_group_id)?;
        let ProcessedMlsEvent::ApplicationMessage {
            plaintext,
            sender_identity,
            ..
        } = MlsService::process_incoming(&provider, &mut group, ciphertext, &|_| false)?
        else {
            return Err(invalid());
        };
        if sender_identity != peer.as_bytes() {
            return Err(invalid());
        }
        let packet: Packet = decode_wire(&Zeroizing::new(plaintext))?;
        self.apply_file_packet(chat, &peer, packet.id, packet.action)?;
        tx.execute(
            "INSERT INTO file_frame_receipts VALUES(?,?)",
            params![digest, packet.id.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Wendet ein Paket an. Pakete zu gelöschten oder bereits beendeten Übertragungen
    /// werden still angenommen, damit der Sender sie nicht endlos wiederholt.
    fn apply_file_packet(&self, chat: &str, peer: &str, id: Uuid, action: Action) -> Result<()> {
        let ident = id.to_string();
        let found = self.transfer(&ident, "AND chat=?2 AND peer=?3", &[&chat, &peer])?;
        match (action, found) {
            (
                Action::Offer {
                    name,
                    mime,
                    size,
                    hash,
                    key,
                },
                None,
            ) => {
                if size > LIMIT || !valid_name(&name) || !valid_mime(&mime) {
                    return Err(invalid());
                }
                self.storage.connection().execute(
                    "INSERT INTO file_transfers(id,chat,peer,outgoing,name,mime,size,digest,file_key,state,created_at)
                     VALUES(?,?,?,0,?,?,?,?,?,'offered',?)",
                    params![ident, chat, peer, name, mime, size, hash, key, current_unix_ts()],
                )?;
                Ok(())
            }
            (Action::Request(acked), Some(t)) if t.outgoing => {
                self.on_file_request(chat, id, &t, acked)
            }
            (
                Action::Part {
                    index,
                    hash,
                    sealed,
                },
                Some(t),
            ) if !t.outgoing => self.on_file_part(chat, id, &t, index, hash, &sealed),
            (Action::Finish, Some(t))
                if t.outgoing && t.state == "active" && t.next == part_count(t.size) =>
            {
                self.end_transfer(&ident, "complete", part_count(t.size))
            }
            (Action::Decline, Some(t)) if t.outgoing && t.state == "offered" => {
                self.end_transfer(&ident, "declined", 0)
            }
            (Action::Cancel, Some(t)) if matches!(t.state.as_str(), "offered" | "active") => {
                self.end_transfer(&ident, "canceled", t.acked)
            }
            _ => Ok(()),
        }
    }

    fn end_transfer(&self, ident: &str, state: &str, acked: u64) -> Result<()> {
        if state != "complete" {
            self.drop_queued(ident)?;
        }
        let db = self.storage.connection();
        db.execute(
            "UPDATE file_transfers SET state=?, acked_part=?, file_key=NULL WHERE id=?",
            params![state, acked, ident],
        )?;
        db.execute("DELETE FROM file_parts WHERE transfer=?", [ident])?;
        Ok(())
    }

    /// Sender: Der Empfänger hat alle Teile unter `acked`. Schickt das Fenster weiter.
    fn on_file_request(&self, chat: &str, id: Uuid, t: &Transfer, acked: u64) -> Result<()> {
        let total = part_count(t.size);
        let fresh = match t.state.as_str() {
            "offered" => acked == 0,
            "active" => acked <= t.next && acked >= t.acked,
            _ => false,
        };
        if !fresh || acked > total {
            return Ok(());
        }
        let from = t.next.max(acked);
        let to = acked.saturating_add(WINDOW).min(total);
        let ident = id.to_string();
        let db = self.storage.connection();
        let mut actions = Vec::new();
        {
            let mut stmt = db.prepare_cached(
                "SELECT part,digest,sealed FROM file_parts WHERE transfer=? AND part>=? AND part<? ORDER BY part",
            )?;
            let rows = stmt.query_map(params![ident, from, to], |r| {
                Ok(Action::Part {
                    index: r.get(0)?,
                    hash: r.get(1)?,
                    sealed: r.get(2)?,
                })
            })?;
            for row in rows {
                actions.push(row?);
            }
        }
        if u64::try_from(actions.len()).map_err(|_| invalid())? != to.saturating_sub(from) {
            return Err(invalid());
        }
        db.execute(
            "UPDATE file_transfers SET state='active', next_part=?, acked_part=? WHERE id=?",
            params![t.next.max(to), acked, ident],
        )?;
        self.send_file_packets(chat, id, actions)
    }

    /// Empfänger: Prüft und speichert einen Teil, bestätigt lückenlose Fortschritte.
    fn on_file_part(
        &self,
        chat: &str,
        id: Uuid,
        t: &Transfer,
        index: u64,
        hash: Hash,
        sealed: &[u8],
    ) -> Result<()> {
        let total = part_count(t.size);
        if t.state != "active" || index < t.next {
            return Ok(());
        }
        if index >= total || index >= t.next.saturating_add(2 * WINDOW) {
            return Err(invalid());
        }
        let key = t.key()?;
        let plain = open_part(&key, id, index, t.size, sealed)?;
        if Hash::from(Sha512_256::digest(&*plain)) != hash {
            return Err(invalid());
        }
        let ident = id.to_string();
        let db = self.storage.connection();
        db.execute(
            "INSERT OR IGNORE INTO file_parts VALUES(?,?,?,?)",
            params![ident, index, hash, sealed],
        )?;
        let mut next = t.next;
        while next < total
            && db.query_row(
                "SELECT EXISTS(SELECT 1 FROM file_parts WHERE transfer=? AND part=?)",
                params![ident, next],
                |r| r.get::<_, bool>(0),
            )?
        {
            next += 1;
        }
        if next == t.next {
            return Ok(());
        }
        let complete = next == total;
        db.execute(
            "UPDATE file_transfers SET next_part=?, acked_part=?, state=? WHERE id=?",
            params![next, next, if complete { "complete" } else { "active" }, ident],
        )?;
        if complete {
            self.send_file_packets(chat, id, vec![Action::Finish])
        } else if next / ACK_EVERY != t.next / ACK_EVERY {
            self.send_file_packets(chat, id, vec![Action::Request(next)])
        } else {
            Ok(())
        }
    }

    /// Größe, Schlüssel und Prüfsumme einer vollständig empfangenen Datei.
    ///
    /// # Errors
    /// Die Übertragung muss vollständig sein.
    pub(crate) fn file_export_info(&self, id: Uuid) -> Result<(u64, Zeroizing<Hash>, Hash)> {
        self.storage
            .connection()
            .query_row(
                "SELECT size,file_key,digest FROM file_transfers WHERE id=? AND outgoing=0 AND state='complete'",
                [id.to_string()],
                |r| {
                    Ok((
                        r.get(0)?,
                        Zeroizing::new(r.get::<_, Hash>(1)?),
                        r.get(2)?,
                    ))
                },
            )
            .optional()?
            .ok_or(SubrosaError::FileTransfer("Die Datei ist noch nicht vollständig."))
    }

    /// Liest bis zu [`BATCH`] gespeicherte Teile ab `first`.
    ///
    /// # Errors
    /// Meldet Datenbankfehler.
    pub(crate) fn sealed_file_parts(&self, id: Uuid, first: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut stmt = self.storage.connection().prepare_cached(
            "SELECT part,sealed FROM file_parts WHERE transfer=? AND part>=? ORDER BY part LIMIT ?",
        )?;
        let rows = stmt.query_map(params![id.to_string(), first, BATCH], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn files_in_chat(&self, chat: &str) -> Result<Vec<FileTransferDto>> {
        let db = self.storage.connection();
        let mut stmt = db.prepare(
            "SELECT id,name,mime,size,outgoing,state,
                    CASE state WHEN 'preparing' THEN next_part ELSE acked_part END
             FROM file_transfers WHERE chat=? ORDER BY rowid DESC",
        )?;
        let rows = stmt.query_map(params![chat], |r| {
            let state: String = r.get(5)?;
            let size: u64 = r.get(3)?;
            let parts: u64 = r.get(6)?;
            Ok(FileTransferDto {
                id: r.get(0)?,
                name: r.get(1)?,
                mime: r.get(2)?,
                size,
                outgoing: r.get(4)?,
                confirmed: if state == "complete" {
                    size
                } else {
                    size.min(parts.saturating_mul(PART))
                },
                state,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

/// Vollständige, synchrone Abläufe für Tests. Die App nutzt die Etappen in `api.rs`.
#[cfg(test)]
impl SubrosaEngine {
    pub(crate) fn offer_file(&self, chat: &str, path: &Path, mime: &str) -> Result<Uuid> {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(invalid)?;
        let (id, key) = self.begin_file_offer(chat, name, mime, size)?;
        let mut full = Sha512_256::new();
        let mut first = 0;
        while first < part_count(size) {
            let parts = seal_parts(&mut file, &key, id, size, first, &mut full)?;
            first += u64::try_from(parts.len()).map_err(|_| invalid())?;
            self.store_file_parts(id, &parts)?;
        }
        self.publish_file_offer(id, full.finalize().into())?;
        Ok(id)
    }

    pub(crate) fn export_file(&self, id: Uuid) -> Result<Vec<u8>> {
        let (size, key, hash) = self.file_export_info(id)?;
        let mut out = Vec::new();
        let mut full = Sha512_256::new();
        let mut next = 0;
        while next < part_count(size) {
            let parts = self.sealed_file_parts(id, next)?;
            if parts.is_empty() {
                return Err(invalid());
            }
            for (index, sealed) in parts {
                if index != next {
                    return Err(invalid());
                }
                let plain = open_part(&key, id, index, size, &sealed)?;
                full.update(&*plain);
                out.extend_from_slice(&plain);
                next += 1;
            }
        }
        if Hash::from(full.finalize()) != hash {
            return Err(invalid());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_and_integrity_boundaries() -> Result<()> {
        assert!(length(LIMIT, part_count(LIMIT) - 1).is_ok());
        assert!(length(LIMIT + 1, 0).is_err());
        assert!(length(1, u64::MAX).is_err());
        let id = Uuid::new_v4();
        let key = [42; 32];
        let mut sealed = crypt(true, &key, id, 0, 3, b"abc")?;
        assert!(crypt(false, &key, Uuid::new_v4(), 0, 3, &sealed).is_err());
        assert!(crypt(false, &key, id, 0, 4, &sealed).is_err());
        sealed[0] ^= 1;
        assert!(crypt(false, &key, id, 0, 3, &sealed).is_err());
        assert_eq!(crypt(true, &key, id, 0, 0, b"")?.len(), 16);
        Ok(())
    }

    #[test]
    fn names_with_paths_or_direction_overrides_are_rejected() {
        assert!(valid_name("Bericht 2026.pdf"));
        for bad in ["", ".", "..", "a/b", "a\\b", "C:x", "x\u{202e}fdp.exe", "a\nb"] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }
}
