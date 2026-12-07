//! Encrypted `SQLCipher` storage and unified `openmls_sqlite_storage` persistence.
//!
//! Opens a single `SQLCipher` connection (`PRAGMA key`, `PRAGMA cipher_page_size = 4096`,
//! `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`, `PRAGMA secure_delete = ON`)
//! shared by both Subrosa's group-first application tables and `OpenMLS`'s storage provider.

use std::{fmt, path::Path};

use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use rusqlite::{Connection, OptionalExtension, params};
use secrecy::{ExposeSecret, SecretBox};
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroize;

use crate::{
    error::{Result, SubrosaError},
    keystore::KeyStoreBackend,
};

const INITIAL_SCHEMA_SQL: &str = include_str!("../migrations/0001_initial.sql");
const MIGRATION_0002_SQL: &str = include_str!("../migrations/0002_identity_cert_and_backup.sql");
const MIGRATION_0003_SQL: &str = include_str!("../migrations/0003_contact_device_cert.sql");
const MIGRATION_0004_SQL: &str = include_str!("../migrations/0004_message_receipts.sql");

const MIGRATION_0005_SQL: &str = include_str!("../migrations/0005_delivery_and_invite_status.sql");
const MIGRATION_0006_SQL: &str = include_str!("../migrations/0006_device_mls_signature_key.sql");

/// Serde JSON codec for `openmls_sqlite_storage`.
#[derive(Debug, Default)]
pub struct JsonCodec {}

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: Serialize>(value: &T) -> std::result::Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: DeserializeOwned>(slice: &[u8]) -> std::result::Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// Persisted local account record (two-tier root identity + optional portable onion seed).
#[derive(Clone, PartialEq, Eq)]
pub struct LocalAccountRecord {
    /// Unique account identifier.
    pub account_id: String,
    /// User-chosen local display name (pseudonym, never exposed in plaintext).
    pub display_name: String,
    /// Root Ed25519 signing public key (long-lived trust anchor).
    pub root_signing_pubkey: Vec<u8>,
    /// AEAD-wrapped 32-byte Ed25519 Root-Identity-Seed.
    pub wrapped_root_seed: Option<Vec<u8>>,
    /// Monotonic sequence number of the latest signed `DeviceCert`.
    pub root_cert_sequence: u64,
    /// AEAD-wrapped 32-byte v3 Onion Service identity seed (for backup restore).
    pub wrapped_onion_seed: Option<Vec<u8>>,
    /// Unix timestamp (seconds).
    pub created_at: i64,
}

impl fmt::Debug for LocalAccountRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalAccountRecord")
            .field("account_id", &self.account_id)
            .field("display_name", &self.display_name)
            .field("root_cert_sequence", &self.root_cert_sequence)
            .field(
                "has_wrapped_root_seed",
                &self.wrapped_root_seed.as_ref().is_some(),
            )
            .field(
                "has_wrapped_onion_seed",
                &self.wrapped_onion_seed.as_ref().is_some(),
            )
            .finish_non_exhaustive()
    }
}

/// Persisted local device record (keys wrapped; endpoint handle stored strictly inside `SQLCipher`).
#[derive(Clone, PartialEq, Eq)]
pub struct LocalDeviceRecord {
    /// Unique device identifier.
    pub device_id: String,
    /// Owning local account identifier.
    pub account_id: String,
    /// Human-readable device label.
    pub device_label: String,
    /// Device Ed25519 signing public key.
    pub signing_pubkey_ed25519: Vec<u8>,
    /// Device X25519 transport public key.
    pub transport_pubkey_x25519: Vec<u8>,
    /// Device ML-KEM-1024 encapsulation key.
    pub transport_pubkey_mlkem1024: Vec<u8>,
    /// Validated overlay `.onion` endpoint handle (redacted in `Debug`).
    pub endpoint_handle: String,
    /// Active keystore backend.
    pub keystore_backend: KeyStoreBackend,
    /// 32-byte salt used for master key derivation.
    pub key_wrapping_salt: Vec<u8>,
    /// AEAD-wrapped 32-byte device root seed.
    pub wrapped_device_seed: Vec<u8>,
    /// Certificate sequence number authorizing this device.
    pub device_cert_seq: u64,
    /// JSON-serialized signed `DeviceCert` bytes.
    pub device_cert_bytes: Option<Vec<u8>>,
    /// Stable MLS (`ML-DSA-87`) signature public key of this device.
    pub mls_signature_pubkey: Option<Vec<u8>>,
    /// Unix timestamp (seconds).
    pub created_at: i64,
}

impl fmt::Debug for LocalDeviceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalDeviceRecord")
            .field("device_id", &self.device_id)
            .field("account_id", &self.account_id)
            .field("device_label", &self.device_label)
            .field("endpoint_handle", &"[REDACTED]")
            .field("keystore_backend", &self.keystore_backend)
            .field("wrapped_device_seed_len", &self.wrapped_device_seed.len())
            .finish_non_exhaustive()
    }
}

/// Persisted contact summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactRecord {
    /// Remote contact account identifier.
    pub account_id: String,
    /// Peer-chosen display name (received E2EE).
    pub display_name: String,
    /// Optional user-chosen local nickname override (`COALESCE(local_alias, display_name)`).
    pub local_alias: Option<String>,
    /// Pinned root Ed25519 public key.
    pub root_signing_pubkey: Vec<u8>,
    /// Highest verified `DeviceCert` sequence number accepted for this contact.
    pub last_device_cert_seq: u64,
    /// Trust state (`unverified`, `verified`, `blocked`).
    pub trust_state: String,
    /// Unix timestamp (seconds).
    pub created_at: i64,
    /// Unix timestamp (seconds).
    pub updated_at: i64,
}

/// Persisted single-use out-of-band contact invitation metadata.
#[derive(Clone, PartialEq, Eq)]
pub struct OneTimeInviteRecord {
    /// Unique invite ID.
    pub invite_id: String,
    /// Domain-separated SHA-256 hash of the 32-byte `invite_secret`.
    pub invite_secret_hash: Vec<u8>,
    /// Rotatable dedicated invite `.onion` endpoint (redacted in `Debug`).
    pub invite_endpoint: String,
    /// Serialized single-use MLS `KeyPackage`.
    pub mls_key_package_bytes: Vec<u8>,
    /// Expiration UNIX timestamp (seconds).
    pub expires_at: i64,
    /// Consumption UNIX timestamp if already used.
    pub consumed_at: Option<i64>,
    /// Creation UNIX timestamp (seconds).
    pub created_at: i64,
}

impl fmt::Debug for OneTimeInviteRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneTimeInviteRecord")
            .field("invite_id", &self.invite_id)
            .field("invite_endpoint", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("consumed_at", &self.consumed_at)
            .finish_non_exhaustive()
    }
}

/// Persisted per-device endpoint and public keys of a remote contact.
#[derive(Clone, PartialEq, Eq)]
pub struct ContactDeviceRecord {
    /// Remote device identifier.
    pub device_id: String,
    /// Parent contact account identifier.
    pub account_id: String,
    /// Ed25519 signing public key.
    pub signing_pubkey_ed25519: Vec<u8>,
    /// X25519 transport public key.
    pub transport_pubkey_x25519: Vec<u8>,
    /// ML-KEM-1024 transport public key.
    pub transport_pubkey_mlkem1024: Vec<u8>,
    /// Remote `.onion` endpoint handle (redacted in `Debug`).
    pub endpoint_handle: String,
    /// Device status (`active` or `revoked`).
    pub status: String,
    /// Optional serialized signed `DeviceCert` JSON bytes for peer group propagation.
    pub device_cert_bytes: Option<Vec<u8>>,
    /// Optional last-seen Unix timestamp.
    pub last_seen_at: Option<i64>,
    /// Added Unix timestamp.
    pub added_at: i64,
}

impl fmt::Debug for ContactDeviceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactDeviceRecord")
            .field("device_id", &self.device_id)
            .field("account_id", &self.account_id)
            .field("endpoint_handle", &"[REDACTED]")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Persisted group-first conversation metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationRecord {
    /// Application conversation UUID.
    pub conversation_id: String,
    /// MLS group identifier bytes.
    pub mls_group_id: Vec<u8>,
    /// UI presentation hint (`direct` or `group`; no protocol difference).
    pub ui_kind: String,
    /// Optional group title.
    pub title: Option<String>,
    /// MLS ciphersuite numeric ID.
    pub ciphersuite_id: u16,
    /// Current MLS epoch number.
    pub current_epoch: u64,
    /// Current RFC 9420 epoch authenticator.
    pub epoch_authenticator: Option<Vec<u8>>,
    /// Digest of canonical head commit.
    pub head_commit_id: Option<Vec<u8>>,
    /// Conversation state (`active`, `fork_detected`, `recovering`, `archived`).
    pub state: String,
    /// Created timestamp.
    pub created_at: i64,
    /// Updated timestamp.
    pub updated_at: i64,
}

/// Persisted device membership inside a conversation group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationMemberRecord {
    /// Conversation identifier.
    pub conversation_id: String,
    /// Member account identifier.
    pub account_id: String,
    /// Member device identifier.
    pub device_id: String,
    /// MLS ratchet-tree leaf index once joined.
    pub mls_leaf_index: Option<u32>,
    /// Role (`member` or `admin`).
    pub role: String,
    /// Membership state (`invited`, `active`, `removing`, `removed`).
    pub membership_state: String,
    /// Epoch when the device joined.
    pub joined_epoch: u64,
    /// Updated timestamp.
    pub updated_at: i64,
}

/// Persisted text message (strictly text-only; body redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct MessageRecord {
    /// Unique message identifier.
    pub message_id: String,
    /// Parent conversation identifier.
    pub conversation_id: String,
    /// Sender account identifier.
    pub sender_account_id: String,
    /// Sender device identifier.
    pub sender_device_id: String,
    /// MLS epoch in which the message was encrypted.
    pub mls_epoch: u64,
    /// MLS secret-tree generation.
    pub mls_generation: u32,
    /// Monotonic Lamport clock for deterministic display ordering.
    pub lamport_clock: u64,
    /// UTF-8 plaintext message body (redacted in `Debug`).
    pub body_text: String,
    /// Delivery status (`queued`, `sent`, `delivered`, `failed`).
    pub delivery_status: String,
    /// Sender creation timestamp.
    pub created_at: i64,
    /// Local receive timestamp.
    pub received_at: i64,
    /// Unix timestamp when peer ACK confirmed encrypted delivery.
    pub delivered_at: Option<i64>,
    /// Unix timestamp when peer read receipt confirmed viewing (`None` if disabled/unread).
    pub read_at: Option<i64>,
}

impl fmt::Debug for MessageRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageRecord")
            .field("message_id", &self.message_id)
            .field("conversation_id", &self.conversation_id)
            .field("mls_epoch", &self.mls_epoch)
            .field("delivery_status", &self.delivery_status)
            .field("body_text", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Persisted outbound queue envelope (4-KB alignment enforced by SQLite `CHECK`).
#[derive(Clone, PartialEq, Eq)]
pub struct OutboundQueueItem {
    /// Queue entry identifier.
    pub queue_id: String,
    /// Parent conversation identifier.
    pub conversation_id: String,
    /// Target device identifier.
    pub target_device_id: String,
    /// Optional linked message identifier.
    pub related_message_id: Option<String>,
    /// Envelope type (`application`, `commit`, `proposal`, `welcome`, etc.).
    pub envelope_kind: String,
    /// 4-KB-aligned encrypted wire payload.
    pub padded_payload: Vec<u8>,
    /// Queue state (`pending`, `in_flight`, `acked`, `failed_permanent`).
    pub state: String,
    /// Delivery retry counter.
    pub attempt_count: u32,
    /// Next retry Unix timestamp.
    pub next_retry_at: i64,
    /// Sanitized last error code.
    pub last_error_code: Option<String>,
    /// Created timestamp.
    pub created_at: i64,
    /// Updated timestamp.
    pub updated_at: i64,
}

impl fmt::Debug for OutboundQueueItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundQueueItem")
            .field("queue_id", &self.queue_id)
            .field("target_device_id", &self.target_device_id)
            .field("envelope_kind", &self.envelope_kind)
            .field("padded_len", &self.padded_payload.len())
            .field("state", &self.state)
            .field("attempt_count", &self.attempt_count)
            .finish_non_exhaustive()
    }
}

/// Persisted network transport & corporate HTTP proxy configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct NetworkSettingsRecord {
    /// Transport mode (`direct`, `bridge_webtunnel`, `bridge_obfs4`, `bridge_snowflake`).
    pub transport_mode: String,
    /// JSON array of bridge lines.
    pub bridge_lines_json: String,
    /// Optional path to `lyrebird` pluggable-transport executable.
    pub pt_binary_path: Option<String>,
    /// Whether an upstream HTTP CONNECT proxy is active.
    pub proxy_enabled: bool,
    /// Proxy scheme (`http` or `https`).
    pub proxy_scheme: String,
    /// Proxy host IP or hostname.
    pub proxy_host: Option<String>,
    /// Proxy TCP port.
    pub proxy_port: Option<u16>,
    /// Optional Basic-Auth username (redacted in `Debug`).
    pub proxy_username: Option<String>,
    /// Optional Basic-Auth password (redacted in `Debug`).
    pub proxy_password: Option<String>,
    /// Last updated timestamp.
    pub updated_at: i64,
}

impl fmt::Debug for NetworkSettingsRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkSettingsRecord")
            .field("transport_mode", &self.transport_mode)
            .field("proxy_enabled", &self.proxy_enabled)
            .field("proxy_scheme", &self.proxy_scheme)
            .field("proxy_host", &self.proxy_host)
            .field("proxy_port", &self.proxy_port)
            .field(
                "proxy_username",
                &self.proxy_username.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "proxy_password",
                &self.proxy_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

/// Encrypted `SQLCipher` database handle shared with `OpenMLS` storage.
pub struct Storage {
    conn: Connection,
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage")
            .field("encrypted", &true)
            .finish_non_exhaustive()
    }
}

impl Storage {
    /// Opens (or creates) an encrypted `SQLCipher` database at `path` using a 256-bit key.
    ///
    /// # Errors
    /// Returns [`SubrosaError::InvalidMasterPassword`] if the key fails `SQLCipher` verification,
    /// or [`SubrosaError::Storage`] on schema migration failures.
    pub fn open(path: &Path, db_key: &SecretBox<[u8; 32]>) -> Result<Self> {
        let conn = Connection::open(path).map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Self::configure_and_migrate(conn, db_key, true)
    }

    /// Opens an existing `SQLCipher` database without ever creating a file.
    ///
    /// Used to probe profile slots: a placeholder or a profile with another key fails with
    /// [`SubrosaError::InvalidMasterPassword`] and is left untouched.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] if the file is missing, or
    /// [`SubrosaError::InvalidMasterPassword`] if the key does not decrypt it.
    pub fn open_existing(path: &Path, db_key: &SecretBox<[u8; 32]>) -> Result<Self> {
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Self::configure_and_migrate(conn, db_key, true)
    }

    /// Opens an in-memory `SQLCipher` database (useful for isolated deterministic tests).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] if `SQLCipher` initialization or migration fails.
    pub fn open_in_memory(db_key: &SecretBox<[u8; 32]>) -> Result<Self> {
        let conn =
            Connection::open_in_memory().map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Self::configure_and_migrate(conn, db_key, false)
    }

    fn configure_and_migrate(
        mut conn: Connection,
        db_key: &SecretBox<[u8; 32]>,
        enable_wal: bool,
    ) -> Result<Self> {
        let mut hex_key = hex::encode(db_key.expose_secret());
        let mut key_pragma = format!("PRAGMA key = \"x'{hex_key}'\";");
        hex_key.zeroize();

        let key_res = conn.execute_batch(&key_pragma);
        key_pragma.zeroize();
        key_res.map_err(|e| SubrosaError::Storage(e.to_string()))?;

        let pragmas = if enable_wal {
            "PRAGMA cipher_page_size = 4096;
             PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
             PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
             PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA secure_delete = ON;
             PRAGMA temp_store = MEMORY;"
        } else {
            "PRAGMA cipher_page_size = 4096;
             PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
             PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
             PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;
             PRAGMA temp_store = MEMORY;"
        };
        conn.execute_batch(pragmas)
            .map_err(|_| SubrosaError::InvalidMasterPassword)?;

        // Force SQLCipher page-1 decryption check immediately.
        conn.query_row("SELECT count(*) FROM sqlite_master;", [], |r| {
            r.get::<_, i64>(0)
        })
        .map_err(|_| SubrosaError::InvalidMasterPassword)?;

        run_subrosa_migrations(&conn)?;

        // Run OpenMLS SQLite storage migrations on the exact same SQLCipher connection.
        let mut mls_store = SqliteStorageProvider::<JsonCodec, &mut Connection>::new(&mut conn);
        mls_store
            .run_migrations()
            .map_err(|e| SubrosaError::Storage(format!("mls migration failed: {e}")))?;

        Ok(Self { conn })
    }
}

const MESSAGE_COLUMNS: &str = "SELECT message_id, conversation_id, sender_account_id, sender_device_id,
    mls_epoch, mls_generation, lamport_clock, body_text, delivery_status, created_at, received_at, delivered_at, read_at FROM messages";

fn message_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRecord> {
    let ep: i64 = r.get(4)?;
    let generation: i64 = r.get(5)?;
    let lc: i64 = r.get(6)?;
    Ok(MessageRecord {
        message_id: r.get(0)?,
        conversation_id: r.get(1)?,
        sender_account_id: r.get(2)?,
        sender_device_id: r.get(3)?,
        mls_epoch: u64::try_from(ep).unwrap_or(0),
        mls_generation: u32::try_from(generation).unwrap_or(0),
        lamport_clock: u64::try_from(lc).unwrap_or(0),
        body_text: r.get(7)?,
        delivery_status: r.get(8)?,
        created_at: r.get(9)?,
        received_at: r.get(10)?,
        delivered_at: r.get(11)?,
        read_at: r.get(12)?,
    })
}

fn run_subrosa_migrations(conn: &Connection) -> Result<()> {
    let has_migrations_table: bool = conn
        .query_row(
            "SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations';",
            [],
            |r| r.get(0),
        )
        .map_err(|e| SubrosaError::Storage(e.to_string()))?;

    let applied_v1 = if has_migrations_table {
        is_migration_applied(conn, 1)?
    } else {
        false
    };
    if !applied_v1 {
        apply_sql_migration(conn, 1, INITIAL_SCHEMA_SQL, false)?;
    }
    if !is_migration_applied(conn, 2)? {
        apply_sql_migration(conn, 2, MIGRATION_0002_SQL, true)?;
    }
    if !is_migration_applied(conn, 3)? {
        apply_sql_migration(conn, 3, MIGRATION_0003_SQL, false)?;
    }
    if !is_migration_applied(conn, 4)? {
        apply_sql_migration(conn, 4, MIGRATION_0004_SQL, false)?;
    }
    if !is_migration_applied(conn, 5)? {
        let tx = conn
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        apply_sql_migration(&tx, 5, MIGRATION_0005_SQL, false)?;
        tx.commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
    }
    if !is_migration_applied(conn, 6)? {
        let tx = conn
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        apply_sql_migration(&tx, 6, MIGRATION_0006_SQL, false)?;
        tx.commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
    }
    if !is_migration_applied(conn, 7)? {
        let tx = conn.unchecked_transaction()?;
        apply_sql_migration(&tx, 7, include_str!("../migrations/0007_file_transfers.sql"), false)?;
        tx.commit()?;
    }
    if !is_migration_applied(conn, 8)? {
        let tx = conn.unchecked_transaction()?;
        apply_sql_migration(&tx, 8, include_str!("../migrations/0008_file_transfers_v2.sql"), false)?;
        tx.commit()?;
    }
    if !is_migration_applied(conn, 9)? {
        let tx = conn.unchecked_transaction()?;
        apply_sql_migration(&tx, 9, include_str!("../migrations/0009_network_fallback.sql"), false)?;
        tx.commit()?;
    }
    if !is_migration_applied(conn, 10)? {
        let tx = conn.unchecked_transaction()?;
        apply_sql_migration(&tx, 10, include_str!("../migrations/0010_message_tombstones.sql"), false)?;
        tx.commit()?;
    }
    if !is_migration_applied(conn, 11)? {
        let tx = conn.unchecked_transaction()?;
        apply_sql_migration(&tx, 11, include_str!("../migrations/0011_lock_on_system_lock.sql"), false)?;
        tx.commit()?;
    }
    if !is_migration_applied(conn, 12)? {
        let tx = conn.unchecked_transaction()?;
        apply_sql_migration(&tx, 12, include_str!("../migrations/0012_relay.sql"), false)?;
        tx.commit()?;
    }
    conn.execute(
        "DELETE FROM message_tombstones WHERE created_at < ?1",
        [current_unix_ts() - crate::engine::TOMBSTONE_TTL_SECS],
    )?;
    // Eine beim Beenden unterbrochene Vorbereitung wurde nie angeboten und ist wertlos.
    conn.execute("DELETE FROM file_transfers WHERE state = 'preparing'", [])?;
    Ok(())
}

fn is_migration_applied(conn: &Connection, version: i64) -> Result<bool> {
    conn.query_row(
        "SELECT count(*) > 0 FROM schema_migrations WHERE version = ?1;",
        params![version],
        |r| r.get(0),
    )
    .map_err(|e| SubrosaError::Storage(e.to_string()))
}

fn apply_sql_migration(conn: &Connection, version: i64, sql: &str, disable_fk: bool) -> Result<()> {
    if disable_fk {
        conn.execute_batch("PRAGMA foreign_keys = OFF;")
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
    }
    let mig_res = conn.execute_batch(sql);
    if disable_fk {
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
    }
    mig_res.map_err(|e| SubrosaError::Storage(e.to_string()))?;

    let now = current_unix_ts();
    conn.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?1, ?2);",
        params![version, now],
    )
    .map_err(|e| SubrosaError::Storage(e.to_string()))?;
    Ok(())
}

impl Storage {
    /// Borrows the underlying `SQLCipher` `Connection` for shared `OpenMlsProvider` transactions.
    #[must_use]
    pub const fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Inserts or replaces the local account.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn upsert_local_account(&self, rec: &LocalAccountRecord) -> Result<()> {
        let seq_i64 = i64::try_from(rec.root_cert_sequence)
            .map_err(|_| SubrosaError::Storage("root_cert_sequence overflow".into()))?;
        self.conn
            .execute(
                "INSERT INTO local_account (
                    account_id, display_name, root_signing_pubkey,
                    wrapped_root_seed, root_cert_sequence, wrapped_onion_seed, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(account_id) DO UPDATE SET
                    display_name = excluded.display_name,
                    root_signing_pubkey = excluded.root_signing_pubkey,
                    wrapped_root_seed = excluded.wrapped_root_seed,
                    root_cert_sequence = excluded.root_cert_sequence,
                    wrapped_onion_seed = excluded.wrapped_onion_seed;",
                params![
                    rec.account_id,
                    rec.display_name,
                    rec.root_signing_pubkey,
                    rec.wrapped_root_seed,
                    seq_i64,
                    rec.wrapped_onion_seed,
                    rec.created_at
                ],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Fetches the primary local account if initialized.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn get_local_account(&self) -> Result<Option<LocalAccountRecord>> {
        self.conn
            .query_row(
                "SELECT account_id, display_name, root_signing_pubkey,
                        wrapped_root_seed, root_cert_sequence, wrapped_onion_seed, created_at
                 FROM local_account LIMIT 1;",
                [],
                |r| {
                    let seq_i64: i64 = r.get(4)?;
                    Ok(LocalAccountRecord {
                        account_id: r.get(0)?,
                        display_name: r.get(1)?,
                        root_signing_pubkey: r.get(2)?,
                        wrapped_root_seed: r.get(3)?,
                        root_cert_sequence: u64::try_from(seq_i64).unwrap_or(1),
                        wrapped_onion_seed: r.get(5)?,
                        created_at: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))
    }

    /// Updates the local user's display pseudonym inside `SQLCipher`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn update_local_display_name(&self, account_id: &str, display_name: &str) -> Result<()> {
        self.conn
            .execute(
                "UPDATE local_account SET display_name = ?2 WHERE account_id = ?1;",
                params![account_id, display_name],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Inserts or updates the local device identity record.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn upsert_local_device(&self, rec: &LocalDeviceRecord) -> Result<()> {
        let seq_i64 = i64::try_from(rec.device_cert_seq)
            .map_err(|_| SubrosaError::Storage("device_cert_seq overflow".into()))?;
        self.conn
            .execute(
                "INSERT INTO local_device (
                    device_id, account_id, device_label, signing_pubkey_ed25519,
                    transport_pubkey_x25519, transport_pubkey_mlkem1024, endpoint_handle,
                    keystore_backend, key_wrapping_salt, wrapped_device_seed,
                    device_cert_seq, device_cert_bytes, created_at, mls_signature_pubkey
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(device_id) DO UPDATE SET
                    device_label = excluded.device_label,
                    signing_pubkey_ed25519 = excluded.signing_pubkey_ed25519,
                    transport_pubkey_x25519 = excluded.transport_pubkey_x25519,
                    transport_pubkey_mlkem1024 = excluded.transport_pubkey_mlkem1024,
                    endpoint_handle = excluded.endpoint_handle,
                    wrapped_device_seed = excluded.wrapped_device_seed,
                    device_cert_seq = excluded.device_cert_seq,
                    device_cert_bytes = excluded.device_cert_bytes,
                    mls_signature_pubkey = excluded.mls_signature_pubkey;",
                params![
                    rec.device_id,
                    rec.account_id,
                    rec.device_label,
                    rec.signing_pubkey_ed25519,
                    rec.transport_pubkey_x25519,
                    rec.transport_pubkey_mlkem1024,
                    rec.endpoint_handle,
                    rec.keystore_backend.as_str(),
                    rec.key_wrapping_salt,
                    rec.wrapped_device_seed,
                    seq_i64,
                    rec.device_cert_bytes,
                    rec.created_at,
                    rec.mls_signature_pubkey,
                ],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Fetches the primary local device record.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn get_local_device(&self) -> Result<Option<LocalDeviceRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT device_id, account_id, device_label, signing_pubkey_ed25519,
                        transport_pubkey_x25519, transport_pubkey_mlkem1024, endpoint_handle,
                        keystore_backend, key_wrapping_salt, wrapped_device_seed,
                        device_cert_seq, device_cert_bytes, created_at, mls_signature_pubkey
                 FROM local_device LIMIT 1;",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, Vec<u8>>(8)?,
                        r.get::<_, Vec<u8>>(9)?,
                        r.get::<_, i64>(10)?,
                        r.get::<_, Option<Vec<u8>>>(11)?,
                        r.get::<_, i64>(12)?,
                        r.get::<_, Option<Vec<u8>>>(13)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;

        match row {
            None => Ok(None),
            Some((
                device_id,
                account_id,
                device_label,
                signing_pubkey_ed25519,
                transport_pubkey_x25519,
                transport_pubkey_mlkem1024,
                endpoint_handle,
                backend_str,
                key_wrapping_salt,
                wrapped_device_seed,
                device_cert_seq,
                device_cert_bytes,
                created_at,
                mls_signature_pubkey,
            )) => Ok(Some(LocalDeviceRecord {
                device_id,
                account_id,
                device_label,
                signing_pubkey_ed25519,
                transport_pubkey_x25519,
                transport_pubkey_mlkem1024,
                endpoint_handle,
                keystore_backend: KeyStoreBackend::parse(&backend_str)?,
                key_wrapping_salt,
                wrapped_device_seed,
                device_cert_seq: u64::try_from(device_cert_seq).unwrap_or(1),
                device_cert_bytes,
                mls_signature_pubkey,
                created_at,
            })),
        }
    }

    /// Inserts or updates a remote contact.
    ///
    /// Preserves any existing `local_alias` when `rec.local_alias` is `None`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn upsert_contact(&self, rec: &ContactRecord) -> Result<()> {
        let seq_i64 = i64::try_from(rec.last_device_cert_seq)
            .map_err(|_| SubrosaError::Storage("last_device_cert_seq overflow".into()))?;
        self.conn
            .execute(
                "INSERT INTO contacts (
                    account_id, display_name, local_alias, root_signing_pubkey,
                    last_device_cert_seq, trust_state, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(account_id) DO UPDATE SET
                    display_name = excluded.display_name,
                    local_alias = COALESCE(excluded.local_alias, contacts.local_alias),
                    last_device_cert_seq = MAX(contacts.last_device_cert_seq, excluded.last_device_cert_seq),
                    trust_state = excluded.trust_state,
                    updated_at = excluded.updated_at;",
                params![
                    rec.account_id,
                    rec.display_name,
                    rec.local_alias,
                    rec.root_signing_pubkey,
                    seq_i64,
                    rec.trust_state,
                    rec.created_at,
                    rec.updated_at,
                ],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Inserts or updates a remote contact's device keys & endpoint.
    ///
    /// Preserves any stored `device_cert_bytes` when `rec.device_cert_bytes` is `None`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn upsert_contact_device(&self, rec: &ContactDeviceRecord) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO contact_devices (
                    device_id, account_id, signing_pubkey_ed25519, transport_pubkey_x25519,
                    transport_pubkey_mlkem1024, endpoint_handle, status, device_cert_bytes,
                    last_seen_at, added_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(device_id) DO UPDATE SET
                    endpoint_handle = excluded.endpoint_handle,
                    signing_pubkey_ed25519 = excluded.signing_pubkey_ed25519,
                    transport_pubkey_x25519 = excluded.transport_pubkey_x25519,
                    transport_pubkey_mlkem1024 = excluded.transport_pubkey_mlkem1024,
                    status = excluded.status,
                    device_cert_bytes = COALESCE(excluded.device_cert_bytes, contact_devices.device_cert_bytes),
                    last_seen_at = excluded.last_seen_at;",
                params![
                    rec.device_id,
                    rec.account_id,
                    rec.signing_pubkey_ed25519,
                    rec.transport_pubkey_x25519,
                    rec.transport_pubkey_mlkem1024,
                    rec.endpoint_handle,
                    rec.status,
                    rec.device_cert_bytes,
                    rec.last_seen_at,
                    rec.added_at,
                ],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Looks up a contact device by `device_id`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn get_contact_device(&self, device_id: &str) -> Result<Option<ContactDeviceRecord>> {
        self.conn
            .query_row(
                "SELECT device_id, account_id, signing_pubkey_ed25519, transport_pubkey_x25519,
                        transport_pubkey_mlkem1024, endpoint_handle, status, device_cert_bytes,
                        last_seen_at, added_at
                 FROM contact_devices WHERE device_id = ?1;",
                params![device_id],
                |r| {
                    Ok(ContactDeviceRecord {
                        device_id: r.get(0)?,
                        account_id: r.get(1)?,
                        signing_pubkey_ed25519: r.get(2)?,
                        transport_pubkey_x25519: r.get(3)?,
                        transport_pubkey_mlkem1024: r.get(4)?,
                        endpoint_handle: r.get(5)?,
                        status: r.get(6)?,
                        device_cert_bytes: r.get(7)?,
                        last_seen_at: r.get(8)?,
                        added_at: r.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))
    }

    /// Lists all contacts ordered by effective display name.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT account_id, display_name, local_alias, root_signing_pubkey,
                        last_device_cert_seq, trust_state, created_at, updated_at
                 FROM contacts ORDER BY COALESCE(local_alias, display_name) ASC;",
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                let seq_i64: i64 = r.get(4)?;
                Ok(ContactRecord {
                    account_id: r.get(0)?,
                    display_name: r.get(1)?,
                    local_alias: r.get(2)?,
                    root_signing_pubkey: r.get(3)?,
                    last_device_cert_seq: u64::try_from(seq_i64).unwrap_or(0),
                    trust_state: r.get(5)?,
                    created_at: r.get(6)?,
                    updated_at: r.get(7)?,
                })
            })
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| SubrosaError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    /// Fetches a contact by `account_id`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn get_contact(&self, account_id: &str) -> Result<Option<ContactRecord>> {
        self.conn
            .query_row(
                "SELECT account_id, display_name, local_alias, root_signing_pubkey,
                        last_device_cert_seq, trust_state, created_at, updated_at
                 FROM contacts WHERE account_id = ?1;",
                params![account_id],
                |r| {
                    let seq_i64: i64 = r.get(4)?;
                    Ok(ContactRecord {
                        account_id: r.get(0)?,
                        display_name: r.get(1)?,
                        local_alias: r.get(2)?,
                        root_signing_pubkey: r.get(3)?,
                        last_device_cert_seq: u64::try_from(seq_i64).unwrap_or(0),
                        trust_state: r.get(5)?,
                        created_at: r.get(6)?,
                        updated_at: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))
    }

    /// Looks up a pinned contact by its `Root-Identity-Public-Key`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn find_contact_by_root_pubkey(&self, root_pubkey: &[u8]) -> Result<Option<ContactRecord>> {
        self.conn
            .query_row(
                "SELECT account_id, display_name, local_alias, root_signing_pubkey,
                        last_device_cert_seq, trust_state, created_at, updated_at
                 FROM contacts WHERE root_signing_pubkey = ?1 LIMIT 1;",
                params![root_pubkey],
                |r| {
                    let seq_i64: i64 = r.get(4)?;
                    Ok(ContactRecord {
                        account_id: r.get(0)?,
                        display_name: r.get(1)?,
                        local_alias: r.get(2)?,
                        root_signing_pubkey: r.get(3)?,
                        last_device_cert_seq: u64::try_from(seq_i64).unwrap_or(0),
                        trust_state: r.get(5)?,
                        created_at: r.get(6)?,
                        updated_at: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))
    }

    /// Updates a contact's local nickname override (`None` restores their E2EE display name).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn update_contact_local_alias(
        &self,
        account_id: &str,
        local_alias: Option<&str>,
        updated_at: i64,
    ) -> Result<()> {
        self.conn
            .execute(
                "UPDATE contacts SET local_alias = ?2, updated_at = ?3 WHERE account_id = ?1;",
                params![account_id, local_alias, updated_at],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Updates a contact's verification trust state (`unverified`, `verified`, `blocked`).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn update_contact_trust_state(
        &self,
        account_id: &str,
        trust_state: &str,
        updated_at: i64,
    ) -> Result<()> {
        self.conn
            .execute(
                "UPDATE contacts SET trust_state = ?2, updated_at = ?3 WHERE account_id = ?1;",
                params![account_id, trust_state, updated_at],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Records the newest accepted `DeviceCert` sequence number for a contact.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn update_contact_cert_seq(
        &self,
        account_id: &str,
        new_seq: u64,
        updated_at: i64,
    ) -> Result<()> {
        let seq_i64 = i64::try_from(new_seq)
            .map_err(|_| SubrosaError::Storage("device cert seq overflow".into()))?;
        self.conn
            .execute(
                "UPDATE contacts
                 SET last_device_cert_seq = ?2, updated_at = ?3
                 WHERE account_id = ?1;",
                params![account_id, seq_i64, updated_at],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Lists all device records belonging to a contact account.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn list_contact_devices_for_account(
        &self,
        account_id: &str,
    ) -> Result<Vec<ContactDeviceRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT device_id, account_id, signing_pubkey_ed25519, transport_pubkey_x25519,
                        transport_pubkey_mlkem1024, endpoint_handle, status, device_cert_bytes,
                        last_seen_at, added_at
                 FROM contact_devices
                 WHERE account_id = ?1 AND device_id NOT LIKE 'invite-hop:%';",
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![account_id], |r| {
                Ok(ContactDeviceRecord {
                    device_id: r.get(0)?,
                    account_id: r.get(1)?,
                    signing_pubkey_ed25519: r.get(2)?,
                    transport_pubkey_x25519: r.get(3)?,
                    transport_pubkey_mlkem1024: r.get(4)?,
                    endpoint_handle: r.get(5)?,
                    status: r.get(6)?,
                    device_cert_bytes: r.get(7)?,
                    last_seen_at: r.get(8)?,
                    added_at: r.get(9)?,
                })
            })
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| SubrosaError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    /// Marks older devices of a contact as `revoked` when superseded by backup restore.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn revoke_contact_devices_except(
        &self,
        account_id: &str,
        keep_device_id: &str,
    ) -> Result<()> {
        self.conn
            .execute(
                "UPDATE contact_devices
                 SET status = 'revoked'
                 WHERE account_id = ?1 AND device_id != ?2;",
                params![account_id, keep_device_id],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Persists a new single-use contact invitation record.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn insert_one_time_invite(&self, rec: &OneTimeInviteRecord) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO one_time_invites (
                    invite_id, invite_secret_hash, invite_endpoint,
                    mls_key_package_bytes, expires_at, consumed_at, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
                params![
                    rec.invite_id,
                    rec.invite_secret_hash,
                    rec.invite_endpoint,
                    rec.mls_key_package_bytes,
                    rec.expires_at,
                    rec.consumed_at,
                    rec.created_at,
                ],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Atomically checks and consumes an unexpired, unconsumed one-time invite by its secret hash.
    ///
    /// Returns `Ok(None)` if unknown, expired, or already consumed.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    /// Looks up an active, unconsumed, non-expired single-use invite by `secret_hash` WITHOUT
    /// marking it consumed yet (used for pre-handshake `KeyPackage` + `DeviceCert` fetches).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn find_valid_invite_by_secret_hash(
        &self,
        secret_hash: &[u8],
        now_unix: i64,
    ) -> Result<Option<OneTimeInviteRecord>> {
        self.conn
            .query_row(
                "SELECT invite_id, invite_secret_hash, invite_endpoint,
                        mls_key_package_bytes, expires_at, consumed_at, created_at
                 FROM one_time_invites
                 WHERE invite_secret_hash = ?1
                   AND consumed_at IS NULL AND revoked_at IS NULL
                   AND expires_at >= ?2;",
                params![secret_hash, now_unix],
                |r| {
                    Ok(OneTimeInviteRecord {
                        invite_id: r.get(0)?,
                        invite_secret_hash: r.get(1)?,
                        invite_endpoint: r.get(2)?,
                        mls_key_package_bytes: r.get(3)?,
                        expires_at: r.get(4)?,
                        consumed_at: r.get(5)?,
                        created_at: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))
    }

    /// Atomically marks a valid, unconsumed, non-expired single-use invite consumed (`consumed_at = now_unix`).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn consume_one_time_invite_by_secret_hash(
        &self,
        secret_hash: &[u8],
        now_unix: i64,
    ) -> Result<Option<OneTimeInviteRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT invite_id, invite_secret_hash, invite_endpoint,
                        mls_key_package_bytes, expires_at, consumed_at, created_at
                 FROM one_time_invites
                 WHERE invite_secret_hash = ?1
                   AND consumed_at IS NULL AND revoked_at IS NULL
                   AND expires_at >= ?2;",
                params![secret_hash, now_unix],
                |r| {
                    Ok(OneTimeInviteRecord {
                        invite_id: r.get(0)?,
                        invite_secret_hash: r.get(1)?,
                        invite_endpoint: r.get(2)?,
                        mls_key_package_bytes: r.get(3)?,
                        expires_at: r.get(4)?,
                        consumed_at: r.get(5)?,
                        created_at: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;

        let Some(rec) = row else {
            return Ok(None);
        };

        let affected = self
            .conn
            .execute(
                "UPDATE one_time_invites
                 SET consumed_at = ?2
                 WHERE invite_id = ?1 AND consumed_at IS NULL AND revoked_at IS NULL;",
                params![rec.invite_id, now_unix],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;

        if affected == 1 {
            Ok(Some(rec))
        } else {
            Ok(None)
        }
    }

    /// Counts currently active (unconsumed & unexpired) one-time invitations.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn count_active_invites(&self, now_unix: i64) -> Result<u32> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM one_time_invites
                 WHERE consumed_at IS NULL AND revoked_at IS NULL AND expires_at >= ?1;",
                params![now_unix],
                |r| r.get(0),
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    /// Drops invitation history seven days after expiration.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn prune_expired_invites(&self, now_unix: i64) -> Result<()> {
        self.conn
            .execute(
                "DELETE FROM one_time_invites WHERE expires_at < ?1;",
                params![now_unix.saturating_sub(7 * 86_400)],
            )
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        Ok(())
    }

    pub(crate) fn list_invite_statuses(&self, now: i64) -> Result<Vec<(String, i64, String)>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT invite_id, expires_at,
                 CASE
                     WHEN revoked_at IS NOT NULL THEN 'revoked'
                     WHEN consumed_at IS NOT NULL THEN 'used'
                     WHEN expires_at < ?1 THEN 'expired'
                     ELSE 'active'
                 END
             FROM one_time_invites
             ORDER BY created_at DESC, invite_id DESC;",
            )
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        let rows = stmt
            .query_map(params![now], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        rows.collect::<rusqlite::Result<_>>()
            .map_err(|err| SubrosaError::Storage(err.to_string()))
    }

    pub(crate) fn revoke_invitation(&self, invite_id: &str, now: i64) -> Result<bool> {
        let affected = self.conn.execute(
            "UPDATE one_time_invites
             SET revoked_at = ?2
             WHERE invite_id = ?1 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at >= ?2;",
            params![invite_id, now],
        ).map_err(|err| SubrosaError::Storage(err.to_string()))?;
        Ok(affected == 1)
    }

    /// Creates or updates a group-first conversation record.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn upsert_conversation(&self, rec: &ConversationRecord) -> Result<()> {
        let epoch_i64 = i64::try_from(rec.current_epoch)
            .map_err(|_| SubrosaError::Storage("epoch overflow".into()))?;
        self.conn
            .execute(
                "INSERT INTO conversations (
                    conversation_id, mls_group_id, ui_kind, title, ciphersuite_id,
                    current_epoch, epoch_authenticator, head_commit_id, state, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(conversation_id) DO UPDATE SET
                    title = excluded.title,
                    current_epoch = excluded.current_epoch,
                    epoch_authenticator = excluded.epoch_authenticator,
                    head_commit_id = excluded.head_commit_id,
                    state = excluded.state,
                    updated_at = excluded.updated_at;",
                params![
                    rec.conversation_id,
                    rec.mls_group_id,
                    rec.ui_kind,
                    rec.title,
                    i64::from(rec.ciphersuite_id),
                    epoch_i64,
                    rec.epoch_authenticator,
                    rec.head_commit_id,
                    rec.state,
                    rec.created_at,
                    rec.updated_at,
                ],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Fetches a conversation by `conversation_id`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn get_conversation(&self, conversation_id: &str) -> Result<Option<ConversationRecord>> {
        self.conn
            .query_row(
                "SELECT conversation_id, mls_group_id, ui_kind, title, ciphersuite_id,
                        current_epoch, epoch_authenticator, head_commit_id, state, created_at, updated_at
                 FROM conversations WHERE conversation_id = ?1;",
                params![conversation_id],
                |r| {
                    let cs: i64 = r.get(4)?;
                    let ep: i64 = r.get(5)?;
                    Ok(ConversationRecord {
                        conversation_id: r.get(0)?,
                        mls_group_id: r.get(1)?,
                        ui_kind: r.get(2)?,
                        title: r.get(3)?,
                        ciphersuite_id: u16::try_from(cs).unwrap_or(0),
                        current_epoch: u64::try_from(ep).unwrap_or(0),
                        epoch_authenticator: r.get(6)?,
                        head_commit_id: r.get(7)?,
                        state: r.get(8)?,
                        created_at: r.get(9)?,
                        updated_at: r.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))
    }

    /// Lists all conversations ordered by most recently updated.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn list_conversations(&self) -> Result<Vec<ConversationRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT conversation_id, mls_group_id, ui_kind, title, ciphersuite_id,
                        current_epoch, epoch_authenticator, head_commit_id, state, created_at, updated_at
                 FROM conversations ORDER BY updated_at DESC;",
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                let cs: i64 = r.get(4)?;
                let ep: i64 = r.get(5)?;
                Ok(ConversationRecord {
                    conversation_id: r.get(0)?,
                    mls_group_id: r.get(1)?,
                    ui_kind: r.get(2)?,
                    title: r.get(3)?,
                    ciphersuite_id: u16::try_from(cs).unwrap_or(0),
                    current_epoch: u64::try_from(ep).unwrap_or(0),
                    epoch_authenticator: r.get(6)?,
                    head_commit_id: r.get(7)?,
                    state: r.get(8)?,
                    created_at: r.get(9)?,
                    updated_at: r.get(10)?,
                })
            })
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| SubrosaError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    /// Upserts a member device into a conversation group.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn upsert_conversation_member(&self, rec: &ConversationMemberRecord) -> Result<()> {
        let leaf_i64 = rec.mls_leaf_index.map(i64::from);
        let joined_i64 = i64::try_from(rec.joined_epoch)
            .map_err(|_| SubrosaError::Storage("joined_epoch overflow".into()))?;
        self.conn
            .execute(
                "INSERT INTO conversation_members (
                    conversation_id, account_id, device_id, mls_leaf_index,
                    role, membership_state, joined_epoch, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(conversation_id, device_id) DO UPDATE SET
                    mls_leaf_index = excluded.mls_leaf_index,
                    role = excluded.role,
                    membership_state = excluded.membership_state,
                    updated_at = excluded.updated_at;",
                params![
                    rec.conversation_id,
                    rec.account_id,
                    rec.device_id,
                    leaf_i64,
                    rec.role,
                    rec.membership_state,
                    joined_i64,
                    rec.updated_at,
                ],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Lists all active member devices for a conversation.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn list_active_members(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<ConversationMemberRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT conversation_id, account_id, device_id, mls_leaf_index,
                        role, membership_state, joined_epoch, updated_at
                 FROM conversation_members
                 WHERE conversation_id = ?1 AND membership_state = 'active';",
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![conversation_id], |r| {
                let leaf: Option<i64> = r.get(3)?;
                let joined: i64 = r.get(6)?;
                Ok(ConversationMemberRecord {
                    conversation_id: r.get(0)?,
                    account_id: r.get(1)?,
                    device_id: r.get(2)?,
                    mls_leaf_index: leaf.and_then(|v| u32::try_from(v).ok()),
                    role: r.get(4)?,
                    membership_state: r.get(5)?,
                    joined_epoch: u64::try_from(joined).unwrap_or(0),
                    updated_at: r.get(7)?,
                })
            })
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| SubrosaError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    /// Idempotently inserts a text message (`INSERT OR IGNORE` on `message_id`).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn insert_message(&self, rec: &MessageRecord) -> Result<()> {
        let epoch_i64 = i64::try_from(rec.mls_epoch)
            .map_err(|_| SubrosaError::Storage("mls_epoch overflow".into()))?;
        let lamport_i64 = i64::try_from(rec.lamport_clock)
            .map_err(|_| SubrosaError::Storage("lamport_clock overflow".into()))?;
        self.conn
            .execute(
                "INSERT OR IGNORE INTO messages (
                    message_id, conversation_id, sender_account_id, sender_device_id,
                    mls_epoch, mls_generation, lamport_clock, body_text,
                    delivery_status, created_at, received_at, delivered_at, read_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13);",
                params![
                    rec.message_id,
                    rec.conversation_id,
                    rec.sender_account_id,
                    rec.sender_device_id,
                    epoch_i64,
                    i64::from(rec.mls_generation),
                    lamport_i64,
                    rec.body_text,
                    rec.delivery_status,
                    rec.created_at,
                    rec.received_at,
                    rec.delivered_at,
                    rec.read_at,
                ],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    pub(crate) fn received_wire_digest(&self, message_id: &str) -> Result<Option<Vec<u8>>> {
        self.conn
            .query_row(
                "SELECT inbound_wire_digest FROM messages WHERE message_id = ?1;",
                params![message_id],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(|err| SubrosaError::Storage(err.to_string()))
    }

    pub(crate) fn record_received_wire_digest(
        &self,
        message_id: &str,
        digest: &[u8],
    ) -> Result<()> {
        self.conn
            .execute(
                "UPDATE messages SET inbound_wire_digest = ?2
             WHERE message_id = ?1 AND inbound_wire_digest IS NULL;",
                params![message_id, digest],
            )
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        Ok(())
    }

    /// Deletes a conversation row (cascading to messages, queue, members, and epoch state).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn delete_conversation(&self, conversation_id: &str) -> Result<bool> {
        let affected = self
            .conn
            .execute(
                "DELETE FROM conversations WHERE conversation_id = ?1;",
                params![conversation_id],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(affected > 0)
    }

    /// Counts distinct active conversations still referencing `account_id`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn count_conversations_for_account(&self, account_id: &str) -> Result<u32> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(DISTINCT conversation_id) FROM conversation_members
                 WHERE account_id = ?1 AND membership_state = 'active';",
                params![account_id],
                |r| r.get(0),
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    /// Deletes a contact and cascades removal of all its `contact_devices` rows.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn delete_contact(&self, account_id: &str) -> Result<()> {
        self.conn
            .execute(
                "DELETE FROM contacts WHERE account_id = ?1;",
                params![account_id],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Updates a conversation's title (primarily for group chats).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn update_conversation_title(
        &self,
        conversation_id: &str,
        title: Option<&str>,
        updated_at: i64,
    ) -> Result<()> {
        self.conn
            .execute(
                "UPDATE conversations SET title = ?2, updated_at = ?3 WHERE conversation_id = ?1;",
                params![conversation_id, title, updated_at],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Updates a contact's E2EE-transmitted `display_name` without altering `local_alias`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn update_contact_display_name(
        &self,
        account_id: &str,
        display_name: &str,
        updated_at: i64,
    ) -> Result<()> {
        self.conn
            .execute(
                "UPDATE contacts SET display_name = ?2, updated_at = ?3 WHERE account_id = ?1;",
                params![account_id, display_name, updated_at],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Reclaims freed `SQLCipher` pages via `VACUUM` (must run outside any transaction).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn vacuum(&self) -> Result<()> {
        self.conn
            .execute_batch("VACUUM;")
            .map_err(|e| SubrosaError::Storage(e.to_string()))
    }

    /// Updates a message's delivery status.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn update_message_delivery_status(&self, message_id: &str, status: &str) -> Result<()> {
        self.conn
            .execute(
                "UPDATE messages SET delivery_status = ?2 WHERE message_id = ?1;",
                params![message_id, status],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Records the first ACK and confirms full delivery when all queued recipients have acknowledged.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn mark_message_delivered(&self, message_id: &str, delivered_at: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE messages
                 SET delivery_status = CASE
                        WHEN EXISTS (
                            SELECT 1 FROM outbound_queue WHERE related_message_id = ?1 AND state = 'failed_permanent'
                        ) THEN 'failed'
                        WHEN EXISTS (
                            SELECT 1 FROM outbound_queue WHERE related_message_id = ?1 AND state IN ('pending', 'in_flight')
                        ) THEN 'sent'
                        ELSE 'delivered'
                     END,
                     delivered_at = COALESCE(delivered_at, ?2)
                 WHERE message_id = ?1;",
                params![message_id, delivered_at],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Records `read_at` (and ensures `delivered_at`) for outgoing messages confirmed by a peer read receipt.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn mark_outgoing_messages_read(
        &self,
        conversation_id: &str,
        local_device_id: &str,
        message_ids: &[String],
        read_at: i64,
    ) -> Result<usize> {
        let mut updated = 0usize;
        for msg_id in message_ids {
            let rows = self
                .conn
                .execute(
                    "UPDATE messages
                     SET delivery_status = 'delivered',
                         delivered_at = COALESCE(delivered_at, ?4),
                         read_at = COALESCE(read_at, ?4)
                     WHERE conversation_id = ?1
                       AND sender_device_id = ?2
                       AND message_id = ?3;",
                    params![conversation_id, local_device_id, msg_id, read_at],
                )
                .map_err(|e| SubrosaError::Storage(e.to_string()))?;
            updated += rows;
        }
        Ok(updated)
    }

    /// Lists incoming message IDs in `conversation_id` that have not yet been marked as seen/receipted.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn list_unreceipted_incoming_message_ids(
        &self,
        conversation_id: &str,
        local_device_id: &str,
    ) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT message_id
                 FROM messages
                 WHERE conversation_id = ?1
                   AND sender_device_id != ?2
                   AND delivery_status != 'system_notice'
                   AND receipt_sent_at IS NULL;",
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![conversation_id, local_device_id], |r| r.get(0))
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| SubrosaError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    /// Marks incoming messages in `conversation_id` as locally seen/receipted at `now_unix`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn mark_incoming_receipt_sent(
        &self,
        conversation_id: &str,
        message_ids: &[String],
        now_unix: i64,
    ) -> Result<()> {
        for msg_id in message_ids {
            self.conn
                .execute(
                    "UPDATE messages
                     SET receipt_sent_at = ?3
                     WHERE conversation_id = ?1
                       AND message_id = ?2
                       AND receipt_sent_at IS NULL;",
                    params![conversation_id, msg_id, now_unix],
                )
                .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    /// Counts unseen incoming messages across all conversations.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn count_unseen_incoming_messages(&self, local_device_id: &str) -> Result<u32> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM messages
                 WHERE sender_device_id != ?1
                   AND delivery_status != 'system_notice'
                   AND receipt_sent_at IS NULL;",
                params![local_device_id],
                |r| r.get(0),
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    /// Returns whether sending/showing E2EE read receipts is enabled for `account_id`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn get_read_receipts_enabled(&self, account_id: &str) -> Result<bool> {
        let val: Option<i64> = self
            .conn
            .query_row(
                "SELECT read_receipts_enabled FROM local_account WHERE account_id = ?1;",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(val.is_none_or(|v| v != 0))
    }

    /// Persists the user's E2EE read receipt preference (`read_receipts_enabled`).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn set_read_receipts_enabled(&self, account_id: &str, enabled: bool) -> Result<()> {
        let flag = i64::from(enabled);
        self.conn
            .execute(
                "UPDATE local_account SET read_receipts_enabled = ?2 WHERE account_id = ?1;",
                params![account_id, flag],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Reads whether the profile locks itself on screen lock or sleep.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn get_lock_on_system_lock(&self, account_id: &str) -> Result<bool> {
        let val: Option<i64> = self
            .conn
            .query_row(
                "SELECT lock_on_system_lock FROM local_account WHERE account_id = ?1;",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(val.is_some_and(|v| v != 0))
    }

    /// Persists whether the profile locks itself on screen lock or sleep.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn set_lock_on_system_lock(&self, account_id: &str, enabled: bool) -> Result<()> {
        self.conn
            .execute(
                "UPDATE local_account SET lock_on_system_lock = ?2 WHERE account_id = ?1;",
                params![account_id, i64::from(enabled)],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Fetches a single message by ID.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn get_message(&self, message_id: &str) -> Result<Option<MessageRecord>> {
        self.conn
            .query_row(
                "SELECT message_id, conversation_id, sender_account_id, sender_device_id,
                        mls_epoch, mls_generation, lamport_clock, body_text,
                        delivery_status, created_at, received_at, delivered_at, read_at
                 FROM messages WHERE message_id = ?1;",
                params![message_id],
                |r| {
                    let ep: i64 = r.get(4)?;
                    let generation: i64 = r.get(5)?;
                    let lc: i64 = r.get(6)?;
                    Ok(MessageRecord {
                        message_id: r.get(0)?,
                        conversation_id: r.get(1)?,
                        sender_account_id: r.get(2)?,
                        sender_device_id: r.get(3)?,
                        mls_epoch: u64::try_from(ep).unwrap_or(0),
                        mls_generation: u32::try_from(generation).unwrap_or(0),
                        lamport_clock: u64::try_from(lc).unwrap_or(0),
                        body_text: r.get(7)?,
                        delivery_status: r.get(8)?,
                        created_at: r.get(9)?,
                        received_at: r.get(10)?,
                        delivered_at: r.get(11)?,
                        read_at: r.get(12)?,
                    })
                },
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))
    }

    /// Deletes a single message (e.g. user discarding a paused branch message).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn delete_message(&self, message_id: &str) -> Result<()> {
        self.conn
            .execute(
                "DELETE FROM messages WHERE message_id = ?1;",
                params![message_id],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Lists all messages across all conversations (used strictly for optional encrypted backup archives).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn list_all_messages(&self) -> Result<Vec<MessageRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT message_id, conversation_id, sender_account_id, sender_device_id,
                        mls_epoch, mls_generation, lamport_clock, body_text,
                        delivery_status, created_at, received_at, delivered_at, read_at
                 FROM messages
                 ORDER BY created_at ASC, lamport_clock ASC;",
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                let ep: i64 = r.get(4)?;
                let generation: i64 = r.get(5)?;
                let lc: i64 = r.get(6)?;
                Ok(MessageRecord {
                    message_id: r.get(0)?,
                    conversation_id: r.get(1)?,
                    sender_account_id: r.get(2)?,
                    sender_device_id: r.get(3)?,
                    mls_epoch: u64::try_from(ep).unwrap_or(0),
                    mls_generation: u32::try_from(generation).unwrap_or(0),
                    lamport_clock: u64::try_from(lc).unwrap_or(0),
                    body_text: r.get(7)?,
                    delivery_status: r.get(8)?,
                    created_at: r.get(9)?,
                    received_at: r.get(10)?,
                    delivered_at: r.get(11)?,
                    read_at: r.get(12)?,
                })
            })
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| SubrosaError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    /// Pauses any queued outbound messages in a conversation when a fork involved membership changes.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn pause_queued_messages_for_membership_change(&self, conversation_id: &str) -> Result<()> {
        self.conn
            .execute(
                "UPDATE messages
                 SET delivery_status = 'paused_membership_changed'
                 WHERE conversation_id = ?1 AND delivery_status = 'queued' AND delivered_at IS NULL;",
                params![conversation_id],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        self.conn
            .execute(
                "UPDATE outbound_queue
                 SET state = 'failed_permanent', last_error_code = 'paused_membership_changed'
                 WHERE conversation_id = ?1
                   AND envelope_kind = 'application'
                   AND state IN ('pending', 'in_flight')
                   AND related_message_id IN (
                       SELECT message_id FROM messages
                       WHERE conversation_id = ?1
                         AND delivery_status = 'paused_membership_changed'
                   );",
                params![conversation_id],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Lists messages for a conversation in chronological + Lamport order.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn list_messages(&self, conversation_id: &str) -> Result<Vec<MessageRecord>> {
        let mut stmt = self.conn.prepare(&format!(
            "{MESSAGE_COLUMNS} WHERE conversation_id=?1 ORDER BY created_at, lamport_clock, rowid"
        ))?;
        let rows = stmt.query_map([conversation_id], message_record)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Liest ältere Nachrichten anhand eines stabilen Cursors, neueste zuerst.
    ///
    /// # Errors
    /// Meldet Datenbankfehler.
    pub fn message_page(&self, chat: &str, before: Option<&str>, limit: u32) -> Result<Vec<MessageRecord>> {
        let cursor = if before.is_some() {
            "AND (created_at,lamport_clock,rowid) < (SELECT created_at,lamport_clock,rowid FROM messages WHERE message_id=?3 AND conversation_id=?1)"
        } else { "" };
        let mut stmt = self.conn.prepare_cached(&format!(
            "{MESSAGE_COLUMNS} WHERE conversation_id=?1 {cursor} ORDER BY created_at DESC, lamport_clock DESC, rowid DESC LIMIT ?2"
        ))?;
        let rows = if let Some(id) = before {
            stmt.query_map(params![chat,limit,id], message_record)?
        } else {
            stmt.query_map(params![chat,limit], message_record)?
        };
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Enqueues a 4-KB-aligned encrypted outbound frame.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] if the SQL `CHECK` constraint fails or SQL errors occur.
    pub fn enqueue_outbound(&self, item: &OutboundQueueItem) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO outbound_queue (
                    queue_id, conversation_id, target_device_id, related_message_id,
                    envelope_kind, padded_payload, state, attempt_count, next_retry_at,
                    last_error_code, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12);",
                params![
                    item.queue_id,
                    item.conversation_id,
                    item.target_device_id,
                    item.related_message_id,
                    item.envelope_kind,
                    item.padded_payload,
                    item.state,
                    i64::from(item.attempt_count),
                    item.next_retry_at,
                    item.last_error_code,
                    item.created_at,
                    item.updated_at,
                ],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Fetches due `pending` queue items (`next_retry_at <= now_unix`).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn list_due_outbound(&self, now_unix: i64) -> Result<Vec<OutboundQueueItem>> {
        self.list_due_outbound_limited(now_unix, i64::MAX)
    }

    /// Fetches up to `limit` due `pending` queue items (`next_retry_at <= now_unix`).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn list_due_outbound_limited(
        &self,
        now_unix: i64,
        limit: i64,
    ) -> Result<Vec<OutboundQueueItem>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT queue_id, conversation_id, target_device_id, related_message_id,
                        envelope_kind, padded_payload, state, attempt_count, next_retry_at,
                        last_error_code, created_at, updated_at
                 FROM outbound_queue
                 WHERE state = 'pending' AND next_retry_at <= ?1
                 ORDER BY CASE WHEN envelope_kind IN ('invite_accept', 'welcome', 'reconnect') THEN 0 ELSE 1 END ASC,
                          next_retry_at ASC, created_at ASC
                 LIMIT ?2;",
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![now_unix, limit], |r| {
                let attempts: i64 = r.get(7)?;
                Ok(OutboundQueueItem {
                    queue_id: r.get(0)?,
                    conversation_id: r.get(1)?,
                    target_device_id: r.get(2)?,
                    related_message_id: r.get(3)?,
                    envelope_kind: r.get(4)?,
                    padded_payload: r.get(5)?,
                    state: r.get(6)?,
                    attempt_count: u32::try_from(attempts).unwrap_or(0),
                    next_retry_at: r.get(8)?,
                    last_error_code: r.get(9)?,
                    created_at: r.get(10)?,
                    updated_at: r.get(11)?,
                })
            })
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| SubrosaError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub(crate) fn retry_outbound_for_device(&self, device_id: &str, now: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE outbound_queue
             SET next_retry_at = ?2
             WHERE target_device_id = ?1 AND state = 'pending' AND next_retry_at > ?2;",
                params![device_id, now],
            )
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        Ok(())
    }

    pub(crate) fn outbound_delivery_details(
        &self,
        conversation_id: &str,
    ) -> Result<std::collections::HashMap<String, String>> {
        let mut stmt = self.conn.prepare(
            "SELECT related_message_id,
                 CASE
                     WHEN MAX(EXISTS(SELECT 1 FROM relay_replica r JOIN relay_sent s USING(queue_id)
                                     WHERE r.queue_id=outbound_queue.queue_id AND r.complete=1
                                       AND s.expires_at>?2))=1 THEN 'relay_stored'
                     WHEN MAX(state = 'pending' AND last_error_code = 'transport_unreachable') = 1
                         THEN 'waiting_for_peer'
                     WHEN MAX(state IN ('pending', 'in_flight')) = 1 THEN 'stored_locally'
                     WHEN MAX(state = 'failed_permanent' AND last_error_code = 'transport_unreachable') = 1
                         THEN 'retry_available'
                     ELSE 'failed'
                 END
             FROM outbound_queue
             WHERE conversation_id = ?1 AND related_message_id IS NOT NULL AND state <> 'acked'
             GROUP BY related_message_id
             UNION ALL
             SELECT m.message_id, 'relay_delivered'
             FROM messages m JOIN relay_message_receipts r USING(message_id)
             WHERE m.conversation_id=?1 AND m.delivery_status='delivered';",
        ).map_err(|err| SubrosaError::Storage(err.to_string()))?;
        let rows = stmt
            .query_map(params![conversation_id,current_unix_ts()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        rows.collect::<rusqlite::Result<_>>()
            .map_err(|err| SubrosaError::Storage(err.to_string()))
    }

    pub(crate) fn retry_failed_outbound(&self, message_id: &str, now: i64) -> Result<bool> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        let affected = self.conn.execute(
            "UPDATE outbound_queue
             SET state = 'pending', attempt_count = 0, next_retry_at = ?2,
                 updated_at = ?2, last_error_code = NULL
             WHERE related_message_id = ?1 AND state = 'failed_permanent'
                 AND last_error_code = 'transport_unreachable'
                 AND EXISTS (SELECT 1 FROM messages WHERE message_id = ?1 AND delivery_status = 'failed')
                 AND EXISTS (SELECT 1 FROM conversation_members
                     WHERE conversation_id = outbound_queue.conversation_id
                         AND device_id = outbound_queue.target_device_id AND membership_state = 'active');",
            params![message_id, now],
        ).map_err(|err| SubrosaError::Storage(err.to_string()))?;
        if affected > 0 {
            self.conn
                .execute(
                    "UPDATE messages SET delivery_status = CASE
                     WHEN delivered_at IS NULL THEN 'queued' ELSE 'sent' END
                 WHERE message_id = ?1;",
                    params![message_id],
                )
                .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        }
        tx.commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        Ok(affected > 0)
    }

    /// Counts all outbound queue items not yet acknowledged or permanently failed.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn count_pending_outbound(&self) -> Result<u32> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM outbound_queue WHERE state IN ('pending', 'in_flight');",
                [],
                |r| r.get(0),
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    /// Resets any leftover `in_flight` queue items back to `pending` on startup.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn recover_stuck_in_flight(&self, now_unix: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE outbound_queue
                 SET state = 'pending', updated_at = ?1
                 WHERE state = 'in_flight';",
                params![now_unix],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Resets `in_flight` queue items that have exceeded `cutoff_unix` back to `pending`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn recover_stale_in_flight(&self, cutoff_unix: i64, now_unix: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE outbound_queue
                 SET state = 'pending', updated_at = ?1
                 WHERE state = 'in_flight' AND updated_at <= ?2;",
                params![now_unix, cutoff_unix],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Resets `next_retry_at` for all `pending` items so a manual sync flushes immediately.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn reset_pending_backoff(&self, now_unix: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE outbound_queue
                 SET next_retry_at = ?1, updated_at = ?1
                 WHERE state = 'pending';",
                params![now_unix],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Returns `true` if `conversation_id` has an unacknowledged handshake envelope.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn has_unacked_handshake(&self, conversation_id: &str) -> Result<bool> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM outbound_queue
                 WHERE conversation_id = ?1
                   AND state IN ('pending', 'in_flight')
                   AND envelope_kind IN ('invite_accept', 'welcome', 'reconnect');",
                params![conversation_id],
                |r| r.get(0),
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(count > 0)
    }

    /// Revokes an ephemeral `invite-hop:*` device entry after handshake delivery.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn revoke_invite_hop_device(&self, device_id: &str) -> Result<()> {
        if !device_id.starts_with("invite-hop:") {
            return Ok(());
        }
        self.conn
            .execute(
                "UPDATE contact_devices
                 SET status = 'revoked'
                 WHERE device_id = ?1;",
                params![device_id],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Updates state and retry scheduling for an outbound queue item.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn update_outbound_state(
        &self,
        queue_id: &str,
        state: &str,
        attempt_count: u32,
        next_retry_at: i64,
        last_error_code: Option<&str>,
        updated_at: i64,
    ) -> Result<()> {
        self.conn
            .execute(
                "UPDATE outbound_queue
                 SET state = ?2, attempt_count = ?3, next_retry_at = ?4,
                     last_error_code = ?5, updated_at = ?6
                 WHERE queue_id = ?1;",
                params![
                    queue_id,
                    state,
                    i64::from(attempt_count),
                    next_retry_at,
                    last_error_code,
                    updated_at,
                ],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Removes an acknowledged `outbound_queue` entry immediately so padded blobs
    /// do not accumulate indefinitely inside `SQLCipher`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn purge_acked_outbound(&self, queue_id: &str) -> Result<()> {
        self.conn
            .execute(
                "DELETE FROM outbound_queue WHERE queue_id = ?1;",
                params![queue_id],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Persists singleton network transport and proxy configuration.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn upsert_network_settings(&self, rec: &NetworkSettingsRecord) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO network_settings (
                    singleton_id, transport_mode, bridge_lines_json, pt_binary_path,
                    proxy_enabled, proxy_scheme, proxy_host, proxy_port,
                    proxy_username, proxy_password, updated_at
                 ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(singleton_id) DO UPDATE SET
                    transport_mode = excluded.transport_mode,
                    bridge_lines_json = excluded.bridge_lines_json,
                    pt_binary_path = excluded.pt_binary_path,
                    proxy_enabled = excluded.proxy_enabled,
                    proxy_scheme = excluded.proxy_scheme,
                    proxy_host = excluded.proxy_host,
                    proxy_port = excluded.proxy_port,
                    proxy_username = excluded.proxy_username,
                    proxy_password = excluded.proxy_password,
                    updated_at = excluded.updated_at;",
                params![
                    rec.transport_mode,
                    rec.bridge_lines_json,
                    rec.pt_binary_path,
                    i64::from(u8::from(rec.proxy_enabled)),
                    rec.proxy_scheme,
                    rec.proxy_host,
                    rec.proxy_port.map(i64::from),
                    rec.proxy_username,
                    rec.proxy_password,
                    rec.updated_at,
                ],
            )
            .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Fetches singleton network settings if configured.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on SQL failure.
    pub fn get_network_settings(&self) -> Result<Option<NetworkSettingsRecord>> {
        self.conn
            .query_row(
                "SELECT transport_mode, bridge_lines_json, pt_binary_path,
                        proxy_enabled, proxy_scheme, proxy_host, proxy_port,
                        proxy_username, proxy_password, updated_at
                 FROM network_settings WHERE singleton_id = 1;",
                [],
                |r| {
                    let proxy_enabled_i64: i64 = r.get(3)?;
                    let port_i64: Option<i64> = r.get(6)?;
                    Ok(NetworkSettingsRecord {
                        transport_mode: r.get(0)?,
                        bridge_lines_json: r.get(1)?,
                        pt_binary_path: r.get(2)?,
                        proxy_enabled: proxy_enabled_i64 != 0,
                        proxy_scheme: r.get(4)?,
                        proxy_host: r.get(5)?,
                        proxy_port: port_i64.and_then(|p| u16::try_from(p).ok()),
                        proxy_username: r.get(7)?,
                        proxy_password: r.get(8)?,
                        updated_at: r.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(|e| SubrosaError::Storage(e.to_string()))
    }
}

/// Returns current UNIX epoch seconds.
#[must_use]
pub fn current_unix_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn key_a() -> SecretBox<[u8; 32]> {
        SecretBox::new(Box::new([0x3Au8; 32]))
    }

    fn key_b() -> SecretBox<[u8; 32]> {
        SecretBox::new(Box::new([0x7Bu8; 32]))
    }

    #[test]
    fn history_cursor_handles_ties_and_new_arrivals() -> Result<()> {
        let db = Storage::open_in_memory(&key_a())?;
        db.connection().execute_batch(
            "INSERT INTO conversations(conversation_id,mls_group_id,ui_kind,ciphersuite_id,state,created_at,updated_at)
             VALUES('chat',X'00','direct',1,'active',0,0);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<53)
             INSERT INTO messages(message_id,conversation_id,sender_account_id,sender_device_id,
                 mls_epoch,mls_generation,lamport_clock,body_text,delivery_status,created_at,received_at)
             SELECT printf('m%02d',i),'chat','a','d',1,1,1,'Test','delivered',0,0 FROM n;"
        )?;
        let page = db.message_page("chat", None, 51)?;
        assert_eq!(page.len(), 51);
        assert_eq!(page[0].message_id, "m53");
        db.connection().execute("UPDATE messages SET created_at=1 WHERE message_id='m01'", [])?;
        let older = db.message_page("chat", Some(&page[49].message_id), 51)?;
        assert_eq!(older.iter().map(|m| m.message_id.as_str()).collect::<Vec<_>>(), ["m03","m02"]);
        Ok(())
    }

    #[test]
    fn sqlcipher_encrypts_on_disk_and_rejects_wrong_key() -> Result<()> {
        let dir = tempdir()?;
        let db_path = dir.path().join("subrosa.db");
        let canary = "TOP_SECRET_CANARY_STRING_99887766";

        {
            let storage = Storage::open(&db_path, &key_a())?;
            storage.upsert_conversation(&ConversationRecord {
                conversation_id: "conv-1".into(),
                mls_group_id: vec![1, 2, 3, 4],
                ui_kind: "direct".into(),
                title: Some("Alice".into()),
                ciphersuite_id: 0x004D,
                current_epoch: 0,
                epoch_authenticator: None,
                head_commit_id: None,
                state: "active".into(),
                created_at: 100,
                updated_at: 100,
            })?;
            storage.insert_message(&MessageRecord {
                message_id: "msg-1".into(),
                conversation_id: "conv-1".into(),
                sender_account_id: "acc-alice".into(),
                sender_device_id: "dev-alice-1".into(),
                mls_epoch: 0,
                mls_generation: 0,
                lamport_clock: 1,
                body_text: canary.into(),
                delivery_status: "delivered".into(),
                created_at: 101,
                received_at: 101,
                delivered_at: None,
                read_at: None,
            })?;
        }

        // Raw SQLCipher database file must NOT contain plaintext canary.
        let raw_bytes = std::fs::read(&db_path)?;
        assert!(
            !raw_bytes
                .windows(canary.len())
                .any(|w| w == canary.as_bytes()),
            "plaintext canary leaked to encrypted SQLCipher file on disk"
        );

        // Wrong key must be rejected immediately.
        assert!(matches!(
            Storage::open(&db_path, &key_b()),
            Err(SubrosaError::InvalidMasterPassword)
        ));

        // Right key reads the message back intact.
        let reopened = Storage::open(&db_path, &key_a())?;
        let msgs = reopened.list_messages("conv-1")?;
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].body_text, canary);
        Ok(())
    }

    #[test]
    fn outbound_queue_enforces_4kb_alignment_at_sql_level() -> Result<()> {
        let storage = Storage::open_in_memory(&key_a())?;
        storage.upsert_conversation(&ConversationRecord {
            conversation_id: "conv-q".into(),
            mls_group_id: vec![9, 9, 9],
            ui_kind: "group".into(),
            title: Some("Team".into()),
            ciphersuite_id: 0x004D,
            current_epoch: 0,
            epoch_authenticator: None,
            head_commit_id: None,
            state: "active".into(),
            created_at: 1,
            updated_at: 1,
        })?;

        let bad_item = OutboundQueueItem {
            queue_id: "q-bad".into(),
            conversation_id: "conv-q".into(),
            target_device_id: "dev-2".into(),
            related_message_id: None,
            envelope_kind: "application".into(),
            padded_payload: vec![0u8; 4095],
            state: "pending".into(),
            attempt_count: 0,
            next_retry_at: 1,
            last_error_code: None,
            created_at: 1,
            updated_at: 1,
        };
        assert!(storage.enqueue_outbound(&bad_item).is_err());

        let good_item = OutboundQueueItem {
            queue_id: "q-good".into(),
            padded_payload: vec![0xAAu8; 4096],
            ..bad_item
        };
        storage.enqueue_outbound(&good_item)?;
        assert_eq!(storage.list_due_outbound(10)?.len(), 1);
        Ok(())
    }

    #[test]
    fn migration_v2_enforces_single_use_invite_consumption_and_extended_statuses() -> Result<()> {
        let storage = Storage::open_in_memory(&key_a())?;
        storage.upsert_conversation(&ConversationRecord {
            conversation_id: "conv-m2".into(),
            mls_group_id: vec![5, 5, 5],
            ui_kind: "direct".into(),
            title: None,
            ciphersuite_id: 0x004D,
            current_epoch: 0,
            epoch_authenticator: None,
            head_commit_id: None,
            state: "active".into(),
            created_at: 1,
            updated_at: 1,
        })?;
        storage.insert_message(&MessageRecord {
            message_id: "sys-1".into(),
            conversation_id: "conv-m2".into(),
            sender_account_id: "system".into(),
            sender_device_id: "system".into(),
            mls_epoch: 0,
            mls_generation: 0,
            lamport_clock: 1,
            body_text: "Sitzungsschlüssel erneuert – Identität bestätigt".into(),
            delivery_status: "system_notice".into(),
            created_at: 2,
            received_at: 2,
            delivered_at: None,
            read_at: None,
        })?;

        let secret_hash = vec![0xABu8; 32];
        storage.insert_one_time_invite(&OneTimeInviteRecord {
            invite_id: "inv-1".into(),
            invite_secret_hash: secret_hash.clone(),
            invite_endpoint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"
                .into(),
            mls_key_package_bytes: vec![1, 2, 3],
            expires_at: 1_000,
            consumed_at: None,
            created_at: 100,
        })?;
        assert_eq!(storage.count_active_invites(500)?, 1);

        // Expired attempt returns None.
        assert!(
            storage
                .consume_one_time_invite_by_secret_hash(&secret_hash, 1_500)?
                .is_none()
        );

        // First valid consumption succeeds.
        assert!(
            storage
                .consume_one_time_invite_by_secret_hash(&secret_hash, 500)?
                .is_some()
        );
        assert_eq!(storage.count_active_invites(500)?, 0);

        // Replay must fail immediately.
        assert!(
            storage
                .consume_one_time_invite_by_secret_hash(&secret_hash, 501)?
                .is_none()
        );
        Ok(())
    }
}
