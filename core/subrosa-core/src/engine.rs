//! High-level Subrosa messaging engine uniting keystore, `SQLCipher`, two-tier identity
//! (`RootIdentityKey` + `DeviceCert`), single-use Zero-Metadata invites, encrypted backups
//! + silent re-sync, MLS (`X-Wing`), PQ-hybrid envelopes, offline queue, and Arti transport.

mod deletion;
mod relay;
pub use deletion::TOMBSTONE_TTL_SECS;
pub(crate) mod file_transfer;

use std::collections::{BTreeSet, HashMap};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openmls::prelude::CredentialWithKey;
use openmls_basic_credential::SignatureKeyPair;
use rand::Rng;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512_256};
use tracing::info;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::{
    backup::{
        BackupArchivedMessage, BackupContact, BackupContactDevice, BackupConversation,
        BackupKdfParams, BackupPayload, open_backup_container, seal_backup_container,
    },
    crypto::{
        DeviceSigningKey, PqTransportKeypair, PqTransportPublicKey, compute_verification_code,
        decode_wire, encode_wire, pack_jit_outbound_payload, pad_to_randomized_bucket,
        seal_pq_envelope, unpad_from_block_size,
    },
    error::{Result, SubrosaError},
    identity::{
        CompactInviteToken, DeviceCert, INVITE_BUNDLE_VERSION, InviteFetchRequest,
        OneTimeInviteToken, RootIdentityKey, compute_verification_emojis, hash_invite_secret,
        hash_root_pubkey_pin,
    },
    keystore::{
        KeyStoreBackend, KeyStoreProvider, MasterKeyMaterial, unwrap_secret_bytes,
        wrap_secret_bytes,
    },
    mls::{
        ForkStatus, MlsService, ProcessedMlsEvent, ProposedLeaf, SUBROSA_CIPHERSUITE,
        SubrosaMlsProvider, detect_fork,
    },
    queue::{FrameSender, QueueBatchStats, prepare_payload, process_due_queue_items},
    storage::{
        ContactDeviceRecord, ContactRecord, ConversationMemberRecord, ConversationRecord,
        LocalAccountRecord, LocalDeviceRecord, MessageRecord, NetworkSettingsRecord,
        OneTimeInviteRecord, OutboundQueueItem, Storage, current_unix_ts,
    },
    transport::{
        EndpointHandle, FallbackPolicy, InviteStreamReply, NetworkConfig, ProxyConfig,
        TransportMode, derive_onion_endpoint_from_seed,
    },
};

const SYSTEM_KEY_NOTICE: &str = "Sitzungsschlüssel erneuert – Identität bestätigt";

/// Placeholder endpoint assigned to a brand-new profile before the overlay node finishes bootstrapping.
pub const PENDING_ENDPOINT_PLACEHOLDER: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";

/// Identifies a group member for full-mesh routing and verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberCertEntry {
    /// Member account identifier.
    pub account_id: String,
    /// Member E2EE display name (or placeholder prior to first message).
    pub display_name: String,
    /// Hybrid-signed device certificate bound to the member's pinned `RootIdentityKey`.
    pub device_cert: DeviceCert,
}

/// Encrypted payload transmitted inside the outer 4-KB-aligned ML-KEM-1024 + X25519 envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireEnvelope {
    /// Zero-Metadata one-time invite acceptance routed to the invite `.onion`.
    InviteAccept {
        /// Envelope version.
        version: u16,
        /// One-time 256-bit secret matching the recipient's `one_time_invites` record.
        #[serde(with = "crate::crypto::wire_bytes")]
        invite_secret_b64: String,
        /// Application conversation UUID.
        conversation_id: String,
        /// MLS group ID (base64url).
        #[serde(with = "crate::crypto::wire_bytes")]
        mls_group_id_b64: String,
        /// UI presentation hint (`direct` or `group`).
        ui_kind: String,
        /// Optional group title.
        title: Option<String>,
        /// Sender account ID.
        sender_account_id: String,
        /// Sender E2EE display name (never sent on the plaintext invite).
        sender_display_name: String,
        /// Sender signed `DeviceCert`.
        sender_device_cert: DeviceCert,
        /// All active member device IDs known at welcome time.
        member_devices: Vec<(String, String)>,
        /// Signed `DeviceCert`s of all active group members (for serverless full-mesh routing).
        #[serde(default)]
        member_certs: Vec<MemberCertEntry>,
        /// Serialized MLS Welcome bytes (base64url).
        #[serde(with = "crate::crypto::wire_bytes")]
        welcome_b64: String,
    },
    /// Initial or silent-resync MLS Welcome adding a device to a conversation group.
    Welcome {
        /// Application conversation UUID.
        conversation_id: String,
        /// MLS group ID (base64url).
        #[serde(with = "crate::crypto::wire_bytes")]
        mls_group_id_b64: String,
        /// UI presentation hint (`direct` or `group`).
        ui_kind: String,
        /// Optional group title.
        title: Option<String>,
        /// Sender account ID.
        sender_account_id: String,
        /// Sender display name shared inside the encrypted envelope.
        #[serde(default)]
        sender_display_name: Option<String>,
        /// All active member device IDs known at welcome time.
        member_devices: Vec<(String, String)>,
        /// Signed `DeviceCert`s of all active group members (for serverless full-mesh routing).
        #[serde(default)]
        member_certs: Vec<MemberCertEntry>,
        /// Serialized MLS Welcome bytes (base64url).
        #[serde(with = "crate::crypto::wire_bytes")]
        welcome_b64: String,
        /// Sender's signed device certificate.
        sender_device_cert: DeviceCert,
    },
    /// Encrypted MLS Commit advancing group epoch.
    Commit {
        /// Conversation ID.
        conversation_id: String,
        /// Sender device ID.
        sender_device_id: String,
        /// Serialized MLS Commit bytes (base64url).
        #[serde(with = "crate::crypto::wire_bytes")]
        commit_b64: String,
        /// Newly added `(account_id, device_id)` pairs included in this Commit.
        #[serde(default)]
        member_devices: Vec<(String, String)>,
        /// Signed `DeviceCert`s for newly added members so existing peers can route to them.
        #[serde(default)]
        member_certs: Vec<MemberCertEntry>,
    },
    /// Encrypted MLS Application text message.
    ApplicationText {
        /// Conversation ID.
        conversation_id: String,
        /// Idempotent message UUID.
        message_id: String,
        /// Sender account ID.
        sender_account_id: String,
        /// Sender device ID.
        sender_device_id: String,
        /// Sender's MLS epoch for distinguishing delayed Commits (`RemoteAhead`) from true forks.
        #[serde(default)]
        mls_epoch: Option<u64>,
        /// Sender's current epoch authenticator (for fork detection).
        #[serde(with = "crate::crypto::wire_bytes")]
        epoch_authenticator_b64: String,
        /// Serialized MLS `PrivateMessage` ciphertext (base64url).
        #[serde(with = "crate::crypto::wire_bytes")]
        mls_ciphertext_b64: String,
    },
    /// MLS-authenticated direct-chat file protocol, version 1.
    FileV1 {
        conversation_id: String,
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
    },
    /// Authenticated live rotation of the sender's outer `ML-KEM-1024 + X25519` transport keys.
    TransportKeyUpdate {
        /// Protocol version (`1`).
        version: u16,
        /// Sender account ID.
        sender_account_id: String,
        /// Newly dual-signed `DeviceCert` (`sequence_number > prior`) carrying fresh PQ transport keys.
        device_cert: DeviceCert,
    },
    /// End-to-end MLS-encrypted read receipt confirming when messages were viewed.
    ReadReceipt {
        /// Conversation ID.
        conversation_id: String,
        /// Reader account ID.
        sender_account_id: String,
        /// Reader device ID.
        sender_device_id: String,
        /// Serialized MLS `PrivateMessage` ciphertext carrying `ReadReceiptPayload` (base64url).
        #[serde(with = "crate::crypto::wire_bytes")]
        mls_ciphertext_b64: String,
    },
    /// Authenticated silent re-sync sent after restoring from an encrypted backup.
    Reconnect {
        /// Protocol version (`1`).
        version: u16,
        /// Sender display name (E2EE).
        sender_display_name: String,
        /// Newly signed `DeviceCert` with `sequence_number > prior`.
        device_cert: DeviceCert,
        /// Fresh single-use MLS `KeyPackage` (base64url).
        #[serde(with = "crate::crypto::wire_bytes")]
        fresh_key_package_b64: String,
        /// Known conversation UUIDs shared with the recipient.
        conversation_ids: Vec<String>,
    },
    /// MLS-authentifiziertes Löschen von Nachrichten bzw. des Verlaufs für alle Teilnehmer.
    MessageDelete {
        /// Chat-ID.
        conversation_id: String,
        /// MLS-Ciphertext mit der Löschanweisung.
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
    },
    /// MLS-authentifizierte Steuerdaten für die Kreis-Zustellung.
    RelayControlV1 {
        /// Gemeinsamer Direktchat.
        conversation_id: String,
        /// MLS-Nutzlast.
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
    },
    /// Einlieferung oder Bestätigung der Ablage beim Halter.
    RelayDepositV1 {
        /// Gemeinsamer Direktchat.
        conversation_id: String,
        /// MLS-Nutzlast.
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
    },
    /// Abrufanfrage oder Antwortseite eines Halters.
    RelayFetchV1 {
        /// Gemeinsamer Direktchat.
        conversation_id: String,
        /// MLS-Nutzlast.
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
    },
}

/// Result of processing an inbound wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundAction {
    /// Steuerdaten für die Kreis-Zustellung wurden verarbeitet.
    RelayUpdated,
    /// Nachrichten oder der Verlauf eines Chats wurden auf Wunsch eines Teilnehmers gelöscht.
    MessagesDeleted(String),
    FileTransferUpdated,
    /// Joined a conversation group from a Welcome message.
    JoinedConversation(String),
    /// Re-joined an existing conversation after silent backup restore.
    ResyncedConversation(String),
    /// Applied an epoch-advancing MLS Commit.
    EpochAdvanced {
        /// Conversation ID.
        conversation_id: String,
        /// New epoch.
        new_epoch: u64,
    },
    /// Decrypted and persisted a new text message.
    MessageReceived {
        /// Conversation ID.
        conversation_id: String,
        /// Message ID.
        message_id: String,
    },
    /// Processed an encrypted read receipt confirming one or more outgoing messages were viewed.
    ReadReceiptReceived {
        /// Conversation ID.
        conversation_id: String,
        /// Number of outgoing messages newly marked as seen (`0` if receipts disabled).
        count: usize,
    },
    /// Detected a state fork requiring Stage-2 fork resolution.
    ForkDetected(String),
    /// Accepted an authenticated `Reconnect` cert and rotated MLS leaves silently.
    ReconnectApplied {
        /// Remote contact account ID.
        contact_account_id: String,
        /// Accepted certificate sequence number.
        new_sequence: u64,
        /// Number of shared conversations updated.
        conversations_updated: usize,
    },
    /// Rejected a stale or conflicting `DeviceCert` sequence number.
    CertSequenceConflict {
        /// Remote contact account ID.
        contact_account_id: String,
        /// Sequence number received.
        received_seq: u64,
        /// Highest known sequence number already accepted.
        known_seq: u64,
    },
    /// Accepted an authenticated live rotation of a contact's outer PQ transport keys.
    TransportKeyRotated {
        /// Remote contact account ID.
        contact_account_id: String,
        /// New accepted certificate sequence number.
        new_sequence: u64,
    },
}

/// Maximum UTF-8 byte length of a single user text message (16 KB).
pub const MAX_MESSAGE_TEXT_BYTES: usize = 16_384;

/// Automatic outer `ML-KEM-1024 + X25519` transport key rotation interval (24 hours).
pub const OUTER_KEY_ROTATION_INTERVAL_SECS: i64 = 86_400;

/// In-memory grace window for retaining the prior outer transport keypair while in-flight
/// Tor frames drain, zeroized automatically once elapsed or on profile lock (10 minutes).
pub const OUTER_KEY_GRACE_WINDOW_SECS: i64 = 600;

/// Uses the greater of `prev_seq + 1` and the Unix timestamp shifted left by 16 bits.
/// A restore uses a one-second lead over ordinary rotations. Ordering after restore depends
/// on the restoring device's clock relative to the device that issued the newer certificates.
fn next_monotonic_cert_seq(prev_seq: u64, now_unix: i64, is_restore: bool) -> u64 {
    let ts = u64::try_from(now_unix.max(1)).unwrap_or(1);
    let effective_ts = if is_restore { ts.saturating_add(1) } else { ts };
    let floor = effective_ts.saturating_mul(65_536);
    prev_seq.saturating_add(1).max(floor)
}

/// Unlocked local Subrosa engine managing identity, MLS groups, backup/re-sync, and queue persistence.
pub struct SubrosaEngine {
    storage: Storage,
    master_keys: MasterKeyMaterial,
    device_seed: SecretBox<[u8; 32]>,
    pq_keys: PqTransportKeypair,
    previous_pq_keys: Option<PqTransportKeypair>,
    previous_pq_keys_expires_at: Option<i64>,
    last_outer_rotation_at: i64,
    signing_key: DeviceSigningKey,
    local_account: LocalAccountRecord,
    local_device: LocalDeviceRecord,
}

impl std::fmt::Debug for SubrosaEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubrosaEngine")
            .field("account_id", &self.local_account.account_id)
            .field("device_id", &self.local_device.device_id)
            .finish_non_exhaustive()
    }
}

impl SubrosaEngine {
    /// Opens an existing encrypted profile or initializes a brand-new local two-tier identity.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if master password verification, `SQLCipher` unlock, or key generation fails.
    pub fn open_or_initialize(
        db_path: &std::path::Path,
        salt_path: &std::path::Path,
        keystore: &dyn KeyStoreProvider,
        display_name: &str,
        device_label: &str,
        endpoint: &EndpointHandle,
    ) -> Result<Self> {
        let salt = read_or_create_salt(salt_path)?;
        let master_keys = keystore.unlock_master_keys(&salt)?;
        Self::open_or_initialize_with_keys(
            db_path,
            &salt,
            master_keys,
            keystore,
            display_name,
            device_label,
            endpoint,
        )
    }

    /// Opens whichever profile slot the keystore's password decrypts, deriving the keys once.
    ///
    /// Returns the slot index with the engine. Placeholders and profiles with another password
    /// are skipped without being modified.
    ///
    /// # Errors
    /// Returns [`SubrosaError::InvalidMasterPassword`] if no slot opens.
    pub fn open_any_slot(
        slot_paths: &[std::path::PathBuf],
        salt_path: &std::path::Path,
        keystore: &dyn KeyStoreProvider,
        endpoint: &EndpointHandle,
    ) -> Result<(usize, Self)> {
        let salt = read_existing_salt(salt_path)?;
        let master_keys = keystore.unlock_master_keys(&salt)?;
        for (slot, path) in slot_paths.iter().enumerate() {
            let Ok(storage) = Storage::open_existing(path, master_keys.db_key()) else {
                continue;
            };
            if let (Some(account), Some(device)) =
                (storage.get_local_account()?, storage.get_local_device()?)
            {
                let engine =
                    Self::finish_unlock(storage, master_keys, account, device, keystore, endpoint)?;
                return Ok((slot, engine));
            }
        }
        Err(SubrosaError::InvalidMasterPassword)
    }

    /// Whether the keystore's password opens the database at `db_path`. Never creates a file.
    ///
    /// # Errors
    /// Returns an error if the salt is missing or key derivation fails.
    pub fn password_opens(
        db_path: &std::path::Path,
        salt_path: &std::path::Path,
        keystore: &dyn KeyStoreProvider,
    ) -> Result<bool> {
        let salt = read_existing_salt(salt_path)?;
        let master_keys = keystore.unlock_master_keys(&salt)?;
        Ok(Storage::open_existing(db_path, master_keys.db_key()).is_ok())
    }

    fn open_or_initialize_with_keys(
        db_path: &std::path::Path,
        salt: &[u8; 32],
        master_keys: MasterKeyMaterial,
        keystore: &dyn KeyStoreProvider,
        display_name: &str,
        device_label: &str,
        endpoint: &EndpointHandle,
    ) -> Result<Self> {
        let storage = Storage::open(db_path, master_keys.db_key())?;

        if let (Some(account), Some(device)) =
            (storage.get_local_account()?, storage.get_local_device()?)
        {
            return Self::finish_unlock(storage, master_keys, account, device, keystore, endpoint);
        }

        let now = current_unix_ts();
        let account_id = format!("acc-{}", Uuid::new_v4());
        let device_id = format!("dev-{}", Uuid::new_v4());

        let (mut root_seed, root_key) = RootIdentityKey::generate()?;
        let wrapped_root_seed =
            wrap_secret_bytes(&master_keys, &format!("root:{account_id}"), &root_seed)?;
        root_seed.zeroize();

        let mut onion_seed = [0u8; 32];
        rand::rng().fill_bytes(&mut onion_seed);
        let wrapped_onion_seed =
            wrap_secret_bytes(&master_keys, &format!("onion:{account_id}"), &onion_seed)?;
        let initial_endpoint = if endpoint.as_str() == PENDING_ENDPOINT_PLACEHOLDER {
            derive_onion_endpoint_from_seed(&onion_seed)?
        } else {
            endpoint.clone()
        };
        onion_seed.zeroize();

        let mut raw_dev_seed = [0u8; 32];
        rand::rng().fill_bytes(&mut raw_dev_seed);
        let wrapped_device_seed = keystore.wrap_seed(&master_keys, &device_id, &raw_dev_seed)?;
        let device_seed = SecretBox::new(Box::new(raw_dev_seed));
        raw_dev_seed.zeroize();

        let pq_keys = PqTransportKeypair::from_device_seed(device_seed.expose_secret())?;
        let signing_key = DeviceSigningKey::from_device_seed(device_seed.expose_secret())?;

        let mls_signature_pubkey = {
            let provider = SubrosaMlsProvider::new(storage.connection())?;
            MlsService::create_device_signature_keypair(&provider)?
                .public()
                .to_vec()
        };

        let init_seq = next_monotonic_cert_seq(0, now, false);
        let cert = DeviceCert::sign_new(
            &root_key,
            &device_id,
            &signing_key.public_key_bytes(),
            &pq_keys.public_key().x25519_pk,
            &pq_keys.public_key().mlkem1024_ek,
            &mls_signature_pubkey,
            &initial_endpoint,
            now,
            init_seq,
            false,
        )?;
        let cert_bytes =
            serde_json::to_vec(&cert).map_err(|_| SubrosaError::Serialization("cert encode"))?;

        let local_account = LocalAccountRecord {
            account_id: account_id.clone(),
            display_name: display_name.to_owned(),
            root_signing_pubkey: root_key.verifying_key_bytes(),
            wrapped_root_seed: Some(wrapped_root_seed),
            root_cert_sequence: init_seq,
            wrapped_onion_seed: Some(wrapped_onion_seed),
            created_at: now,
        };
        drop(root_key);

        let local_device = LocalDeviceRecord {
            device_id,
            account_id,
            device_label: device_label.to_owned(),
            signing_pubkey_ed25519: signing_key.public_key_bytes().to_vec(),
            transport_pubkey_x25519: pq_keys.public_key().x25519_pk.to_vec(),
            transport_pubkey_mlkem1024: pq_keys.public_key().mlkem1024_ek.clone(),
            endpoint_handle: initial_endpoint.as_str().to_owned(),
            keystore_backend: KeyStoreBackend::Argon2MasterPassword,
            key_wrapping_salt: salt.to_vec(),
            wrapped_device_seed,
            device_cert_seq: init_seq,
            device_cert_bytes: Some(cert_bytes),
            mls_signature_pubkey: Some(mls_signature_pubkey),
            created_at: now,
        };

        storage.upsert_local_account(&local_account)?;
        storage.upsert_local_device(&local_device)?;
        seed_default_network_settings(&storage, now)?;

        info!(device_id = %local_device.device_id, "initialized new local profile");
        Ok(Self {
            storage,
            master_keys,
            device_seed,
            pq_keys,
            previous_pq_keys: None,
            previous_pq_keys_expires_at: None,
            last_outer_rotation_at: now,
            signing_key,
            local_account,
            local_device,
        })
    }

    fn finish_unlock(
        storage: Storage,
        master_keys: MasterKeyMaterial,
        mut account: LocalAccountRecord,
        mut device: LocalDeviceRecord,
        keystore: &dyn KeyStoreProvider,
        endpoint: &EndpointHandle,
    ) -> Result<Self> {
        let device_seed =
            keystore.unwrap_seed(&master_keys, &device.device_id, &device.wrapped_device_seed)?;
        let pq_keys = PqTransportKeypair::from_device_seed(device_seed.expose_secret())?;
        let signing_key = DeviceSigningKey::from_device_seed(device_seed.expose_secret())?;

        let mut account_dirty = false;
        let mut device_dirty = false;

        if account.wrapped_root_seed.is_none() {
            let (mut root_seed, root_key) = RootIdentityKey::generate()?;
            let wrapped_root_seed = wrap_secret_bytes(
                &master_keys,
                &format!("root:{}", account.account_id),
                &root_seed,
            )?;
            root_seed.zeroize();
            account.root_signing_pubkey = root_key.verifying_key_bytes();
            account.wrapped_root_seed = Some(wrapped_root_seed);
            account.root_cert_sequence = account.root_cert_sequence.max(1);
            account_dirty = true;
            device.device_cert_bytes = None;
            device_dirty = true;
        } else if account.root_signing_pubkey.len() != crate::identity::HYBRID_ROOT_PUBKEY_LEN
            && let Some(ref wrapped) = account.wrapped_root_seed
        {
            let seed = unwrap_secret_bytes(
                &master_keys,
                &format!("root:{}", account.account_id),
                wrapped,
            )?;
            let root_key = RootIdentityKey::from_seed(seed.expose_secret())?;
            account.root_signing_pubkey = root_key.verifying_key_bytes();
            account_dirty = true;
            device.device_cert_bytes = None;
            device_dirty = true;
        }

        let has_mls_key = {
            let provider = SubrosaMlsProvider::new(storage.connection())?;
            device
                .mls_signature_pubkey
                .as_deref()
                .is_some_and(|pk| MlsService::load_signature_keypair(&provider, pk).is_ok())
        };
        if !has_mls_key {
            // Profiles created before DeviceCert v3 get their stable MLS key now; the
            // certificate is re-signed below so it commits to that key.
            let provider = SubrosaMlsProvider::new(storage.connection())?;
            let pair = MlsService::create_device_signature_keypair(&provider)?;
            device.mls_signature_pubkey = Some(pair.public().to_vec());
            device.device_cert_bytes = None;
            device_dirty = true;
        }

        if endpoint.as_str() != PENDING_ENDPOINT_PLACEHOLDER
            && device.endpoint_handle != endpoint.as_str()
        {
            endpoint.as_str().clone_into(&mut device.endpoint_handle);
            device.device_cert_bytes = None;
            device_dirty = true;
        }

        if account_dirty {
            storage.upsert_local_account(&account)?;
        }
        if device_dirty {
            storage.upsert_local_device(&device)?;
        }

        info!(device_id = %device.device_id, "unlocked existing local profile");
        let last_rot = device
            .device_cert_bytes
            .as_deref()
            .and_then(|b| serde_json::from_slice::<DeviceCert>(b).ok())
            .map_or(device.created_at, |cert| cert.issued_at);
        let mut engine = Self {
            storage,
            master_keys,
            device_seed,
            pq_keys,
            previous_pq_keys: None,
            previous_pq_keys_expires_at: None,
            last_outer_rotation_at: last_rot,
            signing_key,
            local_account: account,
            local_device: device,
        };
        if engine.local_device.endpoint_handle != PENDING_ENDPOINT_PLACEHOLDER
            && engine.local_device.device_cert_bytes.is_none()
        {
            let _ = engine.current_or_sign_device_cert()?;
        }
        Ok(engine)
    }

    /// Borrows the underlying `SQLCipher` storage.
    #[must_use]
    pub const fn storage(&self) -> &Storage {
        &self.storage
    }

    /// Returns the local device identifier.
    #[must_use]
    pub fn local_device_id(&self) -> &str {
        &self.local_device.device_id
    }

    /// Returns the local account identifier.
    #[must_use]
    pub fn local_account_id(&self) -> &str {
        &self.local_account.account_id
    }

    /// Returns the human-readable local display name.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.local_account.display_name
    }

    /// Returns the local hybrid root signing public key (`Ed25519 || ML-DSA-87`).
    #[must_use]
    pub fn local_root_pubkey(&self) -> &[u8] {
        &self.local_account.root_signing_pubkey
    }

    /// Returns the human-readable local device label.
    #[must_use]
    pub fn local_device_label(&self) -> &str {
        &self.local_device.device_label
    }

    /// Returns `true` once a non-placeholder v3 overlay endpoint is bound to this device.
    #[must_use]
    pub fn has_live_endpoint(&self) -> bool {
        self.local_device.endpoint_handle != PENDING_ENDPOINT_PLACEHOLDER
    }

    /// Returns the persisted `DeviceCert` sequence number of this installation.
    #[must_use]
    pub const fn local_cert_sequence(&self) -> u64 {
        self.local_device.device_cert_seq
    }

    /// Returns the unwrapped 32-byte Onion Service identity seed if configured for deterministic startup.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Keystore`] if seed decryption fails.
    pub fn unwrap_onion_seed(&self) -> Result<Option<SecretBox<[u8; 32]>>> {
        let Some(ref wrapped) = self.local_account.wrapped_onion_seed else {
            return Ok(None);
        };
        let aad = format!("onion:{}", self.local_account.account_id);
        let seed = unwrap_secret_bytes(&self.master_keys, &aad, wrapped)?;
        Ok(Some(seed))
    }

    /// Unlocks the persisted `RootIdentityKey` momentarily for signing certs or exporting backups.
    fn unlock_root_key(&self) -> Result<RootIdentityKey> {
        let wrapped = self
            .local_account
            .wrapped_root_seed
            .as_ref()
            .ok_or(SubrosaError::Keystore("missing wrapped root identity seed"))?;
        let aad = format!("root:{}", self.local_account.account_id);
        let seed = unwrap_secret_bytes(&self.master_keys, &aad, wrapped)?;
        RootIdentityKey::from_seed(seed.expose_secret())
    }

    /// Returns the local signed [`DeviceCert`], re-signing it when it is missing or outdated.
    ///
    /// A re-signed certificate always gets a higher sequence number, so peers never see two
    /// different certificates with the same sequence.
    fn current_or_sign_device_cert(&mut self) -> Result<DeviceCert> {
        let mls_pubkey = self.device_mls_signature_pubkey()?.to_vec();
        if let Some(ref bytes) = self.local_device.device_cert_bytes
            && let Ok(cert) = serde_json::from_slice::<DeviceCert>(bytes)
            && cert.device_endpoint_onion == self.local_device.endpoint_handle
            && cert.binds_mls_signature_key(&mls_pubkey)
        {
            return Ok(cert);
        }
        let root_key = self.unlock_root_key()?;
        let ep = EndpointHandle::parse(&self.local_device.endpoint_handle)?;
        let now = current_unix_ts();
        let new_seq = next_monotonic_cert_seq(
            self.local_account
                .root_cert_sequence
                .max(self.local_device.device_cert_seq),
            now,
            false,
        );
        let cert = DeviceCert::sign_new(
            &root_key,
            &self.local_device.device_id,
            &self.local_device.signing_pubkey_ed25519,
            &self.local_device.transport_pubkey_x25519,
            &self.local_device.transport_pubkey_mlkem1024,
            &mls_pubkey,
            &ep,
            now,
            new_seq,
            false,
        )?;
        drop(root_key);
        let bytes =
            serde_json::to_vec(&cert).map_err(|_| SubrosaError::Serialization("cert encode"))?;
        let mut next_account = self.local_account.clone();
        let mut next_device = self.local_device.clone();
        next_account.root_cert_sequence = new_seq;
        next_device.device_cert_seq = new_seq;
        next_device.device_cert_bytes = Some(bytes);
        let transaction = self
            .storage
            .connection()
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        self.storage.upsert_local_account(&next_account)?;
        self.storage.upsert_local_device(&next_device)?;
        transaction
            .commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        self.local_account = next_account;
        self.local_device = next_device;
        Ok(cert)
    }

    fn device_mls_signature_pubkey(&self) -> Result<&[u8]> {
        self.local_device
            .mls_signature_pubkey
            .as_deref()
            .ok_or_else(|| SubrosaError::Mls("missing device mls signature key".into()))
    }

    /// Loads this device's stable, certified MLS signature key pair.
    fn device_mls_signer(&self, provider: &SubrosaMlsProvider<'_>) -> Result<SignatureKeyPair> {
        MlsService::load_signature_keypair(provider, self.device_mls_signature_pubkey()?)
    }

    /// Builds a fresh `KeyPackage` for this device, signed with its certified MLS key.
    fn own_key_package(
        &self,
        provider: &SubrosaMlsProvider<'_>,
    ) -> Result<(CredentialWithKey, SignatureKeyPair, Vec<u8>)> {
        let signer = self.device_mls_signer(provider)?;
        let (cred, kp_bytes) = MlsService::generate_key_package(
            provider,
            self.local_device.device_id.as_bytes(),
            &signer,
        )?;
        Ok((cred, signer, kp_bytes))
    }

    /// Updates and persists the device's live v3 `.onion` endpoint handle (re-signing `DeviceCert`).
    ///
    /// # Errors
    /// Returns [`SubrosaError`] on DB or signing failure.
    pub fn update_local_endpoint(&mut self, endpoint: &EndpointHandle) -> Result<()> {
        if self.local_device.endpoint_handle != endpoint.as_str() {
            endpoint
                .as_str()
                .clone_into(&mut self.local_device.endpoint_handle);
            self.local_device.device_cert_bytes = None;
            self.storage.upsert_local_device(&self.local_device)?;
        }
        if self.local_account.wrapped_root_seed.is_some() {
            let _ = self.current_or_sign_device_cert()?;
        }
        Ok(())
    }

    /// Returns whether sending/displaying E2EE read receipts is enabled for this profile.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on query failure.
    pub fn read_receipts_enabled(&self) -> Result<bool> {
        self.storage
            .get_read_receipts_enabled(&self.local_account.account_id)
    }

    /// Updates the user's E2EE read receipt preference (Signal/Threema symmetry rule).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on update failure.
    pub fn set_read_receipts_enabled(&self, enabled: bool) -> Result<()> {
        self.storage
            .set_read_receipts_enabled(&self.local_account.account_id, enabled)
    }

    /// Whether the profile locks itself on screen lock or sleep.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on query failure.
    pub fn lock_on_system_lock(&self) -> Result<bool> {
        self.storage
            .get_lock_on_system_lock(&self.local_account.account_id)
    }

    /// Updates whether the profile locks itself on screen lock or sleep.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on update failure.
    pub fn set_lock_on_system_lock(&self, enabled: bool) -> Result<()> {
        self.storage
            .set_lock_on_system_lock(&self.local_account.account_id, enabled)
    }

    /// Counts incoming non-system messages not yet seen locally.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on query failure.
    pub fn count_unseen_incoming(&self) -> Result<u32> {
        self.storage
            .count_unseen_incoming_messages(&self.local_device.device_id)
    }

    /// Marks unseen incoming messages in `conversation_id` as read and, when read receipts are enabled,
    /// enqueues an E2EE `WireEnvelope::ReadReceipt` (MLS + 4-KB PQ-hybrid outer envelope).
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if MLS encryption or queue insertion fails.
    pub fn mark_conversation_read(&self, conversation_id: &str) -> Result<usize> {
        let unseen_ids = self
            .storage
            .list_unreceipted_incoming_message_ids(conversation_id, &self.local_device.device_id)?;
        if unseen_ids.is_empty() {
            return Ok(0);
        }

        let now = current_unix_ts();
        self.storage
            .mark_incoming_receipt_sent(conversation_id, &unseen_ids, now)?;
        if !self.read_receipts_enabled()? {
            return Ok(0);
        }

        let Some(conv) = self.storage.get_conversation(conversation_id)? else {
            return Ok(0);
        };
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let mut group = MlsService::load_group(&provider, &conv.mls_group_id)?;
        let signer = Self::load_own_mls_signer(&provider, &group)?;

        let payload = ReadReceiptPayload {
            message_ids: unseen_ids.clone(),
            read_at: now,
        };
        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|_| SubrosaError::Serialization("read receipt encode"))?;
        let mls_ct = MlsService::encrypt_application_message(
            &provider,
            &mut group,
            &signer,
            &payload_bytes,
        )?;

        let envelope = WireEnvelope::ReadReceipt {
            conversation_id: conversation_id.to_owned(),
            sender_account_id: self.local_account.account_id.clone(),
            sender_device_id: self.local_device.device_id.clone(),
            mls_ciphertext_b64: URL_SAFE_NO_PAD.encode(mls_ct),
        };
        let envelope_wire = encode_wire(&envelope)?;

        let mut target_devices = BTreeSet::new();
        for m in self.storage.list_active_members(conversation_id)? {
            if m.device_id != self.local_device.device_id {
                target_devices.insert(m.device_id);
            }
        }
        for dev_id in target_devices {
            let Some(peer_dev) = self.storage.get_contact_device(&dev_id)? else {
                continue;
            };
            if peer_dev.status != "active" {
                continue;
            }
            let padded_frame = pack_jit_outbound_payload(&envelope_wire)?;
            self.storage.enqueue_outbound(&OutboundQueueItem {
                queue_id: format!("q-{}", Uuid::new_v4()),
                conversation_id: conversation_id.to_owned(),
                target_device_id: dev_id,
                related_message_id: None,
                envelope_kind: "application".into(),
                padded_payload: padded_frame,
                state: "pending".into(),
                attempt_count: 0,
                next_retry_at: now,
                last_error_code: None,
                created_at: now,
                updated_at: now,
            })?;
        }
        Ok(unseen_ids.len())
    }

    /// Updates the local user's display pseudonym inside `SQLCipher`.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if the name is empty or persistence fails.
    pub fn set_local_display_name(&mut self, display_name: &str) -> Result<()> {
        let trimmed = display_name.trim();
        if trimmed.is_empty() {
            return Err(SubrosaError::Serialization("empty display name"));
        }
        self.storage
            .update_local_display_name(&self.local_account.account_id, trimmed)?;
        trimmed.clone_into(&mut self.local_account.display_name);
        Ok(())
    }

    /// Sets or clears a local nickname override (or updates the group title for group chats).
    ///
    /// # Errors
    /// Returns [`SubrosaError`] on missing peer/conversation or storage failure.
    pub fn set_contact_local_alias(
        &self,
        conversation_id: &str,
        alias: Option<&str>,
    ) -> Result<()> {
        let conv = self
            .storage
            .get_conversation(conversation_id)?
            .ok_or_else(|| SubrosaError::Storage("conversation not found".into()))?;
        let clean = alias.map(str::trim).filter(|s| !s.is_empty());
        let now = current_unix_ts();
        if conv.ui_kind == "group" {
            if clean.is_some() {
                self.storage
                    .update_conversation_title(conversation_id, clean, now)?;
            }
            return Ok(());
        }
        let Some(account_id) = self.primary_remote_account_id(conversation_id)? else {
            return Err(SubrosaError::Storage(
                "no remote contact in conversation".into(),
            ));
        };
        self.storage
            .update_contact_local_alias(&account_id, clean, now)
    }

    /// Marks the primary remote peer in a conversation as verified or unverified.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] on missing peer or storage failure.
    pub fn set_contact_verified(&self, conversation_id: &str, verified: bool) -> Result<()> {
        let Some(account_id) = self.primary_remote_account_id(conversation_id)? else {
            return Err(SubrosaError::Storage(
                "no remote contact in conversation".into(),
            ));
        };
        self.set_account_verified(&account_id, verified)
    }

    /// Marks a specific contact account ID as verified or unverified.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on query/update failure.
    pub fn set_account_verified(&self, account_id: &str, verified: bool) -> Result<()> {
        let state = if verified { "verified" } else { "unverified" };
        self.storage
            .update_contact_trust_state(account_id, state, current_unix_ts())
    }

    /// Returns the aggregated trust state (`verified` iff at least one peer exists and all peers are `verified`).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on query failure.
    pub fn get_conversation_trust_state(&self, conversation_id: &str) -> Result<String> {
        let mut remote_accounts = BTreeSet::new();
        for m in self.storage.list_active_members(conversation_id)? {
            if m.account_id != self.local_account.account_id {
                remote_accounts.insert(m.account_id);
            }
        }
        if remote_accounts.is_empty() {
            return Ok("unverified".into());
        }
        for acc_id in remote_accounts {
            let state = self
                .storage
                .get_contact(&acc_id)?
                .map_or_else(|| "unverified".into(), |c| c.trust_state);
            if state != "verified" {
                return Ok(state);
            }
        }
        Ok("verified".into())
    }

    /// Counts distinct active accounts participating in a conversation (including self).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on query failure.
    pub fn count_conversation_accounts(&self, conversation_id: &str) -> Result<u32> {
        let accounts: BTreeSet<String> = self
            .storage
            .list_active_members(conversation_id)?
            .into_iter()
            .map(|m| m.account_id)
            .collect();
        Ok(u32::try_from(accounts.len()).unwrap_or(u32::MAX))
    }

    /// Cryptographically wipes a conversation, its messages, queue items, and `OpenMLS` group state,
    /// optionally deleting any referenced remote contacts no longer shared in another chat, and runs `VACUUM`.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if the conversation does not exist or `OpenMLS`/`SQLCipher` cleanup fails.
    pub fn delete_conversation(
        &self,
        conversation_id: &str,
        delete_unreferenced_contacts: bool,
    ) -> Result<()> {
        let conv = self
            .storage
            .get_conversation(conversation_id)?
            .ok_or_else(|| SubrosaError::Storage("conversation not found".into()))?;
        let remote_accounts: BTreeSet<String> = self
            .storage
            .list_active_members(conversation_id)?
            .into_iter()
            .filter(|m| m.account_id != self.local_account.account_id)
            .map(|m| m.account_id)
            .collect();

        {
            let provider = SubrosaMlsProvider::new(self.storage.connection())?;
            MlsService::delete_group(&provider, &conv.mls_group_id)?;
        }

        self.storage.delete_conversation(conversation_id)?;

        if delete_unreferenced_contacts {
            for acc_id in remote_accounts {
                if self.storage.count_conversations_for_account(&acc_id)? == 0 {
                    self.storage.delete_contact(&acc_id)?;
                }
            }
        }

        self.storage.vacuum()?;
        info!(
            conversation_id,
            "cleanly deleted conversation and reclaimed pages"
        );
        Ok(())
    }

    /// Counts pending/in-flight outbound envelopes awaiting delivery.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on database query failure.
    pub fn count_pending_outbound(&self) -> Result<u32> {
        self.storage.count_pending_outbound()
    }

    /// Computes the symmetric 30-digit out-of-band safety number from pinned `Root-Identity-Public-Keys`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on database query failure.
    pub fn compute_conversation_safety_code(
        &self,
        conversation_id: &str,
    ) -> Result<Option<String>> {
        let Some(account_id) = self.primary_remote_account_id(conversation_id)? else {
            return Ok(None);
        };
        let Some(contact) = self.storage.get_contact(&account_id)? else {
            return Ok(None);
        };
        Ok(Some(compute_verification_code(
            &self.local_account.root_signing_pubkey,
            &contact.root_signing_pubkey,
        )))
    }

    /// Computes the symmetric 4-emoji verification sequence from pinned `Root-Identity-Public-Keys`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on database query failure.
    pub fn compute_conversation_safety_emojis(
        &self,
        conversation_id: &str,
    ) -> Result<Option<String>> {
        let Some(account_id) = self.primary_remote_account_id(conversation_id)? else {
            return Ok(None);
        };
        let Some(contact) = self.storage.get_contact(&account_id)? else {
            return Ok(None);
        };
        Ok(Some(compute_verification_emojis(
            &self.local_account.root_signing_pubkey,
            &contact.root_signing_pubkey,
        )))
    }

    fn primary_remote_account_id(&self, conversation_id: &str) -> Result<Option<String>> {
        let members = self.storage.list_active_members(conversation_id)?;
        for m in members {
            if m.account_id != self.local_account.account_id {
                return Ok(Some(m.account_id));
            }
        }
        Ok(None)
    }

    /// Returns the local device's PQ transport keypair.
    #[must_use]
    pub const fn pq_keys(&self) -> &PqTransportKeypair {
        &self.pq_keys
    }

    /// Returns the local device's signing key.
    #[must_use]
    pub const fn signing_key(&self) -> &DeviceSigningKey {
        &self.signing_key
    }

    fn open_outer_envelope(&self, frame: &[u8]) -> Result<Vec<u8>> {
        match self.pq_keys.open_envelope(frame) {
            Ok(pt) => Ok(pt),
            Err(primary_err) => {
                if self
                    .previous_pq_keys_expires_at
                    .is_some_and(|expiry| current_unix_ts() < expiry)
                    && let Some(ref prev) = self.previous_pq_keys
                    && let Ok(pt) = prev.open_envelope(frame)
                {
                    return Ok(pt);
                }
                Err(primary_err)
            }
        }
    }

    /// Zeroizes any retained grace-period outer PQ transport keypair so frames sealed to
    /// pre-rotation transport keys become permanently undecryptable (device-level outer FS).
    pub fn clear_previous_outer_keys(&mut self) {
        self.previous_pq_keys = None;
        self.previous_pq_keys_expires_at = None;
    }

    /// Periodic outer PQ transport key maintenance:
    /// 1. Zeroizes expired `previous_pq_keys` after [`OUTER_KEY_GRACE_WINDOW_SECS`].
    /// 2. Triggers automatic rotation once every [`OUTER_KEY_ROTATION_INTERVAL_SECS`] (24h)
    ///    when at least one active conversation exists.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if persistence or key rotation fails.
    pub fn maintain_outer_transport_keys(
        &mut self,
        keystore: &dyn KeyStoreProvider,
        now: i64,
    ) -> Result<bool> {
        if self
            .previous_pq_keys_expires_at
            .is_some_and(|exp| now >= exp)
        {
            self.clear_previous_outer_keys();
        }
        if now.saturating_sub(self.last_outer_rotation_at) >= OUTER_KEY_ROTATION_INTERVAL_SECS
            && self.has_live_endpoint()
            && !self.storage.list_conversations()?.is_empty()
        {
            let _ = self.rotate_outer_transport_keys_at(keystore, now)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Seals an `OutboundQueueItem` just-in-time (JIT) to the target device's latest pinned
    /// `PqTransportPublicKey` if it carries `JIT_UNSEALED_MAGIC`, or returns already-sealed bytes.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if the peer device is missing, revoked, or encryption fails.
    pub fn seal_outbound_item_payload(&self, item: &OutboundQueueItem) -> Result<Vec<u8>> {
        let peer_dev = self
            .storage
            .get_contact_device(&item.target_device_id)?
            .ok_or_else(|| SubrosaError::Storage("missing peer device record".into()))?;
        if peer_dev.status != "active" {
            return Err(SubrosaError::Storage("target device revoked".into()));
        }
        prepare_payload(&peer_dev, &item.padded_payload).map_err(SubrosaError::Queue)
    }

    /// Rotates this device's outer `ML-KEM-1024 + X25519` transport keypair, signs a higher-sequence
    /// hybrid `DeviceCert` v2 (`Ed25519 + ML-DSA-87`), retains the prior keypair in memory for
    /// in-flight frame drain until [`Self::clear_previous_outer_keys`] or lock, and enqueues
    /// authenticated `TransportKeyUpdate` envelopes to all active peers without disrupting MLS groups.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if root key unlock, key derivation, cert signing, or SQL write fails.
    pub fn rotate_outer_transport_keys(&mut self, keystore: &dyn KeyStoreProvider) -> Result<u64> {
        self.rotate_outer_transport_keys_at(keystore, current_unix_ts())
    }

    #[allow(clippy::too_many_lines)]
    fn rotate_outer_transport_keys_at(
        &mut self,
        keystore: &dyn KeyStoreProvider,
        now: i64,
    ) -> Result<u64> {
        let ep = EndpointHandle::parse(&self.local_device.endpoint_handle)?;
        let root_key = self.unlock_root_key()?;
        let new_seq = next_monotonic_cert_seq(
            self.local_account
                .root_cert_sequence
                .max(self.local_device.device_cert_seq),
            now,
            false,
        );

        let mut raw_dev_seed = [0u8; 32];
        rand::rng().fill_bytes(&mut raw_dev_seed);
        let wrapped_dev_seed = keystore.wrap_seed(
            &self.master_keys,
            &self.local_device.device_id,
            &raw_dev_seed,
        )?;
        let new_device_seed = SecretBox::new(Box::new(raw_dev_seed));
        raw_dev_seed.zeroize();

        let new_pq_keys = PqTransportKeypair::from_device_seed(new_device_seed.expose_secret())?;
        let new_signing_key = DeviceSigningKey::from_device_seed(new_device_seed.expose_secret())?;

        let new_cert = DeviceCert::sign_new(
            &root_key,
            &self.local_device.device_id,
            &new_signing_key.public_key_bytes(),
            &new_pq_keys.public_key().x25519_pk,
            &new_pq_keys.public_key().mlkem1024_ek,
            self.device_mls_signature_pubkey()?,
            &ep,
            now,
            new_seq,
            false,
        )?;
        drop(root_key);
        let cert_bytes = serde_json::to_vec(&new_cert)
            .map_err(|_| SubrosaError::Serialization("cert encode"))?;

        let mut next_account = self.local_account.clone();
        let mut next_device = self.local_device.clone();
        next_account.root_cert_sequence = new_seq;
        next_device.signing_pubkey_ed25519 = new_signing_key.public_key_bytes().to_vec();
        next_device.transport_pubkey_x25519 = new_pq_keys.public_key().x25519_pk.to_vec();
        next_device
            .transport_pubkey_mlkem1024
            .clone_from(&new_pq_keys.public_key().mlkem1024_ek);
        next_device.wrapped_device_seed = wrapped_dev_seed;
        next_device.device_cert_seq = new_seq;
        next_device.device_cert_bytes = Some(cert_bytes);

        let transaction = self
            .storage
            .connection()
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        self.storage.upsert_local_account(&next_account)?;
        self.storage.upsert_local_device(&next_device)?;

        let update_env = WireEnvelope::TransportKeyUpdate {
            version: 1,
            sender_account_id: self.local_account.account_id.clone(),
            device_cert: new_cert,
        };
        let padded_frame = pack_jit_outbound_payload(&encode_wire(&update_env)?)?;

        let mut notified_devices = BTreeSet::new();
        for conv in self.storage.list_conversations()? {
            for m in self.storage.list_active_members(&conv.conversation_id)? {
                if m.device_id == self.local_device.device_id
                    || !notified_devices.insert(m.device_id.clone())
                {
                    continue;
                }
                let Some(peer_dev) = self.storage.get_contact_device(&m.device_id)? else {
                    continue;
                };
                if peer_dev.status != "active" {
                    continue;
                }
                self.storage.enqueue_outbound(&OutboundQueueItem {
                    queue_id: format!("q-{}", Uuid::new_v4()),
                    conversation_id: conv.conversation_id.clone(),
                    target_device_id: peer_dev.device_id,
                    related_message_id: None,
                    envelope_kind: "application".into(),
                    padded_payload: padded_frame.clone(),
                    state: "pending".into(),
                    attempt_count: 0,
                    next_retry_at: now,
                    last_error_code: None,
                    created_at: now,
                    updated_at: now,
                })?;
            }
        }

        transaction
            .commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        self.local_account = next_account;
        self.local_device = next_device;
        let old_pq = std::mem::replace(&mut self.pq_keys, new_pq_keys);
        self.previous_pq_keys = Some(old_pq);
        self.previous_pq_keys_expires_at = Some(now.saturating_add(OUTER_KEY_GRACE_WINDOW_SECS));
        self.last_outer_rotation_at = now;
        self.device_seed = new_device_seed;
        self.signing_key = new_signing_key;

        Ok(new_seq)
    }

    /// Generates a 189-character `subrosa://inv2/...` token for QR codes and text.
    /// Peers use it to fetch the PQ key package and signed device certificate.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if key package generation, cert signing, or DB write fails.
    pub fn create_compact_one_time_invite(
        &mut self,
        invite_endpoint: &EndpointHandle,
        ttl_secs: i64,
    ) -> Result<String> {
        let (token, _, _) = self.issue_compact_invite(invite_endpoint, ttl_secs)?;
        Ok(token)
    }

    pub(crate) fn issue_compact_invite(
        &mut self,
        invite_endpoint: &EndpointHandle,
        ttl_secs: i64,
    ) -> Result<(String, String, i64)> {
        self.current_or_sign_device_cert()?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let (_, _, kp_bytes) = self.own_key_package(&provider)?;

        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        let secret_hash = hash_invite_secret(&secret);
        let invite_secret_b64 = URL_SAFE_NO_PAD.encode(secret);
        secret.zeroize();

        let now = current_unix_ts();
        let ttl = ttl_secs.max(60);
        let expires_at = now.saturating_add(ttl);
        let invite_id = format!("inv-{}", Uuid::new_v4());

        self.storage.prune_expired_invites(now)?;
        self.storage.insert_one_time_invite(&OneTimeInviteRecord {
            invite_id: invite_id.clone(),
            invite_secret_hash: secret_hash.to_vec(),
            invite_endpoint: invite_endpoint.as_str().to_owned(),
            mls_key_package_bytes: kp_bytes,
            expires_at,
            consumed_at: None,
            created_at: now,
        })?;

        let root_pin = hash_root_pubkey_pin(&self.local_account.root_signing_pubkey);
        let compact = CompactInviteToken {
            v: 2,
            ep: invite_endpoint.as_str().to_owned(),
            s: invite_secret_b64,
            rk: URL_SAFE_NO_PAD.encode(root_pin),
            exp: expires_at,
        };
        Ok((compact.encode_token()?, invite_id, expires_at))
    }

    /// Builds an ephemeral PQ-protected [`InviteFetchRequest`] for a `subrosa://inv2/...` token.
    ///
    /// Performs immediate offline expiration checking before any network circuit is opened.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if the compact token is malformed or already expired (`"invite_expired"`).
    pub fn prepare_compact_invite_fetch(
        raw_token: &str,
        now_unix: i64,
    ) -> Result<(
        CompactInviteToken,
        EndpointHandle,
        PqTransportKeypair,
        Vec<u8>,
    )> {
        let compact = CompactInviteToken::decode_token(raw_token)?;
        if compact.exp < now_unix {
            return Err(SubrosaError::Serialization("invite_expired"));
        }
        let endpoint = EndpointHandle::parse(&compact.ep)?;
        let ephemeral_pq = PqTransportKeypair::generate_random()?;
        let req = InviteFetchRequest {
            version: 2,
            invite_secret_b64: compact.s.clone(),
            reply_mlkem1024_ek_b64: URL_SAFE_NO_PAD.encode(&ephemeral_pq.public_key().mlkem1024_ek),
            reply_x25519_pk_b64: URL_SAFE_NO_PAD.encode(ephemeral_pq.public_key().x25519_pk),
        };
        let req_wire = encode_wire(&req)?;
        let padded = pad_to_randomized_bucket(&req_wire)?;
        Ok((compact, endpoint, ephemeral_pq, padded))
    }

    /// Decrypts a fetched `OneTimeInviteToken` bundle using the one-shot ephemeral PQ keypair and
    /// cryptographically verifies the `RootIdentityKey` pin + dual `Ed25519 + ML-DSA-87` `DeviceCert`.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] on AEAD failure, root-key pin mismatch (`"invite_pin_mismatch"`),
    /// secret/endpoint binding mismatch, or invalid `DeviceCert` signature.
    pub fn verify_fetched_invite_response(
        compact: &CompactInviteToken,
        ephemeral_pq: &PqTransportKeypair,
        response_frame: &[u8],
    ) -> Result<OneTimeInviteToken> {
        let mut bundle_wire = ephemeral_pq.open_envelope(response_frame)?;
        let full = decode_wire(&bundle_wire);
        bundle_wire.zeroize();
        let full: OneTimeInviteToken = full?;

        if full.version != INVITE_BUNDLE_VERSION
            || full.invite_endpoint != compact.ep
            || full.invite_secret_b64 != compact.s
            || full.expires_at != compact.exp
        {
            return Err(SubrosaError::Serialization("invite_binding_mismatch"));
        }
        let root_pk = full.device_cert.extract_root_pubkey()?;
        compact.verify_root_pubkey_pin(&root_pk)?;
        full.device_cert.verify(&root_pk)?;
        Ok(full)
    }

    /// Handles an inbound frame on the rotatable invite Onion Service listener:
    /// - Valid `InviteAccept` -> atomically consumes invite & returns [`InviteStreamReply::Ack`].
    /// - Valid `InviteFetchRequest` -> seals full `OneTimeInviteToken` to requester's ephemeral
    ///   PQ keypair without consuming yet & returns [`InviteStreamReply::Payload`].
    /// - Invalid, expired, or already-consumed secret -> [`InviteStreamReply::SilentDrop`] (0 bytes).
    ///
    /// # Errors
    /// Returns [`SubrosaError`] only on unexpected local database failure.
    pub fn handle_incoming_invite_exchange(&self, frame: &[u8]) -> Result<InviteStreamReply> {
        if self.process_incoming_invite_frame(frame)? {
            return Ok(InviteStreamReply::Ack);
        }

        let Ok(mut unpadded) = unpad_from_block_size(frame) else {
            return Ok(InviteStreamReply::SilentDrop);
        };
        let Ok(req) = decode_wire::<InviteFetchRequest>(&unpadded) else {
            unpadded.zeroize();
            return Ok(InviteStreamReply::SilentDrop);
        };
        unpadded.zeroize();

        if req.version != 2 {
            return Ok(InviteStreamReply::SilentDrop);
        }
        let Ok(mut secret_bytes) = URL_SAFE_NO_PAD.decode(&req.invite_secret_b64) else {
            return Ok(InviteStreamReply::SilentDrop);
        };
        if secret_bytes.len() != 32 {
            secret_bytes.zeroize();
            return Ok(InviteStreamReply::SilentDrop);
        }
        let secret_hash = hash_invite_secret(&secret_bytes);
        secret_bytes.zeroize();

        let now = current_unix_ts();
        let Some(record) = self
            .storage
            .find_valid_invite_by_secret_hash(&secret_hash, now)?
        else {
            return Ok(InviteStreamReply::SilentDrop);
        };

        let Ok(reply_ek) = URL_SAFE_NO_PAD.decode(&req.reply_mlkem1024_ek_b64) else {
            return Ok(InviteStreamReply::SilentDrop);
        };
        let Ok(reply_x_vec) = URL_SAFE_NO_PAD.decode(&req.reply_x25519_pk_b64) else {
            return Ok(InviteStreamReply::SilentDrop);
        };
        let Ok(reply_x): std::result::Result<[u8; 32], _> = reply_x_vec.as_slice().try_into()
        else {
            return Ok(InviteStreamReply::SilentDrop);
        };
        if reply_ek.len() != 1568 {
            return Ok(InviteStreamReply::SilentDrop);
        }
        let Some(ref cert_bytes) = self.local_device.device_cert_bytes else {
            return Ok(InviteStreamReply::SilentDrop);
        };
        let Ok(device_cert) = serde_json::from_slice::<DeviceCert>(cert_bytes) else {
            return Ok(InviteStreamReply::SilentDrop);
        };

        let full_bundle = OneTimeInviteToken {
            version: INVITE_BUNDLE_VERSION,
            account_id: self.local_account.account_id.clone(),
            invite_id: record.invite_id,
            invite_secret_b64: req.invite_secret_b64,
            invite_endpoint: record.invite_endpoint,
            mls_key_package_b64: URL_SAFE_NO_PAD.encode(record.mls_key_package_bytes),
            expires_at: record.expires_at,
            device_cert,
        };
        let Ok(mut bundle_wire) = encode_wire(&full_bundle) else {
            return Ok(InviteStreamReply::SilentDrop);
        };
        let requester_pq_key = PqTransportPublicKey {
            mlkem1024_ek: reply_ek,
            x25519_pk: reply_x,
        };
        let sealed = seal_pq_envelope(&requester_pq_key, &bundle_wire);
        bundle_wire.zeroize();
        match sealed {
            Ok(payload) => Ok(InviteStreamReply::Payload(payload)),
            Err(_) => Ok(InviteStreamReply::SilentDrop),
        }
    }

    /// Validates and consumes a received single-use invite acceptance frame.
    ///
    /// Returns `Ok(true)` if the `invite_secret` is valid, unexpired, and unconsumed (triggering ACK);
    /// returns `Ok(false)` if tampered, expired, or replayed so transport drops silently.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] only on unexpected internal storage failure.
    pub fn process_incoming_invite_frame(&self, frame: &[u8]) -> Result<bool> {
        let Ok(mut plaintext_wire) = self.open_outer_envelope(frame) else {
            return Ok(false);
        };
        let Ok(envelope) = decode_wire::<WireEnvelope>(&plaintext_wire) else {
            plaintext_wire.zeroize();
            return Ok(false);
        };
        plaintext_wire.zeroize();

        let WireEnvelope::InviteAccept {
            version: 1,
            invite_secret_b64,
            conversation_id,
            mls_group_id_b64,
            ui_kind,
            title,
            sender_account_id,
            sender_display_name,
            sender_device_cert,
            member_devices,
            member_certs,
            welcome_b64,
        } = envelope
        else {
            return Ok(false);
        };

        let Ok(mut secret_bytes) = URL_SAFE_NO_PAD.decode(&invite_secret_b64) else {
            return Ok(false);
        };
        if secret_bytes.len() != 32 {
            secret_bytes.zeroize();
            return Ok(false);
        }
        let secret_hash = hash_invite_secret(&secret_bytes);
        secret_bytes.zeroize();
        let now = current_unix_ts();

        let transaction = self
            .storage
            .connection()
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        let Some(_consumed) = self
            .storage
            .consume_one_time_invite_by_secret_hash(&secret_hash, now)?
        else {
            return Ok(false);
        };

        if self
            .record_verified_device_cert(
                &sender_account_id,
                &sender_display_name,
                &sender_device_cert,
                now,
            )
            .is_err()
        {
            return Ok(false);
        }
        if self.apply_member_certs(&member_certs, now).is_err() {
            return Ok(false);
        }

        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        if self
            .handle_inbound_welcome(
                &provider,
                &conversation_id,
                &mls_group_id_b64,
                ui_kind,
                title,
                member_devices,
                &welcome_b64,
                false,
                now,
            )
            .is_err()
        {
            return Ok(false);
        }
        transaction
            .commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        Ok(true)
    }

    /// Starts a direct chat using a fetched single-use invitation and queues the MLS Welcome.
    ///
    /// # Errors
    /// Returns an error if the invite is invalid or expired, or MLS or storage operations fail.
    pub fn accept_one_time_invite_and_start_chat(
        &mut self,
        invite: OneTimeInviteToken,
        custom_title: Option<&str>,
    ) -> Result<(String, String, String)> {
        let now = current_unix_ts();
        let decoded = self.decode_and_verify_invite(invite, now)?;
        let my_cert = self.current_or_sign_device_cert()?;
        // Contact, group and queued frames are written together or not at all.
        let transaction = self
            .storage
            .connection()
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        let peer_name = self.register_peer_from_invite(&decoded, custom_title, now)?;

        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let (cred_with_key, signer, _) = self.own_key_package(&provider)?;
        let conversation_id = format!("conv-{}", Uuid::new_v4());
        let group_id_bytes = Uuid::new_v4().as_bytes().to_vec();
        let mut group =
            MlsService::create_group(&provider, &signer, cred_with_key, &group_id_bytes)?;
        let add_out =
            MlsService::add_members(&provider, &mut group, &signer, &[&decoded.kp_bytes])?;

        let peers = [(
            decoded.invite.account_id.as_str(),
            decoded.invite.device_cert.device_id.as_str(),
            decoded.kp_bytes.as_slice(),
        )];
        let all_members = self.persist_created_group(
            &group,
            &conversation_id,
            &group_id_bytes,
            "direct",
            None,
            &peers,
            now,
        )?;
        self.enqueue_invite_accept_for_peer(
            &decoded,
            &conversation_id,
            &group_id_bytes,
            "direct",
            None,
            &my_cert,
            all_members,
            Vec::new(),
            &add_out.welcome_bytes,
            now,
        )?;
        drop(provider);
        transaction
            .commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;

        let safety_code =
            compute_verification_code(&self.local_account.root_signing_pubkey, &decoded.root_pk);
        Ok((conversation_id, peer_name, safety_code))
    }

    /// Creates a serverless 3+ person group chat from a title and 2+ single-use invitations.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if the title is empty, fewer than 2 unique peers are provided,
    /// any invite is invalid/expired, or MLS group creation fails.
    pub fn create_group_from_invites(
        &mut self,
        title: &str,
        invites: Vec<OneTimeInviteToken>,
    ) -> Result<(String, u32)> {
        let clean_title = title.trim();
        if clean_title.is_empty() {
            return Err(SubrosaError::Serialization("empty_group_title"));
        }
        if invites.len() < 2 {
            return Err(SubrosaError::Serialization("group_requires_two_invites"));
        }

        let now = current_unix_ts();
        let mut seen_accounts = BTreeSet::new();
        let mut decoded_list = Vec::with_capacity(invites.len());
        for invite in invites {
            let decoded = self.decode_and_verify_invite(invite, now)?;
            if !seen_accounts.insert(decoded.invite.account_id.clone()) {
                return Err(SubrosaError::Serialization("duplicate_group_member"));
            }
            decoded_list.push(decoded);
        }

        let my_cert = self.current_or_sign_device_cert()?;
        // Contact, group and queued frames are written together or not at all.
        let transaction = self
            .storage
            .connection()
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        let mut registered_names = Vec::with_capacity(decoded_list.len());
        for decoded in &decoded_list {
            let name = self.register_peer_from_invite(decoded, None, now)?;
            registered_names.push(name);
        }

        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let (cred_with_key, signer, _) = self.own_key_package(&provider)?;
        let conversation_id = format!("conv-{}", Uuid::new_v4());
        let group_id_bytes = Uuid::new_v4().as_bytes().to_vec();
        let mut group =
            MlsService::create_group(&provider, &signer, cred_with_key, &group_id_bytes)?;

        let kp_slices: Vec<&[u8]> = decoded_list.iter().map(|d| d.kp_bytes.as_slice()).collect();
        let add_out = MlsService::add_members(&provider, &mut group, &signer, &kp_slices)?;

        let peer_tuples: Vec<(&str, &str, &[u8])> = decoded_list
            .iter()
            .map(|d| {
                (
                    d.invite.account_id.as_str(),
                    d.invite.device_cert.device_id.as_str(),
                    d.kp_bytes.as_slice(),
                )
            })
            .collect();
        let all_members = self.persist_created_group(
            &group,
            &conversation_id,
            &group_id_bytes,
            "group",
            Some(clean_title),
            &peer_tuples,
            now,
        )?;

        let mut member_certs = Vec::with_capacity(1 + decoded_list.len());
        member_certs.push(MemberCertEntry {
            account_id: self.local_account.account_id.clone(),
            display_name: self.local_account.display_name.clone(),
            device_cert: my_cert.clone(),
        });
        for (decoded, name) in decoded_list.iter().zip(registered_names.iter()) {
            member_certs.push(MemberCertEntry {
                account_id: decoded.invite.account_id.clone(),
                display_name: name.clone(),
                device_cert: decoded.invite.device_cert.clone(),
            });
        }

        for decoded in &decoded_list {
            self.enqueue_invite_accept_for_peer(
                decoded,
                &conversation_id,
                &group_id_bytes,
                "group",
                Some(clean_title),
                &my_cert,
                all_members.clone(),
                member_certs.clone(),
                &add_out.welcome_bytes,
                now,
            )?;
        }

        drop(provider);
        transaction
            .commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        let total_members = u32::try_from(1 + decoded_list.len()).unwrap_or(u32::MAX);
        Ok((conversation_id, total_members))
    }

    /// Adds a new member to an existing group chat using their single-use invitation,
    /// commits the MLS epoch upgrade to current members, and sends a full-mesh `InviteAccept` to the newcomer.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if the group does not exist, the invite is invalid/duplicate, or MLS fails.
    pub fn add_member_to_group_by_invite(
        &mut self,
        conversation_id: &str,
        invite: OneTimeInviteToken,
    ) -> Result<String> {
        let mut conv = self
            .storage
            .get_conversation(conversation_id)?
            .ok_or_else(|| SubrosaError::Storage("conversation not found".into()))?;
        if conv.ui_kind != "group" {
            return Err(SubrosaError::Serialization("target_not_group"));
        }

        let now = current_unix_ts();
        let decoded = self.decode_and_verify_invite(invite, now)?;
        let existing_members = self.storage.list_active_members(conversation_id)?;
        if existing_members
            .iter()
            .any(|m| m.account_id == decoded.invite.account_id)
        {
            return Err(SubrosaError::Serialization("duplicate_group_member"));
        }

        let existing_remote_devices: Vec<String> = existing_members
            .iter()
            .filter(|m| m.device_id != self.local_device.device_id)
            .map(|m| m.device_id.clone())
            .collect();

        let my_cert = self.current_or_sign_device_cert()?;
        // Contact, group and queued frames are written together or not at all.
        let transaction = self
            .storage
            .connection()
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        let peer_name = self.register_peer_from_invite(&decoded, None, now)?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let mut group = MlsService::load_group(&provider, &conv.mls_group_id)?;
        let signer = Self::load_own_mls_signer(&provider, &group)?;
        let add_out =
            MlsService::add_members(&provider, &mut group, &signer, &[&decoded.kp_bytes])?;

        conv.current_epoch = add_out.new_epoch;
        conv.epoch_authenticator = Some(add_out.epoch_authenticator);
        conv.updated_at = now;
        self.storage.upsert_conversation(&conv)?;

        let new_dev_id = decoded.invite.device_cert.device_id.clone();
        let new_leaf =
            MlsService::find_member_leaf_index(&group, new_dev_id.as_bytes()).map(|l| l.u32());
        self.storage
            .upsert_conversation_member(&ConversationMemberRecord {
                conversation_id: conversation_id.to_owned(),
                account_id: decoded.invite.account_id.clone(),
                device_id: new_dev_id.clone(),
                mls_leaf_index: new_leaf,
                role: "member".into(),
                membership_state: "active".into(),
                joined_epoch: add_out.new_epoch,
                updated_at: now,
            })?;

        let newcomer_entry = MemberCertEntry {
            account_id: decoded.invite.account_id.clone(),
            display_name: peer_name.clone(),
            device_cert: decoded.invite.device_cert.clone(),
        };
        self.enqueue_member_addition_commit(
            conversation_id,
            &existing_remote_devices,
            &add_out.commit_bytes,
            (decoded.invite.account_id.clone(), new_dev_id),
            newcomer_entry,
            now,
        )?;

        let all_members: Vec<(String, String)> = self
            .storage
            .list_active_members(conversation_id)?
            .into_iter()
            .map(|m| (m.account_id, m.device_id))
            .collect();
        let all_certs = self.collect_conversation_member_certs(conversation_id, &my_cert)?;
        self.enqueue_invite_accept_for_peer(
            &decoded,
            conversation_id,
            &conv.mls_group_id,
            "group",
            conv.title.as_deref(),
            &my_cert,
            all_members,
            all_certs,
            &add_out.welcome_bytes,
            now,
        )?;
        self.insert_system_notice(
            conversation_id,
            "Neues Mitglied zur Gruppe hinzugefügt.",
            now,
        )?;
        drop(provider);
        transaction
            .commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        Ok(peer_name)
    }

    fn enqueue_member_addition_commit(
        &self,
        conversation_id: &str,
        target_devices: &[String],
        commit_bytes: &[u8],
        added_device: (String, String),
        added_cert: MemberCertEntry,
        now: i64,
    ) -> Result<()> {
        let commit_env = WireEnvelope::Commit {
            conversation_id: conversation_id.to_owned(),
            sender_device_id: self.local_device.device_id.clone(),
            commit_b64: URL_SAFE_NO_PAD.encode(commit_bytes),
            member_devices: vec![added_device],
            member_certs: vec![added_cert],
        };
        let commit_wire = encode_wire(&commit_env)?;
        for dev_id in target_devices {
            if let Some(peer_dev) = self.storage.get_contact_device(dev_id)?
                && peer_dev.status == "active"
            {
                let padded_frame = pack_jit_outbound_payload(&commit_wire)?;
                self.storage.enqueue_outbound(&OutboundQueueItem {
                    queue_id: format!("q-{}", Uuid::new_v4()),
                    conversation_id: conversation_id.to_owned(),
                    target_device_id: dev_id.clone(),
                    related_message_id: None,
                    envelope_kind: "commit".into(),
                    padded_payload: padded_frame,
                    state: "pending".into(),
                    attempt_count: 0,
                    next_retry_at: now,
                    last_error_code: None,
                    created_at: now,
                    updated_at: now,
                })?;
            }
        }
        Ok(())
    }

    fn decode_and_verify_invite(
        &self,
        invite: OneTimeInviteToken,
        now: i64,
    ) -> Result<DecodedInvite> {
        if invite.version != INVITE_BUNDLE_VERSION {
            return Err(SubrosaError::Serialization("unsupported invite version"));
        }
        let _ = EndpointHandle::parse(&invite.invite_endpoint)?;
        if invite.expires_at < now {
            return Err(SubrosaError::Serialization("invite expired"));
        }
        if invite.account_id == self.local_account.account_id {
            return Err(SubrosaError::Serialization("self_invite"));
        }
        let root_pk = invite.device_cert.extract_root_pubkey()?;
        invite.device_cert.verify(&root_pk)?;
        if let Some(existing) = self.storage.get_contact(&invite.account_id)? {
            if existing.root_signing_pubkey != root_pk {
                return Err(SubrosaError::Crypto(
                    "root key mismatch for existing contact",
                ));
            }
            if invite.device_cert.sequence_number < existing.last_device_cert_seq {
                return Err(SubrosaError::Serialization("stale_invite_certificate"));
            }
        }
        let peer_keys = invite.device_cert.decode_device_keys()?;
        let kp_bytes = URL_SAFE_NO_PAD
            .decode(&invite.mls_key_package_b64)
            .map_err(|_| SubrosaError::Serialization("invalid invite key package"))?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let kp_leaf = MlsService::key_package_leaf(&provider, &kp_bytes)?;
        if !invite
            .device_cert
            .binds_mls_leaf(&kp_leaf.identity, &kp_leaf.signature_key)
        {
            return Err(SubrosaError::Crypto(
                "invite key package is not bound to the device certificate",
            ));
        }
        Ok(DecodedInvite {
            invite,
            root_pk,
            ed25519_pk: peer_keys.ed25519_pk,
            x25519_pk: peer_keys.x25519_pk,
            mlkem1024_ek: peer_keys.mlkem1024_ek,
            endpoint_handle: peer_keys.endpoint.as_str().to_owned(),
            kp_bytes,
            hop_device_id: format!("invite-hop:{}", Uuid::new_v4()),
        })
    }

    fn register_peer_from_invite(
        &self,
        decoded: &DecodedInvite,
        custom_title: Option<&str>,
        now: i64,
    ) -> Result<String> {
        let peer_account_id = &decoded.invite.account_id;
        let placeholder = format!(
            "Kontakt {}",
            peer_account_id
                .strip_prefix("acc-")
                .unwrap_or(peer_account_id)
                .chars()
                .take(6)
                .collect::<String>()
        );
        let existing = self.storage.get_contact(peer_account_id)?;
        let (display_name, trust_state) = match existing {
            Some(ref c) => (c.display_name.clone(), c.trust_state.clone()),
            None => (placeholder, "unverified".to_owned()),
        };

        self.storage.upsert_contact(&ContactRecord {
            account_id: peer_account_id.clone(),
            display_name: display_name.clone(),
            local_alias: custom_title.map(str::to_owned),
            root_signing_pubkey: decoded.root_pk.clone(),
            last_device_cert_seq: decoded.invite.device_cert.sequence_number,
            trust_state,
            created_at: now,
            updated_at: now,
        })?;
        let cert_bytes = serde_json::to_vec(&decoded.invite.device_cert).ok();
        self.storage.upsert_contact_device(&ContactDeviceRecord {
            device_id: decoded.invite.device_cert.device_id.clone(),
            account_id: peer_account_id.clone(),
            signing_pubkey_ed25519: decoded.ed25519_pk.clone(),
            transport_pubkey_x25519: decoded.x25519_pk.clone(),
            transport_pubkey_mlkem1024: decoded.mlkem1024_ek.clone(),
            endpoint_handle: decoded.endpoint_handle.clone(),
            status: "active".into(),
            device_cert_bytes: cert_bytes,
            last_seen_at: None,
            added_at: now,
        })?;
        self.storage.upsert_contact_device(&ContactDeviceRecord {
            device_id: decoded.hop_device_id.clone(),
            account_id: peer_account_id.clone(),
            signing_pubkey_ed25519: decoded.ed25519_pk.clone(),
            transport_pubkey_x25519: decoded.x25519_pk.clone(),
            transport_pubkey_mlkem1024: decoded.mlkem1024_ek.clone(),
            endpoint_handle: decoded.invite.invite_endpoint.clone(),
            status: "active".into(),
            device_cert_bytes: None,
            last_seen_at: None,
            added_at: now,
        })?;

        Ok(custom_title
            .map(str::to_owned)
            .or_else(|| existing.and_then(|c| c.local_alias))
            .unwrap_or(display_name))
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_invite_accept_for_peer(
        &self,
        decoded: &DecodedInvite,
        conversation_id: &str,
        group_id_bytes: &[u8],
        ui_kind: &str,
        title: Option<&str>,
        my_cert: &DeviceCert,
        member_devices: Vec<(String, String)>,
        member_certs: Vec<MemberCertEntry>,
        welcome_bytes: &[u8],
        now: i64,
    ) -> Result<()> {
        let envelope = WireEnvelope::InviteAccept {
            version: 1,
            invite_secret_b64: decoded.invite.invite_secret_b64.clone(),
            conversation_id: conversation_id.to_owned(),
            mls_group_id_b64: URL_SAFE_NO_PAD.encode(group_id_bytes),
            ui_kind: ui_kind.to_owned(),
            title: title.map(str::to_owned),
            sender_account_id: self.local_account.account_id.clone(),
            sender_display_name: self.local_account.display_name.clone(),
            sender_device_cert: my_cert.clone(),
            member_devices,
            member_certs: member_certs
                .into_iter()
                .filter(|member| {
                    member.device_cert.device_id != self.local_device.device_id
                        && member.device_cert.device_id != decoded.invite.device_cert.device_id
                })
                .collect(),
            welcome_b64: URL_SAFE_NO_PAD.encode(welcome_bytes),
        };
        let json = encode_wire(&envelope)?;

        let hop_rec = self
            .storage
            .get_contact_device(&decoded.hop_device_id)?
            .ok_or_else(|| SubrosaError::Storage("missing invite hop device".into()))?;
        let recipient_pk = pq_pk_from_device(&hop_rec)?;
        let padded_frame = seal_pq_envelope(&recipient_pk, &json)?;
        self.storage.enqueue_outbound(&OutboundQueueItem {
            queue_id: format!("q-{}", Uuid::new_v4()),
            conversation_id: conversation_id.to_owned(),
            target_device_id: decoded.hop_device_id.clone(),
            related_message_id: None,
            envelope_kind: "invite_accept".into(),
            padded_payload: padded_frame,
            state: "pending".into(),
            attempt_count: 0,
            next_retry_at: now,
            last_error_code: None,
            created_at: now,
            updated_at: now,
        })?;
        Ok(())
    }

    /// Exports an encrypted `*.subrosa-backup` binary container protected by `backup_password`.
    ///
    /// Ephemeral MLS ratchet secrets and pending outbound frames are intentionally excluded.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if root/onion seed unwrapping or AEAD encryption fails.
    pub fn export_backup_bytes(
        &self,
        backup_password: &SecretString,
        include_chat_archive: bool,
        kdf: BackupKdfParams,
    ) -> Result<Vec<u8>> {
        let payload = self.build_backup_payload(include_chat_archive)?;
        seal_backup_container(&payload, backup_password, kdf)
    }

    /// Builds a `Send`-safe [`BackupPayload`] snapshot without holding the DB connection during Argon2id.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if seed unwrapping or storage queries fail.
    pub(crate) fn build_backup_payload(&self, include_chat_archive: bool) -> Result<BackupPayload> {
        let root_aad = format!("root:{}", self.local_account.account_id);
        let wrapped_root = self
            .local_account
            .wrapped_root_seed
            .as_ref()
            .ok_or(SubrosaError::Keystore("missing root seed for backup"))?;
        let root_seed = unwrap_secret_bytes(&self.master_keys, &root_aad, wrapped_root)?;

        let onion_aad = format!("onion:{}", self.local_account.account_id);
        let onion_seed = if let Some(ref wrapped_onion) = self.local_account.wrapped_onion_seed {
            unwrap_secret_bytes(&self.master_keys, &onion_aad, wrapped_onion)?
        } else {
            // Phase-1 legacy profiles kept their overlay key inside Arti's keystore without
            // storing an exportable raw seed; generate a fresh restore seed so restoring onto
            // a new device succeeds and triggers silent `Reconnect` certs to all contacts.
            let mut fallback = [0u8; 32];
            rand::rng().fill_bytes(&mut fallback);
            let boxed = SecretBox::new(Box::new(fallback));
            fallback.zeroize();
            boxed
        };

        let mut contacts_out = Vec::new();
        for c in self.storage.list_contacts()? {
            let devs = self
                .storage
                .list_contact_devices_for_account(&c.account_id)?
                .into_iter()
                .map(|d| BackupContactDevice {
                    device_id: d.device_id,
                    signing_pubkey_ed25519_b64: URL_SAFE_NO_PAD.encode(&d.signing_pubkey_ed25519),
                    transport_pubkey_x25519_b64: URL_SAFE_NO_PAD.encode(&d.transport_pubkey_x25519),
                    transport_pubkey_mlkem1024_b64: URL_SAFE_NO_PAD
                        .encode(&d.transport_pubkey_mlkem1024),
                    endpoint_handle: d.endpoint_handle,
                    status: d.status,
                    device_cert_b64: d
                        .device_cert_bytes
                        .as_deref()
                        .map(|b| URL_SAFE_NO_PAD.encode(b)),
                })
                .collect();
            contacts_out.push(BackupContact {
                account_id: c.account_id,
                display_name: c.display_name,
                local_alias: c.local_alias,
                root_signing_pubkey_b64: URL_SAFE_NO_PAD.encode(&c.root_signing_pubkey),
                trust_state: c.trust_state,
                last_device_cert_seq: c.last_device_cert_seq,
                devices: devs,
            });
        }

        let mut convs_out = Vec::new();
        for conv in self.storage.list_conversations()? {
            let member_accounts: BTreeSet<String> = self
                .storage
                .list_active_members(&conv.conversation_id)?
                .into_iter()
                .map(|m| m.account_id)
                .collect();
            convs_out.push(BackupConversation {
                conversation_id: conv.conversation_id,
                mls_group_id_b64: URL_SAFE_NO_PAD.encode(&conv.mls_group_id),
                ui_kind: conv.ui_kind,
                title: conv.title,
                member_account_ids: member_accounts.into_iter().collect(),
            });
        }

        let chat_archive = if include_chat_archive {
            self.storage
                .list_all_messages()?
                .into_iter()
                .map(|m| BackupArchivedMessage {
                    message_id: m.message_id,
                    conversation_id: m.conversation_id,
                    sender_account_id: m.sender_account_id,
                    sender_device_id: m.sender_device_id,
                    body_text: m.body_text,
                    delivery_status: m.delivery_status,
                    created_at: m.created_at,
                })
                .collect()
        } else {
            Vec::new()
        };

        Ok(BackupPayload {
            format_version: 2,
            exported_at: current_unix_ts(),
            account_id: self.local_account.account_id.clone(),
            display_name: self.local_account.display_name.clone(),
            root_seed_b64: URL_SAFE_NO_PAD.encode(root_seed.expose_secret()),
            root_cert_sequence: self.local_account.root_cert_sequence,
            onion_identity_seed_b64: URL_SAFE_NO_PAD.encode(onion_seed.expose_secret()),
            contacts: contacts_out,
            conversations: convs_out,
            chat_archive,
        })
    }

    /// Restores an account from a `*.subrosa-backup` container onto a clean profile directory,
    /// rotates device & MLS keys (zero ratchet reuse), signs a higher-sequence `DeviceCert`,
    /// restores the Onion Service seed, and enqueues silent `Reconnect` frames to all contacts.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if backup decryption fails, profile exists, or DB setup fails.
    #[allow(clippy::too_many_lines)]
    pub fn restore_from_backup_bytes(
        db_path: &std::path::Path,
        salt_path: &std::path::Path,
        keystore: &dyn KeyStoreProvider,
        backup_bytes: &[u8],
        backup_password: &SecretString,
        device_label: &str,
    ) -> Result<Self> {
        let payload = open_backup_container(backup_bytes, backup_password)?;
        let mut root_seed_vec = URL_SAFE_NO_PAD
            .decode(&payload.root_seed_b64)
            .map_err(|_| SubrosaError::Serialization("invalid backup root seed"))?;
        let mut root_seed: [u8; 32] = root_seed_vec
            .as_slice()
            .try_into()
            .map_err(|_| SubrosaError::Serialization("invalid backup root seed length"))?;
        root_seed_vec.zeroize();

        let mut onion_seed_vec = URL_SAFE_NO_PAD
            .decode(&payload.onion_identity_seed_b64)
            .map_err(|_| SubrosaError::Serialization("invalid backup onion seed"))?;
        let mut onion_seed: [u8; 32] = onion_seed_vec
            .as_slice()
            .try_into()
            .map_err(|_| SubrosaError::Serialization("invalid backup onion seed length"))?;
        onion_seed_vec.zeroize();

        let restored_endpoint = derive_onion_endpoint_from_seed(&onion_seed)?;
        let root_key = RootIdentityKey::from_seed(&root_seed)?;

        let salt = read_or_create_salt(salt_path)?;
        let master_keys = keystore.unlock_master_keys(&salt)?;
        let storage = Storage::open(db_path, master_keys.db_key())?;

        let now = current_unix_ts();
        let new_device_id = format!("dev-{}", Uuid::new_v4());
        let new_seq = next_monotonic_cert_seq(payload.root_cert_sequence, now, true);

        let wrapped_root = wrap_secret_bytes(
            &master_keys,
            &format!("root:{}", payload.account_id),
            &root_seed,
        )?;
        root_seed.zeroize();

        let wrapped_onion = wrap_secret_bytes(
            &master_keys,
            &format!("onion:{}", payload.account_id),
            &onion_seed,
        )?;
        onion_seed.zeroize();

        let mut raw_dev_seed = [0u8; 32];
        rand::rng().fill_bytes(&mut raw_dev_seed);
        let wrapped_dev_seed = keystore.wrap_seed(&master_keys, &new_device_id, &raw_dev_seed)?;
        let device_seed = SecretBox::new(Box::new(raw_dev_seed));
        raw_dev_seed.zeroize();

        let pq_keys = PqTransportKeypair::from_device_seed(device_seed.expose_secret())?;
        let signing_key = DeviceSigningKey::from_device_seed(device_seed.expose_secret())?;

        let mls_signature_pubkey = {
            let provider = SubrosaMlsProvider::new(storage.connection())?;
            MlsService::create_device_signature_keypair(&provider)?
                .public()
                .to_vec()
        };
        let new_cert = DeviceCert::sign_new(
            &root_key,
            &new_device_id,
            &signing_key.public_key_bytes(),
            &pq_keys.public_key().x25519_pk,
            &pq_keys.public_key().mlkem1024_ek,
            &mls_signature_pubkey,
            &restored_endpoint,
            now,
            new_seq,
            true,
        )?;
        let cert_bytes = serde_json::to_vec(&new_cert)
            .map_err(|_| SubrosaError::Serialization("cert encode"))?;

        let local_account = LocalAccountRecord {
            account_id: payload.account_id.clone(),
            display_name: payload.display_name.clone(),
            root_signing_pubkey: root_key.verifying_key_bytes(),
            wrapped_root_seed: Some(wrapped_root),
            root_cert_sequence: new_seq,
            wrapped_onion_seed: Some(wrapped_onion),
            created_at: payload.exported_at,
        };
        drop(root_key);

        let local_device = LocalDeviceRecord {
            device_id: new_device_id.clone(),
            account_id: payload.account_id,
            device_label: device_label.to_owned(),
            signing_pubkey_ed25519: signing_key.public_key_bytes().to_vec(),
            transport_pubkey_x25519: pq_keys.public_key().x25519_pk.to_vec(),
            transport_pubkey_mlkem1024: pq_keys.public_key().mlkem1024_ek.clone(),
            endpoint_handle: restored_endpoint.as_str().to_owned(),
            keystore_backend: KeyStoreBackend::Argon2MasterPassword,
            key_wrapping_salt: salt.to_vec(),
            wrapped_device_seed: wrapped_dev_seed,
            device_cert_seq: new_seq,
            device_cert_bytes: Some(cert_bytes),
            mls_signature_pubkey: Some(mls_signature_pubkey.clone()),
            created_at: now,
        };

        // Restore all records atomically so a failure never leaves a half-initialized profile.
        let transaction = storage
            .connection()
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        storage.upsert_local_account(&local_account)?;
        storage.upsert_local_device(&local_device)?;
        seed_default_network_settings(&storage, now)?;

        let mut active_peer_devices = Vec::new();
        for c in &payload.contacts {
            let root_pk = URL_SAFE_NO_PAD
                .decode(&c.root_signing_pubkey_b64)
                .map_err(|_| SubrosaError::Serialization("invalid backup contact root pk"))?;
            storage.upsert_contact(&ContactRecord {
                account_id: c.account_id.clone(),
                display_name: c.display_name.clone(),
                local_alias: c.local_alias.clone(),
                root_signing_pubkey: root_pk,
                last_device_cert_seq: c.last_device_cert_seq,
                trust_state: c.trust_state.clone(),
                created_at: now,
                updated_at: now,
            })?;
            for d in &c.devices {
                let rec =
                    ContactDeviceRecord {
                        device_id: d.device_id.clone(),
                        account_id: c.account_id.clone(),
                        signing_pubkey_ed25519: URL_SAFE_NO_PAD
                            .decode(&d.signing_pubkey_ed25519_b64)
                            .map_err(|_| SubrosaError::Serialization("invalid backup ed pk"))?,
                        transport_pubkey_x25519: URL_SAFE_NO_PAD
                            .decode(&d.transport_pubkey_x25519_b64)
                            .map_err(|_| SubrosaError::Serialization("invalid backup x25519 pk"))?,
                        transport_pubkey_mlkem1024: URL_SAFE_NO_PAD
                            .decode(&d.transport_pubkey_mlkem1024_b64)
                            .map_err(|_| SubrosaError::Serialization("invalid backup mlkem pk"))?,
                        endpoint_handle: d.endpoint_handle.clone(),
                        status: d.status.clone(),
                        device_cert_bytes: d
                            .device_cert_b64
                            .as_deref()
                            .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok()),
                        last_seen_at: None,
                        added_at: now,
                    };
                storage.upsert_contact_device(&rec)?;
                if rec.status == "active" {
                    active_peer_devices.push((c.account_id.clone(), rec));
                }
            }
        }

        let mut convs_by_account: HashMap<String, Vec<String>> = HashMap::new();
        for conv in &payload.conversations {
            let gid = URL_SAFE_NO_PAD
                .decode(&conv.mls_group_id_b64)
                .map_err(|_| SubrosaError::Serialization("invalid backup group id"))?;
            storage.upsert_conversation(&ConversationRecord {
                conversation_id: conv.conversation_id.clone(),
                mls_group_id: gid,
                ui_kind: conv.ui_kind.clone(),
                title: conv.title.clone(),
                ciphersuite_id: u16::from(SUBROSA_CIPHERSUITE),
                current_epoch: 0,
                epoch_authenticator: None,
                head_commit_id: None,
                state: "recovering".into(),
                created_at: now,
                updated_at: now,
            })?;
            storage.upsert_conversation_member(&ConversationMemberRecord {
                conversation_id: conv.conversation_id.clone(),
                account_id: local_account.account_id.clone(),
                device_id: new_device_id.clone(),
                mls_leaf_index: None,
                role: "admin".into(),
                membership_state: "active".into(),
                joined_epoch: 0,
                updated_at: now,
            })?;
            for acc in &conv.member_account_ids {
                if acc != &local_account.account_id {
                    for peer_dev in storage.list_contact_devices_for_account(acc)? {
                        if peer_dev.status == "active" {
                            storage.upsert_conversation_member(&ConversationMemberRecord {
                                conversation_id: conv.conversation_id.clone(),
                                account_id: acc.clone(),
                                device_id: peer_dev.device_id,
                                mls_leaf_index: None,
                                role: "member".into(),
                                membership_state: "active".into(),
                                joined_epoch: 0,
                                updated_at: now,
                            })?;
                        }
                    }
                }
                convs_by_account
                    .entry(acc.clone())
                    .or_default()
                    .push(conv.conversation_id.clone());
            }
        }

        for msg in &payload.chat_archive {
            storage.insert_message(&MessageRecord {
                message_id: msg.message_id.clone(),
                conversation_id: msg.conversation_id.clone(),
                sender_account_id: msg.sender_account_id.clone(),
                sender_device_id: msg.sender_device_id.clone(),
                mls_epoch: 0,
                mls_generation: 0,
                lamport_clock: 0,
                body_text: msg.body_text.clone(),
                delivery_status: msg.delivery_status.clone(),
                created_at: msg.created_at,
                received_at: now,
                delivered_at: None,
                read_at: None,
            })?;
        }

        // Enqueue one authenticated Reconnect per (contact device, conversation). OpenMLS consumes a
        // KeyPackage on its first Welcome, so every conversation needs its own fresh KeyPackage;
        // one frame per conversation also keeps the Reconnect inside the baseline size bucket.
        let provider = SubrosaMlsProvider::new(storage.connection())?;
        let restored_signer = MlsService::load_signature_keypair(&provider, &mls_signature_pubkey)?;
        for (acc_id, peer_dev) in active_peer_devices {
            for conv_id in convs_by_account.get(&acc_id).into_iter().flatten() {
                let (_, fresh_kp_bytes) = MlsService::generate_key_package(
                    &provider,
                    new_device_id.as_bytes(),
                    &restored_signer,
                )?;
                let reconnect = WireEnvelope::Reconnect {
                    version: 1,
                    sender_display_name: local_account.display_name.clone(),
                    device_cert: new_cert.clone(),
                    fresh_key_package_b64: URL_SAFE_NO_PAD.encode(&fresh_kp_bytes),
                    conversation_ids: vec![conv_id.clone()],
                };
                let wire = encode_wire(&reconnect)?;
                let padded_frame = pack_jit_outbound_payload(&wire)?;
                storage.enqueue_outbound(&OutboundQueueItem {
                    queue_id: format!("q-{}", Uuid::new_v4()),
                    conversation_id: conv_id.clone(),
                    target_device_id: peer_dev.device_id.clone(),
                    related_message_id: None,
                    envelope_kind: "reconnect".into(),
                    padded_payload: padded_frame,
                    state: "pending".into(),
                    attempt_count: 0,
                    next_retry_at: now,
                    last_error_code: None,
                    created_at: now,
                    updated_at: now,
                })?;
            }
        }
        drop(provider);
        transaction
            .commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;

        info!(device_id = %local_device.device_id, seq = new_seq, "restored encrypted backup");
        Ok(Self {
            storage,
            master_keys,
            device_seed,
            pq_keys,
            previous_pq_keys: None,
            previous_pq_keys_expires_at: None,
            last_outer_rotation_at: now,
            signing_key,
            local_account,
            local_device,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_created_group(
        &self,
        group: &openmls::prelude::MlsGroup,
        conversation_id: &str,
        group_id_bytes: &[u8],
        ui_kind: &str,
        title: Option<&str>,
        peers: &[(&str, &str, &[u8])],
        now: i64,
    ) -> Result<Vec<(String, String)>> {
        let ciphersuite_id = u16::from(SUBROSA_CIPHERSUITE);
        let auth = group.epoch_authenticator().as_slice().to_vec();
        self.storage.upsert_conversation(&ConversationRecord {
            conversation_id: conversation_id.to_owned(),
            mls_group_id: group_id_bytes.to_vec(),
            ui_kind: ui_kind.to_owned(),
            title: title.map(str::to_owned),
            ciphersuite_id,
            current_epoch: group.epoch().as_u64(),
            epoch_authenticator: Some(auth),
            head_commit_id: None,
            state: "active".into(),
            created_at: now,
            updated_at: now,
        })?;

        self.storage
            .upsert_conversation_member(&ConversationMemberRecord {
                conversation_id: conversation_id.to_owned(),
                account_id: self.local_account.account_id.clone(),
                device_id: self.local_device.device_id.clone(),
                mls_leaf_index: Some(group.own_leaf_index().u32()),
                role: "admin".into(),
                membership_state: "active".into(),
                joined_epoch: 0,
                updated_at: now,
            })?;

        let mut all_members = vec![(
            self.local_account.account_id.clone(),
            self.local_device.device_id.clone(),
        )];
        for (acc_id, dev_id, _) in peers {
            all_members.push(((*acc_id).to_owned(), (*dev_id).to_owned()));
            let leaf_idx =
                MlsService::find_member_leaf_index(group, dev_id.as_bytes()).map(|l| l.u32());
            self.storage
                .upsert_conversation_member(&ConversationMemberRecord {
                    conversation_id: conversation_id.to_owned(),
                    account_id: (*acc_id).to_owned(),
                    device_id: (*dev_id).to_owned(),
                    mls_leaf_index: leaf_idx,
                    role: "member".into(),
                    membership_state: "active".into(),
                    joined_epoch: group.epoch().as_u64(),
                    updated_at: now,
                })?;
        }
        Ok(all_members)
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_welcome_for_peers(
        &self,
        conversation_id: &str,
        group_id_bytes: &[u8],
        ui_kind: &str,
        title: Option<&str>,
        member_devices: Vec<(String, String)>,
        welcome_bytes: &[u8],
        peers: &[(&str, &str, &[u8])],
        now: i64,
    ) -> Result<()> {
        let sender_cert: DeviceCert = self
            .local_device
            .device_cert_bytes
            .as_ref()
            .and_then(|bytes| serde_json::from_slice(bytes).ok())
            .ok_or(SubrosaError::Serialization(
                "missing local device certificate",
            ))?;
        let member_certs = self
            .collect_conversation_member_certs(conversation_id, &sender_cert)?
            .into_iter()
            .filter(|member| member.device_cert.device_id != self.local_device.device_id)
            .collect();
        let envelope = WireEnvelope::Welcome {
            conversation_id: conversation_id.to_owned(),
            mls_group_id_b64: URL_SAFE_NO_PAD.encode(group_id_bytes),
            ui_kind: ui_kind.to_owned(),
            title: title.map(str::to_owned),
            sender_account_id: self.local_account.account_id.clone(),
            sender_display_name: Some(self.local_account.display_name.clone()),
            member_devices,
            member_certs,
            welcome_b64: URL_SAFE_NO_PAD.encode(welcome_bytes),
            sender_device_cert: sender_cert,
        };
        let envelope_wire = encode_wire(&envelope)?;

        for (_, dev_id, _) in peers {
            let Some(peer_dev) = self.storage.get_contact_device(dev_id)? else {
                return Err(SubrosaError::Storage("missing peer device record".into()));
            };
            if peer_dev.status != "active" {
                continue;
            }
            let padded_frame = pack_jit_outbound_payload(&envelope_wire)?;
            self.storage.enqueue_outbound(&OutboundQueueItem {
                queue_id: format!("q-{}", Uuid::new_v4()),
                conversation_id: conversation_id.to_owned(),
                target_device_id: (*dev_id).to_owned(),
                related_message_id: None,
                envelope_kind: "welcome".into(),
                padded_payload: padded_frame,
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

    /// Encrypts a text message via MLS and enqueues 4-KB-padded PQ-hybrid frames for all active peers.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if the conversation is missing, MLS encryption fails, or queuing fails.
    pub fn queue_text_message(&self, conversation_id: &str, body_text: &str) -> Result<String> {
        if body_text.len() > MAX_MESSAGE_TEXT_BYTES {
            return Err(SubrosaError::Padding("message body exceeds 16 KB limit"));
        }
        let message_id = format!("msg-{}", Uuid::new_v4());
        self.encrypt_and_enqueue_message(conversation_id, &message_id, body_text, false)?;
        Ok(message_id)
    }

    /// Resolves a message paused by the P0 safe fork rule (`paused_membership_changed`).
    ///
    /// Either re-encrypts & enqueues to the updated membership or deletes the paused draft.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if the message does not exist or re-encryption fails.
    pub fn resolve_paused_message(&self, message_id: &str, resend: bool) -> Result<()> {
        let msg = self
            .storage
            .get_message(message_id)?
            .ok_or_else(|| SubrosaError::Storage("message not found".into()))?;
        if msg.delivery_status != "paused_membership_changed" {
            return Err(SubrosaError::Queue("message is not paused"));
        }
        if !resend {
            return self.storage.delete_message(message_id);
        }
        self.encrypt_and_enqueue_message(&msg.conversation_id, message_id, &msg.body_text, true)
    }

    fn encrypt_and_enqueue_message(
        &self,
        conversation_id: &str,
        message_id: &str,
        body_text: &str,
        reuse_existing_row: bool,
    ) -> Result<()> {
        let conv = self
            .storage
            .get_conversation(conversation_id)?
            .ok_or_else(|| SubrosaError::Storage("conversation not found".into()))?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let mut group = MlsService::load_group(&provider, &conv.mls_group_id)?;
        let signer = Self::load_own_mls_signer(&provider, &group)?;

        let now = current_unix_ts();
        let existing_msgs = self.storage.list_messages(conversation_id)?;
        let lamport_clock = existing_msgs
            .iter()
            .map(|m| m.lamport_clock)
            .max()
            .unwrap_or(0)
            + 1;

        let created_at = now.max(self.cleared_through(conversation_id)?.unwrap_or(0).saturating_add(1));
        let inner_payload = MlsApplicationPayload {
            v: 2,
            body_text: body_text.to_owned(),
            sender_display_name: Some(self.local_account.display_name.clone()),
            lamport_clock,
            created_at,
        };
        let mut inner_bytes = serde_json::to_vec(&inner_payload)
            .map_err(|_| SubrosaError::Serialization("mls inner payload encode"))?;
        let mls_ct =
            MlsService::encrypt_application_message(&provider, &mut group, &signer, &inner_bytes)?;
        inner_bytes.zeroize();
        let current_epoch = group.epoch().as_u64();

        if reuse_existing_row {
            self.storage
                .update_message_delivery_status(message_id, "queued")?;
        } else {
            self.storage.insert_message(&MessageRecord {
                message_id: message_id.to_owned(),
                conversation_id: conversation_id.to_owned(),
                sender_account_id: self.local_account.account_id.clone(),
                sender_device_id: self.local_device.device_id.clone(),
                mls_epoch: current_epoch,
                mls_generation: 0,
                lamport_clock,
                body_text: body_text.to_owned(),
                delivery_status: "queued".into(),
                created_at,
                received_at: now,
                delivered_at: None,
                read_at: None,
            })?;
        }

        // Sensitive metadata (`sender_display_name`, `lamport_clock`, `created_at`) is sealed
        // inside the epoch/generation-ratcheted MLS `PrivateMessage`, keeping outer fields zeroed.
        let envelope = WireEnvelope::ApplicationText {
            conversation_id: conversation_id.to_owned(),
            message_id: message_id.to_owned(),
            sender_account_id: self.local_account.account_id.clone(),
            sender_device_id: self.local_device.device_id.clone(),
            mls_epoch: Some(current_epoch),
            epoch_authenticator_b64: URL_SAFE_NO_PAD.encode(group.epoch_authenticator().as_slice()),
            mls_ciphertext_b64: URL_SAFE_NO_PAD.encode(mls_ct),
        };
        let envelope_wire = encode_wire(&envelope)?;

        let members = self.storage.list_active_members(conversation_id)?;
        let mut target_devices = BTreeSet::new();
        for m in members {
            if m.device_id != self.local_device.device_id {
                target_devices.insert(m.device_id);
            }
        }

        for dev_id in target_devices {
            let Some(peer_dev) = self.storage.get_contact_device(&dev_id)? else {
                continue;
            };
            if peer_dev.status != "active" {
                continue;
            }
            let padded_frame = pack_jit_outbound_payload(&envelope_wire)?;
            self.storage.enqueue_outbound(&OutboundQueueItem {
                queue_id: format!("q-{}", Uuid::new_v4()),
                conversation_id: conversation_id.to_owned(),
                target_device_id: dev_id,
                related_message_id: Some(message_id.to_owned()),
                envelope_kind: "application".into(),
                padded_payload: padded_frame,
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

    fn load_own_mls_signer(
        provider: &SubrosaMlsProvider<'_>,
        group: &openmls::prelude::MlsGroup,
    ) -> Result<SignatureKeyPair> {
        let own_key = group
            .own_leaf()
            .ok_or_else(|| SubrosaError::Mls("missing own leaf".into()))?
            .signature_key()
            .as_slice()
            .to_vec();
        MlsService::load_signature_keypair(provider, &own_key)
    }

    /// Processes an incoming 4-KB-aligned PQ-hybrid frame received over the main chat listener.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] on envelope tampering, invalid MLS state, or SQL failure.
    pub fn process_incoming_wire_frame(&self, frame: &[u8]) -> Result<InboundAction> {
        let wire = zeroize::Zeroizing::new(self.open_outer_envelope(frame)?);
        self.process_wire_payload(&wire, frame.len(), false)
    }

    #[allow(clippy::too_many_lines)]
    fn process_wire_payload(&self, wire: &[u8], frame_len: usize, cached: bool) -> Result<InboundAction> {
        let envelope: WireEnvelope = decode_wire(wire)?;
        let digest = Sha512_256::digest(wire);
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let now = current_unix_ts();
        if matches!(&envelope, WireEnvelope::Commit { .. } | WireEnvelope::ReadReceipt { .. } | WireEnvelope::MessageDelete { .. })
            && self.relay_seen(&digest, now)?
        {
            return Ok(InboundAction::RelayUpdated);
        }

        match envelope {
            WireEnvelope::RelayControlV1 { conversation_id, ciphertext } =>
                self.receive_relay_control(&conversation_id, &ciphertext, cached),

            WireEnvelope::RelayDepositV1 { conversation_id, ciphertext } =>
                self.receive_relay_exchange(&conversation_id, 2, &ciphertext),
            WireEnvelope::RelayFetchV1 { conversation_id, ciphertext } =>
                self.receive_relay_exchange(&conversation_id, 3, &ciphertext),
            WireEnvelope::FileV1 { conversation_id, ciphertext } => {
                if !matches!(frame_len, 40960 | 45056 | 49152) {
                    return Err(SubrosaError::Padding("invalid file frame size"));
                }
                self.receive_file_frame(&conversation_id, &ciphertext, &digest)?;
                Ok(InboundAction::FileTransferUpdated)
            }
            WireEnvelope::InviteAccept { .. } => Err(SubrosaError::Transport(
                "invite accept rejected on main chat listener".into(),
            )),
            WireEnvelope::Welcome {
                conversation_id,
                mls_group_id_b64,
                ui_kind,
                title,
                sender_account_id,
                sender_display_name,
                member_devices,
                member_certs,
                welcome_b64,
                sender_device_cert,
            } => self.process_inbound_welcome_envelope(
                &provider,
                &conversation_id,
                &mls_group_id_b64,
                ui_kind,
                title,
                &sender_account_id,
                sender_display_name.as_deref(),
                member_devices,
                &member_certs,
                &welcome_b64,
                &sender_device_cert,
                now,
            ),
            WireEnvelope::Commit {
                conversation_id,
                commit_b64,
                member_devices,
                member_certs,
                ..
            } => self.handle_inbound_commit(
                &provider,
                &conversation_id,
                &commit_b64,
                &member_devices,
                &member_certs,
                &digest,
            ),
            WireEnvelope::ApplicationText {
                conversation_id,
                message_id,
                sender_account_id,
                sender_device_id,
                mls_epoch,
                epoch_authenticator_b64,
                mls_ciphertext_b64,
            } => {
                if let Some(recorded) = self.storage.received_wire_digest(&message_id)? {
                    if recorded.as_slice() == digest.as_slice() {
                        return Ok(InboundAction::MessageReceived {
                            conversation_id,
                            message_id,
                        });
                    }
                    return Err(SubrosaError::Serialization("conflicting message ID"));
                }
                if self.relay_seen(&digest, now)? {
                    return Ok(InboundAction::RelayUpdated);
                }
                let transaction = self
                    .storage
                    .connection()
                    .unchecked_transaction()
                    .map_err(|err| SubrosaError::Storage(err.to_string()))?;
                let action = self.handle_inbound_application_text(
                    &provider,
                    &conversation_id,
                    message_id,
                    sender_account_id,
                    sender_device_id,
                    mls_epoch,
                    &epoch_authenticator_b64,
                    &mls_ciphertext_b64,
                    now,
                )?;
                if let InboundAction::MessageReceived { ref message_id, .. } = action {
                    self.storage
                        .record_received_wire_digest(message_id, &digest)?;
                }
                if !matches!(action, InboundAction::ForkDetected(_)) {
                    self.relay_record(&digest, now)?;
                }
                transaction
                    .commit()
                    .map_err(|err| SubrosaError::Storage(err.to_string()))?;
                Ok(action)
            }
            WireEnvelope::TransportKeyUpdate {
                version: 1,
                sender_account_id,
                device_cert,
            } => self.handle_inbound_transport_key_update(&sender_account_id, &device_cert, now),
            WireEnvelope::MessageDelete {
                conversation_id,
                ciphertext,
            } => self.handle_inbound_delete(&provider, &conversation_id, &ciphertext, &digest),
            WireEnvelope::ReadReceipt {
                conversation_id,
                mls_ciphertext_b64,
                ..
            } => self.handle_inbound_read_receipt(
                &provider,
                &conversation_id,
                &mls_ciphertext_b64,
                now,
                &digest,
            ),
            WireEnvelope::Reconnect {
                version: 1,
                sender_display_name,
                device_cert,
                fresh_key_package_b64,
                conversation_ids,
            } => self.handle_inbound_reconnect(
                &provider,
                &sender_display_name,
                &device_cert,
                &fresh_key_package_b64,
                &conversation_ids,
                now,
            ),
            WireEnvelope::TransportKeyUpdate { .. } | WireEnvelope::Reconnect { .. } => Err(
                SubrosaError::Serialization("unsupported control envelope version"),
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_inbound_welcome_envelope(
        &self,
        provider: &SubrosaMlsProvider<'_>,
        conversation_id: &str,
        mls_group_id_b64: &str,
        ui_kind: String,
        title: Option<String>,
        sender_account_id: &str,
        sender_display_name: Option<&str>,
        member_devices: Vec<(String, String)>,
        member_certs: &[MemberCertEntry],
        welcome_b64: &str,
        sender_device_cert: &DeviceCert,
        now: i64,
    ) -> Result<InboundAction> {
        // A standalone Welcome is only legitimate as the answer to our own Reconnect after a
        // backup restore. It must target a conversation that is still waiting for re-sync,
        // come from a pinned contact that belongs to it, and carry the recorded MLS group.
        let conv = self
            .storage
            .get_conversation(conversation_id)?
            .ok_or_else(|| SubrosaError::Storage("unknown conversation for resync".into()))?;
        if conv.state != "recovering" {
            return Err(SubrosaError::Mls(
                "welcome rejected for an active conversation".into(),
            ));
        }
        let sender = self
            .storage
            .get_contact(sender_account_id)?
            .ok_or(SubrosaError::Crypto("welcome from unknown contact"))?;
        if sender.root_signing_pubkey != sender_device_cert.extract_root_pubkey()? {
            return Err(SubrosaError::Crypto("welcome sender root key mismatch"));
        }
        if !self
            .storage
            .list_active_members(conversation_id)?
            .iter()
            .any(|m| m.account_id == sender_account_id)
        {
            return Err(SubrosaError::Crypto("welcome sender is not a member"));
        }
        let claimed_group = URL_SAFE_NO_PAD
            .decode(mls_group_id_b64)
            .map_err(|_| SubrosaError::Serialization("invalid group id"))?;
        if claimed_group != conv.mls_group_id {
            return Err(SubrosaError::Mls("welcome group id mismatch".into()));
        }

        let transaction = self
            .storage
            .connection()
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        self.record_verified_device_cert(
            sender_account_id,
            sender_display_name.unwrap_or(sender_account_id),
            sender_device_cert,
            now,
        )?;
        self.apply_member_certs(member_certs, now)?;
        let action = self.handle_inbound_welcome(
            provider,
            conversation_id,
            mls_group_id_b64,
            ui_kind,
            title,
            member_devices,
            welcome_b64,
            true,
            now,
        )?;
        transaction
            .commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        Ok(action)
    }

    fn collect_conversation_member_certs(
        &self,
        conversation_id: &str,
        own_cert: &DeviceCert,
    ) -> Result<Vec<MemberCertEntry>> {
        let mut out = vec![MemberCertEntry {
            account_id: self.local_account.account_id.clone(),
            display_name: self.local_account.display_name.clone(),
            device_cert: own_cert.clone(),
        }];
        let mut seen_devices = BTreeSet::new();
        seen_devices.insert(self.local_device.device_id.clone());

        for m in self.storage.list_active_members(conversation_id)? {
            if !seen_devices.insert(m.device_id.clone()) {
                continue;
            }
            let Some(dev) = self.storage.get_contact_device(&m.device_id)? else {
                continue;
            };
            let Some(ref raw_cert) = dev.device_cert_bytes else {
                continue;
            };
            let Ok(cert) = serde_json::from_slice::<DeviceCert>(raw_cert) else {
                continue;
            };
            let display_name = self
                .storage
                .get_contact(&m.account_id)?
                .map_or_else(|| m.account_id.clone(), |c| c.display_name);
            out.push(MemberCertEntry {
                account_id: m.account_id,
                display_name,
                device_cert: cert,
            });
        }
        Ok(out)
    }

    fn apply_member_certs(&self, certs: &[MemberCertEntry], now: i64) -> Result<()> {
        for entry in certs {
            self.record_verified_device_cert(
                &entry.account_id,
                &entry.display_name,
                &entry.device_cert,
                now,
            )?;
        }
        Ok(())
    }

    fn record_verified_device_cert(
        &self,
        account_id: &str,
        display_name: &str,
        cert: &DeviceCert,
        now: i64,
    ) -> Result<()> {
        if account_id == self.local_account.account_id {
            return Ok(());
        }
        let root_pk = cert.extract_root_pubkey()?;
        cert.verify(&root_pk)?;
        let decoded = cert.decode_device_keys()?;
        if cert.device_id == self.local_device.device_id
            || self
                .storage
                .get_contact_device(&cert.device_id)?
                .is_some_and(|device| device.account_id != account_id)
        {
            return Err(SubrosaError::Crypto(
                "device id belongs to another identity",
            ));
        }
        let existing = self.storage.get_contact(account_id)?;
        if let Some(ref c) = existing
            && c.root_signing_pubkey != root_pk
        {
            return Err(SubrosaError::Crypto(
                "root key mismatch for existing contact",
            ));
        }

        let (effective_name, existing_trust, min_known_seq) = match existing {
            Some(ref c) => {
                let keep_existing_name =
                    display_name.starts_with("Kontakt ") && !c.display_name.starts_with("Kontakt ");
                let chosen = if keep_existing_name || display_name.trim().is_empty() {
                    c.display_name.clone()
                } else {
                    display_name.to_owned()
                };
                (chosen, c.trust_state.clone(), c.last_device_cert_seq)
            }
            None => (display_name.to_owned(), "unverified".to_owned(), 0),
        };

        self.storage.upsert_contact(&ContactRecord {
            account_id: account_id.to_owned(),
            display_name: effective_name,
            local_alias: None,
            root_signing_pubkey: root_pk,
            last_device_cert_seq: cert.sequence_number,
            trust_state: existing_trust,
            created_at: now,
            updated_at: now,
        })?;
        if cert.sequence_number >= min_known_seq || min_known_seq == 0 {
            let cert_bytes = serde_json::to_vec(cert).ok();
            self.storage.upsert_contact_device(&ContactDeviceRecord {
                device_id: cert.device_id.clone(),
                account_id: account_id.to_owned(),
                signing_pubkey_ed25519: decoded.ed25519_pk,
                transport_pubkey_x25519: decoded.x25519_pk,
                transport_pubkey_mlkem1024: decoded.mlkem1024_ek,
                endpoint_handle: decoded.endpoint.as_str().to_owned(),
                status: "active".into(),
                device_cert_bytes: cert_bytes,
                last_seen_at: Some(now),
                added_at: now,
            })?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_inbound_welcome(
        &self,
        provider: &SubrosaMlsProvider<'_>,
        conversation_id: &str,
        mls_group_id_b64: &str,
        ui_kind: String,
        title: Option<String>,
        member_devices: Vec<(String, String)>,
        welcome_b64: &str,
        is_resync: bool,
        now: i64,
    ) -> Result<InboundAction> {
        let mls_group_id = URL_SAFE_NO_PAD
            .decode(mls_group_id_b64)
            .map_err(|_| SubrosaError::Serialization("invalid group id"))?;
        let welcome_bytes = URL_SAFE_NO_PAD
            .decode(welcome_b64)
            .map_err(|_| SubrosaError::Serialization("invalid welcome bytes"))?;

        if !is_resync && self.storage.get_conversation(conversation_id)?.is_some() {
            // An invitation always starts a new conversation; never merge it into an existing one.
            return Err(SubrosaError::Serialization(
                "conversation id already in use",
            ));
        }
        // Callers run inside a transaction, so a rejected group is rolled back with the join.
        let group = MlsService::join_from_welcome(provider, &welcome_bytes)?;
        if group.group_id().as_slice() != mls_group_id.as_slice() {
            return Err(SubrosaError::Mls("welcome group id mismatch".into()));
        }
        // Every leaf must belong to the device its identity names. Certificates sent with the
        // Welcome were recorded (and are rolled back with it) before this check.
        for leaf in MlsService::member_leaves(&group) {
            if !self.leaf_matches_stored_cert(&leaf)? {
                return Err(SubrosaError::Crypto(
                    "welcome member is not bound to a device certificate",
                ));
            }
        }
        self.storage.upsert_conversation(&ConversationRecord {
            conversation_id: conversation_id.to_owned(),
            mls_group_id,
            ui_kind,
            title,
            ciphersuite_id: u16::from(SUBROSA_CIPHERSUITE),
            current_epoch: group.epoch().as_u64(),
            epoch_authenticator: Some(group.epoch_authenticator().as_slice().to_vec()),
            head_commit_id: None,
            state: "active".into(),
            created_at: now,
            updated_at: now,
        })?;

        for (acc_id, dev_id) in member_devices {
            // Route only to devices that are really in the joined group and whose recorded
            // certificate (if any) belongs to the claimed account.
            let Some(leaf_idx) =
                MlsService::find_member_leaf_index(&group, dev_id.as_bytes()).map(|l| l.u32())
            else {
                continue;
            };
            if dev_id != self.local_device.device_id
                && self
                    .storage
                    .get_contact_device(&dev_id)?
                    .is_some_and(|dev| dev.account_id != acc_id)
            {
                continue;
            }
            let leaf_idx = Some(leaf_idx);
            self.storage
                .upsert_conversation_member(&ConversationMemberRecord {
                    conversation_id: conversation_id.to_owned(),
                    account_id: acc_id,
                    device_id: dev_id,
                    mls_leaf_index: leaf_idx,
                    role: "member".into(),
                    membership_state: "active".into(),
                    joined_epoch: group.epoch().as_u64(),
                    updated_at: now,
                })?;
        }

        if is_resync {
            self.insert_system_notice(conversation_id, SYSTEM_KEY_NOTICE, now)?;
            Ok(InboundAction::ResyncedConversation(
                conversation_id.to_owned(),
            ))
        } else {
            Ok(InboundAction::JoinedConversation(
                conversation_id.to_owned(),
            ))
        }
    }

    fn handle_inbound_reconnect(
        &self,
        provider: &SubrosaMlsProvider<'_>,
        sender_display_name: &str,
        cert: &DeviceCert,
        fresh_kp_b64: &str,
        conversation_ids: &[String],
        now: i64,
    ) -> Result<InboundAction> {
        let root_pk = cert.extract_root_pubkey()?;
        let contact = self
            .storage
            .find_contact_by_root_pubkey(&root_pk)?
            .ok_or(SubrosaError::Crypto("unknown root identity on reconnect"))?;

        cert.verify(&root_pk)?;

        let fresh_kp_bytes = URL_SAFE_NO_PAD
            .decode(fresh_kp_b64)
            .map_err(|_| SubrosaError::Serialization("invalid reconnect key package"))?;
        let kp_leaf = MlsService::key_package_leaf(provider, &fresh_kp_bytes)?;
        if !cert.binds_mls_leaf(&kp_leaf.identity, &kp_leaf.signature_key) {
            return Err(SubrosaError::Crypto(
                "reconnect key package is not bound to the device certificate",
            ));
        }

        // A restored device sends one Reconnect per conversation, all carrying the same
        // certificate. Frames after the first therefore repeat the accepted sequence number and
        // only re-key conversations the device has not joined yet.
        if cert.sequence_number == contact.last_device_cert_seq
            && self.is_current_contact_device_cert(&contact.account_id, cert)?
        {
            let transaction = self
                .storage
                .connection()
                .unchecked_transaction()
                .map_err(|err| SubrosaError::Storage(err.to_string()))?;
            let updated_count = self.apply_reconnect_to_conversations(
                provider,
                &contact.account_id,
                cert,
                &fresh_kp_bytes,
                conversation_ids,
                now,
            )?;
            transaction
                .commit()
                .map_err(|err| SubrosaError::Storage(err.to_string()))?;
            if updated_count > 0 {
                return Ok(InboundAction::ReconnectApplied {
                    contact_account_id: contact.account_id,
                    new_sequence: cert.sequence_number,
                    conversations_updated: updated_count,
                });
            }
        }

        if cert.sequence_number <= contact.last_device_cert_seq {
            return Ok(InboundAction::CertSequenceConflict {
                contact_account_id: contact.account_id,
                received_seq: cert.sequence_number,
                known_seq: contact.last_device_cert_seq,
            });
        }

        let decoded = cert.decode_device_keys()?;
        // Contact, device and MLS updates commit together. A failure leaves the sequence
        // number untouched, so the unacknowledged frame can be retried.
        let transaction = self
            .storage
            .connection()
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;

        // Preserve `trust_state` (`verified` remains `verified`) and `local_alias`.
        self.storage.upsert_contact(&ContactRecord {
            account_id: contact.account_id.clone(),
            display_name: sender_display_name.to_owned(),
            local_alias: None,
            root_signing_pubkey: root_pk,
            last_device_cert_seq: cert.sequence_number,
            trust_state: contact.trust_state.clone(),
            created_at: contact.created_at,
            updated_at: now,
        })?;
        self.storage.upsert_contact_device(&ContactDeviceRecord {
            device_id: cert.device_id.clone(),
            account_id: contact.account_id.clone(),
            signing_pubkey_ed25519: decoded.ed25519_pk,
            transport_pubkey_x25519: decoded.x25519_pk,
            transport_pubkey_mlkem1024: decoded.mlkem1024_ek,
            endpoint_handle: decoded.endpoint.as_str().to_owned(),
            status: "active".into(),
            device_cert_bytes: serde_json::to_vec(cert).ok(),
            last_seen_at: Some(now),
            added_at: now,
        })?;
        if cert.revoke_prior_devices {
            self.storage
                .revoke_contact_devices_except(&contact.account_id, &cert.device_id)?;
        }

        let updated_count = self.apply_reconnect_to_conversations(
            provider,
            &contact.account_id,
            cert,
            &fresh_kp_bytes,
            conversation_ids,
            now,
        )?;
        transaction
            .commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;

        Ok(InboundAction::ReconnectApplied {
            contact_account_id: contact.account_id,
            new_sequence: cert.sequence_number,
            conversations_updated: updated_count,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn apply_reconnect_to_conversations(
        &self,
        provider: &SubrosaMlsProvider<'_>,
        contact_account_id: &str,
        cert: &DeviceCert,
        fresh_kp_bytes: &[u8],
        hinted_conv_ids: &[String],
        now: i64,
    ) -> Result<usize> {
        let all_convs = self.storage.list_conversations()?;
        let mut updated = 0usize;

        for mut conv in all_convs {
            // Each Reconnect carries a single-use KeyPackage for the conversations it names.
            // Using it anywhere else would consume it before the intended Welcome.
            if !hinted_conv_ids.iter().any(|id| id == &conv.conversation_id) {
                continue;
            }
            let members = self.storage.list_active_members(&conv.conversation_id)?;
            if !members.iter().any(|m| m.account_id == contact_account_id) {
                continue;
            }
            if members.iter().any(|m| m.device_id == cert.device_id) {
                // Already re-keyed by an earlier (or replayed) Reconnect.
                continue;
            }
            let old_devs: Vec<String> = members
                .iter()
                .filter(|m| m.account_id == contact_account_id)
                .map(|m| m.device_id.clone())
                .collect();

            let mut group = MlsService::load_group(provider, &conv.mls_group_id)?;
            let mut remove_leaves = Vec::new();
            for old_dev in &old_devs {
                if let Some(leaf) = MlsService::find_member_leaf_index(&group, old_dev.as_bytes()) {
                    remove_leaves.push(leaf);
                }
            }
            // Every remaining member receives a Reconnect. Exactly one of them, the one with
            // the smallest device id, re-adds the device and distributes the commit; if each
            // member committed on its own, groups of three or more would fork.
            let leader = group
                .members()
                .filter(|m| !remove_leaves.contains(&m.index))
                .map(|m| m.credential.serialized_content().to_vec())
                .filter(|identity| identity.as_slice() != cert.device_id.as_bytes())
                .min();
            if leader.as_deref() != Some(self.local_device.device_id.as_bytes()) {
                continue;
            }
            let signer = Self::load_own_mls_signer(provider, &group)?;

            let swap = if remove_leaves.is_empty() {
                MlsService::add_members(provider, &mut group, &signer, &[fresh_kp_bytes])?
            } else {
                MlsService::replace_member_atomic(
                    provider,
                    &mut group,
                    &signer,
                    &remove_leaves,
                    fresh_kp_bytes,
                )?
            };

            for old_dev in &old_devs {
                if let Some(mut m) = members.iter().find(|m| &m.device_id == old_dev).cloned() {
                    m.membership_state = "removed".into();
                    m.updated_at = now;
                    self.storage.upsert_conversation_member(&m)?;
                }
            }
            let new_leaf = MlsService::find_member_leaf_index(&group, cert.device_id.as_bytes())
                .map(|l| l.u32());
            self.storage
                .upsert_conversation_member(&ConversationMemberRecord {
                    conversation_id: conv.conversation_id.clone(),
                    account_id: contact_account_id.to_owned(),
                    device_id: cert.device_id.clone(),
                    mls_leaf_index: new_leaf,
                    role: "member".into(),
                    membership_state: "active".into(),
                    joined_epoch: swap.new_epoch,
                    updated_at: now,
                })?;

            conv.current_epoch = swap.new_epoch;
            conv.epoch_authenticator = Some(swap.epoch_authenticator);
            conv.state = "active".into();
            conv.updated_at = now;
            self.storage.upsert_conversation(&conv)?;

            let other_devices: Vec<String> = members
                .iter()
                .filter(|m| {
                    m.account_id != contact_account_id
                        && m.device_id != self.local_device.device_id
                })
                .map(|m| m.device_id.clone())
                .collect();
            if !other_devices.is_empty() {
                let display_name = self
                    .storage
                    .get_contact(contact_account_id)?
                    .map_or_else(|| contact_account_id.to_owned(), |c| c.display_name);
                self.enqueue_member_addition_commit(
                    &conv.conversation_id,
                    &other_devices,
                    &swap.commit_bytes,
                    (contact_account_id.to_owned(), cert.device_id.clone()),
                    MemberCertEntry {
                        account_id: contact_account_id.to_owned(),
                        display_name,
                        device_cert: cert.clone(),
                    },
                    now,
                )?;
            }

            let refreshed_members: Vec<(String, String)> = self
                .storage
                .list_active_members(&conv.conversation_id)?
                .into_iter()
                .map(|m| (m.account_id, m.device_id))
                .collect();

            self.enqueue_welcome_for_peers(
                &conv.conversation_id,
                &conv.mls_group_id,
                &conv.ui_kind,
                conv.title.as_deref(),
                refreshed_members,
                &swap.welcome_bytes,
                &[(contact_account_id, &cert.device_id, fresh_kp_bytes)],
                now,
            )?;

            self.insert_system_notice(&conv.conversation_id, SYSTEM_KEY_NOTICE, now)?;
            updated += 1;
        }

        Ok(updated)
    }

    fn is_current_contact_device_cert(&self, account_id: &str, cert: &DeviceCert) -> Result<bool> {
        let Some(device) = self.storage.get_contact_device(&cert.device_id)? else {
            return Ok(false);
        };
        Ok(device.account_id == account_id
            && device.status == "active"
            && device
                .device_cert_bytes
                .as_deref()
                .and_then(|bytes| serde_json::from_slice::<DeviceCert>(bytes).ok())
                .is_some_and(|stored| &stored == cert))
    }

    /// Returns whether an MLS leaf is backed by a root-signed certificate for its device: this
    /// device's own certificate, or the stored certificate of a contact device.
    fn leaf_matches_stored_cert(&self, leaf: &ProposedLeaf) -> Result<bool> {
        if leaf.identity == self.local_device.device_id.as_bytes() {
            return Ok(self.device_mls_signature_pubkey()? == leaf.signature_key.as_slice());
        }
        let Ok(device_id) = std::str::from_utf8(&leaf.identity) else {
            return Ok(false);
        };
        let Some(device) = self.storage.get_contact_device(device_id)? else {
            return Ok(false);
        };
        Ok(device
            .device_cert_bytes
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<DeviceCert>(bytes).ok())
            .is_some_and(|cert| cert.binds_mls_leaf(&leaf.identity, &leaf.signature_key)))
    }

    /// Returns whether a leaf added by a commit is backed by a stored certificate or by one
    /// of the certificates sent along with the commit that would be accepted for its account.
    fn added_leaf_is_certified(&self, leaf: &ProposedLeaf, offered: &[MemberCertEntry]) -> bool {
        if self.leaf_matches_stored_cert(leaf).unwrap_or(false) {
            return true;
        }
        offered.iter().any(|entry| {
            let cert = &entry.device_cert;
            if !cert.binds_mls_leaf(&leaf.identity, &leaf.signature_key)
                || entry.account_id == self.local_account.account_id
                || cert.device_id == self.local_device.device_id
            {
                return false;
            }
            let Ok(claimed_root) = cert.extract_root_pubkey() else {
                return false;
            };
            if cert.verify(&claimed_root).is_err() {
                return false;
            }
            let root_ok = match self.storage.get_contact(&entry.account_id) {
                Ok(Some(contact)) => contact.root_signing_pubkey == claimed_root,
                Ok(None) => true,
                Err(_) => false,
            };
            let device_ok = match self.storage.get_contact_device(&cert.device_id) {
                Ok(Some(device)) => device.account_id == entry.account_id,
                Ok(None) => true,
                Err(_) => false,
            };
            root_ok && device_ok
        })
    }

    fn insert_system_notice(&self, conversation_id: &str, body_text: &str, now: i64) -> Result<()> {
        let existing_msgs = self.storage.list_messages(conversation_id)?;
        let lamport_clock = existing_msgs
            .iter()
            .map(|m| m.lamport_clock)
            .max()
            .unwrap_or(0)
            + 1;
        self.storage.insert_message(&MessageRecord {
            message_id: format!("sys-{}", Uuid::new_v4()),
            conversation_id: conversation_id.to_owned(),
            sender_account_id: self.local_account.account_id.clone(),
            sender_device_id: self.local_device.device_id.clone(),
            mls_epoch: 0,
            mls_generation: 0,
            lamport_clock,
            body_text: body_text.to_owned(),
            delivery_status: "system_notice".into(),
            created_at: now,
            received_at: now,
            delivered_at: None,
            read_at: None,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn handle_inbound_commit(
        &self,
        provider: &SubrosaMlsProvider<'_>,
        conversation_id: &str,
        commit_b64: &str,
        member_devices: &[(String, String)],
        member_certs: &[MemberCertEntry],
        digest: &[u8],
    ) -> Result<InboundAction> {
        let now = current_unix_ts();
        let mut conv = self
            .storage
            .get_conversation(conversation_id)?
            .ok_or_else(|| SubrosaError::Storage("unknown conversation".into()))?;
        let commit_bytes = URL_SAFE_NO_PAD
            .decode(commit_b64)
            .map_err(|_| SubrosaError::Serialization("invalid commit bytes"))?;
        let transaction = self
            .storage
            .connection()
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        let mut group = MlsService::load_group(provider, &conv.mls_group_id)?;
        let leaves_before = group.members().count();
        let identities_before: BTreeSet<Vec<u8>> = group
            .members()
            .map(|m| m.credential.serialized_content().to_vec())
            .collect();
        let authorize_add = |leaf: &ProposedLeaf| self.added_leaf_is_certified(leaf, member_certs);
        match MlsService::process_incoming(provider, &mut group, &commit_bytes, &authorize_add)? {
            ProcessedMlsEvent::CommitApplied {
                new_epoch,
                epoch_authenticator,
            } => {
                let leaves_after = group.members().count();
                // Only routing entries for leaves this commit actually added are trusted, each
                // backed by a signed certificate for the same account and device.
                let added: Vec<&MemberCertEntry> = member_devices
                    .iter()
                    .filter(|(_, dev_id)| {
                        !identities_before.contains(dev_id.as_bytes())
                            && MlsService::find_member_leaf_index(&group, dev_id.as_bytes())
                                .is_some()
                    })
                    .filter_map(|(acc_id, dev_id)| {
                        member_certs.iter().find(|entry| {
                            &entry.account_id == acc_id && &entry.device_cert.device_id == dev_id
                        })
                    })
                    .collect();
                let membership_changed = !added.is_empty() || leaves_before != leaves_after;
                if membership_changed {
                    self.storage
                        .pause_queued_messages_for_membership_change(conversation_id)?;
                }
                let added_certs: Vec<MemberCertEntry> = added.iter().copied().cloned().collect();
                self.apply_member_certs(&added_certs, now)?;
                // Stop routing to devices this commit removed from the group.
                let previous_members = self.storage.list_active_members(conversation_id)?;
                for mut member in previous_members.iter().cloned() {
                    if MlsService::find_member_leaf_index(&group, member.device_id.as_bytes())
                        .is_none()
                    {
                        member.membership_state = "removed".into();
                        member.updated_at = now;
                        self.storage.upsert_conversation_member(&member)?;
                    }
                }
                let only_replaced_devices = !added_certs.is_empty()
                    && added_certs.iter().all(|entry| {
                        previous_members
                            .iter()
                            .any(|m| m.account_id == entry.account_id)
                    });
                let added_devices: Vec<(String, String)> = added_certs
                    .iter()
                    .map(|entry| {
                        (
                            entry.account_id.clone(),
                            entry.device_cert.device_id.clone(),
                        )
                    })
                    .collect();
                for (acc_id, dev_id) in &added_devices {
                    let leaf_idx = MlsService::find_member_leaf_index(&group, dev_id.as_bytes())
                        .map(|l| l.u32());
                    self.storage
                        .upsert_conversation_member(&ConversationMemberRecord {
                            conversation_id: conversation_id.to_owned(),
                            account_id: acc_id.clone(),
                            device_id: dev_id.clone(),
                            mls_leaf_index: leaf_idx,
                            role: "member".into(),
                            membership_state: "active".into(),
                            joined_epoch: new_epoch,
                            updated_at: now,
                        })?;
                }
                if only_replaced_devices {
                    self.insert_system_notice(conversation_id, SYSTEM_KEY_NOTICE, now)?;
                } else if !added_devices.is_empty() {
                    self.insert_system_notice(
                        conversation_id,
                        "Neues Mitglied zur Gruppe hinzugefügt.",
                        now,
                    )?;
                } else if leaves_before != leaves_after {
                    self.insert_system_notice(
                        conversation_id,
                        "Die Gruppenmitglieder haben sich geändert.",
                        now,
                    )?;
                }
                conv.current_epoch = new_epoch;
                conv.epoch_authenticator = Some(epoch_authenticator);
                conv.updated_at = now;
                self.storage.upsert_conversation(&conv)?;
                self.relay_record(digest, now)?;
                transaction
                    .commit()
                    .map_err(|err| SubrosaError::Storage(err.to_string()))?;
                Ok(InboundAction::EpochAdvanced {
                    conversation_id: conversation_id.to_owned(),
                    new_epoch,
                })
            }
            _ => Err(SubrosaError::Mls("expected mls commit".into())),
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_inbound_application_text(
        &self,
        provider: &SubrosaMlsProvider<'_>,
        conversation_id: &str,
        message_id: String,
        sender_account_id: String,
        sender_device_id: String,
        sender_mls_epoch: Option<u64>,
        epoch_authenticator_b64: &str,
        mls_ciphertext_b64: &str,
        now: i64,
    ) -> Result<InboundAction> {
        let mut conv = self
            .storage
            .get_conversation(conversation_id)?
            .ok_or_else(|| SubrosaError::Storage("unknown conversation".into()))?;
        let mut group = MlsService::load_group(provider, &conv.mls_group_id)?;

        let remote_auth = URL_SAFE_NO_PAD
            .decode(epoch_authenticator_b64)
            .map_err(|_| SubrosaError::Serialization("invalid authenticator"))?;
        let local_epoch = group.epoch().as_u64();
        let remote_epoch = sender_mls_epoch.unwrap_or(local_epoch);
        match detect_fork(
            local_epoch,
            group.epoch_authenticator().as_slice(),
            remote_epoch,
            &remote_auth,
        ) {
            ForkStatus::ForkDetected => {
                conv.state = "fork_detected".into();
                conv.updated_at = now;
                self.storage.upsert_conversation(&conv)?;
                return Ok(InboundAction::ForkDetected(conversation_id.to_owned()));
            }
            ForkStatus::RemoteAhead => {
                // Sender is at a newer epoch whose MLS Commit has not arrived yet;
                // withhold ACK so sender's outbound queue retries after the Commit lands.
                return Err(SubrosaError::Mls(
                    "remote epoch ahead; awaiting in-flight commit".into(),
                ));
            }
            ForkStatus::InSync | ForkStatus::LocalAhead => {}
        }

        let mls_ct = URL_SAFE_NO_PAD
            .decode(mls_ciphertext_b64)
            .map_err(|_| SubrosaError::Serialization("invalid mls ciphertext"))?;
        match MlsService::process_incoming(provider, &mut group, &mls_ct, &|_| false)? {
            ProcessedMlsEvent::ApplicationMessage {
                plaintext,
                epoch,
                sender_identity,
            } => {
                if sender_identity != sender_device_id.as_bytes()
                    || self
                        .storage
                        .get_contact_device(&sender_device_id)?
                        .is_none_or(|device| device.account_id != sender_account_id)
                {
                    return Err(SubrosaError::Mls(
                        "message sender does not match MLS identity".into(),
                    ));
                }
                let inner: MlsApplicationPayload = serde_json::from_slice(&plaintext)
                    .map_err(|_| SubrosaError::Serialization("invalid MLS application payload"))?;
                if inner.v != 2 {
                    return Err(SubrosaError::Serialization(
                        "unsupported MLS application version",
                    ));
                }
                let MlsApplicationPayload {
                    body_text,
                    sender_display_name: resolved_display_name,
                    lamport_clock,
                    created_at,
                    ..
                } = inner;
                if self.cleared_through(conversation_id)?.is_some_and(|cutoff| created_at <= cutoff) {
                    return Ok(InboundAction::MessagesDeleted(conversation_id.to_owned()));
                }
                let created_at = if created_at > 0 { created_at } else { now };
                if let Some(clean_name) = resolved_display_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let _ = self.storage.update_contact_display_name(
                        &sender_account_id,
                        clean_name,
                        now,
                    );
                }
                if self.storage.get_message(&message_id)?.is_some() {
                    return Err(SubrosaError::Serialization("conflicting message ID"));
                }
                if self.consume_tombstone(conversation_id, &message_id, &sender_device_id)? {
                    return Ok(InboundAction::MessagesDeleted(conversation_id.to_owned()));
                }
                self.storage.insert_message(&MessageRecord {
                    message_id: message_id.clone(),
                    conversation_id: conversation_id.to_owned(),
                    sender_account_id,
                    sender_device_id,
                    mls_epoch: epoch,
                    mls_generation: 0,
                    lamport_clock,
                    body_text,
                    delivery_status: "delivered".into(),
                    created_at,
                    received_at: now,
                    delivered_at: None,
                    read_at: None,
                })?;
                conv.updated_at = now;
                self.storage.upsert_conversation(&conv)?;
                Ok(InboundAction::MessageReceived {
                    conversation_id: conversation_id.to_owned(),
                    message_id,
                })
            }
            _ => Err(SubrosaError::Mls("expected application message".into())),
        }
    }

    fn handle_inbound_transport_key_update(
        &self,
        sender_account_id: &str,
        cert: &DeviceCert,
        now: i64,
    ) -> Result<InboundAction> {
        let root_pk = cert.extract_root_pubkey()?;
        let contact = self
            .storage
            .get_contact(sender_account_id)?
            .ok_or(SubrosaError::Crypto(
                "unknown contact on transport key update",
            ))?;
        if contact.root_signing_pubkey != root_pk {
            return Err(SubrosaError::Crypto(
                "root identity mismatch on transport key update",
            ));
        }
        cert.verify(&root_pk)?;

        if cert.sequence_number <= contact.last_device_cert_seq {
            return Ok(InboundAction::CertSequenceConflict {
                contact_account_id: contact.account_id,
                received_seq: cert.sequence_number,
                known_seq: contact.last_device_cert_seq,
            });
        }

        let decoded = cert.decode_device_keys()?;
        let transaction = self
            .storage
            .connection()
            .unchecked_transaction()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        self.storage.upsert_contact(&ContactRecord {
            account_id: contact.account_id.clone(),
            display_name: contact.display_name,
            local_alias: contact.local_alias,
            root_signing_pubkey: root_pk,
            last_device_cert_seq: cert.sequence_number,
            trust_state: contact.trust_state,
            created_at: contact.created_at,
            updated_at: now,
        })?;
        self.storage.upsert_contact_device(&ContactDeviceRecord {
            device_id: cert.device_id.clone(),
            account_id: contact.account_id.clone(),
            signing_pubkey_ed25519: decoded.ed25519_pk,
            transport_pubkey_x25519: decoded.x25519_pk,
            transport_pubkey_mlkem1024: decoded.mlkem1024_ek,
            endpoint_handle: decoded.endpoint.as_str().to_owned(),
            status: "active".into(),
            device_cert_bytes: serde_json::to_vec(cert).ok(),
            last_seen_at: Some(now),
            added_at: now,
        })?;

        self.storage
            .retry_outbound_for_device(&cert.device_id, now)?;
        transaction
            .commit()
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;

        Ok(InboundAction::TransportKeyRotated {
            contact_account_id: contact.account_id,
            new_sequence: cert.sequence_number,
        })
    }

    fn handle_inbound_read_receipt(
        &self,
        provider: &SubrosaMlsProvider<'_>,
        conversation_id: &str,
        mls_ciphertext_b64: &str,
        now: i64,
        digest: &[u8],
    ) -> Result<InboundAction> {
        let conv = self
            .storage
            .get_conversation(conversation_id)?
            .ok_or_else(|| SubrosaError::Storage("unknown conversation".into()))?;
        let mut group = MlsService::load_group(provider, &conv.mls_group_id)?;
        let mls_ct = URL_SAFE_NO_PAD
            .decode(mls_ciphertext_b64)
            .map_err(|_| SubrosaError::Serialization("invalid receipt mls ciphertext"))?;
        let tx = self.storage.connection().unchecked_transaction()?;
        match MlsService::process_incoming(provider, &mut group, &mls_ct, &|_| false)? {
            ProcessedMlsEvent::ApplicationMessage { plaintext, .. } => {
                let payload: ReadReceiptPayload = serde_json::from_slice(&plaintext)
                    .map_err(|_| SubrosaError::Serialization("invalid read receipt payload"))?;
                let count = if self.read_receipts_enabled()? {
                    let read_ts = if payload.read_at > 0 {
                        payload.read_at
                    } else {
                        now
                    };
                    self.storage.mark_outgoing_messages_read(
                        conversation_id,
                        &self.local_device.device_id,
                        &payload.message_ids,
                        read_ts,
                    )?
                } else {
                    0
                };
                self.relay_record(digest, now)?;
                tx.commit()?;
                Ok(InboundAction::ReadReceiptReceived {
                    conversation_id: conversation_id.to_owned(),
                    count,
                })
            }
            _ => Err(SubrosaError::Mls(
                "expected receipt application message".into(),
            )),
        }
    }

    /// Flushes due outbound frames through the supplied [`FrameSender`].
    ///
    /// # Errors
    /// Returns [`SubrosaError`] on storage error.
    pub async fn flush_outbound(&self, sender: &dyn FrameSender) -> Result<QueueBatchStats> {
        process_due_queue_items(&self.storage, sender, current_unix_ts()).await
    }

    /// Loads the persisted network configuration into [`NetworkConfig`].
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if persisted settings are invalid.
    pub fn load_network_config(&self) -> Result<NetworkConfig> {
        let Some(rec) = self.storage.get_network_settings()? else {
            return Ok(NetworkConfig::default());
        };
        let mode = TransportMode::parse(&rec.transport_mode)?;
        let bridge_lines: Vec<String> = serde_json::from_str(&rec.bridge_lines_json)
            .map_err(|_| SubrosaError::BridgeConfig("invalid bridge lines json"))?;
        let proxy = if rec.proxy_enabled {
            let host = rec
                .proxy_host
                .ok_or(SubrosaError::ProxyConfig("missing proxy host"))?;
            let port = rec
                .proxy_port
                .ok_or(SubrosaError::ProxyConfig("missing proxy port"))?;
            Some(ProxyConfig {
                scheme: rec.proxy_scheme,
                host,
                port,
                username: rec.proxy_username,
                password: rec.proxy_password.map(SecretString::from),
            })
        } else {
            None
        };
        Ok(NetworkConfig {
            mode,
            bridge_lines,
            pt_binary_path: rec.pt_binary_path.map(std::path::PathBuf::from),
            proxy,
        })
    }

    /// Persists updated network transport / bridge / proxy settings inside `SQLCipher`.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if serialization or SQL persistence fails.
    pub fn save_network_config(&self, cfg: &NetworkConfig) -> Result<()> {
        let bridge_lines_json = serde_json::to_string(&cfg.bridge_lines)
            .map_err(|_| SubrosaError::BridgeConfig("failed to encode bridge lines"))?;
        let (proxy_enabled, proxy_scheme, proxy_host, proxy_port, proxy_username, proxy_password) =
            match &cfg.proxy {
                Some(p) => (
                    true,
                    p.scheme.clone(),
                    Some(p.host.clone()),
                    Some(p.port),
                    p.username.clone(),
                    p.password.as_ref().map(|s| s.expose_secret().to_owned()),
                ),
                None => (false, "http".into(), None, None, None, None),
            };
        self.storage
            .upsert_network_settings(&NetworkSettingsRecord {
                transport_mode: cfg.mode.as_str().to_owned(),
                bridge_lines_json,
                pt_binary_path: cfg
                    .pt_binary_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                proxy_enabled,
                proxy_scheme,
                proxy_host,
                proxy_port,
                proxy_username,
                proxy_password,
                updated_at: current_unix_ts(),
            })
    }

    /// Verhalten bei blockiertem Tor und zuletzt funktionierender Ausweich-Modus.
    ///
    /// # Errors
    /// Meldet Datenbankfehler.
    pub fn network_fallback(&self) -> Result<(FallbackPolicy, Option<TransportMode>)> {
        use rusqlite::OptionalExtension;
        let row: Option<(String, Option<String>)> = self
            .storage
            .connection()
            .query_row(
                "SELECT policy, last_mode FROM network_fallback WHERE singleton_id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((policy, last)) = row else {
            return Ok((FallbackPolicy::Ask, None));
        };
        Ok((
            FallbackPolicy::parse(&policy)?,
            last.as_deref().map(TransportMode::parse).transpose()?,
        ))
    }

    /// Speichert das Verhalten bei blockiertem Tor und den zuletzt funktionierenden Ausweich-Modus.
    ///
    /// # Errors
    /// Meldet Datenbankfehler.
    pub fn set_network_fallback(
        &self,
        policy: FallbackPolicy,
        last_mode: Option<TransportMode>,
    ) -> Result<()> {
        self.storage.connection().execute(
            "INSERT INTO network_fallback(singleton_id, policy, last_mode) VALUES(1, ?1, ?2)
             ON CONFLICT(singleton_id) DO UPDATE SET policy = excluded.policy, last_mode = excluded.last_mode",
            rusqlite::params![policy.as_str(), last_mode.map(TransportMode::as_str)],
        )?;
        Ok(())
    }

    /// Accesses the internal unwrapped device seed strictly for cryptographic verification/tests.
    #[must_use]
    pub const fn device_seed(&self) -> &SecretBox<[u8; 32]> {
        &self.device_seed
    }

    /// Accesses the internal master keys.
    #[must_use]
    pub const fn master_keys(&self) -> &MasterKeyMaterial {
        &self.master_keys
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MlsApplicationPayload {
    v: u8,
    body_text: String,
    sender_display_name: Option<String>,
    lamport_clock: u64,
    created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReadReceiptPayload {
    message_ids: Vec<String>,
    read_at: i64,
}

struct DecodedInvite {
    invite: OneTimeInviteToken,
    root_pk: Vec<u8>,
    ed25519_pk: Vec<u8>,
    x25519_pk: Vec<u8>,
    mlkem1024_ek: Vec<u8>,
    endpoint_handle: String,
    kp_bytes: Vec<u8>,
    hop_device_id: String,
}

fn read_existing_salt(salt_path: &std::path::Path) -> Result<[u8; 32]> {
    std::fs::read(salt_path)?
        .as_slice()
        .try_into()
        .map_err(|_| SubrosaError::Keystore("corrupted keystore salt length"))
}

fn read_or_create_salt(salt_path: &std::path::Path) -> Result<[u8; 32]> {
    if salt_path.exists() {
        let bytes = std::fs::read(salt_path)?;
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| SubrosaError::Keystore("corrupted keystore salt length"))
    } else {
        let mut s = [0u8; 32];
        rand::rng().fill_bytes(&mut s);
        if let Some(parent) = salt_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(salt_path, s)?;
        Ok(s)
    }
}

fn seed_default_network_settings(storage: &Storage, now: i64) -> Result<()> {
    if storage.get_network_settings()?.is_none() {
        storage.upsert_network_settings(&NetworkSettingsRecord {
            transport_mode: TransportMode::Direct.as_str().to_owned(),
            bridge_lines_json: "[]".into(),
            pt_binary_path: None,
            proxy_enabled: false,
            proxy_scheme: "http".into(),
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            updated_at: now,
        })?;
    }
    Ok(())
}

fn pq_pk_from_device(dev: &ContactDeviceRecord) -> Result<PqTransportPublicKey> {
    let x25519_pk: [u8; 32] = dev
        .transport_pubkey_x25519
        .as_slice()
        .try_into()
        .map_err(|_| SubrosaError::Crypto("invalid peer x25519 key length"))?;
    Ok(PqTransportPublicKey {
        mlkem1024_ek: dev.transport_pubkey_mlkem1024.clone(),
        x25519_pk,
    })
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::identity::COMPACT_INVITE_PREFIX;
    use crate::keystore::{Argon2Params, Argon2idMasterPasswordProvider};

    /// Liefert alle fälligen Frames von `source` an `target`, optional in umgekehrter Reihenfolge.
    fn deliver_files(
        source: &SubrosaEngine,
        target: &SubrosaEngine,
        reverse: bool,
    ) -> Result<Vec<Vec<u8>>> {
        let mut batch =
            crate::queue::prepare_due_outbound_batch(source.storage(), current_unix_ts(), 64)?;
        if reverse {
            batch.reverse();
        }
        let mut frames = Vec::new();
        for item in batch {
            assert!(matches!(item.padded_payload.len(), 40960 | 45056 | 49152));
            assert_eq!(
                target.process_incoming_wire_frame(&item.padded_payload)?,
                InboundAction::FileTransferUpdated
            );
            source.storage().purge_acked_outbound(&item.queue_id)?;
            frames.push(item.padded_payload);
        }
        Ok(frames)
    }

    fn stored_parts(engine: &SubrosaEngine) -> Result<i64> {
        Ok(engine
            .storage()
            .connection()
            .query_row("SELECT count(*) FROM file_parts", [], |r| r.get(0))?)
    }

    /// Liefert alle fälligen Frames und gibt die Ergebnisse zurück.
    fn deliver_all(source: &SubrosaEngine, target: &SubrosaEngine) -> Result<Vec<InboundAction>> {
        let batch =
            crate::queue::prepare_due_outbound_batch(source.storage(), current_unix_ts(), 64)?;
        let mut actions = Vec::new();
        for item in batch {
            actions.push(target.process_incoming_wire_frame(&item.padded_payload)?);
            source.storage().purge_acked_outbound(&item.queue_id)?;
        }
        Ok(actions)
    }

    fn message_count(engine: &SubrosaEngine, chat: &str) -> Result<usize> {
        Ok(engine.storage().list_messages(chat)?.len())
    }

    #[test]
    fn delete_for_everyone_recalls_unsent_handles_reordering_and_clears_chat() -> Result<()> {
        let a = tempdir()?;
        let b = tempdir()?;
        let (mut alice, _) = init_test_engine(a.path(), "A", 'a')?;
        let (mut bob, ep) = init_test_engine(b.path(), "B", 'b')?;
        let (chat, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep)?;
        let before = message_count(&bob, &chat)?;

        // Zugestellt, dann für alle gelöscht.
        let first = alice.queue_text_message(&chat, "Erste")?;
        deliver_all(&alice, &bob)?;
        assert_eq!(message_count(&bob, &chat)?, before + 1);
        alice.delete_for_everyone(&chat, std::slice::from_ref(&first), false)?;
        assert_eq!(
            deliver_all(&alice, &bob)?,
            [InboundAction::MessagesDeleted(chat.clone())]
        );
        assert_eq!(message_count(&bob, &chat)?, before);
        assert!(alice.storage().get_message(&first)?.is_none());

        // Noch nicht verschickt: Die Nachricht verlässt das Gerät nie.
        let unsent = alice.queue_text_message(&chat, "Zurückrufen")?;
        alice.delete_for_everyone(&chat, std::slice::from_ref(&unsent), false)?;
        let frames = deliver_all(&alice, &bob)?;
        assert_eq!(frames, [InboundAction::MessagesDeleted(chat.clone())]);
        assert_eq!(message_count(&bob, &chat)?, before);

        // Unterwegs: Die Löschanweisung überholt die Nachricht.
        let racing = alice.queue_text_message(&chat, "Überholt")?;
        let in_flight =
            crate::queue::prepare_due_outbound_batch(alice.storage(), current_unix_ts(), 64)?;
        assert_eq!(in_flight.len(), 1);
        alice.delete_for_everyone(&chat, std::slice::from_ref(&racing), false)?;
        deliver_all(&alice, &bob)?;
        assert_eq!(
            bob.process_incoming_wire_frame(&in_flight[0].padded_payload)?,
            InboundAction::MessagesDeleted(chat.clone())
        );
        assert!(bob.storage().get_message(&racing)?.is_none());

        // Im Chat zu zweit darf Bob Alices Nachricht löschen und den Verlauf leeren.
        let foreign = alice.queue_text_message(&chat, "Von Alice")?;
        deliver_all(&alice, &bob)?;
        bob.delete_for_everyone(&chat, std::slice::from_ref(&foreign), false)?;
        deliver_all(&bob, &alice)?;
        assert!(alice.storage().get_message(&foreign)?.is_none());
        alice.queue_text_message(&chat, "Noch eine")?;
        deliver_all(&alice, &bob)?;
        bob.delete_for_everyone(&chat, &[], true)?;
        deliver_all(&bob, &alice)?;
        assert_eq!(message_count(&alice, &chat)?, 0);
        assert_eq!(message_count(&bob, &chat)?, 0);
        Ok(())
    }

    #[test]
    fn file_transfer_uses_a_window_survives_reordering_and_restart() -> Result<()> {
        let a = tempdir()?;
        let b = tempdir()?;
        let (mut alice, _) = init_test_engine(a.path(), "A", 'a')?;
        let (mut bob, ep) = init_test_engine(b.path(), "B", 'b')?;
        let (chat, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep)?;
        let input = a.path().join("Test.bin");
        let bytes: Vec<u8> = (0..20 * 24 * 1024 + 97u32)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        std::fs::write(&input, &bytes)?;
        let id = alice.offer_file(&chat, &input, "application/octet-stream")?;
        std::fs::remove_file(input)?;
        assert_eq!(deliver_files(&alice, &bob, false)?.len(), 1);
        assert!(bob.export_file(id).is_err());
        bob.answer_file(id, true)?;
        assert_eq!(deliver_files(&bob, &alice, false)?.len(), 1);

        // Das erste Fenster umfasst 16 Teile und kommt in umgekehrter Reihenfolge an.
        let window = deliver_files(&alice, &bob, true)?;
        assert_eq!(window.len(), 16);
        assert_eq!(bob.files_in_chat(&chat)?[0].confirmed, 16 * 24 * 1024);

        // Neustart des Empfängers und erneut zugestellter Frame ändern nichts.
        drop(bob);
        let (bob, _) = init_test_engine(b.path(), "B", 'b')?;
        bob.process_incoming_wire_frame(&window[3])?;
        assert_eq!(bob.files_in_chat(&chat)?[0].confirmed, 16 * 24 * 1024);

        assert_eq!(deliver_files(&bob, &alice, false)?.len(), 1);
        assert_eq!(deliver_files(&alice, &bob, false)?.len(), 5);
        assert_eq!(bob.files_in_chat(&chat)?[0].state, "complete");
        assert_eq!(deliver_files(&bob, &alice, false)?.len(), 1);
        assert_eq!(alice.files_in_chat(&chat)?[0].state, "complete");
        assert_eq!(stored_parts(&alice)?, 0);
        assert_eq!(bob.export_file(id)?, bytes);
        Ok(())
    }

    #[test]
    fn file_offer_enforces_limit_and_decline_before_payload() -> Result<()> {
        let a = tempdir()?;
        let b = tempdir()?;
        let (mut alice, _) = init_test_engine(a.path(), "A", 'a')?;
        let (mut bob, ep) = init_test_engine(b.path(), "B", 'b')?;
        let (chat, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep)?;
        let path = a.path().join("Limit.bin");
        let file = std::fs::File::create(&path)?;
        let limit = 100 * 1024 * 1024;
        file.set_len(limit + 1)?;
        assert!(alice.offer_file(&chat, &path, "application/octet-stream").is_err());
        assert_eq!(alice.files_in_chat(&chat)?.len(), 0);
        file.set_len(limit)?;
        drop(file);
        let id = alice.offer_file(&chat, &path, "application/octet-stream")?;
        assert_eq!(deliver_files(&alice, &bob, false)?.len(), 1);
        let offered = &bob.files_in_chat(&chat)?[0];
        assert_eq!(offered.size, limit);
        assert_eq!(offered.confirmed, 0);
        bob.answer_file(id, false)?;
        assert_eq!(deliver_files(&bob, &alice, false)?.len(), 1);
        assert_eq!(alice.files_in_chat(&chat)?[0].state, "declined");
        assert_eq!(stored_parts(&alice)?, 0);
        assert!(bob.export_file(id).is_err());
        Ok(())
    }

    #[test]
    fn canceled_and_removed_transfers_drop_their_data_and_ignore_late_parts() -> Result<()> {
        let a = tempdir()?;
        let b = tempdir()?;
        let (mut alice, _) = init_test_engine(a.path(), "A", 'a')?;
        let (mut bob, ep) = init_test_engine(b.path(), "B", 'b')?;
        let (chat, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep)?;
        let input = a.path().join("Abbruch.bin");
        std::fs::write(&input, vec![7u8; 40 * 24 * 1024])?;
        let id = alice.offer_file(&chat, &input, "application/octet-stream")?;
        deliver_files(&alice, &bob, false)?;
        bob.answer_file(id, true)?;
        deliver_files(&bob, &alice, false)?;

        // Das erste Fenster ist unterwegs, drei Teile kommen an.
        let window =
            crate::queue::prepare_due_outbound_batch(alice.storage(), current_unix_ts(), 64)?;
        assert_eq!(window.len(), 16);
        for item in &window[..3] {
            bob.process_incoming_wire_frame(&item.padded_payload)?;
            alice.storage().purge_acked_outbound(&item.queue_id)?;
        }
        assert_eq!(stored_parts(&bob)?, 3);

        // Alice bricht ab. Nur die Abbruch-Nachricht wird neu eingereiht.
        alice.remove_file(id)?;
        assert_eq!(alice.files_in_chat(&chat)?.len(), 0);
        assert_eq!(stored_parts(&alice)?, 0);
        assert_eq!(deliver_files(&alice, &bob, false)?.len(), 1);
        assert_eq!(bob.files_in_chat(&chat)?[0].state, "canceled");
        assert_eq!(stored_parts(&bob)?, 0);

        // Ein verspäteter Teil wird angenommen, aber nicht gespeichert.
        assert_eq!(
            bob.process_incoming_wire_frame(&window[3].padded_payload)?,
            InboundAction::FileTransferUpdated
        );
        assert_eq!(stored_parts(&bob)?, 0);

        bob.remove_file(id)?;
        assert_eq!(bob.files_in_chat(&chat)?.len(), 0);
        assert_eq!(
            crate::queue::prepare_due_outbound_batch(bob.storage(), current_unix_ts(), 64)?.len(),
            0
        );
        Ok(())
    }

    #[test]
    fn clear_keeps_newer_text_and_suppresses_late_replays() -> Result<()> {
        let a = tempdir()?;
        let b = tempdir()?;
        let (mut alice, _) = init_test_engine(a.path(), "A", 'a')?;
        let (mut bob, ep) = init_test_engine(b.path(), "B", 'b')?;
        let (chat, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep)?;
        alice.queue_text_message(&chat, "Alt")?;
        let old = alice.seal_outbound_item_payload(&alice.storage().list_due_outbound(i64::MAX)?[0])?;
        alice.delete_for_everyone(&chat, &[], true)?;
        let clear = alice.seal_outbound_item_payload(&alice.storage().list_due_outbound(i64::MAX)?[0])?;
        let new_id = alice.queue_text_message(&chat, "Neu")?;
        let new_item = alice.storage().list_due_outbound(i64::MAX)?.into_iter()
            .find(|row| row.related_message_id.as_ref() == Some(&new_id))
            .ok_or(SubrosaError::Serialization("missing fresh message"))?;
        bob.process_incoming_wire_frame(&alice.seal_outbound_item_payload(&new_item)?)?;
        for frame in [&clear, &old, &clear, &old] {
            bob.process_incoming_wire_frame(frame)?;
        }
        let messages = bob.storage().list_messages(&chat)?;
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].body_text, "Neu");
        Ok(())
    }

    #[test]
    fn lost_ack_is_recovered_by_resealing_the_original_queued_text() -> Result<()> {
        use crate::queue::{
            MAX_RETRY_ATTEMPTS, OutboundAttemptResult, finalize_outbound_batch,
            prepare_due_outbound_batch,
        };

        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let (mut alice, _) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (chat, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;
        let message_id = alice.queue_text_message(&chat, "Einmal zustellen")?;
        let now = current_unix_ts();
        let initial = prepare_due_outbound_batch(alice.storage(), now, 1)?;
        assert_eq!(initial.len(), 1);
        assert!(matches!(
            bob.process_incoming_wire_frame(&initial[0].padded_payload)?,
            InboundAction::MessageReceived { .. }
        ));

        let mut attempt = initial[0].clone();
        attempt.attempt_count = MAX_RETRY_ATTEMPTS - 1;
        finalize_outbound_batch(
            alice.storage(),
            &[(
                attempt,
                OutboundAttemptResult::Transient("transport_unreachable"),
            )],
            now,
        )?;
        let details = alice.storage().outbound_delivery_details(&chat)?;
        assert_eq!(
            details.get(&message_id).map(String::as_str),
            Some("retry_available")
        );
        assert!(alice.storage().retry_failed_outbound(&message_id, now)?);
        assert!(!alice.storage().retry_failed_outbound(&message_id, now)?);
        let retried = prepare_due_outbound_batch(alice.storage(), now, 1)?;
        assert_eq!(retried.len(), 1);
        assert_ne!(retried[0].padded_payload, initial[0].padded_payload);
        assert!(matches!(
            bob.process_incoming_wire_frame(&retried[0].padded_payload)?,
            InboundAction::MessageReceived { .. }
        ));
        assert_eq!(bob.storage().list_messages(&chat)?.len(), 1);
        finalize_outbound_batch(
            alice.storage(),
            &[(retried[0].clone(), OutboundAttemptResult::Acked)],
            now,
        )?;
        assert_eq!(
            alice
                .storage()
                .get_message(&message_id)?
                .and_then(|msg| msg.delivered_at),
            Some(now)
        );
        Ok(())
    }

    #[test]
    fn withdrawing_an_invitation_stops_new_fetches_and_pending_acceptance() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let (mut alice, _) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, endpoint) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (token, invite_id, expiry) = bob.issue_compact_invite(&endpoint, 3600)?;
        let now = current_unix_ts();
        let (compact, _, ephemeral, request) =
            SubrosaEngine::prepare_compact_invite_fetch(&token, now)?;
        let InviteStreamReply::Payload(response) = bob.handle_incoming_invite_exchange(&request)?
        else {
            return Err(SubrosaError::Transport(
                "expected invitation response".into(),
            ));
        };
        let invite =
            SubrosaEngine::verify_fetched_invite_response(&compact, &ephemeral, &response)?;
        let (chat, _, _) = alice.accept_one_time_invite_and_start_chat(invite, None)?;
        assert!(bob.storage().revoke_invitation(&invite_id, now)?);
        assert!(!bob.storage().revoke_invitation(&invite_id, now)?);
        assert_eq!(
            bob.storage().list_invite_statuses(now)?,
            vec![(invite_id, expiry, "revoked".into())]
        );
        assert_eq!(
            bob.handle_incoming_invite_exchange(&request)?,
            InviteStreamReply::SilentDrop
        );
        let items = alice.storage().list_due_outbound(i64::MAX)?;
        assert_eq!(items.len(), 1);
        assert!(!bob.process_incoming_invite_frame(&items[0].padded_payload)?);
        assert!(bob.storage().get_conversation(&chat)?.is_none());
        Ok(())
    }

    #[test]
    fn fetched_invite_enables_two_way_reply_and_safety_code() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let (mut alice, _) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (conv_id, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;

        let msg = alice.queue_text_message(&conv_id, "Hallo Bob!")?;
        assert_eq!(deliver_due_frames(&alice, &[&bob])?, 1);
        assert!(bob.storage().get_message(&msg)?.is_some());

        let reply = bob.queue_text_message(&conv_id, "Hallo Alice!")?;
        assert_eq!(deliver_due_frames(&bob, &[&alice])?, 1);
        assert!(alice.storage().get_message(&reply)?.is_some());
        Ok(())
    }

    fn fetch_test_invite(
        engine: &mut SubrosaEngine,
        endpoint: &EndpointHandle,
    ) -> Result<OneTimeInviteToken> {
        let token = engine.create_compact_one_time_invite(endpoint, 3600)?;
        let (compact, _, ephemeral, request) =
            SubrosaEngine::prepare_compact_invite_fetch(&token, current_unix_ts())?;
        let InviteStreamReply::Payload(response) =
            engine.handle_incoming_invite_exchange(&request)?
        else {
            return Err(SubrosaError::Transport("expected invite bundle".into()));
        };
        SubrosaEngine::verify_fetched_invite_response(&compact, &ephemeral, &response)
    }

    #[test]
    fn one_time_invite_rejects_invalid_expired_and_reused_tokens() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let ep_placeholder = EndpointHandle::parse(PENDING_ENDPOINT_PLACEHOLDER)?;
        let invite_ep = EndpointHandle::parse(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaae.onion",
        )?;

        let ks_a = Argon2idMasterPasswordProvider::new(
            SecretString::from("alice-pass-123".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let ks_b = Argon2idMasterPasswordProvider::new(
            SecretString::from("bob-pass-12345".to_owned()),
            Argon2Params::fast_for_tests(),
        );

        let mut bob = SubrosaEngine::open_or_initialize(
            &dir_b.path().join("subrosa.db"),
            &dir_b.path().join("keystore.salt"),
            &ks_b,
            "Bob",
            "Mac-B",
            &ep_placeholder,
        )?;
        let mut alice = SubrosaEngine::open_or_initialize(
            &dir_a.path().join("subrosa.db"),
            &dir_a.path().join("keystore.salt"),
            &ks_a,
            "Alice",
            "Mac-A",
            &ep_placeholder,
        )?;

        let invite_token = fetch_test_invite(&mut bob, &invite_ep)?;
        let (conv_id, _, code_a) =
            alice.accept_one_time_invite_and_start_chat(invite_token, None)?;
        let alice_out = alice.storage().list_due_outbound(i64::MAX)?;
        assert_eq!(alice_out.len(), 1);
        assert_eq!(alice_out[0].envelope_kind, "invite_accept");

        // Garbage bytes must return Ok(false) (silent transport drop).
        assert!(!bob.process_incoming_invite_frame(&[0u8; 4096])?);

        // A failed persistence step must roll back invite consumption and the MLS join.
        bob.storage()
            .connection()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_join BEFORE INSERT ON conversations
             BEGIN SELECT RAISE(ABORT, 'test join failure'); END;",
            )
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;
        assert!(!bob.process_incoming_invite_frame(&alice_out[0].padded_payload)?);
        assert!(
            bob.storage()
                .get_contact(alice.local_account_id())?
                .is_none()
        );
        bob.storage()
            .connection()
            .execute_batch("DROP TRIGGER fail_join;")
            .map_err(|err| SubrosaError::Storage(err.to_string()))?;

        // First delivery of valid InviteAccept succeeds.
        assert!(bob.process_incoming_invite_frame(&alice_out[0].padded_payload)?);
        let bob_code = bob
            .compute_conversation_safety_code(&conv_id)?
            .ok_or_else(|| SubrosaError::Storage("missing safety code".into()))?;
        assert_eq!(code_a, bob_code);

        // Replay of the exact same InviteAccept must be silently dropped (`Ok(false)`).
        assert!(!bob.process_incoming_invite_frame(&alice_out[0].padded_payload)?);
        Ok(())
    }

    pub(super) fn setup_paired_verified_chat(
        alice: &mut SubrosaEngine,
        bob: &mut SubrosaEngine,
        invite_ep: &EndpointHandle,
    ) -> Result<(String, String)> {
        let invite = fetch_test_invite(bob, invite_ep)?;
        let (conv_id, _, code_a) = alice.accept_one_time_invite_and_start_chat(invite, None)?;
        for item in alice.storage().list_due_outbound(i64::MAX)? {
            assert!(bob.process_incoming_invite_frame(&item.padded_payload)?);
            alice.storage().update_outbound_state(
                &item.queue_id,
                "acked",
                1,
                current_unix_ts(),
                None,
                current_unix_ts(),
            )?;
        }
        alice.set_contact_verified(&conv_id, true)?;
        bob.set_contact_verified(&conv_id, true)?;
        assert_eq!(alice.get_conversation_trust_state(&conv_id)?, "verified");
        assert_eq!(bob.get_conversation_trust_state(&conv_id)?, "verified");
        Ok((conv_id, code_a))
    }

    #[test]
    fn backup_wipe_restore_and_silent_resync_without_reverification() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let placeholder = EndpointHandle::parse(PENDING_ENDPOINT_PLACEHOLDER)?;
        let invite_ep = EndpointHandle::parse(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaf.onion",
        )?;

        let ks_a = Argon2idMasterPasswordProvider::new(
            SecretString::from("alice-pass-123".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let ks_b = Argon2idMasterPasswordProvider::new(
            SecretString::from("bob-pass-12345".to_owned()),
            Argon2Params::fast_for_tests(),
        );

        let mut alice = SubrosaEngine::open_or_initialize(
            &dir_a.path().join("subrosa.db"),
            &dir_a.path().join("keystore.salt"),
            &ks_a,
            "Alice",
            "Mac-A1",
            &placeholder,
        )?;
        let mut bob = SubrosaEngine::open_or_initialize(
            &dir_b.path().join("subrosa.db"),
            &dir_b.path().join("keystore.salt"),
            &ks_b,
            "Bob",
            "Mac-B1",
            &placeholder,
        )?;

        let original_alice_onion = alice.local_device.endpoint_handle.clone();
        let original_alice_dev_id = alice.local_device_id().to_owned();
        let (conv_id, code_a) = setup_paired_verified_chat(&mut alice, &mut bob, &invite_ep)?;

        // Exchange initial message before wipe.
        let m1 = alice.queue_text_message(&conv_id, "Vor Backup")?;
        for item in alice.storage().list_due_outbound(i64::MAX)? {
            let sealed = alice.seal_outbound_item_payload(&item)?;
            bob.process_incoming_wire_frame(&sealed)?;
            alice.storage().update_outbound_state(
                &item.queue_id,
                "acked",
                1,
                current_unix_ts(),
                None,
                current_unix_ts(),
            )?;
        }
        assert_eq!(bob.storage().list_messages(&conv_id)?[0].message_id, m1);

        // Alice creates backup, then her instance is wiped & restored cleanly.
        let backup_pass = SecretString::from("offline-backup-pass-987".to_owned());
        let backup_bytes =
            alice.export_backup_bytes(&backup_pass, true, BackupKdfParams::fast_for_tests())?;
        drop(alice);

        let dir_a_new = tempdir()?;
        let ks_a_new = Argon2idMasterPasswordProvider::new(
            SecretString::from("new-device-pw-456".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let alice_restored = SubrosaEngine::restore_from_backup_bytes(
            &dir_a_new.path().join("subrosa.db"),
            &dir_a_new.path().join("keystore.salt"),
            &ks_a_new,
            &backup_bytes,
            &backup_pass,
            "Mac-A2",
        )?;

        assert_eq!(
            alice_restored.local_device.endpoint_handle,
            original_alice_onion
        );
        assert_ne!(alice_restored.local_device_id(), original_alice_dev_id);
        let restored_seq = alice_restored.local_cert_sequence();
        assert!(restored_seq > 1);
        assert_eq!(
            alice_restored.get_conversation_trust_state(&conv_id)?,
            "verified"
        );
        assert_eq!(alice_restored.storage().list_messages(&conv_id)?.len(), 1);

        verify_silent_reconnect_and_messaging(
            &alice_restored,
            &bob,
            &conv_id,
            &code_a,
            restored_seq,
        )
    }

    fn verify_silent_reconnect_and_messaging(
        alice_restored: &SubrosaEngine,
        bob: &SubrosaEngine,
        conv_id: &str,
        expected_code: &str,
        expected_seq: u64,
    ) -> Result<()> {
        let reconnect_items = alice_restored.storage().list_due_outbound(i64::MAX)?;
        assert_eq!(reconnect_items.len(), 1);
        assert_eq!(reconnect_items[0].envelope_kind, "reconnect");
        let reconnect_sealed = alice_restored.seal_outbound_item_payload(&reconnect_items[0])?;
        assert!(matches!(
            bob.process_incoming_wire_frame(&reconnect_sealed)?,
            InboundAction::ReconnectApplied {
                new_sequence,
                conversations_updated: 1,
                ..
            } if new_sequence == expected_seq
        ));
        assert_eq!(bob.get_conversation_trust_state(conv_id)?, "verified");
        assert!(
            bob.storage()
                .list_messages(conv_id)?
                .iter()
                .any(|m| m.delivery_status == "system_notice")
        );

        // Replay of the same cert sequence must trigger CertSequenceConflict.
        assert!(matches!(
            bob.process_incoming_wire_frame(&reconnect_sealed)?,
            InboundAction::CertSequenceConflict {
                received_seq,
                known_seq,
                ..
            } if received_seq == expected_seq && known_seq == expected_seq
        ));

        for item in bob.storage().list_due_outbound(i64::MAX)? {
            let sealed = bob.seal_outbound_item_payload(&item)?;
            let act = alice_restored.process_incoming_wire_frame(&sealed)?;
            assert_eq!(act, InboundAction::ResyncedConversation(conv_id.to_owned()));
            bob.storage().update_outbound_state(
                &item.queue_id,
                "acked",
                1,
                current_unix_ts(),
                None,
                current_unix_ts(),
            )?;
        }
        assert_eq!(
            alice_restored
                .compute_conversation_safety_code(conv_id)?
                .as_deref(),
            Some(expected_code)
        );

        let _m2 = alice_restored.queue_text_message(conv_id, "Nach Restore wieder da!")?;
        for item in alice_restored.storage().list_due_outbound(i64::MAX)? {
            if item.envelope_kind == "application" {
                let sealed = alice_restored.seal_outbound_item_payload(&item)?;
                assert!(matches!(
                    bob.process_incoming_wire_frame(&sealed)?,
                    InboundAction::MessageReceived { .. }
                ));
            }
        }
        assert!(
            bob.storage()
                .list_messages(conv_id)?
                .iter()
                .any(|m| m.body_text == "Nach Restore wieder da!")
        );

        let _m3 = bob.queue_text_message(conv_id, "Willkommen zurück, Alice!")?;
        for item in bob.storage().list_due_outbound(i64::MAX)? {
            let sealed = bob.seal_outbound_item_payload(&item)?;
            assert!(matches!(
                alice_restored.process_incoming_wire_frame(&sealed)?,
                InboundAction::MessageReceived { .. }
            ));
        }
        assert!(
            alice_restored
                .storage()
                .list_messages(conv_id)?
                .iter()
                .any(|m| m.body_text == "Willkommen zurück, Alice!")
        );
        Ok(())
    }

    #[test]
    fn fork_policy_pauses_messages_on_membership_change_and_allows_explicit_resend() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let ep_a = EndpointHandle::parse(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab.onion",
        )?;
        let ep_b = EndpointHandle::parse(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac.onion",
        )?;

        let ks_a = Argon2idMasterPasswordProvider::new(
            SecretString::from("alice-pass-123".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let ks_b = Argon2idMasterPasswordProvider::new(
            SecretString::from("bob-pass-12345".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let mut alice = SubrosaEngine::open_or_initialize(
            &dir_a.path().join("subrosa.db"),
            &dir_a.path().join("keystore.salt"),
            &ks_a,
            "Alice",
            "Mac-A",
            &ep_a,
        )?;
        let mut bob = SubrosaEngine::open_or_initialize(
            &dir_b.path().join("subrosa.db"),
            &dir_b.path().join("keystore.salt"),
            &ks_b,
            "Bob",
            "Mac-B",
            &ep_b,
        )?;

        let (conv_id, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;
        let msg_id = alice.queue_text_message(&conv_id, "Geheime Draft-Nachricht")?;

        alice
            .storage()
            .pause_queued_messages_for_membership_change(&conv_id)?;
        let paused = alice
            .storage()
            .get_message(&msg_id)?
            .ok_or_else(|| SubrosaError::Storage("missing message".into()))?;
        assert_eq!(paused.delivery_status, "paused_membership_changed");

        // User explicitly confirms resend to updated group.
        alice.resolve_paused_message(&msg_id, true)?;
        let resumed = alice
            .storage()
            .get_message(&msg_id)?
            .ok_or_else(|| SubrosaError::Storage("missing message".into()))?;
        assert_eq!(resumed.delivery_status, "queued");
        Ok(())
    }

    #[test]
    fn legacy_v1_profile_upgrades_seamlessly_for_invites_and_backup() -> Result<()> {
        let dir = tempdir()?;
        let db_path = dir.path().join("subrosa.db");
        let salt_path = dir.path().join("keystore.salt");
        let ep = EndpointHandle::parse(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaae.onion",
        )?;
        let ks = Argon2idMasterPasswordProvider::new(
            SecretString::from("legacy-pass-123".to_owned()),
            Argon2Params::fast_for_tests(),
        );

        {
            let engine = SubrosaEngine::open_or_initialize(
                &db_path,
                &salt_path,
                &ks,
                "LegacyUser",
                "MacBook",
                &ep,
            )?;
            engine
                .storage()
                .connection()
                .execute_batch(
                    "UPDATE local_account SET wrapped_root_seed = NULL, wrapped_onion_seed = NULL;
                     UPDATE local_device SET device_cert_bytes = NULL;",
                )
                .map_err(|e| SubrosaError::Storage(e.to_string()))?;
        }

        let mut upgraded = SubrosaEngine::open_or_initialize(
            &db_path,
            &salt_path,
            &ks,
            "LegacyUser",
            "MacBook",
            &ep,
        )?;
        assert!(upgraded.unwrap_onion_seed()?.is_none());

        let invite = upgraded.create_compact_one_time_invite(&ep, 3600)?;
        assert!(invite.starts_with(COMPACT_INVITE_PREFIX));

        let backup = upgraded.build_backup_payload(false)?;
        assert_eq!(backup.display_name, "LegacyUser");
        assert_ne!(backup.onion_identity_seed_b64, "");
        Ok(())
    }

    pub(super) fn init_test_engine(
        dir: &std::path::Path,
        name: &str,
        last_char: char,
    ) -> Result<(SubrosaEngine, EndpointHandle)> {
        let ep_str =
            format!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa{last_char}.onion");
        let ep = EndpointHandle::parse(&ep_str)?;
        let ks = Argon2idMasterPasswordProvider::new(
            SecretString::from("test-pass-12345".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let engine = SubrosaEngine::open_or_initialize(
            &dir.join("subrosa.db"),
            &dir.join("keystore.salt"),
            &ks,
            name,
            &format!("Mac-{name}"),
            &ep,
        )?;
        Ok((engine, ep))
    }

    pub(super) fn deliver_due_frames(sender: &SubrosaEngine, peers: &[&SubrosaEngine]) -> Result<usize> {
        let due = sender.storage().list_due_outbound(i64::MAX)?;
        let mut delivered = 0usize;
        for item in &due {
            let mut matched = false;
            if item.target_device_id.starts_with("invite-hop:") {
                for peer in peers {
                    if peer.process_incoming_invite_frame(&item.padded_payload)? {
                        matched = true;
                        break;
                    }
                }
            } else {
                let sealed = sender.seal_outbound_item_payload(item)?;
                for peer in peers {
                    if peer.local_device_id() == item.target_device_id {
                        let _ = peer.process_incoming_wire_frame(&sealed)?;
                        matched = true;
                        break;
                    }
                }
            }
            assert!(
                matched,
                "unroutable outbound target_device_id={} kind={}",
                item.target_device_id, item.envelope_kind
            );
            let now = current_unix_ts();
            sender
                .storage()
                .update_outbound_state(&item.queue_id, "acked", 1, now, None, now)?;
            if let Some(ref msg_id) = item.related_message_id {
                sender.storage().mark_message_delivered(msg_id, now)?;
            }
            delivered += 1;
        }
        Ok(delivered)
    }

    #[test]
    fn delete_conversation_and_contact_wipes_state_and_rejects_peer() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let (mut alice, _ep_a) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;

        let (conv_id, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;
        let _ = alice.queue_text_message(&conv_id, "Vor Löschung")?;
        assert_eq!(deliver_due_frames(&alice, &[&bob])?, 1);
        let bob_acc = bob.local_account_id().to_owned();
        let conv = alice
            .storage()
            .get_conversation(&conv_id)?
            .ok_or_else(|| SubrosaError::Storage("missing conv".into()))?;

        // Queue another unsent frame and ensure deletion wipes it + messages + contact + MLS state.
        let _ = alice.queue_text_message(&conv_id, "Unversendet")?;
        alice.delete_conversation(&conv_id, true)?;

        assert!(alice.storage().get_conversation(&conv_id)?.is_none());
        assert_eq!(alice.storage().list_messages(&conv_id)?, Vec::new());
        assert_eq!(alice.storage().count_pending_outbound()?, 0);
        assert!(alice.storage().get_contact(&bob_acc)?.is_none());
        assert_eq!(
            alice.storage().list_contact_devices_for_account(&bob_acc)?,
            Vec::new()
        );
        let provider = SubrosaMlsProvider::new(alice.storage().connection())?;
        assert!(MlsService::load_group(&provider, &conv.mls_group_id).is_err());

        // Subsequent inbound application frame from Bob must be cleanly rejected.
        let _ = bob.queue_text_message(&conv_id, "Nach Löschung")?;
        let bob_due = bob.storage().list_due_outbound(i64::MAX)?;
        assert_eq!(bob_due.len(), 1);
        let bob_sealed = bob.seal_outbound_item_payload(&bob_due[0])?;
        assert!(alice.process_incoming_wire_frame(&bob_sealed).is_err());
        Ok(())
    }

    #[test]
    fn three_party_group_chat_full_mesh_and_add_fourth_member() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let dir_c = tempdir()?;
        let dir_d = tempdir()?;
        let (mut alice, _ep_a) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (mut carol, ep_c) = init_test_engine(dir_c.path(), "Carol", 'c')?;
        let (mut dave, ep_d) = init_test_engine(dir_d.path(), "Dave", 'd')?;

        let inv_b = fetch_test_invite(&mut bob, &ep_b)?;
        let inv_c = fetch_test_invite(&mut carol, &ep_c)?;

        let (conv_id, count) =
            alice.create_group_from_invites("Projektkreis", vec![inv_b, inv_c])?;
        assert_eq!(count, 3);
        assert_eq!(alice.count_conversation_accounts(&conv_id)?, 3);

        // Alice delivers InviteAccept (including full member_certs mesh) to Bob and Carol.
        assert_eq!(deliver_due_frames(&alice, &[&bob, &carol])?, 2);
        assert_eq!(bob.count_conversation_accounts(&conv_id)?, 3);
        assert_eq!(carol.count_conversation_accounts(&conv_id)?, 3);

        // Bob sends a message directly to BOTH Alice & Carol (without Alice relaying!).
        let _ = bob.queue_text_message(&conv_id, "Hallo Alice & Carol!")?;
        assert_eq!(deliver_due_frames(&bob, &[&alice, &carol])?, 2);
        assert_eq!(
            carol
                .storage()
                .list_messages(&conv_id)?
                .last()
                .map(|m| m.body_text.as_str()),
            Some("Hallo Alice & Carol!")
        );

        // Carol's display name is learned E2EE by peers when she sends a message.
        let _ = carol.queue_text_message(&conv_id, "Grüße zurück von Carol!")?;
        assert_eq!(deliver_due_frames(&carol, &[&alice, &bob])?, 2);
        assert_eq!(
            bob.storage()
                .get_contact(carol.local_account_id())?
                .map(|c| c.display_name),
            Some("Carol".into())
        );

        // Alice adds Dave as 4th member; Bob & Carol receive Commit, Dave receives InviteAccept.
        let inv_d = fetch_test_invite(&mut dave, &ep_d)?;
        let _ = alice.add_member_to_group_by_invite(&conv_id, inv_d)?;
        assert_eq!(deliver_due_frames(&alice, &[&bob, &carol, &dave])?, 3);
        assert_eq!(bob.count_conversation_accounts(&conv_id)?, 4);
        assert_eq!(carol.count_conversation_accounts(&conv_id)?, 4);
        assert_eq!(dave.count_conversation_accounts(&conv_id)?, 4);

        // Dave immediately messages all 3 peers directly in epoch N+1!
        let _ = dave.queue_text_message(&conv_id, "Dave ist jetzt auch dabei")?;
        assert_eq!(deliver_due_frames(&dave, &[&alice, &bob, &carol])?, 3);
        for peer in [&alice, &bob, &carol] {
            let msgs = peer.storage().list_messages(&conv_id)?;
            assert!(
                msgs.iter()
                    .any(|m| m.body_text == "Dave ist jetzt auch dabei")
            );
            assert_eq!(
                msgs.iter()
                    .filter(|m| m.delivery_status != "system_notice")
                    .count(),
                3
            );
        }
        Ok(())
    }

    #[test]
    fn delivery_and_read_receipts_roundtrip_and_privacy_toggle() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let (mut alice, _ep_a) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (conv_id, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;

        // 1. Alice sends msg1 -> delivery ACK sets `delivered_at`, `read_at` stays None.
        let m1 = alice.queue_text_message(&conv_id, "Erste Nachricht")?;
        assert_eq!(deliver_due_frames(&alice, &[&bob])?, 1);
        let a_m1 = alice
            .storage()
            .get_message(&m1)?
            .ok_or_else(|| SubrosaError::Storage("missing m1".into()))?;
        assert_eq!(a_m1.delivery_status, "delivered");
        assert!(a_m1.delivered_at.is_some());
        assert!(a_m1.read_at.is_none());

        // 2. Bob sees 1 unseen message -> marks read -> E2EE ReadReceipt sets Alice's `read_at`.
        assert_eq!(bob.count_unseen_incoming()?, 1);
        assert_eq!(bob.mark_conversation_read(&conv_id)?, 1);
        assert_eq!(bob.count_unseen_incoming()?, 0);
        assert_eq!(deliver_due_frames(&bob, &[&alice])?, 1);

        let a_m1_read = alice
            .storage()
            .get_message(&m1)?
            .ok_or_else(|| SubrosaError::Storage("missing m1".into()))?;
        assert!(a_m1_read.read_at.is_some());

        // Locking on screen lock is opt-in, because a locked profile receives nothing.
        assert!(!bob.lock_on_system_lock()?);
        bob.set_lock_on_system_lock(true)?;
        assert!(bob.lock_on_system_lock()?);
        assert!(!alice.lock_on_system_lock()?);

        // 3. When Bob disables read receipts, viewing msg2 emits 0 outbound frames.
        bob.set_read_receipts_enabled(false)?;
        let m2 = alice.queue_text_message(&conv_id, "Zweite Nachricht")?;
        assert_eq!(deliver_due_frames(&alice, &[&bob])?, 1);
        assert_eq!(bob.count_unseen_incoming()?, 1);
        assert_eq!(bob.mark_conversation_read(&conv_id)?, 0);
        assert_eq!(bob.count_unseen_incoming()?, 0);
        assert_eq!(bob.storage().list_due_outbound(i64::MAX)?, Vec::new());
        let a_m2 = alice
            .storage()
            .get_message(&m2)?
            .ok_or_else(|| SubrosaError::Storage("missing m2".into()))?;
        assert!(a_m2.read_at.is_none());

        // 4. Signal/Threema symmetry: when Alice disables read receipts, incoming receipts are ignored.
        bob.set_read_receipts_enabled(true)?;
        alice.set_read_receipts_enabled(false)?;
        let m3 = alice.queue_text_message(&conv_id, "Dritte Nachricht")?;
        assert_eq!(deliver_due_frames(&alice, &[&bob])?, 1);
        assert_eq!(bob.mark_conversation_read(&conv_id)?, 1);
        assert_eq!(deliver_due_frames(&bob, &[&alice])?, 1);
        let a_m3 = alice
            .storage()
            .get_message(&m3)?
            .ok_or_else(|| SubrosaError::Storage("missing m3".into()))?;
        assert!(a_m3.read_at.is_none());
        Ok(())
    }

    #[test]
    fn outer_transport_key_rotation_achieves_device_fs_without_mls_disruption() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let (mut alice, _ep_a) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (conv_id, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;

        // Capture a wire frame encrypted to Bob's initial outer transport keypair.
        let _ = alice.queue_text_message(&conv_id, "Vor Rotation")?;
        let pre_rot_frame =
            alice.seal_outbound_item_payload(&alice.storage().list_due_outbound(i64::MAX)?[0])?;
        assert_eq!(deliver_due_frames(&alice, &[&bob])?, 1);

        // Also seal an in-flight frame to Bob's old key right before Bob rotates!
        let _ = alice.queue_text_message(&conv_id, "Während Rotation unterwegs")?;
        let in_flight_item = alice.storage().list_due_outbound(i64::MAX)?[0].clone();
        let in_flight_sealed = alice.seal_outbound_item_payload(&in_flight_item)?;

        // Bob rotates his outer ML-KEM-1024 + X25519 transport keypair (monotonically higher seq).
        let old_seq = bob.local_device.device_cert_seq;
        let ks_b = Argon2idMasterPasswordProvider::new(
            SecretString::from("test-pass-12345".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let new_seq = bob.rotate_outer_transport_keys(&ks_b)?;
        assert!(new_seq > old_seq);

        // Grace window allows the already-in-flight frame to still decrypt cleanly!
        let _ = bob.process_incoming_wire_frame(&in_flight_sealed)?;
        let now = current_unix_ts();
        alice.storage().update_outbound_state(
            &in_flight_item.queue_id,
            "acked",
            1,
            now,
            None,
            now,
        )?;

        // Bob delivers TransportKeyUpdate to Alice; Alice pins Bob's new PQ transport key
        // while keeping `verified` trust intact!
        assert_eq!(deliver_due_frames(&bob, &[&alice])?, 1);
        let bob_contact = alice
            .storage()
            .get_contact(bob.local_account_id())?
            .ok_or_else(|| SubrosaError::Storage("missing bob contact".into()))?;
        assert_eq!(bob_contact.last_device_cert_seq, new_seq);
        assert_eq!(bob_contact.trust_state, "verified");

        // Once Bob clears his grace-window key, past captured outer frames (`pre_rot_frame`)
        // CANNOT be decrypted anymore — outer Forward Secrecy!
        bob.clear_previous_outer_keys();
        assert!(bob.pq_keys().open_envelope(&pre_rot_frame).is_err());
        assert!(bob.process_incoming_wire_frame(&pre_rot_frame).is_err());

        // Subsequent messages from Alice use Bob's new outer PQ transport key seamlessly.
        let _ = alice.queue_text_message(&conv_id, "Nach Rotation geschützt")?;
        assert_eq!(deliver_due_frames(&alice, &[&bob])?, 1);
        assert_eq!(
            bob.storage()
                .list_messages(&conv_id)?
                .last()
                .map(|m| m.body_text.as_str()),
            Some("Nach Rotation geschützt")
        );
        Ok(())
    }

    #[test]
    fn compact_invite_fetch_handshake_roundtrip_and_silent_drop() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let (mut alice, _ep_a) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;

        let compact_token = bob.create_compact_one_time_invite(&ep_b, 3600)?;
        assert!(compact_token.starts_with(COMPACT_INVITE_PREFIX));
        assert!(compact_token.len() < 260);

        // 1. Offline expiration check catches expired tokens immediately before network dial.
        assert!(matches!(
            SubrosaEngine::prepare_compact_invite_fetch(&compact_token, i64::MAX),
            Err(SubrosaError::Serialization("invite_expired"))
        ));

        // 2. Alice prepares ephemeral PQ fetch request -> Bob returns sealed bundle (`Payload`).
        let (compact_parsed, _target_ep, eph_pq, req_frame) =
            SubrosaEngine::prepare_compact_invite_fetch(&compact_token, current_unix_ts())?;
        let InviteStreamReply::Payload(resp_frame) =
            bob.handle_incoming_invite_exchange(&req_frame)?
        else {
            return Err(SubrosaError::Transport("expected bundle payload".into()));
        };

        // 3. MITM test: wrong root-key pin in compact token MUST reject the fetched bundle!
        let mut tampered_pin = compact_parsed.clone();
        tampered_pin.rk = URL_SAFE_NO_PAD.encode([0xEEu8; 32]);
        assert!(matches!(
            SubrosaEngine::verify_fetched_invite_response(&tampered_pin, &eph_pq, &resp_frame),
            Err(SubrosaError::Serialization("invite_pin_mismatch"))
        ));

        // 4. Genuine pin verifies cleanly and completes 1:1 handshake (`Ack`).
        let resolved_full =
            SubrosaEngine::verify_fetched_invite_response(&compact_parsed, &eph_pq, &resp_frame)?;
        drop(eph_pq);
        let (conv_id, _, code_a) =
            alice.accept_one_time_invite_and_start_chat(resolved_full, None)?;
        let accept_frame = alice.storage().list_due_outbound(i64::MAX)?[0]
            .padded_payload
            .clone();
        assert_eq!(
            bob.handle_incoming_invite_exchange(&accept_frame)?,
            InviteStreamReply::Ack
        );
        assert_eq!(
            bob.compute_conversation_safety_code(&conv_id)?.as_deref(),
            Some(code_a.as_str())
        );

        // 5. After consumption, both re-fetching and replaying InviteAccept return SilentDrop!
        assert_eq!(
            bob.handle_incoming_invite_exchange(&req_frame)?,
            InviteStreamReply::SilentDrop
        );
        assert_eq!(
            bob.handle_incoming_invite_exchange(&accept_frame)?,
            InviteStreamReply::SilentDrop
        );
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn real_mls_frame_classes_share_expected_buckets() -> Result<()> {
        let dir = tempdir()?;
        let ks = Argon2idMasterPasswordProvider::new(
            SecretString::from("real-frame-sizes-pass-123".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let ep_a = EndpointHandle::parse(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2.onion",
        )?;
        let ep_b = EndpointHandle::parse(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2.onion",
        )?;
        let ep_c = EndpointHandle::parse(
            "ccccccccccccccccccccccccccccccccccccccccccccccccccccccc2.onion",
        )?;
        let ep_inv = EndpointHandle::parse(
            "ddddddddddddddddddddddddddddddddddddddddddddddddddddddd2.onion",
        )?;

        let mut alice = SubrosaEngine::open_or_initialize(
            &dir.path().join("a.db"),
            &dir.path().join("a.salt"),
            &ks,
            "Alice",
            "mac-a",
            &ep_a,
        )?;
        let mut bob = SubrosaEngine::open_or_initialize(
            &dir.path().join("b.db"),
            &dir.path().join("b.salt"),
            &ks,
            "Bob",
            "mac-b",
            &ep_b,
        )?;
        let mut carol = SubrosaEngine::open_or_initialize(
            &dir.path().join("c.db"),
            &dir.path().join("c.salt"),
            &ks,
            "Carol",
            "mac-c",
            &ep_c,
        )?;

        let inv_b = fetch_test_invite(&mut bob, &ep_inv)?;
        let (conv_id, _, _) = alice.accept_one_time_invite_and_start_chat(inv_b, None)?;
        let welcome_1on1 = alice.storage().list_due_outbound(i64::MAX)?[0]
            .padded_payload
            .clone();
        assert_eq!(welcome_1on1.len() % crate::crypto::FRAME_BLOCK_SIZE, 0);
        let wire_plaintext = bob.open_outer_envelope(&welcome_1on1)?;
        let decoded: WireEnvelope = decode_wire(&wire_plaintext)?;
        assert!(
            matches!(decoded, WireEnvelope::InviteAccept { member_certs, .. } if member_certs.is_empty())
        );
        assert!(
            matches!(welcome_1on1.len(), 40_960 | 45_056 | 49_152),
            "1:1 invite acceptance: padded={}, wire={}",
            welcome_1on1.len(),
            wire_plaintext.len(),
        );
        assert_eq!(
            bob.handle_incoming_invite_exchange(&welcome_1on1)?,
            InviteStreamReply::Ack
        );

        // 1. Short text, max-length 16 KB text, ReadReceipt, TransportKeyUpdate, and
        //    real 3-party Add Commit with UpdatePath MUST ALL be measured after JIT sealing.
        let _ = alice.queue_text_message(&conv_id, "hi")?;
        let text_short_item = alice
            .storage()
            .list_due_outbound(i64::MAX)?
            .into_iter()
            .find(|i| i.envelope_kind == "application")
            .ok_or(SubrosaError::Queue("missing short text"))?;
        let text_short_sealed = alice.seal_outbound_item_payload(&text_short_item)?;
        assert!(
            matches!(text_short_sealed.len(), 40_960 | 45_056 | 49_152),
            "short text outside 40–48 KiB bucket: {}",
            text_short_sealed.len()
        );
        let _ = bob.process_incoming_wire_frame(&text_short_sealed)?;

        // Real ReadReceipt
        let _ = bob.mark_conversation_read(&conv_id)?;
        let receipt_item = bob
            .storage()
            .list_due_outbound(i64::MAX)?
            .into_iter()
            .find(|i| i.envelope_kind == "application")
            .ok_or(SubrosaError::Queue("missing receipt"))?;
        let receipt_sealed = bob.seal_outbound_item_payload(&receipt_item)?;
        assert!(
            matches!(receipt_sealed.len(), 40_960 | 45_056 | 49_152),
            "read receipt outside 40–48 KiB bucket: {}",
            receipt_sealed.len()
        );

        // Real max-length 16 KB text
        let max_body = "x".repeat(MAX_MESSAGE_TEXT_BYTES);
        let max_msg_id = alice.queue_text_message(&conv_id, &max_body)?;
        let text_max_item = alice
            .storage()
            .list_due_outbound(i64::MAX)?
            .into_iter()
            .find(|i| i.related_message_id.as_deref() == Some(max_msg_id.as_str()))
            .ok_or(SubrosaError::Queue("missing max text"))?;
        let text_max_sealed = alice.seal_outbound_item_payload(&text_max_item)?;
        assert!(
            matches!(text_max_sealed.len(), 40_960 | 45_056 | 49_152),
            "16 KB max text outside 40–48 KiB bucket: {}",
            text_max_sealed.len()
        );

        // Real TransportKeyUpdate
        let _ = alice.rotate_outer_transport_keys(&ks)?;
        let tku_items = alice.storage().list_due_outbound(i64::MAX)?;
        let tku_item = tku_items
            .last()
            .ok_or(SubrosaError::Queue("missing transport key update"))?;
        let tku_sealed = alice.seal_outbound_item_payload(tku_item)?;
        assert!(
            matches!(tku_sealed.len(), 40_960 | 45_056 | 49_152),
            "TransportKeyUpdate outside 40–48 KiB bucket: {}",
            tku_sealed.len()
        );

        // 2. MLS Remove Commit (no member_certs) shares {40 KiB, 44 KiB, 48 KiB}, whereas
        //    membership-Add Commit (carries newcomer DeviceCert v2) & 3-party Welcome scale cleanly.
        let inv_b2 = fetch_test_invite(&mut bob, &ep_inv)?;
        let inv_c = fetch_test_invite(&mut carol, &ep_inv)?;
        let (grp_id, _) = alice.create_group_from_invites("Testgruppe", vec![inv_b2, inv_c])?;
        let grp_welcomes = alice.storage().list_due_outbound(i64::MAX)?;
        let grp_welcome = grp_welcomes
            .iter()
            .rfind(|i| i.conversation_id == grp_id && i.envelope_kind == "invite_accept")
            .ok_or(SubrosaError::Queue("missing group invite_accept"))?;
        assert_eq!(
            grp_welcome.padded_payload.len() % crate::crypto::FRAME_BLOCK_SIZE,
            0
        );
        assert!(
            matches!(grp_welcome.padded_payload.len(), 81_920 | 86_016 | 90_112),
            "unexpected 3-party welcome size {}",
            grp_welcome.padded_payload.len()
        );

        let mut dave = SubrosaEngine::open_or_initialize(
            &dir.path().join("d.db"),
            &dir.path().join("d.salt"),
            &ks,
            "Dave",
            "mac-d",
            &ep_inv,
        )?;
        let inv_d = fetch_test_invite(&mut dave, &ep_inv)?;
        let _ = alice.add_member_to_group_by_invite(&grp_id, inv_d)?;
        let add_items = alice.storage().list_due_outbound(i64::MAX)?;
        let commit_item = add_items
            .iter()
            .find(|i| i.conversation_id == grp_id && i.envelope_kind == "commit")
            .ok_or(SubrosaError::Queue("missing add commit"))?;
        let commit_sealed = alice.seal_outbound_item_payload(commit_item)?;
        // This Add Commit includes the newcomer certificate and a full MLS update path.
        assert!(
            matches!(commit_sealed.len(), 81_920 | 86_016 | 90_112),
            "unexpected 4-party Add Commit size: {}",
            commit_sealed.len()
        );

        // Remove Commit on the 4-party group (carries UpdatePath, zero member_certs)
        // MUST fit in the exact same {40 KiB, 44 KiB, 48 KiB} ongoing-traffic bucket!
        let grp = alice
            .storage()
            .get_conversation(&grp_id)?
            .ok_or(SubrosaError::Storage("missing grp".into()))?;
        let provider = SubrosaMlsProvider::new(alice.storage().connection())?;
        let mut mls_group = MlsService::load_group(&provider, &grp.mls_group_id)?;
        let signer = SubrosaEngine::load_own_mls_signer(&provider, &mls_group)?;
        let dave_leaf = mls_group
            .members()
            .last()
            .map(|m| m.index)
            .ok_or(SubrosaError::Mls("missing member leaf".into()))?;
        let remove_out =
            MlsService::remove_members(&provider, &mut mls_group, &signer, &[dave_leaf])?;
        let remove_env = WireEnvelope::Commit {
            conversation_id: grp_id,
            sender_device_id: alice.local_device_id().to_owned(),
            commit_b64: URL_SAFE_NO_PAD.encode(&remove_out.commit_bytes),
            member_devices: Vec::new(),
            member_certs: Vec::new(),
        };
        let remove_wire = encode_wire(&remove_env)?;
        let remove_sealed = seal_pq_envelope(bob.pq_keys().public_key(), &remove_wire)?;
        assert!(
            matches!(remove_sealed.len(), 40_960 | 45_056 | 49_152),
            "4-party Remove Commit (wire={}B) outside 40–48 KiB bucket: {}",
            remove_wire.len(),
            remove_sealed.len()
        );
        Ok(())
    }

    #[test]
    fn backup_then_rotations_then_restore_succeeds_without_seq_conflict() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let dir_restored = tempdir()?;
        let (mut alice, ep_a) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (conv_id, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;

        let ks_a = Argon2idMasterPasswordProvider::new(
            SecretString::from("test-pass-12345".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        // 1. Alice exports backup at seq0, then rotates outer keys 3 times (seq3 > seq0)
        //    and delivers the latest cert to Bob.
        let backup_pw = SecretString::from("backup-secret-12345".to_owned());
        let backup_bytes = alice.export_backup_bytes(
            &backup_pw,
            true,
            crate::backup::BackupKdfParams::fast_for_tests(),
        )?;
        let seq0 = alice.local_device.device_cert_seq;
        let stale_cert = alice.current_or_sign_device_cert()?;
        let _ = alice.rotate_outer_transport_keys(&ks_a)?;
        let _ = alice.rotate_outer_transport_keys(&ks_a)?;
        let seq3 = alice.rotate_outer_transport_keys(&ks_a)?;
        assert!(seq3 >= seq0 + 3);
        assert_eq!(deliver_due_frames(&alice, &[&bob])?, 3);
        let bob_pinned = bob
            .storage()
            .get_contact(alice.local_account_id())?
            .ok_or_else(|| SubrosaError::Storage("missing alice contact".into()))?;
        assert_eq!(bob_pinned.last_device_cert_seq, seq3);

        // 2. Replay of the older seq0 cert MUST be rejected by Bob as CertSequenceConflict.
        let stale_env = WireEnvelope::TransportKeyUpdate {
            version: 1,
            sender_account_id: alice.local_account_id().to_owned(),
            device_cert: stale_cert,
        };
        let stale_bytes = encode_wire(&stale_env)?;
        let stale_frame = seal_pq_envelope(bob.pq_keys().public_key(), &stale_bytes)?;
        assert!(matches!(
            bob.process_incoming_wire_frame(&stale_frame)?,
            InboundAction::CertSequenceConflict { .. }
        ));

        // 3. Alice loses device and restores from the older seq0 backup; hybrid monotonic seq
        //    guarantees restore_seq > seq3 so Bob accepts Reconnect cleanly!
        let restored = SubrosaEngine::restore_from_backup_bytes(
            &dir_restored.path().join("subrosa.db"),
            &dir_restored.path().join("keystore.salt"),
            &ks_a,
            &backup_bytes,
            &backup_pw,
            "Mac-Restored",
        )?;
        let _ = ep_a;
        assert!(restored.local_device.device_cert_seq > seq3);
        assert_eq!(deliver_due_frames(&restored, &[&bob])?, 1);
        assert_eq!(deliver_due_frames(&bob, &[&restored])?, 1);
        let _ = bob.queue_text_message(&conv_id, "Nach Post-Rotation-Restore")?;
        assert_eq!(deliver_due_frames(&bob, &[&restored])?, 1);
        let msgs = restored.storage().list_messages(&conv_id)?;
        assert_eq!(
            msgs.last().map(|m| m.body_text.as_str()),
            Some("Nach Post-Rotation-Restore")
        );
        Ok(())
    }

    #[test]
    fn offline_queued_message_seals_jit_to_rotated_peer_key_without_persisted_grace_key()
    -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let (mut alice, _ep_a) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (conv_id, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;

        let ks_a = Argon2idMasterPasswordProvider::new(
            SecretString::from("test-pass-12345".to_owned()),
            Argon2Params::fast_for_tests(),
        );

        // 1. Bob queues a text message while Alice is offline; `outbound_queue` holds JIT payload
        //    inside encrypted SQLCipher (NOT yet sealed to any static pre-rotation key!).
        let _ = bob.queue_text_message(&conv_id, "JIT sealed after Alice rotated")?;

        // 2. Alice rotates outer keys (24h cadence) and immediately wipes her grace key
        //    (simulating app lock / grace timeout: zero old key retained!).
        let t0 = alice.last_outer_rotation_at;
        assert!(!alice.maintain_outer_transport_keys(&ks_a, t0 + 100)?);
        assert!(
            alice
                .maintain_outer_transport_keys(&ks_a, t0 + OUTER_KEY_ROTATION_INTERVAL_SECS + 1)?
        );
        assert_eq!(deliver_due_frames(&alice, &[&bob])?, 1);
        // Grace expires cleanly via maintain_outer_transport_keys without throwing errors.
        assert!(!alice.maintain_outer_transport_keys(
            &ks_a,
            t0 + OUTER_KEY_ROTATION_INTERVAL_SECS + OUTER_KEY_GRACE_WINDOW_SECS + 2
        )?);
        assert!(alice.previous_pq_keys.is_none());

        // 3. Bob flushes his previously queued message through production `prepare_due_outbound_batch`,
        //    which JIT-seals it directly to Alice's NEW outer transport key!
        let batch = crate::queue::prepare_due_outbound_batch(bob.storage(), i64::MAX, 16)?;
        assert_eq!(batch.len(), 1);
        let action = alice.process_incoming_wire_frame(&batch[0].padded_payload)?;
        assert!(matches!(action, InboundAction::MessageReceived { .. }));
        assert_eq!(
            alice
                .storage()
                .list_messages(&conv_id)?
                .last()
                .map(|m| m.body_text.as_str()),
            Some("JIT sealed after Alice rotated")
        );
        Ok(())
    }

    #[test]
    fn welcome_cannot_inject_contacts_or_members_into_an_active_conversation() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let dir_m = tempdir()?;
        let (mut alice, _) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (mut mallory, _) = init_test_engine(dir_m.path(), "Mallory", 'm')?;
        let (conv_id, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;
        let title_before = alice
            .storage()
            .get_conversation(&conv_id)?
            .and_then(|c| c.title);

        let bob_cert = bob.current_or_sign_device_cert()?;
        let mallory_cert = mallory.current_or_sign_device_cert()?;
        let conv = alice
            .storage()
            .get_conversation(&conv_id)?
            .ok_or_else(|| SubrosaError::Storage("missing conversation".into()))?;
        let forged = WireEnvelope::Welcome {
            conversation_id: conv_id.clone(),
            mls_group_id_b64: URL_SAFE_NO_PAD.encode(&conv.mls_group_id),
            ui_kind: "group".into(),
            title: Some("Übernommen".into()),
            sender_account_id: bob.local_account_id().to_owned(),
            sender_display_name: Some("Bob".into()),
            member_devices: vec![(
                mallory.local_account_id().to_owned(),
                mallory.local_device_id().to_owned(),
            )],
            member_certs: vec![MemberCertEntry {
                account_id: mallory.local_account_id().to_owned(),
                display_name: "Mallory".into(),
                device_cert: mallory_cert,
            }],
            welcome_b64: URL_SAFE_NO_PAD.encode([0u8; 64]),
            sender_device_cert: bob_cert,
        };
        let frame = seal_pq_envelope(alice.pq_keys().public_key(), &encode_wire(&forged)?)?;
        assert!(alice.process_incoming_wire_frame(&frame).is_err());

        assert!(
            alice
                .storage()
                .get_contact(mallory.local_account_id())?
                .is_none()
        );
        assert!(
            alice
                .storage()
                .list_active_members(&conv_id)?
                .iter()
                .all(|m| m.account_id != mallory.local_account_id())
        );
        assert_eq!(
            alice
                .storage()
                .get_conversation(&conv_id)?
                .and_then(|c| c.title),
            title_before
        );
        Ok(())
    }

    #[test]
    fn restore_resyncs_every_conversation_with_the_same_contact() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let (mut alice, _) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (conv_1, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;
        let (conv_2, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;
        assert_ne!(conv_1, conv_2);

        let backup_pass = SecretString::from("offline-backup-pass-987".to_owned());
        let backup =
            alice.export_backup_bytes(&backup_pass, false, BackupKdfParams::fast_for_tests())?;
        drop(alice);

        let dir_a_new = tempdir()?;
        let ks_new = Argon2idMasterPasswordProvider::new(
            SecretString::from("new-device-pw-456".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let restored = SubrosaEngine::restore_from_backup_bytes(
            &dir_a_new.path().join("subrosa.db"),
            &dir_a_new.path().join("keystore.salt"),
            &ks_new,
            &backup,
            &backup_pass,
            "Mac-A2",
        )?;

        // One Reconnect (with its own KeyPackage) per conversation, one Welcome back for each.
        assert_eq!(deliver_due_frames(&restored, &[&bob])?, 2);
        assert_eq!(deliver_due_frames(&bob, &[&restored])?, 2);
        for conv in [&conv_1, &conv_2] {
            assert_eq!(
                restored.storage().get_conversation(conv)?.map(|c| c.state),
                Some("active".to_owned())
            );
        }
        for conv in [&conv_1, &conv_2] {
            let text = format!("Nach Restore in {conv}");
            restored.queue_text_message(conv, &text)?;
            deliver_due_frames(&restored, &[&bob])?;
            assert!(
                bob.storage()
                    .list_messages(conv)?
                    .iter()
                    .any(|m| m.body_text == text),
                "conversation {conv} was not re-synchronised"
            );
        }
        Ok(())
    }

    /// Builds a `KeyPackage` that claims `device_id` but is signed by an unrelated MLS key.
    fn foreign_key_package(dir: &std::path::Path, device_id: &str) -> Result<Vec<u8>> {
        let storage = Storage::open(
            &dir.join("forger.db"),
            &SecretBox::new(Box::new([0x5A; 32])),
        )?;
        let provider = SubrosaMlsProvider::new(storage.connection())?;
        let (_, _, kp_bytes) =
            MlsService::generate_identity_and_key_package(&provider, device_id.as_bytes())?;
        Ok(kp_bytes)
    }

    #[test]
    fn invite_key_package_must_be_signed_by_the_certified_device_key() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let dir_f = tempdir()?;
        let (mut alice, _) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let mut invite = fetch_test_invite(&mut bob, &ep_b)?;
        let forged = foreign_key_package(dir_f.path(), &invite.device_cert.device_id)?;
        invite.mls_key_package_b64 = URL_SAFE_NO_PAD.encode(forged);

        let Err(err) = alice.accept_one_time_invite_and_start_chat(invite, None) else {
            return Err(SubrosaError::Crypto("foreign key package was accepted"));
        };
        assert!(format!("{err:?}").contains("not bound to the device certificate"));
        assert_eq!(alice.storage().list_conversations()?.len(), 0);
        Ok(())
    }

    #[test]
    fn reconnect_with_substituted_key_package_is_rejected() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let dir_f = tempdir()?;
        let (mut alice, _) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (conv_id, _) = setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;

        let backup_pass = SecretString::from("offline-backup-pass-987".to_owned());
        let backup =
            alice.export_backup_bytes(&backup_pass, false, BackupKdfParams::fast_for_tests())?;
        drop(alice);
        let dir_a_new = tempdir()?;
        let restored = SubrosaEngine::restore_from_backup_bytes(
            &dir_a_new.path().join("subrosa.db"),
            &dir_a_new.path().join("keystore.salt"),
            &Argon2idMasterPasswordProvider::new(
                SecretString::from("new-device-pw-456".to_owned()),
                Argon2Params::fast_for_tests(),
            ),
            &backup,
            &backup_pass,
            "Mac-A2",
        )?;
        let restored_cert: DeviceCert = serde_json::from_slice(
            restored
                .storage()
                .get_local_device()?
                .and_then(|d| d.device_cert_bytes)
                .as_deref()
                .ok_or(SubrosaError::Serialization("missing restored cert"))?,
        )
        .map_err(|_| SubrosaError::Serialization("restored cert decode"))?;

        // An attacker replays the genuine, root-signed certificate with their own KeyPackage.
        let forged = foreign_key_package(dir_f.path(), &restored_cert.device_id)?;
        let provider = SubrosaMlsProvider::new(bob.storage().connection())?;
        let Err(err) = bob.handle_inbound_reconnect(
            &provider,
            "Alice",
            &restored_cert,
            &URL_SAFE_NO_PAD.encode(forged),
            std::slice::from_ref(&conv_id),
            current_unix_ts(),
        ) else {
            return Err(SubrosaError::Crypto("substituted key package was accepted"));
        };
        assert!(format!("{err:?}").contains("not bound to the device certificate"));
        assert!(
            !bob.storage()
                .list_active_members(&conv_id)?
                .iter()
                .any(|m| m.device_id == restored_cert.device_id)
        );
        Ok(())
    }

    #[test]
    fn commit_adds_require_a_leaf_bound_to_the_device_certificate() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let dir_f = tempdir()?;
        let (mut alice, _) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        setup_paired_verified_chat(&mut alice, &mut bob, &ep_b)?;

        let bob_device = bob.local_device.device_id.clone();
        let bob_key = bob
            .local_device
            .mls_signature_pubkey
            .clone()
            .ok_or(SubrosaError::Serialization("missing bob mls key"))?;
        let genuine = ProposedLeaf {
            identity: bob_device.as_bytes().to_vec(),
            signature_key: bob_key,
        };
        assert!(alice.added_leaf_is_certified(&genuine, &[]));

        let forged_kp = foreign_key_package(dir_f.path(), &bob_device)?;
        let provider = SubrosaMlsProvider::new(alice.storage().connection())?;
        let forged = MlsService::key_package_leaf(&provider, &forged_kp)?;
        assert_eq!(forged.identity, genuine.identity);
        assert!(!alice.added_leaf_is_certified(&forged, &[]));

        // A genuine certificate sent along with the commit does not help a foreign key either.
        let bob_cert = bob.current_or_sign_device_cert()?;
        let offered = [MemberCertEntry {
            account_id: bob.local_account.account_id.clone(),
            display_name: "Bob".into(),
            device_cert: bob_cert,
        }];
        assert!(!alice.added_leaf_is_certified(&forged, &offered));
        Ok(())
    }

    #[test]
    fn restore_resyncs_a_three_person_group_without_forking() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let dir_c = tempdir()?;
        let (mut alice, _) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (mut carol, ep_c) = init_test_engine(dir_c.path(), "Carol", 'c')?;
        let inv_b = fetch_test_invite(&mut bob, &ep_b)?;
        let inv_c = fetch_test_invite(&mut carol, &ep_c)?;
        let (conv_id, _) = alice.create_group_from_invites("Familie", vec![inv_b, inv_c])?;
        assert_eq!(deliver_due_frames(&alice, &[&bob, &carol])?, 2);

        let backup_pass = SecretString::from("offline-backup-pass-987".to_owned());
        let backup =
            alice.export_backup_bytes(&backup_pass, false, BackupKdfParams::fast_for_tests())?;
        drop(alice);
        let dir_a_new = tempdir()?;
        let restored = SubrosaEngine::restore_from_backup_bytes(
            &dir_a_new.path().join("subrosa.db"),
            &dir_a_new.path().join("keystore.salt"),
            &Argon2idMasterPasswordProvider::new(
                SecretString::from("new-device-pw-456".to_owned()),
                Argon2Params::fast_for_tests(),
            ),
            &backup,
            &backup_pass,
            "Mac-A2",
        )?;

        // Both remaining members receive a Reconnect, but only one of them may commit.
        assert_eq!(deliver_due_frames(&restored, &[&bob, &carol])?, 2);
        let (leader, follower) = if bob.local_device_id() < carol.local_device_id() {
            (&bob, &carol)
        } else {
            (&carol, &bob)
        };
        assert_eq!(deliver_due_frames(follower, &[&restored, leader])?, 0);
        // The leader sends the Welcome to the restored device and the Commit to the follower.
        assert_eq!(deliver_due_frames(leader, &[&restored, follower])?, 2);

        let state = |engine: &SubrosaEngine| -> Result<(u64, Option<Vec<u8>>, String)> {
            let conv = engine
                .storage()
                .get_conversation(&conv_id)?
                .ok_or(SubrosaError::Serialization("missing conversation"))?;
            Ok((conv.current_epoch, conv.epoch_authenticator, conv.state))
        };
        let restored_state = state(&restored)?;
        assert_eq!(restored_state.2, "active");
        assert_eq!(state(&bob)?, restored_state);
        assert_eq!(state(&carol)?, restored_state);
        for engine in [&bob, &carol] {
            let active = engine.storage().list_active_members(&conv_id)?;
            assert_eq!(active.len(), 3);
            assert!(active.iter().any(|m| m.device_id == restored.local_device_id()));
        }

        restored.queue_text_message(&conv_id, "Wieder da")?;
        assert_eq!(deliver_due_frames(&restored, &[&bob, &carol])?, 2);
        follower.queue_text_message(&conv_id, "Willkommen zurück")?;
        assert_eq!(deliver_due_frames(follower, &[&restored, leader])?, 2);
        for engine in [&bob, &carol] {
            assert!(
                engine
                    .storage()
                    .list_messages(&conv_id)?
                    .iter()
                    .any(|m| m.body_text == "Wieder da")
            );
        }
        assert!(
            restored
                .storage()
                .list_messages(&conv_id)?
                .iter()
                .any(|m| m.body_text == "Willkommen zurück")
        );
        Ok(())
    }
}
