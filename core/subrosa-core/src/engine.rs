//! High-level Subrosa messaging engine uniting keystore, `SQLCipher`, two-tier identity
//! (`RootIdentityKey` + `DeviceCert`), single-use Zero-Metadata invites, encrypted backups
//! + silent re-sync, MLS (`X-Wing`), PQ-hybrid envelopes, offline queue, and Arti transport.

use std::collections::{BTreeSet, HashMap};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openmls::prelude::OpenMlsProvider;
use openmls_basic_credential::SignatureKeyPair;
use rand::Rng;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use serde::{Deserialize, Serialize};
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
        pack_jit_outbound_payload, pad_to_randomized_bucket, seal_pq_envelope,
        try_unpack_jit_outbound_payload, unpad_from_block_size,
    },
    error::{Result, SubrosaError},
    identity::{
        COMPACT_INVITE_PREFIX, CompactInviteToken, DeviceCert, InviteFetchRequest,
        OneTimeInviteToken, RootIdentityKey, compute_verification_emojis, hash_invite_secret,
        hash_root_pubkey_pin,
    },
    keystore::{
        KeyStoreBackend, KeyStoreProvider, MasterKeyMaterial, unwrap_secret_bytes,
        wrap_secret_bytes,
    },
    mls::{ForkStatus, MlsService, ProcessedMlsEvent, SUBROSA_CIPHERSUITE, SubrosaMlsProvider, detect_fork},
    queue::{FrameSender, QueueBatchStats, process_due_queue_items},
    storage::{
        ContactDeviceRecord, ContactRecord, ConversationMemberRecord, ConversationRecord,
        LocalAccountRecord, LocalDeviceRecord, MessageRecord, NetworkSettingsRecord,
        OneTimeInviteRecord, OutboundQueueItem, Storage, current_unix_ts,
    },
    transport::{
        EndpointHandle, InviteStreamReply, NetworkConfig, ProxyConfig, TransportMode,
        derive_onion_endpoint_from_seed,
    },
};

const BUNDLE_PREFIX: &str = "subrosa://bundle/";
const INVITE_PREFIX: &str = "subrosa://invite/";
const SYSTEM_KEY_NOTICE: &str = "Sitzungsschlüssel erneuert – Identität bestätigt";

/// Placeholder endpoint assigned to a brand-new profile before the overlay node finishes bootstrapping.
pub const PENDING_ENDPOINT_PLACEHOLDER: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";

/// Public device metadata attached to an initial Welcome so the recipient can reply immediately.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderDeviceCard {
    /// Human-readable display name.
    pub display_name: String,
    /// Ed25519 device verifying key (base64url).
    pub signing_pubkey_ed25519_b64: String,
    /// X25519 transport public key (base64url).
    pub transport_pubkey_x25519_b64: String,
    /// ML-KEM-1024 encapsulation key (base64url).
    pub transport_pubkey_mlkem1024_b64: String,
    /// Sender v3 `.onion` endpoint handle.
    pub endpoint_handle: String,
}

/// Shareable identity & initial `KeyPackage` bundle (kept compatible for E2E harness).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactBundle {
    /// Account identifier.
    pub account_id: String,
    /// Device identifier.
    pub device_id: String,
    /// Display name.
    pub display_name: String,
    /// Ed25519 device verifying key (32 bytes, base64url).
    pub signing_pubkey_ed25519_b64: String,
    /// X25519 transport public key (32 bytes, base64url).
    pub transport_pubkey_x25519_b64: String,
    /// ML-KEM-1024 encapsulation key (1568 bytes, base64url).
    pub transport_pubkey_mlkem1024_b64: String,
    /// Validated v3 `.onion` endpoint handle.
    pub endpoint_handle: String,
    /// Fresh serialized MLS `KeyPackage` (base64url).
    pub mls_key_package_b64: String,
    /// Root Ed25519 verifying key (32 bytes, base64url).
    #[serde(default)]
    pub root_signing_pubkey_b64: Option<String>,
}

impl ContactBundle {
    /// Encodes the bundle into a compact `subrosa://bundle/...` token.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Serialization`] if encoding fails.
    pub fn encode_token(&self) -> Result<String> {
        let json =
            serde_json::to_vec(self).map_err(|_| SubrosaError::Serialization("bundle encode"))?;
        Ok(format!("{BUNDLE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
    }

    /// Parses and validates a `subrosa://bundle/...` token.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Serialization`] or [`SubrosaError::InvalidEndpoint`] if malformed.
    pub fn decode_token(token: &str) -> Result<Self> {
        let trimmed = token.trim();
        let encoded = trimmed
            .strip_prefix(BUNDLE_PREFIX)
            .ok_or(SubrosaError::Serialization("missing subrosa bundle prefix"))?;
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| SubrosaError::Serialization("invalid base64 bundle"))?;
        let bundle: Self =
            serde_json::from_slice(&raw).map_err(|_| SubrosaError::Serialization("invalid bundle json"))?;
        let _ = EndpointHandle::parse(&bundle.endpoint_handle)?;
        Ok(bundle)
    }
}

/// Signed identity & endpoint certificate entry propagated to all members of a group
/// so peers in a serverless 3+ person group can route and verify each other directly.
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
        invite_secret_b64: String,
        /// Application conversation UUID.
        conversation_id: String,
        /// MLS group ID (base64url).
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
        welcome_b64: String,
    },
    /// Initial or silent-resync MLS Welcome adding a device to a conversation group.
    Welcome {
        /// Application conversation UUID.
        conversation_id: String,
        /// MLS group ID (base64url).
        mls_group_id_b64: String,
        /// UI presentation hint (`direct` or `group`).
        ui_kind: String,
        /// Optional group title.
        title: Option<String>,
        /// Sender account ID.
        sender_account_id: String,
        /// Sender device ID.
        sender_device_id: String,
        /// All active member device IDs known at welcome time.
        member_devices: Vec<(String, String)>,
        /// Signed `DeviceCert`s of all active group members (for serverless full-mesh routing).
        #[serde(default)]
        member_certs: Vec<MemberCertEntry>,
        /// Serialized MLS Welcome bytes (base64url).
        welcome_b64: String,
        /// Sender public device card (for legacy bundle flow).
        #[serde(default)]
        sender_card: Option<SenderDeviceCard>,
        /// Sender signed `DeviceCert` (when using two-tier identity).
        #[serde(default)]
        sender_device_cert: Option<DeviceCert>,
        /// `true` when sent in response to a silent backup-restore `Reconnect`.
        #[serde(default)]
        is_resync: bool,
    },
    /// Encrypted MLS Commit advancing group epoch.
    Commit {
        /// Conversation ID.
        conversation_id: String,
        /// Sender device ID.
        sender_device_id: String,
        /// Serialized MLS Commit bytes (base64url).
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
        /// Optional E2EE sender display name so 3+ person groups show real names immediately.
        #[serde(default)]
        sender_display_name: Option<String>,
        /// Monotonic Lamport clock (legacy outer fallback; v2 seals inside MLS).
        lamport_clock: u64,
        /// Sender UNIX timestamp (legacy outer fallback; v2 seals inside MLS).
        created_at: i64,
        /// Sender's MLS epoch for distinguishing delayed Commits (`RemoteAhead`) from true forks.
        #[serde(default)]
        mls_epoch: Option<u64>,
        /// Sender's current epoch authenticator (for fork detection).
        epoch_authenticator_b64: String,
        /// Serialized MLS `PrivateMessage` ciphertext (base64url).
        mls_ciphertext_b64: String,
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
        fresh_key_package_b64: String,
        /// Known conversation UUIDs shared with the recipient.
        conversation_ids: Vec<String>,
    },
}

/// Result of processing an inbound wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundAction {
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

/// Monotonic hybrid certificate sequence number: `(unix_ts_secs << 16)` floor combined with
/// `prev_seq + 1`. Allows up to 65,535 rotations/sec while ensuring a later backup restore
/// (`is_restore = true`, +1s floor) strictly dominates any post-backup outer key rotations.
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

        let init_seq = next_monotonic_cert_seq(0, now, false);
        let cert = DeviceCert::sign_new(
            &root_key,
            &device_id,
            &signing_key.public_key_bytes(),
            &pq_keys.public_key().x25519_pk,
            &pq_keys.public_key().mlkem1024_ek,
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

    /// Returns the decoded local signed [`DeviceCert`], signing one lazily if upgrading from v1 schema.
    fn current_or_sign_device_cert(&mut self) -> Result<DeviceCert> {
        if let Some(ref bytes) = self.local_device.device_cert_bytes
            && let Ok(cert) = serde_json::from_slice::<DeviceCert>(bytes)
            && cert.device_endpoint_onion == self.local_device.endpoint_handle
        {
            return Ok(cert);
        }
        let root_key = self.unlock_root_key()?;
        let ep = EndpointHandle::parse(&self.local_device.endpoint_handle)?;
        let cert = DeviceCert::sign_new(
            &root_key,
            &self.local_device.device_id,
            &self.local_device.signing_pubkey_ed25519,
            &self.local_device.transport_pubkey_x25519,
            &self.local_device.transport_pubkey_mlkem1024,
            &ep,
            current_unix_ts(),
            self.local_device.device_cert_seq,
            false,
        )?;
        let bytes =
            serde_json::to_vec(&cert).map_err(|_| SubrosaError::Serialization("cert encode"))?;
        self.local_device.device_cert_bytes = Some(bytes);
        self.storage.upsert_local_device(&self.local_device)?;
        Ok(cert)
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
        let signer = self.load_own_mls_signer(&provider, &group)?;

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
        let envelope_json = serde_json::to_vec(&envelope)
            .map_err(|_| SubrosaError::Serialization("read receipt envelope encode"))?;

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
            let padded_frame = pack_jit_outbound_payload(&envelope_json)?;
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
            return Err(SubrosaError::Storage("no remote contact in conversation".into()));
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
            return Err(SubrosaError::Storage("no remote contact in conversation".into()));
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
        info!(conversation_id, "cleanly deleted conversation and reclaimed pages");
        Ok(())
    }

    /// Counts pending/in-flight outbound envelopes awaiting delivery.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on database query failure.
    pub fn count_pending_outbound(&self) -> Result<u32> {
        self.storage.count_pending_outbound()
    }

    /// Computes the symmetric 8-digit out-of-band safety code from pinned `Root-Identity-Public-Keys`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Storage`] on database query failure.
    pub fn compute_conversation_safety_code(&self, conversation_id: &str) -> Result<Option<String>> {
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
                if let Some(ref prev) = self.previous_pq_keys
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
        if let Some(envelope_json) = try_unpack_jit_outbound_payload(&item.padded_payload)? {
            let peer_dev = self
                .storage
                .get_contact_device(&item.target_device_id)?
                .ok_or_else(|| SubrosaError::Storage("missing peer device record".into()))?;
            if peer_dev.status != "active" {
                return Err(SubrosaError::Storage("target device revoked".into()));
            }
            let recipient_pk = pq_pk_from_device(&peer_dev)?;
            seal_pq_envelope(&recipient_pk, &envelope_json)
        } else {
            Ok(item.padded_payload.clone())
        }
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
        let wrapped_dev_seed =
            keystore.wrap_seed(&self.master_keys, &self.local_device.device_id, &raw_dev_seed)?;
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
            &ep,
            now,
            new_seq,
            false,
        )?;
        drop(root_key);
        let cert_bytes =
            serde_json::to_vec(&new_cert).map_err(|_| SubrosaError::Serialization("cert encode"))?;

        self.local_account.root_cert_sequence = new_seq;
        self.local_device.signing_pubkey_ed25519 = new_signing_key.public_key_bytes().to_vec();
        self.local_device.transport_pubkey_x25519 = new_pq_keys.public_key().x25519_pk.to_vec();
        self.local_device
            .transport_pubkey_mlkem1024
            .clone_from(&new_pq_keys.public_key().mlkem1024_ek);
        self.local_device.wrapped_device_seed = wrapped_dev_seed;
        self.local_device.device_cert_seq = new_seq;
        self.local_device.device_cert_bytes = Some(cert_bytes);

        self.storage.upsert_local_account(&self.local_account)?;
        self.storage.upsert_local_device(&self.local_device)?;

        let old_pq = std::mem::replace(&mut self.pq_keys, new_pq_keys);
        self.previous_pq_keys = Some(old_pq);
        self.previous_pq_keys_expires_at = Some(now.saturating_add(OUTER_KEY_GRACE_WINDOW_SECS));
        self.last_outer_rotation_at = now;
        self.device_seed = new_device_seed;
        self.signing_key = new_signing_key;

        let update_env = WireEnvelope::TransportKeyUpdate {
            version: 1,
            sender_account_id: self.local_account.account_id.clone(),
            device_cert: new_cert,
        };
        let update_json = serde_json::to_vec(&update_env)
            .map_err(|_| SubrosaError::Serialization("transport key update encode"))?;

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
                let padded_frame = pack_jit_outbound_payload(&update_json)?;
                self.storage.enqueue_outbound(&OutboundQueueItem {
                    queue_id: format!("q-{}", Uuid::new_v4()),
                    conversation_id: conv.conversation_id.clone(),
                    target_device_id: peer_dev.device_id,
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
        }

        Ok(new_seq)
    }

    /// Generates a Zero-Metadata, time-limited single-use `subrosa://invite/...` token bound to
    /// `invite_endpoint` and a freshly minted MLS `KeyPackage`.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if key package generation, cert signing, or DB write fails.
    pub fn create_one_time_invite(
        &mut self,
        invite_endpoint: &EndpointHandle,
        ttl_secs: i64,
    ) -> Result<String> {
        let (_compact, full) = self.create_compact_one_time_invite(invite_endpoint, ttl_secs)?;
        Ok(full)
    }

    /// Generates a single-use invite and returns `(compact_v2_token, full_v1_offline_token)`.
    ///
    /// `compact_v2_token` (`subrosa://inv2/...`, ~215 chars) fits inside a single QR code or short
    /// message; peers use it to fetch the full PQ `KeyPackage` + `DeviceCert` over `invite_endpoint`
    /// inside an ephemeral `ML-KEM-1024 + X25519` envelope pinned to `RootIdentityKey`.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if key package generation, cert signing, or DB write fails.
    pub fn create_compact_one_time_invite(
        &mut self,
        invite_endpoint: &EndpointHandle,
        ttl_secs: i64,
    ) -> Result<(String, String)> {
        let cert = self.current_or_sign_device_cert()?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let (_, _, kp_bytes) = MlsService::generate_identity_and_key_package(
            &provider,
            self.local_device.device_id.as_bytes(),
        )?;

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
            mls_key_package_bytes: kp_bytes.clone(),
            expires_at,
            consumed_at: None,
            created_at: now,
        })?;

        let root_pin = hash_root_pubkey_pin(&self.local_account.root_signing_pubkey);
        let compact = CompactInviteToken {
            v: 2,
            ep: invite_endpoint.as_str().to_owned(),
            s: invite_secret_b64.clone(),
            rk: URL_SAFE_NO_PAD.encode(root_pin),
            exp: expires_at,
        };
        let full = OneTimeInviteToken {
            version: 1,
            account_id: self.local_account.account_id.clone(),
            invite_id,
            invite_secret_b64,
            invite_endpoint: invite_endpoint.as_str().to_owned(),
            mls_key_package_b64: URL_SAFE_NO_PAD.encode(kp_bytes),
            expires_at,
            device_cert: cert,
        };
        Ok((compact.encode_token()?, full.encode_token()?))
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
    ) -> Result<(CompactInviteToken, EndpointHandle, PqTransportKeypair, Vec<u8>)> {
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
        let req_json = serde_json::to_vec(&req)
            .map_err(|_| SubrosaError::Serialization("invite fetch encode failed"))?;
        let padded = pad_to_randomized_bucket(&req_json)?;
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
    ) -> Result<String> {
        let mut bundle_json = ephemeral_pq.open_envelope(response_frame)?;
        let full: OneTimeInviteToken = serde_json::from_slice(&bundle_json)
            .map_err(|_| SubrosaError::Serialization("invalid fetched invite bundle"))?;
        bundle_json.zeroize();

        if full.version != 1
            || full.invite_endpoint != compact.ep
            || full.invite_secret_b64 != compact.s
        {
            return Err(SubrosaError::Serialization("invite_binding_mismatch"));
        }
        let root_pk = full.device_cert.extract_root_pubkey()?;
        compact.verify_root_pubkey_pin(&root_pk)?;
        full.device_cert.verify(&root_pk)?;
        full.encode_token()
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
        let Ok(req) = serde_json::from_slice::<InviteFetchRequest>(&unpadded) else {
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
        let Ok(reply_x): std::result::Result<[u8; 32], _> = reply_x_vec.as_slice().try_into() else {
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
            version: 1,
            account_id: self.local_account.account_id.clone(),
            invite_id: record.invite_id,
            invite_secret_b64: req.invite_secret_b64,
            invite_endpoint: record.invite_endpoint,
            mls_key_package_b64: URL_SAFE_NO_PAD.encode(record.mls_key_package_bytes),
            expires_at: record.expires_at,
            device_cert,
        };
        let Ok(mut bundle_json) = serde_json::to_vec(&full_bundle) else {
            return Ok(InviteStreamReply::SilentDrop);
        };
        let requester_pq_key = PqTransportPublicKey {
            mlkem1024_ek: reply_ek,
            x25519_pk: reply_x,
        };
        let sealed = seal_pq_envelope(&requester_pq_key, &bundle_json);
        bundle_json.zeroize();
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
        let Ok(mut plaintext_json) = self.open_outer_envelope(frame) else {
            return Ok(false);
        };
        let Ok(envelope) = serde_json::from_slice::<WireEnvelope>(&plaintext_json) else {
            plaintext_json.zeroize();
            return Ok(false);
        };
        plaintext_json.zeroize();

        let WireEnvelope::InviteAccept {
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
            ..
        } = envelope
        else {
            return Ok(false);
        };

        let Ok(secret_bytes) = URL_SAFE_NO_PAD.decode(&invite_secret_b64) else {
            return Ok(false);
        };
        let secret_hash = hash_invite_secret(&secret_bytes);
        let now = current_unix_ts();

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
        Ok(self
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
            .is_ok())
    }

    /// Accepts either a single-use `subrosa://invite/...` OR a legacy `subrosa://bundle/...`,
    /// creates the group-backed 1:1 conversation, queues the Welcome envelope, and returns
    /// `(conversation_id, peer_display_name, safety_code)`.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if decoding, expiration check, MLS creation, or storage fails.
    pub fn accept_invite_or_bundle_and_start_chat(
        &mut self,
        token: &str,
        custom_title: Option<&str>,
    ) -> Result<(String, String, String)> {
        let trimmed = token.trim();
        if trimmed.starts_with(COMPACT_INVITE_PREFIX) {
            return Err(SubrosaError::Serialization("compact_invite_requires_fetch"));
        }
        if trimmed.starts_with(INVITE_PREFIX) {
            return self.accept_one_time_invite_and_start_chat(trimmed, custom_title);
        }

        let (acc_id, dev_id, kp_bytes, safety_code) = self.import_contact_bundle(trimmed)?;
        let peer_name = self
            .storage
            .get_contact(&acc_id)?
            .map_or_else(|| "Kontakt".into(), |c| c.display_name);
        let conv_id =
            self.create_conversation("direct", custom_title, &[(&acc_id, &dev_id, &kp_bytes)])?;
        Ok((conv_id, peer_name, safety_code))
    }

    fn accept_one_time_invite_and_start_chat(
        &mut self,
        token: &str,
        custom_title: Option<&str>,
    ) -> Result<(String, String, String)> {
        let now = current_unix_ts();
        let decoded = self.decode_and_verify_invite(token, now)?;
        let peer_name = self.register_peer_from_invite(&decoded, custom_title, now)?;

        let my_cert = self.current_or_sign_device_cert()?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let (cred_with_key, signer, _) = MlsService::generate_identity_and_key_package(
            &provider,
            self.local_device.device_id.as_bytes(),
        )?;
        let conversation_id = format!("conv-{}", Uuid::new_v4());
        let group_id_bytes = Uuid::new_v4().as_bytes().to_vec();
        let mut group =
            MlsService::create_group(&provider, &signer, cred_with_key, &group_id_bytes)?;
        let add_out = MlsService::add_members(&provider, &mut group, &signer, &[&decoded.kp_bytes])?;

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
        let member_certs = vec![
            MemberCertEntry {
                account_id: self.local_account.account_id.clone(),
                display_name: self.local_account.display_name.clone(),
                device_cert: my_cert.clone(),
            },
            MemberCertEntry {
                account_id: decoded.invite.account_id.clone(),
                display_name: peer_name.clone(),
                device_cert: decoded.invite.device_cert.clone(),
            },
        ];

        self.enqueue_invite_accept_for_peer(
            &decoded,
            &conversation_id,
            &group_id_bytes,
            "direct",
            None,
            &my_cert,
            all_members,
            member_certs,
            &add_out.welcome_bytes,
            now,
        )?;

        let safety_code = compute_verification_code(
            &self.local_account.root_signing_pubkey,
            &decoded.root_pk,
        );
        Ok((conversation_id, peer_name, safety_code))
    }

    /// Creates a serverless 3+ person group chat from a title and 2+ single-use `subrosa://invite/...` tokens.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if the title is empty, fewer than 2 unique peers are provided,
    /// any invite is invalid/expired, or MLS group creation fails.
    pub fn create_group_from_invites(
        &mut self,
        title: &str,
        invite_tokens: &[String],
    ) -> Result<(String, u32)> {
        let clean_title = title.trim();
        if clean_title.is_empty() {
            return Err(SubrosaError::Serialization("empty_group_title"));
        }
        if invite_tokens.len() < 2 {
            return Err(SubrosaError::Serialization("group_requires_two_invites"));
        }

        let now = current_unix_ts();
        let mut seen_accounts = BTreeSet::new();
        let mut decoded_list = Vec::with_capacity(invite_tokens.len());
        for raw_token in invite_tokens {
            let decoded = self.decode_and_verify_invite(raw_token, now)?;
            if !seen_accounts.insert(decoded.invite.account_id.clone()) {
                return Err(SubrosaError::Serialization("duplicate_group_member"));
            }
            decoded_list.push(decoded);
        }

        let mut registered_names = Vec::with_capacity(decoded_list.len());
        for decoded in &decoded_list {
            let name = self.register_peer_from_invite(decoded, None, now)?;
            registered_names.push(name);
        }

        let my_cert = self.current_or_sign_device_cert()?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let (cred_with_key, signer, _) = MlsService::generate_identity_and_key_package(
            &provider,
            self.local_device.device_id.as_bytes(),
        )?;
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

        let total_members = u32::try_from(1 + decoded_list.len()).unwrap_or(u32::MAX);
        Ok((conversation_id, total_members))
    }

    /// Adds a new member to an existing group chat using their single-use `subrosa://invite/...` token,
    /// commits the MLS epoch upgrade to current members, and sends a full-mesh `InviteAccept` to the newcomer.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if the group does not exist, the invite is invalid/duplicate, or MLS fails.
    pub fn add_member_to_group_by_invite(
        &mut self,
        conversation_id: &str,
        invite_token: &str,
    ) -> Result<String> {
        let mut conv = self
            .storage
            .get_conversation(conversation_id)?
            .ok_or_else(|| SubrosaError::Storage("conversation not found".into()))?;
        if conv.ui_kind != "group" {
            return Err(SubrosaError::Serialization("target_not_group"));
        }

        let now = current_unix_ts();
        let decoded = self.decode_and_verify_invite(invite_token, now)?;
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

        let peer_name = self.register_peer_from_invite(&decoded, None, now)?;
        let my_cert = self.current_or_sign_device_cert()?;
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let mut group = MlsService::load_group(&provider, &conv.mls_group_id)?;
        let signer = self.load_own_mls_signer(&provider, &group)?;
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
        let commit_json = serde_json::to_vec(&commit_env)
            .map_err(|_| SubrosaError::Serialization("commit encode"))?;
        for dev_id in target_devices {
            if let Some(peer_dev) = self.storage.get_contact_device(dev_id)?
                && peer_dev.status == "active"
            {
                let padded_frame = pack_jit_outbound_payload(&commit_json)?;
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

    fn decode_and_verify_invite(&self, raw_token: &str, now: i64) -> Result<DecodedInvite> {
        let invite = OneTimeInviteToken::decode_token(raw_token)?;
        if invite.expires_at < now {
            return Err(SubrosaError::Serialization("invite expired"));
        }
        if invite.account_id == self.local_account.account_id {
            return Err(SubrosaError::Serialization("self_invite"));
        }
        let root_pk = invite.device_cert.extract_root_pubkey()?;
        invite.device_cert.verify(&root_pk)?;
        if let Some(existing) = self.storage.get_contact(&invite.account_id)?
            && existing.root_signing_pubkey != root_pk
        {
            return Err(SubrosaError::Crypto(
                "root key mismatch for existing contact",
            ));
        }
        let peer_keys = invite.device_cert.decode_device_keys()?;
        let kp_bytes = URL_SAFE_NO_PAD
            .decode(&invite.mls_key_package_b64)
            .map_err(|_| SubrosaError::Serialization("invalid invite key package"))?;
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
            member_certs,
            welcome_b64: URL_SAFE_NO_PAD.encode(welcome_bytes),
        };
        let json = serde_json::to_vec(&envelope)
            .map_err(|_| SubrosaError::Serialization("invite_accept encode"))?;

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

        let new_cert = DeviceCert::sign_new(
            &root_key,
            &new_device_id,
            &signing_key.public_key_bytes(),
            &pq_keys.public_key().x25519_pk,
            &pq_keys.public_key().mlkem1024_ek,
            &restored_endpoint,
            now,
            new_seq,
            true,
        )?;
        let cert_bytes =
            serde_json::to_vec(&new_cert).map_err(|_| SubrosaError::Serialization("cert encode"))?;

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
            created_at: now,
        };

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
                let rec = ContactDeviceRecord {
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

        // Generate a fresh MLS KeyPackage and enqueue authenticated Reconnect frames to every known contact device.
        let provider = SubrosaMlsProvider::new(storage.connection())?;
        let (_, _, fresh_kp_bytes) =
            MlsService::generate_identity_and_key_package(&provider, new_device_id.as_bytes())?;
        let fresh_kp_b64 = URL_SAFE_NO_PAD.encode(&fresh_kp_bytes);

        for (acc_id, peer_dev) in active_peer_devices {
            let conv_ids = convs_by_account.get(&acc_id).cloned().unwrap_or_default();
            let Some(primary_conv_id) = conv_ids.first().cloned() else {
                continue;
            };
            let reconnect = WireEnvelope::Reconnect {
                version: 1,
                sender_display_name: local_account.display_name.clone(),
                device_cert: new_cert.clone(),
                fresh_key_package_b64: fresh_kp_b64.clone(),
                conversation_ids: conv_ids,
            };
            let json = serde_json::to_vec(&reconnect)
                .map_err(|_| SubrosaError::Serialization("reconnect encode"))?;
            let padded_frame = pack_jit_outbound_payload(&json)?;
            storage.enqueue_outbound(&OutboundQueueItem {
                queue_id: format!("q-{}", Uuid::new_v4()),
                conversation_id: primary_conv_id,
                target_device_id: peer_dev.device_id,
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

    /// Exports a shareable `subrosa://bundle/...` token (kept compatible for E2E tests).
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if MLS key package generation fails.
    pub fn export_contact_bundle(&self) -> Result<String> {
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let (_, _, kp_bytes) = MlsService::generate_identity_and_key_package(
            &provider,
            self.local_device.device_id.as_bytes(),
        )?;
        let bundle = ContactBundle {
            account_id: self.local_account.account_id.clone(),
            device_id: self.local_device.device_id.clone(),
            display_name: self.local_account.display_name.clone(),
            signing_pubkey_ed25519_b64: URL_SAFE_NO_PAD
                .encode(&self.local_device.signing_pubkey_ed25519),
            transport_pubkey_x25519_b64: URL_SAFE_NO_PAD
                .encode(&self.local_device.transport_pubkey_x25519),
            transport_pubkey_mlkem1024_b64: URL_SAFE_NO_PAD
                .encode(&self.local_device.transport_pubkey_mlkem1024),
            endpoint_handle: self.local_device.endpoint_handle.clone(),
            mls_key_package_b64: URL_SAFE_NO_PAD.encode(kp_bytes),
            root_signing_pubkey_b64: Some(
                URL_SAFE_NO_PAD.encode(&self.local_account.root_signing_pubkey),
            ),
        };
        bundle.encode_token()
    }

    /// Imports a peer's `subrosa://bundle/...` token, storing their contact & device records
    /// and returning `(account_id, device_id, mls_key_package_bytes, safety_code)`.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if decoding, key validation, or storage fails.
    pub fn import_contact_bundle(&self, token: &str) -> Result<(String, String, Vec<u8>, String)> {
        let bundle = ContactBundle::decode_token(token)?;
        let ed_pk = URL_SAFE_NO_PAD
            .decode(&bundle.signing_pubkey_ed25519_b64)
            .map_err(|_| SubrosaError::Serialization("invalid ed25519 pk"))?;
        let x_pk = URL_SAFE_NO_PAD
            .decode(&bundle.transport_pubkey_x25519_b64)
            .map_err(|_| SubrosaError::Serialization("invalid x25519 pk"))?;
        let kem_pk = URL_SAFE_NO_PAD
            .decode(&bundle.transport_pubkey_mlkem1024_b64)
            .map_err(|_| SubrosaError::Serialization("invalid mlkem pk"))?;
        let kp_bytes = URL_SAFE_NO_PAD
            .decode(&bundle.mls_key_package_b64)
            .map_err(|_| SubrosaError::Serialization("invalid key package"))?;
        let root_pk = match bundle.root_signing_pubkey_b64 {
            Some(ref b64) => URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|_| SubrosaError::Serialization("invalid root pk"))?,
            None => ed_pk.clone(),
        };

        let now = current_unix_ts();
        self.storage.upsert_contact(&ContactRecord {
            account_id: bundle.account_id.clone(),
            display_name: bundle.display_name,
            local_alias: None,
            root_signing_pubkey: root_pk.clone(),
            last_device_cert_seq: 1,
            trust_state: "unverified".into(),
            created_at: now,
            updated_at: now,
        })?;
        self.storage.upsert_contact_device(&ContactDeviceRecord {
            device_id: bundle.device_id.clone(),
            account_id: bundle.account_id.clone(),
            signing_pubkey_ed25519: ed_pk,
            transport_pubkey_x25519: x_pk,
            transport_pubkey_mlkem1024: kem_pk,
            endpoint_handle: bundle.endpoint_handle,
            status: "active".into(),
            device_cert_bytes: None,
            last_seen_at: None,
            added_at: now,
        })?;

        let safety_code =
            compute_verification_code(&self.local_account.root_signing_pubkey, &root_pk);
        Ok((bundle.account_id, bundle.device_id, kp_bytes, safety_code))
    }

    /// Creates a group-first conversation (1:1 or N-party) and enqueues PQ-hybrid Welcome frames.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if MLS creation or queue insertion fails.
    pub fn create_conversation(
        &self,
        ui_kind: &str,
        title: Option<&str>,
        peers: &[(&str, &str, &[u8])],
    ) -> Result<String> {
        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let (cred_with_key, signer, _) = MlsService::generate_identity_and_key_package(
            &provider,
            self.local_device.device_id.as_bytes(),
        )?;

        let conversation_id = format!("conv-{}", Uuid::new_v4());
        let group_id_bytes = Uuid::new_v4().as_bytes().to_vec();
        let mut group =
            MlsService::create_group(&provider, &signer, cred_with_key, &group_id_bytes)?;

        let kps: Vec<&[u8]> = peers.iter().map(|p| p.2).collect();
        let outcome = if kps.is_empty() {
            None
        } else {
            Some(MlsService::add_members(&provider, &mut group, &signer, &kps)?)
        };

        let now = current_unix_ts();
        let all_members = self.persist_created_group(
            &group,
            &conversation_id,
            &group_id_bytes,
            ui_kind,
            title,
            peers,
            now,
        )?;

        if let Some(add_out) = outcome {
            self.enqueue_welcome_for_peers(
                &conversation_id,
                &group_id_bytes,
                ui_kind,
                title,
                all_members,
                &add_out.welcome_bytes,
                peers,
                false,
                now,
            )?;
        }

        Ok(conversation_id)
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
        is_resync: bool,
        now: i64,
    ) -> Result<()> {
        let sender_cert = self
            .local_device
            .device_cert_bytes
            .as_deref()
            .and_then(|b| serde_json::from_slice::<DeviceCert>(b).ok());
        let member_certs = if let Some(ref own_cert) = sender_cert {
            self.collect_conversation_member_certs(conversation_id, own_cert)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let envelope = WireEnvelope::Welcome {
            conversation_id: conversation_id.to_owned(),
            mls_group_id_b64: URL_SAFE_NO_PAD.encode(group_id_bytes),
            ui_kind: ui_kind.to_owned(),
            title: title.map(str::to_owned),
            sender_account_id: self.local_account.account_id.clone(),
            sender_device_id: self.local_device.device_id.clone(),
            member_devices,
            member_certs,
            welcome_b64: URL_SAFE_NO_PAD.encode(welcome_bytes),
            sender_card: Some(SenderDeviceCard {
                display_name: self.local_account.display_name.clone(),
                signing_pubkey_ed25519_b64: URL_SAFE_NO_PAD
                    .encode(&self.local_device.signing_pubkey_ed25519),
                transport_pubkey_x25519_b64: URL_SAFE_NO_PAD
                    .encode(&self.local_device.transport_pubkey_x25519),
                transport_pubkey_mlkem1024_b64: URL_SAFE_NO_PAD
                    .encode(&self.local_device.transport_pubkey_mlkem1024),
                endpoint_handle: self.local_device.endpoint_handle.clone(),
            }),
            sender_device_cert: sender_cert,
            is_resync,
        };
        let envelope_json = serde_json::to_vec(&envelope)
            .map_err(|_| SubrosaError::Serialization("welcome envelope encode"))?;

        for (_, dev_id, _) in peers {
            let Some(peer_dev) = self.storage.get_contact_device(dev_id)? else {
                return Err(SubrosaError::Storage("missing peer device record".into()));
            };
            if peer_dev.status != "active" {
                continue;
            }
            let padded_frame = pack_jit_outbound_payload(&envelope_json)?;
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
        let signer = self.load_own_mls_signer(&provider, &group)?;

        let now = current_unix_ts();
        let existing_msgs = self.storage.list_messages(conversation_id)?;
        let lamport_clock = existing_msgs
            .iter()
            .map(|m| m.lamport_clock)
            .max()
            .unwrap_or(0)
            + 1;

        let inner_payload = MlsApplicationPayload {
            v: 2,
            body_text: body_text.to_owned(),
            sender_display_name: Some(self.local_account.display_name.clone()),
            lamport_clock,
            created_at: now,
        };
        let mut inner_bytes = serde_json::to_vec(&inner_payload)
            .map_err(|_| SubrosaError::Serialization("mls inner payload encode"))?;
        let mls_ct = MlsService::encrypt_application_message(
            &provider,
            &mut group,
            &signer,
            &inner_bytes,
        )?;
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
                created_at: now,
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
            sender_display_name: None,
            lamport_clock: 0,
            created_at: 0,
            mls_epoch: Some(current_epoch),
            epoch_authenticator_b64: URL_SAFE_NO_PAD
                .encode(group.epoch_authenticator().as_slice()),
            mls_ciphertext_b64: URL_SAFE_NO_PAD.encode(mls_ct),
        };
        let envelope_json = serde_json::to_vec(&envelope)
            .map_err(|_| SubrosaError::Serialization("text envelope encode"))?;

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
            let padded_frame = pack_jit_outbound_payload(&envelope_json)?;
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
        &self,
        provider: &SubrosaMlsProvider<'_>,
        group: &openmls::prelude::MlsGroup,
    ) -> Result<SignatureKeyPair> {
        let _ = self;
        SignatureKeyPair::read(
            provider.storage(),
            group
                .own_leaf()
                .ok_or_else(|| SubrosaError::Mls("missing own leaf".into()))?
                .signature_key()
                .as_slice(),
            SUBROSA_CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| SubrosaError::Mls("missing local mls signature keypair".into()))
    }

    /// Processes an incoming 4-KB-aligned PQ-hybrid frame received over the main chat listener.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] on envelope tampering, invalid MLS state, or SQL failure.
    #[allow(clippy::too_many_lines)]
    pub fn process_incoming_wire_frame(&self, frame: &[u8]) -> Result<InboundAction> {
        let mut plaintext_json = self.open_outer_envelope(frame)?;
        let envelope: WireEnvelope = serde_json::from_slice(&plaintext_json)
            .map_err(|_| SubrosaError::Serialization("wire envelope decode"))?;
        plaintext_json.zeroize();

        let provider = SubrosaMlsProvider::new(self.storage.connection())?;
        let now = current_unix_ts();

        match envelope {
            WireEnvelope::InviteAccept { .. } => Err(SubrosaError::Transport(
                "invite accept rejected on main chat listener".into(),
            )),
            WireEnvelope::Welcome {
                conversation_id,
                mls_group_id_b64,
                ui_kind,
                title,
                sender_account_id,
                sender_device_id,
                member_devices,
                member_certs,
                welcome_b64,
                sender_card,
                sender_device_cert,
                is_resync,
            } => self.process_inbound_welcome_envelope(
                &provider,
                &conversation_id,
                &mls_group_id_b64,
                ui_kind,
                title,
                &sender_account_id,
                &sender_device_id,
                member_devices,
                &member_certs,
                &welcome_b64,
                sender_card.as_ref(),
                sender_device_cert.as_ref(),
                is_resync,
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
                now,
            ),
            WireEnvelope::ApplicationText {
                conversation_id,
                message_id,
                sender_account_id,
                sender_device_id,
                sender_display_name,
                lamport_clock,
                created_at,
                mls_epoch,
                epoch_authenticator_b64,
                mls_ciphertext_b64,
            } => self.handle_inbound_application_text(
                &provider,
                &conversation_id,
                message_id,
                sender_account_id,
                sender_device_id,
                sender_display_name.as_deref(),
                lamport_clock,
                created_at,
                mls_epoch,
                &epoch_authenticator_b64,
                &mls_ciphertext_b64,
                now,
            ),
            WireEnvelope::TransportKeyUpdate {
                sender_account_id,
                device_cert,
                ..
            } => self.handle_inbound_transport_key_update(&sender_account_id, &device_cert, now),
            WireEnvelope::ReadReceipt {
                conversation_id,
                mls_ciphertext_b64,
                ..
            } => self.handle_inbound_read_receipt(&provider, &conversation_id, &mls_ciphertext_b64, now),
            WireEnvelope::Reconnect {
                sender_display_name,
                device_cert,
                fresh_key_package_b64,
                conversation_ids,
                ..
            } => self.handle_inbound_reconnect(
                &provider,
                &sender_display_name,
                &device_cert,
                &fresh_key_package_b64,
                &conversation_ids,
                now,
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
        sender_device_id: &str,
        member_devices: Vec<(String, String)>,
        member_certs: &[MemberCertEntry],
        welcome_b64: &str,
        sender_card: Option<&SenderDeviceCard>,
        sender_device_cert: Option<&DeviceCert>,
        is_resync: bool,
        now: i64,
    ) -> Result<InboundAction> {
        if is_resync && self.storage.get_conversation(conversation_id)?.is_none() {
            return Err(SubrosaError::Storage(
                "unknown conversation for resync".into(),
            ));
        }
        if let Some(cert) = sender_device_cert {
            let display_name =
                sender_card.map_or_else(|| sender_account_id.to_owned(), |c| c.display_name.clone());
            self.record_verified_device_cert(sender_account_id, &display_name, cert, now)?;
        } else if let Some(card) = sender_card {
            self.record_sender_card_if_valid(sender_account_id, sender_device_id, card, now)?;
        }
        self.apply_member_certs(member_certs, now)?;
        self.handle_inbound_welcome(
            provider,
            conversation_id,
            mls_group_id_b64,
            ui_kind,
            title,
            member_devices,
            welcome_b64,
            is_resync,
            now,
        )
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

    fn record_sender_card_if_valid(
        &self,
        sender_account_id: &str,
        sender_device_id: &str,
        card: &SenderDeviceCard,
        now: i64,
    ) -> Result<()> {
        let ep = EndpointHandle::parse(&card.endpoint_handle)?;
        let ed_pk = URL_SAFE_NO_PAD
            .decode(&card.signing_pubkey_ed25519_b64)
            .map_err(|_| SubrosaError::Serialization("invalid sender ed25519 pk"))?;
        let x_pk = URL_SAFE_NO_PAD
            .decode(&card.transport_pubkey_x25519_b64)
            .map_err(|_| SubrosaError::Serialization("invalid sender x25519 pk"))?;
        let kem_pk = URL_SAFE_NO_PAD
            .decode(&card.transport_pubkey_mlkem1024_b64)
            .map_err(|_| SubrosaError::Serialization("invalid sender mlkem pk"))?;
        if ed_pk.len() != 32 || x_pk.len() != 32 || kem_pk.len() != 1568 {
            return Err(SubrosaError::Crypto("invalid sender card key lengths"));
        }

        if self.storage.get_contact_device(sender_device_id)?.is_none() {
            self.storage.upsert_contact(&ContactRecord {
                account_id: sender_account_id.to_owned(),
                display_name: card.display_name.clone(),
                local_alias: None,
                root_signing_pubkey: ed_pk.clone(),
                last_device_cert_seq: 1,
                trust_state: "unverified".into(),
                created_at: now,
                updated_at: now,
            })?;
            self.storage.upsert_contact_device(&ContactDeviceRecord {
                device_id: sender_device_id.to_owned(),
                account_id: sender_account_id.to_owned(),
                signing_pubkey_ed25519: ed_pk,
                transport_pubkey_x25519: x_pk,
                transport_pubkey_mlkem1024: kem_pk,
                endpoint_handle: ep.as_str().to_owned(),
                status: "active".into(),
                device_cert_bytes: None,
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

        let group = MlsService::join_from_welcome(provider, &welcome_bytes)?;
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
            let leaf_idx =
                MlsService::find_member_leaf_index(&group, dev_id.as_bytes()).map(|l| l.u32());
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
            Ok(InboundAction::JoinedConversation(conversation_id.to_owned()))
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

        if cert.sequence_number <= contact.last_device_cert_seq {
            return Ok(InboundAction::CertSequenceConflict {
                contact_account_id: contact.account_id,
                received_seq: cert.sequence_number,
                known_seq: contact.last_device_cert_seq,
            });
        }

        let decoded = cert.decode_device_keys()?;
        let fresh_kp_bytes = URL_SAFE_NO_PAD
            .decode(fresh_kp_b64)
            .map_err(|_| SubrosaError::Serialization("invalid reconnect key package"))?;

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

        Ok(InboundAction::ReconnectApplied {
            contact_account_id: contact.account_id,
            new_sequence: cert.sequence_number,
            conversations_updated: updated_count,
        })
    }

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
            let members = self.storage.list_active_members(&conv.conversation_id)?;
            let old_devs: Vec<String> = members
                .iter()
                .filter(|m| m.account_id == contact_account_id && m.device_id != cert.device_id)
                .map(|m| m.device_id.clone())
                .collect();
            let is_hinted = hinted_conv_ids.iter().any(|id| id == &conv.conversation_id);
            if old_devs.is_empty() && !is_hinted {
                continue;
            }

            let mut group = MlsService::load_group(provider, &conv.mls_group_id)?;
            let signer = self.load_own_mls_signer(provider, &group)?;
            let mut remove_leaves = Vec::new();
            for old_dev in &old_devs {
                if let Some(leaf) = MlsService::find_member_leaf_index(&group, old_dev.as_bytes()) {
                    remove_leaves.push(leaf);
                }
            }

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
                true,
                now,
            )?;

            self.insert_system_notice(&conv.conversation_id, SYSTEM_KEY_NOTICE, now)?;
            updated += 1;
        }

        Ok(updated)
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

    fn handle_inbound_commit(
        &self,
        provider: &SubrosaMlsProvider<'_>,
        conversation_id: &str,
        commit_b64: &str,
        member_devices: &[(String, String)],
        member_certs: &[MemberCertEntry],
        now: i64,
    ) -> Result<InboundAction> {
        let mut conv = self
            .storage
            .get_conversation(conversation_id)?
            .ok_or_else(|| SubrosaError::Storage("unknown conversation".into()))?;
        let commit_bytes = URL_SAFE_NO_PAD
            .decode(commit_b64)
            .map_err(|_| SubrosaError::Serialization("invalid commit bytes"))?;
        let mut group = MlsService::load_group(provider, &conv.mls_group_id)?;
        let leaves_before = group.members().count();
        match MlsService::process_incoming(provider, &mut group, &commit_bytes)? {
            ProcessedMlsEvent::CommitApplied {
                new_epoch,
                epoch_authenticator,
            } => {
                let leaves_after = group.members().count();
                let membership_changed = !member_devices.is_empty() || leaves_before != leaves_after;
                if membership_changed {
                    self.storage
                        .pause_queued_messages_for_membership_change(conversation_id)?;
                }
                self.apply_member_certs(member_certs, now)?;
                for (acc_id, dev_id) in member_devices {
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
                if !member_devices.is_empty() {
                    self.insert_system_notice(
                        conversation_id,
                        "Neues Mitglied zur Gruppe hinzugefügt.",
                        now,
                    )?;
                }
                conv.current_epoch = new_epoch;
                conv.epoch_authenticator = Some(epoch_authenticator);
                conv.updated_at = now;
                self.storage.upsert_conversation(&conv)?;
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
        outer_sender_display_name: Option<&str>,
        outer_lamport_clock: u64,
        outer_created_at: i64,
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
        match MlsService::process_incoming(provider, &mut group, &mls_ct)? {
            ProcessedMlsEvent::ApplicationMessage {
                plaintext, epoch, ..
            } => {
                let (body_text, resolved_display_name, lamport_clock, created_at) =
                    if let Ok(inner) = serde_json::from_slice::<MlsApplicationPayload>(&plaintext)
                        && inner.v == 2
                    {
                        let ts = if inner.created_at > 0 {
                            inner.created_at
                        } else {
                            now
                        };
                        (
                            inner.body_text,
                            inner.sender_display_name,
                            inner.lamport_clock,
                            ts,
                        )
                    } else {
                        let text = String::from_utf8(plaintext)
                            .map_err(|_| SubrosaError::Mls("non-utf8 message body".into()))?;
                        let ts = if outer_created_at > 0 {
                            outer_created_at
                        } else {
                            now
                        };
                        (
                            text,
                            outer_sender_display_name.map(str::to_owned),
                            outer_lamport_clock,
                            ts,
                        )
                    };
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
            .ok_or(SubrosaError::Crypto("unknown contact on transport key update"))?;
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
    ) -> Result<InboundAction> {
        let conv = self
            .storage
            .get_conversation(conversation_id)?
            .ok_or_else(|| SubrosaError::Storage("unknown conversation".into()))?;
        let mut group = MlsService::load_group(provider, &conv.mls_group_id)?;
        let mls_ct = URL_SAFE_NO_PAD
            .decode(mls_ciphertext_b64)
            .map_err(|_| SubrosaError::Serialization("invalid receipt mls ciphertext"))?;
        match MlsService::process_incoming(provider, &mut group, &mls_ct)? {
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
                Ok(InboundAction::ReadReceiptReceived {
                    conversation_id: conversation_id.to_owned(),
                    count,
                })
            }
            _ => Err(SubrosaError::Mls("expected receipt application message".into())),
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
        self.storage.upsert_network_settings(&NetworkSettingsRecord {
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
    use crate::keystore::{Argon2Params, Argon2idMasterPasswordProvider};

    #[test]
    fn welcome_sender_card_enables_two_way_reply_and_safety_code() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let ep_a =
            EndpointHandle::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab.onion")?;
        let ep_b =
            EndpointHandle::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac.onion")?;

        let ks_a = Argon2idMasterPasswordProvider::new(
            SecretString::from("alice-pass-123".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let ks_b = Argon2idMasterPasswordProvider::new(
            SecretString::from("bob-pass-12345".to_owned()),
            Argon2Params::fast_for_tests(),
        );

        let alice = SubrosaEngine::open_or_initialize(
            &dir_a.path().join("subrosa.db"),
            &dir_a.path().join("keystore.salt"),
            &ks_a,
            "Alice",
            "Mac-A",
            &ep_a,
        )?;
        let bob = SubrosaEngine::open_or_initialize(
            &dir_b.path().join("subrosa.db"),
            &dir_b.path().join("keystore.salt"),
            &ks_b,
            "Bob",
            "Mac-B",
            &ep_b,
        )?;

        let bob_bundle = bob.export_contact_bundle()?;
        let (bob_acc, bob_dev, bob_kp, code_a) = alice.import_contact_bundle(&bob_bundle)?;
        let conv_id = alice.create_conversation(
            "direct",
            Some("Bob"),
            &[(&bob_acc, &bob_dev, &bob_kp)],
        )?;
        let _msg_id = alice.queue_text_message(&conv_id, "Hallo Bob!")?;

        let alice_out = alice.storage().list_due_outbound(i64::MAX)?;
        assert_eq!(alice_out.len(), 2);
        for item in &alice_out {
            let sealed = alice.seal_outbound_item_payload(item)?;
            bob.process_incoming_wire_frame(&sealed)?;
        }

        let code_b = bob
            .compute_conversation_safety_code(&conv_id)?
            .ok_or_else(|| SubrosaError::Storage("missing safety code".into()))?;
        assert_eq!(code_a, code_b);

        let reply_id = bob.queue_text_message(&conv_id, "Hallo Alice!")?;
        assert_ne!(reply_id, "");
        assert_eq!(bob.storage().list_due_outbound(i64::MAX)?.len(), 1);
        Ok(())
    }

    #[test]
    fn one_time_invite_rejects_invalid_expired_and_reused_tokens() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let ep_placeholder = EndpointHandle::parse(PENDING_ENDPOINT_PLACEHOLDER)?;
        let invite_ep =
            EndpointHandle::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaae.onion")?;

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

        let invite_token = bob.create_one_time_invite(&invite_ep, 3600)?;
        let (conv_id, _, code_a) = alice.accept_invite_or_bundle_and_start_chat(&invite_token, None)?;
        let alice_out = alice.storage().list_due_outbound(i64::MAX)?;
        assert_eq!(alice_out.len(), 1);
        assert_eq!(alice_out[0].envelope_kind, "invite_accept");

        // Garbage bytes must return Ok(false) (silent transport drop).
        assert!(!bob.process_incoming_invite_frame(&[0u8; 4096])?);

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

    fn setup_paired_verified_chat(
        alice: &mut SubrosaEngine,
        bob: &mut SubrosaEngine,
        invite_ep: &EndpointHandle,
    ) -> Result<(String, String)> {
        let invite = bob.create_one_time_invite(invite_ep, 3600)?;
        let (conv_id, _, code_a) = alice.accept_invite_or_bundle_and_start_chat(&invite, None)?;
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
        let invite_ep =
            EndpointHandle::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaf.onion")?;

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

        assert_eq!(alice_restored.local_device.endpoint_handle, original_alice_onion);
        assert_ne!(alice_restored.local_device_id(), original_alice_dev_id);
        let restored_seq = alice_restored.local_cert_sequence();
        assert!(restored_seq > 1);
        assert_eq!(alice_restored.get_conversation_trust_state(&conv_id)?, "verified");
        assert_eq!(alice_restored.storage().list_messages(&conv_id)?.len(), 1);

        verify_silent_reconnect_and_messaging(&alice_restored, &bob, &conv_id, &code_a, restored_seq)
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
        assert!(bob
            .storage()
            .list_messages(conv_id)?
            .iter()
            .any(|m| m.delivery_status == "system_notice"));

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
        assert!(bob
            .storage()
            .list_messages(conv_id)?
            .iter()
            .any(|m| m.body_text == "Nach Restore wieder da!"));

        let _m3 = bob.queue_text_message(conv_id, "Willkommen zurück, Alice!")?;
        for item in bob.storage().list_due_outbound(i64::MAX)? {
            let sealed = bob.seal_outbound_item_payload(&item)?;
            assert!(matches!(
                alice_restored.process_incoming_wire_frame(&sealed)?,
                InboundAction::MessageReceived { .. }
            ));
        }
        assert!(alice_restored
            .storage()
            .list_messages(conv_id)?
            .iter()
            .any(|m| m.body_text == "Willkommen zurück, Alice!"));
        Ok(())
    }

    #[test]
    fn fork_policy_pauses_messages_on_membership_change_and_allows_explicit_resend() -> Result<()> {
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let ep_a =
            EndpointHandle::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab.onion")?;
        let ep_b =
            EndpointHandle::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac.onion")?;

        let ks_a = Argon2idMasterPasswordProvider::new(
            SecretString::from("alice-pass-123".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let ks_b = Argon2idMasterPasswordProvider::new(
            SecretString::from("bob-pass-12345".to_owned()),
            Argon2Params::fast_for_tests(),
        );
        let alice = SubrosaEngine::open_or_initialize(
            &dir_a.path().join("subrosa.db"),
            &dir_a.path().join("keystore.salt"),
            &ks_a,
            "Alice",
            "Mac-A",
            &ep_a,
        )?;
        let bob = SubrosaEngine::open_or_initialize(
            &dir_b.path().join("subrosa.db"),
            &dir_b.path().join("keystore.salt"),
            &ks_b,
            "Bob",
            "Mac-B",
            &ep_b,
        )?;

        let (b_acc, b_dev, b_kp, _) = alice.import_contact_bundle(&bob.export_contact_bundle()?)?;
        let conv_id = alice.create_conversation("direct", None, &[(&b_acc, &b_dev, &b_kp)])?;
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
        let ep =
            EndpointHandle::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaae.onion")?;
        let ks = Argon2idMasterPasswordProvider::new(
            SecretString::from("legacy-pass-123".to_owned()),
            Argon2Params::fast_for_tests(),
        );

        {
            let engine = SubrosaEngine::open_or_initialize(
                &db_path, &salt_path, &ks, "LegacyUser", "MacBook", &ep,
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
            &db_path, &salt_path, &ks, "LegacyUser", "MacBook", &ep,
        )?;
        assert!(upgraded.unwrap_onion_seed()?.is_none());

        let invite = upgraded.create_one_time_invite(&ep, 3600)?;
        assert!(invite.starts_with("subrosa://invite/"));

        let backup = upgraded.build_backup_payload(false)?;
        assert_eq!(backup.display_name, "LegacyUser");
        assert_ne!(backup.onion_identity_seed_b64, "");
        Ok(())
    }

    fn init_test_engine(
        dir: &std::path::Path,
        name: &str,
        last_char: char,
    ) -> Result<(SubrosaEngine, EndpointHandle)> {
        let ep_str = format!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa{last_char}.onion");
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

    fn deliver_due_frames(sender: &SubrosaEngine, peers: &[&SubrosaEngine]) -> Result<usize> {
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
            sender.storage().update_outbound_state(
                &item.queue_id,
                "acked",
                1,
                now,
                None,
                now,
            )?;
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
            alice
                .storage()
                .list_contact_devices_for_account(&bob_acc)?,
            Vec::new()
        );
        let provider = SubrosaMlsProvider::new(alice.storage().connection())?;
        assert!(MlsService::load_group(&provider, &conv.mls_group_id).is_err());

        // Subsequent inbound application frame from Bob must be cleanly rejected.
        let _ = bob.queue_text_message(&conv_id, "Nach Löschung")?;
        let bob_due = bob.storage().list_due_outbound(i64::MAX)?;
        assert_eq!(bob_due.len(), 1);
        let bob_sealed = bob.seal_outbound_item_payload(&bob_due[0])?;
        assert!(
            alice
                .process_incoming_wire_frame(&bob_sealed)
                .is_err()
        );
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

        let inv_b = bob.create_one_time_invite(&ep_b, 3600)?;
        let inv_c = carol.create_one_time_invite(&ep_c, 3600)?;

        let (conv_id, count) = alice.create_group_from_invites("Projektkreis", &[inv_b, inv_c])?;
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
        let inv_d = dave.create_one_time_invite(&ep_d, 3600)?;
        let _ = alice.add_member_to_group_by_invite(&conv_id, &inv_d)?;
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
        let pre_rot_frame = alice.seal_outbound_item_payload(&alice.storage().list_due_outbound(i64::MAX)?[0])?;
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

        let (compact_token, _full_v1) = bob.create_compact_one_time_invite(&ep_b, 3600)?;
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
            alice.accept_invite_or_bundle_and_start_chat(&resolved_full, None)?;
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
        let ep_a =
            EndpointHandle::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2.onion")?;
        let ep_b =
            EndpointHandle::parse("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2.onion")?;
        let ep_c =
            EndpointHandle::parse("ccccccccccccccccccccccccccccccccccccccccccccccccccccccc2.onion")?;
        let ep_inv =
            EndpointHandle::parse("ddddddddddddddddddddddddddddddddddddddddddddddddddddddd2.onion")?;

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

        let (_, inv_b) = bob.create_compact_one_time_invite(&ep_inv, 3600)?;
        let (conv_id, _, _) = alice.accept_invite_or_bundle_and_start_chat(&inv_b, None)?;
        let welcome_1on1 = alice.storage().list_due_outbound(i64::MAX)?[0]
            .padded_payload
            .clone();
        assert_eq!(welcome_1on1.len() % crate::crypto::FRAME_BLOCK_SIZE, 0);
        // 1:1 InviteAccept carries multiple DeviceCert v2s + MLS Welcome (scales with member certs, >= 64 KB).
        assert!(
            welcome_1on1.len() >= 65_536,
            "unexpected 1:1 welcome size {}",
            welcome_1on1.len()
        );
        let _ = bob.handle_incoming_invite_exchange(&welcome_1on1)?;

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
            matches!(text_short_sealed.len(), 32_768 | 36_864 | 40_960),
            "short text outside 32-40 KB bucket: {}",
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
            matches!(receipt_sealed.len(), 32_768 | 36_864 | 40_960),
            "read receipt outside 32-40 KB bucket: {}",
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
            matches!(text_max_sealed.len(), 32_768 | 36_864 | 40_960),
            "16 KB max text outside 32-40 KB bucket: {}",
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
            matches!(tku_sealed.len(), 32_768 | 36_864 | 40_960),
            "TransportKeyUpdate outside 32-40 KB bucket: {}",
            tku_sealed.len()
        );

        // 2. MLS Remove Commit (no member_certs) shares {32 KB, 36 KB, 40 KB}, whereas
        //    membership-Add Commit (carries newcomer DeviceCert v2) & 3-party Welcome scale cleanly.
        let (_, inv_b2) = bob.create_compact_one_time_invite(&ep_inv, 3600)?;
        let (_, inv_c) = carol.create_compact_one_time_invite(&ep_inv, 3600)?;
        let (grp_id, _) = alice.create_group_from_invites("Testgruppe", &[inv_b2, inv_c])?;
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
            grp_welcome.padded_payload.len() >= 65_536,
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
        let (_, inv_d) = dave.create_compact_one_time_invite(&ep_inv, 3600)?;
        let _ = alice.add_member_to_group_by_invite(&grp_id, &inv_d)?;
        let add_items = alice.storage().list_due_outbound(i64::MAX)?;
        let commit_item = add_items
            .iter()
            .find(|i| i.conversation_id == grp_id && i.envelope_kind == "commit")
            .ok_or(SubrosaError::Queue("missing add commit"))?;
        let commit_sealed = alice.seal_outbound_item_payload(commit_item)?;
        // 4-party Add Commit with UpdatePath + newcomer DeviceCert v2 -> {64, 68, 72} KB.
        assert!(
            matches!(commit_sealed.len(), 65_536 | 69_632 | 73_728),
            "unexpected 4-party Add Commit size: {}",
            commit_sealed.len()
        );

        // Remove Commit on the 4-party group (carries UpdatePath, zero member_certs)
        // MUST fit in the exact same {32 KB, 36 KB, 40 KB} ongoing-traffic bucket!
        let grp = alice
            .storage()
            .get_conversation(&grp_id)?
            .ok_or(SubrosaError::Storage("missing grp".into()))?;
        let provider = SubrosaMlsProvider::new(alice.storage().connection())?;
        let mut mls_group = MlsService::load_group(&provider, &grp.mls_group_id)?;
        let signer = alice.load_own_mls_signer(&provider, &mls_group)?;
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
        let remove_json = serde_json::to_vec(&remove_env)
            .map_err(|_| SubrosaError::Serialization("remove commit encode"))?;
        let remove_sealed = seal_pq_envelope(bob.pq_keys().public_key(), &remove_json)?;
        assert!(
            matches!(remove_sealed.len(), 32_768 | 36_864 | 40_960),
            "4-party Remove Commit (json={}B) outside 32-40 KB bucket: {}",
            remove_json.len(),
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
        let backup_bytes =
            alice.export_backup_bytes(&backup_pw, true, crate::backup::BackupKdfParams::fast_for_tests())?;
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
        let stale_bytes = serde_json::to_vec(&stale_env)
            .map_err(|_| SubrosaError::Serialization("stale cert env"))?;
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
    fn offline_queued_message_seals_jit_to_rotated_peer_key_without_persisted_grace_key() -> Result<()> {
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
        assert!(alice.maintain_outer_transport_keys(
            &ks_a,
            t0 + OUTER_KEY_ROTATION_INTERVAL_SECS + 1
        )?);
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
}
