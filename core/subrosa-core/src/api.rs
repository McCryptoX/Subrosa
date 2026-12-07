//! Thin, FFI-safe session boundary for `flutter_rust_bridge` (zero crypto/protocol logic in Dart).

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::Duration,
};

use secrecy::{ExposeSecret, SecretString};
use tokio::{
    sync::{Mutex, Notify, RwLock, mpsc, watch},
    task::JoinHandle,
};
use tracing::{info, warn};

use crate::{
    backup::{BackupKdfParams, seal_backup_container},
    crypto::compute_verification_code,
    engine::{PENDING_ENDPOINT_PLACEHOLDER, SubrosaEngine},
    error::{Result, SubrosaError},
    identity::{OneTimeInviteToken, compute_verification_emojis},
    keystore::{Argon2Params, Argon2idMasterPasswordProvider, KeyStoreProvider},
    profile_slots,
    queue::{
        OutboundAttemptResult, PreparedTarget, finalize_outbound_batch, prepare_due_outbound_batch,
    },
    storage::{ConversationRecord, MessageRecord, current_unix_ts},
    transport::{
        ConnectionTelemetryState, EndpointHandle, InviteFrameVerdict, InviteStreamExchange,
        InviteStreamReply, NetworkConfig, ProxyConfig, ReachabilityState, SharedTelemetry,
        FallbackPolicy, SubrosaTransport, TransportMode, build_proxy_protocol,
        default_lyrebird_path, next_fallback_mode, parse_bridge_line,
    },
};

const MAX_OUTBOUND_BATCH: i64 = 16;
const MAX_FLUSH_PASSES: usize = 4;
const PARALLEL_SENDS: usize = 4;
const OUTBOUND_TICK_SECS: u64 = 5;
const FALLBACK_POLL: Duration = Duration::from_secs(10);
const FALLBACK_GRACE_DIRECT: Duration = Duration::from_secs(90);
const FALLBACK_GRACE_BRIDGE: Duration = Duration::from_secs(180);
const TRANSPORT_START_TIMEOUT: Duration = Duration::from_secs(90);
const INVITE_SERVICE_GENERATION: u64 = 1;

/// UI-safe summary of local profile lock state, identity metadata, and network health.
///
/// Never exposes private keys, passwords, or raw endpoint addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ProfileStatusDto {
    /// Whether the encrypted profile is currently unlocked in memory.
    pub unlocked: bool,
    /// Whether a profile (or the legacy single database) exists in the data directory.
    pub profile_exists: bool,
    /// Human-readable display name.
    pub display_name: Option<String>,
    /// Human-readable device label.
    pub device_label: Option<String>,
    /// Local device ID.
    pub device_id: Option<String>,
    /// Local account ID.
    pub account_id: Option<String>,
    /// Network state (`offline`, `connecting`, `online`, `error`).
    pub network_state: String,
    /// Reachability state (`offline`, `bootstrapping`, `published`, `degraded_retry`).
    pub reachability_state: String,
    /// Sanitized diagnostic error if `network_state == "error"`.
    pub network_error: Option<String>,
    /// Whether a live overlay receiving address has been established.
    pub endpoint_ready: bool,
    /// Number of outbound frames queued or waiting for retry.
    pub pending_outbound: u32,
    /// Whether E2EE read receipts (`Gesehen`) are sent and displayed (Signal/Threema symmetry).
    pub read_receipts_enabled: bool,
    /// Whether the profile locks itself when the screen locks or the device sleeps.
    pub lock_on_system_lock: bool,
    /// Number of unseen incoming non-system messages across all conversations.
    pub unread_messages: u32,
}

/// UI-safe summary of a conversation group (1:1 or multi-party).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationDto {
    /// Unique conversation ID.
    pub conversation_id: String,
    /// UI presentation hint (`direct` or `group`).
    pub ui_kind: String,
    /// Display title (`COALESCE(local_alias, display_name)` for 1:1 or explicit group title).
    pub title: Option<String>,
    /// Current MLS epoch number.
    pub current_epoch: u64,
    /// Group health state (`active`, `fork_detected`, `recovering`, `archived`).
    pub state: String,
    /// Contact verification trust state (`unverified`, `verified`, `blocked`).
    pub trust_state: String,
    /// Number of distinct active accounts participating in this conversation (including self).
    pub member_count: u32,
    /// Out-of-band 30-digit safety number if a peer account is present.
    pub safety_code: Option<String>,
    /// Out-of-band 4-emoji fingerprint derived from pinned root keys.
    pub safety_emojis: Option<String>,
}

/// UI-safe text message DTO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageDto {
    /// Unique message ID.
    pub message_id: String,
    /// Parent conversation ID.
    pub conversation_id: String,
    /// Sender account ID.
    pub sender_account_id: String,
    /// Sender device ID.
    pub sender_device_id: String,
    /// Resolved E2EE sender display name (`local_alias` override if set, or E2EE pseudonym).
    pub sender_display_name: Option<String>,
    /// `true` if sent by this local device.
    pub is_outgoing: bool,
    /// Plaintext body.
    pub body_text: String,
    /// Delivery state (`queued`, `sent`, `delivered`, `failed`, `paused_membership_changed`, `system_notice`).
    pub delivery_status: String,
    /// Local queue detail for outgoing messages.
    pub delivery_detail: Option<String>,
    /// Sender creation timestamp (Unix seconds).
    pub created_at: i64,
    /// Unix timestamp when delivery ACK was confirmed (`None` while queued/failed).
    pub delivered_at: Option<i64>,
    /// Unix timestamp when peer read receipt confirmed viewing (`None` if unread or receipts disabled).
    pub read_at: Option<i64>,
}

/// Local invitation metadata. The token and remote endpoint are excluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitationStatusDto {
    /// Local invitation ID.
    pub invite_id: String,
    /// Expiration as Unix seconds.
    pub expires_at: i64,
    /// Local state (active, used, expired or revoked).
    pub state: String,
}

/// Newly issued compact invitation, returned only at creation time.
#[derive(Clone, PartialEq, Eq)]
pub struct CreatedInvitationDto {
    /// Shareable invitation token.
    pub token: String,
    /// Local invitation ID.
    pub invite_id: String,
    /// Expiration as Unix seconds.
    pub expires_at: i64,
}

impl std::fmt::Debug for CreatedInvitationDto {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreatedInvitationDto")
            .field("invite_id", &self.invite_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Result returned when creating a 3+ person serverless group chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupCreatedDto {
    /// Created conversation ID.
    pub conversation_id: String,
    /// Group display title.
    pub title: String,
    /// Initial active account count (creator + invitees).
    pub member_count: u32,
}

/// UI-safe member entry for a conversation's participant list & per-member verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMemberDto {
    /// Member account identifier.
    pub account_id: String,
    /// Resolved display name (`local_alias` or E2EE display name).
    pub display_name: String,
    /// `true` when representing the local account.
    pub is_self: bool,
    /// Verification state (`verified`, `unverified`, `blocked`).
    pub trust_state: String,
    /// Symmetric 30-digit safety number with this peer (`None` for self).
    pub safety_code: Option<String>,
    /// Symmetric 4-emoji verification fingerprint with this peer (`None` for self).
    pub safety_emojis: Option<String>,
}

/// Result returned when importing a peer's invitation and starting a chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactAddedDto {
    /// Created conversation ID.
    pub conversation_id: String,
    /// Imported contact display name.
    pub contact_name: String,
    /// Symmetric 30-digit out-of-band safety number.
    pub safety_code: String,
}

/// Summary of an explicit outbound queue sync pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStatsDto {
    /// Items attempted.
    pub attempted: u32,
    /// Items acknowledged by recipients.
    pub delivered: u32,
    /// Items scheduled for retry.
    pub retried: u32,
    /// Items permanently failed.
    pub failed_permanent: u32,
}

/// UI-safe network & proxy settings DTO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkSettingsDto {
    /// Transport mode (`direct`, `bridge_webtunnel`, `bridge_obfs4`, `bridge_snowflake`).
    pub transport_mode: String,
    /// Bridge lines.
    pub bridge_lines: Vec<String>,
    /// Optional pluggable transport executable path.
    pub pt_binary_path: Option<String>,
    /// Whether HTTP CONNECT proxy is enabled.
    pub proxy_enabled: bool,
    /// Proxy host.
    pub proxy_host: Option<String>,
    /// Proxy port.
    pub proxy_port: Option<u16>,
    /// Optional Basic auth username.
    pub proxy_username: Option<String>,
    /// Whether a proxy password is already stored in `SQLCipher`.
    pub has_proxy_password: bool,
    /// Verhalten bei blockiertem Tor (`off`, `ask`, `auto`).
    pub fallback_policy: String,
}

/// Single live status or traffic event for the connection monitor console.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionEventDto {
    /// Unix timestamp in seconds.
    pub timestamp_unix: i64,
    /// Event category (`info`, `phase`, `tx`, `rx`, `warn`, `error`).
    pub kind: String,
    /// Neutral human-readable German event description.
    pub message: String,
}

/// UI-safe live telemetry snapshot of the active overlay connection and multi-hop routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionTelemetryDto {
    /// Connection state (`offline`, `connecting`, `online`, `error`).
    pub network_state: String,
    /// Bootstrap progress percentage (`0..=100`).
    pub bootstrap_percent: u8,
    /// Neutral German phase description.
    pub bootstrap_phase: String,
    /// Main endpoint state (`offline`, `bootstrapping`, `published`, `degraded_retry`).
    pub main_endpoint_state: String,
    /// When the current main endpoint state started, in Unix seconds.
    pub main_endpoint_since_unix: Option<i64>,
    /// Sanitized description of the current main endpoint problem.
    pub main_endpoint_problem: Option<String>,
    /// Dedicated invite endpoint state (`offline`, `bootstrapping`, `published`, `degraded_retry`).
    pub invite_endpoint_state: String,
    /// Active transport mode (`direct`, `obfs4`, `webtunnel`).
    pub transport_mode: String,
    /// Angebotener Ausweich-Modus (Anzeigename), wenn Tor blockiert ist.
    pub fallback_offer: Option<String>,
    /// Whether an upstream HTTP CONNECT proxy is configured.
    pub proxy_active: bool,
    /// Unix timestamp when current session became online.
    pub connected_since_unix: Option<i64>,
    /// Unix timestamp of latest frame TX or RX.
    pub last_activity_unix: Option<i64>,
    /// Total 4-KB-aligned frames acknowledged on TX.
    pub frames_sent: u64,
    /// Total 4-KB-aligned frames accepted on RX.
    pub frames_received: u64,
    /// Total padded bytes sent.
    pub bytes_sent_padded: u64,
    /// Total padded bytes received.
    pub bytes_received_padded: u64,
    /// Latest measured end-to-end delivery duration in milliseconds.
    pub last_roundtrip_ms: Option<u32>,
    /// Number of outbound frames queued locally.
    pub pending_outbound: u32,
    /// Sanitized transport error or blockage hint, if any.
    pub last_error: Option<String>,
    /// Recent live telemetry events.
    pub events: Vec<ConnectionEventDto>,
}

#[flutter_rust_bridge::frb(ignore)]
struct UnlockedSession {
    engine: SubrosaEngine,
    keystore: Arc<dyn KeyStoreProvider>,
    data_dir: PathBuf,
    /// Profile slot this session was opened from.
    slot: usize,
}

#[flutter_rust_bridge::frb(ignore)]
struct NetworkRuntimeState {
    status: String,
    last_error: Option<String>,
    transport: Option<Arc<SubrosaTransport>>,
    telemetry: SharedTelemetry,
    invite_tx: Option<mpsc::Sender<InviteStreamExchange>>,
    bg_tasks: Vec<JoinHandle<()>>,
    generation: u64,
    /// Tatsächlich genutzter Modus (eingestellter Modus oder Ausweich-Modus).
    active_mode: Option<TransportMode>,
    /// Ausweich-Modus, der beim nächsten Start statt der direkten Verbindung genutzt wird.
    fallback_override: Option<TransportMode>,
    /// Angebotener Ausweich-Modus, der auf Bestätigung wartet.
    fallback_offer: Option<TransportMode>,
}

impl NetworkRuntimeState {
    fn offline() -> Self {
        Self {
            status: "offline".into(),
            last_error: None,
            transport: None,
            telemetry: Arc::new(RwLock::new(ConnectionTelemetryState::offline())),
            invite_tx: None,
            bg_tasks: Vec::new(),
            generation: 0,
            active_mode: None,
            fallback_override: None,
            fallback_offer: None,
        }
    }
}

#[flutter_rust_bridge::frb(ignore)]
struct GlobalSession {
    profile: Arc<Mutex<Option<UnlockedSession>>>,
    network: Arc<Mutex<NetworkRuntimeState>>,
    network_lifecycle: Mutex<()>,
    flush_lock: Arc<Mutex<()>>,
    flush_notify: Arc<Notify>,
    network_generation: watch::Sender<u64>,
}

static GLOBAL_SESSION: OnceLock<GlobalSession> = OnceLock::new();

fn session() -> &'static GlobalSession {
    GLOBAL_SESSION.get_or_init(|| GlobalSession {
        profile: Arc::new(Mutex::new(None)),
        network: Arc::new(Mutex::new(NetworkRuntimeState::offline())),
        network_lifecycle: Mutex::new(()),
        flush_lock: Arc::new(Mutex::new(())),
        flush_notify: Arc::new(Notify::new()),
        network_generation: watch::Sender::new(0),
    })
}

/// Removes on-disk onion service state. Keys live only in memory; older versions wrote them
/// in plaintext, and per-service folders would show how many identities used this device.
fn scrub_onion_state(data_dir: &Path) {
    let state = data_dir.join("net").join("state");
    for sub in ["keystore", "hss"] {
        let _ = std::fs::remove_dir_all(state.join(sub));
    }
}

/// Writes placeholders into every slot except `keep`. Returns the placeholders it wrote.
fn fill_other_slots(dir: &Path, keep: usize) -> Result<Vec<PathBuf>> {
    let mut written = Vec::new();
    for slot in (0..profile_slots::SLOT_COUNT).filter(|s| *s != keep) {
        let path = profile_slots::slot_path(dir, slot);
        profile_slots::write_placeholder(&path)?;
        written.push(path);
    }
    Ok(written)
}

/// Opens the slot this password decrypts, or sets up a fresh installation in a random slot.
fn open_or_create_slot(
    dir: &Path,
    keystore: &dyn KeyStoreProvider,
    display_name: &str,
    device_label: &str,
) -> Result<(usize, SubrosaEngine)> {
    let placeholder = EndpointHandle::parse(PENDING_ENDPOINT_PLACEHOLDER)?;
    let salt_path = profile_slots::salt_path(dir);
    if profile_slots::exists(dir) {
        profile_slots::prepare(dir)?;
        return SubrosaEngine::open_any_slot(
            &profile_slots::slot_paths(dir),
            &salt_path,
            keystore,
            &placeholder,
        );
    }
    std::fs::create_dir_all(dir)?;
    let slot = profile_slots::random_slot();
    fill_other_slots(dir, slot)?;
    let path = profile_slots::slot_path(dir, slot);
    profile_slots::clear(&path)?;
    let engine = SubrosaEngine::open_or_initialize(
        &path,
        &salt_path,
        keystore,
        display_name,
        device_label,
        &placeholder,
    )?;
    Ok((slot, engine))
}

/// Initializes `flutter_rust_bridge` runtime utilities once at process startup.
#[flutter_rust_bridge::frb(sync)]
pub fn init_bridge_runtime() {
    flutter_rust_bridge::setup_default_user_utils();
}

/// Checks whether an initialized local profile database exists under `data_dir`.
#[must_use]
#[flutter_rust_bridge::frb(sync)]
#[allow(clippy::needless_pass_by_value)]
pub fn is_profile_initialized(data_dir: String) -> bool {
    profile_slots::exists(&PathBuf::from(data_dir))
}

/// Estimates how guessable a passphrase is locally and returns a score from 0 to 4.
#[must_use]
pub fn estimate_passphrase_strength(passphrase: String) -> u8 {
    let passphrase = SecretString::from(passphrase);
    zxcvbn::zxcvbn(passphrase.expose_secret(), &[])
        .score()
        .into()
}

/// Unlocks an existing encrypted profile or initializes a brand-new profile with Argon2id.
///
/// # Errors
/// Returns a sanitized German error string if parameters are invalid or the password is wrong.
#[allow(clippy::needless_pass_by_value)]
pub async fn unlock_or_create_profile(
    data_dir: String,
    master_password: String,
    display_name: String,
    device_label: String,
    auto_connect: bool,
) -> std::result::Result<ProfileStatusDto, String> {
    unlock_with_argon2_params(
        data_dir,
        master_password,
        display_name,
        device_label,
        auto_connect,
        Argon2Params::production_default(),
    )
    .await
}

async fn unlock_with_argon2_params(
    data_dir: String,
    master_password: String,
    display_name: String,
    device_label: String,
    auto_connect: bool,
    argon2_params: Argon2Params,
) -> std::result::Result<ProfileStatusDto, String> {
    if master_password.chars().count() < 8 {
        return Err("Das Master-Passwort muss mindestens 8 Zeichen lang sein.".into());
    }
    let dir = PathBuf::from(&data_dir);
    let already_exists = profile_slots::exists(&dir);

    let clean_name = display_name.trim().to_owned();
    let clean_label = if device_label.trim().is_empty() {
        "macOS".to_owned()
    } else {
        device_label.trim().to_owned()
    };
    if !already_exists && clean_name.is_empty() {
        return Err("Bitte einen Anzeigenamen angeben.".into());
    }

    let name_for_init = if clean_name.is_empty() {
        "Subrosa".to_owned()
    } else {
        clean_name
    };

    let keystore = Arc::new(Argon2idMasterPasswordProvider::new(
        SecretString::from(master_password),
        argon2_params,
    ));
    let ks_for_unlock = Arc::clone(&keystore);
    let dir_for_unlock = dir.clone();
    let (slot, engine) = tokio::task::spawn_blocking(move || -> Result<(usize, SubrosaEngine)> {
        let (slot, eng) = open_or_create_slot(
            &dir_for_unlock,
            ks_for_unlock.as_ref(),
            &name_for_init,
            &clean_label,
        )?;
        eng.storage()
            .recover_stuck_in_flight(current_unix_ts())?;
        Ok((slot, eng))
    })
    .await
    .map_err(|_| "Interner Fehler beim Entsperren.".to_owned())?
    .map_err(sanitize_user_error)?;

    stop_network_inner().await;
    scrub_onion_state(&dir);

    {
        let mut guard = session().profile.lock().await;
        *guard = Some(UnlockedSession {
            engine,
            keystore,
            data_dir: dir,
            slot,
        });
    }

    if auto_connect {
        start_network().await
    } else {
        Ok(get_profile_status(data_dir).await)
    }
}

/// Restores an account from an encrypted `*.subrosa-backup` file into a clean `data_dir`,
/// generates fresh device & MLS keys with a higher `DeviceCert` sequence number, and queues
/// silent `Reconnect` notifications to all stored contacts.
///
/// # Errors
/// Returns a sanitized error message if the target profile already exists, passwords are invalid,
/// or backup decryption fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn restore_account_from_backup(
    data_dir: String,
    master_password: String,
    backup_file_path: String,
    backup_password: String,
    device_label: String,
    auto_connect: bool,
) -> std::result::Result<ProfileStatusDto, String> {
    if master_password.chars().count() < 8 {
        return Err("Das neue Master-Passwort muss mindestens 8 Zeichen lang sein.".into());
    }
    if backup_password.is_empty() {
        return Err("Bitte das Backup-Passwort eingeben.".into());
    }
    if is_profile_initialized(data_dir.clone()) {
        return Err(
            "Im Zielverzeichnis existiert bereits ein Profil. Bitte zuerst bereinigen oder anderen Ordner wählen."
                .into(),
        );
    }

    let dir = PathBuf::from(&data_dir);
    let slot = profile_slots::random_slot();
    let db_path = profile_slots::slot_path(&dir, slot);
    let salt_path = profile_slots::salt_path(&dir);
    let dir_for_restore = dir.clone();
    let backup_path = PathBuf::from(&backup_file_path);
    let clean_label = if device_label.trim().is_empty() {
        "macOS".to_owned()
    } else {
        device_label.trim().to_owned()
    };

    let keystore = Arc::new(Argon2idMasterPasswordProvider::new(
        SecretString::from(master_password),
        Argon2Params::production_default(),
    ));
    let ks_for_restore = Arc::clone(&keystore);
    let engine = tokio::task::spawn_blocking(move || -> Result<SubrosaEngine> {
        // Only files created by this attempt are removed on failure, so a retry starts clean
        // and nothing that existed before is ever touched.
        let mut created: Vec<PathBuf> = [
            db_path.clone(),
            salt_path.clone(),
            db_path.with_extension("db-wal"),
            db_path.with_extension("db-shm"),
            db_path.with_extension("db-journal"),
        ]
        .into_iter()
        .filter(|path| !path.exists())
        .collect();
        let restored = fill_other_slots(&dir_for_restore, slot)
            .inspect(|written| created.extend(written.iter().cloned()))
            .and_then(|_| std::fs::read(&backup_path).map_err(SubrosaError::from))
            .and_then(|backup_bytes| {
                SubrosaEngine::restore_from_backup_bytes(
                    &db_path,
                    &salt_path,
                    ks_for_restore.as_ref(),
                    &backup_bytes,
                    &SecretString::from(backup_password),
                    &clean_label,
                )
            });
        if restored.is_err() {
            for path in &created {
                let _ = std::fs::remove_file(path);
            }
        }
        restored
    })
    .await
    .map_err(|_| "Interner Fehler beim Wiederherstellen des Backups.".to_owned())?
    .map_err(sanitize_user_error)?;

    stop_network_inner().await;
    scrub_onion_state(&dir);

    {
        let mut guard = session().profile.lock().await;
        *guard = Some(UnlockedSession {
            engine,
            keystore,
            data_dir: dir,
            slot,
        });
    }

    if auto_connect {
        start_network().await
    } else {
        Ok(get_profile_status(data_dir).await)
    }
}

/// Locks the active profile, stopping networking and zeroizing in-memory key material.
///
/// # Errors
/// Never returns an error in normal operation.
pub async fn lock_profile() -> std::result::Result<(), String> {
    let _lifecycle = session().network_lifecycle.lock().await;
    stop_network_inner().await;
    let mut guard = session().profile.lock().await;
    if let Some(unlocked) = guard.take() {
        scrub_onion_state(&unlocked.data_dir);
    }
    info!("locked local profile");
    Ok(())
}

/// Sets up a second profile on this device with its own password, replacing whatever the
/// other profile slot holds. The new profile copies this profile's network settings, so it
/// connects the same way (for example over bridges). The current session stays unlocked.
///
/// # Errors
/// Returns an error if locked, the password is too short or opens this profile, or setup fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn create_second_profile(
    master_password: String,
    display_name: String,
    device_label: String,
) -> std::result::Result<(), String> {
    create_second_profile_with_params(
        master_password,
        display_name,
        device_label,
        Argon2Params::production_default(),
    )
    .await
}

async fn create_second_profile_with_params(
    master_password: String,
    display_name: String,
    device_label: String,
    argon2_params: Argon2Params,
) -> std::result::Result<(), String> {
    if master_password.chars().count() < 8 {
        return Err("Das Passwort muss mindestens 8 Zeichen lang sein.".into());
    }
    let name = display_name.trim().to_owned();
    if name.is_empty() {
        return Err("Bitte einen Anzeigenamen angeben.".into());
    }
    let label = if device_label.trim().is_empty() {
        "macOS".to_owned()
    } else {
        device_label.trim().to_owned()
    };
    let (dir, slot, settings, fallback) = {
        let guard = session().profile.lock().await;
        let unlocked = guard
            .as_ref()
            .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
        let engine = &unlocked.engine;
        (
            unlocked.data_dir.clone(),
            unlocked.slot,
            engine.storage().get_network_settings().map_err(sanitize_user_error)?,
            engine.network_fallback().map_err(sanitize_user_error)?,
        )
    };
    let keystore =
        Argon2idMasterPasswordProvider::new(SecretString::from(master_password), argon2_params);
    tokio::task::spawn_blocking(move || -> Result<()> {
        let salt_path = profile_slots::salt_path(&dir);
        if SubrosaEngine::password_opens(&profile_slots::slot_path(&dir, slot), &salt_path, &keystore)? {
            return Err(SubrosaError::Rejected(
                "Dieses Passwort gehört schon zu diesem Profil. Bitte ein anderes wählen.",
            ));
        }
        let target = profile_slots::slot_path(&dir, profile_slots::other_slot(slot));
        profile_slots::clear(&target)?;
        let placeholder = EndpointHandle::parse(PENDING_ENDPOINT_PLACEHOLDER)?;
        let created = SubrosaEngine::open_or_initialize(
            &target, &salt_path, &keystore, &name, &label, &placeholder,
        )
        .and_then(|engine| {
            if let Some(ref rec) = settings {
                engine.storage().upsert_network_settings(rec)?;
            }
            engine.set_network_fallback(fallback.0, fallback.1)
        });
        if created.is_err() {
            let _ = profile_slots::clear(&target);
            let _ = profile_slots::write_placeholder(&target);
        }
        created
    })
    .await
    .map_err(|_| "Interner Fehler beim Anlegen des Profils.".to_owned())?
    .map_err(sanitize_user_error)?;
    info!("set up second local profile");
    Ok(())
}

/// Starts or restarts the anonymous overlay network node using persisted settings.
///
/// Bootstrap runs asynchronously so the UI remains responsive while circuits build.
///
/// # Errors
/// Returns an error if the profile is locked or persisted network configuration is invalid.
pub async fn start_network() -> std::result::Result<ProfileStatusDto, String> {
    let _lifecycle = session().network_lifecycle.lock().await;
    start_network_inner(false).await
}

/// Pauses delivery on path loss and resumes the active transport on return or wake.
///
/// # Errors
/// Returns an error if the active settings or pending queue cannot be restored.
pub async fn handle_system_network_change(available: bool) -> std::result::Result<(), String> {
    let _lifecycle = session().network_lifecycle.lock().await;
    let active = {
        let mut net = session().network.lock().await;
        if net.status == "offline" {
            return Ok(());
        }
        let transport = net.transport.clone();
        if transport.is_some() {
            net.generation = net.generation.saturating_add(1);
            session().network_generation.send_replace(net.generation);
            net.status = "connecting".into();
        }
        transport.map(|transport| (transport, Arc::clone(&net.telemetry)))
    };

    if let Some((transport, telemetry)) = active {
        if available {
            // Let the canceled flush release any claims before starting the next one.
            let _flush_guard = session().flush_lock.lock().await;
            transport.wake_after_path_change();
            session().network.lock().await.status = "online".into();
            {
                let mut telemetry = telemetry.write().await;
                telemetry.bootstrap_phase = "Verbindungskern bereit".into();
                telemetry.push_event("info", "Verbindung nach Aufwachen oder Netzwechsel fortgesetzt");
            }
            if let Some(ref unlocked) = *session().profile.lock().await {
                let storage = unlocked.engine.storage();
                let now = current_unix_ts();
                storage.recover_stuck_in_flight(now).map_err(sanitize_user_error)?;
                storage.reset_pending_backoff(now).map_err(sanitize_user_error)?;
            }
            trigger_background_flush();
        } else {
            transport.pause_until_path_returns();
            let mut telemetry = telemetry.write().await;
            telemetry.bootstrap_phase = "Warte auf Netzwerkverbindung…".into();
            telemetry.push_event("info", "Lokale Netzwerkverbindung unterbrochen");
        }
    } else if available {
        start_network_inner(true).await?;
    } else {
        let history = recent_network_lifecycle_events().await;
        stop_network_inner().await;
        let mut net = session().network.lock().await;
        net.status = "connecting".into();
        let mut telemetry = net.telemetry.write().await;
        telemetry.events = history;
        telemetry.bootstrap_phase = "Warte auf Netzwerkverbindung…".into();
        telemetry.push_event("info", "Lokale Netzwerkverbindung unterbrochen");
    }
    Ok(())
}

async fn start_network_inner(recovering: bool) -> std::result::Result<ProfileStatusDto, String> {
    let pending_override = session().network.lock().await.fallback_override;
    let (net_cfg, policy, watch_fallback, onion_seed, state_dir, cache_dir, data_dir_str) = {
        let guard = session().profile.lock().await;
        let unlocked = guard
            .as_ref()
            .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
        let (cfg, policy, watch_fallback) =
            effective_network_config(&unlocked.engine, pending_override)
                .map_err(sanitize_user_error)?;
        let onion_seed = unlocked
            .engine
            .unwrap_onion_seed()
            .map_err(sanitize_user_error)?
            .map(|s| *s.expose_secret());
        let net_root = unlocked.data_dir.join("net");
        (
            cfg,
            policy,
            watch_fallback,
            onion_seed,
            net_root.join("state"),
            net_root.join("cache"),
            unlocked.data_dir.to_string_lossy().into_owned(),
        )
    };
    let active_mode = net_cfg.mode;

    let mut initial_tel = ConnectionTelemetryState::offline();
    if recovering {
        initial_tel.events = recent_network_lifecycle_events().await;
    }
    stop_network_inner().await;

    initial_tel.bootstrap_percent = 5;
    initial_tel.bootstrap_phase = "Initialisiere Overlay-Verbindung…".into();
    if recovering {
        let guard = session().profile.lock().await;
        if let Some(ref unlocked) = *guard {
            unlocked
                .engine
                .storage()
                .reset_pending_backoff(current_unix_ts())
                .map_err(sanitize_user_error)?;
        }
        initial_tel.push_event("info", "Verbindungsaufbau nach Aufwachen oder Netzwechsel");
    } else {
        initial_tel.push_event("phase", "Verbindungsaufbau gestartet");
    }
    let telemetry = Arc::new(RwLock::new(initial_tel));

    let generation = {
        let mut net = session().network.lock().await;
        net.generation = net.generation.saturating_add(1);
        session().network_generation.send_replace(net.generation);
        net.status = "connecting".into();
        net.last_error = None;
        net.telemetry = Arc::clone(&telemetry);
        net.active_mode = Some(active_mode);
        net.fallback_offer = None;
        net.generation
    };

    let watchdog = watch_fallback.then(|| {
        tokio::spawn(fallback_watchdog(
            generation,
            active_mode,
            policy,
            Arc::clone(&telemetry),
        ))
    });
    let startup_handle = tokio::spawn(bootstrap_network_task(
        generation,
        net_cfg,
        onion_seed,
        state_dir,
        cache_dir,
        telemetry,
    ));

    {
        let mut net = session().network.lock().await;
        if net.generation == generation {
            net.bg_tasks.push(startup_handle);
            net.bg_tasks.extend(watchdog);
        } else {
            startup_handle.abort();
            if let Some(task) = watchdog {
                task.abort();
            }
        }
    }

    Ok(get_profile_status(data_dir_str).await)
}

async fn recent_network_lifecycle_events()
-> std::collections::VecDeque<crate::transport::TelemetryEvent> {
    let telemetry = session().network.lock().await.telemetry.clone();
    let mut events = telemetry.read().await.events.clone();
    events.retain(|event| matches!(event.kind.as_str(), "phase" | "info" | "warn" | "error"));
    events
}

async fn start_transport_with_retry(
    generation: u64,
    net_cfg: &NetworkConfig,
    onion_seed: Option<[u8; 32]>,
    state_dir: &Path,
    cache_dir: &Path,
    incoming_tx: mpsc::Sender<InviteFrameVerdict>,
    telemetry: SharedTelemetry,
) -> Option<Result<SubrosaTransport>> {
    let connect = || async {
        tokio::time::timeout(
            TRANSPORT_START_TIMEOUT,
            SubrosaTransport::start_with_seed_verdict_telemetry(
                state_dir,
                cache_dir,
                net_cfg,
                "subrosa-node",
                onion_seed,
                incoming_tx.clone(),
                Arc::clone(&telemetry),
            ),
        )
        .await
        .map_err(|_| SubrosaError::Transport("bootstrap timed out".into()))?
    };

    match connect().await {
        Ok(transport) => Some(Ok(transport)),
        Err(first_err) => {
            warn!(error = %first_err, "overlay bootstrap failed; retrying once after pause");
            {
                let mut status = telemetry.write().await;
                status.bootstrap_percent = 5;
                status.bootstrap_phase = "Verbindungsaufbau wird wiederholt…".into();
                status.connected_since_unix = None;
                status.blocked_hint = None;
                status.push_event("warn", "Startversuch wird wiederholt…");
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
            if session().network.lock().await.generation != generation {
                return None;
            }
            Some(connect().await)
        }
    }
}

async fn bootstrap_network_task(
    generation: u64,
    net_cfg: NetworkConfig,
    onion_seed: Option<[u8; 32]>,
    state_dir: PathBuf,
    cache_dir: PathBuf,
    telemetry: SharedTelemetry,
) {
    let (incoming_tx, incoming_rx) = mpsc::channel::<InviteFrameVerdict>(128);
    let (invite_tx, invite_rx) = mpsc::channel::<InviteStreamExchange>(32);

    let Some(start_result) = start_transport_with_retry(
        generation,
        &net_cfg,
        onion_seed,
        &state_dir,
        &cache_dir,
        incoming_tx,
        Arc::clone(&telemetry),
    )
    .await
    else {
        return;
    };

    match start_result {
        Ok(transport) => {
            let endpoint = transport.local_endpoint().clone();
            let transport = Arc::new(transport);

            {
                let mut prof_guard = session().profile.lock().await;
                if let Some(ref mut unlocked) = *prof_guard
                    && let Err(e) = unlocked.engine.update_local_endpoint(&endpoint)
                {
                    warn!(error = %e, "failed persisting updated local endpoint");
                }
            }

            let mut net = session().network.lock().await;
            if net.generation != generation {
                return;
            }

            let mut bg_tasks = spawn_network_loops(&transport, incoming_rx, invite_rx);
            let invite_transport = Arc::clone(&transport);
            let invite_warmup_tx = invite_tx.clone();
            bg_tasks.push(tokio::spawn(async move {
                if invite_transport
                    .ensure_invite_exchange_endpoint(INVITE_SERVICE_GENERATION, invite_warmup_tx)
                    .await
                    .is_err()
                {
                    tracing::warn!("invite listener warm-up failed");
                }
            }));
            net.transport = Some(transport);
            net.invite_tx = Some(invite_tx);
            net.status = "online".into();
            net.last_error = None;
            net.bg_tasks = bg_tasks;
        }
        Err(err) => {
            let detail = transport_error_detail(&err);
            let user_err = sanitize_user_error(err);
            {
                let mut tel = telemetry.write().await;
                tel.blocked_hint = Some(user_err.clone());
                tel.push_event("error", user_err.clone());
                if let Some(detail) = detail {
                    tel.push_event("error", format!("Technische Details: {detail}"));
                }
            }
            let mut net = session().network.lock().await;
            if net.generation == generation {
                net.status = "error".into();
                net.last_error = Some(user_err);
                net.transport = None;
                net.invite_tx = None;
            }
        }
    }
}

fn spawn_network_loops(
    transport: &Arc<SubrosaTransport>,
    mut incoming_rx: mpsc::Receiver<InviteFrameVerdict>,
    mut invite_rx: mpsc::Receiver<InviteStreamExchange>,
) -> Vec<JoinHandle<()>> {
    let inbound_task = tokio::spawn(async move {
        while let Some((frame, verdict_tx)) = incoming_rx.recv().await {
            let (accepted, trigger_flush) = {
                let mut prof_guard = session().profile.lock().await;
                if let Some(ref mut unlocked) = *prof_guard {
                    match unlocked.engine.process_incoming_wire_frame(&frame) {
                        Ok(action) => {
                            let outbound_changed = matches!(
                                action,
                                crate::engine::InboundAction::ReconnectApplied { .. }
                                    | crate::engine::InboundAction::TransportKeyRotated { .. }
                                    | crate::engine::InboundAction::FileTransferUpdated
                                    | crate::engine::InboundAction::RelayUpdated
                            );
                            let accepted =
                                !matches!(action, crate::engine::InboundAction::ForkDetected(_));
                            (accepted, outbound_changed)
                        }
                        Err(e) => {
                            warn!(error = %e, "ignored invalid inbound frame");
                            (false, false)
                        }
                    }
                } else {
                    (false, false)
                }
            };
            let _ = verdict_tx.send(accepted);
            if trigger_flush {
                trigger_background_flush();
            }
        }
    });

    let invite_task = tokio::spawn(async move {
        while let Some((frame, verdict_tx)) = invite_rx.recv().await {
            let reply = {
                let prof_guard = session().profile.lock().await;
                if let Some(ref unlocked) = *prof_guard {
                    unlocked
                        .engine
                        .handle_incoming_invite_exchange(&frame)
                        .unwrap_or(InviteStreamReply::SilentDrop)
                } else {
                    InviteStreamReply::SilentDrop
                }
            };
            let wake = matches!(reply, InviteStreamReply::Ack);
            let _ = verdict_tx.send(reply);
            if wake {
                trigger_background_flush();
            }
        }
    });

    let transport_for_sync = Arc::clone(transport);
    let outbound_task = tokio::spawn(async move {
        let mut delay = Duration::ZERO;
        loop {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                () = session().flush_notify.notified() => {}
            }
            if let Err(e) = flush_with_transport(&transport_for_sync, false).await {
                warn!(error = %e, "periodic outbound flush failed");
            }
            delay = outbound_wait().await;
        }
    });

    vec![inbound_task, invite_task, outbound_task]
}

/// Stops the overlay network node cleanly while keeping the profile unlocked offline.
///
/// # Errors
/// Never returns an error in normal operation.
pub async fn stop_network() -> std::result::Result<ProfileStatusDto, String> {
    let _lifecycle = session().network_lifecycle.lock().await;
    stop_network_inner().await;
    let data_dir = {
        let guard = session().profile.lock().await;
        guard
            .as_ref()
            .map(|u| u.data_dir.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    Ok(get_profile_status(data_dir).await)
}

/// Eingestellte Netzwerkkonfiguration, bei blockierter Direktverbindung mit Ausweich-Modus.
/// Liefert außerdem, ob der Wächter für das Ausweichen laufen soll.
fn effective_network_config(
    engine: &SubrosaEngine,
    pending_override: Option<TransportMode>,
) -> Result<(NetworkConfig, FallbackPolicy, bool)> {
    let mut cfg = engine.load_network_config()?;
    if cfg.pt_binary_path.is_none() {
        cfg.pt_binary_path = default_lyrebird_path();
    }
    let (policy, last_working) = engine.network_fallback()?;
    // Ausweichen gibt es nur aus der direkten Verbindung heraus und nur mit Transport-Modul.
    let watch_fallback = cfg.mode == TransportMode::Direct
        && policy != FallbackPolicy::Off
        && cfg.pt_binary_path.as_ref().is_some_and(|p| p.is_file());
    if watch_fallback && let Some(mode) = pending_override.or(last_working) {
        cfg.mode = mode;
        cfg.bridge_lines = Vec::new();
    }
    validate_network_config(&cfg)?;
    Ok((cfg, policy, watch_fallback))
}

/// Anzeigename eines Transportmodus.
const fn transport_label(mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::Direct => "Direkt",
        TransportMode::BridgeSnowflake => "Snowflake",
        TransportMode::BridgeObfs4 => "obfs4",
        TransportMode::BridgeWebTunnel => "WebTunnel",
    }
}

/// Wartet, ob Tor über `mode` erreichbar wird, und wechselt sonst je nach Einstellung
/// auf den nächsten Ausweich-Modus oder bietet ihn an.
async fn fallback_watchdog(
    generation: u64,
    mode: TransportMode,
    policy: FallbackPolicy,
    telemetry: SharedTelemetry,
) {
    let grace = if mode == TransportMode::Direct {
        FALLBACK_GRACE_DIRECT
    } else {
        FALLBACK_GRACE_BRIDGE
    };
    let started = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(FALLBACK_POLL).await;
        if session().network.lock().await.generation != generation {
            return;
        }
        if telemetry.read().await.tor_ready == Some(true) {
            if mode != TransportMode::Direct {
                let guard = session().profile.lock().await;
                if let Some(ref unlocked) = *guard
                    && let Err(err) = unlocked.engine.set_network_fallback(policy, Some(mode))
                {
                    warn!(error = %err, "could not remember working fallback");
                }
            }
            return;
        }
        if started.elapsed() >= grace {
            break;
        }
    }
    let Some(next) = next_fallback_mode(mode) else {
        telemetry.write().await.push_event(
            "warn",
            "Auch über die eingebauten Brücken kommt keine Verbindung zum Tor-Netz zustande.",
        );
        return;
    };
    let label = transport_label(next);
    {
        let mut state = session().network.lock().await;
        if state.generation != generation {
            return;
        }
        if policy == FallbackPolicy::Auto {
            state.fallback_override = Some(next);
        } else {
            state.fallback_offer = Some(next);
        }
    }
    if policy == FallbackPolicy::Ask {
        telemetry.write().await.push_event(
            "warn",
            format!("Tor scheint blockiert. Im Verbindungsmonitor kannst du auf {label} wechseln."),
        );
        return;
    }
    telemetry
        .write()
        .await
        .push_event("warn", format!("Tor ist blockiert. Wechsle auf {label}."));
    // Eigener Task: Der Neustart beendet alle Hintergrund-Tasks, auch diesen Wächter.
    tokio::spawn(async move {
        let _lifecycle = session().network_lifecycle.lock().await;
        if session().network.lock().await.generation != generation {
            return;
        }
        if let Err(err) = restart_network_boxed().await {
            warn!(error = %err, "fallback restart failed");
        }
    });
}

/// Bricht die Typ-Rekursion zwischen Neustart und Wächter auf.
fn restart_network_boxed() -> std::pin::Pin<
    Box<dyn std::future::Future<Output = std::result::Result<ProfileStatusDto, String>> + Send>,
> {
    Box::pin(start_network_inner(false))
}

/// Wechselt auf den angebotenen Ausweich-Modus.
///
/// # Errors
/// Meldet, wenn kein Wechsel angeboten ist oder der Neustart scheitert.
pub async fn accept_network_fallback() -> std::result::Result<ProfileStatusDto, String> {
    let _lifecycle = session().network_lifecycle.lock().await;
    {
        let mut net = session().network.lock().await;
        let offer = net
            .fallback_offer
            .take()
            .ok_or("Es wird gerade kein Wechsel angeboten.")?;
        net.fallback_override = Some(offer);
    }
    start_network_inner(false).await
}

async fn stop_network_inner() {
    let (tasks, transport) = {
        let mut disconnected = ConnectionTelemetryState::offline();
        disconnected.push_event("info", "Verbindung getrennt");
        let mut net = session().network.lock().await;
        net.generation = net.generation.saturating_add(1);
        session().network_generation.send_replace(net.generation);
        net.status = "offline".into();
        net.last_error = None;
        net.invite_tx = None;
        net.active_mode = None;
        net.fallback_offer = None;
        net.telemetry = Arc::new(RwLock::new(disconnected));
        let tasks = std::mem::take(&mut net.bg_tasks);
        let transport = net.transport.take();
        (tasks, transport)
    };
    for task in &tasks {
        task.abort();
    }
    drop(transport);
    for task in tasks {
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
    let _flush_guard = session().flush_lock.lock().await;
    let guard = session().profile.lock().await;
    if let Some(ref unlocked) = *guard
        && let Err(e) = unlocked
            .engine
            .storage()
            .recover_stuck_in_flight(current_unix_ts())
    {
        warn!(error = %e, "failed resetting in_flight queue items on stop");
    }
}

/// Returns the current profile & network status without exposing secrets or endpoints.
#[allow(clippy::needless_pass_by_value)]
pub async fn get_profile_status(data_dir: String) -> ProfileStatusDto {
    let profile_exists = if data_dir.is_empty() {
        false
    } else {
        is_profile_initialized(data_dir)
    };
    let (network_state, network_error, transport_opt) = {
        let net = session().network.lock().await;
        (net.status.clone(), net.last_error.clone(), net.transport.clone())
    };
    let reachability_state = match transport_opt {
        Some(t) => t.reachability_state().await.as_str().to_owned(),
        None if network_state == "connecting" => "bootstrapping".to_owned(),
        None => "offline".to_owned(),
    };
    let guard = session().profile.lock().await;
    if let Some(ref unlocked) = *guard {
        let pending_outbound = unlocked.engine.count_pending_outbound().unwrap_or(0);
        let read_receipts_enabled = unlocked.engine.read_receipts_enabled().unwrap_or(true);
        let lock_on_system_lock = unlocked.engine.lock_on_system_lock().unwrap_or(false);
        let unread_messages = unlocked.engine.count_unseen_incoming().unwrap_or(0);
        ProfileStatusDto {
            unlocked: true,
            profile_exists: true,
            display_name: Some(unlocked.engine.display_name().to_owned()),
            device_label: Some(unlocked.engine.local_device_label().to_owned()),
            device_id: Some(unlocked.engine.local_device_id().to_owned()),
            account_id: Some(unlocked.engine.local_account_id().to_owned()),
            network_state,
            reachability_state,
            network_error,
            endpoint_ready: unlocked.engine.has_live_endpoint(),
            pending_outbound,
            read_receipts_enabled,
            lock_on_system_lock,
            unread_messages,
        }
    } else {
        ProfileStatusDto {
            unlocked: false,
            profile_exists,
            display_name: None,
            device_label: None,
            device_id: None,
            account_id: None,
            network_state: "offline".into(),
            reachability_state: "offline".into(),
            network_error: None,
            endpoint_ready: false,
            pending_outbound: 0,
            read_receipts_enabled: true,
            lock_on_system_lock: false,
            unread_messages: 0,
        }
    }
}

/// Returns live in-memory overlay connection telemetry without leaking addresses or secrets.
pub async fn get_connection_telemetry() -> ConnectionTelemetryDto {
    let (network_state, network_error, telemetry_handle, paused, active_mode, fallback_offer) = {
        let net = session().network.lock().await;
        (
            net.status.clone(),
            net.last_error.clone(),
            net.telemetry.clone(),
            net.transport.is_some() && net.status == "connecting",
            net.active_mode,
            net.fallback_offer,
        )
    };
    let snap = telemetry_handle.read().await.clone();

    let (transport_mode, proxy_active, pending_outbound) = {
        let guard = session().profile.lock().await;
        if let Some(ref unlocked) = *guard {
            let pending = unlocked.engine.count_pending_outbound().unwrap_or(0);
            match unlocked.engine.load_network_config() {
                Ok(cfg) => (
                    active_mode.unwrap_or(cfg.mode).as_str().to_owned(),
                    cfg.proxy.is_some(),
                    pending,
                ),
                Err(_) => ("direct".to_owned(), false, pending),
            }
        } else {
            ("direct".to_owned(), false, 0)
        }
    };

    ConnectionTelemetryDto {
        network_state,
        bootstrap_percent: if paused { 0 } else { snap.bootstrap_percent },
        bootstrap_phase: snap.bootstrap_phase,
        main_endpoint_state: endpoint_status(snap.main_endpoint_state, paused),
        main_endpoint_since_unix: snap.main_endpoint_since_unix.filter(|_| !paused),
        main_endpoint_problem: snap.main_endpoint_problem.filter(|_| !paused).map(str::to_owned),
        invite_endpoint_state: endpoint_status(snap.invite_endpoint_state, paused),
        transport_mode,
        fallback_offer: fallback_offer.map(|mode| transport_label(mode).to_owned()),
        proxy_active,
        connected_since_unix: snap.connected_since_unix,
        last_activity_unix: snap.last_activity_unix,
        frames_sent: snap.frames_sent,
        frames_received: snap.frames_received,
        bytes_sent_padded: snap.bytes_sent_padded,
        bytes_received_padded: snap.bytes_received_padded,
        last_roundtrip_ms: snap.last_roundtrip_ms,
        pending_outbound,
        last_error: network_error.or(snap.blocked_hint),
        events: snap
            .events
            .into_iter()
            .map(|e| ConnectionEventDto {
                timestamp_unix: e.timestamp_unix,
                kind: e.kind,
                message: e.message,
            })
            .collect(),
    }
}

fn endpoint_status(reachability: Option<ReachabilityState>, paused: bool) -> String {
    if paused {
        "offline".into()
    } else {
        reachability.map_or("offline", ReachabilityState::as_str).to_owned()
    }
}

/// Exports a local report limited to sanitized status, timestamps and lifecycle events.
pub async fn connection_diagnostic_report() -> String {
    let telemetry = get_connection_telemetry().await;
    let tor_ready = {
        let handle = session().network.lock().await.telemetry.clone();
        handle.read().await.tor_ready
    };
    let events: Vec<_> = telemetry.events.iter()
        .filter(|event| matches!(event.kind.as_str(), "phase" | "info" | "warn" | "error"))
        .map(|event| serde_json::json!({
            "timestamp_unix": event.timestamp_unix, "category": event.kind, "message": event.message,
        }))
        .collect();
    serde_json::json!({
        "timestamp_unix": current_unix_ts(),
        "network_state": telemetry.network_state,
        "transport_mode": telemetry.transport_mode,
        "proxy_active": telemetry.proxy_active,
        "tor_connections_working": tor_ready,
        "hint": telemetry.last_error,
        "bootstrap_percent": telemetry.bootstrap_percent,
        "bootstrap_phase": telemetry.bootstrap_phase,
        "chat_reception": telemetry.main_endpoint_state,
        "chat_reception_since_unix": telemetry.main_endpoint_since_unix,
        "chat_reception_problem": telemetry.main_endpoint_problem,
        "invite_reception": telemetry.invite_endpoint_state,
        "events": events,
    })
    .to_string()
}

/// Lists recent local invitations and their current status.
///
/// # Errors
/// Returns an error when the profile is locked or storage fails.
pub async fn list_invitations() -> std::result::Result<Vec<InvitationStatusDto>, String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    let storage = unlocked.engine.storage();
    let now = current_unix_ts();
    storage
        .prune_expired_invites(now)
        .map_err(sanitize_user_error)?;
    let records = storage
        .list_invite_statuses(now)
        .map_err(sanitize_user_error)?;
    Ok(records
        .into_iter()
        .map(|(invite_id, expires_at, state)| InvitationStatusDto {
            invite_id,
            expires_at,
            state,
        })
        .collect())
}

/// Withdraws an unused local invitation.
///
/// # Errors
/// Returns an error when the profile is locked or the invitation is no longer active.
pub async fn revoke_invitation(invite_id: String) -> std::result::Result<(), String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    if !unlocked
        .engine
        .storage()
        .revoke_invitation(&invite_id, current_unix_ts())
        .map_err(sanitize_user_error)?
    {
        return Err("Diese Einladung ist nicht mehr aktiv.".into());
    }
    Ok(())
}

/// Generates a Zero-Metadata, time-limited single-use `subrosa://inv2/...` token on a
/// dedicated rotatable invite endpoint.
///
/// # Errors
/// Returns an error if the profile is locked or the network connection is not yet ready.
pub async fn create_one_time_invite(
    ttl_hours: u32,
) -> std::result::Result<CreatedInvitationDto, String> {
    let (transport, invite_tx, generation) = {
        let net = session().network.lock().await;
        let t = net.transport.clone().ok_or_else(|| {
            "Bitte zuerst die Netzwerkverbindung starten, bis Status 'Bereit' erreicht ist."
                .to_owned()
        })?;
        let tx = net
            .invite_tx
            .clone()
            .ok_or_else(|| "Einladungsdienst ist noch nicht bereit.".to_owned())?;
        (t, tx, net.generation)
    };

    let invite_ep = transport
        .ensure_invite_exchange_endpoint(INVITE_SERVICE_GENERATION, invite_tx)
        .await
        .map_err(sanitize_user_error)?;
    if let Err(e) = transport
        .wait_until_invite_reachable(Duration::from_secs(15))
        .await
    {
        warn!(error = %e, "invite endpoint not yet published; proceeding with freshly registered handle");
    }

    let ttl_secs = i64::from(ttl_hours.clamp(1, 168)) * 3600;
    let _lifecycle = session().network_lifecycle.lock().await;
    if session().network.lock().await.generation != generation {
        return Err("Die Verbindung hat sich geändert. Bitte versuche es erneut.".into());
    }
    let mut guard = session().profile.lock().await;
    let unlocked = guard
        .as_mut()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    unlocked
        .engine
        .issue_compact_invite(&invite_ep, ttl_secs)
        .map(|(token, invite_id, expires_at)| CreatedInvitationDto {
            token,
            invite_id,
            expires_at,
        })
        .map_err(sanitize_user_error)
}

async fn resolve_invite_token_for_session(
    raw_token: &str,
) -> std::result::Result<OneTimeInviteToken, String> {
    let (compact, invite_ep, ephemeral_pq, req_frame) =
        SubrosaEngine::prepare_compact_invite_fetch(raw_token, current_unix_ts())
            .map_err(sanitize_user_error)?;
    let transport = {
        let net = session().network.lock().await;
        net.transport.clone().ok_or_else(|| {
            "Bitte verbinde dich zuerst mit dem Netzwerk, um das Schlüsselpaket dieser Einladung abzurufen."
                .to_owned()
        })?
    };
    let resp_frame = transport
        .exchange_invite_frame(&invite_ep, &req_frame)
        .await
        .map_err(|err| match err {
            // The invite listener only exists while the inviting app is online, so an
            // unreachable invite address almost always means that device is offline.
            SubrosaError::Transport(_) => INVITE_PEER_UNREACHABLE.to_owned(),
            other => sanitize_user_error(other),
        })?;
    SubrosaEngine::verify_fetched_invite_response(&compact, &ephemeral_pq, &resp_frame)
        .map_err(sanitize_user_error)
}

/// Fetches a compact single-use invitation, starts a direct chat, and triggers delivery.
///
/// # Errors
/// Returns an error if the profile is locked or the invitation token is invalid/expired.
#[allow(clippy::needless_pass_by_value)]
pub async fn add_contact_and_start_chat(
    bundle_token: String,
    title: Option<String>,
) -> std::result::Result<ContactAddedDto, String> {
    let custom_title = title
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty());

    let resolved_token = resolve_invite_token_for_session(&bundle_token).await?;

    let (conversation_id, contact_name, safety_code) = {
        let mut guard = session().profile.lock().await;
        let unlocked = guard
            .as_mut()
            .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
        unlocked
            .engine
            .accept_one_time_invite_and_start_chat(resolved_token, custom_title.as_deref())
            .map_err(sanitize_user_error)?
    };

    trigger_background_flush();
    Ok(ContactAddedDto {
        conversation_id,
        contact_name,
        safety_code,
    })
}

/// Updates the local user's display pseudonym inside `SQLCipher`.
///
/// # Errors
/// Returns an error if locked or the name is empty.
#[allow(clippy::needless_pass_by_value)]
pub async fn set_local_display_name(display_name: String) -> std::result::Result<(), String> {
    let mut guard = session().profile.lock().await;
    let unlocked = guard
        .as_mut()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    unlocked
        .engine
        .set_local_display_name(&display_name)
        .map_err(sanitize_user_error)
}

/// Sets or clears a local nickname override for the peer in a conversation.
///
/// # Errors
/// Returns an error if locked or storage fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn set_contact_local_alias(
    conversation_id: String,
    alias: Option<String>,
) -> std::result::Result<(), String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    unlocked
        .engine
        .set_contact_local_alias(&conversation_id, alias.as_deref())
        .map_err(sanitize_user_error)
}

/// Marks a contact verified or unverified after out-of-band fingerprint comparison.
///
/// # Errors
/// Returns an error if locked or storage fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn set_contact_verified(
    conversation_id: String,
    verified: bool,
) -> std::result::Result<(), String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    unlocked
        .engine
        .set_contact_verified(&conversation_id, verified)
        .map_err(sanitize_user_error)
}

/// Marks a specific remote account ID verified or unverified (used in multi-party group chats).
///
/// # Errors
/// Returns an error if locked or storage fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn set_account_verified(
    account_id: String,
    verified: bool,
) -> std::result::Result<(), String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    unlocked
        .engine
        .set_account_verified(&account_id, verified)
        .map_err(sanitize_user_error)
}

/// Creates a 3+ person serverless group chat from a title and 2+ single-use `subrosa://inv2/...` tokens.
///
/// # Errors
/// Returns an error if locked, input tokens are invalid/duplicate, or MLS setup fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn create_group_chat(
    title: String,
    invite_tokens: Vec<String>,
) -> std::result::Result<GroupCreatedDto, String> {
    let clean_title = title.trim().to_owned();
    let mut resolved_tokens = Vec::with_capacity(invite_tokens.len());
    for raw in &invite_tokens {
        resolved_tokens.push(resolve_invite_token_for_session(raw).await?);
    }
    let (conversation_id, member_count) = {
        let mut guard = session().profile.lock().await;
        let unlocked = guard
            .as_mut()
            .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
        unlocked
            .engine
            .create_group_from_invites(&clean_title, resolved_tokens)
            .map_err(sanitize_user_error)?
    };
    trigger_background_flush();
    Ok(GroupCreatedDto {
        conversation_id,
        title: clean_title,
        member_count,
    })
}

/// Adds a new member to an existing group chat using their single-use `subrosa://inv2/...` token.
///
/// # Errors
/// Returns an error if locked, the conversation is not a group, or the invite is invalid/duplicate.
#[allow(clippy::needless_pass_by_value)]
pub async fn add_group_member(
    conversation_id: String,
    invite_token: String,
) -> std::result::Result<String, String> {
    let resolved_token = resolve_invite_token_for_session(&invite_token).await?;
    let added_name = {
        let mut guard = session().profile.lock().await;
        let unlocked = guard
            .as_mut()
            .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
        unlocked
            .engine
            .add_member_to_group_by_invite(&conversation_id, resolved_token)
            .map_err(sanitize_user_error)?
    };
    trigger_background_flush();
    Ok(added_name)
}

/// Lists all active participant accounts (self + verified/unverified peers) for a conversation.
///
/// # Errors
/// Returns an error if locked or storage fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn list_conversation_members(
    conversation_id: String,
) -> std::result::Result<Vec<GroupMemberDto>, String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    build_group_member_dtos(&unlocked.engine, &conversation_id).map_err(sanitize_user_error)
}

/// Cleanly deletes a conversation, its messages, queue items, `OpenMLS` state, and optionally unreferenced contacts.
///
/// # Errors
/// Returns an error if locked or cleanup fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn delete_conversation(
    conversation_id: String,
    delete_contact: bool,
) -> std::result::Result<(), String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    unlocked
        .engine
        .delete_conversation(&conversation_id, delete_contact)
        .map_err(sanitize_user_error)
}

/// Marks unseen incoming messages in `conversation_id` as read and, if enabled, queues E2EE read receipts.
///
/// # Errors
/// Returns an error if locked or MLS encryption fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn mark_conversation_read(
    conversation_id: String,
) -> std::result::Result<u32, String> {
    let emitted = {
        let guard = session().profile.lock().await;
        let unlocked = guard
            .as_ref()
            .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
        unlocked
            .engine
            .mark_conversation_read(&conversation_id)
            .map_err(sanitize_user_error)?
    };
    if emitted > 0 {
        trigger_background_flush();
    }
    Ok(u32::try_from(emitted).unwrap_or(u32::MAX))
}

/// Enables or disables sending/displaying E2EE read receipts (Signal/Threema symmetry rule).
///
/// # Errors
/// Returns an error if locked or storage fails.
pub async fn set_read_receipts_enabled(enabled: bool) -> std::result::Result<(), String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    unlocked
        .engine
        .set_read_receipts_enabled(enabled)
        .map_err(sanitize_user_error)
}

/// Sets whether the profile locks itself when the screen locks or the device sleeps.
///
/// # Errors
/// Returns an error if locked or storage fails.
pub async fn set_lock_on_system_lock(enabled: bool) -> std::result::Result<(), String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    unlocked
        .engine
        .set_lock_on_system_lock(enabled)
        .map_err(sanitize_user_error)
}

/// Exports an encrypted, self-contained `*.subrosa-backup` file.
///
/// # Errors
/// Returns an error if the profile is locked, password is too short, or sealing/write fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn export_account_backup(
    file_path: String,
    backup_password: String,
    include_chat_archive: bool,
) -> std::result::Result<(), String> {
    if backup_password.chars().count() < 10 {
        return Err("Das Backup-Passwort muss mindestens 10 Zeichen lang sein.".into());
    }
    let payload = {
        let guard = session().profile.lock().await;
        let unlocked = guard
            .as_ref()
            .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
        unlocked
            .engine
            .build_backup_payload(include_chat_archive)
            .map_err(sanitize_user_error)?
    };

    tokio::task::spawn_blocking(move || -> Result<()> {
        let container = seal_backup_container(
            &payload,
            &SecretString::from(backup_password),
            BackupKdfParams::production_default(),
        )?;
        let out_path = PathBuf::from(file_path);
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(out_path, container)?;
        Ok(())
    })
    .await
    .map_err(|_| "Interner Fehler beim Backup-Export.".to_owned())?
    .map_err(sanitize_user_error)
}

/// Resolves a message paused by the safe fork rule (`paused_membership_changed`).
///
/// # Errors
/// Returns an error if locked, missing, or re-encryption fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn resolve_paused_message(
    message_id: String,
    resend: bool,
) -> std::result::Result<(), String> {
    {
        let guard = session().profile.lock().await;
        let unlocked = guard
            .as_ref()
            .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
        unlocked
            .engine
            .resolve_paused_message(&message_id, resend)
            .map_err(sanitize_user_error)?;
    }
    if resend {
        trigger_background_flush();
    }
    Ok(())
}

/// Lists all conversations sorted by most recent activity.
///
/// # Errors
/// Returns an error if the profile is locked or storage fails.
pub async fn list_conversations() -> std::result::Result<Vec<ConversationDto>, String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    list_conversation_dtos(&unlocked.engine).map_err(sanitize_user_error)
}

/// Status eines Dateitransfers ohne Schlüssel oder lokale Pfade.
#[derive(Debug, Clone)]
pub struct FileTransferDto {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub outgoing: bool,
    pub state: String,
    pub confirmed: u64,
}

fn transfer_id(id: &str) -> std::result::Result<uuid::Uuid, String> {
    uuid::Uuid::parse_str(id).map_err(|_| "Ungültige Übertragung.".to_owned())
}

/// Listet die Übertragungen eines Chats.
///
/// # Errors
/// Das Profil muss entsperrt sein.
pub async fn list_files(
    conversation_id: String,
) -> std::result::Result<Vec<FileTransferDto>, String> {
    let guard = session().profile.lock().await;
    guard
        .as_ref()
        .ok_or("Profil ist gesperrt.")?
        .engine
        .files_in_chat(&conversation_id)
        .map_err(sanitize_user_error)
}

/// Führt `f` mit der entsperrten Engine aus und gibt die Profilsperre danach sofort frei.
async fn with_engine<T>(
    f: impl FnOnce(&SubrosaEngine) -> Result<T>,
) -> std::result::Result<T, String> {
    let guard = session().profile.lock().await;
    f(&guard.as_ref().ok_or("Profil ist gesperrt.")?.engine).map_err(sanitize_user_error)
}

const FILE_IO_ERROR: &str = "Die Datei konnte nicht gelesen oder geschrieben werden.";

/// Erstellt einen verschlüsselten Schnappschuss der ausgewählten Datei und bietet ihn an.
///
/// Lesen und Verschlüsseln laufen etappenweise außerhalb der Profilsperre, damit
/// Nachrichten währenddessen weiterlaufen.
///
/// # Errors
/// Die Datei muss lesbar sein und das Größenlimit einhalten.
pub async fn offer_file(
    conversation_id: String,
    path: String,
    mime: String,
) -> std::result::Result<(), String> {
    use crate::engine::file_transfer::{BATCH, part_count, seal_parts};
    use sha2::{Digest, Sha512_256};

    let path = std::path::PathBuf::from(path);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Dieser Dateiname wird nicht unterstützt.")?
        .to_owned();
    let (mut file, size) = tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&path)?;
        let meta = file.metadata()?;
        if meta.is_file() {
            Ok((file, meta.len()))
        } else {
            Err(std::io::Error::other("not a regular file"))
        }
    })
    .await
    .map_err(|_| FILE_IO_ERROR)?
    .map_err(|_| FILE_IO_ERROR)?;
    let (id, key) =
        with_engine(|engine| engine.begin_file_offer(&conversation_id, &name, &mime, size))
            .await?;
    let prepared: std::result::Result<(), String> = async {
        let mut full = Sha512_256::new();
        let mut first = 0;
        while first < part_count(size) {
            let key = key.clone();
            let (back, hasher, parts) = tokio::task::spawn_blocking(move || {
                let parts = seal_parts(&mut file, &key, id, size, first, &mut full);
                (file, full, parts)
            })
            .await
            .map_err(|_| FILE_IO_ERROR)?;
            file = back;
            full = hasher;
            let parts = parts.map_err(sanitize_user_error)?;
            first += BATCH.min(part_count(size) - first);
            with_engine(|engine| engine.store_file_parts(id, &parts)).await?;
        }
        let hash = full.finalize().into();
        with_engine(|engine| engine.publish_file_offer(id, hash)).await
    }
    .await;
    if prepared.is_err() {
        let _ = with_engine(|engine| engine.discard_file_offer(id)).await;
    }
    prepared?;
    trigger_background_flush();
    Ok(())
}

/// Nimmt ein Angebot an oder lehnt es ab.
///
/// # Errors
/// Das Angebot muss noch offen sein.
pub async fn answer_file(id: String, accept: bool) -> std::result::Result<(), String> {
    let id = transfer_id(&id)?;
    with_engine(|engine| engine.answer_file(id, accept)).await?;
    trigger_background_flush();
    Ok(())
}

/// Bricht eine Übertragung ab bzw. entfernt sie samt gespeicherter Daten.
///
/// # Errors
/// Das Profil muss entsperrt sein.
pub async fn remove_file(id: String) -> std::result::Result<(), String> {
    let id = transfer_id(&id)?;
    with_engine(|engine| engine.remove_file(id)).await?;
    trigger_background_flush();
    Ok(())
}

/// Exportiert die geprüfte Datei an den vom Nutzer gewählten Zielpfad.
///
/// Die Teile werden etappenweise gelesen. Erst wenn die Prüfsumme der ganzen Datei
/// stimmt, ersetzt die temporäre Datei das Ziel.
///
/// # Errors
/// Die Übertragung muss vollständig sein und das Ziel beschreibbar.
pub async fn export_file(id: String, path: String) -> std::result::Result<(), String> {
    use crate::engine::file_transfer::{Hash, open_part, part_count};
    use sha2::{Digest, Sha512_256};
    use std::io::Write;

    let id = transfer_id(&id)?;
    let (size, key, hash) = with_engine(|engine| engine.file_export_info(id)).await?;
    let target = std::path::PathBuf::from(path);
    let dir = target.parent().ok_or(FILE_IO_ERROR)?.to_path_buf();
    let mut temp = tokio::task::spawn_blocking(move || tempfile::NamedTempFile::new_in(dir))
        .await
        .map_err(|_| FILE_IO_ERROR)?
        .map_err(|_| FILE_IO_ERROR)?;
    let mut full = Sha512_256::new();
    let mut next = 0;
    while next < part_count(size) {
        let parts = with_engine(|engine| engine.sealed_file_parts(id, next)).await?;
        if parts.is_empty() {
            return Err(FILE_IO_ERROR.into());
        }
        let key = key.clone();
        let (back, hasher, written) = tokio::task::spawn_blocking(move || {
            let mut written = 0;
            let result = parts.iter().try_for_each(|(index, sealed)| {
                if *index != next + written {
                    return Err(());
                }
                let plain = open_part(&key, id, *index, size, sealed).map_err(|_| ())?;
                full.update(&*plain);
                temp.write_all(&plain).map_err(|_| ())?;
                written += 1;
                Ok(())
            });
            (temp, full, result.map(|()| written))
        })
        .await
        .map_err(|_| FILE_IO_ERROR)?;
        temp = back;
        full = hasher;
        next += written.map_err(|()| "Die Datei ist beschädigt und wurde nicht gespeichert.")?;
    }
    if Hash::from(full.finalize()) != hash {
        return Err("Die Datei ist beschädigt und wurde nicht gespeichert.".into());
    }
    tokio::task::spawn_blocking(move || {
        temp.as_file().sync_all()?;
        temp.persist(target).map_err(|err| err.error)?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| FILE_IO_ERROR)?
    .map_err(|_| FILE_IO_ERROR.to_owned())
}

/// Löscht Nachrichten nur auf diesem Gerät.
///
/// # Errors
/// Das Profil muss entsperrt sein.
pub async fn delete_messages_locally(
    conversation_id: String,
    message_ids: Vec<String>,
) -> std::result::Result<(), String> {
    with_engine(|engine| engine.delete_messages_locally(&conversation_id, &message_ids))
        .await
        .map(|_| ())
}

/// Löscht Nachrichten bei allen Teilnehmern. Noch nicht verschickte Kopien werden
/// zurückgerufen. In Gruppen nur eigene Nachrichten.
///
/// # Errors
/// Meldet unzulässige Nachrichten oder Datenbankfehler.
pub async fn delete_messages_for_everyone(
    conversation_id: String,
    message_ids: Vec<String>,
) -> std::result::Result<(), String> {
    with_engine(|engine| engine.delete_for_everyone(&conversation_id, &message_ids, false))
        .await?;
    trigger_background_flush();
    Ok(())
}

/// Leert den Verlauf eines Chats zu zweit auf beiden Geräten, einschließlich Dateien.
///
/// # Errors
/// Nur im Chat zu zweit möglich.
pub async fn clear_chat_for_everyone(conversation_id: String) -> std::result::Result<(), String> {
    with_engine(|engine| engine.delete_for_everyone(&conversation_id, &[], true)).await?;
    trigger_background_flush();
    Ok(())
}

/// Verifizierter Direktkontakt für die Auswahl im Kreis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayContactDto {
    /// Lokale Kontokennung.
    pub account_id: String,
    /// Anzeigename.
    pub name: String,
    /// Als eigener Halter ausgewählt.
    pub holder: bool,
    /// Von der Teilnahme ausgenommen.
    pub excluded: bool,
}

/// Einstellungen des aktuell entsperrten Profils.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySettingsDto {
    /// Teilnahme am Kreis.
    pub enabled: bool,
    /// Gesamtkontingent in MiB.
    pub cache_mib: u32,
    /// Breite der täglichen Ablage-Kennung.
    pub bucket_bits: u8,
    /// Verifizierte Direktkontakte.
    pub contacts: Vec<RelayContactDto>,
}

/// Liest die Einstellungen zur Kreis-Zustellung.
///
/// # Errors
/// Das Profil muss entsperrt sein.
pub async fn get_relay_settings() -> std::result::Result<RelaySettingsDto, String> {
    let guard = session().profile.lock().await;
    guard.as_ref().ok_or("Profil ist gesperrt.")?.engine.relay_settings().map_err(sanitize_user_error)
}

/// Speichert die profilbezogene Teilnahme und Halter-Auswahl.
///
/// # Errors
/// Meldet ungültige Einstellungen oder ein gesperrtes Profil.
pub async fn save_relay_settings(
    enabled: bool, cache_mib: u32, bucket_bits: u8, holders: Vec<String>, excluded: Vec<String>,
) -> std::result::Result<(), String> {
    let guard = session().profile.lock().await;
    guard.as_ref().ok_or("Profil ist gesperrt.")?.engine
        .save_relay_settings(enabled, cache_mib, bucket_bits, &holders, &excluded)
        .map_err(sanitize_user_error)?;
    drop(guard);
    trigger_background_flush();
    Ok(())
}

/// Lists all messages inside a conversation in chronological order.
///
/// # Errors
/// Returns an error if the profile is locked or storage fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn list_messages(
    conversation_id: String,
) -> std::result::Result<Vec<MessageDto>, String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    list_message_dtos(&unlocked.engine, &conversation_id).map_err(sanitize_user_error)
}

/// Liest eine Seite im Chat, mit der jüngsten Nachricht zuerst.
///
/// # Errors
/// Das Profil muss entsperrt sein.
pub async fn list_message_page(
    conversation_id: String,
    before: Option<String>,
) -> std::result::Result<Vec<MessageDto>, String> {
    let guard = session().profile.lock().await;
    let engine = &guard.as_ref().ok_or("Profil ist gesperrt.")?.engine;
    let records = engine
        .storage()
        .message_page(&conversation_id, before.as_deref(), 51)
        .map_err(sanitize_user_error)?;
    message_dtos(engine, &conversation_id, records).map_err(sanitize_user_error)
}

/// Encrypts a pure-text message with MLS + PQ-hybrid outer envelope, queues it locally,
/// and initiates background delivery if online.
///
/// # Errors
/// Returns an error if the message is empty, the profile is locked, or encryption fails.
#[allow(clippy::needless_pass_by_value)]
pub async fn send_text_message(
    conversation_id: String,
    body_text: String,
) -> std::result::Result<MessageDto, String> {
    let trimmed = body_text.trim();
    if trimmed.is_empty() {
        return Err("Leere Nachrichten können nicht gesendet werden.".into());
    }

    let created = {
        let guard = session().profile.lock().await;
        let unlocked = guard
            .as_ref()
            .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
        let message_id = unlocked
            .engine
            .queue_text_message(&conversation_id, trimmed)
            .map_err(sanitize_user_error)?;
        let record = unlocked.engine.storage().get_message(&message_id).map_err(sanitize_user_error)?
            .ok_or("Gesendete Nachricht wurde nicht gefunden.")?;
        message_dtos(&unlocked.engine, &conversation_id, vec![record])
            .map_err(sanitize_user_error)?.pop()
            .ok_or_else(|| "Gesendete Nachricht wurde nicht gefunden.".to_owned())?
    };

    trigger_background_flush();
    Ok(created)
}

/// Reopens exhausted transport retries for an outgoing message.
///
/// # Errors
/// Returns an error when the queued message cannot be retried.
pub async fn retry_outgoing_message(message_id: String) -> std::result::Result<(), String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    if !unlocked
        .engine
        .storage()
        .retry_failed_outbound(&message_id, current_unix_ts())
        .map_err(sanitize_user_error)?
    {
        return Err("Für diese Nachricht ist kein erneuter Versand möglich.".into());
    }
    trigger_background_flush();
    Ok(())
}

/// Immediately flushes all due outbound queue entries when connected.
///
/// # Errors
/// Returns an error if the profile is locked, offline, or queue processing fails.
pub async fn sync_now() -> std::result::Result<SyncStatsDto, String> {
    let transport = {
        let net = session().network.lock().await;
        if net.status == "online" { net.transport.clone() } else { None }
    }
    .ok_or_else(|| "Keine aktive Netzwerkverbindung.".to_owned())?;

    let stats = flush_with_transport(&transport, true)
        .await
        .map_err(sanitize_user_error)?;
    Ok(SyncStatsDto {
        attempted: u32::try_from(stats.attempted).unwrap_or(u32::MAX),
        delivered: u32::try_from(stats.acked).unwrap_or(u32::MAX),
        retried: u32::try_from(stats.retried).unwrap_or(u32::MAX),
        failed_permanent: u32::try_from(stats.failed_permanent).unwrap_or(u32::MAX),
    })
}

/// Loads saved network & corporate proxy settings (excluding the secret proxy password).
///
/// # Errors
/// Returns an error if the profile is locked or persisted config is malformed.
pub async fn get_network_settings() -> std::result::Result<NetworkSettingsDto, String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;
    let cfg = unlocked
        .engine
        .load_network_config()
        .map_err(sanitize_user_error)?;
    let (fallback_policy, _) = unlocked
        .engine
        .network_fallback()
        .map_err(sanitize_user_error)?;
    let (proxy_enabled, proxy_host, proxy_port, proxy_username, has_proxy_password) =
        match cfg.proxy {
            Some(p) => (
                true,
                Some(p.host),
                Some(p.port),
                p.username,
                p.password.is_some(),
            ),
            None => (false, None, None, None, false),
        };
    Ok(NetworkSettingsDto {
        transport_mode: cfg.mode.as_str().to_owned(),
        bridge_lines: cfg.bridge_lines,
        pt_binary_path: cfg
            .pt_binary_path
            .map(|p| p.to_string_lossy().into_owned()),
        proxy_enabled,
        proxy_host,
        proxy_port,
        proxy_username,
        has_proxy_password,
        fallback_policy: fallback_policy.as_str().to_owned(),
    })
}

/// Validates and persists updated transport / bridge / proxy settings inside `SQLCipher`.
///
/// # Errors
/// Returns an error if bridge syntax or proxy fields are invalid, or if the profile is locked.
#[allow(clippy::needless_pass_by_value)]
pub async fn save_network_settings(
    dto: NetworkSettingsDto,
    proxy_password: Option<String>,
    keep_existing_password: bool,
) -> std::result::Result<(), String> {
    let guard = session().profile.lock().await;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Profil ist gesperrt.".to_owned())?;

    let existing_password = if keep_existing_password && proxy_password.is_none() {
        unlocked
            .engine
            .storage()
            .get_network_settings()
            .map_err(sanitize_user_error)?
            .and_then(|rec| rec.proxy_password)
    } else {
        proxy_password.filter(|s| !s.is_empty())
    };

    let policy = FallbackPolicy::parse(&dto.fallback_policy).map_err(sanitize_user_error)?;
    let mut cfg = network_config_from_dto(dto, existing_password).map_err(sanitize_user_error)?;
    if cfg.pt_binary_path.is_none() {
        cfg.pt_binary_path = default_lyrebird_path();
    }
    validate_network_config(&cfg).map_err(sanitize_user_error)?;
    unlocked
        .engine
        .save_network_config(&cfg)
        .map_err(sanitize_user_error)?;
    // Neue Einstellungen gelten ab jetzt; ein gemerkter Ausweich-Modus verfällt.
    unlocked
        .engine
        .set_network_fallback(policy, None)
        .map_err(sanitize_user_error)?;
    drop(guard);
    let mut net = session().network.lock().await;
    net.fallback_override = None;
    net.fallback_offer = None;
    Ok(())
}

async fn outbound_wait() -> Duration {
    let guard = session().profile.lock().await;
    let empty = guard
        .as_ref()
        .is_some_and(|s| matches!(s.engine.storage().count_pending_outbound(), Ok(0)));
    Duration::from_secs(if empty { 60 } else { OUTBOUND_TICK_SECS })
}

fn trigger_background_flush() {
    session().flush_notify.notify_one();
}

async fn flush_with_transport(
    transport: &Arc<SubrosaTransport>,
    reset_backoff: bool,
) -> Result<crate::queue::QueueBatchStats> {
    let _flush_guard = session().flush_lock.lock().await;
    let mut network_generation = session().network_generation.subscribe();
    {
        let net = session().network.lock().await;
        if net.status != "online" {
            return Ok(crate::queue::QueueBatchStats::default());
        }
        if !net.transport.as_ref().is_some_and(|active| Arc::ptr_eq(active, transport)) {
            return Err(SubrosaError::Transport("network session changed".into()));
        }
    }
    if reset_backoff {
        let guard = session().profile.lock().await;
        let unlocked = guard
            .as_ref()
            .ok_or_else(|| SubrosaError::Storage("profile is locked".into()))?;
        let now = current_unix_ts();
        unlocked.engine.storage().recover_stuck_in_flight(now)?;
        unlocked.engine.storage().reset_pending_backoff(now)?;
    }
    tokio::select! {
        biased;
        _ = network_generation.changed() => Err(SubrosaError::Transport("network session changed".into())),
        result = flush_unlocked(transport) => result,
    }
}

async fn flush_unlocked(
    transport: &Arc<SubrosaTransport>,
) -> Result<crate::queue::QueueBatchStats> {
    use futures::StreamExt;

    let mut total = crate::queue::QueueBatchStats::default();
    for pass in 0..MAX_FLUSH_PASSES {
        let now = current_unix_ts();
        let prepared = {
            let mut guard = session().profile.lock().await;
            let Some(ref mut unlocked) = *guard else {
                break;
            };
            if pass == 0
                && let Err(err) = unlocked
                    .engine
                    .maintain_outer_transport_keys(unlocked.keystore.as_ref(), now)
            {
                warn!(error = %err, "outer transport key maintenance failed");
            }
            if pass == 0 {
                if unlocked.engine.process_relay_inbox(now).is_err() {
                    warn!("relay inbox processing failed");
                }
                if unlocked.engine.maintain_relay_announcements().is_err() {
                    warn!("relay maintenance failed");
                }
            }
            unlocked
                .engine
                .storage()
                .recover_stale_in_flight(now.saturating_sub(90), now)?;
            prepare_due_outbound_batch(unlocked.engine.storage(), now, MAX_OUTBOUND_BATCH)?
        };
        if prepared.is_empty() {
            break;
        }

        // Mehrere Frames gleichzeitig: Jeder Frame wartet sonst eine volle Tor-Rundreise
        // auf seine Quittung. MLS toleriert die dadurch mögliche Umsortierung.
        let outcomes: Vec<_> = futures::stream::iter(prepared)
            .map(|item| async move {
                let outcome = match &item.target {
                    PreparedTarget::Invalid(code) => OutboundAttemptResult::Permanent(code),
                    PreparedTarget::Ready(endpoint) => {
                        match transport.send_frame(endpoint, &item.padded_payload).await {
                            Ok(()) => OutboundAttemptResult::Acked,
                            Err(SubrosaError::Padding(_) | SubrosaError::InvalidEndpoint) => {
                                OutboundAttemptResult::Permanent("invalid_frame_or_endpoint")
                            }
                            Err(_) => OutboundAttemptResult::Transient("transport_unreachable"),
                        }
                    }
                };
                (item, outcome)
            })
            .buffered(PARALLEL_SENDS)
            .collect()
            .await;

        let finish_ts = current_unix_ts();
        let pass_stats = {
            let guard = session().profile.lock().await;
            let Some(ref unlocked) = *guard else {
                break;
            };
            finalize_outbound_batch(unlocked.engine.storage(), &outcomes, finish_ts)?
        };
        total.attempted += pass_stats.attempted;
        total.acked += pass_stats.acked;
        total.retried += pass_stats.retried;
        total.failed_permanent += pass_stats.failed_permanent;
        if pass_stats.acked == 0 {
            break;
        }
    }
    Ok(total)
}

fn validate_network_config(cfg: &NetworkConfig) -> Result<()> {
    if let Some(ref proxy) = cfg.proxy {
        let _ = build_proxy_protocol(proxy)?;
    }
    if cfg.mode != TransportMode::Direct {
        if cfg.effective_bridge_lines().is_empty() {
            return Err(SubrosaError::BridgeConfig(
                "Für WebTunnel ist mindestens eine eigene Brücken-Zeile erforderlich.",
            ));
        }
        for line in &cfg.bridge_lines {
            let _ = parse_bridge_line(cfg.mode, line)?;
        }
        let Some(ref pt_path) = cfg.pt_binary_path else {
            return Err(SubrosaError::BridgeConfig(
                "Kein Transport-Modul (subrosa-pt) gefunden.",
            ));
        };
        if !pt_path.is_file() {
            return Err(SubrosaError::BridgeConfig(
                "Der angegebene Pfad zum Transport-Modul existiert nicht.",
            ));
        }
    }
    Ok(())
}

#[allow(clippy::needless_pass_by_value)]
const INVITE_PEER_UNREACHABLE: &str = "Die einladende Person ist gerade nicht erreichbar. \
Einladungen lassen sich nur einlösen, solange ihre App geöffnet und verbunden ist. \
Bitte später erneut versuchen – die Einladung bleibt bis zum Ablauf gültig.";

fn is_pluggable_transport_error(lower: &str) -> bool {
    lower.contains("pluggable transport")
        || lower.contains("pt binary")
        || lower.contains("pt launch")
        || lower.contains("pt reported")
        || lower.contains("pt violated")
}

/// Technical cause of a transport failure for the local event log and diagnostic report.
/// Onion addresses are masked; Arti already redacts relay addresses and the home directory.
fn transport_error_detail(err: &SubrosaError) -> Option<String> {
    const MAX_CHARS: usize = 400;
    let SubrosaError::Transport(detail) = err else {
        return None;
    };
    let masked = detail
        .split(' ')
        .map(|word| {
            let core = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
            if core.len() == 62 && core.get(56..).is_some_and(|tail| tail.eq_ignore_ascii_case(".onion")) {
                word.replace(core, "[onion]")
            } else {
                word.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    Some(masked.chars().take(MAX_CHARS).collect())
}

fn sanitize_transport_error(detail: &str) -> String {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("clock")
        || lower.contains("skew")
        || lower.contains("expired")
        || lower.contains("not yet valid")
    {
        "Systemzeit prüfen: Uhrzeitabweichung verhindert den Verbindungsaufbau.".into()
    } else if lower.contains("app restart required") {
        "Die geänderte Proxy-Einstellung wird erst nach einem Neustart von Subrosa wirksam. Bitte die App beenden und wieder öffnen."
            .into()
    } else if lower.contains(".lock")
        || lower.contains("locked")
        || lower.contains("has the lock")
        || lower.contains("in use")
    {
        "Netzwerk-Statusdatei ist noch belegt. Bitte Subrosa beenden und wieder öffnen."
            .into()
    } else if is_pluggable_transport_error(&lower) {
        if lower.contains("couldn't execute pt binary")
            || lower.contains("pt binary gone")
            || lower.contains("pt launch timed out")
        {
            "Das Transport-Modul für Brücken (subrosa-pt) ließ sich nicht starten. Möglicherweise blockiert es ein Virenschutz oder eine IT-Richtlinie."
                .into()
        } else if lower.contains("proxy") {
            "Das Transport-Modul für Brücken erreicht den Proxy nicht (Host, Port oder Zugangsdaten prüfen)."
                .into()
        } else {
            "Das Transport-Modul für Brücken meldet einen Fehler (Brücken-Zeilen prüfen).".into()
        }
    } else if lower.contains("proxy") || lower.contains("407") {
        "Proxy-Verbindung fehlgeschlagen (Host, Port oder Zugangsdaten prüfen).".into()
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "Zeitüberschreitung beim Verbindungsaufbau (bei blockiertem Netz ggf. Brücke aktivieren)."
            .into()
    } else if lower.contains("bootstrap")
        || lower.contains("guard")
        || lower.contains("directory")
        || lower.contains("consensus")
    {
        "Netzwerk-Bootstrap fehlgeschlagen (Internetverbindung oder Brücken-Einstellungen prüfen)."
            .into()
    } else {
        "Verbindungsaufbau über das Overlay-Netzwerk fehlgeschlagen.".into()
    }
}

fn sanitize_user_error(err: SubrosaError) -> String {
    match err {
        SubrosaError::FileTransfer(msg) | SubrosaError::Rejected(msg) => msg.to_owned(),
        SubrosaError::Crypto(msg) if msg.contains("root key mismatch") => {
            "Sicherheitswarnung: Diese Einladung gibt sich als bekannter Kontakt aus, \
             verwendet aber eine andere Identität. Der Vorgang wurde abgebrochen."
                .into()
        }
        SubrosaError::InvalidMasterPassword | SubrosaError::Keystore(_) => {
            "Entsperren fehlgeschlagen (falsches Passwort oder beschädigte Datei).".into()
        }
        SubrosaError::UnsupportedKeystoreBackend(_) => {
            "Dieses Schlüsselmodul wird auf dieser Plattform noch nicht unterstützt.".into()
        }
        SubrosaError::InvalidEndpoint => {
            "Ungültige Kontakt-Einladung (Empfangsadresse ungültig).".into()
        }
        SubrosaError::BridgeConfig(msg) | SubrosaError::ProxyConfig(msg) => {
            format!("Netzwerkkonfiguration ungültig: {msg}")
        }
        SubrosaError::Serialization(code) => match code {
            "empty_group_title" => "Bitte einen Gruppennamen eingeben.".into(),
            "group_requires_two_invites" => {
                "Für eine Gruppe sind mindestens zwei gültige Einladungs-Tokens erforderlich."
                    .into()
            }
            "duplicate_group_member" => {
                "Jedes Gruppenmitglied muss ein eindeutiges Einladungs-Token eines anderen Kontakts verwenden."
                    .into()
            }
            "self_invite" => {
                "Du kannst deine eigene Einladung nicht für dich selbst einlösen.".into()
            }
            "target_not_group" => {
                "Neue Mitglieder können nur zu Gruppen hinzugefügt werden.".into()
            }
            "invite expired" | "invite_expired" => {
                "Diese Einmal-Einladung ist abgelaufen (24-Stunden-Frist überschritten). Bitte eine neue Einladung anfordern.".into()
            }
            "invite_expired_or_consumed" => {
                "Diese Einmal-Einladung wurde bereits eingelöst, ist abgelaufen oder die Gegenstelle ist aktuell offline.".into()
            }
            "invite_pin_mismatch" | "invite_binding_mismatch" => {
                "Sicherheitswarnung: Identitäts-Prüfsumme der Gegenstelle stimmt nicht mit der Einladung überein (abgebrochen).".into()
            }
            "stale_invite_certificate" => {
                "Die Geräteidentität wurde seit dem Abruf aktualisiert. Bitte die Einladung erneut abrufen.".into()
            }
            "missing compact invite prefix" => {
                "Dieses Einladungsformat wird nicht unterstützt. Bitte eine neue QR-Einladung anfordern.".into()
            }
            _ => "Die Einladung oder Datei konnte nicht gelesen werden (bitte Format prüfen)."
                .into(),
        },
        SubrosaError::Padding(msg) if msg.contains("16 KB") => {
            "Nachricht ist zu lang (maximal 16 KB Text pro Nachricht).".into()
        }
        SubrosaError::Padding(_) | SubrosaError::Crypto(_) | SubrosaError::Mls(_) => {
            "Kryptographischer Protokollfehler.".into()
        }
        SubrosaError::Storage(_) | SubrosaError::Queue(_) => {
            "Lokaler Speicherfehler (prüfen Sie Passwort, Zielordner und Speicherplatz).".into()
        }
        SubrosaError::Transport(detail) => sanitize_transport_error(&detail),
        SubrosaError::Io(_) => "Dateisystemfehler beim Zugriff auf das Verzeichnis.".into(),
    }
}

pub(crate) fn list_conversation_dtos(engine: &SubrosaEngine) -> Result<Vec<ConversationDto>> {
    let storage = engine.storage();
    let contacts = storage.list_contacts()?;
    let local_account_id = engine.local_account_id();
    let records: Vec<ConversationRecord> = storage.list_conversations()?;
    let mut out = Vec::with_capacity(records.len());
    for rec in records {
        let peer_contact = storage
            .list_active_members(&rec.conversation_id)?
            .into_iter()
            .find(|m| m.account_id != local_account_id)
            .and_then(|m| contacts.iter().find(|c| c.account_id == m.account_id));

        let title = if let Some(contact) = peer_contact
            && rec.ui_kind == "direct"
        {
            Some(
                contact
                    .local_alias
                    .clone()
                    .unwrap_or_else(|| contact.display_name.clone()),
            )
        } else {
            rec.title.clone()
        };

        let trust_state = engine.get_conversation_trust_state(&rec.conversation_id)?;
        let member_count = engine.count_conversation_accounts(&rec.conversation_id)?;
        let safety_code = engine.compute_conversation_safety_code(&rec.conversation_id)?;
        let safety_emojis = engine.compute_conversation_safety_emojis(&rec.conversation_id)?;

        out.push(ConversationDto {
            conversation_id: rec.conversation_id,
            ui_kind: rec.ui_kind,
            title,
            current_epoch: rec.current_epoch,
            state: rec.state,
            trust_state,
            member_count,
            safety_code,
            safety_emojis,
        });
    }
    Ok(out)
}

pub(crate) fn list_message_dtos(
    engine: &SubrosaEngine,
    conversation_id: &str,
) -> Result<Vec<MessageDto>> {
    let records = engine.storage().list_messages(conversation_id)?;
    message_dtos(engine, conversation_id, records)
}

fn message_dtos(engine: &SubrosaEngine, conversation_id: &str, records: Vec<MessageRecord>) -> Result<Vec<MessageDto>> {
    let storage = engine.storage();
    let local_device_id = engine.local_device_id();
    let local_display_name = engine.display_name().to_owned();
    let receipts_enabled = engine.read_receipts_enabled().unwrap_or(true);
    let contacts = storage.list_contacts()?;
    let delivery_details = storage.outbound_delivery_details(conversation_id)?;
    Ok(records
        .into_iter()
        .map(|r| {
            let is_outgoing = r.sender_device_id == local_device_id;
            let sender_display_name = if r.delivery_status == "system_notice" {
                None
            } else if is_outgoing {
                Some(local_display_name.clone())
            } else {
                contacts
                    .iter()
                    .find(|c| c.account_id == r.sender_account_id)
                    .map(|c| {
                        c.local_alias
                            .clone()
                            .unwrap_or_else(|| c.display_name.clone())
                    })
            };
            MessageDto {
                delivery_detail: is_outgoing
                    .then(|| delivery_details.get(&r.message_id).cloned())
                    .flatten(),
                message_id: r.message_id,
                conversation_id: r.conversation_id,
                sender_account_id: r.sender_account_id,
                sender_device_id: r.sender_device_id,
                sender_display_name,
                is_outgoing,
                body_text: r.body_text,
                delivery_status: r.delivery_status,
                created_at: r.created_at,
                delivered_at: r.delivered_at,
                read_at: if receipts_enabled { r.read_at } else { None },
            }
        })
        .collect())
}

fn build_group_member_dtos(
    engine: &SubrosaEngine,
    conversation_id: &str,
) -> Result<Vec<GroupMemberDto>> {
    let storage = engine.storage();
    let local_acc = engine.local_account_id();
    let local_root = engine.local_root_pubkey();
    let contacts = storage.list_contacts()?;
    let mut seen_accounts = BTreeSet::new();
    let mut out = vec![GroupMemberDto {
        account_id: local_acc.to_owned(),
        display_name: engine.display_name().to_owned(),
        is_self: true,
        trust_state: "verified".into(),
        safety_code: None,
        safety_emojis: None,
    }];
    seen_accounts.insert(local_acc.to_owned());

    for m in storage.list_active_members(conversation_id)? {
        if !seen_accounts.insert(m.account_id.clone()) {
            continue;
        }
        if let Some(c) = contacts.iter().find(|c| c.account_id == m.account_id) {
            out.push(GroupMemberDto {
                account_id: c.account_id.clone(),
                display_name: c
                    .local_alias
                    .clone()
                    .unwrap_or_else(|| c.display_name.clone()),
                is_self: false,
                trust_state: c.trust_state.clone(),
                safety_code: Some(compute_verification_code(local_root, &c.root_signing_pubkey)),
                safety_emojis: Some(compute_verification_emojis(
                    local_root,
                    &c.root_signing_pubkey,
                )),
            });
        } else {
            out.push(GroupMemberDto {
                account_id: m.account_id.clone(),
                display_name: m.account_id,
                is_self: false,
                trust_state: "unverified".into(),
                safety_code: None,
                safety_emojis: None,
            });
        }
    }
    Ok(out)
}

pub(crate) fn network_config_from_dto(
    dto: NetworkSettingsDto,
    proxy_password: Option<String>,
) -> Result<NetworkConfig> {
    let mode = TransportMode::parse(&dto.transport_mode)?;
    let proxy = if dto.proxy_enabled {
        Some(ProxyConfig {
            scheme: "http".into(),
            host: dto.proxy_host.unwrap_or_default().trim().to_owned(),
            port: dto.proxy_port.unwrap_or(0),
            username: dto
                .proxy_username
                .map(|u| u.trim().to_owned())
                .filter(|u| !u.is_empty()),
            password: proxy_password.map(SecretString::from),
        })
    } else {
        None
    };
    let bridge_lines = dto
        .bridge_lines
        .into_iter()
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    let pt_binary_path = dto
        .pt_binary_path
        .map(|p| p.trim().to_owned())
        .filter(|p| !p.is_empty())
        .map(PathBuf::from);

    Ok(NetworkConfig {
        mode,
        bridge_lines,
        pt_binary_path,
        proxy,
    })
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn api_session_lifecycle_unlock_settings_lock_and_wrong_password()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let dir_str = dir.path().to_string_lossy().into_owned();
        assert!(!is_profile_initialized(dir_str.clone()));

        let status = unlock_with_argon2_params(
            dir_str.clone(),
            "CorrectHorseBatteryStaple!".into(),
            "Alice".into(),
            "TestMac".into(),
            false,
            Argon2Params::fast_for_tests(),
        )
        .await?;
        assert!(status.unlocked);
        assert!(status.profile_exists);
        assert_eq!(status.display_name.as_deref(), Some("Alice"));
        assert!(status.endpoint_ready);
        assert!(is_profile_initialized(dir_str.clone()));

        save_network_settings(
            NetworkSettingsDto {
                transport_mode: "direct".into(),
                bridge_lines: Vec::new(),
                pt_binary_path: None,
                proxy_enabled: true,
                proxy_host: Some("127.0.0.1".into()),
                proxy_port: Some(8080),
                proxy_username: Some("corp".into()),
                has_proxy_password: false,
                fallback_policy: "auto".into(),
            },
            Some("proxy-pass".into()),
            false,
        )
        .await?;

        let loaded = get_network_settings().await?;
        assert!(loaded.proxy_enabled);
        assert_eq!(loaded.proxy_host.as_deref(), Some("127.0.0.1"));
        assert_eq!(loaded.proxy_port, Some(8080));
        assert!(loaded.has_proxy_password);
        assert_eq!(loaded.fallback_policy, "auto");

        handle_system_network_change(false).await?;
        handle_system_network_change(true).await?;
        assert_eq!(get_connection_telemetry().await.network_state, "offline");
        // A path loss keeps a session eligible for recovery until the user disconnects it.
        session().network.lock().await.status = "connecting".into();
        handle_system_network_change(false).await?;
        let telemetry = get_connection_telemetry().await;
        assert_eq!(telemetry.network_state, "connecting");
        assert_eq!(telemetry.bootstrap_phase, "Warte auf Netzwerkverbindung…");
        let report = connection_diagnostic_report().await;
        assert!(report.contains("Lokale Netzwerkverbindung unterbrochen"));
        assert!(!report.contains("127.0.0.1"));
        assert!(!report.contains("proxy-pass"));
        assert!(report.contains("\"proxy_active\":true"));
        assert!(report.contains("\"transport_mode\":\"direct\""));
        stop_network().await?;

        // One-time invite requires an active transport connection.
        assert!(create_one_time_invite(24).await.is_err());

        lock_profile().await?;
        let locked_status = get_profile_status(dir_str.clone()).await;
        assert!(!locked_status.unlocked);
        assert!(locked_status.profile_exists);

        assert!(
            unlock_with_argon2_params(
                dir_str.clone(),
                "WrongPassword123".into(),
                "Alice".into(),
                "TestMac".into(),
                false,
                Argon2Params::fast_for_tests(),
            )
            .await
            .is_err()
        );

        let re_status = unlock_with_argon2_params(
            dir_str.clone(),
            "CorrectHorseBatteryStaple!".into(),
            String::new(),
            String::new(),
            false,
            Argon2Params::fast_for_tests(),
        )
        .await?;
        assert!(re_status.unlocked);

        check_second_profile(dir.path(), &dir_str, re_status.account_id).await?;
        lock_profile().await?;
        Ok(())
    }

    /// Sets up a second profile from the unlocked first one and unlocks each by its password.
    async fn check_second_profile(
        dir: &Path,
        dir_str: &str,
        first_account: Option<String>,
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        // Second profile: own password, own identity, same network settings, no trace on disk.
        let fast = Argon2Params::fast_for_tests();
        assert!(
            create_second_profile_with_params(
                "CorrectHorseBatteryStaple!".into(),
                "Doppel".into(),
                String::new(),
                fast,
            )
            .await
            .is_err()
        );
        create_second_profile_with_params(
            "PlainOldGardenNotes".into(),
            "Bea".into(),
            String::new(),
            fast,
        )
        .await?;
        lock_profile().await?;
        assert!(!dir.join("net/state/keystore").exists());
        assert!(!dir.join("subrosa.db").exists());
        assert!(profile_slots::slot_paths(dir).iter().all(|p| p.is_file()));

        let unlock = |password: &'static str| {
            unlock_with_argon2_params(
                dir_str.to_owned(),
                password.into(),
                String::new(),
                String::new(),
                false,
                fast,
            )
        };
        let second = unlock("PlainOldGardenNotes").await?;
        assert_eq!(second.display_name.as_deref(), Some("Bea"));
        assert_ne!(second.account_id, first_account);
        assert!(get_network_settings().await?.proxy_enabled);
        lock_profile().await?;
        let first = unlock("CorrectHorseBatteryStaple!").await?;
        assert_eq!(first.display_name.as_deref(), Some("Alice"));
        assert_eq!(first.account_id, first_account);
        Ok(())
    }

    #[test]
    fn legacy_profile_moves_into_a_slot_and_placeholders_stay_untouched() -> Result<()> {
        let dir = tempdir()?;
        let keystore = |pw: &str| {
            Argon2idMasterPasswordProvider::new(
                SecretString::from(pw.to_owned()),
                Argon2Params::fast_for_tests(),
            )
        };
        let endpoint = EndpointHandle::parse(PENDING_ENDPOINT_PLACEHOLDER)?;
        let legacy = SubrosaEngine::open_or_initialize(
            &dir.path().join("subrosa.db"),
            &profile_slots::salt_path(dir.path()),
            &keystore("LegacyPassword1"),
            "Alt",
            "Mac",
            &endpoint,
        )?;
        let account = legacy.local_account_id().to_owned();
        drop(legacy);

        profile_slots::prepare(dir.path())?;
        let snapshot = |d: &Path| -> Result<Vec<(PathBuf, Vec<u8>)>> {
            let mut files = Vec::new();
            for entry in std::fs::read_dir(d.join("profiles"))? {
                let path = entry?.path();
                let bytes = std::fs::read(&path)?;
                files.push((path, bytes));
            }
            files.sort();
            Ok(files)
        };
        let before = snapshot(dir.path())?;
        assert!(matches!(
            SubrosaEngine::open_any_slot(
                &profile_slots::slot_paths(dir.path()),
                &profile_slots::salt_path(dir.path()),
                &keystore("WrongPassword1"),
                &endpoint,
            ),
            Err(SubrosaError::InvalidMasterPassword)
        ));
        assert_eq!(snapshot(dir.path())?, before);

        let (_, engine) = SubrosaEngine::open_any_slot(
            &profile_slots::slot_paths(dir.path()),
            &profile_slots::salt_path(dir.path()),
            &keystore("LegacyPassword1"),
            &endpoint,
        )?;
        assert_eq!(engine.local_account_id(), account);
        Ok(())
    }

    #[test]
    fn passphrase_estimator_penalizes_patterns_even_when_long() {
        assert!(estimate_passphrase_strength("passwordpasswordpassword".into()) <= 2);
        assert!(estimate_passphrase_strength("aaaaaaaaaaaaaaaaaaaaaaaa".into()) <= 2);
        assert_eq!(
            estimate_passphrase_strength("sparkle magma oyster flannel orbit cobblestone".into()),
            4
        );
    }

    #[test]
    fn sanitize_user_error_categorizes_transport_causes_without_leaks() {
        let lock_msg = sanitize_user_error(SubrosaError::Transport(
            "state.lock is already in use".into(),
        ));
        assert!(lock_msg.contains("belegt"));

        let clock_msg = sanitize_user_error(SubrosaError::Transport(
            "certificate expired due to clock skew".into(),
        ));
        assert!(clock_msg.contains("Systemzeit"));

        let proxy_msg = sanitize_user_error(SubrosaError::Transport(
            "proxy 10.0.0.1 returned HTTP 407".into(),
        ));
        assert!(proxy_msg.contains("Proxy"));
        assert!(!proxy_msg.contains("10.0.0.1"));

        let timeout_msg = sanitize_user_error(SubrosaError::Transport(
            "stream connect timed out for aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion".into(),
        ));
        assert!(timeout_msg.contains("Zeitüberschreitung"));
        assert!(!timeout_msg.contains("aaaa"));

        let boot_msg = sanitize_user_error(SubrosaError::Transport(
            "bootstrap failed: unable to build guard circuit".into(),
        ));
        assert!(boot_msg.contains("Bootstrap"));

        let restart = sanitize_user_error(SubrosaError::Transport(
            crate::transport::RESTART_REQUIRED_PROXY.into(),
        ));
        assert!(restart.contains("Neustart"));

        let foreign_lock = sanitize_user_error(SubrosaError::Transport(
            "bootstrap failed: another instance of Arti has the lock: bridges configured".into(),
        ));
        assert!(foreign_lock.contains("beenden und wieder öffnen"));

        let pt_spawn = || {
            SubrosaError::Transport(
                "bootstrap failed: Problem with a pluggable transport: Couldn't execute PT binary at ~/subrosa-pt.exe: Access is denied. (os error 5)".into(),
            )
        };
        assert!(sanitize_user_error(pt_spawn()).contains("subrosa-pt"));
        assert!(
            transport_error_detail(&pt_spawn()).is_some_and(|d| d.contains("Access is denied"))
        );

        let pt_proxy = sanitize_user_error(SubrosaError::Transport(
            "bootstrap failed: Problem with a pluggable transport: PT binary failed to use proxy URI: 403".into(),
        ));
        assert!(pt_proxy.contains("Transport-Modul") && pt_proxy.contains("Proxy"));

        let onion = format!("{}.onion", "b".repeat(56));
        let masked = transport_error_detail(&SubrosaError::Transport(format!(
            "launch onion service failed: address ({onion}) in use"
        )));
        assert!(masked.is_some_and(|d| d.contains("([onion])") && !d.contains("bbbb")));
        assert!(transport_error_detail(&SubrosaError::Io(std::io::Error::other("x"))).is_none());

        let impostor = sanitize_user_error(SubrosaError::Crypto(
            "root key mismatch for existing contact",
        ));
        assert!(impostor.starts_with("Sicherheitswarnung"));
        assert!(!INVITE_PEER_UNREACHABLE.contains(".onion"));
    }
}
