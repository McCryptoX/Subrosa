//! Encrypted, self-contained `*.subrosa-backup` container (`Argon2id` + `HKDF-SHA512` + `AES-256-GCM`).
//!
//! Strictly excludes ephemeral MLS ratchet keys, MLS leaf private keys, and queued wire frames
//! so restoring never causes ratchet desynchronization or nonce reuse.

use std::fmt;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::Rng;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use zeroize::Zeroize;

use crate::error::{Result, SubrosaError};

const BACKUP_MAGIC: [u8; 4] = *b"SBRB";
const BACKUP_FORMAT_VERSION: u16 = 2;
const BACKUP_SALT_LEN: usize = 32;
const BACKUP_NONCE_LEN: usize = 12;
const BACKUP_HEADER_LEN: usize = 4 + 2 + 4 + 4 + 4 + BACKUP_SALT_LEN + BACKUP_NONCE_LEN; // 62 bytes
const BACKUP_HKDF_INFO: &[u8] = b"subrosa-backup-cnsa2-v2";
const MAX_ALLOWED_M_COST_KIB: u32 = 524_288; // 512 MiB cap against hostile backup files
const MAX_ALLOWED_T_COST: u32 = 16;
const MAX_ALLOWED_P_COST: u32 = 16;

/// Argon2id parameters protecting a `.subrosa-backup` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupKdfParams {
    /// Memory cost in KiB (default: 128 MiB).
    pub m_cost_kib: u32,
    /// Iterations (default: 4).
    pub t_cost: u32,
    /// Parallelism lanes (default: 4).
    pub p_cost: u32,
}

impl BackupKdfParams {
    /// Hardened production KDF parameters (128 MiB, t=4, p=4) for offline backup files.
    #[must_use]
    pub const fn production_default() -> Self {
        Self {
            m_cost_kib: 131_072,
            t_cost: 4,
            p_cost: 4,
        }
    }

    /// Fast KDF preset strictly for unit/integration tests.
    #[must_use]
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 8_192,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// Restorable device endpoint entry for a pinned contact.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupContactDevice {
    /// Device identifier.
    pub device_id: String,
    /// Ed25519 verifying key (base64url).
    pub signing_pubkey_ed25519_b64: String,
    /// X25519 transport public key (base64url).
    pub transport_pubkey_x25519_b64: String,
    /// ML-KEM-1024 encapsulation key (base64url).
    pub transport_pubkey_mlkem1024_b64: String,
    /// Last known `.onion` endpoint (redacted in `Debug`).
    pub endpoint_handle: String,
    /// Status (`active` or `revoked`).
    pub status: String,
    /// Optional serialized signed `DeviceCert` JSON bytes (base64url) for full-mesh group sharing.
    #[serde(default)]
    pub device_cert_b64: Option<String>,
}

impl fmt::Debug for BackupContactDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupContactDevice")
            .field("device_id", &self.device_id)
            .field("endpoint_handle", &"[REDACTED]")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Restorable contact record inside a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupContact {
    /// Account ID.
    pub account_id: String,
    /// E2EE display name.
    pub display_name: String,
    /// Optional local nickname override.
    pub local_alias: Option<String>,
    /// Pinned root Ed25519 verifying key (base64url).
    pub root_signing_pubkey_b64: String,
    /// Trust state (`unverified`, `verified`, `blocked`).
    pub trust_state: String,
    /// Last accepted `DeviceCert` sequence number.
    pub last_device_cert_seq: u64,
    /// Known devices for routing `Reconnect`.
    pub devices: Vec<BackupContactDevice>,
}

/// Restorable conversation directory metadata (excludes ephemeral MLS ratchets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupConversation {
    /// Conversation UUID.
    pub conversation_id: String,
    /// MLS group ID bytes (base64url).
    pub mls_group_id_b64: String,
    /// Presentation hint (`direct` or `group`).
    pub ui_kind: String,
    /// Optional conversation title.
    pub title: Option<String>,
    /// Member account IDs.
    pub member_account_ids: Vec<String>,
}

/// Optional read-only archived text message included when user opts in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupArchivedMessage {
    /// Message UUID.
    pub message_id: String,
    /// Parent conversation UUID.
    pub conversation_id: String,
    /// Sender account ID.
    pub sender_account_id: String,
    /// Sender device ID.
    pub sender_device_id: String,
    /// Text body.
    pub body_text: String,
    /// Delivery status.
    pub delivery_status: String,
    /// UNIX creation timestamp.
    pub created_at: i64,
}

/// Plaintext payload sealed inside a `.subrosa-backup` AEAD container.
#[derive(Clone, Serialize, Deserialize)]
pub struct BackupPayload {
    /// Payload schema version (`1`).
    pub format_version: u16,
    /// Export timestamp (UNIX seconds).
    pub exported_at: i64,
    /// Account UUID.
    pub account_id: String,
    /// User's chosen pseudonym.
    pub display_name: String,
    /// Ed25519 `Root-Identity-Seed` (32 bytes, base64url).
    pub root_seed_b64: String,
    /// Highest `DeviceCert` sequence issued by this root identity.
    pub root_cert_sequence: u64,
    /// Restorable v3 Onion Service Ed25519 identity seed (32 bytes, base64url).
    pub onion_identity_seed_b64: String,
    /// Pinned contacts and their device endpoints.
    pub contacts: Vec<BackupContact>,
    /// Conversations directory metadata.
    pub conversations: Vec<BackupConversation>,
    /// Optional read-only chat archive.
    pub chat_archive: Vec<BackupArchivedMessage>,
}

impl fmt::Debug for BackupPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupPayload")
            .field("format_version", &self.format_version)
            .field("account_id", &self.account_id)
            .field("contacts_len", &self.contacts.len())
            .field("conversations_len", &self.conversations.len())
            .field("chat_archive_len", &self.chat_archive.len())
            .finish_non_exhaustive()
    }
}

/// Encrypts and authenticates a [`BackupPayload`] with an explicit backup password.
///
/// # Errors
/// Returns [`SubrosaError`] if the password is empty, KDF fails, or AEAD sealing fails.
pub fn seal_backup_container(
    payload: &BackupPayload,
    backup_password: &SecretString,
    kdf: BackupKdfParams,
) -> Result<Vec<u8>> {
    if backup_password.expose_secret().is_empty() {
        return Err(SubrosaError::InvalidMasterPassword);
    }

    let mut salt = [0u8; BACKUP_SALT_LEN];
    let mut nonce_bytes = [0u8; BACKUP_NONCE_LEN];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let mut header = Vec::with_capacity(BACKUP_HEADER_LEN);
    header.extend_from_slice(&BACKUP_MAGIC);
    header.extend_from_slice(&BACKUP_FORMAT_VERSION.to_be_bytes());
    header.extend_from_slice(&kdf.m_cost_kib.to_be_bytes());
    header.extend_from_slice(&kdf.t_cost.to_be_bytes());
    header.extend_from_slice(&kdf.p_cost.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let mut aead_key = derive_backup_key(backup_password, &salt, kdf)?;
    let mut plaintext = serde_json::to_vec(payload)
        .map_err(|_| SubrosaError::Serialization("backup payload encode failed"))?;

    let cipher = Aes256Gcm::new((&aead_key).into());
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plaintext,
                aad: &header,
            },
        )
        .map_err(|_| SubrosaError::Crypto("backup container encryption failed"));

    aead_key.zeroize();
    plaintext.zeroize();
    salt.zeroize();
    nonce_bytes.zeroize();

    let mut out = header;
    out.extend_from_slice(&ciphertext?);
    Ok(out)
}

/// Decrypts, authenticates, and parses a `.subrosa-backup` container.
///
/// # Errors
/// Returns [`SubrosaError::InvalidMasterPassword`] on wrong password/tampered container, or
/// [`SubrosaError::Serialization`] on invalid container format.
pub fn open_backup_container(
    container_bytes: &[u8],
    backup_password: &SecretString,
) -> Result<BackupPayload> {
    if container_bytes.len() <= BACKUP_HEADER_LEN {
        return Err(SubrosaError::Serialization("backup file too short"));
    }
    if backup_password.expose_secret().is_empty() {
        return Err(SubrosaError::InvalidMasterPassword);
    }

    let (header, ciphertext) = container_bytes.split_at(BACKUP_HEADER_LEN);
    if header[0..4] != BACKUP_MAGIC {
        return Err(SubrosaError::Serialization("invalid backup magic bytes"));
    }
    let version = u16::from_be_bytes([header[4], header[5]]);
    if version != BACKUP_FORMAT_VERSION {
        return Err(SubrosaError::Serialization("unsupported backup version"));
    }

    let m_cost_kib = u32::from_be_bytes([header[6], header[7], header[8], header[9]]);
    let t_cost = u32::from_be_bytes([header[10], header[11], header[12], header[13]]);
    let p_cost = u32::from_be_bytes([header[14], header[15], header[16], header[17]]);
    if m_cost_kib == 0
        || m_cost_kib > MAX_ALLOWED_M_COST_KIB
        || t_cost == 0
        || t_cost > MAX_ALLOWED_T_COST
        || p_cost == 0
        || p_cost > MAX_ALLOWED_P_COST
    {
        return Err(SubrosaError::Crypto("invalid backup kdf bounds"));
    }

    let kdf = BackupKdfParams {
        m_cost_kib,
        t_cost,
        p_cost,
    };
    let salt: [u8; BACKUP_SALT_LEN] = header[18..50]
        .try_into()
        .map_err(|_| SubrosaError::Serialization("invalid backup salt"))?;
    let nonce_arr: [u8; BACKUP_NONCE_LEN] = header[50..BACKUP_HEADER_LEN]
        .try_into()
        .map_err(|_| SubrosaError::Serialization("invalid backup nonce"))?;

    let mut aead_key = derive_backup_key(backup_password, &salt, kdf)?;
    let cipher = Aes256Gcm::new((&aead_key).into());
    let decrypted = cipher.decrypt(
        &Nonce::from(nonce_arr),
        Payload {
            msg: ciphertext,
            aad: header,
        },
    );
    aead_key.zeroize();

    let mut plaintext = decrypted.map_err(|_| SubrosaError::InvalidMasterPassword)?;
    let payload_res = serde_json::from_slice::<BackupPayload>(&plaintext)
        .map_err(|_| SubrosaError::Serialization("corrupted backup payload"));
    plaintext.zeroize();

    let payload = payload_res?;
    if payload.format_version != BACKUP_FORMAT_VERSION {
        return Err(SubrosaError::Serialization("unsupported payload version"));
    }
    Ok(payload)
}

fn derive_backup_key(
    password: &SecretString,
    salt: &[u8; BACKUP_SALT_LEN],
    kdf: BackupKdfParams,
) -> Result<[u8; 32]> {
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|_| SubrosaError::Keystore("invalid backup argon2id parameters"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut ikm = [0u8; 32];
    argon2
        .hash_password_into(password.expose_secret().as_bytes(), salt, &mut ikm)
        .map_err(|_| SubrosaError::Keystore("backup key derivation failed"))?;

    let hk = Hkdf::<Sha512>::new(Some(salt), &ikm);
    ikm.zeroize();

    let mut key = [0u8; 32];
    hk.expand(BACKUP_HKDF_INFO, &mut key)
        .map_err(|_| SubrosaError::Keystore("backup hkdf expansion failed"))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload() -> BackupPayload {
        BackupPayload {
            format_version: 2,
            exported_at: 1_700_000_123,
            account_id: "acc-alice".into(),
            display_name: "Alice".into(),
            root_seed_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            root_cert_sequence: 3,
            onion_identity_seed_b64: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into(),
            contacts: vec![],
            conversations: vec![],
            chat_archive: vec![],
        }
    }

    #[test]
    fn backup_container_roundtrips_and_rejects_wrong_password_or_tamper() -> Result<()> {
        let payload = sample_payload();
        let pass = SecretString::from("very-strong-backup-passphrase".to_owned());
        let wrong = SecretString::from("wrong-backup-passphrase-123".to_owned());

        let mut sealed = seal_backup_container(&payload, &pass, BackupKdfParams::fast_for_tests())?;
        let opened = open_backup_container(&sealed, &pass)?;
        assert_eq!(opened.account_id, "acc-alice");
        assert_eq!(opened.root_cert_sequence, 3);

        // Wrong password rejected.
        assert!(matches!(
            open_backup_container(&sealed, &wrong),
            Err(SubrosaError::InvalidMasterPassword)
        ));

        // Header AAD tampering rejected.
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(matches!(
            open_backup_container(&sealed, &pass),
            Err(SubrosaError::InvalidMasterPassword)
        ));
        Ok(())
    }
}
