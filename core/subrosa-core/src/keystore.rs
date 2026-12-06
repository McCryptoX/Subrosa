//! Keystore abstraction (`KeyStoreProvider`) and Phase 1 Argon2id provider.
//!
//! Phase 1 uses an Argon2id master-password derivation (for ad-hoc macOS builds
//! without a paid Apple Developer provisioning profile). Phase 2 hardware-backed
//! providers (Apple Secure Enclave, Android `StrongBox`, Windows TPM 2.0) share
//! the same trait boundary.

use std::fmt;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::Rng;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha2::Sha512;
use zeroize::Zeroize;

use crate::error::{Result, SubrosaError};

const WRAP_NONCE_LEN: usize = 12;
const DB_KEY_INFO: &[u8] = b"subrosa-db-key-cnsa2-v2";
const WRAP_KEY_INFO: &[u8] = b"subrosa-identity-wrap-cnsa2-v2";

/// Persisted keystore backend identifier matching `local_device.keystore_backend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStoreBackend {
    /// Phase 1: Argon2id master password + HKDF key separation.
    Argon2MasterPassword,
    /// Phase 2: Apple Secure Enclave (iOS / signed macOS).
    AppleSecureEnclave,
    /// Phase 2: Android Keystore `StrongBox` / TEE.
    AndroidStrongBox,
    /// Phase 2: Windows CNG / TPM 2.0.
    WindowsTpm2,
}

impl KeyStoreBackend {
    /// Returns the database schema string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Argon2MasterPassword => "argon2_master_password",
            Self::AppleSecureEnclave => "apple_secure_enclave",
            Self::AndroidStrongBox => "android_strongbox",
            Self::WindowsTpm2 => "windows_tpm2",
        }
    }

    /// Parses a persisted database backend identifier.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Keystore`] if the identifier is unrecognized.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "argon2_master_password" => Ok(Self::Argon2MasterPassword),
            "apple_secure_enclave" => Ok(Self::AppleSecureEnclave),
            "android_strongbox" => Ok(Self::AndroidStrongBox),
            "windows_tpm2" => Ok(Self::WindowsTpm2),
            _ => Err(SubrosaError::Keystore("unknown keystore backend")),
        }
    }
}

/// Domain-separated master key material held in zeroized `SecretBox` wrappers.
pub struct MasterKeyMaterial {
    db_key: SecretBox<[u8; 32]>,
    identity_wrap_key: SecretBox<[u8; 32]>,
}

impl MasterKeyMaterial {
    /// Returns the 256-bit `SQLCipher` database key.
    #[must_use]
    pub const fn db_key(&self) -> &SecretBox<[u8; 32]> {
        &self.db_key
    }

    /// Returns the 256-bit wrapping key for local device seed sealing.
    #[must_use]
    pub const fn identity_wrap_key(&self) -> &SecretBox<[u8; 32]> {
        &self.identity_wrap_key
    }
}

impl fmt::Debug for MasterKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKeyMaterial")
            .field("db_key", &"[REDACTED]")
            .field("identity_wrap_key", &"[REDACTED]")
            .finish()
    }
}

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Parallelism lanes.
    pub p_cost: u32,
}

impl Argon2Params {
    /// OWASP-grade Argon2id defaults for production unlocking (64 MiB, 3 passes, 4 lanes).
    #[must_use]
    pub const fn production_default() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    }

    /// Lightweight parameters strictly for fast deterministic tests.
    #[must_use]
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::production_default()
    }
}

/// Cross-platform abstraction for deriving/unlocking local master keys and wrapping device seeds.
pub trait KeyStoreProvider: Send + Sync {
    /// Identifies the active keystore backend.
    fn backend(&self) -> KeyStoreBackend;

    /// Derives or unlocks the domain-separated 256-bit master keys.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if derivation or hardware unlock fails.
    fn unlock_master_keys(&self, salt: &[u8; 32]) -> Result<MasterKeyMaterial>;

    /// Encrypts a 32-byte device root seed under `identity_wrap_key` bound to `device_id`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Keystore`] if authenticated encryption fails.
    fn wrap_seed(
        &self,
        keys: &MasterKeyMaterial,
        device_id: &str,
        seed: &[u8; 32],
    ) -> Result<Vec<u8>> {
        wrap_secret_bytes(keys, device_id, seed)
    }

    /// Decrypts a wrapped 32-byte device root seed bound to `device_id`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::InvalidMasterPassword`] or [`SubrosaError::Keystore`] on mismatch.
    fn unwrap_seed(
        &self,
        keys: &MasterKeyMaterial,
        device_id: &str,
        wrapped: &[u8],
    ) -> Result<SecretBox<[u8; 32]>> {
        unwrap_secret_bytes(keys, device_id, wrapped)
    }
}

/// Encrypts a 32-byte secret seed under `identity_wrap_key` bound to `aad_context`.
///
/// # Errors
/// Returns [`SubrosaError::Keystore`] if authenticated encryption fails.
pub(crate) fn wrap_secret_bytes(
    keys: &MasterKeyMaterial,
    aad_context: &str,
    seed: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; WRAP_NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new(keys.identity_wrap_key().expose_secret().into());
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: seed.as_slice(),
                aad: aad_context.as_bytes(),
            },
        )
        .map_err(|_| SubrosaError::Keystore("seed wrapping failed"))?;

    let mut out = Vec::with_capacity(WRAP_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    nonce_bytes.zeroize();
    Ok(out)
}

/// Decrypts a wrapped 32-byte secret seed bound to `aad_context`.
///
/// # Errors
/// Returns [`SubrosaError::InvalidMasterPassword`] or [`SubrosaError::Keystore`] on mismatch.
pub(crate) fn unwrap_secret_bytes(
    keys: &MasterKeyMaterial,
    aad_context: &str,
    wrapped: &[u8],
) -> Result<SecretBox<[u8; 32]>> {
    if wrapped.len() <= WRAP_NONCE_LEN {
        return Err(SubrosaError::Keystore("wrapped seed too short"));
    }
    let (nonce_slice, ciphertext) = wrapped.split_at(WRAP_NONCE_LEN);
    let nonce_arr: [u8; WRAP_NONCE_LEN] = nonce_slice
        .try_into()
        .map_err(|_| SubrosaError::Keystore("invalid wrap nonce length"))?;
    let cipher = Aes256Gcm::new(keys.identity_wrap_key().expose_secret().into());
    let mut plaintext = cipher
        .decrypt(
            &Nonce::from(nonce_arr),
            Payload {
                msg: ciphertext,
                aad: aad_context.as_bytes(),
            },
        )
        .map_err(|_| SubrosaError::InvalidMasterPassword)?;

    let seed_arr: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| SubrosaError::Keystore("invalid unwrapped seed length"))?;
    plaintext.zeroize();
    Ok(SecretBox::new(Box::new(seed_arr)))
}

/// Phase 1 keystore backed by Argon2id + HKDF-SHA256 domain separation.
pub struct Argon2idMasterPasswordProvider {
    password: SecretString,
    params: Argon2Params,
}

impl Argon2idMasterPasswordProvider {
    /// Creates a provider from a master password and explicit Argon2id parameters.
    #[must_use]
    pub const fn new(password: SecretString, params: Argon2Params) -> Self {
        Self { password, params }
    }
}

impl fmt::Debug for Argon2idMasterPasswordProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Argon2idMasterPasswordProvider")
            .field("password", &"[REDACTED]")
            .field("params", &self.params)
            .finish()
    }
}

impl KeyStoreProvider for Argon2idMasterPasswordProvider {
    fn backend(&self) -> KeyStoreBackend {
        KeyStoreBackend::Argon2MasterPassword
    }

    fn unlock_master_keys(&self, salt: &[u8; 32]) -> Result<MasterKeyMaterial> {
        if self.password.expose_secret().is_empty() {
            return Err(SubrosaError::InvalidMasterPassword);
        }

        let params = Params::new(
            self.params.m_cost_kib,
            self.params.t_cost,
            self.params.p_cost,
            Some(32),
        )
        .map_err(|_| SubrosaError::Keystore("invalid argon2id parameters"))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut ikm = [0u8; 32];
        argon2
            .hash_password_into(self.password.expose_secret().as_bytes(), salt, &mut ikm)
            .map_err(|_| SubrosaError::Keystore("argon2id derivation failed"))?;

        let hkdf = Hkdf::<Sha512>::new(Some(salt), &ikm);
        ikm.zeroize();

        let mut db_key_raw = [0u8; 32];
        hkdf.expand(DB_KEY_INFO, &mut db_key_raw)
            .map_err(|_| SubrosaError::Keystore("hkdf expand db_key failed"))?;

        let mut wrap_key_raw = [0u8; 32];
        hkdf.expand(WRAP_KEY_INFO, &mut wrap_key_raw)
            .map_err(|_| SubrosaError::Keystore("hkdf expand wrap_key failed"))?;

        let material = MasterKeyMaterial {
            db_key: SecretBox::new(Box::new(db_key_raw)),
            identity_wrap_key: SecretBox::new(Box::new(wrap_key_raw)),
        };
        db_key_raw.zeroize();
        wrap_key_raw.zeroize();
        Ok(material)
    }
}

/// Phase 2 stub for Apple Secure Enclave (requires signed provisioning profile).
#[derive(Debug, Default)]
pub struct AppleSecureEnclaveProvider {}

impl KeyStoreProvider for AppleSecureEnclaveProvider {
    fn backend(&self) -> KeyStoreBackend {
        KeyStoreBackend::AppleSecureEnclave
    }

    fn unlock_master_keys(&self, _salt: &[u8; 32]) -> Result<MasterKeyMaterial> {
        Err(SubrosaError::UnsupportedKeystoreBackend(
            "apple_secure_enclave",
        ))
    }
}

/// Phase 2 stub for Android Keystore `StrongBox` / TEE.
#[derive(Debug, Default)]
pub struct AndroidStrongBoxProvider {}

impl KeyStoreProvider for AndroidStrongBoxProvider {
    fn backend(&self) -> KeyStoreBackend {
        KeyStoreBackend::AndroidStrongBox
    }

    fn unlock_master_keys(&self, _salt: &[u8; 32]) -> Result<MasterKeyMaterial> {
        Err(SubrosaError::UnsupportedKeystoreBackend(
            "android_strongbox",
        ))
    }
}

/// Phase 2 stub for Windows CNG / TPM 2.0.
#[derive(Debug, Default)]
pub struct WindowsTpmProvider {}

impl KeyStoreProvider for WindowsTpmProvider {
    fn backend(&self) -> KeyStoreBackend {
        KeyStoreBackend::WindowsTpm2
    }

    fn unlock_master_keys(&self, _salt: &[u8; 32]) -> Result<MasterKeyMaterial> {
        Err(SubrosaError::UnsupportedKeystoreBackend("windows_tpm2"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_kdf_is_deterministic_and_domain_separated() -> Result<()> {
        let salt = [0x42u8; 32];
        let provider = Argon2idMasterPasswordProvider::new(
            SecretString::from("correct-horse-battery-staple"),
            Argon2Params::fast_for_tests(),
        );
        let keys_a = provider.unlock_master_keys(&salt)?;
        let keys_b = provider.unlock_master_keys(&salt)?;

        assert_eq!(
            keys_a.db_key().expose_secret(),
            keys_b.db_key().expose_secret()
        );
        assert_eq!(
            keys_a.identity_wrap_key().expose_secret(),
            keys_b.identity_wrap_key().expose_secret()
        );
        assert_ne!(
            keys_a.db_key().expose_secret(),
            keys_a.identity_wrap_key().expose_secret()
        );
        Ok(())
    }

    #[test]
    fn wrap_and_unwrap_seed_binds_device_id_and_password() -> Result<()> {
        let salt = [0x11u8; 32];
        let provider = Argon2idMasterPasswordProvider::new(
            SecretString::from("my-strong-passphrase"),
            Argon2Params::fast_for_tests(),
        );
        let wrong_provider = Argon2idMasterPasswordProvider::new(
            SecretString::from("wrong-passphrase"),
            Argon2Params::fast_for_tests(),
        );
        let keys = provider.unlock_master_keys(&salt)?;
        let wrong_keys = wrong_provider.unlock_master_keys(&salt)?;

        let seed = [0x9Au8; 32];
        let wrapped = provider.wrap_seed(&keys, "dev-01", &seed)?;
        let unwrapped = provider.unwrap_seed(&keys, "dev-01", &wrapped)?;
        assert_eq!(unwrapped.expose_secret(), &seed);

        assert!(matches!(
            provider.unwrap_seed(&keys, "dev-02", &wrapped),
            Err(SubrosaError::InvalidMasterPassword)
        ));
        assert!(matches!(
            wrong_provider.unwrap_seed(&wrong_keys, "dev-01", &wrapped),
            Err(SubrosaError::InvalidMasterPassword)
        ));
        Ok(())
    }

    #[test]
    fn debug_output_never_leaks_secrets() -> Result<()> {
        let provider = Argon2idMasterPasswordProvider::new(
            SecretString::from("ultra-sensitive-password-123"),
            Argon2Params::fast_for_tests(),
        );
        let keys = provider.unlock_master_keys(&[0x55u8; 32])?;
        let p_dbg = format!("{provider:?}");
        let k_dbg = format!("{keys:?}");

        assert!(!p_dbg.contains("ultra-sensitive-password-123"));
        assert!(p_dbg.contains("[REDACTED]"));
        assert!(k_dbg.contains("[REDACTED]"));
        Ok(())
    }
}
