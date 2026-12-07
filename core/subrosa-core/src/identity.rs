//! Two-tier Zero-Metadata identity (`NSA CNSA 2.0+`):
//! Hybrid `RootIdentityKey` (`Ed25519 + ML-DSA-87`), doubly-signed `DeviceCert`,
//! compact single-use invites, and safety emojis.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair as MlDsaKeypair, MlDsa87, Seed as MlDsaSeed,
    Signature as MlDsaSignature, Signer as MlDsaSigner, SigningKey as MlDsaSigningKey,
    Verifier as MlDsaVerifier, VerifyingKey as MlDsaVerifyingKey,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::{
    error::{Result, SubrosaError},
    transport::EndpointHandle,
};

/// Prefix for compact (< 250-byte, QR-sized) v2 rendezvous invite tokens.
pub const COMPACT_INVITE_PREFIX: &str = "subrosa://inv2/";
const DEVICE_CERT_VERSION: u16 = 3;
pub(crate) const INVITE_BUNDLE_VERSION: u16 = 1;
const COMPACT_INVITE_VERSION: u16 = 2;
const ED25519_PK_LEN: usize = 32;
pub(crate) const MLDSA87_VK_LEN: usize = 2592;
const MLDSA87_SIG_LEN: usize = 4627;
/// Combined hybrid `Root-Identity-Public-Key` length (`Ed25519 32 B || ML-DSA-87 2592 B`).
pub const HYBRID_ROOT_PUBKEY_LEN: usize = ED25519_PK_LEN + MLDSA87_VK_LEN;
const ROOT_ED25519_INFO: &[u8] = b"subrosa-root-ed25519-cnsa2-v2";
const ROOT_MLDSA87_INFO: &[u8] = b"subrosa-root-mldsa87-cnsa2-v2";
const CERT_DOMAIN: &[u8] = b"subrosa-device-cert-cnsa2-v3\0";
const MLS_SIGNATURE_KEY_HASH_DOMAIN: &[u8] = b"subrosa-mls-signature-key-v1\0";
/// Length of the MLS signature key commitment embedded in a [`DeviceCert`].
pub const MLS_SIGNATURE_KEY_HASH_LEN: usize = 32;
const INVITE_SECRET_HASH_DOMAIN: &[u8] = b"subrosa-invite-secret-cnsa2-v2\0";
const ROOT_PK_PIN_DOMAIN: &[u8] = b"subrosa-root-pin-cnsa2-v2\0";
const EMOJI_DOMAIN: &[u8] = b"subrosa-safety-emoji-cnsa2-v2\0";

const SAFETY_EMOJIS: [&str; 64] = [
    "🦊", "🦉", "🐢", "🐋", "🐝", "🦋", "🐙", "🦀", "🌵", "🌲", "🍄", "🌻", "🍀", "🍁", "🌾", "🪷",
    "⛰️", "🌋", "🌊", "❄️", "⚡", "🌙", "☀️", "⭐", "⚓", "🧭", "🔑", "🔒", "🛡️", "⚖️", "🧪", "🔭",
    "🎻", "🥁", "🎨", "📚", "🕯️", "🏮", "⏳", "⚙️", "🚂", "⛵", "🚀", "🎈", "💎", "🪙", "🏺", "🧩",
    "🍎", "🍋", "🍇", "🍉", "🍒", "🥝", "🥥", "🥨", "🥐", "🫖", "☕", "🧊", "🪁", "🛎️", "📎", "📌",
];

/// Long-lived hybrid trust anchor (`Ed25519 + ML-DSA-87`) of an account.
///
/// Kept encrypted in `SQLCipher` (`wrapped_root_seed`) during normal messaging and only unlocked
/// momentarily to sign `DeviceCert`s, revoke devices, or export an encrypted backup.
pub struct RootIdentityKey {
    ed25519: SigningKey,
    mldsa87: Box<MlDsaSigningKey<MlDsa87>>,
}

// Both key halves wipe their secret material on drop (`ed25519-dalek` and `ml-dsa` with their
// `zeroize` features), so dropping a `RootIdentityKey` leaves no copy of the root seed behind.
impl zeroize::ZeroizeOnDrop for RootIdentityKey {}
const _: () = {
    const fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SigningKey>();
    assert_zeroize_on_drop::<MlDsaSigningKey<MlDsa87>>();
};

impl fmt::Debug for RootIdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RootIdentityKey([REDACTED])")
    }
}

impl RootIdentityKey {
    /// Generates a fresh 32-byte random root seed + hybrid [`RootIdentityKey`].
    ///
    /// # Errors
    /// Returns [`SubrosaError::Crypto`] if HKDF seed derivation fails.
    pub fn generate() -> Result<([u8; 32], Self)> {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let key = Self::from_seed(&seed)?;
        Ok((seed, key))
    }

    /// Reconstructs the hybrid [`RootIdentityKey`] deterministically from a 32-byte seed
    /// via domain-separated `HKDF-SHA512`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Crypto`] if HKDF expansion fails.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        let hkdf = Hkdf::<Sha512>::new(None, seed);

        let mut ed_seed = [0u8; 32];
        hkdf.expand(ROOT_ED25519_INFO, &mut ed_seed)
            .map_err(|_| SubrosaError::Crypto("root ed25519 seed expansion failed"))?;
        let ed25519 = SigningKey::from_bytes(&ed_seed);
        ed_seed.zeroize();

        let mut mldsa_seed_bytes = [0u8; 32];
        hkdf.expand(ROOT_MLDSA87_INFO, &mut mldsa_seed_bytes)
            .map_err(|_| SubrosaError::Crypto("root ml-dsa-87 seed expansion failed"))?;
        let mut mldsa_seed = MlDsaSeed::from(mldsa_seed_bytes);
        mldsa_seed_bytes.zeroize();
        let mldsa87 = Box::new(MlDsaSigningKey::<MlDsa87>::from_seed(&mldsa_seed));
        mldsa_seed.zeroize();

        Ok(Self { ed25519, mldsa87 })
    }

    /// Returns the combined 2624-byte verifying key (`Ed25519 32 B || ML-DSA-87 2592 B`) pinned by contacts.
    #[must_use]
    pub fn verifying_key_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_ROOT_PUBKEY_LEN);
        out.extend_from_slice(&self.ed25519.verifying_key().to_bytes());
        out.extend_from_slice(
            MlDsaKeypair::verifying_key(self.mldsa87.as_ref())
                .encode()
                .as_slice(),
        );
        out
    }

    /// Signs arbitrary bytes using both `Ed25519` and `ML-DSA-87`.
    #[must_use]
    pub fn sign_hybrid(&self, payload: &[u8]) -> ([u8; 64], Vec<u8>) {
        let ed_sig = Signer::sign(&self.ed25519, payload).to_bytes();
        let mldsa_sig = MlDsaSigner::sign(self.mldsa87.as_ref(), payload)
            .encode()
            .as_slice()
            .to_vec();
        (ed_sig, mldsa_sig)
    }
}

/// Signed per-installation certificate binding ephemeral device keys & `.onion` endpoint
/// to the person's pinned hybrid `Root-Identity-Public-Key` (`Ed25519 + ML-DSA-87`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCert {
    /// Certificate format version (`2` = CNSA 2.0+ hybrid root signatures).
    pub version: u16,
    /// Pinned hybrid root verifying key (`Ed25519 32 B || ML-DSA-87 2592 B`, base64url).
    #[serde(with = "crate::crypto::wire_bytes")]
    pub root_signing_pubkey_b64: String,
    /// Installation device identifier.
    pub device_id: String,
    /// Device Ed25519 verifying key (32 bytes, base64url).
    #[serde(with = "crate::crypto::wire_bytes")]
    pub device_signing_pubkey_b64: String,
    /// Device X25519 transport public key (32 bytes, base64url).
    #[serde(with = "crate::crypto::wire_bytes")]
    pub transport_pubkey_x25519_b64: String,
    /// Device ML-KEM-1024 encapsulation key (1568 bytes, base64url).
    #[serde(with = "crate::crypto::wire_bytes")]
    pub transport_pubkey_mlkem1024_b64: String,
    /// Device v3 `.onion` endpoint handle (redacted in `Debug`).
    pub device_endpoint_onion: String,
    /// Commitment to the device's MLS (`ML-DSA-87`) signature key (32 bytes, base64url).
    ///
    /// Every MLS leaf claiming this `device_id` must carry exactly this signature key, so a
    /// group member cannot register a contact's device identity under a key of their own.
    #[serde(with = "crate::crypto::wire_bytes")]
    pub mls_signature_key_hash_b64: String,
    /// Issuance UNIX timestamp (seconds).
    pub issued_at: i64,
    /// Monotonically increasing certificate sequence number.
    pub sequence_number: u64,
    /// Whether receiving contacts should treat prior devices of this root key as superseded.
    pub revoke_prior_devices: bool,
    /// Ed25519 signature over canonical certificate fields by `RootIdentityKey` (base64url).
    #[serde(with = "crate::crypto::wire_bytes")]
    pub root_signature_b64: String,
    /// ML-DSA-87 signature (4627 bytes) over the same canonical certificate fields (base64url).
    #[serde(with = "crate::crypto::wire_bytes")]
    pub root_signature_mldsa87_b64: String,
}

impl fmt::Debug for DeviceCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCert")
            .field("version", &self.version)
            .field("device_id", &self.device_id)
            .field("sequence_number", &self.sequence_number)
            .field("revoke_prior_devices", &self.revoke_prior_devices)
            .field("device_endpoint_onion", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Decoded, length-checked public keys and `.onion` endpoint extracted from a [`DeviceCert`].
#[derive(Clone)]
pub struct DecodedDeviceKeys {
    /// Device Ed25519 verifying key (32 bytes).
    pub ed25519_pk: Vec<u8>,
    /// Device X25519 transport public key (32 bytes).
    pub x25519_pk: Vec<u8>,
    /// Device ML-KEM-1024 encapsulation key (1568 bytes).
    pub mlkem1024_ek: Vec<u8>,
    /// Device v3 `.onion` endpoint handle.
    pub endpoint: EndpointHandle,
}

impl fmt::Debug for DecodedDeviceKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedDeviceKeys")
            .field("endpoint", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl DeviceCert {
    /// Constructs and signs a new [`DeviceCert`] using the account's [`RootIdentityKey`].
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if key lengths or `.onion` endpoint validation fail.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        root_key: &RootIdentityKey,
        device_id: &str,
        device_signing_pubkey: &[u8],
        transport_pubkey_x25519: &[u8],
        transport_pubkey_mlkem1024: &[u8],
        mls_signature_pubkey: &[u8],
        device_endpoint: &EndpointHandle,
        issued_at: i64,
        sequence_number: u64,
        revoke_prior_devices: bool,
    ) -> Result<Self> {
        if device_signing_pubkey.len() != 32
            || transport_pubkey_x25519.len() != 32
            || transport_pubkey_mlkem1024.len() != 1568
            || mls_signature_pubkey.len() != MLDSA87_VK_LEN
        {
            return Err(SubrosaError::Crypto(
                "invalid device cert public key length",
            ));
        }

        let root_pk = root_key.verifying_key_bytes();
        let mut cert = Self {
            version: DEVICE_CERT_VERSION,
            root_signing_pubkey_b64: URL_SAFE_NO_PAD.encode(&root_pk),
            device_id: device_id.to_owned(),
            device_signing_pubkey_b64: URL_SAFE_NO_PAD.encode(device_signing_pubkey),
            transport_pubkey_x25519_b64: URL_SAFE_NO_PAD.encode(transport_pubkey_x25519),
            transport_pubkey_mlkem1024_b64: URL_SAFE_NO_PAD.encode(transport_pubkey_mlkem1024),
            device_endpoint_onion: device_endpoint.as_str().to_owned(),
            mls_signature_key_hash_b64: URL_SAFE_NO_PAD
                .encode(mls_signature_key_hash(mls_signature_pubkey)),
            issued_at,
            sequence_number,
            revoke_prior_devices,
            root_signature_b64: String::new(),
            root_signature_mldsa87_b64: String::new(),
        };

        let msg = cert.canonical_signing_bytes()?;
        let (ed_sig, mldsa_sig) = root_key.sign_hybrid(&msg);
        cert.root_signature_b64 = URL_SAFE_NO_PAD.encode(ed_sig);
        cert.root_signature_mldsa87_b64 = URL_SAFE_NO_PAD.encode(mldsa_sig);
        Ok(cert)
    }

    /// Extracts the claimed hybrid 2624-byte `Root-Identity-Public-Key` (`Ed25519 || ML-DSA-87`).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Serialization`] if missing or wrong length.
    pub fn extract_root_pubkey(&self) -> Result<Vec<u8>> {
        let raw = URL_SAFE_NO_PAD
            .decode(&self.root_signing_pubkey_b64)
            .map_err(|_| SubrosaError::Serialization("invalid root pubkey base64"))?;
        if raw.len() != HYBRID_ROOT_PUBKEY_LEN {
            return Err(SubrosaError::Serialization(
                "invalid hybrid root pubkey length",
            ));
        }
        Ok(raw)
    }

    /// Extracts validated device public keys and endpoint handle.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if any field is malformed.
    pub fn decode_device_keys(&self) -> Result<DecodedDeviceKeys> {
        let ed = URL_SAFE_NO_PAD
            .decode(&self.device_signing_pubkey_b64)
            .map_err(|_| SubrosaError::Serialization("invalid device ed25519 pk"))?;
        let x = URL_SAFE_NO_PAD
            .decode(&self.transport_pubkey_x25519_b64)
            .map_err(|_| SubrosaError::Serialization("invalid device x25519 pk"))?;
        let kem = URL_SAFE_NO_PAD
            .decode(&self.transport_pubkey_mlkem1024_b64)
            .map_err(|_| SubrosaError::Serialization("invalid device mlkem pk"))?;
        if ed.len() != 32 || x.len() != 32 || kem.len() != 1568 {
            return Err(SubrosaError::Crypto("invalid device key lengths in cert"));
        }
        let endpoint = EndpointHandle::parse(&self.device_endpoint_onion)?;
        Ok(DecodedDeviceKeys {
            ed25519_pk: ed,
            x25519_pk: x,
            mlkem1024_ek: kem,
            endpoint,
        })
    }

    /// Verifies BOTH `Ed25519` and `ML-DSA-87` signatures, field lengths, version,
    /// and equality against an expected pinned hybrid root key.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if signature verification or field validation fails.
    pub fn verify(&self, expected_root_pk: &[u8]) -> Result<()> {
        if self.version != DEVICE_CERT_VERSION {
            return Err(SubrosaError::Crypto("unsupported device cert version"));
        }
        if self.device_id.trim().is_empty() {
            return Err(SubrosaError::Crypto("empty device_id in cert"));
        }
        if expected_root_pk.len() != HYBRID_ROOT_PUBKEY_LEN {
            return Err(SubrosaError::Crypto(
                "invalid pinned hybrid root key length",
            ));
        }
        let claimed_root = self.extract_root_pubkey()?;
        if !bool::from(claimed_root.as_slice().ct_eq(expected_root_pk)) {
            return Err(SubrosaError::Crypto("device cert root key mismatch"));
        }
        let _ = self.decode_device_keys()?;

        let (ed_pk_slice, mldsa_pk_slice) = expected_root_pk.split_at(ED25519_PK_LEN);
        let msg = self.canonical_signing_bytes()?;

        let ed_sig_bytes = URL_SAFE_NO_PAD
            .decode(&self.root_signature_b64)
            .map_err(|_| SubrosaError::Crypto("invalid cert ed25519 signature encoding"))?;
        let ed_sig_arr: [u8; 64] = ed_sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| SubrosaError::Crypto("invalid cert ed25519 signature length"))?;
        let ed_signature = Signature::from_bytes(&ed_sig_arr);
        let ed_pk_arr: [u8; ED25519_PK_LEN] = ed_pk_slice
            .try_into()
            .map_err(|_| SubrosaError::Crypto("invalid ed25519 root verifying key"))?;
        let ed_verifying = VerifyingKey::from_bytes(&ed_pk_arr)
            .map_err(|_| SubrosaError::Crypto("invalid root verifying key"))?;
        ed_verifying
            .verify(&msg, &ed_signature)
            .map_err(|_| SubrosaError::Crypto("invalid device cert ed25519 signature"))?;

        let mldsa_sig_bytes = URL_SAFE_NO_PAD
            .decode(&self.root_signature_mldsa87_b64)
            .map_err(|_| SubrosaError::Crypto("invalid cert ml-dsa-87 signature encoding"))?;
        if mldsa_sig_bytes.len() != MLDSA87_SIG_LEN {
            return Err(SubrosaError::Crypto(
                "invalid cert ml-dsa-87 signature length",
            ));
        }
        let encoded_mldsa_vk: &EncodedVerifyingKey<MlDsa87> = mldsa_pk_slice
            .try_into()
            .map_err(|_| SubrosaError::Crypto("invalid ml-dsa-87 root key length"))?;
        let mldsa_vk = MlDsaVerifyingKey::<MlDsa87>::decode(encoded_mldsa_vk);
        let encoded_mldsa_sig: &EncodedSignature<MlDsa87> =
            mldsa_sig_bytes
                .as_slice()
                .try_into()
                .map_err(|_| SubrosaError::Crypto("invalid cert ml-dsa-87 signature slice"))?;
        let mldsa_sig = MlDsaSignature::<MlDsa87>::decode(encoded_mldsa_sig)
            .ok_or(SubrosaError::Crypto("malformed cert ml-dsa-87 signature"))?;
        MlDsaVerifier::verify(&mldsa_vk, &msg, &mldsa_sig)
            .map_err(|_| SubrosaError::Crypto("invalid device cert ml-dsa-87 signature"))
    }

    /// Returns whether `signature_key` is the MLS signature key this certificate commits to.
    #[must_use]
    pub fn binds_mls_signature_key(&self, signature_key: &[u8]) -> bool {
        let Ok(committed) = URL_SAFE_NO_PAD.decode(&self.mls_signature_key_hash_b64) else {
            return false;
        };
        committed.len() == MLS_SIGNATURE_KEY_HASH_LEN
            && bool::from(
                committed
                    .as_slice()
                    .ct_eq(&mls_signature_key_hash(signature_key)),
            )
    }

    /// Returns whether an MLS leaf (credential identity + signature key) belongs to this device.
    #[must_use]
    pub fn binds_mls_leaf(&self, identity: &[u8], signature_key: &[u8]) -> bool {
        identity == self.device_id.as_bytes() && self.binds_mls_signature_key(signature_key)
    }

    fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        let root_pk = self.extract_root_pubkey()?;
        let decoded = self.decode_device_keys()?;
        let mut out = Vec::with_capacity(2048);
        out.extend_from_slice(CERT_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&root_pk);
        push_len_prefixed(&mut out, self.device_id.as_bytes());
        push_len_prefixed(&mut out, &decoded.ed25519_pk);
        push_len_prefixed(&mut out, &decoded.x25519_pk);
        push_len_prefixed(&mut out, &decoded.mlkem1024_ek);
        push_len_prefixed(&mut out, decoded.endpoint.as_str().as_bytes());
        let mls_key_hash = URL_SAFE_NO_PAD
            .decode(&self.mls_signature_key_hash_b64)
            .map_err(|_| SubrosaError::Serialization("invalid mls signature key hash"))?;
        if mls_key_hash.len() != MLS_SIGNATURE_KEY_HASH_LEN {
            return Err(SubrosaError::Crypto(
                "invalid mls signature key hash length",
            ));
        }
        push_len_prefixed(&mut out, &mls_key_hash);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.sequence_number.to_be_bytes());
        out.push(u8::from(self.revoke_prior_devices));
        Ok(out)
    }
}

/// Single-use invitation bundle fetched using a compact contact invitation.
///
/// Intentionally carries NO plaintext display name; display pseudonym is shared strictly E2EE
/// inside the encrypted handshake frame.
#[derive(Clone, Serialize, Deserialize)]
pub struct OneTimeInviteToken {
    /// Token version (`1`).
    pub version: u16,
    /// Account identifier of the inviter.
    pub account_id: String,
    /// Invitation identifier.
    pub invite_id: String,
    /// Random 256-bit single-use secret (base64url).
    #[serde(with = "crate::crypto::wire_bytes")]
    pub invite_secret_b64: String,
    /// Dedicated rotatable invite `.onion` address (distinct from chat `.onion`).
    pub invite_endpoint: String,
    /// Initial MLS `KeyPackage` (base64url).
    #[serde(with = "crate::crypto::wire_bytes")]
    pub mls_key_package_b64: String,
    /// Expiration UNIX timestamp (seconds).
    pub expires_at: i64,
    /// Self-certified `DeviceCert` binding the chat device endpoint and PQ keys.
    pub device_cert: DeviceCert,
}

impl fmt::Debug for OneTimeInviteToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneTimeInviteToken")
            .field("version", &self.version)
            .field("invite_id", &self.invite_id)
            .field("invite_endpoint", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Computes the 256-bit commitment to an MLS signature public key stored in a [`DeviceCert`].
#[must_use]
pub fn mls_signature_key_hash(signature_key: &[u8]) -> [u8; MLS_SIGNATURE_KEY_HASH_LEN] {
    let mut hasher = Sha512::new();
    hasher.update(MLS_SIGNATURE_KEY_HASH_DOMAIN);
    hasher.update(signature_key);
    let digest: [u8; 64] = hasher.finalize().into();
    let mut out = [0u8; MLS_SIGNATURE_KEY_HASH_LEN];
    out.copy_from_slice(&digest[..MLS_SIGNATURE_KEY_HASH_LEN]);
    out
}

/// Computes the domain-separated SHA-512 hash stored for validating single-use invite secrets.
#[must_use]
pub fn hash_invite_secret(secret_bytes: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(INVITE_SECRET_HASH_DOMAIN);
    hasher.update(secret_bytes);
    hasher.finalize().into()
}

/// Computes a 256-bit domain-separated SHA-512/256 pin of a hybrid `Root-Identity-Public-Key`
/// embedded in [`CompactInviteToken`] to defeat MITM during `KeyPackage` retrieval.
#[must_use]
pub fn hash_root_pubkey_pin(root_pubkey: &[u8]) -> [u8; 32] {
    let mut hasher = Sha512::new();
    hasher.update(ROOT_PK_PIN_DOMAIN);
    hasher.update(root_pubkey);
    let digest: [u8; 64] = hasher.finalize().into();
    let mut pin = [0u8; 32];
    pin.copy_from_slice(&digest[..32]);
    pin
}

/// Compact (< 250-byte, QR-compatible) v2 single-use invitation (`subrosa://inv2/...`).
///
/// Carries only the rotatable invite `.onion`, 256-bit `invite_secret`, 256-bit `RootIdentityKey`
/// pin, and expiration timestamp; the bulky PQ `KeyPackage` + dual-signed `DeviceCert` are fetched
/// over the invite Onion Service inside an ephemeral `ML-KEM-1024 + X25519` envelope.
#[derive(Clone, Serialize, Deserialize)]
pub struct CompactInviteToken {
    /// Format version (`2`).
    pub v: u16,
    /// Dedicated rotatable invite v3 `.onion` endpoint.
    pub ep: String,
    /// Random 256-bit single-use secret (base64url).
    pub s: String,
    /// 256-bit SHA-512/256 pin of inviter's hybrid `Root-Identity-Public-Key` (base64url).
    pub rk: String,
    /// Expiration UNIX timestamp (seconds).
    pub exp: i64,
}

impl fmt::Debug for CompactInviteToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompactInviteToken")
            .field("v", &self.v)
            .field("ep", &"[REDACTED]")
            .field("s", &"[REDACTED]")
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

/// Fixed binary payload size for [`CompactInviteToken`] (`2 + 8 + 32 + 32 + 56 = 130` bytes,
/// yielding an exact 189-character `subrosa://inv2/<base64url>` QR-ready string).
const COMPACT_INVITE_WIRE_LEN: usize = 130;

impl CompactInviteToken {
    /// Encodes this compact token as a 189-character `subrosa://inv2/<base64url>` binary token.
    ///
    /// Wire layout (`130` bytes):
    /// `version (u16 BE) || expires_at (i64 BE) || secret (32 B) || root_pin (32 B) || onion_stem (56 B)`
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if version, `.onion` stem, or 32-byte fields are invalid.
    pub fn encode_token(&self) -> Result<String> {
        if self.v != COMPACT_INVITE_VERSION {
            return Err(SubrosaError::Serialization(
                "unsupported compact invite version",
            ));
        }
        let ep = EndpointHandle::parse(&self.ep)?;
        let stem = ep
            .as_str()
            .strip_suffix(".onion")
            .ok_or(SubrosaError::InvalidEndpoint)?;
        if stem.len() != 56 {
            return Err(SubrosaError::InvalidEndpoint);
        }
        let secret = URL_SAFE_NO_PAD
            .decode(&self.s)
            .map_err(|_| SubrosaError::Serialization("invalid compact invite secret"))?;
        let pin = URL_SAFE_NO_PAD
            .decode(&self.rk)
            .map_err(|_| SubrosaError::Serialization("invalid compact invite root pin"))?;
        if secret.len() != 32 || pin.len() != 32 {
            return Err(SubrosaError::Serialization(
                "invalid compact invite field length",
            ));
        }
        let mut buf = Vec::with_capacity(COMPACT_INVITE_WIRE_LEN);
        buf.extend_from_slice(&self.v.to_be_bytes());
        buf.extend_from_slice(&self.exp.to_be_bytes());
        buf.extend_from_slice(&secret);
        buf.extend_from_slice(&pin);
        buf.extend_from_slice(stem.as_bytes());
        Ok(format!(
            "{COMPACT_INVITE_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(buf)
        ))
    }

    /// Parses and validates a `subrosa://inv2/...` compact binary token.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if prefix, length, version, `.onion`, or 32-byte fields are invalid.
    pub fn decode_token(token: &str) -> Result<Self> {
        let trimmed = token.trim();
        let encoded = trimmed
            .strip_prefix(COMPACT_INVITE_PREFIX)
            .ok_or(SubrosaError::Serialization("missing compact invite prefix"))?;
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| SubrosaError::Serialization("invalid compact invite base64"))?;
        if raw.len() != COMPACT_INVITE_WIRE_LEN {
            return Err(SubrosaError::Serialization("invalid compact invite length"));
        }
        let v = u16::from_be_bytes([raw[0], raw[1]]);
        if v != COMPACT_INVITE_VERSION {
            return Err(SubrosaError::Serialization(
                "unsupported compact invite version",
            ));
        }
        let exp_bytes: [u8; 8] = raw[2..10]
            .try_into()
            .map_err(|_| SubrosaError::Serialization("invalid compact invite expiry"))?;
        let exp = i64::from_be_bytes(exp_bytes);
        let secret = &raw[10..42];
        let pin = &raw[42..74];
        let stem = std::str::from_utf8(&raw[74..130])
            .map_err(|_| SubrosaError::Serialization("invalid compact invite endpoint"))?;
        let ep = EndpointHandle::parse(&format!("{stem}.onion"))?;
        Ok(Self {
            v,
            ep: ep.as_str().to_owned(),
            s: URL_SAFE_NO_PAD.encode(secret),
            rk: URL_SAFE_NO_PAD.encode(pin),
            exp,
        })
    }

    /// Verifies in constant time that `root_pubkey` matches the out-of-band `rk` pin.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Serialization`] (`"invite_pin_mismatch"`) on mismatch.
    pub fn verify_root_pubkey_pin(&self, root_pubkey: &[u8]) -> Result<()> {
        let expected = URL_SAFE_NO_PAD
            .decode(&self.rk)
            .map_err(|_| SubrosaError::Serialization("invalid compact invite root pin"))?;
        let actual = hash_root_pubkey_pin(root_pubkey);
        if expected.len() != actual.len() || !bool::from(expected.as_slice().ct_eq(&actual)) {
            return Err(SubrosaError::Serialization("invite_pin_mismatch"));
        }
        Ok(())
    }
}

/// Bucket-padded request sent over the rotatable invite Onion Service to retrieve the inviter's
/// full PQ `KeyPackage` and dual-signed `DeviceCert` inside an ephemeral PQ envelope.
#[derive(Clone, Serialize, Deserialize)]
pub struct InviteFetchRequest {
    /// Request schema version (`2`).
    pub version: u16,
    /// 256-bit `invite_secret` proving possession of the unconsumed invite token (base64url).
    #[serde(with = "crate::crypto::wire_bytes")]
    pub invite_secret_b64: String,
    /// Ephemeral one-shot `ML-KEM-1024` encapsulation key for encrypting the response (base64url).
    #[serde(with = "crate::crypto::wire_bytes")]
    pub reply_mlkem1024_ek_b64: String,
    /// Ephemeral one-shot `X25519` public key for encrypting the response (base64url).
    #[serde(with = "crate::crypto::wire_bytes")]
    pub reply_x25519_pk_b64: String,
}

impl fmt::Debug for InviteFetchRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteFetchRequest")
            .field("version", &self.version)
            .field("invite_secret_b64", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Derives a symmetric 4-emoji verification sequence from two pinned `Root-Identity-Public-Keys`.
#[must_use]
pub fn compute_verification_emojis(root_pk_a: &[u8], root_pk_b: &[u8]) -> String {
    let (first, second) = if root_pk_a <= root_pk_b {
        (root_pk_a, root_pk_b)
    } else {
        (root_pk_b, root_pk_a)
    };
    let mut hasher = Sha512::new();
    hasher.update(EMOJI_DOMAIN);
    hasher.update(first);
    hasher.update([0u8]);
    hasher.update(second);
    let digest: [u8; 64] = hasher.finalize().into();

    let e0 = SAFETY_EMOJIS[usize::from(digest[0] & 63)];
    let e1 = SAFETY_EMOJIS[usize::from(digest[1] & 63)];
    let e2 = SAFETY_EMOJIS[usize::from(digest[2] & 63)];
    let e3 = SAFETY_EMOJIS[usize::from(digest[3] & 63)];
    format!("{e0} {e1} {e2} {e3}")
}

fn push_len_prefixed(dst: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    dst.extend_from_slice(&len.to_be_bytes());
    dst.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PqTransportKeypair;

    #[test]
    fn device_cert_signs_verifies_and_rejects_tampering() -> Result<()> {
        let (_seed, root) = RootIdentityKey::generate()?;
        let root_pk = root.verifying_key_bytes();
        assert_eq!(root_pk.len(), HYBRID_ROOT_PUBKEY_LEN);
        let pq = PqTransportKeypair::from_device_seed(&[7u8; 32])?;
        let ep = EndpointHandle::parse(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab.onion",
        )?;

        let mut cert = DeviceCert::sign_new(
            &root,
            "dev-1",
            &[9u8; 32],
            &pq.public_key().x25519_pk,
            &pq.public_key().mlkem1024_ek,
            &[5u8; MLDSA87_VK_LEN],
            &ep,
            1_700_000_000,
            1,
            false,
        )?;
        cert.verify(&root_pk)?;
        assert!(cert.binds_mls_leaf(b"dev-1", &[5u8; MLDSA87_VK_LEN]));
        assert!(!cert.binds_mls_leaf(b"dev-1", &[4u8; MLDSA87_VK_LEN]));
        assert!(!cert.binds_mls_leaf(b"dev-2", &[5u8; MLDSA87_VK_LEN]));

        // Swapping the MLS key commitment must invalidate the root signatures.
        let mut mls_tampered = cert.clone();
        mls_tampered.mls_signature_key_hash_b64 =
            URL_SAFE_NO_PAD.encode(mls_signature_key_hash(&[4u8; MLDSA87_VK_LEN]));
        assert!(mls_tampered.verify(&root_pk).is_err());

        // Tampering with sequence_number must invalidate both signatures.
        let mut seq_tampered = cert.clone();
        seq_tampered.sequence_number = 2;
        assert!(seq_tampered.verify(&root_pk).is_err());

        // Tampering with only the Ed25519 signature must fail even if ML-DSA-87 is intact.
        let mut ed_sig = URL_SAFE_NO_PAD
            .decode(&cert.root_signature_b64)
            .map_err(|_| SubrosaError::Crypto("decode test ed sig"))?;
        ed_sig[0] ^= 0x55;
        let mut ed_tampered = cert.clone();
        ed_tampered.root_signature_b64 = URL_SAFE_NO_PAD.encode(ed_sig);
        assert!(ed_tampered.verify(&root_pk).is_err());

        // Tampering with only the ML-DSA-87 signature must fail even if Ed25519 is intact.
        let mut mldsa_sig = URL_SAFE_NO_PAD
            .decode(&cert.root_signature_mldsa87_b64)
            .map_err(|_| SubrosaError::Crypto("decode test mldsa sig"))?;
        mldsa_sig[10] ^= 0x55;
        cert.root_signature_mldsa87_b64 = URL_SAFE_NO_PAD.encode(mldsa_sig);
        assert!(cert.verify(&root_pk).is_err());
        Ok(())
    }

    #[test]
    fn fetched_invite_bundle_roundtrip_and_symmetric_emojis() -> Result<()> {
        let (_s1, r1) = RootIdentityKey::generate()?;
        let (_s2, r2) = RootIdentityKey::generate()?;
        let pq = PqTransportKeypair::from_device_seed(&[3u8; 32])?;
        let chat_ep = EndpointHandle::parse(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab.onion",
        )?;
        let invite_ep = EndpointHandle::parse(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac.onion",
        )?;

        let cert = DeviceCert::sign_new(
            &r1,
            "dev-a",
            &[1u8; 32],
            &pq.public_key().x25519_pk,
            &pq.public_key().mlkem1024_ek,
            &[6u8; MLDSA87_VK_LEN],
            &chat_ep,
            100,
            1,
            false,
        )?;
        let token = OneTimeInviteToken {
            version: 1,
            account_id: "acc-a".into(),
            invite_id: "inv-1".into(),
            invite_secret_b64: URL_SAFE_NO_PAD.encode([0x44u8; 32]),
            invite_endpoint: invite_ep.as_str().to_owned(),
            mls_key_package_b64: URL_SAFE_NO_PAD.encode([1, 2, 3, 4]),
            expires_at: 99_999,
            device_cert: cert,
        };
        let encoded = crate::crypto::encode_wire(&token)?;
        let decoded: OneTimeInviteToken = crate::crypto::decode_wire(&encoded)?;
        assert_eq!(decoded.invite_id, "inv-1");

        let e_ab =
            compute_verification_emojis(&r1.verifying_key_bytes(), &r2.verifying_key_bytes());
        let e_ba =
            compute_verification_emojis(&r2.verifying_key_bytes(), &r1.verifying_key_bytes());
        assert_eq!(e_ab, e_ba);
        assert_eq!(e_ab.split_whitespace().count(), 4);
        Ok(())
    }

    #[test]
    fn compact_invite_token_fits_qr_budget_and_pins_root_key() -> Result<()> {
        let (_s1, r1) = RootIdentityKey::generate()?;
        let (_s2, r2) = RootIdentityKey::generate()?;
        let invite_ep = EndpointHandle::parse(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac.onion",
        )?;
        let pin = hash_root_pubkey_pin(&r1.verifying_key_bytes());
        let compact = CompactInviteToken {
            v: 2,
            ep: invite_ep.as_str().to_owned(),
            s: URL_SAFE_NO_PAD.encode([0x7Au8; 32]),
            rk: URL_SAFE_NO_PAD.encode(pin),
            exp: 1_900_000_000,
        };
        let encoded = compact.encode_token()?;
        assert!(encoded.starts_with(COMPACT_INVITE_PREFIX));
        assert!(
            encoded.len() < 260,
            "compact invite exceeded single-QR budget: len={}",
            encoded.len()
        );
        let decoded = CompactInviteToken::decode_token(&encoded)?;
        decoded.verify_root_pubkey_pin(&r1.verifying_key_bytes())?;
        assert!(
            decoded
                .verify_root_pubkey_pin(&r2.verifying_key_bytes())
                .is_err()
        );
        assert!(format!("{decoded:?}").contains("[REDACTED]"));
        Ok(())
    }
}
