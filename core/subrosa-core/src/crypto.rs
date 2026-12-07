//! Post-quantum hybrid cryptography (`NSA CNSA 2.0+`), 4-KB fixed-block padding, and device keys.
//!
//! Uses only audited crates: `ml-kem` (FIPS 203 ML-KEM-1024), `ml-dsa` (FIPS 204 ML-DSA-87),
//! `x25519-dalek`, `ed25519-dalek`, `aes-gcm` (AES-256-GCM), `hkdf`, `sha2` (SHA-512), `subtle`, `zeroize`.

use std::fmt;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::{
    Decapsulate, Encapsulate, EncapsulationKey, FromSeed, KeyExport, MlKem1024, Seed as MlKemSeed,
    TryKeyInit,
};
use rand::Rng;
use serde::Serialize;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Result, SubrosaError};

/// Fixed transport block size in bytes (4 KB) to resist packet-size traffic analysis.
pub const FRAME_BLOCK_SIZE: usize = 4096;

/// Coarse bucket granularity in 4-KB blocks (`10 * 4096 = 40,960 B`) so read receipts,
/// short and max-length text messages, `TransportKeyUpdate`s, `InviteFetchRequest`s,
/// and real PQ MLS `Commit` frames (with ~15 KB `UpdatePath` / dual `ML-DSA-87` signatures)
/// all map into one uniform baseline bucket.
pub const ENVELOPE_BUCKET_BLOCKS: usize = 10;

/// Maximum random extra 4-KB blocks (`0..=2`) appended per sealed frame so baseline wire sizes
/// smear uniformly across `[40 KiB, 44 KiB, 48 KiB]` (and larger multi-party welcomes across
/// `[80 KiB, 84 KiB, 88 KiB]`).
pub const MAX_ENVELOPE_JITTER_BLOCKS: usize = 2;

/// Outer PQ-hybrid wire version. Version 3 carries binary `MessagePack` payloads.
pub const ENVELOPE_VERSION: u8 = 3;

pub(crate) fn encode_wire<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    rmp_serde::to_vec_named(value).map_err(|_| SubrosaError::Serialization("wire payload encode"))
}

pub(crate) fn decode_wire<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let mut decoder = rmp_serde::Deserializer::new(std::io::Cursor::new(bytes));
    let value = T::deserialize(&mut decoder)
        .map_err(|_| SubrosaError::Serialization("wire payload decode"))?;
    if decoder.position() != bytes.len() as u64 {
        return Err(SubrosaError::Serialization("trailing wire payload bytes"));
    }
    Ok(value)
}

/// Retains the JSON representation used by local records while encoding byte fields as
/// `MessagePack` binary on the wire.
pub(crate) mod wire_bytes {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde::{Deserializer, Serializer, de::Visitor};

    pub fn serialize<S: Serializer>(
        value: &str,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            return serializer.serialize_str(value);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(value)
            .map_err(serde::ser::Error::custom)?;
        serializer.serialize_bytes(&bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<String, D::Error> {
        struct Base64OrBytes;

        impl Visitor<'_> for Base64OrBytes {
            type Value = String;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Base64 URL string or a binary field")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> std::result::Result<String, E> {
                Ok(value.to_owned())
            }

            fn visit_bytes<E: serde::de::Error>(
                self,
                value: &[u8],
            ) -> std::result::Result<String, E> {
                Ok(URL_SAFE_NO_PAD.encode(value))
            }
        }

        deserializer.deserialize_any(Base64OrBytes)
    }
}

/// Prefix tag marking an outbound queue entry stored inside encrypted `SQLCipher` for
/// just-in-time (JIT) sealing to the peer's latest `PqTransportPublicKey` on transmission.
/// Starts with `0xFF`, which never collides with a valid `ENVELOPE_VERSION` byte.
pub const JIT_UNSEALED_MAGIC: [u8; 4] = [0xFF, 0x53, 0x4A, 0x33];

/// Encapsulation key size for ML-KEM-1024 (FIPS 203).
pub const MLKEM1024_EK_LEN: usize = 1568;

/// Ciphertext size for ML-KEM-1024 (FIPS 203).
pub const MLKEM1024_CT_LEN: usize = 1568;

/// X25519 public key length.
pub const X25519_PK_LEN: usize = 32;

/// AES-256-GCM nonce length (96-bit).
pub const AES_GCM_NONCE_LEN: usize = 12;

/// AES-GCM authentication tag length.
pub const AEAD_TAG_LEN: usize = 16;

/// Envelope header length: version (1) + `ct_mlkem1024` (1568) + `eph_x25519_pk` (32) + nonce (12).
pub const ENVELOPE_HEADER_LEN: usize = 1 + MLKEM1024_CT_LEN + X25519_PK_LEN + AES_GCM_NONCE_LEN;

/// Total cryptographic overhead per outer PQ-hybrid frame (header + AEAD tag).
pub const ENVELOPE_OVERHEAD_LEN: usize = ENVELOPE_HEADER_LEN + AEAD_TAG_LEN;

const MLKEM_SEED_INFO: &[u8] = b"subrosa-mlkem1024-seed-cnsa2-v2";
const X25519_SEED_INFO: &[u8] = b"subrosa-x25519-transport-cnsa2-v2";
const ED25519_SEED_INFO: &[u8] = b"subrosa-ed25519-device-cnsa2-v2";
const RELAY_ENVELOPE_VERSION: u8 = 0x81;
const RELAY_ENVELOPE_SALT: &[u8] = b"subrosa-relay-envelope-v1";
const ENVELOPE_SALT: &[u8] = b"subrosa-cnsa2-envelope-v2";

/// Pads arbitrary `payload` into a smallest non-zero multiple of [`FRAME_BLOCK_SIZE`] (4 KB).
///
/// Format: `[payload_len: u32 BE] || payload || random_padding_bytes`.
///
/// # Errors
/// Returns [`SubrosaError::Padding`] if `payload.len()` exceeds `u32::MAX` or overflows block sizing.
pub fn pad_to_block_size(payload: &[u8]) -> Result<Vec<u8>> {
    let payload_len_u32 =
        u32::try_from(payload.len()).map_err(|_| SubrosaError::Padding("payload too large"))?;
    let min_len = 4usize
        .checked_add(payload.len())
        .ok_or(SubrosaError::Padding("length overflow"))?;
    let block_count = min_len.div_ceil(FRAME_BLOCK_SIZE).max(1);
    let total_len = block_count
        .checked_mul(FRAME_BLOCK_SIZE)
        .ok_or(SubrosaError::Padding("block size overflow"))?;

    let mut out = vec![0u8; total_len];
    out[..4].copy_from_slice(&payload_len_u32.to_be_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    if 4 + payload.len() < total_len {
        rand::rng().fill_bytes(&mut out[4 + payload.len()..]);
    }
    Ok(out)
}

fn unbiased_jitter_blocks() -> usize {
    let modulus = (MAX_ENVELOPE_JITTER_BLOCKS + 1) as u64;
    let limit = u64::MAX - (u64::MAX % modulus);
    let mut buf = [0u8; 8];
    loop {
        rand::rng().fill_bytes(&mut buf);
        let sample = u64::from_le_bytes(buf);
        if sample < limit {
            return usize::try_from(sample % modulus).unwrap_or(0);
        }
    }
}

/// Computes the coarse bucketed + jittered 4-KB block count for `min_total` raw bytes.
///
/// Rounds `min_total` up to a multiple of [`ENVELOPE_BUCKET_BLOCKS`] (40 KiB per bucket,
/// at least one bucket) and adds `jitter_blocks` (`0..=MAX_ENVELOPE_JITTER_BLOCKS`).
///
/// # Errors
/// Returns [`SubrosaError::Padding`] on arithmetic overflow.
pub fn compute_bucketed_block_count(min_total: usize, jitter_blocks: usize) -> Result<usize> {
    let raw_blocks = min_total
        .div_ceil(FRAME_BLOCK_SIZE)
        .max(ENVELOPE_BUCKET_BLOCKS);
    let bucket_count = raw_blocks.div_ceil(ENVELOPE_BUCKET_BLOCKS);
    let base_blocks = bucket_count
        .checked_mul(ENVELOPE_BUCKET_BLOCKS)
        .ok_or(SubrosaError::Padding("bucket block count overflow"))?;
    base_blocks
        .checked_add(jitter_blocks.min(MAX_ENVELOPE_JITTER_BLOCKS))
        .ok_or(SubrosaError::Padding("jitter block count overflow"))
}

/// Pads `payload` into a coarse 40-KiB-bucketed + random-jittered (`+0..=2` x 4-KB) frame
/// compatible with [`unpad_from_block_size`].
///
/// Used for pre-handshake frames (such as `InviteFetchRequest`) so their wire size matches
/// normal encrypted chat/handshake envelopes.
///
/// # Errors
/// Returns [`SubrosaError::Padding`] if `payload` exceeds `u32::MAX` or overflows sizing.
pub fn pad_to_randomized_bucket(payload: &[u8]) -> Result<Vec<u8>> {
    let payload_len_u32 =
        u32::try_from(payload.len()).map_err(|_| SubrosaError::Padding("payload too large"))?;
    let min_len = 4usize
        .checked_add(payload.len())
        .ok_or(SubrosaError::Padding("length overflow"))?;
    let block_count = compute_bucketed_block_count(min_len, unbiased_jitter_blocks())?;
    let total_len = block_count
        .checked_mul(FRAME_BLOCK_SIZE)
        .ok_or(SubrosaError::Padding("block size overflow"))?;

    let mut out = vec![0u8; total_len];
    out[..4].copy_from_slice(&payload_len_u32.to_be_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    if 4 + payload.len() < total_len {
        rand::rng().fill_bytes(&mut out[4 + payload.len()..]);
    }
    Ok(out)
}

/// Removes [`FRAME_BLOCK_SIZE`] padding and validates block alignment and length bounds.
///
/// # Errors
/// Returns [`SubrosaError::Padding`] if `padded` is empty, not 4-KB aligned, or malformed.
pub fn unpad_from_block_size(padded: &[u8]) -> Result<Vec<u8>> {
    Ok(unpadded_slice(padded)?.to_vec())
}

fn unpadded_slice(padded: &[u8]) -> Result<&[u8]> {
    if padded.is_empty() || !padded.len().is_multiple_of(FRAME_BLOCK_SIZE) {
        return Err(SubrosaError::Padding(
            "payload is not aligned to 4096-byte blocks",
        ));
    }
    let len_bytes: [u8; 4] = padded[..4]
        .try_into()
        .map_err(|_| SubrosaError::Padding("missing length prefix"))?;
    let payload_len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| SubrosaError::Padding("invalid payload length"))?;
    let end = 4usize
        .checked_add(payload_len)
        .ok_or(SubrosaError::Padding("length prefix overflow"))?;
    if end > padded.len() {
        return Err(SubrosaError::Padding("declared length exceeds block size"));
    }
    Ok(&padded[4..end])
}

/// Public transport key bundle for ML-KEM-1024 + X25519 hybrid encapsulation.
#[derive(Clone, PartialEq, Eq)]
pub struct PqTransportPublicKey {
    /// FIPS 203 ML-KEM-1024 encapsulation key bytes (1568 bytes).
    pub mlkem1024_ek: Vec<u8>,
    /// X25519 static public key bytes (32 bytes).
    pub x25519_pk: [u8; X25519_PK_LEN],
}

impl fmt::Debug for PqTransportPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqTransportPublicKey")
            .field("mlkem1024_ek_len", &self.mlkem1024_ek.len())
            .field("x25519_pk_len", &self.x25519_pk.len())
            .finish()
    }
}

/// Private transport keypair for ML-KEM-1024 + X25519 hybrid decapsulation.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqTransportKeypair {
    mlkem_seed: [u8; 64],
    x25519_sk: [u8; 32],
    #[zeroize(skip)]
    public: PqTransportPublicKey,
}

impl PqTransportKeypair {
    /// Derives a deterministic ML-KEM-1024 + X25519 keypair from a 32-byte device root seed.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Crypto`] if HKDF expansion fails.
    pub fn from_device_seed(device_seed: &[u8; 32]) -> Result<Self> {
        let hkdf = Hkdf::<Sha512>::new(None, device_seed);

        let mut mlkem_seed = [0u8; 64];
        hkdf.expand(MLKEM_SEED_INFO, &mut mlkem_seed)
            .map_err(|_| SubrosaError::Crypto("ml-kem seed expansion failed"))?;

        let mut x25519_secret_bytes = [0u8; 32];
        hkdf.expand(X25519_SEED_INFO, &mut x25519_secret_bytes)
            .map_err(|_| SubrosaError::Crypto("x25519 seed expansion failed"))?;

        let (_, ek) = MlKem1024::from_seed(&MlKemSeed::from(mlkem_seed));
        let ek_bytes = ek.to_bytes().to_vec();

        let static_secret = X25519StaticSecret::from(x25519_secret_bytes);
        let x25519_public_bytes = X25519PublicKey::from(&static_secret).to_bytes();

        Ok(Self {
            mlkem_seed,
            x25519_sk: x25519_secret_bytes,
            public: PqTransportPublicKey {
                mlkem1024_ek: ek_bytes,
                x25519_pk: x25519_public_bytes,
            },
        })
    }

    /// Generates a fresh random PQ-hybrid transport keypair.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Crypto`] if derivation fails.
    pub fn generate_random() -> Result<Self> {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let kp = Self::from_device_seed(&seed);
        seed.zeroize();
        kp
    }

    /// Returns the public encapsulation keys.
    #[must_use]
    pub const fn public_key(&self) -> &PqTransportPublicKey {
        &self.public
    }

    /// Decapsulates and decrypts a 4-KB-aligned outer PQ-hybrid wire frame.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Padding`] or [`SubrosaError::Crypto`] on malformed frames,
    /// invalid authentication tags, or recipient mismatch.
    pub fn open_envelope(&self, frame: &[u8]) -> Result<Vec<u8>> {
        open_pq_envelope(self, frame)
    }
}

impl fmt::Debug for PqTransportKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqTransportKeypair")
            .field("mlkem_seed", &"[REDACTED]")
            .field("x25519_sk", &"[REDACTED]")
            .field("public", &self.public)
            .finish()
    }
}

/// Device Ed25519 signing keypair with redacted `Debug` and zeroized seed material.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeviceSigningKey {
    seed: [u8; 32],
}

impl DeviceSigningKey {
    /// Deterministically derives an Ed25519 signing key from a 32-byte device root seed.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Crypto`] if HKDF expansion fails.
    pub fn from_device_seed(device_seed: &[u8; 32]) -> Result<Self> {
        let hkdf = Hkdf::<Sha512>::new(None, device_seed);
        let mut seed = [0u8; 32];
        hkdf.expand(ED25519_SEED_INFO, &mut seed)
            .map_err(|_| SubrosaError::Crypto("ed25519 seed expansion failed"))?;
        Ok(Self { seed })
    }

    /// Returns the 32-byte Ed25519 verifying public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        let sk = SigningKey::from_bytes(&self.seed);
        sk.verifying_key().to_bytes()
    }

    /// Signs `message` with Ed25519.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let sk = SigningKey::from_bytes(&self.seed);
        sk.sign(message).to_bytes()
    }

    /// Verifies an Ed25519 signature against `public_key`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Crypto`] if the public key or signature is invalid.
    pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<()> {
        let vk = VerifyingKey::from_bytes(public_key)
            .map_err(|_| SubrosaError::Crypto("invalid ed25519 public key"))?;
        let sig = Signature::from_bytes(signature);
        vk.verify(message, &sig)
            .map_err(|_| SubrosaError::Crypto("ed25519 signature verification failed"))
    }
}

impl fmt::Debug for DeviceSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceSigningKey")
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

fn derive_envelope_aead_key(
    ss_mlkem: &[u8],
    ss_x25519: &[u8],
    recipient_ek: &[u8],
    recipient_x25519: &[u8],
    ct_mlkem: &[u8],
    eph_x25519_pk: &[u8],
    version: u8,
) -> Result<[u8; 32]> {
    let mut ikm = Vec::with_capacity(ss_mlkem.len() + ss_x25519.len());
    ikm.extend_from_slice(ss_mlkem);
    ikm.extend_from_slice(ss_x25519);

    let salt = if version == RELAY_ENVELOPE_VERSION { RELAY_ENVELOPE_SALT } else { ENVELOPE_SALT };
    let hkdf = Hkdf::<Sha512>::new(Some(salt), &ikm);
    ikm.zeroize();

    let mut info = Vec::with_capacity(
        recipient_ek.len() + recipient_x25519.len() + ct_mlkem.len() + eph_x25519_pk.len() + 1,
    );
    info.extend_from_slice(recipient_ek);
    info.extend_from_slice(recipient_x25519);
    info.extend_from_slice(ct_mlkem);
    info.extend_from_slice(eph_x25519_pk);
    info.push(version);

    let mut key = [0u8; 32];
    hkdf.expand(&info, &mut key)
        .map_err(|_| SubrosaError::Crypto("envelope key expansion failed"))?;
    Ok(key)
}

/// Seals `plaintext` into a coarse-bucketed + randomized-jitter ML-KEM-1024 + X25519 + AES-256-GCM frame.
///
/// Payloads up to ~31.1 KB (covering read receipts, short and 16 KB text messages,
/// `TransportKeyUpdate`s, `InviteFetchRequest`s, and real PQ MLS `Commit`s with `UpdatePath`)
/// all map into the same randomized `{40 KiB, 44 KiB, 48 KiB}` bucket so block count does not
/// fingerprint ongoing chat traffic classes. Larger `Welcome` / multi-party handshake frames
/// map into `{80 KiB, 84 KiB, 88 KiB}` (or higher `40 KiB` multiples as group size `n` grows).
///
/// # Errors
/// Returns [`SubrosaError::Crypto`] or [`SubrosaError::Padding`] if encapsulation or sizing fails.
pub fn seal_pq_envelope(recipient: &PqTransportPublicKey, plaintext: &[u8]) -> Result<Vec<u8>> {
    seal_in_domain(recipient, plaintext, ENVELOPE_VERSION)
}

pub(crate) fn seal_relay_envelope(recipient: &PqTransportPublicKey, plaintext: &[u8]) -> Result<Vec<u8>> {
    seal_in_domain(recipient, plaintext, RELAY_ENVELOPE_VERSION)
}

fn seal_in_domain(recipient: &PqTransportPublicKey, plaintext: &[u8], version: u8) -> Result<Vec<u8>> {
    if recipient.mlkem1024_ek.len() != MLKEM1024_EK_LEN {
        return Err(SubrosaError::Crypto("invalid ml-kem-1024 public key length"));
    }
    let plaintext_len_u32 =
        u32::try_from(plaintext.len()).map_err(|_| SubrosaError::Padding("plaintext too large"))?;

    let min_total = ENVELOPE_OVERHEAD_LEN
        .checked_add(4)
        .and_then(|v| v.checked_add(plaintext.len()))
        .ok_or(SubrosaError::Padding("frame size overflow"))?;
    let block_count = compute_bucketed_block_count(min_total, unbiased_jitter_blocks())?;
    let total_wire_len = block_count
        .checked_mul(FRAME_BLOCK_SIZE)
        .ok_or(SubrosaError::Padding("block size overflow"))?;
    let inner_len = total_wire_len - ENVELOPE_OVERHEAD_LEN;

    let mut inner_buf = vec![0u8; inner_len];
    inner_buf[..4].copy_from_slice(&plaintext_len_u32.to_be_bytes());
    inner_buf[4..4 + plaintext.len()].copy_from_slice(plaintext);
    if 4 + plaintext.len() < inner_len {
        rand::rng().fill_bytes(&mut inner_buf[4 + plaintext.len()..]);
    }

    let ek = EncapsulationKey::<MlKem1024>::new_from_slice(&recipient.mlkem1024_ek)
        .map_err(|_| SubrosaError::Crypto("invalid ml-kem-1024 encapsulation key"))?;
    let (ct_mlkem, mut ss_mlkem) = ek.encapsulate();

    let ephemeral_secret = X25519StaticSecret::random();
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret).to_bytes();
    let recipient_x25519 = X25519PublicKey::from(recipient.x25519_pk);
    let ss_x25519 = ephemeral_secret.diffie_hellman(&recipient_x25519);
    if !ss_x25519.was_contributory() {
        return Err(SubrosaError::Crypto(
            "non-contributory x25519 shared secret",
        ));
    }

    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);

    let mut header = Vec::with_capacity(ENVELOPE_HEADER_LEN);
    header.push(version);
    header.extend_from_slice(ct_mlkem.as_slice());
    header.extend_from_slice(&ephemeral_public);
    header.extend_from_slice(&nonce_bytes);

    let mut k_aead = derive_envelope_aead_key(
        ss_mlkem.as_slice(),
        ss_x25519.as_bytes(),
        &recipient.mlkem1024_ek,
        &recipient.x25519_pk,
        ct_mlkem.as_slice(),
        &ephemeral_public,
        version,
    )?;
    ss_mlkem.zeroize();
    drop(ss_x25519);

    let cipher = Aes256Gcm::new((&k_aead).into());
    k_aead.zeroize();

    let ciphertext_res = cipher.encrypt(
        &Nonce::from(nonce_bytes),
        Payload {
            msg: &inner_buf,
            aad: &header,
        },
    );
    inner_buf.zeroize();
    nonce_bytes.zeroize();

    let ciphertext =
        ciphertext_res.map_err(|_| SubrosaError::Crypto("envelope encryption failed"))?;

    let mut frame = Vec::with_capacity(header.len() + ciphertext.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&ciphertext);
    debug_assert_eq!(frame.len(), total_wire_len);
    Ok(frame)
}

/// Decapsulates and decrypts a fixed-4-KB-aligned ML-KEM-1024 + X25519 + AES-256-GCM frame.
///
/// # Errors
/// Returns [`SubrosaError::Padding`] or [`SubrosaError::Crypto`] if frame alignment,
/// version, key encapsulation, or AEAD verification fails.
pub fn open_pq_envelope(recipient: &PqTransportKeypair, frame: &[u8]) -> Result<Vec<u8>> {
    open_in_domain(recipient, frame, ENVELOPE_VERSION)
}

pub(crate) fn open_relay_envelope(recipient: &PqTransportKeypair, frame: &[u8]) -> Result<Vec<u8>> {
    open_in_domain(recipient, frame, RELAY_ENVELOPE_VERSION)
}

fn open_in_domain(recipient: &PqTransportKeypair, frame: &[u8], expected_version: u8) -> Result<Vec<u8>> {
    if frame.is_empty() || !frame.len().is_multiple_of(FRAME_BLOCK_SIZE) {
        return Err(SubrosaError::Padding(
            "wire frame is not aligned to 4096-byte blocks",
        ));
    }
    if frame.len() <= ENVELOPE_OVERHEAD_LEN {
        return Err(SubrosaError::Crypto("wire frame shorter than header"));
    }
    let (header, ciphertext) = frame.split_at(ENVELOPE_HEADER_LEN);
    let version = header[0];
    if version != expected_version {
        return Err(SubrosaError::Crypto("unsupported envelope version"));
    }

    let ct_mlkem_slice = &header[1..=MLKEM1024_CT_LEN];
    let eph_x25519_slice = &header[1 + MLKEM1024_CT_LEN..1 + MLKEM1024_CT_LEN + X25519_PK_LEN];
    let nonce_slice = &header[1 + MLKEM1024_CT_LEN + X25519_PK_LEN..ENVELOPE_HEADER_LEN];

    let eph_x25519_arr: [u8; X25519_PK_LEN] = eph_x25519_slice
        .try_into()
        .map_err(|_| SubrosaError::Crypto("invalid ephemeral x25519 key"))?;
    let nonce_arr: [u8; AES_GCM_NONCE_LEN] = nonce_slice
        .try_into()
        .map_err(|_| SubrosaError::Crypto("invalid aes-gcm nonce"))?;

    let (dk, _) = MlKem1024::from_seed(&MlKemSeed::from(recipient.mlkem_seed));
    let mut ss_mlkem = dk
        .decapsulate_slice(ct_mlkem_slice)
        .map_err(|_| SubrosaError::Crypto("ml-kem decapsulation failed"))?;

    let static_sk = X25519StaticSecret::from(recipient.x25519_sk);
    let eph_pk = X25519PublicKey::from(eph_x25519_arr);
    let ss_x25519 = static_sk.diffie_hellman(&eph_pk);
    if !ss_x25519.was_contributory() {
        return Err(SubrosaError::Crypto(
            "non-contributory x25519 shared secret",
        ));
    }

    let mut k_aead = derive_envelope_aead_key(
        ss_mlkem.as_slice(),
        ss_x25519.as_bytes(),
        &recipient.public.mlkem1024_ek,
        &recipient.public.x25519_pk,
        ct_mlkem_slice,
        eph_x25519_slice,
        version,
    )?;
    ss_mlkem.zeroize();
    drop(ss_x25519);

    let cipher = Aes256Gcm::new((&k_aead).into());
    k_aead.zeroize();

    let mut inner_buf = cipher
        .decrypt(
            &Nonce::from(nonce_arr),
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| SubrosaError::Crypto("envelope authentication failed"))?;

    if inner_buf.len() < 4 {
        inner_buf.zeroize();
        return Err(SubrosaError::Padding("inner buffer too short"));
    }
    let len_bytes: [u8; 4] = inner_buf[..4]
        .try_into()
        .map_err(|_| SubrosaError::Padding("missing inner length"))?;
    let plaintext_len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| SubrosaError::Padding("invalid inner length"))?;
    let end = 4usize
        .checked_add(plaintext_len)
        .ok_or(SubrosaError::Padding("inner length overflow"))?;
    if end > inner_buf.len() {
        inner_buf.zeroize();
        return Err(SubrosaError::Padding("inner length exceeds decrypted block"));
    }

    let plaintext = inner_buf[4..end].to_vec();
    inner_buf.zeroize();
    Ok(plaintext)
}

/// Packs a serialized `WireEnvelope` JSON payload with [`JIT_UNSEALED_MAGIC`] aligned to
/// 4,096-byte blocks for encrypted at-rest storage inside `SQLCipher`'s `outbound_queue`.
///
/// # Errors
/// Returns [`SubrosaError::Padding`] if length overflows or padding fails.
pub fn pack_jit_outbound_payload(envelope_json: &[u8]) -> Result<Vec<u8>> {
    let mut tagged = Vec::with_capacity(JIT_UNSEALED_MAGIC.len() + envelope_json.len());
    tagged.extend_from_slice(&JIT_UNSEALED_MAGIC);
    tagged.extend_from_slice(envelope_json);
    let out = pad_to_block_size(&tagged)?;
    tagged.zeroize();
    Ok(out)
}

/// Extracts the inner serialized `WireEnvelope` bytes if `stored` carries [`JIT_UNSEALED_MAGIC`],
/// returning `Ok(None)` when `stored` is already a sealed outer PQ wire frame.
///
/// # Errors
/// Returns [`SubrosaError::Padding`] if block alignment or length prefix is malformed.
pub fn try_unpack_jit_outbound_payload(stored: &[u8]) -> Result<Option<Vec<u8>>> {
    Ok(jit_envelope_bytes(stored)?.map(<[u8]>::to_vec))
}

/// Borrows the queued envelope directly out of its padded database record.
///
/// # Errors
/// Returns an error for a malformed tagged record.
pub fn jit_envelope_bytes(stored: &[u8]) -> Result<Option<&[u8]>> {
    if stored.len() < 8 || stored[4..8] != JIT_UNSEALED_MAGIC {
        return Ok(None);
    }
    let unpadded = unpadded_slice(stored)?;
    if !unpadded.starts_with(&JIT_UNSEALED_MAGIC) {
        return Ok(None);
    }
    Ok(Some(&unpadded[JIT_UNSEALED_MAGIC.len()..]))
}

/// Number of five-digit groups in a safety number.
pub const SAFETY_NUMBER_GROUPS: usize = 6;

/// Derives the symmetric out-of-band safety number from two pinned `Root-Identity-Public-Keys`.
///
/// Six groups of five digits (about 100 bits) make it infeasible to grind a substitute root
/// key that yields the same number, unlike the earlier 8-digit code (about 27 bits).
#[must_use]
pub fn compute_verification_code(pk_a: &[u8], pk_b: &[u8]) -> String {
    let (first, second) = if pk_a <= pk_b {
        (pk_a, pk_b)
    } else {
        (pk_b, pk_a)
    };
    let mut hasher = Sha512::new();
    hasher.update(b"subrosa-verify-cnsa2-v3");
    hasher.update((first.len() as u64).to_be_bytes());
    hasher.update(first);
    hasher.update((second.len() as u64).to_be_bytes());
    hasher.update(second);
    let digest = hasher.finalize();

    digest
        .as_chunks::<5>()
        .0
        .iter()
        .take(SAFETY_NUMBER_GROUPS)
        .map(|chunk| {
            let value = chunk
                .iter()
                .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
            format!("{:05}", value % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Constant-time comparison for manual verification codes.
#[must_use]
pub fn verify_code_constant_time(expected: &str, provided: &str) -> bool {
    let a = expected.as_bytes();
    let b = provided.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_respects_exact_4kb_boundaries() -> Result<()> {
        for len in [0usize, 1, 4091, 4092, 4093, 8188, 8189] {
            let input = vec![0xABu8; len];
            let padded = pad_to_block_size(&input)?;
            assert_ne!(padded, [] as [u8; 0]);
            assert_eq!(padded.len() % FRAME_BLOCK_SIZE, 0);
            if len <= 4092 {
                assert_eq!(padded.len(), 4096);
            } else if len <= 8188 {
                assert_eq!(padded.len(), 8192);
            } else {
                assert_eq!(padded.len(), 12288);
            }
            let recovered = unpad_from_block_size(&padded)?;
            assert_eq!(recovered, input);
        }

        assert!(matches!(
            unpad_from_block_size(&[0u8; 4095]),
            Err(SubrosaError::Padding(_))
        ));
        assert!(matches!(
            unpad_from_block_size(&[]),
            Err(SubrosaError::Padding(_))
        ));
        Ok(())
    }

    #[test]
    fn pq_hybrid_envelope_roundtrip_and_tamper_rejection() -> Result<()> {
        let alice = PqTransportKeypair::from_device_seed(&[0x01u8; 32])?;
        let wrong_recipient = PqTransportKeypair::from_device_seed(&[0x02u8; 32])?;

        for msg in [
            b"".as_slice(),
            b"hello subrosa".as_slice(),
            &vec![0x5Cu8; 3000],
        ] {
            let wire = seal_pq_envelope(alice.public_key(), msg)?;
            assert_eq!(wire.len() % FRAME_BLOCK_SIZE, 0);

            let decrypted = open_pq_envelope(&alice, &wire)?;
            assert_eq!(decrypted, msg);

            assert!(matches!(
                open_pq_envelope(&wrong_recipient, &wire),
                Err(SubrosaError::Crypto(_))
            ));

            // Flip a bit in header (version, ct_mlkem, eph_x25519, nonce) and ciphertext/tag
            for pos in [0, 10, 1575, 1605, ENVELOPE_HEADER_LEN + 5, wire.len() - 1] {
                let mut tampered = wire.clone();
                tampered[pos] ^= 0x01;
                assert!(
                    open_pq_envelope(&alice, &tampered).is_err(),
                    "tamper at offset {pos} unexpectedly succeeded"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn ed25519_and_verification_code_work_deterministically() -> Result<()> {
        let signing = DeviceSigningKey::from_device_seed(&[0x77u8; 32])?;
        let pk = signing.public_key_bytes();
        let sig = signing.sign(b"subrosa-device-binding");
        DeviceSigningKey::verify(&pk, b"subrosa-device-binding", &sig)?;
        assert!(DeviceSigningKey::verify(&pk, b"tampered", &sig).is_err());

        let dbg = format!("{signing:?}");
        assert!(dbg.contains("[REDACTED]"));

        let code_ab = compute_verification_code(&[1, 2, 3], &[4, 5, 6]);
        let code_ba = compute_verification_code(&[4, 5, 6], &[1, 2, 3]);
        assert_eq!(code_ab, code_ba);
        assert_eq!(code_ab.len(), SAFETY_NUMBER_GROUPS * 6 - 1);
        assert_eq!(code_ab.split(' ').count(), SAFETY_NUMBER_GROUPS);
        assert!(code_ab.split(' ').all(|g| g.len() == 5 && g.bytes().all(|b| b.is_ascii_digit())));
        assert!(verify_code_constant_time(&code_ab, &code_ba));
        assert!(!verify_code_constant_time(&code_ab, "00000 00000 00000 00000 00000 00000"));
        Ok(())
    }

    #[test]
    fn rejects_non_contributory_x25519_keys() -> Result<()> {
        let alice = PqTransportKeypair::from_device_seed(&[0x33u8; 32])?;
        let mut weak_pk = alice.public_key().clone();
        weak_pk.x25519_pk = [0u8; X25519_PK_LEN];
        assert!(matches!(
            seal_pq_envelope(&weak_pk, b"reject low order"),
            Err(SubrosaError::Crypto(_))
        ));

        let mut valid_wire = seal_pq_envelope(alice.public_key(), b"tamper eph pk")?;
        let eph_start = 1 + MLKEM1024_CT_LEN;
        valid_wire[eph_start..eph_start + X25519_PK_LEN].fill(0);
        assert!(matches!(
            open_pq_envelope(&alice, &valid_wire),
            Err(SubrosaError::Crypto(_))
        ));
        Ok(())
    }

    #[test]
    fn bucketed_randomized_envelope_hides_frame_classes() -> Result<()> {
        let alice = PqTransportKeypair::from_device_seed(&[0x55u8; 32])?;
        let mut observed_sizes = std::collections::BTreeSet::new();

        // Tiny receipt (~80 B), short text + ML-DSA-87 (~6.5 KB), and real PQ Commit (~22 KB)
        // must all map exclusively into {40 KiB, 44 KiB, 48 KiB}.
        for payload_len in [80usize, 6_500, 22_500] {
            let payload = vec![0x42u8; payload_len];
            for _ in 0..16 {
                let wire = seal_pq_envelope(alice.public_key(), &payload)?;
                assert!(
                    matches!(wire.len(), 40_960 | 45_056 | 49_152),
                    "unexpected wire size {} for payload_len {payload_len}",
                    wire.len()
                );
                observed_sizes.insert(wire.len());
                assert_eq!(open_pq_envelope(&alice, &wire)?, payload);
            }
        }
        // Across 48 independent seals, random jitter should hit > 1 distinct bucket size.
        assert!(observed_sizes.len() >= 2);

        // Pre-handshake bucketed padding matches the exact same size set.
        let pre = pad_to_randomized_bucket(b"invite-fetch")?;
        assert!(matches!(pre.len(), 40_960 | 45_056 | 49_152));
        assert_eq!(unpad_from_block_size(&pre)?, b"invite-fetch");
        Ok(())
    }
}
