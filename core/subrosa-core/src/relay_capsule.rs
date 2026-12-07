//! Empfängerhülle und halterspezifische Ablage-Kennung des Kreis-Protokolls.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    crypto::{
        PqTransportKeypair, PqTransportPublicKey, decode_wire, encode_wire, open_relay_envelope,
        seal_relay_envelope,
    },
    error::{Result, SubrosaError},
};

/// Maximale Aufbewahrungsfrist in Sekunden.
pub const RETENTION: i64 = 14 * 86_400;
/// Maximale Abweichung zwischen Geräteuhren bei der Fristprüfung.
pub const CLOCK_SKEW: i64 = 300;
/// Größte zulässige Kapsel einschließlich Padding.
pub const MAX_CAPSULE: usize = 1_179_648;

/// Halterspezifischer Bucket für einen UTC-Tag.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Bucket {
    /// UTC-Tag seit Unix-Epoche.
    pub day: i64,
    /// Anzahl verwendeter Bits.
    pub bits: u8,
    /// Kurze Ablage-Kennung.
    pub number: u16,
}

impl Bucket {
    /// Leitet die Kennung aus dem Schlüssel dieses Halters ab.
    ///
    /// # Errors
    /// Eine Bitbreite über zwölf wird abgewiesen.
    pub fn derive(key: &[u8; 32], day: i64, bits: u8) -> Result<Self> {
        if bits > 12 {
            return Err(SubrosaError::Serialization("invalid bucket width"));
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(key)
            .map_err(|_| SubrosaError::Crypto("invalid relay bucket key"))?;
        mac.update(b"subrosa-relay-bucket-v1");
        mac.update(&day.to_be_bytes());
        let hash = mac.finalize().into_bytes();
        let number = u16::from_be_bytes([hash[0], hash[1]]) >> (16 - u32::from(bits.max(1)));
        Ok(Self {
            day,
            bits,
            number: if bits == 0 { 0 } else { number },
        })
    }
}

/// Authentifizierter Inhalt der anonymen Kapsel.
#[derive(Serialize, Deserialize)]
pub struct RelayCapsule {
    /// Ursprüngliches Gerät, das die Kopie als Kreis-Auftrag erstellt hat.
    pub sender_device: String,
    /// Zielgerät innerhalb des Ciphertexts.
    pub target_device: String,
    /// Zeitgrenze für Wiedereinlieferung und Empfang.
    pub expires_at: i64,
    /// Unveränderte serialisierte MLS-Transportnachricht.
    #[serde(with = "serde_bytes")]
    pub wire: Vec<u8>,
}

impl RelayCapsule {
    /// Kapselt einen Zustellauftrag unabhängig vom Halter und Bucket.
    ///
    /// # Errors
    /// Meldet Verschlüsselungs- und Größenfehler.
    pub fn seal(&self, recipient: &PqTransportPublicKey) -> Result<Vec<u8>> {
        let wire = Zeroizing::new(encode_wire(self)?);
        if self.wire.len() > crate::transport::MAX_WIRE_FRAME_BYTES {
            return Err(SubrosaError::Padding("oversize relay payload"));
        }
        let sealed = seal_relay_envelope(recipient, &wire)?;
        if sealed.len() > MAX_CAPSULE {
            return Err(SubrosaError::Padding("oversize relay capsule"));
        }
        Ok(sealed)
    }

    /// Öffnet die Kapsel für das vorgesehene Gerät.
    ///
    /// # Errors
    /// Meldet fehlerhafte, abgelaufene und für andere Geräte bestimmte Kapseln.
    pub fn open(key: &PqTransportKeypair, capsule: &[u8], device: &str, now: i64) -> Result<Self> {
        if capsule.len() > MAX_CAPSULE {
            return Err(SubrosaError::Padding("oversize relay capsule"));
        }
        let bytes = Zeroizing::new(open_relay_envelope(key, capsule)?);
        let payload: Self = decode_wire(&bytes)?;
        if payload.target_device != device
            || payload.expires_at <= now
            || payload.expires_at.saturating_sub(now) > RETENTION + CLOCK_SKEW
            || payload.wire.len() > crate::transport::MAX_WIRE_FRAME_BYTES
        {
            return Err(SubrosaError::Serialization("invalid relay capsule"));
        }
        Ok(payload)
    }
}

impl std::fmt::Debug for RelayCapsule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayCapsule")
            .field("len", &self.wire.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::open_pq_envelope;

    #[test]
    fn capsule_uses_neither_holder_nor_transport_domain() -> Result<()> {
        let key = PqTransportKeypair::generate_random()?;
        let foreign_key = PqTransportKeypair::generate_random()?;
        let capsule = RelayCapsule {
            sender_device: "sender".into(),
            target_device: "ziel".into(),
            expires_at: 20,
            wire: b"test-frame".to_vec(),
        }
        .seal(key.public_key())?;
        assert!(open_pq_envelope(&key, &capsule).is_err());
        assert!(RelayCapsule::open(&foreign_key, &capsule, "ziel", 10).is_err());
        assert!(RelayCapsule::open(&key, &capsule, "fremd", 10).is_err());
        assert!(RelayCapsule::open(&key, &capsule, "ziel", 20).is_err());
        assert_eq!(
            RelayCapsule::open(&key, &capsule, "ziel", 10)?.wire,
            b"test-frame"
        );
        Ok(())
    }

    #[test]
    fn buckets_are_shared_only_at_zero_bits() -> Result<()> {
        let start = Bucket::derive(&[42; 32], 1, 12)?;
        assert_ne!(start.number, Bucket::derive(&[43; 32], 1, 12)?.number);
        assert_ne!(start.number, Bucket::derive(&[42; 32], 2, 12)?.number);
        assert_eq!(Bucket::derive(&[42; 32], 1, 0)?.number, 0);
        assert!(Bucket::derive(&[42; 32], 1, 13).is_err());
        Ok(())
    }
}
