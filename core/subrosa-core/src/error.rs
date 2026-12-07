//! Sanitized error types for `subrosa-core`.
//!
//! Error messages intentionally omit secret keys, passwords, nonces,
//! endpoint handles, and plaintext message contents.

use thiserror::Error;

/// Crate-wide result alias.
pub type Result<T> = std::result::Result<T, SubrosaError>;

/// Top-level error enum returned across `subrosa-core`.
#[derive(Debug, Error)]
pub enum SubrosaError {
    /// Master password failed to unlock the local encrypted store.
    #[error("authentication failed while unlocking local store")]
    InvalidMasterPassword,

    /// Keystore derivation or seed wrapping error.
    #[error("keystore operation failed: {0}")]
    Keystore(&'static str),

    /// Cryptographic encapsulation, AEAD, or signature error.
    #[error("cryptographic operation failed: {0}")]
    Crypto(&'static str),

    /// Fixed-block padding or frame size invariant violation.
    #[error("frame padding error: {0}")]
    Padding(&'static str),

    /// Encrypted `SQLCipher` storage or migration error.
    #[error("storage error: {0}")]
    Storage(String),

    /// MLS group protocol or fork-resolution error.
    #[error("group protocol error: {0}")]
    Mls(String),

    /// Overlay transport connection or listener error.
    #[error("transport error: {0}")]
    Transport(String),

    /// Upstream HTTP CONNECT proxy configuration error.
    #[error("proxy configuration error: {0}")]
    ProxyConfig(&'static str),

    /// Bridge or pluggable transport configuration error.
    #[error("bridge configuration error: {0}")]
    BridgeConfig(&'static str),

    /// Invalid or non-overlay peer endpoint handle.
    #[error("invalid peer endpoint handle")]
    InvalidEndpoint,

    /// Persistent offline queue state transition error.
    #[error("queue error: {0}")]
    Queue(&'static str),

    /// Requested Phase 2 hardware keystore backend is not active on this build.
    #[error("unsupported keystore backend: {0}")]
    UnsupportedKeystoreBackend(&'static str),

    /// Wire or JSON serialization error.
    #[error("serialization error: {0}")]
    Serialization(&'static str),

    #[error("{0}")]
    FileTransfer(&'static str),

    /// Vom Nutzer auslösbare, verständliche Ablehnung.
    #[error("{0}")]
    Rejected(&'static str),

    /// Filesystem or OS I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for SubrosaError {
    fn from(err: rusqlite::Error) -> Self {
        // Details bleiben für Logs und Diagnose erhalten; `sanitize_user_error` filtert sie für die UI.
        Self::Storage(err.to_string())
    }
}
