//! Subrosa Core — serverless, post-quantum hybrid, group-first messaging engine.
//!
//! All cryptography, MLS group state, encrypted `SQLCipher` persistence,
//! offline queue scheduling, and Tor / Pluggable Transport / HTTP CONNECT proxy
//! networking reside in this crate.

pub mod api;
pub mod backup;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod identity;
pub mod keystore;
pub mod mls;
pub mod profile_slots;
pub mod queue;
pub mod relay_capsule;
pub mod storage;
pub mod transport;

#[allow(
    unsafe_code,
    clippy::all,
    clippy::pedantic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    missing_debug_implementations
)]
mod frb_generated;
