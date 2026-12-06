# Subrosa

**Serverless, post-quantum (NSA CNSA 2.0+ / BSI Hybrid) peer-to-peer text messenger over embedded Tor v3 Onion Services — with a Rust core and a thin Flutter UI.**

[![Rust Edition 2024](https://img.shields.io/badge/Rust-2024%20(%E2%89%A5%201.92)-000000?logo=rust)](Cargo.toml)
[![Flutter UI](https://img.shields.io/badge/Flutter-3.50%2B-02569B?logo=flutter)](app/pubspec.yaml)
[![Cryptography](https://img.shields.io/badge/Crypto-NSA%20CNSA%202.0%2B%20%2F%20BSI%20Hybrid-1f6feb)](docs/SECURITY.md)
[![Transport](https://img.shields.io/badge/Transport-Embedded%20Arti%200.49%20(Tor%20v3)-7e57c2)](core/subrosa-core/Cargo.toml)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-green)](LICENSE-MIT)
[![Status](https://img.shields.io/badge/Status-Private%20Preview%20%2F%20Alpha-orange)](#honest-threat-model-non-goals--current-limitations)

---

## Overview & Design Philosophy

Subrosa is designed from first principles to eliminate central servers, social graphs, and metadata leakage:

- **Zero Central Infrastructure:** No relay servers, no discovery directories, no cloud backup servers, and no APNs/FCM push gateways. Devices communicate directly peer-to-peer over ephemeral 3-hop circuits via an embedded [Arti](https://gitlab.torproject.org/tpo/core/arti) Tor client and Tor v3 Onion Services.
- **Zero Identifying Registration Data:** No phone numbers, email addresses, global usernames, or OS contact-book access. Identities are generated 100% locally and offline.
- **Post-Quantum Defense-in-Depth:** Every message and handshake is protected by **two independent PQ layers** — an inner RFC 9420 MLS group session (`MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87`) wrapped inside an outer hybrid `ML-KEM-1024 + X25519` + `AES-256-GCM` envelope padded uniformly to 4,096 bytes.
- **Strict Text-Only Scope:** Only plain text messages and encrypted control/receipt envelopes exist. Images, file attachments, audio/video codecs, link previews, WebViews, and external media parsers are intentionally excluded to minimize parser attack surface and preserve uniform traffic shaping.
- **Hard Separation of Concerns:** 100% of cryptography, MLS state, SQLCipher storage, queueing, and networking lives inside [`core/subrosa-core`](core/subrosa-core). The Flutter frontend in [`app/`](app/) contains zero cryptographic, SQL, or protocol logic.

---

## Download & Quick Install (macOS Apple Silicon)

Pre-built, ad-hoc signed macOS releases (`arm64`) are published under [**GitHub Releases**](https://github.com/McCryptoX/Subrosa/releases). The bundle statically embeds `libsubrosa_core.dylib` (`liblzma`, `SQLCipher`, and `OpenSSL`) as well as `subrosa-pt` — **no Homebrew or developer tools are required to run it**.

1. Download **`Subrosa-macos-arm64.zip`** and **`SHA256SUMS.txt`** from the latest release.
2. Open **Terminal** in your Downloads folder (`cd ~/Downloads`) and run:

```zsh
# 1. Verify integrity (recommended)
shasum -a 256 -c SHA256SUMS.txt

# 2. Extract the app bundle
unzip Subrosa-macos-arm64.zip

# 3. Remove the macOS Gatekeeper quarantine attribute (ad-hoc signed build)
xattr -cr Subrosa.app

# 4. Optional: move into Applications and launch
mv Subrosa.app /Applications/
open /Applications/Subrosa.app
```

> [!NOTE]
> **Why `xattr -cr Subrosa.app` is needed:** Because Subrosa is ad-hoc signed (without a paid Apple Developer ID notarization certificate), macOS Gatekeeper flags downloaded `.zip` archives with a `com.apple.quarantine` attribute. Clearing that attribute allows `Subrosa.app` to launch cleanly. If macOS still prompts on first launch, right-click `Subrosa.app` → **Open**, or allow it once via **System Settings → Privacy & Security → Open Anyway**.

- **First Launch:** Choose a local display name and set a master passphrase (you can optionally store it in the **macOS Keychain** for automatic unlock).
- **Menu Bar & Background Mode:** Closing the window or pressing `Cmd+Q` hides Subrosa to the macOS menu bar while keeping your overlay circuits active. Use the menu bar icon (`Beenden`) to quit completely.

---

## System Architecture

```mermaid
flowchart TB
    subgraph UI["Thin Client Layer (app/ - Flutter & macOS Native Shell)"]
        Screens["UnlockScreen / HomeScreen / Dialogs<br/>(Strict OpSec UI Naming, Zero Crypto/SQL)"]
        DesktopShell["macOS DesktopShell (AppDelegate.swift)<br/>Keychain Auto-Unlock, Hide-to-Background,<br/>Animated Menu Bar NSStatusItem + Badge"]
    end

    subgraph FFI["Typed FFI Boundary (flutter_rust_bridge v2.13)"]
        Bridge["libsubrosa_core (api.rs &lt;-&gt; api.dart)<br/>No Private Keys, Passwords, or .onion Handles Exposed"]
    end

    subgraph Core["Rust Core Engine (core/subrosa-core - unsafe_code = deny)"]
        API["api.rs<br/>Non-blocking Lock Handoff &amp; Session Lifecycle"]
        Engine["engine.rs<br/>Invites, Handshakes, Messaging, Receipts, Re-Sync"]
        MLS["mls.rs (OpenMLS PQ)<br/>MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87<br/>Serverless Tie-Breaker &amp; Safe Fork Policy"]
        Crypto["crypto.rs<br/>ML-KEM-1024 + X25519 Outer Envelope,<br/>HKDF-SHA512, AES-256-GCM, 4 KB Padding"]
        Identity["identity.rs<br/>Two-Tier Keys (Ed25519 + ML-DSA-87 Root Key),<br/>DeviceCert v2, Single-Use Invites"]
        Backup["backup.rs<br/>*.subrosa-backup (Argon2id 128 MiB + AES-256-GCM)<br/>&amp; Silent Peer Re-Sync"]
        Queue["queue.rs<br/>Persistent Offline Retry Queue (4 KB CHECK)"]
        Storage["storage.rs<br/>Unified SQLCipher AES-256 + HMAC_SHA512<br/>+ OpenMLS SQLite Provider (Migrations 0001-0004)"]
        Transport["transport.rs<br/>Arti 0.49 Tor v3 Onion Service &amp; Client,<br/>CGNAT Keepalive, HTTP CONNECT Auth Adapter,<br/>Pluggable Transports (subrosa-pt / lyrebird)"]
    end

    subgraph Network["Overlay Network (Zero Clearnet Fallback)"]
        Tor["3-Hop Tor v3 Circuits &amp; Onion Services<br/>Optional Bridges: WebTunnel / obfs4 / Snowflake"]
    end

    Screens --> DesktopShell
    Screens --> Bridge
    Bridge --> API
    API --> Engine
    Engine --> MLS
    Engine --> Crypto
    Engine --> Identity
    Engine --> Backup
    Engine --> Queue
    Engine --> Storage
    Engine --> Transport
    MLS --> Storage
    Queue --> Storage
    Transport --> Tor
```

---

## Core Features

### 1. Zero-Metadata Local Identity & Single-Use Invites
- **100% Offline Account Creation:** Creates a local `RootIdentityKey`, device cryptographic identity, and encrypted SQLCipher database without contacting any remote server.
- **Rotatable Invite Onion Service:** Separates the long-lived chat Onion endpoint from a dedicated, ephemeral invite listener (`invite-hs-<generation>`) that only runs while unconsumed invites exist and rotates automatically.
- **256-Bit Single-Use Invite Secrets:** Each invite (copyable token or QR payload) binds a one-time random 256-bit `invite_secret`, a 24-hour expiration (`expires_at`), and an initial post-quantum MLS `KeyPackage`.
- **Silent Transport-Level Drop:** Handshake frames with missing, expired, or already-consumed `invite_secret` values are dropped silently with no ACK and no oracle response.
- **Out-of-Band MITM Verification:** Contacts can compare an 8-digit verification code and deterministic 4-emoji fingerprint (derived from pinned hybrid Root Identity public keys) and mark each other `verified`.

### 2. 1:1 & Serverless 3+ Person Group Chats
- **RFC 9420 MLS without a Delivery Service:** Full-mesh peer-to-peer MLS groups supporting both 1:1 conversations and multi-party groups (3+ participants) created and managed directly from the UI.
- **Deterministic Conflict & Fork Resolution:** Concurrent commits over asynchronous Onion circuits are resolved deterministically via epoch tie-breaking and a 60-second leader cooldown against reboot storms.
- **Safe Membership-Change Policy:** If a pending message originated on a losing fork branch and the winning branch modified group membership (`Add` / `Remove`), Subrosa refuses silent auto-re-encryption and marks the message `paused_membership_changed` so the user explicitly chooses whether to send to the updated group or discard it.

### 3. End-to-End Encrypted Delivery & Read Receipts
- **Encrypted Receipt Envelopes:** Delivery is tracked upon peer transport ACK (`delivered_at`), and read confirmation is transmitted as an encrypted `WireEnvelope::ReadReceipt` inside the MLS session (`read_at`) — padded to the exact same 4,096-byte frame size.
- **Interactive Status Indicators:** Outgoing messages display status checkmarks (`✓` queued/sent, `✓✓` delivered, blue `✓✓` read). Clicking the status opens the **Nachrichtenstatus** dialog showing exact timestamps for **Gesehen**, **Zugestellt**, and **Gesendet**.
- **Reciprocal Privacy Toggle:** Under **Profil & Datenschutz**, users can toggle **Lesebestätigungen senden** on or off (Signal/Threema reciprocity model). When turned off, no outgoing read receipts are sent and incoming read timestamps are neither persisted nor surfaced as blue checkmarks (while MLS frames still decrypt normally to keep the secret tree synchronized).

### 4. Clean Contact & Conversation Deletion
- Atomic local SQLCipher deletion wipes conversation history, queue entries, contact records, and MLS group state, while cryptographically rejecting future frames from deleted peers.

### 5. Two-Tier Keys, Encrypted Backups & Silent Re-Sync
- **Two-Tier Key Hierarchy:**
  - **Root Identity Key (`Ed25519 + ML-DSA-87`, 2,624-byte combined public key):** Long-term trust anchor pinned by peers. Kept locked at rest and only briefly unlocked for contact trust verification, signing `DeviceCert` v2 records, device revocation, or backup export, then immediately zeroized.
  - **Device Keys & MLS Leaf Keys (`Ed25519`, `X25519`, `ML-KEM-1024`, `ML-DSA-87`):** Installation-specific keys authorized by a dual-signed `DeviceCert` v2 containing a monotonic `sequence_number`.
- **Portable Encrypted Backups (`*.subrosa-backup`):** Encrypted with **Argon2id** (`128 MiB`, `t = 4`, `p = 4`) + **HKDF-SHA512** + **AES-256-GCM** with full header AAD binding. Contains the Root Identity seed, contact/group directory, Onion identity seed (for single-device replacement), and optional text history — **never** ephemeral MLS ratchet keys.
- **Silent Re-Sync After Reinstall:** Restoring a backup generates fresh device/MLS keys, increments `sequence_number`, and dispatches signed `WireEnvelope::Reconnect` envelopes. Contacts verify the signature against the pinned Root Key and enforce strict sequence monotonicity, replacing the old device leaf automatically without invalidating `verified` status.

### 6. Resilient Transport (CGNAT, Cellular, Corporate Proxies & DPI)
- **Embedded Arti (`0.49.0`) + Watchdog:** Manages Tor directory bootstrap, v3 Onion Service publication, and automatic recovery/keepalive tuned for mobile hotspots, cellular networks, and aggressive CGNAT timeouts.
- **Pluggable Transports (`subrosa-pt` / `lyrebird`):** Supports `Direct`, `WebTunnel`, `obfs4`, and `Snowflake` bridges with watchdog auto-restart.
- **Authenticated HTTP CONNECT Proxies:** Full corporate proxy support including a loopback `127.0.0.1` Basic-Auth adapter working around `tor-chanmgr 0.49.0` header redaction in `Direct` mode.
- **Live Overlay Circuit Monitor:** Built-in UI telemetry modal visualizing 3-hop circuit state, bootstrap progress, 4-KB padded byte counters, queue depth, and redacted live event logs.

### 7. macOS Desktop Integration & Strict UI OpSec
- **Keychain Auto-Unlock & Background Mode:** Optional macOS Keychain storage unlocks the local database seamlessly on launch. Closing the window or pressing `Cmd+Q` hides Subrosa to the background while keeping Tor circuits active (explicit quit remains available via the menu bar).
- **Live Menu Bar Status Item:** Custom native `NSStatusItem` (`AppDelegate.swift`) indicates active background networking, syncing/sending activity, and unread incoming message counts.
- **OpSec Naming Enforcement:** Automated widget tests (`app/test/widget_test.dart`) and CI checks verify that sensitive terms (`tor`, `onion`, `crypto`, `secret`, `vault`) never appear in user-facing UI strings, app bundle metadata, or binary/process names (`org.subrosa.app`, `subrosa-pt`).

---

## Cryptographic & Standards Matrix (NSA CNSA 2.0+ & BSI TR-02102-1)

| Layer | Standard / Target | Implementation in `core/subrosa-core` |
| :--- | :--- | :--- |
| **Outer Hybrid KEM** | NSA CNSA 2.0+ & BSI TR-02102-1 (2026-01) Hybrid | `ML-KEM-1024` (FIPS 203) + `X25519` (RFC 7748 with explicit `was_contributory()` small-subgroup check) combined via `HKDF-SHA512` binding both public keys, ciphertexts, and frame version (`crypto.rs`) |
| **Group Messaging & PFS/PCS** | RFC 9420 MLS + PQ Draft | `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` (`0x0906`) via OpenMLS + Libcrux crypto provider (`mls.rs`) |
| **Hybrid Root & Cert Signatures** | BSI Hybrid + FIPS 204 | Dual signature `Ed25519 + ML-DSA-87` required on `RootIdentityKey` and `DeviceCert` v2; `ML-DSA-87` inside MLS epochs (`identity.rs`) |
| **Symmetric AEAD** | 256-bit AEAD | `AES-256-GCM` with CSPRNG 96-bit nonces, 128-bit tags, and full header AAD across outer envelopes, keystore wrapping, and backups (`crypto.rs`, `keystore.rs`, `backup.rs`) |
| **Traffic Analysis Padding** | Uniform Packet Sizing | Mandatory **4,096-byte (4 KB)** padding on all framed envelopes, enforced even at the SQLite `outbound_queue` `CHECK` constraint level (`0001_initial.sql`, `crypto.rs`) |
| **Database at Rest** | Encrypted Embedded Storage | `SQLCipher` (`AES-256-CBC`, pinned `HMAC_SHA512`, `PBKDF2_HMAC_SHA512`, `cipher_page_size = 4096`, `secure_delete = ON`) sharing one connection with OpenMLS (`storage.rs`) |
| **Password Key Derivation** | Memory-Hard KDF | `Argon2id` (`64 MiB`, `t = 3`, `p = 4` for local keystore; `128 MiB`, `t = 4`, `p = 4` for `*.subrosa-backup`) with 256-bit random salts (`keystore.rs`, `backup.rs`) |
| **Memory & Log Hygiene** | Zero-Leak Rust Discipline | `unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `zeroize::ZeroizeOnDrop`, `secrecy::SecretBox`, `subtle::ConstantTimeEq`, custom redacted `Debug` impls (`Cargo.toml`, `error.rs`) |

---

## Honest Threat Model, Non-Goals & Current Limitations

Transparency about what Subrosa **does not** protect against today:

1. **Tor Transport Layer:** While all end-to-end payloads, handshakes, and device certificates are post-quantum protected (`ML-KEM-1024` + `ML-DSA-87`), the underlying Tor overlay network (`arti-client 0.49.0`) still uses classical `Curve25519` / `Ed25519` (`ntor`) for circuit hops.
2. **Pre-1.0 / RC Dependencies & Audits:** `openmls 0.10.0-rc.1` (and companion `-rc.1` crates) is used until `openmls 0.10.0` final releases (committed RC exit policy in [`docs/SECURITY.md`](docs/SECURITY.md)). Subrosa currently holds **no** formal FIPS-140-3 validation and has **not** yet undergone an independent external security audit. Three transitive crate advisories are explicitly documented with mitigations in [`.cargo/audit.toml`](.cargo/audit.toml).
3. **Phase 1 Desktop Keystore Limits:** On macOS Phase 1, the local database key relies on `Argon2id` + passphrase (optionally cached in macOS Keychain for convenience). It does **not** protect against GPU brute-force on weak passphrases, active OS malware/keyloggers, or RAM inspection while the app is unlocked. Dual-factor hardware keystore wrapping (`Apple Secure Enclave` / `Android StrongBox` / `Windows TPM`) is planned for Phase 2.
4. **Mobile Background Execution:** Because Subrosa refuses centralized APNs/FCM push servers, true real-time background Onion Service reachability on iOS/Android is constrained by OS socket termination policies; Phase 2 mobile builds will link `lyrebird` in-process and sync during foreground sessions and OS background-fetch windows.
5. **Single-Device Onion Restore Caveat:** Restoring a `*.subrosa-backup` restores the `onion_identity_seed` for **single-device replacement**. Running the old and restored device simultaneously with the same `.onion` identity will cause Tor HSDir descriptor collisions. Multi-device pairing requires distinct per-device `.onion` endpoints (Phase 2).

---

## Repository Structure

```text
Subrosa/
├── Cargo.toml                            # Rust Workspace (Edition 2024, Rust ≥ 1.92, strict deny lints)
├── Cargo.lock                            # Pinned dependency graph
├── .cargo/audit.toml                     # Documented transitive cargo-audit exclusions
├── flutter_rust_bridge.yaml              # FRB v2 codegen configuration
├── LICENSE-MIT / LICENSE-APACHE          # Dual license (MIT OR Apache-2.0)
├── CONTRIBUTING.md                       # Contribution & OpSec/architecture rules
├── .github/workflows/ci.yml              # Automated Rust, Flutter, Audit & OpSec CI
├── core/
│   └── subrosa-core/                     # 100% of cryptography, MLS, Tor transport, queue & SQLCipher
│       ├── Cargo.toml
│       ├── migrations/
│       │   ├── 0001_initial.sql          # Initial accounts, contacts, groups, messages & 4 KB queue schema
│       │   ├── 0002_identity_cert_and_backup.sql  # Root keys, DeviceCert v2, single-use invites, fork pauses
│       │   ├── 0003_contact_device_cert.sql       # Per-contact DeviceCert verification persistence
│       │   └── 0004_message_receipts.sql          # Delivery/read timestamps & read-receipt privacy flag
│       ├── tests/
│       │   └── tor_e2e.rs                # Ignored live Tor E2E integration tests (direct + HTTP proxy)
│       └── src/
│           ├── lib.rs                    # Crate exports + isolated allow wrapper for frb_generated
│           ├── error.rs                  # Redacted, typed SubrosaError
│           ├── keystore.rs               # KeyStoreProvider trait & Argon2id key wrapping
│           ├── crypto.rs                 # ML-KEM-1024 + X25519 hybrid KEM, HKDF-SHA512, 4 KB padding
│           ├── identity.rs               # Hybrid Ed25519 + ML-DSA-87 Root Key, DeviceCert v2 & Invites
│           ├── backup.rs                 # Encrypted *.subrosa-backup export/import containers
│           ├── storage.rs                # Unified SQLCipher + OpenMLS SQLite storage provider
│           ├── mls.rs                    # OpenMLS PQ engine, tie-breaker, leader cooldown & fork policy
│           ├── transport.rs              # Arti 0.49 Tor v3 Onion Service, bridges, proxy & telemetry
│           ├── queue.rs                  # Persistent offline delivery queue & non-blocking batching
│           ├── engine.rs                 # High-level orchestration, receipts & silent re-sync
│           ├── api.rs                    # Stateful FRB FFI facade
│           └── frb_generated.rs          # Generated FRB Rust glue
├── app/                                  # Thin Flutter UI (macOS, iOS, Android, Windows targets)
│   ├── README.md                         # Flutter dev, SUBROSA_DATA_DIR & second-Mac test guide
│   ├── pubspec.yaml                      # Minimal deps: flutter_rust_bridge, path_provider, material_ui
│   ├── macos/Runner/                     # Native macOS AppDelegate (Keychain, Menu Bar, Background Mode)
│   ├── test/widget_test.dart             # UI & OpSec forbidden-term widget tests
│   └── lib/
│       ├── main.dart                     # App entrypoint, theme, profile path bootstrap
│       ├── desktop_shell.dart            # MethodChannel bridge for Keychain, Menu Bar & Quit handling
│       ├── rust_loader.dart              # Portable Contents/Frameworks/libsubrosa_core.dylib loader
│       ├── bridge/                       # Generated Dart FFI bindings
│       ├── screens/                      # unlock_screen.dart, home_screen.dart
│       └── widgets/                      # dialogs.dart, connection_monitor_dialog.dart
├── scripts/
│   └── build_macos_adhoc.sh              # Release build, otool portability check, ad-hoc codesign & ZIP
└── docs/
    ├── ARCHITECTURE.md                   # Detailed architecture & crate matrix (German)
    └── SECURITY.md                       # Threat model, P0-P3 ADRs & CNSA 2.0+/BSI spec (German)
```

---

## Development, Testing & Building

### Prerequisites

- **Rust** `>= 1.92` (`rustup`, `cargo`, `clippy`)
- **Flutter SDK** (`^3.14.0` Dart SDK; tested with Flutter `3.50+`)
- **LLVM / `libclang`** (macOS: `brew install llvm`; required for bindgen/FRB if regenerating FFI)
- Optional: **`cargo-audit`**, **`flutter_rust_bridge_codegen`** (`2.13.0`), and **`lyrebird`** binary at `~/.local/bin/lyrebird` (bundled as `Contents/Resources/subrosa-pt` for Pluggable Transports)

### Quality & Verification Gates

```zsh
# 1. Rust static lints (unsafe_code = deny, unwrap/expect/panic = deny)
cargo clippy --workspace --all-targets -- -D warnings

# 2. Rust unit & integration test suite (36 tests; live Tor E2E tests are ignored by default)
cargo test --workspace

# 3. Dependency advisory audit (respects documented rules in .cargo/audit.toml)
cargo audit

# 4. Flutter static analysis & widget/OpSec tests
cd app && flutter analyze && flutter test
```

### Live Tor E2E Tests (Optional, Requires Internet Access)

```zsh
cargo test --package subrosa-core --test tor_e2e -- --ignored --nocapture --test-threads=1
```

### Regenerating FFI Bindings (After Editing `core/subrosa-core/src/api.rs`)

```zsh
flutter_rust_bridge_codegen generate --config-file flutter_rust_bridge.yaml
```

### Portable macOS Release Build (Ad-Hoc Signed)

```zsh
./scripts/build_macos_adhoc.sh
# Or Universal Binary (arm64 + x86_64):
./scripts/build_macos_adhoc.sh --universal
```

Outputs `app/build/macos/Build/Products/Release/Subrosa.app` and `dist/Subrosa-macos-arm64.zip`. The script verifies via `otool -L` that `liblzma` and `SQLCipher`/`OpenSSL` are statically linked with zero Homebrew dependencies.

On a second Mac without an Apple Developer ID signature, clear the quarantine attribute once after unzipping:

```zsh
unzip Subrosa-macos-arm64.zip
xattr -cr Subrosa.app
```

### Testing Two Local Instances Side by Side

```zsh
SUBROSA_DATA_DIR=/tmp/subrosa-alice open -n app/build/macos/Build/Products/Release/Subrosa.app
SUBROSA_DATA_DIR=/tmp/subrosa-bob   open -n app/build/macos/Build/Products/Release/Subrosa.app
```

---

## Further Documentation

- [**Security Architecture, Threat Model & P0–P3 ADRs**](docs/SECURITY.md) *(German)*
- [**System Architecture & Crate Compatibility Matrix**](docs/ARCHITECTURE.md) *(German)*
- [**Flutter App & Multi-Instance Guide**](app/README.md) *(German)*
- [**Contributing & OpSec Rules**](CONTRIBUTING.md)

---

## License

Dual-licensed under either of:

- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))
- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))

at your option.
