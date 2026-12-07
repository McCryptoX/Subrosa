<p align="center">
  <img src="docs/assets/subrosa-banner.svg" alt="Subrosa — Serverless Post-Quantum P2P Messenger" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/McCryptoX/Subrosa/releases/latest">
    <img src="https://img.shields.io/badge/Download-macOS%20%2F%20Windows-10b981?style=flat-square" alt="Download Subrosa for macOS or Windows" />
  </a>
  <a href="Cargo.toml">
    <img src="https://img.shields.io/badge/Rust-2024%20(%E2%89%A5%201.92)-111827?style=flat-square&logo=rust" alt="Rust Edition 2024" />
  </a>
  <a href="app/pubspec.yaml">
    <img src="https://img.shields.io/badge/Flutter-3.50%2B-02569B?style=flat-square&logo=flutter" alt="Flutter UI" />
  </a>
  <a href="docs/SECURITY.md">
    <img src="https://img.shields.io/badge/Crypto-Targeting%20CNSA%202.0%20%2F%20BSI%20Hybrid-059669?style=flat-square" alt="Targeting CNSA 2.0 / BSI Hybrid" />
  </a>
  <a href="core/subrosa-core/Cargo.toml">
    <img src="https://img.shields.io/badge/Transport-Arti%200.49%20(Tor%20v3)-6d28d9?style=flat-square" alt="Embedded Arti Tor v3" />
  </a>
  <a href="LICENSE-MIT">
    <img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-374151?style=flat-square" alt="Dual License" />
  </a>
</p>

<p align="center">
  <strong>Serverless, post-quantum peer-to-peer text messenger over embedded Tor v3 Onion Services — powered by a Rust core and a thin Flutter UI.</strong>
</p>

<p align="center">
  <a href="#download--install-macos-apple-silicon">Download (macOS)</a> &nbsp;·&nbsp;
  <a href="#download--install-windows-x64">Download (Windows)</a> &nbsp;·&nbsp;
  <a href="#core-features">Features</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#cryptographic-stack">Cryptography</a> &nbsp;·&nbsp;
  <a href="#honest-threat-model--limitations">Threat Model</a> &nbsp;·&nbsp;
  <a href="#development--building">Build</a>
</p>

---

## At a Glance

| Principle | How Subrosa Enforces It |
| :--- | :--- |
| **Zero Central Infrastructure** | No relay servers, no discovery directories, no cloud backups, and no APNs/FCM push gateways. Direct P2P circuits over embedded [Arti](https://gitlab.torproject.org/tpo/core/arti) Tor v3 Onion Services. |
| **Zero Metadata Footprint** | No phone numbers, emails, global usernames, or address book access. Accounts are generated 100% locally and offline. |
| **Dual Post-Quantum Defense** | Inner RFC 9420 MLS group encryption (sealing content + metadata) wrapped inside a rotatable outer `ML-KEM-1024 + X25519` + `AES-256-GCM` envelope with randomized 40 KiB base buckets. |
| **Strict Text-Only Scope** | Plain text messages and encrypted control/receipt envelopes only — no images, files, codecs, link previews, or WebViews. |
| **Hard Core / UI Boundary** | 100% of crypto, MLS, SQLCipher storage, and networking lives inside [`core/subrosa-core`](core/subrosa-core); [`app/`](app/) holds zero security or protocol logic. |

---

## Download & Install (macOS Apple Silicon)

Download `Subrosa-macos-arm64.zip` and `SHA256SUMS.txt` from the [latest GitHub release](https://github.com/McCryptoX/Subrosa/releases/latest). The bundle includes the native library and bridge transport.

In the download directory, verify the ZIP and extract the app:

```zsh
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
unzip Subrosa-macos-arm64.zip
```

Open `Subrosa.app` and optionally move it to Applications. For releases produced by the notarized build workflow, verify the build provenance with `gh attestation verify Subrosa-macos-arm64.zip --repo McCryptoX/Subrosa`.

> [!NOTE]
> Alpha builds with ad-hoc signing may be blocked on first launch. After verifying the download, approve the app in **System Settings → Privacy & Security → Open Anyway** if needed.

- **First Launch:** Choose a local display name and master passphrase (optionally cached in the **macOS Keychain** for automatic unlock).
- **Background Menu Bar Mode:** Closing the window or pressing `Cmd+Q` hides Subrosa to the macOS menu bar while keeping overlay circuits online. Use the menu bar icon (`Beenden`) to quit completely.

## Download & Install (Windows x64)

Download `Subrosa-Setup-windows-x64.exe` and `SHA256SUMS.txt` from the [latest GitHub release](https://github.com/McCryptoX/Subrosa/releases/latest). In PowerShell, check that the SHA-256 hash matches the installer entry in `SHA256SUMS.txt`.

```powershell
Get-FileHash .\Subrosa-Setup-windows-x64.exe -Algorithm SHA256
```

Open the installer and then select **Subrosa** in the Start menu. The installer includes the Flutter runtime, native library and bridge transport. Windows SmartScreen may prompt for confirmation for unsigned Alpha builds.

---

## Core Features

| Area | Capabilities |
| :--- | :--- |
| **Zero-Metadata Identities** | 100% offline key generation, rotatable invite Onion listener, QR-ready **189-character `subrosa://inv2/...` single-use invites** (with ephemeral PQ `KeyPackage` retrieval), silent drops, and a 30-digit safety number (with a 4-emoji quick preview). |
| **Serverless 1:1 & Group Chats** | Full-mesh RFC 9420 MLS supporting 1:1 and 3+ participant groups with deterministic conflict resolution, leader cooldowns, and safe membership-change prompts. |
| **E2EE Delivery & Read Receipts** | Interactive checkmarks (`✓`, `✓✓`, blue `✓✓`), click-to-open **Nachrichtenstatus** timestamps (*Gesehen*, *Zugestellt*, *Gesendet*), and Signal/Threema-style privacy toggle. |
| **Clean Deletion** | Atomic local SQLCipher deletion of messages, queue entries, contact records, and MLS group state, rejecting future frames from deleted peers. |
| **Two-Tier Keys & Silent Re-Sync** | Hybrid `Ed25519 + ML-DSA-87` Root Key + `DeviceCert` v3 (binds the device MLS signature key), encrypted `*.subrosa-backup` containers, and automatic silent peer re-sync preserving `verified` trust. |
| **Resilient Overlay Transport** | Embedded Arti `0.49.0`, CGNAT/cellular keepalive recovery, authenticated HTTP CONNECT proxy support, pluggable bridges (`WebTunnel`, `obfs4`, `Snowflake`), and live circuit monitor. |
| **macOS Desktop & OpSec** | Keychain auto-unlock, live animated menu bar `NSStatusItem` with unread badge, and CI-enforced UI/Runner naming hygiene. |

<details>
<summary><strong>Deep Dive: Invites, Serverless MLS Fork Policy, Receipts & Backups</strong></summary>

- **QR-Ready Single-Use Invites (`subrosa://inv2/...`, 189 chars) & Anti-Spam:** Subrosa isolates the long-lived chat Onion endpoint from a rotatable invite listener (`invite-hs-<generation>`) shared by the current network session. Because full post-quantum MLS `KeyPackage`s + dual-signed `DeviceCert`s (~15–22 KB) exceed single-QR capacity, `subrosa://inv2/...` encodes a fixed 130-byte binary token (`189` chars total) containing the invite `.onion`, 256-bit `invite_secret`, 256-bit `SHA-512/256` `RootIdentityKey` pin, and 24h expiry. On redemption, the peer fetches the `KeyPackage` + `DeviceCert` over the invite Onion Service inside a one-shot ephemeral `ML-KEM-1024 + X25519` envelope and verifies both the out-of-band root-key pin and dual signatures. Invalid, expired, or reused secrets trigger a 0-byte `SilentDrop` with zero oracle leakage.
- **MLS Partition Tolerance (`paused_membership_changed`):** MLS accepts reordered messages within its configured window and retries messages that arrive ahead of a delayed commit. Tests compare epoch authenticators after partitions heal. A membership change pauses unsent messages until the user confirms or discards them. Automatic recovery from independently committed branches remains planned.
- **Reciprocal Read Receipts (`Lesebestätigungen senden`):** When disabled under **Profil & Datenschutz**, outgoing `WireEnvelope::ReadReceipt` messages are suppressed and incoming read timestamps are neither saved nor displayed as blue checkmarks (while MLS frames continue decrypting to preserve secret-tree synchronization).
- **Portable Backups without Ratchet Reuse:** `*.subrosa-backup` files are encrypted with Argon2id (`128 MiB`, `t=4`, `p=4`) + HKDF-SHA512 + AES-256-GCM. Active ephemeral MLS ratchet keys and outbound queues are **never** exported. Upon restore, fresh device/MLS keys and a time-based monotonic certificate sequence are generated, and signed `WireEnvelope::Reconnect` envelopes silently re-key peers without breaking verification.

</details>

---

## Architecture

```mermaid
flowchart TB
    subgraph UI["Thin Client Layer (app/ — Flutter & macOS Shell)"]
        Screens["UnlockScreen / HomeScreen / Dialogs<br/>(OpSec-Clean Naming, Zero Crypto/SQL)"]
        DesktopShell["macOS DesktopShell (AppDelegate.swift)<br/>Keychain Auto-Unlock &amp; Animated Menu Bar Icon"]
    end

    subgraph FFI["Typed FFI Boundary (flutter_rust_bridge v2.13)"]
        Bridge["libsubrosa_core (api.rs &lt;-&gt; api.dart)<br/>Typed Local API with Redacted Status"]
    end

    subgraph Core["Rust Core Engine (core/subrosa-core — unsafe_code = deny)"]
        API["api.rs<br/>Non-Blocking Lock Handoff"]
        Engine["engine.rs<br/>Invites, Messaging, Receipts, Re-Sync"]
        MLS["mls.rs (OpenMLS PQ 0x0906)<br/>Tie-Breaker &amp; Safe Fork Policy"]
        Crypto["crypto.rs<br/>ML-KEM-1024 + X25519, AES-256-GCM, 40 KiB Buckets + 0–2 × 4 KiB Jitter"]
        Identity["identity.rs &amp; backup.rs<br/>Ed25519 + ML-DSA-87 Root Keys, DeviceCert v3, Backups"]
        Queue["queue.rs &amp; storage.rs<br/>4 KB Offline Queue &amp; SQLCipher + OpenMLS SQLite"]
        Transport["transport.rs<br/>Arti 0.49 Tor v3, CGNAT Keepalive, Bridges, HTTP Proxy"]
    end

    subgraph Net["Overlay Network (No Clearnet Fallback)"]
        Tor["3-Hop Tor v3 Circuits &amp; Onion Services<br/>WebTunnel / obfs4 / Snowflake"]
    end

    Screens --> DesktopShell
    Screens --> Bridge
    Bridge --> API
    API --> Engine
    Engine --> MLS
    Engine --> Crypto
    Engine --> Identity
    Engine --> Queue
    Engine --> Transport
    MLS --> Queue
    Transport --> Tor
```

---

## Cryptographic Stack

The current alpha uses outer wire version 3 and MessagePack. Update all communicating clients together and request fresh QR invitations when moving from an older alpha.

Targeting **NSA CNSA 2.0** (algorithms) combined with **BSI TR-02102-1 (2026-01)** hybrid key exchange/signatures *(note: CNSA 2.0 itself does not mandate hybrid KEMs, whereas BSI recommends `ML-KEM-1024 + ECDH`)*:

| Layer | Standard / Target | Implementation (`core/subrosa-core`) |
| :--- | :--- | :--- |
| **Outer Hybrid KEM** | CNSA 2.0 + BSI Hybrid | Per-frame sender-ephemeral `ML-KEM-1024` (FIPS 203) + `X25519` (RFC 7748 with `was_contributory()` check) + `HKDF-SHA512`; recipient device keys support live authenticated rotation (`WireEnvelope::TransportKeyUpdate`) while message contents & sender/timestamp metadata (`MlsApplicationPayload` v2) are sealed inside the ratcheted MLS layer |
| **Group Ratchet & PFS/PCS** | RFC 9420 MLS + Experimental PQ Draft | `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` (`0x0906` — experimental IETF `draft-ietf-mls-pq-ciphersuites` codepoint, not yet finalized by IANA) via OpenMLS + Libcrux (`out_of_order_tolerance = 64`, `max_past_epochs = 3`) |
| **Hybrid Root & Cert Signatures** | BSI Hybrid + FIPS 204 | Dual signature `Ed25519 + ML-DSA-87` required on `RootIdentityKey` & `DeviceCert` v3 (`2,624 B` pubkey); every MLS leaf must carry the signature key its `DeviceCert` commits to |
| **Authenticated Encryption** | 256-bit AEAD | `AES-256-GCM` with CSPRNG 96-bit nonces, 128-bit tags, and full header AAD |
| **Traffic Analysis Shaping** | Coarse Bucket + CSPRNG Jitter | **40 KiB buckets with 0–2 random 4 KiB blocks.** Measured receipts, standard texts, ordinary commits and 1:1 invite acceptance use `{40, 44, 48} KiB`. Larger group handshakes can use larger buckets. |
| **Database at Rest** | Encrypted Local Store | `SQLCipher` (`AES-256-CBC`, pinned `HMAC_SHA512` & `PBKDF2_HMAC_SHA512`, `secure_delete = ON`) |
| **Password KDF** | Memory-Hard KDF | `Argon2id` (`64 MiB`, `t=3`, `p=4` local; `128 MiB`, `t=4`, `p=4` backup; 256-bit random salt) |
| **Memory & Code Hygiene** | Zero-Leak Rust Policy | `unsafe_code = "deny"`, `unwrap/expect/panic = "deny"`, `ZeroizeOnDrop`, `SecretBox`, `ConstantTimeEq`, redacted `Debug` |

---

## Honest Threat Model & Limitations

> [!IMPORTANT]
> Transparency on current boundaries and non-goals:

1. **Tor Circuit Layer & Pre-1.0 Onion Hosting:** All E2EE payloads, handshakes, and device certificates are post-quantum protected (`ML-KEM-1024` + `ML-DSA-87`), while the underlying Tor relay hops (`arti-client 0.49.0`) still rely on classical `Curve25519` / `Ed25519` (`ntor`). Although `vanguards` and `hs-pow-full` are enabled, Arti Onion Service hosting (`experimental-api`) is pre-1.0.
2. **Pre-1.0 Dependencies, Experimental Drafts & Audits:** Uses `openmls 0.10.0-rc.1` and experimental IETF draft codepoint `0x0906` until `0.10.0` final and IANA registration stabilize (14-day RC exit policy in [`docs/SECURITY.md`](docs/SECURITY.md)). Subrosa currently has **no** formal FIPS-140-3 validation or external third-party security audit, and `acvp`/KAT vector harnesses + `cargo-fuzz` targets are not yet wired. Three documented transitive advisories are tracked in [`.cargo/audit.toml`](.cargo/audit.toml).
3. **Phase 1 Desktop Keystore:** Local database encryption currently uses `Argon2id` + passphrase (optionally cached in macOS Keychain). It does **not** defend against GPU brute-force on weak passphrases, active malware/keyloggers, or RAM inspection while unlocked. Dual-factor hardware enclave wrapping (`Secure Enclave` / `StrongBox` / `TPM`) is scoped for Phase 2.
4. **Alpha Release Trust Model:** Because pre-built alpha binaries are ad-hoc signed without Apple Developer ID notarization, `xattr -cr` is a temporary alpha workaround. Furthermore, `SHA256SUMS.txt` hosted on the same release page only detects transfer corruption — independent artifact signing (`minisign` / GitHub Build Provenance Attestations) is planned alongside CI release builds.
5. **Mobile & Backup Constraints:** Because Subrosa refuses centralized APNs/FCM push servers, always-on background Onion reachability on iOS/Android is limited by OS socket suspension policies. Restoring a `*.subrosa-backup` reuses `onion_identity_seed` for **single-device replacement** only (running both old and restored devices concurrently causes Tor HSDir collisions; multi-device requires per-device `.onion` identities in Phase 2).

---

<details>
<summary><strong>Repository Structure (Click to expand)</strong></summary>

```text
Subrosa/
├── Cargo.toml                              # Rust Workspace (Edition 2024, Rust ≥ 1.92, deny lints)
├── Cargo.lock                              # Pinned dependencies
├── .cargo/audit.toml                       # Documented transitive cargo-audit exclusions
├── .github/workflows/ci.yml                # Automated Rust, Flutter, Audit & OpSec CI
├── flutter_rust_bridge.yaml                # FRB v2 codegen config
├── core/subrosa-core/                      # 100% crypto, MLS, Tor transport, queue & SQLCipher
│   ├── migrations/0001..0004               # SQLCipher schema migrations (receipts, certs, invites)
│   ├── tests/
│   │   ├── mls_chaos.rs                  # Deterministic MLS chaos, 200-seed & split-brain suite
│   │   └── tor_e2e.rs                    # Ignored live Tor E2E integration tests
│   └── src/                                # api, backup, crypto, engine, error, identity, keystore, mls, queue, storage, transport
├── app/                                    # Thin Flutter UI (macOS, iOS, Android, Windows)
│   ├── macos/Runner/                       # AppDelegate (Keychain, Menu Bar, Hide-to-Background)
│   ├── test/widget_test.dart               # UI & OpSec forbidden-term tests
│   └── lib/                                # main, desktop_shell, rust_loader, bridge/, screens/, widgets/
├── scripts/build_macos_adhoc.sh            # Self-contained release build, otool check, ad-hoc sign & ZIP
└── docs/                                   # ARCHITECTURE.md, SECURITY.md & assets/
```

</details>

---

## Development & Building

### Prerequisites

- **Rust** `>= 1.92` (`rustup`, `cargo`, `clippy`) & **LLVM / `libclang`** (`brew install llvm`)
- **Flutter SDK** (`3.50+` / Dart `^3.14.0`)
- Optional: `cargo-audit`, `flutter_rust_bridge_codegen` (`2.13.0`), and `lyrebird` (`~/.local/bin/lyrebird` for bundling `subrosa-pt`)

### Verification Suite

```zsh
# Rust lints, unit tests (40 unit + 4 MLS chaos tests), and advisory audit
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit

# Flutter analysis and widget/OpSec tests
cd app && flutter analyze && flutter test

# Optional: live Tor network E2E tests (requires internet)
cargo test --package subrosa-core --test tor_e2e -- --ignored --nocapture --test-threads=1
```

### Build Portable macOS Bundle & Run Two Local Instances

```zsh
# Build ad-hoc signed .app + portable ZIP (arm64 or --universal)
./scripts/build_macos_adhoc.sh

# Side-by-side local testing with isolated data directories
SUBROSA_DATA_DIR=/tmp/subrosa-alice open -n app/build/macos/Build/Products/Release/Subrosa.app
SUBROSA_DATA_DIR=/tmp/subrosa-bob   open -n app/build/macos/Build/Products/Release/Subrosa.app
```

---

## Documentation & License

| Document | Description |
| :--- | :--- |
| [**Security Architecture & Threat Model**](docs/SECURITY.md) | Cryptographic details, Zero-Metadata model, backups & P0–P3 ADRs *(German)* |
| [**System Architecture & Crate Matrix**](docs/ARCHITECTURE.md) | Monorepo layout, crate versions & Phase 1.5 → 2 roadmap *(German)* |
| [**Flutter App Guide**](app/README.md) | FFI regeneration, multi-instance & second-Mac launch notes *(German)* |
| [**Contributing Guidelines**](CONTRIBUTING.md) | Architecture boundaries, OpSec rules & mandatory CI checks |

Dual-licensed under [**MIT**](LICENSE-MIT) or [**Apache-2.0**](LICENSE-APACHE) at your option.
