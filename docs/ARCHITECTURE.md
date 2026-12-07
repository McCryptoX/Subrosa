# Subrosa — Monorepo- & Systemarchitektur (`ARCHITECTURE.md`)

> **Status:** Revision 4.1 — Dokumentiert den vollständig umgesetzten Stack (**Targeting CNSA 2.0 & BSI TR-02102-1 Hybrid**) inklusive `Migration 0001–0006`, Two-Tier-Keys mit `DeviceCert` v3, QR-fähigen `189`-Zeichen-Einladungen (`subrosa://inv2/...`), grobem 40-KiB-Bucket-Padding mit `0..=2 × 4 KiB` CSPRNG-Jitter, rotierbaren äußeren PQ-Transportschlüsseln (`TransportKeyUpdate`), `*.subrosa-backup` + stiller Re-Sync, 3+-Personen-MLS-Gruppenchats, Zustell-/Lesebestätigungen, CGNAT-Keepalive sowie macOS Keychain- & Menüleisten-Integration.

---

## 1. Aktuelle Monorepo-Struktur (Ist-Stand Phase 1.5)

```text
Subrosa/
├── README.md                          # Projekt-Übersicht für GitHub (deutsch)
├── CONTRIBUTING.md                    # Beitrags-, Architektur- & OpSec-Richtlinien
├── LICENSE-MIT / LICENSE-APACHE       # Dual-Lizenz (MIT OR Apache-2.0)
├── Cargo.toml                         # Workspace (Edition 2024, Rust ≥ 1.92, unsafe_code = "deny")
├── Cargo.lock                         # Gepinnte Abhängigkeiten
├── .cargo/audit.toml                  # 3 dokumentierte transitive Advisory-Ausnahmen
├── .gitignore                         # Ignoriert target/, dist/, lokale DBs, Arti-State & Keys
├── .github/workflows/
│   ├── ci.yml                         # Automatisierte CI für Clippy, Rust-Tests, Audit, Flutter & OpSec
│   ├── release-macos.yml              # macOS-Release mit Developer ID (Secrets nötig)
│   ├── build-windows.yml              # Windows-x64-Installer
│   └── build-linux.yml                # Linux-AppImage (x86_64)
├── flutter_rust_bridge.yaml           # FRB v2 Codegen-Konfiguration
├── core/
│   └── subrosa-core/                  # 100 % Krypto-, MLS-, Transport-, Queue- & DB-Logik (Rust)
│       ├── Cargo.toml                 # Live-geprüfte Crate-Versionen (static liblzma + sqlcipher)
│       ├── migrations/
│       │   ├── 0001_initial.sql                   # Basis-Schema (Konten, Kontakte, Gruppen, Offline-Queue)
│       │   ├── 0002_identity_cert_and_backup.sql  # Root-Key, Geräte-Zertifikat, Einmal-Einladungen, Fork-Pause
│       │   ├── 0003_contact_device_cert.sql       # Persistierte Peer-DeviceCert-Prüfung
│       │   ├── 0004_message_receipts.sql          # Zustell-/Lesebestätigungen & Datenschutz-Schalter
│       │   ├── 0005_delivery_and_invite_status.sql # Zustellstatus & widerrufbare Einladungen
│       │   └── 0006_device_mls_signature_key.sql  # Stabiler MLS-Signaturschlüssel pro Gerät (DeviceCert v3)
│       ├── tests/
│       │   ├── mls_chaos.rs           # Deterministische MLS-Chaos-, 200-Seed- & Split-Brain-Tests
│       │   └── tor_e2e.rs             # Live-Tor-E2E-Tests (direkt & hinter HTTP-CONNECT-Proxy)
│       └── src/
│           ├── lib.rs                 # Modul-Exporte + isolierter #[allow]-Wrapper für frb_generated
│           ├── error.rs               # Redaktierte, typsichere Fehler (SubrosaError)
│           ├── keystore.rs            # KeyStoreProvider-Trait, Argon2id (Phase 1), HW-Stubs (Phase 2)
│           ├── crypto.rs              # ML-KEM-1024 + X25519 Hybrid, 40-KiB-Bucket-Padding + Jitter
│           ├── identity.rs            # Hybrider Ed25519 + ML-DSA-87 Root-Key, DeviceCert v3, inv2-QR-Invites
│           ├── backup.rs              # Verschlüsselte *.subrosa-backup-Container (Argon2id + AES-256-GCM)
│           ├── storage.rs             # SQLCipher AES-256 (HMAC_SHA512) + OpenMLS Provider auf 1 Connection
│           ├── mls.rs                 # OpenMLS PQ (0x0906), zertifikatsgebundene Leafs, Fork-Erkennung, Tie-Breaker-Primitiven
│           ├── transport.rs           # Arti 0.49, v3 Onion Service, subrosa-pt, HTTP CONNECT, CGNAT-Keepalive
│           ├── queue.rs               # Persistente Offline-Queue + Non-Blocking Batching + Delivery-ACK
│           ├── engine.rs              # Orchestrierung (1:1, Gruppen, Löschung, Quittungen, Re-Sync)
│           ├── api.rs                 # Zustandsbehaftete FRB-FFI-Fassade (ohne Secrets/.onion-Leaks)
│           └── frb_generated.rs       # Automatisch generierte FFI-Brücke
├── app/                               # Dünne Flutter-UI (`macos`, `ios`, `android`, `windows`, `linux`)
│   ├── README.md                      # Build-, SUBROSA_DATA_DIR- & Zweit-Mac-Anleitung
│   ├── pubspec.yaml                   # Nur flutter_rust_bridge, path_provider, material_ui
│   ├── macos/Runner/
│   │   ├── AppDelegate.swift          # Keychain-Auto-Unlock, Hide-to-Background, Menüleisten-NSStatusItem
│   │   ├── MainFlutterWindow.swift    # Fenster-Initialisierung & Close-to-Hide
│   │   └── Info.plist                 # `org.subrosa.app`, `Subrosa`, OpSec-saubere Bundle-Metadaten
│   ├── test/widget_test.dart          # UI- & OpSec-Wortfilter-Tests
│   └── lib/
│       ├── main.dart                  # Einstiegspunkt, Dark-Theme, Profilpfad-Auflösung
│       ├── desktop_shell.dart         # MethodChannel-Anbindung an macOS Keychain & Menüleiste
│       ├── rust_loader.dart           # Lädt libsubrosa_core.dylib (macOS), subrosa_core.dll (Windows) bzw. lib/libsubrosa_core.so (Linux)
│       ├── bridge/                    # Generierte Dart-Bindings (flutter_rust_bridge)
│       ├── screens/                   # unlock_screen.dart, home_screen.dart
│       └── widgets/                   # dialogs.dart, connection_monitor_dialog.dart
├── scripts/
│   ├── build_macos_adhoc.sh           # Release-Build, otool-Portabilitätscheck, Ad-hoc-Codesign & ZIP
│   ├── sign_release.sh                # Offline-Signatur aller Release-Dateien mit minisign (SLH-DSA)
│   └── subrosa-windows.iss            # Inno-Setup-Skript für den Windows-Installer
├── dist/                              # Lokale Build-Ausgabe (`Subrosa-macos-arm64.zip`, gitignored)
└── docs/
    ├── SECURITY.md                    # Sicherheitsarchitektur, Zero-Metadata, Backup & P0–P3-ADRs
    └── ARCHITECTURE.md                # Dieses Dokument
```

---

## 2. Geprüfte Crate- & Build-Kompatibilitätsmatrix

| Bereich | Crate / Komponente | Version | Kritische Kompatibilität & Portabilitäts-Hinweise |
| :--- | :--- | :--- | :--- |
| **Transport / Onion** | `arti-client`, `tor-hsservice`, `tor-rtcompat`, `tor-chanmgr`, `tor-ptmgr`, `tor-config`, `tor-keymgr`, `tor-proto`, `tor-cell` | `0.49.0` | TLS über `rustls 0.23.48` (`ring`-Provider explizit installiert; ohne `aws-lc-sys`). `tor-ptmgr` benötigt Feature `managed-pts`. **`static-sqlite` wird bewusst NICHT aktiviert.** |
| **Statische Kompression** | `liblzma-sys` | `0.4.9` (`static`) | Erzwingt statisches Einkompilieren von `liblzma`, sodass `libsubrosa_core.dylib` **keine** Homebrew-Abhängigkeit (`/opt/homebrew/opt/xz/lib/liblzma.5.dylib`) benötigt und auf fremden Macs direkt läuft. |
| **MLS-Protokoll & PQ** | `openmls`, `openmls_libcrux_crypto`, `openmls_traits`, `openmls_basic_credential`, `openmls_sqlite_storage` | `0.10.0-rc.1` / `0.5.0-rc.1` / `0.7.0-rc.1` / `0.4.0-rc.1` | `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` (`0x0906` — experimenteller IETF-Draft-Codepunkt, noch nicht IANA-final) + `fork-resolution`. RC-Exit-Policy in `SECURITY.md`: Wechsel auf `0.10.0` final binnen 14 Tagen nach Release. |
| **CNSA 2.0 & BSI-Hybrid** | `ml-kem` (`0.3.4`), `ml-dsa` (`0.1.2`), `x25519-dalek` (`3.0.0`), `ed25519-dalek` (`3.0.0`), `aes-gcm` (`0.11.1`), `hkdf` (`0.13.0`), `sha2` (`0.11.3`), `argon2` (`0.6.0`), `zeroize` (`1.9.2`), `secrecy` (`0.10.3`) | aktuell stabil | Rotierbarer äußerer Transport-KEM (`ML-KEM-1024 + X25519` inkl. `was_contributory()`, Live-Rotation via `TransportKeyUpdate` + ephemere PQ-Antwortschlüssel für `inv2`) + hybride `Ed25519/ML-DSA-87`-Signaturen + `AES-256-GCM` + `HKDF-SHA512`; binäres Wire-Format v3 und 40-KiB-Buckets mit `0..=2 × 4 KiB` CSPRNG-Jitter (`{40, 44, 48} KiB`). |
| **SQLCipher-DB** | `rusqlite` | `0.41.0` (`bundled-sqlcipher-vendored-openssl`) | Exakte Schnittmenge zwischen `tor-dirmgr 0.49.0` (`>=0.36,<0.43`) und `openmls_sqlite_storage 0.4.0-rc.1` (`^0.41`). Komplette AES-256-DB mit gepinntem `HMAC_SHA512` ohne System-OpenSSL. |
| **Pluggable Transport** | `lyrebird` (`subrosa-pt` im App-Bundle) | `devel` (Go 1.27) | Unterstützt `webtunnel`, `obfs4`, `snowflake`; `otool -L` bestätigt ausschließliche Bindung an macOS-Systembibliotheken. |
| **Flutter FFI** | `flutter_rust_bridge` | `2.13.0` | `api.rs` nutzt non-blocking Locks (`prepare_due_outbound_batch` → I/O → `finalize_outbound_batch`) und `spawn_blocking` für Argon2id. |

---

## 3. Umgesetzte Schema- & Protokollerweiterungen (`Migration 0002–0012`)

1. **`0002_identity_cert_and_backup.sql` (Two-Tier-Keys, Einmal-Einladungen & Fork-Sicherheit):**
   - Trennung von `RootIdentityKey` (`Ed25519 + ML-DSA-87`, separat gekapselter `wrapped_root_seed`, `root_cert_sequence`) und installationsspezifischen `DeviceCert` v3-Schlüsseln (inkl. Hash des stabilen MLS-Signaturschlüssels).
   - `contacts.local_alias` (lokale Spitznamen) und `contacts.last_device_cert_seq` (Replay-/Downgrade-Schutz beim stillen Re-Sync).
   - `one_time_invites` (rotierbarer Einladungs-Listener `invite-hs-<gen>`, domänengetrennter SHA-512-Hash des `invite_secret`, TTL, atomarer Verbrauch, stilles Verwerfen bei ungültigen Frames).
   - Erweiterte Nachrichten-Stati (`paused_membership_changed`, `system_notice`) für sichere MLS-Fork-Resolution.
2. **`0003_contact_device_cert.sql` (Peer-DeviceCert-Persistenz):**
   - Persistente Speicherung verifizierter Geräte-Zertifikate pro Kontakt-Endpunkt.
3. **`0004_message_receipts.sql` (Zustell- & Lesebestätigungen):**
   - Zeitstempel `delivered_at`, `read_at` und `receipt_sent_at` auf `messages` sowie Datenschutz-Flag `read_receipts_enabled` auf `local_account`.
   - Verschlüsselte `WireEnvelope::ReadReceipt` innerhalb der aktiven MLS-Gruppe, klickbarer Dialog **Nachrichtenstatus** (`Gesehen`, `Zugestellt`, `Gesendet`) und reziproker Schalter **Lesebestätigungen senden**.
4. **`0005_delivery_and_invite_status.sql` (Zustellung & Einladungen):**
   - Digest eingehender Frames gegen doppelte Zustellung und `revoked_at` für zurückgezogene Einladungen.
5. **`0006_device_mls_signature_key.sql` (DeviceCert v3):**
   - Speichert den öffentlichen Teil des stabilen MLS-Signaturschlüssels pro Gerät. `DeviceCert` v3 verweist per Hash darauf; jedes MLS-Leaf muss dazu passen.
6. **`0007_file_transfers.sql` / `0008_file_transfers_v2.sql` (Dateien im Direktchat):**
   - `file_transfers` (Zustand, Fortschritt, Dateischlüssel), `file_parts` (verschlüsselte Teile zu 24 KiB), `file_frame_receipts` (Erkennung wiederholter Frames) und `file_queue` (Zuordnung eingereihter Frames für den Abbruch).
   - `0008` ersetzt die Tabellen aus `0007` (Protokoll v1 aus einer Testversion) durch Protokoll v2 mit Fenster und Abbruch. Logik in `engine/file_transfer.rs`, etappenweise Vorbereitung und Export in `api.rs`. Details in [`SECURITY.md`](SECURITY.md#dateitransfer-im-direktchat).
7. **`0009_network_fallback.sql` (Automatische Brücken):**
   - Verhalten bei blockiertem Tor (`off`, `ask`, `auto`) und zuletzt funktionierender Ausweich-Modus.
8. **`0010_message_tombstones.sql` (Löschen für alle):**
   - Grabsteine für Löschanweisungen, die vor ihrer Nachricht eintreffen. Logik in `engine/deletion.rs`.
9. **`0011_lock_on_system_lock.sql` (Sperren bei Bildschirmsperre):**
   - Flag `lock_on_system_lock` auf `local_account`, standardmäßig aus, weil ein gesperrtes Profil nichts empfängt. Die Notfall-Sperre selbst (⌃⌥⌘L, Menüleiste) braucht kein Schema: `AppDelegate.swift` registriert das globale Kürzel per Carbon-`RegisterEventHotKey`, blendet das Fenster aus und löscht die Schlüsselbund-Einträge nativ, bevor Flutter das Profil sperrt.

10. **`0012_relay.sql` (Kreis-Zustellung):**
    - Hält Einstellungen, Empfangsschlüssel, Halterdaten, Cursors und Zustellnachweise im entsperrten Profil. `engine/relay/` verwaltet Opt-in, MLS-Ankündigungen, Quoten und Wiederaufnahme. `relay_capsule.rs` kapselt die unveränderten Envelopes in einem getrennten KEM-Kontext.
    - Der direkte und der verzögerte Empfang verwenden denselben MLS-Pfad. Ein Verarbeitungsjournal schützt vor Wiederholungen, auch für Kontrollframes, und eine Zeitmarke schützt geleerte Direktchats vor verspäteten Texten.


Ohne Migration, aber mit neuem Dateilayout: `profile_slots.rs` verwaltet zwei Profilplätze (`profiles/slot-0.db`, `profiles/slot-1.db`) neben `keystore.salt`. `SubrosaEngine::open_any_slot` leitet die Schlüssel einmal ab und probiert beide Plätze; `create_second_profile` ersetzt den anderen Platz. Details in `docs/SECURITY.md`.

---

## 4. Risikopriorisierte Umsetzungs-Roadmap (Ist-Stand → Phase 2)

| Phase | Priorität | Lieferumfang & Status |
| :--- | :--- | :--- |
| **Phase 1 (abgeschlossen)** | — | Monorepo, `subrosa-core` (MLS PQ + ML-KEM-1024 + Arti + HTTP-CONNECT-Proxy + Bridges + SQLCipher), Live-Tor-E2E-Tests (`2/2`), dünne macOS Flutter-App + ad-hoc Signatur (`Subrosa.app` + ZIP, `0` Homebrew-Deps). |
| **Phase 1.5 (abgeschlossen)** | — | 1. **Arti & PT Watchdog + Reachability-State-Machine** inkl. CGNAT-/Mobilfunk-Keepalive & Live-Schaltkreis-Monitor.<br>2. **Migration `0002–0004` + Two-Tier Hybrid-Keys (`Ed25519 + ML-DSA-87`) & `DeviceCert` v2.**<br>3. **Einmal-Einladungen** mit separatem rotierendem Invite-HS, `invite_secret`, TTL & stillem Verwerfen.<br>4. **Backup (`*.subrosa-backup`) + Stiller Re-Sync** (inkl. automatisiertem Roundtrip-Test).<br>5. **3+-Personen-Gruppenchats**, saubere Kontakt-/Chat-Löschung, sichere Fork-Regel (`paused_membership_changed`), BSI-TR-02102-1-Härtung (`was_contributory()`, `HMAC_SHA512`), Zustell-/Lesebestätigungen sowie macOS Keychain & Menüleisten-Hintergrundbetrieb. |
| **Phase 2A (Härte- & Chaos-Gates)** | **P0** | 1. **Deterministische MLS-Chaos-/Partition-Simulation** (`tests/mls_chaos.rs`: 200 Seeds für Tie-Breaker/`Remove`-Wins/Leader-Election, echte PQ-Split-Brain-Simulation und Konvergenz über zwölf Seeds nach verzögerter Commit-Zustellung, 3-Parteien-Engine Re-Order/Drop/Duplicate/Corrupt sowie verzögerte Commits / lange Offline-Queues / `paused_membership_changed`-Bursts + `out_of_order_tolerance = 64` & `max_past_epochs = 3` **umgesetzt**).<br>2. **QR-fähige `189`-Zeichen-Einladungen (`subrosa://inv2/...`), `{40, 44, 48} KiB` Grundklasse & Live-Rotation äußerer PQ-Transportschlüssel (`TransportKeyUpdate`)** (**umgesetzt**).<br>3. **24–72h Arti-Soak-Tests** hinter echten `WebTunnel`-/`obfs4`-Bridges & authentifizierten HTTP-CONNECT-Proxys.<br>4. **`criterion`-Benchmarks, ACVP/KAT-Vektoren, `cargo-fuzz`, reproduzierbare Builds + `minisign` & Upgrade auf `openmls 0.10.0` final.** (Workflow für Developer-ID-Signatur, Notarisierung und Sigstore-Provenance ist vorbereitet; es fehlen noch Zertifikat und Secrets.)<br>5. **Sicherheits-Review Dezember 2026 (umgesetzt):** `DeviceCert` v3 mit gebundenem MLS-Schlüssel, Gruppen-Resync nach Restore über genau ein committendes Mitglied, 30-stellige Sicherheitsnummer, Begrenzung paralleler Eingangs-Streams.<br>6. **Offen:** Tie-Breaker-, Leader- und Remove-Wins-Primitiven aus `mls.rs` in die Live-Verarbeitung einbinden (automatische Wiedervereinigung von Forks). |
| **Phase 2B (Hardware-Keystores, Multi-Device & Mobile)** | **P1 / P2** | 1. **Dual-Factor Hardware-Keystores** (`AppleSecureEnclaveProvider`, `AndroidStrongBoxProvider`, `WindowsTpmProvider`).<br>2. **Multi-Device-Pairing** (Einmal-QR + 6-stelliges SAS + Re-Auth) & gezielter Gerätewiderruf.<br>3. **iOS & Android Builds:** In-Process-Go-Library für `lyrebird` (`c-archive`), Foreground-/Background-Refresh-Sync (ehrlich ohne Push-Server-Falschversprechen). |

### macOS-Releases

**Stand:** Die bisherigen Releases wurden lokal mit `scripts/build_macos_adhoc.sh` gebaut und sind nur ad hoc signiert. Für Notarisierung fehlen ein Apple-Developer-Konto und die unten genannten Secrets.

Der Workflow [Build notarized macOS release](../.github/workflows/release-macos.yml) wird für einen vorhandenen Versions-Tag gestartet. Er baut den Apple-Silicon-Download aus diesem Tag, lässt die App mit Developer ID signieren und notarisieren und stellt das ZIP mit SHA-256-Prüfsumme als Release-Entwurf bereit. Der Buildnachweis des ZIPs lässt sich mit `gh attestation verify Subrosa-macos-arm64.zip --repo McCryptoX/Subrosa` prüfen.

Ins GitHub-Environment `macos-release` gehören die Developer-ID-Zertifikatsdatei als Base64 in `MACOS_CERTIFICATE_P12`, ihr Passwort in `MACOS_CERTIFICATE_PASSWORD` sowie Apple-ID und anwendungsspezifisches Passwort in `MACOS_NOTARY_APPLE_ID` und `MACOS_NOTARY_PASSWORD`. Die Environment-Variablen `MACOS_SIGNING_IDENTITY` und `MACOS_NOTARY_TEAM_ID` nehmen Signaturidentität und Team-ID auf. Die Zertifikatsdatei umfasst auch den privaten Schlüssel. Signatur und Notarisierung werden nur im Release-Build benötigt. Lokale Builds können weiterhin ad-hoc signiert werden.
