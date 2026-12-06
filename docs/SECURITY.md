# Subrosa — Sicherheits- & Kryptographie-Architektur (`SECURITY.md`)

> **Status:** Revision 4.0 — **Targeting NSA CNSA 2.0 & BSI-Hybrid (`TR-02102-1`)**: Umstellung aller kryptographischen Eigen- und MLS-Schichten auf `ML-KEM-1024`, hybride Root-Signaturen (`ML-DSA-87 + Ed25519`), experimentelle IETF-Draft-Suite `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` (`0x0906`), `AES-256-GCM` und `SHA-512` (inklusive Zero-Metadata-Identität und verschlüsseltem `*.subrosa-backup`). *(Hinweis: CNSA 2.0 schreibt keinen Hybrid-KEM vor; die Kombination `ML-KEM-1024 + X25519` bzw. `Ed25519 + ML-DSA-87` folgt der BSI-TR-02102-1-Empfehlung.)*

---

## 1. Identität & OpSec-Richtlinien

- **Neutrale Benennung:** Sämtliche nutzersichtbaren und systemnahen Bezeichner bleiben strikt neutral:
  - App-Name: `Subrosa`
  - Rust-Crate / Library: `subrosa-core` / `subrosa_core`
  - Flutter-Paket / Prozess: `subrosa_app`
  - Bundle-ID / Application-ID: `org.subrosa.app`
  - Gebündeltes Pluggable-Transport-Binary in macOS-Bundles: `Contents/Resources/subrosa-pt`
- **Verbotene Begriffe in Namen & UI:** Wörter wie *Tor*, *Onion*, *Crypto*, *Secret* oder *Vault* werden weder im App-Namen noch in Binary-/Prozessnamen, Bundle-IDs oder nutzersichtbaren UI-Titeln/Labels verwendet.
- **Zero-Secret-Logging (auch in Debug-Builds):**
  - Workspace-Lints setzen `unsafe_code = "deny"` (harter Fehler für gesamten handgeschriebenen Rust-Code; ein lokales `#[allow(...)]` gilt ausschließlich für das generierte Modul `frb_generated`) sowie `dbg_macro = "deny"`, `print_stdout = "deny"`, `print_stderr = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`.
  - Sämtliches Schlüsselmaterial, Nonces, `.onion`-Adressen (`EndpointHandle`), Passwörter, Proxy-Zugangsdaten und Nachrichteninhalte werden über eigene `Debug`-Implementierungen redaktiert (`[REDACTED]`) und erscheinen weder in `tracing`-Logs noch in Fehlerketten, FFI-DTOs oder Crash-Reports.

---

## 2. Zero-Metadata-Identitäts-, Namens- & Einmal-Einladungsmodell

Subrosa vermeidet konsequent jede Verknüpfung mit realen Identifikatoren oder zentralen Metadaten:

1. **Keine personenbezogenen Registrierungsdaten (strikt verboten):**
   - Keine Rufnummern, E-Mail-Adressen, globalen Benutzernamen, zentralen Verzeichnisse und kein Zugriff auf das Betriebssystem-Adressbuch.
   - **Account-Anlage:** Erfolgt zu 100 % lokal und offline durch Generierung des kryptographischen `Root-Identity-Key` (Ed25519) sowie des ersten gerätespezifischen `Device-Key` + MLS-Credentials in `subrosa-core`. Keine Server-Registrierung, keine zentral vergebene ID.

2. **Anzeigename & lokale Spitznamen:**
   - Der Nutzer legt bei der Einrichtung lediglich einen lokal gespeicherten, jederzeit änderbaren **Anzeigenamen** (Alias/Pseudonym) fest — keine Eindeutigkeits- oder Verfügbarkeitsprüfung.
   - Dieser Name wird niemals öffentlich exponiert oder im Klartext übertragen; er wird ausschließlich **Ende-zu-Ende-verschlüsselt** im Kontakt-Handshake (`WireEnvelope::Welcome`) bzw. als verschlüsselte Profil-Nachricht innerhalb einer bestehenden MLS-Gruppe an bereits bestätigte Kontakte übermittelt.
   - Kontakte können lokal in SQLCipher mit einem eigenen lokalen Spitznamen (`contacts.local_alias`) überschrieben werden. Im gesamten MVP gibt es **keine** Profilbilder, Online-/Zuletzt-gesehen-Statusmeldungen oder Tipp-Indikatoren.

3. **Einmal-Einladungen (Anti-Spam & Anti-Korrelation):**
   - Keine öffentliche Suchfunktion und keine dauerhaft teilbare statische Kontakt-ID.
   - **Ehrliche Abwägung & Architekturentscheidung zur Onion-Isolation:** Für *jede* ausstehende Einladung jeweils einen komplett eigenen Tor-Onion-Service hochzufahren wäre mit Arti (`tor-hsservice`) inakzeptabel teuer (30–60 Sekunden Descriptor-Publikation pro Einladung, zusätzliche Introduction-Circuits, höherer RAM-/Akku-Verbrauch).
     - **Entscheidung:** Subrosa trennt strikt zwischen dem langlebigen Chat-Routing (`.onion` des Geräts) und **maximal einem dedizierten, rotierbaren Einladungs-Onion-Service** (`invite-hs-<generation>`, nach Verbrauch oder Ablauf automatisch rotiert).
     - Jede erzeugte Einladung (derzeit als kopierbares `subrosa://invite/...`-Text-Token über ~20–25 KB base64url-JSON inkl. initialem PQ-MLS-`KeyPackage` und doppelt signiertem `DeviceCert`; kompakte ~120-B-Rendezvous-QR-Codes sind für Phase 2 vorgesehen, da vollständige PQ-Zertifikate die QR-Kapazität von ~2,9 KB überschreiten) bindet ein **einmaliges, zufälliges 256-Bit-`invite_secret`** inklusive Ablaufzeitpunkt (`expires_at`, Standard: 24 Stunden).
     - **Stilles Verwerfen auf Transportebene:** Eingehende Handshake-Frames ohne gültiges, unabgelaufenes und unverbrauchtes `invite_secret` werden **still ohne ACK und ohne Fehlermeldung** verworfen (kein Spam, keine Antwort an Unbekannte, kein Existenz-Orakel).
     - Nach Annahme der Einladung wird `invite_secret` atomar in SQLCipher invalidiert/gelöscht.

4. **Verifikation gegen Man-in-the-Middle:**
   - Beide Seiten können im Chat-Detailmenü einen kurzen, deterministischen Sicherheits-Fingerprint (8-stelliger Zahlencode — perspektivisch ergänzt durch 4-Emoji-Repräsentation — abgeleitet aus den gepinnten `Root-Identity-Public-Keys` sowie optional einsehbarer MLS-`epoch_authenticator`) über einen unabhängigen Zweitkanal abgleichen und den Kontakt explizit als `verified` markieren.

5. **Konsequenz für Multi-Device:**
   - Da es keinen zentralen Account gibt, repräsentiert eine Person im Protokoll ihre lokal verknüpfte Geräte-Gruppe (jedes Gerät hat seine eigene Hardware-/Geräte-Identität und ein eigenes `.onion`-Endpoint-Handle).
   - Das Koppeln eines weiteren eigenen Geräts erfolgt ebenfalls über eine lokale Einmal-QR-Einladung plus Bestätigungscode am bereits vertrauenswürdigen Bestandsgerät, sodass das neue Gerät sauber über ein `DeviceCert` autorisiert, in bestehende MLS-Gruppen aufgenommen und bei Verlust gezielt über MLS-`Remove` widerrufen werden kann.

---

## 3. Zweistufiges Schlüsselmodell, Verschlüsseltes Backup (`*.subrosa-backup`) & Stiller Re-Sync

Ziel ist die vollständige, selbsttragende Sicherung und Wiederherstellung bei Geräteverlust oder Neuinstallation, **ohne** dass verifizierte Kontakte neu scannen oder ihre Verifikation wiederholen müssen.

### 3.1 Zweistufiges Schlüsselmodell (Root-Identität vs. Geräte-Schlüssel)
- **`Root-Identity-Key` (Hybrid `Ed25519 + ML-DSA-87` / NIST FIPS 204):** Langlebiger Vertrauensanker einer Person. Kontakte verifizieren und pinnen ausschließlich diesen kombinierten `2624 B` `root_signing_pubkey` (`Ed25519 32 B || ML-DSA-87 2592 B`), abgeleitet per `HKDF-SHA512`. Der private `Root-Identity-Key` (`wrapped_root_seed`) wird im normalen Chatbetrieb **nicht** verwendet, bleibt in der verschlüsselten DB/Keystore weggesperrt und wird nur kurzzeitig für Kontakt-Vertrauen, doppelte Signatur eines `DeviceCert`, Gerätewiderruf oder Backup-Export entsperrt und anschließend via `zeroize` gelöscht.
- **`Device-Key` & MLS-Leaf-Key:** Installationsspezifische Schlüssel (Ed25519 + X25519 + ML-KEM-1024 + MLS ML-DSA-87 Signature & ML-KEM-1024 HPKE Keys), autorisiert durch ein doppelt signiertes Geräte-Zertifikat (`DeviceCert` v2 — gültig nur, wenn **beide** Signaturen verifizieren):
  ```text
  DeviceCert = {
    version: u16 (2),
    root_signing_pubkey: [u8; 2624], // Ed25519 32 B || ML-DSA-87 2592 B
    device_id: String,
    device_signing_pubkey: [u8; 32],
    transport_pubkey_x25519: [u8; 32],
    transport_pubkey_mlkem1024: [u8; 1568],
    device_endpoint_onion: String,
    issued_at: i64,
    sequence_number: u64,
    revoke_prior_devices: bool,
    root_signature_ed25519: [u8; 64],
    root_signature_mldsa87: [u8; 4627]
  }
  ```

### 3.2 Verschlüsselter lokaler Backup-Container (`*.subrosa-backup`)
- **Kryptographie:** Versioniertes Container-Format v2 ohne Klartext-Metadaten im Nutzdatenbereich, verschlüsselt mit einem eigenen, starken Backup-Passwort (Empfehlung ≥ 12–16 Zeichen) über **Argon2id (`m = 131072 KiB`, `t = 4`, `p = 4`)** + **`HKDF-SHA512`** + **`AES-256-GCM`** (`12 B` Nonce, Container-Header vollständig als AAD gebunden).
- **Inhalt des Backups:**
  1. `Root-Identity-Key`-Seed + lokaler Anzeigename + zuletzt bekannte höchste `device_cert_seq`
  2. Vollständiges Kontakt- und Gruppenverzeichnis (gepinnte `root_signing_pubkey`s, letzte `sequence_number` je Kontakt, bekannte `.onion`-Adressen, lokale Spitznamen, Gruppen-IDs, `ui_kind`, Titel & Mitgliederlisten)
  3. Wiederherstellbarer Tor-Onion-Service-Identitäts-Seed (`onion_identity_seed` für den Ein-Geräte-Ersatzfall)
  4. Optional (explizit vom Nutzer beim Export wählbar): reines Text-Nachrichtenarchiv
- **Unverhandelbare Sicherheitsregel (Kein Ratchet-Reuse):** Aktive, ephemere MLS-Ratchet-Schlüssel, private MLS-Leaf-Keys und laufende `outbound_queue`-Zustände werden **niemals** in das Backup exportiert und nach einem Restore **niemals** weiterverwendet (verhindert State-Desync und Nonce-Reuse).
- **Ehrliche Risikoabwägung beim Backup:**
  1. *High-Value-Target:* Der Besitz der `.subrosa-backup`-Datei + Erraten des Backup-Passworts ermöglicht die vollständige Übernahme der Root-Identität (inkl. Ausstellung neuer `DeviceCert`s). Daher sind höhere Argon2id-Kosten (`128 MiB`), Passwort-Mindestanforderungen und getrennte Offline-Verwahrung zwingend.
  2. *Onion-Seed-Kollision:* Ein wiederhergestellter `onion_identity_seed` darf ausschließlich im **Ein-Geräte-Ersatzfall** verwendet werden. Läuft das alte Gerät mit derselben `.onion`-Adresse parallel weiter, entstehen Tor-HSDir-Kollisionen und sporadische Unerreichbarkeit; beim Multi-Device-Kopplungsfall erhält jedes parallele Gerät zwingend seine eigene, getrennte `.onion`-Adresse.

### 3.3 Automatischer, stiller Re-Sync nach Neuinstallation
1. **Import & Schlüssel-Rotation:** Beim Import einer `.subrosa-backup`-Datei generiert `subrosa-core` ein **frisches** `device_id`, neue Geräte- & PQ-Transport-Schlüssel, neue MLS-Credentials/KeyPackages, erhöht `sequence_number = prev_seq + 1`, signiert ein neues `DeviceCert` mit dem wiederhergestellten `Root-Identity-Key` und stellt den `onion_identity_seed` wieder her.
2. **Authentifizierte Reconnect-Nachricht:** Über Tor und die normale persistente Offline-Queue sendet die neue Installation eine signierte `WireEnvelope::Reconnect`-Nachricht (mit `DeviceCert` + frischem `KeyPackage`) an alle gespeicherten Kontakte und Gruppenmitglieder.
3. **Automatische Prüfung beim Empfänger:**
   - Empfängt ein Kontakt ein `WireEnvelope::Reconnect`, prüft `subrosa-core`:
     1. Signatur gültig unter dem bereits gepinnten `contacts.root_signing_pubkey`.
     2. `device_cert.sequence_number > contacts.last_device_cert_seq` (Schutz gegen Replay alter Zertifikate).
   - Bei Erfolg akzeptiert der Empfänger automatisch die neue Geräte-Identität, entfernt das abgelöste alte Leaf aus gemeinsamen MLS-Gruppen und fügt das frische `KeyPackage` atomar ein (**ohne** `trust_state = 'verified'` zurückzusetzen).
   - **Klon-/Konflikt-Erkennung:** Erscheint ein Zertifikat mit niedrigerer oder widersprüchlicher `sequence_number` bei gleichzeitig aktivem Altgerät, schlägt der stille Re-Sync fehl und zeigt eine explizite Sicherheitswarnung an.
   - **UI-Transparenz:** Unaufdringlicher Systemhinweis im Chat (*„Sitzungsschlüssel erneuert – Identität bestätigt“*).
4. **Verbindlicher Testvertrag vor Phase-1.5-Freigabe:** Deterministischer Integrationstest:
   `Instanz A & B chatten → A erstellt Backup → A wird komplett gelöscht & neu initialisiert → A importiert Backup → A & B chatten sofort weiter ohne QR-Neuaustausch und ohne MLS-Fehler`.

---

## 4. Priorisierte Architekturentscheidungen aus der unabhängigen Review (P0–P3)

Die ursprüngliche Spezifikation war bei Netzwerkpartitionen, Hintergrundbetrieb auf Mobilgeräten, Krypto-Padding-Overhead und Phase-1-Keystores stellenweise zu optimistisch. Nachfolgende Entscheidungen legen reale Risiken und Gegenmaßnahmen verbindlich fest:

| Priorität | Review-Thema | Ehrliche Bewertung des Risikos | Verbindliche Architekturentscheidung |
| :--- | :--- | :--- | :--- |
| **P0 (#1)** | **Arti + Onion-Service-Stabilität unter realen Bedingungen** | Höchstes operatives Ausfallrisiko. Kindprozesse (`lyrebird`) verhalten sich auf Desktops unterschiedlich zu Mobile (iOS verbietet `execve` und kappt Background-Sockets nach ~30 s; Android Doze drosselt Tor-Circuits). Eine garantierte Echtzeit-Hintergrund-Erreichbarkeit über Onion-Services ist auf Mobile ohne Push-Server physikalisch nicht seriös versprechbar. | 1. **Desktop:** Explizite 3-stufige Reachability-State-Machine (`bootstrapping` / `published` / `degraded_retry`), automatischer Watchdog-Neustart für `subrosa-pt` bei Prozessabbruch und ehrliche Statusanzeige in der UI (inkl. manueller Sync-Aktion).<br>2. **Mobile Phase 2:** Statt Kindprozess wird `lyrebird` als In-Process-Go-Library (`c-archive` / FFI) gelinkt; Synchronisation über Vordergrund-Sitzungen und OS-Background-Fetch-Fenster (kein falsches „Always-On-Push“-Versprechen).<br>3. **Nachweis:** Verpflichtende 24–72h Soak-Tests mit echten Bridges (`WebTunnel`, `obfs4`) und HTTP-CONNECT-Proxys vor Beta-Freigabe. |
| **P0 (#2)** | **Serverless MLS + Fork-Resolution** | Die 2-stufige Lösung (Tie-Breaker + `readd`/`reboot`) ist konzeptionell richtig, unterschätzte aber (a) **asymetrische Partitionen** und gleichzeitige Reboot-Stürme und (b) das Sicherheitsrisiko beim *automatischen* Neuverschlüsseln von Nachrichten eines verworfenen Branches, falls sich auf dem Gewinner-Branch die **Mitgliederliste geändert** hat (stilles Senden an ungewollte Empfänger oder Ausschluss ohne Nutzerkenntnis). | 1. **Sichere Auto-Re-Encryption-Regel:** Unbestätigte Nachrichten eines verworfenen Branches werden **ausschließlich dann** automatisch neu verschlüsselt, wenn auf dem Gewinner-Branch **keine Mitgliedschaftsänderung** stattfand (nur `Update`-Commits). Bei `Add` oder `Remove` wechselt die Nachricht in den Zustand `paused_membership_changed` mit expliziter Nutzer-Freigabe (*[An aktuelle Gruppe senden] / [Verwerfen]*).<br>2. **Anti-Reboot-Storm:** Nur der deterministische Epochen-Leader darf nach einem 60s-Cooldown einen Gruppen-`reboot` auslösen.<br>3. **UI bei `fork_detected`:** Zunächst dezenter Hinweis (*„Gruppenstatus wird abgeglichen…“*); erst wenn nach >5 Minuten keine Konvergenz erfolgt, eskalierendes Banner mit optionalem Admin-Reset.<br>4. **Chaos-Pflicht & Out-of-Order-Ratchet-Fenster:** Deterministische Partition-/Chaos-Simulation (`tests/mls_chaos.rs`: Tie-Breaker/`Remove`-Wins über 200 Seeds, echte PQ-Split-Brain-Tests und Re-Order/Drop/Duplicate/Corrupt-Mesh-Tests) deckte auf, dass `OpenMLS`s Standardwert (`out_of_order_tolerance = 5`) bei asynchronen Tor-Bursts zu `TooDistantInThePast`-Fehlern führt. `mls.rs` konfiguriert daher `SenderRatchetConfiguration` auf `out_of_order_tolerance = 64` (gelöscht sofort nach Entschlüsselung bzw. Epochenwechsel). |
| **P1 (#3)** | **Keystore Phase 1 als schwächster Punkt** | `Argon2id` + Master-Passwort auf ad-hoc macOS ist gegen gezielte Offline-Forensik (GPU-Brute-Force bei schwachen Passwörtern, fehlende Hardware-Rate-Limits) sowie Laufzeit-Angriffe deutlich schwächer als Hardware-Enklaven. Eine lokal entsperrte Datenbank lässt sich zudem auf ein anderes System kopieren. | 1. **Explizite Nicht-Abdeckung in Phase 1:** Phase 1 schützt **nicht** gegen GPU-Brute-Force auf schwache Passwörter, laufende Malware / RAM-Dumps bei entsperrter App, Keylogger oder das Kopieren der DB+Salt-Datei für spätere Offline-Angriffe.<br>2. **Gegenmaßnahmen sofort:** Konfigurierbare Auto-Lock-Sperrzeit nach Inaktivität, Passwort-Stärke-Hinweis (≥12 Zeichen / Passphrase empfohlen).<br>3. **Phase-2-Priorisierung:** Hardware-Keystores (`AppleSecureEnclaveProvider`, `AndroidStrongBoxProvider`, `WindowsTpmProvider`) erhalten direkt nach Stabilitäts- & Backup-Hardening höchste Priorität mit **Dual-Factor-Key-Wrapping** (`HKDF(hw_enclave_secret || argon2id_passphrase)`). |
| **P2 (#4)** | **UX- & Threat-Model-Lücken (Faktor Mensch)** | Die technische Kryptographie ist stark, aber unbedarfte Nutzer können per Social Engineering eine fremde Einladung akzeptieren oder beim Verlust eines Geräts + bekanntem Master-Passwort den Überblick über gültige Geräte verlieren. | 1. **Verbindlicher Pairing-Flow:** 1:1-Kontakte erfordern aktiven Abgleich des 8-stelligen Sicherheits-Codes vor Markierung als `verified`. Eigene Zweitgeräte (Multi-Device) erfordern **zwingend** Einmal-QR + 6-stellige SAS-Bestätigung am Bestandsgerät + erneute Passwort-/Enklaven-Authentifizierung vor Signatur des `DeviceCert`.<br>2. **Kompromittierungs-Reaktion:** Kompromittiertes Gerät + bekanntes Passwort -> sofortiger Widerruf über ein zweites eigenes Gerät (MLS `Remove`) oder Backup-Restore mit `revoke_prior_devices = true` (invalidiert alte Geräte-Zertifikate bei allen Kontakten).<br>3. **Kontinuierliche Verifikation:** Stilles Re-Keying (`DeviceCert` gültig unter gepinntem `Root-Key`) -> dezenter Chat-Hinweis; Abweichung des `Root-Identity-Key` -> harter, blockierender Sicherheits-Dialog. |
| **P2 (#5)** | **Performance-, Padding- & Größenrealität des PQ-Stacks** | Realistische Größenmessung: Der äußere PQ-Header inkl. 12-B-Nonce und 16-B-AEAD-Tag belegt **`1.629` Bytes** (`1 + 1568 + 32 + 12 + 16`), eine `ML-DSA-87`-Signatur im MLS-`PrivateMessage`-Frame **allein `4.627` Bytes** (`4 KB` passen für vollständige PQ-MLS-Nachrichten also physisch nie in nur 1 Block). Eine normale Kurznachricht belegt in der Praxis **~8 KB (2 Blöcke)**, ein `Welcome`-/Commit-Handshake **~12–20+ KB (3–5+ Blöcke)**. | 1. **Ehrliche Einordnung der `k × 4.096 B`-Block-Ausrichtung:** `seal_pq_envelope` und SQLCipher (`outbound_queue`) erzwingen kleinste Vielfache von `4.096` Bytes (`k × 4 KB`). Das verhindert exaktes Längen-Fingerprinting von Textinhalten, **aber** die Blockanzahl `k` unterscheidet weiterhin grob zwischen Kurznachrichten (`2` Blöcke) und Handshakes/Commits (`3–5+` Blöcke). Konstant-große 16–24-KB-Einheitsframes sind als optionaler Hardening-Schalter gegen grobe Frame-Klassen-Analyse vermerkt.<br>2. **Benchmarks als Pflicht-Gate:** `criterion`-Benchmarks (Seal/Open/MLS-Step auf Referenz- und schwächerer Hardware) sowie automatisierte Memory-Pressure-/Zeroize-Tests vor Phase-2-Mobile-Freigabe. |
| **P2 (#6)** | **Dependency- & Audit-Risiko** | `openmls 0.10.0-rc.1` (+ `libcrux`-Pre-1.0-Crates) und `arti-client 0.49.0` unterliegen Wire-Format- und API-Änderungen. Drei transitive Advisories in `.cargo/audit.toml` sind aktuell akzeptiert und müssen überwacht werden. | 1. **RC-Exit-Policy:** Keine Produktiv-/v1.0-Freigabe auf `-rc`-Dependencies; Wechsel auf `openmls 0.10.0` final innerhalb von maximal 14 Tagen nach Release.<br>2. **Wire-Versionierung:** Alle `WireEnvelope`- und `.subrosa-backup`-Container tragen explizite Schema-Versionsfelder für Migrationspfade.<br>3. **Wartung:** Monatliche Prüfung von `cargo audit` und der Ausnahmen in `.cargo/audit.toml`; Arti-Updates nur gegen bestandene Live-Tests (`tor_e2e.rs`), inklusive Entfernen des Loopback-HTTP-Auth-Adapters sobald `tor-chanmgr` den Basic-Auth-Redaction-Bug upstream behoben hat. |
| **P3 (#7)** | **Scope-Creep-Resistenz** | Steigender Funktionsdruck (Dateien, Sprachnachrichten, Bilder, Link-Previews) erhöht direkt die Parser-Angriffsfläche (Image/Codec-Exploits) und zerstört Traffic-/Metadata-Garantien. | Verbindliche Scope-Schranke: **Ausschließlich reiner Textchat**. Bilder, Dateien, Audio/Video, Link-Previews, Rich-Media-Parser, WebViews, Cloud-Sync und Wallets bleiben dauerhaft out-of-scope. Jeder PR gegen `app/pubspec.yaml` wird auf strikte Abwesenheit von Krypto-, Netzwerk-, SQL- und Protokoll-Packages geprüft. |

---

## 5. Bedrohungsmodell & Kryptographische Schichten

### 5.1 Geschützte Bedrohungen & Ziel-Abdeckung (Targeting CNSA 2.0 & BSI-Hybrid)
1. **Harvest-Now, Decrypt-Later (HNDL):** Abgefangener Netzverkehr wird durch zweifache **ML-KEM-1024**-Absicherung geschützt: innen über das dynamisch fortgeschriebene MLS-Ratchet (`MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87`) und außen über den statischen Geräte-Hybrid-Envelope (`ML-KEM-1024 + X25519`). *Wichtige Abgrenzung:* Der äußere statische Transport-KEM schützt gegen Metadaten-Einsicht und dient als Defense-in-Depth gegen einen Fehler in der PQ-MLS-Suite, bietet aber **keine eigene Forward Secrecy** — FS und PCS stammen ausschließlich aus der inneren MLS-Schicht.
2. **Authentizität & Quanten-Signaturen:** `DeviceCert`s nutzen hybride `Ed25519 + ML-DSA-87`-Signaturen; MLS-Epochen nutzen nativ `ML-DSA-87` (FIPS 204) und `SHA-512`. *(Hinweis zur externen Transportschicht: Das öffentliche Tor-Overlay-Netzwerk (`arti-client`) nutzt netzwerkweit noch klassische `ntor`/Ed25519-Handshake-Kurven für das Onion-Routing; Ende-zu-Ende-Inhalte und Geräte-Identitäten bleiben davon unberührt PQ-geschützt.)*
3. **Passiver & aktiver Netzwerkbeobachter:** Keine zentralen Server, kein APNs/FCM, kein Clearnet-Fallback, kein ungetunneltes DNS, Ausrichtung auf `4.096`-Byte-Blockvielfache (`k × 4 KB`; Blockanzahl `k` bleibt grobes Frame-Klassen-Signal zwischen Kurznachricht und Handshake).
4. **Unternehmensnetzwerke (HTTP-CONNECT-Proxy + DPI):** Umschaltbar zwischen Direktverbindung und Pluggable Transports (`WebTunnel`, `obfs4`, `Snowflake` via `subrosa-pt` / `lyrebird`) inklusive HTTP-CONNECT-Basic-Auth.
5. **Gerätekompromittierung:** FS & PCS pro MLS-Epoche (`MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87`), gezielter Gerätewiderruf ohne Private-Key-Kopieren.
6. **Offline-Forensik:** SQLCipher AES-256 + `KeyStoreProvider`-Kapselung (`Argon2id` + `HKDF-SHA512` + `AES-256-GCM` in Phase 1; Dual-Factor Hardware-Keystores in Phase 2).

### 5.2 Äußere Post-Quantum-Hybrid-Kapselung (ML-KEM-1024 + X25519 + AES-256-GCM)
```text
(ct_mlkem, ss_mlkem1024) = ML-KEM-1024.Encaps(recipient_pk_mlkem1024)
(eph_sk_x25519, eph_pk_x25519) = X25519.KeyGen()
ss_x25519 = X25519(eph_sk_x25519, recipient_pk_x25519)

PRK = HKDF-SHA512-Extract(
    salt = "subrosa-cnsa2-envelope-v2",
    ikm  = ss_mlkem1024 || ss_x25519
)
k_aead = HKDF-SHA512-Expand(
    PRK,
    info = recipient_pk_mlkem1024 || recipient_pk_x25519 || ct_mlkem || eph_pk_x25519 || frame_version,
    L = 32
)
ciphertext = AES-256-GCM.Seal(
    key       = k_aead,
    nonce_12B = random_96bit_nonce,
    plaintext = padded_4kb_mls_frame,
    aad       = envelope_header_bytes
)
```

- **Speicherhygiene:** `zeroize` / `ZeroizeOnDrop` / `secrecy::SecretBox` für sämtliche Schlüssel, Seeds, Nonces und abgeleiteten DB-Keys; `subtle::ConstantTimeEq` für Code- und Tag-Vergleiche.
- **Transport-Workaround (Phase 1, dokumentiert):** `tor-chanmgr 0.49.0` redigiert im direkten Modus unter aktivem `safelog` Basic-Auth-Header fehlerhaft (`[scrubbed]:[scrubbed]`). `subrosa-core` schaltet im Modus `Direct` mit Basic-Auth deshalb einen lokalen, rein auf `127.0.0.1` gebundenen HTTP-Auth-Adapter vor den Unternehmens-Proxy; im Bridge-/PT-Modus greift `TOR_PT_PROXY` direkt über `lyrebird` / `subrosa-pt`.

### 5.3 BSI TR-02102-1 (2026-01) & NSA CNSA 2.0 Konformitätsmatrix

| Bereich | Standard / Vorgabe | Subrosa-Implementierung |
| :--- | :--- | :--- |
| **Hybrider Schlüsselaustausch (KEM)** | BSI TR-02102-1 Hybrid (`ML-KEM-1024 + ECDH`) & CNSA 2.0 (Ziel) | Statischer Geräte-Transport-Key `ML-KEM-1024` (FIPS 203) + `X25519` (RFC 7748 inkl. expliziter `was_contributory()`-Prüfung) + `HKDF-SHA512`-Combiner (`crypto.rs`; FS/PCS kommen aus MLS, nicht aus diesem äußeren statischen KEM) |
| **Gruppen-Schlüsselfortschreibung (MLS)** | PQC-Suiten > 256 Bit Sicherheit | `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` (`0x0906` — **experimenteller IETF-Draft-Codepunkt** aus `draft-ietf-mls-pq-ciphersuites`, noch ohne finale IANA-Registrierung, via Libcrux) in `mls.rs` |
| **Hybride Signaturen** | BSI TR-02102-1 Hybrid + CNSA 2.0 `ML-DSA-87` | Dual-Signatur `Ed25519 + ML-DSA-87` (FIPS 204) auf `RootIdentityKey` & `DeviceCert` (beide Signaturen erforderlich) sowie `ML-DSA-87` in MLS (`identity.rs`) |
| **Symmetrische Verschlüsselung (AEAD)** | 256-Bit AEAD mit eindeutigen 96-Bit-Nonces | `AES-256-GCM` mit CSPRNG-96-Bit-Nonces, 128-Bit-Tag und vollständiger AAD-Header-Bindung in Envelope, Keystore & Backups (`aes-gcm`) |
| **Lokale Datenbank** | Starke At-Rest-Verschlüsselung & HMAC-SHA-512 | `SQLCipher` (`AES-256-CBC`, explizit gepinntes `HMAC_SHA512` + `PBKDF2_HMAC_SHA512`, `cipher_page_size = 4096`, `secure_delete = ON`) |
| **Hash & Passwort-KDF** | `SHA-512` & speicherhartes `Argon2id` | `SHA-512` / `HKDF-SHA512`; `Argon2id` (64 MiB / `t=3` / `p=4` lokal, 128 MiB / `t=4` / `p=4` Backup, 256-Bit-Random-Salt) |
| **Ehrliche Abgrenzung** | Netzwerktransport, Reifegrad & Zertifizierungen | Die darunterliegende Tor-Relay-Schicht (`arti-client 0.49.0`) verwendet klassisches `Curve25519/Ed25519` (E2EE-Nutzdaten bleiben davon unabhängig voll PQ-geschützt); obwohl `vanguards` und `hs-pow-full` aktiviert sind, befindet sich das Arti-Onion-Service-Hosting (`experimental-api`) noch vor 1.0. Zudem bestehen aktuell weder formale ACVP-/KAT-Testvektor-Harnesses noch eine FIPS-140-3-Zertifizierung oder ein externes Drittanbieter-Audit. |

---

## 6. Qualitäts- & Audit-Gates (Verbindlich für jeden Meilenstein)

1. `cargo clippy --workspace --all-targets -- -D warnings` (inkl. `unsafe_code = "deny"` auf allem eigenen Code)
2. `cargo test --workspace` (Unit-Tests; in Phase 1.5 erweitert um Backup-/Silent-Re-Sync-E2E und deterministische MLS-Chaos-Simulation)
3. `cargo audit` (Advisories gegen `Cargo.lock`; dokumentierte Ausnahmen in `.cargo/audit.toml`)
4. `cd app && flutter analyze && flutter test` (inkl. OpSec-Prüfung ohne verbotene Begriffe in UI-Widgets)
5. `./scripts/build_macos_adhoc.sh` inkl. `codesign --verify --deep --strict` und `otool -L`-Prüfung auf 0 Homebrew-/Entwicklerpfad-Abhängigkeiten
6. Expliziter Live-Tor-Test (`cargo test --package subrosa-core --test tor_e2e -- --ignored --nocapture --test-threads=1`) nach jeder Änderung an Transport, Proxy oder Arti-Version
