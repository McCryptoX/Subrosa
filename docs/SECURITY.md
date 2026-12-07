# Subrosa — Sicherheits- & Kryptographie-Architektur (`SECURITY.md`)

> **Status:** Revision 4.1 — **Targeting NSA CNSA 2.0 & BSI-Hybrid (`TR-02102-1`)**: Umstellung aller kryptographischen Eigen- und MLS-Schichten auf `ML-KEM-1024`, hybride Root-Signaturen (`ML-DSA-87 + Ed25519`), experimentelle IETF-Draft-Suite `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` (`0x0906`), grobes 40-KiB-Bucket-Padding mit `0..=2 × 4 KiB` CSPRNG-Jitter, rotierbare äußere PQ-Transportschlüssel (`TransportKeyUpdate`), kompakte QR-fähige `subrosa://inv2/...`-Einladungen (`189` Zeichen), `AES-256-GCM` und `SHA-512` (inklusive Zero-Metadata-Identität und verschlüsseltem `*.subrosa-backup`). *(Hinweis: CNSA 2.0 schreibt keinen Hybrid-KEM vor; die Kombination `ML-KEM-1024 + X25519` bzw. `Ed25519 + ML-DSA-87` folgt der BSI-TR-02102-1-Empfehlung.)*

---

## 1. Identität & OpSec-Richtlinien

- **Neutrale Benennung:** Sämtliche nutzersichtbaren und systemnahen Bezeichner bleiben strikt neutral:
  - App-Name: `Subrosa`
  - Rust-Crate / Library: `subrosa-core` / `subrosa_core`
  - Flutter-Paket / Prozess: `subrosa_app`
  - Bundle-ID / Application-ID: `org.subrosa.app`
  - Gebündeltes Pluggable-Transport-Binary in macOS-Bundles: `Contents/Resources/subrosa-pt`; unter Windows und Linux liegt `subrosa-pt` neben der Programmdatei
- **Verbotene Begriffe in Namen & UI:** Wörter wie *Tor*, *Onion*, *Crypto*, *Secret* oder *Vault* werden weder im App-Namen noch in Binary-/Prozessnamen, Bundle-IDs oder nutzersichtbaren UI-Titeln/Labels verwendet.
- **Zero-Secret-Logging (auch in Debug-Builds):**
  - Workspace-Lints setzen `unsafe_code = "deny"` (harter Fehler für gesamten handgeschriebenen Rust-Code; ein lokales `#[allow(...)]` gilt ausschließlich für das generierte Modul `frb_generated`) sowie `dbg_macro = "deny"`, `print_stdout = "deny"`, `print_stderr = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`.
  - Sämtliches Schlüsselmaterial, Nonces, `.onion`-Adressen (`EndpointHandle`), Passwörter, Proxy-Zugangsdaten und Nachrichteninhalte werden über eigene `Debug`-Implementierungen redaktiert (`[REDACTED]`) und erscheinen weder in `tracing`-Logs noch in Fehlerketten, FFI-DTOs oder Crash-Reports.

---

## 2. Zero-Metadata-Identitäts-, Namens- & Einmal-Einladungsmodell

Subrosa vermeidet konsequent jede Verknüpfung mit realen Identifikatoren oder zentralen Metadaten:

1. **Keine personenbezogenen Registrierungsdaten (strikt verboten):**
   - Keine Rufnummern, E-Mail-Adressen, globalen Benutzernamen, zentralen Verzeichnisse und kein Zugriff auf das Betriebssystem-Adressbuch.
   - **Account-Anlage:** Erfolgt zu 100 % lokal und offline durch Generierung des hybriden `Root-Identity-Key` (`Ed25519 + ML-DSA-87`) sowie des ersten gerätespezifischen `Device-Key` + MLS-Credentials in `subrosa-core`. Keine Server-Registrierung, keine zentral vergebene ID.

2. **Anzeigename & lokale Spitznamen:**
   - Der Nutzer legt bei der Einrichtung lediglich einen lokal gespeicherten, jederzeit änderbaren **Anzeigenamen** (Alias/Pseudonym) fest — keine Eindeutigkeits- oder Verfügbarkeitsprüfung.
   - Dieser Name wird niemals öffentlich exponiert oder im Klartext übertragen; er wird ausschließlich **Ende-zu-Ende-verschlüsselt** im Kontakt-Handshake (`WireEnvelope::InviteAccept`) bzw. als verschlüsselte Profil-Nachricht innerhalb einer bestehenden MLS-Gruppe an bereits bestätigte Kontakte übermittelt.
   - Kontakte können lokal in SQLCipher mit einem eigenen lokalen Spitznamen (`contacts.local_alias`) überschrieben werden. Im gesamten MVP gibt es **keine** Profilbilder, Online-/Zuletzt-gesehen-Statusmeldungen oder Tipp-Indikatoren.

3. **Einmal-Einladungen (Anti-Spam & Anti-Korrelation):**
   - Keine öffentliche Suchfunktion und keine dauerhaft teilbare statische Kontakt-ID.
   - **Ehrliche Abwägung & Architekturentscheidung zur Onion-Isolation:** Für *jede* ausstehende Einladung jeweils einen komplett eigenen Tor-Onion-Service hochzufahren wäre mit Arti (`tor-hsservice`) inakzeptabel teuer (30–60 Sekunden Descriptor-Publikation pro Einladung, zusätzliche Introduction-Circuits, höherer RAM-/Akku-Verbrauch).
     - **Entscheidung:** Subrosa trennt strikt zwischen dem langlebigen Chat-Routing (`.onion` des Geräts) und **maximal einem dedizierten, rotierbaren Einladungs-Onion-Service** pro laufender Netzwerkverbindung.
     - **Zweistufiges, QR-fähiges Kompakt-Einladungsprotokoll (`subrosa://inv2/...`, exakt `189` Zeichen):**
       1. Vollständige PQ-MLS-`KeyPackage`s plus doppelt signierte `DeviceCert`s (~15–22 KB) überschreiten die Kapazität eines einzelnen QR-Codes (~2,9 KB). `create_compact_one_time_invite` erzeugt deshalb ein festlängen-kodiertes `130`-Byte-Binärtoken (`version u16 || expires_at i64 || invite_secret 32 B || root_pubkey_pin 32 B || onion_stem 56 B`), das als `subrosa://inv2/<base64url>` exakt **`189` Zeichen** misst und problemlos in einen einzelnen Standard-QR-Code passt.
       2. Beim Einlösen prüft der Anfragende zunächst lokal `expires_at`, generiert ein **einmaliges ephemeres `ML-KEM-1024 + X25519`-Antwortschlüsselpaar** (`ZeroizeOnDrop`) und sendet ein auf `{40, 44, 48} KiB` gepaddetes `InviteFetchRequest` mit `invite_secret` an den rotierbaren Einladungs-Onion-Service.
       3. Der Einladende validiert `invite_secret` nicht-destruktiv in SQLCipher und liefert das `OneTimeInviteToken` (`KeyPackage` + `DeviceCert` v3) verschlüsselt unter dem ephemeren PQ-Antwortschlüssel zurück (der endgültige atomare Verbrauch des `invite_secret` erfolgt erst mit dem authentifizierten MLS-`Welcome`).
       4. Der Anfragende prüft in konstanter Zeit den im Token gepinnten `256`-Bit-`SHA-512/256`-Hash des `Root-Identity-Public-Key` (`verify_root_pubkey_pin`) sowie beide `Ed25519 + ML-DSA-87`-Zertifikatssignaturen. Zusätzlich muss das `KeyPackage` mit genau dem MLS-Signaturschlüssel signiert sein, auf den das `DeviceCert` v3 verweist. Erst diese Bindung verhindert, dass ein Angreifer auf dem Transportpfad ein echtes Zertifikat mit einem eigenen `KeyPackage` kombiniert. Der Pin schützt nur, solange die Einladung selbst über einen vertrauenswürdigen Kanal kam; dafür gibt es die Sicherheitsnummer.
     - **Stilles Verwerfen auf Transportebene (`SilentDrop`):** Eingehende `InviteFetchRequest`- oder `Welcome`-Frames mit unbekanntem, abgelaufenem oder bereits verbrauchtem `invite_secret` werden **still mit `0` Antwortbytes und ohne Fehlermeldung** verworfen (kein Spam, keine Antwort an Unbekannte, kein Existenz-Orakel).
     - Nach Annahme der Einladung wird `invite_secret` atomar in SQLCipher invalidiert und die `invite-hs-<generation>` rotiert, sobald keine offenen Einladungen mehr existieren.

4. **Verifikation gegen Man-in-the-Middle:**
   - Beide Seiten können im Chat-Detailmenü eine deterministische Sicherheitsnummer über einen unabhängigen Zweitkanal abgleichen und den Kontakt danach als `verified` markieren. Die Nummer hat 30 Ziffern in sechs Fünfergruppen (rund 100 Bit) und wird aus den gepinnten `Root-Identity-Public-Keys` abgeleitet; 4 Emojis dienen nur als schnelle Vorschau.
   - Der frühere 8-stellige Code hatte nur rund 27 Bit und ließ sich mit einem passend gewählten Root-Schlüssel nachbauen.

5. **Konsequenz für Multi-Device (geplant, Phase 2B):**
   - Heute hat jedes Konto genau ein aktives Gerät. Da es keinen zentralen Account gibt, soll eine Person im Protokoll künftig ihre lokal verknüpfte Geräte-Gruppe repräsentieren (jedes Gerät mit eigener Geräte-Identität und eigenem `.onion`-Endpoint-Handle).
   - Das geplante Koppeln eines weiteren eigenen Geräts erfolgt ebenfalls über eine lokale Einmal-QR-Einladung plus Bestätigungscode am bereits vertrauenswürdigen Bestandsgerät, sodass das neue Gerät sauber über ein `DeviceCert` autorisiert, in bestehende MLS-Gruppen aufgenommen und bei Verlust gezielt über MLS-`Remove` widerrufen werden kann.

---

## 3. Zweistufiges Schlüsselmodell, Verschlüsseltes Backup (`*.subrosa-backup`) & Stiller Re-Sync

Ziel ist die vollständige, selbsttragende Sicherung und Wiederherstellung bei Geräteverlust oder Neuinstallation, **ohne** dass verifizierte Kontakte neu scannen oder ihre Verifikation wiederholen müssen.

### 3.1 Zweistufiges Schlüsselmodell (Root-Identität vs. Geräte-Schlüssel)
- **`Root-Identity-Key` (Hybrid `Ed25519 + ML-DSA-87` / NIST FIPS 204):** Langlebiger Vertrauensanker einer Person. Kontakte verifizieren und pinnen ausschließlich diesen kombinierten `2624 B` `root_signing_pubkey` (`Ed25519 32 B || ML-DSA-87 2592 B`), abgeleitet per `HKDF-SHA512`. Der private `Root-Identity-Key` (`wrapped_root_seed`) wird im normalen Chatbetrieb **nicht** verwendet, bleibt in der verschlüsselten DB/Keystore weggesperrt und wird nur kurzzeitig für Kontakt-Vertrauen, doppelte Signatur eines `DeviceCert`, Gerätewiderruf oder Backup-Export entsperrt und anschließend via `zeroize` gelöscht.
- **`Device-Key` & MLS-Leaf-Key:** Installationsspezifische Schlüssel (Ed25519 + X25519 + ML-KEM-1024 + MLS ML-DSA-87 Signature & ML-KEM-1024 HPKE Keys), autorisiert durch ein doppelt signiertes Geräte-Zertifikat (`DeviceCert` v3 — gültig nur, wenn **beide** Signaturen verifizieren). Jedes Gerät hat genau einen stabilen MLS-Signaturschlüssel; das Zertifikat bindet ihn über einen Hash. Jedes MLS-Leaf (aus Einladung, Reconnect, Welcome oder Commit) wird abgelehnt, wenn sein Signaturschlüssel nicht zum Zertifikat seiner `device_id` passt, und Updates dürfen Identität und Signaturschlüssel eines Leafs nicht ändern:
  ```text
  DeviceCert = {
    version: u16 (3),
    root_signing_pubkey: [u8; 2624], // Ed25519 32 B || ML-DSA-87 2592 B
    device_id: String,
    device_signing_pubkey: [u8; 32],
    transport_pubkey_x25519: [u8; 32],
    transport_pubkey_mlkem1024: [u8; 1568],
    device_endpoint_onion: String,
    mls_signature_key_hash: [u8; 32], // SHA-512/256-Commitment auf den MLS-ML-DSA-87-Schlüssel
    issued_at: i64,
    sequence_number: u64,
    revoke_prior_devices: bool,
    root_signature_ed25519: [u8; 64],
    root_signature_mldsa87: [u8; 4627]
  }
  ```

### 3.2 Verschlüsselter lokaler Backup-Container (`*.subrosa-backup`)
- **Kryptographie:** Versioniertes Container-Format v2 ohne Klartext-Metadaten im Nutzdatenbereich, verschlüsselt mit einem eigenen, starken Backup-Passwort (Empfehlung sechs zufällig ausgewürfelte Wörter nach Diceware) über **Argon2id (`m = 131072 KiB`, `t = 4`, `p = 4`)** + **`HKDF-SHA512`** + **`AES-256-GCM`** (`12 B` Nonce, Container-Header vollständig als AAD gebunden).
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
1. **Import & Schlüssel-Rotation:** Beim Import einer `.subrosa-backup`-Datei generiert `subrosa-core` ein **frisches** `device_id`, neue Geräte- & PQ-Transport-Schlüssel, einen neuen stabilen MLS-Signaturschlüssel samt KeyPackages, wählt eine monoton höhere `sequence_number` (Unix-Zeitwert plus Zähler), signiert ein neues `DeviceCert` mit dem wiederhergestellten `Root-Identity-Key` und stellt den `onion_identity_seed` wieder her.
2. **Authentifizierte Reconnect-Nachricht:** Über Tor und die normale persistente Offline-Queue sendet die neue Installation eine signierte `WireEnvelope::Reconnect`-Nachricht (mit `DeviceCert` + frischem `KeyPackage`) an alle gespeicherten Kontakte und Gruppenmitglieder.
3. **Automatische Prüfung beim Empfänger:**
   - Empfängt ein Kontakt ein `WireEnvelope::Reconnect`, prüft `subrosa-core`:
     1. Signatur gültig unter dem bereits gepinnten `contacts.root_signing_pubkey`.
     2. `device_cert.sequence_number > contacts.last_device_cert_seq` (Schutz gegen Replay alter Zertifikate).
   - Bei Erfolg akzeptiert der Empfänger automatisch die neue Geräte-Identität (**ohne** `trust_state = 'verified'` zurückzusetzen). Pro Chat erhält jedes verbleibende Mitglied einen eigenen Reconnect mit eigenem `KeyPackage`, aber nur das Mitglied mit der kleinsten `device_id` ersetzt das alte Leaf und verteilt den Commit an alle anderen. So spaltet sich eine Gruppe mit drei oder mehr Personen nicht auf. Das `KeyPackage` muss zum MLS-Schlüssel im neuen `DeviceCert` passen.
   - **Klon-/Konflikt-Erkennung:** Ein Zertifikat mit niedrigerer oder bereits bekannter `sequence_number` wird nicht übernommen (`CertSequenceConflict`), das Gerät also nicht neu eingebunden. Eine sichtbare Warnung in der App fehlt dafür noch.
   - **UI-Transparenz:** Unaufdringlicher Systemhinweis im Chat (*„Sitzungsschlüssel erneuert – Identität bestätigt“*).
4. **Verbindlicher Testvertrag vor Phase-1.5-Freigabe:** Deterministischer Integrationstest:
   `Instanz A & B chatten → A erstellt Backup → A wird komplett gelöscht & neu initialisiert → A importiert Backup → A & B chatten sofort weiter ohne QR-Neuaustausch und ohne MLS-Fehler`.

---

## 4. Priorisierte Architekturentscheidungen aus der unabhängigen Review (P0–P3)

Die ursprüngliche Spezifikation war bei Netzwerkpartitionen, Hintergrundbetrieb auf Mobilgeräten, Krypto-Padding-Overhead und Phase-1-Keystores stellenweise zu optimistisch. Nachfolgende Entscheidungen legen reale Risiken und Gegenmaßnahmen verbindlich fest:

| Priorität | Review-Thema | Ehrliche Bewertung des Risikos | Verbindliche Architekturentscheidung |
| :--- | :--- | :--- | :--- |
| **P0 (#1)** | **Arti + Onion-Service-Stabilität unter realen Bedingungen** | Höchstes operatives Ausfallrisiko. Kindprozesse (`lyrebird`) verhalten sich auf Desktops unterschiedlich zu Mobile (iOS verbietet `execve` und kappt Background-Sockets nach ~30 s; Android Doze drosselt Tor-Circuits). Eine garantierte Echtzeit-Hintergrund-Erreichbarkeit über Onion-Services ist auf Mobile ohne Push-Server physikalisch nicht seriös versprechbar. | 1. **Desktop:** Explizite 3-stufige Reachability-State-Machine (`bootstrapping` / `published` / `degraded_retry`), automatischer Watchdog-Neustart für `subrosa-pt` bei Prozessabbruch und ehrliche Statusanzeige in der UI (inkl. manueller Sync-Aktion).<br>2. **Mobile Phase 2:** Statt Kindprozess wird `lyrebird` als In-Process-Go-Library (`c-archive` / FFI) gelinkt; Synchronisation über Vordergrund-Sitzungen und OS-Background-Fetch-Fenster (kein falsches „Always-On-Push“-Versprechen).<br>3. **Nachweis:** Verpflichtende 24–72h Soak-Tests mit echten Bridges (`WebTunnel`, `obfs4`) und HTTP-CONNECT-Proxys vor Beta-Freigabe. |
| **P0 (#2)** | **Serverless MLS und Partitionen** | Verzögerte Commits und konkurrierende Branches sind getrennte Fälle. Eine geänderte Mitgliederliste kann das erneute Verschlüsseln an unbeabsichtigte Empfänger auslösen. | Bei einer Mitgliedschaftsänderung gehen ungesendete Nachrichten in `paused_membership_changed` und warten auf Freigabe. Bereits teilweise zugestellte Nachrichten laufen weiter. `out_of_order_tolerance = 64` begrenzt den Übersprung innerhalb einer Epoche. `max_past_epochs = 3` hält bis zu drei frühere Epochen mit verbliebenem Entschlüsselungsmaterial in SQLCipher, damit verspätete Nachrichten weiter zugestellt werden können. Eine Kompromittierung des entsperrten Profils kann auf dieses begrenzte Fenster zurückgreifen. Trifft eine Nachricht vor dem Commit ihrer Epoche ein, bleibt das ACK bis zur verarbeitbaren Wiederholung aus. Der Partitionstest prüft über zwölf Seeds, dass die `epoch_authenticator`-Werte nach verzögerten Commits übereinstimmen. Automatische Wiedervereinigung konkurrierender Branches ist geplant. |
| **P1 (#3)** | **Keystore Phase 1 als schwächster Punkt** | `Argon2id` + Master-Passwort auf ad-hoc macOS ist gegen gezielte Offline-Forensik (GPU-Brute-Force bei schwachen Passwörtern, fehlende Hardware-Rate-Limits) sowie Laufzeit-Angriffe deutlich schwächer als Hardware-Enklaven. Eine lokal entsperrte Datenbank lässt sich zudem auf ein anderes System kopieren. | 1. **Explizite Nicht-Abdeckung in Phase 1:** Phase 1 schützt **nicht** gegen GPU-Brute-Force auf schwache Passwörter, laufende Malware / RAM-Dumps bei entsperrter App, Keylogger oder das Kopieren der DB+Salt-Datei für spätere Offline-Angriffe.<br>2. **Gegenmaßnahmen sofort:** Konfigurierbare Auto-Lock-Sperrzeit nach Inaktivität, lokale Schätzung der Ratebarkeit mit zxcvbn und Empfehlung von sechs zufällig ausgewürfelten Wörtern nach Diceware.<br>3. **Phase-2-Priorisierung:** Hardware-Keystores (`AppleSecureEnclaveProvider`, `AndroidStrongBoxProvider`, `WindowsTpmProvider`) erhalten direkt nach Stabilitäts- & Backup-Hardening höchste Priorität mit **Dual-Factor-Key-Wrapping** (`HKDF(hw_enclave_secret || argon2id_passphrase)`). |
| **P2 (#4)** | **UX- & Threat-Model-Lücken (Faktor Mensch)** | Die technische Kryptographie ist stark, aber unbedarfte Nutzer können per Social Engineering eine fremde Einladung akzeptieren oder beim Verlust eines Geräts + bekanntem Master-Passwort den Überblick über gültige Geräte verlieren. | 1. **Verbindlicher Pairing-Flow:** 1:1-Kontakte erfordern aktiven Abgleich der 30-stelligen Sicherheitsnummer vor Markierung als `verified`. Eigene Zweitgeräte (Multi-Device, geplant) sollen **zwingend** Einmal-QR + 6-stellige SAS-Bestätigung am Bestandsgerät + erneute Passwort-/Enklaven-Authentifizierung vor Signatur des `DeviceCert`.<br>2. **Kompromittierungs-Reaktion:** Kompromittiertes Gerät + bekanntes Passwort -> sofortiger Widerruf über ein zweites eigenes Gerät (MLS `Remove`) oder Backup-Restore mit `revoke_prior_devices = true` (invalidiert alte Geräte-Zertifikate bei allen Kontakten).<br>3. **Kontinuierliche Verifikation:** Stilles Re-Keying (`DeviceCert` gültig unter gepinntem `Root-Key`) -> dezenter Chat-Hinweis; Abweichung des `Root-Identity-Key` -> Abbruch mit Sicherheitswarnung beim Einlösen einer Einladung; Reconnects und Zertifikate mit fremdem Root-Schlüssel werden verworfen. |
| **P2 (#5)** | **Framegrößen und Padding** | Der äußere PQ-Overhead inklusive Nonce und AEAD-Tag umfasst 1.629 Bytes. Eine ML-DSA-87-Signatur umfasst 4.627 Bytes. In der Messung lag der binäre 1:1-InviteAccept mit enthaltenem MLS-Welcome bei rund 36.000 Bytes vor der äußeren Verschlüsselung. | Wire v3 kodiert Frames als MessagePack mit binären Schlüsseln, Signaturen und MLS-Daten. `seal_pq_envelope` rundet auf Vielfache von 40 KiB und addiert unabhängig 0 bis 2 zufällige 4-KiB-Blöcke. Der Engine-Test misst Lesebestätigung, Kurztext, einen 16-KiB-Text, Schlüsselupdate, einen Remove-Commit und einen 1:1-InviteAccept bei 40, 44 oder 48 KiB. Der getestete Gruppen-Welcome und der Add-Commit mit zusätzlichem Zertifikat liegen bei 80, 84 oder 88 KiB. Tor verwendet ab Linkprotokoll v4 für festformatige Zellen 514 Bytes. Zellgröße und Paketsegmentierung ändern das beobachtbare Gesamtvolumen und Timing eines Streams nicht grundsätzlich. Der Text bleibt auf 16.384 UTF-8-Bytes begrenzt. [Tor-Spezifikation zur Zellgröße](https://spec.torproject.org/tor-spec/preliminaries.html) |
| **P2 (#6)** | **Dependency- & Audit-Risiko** | `openmls 0.10.0-rc.1` (+ `libcrux`-Pre-1.0-Crates) und `arti-client 0.49.0` (`experimental-api` für Onion-Service-Hosting trotz aktivem `vanguards` + `hs-pow-full`) unterliegen Wire-Format- und API-Änderungen. Drei transitive Advisories in `.cargo/audit.toml` sowie fünf transitive `unmaintained`-Hinweise müssen überwacht werden. | 1. **RC-Exit-Policy:** Keine Produktiv-/v1.0-Freigabe auf `-rc`-Dependencies; Wechsel auf `openmls 0.10.0` final innerhalb von maximal 14 Tagen nach Release.<br>2. **Wire-Versionierung:** Die äußere Hülle prüft Wire-Version 3. MLS-Anwendungsdaten, kompakte Einladungen und Backup-Container haben eigene Versionsfelder.<br>3. **Transitive Audit-Governance:** Monatliche Prüfung der 3 ignorierten Advisories (`RUSTSEC-2023-0071`, `RUSTSEC-2026-0387`, `RUSTSEC-2026-0502`) sowie der 5 bewusst nicht unterdrückten transitiven `unmaintained`-Warnungen (`bincode 2.0.1`, `chrono 0.4.45`, `humantime 2.4.0`, `paste 1.0.15`, `proc-macro-error2 2.0.1` — keine davon direkt von `subrosa-core` genutzt); Arti-Updates nur gegen bestandene Live-Tests (`tor_e2e.rs`). |
| **P3 (#7)** | **Dateien und Scope-Creep** | Dateien vergrößern die Angriffsfläche: Fremde Inhalte können beim Öffnen in anderen Programmen gefährlich sein, und Menge und Dauer einer Übertragung bleiben für Beobachter des Netzverkehrs sichtbar. Weitere Medienfunktionen (Vorschauen, Sprachnachrichten, Link-Vorschauen) würden Parser in den Prozess holen. | Dateien nur im Direktchat, höchstens 100 MiB, nur nach Annahme durch den Empfänger. Der Kern behandelt Inhalte als Bytes; Vorschau, Inhaltsanalyse und automatisches Öffnen gibt es nicht. Der Export erfordert einen ausdrücklich gewählten Speicherort. Bilder- und Medien-Parser, Link-Vorschauen, WebViews, Cloud-Sync und Wallets bleiben out-of-scope. Jeder PR gegen `app/pubspec.yaml` wird auf Abwesenheit von Krypto-, Netzwerk-, SQL- und Protokoll-Packages geprüft. |

### Zweites Profil und Onion-Schlüssel auf der Festplatte

- **Zwei feste Plätze:** Im Profilordner liegen immer `profiles/slot-0.db` und `profiles/slot-1.db` neben dem gemeinsamen `keystore.salt`. Jeder Platz ist entweder eine SQLCipher-Datenbank oder ein Platzhalter aus Zufallsbytes (512 KiB bis 2 MiB in 4-KiB-Seiten). Ohne Schlüssel sind beide nicht unterscheidbar, weil SQLCipher auch den Datei-Kopf verschlüsselt.
- **Entsperren:** Argon2id läuft einmal, danach probiert der Kern den Schlüssel an beiden Plätzen. Geöffnet wird nur ohne Anlegen neuer Dateien (`SQLITE_OPEN_READ_WRITE` ohne `CREATE`). Ein falsches Passwort und ein leerer Platz liefern denselben Fehler und verändern keine Datei; das prüft ein Test byteweise.
- **Neuinstallation und Umzug:** Das erste Profil landet auf einem zufälligen Platz, der andere bekommt einen Platzhalter. Ein altes `subrosa.db` samt WAL wird beim ersten Start in einen zufälligen Platz verschoben.
- **Zweites Profil anlegen:** Nur aus einem entsperrten Profil. Der andere Platz wird ersetzt, egal was er enthält; der Dialog sagt das in jedem Profil wortgleich. Das neue Profil übernimmt die Netzwerkeinstellungen, damit es zum Beispiel ebenfalls über Brücken verbindet. Ein Passwort, das bereits das aktuelle Profil öffnet, wird abgelehnt.
- **Onion-Schlüssel nur im Arbeitsspeicher:** Arti nutzt einen flüchtigen Schlüsselspeicher (`ArtiKeystoreKind::Ephemeral`). Der Onion-Identitätsschlüssel wird bei jedem Start aus der verschlüsselten Datenbank abgeleitet. Bis `v0.1.0-alpha.7` legte Arti ihn unverschlüsselt unter `net/state/keystore` ab; dieser Ordner und die dienstbezogenen Ordner unter `net/state/hss` werden jetzt beim Entsperren und Sperren gelöscht. Auf SSDs ist dieses Löschen nicht forensisch sicher.
- **Grenzen:** Änderungszeit und Größe zeigen einem Forensiker, welcher Platz benutzt wird. Der Arti-Zustand (Guards, Verzeichnis) unter `net/` ist für beide Profile gemeinsam.

### Dateitransfer im Direktchat

Protokoll v2 (`WireEnvelope::FileV1`, Migration `0008`):

- **Steuerung über MLS:** Angebot (Name, Typ, Größe, SHA-512/256 der ganzen Datei und Dateischlüssel), Anforderungen, Abschluss, Ablehnung und Abbruch laufen als authentifizierte MLS-Anwendungsnachrichten. Der Empfänger prüft, dass der Absender das andere Mitglied des Direktchats ist.
- **Dateiteile:** Ein frischer AES-256-GCM-Schlüssel pro Datei schützt Teile zu je 24 KiB. Die Nonce enthält den Teilindex; Transfer-ID, Gesamtgröße und Index sind authentifizierte Zusatzdaten. Jeder Teil trägt zusätzlich seinen SHA-512/256-Wert. Alle Dateiframes passen in die Klassen 40, 44 und 48 KiB.
- **Fenster:** Der Empfänger bestätigt alle acht lückenlos gespeicherten Teile. Der Sender hält höchstens 16 unbestätigte Teile in der Warteschlange und verschickt bis zu vier Frames gleichzeitig. Umsortierte Teile werden gespeichert, sobald sie geprüft sind.
- **Atomarität und Wiederholung:** Jeder geprüfte Teil und die zugehörige Antwort entstehen in einer SQLCipher-Transaktion. Eine Tabelle mit Frame-Prüfsummen erkennt erneut zugestellte Frames, auch nach dem Löschen einer Übertragung.
- **Abbruch:** Beide Seiten können jederzeit abbrechen. Noch nicht verschickte Frames werden verworfen, gespeicherte Teile und der Dateischlüssel gelöscht. Spätere Frames zu dieser Übertragung werden angenommen und ignoriert.
- **Speicher und Sperre:** Der Sender legt einen verschlüsselten Schnappschuss im Profil ab. Vorbereitung und Export laufen in Etappen zu 1,5 MiB; zwischen den Etappen gibt der Kern die Profilsperre frei, damit Nachrichten weiterlaufen. Eine beim Beenden unterbrochene Vorbereitung wird beim nächsten Start verworfen.
- **Export:** „Speichern unter …“ entschlüsselt alle Teile in eine temporäre Datei im Zielordner, prüft den SHA-512/256-Wert der ganzen Datei und ersetzt erst danach das Ziel.

---

## 5. Bedrohungsmodell & Kryptographische Schichten

### 5.1 Geschützte Bedrohungen & Forward-Secrecy-Architektur (Targeting CNSA 2.0 & BSI-Hybrid)
1. **Harvest-Now, Decrypt-Later (HNDL) & Zweistufige Forward Secrecy:** Abgefangener Netzverkehr wird durch zweifache **ML-KEM-1024**-Absicherung geschützt:
   - **Innere Schicht (Nachrichten-FS & Post-Compromise Security):** Jede Textnachricht und Quittung läuft durch das dynamische MLS-Secret-Tree-Ratchet (`MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87`). Sensible Metadaten (`sender_display_name`, `lamport_clock`, `created_at`) sind zusammen mit `body_text` **innerhalb** des ratchetierten MLS-`PrivateMessage` (`MlsApplicationPayload` v2) gekapselt. Selbst eine spätere Kompromittierung des äußeren Geräte-Transportschlüssels legt daher weder vergangene Nachrichteninhalte noch Absender-Pseudonyme oder Zeitstempel offen.
   - **Äußere Schicht (ephemerer Sender-KEM und Schlüsselrotation):** Jedes Frame erhält frische senderseitige KEM-Werte. Bei aktiver Verbindung und vorhandenen Chats rotiert Subrosa standardmäßig nach 24 Stunden den Geräteschlüssel und kündigt ihn mit einem signierten `TransportKeyUpdate` an. Der alte Schlüssel bleibt im Arbeitsspeicher höchstens für das standardmäßig zehnminütige Empfangsfenster gültig. Sperren und Neustart verwerfen ihn. Text- und Kontrollframes in der SQLCipher-Warteschlange erhalten ihre äußere Verschlüsselung beim Versand mit dem dann bekannten Empfängerschlüssel. Ein zuerst abgerufener Einladungs-Handshake verwendet den Schlüssel aus dem abgerufenen Zertifikat. Die monotone Zertifikatsfolge nutzt einen Unix-Zeitwert und einen Zähler. Ein Restore kalkuliert eine Sekunde Vorlauf gegenüber normalen Rotationen und setzt eine hinreichend aktuelle Systemuhr voraus.
2. **Authentizität & Quanten-Signaturen:** `DeviceCert`s nutzen hybride `Ed25519 + ML-DSA-87`-Signaturen; MLS-Epochen nutzen nativ `ML-DSA-87` (FIPS 204) und `SHA-512`. *(Hinweis zur externen Transportschicht: Das öffentliche Tor-Overlay-Netzwerk (`arti-client`) nutzt netzwerkweit noch klassische `ntor`/Ed25519-Handshake-Kurven für das Onion-Routing; Ende-zu-Ende-Inhalte und Geräte-Identitäten bleiben davon unberührt PQ-geschützt.)*
3. **Passiver und aktiver Netzwerkbeobachter:** Es gibt keinen zentralen Server, keinen Push-Dienst und keinen Clearnet-Fallback. Padding fasst mehrere Frameklassen zusammen. Große Frames, Übertragungszeiten und das Gesamtvolumen bleiben als Merkmale sichtbar.
   - **Grenze der äußeren Hülle:** Wer den Transportschlüssel des Empfängers besitzt (also der Empfänger selbst oder ein Angreifer mit Zugriff auf dessen Gerät), sieht im äußeren Umschlag Konto- und Geräte-ID des Absenders, Chat-ID, Nachrichten-ID und MLS-Epoche. Inhalte, Anzeigenamen und Zeitstempel bleiben im MLS-Ratchet.
   - **Lastbegrenzung:** Jeder Onion-Listener verarbeitet höchstens 32 eingehende Streams gleichzeitig; weitere warten auf einen freien Platz.
4. **Unternehmensnetzwerke (HTTP-CONNECT-Proxy + DPI):** Umschaltbar zwischen Direktverbindung und Pluggable Transports (`WebTunnel`, `obfs4`, `Snowflake` via `subrosa-pt` / `lyrebird`) inklusive HTTP-CONNECT-Basic-Auth.
5. **Gerätekompromittierung:** FS & PCS pro MLS-Epoche (`MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87`), gezielter Gerätewiderruf ohne Private-Key-Kopieren.
6. **Offline-Forensik:** SQLCipher AES-256 + `KeyStoreProvider`-Kapselung (`Argon2id` + `HKDF-SHA512` + `AES-256-GCM` in Phase 1; Dual-Factor Hardware-Keystores in Phase 2).

Zustellung wird mit einem einzelnen Byte auf demselben Stream bestätigt. Lesebestätigungen sind MLS-Nachrichten und bündeln mehrere gelesene Nachrichten pro Chat. Bestätigte Queue-Einträge werden entfernt.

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
    plaintext = gepaddeter_frame, // 40-KiB-Buckets + 0..=2 × 4 KiB Jitter
    aad       = envelope_header_bytes
)
```

- **Speicherhygiene:** `zeroize` / `ZeroizeOnDrop` / `secrecy::SecretBox` für sämtliche Schlüssel, Seeds, Nonces und abgeleiteten DB-Keys; `subtle::ConstantTimeEq` für Code- und Tag-Vergleiche.
- **Löschen für alle:** Eine Löschanweisung ist eine MLS-Anwendungsnachricht (`WireEnvelope::MessageDelete`). Im Chat zu zweit darf jedes Mitglied jede Nachricht löschen und den Verlauf samt Dateien leeren, in Gruppen nur der Absender seine eigenen Nachrichten. Noch nicht verschickte Kopien werden aus der Warteschlange entfernt. Trifft die Anweisung vor der Nachricht ein, verwirft ein Grabstein (30 Tage gültig) die Nachricht bei Ankunft. Gelöscht wird spurlos: `secure_delete` überschreibt freigegebene Seiten, danach schreibt `wal_checkpoint(TRUNCATE)` das WAL zurück und leert es. Grenzen: Auf SSDs können durch Wear-Leveling alte, aber SQLCipher-verschlüsselte Blöcke physisch überleben; Texte im Arbeitsspeicher der Flutter-Oberfläche verschwinden erst mit dem Beenden der App; eine veränderte App, Screenshots oder bereits exportierte Dateien lassen sich nicht zurückholen.
- **Automatische Brücken (Stufe 4a):** Bleibt die direkte Verbindung 90 Sekunden ohne funktionierende Tor-Verbindung, bietet Subrosa eingebaute Brücken an (Einstellung „Erst nachfragen“, Standard) oder wechselt selbständig („Automatisch“): erst Snowflake, nach weiteren 180 Sekunden obfs4. Die Zeilen stammen aus Tors Moat-Dienst (`scripts/update_builtin_bridges.sh`) und werden mit jedem Release aktualisiert. Grenzen: Öffentliche Standard-Brücken sind in stark zensierten Netzen oft bekannt und gesperrt; Snowflake hängt von Freiwilligen-Proxys und einem CDN ab; Brücken verbergen Tor vor einfacher Paketinspektion, aber nicht vor jeder Verkehrsanalyse; ein Proxy, der TLS aufbricht und WebSockets sperrt, stoppt auch Snowflake und WebTunnel. Standard ist „Erst nachfragen“, damit Subrosa nicht ungefragt eine Firewall umgeht. Die zuletzt funktionierende Methode wird im verschlüsselten Profil gespeichert.
- **Ein Tor-Client pro App-Start (Arti-Workaround):** Arti `0.49` gibt die Sperre auf sein Statusverzeichnis und auf die Onion-Service-Zustände nicht frei, wenn ein Client oder Dienst verworfen wird. Ein zweiter Client im selben Prozess liefe nur lesend: Brücken und Onion-Services starten dann nicht. `subrosa-core` hält deshalb pro Statusverzeichnis genau einen Client samt Onion-Services für die Laufzeit der App. Ein Neuaufbau (Einstellungen speichern, „Trennen“/„Verbinden“, Netzwechsel) konfiguriert diesen Client um und hängt sich wieder an die laufenden Dienste. Nach „Trennen“ bleibt der Onion-Service bis zum Beenden der App im Netz, nimmt aber keine Verbindungen an; der Client schaltet in den Ruhemodus. Den HTTP-Proxy für Direktverbindungen kann Arti nicht live ändern: Eine solche Änderung wird erst nach einem Neustart der App wirksam, und die App sagt das. Beim Wechsel auf eine Brücke laufen bereits offene Tor-Verbindungen weiter, bis sie enden; neue Verbindungen gehen über die Brücke. Wer keinen einzigen direkten Tor-Kontakt mehr möchte, startet die App nach dem Umstellen neu.
- **Transport-Workaround (Phase 1, dokumentiert):** `tor-chanmgr 0.49.0` redigiert im direkten Modus unter aktivem `safelog` Basic-Auth-Header fehlerhaft (`[scrubbed]:[scrubbed]`). `subrosa-core` schaltet im Modus `Direct` mit Basic-Auth deshalb einen lokalen, rein auf `127.0.0.1` gebundenen HTTP-Auth-Adapter vor den Unternehmens-Proxy; im Bridge-/PT-Modus greift `TOR_PT_PROXY` direkt über `lyrebird` / `subrosa-pt`.

### Kreis-Zustellung

Die Funktion ist standardmäßig aus. Ausgewählte, verifizierte Kontakte speichern verschlüsselte Kopien in ihrem entsperrten SQLCipher-Profil. Der Empfänger verwendet getrennte Cache-Empfangsschlüssel mit begrenzter Lebensdauer und einen eigenen Bucket-Schlüssel je Halter. Der Halter erhält seinen eigenen Bucket-Schlüssel in der Ankündigung nicht. Zusammenarbeitende Halter oder eingeweihte Sender können Zuordnungen dennoch offenlegen. Empfänger-Halter-Beziehungen, Zeitpunkte, Größen und Abrufmuster können Hinweise auf das Ziel geben. Dateien sind ausgenommen.

Die erste Ankündigung läuft direkt. Schlüsselerneuerung und Widerruf können über Halter laufen, solange die Gegenstelle noch eine gültige Cache-Zustellung erlaubt. Ein Widerruf sperrt neue Vorgänge beim Empfänger. Bereits abgelegte Kopien laufen bis zu 14 Tage nach der Einlieferung ab. Das gespeicherte Schlüsselmaterial vergrößert das Zeitfenster, in dem eine spätere Kompromittierung des Empfängers äußere Kapseln dieser Periode zugänglich macht. MLS behält die bestehenden Grenzen für umsortierte Nachrichten und frühere Epochen. Weitere Details stehen in [Kreis-Zustellung](OFFLINE_DELIVERY.md).

### 5.3 BSI TR-02102-1 (2026-01) & NSA CNSA 2.0 Konformitätsmatrix

| Bereich | Standard / Vorgabe | Subrosa-Implementierung |
| :--- | :--- | :--- |
| **Hybrider Schlüsselaustausch (KEM)** | BSI TR-02102-1 Hybrid (`ML-KEM-1024 + ECDH`) & CNSA 2.0 (Ziel) | Rotierbarer Geräte-Transport-Key `ML-KEM-1024` (FIPS 203) + `X25519` (RFC 7748 inkl. expliziter `was_contributory()`-Prüfung) + `HKDF-SHA512`-Combiner (`crypto.rs`, Live-Rotation via `TransportKeyUpdate` + einmalige ephemere PQ-Antwortschlüssel beim `inv2`-Abruf; Fein-Granulare Nachrichten-FS/PCS zusätzlich durch MLS) |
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

---

## 7. Blueprint: Reproduzierbare Builds & Unabhängige Release-Signierung (Phase 2 / Pre-Beta)

**Stand:** Der Release-Workflow für Developer-ID-Signatur, Notarisierung und Sigstore-Build-Provenance (Stufe 2b und 3) ist vorbereitet, aber noch nicht aktiv: Im Repository fehlen Zertifikat und Apple-Zugangsdaten. Die veröffentlichten macOS-Builds sind deshalb nur ad hoc signiert. Der Windows-Installer und das Linux-AppImage sind nicht signiert. Keiner der Downloads hat eine Attestation. Seit `v0.1.0-alpha.7` ist jede Release-Datei offline mit `minisign` signiert (siehe Punkt 2). Das schützt vor einem übernommenen GitHub-Konto, nicht aber vor einem kompromittierten Build-Runner, weil Windows und Linux in der CI gebaut werden. Offen bis `v0.2.0-beta` sind reproduzierbare Builds und Attestations:

1. **Deterministische Build-Umgebung (Reproducible Builds):**
   - Gepinnte Toolchain-Manifeste (`rust-toolchain.toml` mit exakter Rust-Version + fest gepinnter Flutter-SDK-Commit in CI) und erzwungenes `cargo build --release --locked`.
   - Normalisierung von Build-Pfaden und Zeitstempeln zur Vermeidung maschinenspezifischer Binär-Diffs:
     ```zsh
     export CARGO_INCREMENTAL=0
     export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
     export RUSTFLAGS="--remap-path-prefix=${PWD}=/workspace --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
     ```
   - Deterministische Archivierung ohne Dateisystem-Extended-Attributes und mit normierten Mtimes (`find Subrosa.app -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} + && zip -r -X Subrosa-macos-arm64.zip Subrosa.app`), sodass unabhängige Dritte denselben SHA-256-Digest reproduzieren können.

2. **Zweistufige Artefakt-Signierung (`minisign` + GitHub Sigstore Provenance):**
   - **Offline-`minisign`-Schlüssel (umgesetzt seit `v0.1.0-alpha.7`):** Ein eigener Release-Schlüssel mit SLH-DSA (FIPS 205, post-quanten-sicher, minisign ≥ 2.0) ist in `docs/release-minisign.pub` und im README festgeschrieben (ID `60E0A841EE85C026`). Der geheime Schlüssel liegt passwortgeschützt nur auf dem Rechner des Maintainers, nie in GitHub oder der CI. `scripts/sign_release.sh` prüft zuerst `SHA256SUMS.txt`, signiert dann alle Release-Dateien und prüft jede Signatur gegen den festgeschriebenen Schlüssel. Jedes Release enthält zu jeder Datei eine `.minisig2`-Datei, prüfbar ohne Vertrauen in GitHub:
     ```zsh
     minisign -Vm Subrosa-macos-arm64.zip -P U0wmwIXuQajgYAxuD3V24bbal5ZT+EwUyKiY3sU2AsE38z/lVJc43gPF
     ```
   - **CI Build Provenance Attestations (Sigstore OIDC, für macOS vorbereitet):** Der Release-Workflow erzeugt über `actions/attest` (`permissions: id-token: write, attestations: write`) ein im öffentlichen Sigstore-Transparency-Log (`Rekor`) verankertes SLSA-Provenance-Zertifikat, prüfbar per:
     ```zsh
     gh attestation verify Subrosa-macos-arm64.zip --repo McCryptoX/Subrosa
     ```

3. **Apple Developer ID & Notarisierung (Workflow vorbereitet, Secrets fehlen):**
   - Signierung von `libsubrosa_core.dylib`, `subrosa-pt` und `Subrosa.app` mit `Developer ID Application` (`--options runtime`) + `xcrun notarytool submit` + `xcrun stapler staple Subrosa.app`, damit macOS Gatekeeper das Bundle ohne manuelles Entfernen des Quarantäne-Flags verifiziert.
