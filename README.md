<p align="center">
  <img src="docs/assets/subrosa-banner.svg" alt="Subrosa – serverloser Post-Quanten-P2P-Messenger" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/McCryptoX/Subrosa/releases/latest">
    <img src="https://img.shields.io/badge/Download-macOS%20%2F%20Windows%20%2F%20Linux-10b981?style=flat-square" alt="Subrosa für macOS, Windows oder Linux herunterladen" />
  </a>
  <a href="Cargo.toml">
    <img src="https://img.shields.io/badge/Rust-2024%20(%E2%89%A5%201.92)-111827?style=flat-square&logo=rust" alt="Rust Edition 2024" />
  </a>
  <a href="app/pubspec.yaml">
    <img src="https://img.shields.io/badge/Flutter-3.50%2B-02569B?style=flat-square&logo=flutter" alt="Flutter-Oberfläche" />
  </a>
  <a href="docs/SECURITY.md">
    <img src="https://img.shields.io/badge/Kryptographie-Ziel%20CNSA%202.0%20%2F%20BSI--Hybrid-059669?style=flat-square" alt="Ziel: CNSA 2.0 und BSI-Hybrid" />
  </a>
  <a href="core/subrosa-core/Cargo.toml">
    <img src="https://img.shields.io/badge/Transport-Arti%200.49%20(Tor%20v3)-6d28d9?style=flat-square" alt="Eingebettetes Arti (Tor v3)" />
  </a>
  <a href="LICENSE-MIT">
    <img src="https://img.shields.io/badge/Lizenz-MIT%20%2F%20Apache--2.0-374151?style=flat-square" alt="Doppellizenz" />
  </a>
</p>

<p align="center">
  <strong>Serverloser Post-Quanten-Messenger für Textnachrichten und Dateien, direkt von Gerät zu Gerät über eingebettete Tor-v3-Onion-Services – mit Rust-Kern und schlanker Flutter-Oberfläche.</strong>
</p>

<p align="center">
  <a href="#download-für-macos-apple-silicon">Download macOS</a> &nbsp;·&nbsp;
  <a href="#download-für-windows-x64">Download Windows</a> &nbsp;·&nbsp;
  <a href="#download-für-linux-x86_64">Download Linux</a> &nbsp;·&nbsp;
  <a href="#downloads-prüfen-minisign">Downloads prüfen</a> &nbsp;·&nbsp;
  <a href="#funktionen">Funktionen</a> &nbsp;·&nbsp;
  <a href="#architektur">Architektur</a> &nbsp;·&nbsp;
  <a href="#kryptographie">Kryptographie</a> &nbsp;·&nbsp;
  <a href="#ehrliches-bedrohungsmodell-und-grenzen">Bedrohungsmodell</a> &nbsp;·&nbsp;
  <a href="#entwicklung-und-build">Build</a>
</p>

---

## Auf einen Blick

| Grundsatz | Umsetzung in Subrosa |
| :--- | :--- |
| **Keine zentrale Infrastruktur** | Keine Relay-Server, keine Verzeichnisse, keine Cloud-Backups und keine Push-Dienste (APNs/FCM). Geräte verbinden sich direkt über eingebettete [Arti](https://gitlab.torproject.org/tpo/core/arti)-Onion-Services (Tor v3). |
| **Keine Registrierungsdaten** | Keine Telefonnummer, keine E-Mail-Adresse, kein globaler Benutzername und kein Zugriff aufs Adressbuch. Konten entstehen vollständig lokal und offline. |
| **Doppelter Post-Quanten-Schutz** | Innen verschlüsselt MLS nach RFC 9420 Inhalte und Absenderdaten. Außen liegt eine rotierbare Hülle aus `ML-KEM-1024 + X25519` und `AES-256-GCM`, aufgefüllt auf 40-KiB-Blöcke mit zufälligem Zuschlag. |
| **Dateien im Direktchat** | Auf macOS, Windows und Linux bis 100 MiB je Datei, nur zwischen zwei Personen. Der Empfänger nimmt das Angebot an. Unterbrochene Übertragungen setzen beim nächsten fehlenden Teil fort. Keine Vorschau und kein automatisches Öffnen. |
| **Harte Grenze zwischen Kern und Oberfläche** | Kryptographie, MLS, SQLCipher-Speicher und Netzwerk liegen vollständig in [`core/subrosa-core`](core/subrosa-core). [`app/`](app/) enthält keinerlei Sicherheits- oder Protokolllogik. |

> [!IMPORTANT]
> Ab `v0.1.0-alpha.4` gilt das Geräte-Zertifikat `DeviceCert` v3. Kontakte aus älteren Alpha-Versionen sind damit nicht mehr erreichbar: Beide Seiten aktualisieren und tauschen eine neue Einladung aus.

## Downloads prüfen (minisign)

Ab `v0.1.0-alpha.7` ist jede Release-Datei mit einem Offline-Schlüssel signiert. Die Signatur liegt als `.minisig2`-Datei daneben. Signiert wird post-quanten-sicher mit SLH-DSA (FIPS 205). Der geheime Schlüssel liegt nur offline beim Maintainer, nie in GitHub oder der CI. Eine gültige Signatur zeigt also, dass die Datei vom Maintainer stammt, auch wenn das GitHub-Konto übernommen wurde.

Öffentlicher Schlüssel (ID `60E0A841EE85C026`, auch in [`docs/release-minisign.pub`](docs/release-minisign.pub)):

```text
U0wmwIXuQajgYAxuD3V24bbal5ZT+EwUyKiY3sU2AsE38z/lVJc43gPF
```

Gleiche diesen Schlüssel am besten einmal persönlich oder über einen zweiten Kanal ab. Steht hier plötzlich ein anderer Schlüssel, ist Vorsicht angebracht.

Zum Prüfen brauchst du [minisign](https://github.com/jedisct1/minisign) **ab Version 2.0** (macOS: `brew install minisign`; Windows und Linux: Programmdatei aus den minisign-Releases). Lege die Datei und ihre `.minisig2`-Datei in denselben Ordner:

```bash
minisign -Vm Subrosa-macos-arm64.zip -P U0wmwIXuQajgYAxuD3V24bbal5ZT+EwUyKiY3sU2AsE38z/lVJc43gPF
```

Bei Erfolg meldet minisign `Signature and comment signature verified` und zeigt `Trusted comment: Subrosa <Version>`. Prüfe, dass dort die erwartete Version steht.

---

## Download für macOS (Apple Silicon)

Lade `Subrosa-macos-arm64.zip` und `SHA256SUMS.txt` aus dem [aktuellen Release](https://github.com/McCryptoX/Subrosa/releases/latest). Das Paket enthält die native Bibliothek und den Brücken-Transport.

Im Download-Ordner prüfst und entpackst du das Archiv:

```zsh
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
unzip Subrosa-macos-arm64.zip
```

Öffne `Subrosa.app` und verschiebe die App bei Bedarf in den Ordner „Programme“. Die aktuellen Release-Builds sind nur **ad hoc signiert** und nicht von Apple notarisiert. macOS blockiert deshalb den ersten Start. Du gibst die App unter **Systemeinstellungen → Datenschutz & Sicherheit → Dennoch öffnen** frei. Vergleiche vorher die SHA-256-Prüfsumme mit `SHA256SUMS.txt`.

> [!NOTE]
> Der Workflow `release-macos.yml` kann mit Developer ID signieren, notarisieren und einen Herkunftsnachweis erzeugen. Dafür fehlen im Repository noch das Zertifikat und die Zugangsdaten für Apple.

- **Erster Start:** Wähle einen lokalen Anzeigenamen und ein Master-Passwort. Auf Wunsch merkt sich der **macOS-Schlüsselbund** das Passwort für das automatische Entsperren.
- **Menüleisten-Modus:** Schließen des Fensters oder `Cmd+Q` blendet Subrosa in die Menüleiste aus; die Verbindungen bleiben bestehen. Über das Menüleisten-Symbol (`Beenden`) wird die App vollständig beendet.

## Download für Windows (x64)

Lade `Subrosa-Setup-windows-x64.exe` und `SHA256SUMS.txt` aus dem [aktuellen Release](https://github.com/McCryptoX/Subrosa/releases/latest). Prüfe in PowerShell, ob der SHA-256-Wert mit dem Eintrag in `SHA256SUMS.txt` übereinstimmt:

```powershell
Get-FileHash .\Subrosa-Setup-windows-x64.exe -Algorithm SHA256
```

Starte das Installationsprogramm und öffne danach **Subrosa** im Startmenü. Der Installer enthält die Flutter-Laufzeit, die native Bibliothek und den Brücken-Transport. Er ist noch nicht code-signiert, deshalb fragt Windows SmartScreen eventuell nach einer Bestätigung. Automatisches Entsperren über den Schlüsselbund und der Menüleisten-Modus gibt es nur unter macOS.

## Download für Linux (x86_64)

Lade `Subrosa-linux-x86_64.AppImage` und `SHA256SUMS.txt` aus dem [aktuellen Release](https://github.com/McCryptoX/Subrosa/releases/latest). Prüfe die Prüfsumme und mache die Datei ausführbar:

```bash
sha256sum --ignore-missing -c SHA256SUMS.txt
chmod +x Subrosa-linux-x86_64.AppImage
./Subrosa-linux-x86_64.AppImage
```

Das AppImage enthält die Flutter-Laufzeit, die native Bibliothek und den Brücken-Transport. Es braucht eine Distribution mit GTK 3 und mindestens glibc 2.35 (etwa Ubuntu 22.04, Debian 12, Fedora 36 oder neuer). Es ist nicht signiert. Automatisches Entsperren über den Schlüsselbund und der Menüleisten-Modus gibt es nur unter macOS.

---

## Funktionen

| Bereich | Möglichkeiten |
| :--- | :--- |
| **Identität ohne Metadaten** | Schlüssel entstehen offline. Ein eigener, rotierbarer Einladungs-Dienst verteilt **Einmal-Einladungen mit 189 Zeichen** (`subrosa://inv2/...`), passend für einen einzelnen QR-Code. Ungültige Anfragen werden kommentarlos verworfen. Eine 30-stellige Sicherheitsnummer (mit 4 Emojis als schnelle Vorschau) dient zur Verifikation. |
| **Serverlose Einzel- und Gruppenchats** | MLS nach RFC 9420 im Vollvermaschungs-Modus für Chats zu zweit und Gruppen ab drei Personen. Jedes Gruppenmitglied wird gegen sein root-signiertes Geräte-Zertifikat geprüft, abweichende Verschlüsselungsstände werden erkannt und angezeigt, und bei Mitgliederwechseln warten ungesendete Nachrichten auf deine Bestätigung. |
| **Offline-Zustellung im Kreis** | Optional bewahren bis zu fünf selbst gewählte verifizierte Kontakte verschlüsselte Text- und Steuerpakete bis zu 14 Tage auf. Halter speichern und liefern nur bei entsperrtem Profil. Beide Geräte und der Halter brauchen eine Version mit Kreis-Zustellung. |
| **Zustell- und Lesebestätigungen** | Häkchen (`✓`, `✓✓`, blaues `✓✓`), Dialog **Nachrichtenstatus** mit Zeitpunkten (*Gesehen*, *Zugestellt*, *Gesendet*) und ein gegenseitiger Schalter für Lesebestätigungen. |
| **Sauberes Löschen** | Nachrichten, Warteschlangen-Einträge, Kontakte und MLS-Gruppenzustand werden atomar aus SQLCipher entfernt; spätere Nachrichten gelöschter Kontakte werden abgewiesen. |
| **Löschen für alle** | Nachrichten lassen sich für alle Teilnehmer löschen, spurlos und ohne Hinweis. Noch nicht verschickte Nachrichten verlassen das Gerät dann nie. Im Chat zu zweit darf jede Seite jede Nachricht löschen und den ganzen Verlauf samt Dateien für beide leeren, in Gruppen nur eigene Nachrichten. Das klappt nur, wenn die App des Empfängers mitspielt; Screenshots oder veränderte Apps kann niemand zurückholen. |
| **Zweistufige Schlüssel und stille Wiederherstellung** | Hybrider Root-Schlüssel (`Ed25519 + ML-DSA-87`) und `DeviceCert` v3, das auch den MLS-Signaturschlüssel des Geräts bindet. Verschlüsselte `*.subrosa-backup`-Dateien, nach deren Wiederherstellung Kontakte automatisch neu verbunden werden, ohne die Verifikation zu verlieren. |
| **Robuster Transport** | Eingebettetes Arti `0.49.0`, Wiederaufbau nach Verbindungsabbrüchen hinter CGNAT oder im Mobilfunk, HTTP-CONNECT-Proxy mit Anmeldung, Brücken (`WebTunnel`, `obfs4`, `Snowflake`) und Live-Verbindungsmonitor. |
| **Automatische Brücken** | Ist das Tor-Netz blockiert, bietet Subrosa den Wechsel auf eingebaute Brücken an (erst Snowflake, dann obfs4) oder wechselt auf Wunsch selbständig. Die zuletzt funktionierende Methode wird beim nächsten Start zuerst versucht. Die eingebauten Brücken stammen aus Tors offiziellem Verteildienst. |
| **Notfall-Sperre** | Ein Tastenkürzel sperrt sofort, leert die Zwischenablage und vergisst unter macOS das im Schlüsselbund gemerkte Passwort. Unter macOS wirkt ⌃⌥⌘L auch, wenn Subrosa im Hintergrund ist, und blendet das Fenster aus. Unter Windows und Linux wirkt Strg+Alt+Umschalt+L im aktiven Fenster. Optional sperrt sich Subrosa unter macOS bei Bildschirmsperre und Ruhezustand. |
| **Zweites Profil (Täusch-Passwort)** | Unter **Profil & Datenschutz → Zweites Profil einrichten** bekommt ein harmloses zweites Profil ein eigenes Passwort, eigene Kontakte und eine eigene Adresse. Beim Entsperren entscheidet allein das Passwort, welches Profil sich öffnet. Im Profilordner liegen immer zwei gleich aussehende verschlüsselte Dateien, ob ein zweites Profil existiert oder nicht. Wer zur Herausgabe eines Passworts gezwungen wird, kann das des zweiten Profils nennen. |
| **macOS-Integration** | Automatisches Entsperren über den Schlüsselbund, Menüleisten-Symbol mit Ungelesen-Zähler und per CI geprüfte neutrale Benennung in Oberfläche und App-Paket. |

<details>
<summary><strong>Details: Einladungen, MLS ohne Server, Lesebestätigungen, Dateien und Backups</strong></summary>

- **Einmal-Einladungen (`subrosa://inv2/...`, 189 Zeichen) und Spam-Schutz:** Subrosa trennt den langlebigen Chat-Endpunkt von einem rotierbaren Einladungs-Dienst (`invite-hs-<generation>`). Vollständige Post-Quanten-`KeyPackage`s und doppelt signierte Zertifikate (rund 15–22 KB) passen nicht in einen QR-Code. Deshalb enthält die Einladung nur ein festes 130-Byte-Token: die Einladungsadresse, ein 256-Bit-Geheimnis, einen 256-Bit-Fingerabdruck (`SHA-512/256`) des Root-Schlüssels und das Ablaufdatum (24 Stunden). Beim Einlösen holt die Gegenseite `KeyPackage` und Zertifikat in einer einmaligen `ML-KEM-1024 + X25519`-Hülle ab und prüft Fingerabdruck, beide Signaturen und die Bindung des `KeyPackage` an das Zertifikat. Ungültige, abgelaufene oder verbrauchte Einladungen werden ohne Antwort verworfen; Angreifer erfahren nichts über ihren Zustand.
- **Netzunterbrechungen (`paused_membership_changed`):** MLS nimmt umsortierte Nachrichten innerhalb eines festen Fensters an und wiederholt Nachrichten, die vor einem verspäteten Commit eintreffen. Tests vergleichen nach Netztrennungen die Epoch-Authenticators. Ändern sich die Mitglieder, warten ungesendete Nachrichten, bis du sie freigibst oder verwirfst. Deterministische Entscheidungsregeln für konkurrierende Commits (Tie-Breaker, Leader-Wahl, „Remove gewinnt“) sind in `mls.rs` umgesetzt und in der Chaos-Testsuite geprüft, aber noch nicht in die Live-Verarbeitung eingebunden. Eine automatische Wiedervereinigung abgespaltener Gruppenstände ist geplant.
- **Gegenseitige Lesebestätigungen:** Ist **Lesebestätigungen senden** unter **Profil & Datenschutz** ausgeschaltet, verschickt Subrosa keine `WireEnvelope::ReadReceipt` und speichert oder zeigt auch keine Lesezeitpunkte anderer an. MLS-Nachrichten werden weiterhin entschlüsselt, damit die Schlüsselableitung synchron bleibt.
- **Dateien im Direktchat:** Über die Büroklammer eine Datei wählen. Subrosa verschlüsselt sie in Teilen zu je 24 KiB und bietet sie an. Erst nach der Annahme fließen Daten, bis zu 16 Teile gleichzeitig. Beide Seiten müssen dafür online sein. Nach einem Neustart oder Verbindungsabbruch läuft die Übertragung beim nächsten fehlenden Teil weiter. Beide Seiten können jederzeit abbrechen; dann werden die gespeicherten Teile gelöscht. „Speichern unter …“ prüft die ganze Datei und schreibt sie erst danach im Klartext an den gewählten Ort. Beide Geräte brauchen eine Version mit Dateiprotokoll v2. Das Profilbackup enthält keine übertragenen Dateien.
- **Backups ohne Wiederverwendung von Ratchet-Schlüsseln:** `*.subrosa-backup`-Dateien sind mit Argon2id (`128 MiB`, `t=4`, `p=4`), HKDF-SHA512 und AES-256-GCM verschlüsselt. Aktive MLS-Schlüssel und ausgehende Warteschlangen werden **nie** exportiert. Nach der Wiederherstellung erzeugt Subrosa neue Geräte- und MLS-Schlüssel sowie eine höhere Zertifikatsnummer und meldet sich per signiertem `WireEnvelope::Reconnect` bei den Kontakten. In jedem Chat nimmt genau ein verbleibendes Mitglied (das mit der kleinsten Geräte-ID) das neue Gerät auf und verteilt den Commit an alle anderen, damit sich Gruppen nicht aufspalten.

</details>

### Kreis-Zustellung einrichten

Öffne **Profil & Datenschutz → Kreis-Zustellung**. Aktiviere **Am Kreis teilnehmen** und wähle bis zu fünf verifizierte Halter. Die teilnehmenden Sender erfahren, welche Halter du ausgewählt hast. Einzelne Kontakte können ausgenommen werden. „Im Kreis hinterlegt“ bestätigt die Ablage. „Über Kreis zugestellt“ erscheint nach der Bestätigung durch das Zielgerät. Eine erste Schlüsselankündigung braucht direkte Erreichbarkeit. Danach können bekannte Kontakte sie über gemeinsame Halter erneuern. [Entwurf und Grenzen](docs/OFFLINE_DELIVERY.md)

---

## Architektur

```mermaid
flowchart TB
    subgraph UI["Schlanke Oberfläche (app/, Flutter für macOS, Windows und Linux)"]
        Screens["Entsperren, Startseite, Dialoge<br/>(neutrale Benennung, keine Kryptographie, kein SQL)"]
        DesktopShell["macOS-Integration (AppDelegate.swift)<br/>Schlüsselbund und Menüleisten-Symbol, nur macOS"]
    end

    subgraph FFI["Typisierte FFI-Grenze (flutter_rust_bridge 2.13)"]
        Bridge["libsubrosa_core / subrosa_core.dll<br/>api.rs &lt;-&gt; api.dart, redigierte DTOs"]
    end

    subgraph Core["Rust-Kern (core/subrosa-core, unsafe_code = deny)"]
        API["api.rs<br/>Sitzung, Netzwerk-Schleifen, nicht blockierende Sperren"]
        Engine["engine.rs<br/>Einladungen, Nachrichten, Quittungen, Wiederherstellung"]
        MLS["mls.rs (OpenMLS PQ 0x0906)<br/>zertifikatsgebundene Mitglieder, Fork-Erkennung"]
        Crypto["crypto.rs<br/>ML-KEM-1024 + X25519, AES-256-GCM, 40-KiB-Blöcke + 0–2 × 4 KiB"]
        Identity["identity.rs, keystore.rs, backup.rs<br/>Hybrider Root-Schlüssel, DeviceCert v3, Argon2id, Backups"]
        Store["queue.rs, storage.rs<br/>Offline-Warteschlange, SQLCipher + OpenMLS-Speicher"]
        Transport["transport.rs<br/>Arti 0.49 Onion-Services, Brücken, HTTP-Proxy, CGNAT-Keepalive"]
    end

    subgraph Net["Overlay-Netz (kein Rückfall ins offene Internet)"]
        Tor["Tor-v3-Onion-Services (Rendezvous-Verbindungen, Vanguards)<br/>Direkt, WebTunnel, obfs4, Snowflake"]
    end

    Screens --> DesktopShell
    Screens --> Bridge
    Bridge --> API
    API --> Engine
    API --> Transport
    Engine --> MLS
    Engine --> Crypto
    Engine --> Identity
    Engine --> Store
    MLS --> Store
    Transport --> Tor
```

`api.rs` betreibt die Netzwerk-Schleifen: Eingehende Frames reicht es an `engine.rs` weiter, fällige Einträge der Warteschlange verschickt es über `transport.rs`. Die äußere Verschlüsselung erfolgt erst beim Versand mit dem dann gültigen Schlüssel des Empfängers.

---

## Kryptographie

Die aktuelle Alpha nutzt das äußere Wire-Format Version 3 (MessagePack) und `DeviceCert` v3. Alle beteiligten Geräte müssen gemeinsam aktualisiert werden; nach einem Wechsel von einer älteren Alpha sind neue Einladungen nötig.

Ziel sind die Algorithmen nach **NSA CNSA 2.0**, kombiniert mit hybridem Schlüsselaustausch und hybriden Signaturen nach **BSI TR-02102-1 (2026-01)**. *(CNSA 2.0 schreibt selbst keinen Hybrid-KEM vor; das BSI empfiehlt `ML-KEM-1024 + ECDH`.)*

| Schicht | Standard / Ziel | Umsetzung (`core/subrosa-core`) |
| :--- | :--- | :--- |
| **Äußerer Hybrid-KEM** | CNSA 2.0 + BSI-Hybrid | Pro Frame neues `ML-KEM-1024` (FIPS 203) + `X25519` (RFC 7748 mit `was_contributory()`-Prüfung) + `HKDF-SHA512`. Die Geräteschlüssel des Empfängers lassen sich im Betrieb authentifiziert rotieren (`WireEnvelope::TransportKeyUpdate`). Inhalte, Anzeigenamen und Zeitstempel (`MlsApplicationPayload` v2) liegen in der MLS-Schicht. |
| **Gruppen-Ratchet, Forward Secrecy und PCS** | RFC 9420 MLS + experimenteller PQ-Entwurf | `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` (`0x0906`, experimenteller Codepunkt aus `draft-ietf-mls-pq-ciphersuites`, noch nicht bei der IANA final) über OpenMLS und Libcrux (`out_of_order_tolerance = 64`, `max_past_epochs = 3`). |
| **Hybride Root- und Zertifikatssignaturen** | BSI-Hybrid + FIPS 204 | Doppelte Signatur `Ed25519 + ML-DSA-87` auf `RootIdentityKey` und `DeviceCert` v3 (öffentlicher Schlüssel `2.624 B`). Jedes MLS-Mitglied muss genau den Signaturschlüssel tragen, auf den sein Zertifikat verweist. |
| **Authentifizierte Verschlüsselung** | 256-Bit-AEAD | `AES-256-GCM` mit zufälligen 96-Bit-Nonces, 128-Bit-Tags und vollständig gebundenem Header. |
| **Verkehrsanalyse erschweren** | Grobe Blöcke + Zufallszuschlag | **40-KiB-Blöcke plus 0–2 zufällige 4-KiB-Blöcke.** Gemessene Quittungen, normale Texte, Commits und 1:1-Einladungsannahmen landen bei `{40, 44, 48} KiB`; größere Gruppen-Handshakes bei größeren Blöcken. |
| **Gespeicherte Daten** | Verschlüsselte lokale Datenbank | `SQLCipher` (`AES-256-CBC`, festgelegtes `HMAC_SHA512` und `PBKDF2_HMAC_SHA512`, `secure_delete = ON`). |
| **Passwort-KDF** | Speicherintensive KDF | `Argon2id` (lokal `64 MiB`, `t=3`, `p=4`; Backup `128 MiB`, `t=4`, `p=4`; 256-Bit-Zufallssalz). |
| **Code- und Speicherhygiene** | Rust ohne Lecks | `unsafe_code`, `unwrap`, `expect` und `panic` verboten; `ZeroizeOnDrop`, `SecretBox`, Vergleiche in konstanter Zeit, redigierte `Debug`-Ausgaben. |

---

## Ehrliches Bedrohungsmodell und Grenzen

> [!IMPORTANT]
> Offen benannt: aktuelle Grenzen und bewusste Nicht-Ziele.

1. **Tor-Schicht und Onion-Hosting vor 1.0:** Alle Ende-zu-Ende-Inhalte, Handshakes und Geräte-Zertifikate sind post-quanten-geschützt (`ML-KEM-1024` + `ML-DSA-87`). Die Tor-Relays selbst (`arti-client 0.49.0`) nutzen aber weiterhin klassisches `Curve25519` / `Ed25519` (`ntor`). `vanguards` und `hs-pow-full` sind aktiv, das Onion-Service-Hosting von Arti (`experimental-api`) ist jedoch noch vor Version 1.0.
2. **Vorabversionen, experimentelle Entwürfe, kein Audit:** Subrosa nutzt `openmls 0.10.0-rc.1` und den experimentellen Codepunkt `0x0906`, bis `0.10.0` final und die IANA-Registrierung vorliegen (14-Tage-Regel in [`docs/SECURITY.md`](docs/SECURITY.md)). Es gibt **keine** FIPS-140-3-Validierung und kein externes Sicherheitsaudit; ACVP-/KAT-Testvektoren und `cargo-fuzz` fehlen noch. Drei transitive Sicherheitshinweise sind in [`.cargo/audit.toml`](.cargo/audit.toml) dokumentiert.
3. **Schlüsselspeicher der Phase 1:** Die lokale Datenbank wird über `Argon2id` und dein Passwort geschützt (unter macOS optional im Schlüsselbund gemerkt). Das schützt **nicht** vor GPU-Angriffen auf schwache Passwörter, aktiver Schadsoftware, Keyloggern oder dem Auslesen des Arbeitsspeichers bei entsperrter App. Hardware-gestützte Schlüssel (`Secure Enclave`, `StrongBox`, `TPM`) sind für Phase 2 geplant.
4. **Vertrauen in Releases:** macOS-Builds sind derzeit nur ad hoc signiert, nicht notarisiert und haben keinen Herkunftsnachweis. Der Windows-Installer und das Linux-AppImage werden von der CI gebaut, sind aber ebenfalls nicht signiert. Seit `v0.1.0-alpha.7` trägt jede Release-Datei eine `minisign`-Signatur (SLH-DSA) mit einem Offline-Schlüssel, siehe [Downloads prüfen](#downloads-prüfen-minisign). Sie schützt vor einem übernommenen GitHub-Konto, aber nicht vor einem kompromittierten Rechner des Maintainers. Reproduzierbare Builds sind geplant.
5. **Sichtbare Felder der äußeren Hülle:** Wer den Transportschlüssel des Empfängers besitzt (der Empfänger selbst oder jemand mit Zugriff auf dessen Gerät), sieht die Routing-Felder der äußeren Hülle: Konto- und Geräte-ID des Absenders, Chat-ID, Nachrichten-ID und MLS-Epoche. Inhalte, Anzeigenamen und Zeitstempel bleiben in MLS.
6. **Mobilgeräte und Backups:** Ohne zentrale Push-Server (APNs/FCM) ist ständige Erreichbarkeit im Hintergrund unter iOS und Android durch die Energiesparregeln der Systeme begrenzt. Eine Wiederherstellung aus `*.subrosa-backup` übernimmt den `onion_identity_seed` und ist nur zum **Ersetzen eines Geräts** gedacht. Laufen altes und wiederhergestelltes Gerät gleichzeitig, kollidieren ihre Onion-Adressen; mehrere Geräte pro Konto brauchen eigene Adressen und sind für Phase 2 geplant.
7. **Dateien:** Inhalt, Name und Typ einer Datei sind Ende-zu-Ende-verschlüsselt, und jeder Frame hat dieselbe Größenklasse wie eine Textnachricht. Wer den Netzverkehr beobachtet, sieht aber, dass über längere Zeit viele Frames fließen, und kann daraus grob auf die Dateigröße schließen. Subrosa öffnet und analysiert empfangene Dateien nicht. Nach „Speichern unter …“ liegt die Datei unverschlüsselt auf dem Datenträger; Dateien von Kontakten können beim Öffnen in anderen Programmen gefährlich sein.
8. **Zweites Profil:** Es schützt bei einer kurzen Kontrolle und wenn jemand die Herausgabe eines Passworts erzwingt. Ein Forensiker mit Zugriff auf die Festplatte sieht zwar nicht, ob die zweite Datei ein Profil oder Zufallsdaten enthält, kann aber an Änderungszeit und Größe erkennen, welche Datei benutzt wird. Subrosa ist Open Source: Wer die Funktion kennt, kann ein zweites Profil vermuten. Ein im Schlüsselbund gemerktes Passwort öffnet immer sein eigenes Profil; die Notfall-Sperre löscht es.

---

<details>
<summary><strong>Aufbau des Repositorys (zum Aufklappen)</strong></summary>

```text
Subrosa/
├── Cargo.toml                              # Rust-Workspace (Edition 2024, Rust ≥ 1.92, strenge Lints)
├── Cargo.lock                              # Festgelegte Abhängigkeiten
├── .cargo/audit.toml                       # Dokumentierte Ausnahmen für cargo-audit
├── .github/workflows/
│   ├── ci.yml                              # CI für Rust, Flutter, Audit und Benennungsprüfung
│   ├── release-macos.yml                   # macOS-Release mit Developer ID (Secrets nötig)
│   ├── build-windows.yml                   # Windows-x64-Installer
│   └── build-linux.yml                     # Linux-AppImage (x86_64)
├── flutter_rust_bridge.yaml                # Konfiguration der FFI-Codegenerierung
├── core/subrosa-core/                      # Kryptographie, MLS, Tor-Transport, Warteschlange, SQLCipher
│   ├── migrations/0001..0011               # SQLCipher-Schema (Zertifikate, Einladungen, Quittungen, MLS-Schlüssel, Dateien, Löschen, Sperren)
│   ├── tests/
│   │   ├── mls_chaos.rs                    # Deterministische MLS-Chaos-, 200-Seed- und Split-Brain-Tests
│   │   └── tor_e2e.rs                      # Live-Tests über das Tor-Netz (standardmäßig ausgeklammert)
│   └── src/                                # api, backup, crypto, engine, error, identity, keystore, mls, profile_slots, queue, storage, transport
├── app/                                    # Schlanke Flutter-Oberfläche (macOS, Windows, Linux; iOS/Android vorbereitet)
│   ├── macos/Runner/                       # AppDelegate (Schlüsselbund, Menüleiste, Ausblenden)
│   ├── linux/                              # GTK-Runner für das AppImage
│   ├── test/widget_test.dart               # Oberflächen- und Benennungstests
│   └── lib/                                # main, desktop_shell, rust_loader, bridge/, screens/, widgets/
├── scripts/build_macos_adhoc.sh            # Lokaler macOS-Build mit otool-Prüfung, Ad-hoc-Signatur und ZIP
├── scripts/sign_release.sh                 # Signiert Release-Dateien offline mit minisign
├── scripts/subrosa-windows.iss             # Inno-Setup-Skript für den Windows-Installer
└── docs/                                   # ARCHITECTURE.md, SECURITY.md, OFFLINE_DELIVERY.md, ROADMAP.md und Grafiken
```

</details>

---

## Entwicklung und Build

### Voraussetzungen

- **Rust** `>= 1.92` (`rustup`, `cargo`, `clippy`) und **LLVM / `libclang`** (`brew install llvm`)
- **Flutter SDK** (`3.50+`, Dart `^3.14.0`)
- Optional: `cargo-audit`, `flutter_rust_bridge_codegen` (`2.13.0`) und `lyrebird` (`~/.local/bin/lyrebird`, wird als `subrosa-pt` mitgeliefert)

### Prüfungen

```zsh
# Rust-Lints, Tests (67 Unit- und 5 MLS-Chaos-Tests) und Prüfung auf Sicherheitshinweise
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit

# Flutter-Analyse sowie Oberflächen- und Benennungstests
cd app && flutter analyze && flutter test

# Optional: Live-Tests über das Tor-Netz (Internetverbindung nötig)
cargo test --package subrosa-core --test tor_e2e -- --ignored --nocapture --test-threads=1
```

### macOS-Paket bauen und zwei Instanzen lokal starten

```zsh
# Ad-hoc signiertes .app und ZIP bauen (arm64 oder --universal)
./scripts/build_macos_adhoc.sh

# Zwei Instanzen mit getrennten Datenordnern nebeneinander testen
SUBROSA_DATA_DIR=/tmp/subrosa-alice open -n app/build/macos/Build/Products/Release/Subrosa.app
SUBROSA_DATA_DIR=/tmp/subrosa-bob   open -n app/build/macos/Build/Products/Release/Subrosa.app
```

---

## Dokumentation und Lizenz

| Dokument | Inhalt |
| :--- | :--- |
| [**Sicherheitsarchitektur und Bedrohungsmodell**](docs/SECURITY.md) | Kryptographische Details, Identitätsmodell, Backups und priorisierte Architekturentscheidungen |
| [**Systemarchitektur und Abhängigkeiten**](docs/ARCHITECTURE.md) | Aufbau des Monorepos, Crate-Versionen und Roadmap |
| [**Stand und nächste Schritte**](docs/ROADMAP.md) | Was fertig ist, was offen ist, Release-Ablauf und Regeln zum Weitermachen |
| [**Flutter-App**](app/README.md) | FFI-Neugenerierung, mehrere Instanzen und Start auf einem zweiten Mac |
| [**Mitwirken**](CONTRIBUTING.md) | Architekturgrenzen, Benennungsregeln und Pflichtprüfungen |

Doppellizenziert unter [**MIT**](LICENSE-MIT) oder [**Apache-2.0**](LICENSE-APACHE), nach deiner Wahl.
