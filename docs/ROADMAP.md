# Stand und nächste Schritte

Diese Datei hält fest, wo die Entwicklung steht, damit jede Person (oder jedes Werkzeug) ohne Vorwissen weitermachen kann. Ziel von Subrosa ist sichere, zensurresistente Kommunikation für kleine bis mittlere Nutzerkreise (bis etwa 500 Personen), auch wenn Leib und Leben bedroht sind. Das ist die Richtung, nicht der heutige Reifegrad: Subrosa ist eine Alpha ohne unabhängiges Audit.

## Stand (`main`)

| Bereich | Stand |
| :--- | :--- |
| **Plattformen** | macOS (Apple Silicon, ad hoc signiert), Windows x64 (Inno-Setup-Installer aus der CI), Linux x86_64 (AppImage aus der CI) |
| **Letztes Release** | `v0.1.0-alpha.7` mit minisign-Signaturen (SLH-DSA). Alles danach ist noch unveröffentlicht. |
| **Dateien** | Direktchat, bis 100 MiB, Protokoll v2 (`engine/file_transfer.rs`) |
| **Löschen für alle** | Spurlos, Grabsteine 30 Tage, Leeren eines Direktchats per Zeitmarke (`engine/deletion.rs`) |
| **Stufe 4a: Automatische Brücken** | Fertig. Direkt → Snowflake → obfs4, Richtlinie aus/nachfragen/automatisch |
| **Stufe 4b: Tarnmodus** | Fertig: Notfall-Sperre (⌃⌥⌘L global unter macOS, Strg+Alt+Umschalt+L im Fenster unter Windows/Linux), Sperren bei Bildschirmsperre (optional), zweites Profil mit eigenem Passwort (`profile_slots.rs`), Onion-Schlüssel nur im Arbeitsspeicher |
| **Stufe 4c: Offline-Zustellung, Phase 1** | Fertig: Kreis-Cache mit vom Empfänger benannten Haltern, Bucket-Schlüssel pro Halter, Erneuerung über den Cache. Entwurf und Grenzen in [`OFFLINE_DELIVERY.md`](OFFLINE_DELIVERY.md) |

## Offene Punkte, grob nach Nutzen sortiert

1. **Praxistest** von allem seit alpha.7 auf echten Geräten mit mehreren Personen: Kreis-Zustellung, zweites Profil, Notfall-Sperre, Umzug eines bestehenden Profils in die Profilplätze, Linux-AppImage auf einem echten Desktop.
2. **Release `v0.1.0-alpha.8`** (siehe Ablauf unten). In die Release-Notes gehören: Backup vor dem Update exportieren (das Profil zieht in die Profilplätze um), beide Seiten müssen aktualisieren, damit Kreis-Zustellung funktioniert.
3. **Stufe 4c, Phase 2: Briefkasten-Gerät.** Headless-Rust-Programm (z. B. Raspberry Pi), das sich wie ein immer erreichbarer Halter verhält. Nutzt dieselben Ablage- und Abrufoperationen.
4. **Stufe 4b, Rest:** globales Notfall-Kürzel unter Windows (`RegisterHotKey` im Runner) und Linux; unauffälliger Start nur, wenn die Einstellung nichts Unverschlüsseltes verrät.
5. **Stufe 4d: LAN-Ausweichweg** bei kompletten Internetsperren.
6. **Brücken pro Land** über die Moat-Schnittstelle statt nur der eingebauten Liste.
7. **Vertrauen in Builds:** reproduzierbare Builds, Build-Attestations, Developer-ID-Notarisierung für macOS (Workflow vorbereitet, Secrets fehlen), Signatur des Windows-Installers.
8. **Hardware-Schlüsselspeicher** (Secure Enclave, TPM, StrongBox) und **Mobilgeräte**.

## Release-Ablauf

1. CI auf `main` grün.
2. Tag setzen und pushen: `git tag -a vX.Y.Z-alpha.N -m "Subrosa vX.Y.Z-alpha.N" && git push origin vX.Y.Z-alpha.N`.
3. Windows und Linux in der CI bauen:
   ```bash
   gh workflow run build-windows.yml --ref vX.Y.Z-alpha.N -f version=X.Y.Z-alpha.N
   gh workflow run build-linux.yml --ref vX.Y.Z-alpha.N -f version=X.Y.Z-alpha.N
   ```
4. macOS lokal bauen: `SUBROSA_DIST_DIR=dist/vX.Y.Z-alpha.N ./scripts/build_macos_adhoc.sh` (das ZIP landet relativ zu `app/`, danach nach `dist/vX.Y.Z-alpha.N/` verschieben).
5. Artefakte mit `gh run download` nach `dist/vX.Y.Z-alpha.N/` holen, `SHA256SUMS.txt` mit `shasum -a 256` schreiben.
6. Offline signieren (fragt einmal nach dem Passwort des Release-Schlüssels): `./scripts/sign_release.sh dist/vX.Y.Z-alpha.N X.Y.Z-alpha.N`.
7. `gh release create … --latest` mit deutschen Release-Notes und allen Dateien samt `.minisig2`.

Den Workflow `release-macos.yml` nicht starten, solange die Apple-Secrets fehlen.

## Regeln für Beiträge

Zusätzlich zu [`CONTRIBUTING.md`](../CONTRIBUTING.md):

- Texte auf GitHub (README, Doku, Release-Notes) und in der Oberfläche sind Deutsch, Commit-Nachrichten Englisch.
- Keine KI-Attribution in Commits, Pull Requests oder Releases.
- Niemals Proxy-Hosts, Bridge-Zeilen, Benutzernamen oder andere Daten aus privaten oder Firmennetzen in Code, Tests, Logs, Commits oder Releases.
- Lokale Übergabe-Notizen (`HANDOFF*.md`) gehören nicht ins Repository.
- `app/lib/screens/home_screen.dart` nicht mit `dart format` umformatieren.
- Breaking Changes sind vor 1.0 erlaubt, brauchen aber einen Hinweis in den Release-Notes.
