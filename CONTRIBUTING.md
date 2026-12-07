# Mitwirken an Subrosa

Danke für dein Interesse an **Subrosa**. Subrosa ist ein Post-Quanten-Messenger mit hohem Sicherheitsanspruch. Jeder Beitrag muss deshalb strenge Grenzen bei Architektur, Kryptographie und Benennung einhalten.

---

## Architekturregeln

1. **Keine Sicherheitslogik in Dart (`app/`):**
   - Kryptographie, MLS, SQLCipher-Speicher, Warteschlange und Tor-Transport liegen ausschließlich in `core/subrosa-core/`.
   - Füge `app/pubspec.yaml` niemals Pakete für Kryptographie, SQL, Netzwerk oder Protokolle hinzu.
2. **Typisierte, redigierte FFI-Grenze:**
   - Stelle in `core/subrosa-core/src/api.rs` nur die nötigsten DTOs und Aktionen bereit.
   - Seeds, Passwörter und `.onion`-Adressen dürfen die FFI-Grenze nie überqueren und nie in Fehlermeldungen oder Logs auftauchen.
3. **Strenge Rust-Regeln (`Cargo.toml`):**
   - `unsafe_code = "deny"` für allen handgeschriebenen Rust-Code (`frb_generated` ist in `lib.rs` isoliert).
   - `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `dbg_macro = "deny"`, `print_stdout = "deny"`, `print_stderr = "deny"`.
4. **Neutrale Benennung in Oberfläche und App-Paket:**
   - Verwende `tor`, `onion`, `crypto`, `secret` oder `vault` niemals in sichtbaren Texten der Flutter-Oberfläche, im App-Namen, in Bundle-IDs oder in Swift-/Plist-Texten des macOS-Runners oder in den Dateien des Linux-Runners.
   - Einzige Ausnahme sind die Erklärtexte in `app/lib/widgets/network_help.dart`. Sie erscheinen nur als kleine Hilfezeilen in den Netzwerkeinstellungen. Titel, Statusanzeigen, Fenstertitel und App-Name bleiben neutral.
5. **Text und Dateien, keine Medien-Parser:**
   - Subrosa überträgt Textnachrichten und, im Direktchat, Dateien bis 100 MiB. Dateien bleiben für den Kern reine Bytes: keine Vorschau, kein automatisches Öffnen, keine Bild-, Audio- oder Video-Parser, keine Link-Vorschauen und keine WebViews.
6. **Protokolländerungen:**
   - Änderungen an Wire-Format, `DeviceCert` oder Datenbankschema bekommen eine neue Version bzw. Migration und einen Hinweis in den Release-Notes, wenn bestehende Kontakte neu verbunden werden müssen.

---

## Pflichtprüfungen

Führe vor einem Pull Request alle Prüfungen lokal aus:

```zsh
# Rust-Lints und Tests
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit

# Flutter-Analyse, Widget-Tests und Prüfung auf verbotene Begriffe
cd app
flutter analyze
flutter test
cd ..
grep -rniE --exclude=network_help.dart '\b(tor|onion|crypto|secret|vault)\b' \
  app/lib/main.dart \
  app/lib/rust_loader.dart \
  app/lib/desktop_shell.dart \
  app/lib/screens \
  app/lib/widgets \
  app/macos/Runner/Info.plist \
  app/macos/Runner/AppDelegate.swift \
  app/macos/Runner/MainFlutterWindow.swift \
  app/linux/CMakeLists.txt \
  app/linux/runner && exit 1 || true
```

Wenn du die Signaturen in `core/subrosa-core/src/api.rs` änderst, erzeuge die FFI-Bindings neu und committe die generierten Rust- und Dart-Dateien gemeinsam:

```zsh
flutter_rust_bridge_codegen generate --config-file flutter_rust_bridge.yaml
```
