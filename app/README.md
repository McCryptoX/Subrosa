# Subrosa (`subrosa_app`)

Dünne plattformübergreifende Flutter-Oberfläche (`macos`, `ios`, `android`, `windows`) ohne eigene Kryptographie- oder Protokolllogik. Alle sicherheitskritischen Funktionen liegen in [`core/subrosa-core`](../core/subrosa-core).

## Entwicklung & Tests

```zsh
# Bindings nach API-Änderungen neu generieren
flutter_rust_bridge_codegen generate --config-file flutter_rust_bridge.yaml

# Statische Analyse & Widget-Tests
cd app
flutter analyze
flutter test
```

## Zwei lokale Instanzen auf einem Mac testen

Über `SUBROSA_DATA_DIR` lässt sich pro Instanz ein getrenntes Profilverzeichnis vorgeben:

```zsh
SUBROSA_DATA_DIR=/tmp/subrosa-alice open -n dist/Subrosa-macos-arm64/Subrosa.app
SUBROSA_DATA_DIR=/tmp/subrosa-bob   open -n dist/Subrosa-macos-arm64/Subrosa.app
```

## Ad-hoc signierter macOS-Release-Build (für zweiten Mac)

```zsh
./scripts/build_macos_adhoc.sh
# oder für Apple Silicon + Intel gemeinsam:
./scripts/build_macos_adhoc.sh --universal
```

Auf dem zweiten Mac nach dem Entpacken einmalig das Quarantäne-Attribut entfernen:

```zsh
xattr -cr Subrosa.app
```
