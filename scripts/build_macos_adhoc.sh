#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"
export LIBCLANG_PATH="${LIBCLANG_PATH:-/opt/homebrew/opt/llvm/lib}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$ROOT/app"
DIST_DIR="$ROOT/dist"
ENTITLEMENTS="$APP_DIR/macos/Runner/Release.entitlements"
UNIVERSAL=0

if [[ "${1:-}" == "--universal" ]]; then
  UNIVERSAL=1
fi

echo "==> [1/6] Baue subrosa-core (Release)..."
if [[ "$UNIVERSAL" -eq 1 ]]; then
  cargo build --release --manifest-path "$ROOT/core/subrosa-core/Cargo.toml" --target aarch64-apple-darwin
  cargo build --release --manifest-path "$ROOT/core/subrosa-core/Cargo.toml" --target x86_64-apple-darwin
  mkdir -p "$ROOT/target/release"
  lipo -create \
    "$ROOT/target/aarch64-apple-darwin/release/libsubrosa_core.dylib" \
    "$ROOT/target/x86_64-apple-darwin/release/libsubrosa_core.dylib" \
    -output "$ROOT/target/release/libsubrosa_core.dylib"
  ARCHIVE_ARCH="universal"
else
  cargo build --release --manifest-path "$ROOT/core/subrosa-core/Cargo.toml"
  ARCHIVE_ARCH="$(uname -m)"
fi

DYLIB_SRC="$ROOT/target/release/libsubrosa_core.dylib"
if [[ ! -f "$DYLIB_SRC" ]]; then
  echo "FEHLER: $DYLIB_SRC wurde nicht gefunden." >&2
  exit 1
fi

echo "==> [2/6] Baue Flutter macOS-App (Release)..."
cd "$APP_DIR"
flutter build macos --release

APP_PATH="$APP_DIR/build/macos/Build/Products/Release/Subrosa.app"
if [[ ! -d "$APP_PATH" ]]; then
  echo "FEHLER: $APP_PATH wurde nicht gefunden." >&2
  exit 1
fi

echo "==> [3/6] Bündele native Bibliothek & Transport-Modul..."
mkdir -p "$APP_PATH/Contents/Frameworks" "$APP_PATH/Contents/Resources"
cp -f "$DYLIB_SRC" "$APP_PATH/Contents/Frameworks/libsubrosa_core.dylib"
install_name_tool -id "@rpath/libsubrosa_core.dylib" "$APP_PATH/Contents/Frameworks/libsubrosa_core.dylib"
chmod 755 "$APP_PATH/Contents/Frameworks/libsubrosa_core.dylib"

PT_SRC="${SUBROSA_PT_BIN:-$HOME/.local/bin/lyrebird}"
if [[ -x "$PT_SRC" ]]; then
  cp -f "$PT_SRC" "$APP_PATH/Contents/Resources/subrosa-pt"
  chmod 755 "$APP_PATH/Contents/Resources/subrosa-pt"
else
  echo "HINWEIS: Transport-Modul unter $PT_SRC nicht gefunden (Brücken-Modus erfordert separates Modul)."
fi

echo "==> [4/6] Prüfe dynamische Bibliotheksabhängigkeiten (Portabilität)..."
check_otool_clean() {
  local bin="$1"
  local bad
  bad="$(otool -L "$bin" | tail -n +2 | awk '{print $1}' | grep -E '^(/opt/homebrew|/usr/local/Cellar|/Users/)' || true)"
  if [[ -n "$bad" ]]; then
    echo "FEHLER: Nicht-portable Abhängigkeit in $bin gefunden:" >&2
    echo "$bad" >&2
    exit 1
  fi
}

check_otool_clean "$APP_PATH/Contents/Frameworks/libsubrosa_core.dylib"
if [[ -f "$APP_PATH/Contents/Resources/subrosa-pt" ]]; then
  check_otool_clean "$APP_PATH/Contents/Resources/subrosa-pt"
fi

echo "==> [5/6] Signiere Subrosa.app ad-hoc (kein Apple-Developer-Abo erforderlich)..."
xattr -cr "$APP_PATH"
codesign --force --sign - "$APP_PATH/Contents/Frameworks/libsubrosa_core.dylib"
if [[ -f "$APP_PATH/Contents/Resources/subrosa-pt" ]]; then
  codesign --force --sign - "$APP_PATH/Contents/Resources/subrosa-pt"
fi
find "$APP_PATH/Contents/Frameworks" -maxdepth 1 \( -name "*.framework" -o -name "*.dylib" \) -print0 | \
  while IFS= read -r -d '' fw; do
    codesign --force --sign - "$fw"
  done
codesign --force --deep --sign - --entitlements "$ENTITLEMENTS" "$APP_PATH"
codesign --verify --deep --strict --verbose=2 "$APP_PATH"

echo "==> [6/6] Erzeuge portables ZIP-Archiv..."
mkdir -p "$DIST_DIR"
ZIP_PATH="$DIST_DIR/Subrosa-macos-$ARCHIVE_ARCH.zip"
rm -f "$ZIP_PATH"
ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$ZIP_PATH"

cat <<EOF

Fertig!
  App-Bundle: $APP_PATH
  Archiv:     $ZIP_PATH

Starten auf einem zweiten Mac (ohne Apple-Developer-Signatur):
  1. Archiv entpacken:
       unzip Subrosa-macos-$ARCHIVE_ARCH.zip
  2. Quarantäne-Attribut nach Transfer entfernen:
       xattr -cr Subrosa.app
  3. Subrosa.app per Doppelklick (oder Rechtsklick -> Öffnen) starten.

EOF
