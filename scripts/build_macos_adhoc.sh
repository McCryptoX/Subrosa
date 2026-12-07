#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"
export LIBCLANG_PATH="${LIBCLANG_PATH:-/opt/homebrew/opt/llvm/lib}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$ROOT/app"
DIST_DIR="${SUBROSA_DIST_DIR:-$ROOT/dist}"
ENTITLEMENTS="$APP_DIR/macos/Runner/Release.entitlements"
UNIVERSAL=0

if [[ "${1:-}" == "--universal" ]]; then
  UNIVERSAL=1
fi

echo "==> [1/6] Baue subrosa-core (Release)..."
if [[ "$UNIVERSAL" -eq 1 ]]; then
  cargo build --locked --release --manifest-path "$ROOT/core/subrosa-core/Cargo.toml" --target aarch64-apple-darwin
  cargo build --locked --release --manifest-path "$ROOT/core/subrosa-core/Cargo.toml" --target x86_64-apple-darwin
  mkdir -p "$ROOT/target/release"
  lipo -create \
    "$ROOT/target/aarch64-apple-darwin/release/libsubrosa_core.dylib" \
    "$ROOT/target/x86_64-apple-darwin/release/libsubrosa_core.dylib" \
    -output "$ROOT/target/release/libsubrosa_core.dylib"
  ARCHIVE_ARCH="universal"
else
  cargo build --locked --release --manifest-path "$ROOT/core/subrosa-core/Cargo.toml"
  ARCHIVE_ARCH="$(uname -m)"
fi

DYLIB_SRC="$ROOT/target/release/libsubrosa_core.dylib"
if [[ ! -f "$DYLIB_SRC" ]]; then
  echo "FEHLER: $DYLIB_SRC wurde nicht gefunden." >&2
  exit 1
fi

echo "==> [2/6] Baue Flutter macOS-App (Release)..."
cd "$APP_DIR"
flutter pub get --enforce-lockfile
flutter build macos --release --no-pub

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

echo "==> [5/6] Signiere und prüfe das macOS-App-Bundle..."
signing_identity="${SUBROSA_CODESIGN_IDENTITY:--}"
notary_profile="${SUBROSA_NOTARY_PROFILE:-}"
if [[ "$signing_identity" == "-" && -n "$notary_profile" ]]; then
  echo "Für Apple-Notarisierung wird eine Developer-ID-Signatur benötigt." >&2
  exit 1
fi

sign_args=(--force --sign "$signing_identity")
if [[ "$signing_identity" != "-" ]]; then
  sign_args+=(--options runtime --timestamp)
fi
if [[ -n "${SUBROSA_SIGNING_KEYCHAIN:-}" ]]; then
  sign_args+=(--keychain "$SUBROSA_SIGNING_KEYCHAIN")
fi

xattr -cr "$APP_PATH"
find "$APP_PATH/Contents/Frameworks" -maxdepth 1 \( -name "*.framework" -o -name "*.dylib" \) -print0 | \
  while IFS= read -r -d '' component; do
    codesign "${sign_args[@]}" "$component"
  done
if [[ -f "$APP_PATH/Contents/Resources/subrosa-pt" ]]; then
  codesign "${sign_args[@]}" "$APP_PATH/Contents/Resources/subrosa-pt"
fi
codesign "${sign_args[@]}" --entitlements "$ENTITLEMENTS" "$APP_PATH"
codesign --verify --deep --strict --verbose=2 "$APP_PATH"

echo "==> [6/6] Erzeuge portables ZIP-Archiv..."
mkdir -p "$DIST_DIR"
archive_dir="$(mktemp -d)"
trap 'rm -r "$archive_dir"' EXIT
ZIP_NAME="Subrosa-macos-$ARCHIVE_ARCH.zip"
ZIP_PATH="$DIST_DIR/$ZIP_NAME"
archive="$archive_dir/$ZIP_NAME"
ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$archive"

if [[ -n "$notary_profile" ]]; then
  notary_args=(--keychain-profile "$notary_profile")
  if [[ -n "${SUBROSA_SIGNING_KEYCHAIN:-}" ]]; then
    notary_args+=(--keychain "$SUBROSA_SIGNING_KEYCHAIN")
  fi
  xcrun notarytool submit "$archive" "${notary_args[@]}" --wait
  xcrun stapler staple "$APP_PATH"
  xcrun stapler validate "$APP_PATH"
  codesign --verify --deep --strict "$APP_PATH"
  archive="$archive_dir/notarized.zip"
  ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$archive"
fi

mv "$archive" "$ZIP_PATH"
(cd "$DIST_DIR" && shasum -a 256 "$ZIP_NAME" > SHA256SUMS.txt)

echo "App-Bundle: $APP_PATH"
echo "Archiv: $ZIP_PATH"
if [[ "$signing_identity" == "-" ]]; then
  echo "Lokaler Ad-hoc-Build. Beim Übertragen auf einen anderen Mac gelten die Installationshinweise im README."
fi
