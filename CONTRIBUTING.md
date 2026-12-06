# Contributing to Subrosa

Thank you for your interest in contributing to **Subrosa**. Because Subrosa targets high-assurance post-quantum peer-to-peer messaging, every contribution must obey strict architectural, cryptographic, and OpSec boundaries.

---

## Core Architectural Rules

1. **Zero Security Logic in Dart (`app/`):**
   - All cryptography, MLS protocol handling, SQLCipher storage, queuing, and Tor transport live exclusively inside `core/subrosa-core/`.
   - Never add cryptographic, SQL, networking, or protocol packages to `app/pubspec.yaml`.
2. **Typed & Redacted FFI Boundary:**
   - Expose only minimal DTOs and actions in `core/subrosa-core/src/api.rs`.
   - Never expose raw secret seeds, passphrases, or `.onion` endpoint handles across the FFI boundary or in error messages/logs.
3. **Strict Rust Safety & Lint Policy (`Cargo.toml`):**
   - `unsafe_code = "deny"` on all handwritten Rust code (`frb_generated` is isolated in `lib.rs`).
   - `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `dbg_macro = "deny"`, `print_stdout = "deny"`, `print_stderr = "deny"`.
4. **Strict UI & Bundle OpSec Naming:**
   - Never use `tor`, `onion`, `crypto`, `secret`, or `vault` in user-visible Flutter UI labels/dialogs, app names, bundle IDs, or macOS Runner Swift/Plist strings.
5. **Text-Only Scope:**
   - Subrosa is intentionally restricted to plain text messages and encrypted control/receipt envelopes. Do not introduce file/image/audio attachments, rich media parsers, link previews, or WebViews.

---

## Mandatory Verification Gates

Run all checks locally before opening a pull request:

```zsh
# Rust lints & unit tests
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit

# Flutter analysis, widget tests & OpSec word check
cd app
flutter analyze
flutter test
cd ..
grep -rniE '\b(tor|onion|crypto|secret|vault)\b' \
  app/lib/main.dart \
  app/lib/rust_loader.dart \
  app/lib/desktop_shell.dart \
  app/lib/screens \
  app/lib/widgets \
  app/macos/Runner/Info.plist \
  app/macos/Runner/AppDelegate.swift \
  app/macos/Runner/MainFlutterWindow.swift && exit 1 || true
```

If you modify `core/subrosa-core/src/api.rs`, regenerate the FFI bindings and commit both Rust and Dart generated files:

```zsh
flutter_rust_bridge_codegen generate --config-file flutter_rust_bridge.yaml
```
