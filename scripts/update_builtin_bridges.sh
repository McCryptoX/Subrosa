#!/usr/bin/env bash
# Aktualisiert die eingebauten Brücken aus Tors offiziellem Moat-Dienst.
# Vor jedem Release ausführen und das Ergebnis mit `cargo test` prüfen.
set -euo pipefail
target="$(cd "$(dirname "$0")/.." && pwd)/core/subrosa-core/assets/builtin_bridges.json"
curl -fsSL --max-time 60 -X POST -H 'Content-Type: application/vnd.api+json' -d '{}' \
  https://bridges.torproject.org/moat/circumvention/builtin |
  python3 -I -c 'import json,sys; d=json.load(sys.stdin); json.dump({k: d[k] for k in ("snowflake","obfs4")}, sys.stdout, indent=2); print()' \
  > "$target.tmp"
mv "$target.tmp" "$target"
echo "Aktualisiert: $target"
