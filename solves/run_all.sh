#!/usr/bin/env bash
# Prüft alle Challenges gegen eine laufende Instanz und vergleicht mit flags.json
set -euo pipefail
cd "$(dirname "$0")"
BASE="${1:-http://localhost:8080}"
fail=0
for s in solve_*.py; do
  cid="${s#solve_}"; cid="${cid%.py}"
  want=$(python3 -c "import json;print(json.load(open('../shop/flags.json'))['$cid'])")
  got=$(python3 "$s" "$BASE" | grep -o 'KS{[^}]*}' || true)
  if [[ "$got" == "$want" ]]; then echo "OK   $cid"; else echo "FAIL $cid (got: $got)"; fail=1; fi
done
exit $fail
