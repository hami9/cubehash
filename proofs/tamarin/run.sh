#!/usr/bin/env bash
# Proves every lemma, one process per lemma to bound memory. TAMARIN overrides the binary.
set -uo pipefail
cd "$(dirname "$0")"
fail=0
for m in epoch_hop: ratchet_k1:DD ratchet_k2:DSd; do
  f=${m%%:*}.spthy; gen=${m##*:}
  if [ -n "$gen" ]; then
    python3 gen.py "$gen" | diff -q --strip-trailing-cr - "$f" >/dev/null || { echo "STALE $f (re-run gen.py)"; fail=1; }
  fi
  for l in $(grep -oE '^lemma [A-Za-z0-9_]+' "$f" | cut -d' ' -f2); do
    # -N1 keeps memory use and run time repeatable. A goal-ordering heuristic never affects soundness, only whether the search finishes.
    for h in s s C; do
      r=$(timeout "${LEMMA_TIMEOUT:-600}" "${TAMARIN:-tamarin-prover}" "$f" --prove="$l" --heuristic=$h --quiet +RTS -N1 -M"${MEM:-6G}" -RTS 2>&1 | grep -E "^ *$l " | tail -1)
      case $r in *verified*|*falsified*) break;; esac
    done
    case $r in *verified*) echo "ok   $f $r";; *) echo "FAIL $f $l: ${r:-timeout}"; fail=1;; esac
  done
done
exit $fail
