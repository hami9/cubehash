#!/usr/bin/env bash
# TLC: Safe* must verify; Bug* must produce the documented counterexample.
set -uo pipefail
cd "$(dirname "$0")"
JAR="${TLA_JAR:-tla2tools.jar}"; OUT=$(mktemp -d); fail=0
for cfg in *.cfg; do
  n=${cfg%.cfg}
  java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -workers auto -metadir "$OUT/$n" -config "$cfg" CellularMesh >"$OUT/$n.log" 2>&1
  states=$(grep -oE '[0-9]+ distinct states' "$OUT/$n.log" | tail -1)
  if grep -q 'No error has been found' "$OUT/$n.log"; then res=verified
  else res=$(grep -oE 'Invariant [A-Za-z]+ is violated' "$OUT/$n.log" | head -1); fi
  case $n in Safe*) want=verified;; BugUnguardedReceive) want='Invariant PendingInv is violated';;
    BugUnguardedHop) want='Invariant PendingInv is violated';;
    BugDropOnRollback) want='Invariant NoDesync is violated';;
    BugForgedHop) want='Invariant KeyAgreement is violated';; esac
  if [ "$res" = "$want" ]; then echo "ok   $n: $res ($states)"; else echo "FAIL $n: got '${res:-error}', want '$want'"; tail -30 "$OUT/$n.log"; fail=1; fi
done
rm -rf "$OUT"; exit $fail
