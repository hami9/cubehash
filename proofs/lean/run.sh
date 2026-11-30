#!/usr/bin/env bash
# Builds every Lean proof and audits the axioms used.
set -euo pipefail
cd "$(dirname "$0")"
if grep -rnwE "sorry|admit|native_decide|bv_decide|axiom" CubeHash --include="*.lean" --exclude=Audit.lean; then exit 1; fi
"${LAKE:-lake}" build --wfail
out=$("${LAKE:-lake}" env lean CubeHash/Audit.lean); echo "$out"
bad=$(echo "$out" | grep -oE 'sorryAx|ofReduceBool|trustCompiler' || true)
[ -z "$bad" ]
[ "$(echo "$out" | grep -cE 'depends on axioms|does not depend')" -eq "$(grep -c '^#print' CubeHash/Audit.lean)" ]
echo "Lean: all theorems checked"
