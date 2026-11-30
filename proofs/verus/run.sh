#!/usr/bin/env bash
# Verifies crates/cubehash-core/src/kernel.rs with Verus. VERUS overrides the binary.
set -euo pipefail
cd "$(dirname "$0")/../.."
"${VERUS:-verus}" --crate-type=lib -Z crate-attr='feature(proc_macro_hygiene)' crates/cubehash-core/src/kernel.rs "$@"
