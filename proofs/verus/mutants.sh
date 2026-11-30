#!/usr/bin/env bash
# Negative control: every deliberate bug below must make Verus fail.
set -uo pipefail
cd "$(dirname "$0")/../.."
K=crates/cubehash-core/src/kernel.rs
T=crates/cubehash-core/src/kernel_mutant.rs
trap 'rm -f "$T"' EXIT
fail=0
mutate() {
  if [ "$(grep -cF -- "$1" "$K")" -eq 0 ]; then echo "STALE    $1"; fail=1; return; fi
  "${PYTHON:-python3}" - "$K" "$T" "$1" "$2" <<'P' || { fail=1; return; }
import sys
k,t,a,b=sys.argv[1:]
s=open(k).read(); open(t,'w').write(s.replace(a,b,1))
P
  local out
  out=$("${VERUS:-verus}" --crate-type=lib -Z crate-attr='feature(proc_macro_hygiene)' "$T" 2>&1)
  # A kill must be a *proof* failure (summary line present), not a compile error.
  if ! grep -q 'verification results::' <<<"$out"; then echo "BROKEN   $1"; fail=1
  elif grep -q 'verification results::.* 0 errors' <<<"$out"; then echo "SURVIVED $1"; fail=1
  else echo "killed   $1"; fi
}
mutate '((a * x as u64 + b) % d) as u32' '((a * x as u64 + 1) % d) as u32'
mutate 'let shifted = (y as u64 + (d - b)) % d;' 'let shifted = (y as u64 + b) % d;'
mutate '((u as u64 + (d - m)) % d) as u32' '((u as u64 + d) % d) as u32'
mutate 'let t = a % b;' 'let t = b % a;'
mutate 'while gcd(c, m) != 1 {' 'while false {'
mutate 'let next_t = (t + (m - p)) % m;' 'let next_t = (t + p) % m;'
mutate '(start % n + offset) % n' '(start + offset) % n'
mutate 'perm[j] = pi;' 'perm[j] = pj;'
mutate '(b & 0x0F) | (val << 4)' '(b & 0xF0) | (val << 4)'
mutate 'set_nibble(out, perm[i], v);' 'set_nibble(out, i, v);'
mutate '(c & a) | (c & b) | (a & b)
}' '(c & a) | (c & b)
}'
mutate 'sub[n + i] ^ mask_b[i]);
        i' 'sub[i] ^ mask_b[i]);
        i'
mutate 'let rh = (h << 3) | (h >> 5);' 'let rh = (h << 5) | (h >> 3);'
mutate 'let w3 = u[3] ^ rotl(w0, 13);' 'let w3 = u[3] ^ rotl(u[0], 13);'
mutate 'let first = w[0] ^ rotl(w[7], 53);' 'let first = w[0] ^ rotl(w[0], 53);'
exit $fail
