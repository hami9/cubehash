//! Pure arithmetic kernel shared by the `spiral`, `voxel` and `hybrid` modules.
//!
//! This file is compiled by `cargo` *and* verified, unmodified, by Verus
//! (`proofs/verus/run.sh`). Specifications are attached with
//! `#[cfg_attr(verus_keep_ghost, ...)]`, so an ordinary build sees plain Rust, and the ghost
//! definitions live in `proofs/verus/kernel_spec.rs`.

// Verus has no specs for `is_multiple_of` / `rotate_left`; the compiler emits the same code.
#![allow(clippy::manual_is_multiple_of, clippy::manual_rotate)]

#[cfg(verus_keep_ghost)]
#[path = "../../../proofs/verus/kernel_spec.rs"]
mod kernel_spec;
#[cfg(verus_keep_ghost)]
use kernel_spec::*;
#[cfg(verus_keep_ghost)]
use verus_builtin_macros::{proof, verus_spec};
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// `(a * x + b) mod d`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 0 < d, a < d, b < d, d <= u32::MAX,
    ensures r as int == affine_spec(a as int, x as int, b as int, d as int), r < d,
))]
pub(crate) fn affine(a: u64, x: u32, b: u64, d: u64) -> u32 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(a * x + b <= 0xffff_fffe * 0xffff_ffff + 0xffff_fffe) by (nonlinear_arith)
            requires a <= 0xffff_fffe, x <= 0xffff_ffff, b <= 0xffff_fffe;
        assert(a * x >= 0) by (nonlinear_arith) requires a >= 0, x >= 0;
    }
    ((a * x as u64 + b) % d) as u32
}

/// `a_inv * (y - b) mod d`, the inverse of [`affine`].
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 0 < d, a_inv < d, b < d, y < d, d <= u32::MAX,
    ensures r as int == unaffine_spec(a_inv as int, y as int, b as int, d as int), r < d,
))]
pub(crate) fn unaffine(a_inv: u64, y: u32, b: u64, d: u64) -> u32 {
    let shifted = (y as u64 + (d - b)) % d;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(a_inv * shifted <= 0xffff_fffe * 0xffff_fffe) by (nonlinear_arith)
            requires a_inv <= 0xffff_fffe, shifted <= 0xffff_fffe;
        assert(a_inv * shifted >= 0) by (nonlinear_arith) requires a_inv >= 0, shifted >= 0;
    }
    ((a_inv * shifted) % d) as u32
}

/// `(u + m) mod d`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 0 < d, u < d, m < d, d <= u32::MAX,
    ensures r as int == (u as int + m as int) % (d as int), r < d,
))]
pub(crate) fn add_mod(u: u32, m: u64, d: u64) -> u32 {
    ((u as u64 + m) % d) as u32
}

/// `(u - m) mod d`, the inverse of [`add_mod`].
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 0 < d, u < d, m < d, d <= u32::MAX,
    ensures r as int == (u as int + d as int - m as int) % (d as int), r < d,
))]
pub(crate) fn sub_mod(u: u32, m: u64, d: u64) -> u32 {
    ((u as u64 + (d - m)) % d) as u32
}

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r as nat == gcd_spec(a0 as nat, b0 as nat),
))]
fn gcd(a0: u64, b0: u64) -> u64 {
    let mut a = a0;
    let mut b = b0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant gcd_spec(a as nat, b as nat) == gcd_spec(a0 as nat, b0 as nat),
        decreases b,
    ))]
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// Deterministically maps `seed` to a multiplier in `[1, m)` coprime to `m`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 2 <= m <= u32::MAX,
    ensures 1 <= r < m, gcd_spec(r as nat, m as nat) == 1,
))]
pub(crate) fn next_coprime(seed: u64, m: u64) -> u64 {
    let mut c = seed % (m - 1) + 1;
    if c % 2 == 0 {
        c += 1;
    }
    if c >= m {
        c = 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! { lemma_gcd_one(m as nat); }
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant 1 <= c < m, m <= u32::MAX, gcd_spec(1, m as nat) == 1,
        decreases (if c == 1 { 0int } else { m - c }),
    ))]
    while gcd(c, m) != 1 {
        c += 2;
        if c >= m {
            c = 1;
        }
    }
    c
}

/// Inverse of `a` modulo `m` (extended Euclid, coefficients kept reduced in `[0, m)`).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 2 <= m <= u32::MAX, 1 <= a < m, gcd_spec(a as nat, m as nat) == 1,
    ensures r < m, cong(r as int * a as int, 1, m as int),
))]
pub(crate) fn mod_inverse(a: u64, m: u64) -> u64 {
    let mut t = 0u64;
    let mut new_t = 1u64;
    let mut r = m;
    let mut new_r = a % m;
    #[cfg(verus_keep_ghost)]
    proof! {
        vstd::arithmetic::div_mod::lemma_small_mod(a as nat, m as nat);
        assert(gcd_spec(a as nat, m as nat) == gcd_spec(m as nat, (a as nat) % (m as nat)));
        assert(0 * a as int == m as int + (-1) * m as int) by (nonlinear_arith);
        cong_intro(0 * a as int, m as int, -1, m as int);
        assert(1 * a as int == a as int + 0 * m as int) by (nonlinear_arith);
        cong_intro(1 * a as int, a as int, 0, m as int);
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            2 <= m <= u32::MAX, t < m, new_t < m, r <= m, new_r < m,
            gcd_spec(r as nat, new_r as nat) == 1,
            cong(t as int * a as int, r as int, m as int),
            cong(new_t as int * a as int, new_r as int, m as int),
        decreases new_r,
    ))]
    while new_r != 0 {
        let q = r / new_r;
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(q <= r) by (nonlinear_arith) requires q == r as int / new_r as int, new_r > 0, r >= 0;
            assert(q * new_t <= 0xffff_ffff * 0xffff_fffe) by (nonlinear_arith)
                requires 0 <= q <= 0xffff_ffff, 0 <= new_t <= 0xffff_fffe;
            assert(q * new_t >= 0) by (nonlinear_arith) requires q >= 0, new_t >= 0;
        }
        let p = (q * new_t) % m;
        let next_t = (t + (m - p)) % m;
        let next_r = r % new_r;
        #[cfg(verus_keep_ghost)]
        proof! {
            let (qi, ti, nti, mi) = (q as int, t as int, new_t as int, m as int);
            cong_mod(qi * nti, mi);
            cong_mod(ti + (mi - p as int), mi);
            let k1 = choose|k: int| p as int == qi * nti + #[trigger] (k * mi);
            let k2 = choose|k: int| next_t as int == ti + (mi - p as int) + #[trigger] (k * mi);
            assert((1 - k1 + k2) * mi == mi - k1 * mi + k2 * mi) by (nonlinear_arith);
            cong_intro(next_t as int, ti - qi * nti, 1 - k1 + k2, mi);
            euclid_step(ti, nti, r as int, new_r as int, qi, next_t as int, a as int, mi);
        }
        t = new_t;
        new_t = next_t;
        r = new_r;
        new_r = next_r;
    }
    t
}

/// Coordinate of a spiral arm on one axis before hopping.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 0 < d <= u32::MAX,
    ensures r < d,
))]
pub(crate) fn arm_axis(idx: u64, coeff: u32, jitter: u64, d: u64) -> u32 {
    (idx.wrapping_mul(coeff as u64).wrapping_add(jitter) % d) as u32
}

/// `(start + offset) mod n` without overflow.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 0 < n <= usize::MAX / 2, offset < n,
    ensures r < n, r as int == (start as int + offset as int) % (n as int),
))]
pub(crate) fn window_slot(start: usize, offset: usize, n: usize) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! {
        vstd::arithmetic::div_mod::lemma_add_mod_noop_right(offset as int, start as int, n as int);
    }
    (start % n + offset) % n
}

/// Keyed Fisher-Yates shuffle of `0..n` driven by `stream` (4 bytes per swap).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires stream.len() == 4 * n, n <= usize::MAX / 8,
    ensures is_perm(r@, n as int),
))]
pub(crate) fn fisher_yates(n: usize, stream: &[u8]) -> Vec<usize> {
    let mut perm: Vec<usize> = Vec::with_capacity(n);
    let mut k = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant k <= n, perm.len() == k, forall|i: int| 0 <= i < k ==> perm[i] == i,
        decreases n - k,
    ))]
    while k < n {
        perm.push(k);
        k += 1;
    }
    let mut i = n;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= n, is_perm(perm@, n as int), stream.len() == 4 * n, n <= usize::MAX / 8,
        decreases i,
    ))]
    while i > 1 {
        i -= 1;
        let off = i * 4;
        let raw = (stream[off] as u32)
            | ((stream[off + 1] as u32) << 8)
            | ((stream[off + 2] as u32) << 16)
            | ((stream[off + 3] as u32) << 24);
        let j = (raw as usize) % (i + 1);
        let pi = perm[i];
        let pj = perm[j];
        perm[i] = pj;
        perm[j] = pi;
    }
    perm
}

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires idx < 2 * bytes.len(),
    ensures r == nib_at(bytes@, idx as int), r <= 15,
))]
pub(crate) fn get_nibble(bytes: &[u8], idx: usize) -> u8 {
    let b = bytes[idx / 2];
    #[cfg(verus_keep_ghost)]
    proof! { assert(b >> 4u8 <= 15 && b & 0x0Fu8 <= 15) by (bit_vector); }
    if idx % 2 == 0 {
        b >> 4
    } else {
        b & 0x0F
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires val <= 15,
    ensures nib(r, high) == val, nib(r, !high) == nib(b, !high),
))]
fn put_nibble(b: u8, high: bool, val: u8) -> u8 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(val <= 15 ==> ((b & 0x0Fu8) | (val << 4u8)) >> 4u8 == val) by (bit_vector);
        assert(val <= 15 ==> ((b & 0x0Fu8) | (val << 4u8)) & 0x0Fu8 == b & 0x0Fu8) by (bit_vector);
        assert(val <= 15 ==> ((b & 0xF0u8) | val) & 0x0Fu8 == val) by (bit_vector);
        assert(val <= 15 ==> ((b & 0xF0u8) | val) >> 4u8 == b >> 4u8) by (bit_vector);
    }
    if high {
        (b & 0x0F) | (val << 4)
    } else {
        (b & 0xF0) | val
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(
    requires idx < 2 * old(bytes).len(), val <= 15,
    ensures
        final(bytes).len() == old(bytes).len(),
        nib_at(final(bytes)@, idx as int) == val,
        forall|i: int| 0 <= i < 2 * old(bytes).len() && i != idx ==>
            nib_at(final(bytes)@, i) == nib_at(old(bytes)@, i),
))]
fn set_nibble(bytes: &mut [u8], idx: usize, val: u8) {
    let slot = idx / 2;
    let b = bytes[slot];
    bytes[slot] = put_nibble(b, idx % 2 == 0, val);
}

/// `out[perm[i]] = src[i]` over nibbles.
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires is_perm(perm@, 2 * src.len() as int), old(out).len() == src.len(),
    ensures
        final(out).len() == src.len(),
        forall|i: int| 0 <= i < 2 * src.len() ==>
            nib_at(final(out)@, #[trigger] perm[i] as int) == nib_at(src@, i),
))]
pub(crate) fn scatter_nibbles(src: &[u8], perm: &[usize], out: &mut [u8]) {
    let mut i = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= perm.len(), is_perm(perm@, 2 * src.len() as int), out.len() == src.len(),
            forall|k: int| 0 <= k < i ==> nib_at(out@, #[trigger] perm[k] as int) == nib_at(src@, k),
        decreases perm.len() - i,
    ))]
    while i < perm.len() {
        let v = get_nibble(src, i);
        set_nibble(out, perm[i], v);
        i += 1;
    }
}

/// `out[i] = src[perm[i]]` over nibbles, the inverse of [`scatter_nibbles`].
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires is_perm(perm@, 2 * src.len() as int), old(out).len() == src.len(),
    ensures
        final(out).len() == src.len(),
        forall|i: int| 0 <= i < 2 * src.len() ==>
            nib_at(final(out)@, i) == nib_at(src@, #[trigger] perm[i] as int),
))]
pub(crate) fn gather_nibbles(src: &[u8], perm: &[usize], out: &mut [u8]) {
    let mut i = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= perm.len(), is_perm(perm@, 2 * src.len() as int), out.len() == src.len(),
            forall|k: int| 0 <= k < i ==> nib_at(out@, k) == nib_at(src@, #[trigger] perm[k] as int),
        decreases perm.len() - i,
    ))]
    while i < perm.len() {
        let v = get_nibble(src, perm[i]);
        set_nibble(out, i, v);
        i += 1;
    }
}

/// Bitwise majority of three copies.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == maj_spec(c, a, b)))]
fn maj(c: u8, a: u8, b: u8) -> u8 {
    (c & a) | (c & b) | (a & b)
}

/// Majority vote over `core` and the two masked shadows stored at the front of `sub`.
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires
        sub.len() >= 2 * core.len(), mask_a.len() == core.len(), mask_b.len() == core.len(),
        old(voted).len() == core.len(),
    ensures
        final(voted).len() == core.len(),
        forall|i: int| 0 <= i < core.len() ==> #[trigger] final(voted)[i]
            == maj_spec(core[i], sub[i] ^ mask_a[i], sub[core.len() + i] ^ mask_b[i]),
))]
pub(crate) fn tmr_vote(core: &[u8], sub: &[u8], mask_a: &[u8], mask_b: &[u8], voted: &mut [u8]) {
    let n = core.len();
    let mut i = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= n, n == core.len(), sub.len() >= 2 * n, mask_a.len() == n,
            mask_b.len() == n, voted.len() == n,
            forall|k: int| 0 <= k < i ==> #[trigger] voted[k]
                == maj_spec(core[k], sub[k] ^ mask_a[k], sub[n + k] ^ mask_b[k]),
        decreases n - i,
    ))]
    while i < n {
        voted[i] = maj(core[i], sub[i] ^ mask_a[i], sub[n + i] ^ mask_b[i]);
        i += 1;
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 0 < n < 64,
    ensures r == rotl64(x, n),
))]
fn rotl(x: u64, n: u32) -> u64 {
    (x << n) | (x >> (64 - n))
}

/// `b ^ rotl8(s, 3) ^ rotr8(h, 5)` (note `rotr8(h, 5) = rotl8(h, 3)`).
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == lane_byte_spec(b, s, h)))]
pub(crate) fn lane_byte(b: u8, s: u8, h: u8) -> u8 {
    let rs = (s << 3) | (s >> 5);
    let rh = (h << 3) | (h >> 5);
    b ^ rs ^ rh
}

/// `Pi_256`: triangular cross-lane bijection on four 64-bit words.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r@ == mix4_spec(u@)))]
pub(crate) fn mix4(u: [u64; 4]) -> [u64; 4] {
    let w0 = u[0] ^ rotl(u[1], 17);
    let w1 = u[1] ^ rotl(u[2], 29);
    let w2 = u[2] ^ rotl(u[3], 41);
    let w3 = u[3] ^ rotl(w0, 13);
    let out = [w0 ^ rotl(w3, 57), w1, w2, w3];
    #[cfg(verus_keep_ghost)]
    proof! { assert(out@ =~= mix4_spec(u@)); }
    out
}

/// `Pi_512`: chained cross-lane bijection on eight 64-bit words.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r@ == mix8_spec(u@)))]
pub(crate) fn mix8(u: [u64; 8]) -> [u64; 8] {
    let mut w = u;
    let mut p = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant p <= 7, w@ == chain8(u@, p as nat), w@.len() == 8,
        decreases 7 - p,
    ))]
    while p < 7 {
        let next = w[p + 1] ^ rotl(w[p], 19);
        w[p + 1] = next;
        p += 1;
        #[cfg(verus_keep_ghost)]
        proof! { assert(w@ =~= chain8(u@, p as nat)); }
    }
    let first = w[0] ^ rotl(w[7], 53);
    w[0] = first;
    #[cfg(verus_keep_ghost)]
    proof! { assert(w@ =~= mix8_spec(u@)); }
    w
}
