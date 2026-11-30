// Ghost definitions and lemmas for `crates/cubehash-core/src/kernel.rs`.
// Compiled only by Verus (`cfg(verus_keep_ghost)`).
use vstd::arithmetic::div_mod::*;
use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------- modular arithmetic

pub open spec fn affine_spec(a: int, x: int, b: int, d: int) -> int {
    (a * x + b) % d
}

pub open spec fn unaffine_spec(a_inv: int, y: int, b: int, d: int) -> int {
    (a_inv * ((y + d - b) % d)) % d
}

pub open spec fn gcd_spec(a: nat, b: nat) -> nat
    decreases b,
{
    if b == 0 { a } else { gcd_spec(b, a % b) }
}

pub proof fn lemma_gcd_one(m: nat)
    requires m >= 2,
    ensures gcd_spec(1, m) == 1,
{
    reveal_with_fuel(gcd_spec, 4);
    lemma_small_mod(1, m);
    assert(gcd_spec(m, 1) == gcd_spec(1, m % 1));
    assert(m % 1 == 0);
}

/// `x` and `y` differ by a multiple of `m`.
pub open spec fn cong(x: int, y: int, m: int) -> bool {
    exists|k: int| x == y + #[trigger] (k * m)
}

pub proof fn cong_intro(x: int, y: int, k: int, m: int)
    requires x == y + k * m,
    ensures cong(x, y, m),
{
}

pub proof fn cong_mod(x: int, m: int)
    requires m > 0,
    ensures cong(x % m, x, m), 0 <= x % m < m,
{
    lemma_fundamental_div_mod(x, m);
    lemma_mod_bound(x, m);
    let q = x / m;
    assert(x % m == x + (-q) * m) by (nonlinear_arith) requires x == m * q + x % m;
    cong_intro(x % m, x, -q, m);
}

pub proof fn cong_eq(x: int, y: int, m: int)
    requires m > 0, cong(x, y, m), 0 <= x < m, 0 <= y < m,
    ensures x == y,
{
    let k = choose|k: int| x == y + #[trigger] (k * m);
    assert(k == 0) by (nonlinear_arith)
        requires x == y + k * m, 0 <= x < m, 0 <= y < m, m > 0;
    assert(k * m == 0) by (nonlinear_arith) requires k == 0;
}

/// One extended-Euclid step keeps the Bezout congruence.
pub proof fn euclid_step(t: int, nt: int, r: int, nr: int, q: int, t2: int, a: int, m: int)
    requires
        m > 0,
        nr > 0,
        q == r / nr,
        cong(t * a, r, m),
        cong(nt * a, nr, m),
        cong(t2, t - q * nt, m),
    ensures
        cong(t2 * a, r % nr, m),
{
    let k1 = choose|k: int| t * a == r + #[trigger] (k * m);
    let k2 = choose|k: int| nt * a == nr + #[trigger] (k * m);
    let k3 = choose|k: int| t2 == t - q * nt + #[trigger] (k * m);
    lemma_fundamental_div_mod(r, nr);
    let k = k1 - q * k2 + k3 * a;
    assert(t2 * a == r % nr + k * m) by {
        assert(t2 * a == t * a - q * (nt * a) + (k3 * a) * m) by (nonlinear_arith)
            requires t2 == t - q * nt + k3 * m;
        assert(q * (nt * a) == q * nr + (q * k2) * m) by (nonlinear_arith)
            requires nt * a == nr + k2 * m;
        assert(k * m == k1 * m - (q * k2) * m + (k3 * a) * m) by (nonlinear_arith)
            requires k == k1 - q * k2 + k3 * a;
        assert(r == nr * q + r % nr);
        assert(q * nr == nr * q) by (nonlinear_arith);
    }
    cong_intro(t2 * a, r % nr, k, m);
}

/// The affine layer and its inverse cancel, given `a * a_inv = 1 (mod d)`.
pub proof fn lemma_unaffine_affine(a: int, a_inv: int, x: int, b: int, d: int)
    requires d > 0, 0 <= x < d, 0 <= b < d, cong(a_inv * a, 1, d),
    ensures unaffine_spec(a_inv, affine_spec(a, x, b, d), b, d) == x,
{
    let y = affine_spec(a, x, b, d);
    let s = (y + d - b) % d;
    cong_mod(a * x + b, d);
    cong_mod(y + d - b, d);
    cong_mod(a_inv * s, d);
    let k0 = choose|k: int| a_inv * a == 1 + #[trigger] (k * d);
    let k1 = choose|k: int| y == a * x + b + #[trigger] (k * d);
    let k2 = choose|k: int| s == y + d - b + #[trigger] (k * d);
    let k3 = choose|k: int| (a_inv * s) % d == a_inv * s + #[trigger] (k * d);
    let k4 = k1 + k2 + 1;
    assert(s == a * x + k4 * d) by (nonlinear_arith)
        requires y == a * x + b + k1 * d, s == y + d - b + k2 * d, k4 == k1 + k2 + 1;
    assert(a_inv * s == (a_inv * a) * x + (a_inv * k4) * d) by (nonlinear_arith)
        requires s == a * x + k4 * d;
    assert((a_inv * a) * x == x + (k0 * x) * d) by (nonlinear_arith)
        requires a_inv * a == 1 + k0 * d;
    let k = k0 * x + a_inv * k4 + k3;
    assert(k * d == (k0 * x) * d + (a_inv * k4) * d + k3 * d) by (nonlinear_arith)
        requires k == k0 * x + a_inv * k4 + k3;
    cong_intro((a_inv * s) % d, x, k, d);
    cong_eq((a_inv * s) % d, x, d);
}

pub proof fn lemma_affine_unaffine(a: int, a_inv: int, y: int, b: int, d: int)
    requires d > 0, 0 <= y < d, 0 <= b < d, cong(a_inv * a, 1, d),
    ensures affine_spec(a, unaffine_spec(a_inv, y, b, d), b, d) == y,
{
    let s = (y + d - b) % d;
    let x = (a_inv * s) % d;
    cong_mod(y + d - b, d);
    cong_mod(a_inv * s, d);
    cong_mod(a * x + b, d);
    let k0 = choose|k: int| a_inv * a == 1 + #[trigger] (k * d);
    let k1 = choose|k: int| s == y + d - b + #[trigger] (k * d);
    let k2 = choose|k: int| x == a_inv * s + #[trigger] (k * d);
    let k3 = choose|k: int| (a * x + b) % d == a * x + b + #[trigger] (k * d);
    assert(a * x == (a_inv * a) * s + (a * k2) * d) by (nonlinear_arith)
        requires x == a_inv * s + k2 * d;
    assert((a_inv * a) * s == s + (k0 * s) * d) by (nonlinear_arith)
        requires a_inv * a == 1 + k0 * d;
    let k = k0 * s + a * k2 + k1 + 1 + k3;
    assert(k * d == (k0 * s) * d + (a * k2) * d + k1 * d + d + k3 * d) by (nonlinear_arith)
        requires k == k0 * s + a * k2 + k1 + 1 + k3;
    cong_intro((a * x + b) % d, y, k, d);
    cong_eq((a * x + b) % d, y, d);
}

pub proof fn lemma_sub_add(u: int, m: int, d: int)
    requires 0 <= u < d, 0 <= m < d,
    ensures
        ((u + m) % d + d - m) % d == u,
        ((u + d - m) % d + m) % d == u,
{
    cong_mod(u + m, d);
    cong_mod((u + m) % d + d - m, d);
    let k1 = choose|k: int| (u + m) % d == u + m + #[trigger] (k * d);
    let k2 = choose|k: int| ((u + m) % d + d - m) % d == (u + m) % d + d - m + #[trigger] (k * d);
    assert((k1 + k2 + 1) * d == k1 * d + k2 * d + d) by (nonlinear_arith);
    cong_intro(((u + m) % d + d - m) % d, u, k1 + k2 + 1, d);
    cong_eq(((u + m) % d + d - m) % d, u, d);
    cong_mod(u + d - m, d);
    cong_mod((u + d - m) % d + m, d);
    let j1 = choose|k: int| (u + d - m) % d == u + d - m + #[trigger] (k * d);
    let j2 = choose|k: int| ((u + d - m) % d + m) % d == (u + d - m) % d + m + #[trigger] (k * d);
    assert((j1 + j2 + 1) * d == j1 * d + j2 * d + d) by (nonlinear_arith);
    cong_intro(((u + d - m) % d + m) % d, u, j1 + j2 + 1, d);
    cong_eq(((u + d - m) % d + m) % d, u, d);
}

// ---------------------------------------------------------------- whole 3D hop

pub struct HopParams {
    pub ax: int, pub ay: int, pub az: int,
    pub ix: int, pub iy: int, pub iz: int,
    pub bx: int, pub by: int, pub bz: int,
    pub d: int,
    /// `mix(tag, u, v)`: the HMAC-based cross-axis mixer, an arbitrary function into `[0, d)`.
    pub mix: spec_fn(int, int, int) -> int,
}

pub open spec fn params_ok(p: HopParams) -> bool {
    &&& p.d > 0
    &&& cong(p.ix * p.ax, 1, p.d) && cong(p.iy * p.ay, 1, p.d) && cong(p.iz * p.az, 1, p.d)
    &&& 0 <= p.bx < p.d && 0 <= p.by < p.d && 0 <= p.bz < p.d
    &&& forall|t: int, u: int, v: int| 0 <= #[trigger] (p.mix)(t, u, v) < p.d
}

pub open spec fn in_cube(c: (int, int, int), d: int) -> bool {
    0 <= c.0 < d && 0 <= c.1 < d && 0 <= c.2 < d
}

pub open spec fn hop_spec(p: HopParams, c: (int, int, int)) -> (int, int, int) {
    let x1 = affine_spec(p.ax, c.0, p.bx, p.d);
    let y1 = affine_spec(p.ay, c.1, p.by, p.d);
    let z1 = affine_spec(p.az, c.2, p.bz, p.d);
    let x2 = (x1 + (p.mix)(1, y1, z1)) % p.d;
    let y2 = (y1 + (p.mix)(2, x2, z1)) % p.d;
    let z2 = (z1 + (p.mix)(3, x2, y2)) % p.d;
    (x2, y2, z2)
}

pub open spec fn unhop_spec(p: HopParams, h: (int, int, int)) -> (int, int, int) {
    let z1 = (h.2 + p.d - (p.mix)(3, h.0, h.1)) % p.d;
    let y1 = (h.1 + p.d - (p.mix)(2, h.0, z1)) % p.d;
    let x1 = (h.0 + p.d - (p.mix)(1, y1, z1)) % p.d;
    (unaffine_spec(p.ix, x1, p.bx, p.d),
     unaffine_spec(p.iy, y1, p.by, p.d),
     unaffine_spec(p.iz, z1, p.bz, p.d))
}

/// Spiral theorem, both directions: `hop` is a bijection of `[0,d)^3` with inverse `unhop`.
pub proof fn theorem_hop_bijective(p: HopParams, c: (int, int, int))
    requires params_ok(p), in_cube(c, p.d),
    ensures
        in_cube(hop_spec(p, c), p.d),
        in_cube(unhop_spec(p, c), p.d),
        unhop_spec(p, hop_spec(p, c)) == c,
        hop_spec(p, unhop_spec(p, c)) == c,
{
    let d = p.d;
    let x1 = affine_spec(p.ax, c.0, p.bx, d);
    let y1 = affine_spec(p.ay, c.1, p.by, d);
    let z1 = affine_spec(p.az, c.2, p.bz, d);
    lemma_mod_bound(p.ax * c.0 + p.bx, d);
    lemma_mod_bound(p.ay * c.1 + p.by, d);
    lemma_mod_bound(p.az * c.2 + p.bz, d);
    let x2 = (x1 + (p.mix)(1, y1, z1)) % d;
    let y2 = (y1 + (p.mix)(2, x2, z1)) % d;
    let z2 = (z1 + (p.mix)(3, x2, y2)) % d;
    lemma_mod_bound(x1 + (p.mix)(1, y1, z1), d);
    lemma_mod_bound(y1 + (p.mix)(2, x2, z1), d);
    lemma_mod_bound(z1 + (p.mix)(3, x2, y2), d);
    lemma_sub_add(x1, (p.mix)(1, y1, z1), d);
    lemma_sub_add(y1, (p.mix)(2, x2, z1), d);
    lemma_sub_add(z1, (p.mix)(3, x2, y2), d);
    lemma_unaffine_affine(p.ax, p.ix, c.0, p.bx, d);
    lemma_unaffine_affine(p.ay, p.iy, c.1, p.by, d);
    lemma_unaffine_affine(p.az, p.iz, c.2, p.bz, d);

    let w1 = (c.2 + d - (p.mix)(3, c.0, c.1)) % d;
    let v1 = (c.1 + d - (p.mix)(2, c.0, w1)) % d;
    let u1 = (c.0 + d - (p.mix)(1, v1, w1)) % d;
    lemma_mod_bound(c.2 + d - (p.mix)(3, c.0, c.1), d);
    lemma_mod_bound(c.1 + d - (p.mix)(2, c.0, w1), d);
    lemma_mod_bound(c.0 + d - (p.mix)(1, v1, w1), d);
    lemma_sub_add(c.2, (p.mix)(3, c.0, c.1), d);
    lemma_sub_add(c.1, (p.mix)(2, c.0, w1), d);
    lemma_sub_add(c.0, (p.mix)(1, v1, w1), d);
    lemma_affine_unaffine(p.ax, p.ix, u1, p.bx, d);
    lemma_affine_unaffine(p.ay, p.iy, v1, p.by, d);
    lemma_affine_unaffine(p.az, p.iz, w1, p.bz, d);
    lemma_mod_bound(p.ix * ((u1 + d - p.bx) % d), d);
    lemma_mod_bound(p.iy * ((v1 + d - p.by) % d), d);
    lemma_mod_bound(p.iz * ((w1 + d - p.bz) % d), d);
}

// ---------------------------------------------------------------- nibble permutation

pub open spec fn is_perm(p: Seq<usize>, n: int) -> bool {
    &&& p.len() == n
    &&& forall|i: int| 0 <= i < n ==> (#[trigger] p[i]) < n
    &&& forall|i: int, j: int| 0 <= i < n && 0 <= j < n && i != j ==> p[i] != p[j]
}

pub open spec fn nib(b: u8, high: bool) -> u8 {
    if high { b >> 4u8 } else { b & 0x0Fu8 }
}

/// Nibble `i` of a byte string (even index = high nibble).
pub open spec fn nib_at(s: Seq<u8>, i: int) -> u8 {
    nib(s[i / 2], i % 2 == 0)
}

pub proof fn lemma_byte_from_nibbles(x: u8, y: u8)
    requires x >> 4u8 == y >> 4u8, x & 0x0Fu8 == y & 0x0Fu8,
    ensures x == y,
{
    assert(x >> 4u8 == y >> 4u8 && x & 0x0Fu8 == y & 0x0Fu8 ==> x == y) by (bit_vector);
}

/// Byte strings with equal nibbles are equal.
pub proof fn lemma_seq_from_nibbles(s: Seq<u8>, t: Seq<u8>)
    requires
        s.len() == t.len(),
        forall|i: int| 0 <= i < 2 * s.len() ==> nib_at(s, i) == nib_at(t, i),
    ensures s == t,
{
    assert forall|k: int| 0 <= k < s.len() implies s[k] == t[k] by {
        assert(nib_at(s, 2 * k) == nib_at(t, 2 * k));
        assert(nib_at(s, 2 * k + 1) == nib_at(t, 2 * k + 1));
        assert((2 * k) / 2 == k && (2 * k) % 2 == 0);
        assert((2 * k + 1) / 2 == k && (2 * k + 1) % 2 == 1);
        lemma_byte_from_nibbles(s[k], t[k]);
    }
    assert(s =~= t);
}

/// `gather(scatter(s)) == s` for the two nibble loops in `kernel.rs`.
pub proof fn theorem_nibble_roundtrip(s: Seq<u8>, m: Seq<u8>, t: Seq<u8>, p: Seq<usize>)
    requires
        s.len() == m.len(), m.len() == t.len(),
        is_perm(p, 2 * s.len() as int),
        forall|i: int| 0 <= i < 2 * s.len() ==> nib_at(m, #[trigger] p[i] as int) == nib_at(s, i),
        forall|i: int| 0 <= i < 2 * s.len() ==> nib_at(t, i) == nib_at(m, #[trigger] p[i] as int),
    ensures t == s,
{
    assert forall|i: int| 0 <= i < 2 * s.len() implies nib_at(s, i) == nib_at(t, i) by {
        assert(nib_at(m, p[i] as int) == nib_at(s, i));
    }
    lemma_seq_from_nibbles(s, t);
}

// ---------------------------------------------------------------- TMR

pub open spec fn maj_spec(c: u8, a: u8, b: u8) -> u8 {
    (c & a) | (c & b) | (a & b)
}

/// If no bit position is hit in two copies, the vote returns the original byte.
pub proof fn theorem_tmr_corrects(x: u8, ec: u8, ea: u8, eb: u8)
    requires ec & ea == 0, ec & eb == 0, ea & eb == 0,
    ensures maj_spec(x ^ ec, x ^ ea, x ^ eb) == x,
{
    assert(ec & ea == 0 && ec & eb == 0 && ea & eb == 0 ==>
        (((x ^ ec) & (x ^ ea)) | ((x ^ ec) & (x ^ eb)) | ((x ^ ea) & (x ^ eb))) == x) by (bit_vector);
}

/// Exactness: the vote errs precisely on the bits hit at least twice.
pub proof fn theorem_tmr_exact(x: u8, ec: u8, ea: u8, eb: u8)
    ensures maj_spec(x ^ ec, x ^ ea, x ^ eb) == x ^ maj_spec(ec, ea, eb),
{
    assert((((x ^ ec) & (x ^ ea)) | ((x ^ ec) & (x ^ eb)) | ((x ^ ea) & (x ^ eb)))
        == x ^ ((ec & ea) | (ec & eb) | (ea & eb))) by (bit_vector);
}

// ---------------------------------------------------------------- HybridTriMix lanes

pub open spec fn rotl64(x: u64, n: u32) -> u64 {
    (x << n) | (x >> ((64 - n) as u32))
}

pub open spec fn lane_byte_spec(b: u8, s: u8, h: u8) -> u8 {
    b ^ ((s << 3u8) | (s >> 5u8)) ^ ((h << 3u8) | (h >> 5u8))
}

/// With the other two legs fixed, each leg reaches the output through a bijection.
pub proof fn theorem_lane_byte_injective(b: u8, b2: u8, s: u8, s2: u8, h: u8, h2: u8)
    ensures
        lane_byte_spec(b, s, h) == lane_byte_spec(b2, s, h) ==> b == b2,
        lane_byte_spec(b, s, h) == lane_byte_spec(b, s2, h) ==> s == s2,
        lane_byte_spec(b, s, h) == lane_byte_spec(b, s, h2) ==> h == h2,
{
    assert((b ^ ((s << 3u8) | (s >> 5u8)) ^ ((h << 3u8) | (h >> 5u8)))
        == (b2 ^ ((s << 3u8) | (s >> 5u8)) ^ ((h << 3u8) | (h >> 5u8))) ==> b == b2) by (bit_vector);
    assert((b ^ ((s << 3u8) | (s >> 5u8)) ^ ((h << 3u8) | (h >> 5u8)))
        == (b ^ ((s2 << 3u8) | (s2 >> 5u8)) ^ ((h << 3u8) | (h >> 5u8))) ==> s == s2) by (bit_vector);
    assert((b ^ ((s << 3u8) | (s >> 5u8)) ^ ((h << 3u8) | (h >> 5u8)))
        == (b ^ ((s << 3u8) | (s >> 5u8)) ^ ((h2 << 3u8) | (h2 >> 5u8))) ==> h == h2) by (bit_vector);
}

pub open spec fn mix4_spec(u: Seq<u64>) -> Seq<u64> {
    let w0 = u[0] ^ rotl64(u[1], 17);
    let w1 = u[1] ^ rotl64(u[2], 29);
    let w2 = u[2] ^ rotl64(u[3], 41);
    let w3 = u[3] ^ rotl64(w0, 13);
    seq![w0 ^ rotl64(w3, 57), w1, w2, w3]
}

pub proof fn lemma_xor_cancel(a: u64, b: u64, k: u64)
    requires a ^ k == b ^ k,
    ensures a == b,
{
    assert(a ^ k == b ^ k ==> a == b) by (bit_vector);
}

/// `Pi_256` is injective, hence (finite domain) a bijection.
pub proof fn theorem_mix4_injective(u: Seq<u64>, v: Seq<u64>)
    requires u.len() == 4, v.len() == 4, mix4_spec(u) == mix4_spec(v),
    ensures u == v,
{
    let (m, n) = (mix4_spec(u), mix4_spec(v));
    assert(m[0] == n[0] && m[1] == n[1] && m[2] == n[2] && m[3] == n[3]);
    let uw0 = u[0] ^ rotl64(u[1], 17);
    let vw0 = v[0] ^ rotl64(v[1], 17);
    lemma_xor_cancel(uw0, vw0, rotl64(m[3], 57));
    lemma_xor_cancel(u[3], v[3], rotl64(uw0, 13));
    lemma_xor_cancel(u[2], v[2], rotl64(u[3], 41));
    lemma_xor_cancel(u[1], v[1], rotl64(u[2], 29));
    lemma_xor_cancel(u[0], v[0], rotl64(u[1], 17));
    assert(u =~= v);
}

/// State after `k` steps of the forward chain in `mix8`.
pub open spec fn chain8(u: Seq<u64>, k: nat) -> Seq<u64>
    decreases k,
{
    if k == 0 { u } else {
        let p = chain8(u, (k - 1) as nat);
        p.update(k as int, p[k as int] ^ rotl64(p[k - 1], 19))
    }
}

pub open spec fn mix8_spec(u: Seq<u64>) -> Seq<u64> {
    let w = chain8(u, 7);
    w.update(0, w[0] ^ rotl64(w[7], 53))
}

pub proof fn lemma_chain8_len(u: Seq<u64>, k: nat)
    requires u.len() == 8, k <= 7,
    ensures chain8(u, k).len() == 8,
    decreases k,
{
    if k > 0 { lemma_chain8_len(u, (k - 1) as nat); }
}

pub proof fn lemma_chain8_injective(u: Seq<u64>, v: Seq<u64>, k: nat)
    requires u.len() == 8, v.len() == 8, k <= 7, chain8(u, k) == chain8(v, k),
    ensures u == v,
    decreases k,
{
    if k > 0 {
        let j = (k - 1) as nat;
        lemma_chain8_len(u, j);
        lemma_chain8_len(v, j);
        let (p, q) = (chain8(u, j), chain8(v, j));
        let (pp, qq) = (chain8(u, k), chain8(v, k));
        assert forall|i: int| 0 <= i < 8 && i != k implies p[i] == q[i] by {
            assert(pp[i] == p[i] && qq[i] == q[i]);
        }
        assert(pp[k as int] == qq[k as int]);
        lemma_xor_cancel(p[k as int], q[k as int], rotl64(p[k - 1], 19));
        assert(p =~= q);
        lemma_chain8_injective(u, v, j);
    }
}

/// `Pi_512` is injective, hence a bijection.
pub proof fn theorem_mix8_injective(u: Seq<u64>, v: Seq<u64>)
    requires u.len() == 8, v.len() == 8, mix8_spec(u) == mix8_spec(v),
    ensures u == v,
{
    lemma_chain8_len(u, 7);
    lemma_chain8_len(v, 7);
    let (w, x) = (chain8(u, 7), chain8(v, 7));
    let (m, n) = (mix8_spec(u), mix8_spec(v));
    assert forall|i: int| 1 <= i < 8 implies w[i] == x[i] by {
        assert(m[i] == w[i] && n[i] == x[i]);
    }
    assert(m[0] == n[0]);
    lemma_xor_cancel(w[0], x[0], rotl64(w[7], 53));
    assert(w =~= x);
    lemma_chain8_injective(u, v, 7);
}

} // verus!
