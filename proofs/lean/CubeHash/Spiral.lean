/-!
# SpiralSpace: the coordinate hop is a bijection of `[0,d)^3`

Models `hop_coord_bijective` / `unhop_coord_bijective` in `crates/cubehash-core/src/spiral.rs`
on the kernel functions `affine`, `unaffine`, `add_mod`, `sub_mod`. The HMAC-based cross-axis
mixer is an *arbitrary* function, so nothing here depends on HMAC.
-/
namespace CubeHash.Spiral

/-- Coordinate `(x, y, z)` of the cube with side `d`. -/
abbrev Coord := Int × Int × Int

def InCube (d : Int) (c : Coord) : Prop :=
  (0 ≤ c.1 ∧ c.1 < d) ∧ (0 ≤ c.2.1 ∧ c.2.1 < d) ∧ (0 ≤ c.2.2 ∧ c.2.2 < d)

/-- What `derive_bijection_params` returns. -/
structure Params where
  d : Int
  ax : Int
  ay : Int
  az : Int
  ix : Int
  iy : Int
  iz : Int
  bx : Int
  by_ : Int
  bz : Int
  mix : Int → Int → Int → Int

/-- Guaranteed by `next_coprime` and `mod_inverse` (verified with Verus on the Rust source). -/
structure Params.Valid (p : Params) : Prop where
  d_pos : 0 < p.d
  hx : (p.ix * p.ax) % p.d = 1 % p.d
  hy : (p.iy * p.ay) % p.d = 1 % p.d
  hz : (p.iz * p.az) % p.d = 1 % p.d

def affine (a x b d : Int) : Int := (a * x + b) % d
def unaffine (i y b d : Int) : Int := (i * ((y - b) % d)) % d

theorem unaffine_affine {a i x b d : Int} (h : (i * a) % d = 1 % d) (h0 : 0 ≤ x) (hd : x < d) :
    unaffine i (affine a x b d) b d = x := by
  unfold unaffine affine
  rw [Int.emod_sub_emod, Int.add_sub_cancel, Int.mul_emod, Int.emod_emod, ← Int.mul_emod,
    ← Int.mul_assoc, Int.mul_emod, h, ← Int.mul_emod, Int.one_mul]
  exact Int.emod_eq_of_lt h0 hd

theorem affine_unaffine {a i y b d : Int} (h : (i * a) % d = 1 % d) (h0 : 0 ≤ y) (hd : y < d) :
    affine a (unaffine i y b d) b d = y := by
  unfold unaffine affine
  rw [Int.add_emod, Int.mul_emod a, Int.emod_emod, ← Int.mul_emod a, ← Int.mul_assoc,
    Int.mul_comm a i, Int.mul_emod, h, Int.emod_emod, ← Int.mul_emod, Int.one_mul,
    ← Int.add_emod, Int.sub_add_cancel]
  exact Int.emod_eq_of_lt h0 hd

theorem sub_add {u m d : Int} (h0 : 0 ≤ u) (hd : u < d) : ((u + m) % d - m) % d = u := by
  rw [Int.emod_sub_emod, Int.add_sub_cancel]; exact Int.emod_eq_of_lt h0 hd

theorem add_sub {u m d : Int} (h0 : 0 ≤ u) (hd : u < d) : ((u - m) % d + m) % d = u := by
  rw [Int.emod_add_emod, Int.sub_add_cancel]; exact Int.emod_eq_of_lt h0 hd

def hop (p : Params) (c : Coord) : Coord :=
  let x1 := affine p.ax c.1 p.bx p.d
  let y1 := affine p.ay c.2.1 p.by_ p.d
  let z1 := affine p.az c.2.2 p.bz p.d
  let x2 := (x1 + p.mix 1 y1 z1) % p.d
  let y2 := (y1 + p.mix 2 x2 z1) % p.d
  let z2 := (z1 + p.mix 3 x2 y2) % p.d
  (x2, y2, z2)

def unhop (p : Params) (h : Coord) : Coord :=
  let z1 := (h.2.2 - p.mix 3 h.1 h.2.1) % p.d
  let y1 := (h.2.1 - p.mix 2 h.1 z1) % p.d
  let x1 := (h.1 - p.mix 1 y1 z1) % p.d
  (unaffine p.ix x1 p.bx p.d, unaffine p.iy y1 p.by_ p.d, unaffine p.iz z1 p.bz p.d)

private theorem rng (a : Int) {d : Int} (h : 0 < d) : 0 ≤ a % d ∧ a % d < d :=
  ⟨Int.emod_nonneg a (by omega), Int.emod_lt_of_pos a h⟩

theorem hop_inCube {p : Params} (v : p.Valid) (c : Coord) : InCube p.d (hop p c) :=
  ⟨rng _ v.d_pos, rng _ v.d_pos, rng _ v.d_pos⟩

theorem unhop_inCube {p : Params} (v : p.Valid) (c : Coord) : InCube p.d (unhop p c) :=
  ⟨rng _ v.d_pos, rng _ v.d_pos, rng _ v.d_pos⟩

theorem unhop_hop {p : Params} (v : p.Valid) {c : Coord} (hc : InCube p.d c) :
    unhop p (hop p c) = c := by
  obtain ⟨x, y, z⟩ := c
  obtain ⟨⟨hx0, hxd⟩, ⟨hy0, hyd⟩, hz0, hzd⟩ := hc
  have r := fun a => rng a v.d_pos
  simp only [hop, unhop]
  simp only [sub_add (r _).1 (r _).2, affine]
  have e1 := unaffine_affine (b := p.bx) v.hx hx0 hxd
  have e2 := unaffine_affine (b := p.by_) v.hy hy0 hyd
  have e3 := unaffine_affine (b := p.bz) v.hz hz0 hzd
  simp only [affine] at e1 e2 e3
  simp only [e1, e2, e3]

theorem hop_unhop {p : Params} (v : p.Valid) {h : Coord} (hh : InCube p.d h) :
    hop p (unhop p h) = h := by
  obtain ⟨x, y, z⟩ := h
  obtain ⟨⟨hx0, hxd⟩, ⟨hy0, hyd⟩, hz0, hzd⟩ := hh
  have r := fun a => rng a v.d_pos
  simp only [hop, unhop]
  simp only [affine_unaffine v.hx (r _).1 (r _).2, affine_unaffine v.hy (r _).1 (r _).2,
    affine_unaffine v.hz (r _).1 (r _).2]
  simp only [add_sub hx0 hxd, add_sub hy0 hyd, add_sub hz0 hzd]

/-- **Spiral theorem.** `hop` maps the cube into itself, is injective and surjective, and
`unhop` is its two-sided inverse. -/
theorem hop_bijective {p : Params} (v : p.Valid) :
    (∀ c, InCube p.d c → InCube p.d (hop p c)) ∧
    (∀ c c', InCube p.d c → InCube p.d c' → hop p c = hop p c' → c = c') ∧
    (∀ h, InCube p.d h → ∃ c, InCube p.d c ∧ hop p c = h) := by
  refine ⟨fun c _ => hop_inCube v c, fun c c' hc hc' e => ?_, fun h hh =>
    ⟨unhop p h, unhop_inCube v h, hop_unhop v hh⟩⟩
  rw [← unhop_hop v hc, e, unhop_hop v hc']

/-! ## What is *not* a bijection: `slot ↦ spiral_arm_coord slot`

Each slot gets its own pseudorandom jitter before the hop, so two slots may share a coordinate. -/

/-- `base(slot) = (slot * k + jitter slot) % d`. -/
def arm (k d : Int) (jitter : Int → Int) (slot : Int) : Int := (slot * k + jitter slot) % d

theorem arm_not_injective : ∃ (k d : Int) (j : Int → Int) (s s' : Int),
    0 < d ∧ s ≠ s' ∧ arm k d j s = arm k d j s' :=
  ⟨3, 1000, fun s => if s = 0 then 3 else 0, 0, 1, by decide, by decide, by decide⟩

/-! ## Arithmetic width (the overflow fixed in this change) -/

/-- The largest intermediate in `affine` fits `u64` for *every* `u32` dimension. -/
theorem affine_fits_u64 {a x b d : Nat} (hd : d ≤ 2^32 - 1) (ha : a < d) (hx : x ≤ 2^32 - 1)
    (hb : b < d) : a * x + b < 2^64 := by
  have : a * x ≤ (2^32 - 2) * (2^32 - 1) := Nat.mul_le_mul (by omega) hx
  omega

/-- The old `i64` code overflowed for legal inputs. -/
theorem old_i64_overflow : ∃ a x d : Nat, d ≤ 2^32 - 1 ∧ a < d ∧ x < d ∧ 2^63 ≤ a * x :=
  ⟨4294967293, 4294967293, 4294967295, by decide⟩

end CubeHash.Spiral
