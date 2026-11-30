/-!
# HybridTriMix: algebra of the combiner (`hybrid.rs`, `kernel.rs`)

* `Π₂₅₆` (`mix4`) and `Π₅₁₂` (`mix8`) are bijections with explicit inverses;
* each leg reaches the output through a bijection when the other two are fixed;
* a bijection preserves the uniform distribution (counting form);
* the message framing is injective.

The computational (conditional) theorems are in `proofs/easycrypt/TriMix.ec`.
-/
namespace CubeHash.TriMix

abbrev W := BitVec 64

/-- `a ⊕ k ⊕ k = a`; the only algebra the inverses need. -/
@[simp] theorem xx {n} (a k : BitVec n) : a ^^^ k ^^^ k = a := by
  rw [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

theorem xor_right_cancel {n} {a b k : BitVec n} (h : a ^^^ k = b ^^^ k) : a = b := by
  have := congrArg (· ^^^ k) h; simpa using this

/-! ## The cross-lane permutations -/

def mix4 : W × W × W × W → W × W × W × W := fun (u0, u1, u2, u3) =>
  let w0 := u0 ^^^ u1.rotateLeft 17
  let w1 := u1 ^^^ u2.rotateLeft 29
  let w2 := u2 ^^^ u3.rotateLeft 41
  let w3 := u3 ^^^ w0.rotateLeft 13
  (w0 ^^^ w3.rotateLeft 57, w1, w2, w3)

def unmix4 : W × W × W × W → W × W × W × W := fun (m0, w1, w2, w3) =>
  let w0 := m0 ^^^ w3.rotateLeft 57
  let u3 := w3 ^^^ w0.rotateLeft 13
  let u2 := w2 ^^^ u3.rotateLeft 41
  let u1 := w1 ^^^ u2.rotateLeft 29
  (w0 ^^^ u1.rotateLeft 17, u1, u2, u3)

theorem unmix4_mix4 (u) : unmix4 (mix4 u) = u := by
  obtain ⟨u0, u1, u2, u3⟩ := u; simp only [mix4, unmix4, xx]
theorem mix4_unmix4 (m) : mix4 (unmix4 m) = m := by
  obtain ⟨u0, u1, u2, u3⟩ := m; simp only [mix4, unmix4, xx]

abbrev W8 := W × W × W × W × W × W × W × W

def mix8 : W8 → W8 := fun (u0, u1, u2, u3, u4, u5, u6, u7) =>
  let v1 := u1 ^^^ u0.rotateLeft 19
  let v2 := u2 ^^^ v1.rotateLeft 19
  let v3 := u3 ^^^ v2.rotateLeft 19
  let v4 := u4 ^^^ v3.rotateLeft 19
  let v5 := u5 ^^^ v4.rotateLeft 19
  let v6 := u6 ^^^ v5.rotateLeft 19
  let v7 := u7 ^^^ v6.rotateLeft 19
  (u0 ^^^ v7.rotateLeft 53, v1, v2, v3, v4, v5, v6, v7)

def unmix8 : W8 → W8 := fun (m0, v1, v2, v3, v4, v5, v6, v7) =>
  let u0 := m0 ^^^ v7.rotateLeft 53
  (u0, v1 ^^^ u0.rotateLeft 19, v2 ^^^ v1.rotateLeft 19, v3 ^^^ v2.rotateLeft 19,
   v4 ^^^ v3.rotateLeft 19, v5 ^^^ v4.rotateLeft 19, v6 ^^^ v5.rotateLeft 19,
   v7 ^^^ v6.rotateLeft 19)

theorem unmix8_mix8 (u) : unmix8 (mix8 u) = u := by
  obtain ⟨u0, u1, u2, u3, u4, u5, u6, u7⟩ := u; simp only [mix8, unmix8, xx]
theorem mix8_unmix8 (m) : mix8 (unmix8 m) = m := by
  obtain ⟨u0, u1, u2, u3, u4, u5, u6, u7⟩ := m; simp only [mix8, unmix8, xx]

/-! ## Leg injection (bytewise rotations, one `BitVec 8` per byte) -/

def rot (n : Nat) (x : BitVec 8) : BitVec 8 := x.rotateLeft n

set_option maxRecDepth 4000 in
theorem rot_inv : ∀ x : BitVec 8, rot 5 (rot 3 x) = x ∧ rot 3 (rot 5 x) = x := by decide
set_option maxRecDepth 4000 in
/-- `rotate_right(5)` in the doc comment is `rotl 3` on bytes. -/
theorem rotr5_eq_rotl3 : ∀ x : BitVec 8, x.rotateRight 5 = rot 3 x := by decide

def laneByte (b s h : BitVec 8) : BitVec 8 := b ^^^ rot 3 s ^^^ rot 3 h

def lane {n} (b s h : Fin n → BitVec 8) : Fin n → BitVec 8 := fun i => laneByte (b i) (s i) (h i)

theorem lane_blake_inv {n} (b s h : Fin n → BitVec 8) :
    (fun i => lane b s h i ^^^ rot 3 (h i) ^^^ rot 3 (s i)) = b := by
  funext i; simp [lane, laneByte]

theorem lane_sha3_inv {n} (b s h : Fin n → BitVec 8) :
    (fun i => rot 5 (lane b s h i ^^^ rot 3 (h i) ^^^ b i)) = s := by
  funext i
  simp only [lane, laneByte, xx]
  rw [BitVec.xor_comm (b i), xx]; exact (rot_inv _).1

theorem lane_hmac_inv {n} (b s h : Fin n → BitVec 8) :
    (fun i => rot 5 (lane b s h i ^^^ (b i ^^^ rot 3 (s i)))) = h := by
  funext i
  simp only [lane, laneByte]
  rw [BitVec.xor_comm (b i ^^^ rot 3 (s i)) (rot 3 (h i)), xx]; exact (rot_inv _).1

theorem lane_inj_blake {n} {s h : Fin n → BitVec 8} {b b'} (e : lane b s h = lane b' s h) :
    b = b' := by rw [← lane_blake_inv b s h, ← lane_blake_inv b' s h, e]
theorem lane_inj_sha3 {n} {b h : Fin n → BitVec 8} {s s'} (e : lane b s h = lane b s' h) :
    s = s' := by rw [← lane_sha3_inv b s h, ← lane_sha3_inv b s' h, e]
theorem lane_inj_hmac {n} {b s : Fin n → BitVec 8} {h h'} (e : lane b s h = lane b s h') :
    h = h' := by rw [← lane_hmac_inv b s h, ← lane_hmac_inv b s h', e]

/-! ## A bijection preserves uniformity (counting form) -/

/-- For a bijection `f` and a list `l` enumerating the type once, `l.map f` rearranges `l`. -/
theorem map_perm_of_bij {α} (f g : α → α) (hgf : ∀ x, g (f x) = x)
    (hfg : ∀ y, f (g y) = y) (l : List α) (hn : l.Nodup) (hall : ∀ x, x ∈ l) :
    (l.map f).Perm l := by
  have hn' : (l.map f).Nodup := by
    refine List.Pairwise.map f (fun a b hab e => hab ?_) hn
    rw [← hgf a, e, hgf b]
  refine (List.perm_ext_iff_of_nodup hn' hn).2 fun a => ⟨fun _ => hall a, fun _ => ?_⟩
  exact List.mem_map.2 ⟨g a, hall _, hfg a⟩

/-- Consequently any test `P` accepts `f x` for as many `x` as it accepts `x`. -/
theorem uniform_preserved {α} (f g : α → α) (hgf : ∀ x, g (f x) = x)
    (hfg : ∀ y, f (g y) = y) (l : List α) (hn : l.Nodup) (hall : ∀ x, x ∈ l) (P : α → Bool) :
    (l.map f).countP P = l.countP P :=
  (map_perm_of_bij f g hgf hfg l hn hall).countP_eq P

/-! ## Injective framing: `⟨|D|⟩₈ ‖ D ‖ M ‖ ⟨|M|⟩₈` -/

abbrev Bytes := List (BitVec 8)

/-- Any fixed-width injective length encoding; `u64::to_le_bytes` for lengths below `2^64`. -/
structure LenCode where
  enc : Nat → Bytes
  width : ∀ n, (enc n).length = 8
  inj : ∀ {a b}, a < 2^64 → b < 2^64 → enc a = enc b → a = b

def frame (c : LenCode) (D M : Bytes) : Bytes := c.enc D.length ++ (D ++ (M ++ c.enc M.length))

theorem frame_injective (c : LenCode) {D M D' M' : Bytes} (hD : D.length < 2^64)
    (hD' : D'.length < 2^64) (e : frame c D M = frame c D' M') : D = D' ∧ M = M' := by
  unfold frame at e
  obtain ⟨e1, e2⟩ := List.append_inj e (by rw [c.width, c.width])
  obtain ⟨e3, e4⟩ := List.append_inj e2 (c.inj hD hD' e1)
  exact ⟨e3, (List.append_inj' e4 (by rw [c.width, c.width])).1⟩

/-- Concrete `to_le_bytes`, showing `LenCode` is inhabited. -/
def le8 (n : Nat) : Bytes := (List.range 8).map fun i => BitVec.ofNat 8 (n / 256 ^ i)

def le8Code : LenCode where
  enc := le8
  width n := by simp [le8]
  inj {a b} ha hb h := by
    have key : ∀ i < 8, a / 256 ^ i % 256 = b / 256 ^ i % 256 := by
      intro i hi
      have h1 := congrArg (fun l => (l[i]?).map BitVec.toNat) h
      simpa [le8, hi] using h1
    have k0 := key 0 (by omega); have k1 := key 1 (by omega); have k2 := key 2 (by omega)
    have k3 := key 3 (by omega); have k4 := key 4 (by omega); have k5 := key 5 (by omega)
    have k6 := key 6 (by omega); have k7 := key 7 (by omega)
    simp only [Nat.reducePow, Nat.div_one] at *
    omega

/-- Without the domain length the same bytes frame two different inputs. -/
theorem naive_concat_not_injective : ∃ D M D' M' : Bytes, (D, M) ≠ (D', M') ∧ D ++ M = D' ++ M' :=
  ⟨[1#8, 2#8], [3#8], [1#8], [2#8, 3#8], by decide, by decide⟩

end CubeHash.TriMix
