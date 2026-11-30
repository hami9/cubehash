/-!
# VoxelCube: TMR healing under an explicit fault model (`voxel.rs`)

A bit string is `Nat → Bool`. Copies: the core `c`, shadow `a ⊕ maskA`, shadow `b ⊕ maskB`.
**Fault model:** arbitrary error vectors `ec ea eb`; a position is *healthy* when at most one of
the three copies is hit there. The hot-spare tag has its own error vector.
-/
namespace CubeHash.Voxel

abbrev Bits := Nat → Bool

def maj (c a b : Bool) : Bool := (c && a) || (c && b) || (a && b)

structure Cube where
  core : Bits
  shadowA : Bits
  shadowB : Bits
  tag : Bits

structure Keys where
  maskA : Bits
  maskB : Bits
  /-- Hot-spare MAC; an arbitrary function here. -/
  mac : Bits → Bits

def encode (k : Keys) (x : Bits) : Cube :=
  ⟨x, fun i => x i ^^ k.maskA i, fun i => x i ^^ k.maskB i, k.mac x⟩

structure Fault where
  ec : Bits
  ea : Bits
  eb : Bits
  et : Bits

def corrupt (f : Fault) (q : Cube) : Cube :=
  ⟨fun i => q.core i ^^ f.ec i, fun i => q.shadowA i ^^ f.ea i, fun i => q.shadowB i ^^ f.eb i,
   fun i => q.tag i ^^ f.et i⟩

/-- At most one copy hit at bit `i`. -/
def healthyAt (f : Fault) (i : Nat) : Prop :=
  (f.ec i && f.ea i) = false ∧ (f.ec i && f.eb i) = false ∧ (f.ea i && f.eb i) = false

def vote (k : Keys) (q : Cube) : Bits := fun i =>
  maj (q.core i) (q.shadowA i ^^ k.maskA i) (q.shadowB i ^^ k.maskB i)

def dist (n : Nat) (s t : Bits) : Nat := ((List.range n).filter fun i => s i ^^ t i).length

/-- The cube written back after an accepted vote. -/
def rewrite (k : Keys) (q : Cube) (v : Bits) : Cube :=
  ⟨v, fun i => v i ^^ k.maskA i, fun i => v i ^^ k.maskB i, q.tag⟩

/-- `heal_bitwise`: `none` is `UnrecoverableCorruption`. The tag is 64 bits, tolerance 2. -/
def heal (k : Keys) (q : Cube) : Option Cube :=
  if dist 64 (k.mac (vote k q)) q.tag > 2 then none else some (rewrite k q (vote k q))

/-- The stored cube after a heal attempt; on failure it is left untouched. -/
def stored (k : Keys) (q : Cube) : Cube := (heal k q).getD q

/-- Exact error of the vote: it is wrong precisely where two or more copies were hit. -/
theorem vote_exact (k : Keys) (x : Bits) (f : Fault) (i : Nat) :
    vote k (corrupt f (encode k x)) i = (x i ^^ maj (f.ec i) (f.ea i) (f.eb i)) := by
  simp only [vote, corrupt, encode, maj]
  cases x i <;> cases f.ec i <;> cases f.ea i <;> cases f.eb i <;> cases k.maskA i <;>
    cases k.maskB i <;> rfl

theorem vote_correct_iff (k : Keys) (x : Bits) (f : Fault) (i : Nat) :
    vote k (corrupt f (encode k x)) i = x i ↔ healthyAt f i := by
  rw [vote_exact]; unfold healthyAt maj
  cases x i <;> cases f.ec i <;> cases f.ea i <;> cases f.eb i <;> decide

private theorem dist_self_xor (t e : Bits) (n : Nat) :
    dist n t (fun i => t i ^^ e i) = ((List.range n).filter e).length := by
  unfold dist; congr 1; apply List.filter_congr; intro i _
  show (t i ^^ (t i ^^ e i)) = e i
  cases t i <;> cases e i <;> rfl

private theorem vote_eq (k : Keys) (x : Bits) (f : Fault) (hh : ∀ i, healthyAt f i) :
    vote k (corrupt f (encode k x)) = x := funext fun i => (vote_correct_iff k x f i).2 (hh i)

private theorem tag_eq (k : Keys) (x : Bits) (f : Fault) :
    (corrupt f (encode k x)).tag = fun i => k.mac x i ^^ f.et i := rfl

/-- **TMR recovery.** Every bit healthy and at most 2 of the 64 tag bits hit ⇒ the core *and* both
shadows are restored exactly (up to `8L` simultaneous flips, one per position). -/
theorem heal_recovers (k : Keys) (x : Bits) (f : Fault) (hh : ∀ i, healthyAt f i)
    (ht : ((List.range 64).filter f.et).length ≤ 2) :
    ∃ q, heal k (corrupt f (encode k x)) = some q ∧ q.core = x ∧
      q.shadowA = (encode k x).shadowA ∧ q.shadowB = (encode k x).shadowB := by
  have hd : ¬ dist 64 (k.mac x) (corrupt f (encode k x)).tag > 2 := by
    rw [tag_eq, dist_self_xor]; omega
  exact ⟨rewrite k (corrupt f (encode k x)) x, by simp [heal, vote_eq k x f hh, hd], rfl, rfl, rfl⟩

/-- The fault model is tight: two hits on one bit always give the wrong bit. -/
theorem two_hits_break (k : Keys) (x : Bits) (f : Fault) (i : Nat) (h : ¬ healthyAt f i) :
    vote k (corrupt f (encode k x)) i ≠ x i := fun e => h ((vote_correct_iff k x f i).1 e)

/-- A wrong vote is accepted only if its tag is within 2 bits of the (noisy) stored tag; with a
PRF tag this has probability `2081 / 2^64`. -/
theorem accept_implies_near_tag (k : Keys) (x : Bits) (f : Fault) (q : Cube)
    (he : heal k (corrupt f (encode k x)) = some q) :
    dist 64 (k.mac q.core) (fun i => k.mac x i ^^ f.et i) ≤ 2 := by
  unfold heal at he
  split at he
  · cases he
  · cases he
    rename_i hd
    rw [tag_eq] at hd
    exact Nat.le_of_not_gt hd

theorem near_ball_size : 1 + 64 + 64 * 63 / 2 = 2081 := by decide

/-- Too much tag noise rejects even a perfect core (availability limit, not a safety limit). -/
theorem tag_noise_rejects (k : Keys) (x : Bits) (f : Fault) (hh : ∀ i, healthyAt f i)
    (ht : 2 < ((List.range 64).filter f.et).length) :
    heal k (corrupt f (encode k x)) = none := by
  have hd : dist 64 (k.mac x) (corrupt f (encode k x)).tag > 2 := by
    rw [tag_eq, dist_self_xor]; omega
  simp [heal, vote_eq k x f hh, hd]

/-- A failed heal does not modify the cube (fixed in this change). -/
theorem failed_heal_frame (k : Keys) (q : Cube) (h : heal k q = none) : stored k q = q := by
  simp [stored, h]

/-- Healing is idempotent on a healed cube. -/
theorem heal_idempotent (k : Keys) (q q' : Cube) (h : heal k q = some q') : heal k q' = some q' := by
  unfold heal at h
  split at h
  · cases h
  · rename_i hd
    cases h
    have hv : vote k (rewrite k q (vote k q)) = vote k q := by
      funext i
      show maj _ _ _ = _
      simp only [rewrite]
      cases vote k q i <;> cases k.maskA i <;> cases k.maskB i <;> rfl
    have ht : (rewrite k q (vote k q)).tag = q.tag := rfl
    have he : heal k (rewrite k q (vote k q)) =
        some (rewrite k (rewrite k q (vote k q)) (vote k q)) := by
      unfold heal; rw [hv, ht]; simp [hd]
    exact he

/-! ## Why the 8-byte hot spare is now mandatory -/

/-- `heal` when the configuration leaves no room for the tag. -/
def healNoTag (k : Keys) (q : Cube) : Option Cube := some (rewrite k q (vote k q))

/-- Without the tag a two-copy fault is accepted silently. -/
theorem no_tag_silent_corruption : ∃ (k : Keys) (x : Bits) (f : Fault) (q : Cube),
    healNoTag k (corrupt f (encode k x)) = some q ∧ q.core 0 ≠ x 0 :=
  ⟨⟨fun _ => false, fun _ => false, id⟩, fun _ => false,
   ⟨fun i => i == 0, fun i => i == 0, fun _ => false, fun _ => false⟩, _, rfl, by decide⟩

end CubeHash.Voxel
