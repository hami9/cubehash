/-!
# decrypt_zero_oracle: no state change and no secret-dependent output on rejection (`mesh.rs`)

The function is modelled as a pure function of the session state, the packet and the caller's
inputs. Cryptography is abstract. This covers the *functional* behaviour only; timing is measured,
not proved (see `proofs/README.md`).
-/
namespace CubeHash.ZeroOracle

/-- Everything public on the wire. -/
structure Packet where
  fingerprint : List Nat
  core : List Nat
  sub : List Nat
  seq : Nat
  epoch : Nat
  rest : List Nat
  deriving DecidableEq

/-- Session state: `pub` is what the rejection path may depend on. -/
structure St (Secret : Type) where
  secret : Secret
  decoys : List Nat
  coreBytes : Nat
  tick : Nat
  seq : Nat
  epoch : Nat
  pending : Bool

inductive Outcome
  | authentic (plaintext : List Nat) (ack : List Nat)
  | honey (output : List Nat)
  deriving DecidableEq

variable {S : Type}

/-- The eleven checks folded into `authentic_mask` (`&=` on `0/1` bytes). -/
structure Checks (S : Type) where
  list : List (St S → Packet → Bool)

def mask (c : Checks S) (s : St S) (p : Packet) : Nat :=
  c.list.foldl (fun m f => m &&& (f s p).toNat) 1

theorem mask_eq (c : Checks S) (s : St S) (p : Packet) :
    mask c s p = (c.list.all fun f => f s p).toNat := by
  have gen : ∀ (l : List (St S → Packet → Bool)) (b : Bool),
      l.foldl (fun m f => m &&& (f s p).toNat) b.toNat = (b && l.all fun f => f s p).toNat := by
    intro l
    induction l with
    | nil => intro b; simp
    | cons f l ih =>
      intro b
      have hb : b.toNat &&& (f s p).toNat = (b && f s p).toNat := by
        cases b <;> cases f s p <;> rfl
      rw [List.foldl_cons, hb, ih, List.all_cons, Bool.and_assoc]
  have h := gen c.list true
  rw [Bool.true_and] at h
  exact h

/-- The mask is 1 exactly when *every* check passes. -/
theorem mask_one_iff (c : Checks S) (s : St S) (p : Packet) :
    mask c s p = 1 ↔ ∀ f ∈ c.list, f s p = true := by
  rw [mask_eq]
  cases h : c.list.all fun f => f s p
  · simp only [Bool.toNat_false]
    constructor
    · intro h'; cases h'
    · intro h'; rw [List.all_eq_true.2 h'] at h; cases h
  · simp only [Bool.toNat_true, true_iff]; exact List.all_eq_true.1 h

/-- `norm_256b`: the received core, padded or truncated to the configured size. -/
def norm (n : Nat) (w : List Nat) : List Nat := (w.take n) ++ List.replicate (n - (w.take n).length) 0

/-- What the decoy is derived from (after the fix): wire bytes as received. -/
def probe (n : Nat) (p : Packet) : List Nat := p.fingerprint ++ norm n p.core ++ [p.seq]

structure Impl (S : Type) where
  checks : Checks S
  /-- `build_transition`; `none` is its error case. -/
  transition : St S → Packet → Option (St S)
  open_ : St S → Packet → List Nat
  ack : St S → Packet → List Nat
  /-- `DteEngine::synthesize_honey_output(config, profile, probe, decoys)`. -/
  dte : Nat → List Nat → List Nat → List Nat

def decrypt (f : Impl S) (profile : Nat) (s : St S) (p : Packet) : Outcome × St S :=
  let honey := Outcome.honey (f.dte profile (probe s.coreBytes p) s.decoys)
  if mask f.checks s p = 1 then
    match f.transition s p with
    | some s' => (.authentic (f.open_ s p) (f.ack s p), s')
    | none => (honey, s)
  else (honey, s)

def rejected (o : Outcome) : Prop := ∃ h, o = .honey h

/-- **State invariance.** Whenever the outcome is a rejection, the whole session state (tick,
sequence, ratchet, cubes, …) is unchanged. -/
theorem reject_no_mutation (f : Impl S) (pr : Nat) (s : St S) (p : Packet)
    (h : rejected (decrypt f pr s p).1) : (decrypt f pr s p).2 = s := by
  obtain ⟨x, hx⟩ := h
  unfold decrypt at hx ⊢
  simp only at hx ⊢
  split
  · rename_i hm
    rw [ite_eq_left hm] at hx
    cases ht : f.transition s p with
    | none => rfl
    | some s' => rw [ht] at hx; cases hx
  · rfl

/-- **Soundness.** An authentic outcome implies every check passed. -/
theorem authentic_all_checks (f : Impl S) (pr : Nat) (s : St S) (p : Packet) {m a}
    (h : (decrypt f pr s p).1 = .authentic m a) : ∀ g ∈ f.checks.list, g s p = true := by
  apply (mask_one_iff f.checks s p).1
  unfold decrypt at h
  simp only at h
  split at h
  · assumption
  · cases h

/-- Any finite sequence of rejected probes is a no-op, so a later authentic packet is processed
exactly as if the probes had never happened (no desynchronisation). -/
theorem probes_then_authentic (f : Impl S) (pr : Nat) (s : St S) (l : List Packet)
    (h : ∀ p ∈ l, rejected (decrypt f pr s p).1) :
    l.foldl (fun t p => (decrypt f pr t p).2) s = s := by
  induction l with
  | nil => rfl
  | cons p l ih =>
    rw [List.foldl_cons, reject_no_mutation f pr s p (h p (by simp))]
    exact ih fun q hq => h q (List.mem_cons_of_mem _ hq)

/-- **Noninterference.** Two sessions with *different secrets* (keys, ratchet, cubes, plaintext)
but the same decoys and sizes return the *same* bytes for the same rejected packet. -/
theorem reject_noninterference (f : Impl S) (pr : Nat) (s t : St S) (p : Packet)
    (hd : s.decoys = t.decoys) (hc : s.coreBytes = t.coreBytes)
    (hs : rejected (decrypt f pr s p).1) (ht : rejected (decrypt f pr t p).1) :
    (decrypt f pr s p).1 = (decrypt f pr t p).1 := by
  have key : ∀ u : St S, rejected (decrypt f pr u p).1 →
      (decrypt f pr u p).1 = .honey (f.dte pr (probe u.coreBytes p) u.decoys) := by
    intro u hu
    obtain ⟨x, hx⟩ := hu
    unfold decrypt at hx ⊢
    simp only at hx ⊢
    split
    · rename_i hm
      rw [ite_eq_left hm] at hx
      cases htr : f.transition u p with
      | none => rfl
      | some s' => rw [htr] at hx; cases hx
    · rfl
  rw [key s hs, key t ht, hd, hc]

/-- The rejection reason is invisible: which check failed does not influence the output. -/
theorem reject_reason_hidden (f g : Impl S) (pr : Nat) (s : St S) (p : Packet)
    (hdte : f.dte = g.dte)
    (hf : mask f.checks s p ≠ 1) (hg : mask g.checks s p ≠ 1) :
    decrypt f pr s p = decrypt g pr s p := by
  unfold decrypt; simp only [ite_eq_right hf, ite_eq_right hg, hdte]

/-! ## The leak fixed in this change

The decoy used to be derived from the *healed* core, i.e. from the secret TMR masks. -/

def maj (c a b : Bool) : Bool := (c && a) || (c && b) || (a && b)

/-- One bit of the old probe: core bit `c`, shadows `a`, `b` on the wire, secret masks `ma mb`. -/
def oldProbeBit (ma mb c a b : Bool) : Bool := maj c (a ^^ ma) (b ^^ mb)

/-- Same wire bits, different secret masks, different observable: not noninterferent. -/
theorem old_probe_leaks : ∃ ma mb ma' mb' c a b : Bool,
    oldProbeBit ma mb c a b ≠ oldProbeBit ma' mb' c a b :=
  ⟨false, false, true, true, false, true, true, by decide⟩

/-- Worse: two chosen probes recover `maskA ⊕ maskB` of any bit completely. -/
theorem old_probe_recovers_mask_xor (ma mb a b : Bool) :
    (oldProbeBit ma mb false a b ^^ oldProbeBit ma mb true a b) = ((a ^^ ma) ^^ (b ^^ mb)) := by
  cases ma <;> cases mb <;> cases a <;> cases b <;> rfl

/-! ## What remains observable

`authentic` is distinguishable from `honey` by type, by the state change and by the ACK. That is
intended: the property is about *rejected* packets only. -/

theorem accept_is_visible (f : Impl S) (pr : Nat) (s : St S) (p : Packet) {m a}
    (h : (decrypt f pr s p).1 = .authentic m a) : ¬ rejected (decrypt f pr s p).1 := by
  rintro ⟨x, hx⟩; rw [h] at hx; cases hx

end CubeHash.ZeroOracle
