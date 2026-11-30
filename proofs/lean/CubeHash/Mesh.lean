/-!
# CellularMesh: structural invariants and two-party agreement (`mesh.rs`)

Part 1: one mesh as a transition system; an inductive invariant over every public operation.
Part 2: sender and receiver compute the same next state (needs only DH commutativity).
Part 3: lost ACK + rollback: recovery, and why dropping the transition desynchronises.

Concurrency and message loss are explored exhaustively in `proofs/tla/CellularMesh.tla`.
Not modelled: the test/maintenance mutators `cubes_mut`, `set_peer_dh_pub`,
`set_local_dh_keypair`, `set_dh_rekey_interval`, which let the caller overwrite state directly.
-/
namespace CubeHash.Mesh

/-! ## Part 1: structural invariant -/

structure Pending where
  next : Nat
  kill : Nat
  dh : Bool
  deriving DecidableEq

structure St (C : Type) where
  /-- Generation of each stored cube. -/
  gens : List Nat
  coords : List C
  epoch : Nat
  seq : Nat
  /-- The pending send first, then the retained rolled-back sends (`has_staged_send`). -/
  staged : List Pending
  /-- Whether the head of `staged` is the pending send. -/
  active : Bool

variable {C : Type}

/-- `kill_idx`: a slot whose generation is minimal. -/
def Oldest (l : List Nat) (k : Nat) : Prop :=
  ∃ h : k < l.length, ∀ j (hj : j < l.length), l[k] ≤ l[j]

/-- `apply_transition`: DH steps replace one cube, symmetric steps replace none. -/
def apply (arm : Nat → Nat → C) (s : St C) (p : Pending) : St C :=
  { s with
    gens := if p.dh then s.gens.set p.kill p.next else s.gens
    coords := if p.dh then s.coords.set p.kill (arm s.epoch p.kill) else s.coords
    seq := p.next
    staged := []
    active := false }

/-- Every state-changing public operation. Failing calls change nothing and are omitted. -/
inductive Step (arm : Nat → Nat → C) : St C → St C → Prop
  | beginSend {s k d} : s.active = false → Oldest s.gens k →
      Step arm s { s with staged := ⟨s.seq + 1, k, d⟩ :: s.staged, active := true }
  /-- `commit_ack_outcome`: the pending or any rolled-back send. -/
  | commitAck {s p} : p ∈ s.staged → Step arm s (apply arm s p)
  /-- `rollback_outbound` keeps the transition. -/
  | rollback {s} : s.active = true → Step arm s { s with active := false }
  /-- `discard_unresolved`. -/
  | discard {s} : Step arm s { s with staged := if s.active then s.staged.take 1 else [] }
  | receive {s k d} : s.staged = [] → Oldest s.gens k →
      Step arm s (apply arm s ⟨s.seq + 1, k, d⟩)
  | hopEpoch {s} : s.staged = [] →
      Step arm s { s with epoch := s.epoch + 1
                          coords := (List.range s.gens.length).map (arm (s.epoch + 1)) }

structure Inv (arm : Nat → Nat → C) (n : Nat) (s : St C) : Prop where
  cubes : s.gens.length = n
  coords : s.coords = (List.range n).map (arm s.epoch)
  born : ∀ g ∈ s.gens, g ≤ s.seq
  pend : ∀ p ∈ s.staged, p.next = s.seq + 1 ∧ Oldest s.gens p.kill

theorem set_map_range (f : Nat → C) (n k : Nat) :
    ((List.range n).map f).set k (f k) = (List.range n).map f := by
  apply List.ext_getElem (by simp)
  intro i h1 h2
  rw [List.getElem_set]
  split
  · subst_vars; simp
  · rfl

theorem apply_inv {arm : Nat → Nat → C} {n s p} (i : Inv arm n s) (hn : p.next = s.seq + 1) :
    Inv arm n (apply arm s p) where
  cubes := by unfold apply; split <;> simp [i.cubes]
  coords := by
    unfold apply; simp only
    split
    · rw [i.coords]; exact set_map_range (arm s.epoch) n p.kill
    · exact i.coords
  born := by
    intro g hg
    simp only [apply] at hg ⊢
    split at hg
    · rcases List.mem_or_eq_of_mem_set hg with h | h
      · have := i.born g h; omega
      · omega
    · have := i.born g hg; omega
  pend := by intro q hq; simp [apply] at hq

/-- **The invariant is inductive**: cube count, coordinates consistent with the epoch, no cube
newer than the sequence, and every staged send's
`next = seq + 1`. -/
theorem step_inv {arm : Nat → Nat → C} {n s t} (i : Inv arm n s) (h : Step arm s t) :
    Inv arm n t := by
  cases h with
  | beginSend hp hk =>
    refine ⟨i.cubes, i.coords, i.born, fun p hp' => ?_⟩
    rcases List.mem_cons.1 hp' with rfl | h
    · exact ⟨rfl, hk⟩
    · exact i.pend p h
  | commitAck hp => exact apply_inv i (i.pend _ hp).1
  | rollback hp => exact ⟨i.cubes, i.coords, i.born, i.pend⟩
  | discard =>
    refine ⟨i.cubes, i.coords, i.born, fun p hp' => ?_⟩
    simp only at hp'
    split at hp'
    · exact i.pend p (List.mem_of_mem_take hp')
    · cases hp'
  | receive hp hk => exact apply_inv i rfl
  | hopEpoch hp =>
    refine ⟨i.cubes, by simp [i.cubes], i.born, fun p hp' => ?_⟩
    simp only [hp] at hp'; cases hp'

inductive Reach (arm : Nat → Nat → C) (init : St C) : St C → Prop
  | refl : Reach arm init init
  | tail {s t} : Reach arm init s → Step arm s t → Reach arm init t

def genesis (arm : Nat → Nat → C) (n : Nat) : St C :=
  ⟨List.replicate n 0, (List.range n).map (arm 0), 0, 0, [], false⟩

theorem genesis_inv (arm : Nat → Nat → C) (n : Nat) : Inv arm n (genesis arm n) where
  cubes := by simp [genesis]
  coords := rfl
  born := by intro g hg; simp [genesis] at hg ⊢; omega
  pend := by intro p hp; simp [genesis] at hp

theorem reachable_inv {arm : Nat → Nat → C} {n s} (h : Reach arm (genesis arm n) s) :
    Inv arm n s := by
  induction h with
  | refl => exact genesis_inv arm n
  | tail _ st ih => exact step_inv ih st

/-- Sequence numbers never decrease and grow by at most one per operation. -/
theorem step_seq {arm : Nat → Nat → C} {n s t} (i : Inv arm n s) (h : Step arm s t) :
    t.seq = s.seq ∨ t.seq = s.seq + 1 := by
  cases h with
  | beginSend => exact .inl rfl
  | commitAck hp => exact .inr (i.pend _ hp).1
  | rollback => exact .inl rfl
  | discard => exact .inl rfl
  | receive => exact .inr rfl
  | hopEpoch => exact .inl rfl

/-- Sending and rolling back changes nothing but the retained transition. -/
theorem rollback_restores (s : St C) (p : Pending) :
    let t : St C := { s with staged := p :: s.staged, active := false }
    t.gens = s.gens ∧ t.coords = s.coords ∧ t.epoch = s.epoch ∧ t.seq = s.seq :=
  ⟨rfl, rfl, rfl, rfl⟩

/-- Every DH step removes one genesis cube while any is left, so all `n` are gone after `n`. -/
theorem genesis_dies {arm : Nat → Nat → C} {s : St C} {p : Pending} (hd : p.dh = true)
    (hn : p.next = s.seq + 1) (hk : Oldest s.gens p.kill) (h0 : 0 ∈ s.gens) :
    (apply arm s p).gens.count 0 = s.gens.count 0 - 1 := by
  obtain ⟨hlt, hmin⟩ := hk
  obtain ⟨j, hj, hj0⟩ := List.mem_iff_getElem.1 h0
  have hz : s.gens[p.kill] = 0 := by have := hmin j hj; omega
  simp only [apply, hd, ite_true]
  rw [List.count_set hlt]
  simp [hz, hn]

/-! ### The operation fixed in this change

`receive_authenticated` used to accept a packet while an outbound transition was staged. -/

theorem unguarded_receive_breaks_inv : ∃ (arm : Nat → Nat → Unit) (s : St Unit),
    Inv arm 1 s ∧ ¬ Inv arm 1 { apply arm s ⟨s.seq + 1, 0, true⟩ with staged := s.staged } := by
  refine ⟨fun _ _ => (), ⟨[0], [()], 0, 0, [⟨1, 0, true⟩], true⟩, ⟨rfl, rfl, ?_, ?_⟩, ?_⟩
  · intro g hg; simp at hg; omega
  · intro p hp
    simp only [List.mem_singleton] at hp; subst hp
    exact ⟨rfl, by decide, fun j hj => by simp at hj; subst hj; simp⟩
  · intro h; have := (h.pend ⟨1, 0, true⟩ (by simp)).1; simp [apply] at this

/-! ## Part 2: both peers compute the same next state -/

/-- Abstract cryptography: arbitrary functions; only DH commutativity is assumed. -/
structure Crypto (K : Type) where
  pub : K → K
  dh : K → K → K
  comm : ∀ a b, dh a (pub b) = dh b (pub a)
  /-- `K_algo` from (chain key, dh output, cube state, fingerprint, sequence, epoch). -/
  algo : K → K → K → K → Nat → Nat → K
  /-- next cube state from (algo key, old cube state, sequence, epoch). -/
  react : K → K → Nat → Nat → K
  /-- `advance_ratchet_chain_key(chain, dh_out, next_pub)`. -/
  chain : K → K → K → K

/-- State that must agree on both sides. -/
structure Shared (K : Type) where
  cubes : K
  chainKey : K
  seq : Nat
  epoch : Nat

structure Peer (K : Type) where
  sh : Shared K
  sk : K
  peerPub : K

variable {K : Type}

def advance (c : Crypto K) (s : Shared K) (z fp nextPub : K) : Shared K :=
  let k := c.algo s.chainKey z s.cubes fp (s.seq + 1) s.epoch
  ⟨c.react k s.cubes (s.seq + 1) s.epoch, c.chain s.chainKey z nextPub, s.seq + 1, s.epoch⟩

/-- `commit_ack` of a DH step: ephemeral `e`, fingerprint `fp`, ACKed key `nextPub`. -/
def commitAck (c : Crypto K) (a : Peer K) (e fp nextPub : K) : Peer K :=
  { a with sh := advance c a.sh (c.dh e a.peerPub) fp nextPub, peerPub := nextPub }

/-- `commit_receive_transition` of a DH step with fresh secret `sk'`. -/
def receive (c : Crypto K) (b : Peer K) (epub fp sk' : K) : Peer K :=
  { sh := advance c b.sh (c.dh b.sk epub) fp (c.pub sk'), sk := sk', peerPub := epub }

/-- Direction `a → b` is synchronised. -/
def Sync (c : Crypto K) (a b : Peer K) : Prop := a.sh = b.sh ∧ a.peerPub = c.pub b.sk

theorem sync_preserved (c : Crypto K) {a b : Peer K} (h : Sync c a b) (e fp sk' : K) :
    Sync c (commitAck c a e fp (c.pub sk')) (receive c b (c.pub e) fp sk') := by
  obtain ⟨h1, h2⟩ := h
  refine ⟨?_, rfl⟩
  simp only [commitAck, receive, h1, h2, c.comm e b.sk]

/-! ## Part 3: lost ACK and rollback -/

/-- One attempt to send the current message: an ephemeral secret and a fingerprint. -/
structure Attempt (K : Type) where
  e : K
  fp : K

/-- **Recovery.** Rolling back leaves the sender's state unchanged, so *every* attempt it makes starts
from the same synchronised `a`. Whichever one (`t`) the receiver accepts, committing that attempt's
retained transition with the receiver's ACK synchronises the pair again. -/
theorem rolled_back_send_resolves (c : Crypto K) {a b : Peer K} (h : Sync c a b)
    (t : Attempt K) (sk' : K) :
    Sync c (commitAck c a t.e t.fp (c.pub sk')) (receive c b (c.pub t.e) t.fp sk') :=
  sync_preserved c h t.e t.fp sk'

/-- The other attempts are dead: the receiver has moved past their sequence number. -/
theorem other_attempts_rejected (c : Crypto K) {a b : Peer K} (h : Sync c a b) (epub fp sk' : K) :
    a.sh.seq + 1 ≠ (receive c b epub fp sk').sh.seq + 1 := by
  simp [receive, advance, h.1]

/-- Why the transition must be retained: dropping it (the behaviour before v1.0.3) leaves the pair
out of sync, and every later packet from `a` is rejected as a replay. -/
theorem dropping_transition_desyncs (c : Crypto K) {a b : Peer K} (h : Sync c a b)
    (epub fp sk' : K) :
    ¬ Sync c a (receive c b epub fp sk') ∧
      a.sh.seq + 1 ≠ (receive c b epub fp sk').sh.seq + 1 := by
  have hs : (receive c b epub fp sk').sh.seq = a.sh.seq + 1 := by simp [receive, advance, h.1]
  exact ⟨fun hh => by have := congrArg Shared.seq hh.1; omega, by omega⟩

/-! ### Authenticated epoch hop -/

/-- `hop_epoch_ratchet_tx` / `_rx`: both sides fold the same DH output. -/
def hop (c : Crypto K) (p : Peer K) (z epub : K) : Peer K :=
  { p with sh := { p.sh with chainKey := c.chain p.sh.chainKey z epub, epoch := p.sh.epoch + 1 } }

theorem hop_preserves_sync (c : Crypto K) {a b : Peer K} (h : Sync c a b) (e : K) :
    Sync c (hop c a (c.dh e a.peerPub) (c.pub e)) (hop c b (c.dh b.sk (c.pub e)) (c.pub e)) := by
  obtain ⟨h1, h2⟩ := h
  refine ⟨?_, h2⟩
  simp only [hop, h1, h2, c.comm e b.sk]

/-- `hop_epoch_ratchet_rx`: `mac` is keyed by the receiver's pre-hop chain key and DH output. -/
def hopRx [DecidableEq K] (c : Crypto K) (mac : K → K → Nat → Nat → K → K) (b : Peer K)
    (epoch : Nat) (epub tag : K) : Option (Peer K) :=
  let z := c.dh b.sk epub
  if epoch = b.sh.epoch + 1 ∧ mac b.sh.chainKey z epoch b.sh.seq epub = tag
  then some (hop c b z epub) else none

/-- The genuine hop is accepted and keeps the pair synchronised. -/
theorem hop_accepted [DecidableEq K] (c : Crypto K) (mac : K → K → Nat → Nat → K → K)
    {a b : Peer K} (h : Sync c a b) (e : K) :
    hopRx c mac b (a.sh.epoch + 1) (c.pub e)
        (mac a.sh.chainKey (c.dh e a.peerPub) (a.sh.epoch + 1) a.sh.seq (c.pub e)) =
      some (hop c b (c.dh b.sk (c.pub e)) (c.pub e)) := by
  obtain ⟨h1, h2⟩ := h
  simp [hopRx, h1, h2, c.comm e b.sk]

/-- A hop with any other tag changes nothing. -/
theorem forged_hop_rejected [DecidableEq K] (c : Crypto K) (mac : K → K → Nat → Nat → K → K)
    (b : Peer K) (epoch : Nat) (epub tag : K)
    (h : mac b.sh.chainKey (c.dh b.sk epub) epoch b.sh.seq epub ≠ tag) :
    hopRx c mac b epoch epub tag = none := by
  simp [hopRx, h]

/-- A single mesh cannot answer in the reverse direction: after `a → b`, `b` targets `a`'s erased
ephemeral key, which equals `pub a.sk` only if `a`'s static key happens to be that ephemeral. -/
theorem reverse_needs_ephemeral (c : Crypto K) (hinj : ∀ x y, c.pub x = c.pub y → x = y)
    (a b : Peer K) (e fp sk' : K) (h : Sync c (receive c b (c.pub e) fp sk')
      (commitAck c a e fp (c.pub sk'))) : a.sk = e := hinj _ _ h.2.symm

end CubeHash.Mesh
