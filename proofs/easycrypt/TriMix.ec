(* HybridTriMix: conditional PRF and MAC security of the three-leg combiner.

   Model of one fixed output width.  Each leg is an arbitrary keyed function; the output is
     comb (fB kB x) (fS kS x) (fH kH x)
   where, with two legs fixed, comb is a bijection in the third.  Those bijections are proved for the
   real code in proofs/lean/CubeHash/TriMix.lean and proofs/verus.

   Theorem (per leg): for every distinguisher D,
     Adv^prf_TriMix(D) = Adv^prf_leg(R(D))
   exactly, where R makes one leg query per D query.  The other two legs may be arbitrary (broken).

   Scope: independent uniform leg keys and rounds = 1.  See proofs/README.md for what that excludes
   (subkey derivation and iterated rounds). *)

require import AllCore Distr FSet FMap.

type key, input, output.

op [lossless] dkey : key distr.
op [lossless uniform full] dout : output distr.

(* The three legs; nothing is assumed about them. *)
op fB : key -> input -> output.
op fS : key -> input -> output.
op fH : key -> input -> output.

op comb : output -> output -> output -> output.
(* Inverses in each argument; Lean: lane_*_inv composed with unmix4 / unmix8. *)
op invB : output -> output -> output -> output.
op invS : output -> output -> output -> output.
op invH : output -> output -> output -> output.
axiom combB b s h : invB s h (comb b s h) = b.
axiom combB' y s h : comb (invB s h y) s h = y.
axiom combS b s h : invS b h (comb b s h) = s.
axiom combS' y b h : comb b (invS b h y) h = y.
axiom combH b s h : invH b s (comb b s h) = h.
axiom combH' y b s : comb b s (invH b s y) = y.

module type Oracle = {
  proc init() : unit
  proc f(x : input) : output
}.

module type OracleD = {
  proc f(x : input) : output
}.

module type Dist (O : OracleD) = {
  proc distinguish() : bool
}.

module IND (O : Oracle) (D : Dist) = {
  proc main() : bool = {
    var b;
    O.init();
    b <@ D(O).distinguish();
    return b;
  }
}.

(* Ideal object: lazily sampled random function. *)
module RF : Oracle = {
  var m : (input, output) fmap
  proc init() = { m <- empty; }
  proc f(x : input) = {
    var r;
    r <$ dout;
    if (x \notin m) { m.[x] <- r; }
    return oget m.[x];
  }
}.

(* Real legs. *)
module LegB : Oracle = {
  var k : key
  proc init() = { k <$ dkey; }
  proc f(x : input) = { return fB k x; }
}.
module LegS : Oracle = {
  var k : key
  proc init() = { k <$ dkey; }
  proc f(x : input) = { return fS k x; }
}.
module LegH : Oracle = {
  var k : key
  proc init() = { k <$ dkey; }
  proc f(x : input) = { return fH k x; }
}.

(* Real combiner. *)
module TriMix : Oracle = {
  var kB, kS, kH : key
  proc init() = { kB <$ dkey; kS <$ dkey; kH <$ dkey; }
  proc f(x : input) = { return comb (fB kB x) (fS kS x) (fH kH x); }
}.

(* Combiner around an arbitrary oracle in one leg. *)
module CombB (O : OracleD) = {
  var kS, kH : key
  proc init() = { kS <$ dkey; kH <$ dkey; }
  proc f(x : input) = { var r; r <@ O.f(x); return comb r (fS kS x) (fH kH x); }
}.
module CombS (O : OracleD) = {
  var kB, kH : key
  proc init() = { kB <$ dkey; kH <$ dkey; }
  proc f(x : input) = { var r; r <@ O.f(x); return comb (fB kB x) r (fH kH x); }
}.
module CombH (O : OracleD) = {
  var kB, kS : key
  proc init() = { kB <$ dkey; kS <$ dkey; }
  proc f(x : input) = { var r; r <@ O.f(x); return comb (fB kB x) (fS kS x) r; }
}.

(* The reductions: run D against the combiner built on the challenge oracle. *)
module RB (D : Dist) (O : OracleD) = {
  proc distinguish() = { var b; CombB(O).init(); b <@ D(CombB(O)).distinguish(); return b; }
}.
module RS (D : Dist) (O : OracleD) = {
  proc distinguish() = { var b; CombS(O).init(); b <@ D(CombS(O)).distinguish(); return b; }
}.
module RH (D : Dist) (O : OracleD) = {
  proc distinguish() = { var b; CombH(O).init(); b <@ D(CombH(O)).distinguish(); return b; }
}.

section.

declare module D <: Dist {-RF, -LegB, -LegS, -LegH, -TriMix, -CombB, -CombS, -CombH}.

(* ---------------------------------------------------------------- leg B *)

lemma realB &m :
  Pr[IND(TriMix, D).main() @ &m : res] = Pr[IND(LegB, RB(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (: TriMix.kB{1} = LegB.k{2} /\ TriMix.kS{1} = CombB.kS{2} /\ TriMix.kH{1} = CombB.kH{2}).
+ by proc; inline *; auto.
by auto.
qed.

lemma idealB &m :
  Pr[IND(RF, D).main() @ &m : res] = Pr[IND(RF, RB(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (: forall x, RF.m{1}.[x] =
    omap (fun b => comb b (fS CombB.kS{2} x) (fH CombB.kH{2} x)) RF.m{2}.[x]).
+ proc; inline *; wp.
  rnd (invB (fS CombB.kS{2} x{2}) (fH CombB.kH{2} x{2}))
      (fun b => comb b (fS CombB.kS{2} x{2}) (fH CombB.kH{2} x{2})).
  auto => /> &1 &2 inv.
  split; first by move=> r0 _; rewrite combB.
  move=> _ rL _; rewrite combB' /=.
  have hd : x{2} \in RF.m{1} <=> x{2} \in RF.m{2}.
  + by rewrite !domE inv; case: (RF.m{2}.[x{2}]).
  split => hx; split => hx1 /=.
  + split; first by rewrite !get_set_sameE /= combB'.
    by move=> z; rewrite !get_setE; case: (z = x{2}) => [->|_] /=; rewrite ?combB' ?inv.
  + smt().
  + smt().
  by rewrite inv; move: hx; rewrite domE; case: (RF.m{2}.[x{2}]).
by auto => />; smt(emptyE dkey_ll).
qed.

(* ---------------------------------------------------------------- leg S *)

lemma realS &m :
  Pr[IND(TriMix, D).main() @ &m : res] = Pr[IND(LegS, RS(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (: TriMix.kB{1} = CombS.kB{2} /\ TriMix.kS{1} = LegS.k{2} /\ TriMix.kH{1} = CombS.kH{2}).
+ by proc; inline *; auto.
swap{1} 2 -1; by auto.
qed.

lemma idealS &m :
  Pr[IND(RF, D).main() @ &m : res] = Pr[IND(RF, RS(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (: forall x, RF.m{1}.[x] =
    omap (fun s => comb (fB CombS.kB{2} x) s (fH CombS.kH{2} x)) RF.m{2}.[x]).
+ proc; inline *; wp.
  rnd (invS (fB CombS.kB{2} x{2}) (fH CombS.kH{2} x{2}))
      (fun s => comb (fB CombS.kB{2} x{2}) s (fH CombS.kH{2} x{2})).
  auto => /> &1 &2 inv.
  split; first by move=> r0 _; rewrite combS.
  move=> _ rL _; rewrite combS' /=.
  have hd : x{2} \in RF.m{1} <=> x{2} \in RF.m{2}.
  + by rewrite !domE inv; case: (RF.m{2}.[x{2}]).
  split => hx; split => hx1 /=.
  + split; first by rewrite !get_set_sameE /= combS'.
    by move=> z; rewrite !get_setE; case: (z = x{2}) => [->|_] /=; rewrite ?combS' ?inv.
  + smt().
  + smt().
  by rewrite inv; move: hx; rewrite domE; case: (RF.m{2}.[x{2}]).
by auto => />; smt(emptyE dkey_ll).
qed.

(* ---------------------------------------------------------------- leg H *)

lemma realH &m :
  Pr[IND(TriMix, D).main() @ &m : res] = Pr[IND(LegH, RH(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (: TriMix.kB{1} = CombH.kB{2} /\ TriMix.kS{1} = CombH.kS{2} /\ TriMix.kH{1} = LegH.k{2}).
+ by proc; inline *; auto.
swap{1} 3 -2; by auto.
qed.

lemma idealH &m :
  Pr[IND(RF, D).main() @ &m : res] = Pr[IND(RF, RH(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (: forall x, RF.m{1}.[x] =
    omap (fun h => comb (fB CombH.kB{2} x) (fS CombH.kS{2} x) h) RF.m{2}.[x]).
+ proc; inline *; wp.
  rnd (invH (fB CombH.kB{2} x{2}) (fS CombH.kS{2} x{2}))
      (fun h => comb (fB CombH.kB{2} x{2}) (fS CombH.kS{2} x{2}) h).
  auto => /> &1 &2 inv.
  split; first by move=> r0 _; rewrite combH.
  move=> _ rL _; rewrite combH' /=.
  have hd : x{2} \in RF.m{1} <=> x{2} \in RF.m{2}.
  + by rewrite !domE inv; case: (RF.m{2}.[x{2}]).
  split => hx; split => hx1 /=.
  + split; first by rewrite !get_set_sameE /= combH'.
    by move=> z; rewrite !get_setE; case: (z = x{2}) => [->|_] /=; rewrite ?combH' ?inv.
  + smt().
  + smt().
  by rewrite inv; move: hx; rewrite domE; case: (RF.m{2}.[x{2}]).
by auto => />; smt(emptyE dkey_ll).
qed.

(* ---------------------------------------------------------------- the conditional theorems *)

op adv (p q : real) = `|p - q|.

lemma trimix_prf_if_blake_prf &m :
  adv Pr[IND(TriMix, D).main() @ &m : res] Pr[IND(RF, D).main() @ &m : res]
  = adv Pr[IND(LegB, RB(D)).main() @ &m : res] Pr[IND(RF, RB(D)).main() @ &m : res].
proof. by rewrite (realB &m) (idealB &m). qed.

lemma trimix_prf_if_sha3_prf &m :
  adv Pr[IND(TriMix, D).main() @ &m : res] Pr[IND(RF, D).main() @ &m : res]
  = adv Pr[IND(LegS, RS(D)).main() @ &m : res] Pr[IND(RF, RS(D)).main() @ &m : res].
proof. by rewrite (realS &m) (idealS &m). qed.

lemma trimix_prf_if_hmac_prf &m :
  adv Pr[IND(TriMix, D).main() @ &m : res] Pr[IND(RF, D).main() @ &m : res]
  = adv Pr[IND(LegH, RH(D)).main() @ &m : res] Pr[IND(RF, RH(D)).main() @ &m : res].
proof. by rewrite (realH &m) (idealH &m). qed.

(* Any single good leg suffices: the bound is the best of the three. *)
lemma trimix_prf_any_leg &m eps :
     adv Pr[IND(LegB, RB(D)).main() @ &m : res] Pr[IND(RF, RB(D)).main() @ &m : res] <= eps
  \/ adv Pr[IND(LegS, RS(D)).main() @ &m : res] Pr[IND(RF, RS(D)).main() @ &m : res] <= eps
  \/ adv Pr[IND(LegH, RH(D)).main() @ &m : res] Pr[IND(RF, RH(D)).main() @ &m : res] <= eps
  => adv Pr[IND(TriMix, D).main() @ &m : res] Pr[IND(RF, D).main() @ &m : res] <= eps.
proof.
case=> [h|[h|h]].
+ by rewrite (trimix_prf_if_blake_prf &m).
+ by rewrite (trimix_prf_if_sha3_prf &m).
by rewrite (trimix_prf_if_hmac_prf &m).
qed.

end section.

(* ---------------------------------------------------------------- MAC: verify_tag_256 *)

(* One verification query on a point never tagged before succeeds against the random function with
   probability exactly mu1 dout, i.e. 2^-256 for mix_256. *)
module Guess = {
  proc main(x : input, t : output) : bool = {
    var r;
    RF.init();
    r <@ RF.f(x);
    return r = t;
  }
}.

lemma fresh_tag_guess &m x0 t0 :
  Pr[Guess.main(x0, t0) @ &m : res] = mu1 dout t0.
proof.
byphoare (: x = x0 /\ t = t0 ==> res) => //; proc; inline *.
wp; rnd (pred1 t0); auto => /> v _.
by rewrite mem_empty /= get_set_sameE.
qed.
