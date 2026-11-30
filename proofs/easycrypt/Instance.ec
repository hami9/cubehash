(* Non-vacuity: the axioms of TriMix.ec hold for a concrete instance (one-bit XOR combiner). *)
require import AllCore Bool Distr DBool.
require TriMix.

clone TriMix as X with
  type key <- bool, type input <- bool, type output <- bool,
  op dkey <- dbool, op dout <- dbool,
  op fB <- (fun (k x : bool) => k ^^ x), op fS <- (fun (_ _ : bool) => false), op fH <- (fun (k _ : bool) => k),
  op comb <- (fun (b s h : bool) => b ^^ s ^^ h),
  op invB <- (fun (s h y : bool) => y ^^ s ^^ h),
  op invS <- (fun (b h y : bool) => y ^^ b ^^ h),
  op invH <- (fun (b s y : bool) => y ^^ b ^^ s)
  proof *.
realize dkey_ll by exact dbool_ll.
realize dout_ll by exact dbool_ll.
realize dout_uni by exact dbool_uni.
realize dout_fu by exact dbool_fu.
realize combB by smt().
realize combB' by smt().
realize combS by smt().
realize combS' by smt().
realize combH by smt().
realize combH' by smt().
