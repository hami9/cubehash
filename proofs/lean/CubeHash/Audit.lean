import CubeHash

/-! Prints the axioms behind every headline theorem; CI fails on anything outside Lean's three
standard axioms (in particular on `sorryAx` and `Lean.ofReduceBool`). -/
#print axioms CubeHash.Spiral.hop_bijective
#print axioms CubeHash.Spiral.hop_unhop
#print axioms CubeHash.Spiral.affine_fits_u64
#print axioms CubeHash.TriMix.unmix4_mix4
#print axioms CubeHash.TriMix.unmix8_mix8
#print axioms CubeHash.TriMix.lane_sha3_inv
#print axioms CubeHash.TriMix.uniform_preserved
#print axioms CubeHash.TriMix.frame_injective
#print axioms CubeHash.TriMix.le8Code
#print axioms CubeHash.Voxel.heal_recovers
#print axioms CubeHash.Voxel.vote_correct_iff
#print axioms CubeHash.Voxel.heal_idempotent
#print axioms CubeHash.Mesh.reachable_inv
#print axioms CubeHash.Mesh.genesis_dies
#print axioms CubeHash.Mesh.sync_preserved
#print axioms CubeHash.Mesh.rolled_back_send_resolves
#print axioms CubeHash.Mesh.other_attempts_rejected
#print axioms CubeHash.Mesh.dropping_transition_desyncs
#print axioms CubeHash.Mesh.hop_preserves_sync
#print axioms CubeHash.Mesh.hop_accepted
#print axioms CubeHash.Mesh.forged_hop_rejected
#print axioms CubeHash.ZeroOracle.reject_no_mutation
#print axioms CubeHash.ZeroOracle.reject_noninterference
#print axioms CubeHash.ZeroOracle.mask_one_iff
