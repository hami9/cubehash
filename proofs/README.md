# Machine-checked proofs

Every claim below is checked by a tool, not by reading. `.github/workflows/proofs.yml` runs them on
each pull request.

| Component | What is proved | Tool | Where |
| --- | --- | --- | --- |
| `SpiralSpace` | The coordinate hop is a bijection of `[0,d)^3` with `unhop` as its two-sided inverse, for any mixer; no overflow for any `u32` dimension | Lean 4, Verus | `lean/CubeHash/Spiral.lean`, `verus/` |
| `HybridTriMix` | Π₂₅₆ and Π₅₁₂ are bijections; each leg enters bijectively; framing is injective; PRF advantage equals that of any one leg | Lean 4, EasyCrypt, Verus | `lean/CubeHash/TriMix.lean`, `easycrypt/` |
| `VoxelCube` | TMR restores core and shadows exactly when each bit position is hit in at most one copy; the bound is tight; a failed heal changes nothing | Lean 4, Verus | `lean/CubeHash/Voxel.lean`, `verus/` |
| `CellularMesh` | Inductive invariant over all operations; both peers compute the same next state; no replay or desync in any interleaving (bounded) | Lean 4, TLA+ | `lean/CubeHash/Mesh.lean`, `tla/` |
| X25519 ratchet | Forward secrecy, authentication and post-compromise security, with exact limits | Tamarin | `tamarin/` |
| `decrypt_zero_oracle` | A rejection changes no state; its output does not depend on session secrets; timing measured | Lean 4, Welch t-test | `lean/CubeHash/ZeroOracle.lean`, `crates/cubehash-core/examples/zero_oracle_timing.rs` |
| Rust code | `kernel.rs` (the compiled source, not a copy) meets its specification | Verus | `verus/` |

## Run

```sh
bash proofs/lean/run.sh        # LAKE=...
bash proofs/verus/run.sh       # VERUS=...
bash proofs/verus/mutants.sh   # 15 deliberate bugs, all must be caught
bash proofs/tla/run.sh         # TLA_JAR=...
bash proofs/tamarin/run.sh     # TAMARIN=..., needs Maude
bash proofs/easycrypt/run.sh   # local easycrypt or Docker
cargo run --release -p cubehash-core --example zero_oracle_timing
```

## Defects found while proving

All are fixed, with regression tests in `crates/cubehash-core/tests/formal_findings.rs` unless noted.

1. **`SpiralSpace` overflow.** `a * x` in `i64` overflowed for `space_dim` above 3 037 000 500, so the
   hop was not invertible. The kernel now uses `u64`, proved sufficient for every `u32` dimension.
2. **Receive while a send is pending.** `receive_authenticated` and `decrypt_zero_oracle` advanced the
   sequence under a staged transition (`tla/BugUnguardedReceive.cfg`).
3. **RX epoch hop while a send is pending.** Same cause (`tla/BugUnguardedHop.cfg`).
4. **Honey output leaked TMR masks.** The decoy was derived from the healed core, so two chosen probes
   revealed `maskA xor maskB` per bit (`old_probe_recovers_mask_xor`). It now depends on wire bytes only.
5. **Timing leak on large payloads.** A bad AEAD tag skipped decryption: 25% faster at 64 KiB, t = -105.
   Now |t| is about 2.5 or less. This is a
   measurement with the example above, not a proof or an automated test.
6. **Silent corruption without a hot-spare tag.** `validate()` accepted configurations with no room
   for the 8-byte tag. They are now rejected.
7. **Failed heal modified the cube.** It overwrote the evidence with a wrong majority.
8. **Lost ACK plus rollback desynchronised the pair for good** (`tla/BugDropOnRollback.cfg`,
   `dropping_transition_desyncs`). A rolled-back send now keeps its transition, the receiver keeps its
   last ACK, and `commit_ack_outcome` resolves the sequence with either ACK (`rolled_back_send_resolves`, `tla/Safe.cfg`).
9. **The epoch hop key was not authenticated** (`tla/BugForgedHop.cfg`). `EpochHop` now carries a MAC
   under the root capability, chain key and DH output (`tamarin/epoch_hop.spthy`).

Outputs of the spiral, nibble, HybridTriMix and successful-heal code were compared once against v1.0.2
on 877 KB of sampled values and are bit-identical (measured; the harness is not checked in).

## Limits that are proved, not fixed

These need a protocol change. Each has a formal counterexample or a test.

- **Receiver compromise heals one DH step later than documented.** If the *receiver's* state leaks,
  the next DH message is still readable, and with `k > 1` so are the symmetric messages that follow
  it. Healing starts at the second DH message and needs one undisturbed DH exchange. Sender
  compromise heals immediately (`PCS_sender_m1`, `LIMIT_receiver_leak_opens_*`).
- **Forward secrecy of a message starts at `commit_ack`.** A pending or retained rolled-back send is not covered
  (`LIMIT_pending_leak_opens_m1`).
- **An attacker who stays active after a leak keeps control** (`LIMIT_active_attacker_persists`, shown for
  `k = 1`).
- **One mesh is one-directional** after its first DH step (`reverse_needs_ephemeral`). Use
  `DuplexCubeSession`.
- **The epoch-hop MAC is symmetric**, so a leaked session state lets an attacker forge the next hop
  (`LIMIT_leak_allows_forgery`).
- **Rollback needs the receiver's ACK in the end.** The sender retains up to 16 rolled-back sends and
  refuses epoch hops and receives until one is acknowledged. If both peers of a *single* mesh roll back
  at once, both are blocked until `discard_unresolved`; `DuplexCubeSession` is not affected.
  `discard_unresolved` after a packet has left is unsafe (`tla/BugDropOnRollback.cfg`).
- **Spiral slots may collide.** The hop is a bijection of coordinates, but `slot -> spiral_arm_coord`
  is not injective (`arm_not_injective`).

## What is assumed or not covered

- **Primitives.** SHA-2, SHA-3, BLAKE2b, HMAC, XChaCha20-Poly1305 and X25519 are assumed, not proved.
  Tamarin treats them as perfect. EasyCrypt states advantages relative to a leg.
- **HybridTriMix leg keys.** The EasyCrypt theorem starts from three independent keys and `rounds = 1`.
  The real subkeys come from `HMAC(K, ... || K || ...)`, where the key is also part of the message.
  The PRF assumption does not cover that, so "any two families may break" does not extend to a broken
  HMAC-SHA256, and for `rounds > 1` a collision term is missing. Theorem 2A in
  `docs/SECURITY_PROOFS.md` is corrected accordingly.
- **Tamarin scope.** Two messages for `k = 1` and three for `k = 2` (the third is sent, not delivered),
  starting from an arbitrary fresh shared state. Longer runs and `k > 2` are not mechanised; the
  `2k - 1` window in `docs/SECURITY_PROOFS.md` is extrapolated from these. Epoch hops are modelled
  separately (`epoch_hop.spthy`), not interleaved with messages.
- **TLC scope.** Exhaustive within the bounds in each `.cfg`. Each `Bug*` run differs from its
  `Safe*` twin in one constant. Only one side starts epoch hops; both hopping at once is not covered. The Lean invariant is unbounded.
- **Verus scope.** `kernel.rs` only. The HMAC/hash glue in `spiral.rs`, `voxel.rs`, `hybrid.rs` and all
  of `mesh.rs` are modelled in Lean and TLA+, not verified as Rust. hax was not used.
- **Zero oracle.** Noninterference covers the returned value and state. Timing is a measurement on
  one machine. An accepted packet is visible by design, because it produces an ACK.
- **Public mutators** (`cubes_mut`, `set_peer_dh_pub`, `set_local_dh_keypair`,
  `set_dh_rekey_interval`, `discard_unresolved`) can break the invariants and are outside the model.
