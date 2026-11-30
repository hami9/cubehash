//! Regression tests for defects that surfaced while mechanising the proofs in `proofs/`.
//! Each test names the proof obligation that failed against the original code.

use cubehash_core::{
    CellularMesh, CombiningFn, Coord3D, CubeHashError, HardwareProvider, HoneyProfile, MeshConfig,
    PayloadMode, ReceiveOutcome, SpiralSpace, ThreeCubeCustody, TimeAlgorithm,
    VirtualHardwareEnclave, VoxelCube, WirePacket,
};

fn custody(config: &MeshConfig) -> ThreeCubeCustody {
    ThreeCubeCustody::generate(
        TimeAlgorithm::HybridTriMix,
        CombiningFn::FeistelNonLinear,
        config.quorum_select,
        config.consume_for_next,
    )
    .unwrap()
}

fn pair() -> (
    CellularMesh,
    CellularMesh,
    VirtualHardwareEnclave,
    VirtualHardwareEnclave,
) {
    let cfg = MeshConfig::standard();
    let ahw = VirtualHardwareEnclave::random().unwrap();
    let bhw = VirtualHardwareEnclave::random().unwrap();
    let (a, b) = CellularMesh::new_paired(cfg.clone(), custody(&cfg), &ahw, &bhw).unwrap();
    (a, b, ahw, bhw)
}

/// SpiralSpace: `a * x` must not overflow for any `space_dim` the API accepts.
#[test]
fn spiral_hop_is_invertible_for_the_largest_dimension() {
    for dim in [3_037_000_501u32, u32::MAX - 4, u32::MAX] {
        let s = SpiralSpace::new(dim, [3, 5, 7]);
        for k in 0..64u8 {
            let key = [k; 32];
            for c in [0u32, 1, dim / 2, dim - 1] {
                let p = Coord3D {
                    x: c,
                    y: dim - 1 - c,
                    z: c,
                };
                let h = s.hop_coord_bijective(&key, 1, p);
                assert_eq!(s.unhop_coord_bijective(&key, 1, h), p, "dim={dim}");
            }
        }
    }
}

/// SpiralSpace: window lookup must be total in `start_slot`.
#[test]
fn spiral_window_search_is_total_in_start_slot() {
    let s = SpiralSpace::new(1000, [3, 5, 7]);
    let key = [9u8; 32];
    let coords: Vec<Coord3D> = (0..10).map(|i| s.spiral_arm_coord(&key, 1, i)).collect();
    let start = usize::MAX - 2;
    let want = start % 10 + 5;
    let (slot, _) = s.search_spiral_window(&coords, &key, 1, start, 10, coords[want % 10]);
    assert_eq!(slot, Some(want % 10));
}

/// VoxelCube: a config without room for the hot-spare tag has no divergence detection.
#[test]
fn config_without_hot_spare_room_is_rejected() {
    let mut cfg = MeshConfig::standard();
    cfg.sub_matrix_bytes = cfg.core_bytes * 2;
    assert!(matches!(
        cfg.validate(),
        Err(CubeHashError::InvalidConfig(_))
    ));
}

/// VoxelCube: a failed heal must leave the cube exactly as it was.
#[test]
fn failed_heal_does_not_mutate_the_cube() {
    let cfg = MeshConfig::standard();
    let key = [7u8; 32];
    let core: Vec<u8> = (0..cfg.core_bytes as u8).collect();
    let mut cube = VoxelCube::build_with_core(&cfg, &key, [1; 16], 3, core).unwrap();
    cube.core_pattern[0] ^= 0xFF;
    cube.sub_matrix[0] ^= 0xFF;
    let before = (cube.core_pattern.clone(), cube.sub_matrix.clone());
    assert_eq!(
        cube.heal_bitwise(&key),
        Err(CubeHashError::UnrecoverableCorruption)
    );
    assert_eq!((cube.core_pattern.clone(), cube.sub_matrix.clone()), before);
}

/// CellularMesh: `pending.next_sequence = sequence + 1` must survive a concurrent receive.
#[test]
fn receive_with_pending_outbound_is_refused() {
    let (mut a, mut b, ahw, bhw) = pair();
    let _pa = a.begin_send_message(&ahw, b"from a").unwrap();
    let mut pb = b.begin_send_message(&bhw, b"from b").unwrap();
    let seq = a.sequence();
    assert_eq!(
        a.receive_authenticated(&ahw, &mut pb),
        Err(CubeHashError::PendingTransactionExists)
    );
    assert!(matches!(
        a.decrypt_zero_oracle(&ahw, &pb, HoneyProfile::ChatPlaintext),
        ReceiveOutcome::HoneyDeception { .. }
    ));
    assert_eq!(a.sequence(), seq);
}

/// CellularMesh: the RX epoch hop must obey the same pending guard as the TX hop.
#[test]
fn rx_epoch_hop_with_pending_outbound_is_refused() {
    let (mut a, mut b, ahw, bhw) = pair();
    let (epoch, eph) = b.hop_epoch_ratchet_tx(&bhw).unwrap();
    let _p = a.begin_send_message(&ahw, b"x").unwrap();
    assert_eq!(
        a.hop_epoch_ratchet_rx(&ahw, epoch, eph),
        Err(CubeHashError::PendingTransactionExists)
    );
}

fn honey(mesh: &mut CellularMesh, hw: &dyn HardwareProvider, p: &WirePacket) -> Vec<u8> {
    match mesh.decrypt_zero_oracle(hw, p, HoneyProfile::RawUniform { len: 32 }) {
        ReceiveOutcome::HoneyDeception {
            plausible_output, ..
        } => plausible_output,
        _ => panic!("probe must be rejected"),
    }
}

/// decrypt_zero_oracle: the honey output must not reveal the secret TMR masks.
///
/// Before the fix the output was derived from the *healed* core. Flipping one core bit of a
/// genuine cube left the honey output unchanged (TMR repaired it), while the same flip on a cube
/// with random shadows changed it - a one-probe test of whether the shadows match.
#[test]
fn honey_output_is_not_a_tmr_oracle() {
    let (mut a, mut b, ahw, bhw) = pair();
    let mut p = a.begin_send_message(&ahw, b"secret").unwrap();
    p.packet_mac[0] ^= 1;
    let base = honey(&mut b, &bhw, &p);
    for byte in 0..8 {
        let mut q = p.clone();
        q.wire_cube.partial_256b[byte] ^= 0x5A;
        assert_ne!(
            honey(&mut b, &bhw, &q),
            base,
            "honey output reveals that byte {byte} was healed"
        );
        let mut q = p.clone();
        q.wire_cube.partial_1000b[byte] ^= 0x5A;
        assert_eq!(
            honey(&mut b, &bhw, &q),
            base,
            "honey output must not depend on keyed shadow unmasking"
        );
    }
    assert!(matches!(
        p.payload_mode,
        PayloadMode::ArbitraryCiphertext { .. }
    ));
}

/// Documented limitation (TLA+ `LostAck` counterexample): rolling back after the peer already
/// accepted desynchronises the pair. Kept as a test so the limitation cannot change silently.
#[test]
fn known_limitation_rollback_after_lost_ack_desynchronises() {
    let (mut a, mut b, ahw, bhw) = pair();
    let mut p = a.begin_send_message(&ahw, b"delivered").unwrap();
    let (_, _lost_ack, _) = b.receive_authenticated(&bhw, &mut p).unwrap();
    a.rollback_outbound().unwrap();
    let mut p2 = a.begin_send_message(&ahw, b"retry").unwrap();
    assert_eq!(
        b.receive_authenticated(&bhw, &mut p2),
        Err(CubeHashError::ReplayDetected)
    );
}

/// Documented limitation: one `CellularMesh` is one-directional after its first DH step.
/// Use `DuplexCubeSession` for two-way traffic.
#[test]
fn known_limitation_single_mesh_cannot_reverse_direction() {
    let (mut a, mut b, ahw, bhw) = pair();
    let mut p = a.begin_send_message(&ahw, b"a->b").unwrap();
    let (_, ack, _) = b.receive_authenticated(&bhw, &mut p).unwrap();
    a.commit_ack(&ahw, &ack).unwrap();
    let mut r = b.begin_send_message(&bhw, b"b->a").unwrap();
    assert!(a.receive_authenticated(&ahw, &mut r).is_err());
}

/// Documented limitation: the epoch hop key is not authenticated by the mesh itself, so it must
/// arrive over an authenticated channel.
#[test]
fn known_limitation_rx_epoch_hop_key_is_unauthenticated() {
    let (mut a, mut b, ahw, bhw) = pair();
    assert_eq!(b.hop_epoch_ratchet_rx(&bhw, 1, [9u8; 32]), Ok(1));
    a.hop_epoch_ratchet_tx(&ahw).unwrap();
    let mut p = a.begin_send_message(&ahw, b"x").unwrap();
    assert!(b.receive_authenticated(&bhw, &mut p).is_err());
}
