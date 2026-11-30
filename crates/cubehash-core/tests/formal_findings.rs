//! Regression tests for defects that surfaced while mechanising the proofs in `proofs/`.
//! Each test names the proof obligation that failed against the original code.

use cubehash_core::{
    AckOutcome, CellularMesh, CombiningFn, Coord3D, CubeHashError, HardwareProvider, HoneyProfile,
    MeshConfig, PayloadMode, ReceiveOutcome, SpiralSpace, ThreeCubeCustody, TimeAlgorithm,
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
    let hop = b.hop_epoch_ratchet_tx(&bhw).unwrap();
    let _p = a.begin_send_message(&ahw, b"x").unwrap();
    assert_eq!(
        a.hop_epoch_ratchet_rx(&ahw, &hop),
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

/// Lost ACK: a rolled-back send that was delivered after all is resolved by the receiver's
/// retained ACK, and the pair stays synchronised.
#[test]
fn lost_ack_then_rollback_recovers() {
    let (mut a, mut b, ahw, bhw) = pair();
    let mut p1 = a.begin_send_message(&ahw, b"delivered").unwrap();
    let (_, ack1, _) = b.receive_authenticated(&bhw, &mut p1).unwrap();
    a.rollback_outbound().unwrap(); // the ACK was lost
    let mut p2 = a.begin_send_message(&ahw, b"retry").unwrap();
    assert_eq!(
        b.receive_authenticated(&bhw, &mut p2),
        Err(CubeHashError::ReplayDetected)
    );
    let again = b.last_ack().expect("receiver retains its last ACK").clone();
    assert_eq!(again, ack1);
    // `commit_ack` must not report success for a message other than the pending one.
    assert_eq!(a.commit_ack(&ahw, &again), Err(CubeHashError::AckMismatch));
    assert!(a.has_pending_outbound() && a.has_unresolved_rollback());
    assert_eq!(
        a.commit_ack_outcome(&ahw, &again),
        Ok(AckOutcome::RolledBack)
    );
    assert!(!a.has_pending_outbound() && !a.has_unresolved_rollback());
    assert_eq!(a.sequence(), b.sequence());
    let mut p3 = a.begin_send_message(&ahw, b"retry").unwrap();
    let (pt, ack3, _) = b.receive_authenticated(&bhw, &mut p3).unwrap();
    assert_eq!(pt, b"retry");
    assert_eq!(a.commit_ack_outcome(&ahw, &ack3), Ok(AckOutcome::Current));
}

/// Same for several rollbacks and a packet that an attacker delivers late.
#[test]
fn late_delivery_of_any_rolled_back_packet_recovers() {
    for k in [1u64, 4] {
        let (mut a, mut b, ahw, bhw) = pair();
        a.set_dh_rekey_interval(k);
        b.set_dh_rekey_interval(k);
        for round in 0..6usize {
            let mut sent = Vec::new();
            for i in 0..5u8 {
                sent.push(a.begin_send_message(&ahw, &[i]).unwrap());
                a.rollback_outbound().unwrap();
            }
            let pick = round % 5;
            let (pt, ack, _) = b.receive_authenticated(&bhw, &mut sent[pick]).unwrap();
            assert_eq!(pt, [pick as u8]);
            // All other attempts are dead at the receiver.
            for (i, p) in sent.iter_mut().enumerate() {
                if i != pick {
                    assert!(b.receive_authenticated(&bhw, p).is_err());
                }
            }
            a.commit_ack(&ahw, &ack).unwrap();
            assert!(!a.has_unresolved_rollback());
            assert_eq!(a.sequence(), b.sequence());
        }
    }
}

/// A forged or foreign ACK resolves nothing.
#[test]
fn rolled_back_send_rejects_bad_ack() {
    let (mut a, mut b, ahw, bhw) = pair();
    let mut p = a.begin_send_message(&ahw, b"x").unwrap();
    let (_, ack, _) = b.receive_authenticated(&bhw, &mut p).unwrap();
    a.rollback_outbound().unwrap();
    let mut bad = ack.clone();
    bad.next_ratchet_pub[0] ^= 1;
    assert_eq!(a.commit_ack(&ahw, &bad), Err(CubeHashError::AckMismatch));
    assert!(a.has_unresolved_rollback());
    a.commit_ack(&ahw, &ack).unwrap();
}

/// While a rolled-back send is unresolved the mesh must not move to a state the transition was
/// not built on; `discard_unresolved` is the explicit way out for packets that never left.
#[test]
fn unresolved_rollback_blocks_hop_and_receive() {
    let (mut a, mut b, ahw, bhw) = pair();
    let mut from_b = b.begin_send_message(&bhw, b"b").unwrap();
    a.begin_send_message(&ahw, b"a").unwrap();
    a.rollback_outbound().unwrap();
    let blocked = Err(CubeHashError::PendingTransactionExists);
    assert_eq!(a.hop_epoch(&ahw), blocked);
    assert!(a.hop_epoch_ratchet_tx(&ahw).is_err());
    assert!(a.receive_authenticated(&ahw, &mut from_b).is_err());
    assert!(matches!(
        a.decrypt_zero_oracle(&ahw, &from_b, HoneyProfile::ChatPlaintext),
        ReceiveOutcome::HoneyDeception { .. }
    ));
    a.discard_unresolved();
    assert_eq!(a.hop_epoch(&ahw), Ok(1));
}

/// The number of retained transitions is bounded; the oldest is never dropped silently.
#[test]
fn rollback_is_bounded() {
    let (mut a, _b, ahw, _bhw) = pair();
    for _ in 0..CellularMesh::MAX_UNRESOLVED_ROLLBACKS {
        a.begin_send_message(&ahw, b"x").unwrap();
        a.rollback_outbound().unwrap();
    }
    a.begin_send_message(&ahw, b"x").unwrap();
    assert_eq!(
        a.rollback_outbound(),
        Err(CubeHashError::PendingTransactionExists)
    );
    assert!(a.has_pending_outbound());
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

/// The epoch hop is authenticated: forged, altered or replayed hops change nothing.
#[test]
fn epoch_hop_is_authenticated() {
    let (mut a, mut b, ahw, bhw) = pair();
    let good = a.hop_epoch_ratchet_tx(&ahw).unwrap();
    assert_eq!(good.epoch, 1);

    let mut forged = Vec::new();
    for field in 0..4 {
        let mut h = good.clone();
        match field {
            0 => h.eph_pub = [9u8; 32],
            1 => h.eph_pub[0] ^= 1,
            2 => h.hop_mac[31] ^= 1,
            _ => h.eph_pub = [0u8; 32],
        }
        forged.push(h);
    }
    for h in &forged {
        assert_eq!(
            b.hop_epoch_ratchet_rx(&bhw, h),
            Err(CubeHashError::AuthenticationFailed)
        );
        assert_eq!(b.epoch(), 0);
    }
    let mut wrong_epoch = good.clone();
    wrong_epoch.epoch = 2;
    assert_eq!(
        b.hop_epoch_ratchet_rx(&bhw, &wrong_epoch),
        Err(CubeHashError::ReplayDetected)
    );

    assert_eq!(b.hop_epoch_ratchet_rx(&bhw, &good), Ok(1));
    assert_eq!(
        b.hop_epoch_ratchet_rx(&bhw, &good),
        Err(CubeHashError::ReplayDetected)
    );
    let mut p = a.begin_send_message(&ahw, b"after hop").unwrap();
    let (pt, ack, _) = b.receive_authenticated(&bhw, &mut p).unwrap();
    assert_eq!(pt, b"after hop");
    a.commit_ack(&ahw, &ack).unwrap();
}

/// A hop from a peer with different keys is rejected.
#[test]
fn epoch_hop_from_another_session_is_rejected() {
    let (mut a, _b, ahw, _bhw) = pair();
    let (_a2, mut b2, _ahw2, bhw2) = pair();
    let hop = a.hop_epoch_ratchet_tx(&ahw).unwrap();
    assert_eq!(
        b2.hop_epoch_ratchet_rx(&bhw2, &hop),
        Err(CubeHashError::AuthenticationFailed)
    );
}
