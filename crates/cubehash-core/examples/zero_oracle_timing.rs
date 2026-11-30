//! Dudect-style timing comparison for `decrypt_zero_oracle` (Welch t-test, interleaved samples).
//!
//! `cargo run --release -p cubehash-core --example zero_oracle_timing [samples]`
//!
//! This is a measurement, not a proof: |t| > 4.5 is evidence of a leak, a small |t| is only
//! absence of evidence on this machine.

use cubehash_core::{
    CellularMesh, CombiningFn, HoneyProfile, MeshConfig, PayloadMode, ReceiveOutcome,
    ThreeCubeCustody, TimeAlgorithm, VirtualHardwareEnclave, WirePacket,
};
use std::hint::black_box;
use std::time::Instant;

fn welch(a: &[f64], b: &[f64]) -> f64 {
    let stat = |v: &[f64]| {
        let m = v.iter().sum::<f64>() / v.len() as f64;
        let var = v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (v.len() as f64 - 1.0);
        (m, var / v.len() as f64)
    };
    let ((ma, va), (mb, vb)) = (stat(a), stat(b));
    (ma - mb) / (va + vb).sqrt()
}

fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    s[s.len() / 2]
}

/// Drops the slowest 10% (interrupts, page faults).
fn crop(v: &[f64]) -> Vec<f64> {
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    s.truncate(s.len() * 9 / 10);
    s
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);
    let cfg = MeshConfig::standard();
    let custody = ThreeCubeCustody::generate(
        TimeAlgorithm::HybridTriMix,
        CombiningFn::FeistelNonLinear,
        cfg.quorum_select,
        cfg.consume_for_next,
    )
    .unwrap();

    for size in [64usize, 65_536] {
        let ahw = VirtualHardwareEnclave::random().unwrap();
        let bhw = VirtualHardwareEnclave::random().unwrap();
        let evil = VirtualHardwareEnclave::random().unwrap();
        let (mut a, mut b) =
            CellularMesh::new_paired(cfg.clone(), custody.clone(), &ahw, &bhw).unwrap();
        let payload = vec![0x41u8; size];
        let good = a.begin_send_message(&ahw, &payload).unwrap();

        let mut mac = good.clone();
        mac.packet_mac[0] ^= 1;
        let mut seq = good.clone();
        seq.sequence += 5;
        let mut body = good.clone();
        if let PayloadMode::ArbitraryCiphertext { ciphertext } = &mut body.payload_mode {
            ciphertext[0] ^= 1;
        }
        let mut tmr = good.clone();
        for (x, y) in tmr
            .wire_cube
            .partial_256b
            .iter_mut()
            .zip(tmr.wire_cube.partial_1000b.iter_mut())
        {
            *x ^= 0xFF;
            *y ^= 0xFF;
        }
        let mut dh = good.clone();
        dh.ratchet_pub = [0u8; 32];

        // (name, packet, wrong hardware?)
        let classes: [(&str, &WirePacket, bool); 6] = [
            ("bad MAC only", &mac, false),
            ("bad ciphertext body", &body, false),
            ("bad sequence", &seq, false),
            ("unrecoverable TMR", &tmr, false),
            ("non-contributory DH", &dh, false),
            ("wrong hardware", &mac, true),
        ];
        let mut times: Vec<Vec<f64>> = vec![Vec::with_capacity(n); classes.len()];
        for round in 0..n + 50 {
            for k in 0..classes.len() {
                let i = (k + round) % classes.len();
                let (_, pkt, wrong) = classes[i];
                let hw = if wrong { &evil } else { &bhw };
                let t = Instant::now();
                let out = black_box(b.decrypt_zero_oracle(
                    hw,
                    black_box(pkt),
                    HoneyProfile::ChatPlaintext,
                ));
                let el = t.elapsed().as_nanos() as f64 / 1000.0;
                assert!(matches!(out, ReceiveOutcome::HoneyDeception { .. }));
                if round >= 50 {
                    times[i].push(el);
                }
            }
        }
        println!("payload {size} B, {n} samples per class (reference: bad MAC only)");
        let reference = crop(&times[0]);
        for (i, (name, _, _)) in classes.iter().enumerate() {
            let c = crop(&times[i]);
            println!(
                "  {name:<22} median {:>8.1} us  ratio {:.3}  t {:>8.2}",
                median(&c),
                median(&c) / median(&reference),
                welch(&c, &reference)
            );
        }
    }
}
