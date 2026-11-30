use serde::{Deserialize, Serialize};

use crate::kernel::{
    add_mod, affine, arm_axis, fisher_yates, gather_nibbles, mod_inverse, next_coprime,
    scatter_nibbles, sub_mod, unaffine, window_slot,
};
use crate::primitives::{hmac_sha256_parts, whitened_stream};

/// Discrete 3D coordinate inside the `D x D x D` cube storage space (`Section 4.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Coord3D {
    pub x: u32,
    pub y: u32,
    pub z: u32,
}

/// Manages 3D keyed spiral placement, `O(W * K)` windowed lookup, and provably bijective
/// epoch hopping across coordinates and sub-matrix nibbles (`Section 4.1`).
#[derive(Debug, Clone)]
pub struct SpiralSpace {
    pub space_dim: u32,
    pub spiral_coeffs: [u32; 3],
}

impl SpiralSpace {
    /// Creates a spiral coordinate engine for a `space_dim^3` grid.
    pub fn new(space_dim: u32, spiral_coeffs: [u32; 3]) -> Self {
        Self {
            space_dim: space_dim.max(16),
            spiral_coeffs,
        }
    }

    /// Places `slot_index` onto a keyed 3D spiral arm for `epoch`.
    pub fn spiral_arm_coord(&self, epoch_key: &[u8; 32], epoch: u64, slot_index: usize) -> Coord3D {
        let d = self.space_dim as u64;
        let idx = slot_index as u64;
        let arm_digest = hmac_sha256_parts(
            epoch_key,
            &[b"spiral-arm", &epoch.to_le_bytes(), &idx.to_le_bytes()],
        );
        let jx = u64::from_le_bytes(arm_digest[0..8].try_into().unwrap());
        let jy = u64::from_le_bytes(arm_digest[8..16].try_into().unwrap());
        let jz = u64::from_le_bytes(arm_digest[16..24].try_into().unwrap());

        let [cx, cy, cz] = self.spiral_coeffs;
        let base = Coord3D {
            x: arm_axis(idx, cx, jx, d),
            y: arm_axis(idx, cy, jy, d),
            z: arm_axis(idx, cz, jz, d),
        };
        self.hop_coord_bijective(epoch_key, epoch, base)
    }

    /// Applies a provably invertible 1-to-1 (bijective) keyed permutation across `[0, space_dim)^3`.
    ///
    /// Bijectivity holds for coordinates inside the cube; axes are reduced modulo `space_dim`.
    pub fn hop_coord_bijective(&self, epoch_key: &[u8; 32], epoch: u64, coord: Coord3D) -> Coord3D {
        let d = self.space_dim as u64;
        let p = self.derive_bijection_params(epoch_key, epoch);

        // Layer 1: modular affine transform per axis with multipliers coprime to `space_dim`.
        let x1 = affine(p.ax, coord.x, p.bx, d);
        let y1 = affine(p.ay, coord.y, p.by, d);
        let z1 = affine(p.az, coord.z, p.bz, d);

        // Layer 2: triangular Feistel cross-axis mixing (guaranteed bijective).
        let x2 = add_mod(x1, mix_pair(&p.mix_key, 1, y1, z1, d), d);
        let y2 = add_mod(y1, mix_pair(&p.mix_key, 2, x2, z1, d), d);
        let z2 = add_mod(z1, mix_pair(&p.mix_key, 3, x2, y2, d), d);

        Coord3D {
            x: x2,
            y: y2,
            z: z2,
        }
    }

    /// Exact mathematical inverse of [`Self::hop_coord_bijective`].
    pub fn unhop_coord_bijective(
        &self,
        epoch_key: &[u8; 32],
        epoch: u64,
        hopped: Coord3D,
    ) -> Coord3D {
        let d = self.space_dim as u64;
        let p = self.derive_bijection_params(epoch_key, epoch);
        let (hx, hy, hz) = (
            hopped.x % self.space_dim,
            hopped.y % self.space_dim,
            hopped.z % self.space_dim,
        );

        // Inverse Layer 2 in reverse order.
        let z1 = sub_mod(hz, mix_pair(&p.mix_key, 3, hx, hy, d), d);
        let y1 = sub_mod(hy, mix_pair(&p.mix_key, 2, hx, z1, d), d);
        let x1 = sub_mod(hx, mix_pair(&p.mix_key, 1, y1, z1, d), d);

        // Inverse Layer 1 using modular multiplicative inverses.
        Coord3D {
            x: unaffine(p.ax_inv, x1, p.bx, d),
            y: unaffine(p.ay_inv, y1, p.by, d),
            z: unaffine(p.az_inv, z1, p.bz, d),
        }
    }

    /// Generates a keyed Fisher-Yates bijection over `n_nibbles` (default `250`).
    pub fn nibble_permutation(epoch_key: &[u8; 32], epoch: u64, n_nibbles: usize) -> Vec<usize> {
        let mut stream = vec![0u8; n_nibbles * 4];
        whitened_stream(epoch_key, &epoch.to_le_bytes(), &mut stream);
        fisher_yates(n_nibbles, &stream)
    }

    /// Permutes all 4-bit nibbles of `bytes` in-place via a bijective epoch permutation.
    pub fn permute_nibbles(bytes: &mut [u8], epoch_key: &[u8; 32], epoch: u64) {
        let perm = Self::nibble_permutation(epoch_key, epoch, bytes.len() * 2);
        let mut out = vec![0u8; bytes.len()];
        scatter_nibbles(bytes, &perm, &mut out);
        bytes.copy_from_slice(&out);
    }

    /// Exact inverse of [`Self::permute_nibbles`].
    pub fn unpermute_nibbles(bytes: &mut [u8], epoch_key: &[u8; 32], epoch: u64) {
        let perm = Self::nibble_permutation(epoch_key, epoch, bytes.len() * 2);
        let mut out = vec![0u8; bytes.len()];
        gather_nibbles(bytes, &perm, &mut out);
        bytes.copy_from_slice(&out);
    }

    /// Scans only a `window` slice along the keyed spiral arm (`O(W * K)` instead of `O(N * K)`).
    /// Returns the matching slot index and number of candidate slots inspected.
    pub fn search_spiral_window(
        &self,
        coords: &[Coord3D],
        epoch_key: &[u8; 32],
        epoch: u64,
        start_slot: usize,
        window: usize,
        target: Coord3D,
    ) -> (Option<usize>, usize) {
        if coords.is_empty() || window == 0 {
            return (None, 0);
        }
        let n = coords.len();
        let steps = window.min(n);
        let mut inspected = 0usize;
        for offset in 0..steps {
            let slot = window_slot(start_slot, offset, n);
            inspected += 1;
            let expected = self.spiral_arm_coord(epoch_key, epoch, slot);
            if coords[slot] == target && expected == target {
                return (Some(slot), inspected);
            }
        }
        (None, inspected)
    }

    fn derive_bijection_params(&self, epoch_key: &[u8; 32], epoch: u64) -> BijectionParams {
        let d = self.space_dim as u64;
        let seed = hmac_sha256_parts(epoch_key, &[b"coord-bijection", &epoch.to_le_bytes()]);
        let word = |i: usize| u32::from_le_bytes(seed[i..i + 4].try_into().unwrap()) as u64;

        let ax = next_coprime(word(0), d);
        let ay = next_coprime(word(4), d);
        let az = next_coprime(word(8), d);

        BijectionParams {
            ax,
            ay,
            az,
            ax_inv: mod_inverse(ax, d),
            ay_inv: mod_inverse(ay, d),
            az_inv: mod_inverse(az, d),
            bx: word(12) % d,
            by: word(16) % d,
            bz: word(20) % d,
            mix_key: seed,
        }
    }
}

struct BijectionParams {
    ax: u64,
    ay: u64,
    az: u64,
    ax_inv: u64,
    ay_inv: u64,
    az_inv: u64,
    bx: u64,
    by: u64,
    bz: u64,
    mix_key: [u8; 32],
}

fn mix_pair(key: &[u8; 32], tag: u8, u: u32, v: u32, modulus: u64) -> u64 {
    let mut msg = [0u8; 9];
    msg[0] = tag;
    msg[1..5].copy_from_slice(&u.to_le_bytes());
    msg[5..9].copy_from_slice(&v.to_le_bytes());
    let digest = hmac_sha256_parts(key, &[&msg]);
    u64::from_le_bytes(digest[0..8].try_into().unwrap()) % modulus
}
