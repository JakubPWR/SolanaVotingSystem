//! vk/bls12_381.rs — weryfikacja Groth16 na krzywej BLS12-381 (syscalle SIMD-0388).
//!
//! Wlaczane feature `curve-bls12-381` (czesc badawcza pracy). Program jest budowany
//! na solana-program 1.18, ktore nie zna tych syscalli, wiec deklarujemy je sami
//! (`extern "C"`). Walidator Agave 4.x rozwiazuje je po nazwie przy ladowaniu programu.
//! Wykonalnosc sprawdzil test research/bls-spike (krok 3a).
//!
//! Kodowanie (SIMD-0388, big-endian, nieskompresowane):
//!   G1 = x || y (po 48 B), G2 = x.c1 || x.c0 || y.c1 || y.c0 (po 48 B), skalar = 32 B BE.

use anchor_lang::prelude::*;

use super::cu_checkpoint;
use crate::errors::VotingError;
use crate::vk_constants_bls12_381::*;

const G1_LEN: usize = 96;
const G2_LEN: usize = 192;
/// Wynik parowania: element Fq12 = 12 x 48 B.
const GT_LEN: usize = 576;

/// Dlugosc dowodu: A (G1, 96 B) + B (G2, 192 B) + C (G1, 96 B).
pub const PROOF_LEN: usize = 2 * G1_LEN + G2_LEN;

/// Identyfikatory krzywych z SIMD-0388 (0x80 = big-endian).
const BLS12_381_BE: u64 = 4 | 0x80; // parowanie
const BLS12_381_G1_BE: u64 = 5 | 0x80; // operacje na G1
const OP_ADD: u64 = 0;
const OP_MUL: u64 = 2;

/// Modul ciala bazowego Fq (big-endian), do negacji punktu G1.
const P_BE: [u8; 48] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

/// Jedynka Fq12 w kodowaniu BE: 575 zer i 0x01 (SIMD-0388).
const GT_ONE: [u8; GT_LEN] = {
    let mut one = [0u8; GT_LEN];
    one[GT_LEN - 1] = 1;
    one
};

// Sygnatury jak w solana-define-syscall 5.x; 0 = sukces.
#[cfg(target_os = "solana")]
extern "C" {
    fn sol_curve_group_op(curve_id: u64, group_op: u64, left: *const u8, right: *const u8, result: *mut u8) -> u64;
    fn sol_curve_pairing_map(curve_id: u64, num_pairs: u64, g1: *const u8, g2: *const u8, result: *mut u8) -> u64;
}

// Poza SBF (cargo test na hoscie) syscalli nie ma.
#[cfg(not(target_os = "solana"))]
unsafe fn sol_curve_group_op(_: u64, _: u64, _: *const u8, _: *const u8, _: *mut u8) -> u64 {
    1
}
#[cfg(not(target_os = "solana"))]
unsafe fn sol_curve_pairing_map(_: u64, _: u64, _: *const u8, _: *const u8, _: *mut u8) -> u64 {
    1
}

/// scalar * point (najpierw skalar, jak w sol_curve_group_op dla Curve25519).
fn g1_mul(scalar: &[u8; 32], point: &[u8; G1_LEN]) -> Result<[u8; G1_LEN]> {
    let mut out = [0u8; G1_LEN];
    let rc = unsafe { sol_curve_group_op(BLS12_381_G1_BE, OP_MUL, scalar.as_ptr(), point.as_ptr(), out.as_mut_ptr()) };
    require!(rc == 0, VotingError::CryptoError);
    Ok(out)
}

fn g1_add(a: &[u8; G1_LEN], b: &[u8; G1_LEN]) -> Result<[u8; G1_LEN]> {
    let mut out = [0u8; G1_LEN];
    let rc = unsafe { sol_curve_group_op(BLS12_381_G1_BE, OP_ADD, a.as_ptr(), b.as_ptr(), out.as_mut_ptr()) };
    require!(rc == 0, VotingError::CryptoError);
    Ok(out)
}

/// (x, y) -> (x, p - y). Punkt w nieskonczonosci (flaga 0x40 w bajcie 0) zostaje bez zmian.
fn g1_neg(point: &[u8; G1_LEN]) -> [u8; G1_LEN] {
    if point[0] & 0x40 != 0 {
        return *point;
    }
    let mut out = *point;
    let mut borrow: u16 = 0;
    for i in (0..48).rev() {
        let diff = (P_BE[i] as u16).wrapping_sub(point[48 + i] as u16).wrapping_sub(borrow);
        out[48 + i] = diff as u8;
        borrow = if diff > 0xFF { 1 } else { 0 };
    }
    out
}

/// Weryfikuje dowod Groth16:
///   e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
///
/// `public_inputs` w kolejnosci snarkjs: [nullifier, vote_commitment, merkle_root, vote_id].
pub fn verify_proof(proof_bytes: &[u8; PROOF_LEN], public_inputs: &[[u8; 32]; N_PUBLIC]) -> Result<bool> {
    cu_checkpoint("etap: weryfikacja start");

    let mut proof_a = [0u8; G1_LEN];
    proof_a.copy_from_slice(&proof_bytes[..G1_LEN]);
    let proof_b = &proof_bytes[G1_LEN..G1_LEN + G2_LEN];
    let proof_c = &proof_bytes[G1_LEN + G2_LEN..];

    // Krok 1: vk_x = IC[0] + sum( IC[i+1] * input[i] )
    let mut vk_x = VK_IC[0];
    for (i, input) in public_inputs.iter().enumerate() {
        let scaled = g1_mul(input, &VK_IC[i + 1])?;
        vk_x = g1_add(&vk_x, &scaled)?;
    }
    cu_checkpoint("etap: po vk_x");

    // Krok 2: negacja A i bufory par (na stercie — stos SBF ma 4 KB na ramke)
    let a_neg = g1_neg(&proof_a);
    let mut g1s = Vec::with_capacity(4 * G1_LEN);
    let mut g2s = Vec::with_capacity(4 * G2_LEN);
    g1s.extend_from_slice(&a_neg);
    g2s.extend_from_slice(proof_b);
    g1s.extend_from_slice(&VK_ALPHA_G1);
    g2s.extend_from_slice(&VK_BETA_G2);
    g1s.extend_from_slice(&vk_x);
    g2s.extend_from_slice(&VK_GAMMA_G2);
    g1s.extend_from_slice(proof_c);
    g2s.extend_from_slice(&VK_DELTA_G2);
    cu_checkpoint("etap: przed parowaniem");

    // Krok 3: iloczyn 4 parowan
    let mut result = vec![0u8; GT_LEN];
    let rc = unsafe { sol_curve_pairing_map(BLS12_381_BE, 4, g1s.as_ptr(), g2s.as_ptr(), result.as_mut_ptr()) };
    require!(rc == 0, VotingError::CryptoError);
    cu_checkpoint("etap: po parowaniu");

    // Porownanie calego bloku naraz (memcmp). Petla bajt po bajcie kosztowala
    // ok. 5,7 tys. CU (pomiar w kroku 3a).
    Ok(result[..] == GT_ONE[..])
}
