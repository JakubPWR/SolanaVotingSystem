//! bls-spike — test wykonalnosci (krok 3a czesci badawczej).
//!
//! Pytanie: czy program zbudowany na solana-program 1.18 (jak voting-zk, Anchor 0.30.1)
//! moze wolac syscalle BLS12-381 z SIMD-0388 na walidatorze Agave 4.x, jesli zadeklarujemy
//! je samodzielnie (`extern "C"`), bez podnoszenia SDK?
//!
//! Instrukcje (pierwszy bajt danych):
//!   0 — parowanie: e(G1, G2) * e(-G1, G2) == 1           (czy syscall parowania dziala)
//!   1 — MUL(2, G1) == ADD(G1, G1) == 2*G1 z off-chain   (czy dziala group_op i kodowanie skalara)
//!   2 — pelna weryfikacja Groth16 prawdziwego dowodu     (koszt CU jak w cast_vote)
//!   3 — to samo z zepsutym wejsciem publicznym          (musi zakonczyc sie bledem)
//!
//! Kazdy etap loguje pozostale CU (`sol_log_compute_units`), z ktorych klient liczy koszt.
//! Stale (klucz, dowod, generatory) sa w constants.rs, generowanym przez
//! scripts/bench/gen-bls-spike-constants.ts.

use solana_program::{
    account_info::AccountInfo, entrypoint::ProgramResult, log::sol_log_compute_units, msg,
    program_error::ProgramError, pubkey::Pubkey,
};

mod constants;
use constants::*;

// --- Stale z SIMD-0388 ---

/// Parowanie, kodowanie big-endian.
const BLS12_381_BE: u64 = 4 | 0x80;
/// Operacje na G1, kodowanie big-endian.
const BLS12_381_G1_BE: u64 = 5 | 0x80;
const OP_ADD: u64 = 0;
const OP_MUL: u64 = 2;

const G1_LEN: usize = 96;
const G2_LEN: usize = 192;
/// Wynik parowania: element Fq12 = 12 x 48 B.
const GT_LEN: usize = 576;

/// Modul ciala bazowego Fq (big-endian), do negacji punktu G1.
const P_BE: [u8; 48] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

// --- Wlasna deklaracja syscalli (SDK 1.18 ich nie zna) ---
// Sygnatury jak w solana-define-syscall 5.x:
//   sol_curve_group_op(curve_id, group_op, left, right, result) -> u64
//   sol_curve_pairing_map(curve_id, num_pairs, g1_points, g2_points, result) -> u64
// 0 = sukces.

#[cfg(target_os = "solana")]
extern "C" {
    fn sol_curve_group_op(curve_id: u64, group_op: u64, left: *const u8, right: *const u8, result: *mut u8) -> u64;
    fn sol_curve_pairing_map(curve_id: u64, num_pairs: u64, g1: *const u8, g2: *const u8, result: *mut u8) -> u64;
}

// Poza SBF (cargo check / testy na hoscie) syscalle nie istnieja.
#[cfg(not(target_os = "solana"))]
unsafe fn sol_curve_group_op(_: u64, _: u64, _: *const u8, _: *const u8, _: *mut u8) -> u64 {
    1
}
#[cfg(not(target_os = "solana"))]
unsafe fn sol_curve_pairing_map(_: u64, _: u64, _: *const u8, _: *const u8, _: *mut u8) -> u64 {
    1
}

// --- Kody bledow ---

const ERR_GROUP_OP: u32 = 1;
const ERR_PAIRING: u32 = 2;
const ERR_INVALID_PROOF: u32 = 3;
const ERR_MISMATCH: u32 = 4;

fn fail(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

/// Loguje nazwe etapu i pozostale CU (klient liczy roznice miedzy kolejnymi logami).
fn checkpoint(name: &str) {
    msg!("etap: {}", name);
    sol_log_compute_units();
}

// --- Operacje na krzywej ---

/// scalar * point. Kolejnosc argumentow jak w sol_curve_group_op dla Curve25519: najpierw skalar.
fn g1_mul(scalar: &[u8; 32], point: &[u8; G1_LEN]) -> Result<[u8; G1_LEN], ProgramError> {
    let mut out = [0u8; G1_LEN];
    let rc = unsafe { sol_curve_group_op(BLS12_381_G1_BE, OP_MUL, scalar.as_ptr(), point.as_ptr(), out.as_mut_ptr()) };
    if rc != 0 {
        msg!("sol_curve_group_op(MUL) zwrocil {}", rc);
        return Err(fail(ERR_GROUP_OP));
    }
    Ok(out)
}

fn g1_add(a: &[u8; G1_LEN], b: &[u8; G1_LEN]) -> Result<[u8; G1_LEN], ProgramError> {
    let mut out = [0u8; G1_LEN];
    let rc = unsafe { sol_curve_group_op(BLS12_381_G1_BE, OP_ADD, a.as_ptr(), b.as_ptr(), out.as_mut_ptr()) };
    if rc != 0 {
        msg!("sol_curve_group_op(ADD) zwrocil {}", rc);
        return Err(fail(ERR_GROUP_OP));
    }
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

/// Czy iloczyn parowan n par == 1 (jedynka Fq12 w BE: 575 zer i 0x01).
fn pairing_is_one(g1s: &[u8], g2s: &[u8], n: u64) -> Result<bool, ProgramError> {
    let mut out = vec![0u8; GT_LEN];
    let rc = unsafe { sol_curve_pairing_map(BLS12_381_BE, n, g1s.as_ptr(), g2s.as_ptr(), out.as_mut_ptr()) };
    if rc != 0 {
        msg!("sol_curve_pairing_map zwrocil {}", rc);
        return Err(fail(ERR_PAIRING));
    }
    Ok(out[GT_LEN - 1] == 1 && out[..GT_LEN - 1].iter().all(|b| *b == 0))
}

// --- Instrukcje ---

fn pairing_sanity() -> ProgramResult {
    let mut g1s = Vec::with_capacity(2 * G1_LEN);
    g1s.extend_from_slice(&G1_GEN);
    g1s.extend_from_slice(&G1_GEN_NEG);
    let mut g2s = Vec::with_capacity(2 * G2_LEN);
    g2s.extend_from_slice(&G2_GEN);
    g2s.extend_from_slice(&G2_GEN);

    checkpoint("przed parowaniem (2 pary)");
    let ok = pairing_is_one(&g1s, &g2s, 2)?;
    checkpoint("po parowaniu (2 pary)");
    if !ok {
        msg!("e(G1,G2)*e(-G1,G2) != 1");
        return Err(fail(ERR_MISMATCH));
    }
    msg!("OK: syscall parowania BLS12-381 dziala");
    Ok(())
}

fn group_sanity() -> ProgramResult {
    let mut two = [0u8; 32];
    two[31] = 2;

    checkpoint("przed MUL");
    let m = g1_mul(&two, &G1_GEN)?;
    checkpoint("po MUL, przed ADD");
    let a = g1_add(&G1_GEN, &G1_GEN)?;
    checkpoint("po ADD");

    if a != G1_GEN_DOUBLE {
        msg!("ADD(G1,G1) != 2*G1 z off-chain: zle kodowanie punktow");
        return Err(fail(ERR_MISMATCH));
    }
    if m != G1_GEN_DOUBLE {
        msg!("MUL(2,G1) != 2*G1: inna kolejnosc argumentow albo kodowanie skalara (LE?)");
        return Err(fail(ERR_MISMATCH));
    }
    msg!("OK: MUL i ADD na G1 zgodne z off-chain");
    Ok(())
}

/// e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
fn verify(tamper: bool) -> ProgramResult {
    let mut inputs = PUBLIC_INPUTS;
    if tamper {
        inputs[0][31] ^= 1;
    }

    checkpoint("start weryfikacji");
    // vk_x = IC[0] + sum(IC[i+1] * input[i])
    let mut vk_x = VK_IC[0];
    for (i, input) in inputs.iter().enumerate() {
        let scaled = g1_mul(input, &VK_IC[i + 1])?;
        vk_x = g1_add(&vk_x, &scaled)?;
    }
    checkpoint("po vk_x (4 x MUL + 4 x ADD)");

    let a_neg = g1_neg(&PROOF_A);
    let mut g1s = Vec::with_capacity(4 * G1_LEN);
    let mut g2s = Vec::with_capacity(4 * G2_LEN);
    for (p, q) in [
        (&a_neg, &PROOF_B),
        (&VK_ALPHA_G1, &VK_BETA_G2),
        (&vk_x, &VK_GAMMA_G2),
        (&PROOF_C, &VK_DELTA_G2),
    ] {
        g1s.extend_from_slice(p);
        g2s.extend_from_slice(q);
    }
    checkpoint("po negacji A i buforach, przed parowaniem (4 pary)");

    let ok = pairing_is_one(&g1s, &g2s, 4)?;
    checkpoint("po parowaniu (4 pary)");

    if !ok {
        msg!("dowod NIEWAZNY");
        return Err(fail(ERR_INVALID_PROOF));
    }
    msg!("OK: dowod Groth16 BLS12-381 wazny");
    Ok(())
}

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub fn process_instruction(_program_id: &Pubkey, _accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    match data.first() {
        Some(0) => pairing_sanity(),
        Some(1) => group_sanity(),
        Some(2) => verify(false),
        Some(3) => verify(true),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
