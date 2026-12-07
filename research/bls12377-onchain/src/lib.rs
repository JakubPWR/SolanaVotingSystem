//! bls12377-onchain — krok 4b czesci badawczej.
//!
//! Pytanie: ile kosztowalaby weryfikacja dowodu Groth16 na krzywej BLS12-377 na Solanie,
//! ktora nie ma dla tej krzywej syscalli? Program liczy wszystko sam (arkworks 0.4
//! skompilowany na SBF), bez pomocy walidatora.
//!
//! Instrukcje (pierwszy bajt danych):
//!   0 — pelna weryfikacja: vk_x, petla Millera (4 pary), potegowanie koncowe.
//!       Dowod deserializowany bez walidacji punktow (walidacje mierzy instrukcja 8).
//!       Oczekiwanie: przekroczenie limitu 1,4 mln CU; logi pokazuja, dokad doszla.
//!   1..7 — mikropomiary pojedynczych operacji (koszt CU/operacje), z ktorych przy braku
//!          pelnego wyniku szacujemy koszt calej weryfikacji (patrz scripts/bench/bls12377-onchain.ts).
//!   8 — walidacja punktow dowodu (na krzywej + w podgrupie), czyli to, co robi bezpieczny weryfikator.
//!
//! Kazdy etap loguje "etap: ..." i pozostale CU.
//!
//! Stos SBF ma 4 KB na ramke funkcji, dlatego handlery i etapy weryfikacji sa osobnymi
//! funkcjami (#[inline(never)]), a duze wartosci leza na stercie (Box). Funkcja
//! `final_exponentiation` z arkworks 0.4 i tak ma ramke ok. 5 KB (blad przy budowaniu),
//! wiec potegowanie koncowe konczy sie naruszeniem stosu — to wynik pomiaru, nie blad programu.

use ark_bls12_377::{Bls12_377, Fq, Fq12, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::pairing::{MillerLoopOutput, Pairing};
use ark_ec::{AffineRepr, CurveGroup, Group};
use ark_ff::{Field, One, PrimeField};
use ark_serialize::CanonicalDeserialize;
use core::hint::black_box;
use solana_program::{
    account_info::AccountInfo, entrypoint::ProgramResult, log::sol_log_compute_units, msg,
    program_error::ProgramError, pubkey::Pubkey,
};

mod constants;
use constants::*;

// --- Sterta 256 KB (domyslnie 32 KB); klient wysyla ComputeBudget requestHeapFrame(256 KB) ---

const HEAP_BYTES: usize = 256 * 1024;

#[cfg(all(target_os = "solana", feature = "custom-heap"))]
#[global_allocator]
static ALLOC: solana_program::entrypoint::BumpAllocator = solana_program::entrypoint::BumpAllocator {
    start: solana_program::entrypoint::HEAP_START_ADDRESS as usize,
    len: HEAP_BYTES,
};

// --- Pomocnicze ---

fn cp(name: &str) {
    msg!("etap: {}", name);
    sol_log_compute_units();
}

fn g1(b: &[u8]) -> G1Affine {
    G1Affine::deserialize_uncompressed_unchecked(b).expect("G1")
}
fn g2(b: &[u8]) -> G2Affine {
    G2Affine::deserialize_uncompressed_unchecked(b).expect("G2")
}
fn fr(b: &[u8]) -> Fr {
    Fr::deserialize_uncompressed_unchecked(b).expect("Fr")
}

/// Dwa niezerowe elementy Fq do mikropomiarow (wspolrzedne alpha).
#[inline(never)]
fn sample_fq() -> (Fq, Fq) {
    let p = g1(&VK_ALPHA_G1);
    (*p.x().expect("x"), *p.y().expect("y"))
}

// --- Instrukcje ---

/// Punkty weryfikacji na stercie (stos SBF: 4 KB na ramke funkcji).
struct Points {
    a: G1Affine,
    b: G2Affine,
    c: G1Affine,
    alpha: G1Affine,
    beta: G2Affine,
    gamma: G2Affine,
    delta: G2Affine,
}

#[inline(never)]
fn load_points() -> Box<Points> {
    Box::new(Points {
        a: g1(&PROOF_A),
        b: g2(&PROOF_B),
        c: g1(&PROOF_C),
        alpha: g1(&VK_ALPHA_G1),
        beta: g2(&VK_BETA_G2),
        gamma: g2(&VK_GAMMA_G2),
        delta: g2(&VK_DELTA_G2),
    })
}

#[inline(never)]
fn compute_vk_x() -> Box<G1Affine> {
    let mut vk_x: G1Projective = g1(VK_IC[0]).into_group();
    for (i, input) in INPUTS.iter().enumerate() {
        vk_x += g1(VK_IC[i + 1]).mul_bigint(fr(input).into_bigint());
    }
    Box::new(vk_x.into_affine())
}

#[inline(never)]
fn miller_4(p: &Points, vk_x: &G1Affine) -> Box<MillerLoopOutput<Bls12_377>> {
    Box::new(Bls12_377::multi_miller_loop(
        [p.a, -*vk_x, -p.c, -p.alpha],
        [p.b, p.gamma, p.delta, p.beta],
    ))
}

#[inline(never)]
fn final_exp_is_one(ml: &MillerLoopOutput<Bls12_377>) -> Option<bool> {
    Bls12_377::final_exponentiation(*ml).map(|fe| fe.0 == Fq12::one())
}

/// e(A, B) * e(-vk_x, gamma) * e(-C, delta) * e(-alpha, beta) == 1
#[inline(never)]
fn verify_full() -> ProgramResult {
    cp("start");
    let p = load_points();
    cp("po deserializacji (bez walidacji)");
    let vk_x = compute_vk_x();
    cp("po vk_x");
    let ml = miller_4(&p, &vk_x);
    cp("po petli Millera (4 pary)");
    let ok = final_exp_is_one(&ml).ok_or(ProgramError::Custom(2))?;
    cp("po potegowaniu koncowym");
    if !ok {
        msg!("dowod NIEWAZNY");
        return Err(ProgramError::Custom(3));
    }
    msg!("OK: dowod Groth16 BLS12-377 wazny (czysty kod SBF)");
    Ok(())
}

const N_FQ_MUL: usize = 100;
const N_FQ12: usize = 5;
const N_G1: usize = 20;
const N_INV: usize = 5;

#[inline(never)]
fn micro_fq_mul() -> ProgramResult {
    let (a, b) = sample_fq();
    cp("fq_mul start");
    let mut x = a;
    for _ in 0..N_FQ_MUL {
        x = black_box(x) * b;
    }
    cp("fq_mul koniec");
    let _ = black_box(x);
    msg!("ops: {}", N_FQ_MUL);
    Ok(())
}

#[inline(never)]
fn sample_fq12() -> Fq12 {
    let (a, b) = sample_fq();
    Fq12::from_base_prime_field(a) + Fq12::from_base_prime_field(b).double()
}

#[inline(never)]
fn micro_fq12_mul() -> ProgramResult {
    let f = sample_fq12();
    let g = f.square();
    cp("fq12_mul start");
    let mut x = f;
    for _ in 0..N_FQ12 {
        x = black_box(x) * g;
    }
    cp("fq12_mul koniec");
    let _ = black_box(x);
    msg!("ops: {}", N_FQ12);
    Ok(())
}

#[inline(never)]
fn micro_fq12_square() -> ProgramResult {
    let f = sample_fq12();
    cp("fq12_square start");
    let mut x = f;
    for _ in 0..N_FQ12 {
        x = black_box(x).square();
    }
    cp("fq12_square koniec");
    let _ = black_box(x);
    msg!("ops: {}", N_FQ12);
    Ok(())
}

#[inline(never)]
fn micro_g1() -> ProgramResult {
    let g = G1Affine::generator().into_group();
    let h = g.double();
    cp("g1_double start");
    let mut x = g;
    for _ in 0..N_G1 {
        x = black_box(x).double();
    }
    cp("g1_double koniec / g1_add start");
    let mut y = g;
    for _ in 0..N_G1 {
        y = black_box(y) + h;
    }
    cp("g1_add koniec");
    let _ = black_box((x, y));
    msg!("ops: {}", N_G1);
    Ok(())
}

#[inline(never)]
fn micro_fq_inverse() -> ProgramResult {
    let (a, _) = sample_fq();
    cp("fq_inverse start");
    let mut x = a;
    for _ in 0..N_INV {
        x = black_box(x).inverse().expect("niezerowy");
    }
    cp("fq_inverse koniec");
    let _ = black_box(x);
    msg!("ops: {}", N_INV);
    Ok(())
}

#[inline(never)]
fn micro_miller_1() -> ProgramResult {
    let a = g1(&PROOF_A);
    let b = g2(&PROOF_B);
    cp("miller_1 start");
    let ml = Bls12_377::multi_miller_loop([a], [b]);
    cp("miller_1 koniec");
    let _ = black_box(ml);
    Ok(())
}

#[inline(never)]
fn micro_final_exp() -> ProgramResult {
    let (a, _) = sample_fq();
    cp("final_exp start");
    let fe = Bls12_377::final_exponentiation(MillerLoopOutput(Fq12::from_base_prime_field(a)));
    cp("final_exp koniec");
    let _ = black_box(fe);
    Ok(())
}

#[inline(never)]
fn validate_proof() -> ProgramResult {
    cp("walidacja start");
    let a = G1Affine::deserialize_uncompressed(&PROOF_A[..]).map_err(|_| ProgramError::Custom(4))?;
    cp("walidacja: A (G1) koniec");
    let b = G2Affine::deserialize_uncompressed(&PROOF_B[..]).map_err(|_| ProgramError::Custom(4))?;
    cp("walidacja: B (G2) koniec");
    let c = G1Affine::deserialize_uncompressed(&PROOF_C[..]).map_err(|_| ProgramError::Custom(4))?;
    cp("walidacja: C (G1) koniec");
    let _ = black_box((a, b, c));
    Ok(())
}

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub fn process_instruction(_program_id: &Pubkey, _accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    match data.first() {
        Some(0) => verify_full(),
        Some(1) => micro_fq_mul(),
        Some(2) => micro_fq12_mul(),
        Some(3) => micro_fq12_square(),
        Some(4) => micro_g1(),
        Some(5) => micro_fq_inverse(),
        Some(6) => micro_miller_1(),
        Some(7) => micro_final_exp(),
        Some(8) => validate_proof(),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
