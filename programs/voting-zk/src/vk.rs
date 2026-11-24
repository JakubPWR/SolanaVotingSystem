//! vk.rs — weryfikacja dowodu Groth16 na krzywej BN254 (alt_bn128).
//!
//! Dane (klucz weryfikacyjny) sa w `vk_constants.rs`, generowanym przez
//! `circuits/setup-circuit.sh`. Ten plik zawiera tylko logike i nie zmienia sie
//! po ponownym trusted setupie.

use anchor_lang::prelude::*;
use solana_program::alt_bn128::prelude::*;

use crate::errors::VotingError;
use crate::vk_constants::*;

// --- Struktura dowodu Groth16 (256 bajtow z klienta) ---

pub struct Groth16Proof {
    pub proof_a: [u8; 64],  // G1
    pub proof_b: [u8; 128], // G2
    pub proof_c: [u8; 64],  // G1
}

impl Groth16Proof {
    pub fn from_bytes(data: &[u8; 256]) -> Self {
        let mut proof_a = [0u8; 64];
        let mut proof_b = [0u8; 128];
        let mut proof_c = [0u8; 64];
        proof_a.copy_from_slice(&data[0..64]);
        proof_b.copy_from_slice(&data[64..192]);
        proof_c.copy_from_slice(&data[192..256]);
        Self { proof_a, proof_b, proof_c }
    }
}

/// r — rzad pola skalarow BN254 (big-endian). Wszystkie sygnaly obwodu i wejscia
/// Poseidona sa elementami tego pola, wiec musza byc < r.
/// r = 21888242871839275222246405745257275088548364400416034343698204186575808495617
pub const BN254_SCALAR_MODULUS: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29,
    0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91,
    0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

// --- vote_id: wiaze dowod z konkretnym glosowaniem ---

/// Liczy `vote_id` z adresu Poll PDA.
/// MUSI odpowiadac klientowi (app/src/index.ts):
///   BigInt("0x" + pollPda.toBuffer().toString("hex").slice(0, 14))
/// czyli pierwsze 7 bajtow adresu jako liczba big-endian.
pub fn vote_id_from_poll(poll: &Pubkey) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[25..].copy_from_slice(&poll.to_bytes()[..7]);
    out
}

// --- Operacje na punktach G1 (syscalle Solany) ---

fn to_g1(bytes: &[u8]) -> Result<[u8; 64]> {
    require!(bytes.len() == 64, VotingError::CryptoError);
    let mut out = [0u8; 64];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// point * scalar. Syscall przyjmuje jeden bufor: punkt (64B) || skalar (32B).
fn g1_mul(point: &[u8; 64], scalar: &[u8; 32]) -> Result<[u8; 64]> {
    let mut input = [0u8; 96];
    input[..64].copy_from_slice(point);
    input[64..].copy_from_slice(scalar);
    let out = alt_bn128_multiplication(&input).map_err(|_| error!(VotingError::CryptoError))?;
    to_g1(&out)
}

/// a + b. Syscall przyjmuje jeden bufor: punkt A (64B) || punkt B (64B).
fn g1_add(a: &[u8; 64], b: &[u8; 64]) -> Result<[u8; 64]> {
    let mut input = [0u8; 128];
    input[..64].copy_from_slice(a);
    input[64..].copy_from_slice(b);
    let out = alt_bn128_addition(&input).map_err(|_| error!(VotingError::CryptoError))?;
    to_g1(&out)
}

/// (x, y) -> (x, p - y), p = modul pola bazowego BN254.
fn negate_g1(point: &[u8; 64]) -> [u8; 64] {
    // p = 21888242871839275222246405745257275088696311157297823662689037894645226208583
    let p: [u8; 32] = [
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29,
        0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
        0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d,
        0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
    ];
    let mut result = [0u8; 64];
    result[..32].copy_from_slice(&point[..32]);
    // Punkt w nieskonczonosci (0,0) zostaje bez zmian
    if point[32..].iter().all(|b| *b == 0) {
        return result;
    }
    let y = &point[32..64];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let diff = (p[i] as u16).wrapping_sub(y[i] as u16).wrapping_sub(borrow);
        result[32 + i] = diff as u8;
        borrow = if diff > 0xFF { 1 } else { 0 };
    }
    result
}

// --- Glowna funkcja weryfikacji ---

/// Weryfikuje dowod Groth16:
///   e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
///
/// `public_inputs` w kolejnosci snarkjs (najpierw outputs, potem public inputs):
///   [nullifier, vote_commitment, merkle_root, vote_id]
pub fn verify_proof(proof_bytes: &[u8; 256], public_inputs: &[[u8; 32]; N_PUBLIC]) -> Result<bool> {
    let proof = Groth16Proof::from_bytes(proof_bytes);

    // Krok 1: vk_x = IC[0] + sum( IC[i+1] * input[i] )
    let mut vk_x = VK_IC[0];
    for (i, input) in public_inputs.iter().enumerate() {
        let scaled = g1_mul(&VK_IC[i + 1], input)?;
        vk_x = g1_add(&vk_x, &scaled)?;
    }

    // Krok 2: negacja A
    let proof_a_neg = negate_g1(&proof.proof_a);

    // Krok 3: parowanie 4 par (G1, G2)
    let mut pairing_input = Vec::with_capacity(4 * (64 + 128));
    pairing_input.extend_from_slice(&proof_a_neg);
    pairing_input.extend_from_slice(&proof.proof_b);
    pairing_input.extend_from_slice(&VK_ALPHA_G1);
    pairing_input.extend_from_slice(&VK_BETA_G2);
    pairing_input.extend_from_slice(&vk_x);
    pairing_input.extend_from_slice(&VK_GAMMA_G2);
    pairing_input.extend_from_slice(&proof.proof_c);
    pairing_input.extend_from_slice(&VK_DELTA_G2);

    let result = alt_bn128_pairing(&pairing_input).map_err(|_| error!(VotingError::CryptoError))?;

    // 32 bajty; ostatni == 1 gdy iloczyn parowan == 1 (dowod wazny)
    Ok(result.len() == 32 && result[31] == 1 && result[..31].iter().all(|b| *b == 0))
}
