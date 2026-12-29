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

/// Ile bajtow adresu Poll trafia do `vote_id`.
///
/// 31 bajtow = 248 bitow < r (~2^254), wiec wynik jest zawsze poprawnym elementem
/// pola bez redukcji modulo. Pelne 32 bajty moglyby przekroczyc r.
///
/// Wczesniej bylo 7 bajtow (56 bitow): dwa glosowania o adresach z tym samym
/// poczatkiem mialy ten sam vote_id, czyli ten sam nullifier wyborcy (laczenie
/// wyborcow miedzy glosowaniami) i wzajemnie wazne dowody (przenoszenie glosow).
/// Celowe dobranie takiego adresu wymagalo ~2^56 prob; teraz ~2^248.
pub const VOTE_ID_BYTES: usize = 31;

/// Liczy `vote_id` z adresu Poll PDA: pierwsze 31 bajtow adresu jako liczba big-endian.
/// MUSI odpowiadac klientowi: `voteIdFromPoll` w scripts/vote-id.ts.
pub fn vote_id_from_poll(poll: &Pubkey) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[32 - VOTE_ID_BYTES..].copy_from_slice(&poll.to_bytes()[..VOTE_ID_BYTES]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vote_id_to_31_bajtow_adresu_big_endian() {
        let bytes: [u8; 32] = core::array::from_fn(|i| (i as u8) + 1); // 0x01..0x20
        let id = vote_id_from_poll(&Pubkey::new_from_array(bytes));
        assert_eq!(id[0], 0, "najstarszy bajt zerowy — wynik < 2^248 < r");
        assert_eq!(&id[1..], &bytes[..31]);
    }

    #[test]
    fn porownanie_bajtow_big_endian_dziala_jak_porownanie_liczb() {
        // r - 1 < r, r == r (odrzucone), r + 1 > r (odrzucone)
        let mut r_minus_1 = BN254_SCALAR_MODULUS;
        r_minus_1[31] -= 1;
        let mut r_plus_1 = BN254_SCALAR_MODULUS;
        r_plus_1[31] += 1;
        assert!(r_minus_1 < BN254_SCALAR_MODULUS);
        assert!(!(BN254_SCALAR_MODULUS < BN254_SCALAR_MODULUS));
        assert!(!(r_plus_1 < BN254_SCALAR_MODULUS));
        assert!(!([0xff; 32] < BN254_SCALAR_MODULUS));
    }

    #[test]
    fn dlugosc_wejscia_parowania_to_4_pary_g1_g2() {
        assert_eq!(PAIRING_INPUT_LEN, 4 * (64 + 128));
    }

    #[test]
    fn negacja_punktu_dwa_razy_daje_ten_sam_punkt() {
        assert_ne!(negate_g1(&VK_ALPHA_G1), VK_ALPHA_G1);
        assert_eq!(negate_g1(&negate_g1(&VK_ALPHA_G1)), VK_ALPHA_G1);
        // punkt w nieskonczonosci (0, 0) zostaje bez zmian
        assert_eq!(negate_g1(&[0u8; 64]), [0u8; 64]);
    }

    #[test]
    fn vote_id_zawsze_mniejszy_od_modulu_pola() {
        let id = vote_id_from_poll(&Pubkey::new_from_array([0xff; 32]));
        assert!(id < BN254_SCALAR_MODULUS);
    }

    #[test]
    fn adresy_rozne_dopiero_po_7_bajcie_maja_rozne_vote_id() {
        // Dokladnie przypadek, ktory przy 7 bajtach dawal kolizje
        let mut a = [0xab; 32];
        let mut b = [0xab; 32];
        a[20] = 0x01;
        b[20] = 0x02;
        assert_ne!(
            vote_id_from_poll(&Pubkey::new_from_array(a)),
            vote_id_from_poll(&Pubkey::new_from_array(b))
        );
    }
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

/// Wejscie parowania: 4 pary (punkt G1 = 64 B, punkt G2 = 128 B).
const PAIRING_INPUT_LEN: usize = 768;

/// Wynik syscalla, gdy iloczyn parowan == 1 (dowod wazny): liczba 1 na 32 bajtach big-endian.
const PAIRING_SUCCESS: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
];

/// Weryfikuje dowod Groth16:
///   e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
///
/// `public_inputs` w kolejnosci snarkjs (najpierw outputs, potem public inputs):
///   [nullifier, vote_commitment, merkle_root, vote_id]
pub fn verify_proof(proof_bytes: &[u8; 256], public_inputs: &[[u8; 32]; N_PUBLIC]) -> Result<bool> {
    // Krok 0: kazde wejscie publiczne musi byc < r.
    //
    // Syscall mnozenia (alt_bn128_multiplication) przyjmuje dowolna 32-bajtowa liczbe
    // i liczy ja modulo r, bo r * P = 0 dla kazdego punktu. Wejscia x i x + k*r daja
    // wiec to samo vk_x i ten sam dowod przechodzi. Program uzywa jednak SUROWYCH
    // bajtow nullifiera jako seeda PDA konta nullifiera: x + r to inny adres, wiec bez
    // tego sprawdzenia wyborca moglby glosowac kilka razy: x + k*r miesci sie w 32 bajtach
    // dla k = 0..4 (r ~ 0,19 * 2^256), a przy malym x takze dla k = 5.
    // To samo dla vote_commitment: commitment + r przechodzi, ale nie da sie go ujawnic.
    // Tablice bajtow big-endian tej samej dlugosci porownuja sie jak liczby.
    for input in public_inputs.iter() {
        require!(*input < BN254_SCALAR_MODULUS, VotingError::PublicInputOutOfField);
    }

    let proof = Groth16Proof::from_bytes(proof_bytes);

    // Krok 1: vk_x = IC[0] + sum( IC[i+1] * input[i] )
    let mut vk_x = VK_IC[0];
    for (ic, input) in VK_IC[1..].iter().zip(public_inputs.iter()) {
        let scaled = g1_mul(ic, input)?;
        vk_x = g1_add(&vk_x, &scaled)?;
    }

    // Krok 2: negacja A
    let proof_a_neg = negate_g1(&proof.proof_a);

    // Krok 3: parowanie 4 par (G1, G2)
    let mut pairing_input = Vec::with_capacity(PAIRING_INPUT_LEN);
    pairing_input.extend_from_slice(&proof_a_neg);
    pairing_input.extend_from_slice(&proof.proof_b);
    pairing_input.extend_from_slice(&VK_ALPHA_G1);
    pairing_input.extend_from_slice(&VK_BETA_G2);
    pairing_input.extend_from_slice(&vk_x);
    pairing_input.extend_from_slice(&VK_GAMMA_G2);
    pairing_input.extend_from_slice(&proof.proof_c);
    pairing_input.extend_from_slice(&VK_DELTA_G2);

    let result = alt_bn128_pairing(&pairing_input).map_err(|_| error!(VotingError::CryptoError))?;

    Ok(result.as_slice() == PAIRING_SUCCESS.as_slice())
}
