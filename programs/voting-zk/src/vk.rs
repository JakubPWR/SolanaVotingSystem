//! vk.rs — weryfikacja dowodu Groth16: czesc wspolna i wybor krzywej.
//!
//! Krzywa wybiera cargo feature (czesc badawcza pracy):
//!   - domyslnie BN254 (alt_bn128): vk/bn254.rs + vk_constants.rs (setup-circuit.sh),
//!   - `curve-bls12-381`: vk/bls12_381.rs + vk_constants_bls12_381.rs (SIMD-0388).
//! Feature `bench-cu` loguje pozostale CU na granicach etapow weryfikacji.
//!
//! Dane (klucz weryfikacyjny) sa w plikach generowanych. Logika nie zmienia sie
//! po ponownym trusted setupie.

use anchor_lang::prelude::*;

#[cfg(not(feature = "curve-bls12-381"))]
mod bn254;
#[cfg(not(feature = "curve-bls12-381"))]
pub use bn254::{verify_proof, PROOF_LEN};

#[cfg(feature = "curve-bls12-381")]
mod bls12_381;
#[cfg(feature = "curve-bls12-381")]
pub use bls12_381::{verify_proof, PROOF_LEN};

/// Pomiar CU (feature `bench-cu`): log nazwy etapu i pozostalych CU.
/// Klient liczy koszt etapu jako roznice miedzy kolejnymi logami. Bez feature: nic.
/// `name` musi zaczynac sie od "etap: " (tak szuka go scripts/bench/onchain-bench.ts).
#[inline(always)]
pub fn cu_checkpoint(_name: &str) {
    #[cfg(feature = "bench-cu")]
    {
        solana_program::log::sol_log(_name);
        solana_program::log::sol_log_compute_units();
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
