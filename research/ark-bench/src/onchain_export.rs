//! onchain_export.rs — dane dla research/bls12377-onchain (krok 4b).
//!
//! 1. `export_constants`: klucz weryfikacyjny, prawdziwy dowod i wejscia publiczne BLS12-377
//!    jako stale Rust (serializacja arkworks, nieskompresowana) dla programu on-chain.
//! 2. `micro`: natywne czasy podstawowych operacji i calej weryfikacji. Jesli weryfikacja
//!    on-chain nie zmiesci sie w limicie CU, koszt szacujemy z proporcji:
//!    CU(weryfikacja) ~ CU(operacja on-chain) * czas(weryfikacja) / czas(operacja) natywnie.

use ark_bls12_377::{Bls12_377, Fq, Fq12, Fr, G1Affine, G1Projective};
use ark_ec::pairing::{MillerLoopOutput, Pairing};
use ark_ec::{AffineRepr, CurveGroup, Group};
use ark_ff::{Field, One, PrimeField};
use ark_groth16::Groth16;
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use ark_std::rand::{rngs::StdRng, SeedableRng};
use serde_json::json;
use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Instant;

use crate::circom::CircomCircuit;

fn bytes<T: CanonicalSerialize>(x: &T) -> Vec<u8> {
    let mut v = Vec::new();
    x.serialize_uncompressed(&mut v).unwrap();
    v
}

fn rust_bytes(out: &mut String, name: &str, b: &[u8]) {
    writeln!(out, "pub const {name}: [u8; {}] = [", b.len()).unwrap();
    for chunk in b.chunks(16) {
        let row: Vec<String> = chunk.iter().map(|x| format!("0x{x:02x}")).collect();
        writeln!(out, "    {},", row.join(", ")).unwrap();
    }
    writeln!(out, "];\n").unwrap();
}

pub fn export_constants(circuit: CircomCircuit<Fr>, path: &std::path::Path) -> Result<(), String> {
    let mut rng = StdRng::seed_from_u64(42);
    let (pk, vk) = Groth16::<Bls12_377>::circuit_specific_setup(circuit.clone(), &mut rng).map_err(|e| e.to_string())?;
    let public = circuit.public_inputs();
    let proof = Groth16::<Bls12_377>::prove(&pk, circuit, &mut rng).map_err(|e| e.to_string())?;
    let pvk = Groth16::<Bls12_377>::process_vk(&vk).map_err(|e| e.to_string())?;
    if !Groth16::<Bls12_377>::verify_with_processed_vk(&pvk, &public, &proof).map_err(|e| e.to_string())? {
        return Err("dowod nie przechodzi weryfikacji off-chain".into());
    }

    let mut s = String::new();
    s.push_str("//! constants.rs — AUTO-WYGENEROWANY przez research/ark-bench (--export-onchain).\n");
    s.push_str("//! NIE EDYTUJ RECZNIE. Serializacja arkworks 0.4, nieskompresowana, BLS12-377.\n\n");
    writeln!(s, "pub const N_PUBLIC: usize = {};\n", public.len()).unwrap();
    rust_bytes(&mut s, "VK_ALPHA_G1", &bytes(&vk.alpha_g1));
    rust_bytes(&mut s, "VK_BETA_G2", &bytes(&vk.beta_g2));
    rust_bytes(&mut s, "VK_GAMMA_G2", &bytes(&vk.gamma_g2));
    rust_bytes(&mut s, "VK_DELTA_G2", &bytes(&vk.delta_g2));
    for (i, p) in vk.gamma_abc_g1.iter().enumerate() {
        rust_bytes(&mut s, &format!("VK_IC_{i}"), &bytes(p));
    }
    writeln!(s, "pub const VK_IC: [&[u8]; {}] = [{}];\n", vk.gamma_abc_g1.len(),
        (0..vk.gamma_abc_g1.len()).map(|i| format!("&VK_IC_{i}")).collect::<Vec<_>>().join(", ")).unwrap();
    rust_bytes(&mut s, "PROOF_A", &bytes(&proof.a));
    rust_bytes(&mut s, "PROOF_B", &bytes(&proof.b));
    rust_bytes(&mut s, "PROOF_C", &bytes(&proof.c));
    for (i, x) in public.iter().enumerate() {
        rust_bytes(&mut s, &format!("INPUT_{i}"), &bytes(x));
    }
    writeln!(s, "pub const INPUTS: [&[u8]; {}] = [{}];\n", public.len(),
        (0..public.len()).map(|i| format!("&INPUT_{i}")).collect::<Vec<_>>().join(", ")).unwrap();

    std::fs::write(path, s).map_err(|e| e.to_string())?;
    println!("Zapisano {} (dowod BLS12-377 zweryfikowany off-chain)", path.display());
    Ok(())
}

/// Sredni czas jednej operacji w nanosekundach (n powtorzen, po rozgrzewce).
fn time_ns<F: FnMut()>(n: usize, mut f: F) -> f64 {
    for _ in 0..(n / 10).max(1) {
        f();
    }
    let t = Instant::now();
    for _ in 0..n {
        f();
    }
    t.elapsed().as_nanos() as f64 / n as f64
}

/// Natywne mikropomiary (jeden watek) — te same operacje co instrukcje programu on-chain.
pub fn micro(circuit: CircomCircuit<Fr>, out: &std::path::Path) -> Result<(), String> {
    let mut rng = StdRng::seed_from_u64(7);
    let (pk, vk) = Groth16::<Bls12_377>::circuit_specific_setup(circuit.clone(), &mut rng).map_err(|e| e.to_string())?;
    let public = circuit.public_inputs();
    let proof = Groth16::<Bls12_377>::prove(&pk, circuit, &mut rng).map_err(|e| e.to_string())?;

    let a = vk.alpha_g1.x().copied().unwrap_or(Fq::from(3u64));
    let b = vk.alpha_g1.y().copied().unwrap_or(Fq::from(5u64));
    let ml = Bls12_377::multi_miller_loop([proof.a], [proof.b]).0;
    let f12: Fq12 = ml;

    // Weryfikacja liczona tak samo jak w programie on-chain
    let verify = || {
        let mut vk_x: G1Projective = vk.gamma_abc_g1[0].into_group();
        for (i, x) in public.iter().enumerate() {
            vk_x += vk.gamma_abc_g1[i + 1].mul_bigint(x.into_bigint());
        }
        let ml = Bls12_377::multi_miller_loop(
            [proof.a, (-vk_x).into_affine(), -proof.c, -vk.alpha_g1],
            [proof.b, vk.gamma_g2, vk.delta_g2, vk.beta_g2],
        );
        Bls12_377::final_exponentiation(ml).unwrap().0 == Fq12::one()
    };
    if !verify() {
        return Err("weryfikacja w postaci on-chain nie przechodzi".into());
    }

    let g: G1Projective = G1Affine::generator().into_group();
    let r = json!({
        "type": "micro",
        "curve": "bls12377",
        "note": "ns na operacje, jeden watek",
        "fqMulNs": time_ns(200_000, || { black_box(black_box(a) * black_box(b)); }),
        "fqInverseNs": time_ns(20_000, || { black_box(black_box(a).inverse()); }),
        "fq12MulNs": time_ns(20_000, || { black_box(black_box(f12) * black_box(f12)); }),
        "fq12SquareNs": time_ns(20_000, || { black_box(black_box(f12).square()); }),
        "g1DoubleNs": time_ns(100_000, || { let _ = black_box(black_box(g).double()); }),
        "g1AddNs": time_ns(100_000, || { let _ = black_box(black_box(g) + black_box(g.double())); }),
        "millerLoop1Ns": time_ns(500, || { let _ = black_box(Bls12_377::multi_miller_loop([proof.a], [proof.b])); }),
        "millerLoop4Ns": time_ns(200, || { let _ = black_box(Bls12_377::multi_miller_loop(
            [proof.a, proof.a, proof.a, proof.a], [proof.b, proof.b, proof.b, proof.b])); }),
        "finalExpNs": time_ns(200, || { black_box(Bls12_377::final_exponentiation(MillerLoopOutput(black_box(ml)))); }),
        "finalExpBaseNs": time_ns(200, || { black_box(Bls12_377::final_exponentiation(MillerLoopOutput(Fq12::from_base_prime_field(black_box(a))))); }),
        "validateProofNs": time_ns(200, || {
            use ark_serialize::CanonicalDeserialize;
            let (pa, pb, pc) = (bytes(&proof.a), bytes(&proof.b), bytes(&proof.c));
            let _ = black_box(G1Affine::deserialize_uncompressed(&pa[..]).unwrap());
            let _ = black_box(ark_bls12_377::G2Affine::deserialize_uncompressed(&pb[..]).unwrap());
            let _ = black_box(G1Affine::deserialize_uncompressed(&pc[..]).unwrap());
        }),
        "verifyNs": time_ns(200, || { black_box(verify()); }),
    });
    std::fs::write(out, format!("{r}\n")).map_err(|e| e.to_string())?;
    println!("Mikropomiary natywne zapisane: {}\n{}", out.display(), serde_json::to_string_pretty(&r).unwrap());
    Ok(())
}
