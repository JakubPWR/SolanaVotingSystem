//! circom.rs — odczyt plikow .r1cs i .wtns (format binarny iden3) i obwod dla arkworks.
//!
//! Oba pliki: naglowek ("r1cs"/"wtns", wersja u32, liczba sekcji u32), potem sekcje
//! (typ u32, rozmiar u64, dane). Liczby ciala zapisane little-endian w postaci zwyklej
//! (nie Montgomery), po n8 bajtow.

use ark_ff::{BigInteger, PrimeField};
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, SynthesisError, Variable,
};
use std::collections::HashMap;
use std::sync::Arc;

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// Sekcje pliku iden3: typ -> (poczatek, dlugosc).
fn sections(data: &[u8], magic: &[u8; 4]) -> Result<HashMap<u32, (usize, usize)>, String> {
    if &data[0..4] != magic {
        return Err(format!("zly naglowek pliku (oczekiwano {:?})", std::str::from_utf8(magic).unwrap()));
    }
    let n = u32le(data, 8) as usize;
    let mut out = HashMap::new();
    let mut o = 12;
    for _ in 0..n {
        let typ = u32le(data, o);
        let size = u64le(data, o + 4) as usize;
        out.insert(typ, (o + 12, size));
        o += 12 + size;
    }
    Ok(out)
}

/// Sprawdza, ze modul ciala w pliku = rzad ciala skalarow krzywej F.
fn check_prime<F: PrimeField>(prime_le: &[u8]) -> Result<(), String> {
    let mut m = F::MODULUS.to_bytes_le();
    m.resize(prime_le.len(), 0);
    if m != prime_le {
        return Err("modul ciala w pliku nie zgadza sie z krzywa (obwod skompilowany z innym --prime?)".into());
    }
    Ok(())
}

pub type Lc<F> = Vec<(usize, F)>;

pub struct R1cs<F: PrimeField> {
    pub n_wires: usize,
    /// Liczba sygnalow publicznych (wyjscia + publiczne wejscia); druty 1..=n_public.
    pub n_public: usize,
    pub constraints: Vec<(Lc<F>, Lc<F>, Lc<F>)>,
}

pub fn read_r1cs<F: PrimeField>(data: &[u8]) -> Result<R1cs<F>, String> {
    let s = sections(data, b"r1cs")?;
    let (h, _) = *s.get(&1).ok_or("brak sekcji naglowka r1cs")?;
    let n8 = u32le(data, h) as usize;
    check_prime::<F>(&data[h + 4..h + 4 + n8])?;
    let mut o = h + 4 + n8;
    let n_wires = u32le(data, o) as usize;
    let n_pub_out = u32le(data, o + 4) as usize;
    let n_pub_in = u32le(data, o + 8) as usize;
    o += 12 + 4 + 8; // nPrvIn u32, nLabels u64
    let n_constraints = u32le(data, o) as usize;

    let (c, _) = *s.get(&2).ok_or("brak sekcji constraintow r1cs")?;
    let mut o = c;
    let read_lc = |o: &mut usize| -> Lc<F> {
        let n = u32le(data, *o) as usize;
        *o += 4;
        let mut lc = Vec::with_capacity(n);
        for _ in 0..n {
            let wire = u32le(data, *o) as usize;
            let coeff = F::from_le_bytes_mod_order(&data[*o + 4..*o + 4 + n8]);
            *o += 4 + n8;
            lc.push((wire, coeff));
        }
        lc
    };
    let mut constraints = Vec::with_capacity(n_constraints);
    for _ in 0..n_constraints {
        let a = read_lc(&mut o);
        let b = read_lc(&mut o);
        let cc = read_lc(&mut o);
        constraints.push((a, b, cc));
    }
    Ok(R1cs { n_wires, n_public: n_pub_out + n_pub_in, constraints })
}

pub fn read_wtns<F: PrimeField>(data: &[u8]) -> Result<Vec<F>, String> {
    let s = sections(data, b"wtns")?;
    let (h, _) = *s.get(&1).ok_or("brak sekcji naglowka wtns")?;
    let n8 = u32le(data, h) as usize;
    check_prime::<F>(&data[h + 4..h + 4 + n8])?;
    let n = u32le(data, h + 4 + n8) as usize;
    let (w, _) = *s.get(&2).ok_or("brak sekcji swiadka wtns")?;
    Ok((0..n)
        .map(|i| F::from_le_bytes_mod_order(&data[w + i * n8..w + (i + 1) * n8]))
        .collect())
}

/// Obwod vote.circom dla arkworks: drut 0 = stala 1, druty 1..=n_public = wejscia publiczne
/// (kolejnosc snarkjs: najpierw wyjscia, potem publiczne wejscia), reszta = swiadek prywatny.
#[derive(Clone)]
pub struct CircomCircuit<F: PrimeField> {
    pub r1cs: Arc<R1cs<F>>,
    pub witness: Arc<Vec<F>>,
}

impl<F: PrimeField> CircomCircuit<F> {
    pub fn public_inputs(&self) -> Vec<F> {
        self.witness[1..=self.r1cs.n_public].to_vec()
    }
}

impl<F: PrimeField> ConstraintSynthesizer<F> for CircomCircuit<F> {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        let n_public = self.r1cs.n_public;
        let mut vars = Vec::with_capacity(self.r1cs.n_wires);
        vars.push(Variable::One);
        for i in 1..self.r1cs.n_wires {
            let w = self.witness.get(i).copied();
            let v = if i <= n_public {
                cs.new_input_variable(|| w.ok_or(SynthesisError::AssignmentMissing))?
            } else {
                cs.new_witness_variable(|| w.ok_or(SynthesisError::AssignmentMissing))?
            };
            vars.push(v);
        }
        let to_lc = |lc: &Lc<F>| LinearCombination(lc.iter().map(|(wire, c)| (*c, vars[*wire])).collect());
        for (a, b, c) in &self.r1cs.constraints {
            cs.enforce_constraint(to_lc(a), to_lc(b), to_lc(c))?;
        }
        Ok(())
    }
}
