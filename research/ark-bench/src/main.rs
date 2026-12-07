//! ark-bench — Groth16 w arkworks na obwodzie vote.circom (krok 4a czesci badawczej).
//!
//! Po co: snarkjs nie obsluguje BLS12-377, wiec dla tej krzywej setup, dowod i weryfikacja
//! ida przez arkworks. Ten sam program liczy tez BN254 i BLS12-381, dzieki czemu trzy krzywe
//! porownujemy w jednej implementacji (a snarkjs vs arkworks to osobna os porownania).
//!
//! Wejscie: .r1cs z circom (--prime danej krzywej) i .wtns ze snarkjs (export-witness.ts).
//! Kazde uruchomienie = jedna krzywa i jeden tryb watkow (szczytowy RSS dotyczy wtedy
//! tylko tej konfiguracji).
//!
//! Uzycie (z katalogu glownego projektu):
//!   npm run bench:ark -- --curve bls12377 --threads multi --runs 30 --warmup 3 --label "..."
//!
//! Wynik: bench/results/<czas>_<krzywa>_ark_<watki>.jsonl (ten sam format co prove-bench.ts).
//! Uwaga do interpretacji: proveMs w arkworks obejmuje tez syntezę ukladu R1CS z pliku
//! (snarkjs ma ja gotowa w .zkey), a setup jest jednorazowy i losowy (circuit_specific_setup).

mod circom;
mod onchain_export;

use ark_ec::pairing::Pairing;
use ark_groth16::Groth16;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::{CanonicalSerialize, Compress};
use ark_snark::SNARK;
use ark_std::rand::{rngs::StdRng, SeedableRng};
use circom::{read_r1cs, read_wtns, CircomCircuit};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct Args {
    curve: String,
    threads: String,
    runs: usize,
    warmup: usize,
    setup_runs: usize,
    label: String,
    root: PathBuf,
    /// Krok 4b: zapis stalych BLS12-377 dla research/bls12377-onchain.
    export_onchain: Option<PathBuf>,
    /// Krok 4b: natywne mikropomiary BLS12-377 (JSON).
    micro: Option<PathBuf>,
}

fn parse_args() -> Args {
    let argv: Vec<String> = std::env::args().collect();
    let get = |name: &str, def: &str| -> String {
        argv.iter()
            .position(|a| a == &format!("--{name}"))
            .and_then(|i| argv.get(i + 1).cloned())
            .unwrap_or_else(|| def.to_string())
    };
    Args {
        curve: get("curve", "bls12377"),
        threads: get("threads", "multi"),
        runs: get("runs", "30").parse().expect("--runs"),
        warmup: get("warmup", "3").parse().expect("--warmup"),
        setup_runs: get("setup-runs", "3").parse().expect("--setup-runs"),
        label: get("label", ""),
        root: PathBuf::from(get("root", "../..")),
        export_onchain: Some(get("export-onchain", "")).filter(|s| !s.is_empty()).map(PathBuf::from),
        micro: Some(get("micro", "")).filter(|s| !s.is_empty()).map(PathBuf::from),
    }
}

/// Szczytowy RSS procesu w MB (macOS podaje bajty, Linux kilobajty).
fn max_rss_mb() -> f64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let v = ru.ru_maxrss as f64;
    if cfg!(target_os = "macos") { v / (1024.0 * 1024.0) } else { v / 1024.0 }
}

fn sh(cmd: &str, args: &[&str], dir: &Path) -> String {
    Command::new(cmd)
        .args(args)
        .current_dir(dir)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn cpu_model(root: &Path) -> String {
    let mac = sh("sysctl", &["-n", "machdep.cpu.brand_string"], root);
    if !mac.is_empty() {
        return mac;
    }
    fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("model name")).map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string()))
        .unwrap_or_default()
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

/// Wczytuje .r1cs i .wtns wariantu i sprawdza, ze swiadek spelnia wszystkie constrainty.
fn load_circuit<F: ark_ff::PrimeField>(a: &Args, dir: &str) -> Result<CircomCircuit<F>, String> {
    let build = a.root.join("circuits").join(dir);
    let r1cs_data = fs::read(build.join("vote.r1cs")).map_err(|e| format!("{}: {e}", build.join("vote.r1cs").display()))?;
    let wtns_path = build.join("bench.wtns");
    let wtns_data = fs::read(&wtns_path)
        .map_err(|e| format!("{}: {e} (uruchom: npm run bench:export-witness -- --curve {})", wtns_path.display(), a.curve))?;

    let r1cs = read_r1cs::<F>(&r1cs_data)?;
    let witness = read_wtns::<F>(&wtns_data)?;
    if witness.len() != r1cs.n_wires {
        return Err(format!("swiadek ma {} wartosci, obwod {} drutow", witness.len(), r1cs.n_wires));
    }
    let circuit = CircomCircuit { r1cs: Arc::new(r1cs), witness: Arc::new(witness) };
    let cs = ConstraintSystem::<F>::new_ref();
    circuit.clone().generate_constraints(cs.clone()).map_err(|e| e.to_string())?;
    if !cs.is_satisfied().map_err(|e| e.to_string())? {
        return Err("swiadek NIE spelnia constraintow obwodu".into());
    }
    Ok(circuit)
}

fn bench<E: Pairing>(a: &Args, dir: &str, label: &str, field_bytes: usize) -> Result<(), String> {
    let circuit = load_circuit::<E::ScalarField>(a, dir)?;
    let n_constraints = circuit.r1cs.constraints.len();
    let public = circuit.public_inputs();

    // Wyniki
    let results = a.root.join("bench").join("results");
    fs::create_dir_all(&results).map_err(|e| e.to_string())?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let out = results.join(format!("{stamp}_{}_ark_{}.jsonl", a.curve, a.threads));
    let mut f = OpenOptions::new().create(true).append(true).open(&out).map_err(|e| e.to_string())?;
    let mut write = |v: serde_json::Value| writeln!(f, "{v}").unwrap();

    let mut rng = StdRng::seed_from_u64(42);

    // Setup (jednorazowy w praktyce; tu kilka powtorzen dla stabilnosci)
    let mut setup_ms = Vec::new();
    let mut keys = None;
    for _ in 0..a.setup_runs.max(1) {
        let t = Instant::now();
        let (pk, vk) = Groth16::<E>::circuit_specific_setup(circuit.clone(), &mut rng).map_err(|e| e.to_string())?;
        setup_ms.push(ms(t));
        keys = Some((pk, vk));
    }
    let (pk, vk) = keys.unwrap();
    let pvk = Groth16::<E>::process_vk(&vk).map_err(|e| e.to_string())?;

    let size = |v: &dyn Fn(Compress) -> usize| (v(Compress::No), v(Compress::Yes));
    let (pk_u, pk_c) = size(&|c| pk.serialized_size(c));
    let (vk_u, vk_c) = size(&|c| vk.serialized_size(c));

    write(json!({
        "type": "meta",
        "startedAt": stamp,
        "label": a.label,
        "curve": a.curve,
        "curveLabel": label,
        "mode": "ark",
        "threads": a.threads,
        "runs": a.runs,
        "warmup": a.warmup,
        "machine": {
            "platform": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "cpuModel": cpu_model(&a.root),
            "logicalCores": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
            "rayonThreads": rayon::current_num_threads(),
        },
        "versions": { "arkworks": "0.4", "rustc": sh("rustc", &["--version"], &a.root) },
        "git": {
            "commit": sh("git", &["rev-parse", "--short", "HEAD"], &a.root),
            "branch": sh("git", &["rev-parse", "--abbrev-ref", "HEAD"], &a.root),
            "dirty": !sh("git", &["status", "--porcelain"], &a.root).is_empty(),
        },
        "circuit": { "constraints": n_constraints, "publicInputs": public.len() },
        "artifactBytes": { "pkUncompressed": pk_u, "pkCompressed": pk_c, "vkUncompressed": vk_u, "vkCompressed": vk_c },
        "g1Bytes": 2 * field_bytes, "g2Bytes": 4 * field_bytes, "proofBytes": 8 * field_bytes,
    }));
    for (i, s) in setup_ms.iter().enumerate() {
        write(json!({ "type": "run", "curve": a.curve, "mode": "ark-setup", "threads": a.threads, "run": i + 1, "warmup": false, "setupMs": s }));
    }

    println!(
        "{label} (arkworks) | watki {} ({} rayon) | {n_constraints} constraintow | setup mediana {:.0} ms",
        a.threads,
        rayon::current_num_threads(),
        { let mut s = setup_ms.clone(); s.sort_by(|x, y| x.partial_cmp(y).unwrap()); s[s.len() / 2] }
    );
    println!("Wyniki: {}\n", out.display());
    println!("   run     prove    verify     total   maxRSS[MB]");

    for i in 1..=(a.warmup + a.runs) {
        let c = circuit.clone();
        let t0 = Instant::now();
        let proof = Groth16::<E>::prove(&pk, c, &mut rng).map_err(|e| e.to_string())?;
        let prove = ms(t0);
        let t1 = Instant::now();
        let ok = Groth16::<E>::verify_with_processed_vk(&pvk, &public, &proof).map_err(|e| e.to_string())?;
        let verify = ms(t1);
        if !ok {
            return Err("dowod nie przeszedl weryfikacji — pomiar niewazny".into());
        }
        let warm = i <= a.warmup;
        let run = if warm { i } else { i - a.warmup };
        let rss = max_rss_mb();
        write(json!({
            "type": "run", "curve": a.curve, "mode": "ark", "threads": a.threads, "run": run, "warmup": warm,
            "proveMs": prove, "verifyMs": verify, "totalMs": prove + verify, "maxRssMB": rss,
            "proofBytesCompressed": proof.serialized_size(Compress::Yes),
            "proofBytesUncompressed": proof.serialized_size(Compress::No),
        }));
        let tag = if warm { format!("w{run}") } else { run.to_string() };
        println!("{tag:>6}{prove:>10.1}{verify:>10.1}{:>10.1}{rss:>13.1}", prove + verify);
    }
    println!("\nGotowe. Podsumowanie: npm run bench:aggregate");
    Ok(())
}

fn main() {
    let a = parse_args();
    if a.threads == "single" {
        rayon::ThreadPoolBuilder::new().num_threads(1).build_global().expect("rayon");
    } else if a.threads != "multi" {
        eprintln!("--threads: multi albo single");
        std::process::exit(1);
    }
    // Krok 4b: tryby pomocnicze dla BLS12-377
 if a.export_onchain.is_some() || a.micro.is_some() {
        // Mikropomiary w jednym watku (program on-chain tez liczy w jednym watku)
        let _ = rayon::ThreadPoolBuilder::new().num_threads(1).build_global();
        let r = load_circuit::<ark_bls12_377::Fr>(&a, "build-bls12377").and_then(|c| {
            if let Some(p) = &a.export_onchain {
                onchain_export::export_constants(c.clone(), p)?;
            }
            if let Some(p) = &a.micro {
                onchain_export::micro(c, p)?;
            }
            Ok(())
        });
        if let Err(e) = r {
            eprintln!("BLAD: {e}");
            std::process::exit(1);
        }
        return;
    }

    let r = match a.curve.as_str() {
        "bn254" => bench::<ark_bn254::Bn254>(&a, "build", "BN254", 32),
        "bls12381" => bench::<ark_bls12_381::Bls12_381>(&a, "build-bls12381", "BLS12-381", 48),
        "bls12377" => bench::<ark_bls12_377::Bls12_377>(&a, "build-bls12377", "BLS12-377", 48),
        other => Err(format!("nieznana krzywa {other} (bn254 | bls12381 | bls12377)")),
    };
    if let Err(e) = r {
        eprintln!("BLAD: {e}");
        std::process::exit(1);
    }
}
