#!/usr/bin/env bash
# setup-circuit.sh
# Kompilacja circuit Circom i konfiguracja trusted setup (Powers of Tau)
# Uruchomienie: bash circuits/setup-circuit.sh
#
# Wymagania:
#   - circom 2.0+     (cargo install circom)
#   - snarkjs 0.7+    (npm install -g snarkjs)
#   - Node.js 18+

set -e

CIRCUIT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$CIRCUIT_DIR/build"
CIRCUIT_NAME="vote"

echo "=== Konfiguracja circuit ZK dla systemu glosowania ==="
echo "Circuit: $CIRCUIT_DIR/$CIRCUIT_NAME.circom"
echo "Build:   $BUILD_DIR"
echo ""

mkdir -p "$BUILD_DIR"
cd "$CIRCUIT_DIR"

# ---------- Krok 1: Instalacja zaleznosci ----------
echo "[1/8] Instalacja circomlib..."
if [ ! -d "node_modules/circomlib" ]; then
  npm install circomlib
fi

# ---------- Krok 2: Kompilacja circuit ----------
echo "[2/8] Kompilacja $CIRCUIT_NAME.circom..."
circom "$CIRCUIT_NAME.circom" \
  -l "$CIRCUIT_DIR/.." \
  --r1cs \
  --wasm \
  --sym \
  --output "$BUILD_DIR"
echo "Wygenerowano:"
echo "  $BUILD_DIR/$CIRCUIT_NAME.r1cs"
echo "  $BUILD_DIR/${CIRCUIT_NAME}_js/$CIRCUIT_NAME.wasm"
echo ""

# Przenies wasm do build/
cp "$BUILD_DIR/${CIRCUIT_NAME}_js/$CIRCUIT_NAME.wasm" "$BUILD_DIR/$CIRCUIT_NAME.wasm"

# ---------- Krok 3: Powers of Tau (Phase 1) ----------
echo "[3/8] Pobieranie Powers of Tau (Phase 1)..."
# Oficjalny plik ptau od Hermez (~170MB, N=2^17 > ~10320 constraints)
PTAU_FILE="$BUILD_DIR/pot17_final.ptau"
# Usun uszkodzony / niepelny plik (np. strone bledu zamiast ptau)
if [ -f "$PTAU_FILE" ] && [ "$(wc -c < "$PTAU_FILE")" -lt 1000000 ]; then
  echo "Plik ptau jest uszkodzony (za maly) — usuwam i pobieram ponownie."
  rm -f "$PTAU_FILE"
fi
if [ ! -f "$PTAU_FILE" ]; then
  echo "Pobieranie pot17_final.ptau z Hermez Ceremony..."
  if ! curl -fL -o "$PTAU_FILE" \
    "https://storage.googleapis.com/zkevm/ptau/powersOfTau28_hez_final_17.ptau"; then
    rm -f "$PTAU_FILE"
    echo ""
    echo "Pobieranie nie powiodlo sie — generuje lokalny ptau 2^14 (TYLKO DO TESTOW)."
    echo "Obwod ma ~11830 ograniczen < 16384 = 2^14, wiec ten rozmiar wystarczy."
    PTAU_FILE="$BUILD_DIR/pot14_local.ptau"
    if [ ! -f "$PTAU_FILE" ]; then
      snarkjs powersoftau new bn128 14 "$BUILD_DIR/pot14_0000.ptau" -v
      snarkjs powersoftau contribute \
        "$BUILD_DIR/pot14_0000.ptau" "$BUILD_DIR/pot14_0001.ptau" \
        --name="Local dev" -e="$(date +%s)-$RANDOM-$RANDOM" -v
      snarkjs powersoftau prepare phase2 \
        "$BUILD_DIR/pot14_0001.ptau" "$PTAU_FILE" -v
    else
      echo "pot14_local.ptau juz istnieje — uzywam go."
    fi
  fi
else
  echo "pot17_final.ptau juz istnieje — pomijam pobieranie."
fi
echo ""

# ---------- Krok 4: Phase 2 Setup ----------
echo "[4/8] Phase 2 — inicjalizacja (groth16 setup)..."
snarkjs groth16 setup \
  "$BUILD_DIR/$CIRCUIT_NAME.r1cs" \
  "$PTAU_FILE" \
  "$BUILD_DIR/${CIRCUIT_NAME}_0000.zkey"

# ---------- Krok 5: Ceremonia (produkcja) ----------
echo "[5/8] Dodawanie entropii do zkey..."
# UWAGA: W produkcji wykonaj pelna ceremonie z wieloma uczestnikami!
# Ta komenda sluzy tylko do testow lokalnych.
echo "DEVELOPER TEST ONLY — nie uzyj w produkcji!" | \
  snarkjs zkey contribute \
    "$BUILD_DIR/${CIRCUIT_NAME}_0000.zkey" \
    "$BUILD_DIR/${CIRCUIT_NAME}_0001.zkey" \
    --name="Contributor 1" \
    -v

snarkjs zkey beacon \
  "$BUILD_DIR/${CIRCUIT_NAME}_0001.zkey" \
  "$BUILD_DIR/$CIRCUIT_NAME.zkey" \
  0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  10

# ---------- Krok 6: Weryfikacja zkey ----------
echo "[6/8] Weryfikacja zkey..."
snarkjs zkey verify \
  "$BUILD_DIR/$CIRCUIT_NAME.r1cs" \
  "$PTAU_FILE" \
  "$BUILD_DIR/$CIRCUIT_NAME.zkey"

# ---------- Krok 7: Export verification key ----------
echo "[7/8] Export klucza weryfikacji (vk.json)..."
snarkjs zkey export verificationkey \
  "$BUILD_DIR/$CIRCUIT_NAME.zkey" \
  "$BUILD_DIR/verification_key.json"

cat "$BUILD_DIR/verification_key.json"
echo ""

# ---------- Krok 8: Generowanie kodu Rust vk_constants.rs ----------
echo "[8/8] Generowanie vk_constants.rs dla programu Solana..."
VK_JSON="$BUILD_DIR/verification_key.json" \
VK_OUT="$CIRCUIT_DIR/../programs/voting-zk/src/vk_constants.rs" \
node - <<'JS'
const fs = require("fs");
const vk = JSON.parse(fs.readFileSync(process.env.VK_JSON, "utf8"));

// Element pola -> 32 bajty big-endian (format syscalli alt_bn128)
function be32(s) {
  const h = BigInt(s).toString(16).padStart(64, "0");
  const out = [];
  for (let i = 0; i < 32; i++) out.push("0x" + h.slice(i * 2, i * 2 + 2));
  return out;
}
function rows(bytes, indent) {
  const lines = [];
  for (let i = 0; i < bytes.length; i += 16) lines.push(indent + bytes.slice(i, i + 16).join(", ") + ",");
  return lines.join("\n");
}
// G1: x || y
const g1 = (p) => [...be32(p[0]), ...be32(p[1])];
// G2: snarkjs daje [[x.c0, x.c1], [y.c0, y.c1]];
// syscall (EIP-197) oczekuje x.c1 || x.c0 || y.c1 || y.c0
const g2 = (p) => [...be32(p[0][1]), ...be32(p[0][0]), ...be32(p[1][1]), ...be32(p[1][0])];

const ic = vk.IC.map((p, i) => `    // IC[${i}]\n    [\n${rows(g1(p), "        ")}\n    ],`).join("\n");

const rust = `//! vk_constants.rs — AUTO-WYGENEROWANY z circuits/build/verification_key.json
//! NIE EDYTUJ RECZNIE — uruchom: bash circuits/setup-circuit.sh
//! Krzywa: ${vk.curve}, protokol: ${vk.protocol}
//! Kolejnosc sygnalow publicznych (snarkjs): najpierw outputs, potem public inputs.

/// Liczba sygnalow publicznych obwodu.
pub const N_PUBLIC: usize = ${vk.nPublic};

pub const VK_ALPHA_G1: [u8; 64] = [
${rows(g1(vk.vk_alpha_1), "    ")}
];

pub const VK_BETA_G2: [u8; 128] = [
${rows(g2(vk.vk_beta_2), "    ")}
];

pub const VK_GAMMA_G2: [u8; 128] = [
${rows(g2(vk.vk_gamma_2), "    ")}
];

pub const VK_DELTA_G2: [u8; 128] = [
${rows(g2(vk.vk_delta_2), "    ")}
];

/// IC[0] = staly czlon, IC[i+1] = wspolczynnik dla i-tego sygnalu publicznego.
pub const VK_IC: [[u8; 64]; N_PUBLIC + 1] = [
${ic}
];
`;
fs.writeFileSync(process.env.VK_OUT, rust);
console.log("Wygenerowano: " + process.env.VK_OUT);
JS

echo ""
echo "=== Konfiguracja circuit zakonczona ==="
echo ""
echo "Pliki wygenerowane:"
ls -lh "$BUILD_DIR"
echo ""
echo "Nastepne kroki:"
echo "  1. Uruchom: anchor build"
echo "  2. Uruchom: anchor test"
