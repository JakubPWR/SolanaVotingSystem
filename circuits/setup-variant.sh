#!/usr/bin/env bash
# setup-variant.sh — kompilacja obwodu i trusted setup dla WYBRANEJ krzywej (czesc badawcza).
#
# Uzycie:
#   bash circuits/setup-variant.sh bls12381
#   bash circuits/setup-variant.sh bn254      # ten sam lokalny setup dla BN254 (porownanie czasow setupu)
#   bash circuits/setup-variant.sh bls12377   # TYLKO kompilacja: snarkjs nie obsluguje BLS12-377,
#                                             # setup i dowod robi research/ark-bench (arkworks)
#
# Rozni sie od setup-circuit.sh:
#   - wynik trafia do circuits/build-<krzywa>/, a circuits/build/ i vk_constants.rs zostaja bez zmian,
#   - Powers of Tau jest zawsze lokalne (plik Hermeza istnieje tylko dla BN254), wiec obie krzywe
#     przechodza dokladnie te same kroki — czasy setupu sa porownywalne,
#   - czas kazdego kroku trafia do circuits/build-<krzywa>/setup-times.json.
#
# TYLKO DO POMIAROW: jeden lokalny wklad w fazie 1 i 2, beacon ze stalym hashem.
#
# Zmienne opcjonalne: POWER (domyslnie 14, 2^14 = 16384 >= liczba constraintow obwodu).

set -euo pipefail

CURVE="${1:-}"
case "$CURVE" in
  bn254)    PRIME="bn128";    PTAU_CURVE="bn128" ;;
  bls12381) PRIME="bls12381"; PTAU_CURVE="bls12381" ;;
  bls12377) PRIME="bls12377"; PTAU_CURVE="" ;;
  *) echo "Uzycie: bash circuits/setup-variant.sh <bn254|bls12381|bls12377>"; exit 1 ;;
esac

POWER="${POWER:-14}"
CIRCUIT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$CIRCUIT_DIR/.." && pwd)"
OUT="$CIRCUIT_DIR/build-$CURVE"
NAME="vote"
# snarkjs z projektu (ta sama wersja co w pomiarach), nie globalny
SNARKJS=(node "$ROOT/node_modules/snarkjs/build/cli.cjs")

command -v circom >/dev/null || { echo "Brak circom w PATH"; exit 1; }
mkdir -p "$OUT"

now_ms() { node -e 'process.stdout.write(String(Date.now()))'; }
entropy() { node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))'; }

TIMES=()
step() {
  local name="$1"; shift
  echo ""
  echo "=== [$CURVE] $name ==="
  local t0; t0=$(now_ms)
  "$@"
  local t1; t1=$(now_ms)
  echo "--- $name: $((t1 - t0)) ms"
  TIMES+=("\"$name\": $((t1 - t0))")
}

cd "$CIRCUIT_DIR"

step compile circom "$NAME.circom" -l "$ROOT" --prime "$PRIME" --r1cs --wasm --sym --output "$OUT"
cp "$OUT/${NAME}_js/$NAME.wasm" "$OUT/$NAME.wasm"

write_times() {
  {
    echo "{"
    echo "  \"curve\": \"$CURVE\","
    echo "  \"power\": $POWER,"
    echo "  \"date\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
    echo "  \"circom\": \"$(circom --version)\","
    echo "  \"stepsMs\": {"
    for i in "${!TIMES[@]}"; do
      sep=","; [ "$i" -eq $((${#TIMES[@]} - 1)) ] && sep=""
      echo "    ${TIMES[$i]}$sep"
    done
    echo "  }"
    echo "}"
  } > "$OUT/setup-times.json"
}

# BLS12-377: snarkjs nie ma tej krzywej — konczymy na kompilacji
if [ -z "$PTAU_CURVE" ]; then
  write_times
  echo ""
  cat "$OUT/setup-times.json"
  echo ""
  echo "Gotowe: $OUT (tylko .r1cs i .wasm)."
  echo "Dalej: npm run bench:export-witness -- --curve $CURVE, potem npm run bench:ark -- --curve $CURVE"
  exit 0
fi

step ptau_new           "${SNARKJS[@]}" powersoftau new "$PTAU_CURVE" "$POWER" "$OUT/pot_0000.ptau"
step ptau_contribute    "${SNARKJS[@]}" powersoftau contribute "$OUT/pot_0000.ptau" "$OUT/pot_0001.ptau" \
                          --name="Local bench" -e="$(entropy)"
step ptau_prepare_phase2 "${SNARKJS[@]}" powersoftau prepare phase2 "$OUT/pot_0001.ptau" "$OUT/pot_final.ptau"

step groth16_setup      "${SNARKJS[@]}" groth16 setup "$OUT/$NAME.r1cs" "$OUT/pot_final.ptau" "$OUT/${NAME}_0000.zkey"
step zkey_contribute    "${SNARKJS[@]}" zkey contribute "$OUT/${NAME}_0000.zkey" "$OUT/${NAME}_0001.zkey" \
                          --name="Contributor 1" -e="$(entropy)"
step zkey_beacon        "${SNARKJS[@]}" zkey beacon "$OUT/${NAME}_0001.zkey" "$OUT/$NAME.zkey" \
                          0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 10
step zkey_verify        "${SNARKJS[@]}" zkey verify "$OUT/$NAME.r1cs" "$OUT/pot_final.ptau" "$OUT/$NAME.zkey"
step export_vkey        "${SNARKJS[@]}" zkey export verificationkey "$OUT/$NAME.zkey" "$OUT/verification_key.json"

write_times

echo ""
"${SNARKJS[@]}" r1cs info "$OUT/$NAME.r1cs"
echo ""
cat "$OUT/setup-times.json"
echo ""
echo "Gotowe: $OUT"
echo "Pomiar: npm run bench:prove -- --curve $CURVE --mode warm --threads multi --runs 30 --label \"...\""
