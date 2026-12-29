#!/usr/bin/env bash
# dev-all.sh — cale srodowisko lokalne jedna komenda:
#   lokalny walidator z programem, relayer, API (server/) i aplikacja web (web/).
#
#   npm run dev:all            swiezy start (czysci lancuch i baze aplikacji)
#   npm run dev:all -- --keep  zachowuje lancuch i baze z poprzedniego uruchomienia
#
# Adresy: aplikacja http://127.0.0.1:5173, API :3001, relayer :8787, RPC :8899.
# Ctrl+C zatrzymuje wszystko.

set -euo pipefail
cd "$(dirname "$0")/.."

ROOT="$(pwd)"
DEV="$ROOT/.dev"
PROGRAM_ID="77a9TuzmmD3LcGZejz6YZ2N3SEskn7z97dHUcWvZjhk6"
RPC="http://127.0.0.1:8899"
KEEP=0
[[ "${1:-}" == "--keep" ]] && KEEP=1

PIDS=()
cleanup() {
  echo ""
  echo "Zatrzymuje uslugi..."
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

if [[ ! -f target/deploy/voting_zk.so || ! -f target/idl/voting_zk.json ]]; then
  echo "[1/5] Budowanie programu (anchor build)..."
  anchor build
else
  echo "[1/5] Program zbudowany (target/deploy/voting_zk.so)."
fi

if [[ ! -d web/node_modules ]]; then
  echo "      Instalacja zaleznosci web/..."
  (cd web && npm install)
fi

mkdir -p "$DEV"
if [[ $KEEP -eq 0 ]]; then
  # Lancuch i baza aplikacji musza sie zgadzac — czyscimy oba naraz
  rm -rf "$DEV/ledger" "$DEV/data"
fi

if curl -s "$RPC" -X POST -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' | grep -q ok; then
  echo "[2/5] Walidator juz dziala na $RPC — uzywam go."
else
  echo "[2/5] Start lokalnego walidatora (log: .dev/validator.log)..."
  RESET_FLAG=$([[ $KEEP -eq 0 ]] && echo "--reset" || echo "")
  # COPYFILE_DISABLE: macOS nie dodaje plikow ._* do archiwum genesis
  COPYFILE_DISABLE=1 solana-test-validator $RESET_FLAG --quiet --ledger "$DEV/ledger" \
    --bpf-program "$PROGRAM_ID" target/deploy/voting_zk.so > "$DEV/validator.log" 2>&1 &
  PIDS+=($!)
  for _ in $(seq 1 60); do
    curl -s "$RPC" -X POST -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' | grep -q ok && break
    sleep 1
  done
fi

# Przy istniejacej ksiedze (--keep albo walidator juz dzialajacy) solana-test-validator
# IGNORUJE --bpf-program i laduje program zapisany w ksiedze przy pierwszym starcie.
# Porownujemy go z aktualnym buildem, zeby nie testowac nieswiadomie starej wersji.
DEPLOYED="$DEV/deployed.so"
if solana program dump "$PROGRAM_ID" "$DEPLOYED" -u "$RPC" >/dev/null 2>&1; then
  if ! cmp -s "$DEPLOYED" target/deploy/voting_zk.so; then
    echo ""
    echo "  UWAGA: program na walidatorze ROZNI SIE od target/deploy/voting_zk.so."
    echo "  Lancuch pochodzi z wczesniejszego uruchomienia (--keep), wiec dziala STARA wersja programu."
    echo "  Aby uzyc aktualnej: zatrzymaj walidator i uruchom 'npm run dev:all' bez --keep."
    echo ""
  fi
  rm -f "$DEPLOYED"
else
  echo "  UWAGA: nie udalo sie odczytac programu $PROGRAM_ID z walidatora."
fi

echo "[3/5] Relayer na :8787..."
[[ -f "$DEV/relayer.json" ]] || solana-keygen new --no-bip39-passphrase --silent -o "$DEV/relayer.json" >/dev/null
solana airdrop 10 "$(solana-keygen pubkey "$DEV/relayer.json")" -u "$RPC" >/dev/null 2>&1 || true
RPC_URL="$RPC" RELAYER_KEYPAIR="$DEV/relayer.json" PORT=8787 \
  npx ts-node --files -P ./tsconfig.json relayer/server.ts > "$DEV/relayer.log" 2>&1 &
PIDS+=($!)

echo "[4/5] API na :3001 (dane: .dev/data)..."
RPC_URL="$RPC" DATA_DIR="$DEV/data" PORT=3001 \
  npx ts-node --files -P ./tsconfig.json server/index.ts > "$DEV/server.log" 2>&1 &
PIDS+=($!)

echo "[5/5] Aplikacja web na :5173..."
(cd web && ZKVOTE_NO_HMR=1 npx vite --host 127.0.0.1) > "$DEV/web.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 60); do
  curl -s http://127.0.0.1:8787/health >/dev/null 2>&1 \
    && curl -s http://127.0.0.1:3001/api/me >/dev/null 2>&1 \
    && curl -s http://127.0.0.1:5173 >/dev/null 2>&1 && break
  sleep 1
done

echo ""
echo "Gotowe: http://127.0.0.1:5173"
echo "Logi: .dev/{validator,relayer,server,web}.log   Ctrl+C zatrzymuje wszystko."
wait
