# Zdecentralizowany system głosowań (Solana + ZK)

Anonimowe głosowanie TAK/NIE dla zamkniętej listy maks. 64 osób. Wyborca udowadnia dowodem
zerowej wiedzy (Groth16), że jest na liście, nie zdradzając, kim jest. Głos jest ukryty do końca
głosowania, a wynik liczy program na blockchainie.

## Co jest gdzie

| Folder | Zawartość |
|---|---|
| `programs/voting-zk/` | inteligentny kontrakt (Rust, Anchor) i testy jednostkowe w Ruście |
| `circuits/` | obwód ZK (circom) i skrypt generujący klucze |
| `relayer/` | pośrednik wysyłający głosy, żeby portfel wyborcy nie zdradzał tożsamości |
| `server/`, `web/` | API (Express, SQLite) i aplikacja (React, Vite) |
| `scripts/`, `app/` | wspólny kod klienta i dema w konsoli |
| `tests/` | testy w TypeScript (Mocha, Chai) |

## Wymagania

Rust, Solana CLI 1.18, Anchor CLI 0.30.1, Node.js ≥ 22.5 (serwer używa `node:sqlite`).
circom 2.x i snarkjs są potrzebne tylko przy zmianie obwodu.

## Uruchomienie

```bash
npm install
(cd web && npm install)
anchor build          # kontrakt + IDL
npm run dev:all       # walidator, relayer, API i aplikacja: http://127.0.0.1:5173
```

W aplikacji organizator może użyć „portfela deweloperskiego” (tylko sieć lokalna).

## Testy

```bash
npm run test:unit     # testy jednostkowe kontraktu (cargo test)
npm test              # anchor test: wszystkie testy TypeScript na lokalnym walidatorze
npm run test:circuit  # sam obwód ZK, bez walidatora
npm run demo:attacks  # pokaz odrzucanych prób ataku (wymaga działającego walidatora)
```

`tests/fixtures/poll-63.json` to konto z 63 głosami do testu limitu; odtwarza je `npm run fixture:poll`.

## Skanowanie bezpieczeństwa

```bash
docker run --rm -v "$PWD:/workspace" ghcr.io/sec3-product/x-ray:latest /workspace   # X-Ray
radar -p .                                                                          # Radar
```

## Ważne ograniczenie

Klucze kryptograficzne (trusted setup) wygenerowano lokalnie, więc nadają się **tylko do testów**.
Po zmianie obwodu: `bash circuits/setup-circuit.sh`, potem `anchor build`.
