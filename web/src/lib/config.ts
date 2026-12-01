/** Adresy uslug — z .env (VITE_*) albo domyslne dla lokalnego srodowiska (npm run dev:all). */
export const RPC_URL = import.meta.env.VITE_RPC_URL ?? "http://127.0.0.1:8899";
export const RELAYER_URL = import.meta.env.VITE_RELAYER_URL ?? "http://127.0.0.1:8787";
export const IS_LOCALNET = /127\.0\.0\.1|localhost/.test(RPC_URL);

/** = NullifierAccount::LEN i TX_FEE_REFUND w programie. */
export const NULLIFIER_ACCOUNT_LEN = 8 + 32 + 1;
export const TX_FEE_REFUND = 5_000;
export const MAX_PARTICIPANTS = 64;
