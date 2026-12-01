/**
 * poll-phase.ts — fazy glosowania wynikajace z terminow (lustro Poll::phase w programie).
 *
 *   glosowanie:    teraz < voting_ends_at
 *   ujawnianie:    voting_ends_at <= teraz < reveal_ends_at
 *   zakonczone:    teraz >= reveal_ends_at (czeka na finalize_poll)
 *   sfinalizowane: po finalize_poll
 *
 * "Teraz" to czas LANCUCHA (Clock::unix_timestamp), nie zegar tego komputera —
 * moga sie roznic o kilka-kilkadziesiat sekund. Dlatego chainNow() pyta walidator.
 * Uwaga: czas z RPC (getBlockTime) potrafi byc ok. 1 s za zegarem programu, wiec
 * tuz przy granicy fazy klient moze jeszcze widziec poprzednia faze. Ostatecznie
 * decyduje program — klient uzywa faz do komunikatow, a nie do odmawiania.
 */

import { Connection } from "@solana/web3.js";

export type Phase = "voting" | "reveal" | "ended" | "finalized";

export interface PollTimes {
  votingEndsAt: { toNumber(): number } | number;
  revealEndsAt: { toNumber(): number } | number;
  finalized: boolean;
}

const num = (v: { toNumber(): number } | number) => (typeof v === "number" ? v : v.toNumber());

export function pollPhase(poll: PollTimes, now: number): Phase {
  if (poll.finalized) return "finalized";
  if (now < num(poll.votingEndsAt)) return "voting";
  if (now < num(poll.revealEndsAt)) return "reveal";
  return "ended";
}

export const PHASE_LABEL: Record<Phase, string> = {
  voting:    "glosowanie",
  reveal:    "ujawnianie glosow",
  ended:     "zakonczone (czeka na finalizacje)",
  finalized: "sfinalizowane",
};

/** Aktualny czas lancucha (unix, s) — ten sam, ktory widzi program. */
export async function chainNow(connection: Connection): Promise<number> {
  const slot = await connection.getSlot("confirmed");
  const t = await connection.getBlockTime(slot);
  return t ?? Math.floor(Date.now() / 1000);
}

/**
 * Czy faza przy granicy jest niepewna: w oknie +-`marginSecs` wokol `now`
 * wychodzi rozna faza. Wtedy lepiej zostawic decyzje programowi.
 */
export function phaseIsUncertain(poll: PollTimes, now: number, marginSecs = 3): boolean {
  return pollPhase(poll, now - marginSecs) !== pollPhase(poll, now + marginSecs);
}

/** Czeka, az czas lancucha osiagnie `ts` (np. koniec fazy). */
export async function waitForChainTime(connection: Connection, ts: number, pollMs = 500): Promise<void> {
  while ((await chainNow(connection)) < ts) {
    await new Promise((r) => setTimeout(r, pollMs));
  }
}

/** "za 1h 05m" / "3m 20s temu" — do komunikatow dla ludzi. */
export function relativeTime(ts: number, now: number): string {
  const d = Math.abs(ts - now);
  const h = Math.floor(d / 3600);
  const m = Math.floor((d % 3600) / 60);
  const s = d % 60;
  const txt = h > 0 ? `${h}h ${String(m).padStart(2, "0")}m` : m > 0 ? `${m}m ${s}s` : `${s}s`;
  return ts >= now ? `za ${txt}` : `${txt} temu`;
}

export function formatTs(ts: number): string {
  return new Date(ts * 1000).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}
