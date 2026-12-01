/**
 * circuit-params.ts — parametry obwodu wspolne dla skryptow, serwera i przegladarki.
 * Bez zaleznosci od Node.
 */

/** 2^6 = 64 liscie — musi sie zgadzac z AnonVote(6) w circuits/vote.circom i Poll::MAX_VOTES. */
export const TREE_LEVELS = 6;
