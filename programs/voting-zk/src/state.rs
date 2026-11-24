use anchor_lang::prelude::*;

/// Glowny account glosowania.
/// PDA: seeds = [b"poll", authority.pubkey, poll_id.to_le_bytes()]
#[account]
pub struct Poll {
    /// Organizator — jedyna osoba ktora moze zamknac Poll
    pub authority: Pubkey,
    /// Numer glosowania w obrebie organizatora (czesc seedow PDA)
    pub poll_id: u64,
    /// Root drzewa Merkle uprawnionych wyborcow (Poseidon hash)
    pub merkle_root: [u8; 32],
    /// Zaszyfrowane glosy: Poseidon(vote, salt) per wyborca
    pub vote_commitments: Vec<[u8; 32]>,
    /// Licznik oddanych glosow
    pub total_votes: u64,
    /// Wynik: ujawnione glosy "za" (vote = 1)
    pub votes_yes: u64,
    /// Wynik: ujawnione glosy "przeciw" (vote = 0)
    pub votes_no: u64,
    /// Maska ujawnien: bit i = vote_commitments[i] zostal juz ujawniony.
    /// MAX_VOTES <= 64, wiec cala mapa miesci sie w jednym u64 — bez osobnego
    /// konta (i rentu) na kazde ujawnienie.
    pub revealed: u64,
    /// Czy glosowanie jest otwarte
    pub is_open: bool,
    /// Bump seed PDA
    pub bump: u8,
}

impl Poll {
    /// = 2^6 lisci drzewa Merkle (AnonVote(6) w circuits/vote.circom)
    pub const MAX_VOTES: usize = 64;

    pub const LEN: usize =
        8                              // discriminator Anchor
        + 32                           // authority: Pubkey
        + 8                            // poll_id: u64
        + 32                           // merkle_root: [u8; 32]
        + 4 + (32 * Self::MAX_VOTES)   // vote_commitments: Vec (4B prefix + dane)
        + 8                            // total_votes: u64
        + 8                            // votes_yes: u64
        + 8                            // votes_no: u64
        + 8                            // revealed: u64 (maska bitowa)
        + 1                            // is_open: bool
        + 1;                           // bump: u8
        // Przy MAX_VOTES = 64: 8 + 32 + 8 + 32 + 4 + 2048 + 8 + 8 + 8 + 8 + 1 + 1 = 2166 B
}

// Maska `revealed` ma 64 bity — wiecej glosow wymagaloby mapy bitow w Vec<u8>.
const _: () = assert!(Poll::MAX_VOTES <= 64, "Poll::revealed (u64) obsluguje max 64 glosy");

// Konto tworzone przez `init` (CPI do System Program) moze miec max 10 KiB.
// Kompilacja sie wywali, jesli MAX_VOTES urosnie ponad limit.
const _: () = assert!(Poll::LEN <= 10_240, "Poll::LEN przekracza limit 10 KiB dla init");

/// Account rejestrujacy uzycie nullifiera.
/// Samo istnienie tego accountu = dowod ze wyborca juz glosowal.
/// PDA: seeds = [b"nullifier", poll.pubkey, nullifier_bytes]
#[account]
pub struct NullifierAccount {
    /// Wartosc nullifiera: Poseidon(priv_key, vote_id)
    pub nullifier: [u8; 32],
    /// Bump seed PDA
    pub bump: u8,
}

impl NullifierAccount {
    pub const LEN: usize =
        8    // discriminator
        + 32 // nullifier
        + 1; // bump
}
