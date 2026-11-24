use anchor_lang::prelude::*;

/// Glowny account glosowania.
/// PDA: seeds = [b"poll", authority.pubkey]
#[account]
pub struct Poll {
    /// Organizator — jedyna osoba ktora moze zamknac Poll
    pub authority: Pubkey,
    /// Root drzewa Merkle uprawnionych wyborcow (Poseidon hash)
    pub merkle_root: [u8; 32],
    /// Zaszyfrowane glosy: Poseidon(vote, salt) per wyborca
    pub vote_commitments: Vec<[u8; 32]>,
    /// Licznik oddanych glosow
    pub total_votes: u64,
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
        + 32                           // merkle_root: [u8; 32]
        + 4 + (32 * Self::MAX_VOTES)   // vote_commitments: Vec (4B prefix + dane)
        + 8                            // total_votes: u64
        + 1                            // is_open: bool
        + 1;                           // bump: u8
        // Przy MAX_VOTES = 64: 8 + 32 + 32 + 4 + 2048 + 8 + 1 + 1 = 2134 B
}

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

/// Account dla fazy ujawnienia glosu.
/// PDA: seeds = [b"reveal", poll.pubkey, voter.pubkey]
#[account]
pub struct VoteReveal {
    /// Commitment do ktorego sie ujawniamy
    pub commitment: [u8; 32],
    /// Ujawniony glos (0 lub 1)
    pub vote: u8,
    /// Czy zostal juz ujawniony
    pub revealed: bool,
    /// Bump seed PDA
    pub bump: u8,
}

impl VoteReveal {
    pub const LEN: usize =
        8    // discriminator
        + 32 // commitment
        + 1  // vote
        + 1  // revealed
        + 1; // bump
}
