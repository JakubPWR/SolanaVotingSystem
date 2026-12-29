use anchor_lang::prelude::*;

/// Glowny account glosowania.
/// PDA: seeds = [b"poll", authority.pubkey, poll_id.to_le_bytes()]
#[account]
pub struct Poll {
    /// Organizator — zaklada glosowanie i dostaje zwrot pieniedzy po finalizacji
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
    /// Koniec glosowania (unix, s). Do tej chwili przyjmowane sa glosy.
    pub voting_ends_at: i64,
    /// Koniec ujawniania (unix, s). Od voting_ends_at do tej chwili mozna ujawniac glosy.
    pub reveal_ends_at: i64,
    /// Czy organizator moze recznie skracac fazy (end_voting / end_reveal).
    /// Publiczne — kazdy wyborca widzi, ze glosowanie mozna zakonczyc wczesniej.
    pub manual_close: bool,
    /// Po finalize_poll: wynik ostateczny, konto zmniejszone, pieniadze zwrocone
    pub finalized: bool,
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
        + 8                            // voting_ends_at: i64
        + 8                            // reveal_ends_at: i64
        + 1                            // manual_close: bool
        + 1                            // finalized: bool
        + 1;                           // bump: u8
        // Przy MAX_VOTES = 64: 8 + 32 + 8 + 32 + 4 + 2048 + 8*6 + 1 + 1 + 1 = 2183 B

    /// Rozmiar po finalizacji: bez commitmentow (pusty Vec). Zostaja organizator,
    /// poll_id, root, terminy i wynik — oficjalny rezultat zostaje na lancuchu,
    /// a adres pozostaje zajety (poll_id nie da sie uzyc ponownie).
    pub const FINAL_LEN: usize = Self::LEN - 32 * Self::MAX_VOTES;

    /// Minimalne okno ujawniania deklarowane przy zakladaniu glosowania — organizator
    /// nie moze dac wyborcom kilku sekund na ujawnienie. Wyjatek: glosowanie z
    /// `manual_close`, gdzie organizator moze jawnie skrocic fazy (end_reveal).
    pub const MIN_REVEAL_WINDOW_SECS: i64 = 3600;

    /// Faza wynikajaca z czasu (i flagi finalized).
    pub fn phase(&self, now: i64) -> Phase {
        if self.finalized {
            Phase::Finalized
        } else if now < self.voting_ends_at {
            Phase::Voting
        } else if now < self.reveal_ends_at {
            Phase::Reveal
        } else {
            Phase::Ended
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// now < voting_ends_at — przyjmowane sa glosy
    Voting,
    /// voting_ends_at <= now < reveal_ends_at — ujawnianie glosow
    Reveal,
    /// now >= reveal_ends_at — wynik czeka na finalize_poll
    Ended,
    /// po finalize_poll
    Finalized,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn poll(finalized: bool) -> Poll {
        Poll {
            authority: Pubkey::default(),
            poll_id: 1,
            merkle_root: [0; 32],
            vote_commitments: Vec::new(),
            total_votes: 0,
            votes_yes: 0,
            votes_no: 0,
            revealed: 0,
            voting_ends_at: 100,
            reveal_ends_at: 200,
            manual_close: false,
            finalized,
            bump: 255,
        }
    }

    #[test]
    fn granice_faz_co_do_sekundy() {
        let p = poll(false);
        assert_eq!(p.phase(i64::MIN), Phase::Voting);
        assert_eq!(p.phase(99), Phase::Voting);
        assert_eq!(p.phase(100), Phase::Reveal, "voting_ends_at nalezy juz do ujawniania");
        assert_eq!(p.phase(199), Phase::Reveal);
        assert_eq!(p.phase(200), Phase::Ended, "reveal_ends_at to juz koniec");
        assert_eq!(p.phase(i64::MAX), Phase::Ended);
    }

    #[test]
    fn finalized_wygrywa_z_czasem() {
        for now in [0, 99, 100, 199, 200, i64::MAX] {
            assert_eq!(poll(true).phase(now), Phase::Finalized);
        }
    }

    #[test]
    fn rozmiary_kont_zgadzaja_sie_z_serializacja() {
        let mut p = poll(false);
        let mut out = Vec::new();
        p.try_serialize(&mut out).unwrap();
        assert_eq!(out.len(), Poll::FINAL_LEN, "puste glosowanie = rozmiar po finalizacji");

        p.vote_commitments = vec![[7; 32]; Poll::MAX_VOTES];
        out.clear();
        p.try_serialize(&mut out).unwrap();
        assert_eq!(out.len(), Poll::LEN, "pelne glosowanie miesci sie co do bajtu");
    }
}
