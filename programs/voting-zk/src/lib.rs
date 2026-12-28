use anchor_lang::prelude::*;

pub mod state;
pub mod errors;
pub mod vk;
pub mod vk_constants;

use anchor_lang::system_program;
use solana_program::poseidon;

use state::*;
use errors::VotingError;

/// Oplata za jeden podpis transakcji (lamporty). Program nie zna rzeczywistej
/// oplaty transakcji, wiec zwraca stala kwote; priority fee nie jest zwracane.
pub const TX_FEE_REFUND: u64 = 5_000;

declare_id!("77a9TuzmmD3LcGZejz6YZ2N3SEskn7z97dHUcWvZjhk6");

#[program]
pub mod voting_zk {
    use super::*;

    /// Inicjalizacja nowego glosowania.
    /// Wywolywana przez authority (organizatora) przed startem.
    ///
    /// `deposit` — lamporty wplacane na konto Poll ponad jego rent. Z tego
    /// depozytu `cast_vote` zwraca koszty temu, kto wyslal transakcje (np. relayer),
    /// dzieki czemu wyborca nie musi podpisywac glosu wlasnym portfelem.
    /// Pelne pokrycie wszystkich glosow: Poll::MAX_VOTES * (rent nullifiera + TX_FEE_REFUND).
    ///
    /// `poll_id` — numer glosowania wybierany przez organizatora. Adres Poll to
    /// PDA [b"poll", authority, poll_id (u64 LE)], wiec jeden organizator moze miec
    /// dowolnie wiele glosowan (takze rownolegle) pod stalym, znanym portfelem.
    /// Ten sam poll_id drugi raz => `already in use`.
    ///
    /// Terminy (unix, s) wyznaczaja fazy — patrz `Poll::phase`:
    ///   glosowanie: teraz < voting_ends_at; ujawnianie: do reveal_ends_at;
    ///   potem `finalize_poll` (wywolac moze kazdy).
    /// `manual_close` — organizator moze recznie skracac fazy (end_voting / end_reveal),
    /// np. na potrzeby prezentacji. Flaga jest publiczna w koncie Poll.
    pub fn initialize_poll(
        ctx: Context<InitializePoll>,
        poll_id: u64,
        merkle_root: [u8; 32],
        deposit: u64,
        voting_ends_at: i64,
        reveal_ends_at: i64,
        manual_close: bool,
    ) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;
        require!(
            now < voting_ends_at && voting_ends_at < reveal_ends_at,
            VotingError::InvalidDeadlines
        );
        // Bez recznego zamykania terminy sa nienaruszalne — wyborcy musza miec
        // realny czas na ujawnienie. Z manual_close organizator i tak moze jawnie
        // skrocic fazy, wiec minimum nic by nie chronilo.
        require!(
            manual_close || reveal_ends_at - voting_ends_at >= Poll::MIN_REVEAL_WINDOW_SECS,
            VotingError::RevealWindowTooShort
        );

        if deposit > 0 {
            system_program::transfer(
                CpiContext::new(
                    ctx.accounts.system_program.to_account_info(),
                    system_program::Transfer {
                        from: ctx.accounts.authority.to_account_info(),
                        to:   ctx.accounts.poll.to_account_info(),
                    },
                ),
                deposit,
            )?;
        }

        let poll = &mut ctx.accounts.poll;
        poll.authority        = ctx.accounts.authority.key();
        poll.poll_id          = poll_id;
        poll.merkle_root      = merkle_root;
        poll.vote_commitments = Vec::new();
        poll.total_votes      = 0;
        poll.votes_yes        = 0;
        poll.votes_no         = 0;
        poll.revealed         = 0;
        poll.voting_ends_at   = voting_ends_at;
        poll.reveal_ends_at   = reveal_ends_at;
        poll.manual_close     = manual_close;
        poll.finalized        = false;
        poll.bump             = ctx.bumps.poll;

        emit!(PollInitialized {
            poll:        poll.key(),
            authority:   poll.authority,
            poll_id,
            merkle_root,
            deposit,
            voting_ends_at,
            reveal_ends_at,
            manual_close,
        });

        Ok(())
    }

    /// Oddanie anonimowego glosu z ZK proof.
    /// Wyborcy nie moga byc identyfikowani — tylko nullifier i commitment sa publiczne.
    pub fn cast_vote(
        ctx:             Context<CastVote>,
        proof_bytes:     [u8; 256],
        nullifier:       [u8; 32],
        merkle_root:     [u8; 32],
        vote_commitment: [u8; 32],
    ) -> Result<()> {
        let poll = &mut ctx.accounts.poll;

        // --- Walidacje stanu ---
        let now = Clock::get()?.unix_timestamp;
        require!(poll.phase(now) == Phase::Voting, VotingError::VotingEnded);
        require!(
            poll.vote_commitments.len() < Poll::MAX_VOTES,
            VotingError::PollFull
        );
        require!(
            merkle_root == poll.merkle_root,
            VotingError::InvalidMerkleRoot
        );

        // --- Weryfikacja Groth16 proof ---
        // Sprawdza ze:
        //   1. Wyborca jest w Merkle tree (znany merkle_root)
        //   2. Nullifier = Poseidon(priv_key, vote_id)
        //   3. Vote commitment = Poseidon(vote, salt)
        //   4. Vote in {0, 1}
        // vote_id wiaze dowod z TYM glosowaniem (liczony z adresu Poll PDA,
        // tak samo jak w kliencie) — dowodu nie da sie uzyc w innym glosowaniu.
        let vote_id = vk::vote_id_from_poll(&poll.key());

        // Kolejnosc jak w snarkjs: [outputs..., public inputs...]
        let valid = vk::verify_proof(
            &proof_bytes,
            &[nullifier, vote_commitment, merkle_root, vote_id],
        )?;
        require!(valid, VotingError::InvalidProof);

        // --- Zapisz nullifier (atomowa ochrona przed podwojnym glosowaniem) ---
        // init failuje jesli account juz istnieje => brak podwojnego glosu
        let nullifier_acc      = &mut ctx.accounts.nullifier_account;
        nullifier_acc.nullifier = nullifier;
        nullifier_acc.bump      = ctx.bumps.nullifier_account;

        // --- Zapisz commitment glosu ---
        poll.vote_commitments.push(vote_commitment);
        poll.total_votes = checked_add(poll.total_votes, 1)?;

        // --- Zwrot kosztow dla platnika z depozytu Poll ---
        // Platnik (wyborca albo relayer) zaplacil oplate za podpis i rent konta
        // nullifiera. Brak depozytu NIE blokuje glosu — zwrot jest wtedy mniejszy albo zerowy.
        let nullifier_rent = Rent::get()?.minimum_balance(NullifierAccount::LEN);
        let owed   = checked_add(nullifier_rent, TX_FEE_REFUND)?;
        let refund = refund_payer(poll, &ctx.accounts.payer, owed)?;

        emit!(VoteCast {
            poll:            poll.key(),
            nullifier,
            vote_commitment,
            refund,
            slot:            Clock::get()?.slot,
        });

        Ok(())
    }

    /// Ujawnienie glosu — tylko w fazie ujawniania (voting_ends_at <= teraz < reveal_ends_at).
    ///
    /// Uprawnieniem jest znajomosc (vote, salt) — NIE portfel. Transakcje moze wiec
    /// wyslac ktokolwiek (w praktyce relayer), dzieki czemu portfel wyborcy nie
    /// laczy sie z trescia glosu. Program:
    ///   1. liczy commitment = Poseidon(vote, salt) — ten sam hash co w obwodzie,
    ///   2. szuka go wsrod NIEUJAWNIONYCH commitmentow w Poll,
    ///   3. oznacza go jako ujawniony (bit w `revealed`) i dolicza glos do wyniku,
    ///   4. zwraca platnikowi oplate z depozytu Poll.
    pub fn reveal_vote(
        ctx:  Context<RevealVote>,
        vote: u8,
        salt: [u8; 32],
    ) -> Result<()> {
        let poll = &mut ctx.accounts.poll;
        match poll.phase(Clock::get()?.unix_timestamp) {
            Phase::Reveal => {}
            Phase::Voting => return err!(VotingError::VotingNotEnded),
            Phase::Ended | Phase::Finalized => return err!(VotingError::RevealEnded),
        }
        require!(vote <= 1, VotingError::InvalidVote);
        // Syscall Poseidona odrzuca wejscia >= r, ale on-chain zwraca tylko ogolny
        // kod bledu — sprawdzamy wiec sami, zeby blad byl jednoznaczny.
        // Tablice bajtow big-endian tej samej dlugosci porownuja sie jak liczby.
        require!(salt < vk::BN254_SCALAR_MODULUS, VotingError::InvalidSalt);

        // Poseidon(vote, salt) — wejscia jako 32-bajtowe liczby big-endian,
        // jak publiczne sygnaly obwodu (fieldToBytes32 w kliencie).
        let mut vote_be = [0u8; 32];
        vote_be[31] = vote;
        let commitment = poseidon::hashv(
            poseidon::Parameters::Bn254X5,
            poseidon::Endianness::BigEndian,
            &[&vote_be, &salt],
        )
        .map_err(|_| error!(VotingError::CryptoError))?
        .to_bytes();

        // Pierwszy pasujacy i jeszcze nieujawniony commitment
        let revealed = poll.revealed;
        let index = poll
            .vote_commitments
            .iter()
            .enumerate()
            .position(|(i, c)| *c == commitment && revealed & (1u64 << i) == 0)
            .ok_or(error!(VotingError::CommitmentNotFound))?;

        poll.revealed |= 1u64 << index;
        if vote == 1 {
            poll.votes_yes = checked_add(poll.votes_yes, 1)?;
        } else {
            poll.votes_no = checked_add(poll.votes_no, 1)?;
        }

        // Ujawnienie nie tworzy konta — zwracamy tylko oplate za podpis
        let refund = refund_payer(poll, &ctx.accounts.payer, TX_FEE_REFUND)?;

        emit!(VoteRevealed {
            poll: poll.key(),
            commitment,
            vote,
            refund,
        });

        Ok(())
    }

    /// Reczne zakonczenie glosowania (tylko organizator, tylko gdy manual_close).
    /// Ustawia voting_ends_at = teraz — od razu zaczyna sie faza ujawniania.
    /// Mozna tylko skracac: nie da sie ponownie otworzyc glosowania.
    pub fn end_voting(ctx: Context<EndPhase>) -> Result<()> {
        let poll = &mut ctx.accounts.poll;
        require!(poll.manual_close, VotingError::ManualCloseDisabled);
        let now = Clock::get()?.unix_timestamp;
        require!(poll.phase(now) == Phase::Voting, VotingError::VotingEnded);

        poll.voting_ends_at = now;
        emit!(PhaseEndedEarly {
            poll:  poll.key(),
            phase: PHASE_VOTING,
            at:    now,
        });
        Ok(())
    }

    /// Reczne zakonczenie ujawniania (tylko organizator, tylko gdy manual_close).
    /// Ustawia reveal_ends_at = teraz — glosowanie czeka juz tylko na finalize_poll.
    pub fn end_reveal(ctx: Context<EndPhase>) -> Result<()> {
        let poll = &mut ctx.accounts.poll;
        require!(poll.manual_close, VotingError::ManualCloseDisabled);
        let now = Clock::get()?.unix_timestamp;
        match poll.phase(now) {
            Phase::Reveal => {}
            Phase::Voting => return err!(VotingError::VotingNotEnded),
            Phase::Ended | Phase::Finalized => return err!(VotingError::RevealEnded),
        }

        poll.reveal_ends_at = now;
        emit!(PhaseEndedEarly {
            poll:  poll.key(),
            phase: PHASE_REVEAL,
            at:    now,
        });
        Ok(())
    }

    /// Finalizacja po reveal_ends_at — wywolac moze KAZDY (wynik da sie domknac nawet
    /// gdy organizator zniknie), ale pieniadze zawsze trafiaja do organizatora.
    ///
    /// Konto Poll NIE jest usuwane, tylko zmniejszane do Poll::FINAL_LEN:
    ///   - oficjalny wynik zostaje na lancuchu,
    ///   - adres zostaje zajety, wiec poll_id nie da sie uzyc ponownie (inaczej ten sam
    ///     vote_id + ten sam root pozwalalyby wrzucic stare dowody do nowego glosowania).
    /// Organizator dostaje rent zwolnionego miejsca i cala reszte depozytu.
    /// Commitmenty znikaja z konta, ale zostaja w historii transakcji/eventach.
    pub fn finalize_poll(ctx: Context<FinalizePoll>) -> Result<()> {
        let poll = &mut ctx.accounts.poll;
        match poll.phase(Clock::get()?.unix_timestamp) {
            Phase::Ended => {}
            Phase::Finalized => return err!(VotingError::AlreadyFinalized),
            Phase::Voting | Phase::Reveal => return err!(VotingError::RevealNotEnded),
        }

        let counted    = checked_add(poll.votes_yes, poll.votes_no)?;
        let unrevealed = checked_sub(poll.total_votes, counted)?;
        poll.vote_commitments = Vec::new();
        poll.finalized = true;

        // Zmniejszenie konta i zwrot wszystkiego ponad rent malego konta.
        // Anchor zapisze stan (z pustym Vec = FINAL_LEN bajtow) przy wyjsciu z instrukcji.
        let poll_info = poll.to_account_info();
        poll_info.realloc(Poll::FINAL_LEN, false)?;
        let keep     = Rent::get()?.minimum_balance(Poll::FINAL_LEN);
        let returned = poll_info.lamports().saturating_sub(keep);
        move_lamports(&poll_info, &ctx.accounts.authority.to_account_info(), returned)?;

        emit!(PollFinalized {
            poll:      poll.key(),
            votes_yes: poll.votes_yes,
            votes_no:  poll.votes_no,
            unrevealed,
            returned,
        });
        Ok(())
    }

    /// Zamyka konta nullifierow sfinalizowanego glosowania i oddaje ich rent
    /// organizatorowi (to on je sfinansowal — z depozytu zwracanego platnikom).
    /// Wywolac moze kazdy. Konta podaje sie w `remaining_accounts` (ok. 20 na transakcje).
    ///
    /// Bezpieczne, bo po finalizacji glosowanie nie przyjmie juz glosow, a konto Poll
    /// (zmniejszone) trwale zajmuje adres — nullifiery nie sa juz potrzebne.
    pub fn close_nullifiers<'info>(
        ctx: Context<'_, '_, 'info, 'info, CloseNullifiers<'info>>,
    ) -> Result<()> {
        require!(ctx.accounts.poll.finalized, VotingError::NotFinalized);
        let poll_key  = ctx.accounts.poll.key();
        let authority = ctx.accounts.authority.to_account_info();

        let mut closed   = 0u32;
        let mut returned = 0u64;
        for info in ctx.remaining_accounts.iter() {
            require!(info.is_writable, VotingError::InvalidNullifierAccount);
            // Account::try_from sprawdza wlasciciela (ten program) i dyskryminator
            // (typ NullifierAccount), zanim odczytamy jakiekolwiek dane...
            let acc = Account::<NullifierAccount>::try_from(info)
                .map_err(|_| error!(VotingError::InvalidNullifierAccount))?;
            // ...a adres musi byc nullifierem TEGO glosowania. find_program_address sam
            // liczy kanoniczny bump — nie ufamy wartosci zapisanej w koncie.
            let (expected, bump) = Pubkey::find_program_address(
                &[b"nullifier", poll_key.as_ref(), &acc.nullifier],
                &crate::ID,
            );
            require_keys_eq!(expected, info.key(), VotingError::InvalidNullifierAccount);
            require!(bump == acc.bump, VotingError::InvalidNullifierAccount);

            // Zamkniecie jak `close = ...` w Anchorze: lamporty do organizatora,
            // konto oddane System Programowi i wyzerowane.
            let lamports = info.lamports();
            acc.close(authority.clone())?;

            returned = checked_add(returned, lamports)?;
            closed   = closed.checked_add(1).ok_or(VotingError::ArithmeticOverflow)?;
        }

        emit!(NullifiersClosed {
            poll: poll_key,
            closed,
            returned,
        });
        Ok(())
    }
}

/// Kody faz w evencie PhaseEndedEarly
pub const PHASE_VOTING: u8 = 0;
pub const PHASE_REVEAL: u8 = 1;

/// a + b z bledem zamiast przepelnienia. `overflow-checks` w Cargo.toml tez by je
/// wykryl, ale jako panike — tu blad jest nazwany i nie zalezy od profilu kompilacji.
fn checked_add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or_else(|| error!(VotingError::ArithmeticOverflow))
}

/// a - b z bledem zamiast zejscia ponizej zera.
fn checked_sub(a: u64, b: u64) -> Result<u64> {
    a.checked_sub(b).ok_or_else(|| error!(VotingError::ArithmeticOverflow))
}

/// Przenosi lamporty miedzy kontami. `from` musi nalezec do programu (tylko wtedy
/// program moze zmniejszyc jego saldo — pilnuje tego runtime); `to` moze byc dowolne.
fn move_lamports<'info>(
    from:   &AccountInfo<'info>,
    to:     &AccountInfo<'info>,
    amount: u64,
) -> Result<()> {
    let from_after = checked_sub(from.lamports(), amount)?;
    let to_after   = checked_add(to.lamports(), amount)?;
    **from.try_borrow_mut_lamports()? = from_after;
    **to.try_borrow_mut_lamports()?   = to_after;
    Ok(())
}

/// Przesuwa do `owed` lamportow z depozytu Poll do platnika, nigdy nie schodzac
/// ponizej rentu Poll. Zwraca faktycznie zwrocona kwote (moze byc 0).
///
/// Typy `Account<Poll>` i `Signer` (zamiast golych AccountInfo) gwarantuja, ze wlasciciel
/// i typ konta oraz podpis platnika zostaly juz sprawdzone przez Anchora.
fn refund_payer<'info>(
    poll:  &Account<'info, Poll>,
    payer: &Signer<'info>,
    owed:  u64,
) -> Result<u64> {
    let poll_info = poll.to_account_info();
    let reserve   = Rent::get()?.minimum_balance(poll_info.data_len());
    let available = poll_info.lamports().saturating_sub(reserve);
    let refund    = owed.min(available);
    if refund > 0 {
        // from == to jest niemozliwe: Poll jest PDA, a payer podpisuje kluczem
        move_lamports(&poll_info, &payer.to_account_info(), refund)?;
    }
    Ok(refund)
}

// ============================================================
// Struktury Accounts
// ============================================================

#[derive(Accounts)]
#[instruction(poll_id: u64)]
pub struct InitializePoll<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        init,
        payer  = authority,
        space  = Poll::LEN,
        seeds  = [b"poll", authority.key().as_ref(), &poll_id.to_le_bytes()],
        bump
    )]
    pub poll: Account<'info, Poll>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(proof_bytes: [u8; 256], nullifier: [u8; 32])]
pub struct CastVote<'info> {
    /// Tylko platnik oplat i rentu (wyborca, jednorazowy portfel albo relayer).
    /// Nie ma znaczenia dla logiki — uprawnieniem do glosu jest dowod ZK.
    #[account(mut)]
    pub payer: Signer<'info>,

    #[account(
        mut,
        seeds = [b"poll", poll.authority.as_ref(), &poll.poll_id.to_le_bytes()],
        bump  = poll.bump
    )]
    pub poll: Account<'info, Poll>,

    /// init failuje automatycznie jezeli account pod tym PDA juz istnieje
    /// => atomowa ochrona przed podwojnym glosowaniem bez dodatkowych checkow
    #[account(
        init,
        payer = payer,
        space = NullifierAccount::LEN,
        seeds = [b"nullifier", poll.key().as_ref(), &nullifier],
        bump
    )]
    pub nullifier_account: Account<'info, NullifierAccount>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RevealVote<'info> {
    /// Tylko platnik oplaty — uprawnieniem do ujawnienia jest znajomosc salt.
    #[account(mut)]
    pub payer: Signer<'info>,

    #[account(
        mut,
        seeds = [b"poll", poll.authority.as_ref(), &poll.poll_id.to_le_bytes()],
        bump  = poll.bump
    )]
    pub poll: Account<'info, Poll>,
}

/// end_voting / end_reveal — tylko organizator (seedy PDA licza sie z jego klucza).
#[derive(Accounts)]
pub struct EndPhase<'info> {
    pub authority: Signer<'info>,

    #[account(
        mut,
        seeds = [b"poll", authority.key().as_ref(), &poll.poll_id.to_le_bytes()],
        bump  = poll.bump,
        has_one = authority
    )]
    pub poll: Account<'info, Poll>,
}

/// finalize_poll — podpisuje ktokolwiek (`caller`), pieniadze ida do organizatora.
#[derive(Accounts)]
pub struct FinalizePoll<'info> {
    pub caller: Signer<'info>,

    #[account(
        mut,
        seeds = [b"poll", poll.authority.as_ref(), &poll.poll_id.to_le_bytes()],
        bump  = poll.bump,
        has_one = authority
    )]
    pub poll: Account<'info, Poll>,

    /// CHECK: tylko odbiorca lamportow; adres wymuszony = poll.authority
    #[account(mut, address = poll.authority)]
    pub authority: UncheckedAccount<'info>,
}

/// close_nullifiers — podpisuje ktokolwiek, rent wraca do organizatora.
/// Nullifiery przekazuje sie w remaining_accounts.
#[derive(Accounts)]
pub struct CloseNullifiers<'info> {
    pub caller: Signer<'info>,

    #[account(
        seeds = [b"poll", poll.authority.as_ref(), &poll.poll_id.to_le_bytes()],
        bump  = poll.bump,
        has_one = authority
    )]
    pub poll: Account<'info, Poll>,

    /// CHECK: tylko odbiorca lamportow; adres wymuszony = poll.authority
    #[account(mut, address = poll.authority)]
    pub authority: UncheckedAccount<'info>,
}

// ============================================================
// Eventy
// ============================================================

#[event]
pub struct PollInitialized {
    pub poll:        Pubkey,
    pub authority:   Pubkey,
    pub poll_id:     u64,
    pub merkle_root: [u8; 32],
    pub deposit:     u64,
    pub voting_ends_at: i64,
    pub reveal_ends_at: i64,
    pub manual_close:   bool,
}

#[event]
pub struct VoteCast {
    pub poll:            Pubkey,
    pub nullifier:       [u8; 32],
    pub vote_commitment: [u8; 32],
    /// Lamporty zwrocone platnikowi z depozytu Poll
    pub refund:          u64,
    pub slot:            u64,
}

#[event]
pub struct VoteRevealed {
    pub poll:       Pubkey,
    pub commitment: [u8; 32],
    pub vote:       u8,
    /// Lamporty zwrocone platnikowi z depozytu Poll
    pub refund:     u64,
}

/// Organizator recznie skrocil faze (tylko przy manual_close).
#[event]
pub struct PhaseEndedEarly {
    pub poll:  Pubkey,
    /// PHASE_VOTING albo PHASE_REVEAL
    pub phase: u8,
    pub at:    i64,
}

#[event]
pub struct PollFinalized {
    pub poll:       Pubkey,
    pub votes_yes:  u64,
    pub votes_no:   u64,
    /// Glosy oddane, ale nigdy nieujawnione — nie licza sie do wyniku
    pub unrevealed: u64,
    /// Lamporty zwrocone organizatorowi (rent zwolnionego miejsca + reszta depozytu)
    pub returned:   u64,
}

#[event]
pub struct NullifiersClosed {
    pub poll:     Pubkey,
    pub closed:   u32,
    /// Lamporty (rent) zwrocone organizatorowi
    pub returned: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dodawanie_i_odejmowanie_na_granicy_u64() {
        assert_eq!(checked_add(u64::MAX - 1, 1).unwrap(), u64::MAX);
        assert_eq!(checked_add(u64::MAX, 1).unwrap_err(), error!(VotingError::ArithmeticOverflow));
        assert_eq!(checked_sub(1, 1).unwrap(), 0);
        assert_eq!(checked_sub(0, 1).unwrap_err(), error!(VotingError::ArithmeticOverflow));
    }
}
