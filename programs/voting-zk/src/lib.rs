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
    pub fn initialize_poll(
        ctx: Context<InitializePoll>,
        poll_id: u64,
        merkle_root: [u8; 32],
        deposit: u64,
    ) -> Result<()> {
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
        poll.is_open          = true;
        poll.bump             = ctx.bumps.poll;

        emit!(PollInitialized {
            poll:        poll.key(),
            authority:   poll.authority,
            poll_id,
            merkle_root,
            deposit,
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
        require!(poll.is_open, VotingError::PollClosed);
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
        poll.total_votes += 1;

        // --- Zwrot kosztow dla platnika z depozytu Poll ---
        // Platnik (wyborca albo relayer) zaplacil oplate za podpis i rent konta
        // nullifiera. Brak depozytu NIE blokuje glosu — zwrot jest wtedy mniejszy albo zerowy.
        let owed   = Rent::get()?.minimum_balance(NullifierAccount::LEN) + TX_FEE_REFUND;
        let refund = refund_payer(
            &poll.to_account_info(),
            &ctx.accounts.payer.to_account_info(),
            owed,
        )?;

        emit!(VoteCast {
            poll:            poll.key(),
            nullifier,
            vote_commitment,
            refund,
            slot:            Clock::get()?.slot,
        });

        Ok(())
    }

    /// Ujawnienie glosu po zamknieciu glosowania.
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
        require!(!poll.is_open, VotingError::PollStillOpen);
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
            poll.votes_yes += 1;
        } else {
            poll.votes_no += 1;
        }

        // Ujawnienie nie tworzy konta — zwracamy tylko oplate za podpis
        let refund = refund_payer(
            &poll.to_account_info(),
            &ctx.accounts.payer.to_account_info(),
            TX_FEE_REFUND,
        )?;

        emit!(VoteRevealed {
            poll: poll.key(),
            commitment,
            vote,
            refund,
        });

        Ok(())
    }

    /// Zamkniecie glosowania — tylko authority.
    /// Po zamknieciu nowe glosy nie sa przyjmowane.
    pub fn close_poll(ctx: Context<ClosePoll>) -> Result<()> {
        require!(
            ctx.accounts.authority.key() == ctx.accounts.poll.authority,
            VotingError::Unauthorized
        );
        ctx.accounts.poll.is_open = false;

        emit!(PollClosed {
            poll:        ctx.accounts.poll.key(),
            total_votes: ctx.accounts.poll.total_votes,
        });

        Ok(())
    }
}

/// Przesuwa do `owed` lamportow z depozytu Poll do platnika, nigdy nie schodzac
/// ponizej rentu Poll. Zwraca faktycznie zwrocona kwote (moze byc 0).
fn refund_payer<'info>(
    poll:  &AccountInfo<'info>,
    payer: &AccountInfo<'info>,
    owed:  u64,
) -> Result<u64> {
    let reserve   = Rent::get()?.minimum_balance(poll.data_len());
    let available = poll.lamports().saturating_sub(reserve);
    let refund    = owed.min(available);
    if refund > 0 {
        // Poll nalezy do programu, wiec program moze bezposrednio zmniejszyc
        // jego saldo; zwiekszyc saldo mozna dowolnemu kontu.
        **poll.try_borrow_mut_lamports()?  -= refund;
        **payer.try_borrow_mut_lamports()? += refund;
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

#[derive(Accounts)]
pub struct ClosePoll<'info> {
    pub authority: Signer<'info>,

    #[account(
        mut,
        seeds = [b"poll", authority.key().as_ref(), &poll.poll_id.to_le_bytes()],
        bump  = poll.bump
    )]
    pub poll: Account<'info, Poll>,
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

#[event]
pub struct PollClosed {
    pub poll:        Pubkey,
    pub total_votes: u64,
}
