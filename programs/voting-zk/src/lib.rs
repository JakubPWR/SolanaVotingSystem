use anchor_lang::prelude::*;

pub mod state;
pub mod errors;
pub mod vk;
pub mod vk_constants;

use state::*;
use errors::VotingError;

declare_id!("77a9TuzmmD3LcGZejz6YZ2N3SEskn7z97dHUcWvZjhk6");

#[program]
pub mod voting_zk {
    use super::*;

    /// Inicjalizacja nowego glosowania.
    /// Wywolywana przez authority (organizatora) przed startem.
    pub fn initialize_poll(
        ctx: Context<InitializePoll>,
        merkle_root: [u8; 32],
    ) -> Result<()> {
        let poll = &mut ctx.accounts.poll;
        poll.authority        = ctx.accounts.authority.key();
        poll.merkle_root      = merkle_root;
        poll.vote_commitments = Vec::new();
        poll.total_votes      = 0;
        poll.is_open          = true;
        poll.bump             = ctx.bumps.poll;

        emit!(PollInitialized {
            poll:        poll.key(),
            authority:   poll.authority,
            merkle_root,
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

        emit!(VoteCast {
            poll:            poll.key(),
            nullifier,
            vote_commitment,
            slot:            Clock::get()?.slot,
        });

        Ok(())
    }

    /// Ujawnienie glosu po zamknieciu glosowania.
    /// Wyborca ujawnia (vote, salt) — program weryfikuje ze Poseidon(vote,salt) == commitment.
    pub fn reveal_vote(
        ctx:  Context<RevealVote>,
        vote: u8,
        salt: [u8; 32],
    ) -> Result<()> {
        require!(!ctx.accounts.poll.is_open, VotingError::PollClosed);
        require!(vote == 0 || vote == 1, VotingError::InvalidProof);

        // Weryfikacja: Poseidon(vote, salt) == commitment zapisany on-chain
        // UWAGA: W produkcji uzywamy prawdziwego Poseidon hash.
        // Ponizej uproszczona weryfikacja dla testu — zastap implementacja Poseidon.
        let commitment = ctx.accounts.vote_reveal.commitment;
        let mut expected = [0u8; 32];
        expected[0]  = vote;
        expected[1..].copy_from_slice(&salt[1..]);
        // TODO: zastap: expected = poseidon([vote as field, salt as field])
        require!(commitment == expected, VotingError::InvalidProof);

        let reveal      = &mut ctx.accounts.vote_reveal;
        reveal.vote     = vote;
        reveal.revealed = true;

        emit!(VoteRevealed {
            poll: ctx.accounts.poll.key(),
            vote,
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

// ============================================================
// Struktury Accounts
// ============================================================

#[derive(Accounts)]
pub struct InitializePoll<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        init,
        payer  = authority,
        space  = Poll::LEN,
        seeds  = [b"poll", authority.key().as_ref()],
        bump
    )]
    pub poll: Account<'info, Poll>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(proof_bytes: [u8; 256], nullifier: [u8; 32])]
pub struct CastVote<'info> {
    #[account(mut)]
    pub voter: Signer<'info>,

    #[account(
        mut,
        seeds = [b"poll", poll.authority.as_ref()],
        bump  = poll.bump
    )]
    pub poll: Account<'info, Poll>,

    /// init failuje automatycznie jezeli account pod tym PDA juz istnieje
    /// => atomowa ochrona przed podwojnym glosowaniem bez dodatkowych checkow
    #[account(
        init,
        payer = voter,
        space = NullifierAccount::LEN,
        seeds = [b"nullifier", poll.key().as_ref(), &nullifier],
        bump
    )]
    pub nullifier_account: Account<'info, NullifierAccount>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RevealVote<'info> {
    #[account(mut)]
    pub voter: Signer<'info>,

    pub poll: Account<'info, Poll>,

    #[account(
        init,
        payer = voter,
        space = VoteReveal::LEN,
        seeds = [b"reveal", poll.key().as_ref(), voter.key().as_ref()],
        bump
    )]
    pub vote_reveal: Account<'info, VoteReveal>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ClosePoll<'info> {
    pub authority: Signer<'info>,

    #[account(
        mut,
        seeds = [b"poll", authority.key().as_ref()],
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
    pub merkle_root: [u8; 32],
}

#[event]
pub struct VoteCast {
    pub poll:            Pubkey,
    pub nullifier:       [u8; 32],
    pub vote_commitment: [u8; 32],
    pub slot:            u64,
}

#[event]
pub struct VoteRevealed {
    pub poll: Pubkey,
    pub vote: u8,
}

#[event]
pub struct PollClosed {
    pub poll:        Pubkey,
    pub total_votes: u64,
}
