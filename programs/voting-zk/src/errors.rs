use anchor_lang::prelude::*;

#[error_code]
pub enum VotingError {
    #[msg("Nieprawidlowy dowod ZK — proof nie przeszedl weryfikacji")]
    InvalidProof,
    #[msg("Nieaktualny Merkle root — drzewo wyborcow zostalo zaktualizowane")]
    InvalidMerkleRoot,
    #[msg("Ten nullifier zostal juz uzyty — nie mozna glosowac dwa razy")]
    AlreadyVoted,
    #[msg("Glosowanie jest zamkniete")]
    PollClosed,
    #[msg("Brak uprawnien do tej operacji")]
    Unauthorized,
    #[msg("Blad operacji kryptograficznej na krzywej BN254")]
    CryptoError,
    #[msg("Przekroczono maksymalna liczbe glosow")]
    PollFull,
    #[msg("Glosowanie jest juz otwarte")]
    PollAlreadyOpen,
}
