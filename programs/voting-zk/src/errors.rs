use anchor_lang::prelude::*;

#[error_code]
pub enum VotingError {
    #[msg("Nieprawidlowy dowod ZK — proof nie przeszedl weryfikacji")]
    InvalidProof,
    #[msg("Nieaktualny Merkle root — drzewo wyborcow zostalo zaktualizowane")]
    InvalidMerkleRoot,
    #[msg("Glosowanie sie zakonczylo — glosy nie sa juz przyjmowane")]
    VotingEnded,
    #[msg("Blad operacji kryptograficznej na krzywej BN254")]
    CryptoError,
    #[msg("Przekroczono maksymalna liczbe glosow")]
    PollFull,
    #[msg("Glosowanie jeszcze trwa — ujawnianie glosow dopiero po jego zakonczeniu")]
    VotingNotEnded,
    #[msg("Glos musi byc 0 albo 1")]
    InvalidVote,
    #[msg("Brak nieujawnionego glosu o takim commitmencie (zly salt/glos albo glos juz ujawniony)")]
    CommitmentNotFound,
    #[msg("Salt nie jest poprawnym elementem pola BN254 (>= modul)")]
    InvalidSalt,
    #[msg("Termin ujawniania minal — glosu nie da sie juz ujawnic")]
    RevealEnded,
    #[msg("Faza ujawniania jeszcze trwa — finalizacja dopiero po jej zakonczeniu")]
    RevealNotEnded,
    #[msg("Niepoprawne terminy: wymagane teraz < voting_ends_at < reveal_ends_at")]
    InvalidDeadlines,
    #[msg("Okno ujawniania za krotkie (min. Poll::MIN_REVEAL_WINDOW_SECS) — chyba ze manual_close")]
    RevealWindowTooShort,
    #[msg("To glosowanie nie pozwala na reczne zamykanie faz (manual_close = false)")]
    ManualCloseDisabled,
    #[msg("Glosowanie jest juz sfinalizowane")]
    AlreadyFinalized,
    #[msg("Glosowanie nie jest jeszcze sfinalizowane")]
    NotFinalized,
    #[msg("Konto nie jest nullifierem tego glosowania")]
    InvalidNullifierAccount,
    #[msg("Wejscie publiczne dowodu nie jest poprawnym elementem pola BN254 (>= modul r)")]
    PublicInputOutOfField,
    #[msg("Przepelnienie arytmetyczne — licznik albo kwota poza zakresem u64")]
    ArithmeticOverflow,
}
