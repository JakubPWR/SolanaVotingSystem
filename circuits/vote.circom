pragma circom 2.0.0;

// Biblioteka circomlib — instalacja: npm install circomlib
include "node_modules/circomlib/circuits/poseidon.circom";
include "node_modules/circomlib/circuits/mux1.circom";
include "node_modules/circomlib/circuits/comparators.circom";

/// AnonVote — circuit dla anonimowego glosowania
///
/// Udowadnia jednoczesnie:
///   1. Wyborca jest w Merkle tree (ma wazna sciezke do roota)
///   2. Nullifier = Poseidon(priv_key, vote_id)  — deterministyczny, unikalny
///   3. Vote in {0, 1}                            — glos jest binarny
///   4. vote_commitment = Poseidon(vote, salt)    — commitment wiaze glos z saltem
///   5. merkle_indices[i] in {0, 1}               — kierunek na sciezce jest bitem
///
/// Lisc drzewa = Poseidon(priv_key). Wyborca liczy go u siebie i przekazuje
/// organizatorowi TYLKO lisc — organizator nigdy nie widzi priv_key.
///
/// @param levels  Glebokosc drzewa Merkle (6 = do 2^6 = 64 wyborcow)

template AnonVote(levels) {

    // ---- PRYWATNE WEJSCIA (witness — tylko prover je zna) ----

    /// Klucz prywatny wyborcy (liczba w polu BN254). Nigdy nie opuszcza urzadzenia wyborcy.
    signal input priv_key;

    /// Glos: 0 (przeciw) lub 1 (za)
    signal input vote;

    /// Losowy salt dla commitment (generowany off-chain)
    signal input salt;

    /// Hasze "siostrzane" na kazdym poziomie drzewa Merkle
    signal input merkle_path[levels];

    /// Pozycja na kazdym poziomie: 0 = aktualny wezel po lewej, 1 = po prawej
    signal input merkle_indices[levels];

    // ---- PUBLICZNE WEJSCIA ----

    /// Root drzewa Merkle uprawnionych wyborcow (zapisany on-chain w Poll account)
    signal input merkle_root;

    /// Identyfikator glosowania (= adres Poll PDA jako liczba)
    signal input vote_id;

    // ---- PUBLICZNE WYJSCIA ----

    /// Poseidon(priv_key, vote_id) — unikalny identyfikator glosu
    signal output nullifier;

    /// Poseidon(vote, salt) — zaszyfrowany glos
    signal output vote_commitment;

    // ============================================================
    // Constraint 1: vote jest binarny (0 lub 1)
    // Trick: v*(v-1) == 0 tylko dla v=0 i v=1
    // ============================================================
    signal vote_binary_check;
    vote_binary_check <== vote * (vote - 1);
    vote_binary_check === 0;

    // ============================================================
    // Constraint 2: nullifier = Poseidon(priv_key, vote_id)
    // ============================================================
    component nullifier_hash = Poseidon(2);
    nullifier_hash.inputs[0] <== priv_key;
    nullifier_hash.inputs[1] <== vote_id;
    nullifier <== nullifier_hash.out;

    // ============================================================
    // Constraint 3: vote_commitment = Poseidon(vote, salt)
    // ============================================================
    component commitment_hash = Poseidon(2);
    commitment_hash.inputs[0] <== vote;
    commitment_hash.inputs[1] <== salt;
    vote_commitment <== commitment_hash.out;

    // ============================================================
    // Constraint 4: Weryfikacja Merkle proof
    //
    // Algorytm:
    //   - Zaczynamy od liscia = Poseidon(priv_key)
    //   - Na kazdym poziomie:
    //       * merkle_indices[i] musi byc bitem (Constraint 5)
    //       * Mux1 wybiera kolejnosc (lewo/prawo) na podstawie merkle_indices[i]
    //       * Obliczamy hash pary: Poseidon(left, right)
    //   - Finalny hash musi zgadzac sie z publicznym merkle_root
    // ============================================================

    // Lisc = Poseidon(priv_key) — ta sama wartosc, ktora wyborca przekazal organizatorowi
    component leaf_hash = Poseidon(1);
    leaf_hash.inputs[0] <== priv_key;

    // Tablica obliczonych rootow na kazdym poziomie
    // computed[0] = lisc, computed[levels] = obliczony root
    signal computed[levels + 1];
    computed[0] <== leaf_hash.out;

    // Komponenty dla kazdego poziomu
    component level_hash[levels];
    component mux_left[levels];
    component mux_right[levels];

    for (var i = 0; i < levels; i++) {
        // ------------------------------------------------------------
        // Constraint 5: merkle_indices[i] in {0, 1}
        //
        // Mux1 NIE sprawdza, czy s jest bitem — liczy (c[1] - c[0]) * s + c[0]
        // dla dowolnego s. Bez tej linii atakujacy moze dobrac s i sibling tak,
        // zeby na ostatnim poziomie dostac prawdziwe dzieci roota (L*, R*),
        // i "udowodnic" czlonkostwo z dowolnym priv_key (wielokrotne glosy).
        // ------------------------------------------------------------
        merkle_indices[i] * (merkle_indices[i] - 1) === 0;

        // Mux1: out = s ? c[1] : c[0]
        // mux_left:  s=0 => current po lewej,  s=1 => sibling po lewej
        mux_left[i] = Mux1();
        mux_left[i].c[0] <== computed[i];       // index=0: current po lewej
        mux_left[i].c[1] <== merkle_path[i];    // index=1: sibling po lewej
        mux_left[i].s    <== merkle_indices[i];

        // mux_right: odwrotnie
        mux_right[i] = Mux1();
        mux_right[i].c[0] <== merkle_path[i];   // index=0: sibling po prawej
        mux_right[i].c[1] <== computed[i];      // index=1: current po prawej
        mux_right[i].s    <== merkle_indices[i];

        // Hash pary (left, right)
        level_hash[i] = Poseidon(2);
        level_hash[i].inputs[0] <== mux_left[i].out;
        level_hash[i].inputs[1] <== mux_right[i].out;

        computed[i + 1] <== level_hash[i].out;
    }

    // Obliczony root MUSI byc rowny publicznemu rootowi on-chain
    computed[levels] === merkle_root;
}

// Instancja dla drzewa glebokosci 6 (do 64 uprawnionych wyborcow)
// Publiczne inputy: merkle_root, vote_id
// Prywatne: priv_key, vote, salt, merkle_path[6], merkle_indices[6]
component main {
    public [merkle_root, vote_id]
} = AnonVote(6);

// Koszt (zmierzony: snarkjs r1cs info circuits/build/vote.r1cs):
//   Lacznie:               4 570 constraints (2179 nieliniowych + 2391 liniowych)
//                          < 2^13 = 8 192, wiec wystarcza ptau 2^13 lub wiekszy
//   Na poziom Merkle:      ~519 constraints (Poseidon(2) + 2x Mux1 + bit check)
//   Czesc stala:           ~1 460 constraints (nullifier, commitment, leaf, vote check)
//   Dla porownania glebokosc 20: 11 830 constraints
//   Czas prove (laptop):   ~270 ms (snarkjs groth16.fullProve, po rozgrzaniu; glebokosc 20: ~510 ms)
//   Weryfikacja on-chain:  ~300 000 CU (bez zmian — zalezy od liczby wejsc publicznych, nie od glebokosci)
