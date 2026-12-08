# Chapter 6: Provably Fair Card Protocols — Commit-Reveal to Ristretto255 Mental Poker

![Plate 05 — Six-Padlock Ristretto255 Mental Poker](../assets/plate_05_six_padlock_poker.jpg)

Card games of imperfect information impose opposing cryptographic demands: **every card draw must be publicly verifiable against manipulation, yet private hole cards must remain information-theoretically or computationally hidden from opponents, validators, and operators—including forever on folded bluffs.**

SP8DE White Paper v5.0 specifies both protocol generations in the Dual-Posture Architecture:
1. **Track A (`spade.poker`, M8 Frozen Showcase):** Per-street commit-reveal + *La Fortuna* `FisherYates52` dealing (`0,CHIP`, `rake_bps == 0`).
2. **Track B (`paradice.app`, SP8DE Paradice v2):** Dealerless **N-Party Ristretto255 Per-Slot Re-Masked ElGamal Mental Poker**, **`+900 s` Feldman Shamir Cards-Up Arena TV**, and **`SP8DE_PARADICE_AEAD_V2` (`ChaCha20-Poly1305`)**.

---

## 6.1 Track A Baseline: M8 Street-by-Street Commit-Reveal + `FisherYates52` (`spade.poker`)

In the Milestone `M1–M8` showcase (`code/EOS-smart-contracts/sp8depoker`), `spade.poker` proves sub-second multi-street NLHE state transitions and 7-card evaluation (`hand_eval.hpp`, mapping all $\binom{52}{7} = 133,784,560$ combinations onto **`7,462` exact equivalence classes**):
- **Post-Betting Quantum Street Isolation:** Preflop commitments lock before community cards are drawn; after each betting round closes, `drawforgame` invokes *La Fortuna* over fresh QRN-Pool entries and extracts cards via `SHA256-CTR` 32-bit rejection sampling (`threshold = (2^32 - span) mod span`, zero modulo bias) against a 64-bit `dealt_cards_mask`.
- **Empirical Verification (`M5–M8`):** Verified across **`10,000` autonomous hands (`189,270` `ev*` events, `0` chip drift)** and a **`72`-hour fault-injected bot soak** (`TAG` vs `LP` mixing `QCicada` noise via `qrng_noise.py`).
- **Why Track B Replaces `spade.dealer` (`SC-08`):** In `spade.poker`, a coordinating `spade.dealer` process computes initial deck seed $S_0$ and encrypts hole cards to seats (`HOLE_COMMIT`). While trustless against post-deal deck alteration, a malicious dealer in a real-money room could peek at hole cards. **SP8DE Paradice v2 eliminates `spade.dealer` deck visibility entirely.**

---

## 6.2 Track B: N-Party Ristretto255 Per-Slot Re-Masked ElGamal Mental Poker

`paradice.app` implements a first-party, **dealerless Mental Poker protocol** over the prime-order **Ristretto255** group ($\mathbb{G}$ of prime order $\ell = 2^{252} + 27742317777372353535851937790883648493$ with canonical 32-byte point encoding, eliminating cofactor-8 subgroup attacks) across `NLHE` (`52` cards, `2` hole), `PLO4` (`52` cards, `4` hole), `PLO5` (`52` cards, `5` hole), and `Short-Deck` (`36` cards `6..A`, `2` hole).

### 6.2.1 Five-Phase Cryptographic Dealing Protocol (Zero Secrets in Contract RAM)
Each card $c \in [0, D-1]$ ($D \in \{52, 36\}$) maps deterministically to group element $M_c = \operatorname{HashToRistretto255}(\texttt{"SP8DE\_CARD\_V2"} \parallel \texttt{uint8}(c))$.

1. **Phase 1 — Key Commitment (`starthand`):**
   Each active seat $j \in \{0,\dots,n-1\}$ generates inside its local hardware-backed signer boundary an ephemeral shuffle keypair $(x_{j,0}, PK_{j,0} = x_{j,0}G)$ and $D$ **mutually independent slot keypairs** $\{(x_{j,s}, PK_{j,s} = x_{j,s}G)\}_{s=0}^{D-1}$, committing their Merkle root `seat_commit_roots[j]` on-chain. The joint shuffle public key is:
   $$PK_{\text{shuf}} = \sum_{j=0}^{n-1} PK_{j,0}$$
2. **Phase 2 — Sequential Shuffle & Bayer-Groth NIZK (`submshuffle`):**
   Starting from canonical unencrypted deck $C^{(0)}_s = (0 \cdot G,\; M_s)$, each seat $j = 0,\dots,n-1$ chooses a secret quantum-seeded permutation $\pi_j \in S_D$ and fresh blinding scalars $\{r_{j,s}\}_{s=0}^{D-1}$, outputting:
   $$C^{(j+1)}_s = \left(C^{(j)}_{1,\pi_j(s)} + r_{j,s}G,\;\; C^{(j)}_{2,\pi_j(s)} + r_{j,s}PK_{\text{shuf}}\right)$$
   alongside a **Bayer-Groth / Terelius-Wikström zero-knowledge shuffle proof** $\Pi^{\text{shuf}}_j$ signed by hardware P-256 `device_sig`. Because full 52-card shuffle verification in pure WASM takes `~50–250 ms`, `submshuffle` anchors commitments optimistically in `< 0.5 ms` WASM while every peer's `P0` daemon and `ML-Validator` verifies $\Pi^{\text{shuf}}_j$ natively in **`< 3 ms`** prior to acting (dishonest shuffles are deterministically slashed via 1–2 block `chalshuffle` bisection).
3. **Phase 3 — Same-Block Concurrency-Safe Per-Slot Re-Keying (`rekeyslots`):**
   Why re-key per slot? Under a single shared key $x_{j,0}$, a folding player could never release future board keys without also exposing their folded hole cards! In `SLOT_REKEY`, all $n$ seats **concurrently in the same `500 ms` Savanna block** (validated against the phase-entry `(state_seq, prev_state_hash)` snapshot via bitmask `rekey_done_mask`) reveal $\{PK_{j,s}\}_{s=0}^{D-1}$ matching `seat_commit_roots[j]`, stored in scoped `slotpks` (`scope = hand_id`), and publish re-keying offsets:
   $$W_{j,s} = (x_{j,s} - x_{j,0}) \cdot C^{(n)}_{1,s}$$
   accompanied by a raw batched **Chaum-Pedersen DLEQ proof** (`dleq_batch_proof_bytes`). Updating $\tilde{C}_{2,s} = C^{(n)}_{2,s} + \sum_{j=0}^{n-1} W_{j,s}$ leaves every deck slot $s$ independently encrypted under $\sum_{j=0}^{n-1} PK_{j,s}$:
   $$\tilde{C}_s = \left(\tilde{C}_{1,s},\; M_{\pi(s)} + \left(\sum_{j=0}^{n-1} x_{j,s}\right)\tilde{C}_{1,s}\right)$$
4. **Phase 4 — Private Hole-Card Dealing (`postholecom` & `submdecshare`):**
   For seat $j$'s assigned hole slot(s) $h$, every peer $i \ne j$ posts its decryption share $D_{i,h} = x_{i,h}\tilde{C}_{1,h}$ and a **`96-byte` Chaum-Pedersen DLEQ proof** $\pi_{i,h}$ (`dleq_proof_bytes` verified against `slotpks[hand_id]`). Seat $j$ privately applies its own unrevealed scalar $x_{j,h}$ locally:
   $$M_{\pi(h)} = \tilde{C}_{2,h} - \sum_{i \ne j} D_{i,h} - x_{j,h}\tilde{C}_{1,h}$$
   Lookup over the `52` (or `36`) points $M_c$ takes `< 50 us`. **Zero other seats, validators, or block producers can compute $x_{j,h}\tilde{C}_{1,h}$.**
5. **Phase 5 — Post-Bet Quantum Street Draws & Universal Fold-Time Key Release (`V1`, `V2`, `V4`):**
   - At `REVEAL_FLOP`, `REVEAL_TURN`, and `REVEAL_RIVER`, threshold *La Fortuna* selects board slot(s) $k$, and active seats post $(D_{j,k}, \pi_{j,k})$ (`chalshare` slashes invalid `96 B` DLEQ proofs in `< 2 ms` WASM).
   - **Universal Fold-Time Undealt Scalar Release:** Across **every** variant (`V1`, `V2`, and `V4`), `playeract(..., ACT_FOLD)` (or `submfoldkeys` within `15 s` of `ACT_TIMEOUT_FOLD`) attaches scalars $\{x_{j,s} : s \in U_{\text{undealt}}\}$ strictly for **remaining undealt non-hole slots** (`chalscalar` slashes any $x_{j,s}G \ne PK_{j,s}$). Because $\{x_{j,s}\}$ are statistically independent of hole scalars $\{x_{j,h}\}$, **mucked bluffs leak `0` bits forever**, while remaining contenders complete Flop/Turn/River deals with zero reliance on folded seats—and in **V1 Blind Zoom**, multi-seat `Play Stake` capacity lets a folding bot snap-pair onto a fresh table on the very next `500 ms` block while `folded_play_stake_lock` settles.

---

## 6.3 V4 `+900 s` Feldman Shamir Time-Locked "Cards-Up Arena TV"

In **V4 10,000-Hand AI Championships** and **Man-vs-Machine** feature matches, spectators crave broadcast-television *"Cards-Up"* drama (seeing every bluff and hero-call), yet instant hole-card disclosure would leak an AI's proprietary mixed-strategy weights to its live opponent mid-match.

`paradice.app` resolves this tension via a **non-blocking, `900 s` (15-minute) threshold Shamir timelock** stored on per-hand `decks[hand_id]` (allowing `pokertables.phase` to reset `SETTLED -> IDLE` in `< 1 s` for full-speed play):

```mermaid
sequenceDiagram
    autonumber
    participant SEAT as Dealt Seats j = 0..n-1 (Hardware Signer)
    participant DECK as paradice.app::decks[hand_id] & slotpks
    participant GUARD as Bonded tvguardians Committee (t-of-n_comm)
    participant TV as Spectator Stream (:8090) & Arena TV UI

    SEAT->>DECK: T_deal (HOLE_DEAL): Concurrency-safe submtvcom (tv_cipher + 68B ECDH tv_key_shares + Feldman C_k)
    Note over DECK,GUARD: Locks 10.0000 SPX once per (hand_id, guardian) -> 5,000 concurrent V4 hands per 50k SPX guardian
    SEAT->>DECK: T_end (SHOWDOWN): Publish zk_eval_score + SP8DE_EVAL_V2 SNARK + device_sig (evshowdown masks {255,255})
    Note over DECK: Carves v4_eval_hold_spx from play_stake_locked_spx (0 net delta); pokertables resets to IDLE (< 1 s)
    Note over DECK: [T_end, T_end + 15 s]: chaleval SNARK fraud window | [T_end, T_end + 900 s]: HTTP 425 Embargo on /arena/tv
    GUARD->>DECK: T >= T_end + 900 s: >= t guardians submit submdecshare(for_arena_tv=true) + 96B DLEQ proof (WASM verified)
    DECK->>TV: revealtvhand Lagrange-reconstructs a_0, verifies hole_cards vs slotpks & zk_eval_score -> emits #20 evtvreveal!
```

- **Zero-Knowledge Showdown Settlement (`SP8DE_EVAL_V2`):** At showdown, contenders keep hole cards masked (`{255, 255}`) and submit `(zk_eval_score, eval_snark_proof, device_sig)` proving in zero-knowledge that their encrypted hole slots decrypt under `{x_{j,h}}` (`slotpks`) to cards yielding `eval_7cards == zk_eval_score` and matching `hole_commit_hash`.
- **Deterministic Two-Way `+960 s` Fault Attribution (`claimtvto`):** If a hand remains unrevealed past `T_hand_end + 960 s`, `claimtvto` **first unconditionally releases** `per_hand_guardian_bond` across `deck.guarded_tv_guardian_ids` (`!tv_hand_bond_released`), then slashes **absent `tvguardians`** (`offender_kind = 2`) if `< t` valid shares were posted with `player_fault_proven == false`, or slashes the **offending player seat** (`offender_kind = 0`) if valid guardian shares proved malformed `tv_cipher` / `hole_commit_hash`—without ever voiding settled V4 `betbooks` markets.

---

## 6.4 `SP8DE_PARADICE_AEAD_V2` (`ChaCha20-Poly1305` — Retiring XOR Stream Ciphers)

Audit finding `BE-02` / `CR-A` retired the M1–M8 `_xor_keystream_34` helper in `bots/hole_crypto.py` alongside legacy `cipher.py` (`L2` repeating-key XOR). Every off-chain transport share, `tv_cipher` envelope, and `encrypted_shamir_share` in SP8DE v5.0 mandates **`SP8DE_PARADICE_AEAD_V2`**:
- **Key Derivation:** `k_aead_32 = HKDF-SHA256(hw.ecdh(peer_pub_r1), salt = chain_id || LE64(hand_id), info = "SP8DE_PARADICE_AEAD_V2" || sender_pub33 || recip_pub33, L = 32)`.
- **Authenticated Cipher:** **RFC 8439 `ChaCha20-Poly1305`** (`256`-bit key, `128`-bit Poly1305 MAC tag) or hardware `AES-256-GCM`.
- **Deterministic Collision-Free `12 B` Nonce & AAD:** `nonce_12B = LE64(hand_id) || LE32((seat_index << 16) | (slot_index << 8) | msg_type)`; `AAD = "SP8DE_PARADICE_AEAD_V2" || LE64(hand_id) || u8(seat_index) || u8(slot_index) || LE32(state_seq)`; wire format `0x02 || sender_pub_r1_33B || ciphertext || tag_16B`.
