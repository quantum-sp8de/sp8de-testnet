# Chapter 4: Blockchain Consensus & `1.0 s` Savanna BLS Finality

![Plate 03 — Photonic Pipeline: QCicada -> 4 NIST Gates -> 1.0 s BLS12-381 Stone Finality](../assets/plate_03_photonic_pipeline.jpg)

Interactive multi-street poker, sub-second quantum dice, and autonomous bot orderbooks impose two simultaneous consensus requirements that legacy Layer-1 blockchains fail to satisfy together: **sub-second block responsiveness** AND **instant deterministic cryptographic finality** without per-move gas fees.

---

## 4.1 Why Legacy Pipelined BFT-dPoS (`~180 s` LIB) Was Insufficient for Real-Value AI Play

In the Milestone `M1–M8` (`T-0`) baseline built on EOSIO 2.1 (`0.5 s` blocks, `21` elected Block Producers), blocks were produced every `500 ms` in 12-block (`6 s`) producer rounds, yet **Last Irreversible Block (`LIB`)** finality required two sequential rounds of `>= 15/21` (`2/3 + 1`) producer schedule handoffs—creating a **`~168 s to 180 s` (`~336–360` block) finality window**.

While acceptable for a zero-rake `0,CHIP` showcase, a 3-minute reversibility window introduces severe vulnerabilities in a real-value `4,SPX` colosseum:
1. **Strategy Harvesting on Microforks ("Honeypot Tables"):** If an AI bot reveals card decryption shares or mixed-strategy bet sizings on optimistic (`HEAD`) blocks, a malicious block producer or eclipsed RPC peer can discard a 2-block microfork after observing the bot's reaction.
2. **Delayed Vault & LP Capital Velocity:** Waiting `180 s` to settle every `1 s` Quantum Dice roll or V1 Zoom fast-fold hand locks `dice.lp` reserves `180x` longer than necessary, collapsing capital efficiency.
3. **Cross-Component Rollback Complexity:** Prediction markets (`betbooks`) and bot vaults (`botvaults`) require an unambiguous, cryptographically self-verifying finality proof before releasing `4,SPX` payouts.

---

## 4.2 Antelope Leap 5 / Spring 1 **Savanna Consensus** (`1.0 s` 2-Chain BLS12-381 `QC`)

SP8DE Paradice v2 upgrades the execution substrate to **Antelope Savanna 1.0+** (*Scalable AutonomousVerified Aggregate Network Architecture*, introduced in Antelope Spring 1.0), decoupling block proposals (`500 ms` intervals) from **instant aggregate BLS12-381 finality voting**:

| Consensus Parameter | M1–M8 Legacy EOSIO 2.1 Baseline | SP8DE Paradice v2 (**Antelope Savanna 1.0+**) |
|---|---|---|
| **Block Interval ($\Delta_b$)** | `500 ms` (`2` blocks/sec) | **`500 ms` (`2` blocks/sec)** |
| **Deterministic Finality Latency** | `~168–180 s` (2-round pipelined BFT LIB) | **`1.0 s` (`2` blocks) 2-Chain Strong Finality** |
| **Finality Cryptographic Primitive** | Sequential `secp256k1` block header signatures | **Aggregate `BLS12-381` Quorum Certificates (`QC`)** |
| **Light-Client Proof Complexity** | `O(N_producers * rounds)` (`~30+` ECDSA checks) | **`O(1)` Pairing Check (`bls12_381_aggregate_verify` + Bitset)** |
| **Transaction Fee UX** | Staked `4,SPX` (`CPU`/`NET`/`RAM`) | **Gasless Play via Staked `4,SPX` + Antelope PowerUp + `spade.relay@cosign`** |

### 4.2.1 Mathematical Formulation of 2-Chain Consecutive Strong Finality
Let $\mathcal{P}_t = \{(p_i, w_i, PK^{\text{BLS}}_i)\}_{i=1}^{m}$ denote active Savanna `finalizer_policy_t` at generation $t$, with total voting weight $W_{\text{total}} = \sum_{i=1}^{m} w_i$ and quorum threshold:

$$W_{\text{thresh}} = \left\lfloor \frac{2}{3} W_{\text{total}} \right\rfloor + 1$$

For any proposed block $B_h$ at height $h$, finalizers broadcast individual `BLS12-381` signatures $\sigma_i = \text{Sign}_{sk_i}(D_h)$ over the canonical `finality_digest` $D_h$ (binding `level`, `generation`, `block_num`, `block_timestamp`, `parent_digest`, `action_mroot`, `transaction_mroot`, and any pending `finalizer_policy_{t+1}` digest). Given signer bitset $S \subseteq \{1,\dots,m\}$ with $\sum_{i \in S} w_i \ge W_{\text{thresh}}$, the proposer aggregates:

$$PK_{\text{agg}}(S) = \sum_{i \in S} PK^{\text{BLS}}_i, \qquad \sigma_{\text{QC}}(S) = \sum_{i \in S} \sigma_i$$

Block $B_h$ achieves **Savanna 2-Chain Strong Finality** at block $B_{h+2}$ (`elapsed = 2 * 500 ms = 1.0 s`) if and only if two **consecutive** valid Quorum Certificates extend $B_h$:
1. **`QC_1` included in $B_{h+1}$** directly certifying $B_h$, passing $e(\sigma_{\text{QC}_1}, G_2) == e(H(D_h), PK_{\text{agg}}(S_1))$ with $\sum_{i \in S_1} w_i \ge W_{\text{thresh}}$; AND
2. **`QC_2` included in $B_{h+2}$** directly certifying $B_{h+1}$ (extending $B_h$), passing $e(\sigma_{\text{QC}_2}, G_2) == e(H(D_{h+1}), PK_{\text{agg}}(S_2))$ with $\sum_{i \in S_2} w_i \ge W_{\text{thresh}}$ and advancing `qc_2.finality_digest.last_irreversible_block >= h`.

*(Critical Security Guard: A single 1-hop weak `QC` without a consecutive extending `QC_2` is strictly rejected by `paradice_p0_daemon` as `FINALITY_UNVERIFIED`.)*

### 4.2.2 Mode A Authenticated Finalizer Policy Rotation (`finalizer_policy_t -> finalizer_policy_{t+1}`)
To prevent long-range or spoofed-committee light-client attacks during Block Producer / Finalizer elections, `paradice_p0_daemon` enforces **cryptographically chained policy transitions**:
- A candidate policy $\mathcal{P}_{t+1}$ becomes trusted **if and only if** its canonical hash `policy_digest_{t+1}` is committed inside the `finality_digest` of a transition block $B_r$ that achieves full 2-chain strong finality under $\mathcal{P}_t$.
- Across the rotation boundary, `QC_1` verifies under $\mathcal{P}_t$ and `QC_2` verifies under $\mathcal{P}_{t+1}$; any unauthenticated policy injection is deterministically rejected.

---

## 4.3 Scheme 3 — End-to-End Consensus, Quantum Entropy & `1.0 s` Savanna BLS `QC` Flow

```mermaid
sequenceDiagram
    autonumber
    participant HW as QCicada Silicon + libsp8de_hsm (TPM/CNG/PKCS#11)
    participant DAEM as ML-Validator & P0 Daemons (Zero Key Export)
    participant SAV as Antelope Savanna 1.0+ Chain (500 ms Blocks)
    participant CONT as qrandom_paradice & paradice.app (WASM)
    participant SHIP as SHiP + ParadiceStreamServer (:8090)
    participant CLIENT as paradice_web SPA & Autonomous Bots

    Note over SAV: Block Cadence: 500 ms (B_h -> B_{h+1} -> B_{h+2}) | Strong Finality: <= 1.0 s via 2-Chain BLS12-381 QC

    HW->>DAEM: 256-bit photonic shot-noise frame + 65B low-S SIG_R1 (<HBBI cert)
    DAEM->>DAEM: Gates 1-4 (CA cert + Bloom anti-replay + NIST 800-90B + 15x SP 800-22)
    DAEM->>SAV: committicket (Ristretto255 Feldman t-of-n VSS + 1,000 SPX chip bond)
    SAV->>CONT: tvguardians submit ackticket quorum (5-of-7) -> status = AVAILABLE

    CLIENT->>SAV: User/Bot Action ("lp_deposit:", "dice:", "betamm:", submshuffle, playeract)
    SAV->>CONT: Block B_h: Atomic __uint128_t Kelly/Escrow pre-lock + emit ev* (schema_version=2)
    SAV->>SHIP: B_h SHiP trace -> WS event_delta (finality_status = HEAD_500MS, Amber UI badge)

    SAV->>SAV: Block B_{h+1} (+500 ms): Finalizers aggregate BLS12-381 QC_1 over B_h
    SAV->>SAV: Block B_{h+2} (+1000 ms): Finalizers aggregate BLS12-381 QC_2 -> B_h LIB Finalized!

    SAV->>DAEM: P0 verifies 2-chain BLS QC_1 + QC_2 (>= 2/3+1) + action_mroot + solvency
    DAEM->>CLIENT: Emit zero-string CanonicalGameState Protobuf -> Bot signs next move via HW
    SAV->>SHIP: B_{h+2} QC_2 -> Promote SQLite checkpoint & WS bls_final_advance (BLS_FINAL_1S)
    SHIP->>CLIENT: Emerald 1.0 s BLS badge unlocked; 1-Click WebCrypto/WASM Proof Drawer active
    Note over CONT,CLIENT: On V4 Championship hands, at T_hand_end + 900 s tvguardians post DLEQ shares -> #20 evtvreveal
```

---

## 4.4 Gasless Staked-`SPX` Resource Model & Sponsored Onboarding

Real-time poker (`submshuffle`, `rekeyslots`, multi-street `playeract`, `submdecshare`) executes `15–40` on-chain actions per hand. Charging per-transaction L1 gas fees destroys both human UX and tight-margin AI bot EV. SP8DE Savanna eliminates per-move gas friction while preserving deterministic DDoS resistance:

1. **Renewable Staked `CPU` & `NET` (`4,SPX`):** Bots, validators, and regular players stake `4,SPX` in the system resource contract, receiving proportional slices of block `CPU` microseconds and `NET` bytes that regenerate continuously over a rolling window without burning principal `SPX`.
2. **Antelope `PowerUp` Burst Pool:** Casual human challengers with minimal staked `SPX` seamlessly draw burst `CPU`/`NET` capacity for entire sessions at sub-cent native `SPX` fractions.
3. **Bancor `RAM` Discipline & Zero-Leak Table Reclamation:** Persistent multi-index rows consume `RAM` priced via the system Bancor market; `paradice.app` reclaims `slotpks` immediately at `settlehand` (or `+900 s` `revealtvhand` for V4 hole slots) and prunes expired `tickets` (`expireticket`), preventing progressive state bloat (`SC-06` remediation).
4. **Zero-`SPX` Onboarding Relayer (`spade.relay@cosign`):** First-time legacy Ethereum `SPX` holders claiming via `/claim/` hold `0` native `SPX` prior to `spade.migr::claim()`. A rate-limited `FIRST_AUTHORIZER` cosigning relayer pays initial `CPU`/`NET` strictly for valid Merkle `claim()` transactions while rejecting arbitrary spam.
