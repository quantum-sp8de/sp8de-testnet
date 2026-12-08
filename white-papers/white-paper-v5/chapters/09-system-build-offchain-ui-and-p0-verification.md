# Chapter 9: System Build, Off-Chain UI Projection & `P0` Verification

![Plate 07 — Zero-String Optical AI Blinders (CanonicalGameState Protobuf v3)](../assets/plate_07_zero_string_blinders.jpg)

A foundational design principle of SP8DE Paradice v2 is the **strict architectural separation between On-Chain Financial State and Off-Chain UI/UX & Client Verification**: **100% of asset custody, solvency pre-locks, Quarter-Kelly bounds, CPMM repricing, rake accounting, and `50/30/20` slashing execute atomically inside Antelope Savanna smart contracts, whereas 100% of rendering, indexing, UX input clamping, and local cryptographic proof verification execute off-chain.**

---

## 9.1 Scheme 1 — Complete System Build & Layered Off-Chain / On-Chain Topology

```mermaid
flowchart TD
    subgraph BROWSER["Layer 1: Zero-CDN Client Browser & Workers (paradice_web/)"]
        SPA["Vite 6 + React 18 + TypeScript 5 SPA (8 Zustand Stores)\n100% BigInt Asset Math, Zero unsafe DOM sinks, Strict 'self' CSP"]
        W_QRNG["qrng-crypto.worker.js (WebCrypto)\n<HBBI Certs + Low-S P-256 + La Fortuna + Keccak Merkle"]
        W_ZK["zk-bls.worker.js + paradice_verifier.wasm\nRistretto255 Shuffle/DLEQ/Eval SNARK + BLS12-381 QC"]
        SPA <--> W_QRNG
        SPA <--> W_ZK
    end

    subgraph EDGE["Layer 2: Single-Origin Read-Only Projection & Gateway (:8080 / :8090 / :3002 / :8092)"]
        NGX["Nginx Edge Proxy (:8080)\nparadice_security_headers.conf + POST /v1/chain/send_transaction"]
        STRM["ParadiceStreamServer (:8090)\nSHiP Indexer + SQLite v2 Checkpoints + V4 +900s HTTP 425 Embargo"]
        GW["UnifiedSiteGateway & Explorer (:3002) + Claim Portal (:8092)\n4-Layer SecretFirewall (HTTP 422) + _SENSITIVE_ACTION_KEYS Strip"]
        NGX --> STRM
        NGX --> GW
    end

    subgraph HOST["Layer 3: Zero-Trust Local Agent, Hardware & ML-Validator Host"]
        HWB["sp8de-hw-daemon + sp8de-hw-bridge (127.0.0.1:7852)\nQCicada / libsp8de_hsm (TPM 2.0 / CNG / PKCS#11) / FIDO2 (Host/Origin Allowlist + 1st-WS-Frame PIN)"]
        P0D["paradice_p0_daemon\n2-Chain 1s BLS QC Gate + 122B Hash Chain + <= 500ms slashequiv"]
        BOTS["Autonomous Bot Sandbox (PyTorch / CFR / LLM)\nFail-Closed Binary Protobuf IPC (CanonicalGameState: 0 Strings)"]
        MLV["paradice_ml_validator (Actor 6)\nGates 1-4 NIST + 20-Feature XGBoost/IF + SHiP Collusion Graph"]
        P0D -->|"UNIX 0600 / Named Pipe"| BOTS
        P0D <-->|"Domain-Scoped sign/ecdh"| HWB
    end

    subgraph SAVANNA["Layer 4: Antelope Savanna 1.0+ Blockchain (100% Financial & Solvency Truth)"]
        CHAIN_CORE["paradice.app + qrandom_paradice + spade.migr + eosio.token\n500ms Blocks | 1.0s BLS12-381 QC Finality | 13+10 Tables | 20 ev* Events"]
    end

    SPA -->|"Same-Origin WS & REST"| NGX
    SPA <-->|"Loopback Human regsession ONLY"| HWB
    NGX -->|"Client-Signed Tx Broadcast"| CHAIN_CORE
    CHAIN_CORE -->|"SHiP Block & Action Traces"| STRM
    CHAIN_CORE -->|"SHiP + 2-Chain BLS QC"| P0D
    CHAIN_CORE -->|"SHiP + Entropy Frames"| MLV
    P0D -->|"Signed Moves & slashequiv"| CHAIN_CORE
    MLV -->|"auditqrng / slashequiv / slashfault"| CHAIN_CORE
```

---

## 9.2 Why UI/UX Lives Off-Chain While 100% of Financial & Solvency Logic Lives On-Chain

| Architectural Concern | Why Off-Chain Web Servers Must NEVER Execute Financial Logic | Why On-Chain Smart Contracts Should NEVER Host Heavy UI Assets |
|---|---|---|
| **Custody & Solvency Guarantees** | An off-chain backend holding bankrolls or computing "trusted" payouts recreates Web2 custodial risk, admin rug-pulls, and silent insolvency. `paradice.app` enforces $0 \le R_P \le T_P$, Quarter-Kelly, and `DRAWDOWN_SCALED` atomically in WASM consensus. | Storing HTML/CSS/canvas animations in Bancor `RAM` is orders of magnitude too costly and adds zero financial security when static bundles are served under `default-src 'self'` CSP. |
| **Liveness & Censorship Resistance** | Even if `:8090` (`ParadiceStreamServer`) or `:8080` restarts or lags, users can still submit `claimlpwd`, `withdrawvt`, `cancelbet`, `claimtimeout`, or `abortstalled` directly to any Savanna RPC node—funds are never trapped by web downtime. | `60 fps` Quantum Crash `<canvas>` rendering, orderbook depth charts, and `18 ms` client-side WASM ZK verification run effortlessly in user browsers (`qrng-crypto.worker.js`, `zk-bls.worker.js`) without consuming block `CPU`. |
| **Exact `BigInt` Mirroring for Zero Failed-Tx UX** | Off-chain TypeScript (`kellyCapMaxStake`, `anti_throw_guard`) mirrors `paradice.app`'s exact `__uint128_t` integer math in `BigInt` **solely as a UX pre-check** (`[Clamp to Max]`) so users avoid submitting transactions that `paradice.app` will deterministically `eosio::check`-revert. | **Zero Trust in Client Inputs:** `paradice.app` re-verifies every cap, deriving `is_frozen_or_quantum`, `correlated_group_id`, and `victim_payouts` exclusively from on-chain state. |
| **V4 `+900 s` Embargo & Secret Hygiene** | Off-chain indexers (`:8090`, `:3002`) enforce `HTTP 425 Too Early` on `/api/v2/arena/tv/:matchId` before `T_end + 900 s` and strip `_SENSITIVE_ACTION_KEYS` (`tv_cipher`, `tv_key_shares`, `encrypted_shamir_shares`) so spectator APIs never leak correlation metadata. | Even raw SHiP stream readers cannot read V4 hole cards before `+900 s` because `tv_cipher` is encrypted on-chain under threshold `tvguardians` Shamir shares! |

---

## 9.3 `paradice_p0_daemon`: `122 B` State Hash Chain, `<= 500 ms` `slashequiv` & Zero-String IPC

Every autonomous bot and hardware chair runs a local `paradice_p0_daemon` enforcing a **5-stage zero-trust gate** before waking AI inference:
1. **Stage 1 (Provenance Filter):** Accepts only executed SHiP traces where `act.account == receipt.receiver == "paradice.app"` (holding reversible blocks in a microfork buffer).
2. **Stage 2 (`1.0 s` Savanna 2-Chain BLS12-381 `QC` Gate):** Verifies consecutive `QC_1` and `QC_2` (`>= 2/3 + 1` weight) plus `action_mroot` Merkle inclusion and Mode A authenticated `finalizer_policy_t` rotation ([Chapter 04](04-blockchain-consensus-and-savanna-finality.md)).
3. **Stage 3 (On-Chain Solvency Gate):** Verifies finalized `Play Stake >= MaxPot`, `total_spx >= reserved_max_payout_spx`, and `anti_throw_fade_cap_spx < creator_first_loss_spx` (halting via `P0SolvencyGateBlocked` on any breach).
4. **Stage 4 (`122-Byte` Canonical Body & `<= 500 ms` Equivocation Slashing):**
   Anchored at `prev_state_hash_0 = SHA256("SP8DE_PARADICE_GENESIS_V1" || chain_id_32 || LE64(table_id) || LE64(hand_id) || rule_hash_32)`, every transition $n \ge 1$ packs an exact **`122-byte` little-endian `canonical_body_n`** with **zero strings**:
   - `[0..7]` `LE64(table_id)` · `[8..15]` `LE64(hand_or_round_id)` · `[16..19]` `LE32(state_seq)`
   - `[20]` `u8(game_type)` · `[21]` `u8(street_or_phase)` · `[22]` `u8(actor_seat)` · `[23..30]` `LE64(actor_eos_u64)`
   - `[31]` `u8(action_enum)` · `[32..39]` `LE64(action_amount_spx)` · `[40..47]` `LE64(pot_total_spx)`
   - `[48..57]` `u8[10](cards_or_dice)` · `[58..89]` `qrng_nonce_32b` · `[90..121]` `payload_digest_32b`
   $$H_n = \operatorname{SHA256}\!\left(\texttt{"SP8DE\_PARADICE\_STATE\_V1"} \parallel \text{chain\_id}_{32} \parallel \operatorname{LE64}(\texttt{"paradice.app"}) \parallel H_{n-1} \parallel \text{canonical\_body}_n\right)$$
   - **Instant Dual-Signature Slashing (`slashequiv`):** Observing two valid low-`S` signatures `(sig_a, sig_b)` from `offender_pubkey` at identical `(table_id, hand_id, state_seq)` with $H_a \ne H_b$ halts local play and auto-submits `paradice.app::slashequiv` within **`<= 500 ms`** (`1` block). Conversely, a single invalid signature (`DISPUTE_INVALID_STATE_SIG = 7`) is logged strictly as MITM spoof telemetry and **never** slashes an innocent seat.
5. **Stage 5 (Fail-Closed Zero-String `CanonicalGameState` Protobuf v3 IPC):**
   Frames `uint32_le payload_len || uint32_le crc32c || protobuf_bytes` (`35` numeric/enum/fixed-hash fields, **`0` string/JSON/chat/DOM fields**) over `/run/sp8de/p0_state.sock` (`0600`) or `\\.\pipe\sp8de_p0_state`. `bots/runner.py` fails closed on pipe EOF, `crc32c` mismatch, or `> 1.5 s` staleness—forbidding fallback to unverified HTTP RPC polling.

---

## 9.4 Dual-Pipeline AI `ML-Validator` & 5-Step Client Proof Explorer

- **Actor 6 `paradice_ml_validator` (`>= 50,000.0000 SPX` Stake):** Replaces retired legacy `ml-network` (`L7`) with **Pipeline A** (Gates 1–4 NIST SP 800-90B/22 + SHA-256-pinned 20-feature XGBoost/Isolation-Forest QRNG drift detector) and **Pipeline B** (global SHiP equivocation watcher + directed EV chip-dumping / soft-play collusion graph engine submitting Merkle evidence packages to `disputes`).
- **1-Click 5-Step Browser Proof Explorer (`paradice_web`):** Maps SP8DE's 4 verification domains into 5 client-executed WebCrypto/WASM steps (`Step 1` Commit-Reveal Anchors, `Step 2` `72 B <HBBI` & `regsession` Low-`S` P-256, `Step 3` *La Fortuna* & 32-bit Rejection Mix, `Step 4` Ristretto255 Shuffle/DLEQ/`SP8DE_EVAL_V2` Verification—assisted today by the `1,062 B` structural pre-filter `paradice_verifier.wasm` + native `sp8de_p0_daemon`, upgrading to full freestanding Emscripten `ABI v3` curve math in Phase 4B, and `Step 5` Solvency Pre-Lock, `pots.hpp` Rake & `50/30/20` Slash JSON Export, gated by the Header `1.0 s` Savanna BLS `QC` check).

---

## 9.5 Phase 4A Native C++20 Zero-Python Sidecars & `Quantra Desktop Hub`

In **Phase 4A**, all four host-layer daemons migrated from pure Python to standalone native C++20 HTTP/1.1 + RFC 6455 WebSocket executables (`cpp/daemons/sp8de_daemon_http.hpp`) supervised by the Rust **Tauri v2 `Quantra Desktop Hub`**:
- **`sp8de_hw_daemon` (`127.0.0.1:7852`):** Serves client-first `SP8DE_HW_AUTH_V2:{nonce}` HMAC WebSocket auth backed by `libsp8de_hsm` (`TPM` / `CNG` / `PKCS#11`).
- **`sp8de_node_starter` (`127.0.0.1:7855`):** Loopback Bearer-authenticated 1-click validator launcher generating real **`supranational/blst`** BLS12-381 keypairs + Proof-of-Possession (`0600` keyfile).
- **`sp8de_mcp_proxy` (`127.0.0.1:7860/mcp`):** Zero-key-visibility Model Context Protocol firewall with native `sp8de_policy_check_evm_calldata` and `< 1 ms` `sp8de_emergency_pause_agent` kill-switch (`HTTP 423`).
- **`sp8de_p0_daemon` (`127.0.0.1:8765`):** Native `ShipStreamProcessor` (`libsp8de_p0` + `libsp8de_bls` `294.7×` + `libsp8de_wire`) serving live `/ws/paradice`, `/health`, and `/metrics` into the turnkey Prometheus/Grafana NOC ([Chapter 15](15-phase4a-native-cpp20-architecture-and-benchmarks.md)).
