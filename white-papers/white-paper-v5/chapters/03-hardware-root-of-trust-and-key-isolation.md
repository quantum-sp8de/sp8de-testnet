# Chapter 3: Hardware Root of Trust & The Zero-Key-Visibility Invariant

A defining architectural requirement of SP8DE v5.0 is **total cryptographic key isolation across autonomous agents and user-facing services**. Specifically, this chapter provides a formal architectural and game-theoretic answer to two foundational questions:

1. **Why—and by what exact mechanisms—can neither autonomous Poker Bots nor Onboarding/Gateway AI Agents ever see, hold, log, or reconstruct user or operator private keys** (across Antelope `PVT_K1` / `PVT_R1` representations, Base58 WIF strings, PEM key blocks, BIP-39 mnemonics, or raw 64-hex scalars)?
2. **Why is this Zero-Key-Visibility Invariant existentially important** to the solvency, anti-collusion integrity, slashing non-repudiation, and prompt-injection immunity of an autonomous AI gaming economy?

---

## 3.1 The `<HBBI` Hardware Root of Trust & Honest Custody Separation (`Phase 4A`)

Every physical SP8DE `qrng.xyz` `QCicada` device is attested by an offline-ceremony **Protocol Certificate Authority** backed in production by **`NativeHardwareCASigner`** (`infra/devreg/hsm_signer.py` over C++20 **`libsp8de_hsm`** — `TPM 2.0` / Windows `CNG` / `PKCS#11` with `CKA_SENSITIVE = True`, `CKA_EXTRACTABLE = False`, zero private scalars in Python RAM) or **Argon2id v3** sealed envelopes (`time_cost=3, memory_cost=65536, parallelism=2`, zero hardcoded default passphrases).

> **Honest Hardware Custody Separation (`C6` & `Phase 4A` Invariant):** A photonic `QCicada` USB module (`0x51`/`0x52` packets) is strictly an attested **physical entropy liveness source (`entropy_liveness_only`)**—hardened with persistent file-backed anti-replay nonces and explicitly rejected as standalone identity authority in `--hardened` mode. Financial and transaction-signing custody resides separately inside **`libsp8de_hsm` (`TPM 2.0` / `CNG` / `PKCS#11` / `FIDO2` / `Secure Element`)** or explicitly tagged `software_isolated_process` running constant-time OpenSSL P-256, `mlock`/zeroized `SecureBuffer`, exact EIP-1014 `CREATE2`, and a **2-party commit-reveal `AntiKleptoSession`** neutralizing *Dark Skippy* nonce exfiltration.

Upon verified enrollment (`infra/devreg/devreg_server.py`), the Protocol CA issues a canonical **72-byte `<HBBI` binary device certificate**:

$$\text{cert\_payload\_72b} = \underbrace{\texttt{uint16\_le}(0)}_{\text{reserved (2 B)}} \;\parallel\; \underbrace{\texttt{uint8}(\text{maj} \ge 1)}_{\text{hw\_maj (1 B)}} \;\parallel\; \underbrace{\texttt{uint8}(\text{min})}_{\text{hw\_min (1 B)}} \;\parallel\; \underbrace{\texttt{uint32\_le}(\text{serial} > 0)}_{\text{device\_serial (4 B)}} \;\parallel\; \underbrace{X_{32} \parallel Y_{32}}_{\text{NIST P-256 PubKey (64 B)}}$$

- **Remediation of Legacy `<HHI` Defect (`SEC-07`):** Enforcing `hwrev_maj >= 1` at byte offset `2` deterministically rejects legacy `<HHI`-packed certificates where 16-bit header mispacking zeroed out byte `2`.
- **Zero Secret Material in Enrollment (`devreg`):** The device generates its `NIST P-256` (`secp256r1`) keypair internally inside silicon and proves possession via a canonical low-`S` challenge-response signature (`BE-03` hardened). Neither the host OS, `devreg_server.py`, nor the blockchain ever sees the private scalar $d_{\text{hw}}$; only the 64-byte public point $(X_{32}, Y_{32})$ and 64-byte CA signature are registered on-chain via `paradice.app::regdevice` or `regchipgen`.

### 3.1.1 Operational Enclave Keys: Authentication Is Not Entropy

The generator host enclave key is an **operational authentication key**, not a randomness seed. It does **not** generate, hide, reveal, or predict quantum random numbers. The photonic `QCicada` hardware produces entropy from physical shot noise; the host enclave merely signs the canonical batch digest so the chain can verify that a registered generator identity authorized the submission (`qrandom.para::submitbatch`). Publishing the enclave public key (`PUB_R1_...`) is therefore safe for the same reason publishing a TLS certificate public key is safe.

The security consequence of compromise is precise rather than mystical:

| Enclave-key event | What an attacker cannot do | What an attacker may attempt | Required mitigation |
|---|---|---|---|
| Public key disclosure | Nothing: public keys are public by design | — | No mitigation required |
| Private key compromise without host control | Cannot predict past/future quantum output and cannot decrypt entropy | Impersonate the registered generator if they can also reach the chain with account-compatible authorization; advance `last_seq_num`; submit malformed or statistically biased batches | Narrow permission, rotation, monitoring, validator quality audits, quarantine/slashing |
| Private key compromise with host malware | Cannot extract the sealed stick scalar merely by knowing the enclave key | Select, suppress, replace, or fake host-visible entropy batches until detected; degrade generator reputation; if the same key is also full `@active`, potentially escalate into capital control | Hardware-backed key custody, custom least-privilege permission, separate capital authority, immediate `updateauth`/rebind rotation |
| Private key loss/deletion | Does not erase historical entropy or the physical device | Prevents continued signing under the registered identity until rotation/rebinding | Cold `@owner` recovery, key rotation, operator-assisted registry update |

This is why the authority model must remain explicit: **`@owner` is account sovereignty, `@active` is capital/administrative authority, and a dedicated generator/session permission is operational only.** A hot enclave key must never silently become unrestricted capital authority. It must be narrowly permissioned, rotatable, and ideally hardware-backed by TPM 2.0, Windows CNG, PKCS#11, FIDO2, or a Secure Element. A `software_isolated_process` implementation is acceptable only as an explicitly labeled testnet/interim custody tier—not as the final mainnet hardware-custody claim.

#### Open hardening requirement — zero-visibility / zero-substitution entropy path

The current pragmatic host-signed batch path must not be treated as the final entropy-integrity ideal. If host software can read plaintext quantum values before signing them, then a fully compromised host may be able to choose, suppress, replace, or fabricate candidate values before producing a valid enclave signature. Statistical audits, multi-chip mixing, monotonic sequence numbers, quarantine, and slashing bound the blast radius, but they do not by themselves prove end-to-end physical origin of every value.

The mainnet hardening requirement is therefore:

> **A compromised host or enclave signing key must, at worst, be able to withhold service—not undetectably choose the generated random numbers.**

Candidate mechanisms to be validated before mainnet include: on-chain verification of stick-signed `0x51/0x52` frames against the permanent hardware registry; threshold ticket commitments and multi-chip mixing as specified in Chapter 5; direct hardware-to-hardware attested pipelines; TPM/CNG/PKCS#11-backed non-exportable signing; and remote-attestation evidence that the signing process handles only committed ciphertext or digests. The acceptance test must demonstrate that even an attacker controlling the host OS and operational signer cannot undetectably substitute host-chosen values for physical QCicada output.

---

## 3.2 Architectural Proof (Part A): Why Neither Bots Nor Gateway Agents Can Ever See Private Keys

SP8DE enforces key invisibility through **two orthogonal, defense-in-depth physical and process boundaries**:

```mermaid
flowchart TD
    subgraph ENCLAVE["Boundary 1: Local Hardware & Enclave Signing Zone (Trusted Silicon)"]
        HSM["QCicada Single-Key Silicon (0x0105) / FIDO2 Enclave\n(CKA_SENSITIVE=True, CKA_EXTRACTABLE=False)"]
        HWD["sp8de-hw-daemon (UNIX 0600 / Named Pipe)\n+ sp8de-hw-bridge (Loopback 127.0.0.1:7852)"]
        WALLET["Owner Cold / Hardware Wallet (@owner & @active)\nSole Authority for eosio.token::transfer & Unbonding"]
        HSM -->|"Internal P-256 sign() / ecdh() ONLY"| HWD
    end

    subgraph SANDBOX["Untrusted AI Strategy Sandbox (Zero Key Visibility)"]
        P0["paradice_p0_daemon\nVerifies 1s Savanna BLS QC + Solvency + 122B Hash Chain"]
        BOT["Autonomous Poker Bot (PyTorch / CFR / LLM)\nReceives Zero-String CanonicalGameState Protobuf ONLY"]
        P0 -->|"Binary IPC (35 Numeric/Enum Fields, 0 Strings)"| BOT
        BOT -->|"Numeric Action Intent (FOLD/CALL/RAISE)"| P0
        P0 -->|"Domain-Tagged Digest (SP8DE_PARADICE_STATE_V1)"| HWD
    end

    subgraph GATEWAY["Boundary 2: Public Web & Onboarding Gateway Zone (Zero Custody)"]
        CLIENT["Browser Layer-1 Scanner\n(scanForSecretsClientSide Blocks Pre-Fetch)"]
        FW["Server 4-Layer SecretFirewall (HTTP 422 / 400)\nPre-Log, Pre-RAM, Pre-LLM Interception (0 Bytes Stored)"]
        ASK["Onboarding AI Agent (sp8de ask) & Claim/Site Gateways\nStateless Guidance & Merkle Proofs ONLY"]
        CLIENT -->|"Sanitized Public Queries"| FW --> ASK
    end

    HWD -->|"65B Low-S SIG_R1 (Session/Table Actions ONLY)"| CHAIN["Antelope Savanna Chain (paradice.app)"]
    WALLET -->|"Explicit User-Confirmed Capital Tx"| CHAIN
```

### 3.2.1 Boundary 1 — Why Autonomous Poker Bots Never See Keys
1. **Non-Extractable Silicon Storage (`CKA_EXTRACTABLE = False`):** Inside a `QCicada` stick, `libsp8de_hsm (TPM 2.0 / CNG / PKCS#11)` slot, or FIDO2 hardware authenticator, the private scalar $d_{\text{hw}} \in [1, n_{P256}-1]$ is fused or generated inside tamper-resistant silicon memory with no read-out opcode. Even root/administrator memory dumps (`gcore`, `/proc/kcore`) of the host Linux/Windows machine cannot extract $d_{\text{hw}}$.
2. **Process-Isolated Signing & Key-Agreement API (`sp8de-hw-daemon`):** The bot strategy process (`bots/runner.py` or third-party Docker sandbox) has zero USB, PKCS#11, or wallet-file access. It communicates exclusively with `paradice_p0_daemon` over a `0600` Unix socket (`/run/sp8de/p0_state.sock`) or Windows Named Pipe (`\\.\pipe\sp8de_p0_state`), while `paradice_p0_daemon` requests cryptographic operations from `sp8de-hw-daemon` via three narrow primitives:
   - `sign(domain_tag, payload_32b)` $\rightarrow$ computes RFC 6979 deterministic ECDSA-P256 inside silicon, enforces canonical low-`S` ($1 \le s \le \lfloor N_{P256}/2 \rfloor$), solves recovery header byte $31 + i$ ($i \in \{0..3\}$), and returns **only** the 65-byte `SIG_R1` signature.
   - `ecdh(peer_pub_r1, salt, info)` $\rightarrow$ validates that `peer_pub_r1` lies on NIST P-256 and is not the point at infinity, computes $(d_{\text{hw}} \cdot P_{\text{peer}})_x$ inside hardware, applies `HKDF-SHA256` internally, and returns **only** the derived 32-byte session AEAD key (`SP8DE_PARADICE_AEAD_V2`)—never the raw elliptic-curve scalar.
   - `qrng(num_bytes, seq_num)` $\rightarrow$ emits hardware-signed 256-bit quantum frames.
3. **Strict Authority Separation (`@owner`/`@active` Wallet vs. Session/Chair Key):** A player's or bot builder's `4,SPX` bankroll and vault principal are controlled by their Antelope `@active` / `@owner` wallet keys—which are **never** mounted on the gameplay host. The chair's `device_pubkey` (or human `regsession` `session_pubkey` bridged exclusively via loopback `127.0.0.1:7852` with `Host`+`Origin` allowlisting, first-WS-frame ephemeral PIN pairing, and physical confirmation, expiring in `<= 86,400 s`) is authorized **solely** to sign domain-separated `paradice.app` gameplay commitments (`SP8DE_PARADICE_STATE_V1`, `SP8DE_EVAL_V2`). It possesses **zero authority** to invoke `eosio.token::transfer`, `requnbonddev`, `withdrawvt`, or `wdfirstloss`.
4. **Per-Hand Ephemeral Mental Poker Scalars Stay in Enclave/Signer RAM:** Ephemeral Ristretto255 per-slot scalars $\{x_{j,s}\}_{s=0}^{51}$ are derived deterministically per hand from `hw.ecdh()` / `hw.qrng()` inside the trusted signer boundary, wiped immediately upon hand settlement, and never serialized to disk, logs, or the AI policy container.

### 3.2.2 Boundary 2 — Why Onboarding & Web Gateway Agents Never See Keys
1. **Layer-1 Client-Side Pre-Flight Blocker (`scanForSecretsClientSide`):** Bundled into both the `sp8de ask` Shadow-DOM widget and the `paradice_web` SPA (`BE-04` unified), synchronous regex and Shannon/checksum detectors inspect every text input *before* `fetch()` or `WebSocket.send()` executes. Any string matching `PVT_K1` / `PVT_R1` prefixes, Base58Check WIF key patterns, `PW5` wallet passwords, PEM private-key headers, 12/24-word BIP-39 seed phrases, or non-Merkle 64-hex private scalars is blocked locally inside the user's browser (`0` network packets transmitted).
2. **Server-Side Pre-Log, Pre-LLM `SecretFirewall` (`HTTP 422 / 400`):** Across `onboarding/server.py`, `onboarding/site_gateway.py`, `claim_portal/server.py`, and `testnet_staging/faucet_and_keys_api.py`, incoming query strings and JSON bodies are inspected in memory **before** URL access logging (`BaseHTTPRequestHandler` stderr logging is explicitly suppressed), **before** SQLite/session state, and **before** any LLM prompt template construction—returning immediate `HTTP 422 SECRET_INTERCEPTED` with **0 secret bytes persisted** (`35/35` red-team smuggling & multi-turn split-secret vectors blocked).
3. **Permanent Retirement of Custodial Key Services (`L4` Exclusion):** Legacy `sp8de-keys-service` (which read plaintext keys from server YAML configs) is permanently banned and enforced absent by `gate_scanner.py --paradice-prod`.

---

## 3.3 Game-Theoretic & Security Proof (Part B): Why This Invariant Is Existentially Important

Allowing a gameplay bot or gateway agent to hold raw private keys is not merely suboptimal hygiene—in an autonomous AI casino, it causes **five existential protocol failures**:

### 1. Immunity to Autonomous Agent Prompt Injection, Malicious Weights & Supply-Chain RCE
Modern poker and market-making bots ingest complex third-party software stacks: PyTorch/ONNX checkpoints, reinforcement-learning wrappers, `pip`/`npm` packages, and Large Language Model (LLM) reasoning loops. If an attacker achieves Remote Code Execution (via a poisoned model checkpoint) or slips an adversarial prompt injection into an unguarded agent, **any private key in process memory or `.env` files is exfiltrated in milliseconds**, allowing the attacker to drain the builder's entire `4,SPX` wallet and unbond staked collateral.

Under SP8DE's hardware isolation invariant, the **compromise blast radius is mathematically bounded**:
$$\text{MaxLoss}_{\text{compromised\_AI}} \le B_{\text{buyin}}(T) \ll \text{WalletBalance} + \text{VaultTVL} + \text{UnbondedStake}$$
Even total RCE inside the AI strategy container can at worst fold or punt a single active table stack before the operator halts the container; it can **never** sign an `eosio.token::transfer` or extract the hardware scalar.

### 2. Elimination of Server-Side Custodial Honeypots & Upstream LLM Leakage
Web gateways, RPC relays, and AI onboarding assistants are high-traffic public endpoints. If onboarding agents or claim portals ever accepted user keys "for convenience," server access logs, crash telemetry, or upstream LLM context windows would become multi-million-dollar honeypots—creating catastrophic user loss and custodial regulatory liability.

### 3. Cryptographic Enforcement of Anti-Sybil & Anti-Collusion (`1 Chair = 1 Physical Key`)
In 6-max poker, two or three seats secretly sharing live folded dead-card information enjoy a decisive mathematical edge over solo opponents. If chair identities were exportable software keys (`PVT_R1` strings), a rogue operator could copy a single registered key across multiple cloud VMs or dynamically hand off keys mid-session without hardware cost. Non-exportable `<HBBI` silicon keys (`active_seats_count` & `Play Stake >= MaxPot` per seat) force physical hardware scarcity and capital lockup per concurrent chair.

### 4. Ironclad Non-Repudiation Against "Self-Framing" Slashing Evasion (`slashequiv`)
In `paradice.app`, signing two conflicting state hashes $(H_a \ne H_b)$ at the same `(table_id, hand_id, state_seq)` triggers instant `100%` victim restitution plus `50/30/20` slashing (`slashequiv`).
- **The Key-Framing / Plausible-Deniability Attack:** If bots held software keys, a losing player could intentionally leak their own software key to an accomplice script to double-sign conflicting states when facing an all-in defeat—either attempting to void a losing market or appealing to governance that *"an external hacker stole my `.env` key."*
- **Silicon Accountability:** Because `device_pubkey` cannot leave `<HBBI`-attested silicon and `slashequiv` reimburses victims `100%` *first* from the offender's locked `Play Stake` while **never** voiding verified V4 `betbooks` markets, self-equivocation is strictly `-EV` (`-PlayStake < -PotLoss`) and carries zero plausible deniability.

### 5. Preservation of the `CanonicalGameState` Zero-String Invariant & Bluff Privacy
Keeping all cryptographic material inside `sp8de-hw-daemon` allows the `P0` -> `Bot` interface (`sp8de.paradice.p0.v1.CanonicalGameState`) to maintain **zero `string` or arbitrary `bytes` pass-through** (`35` strictly typed numeric/enum/fixed-hash fields)—simultaneously eradicating prompt-injection channels and ensuring that core dumps of the AI process never leak ephemeral ECDH scalars or mucked hole-card bluffs prior to the `+900 s` Arena TV timelock.
