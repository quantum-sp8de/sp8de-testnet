# SP8DE Guardian Packet — ML-KEM-768 Threshold Share Verification & Recovery

Everything an independent operator needs to run a post-quantum **Threshold Guardian**
node on the **SP8DE Quantelope Catalysis (`Catalysis 1.0s`)** testnet
(`chain_id = 225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296`).

## What a Guardian Does

1. **Pre-draw encrypted ticket verification (`guardian_ack_service.py`):**
   Watches `qrandom.para::tickets` (`PENDING_VERIFY`), decapsulates its own `1,148 / 1,212-byte`
   `ML-KEM-768` Shamir share locally, verifies the share commitment against the
   ticket's `share_commitments`, and pushes `ackticket(guardian, ticket_id)` within the
   `30 s` ack window. Plaintext entropy is **never** reconstructed pre-draw.
2. **Offline generator fallback recovery (`recovery_watch_service.py`):**
   If a selected `QCicada` generator drops offline after `assignbeacon`, `3`-of-`5`
   guardians publish their verified shares so `recovticket` completes the `La Fortuna`
   beacon without stalling liveness.
3. **Economic alignment (`45 / 10 / 15 / 15 / 15` QRC waterfall):**
   Active guardians earn **`10%` of all protocol `QRC` fees** via `qrandom.para::guardrewards`
   plus forfeited fee bounties on recovered tickets.

## Quickstart (Zero-Key-Visibility)

1. **Install Python dependencies (Python `>= 3.10` [`3.10–3.15`], Linux `x86_64` or Raspberry Pi `aarch64` `glibc >= 2.25`; verified across Ubuntu 22.04/24.04/26.04 & Debian 13 with OpenSSL `3.0–3.5`):**
   ```bash
   pip install -r requirements.txt
   ```
2. **Generate local sealed guardian identity & ML-KEM-768 key material (offline, mode `0600`):**
   ```bash
   mkdir -p secrets work
   chmod 700 secrets
   PYTHONPATH=. python3 -c '
   import os, pathlib
   from infra.qrn_engine.guardian_ack_service import GuardianIdentity
   GuardianIdentity.generate("yourguard111").save_sealed(pathlib.Path("secrets/yourguard111.identity.json"))
   p = pathlib.Path("secrets/yourguard111.mlkem_seed.bin")
   p.write_bytes(os.urandom(64))
   os.chmod(p, 0o600)
   '
   ```
   Never transmit `*.identity.json`, `*.mlkem_seed.bin`, `*.pq_seed.bin`, or K1 WIF keys.
3. **Publish your public ML-KEM-768 encapsulation key (`setvalkey`):**
   Coordinate validator/guardian allowlisting with the testnet operators (`qrandom.para::regvalidator`
   + `setguardgrp`, see `../node-bundle/VALIDATOR_AND_GUARDIAN_ONBOARDING.md`), start your ack
   daemon (step 4), and submit your public `1,184-byte` ML-KEM-768 encapsulation key (`ek.hex()`)
   on-chain via `qrandom.para::setvalkey`:
   ```bash
   PYTHONPATH=. python3 -c '
   import pathlib
   from infra.qrn_engine.pq_share_crypto import mlkem768_keypair_from_seed
   ek, _ = mlkem768_keypair_from_seed(pathlib.Path("secrets/yourguard111.mlkem_seed.bin").read_bytes())
   print(len(ek), ek.hex())
   '
   ```
4. **Run the Guardian Ack Daemon (hybrid K1 + ML-DSA-65 seed):**
   ```bash
   cp config.example.json config.json
   # Edit guardian_account, validator_key_file, and local secret paths in config.json.
   # For classical K1 co-signing, use either loopback keosd ("wallet_url") OR a mode-0600
   # K1 key file ("account_key_file": "./secrets/yourguard111.k1.wif", no keosd needed).
   PYTHONPATH=. python3 -m infra.qrn_engine.guardian_ack_service --config config.json
   ```
   *(Auto-discovers `./lib/libquantelope_core-x86_64.so` or `./lib/libquantelope_core-aarch64.so` on Raspberry Pi automatically; set `QUANTELOPE_CORE_LIB` only if overriding with a custom build.)*
   - **Recommended `rpc_url` for node / validator operators (local-node-first):**
     If you also run a synced local validator or observer node on the same host, configure your
     local RPC first with the public endpoint as fallback so `ackticket` reads see committed state
     immediately without public-RPC read lag:
     ```json
     "rpc_url": [
       "http://localhost:8888",
       "https://rpc-testnet.sp8de.com"
     ]
     ```
     Always use `http://localhost:8888` (not `http://127.0.0.1:8888`): `quanteloped` rejects
     IP-literal `Host` headers with `HTTP 400 Disallowed HTTP HOST header` unless matched by an
     `http-alias`. If you do **not** run a local synced node, keep the default single public RPC
     (`["https://rpc-testnet.sp8de.com"]`) as your only endpoint. After any failover,
     `RpcEndpointPool` probes preferred endpoints off the read/push path every
     `rpc_failback_interval_sec` (`20.0 s` default) and fails back after
     `rpc_failback_required_ok` (`3` default) consecutive fresh-head (`<= 30.0 s` lag) `get_info`
     responses.
   - **Public-RPC read-lag protection (`ack_repush_grace_sec`, default `3.0`):**
     When a guardian pushes `ackticket` and the read endpoint lags behind the short post-push
     confirmation poll, the daemon records the unconfirmed push in wall-clock time, returns
     `confirm_pending` (instead of `push_failed`), and checks `get_ticket(tid)` on subsequent scans
     without re-decrypting or re-pushing for `ack_repush_grace_sec` seconds (`3.0` default; set
     `0.0` to disable suppression). This prevents duplicate `ackticket` pushes, `duplicate transaction`
     noise, and false `push_failed` warnings on public-RPC-only guardians while still retrying after
     the grace window if an accepted push was genuinely dropped before the `30 s` ack TTL expires.

## Live Per-Ticket `(n = 5, t = 3)` `La Fortuna` Committee Selection (`Issue #12`)

Live `qrandom.para` (`code_hash = 7c6978f1…`) selects a deterministic `n = 5` guardian
committee per ticket via `SP8DE_GUARD_COMM_V2` (`committkt5` + `committee_hash`, `t = 3` recovery threshold,
`exclude_own_group = true`, `max_per_operator_group = 2 < t`), recording each ticket's committee in
`qrandom.para::tktcommittee` and auto-excluding unresponsive guardians after `3` consecutive
missed `30 s` ack windows (`qrandom.para::guardhb(yourguard111)` clears exclusion immediately
on recovery).

## Phase 1 Trust Model & Custody Disclosure (`B3`)

- **Current Phase 1 Guardian Custody:** On the Phase 1 public testnet (`7` active bonded
  guardians across `2` operator groups, per-ticket committee `n = 5`, recovery threshold
  `t = 3`), the SP8DE Foundation operates `5` of the `7` guardians (`qntvalguard1..5`) and
  holds their `ML-KEM-768` decapsulation seeds inside one Foundation recovery service so
  `recovticket` liveness remains uninterrupted while external guardian operators onboard.
- **What Is Cryptographically Enforced vs Trust-Assumed in Phase 1:**
  - **Cryptographically enforced today (zero trust in guardians or Foundation):** Hardware
    `QCicada` `0x51` P-256 frame authenticity (`hwbatches` + `reggenhw2`), immutable ticket
    `seed_commit = SHA256(seed)` integrity (neither guardians nor the Foundation can bias or
    substitute a ticket's committed output), and post-draw `La Fortuna` ticket/beacon
    verification.
  - **Phase 1 trust assumption (pre-draw secrecy):** Because the Foundation currently holds
    `5 >= t = 3` guardian keys in one recovery service (and while only `2` operator groups
    are active, a `5`-slot committee includes `3` Foundation + `2` external guardians),
    **pre-draw ticket secrecy assumes Foundation honesty during Phase 1**.
- **Phase 2 Federated-Recovery Roadmap (Pre-Mainnet Exit Criteria):**
  1. **Independent Operator Quorum (`>= 3` Distinct Guardian Groups):** Expand active external
     guardian groups to `>= 3` independent operators so `max_per_operator_group = 2 < t = 3`
     (tightening to `1` as group count grows) guarantees no single entity or Foundation host
     is assigned `>= t` shares on any ticket.
  2. **Per-Guardian Post-Deadline Share Relay (Zero Shared Key Custody):** Replace the
     single-host recovery watcher with federated post-deadline partial-share submission: each
     guardian node holds **only its own** `ML-KEM-768` key and releases its single verified
     Shamir share only after `status == COMMITTED` and `now > reveal_deadline`, allowing any
     `t = 3` independent guardians to complete `recovticket` without ever co-locating keys.
