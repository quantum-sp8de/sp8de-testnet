# SP8DE Guardian Packet — ML-KEM-768 Threshold Share Verification & Recovery

Everything an independent operator needs to run a post-quantum **Threshold Guardian**
node on the **SP8DE Quantelope Catalysis (`Catalysis 1.0s`)** testnet
(`chain_id = 225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296`).

## What a Guardian Does

1. **Pre-draw encrypted ticket verification (`guardian_ack_service.py`):**
   Watches `qrandom.para::tickets` (`PENDING_VERIFY`), decapsulates its own `1,148-byte`
   `ML-KEM-768` Shamir share locally, verifies the Feldman VSS share commitment against the
   ticket's `share_commitments`, and pushes `ackticket(guardian, ticket_id)` within the
   `10 s` ack window. Plaintext entropy is **never** reconstructed pre-draw.
2. **Offline generator fallback recovery (`recovery_watch_service.py`):**
   If a selected `QCicada` generator drops offline after `assignbeacon`, `3`-of-`5`
   guardians publish their verified shares so `recovticket` completes the `La Fortuna`
   beacon without stalling liveness.
3. **Economic alignment (`45 / 10 / 15 / 15 / 15` QRC waterfall):**
   Active guardians earn **`10%` of all protocol `QRC` fees** via `qrandom.para::guardrewards`
   plus forfeited fee bounties on recovered tickets.

## Quickstart (Zero-Key-Visibility)

1. **Install Python dependencies (Python 3.10+, Linux x86_64 or arm64):**
   ```bash
   pip install -r requirements.txt
   ```
2. **Generate local ML-KEM-768 key material (offline, mode `0600`):**
   ```bash
   mkdir -p secrets work
   chmod 700 secrets
   python3 -c 'import os, pathlib; p = pathlib.Path("secrets/yourguard111.mlkem_seed.bin"); p.write_bytes(os.urandom(64)); os.chmod(p, 0o600)'
   ```
   Never transmit `*.mlkem_seed.bin`, `*.pq_seed.bin`, or K1 WIF keys.
3. **Publish your public ML-KEM-768 encapsulation key (`setvalkey`):**
   Coordinate validator/guardian allowlisting with the testnet operators (see
   `../node-bundle/VALIDATOR_AND_GUARDIAN_ONBOARDING.md`), then submit your public
   `1,184-byte` ML-KEM-768 encapsulation key on-chain via `qrandom.para::setvalkey`.
4. **Run the Guardian Ack Daemon (hybrid K1 via loopback `keosd` + ML-DSA-65 seed):**
   ```bash
   cp config.example.json config.json
   # Edit guardian_account and local secret paths in config.json
   QUANTELOPE_CORE_LIB=./lib/libquantelope_core-x86_64.so \
     PYTHONPATH=. \
     python3 -m infra.qrn_engine.guardian_ack_service --config config.json
   ```
   *(On ARM64 / Raspberry Pi, use `./lib/libquantelope_core-aarch64.so`.)*

## Mainnet Scaling Note (`Issue #12` Roadmap)

On the early public testnet (`N = 5` guardians), every encrypted ticket carries one share
per registered guardian (`5/5` acks). Before mainnet launch (`N >= 21` independent
guardians across distinct `operator_group_id`s), per-ticket `(n=5, t=3)` committees will be
selected deterministically from epoch `La Fortuna` beacon digests with at most one guardian
per operator group.
