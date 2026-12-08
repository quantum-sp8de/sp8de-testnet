# SP8DE Preflight & Runtime Failure Catalog

Deterministic reference mapping exact launcher exit codes, log signatures, and Prometheus alerts to safe remediation steps. Never bypass SHA-256 verification (`HR-02`) or place private keys in CLI arguments (`HR-01`).

## 1. Standardized Launcher Exit Codes (`launcher/lib/common.sh`)

| Exit Code | Constant | Cause | Safe Remediation |
| :---: | :--- | :--- | :--- |
| `0` | `EXIT_OK` | Pipeline completed and passed `self_verify` | Proceed to `sp8de_deploy_verify.py --json` |
| `10` | `EXIT_OS_ARCH_UNSUPPORTED` | Unsupported OS/arch or missing `sudo` for system setup | Use Ubuntu 20.04/22.04/24.04 LTS (`x86_64` for `eosio_2.1.0`, `x86_64`/`arm64` for Spring Docker) |
| `11` | `EXIT_HARDWARE_MISSING` | Physical `QCicada` character device missing (e.g., `/dev/ttyUSB0`) | Re-seat USB stick, verify `ls -la /dev/ttyUSB* /dev/ttyACM*`, pass exact `--device <path>` |
| `12` | `EXIT_OPENSSL_RMD160` | OpenSSL 3.x legacy `rmd160` provider disabled | Configure scoped `OPENSSL_CONF=/etc/sp8de/openssl-legacy.cnf` with `[legacy_sect] activate = 1` |
| `20` | `EXIT_CHECKSUM_MISMATCH` | Vendored `.deb` or `.bin.zst` snapshot SHA-256 mismatch | Delete corrupt file, re-fetch over HTTPS from pinned manifest, re-run `sha256sum -c` |
| `21` | `EXIT_MANIFEST_INVALID` | `genesis.json` `chain_id` mismatch or invalid 21-BP `manifest.csv` | Verify canonical `chain_id = 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9` |
| `30` | `EXIT_SECRET_IN_ARGV` | Private key (`5H/5J/5K`, `PVT_`, `PW5`, PEM) or banned `--privkey` detected in CLI/env | **Assume key compromised.** Rotate account authority with offline `@owner` key; use local enclave or mode `0600` file via HITL |
| `40` | `EXIT_CHAIN_UNREACHABLE` | Upstream seed RPC unreachable or mismatched `chain_id` | Verify outbound HTTPS TLS 1.2+ to `https://rpc.testnet.sp8de.com/v1/chain/get_info` |
| `41` | `EXIT_ACCOUNT_OR_STAKE` | Invalid `[a-z1-5]{12}` account, account missing, or insufficient stake | Create/sponsor account via Quantra Hub / `faucet.testnet.sp8de.com` and verify stake on-chain |
| `50` | `EXIT_SELF_VERIFY_FAILED` | Post-start health check failed (RPC stalled, `producer_api` exposed, LIB lag) | Inspect `docker logs` / `journalctl -u sp8de-node` and apply Section 2 triage |

## 2. Common Log Signatures & Exact Fixes

| Exact Log / Symptom | Root Cause | Safe Fix | Verification |
| :--- | :--- | :--- | :--- |
| `could not open port /dev/ttyUSB0` | Operator or service user lacks `dialout` group / `udev` rule | `sudo usermod -a -G dialout $USER` (re-login) and run `launcher/launch-generator.sh --hardened` to install `/etc/udev/rules.d/99-sp8de-qcicada.rules` | `ls -l /dev/ttyUSB0` shows `sp8de-gen:dialout` `0660` |
| `Permission denied while trying to connect to the Docker daemon socket` | User not in `docker` group or daemon stopped | `sudo systemctl enable --now docker && sudo usermod -aG docker $USER` (re-login) | `docker info && docker compose version` |
| `ValueError: unsupported hash type rmd160` | Ubuntu 22.04+ OpenSSL 3.x has legacy provider disabled | Use scoped `OPENSSL_CONF=/etc/sp8de/openssl-legacy.cnf` (auto-created by `launcher/lib/common.sh`) or SP8DE's pure-Python `ripemd160` in `security/entropy_verifier/qcicada_sig.py` | `OPENSSL_CONF=/etc/sp8de/openssl-legacy.cnf python3 -c "import hashlib; hashlib.new('ripemd160', b'sp8de')"` |
| `account ... does not exist` | 12-char `[a-z1-5]{12}` account not created or unfunded | Sponsor via Quantra Hub (`app.testnet.sp8de.com/quantra-hub`) or `faucet.testnet.sp8de.com` | `curl --proto '=https' --tlsv1.2 -fsSL -X POST https://rpc.testnet.sp8de.com/v1/chain/get_account -d '{"account_name":"<acct>"}'` |
| `Invalid network address` / seed timeout | Incorrect RPC URL or firewall blocking `443/tcp` / `9876/tcp` | Use `https://rpc.testnet.sp8de.com` and `p2p.testnet.sp8de.com:9876`; verify UFW allows outbound `443/tcp` and `9876/tcp` | `sp8de_doctor.sh --json` reports `rpc_testnet_https: "true"` |
| `producer not producing` / missed blocks | Node not yet in active schedule, clock skew `>= 250 ms`, or `PUB_BLS_` finalizer inactive | Check `chronyc tracking` (`< 250 ms`), verify `eosio::regproducer` + `eosio::regfinkey` + `eosio::actfinkey` on-chain; **never** set `enable-stale-production = true` on a live network | `sp8de_deploy_verify.py --role savanna_validator --json` |
| `Invalid hwrev_maj == 0 in QCicada certificate` | Legacy `<HHI` endian-mismatched device certificate (`SEC-07`) | Re-enroll device via HSM-backed `https://devreg.testnet.sp8de.com/api/devreg/bind-account` producing canonical 72B `<HBBI` payload | `sp8de_deploy_verify.py --role generator --cert-payload-hex <hex> --json` |
| `GeneratorAutoQuarantined` (`quality_bps < 8000`) | Degraded USB power, EMI noise, or faulty photonic diode failing NIST SP 800-90B/22 | Move QCicada to powered USB port, run `python -m security.entropy_verifier.cli --spot-check --json` and local stick health test; re-qualify (`>= 9000 bps` recovery) | `sp8de_deploy_verify.py --role generator --json` |
| `/v1/producer/paused` returned `HTTP 200` | `VULN-03` — `eosio::producer_api_plugin` enabled or admin port exposed | Remove `eosio::producer_api_plugin` from `config.ini`, bind `http-server-address = 127.0.0.1:8888`, restart with clean `SIGINT` | `sp8de_deploy_verify.py` reports `producer_api_blocked: true` |
| `BPBlockLagHigh` / `head - lib > 4` blocks | P2P peering drop, NVMe I/O saturation, or Savanna finalizer quorum degradation | Check `df -h`, NVMe latency, `p2p-peer-address`, and restore from SHA-256-verified `.bin.zst` snapshot if state DB corrupted | `sp8de_deploy_verify.py` confirms `lib_lag_blocks <= 4` |
