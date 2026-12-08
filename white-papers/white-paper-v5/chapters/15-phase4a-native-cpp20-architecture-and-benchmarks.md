# Chapter 15: Phase 4A Native C++20 Architecture, Zero-Python Sidecars & Empirical Benchmarks

Between White Paper v4.2 (Phase 1 cryptographic hardening) and **White Paper v5.0 (Phase 4A Enterprise Pre-Test Baseline, `2026-11-21`)**, SP8DE completed a comprehensive systems migration—replacing pure-Python cryptographic hot paths, timing-sensitive math, and desktop sidecars with **19 zero-dependency C++20 C-ABI libraries**, **6 native executables**, **hardware HSM CA signing**, **Hashcash PoW + `QCicada` fast-lane faucet protection**, and a **turnkey Prometheus/Grafana NOC stack**.

![Plate 09 — Phase 4A Empirical Native C++20 Speedups and Zero-Finding Gate Matrix](../assets/plate_09_cpp20_benchmarks.svg)

---

## 15.1 Why SP8DE Migrated Off-Chain Crypto & Sidecars to Native C++20

Pure-Python cryptography (such as `py_ecc` BLS12-381 pairings and variable-time Python curve math) imposed four structural bottlenecks incompatible with a `500 ms`-block / `1.0 s`-finality L1:
1. **Memory-Safety & Key Zeroization:** CPython `bytes`/`int` objects are immutable, reference-counted, and swappable. Native C++20 enforces locked, non-dumpable memory (`VirtualLock` / `mlock` + `MADV_DONTDUMP`) and deterministic RAII scrubbing (`OPENSSL_cleanse` / `SecureZeroMemory`).
2. **Constant-Time Execution:** Vendored audited C/assembly engines (`supranational/blst`, `bitcoin-core/secp256k1 v0.7.1`) eliminate variable-time big-integer branches on secret scalars.
3. **Sub-Second Throughput SLAs:** `500 ms` Savanna blocks, `<= 500 ms` `slashequiv` fraud proofs, and `500 Kb/s` `QCicada` hardware streams outpace CPython by `30×–300×`.
4. **Lightweight Zero-Python Desktop Installers:** Bundling static native C++20 sidecars (`~3–6 MB` each) inside the Tauri v2 `Quantra Desktop Hub` eliminates `~150 MB` embedded Python runtimes and wheel supply-chain bloat.

---

## 15.2 Complete 19-Library & 6-Daemon Native C++20 Inventory (`cpp/`)

Every library compiles cleanly via portable MinGW GCC `16.2` / MSVC CMake into both shared (`.dll`/`.so`) and static (`-DSP8DE_BUILD_SHARED=OFF`) targets, with Python differential bridges (`SP8DE_CRYPTO_BACKEND=auto|cpp|python|both`) preserving bit-exact cross-language parity against reference oracles.

| Native Module | Source Directory | Core Responsibility & Vendored Pin | Verified Performance & Gate Status |
|---|---|---|---|
| **`sp8de_bls`** + `libblst.a` | `cpp/libsp8de_bls` (`blst @ 80e8ff50`) | IETF BLS12-381 keygen, `PopProve`/`PopVerify`, `QC` aggregate verify | **`294.7×` speedup** (`6.7 ms` vs `1,971.6 ms`); `19/19` diff pytest + KATs |
| **`sp8de_nist`** | `cpp/libsp8de_nist` | Inline NIST SP 800-90B (`RCT`/`APT`/$H_\infty$) + 15-test SP 800-22 | **`63.6×` speedup**; `4/4` CTest + differential parity |
| **`sp8de_pqc`** | `cpp/libsp8de_pqc` | Native NIST FIPS 203 `ML-KEM-768` KEM (`ek=1184B, ct=1088B`) | **`33.1×` speedup**; `4/4` CTest + FIPS 203 KATs |
| **`sp8de_eval`** | `cpp/libsp8de_eval` | Native 7-card NLHE `1..7462` hand evaluator | **`12.6×` speedup**; `23,000`-hand diff (`0` mismatches) |
| **`sp8de_taproot`** + `libsecp256k1.a` | `cpp/libsp8de_taproot` (`secp256k1 v0.7.1 @ 1a53f496`) | BIP-340/341/350 + BIP-327 2-nonce MuSig2 (anti-ROS) | `8/8` differential parity vs `btc_taproot_frost.py` |
| **`sp8de_zk`** | `cpp/libsp8de_zk` | Ristretto255, `96 B` DLEQ, `SPZK_SHUF_V2`, `SP8DE_EVAL_V2` | `4/4` CTest; freestanding source for Phase 4B Emscripten ABI v3 `.wasm` |
| **`sp8de_hsm`** | `cpp/libsp8de_hsm` | Real Windows CNG / TPM PCP / PKCS#11 hardware signing boundary | Real CNG create/sign/delete E2E + TPM probe |
| **`sp8de_enclave`** | `cpp/libsp8de_enclave` | `HKDF-SHA256`, `SP8DE_PARADICE_AEAD_V2`, `sp8de_policy_check_evm_calldata` | `4/4` CTest; shared by `holecards` & `sp8de_mcp_proxy` |
| **`sp8de_wire`** | `cpp/libsp8de_wire` | Strict zero-string Proto3, `CRC32C` (`0x82F63B78`), EOSIO base32, SHiP binary, RFC 6455 WS | `69/69` differential pytest + golden KATs |
| **`sp8de_chan`** & **`sp8de_p0`** | `cpp/libsp8de_{chan,p0}` | TCP (`TCP_NODELAY`, backlog `64`)/serial/OS CSPRNG + native `ShipStreamProcessor` | Full loopback TCP E2E (LIB gating + micro-fork rollback + trusted `ev*`) |
| **`sp8de_qcicada`** | `cpp/libsp8de_qcicada` | `72 B` `<HBBI` cert pack/parse (`SEC-07`) + `0x51`/`0x52` frame codec | Bit-exact `qcicada_qcc.py` parity (`65/65` wire suite) |
| **`sp8de_tls`** | `cpp/libsp8de_tls` | Native TLS 1.2/1.3 client (`SChannel` / POSIX boundary) | Live TLS E2E + `8/8` offline tests |
| **`sp8de_{p256,deck,holecards,bankroll}`** | `cpp/libsp8de_*` | P-256 verify-only (`SP8DE_P256_PUBLIC_VERIFY_ONLY`), deck crypto, hole envelopes, bankroll Kelly math | `170` deck + `~800` bankroll + `5/5` holecard diff (`0` mismatches) |
| **4 HTTP/WS Native Sidecars** | `cpp/daemons/sp8de_{hw_daemon,node_starter,mcp_proxy,p0_daemon}.cpp` | Zero-Python `:7852`, `:7855`, `:7860`, `:8765` servers (`sp8de_daemon_http.hpp`) | **`23/23` CTest** (shared & static `.exe`), `< 1 ms` `pauseagent` |
| **2 Utility Daemons** | `cpp/daemons/sp8de_{qrng_daemon,bot_runner}.cpp` | Native 90B + `0x52` streaming daemon & native bot runner | `--selftest` green |

### 15.2.1 Strict C-ABI Return Convention
Implementers integrating SP8DE native libraries directly via `ctypes`, Rust FFI, or C++ must observe each header’s explicit fail-closed return convention:
- **Boolean-success (`1 = PASS`, `0 = FAIL`):** `sp8de_bls_keygen_with_pop`, `sp8de_nist_run_90b_gate`, `sp8de_sha256`, `sp8de_hkdf_sha256`, `sp8de_aead_v2_*`.
- **Status-code (`0 = OK`, non-zero = error):** `sp8de_hsm_*`, `sp8de_chan_*`.

---

## 15.3 Control-Plane Hardening & Turnkey NOC Observability (`Phase 4A`)

1. **Hardware Protocol CA Signer (`infra/devreg/hsm_signer.py`):** `NativeHardwareCASigner` delegates P-256 device-certificate attestation directly to `libsp8de_hsm` (`--ca-hsm-backend tpm|pkcs11|cng|auto`) with zero CA private scalars in Python memory.
2. **Stateless Hashcash PoW + `QCicada` Hardware Fast-Lane (`infra/faucet/faucet_sponsor_server.py`):** Testnet account sponsorship enforces stateless HMAC-signed Hashcash challenges (`GET /api/faucet/challenge`) with SQLite WAL anti-replay persistence (`used_pow_challenges`, `HTTP 428`), while offering a PoW-free fast-lane (`qcicada_fastlane`) for attested `qrng.xyz` `QCicada` USB hardware.
3. **Bounded Concurrency & Keep-Alive Hardening:** `devreg_server.py`, `faucet_sponsor_server.py`, and `onboarding/site_gateway.py` enforce bounded `ThreadPoolExecutor(max_workers=64)`, `request_queue_size = 128`, SQLite `PRAGMA busy_timeout = 5000`, and RFC 9112 HTTP/1.1 `Connection: keep-alive` + `TCP_NODELAY`.
4. **Turnkey Prometheus & Grafana NOC (`docker/observability/`):** Every native sidecar and control-plane service exports `/health` and Bearer-protected `/metrics`, wired into `prometheus.yml`, `alert_rules.yml`, and `sp8de_testnet_noc.json` bound safely to loopback (`127.0.0.1:9090` & `127.0.0.1:3001`) under `docker-compose.testnet-public.yml --profile observability`.
