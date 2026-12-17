# Contract Releases

Live chain: Spring v1.0.3, chain_id `225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296`
Public RPC: <https://rpc-testnet.sp8de.com>

The `qrandom.para` contract has been upgraded in place since genesis. This file is the live record of
every deployed WASM, how each differs, and how to verify what is actually running. The white papers
(v2.2 Audit Dossier / Yellow Paper) are **dated historical artifacts** and pin the reproducible build
hash `ec627f1e…` of 2026-12-05; they are intentionally not rewritten — this file supersedes them as
the release record.

## Current: `f2b32b88…` — deployed 2026-12-11 ~21:16 UTC

| Field | Value |
|---|---|
| code hash (`cleos get code hash qrandom.para`) | `f2b32b88370dc2676b8739fbf3a270567d39d0f608cd9d4a60718cba5dd6cc7c` |
| wasm size | 243,269 bytes |
| deploy transaction | `ffcd6a7a34e911cad3eab95b9d738db875f5eae5402341125dbcfd3b677339e0` |
| ABI | unchanged — 53 actions / 21 tables (no `setabi` required) |
| source | `contracts/qrandom_paradice/` in this repo matches this build |

### What changed

1. **Proportional surplus pricing.** The internal utilization schedule's overstock leg previously
   required `unconsumed_count > 2 × target_pool_depth`, which equals the hard pool capacity
   (`MAX_RANDPOOL_ROWS = 4096`) — an unreachable state, making the discount dead code. The discount
   now scales linearly from `target_pool_depth` (2048) up to pool capacity, reaching
   `-max_step_bps` at the cap.
2. **Staleness enforcement.** `max_staleness_sec` was declared but never checked anywhere in the
   contract. The price-consuming paths (`buycred`, `on_spx_transfer` buycred branches) now refresh
   `random_price` lazily whenever the stored value is older than the parameter or diverges from the
   pure state function of pool depth.
3. **Clamp-band sanity.** A governance price clamp tighter than the schedule band can no longer
   silently neutralize the controller; the schedule band is always expressible.

### Build & verify

- Build: Zig `wasm32-freestanding` via `scripts/build_contracts_wasm32_zig.py` plus the
  `wasm_cdt_shim` (the shim's `multi_index::const_iterator` alias is required). The build harness
  ships in the main SP8DE contracts tree, not in this repository; the CDT `CMakeLists.txt` in this
  directory does **not** reproduce the deployed bytes (CDT 4.1.0 rejects this source's >32-field
  serializers). The source here is byte-identical to the tree that produced `f2b32b88…`.
- Verify live: `cleos -u https://rpc-testnet.sp8de.com get code hash qrandom.para` → `f2b32b88…`
- Behavioral check: `cleos -u https://rpc-testnet.sp8de.com get table qrandom.para qrandom.para config`
  — `random_price` now tracks pool depth (observed `4.3500 QRNG` at depth 3,824) instead of pinning
  at `5.0000 QRNG` as it did under the previous build.

## Previous: `95036521…` — live 2026-12-09 12:54 UTC → 2026-12-11 21:16 UTC

- Entropy-pipeline remediation wave: auto-prune of consumed pool rows on submission, the
  `submitbatch2` / `committkt2` / `pruneqc51` / `queuebftqrm` / `queuespxprc` actions, and the
  `gensticks` / `promocreds` / `spxpricecfg` tables.
- Provenance note: this build was not reproducible from any tree retained on the deployment hosts.
  It has been superseded by `f2b32b88…`, which builds reproducibly from this repository's source.

## Original: `1799044e…` — live 2026-12-03 → 2026-12-09 12:54 UTC

- Initial deployment. Provenance note: CDT 4.1.0-built artifact; it did not match the reproducible
  Zig build `ec627f1e…` of the same-era source (toolchain divergence, ABI identical).

## Reproducible reference build: `ec627f1e…` — 2026-12-05 (never deployed for qrandom.para)

- Byte-identical Zig build of the pre-Dec-9 source; nine other protocol contracts deployed that day
  are byte-identical to this build lineage.
- Pinned by the v2.2 Audit Dossier and Yellow Paper — retained as the historical reference those
  documents describe.

## Operator notes (current live topology)

- Entropy production is permissionless: QCicada sticks stream via direct-RPC (`submitbatch2` /
  `submitbatch`) signed by their generator accounts; the randpool is a 1-hour TTL ring buffer
  (capacity 4096 rows).
- Pool maintenance (`prunepool`) and price refresh (`syncschedprc`) are permissionless keeper
  actions, run on a 5-minute cadence in the reference deployment.
