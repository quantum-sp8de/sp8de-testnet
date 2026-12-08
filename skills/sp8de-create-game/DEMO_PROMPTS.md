# SP8DE One-Prompt Game Creation Recipes (`DEMO_PROMPTS.md`)

Copy and paste any prompt below into **Antigravity CLI (`agy`)**, **Antigravity IDE**, **Claude Code**, **Cursor**, or **Codex** with the `sp8de-create-game` skill active, or test interactively in **SP8DE Studio `v0.7.0`** (`🛠️ Game Builder & Manager` and `⌨️ CLI & Audit Lab` / Course Episode 7).

Every prompt produces a deterministic, zero-float `C++17` Antelope WASM32 smart contract, ABI, native C++17 unit test, Matte-Carbon (`#0B0E13` / `#C2EDE9`) Kotlin Jetpack Compose `Canvas` screen, strict-CSP React + TypeScript component (`0` DOM HTML-injection sinks, `0` external CDNs), `@spade.play` (`TTL <= 7200s`, `0` transfer rights) session builder, unsigned `EEP-7 esr://` table launcher, and a `100,000`-round Monte Carlo conservation proof via `sp8de game scaffold` / `sp8de game audit` (or standalone `scaffold_sp8de_game.py` / `audit_sp8de_game.py`).

> **Randomness Utility Note (`HR-04`):** Public quantum entropy draws on `quant.random` / `qrandom.para` consume **prepaid non-transferable utility credits** with **stable utility pricing**. Zero private keys ever enter the prompt or IDE (`Zero-Key-Visibility`).

---

## 1. Quantum European / French Roulette (`0..36` with *La Partage*)

```text
Use the sp8de-create-game skill to build "Quantum European Roulette" in ./quantum_roulette (contract account spade.roul, archetype roulette, modulus 37, French La Partage enabled for 135 bps even-money house edge, Quarter-Kelly max_exposure_bps 2500, default EntropyPoolMode 0 PUBLIC_REPUTATION_POOL with full support for modes 1 OWN_DEVICES_ONLY, 2 FRIENDS_AND_FAMILY_QUORUM salted SP8DE_POOL_DEV_V1, and 3 HYBRID_PUBLIC_XOR_FRIENDS). Scaffold via `sp8de game scaffold` (or `scaffold_sp8de_game.py`), compile the C++17 contract to standalone WASM32 (0 WASI imports), run the native C++17 unit tests, and run `sp8de game audit --project-dir ./quantum_roulette --rounds 100000 --json` (or `audit_sp8de_game.py`) to verify REJECT_LIMIT == 4294967289, zero floats, chi-square uniformity, and 0 integer conservation leak.
```

---

## 2. Quantum 16-Row Photonic Plinko (`QCicada` Bit-Guided Pyramid)

```text
Use the sp8de-create-game skill to scaffold "Quantum Photonic Plinko" in ./quantum_plinko (contract account plinko.spade, archetype plinko, 16 rows, modulus 65536, Quarter-Kelly max_exposure_bps 2000, default EntropyPoolMode 3 HYBRID_PUBLIC_XOR_FRIENDS). Drive each pin deflection from the 16 conditioned photonic bits (0=Left, 1=Right) into pure-integer basis-point buckets, generate the Matte-Carbon #0B0E13 / #C2EDE9 Jetpack Compose Canvas pyramid + strict-CSP React component + @spade.play session builder, compile to standalone WASM32, and run audit_sp8de_game.py --rounds 100000 --json.
```

---

## 3. Quantum Non-Abortable Crash (`__uint128_t` Inverse CDF)

```text
Use the sp8de-create-game skill to build "Quantum Crash" in ./quantum_crash (contract account crash.spade, archetype crash, modulus 1000000, REJECT_LIMIT 4294000000, house_edge_bps 100 for 99.00% RTP, max_payout_bps 1000000, Quarter-Kelly max_exposure_bps 2500, EntropyPoolMode 0..3). Enforce pure __uint128_t inverse-CDF crash multipliers with zero floats, wire < 15 ms @spade.play auto-cashout session signing and unsigned EEP-7 esr:// table launch, compile WASM32 + native C++17 tests, and verify 100,000 rounds with audit_sp8de_game.py --json.
```

---

## 4. Hi-Lo Card Duel (`52`-Card Unbiased Draw + Friends & Family Quorum)

```text
Use the sp8de-create-game skill to create "Quantum Hi-Lo Card Duel" in ./quantum_hilo (contract account hilo.spade, archetype hilo, modulus 52, REJECT_LIMIT 4294967248, house_edge_bps 150, Quarter-Kelly max_exposure_bps 2500, default EntropyPoolMode 2 FRIENDS_AND_FAMILY_QUORUM 2-of-3 using salted SHA256("SP8DE_POOL_DEV_V1" || table_salt || pub_r1) commitments for chip-vendor unlinkability). Generate C++17 WASM32 + ABI + Compose Canvas card duel UI + React strict-CSP component, compile and pass native C++17 tests, and verify 100,000 rounds with 0 rounding delta via audit_sp8de_game.py --json.
```

---

## 5. Custom Quantum 4-Digit Power Lottery (Own Reusable Device Pool)

```text
Use the sp8de-create-game skill to create "Custom Quantum 4-Digit Power Lottery" in ./quantum_lottery (contract account lotto.spade, archetype lottery, modulus 10000, REJECT_LIMIT 4294960000, 4 suffix prize tiers up to 5000x, Quarter-Kelly max_exposure_bps 2000, default EntropyPoolMode 1 OWN_DEVICES_ONLY so the creator reuses their local :7852 PUB_R1_ enclave key across multiple tables without re-bonding 100k SPX). Compile C++17 WASM32 + native tests and run audit_sp8de_game.py --rounds 100000 --json.
```
