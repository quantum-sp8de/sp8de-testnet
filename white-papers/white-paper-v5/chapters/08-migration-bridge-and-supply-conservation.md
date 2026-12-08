# Chapter 8: Ethereum-to-Native `SPX` Migration Bridge & Supply Conservation

Since SP8DE's 2018 Token Generation Event, **`SPX`** (`8,888,888,888` total supply) circulated as an ERC-20 contract on Ethereum Mainnet. To migrate every historical holder **`1:1`** onto the native Antelope Savanna Layer-1 (`4,SPX` on `eosio.token`)—without centralized exchange custody, mutable multisig bridges, or private-key exposure—SP8DE pairs a **second-preimage-immune Keccak-256 Merkle claim contract (`spade.migr`)** with an optional on-chain Ethereum burn-and-signal escrow (**`SPXBurnEscrow.sol` / `SPXBurnEscrowV2.sol`**).

---

## 8.1 Dual-Pass Finalized Ethereum Snapshot & Disjoint Partition

At finalized Ethereum Mainnet (`chainId = 1`) cutoff block $N$ ($\ge 2$ finalized Beacon-chain epochs), the deterministic snapshot pipeline (`tools/spx_migration/`) executes two independent verification passes:
1. **Complete `Transfer` Log Replay:** Reconstructs exact `uint256` balances $b_{\text{raw}}(h)$ from deployment block $B_0$ through block $N$.
2. **Archive State Cross-Verification:** Queries `balanceOf(h)` and `totalSupply()` at `blockTag = N` against an independent archive node, asserting **zero single-wei discrepancy** across all non-zero addresses.
3. **Disjoint Holder Partition ($H_{\text{claimable}} \sqcup E_{\text{burn}} \sqcup E_{\text{genesis}}$):**
   - **`E_burn` (`0x000...0000` & `0x000...dEaD`):** Permanently excluded; ERC-20 tokens burned on Ethereum prior to $N$ are never re-minted natively.
   - **`E_genesis` (`1,000,000,000.0000 SPX` Team/BD & Genesis Boot Reserve):** Pre-allocated native reserves are excluded from $H_{\text{claimable}}$ by construction so double-issuance is impossible.
   - **`H_claimable` (Eligible EOA / Contract Holders):** Quantized from 18-decimal wei ($d_{\text{eth}} = 18$) to 4-decimal native `4,SPX` (`0.0001 SPX` $= 10^{14}\text{ wei}$) via exact floor division:
     $$b_{\text{native}}(h) = \left\lfloor \frac{b_{\text{raw}}(h)}{10^{14}} \right\rfloor$$

---

## 8.2 Global Supply Conservation Theorem & Pre-Funded Finite Escrow

**Theorem 8.1 (Global `8,888,888,888.0000 SPX` Supply Conservation).** *Let $S_{\max} = 8,888,888,888.0000\text{ SPX}$ (`88,888,888,880,000` atomic `0.0001 SPX` units). Because $H_{\text{claimable}}$, $E_{\text{burn}}$, and $E_{\text{genesis}}$ are pairwise disjoint and floor quantization satisfies $\sum_{h} \lfloor x_h / 10^{14} \rfloor \le \lfloor (\sum_h x_h) / 10^{14} \rfloor$, total native `4,SPX` supply across all time satisfies:*

$$S_{\text{genesis}} + \underbrace{\sum_{h \in H_{\text{claimable}}} b_{\text{native}}(h)}_{S_{\text{merkle}} \le 7,888,888,888.0000\text{ SPX}} + S_{\text{burned\_eth}} + S_{\text{subquantum\_dust}} \le \left\lfloor \frac{\operatorname{totalSupply}_{\text{ERC20}}(N)}{10^{14}} \right\rfloor \le 8,888,888,888.0000\text{ SPX}$$

### Defense-in-Depth: Zero `issue` Authority on `spade.migr`
`spade.migr` (`spxmigrate.wasm`) is **never** granted `eosio.token::issue` minting permission. At genesis, `eosio` mints the exact finite sum $S_{\text{merkle}}$ into `spade.migr`'s token balance once and locks `eosio.token` max supply at `8,888,888,888.0000 SPX`. Every `spade.migr::claim()` transfers strictly out of that pre-funded balance while asserting on-chain:

$$\text{claimed\_supply} + \text{escrow\_balance} == S_{\text{merkle}}$$

Even under hypothetical contract bug assumptions, `spade.migr` cannot inflate total `SPX` supply by a single `0.0001 SPX` unit—and Paradice v2 `30%` excess slash burns (`"eosio.null"_n` unspendable burn-sink transfer) make circulating `4,SPX` strictly **net-deflationary** over time.

---

## 8.3 Length-Separated Keccak-256 Merkle Tree & Zero-Custody EIP-191 Claim Flow

```mermaid
flowchart LR
    WALLET["Holder Ethereum Wallet\n(MetaMask / Hardware Ledger)"] -->|"1. Sign EIP-191 Message Locally\n(chain_id + spade.migr + eth_addr + sp8de_acct + qty)"| PORTAL["Claim Portal (/claim/ :8092)\nSecretFirewall Protected (0 Keys Stored)"]
    PORTAL -->|"2.spade.relay@cosign Broadcast\n(Gasless Zero-SPX Onboarding)"| MIGR["spade.migr::claim() (Antelope C++17)\n- ecrecover Low-S secp256k1 == eth_addr\n- Verify 52B Leaf / 64B Node Keccak Proof\n- Mark Claimed & Transfer 4,SPX"]
    MIGR -->|"3. 1:1 Native 4,SPX Settlement"| DEST["Recipient Native SP8DE Account\nReady for Staking / LP / Vaults"]
```

1. **`52-Byte` Leaf vs. `64-Byte` Internal Node Domain Separation:**
   - **Leaf Digest (`52 B` preimage):** $L(h) = \operatorname{Keccak256}\!\left(\texttt{address}_{20\text{B}}(h) \parallel \texttt{uint256\_be}_{32\text{B}}(b_{\text{native}}(h))\right)$.
   - **Sorted Internal Node (`64 B` preimage):** $P(A, B) = \operatorname{Keccak256}\!\left(\min(A, B)_{32\text{B}} \parallel \max(A, B)_{32\text{B}}\right)$.
   Because `52 != 64` inside the 136-byte Keccak-256 sponge rate (`r = 1088` bits), an attacker can never feed a 64-byte internal parent node as a valid 52-byte leaf (*second-preimage immunity*).
2. **Client-Side EIP-191 Ownership Proof (`< 3` Clicks, Zero Gas):**
   The holder signs an explicit ASCII EIP-191 `personal_sign` payload in MetaMask/Ledger binding `(chain_id, "spade.migr", eth_address, destination_sp8de_name, amount_4_spx)`. `spade.migr` executes `assert_recover_key` (`secp256k1` low-`S`), derives the 20-byte Ethereum address `keccak256(pubkey_uncompressed_64b)[12..31]`, validates the Merkle branch to `merkle_root`, marks the address claimed in an immutable multi-index table, and transfers `4,SPX` atomically.

---

## 8.4 `SPXBurnEscrow.sol` (M8 Frozen) vs. `SPXBurnEscrowV2.sol` (`SC-10` Remediation)

For institutional desks or post-snapshot rolling migration windows preferring explicit on-chain Ethereum burn-and-signal receipts to `0x000000000000000000000000000000000000dEaD`, SP8DE provides an audited Solidity burn escrow contract.

During the Component 1 cross-layer audit (`SC-10`), direct inspection comparing `contracts_eth/SPXBurnEscrow.sol` against `claim_portal/server.py:173` and `explorer/__init__.py:110` identified two defense-in-depth contract-vs-backend gaps, motivating **`SPXBurnEscrowV2.sol`** while leaving M8 `SPXBurnEscrow.sol` untouched for `T-0` manifest hash preservation:

| Invariant / Guard | `SPXBurnEscrow.sol` (M8 Frozen `T-0` Artifact) | `SPXBurnEscrowV2.sol` (White Paper v5.0 Hardened Spec) | Security Impact |
|---|---|---|---|
| **Sub-Quantum `10^14 wei` Dust Guard (`QUANTUM_WEI`)** | Checked `amount == 0` in Solidity; `amount % 10^14 == 0` was enforced off-chain in `claim_portal/server.py:173`. | Enforces **on-chain** `uint256 public constant QUANTUM_WEI = 1e14; if (amount == 0 || amount % QUANTUM_WEI != 0) revert SubQuantumDustAmount(amount);` | Prevents direct Etherscan/contract callers from burning fractional `< 0.0001 SPX` wei (`1..10^14 - 1 wei`) that cannot be represented in 4-decimal `4,SPX`. |
| **Antelope Account Consecutive `..` Grammar** | Checked length `1..12`, charset `[a-z1-5.]`, and no leading/trailing `.`, but permitted consecutive `..` (e.g., `alice..bob`). | Adds **on-chain consecutive-dot rejection** (`if (ch == 0x2E && prev == 0x2E) return false;`) + strict 12th-char `[a-z1-5]` mask (`(b12 & 0x10) == 0`) matching Antelope `string_to_name` & `explorer/__init__.py:110`. | Prevents users from burning ERC-20 `SPX` toward a syntactically unregistrable Antelope account string on SP8DE L1. |
| **Reentrancy & Safe Transfer** | Immutable `DEAD_ADDRESS` sink + non-reentrant `burnAndSignal(amount, sp8deAccount)` emitting indexed `BurnedForSp8de`. | Preserves identical `BurnedForSp8de(burner, burnSeq, amount, nativeUnits, sp8deAccount)` event ABI plus explicit `nativeUnits = amount / 1e14`. | Guarantees `100%` `1 wei`-exact reconciliation between Ethereum burn logs and native `spade.migr` credits. |
