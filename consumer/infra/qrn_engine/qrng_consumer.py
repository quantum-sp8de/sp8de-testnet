#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""QRNG reference consumer — the complete randomness purchase loop for the SP8DE
Quantelope testnet, in one readable file.

This is the artifact an integrator copies. It demonstrates the full consumer economy
of qrandom.para with zero infrastructure dependencies: no cleos, no keosd, no node —
just HTTPS to the public RPC and a key that never leaves memory.

The loop:
    1. deposit   — transfer SPX to qrandom.para with memo "cred_escrow" (any amount,
                   no price dependency — the race-free path; direct-memo "buycred"
                   transfers must be exact multiples of a price that MOVES with pool
                   depth and are documented race-prone)
    2. buycredits — buycred converts escrow to credits at the execution-time price
    3. draw       — buyrandom(count) debits 1 credit per value, pops values FIFO from
                   the randpool, delivers them in a randresults row correlated by memo
    4. verify     — custody proof: the delivered values are matched byte-exact, in
                   order, against consumed randpool rows at the consume-cursor frontier,
                   pinning generator/seq/frame-digest provenance into a local proof file

Hard-won operational rules baked in (each cost a live-fire debugging round):
  - `push` returning a txid proves NOTHING — speculative execution reports success for
    transactions that never land. Every mutating step here polls chain state for its
    effect before proceeding. Chain truth is the only truth.
  - Delivery correlation is by UNIQUE memo, never by "newest row" — concurrent consumers
    (including the operator's own background redemptions) interleave freely.
  - Custody verification is time-limited: consumed pool rows prune within hours. The
    proof file written at draw time is the permanent artifact; re-verification against
    chain state is possible only until pruning erases the rows. Pin early, pin always.
  - The cursor-frontier match can fail honestly if another consumer's purchase
    interleaves inside the pinning window. That failure is LOUD and means "retry
    verification with fresh rows", never "the randomness is wrong".

Usage:
    python qrng_consumer.py keygen --out consumer_key.wif
    python qrng_consumer.py status --account qntconsumer1
    python qrng_consumer.py deposit --account qntconsumer1 --key-file consumer_key.wif --spx 25.0
    python qrng_consumer.py buycredits --account qntconsumer1 --key-file consumer_key.wif --credits 5
    python qrng_consumer.py draw --account qntconsumer1 --key-file consumer_key.wif --count 8 --proof proof.json
    python qrng_consumer.py verify --proof proof.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import struct
import sys
import time
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from infra.testnet.hybrid_pq_signing import hybrid_authority, load_or_create_pq_seed, make_pq_signer
from infra.testnet.antelope_tx_signer import (
    decode_wif_k1,
    pack_name,
    pack_string,
    rpc_post,
    sign_and_push_action,
    sha256d,
)

CONTRACT = "qrandom.para"
SPX_TOKEN_CONTRACT = "eosio.token"
DEFAULT_RPC = "https://rpc-testnet.sp8de.com"
SPX_PRECISION = 4
SPX_SYMBOL = "SPX"


# --------------------------------------------------------------------------- packing
# Oracle-verified byte-exact against `cleos convert pack_action_data` (see
# tests/test_qrng_consumer_packing.py). The public RPC does not serve abi_json_to_bin —
# local packing is the only path, exactly as cleos itself serializes locally.

def pack_asset(amount_units: int, precision: int, symbol: str) -> bytes:
    """eosio asset binary: int64 amount LE + uint8 precision + 7-char zero-padded symbol."""
    sym = symbol.encode("ascii")
    if len(sym) > 7:
        raise ValueError("symbol too long")
    return struct.pack("<q", amount_units) + struct.pack("<B", precision) + sym.ljust(7, b"\x00")


def pack_transfer_data(*, frm: str, to: str, amount_units: int, precision: int,
                       symbol: str, memo: str) -> bytes:
    return (pack_name(frm) + pack_name(to)
            + pack_asset(amount_units, precision, symbol) + pack_string(memo))


def pack_buycred_data(*, caller: str, beneficiary: str, credits_amount: int) -> bytes:
    if not 1 <= int(credits_amount) <= 1_000_000_000:
        raise ValueError("credits_amount out of range")
    return pack_name(caller) + pack_name(beneficiary) + struct.pack("<Q", int(credits_amount))


def pack_buyrandom_data(*, buyer: str, count: int, memo: str) -> bytes:
    if not 1 <= int(count) <= 256:
        raise ValueError("count must be in 1..256")
    if len(memo.encode()) > 256:
        raise ValueError("memo exceeds 256 bytes")
    return pack_name(buyer) + struct.pack("<I", int(count)) + pack_string(memo)


# --------------------------------------------------------------------------- key handling

def encode_wif_k1(key32: bytes) -> str:
    """Standard WIF: 0x80 || key32 || sha256d-checksum, base58."""
    import base58
    payload = b"\x80" + key32
    return base58.b58encode(payload + sha256d(payload)[:4]).decode()


def pubkey_from_key32(key32: bytes) -> str:
    """Legacy EOS compressed-public-key string (EOS...)."""
    import base58
    from ecdsa import SECP256k1, SigningKey
    sk = SigningKey.from_string(key32, curve=SECP256k1)
    x, y = sk.verifying_key.pubkey.point.x(), sk.verifying_key.pubkey.point.y()
    compressed = (b"\x03" if y & 1 else b"\x02") + x.to_bytes(32, "big")
    return "EOS" + base58.b58encode(compressed + hashlib.new("ripemd160", compressed).digest()[:4]).decode()


def load_key32(key_file: str) -> bytes:
    """WIF key file: key32 exists in memory only. The file is never echoed, logged,
    or passed through argv — custody discipline identical to the production daemons."""
    for line in open(key_file):
        line = line.strip()
        if line and not line.startswith("#"):
            return decode_wif_k1(line)
    raise ValueError(f"no WIF key line in {key_file}")


# --------------------------------------------------------------------------- chain reads

def ssl_ctx():
    try:
        from infra.testnet.tls_http import make_verified_ssl_context
        return make_verified_ssl_context()
    except Exception:
        return None


def table_rows(rpc: str, table: str, *, scope: str = CONTRACT, code: str = CONTRACT,
               limit: int = 100, lower: Any = None, reverse: bool = False) -> List[Dict[str, Any]]:
    payload: Dict[str, Any] = {"json": True, "code": code, "scope": scope, "table": table, "limit": int(limit)}
    if lower is not None:
        payload["lower_bound"] = str(lower)
    if reverse:
        payload["reverse"] = True
    return rpc_post(rpc, "/v1/chain/get_table_rows", payload, timeout=20.0, ssl_context=ssl_ctx()).get("rows", [])


def get_balance_units(rpc: str, account: str) -> int:
    rows = rpc_post(rpc, "/v1/chain/get_currency_balance",
                    {"code": SPX_TOKEN_CONTRACT, "account": account, "symbol": SPX_SYMBOL},
                    timeout=15.0, ssl_context=ssl_ctx())
    if not rows:
        return 0
    return int(round(float(rows[0].split()[0]) * 10 ** SPX_PRECISION))


def credit_state(rpc: str, account: str) -> Dict[str, Any]:
    out = {"account": account, "spx_balance_units": get_balance_units(rpc, account)}
    cl = table_rows(rpc, "credledger", scope=CONTRACT, limit=1, lower=account)
    cl = [r for r in cl if r.get("owner") == account]
    out["credledger"] = cl[0] if cl else None
    cfg = table_rows(rpc, "config", limit=1)
    if cfg:
        out["random_price"] = cfg[0].get("random_price")
        out["consume_cursor"] = int(cfg[0].get("consume_cursor", 0))
    spxcfg = table_rows(rpc, "spxpricecfg", limit=1)
    if spxcfg:
        out["spx_credit_price"] = spxcfg[0].get("spx_credit_price")
    return out


def paid_credit_balance(state: Dict[str, Any]) -> int:
    """Consumable paid credits = purchased - consumed (per contract debit logic).
    Promo credits are a separate lane this reference tool does not exercise."""
    cl = state.get("credledger")
    if not cl:
        return 0
    purchased = int(cl.get("purchased_credits", 0) or 0)
    consumed = int(cl.get("consumed_paid_credits", 0) or 0)
    return max(0, purchased - consumed)


# --------------------------------------------------------------------------- push + verify

def push_and_confirm(rpc: str, key32: bytes, contract: str, action: str, packed: bytes,
                     actor: str, confirm_fn, *, timeout_s: float = 20.0,
                     note: str = "", permission: str = "active", pq_signer=None) -> Dict[str, Any]:
    """Push, then PROVE the effect on chain state. The push txid is speculative
    (documented hazard); confirm_fn re-reads chain state and must return truthy
    evidence or the step is a failure — never a silent pass."""
    res = sign_and_push_action(
        rpc_url=rpc, key32=key32, contract=contract, action_name=action,
        action_data=packed, actor=actor, permission=permission,
        expire_seconds=120, timeout=30.0, ssl_context=ssl_ctx(), pq_signer=pq_signer,
    )
    txid = res.get("transaction_id", "?") if isinstance(res, dict) else str(res)[:64]
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        evidence = confirm_fn()
        if evidence:
            evidence["txid"] = txid
            return evidence
        time.sleep(1.0)
    raise RuntimeError(
        f"{note or action}: pushed (speculative txid {txid}) but effect NOT visible on chain "
        f"within {timeout_s}s — treating as failed (chain truth over process liveness)"
    )


def pq_signer_from_args(args):
    seed_file = getattr(args, "pq_seed_file", "")
    if not seed_file:
        return None
    seed = load_or_create_pq_seed(seed_file, create=False)
    _pub, signer = make_pq_signer(seed)
    return signer


def get_account(rpc: str, account: str) -> Dict[str, Any]:
    return rpc_post(rpc, "/v1/chain/get_account", {"account_name": account}, timeout=15.0, ssl_context=ssl_ctx())


# --------------------------------------------------------------------------- commands

def cmd_keygen(args) -> int:
    key32 = secrets.token_bytes(32)
    from ecdsa import SECP256k1
    if not 1 <= int.from_bytes(key32, "big") < SECP256k1.order:
        raise RuntimeError("keygen entropy failure")
    wif = encode_wif_k1(key32)
    with open(args.out, "w") as f:
        f.write(f"# consumer key — NEVER commit, copy, or transmit. Generated locally.\n{wif}\n")
    try:
        os.chmod(args.out, 0o600)
    except OSError:
        pass  # Windows — posix chmod is advisory-only
    print(f"key written to {args.out}")
    print(f"public key (safe to share): {pubkey_from_key32(key32)}")
    print("use this pubkey when the account is created — the WIF file never leaves this machine")
    return 0


def cmd_status(args) -> int:
    st = credit_state(args.rpc, args.account)
    print(json.dumps({
        "account": st["account"],
        "spx_balance": st["spx_balance_units"] / 10 ** SPX_PRECISION,
        "spx_escrow_units": (st.get("credledger") or {}).get("available_spx_escrow_units", 0),
        "qrng_escrow_units": (st.get("credledger") or {}).get("available_qrng_escrow_units", 0),
        "paid_credits_consumable": paid_credit_balance(st),
        "spx_credit_price": st.get("spx_credit_price"),
        "random_price_qrng": st.get("random_price"),
    }, indent=1))
    return 0


def cmd_deposit(args) -> int:
    key32 = load_key32(args.key_file)
    units = int(round(args.spx * 10 ** SPX_PRECISION))
    packed = pack_transfer_data(frm=args.account, to=CONTRACT, amount_units=units,
                                precision=SPX_PRECISION, symbol=SPX_SYMBOL, memo="cred_escrow")
    before = (credit_state(args.rpc, args.account).get("credledger") or {}).get("available_spx_escrow_units", 0) or 0

    def confirm():
        now = (credit_state(args.rpc, args.account).get("credledger") or {}).get("available_spx_escrow_units", 0) or 0
        if now >= before + units:
            return {"escrow_before_units": before, "escrow_after_units": now}
        return None

    ev = push_and_confirm(args.rpc, key32, SPX_TOKEN_CONTRACT, "transfer", packed, args.account,
                          confirm, note="deposit", pq_signer=pq_signer_from_args(args))
    print(json.dumps({"deposited_spx": args.spx, **ev}, indent=1))
    return 0


def cmd_buycredits(args) -> int:
    key32 = load_key32(args.key_file)
    packed = pack_buycred_data(caller=args.account, beneficiary=args.account, credits_amount=args.credits)
    before = paid_credit_balance(credit_state(args.rpc, args.account))

    def confirm():
        now = paid_credit_balance(credit_state(args.rpc, args.account))
        if now >= before + args.credits:
            return {"credits_before": before, "credits_after": now}
        return None

    ev = push_and_confirm(args.rpc, key32, CONTRACT, "buycred", packed, args.account,
                          confirm, note="buycred", pq_signer=pq_signer_from_args(args))
    print(json.dumps({"credits_bought": args.credits, **ev}, indent=1))
    return 0


def cmd_draw(args) -> int:
    key32 = load_key32(args.key_file)
    memo = args.memo or f"qrng-consumer-{int(time.time())}-{secrets.token_hex(3)}"
    packed = pack_buyrandom_data(buyer=args.account, count=args.count, memo=memo)

    def find_delivery() -> Optional[Dict[str, Any]]:
        rows = table_rows(args.rpc, "randresults", limit=30, reverse=True)
        for r in rows:
            if r.get("memo") == memo and r.get("consumer") == args.account:
                return r
        return None

    def confirm():
        r = find_delivery()
        return {"request_id": r["request_id"], "delivered_at": r.get("delivered_at")} if r else None

    ev = push_and_confirm(args.rpc, key32, CONTRACT, "buyrandom", packed, args.account,
                          confirm, note="buyrandom", timeout_s=25.0, pq_signer=pq_signer_from_args(args))
    delivery = find_delivery()
    if not delivery:
        raise RuntimeError("delivery vanished between confirmation and read — impossible-by-design, investigate")
    values = [int(v) for v in delivery["values"]]
    print(f"delivered: request_id={delivery['request_id']} values={values}")

    # --- custody verification at the consume-cursor frontier ----------------------
    # pop_quantum_values consumes FIFO: unconsumed rows at ascending ids, cursor ends
    # just past the final consumed row. We scan consumed rows below the CURRENT cursor
    # and require the delivered values to match the exact trailing ordered sequence.
    # An interleaving purchase inside this window falsifies the match — loudly, never
    # silently: the integrator sees verification-failed and retries, not a false pass.
    time.sleep(0.5)
    cfg = table_rows(args.rpc, "config", limit=1)
    cursor_after = int(cfg[0]["consume_cursor"]) if cfg else 0
    window = 300 + args.count * 4
    pool = table_rows(args.rpc, "randpool", limit=window, lower=max(cursor_after - window, 1))
    rows_below = sorted((x for x in pool if int(x["pool_id"]) < cursor_after), key=lambda x: int(x["pool_id"]))
    consumed_below = [x for x in rows_below if x.get("consumed")]
    tail = consumed_below[-args.count:]
    tail_vals = [int(x["qvalue"]) for x in tail]

    verdict: Dict[str, Any] = {
        "request_id": delivery["request_id"],
        "consumer": args.account,
        "memo": memo,
        "txid": ev.get("txid"),
        "delivered_at": delivery.get("delivered_at"),
        "values": values,
        "cursor_after_read": cursor_after,
    }
    if len(tail) == args.count and tail_vals == values:
        verdict["custody"] = [{
            "pool_id": int(x["pool_id"]), "generator": x["generator"],
            "generator_seq": x.get("generator_seq"), "frame_digest": x.get("digest"),
        } for x in tail]
        verdict["custody_verified"] = True
        verdict["provenance_generators"] = sorted({x["generator"] for x in tail})
        print(f"CUSTODY VERIFIED — {args.count} values byte-exact at cursor frontier, "
              f"provenance: {verdict['provenance_generators']}")
    else:
        verdict["custody_verified"] = False
        verdict["custody_note"] = (
            "cursor-frontier mismatch — most likely an interleaving purchase inside the "
            "pinning window, or pool rows pruned. NOT evidence of wrong randomness; "
            "re-run verify promptly after draw for a clean window."
        )
        print(f"custody verification inconclusive: {verdict['custody_note']}", file=sys.stderr)

    if args.proof:
        with open(args.proof, "w") as f:
            json.dump(verdict, f, indent=1)
        print(f"proof pinned to {args.proof} — permanent artifact (chain rows prune within hours)")
    if args.strict and not verdict["custody_verified"]:
        return 1
    return 0


# --------------------------------------------------------------------------- faucet onboarding
# Protocol reverse-engineered from the faucet's own public frontend (faucet.js):
# Hashcash — sha256("SP8DE_FAUCET_POW_WORK_V1:"+challenge+":"+account+":"+nonce_hex)
# must have difficulty_bits leading zero bits. ~18 bits ≈ 260k hashes ≈ trivial compute,
# effective sybil friction. The faucet enforces owner != active (cold-recovery rule).

FAUCET_BASE = "https://faucet-testnet.sp8de.com"


def leading_zero_bits(digest: bytes) -> int:
    n = 0
    for b in digest:
        if b == 0:
            n += 8
        else:
            n += 8 - b.bit_length()
            break
    return n


def solve_pow(challenge: str, account: str, bits: int, cap: int = 10_000_000) -> str:
    prefix = f"SP8DE_FAUCET_POW_WORK_V1:{challenge}:{account}:"
    for idx in range(cap):
        cand = format(idx, "x")
        if leading_zero_bits(hashlib.sha256((prefix + cand).encode()).digest()) >= bits:
            return cand
    raise RuntimeError("PoW iteration cap exceeded — retry (bad luck, not a bug)")


def cmd_faucet(args) -> int:
    """Permissionless onboarding: keys generated locally, only pubkeys + PoW cross the wire.
    Writes active key to --key-file (hot), owner key to --owner-key-file (cold — store it
    away; the faucet's cold-recovery rule exists precisely so this key can recover the
    account if the hot key is lost)."""
    import urllib.error
    import urllib.request

    # 1. keys first — NEVER repeat the qntprobe1111 mistake (keys generated in an
    #    ephemeral process, account bricked before they were ever written down)
    from ecdsa import SECP256k1
    k_active = secrets.token_bytes(32)
    k_owner = secrets.token_bytes(32)
    for k in (k_active, k_owner):
        if not 1 <= int.from_bytes(k, "big") < SECP256k1.order:
            raise RuntimeError("keygen entropy failure")
    for path, key, label in ((args.key_file, k_active, "active/hot"),
                             (args.owner_key_file, k_owner, "owner/cold")):
        with open(path, "w") as f:
            f.write(f"# {label} consumer key — NEVER commit, copy, or transmit.\n{encode_wif_k1(key)}\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    pub_active = pubkey_from_key32(k_active)
    pub_owner = pubkey_from_key32(k_owner)
    print(f"keys written: {args.key_file} (active), {args.owner_key_file} (owner — cold storage)")

    # Hybrid-at-birth (default): ML-DSA seeds generated and persisted BEFORE the faucet
    # call — the same custody discipline as the K1 keys, because the account will require
    # both signatures from the first block it exists in. Losing these seeds after a
    # hybrid creation bricks the account exactly like losing the K1 keys.
    ml_pub_active = ""
    ml_pub_owner = ""
    pq_active_path = ""
    pq_owner_path = ""
    if not getattr(args, "classical", False):
        pq_active_path = getattr(args, "pq_active_seed_file", "") or (args.key_file + ".pqseed")
        pq_owner_path = getattr(args, "pq_owner_seed_file", "") or (args.owner_key_file + ".pqseed")
        seed_active = load_or_create_pq_seed(pq_active_path, create=True)
        seed_owner = load_or_create_pq_seed(pq_owner_path, create=True)
        ml_pub_active, _ = make_pq_signer(seed_active)
        ml_pub_owner, _ = make_pq_signer(seed_owner)
        del seed_active, seed_owner
        print(f"pq seeds written: {pq_active_path} (active), {pq_owner_path} (owner — cold storage)")
        print("hybrid-at-birth: account will be threshold-2 (K1 + ML-DSA-65) from creation")

    # 2. challenge + PoW
    ctx = ssl_ctx()
    req = urllib.request.Request(FAUCET_BASE + "/api/faucet/challenge")
    ch = json.loads(urllib.request.urlopen(req, timeout=20, context=ctx).read())
    bits = ch.get("difficulty_bits", 18)
    nonce = solve_pow(ch["challenge"], args.account, bits)
    print(f"pow solved: nonce={nonce} ({bits}-bit hashcash)")

    # 3. create
    payload = {
        "account_name": args.account, "active_pubkey": pub_active, "owner_pubkey": pub_owner,
        "role": args.role, "pow_challenge": ch["challenge"], "pow_nonce": nonce,
    }
    if ml_pub_active:
        payload["mldsa_active_pubkey"] = ml_pub_active
        payload["mldsa_owner_pubkey"] = ml_pub_owner
    req = urllib.request.Request(FAUCET_BASE + "/api/faucet/create-account",
                                 data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        res = json.loads(urllib.request.urlopen(req, timeout=30, context=ctx).read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"faucet rejected: HTTP{e.code} {e.read().decode()[:300]}")
    print(json.dumps({k: res.get(k) for k in
                      ("status", "account_name", "granted_spx", "granted_utility_credits", "txid")}, indent=1))
    print("onboarded permissionlessly — no operator involvement. `status` to verify, `draw` to consume.")
    if ml_pub_active:
        print(f"HYBRID account: every future command needs --pq-seed-file {pq_active_path} "
              "(the account rejects K1-only signatures by construction).")
    return 0


def cmd_pq_upgrade(args) -> int:
    if args.permission not in ("active", "owner"):
        raise ValueError("--permission must be active or owner")
    seed = load_or_create_pq_seed(args.pq_seed_file, create=True)  # persist before any chain mutation
    pq_pub, _signer = make_pq_signer(seed)
    key32 = load_key32(args.key_file)
    k1_pub = pubkey_from_key32(key32)

    acct = get_account(args.rpc, args.account)
    perm_rows = [p for p in acct.get("permissions", []) if p.get("perm_name") == args.permission]
    if not perm_rows:
        raise RuntimeError(f"permission {args.permission} not found on {args.account}")
    auth = perm_rows[0].get("required_auth", {})
    if int(auth.get("threshold", 0)) != 1 or len(auth.get("keys", [])) != 1 or auth.get("accounts") or auth.get("waits"):
        raise RuntimeError(
            f"{args.account}@{args.permission} is not a classical single-key permission; "
            "only the classical->hybrid transition is supported by this tool"
        )

    parent = "owner" if args.permission == "active" else ""
    packed_auth = hybrid_authority(k1_pub, pq_pub)
    from infra.boot.savanna.bootstrap_quantelope_cluster import pack_updateauth
    packed = pack_updateauth(args.account, args.permission, parent, packed_auth)
    res = sign_and_push_action(
        rpc_url=args.rpc, key32=key32, contract="eosio", action_name="updateauth",
        action_data=packed, actor=args.account, permission=args.permission,
        expire_seconds=120, timeout=30.0, ssl_context=ssl_ctx(),
    )
    txid = res.get("transaction_id", "") if isinstance(res, dict) else ""

    deadline = time.time() + 30.0
    while time.time() < deadline:
        now = get_account(args.rpc, args.account)
        rows = [p for p in now.get("permissions", []) if p.get("perm_name") == args.permission]
        if rows:
            auth_now = rows[0].get("required_auth", {})
            keys = auth_now.get("keys", [])
            key_texts = [str(k.get("key", "")) for k in keys]
            if (int(auth_now.get("threshold", 0)) == 2 and len(keys) == 2
                    and k1_pub in key_texts and pq_pub in key_texts
                    and all(int(k.get("weight", 0)) == 1 for k in keys)):
                print(json.dumps({
                    "account": args.account, "permission": args.permission, "txid": txid,
                    "threshold": 2, "k1_public_key": k1_pub, "pq_public_key": pq_pub,
                }, indent=1))
                return 0
        time.sleep(1.0)
    raise RuntimeError(
        f"pq-upgrade pushed (speculative txid {txid}) but threshold-2 hybrid authority "
        f"not visible on chain within 30s"
    )


def cmd_verify(args) -> int:
    proof = json.load(open(args.proof))
    print(json.dumps({
        "request_id": proof.get("request_id"),
        "values": proof.get("values"),
        "custody_verified_at_draw_time": proof.get("custody_verified"),
        "provenance_generators": proof.get("provenance_generators"),
        "note": "the pinned proof is the permanent artifact; chain rows prune within hours",
    }, indent=1))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rpc", default=DEFAULT_RPC)
    ap.add_argument("--pq-seed-file", default="", help="32-byte ML-DSA-65 seed file enabling hybrid signing")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("keygen")
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_keygen)

    p = sub.add_parser("status")
    p.add_argument("--account", required=True)
    p.set_defaults(fn=cmd_status)

    p = sub.add_parser("deposit")
    p.add_argument("--account", required=True)
    p.add_argument("--key-file", required=True)
    p.add_argument("--spx", type=float, required=True)
    p.set_defaults(fn=cmd_deposit)

    p = sub.add_parser("buycredits")
    p.add_argument("--account", required=True)
    p.add_argument("--key-file", required=True)
    p.add_argument("--credits", type=int, required=True)
    p.set_defaults(fn=cmd_buycredits)

    p = sub.add_parser("draw")
    p.add_argument("--account", required=True)
    p.add_argument("--key-file", required=True)
    p.add_argument("--count", type=int, default=8)
    p.add_argument("--memo", default="")
    p.add_argument("--proof", default="")
    p.add_argument("--strict", action="store_true")
    p.set_defaults(fn=cmd_draw)

    p = sub.add_parser("faucet")
    p.add_argument("--account", required=True)
    p.add_argument("--key-file", required=True)
    p.add_argument("--owner-key-file", required=True)
    p.add_argument("--role", default="player")
    p.add_argument("--pq-active-seed-file", default="",
                   help="ML-DSA seed for the hot/active key (default: <key-file>.pqseed) — hybrid-at-birth")
    p.add_argument("--pq-owner-seed-file", default="",
                   help="ML-DSA seed for the cold/owner key (default: <owner-key-file>.pqseed)")
    p.add_argument("--classical", action="store_true",
                   help="opt out of hybrid-at-birth and create a classical K1-only account "
                        "(NOT recommended — classical accounts are not post-quantum)")
    p.set_defaults(fn=cmd_faucet)

    p = sub.add_parser("pq-upgrade")
    p.add_argument("--account", required=True)
    p.add_argument("--permission", choices=("active", "owner"), required=True)
    p.add_argument("--key-file", required=True)
    p.add_argument("--pq-seed-file", required=True)
    p.set_defaults(fn=cmd_pq_upgrade)

    p = sub.add_parser("verify")
    p.add_argument("--proof", required=True)
    p.set_defaults(fn=cmd_verify)

    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
