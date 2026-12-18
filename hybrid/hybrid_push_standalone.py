#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""hybrid_push.py — self-contained hybrid (K1 + ML-DSA-65) transaction signer for SP8DE testnet users.

Runs INSIDE the quantelope-node image — no keosd, no extra python packages (stdlib + ctypes only):

  docker run --rm -v "$PWD:/work" -w /work --entrypoint python3 quantelope-node:v1.0.3-pqc \
      hybrid_push.py --account myacct1111 --wif-file k1_active.txt --pq-seed-file pq_active.seed \
      --contract eosio.token --action transfer \
      --data-json '{"from":"myacct1111","to":"spade.treas","quantity":"1.0000 SPX","memo":"test"}'

Zero-key-visibility flow:
  1. cleos (in-image) packs the action data using on-chain ABIs — generic over ALL contracts/actions.
  2. This script assembles the binary transaction (TAPOS), computes the canonical digest, signs locally:
     K1 in pure python (secp256k1, RFC6979, canonical low-S), ML-DSA-65 via libquantelope_core.so.
  3. Both signatures ride one push_transaction. Private keys never leave your files, never hit argv.
"""
from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import hashlib
import hmac as hmac_mod
import json
import struct
import subprocess
import urllib.error
import urllib.request

import struct

def _rol(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

RL = [
[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
[7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8],
[3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12],
[1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2],
[4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]]
RR = [
[5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12],
[6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2],
[15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13],
[8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14],
[12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]]
SL = [
[11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8],
[7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12],
[11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5],
[11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12],
[9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]]
SR = [
[8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6],
[9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11],
[9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5],
[15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8],
[8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]]

def _f(j, x, y, z):
    if j < 16: return x ^ y ^ z
    if j < 32: return (x & y) | (~x & z)
    if j < 48: return (x | ~y) ^ z
    if j < 64: return (x & z) | (y & ~z)
    return x ^ (y | ~z)

KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]

def ripemd160(data):
    M = 0xFFFFFFFF
    msg = bytearray(data)
    ml = len(data) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", ml)
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    for off in range(0, len(msg), 64):
        X = struct.unpack("<16I", bytes(msg[off:off+64]))
        a, b, c, d, e = h0, h1, h2, h3, h4
        aa, bb, cc, dd, ee = h0, h1, h2, h3, h4
        for j in range(80):
            rnd = j // 16
            j16 = j % 16
            t = (a + _f(j, b, c, d) + X[RL[rnd][j16]] + KL[rnd]) & M
            t = (_rol(t, SL[rnd][j16]) + e) & M
            a, e, d, c, b = e, d, _rol(c, 10), b, t
            t = (aa + _f(79 - j, bb, cc, dd) + X[RR[rnd][j16]] + KR[rnd]) & M
            t = (_rol(t, SR[rnd][j16]) + ee) & M
            aa, ee, dd, cc, bb = ee, dd, _rol(cc, 10), bb, t
        t = (h1 + c + dd) & M
        h1 = (h2 + d + ee) & M
        h2 = (h3 + e + aa) & M
        h3 = (h4 + a + bb) & M
        h4 = (h0 + b + cc) & M
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def ripemd160_hash(data):
    try:
        return hashlib.new("ripemd160", data).digest()
    except (ValueError, TypeError):
        return ripemd160(data)

CHAIN_CANONICAL = "225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296"
RPC_DEFAULT = "https://rpc-testnet.sp8de.com"
UA = {"User-Agent": "sp8de-hybrid-push/1.0", "Content-Type": "application/json"}

MLDSA65_RAW_PK_BYTES = 1952
MLDSA65_RAW_SK_BYTES = 4032
PUBKEY_COMMITMENT_BYTES = 33
SIGNATURE_WITNESS_BYTES = 5262
MLDSA65_WIRE_TAG = 0x4D

# ---------------- rpc ----------------

def rpc_post(url, path, payload, timeout=20.0):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url + path, data=data, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {err.code}: {raw[:1500]}") from err

# ---------------- base58 (stdlib-only) ----------------

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    pad = 0
    for byte in data:
        if byte == 0:
            pad += 1
        else:
            break
    return "1" * pad + (out if out else "")

def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    pad = len(s) - len(s.lstrip("1"))
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * pad + raw

# ---------------- binary packing ----------------

def pack_varuint32(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def _char_to_symbol(ch):
    o = ord(ch)
    if 0x61 <= o <= 0x7A:
        return o - 0x61 + 6
    if 0x31 <= o <= 0x35:
        return o - 0x31 + 1
    if ch == ".":
        return 0
    raise ValueError(f"invalid Antelope name character: {ch!r}")

def name_to_u64(name):
    value = 0
    for i, ch in enumerate(name[:12]):
        value |= (_char_to_symbol(ch) & 0x1F) << (64 - 5 * (i + 1))
    if len(name) == 13:
        value |= _char_to_symbol(name[12]) & 0x0F
    return value

def pack_name(n):
    return struct.pack("<Q", name_to_u64(n))

def pack_bytes(b):
    return pack_varuint32(len(b)) + b

def pack_action(account, name, actor, perm, data):
    return (pack_name(account) + pack_name(name)
            + pack_varuint32(1) + pack_name(actor) + pack_name(perm)
            + pack_bytes(data))

def build_trx_binary(info, actions_packed, expire_sec=120):
    head_num = int(info["head_block_num"])
    head_id = info["head_block_id"]
    ref_block_num = head_num & 0xFFFF
    ref_block_prefix = struct.unpack_from("<I", bytes.fromhex(head_id), 8)[0]
    head_time = dt.datetime.strptime(info["head_block_time"], "%Y-%m-%dT%H:%M:%S.%f")
    expiration = head_time + dt.timedelta(seconds=expire_sec)
    exp_u32 = int(expiration.replace(tzinfo=dt.timezone.utc).timestamp())
    return (
        struct.pack("<I", exp_u32)
        + struct.pack("<H", ref_block_num)
        + struct.pack("<I", ref_block_prefix)
        + pack_varuint32(0)
        + struct.pack("<B", 0)
        + pack_varuint32(0)
        + pack_varuint32(0)
        + pack_varuint32(len(actions_packed))
        + b"".join(actions_packed)
        + pack_varuint32(0)
    )

def tx_digest(chain_id_hex, packed_trx):
    return hashlib.sha256(bytes.fromhex(chain_id_hex) + packed_trx + b"\x00" * 32).digest()

# ---------------- K1 pure-python signing ----------------

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

def _inv(x, m):
    return pow(x, m - 2, m)

def ec_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        lam = (3 * p[0] * p[0]) * _inv(2 * p[1], P) % P
    else:
        lam = (q[1] - p[1]) * _inv((q[0] - p[0]) % P, P) % P
    x = (lam * lam - p[0] - q[0]) % P
    y = (lam * (p[0] - x) - p[1]) % P
    return (x, y)

def ec_mul(k, point=(GX, GY)):
    r = None
    addend = point
    while k:
        if k & 1:
            r = ec_add(r, addend)
        addend = ec_add(addend, addend)
        k >>= 1
    return r

def rfc6979_k(priv32, digest32, retry=0):
    x = priv32
    h1 = digest32
    v = b"\x01" * 32
    k = b"\x00" * 32
    seed = x + h1
    k = hmac_mod.new(k, v + b"\x00" + seed, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    k = hmac_mod.new(k, v + b"\x01" + seed, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    skipped = 0
    while True:
        v = hmac_mod.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            if skipped >= retry:
                return cand
            skipped += 1
        k = hmac_mod.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac_mod.new(k, v, hashlib.sha256).digest()

def decode_wif_k1(text):
    clean = text.strip()
    if clean.startswith("PVT_K1_"):
        raw = b58decode(clean[len("PVT_K1_"):])
        key32, checksum = raw[:32], raw[32:]
        if ripemd160_hash(key32 + b"K1")[:4] != checksum:
            raise ValueError("invalid PVT_K1 checksum")
        return key32
    raw = b58decode(clean)
    payload, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum or payload[0] != 0x80:
        raise ValueError("invalid WIF checksum/version")
    return payload[1:33]

def _is_canonical(rb, sb):
    return not (rb[0] & 0x80) and not (rb[0] == 0 and not (rb[1] & 0x80)) \
        and not (sb[0] & 0x80) and not (sb[0] == 0 and not (sb[1] & 0x80))

def sign_k1_digest(priv32, digest32):
    """canonical secp256k1 signature, SIG_K1_ formatted, with correct recovery id."""
    z = int.from_bytes(digest32, "big")
    priv = int.from_bytes(priv32, "big")
    for retry in range(256):
        k = rfc6979_k(priv32, digest32, retry)
        rx, ry = ec_mul(k)
        r = rx % N
        if r == 0:
            continue
        s = (_inv(k, N) * (z + r * priv)) % N
        if s == 0:
            continue
        recid = (1 if (ry & 1) else 0) | (2 if rx >= N else 0)
        if s > N // 2:
            s = N - s
            recid ^= 1
        rb = r.to_bytes(32, "big")
        sb = s.to_bytes(32, "big")
        if not _is_canonical(rb, sb):
            continue
        compact = bytes([27 + 4 + recid]) + rb + sb
        checksum = ripemd160_hash(compact + b"K1")[:4]
        return "SIG_K1_" + b58encode(compact + checksum)
    raise RuntimeError("no canonical K1 signature found in 256 attempts")

def k1_pubkey_string(priv32):
    x, y = ec_mul(int.from_bytes(priv32, "big"))
    comp = bytes([2 | (y & 1)]) + x.to_bytes(32, "big")
    checksum = ripemd160_hash(comp + b"K1")[:4]
    return "PUB_K1_" + b58encode(comp + checksum)

# ---------------- ML-DSA-65 via libquantelope_core ----------------

def load_core_lib():
    import os
    candidates = []
    env_path = os.environ.get("QUANTELOPE_CORE_LIB", "").strip()
    if env_path:
        candidates.append(env_path)
    candidates += ["/usr/lib/libquantelope_core.so", "/opt/quantelope/lib/libquantelope_core.so",
                   "./libquantelope_core.so"]
    for path in candidates:
        try:
            return ctypes.CDLL(path)
        except OSError:
            continue
    raise RuntimeError("libquantelope_core.so not found — set QUANTELOPE_CORE_LIB or run inside the quantelope-node image")

def _u8buf(data):
    return (ctypes.c_uint8 * len(data)).from_buffer_copy(bytes(data))

def mldsa65_keypair_from_seed(lib, seed32):
    lib.quantelope_mldsa65_keypair_from_seed.restype = ctypes.c_int32
    out_pk = (ctypes.c_uint8 * MLDSA65_RAW_PK_BYTES)()
    out_sk = (ctypes.c_uint8 * MLDSA65_RAW_SK_BYTES)()
    out_com = (ctypes.c_uint8 * PUBKEY_COMMITMENT_BYTES)()
    rc = lib.quantelope_mldsa65_keypair_from_seed(_u8buf(seed32), out_pk, out_sk, out_com)
    if rc != 0:
        raise RuntimeError(f"keypair_from_seed failed rc={rc}")
    return bytes(out_sk), bytes(out_pk)

def sign_mldsa65_tx(lib, sk4032, pk1952, digest32):
    lib.quantelope_mldsa65_sign_tx.restype = ctypes.c_int32
    out_wit = (ctypes.c_uint8 * SIGNATURE_WITNESS_BYTES)()
    rc = lib.quantelope_mldsa65_sign_tx(_u8buf(sk4032), _u8buf(pk1952), _u8buf(digest32), out_wit)
    if rc != 0:
        raise RuntimeError(f"sign_tx failed rc={rc}")
    wit = bytes(out_wit)
    if len(wit) != SIGNATURE_WITNESS_BYTES or wit[0] != MLDSA65_WIRE_TAG:
        raise RuntimeError("sign_tx output failed wire-format sanity check")
    lib.quantelope_format_sig_mldsa65.restype = ctypes.c_int32
    out = ctypes.create_string_buffer(8192)
    n = lib.quantelope_format_sig_mldsa65(_u8buf(wit), out, len(out))
    if n <= 0:
        raise RuntimeError(f"format_sig_mldsa65 failed rc={n}")
    return out.value.decode("ascii")

# ---------------- cleos action-data packing ----------------

def cleos_pack_action_data(rpc_url, contract, action, data_json):
    proc = subprocess.run(
        ["cleos", "-u", rpc_url, "convert", "pack_action_data", contract, action, data_json],
        capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError("cleos pack_action_data failed: " + (proc.stderr or proc.stdout)[:800])
    text = proc.stdout.strip().strip('"').strip()
    if text.startswith("{"):
        parsed = json.loads(text)
        text = parsed if isinstance(parsed, str) else str(parsed)
    hexstr = text.split()[0] if text else ""
    if not hexstr or len(hexstr) % 2 or any(c not in "0123456789abcdefABCDEF" for c in hexstr):
        raise RuntimeError(f"cleos pack_action_data returned non-hex: {text[:200]}")
    return bytes.fromhex(hexstr)

# ---------------- main ----------------

def main():
    ap = argparse.ArgumentParser(description="hybrid K1+MLDSA65 push for the SP8DE testnet")
    ap.add_argument("--account", required=True)
    ap.add_argument("--permission", default="active")
    ap.add_argument("--wif-file", required=True, help="file containing ONLY the K1 private key (WIF or PVT_K1_)")
    ap.add_argument("--pq-seed-file", required=True, help="file with the 32-byte hex ML-DSA-65 seed")
    ap.add_argument("--contract", required=True)
    ap.add_argument("--action", required=True)
    ap.add_argument("--data-json", required=True, help="action data as JSON")
    ap.add_argument("--rpc", default=RPC_DEFAULT)
    ap.add_argument("--expire-sec", type=int, default=120)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    wif_lines = [ln.strip() for ln in open(args.wif_file) if ln.strip() and not ln.strip().startswith("#")]
    wif = wif_lines[-1]
    seed_hex = "".join(open(args.pq_seed_file).read().split())
    seed32 = bytes.fromhex(seed_hex)
    if len(seed32) != 32:
        raise SystemExit("pq seed file must contain exactly 32 bytes hex")

    info = rpc_post(args.rpc, "/v1/chain/get_info", {})
    chain_id = str(info["chain_id"]).lower()
    if chain_id != CHAIN_CANONICAL:
        raise SystemExit(f"refusing to sign: chain_id {chain_id[:16]}… is not the canonical testnet")

    data_bytes = cleos_pack_action_data(args.rpc, args.contract, args.action, args.data_json)
    packed = build_trx_binary(info, [pack_action(args.contract, args.action, args.account, args.permission, data_bytes)],
                              expire_sec=args.expire_sec)
    digest = tx_digest(chain_id, packed)

    k1_priv = decode_wif_k1(wif)
    k1_sig = sign_k1_digest(k1_priv, digest)
    lib = load_core_lib()
    sk4032, pk1952 = mldsa65_keypair_from_seed(lib, seed32)
    pq_sig = sign_mldsa65_tx(lib, sk4032, pk1952, digest)

    print(f"digest {digest.hex()[:24]}… signed for {args.account}@{args.permission}")
    print(f"  classical signer pub: {k1_pubkey_string(k1_priv)[:28]}…")
    print("  signatures: SIG_K1_… + SIG_MLDSA65_… (chain matches each to its authority key)")

    if args.dry_run:
        print("dry-run: not broadcasting")
        return

    body = {
        "signatures": [k1_sig, pq_sig],
        "compression": "none",
        "packed_context_free_data": "",
        "packed_trx": packed.hex(),
    }
    res = rpc_post(args.rpc, "/v1/chain/push_transaction", body, timeout=25.0)
    txid = res.get("transaction_id", "?") if isinstance(res, dict) else "?"
    print(f"PUSHED — txid: {txid}")

if __name__ == "__main__":
    main()
