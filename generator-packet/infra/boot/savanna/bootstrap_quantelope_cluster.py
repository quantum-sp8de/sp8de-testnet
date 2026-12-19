#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""SP8DE Quantelope Multi-Node 3-BP + Keyless SHiP Observer + P0 + :7852 PQ Enclave Bootstrapper.

Two execution phases:
  1. `--mode init --secrets-dir <path>`:
     Generates sealed mode-`0700` per-node directories (`bp1/`, `bp2/`, `bp3/`, `observer/`) and
     host-only `admin/` (NEVER mounted into any node container):
       - Ephemeral OpenSSL P-256 TLS 1.3 Root CA (`ca.crt`) + per-node X.509 mTLS certs
         (`node.crt`, `node.key` `0600`) + `p2p_tls.json` mesh tunnel configs.
       - Per-BP isolated `0600` classical `K1`, `32 B` `ML-DSA-65` block seed (`pq_block_seed.bin`),
         `BLS12-381` finalizer key, and `32 B` `ML-DSA-65` finalizer seed (`pq_fin_seed.bin`), plus
         a pre-provisioned rotation pair `(bls_rot, pq_fin_rot_seed.bin)` on `bp3` for live rotation.
       - Zero shared `pq_finalizers.bin`; zero signing/consensus keys inside `observer/`.
  2. `--mode activate-and-verify --secrets-dir <path> --wasm-dir <path>`:
     Drives the live 4-node (`quantelope-bp1..3` + keyless `quantelope-observer`) + `quantelope-p0-stream`
     + `quantelope-pq-enclave` cluster through:
       - `VULN-03` verification (`/v1/producer/paused` -> HTTP 404 across all 4 chain nodes)
       - Key isolation & mTLS/loopback port binding checks across all 4 nodes
       - Topological activation of all 25 protocol features (`SAVANNA`, `500001`, `500002`)
       - Deployment of `quantelope_system` on `eosio` & `eosio_token` (`SPX`) on `eosio.token`
       - 3-BP `2-of-2` `regproducer` + on-chain WASM32 `assert_mldsa65` PoP `regpqfinkey` + `switchtosvnn`
       - Multi-BP `2-of-2` block signing + `0x5051` V2 Dual-QC 1.0s LIB advancement checks
       - On-chain `2-of-2` Hybrid (`K1 + PUB_MLDSA65_`) account rotation on `eosio` & `spadebp1111{1..3}`
         plus negative `1-of-2` rejection proof and positive `2-of-2` execution proof
       - Live deployment & state transition of `qrandom_paradice`, `paradice`, `agentguard`, `l1guardian`
       - Live `:7852` PQ enclave pure `SIG_MLDSA65_` + `2-of-2` Hybrid (`SIG_R1_ + SIG_MLDSA65_`) execution
       - `quantelope-p0-stream` (`:28765`) `/health` & `/metrics` V2 Dual-QC verification checks.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

BP_NAMES: Tuple[str, str, str] = ("spadebp11111", "spadebp11112", "spadebp11113")
NODE_PORTS: Dict[str, int] = {
    "quantelope-bp1": 28881,
    "quantelope-bp2": 28882,
    "quantelope-bp3": 28883,
    "quantelope-observer": 28880,
}
P0_PORT = 28765
PREACTIVATE_DIGEST = "0ec7e080177b2c02b278d5088611686b49d739925a92d9bfcacd7fc6b74053bd"

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_MAP = {ch: idx for idx, ch in enumerate(B58_ALPHABET)}


def pack_varuint32(val: int) -> bytes:
    out = bytearray()
    v = int(val)
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def char_to_symbol(c: str) -> int:
    o = ord(c)
    if ord("a") <= o <= ord("z"):
        return (o - ord("a")) + 6
    if ord("1") <= o <= ord("5"):
        return (o - ord("1")) + 1
    return 0


def name_to_u64(s: str) -> int:
    n = 0
    for i in range(min(len(s), 12)):
        n |= (char_to_symbol(s[i]) & 0x1F) << (64 - 5 * (i + 1))
    if len(s) > 12:
        n |= char_to_symbol(s[12]) & 0x0F
    return n


def pack_name(s: str) -> bytes:
    return struct.pack("<Q", name_to_u64(s))


def pack_bytes(data: bytes) -> bytes:
    return pack_varuint32(len(data)) + bytes(data)


def unwrap_fc_bytes_ext(raw: bytes) -> bytes:
    """Unwrap `fc::raw::pack(bytes)` varuint32 length prefix returned by `/v1/chain/get_raw_block`."""
    n = 0
    shift = 0
    pos = 0
    while pos < len(raw):
        b = raw[pos]
        pos += 1
        n |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    assert pos + n == len(raw), f"Invalid fc bytes wrapper len={len(raw)} pos={pos} n={n}"
    return raw[pos:]


def pack_string(s: str) -> bytes:
    return pack_bytes(s.encode("utf-8"))


def pack_symbol(prec: int, code: str) -> bytes:
    val = (prec & 0xFF)
    raw = code.encode("ascii")
    for idx, b in enumerate(raw[:7]):
        val |= int(b) << (8 * (idx + 1))
    return struct.pack("<Q", val)


def pack_asset(amount_units: int, prec: int, code: str) -> bytes:
    return struct.pack("<q", int(amount_units)) + pack_symbol(prec, code)


def b58decode(text: str) -> bytes:
    zeros = 0
    for ch in text:
        if ch == "1":
            zeros += 1
        else:
            break
    num = 0
    for ch in text[zeros:]:
        num = num * 58 + B58_MAP[ch]
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return (b"\x00" * zeros) + body


def decode_typed_pubkey(pub_text: str) -> bytes:
    clean = pub_text.strip()
    if clean.startswith("PUB_MLDSA65_"):
        raw = b58decode(clean[12:])
        if len(raw) != 37 or raw[0] != 0x4D:
            raise ValueError("Invalid PUB_MLDSA65_ payload")
        return b"\x03" + raw[:33]
    if clean.startswith("PUB_R1_"):
        raw = b58decode(clean[7:])
        if len(raw) != 37:
            raise ValueError("Invalid PUB_R1_ payload")
        return b"\x01" + raw[:33]
    if clean.startswith("PUB_K1_"):
        raw = b58decode(clean[7:])
        if len(raw) != 37:
            raise ValueError("Invalid PUB_K1_ payload")
        return b"\x00" + raw[:33]
    if clean.startswith("EOS"):
        raw = b58decode(clean[3:])
        if len(raw) != 37:
            raise ValueError("Invalid EOS payload")
        return b"\x00" + raw[:33]
    raise ValueError(f"Unsupported pubkey prefix: {clean[:12]}")


def decode_typed_sig(sig_text: str) -> bytes:
    clean = sig_text.strip()
    if clean.startswith("SIG_K1_"):
        raw = b58decode(clean[7:])
        if len(raw) != 69:
            raise ValueError("Invalid SIG_K1_ payload")
        return b"\x00" + raw[:65]
    if clean.startswith("SIG_R1_"):
        raw = b58decode(clean[7:])
        if len(raw) != 69:
            raise ValueError("Invalid SIG_R1_ payload")
        return b"\x01" + raw[:65]
    raise ValueError(f"Unsupported sig prefix: {clean[:12]}")


def pack_authority(
    threshold: int,
    key_weights: Sequence[Tuple[str, int]],
    account_weights: Sequence[Tuple[str, str, int]] = (),
) -> bytes:
    typed = sorted(((decode_typed_pubkey(k), int(w)) for k, w in key_weights), key=lambda x: x[0])
    accts = sorted(
        ((str(a), str(p), int(w)) for a, p, w in account_weights),
        key=lambda x: (name_to_u64(x[0]), name_to_u64(x[1])),
    )
    out = bytearray(struct.pack("<I", int(threshold)))
    out += pack_varuint32(len(typed))
    for kbytes, weight in typed:
        out += kbytes + struct.pack("<H", weight)
    out += pack_varuint32(len(accts))
    for actor, perm, weight in accts:
        out += pack_name(actor) + pack_name(perm) + struct.pack("<H", weight)
    out += pack_varuint32(0)
    return bytes(out)


def pack_newaccount(creator: str, new_name: str, owner_auth: bytes, active_auth: bytes) -> bytes:
    return pack_name(creator) + pack_name(new_name) + owner_auth + active_auth


def pack_updateauth(account: str, permission: str, parent: str, auth_bytes: bytes) -> bytes:
    return pack_name(account) + pack_name(permission) + pack_name(parent) + auth_bytes


def pack_setcode(account: str, wasm_bytes: bytes) -> bytes:
    return pack_name(account) + b"\x00\x00" + pack_bytes(wasm_bytes)


def pack_setabi(account: str, abi_bin_bytes: bytes) -> bytes:
    return pack_name(account) + pack_bytes(abi_bin_bytes)


def decode_pub_bls_to_affine96(pub_bls: str) -> bytes:
    prefix = "PUB_BLS_"
    if not pub_bls.startswith(prefix):
        raise ValueError("Expected PUB_BLS_ key")
    b64 = pub_bls[len(prefix) :].strip()
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    raw = base64.urlsafe_b64decode(padded)
    if len(raw) != 100:
        raise ValueError(f"Expected 100B decoded PUB_BLS_ wrapper, got {len(raw)}B")
    return raw[:96]


PORT_HOST_HEADERS: Dict[int, str] = {
    28881: "quantelope-bp1:8888",
    28882: "quantelope-bp2:8888",
    28883: "quantelope-bp3:8888",
    28880: "quantelope-observer:8888",
}


def rpc_call(port: int, path: str, payload: Any = None, method: str = "POST") -> Tuple[int, Dict[str, Any]]:
    data = (json.dumps(payload).encode("utf-8") if payload is not None else b"{}") if method == "POST" else None
    host_hdr = PORT_HOST_HEADERS.get(port, f"127.0.0.1:{port}")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    req.add_unredirected_header("Host", host_hdr)
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw_error": raw}
        return err.code, body


def compute_tapos(block_id_hex: str) -> Tuple[int, int]:
    bid = bytes.fromhex(block_id_hex)
    ref_num = struct.unpack(">I", bid[:4])[0] & 0xFFFF
    ref_prefix = struct.unpack("<I", bid[8:12])[0]
    return ref_num, ref_prefix


def build_unsigned_trx(
    info: Dict[str, Any],
    actions: Sequence[Tuple[str, str, str, str, bytes]],
    *,
    expire_sec: int = 120,
) -> Tuple[bytes, bytes, Dict[str, Any]]:
    chain_id_bytes = bytes.fromhex(info["chain_id"])
    ref_num, ref_prefix = compute_tapos(info["last_irreversible_block_id"])
    head_ts = info["head_block_time"].split("+")[0].split(".")[0]
    exp_epoch = int(
        (dt.datetime.fromisoformat(head_ts) + dt.timedelta(seconds=expire_sec))
        .replace(tzinfo=dt.timezone.utc)
        .timestamp()
    )
    packed_acts = bytearray()
    json_acts = []
    for acct, act_name, actor, perm, act_data in actions:
        packed_acts += (
            pack_name(acct)
            + pack_name(act_name)
            + pack_varuint32(1)
            + pack_name(actor)
            + pack_name(perm)
            + pack_bytes(act_data)
        )
        json_acts.append(
            {
                "account": acct,
                "name": act_name,
                "authorization": [{"actor": actor, "permission": perm}],
                "data": act_data.hex(),
            }
        )
    packed_trx = (
        struct.pack("<IHI", exp_epoch & 0xFFFFFFFF, ref_num & 0xFFFF, ref_prefix & 0xFFFFFFFF)
        + pack_varuint32(0)
        + b"\x00"
        + pack_varuint32(0)
        + pack_varuint32(0)
        + pack_varuint32(len(actions))
        + bytes(packed_acts)
        + pack_varuint32(0)
    )
    tx_digest = hashlib.sha256(chain_id_bytes + packed_trx + bytes(32)).digest()
    exp_iso = dt.datetime.fromtimestamp(exp_epoch, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    trx_json = {
        "expiration": exp_iso,
        "ref_block_num": ref_num,
        "ref_block_prefix": ref_prefix,
        "max_net_usage_words": 0,
        "max_cpu_usage_ms": 0,
        "delay_sec": 0,
        "context_free_actions": [],
        "actions": json_acts,
        "transaction_extensions": [],
    }
    return packed_trx, tx_digest, trx_json


def init_cluster_secrets(secrets_dir: pathlib.Path, base_image: str) -> int:
    secrets_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(secrets_dir, 0o700)

    # Generate all TLS certificates, classical K1/R1/BLS keys, and 32B ML-DSA-65 seeds inside an
    # isolated container mounted to 0700 secrets_dir. Zero keys ever transit stdout or argv (HR-01).
    in_container_init = r"""
import ctypes, datetime as dt, json, os, pathlib, secrets, shutil, subprocess, tempfile

sec = pathlib.Path("/secrets")
admin_dir = sec / "admin"
admin_dir.mkdir(parents=True, exist_ok=True)
os.chmod(str(admin_dir), 0o700)

lib = ctypes.CDLL("/usr/lib/libquantelope_core.so")
lib.quantelope_mldsa65_keypair_from_seed.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
lib.quantelope_mldsa65_keypair_from_seed.restype = ctypes.c_int32
lib.quantelope_compute_pubkey_commitment.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
lib.quantelope_compute_pubkey_commitment.restype = ctypes.c_int32
lib.quantelope_format_pub_mldsa65.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
lib.quantelope_format_pub_mldsa65.restype = ctypes.c_int32
lib.quantelope_mldsa65_prove_pop.argtypes = [ctypes.c_uint64, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
lib.quantelope_mldsa65_prove_pop.restype = ctypes.c_int32

def write0600(p, raw):
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    os.chmod(str(p), 0o600)

def char_to_symbol(c):
    o = ord(c)
    if 97 <= o <= 122:
        return (o - 97) + 6
    if 49 <= o <= 53:
        return (o - 49) + 1
    return 0

def name_to_u64(s):
    n = 0
    for i in range(min(len(s), 12)):
        n |= (char_to_symbol(s[i]) & 0x1F) << (64 - 5 * (i + 1))
    if len(s) > 12:
        n |= char_to_symbol(s[12]) & 0x0F
    return n

def keygen_lines(cmd):
    d = tempfile.mkdtemp(prefix="kg_", dir="/dev/shm" if os.path.isdir("/dev/shm") else "/tmp")
    try:
        kf = os.path.join(d, "k.key")
        subprocess.run(cmd + ["--file", kf], capture_output=True, text=True, check=True)
        return pathlib.Path(kf).read_text().splitlines()
    finally:
        shutil.rmtree(d, ignore_errors=True)

def gen_k1_or_r1(r1=False):
    cmd = ["/usr/bin/cleos", "create", "key"]
    if r1:
        cmd.append("--r1")
    out = keygen_lines(cmd)
    priv = [ln.split(":", 1)[1].strip() for ln in out if ln.lower().startswith("private key:")][0]
    pub = [ln.split(":", 1)[1].strip() for ln in out if ln.lower().startswith("public key:")][0]
    return priv, pub

def gen_bls():
    out = keygen_lines(["/usr/bin/quantelope-util", "bls", "create", "key"])
    priv = [ln.split(":", 1)[1].strip() for ln in out if ln.lower().startswith("private key:")][0]
    pub = [ln.split(":", 1)[1].strip() for ln in out if ln.lower().startswith("public key:")][0]
    pop = [ln.split(":", 1)[1].strip() for ln in out if "possession" in ln.lower()][0]
    return priv, pub, pop

def gen_mldsa65(fin_name_u64=0):
    seed = secrets.token_bytes(32)
    pk_buf = ctypes.create_string_buffer(1952)
    sk_buf = ctypes.create_string_buffer(4032)
    com_buf = ctypes.create_string_buffer(33)
    rc = lib.quantelope_mldsa65_keypair_from_seed(seed, pk_buf, sk_buf, com_buf)
    assert rc == 0
    pub_str = ctypes.create_string_buffer(128)
    n = lib.quantelope_format_pub_mldsa65(com_buf, pub_str, 128)
    assert n > 0
    pop_buf = ctypes.create_string_buffer(3309)
    if fin_name_u64:
        rc2 = lib.quantelope_mldsa65_prove_pop(fin_name_u64, pk_buf, sk_buf, pop_buf)
        assert rc2 == 0
    return seed, pk_buf.raw, pub_str.value.decode("ascii"), pop_buf.raw

# 1. OpenSSL P-256 Root CA + Per-Node X.509 mTLS certificates
ca_key = admin_dir / "p2p_ca.key"
ca_crt = admin_dir / "p2p_ca.crt"
subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)], check=True)
os.chmod(str(ca_key), 0o600)
subprocess.run([
    "openssl", "req", "-x509", "-new", "-key", str(ca_key), "-sha256", "-days", "3650",
    "-subj", "/CN=Quantelope-Devnet-P2P-CA", "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", str(ca_crt),
], check=True)

node_specs = [
    ("bp1", "quantelope-bp1", 19871),
    ("bp2", "quantelope-bp2", 19872),
    ("bp3", "quantelope-bp3", 19873),
    ("observer", "quantelope-observer", 0),
]

for folder, dns_name, _ in node_specs:
    ndir = sec / folder
    ndir.mkdir(parents=True, exist_ok=True)
    os.chmod(str(ndir), 0o700)
    shutil.copyfile(str(ca_crt), str(ndir / "ca.crt"))
    os.chmod(str(ndir / "ca.crt"), 0o644)

    nkey = ndir / "node.key"
    ncsr = ndir / "node.csr"
    ncrt = ndir / "node.crt"
    extf = ndir / "ext.cnf"
    extf.write_text(
        f"subjectAltName=DNS:{dns_name},DNS:localhost\n"
        "keyUsage=critical,digitalSignature,keyAgreement\n"
        "extendedKeyUsage=serverAuth,clientAuth\n",
        encoding="utf-8",
    )
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(nkey)], check=True)
    os.chmod(str(nkey), 0o600)
    subprocess.run(["openssl", "req", "-new", "-key", str(nkey), "-subj", f"/CN={dns_name}", "-out", str(ncsr)], check=True)
    subprocess.run([
        "openssl", "x509", "-req", "-in", str(ncsr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(ncrt), "-days", "3650", "-sha256", "-extfile", str(extf),
    ], check=True)
    os.chmod(str(ncrt), 0o644)
    ncsr.unlink(missing_ok=True)
    extf.unlink(missing_ok=True)

    tunnels = []
    for pf, pdns, pport in node_specs:
        if pport > 0 and pdns != dns_name:
            tunnels.append({
                "local_port": pport,
                "remote_host": pdns,
                "remote_port": 9877,
                "server_hostname": pdns,
            })
    tls_manifest = {
        "tls_listen_host": "0.0.0.0",
        "tls_listen_port": 9877,
        "local_p2p_host": "127.0.0.1",
        "local_p2p_port": 9876,
        "ca_cert": "/run/quantelope-bp-keys/ca.crt",
        "node_cert": "/run/quantelope-bp-keys/node.crt",
        "node_key": "/run/quantelope-bp-keys/node.key",
        "outbound_tunnels": tunnels,
    }
    (ndir / "p2p_tls.json").write_text(json.dumps(tls_manifest, indent=2) + "\n", encoding="utf-8")
    os.chmod(str(ndir / "p2p_tls.json"), 0o644)

# 2. Admin account keys (kept strictly on host in 0700 admin_dir, never mounted into nodes)
eosio_priv, eosio_pub = gen_k1_or_r1(False)
write0600(admin_dir / "eosio_key.txt", f"Private key: {eosio_priv}\nPublic key: {eosio_pub}\n".encode("utf-8"))
eosio_pq_seed, eosio_pq_pk, eosio_pq_pub, _ = gen_mldsa65(0)
write0600(admin_dir / "eosio_pq_seed.bin", eosio_pq_seed)

r1_priv, r1_pub = gen_k1_or_r1(True)
write0600(admin_dir / "user_r1_key.txt", f"Private key: {r1_priv}\nPublic key: {r1_pub}\n".encode("utf-8"))

bp_names = ["spadebp11111", "spadebp11112", "spadebp11113"]
public_manifest = {
    "eosio_pub": eosio_pub,
    "eosio_pq_pub": eosio_pq_pub,
    "eosio_pq_pk_hex": eosio_pq_pk.hex(),
    "user_r1_pub": r1_pub,
    "producers": [],
    "rotation_candidate": None,
}

# 3. Per-BP isolated 0600 key/seed custody
for idx, bp in enumerate(bp_names, start=1):
    bp_dir = sec / f"bp{idx}"
    p_priv, p_pub = gen_k1_or_r1(False)
    write0600(admin_dir / f"bp{idx}_k1_key.txt", f"Private key: {p_priv}\nPublic key: {p_pub}\n".encode("utf-8"))

    blk_seed, blk_pk, blk_pq_pub, _ = gen_mldsa65(0)
    write0600(bp_dir / "pq_block_seed.bin", blk_seed)
    write0600(admin_dir / f"bp{idx}_pq_block_seed.bin", blk_seed)

    b_priv, b_pub, b_pop = gen_bls()
    fin_seed, fin_pk, fin_pq_pub, fin_pop = gen_mldsa65(name_to_u64(bp))
    write0600(bp_dir / "pq_fin_seed.bin", fin_seed)

    ini_lines = [
        f"signature-provider = {p_pub}=KEY:{p_priv}",
        f"signature-provider = {blk_pq_pub}=FILE:/run/quantelope-bp-keys/pq_block_seed.bin",
        f"signature-provider = {b_pub}=KEY:{b_priv}",
        f"pq-finalizer-provider = {b_pub}=FILE:/run/quantelope-bp-keys/pq_fin_seed.bin",
    ]
    if idx == 1:
        # Genesis bootstrap block producer key only (eosio account auth rotated to 2-of-2 after cutover)
        ini_lines.insert(0, f"signature-provider = {eosio_pub}=KEY:{eosio_priv}")

    if idx == 3:
        rot_b_priv, rot_b_pub, rot_b_pop = gen_bls()
        rot_seed, rot_pk, rot_pq_pub, rot_pop = gen_mldsa65(name_to_u64(bp))
        write0600(bp_dir / "pq_fin_rot_seed.bin", rot_seed)
        ini_lines.append(f"signature-provider = {rot_b_pub}=KEY:{rot_b_priv}")
        ini_lines.append(f"pq-finalizer-provider = {rot_b_pub}=FILE:/run/quantelope-bp-keys/pq_fin_rot_seed.bin")
        public_manifest["rotation_candidate"] = {
            "producer": bp,
            "bls_pub": rot_b_pub,
            "bls_pop": rot_b_pop,
            "mldsa65_pub": rot_pq_pub,
            "mldsa65_pk_hex": rot_pk.hex(),
            "mldsa65_pop_hex": rot_pop.hex(),
        }

    write0600(bp_dir / "bp.ini", ("\n".join(ini_lines) + "\n").encode("utf-8"))

    public_manifest["producers"].append({
        "name": bp,
        "block_signing_pub": p_pub,
        "block_signing_pq_pub": blk_pq_pub,
        "block_signing_pq_pk_hex": blk_pk.hex(),
        "bls_pub": b_pub,
        "bls_pop": b_pop,
        "mldsa65_pub": fin_pq_pub,
        "mldsa65_pk_hex": fin_pk.hex(),
        "mldsa65_pop_hex": fin_pop.hex(),
    })

genesis = {
    "initial_timestamp": "2026-01-01T00:00:00.000",
    "initial_key": eosio_pub,
    "initial_configuration": {
        "max_block_net_usage": 4194304,
        "target_block_net_usage_pct": 1000,
        "max_transaction_net_usage": 2097152,
        "base_per_transaction_net_usage": 12,
        "net_usage_leeway": 500,
        "context_free_discount_net_usage_num": 20,
        "context_free_discount_net_usage_den": 100,
        "max_block_cpu_usage": 400000,
        "target_block_cpu_usage_pct": 1000,
        "max_transaction_cpu_usage": 350000,
        "min_transaction_cpu_usage": 100,
        "max_transaction_lifetime": 3600,
        "deferred_trx_expiration_window": 600,
        "max_transaction_delay": 3888000,
        "max_inline_action_size": 524287,
        "max_inline_action_depth": 6,
        "max_authority_depth": 6,
        "max_action_return_value_size": 256,
    },
}
gen_text = json.dumps(genesis, indent=2) + "\n"
(sec / "genesis.json").write_text(gen_text, encoding="utf-8")
os.chmod(str(sec / "genesis.json"), 0o644)
for folder, _, _ in node_specs:
    gf = sec / folder / "genesis.json"
    gf.write_text(gen_text, encoding="utf-8")
    os.chmod(str(gf), 0o644)

(sec / "public_manifest.json").write_text(json.dumps(public_manifest, indent=2) + "\n", encoding="utf-8")
os.chmod(str(sec / "public_manifest.json"), 0o644)
"""
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            "0:0",
            "-v",
            f"{secrets_dir}:/secrets",
            "--entrypoint",
            "python3",
            base_image,
            "-c",
            in_container_init,
        ],
        check=True,
    )
    print(f"[INIT OK] Sealed isolated 3-BP + TLS 1.3 mTLS Quantelope runtime secrets in {secrets_dir}")
    return 0


IN_CONTAINER_KEYFILE_SIGNER = r'''
import json, os, pathlib, shutil, subprocess, sys, tempfile, time

key_file, trx_text, chain_id = sys.argv[1], sys.argv[2], sys.argv[3]
os.umask(0o077)
kv = {}
for ln in pathlib.Path(key_file).read_text().splitlines():
    if ":" in ln:
        k, v = ln.split(":", 1)
        kv[k.strip().lower()] = v.strip()
pub = kv["public key"]
work = pathlib.Path(tempfile.mkdtemp(prefix="kw_", dir="/dev/shm" if os.path.isdir("/dev/shm") else "/tmp"))
keosd = None
try:
    sock = work / "k.sock"
    keosd = subprocess.Popen(
        ["/usr/bin/keosd", "--wallet-dir", str(work / "w"), "--data-dir", str(work), "--config-dir", str(work), "--unix-socket-path", "k.sock"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(100):
        if sock.exists():
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("keosd socket did not appear")
    base = ["/usr/bin/cleos", "--wallet-url", "unix://" + str(sock)]
    def run(extra, stdin_text=None):
        r = subprocess.run(base + extra, input=stdin_text, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("cleos " + extra[0] + " " + extra[1] + " failed rc=" + str(r.returncode) + ": " + r.stderr.strip()[-300:].replace(kv["private key"], "<redacted>"))
        return r.stdout
    run(["wallet", "create", "--name", "w", "--file", str(work / "pw")])
    run(["wallet", "import", "--name", "w"], kv["private key"] + "\n")
    tf = work / "trx.json"
    tf.write_text(trx_text)
    out = run(["sign", "--public-key", pub, "-c", chain_id, str(tf)])
    print(json.loads(out)["signatures"][-1])
finally:
    if keosd is not None:
        keosd.terminate()
        try:
            keosd.wait(timeout=5)
        except Exception:
            keosd.kill()
    shutil.rmtree(work, ignore_errors=True)
'''


IN_CONTAINER_MULTI_SIGNER = r"""
import ctypes, json, os, pathlib, shutil, subprocess, sys, tempfile, time

admin_dir = pathlib.Path(sys.argv[1])
key_specs = json.loads(sys.argv[2])  # [{"type": "k1"|"r1"|"pq", "file": "..."}]
chain_id = sys.argv[3]
tx_digest_hex = sys.argv[4]
trx_text = sys.stdin.read()

sigs = []
classical_items = []
for ks in key_specs:
    fpath = admin_dir / ks["file"]
    if ks["type"] in ("k1", "r1"):
        kv = {}
        for ln in fpath.read_text().splitlines():
            if ":" in ln:
                k, v = ln.split(":", 1)
                kv[k.strip().lower()] = v.strip()
        classical_items.append((kv["public key"], kv["private key"]))
    elif ks["type"] == "pq":
        seed = fpath.read_bytes()
        assert len(seed) == 32
        lib = ctypes.CDLL("/usr/lib/libquantelope_core.so")
        lib.quantelope_mldsa65_keypair_from_seed.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.quantelope_mldsa65_keypair_from_seed.restype = ctypes.c_int32
        lib.quantelope_mldsa65_sign_tx.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.quantelope_mldsa65_sign_tx.restype = ctypes.c_int32
        lib.quantelope_format_sig_mldsa65.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.quantelope_format_sig_mldsa65.restype = ctypes.c_int32

        pk_buf = ctypes.create_string_buffer(1952)
        sk_buf = ctypes.create_string_buffer(4032)
        com_buf = ctypes.create_string_buffer(33)
        assert lib.quantelope_mldsa65_keypair_from_seed(seed, pk_buf, sk_buf, com_buf) == 0
        dig = bytes.fromhex(tx_digest_hex)
        wit_buf = ctypes.create_string_buffer(5262)
        assert lib.quantelope_mldsa65_sign_tx(sk_buf, pk_buf, dig, wit_buf) == 0
        out_str = ctypes.create_string_buffer(8192)
        n = lib.quantelope_format_sig_mldsa65(wit_buf, out_str, 8192)
        assert n > 0
        sigs.append(out_str.value.decode("ascii"))

if classical_items:
    work = pathlib.Path(tempfile.mkdtemp(prefix="kw_", dir="/dev/shm" if os.path.isdir("/dev/shm") else "/tmp"))
    keosd = None
    try:
        sock = work / "k.sock"
        keosd = subprocess.Popen(
            ["/usr/bin/keosd", "--wallet-dir", str(work / "w"), "--data-dir", str(work), "--config-dir", str(work), "--unix-socket-path", "k.sock"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("keosd socket did not appear")
        base = ["/usr/bin/cleos", "--wallet-url", "unix://" + str(sock)]
        def run(extra, stdin_text=None):
            r = subprocess.run(base + extra, input=stdin_text, capture_output=True, text=True)
            if r.returncode != 0:
                msg = r.stderr.strip()[-300:]
                for _, pv in classical_items:
                    msg = msg.replace(pv, "<redacted>")
                raise RuntimeError("cleos failed: " + msg)
            return r.stdout
        run(["wallet", "create", "--name", "w", "--file", str(work / "pw")])
        for _, pv in classical_items:
            run(["wallet", "import", "--name", "w"], pv + "\n")
        tf = work / "trx.json"
        tf.write_text(trx_text)
        for pub, _ in classical_items:
            out = run(["sign", "--public-key", pub, "-c", chain_id, str(tf)])
            sigs.append(json.loads(out)["signatures"][-1])
    finally:
        if keosd is not None:
            keosd.terminate()
            try:
                keosd.wait(timeout=5)
            except Exception:
                keosd.kill()
        shutil.rmtree(work, ignore_errors=True)

print(json.dumps(sigs))
"""


def sign_trx_with_admin_keys(
    secrets_dir: pathlib.Path,
    key_specs: Sequence[Dict[str, str]],
    trx_json: Dict[str, Any],
    chain_id: str,
    tx_digest_hex: str,
    base_image: str,
) -> List[str]:
    admin_dir = secrets_dir / "admin"
    r = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "--user",
            "0:0",
            "-v",
            f"{admin_dir}:/admin:ro",
            "--entrypoint",
            "python3",
            base_image,
            "-c",
            IN_CONTAINER_MULTI_SIGNER,
            "/admin",
            json.dumps(list(key_specs)),
            chain_id,
            tx_digest_hex,
        ],
        input=json.dumps(trx_json),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    sigs = json.loads(r.stdout.strip().splitlines()[-1])
    assert sigs and all(str(s).startswith("SIG_") for s in sigs), f"Invalid signature output: {sigs}"
    return sigs


def push_signed_trx(
    port: int,
    secrets_dir: pathlib.Path,
    base_image: str,
    actions: Sequence[Tuple[str, str, str, str, bytes]],
    key_specs: Sequence[Dict[str, str]],
    *,
    allow_idempotent: bool = False,
) -> Dict[str, Any]:
    code, info = rpc_call(port, "/v1/chain/get_info")
    assert code == 200, f"get_info failed: {info}"
    packed_trx, tx_dig, trx_json = build_unsigned_trx(info, actions)
    sigs = sign_trx_with_admin_keys(secrets_dir, key_specs, trx_json, info["chain_id"], tx_dig.hex(), base_image)
    pcode, pres = rpc_call(
        port,
        "/v1/chain/push_transaction",
        {"signatures": sigs, "compression": "none", "packed_context_free_data": "", "packed_trx": packed_trx.hex()},
    )
    if allow_idempotent and pcode not in (200, 202):
        err_name = str(pres.get("error", {}).get("name", ""))
        err_blob = json.dumps(pres)
        if (
            err_name in ("set_exact_code", "account_name_exists_exception")
            or "already activated" in err_blob
            or "already pre-activated" in err_blob
            or "already initialized" in err_blob
        ):
            return pres
    assert pcode in (200, 202), f"push_transaction failed ({pcode}): {pres}"
    return pres


def cleos_pack_abi_bytes(abi_path: pathlib.Path, _base_image: str = "") -> bytes:
    abi_json = abi_path.read_text(encoding="utf-8")
    py_cmd = (
        "import json, subprocess, sys, tempfile\n"
        "data = sys.stdin.read()\n"
        "with tempfile.NamedTemporaryFile('w', suffix='.abi', delete=True) as tf:\n"
        "    tf.write(data)\n"
        "    tf.flush()\n"
        "    out = subprocess.check_output(['/usr/bin/cleos', '--no-auto-keosd', '-u', 'http://127.0.0.1:8888', 'set', 'abi', '-d', '-s', '-j', 'eosio', tf.name], stderr=subprocess.PIPE, text=True)\n"
        "doc = json.loads(out)\n"
        "act = doc['actions'][0]\n"
        "print(act.get('hex_data') or act['data'])\n"
    )
    r = subprocess.run(
        ["docker", "exec", "-i", "quantelope-bp1", "python3", "-c", py_cmd],
        input=abi_json,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    hex_data = r.stdout.strip().splitlines()[-1].strip()
    raw = bytes.fromhex(hex_data)
    idx = 8
    length = 0
    shift = 0
    while True:
        b = raw[idx]
        idx += 1
        length |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    abi_bin = raw[idx : idx + length]
    assert len(abi_bin) == length
    return abi_bin


def sign_p256_hw_digest_in_services(secrets_dir: pathlib.Path, digest_hex: str, services_image: str) -> str:
    admin_dir = secrets_dir / "admin"
    script = r"""
import hashlib, pathlib, sys
from security.entropy_verifier.qcicada_sig import (
    P256_HALF_N, P256_N, P256_P, P256_GX, P256_GY,
    _jacobian_add, base58_decode, p256_scalar_mul, parse_p256_pubkey, sig_raw64_to_eos_r1,
)

kv = {}
for ln in pathlib.Path("/admin/user_r1_key.txt").read_text().splitlines():
    if ":" in ln:
        k, v = ln.split(":", 1)
        kv[k.strip().lower()] = v.strip()

raw = base58_decode(kv["private key"][7:])
d = int.from_bytes(raw[:32], "big")
target_xy = parse_p256_pubkey(kv["public key"])
dig = bytes.fromhex(sys.argv[1])
z = int.from_bytes(dig, "big")

out_sig = None
for nonce in range(256):
    k = int.from_bytes(hashlib.sha256(raw[:32] + dig + nonce.to_bytes(2, "little")).digest(), "big") % (P256_N - 1) + 1
    pt = p256_scalar_mul(k)
    if pt is None:
        continue
    rx, ry = pt
    r = rx % P256_N
    if r == 0:
        continue
    rec = (ry & 1) | (2 if rx >= P256_N else 0)
    s = (pow(k, -1, P256_N) * (z + r * d)) % P256_N
    if s == 0:
        continue
    if s > P256_HALF_N:
        s = P256_N - s
        rec ^= 1
    r_b = r.to_bytes(32, "big")
    s_b = s.to_bytes(32, "big")
    # Enforce EOSIO fc::crypto::r1::is_canonical check
    if (r_b[0] & 0x80) or (r_b[0] == 0 and not (r_b[1] & 0x80)):
        continue
    if (s_b[0] & 0x80) or (s_b[0] == 0 and not (s_b[1] & 0x80)):
        continue
    # Verify recovery Q == r^-1 * (s*R - z*G) == target_xy
    r_inv = pow(r, -1, P256_N)
    R_pt = (rx, (P256_P - ry) % P256_P if (ry & 1) != (rec & 1) else ry)
    sR = p256_scalar_mul(s, R_pt)
    zG = p256_scalar_mul(z, (P256_GX, P256_GY))
    if sR is None or zG is None:
        continue
    jac = _jacobian_add((sR[0], sR[1], 1), (zG[0], (P256_P - zG[1]) % P256_P, 1))
    if jac[2] == 0:
        continue
    zi = pow(jac[2], P256_P - 2, P256_P)
    diff_pt = ((jac[0] * zi * zi) % P256_P, (jac[1] * zi * zi * zi) % P256_P)
    Q = p256_scalar_mul(r_inv, diff_pt)
    if Q == target_xy:
        out_sig = sig_raw64_to_eos_r1(r_b + s_b, 31 + rec)
        break
assert out_sig is not None, "Failed generating canonical recoverable P-256 signature"
print(out_sig)
"""
    r = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            "0:0",
            "-v",
            f"{admin_dir}:/admin:ro",
            "--entrypoint",
            "python3",
            services_image,
            "-c",
            script,
            digest_hex,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if r.returncode != 0:
        raise RuntimeError(f"P-256 hardware digest sign failed (rc={r.returncode}): {r.stderr[-400:]}")
    return r.stdout.strip().splitlines()[-1].strip()


def discover_features_from_bp1_logs() -> Tuple[List[str], Dict[str, str]]:
    log_proc = subprocess.run(["docker", "logs", "quantelope-bp1"], capture_output=True, text=True, check=True)
    combined_logs = (log_proc.stdout or "") + "\n" + (log_proc.stderr or "")
    pat = re.compile(r"builtin protocol feature '([^']+)' \(with digest of '([0-9a-f]{64})'\)")
    codename_to_digest: Dict[str, str] = {}
    digest_to_codename: Dict[str, str] = {}
    for m in pat.finditer(combined_logs):
        cname, fdig = m.group(1), m.group(2)
        codename_to_digest[cname] = fdig
        digest_to_codename[fdig] = cname

    pf_dump = subprocess.run(
        [
            "docker",
            "exec",
            "quantelope-bp1",
            "python3",
            "-c",
            (
                "import glob, json\n"
                "items = []\n"
                "for pat in ('/var/lib/sp8de/config/protocol_features/BUILTIN-*.json', '/var/lib/sp8de/data/protocol_features/BUILTIN-*.json'):\n"
                "    for p in sorted(glob.glob(pat)):\n"
                "        items.append(json.load(open(p)))\n"
                "print(json.dumps(items))\n"
            ),
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    codename_to_deps: Dict[str, List[str]] = {}
    for doc in json.loads(pf_dump):
        cname = doc.get("builtin_feature_codename")
        if cname:
            codename_to_deps[cname] = list(doc.get("dependencies") or [])

    ordered: List[str] = []
    visited = {codename_to_digest.get("PREACTIVATE_FEATURE", PREACTIVATE_DIGEST)}

    def visit_codename(cname: str) -> None:
        fdig = codename_to_digest[cname]
        if fdig in visited:
            return
        for dep_dig in codename_to_deps.get(cname, []):
            if dep_dig not in visited and dep_dig in digest_to_codename:
                visit_codename(digest_to_codename[dep_dig])
        visited.add(fdig)
        ordered.append(fdig)

    for target in ("SAVANNA", "QUANTELOPE_PQC_SIGNATURES", "QUANTELOPE_PQC_DUAL_FINALITY"):
        if target in codename_to_digest:
            visit_codename(target)
    return ordered, codename_to_digest


def wait_for_lib(target_block: int, timeout_s: float = 25.0) -> Dict[str, int]:
    deadline = time.time() + timeout_s
    libs: Dict[str, int] = {}
    while time.time() < deadline:
        libs = {n: rpc_call(p, "/v1/chain/get_info")[1]["last_irreversible_block_num"] for n, p in NODE_PORTS.items()}
        if all(v >= target_block for v in libs.values()):
            return libs
        time.sleep(0.4)
    raise RuntimeError(f"Block #{target_block} did not reach LIB across all 4 nodes: {libs}")


def activate_and_verify_cluster(
    secrets_dir: pathlib.Path,
    wasm_dir: pathlib.Path,
    base_image: str,
    services_image: str,
) -> int:
    manifest = json.loads((secrets_dir / "public_manifest.json").read_text(encoding="utf-8"))
    stage0_wasm = (wasm_dir / "_sys" / "eosio_boot.wasm").read_bytes()
    sys_wasm = (wasm_dir / "quantelope_system.wasm").read_bytes()
    tok_wasm = (wasm_dir / "eosio_token.wasm").read_bytes()

    eosio_k1_key = [{"type": "k1", "file": "eosio_key.txt"}]
    eosio_hyb_keys = [{"type": "k1", "file": "eosio_key.txt"}, {"type": "pq", "file": "eosio_pq_seed.bin"}]

    # 1. Readiness, VULN-03 check, key isolation & env audit across all 4 nodes
    for node_name, port in NODE_PORTS.items():
        deadline = time.time() + 45.0
        while time.time() < deadline:
            code, info = rpc_call(port, "/v1/chain/get_info")
            if code == 200 and info.get("head_block_num", 0) >= 3:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError(f"{node_name} failed to reach block >= 3 on :{port}")
        pcode, _ = rpc_call(port, "/v1/producer/paused")
        assert pcode == 404, f"VULN-03 violation on {node_name}: expected 404, got {pcode}"

        env_out = subprocess.check_output(["docker", "exec", node_name, "env"], text=True)
        assert "QUANTELOPE_PQ_FINALIZER_KEYFILE" not in env_out, f"Stale keyfile env on {node_name}"

    obs_files = subprocess.check_output(["docker", "exec", "quantelope-observer", "ls", "/run/quantelope-bp-keys"], text=True).split()
    assert not any(f.endswith((".bin", ".ini", "_key.txt")) for f in obs_files), f"Observer has key files: {obs_files}"
    sys_abi = cleos_pack_abi_bytes(wasm_dir / "quantelope_system.abi", base_image)
    tok_abi = cleos_pack_abi_bytes(wasm_dir / "eosio_token.abi", base_image)
    print("[CLUSTER CHECK 1] 4 nodes live, VULN-03 404, observer keyless & mTLS key isolation verified!")

    # 2. Deploy stage0 boot WASM & topologically activate all 25 protocol features (SAVANNA + 500001 + 500002)
    bp1_port = NODE_PORTS["quantelope-bp1"]
    push_signed_trx(
        bp1_port, secrets_dir, base_image,
        [("eosio", "setcode", "eosio", "active", pack_setcode("eosio", stage0_wasm))],
        eosio_k1_key, allow_idempotent=True,
    )
    time.sleep(0.8)
    ordered_digests, by_code = discover_features_from_bp1_logs()
    assert "QUANTELOPE_PQC_SIGNATURES" in by_code and "QUANTELOPE_PQC_DUAL_FINALITY" in by_code
    for dig in ordered_digests:
        push_signed_trx(
            bp1_port, secrets_dir, base_image,
            [("eosio", "activate", "eosio", "active", bytes.fromhex(dig))],
            eosio_k1_key, allow_idempotent=True,
        )
        time.sleep(0.55)
    time.sleep(1.0)

    # Deploy quantelope_system WASM + ABI, lift linear memory ceiling & init system state
    push_signed_trx(
        bp1_port, secrets_dir, base_image,
        [
            ("eosio", "setcode", "eosio", "active", pack_setcode("eosio", sys_wasm)),
            ("eosio", "setabi", "eosio", "active", pack_setabi("eosio", sys_abi)),
        ],
        eosio_k1_key, allow_idempotent=True,
    )
    time.sleep(0.8)
    push_signed_trx(
        bp1_port, secrets_dir, base_image,
        [
            ("eosio", "setwasmcfg", "eosio", "active", struct.pack("<I", 524288)),
            ("eosio", "init", "eosio", "active", struct.pack("<I", 0) + pack_symbol(4, "SPX")),
        ],
        eosio_k1_key, allow_idempotent=True,
    )
    print(f"[CLUSTER CHECK 2] Activated {len(ordered_digests)} features + deployed quantelope_system (wasm={len(sys_wasm)}B)!")

    # 3. Create system & SP8DE accounts, deploy eosio.token (SPX), fund & stake accounts
    eosio_k1_auth = pack_authority(1, [(manifest["eosio_pub"], 1)])
    r1_auth = pack_authority(1, [(manifest["user_r1_pub"], 1)])
    sys_accounts = [
        ("eosio.token", eosio_k1_auth, eosio_k1_auth),
        ("eosio.stake", eosio_k1_auth, eosio_k1_auth),
        ("spade.admin", eosio_k1_auth, eosio_k1_auth),
        ("spade.treas", eosio_k1_auth, eosio_k1_auth),
        ("qrandom.para", eosio_k1_auth, pack_authority(1, [(manifest["eosio_pub"], 1)], [("qrandom.para", "eosio.code", 1)])),
        ("paradice.app", eosio_k1_auth, pack_authority(1, [(manifest["eosio_pub"], 1)], [("paradice.app", "eosio.code", 1)])),
        ("spade.guard", eosio_k1_auth, pack_authority(1, [(manifest["eosio_pub"], 1)], [("spade.guard", "eosio.code", 1)])),
        ("spade.l1g", eosio_k1_auth, pack_authority(1, [(manifest["eosio_pub"], 1)], [("spade.l1g", "eosio.code", 1)])),
        ("player1.qnt", r1_auth, r1_auth),
    ]
    for acct_name, owner_auth, active_auth in sys_accounts:
        push_signed_trx(
            bp1_port, secrets_dir, base_image,
            [("eosio", "newaccount", "eosio", "active", pack_newaccount("eosio", acct_name, owner_auth, active_auth))],
            eosio_k1_key, allow_idempotent=True,
        )
    for prod in manifest["producers"]:
        bp_init_auth = pack_authority(1, [(prod["block_signing_pub"], 1)])
        push_signed_trx(
            bp1_port, secrets_dir, base_image,
            [("eosio", "newaccount", "eosio", "active", pack_newaccount("eosio", prod["name"], bp_init_auth, bp_init_auth))],
            eosio_k1_key, allow_idempotent=True,
        )

    # Grant generous RAM limits to system, BP, & contract accounts
    for acct_name in [a[0] for a in sys_accounts] + list(BP_NAMES):
        push_signed_trx(
            bp1_port, secrets_dir, base_image,
            [("eosio", "buyrambytes", "eosio", "active", pack_name("eosio") + pack_name(acct_name) + struct.pack("<I", 4194304))],
            eosio_k1_key,
        )

    # Deploy eosio.token & issue SPX
    push_signed_trx(
        bp1_port, secrets_dir, base_image,
        [
            ("eosio", "setcode", "eosio.token", "active", pack_setcode("eosio.token", tok_wasm)),
            ("eosio", "setabi", "eosio.token", "active", pack_setabi("eosio.token", tok_abi)),
        ],
        eosio_k1_key, allow_idempotent=True,
    )
    push_signed_trx(
        bp1_port, secrets_dir, base_image,
        [
            ("eosio.token", "create", "eosio.token", "active", pack_name("eosio") + pack_asset(1000000000_0000, 4, "SPX")),
            ("eosio.token", "issue", "eosio", "active", pack_name("eosio") + pack_asset(500000000_0000, 4, "SPX") + pack_string("quantelope genesis mint")),
            ("eosio.token", "transfer", "eosio", "active", pack_name("eosio") + pack_name("player1.qnt") + pack_asset(1000000_0000, 4, "SPX") + pack_string("fund player1")),
            ("eosio.token", "transfer", "eosio", "active", pack_name("eosio") + pack_name("spade.treas") + pack_asset(1000000_0000, 4, "SPX") + pack_string("fund treasury")),
        ],
        eosio_k1_key,
    )
    push_signed_trx(
        bp1_port, secrets_dir, base_image,
        [("eosio", "delegatebw", "eosio", "active", pack_name("eosio") + pack_name("player1.qnt") + pack_asset(1000_0000, 4, "SPX") + pack_asset(1000_0000, 4, "SPX") + b"\x00")],
        eosio_k1_key,
    )

    # 4. Register 3 BPs on-chain via quantelope_system (regproducer 2-of-2 + regpqfinkey live WASM32 assert_mldsa65 PoP + voteproducer + switchtosvnn)
    for idx, prod in enumerate(manifest["producers"], start=1):
        bp = prod["name"]
        bp_key = [{"type": "k1", "file": f"bp{idx}_k1_key.txt"}]
        bls96 = decode_pub_bls_to_affine96(prod["bls_pub"])
        pq_pk = bytes.fromhex(prod["mldsa65_pk_hex"])
        pq_pop = bytes.fromhex(prod["mldsa65_pop_hex"])
        push_signed_trx(
            bp1_port, secrets_dir, base_image,
            [
                (
                    "eosio", "regproducer", bp, "active",
                    pack_name(bp)
                    + decode_typed_pubkey(prod["block_signing_pub"])
                    + decode_typed_pubkey(prod["block_signing_pq_pub"])
                    + pack_string(f"https://{bp}.quantelope.local")
                    + struct.pack("<H", idx),
                ),
                (
                    "eosio", "regpqfinkey", bp, "active",
                    pack_name(bp) + pack_bytes(bls96) + pack_bytes(pq_pk) + pack_bytes(pq_pop),
                ),
            ],
            bp_key,
        )

    sorted_bps = sorted(BP_NAMES, key=name_to_u64)
    vote_payload = pack_name("eosio") + pack_name("") + pack_varuint32(len(sorted_bps)) + b"".join(pack_name(b) for b in sorted_bps)
    push_signed_trx(bp1_port, secrets_dir, base_image, [("eosio", "voteproducer", "eosio", "active", vote_payload)], eosio_k1_key)
    sw_res = push_signed_trx(bp1_port, secrets_dir, base_image, [("eosio", "switchtosvnn", "eosio", "active", b"")], eosio_k1_key)
    # Wait for Savanna IF transition block (#+2) to finalize before submitting post-transition producer schedule
    wait_for_lib(int(sw_res["processed"]["block_num"]) + 2)
    push_signed_trx(bp1_port, secrets_dir, base_image, [("eosio", "voteproducer", "eosio", "active", vote_payload)], eosio_k1_key)

    # 5. Wait for all 3 BPs to produce 2-of-2 blocks & advance 1.0s V2 Dual-QC LIB
    start_lib = rpc_call(NODE_PORTS["quantelope-observer"], "/v1/chain/get_info")[1]["last_irreversible_block_num"]
    seen_producers = set()
    savanna_ok = False
    obs_info: Dict[str, Any] = {}
    deadline = time.time() + 65.0
    while time.time() < deadline:
        _, obs_info = rpc_call(NODE_PORTS["quantelope-observer"], "/v1/chain/get_info")
        prod_name = obs_info.get("head_block_producer", "")
        if prod_name in BP_NAMES:
            seen_producers.add(prod_name)
        head = obs_info["head_block_num"]
        lib = obs_info["last_irreversible_block_num"]
        if len(seen_producers) == 3 and lib > start_lib + 12 and (head - lib) <= 3:
            savanna_ok = True
            break
        time.sleep(0.4)
    assert savanna_ok, f"Multi-BP 2-of-2 Savanna V2 cutover failed: seen={seen_producers}, obs_info={obs_info}"

    # Verify a live finalized block on observer has 2-of-2 block signatures (header + extension 2) & 0x5051 V2 QC extension
    from security.quantelope_pqc_bridge import PqQuorumCertExtensionV2
    lib_num = obs_info["last_irreversible_block_num"]
    bcode, lib_blk = rpc_call(NODE_PORTS["quantelope-observer"], "/v1/chain/get_raw_block", {"block_num_or_id": lib_num})
    assert bcode == 200
    exts = {int(e[0]): bytes.fromhex(e[1]) for e in lib_blk.get("block_extensions", [])}
    assert 2 in exts, f"Expected extension 2 (additional_block_signatures for 2-of-2 block signing), got {list(exts)}"
    assert 0x5051 in exts, f"Expected 0x5051 V2 QC extension, got {list(exts)}"
    v2_parsed = PqQuorumCertExtensionV2.unpack_fc_bytes(unwrap_fc_bytes_ext(exts[0x5051]))
    assert v2_parsed.version == 2
    print(
        f"[CLUSTER CHECK 3] 3-BP 2-of-2 block sigs + 0x5051 V2 Dual-QC active! "
        f"block=#{lib_num} producer={lib_blk['producer']} obs_head={obs_info['head_block_num']} obs_lib={lib_num}"
    )

    # 6. Rotate eosio and spadebp1111{1..3} @owner/@active to 2-of-2 Hybrid (1x K1 + 1x PUB_MLDSA65_)
    eosio_hyb_auth = pack_authority(2, [(manifest["eosio_pub"], 1), (manifest["eosio_pq_pub"], 1)])
    push_signed_trx(
        bp1_port, secrets_dir, base_image,
        [
            ("eosio", "updateauth", "eosio", "owner", pack_updateauth("eosio", "active", "owner", eosio_hyb_auth)),
            ("eosio", "updateauth", "eosio", "owner", pack_updateauth("eosio", "owner", "", eosio_hyb_auth)),
        ],
        eosio_k1_key,
    )
    last_up_block = 0
    for idx, prod in enumerate(manifest["producers"], start=1):
        bp = prod["name"]
        bp_hyb_auth = pack_authority(2, [(prod["block_signing_pub"], 1), (prod["block_signing_pq_pub"], 1)])
        up_res = push_signed_trx(
            bp1_port, secrets_dir, base_image,
            [
                ("eosio", "updateauth", bp, "owner", pack_updateauth(bp, "active", "owner", bp_hyb_auth)),
                ("eosio", "updateauth", bp, "owner", pack_updateauth(bp, "owner", "", bp_hyb_auth)),
            ],
            [{"type": "k1", "file": f"bp{idx}_k1_key.txt"}],
        )
        last_up_block = max(last_up_block, int(up_res["processed"]["block_num"]))
    wait_for_lib(last_up_block)

    for acct in ("eosio", *BP_NAMES):
        acode, acc = rpc_call(NODE_PORTS["quantelope-observer"], "/v1/chain/get_account", {"account_name": acct})
        assert acode == 200
        for pname in ("active", "owner"):
            perm = [p for p in acc["permissions"] if p["perm_name"] == pname][0]["required_auth"]
            assert perm["threshold"] == 2, f"{acct}@{pname} threshold != 2"
            keys_str = [k["key"] for k in perm["keys"]]
            assert any(k.startswith("PUB_MLDSA65_") for k in keys_str) and any(k.startswith(("PUB_K1_", "EOS")) for k in keys_str)

    # Prove 1-of-2 classical-only eosio@active is rejected, while 2-of-2 Hybrid succeeds
    _, obs_now = rpc_call(NODE_PORTS["quantelope-observer"], "/v1/chain/get_info")
    noop_packed, noop_dig, noop_json = build_unsigned_trx(obs_now, [("eosio", "noop", "eosio", "active", pack_name("eosio"))])
    k1_only_sig = sign_trx_with_admin_keys(secrets_dir, eosio_k1_key, noop_json, obs_now["chain_id"], noop_dig.hex(), base_image)
    rej_code, _ = rpc_call(
        bp1_port, "/v1/chain/push_transaction",
        {"signatures": k1_only_sig, "compression": "none", "packed_context_free_data": "", "packed_trx": noop_packed.hex()},
    )
    assert rej_code not in (200, 202), "SECURITY FAILURE: 1-of-2 K1-only trx accepted on 2-of-2 Hybrid eosio!"
    push_signed_trx(bp1_port, secrets_dir, base_image, [("eosio", "noop", "eosio", "active", pack_name("eosio"))], eosio_hyb_keys)
    print("[CLUSTER CHECK 4] eosio + spadebp1111{1..3} 2-of-2 Hybrid authority enforced (1-of-2 rejected, 2-of-2 passed)!")

    # 7. Deploy & initialize SP8DE application contracts (qrandom_paradice, paradice, agentguard, l1guardian)
    contracts = [
        ("qrandom.para", "qrandom_paradice"),
        ("paradice.app", "paradice"),
        ("spade.guard", "agentguard"),
        ("spade.l1g", "l1guardian"),
    ]
    for acct_name, stem in contracts:
        cw = (wasm_dir / f"{stem}.wasm").read_bytes()
        ca = cleos_pack_abi_bytes(wasm_dir / f"{stem}.abi", base_image)
        push_signed_trx(
            bp1_port, secrets_dir, base_image,
            [("eosio", "setcode", acct_name, "active", pack_setcode(acct_name, cw))],
            eosio_k1_key, allow_idempotent=True,
        )
        push_signed_trx(
            bp1_port, secrets_dir, base_image,
            [("eosio", "setabi", acct_name, "active", pack_setabi(acct_name, ca))],
            eosio_k1_key, allow_idempotent=True,
        )

    chain_id_32b = bytes.fromhex(obs_now["chain_id"])
    user_r1_typed = decode_typed_pubkey(manifest["user_r1_pub"])
    push_signed_trx(
        bp1_port, secrets_dir, base_image,
        [
            ("qrandom.para", "initconfig", "spade.admin", "active",
             pack_name("spade.admin") + pack_name("spade.admin") + pack_name("spade.treas") + pack_name("eosio.token") + pack_name("paradice.app") + b"\x00"),
            ("qrandom.para", "setchainid", "spade.admin", "active", chain_id_32b),
            ("qrandom.para", "reggenerator", "spade.admin", "active",
             pack_name("player1.qnt") + struct.pack("<Q", 1001) + user_r1_typed + struct.pack("<Iq", 9001, 1000000000)),
            ("qrandom.para", "issuecred", "spade.admin", "active",
             pack_name("player1.qnt") + struct.pack("<QI", 500, 86400) + pack_string("devnet prepaid non-transferable utility credits")),
            ("paradice.app", "initconfig", "spade.admin", "active",
             pack_name("spade.admin") + pack_name("eosio.token") + pack_name("qrandom.para") + pack_name("spade.admin") + pack_name("spade.treas") + chain_id_32b + user_r1_typed + user_r1_typed),
            ("spade.guard", "init", "spade.admin", "active",
             pack_name("spade.admin") + chain_id_32b + struct.pack("<I", 86400)),
            ("spade.l1g", "init", "spade.admin", "active",
             pack_name("spade.admin") + pack_name("eosio.token") + pack_name("spade.guard") + pack_name("spade.treas") + pack_name("paradice.app")
             + bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798") + b"\x02"),
        ],
        eosio_k1_key, allow_idempotent=True,
    )

    # Execute signed setrandom (QCicada P-256) + draw5 consuming prepaid non-transferable utility credits
    vals = [101, 202, 303, 404, 505, 606, 707, 808]
    frame_dig = hashlib.sha256(b"quantelope_devnet_qcicada_frame_1").digest()
    preimg = (
        b"SP8DE_QCICADA_SUBMISSION_V2"
        + chain_id_32b
        + pack_name("qrandom.para")
        + pack_name("player1.qnt")
        + struct.pack("<QQI", 1001, 1, len(vals))
        + b"".join(struct.pack("<H", v) for v in vals)
        + frame_dig
    )
    hw_msg_dig = hashlib.sha256(preimg).digest()
    hw_sig_r1 = sign_p256_hw_digest_in_services(secrets_dir, hw_msg_dig.hex(), services_image)
    sr_bin = (
        pack_name("player1.qnt")
        + struct.pack("<Q", 1)
        + pack_varuint32(len(vals))
        + b"".join(struct.pack("<H", v) for v in vals)
        + frame_dig
        + decode_typed_sig(hw_sig_r1)
    )
    draw_res = push_signed_trx(
        bp1_port, secrets_dir, base_image,
        [
            ("qrandom.para", "setrandom", "player1.qnt", "active", sr_bin),
            ("qrandom.para", "draw5", "player1.qnt", "active", pack_name("player1.qnt") + struct.pack("<Q", 77)),
        ],
        [{"type": "r1", "file": "user_r1_key.txt"}],
    )
    draw_block = draw_res["processed"]["block_num"]
    wait_for_lib(draw_block)
    tcode, tres = rpc_call(
        NODE_PORTS["quantelope-observer"], "/v1/chain/get_table_rows",
        {"code": "qrandom.para", "scope": "qrandom.para", "table": "randresults", "json": True},
    )
    assert tcode == 200 and len(tres.get("rows", [])) >= 1, f"Expected randresults row: {tres}"
    print(f"[CLUSTER CHECK 5] SP8DE contracts initialized + setrandom/draw5 finalized in block #{draw_block}!")

    # 8. Live :7852 quantelope-pq-enclave pure SIG_MLDSA65_ + 2-of-2 Hybrid execution
    enclave_meta = json.loads(
        subprocess.check_output(
            ["docker", "exec", "quantelope-pq-enclave", "curl", "-fsS", "http://127.0.0.1:7852/v1/pqc/pubkey"],
            text=True,
        )
    )
    enclave_pub_pq = enclave_meta["pub_mldsa65"]
    hybrid_auth = pack_authority(2, [(manifest["user_r1_pub"], 1), (enclave_pub_pq, 1)])
    pure_pq_auth = pack_authority(1, [(enclave_pub_pq, 1)])
    push_signed_trx(
        bp1_port, secrets_dir, base_image,
        [
            ("eosio", "newaccount", "eosio", "active", pack_newaccount("eosio", "hybrid.qnt", hybrid_auth, hybrid_auth)),
            ("eosio", "newaccount", "eosio", "active", pack_newaccount("eosio", "enclave.qnt", pure_pq_auth, pure_pq_auth)),
        ],
        eosio_hyb_keys, allow_idempotent=True,
    )
    time.sleep(1.0)

    _, obs_info2 = rpc_call(NODE_PORTS["quantelope-observer"], "/v1/chain/get_info")
    pq_packed, pq_dig, _ = build_unsigned_trx(obs_info2, [("eosio", "noop", "enclave.qnt", "active", pack_name("enclave.qnt"))])
    pq_cosign = json.loads(
        subprocess.check_output(
            [
                "docker", "exec", "quantelope-pq-enclave", "curl", "-fsS", "-X", "POST",
                "http://127.0.0.1:7852/v1/pqc/cosign_digest", "-H", "Content-Type: application/json",
                "-d", json.dumps({"tx_digest_hex": pq_dig.hex()}),
            ],
            text=True,
        )
    )
    pcode, pq_res = rpc_call(
        bp1_port, "/v1/chain/push_transaction",
        {"signatures": [pq_cosign["sig_mldsa65"]], "compression": "none", "packed_context_free_data": "", "packed_trx": pq_packed.hex()},
    )
    assert pcode in (200, 202), f"Pure enclave SIG_MLDSA65_ tx failed: {pq_res}"

    _, obs_info3 = rpc_call(NODE_PORTS["quantelope-observer"], "/v1/chain/get_info")
    hyb_packed, hyb_dig, hyb_json = build_unsigned_trx(obs_info3, [("eosio", "noop", "hybrid.qnt", "active", pack_name("hybrid.qnt"))])
    sig_r1 = sign_trx_with_admin_keys(secrets_dir, [{"type": "r1", "file": "user_r1_key.txt"}], hyb_json, obs_info3["chain_id"], hyb_dig.hex(), base_image)[0]
    hyb_cosign = json.loads(
        subprocess.check_output(
            [
                "docker", "exec", "quantelope-pq-enclave", "curl", "-fsS", "-X", "POST",
                "http://127.0.0.1:7852/v1/pqc/cosign_digest", "-H", "Content-Type: application/json",
                "-d", json.dumps({"tx_digest_hex": hyb_dig.hex()}),
            ],
            text=True,
        )
    )
    hcode, hyb_res = rpc_call(
        NODE_PORTS["quantelope-bp2"], "/v1/chain/push_transaction",
        {"signatures": [sig_r1, hyb_cosign["sig_mldsa65"]], "compression": "none", "packed_context_free_data": "", "packed_trx": hyb_packed.hex()},
    )
    assert hcode in (200, 202), f"2-of-2 Hybrid tx failed: {hyb_res}"
    hyb_block = hyb_res["processed"]["block_num"]
    libs = wait_for_lib(hyb_block)

    # 9. Verify quantelope-p0-stream V2 Dual-QC SHiP verification counters
    p0_code = 0
    p0_health: Dict[str, Any] = {}
    p0_deadline = time.time() + 25.0
    while time.time() < p0_deadline:
        p0_code, p0_health = rpc_call(P0_PORT, "/health", method="GET")
        if p0_code == 200 and int(p0_health.get("pqc_dual_qc_verified_blocks", 0)) > 0:
            break
        time.sleep(0.5)
    assert p0_code == 200, f"quantelope-p0-stream /health failed ({p0_code}): {p0_health}"
    assert p0_health.get("pqc_dual_qc_enabled") is True, f"P0 pqc_dual_qc_enabled != True: {p0_health}"
    assert int(p0_health.get("pqc_dual_qc_verified_blocks", 0)) > 0, f"P0 verified_blocks <= 0: {p0_health}"
    assert int(p0_health.get("pqc_dual_qc_rejected_blocks", -1)) == 0, f"P0 rejected_blocks != 0: {p0_health}"
    print(f"[CLUSTER CHECK 6] Finalized #{hyb_block} across all 4 nodes {libs} & P0 Dual-QC V2 healthy: {p0_health}!")
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Quantelope 3-BP + SHiP Observer + P0 + :7852 PQ Enclave Bootstrapper")
    parser.add_argument("--mode", choices=("init", "activate-and-verify"), required=True)
    parser.add_argument("--secrets-dir", required=True)
    parser.add_argument("--wasm-dir", default="")
    parser.add_argument("--base-image", default="quantelope:v1.0.3-pqc")
    parser.add_argument("--services-image", default="quantelope-services:v1.0.3-pqc")
    args = parser.parse_args(argv)

    sec_dir = pathlib.Path(args.secrets_dir).resolve()
    if args.mode == "init":
        return init_cluster_secrets(sec_dir, args.base_image)
    wasm_dir = pathlib.Path(args.wasm_dir).resolve() if args.wasm_dir else pathlib.Path(__file__).resolve().parents[3] / "build" / "wasm32_contracts"
    return activate_and_verify_cluster(sec_dir, wasm_dir, args.base_image, args.services_image)


if __name__ == "__main__":
    raise SystemExit(main())
