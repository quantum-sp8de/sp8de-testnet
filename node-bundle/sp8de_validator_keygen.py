#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""One-shot offline (`--network none`) SP8DE Quantelope Catalysis validator keygen CLI.

Generates all 4 validator keys locally with strict `0600` permissions (`O_CREAT | O_EXCL`)
and emits a public-only `validator_registration.json` + append-ready `0600` `validator_producer.ini`
with ZERO secret material ever printed to stdout/stderr (`HR-01` Zero-Key-Visibility):
  1. Classical K1 block-signing key (`bp_block_k1.wif` -> `PUB_K1_...` / `EOS...`)
  2. ML-DSA-65 post-quantum block-signing seed (`bp_block_pq.seed` -> `PUB_MLDSA65_...`)
  3. BLS12-381 Catalysis 1.0s finalizer key (`bp_finalizer_bls.key` -> `96B` `finalizer_bls_96b` + `192B` `bls_pop_192b`)
  4. ML-DSA-65 Catalysis PQ-finalizer seed (`pq_finalizer.seed` -> `1952B` `pq_raw_pk_1952b` + `3309B` `pq_pop_sig_3309b`)

Works out-of-the-box on any Linux validator host with `python3` + `docker` (`quantelope-node:v1.2.2-pqc`),
or in-process when `libquantelope_core` (`QUANTELOPE_CORE_LIB`) and `spring-util` are locally available.
"""

from __future__ import annotations

import argparse
import base64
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
from typing import Callable, Dict, Optional, Tuple

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

_ANTELOPE_NAME_RE = re.compile(r"^[a-z1-5.]{1,12}$")
_SECRET_LEAK_RE = re.compile(
    r"(PVT_(?:K1|R1|BLS)_[A-Za-z0-9_-]+|=KEY:[^\s\"']+|\b5[HJK][1-9A-HJ-NP-Za-km-z]{49}\b)"
)


def _char_to_symbol(ch: str) -> int:
    o = ord(ch)
    if 0x61 <= o <= 0x7A:
        return o - 0x61 + 6
    if 0x31 <= o <= 0x35:
        return o - 0x31 + 1
    if ch == ".":
        return 0
    raise ValueError(f"Invalid Antelope account character: {ch!r}")


def producer_name_to_u64(name: str) -> int:
    clean = str(name or "").strip()
    if not _ANTELOPE_NAME_RE.match(clean) or clean.startswith(".") or clean.endswith("."):
        raise ValueError(f"Invalid 1..12 char Antelope account name ([a-z1-5.]): {clean!r}")
    val = 0
    for i, ch in enumerate(clean[:12]):
        val |= (_char_to_symbol(ch) & 0x1F) << (64 - 5 * (i + 1))
    return val


_R160_MASK = 0xFFFFFFFF
_R160_KL = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_R160_KR = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)
_R160_RL = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
_R160_RR = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)
_R160_SL = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
_R160_SR = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)


def _r160_rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _R160_MASK


def _r160_f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _ripemd160_pure(data: bytes) -> bytes:
    """Self-contained pure-Python RIPEMD-160 (Bosselaers & Preneel) for OpenSSL 3 standalone hosts."""
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    ml = len(data) * 8
    pad = data + b"\x80"
    pad += b"\x00" * ((56 - len(pad) % 64) % 64)
    pad += ml.to_bytes(8, "little")
    for off in range(0, len(pad), 64):
        blk = pad[off : off + 64]
        words = [int.from_bytes(blk[i * 4 : i * 4 + 4], "little") for i in range(16)]
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            half = j // 16
            tl = (_r160_rol((al + _r160_f(j, bl, cl, dl) + words[_R160_RL[j]] + _R160_KL[half]) & _R160_MASK, _R160_SL[j]) + el) & _R160_MASK
            al, el, dl, cl, bl = el, dl, _r160_rol(cl, 10), bl, tl
            tr = (_r160_rol((ar + _r160_f(79 - j, br, cr, dr) + words[_R160_RR[j]] + _R160_KR[half]) & _R160_MASK, _R160_SR[j]) + er) & _R160_MASK
            ar, er, dr, cr, br = er, dr, _r160_rol(cr, 10), br, tr
        h0, h1, h2, h3, h4 = (
            (h1 + cl + dr) & _R160_MASK,
            (h2 + dl + er) & _R160_MASK,
            (h3 + el + ar) & _R160_MASK,
            (h4 + al + br) & _R160_MASK,
            (h0 + bl + cr) & _R160_MASK,
        )
    return b"".join(x.to_bytes(4, "little") for x in (h0, h1, h2, h3, h4))


def _ripemd160(data: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", data).digest()
    except (ValueError, TypeError):
        return _ripemd160_pure(data)


def decode_bls_tagged_bytes(tagged_str: str, prefix: str, expected_raw_len: int) -> bytes:
    """Decode `PUB_BLS_...` (96B) or `SIG_BLS_...` (192B) base64url and verify 4B RIPEMD160(raw)[:4] checksum."""
    clean = str(tagged_str or "").strip()
    if not clean.startswith(prefix):
        raise ValueError(f"Expected {prefix} prefix")
    b64 = clean[len(prefix) :]
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    decoded = base64.urlsafe_b64decode(padded)
    if len(decoded) != expected_raw_len + 4:
        raise ValueError(f"Expected {expected_raw_len + 4} decoded bytes for {prefix}, got {len(decoded)}")
    raw, chk = decoded[:expected_raw_len], decoded[expected_raw_len:]
    if _ripemd160(raw)[:4] != chk:
        raise ValueError(f"Invalid {prefix} RIPEMD-160 checksum")
    return raw


def _write_exclusive_0600(path: pathlib.Path, content: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(path), flags, 0o600)
    try:
        written = 0
        while written < len(content):
            written += os.write(fd, content[written:])
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass


def _assert_no_secrets_in_public_text(text: str) -> None:
    if _SECRET_LEAK_RE.search(text):
        raise RuntimeError("HR-01 violation prevented: secret key pattern detected in public output")


def _generate_k1_keypair_and_seal(
    k1_wif_path: pathlib.Path,
    *,
    docker_image: str,
    k1_generator: Optional[Callable[[], Tuple[str, str]]] = None,
) -> str:
    """Create a fresh K1 keypair, seal WIF in `k1_wif_path` (0600), and return ONLY the `EOS...` public key."""
    wif_str = ""
    pub_str = ""
    if k1_generator is not None:
        wif_str, pub_str = k1_generator()
    else:
        try:
            import base58
            from infra.testnet.antelope_tx_signer import (
                SECP256K1_ORDER,
                decode_wif_k1,
                eosio_k1_pubkey_from_priv,
                sha256d,
            )

            while True:
                raw32 = secrets.token_bytes(32)
                if 1 <= int.from_bytes(raw32, "big") < SECP256K1_ORDER:
                    break
            payload = b"\x80" + raw32
            wif_str = base58.b58encode(payload + sha256d(payload)[:4]).decode("ascii")
            if decode_wif_k1(wif_str) != raw32:
                raise RuntimeError("K1 WIF self-check failed")
            pub_str = eosio_k1_pubkey_from_priv(raw32)
            del raw32
        except ImportError:
            cleos_bin = shutil.which("cleos")
            cmd = (
                [cleos_bin, "create", "key", "--to-console"]
                if cleos_bin
                else [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--entrypoint",
                    "cleos",
                    docker_image,
                    "create",
                    "key",
                    "--to-console",
                ]
            )
            proc = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=30, check=False)
            if proc.returncode != 0:
                raise RuntimeError("Failed generating K1 key via cleos (--network none)")
            for line in proc.stdout.splitlines():
                if line.startswith("Private key:"):
                    wif_str = line.split(":", 1)[1].strip()
                elif line.startswith("Public key:"):
                    pub_str = line.split(":", 1)[1].strip()

    if not wif_str or not (pub_str.startswith("EOS") or pub_str.startswith("PUB_K1_")):
        raise RuntimeError("Invalid K1 keypair output")
    _write_exclusive_0600(k1_wif_path, (wif_str + "\n").encode("ascii"))
    return pub_str


def _generate_bls_keypair_and_seal(
    bls_key_path: pathlib.Path,
    *,
    docker_image: str,
    bls_generator: Optional[Callable[[], Tuple[str, str, str]]] = None,
) -> Tuple[str, str, str, str]:
    """Generate BLS12-381 finalizer keypair, seal PVT_BLS_ in `0600` file, and return public tags + verified hex."""
    pvt_bls = ""
    pub_bls = ""
    sig_bls = ""
    if bls_generator is not None:
        pvt_bls, pub_bls, sig_bls = bls_generator()
    else:
        spring_util = shutil.which("spring-util")
        cmd = (
            [spring_util, "bls", "create", "key", "--to-console"]
            if spring_util
            else [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--entrypoint",
                "spring-util",
                docker_image,
                "bls",
                "create",
                "key",
                "--to-console",
            ]
        )
        proc = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=30, check=False)
        if proc.returncode != 0:
            raise RuntimeError("Failed generating BLS12-381 key via spring-util (--network none)")
        for line in proc.stdout.splitlines():
            s = line.strip()
            if s.startswith("Private key:"):
                pvt_bls = s.split(":", 1)[1].strip()
            elif s.startswith("Public key:"):
                pub_bls = s.split(":", 1)[1].strip()
            elif s.startswith("Proof of Possession:"):
                sig_bls = s.split(":", 1)[1].strip()

    if not pvt_bls.startswith("PVT_BLS_") or not pub_bls.startswith("PUB_BLS_") or not sig_bls.startswith("SIG_BLS_"):
        raise RuntimeError("Unexpected spring-util BLS keygen output")

    raw_pk_96b = decode_bls_tagged_bytes(pub_bls, "PUB_BLS_", 96)
    raw_pop_192b = decode_bls_tagged_bytes(sig_bls, "SIG_BLS_", 192)
    if raw_pk_96b == (b"\x00" * 96) or raw_pop_192b == (b"\x00" * 192):
        raise RuntimeError("Rejected all-zero BLS public key or PoP")

    _write_exclusive_0600(
        bls_key_path,
        (
            f"Private key: {pvt_bls}\n"
            f"Public key: {pub_bls}\n"
            f"Proof of Possession: {sig_bls}\n"
        ).encode("ascii"),
    )
    return pub_bls, sig_bls, raw_pk_96b.hex(), raw_pop_192b.hex()


_CONTAINER_PQC_HELPER = r"""
import ctypes, json, sys

lib = ctypes.CDLL("/usr/lib/libquantelope_core.so")
u8_p = ctypes.POINTER(ctypes.c_uint8)
lib.quantelope_mldsa65_keypair_from_seed.argtypes = [u8_p, u8_p, u8_p, u8_p]
lib.quantelope_mldsa65_keypair_from_seed.restype = ctypes.c_int32
lib.quantelope_format_pub_mldsa65.argtypes = [u8_p, ctypes.c_char_p, ctypes.c_size_t]
lib.quantelope_format_pub_mldsa65.restype = ctypes.c_int32
lib.quantelope_mldsa65_prove_pop.argtypes = [ctypes.c_uint64, u8_p, u8_p, u8_p]
lib.quantelope_mldsa65_prove_pop.restype = ctypes.c_int32
lib.quantelope_mldsa65_verify_pop.argtypes = [ctypes.c_uint64, u8_p, u8_p]
lib.quantelope_mldsa65_verify_pop.restype = ctypes.c_int32

def derive_bytes(seed, fin_u64=None):
    if len(seed) != 32:
        raise RuntimeError("seed must be 32 raw bytes")
    s_buf = (ctypes.c_uint8 * 32).from_buffer_copy(seed)
    pk = (ctypes.c_uint8 * 1952)()
    sk = (ctypes.c_uint8 * 4032)()
    com = (ctypes.c_uint8 * 33)()
    if lib.quantelope_mldsa65_keypair_from_seed(s_buf, pk, sk, com) != 0:
        raise RuntimeError("keypair_from_seed failed")
    pub_buf = ctypes.create_string_buffer(128)
    if lib.quantelope_format_pub_mldsa65(com, pub_buf, 128) <= 0:
        raise RuntimeError("format_pub_mldsa65 failed")
    res = {"pub_mldsa65": pub_buf.value.decode("ascii"), "pq_raw_pk_1952b": bytes(pk).hex()}
    if fin_u64 is not None:
        sig = (ctypes.c_uint8 * 3309)()
        if lib.quantelope_mldsa65_prove_pop(ctypes.c_uint64(fin_u64), pk, sk, sig) != 0:
            raise RuntimeError("prove_pop failed")
        if lib.quantelope_mldsa65_verify_pop(ctypes.c_uint64(fin_u64), pk, sig) != 0:
            raise RuntimeError("verify_pop self-check failed")
        res["pq_pop_sig_3309b"] = bytes(sig).hex()
    return res

raw64 = sys.stdin.buffer.read()
if len(raw64) != 64:
    raise RuntimeError(f"expected 64 seed bytes on stdin, got {len(raw64)}")
u64 = int(sys.argv[1])
print(json.dumps({
    "block": derive_bytes(raw64[:32], None),
    "finalizer": derive_bytes(raw64[32:], u64),
}))
"""


def _derive_mldsa65_public_artifacts(
    block_seed_path: pathlib.Path,
    fin_seed_path: pathlib.Path,
    producer_u64: int,
    *,
    docker_image: str,
    pqc_deriver: Optional[Callable[[bytes, bytes, int], Dict[str, Dict[str, str]]]] = None,
) -> Dict[str, Dict[str, str]]:
    """Derive public ML-DSA-65 block key + finalizer PoP from sealed 32-byte seeds without printing seeds."""
    blk_seed = block_seed_path.read_bytes()
    fin_seed = fin_seed_path.read_bytes()
    if len(blk_seed) != 32 or len(fin_seed) != 32:
        raise ValueError("ML-DSA-65 block/finalizer seed files must be exactly 32 raw bytes")
    if pqc_deriver is not None:
        return pqc_deriver(blk_seed, fin_seed, producer_u64)

    try:
        from security.quantelope_pqc_bridge import generate_mldsa65_keypair, verify_finalizer_pop

        blk_kp = generate_mldsa65_keypair(blk_seed)
        fin_kp = generate_mldsa65_keypair(fin_seed)
        pop_3309b = fin_kp.prove_finalizer_pop(producer_u64)
        if not verify_finalizer_pop(producer_u64, fin_kp.pubkey_1952b, pop_3309b):
            raise RuntimeError("ML-DSA-65 finalizer PoP self-verification failed")
        return {
            "block": {
                "pub_mldsa65": blk_kp.pub_mldsa65,
                "pq_raw_pk_1952b": blk_kp.pubkey_1952b.hex(),
            },
            "finalizer": {
                "pub_mldsa65": fin_kp.pub_mldsa65,
                "pq_raw_pk_1952b": fin_kp.pubkey_1952b.hex(),
                "pq_pop_sig_3309b": pop_3309b.hex(),
            },
        }
    except Exception:
        # Stream 64 raw seed bytes over stdin (`-i --network none`) with zero argv/env exposure
        # and zero bind-mount UID/subuid/SELinux permission mismatches across rootful & rootless Docker.
        cmd = [
            "docker",
            "run",
            "--rm",
            "-i",
            "--network",
            "none",
            "--entrypoint",
            "python3",
            docker_image,
            "-c",
            _CONTAINER_PQC_HELPER,
            str(int(producer_u64)),
        ]
        proc = subprocess.run(
            cmd,
            input=blk_seed + fin_seed,
            shell=False,
            capture_output=True,
            timeout=30,
            check=False,
        )
        del blk_seed, fin_seed
        if proc.returncode != 0:
            stderr_txt = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
            err = stderr_txt.splitlines()[-1:] or ["unknown error"]
            raise RuntimeError(f"Offline ML-DSA-65 derivation failed: {err[0]}")
        return json.loads((proc.stdout or b"").decode("utf-8"))


def generate_validator_key_bundle(
    *,
    producer: str,
    out_dir: pathlib.Path,
    url: str = "https://sp8de.com",
    location: int = 0,
    operator_group: str = "",
    docker_image: str = "quantelope-node:v1.2.2-pqc",
    keys_mount_dir: str = "/run/quantelope-bp-keys",
    k1_generator: Optional[Callable[[], Tuple[str, str]]] = None,
    bls_generator: Optional[Callable[[], Tuple[str, str, str]]] = None,
    pqc_deriver: Optional[Callable[[bytes, bytes, int], Dict[str, Dict[str, str]]]] = None,
) -> Dict[str, object]:
    """Generate 4 sealed `0600` validator keys + `validator_producer.ini` (`0600`) + public `validator_registration.json`."""
    prod_u64 = producer_name_to_u64(producer)
    if operator_group:
        producer_name_to_u64(operator_group)
    if not (0 <= int(location) <= 65535):
        raise ValueError("location must fit in uint16 (0..65535)")
    if len(url) > 512:
        raise ValueError("url exceeds 512 chars")

    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(out_dir), 0o700)
    except OSError:
        pass

    k1_wif_path = out_dir / "bp_block_k1.wif"
    blk_seed_path = out_dir / "bp_block_pq.seed"
    bls_key_path = out_dir / "bp_finalizer_bls.key"
    fin_seed_path = out_dir / "pq_finalizer.seed"
    ini_path = out_dir / "validator_producer.ini"
    reg_json_path = out_dir / "validator_registration.json"

    for p in (k1_wif_path, blk_seed_path, bls_key_path, fin_seed_path, ini_path):
        if p.exists():
            raise FileExistsError(f"Refusing to overwrite existing validator key artifact: {p}")

    # 1. Seal 2x 32-byte raw ML-DSA-65 seeds (0600)
    _write_exclusive_0600(blk_seed_path, secrets.token_bytes(32))
    _write_exclusive_0600(fin_seed_path, secrets.token_bytes(32))

    # 2. Generate & seal K1 block key (0600)
    classical_pub = _generate_k1_keypair_and_seal(
        k1_wif_path, docker_image=docker_image, k1_generator=k1_generator
    )

    # 3. Generate & seal BLS12-381 finalizer key (0600) + decode 96B pk & 192B PoP
    pub_bls, sig_bls_pop, finalizer_bls_96b_hex, bls_pop_192b_hex = _generate_bls_keypair_and_seal(
        bls_key_path, docker_image=docker_image, bls_generator=bls_generator
    )

    # 4. Derive ML-DSA-65 public keys + self-verified 3309B finalizer PoP
    pqc = _derive_mldsa65_public_artifacts(
        blk_seed_path,
        fin_seed_path,
        prod_u64,
        docker_image=docker_image,
        pqc_deriver=pqc_deriver,
    )
    pq_block_key = str(pqc["block"]["pub_mldsa65"])
    pq_raw_pk_hex = str(pqc["finalizer"]["pq_raw_pk_1952b"])
    pq_pop_sig_hex = str(pqc["finalizer"]["pq_pop_sig_3309b"])

    if len(bytes.fromhex(pq_raw_pk_hex)) != 1952 or len(bytes.fromhex(pq_pop_sig_hex)) != 3309:
        raise RuntimeError("Unexpected ML-DSA-65 raw pk (1952B) or PoP (3309B) length")

    # 5. Write append-ready 0600 validator_producer.ini (reads secrets internally without printing)
    k1_wif_secret = k1_wif_path.read_text(encoding="ascii").strip()
    pvt_bls_secret = ""
    for line in bls_key_path.read_text(encoding="ascii").splitlines():
        if line.startswith("Private key:"):
            pvt_bls_secret = line.split(":", 1)[1].strip()
            break
    mount_clean = keys_mount_dir.rstrip("/")
    ini_body = (
        "# SP8DE Quantelope Catalysis Validator Signer Snippet (MODE 0600 -- CONTAINS SECRET KEYS)\n"
        "# IMPORTANT: Append this snippet into your node's data/config.ini (`chmod 600 data/config.ini`).\n"
        "# Do NOT pass `--config=validator_producer.ini` to nodeos: Antelope appbase `--config` REPLACES\n"
        "# `config.ini` rather than merging an overlay!\n"
        f"producer-name = {producer}\n"
        f"signature-provider = {classical_pub}=KEY:{k1_wif_secret}\n"
        f"signature-provider = {pq_block_key}=FILE:{mount_clean}/bp_block_pq.seed\n"
        f"signature-provider = {pub_bls}=KEY:{pvt_bls_secret}\n"
        f"pq-finalizer-provider = {pub_bls}=FILE:{mount_clean}/pq_finalizer.seed\n"
    )
    _write_exclusive_0600(ini_path, ini_body.encode("ascii"))
    del k1_wif_secret, pvt_bls_secret, ini_body

    # 6. Build public-only registration bundle (`HR-01` verified)
    actions: Dict[str, object] = {
        "eosio::regproducer": {
            "producer": producer,
            "classical_key": classical_pub,
            "pq_block_key": pq_block_key,
            "url": url,
            "location": int(location),
        },
        "eosio::regpqfinkey2": {
            "producer": producer,
            "finalizer_bls_96b": finalizer_bls_96b_hex,
            "bls_pop_192b": bls_pop_192b_hex,
            "pq_raw_pk_1952b": pq_raw_pk_hex,
            "pq_pop_sig_3309b": pq_pop_sig_hex,
        },
    }
    if operator_group:
        actions["eosio::setprodgroup"] = {
            "caller": producer,
            "producer": producer,
            "operator_group_id": operator_group,
        }

    reg_doc: Dict[str, object] = {
        "schema": "SP8DE_VALIDATOR_REGISTRATION_PUBLIC_V2",
        "producer": producer,
        "producer_u64": prod_u64,
        "operator_group_id": operator_group or producer,
        "public_keys": {
            "classical_block_key": classical_pub,
            "pq_block_key": pq_block_key,
            "finalizer_bls_pub": pub_bls,
            "finalizer_bls_pop": sig_bls_pop,
            "finalizer_pq_commitment": str(pqc["finalizer"]["pub_mldsa65"]),
        },
        "actions": actions,
        "sealed_local_files_0600": [
            str(k1_wif_path),
            str(blk_seed_path),
            str(bls_key_path),
            str(fin_seed_path),
            str(ini_path),
        ],
    }
    rendered_json = json.dumps(reg_doc, indent=2) + "\n"
    _assert_no_secrets_in_public_text(rendered_json)
    reg_json_path.write_text(rendered_json, encoding="utf-8")
    return reg_doc


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="SP8DE one-shot offline (--network none) validator keygen & regpqfinkey2 payload builder (HR-01)"
    )
    ap.add_argument("--producer", required=True, help="12-char Antelope validator account name ([a-z1-5.]{1,12})")
    ap.add_argument("--out-dir", required=True, help="Local mode-0700 directory for sealed 0600 validator keys")
    ap.add_argument("--operator-group", default="", help="Optional 12-char operator_group_id for eosio::setprodgroup")
    ap.add_argument("--url", default="https://sp8de.com", help="Producer public URL (<= 512 chars)")
    ap.add_argument("--location", type=int, default=0, help="ISO numeric location code (uint16)")
    ap.add_argument(
        "--docker-image",
        default="quantelope-node:v1.2.2-pqc",
        help="Local Quantelope Docker image used for --network none BLS/ML-DSA-65 derivation when host libs absent",
    )
    ap.add_argument(
        "--keys-mount-dir",
        default="/run/quantelope-bp-keys",
        help="In-container read-only mount path for bp_block_pq.seed and pq_finalizer.seed",
    )
    args = ap.parse_args(argv)

    reg_doc = generate_validator_key_bundle(
        producer=args.producer,
        out_dir=pathlib.Path(args.out_dir),
        url=args.url,
        location=args.location,
        operator_group=args.operator_group,
        docker_image=args.docker_image,
        keys_mount_dir=args.keys_mount_dir,
    )
    summary = {
        "ok": True,
        "producer": reg_doc["producer"],
        "producer_u64": reg_doc["producer_u64"],
        "public_keys": reg_doc["public_keys"],
        "registration_json": str(pathlib.Path(args.out_dir) / "validator_registration.json"),
        "producer_ini_0600": str(pathlib.Path(args.out_dir) / "validator_producer.ini"),
    }
    out_text = json.dumps(summary, indent=2)
    _assert_no_secrets_in_public_text(out_text)
    print(out_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
