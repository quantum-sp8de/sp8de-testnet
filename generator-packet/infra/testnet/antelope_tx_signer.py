#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Minimal Antelope binary transaction packer and local K1 signer for testnet ops."""

from __future__ import annotations

import hashlib
import json
import struct
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

import base58
from ecdsa import SECP256k1, SigningKey, ellipticcurve
from ecdsa.util import sigdecode_string, sigencode_string

SECP256K1_ORDER = SECP256k1.order
SECP256K1_P = SECP256k1.curve.p()
SECP256K1_G = SECP256k1.generator
CANONICAL_CHAIN_ID = "225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296"  # reborn hybrid testnet (2026-12-17 rebirth — replaces frozen GCP chain 5060404656ad)


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def ripemd160(data: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:
        from security.entropy_verifier.qcicada_sig import ripemd160 as pure_ripemd160

        return pure_ripemd160(data)


def decode_wif_k1(wif: str) -> bytes:
    clean = wif.strip()
    if clean.startswith("PVT_K1_"):
        raw = base58.b58decode(clean[len("PVT_K1_") :])
        if len(raw) != 36:
            raise ValueError("invalid PVT_K1 payload length")
        key32, checksum = raw[:32], raw[32:]
        if ripemd160(key32 + b"K1")[:4] != checksum:
            raise ValueError("invalid PVT_K1 checksum")
        if not 1 <= int.from_bytes(key32, "big") < SECP256K1_ORDER:
            raise ValueError("invalid secp256k1 scalar")
        return key32
    raw = base58.b58decode(clean)
    if len(raw) not in (37, 38):
        raise ValueError("invalid WIF length")
    payload, checksum = raw[:-4], raw[-4:]
    if sha256d(payload)[:4] != checksum or payload[0] != 0x80:
        raise ValueError("invalid WIF checksum/version")
    key32 = payload[1:33]
    if len(payload) == 34 and payload[-1] != 1:
        raise ValueError("invalid compressed WIF marker")
    if not 1 <= int.from_bytes(key32, "big") < SECP256K1_ORDER:
        raise ValueError("invalid secp256k1 scalar")
    return key32


def compressed_pubkey_from_priv(key32: bytes) -> bytes:
    sk = SigningKey.from_string(key32, curve=SECP256k1)
    point = sk.get_verifying_key().pubkey.point
    return (b"\x03" if point.y() & 1 else b"\x02") + point.x().to_bytes(32, "big")


def eosio_k1_pubkey_from_priv(key32: bytes) -> str:
    comp = compressed_pubkey_from_priv(key32)
    return "EOS" + base58.b58encode(comp + ripemd160(comp)[:4]).decode("ascii")


def _char_to_symbol(ch: str) -> int:
    o = ord(ch)
    if 0x61 <= o <= 0x7A:
        return o - 0x61 + 6
    if 0x31 <= o <= 0x35:
        return o - 0x31 + 1
    if ch == ".":
        return 0
    raise ValueError(f"invalid Antelope name character: {ch!r}")


def name_to_u64(name: str) -> int:
    if len(name) > 13:
        raise ValueError("Antelope name exceeds 13 characters")
    value = 0
    for i, ch in enumerate(name[:12]):
        value |= (_char_to_symbol(ch) & 0x1F) << (64 - 5 * (i + 1))
    if len(name) == 13:
        sym = _char_to_symbol(name[12])
        if sym > 0x0F:
            raise ValueError("13th Antelope name character out of range")
        value |= sym & 0x0F
    return value


def pack_varuint32(value: int) -> bytes:
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("varuint32 out of range")
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def pack_name(name: str) -> bytes:
    return struct.pack("<Q", name_to_u64(name))


def pack_bytes(data: bytes) -> bytes:
    return pack_varuint32(len(data)) + data


def pack_string(text: str) -> bytes:
    return pack_bytes(str(text).encode("utf-8"))


def pack_issuecred_data(*, to: str, credits_amount: int, ttl_sec: int, memo: str) -> bytes:
    credits = int(credits_amount)
    ttl = int(ttl_sec)
    if credits <= 0 or credits > 1_000_000_000:
        raise ValueError("credits_amount out of range")
    if ttl <= 0 or ttl > 2_592_000:
        raise ValueError("ttl_sec out of range")
    memo_bytes = str(memo).encode("utf-8")
    if len(memo_bytes) > 256:
        raise ValueError("memo exceeds 256 bytes")
    return b"".join(
        [
            pack_name(to),
            struct.pack("<QI", credits, ttl),
            pack_bytes(memo_bytes),
        ]
    )


def pack_redeemcred_data(*, consumer: str, credits_amount: int) -> bytes:
    credits = int(credits_amount)
    if not 1 <= credits <= 256:
        raise ValueError("credits_amount must be in 1..256")
    return pack_name(consumer) + struct.pack("<Q", credits)


def pack_prunepool_data(*, caller: str, max_rows: int) -> bytes:
    rows = int(max_rows)
    if not 1 <= rows <= 512:
        raise ValueError("max_rows must be in 1..512")
    return pack_name(caller) + struct.pack("<I", rows)


def pack_pruneresults_data(*, caller: str, max_rows: int) -> bytes:
    rows = int(max_rows)
    if not 1 <= rows <= 512:
        raise ValueError("max_rows must be in 1..512")
    return pack_name(caller) + struct.pack("<I", rows)


def pack_pruneqc51_data(*, max_rows: int) -> bytes:
    rows = int(max_rows)
    if not 1 <= rows <= 512:
        raise ValueError("max_rows must be in 1..512")
    return struct.pack("<I", rows)


def pack_submitbatch_data(action: dict[str, Any]) -> bytes:
    values = [int(x) for x in action["values"]]
    if not values or len(values) > 256 or any(not 0 <= x <= 0xFFFF for x in values):
        raise ValueError("invalid submitbatch values")
    frame_digest = bytes.fromhex(str(action["frame_digest"]))
    if len(frame_digest) != 32:
        raise ValueError("frame_digest must be 32 bytes")
    sig65 = decode_antelope_signature(str(action["hw_sig_r1"]), expected_type=b"R1")
    return b"".join(
        [
            pack_name(str(action["generator"])),
            struct.pack("<Q", int(action["seq_num"])),
            pack_varuint32(len(values)),
            struct.pack("<" + "H" * len(values), *values),
            frame_digest,
            b"\x01",
            sig65,
        ]
    )


def pack_submitbatch2_data(action: dict[str, Any]) -> bytes:
    values = [int(x) for x in action["values"]]
    if not values or len(values) > 256 or any(not 0 <= x <= 0xFFFF for x in values):
        raise ValueError("invalid submitbatch2 values")
    raw_frame = action["qc51_frame_32b"]
    qc51_frame = (
        bytes(raw_frame)
        if isinstance(raw_frame, (bytes, bytearray))
        else bytes.fromhex(str(raw_frame).strip())
    )
    if len(qc51_frame) != 32:
        raise ValueError("qc51_frame_32b must be 32 bytes")
    stick_sig65 = decode_antelope_signature(str(action["qc51_stick_sig_r1"]), expected_type=b"R1")
    hw_sig65 = decode_antelope_signature(str(action["hw_sig_r1"]), expected_type=b"R1")
    if stick_sig65[0] not in range(31, 35) or hw_sig65[0] not in range(31, 35):
        raise ValueError("invalid compact R1 recovery header in submitbatch2 signature")
    return b"".join(
        [
            pack_name(str(action["generator"])),
            struct.pack("<Q", int(action["seq_num"])),
            pack_varuint32(len(values)),
            struct.pack("<" + "H" * len(values), *values),
            pack_bytes(qc51_frame),
            b"\x01",
            stick_sig65,
            b"\x01",
            hw_sig65,
        ]
    )


def pack_submitbatch3_data(action: dict[str, Any]) -> bytes:
    generator = str(action.get("generator") or action["owner"])
    raw_frame = action["qc51_frame_96b"]
    qc51_frame_96b = (
        bytes(raw_frame)
        if isinstance(raw_frame, (bytes, bytearray))
        else bytes.fromhex(str(raw_frame).strip())
    )
    if len(qc51_frame_96b) != 96:
        raise ValueError("qc51_frame_96b must be exact 96 bytes (32B frame || 64B low-S R1 sig)")
    enclave_sig_txt = str(action.get("enclave_sig_r1") or action["hw_sig_r1"])
    enclave_sig65 = decode_antelope_signature(enclave_sig_txt, expected_type=b"R1")
    if enclave_sig65[0] not in range(31, 35):
        raise ValueError("invalid compact R1 recovery header in submitbatch3 enclave_sig_r1")
    return b"".join(
        [
            pack_name(generator),
            struct.pack("<Q", int(action["seq_num"])),
            pack_bytes(qc51_frame_96b),
            b"\x01",
            enclave_sig65,
        ]
    )


def decode_antelope_signature(sig_text: str, *, expected_type: bytes) -> bytes:
    prefix = b"SIG_" + expected_type + b"_"
    raw_text = sig_text.strip()
    if not raw_text.startswith(prefix.decode("ascii")):
        raise ValueError("signature prefix mismatch")
    raw = base58.b58decode(raw_text[len(prefix) :])
    if len(raw) != 69:
        raise ValueError("signature payload must decode to 69 bytes")
    sig65, checksum = raw[:65], raw[65:]
    if ripemd160(sig65 + expected_type)[:4] != checksum:
        raise ValueError("signature checksum mismatch")
    return sig65


def encode_antelope_sig_k1(sig65: bytes) -> str:
    if len(sig65) != 65:
        raise ValueError("compact signature must be 65 bytes")
    return "SIG_K1_" + base58.b58encode(sig65 + ripemd160(sig65 + b"K1")[:4]).decode("ascii")


def pack_action(account: str, name: str, actor: str, permission: str, data: bytes) -> bytes:
    return b"".join(
        [
            pack_name(account),
            pack_name(name),
            pack_varuint32(1),
            pack_name(actor),
            pack_name(permission),
            pack_bytes(data),
        ]
    )


def pack_transaction(
    *,
    expiration_sec: int,
    ref_block_num: int,
    ref_block_prefix: int,
    packed_action: bytes,
) -> bytes:
    return b"".join(
        [
            struct.pack("<I", expiration_sec & 0xFFFFFFFF),
            struct.pack("<H", ref_block_num & 0xFFFF),
            struct.pack("<I", ref_block_prefix & 0xFFFFFFFF),
            pack_varuint32(0),
            b"\x00",
            pack_varuint32(0),
            pack_varuint32(0),
            pack_varuint32(1),
            packed_action,
            pack_varuint32(0),
        ]
    )


def compute_tapos(block_id_hex: str) -> tuple[int, int]:
    block_id = bytes.fromhex(block_id_hex)
    if len(block_id) != 32:
        raise ValueError("block id must be 32 bytes")
    block_num = int.from_bytes(block_id[:4], "big")
    ref_block_num = block_num & 0xFFFF
    ref_block_prefix = int.from_bytes(block_id[8:12], "little")
    return ref_block_num, ref_block_prefix


def recover_pubkey_point(r: int, s: int, recid: int, digest: bytes) -> Optional[ellipticcurve.Point]:
    if not 0 <= recid <= 3 or not 1 <= r < SECP256K1_ORDER or not 1 <= s < SECP256K1_ORDER:
        return None
    x = r + (recid >> 1) * SECP256K1_ORDER
    if x >= SECP256K1_P:
        return None
    alpha = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    beta = pow(alpha, (SECP256K1_P + 1) // 4, SECP256K1_P)
    y = beta if (beta & 1) == (recid & 1) else SECP256K1_P - beta
    try:
        point_r = ellipticcurve.Point(SECP256k1.curve, x, y, SECP256K1_ORDER)
        z = int.from_bytes(digest, "big") % SECP256K1_ORDER
        rinv = pow(r, -1, SECP256K1_ORDER)
        return rinv * (s * point_r + (-z % SECP256K1_ORDER) * SECP256K1_G)
    except Exception:
        return None


def compressed_pubkey_from_point(point: ellipticcurve.Point) -> bytes:
    return (b"\x03" if point.y() & 1 else b"\x02") + point.x().to_bytes(32, "big")


def is_canonical_k1_compact(sig65: bytes) -> bool:
    """Exact Antelope `fc::crypto::public_key::is_canonical` check on 65-byte compact K1 signature."""
    if len(sig65) != 65 or sig65[0] not in range(31, 35):
        return False
    return (
        not (sig65[1] & 0x80)
        and not (sig65[1] == 0 and not (sig65[2] & 0x80))
        and not (sig65[33] & 0x80)
        and not (sig65[33] == 0 and not (sig65[34] & 0x80))
    )


def sign_digest_k1_canonical(key32: bytes, digest: bytes) -> tuple[bytes, str]:
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    sk = SigningKey.from_string(key32, curve=SECP256k1)
    expected_pub = compressed_pubkey_from_priv(key32)
    for counter in range(256):
        extra = counter.to_bytes(4, "big") if counter else b""
        sig64 = sk.sign_digest_deterministic(
            digest,
            hashfunc=hashlib.sha256,
            sigencode=sigencode_string,
            extra_entropy=extra,
        )
        r, s = sigdecode_string(sig64, SECP256K1_ORDER)
        if s > SECP256K1_ORDER // 2:
            s = SECP256K1_ORDER - s
        r32, s32 = r.to_bytes(32, "big"), s.to_bytes(32, "big")
        if (
            (r32[0] & 0x80)
            or (r32[0] == 0 and not (r32[1] & 0x80))
            or (s32[0] & 0x80)
            or (s32[0] == 0 and not (s32[1] & 0x80))
        ):
            continue
        for recid in range(4):
            recovered = recover_pubkey_point(r, s, recid, digest)
            if recovered is not None and compressed_pubkey_from_point(recovered) == expected_pub:
                sig65 = bytes([31 + recid]) + r32 + s32
                if is_canonical_k1_compact(sig65):
                    return sig65, encode_antelope_sig_k1(sig65)
    raise RuntimeError("failed to produce canonical recoverable secp256k1 signature")


def rpc_post(
    rpc_url: str,
    path: str,
    payload: Optional[dict[str, Any]] = None,
    *,
    timeout: float = 20.0,
    ssl_context: Any = None,
    max_response_bytes: int = 8 * 1024 * 1024,
) -> dict[str, Any]:
    if ssl_context is None and rpc_url.strip().lower().startswith("https://"):
        from infra.testnet.tls_http import make_verified_ssl_context

        ssl_context = make_verified_ssl_context()
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        rpc_url.rstrip("/") + path,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "sp8de-testnet-client/1.0"},
        method="POST",
    )
    eff_timeout = max(0.5, float(timeout))
    cap = max(1024, int(max_response_bytes))
    try:
        with urllib.request.urlopen(req, timeout=eff_timeout, context=ssl_context) as resp:
            raw = resp.read(cap + 1)
            if len(raw) > cap:
                raise RuntimeError(f"RPC response exceeded {cap} bytes limit")
            body = json.loads(raw.decode("utf-8"))
            if isinstance(body, dict) and body.get("error"):
                raise RuntimeError(f"RPC error response: {body.get('error')}")
            return body
    except urllib.error.HTTPError as err:
        raw = err.read(cap + 1)
        detail = raw.decode("utf-8", errors="replace")[:2000]
        try:
            body = json.loads(raw.decode("utf-8"))
            err_body = body.get("error", {}) if isinstance(body, dict) else {}
            detail = str(err_body.get("details") or err_body.get("what") or err_body.get("name") or body)[:2000]
            name = str(err_body.get("name", "chain_error"))
        except Exception:
            name = "http_error"
        raise RuntimeError(f"RPC HTTP {err.code} {name}: {detail}") from err


def decode_eos_k1_public_key(pub_text: str) -> bytes:
    clean = pub_text.strip()
    if not clean.startswith("EOS"):
        raise ValueError("only legacy EOS K1 public keys are supported")
    raw = base58.b58decode(clean[3:])
    if len(raw) != 37:
        raise ValueError("K1 public key payload must decode to 37 bytes")
    comp, checksum = raw[:33], raw[33:]
    if ripemd160(comp)[:4] != checksum or comp[0] not in (2, 3):
        raise ValueError("invalid K1 public key checksum/format")
    return comp


def pack_public_key_k1(pub_text: str) -> bytes:
    return b"\x00" + decode_eos_k1_public_key(pub_text)


def pack_updateauth_data(*, account: str, permission: str, parent: str, public_key: str) -> bytes:
    authority = b"".join(
        [
            struct.pack("<I", 1),
            pack_varuint32(1),
            pack_public_key_k1(public_key),
            struct.pack("<H", 1),
            pack_varuint32(0),
            pack_varuint32(0),
        ]
    )
    return b"".join([pack_name(account), pack_name(permission), pack_name(parent), authority])


def sign_and_push_action(
    *,
    rpc_url: str,
    key32: bytes,
    contract: str,
    action_name: str,
    action_data: bytes,
    actor: str,
    permission: str,
    expire_seconds: int = 60,
    timeout: float = 20.0,
    require_canonical_chain: bool = True,
    expected_chain_id: Optional[str] = None,
    ssl_context: Any = None,
    pq_signer: Optional[Callable[[bytes], str]] = None,
) -> dict[str, Any]:
    info = rpc_post(rpc_url, "/v1/chain/get_info", {}, timeout=timeout, ssl_context=ssl_context)
    chain_id = str(info["chain_id"]).lower()
    if expected_chain_id is not None:
        if chain_id != expected_chain_id.strip().lower():
            raise RuntimeError("refusing to sign for mismatched expected_chain_id")
    elif require_canonical_chain and chain_id != CANONICAL_CHAIN_ID:
        raise RuntimeError("refusing to sign for non-canonical chain_id")
    tapos_blk_id = str(info.get("last_irreversible_block_id") or info["head_block_id"])
    ref_num, ref_prefix = compute_tapos(tapos_blk_id)
    head_time = str(info["head_block_time"])
    if head_time.endswith("Z"):
        head_time = head_time[:-1] + "+00:00"
    elif "+" not in head_time[10:] and "-" not in head_time[10:]:
        head_time += "+00:00"
    from datetime import datetime

    expiration = int(datetime.fromisoformat(head_time).timestamp()) + int(expire_seconds)
    packed_action = pack_action(contract, action_name, actor, permission, action_data)
    packed_trx = pack_transaction(
        expiration_sec=expiration,
        ref_block_num=ref_num,
        ref_block_prefix=ref_prefix,
        packed_action=packed_action,
    )
    digest = hashlib.sha256(bytes.fromhex(chain_id) + packed_trx + b"\x00" * 32).digest()
    _sig65, sig_k1 = sign_digest_k1_canonical(key32, digest)
    signatures = [sig_k1]
    if pq_signer is not None:
        signatures.append(str(pq_signer(digest)))
    push_body = {
        "signatures": signatures,
        "compression": "none",
        "packed_context_free_data": "",
        "packed_trx": packed_trx.hex(),
    }
    return rpc_post(rpc_url, "/v1/chain/push_transaction", push_body, timeout=timeout, ssl_context=ssl_context)


def sign_and_push_submitbatch(
    *,
    rpc_url: str,
    key32: bytes,
    action_dict: dict[str, Any],
    expire_seconds: int = 60,
    timeout: float = 20.0,
    ssl_context: Any = None,
    pq_signer: Optional[Callable[[bytes], str]] = None,
) -> dict[str, Any]:
    generator = str(action_dict["generator"])
    return sign_and_push_action(
        rpc_url=rpc_url,
        key32=key32,
        contract="qrandom.para",
        action_name="submitbatch",
        action_data=pack_submitbatch_data(action_dict),
        actor=generator,
        permission="active",
        expire_seconds=expire_seconds,
        timeout=timeout,
        ssl_context=ssl_context,
        pq_signer=pq_signer,
    )


def sign_and_push_submitbatch2(
    *,
    rpc_url: str,
    key32: bytes,
    action_dict: dict[str, Any],
    contract: str = "qrandom.para",
    expire_seconds: int = 60,
    timeout: float = 20.0,
    ssl_context: Any = None,
    pq_signer: Optional[Callable[[bytes], str]] = None,
) -> dict[str, Any]:
    generator = str(action_dict["generator"])
    return sign_and_push_action(
        rpc_url=rpc_url,
        key32=key32,
        contract=contract,
        action_name="submitbatch2",
        action_data=pack_submitbatch2_data(action_dict),
        actor=generator,
        permission="active",
        expire_seconds=expire_seconds,
        timeout=timeout,
        ssl_context=ssl_context,
        pq_signer=pq_signer,
    )


def sign_and_push_submitbatch3(
    *,
    rpc_url: str,
    key32: bytes,
    action_dict: dict[str, Any],
    contract: str = "qrandom.para",
    expire_seconds: int = 60,
    timeout: float = 20.0,
    ssl_context: Any = None,
    pq_signer: Optional[Callable[[bytes], str]] = None,
) -> dict[str, Any]:
    owner = str(action_dict.get("owner") or action_dict["generator"])
    return sign_and_push_action(
        rpc_url=rpc_url,
        key32=key32,
        contract=contract,
        action_name="submitbatch3",
        action_data=pack_submitbatch3_data(action_dict),
        actor=owner,
        permission="active",
        expire_seconds=expire_seconds,
        timeout=timeout,
        ssl_context=ssl_context,
        pq_signer=pq_signer,
    )
