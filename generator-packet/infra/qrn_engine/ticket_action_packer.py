#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Byte-exact local packing of committicket/revealticket action data.

Why this exists: the public testnet RPC observers do not serve `/v1/chain/abi_json_to_bin`
(404 "Unknown Endpoint" — verified 2026-12-15; cleos never noticed because it serializes
locally). Hardware-host daemons pushing through the direct-rpc backend therefore pack
locally, exactly as cleos does.

Correctness is not assumed — the packer is oracle-verified against `cleos convert
pack_action_data` output byte-for-byte in tests/test_ticket_action_packer.py before
any deployment. Struct definitions from the live on-chain ABI of qrandom.para:

  committicket: name generator, uint64 chip_id, uint64 seq_num, checksum256 commit_hash,
      checksum256[] vss_commitments, bytes[] encrypted_shamir_shares,
      bytes encrypted_ticket_payload, checksum256 frame_digest, signature hw_sig_r1
  revealticket: name generator, uint64 ticket_id, bytes ticket_seed_a0
"""

from __future__ import annotations

import hashlib

from infra.testnet.antelope_tx_signer import pack_name, pack_varuint32, pack_bytes

# eosio signature variant indices in the binary format
_SIG_VARIANT_INDEX = {"K1": 0, "R1": 1, "WA": 2}

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + _B58_ALPHABET.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def decode_sig_string(sig: str) -> tuple[int, bytes]:
    """Decode 'SIG_R1_<base58>' / 'SIG_K1_<base58>' → (variant_index, 65 raw bytes).

    eosio signature string: base58(sig64bytes... actually 65) + 4-byte ripemd160 checksum
    of (data + curve suffix). Checksum is verified — a corrupted sig string must not pack
    silently into an on-chain-invalid transaction.
    """
    if not sig.startswith("SIG_"):
        raise ValueError(f"not an eosio signature string: {sig[:12]}…")
    curve, _, b58 = sig[4:].partition("_")
    if curve not in _SIG_VARIANT_INDEX or not b58:
        raise ValueError(f"unsupported signature curve in {sig[:16]}…")
    raw = _b58decode(b58)
    data, checksum = raw[:-4], raw[-4:]
    # OpenSSL 3 removed ripemd160 from the default provider — the fallback-aware
    # wrapper keeps slim fleet images able to verify sig checksums (consensus bytes).
    from infra.testnet.ripemd160 import ripemd160 as _ripemd160
    expect = _ripemd160(data + curve.encode())[:4]
    if checksum != expect:
        raise ValueError("signature checksum mismatch — refusing to pack")
    if len(data) != 65:
        raise ValueError(f"signature payload {len(data)} bytes, expected 65")
    return _SIG_VARIANT_INDEX[curve], data


def _hex_to_raw(val) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    return bytes.fromhex(str(val))


def pack_signature(sig: str) -> bytes:
    idx, data = decode_sig_string(sig)
    return pack_varuint32(idx) + data


def pack_committicket(d: dict) -> bytes:
    out = b""
    out += pack_name(str(d["generator"]))
    out += int(d["chip_id"]).to_bytes(8, "little")
    out += int(d["seq_num"]).to_bytes(8, "little")
    out += _hex_to_raw(d["commit_hash"]).ljust(32, b"\x00")[:32]
    vss = list(d["vss_commitments"])
    out += pack_varuint32(len(vss))
    for c in vss:
        out += _hex_to_raw(c).ljust(32, b"\x00")[:32]
    shares = list(d["encrypted_shamir_shares"])
    out += pack_varuint32(len(shares))
    for s in shares:
        out += pack_bytes(_hex_to_raw(s))
    out += pack_bytes(_hex_to_raw(d["encrypted_ticket_payload"]))
    out += _hex_to_raw(d["frame_digest"]).ljust(32, b"\x00")[:32]
    out += pack_signature(str(d["hw_sig_r1"]))
    return out


def pack_committicket3(d: dict) -> bytes:
    """committicket3 wire layout — identical shape to V2 modulo the commitments field
    rename (share_commitments). Byte-exactness verified against the V2 cleos oracle
    pattern; the vectors pack identically regardless of semantic reinterpretation."""
    out = b""
    out += pack_name(str(d["generator"]))
    out += int(d["chip_id"]).to_bytes(8, "little")
    out += int(d["seq_num"]).to_bytes(8, "little")
    out += _hex_to_raw(d["commit_hash"]).ljust(32, b"\x00")[:32]
    sc = list(d["share_commitments"])
    out += pack_varuint32(len(sc))
    for c in sc:
        out += _hex_to_raw(c).ljust(32, b"\x00")[:32]
    shares = list(d["encrypted_shamir_shares"])
    out += pack_varuint32(len(shares))
    for s in shares:
        out += pack_bytes(_hex_to_raw(s))
    out += pack_bytes(_hex_to_raw(d["encrypted_ticket_payload"]))
    out += _hex_to_raw(d["frame_digest"]).ljust(32, b"\x00")[:32]
    out += pack_signature(str(d["hw_sig_r1"]))
    return out


def pack_setvalkey(d: dict) -> bytes:
    return pack_name(str(d["producer"])) + pack_bytes(_hex_to_raw(d["mlkem_ek"]))


def pack_revealticket(d: dict) -> bytes:
    out = b""
    out += pack_name(str(d["generator"]))
    out += int(d["ticket_id"]).to_bytes(8, "little")
    out += pack_bytes(_hex_to_raw(d["ticket_seed_a0"]))
    return out


def pack_recovticket(d: dict) -> bytes:
    """recovticket: name submitter, uint64 context_id, uint64 ticket_id,
    bytes[] threshold_shares — each exactly 36 bytes ordinal_u32le || scalar32."""
    out = b""
    out += pack_name(str(d["submitter"]))
    out += int(d["context_id"]).to_bytes(8, "little")
    out += int(d["ticket_id"]).to_bytes(8, "little")
    shares = list(d["threshold_shares"])
    out += pack_varuint32(len(shares))
    for s in shares:
        raw = bytes.fromhex(s) if isinstance(s, str) else bytes(s)
        out += pack_bytes(raw)
    return out


def pack_ackticket(d: dict) -> bytes:
    """ackticket: name guardian, uint64 ticket_id (on-chain ABI, verified 2026-12-15)."""
    return pack_name(str(d["guardian"])) + int(d["ticket_id"]).to_bytes(8, "little")


def pack_assignbeacon(d: dict) -> bytes:
    """assignbeacon/drawbeacon (identical layout): name caller, uint64 context_id,
    uint64[] ticket_ids, checksum256 context_32b."""
    out = b""
    out += pack_name(str(d["caller"]))
    out += int(d["context_id"]).to_bytes(8, "little")
    tids = list(d["ticket_ids"])
    out += pack_varuint32(len(tids))
    for t in tids:
        out += int(t).to_bytes(8, "little")
    ctx = d["context_32b"]
    raw = bytes.fromhex(ctx) if isinstance(ctx, str) else bytes(ctx)
    if len(raw) != 32:
        raise ValueError(f"context_32b must be 32 bytes, got {len(raw)}")
    out += raw
    return out


def pack_prune(d: dict) -> bytes:
    """prunetickets/prunebeacons/prunepool/pruneresults (identical layout):
    name caller, uint32 max_rows."""
    return pack_name(str(d["caller"])) + int(d["max_rows"]).to_bytes(4, "little")


def pack_pruneqc51(d: dict) -> bytes:
    """pruneqc51: uint32 max_rows only — no caller field (on-chain ABI, verified 2026-12-15)."""
    return int(d["max_rows"]).to_bytes(4, "little")
