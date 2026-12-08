# SPDX-License-Identifier: Apache-2.0
"""Unsigned EEP-7 v2 (`esr://`) URI Builder & Public Key Validator (`sp8de_cli/esr.py`).

Supports Zero-Key-Visibility unsigned signing requests across:
  - `transfer`     (`eosio.token::transfer`)
  - `stake`        (`eosio.token::transfer` to `qrandom.para` / `paradice.app` / `spade.gov`)
  - `buy-credits`  (`eosio.token::transfer` for prepaid non-transferable utility credits with stable utility pricing)
  - `authsession`  (`@spade.play` ephemeral gameplay session `TTL <= 7200s`, `0` transfer rights)
  - `launch-table` (`createtable` across `EntropyPoolMode` `0..3` + Quarter-Kelly `max_exposure_bps <= 2500`)
  - `approve-dev`  (`approvedev` across `EntropyPoolMode` `0..3`, including `82B` `SP8DE_POOL_DEV_V1` salted commitment)
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
from typing import Any, Dict, List, Optional, Tuple
import zlib

from sp8de_cli import CANONICAL_CHAIN_ID, UTILITY_CREDIT_MODEL

ACCOUNT_NAME_RX = re.compile(r"^[a-z1-5.]{1,12}$")
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}

ENTROPY_POOL_MODES: Dict[int, str] = {
    0: "PUBLIC_REPUTATION_POOL",
    1: "OWN_DEVICES_ONLY",
    2: "FRIENDS_AND_FAMILY_QUORUM",
    3: "HYBRID_PUBLIC_XOR_FRIENDS",
}

MIN_PUBLIC_REP_STAKED_UNITS: int = 1_000_000_000  # 100,000.0000 SPX
MIN_PUBLIC_REP_QUALITY_BPS: int = 9500


def b58decode(encoded: str) -> bytes:
    num = 0
    for ch in encoded:
        if ch not in _B58_MAP:
            raise ValueError(f"Invalid Base58 character {ch!r}")
        num = num * 58 + _B58_MAP[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    leading_zeros = 0
    for ch in encoded:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    return (b"\x00" * leading_zeros) + raw


def verify_and_decode_antelope_pubkey(pubkey: str) -> Dict[str, Any]:
    """Validate RIPEMD-160 checksum of `PUB_R1_`, `PUB_K1_`, or legacy `EOS` public key (zero private keys)."""
    cleaned = str(pubkey or "").strip()
    if not cleaned:
        raise ValueError("Public key cannot be empty")
    if cleaned.startswith(("5H", "5J", "5K", "PVT_", "PW5")):
        raise ValueError("Private keys are strictly forbidden; supply a PUB_R1_/PUB_K1_/EOS public key only")

    if cleaned.startswith("PUB_R1_"):
        curve = "R1"
        type_tag = 1
        body_b58 = cleaned[7:]
        suffix = b"R1"
    elif cleaned.startswith("PUB_K1_"):
        curve = "K1"
        type_tag = 0
        body_b58 = cleaned[7:]
        suffix = b"K1"
    elif cleaned.startswith("EOS"):
        curve = "K1"
        type_tag = 0
        body_b58 = cleaned[3:]
        suffix = b""
    else:
        raise ValueError(f"Unsupported public key prefix in {cleaned[:10]!r} (expected PUB_R1_, PUB_K1_, or EOS)")

    raw = b58decode(body_b58)
    if len(raw) != 37:
        raise ValueError(f"Invalid decoded public key length {len(raw)} (expected 37 bytes)")
    pub33, checksum4 = raw[:33], raw[33:]
    if pub33[0] not in (0x02, 0x03):
        raise ValueError("Public key must be a 33-byte compressed SEC1 point (0x02/0x03 prefix)")

    digest = hashlib.new("ripemd160", pub33 + suffix).digest()[:4]
    if digest != checksum4:
        raise ValueError("Invalid Antelope public key RIPEMD-160 checksum (possible typo)")

    return {
        "valid": True,
        "public_key": cleaned,
        "curve": curve,
        "abi_type_tag": type_tag,
        "compressed_33b": pub33,
        "abi_bytes_34b": bytes([type_tag]) + pub33,
    }


def name_to_u64(name: str) -> int:
    cleaned = str(name or "").strip()
    if not ACCOUNT_NAME_RX.fullmatch(cleaned) or cleaned.startswith(".") or cleaned.endswith("."):
        raise ValueError(f"Invalid Antelope account/action name: {name!r}")

    def _char_sym(c: str) -> int:
        if "a" <= c <= "z":
            return (ord(c) - ord("a")) + 6
        if "1" <= c <= "5":
            return (ord(c) - ord("1")) + 1
        return 0

    value = 0
    for idx in range(min(len(cleaned), 12)):
        sym = _char_sym(cleaned[idx]) & 0x1F
        value |= sym << (64 - 5 * (idx + 1))
    if len(cleaned) == 13:
        value |= _char_sym(cleaned[12]) & 0x0F
    return value


def varuint32(val: int) -> bytes:
    out = bytearray()
    v = int(val) & 0xFFFFFFFF
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def pack_string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return varuint32(len(raw)) + raw


def encode_symbol_code(symbol: str = "SPX", precision: int = 4) -> int:
    sym = str(symbol or "SPX").strip().upper()
    if sym not in ("SPAX", "SPX", "QRC"):
        raise ValueError(f"Unsupported symbol {symbol!r}; expected SPAX, SPX, or QRC")
    code = int(precision) & 0xFF
    for i, ch in enumerate(sym):
        code |= ord(ch) << (8 * (i + 1))
    return code


def parse_spx_units(amount_spx: str | int, *, symbol: str = "SPX") -> Tuple[int, str]:
    sym = str(symbol or "SPX").strip().upper()
    if sym not in ("SPAX", "SPX", "QRC"):
        raise ValueError(f"Unsupported symbol {symbol!r}; expected SPAX, SPX, or QRC")
    if isinstance(amount_spx, int) and not isinstance(amount_spx, bool):
        units = int(amount_spx) * 10_000
    else:
        amt = str(amount_spx or "").strip().upper().replace(",", "")
        for suffix in ("SPAX", "SPX", "QRC"):
            if amt.endswith(suffix):
                amt = amt[: -len(suffix)].strip()
                break
        if not re.fullmatch(r"\d+(?:\.\d{1,4})?", amt):
            raise ValueError(f"Invalid {sym} amount {amount_spx!r} (expected e.g. '25.0000' or '100000.0000 {sym}')")
        if "." in amt:
            whole, frac = amt.split(".", 1)
            units = int(whole) * 10_000 + int(frac.ljust(4, "0"))
        else:
            units = int(amt) * 10_000
    if units <= 0:
        raise ValueError(f"{sym} amount must be > 0")
    formatted = f"{units // 10_000}.{units % 10_000:04d} {sym}"
    return units, formatted


def parse_hex32(hex_value: str, *, field_name: str = "checksum256") -> bytes:
    cleaned = str(hex_value or "").strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[7:]
    elif cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned:
        return b"\x00" * 32
    if not re.fullmatch(r"[0-9a-f]{64}", cleaned):
        raise ValueError(f"Invalid {field_name}: expected 64 hex characters")
    return bytes.fromhex(cleaned)


def compute_pool_dev_commitment_v1(table_salt_32b: bytes, pub_r1_33b: bytes) -> bytes:
    """Compute exact 82-byte `SP8DE_POOL_DEV_V1` vendor-unlinkable device commitment (`G-UNLINK`)."""
    if len(table_salt_32b) != 32:
        raise ValueError("table_salt_32b must be 32 bytes")
    if len(pub_r1_33b) != 33 or pub_r1_33b[0] not in (0x02, 0x03):
        raise ValueError("pub_r1_33b must be 33-byte compressed P-256 public key")
    preimage = b"SP8DE_POOL_DEV_V1" + table_salt_32b + pub_r1_33b
    assert len(preimage) == 82
    return hashlib.sha256(preimage).digest()


def encode_eep7_single_action_esr(
    *,
    contract: str,
    action: str,
    actor: str,
    permission: str = "active",
    action_data: bytes,
    chain_id: str = CANONICAL_CHAIN_ID,
) -> str:
    """Encode a canonical EEP-7 v2 binary `esr://` URI (zlib raw deflate, broadcast=1, unsigned)."""
    action_bin = (
        struct.pack("<QQ", name_to_u64(contract), name_to_u64(action))
        + varuint32(1)
        + struct.pack("<QQ", name_to_u64(actor), name_to_u64(permission))
        + varuint32(len(action_data))
        + action_data
    )
    chain_bytes = bytes.fromhex(chain_id.strip().lower())
    if len(chain_bytes) != 32:
        raise ValueError("chain_id must be 32 bytes (64 hex chars)")
    esr_raw = b"\x01" + chain_bytes + b"\x00" + action_bin + b"\x01\x00\x00"
    comp = zlib.compressobj(level=9, wbits=-15)
    deflated = comp.compress(esr_raw) + comp.flush()
    header = bytes([2 | (1 << 7)])
    encoded = base64.urlsafe_b64encode(header + deflated).decode("ascii").rstrip("=")
    return f"esr://{encoded}"


def build_transfer_esr(
    *,
    from_account: str,
    to_account: str,
    amount_spx: str | int,
    memo: str = "",
    token_contract: str = "eosio.token",
    symbol: str = "SPX",
    chain_id: str = CANONICAL_CHAIN_ID,
) -> Dict[str, Any]:
    units, formatted_qty = parse_spx_units(amount_spx, symbol=symbol)
    memo_bytes = memo.encode("utf-8")
    if len(memo_bytes) > 256:
        raise ValueError("Memo must be <= 256 UTF-8 bytes")
    symbol_code = encode_symbol_code(symbol, 4)
    action_data = (
        struct.pack("<QQqQ", name_to_u64(from_account), name_to_u64(to_account), units, symbol_code)
        + varuint32(len(memo_bytes))
        + memo_bytes
    )
    uri = encode_eep7_single_action_esr(
        contract=token_contract,
        action="transfer",
        actor=from_account,
        permission="active",
        action_data=action_data,
        chain_id=chain_id,
    )
    return {
        "ok": True,
        "intent": "transfer",
        "unsigned": True,
        "chain_id": chain_id.lower(),
        "contract": token_contract,
        "action": "transfer",
        "actor": from_account,
        "permission": "active",
        "to": to_account,
        "quantity": formatted_qty,
        "units": units,
        "memo": memo,
        "esr_uri": uri,
        "custody_note": "Unsigned EEP-7 v2 request — sign out-of-band in Anchor or Quantra Hub (zero private keys).",
    }


def build_stake_esr(
    *,
    from_account: str,
    amount_spx: str | int = "100000.0000",
    target: str = "generator",
    vault_id: int = 1,
    to_account: Optional[str] = None,
    memo: Optional[str] = None,
    symbol: str = "SPX",
    chain_id: str = CANONICAL_CHAIN_ID,
) -> Dict[str, Any]:
    tgt = target.strip().lower()
    if to_account and memo is not None:
        dest, actual_memo = to_account, memo
    elif tgt in ("generator", "qrng", "qcicada"):
        dest, actual_memo = to_account or "qrandom.para", memo if memo is not None else "gen_stake"
    elif tgt in ("vault_bond", "creator_bond"):
        dest, actual_memo = to_account or "paradice.app", memo if memo is not None else f"vault_bond:{max(1, int(vault_id))}"
    elif tgt in ("vault_back", "backer_stake", "bot"):
        dest, actual_memo = to_account or "paradice.app", memo if memo is not None else f"vault_back:{max(1, int(vault_id))}"
    elif tgt in ("gov", "governance"):
        dest, actual_memo = to_account or "spade.gov", memo if memo is not None else "gov_stake"
    else:
        raise ValueError(f"Unsupported stake target {target!r}; choose generator, vault_bond, vault_back, or gov")

    res = build_transfer_esr(
        from_account=from_account,
        to_account=dest,
        amount_spx=amount_spx,
        memo=actual_memo,
        symbol=symbol,
        chain_id=chain_id,
    )
    res["intent"] = "stake"
    res["stake_target"] = tgt
    return res


def build_buy_credits_esr(
    *,
    from_account: str,
    amount_spx: str | int = "10.0000",
    credit_contract: str = "qrandom.para",
    memo: str = "buy_credits",
    symbol: str = "SPX",
    chain_id: str = CANONICAL_CHAIN_ID,
) -> Dict[str, Any]:
    res = build_transfer_esr(
        from_account=from_account,
        to_account=credit_contract,
        amount_spx=amount_spx,
        memo=memo,
        symbol=symbol,
        chain_id=chain_id,
    )
    res["intent"] = "buy-credits"
    res["credit_model"] = UTILITY_CREDIT_MODEL
    res["custody_note"] = (
        f"Purchases account-bound {UTILITY_CREDIT_MODEL} via `{credit_contract}` "
        "(unsigned EEP-7 v2 request; zero private keys)."
    )
    return res


def build_authsession_esr(
    *,
    player: str,
    table_id: int,
    session_pubkey: str,
    ttl_sec: int = 3600,
    max_bet_spx: str | int = "50.0000",
    contract: str = "spade.roul",
    seat_idx: Optional[int] = None,
    chain_id: str = CANONICAL_CHAIN_ID,
) -> Dict[str, Any]:
    if ttl_sec <= 0 or ttl_sec > 7200:
        raise ValueError("ttl_sec must be in 1..7200 (@spade.play 2-hour session ceiling)")
    if table_id < 0:
        raise ValueError("table_id must be >= 0")

    pk_info = verify_and_decode_antelope_pubkey(session_pubkey)
    if pk_info["curve"] != "R1":
        raise ValueError("@spade.play session key must be a compressed NIST P-256 PUB_R1_ public key")

    max_bet_units, max_bet_fmt = parse_spx_units(max_bet_spx)
    if contract == "paradice.app" or seat_idx is not None:
        seat = 0 if seat_idx is None else int(seat_idx)
        if not (0 <= seat <= 8):
            raise ValueError("seat_idx must be in 0..8")
        action_data = (
            struct.pack("<QQB", name_to_u64(player), int(table_id), seat)
            + pk_info["abi_bytes_34b"]
            + struct.pack("<I", int(ttl_sec))
        )
    else:
        action_data = (
            struct.pack("<QQ", name_to_u64(player), int(table_id))
            + pk_info["abi_bytes_34b"]
            + struct.pack("<Iq", int(ttl_sec), max_bet_units)
        )

    uri = encode_eep7_single_action_esr(
        contract=contract,
        action="authsession",
        actor=player,
        permission="active",
        action_data=action_data,
        chain_id=chain_id,
    )
    return {
        "ok": True,
        "intent": "authsession",
        "unsigned": True,
        "chain_id": chain_id.lower(),
        "contract": contract,
        "action": "authsession",
        "player": player,
        "table_id": int(table_id),
        "session_pubkey": pk_info["public_key"],
        "session_permission": "spade.play",
        "ttl_sec": int(ttl_sec),
        "max_bet_spx": max_bet_fmt,
        "transfer_rights": 0,
        "esr_uri": uri,
        "custody_note": (
            "Authorizes ephemeral @spade.play gameplay key (TTL <= 7200s, zero token transfer/withdraw authority)."
        ),
    }


def _pack_table_entropy_policy(
    *,
    pool_mode: int,
    min_quorum_k: int,
    salt_is_committed: bool,
    table_salt_32b: bytes,
    approved_devices_packed: Sequence[bytes] = (),
) -> bytes:
    if pool_mode not in ENTROPY_POOL_MODES:
        raise ValueError(f"pool_mode must be in 0..3, got {pool_mode}")
    if min_quorum_k < 1 or min_quorum_k > 16:
        raise ValueError("min_quorum_k must be in 1..16")

    min_staked = MIN_PUBLIC_REP_STAKED_UNITS if pool_mode in (0, 3) else 0
    min_quality = MIN_PUBLIC_REP_QUALITY_BPS if pool_mode in (0, 3) else 0
    header = struct.pack(
        "<BqHB?",
        int(pool_mode),
        int(min_staked),
        int(min_quality),
        int(min_quorum_k),
        bool(salt_is_committed),
    )
    return (
        header
        + table_salt_32b
        + struct.pack("<Q", 0)
        + varuint32(len(approved_devices_packed))
        + b"".join(approved_devices_packed)
    )


def build_launch_table_esr(
    *,
    owner: str,
    contract: str = "spade.roul",
    pool_mode: int = 0,
    min_bet_spx: str | int = "1.0000",
    max_bet_spx: str | int = "100.0000",
    initial_vault_spx: str | int = "10000.0000",
    max_exposure_bps: int = 2500,
    la_partage: bool = True,
    min_quorum_k: int = 1,
    table_salt_hex: str = "",
    device_pubkey: Optional[str] = None,
    device_label: str = "primary-qcicada",
    chain_id: str = CANONICAL_CHAIN_ID,
) -> Dict[str, Any]:
    if pool_mode not in ENTROPY_POOL_MODES:
        raise ValueError(f"Invalid EntropyPoolMode {pool_mode}; expected 0..3")
    if not (1 <= int(max_exposure_bps) <= 2500):
        raise ValueError("max_exposure_bps must be in 1..2500 (Quarter-Kelly solvency cap)")

    min_bet_u, min_bet_fmt = parse_spx_units(min_bet_spx)
    max_bet_u, max_bet_fmt = parse_spx_units(max_bet_spx)
    vault_u, vault_fmt = parse_spx_units(initial_vault_spx)
    if max_bet_u < min_bet_u:
        raise ValueError("max_bet_spx must be >= min_bet_spx")

    salt_bytes = parse_hex32(table_salt_hex, field_name="table_salt")
    salt_committed = salt_bytes != (b"\x00" * 32) and pool_mode in (2, 3)

    packed_devs: List[bytes] = []
    dev_summary: Optional[Dict[str, Any]] = None
    if device_pubkey:
        pk_info = verify_and_decode_antelope_pubkey(device_pubkey)
        if pk_info["curve"] != "R1":
            raise ValueError("Pool device public key must be compressed PUB_R1_")
        is_salted = pool_mode in (2, 3) and salt_bytes != (b"\x00" * 32)
        if is_salted:
            comm = compute_pool_dev_commitment_v1(salt_bytes, pk_info["compressed_33b"])
            onchain_pk_34b = b"\x00" + (b"\x00" * 33)
        else:
            comm = b"\x00" * 32
            onchain_pk_34b = pk_info["abi_bytes_34b"]
        dev_bin = (
            struct.pack("<B", 0)
            + pack_string(device_label[:48])
            + struct.pack("<?", is_salted)
            + onchain_pk_34b
            + comm
            + struct.pack("<?", True)
        )
        packed_devs.append(dev_bin)
        dev_summary = {
            "label": device_label[:48],
            "is_salted": is_salted,
            "commitment_sha256": f"sha256:{comm.hex()}" if is_salted else None,
        }

    policy_bin = _pack_table_entropy_policy(
        pool_mode=pool_mode,
        min_quorum_k=min_quorum_k,
        salt_is_committed=salt_committed,
        table_salt_32b=salt_bytes,
        approved_devices_packed=packed_devs,
    )
    zero_rake_bps = 0
    if contract in ("spade.arcade", "spade.bj21", "spade.chess"):
        action_data = (
            struct.pack(
                "<QqqHHq",
                name_to_u64(owner),
                min_bet_u,
                max_bet_u,
                int(max_exposure_bps),
                zero_rake_bps,
                vault_u,
            )
            + policy_bin
        )
    else:
        action_data = (
            struct.pack(
                "<Q?qqHHq",
                name_to_u64(owner),
                bool(la_partage),
                min_bet_u,
                max_bet_u,
                int(max_exposure_bps),
                zero_rake_bps,
                vault_u,
            )
            + policy_bin
        )
    uri = encode_eep7_single_action_esr(
        contract=contract,
        action="createtable",
        actor=owner,
        permission="active",
        action_data=action_data,
        chain_id=chain_id,
    )
    return {
        "ok": True,
        "intent": "launch-table",
        "unsigned": True,
        "chain_id": chain_id.lower(),
        "contract": contract,
        "action": "createtable",
        "owner": owner,
        "entropy_pool_mode": int(pool_mode),
        "entropy_pool_mode_name": ENTROPY_POOL_MODES[int(pool_mode)],
        "min_quorum_k": int(min_quorum_k),
        "min_bet_spx": min_bet_fmt,
        "max_bet_spx": max_bet_fmt,
        "initial_vault_spx": vault_fmt,
        "max_exposure_bps": int(max_exposure_bps),
        "la_partage": bool(la_partage),
        "initial_device": dev_summary,
        "credit_model": UTILITY_CREDIT_MODEL,
        "esr_uri": uri,
        "custody_note": "Unsigned EEP-7 v2 createtable request — sign out-of-band in Anchor or Quantra Hub.",
    }


def build_approve_dev_esr(
    *,
    owner: str,
    table_id: int,
    contract: str = "spade.roul",
    pool_mode: int = 1,
    label: str = "friend-qcicada-01",
    pubkey_r1: Optional[str] = None,
    table_salt_hex: str = "",
    commitment_hex: str = "",
    salted: Optional[bool] = None,
    new_min_quorum_k: int = 1,
    chain_id: str = CANONICAL_CHAIN_ID,
) -> Dict[str, Any]:
    if pool_mode not in ENTROPY_POOL_MODES:
        raise ValueError(f"Invalid EntropyPoolMode {pool_mode}; expected 0..3")
    if table_id < 0:
        raise ValueError("table_id must be >= 0")
    if not (1 <= int(new_min_quorum_k) <= 16):
        raise ValueError("new_min_quorum_k must be in 1..16")

    clean_label = str(label or "qcicada-dev")[:48]
    use_salted = bool(salted) if salted is not None else (pool_mode in (2, 3))
    if use_salted and pool_mode not in (2, 3):
        raise ValueError("Salted SP8DE_POOL_DEV_V1 commitments are valid only for EntropyPoolMode 2 or 3")

    if use_salted:
        if commitment_hex.strip():
            comm_32b = parse_hex32(commitment_hex, field_name="commitment")
            if comm_32b == (b"\x00" * 32):
                raise ValueError("Salted commitment cannot be all zeros")
        else:
            if not pubkey_r1:
                raise ValueError("Salted approve-dev requires either --commitment or (--pubkey + --table-salt)")
            pk_info = verify_and_decode_antelope_pubkey(pubkey_r1)
            if pk_info["curve"] != "R1":
                raise ValueError("Salted SP8DE_POOL_DEV_V1 requires a compressed PUB_R1_ public key")
            salt_32b = parse_hex32(table_salt_hex, field_name="table_salt")
            if salt_32b == (b"\x00" * 32):
                raise ValueError("Salted SP8DE_POOL_DEV_V1 requires a non-zero 32-byte --table-salt")
            comm_32b = compute_pool_dev_commitment_v1(salt_32b, pk_info["compressed_33b"])
        onchain_pk_34b = b"\x00" + (b"\x00" * 33)
        pub_out: Optional[str] = None
    else:
        if not pubkey_r1:
            raise ValueError("Plaintext approve-dev (mode 0/1) requires --pubkey PUB_R1_...")
        pk_info = verify_and_decode_antelope_pubkey(pubkey_r1)
        if pk_info["curve"] != "R1":
            raise ValueError("Approved pool device must use a compressed PUB_R1_ key")
        comm_32b = b"\x00" * 32
        onchain_pk_34b = pk_info["abi_bytes_34b"]
        pub_out = pk_info["public_key"]

    action_data = (
        struct.pack("<QQ", name_to_u64(owner), int(table_id))
        + pack_string(clean_label)
        + struct.pack("<?", use_salted)
        + onchain_pk_34b
        + comm_32b
        + struct.pack("<B", int(new_min_quorum_k))
    )
    uri = encode_eep7_single_action_esr(
        contract=contract,
        action="approvedev",
        actor=owner,
        permission="active",
        action_data=action_data,
        chain_id=chain_id,
    )
    return {
        "ok": True,
        "intent": "approve-dev",
        "unsigned": True,
        "chain_id": chain_id.lower(),
        "contract": contract,
        "action": "approvedev",
        "owner": owner,
        "table_id": int(table_id),
        "label": clean_label,
        "entropy_pool_mode": int(pool_mode),
        "entropy_pool_mode_name": ENTROPY_POOL_MODES[int(pool_mode)],
        "is_salted": use_salted,
        "pubkey_r1": pub_out,
        "commitment_sha256": f"sha256:{comm_32b.hex()}" if use_salted else None,
        "domain_tag": "SP8DE_POOL_DEV_V1 (82B)" if use_salted else "PLAINTEXT_PUB_R1",
        "new_min_quorum_k": int(new_min_quorum_k),
        "esr_uri": uri,
        "custody_note": (
            "Vendor-unlinkable 82-byte SP8DE_POOL_DEV_V1 commitment (plaintext PUB_R1 omitted on-chain)."
            if use_salted
            else "Unsigned EEP-7 v2 approvedev request — sign out-of-band in Anchor or Quantra Hub."
        ),
    }


def build_chess_start_esr(
    *,
    player: str,
    stake_spx: str | int,
    table_id: int = 1,
    game_mode: int = 0,
    bet_side: int = 0,
    shares_commit_hex: str = "",
    contract: str = "spade.chess",
    permission: str = "spade.play",
    chain_id: str = CANONICAL_CHAIN_ID,
) -> Dict[str, Any]:
    """Build an unsigned EEP-7 v2 `esr://` URI for `spade.chess::startchess` (`58B` ABI payload)."""
    if int(table_id) <= 0:
        raise ValueError("table_id must be >= 1")
    if int(game_mode) not in (0, 1):
        raise ValueError("game_mode must be 0 (HUMAN_VS_AI) or 1 (AI_VS_AI)")
    if int(bet_side) not in (0, 1, 2):
        raise ValueError("bet_side must be 0 (WHITE), 1 (BLACK), or 2 (DRAW)")
    if int(game_mode) == 0 and int(bet_side) == 2:
        raise ValueError("DRAW bet_side is only selectable in AI_VS_AI mode")
    if permission == "owner":
        raise ValueError("startchess must never use @owner authority")

    wager_units, wager_fmt = parse_spx_units(stake_spx, symbol="SPX")
    shares_commit_32b = parse_hex32(shares_commit_hex, field_name="shares_commit")
    action_data = (
        struct.pack(
            "<QQBBq",
            name_to_u64(player),
            int(table_id),
            int(game_mode),
            int(bet_side),
            int(wager_units),
        )
        + shares_commit_32b
    )
    assert len(action_data) == 58
    payload_hash_32b = hashlib.sha256(
        b"SP8DE_CHESS_BET_V1"
        + struct.pack("<BBq", int(game_mode), int(bet_side), int(wager_units))
        + shares_commit_32b
    ).hexdigest()

    uri = encode_eep7_single_action_esr(
        contract=contract,
        action="startchess",
        actor=player,
        permission=permission,
        action_data=action_data,
        chain_id=chain_id,
    )
    return {
        "ok": True,
        "intent": "startchess",
        "unsigned": True,
        "chain_id": chain_id.lower(),
        "contract": contract,
        "action": "startchess",
        "player": player,
        "permission": permission,
        "table_id": int(table_id),
        "game_mode": int(game_mode),
        "bet_side": int(bet_side),
        "wager_units": wager_units,
        "wager_spx": wager_fmt,
        "payload_hash_sha256": f"sha256:{payload_hash_32b}",
        "esr_uri": uri,
        "custody_note": "Unsigned EEP-7 v2 spade.chess::startchess request (@spade.play gameplay scope, zero private keys).",
    }

