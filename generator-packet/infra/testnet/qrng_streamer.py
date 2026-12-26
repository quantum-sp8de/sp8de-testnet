"""Unified Cross-Platform QCicada -> `qrandom.para::submitbatch` Streamer (`infra/testnet/qrng_streamer.py`).

Consolidates both Linux and Windows QCicada hardware streamer
implementations into a single parameterized, reboot-resilient daemon with automatic on-chain
`last_seq_num` reconciliation.

Transport modes (`--mode`):
  - `direct-cleos`:      Pushes directly via local Antelope Spring `cleos` + `keosd`.
  - `direct-rpc`:        Packs/signs the Antelope transaction locally from `--account-key-file` and pushes RPC.
  - `gcloud-iap-batch`:  Batches signed JSONL actions and flushes via `gcloud compute ssh --tunnel-through-iap`.
  - `local-queue`:       Writes signed JSONL actions to `--local-queue` for an external SSH/tailnet pusher.

Security Invariant (`HR-01`):
  - The stick key stays OTP-locked inside silicon (`0x51` read-only frames).
  - The host `enclave_key.pem` (mode `0600`) signs `SP8DE_QCICADA_SUBMISSION_V1` digests locally and never leaves disk.
  - Zero private keys appear in CLI arguments, logs, or network payloads.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import threading
import time
from typing import Optional

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

import math
import stat
from collections import Counter

from infra.devreg.hsm_signer import (
    P256_ORDER,
    p256_pubkey_to_raw64,
    validate_p256_raw_pubkey,
)
from infra.devreg.hsm_signer import parse_serial_int
from infra.devreg.two_tier_registry import SafeQCicadaSession, eosio_name_to_u64, raw64_sig_to_compact_eos_r1
from infra.testnet.antelope_tx_signer import CANONICAL_CHAIN_ID
from infra.testnet.tls_http import json_request, make_verified_ssl_context

SUBMITBATCH_ABI_KEYS = ("generator", "seq_num", "values", "frame_digest", "hw_sig_r1")
SUBMITBATCH2_ABI_KEYS = ("generator", "seq_num", "values", "qc51_frame_32b", "qc51_stick_sig_r1", "hw_sig_r1")
SUBMITBATCH3_ABI_KEYS = ("generator", "seq_num", "qc51_frame_96b", "enclave_sig_r1")
BATCH_HW_DOMAIN_V2 = b"SP8DE_QCICADA_SUBMISSION_V2"
BATCH_V3_DOMAIN = b"SP8DE_BATCH_V3:"
RANDPOOL_V3_DOMAIN = b"SP8DE_RANDPOOL_V3:"
MAX_RANDPOOL_ROWS = 4096
DEFAULT_PACE_WATERMARK = 3584
DEFAULT_PACE_INTERVAL_SEC = 15.0
DEFAULT_BASE_BACKOFF_SEC = 10.0
DEFAULT_MAX_BACKOFF_SEC = 60.0
DEFAULT_MAX_LOCAL_QUEUE_LINES = 64
POOL_CAPACITY_ERR_MARKERS = (
    "randpool bounded ram capacity",
    "consume or prunepool first",
)


def is_pool_capacity_error(err_text: str) -> bool:
    """Return True when the contract rejected a push due to `MAX_RANDPOOL_ROWS = 4096` backpressure."""
    lower = (err_text or "").lower()
    return any(marker in lower for marker in POOL_CAPACITY_ERR_MARKERS)


def compute_capacity_backoff_sec(
    consecutive_full: int,
    *,
    base_backoff_sec: float = DEFAULT_BASE_BACKOFF_SEC,
    max_backoff_sec: float = DEFAULT_MAX_BACKOFF_SEC,
) -> float:
    """Compute bounded exponential backoff (10s -> 20s -> 40s -> 60s) when `randpool` is at capacity."""
    base = max(1.0, float(base_backoff_sec))
    cap = max(base, float(max_backoff_sec))
    exp = min(8, max(0, int(consecutive_full) - 1))
    return min(cap, base * (2 ** exp))


def compute_effective_interval(
    *,
    base_interval: float,
    unconsumed_count: int = 0,
    active_pool_rows: int = 0,
    pace_watermark: int = DEFAULT_PACE_WATERMARK,
    pace_interval: float = DEFAULT_PACE_INTERVAL_SEC,
) -> float:
    """Throttle production interval once `randpool` crosses `pace_watermark` (default 87.5% of 4096)."""
    eff_base = max(0.5, float(base_interval))
    if pace_watermark > 0 and max(int(unconsumed_count), int(active_pool_rows)) >= int(pace_watermark):
        return max(eff_base, float(pace_interval))
    return eff_base


def append_bounded_queue_line(
    queue_file: pathlib.Path,
    line: str,
    *,
    max_lines: int = DEFAULT_MAX_LOCAL_QUEUE_LINES,
) -> int:
    """Append a JSONL frame to `queue_file` and atomically bound retention to `max_lines` newest entries."""
    queue_file.parent.mkdir(parents=True, exist_ok=True)
    clean_line = line.rstrip("\r\n") + "\n"
    cap = int(max_lines)
    if cap <= 0:
        with queue_file.open("a", encoding="utf-8", newline="\n") as qf:
            qf.write(clean_line)
        return -1

    existing: list[str] = []
    if queue_file.is_file():
        try:
            existing = [ln for ln in queue_file.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        except OSError:
            existing = []
    existing.append(line.rstrip("\r\n"))
    if len(existing) <= cap:
        with queue_file.open("a", encoding="utf-8", newline="\n") as qf:
            qf.write(clean_line)
        return len(existing)

    retained = existing[-cap:]
    tmp_file = queue_file.with_name(f".{queue_file.name}.{os.getpid()}.tmp")
    tmp_file.write_text("".join(ln + "\n" for ln in retained), encoding="utf-8", newline="\n")
    os.replace(tmp_file, queue_file)
    return len(retained)


class SP80090BHealthGate:
    """Continuous NIST SP 800-90B (Section 4.4) RCT + APT + min-entropy gate (fail-closed).

    Calibrated at conservative H_min = 4.0 bits/byte, false-positive alpha = 2^-20:
      - Repetition Count Test (RCT): cutoff C_rct = 1 + ceil(20 / 4.0) = 6 identical consecutive bytes.
      - Adaptive Proportion Test (APT): window W = 512 bytes, binomial cutoff C_apt = 65 occurrences
        of the window-leading byte.
      - Per-frame 32B sanity gate: >= 12 distinct bytes, max single-byte count <= 8, bit ones in [64, 192],
        and empirical min-entropy >= 2.0 bits/byte.
    """

    RCT_CUTOFF_BYTES: int = 6
    APT_WINDOW_BYTES: int = 512
    APT_CUTOFF_COUNT: int = 65

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rct_last_byte: Optional[int] = None
        self._rct_run_len: int = 0
        self._apt_anchor_byte: Optional[int] = None
        self._apt_window_pos: int = 0
        self._apt_match_count: int = 0
        self._frames_checked: int = 0
        self._failures_total: int = 0

    @property
    def failures_total(self) -> int:
        with self._lock:
            return self._failures_total

    @staticmethod
    def check_single_frame_32b(frame_32b: bytes) -> None:
        if not isinstance(frame_32b, (bytes, bytearray)) or len(frame_32b) != 32:
            raise ValueError("QCicada 0x51 frame must be exact 32 bytes")
        raw = bytes(frame_32b)
        # Immediate in-frame RCT check (cutoff = 6 identical consecutive bytes)
        run = 1
        for idx in range(1, 32):
            if raw[idx] == raw[idx - 1]:
                run += 1
                if run >= SP80090BHealthGate.RCT_CUTOFF_BYTES:
                    raise ValueError(
                        f"NIST SP 800-90B RCT failed inside 32B frame (run={run} >= {SP80090BHealthGate.RCT_CUTOFF_BYTES})"
                    )
            else:
                run = 1
        counts = Counter(raw)
        if len(counts) < 12:
            raise ValueError(
                f"NIST SP 800-90B entropy gate failed: degenerate 32B frame ({len(counts)} distinct bytes < 12)"
            )
        max_freq = max(counts.values())
        if max_freq > 8:
            raise ValueError(
                f"NIST SP 800-90B APT/proportion gate failed on 32B frame (max byte count {max_freq} > 8)"
            )
        p_max = max_freq / 32.0
        min_entropy_bits = -math.log2(p_max)
        if min_entropy_bits < 2.0:
            raise ValueError(
                f"NIST SP 800-90B min-entropy too low ({min_entropy_bits:.2f} bits/byte < 2.00)"
            )
        ones = sum(bin(int(b)).count("1") for b in raw)
        if ones < 64 or ones > 192:
            raise ValueError(
                f"NIST SP 800-90B monobit proportion failed ({ones}/256 ones outside [64, 192])"
            )

    def feed_frame(self, frame_32b: bytes) -> None:
        """Validate 32B frame statelessly AND advance continuous cross-frame RCT + 512B APT state."""
        try:
            self.check_single_frame_32b(frame_32b)
        except ValueError:
            with self._lock:
                self._failures_total += 1
            raise

        with self._lock:
            rct_last = self._rct_last_byte
            rct_run = self._rct_run_len
            apt_anchor = self._apt_anchor_byte
            apt_pos = self._apt_window_pos
            apt_hits = self._apt_match_count

            for b in bytes(frame_32b):
                # 1. Continuous Repetition Count Test (RCT)
                if rct_last == b:
                    rct_run += 1
                    if rct_run >= self.RCT_CUTOFF_BYTES:
                        self._failures_total += 1
                        # Reset run to avoid permanent poison once healthy stick recovers, while failing closed now
                        self._rct_last_byte = None
                        self._rct_run_len = 0
                        raise ValueError(
                            f"NIST SP 800-90B continuous RCT failed (run={rct_run} >= {self.RCT_CUTOFF_BYTES})"
                        )
                else:
                    rct_last = b
                    rct_run = 1

                # 2. Continuous Adaptive Proportion Test (APT, W=512, C=65)
                if apt_pos == 0 or apt_anchor is None:
                    apt_anchor = b
                    apt_pos = 1
                    apt_hits = 1
                else:
                    apt_pos += 1
                    if b == apt_anchor:
                        apt_hits += 1
                        if apt_hits >= self.APT_CUTOFF_COUNT:
                            self._failures_total += 1
                            self._apt_anchor_byte = None
                            self._apt_window_pos = 0
                            self._apt_match_count = 0
                            raise ValueError(
                                f"NIST SP 800-90B continuous APT failed (hits={apt_hits} >= {self.APT_CUTOFF_COUNT} in W={self.APT_WINDOW_BYTES})"
                            )
                    if apt_pos >= self.APT_WINDOW_BYTES:
                        apt_anchor = None
                        apt_pos = 0
                        apt_hits = 0

            self._rct_last_byte = rct_last
            self._rct_run_len = rct_run
            self._apt_anchor_byte = apt_anchor
            self._apt_window_pos = apt_pos
            self._apt_match_count = apt_hits
            self._frames_checked += 1


def verify_and_normalize_qc51_sig(
    frame_32b: bytes,
    sig_64b: bytes,
    stick_pubkey_64b: Optional[bytes] = None,
) -> tuple[bytes, Optional[str]]:
    """Validate physical QCicada 0x51 64-byte P-256 signature and optionally verify against stick OTP pubkey."""
    if not isinstance(sig_64b, (bytes, bytearray)) or len(sig_64b) != 64:
        raise ValueError("QCicada 0x51 signature must be exact 64 bytes (r||s)")
    raw_sig = bytes(sig_64b)
    r_val = int.from_bytes(raw_sig[:32], "big")
    s_val = int.from_bytes(raw_sig[32:], "big")
    if not (1 <= r_val < P256_ORDER and 1 <= s_val < P256_ORDER):
        raise ValueError("QCicada 0x51 signature r/s out of NIST P-256 scalar range")
    s_low = P256_ORDER - s_val if s_val > P256_ORDER // 2 else s_val
    sig_low_s = r_val.to_bytes(32, "big") + s_low.to_bytes(32, "big")
    frame_sha256 = hashlib.sha256(frame_32b).digest()

    stick_sig_r1: Optional[str] = None
    if stick_pubkey_64b is not None:
        validate_p256_raw_pubkey(stick_pubkey_64b)
        pub_obj = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + bytes(stick_pubkey_64b))
        der_sig = utils.encode_dss_signature(r_val, s_low)
        try:
            pub_obj.verify(der_sig, frame_sha256, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        except Exception as exc:
            raise ValueError("QCicada 0x51 hardware ECDSA signature failed stick public-key verification") from exc
        stick_sig_r1 = raw64_sig_to_compact_eos_r1(sig_low_s, stick_pubkey_64b, frame_sha256)
    return sig_low_s, stick_sig_r1


def build_submitbatch_action(
    priv_key: ec.EllipticCurvePrivateKey,
    enclave_raw64: bytes,
    generator: str,
    frame_32b: bytes,
    sig_64b: bytes,
    seq_num: int,
    *,
    health_gate: Optional[SP80090BHealthGate] = None,
    stick_pubkey_64b: Optional[bytes] = None,
    use_v2_digest: bool = False,
    chip_id: int = 1,
    chain_id_hex: str = CANONICAL_CHAIN_ID,
    contract: str = "qrandom.para",
) -> dict:
    """Run SP 800-90B health gate + verify/preserve physical 0x51 `sig_64b`, then sign `submitbatch`."""
    if seq_num <= 0:
        raise ValueError("seq_num must be >= 1")
    if health_gate is not None:
        health_gate.feed_frame(frame_32b)
    else:
        SP80090BHealthGate.check_single_frame_32b(frame_32b)

    sig64_low_s_stick, qc51_stick_sig_r1 = verify_and_normalize_qc51_sig(
        frame_32b, sig_64b, stick_pubkey_64b=stick_pubkey_64b
    )

    vals = list(struct.unpack("<16H", frame_32b))
    raw_sig64 = bytes(sig_64b)
    frame_digest_hex = hashlib.sha256(bytes(frame_32b) + raw_sig64).hexdigest()
    if use_v2_digest:
        digest_32b = compute_batch_hw_digest_v2(
            chain_id_32b=bytes.fromhex(chain_id_hex),
            contract_self=contract,
            generator=generator,
            chip_id=int(chip_id),
            seq_num=seq_num,
            values=vals,
            frame_digest_32b=bytes.fromhex(frame_digest_hex),
        )
    else:
        preimage = (
            b"SP8DE_QCICADA_SUBMISSION_V1"
            + struct.pack("<QI", seq_num, len(vals))
            + struct.pack("<16H", *vals)
            + bytes.fromhex(frame_digest_hex)
        )
        digest_32b = hashlib.sha256(preimage).digest()
    der_sig = priv_key.sign(digest_32b, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r_val, s_val = utils.decode_dss_signature(der_sig)
    if s_val > P256_ORDER // 2:
        s_val = P256_ORDER - s_val
    sig64_low_s = r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")
    hw_sig_r1 = raw64_sig_to_compact_eos_r1(sig64_low_s, enclave_raw64, digest_32b)
    out = {
        "generator": generator,
        "seq_num": seq_num,
        "values": vals,
        "frame_digest": frame_digest_hex,
        "hw_sig_r1": hw_sig_r1,
        "qc51_frame_32b": bytes(frame_32b).hex(),
        "qc51_sig_64b": raw_sig64.hex(),
        "qc51_sig_low_s_64b": sig64_low_s_stick.hex(),
    }
    if qc51_stick_sig_r1 is not None:
        out["qc51_stick_sig_r1"] = qc51_stick_sig_r1
    return out


def compute_batch_hw_digest_v2(
    *,
    chain_id_32b: bytes,
    contract_self: str,
    generator: str,
    chip_id: int,
    seq_num: int,
    values: list[int] | tuple[int, ...],
    frame_digest_32b: bytes,
) -> bytes:
    """Exact bit-for-bit Python mirror of `qrandom_paradice::compute_batch_hw_digest_v2` (`SP8DE_QCICADA_SUBMISSION_V2`)."""
    cid = bytes(chain_id_32b)
    fd = bytes(frame_digest_32b)
    if len(cid) != 32 or len(fd) != 32:
        raise ValueError("chain_id_32b and frame_digest_32b must be exact 32 bytes")
    vals = [int(v) for v in values]
    if not vals or len(vals) > 256 or any(not 0 <= v <= 0xFFFF for v in vals):
        raise ValueError("values batch must contain 1..256 uint16 entries")
    if int(chip_id) < 0 or int(seq_num) <= 0:
        raise ValueError("chip_id must be >= 0 and seq_num must be >= 1")
    preimage = (
        BATCH_HW_DOMAIN_V2
        + cid
        + struct.pack(
            "<QQQQI",
            eosio_name_to_u64(contract_self),
            eosio_name_to_u64(generator),
            int(chip_id),
            int(seq_num),
            len(vals),
        )
        + struct.pack("<" + "H" * len(vals), *vals)
        + fd
    )
    return hashlib.sha256(preimage).digest()


def build_submitbatch2_action(
    priv_key: ec.EllipticCurvePrivateKey,
    enclave_raw64: bytes,
    generator: str,
    frame_32b: bytes,
    sig_64b: bytes,
    seq_num: int,
    *,
    stick_pubkey_64b: bytes,
    chip_id: int = 1,
    chain_id_hex: str = CANONICAL_CHAIN_ID,
    contract: str = "qrandom.para",
    health_gate: Optional[SP80090BHealthGate] = None,
) -> dict:
    """Run SP 800-90B health gate + verify 0x51 stick co-signature, then sign `qrandom.para::submitbatch2`."""
    if seq_num <= 0:
        raise ValueError("seq_num must be >= 1")
    if int(chip_id) <= 0:
        raise ValueError("chip_id must be >= 1 for submitbatch2")
    if stick_pubkey_64b is None:
        raise ValueError("stick_pubkey_64b is required for submitbatch2 0x51 stick co-signature verification")

    if health_gate is not None:
        health_gate.feed_frame(frame_32b)
    else:
        SP80090BHealthGate.check_single_frame_32b(frame_32b)

    sig64_low_s_stick, qc51_stick_sig_r1 = verify_and_normalize_qc51_sig(
        frame_32b, sig_64b, stick_pubkey_64b=stick_pubkey_64b
    )
    assert qc51_stick_sig_r1 is not None

    raw_frame = bytes(frame_32b)
    vals = list(struct.unpack("<16H", raw_frame))
    frame_digest_32b = hashlib.sha256(raw_frame).digest()
    chain_id_32b = bytes.fromhex(str(chain_id_hex).strip().lower())
    msg_digest_32b = compute_batch_hw_digest_v2(
        chain_id_32b=chain_id_32b,
        contract_self=contract,
        generator=generator,
        chip_id=int(chip_id),
        seq_num=int(seq_num),
        values=vals,
        frame_digest_32b=frame_digest_32b,
    )
    der_sig = priv_key.sign(msg_digest_32b, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r_val, s_val = utils.decode_dss_signature(der_sig)
    if s_val > P256_ORDER // 2:
        s_val = P256_ORDER - s_val
    sig64_low_s = r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")
    hw_sig_r1 = raw64_sig_to_compact_eos_r1(sig64_low_s, enclave_raw64, msg_digest_32b)
    return {
        "generator": generator,
        "seq_num": int(seq_num),
        "values": vals,
        "qc51_frame_32b": raw_frame.hex(),
        "qc51_stick_sig_r1": qc51_stick_sig_r1,
        "hw_sig_r1": hw_sig_r1,
        "frame_digest": frame_digest_32b.hex(),
        "qc51_sig_64b": bytes(sig_64b).hex(),
        "qc51_sig_low_s_64b": sig64_low_s_stick.hex(),
        "chip_id": int(chip_id),
        "chain_id": chain_id_32b.hex(),
    }


def strip_submitbatch_abi_fields(action_dict: dict) -> dict:
    """Project an enriched streamer action record onto the exact 5-field `qrandom.para::submitbatch` ABI."""
    return {k: action_dict[k] for k in SUBMITBATCH_ABI_KEYS}


def strip_submitbatch2_abi_fields(action_dict: dict) -> dict:
    """Project an enriched streamer action record onto the exact 6-field `qrandom.para::submitbatch2` ABI."""
    return {k: action_dict[k] for k in SUBMITBATCH2_ABI_KEYS}


def compute_batch_hw_digest_v3(
    *,
    chain_id_32b: bytes,
    owner: str,
    seq_num: int,
    qc51_digest_32b: bytes,
) -> bytes:
    """Bit-for-bit Python mirror of `qrandom.para::submitbatch3` `SP8DE_BATCH_V3:` enclave digest."""
    cid = bytes(chain_id_32b)
    qdig = bytes(qc51_digest_32b)
    if len(cid) != 32 or len(qdig) != 32:
        raise ValueError("chain_id_32b and qc51_digest_32b must be exact 32 bytes")
    if int(seq_num) <= 0:
        raise ValueError("seq_num must be >= 1")
    preimage = (
        BATCH_V3_DOMAIN
        + cid
        + struct.pack("<QQ", eosio_name_to_u64(owner), int(seq_num))
        + qdig
    )
    return hashlib.sha256(preimage).digest()


def derive_randpool_v3_words(
    *,
    chain_id_32b: bytes,
    owner: str,
    seq_num: int,
    frame_32b: bytes,
) -> list[int]:
    """Deterministic 16 x uint16 `randpool` derivation matching `qrandom.para::submitbatch3`."""
    cid = bytes(chain_id_32b)
    frame = bytes(frame_32b)
    if len(cid) != 32 or len(frame) != 32:
        raise ValueError("chain_id_32b and frame_32b must be exact 32 bytes")
    digest_a = hashlib.sha256(
        RANDPOOL_V3_DOMAIN
        + cid
        + struct.pack("<QQ", eosio_name_to_u64(owner), int(seq_num))
        + frame
    ).digest()
    return list(struct.unpack("<16H", digest_a))


def build_submitbatch3_action(
    priv_key: ec.EllipticCurvePrivateKey,
    enclave_raw64: bytes,
    owner: str,
    frame_32b: bytes,
    sig_64b: bytes,
    seq_num: int,
    *,
    stick_pubkey_64b: bytes,
    chain_id_hex: str = CANONICAL_CHAIN_ID,
    health_gate: Optional[SP80090BHealthGate] = None,
) -> dict:
    """Run SP 800-90B health gate + verify 0x51 stick signature, then build `qrandom.para::submitbatch3`."""
    if seq_num <= 0:
        raise ValueError("seq_num must be >= 1")
    if stick_pubkey_64b is None:
        raise ValueError("stick_pubkey_64b is required for submitbatch3 0x51 verification")
    if health_gate is not None:
        health_gate.feed_frame(frame_32b)
    else:
        SP80090BHealthGate.check_single_frame_32b(frame_32b)

    sig64_low_s_stick, _stick_sig_r1 = verify_and_normalize_qc51_sig(
        frame_32b, sig_64b, stick_pubkey_64b=stick_pubkey_64b
    )
    raw_frame = bytes(frame_32b)
    qc51_frame_96b = raw_frame + sig64_low_s_stick
    frame_digest_32b = hashlib.sha256(raw_frame).digest()
    chain_id_32b = bytes.fromhex(str(chain_id_hex).strip().lower())
    msg_digest_32b = compute_batch_hw_digest_v3(
        chain_id_32b=chain_id_32b,
        owner=owner,
        seq_num=int(seq_num),
        qc51_digest_32b=frame_digest_32b,
    )
    der_sig = priv_key.sign(msg_digest_32b, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r_val, s_val = utils.decode_dss_signature(der_sig)
    if s_val > P256_ORDER // 2:
        s_val = P256_ORDER - s_val
    sig64_low_s = r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")
    enclave_sig_r1 = raw64_sig_to_compact_eos_r1(sig64_low_s, enclave_raw64, msg_digest_32b)
    return {
        "generator": owner,
        "owner": owner,
        "seq_num": int(seq_num),
        "qc51_frame_96b": qc51_frame_96b.hex(),
        "enclave_sig_r1": enclave_sig_r1,
        "hw_sig_r1": enclave_sig_r1,
        "qc51_digest": frame_digest_32b.hex(),
        "qc51_frame_32b": raw_frame.hex(),
        "qc51_sig_low_s_64b": sig64_low_s_stick.hex(),
        "derived_words": derive_randpool_v3_words(
            chain_id_32b=chain_id_32b,
            owner=owner,
            seq_num=int(seq_num),
            frame_32b=raw_frame,
        ),
        "chain_id": chain_id_32b.hex(),
    }


def strip_submitbatch3_abi_fields(action_dict: dict) -> dict:
    """Project an enriched streamer action record onto the exact 4-field `qrandom.para::submitbatch3` ABI."""
    return {k: action_dict[k] for k in SUBMITBATCH3_ABI_KEYS}


def fetch_chain_generator_state(
    rpc_url: str, contract: str, generator: str, ssl_ctx
) -> tuple[int, int, str]:
    """Return `(last_seq_num, chip_id, chain_id_hex)` from chain RPC (gracefully falling back on error)."""
    last_seq = 0
    chip_id = 0
    chain_id_hex = CANONICAL_CHAIN_ID
    try:
        info = json_request(rpc_url, "/v1/chain/get_info", None, timeout_sec=10.0, ssl_context=ssl_ctx)
        cid_cand = str((info or {}).get("chain_id") or "").strip().lower()
        if len(cid_cand) == 64:
            bytes.fromhex(cid_cand)
            chain_id_hex = cid_cand
    except Exception:
        pass
    try:
        resp = json_request(
            rpc_url,
            "/v1/chain/get_table_rows",
            {
                "json": True,
                "code": contract,
                "scope": contract,
                "table": "generators",
                "lower_bound": generator,
                "upper_bound": generator,
                "limit": 1,
            },
            timeout_sec=10.0,
            ssl_context=ssl_ctx,
        )
        rows = resp.get("rows") or []
        if rows and rows[0].get("owner") == generator:
            last_seq = int(rows[0].get("last_seq_num", 0))
            chip_id = int(rows[0].get("chip_id", 0))
    except Exception:
        pass
    return last_seq, chip_id, chain_id_hex


def fetch_chain_last_seq(rpc_url: str, contract: str, generator: str, ssl_ctx) -> int:
    last_seq, _chip_id, _cid = fetch_chain_generator_state(rpc_url, contract, generator, ssl_ctx)
    return last_seq


def fetch_chain_pool_state(rpc_url: str, contract: str, ssl_ctx) -> Optional[dict]:
    """Query `qrandom.para::config` occupancy metrics (`active_pool_rows`, `unconsumed_count`)."""
    try:
        resp = json_request(
            rpc_url,
            "/v1/chain/get_table_rows",
            {
                "json": True,
                "code": contract,
                "scope": contract,
                "table": "config",
                "limit": 1,
            },
            timeout_sec=10.0,
            ssl_context=ssl_ctx,
        )
        rows = (resp or {}).get("rows") or []
        if not rows:
            return None
        cfg = rows[0]
        return {
            "active_pool_rows": int(cfg.get("active_pool_rows", 0)),
            "unconsumed_count": int(cfg.get("unconsumed_count", 0)),
            "consume_cursor": int(cfg.get("consume_cursor", 0)),
            "next_pool_id": int(cfg.get("next_pool_id", 0)),
            "paused": bool(cfg.get("paused", False)),
        }
    except Exception:
        return None


def probe_contract_has_submitbatch2(rpc_url: str, contract: str, ssl_ctx) -> bool:
    """Return True once on-chain `qrandom.para` ABI exposes post-upgrade `submitbatch2` (`ENT-04` V2 digest)."""
    try:
        resp = json_request(
            rpc_url,
            "/v1/chain/get_abi",
            {"account_name": contract},
            timeout_sec=10.0,
            ssl_context=ssl_ctx,
        )
        actions = ((resp or {}).get("abi") or {}).get("actions") or []
        return any(a.get("name") == "submitbatch2" for a in actions if isinstance(a, dict))
    except Exception:
        return False


def probe_contract_has_submitbatch3(rpc_url: str, contract: str, ssl_ctx) -> bool:
    """Return True once on-chain `qrandom.para` ABI exposes `submitbatch3` (`R-30 v2.1`)."""
    try:
        resp = json_request(
            rpc_url,
            "/v1/chain/get_abi",
            {"account_name": contract},
            timeout_sec=10.0,
            ssl_context=ssl_ctx,
        )
        actions = ((resp or {}).get("abi") or {}).get("actions") or []
        return any(a.get("name") == "submitbatch3" for a in actions if isinstance(a, dict))
    except Exception:
        return False


def probe_contract_has_genstick(rpc_url: str, contract: str, generator: str, ssl_ctx) -> bool:
    """Return True when the generator has a `gensticks` row (required by `submitbatch2`)."""
    try:
        resp = json_request(
            rpc_url,
            "/v1/chain/get_table_rows",
            {
                "json": True,
                "code": contract,
                "scope": contract,
                "table": "gensticks",
                "lower_bound": generator,
                "upper_bound": generator,
                "limit": 1,
            },
            timeout_sec=10.0,
            ssl_context=ssl_ctx,
        )
        rows = (resp or {}).get("rows") or []
        return bool(rows and rows[0].get("owner") == generator)
    except Exception:
        return False


class GcloudIapBatchForwarder:
    """Flushes queued JSONL action lines to a GCE VM queue over `gcloud compute ssh --tunnel-through-iap`."""

    def __init__(
        self,
        *,
        gcloud_bin: str,
        vm_name: str,
        vm_zone: str,
        vm_project: str,
        vm_queue_path: str,
        flush_sec: float,
        log_fn,
    ) -> None:
        self._gcloud_bin = gcloud_bin
        self._vm_name = vm_name
        self._vm_zone = vm_zone
        self._vm_project = vm_project
        self._vm_queue_path = vm_queue_path
        self._flush_sec = max(2.0, float(flush_sec))
        self._log = log_fn
        self._pending: list[str] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="sp8de-iap-flusher", daemon=True)
        self._thread.start()

    def enqueue(self, line: str) -> None:
        with self._lock:
            self._pending.append(line)
            if len(self._pending) > 2000:
                dropped = len(self._pending) - 2000
                del self._pending[:dropped]
                self._log({"event": "pending_cap_drop", "dropped": dropped})

    def _run(self) -> None:
        while not self._stop.wait(self._flush_sec):
            self.flush()

    def flush(self) -> None:
        with self._lock:
            if not self._pending:
                return
            batch = list(self._pending)
        blob_b64 = base64.b64encode(("".join(x + "\n" for x in batch)).encode("utf-8")).decode("ascii")
        cmd = [
            self._gcloud_bin,
            "compute",
            "ssh",
            self._vm_name,
            f"--zone={self._vm_zone}",
            f"--project={self._vm_project}",
            "--tunnel-through-iap",
            "--command",
            f"echo {blob_b64} | base64 -d >> {self._vm_queue_path}",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=90, check=False)
            if proc.returncode == 0:
                with self._lock:
                    del self._pending[: len(batch)]
                self._log({"event": "flush_ok", "lines": len(batch)})
            else:
                tail = (proc.stderr or proc.stdout or b"").decode("utf-8", errors="replace")[-160:]
                self._log({"event": "flush_fail", "rc": proc.returncode, "err": tail})
        except Exception as exc:
            self._log({"event": "flush_exc", "err": str(exc)[:160]})


def push_direct_cleos(
    *,
    cleos_bin: str,
    wallet_url: str,
    rpc_url: str,
    contract: str,
    generator: str,
    action_dict: dict,
    legacy_submitbatch: bool = False,
) -> tuple[bool, str]:
    if "qc51_frame_96b" in action_dict and not legacy_submitbatch:
        action_name = "submitbatch3"
        projected = strip_submitbatch3_abi_fields(action_dict)
    else:
        use_v2 = (not legacy_submitbatch) and bool(action_dict.get("qc51_stick_sig_r1"))
        action_name = "submitbatch2" if use_v2 else "submitbatch"
        projected = strip_submitbatch2_abi_fields(action_dict) if use_v2 else strip_submitbatch_abi_fields(action_dict)
    action_json = json.dumps(projected, separators=(",", ":"))
    proc = subprocess.run(
        [
            cleos_bin,
            "--wallet-url",
            wallet_url,
            "-u",
            rpc_url,
            "push",
            "action",
            contract,
            action_name,
            action_json,
            "-p",
            f"{generator}@active",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    combined = (proc.stdout or "") + (proc.stderr or "")
    ok = '"transaction_id"' in combined or "executed transaction" in combined
    return ok, combined[-240:]


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="SP8DE QCicada -> qrandom.para::submitbatch streamer")
    ap.add_argument("--generator", required=True, help="12-char generator account (e.g. genqcicada11)")
    ap.add_argument("--port", required=True, help="QCicada serial port (e.g. /dev/ttyUSB0 or COM3)")
    ap.add_argument("--enclave-pem", required=True, help="Path to local mode-0600 enclave_key.pem")
    ap.add_argument("--state-dir", required=True, help="Directory for qrng_seq.txt, logs, and local queue")
    ap.add_argument(
        "--mode",
        choices=("direct-cleos", "direct-rpc", "direct-rpc-r1", "gcloud-iap-batch", "local-queue"),
        default="direct-cleos",
    )
    ap.add_argument("--account-key-file", default="", help="WIF key file used only by direct-rpc mode")
    ap.add_argument("--rpc-url", default="https://rpc-testnet.sp8de.com")
    ap.add_argument("--contract", default="qrandom.para")
    ap.add_argument("--interval", type=float, default=float(os.environ.get("QRNG_INTERVAL", "2.0")))
    ap.add_argument("--cleos-bin", default="cleos")
    ap.add_argument("--wallet-url", default="http://127.0.0.1:8900")
    ap.add_argument("--gcloud-bin", default="gcloud")
    ap.add_argument("--vm-name", default="sp8de-savanna-testnet-01")
    ap.add_argument("--vm-zone", default="europe-west3-a")
    ap.add_argument("--vm-project", default="testnet-sp8de")
    ap.add_argument("--vm-queue", default="/opt/sp8de/txq_qc554.jsonl")
    ap.add_argument("--flush-sec", type=float, default=20.0)
    ap.add_argument("--chip-id", type=int, default=0, help="Generator chip_id (0 = auto-discover from chain/serial)")
    ap.add_argument("--chain-id", default="", help="64-hex chain_id (empty = auto-discover from chain RPC)")
    ap.add_argument(
        "--legacy-submitbatch",
        action="store_true",
        default=False,
        help="Fallback to unbound qrandom.para::submitbatch (dev mode only)",
    )
    ap.add_argument(
        "--batch-version",
        choices=("2", "3", "auto"),
        default="2",
        help="Batch submission version (2=submitbatch2 default for backward-compat; 3=submitbatch3 R-30 v2.1)",
    )
    ap.add_argument(
        "--pace-watermark",
        type=int,
        default=int(os.environ.get("SP8DE_PACE_WATERMARK", str(DEFAULT_PACE_WATERMARK))),
        help="Randpool occupancy watermark above which production interval slows down (default: 3584)",
    )
    ap.add_argument(
        "--pace-interval",
        type=float,
        default=float(os.environ.get("SP8DE_PACE_INTERVAL", str(DEFAULT_PACE_INTERVAL_SEC))),
        help="Throttled interval in seconds when randpool >= --pace-watermark (default: 15.0)",
    )
    ap.add_argument(
        "--max-backoff-sec",
        type=float,
        default=float(os.environ.get("SP8DE_MAX_BACKOFF_SEC", str(DEFAULT_MAX_BACKOFF_SEC))),
        help="Maximum exponential backoff in seconds when randpool is at 4096-row capacity (default: 60.0)",
    )
    ap.add_argument(
        "--max-queue-lines",
        type=int,
        default=int(os.environ.get("SP8DE_MAX_QUEUE_LINES", str(DEFAULT_MAX_LOCAL_QUEUE_LINES))),
        help="Maximum frames retained in local-queue tx_queue.jsonl to prevent thundering-herd floods (default: 64)",
    )
    args = ap.parse_args(argv)

    state_dir = pathlib.Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    seq_file = state_dir / "qrng_seq.txt"
    log_file = state_dir / "qrng_stream.log"
    queue_file = state_dir / "tx_queue.jsonl"
    ssl_ctx = make_verified_ssl_context()

    def log_event(obj: dict) -> None:
        line = json.dumps(obj, separators=(",", ":"))
        print(line, flush=True)
        try:
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass

    priv = serialization.load_pem_private_key(pathlib.Path(args.enclave_pem).read_bytes(), password=None)
    if not isinstance(priv, ec.EllipticCurvePrivateKey):
        raise TypeError("Enclave key must be NIST P-256")
    enclave_raw64 = p256_pubkey_to_raw64(priv.public_key())

    local_seq = 0
    if seq_file.is_file():
        try:
            local_seq = int(seq_file.read_text(encoding="utf-8").strip())
        except ValueError:
            local_seq = 0
    chain_seq, chain_chip_id, discovered_chain_id = fetch_chain_generator_state(
        args.rpc_url, args.contract, args.generator, ssl_ctx
    )
    effective_chain_id = (args.chain_id.strip().lower() if args.chain_id.strip() else discovered_chain_id)
    seq = max(local_seq, chain_seq) + 1

    account_key32: Optional[bytes] = None
    sign_and_push_submitbatch = None
    sign_and_push_submitbatch2 = None
    sign_and_push_submitbatch3 = None
    if args.mode == "direct-rpc":
        if not args.account_key_file:
            raise ValueError("--account-key-file is required for direct-rpc mode")
        from infra.testnet.antelope_tx_signer import (
            decode_wif_k1,
            sign_and_push_submitbatch as signed_push,
            sign_and_push_submitbatch2 as signed_push2,
            sign_and_push_submitbatch3 as signed_push3,
        )

        account_key32 = decode_wif_k1(pathlib.Path(args.account_key_file).read_text(encoding="utf-8"))
        sign_and_push_submitbatch = signed_push
        sign_and_push_submitbatch2 = signed_push2
        sign_and_push_submitbatch3 = signed_push3

    forwarder: Optional[GcloudIapBatchForwarder] = None
    if args.mode == "gcloud-iap-batch":
        forwarder = GcloudIapBatchForwarder(
            gcloud_bin=args.gcloud_bin,
            vm_name=args.vm_name,
            vm_zone=args.vm_zone,
            vm_project=args.vm_project,
            vm_queue_path=args.vm_queue,
            flush_sec=args.flush_sec,
            log_fn=log_event,
        )

    enclave_path = pathlib.Path(args.enclave_pem)
    if os.name != "nt":
        st_mode = stat.S_IMODE(enclave_path.stat().st_mode)
        if st_mode & 0o077:
            raise PermissionError(
                f"Enclave key file {enclave_path} has insecure permissions {oct(st_mode)}; require mode 0600"
            )

    sess = SafeQCicadaSession.open_serial(args.port)
    stick_pubkey_64b = sess.get_dev_auth_pubkey()
    genstick_registered = probe_contract_has_genstick(
        args.rpc_url, args.contract, args.generator, ssl_ctx
    )
    effective_chip_id = int(args.chip_id) if int(args.chip_id) > 0 else int(chain_chip_id)
    if effective_chip_id <= 0:
        try:
            effective_chip_id = parse_serial_int(sess.get_info()["serial"])
        except Exception:
            effective_chip_id = 1
    health_gate = SP80090BHealthGate()
    legacy_v2_digest = probe_contract_has_submitbatch2(args.rpc_url, args.contract, ssl_ctx)
    has_submitbatch3 = (
        args.batch_version == "3"
        or (args.batch_version == "auto" and probe_contract_has_submitbatch3(args.rpc_url, args.contract, ssl_ctx))
    )
    log_event(
        {
            "event": "streamer_start",
            "generator": args.generator,
            "port": args.port,
            "seq": seq,
            "mode": args.mode,
            "action": "submitbatch" if args.legacy_submitbatch else ("submitbatch3" if has_submitbatch3 else "submitbatch2"),
            "legacy_v2_digest": legacy_v2_digest,
            "chip_id": effective_chip_id,
        }
    )
    last_reconcile = time.monotonic()
    consecutive_pool_full = 0
    pool_state = fetch_chain_pool_state(args.rpc_url, args.contract, ssl_ctx) or {}

    try:
        while True:
            sleep_sec = compute_effective_interval(
                base_interval=float(args.interval),
                unconsumed_count=int(pool_state.get("unconsumed_count", 0)),
                active_pool_rows=int(pool_state.get("active_pool_rows", 0)),
                pace_watermark=int(args.pace_watermark),
                pace_interval=float(args.pace_interval),
            )
            try:
                frame_32b, sig_64b = sess.read_signed_32b()
                use_v3 = (
                    (not args.legacy_submitbatch)
                    and has_submitbatch3
                    and (stick_pubkey_64b is not None)
                    and genstick_registered
                )
                use_v2 = (
                    (not args.legacy_submitbatch)
                    and (not use_v3)
                    and (stick_pubkey_64b is not None)
                    and genstick_registered
                )
                if use_v3:
                    assert stick_pubkey_64b is not None
                    act = build_submitbatch3_action(
                        priv,
                        enclave_raw64,
                        args.generator,
                        frame_32b,
                        sig_64b,
                        seq,
                        stick_pubkey_64b=stick_pubkey_64b,
                        chain_id_hex=effective_chain_id,
                        health_gate=health_gate,
                    )
                elif use_v2:
                    assert stick_pubkey_64b is not None
                    act = build_submitbatch2_action(
                        priv,
                        enclave_raw64,
                        args.generator,
                        frame_32b,
                        sig_64b,
                        seq,
                        stick_pubkey_64b=stick_pubkey_64b,
                        chip_id=effective_chip_id,
                        chain_id_hex=effective_chain_id,
                        contract=args.contract,
                        health_gate=health_gate,
                    )
                else:
                    act = build_submitbatch_action(
                        priv,
                        enclave_raw64,
                        args.generator,
                        frame_32b,
                        sig_64b,
                        seq,
                        health_gate=health_gate,
                        stick_pubkey_64b=stick_pubkey_64b,
                        use_v2_digest=legacy_v2_digest,
                        chip_id=effective_chip_id,
                        chain_id_hex=effective_chain_id,
                        contract=args.contract,
                    )

                if args.mode == "direct-cleos":
                    ok, tail = push_direct_cleos(
                        cleos_bin=args.cleos_bin,
                        wallet_url=args.wallet_url,
                        rpc_url=args.rpc_url,
                        contract=args.contract,
                        generator=args.generator,
                        action_dict=act,
                        legacy_submitbatch=bool(args.legacy_submitbatch),
                    )
                elif args.mode == "direct-rpc":
                    try:
                        assert account_key32 is not None
                        if use_v3:
                            assert sign_and_push_submitbatch3 is not None
                            sign_and_push_submitbatch3(
                                rpc_url=args.rpc_url,
                                key32=account_key32,
                                action_dict=act,
                                contract=args.contract,
                                expire_seconds=120,
                                timeout=30.0,
                                ssl_context=ssl_ctx,
                            )
                        elif use_v2:
                            assert sign_and_push_submitbatch2 is not None
                            sign_and_push_submitbatch2(
                                rpc_url=args.rpc_url,
                                key32=account_key32,
                                action_dict=act,
                                contract=args.contract,
                                expire_seconds=120,
                                timeout=30.0,
                                ssl_context=ssl_ctx,
                            )
                        else:
                            assert sign_and_push_submitbatch is not None
                            sign_and_push_submitbatch(
                                rpc_url=args.rpc_url,
                                key32=account_key32,
                                action_dict=act,
                                expire_seconds=120,
                                timeout=30.0,
                                ssl_context=ssl_ctx,
                            )
                        ok, tail = True, "signed_rpc_push_ok"
                    except Exception as exc:
                        body = ""
                        if hasattr(exc, "read"):
                            try:
                                body = exc.read().decode("utf-8", errors="replace")
                            except Exception:
                                body = ""
                        ok, tail = False, (body or str(exc))[-240:]
                elif args.mode == "direct-rpc-r1":
                    try:
                        if use_v3:
                            from infra.testnet.antelope_r1_tx_signer import sign_and_push_r1_action
                            from infra.testnet.antelope_tx_signer import pack_submitbatch3_data

                            sign_and_push_r1_action(
                                rpc_url=args.rpc_url,
                                priv_key=priv,
                                contract=args.contract,
                                action_name="submitbatch3",
                                action_data=pack_submitbatch3_data(act),
                                actor=str(act.get("generator") or act["owner"]),
                                permission="active",
                                expire_seconds=120,
                                timeout=30.0,
                                ssl_context=ssl_ctx,
                            )
                        elif use_v2:
                            from infra.testnet.antelope_r1_tx_signer import sign_and_push_submitbatch2_r1

                            sign_and_push_submitbatch2_r1(
                                rpc_url=args.rpc_url,
                                priv_key=priv,
                                action_dict=act,
                                contract=args.contract,
                                expire_seconds=120,
                                timeout=30.0,
                                ssl_context=ssl_ctx,
                            )
                        else:
                            from infra.testnet.antelope_r1_tx_signer import sign_and_push_submitbatch_r1

                            sign_and_push_submitbatch_r1(
                                rpc_url=args.rpc_url,
                                priv_key=priv,
                                action_dict=act,
                                expire_seconds=120,
                                timeout=30.0,
                                ssl_context=ssl_ctx,
                            )
                        ok, tail = True, "signed_r1_rpc_push_ok"
                    except Exception as exc:
                        body = ""
                        if hasattr(exc, "read"):
                            try:
                                body = exc.read().decode("utf-8", errors="replace")
                            except Exception:
                                body = ""
                        ok, tail = False, (body or str(exc))[-240:]
                else:
                    created_at = int(time.time())
                    if use_v3:
                        rec_payload = {
                            "action_name": "submitbatch3",
                            "action": strip_submitbatch3_abi_fields(act),
                            "qc51_frame_96b": act["qc51_frame_96b"],
                            "seq": seq,
                            "created_at": created_at,
                        }
                    elif use_v2:
                        rec_payload = {
                            "action_name": "submitbatch2",
                            "action": strip_submitbatch2_abi_fields(act),
                            "qc51_frame_32b": act["qc51_frame_32b"],
                            "qc51_sig_64b": act["qc51_sig_64b"],
                            "qc51_stick_sig_r1": act["qc51_stick_sig_r1"],
                            "seq": seq,
                            "created_at": created_at,
                        }
                    else:
                        rec_payload = {
                            "action_name": "submitbatch",
                            "action": strip_submitbatch_abi_fields(act),
                            "qc51_frame_32b": act["qc51_frame_32b"],
                            "qc51_sig_64b": act["qc51_sig_64b"],
                            "seq": seq,
                            "created_at": created_at,
                        }
                    rec_line = json.dumps(
                        rec_payload,
                        separators=(",", ":"),
                    )
                    append_bounded_queue_line(
                        queue_file,
                        rec_line,
                        max_lines=int(args.max_queue_lines),
                    )
                    if forwarder is not None:
                        forwarder.enqueue(rec_line)
                    seq_file.write_text(str(seq), encoding="utf-8")
                    seq += 1
                    ok = True

                if args.mode in ("direct-cleos", "direct-rpc", "direct-rpc-r1"):
                    if ok:
                        consecutive_pool_full = 0
                        seq_file.write_text(str(seq), encoding="utf-8")
                        seq += 1
                        if seq % 16 == 0:
                            latest_pool = fetch_chain_pool_state(args.rpc_url, args.contract, ssl_ctx)
                            if latest_pool is not None:
                                pool_state = latest_pool
                    elif is_pool_capacity_error(tail):
                        consecutive_pool_full += 1
                        backoff_sec = compute_capacity_backoff_sec(
                            consecutive_pool_full,
                            max_backoff_sec=float(args.max_backoff_sec),
                        )
                        latest_pool = fetch_chain_pool_state(args.rpc_url, args.contract, ssl_ctx)
                        if latest_pool is not None:
                            pool_state = latest_pool
                        log_event(
                            {
                                "event": "pool_full_backoff",
                                "seq": seq,
                                "consecutive": consecutive_pool_full,
                                "backoff_sec": backoff_sec,
                                "active_pool_rows": pool_state.get("active_pool_rows", MAX_RANDPOOL_ROWS),
                                "unconsumed_count": pool_state.get("unconsumed_count", MAX_RANDPOOL_ROWS),
                            }
                        )
                        chain_now = fetch_chain_last_seq(args.rpc_url, args.contract, args.generator, ssl_ctx)
                        if chain_now >= seq:
                            seq = chain_now + 1
                        sleep_sec = backoff_sec
                    else:
                        log_event({"event": "push_fail", "seq": seq, "tail": tail[-160:]})
                        if "expected key different than recovered key" in tail or "Crypto API Exception" in tail:
                            legacy_v2_digest = probe_contract_has_submitbatch2(args.rpc_url, args.contract, ssl_ctx)
                        chain_now = fetch_chain_last_seq(args.rpc_url, args.contract, args.generator, ssl_ctx)
                        if chain_now >= seq:
                            seq = chain_now + 1
                        sleep_sec = max(sleep_sec, 3.0)
                if (time.monotonic() - last_reconcile) >= 60.0:
                    cseq = fetch_chain_last_seq(args.rpc_url, args.contract, args.generator, ssl_ctx)
                    if cseq >= seq:
                        seq = cseq + 1
                    latest_pool = fetch_chain_pool_state(args.rpc_url, args.contract, ssl_ctx)
                    if latest_pool is not None:
                        pool_state = latest_pool
                    paced = sleep_sec > max(0.5, float(args.interval))
                    log_event(
                        {
                            "event": "reconcile",
                            "local_seq": seq,
                            "chain_last_seq": cseq,
                            "gap": seq - cseq,
                            "active_pool_rows": pool_state.get("active_pool_rows", 0),
                            "unconsumed_count": pool_state.get("unconsumed_count", 0),
                            "paced": paced,
                        }
                    )
                    last_reconcile = time.monotonic()
            except Exception as exc:
                log_event({"event": "stream_error", "err": str(exc)[:200]})
                sleep_sec = max(sleep_sec, 5.0)
            time.sleep(sleep_sec)
    finally:
        sess.close()


if __name__ == "__main__":
    raise SystemExit(main())
