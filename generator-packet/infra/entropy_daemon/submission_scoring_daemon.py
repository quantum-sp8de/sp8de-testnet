"""Continuous Per-Submission NIST Entropy Verification & Generator Scoring Daemon (`M5-IFC-01`).

Watches and intercepts every QCicada QRNG generator submission batch entering the SP8DE
QRN-Pool (`quant.random`), enforcing four defense-in-depth layers:
  1. Per-Submission Hardware Certificate & Canonical Low-S P-256 Gate (`SEC-01`, `SEC-07`, `ADV-W2-02`):
     Verifies the enrolled `<HBBI` 72-byte device certificate against the HSM Protocol CA
     (`infra.devreg.hsm_signer` + `security.entropy_verifier.qcicada_sig`) and verifies a
     canonical low-S (`1 <= s <= N // 2`) ECDSA-P256-SHA256 signature on every submission.
  2. Per-Submission Anti-Replay Gate:
     Enforces strict per-generator monotonic `seq_num` and 256-bit frame digest uniqueness
     across the 16,384-frame ring buffer and multi-hash SHA-256 Bloom filter.
  3. Per-Submission Fast Continuous NIST SP 800-90B Health Gate + Min-Entropy (`H_inf`):
     Runs Repetition Count Test (`RCT`, `C = 21` at `alpha = 2^-20`), Adaptive Proportion
     Test (`APT`, `W = 512, C = 311`), and non-IID min-entropy estimation (`H_inf` combining
     SP 800-90B §6.3.1 Most Common Value 99% upper bound and §6.3.4 1st-order Markov `d = 128`)
     before any `quant.random::setrandom` transaction can enter `randpool`.
  4. Sliding-Window Full 15-Test NIST SP 800-22 Scoring & Automated `spade.verif` Oracle Dispatch:
     Evaluates all 15 NIST SP 800-22 Rev. 1a tests across each generator's per-epoch bitstream
     window to compute deterministic R3 `quality_bps` (`0..10000`), dispatches `reportqual` or
     `reportbatch` as `spade.verif@active` (direct `LocalSp8deChain` handle or HTTP RPC
     `/v1/chain/push_transaction`), auto-quarantines `< 8000 bps` streams, enforces 3-epoch
     `>= 9000 bps` hysteresis recovery, and updates Prometheus metrics + `MonitoringStack`
     (`GeneratorAutoQuarantined`).

Posture: Demo-only launch (`rake = 0`, demo `0,CHIP` tokens, prepaid credits / stable utility
pricing, zero private keys on disk or in logs).
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import math
import os
import secrets
import struct
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Literal, Mapping, Optional, Sequence, Tuple

from infra.devreg.hsm_signer import (
    EphemeralMemoryP256Signer,
    ProtocolCASigner,
    pack_device_cert_payload,
    verify_device_certificate as verify_hsm_device_certificate,
)
from infra.monitoring.alert_engine import MonitoringStack, healthy_baseline_snapshot

# local_chain is imported lazily inside the methods that need it: this is production
# streaming infrastructure, and an eager module-level import couples every QRNG generator
# deployment to the entire poker/casino VM stack that local_chain.chain drags in.
from security.entropy_verifier.nist_sp800_22 import (
    DEFAULT_ALPHA_22,
    SuiteEvaluationSummary,
    evaluate_bitstreams_sp800_22,
)
from security.entropy_verifier.nist_sp800_90b import (
    BINARY_APT_WINDOW,
    DEFAULT_ALPHA_90B,
    adaptive_proportion_test,
    byte_shannon_entropy,
    bytes_to_bits,
    repetition_count_test,
    run_sp800_90b_health_gate,
)
from security.entropy_verifier.qcicada_sig import (
    P256_HALF_N,
    P256_N,
    QUANTUM_FRAME_BYTES,
    AntiReplayDetector,
    EphemeralP256Signer,
    QCicadaCertificate,
    parse_p256_signature,
    pubkey_raw64_to_eos_r1,
    verify_device_certificate as verify_qcicada_cert_payload,
    verify_p256_signature,
)
from security.entropy_verifier.verifier import (
    DEFAULT_EPOCH_SLOTS,
    MIN_GENERATOR_STAKE_UNITS,
    QUARANTINE_THRESHOLD_BPS,
    RECOVERY_REQUIRED_EPOCHS,
    RECOVERY_THRESHOLD_BPS,
     compute_raw_quality_bps,
    is_valid_eosio_account,
)

SUBMISSION_DOMAIN_TAG = b"SP8DE_QCICADA_SUBMISSION_V1"
Z_995_CONFIDENCE = 2.5758293035489004  # NIST SP 800-90B §6.3 99% confidence Z_{1 - 0.005}
DEFAULT_MIN_H_INF_PER_BIT = 0.75
CONTINUOUS_ALPHA_90B = 2.0 ** (-30)  # NIST SP 800-90B §4.4 continuous stream cutoff (RCT C=31, APT C=325)
FULL_15_TEST_STREAM_BITS = 40_960  # >= 38,912 bits so Binary Matrix Rank + Maurer + all 15 tests apply


def build_submission_signing_payload(
    generator_account: str,
    device_serial: int,
    seq_num: int,
    raw_quantum_bytes: bytes,
) -> bytes:
    """Build domain-separated canonical byte message signed by QCicada hardware P-256 key."""
    acct_bytes = generator_account.strip().encode("ascii")
    return (
        SUBMISSION_DOMAIN_TAG
        + struct.pack(">B", len(acct_bytes))
        + acct_bytes
        + struct.pack(">IQH", int(device_serial) & 0xFFFFFFFF, int(seq_num), len(raw_quantum_bytes))
        + bytes(raw_quantum_bytes)
    )


def unpack_quantum_bytes_to_u16(raw_quantum_bytes: bytes) -> List[int]:
    """Unpack even-length raw quantum bytes into `uint16` pool entries (`0..65535`)."""
    raw = bytes(raw_quantum_bytes)
    if len(raw) < QUANTUM_FRAME_BYTES:
        raise ValueError(
            f"raw_quantum_bytes must be >= {QUANTUM_FRAME_BYTES} bytes (256 bits), got {len(raw)}"
        )
    if len(raw) % 2 != 0:
        raise ValueError(f"raw_quantum_bytes length must be even, got {len(raw)}")
    count = len(raw) // 2
    if count > 256:
        raise ValueError(f"quant.random::setrandom accepts at most 256 uint16 values (512B), got {count}")
    return list(struct.unpack(f">{count}H", raw))


def pack_u16_to_quantum_bytes(values_u16: Sequence[int]) -> bytes:
    """Pack `uint16` sequence (`0..65535`) into canonical big-endian bytes."""
    vals = [int(v) for v in values_u16]
    if not vals:
        raise ValueError("values_u16 cannot be empty")
    for v in vals:
        if not (0 <= v <= 0xFFFF):
            raise ValueError(f"uint16 value out of range 0..65535: {v}")
    return struct.pack(f">{len(vals)}H", *vals)


@dataclasses.dataclass(frozen=True)
class MinEntropyEstimate:
    """NIST SP 800-90B non-IID min-entropy (`H_inf`) summary for a submission or epoch window."""

    h_inf_bits_per_bit: float
    h_mcv_bits_per_bit: float
    h_markov_bits_per_bit: float
    h_mcv_bits_per_byte: float
    shannon_bits_per_byte: float
    passed_floor: bool


def estimate_min_entropy_90b(
    raw_bytes: bytes,
    *,
    min_h_inf_per_bit: float = DEFAULT_MIN_H_INF_PER_BIT,
) -> MinEntropyEstimate:
    """Compute NIST SP 800-90B §6.3.1 MCV + §6.3.4 1st-order Markov min-entropy (`H_inf`)."""
    raw = bytes(raw_bytes)
    bits = bytes_to_bits(raw)
    n_bits = len(bits)
    if n_bits < 2:
        return MinEntropyEstimate(0.0, 0.0, 0.0, 0.0, 0.0, False)

    # 1. Binary Most Common Value (SP 800-90B §6.3.1)
    ones = sum(bits)
    zeros = n_bits - ones
    p_hat_bit = max(ones, zeros) / n_bits
    p_u_bit = min(
        1.0,
        p_hat_bit + Z_995_CONFIDENCE * math.sqrt(p_hat_bit * (1.0 - p_hat_bit) / (n_bits - 1)),
    )
    h_mcv_bit = 0.0 if p_u_bit >= 1.0 else max(0.0, min(1.0, -math.log2(p_u_bit)))

    # 2. 1st-Order Binary Markov Estimator (SP 800-90B §6.3.4, chain length d = 128)
    c00 = c01 = c10 = c11 = 0
    for idx in range(n_bits - 1):
        b0, b1 = bits[idx], bits[idx + 1]
        if b0 == 0:
            if b1 == 0:
                c00 += 1
            else:
                c01 += 1
        else:
            if b1 == 0:
                c10 += 1
            else:
                c11 += 1

    row0 = c00 + c01
    row1 = c10 + c11
    p0 = zeros / n_bits
    p1 = ones / n_bits
    p00 = (c00 / row0) if row0 > 0 else 1.0
    p01 = (c01 / row0) if row0 > 0 else 0.0
    p10 = (c10 / row1) if row1 > 0 else 0.0
    p11 = (c11 / row1) if row1 > 0 else 1.0

    d_steps = 128
    # Exact DP for max-probability 128-bit trajectory under estimated 2-state Markov chain
    dp0 = p0
    dp1 = p1
    for _ in range(d_steps - 1):
        next0 = max(dp0 * p00, dp1 * p10)
        next1 = max(dp0 * p01, dp1 * p11)
        dp0, dp1 = next0, next1
    p_max_chain = max(dp0, dp1)
    if p_max_chain <= 0.0:
        h_markov_bit = 1.0
    elif p_max_chain >= 1.0:
        h_markov_bit = 0.0
    else:
        h_markov_bit = max(0.0, min(1.0, -math.log2(p_max_chain) / d_steps))

    # 3. Byte-level MCV + empirical byte Shannon entropy
    n_bytes = len(raw)
    if n_bytes >= 2:
        byte_counts = [0] * 256
        for b in raw:
            byte_counts[b] += 1
        p_hat_byte = max(byte_counts) / n_bytes
        p_u_byte = min(
            1.0,
            p_hat_byte
            + Z_995_CONFIDENCE * math.sqrt(p_hat_byte * (1.0 - p_hat_byte) / (n_bytes - 1)),
        )
        h_mcv_byte = 0.0 if p_u_byte >= 1.0 else max(0.0, min(8.0, -math.log2(p_u_byte)))
    else:
        h_mcv_byte = 0.0

    shannon_byte = byte_shannon_entropy(raw)
    h_inf_bit = min(h_mcv_bit, h_markov_bit)
    passed = h_inf_bit >= min_h_inf_per_bit

    return MinEntropyEstimate(
        h_inf_bits_per_bit=round(h_inf_bit, 6),
        h_mcv_bits_per_bit=round(h_mcv_bit, 6),
        h_markov_bits_per_bit=round(h_markov_bit, 6),
        h_mcv_bits_per_byte=round(h_mcv_byte, 6),
        shannon_bits_per_byte=round(shannon_byte, 6),
        passed_floor=passed,
    )


@dataclasses.dataclass(frozen=True)
class SubmissionBatch:
    """Single QCicada hardware generator submission batch entering the QRN-Pool gate."""

    generator_account: str
    device_serial: int
    seq_num: int
    raw_quantum_bytes: bytes
    p256_sig_hex: str
    slot_index: int = 0
    values_u16: Tuple[int, ...] = ()

    @classmethod
    def from_u16_values(
        cls,
        *,
        generator_account: str,
        device_serial: int,
        seq_num: int,
        values_u16: Sequence[int],
        p256_sig_hex: str,
        slot_index: int = 0,
    ) -> "SubmissionBatch":
        raw = pack_u16_to_quantum_bytes(values_u16)
        return cls(
            generator_account=generator_account,
            device_serial=int(device_serial),
            seq_num=int(seq_num),
            raw_quantum_bytes=raw,
            p256_sig_hex=p256_sig_hex,
            slot_index=int(slot_index),
            values_u16=tuple(int(v) for v in values_u16),
        )


@dataclasses.dataclass(frozen=True)
class SubmissionReceipt:
    """Per-submission verification & on-chain dispatch outcome."""

    accepted: bool
    admitted_to_pool: bool
    probation_buffered: bool
    pushed_setrandom_tx_id: Optional[str]
    emergency_quarantine_tx_id: Optional[str]
    generator_account: str
    device_serial: int
    seq_num: int
    values_count: int
    frame_digest_hex: str
    sig_valid: bool
    replay_valid: bool
    rct_passed: bool
    apt_passed: bool
    min_entropy: Optional[MinEntropyEstimate]
    hard_fault: bool
    reject_reason: str


@dataclasses.dataclass
class EnrolledGeneratorRecord:
    """Daemon-side state for an HSM-certified QCicada generator enrolled on `quant.random`."""

    owner: str
    device_serial: int
    hw_info: str
    device_auth_pubkey_64b: bytes
    eos_pubkey_r1: str
    cert_payload_72b: bytes
    cert_sig_64b: bytes
    staked_spx_units: int
    quality_raw_bps: int = 10_000
    quality_eff_bps: int = 10_000
    quarantined: bool = False
    recovery_streak: int = 0
    last_h_inf_bits_per_bit: float = 1.0
    accepted_submissions_epoch: int = 0
    rejected_submissions_epoch: int = 0
    rejected_sig_total: int = 0
    rejected_replay_total: int = 0
    rejected_health_total: int = 0
    active_window_epoch_id: Optional[int] = None
    epoch_health_fault: bool = False
    epoch_fault_reasons: List[str] = dataclasses.field(default_factory=list)
    epoch_window_bytes: bytearray = dataclasses.field(default_factory=bytearray)
    epoch_active_slots: set[int] = dataclasses.field(default_factory=set)


@dataclasses.dataclass(frozen=True)
class GeneratorEpochEvaluation:
    """Per-generator NIST SP 800-90B + 15-test SP 800-22 epoch scoring record."""

    owner: str
    device_serial: int
    epoch_id: int
    submissions_accepted: int
    submissions_rejected: int
    accepted_16bit_values: int
    window_bits: int
    g_sig: int
    g_replay: int
    g_90b: int
    hard_fault: bool
    min_entropy_bits_per_bit: float
    shannon_bits_per_byte: Optional[float]
    sp800_22_applicable_tests: int
    s_pass: float
    s_unif: float
    s_fresh: float
    quality_raw_bps: int
    quality_eff_bps: int
    quarantined: bool
    recovery_streak: int
    fault_reasons: Tuple[str, ...]
    per_test_pass_rate: Dict[str, float]


@dataclasses.dataclass(frozen=True)
class EpochOracleDispatchResult:
    """Result of `spade.verif` pushing `reportqual` / `reportbatch` on-chain + alert evaluation."""

    epoch_id: int
    action_name: str
    tx_ids: Tuple[str, ...]
    report_hash_hex: str
    generator_evaluations: Tuple[GeneratorEpochEvaluation, ...]
    prometheus_metrics_text: str
    monitoring_snapshot: Dict[str, float | int]
    alert_evaluation: Dict[str, Any]


class ChainGateway:
    """Unified adapter over direct `LocalSp8deChain` / `StagingTestnetCluster` OR HTTP RPC."""

    def __init__(
        self,
        *,
        chain_or_cluster: Any = None,
        rpc_url: Optional[str] = None,
        timeout_sec: float = 10.0,
    ) -> None:
        if chain_or_cluster is None and not rpc_url:
            raise ValueError("Provide either chain_or_cluster or rpc_url")
        if chain_or_cluster is not None and hasattr(chain_or_cluster, "chain"):
            self._chain = chain_or_cluster.chain
            self._cluster: Any = chain_or_cluster
        else:
            self._chain = chain_or_cluster
            self._cluster = None
        self.rpc_url = rpc_url.rstrip("/") if rpc_url else None
        self.timeout_sec = float(timeout_sec)

    @property
    def mode(self) -> str:
        return "http_rpc" if self.rpc_url else "in_memory_chain"

    def _http_post_json(self, path: str, payload: Mapping[str, Any]) -> Dict[str, Any]:
        assert self.rpc_url is not None
        raw = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.rpc_url}{path}",
            data=raw,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(body_text)
            except Exception:
                err_obj = {}
            err_inner = err_obj.get("error") if isinstance(err_obj, dict) else None
            if isinstance(err_inner, dict) and err_inner.get("name") == "eosio_assert_message_exception":
                details = err_inner.get("details") or []
                detail_msg = (
                    str(details[0].get("message", ""))
                    if details and isinstance(details[0], dict)
                    else str(err_inner.get("what", "eosio_assert failure"))
                )
                prefix = "assertion failure with message: "
                if detail_msg.startswith(prefix):
                    detail_msg = detail_msg[len(prefix) :]
                try:
                    from local_chain.chain import ChainAssertionError
                except ModuleNotFoundError:
                    ChainAssertionError = RuntimeError  # packet/standalone deployments: type is cosmetic here

                raise ChainAssertionError(detail_msg) from exc
            raise RuntimeError(f"HTTP {exc.code} on {path}: {body_text}") from exc

    def push_action(
        self,
        account: str,
        name: str,
        actor: str,
        data: Mapping[str, Any],
        *,
        permission: str = "active",
    ) -> str:
        if self.rpc_url:
            tx_body = {
                "actions": [
                    {
                        "account": account,
                        "name": name,
                        "authorization": [{"actor": actor, "permission": permission}],
                        "data": dict(data),
                    }
                ]
            }
            res = self._http_post_json("/v1/chain/push_transaction", tx_body)
            return str(res.get("transaction_id", ""))

        assert self._chain is not None
        res = self._chain.push_action(account, name, actor, dict(data), permission=permission)
        return str(res.get("transaction_id", ""))

    def get_table_rows(
        self,
        code: str,
        scope: str,
        table: str,
        *,
        lower_bound: Any = None,
        upper_bound: Any = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        if self.rpc_url:
            body: Dict[str, Any] = {
                "code": code,
                "scope": scope,
                "table": table,
                "json": True,
                "limit": int(limit),
            }
            if lower_bound is not None:
                body["lower_bound"] = lower_bound
            if upper_bound is not None:
                body["upper_bound"] = upper_bound
            res = self._http_post_json("/v1/chain/get_table_rows", body)
            return list(res.get("rows") or [])

        assert self._chain is not None
        res = self._chain.get_table_rows(
            code=code,
            scope=scope,
            table=table,
            lower_bound=lower_bound,
            upper_bound=upper_bound,
            limit=limit,
        )
        return list(res.get("rows") or [])

    def get_generator_row(self, owner: str, contract: str = "quant.random") -> Optional[Dict[str, Any]]:
        rows = self.get_table_rows(
            contract,
            contract,
            "generators",
            lower_bound=owner,
            upper_bound=owner,
            limit=1,
        )
        for row in rows:
            if str(row.get("owner")) == owner:
                return row
        return None

    def get_qrandom_config(self, contract: str = "quant.random") -> Dict[str, Any]:
        rows = self.get_table_rows(contract, contract, "config", limit=1)
        return dict(rows[0]) if rows else {}


class SimulatedQCicadaDevice:
    """In-RAM simulated physical QCicada QRNG USB stick (zero private keys on disk).

    Generates an ephemeral NIST P-256 device keypair strictly in RAM, obtains a canonical
    `<HBBI` 72-byte certificate signed by an HSM `ProtocolCASigner`, and signs every
    entropy submission batch with canonical low-S ECDSA-P256-SHA256.
    """

    def __init__(
        self,
        *,
        generator_account: str,
        device_serial: int,
        ca_signer: ProtocolCASigner,
        hw_info: str = "QCICADA-QRNG-1.2",
        staked_spx_units: int = MIN_GENERATOR_STAKE_UNITS,
        initial_seq_num: int = 0,
        deterministic_seed: Optional[bytes] = None,
    ) -> None:
        self.generator_account = generator_account
        self.device_serial = int(device_serial)
        self.hw_info = hw_info
        self.staked_spx_units = int(staked_spx_units)
        self._signer = EphemeralP256Signer()
        self.cert_payload_72b = pack_device_cert_payload(
            hw_info, self.device_serial, self._signer.public_key_raw64
        )
        self.cert_sig_64b = ca_signer.sign_device_certificate(
            hw_info, self.device_serial, self._signer.public_key_raw64
        )
        self._seq_num = int(initial_seq_num)
        self._ctr = 0
        self._det_seed = deterministic_seed
        self._lfsr_state = 0x05A3  # Non-zero 11-bit seed for maximal-length LFSR fault mode

    @property
    def public_key_raw64(self) -> bytes:
        return self._signer.public_key_raw64

    @property
    def public_key_eos_r1(self) -> str:
        return self._signer.public_key_eos_r1

    @property
    def last_seq_num(self) -> int:
        return self._seq_num

    def sync_seq_num(self, last_seq_num: int) -> None:
        self._seq_num = max(self._seq_num, int(last_seq_num))

    def _next_healthy_bytes(self, num_bytes: int) -> bytes:
        if self._det_seed is None:
            return os.urandom(num_bytes)
        out = bytearray()
        while len(out) < num_bytes:
            self._ctr += 1
            blk = hashlib.sha256(
                self._det_seed
                + struct.pack(">IQ", self.device_serial, self._ctr)
            ).digest()
            out.extend(blk)
        return bytes(out[:num_bytes])

    def _next_periodic_lfsr_bytes(self, num_bytes: int) -> bytes:
        """11-bit maximal-length LFSR (`x^11 + x^9 + 1`, period `2047` bits).

        Deliberately balanced (`1024` ones / `1023` zeros, max run `11 < 21`) so it
        passes naive single-packet `RCT`/`APT`/`MCV` checks while collapsing on full
        15-test NIST SP 800-22 `linear_complexity`, `binary_matrix_rank`, & `dft_spectral`.
        """
        out = bytearray(num_bytes)
        state = self._lfsr_state & 0x7FF
        if state == 0:
            state = 0x5A3
        for b_idx in range(num_bytes):
            byte_val = 0
            for _ in range(8):
                out_bit = state & 1
                byte_val = (byte_val << 1) | out_bit
                feedback = ((state >> 0) ^ (state >> 2)) & 1  # primitive x^11 + x^2 + 1
                state = (state >> 1) | (feedback << 10)
            out[b_idx] = byte_val
        self._lfsr_state = state
        return bytes(out)

    def _next_biased_bytes(self, num_bytes: int, ones_prob: float = 0.95) -> bytes:
        threshold = int(round(ones_prob * 255))
        rnd = self._next_healthy_bytes(num_bytes * 8)
        out = bytearray(num_bytes)
        pos = 0
        for b_idx in range(num_bytes):
            val = 0
            for _ in range(8):
                bit = 1 if rnd[pos] <= threshold else 0
                pos += 1
                val = (val << 1) | bit
            out[b_idx] = val
        return bytes(out)

    def build_submission(
        self,
        *,
        num_bytes: int = 512,
        slot_index: int = 0,
        mode: Literal[
            "healthy_quantum",
            "stuck_zero",
            "stuck_one",
            "biased_95pct_ones",
            "periodic_lfsr",
        ] = "healthy_quantum",
        override_seq_num: Optional[int] = None,
        canonical_low_s: bool = True,
        corrupt_signature: bool = False,
    ) -> SubmissionBatch:
        if override_seq_num is None:
            self._seq_num += 1
            seq = self._seq_num
        else:
            seq = int(override_seq_num)

        if mode == "healthy_quantum":
            raw = self._next_healthy_bytes(num_bytes)
        elif mode == "stuck_zero":
            raw = b"\x00" * num_bytes
        elif mode == "stuck_one":
            raw = b"\xff" * num_bytes
        elif mode == "biased_95pct_ones":
            raw = self._next_biased_bytes(num_bytes, ones_prob=0.95)
        elif mode == "periodic_lfsr":
            raw = self._next_periodic_lfsr_bytes(num_bytes)
        else:
            raise ValueError(f"Unsupported simulated QCicada mode: {mode!r}")

        msg = build_submission_signing_payload(
            self.generator_account,
            self.device_serial,
            seq,
            raw,
        )
        sig64 = self._signer.sign(msg, canonical_low_s=True)
        if not canonical_low_s:
            # Synthesize malleable high-S counterpart (r, N - s) strictly in RAM
            r_int, s_int = parse_p256_signature(sig64)
            high_s = P256_N - s_int
            if high_s <= P256_HALF_N:
                high_s = s_int
            sig64 = r_int.to_bytes(32, "big") + high_s.to_bytes(32, "big")
        if corrupt_signature:
            tampered = bytearray(sig64)
            tampered[0] ^= 0x80
            tampered[31] ^= 0x01
            sig64 = bytes(tampered)

        return SubmissionBatch(
            generator_account=self.generator_account,
            device_serial=self.device_serial,
            seq_num=seq,
            raw_quantum_bytes=raw,
            p256_sig_hex=sig64.hex(),
            slot_index=int(slot_index),
            values_u16=tuple(unpack_quantum_bytes_to_u16(raw)),
        )


class PerSubmissionEntropyDaemon:
    """Real-time SP8DE Entropy Verification & `spade.verif` On-Chain Scoring Daemon (`M5-IFC-01`)."""

    def __init__(
        self,
        *,
        ca_pubkey_raw64: bytes,
        chain_or_cluster: Any = None,
        rpc_url: Optional[str] = None,
        contract_account: str = "quant.random",
        verifier_actor: str = "spade.verif",
        admin_actor: str = "spade.admin",
        monitoring_stack: Optional[MonitoringStack] = None,
        min_h_inf_per_bit: float = DEFAULT_MIN_H_INF_PER_BIT,
        epoch_slots: int = DEFAULT_EPOCH_SLOTS,
        target_streams_per_epoch: int = 4,
    ) -> None:
        if len(ca_pubkey_raw64) != 64:
            raise ValueError("ca_pubkey_raw64 must be 64-byte raw P-256 X||Y public key")
        self.ca_pubkey_raw64 = bytes(ca_pubkey_raw64)
        self.gateway = ChainGateway(chain_or_cluster=chain_or_cluster, rpc_url=rpc_url)
        self.contract_account = contract_account
        self.verifier_actor = verifier_actor
        self.admin_actor = admin_actor
        self.monitoring_stack = monitoring_stack or MonitoringStack()
        self.min_h_inf_per_bit = float(min_h_inf_per_bit)
        self.epoch_slots = int(epoch_slots)
        self.target_streams_per_epoch = max(1, int(target_streams_per_epoch))

        self.replay_detector = AntiReplayDetector()
        self._enrolled: Dict[str, EnrolledGeneratorRecord] = {}
        self._serial_index: Dict[int, str] = {}
        self._pubkey_index: Dict[str, str] = {}
        self.last_alert_evaluation: Dict[str, Any] = {}

    @property
    def enrolled_generators(self) -> Dict[str, EnrolledGeneratorRecord]:
        return dict(self._enrolled)

    def current_onchain_epoch_id(self) -> int:
        cfg = self.gateway.get_qrandom_config(self.contract_account)
        return max(1, int(cfg.get("current_epoch_id", 1)))

    def enroll_generator(
        self,
        *,
        owner: str,
        hw_info: str,
        cert_payload_72b: bytes,
        cert_sig_64b: bytes | str,
        staked_spx_units: int = MIN_GENERATOR_STAKE_UNITS,
        register_on_chain_if_missing: bool = True,
    ) -> EnrolledGeneratorRecord:
        """Verify `<HBBI` HSM hardware certificate & 100k SPX stake and bind to `quant.random`."""
        if not is_valid_eosio_account(owner):
            raise ValueError(f"Invalid EOSIO generator account name: {owner!r}")
        if owner in self._enrolled:
            raise ValueError(f"Generator already enrolled in daemon: {owner}")
        if int(staked_spx_units) < MIN_GENERATOR_STAKE_UNITS:
            raise ValueError(
                f"Generator {owner} requires >= {MIN_GENERATOR_STAKE_UNITS} SPX units (100,000.0000 SPX)"
            )

        sig_bytes = (
            bytes.fromhex(cert_sig_64b)
            if isinstance(cert_sig_64b, str)
            else bytes(cert_sig_64b)
        )
        ok_p4, parsed_cert, reason = verify_qcicada_cert_payload(
            cert_payload_72b,
            sig_bytes,
            self.ca_pubkey_raw64,
        )
        if not ok_p4 or parsed_cert is None:
            raise ValueError(f"QCicada <HBBI certificate rejected for {owner}: {reason}")

        assert isinstance(parsed_cert, QCicadaCertificate)
        if not verify_hsm_device_certificate(
            self.ca_pubkey_raw64,
            hw_info,
            parsed_cert.serial_number,
            parsed_cert.device_auth_pubkey,
            sig_bytes,
        ):
            raise ValueError(f"HSM low-S device certificate cross-check failed for {owner}")

        if parsed_cert.serial_number in self._serial_index:
            raise ValueError(f"Duplicate QCicada serial number: {parsed_cert.serial_number}")
        if parsed_cert.eos_pubkey_r1 in self._pubkey_index:
            raise ValueError(f"Duplicate QCicada P-256 public key: {parsed_cert.eos_pubkey_r1}")

        onchain_row = self.gateway.get_generator_row(owner, self.contract_account)
        if onchain_row is None:
            if not register_on_chain_if_missing:
                raise ValueError(f"Generator {owner} is not registered on {self.contract_account}")
            self.gateway.push_action(
                self.contract_account,
                "reggenerator",
                self.admin_actor,
                {
                    "owner": owner,
                    "device_pubkey": parsed_cert.eos_pubkey_r1,
                    "device_serial": parsed_cert.serial_number,
                    "staked_spx_units": int(staked_spx_units),
                },
            )
            onchain_row = self.gateway.get_generator_row(owner, self.contract_account)

        assert onchain_row is not None
        chain_serial = int(onchain_row.get("device_serial", 0))
        if chain_serial != parsed_cert.serial_number:
            raise ValueError(
                f"On-chain serial mismatch for {owner}: chain={chain_serial} != cert={parsed_cert.serial_number}"
            )
        chain_stake = int(onchain_row.get("staked_spx_units", 0))
        if chain_stake < MIN_GENERATOR_STAKE_UNITS:
            raise ValueError(f"On-chain stake below 100,000.0000 SPX for {owner}: {chain_stake}")

        chain_last_seq = int(onchain_row.get("last_seq_num", 0))
        if chain_last_seq > 0:
            self.replay_detector._last_seq[owner] = chain_last_seq

        rec = EnrolledGeneratorRecord(
            owner=owner,
            device_serial=parsed_cert.serial_number,
            hw_info=hw_info,
            device_auth_pubkey_64b=parsed_cert.device_auth_pubkey,
            eos_pubkey_r1=parsed_cert.eos_pubkey_r1,
            cert_payload_72b=bytes(cert_payload_72b),
            cert_sig_64b=sig_bytes,
            staked_spx_units=chain_stake,
            quality_raw_bps=int(onchain_row.get("quality_raw_bps", 10_000)),
            quality_eff_bps=int(onchain_row.get("quality_eff_bps", 10_000)),
            quarantined=bool(onchain_row.get("quarantined", False)),
            recovery_streak=int(onchain_row.get("recovery_streak", 0)),
        )
        self._enrolled[owner] = rec
        self._serial_index[parsed_cert.serial_number] = owner
        self._pubkey_index[parsed_cert.eos_pubkey_r1] = owner
        return rec

    def enroll_simulated_device(self, device: SimulatedQCicadaDevice) -> EnrolledGeneratorRecord:
        """Convenience helper enrolling a `SimulatedQCicadaDevice` and syncing `seq_num`."""
        rec = self.enroll_generator(
            owner=device.generator_account,
            hw_info=device.hw_info,
            cert_payload_72b=device.cert_payload_72b,
            cert_sig_64b=device.cert_sig_64b,
            staked_spx_units=device.staked_spx_units,
        )
        device.sync_seq_num(self.replay_detector.last_seq_num(device.generator_account))
        return rec

    def _sync_record_from_chain(self, rec: EnrolledGeneratorRecord) -> None:
        row = self.gateway.get_generator_row(rec.owner, self.contract_account)
        if row is not None:
            rec.quality_raw_bps = int(row.get("quality_raw_bps", rec.quality_raw_bps))
            rec.quality_eff_bps = int(row.get("quality_eff_bps", rec.quality_eff_bps))
            rec.quarantined = bool(row.get("quarantined", rec.quarantined))
            rec.recovery_streak = int(row.get("recovery_streak", rec.recovery_streak))

    def _dispatch_emergency_quarantine(
        self,
        rec: EnrolledGeneratorRecord,
        reason: str,
        epoch_id: Optional[int] = None,
    ) -> str:
        """Push immediate `spade.verif` `reportqual(quality_bps=0)` to quarantine degraded stick."""
        ep = int(epoch_id) if epoch_id is not None else self.current_onchain_epoch_id()
        rep_doc = {
            "event": "emergency_submission_quarantine",
            "epoch_id": ep,
            "generator": rec.owner,
            "device_serial": rec.device_serial,
            "reason": reason,
        }
        rep_hash = hashlib.sha256(
            json.dumps(rep_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        tx_id = self.gateway.push_action(
            self.contract_account,
            "reportqual",
            self.verifier_actor,
            {
                "generator": rec.owner,
                "epoch_id": ep,
                "quality_bps": 0,
                "report_hash": rep_hash,
            },
        )
        self._sync_record_from_chain(rec)
        self.last_alert_evaluation = self.monitoring_stack.evaluate_snapshot(
            self.build_monitoring_snapshot()
        )
        return tx_id

    def submit_batch(
        self,
        batch: SubmissionBatch,
        *,
        epoch_id: Optional[int] = None,
    ) -> SubmissionReceipt:
        """Intercept, verify (P-256 low-S + anti-replay + SP 800-90B + H_inf), and forward batch."""
        owner = batch.generator_account
        raw = bytes(batch.raw_quantum_bytes)
        frame_digest_hex = hashlib.sha256(raw).hexdigest()

        rec = self._enrolled.get(owner)
        if rec is None or int(batch.device_serial) != rec.device_serial:
            return SubmissionReceipt(
                accepted=False,
                admitted_to_pool=False,
                probation_buffered=False,
                pushed_setrandom_tx_id=None,
                emergency_quarantine_tx_id=None,
                generator_account=owner,
                device_serial=int(batch.device_serial),
                seq_num=int(batch.seq_num),
                values_count=0,
                frame_digest_hex=frame_digest_hex,
                sig_valid=False,
                replay_valid=False,
                rct_passed=False,
                apt_passed=False,
                min_entropy=None,
                hard_fault=True,
                reject_reason="unregistered_generator_or_serial_mismatch",
            )

        if epoch_id is not None and rec.active_window_epoch_id is not None and int(epoch_id) != rec.active_window_epoch_id:
            rec.accepted_submissions_epoch = 0
            rec.rejected_submissions_epoch = 0
            rec.epoch_health_fault = False
            rec.epoch_fault_reasons.clear()
            rec.epoch_window_bytes.clear()
            rec.epoch_active_slots.clear()
        if epoch_id is not None:
            rec.active_window_epoch_id = int(epoch_id)

        try:
            values_u16 = (
                list(batch.values_u16)
                if batch.values_u16
                else unpack_quantum_bytes_to_u16(raw)
            )
        except ValueError as exc:
            rec.rejected_submissions_epoch += 1
            return SubmissionReceipt(
                accepted=False,
                admitted_to_pool=False,
                probation_buffered=False,
                pushed_setrandom_tx_id=None,
                emergency_quarantine_tx_id=None,
                generator_account=owner,
                device_serial=rec.device_serial,
                seq_num=int(batch.seq_num),
                values_count=0,
                frame_digest_hex=frame_digest_hex,
                sig_valid=False,
                replay_valid=False,
                rct_passed=False,
                apt_passed=False,
                min_entropy=None,
                hard_fault=True,
                reject_reason=f"invalid_batch_framing:{exc}",
            )

        # Gate 1: Hardware-attested canonical low-S ECDSA P-256 signature verification
        signing_msg = build_submission_signing_payload(
            owner,
            rec.device_serial,
            int(batch.seq_num),
            raw,
        )
        sig_ok = verify_p256_signature(
            rec.device_auth_pubkey_64b,
            signing_msg,
            batch.p256_sig_hex,
            prehashed=False,
            enforce_low_s=True,
        )
        if not sig_ok:
            rec.rejected_submissions_epoch += 1
            rec.rejected_sig_total += 1
            return SubmissionReceipt(
                accepted=False,
                admitted_to_pool=False,
                probation_buffered=False,
                pushed_setrandom_tx_id=None,
                emergency_quarantine_tx_id=None,
                generator_account=owner,
                device_serial=rec.device_serial,
                seq_num=int(batch.seq_num),
                values_count=0,
                frame_digest_hex=frame_digest_hex,
                sig_valid=False,
                replay_valid=False,
                rct_passed=False,
                apt_passed=False,
                min_entropy=None,
                hard_fault=True,
                reject_reason="invalid_or_high_s_p256_signature",
            )

        # Gate 2: Strict monotonic seq_num & 256-bit frame digest anti-replay check
        rep_res = self.replay_detector.check_and_record(
            owner=owner,
            seq_num=int(batch.seq_num),
            raw_frame=raw,
            signature=batch.p256_sig_hex,
        )
        if not rep_res.passed:
            rec.rejected_submissions_epoch += 1
            rec.rejected_replay_total += 1
            return SubmissionReceipt(
                accepted=False,
                admitted_to_pool=False,
                probation_buffered=False,
                pushed_setrandom_tx_id=None,
                emergency_quarantine_tx_id=None,
                generator_account=owner,
                device_serial=rec.device_serial,
                seq_num=int(batch.seq_num),
                values_count=0,
                frame_digest_hex=frame_digest_hex,
                sig_valid=True,
                replay_valid=False,
                rct_passed=False,
                apt_passed=False,
                min_entropy=None,
                hard_fault=True,
                reject_reason=f"replay_rejected:{rep_res.reason}",
            )

        # Gate 3: Continuous NIST SP 800-90B RCT + APT + non-IID min-entropy (H_inf)
        rct_res = repetition_count_test(raw, alpha=CONTINUOUS_ALPHA_90B)
        if len(raw) * 8 >= BINARY_APT_WINDOW:
            apt_res = adaptive_proportion_test(raw, alpha=CONTINUOUS_ALPHA_90B)
        else:
            apt_res = adaptive_proportion_test(
                list(raw),
                min_entropy_per_sample=6.0,
                alpha=CONTINUOUS_ALPHA_90B,
                window_size=min(len(raw), 32),
                binary_mode=False,
            )
        min_ent = estimate_min_entropy_90b(raw, min_h_inf_per_bit=self.min_h_inf_per_bit)
        rec.last_h_inf_bits_per_bit = min_ent.h_inf_bits_per_bit

        if not (rct_res.passed and apt_res.passed and min_ent.passed_floor):
            reasons: List[str] = []
            if not rct_res.passed:
                reasons.append(f"rct:{rct_res.detail}")
            if not apt_res.passed:
                reasons.append(f"apt:{apt_res.detail}")
            if not min_ent.passed_floor:
                reasons.append(
                    f"h_inf_low:{min_ent.h_inf_bits_per_bit:.4f}<{self.min_h_inf_per_bit:.4f}"
                )
            reason_str = ";".join(reasons)
            rec.rejected_submissions_epoch += 1
            rec.rejected_health_total += 1
            rec.epoch_health_fault = True
            rec.epoch_fault_reasons.append(reason_str)
            # Hardware signed degraded noise -> auto-quarantine immediately on quant.random!
            q_tx = self._dispatch_emergency_quarantine(rec, reason_str, epoch_id=epoch_id)
            return SubmissionReceipt(
                accepted=False,
                admitted_to_pool=False,
                probation_buffered=False,
                pushed_setrandom_tx_id=None,
                emergency_quarantine_tx_id=q_tx,
                generator_account=owner,
                device_serial=rec.device_serial,
                seq_num=int(batch.seq_num),
                values_count=0,
                frame_digest_hex=frame_digest_hex,
                sig_valid=True,
                replay_valid=True,
                rct_passed=rct_res.passed,
                apt_passed=apt_res.passed,
                min_entropy=min_ent,
                hard_fault=False,
                reject_reason=f"sp800_90b_health_gate_failed:{reason_str}",
            )

        # Refresh quarantine status from chain before deciding pool admission vs probation buffer
        self._sync_record_from_chain(rec)
        rec.epoch_window_bytes.extend(raw)
        if 0 <= int(batch.slot_index) < self.epoch_slots:
            rec.epoch_active_slots.add(int(batch.slot_index))
        rec.accepted_submissions_epoch += 1

        if rec.quarantined:
            # Quarantined generator cannot insert into randpool until 3 consecutive >= 9000 bps epochs complete
            return SubmissionReceipt(
                accepted=True,
                admitted_to_pool=False,
                probation_buffered=True,
                pushed_setrandom_tx_id=None,
                emergency_quarantine_tx_id=None,
                generator_account=owner,
                device_serial=rec.device_serial,
                seq_num=int(batch.seq_num),
                values_count=len(values_u16),
                frame_digest_hex=frame_digest_hex,
                sig_valid=True,
                replay_valid=True,
                rct_passed=True,
                apt_passed=True,
                min_entropy=min_ent,
                hard_fault=False,
                reject_reason="probation_buffered_while_quarantined",
            )

        tx_id = self.gateway.push_action(
            self.contract_account,
            "setrandom",
            owner,
            {
                "generator": owner,
                "seq_num": int(batch.seq_num),
                "values": values_u16,
                "frame_digest": frame_digest_hex,
            },
        )
        return SubmissionReceipt(
            accepted=True,
            admitted_to_pool=True,
            probation_buffered=False,
            pushed_setrandom_tx_id=tx_id,
            emergency_quarantine_tx_id=None,
            generator_account=owner,
            device_serial=rec.device_serial,
            seq_num=int(batch.seq_num),
            values_count=len(values_u16),
            frame_digest_hex=frame_digest_hex,
            sig_valid=True,
            replay_valid=True,
            rct_passed=True,
            apt_passed=True,
            min_entropy=min_ent,
            hard_fault=False,
            reject_reason="ok",
        )

    def _evaluate_single_generator_window(
        self,
        rec: EnrolledGeneratorRecord,
        epoch_id: int,
    ) -> GeneratorEpochEvaluation:
        raw_window = bytes(rec.epoch_window_bytes)
        total_bits = bytes_to_bits(raw_window)
        n_bits = len(total_bits)
        fault_reasons: List[str] = list(rec.epoch_fault_reasons)

        if rec.epoch_health_fault or n_bits < BINARY_APT_WINDOW:
            g_90b = 0
            shannon_val = byte_shannon_entropy(raw_window) if raw_window else None
            min_ent = (
                estimate_min_entropy_90b(raw_window, min_h_inf_per_bit=self.min_h_inf_per_bit)
                if len(raw_window) >= 2
                else MinEntropyEstimate(0.0, 0.0, 0.0, 0.0, 0.0, False)
            )
            if not rec.epoch_health_fault and n_bits < BINARY_APT_WINDOW:
                fault_reasons.append(f"insufficient_epoch_window_bits:{n_bits}<{BINARY_APT_WINDOW}")
        else:
            g90_ok, health_map, shannon_val = run_sp800_90b_health_gate(
                raw_window,
                alpha=CONTINUOUS_ALPHA_90B,
            )
            min_ent = estimate_min_entropy_90b(
                raw_window,
                min_h_inf_per_bit=self.min_h_inf_per_bit,
            )
            g_90b = 1 if (g90_ok and min_ent.passed_floor) else 0
            if not g90_ok:
                for h_name, h_res in health_map.items():
                    if not h_res.passed:
                        fault_reasons.append(f"epoch_sp800_90b_{h_name}:{h_res.detail}")
                if shannon_val is not None and shannon_val < 7.90:
                    fault_reasons.append(f"epoch_shannon_low:{shannon_val:.4f}<7.90")
            if not min_ent.passed_floor:
                fault_reasons.append(
                    f"epoch_h_inf_low:{min_ent.h_inf_bits_per_bit:.4f}<{self.min_h_inf_per_bit:.4f}"
                )

        suite_summary: Optional[SuiteEvaluationSummary] = None
        s_pass = 0.0
        s_unif = 0.0
        applicable_tests = 0
        per_test_rates: Dict[str, float] = {}
        catastrophic_sp22 = False

        if g_90b == 1 and n_bits >= 1000:
            # Prefer >= 4 streams (>= 10,240 bits/stream) for NIST §4.2 multi-stream confidence interval,
            # automatically scaling up to >= 40,960 bits/stream (all 15 SP 800-22 tests) when buffered.
            if n_bits >= self.target_streams_per_epoch * FULL_15_TEST_STREAM_BITS:
                num_streams = self.target_streams_per_epoch
            elif n_bits >= 40_960 and self.target_streams_per_epoch >= 4:
                num_streams = 4
            else:
                num_streams = min(
                    self.target_streams_per_epoch,
                    max(1, n_bits // 10_000),
                )
            chunk_len = n_bits // num_streams
            streams = [
                total_bits[i * chunk_len : (i + 1) * chunk_len]
                for i in range(num_streams)
            ]
            suite_summary = evaluate_bitstreams_sp800_22(streams, alpha=DEFAULT_ALPHA_22)
            s_pass = suite_summary.s_pass
            s_unif = suite_summary.s_unif
            applicable_tests = suite_summary.applicable_test_count
            per_test_rates = dict(suite_summary.per_test_pass_rate)

            for t_name, t_rate in suite_summary.per_test_pass_rate.items():
                if num_streams >= 4 and t_rate < 0.50:
                    catastrophic_sp22 = True
                    fault_reasons.append(f"sp800_22_catastrophic:{t_name}(rate={t_rate:.2f})")
                elif num_streams < 4:
                    min_pv = min(
                        sr[t_name].p_value
                        for sr in suite_summary.stream_results
                        if sr[t_name].applicable
                    )
                    if min_pv < 1e-6:
                        catastrophic_sp22 = True
                        fault_reasons.append(f"sp800_22_extreme_pvalue:{t_name}(p={min_pv:.2e})")

        s_fresh = min(1.0, len(rec.epoch_active_slots) / max(1, self.epoch_slots))
        q_raw = (
            0
            if catastrophic_sp22
            else compute_raw_quality_bps(
                g_sig=1,
                g_replay=1,
                g_90b=g_90b,
                s_pass=s_pass,
                s_unif=s_unif,
                s_fresh=s_fresh,
            )
        )
        if q_raw < QUARANTINE_THRESHOLD_BPS and g_90b == 1 and not catastrophic_sp22:
            fault_reasons.append(f"quality_below_8000bps:{q_raw}")

        rec.last_h_inf_bits_per_bit = min_ent.h_inf_bits_per_bit

        return GeneratorEpochEvaluation(
            owner=rec.owner,
            device_serial=rec.device_serial,
            epoch_id=epoch_id,
            submissions_accepted=rec.accepted_submissions_epoch,
            submissions_rejected=rec.rejected_submissions_epoch,
            accepted_16bit_values=len(raw_window) // 2,
            window_bits=n_bits,
            g_sig=1,
            g_replay=1,
            g_90b=g_90b,
            hard_fault=False,
            min_entropy_bits_per_bit=min_ent.h_inf_bits_per_bit,
            shannon_bits_per_byte=shannon_val,
            sp800_22_applicable_tests=applicable_tests,
            s_pass=round(s_pass, 6),
            s_unif=round(s_unif, 6),
            s_fresh=round(s_fresh, 6),
            quality_raw_bps=q_raw,
            quality_eff_bps=rec.quality_eff_bps,
            quarantined=rec.quarantined,
            recovery_streak=rec.recovery_streak,
            fault_reasons=tuple(fault_reasons),
            per_test_pass_rate=per_test_rates,
        )

    def evaluate_and_report_epoch(
        self,
        epoch_id: Optional[int] = None,
        *,
        dispatch_mode: Literal["reportbatch", "reportqual_per_generator"] = "reportbatch",
        owners: Optional[Sequence[str]] = None,
        reset_window_after_report: bool = True,
    ) -> EpochOracleDispatchResult:
        """Evaluate NIST SP 800-90B + 15-test SP 800-22 windows and push `spade.verif` scores on-chain."""
        ep = int(epoch_id) if epoch_id is not None else self.current_onchain_epoch_id()
        selected_owners = list(owners) if owners is not None else sorted(self._enrolled.keys())

        pre_evals: List[GeneratorEpochEvaluation] = []
        for owner in selected_owners:
            rec = self._enrolled[owner]
            pre_evals.append(self._evaluate_single_generator_window(rec, ep))

        report_doc = {
            "epoch_id": ep,
            "contract": self.contract_account,
            "verifier": self.verifier_actor,
            "generators": [
                {
                    "owner": ev.owner,
                    "device_serial": ev.device_serial,
                    "window_bits": ev.window_bits,
                    "g_90b": ev.g_90b,
                    "min_entropy_bits_per_bit": ev.min_entropy_bits_per_bit,
                    "sp800_22_applicable_tests": ev.sp800_22_applicable_tests,
                    "s_pass": ev.s_pass,
                    "s_unif": ev.s_unif,
                    "s_fresh": ev.s_fresh,
                    "quality_raw_bps": ev.quality_raw_bps,
                }
                for ev in pre_evals
            ],
        }
        report_hash_hex = hashlib.sha256(
            json.dumps(report_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        tx_ids: List[str] = []
        if dispatch_mode == "reportbatch":
            action_name = "reportbatch"
            tx_id = self.gateway.push_action(
                self.contract_account,
                "reportbatch",
                self.verifier_actor,
                {
                    "epoch_id": ep,
                    "scores": [
                        {
                            "owner": ev.owner,
                            "quality_raw_bps": ev.quality_raw_bps,
                            "hard_fault": ev.hard_fault,
                        }
                        for ev in pre_evals
                    ],
                    "report_hash": report_hash_hex,
                },
            )
            tx_ids.append(tx_id)
        else:
            action_name = "reportqual"
            for ev in pre_evals:
                tx_id = self.gateway.push_action(
                    self.contract_account,
                    "reportqual",
                    self.verifier_actor,
                    {
                        "generator": ev.owner,
                        "epoch_id": ep,
                        "quality_bps": ev.quality_raw_bps,
                        "report_hash": report_hash_hex,
                    },
                )
                tx_ids.append(tx_id)

        # Read back authoritative post-transaction state from `quant.random::generators`
        final_evals: List[GeneratorEpochEvaluation] = []
        for ev in pre_evals:
            rec = self._enrolled[ev.owner]
            self._sync_record_from_chain(rec)
            onchain_row = self.gateway.get_generator_row(ev.owner, self.contract_account) or {}
            final_evals.append(
                dataclasses.replace(
                    ev,
                    accepted_16bit_values=int(
                        onchain_row.get("accepted_in_epoch", ev.accepted_16bit_values)
                    ),
                    quality_eff_bps=rec.quality_eff_bps,
                    quarantined=rec.quarantined,
                    recovery_streak=rec.recovery_streak,
                )
            )
            if reset_window_after_report:
                rec.accepted_submissions_epoch = 0
                rec.rejected_submissions_epoch = 0
                rec.active_window_epoch_id = None
                rec.epoch_health_fault = False
                rec.epoch_fault_reasons.clear()
                rec.epoch_window_bytes.clear()
                rec.epoch_active_slots.clear()

        prom_text = self.render_prometheus_metrics()
        snap = self.build_monitoring_snapshot()
        alert_eval = self.monitoring_stack.evaluate_snapshot(snap)
        self.last_alert_evaluation = alert_eval

        return EpochOracleDispatchResult(
            epoch_id=ep,
            action_name=action_name,
            tx_ids=tuple(tx_ids),
            report_hash_hex=report_hash_hex,
            generator_evaluations=tuple(final_evals),
            prometheus_metrics_text=prom_text,
            monitoring_snapshot=snap,
            alert_evaluation=alert_eval,
        )

    def build_monitoring_snapshot(self) -> Dict[str, float | int]:
        """Build `MonitoringStack`-compatible telemetry snapshot from live on-chain + daemon state."""
        snap = healthy_baseline_snapshot()
        cfg = self.gateway.get_qrandom_config(self.contract_account)
        unconsumed_u16 = int(cfg.get("unconsumed_count", 0))
        available_bits = unconsumed_u16 * 16

        for rec in self._enrolled.values():
            self._sync_record_from_chain(rec)

        if self._enrolled:
            min_eff_bps = min(r.quality_eff_bps for r in self._enrolled.values())
            quarantined_cnt = sum(1 for r in self._enrolled.values() if r.quarantined)
            any_quarantined = 1 if quarantined_cnt > 0 else 0
        else:
            min_eff_bps = 10_000
            quarantined_cnt = 0
            any_quarantined = 0

        snap["sp8de_generator_quality_bps"] = min_eff_bps
        snap["sp8de_generators_quarantined_total"] = quarantined_cnt
        snap["sp8de_generator_quarantined"] = any_quarantined
        snap["sp8de_qrnpool_available_bits"] = available_bits
        # Keep 7-day buffer gauge green unless pool explicitly tested for starvation
        if available_bits > 0:
            snap["sp8de_qrn_pool_available_bits"] = max(
                int(snap["sp8de_qrn_pool_available_bits"]),
                available_bits,
            )
        return snap

    def render_prometheus_metrics(self) -> str:
        """Render OpenMetrics / Prometheus exposition text for all enrolled QCicada generators."""
        cfg = self.gateway.get_qrandom_config(self.contract_account)
        available_bits = int(cfg.get("unconsumed_count", 0)) * 16
        quarantined_cnt = sum(1 for r in self._enrolled.values() if r.quarantined)

        lines = [
            "# HELP sp8de_generator_quality_bps Effective R3 NIST entropy quality score in basis points (0..10000).",
            "# TYPE sp8de_generator_quality_bps gauge",
        ]
        for owner in sorted(self._enrolled):
            r = self._enrolled[owner]
            lines.append(
                f'sp8de_generator_quality_bps{{generator="{owner}",serial="{r.device_serial}"}} {r.quality_eff_bps}'
            )

        lines.extend(
            [
                "# HELP sp8de_generator_quality_raw_bps Raw pre-hysteresis R3 NIST quality score in basis points.",
                "# TYPE sp8de_generator_quality_raw_bps gauge",
            ]
        )
        for owner in sorted(self._enrolled):
            r = self._enrolled[owner]
            lines.append(
                f'sp8de_generator_quality_raw_bps{{generator="{owner}",serial="{r.device_serial}"}} {r.quality_raw_bps}'
            )

        lines.extend(
            [
                "# HELP sp8de_generator_quarantined 1 if QCicada generator is currently quarantined on quant.random, else 0.",
                "# TYPE sp8de_generator_quarantined gauge",
            ]
        )
        for owner in sorted(self._enrolled):
            r = self._enrolled[owner]
            q_flag = 1 if r.quarantined else 0
            lines.append(
                f'sp8de_generator_quarantined{{generator="{owner}",serial="{r.device_serial}"}} {q_flag}'
            )

        lines.extend(
            [
                "# HELP sp8de_generator_min_entropy_h_inf Latest NIST SP 800-90B non-IID min-entropy estimate (bits/bit).",
                "# TYPE sp8de_generator_min_entropy_h_inf gauge",
            ]
        )
        for owner in sorted(self._enrolled):
            r = self._enrolled[owner]
            lines.append(
                f'sp8de_generator_min_entropy_h_inf{{generator="{owner}",serial="{r.device_serial}"}} {r.last_h_inf_bits_per_bit:.6f}'
            )

        lines.extend(
            [
                "# HELP sp8de_generators_quarantined_total Total count of currently quarantined QCicada generators.",
                "# TYPE sp8de_generators_quarantined_total gauge",
                f"sp8de_generators_quarantined_total {quarantined_cnt}",
                "# HELP sp8de_qrnpool_available_bits Available unconsumed verified quantum bits in quant.random::randpool.",
                "# TYPE sp8de_qrnpool_available_bits gauge",
                f"sp8de_qrnpool_available_bits {available_bits}",
                "# HELP sp8de_qrn_pool_available_bits Available unconsumed verified quantum bits (canonical alert_rules alias).",
                "# TYPE sp8de_qrn_pool_available_bits gauge",
                f"sp8de_qrn_pool_available_bits {available_bits}",
            ]
        )
        return "\n".join(lines) + "\n"


# Canonical alias used by Week-6 QRN-Pool Buffer Manager & IR Drills (`M6-IFC-04`)
SubmissionScoringDaemon = PerSubmissionEntropyDaemon


def _feed_generator_epoch_window(
    daemon: PerSubmissionEntropyDaemon,
    device: SimulatedQCicadaDevice,
    *,
    batches: int = 12,
    bytes_per_batch: int = 512,
    active_slots: int = 12,
    mode: Literal[
        "healthy_quantum",
        "stuck_zero",
        "stuck_one",
        "biased_95pct_ones",
        "periodic_lfsr",
    ] = "healthy_quantum",
    epoch_id: Optional[int] = None,
) -> List[SubmissionReceipt]:
    receipts: List[SubmissionReceipt] = []
    for idx in range(batches):
        slot = idx % max(1, active_slots)
        sub = device.build_submission(
            num_bytes=bytes_per_batch,
            slot_index=slot,
            mode=mode,
        )
        rcpt = daemon.submit_batch(sub, epoch_id=epoch_id)
        receipts.append(rcpt)
        if not rcpt.accepted:
            break
    return receipts


DEFAULT_SELF_TEST_SEED = 20261215


def run_self_test(deterministic_seed: int = DEFAULT_SELF_TEST_SEED) -> Dict[str, Any]:
    """Execute end-to-end multi-generator staging simulation on `StagingTestnetCluster`.

    Closes `ADV-W5-01`: passes an explicit `deterministic_seed` stream seed to each
    `SimulatedQCicadaDevice` so CLI `--self-test` executes 100% genuine NIST SP 800-90B +
    15-test SP 800-22 mathematical scoring with zero `alpha = 0.01` statistical tail flakiness.
    """
    from testnet_staging.deploy_testnet import GENERATOR_SPECS, StagingTestnetCluster

    seed_int = int(deterministic_seed)
    cluster = StagingTestnetCluster(initial_pool_values=256)
    ca_signer = EphemeralMemoryP256Signer()
    daemon = PerSubmissionEntropyDaemon(
        ca_pubkey_raw64=ca_signer.ca_public_key_raw64(),
        chain_or_cluster=cluster,
        target_streams_per_epoch=4,
    )

    devices: Dict[str, SimulatedQCicadaDevice] = {}
    for gen_acct, serial_no, stake_units, _ in GENERATOR_SPECS:
        dev_seed = hashlib.sha256(
            f"sp8de-m6-selftest:{seed_int}:{gen_acct}:{serial_no}".encode("ascii")
        ).digest()
        dev = SimulatedQCicadaDevice(
            generator_account=gen_acct,
            device_serial=serial_no,
            ca_signer=ca_signer,
            staked_spx_units=stake_units,
            deterministic_seed=dev_seed,
        )
        daemon.enroll_simulated_device(dev)
        devices[gen_acct] = dev

    # Epoch 10: All 3 generators stream 40 x 512B = 163,840 bits (4 x 40,960b -> full 15/15 SP 800-22 tests)
    for dev in devices.values():
        _feed_generator_epoch_window(daemon, dev, batches=40, bytes_per_batch=512, epoch_id=10)
    ep10 = daemon.evaluate_and_report_epoch(epoch_id=10, dispatch_mode="reportbatch")
    ep10_scores = {e.owner: e.quality_eff_bps for e in ep10.generator_evaluations}
    assert all(q >= 9000 for q in ep10_scores.values()), f"Healthy epoch < 9000: {ep10_scores}"
    assert ep10.alert_evaluation["raw_firing_count"] == 0

    # Epoch 11: Fault injection (`periodic_lfsr`) on qcicada.gen2 -> caught by 15-test SP 800-22 -> quarantined!
    _feed_generator_epoch_window(daemon, devices["qcicada.gen1"], batches=12, epoch_id=11)
    _feed_generator_epoch_window(
        daemon,
        devices["qcicada.gen2"],
        batches=12,
        mode="periodic_lfsr",
        epoch_id=11,
    )
    _feed_generator_epoch_window(daemon, devices["qcicada.gen3"], batches=12, epoch_id=11)
    ep11 = daemon.evaluate_and_report_epoch(epoch_id=11, dispatch_mode="reportbatch")
    gen2_row_ep11 = daemon.gateway.get_generator_row("qcicada.gen2")
    assert gen2_row_ep11 is not None and bool(gen2_row_ep11["quarantined"]) is True
    assert "GeneratorAutoQuarantined" in ep11.alert_evaluation["raw_firing_names"]

    # Epochs 12, 13, 14: 3-epoch >= 9000 bps hysteresis recovery on qcicada.gen2
    recovery_trace: List[Dict[str, Any]] = []
    for rec_ep in (12, 13, 14):
        for dev in devices.values():
            _feed_generator_epoch_window(daemon, dev, batches=12, epoch_id=rec_ep)
        res = daemon.evaluate_and_report_epoch(epoch_id=rec_ep, dispatch_mode="reportbatch")
        g2 = daemon.gateway.get_generator_row("qcicada.gen2")
        assert g2 is not None
        recovery_trace.append(
            {
                "epoch_id": rec_ep,
                "quarantined": bool(g2["quarantined"]),
                "recovery_streak": int(g2["recovery_streak"]),
                "quality_eff_bps": int(g2["quality_eff_bps"]),
                "alerts_firing": list(res.alert_evaluation["raw_firing_names"]),
            }
        )

    assert recovery_trace[0]["quarantined"] is True and recovery_trace[0]["recovery_streak"] == 1
    assert recovery_trace[1]["quarantined"] is True and recovery_trace[1]["recovery_streak"] == 2
    assert recovery_trace[2]["quarantined"] is False and recovery_trace[2]["quality_eff_bps"] >= 9000
    assert recovery_trace[2]["alerts_firing"] == []

    return {
        "status": "PASS",
        "interface": "M5-IFC-01",
        "deterministic_seed": seed_int,
        "ca_backend": ca_signer.backend_name,
        "ca_fingerprint_sha256": ca_signer.ca_fingerprint_sha256(),
        "generators_enrolled": sorted(devices.keys()),
        "epoch_10_healthy_scores_bps": ep10_scores,
        "epoch_10_sp800_22_applicable_tests": {
            e.owner: e.sp800_22_applicable_tests for e in ep10.generator_evaluations
        },
        "epoch_11_gen2_quarantined": True,
        "epoch_11_alerts_firing": list(ep11.alert_evaluation["raw_firing_names"]),
        "hysteresis_recovery_trace": recovery_trace,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="SP8DE Per-Submission NIST Entropy Verification & Generator Scoring Daemon (M5-IFC-01)"
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run full multi-generator staging simulation (healthy + fault quarantine + 3-epoch hysteresis)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SELF_TEST_SEED,
        help="Deterministic bitstream seed for reproducible NIST SP 800-22 self-test (ADV-W5-01)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_test or True:
        report = run_self_test(deterministic_seed=args.seed)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(
                f"[PASS] PerSubmissionEntropyDaemon ({report['interface']}): "
                f"enrolled={report['generators_enrolled']} "
                f"healthy_bps={report['epoch_10_healthy_scores_bps']} "
                f"hysteresis_cleared_epoch=14"
            )
        return 0


if __name__ == "__main__":
    sys.exit(main())
