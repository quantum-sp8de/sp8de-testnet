"""Deterministic R3 Entropy Quality Verifier & `spade.verif::reportqual` Engine.

Implements the end-to-end epoch scoring state machine defined in:
  - `artifacts/security/audit-ir-plan.md` §6 (`SEC-01`, `SEC-07`, R3 `quality_bps`)
  - `artifacts/contracts/qrng-pricing.md` §§5.2–5.3 (`quant.random::reportqual`)

Exact Formulas & State Transitions:
  1. `Q_raw = G_sig * G_replay * G_90B * floor(10000 * (0.50*S_pass + 0.30*S_unif + 0.20*S_fresh) + 0.5)`
  2. Quarantine trigger: `hard_fault` (`G_sig == 0` or `G_replay == 0`) OR `Q_raw < 8000`
     -> `quarantined = True`, `quality_eff_bps = 0`, `recovery_streak = 0`.
  3. Hysteresis recovery: while `quarantined == True`, requires **3 consecutive**
     epochs with `Q_raw >= 9000` (and `hard_fault == False`) to clear quarantine
     and restore `quality_eff_bps = Q_raw`. Any intermediate epoch with
     `8000 <= Q_raw < 9000` resets `recovery_streak = 0` while keeping
     `quality_eff_bps = 0`.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import re
from typing import Any, Literal, Sequence

from .nist_sp800_22 import SuiteEvaluationSummary, evaluate_bitstreams_sp800_22
from .nist_sp800_90b import DEFAULT_ALPHA_90B, bytes_to_bits, run_sp800_90b_health_gate
from .qcicada_sig import (
    QUANTUM_FRAME_BYTES,
    AntiReplayDetector,
    QCicadaCertificate,
    verify_device_certificate,
    verify_p256_signature,
)

EOSIO_NAME_RE = re.compile(r"^[a-z1-5.]{1,12}$")

MIN_GENERATOR_STAKE_UNITS: int = 1_000_000_000  # 100,000.0000 SPX (4 decimals)
QUARANTINE_THRESHOLD_BPS: int = 8000
RECOVERY_THRESHOLD_BPS: int = 9000
RECOVERY_REQUIRED_EPOCHS: int = 3
DEFAULT_EPOCH_SLOTS: int = 12  # Twelve 5-minute liveness sub-slots per 1h epoch


@dataclasses.dataclass
class GeneratorState:
    owner: str
    device_serial: int
    eos_pubkey_r1: str
    device_auth_pubkey: bytes  # 64B raw X||Y
    staked_spx_units: int
    quality_raw_bps: int = 10000
    quality_eff_bps: int = 10000
    recovery_streak: int = 0
    quarantined: bool = False
    lifetime_accepted_values: int = 0


@dataclasses.dataclass(frozen=True)
class FrameSubmission:
    owner: str
    seq_num: int
    raw_frame: bytes  # 32B (256-bit) quantum frame -> 16 x 16-bit pool entries
    signature: bytes | str  # 64B raw r||s or SIG_R1_...
    slot_index: int = 0  # 0 .. 11 within 1-hour epoch


@dataclasses.dataclass(frozen=True)
class GeneratorEpochSummary:
    owner: str
    epoch_id: int
    frames_submitted: int
    accepted_16bit_values: int
    g_sig: int
    g_replay: int
    g_90b: int
    hard_fault: bool
    s_pass: float
    s_unif: float
    s_fresh: float
    quality_raw_bps: int
    quality_eff_bps: int
    quarantined: bool
    recovery_streak: int
    shannon_bits_per_byte: float | None
    fault_reasons: tuple[str, ...]
    sp800_22_summary: SuiteEvaluationSummary | None = None


@dataclasses.dataclass(frozen=True)
class EpochQualityReport:
    epoch_id: int
    generator_summaries: tuple[GeneratorEpochSummary, ...]
    report_hash_hex: str
    eosio_action_payload: dict[str, Any]


def is_valid_eosio_account(name: str) -> bool:
    if not EOSIO_NAME_RE.match(name) or name.startswith(".") or name.endswith(".") or ".." in name:
        return False
    return True


def compute_raw_quality_bps(
    *,
    g_sig: int,
    g_replay: int,
    g_90b: int,
    s_pass: float,
    s_unif: float,
    s_fresh: float,
) -> int:
    """Compute deterministic integer basis-points `Q_raw in [0, 10000]`."""
    if not (g_sig == 1 and g_replay == 1 and g_90b == 1):
        return 0
    sp = min(1.0, max(0.0, float(s_pass)))
    su = min(1.0, max(0.0, float(s_unif)))
    sf = min(1.0, max(0.0, float(s_fresh)))
    weighted = 0.50 * sp + 0.30 * su + 0.20 * sf
    bps = int(math.floor(10000.0 * weighted + 0.5))
    return min(10000, max(0, bps))


def apply_hysteresis_transition(
    *,
    prev_quarantined: bool,
    prev_recovery_streak: int,
    quality_raw_bps: int,
    hard_fault: bool,
) -> tuple[int, bool, int]:
    """Execute the exact `quant.random` quarantine & 3-epoch hysteresis state machine.

    Returns `(quality_eff_bps, new_quarantined, new_recovery_streak)`.
    """
    if hard_fault or quality_raw_bps < QUARANTINE_THRESHOLD_BPS:
        return 0, True, 0

    if prev_quarantined:
        if quality_raw_bps >= RECOVERY_THRESHOLD_BPS:
            streak = prev_recovery_streak + 1
            if streak >= RECOVERY_REQUIRED_EPOCHS:
                return quality_raw_bps, False, streak
            return 0, True, streak
        # 8000 <= quality_raw_bps < 9000: stays quarantined and resets streak
        return 0, True, 0

    return quality_raw_bps, False, 0


def simulate_epoch_settlement(
    total_fee_units: int,
    generator_summaries: Sequence[GeneratorEpochSummary],
    *,
    gen_share_bps: int = 4000,
    val_share_bps: int = 3000,
    burn_share_bps: int = 2000,
) -> dict[str, Any]:
    """Deterministic `uint128`-equivalent R2/R3/R6 fee conservation check."""
    if total_fee_units < 0:
        raise ValueError("total_fee_units must be >= 0")
    gen_pool = (total_fee_units * gen_share_bps) // 10000
    val_pool = (total_fee_units * val_share_bps) // 10000
    burn_amt = (total_fee_units * burn_share_bps) // 10000
    treasury = total_fee_units - gen_pool - val_pool - burn_amt

    weights = {
        g.owner: g.accepted_16bit_values * g.quality_eff_bps
        for g in generator_summaries
        if not g.quarantined and g.quality_eff_bps > 0 and g.accepted_16bit_values > 0
    }
    w_sum = sum(weights.values())
    payouts: dict[str, int] = {g.owner: 0 for g in generator_summaries}
    distributed = 0
    if w_sum > 0 and gen_pool > 0:
        for owner, w_i in weights.items():
            pay_i = (gen_pool * w_i) // w_sum
            payouts[owner] = pay_i
            distributed += pay_i

    gen_dust = gen_pool - distributed
    burn_total = burn_amt + gen_dust
    conserved_sum = distributed + val_pool + burn_total + treasury
    assert conserved_sum == total_fee_units, "Conservation invariant violated"
    return {
        "total_fee_units": total_fee_units,
        "gen_pool_initial": gen_pool,
        "gen_distributed": distributed,
        "val_pool": val_pool,
        "burn_total": burn_total,
        "gen_dust_burned": gen_dust,
        "treasury": treasury,
        "generator_payouts": payouts,
    }


class EntropyPipelineVerifier:
    """Stateful off-chain SP8DE Entropy Verifier (`spade.verif`) engine."""

    def __init__(
        self,
        root_ca_pubkey: bytes | str,
        *,
        contract_account: str = "quant.random",
        verifier_actor: str = "spade.verif",
        verifier_permission: str = "active",
        crypto_backend: Literal["auto", "cryptography", "pure_python"] = "auto",
        epoch_slots: int = DEFAULT_EPOCH_SLOTS,
        target_streams_per_epoch: int = 10,
    ) -> None:
        self.root_ca_pubkey = root_ca_pubkey
        self.contract_account = contract_account
        self.verifier_actor = verifier_actor
        self.verifier_permission = verifier_permission
        self.crypto_backend: Literal["auto", "cryptography", "pure_python"] = crypto_backend
        self.epoch_slots = epoch_slots
        self.target_streams_per_epoch = target_streams_per_epoch

        self.replay_detector = AntiReplayDetector()
        self._generators: dict[str, GeneratorState] = {}
        self._registered_serials: set[int] = set()
        self._registered_pubkeys: set[str] = set()

    @property
    def generators(self) -> dict[str, GeneratorState]:
        return dict(self._generators)

    def register_generator(
        self,
        owner: str,
        cert_payload: bytes,
        dev_cert_sig: bytes | str,
        *,
        staked_spx_units: int = MIN_GENERATOR_STAKE_UNITS,
    ) -> GeneratorState:
        """Verify QCicada `<HBBI` certificate, 1:1 hardware uniqueness, and 100k SPX stake."""
        if not is_valid_eosio_account(owner):
            raise ValueError(f"Invalid canonical EOSIO account name: {owner!r}")
        if owner in self._generators:
            raise ValueError(f"Generator account already registered: {owner}")
        if staked_spx_units < MIN_GENERATOR_STAKE_UNITS:
            raise ValueError(
                f"Insufficient SPX stake for {owner}: {staked_spx_units} < {MIN_GENERATOR_STAKE_UNITS}"
            )

        ok, cert, reason = verify_device_certificate(
            cert_payload,
            dev_cert_sig,
            self.root_ca_pubkey,
            backend=self.crypto_backend,
        )
        if not ok or cert is None:
            raise ValueError(f"QCicada certificate verification failed for {owner}: {reason}")

        assert isinstance(cert, QCicadaCertificate)
        if cert.serial_number in self._registered_serials:
            raise ValueError(f"Duplicate QCicada hardware serial number: {cert.serial_number}")
        if cert.eos_pubkey_r1 in self._registered_pubkeys:
            raise ValueError(f"Duplicate QCicada hardware public key: {cert.eos_pubkey_r1}")

        state = GeneratorState(
            owner=owner,
            device_serial=cert.serial_number,
            eos_pubkey_r1=cert.eos_pubkey_r1,
            device_auth_pubkey=cert.device_auth_pubkey,
            staked_spx_units=staked_spx_units,
        )
        self._generators[owner] = state
        self._registered_serials.add(cert.serial_number)
        self._registered_pubkeys.add(cert.eos_pubkey_r1)
        return state

    def evaluate_epoch(
        self,
        epoch_id: int,
        submissions: Sequence[FrameSubmission],
        *,
        alpha_90b: float = DEFAULT_ALPHA_90B,
        alpha_22: float = 0.01,
    ) -> EpochQualityReport:
        """Verify all generator frames in `epoch_id` and build `reportqual` payload."""
        grouped: dict[str, list[FrameSubmission]] = {owner: [] for owner in sorted(self._generators)}
        for sub in submissions:
            if sub.owner not in self._generators:
                raise KeyError(f"Submission from unregistered generator {sub.owner!r}")
            grouped[sub.owner].append(sub)

        summaries: list[GeneratorEpochSummary] = []

        for owner in sorted(grouped):
            gen = self._generators[owner]
            gen_subs = grouped[owner]
            fault_reasons: list[str] = []

            if not gen_subs:
                # Zero submissions in epoch -> S_fresh = 0, Q_raw = 0 -> quarantined
                q_eff, quar, streak = apply_hysteresis_transition(
                    prev_quarantined=gen.quarantined,
                    prev_recovery_streak=gen.recovery_streak,
                    quality_raw_bps=0,
                    hard_fault=False,
                )
                gen.quality_raw_bps = 0
                gen.quality_eff_bps = q_eff
                gen.quarantined = quar
                gen.recovery_streak = streak
                summaries.append(
                    GeneratorEpochSummary(
                        owner=owner,
                        epoch_id=epoch_id,
                        frames_submitted=0,
                        accepted_16bit_values=0,
                        g_sig=1,
                        g_replay=1,
                        g_90b=0,
                        hard_fault=False,
                        s_pass=0.0,
                        s_unif=0.0,
                        s_fresh=0.0,
                        quality_raw_bps=0,
                        quality_eff_bps=q_eff,
                        quarantined=quar,
                        recovery_streak=streak,
                        shannon_bits_per_byte=None,
                        fault_reasons=("no_submissions_in_epoch",),
                    )
                )
                continue

            g_sig = 1
            g_replay = 1
            valid_frames_bytes = bytearray()
            active_slots: set[int] = set()
            accepted_16b = 0

            for sub in gen_subs:
                sig_ok = verify_p256_signature(
                    gen.device_auth_pubkey,
                    sub.raw_frame,
                    sub.signature,
                    prehashed=False,
                    enforce_low_s=True,
                    backend=self.crypto_backend,
                )
                if not sig_ok:
                    g_sig = 0
                    fault_reasons.append(f"invalid_p256_signature@seq={sub.seq_num}")
                    continue

                rep_res = self.replay_detector.check_and_record(
                    owner=owner,
                    seq_num=sub.seq_num,
                    raw_frame=sub.raw_frame,
                    signature=sub.signature,
                )
                if not rep_res.passed:
                    g_replay = 0
                    fault_reasons.append(f"replay_rejected@seq={sub.seq_num}:{rep_res.reason}")
                    continue

                valid_frames_bytes.extend(sub.raw_frame)
                if 0 <= sub.slot_index < self.epoch_slots:
                    active_slots.add(sub.slot_index)
                accepted_16b += len(sub.raw_frame) // 2

            hard_fault = (g_sig == 0) or (g_replay == 0)

            # Gate 3 — Inline NIST SP 800-90B continuous health tests (alpha = 2^-20)
            raw_bytes = bytes(valid_frames_bytes)
            if len(raw_bytes) * 8 >= 512:
                g90_ok, health_map, shannon_b = run_sp800_90b_health_gate(
                    raw_bytes, alpha=alpha_90b
                )
                g_90b = 1 if g90_ok else 0
                if not g90_ok:
                    for h_name, h_res in health_map.items():
                        if not h_res.passed:
                            fault_reasons.append(f"sp800_90b_{h_name}_failed:{h_res.detail}")
                    if shannon_b is not None and shannon_b < 7.90:
                        fault_reasons.append(f"shannon_entropy_low:{shannon_b:.4f}")
            else:
                g_90b = 0
                shannon_b = None
                fault_reasons.append(f"insufficient_epoch_bits:{len(raw_bytes)*8}<512")

            # Stage 4 — Rolling 15-test NIST SP 800-22 battery
            suite_summary: SuiteEvaluationSummary | None = None
            s_pass = 0.0
            s_unif = 0.0
            catastrophic_sp22 = False
            total_bits = bytes_to_bits(raw_bytes)
            if len(total_bits) >= 1000:
                num_streams = min(self.target_streams_per_epoch, max(1, len(total_bits) // 10_000))
                chunk_len = len(total_bits) // num_streams
                streams = [
                    total_bits[i * chunk_len : (i + 1) * chunk_len]
                    for i in range(num_streams)
                ]
                suite_summary = evaluate_bitstreams_sp800_22(streams, alpha=alpha_22)
                s_pass = suite_summary.s_pass
                s_unif = suite_summary.s_unif
                # Detect deterministic algebraic/periodic generators (e.g. LFSR/LCG) that
                # pass low-order frequency tests while collapsing to <50% pass rate on
                # structural tests (Linear Complexity, Binary Matrix Rank, Spectral DFT, etc.)
                for t_name, t_rate in suite_summary.per_test_pass_rate.items():
                    if num_streams >= 4 and t_rate < 0.50:
                        catastrophic_sp22 = True
                        fault_reasons.append(f"sp800_22_catastrophic_fail:{t_name}(rate={t_rate:.2f})")
                    elif num_streams < 4:
                        min_pv = min(
                            sr[t_name].p_value
                            for sr in suite_summary.stream_results
                            if sr[t_name].applicable
                        )
                        if min_pv < 1e-6:
                            catastrophic_sp22 = True
                            fault_reasons.append(f"sp800_22_extreme_pvalue:{t_name}(p={min_pv:.2e})")

            s_fresh = min(1.0, len(active_slots) / max(1, self.epoch_slots))
            q_raw = (
                0
                if catastrophic_sp22
                else compute_raw_quality_bps(
                    g_sig=g_sig,
                    g_replay=g_replay,
                    g_90b=g_90b,
                    s_pass=s_pass,
                    s_unif=s_unif,
                    s_fresh=s_fresh,
                )
            )
            if q_raw < QUARANTINE_THRESHOLD_BPS and not hard_fault and g_90b == 1:
                fault_reasons.append(f"quality_below_8000bps:{q_raw}")

            q_eff, quar, streak = apply_hysteresis_transition(
                prev_quarantined=gen.quarantined,
                prev_recovery_streak=gen.recovery_streak,
                quality_raw_bps=q_raw,
                hard_fault=hard_fault,
            )

            # Quarantined frames do not accrue reward-eligible accepted values
            eff_accepted = accepted_16b if (not quar and q_eff >= QUARANTINE_THRESHOLD_BPS) else 0
            gen.quality_raw_bps = q_raw
            gen.quality_eff_bps = q_eff
            gen.quarantined = quar
            gen.recovery_streak = streak
            gen.lifetime_accepted_values += eff_accepted

            summaries.append(
                GeneratorEpochSummary(
                    owner=owner,
                    epoch_id=epoch_id,
                    frames_submitted=len(gen_subs),
                    accepted_16bit_values=eff_accepted,
                    g_sig=g_sig,
                    g_replay=g_replay,
                    g_90b=g_90b,
                    hard_fault=hard_fault,
                    s_pass=s_pass,
                    s_unif=s_unif,
                    s_fresh=s_fresh,
                    quality_raw_bps=q_raw,
                    quality_eff_bps=q_eff,
                    quarantined=quar,
                    recovery_streak=streak,
                    shannon_bits_per_byte=shannon_b,
                    fault_reasons=tuple(fault_reasons),
                    sp800_22_summary=suite_summary,
                )
            )

        report_doc = {
            "epoch_id": epoch_id,
            "contract": self.contract_account,
            "verifier": self.verifier_actor,
            "generators": [
                {
                    "owner": s.owner,
                    "accepted_16bit_values": s.accepted_16bit_values,
                    "g_sig": s.g_sig,
                    "g_replay": s.g_replay,
                    "g_90b": s.g_90b,
                    "hard_fault": s.hard_fault,
                    "s_pass": round(s.s_pass, 6),
                    "s_unif": round(s.s_unif, 6),
                    "s_fresh": round(s.s_fresh, 6),
                    "quality_raw_bps": s.quality_raw_bps,
                    "quality_eff_bps": s.quality_eff_bps,
                    "quarantined": s.quarantined,
                    "recovery_streak": s.recovery_streak,
                }
                for s in summaries
            ],
        }
        canonical_bytes = json.dumps(report_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        report_hash_hex = hashlib.sha256(canonical_bytes).hexdigest()

        eosio_payload = {
            "account": self.contract_account,
            "name": "reportqual",
            "authorization": [
                {
                    "actor": self.verifier_actor,
                    "permission": self.verifier_permission,
                }
            ],
            "data": {
                "epoch_id": epoch_id,
                "scores": [
                    {
                        "owner": s.owner,
                        "quality_raw_bps": s.quality_raw_bps,
                        "hard_fault": s.hard_fault,
                    }
                    for s in summaries
                ],
                "report_hash": report_hash_hex,
            },
        }

        return EpochQualityReport(
            epoch_id=epoch_id,
            generator_summaries=tuple(summaries),
            report_hash_hex=report_hash_hex,
            eosio_action_payload=eosio_payload,
        )
