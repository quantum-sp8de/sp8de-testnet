#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Production Guardian Ack-Service (`infra/qrn_engine/guardian_ack_service.py`).

Watches `qrandom.para::tickets` for `PENDING_VERIFY` rows and drives the guardian half of the
threshold-ticket lifecycle inside the hard `TICKET_PENDING_TTL_SEC = 30` window:

  1. Resolve this validator's ordinal share index by iterating the on-chain `validators` table
     in primary-key order (exactly as the contract's `ackticket` binding does).
  2. Extract `encrypted_shamir_shares[index - 1]`, parse the ephemeral Ristretto255 pubkey,
     ECDH-decrypt the 68-byte share record, canonical-scalar check, Feldman-verify against the
     ticket's `vss_commitments`.
  3. Only if every cryptographic check passes: push `ackticket(guardian, ticket_id)` and
     confirm inclusion by polling state (speculative-execution race hazard — never trust
     a push rc=0 without state confirmation for dependent logic).

Honest-refusal invariant: a guardian must never ack a share it cannot decrypt-and-verify —
a malformed or mismatched share is evidence of generator fault and acks are the slashing input.

SPEC-PATCH `QRNG-TICKET-EPH-V1` (proposed 2026-12-14, pending chief-dev ratification)
------------------------------------------------------------------------------------
Neither `committicket`/`committkt2` nor the `tickets` row carries the ephemeral Ristretto255
pubkey required for guardian ECDH decryption (measured gap: the off-chain harness passed it
in-memory only, so the defect was invisible to every existing test). Until/unless the contract
gains a dedicated field, the canonical layout is:

    encrypted_ticket_payload := ephemeral_ristretto_pk(32) || aead_self_backup_blob(...)

The contract treats the payload as opaque bytes (max 1024), so no contract change is required;
the layout is a producer/consumer convention. Consumers must reject payloads < 32 bytes and
non-canonical points rather than silently skipping decryption failures.

Backend abstraction: `ChainBackend` is implemented by `VMChainBackend` (in-process
`local_chain` harness, correctness gate) and `LiveChainBackend` (cleos/RPC, production).
Zero private key material is logged or passed on argv; validator signing goes through
loopback keosd HTTP exactly like the keeper.
"""

from __future__ import annotations

from collections import OrderedDict
import dataclasses
import enum
import json
import logging
import os
import pathlib
import secrets
import struct
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from crypto.paradice_zk.ristretto255 import (
    RistrettoError,
    decode_point,
    scalar_to_bytes,
)
from infra.cyber_sdk.pqc_ratchet_ring import eosio_name_to_u64
from crypto.paradice_zk.shamir_vss import (
    ShamirVSSError,
    decrypt_guardian_share_68b,
)

LOG = logging.getLogger("sp8de.guardian_ack")

TICKET_STATUS_PENDING_VERIFY = 5
TICKET_STATUS_AVAILABLE = 0
TICKET_PENDING_TTL_SEC = 30
EPH_PK_LEN = 32


class AckResult(enum.Enum):
    ACKED = "acked"
    ALREADY_ACKED = "already_acked"
    CONFIRM_PENDING = "confirm_pending"
    NO_LONGER_PENDING = "no_longer_pending"
    NOT_IN_COMMITTEE = "not_in_committee"
    DECRYPT_FAILED = "decrypt_failed"
    EXPIRED = "expired"
    PUSH_FAILED = "push_failed"
    ERROR = "error"


@dataclasses.dataclass
class AckOutcome:
    ticket_id: int
    result: AckResult
    detail: str = ""
    committed_at_sec: int = 0
    acked_at_sec: int = 0
    latency_sec: float = -1.0
    ctx_scheme: str = ""  # v1/v2 — the cutover telemetry (QRNG-TICKET-CTX-V2)


# ---------------------------------------------------------------------------
# Guardian identity custody
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class GuardianIdentity:
    """A validator's ack-service identity: chain account + Ristretto255 share-decryption keypair.

    The secret scalar is hot-tier custody (mode-0600 file, honestly labeled): it can only
    decrypt ticket shares, never move funds. The chain-side signing key for `ackticket`
    lives in loopback keosd and is a separate concern.
    """

    validator_account: str
    ristretto_pk_32b: bytes
    _ristretto_sk: int = dataclasses.field(repr=False)

    def save_sealed(self, path: pathlib.Path) -> None:
        import secrets as _sec

        existed = path.parent.exists()
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix" and not existed:
            try:
                os.chmod(path.parent, 0o700)
            except OSError:
                pass
        raw = json.dumps({
            "validator_account": self.validator_account,
            "ristretto_pk_32b": self.ristretto_pk_32b.hex(),
            "ristretto_sk_scalar_le": scalar_to_bytes(self._ristretto_sk).hex(),
        }).encode("utf-8")
        tmp = path.parent / f".{path.name}.{_sec.token_hex(6)}.tmp"
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(str(tmp), flags, 0o600)
        try:
            os.write(fd, raw)
            os.fsync(fd)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        os.close(fd)
        os.replace(tmp, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass  # Windows best-effort; ACLs are the control there

    @classmethod
    def load_sealed(cls, path: pathlib.Path) -> "GuardianIdentity":
        from crypto.paradice_zk.ristretto255 import scalar_from_bytes
        d = json.loads(path.read_text())
        return cls(
            validator_account=d["validator_account"],
            ristretto_pk_32b=bytes.fromhex(d["ristretto_pk_32b"]),
            _ristretto_sk=scalar_from_bytes(bytes.fromhex(d["ristretto_sk_scalar_le"]), allow_zero=False),
        )

    @classmethod
    def generate(cls, validator_account: str, seed: Optional[bytes] = None) -> "GuardianIdentity":
        import secrets as _sec
        from crypto.paradice_zk.ristretto255 import L_RISTRETTO, hash_to_scalar, scalar_mul_base
        if seed is not None:
            sk = hash_to_scalar(b"SP8DE_GUARDIAN_ACK_SK_V1", seed, non_zero=True)
        else:
            sk = _sec.randbelow(L_RISTRETTO - 1) + 1
        return cls(
            validator_account=validator_account,
            ristretto_pk_32b=scalar_mul_base(sk).to_bytes(),
            _ristretto_sk=sk,
        )


# ---------------------------------------------------------------------------
# Chain backend abstraction
# ---------------------------------------------------------------------------

class ChainBackend:
    """Minimal surface the ack-service needs from the chain, real or simulated."""

    def now_sec(self) -> int:
        raise NotImplementedError

    def list_validators(self) -> List[str]:
        """Validator account names in on-chain primary-key iteration order (u64 ascending)."""
        raise NotImplementedError

    def list_pending_tickets(self) -> List[Dict[str, Any]]:
        """Tickets in PENDING_VERIFY status with fields matching the on-chain row shape."""
        raise NotImplementedError

    def push_ackticket(self, guardian: str, ticket_id: int) -> Tuple[bool, str]:
        """Push ackticket; returns (accepted, error_or_txid). Acceptance is speculative —
        callers confirm state transitions separately."""
        raise NotImplementedError

    def get_ticket(self, ticket_id: int) -> Optional[Dict[str, Any]]:
        raise NotImplementedError


def _payload_bytes(payload: Any) -> bytes:
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload)
    if isinstance(payload, str):
        return bytes.fromhex(payload)
    raise ValueError(f"unsupported payload type {type(payload)}")


def parse_ephemeral_pubkey(encrypted_ticket_payload: Any) -> bytes:
    """SPEC-PATCH QRNG-TICKET-EPH-V1: first 32 payload bytes are the ephemeral Ristretto pubkey."""
    raw = _payload_bytes(encrypted_ticket_payload)
    if len(raw) < EPH_PK_LEN:
        raise ShamirVSSError(f"ticket payload {len(raw)}B < 32B ephemeral pubkey (SPEC-PATCH layout missing)")
    eph = raw[:EPH_PK_LEN]
    decode_point(eph, reject_identity=True)  # raises on non-canonical
    return eph


def _parse_time_point_sec(val: Any) -> int:
    """time_point_sec arrives as int seconds (VM) or ISO-8601 string (live cleos). Treating a
    live row with int() would raise inside scan_once and silently skip every real ticket.
    cleos emits `YYYY-MM-DDTHH:MM:SS[.fff]` with no zone suffix; chain time is UTC."""
    if isinstance(val, (int, float)):
        return int(val)
    if isinstance(val, str) and val:
        from datetime import datetime, timezone
        core = val.replace("Z", "").split(".")[0]
        return int(datetime.strptime(core, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
    return 0


# ---------------------------------------------------------------------------
# Core ack-service (backend-agnostic)
# ---------------------------------------------------------------------------

class _BoundedOrderedIdLRU(OrderedDict):
    """Bounded `OrderedDict` LRU (`maxlen=8192`) supporting both dict and `.add()` membership."""

    def __init__(self, maxlen: int = 8192) -> None:
        super().__init__()
        self.maxlen = max(1, int(maxlen))

    def __setitem__(self, key: Any, value: Any) -> None:
        k = int(key)
        super().__setitem__(k, value)
        self.move_to_end(k)
        while len(self) > self.maxlen:
            self.popitem(last=False)

    def add(self, key: int) -> None:
        self[int(key)] = True


class GuardianAckService:
    def __init__(
        self,
        *,
        identity: GuardianIdentity,
        backend: ChainBackend,
        committee_share_index_map: Optional[Dict[int, int]] = None,
        mlkem_keypair: Optional[Tuple[bytes, bytes]] = None,
        ack_repush_grace_sec: float = 3.0,
    ) -> None:
        self.identity = identity
        self.backend = backend
        # (ek, dk) ML-KEM-768 keypair for V3 ticket decryption — None means this guardian
        # can only serve legacy V2 tickets (transitional; removed after cutover completes).
        self.mlkem_keypair = mlkem_keypair
        self.ack_repush_grace_sec: float = max(0.0, float(ack_repush_grace_sec))
        self._acked: _BoundedOrderedIdLRU = _BoundedOrderedIdLRU(maxlen=8192)
        # Bounded wall-clock map (`ticket_id -> time.monotonic()`) of accepted/duplicate pushes
        # awaiting read-side confirmation on public/lagging RPC endpoints before allowing re-push.
        self._unconfirmed_ack_at: _BoundedOrderedIdLRU = _BoundedOrderedIdLRU(maxlen=4096)
        self._unconfirmed_ack_scheme: _BoundedOrderedIdLRU = _BoundedOrderedIdLRU(maxlen=4096)
        self._unconfirmed_ack_committed_at: _BoundedOrderedIdLRU = _BoundedOrderedIdLRU(maxlen=4096)
        # Optional override for testing: ticket_id -> explicit share index (1-based).
        # Production always uses the validators-table ordinal position.
        self._index_override = committee_share_index_map or {}
        self._last_hb_check_wall: float = 0.0
        # Armed once at boot and re-armed only after a real inclusion-confirmed decrypt+ack (`AckResult.ACKED`),
        # so an online guardian with a broken ML-KEM key/decrypt cannot loop `guardhb` after re-exclusion (#12 §4).
        self._hb_armed: bool = True

    def _clear_unconfirmed(self, tid: int) -> None:
        self._unconfirmed_ack_at.pop(tid, None)
        self._unconfirmed_ack_scheme.pop(tid, None)
        self._unconfirmed_ack_committed_at.pop(tid, None)

    def _confirm_acked_outcome(self, tid: int, committed_at: int, *, scheme_used: str = "", detail: str = "") -> AckOutcome:
        if not scheme_used:
            scheme_used = str(self._unconfirmed_ack_scheme.get(tid, "") or "")
        self._clear_unconfirmed(tid)
        self._acked.add(tid)
        self._hb_armed = True
        acked_at = self.backend.now_sec()
        latency = float(acked_at - committed_at) if committed_at else -1.0
        return AckOutcome(
            tid,
            AckResult.ACKED,
            detail=detail,
            committed_at_sec=committed_at,
            acked_at_sec=acked_at,
            latency_sec=latency,
            ctx_scheme=scheme_used,
        )

    def maybe_send_heartbeat(self, *, force: bool = False, check_interval_sec: float = 15.0) -> bool:
        """Clear `auto_excluded` via `qrandom.para::guardhb` once per healthy decrypt+ack lifecycle."""
        if not self._hb_armed:
            return False
        get_gm = getattr(self.backend, "get_guardmeta", None)
        push_hb = getattr(self.backend, "push_guardhb", None)
        if not (callable(get_gm) and callable(push_hb)):
            return False
        wall = time.monotonic()
        if not force and self._last_hb_check_wall and (wall - self._last_hb_check_wall) < check_interval_sec:
            return False
        self._last_hb_check_wall = wall
        try:
            gm = get_gm(self.identity.validator_account)
            if not gm or not bool(int(gm.get("active", 1))):
                return False
            is_excl = bool(int(gm.get("auto_excluded", 0) or 0))
            misses = int(gm.get("consecutive_missed_acks", 0) or 0)
            if is_excl or (force and misses > 0):
                ok, info = push_hb(self.identity.validator_account)
                if ok:
                    self._hb_armed = False
                    LOG.info(
                        "guardhb cleared exclusion/misses for %s (auto_excluded=%s, missed=%d; disarmed until next verified ack) tx=%s",
                        self.identity.validator_account,
                        is_excl,
                        misses,
                        str(info)[:16],
                    )
                    return True
                LOG.warning("guardhb push failed for %s: %s", self.identity.validator_account, str(info)[:160])
        except Exception as exc:
            LOG.debug("guardhb check skipped: %s", str(exc)[:140])
        return False

    def validator_ordinal_index(self, validators: Sequence[str]) -> Optional[int]:
        """1-based ordinal position in validators primary-key iteration order — the exact
        binding the contract's ackticket enforces."""
        try:
            return list(validators).index(self.identity.validator_account) + 1
        except ValueError:
            return None

    def process_ticket(self, ticket: Dict[str, Any], validators: Sequence[str]) -> AckOutcome:
        tid = int(ticket.get("ticket_id", 0))
        committed_at = _parse_time_point_sec(ticket.get("committed_at", ticket.get("committed_at_sec", 0)))
        now = self.backend.now_sec()

        if tid in self._acked:
            self._clear_unconfirmed(tid)
            return AckOutcome(tid, AckResult.ALREADY_ACKED, committed_at_sec=committed_at)

        acked_guardians = [str(g) for g in (ticket.get("acked_guardians") or ticket.get("guardian_acks") or [])]
        if self.identity.validator_account in acked_guardians:
            if tid in self._unconfirmed_ack_at:
                # First confirmed observation of an earlier pushed-but-unconfirmed ack: count ACKED once.
                return self._confirm_acked_outcome(tid, committed_at, detail="confirmed on subsequent scan")
            self._acked.add(tid)
            return AckOutcome(tid, AckResult.ALREADY_ACKED, committed_at_sec=committed_at)

        # Confirm-before-repush grace window: if we already pushed an ack for this ticket and the
        # read endpoint lagged behind, issue a fresh targeted get_ticket(tid) read before deciding
        # whether to confirm, expire, keep suppressing, or allow a re-push after grace expiry.
        if tid in self._unconfirmed_ack_at:
            fresh: Optional[Dict[str, Any]] = None
            try:
                fresh = self.backend.get_ticket(tid)
            except Exception as exc:
                LOG.debug("fresh get_ticket(%s) during confirmation grace failed: %s", tid, str(exc)[:140])
            if isinstance(fresh, dict):
                fresh_acked = [str(g) for g in (fresh.get("acked_guardians") or fresh.get("guardian_acks") or [])]
                if self.identity.validator_account in fresh_acked:
                    return self._confirm_acked_outcome(tid, committed_at, detail="confirmed on fresh state read")
                fresh_status = fresh.get("status")
                if fresh_status is not None and int(fresh_status) != TICKET_STATUS_PENDING_VERIFY:
                    self._clear_unconfirmed(tid)
                    now = self.backend.now_sec()
                    if committed_at and now > committed_at + TICKET_PENDING_TTL_SEC:
                        return AckOutcome(tid, AckResult.EXPIRED, f"past {TICKET_PENDING_TTL_SEC}s ack window", committed_at_sec=committed_at)
                    return AckOutcome(
                        tid,
                        AckResult.NO_LONGER_PENDING,
                        f"ticket no longer pending (status={fresh_status})",
                        committed_at_sec=committed_at,
                    )
            now = self.backend.now_sec()
            if committed_at and now > committed_at + TICKET_PENDING_TTL_SEC:
                self._clear_unconfirmed(tid)
                return AckOutcome(tid, AckResult.EXPIRED, f"past {TICKET_PENDING_TTL_SEC}s ack window", committed_at_sec=committed_at)
            elapsed = time.monotonic() - float(self._unconfirmed_ack_at[tid])
            if elapsed < self.ack_repush_grace_sec:
                return AckOutcome(
                    tid,
                    AckResult.CONFIRM_PENDING,
                    f"awaiting state confirmation ({elapsed:.2f}s/{self.ack_repush_grace_sec:.2f}s grace)",
                    committed_at_sec=committed_at,
                    ctx_scheme=str(self._unconfirmed_ack_scheme.get(tid, "") or ""),
                )

        if committed_at and now > committed_at + TICKET_PENDING_TTL_SEC:
            self._clear_unconfirmed(tid)
            return AckOutcome(tid, AckResult.EXPIRED, f"past {TICKET_PENDING_TTL_SEC}s ack window", committed_at_sec=committed_at)

        shares_raw = ticket.get("encrypted_shamir_shares") or []
        idx = self._index_override.get(tid)
        if idx is None:
            eff_committee: Sequence[str] = validators
            inline_comm = ticket.get("committee")
            if isinstance(inline_comm, (list, tuple)) and inline_comm:
                eff_committee = [str(g) for g in inline_comm]
            elif len(shares_raw) != len(validators):
                get_comm_fn = getattr(self.backend, "get_ticket_committee", None)
                if callable(get_comm_fn):
                    fetched_comm = get_comm_fn(tid)
                    if fetched_comm:
                        eff_committee = fetched_comm
            ordinal = self.validator_ordinal_index(eff_committee)
            if ordinal is None:
                return AckOutcome(tid, AckResult.NOT_IN_COMMITTEE, "validator not in ticket committee", committed_at_sec=committed_at)
            idx = ordinal

        if not (1 <= idx <= len(shares_raw)):
            return AckOutcome(
                tid, AckResult.NOT_IN_COMMITTEE,
                f"share index {idx} outside committee size {len(shares_raw)}",
                committed_at_sec=committed_at,
            )

        try:
            share_bytes = _payload_bytes(shares_raw[idx - 1])
            if len(share_bytes) in (1148, 1212):
                # V3 (1148B) and V4/R-30 (1212B) post-quantum formats: ML-KEM-768 encapsulation +
                # per-share SHA-256 commitment. No ephemeral pubkey parsing — KEM ct is inside the share.
                is_v4_share = len(share_bytes) == 1212
                if not self.mlkem_keypair:
                    return AckOutcome(
                        tid,
                        AckResult.DECRYPT_FAILED,
                        f"{'V4' if is_v4_share else 'V3'} ticket but no ML-KEM keypair configured",
                        committed_at_sec=committed_at,
                    )
                vss_hex3 = ticket.get("vss_commitments") or ticket.get("share_commitments") or []
                commits3 = [bytes.fromhex(c) if isinstance(c, str) else bytes(c) for c in vss_hex3]
                ch3 = ticket.get("commit_hash") or ""
                if not ch3 or idx - 1 >= len(commits3):
                    return AckOutcome(
                        tid,
                        AckResult.DECRYPT_FAILED,
                        f"{'V4' if is_v4_share else 'V3'} ticket missing commit_hash or share commitment",
                        committed_at_sec=committed_at,
                    )
                from crypto.paradice_zk.shamir_vss import share_context_v2
                ctx3 = share_context_v2(bytes.fromhex(ch3))
                ek3, dk3 = self.mlkem_keypair
                try:
                    if is_v4_share:
                        from infra.qrn_engine.ticket_commit_builder_v3 import decrypt_share_v4
                        decrypt_share_v4(
                            encrypted=share_bytes,
                            guardian_dk=dk3,
                            guardian_ek=ek3,
                            guardian_ordinal=idx,
                            context_id=ctx3,
                            expected_commitment=commits3[idx - 1],
                        )
                    else:
                        from infra.qrn_engine.pq_share_crypto import decrypt_share_v3
                        decrypt_share_v3(
                            encrypted=share_bytes,
                            guardian_dk=dk3,
                            guardian_ek=ek3,
                            guardian_ordinal=idx,
                            context_id=ctx3,
                            expected_commitment=commits3[idx - 1],
                        )
                except (ValueError, RuntimeError, Exception) as exc:  # honest refusal, any cause
                    tag = "v4" if is_v4_share else "v3"
                    return AckOutcome(
                        tid, AckResult.DECRYPT_FAILED, f"{tag} {type(exc).__name__}: {exc}"[:220],
                        committed_at_sec=committed_at,
                    )
                # verified — fall through to the ack push below. scheme_used MUST be set here:
                # the shared ack telemetry below reads it unconditionally, and a V3/V4 ack that
                # crashed after a successful push would be retried into duplicate rejections
                # forever while looking "almost healthy" — the exact failure this ordering prevents.
                scheme_used = "v4" if is_v4_share else "v3"
            else:
                eph_pk = parse_ephemeral_pubkey(ticket.get("encrypted_ticket_payload") or b"")
                vss_hex = ticket.get("vss_commitments") or []
                vss_commits = [
                    bytes.fromhex(c) if isinstance(c, str) else bytes(c) for c in vss_hex
                ]
                # QRNG-TICKET-CTX-V2 transition: try the commit-hash-bound context first,
                # fall back to the legacy predicted-ticket-id context for pre-cutover tickets
                # (TTL 1h — the fallback dies naturally a day after full committer cutover).
                # Telemetry records which scheme verified; the V1 count collapsing to zero is
                # the cutover-completion signal.
                ch_hex = ticket.get("commit_hash") or ""
                contexts: List[Tuple[str, int]] = []
                if ch_hex:
                    from crypto.paradice_zk.shamir_vss import share_context_v2
                    contexts.append(("v2", share_context_v2(bytes.fromhex(ch_hex))))
                contexts.append(("v1", tid))
                gid = -1
                scheme_used = ""
                last_exc: Optional[Exception] = None
                for scheme, ctx in contexts:
                    try:
                        gid, _share_le = decrypt_guardian_share_68b(
                            encrypted_68b=share_bytes,
                            guardian_secret_scalar=self.identity._ristretto_sk,
                            guardian_ristretto_pk_32b=self.identity.ristretto_pk_32b,
                            ephemeral_pubkey_32b=eph_pk,
                            context_id=ctx,
                            vss_commitments=vss_commits or None,
                        )
                        scheme_used = scheme
                        break
                    except (ShamirVSSError, RistrettoError, ValueError) as exc:
                        last_exc = exc
                if not scheme_used:
                    raise last_exc if last_exc else ShamirVSSError("no context schemes available")
                if gid != idx:
                    return AckOutcome(
                        tid, AckResult.DECRYPT_FAILED,
                        f"share guardian_id {gid} != validator ordinal {idx}",
                        committed_at_sec=committed_at,
                    )
        except (ShamirVSSError, RistrettoError, ValueError) as exc:
            return AckOutcome(
                tid, AckResult.DECRYPT_FAILED, f"{type(exc).__name__}: {exc}"[:220],
                committed_at_sec=committed_at,
            )

        ok, info = self.backend.push_ackticket(self.identity.validator_account, tid)
        if not ok:
            if "duplicate" in info.lower():
                # A duplicate rejection means an ack tx for this guardian+ticket is at least
                # in flight — but speculative execution means even that is not proof of
                # inclusion. Fall through to the same state-confirmation poll.
                pass
            else:
                return AckOutcome(tid, AckResult.PUSH_FAILED, info[:200], committed_at_sec=committed_at)

        # Inclusion-confirmed acks only: a push rc=0 (or duplicate rejection) is speculative execution,
        # never proof of inclusion. Poll briefly, and if a public/lagging read endpoint has not caught
        # up yet, record the push timestamp and return CONFIRM_PENDING so the next scans confirm via
        # get_ticket(tid) without spamming duplicate ackticket pushes during `ack_repush_grace_sec`.
        confirmed = False
        for _ in range(6):  # ~1.5s of the 30s window budget, then defer via confirm-before-repush grace
            row = self.backend.get_ticket(tid)
            if row:
                acked_guardians = [str(g) for g in (row.get("acked_guardians") or row.get("guardian_acks") or [])]
                if self.identity.validator_account in acked_guardians:
                    confirmed = True
                    break
            time.sleep(0.25)
        if not confirmed:
            self._unconfirmed_ack_at[tid] = time.monotonic()
            self._unconfirmed_ack_scheme[tid] = scheme_used
            self._unconfirmed_ack_committed_at[tid] = committed_at
            return AckOutcome(
                tid,
                AckResult.CONFIRM_PENDING,
                "push unconfirmed — awaiting state; suppressing re-push",
                committed_at_sec=committed_at,
                ctx_scheme=scheme_used,
            )

        return self._confirm_acked_outcome(tid, committed_at, scheme_used=scheme_used)

    def _reconcile_unconfirmed_not_in_pending(self, pending_ids: set[int]) -> List[AckOutcome]:
        """Reconcile tracked unconfirmed pushes whose ticket disappeared from `list_pending_tickets()`
        (e.g. our ack completed quorum and moved status 5 -> 0, or the ticket expired/pruned)."""
        outcomes: List[AckOutcome] = []
        missing = [tid for tid in list(self._unconfirmed_ack_at.keys()) if tid not in pending_ids]
        for tid in missing[:32]:
            committed_at = int(self._unconfirmed_ack_committed_at.get(tid, 0) or 0)
            fresh: Optional[Dict[str, Any]] = None
            try:
                fresh = self.backend.get_ticket(tid)
            except Exception as exc:
                LOG.debug("reconcile get_ticket(%s) failed: %s", tid, str(exc)[:140])
                continue
            if isinstance(fresh, dict):
                if not committed_at:
                    committed_at = _parse_time_point_sec(fresh.get("committed_at", fresh.get("committed_at_sec", 0)))
                fresh_acked = [str(g) for g in (fresh.get("acked_guardians") or fresh.get("guardian_acks") or [])]
                if self.identity.validator_account in fresh_acked:
                    outcomes.append(self._confirm_acked_outcome(tid, committed_at, detail="confirmed after ticket left pending"))
                    continue
                fresh_status = fresh.get("status")
                if fresh_status is not None and int(fresh_status) != TICKET_STATUS_PENDING_VERIFY:
                    self._clear_unconfirmed(tid)
                    continue
                now = self.backend.now_sec()
                if committed_at and now > committed_at + TICKET_PENDING_TTL_SEC:
                    self._clear_unconfirmed(tid)
                    outcomes.append(AckOutcome(tid, AckResult.EXPIRED, f"past {TICKET_PENDING_TTL_SEC}s ack window", committed_at_sec=committed_at))
            else:
                # Ticket row absent: clear immediately once expired or past grace (pruned/gone).
                now = self.backend.now_sec()
                elapsed = time.monotonic() - float(self._unconfirmed_ack_at.get(tid, 0.0))
                if (committed_at and now > committed_at + TICKET_PENDING_TTL_SEC) or elapsed >= self.ack_repush_grace_sec:
                    self._clear_unconfirmed(tid)
        return outcomes

    def scan_once(self) -> List[AckOutcome]:
        self.maybe_send_heartbeat(force=False)
        validators = self.backend.list_validators()
        pending_tickets = self.backend.list_pending_tickets()
        pending_ids = {int(t.get("ticket_id", 0)) for t in pending_tickets}
        outcomes: List[AckOutcome] = []
        for ticket in pending_tickets:
            try:
                outcomes.append(self.process_ticket(ticket, validators))
            except Exception as exc:  # never let one malformed row kill the scan loop
                LOG.exception("scan error on ticket")
                outcomes.append(AckOutcome(int(ticket.get("ticket_id", 0)), AckResult.ERROR, f"{type(exc).__name__}: {exc}"[:200]))
        if self._unconfirmed_ack_at:
            outcomes.extend(self._reconcile_unconfirmed_not_in_pending(pending_ids))
        return outcomes

    def run_forever(self, poll_interval_sec: float = 1.0) -> None:  # pragma: no cover - production loop
        LOG.info("guardian ack-service starting for %s", self.identity.validator_account)
        self.maybe_send_heartbeat(force=True)
        consecutive_errors = 0
        stats = {
            "acked": 0,
            "confirm_pending": 0,
            "decrypt_failed": 0,
            "expired": 0,
            "push_failed": 0,
            "error": 0,
            "ctx_v1": 0,
            "ctx_v2": 0,
            "ctx_v3": 0,
            "ctx_v4": 0,
        }
        started = time.time()
        last_stats_log = started
        while True:
            try:
                outcomes = self.scan_once()
                consecutive_errors = 0
            except Exception as exc:
                # A backend/cleos failure must never kill the daemon — a dead guardian is a
                # quorum failure for every ticket in flight inside the hard 30s window.
                consecutive_errors += 1
                LOG.error("scan iteration failed (%s consecutive): %s: %s", consecutive_errors, type(exc).__name__, str(exc)[:200])
                outcomes = []
                time.sleep(min(poll_interval_sec * (2 ** min(consecutive_errors, 4)), 5.0))
                continue
            for oc in outcomes:
                if oc.result == AckResult.ACKED:
                    stats["acked"] += 1
                    if oc.ctx_scheme in ("v1", "v2", "v3", "v4"):
                        stats["ctx_" + oc.ctx_scheme] += 1
                    LOG.info("acked ticket %s in %.2fs%s", oc.ticket_id, oc.latency_sec,
                             " [ctx-" + oc.ctx_scheme + "]" if oc.ctx_scheme else "")
                elif oc.result == AckResult.CONFIRM_PENDING:
                    stats["confirm_pending"] += 1
                    LOG.debug("ticket %s: %s %s", oc.ticket_id, oc.result.value, oc.detail)
                elif oc.result not in (AckResult.ALREADY_ACKED, AckResult.NO_LONGER_PENDING):
                    key = oc.result.value.replace("-", "_")
                    if key in stats:
                        stats[key] += 1
                    LOG.warning("ticket %s: %s %s", oc.ticket_id, oc.result.value, oc.detail)
            if time.time() - last_stats_log >= 300:
                last_stats_log = time.time()
                LOG.info(
                    "ack stats since %ss uptime: %s",
                    int(time.time() - started),
                    " ".join("{}={}".format(k, v) for k, v in sorted(stats.items())),
                )
            idle_jitter = secrets.randbelow(200) / 1000.0
            idle_sleep = max(1.0, float(poll_interval_sec)) + idle_jitter if not outcomes else max(0.5, float(poll_interval_sec))
            time.sleep(idle_sleep)


# ---------------------------------------------------------------------------
# VM backend (in-process local_chain harness — correctness gate)
# ---------------------------------------------------------------------------

class VMChainBackend(ChainBackend):
    def __init__(self, chain: Any, contract_account: str = "qrandom.para") -> None:
        self.chain = chain
        self.contract_account = contract_account

    def now_sec(self) -> int:
        return int(self.chain.now_sec())

    def list_validators(self) -> List[str]:
        rows = self.chain.list_rows(self.contract_account, self.contract_account, "validators")
        # VM rows are keyed by account name; on-chain order is u64 of name ascending.
        return [str(r["producer"]) for r in sorted(rows, key=lambda r: eosio_name_to_u64(str(r["producer"])))]

    def list_pending_tickets(self) -> List[Dict[str, Any]]:
        rows = self.chain.list_rows(self.contract_account, self.contract_account, "tickets")
        return [dict(r) for r in rows if int(r.get("status", -1)) == TICKET_STATUS_PENDING_VERIFY]

    def get_ticket(self, ticket_id: int) -> Optional[Dict[str, Any]]:
        return self.chain.get_row(self.contract_account, self.contract_account, "tickets", ticket_id)

    def push_ackticket(self, guardian: str, ticket_id: int) -> Tuple[bool, str]:
        try:
            self.chain.push_action(
                self.contract_account,
                "ackticket",
                guardian,
                {"guardian": guardian, "ticket_id": ticket_id},
            )
            return True, "vm"
        except Exception as exc:
            return False, str(exc)

    def get_guardmeta(self, guardian: str) -> Optional[Dict[str, Any]]:
        try:
            return self.chain.get_row(self.contract_account, self.contract_account, "guardmeta", guardian)
        except Exception:
            return None

    def push_guardhb(self, guardian: str) -> Tuple[bool, str]:
        try:
            self.chain.push_action(
                self.contract_account,
                "guardhb",
                guardian,
                {"guardian": guardian},
            )
            return True, "vm"
        except Exception as exc:
            return False, str(exc)


# ---------------------------------------------------------------------------
# Live-chain backend (cleos + loopback keosd — production)
# ---------------------------------------------------------------------------

def _cleos_json(cleos: str, rpc: str, args: List[str], timeout: float = 20.0) -> Any:
    import subprocess
    # spring cleos v1.0.3: `get table` emits JSON natively and errors on a trailing -j
    # (transaction commands pass -j themselves where needed).
    out = subprocess.run(
        [cleos, "-u", rpc] + args,
        capture_output=True, text=True, timeout=timeout,
    )
    if out.returncode != 0:
        raise RuntimeError(f"cleos rc={out.returncode}: {out.stderr.strip()[:300]}")
    return json.loads(out.stdout)


class LiveChainBackend(ChainBackend):
    """Production backend over cleos against an observer RPC.

    Signing goes through loopback keosd (`--wallet-url`); no key material on argv or in env.
    Inclusion is never assumed from push rc=0 — the service's scan loop re-reads state, and
    `acked_guardians` membership is the confirmation signal (speculative-execution race hazard,
    proven live 2026-12-14 in the spade.cert probe).
    """

    def __init__(
        self,
        *,
        rpc_url: str,
        wallet_url: str,
        contract_account: str = "qrandom.para",
        cleos_bin: str = "cleos",
    ) -> None:
        self.rpc_url = rpc_url
        self.wallet_url = wallet_url
        self.contract_account = contract_account
        self.cleos_bin = cleos_bin
        self._validators_cache: Tuple[float, List[str]] = (0.0, [])
        self._last_seen_ticket_floor = 0

    def now_sec(self) -> int:
        return int(time.time())

    def _get_table(self, table: str, limit: int = 1000) -> List[Dict[str, Any]]:
        res = _cleos_json(
            self.cleos_bin, self.rpc_url,
            ["get", "table", self.contract_account, self.contract_account, table, "-l", str(limit)],
        )
        return list(res.get("rows", []))

    def list_validators(self) -> List[str]:
        # Cache 30 s: the roster is frozen configuration in practice, and the ack window is
        # too short to afford a table read per scan iteration.
        now = time.time()
        if now - self._validators_cache[0] < 30.0 and self._validators_cache[1]:
            return self._validators_cache[1]
        rows = self._get_table("validators")
        ordered = [str(r["producer"]) for r in sorted(rows, key=lambda r: eosio_name_to_u64(str(r["producer"])))]
        self._validators_cache = (now, ordered)
        return ordered

    def list_pending_tickets(self) -> List[Dict[str, Any]]:
        # Primary path (R-35): query ONLY PENDING_VERIFY (status=5) via secondary index
        # `bystatus` (`--index 3 --key-type i64`) so idle guardians issue 1 tiny read instead
        # of paginating full historical tickets rows.
        try:
            res = _cleos_json(
                self.cleos_bin, self.rpc_url,
                ["get", "table", self.contract_account, self.contract_account, "tickets",
                 "--index", "3", "--key-type", "i64",
                 "-L", str(TICKET_STATUS_PENDING_VERIFY),
                 "-U", str(TICKET_STATUS_PENDING_VERIFY),
                 "-l", "200"],
            )
            if not res.get("more"):
                return [
                    r for r in res.get("rows", [])
                    if int(r.get("status", -1)) == TICKET_STATUS_PENDING_VERIFY
                ]
            LOG.warning("bystatus=%s returned more=true; falling back to tail scan", TICKET_STATUS_PENDING_VERIFY)
        except Exception as exc:
            LOG.warning("bystatus query failed (%s); falling back to tail scan", str(exc)[:160])

        # Fallback: bounded paginated tail scan. Two live-fire lessons drive this shape:
        #   1. fat ticket rows blow the nodeos 15ms ABI serialization deadline at ~100 rows
        #      per read (devnet 2026-12-14: whole pipeline silently stalled) -> small pages.
        #   2. any forward-skipping floor blinds retries: a ticket whose push failed
        #      transiently falls behind the floor within 2 newer commits at testnet cadence
        #      and is never retried inside its 10s window. The scan window therefore covers
        #      the newest ~32 rows on EVERY iteration (minutes of cadence, far beyond the
        #      10s window) at constant cost regardless of table growth.
        out: List[Dict[str, Any]] = []
        if self._last_seen_ticket_floor == 0:
            # Bootstrap from the table TIP, not row zero: the forward ratchet is correct
            # steady-state, but starting it at 0 on a 5000+ row table means ~10 minutes of
            # catch-up scans before the first ack — every restart zombifying everything
            # committed meanwhile (proven live 2026-12-15: restart at 06:52, zero acks for
            # 7+ minutes while 8 healthy-looking processes scanned ancient rows). One cheap
            # reverse read seeds the floor; the tail-covering overlap then works as designed.
            tip = _cleos_json(
                self.cleos_bin, self.rpc_url,
                ["get", "table", self.contract_account, self.contract_account, "tickets",
                 "-l", "1", "--reverse"],
            ).get("rows", [])
            if tip:
                self._last_seen_ticket_floor = max(0, int(tip[0].get("ticket_id", 0)) - 31)
        lower = max(0, self._last_seen_ticket_floor - 31)
        for _ in range(4):  # hard bound: <=40 rows/scan in 10-row pages
            rows = list(_cleos_json(
                self.cleos_bin, self.rpc_url,
                ["get", "table", self.contract_account, self.contract_account, "tickets",
                 "-l", "10", "-L", str(lower)],
            ).get("rows", []))
            if not rows:
                break
            for r in rows:
                tid = int(r.get("ticket_id", 0))
                if tid > self._last_seen_ticket_floor:
                    self._last_seen_ticket_floor = tid
            out.extend(rows)
            lower = max(int(r.get("ticket_id", 0)) for r in rows) + 1
            if len(rows) < 10:
                break
        return [r for r in out if int(r.get("status", -1)) == TICKET_STATUS_PENDING_VERIFY]

    def get_ticket(self, ticket_id: int) -> Optional[Dict[str, Any]]:
        res = _cleos_json(
            self.cleos_bin, self.rpc_url,
            ["get", "table", self.contract_account, self.contract_account, "tickets",
             "-L", str(ticket_id), "-U", str(ticket_id)],
        )
        rows = res.get("rows", [])
        return rows[0] if rows else None

    def push_ackticket(self, guardian: str, ticket_id: int) -> Tuple[bool, str]:
        import subprocess
        out = subprocess.run(
            [
                self.cleos_bin, "-u", self.rpc_url, "--wallet-url", self.wallet_url,
                "push", "action", self.contract_account, "ackticket",
                json.dumps({"guardian": guardian, "ticket_id": ticket_id}),
                "-p", f"{guardian}@active", "-j",
            ],
            capture_output=True, text=True, timeout=30,
        )
        if out.returncode != 0:
            return False, out.stderr.strip()[:300]
        try:
            return True, str(json.loads(out.stdout).get("transaction_id", ""))
        except json.JSONDecodeError:
            return True, ""

    def get_guardmeta(self, guardian: str) -> Optional[Dict[str, Any]]:
        try:
            res = _cleos_json(
                self.cleos_bin,
                self.rpc_url,
                ["get", "table", self.contract_account, self.contract_account, "guardmeta", "-L", guardian, "-U", guardian, "-l", "1"],
            )
            rows = res.get("rows", [])
            return rows[0] if rows and str(rows[0].get("guardian") or "") == guardian else None
        except Exception:
            return None

    def push_guardhb(self, guardian: str) -> Tuple[bool, str]:
        import subprocess
        out = subprocess.run(
            [
                self.cleos_bin, "-u", self.rpc_url, "--wallet-url", self.wallet_url,
                "push", "action", self.contract_account, "guardhb",
                json.dumps({"guardian": guardian}),
                "-p", f"{guardian}@active", "-j",
            ],
            capture_output=True, text=True, timeout=30,
        )
        if out.returncode != 0:
            return False, out.stderr.strip()[:300]
        try:
            return True, str(json.loads(out.stdout).get("transaction_id", ""))
        except json.JSONDecodeError:
            return True, ""


def load_service_from_config(config_path: pathlib.Path) -> GuardianAckService:
    """Production wiring: JSON config — {validator_key_file, rpc_url, wallet_url, contract_account, cleos_bin}.
    When the config carries `pq_seed_file` the service signs hybrid (K1 via loopback keosd +
    ML-DSA-65 co-signature) through the direct-RPC backend instead of cleos."""
    cfg = json.loads(config_path.read_text())
    if cfg.get("validator_key_file"):
        identity = GuardianIdentity.load_sealed(pathlib.Path(cfg["validator_key_file"]))
    elif cfg.get("guardian_account") and cfg.get("mlkem_seed_file"):
        identity = GuardianIdentity.generate(str(cfg["guardian_account"]))
    else:
        identity = GuardianIdentity.load_sealed(pathlib.Path(cfg["validator_key_file"]))
    if cfg.get("pq_seed_file"):
        from infra.qrn_engine.hybrid_service_wiring import make_direct_backend
        backend = make_direct_backend(cfg, identity.validator_account,
                                      contract=cfg.get("contract_account", "qrandom.para"))
    else:
        backend = LiveChainBackend(
            rpc_url=cfg["rpc_url"],
            wallet_url=str(cfg.get("wallet_url") or "http://127.0.0.1:8900"),
            contract_account=cfg.get("contract_account", "qrandom.para"),
            cleos_bin=cfg.get("cleos_bin", "cleos"),
        )
    mlkem_keypair = None
    if cfg.get("mlkem_seed_file"):
        # Same custody contract as the ML-DSA seed wiring: a configured-but-missing seed
        # file must fail loud at boot, never silently degrade the guardian to V2-only —
        # post-cutover that failure mode is indistinguishable from a healthy fleet while
        # every V3 ticket goes unacked and expires.
        seed_path = pathlib.Path(cfg["mlkem_seed_file"])
        if not seed_path.exists():
            raise FileNotFoundError(f"mlkem_seed_file configured but missing: {seed_path}")
        from infra.qrn_engine.pq_share_crypto import mlkem768_keypair_from_seed
        mlkem_keypair = mlkem768_keypair_from_seed(seed_path.read_bytes())
    ack_repush_grace_sec = max(0.0, float(cfg.get("ack_repush_grace_sec", 3.0)))
    return GuardianAckService(
        identity=identity,
        backend=backend,
        mlkem_keypair=mlkem_keypair,
        ack_repush_grace_sec=ack_repush_grace_sec,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="SP8DE guardian ack-service (qrandom.para ticket committee)")
    ap.add_argument("--config", required=True, help="path to guardian ack-service JSON config")
    ap.add_argument("--poll-interval", type=float, default=1.0, help="scan interval seconds (default 1.0 — jittered when idle to prevent thundering herd)")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    svc = load_service_from_config(pathlib.Path(args.config))
    svc.run_forever(poll_interval_sec=args.poll_interval)
    return 0  # unreachable


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
