"""Multi-Generator `(t, m)` Threshold QRNG Ticket Coordinator & `La Fortuna` Seed Combiner (`infra/qrn_engine/ticket_coordinator.py`).

Implements `01_BACKEND_BLOCKCHAIN_ARCHITECTURE.md` Sections 3.3, 3.4, and 5.8:
  1. PVSS / Feldman `(t, n_comm)` Threshold Quantum Ticket Lifecycle:
       - `committicket`: hardware-signed `<HBBI` chip commits `PENDING_VERIFY` (`5`) ticket
         with canonical Ristretto255 Feldman commitments `C_0 = a_0 * G` + 68B encrypted
         committee guardian shares, locking generator & guardian SPX bonds.
       - `ackticket`: bonded guardians decrypt & Feldman-verify their shares; transitions
         `PENDING_VERIFY -> AVAILABLE` (`0`) into the 7-day FIFO pool once `ack_count >= ack_quorum`.
       - `expireticket`: permissionless bond-release crank on stale pending/unassigned tickets.
       - `assign_tickets`: draws `m >= t` `AVAILABLE` FIFO tickets across distinct non-quarantined
         hardware chips (`unique_chip_serials >= t`, `prng_fallback_used == False`).
       - `revealticket`: verifies canonical `< L_ristretto` `ticket_seed_a0` against `C_0` &
         `commit_hash`, deterministically deriving `revealed_qvalues` via `SHA256-CTR`.
       - `recovticket`: non-interactive `t`-of-`n_comm` Lagrange threshold reconstruction if a
         chip withholds past `reveal_deadline` — produces byte-identical `revealed_qvalues`
         with zero bias/abort and slashes the non-revealing generator `50/30/20`.
  2. Exact `La Fortuna` + `SHA256-CTR` `s_0` Seed Combiner matching `la_fortuna.hpp:50-196`.
  3. Direct integration with `infra/qrn_buffer/buffer_manager.py` (`7-day` FIFO pool watermarks,
     quarantine/disconnect sync, hot-spare promotion, `prng_fallback_used == False`).
"""

from __future__ import annotations

import collections
import dataclasses
import enum
import hashlib
import hmac
import secrets
import struct
from typing import Any, Deque, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from crypto.paradice_zk.aead_v2 import aead_decrypt_v2, aead_encrypt_v2, derive_aead_key_hkdf
from crypto.paradice_zk.ristretto255 import (
    L_RISTRETTO,
    RistrettoError,
    decode_point,
    hash_to_scalar,
    is_canonical_scalar,
    scalar_from_bytes,
    scalar_mul_base,
    scalar_to_bytes,
)
from crypto.paradice_zk.shamir_vss import (
    ShamirVSSError,
    decrypt_guardian_share_68b,
    encrypt_guardian_share_68b,
    reconstruct_secret_lagrange,
    split_secret_feldman,
    verify_feldman_share,
)
from infra.devreg.hsm_signer import eosio_r1_pubkey_from_raw64, validate_p256_raw_pubkey, verify_device_certificate
from infra.devreg.two_tier_registry import canonicalize_p256_sig_low_s, raw64_sig_to_compact_eos_r1
from infra.hw_daemon.sp8de_hw_daemon import (
    SealedHardwareEnclave,
    SessionPolicyViolationError,
    decode_sig_r1_to_compact65,
    recover_p256_pubkey_from_compact_sig,
)
from infra.qrn_buffer.buffer_manager import (
    BufferCapacitySnapshot,
    ENTRIES_PER_DRAW,
    PRODUCTION_DAILY_DRAW5_TARGET,
    QRNPoolBufferManager,
    compute_buffer_capacity_metrics,
)
from security.entropy_verifier.qcicada_sig import verify_p256_signature

MAX_OPEN_CHIP_TICKETS: int = 64
PER_TICKET_CHIP_BOND_SPX: int = 10_000_000  # 1,000.0000 SPX
PER_TICKET_GUARDIAN_BOND_SPX: int = 10_000  # 1.0000 SPX
MIN_CHIP_BOND_SPX: int = 1_000_000_000  # 100,000.0000 SPX
MIN_GUARDIAN_BOND_SPX: int = 500_000_000  # 50,000.0000 SPX
TICKET_PENDING_TTL_SEC: int = 10
TICKET_AVAILABLE_TTL_SEC: int = 3600


class TicketStatus(enum.IntEnum):
    AVAILABLE = 0
    COMMITTED = 1
    REVEALED = 2
    SLASHED_NONREVEAL = 3
    EXPIRED = 4
    PENDING_VERIFY = 5


class TicketCoordinatorError(RuntimeError):
    """Base error for `ThresholdTicketCoordinator`."""


class ThresholdPoolStarvationError(TicketCoordinatorError):
    """Raised when `< t` distinct healthy non-quarantined chips have `AVAILABLE` tickets (fail-closed)."""


class TicketVerificationError(TicketCoordinatorError):
    """Raised when a ticket commitment, hardware signature, or Shamir share fails verification."""


# ---------------------------------------------------------------------------
# Exact `La Fortuna` & Unbiased `SHA256-CTR` Stream (`la_fortuna.hpp` 1:1)
# ---------------------------------------------------------------------------

def compute_la_fortuna(
    b_number: int,
    b_prefix: int,
    a_payer: int,
    t_current_usec: int,
    r_last: Sequence[int],
) -> bytes:
    """Exact 32-byte `N_win` digest matching `sp8depoker/la_fortuna.hpp:50-83` bit-for-bit."""
    if len(r_last) != 5:
        raise ValueError(f"compute_la_fortuna requires exactly 5 uint16 values, got {len(r_last)}")
    sum_int = 0
    mod_256 = 1 << 256
    for val in r_last:
        u16 = int(val) & 0xFFFF
        dk = hashlib.sha256(struct.pack("<H", u16)).digest()
        sum_int = (sum_int + int.from_bytes(dk, "big")) % mod_256

    sum_be = sum_int.to_bytes(32, "big")
    h_quantum = hashlib.sha256(sum_be).digest()
    outer = (
        struct.pack(
            "<IIQQ",
            int(b_number) & 0xFFFFFFFF,
            int(b_prefix) & 0xFFFFFFFF,
            int(a_payer) & 0xFFFFFFFFFFFFFFFF,
            int(t_current_usec) & 0xFFFFFFFFFFFFFFFF,
        )
        + h_quantum
    )
    return hashlib.sha256(outer).digest()


class SHA256CTRStream:
    """Exact `sha256_ctr_stream` (`la_fortuna.hpp:157-195`) with zero-bias 32-bit rejection sampling."""

    def __init__(self, seed_32b: bytes) -> None:
        if len(seed_32b) != 32:
            raise ValueError(f"Expected 32-byte seed, got {len(seed_32b)}")
        self._seed = bytes(seed_32b)
        self._ctr: int = 0
        self._words: Tuple[int, ...] = ()
        self._word_idx: int = 8

    def next_u32(self) -> int:
        if self._word_idx >= 8:
            blk = hashlib.sha256(self._seed + struct.pack("<I", self._ctr)).digest()
            self._ctr = (self._ctr + 1) & 0xFFFFFFFF
            self._words = struct.unpack("<8I", blk)
            self._word_idx = 0
        val = self._words[self._word_idx]
        self._word_idx += 1
        return val

    def uniform(self, span: int) -> int:
        s = int(span)
        if s <= 1:
            return 0
        if s > 0xFFFFFFFF:
            raise ValueError("span exceeds uint32 range")
        threshold = ((1 << 32) - s) % s
        while True:
            r = self.next_u32()
            if r >= threshold:
                return r % s


def derive_ticket_qvalues_sha256_ctr(
    chip_id: int,
    seq_num: int,
    ticket_seed_a0_le: bytes,
    *,
    count: int = ENTRIES_PER_DRAW,
) -> Tuple[int, ...]:
    """Deterministically derive `uint16` quantum entries from canonical `ticket_seed_a0` (`revealticket`/`recovticket`)."""
    if not is_canonical_scalar(ticket_seed_a0_le):
        raise TicketVerificationError("Non-canonical ticket_seed_a0_le (>= L_ristretto)")
    q_seed = hashlib.sha256(
        b"SP8DE_QVAL_V2"
        + struct.pack("<QQ", int(chip_id), int(seq_num))
        + bytes(ticket_seed_a0_le)
    ).digest()
    stream = SHA256CTRStream(q_seed)
    return tuple(stream.next_u32() & 0xFFFF for _ in range(int(count)))


def compute_ticket_commit_hash(chip_id: int, seq_num: int, vss_c0_32b: bytes) -> bytes:
    """Compute `sha256("SP8DE_TICKET_V2" || LE64(chip_id) || LE64(seq_num) || vss_commitments[0])`."""
    if len(vss_c0_32b) != 32:
        raise ValueError("vss_c0_32b must be 32 bytes")
    return hashlib.sha256(
        b"SP8DE_TICKET_V2" + struct.pack("<QQ", int(chip_id), int(seq_num)) + bytes(vss_c0_32b)
    ).digest()


def _eos_name_to_u64(name: str) -> int:
    if not name:
        return 0
    if not isinstance(name, str) or len(name) > 13 or name.startswith(".") or name.endswith(".") or ".." in name:
        raise ValueError(f"Invalid Antelope account name: {name!r}")
    val = 0
    for i in range(min(len(name), 12)):
        ch = name[i]
        if "a" <= ch <= "z":
            sym = (ord(ch) - ord("a")) + 6
        elif "1" <= ch <= "5":
            sym = (ord(ch) - ord("1")) + 1
        elif ch == ".":
            sym = 0
        else:
            raise ValueError(f"Invalid Antelope account name char: {ch!r}")
        val |= (sym & 0x1F) << (64 - 5 * (i + 1))
    if len(name) == 13:
        ch = name[12]
        if "a" <= ch <= "z":
            sym13 = (ord(ch) - ord("a")) + 6
        elif "1" <= ch <= "5":
            sym13 = (ord(ch) - ord("1")) + 1
        elif ch == ".":
            sym13 = 0
        else:
            raise ValueError(f"Invalid Antelope account name char: {ch!r}")
        if sym13 > 0x0F:
            raise ValueError(f"13th Antelope char out of 4-bit range: {name!r}")
        val |= sym13 & 0x0F
    return val & 0xFFFFFFFFFFFFFFFF


def pack_ticket_hw_sign_preimage(
    chip_id: int,
    seq_num: int,
    frame_digest_32b: bytes,
    commit_hash_32b: bytes,
    *,
    chain_id_32b: bytes = b"\x00" * 32,
    contract_account: str = "paradice.app",
    generator_account: str = "",
) -> bytes:
    cid = bytes(chain_id_32b)
    if len(cid) != 32:
        raise ValueError("chain_id_32b must be 32 bytes")
    fd = bytes(frame_digest_32b)
    ch = bytes(commit_hash_32b)
    if len(fd) != 32 or len(ch) != 32:
        raise ValueError("frame_digest_32b and commit_hash_32b must be 32 bytes")
    contract_u64 = _eos_name_to_u64(contract_account)
    generator_u64 = _eos_name_to_u64(generator_account)
    return (
        b"SP8DE_TICKET_HW_V3"
        + cid
        + struct.pack("<QQQQ", contract_u64, generator_u64, int(chip_id), int(seq_num))
        + fd
        + ch
    )


# ---------------------------------------------------------------------------
# Guardian, Chip Generator & Ticket State Records
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class CommitteeGuardianNode:
    guardian_id: int
    owner_account: str
    ristretto_pk_32b: bytes
    _ristretto_sk: int
    bond_spx: int = MIN_GUARDIAN_BOND_SPX
    locked_bond_spx: int = 0
    pending_slash_debt_spx: int = 0
    status: int = 0  # 0=ACTIVE, 1=UNBONDING, 2=SLASHED

    @classmethod
    def create_in_ram(
        cls,
        guardian_id: int,
        owner_account: str,
        *,
        bond_spx: int = MIN_GUARDIAN_BOND_SPX,
        deterministic_seed: Optional[bytes] = None,
    ) -> "CommitteeGuardianNode":
        if deterministic_seed is not None:
            sk = hash_to_scalar(
                b"SP8DE_TV_GUARD_SK_V2",
                bytes(deterministic_seed) + struct.pack("<Q", int(guardian_id)),
                non_zero=True,
            )
        else:
            sk = secrets.randbelow(L_RISTRETTO - 1) + 1
        pk = scalar_mul_base(sk).to_bytes()
        return cls(
            guardian_id=int(guardian_id),
            owner_account=owner_account,
            ristretto_pk_32b=pk,
            _ristretto_sk=sk,
            bond_spx=int(bond_spx),
        )

    def decrypt_and_verify_share(
        self,
        encrypted_68b: bytes,
        ephemeral_pubkey_32b: bytes,
        ticket_id: int,
        vss_commitments: Sequence[bytes],
    ) -> bytes:
        gid, share_le = decrypt_guardian_share_68b(
            encrypted_68b=encrypted_68b,
            guardian_secret_scalar=self._ristretto_sk,
            guardian_ristretto_pk_32b=self.ristretto_pk_32b,
            ephemeral_pubkey_32b=ephemeral_pubkey_32b,
            context_id=ticket_id,
            vss_commitments=vss_commitments,
        )
        if gid != self.guardian_id:
            raise TicketVerificationError("Guardian ID mismatch in encrypted share")
        return share_le


@dataclasses.dataclass
class ChipGeneratorNode:
    chip_id: int
    owner_account: str
    device_serial: int
    device_pubkey_64b: bytes
    pub_r1_key: str
    enclave: Optional[SealedHardwareEnclave]
    bond_spx: int = MIN_CHIP_BOND_SPX
    locked_bond_spx: int = 0
    pending_slash_debt_spx: int = 0
    last_seq_num: int = 0
    quarantined: bool = False
    hardware_connected: bool = True
    open_unassigned_tickets: int = 0
    tickets_committed: int = 0
    tickets_revealed: int = 0
    tickets_missed: int = 0
    status: int = 0  # 0=ACTIVE, 1=QUARANTINED, 2=UNBONDING, 3=SLASHED
    stick_pubkey_64b: Optional[bytes] = None
    stick_pub_r1_key: str = ""
    stick_signer: Optional[Any] = None
    qc51_provider: Optional[Any] = None
    qc51: Optional[Any] = None


@dataclasses.dataclass
class TicketRecord:
    ticket_id: int
    generator_account: str
    chip_id: int
    chip_serial: int
    seq_num: int
    commit_hash: bytes
    vss_commitments: Tuple[bytes, ...]
    ephemeral_ristretto_pk: bytes
    encrypted_shamir_shares: Tuple[bytes, ...]
    encrypted_ticket_payload: bytes
    frame_digest: bytes
    hw_sig_r1: str
    guarded_tv_guardian_ids: Tuple[int, ...]
    committed_at: int
    reveal_deadline: int = 0
    acked_guardians: List[str] = dataclasses.field(default_factory=list)
    ack_count: int = 0
    assigned_round_id: int = 0
    assigned_hand_id: int = 0
    locked_chip_bond_spx: int = 0
    bond_released: bool = False
    tv_ticket_bond_released: bool = False
    revealed_qvalues: Tuple[int, ...] = ()
    status: TicketStatus = TicketStatus.PENDING_VERIFY
    qc51_frame_32b: bytes = b""
    qc51_stick_sig_r1: str = ""
    commit_action_name: str = "committicket"

    def to_committkt2_action(self, contract_account: str = "qrandom.para") -> Dict[str, Any]:
        if len(self.qc51_frame_32b) != 32 or not self.qc51_stick_sig_r1:
            raise TicketCoordinatorError("TicketRecord does not carry a 32B qc51_frame_32b + qc51_stick_sig_r1")
        return {
            "account": contract_account,
            "name": "committkt2",
            "authorization": [{"actor": self.generator_account, "permission": "active"}],
            "data": {
                "generator": self.generator_account,
                "chip_id": int(self.chip_id),
                "seq_num": int(self.seq_num),
                "commit_hash": self.commit_hash.hex(),
                "vss_commitments": [c.hex() for c in self.vss_commitments],
                "encrypted_shamir_shares": [s.hex() for s in self.encrypted_shamir_shares],
                "encrypted_ticket_payload": self.encrypted_ticket_payload.hex(),
                "qc51_frame_32b": self.qc51_frame_32b.hex(),
                "qc51_stick_sig_r1": self.qc51_stick_sig_r1,
                "hw_sig_r1": self.hw_sig_r1,
            },
        }


@dataclasses.dataclass(frozen=True)
class ThresholdSeedBundle:
    round_or_hand_id: int
    ticket_ids: Tuple[int, ...]
    unique_chip_serials: Tuple[int, ...]
    combined_r_last: Tuple[int, int, int, int, int]
    la_fortuna_n_win_hex: str
    seed_s0_hex: str
    prng_fallback_used: bool


# ---------------------------------------------------------------------------
# Multi-Generator `(t, m)` Threshold Ticket Coordinator
# ---------------------------------------------------------------------------

class ThresholdTicketCoordinator:
    """Coordinates `(t, m)` multi-chip threshold tickets, `50/30/20` non-reveal slashes, & `La Fortuna` `s_0`."""

    def __init__(
        self,
        *,
        threshold_t: int = 3,
        n_comm: int = 5,
        ticket_ack_quorum: Optional[int] = None,
        ca_pubkey_64b: Optional[bytes] = None,
        buffer_manager: Optional[QRNPoolBufferManager] = None,
        daily_draw5_target: int = PRODUCTION_DAILY_DRAW5_TARGET,
        chain_id_32b: bytes = b"\x00" * 32,
        contract_account: str = "paradice.app",
    ) -> None:
        if threshold_t < 2:
            raise ValueError("threshold_t must be >= 2")
        if n_comm < threshold_t:
            raise ValueError("n_comm must be >= threshold_t")
        if ticket_ack_quorum is None:
            # Default fault-tolerant quorum: strictly > t when n_comm >= t + 2, else n_comm
            ack_q = min(n_comm, threshold_t + 1) if n_comm > threshold_t else threshold_t
        else:
            ack_q = int(ticket_ack_quorum)
        if not (threshold_t <= ack_q <= n_comm):
            raise ValueError(f"Require threshold_t ({threshold_t}) <= ticket_ack_quorum ({ack_q}) <= n_comm ({n_comm})")

        cid = bytes(chain_id_32b)
        if len(cid) != 32:
            raise ValueError("chain_id_32b must be 32 bytes")
        self.threshold_t = int(threshold_t)
        self.n_comm = int(n_comm)
        self.ticket_ack_quorum = ack_q
        self.ca_pubkey_64b = ca_pubkey_64b
        self.buffer_manager = buffer_manager
        self.daily_draw5_target = int(daily_draw5_target)
        self.chain_id_32b = cid
        self.contract_account = str(contract_account)

        self.guardians: Dict[int, CommitteeGuardianNode] = {}
        self.chips: Dict[int, ChipGeneratorNode] = {}
        self._chip_fifo_available: Dict[int, Deque[int]] = {}
        self.tickets: Dict[int, TicketRecord] = {}
        self.disputes: List[Dict[str, Any]] = []

        # Generator-local sealed cache of `ticket_id -> a0_le` ONLY inside generator runtime
        self._generator_local_seeds: Dict[Tuple[int, int], bytes] = {}
        self._used_qc51_digests: Set[bytes] = set()

        self._next_ticket_id: int = 1
        self._next_dispute_id: int = 1
        self._now_sec: int = 1_700_000_000

        # Strict zero-PRNG invariant
        self.prng_fallback_used: bool = False
        self.starvation_events_total: int = 0
        self.jackpot_pool_spx: int = 0
        self.burned_spx_total: int = 0
        self.challenger_bounties_spx: int = 0

    def now_sec(self) -> int:
        return self._now_sec

    def advance_time(self, seconds: int) -> int:
        self._now_sec += max(0, int(seconds))
        return self._now_sec

    # ------------------------------------------------------------------
    # Enrollment & `buffer_manager.py` Synchronization
    # ------------------------------------------------------------------

    def register_guardian(self, guardian: CommitteeGuardianNode) -> None:
        if guardian.bond_spx < MIN_GUARDIAN_BOND_SPX:
            raise TicketCoordinatorError("Guardian bond below 50,000.0000 SPX minimum")
        decode_point(guardian.ristretto_pk_32b, reject_identity=True)
        self.guardians[guardian.guardian_id] = guardian

    def register_chip_enclave(
        self,
        enclave: SealedHardwareEnclave,
        *,
        chip_id: Optional[int] = None,
        bond_spx: int = MIN_CHIP_BOND_SPX,
        stick_pubkey_64b: Optional[bytes] = None,
        stick_signer: Optional[Any] = None,
        qc51_provider: Optional[Any] = None,
        qc51: Optional[Any] = None,
    ) -> ChipGeneratorNode:
        """Verify `<HBBI` certificate via `verify_device_certificate` and register Actor 5 chip."""
        if bond_spx < MIN_CHIP_BOND_SPX:
            raise TicketCoordinatorError("Chip generator bond below 100,000.0000 SPX minimum")
        att = enclave.get_attestation()
        ca_pub = self.ca_pubkey_64b or att["ca_pubkey_64b"]
        if not verify_device_certificate(
            ca_pub,
            att["hw_info"],
            att["serial_int"],
            att["device_pubkey_64b"],
            att["cert_sig_64b"],
        ):
            raise TicketVerificationError("Chip hardware certificate failed Protocol CA verification")

        serial = int(att["serial_int"])
        if any(c.device_serial == serial for c in self.chips.values()):
            raise TicketCoordinatorError(f"Duplicate device_serial {serial}")

        eff_stick_pub: Optional[bytes] = None
        eff_stick_r1 = ""
        if stick_pubkey_64b is not None:
            validate_p256_raw_pubkey(stick_pubkey_64b)
            eff_stick_pub = bytes(stick_pubkey_64b)
            eff_stick_r1 = eosio_r1_pubkey_from_raw64(eff_stick_pub)

        cid = int(chip_id) if chip_id is not None else (len(self.chips) + 1)
        node = ChipGeneratorNode(
            chip_id=cid,
            owner_account=str(att["owner_account"]),
            device_serial=serial,
            device_pubkey_64b=att["device_pubkey_64b"],
            pub_r1_key=str(att["pub_r1_key"]),
            enclave=enclave,
            bond_spx=int(bond_spx),
            stick_pubkey_64b=eff_stick_pub,
            stick_pub_r1_key=eff_stick_r1,
            stick_signer=stick_signer,
            qc51_provider=qc51_provider,
            qc51=qc51,
        )
        self.chips[cid] = node
        self._chip_fifo_available[cid] = collections.deque()
        return node

    def sync_with_buffer_manager(self) -> Optional[BufferCapacitySnapshot]:
        """Synchronize chip quarantine / disconnect states and 7-day FIFO watermarks with `buffer_manager`."""
        if self.buffer_manager is None:
            return None
        self.buffer_manager.sync_onchain_generator_states()
        by_serial = {slot.device_serial: slot for slot in self.buffer_manager.generators.values()}
        by_owner = self.buffer_manager.generators
        for chip in self.chips.values():
            slot = by_serial.get(chip.device_serial) or by_owner.get(chip.owner_account)
            if slot is not None:
                chip.quarantined = bool(slot.quarantined_on_chain)
                chip.hardware_connected = bool(slot.hardware_connected)
                if chip.quarantined and chip.status == 0:
                    chip.status = 1
                elif not chip.quarantined and chip.status == 1:
                    chip.status = 0
        return self.buffer_manager.capacity_snapshot()

    def fifo_pool_capacity_snapshot(self) -> BufferCapacitySnapshot:
        """Compute 7-day FIFO capacity snapshot across `AVAILABLE` tickets (+ linked `QRNPoolBufferManager`)."""
        avail_tickets = sum(1 for t in self.tickets.values() if t.status == TicketStatus.AVAILABLE)
        ticket_entries = avail_tickets * ENTRIES_PER_DRAW
        buf_entries = self.buffer_manager.get_unconsumed_entries() if self.buffer_manager is not None else 0
        return compute_buffer_capacity_metrics(
            ticket_entries + buf_entries,
            daily_draw5_target=self.daily_draw5_target,
            entries_per_draw=ENTRIES_PER_DRAW,
        )

    # ------------------------------------------------------------------
    # 1. `committicket` (`PENDING_VERIFY`) & `ackticket` (`-> AVAILABLE`)
    # ------------------------------------------------------------------

    def _normalize_stick_sig_to_r1(
        self,
        stick_pub_64b: bytes,
        qc51_frame_32b: bytes,
        raw_sig: Union[bytes, bytearray, str],
    ) -> str:
        frame_digest = hashlib.sha256(bytes(qc51_frame_32b)).digest()
        if isinstance(raw_sig, str):
            sig_str = raw_sig.strip()
            if sig_str.startswith("SIG_R1_"):
                return sig_str
            sig_bytes = bytes.fromhex(sig_str)
        else:
            sig_bytes = bytes(raw_sig)
        low_s_64 = canonicalize_p256_sig_low_s(sig_bytes)
        return raw64_sig_to_compact_eos_r1(low_s_64, stick_pub_64b, frame_digest)

    def _draw_from_attached_qc51_provider(self, chip: ChipGeneratorNode) -> Optional[Tuple[bytes, str]]:
        provider = chip.qc51_provider or chip.qc51 or chip.stick_signer
        if provider is None:
            return None
        stick_pub_64b = chip.stick_pubkey_64b or chip.device_pubkey_64b
        if hasattr(provider, "read_signed_32b") and callable(provider.read_signed_32b):
            frame_32b, raw_sig = provider.read_signed_32b()
            return bytes(frame_32b), self._normalize_stick_sig_to_r1(stick_pub_64b, bytes(frame_32b), raw_sig)
        if callable(provider):
            import inspect

            try:
                sig_spec = inspect.signature(provider)
                positional_params = [
                    p
                    for p in sig_spec.parameters.values()
                    if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
                    and p.default is inspect.Parameter.empty
                ]
            except (TypeError, ValueError):
                positional_params = []

            if len(positional_params) == 0:
                frame_32b, raw_sig = provider()
                return bytes(frame_32b), self._normalize_stick_sig_to_r1(stick_pub_64b, bytes(frame_32b), raw_sig)
            if chip.enclave is None:
                raise TicketCoordinatorError("Chip has no hardware enclave attached (zero PRNG fallback)")
            qframe = chip.enclave.qrng(32)
            frame_32b = bytes(qframe["raw_bytes"])
            raw_sig = provider(frame_32b)
            return frame_32b, self._normalize_stick_sig_to_r1(stick_pub_64b, frame_32b, raw_sig)
        raise TicketCoordinatorError("Unsupported stick_signer / qc51 provider attached to ChipGeneratorNode")

    def committkt2(self, chip_id: int, qc51_frame_32b: bytes, qc51_stick_sig_r1: str) -> TicketRecord:
        """Commit an enclave-bound PVSS quantum ticket with live 0x51 QCicada stick co-signature (`qrandom.para::committkt2`)."""
        self.sync_with_buffer_manager()
        chip = self.chips.get(int(chip_id))
        if chip is None:
            raise TicketCoordinatorError(f"Unknown chip_id: {chip_id}")
        if chip.status != 0 or chip.quarantined or not chip.hardware_connected or chip.pending_slash_debt_spx > 0:
            raise TicketCoordinatorError(f"Chip {chip_id} is not eligible to commit tickets")
        if chip.open_unassigned_tickets >= MAX_OPEN_CHIP_TICKETS:
            raise TicketCoordinatorError("Chip reached MAX_OPEN_CHIP_TICKETS (64) anti-DoS cap")
        if chip.bond_spx - chip.locked_bond_spx < PER_TICKET_CHIP_BOND_SPX:
            raise TicketCoordinatorError("Insufficient unencumbered chip bond for committkt2")
        if chip.enclave is None:
            raise TicketCoordinatorError("Chip has no hardware enclave attached (zero PRNG fallback)")

        if not isinstance(qc51_frame_32b, (bytes, bytearray)) or len(qc51_frame_32b) != 32:
            raise TicketVerificationError("qc51_frame_32b must be exact 32 bytes")
        raw_entropy = bytes(qc51_frame_32b)
        if len(set(raw_entropy)) < 8:
            raise TicketVerificationError("degenerate qc51_frame_32b rejected (require >= 8 distinct bytes)")

        frame_digest = hashlib.sha256(raw_entropy).digest()
        if frame_digest in self._used_qc51_digests:
            raise TicketVerificationError("replayed qc51_frame_32b rejected")

        stick_pub_64b = chip.stick_pubkey_64b or chip.device_pubkey_64b
        stick_sig_clean = str(qc51_stick_sig_r1 or "").strip()
        if not stick_sig_clean.startswith("SIG_R1_"):
            raise TicketVerificationError("qc51_stick_sig_r1 must be canonical SIG_R1_ signature")
        try:
            stick_sig65 = decode_sig_r1_to_compact65(stick_sig_clean)
            recovered_stick = recover_p256_pubkey_from_compact_sig(frame_digest, stick_sig65)
        except Exception as exc:
            raise TicketVerificationError(f"Invalid qc51_stick_sig_r1 encoding/recovery: {exc}") from exc
        if not hmac.compare_digest(recovered_stick, stick_pub_64b) or not verify_p256_signature(
            stick_pub_64b, frame_digest, stick_sig_clean, prehashed=True, enforce_low_s=True
        ):
            raise TicketVerificationError("qc51_stick_sig_r1 verification failed against physical QCicada stick key")

        active_guardians = [
            g
            for g in sorted(self.guardians.values(), key=lambda x: x.guardian_id)
            if g.status == 0
            and g.pending_slash_debt_spx == 0
            and (g.bond_spx - g.locked_bond_spx) >= PER_TICKET_GUARDIAN_BOND_SPX
        ]
        if len(active_guardians) < self.n_comm:
            raise TicketCoordinatorError(
                f"Insufficient active committee guardians: got {len(active_guardians)}, need {self.n_comm}"
            )
        committee = active_guardians[: self.n_comm]
        guardian_ids = [g.guardian_id for g in committee]

        chip.last_seq_num += 1
        seq_num = chip.last_seq_num
        ticket_id = self._next_ticket_id
        self._next_ticket_id += 1

        a0_int = hash_to_scalar(
            b"SP8DE_TICKET_SEED_A0_V2",
            raw_entropy + struct.pack("<QQ", chip.chip_id, seq_num),
            non_zero=True,
        )
        a0_le = scalar_to_bytes(a0_int)

        split = split_secret_feldman(
            a0_le,
            threshold_t=self.threshold_t,
            n_comm=self.n_comm,
            committee_indices=guardian_ids,
            deterministic_seed=hashlib.sha256(b"VSS:" + raw_entropy).digest(),
        )
        decode_point(split.vss_commitments[0], reject_identity=True)
        decode_point(split.vss_commitments[self.threshold_t - 1], reject_identity=True)

        eph_r = hash_to_scalar(b"SP8DE_TICKET_EPH_R_V2", raw_entropy, non_zero=True)
        eph_pk = scalar_mul_base(eph_r).to_bytes()

        enc_shares: List[bytes] = []
        for g_node, parsed_sh in zip(committee, split.parsed_shares):
            enc_68 = encrypt_guardian_share_68b(
                guardian_id=g_node.guardian_id,
                share_scalar_le=parsed_sh.scalar_le,
                ephemeral_scalar=eph_r,
                ephemeral_pubkey_32b=eph_pk,
                guardian_ristretto_pk_32b=g_node.ristretto_pk_32b,
                context_id=ticket_id,
            )
            enc_shares.append(enc_68)

        backup_key = derive_aead_key_hkdf(
            raw_entropy,
            salt=struct.pack("<QQ", chip.chip_id, ticket_id),
            context_info=b"TICKET_SELF_BACKUP",
        )
        backup_nonce = struct.pack("<QI", ticket_id, chip.chip_id & 0xFFFFFFFF)
        enc_payload = aead_encrypt_v2(
            key_32b=backup_key,
            nonce_12b=backup_nonce,
            plaintext=a0_le,
            aad=struct.pack("<QQ", chip.chip_id, seq_num),
        )

        commit_hash = compute_ticket_commit_hash(chip.chip_id, seq_num, split.vss_commitments[0])
        hw_preimage = pack_ticket_hw_sign_preimage(
            chip.chip_id,
            seq_num,
            frame_digest,
            commit_hash,
            chain_id_32b=self.chain_id_32b,
            contract_account=self.contract_account,
            generator_account=chip.owner_account,
        )
        try:
            sig_res = chip.enclave.sign(hw_preimage, contract=self.contract_account, action="committkt2")
        except SessionPolicyViolationError:
            sig_res = chip.enclave.sign(hw_preimage, contract="paradice.app", action="committicket")
        hw_sig_r1 = str(sig_res["sig_r1"])

        if not verify_p256_signature(
            chip.device_pubkey_64b, hw_preimage, hw_sig_r1, prehashed=False, enforce_low_s=True
        ):
            raise TicketVerificationError("Hardware signature verification failed on committkt2")

        self._used_qc51_digests.add(frame_digest)
        chip.locked_bond_spx += PER_TICKET_CHIP_BOND_SPX
        chip.open_unassigned_tickets += 1
        chip.tickets_committed += 1
        for g_node in committee:
            g_node.locked_bond_spx += PER_TICKET_GUARDIAN_BOND_SPX

        rec = TicketRecord(
            ticket_id=ticket_id,
            generator_account=chip.owner_account,
            chip_id=chip.chip_id,
            chip_serial=chip.device_serial,
            seq_num=seq_num,
            commit_hash=commit_hash,
            vss_commitments=split.vss_commitments,
            ephemeral_ristretto_pk=eph_pk,
            encrypted_shamir_shares=tuple(enc_shares),
            encrypted_ticket_payload=enc_payload,
            frame_digest=frame_digest,
            hw_sig_r1=hw_sig_r1,
            guarded_tv_guardian_ids=tuple(guardian_ids),
            committed_at=self._now_sec,
            locked_chip_bond_spx=PER_TICKET_CHIP_BOND_SPX,
            status=TicketStatus.PENDING_VERIFY,
            qc51_frame_32b=raw_entropy,
            qc51_stick_sig_r1=stick_sig_clean,
            commit_action_name="committkt2",
        )
        self.tickets[ticket_id] = rec
        self._generator_local_seeds[(chip.chip_id, ticket_id)] = a0_le
        return rec

    def committicket(self, chip_id: int) -> TicketRecord:
        """Commit a hardware-signed PVSS quantum ticket (`status = PENDING_VERIFY`, auto-routing to `committkt2` when a stick/qc51 provider is attached)."""
        self.sync_with_buffer_manager()
        chip = self.chips.get(int(chip_id))
        if chip is None:
            raise TicketCoordinatorError(f"Unknown chip_id: {chip_id}")
        qc51_pair = self._draw_from_attached_qc51_provider(chip)
        if qc51_pair is not None:
            return self.committkt2(int(chip_id), qc51_pair[0], qc51_pair[1])
        if chip.status != 0 or chip.quarantined or not chip.hardware_connected or chip.pending_slash_debt_spx > 0:
            raise TicketCoordinatorError(f"Chip {chip_id} is not eligible to commit tickets")
        if chip.open_unassigned_tickets >= MAX_OPEN_CHIP_TICKETS:
            raise TicketCoordinatorError("Chip reached MAX_OPEN_CHIP_TICKETS (64) anti-DoS cap")
        if chip.bond_spx - chip.locked_bond_spx < PER_TICKET_CHIP_BOND_SPX:
            raise TicketCoordinatorError("Insufficient unencumbered chip bond for committicket")
        if chip.enclave is None:
            raise TicketCoordinatorError("Chip has no hardware enclave attached (zero PRNG fallback)")

        active_guardians = [
            g
            for g in sorted(self.guardians.values(), key=lambda x: x.guardian_id)
            if g.status == 0
            and g.pending_slash_debt_spx == 0
            and (g.bond_spx - g.locked_bond_spx) >= PER_TICKET_GUARDIAN_BOND_SPX
        ]
        if len(active_guardians) < self.n_comm:
            raise TicketCoordinatorError(
                f"Insufficient active committee guardians: got {len(active_guardians)}, need {self.n_comm}"
            )
        committee = active_guardians[: self.n_comm]
        guardian_ids = [g.guardian_id for g in committee]

        # Draw hardware quantum frame strictly from sealed enclave (`prng_fallback_used == False`)
        qframe = chip.enclave.qrng(32)
        raw_entropy = qframe["raw_bytes"]
        frame_digest = qframe["frame_digest"]

        chip.last_seq_num += 1
        seq_num = chip.last_seq_num
        ticket_id = self._next_ticket_id
        self._next_ticket_id += 1

        # Derive canonical non-zero Ristretto255 secret scalar `a_0` (`1 <= a_0 < L_ristretto`)
        a0_int = hash_to_scalar(
            b"SP8DE_TICKET_SEED_A0_V2",
            raw_entropy + struct.pack("<QQ", chip.chip_id, seq_num),
            non_zero=True,
        )
        a0_le = scalar_to_bytes(a0_int)

        split = split_secret_feldman(
            a0_le,
            threshold_t=self.threshold_t,
            n_comm=self.n_comm,
            committee_indices=guardian_ids,
            deterministic_seed=hashlib.sha256(b"VSS:" + raw_entropy).digest(),
        )

        # Ephemeral Ristretto255 keypair `(r, R = r*G)` for 68B guardian ECDH+AEAD shares
        eph_r = hash_to_scalar(b"SP8DE_TICKET_EPH_R_V2", raw_entropy, non_zero=True)
        eph_pk = scalar_mul_base(eph_r).to_bytes()

        enc_shares: List[bytes] = []
        for g_node, parsed_sh in zip(committee, split.parsed_shares):
            enc_68 = encrypt_guardian_share_68b(
                guardian_id=g_node.guardian_id,
                share_scalar_le=parsed_sh.scalar_le,
                ephemeral_scalar=eph_r,
                ephemeral_pubkey_32b=eph_pk,
                guardian_ristretto_pk_32b=g_node.ristretto_pk_32b,
                context_id=ticket_id,
            )
            enc_shares.append(enc_68)

        # Self-backup AEAD envelope for generator crash recovery
        backup_key = derive_aead_key_hkdf(
            raw_entropy,
            salt=struct.pack("<QQ", chip.chip_id, ticket_id),
            context_info=b"TICKET_SELF_BACKUP",
        )
        backup_nonce = struct.pack("<QI", ticket_id, chip.chip_id & 0xFFFFFFFF)
        enc_payload = aead_encrypt_v2(
            key_32b=backup_key,
            nonce_12b=backup_nonce,
            plaintext=a0_le,
            aad=struct.pack("<QQ", chip.chip_id, seq_num),
        )

        commit_hash = compute_ticket_commit_hash(chip.chip_id, seq_num, split.vss_commitments[0])
        hw_preimage = pack_ticket_hw_sign_preimage(
            chip.chip_id,
            seq_num,
            frame_digest,
            commit_hash,
            chain_id_32b=self.chain_id_32b,
            contract_account=self.contract_account,
            generator_account=chip.owner_account,
        )
        sig_res = chip.enclave.sign(hw_preimage, contract=self.contract_account, action="committicket")
        hw_sig_r1 = str(sig_res["sig_r1"])

        if not verify_p256_signature(
            chip.device_pubkey_64b, hw_preimage, hw_sig_r1, prehashed=False, enforce_low_s=True
        ):
            raise TicketVerificationError("Hardware signature verification failed on committicket")

        # Lock chip & guardian ticket bonds
        chip.locked_bond_spx += PER_TICKET_CHIP_BOND_SPX
        chip.open_unassigned_tickets += 1
        chip.tickets_committed += 1
        for g_node in committee:
            g_node.locked_bond_spx += PER_TICKET_GUARDIAN_BOND_SPX

        rec = TicketRecord(
            ticket_id=ticket_id,
            generator_account=chip.owner_account,
            chip_id=chip.chip_id,
            chip_serial=chip.device_serial,
            seq_num=seq_num,
            commit_hash=commit_hash,
            vss_commitments=split.vss_commitments,
            ephemeral_ristretto_pk=eph_pk,
            encrypted_shamir_shares=tuple(enc_shares),
            encrypted_ticket_payload=enc_payload,
            frame_digest=frame_digest,
            hw_sig_r1=hw_sig_r1,
            guarded_tv_guardian_ids=tuple(guardian_ids),
            committed_at=self._now_sec,
            locked_chip_bond_spx=PER_TICKET_CHIP_BOND_SPX,
            status=TicketStatus.PENDING_VERIFY,
        )
        self.tickets[ticket_id] = rec
        self._generator_local_seeds[(chip.chip_id, ticket_id)] = a0_le
        return rec

    def ackticket(self, guardian_id: int, ticket_id: int) -> TicketRecord:
        """Committee guardian verifies its 68B share against `vss_commitments` and attests `ackticket`."""
        rec = self.tickets.get(int(ticket_id))
        if rec is None:
            raise TicketCoordinatorError(f"Unknown ticket_id: {ticket_id}")
        if rec.status != TicketStatus.PENDING_VERIFY:
            raise TicketCoordinatorError(f"Ticket {ticket_id} is not in PENDING_VERIFY state")
        if self._now_sec > rec.committed_at + TICKET_PENDING_TTL_SEC:
            raise TicketCoordinatorError("Ticket PENDING_VERIFY ack window expired; call expireticket")

        g_node = self.guardians.get(int(guardian_id))
        if g_node is None or g_node.status != 0:
            raise TicketCoordinatorError(f"Guardian {guardian_id} is not active")
        if guardian_id not in rec.guarded_tv_guardian_ids:
            raise TicketCoordinatorError(f"Guardian {guardian_id} not in ticket's snapshotted committee")
        if g_node.owner_account in rec.acked_guardians:
            return rec  # Idempotent deduplication

        share_pos = rec.guarded_tv_guardian_ids.index(guardian_id)
        try:
            g_node.decrypt_and_verify_share(
                rec.encrypted_shamir_shares[share_pos],
                rec.ephemeral_ristretto_pk,
                rec.ticket_id,
                rec.vss_commitments,
            )
        except (ShamirVSSError, TicketVerificationError) as exc:
            # Malformed generator share -> slashfault(DISPUTE_RNG_FAULT_NONREVEAL)
            self._slash_chip_nonreveal(rec, slash_cap_spx=PER_TICKET_CHIP_BOND_SPX, challenger=g_node.owner_account)
            raise TicketVerificationError(f"Guardian {guardian_id} detected malformed Shamir share: {exc}") from exc

        rec.acked_guardians.append(g_node.owner_account)
        rec.ack_count = len(rec.acked_guardians)
        if rec.ack_count >= self.ticket_ack_quorum:
            rec.status = TicketStatus.AVAILABLE
            self._chip_fifo_available[rec.chip_id].append(rec.ticket_id)
        return rec

    def _release_guardian_ticket_bonds(self, rec: TicketRecord) -> None:
        if not rec.tv_ticket_bond_released:
            rec.tv_ticket_bond_released = True
            for gid in rec.guarded_tv_guardian_ids:
                g_node = self.guardians.get(gid)
                if g_node is not None:
                    g_node.locked_bond_spx = max(0, g_node.locked_bond_spx - PER_TICKET_GUARDIAN_BOND_SPX)

    def _release_chip_ticket_bond(self, rec: TicketRecord) -> None:
        if not rec.bond_released:
            rec.bond_released = True
            chip = self.chips[rec.chip_id]
            chip.locked_bond_spx = max(0, chip.locked_bond_spx - rec.locked_chip_bond_spx)
            rec.locked_chip_bond_spx = 0

    def expireticket(self, ticket_id: int) -> TicketRecord:
        """Permissionless crank releasing guardian & chip bonds on stale unassigned tickets."""
        rec = self.tickets[int(ticket_id)]
        chip = self.chips[rec.chip_id]
        expired_pending = (
            rec.status == TicketStatus.PENDING_VERIFY
            and self._now_sec > rec.committed_at + TICKET_PENDING_TTL_SEC
            and rec.ack_count < self.ticket_ack_quorum
        )
        expired_avail = rec.status == TicketStatus.AVAILABLE and (
            self._now_sec > rec.committed_at + TICKET_AVAILABLE_TTL_SEC
            or chip.status != 0
            or chip.quarantined
        )
        if not (expired_pending or expired_avail):
            raise TicketCoordinatorError(f"Ticket {ticket_id} is not eligible for expiration")

        rec.status = TicketStatus.EXPIRED
        chip.open_unassigned_tickets = max(0, chip.open_unassigned_tickets - 1)
        self._release_guardian_ticket_bonds(rec)
        self._release_chip_ticket_bond(rec)
        return rec

    # ------------------------------------------------------------------
    # 2. Multi-Chip Diverse FIFO Assignment (`unique_chip_serials >= t`)
    # ------------------------------------------------------------------

    def assign_tickets(
        self,
        *,
        count_m: Optional[int] = None,
        round_id: int = 0,
        hand_id: int = 0,
        max_payout_spx: int = PER_TICKET_CHIP_BOND_SPX,
        reveal_ttl_sec: int = 2,
    ) -> List[TicketRecord]:
        """Assign `m >= t` `AVAILABLE` FIFO tickets from `>= m` distinct healthy non-quarantined chips."""
        self.sync_with_buffer_manager()
        m = int(count_m) if count_m is not None else self.threshold_t
        if m < self.threshold_t:
            raise TicketCoordinatorError(f"Requested ticket count m={m} < threshold_t={self.threshold_t}")
        if (round_id == 0) == (hand_id == 0):
            raise TicketCoordinatorError("Specify exactly one of round_id > 0 or hand_id > 0")

        selected: List[TicketRecord] = []
        used_serials: Set[int] = set()

        for cid in sorted(self.chips):
            if len(selected) >= m:
                break
            chip = self.chips[cid]
            if (
                chip.status != 0
                or chip.quarantined
                or not chip.hardware_connected
                or chip.pending_slash_debt_spx > 0
                or chip.device_serial in used_serials
            ):
                continue

            fifo = self._chip_fifo_available[cid]
            while fifo:
                cand_tid = fifo[0]
                cand = self.tickets[cand_tid]
                if cand.status != TicketStatus.AVAILABLE:
                    fifo.popleft()
                    continue
                needed_bond = int(max_payout_spx) if round_id > 0 else PER_TICKET_CHIP_BOND_SPX
                avail_after_replace = chip.bond_spx - (chip.locked_bond_spx - cand.locked_chip_bond_spx)
                if avail_after_replace < needed_bond:
                    break
                fifo.popleft()
                selected.append(cand)
                used_serials.add(chip.device_serial)
                break

        if len(selected) < m or len(used_serials) < self.threshold_t:
            self.starvation_events_total += 1
            # Fail-closed pause: software PRNG fallback is strictly forbidden (`prng_fallback_used == False`)!
            raise ThresholdPoolStarvationError(
                f"Fail-closed: only {len(used_serials)} distinct healthy chips available (require >= {self.threshold_t}); "
                f"prng_fallback_used={self.prng_fallback_used}"
            )

        for rec in selected:
            chip = self.chips[rec.chip_id]
            chip.open_unassigned_tickets = max(0, chip.open_unassigned_tickets - 1)
            if round_id > 0:
                chip.locked_bond_spx = chip.locked_bond_spx - rec.locked_chip_bond_spx + int(max_payout_spx)
                rec.locked_chip_bond_spx = int(max_payout_spx)
                rec.assigned_round_id = int(round_id)
            else:
                rec.assigned_hand_id = int(hand_id)
            rec.reveal_deadline = self._now_sec + max(1, int(reveal_ttl_sec))
            rec.status = TicketStatus.COMMITTED

        return selected

    # ------------------------------------------------------------------
    # 3. `revealticket` & `recovticket` (`t`-of-`n_comm` Non-Abortable Recovery)
    # ------------------------------------------------------------------

    def revealticket(
        self,
        ticket_id: int,
        ticket_seed_a0: Optional[bytes] = None,
    ) -> TicketRecord:
        """Reveal canonical `32B` `ticket_seed_a0` (`< L_ristretto`) and derive `revealed_qvalues`."""
        rec = self.tickets[int(ticket_id)]
        if rec.status != TicketStatus.COMMITTED:
            raise TicketCoordinatorError(f"Ticket {ticket_id} is not COMMITTED")

        a0_le = (
            bytes(ticket_seed_a0)
            if ticket_seed_a0 is not None
            else self._generator_local_seeds.get((rec.chip_id, rec.ticket_id), b"")
        )
        if len(a0_le) != 32 or not is_canonical_scalar(a0_le):
            raise TicketVerificationError("Non-canonical ticket_seed_a0 (must be 32B < L_ristretto)")
        a0_int = scalar_from_bytes(a0_le, allow_zero=False)

        c0_expected = decode_point(rec.vss_commitments[0], reject_identity=True)
        if scalar_mul_base(a0_int) != c0_expected:
            raise TicketVerificationError("ticket_seed_a0 * G_ristretto != vss_commitments[0]")

        recomputed_commit = compute_ticket_commit_hash(rec.chip_id, rec.seq_num, rec.vss_commitments[0])
        if not hmac.compare_digest(recomputed_commit, rec.commit_hash):
            raise TicketVerificationError("Ticket commit_hash mismatch")

        rec.revealed_qvalues = derive_ticket_qvalues_sha256_ctr(rec.chip_id, rec.seq_num, a0_le)
        rec.status = TicketStatus.REVEALED
        self.chips[rec.chip_id].tickets_revealed += 1

        self._release_guardian_ticket_bonds(rec)
        if rec.assigned_hand_id > 0:
            self._release_chip_ticket_bond(rec)
        return rec

    def _slash_chip_nonreveal(
        self,
        rec: TicketRecord,
        *,
        slash_cap_spx: int,
        challenger: str,
    ) -> Dict[str, Any]:
        """Release ticket hold first, then execute `50/30/20` non-encumbering slash against chip."""
        self._release_guardian_ticket_bonds(rec)
        self._release_chip_ticket_bond(rec)

        chip = self.chips[rec.chip_id]
        chip.tickets_missed += 1
        avail_bond = max(0, chip.bond_spx - chip.locked_bond_spx)
        slashed_now = min(avail_bond, int(slash_cap_spx))
        debt = max(0, int(slash_cap_spx) - slashed_now)
        chip.bond_spx -= slashed_now
        chip.pending_slash_debt_spx += debt
        chip.status = 3 if chip.locked_bond_spx == 0 else 1

        jackpot_50 = (slashed_now * 5000) // 10000
        burn_30 = (slashed_now * 3000) // 10000
        bounty_20 = slashed_now - jackpot_50 - burn_30

        self.jackpot_pool_spx += jackpot_50
        self.burned_spx_total += burn_30
        self.challenger_bounties_spx += bounty_20

        dispute = {
            "dispute_id": self._next_dispute_id,
            "dispute_type": 4,  # DISPUTE_RNG_FAULT_NONREVEAL
            "offender_kind": 1,  # CHIP_GENERATOR
            "offender_device_id": chip.chip_id,
            "offender_account": chip.owner_account,
            "challenger": challenger,
            "ticket_id": rec.ticket_id,
            "slashed_total_spx": slashed_now,
            "jackpot_paid_spx": jackpot_50,
            "burned_spx": burn_30,
            "bounty_paid_spx": bounty_20,
            "unpaid_debt_spx": debt,
        }
        self._next_dispute_id += 1
        self.disputes.append(dispute)
        return dispute

    def recovticket(
        self,
        ticket_id: int,
        *,
        participating_guardian_ids: Optional[Sequence[int]] = None,
        explicit_shares: Optional[Sequence[Tuple[int, bytes]]] = None,
        submitter: str = "val.auditor1",
    ) -> TicketRecord:
        """Non-interactive `t`-of-`n_comm` Shamir recovery when a generator withholds past `reveal_deadline`."""
        rec = self.tickets[int(ticket_id)]
        if rec.status != TicketStatus.COMMITTED or rec.bond_released:
            raise TicketCoordinatorError(f"Ticket {ticket_id} is not eligible for recovticket")
        if rec.assigned_round_id == 0 and rec.assigned_hand_id == 0:
            raise TicketCoordinatorError("Unassigned ticket cannot be recovered via recovticket")
        if self._now_sec <= rec.reveal_deadline:
            raise TicketCoordinatorError("Cannot invoke recovticket before reveal_deadline")

        if explicit_shares is not None:
            shares_in: List[Tuple[int, bytes]] = [(int(gid), bytes(s_le)) for gid, s_le in explicit_shares]
        else:
            gids = (
                list(participating_guardian_ids)
                if participating_guardian_ids is not None
                else list(rec.guarded_tv_guardian_ids[: self.threshold_t])
            )
            shares_in = []
            for gid in gids:
                pos = rec.guarded_tv_guardian_ids.index(int(gid))
                g_node = self.guardians[int(gid)]
                s_le = g_node.decrypt_and_verify_share(
                    rec.encrypted_shamir_shares[pos],
                    rec.ephemeral_ristretto_pk,
                    rec.ticket_id,
                    rec.vss_commitments,
                )
                shares_in.append((int(gid), s_le))

        try:
            a0_le = reconstruct_secret_lagrange(
                shares_in,
                threshold_t=self.threshold_t,
                vss_commitments=rec.vss_commitments,
            )
            a0_int = scalar_from_bytes(a0_le, allow_zero=False)
        except (ShamirVSSError, RistrettoError) as exc:
            raise TicketVerificationError(f"Threshold Shamir recovery failed: {exc}") from exc

        if scalar_mul_base(a0_int) != decode_point(rec.vss_commitments[0], reject_identity=True):
            raise TicketVerificationError("Recovered a_0 does not match vss_commitments[0]")
        if not hmac.compare_digest(
            compute_ticket_commit_hash(rec.chip_id, rec.seq_num, rec.vss_commitments[0]),
            rec.commit_hash,
        ):
            raise TicketVerificationError("Recovered ticket failed commit_hash check")

        slash_target = rec.locked_chip_bond_spx
        rec.revealed_qvalues = derive_ticket_qvalues_sha256_ctr(rec.chip_id, rec.seq_num, a0_le)
        rec.status = TicketStatus.SLASHED_NONREVEAL
        self._slash_chip_nonreveal(rec, slash_cap_spx=slash_target, challenger=submitter)
        return rec

    def resolve_dice_round_bonds(self, round_tickets: Sequence[TicketRecord]) -> None:
        """Release remaining `!bond_released` chip & guardian holds upon `resolvedice`."""
        for rec in round_tickets:
            self._release_guardian_ticket_bonds(rec)
            self._release_chip_ticket_bond(rec)

    # ------------------------------------------------------------------
    # 4. `La Fortuna` + `SHA256-CTR` `s_0` Seed Combiner
    # ------------------------------------------------------------------

    def combine_threshold_seed_s0(
        self,
        resolved_tickets: Sequence[TicketRecord],
        *,
        b_number: int,
        b_prefix: int,
        a_payer: int,
        t_current_usec: int,
        round_or_hand_id: int,
        extra_preimages: Sequence[bytes] = (),
    ) -> Tuple[ThresholdSeedBundle, SHA256CTRStream]:
        """Combine `>= t` resolved/recovered multi-chip tickets into `La Fortuna` `N_win` and `SHA256-CTR` `s_0`."""
        if len(resolved_tickets) < self.threshold_t:
            raise TicketCoordinatorError(
                f"Need >= {self.threshold_t} resolved tickets, got {len(resolved_tickets)}"
            )

        serials: List[int] = []
        r_lanes = [0, 0, 0, 0, 0]
        for rec in resolved_tickets:
            if rec.status not in (TicketStatus.REVEALED, TicketStatus.SLASHED_NONREVEAL):
                raise TicketCoordinatorError(f"Ticket {rec.ticket_id} is neither REVEALED nor SLASHED_NONREVEAL")
            if len(rec.revealed_qvalues) < 5:
                raise TicketCoordinatorError(f"Ticket {rec.ticket_id} missing 5 uint16 qvalues")
            serials.append(rec.chip_serial)
            for k in range(5):
                # Group XOR over uint16 preserves exact uniformity if >= 1 chip is honest & independent
                r_lanes[k] = (r_lanes[k] ^ int(rec.revealed_qvalues[k])) & 0xFFFF

        unique_serials = tuple(sorted(set(serials)))
        if len(unique_serials) < self.threshold_t:
            raise TicketCoordinatorError(
                f"Chip diversity violation: unique_chip_serials={len(unique_serials)} < threshold_t={self.threshold_t}"
            )

        r_tuple = (r_lanes[0], r_lanes[1], r_lanes[2], r_lanes[3], r_lanes[4])
        n_win = compute_la_fortuna(b_number, b_prefix, a_payer, t_current_usec, r_tuple)

        # Canonical base seed s_0 (`SP8DE_DECK_V1 || N_win || ticket_commits || extra_preimages`)
        s0_hasher = hashlib.sha256()
        s0_hasher.update(b"SP8DE_DECK_V1")
        s0_hasher.update(n_win)
        s0_hasher.update(struct.pack("<Q", int(round_or_hand_id)))
        for rec in sorted(resolved_tickets, key=lambda x: x.ticket_id):
            s0_hasher.update(rec.commit_hash)
            for qv in rec.revealed_qvalues[:5]:
                s0_hasher.update(struct.pack("<H", int(qv) & 0xFFFF))
        for pre in extra_preimages:
            s0_hasher.update(bytes(pre))
        seed_s0 = s0_hasher.digest()

        bundle = ThresholdSeedBundle(
            round_or_hand_id=int(round_or_hand_id),
            ticket_ids=tuple(r.ticket_id for r in resolved_tickets),
            unique_chip_serials=unique_serials,
            combined_r_last=r_tuple,
            la_fortuna_n_win_hex=n_win.hex(),
            seed_s0_hex=seed_s0.hex(),
            prng_fallback_used=self.prng_fallback_used,
        )
        return bundle, SHA256CTRStream(seed_s0)
