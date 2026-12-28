# SPDX-License-Identifier: Apache-2.0
"""Quantelope v1.0 Native C++20 Post-Quantum Cryptography FFI Bridge (`quantelope_pqc_bridge.py`).

Binds Python services (`NativeSignerBroadcaster`, `:7852` Enclave Co-Signer, `paradice_p0_daemon`,
and the 6 Anti-Slop Kill Gates) directly to the compiled C++20 `libquantelope_core` shared library
from `spring/libraries/sp8de_pqc`, guaranteeing 100% bit-for-bit wire & consensus parity with
`quanteloped` (`libfc` + `eosio_chain`) and `quantelope-util`.

Security Invariants:
  - Fail-closed: raises `RuntimeError` if `libquantelope_core` cannot be loaded (zero insecure mocks).
  - Zero-Key-Visibility (`HR-01`): `QuantelopeMldsa65Keypair` encapsulates its 4,032-byte secret key
    in `__slots__` and redacts `__repr__` / `__str__`; secret material is never logged or serialized
    to JSON.
  - Additive preservation: classical `K1` (0), `R1` (1, OpenSSL P-256 / QCicada OTP), and `WA` (2)
    remain completely untouched; `ML-DSA-65` is strictly Variant 3 (`0x03`).
"""

from __future__ import annotations

import ctypes
import dataclasses
import os
import pathlib
import secrets
import struct
import sys
from typing import List, Optional, Sequence, Tuple

MLDSA65_VARIANT_INDEX: int = 3
MLDSA65_WIRE_TAG: int = 0x4D  # 'M'
PUBKEY_COMMITMENT_BYTES: int = 33  # 0x4D || SHA256("SP8DE_PK_MLDSA65_V1" || pk_1952b)
MLDSA65_RAW_PK_BYTES: int = 1952
MLDSA65_RAW_SK_BYTES: int = 4032
MLDSA65_RAW_SIG_BYTES: int = 3309
SIGNATURE_WITNESS_BYTES: int = 5262  # 0x4D || pk_1952b || sig_3309b

PQ_QC_BLOCK_EXTENSION_ID: int = 0x5051  # 20561 (> 3 quorum_certificate_extension)
PROTO_FEAT_PQC_SIGS: int = 500001
PROTO_FEAT_PQC_DUAL_QC: int = 500002

_LIB_CACHE: Optional[ctypes.CDLL] = None
_DLL_DIR_HANDLES: List[object] = []


def _normalized_arch() -> str:
    import platform

    raw = platform.machine().strip().lower()
    if raw in ("arm64", "aarch64"):
        return "aarch64"
    if raw in ("amd64", "x86_64"):
        return "x86_64"
    return raw


def _candidate_library_paths() -> List[pathlib.Path]:
    candidates: List[pathlib.Path] = []
    env_override = os.environ.get("QUANTELOPE_CORE_LIB", "").strip()
    if env_override:
        candidates.append(pathlib.Path(env_override))
    cpp_lib_dir = os.environ.get("SP8DE_CPP_LIB_DIR", "").strip()
    if cpp_lib_dir:
        candidates.append(pathlib.Path(cpp_lib_dir) / "libquantelope_core.so")
        candidates.append(pathlib.Path(cpp_lib_dir) / "libquantelope_core.dll")

    here = pathlib.Path(__file__).resolve()
    packet_root = here.parents[1]
    # sp8de-spring-devnet/sp8de-stack/security/quantelope_pqc_bridge.py -> parents[2] == sp8de-spring-devnet
    devnet_root = here.parents[2]
    if sys.platform == "win32":
        candidates.extend(
            [
                devnet_root / "build" / "quantelope_pqc_native" / "libquantelope_core.dll",
                devnet_root / "build" / "quantelope_pqc_native" / "quantelope_core.dll",
            ]
        )
    elif sys.platform == "darwin":
        candidates.append(devnet_root / "build" / "quantelope_pqc_native" / "libquantelope_core.dylib")
    else:
        arch = _normalized_arch()
        if arch:
            candidates.append(packet_root / "lib" / f"libquantelope_core-{arch}.so")
        candidates.extend(
            [
                packet_root / "lib" / "libquantelope_core.so",
                devnet_root / "build" / "quantelope_pqc_native" / "libquantelope_core.so",
                pathlib.Path("/opt/sp8de/lib/libquantelope_core.so"),
                pathlib.Path("/usr/lib/libquantelope_core.so"),
                pathlib.Path("/opt/quantelope/lib/libquantelope_core.so"),
            ]
        )
    return candidates


def load_quantelope_core() -> ctypes.CDLL:
    """Load and bind the compiled C++20 `libquantelope_core` shared library fail-closed."""
    global _LIB_CACHE
    if _LIB_CACHE is not None:
        return _LIB_CACHE

    if sys.platform == "win32" and hasattr(os, "add_dll_directory"):
        here = pathlib.Path(__file__).resolve()
        mingw_bin = here.parents[3] / "tools" / "mingw64" / "bin"
        if mingw_bin.is_dir():
            _DLL_DIR_HANDLES.append(os.add_dll_directory(str(mingw_bin)))

    chosen: Optional[pathlib.Path] = None
    for cand in _candidate_library_paths():
        if cand.is_file():
            chosen = cand
            break

    if chosen is None:
        searched = ", ".join(str(p) for p in _candidate_library_paths())
        raise RuntimeError(
            f"Quantelope native C++20 PQC library not found (fail-closed; searched: {searched})"
        )

    if sys.platform == "win32" and hasattr(os, "add_dll_directory"):
        _DLL_DIR_HANDLES.append(os.add_dll_directory(str(chosen.parent)))

    lib = ctypes.CDLL(str(chosen))

    u8_p = ctypes.POINTER(ctypes.c_uint8)
    u64_p = ctypes.POINTER(ctypes.c_uint64)

    lib.quantelope_mldsa65_keypair_from_seed.argtypes = [u8_p, u8_p, u8_p, u8_p]
    lib.quantelope_mldsa65_keypair_from_seed.restype = ctypes.c_int32

    lib.quantelope_mldsa65_sign_tx.argtypes = [u8_p, u8_p, u8_p, u8_p]
    lib.quantelope_mldsa65_sign_tx.restype = ctypes.c_int32

    lib.quantelope_mldsa65_recover_tx.argtypes = [u8_p, u8_p, u8_p]
    lib.quantelope_mldsa65_recover_tx.restype = ctypes.c_int32

    lib.quantelope_mldsa65_sign_qc_vote.argtypes = [u8_p, u8_p, ctypes.c_uint8, u8_p]
    lib.quantelope_mldsa65_sign_qc_vote.restype = ctypes.c_int32

    lib.quantelope_mldsa65_verify_qc_vote.argtypes = [u8_p, u8_p, ctypes.c_uint8, u8_p]
    lib.quantelope_mldsa65_verify_qc_vote.restype = ctypes.c_int32

    lib.quantelope_mldsa65_prove_pop.argtypes = [ctypes.c_uint64, u8_p, u8_p, u8_p]
    lib.quantelope_mldsa65_prove_pop.restype = ctypes.c_int32

    lib.quantelope_mldsa65_verify_pop.argtypes = [ctypes.c_uint64, u8_p, u8_p]
    lib.quantelope_mldsa65_verify_pop.restype = ctypes.c_int32

    lib.quantelope_compute_pubkey_commitment.argtypes = [u8_p, u8_p]
    lib.quantelope_compute_pubkey_commitment.restype = ctypes.c_int32

    lib.quantelope_format_pub_mldsa65.argtypes = [u8_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.quantelope_format_pub_mldsa65.restype = ctypes.c_int32

    lib.quantelope_parse_pub_mldsa65.argtypes = [ctypes.c_char_p, u8_p]
    lib.quantelope_parse_pub_mldsa65.restype = ctypes.c_int32

    lib.quantelope_format_sig_mldsa65.argtypes = [u8_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.quantelope_format_sig_mldsa65.restype = ctypes.c_int32

    lib.quantelope_parse_sig_mldsa65.argtypes = [ctypes.c_char_p, u8_p]
    lib.quantelope_parse_sig_mldsa65.restype = ctypes.c_int32

    lib.quantelope_batch_recover_tx_parallel.argtypes = [
        u8_p,
        u8_p,
        ctypes.c_size_t,
        u8_p,
        u8_p,
        ctypes.c_uint32,
    ]
    lib.quantelope_batch_recover_tx_parallel.restype = ctypes.c_int32

    lib.quantelope_verify_pq_qc_packed.argtypes = [
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_size_t,
        u64_p,
        u8_p,
        u8_p,
        ctypes.c_size_t,
        u8_p,
        ctypes.c_uint32,
        ctypes.c_uint8,
        ctypes.c_uint32,
    ]
    lib.quantelope_verify_pq_qc_packed.restype = ctypes.c_int32

    lib.quantelope_verify_pq_qc_v2.argtypes = [
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_size_t,
        u64_p,
        u8_p,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_size_t,
        u64_p,
        u8_p,
        u8_p,
        ctypes.c_size_t,
        u8_p,
        ctypes.c_uint32,
        ctypes.c_uint8,
        ctypes.c_uint32,
    ]
    lib.quantelope_verify_pq_qc_v2.restype = ctypes.c_int32

    _LIB_CACHE = lib
    return lib


def _as_u8_buf(data: bytes) -> ctypes.Array[ctypes.c_uint8]:
    arr_t = ctypes.c_uint8 * len(data)
    return arr_t.from_buffer_copy(data)


def compute_pubkey_commitment_33b(pk_1952b: bytes) -> bytes:
    raw_pk = bytes(pk_1952b)
    if len(raw_pk) != MLDSA65_RAW_PK_BYTES:
        raise ValueError(f"ML-DSA-65 raw public key must be {MLDSA65_RAW_PK_BYTES}B, got {len(raw_pk)}B")
    lib = load_quantelope_core()
    pk_buf = _as_u8_buf(raw_pk)
    out_com = (ctypes.c_uint8 * PUBKEY_COMMITMENT_BYTES)()
    rc = lib.quantelope_compute_pubkey_commitment(pk_buf, out_com)
    if rc != 0:
        raise RuntimeError(f"quantelope_compute_pubkey_commitment failed with rc={rc}")
    return bytes(out_com)


def format_pub_mldsa65(commit_33b: bytes) -> str:
    com = bytes(commit_33b)
    if len(com) != PUBKEY_COMMITMENT_BYTES or com[0] != MLDSA65_WIRE_TAG:
        raise ValueError("Invalid 33-byte ML-DSA-65 public key commitment")
    lib = load_quantelope_core()
    com_buf = _as_u8_buf(com)
    out = ctypes.create_string_buffer(128)
    n = lib.quantelope_format_pub_mldsa65(com_buf, out, len(out))
    if n <= 0:
        raise ValueError(f"Failed formatting PUB_MLDSA65_ key (rc={n})")
    return out.value.decode("ascii")


def parse_pub_mldsa65(pub_text: str) -> bytes:
    clean = str(pub_text or "").strip()
    if not clean.startswith("PUB_MLDSA65_"):
        raise ValueError("PUB_MLDSA65_ prefix required")
    lib = load_quantelope_core()
    out_com = (ctypes.c_uint8 * PUBKEY_COMMITMENT_BYTES)()
    rc = lib.quantelope_parse_pub_mldsa65(clean.encode("ascii"), out_com)
    if rc != 0:
        raise ValueError("Invalid PUB_MLDSA65_ Base58 payload or RIPEMD-160 checksum")
    return bytes(out_com)


def format_sig_mldsa65(witness_5262b: bytes) -> str:
    wit = bytes(witness_5262b)
    if len(wit) != SIGNATURE_WITNESS_BYTES or wit[0] != MLDSA65_WIRE_TAG:
        raise ValueError(f"ML-DSA-65 witness must be {SIGNATURE_WITNESS_BYTES}B starting with 0x4D")
    lib = load_quantelope_core()
    wit_buf = _as_u8_buf(wit)
    out = ctypes.create_string_buffer(8192)
    n = lib.quantelope_format_sig_mldsa65(wit_buf, out, len(out))
    if n <= 0:
        raise ValueError(f"Failed formatting SIG_MLDSA65_ signature (rc={n})")
    return out.value.decode("ascii")


def parse_sig_mldsa65(sig_text: str) -> bytes:
    clean = str(sig_text or "").strip()
    if not clean.startswith("SIG_MLDSA65_"):
        raise ValueError("SIG_MLDSA65_ prefix required")
    lib = load_quantelope_core()
    out_wit = (ctypes.c_uint8 * SIGNATURE_WITNESS_BYTES)()
    rc = lib.quantelope_parse_sig_mldsa65(clean.encode("ascii"), out_wit)
    if rc != 0:
        raise ValueError("Invalid SIG_MLDSA65_ Base58 payload or RIPEMD-160 checksum")
    return bytes(out_wit)


class QuantelopeMldsa65Keypair:
    """In-RAM Zero-Key-Visibility (`HR-01`) NIST FIPS 204 `ML-DSA-65` keypair handle."""

    __slots__ = ("_sk_4032b", "pubkey_1952b", "commitment_33b", "pub_mldsa65")

    def __init__(self, *, sk_4032b: bytes, pubkey_1952b: bytes, commitment_33b: bytes) -> None:
        if len(sk_4032b) != MLDSA65_RAW_SK_BYTES:
            raise ValueError("Invalid ML-DSA-65 sk length")
        if len(pubkey_1952b) != MLDSA65_RAW_PK_BYTES:
            raise ValueError("Invalid ML-DSA-65 pk length")
        if len(commitment_33b) != PUBKEY_COMMITMENT_BYTES or commitment_33b[0] != MLDSA65_WIRE_TAG:
            raise ValueError("Invalid ML-DSA-65 33B commitment")
        self._sk_4032b = bytes(sk_4032b)
        self.pubkey_1952b = bytes(pubkey_1952b)
        self.commitment_33b = bytes(commitment_33b)
        self.pub_mldsa65 = format_pub_mldsa65(self.commitment_33b)

    def __repr__(self) -> str:
        return f"<QuantelopeMldsa65Keypair pub={self.pub_mldsa65} sk=[REDACTED_HR01]>"

    __str__ = __repr__

    def sign_transaction_digest(self, tx_digest_32b: bytes) -> Tuple[bytes, str]:
        """Sign a 32-byte Antelope transaction digest under `ctx = 'sp8de.tx:v1'`."""
        dig = bytes(tx_digest_32b)
        if len(dig) != 32:
            raise ValueError("tx_digest_32b must be 32 bytes")
        lib = load_quantelope_core()
        sk_buf = _as_u8_buf(self._sk_4032b)
        pk_buf = _as_u8_buf(self.pubkey_1952b)
        dig_buf = _as_u8_buf(dig)
        out_wit = (ctypes.c_uint8 * SIGNATURE_WITNESS_BYTES)()
        rc = lib.quantelope_mldsa65_sign_tx(sk_buf, pk_buf, dig_buf, out_wit)
        if rc != 0:
            raise RuntimeError(f"quantelope_mldsa65_sign_tx failed with rc={rc}")
        wit_bytes = bytes(out_wit)
        return wit_bytes, format_sig_mldsa65(wit_bytes)

    def sign_qc_vote(self, savanna_qc_digest_32b: bytes, *, is_strong: bool = True) -> bytes:
        """Sign a 32-byte Savanna QC digest under `ctx = 'sp8de.qc:v1'` (`3,309 B` raw sig)."""
        dig = bytes(savanna_qc_digest_32b)
        if len(dig) != 32:
            raise ValueError("savanna_qc_digest_32b must be 32 bytes")
        lib = load_quantelope_core()
        sk_buf = _as_u8_buf(self._sk_4032b)
        dig_buf = _as_u8_buf(dig)
        out_sig = (ctypes.c_uint8 * MLDSA65_RAW_SIG_BYTES)()
        rc = lib.quantelope_mldsa65_sign_qc_vote(
            sk_buf, dig_buf, ctypes.c_uint8(1 if is_strong else 0), out_sig
        )
        if rc != 0:
            raise RuntimeError(f"quantelope_mldsa65_sign_qc_vote failed with rc={rc}")
        return bytes(out_sig)

    def prove_finalizer_pop(self, finalizer_name_u64: int) -> bytes:
        """Sign deterministic ML-DSA-65 PoP under `ctx = 'sp8de.qc.pop:v1'` (`3,309 B`)."""
        lib = load_quantelope_core()
        pk_buf = _as_u8_buf(self.pubkey_1952b)
        sk_buf = _as_u8_buf(self._sk_4032b)
        out_sig = (ctypes.c_uint8 * MLDSA65_RAW_SIG_BYTES)()
        rc = lib.quantelope_mldsa65_prove_pop(ctypes.c_uint64(int(finalizer_name_u64)), pk_buf, sk_buf, out_sig)
        if rc != 0:
            raise RuntimeError(f"quantelope_mldsa65_prove_pop failed with rc={rc}")
        return bytes(out_sig)


def generate_mldsa65_keypair(seed_32b: Optional[bytes] = None) -> QuantelopeMldsa65Keypair:
    """Deterministically or randomly generate a FIPS 204 `ML-DSA-65` keypair via `libquantelope_core`."""
    xi = bytes(seed_32b) if seed_32b is not None else secrets.token_bytes(32)
    if len(xi) != 32:
        raise ValueError("ML-DSA-65 seed must be exactly 32 bytes")
    lib = load_quantelope_core()
    xi_buf = _as_u8_buf(xi)
    out_pk = (ctypes.c_uint8 * MLDSA65_RAW_PK_BYTES)()
    out_sk = (ctypes.c_uint8 * MLDSA65_RAW_SK_BYTES)()
    out_com = (ctypes.c_uint8 * PUBKEY_COMMITMENT_BYTES)()
    rc = lib.quantelope_mldsa65_keypair_from_seed(xi_buf, out_pk, out_sk, out_com)
    if rc != 0:
        raise RuntimeError(f"quantelope_mldsa65_keypair_from_seed failed with rc={rc}")
    return QuantelopeMldsa65Keypair(
        sk_4032b=bytes(out_sk),
        pubkey_1952b=bytes(out_pk),
        commitment_33b=bytes(out_com),
    )


def verify_finalizer_pop(finalizer_name_u64: int, pk_1952b: bytes, pop_sig_3309b: bytes) -> bool:
    """Verify finalizer Proof-of-Possession signature against native C-ABI."""
    if len(pk_1952b) != MLDSA65_RAW_PK_BYTES or len(pop_sig_3309b) != MLDSA65_RAW_SIG_BYTES:
        return False
    lib = load_quantelope_core()
    rc = lib.quantelope_mldsa65_verify_pop(
        ctypes.c_uint64(int(finalizer_name_u64)),
        _as_u8_buf(bytes(pk_1952b)),
        _as_u8_buf(bytes(pop_sig_3309b)),
    )
    return rc == 0


def recover_tx_mldsa65(witness_or_sig: bytes | str, tx_digest_32b: bytes) -> bytes:
    """Fail-closed witness recovery returning the `33-byte` commitment (`0x4D || SHA256(...)`)."""
    wit = parse_sig_mldsa65(witness_or_sig) if isinstance(witness_or_sig, str) else bytes(witness_or_sig)
    dig = bytes(tx_digest_32b)
    if len(wit) != SIGNATURE_WITNESS_BYTES or len(dig) != 32:
        raise ValueError("Invalid witness (5262B) or digest (32B) length")
    lib = load_quantelope_core()
    wit_buf = _as_u8_buf(wit)
    dig_buf = _as_u8_buf(dig)
    out_com = (ctypes.c_uint8 * PUBKEY_COMMITMENT_BYTES)()
    rc = lib.quantelope_mldsa65_recover_tx(wit_buf, dig_buf, out_com)
    if rc != 0:
        raise ValueError("ML-DSA-65 transaction signature verification failed")
    return bytes(out_com)


def batch_recover_tx_mldsa65_parallel(
    witnesses: Sequence[bytes],
    digests: Sequence[bytes],
    *,
    worker_threads: int = 0,
) -> Tuple[List[bool], List[bytes]]:
    """Multi-threaded native C++20 `thread_pool` pre-verification batch (`>= 10,000 sigs/sec`)."""
    n = len(witnesses)
    if n != len(digests):
        raise ValueError("witnesses and digests length mismatch")
    if n == 0:
        return [], []
    flat_w = bytearray(n * SIGNATURE_WITNESS_BYTES)
    flat_d = bytearray(n * 32)
    for i, (w, d) in enumerate(zip(witnesses, digests)):
        if len(w) != SIGNATURE_WITNESS_BYTES or len(d) != 32:
            raise ValueError(f"Invalid item {i} length in batch_recover_tx_mldsa65_parallel")
        flat_w[i * SIGNATURE_WITNESS_BYTES : (i + 1) * SIGNATURE_WITNESS_BYTES] = w
        flat_d[i * 32 : (i + 1) * 32] = d

    lib = load_quantelope_core()
    w_buf = (ctypes.c_uint8 * len(flat_w)).from_buffer(flat_w)
    d_buf = (ctypes.c_uint8 * len(flat_d)).from_buffer(flat_d)
    out_flags = (ctypes.c_uint8 * n)()
    out_coms = (ctypes.c_uint8 * (n * PUBKEY_COMMITMENT_BYTES))()
    rc = lib.quantelope_batch_recover_tx_parallel(
        w_buf, d_buf, n, out_flags, out_coms, ctypes.c_uint32(max(0, int(worker_threads)))
    )
    if rc != 0:
        raise RuntimeError(f"quantelope_batch_recover_tx_parallel failed with rc={rc}")
    raw_coms = bytes(out_coms)
    verdicts = [bool(out_flags[i]) for i in range(n)]
    commits = [
        raw_coms[i * PUBKEY_COMMITMENT_BYTES : (i + 1) * PUBKEY_COMMITMENT_BYTES]
        for i in range(n)
    ]
    return verdicts, commits


def _pack_varuint32(v: int) -> bytes:
    if not (0 <= v <= 0xFFFFFFFF):
        raise ValueError("varuint32 out of range")
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _read_varuint32(data: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    for idx in range(5):
        if pos >= len(data):
            raise ValueError("EOF in varuint32")
        b = data[pos]
        pos += 1
        if idx == 4 and b > 0x0F:
            raise ValueError("varuint32 overflow")
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            if idx > 0 and b == 0:
                raise ValueError("non-canonical varuint32 leading zero")
            return val, pos
        shift += 7
    raise ValueError("varuint32 > 5 bytes")


@dataclasses.dataclass(frozen=True)
class PqQuorumCertExtensionV1:
    """Wire-identical representation of C++20 `quantelope::pqc::PqQuorumCertExtensionV1` (`0x5051`)."""

    policy_generation: int
    qc_block_num: int
    is_strong_qc: bool
    savanna_qc_digest_32b: bytes
    signer_indices: Tuple[int, ...]
    signatures: Tuple[bytes, ...]
    version: int = 1

    def pack_fc_bytes(self) -> bytes:
        if len(self.savanna_qc_digest_32b) != 32:
            raise ValueError("savanna_qc_digest_32b must be 32 bytes")
        if len(self.signer_indices) != len(self.signatures):
            raise ValueError("signer_indices and signatures count mismatch")
        out = bytearray()
        out.append(self.version & 0xFF)
        out += struct.pack("<QI?", self.policy_generation, self.qc_block_num, bool(self.is_strong_qc))
        out += bytes(self.savanna_qc_digest_32b)
        out += _pack_varuint32(len(self.signer_indices))
        for idx in self.signer_indices:
            out += struct.pack("<H", int(idx))
        out += _pack_varuint32(len(self.signatures))
        for sig in self.signatures:
            if len(sig) != MLDSA65_RAW_SIG_BYTES:
                raise ValueError(f"Each ML-DSA-65 QC vote sig must be {MLDSA65_RAW_SIG_BYTES}B")
            out += bytes(sig)
        return bytes(out)

    @staticmethod
    def unpack_fc_bytes(raw: bytes) -> "PqQuorumCertExtensionV1":
        b = bytes(raw)
        if len(b) < 1 + 8 + 4 + 1 + 32 + 2:
            raise ValueError("Truncated PqQuorumCertExtensionV1")
        ver = b[0]
        if ver != 1:
            raise ValueError(f"Unsupported PqQuorumCertExtension version {ver}")
        gen, blk_num, is_strong = struct.unpack("<QI?", b[1:14])
        dig = b[14:46]
        n_idx, pos = _read_varuint32(b, 46)
        if n_idx == 0 or n_idx > 512 or pos + 2 * n_idx > len(b):
            raise ValueError("Invalid signer_indices count in PqQuorumCertExtensionV1")
        indices = tuple(struct.unpack_from("<H", b, pos + 2 * i)[0] for i in range(n_idx))
        pos += 2 * n_idx
        n_sigs, pos = _read_varuint32(b, pos)
        if n_sigs != n_idx or pos + n_sigs * MLDSA65_RAW_SIG_BYTES != len(b):
            raise ValueError("Invalid or trailing bytes in PqQuorumCertExtensionV1")
        sigs = tuple(
            b[pos + i * MLDSA65_RAW_SIG_BYTES : pos + (i + 1) * MLDSA65_RAW_SIG_BYTES]
            for i in range(n_sigs)
        )
        return PqQuorumCertExtensionV1(
            version=ver,
            policy_generation=gen,
            qc_block_num=blk_num,
            is_strong_qc=is_strong,
            savanna_qc_digest_32b=dig,
            signer_indices=indices,
            signatures=sigs,
        )


def verify_pq_qc_extension_native(
    *,
    policy_generation: int,
    quorum_threshold: int,
    finalizer_weights: Sequence[int],
    finalizer_pubkeys_1952b: Sequence[bytes],
    pq_qc_packed: bytes,
    expected_savanna_qc_digest_32b: bytes,
    expected_qc_block_num: int,
    expected_is_strong: bool = True,
    worker_threads: int = 0,
) -> bool:
    """Verify `0x5051` `PqQuorumCertExtensionV1` using native multi-threaded C++20 `libquantelope_core`."""
    n_fin = len(finalizer_weights)
    if n_fin == 0 or n_fin != len(finalizer_pubkeys_1952b):
        return False
    if len(expected_savanna_qc_digest_32b) != 32 or not pq_qc_packed:
        return False
    flat_pks = bytearray(n_fin * MLDSA65_RAW_PK_BYTES)
    weights_arr = (ctypes.c_uint64 * n_fin)()
    for i, (w, pk) in enumerate(zip(finalizer_weights, finalizer_pubkeys_1952b)):
        if w <= 0 or len(pk) != MLDSA65_RAW_PK_BYTES:
            return False
        weights_arr[i] = int(w)
        flat_pks[i * MLDSA65_RAW_PK_BYTES : (i + 1) * MLDSA65_RAW_PK_BYTES] = pk

    lib = load_quantelope_core()
    pks_buf = (ctypes.c_uint8 * len(flat_pks)).from_buffer(flat_pks)
    packed_buf = _as_u8_buf(bytes(pq_qc_packed))
    dig_buf = _as_u8_buf(bytes(expected_savanna_qc_digest_32b))
    rc = lib.quantelope_verify_pq_qc_packed(
        ctypes.c_uint64(int(policy_generation)),
        ctypes.c_uint64(int(quorum_threshold)),
        ctypes.c_size_t(n_fin),
        weights_arr,
        pks_buf,
        packed_buf,
        ctypes.c_size_t(len(pq_qc_packed)),
        dig_buf,
        ctypes.c_uint32(int(expected_qc_block_num)),
        ctypes.c_uint8(1 if expected_is_strong else 0),
        ctypes.c_uint32(max(0, int(worker_threads))),
    )
    return rc == 0


@dataclasses.dataclass(frozen=True)
class PqPolicyQcSigsV2:
    """Wire-identical representation of `quantelope::pqc::PqPolicyQcSigsV2`."""

    policy_generation: int
    strong_indices: Tuple[int, ...] = ()
    strong_sigs: Tuple[bytes, ...] = ()
    weak_indices: Tuple[int, ...] = ()
    weak_sigs: Tuple[bytes, ...] = ()

    def pack_fc_bytes(self) -> bytes:
        if len(self.strong_indices) != len(self.strong_sigs):
            raise ValueError("strong_indices and strong_sigs count mismatch")
        if len(self.weak_indices) != len(self.weak_sigs):
            raise ValueError("weak_indices and weak_sigs count mismatch")
        if not self.strong_indices and not self.weak_indices:
            raise ValueError("PqPolicyQcSigsV2 requires at least one signature")
        for i in range(1, len(self.strong_indices)):
            if self.strong_indices[i] <= self.strong_indices[i - 1]:
                raise ValueError("strong_indices must be strictly ascending")
        for i in range(1, len(self.weak_indices)):
            if self.weak_indices[i] <= self.weak_indices[i - 1]:
                raise ValueError("weak_indices must be strictly ascending")
        if set(self.strong_indices) & set(self.weak_indices):
            raise ValueError("strong_indices and weak_indices must be disjoint")

        out = bytearray(struct.pack("<Q", int(self.policy_generation)))
        out += _pack_varuint32(len(self.strong_indices))
        for idx in self.strong_indices:
            out += struct.pack("<H", int(idx))
        out += _pack_varuint32(len(self.strong_sigs))
        for sig in self.strong_sigs:
            if len(sig) != MLDSA65_RAW_SIG_BYTES:
                raise ValueError(f"ML-DSA-65 sig must be {MLDSA65_RAW_SIG_BYTES}B")
            out += bytes(sig)
        out += _pack_varuint32(len(self.weak_indices))
        for idx in self.weak_indices:
            out += struct.pack("<H", int(idx))
        out += _pack_varuint32(len(self.weak_sigs))
        for sig in self.weak_sigs:
            if len(sig) != MLDSA65_RAW_SIG_BYTES:
                raise ValueError(f"ML-DSA-65 sig must be {MLDSA65_RAW_SIG_BYTES}B")
            out += bytes(sig)
        return bytes(out)

    @staticmethod
    def read_fc_bytes(raw: bytes, pos: int) -> Tuple["PqPolicyQcSigsV2", int]:
        if pos + 8 > len(raw):
            raise ValueError("Truncated PqPolicyQcSigsV2 header")
        (gen,) = struct.unpack_from("<Q", raw, pos)
        pos += 8

        n_strong, pos = _read_varuint32(raw, pos)
        if n_strong > 256 or pos + 2 * n_strong > len(raw):
            raise ValueError("Invalid strong_indices count")
        strong_indices = tuple(struct.unpack_from("<H", raw, pos + 2 * i)[0] for i in range(n_strong))
        pos += 2 * n_strong
        for i in range(1, len(strong_indices)):
            if strong_indices[i] <= strong_indices[i - 1]:
                raise ValueError("Non-ascending strong_indices")

        n_strong_sigs, pos = _read_varuint32(raw, pos)
        if n_strong_sigs != n_strong or pos + n_strong_sigs * MLDSA65_RAW_SIG_BYTES > len(raw):
            raise ValueError("Invalid strong_sigs length")
        strong_sigs = tuple(
            raw[pos + i * MLDSA65_RAW_SIG_BYTES : pos + (i + 1) * MLDSA65_RAW_SIG_BYTES]
            for i in range(n_strong_sigs)
        )
        pos += n_strong_sigs * MLDSA65_RAW_SIG_BYTES

        n_weak, pos = _read_varuint32(raw, pos)
        if n_weak > 256 or pos + 2 * n_weak > len(raw):
            raise ValueError("Invalid weak_indices count")
        weak_indices = tuple(struct.unpack_from("<H", raw, pos + 2 * i)[0] for i in range(n_weak))
        pos += 2 * n_weak
        for i in range(1, len(weak_indices)):
            if weak_indices[i] <= weak_indices[i - 1]:
                raise ValueError("Non-ascending weak_indices")

        n_weak_sigs, pos = _read_varuint32(raw, pos)
        if n_weak_sigs != n_weak or pos + n_weak_sigs * MLDSA65_RAW_SIG_BYTES > len(raw):
            raise ValueError("Invalid weak_sigs length")
        weak_sigs = tuple(
            raw[pos + i * MLDSA65_RAW_SIG_BYTES : pos + (i + 1) * MLDSA65_RAW_SIG_BYTES]
            for i in range(n_weak_sigs)
        )
        pos += n_weak_sigs * MLDSA65_RAW_SIG_BYTES

        if n_strong == 0 and n_weak == 0:
            raise ValueError("Empty PqPolicyQcSigsV2")
        if set(strong_indices) & set(weak_indices):
            raise ValueError("Overlapping strong and weak indices in PqPolicyQcSigsV2")

        return (
            PqPolicyQcSigsV2(
                policy_generation=gen,
                strong_indices=strong_indices,
                strong_sigs=strong_sigs,
                weak_indices=weak_indices,
                weak_sigs=weak_sigs,
            ),
            pos,
        )


@dataclasses.dataclass(frozen=True)
class PqQuorumCertExtensionV2:
    """Wire-identical representation of `quantelope::pqc::PqQuorumCertExtensionV2` (`0x5051` v2)."""

    qc_block_num: int
    savanna_qc_digest_32b: bytes
    active_policy_sigs: PqPolicyQcSigsV2
    pending_policy_sigs: Optional[PqPolicyQcSigsV2] = None
    version: int = 2

    @property
    def is_strong_qc(self) -> bool:
        return (len(self.active_policy_sigs.weak_indices) == 0) and (
            self.pending_policy_sigs is None or len(self.pending_policy_sigs.weak_indices) == 0
        )

    def pack_fc_bytes(self) -> bytes:
        if len(self.savanna_qc_digest_32b) != 32:
            raise ValueError("savanna_qc_digest_32b must be 32 bytes")
        out = bytearray()
        out.append(self.version & 0xFF)
        out += struct.pack("<I", int(self.qc_block_num))
        out += bytes(self.savanna_qc_digest_32b)
        out += self.active_policy_sigs.pack_fc_bytes()
        if self.pending_policy_sigs is not None:
            out.append(1)
            out += self.pending_policy_sigs.pack_fc_bytes()
        else:
            out.append(0)
        return bytes(out)

    @staticmethod
    def unpack_fc_bytes(raw: bytes) -> "PqQuorumCertExtensionV2":
        b = bytes(raw)
        if len(b) < 38:
            raise ValueError("Truncated PqQuorumCertExtensionV2")
        ver = b[0]
        if ver != 2:
            raise ValueError(f"Expected PqQuorumCertExtensionV2 (version=2), got version={ver}")
        (blk_num,) = struct.unpack_from("<I", b, 1)
        dig = b[5:37]
        active_sigs, pos = PqPolicyQcSigsV2.read_fc_bytes(b, 37)
        if pos >= len(b):
            raise ValueError("Missing has_pending flag in PqQuorumCertExtensionV2")
        has_pend = b[pos]
        pos += 1
        if has_pend not in (0, 1):
            raise ValueError(f"Invalid has_pending byte {has_pend}")
        pending_sigs: Optional[PqPolicyQcSigsV2] = None
        if has_pend == 1:
            pending_sigs, pos = PqPolicyQcSigsV2.read_fc_bytes(b, pos)
        if pos != len(b):
            raise ValueError("Trailing bytes in PqQuorumCertExtensionV2")
        return PqQuorumCertExtensionV2(
            version=ver,
            qc_block_num=blk_num,
            savanna_qc_digest_32b=dig,
            active_policy_sigs=active_sigs,
            pending_policy_sigs=pending_sigs,
        )


def verify_pq_qc_v2_extension_native(
    *,
    active_generation: int,
    active_threshold: int,
    active_weights: Sequence[int],
    active_pubkeys_1952b: Sequence[bytes],
    pq_qc_packed: bytes,
    expected_savanna_qc_digest_32b: bytes,
    expected_qc_block_num: int,
    expected_is_strong: bool = True,
    pending_generation: int = 0,
    pending_threshold: int = 0,
    pending_weights: Sequence[int] = (),
    pending_pubkeys_1952b: Sequence[bytes] = (),
    worker_threads: int = 0,
) -> bool:
    """Verify `0x5051` `PqQuorumCertExtensionV2` using native multi-threaded C++20 `libquantelope_core`."""
    n_act = len(active_weights)
    if n_act == 0 or n_act != len(active_pubkeys_1952b):
        return False
    n_pend = len(pending_weights)
    if n_pend != len(pending_pubkeys_1952b):
        return False
    if len(expected_savanna_qc_digest_32b) != 32 or not pq_qc_packed:
        return False

    flat_act = bytearray(n_act * MLDSA65_RAW_PK_BYTES)
    act_w = (ctypes.c_uint64 * n_act)()
    for i, (w, pk) in enumerate(zip(active_weights, active_pubkeys_1952b)):
        if w <= 0 or len(pk) != MLDSA65_RAW_PK_BYTES:
            return False
        act_w[i] = int(w)
        flat_act[i * MLDSA65_RAW_PK_BYTES : (i + 1) * MLDSA65_RAW_PK_BYTES] = pk

    if n_pend > 0:
        flat_pend = bytearray(n_pend * MLDSA65_RAW_PK_BYTES)
        pend_w = (ctypes.c_uint64 * n_pend)()
        for i, (w, pk) in enumerate(zip(pending_weights, pending_pubkeys_1952b)):
            if w <= 0 or len(pk) != MLDSA65_RAW_PK_BYTES:
                return False
            pend_w[i] = int(w)
            flat_pend[i * MLDSA65_RAW_PK_BYTES : (i + 1) * MLDSA65_RAW_PK_BYTES] = pk
        pend_pks_buf = (ctypes.c_uint8 * len(flat_pend)).from_buffer(flat_pend)
    else:
        pend_w = ctypes.POINTER(ctypes.c_uint64)()
        pend_pks_buf = ctypes.POINTER(ctypes.c_uint8)()

    lib = load_quantelope_core()
    act_pks_buf = (ctypes.c_uint8 * len(flat_act)).from_buffer(flat_act)
    packed_buf = _as_u8_buf(bytes(pq_qc_packed))
    dig_buf = _as_u8_buf(bytes(expected_savanna_qc_digest_32b))
    rc = lib.quantelope_verify_pq_qc_v2(
        ctypes.c_uint64(int(active_generation)),
        ctypes.c_uint64(int(active_threshold)),
        ctypes.c_size_t(n_act),
        act_w,
        act_pks_buf,
        ctypes.c_uint64(int(pending_generation)),
        ctypes.c_uint64(int(pending_threshold)),
        ctypes.c_size_t(n_pend),
        pend_w,
        pend_pks_buf,
        packed_buf,
        ctypes.c_size_t(len(pq_qc_packed)),
        dig_buf,
        ctypes.c_uint32(int(expected_qc_block_num)),
        ctypes.c_uint8(1 if expected_is_strong else 0),
        ctypes.c_uint32(max(0, int(worker_threads))),
    )
    return rc == 0
