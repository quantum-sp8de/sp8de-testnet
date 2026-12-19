"""Zero-dependency `ctypes` native C++20 bridge for `sp8de_pqc` Spin #4 (`infra/cyber_sdk/native_pqc.py`).

Wraps the full cleanroom `cpp/libsp8de_pqc` C-ABI:
  - NIST FIPS 203: `ML-KEM-768` (Level 3) & `ML-KEM-1024` (CNSA 2.0 Level 5)
  - Hybrid KEM:    `X25519` (RFC 7748) & `X-Wing` (`X25519 + ML-KEM-768`)
  - NIST FIPS 204: `ML-DSA-65` (Level 3) & `ML-DSA-87` (CNSA 2.0 Level 5)
  - Pure-Hash PQ:  `WOTS+` (`w=16, n=32, len=67, SHA-256`) + `SP8DE_QRATCHET_V1` 2..5 slot ring
"""

from __future__ import annotations

import ctypes
import os
import pathlib
import sys
from typing import List, Optional, Sequence, Tuple

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

MLKEM768_EK_LEN = 1184
MLKEM768_DK_LEN = 2400
MLKEM768_CT_LEN = 1088
MLKEM768_SS_LEN = 32

MLKEM1024_EK_LEN = 1568
MLKEM1024_DK_LEN = 3168
MLKEM1024_CT_LEN = 1568
MLKEM1024_SS_LEN = 32

X25519_KEY_LEN = 32
XWING_PK_LEN = 1216
XWING_SK_LEN = 32
XWING_CT_LEN = 1120
XWING_SS_LEN = 32

MLDSA65_PK_LEN = 1952
MLDSA65_SK_LEN = 4032
MLDSA65_SIG_LEN = 3309

MLDSA87_PK_LEN = 2592
MLDSA87_SK_LEN = 4896
MLDSA87_SIG_LEN = 4627

WOTS_PK_LEN = 32
WOTS_SIG_LEN = 2144

FAMILY_P256 = 1
FAMILY_MLDSA = 2
FAMILY_WOTS_HASH = 4
FAMILY_XWING_KEM = 8


_WIN_DLL_DIR_HANDLES: list[object] = []
_WIN_DLL_DIRS_ADDED: set[str] = set()
_LAST_PQC_LOAD_ERROR: Optional[str] = None


def _register_win_dll_directory(directory: pathlib.Path) -> None:
    """Register `directory` via `os.add_dll_directory` on Win32 Python 3.8+ for transitive DLLs."""
    if sys.platform != "win32" or not hasattr(os, "add_dll_directory"):
        return
    try:
        resolved = str(directory.resolve())
    except OSError:
        resolved = str(directory)
    if resolved in _WIN_DLL_DIRS_ADDED or not os.path.isdir(resolved):
        return
    try:
        handle = os.add_dll_directory(resolved)
        _WIN_DLL_DIR_HANDLES.append(handle)
        _WIN_DLL_DIRS_ADDED.add(resolved)
    except OSError:
        pass


def _pqc_lib_names() -> list[str]:
    if sys.platform == "win32":
        return ["sp8de_pqc.dll", "libsp8de_pqc.dll"]
    if sys.platform == "darwin":
        return ["libsp8de_pqc.dylib", "sp8de_pqc.dylib"]
    return ["libsp8de_pqc.so", "sp8de_pqc.so"]


def _candidate_pqc_paths() -> list[pathlib.Path]:
    names = _pqc_lib_names()
    candidates: list[pathlib.Path] = []
    seen: set[str] = set()

    def _add(p: pathlib.Path) -> None:
        key = str(p)
        if key not in seen:
            seen.add(key)
            candidates.append(p)

    env_dir = (os.environ.get("SP8DE_CPP_LIB_DIR") or "").strip()
    if env_dir:
        ep = pathlib.Path(env_dir)
        if ep.is_file():
            _add(ep)
        else:
            for nm in names:
                _add(ep / nm)

    cpp20_root = _REPO_ROOT / "build" / "cpp20_core"
    dirs = [
        cpp20_root / "Release",
        cpp20_root / "RelWithDebInfo",
        cpp20_root / "MinSizeRel",
        cpp20_root / "Debug",
        cpp20_root / "libsp8de_pqc" / "Release",
        cpp20_root / "sp8de_pqc" / "Release",
        cpp20_root / "libsp8de_pqc" / "RelWithDebInfo",
        cpp20_root / "sp8de_pqc" / "RelWithDebInfo",
        cpp20_root / "libsp8de_pqc" / "Debug",
        cpp20_root / "sp8de_pqc" / "Debug",
        cpp20_root / "libsp8de_pqc",
        cpp20_root / "sp8de_pqc",
        cpp20_root,
        _REPO_ROOT / "build" / "cpp20_core_mingw",
        _REPO_ROOT / "build_linux" / "cpp_core",
        _REPO_ROOT / "build" / "cpp20_core_linux",
    ]
    for d in dirs:
        for nm in names:
            _add(d / nm)

    if cpp20_root.is_dir():
        for nm in names:
            for found in sorted(cpp20_root.rglob(nm)):
                if any(part == "CMakeFiles" or part.endswith(".dir") for part in found.parts):
                    continue
                _add(found)
    return candidates


class NativePqcLib:
    """Thin `ctypes` binding to `sp8de_pqc` C-ABI (`cpp/libsp8de_pqc/include/sp8de_pqc.h`)."""

    def __init__(self, lib_path: pathlib.Path) -> None:
        self.lib_path = lib_path
        _register_win_dll_directory(lib_path.parent)
        env_dir = (os.environ.get("SP8DE_CPP_LIB_DIR") or "").strip()
        if env_dir:
            _register_win_dll_directory(pathlib.Path(env_dir))
        self._lib = ctypes.CDLL(str(lib_path))
        c_p = ctypes.c_char_p
        c_sz = ctypes.c_size_t
        c_u8 = ctypes.c_uint8
        c_u32 = ctypes.c_uint32
        c_u64 = ctypes.c_uint64
        c_i32 = ctypes.c_int32

        # ML-KEM-768
        self._lib.sp8de_mlkem768_validate_ek.argtypes = [c_p, c_sz]
        self._lib.sp8de_mlkem768_validate_ek.restype = c_i32
        self._lib.sp8de_mlkem768_keygen.argtypes = [c_p, c_p, c_p, c_p]
        self._lib.sp8de_mlkem768_keygen.restype = c_i32
        self._lib.sp8de_mlkem768_encaps.argtypes = [c_p, c_p, c_p, c_p]
        self._lib.sp8de_mlkem768_encaps.restype = c_i32
        self._lib.sp8de_mlkem768_decaps.argtypes = [c_p, c_p, c_p]
        self._lib.sp8de_mlkem768_decaps.restype = c_i32

        # Optional Spin #4 symbols (check presence cleanly for forward compatibility)
        self.has_spin4_symbols = hasattr(self._lib, "sp8de_mlkem1024_keygen")
        if self.has_spin4_symbols:
            # ML-KEM-1024
            self._lib.sp8de_mlkem1024_validate_ek.argtypes = [c_p, c_sz]
            self._lib.sp8de_mlkem1024_validate_ek.restype = c_i32
            self._lib.sp8de_mlkem1024_keygen.argtypes = [c_p, c_p, c_p, c_p]
            self._lib.sp8de_mlkem1024_keygen.restype = c_i32
            self._lib.sp8de_mlkem1024_encaps.argtypes = [c_p, c_p, c_p, c_p]
            self._lib.sp8de_mlkem1024_encaps.restype = c_i32
            self._lib.sp8de_mlkem1024_decaps.argtypes = [c_p, c_p, c_p]
            self._lib.sp8de_mlkem1024_decaps.restype = c_i32

            # X25519 & X-Wing
            self._lib.sp8de_x25519_scalarmult.argtypes = [c_p, c_p, c_p]
            self._lib.sp8de_x25519_scalarmult.restype = c_i32
            self._lib.sp8de_x25519_scalarmult_base.argtypes = [c_p, c_p]
            self._lib.sp8de_x25519_scalarmult_base.restype = c_i32
            self._lib.sp8de_xwing_keygen.argtypes = [c_p, c_p, c_p]
            self._lib.sp8de_xwing_keygen.restype = c_i32
            self._lib.sp8de_xwing_encaps.argtypes = [c_p, c_p, c_p, c_p]
            self._lib.sp8de_xwing_encaps.restype = c_i32
            self._lib.sp8de_xwing_decaps.argtypes = [c_p, c_p, c_p]
            self._lib.sp8de_xwing_decaps.restype = c_i32

            # ML-DSA-65 & ML-DSA-87
            self._lib.sp8de_mldsa65_keygen.argtypes = [c_p, c_p, c_p]
            self._lib.sp8de_mldsa65_keygen.restype = c_i32
            self._lib.sp8de_mldsa65_sign.argtypes = [c_p, c_p, c_sz, c_p, c_sz, c_p, c_p]
            self._lib.sp8de_mldsa65_sign.restype = c_i32
            self._lib.sp8de_mldsa65_verify.argtypes = [c_p, c_p, c_sz, c_p, c_sz, c_p]
            self._lib.sp8de_mldsa65_verify.restype = c_i32

            self._lib.sp8de_mldsa87_keygen.argtypes = [c_p, c_p, c_p]
            self._lib.sp8de_mldsa87_keygen.restype = c_i32
            self._lib.sp8de_mldsa87_sign.argtypes = [c_p, c_p, c_sz, c_p, c_sz, c_p, c_p]
            self._lib.sp8de_mldsa87_sign.restype = c_i32
            self._lib.sp8de_mldsa87_verify.argtypes = [c_p, c_p, c_sz, c_p, c_sz, c_p]
            self._lib.sp8de_mldsa87_verify.restype = c_i32

            # WOTS+ & SP8DE_QRATCHET_V1
            self._lib.sp8de_wots_pk_from_seed.argtypes = [c_p, c_p, c_u32, c_p]
            self._lib.sp8de_wots_pk_from_seed.restype = c_i32
            self._lib.sp8de_wots_sign.argtypes = [c_p, c_p, c_u32, c_p, c_p]
            self._lib.sp8de_wots_sign.restype = c_i32
            self._lib.sp8de_wots_verify_leaf.argtypes = [c_p, c_u32, c_p, c_p, c_p]
            self._lib.sp8de_wots_verify_leaf.restype = c_i32
            self._lib.sp8de_qring_slot_leaf.argtypes = [c_u8, c_u8, c_u8, c_u64, c_p, c_sz, c_p]
            self._lib.sp8de_qring_slot_leaf.restype = c_i32
            self._lib.sp8de_qring_merkle_root.argtypes = [c_p, c_u8, c_p]
            self._lib.sp8de_qring_merkle_root.restype = c_i32
            self._lib.sp8de_qratchet_derive_epoch.argtypes = [
                c_p, c_p, c_p, c_p, c_sz, c_u64, c_u8, c_p, c_p
            ]
            self._lib.sp8de_qratchet_derive_epoch.restype = c_i32

    def _require_spin4(self) -> None:
        if not self.has_spin4_symbols:
            raise RuntimeError("Loaded libsp8de_pqc binary predates Spin #4; rebuild build/cpp20_core")

    # ---- FIPS 203 ML-KEM-768 ----
    def validate_ek(self, ek: bytes) -> bool:
        return self._lib.sp8de_mlkem768_validate_ek(ek, len(ek)) == 1

    def keygen(self, *, d: Optional[bytes] = None, z: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        d_b = bytes(d) if d is not None else os.urandom(32)
        z_b = bytes(z) if z is not None else os.urandom(32)
        if len(d_b) != 32 or len(z_b) != 32:
            raise ValueError("d and z must be 32 bytes")
        ek = ctypes.create_string_buffer(MLKEM768_EK_LEN)
        dk = ctypes.create_string_buffer(MLKEM768_DK_LEN)
        if self._lib.sp8de_mlkem768_keygen(d_b, z_b, ek, dk) != 1:
            raise RuntimeError("sp8de_mlkem768_keygen failed")
        return ek.raw, dk.raw

    def encaps(self, ek: bytes, *, m: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        if len(ek) != MLKEM768_EK_LEN:
            raise ValueError(f"Expected {MLKEM768_EK_LEN}B ek, got {len(ek)}")
        m_b = bytes(m) if m is not None else os.urandom(32)
        if len(m_b) != 32:
            raise ValueError("m must be 32 bytes")
        ct = ctypes.create_string_buffer(MLKEM768_CT_LEN)
        ss = ctypes.create_string_buffer(MLKEM768_SS_LEN)
        if self._lib.sp8de_mlkem768_encaps(ek, m_b, ct, ss) != 1:
            raise ValueError("ML-KEM-768 encapsulation key failed FIPS 203 §7.2 validation")
        return ct.raw, ss.raw

    def decaps(self, dk: bytes, ct: bytes) -> bytes:
        if len(dk) != MLKEM768_DK_LEN or len(ct) != MLKEM768_CT_LEN:
            raise ValueError("Invalid ML-KEM-768 dk or ct length")
        ss = ctypes.create_string_buffer(MLKEM768_SS_LEN)
        if self._lib.sp8de_mlkem768_decaps(dk, ct, ss) != 1:
            raise ValueError("ML-KEM-768 decapsulation key failed FIPS 203 §7.3 H(ek) check")
        return ss.raw

    # ---- FIPS 203 ML-KEM-1024 (CNSA 2.0 Level 5) ----
    def validate_ek_1024(self, ek: bytes) -> bool:
        self._require_spin4()
        return self._lib.sp8de_mlkem1024_validate_ek(ek, len(ek)) == 1

    def mlkem1024_keygen(self, *, d: Optional[bytes] = None, z: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        self._require_spin4()
        d_b = bytes(d) if d is not None else os.urandom(32)
        z_b = bytes(z) if z is not None else os.urandom(32)
        if len(d_b) != 32 or len(z_b) != 32:
            raise ValueError("d and z must be 32 bytes")
        ek = ctypes.create_string_buffer(MLKEM1024_EK_LEN)
        dk = ctypes.create_string_buffer(MLKEM1024_DK_LEN)
        if self._lib.sp8de_mlkem1024_keygen(d_b, z_b, ek, dk) != 1:
            raise RuntimeError("sp8de_mlkem1024_keygen failed")
        return ek.raw, dk.raw

    def mlkem1024_encaps(self, ek: bytes, *, m: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        self._require_spin4()
        if len(ek) != MLKEM1024_EK_LEN:
            raise ValueError(f"Expected {MLKEM1024_EK_LEN}B ek, got {len(ek)}")
        m_b = bytes(m) if m is not None else os.urandom(32)
        if len(m_b) != 32:
            raise ValueError("m must be 32 bytes")
        ct = ctypes.create_string_buffer(MLKEM1024_CT_LEN)
        ss = ctypes.create_string_buffer(MLKEM1024_SS_LEN)
        if self._lib.sp8de_mlkem1024_encaps(ek, m_b, ct, ss) != 1:
            raise ValueError("ML-KEM-1024 encapsulation key failed FIPS 203 §7.2 validation")
        return ct.raw, ss.raw

    def mlkem1024_decaps(self, dk: bytes, ct: bytes) -> bytes:
        self._require_spin4()
        if len(dk) != MLKEM1024_DK_LEN or len(ct) != MLKEM1024_CT_LEN:
            raise ValueError("Invalid ML-KEM-1024 dk or ct length")
        ss = ctypes.create_string_buffer(MLKEM1024_SS_LEN)
        if self._lib.sp8de_mlkem1024_decaps(dk, ct, ss) != 1:
            raise ValueError("ML-KEM-1024 decapsulation key failed FIPS 203 §7.3 H(ek) check")
        return ss.raw

    # ---- X25519 & X-Wing Hybrid KEM ----
    def x25519_scalarmult(self, scalar_32b: bytes, u_point_32b: bytes) -> bytes:
        self._require_spin4()
        if len(scalar_32b) != 32 or len(u_point_32b) != 32:
            raise ValueError("X25519 scalar and point must be 32 bytes")
        out = ctypes.create_string_buffer(32)
        if self._lib.sp8de_x25519_scalarmult(scalar_32b, u_point_32b, out) != 1:
            raise RuntimeError("sp8de_x25519_scalarmult failed")
        return out.raw

    def x25519_scalarmult_base(self, scalar_32b: bytes) -> bytes:
        self._require_spin4()
        if len(scalar_32b) != 32:
            raise ValueError("X25519 scalar must be 32 bytes")
        out = ctypes.create_string_buffer(32)
        if self._lib.sp8de_x25519_scalarmult_base(scalar_32b, out) != 1:
            raise RuntimeError("sp8de_x25519_scalarmult_base failed")
        return out.raw

    def xwing_keygen(self, *, seed_32b: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        self._require_spin4()
        s = bytes(seed_32b) if seed_32b is not None else os.urandom(32)
        if len(s) != 32:
            raise ValueError("X-Wing seed must be 32 bytes")
        pk = ctypes.create_string_buffer(XWING_PK_LEN)
        sk = ctypes.create_string_buffer(XWING_SK_LEN)
        if self._lib.sp8de_xwing_keygen(s, pk, sk) != 1:
            raise RuntimeError("sp8de_xwing_keygen failed")
        return pk.raw, sk.raw

    def xwing_encaps(self, pk_1216b: bytes, *, eseed_64b: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        self._require_spin4()
        if len(pk_1216b) != XWING_PK_LEN:
            raise ValueError(f"Expected {XWING_PK_LEN}B X-Wing pk")
        es = bytes(eseed_64b) if eseed_64b is not None else os.urandom(64)
        if len(es) != 64:
            raise ValueError("X-Wing eseed must be 64 bytes")
        ct = ctypes.create_string_buffer(XWING_CT_LEN)
        ss = ctypes.create_string_buffer(XWING_SS_LEN)
        if self._lib.sp8de_xwing_encaps(pk_1216b, es, ct, ss) != 1:
            raise ValueError("X-Wing encaps failed")
        return ct.raw, ss.raw

    def xwing_decaps(self, sk_32b: bytes, ct_1120b: bytes) -> bytes:
        self._require_spin4()
        if len(sk_32b) != XWING_SK_LEN or len(ct_1120b) != XWING_CT_LEN:
            raise ValueError("Invalid X-Wing sk or ct length")
        ss = ctypes.create_string_buffer(XWING_SS_LEN)
        if self._lib.sp8de_xwing_decaps(sk_32b, ct_1120b, ss) != 1:
            raise ValueError("X-Wing decaps failed")
        return ss.raw

    # ---- FIPS 204 ML-DSA-65 & ML-DSA-87 ----
    def mldsa65_keygen(self, *, xi_32b: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        self._require_spin4()
        xi = bytes(xi_32b) if xi_32b is not None else os.urandom(32)
        if len(xi) != 32:
            raise ValueError("ML-DSA-65 seed xi must be 32 bytes")
        pk = ctypes.create_string_buffer(MLDSA65_PK_LEN)
        sk = ctypes.create_string_buffer(MLDSA65_SK_LEN)
        if self._lib.sp8de_mldsa65_keygen(xi, pk, sk) != 1:
            raise RuntimeError("sp8de_mldsa65_keygen failed")
        return pk.raw, sk.raw

    def mldsa65_sign(
        self,
        sk_4032b: bytes,
        msg: bytes,
        *,
        ctx: bytes = b"",
        rnd_32b: Optional[bytes] = None,
    ) -> bytes:
        self._require_spin4()
        if len(sk_4032b) != MLDSA65_SK_LEN or len(ctx) > 255:
            raise ValueError("Invalid ML-DSA-65 sk or ctx")
        if rnd_32b is not None and len(rnd_32b) != 32:
            raise ValueError("rnd_32b must be 32 bytes or None")
        sig = ctypes.create_string_buffer(MLDSA65_SIG_LEN)
        rc = self._lib.sp8de_mldsa65_sign(sk_4032b, msg, len(msg), ctx, len(ctx), rnd_32b, sig)
        if rc != 1:
            raise RuntimeError("sp8de_mldsa65_sign failed")
        return sig.raw

    def mldsa65_verify(self, pk_1952b: bytes, msg: bytes, sig_3309b: bytes, *, ctx: bytes = b"") -> bool:
        self._require_spin4()
        if len(pk_1952b) != MLDSA65_PK_LEN or len(sig_3309b) != MLDSA65_SIG_LEN or len(ctx) > 255:
            return False
        return self._lib.sp8de_mldsa65_verify(pk_1952b, msg, len(msg), ctx, len(ctx), sig_3309b) == 1

    def mldsa87_keygen(self, *, xi_32b: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        self._require_spin4()
        xi = bytes(xi_32b) if xi_32b is not None else os.urandom(32)
        if len(xi) != 32:
            raise ValueError("ML-DSA-87 seed xi must be 32 bytes")
        pk = ctypes.create_string_buffer(MLDSA87_PK_LEN)
        sk = ctypes.create_string_buffer(MLDSA87_SK_LEN)
        if self._lib.sp8de_mldsa87_keygen(xi, pk, sk) != 1:
            raise RuntimeError("sp8de_mldsa87_keygen failed")
        return pk.raw, sk.raw

    def mldsa87_sign(
        self,
        sk_4896b: bytes,
        msg: bytes,
        *,
        ctx: bytes = b"",
        rnd_32b: Optional[bytes] = None,
    ) -> bytes:
        self._require_spin4()
        if len(sk_4896b) != MLDSA87_SK_LEN or len(ctx) > 255:
            raise ValueError("Invalid ML-DSA-87 sk or ctx")
        if rnd_32b is not None and len(rnd_32b) != 32:
            raise ValueError("rnd_32b must be 32 bytes or None")
        sig = ctypes.create_string_buffer(MLDSA87_SIG_LEN)
        rc = self._lib.sp8de_mldsa87_sign(sk_4896b, msg, len(msg), ctx, len(ctx), rnd_32b, sig)
        if rc != 1:
            raise RuntimeError("sp8de_mldsa87_sign failed")
        return sig.raw

    def mldsa87_verify(self, pk_2592b: bytes, msg: bytes, sig_4627b: bytes, *, ctx: bytes = b"") -> bool:
        self._require_spin4()
        if len(pk_2592b) != MLDSA87_PK_LEN or len(sig_4627b) != MLDSA87_SIG_LEN or len(ctx) > 255:
            return False
        return self._lib.sp8de_mldsa87_verify(pk_2592b, msg, len(msg), ctx, len(ctx), sig_4627b) == 1

    # ---- WOTS+ & SP8DE_QRATCHET_V1 ----
    def wots_pk_from_seed(self, sk_seed_32b: bytes, pub_seed_32b: bytes, leaf_index: int) -> bytes:
        self._require_spin4()
        sk_b = bytes(sk_seed_32b)
        pub_b = bytes(pub_seed_32b)
        if len(sk_b) != 32:
            raise ValueError("sk_seed_32b must be 32 bytes")
        if len(pub_b) != 32:
            raise ValueError("pub_seed_32b must be 32 bytes")
        if not (0 <= int(leaf_index) <= 0xFFFFFFFF):
            raise ValueError("leaf_index must be uint32")
        out = ctypes.create_string_buffer(WOTS_PK_LEN)
        if self._lib.sp8de_wots_pk_from_seed(sk_b, pub_b, int(leaf_index), out) != 1:
            raise RuntimeError("sp8de_wots_pk_from_seed failed")
        return out.raw

    def wots_sign(self, sk_seed_32b: bytes, pub_seed_32b: bytes, leaf_index: int, msg_digest_32b: bytes) -> bytes:
        self._require_spin4()
        sk_b = bytes(sk_seed_32b)
        pub_b = bytes(pub_seed_32b)
        msg_b = bytes(msg_digest_32b)
        if len(sk_b) != 32:
            raise ValueError("sk_seed_32b must be 32 bytes")
        if len(pub_b) != 32:
            raise ValueError("pub_seed_32b must be 32 bytes")
        if len(msg_b) != 32:
            raise ValueError("msg_digest_32b must be 32 bytes")
        if not (0 <= int(leaf_index) <= 0xFFFFFFFF):
            raise ValueError("leaf_index must be uint32")
        out = ctypes.create_string_buffer(WOTS_SIG_LEN)
        if self._lib.sp8de_wots_sign(sk_b, pub_b, int(leaf_index), msg_b, out) != 1:
            raise RuntimeError("sp8de_wots_sign failed")
        return out.raw

    def wots_verify_leaf(
        self,
        pub_seed_32b: bytes,
        leaf_index: int,
        msg_digest_32b: bytes,
        sig_2144b: bytes,
        expected_leaf_pk_32b: bytes,
    ) -> bool:
        self._require_spin4()
        pub_b = bytes(pub_seed_32b)
        msg_b = bytes(msg_digest_32b)
        if len(pub_b) != 32:
            raise ValueError("pub_seed_32b must be 32 bytes")
        if len(msg_b) != 32:
            raise ValueError("msg_digest_32b must be 32 bytes")
        if not (0 <= int(leaf_index) <= 0xFFFFFFFF):
            return False
        if len(sig_2144b) != WOTS_SIG_LEN or len(expected_leaf_pk_32b) != WOTS_PK_LEN:
            return False
        return (
            self._lib.sp8de_wots_verify_leaf(
                pub_b, int(leaf_index), msg_b, sig_2144b, expected_leaf_pk_32b
            )
            == 1
        )

    def qring_slot_leaf(
        self,
        slot_index: int,
        family_id: int,
        security_tier: int,
        epoch: int,
        pubkey_bytes: bytes,
    ) -> bytes:
        self._require_spin4()
        pk_b = bytes(pubkey_bytes)
        if not pk_b:
            raise ValueError("pubkey_bytes must be non-empty")
        out = ctypes.create_string_buffer(32)
        rc = self._lib.sp8de_qring_slot_leaf(
            slot_index, family_id, security_tier, epoch, pk_b, len(pk_b), out
        )
        if rc != 1:
            raise RuntimeError("sp8de_qring_slot_leaf failed")
        return out.raw

    def qring_merkle_root(self, leaves: Sequence[bytes]) -> bytes:
        self._require_spin4()
        if not (2 <= len(leaves) <= 5):
            raise ValueError("slot_count must be in [2, 5]")
        if any(len(bytes(x)) != 32 for x in leaves):
            raise ValueError("Every slot leaf must be 32 bytes")
        flat = b"".join(bytes(x) for x in leaves)
        out = ctypes.create_string_buffer(32)
        if self._lib.sp8de_qring_merkle_root(flat, len(leaves), out) != 1:
            raise RuntimeError("sp8de_qring_merkle_root failed")
        return out.raw

    def qratchet_derive_epoch(
        self,
        prev_chain_key_32b: bytes,
        qrng_xor_mix_32b: bytes,
        chain_id_32b: bytes,
        account: str,
        epoch: int,
        slot_count: int,
    ) -> Tuple[bytes, List[bytes]]:
        self._require_spin4()
        prev_ck = bytes(prev_chain_key_32b)
        qrng_b = bytes(qrng_xor_mix_32b)
        cid_b = bytes(chain_id_32b)
        if len(prev_ck) != 32:
            raise ValueError("prev_chain_key_32b must be 32 bytes")
        if len(qrng_b) != 32:
            raise ValueError("qrng_xor_mix_32b must be 32 bytes")
        if len(cid_b) != 32:
            raise ValueError("chain_id_32b must be 32 bytes")
        acct_b = account.encode("utf-8")
        if not (1 <= len(acct_b) <= 13):
            raise ValueError("account must be 1..13 UTF-8 bytes")
        if not (2 <= slot_count <= 5):
            raise ValueError("slot_count must be in [2, 5]")
        next_ck = ctypes.create_string_buffer(32)
        seeds_buf = ctypes.create_string_buffer(32 * slot_count)
        rc = self._lib.sp8de_qratchet_derive_epoch(
            prev_ck,
            qrng_b,
            cid_b,
            acct_b,
            len(acct_b),
            epoch,
            slot_count,
            next_ck,
            seeds_buf,
        )
        if rc != 1:
            raise RuntimeError("sp8de_qratchet_derive_epoch failed")
        raw_seeds = seeds_buf.raw
        return next_ck.raw, [raw_seeds[i * 32 : (i + 1) * 32] for i in range(slot_count)]


_CACHED_PQC: Optional[NativePqcLib] = None


def get_native_pqc_load_error() -> Optional[str]:
    """Return the last native `sp8de_pqc` load error message, if any."""
    return _LAST_PQC_LOAD_ERROR


def load_native_pqc(*, reload: bool = False) -> Optional[NativePqcLib]:
    global _CACHED_PQC, _LAST_PQC_LOAD_ERROR
    if _CACHED_PQC is not None and not reload:
        return _CACHED_PQC
    if reload:
        _CACHED_PQC = None
    _LAST_PQC_LOAD_ERROR = None
    for p in _candidate_pqc_paths():
        if not p.is_file():
            continue
        try:
            _CACHED_PQC = NativePqcLib(p)
            _LAST_PQC_LOAD_ERROR = None
            return _CACHED_PQC
        except (OSError, AttributeError) as exc:
            _LAST_PQC_LOAD_ERROR = f"{p}: {exc}"
            continue
    return None
