# START_MODULE_CONTRACT
# Module: M-SDK-PY (sdk/python/specbank/_ffi.py)
# Purpose: Strict ctypes.CDLL bindings to specbank_ffi.dll matching include/specbank_embed.h.
# Scope: SbEvalMeta layout verification (64 B, align 8, every field offset), all 8 C-ABI
#   function prototypes using POINTER(c_uint8) + length (zero NUL-terminated string pointers),
#   ABI version check on load, and safe sanitized sb_last_error reading.
# Depends: Python 3.13 stdlib (ctypes, os, pathlib, sys); _wire.
# Links: M-SDK-PY, M-FFI, R-SDK.cabi-soundness, R-SDK.python-ctypes-parity.
# END_MODULE_CONTRACT
# START_MODULE_MAP
# SbEvalMeta       ctypes.Structure matching include/specbank_embed.h (64 B, align 8)
# FfiLibrary       loaded CDLL wrapper with argtypes/restype and last_error helper
# default_dll_path locates target/release/specbank_ffi.dll relative to repo/package
# END_MODULE_MAP

from __future__ import annotations

import ctypes
import os
import shutil
import sys
from pathlib import Path

from ._wire import (
    SB_EMBED_ABI_VERSION,
    SB_MAX_LAST_ERROR,
    SB_RC_OK,
    EvalMeta,
    SpecBankError,
    build_validated_eval_meta,
)

U8Ptr = ctypes.POINTER(ctypes.c_uint8)
U32Ptr = ctypes.POINTER(ctypes.c_uint32)
U64Ptr = ctypes.POINTER(ctypes.c_uint64)


class SbEvalMeta(ctypes.Structure):
    _fields_ = [
        ("outcome_kind", ctypes.c_uint32),
        ("slot_ret", ctypes.c_int32),
        ("out_len", ctypes.c_uint32),
        ("trap_kind", ctypes.c_uint32),
        ("fuel_used", ctypes.c_uint64),
        ("fuel_budget", ctypes.c_uint64),
        ("elapsed_ns", ctypes.c_uint64),
        ("gen", ctypes.c_uint64),
        ("ledger_seq", ctypes.c_uint64),
        ("bank_pos", ctypes.c_uint8),
        ("verified", ctypes.c_uint8),
        ("used_warm", ctypes.c_uint8),
        ("status", ctypes.c_uint8),
        ("err_code", ctypes.c_uint32),
    ]

    def to_dataclass(self) -> EvalMeta:
        return build_validated_eval_meta(
            outcome_kind=int(self.outcome_kind),
            slot_ret=int(self.slot_ret),
            out_len=int(self.out_len),
            trap_kind=int(self.trap_kind),
            fuel_used=int(self.fuel_used),
            fuel_budget=int(self.fuel_budget),
            elapsed_ns=int(self.elapsed_ns),
            gen=int(self.gen),
            ledger_seq=int(self.ledger_seq),
            bank_pos=int(self.bank_pos),
            verified=int(self.verified),
            used_warm=int(self.used_warm),
            status=int(self.status),
            err_code=int(self.err_code),
        )


def verify_meta_layout() -> None:
    """Assert exact C-ABI layout of SbEvalMeta (64 B, align 8, zero padding)."""
    expected_offsets = {
        "outcome_kind": 0,
        "slot_ret": 4,
        "out_len": 8,
        "trap_kind": 12,
        "fuel_used": 16,
        "fuel_budget": 24,
        "elapsed_ns": 32,
        "gen": 40,
        "ledger_seq": 48,
        "bank_pos": 56,
        "verified": 57,
        "used_warm": 58,
        "status": 59,
        "err_code": 60,
    }
    if ctypes.sizeof(SbEvalMeta) != 64:
        raise RuntimeError(f"SbEvalMeta sizeof={ctypes.sizeof(SbEvalMeta)} != 64")
    if ctypes.alignment(SbEvalMeta) != 8:
        raise RuntimeError(f"SbEvalMeta alignment={ctypes.alignment(SbEvalMeta)} != 8")
    for field_name, want_off in expected_offsets.items():
        got_off = getattr(SbEvalMeta, field_name).offset
        if got_off != want_off:
            raise RuntimeError(
                f"SbEvalMeta.{field_name} offset={got_off} != {want_off}"
            )


verify_meta_layout()


def _default_lib_name() -> str:
    if sys.platform == "win32":
        return "specbank_ffi.dll"
    if sys.platform == "darwin":
        return "libspecbank_ffi.dylib"
    return "libspecbank_ffi.so"


def default_dll_path() -> Path:
    """Resolve the default specbank_ffi shared library path:
    1. SPECBANK_FFI_DLL env override
    2. Installed release archive sibling (`../lib/<lib>` relative to package or `specbank` on PATH)
    3. Repository checkout `target/release/<lib>` (never silently falls back to debug builds)
    """
    env_override = os.environ.get("SPECBANK_FFI_DLL")
    if env_override:
        return Path(env_override).resolve()
    lib_name = _default_lib_name()
    here = Path(__file__).resolve()
    # Check installed archive layouts (`<prefix>/sdk/python/specbank/_ffi.py` -> `<prefix>/lib/<lib>`)
    candidates: list[Path] = []
    if len(here.parents) > 3:
        candidates.append(here.parents[3] / "lib" / lib_name)
    if len(here.parents) > 2:
        candidates.append(here.parents[2] / "lib" / lib_name)
    which_bin = shutil.which("specbank")
    if which_bin:
        bin_p = Path(which_bin).resolve()
        candidates.append(bin_p.parent / lib_name)
        if bin_p.parent.parent != bin_p.parent:
            candidates.append(bin_p.parent.parent / "lib" / lib_name)
    if len(here.parents) > 3:
        candidates.append(here.parents[3] / "target" / "release" / lib_name)
    for cand in candidates:
        if cand.is_file():
            return cand
    return candidates[-1] if candidates else Path(lib_name)


class FfiLibrary:
    """Loaded `specbank_ffi` CDLL with strict argtypes/restype (POINTER(c_uint8) + len)."""

    def __init__(self, dll_path: str | os.PathLike[str] | None = None) -> None:
        path = Path(dll_path).resolve() if dll_path is not None else default_dll_path()
        if not path.is_file():
            raise FileNotFoundError(f"specbank_ffi library not found: {path}")
        self.path = path
        # Strictly CDLL (__cdecl), NEVER WinDLL or PyDLL.
        lib = ctypes.CDLL(str(path))
        self.lib = lib

        # 1. uint32_t sb_embed_abi_version(void)
        lib.sb_embed_abi_version.argtypes = []
        lib.sb_embed_abi_version.restype = ctypes.c_uint32

        # 2. sb_handle_t sb_open(root, root_len, state, state_len, pilots_dir, pilots_dir_len)
        lib.sb_open.argtypes = [
            U8Ptr,
            ctypes.c_size_t,
            U8Ptr,
            ctypes.c_size_t,
            U8Ptr,
            ctypes.c_size_t,
        ]
        lib.sb_open.restype = ctypes.c_uint64

        # 3. int32_t sb_eval(h, pilot, pilot_len, in_ptr, in_len, out_buf, out_cap, flags, written_out, meta_out)
        lib.sb_eval.argtypes = [
            ctypes.c_uint64,
            U8Ptr,
            ctypes.c_size_t,
            U8Ptr,
            ctypes.c_size_t,
            U8Ptr,
            ctypes.c_uint32,
            ctypes.c_uint32,
            U32Ptr,
            ctypes.POINTER(SbEvalMeta),
        ]
        lib.sb_eval.restype = ctypes.c_int32

        # 4. int32_t sb_eval_batch(h, pilot, pilot_len, batch_in, batch_in_len, flags, batch_out, batch_out_cap, written_out)
        lib.sb_eval_batch.argtypes = [
            ctypes.c_uint64,
            U8Ptr,
            ctypes.c_size_t,
            U8Ptr,
            ctypes.c_size_t,
            ctypes.c_uint32,
            U8Ptr,
            ctypes.c_uint32,
            U32Ptr,
        ]
        lib.sb_eval_batch.restype = ctypes.c_int32

        # 5. int32_t sb_reload(h, pilot, pilot_len, force, new_gen_out, new_seq_out, bank_pos_out, verified_out)
        lib.sb_reload.argtypes = [
            ctypes.c_uint64,
            U8Ptr,
            ctypes.c_size_t,
            ctypes.c_uint32,
            U64Ptr,
            U64Ptr,
            U8Ptr,
            U8Ptr,
        ]
        lib.sb_reload.restype = ctypes.c_int32

        # 6. int32_t sb_status_json(h, pilot, pilot_len, out_buf, out_cap, written_out)
        lib.sb_status_json.argtypes = [
            ctypes.c_uint64,
            U8Ptr,
            ctypes.c_size_t,
            U8Ptr,
            ctypes.c_uint32,
            U32Ptr,
        ]
        lib.sb_status_json.restype = ctypes.c_int32

        # 7. int32_t sb_last_error(buf, cap, written_out, err_code_out)
        lib.sb_last_error.argtypes = [
            U8Ptr,
            ctypes.c_uint32,
            U32Ptr,
            U32Ptr,
        ]
        lib.sb_last_error.restype = ctypes.c_int32

        # 8. int32_t sb_close(h)
        lib.sb_close.argtypes = [ctypes.c_uint64]
        lib.sb_close.restype = ctypes.c_int32

        abi_ver = int(lib.sb_embed_abi_version())
        if abi_ver != SB_EMBED_ABI_VERSION:
            raise RuntimeError(
                f"specbank_ffi ABI version mismatch: expected {SB_EMBED_ABI_VERSION}, got {abi_ver}"
            )

    def last_error(self) -> tuple[str, int]:
        """Read sanitized thread-local last error (<= 512 B) and 1-based ErrCode index."""
        buf = (ctypes.c_uint8 * SB_MAX_LAST_ERROR)()
        written = ctypes.c_uint32(0)
        err_code = ctypes.c_uint32(0)
        rc = int(
            self.lib.sb_last_error(
                buf,
                SB_MAX_LAST_ERROR,
                ctypes.byref(written),
                ctypes.byref(err_code),
            )
        )
        if rc != SB_RC_OK:
            return ("", int(err_code.value))
        n = min(int(written.value), SB_MAX_LAST_ERROR)
        msg = memoryview(buf).cast("B")[:n].tobytes().decode("utf-8", errors="replace")
        return (msg, int(err_code.value))

    def raise_for_rc(self, rc: int) -> None:
        msg, err_code = self.last_error()
        raise SpecBankError(rc, msg, err_code=err_code)


def bytes_to_u8_array(data: bytes) -> tuple[ctypes.Array[ctypes.c_uint8] | None, int]:
    """Convert non-empty bytes to a ctypes c_uint8 array (or None, 0 for empty)."""
    n = len(data)
    if n == 0:
        return None, 0
    arr = (ctypes.c_uint8 * n).from_buffer_copy(data)
    return arr, n
