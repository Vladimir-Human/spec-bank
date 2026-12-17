# START_MODULE_CONTRACT
# Module: M-SDK-PY (sdk/python/specbank/client.py)
# Purpose: Zero-dependency Python 3.13 SpecBank embedding client supporting primary `ffi`
#   (specbank_ffi.dll via ctypes.CDLL) and optional `ipc` (`specbank serve --stdio --binary`)
#   transports with reusable thread-local buffers, weakref.finalize cleanup, and context manager.
# Scope: SpecBank client class, per-thread buffer reuse (256 KiB single / 1 MiB batch -> 32 MiB),
#   SBX1 binary IPC subprocess transport (shell=False, CREATE_NO_WINDOW).
# Depends: Python 3.13 stdlib (ctypes, json, os, pathlib, struct, subprocess, sys, threading, weakref);
#   _ffi, _wire.
# Links: M-SDK-PY, M-FFI, M-SERVE, R-SDK.python-ctypes-parity, R-SDK.cabi-soundness,
#   R-SDK.one-snapshot-batch, R-SDK.live-reload-monotonic.
# END_MODULE_CONTRACT
# START_MODULE_MAP
# SpecBank             context-managed client (transport="ffi" | "ipc")
# _FfiBackend          ctypes.CDLL transport with thread-local reusable buffers & SB_RC_SPACE resize
# _IpcBackend          SBX1 binary stdio subprocess transport (shell=False, CREATE_NO_WINDOW)
# default_bin_path     locates target/release/specbank(.exe)
# END_MODULE_MAP

from __future__ import annotations

import ctypes
import json
import math
import os
import queue
import shutil
import struct
import subprocess
import sys
import threading
import time
import weakref
from pathlib import Path
from typing import Any, Sequence

from ._ffi import FfiLibrary, SbEvalMeta, bytes_to_u8_array
from ._wire import (
    SB_EMBED_ABI_VERSION,
    SB_FLAG_ALLOW_DEGRADED,
    SB_FLAG_AUTO_RELOAD,
    SB_FLAG_NO_CANARY,
    SB_FLAG_WARM,
    SB_MAX_BATCH_IN,
    SB_MAX_BATCH_OUT,
    SB_MAX_IPC_RESP_BODY,
    SB_MAX_SINGLE_IN,
    SB_OP_CLOSE,
    SB_OP_EVAL,
    SB_OP_EVAL_BATCH,
    SB_OP_HELLO,
    SB_OP_RELOAD,
    SB_OP_STATUS,
    SB_OUTCOME_OK,
    SB_RC_BAD_ARG,
    SB_RC_HOST_ERR,
    SB_RC_INVALID_HANDLE,
    SB_RC_LIMIT,
    SB_RC_OK,
    SB_RC_SPACE,
    SBX_FLAG_REQ,
    SBX_FLAG_RESP,
    BatchResult,
    EvalResult,
    ReloadResult,
    SpecBankError,
    SpecBankWireError,
    coerce_bytes,
    decode_meta_bytes,
    decode_sbr1,
    decode_sbx1_header,
    encode_sbq1,
    encode_sbx1_frame,
)

_INIT_SINGLE_OUT_CAP = 256 * 1024  # 256 KiB
_INIT_SINGLE_IN_CAP = 256 * 1024   # 256 KiB
_INIT_BATCH_OUT_CAP = 1024 * 1024  # 1 MiB
_INIT_BATCH_IN_CAP = 1024 * 1024   # 1 MiB
_INIT_STATUS_CAP = 16 * 1024       # 16 KiB

_EVAL_REQ_HDR = struct.Struct("<HII")
_BATCH_REQ_HDR = struct.Struct("<HI")
_RELOAD_REQ_HDR = struct.Struct("<HBB")
_RELOAD_RESP_HDR = struct.Struct("<BBBBQQ")
_STATUS_REQ_HDR = struct.Struct("<H")
_HELLO_REQ_HDR = struct.Struct("<I")
_HELLO_RESP_HDR = struct.Struct("<II")
_SBQ1_COUNT_STRUCT = struct.Struct("<I")
_DEFAULT_IPC_TIMEOUT_S = 30.0
_DEFAULT_IPC_STARTUP_TIMEOUT_S = 15.0


def _is_executable_file(path: Path) -> bool:
    if not path.is_file():
        return False
    if sys.platform != "win32":
        return os.access(path, os.X_OK)
    return True


def default_bin_path() -> Path:
    env_override = os.environ.get("SPECBANK_BIN")
    if env_override:
        return Path(env_override).resolve()
    exe = "specbank.exe" if sys.platform == "win32" else "specbank"
    here = Path(__file__).resolve()
    candidates: list[Path] = []
    if len(here.parents) > 3:
        candidates.append(here.parents[3] / "bin" / exe)
    if len(here.parents) > 2:
        candidates.append(here.parents[2] / "bin" / exe)
    which_bin = shutil.which("specbank")
    if which_bin:
        candidates.append(Path(which_bin).resolve())
    if len(here.parents) > 3:
        candidates.append(here.parents[3] / "target" / "release" / exe)
    for cand in candidates:
        if _is_executable_file(cand):
            return cand
    return candidates[-1] if candidates else Path(exe)


def _validate_path_arg(
    path: str | os.PathLike[str] | None, *, required: bool, name: str
) -> str | None:
    if path is None:
        if required:
            raise SpecBankError(SB_RC_BAD_ARG, f"{name} path is required")
        return None
    raw = os.fspath(path)
    if isinstance(raw, bytes):
        if len(raw) == 0 or b"\x00" in raw:
            raise SpecBankError(SB_RC_BAD_ARG, f"{name} path must not be empty or contain NUL")
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SpecBankError(SB_RC_BAD_ARG, f"{name} path is not valid UTF-8: {exc}") from exc
    elif isinstance(raw, str):
        if len(raw) == 0 or "\x00" in raw:
            raise SpecBankError(SB_RC_BAD_ARG, f"{name} path must not be empty or contain NUL")
        s = raw
    else:
        raise TypeError(f"{name} must be str or PathLike, got {type(path).__name__}")
    return s


def _encode_path_arg(path: str | None) -> bytes:
    if path is None:
        return b""
    return path.encode("utf-8")


def _encode_pilot(pilot: str | bytes) -> bytes:
    if isinstance(pilot, str):
        b = pilot.encode("utf-8")
    elif isinstance(pilot, bytes):
        b = pilot
    else:
        raise TypeError(f"pilot must be str or bytes, got {type(pilot).__name__}")
    if not b:
        raise SpecBankError(SB_RC_BAD_ARG, "pilot name must not be empty")
    if len(b) > 128:
        raise SpecBankError(SB_RC_LIMIT, f"pilot name length {len(b)} exceeds 128 bytes")
    return b


def _validate_timeout_s(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise TypeError(f"{name} must be a positive finite number, got {type(val).__name__}")
    f = float(val)
    if not math.isfinite(f) or f <= 0.0:
        raise ValueError(f"{name} must be a positive finite number, got {val!r}")
    return f


def _sbq1_expected_count(sbq1: bytes | bytearray | memoryview) -> int:
    if len(sbq1) < 16:
        raise SpecBankWireError(f"encoded SBQ1 frame too short: {len(sbq1)}")
    (count,) = _SBQ1_COUNT_STRUCT.unpack_from(sbq1, 8)
    return int(count)


def _decode_sbr1_checked(
    buf: bytes | bytearray | memoryview,
    *,
    expected_count: int,
    pilot: str | None = None,
) -> BatchResult:
    res = decode_sbr1(buf, pilot=pilot)
    if res.snapshot.count != expected_count or len(res.items) != expected_count:
        raise SpecBankWireError(
            f"SBR1 count mismatch: got snapshot={res.snapshot.count} items={len(res.items)}, "
            f"expected {expected_count}"
        )
    return res


def _write_all(stream: Any, data: bytes | bytearray | memoryview) -> None:
    """Write all bytes to an unbuffered binary pipe, handling short writes cleanly."""
    mv = memoryview(data).cast("B")
    total = len(mv)
    sent = 0
    while sent < total:
        n = stream.write(mv[sent:])
        if n is None or n <= 0:
            raise OSError(f"short or stalled IPC write ({sent}/{total} bytes, write returned {n!r})")
        sent += n
    stream.flush()


def _drain_stderr_stream(stderr: Any, chunks: list[bytes]) -> None:
    """Static stderr drainer holding ZERO reference to _IpcBackend so weakref.finalize can run."""
    if stderr is None:
        return
    total = 0
    try:
        while True:
            chunk = stderr.read(4096)
            if not chunk:
                break
            if total < 16384:
                take = chunk[: 16384 - total]
                chunks.append(take)
                total += len(take)
    except Exception:
        pass


def _finalize_ffi_handle(lib: FfiLibrary, state: list[int]) -> None:
    handle = state[0]
    if handle != 0:
        state[0] = 0
        try:
            lib.lib.sb_close(handle)
        except Exception:
            pass


def _finalize_ipc_proc(
    proc_box: list[subprocess.Popen[bytes] | None],
    req_q: queue.Queue[Any] | None = None,
    io_thread: threading.Thread | None = None,
) -> None:
    if req_q is not None:
        try:
            req_q.put_nowait(None)
        except Exception:
            pass
    proc = proc_box[0]
    if proc is None:
        return
    if io_thread is not None and io_thread.is_alive():
        io_thread.join(timeout=0.05)
    io_busy_before = io_thread is not None and io_thread.is_alive()
    try:
        # W10-S2-01: Only close stdin before termination when the I/O worker is NOT busy
        # (closing a pipe concurrently with a blocked write deadlocks on Windows CRT).
        if not io_busy_before and proc.stdin is not None and not proc.stdin.closed:
            try:
                proc.stdin.close()
            except Exception:
                pass
        if proc.poll() is None:
            if io_busy_before:
                proc.kill()
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    pass
            else:
                try:
                    proc.wait(timeout=0.3)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        try:
                            proc.wait(timeout=0.5)
                        except subprocess.TimeoutExpired:
                            pass
    except Exception:
        pass
    finally:
        if proc.poll() is not None:
            proc_box[0] = None
        if io_thread is not None and io_thread.is_alive():
            io_thread.join(timeout=0.05)
        io_still_blocked = io_thread is not None and io_thread.is_alive()
        if not io_still_blocked:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None and not stream.closed:
                    try:
                        stream.close()
                    except Exception:
                        pass


class _ThreadBufs:
    __slots__ = (
        "in_buf",
        "in_mv",
        "out_buf",
        "out_mv",
        "batch_in_buf",
        "batch_in_mv",
        "batch_out_buf",
        "batch_out_mv",
        "status_buf",
        "status_mv",
        "pilot_cache",
    )

    def __init__(self) -> None:
        self.in_buf = (ctypes.c_uint8 * _INIT_SINGLE_IN_CAP)()
        self.in_mv = memoryview(self.in_buf).cast("B")
        self.out_buf = (ctypes.c_uint8 * _INIT_SINGLE_OUT_CAP)()
        self.out_mv = memoryview(self.out_buf).cast("B")
        self.batch_in_buf = (ctypes.c_uint8 * _INIT_BATCH_IN_CAP)()
        self.batch_in_mv = memoryview(self.batch_in_buf).cast("B")
        self.batch_out_buf = (ctypes.c_uint8 * _INIT_BATCH_OUT_CAP)()
        self.batch_out_mv = memoryview(self.batch_out_buf).cast("B")
        self.status_buf = (ctypes.c_uint8 * _INIT_STATUS_CAP)()
        self.status_mv = memoryview(self.status_buf).cast("B")
        self.pilot_cache: dict[bytes, ctypes.Array[ctypes.c_uint8]] = {}

    def pilot_arr(self, pilot_bytes: bytes) -> ctypes.Array[ctypes.c_uint8]:
        arr = self.pilot_cache.get(pilot_bytes)
        if arr is None:
            arr = (ctypes.c_uint8 * len(pilot_bytes)).from_buffer_copy(pilot_bytes)
            if len(self.pilot_cache) < 64:
                self.pilot_cache[pilot_bytes] = arr
        return arr

    def ensure_in(self, n: int) -> tuple[ctypes.Array[ctypes.c_uint8], memoryview]:
        if n > len(self.in_buf):
            if n > SB_MAX_SINGLE_IN:
                raise SpecBankError(SB_RC_LIMIT, f"input length {n} exceeds {SB_MAX_SINGLE_IN}")
            new_cap = min(SB_MAX_SINGLE_IN, max(n, len(self.in_buf) * 2))
            self.in_buf = (ctypes.c_uint8 * new_cap)()
            self.in_mv = memoryview(self.in_buf).cast("B")
        return self.in_buf, self.in_mv

    def ensure_out(self, n: int) -> tuple[ctypes.Array[ctypes.c_uint8], memoryview]:
        if n > len(self.out_buf):
            if n > SB_MAX_BATCH_OUT:
                raise SpecBankError(SB_RC_LIMIT, f"output length {n} exceeds {SB_MAX_BATCH_OUT}")
            new_cap = min(SB_MAX_BATCH_OUT, max(n, len(self.out_buf) * 2))
            self.out_buf = (ctypes.c_uint8 * new_cap)()
            self.out_mv = memoryview(self.out_buf).cast("B")
        return self.out_buf, self.out_mv

    def ensure_batch_in(self, n: int) -> tuple[ctypes.Array[ctypes.c_uint8], memoryview]:
        if n > len(self.batch_in_buf):
            if n > SB_MAX_BATCH_IN:
                raise SpecBankError(SB_RC_LIMIT, f"batch input {n} exceeds {SB_MAX_BATCH_IN}")
            new_cap = min(SB_MAX_BATCH_IN, max(n, len(self.batch_in_buf) * 2))
            self.batch_in_buf = (ctypes.c_uint8 * new_cap)()
            self.batch_in_mv = memoryview(self.batch_in_buf).cast("B")
        return self.batch_in_buf, self.batch_in_mv

    def ensure_batch_out(self, n: int) -> tuple[ctypes.Array[ctypes.c_uint8], memoryview]:
        if n > len(self.batch_out_buf):
            if n > SB_MAX_BATCH_OUT:
                raise SpecBankError(SB_RC_LIMIT, f"batch output {n} exceeds {SB_MAX_BATCH_OUT}")
            new_cap = min(SB_MAX_BATCH_OUT, max(n, len(self.batch_out_buf) * 2))
            self.batch_out_buf = (ctypes.c_uint8 * new_cap)()
            self.batch_out_mv = memoryview(self.batch_out_buf).cast("B")
        return self.batch_out_buf, self.batch_out_mv

    def ensure_status(self, n: int) -> tuple[ctypes.Array[ctypes.c_uint8], memoryview]:
        if n > len(self.status_buf):
            if n > SB_MAX_BATCH_OUT:
                raise SpecBankError(SB_RC_LIMIT, f"status JSON {n} exceeds {SB_MAX_BATCH_OUT}")
            new_cap = min(SB_MAX_BATCH_OUT, max(n, len(self.status_buf) * 2))
            self.status_buf = (ctypes.c_uint8 * new_cap)()
            self.status_mv = memoryview(self.status_buf).cast("B")
        return self.status_buf, self.status_mv


class _FfiBackend:
    def __init__(
        self,
        root: str,
        state: str | None,
        pilots_dir: str | None,
        dll_path: str | os.PathLike[str] | None,
    ) -> None:
        self._ffi = FfiLibrary(dll_path)
        root_b = _encode_path_arg(root)
        state_b = _encode_path_arg(state)
        pilots_b = _encode_path_arg(pilots_dir)
        root_arr, root_len = bytes_to_u8_array(root_b)
        state_arr, state_len = bytes_to_u8_array(state_b)
        pilots_arr, pilots_len = bytes_to_u8_array(pilots_b)
        handle = int(
            self._ffi.lib.sb_open(
                root_arr,
                root_len,
                state_arr,
                state_len,
                pilots_arr,
                pilots_len,
            )
        )
        if handle == 0:
            self._ffi.raise_for_rc(SB_RC_HOST_ERR)
        self._handle_box = [handle]
        self._tls = threading.local()
        self._close_lock = threading.Lock()
        self._finalizer = weakref.finalize(
            self, _finalize_ffi_handle, self._ffi, self._handle_box
        )

    def _bufs(self) -> _ThreadBufs:
        b = getattr(self._tls, "bufs", None)
        if b is None:
            b = _ThreadBufs()
            self._tls.bufs = b
        return b

    def _handle(self) -> int:
        h = self._handle_box[0]
        if h == 0:
            raise SpecBankError(SB_RC_INVALID_HANDLE, "SpecBank client is closed")
        return h

    def eval(self, pilot: str, data: bytes, flags: int) -> EvalResult:
        h = self._handle()
        pilot_b = _encode_pilot(pilot)
        bufs = self._bufs()
        p_arr = bufs.pilot_arr(pilot_b)
        in_len = len(data)
        if in_len == 0:
            in_ptr = None
        else:
            in_buf, in_mv = bufs.ensure_in(in_len)
            in_mv[:in_len] = data
            in_ptr = in_buf

        written = ctypes.c_uint32(0)
        meta = SbEvalMeta()
        max_attempts = 4
        for attempt in range(max_attempts):
            out_buf = bufs.out_buf
            out_cap = len(out_buf)
            rc = int(
                self._ffi.lib.sb_eval(
                    h,
                    p_arr,
                    len(pilot_b),
                    in_ptr,
                    in_len,
                    out_buf,
                    out_cap,
                    flags,
                    ctypes.byref(written),
                    ctypes.byref(meta),
                )
            )
            if rc == SB_RC_SPACE:
                needed = int(written.value)
                if attempt + 1 >= max_attempts or needed <= out_cap:
                    raise SpecBankError(SB_RC_SPACE, "output buffer resize loop exceeded")
                bufs.ensure_out(needed)
                continue
            if rc != SB_RC_OK:
                self._ffi.raise_for_rc(rc)
            n_written = int(written.value)
            if n_written < 0 or n_written > out_cap:
                raise SpecBankWireError(
                    f"FFI sb_eval reported written={n_written} exceeding out_cap={out_cap}"
                )
            m = meta.to_dataclass()
            if m.outcome_kind == SB_OUTCOME_OK:
                if n_written != m.out_len:
                    raise SpecBankWireError(
                        f"FFI sb_eval written={n_written} != meta.out_len={m.out_len}"
                    )
                out_bytes = bufs.out_mv[:n_written].tobytes()
            else:
                if n_written != 0:
                    raise SpecBankWireError(
                        f"FFI sb_eval non-Ok outcome ({m.outcome_name}) reported non-zero written={n_written}"
                    )
                out_bytes = b""
            pilot_name = pilot if isinstance(pilot, str) else pilot.decode("utf-8", errors="replace")
            return EvalResult(meta=m, data=out_bytes, pilot=pilot_name)
        raise SpecBankError(SB_RC_SPACE, "output buffer resize loop exceeded")

    def eval_batch(self, pilot: str, items: Sequence[bytes | str], flags: int) -> BatchResult:
        h = self._handle()
        pilot_b = _encode_pilot(pilot)
        sbq1 = encode_sbq1(items)
        expected_count = _sbq1_expected_count(sbq1)
        bufs = self._bufs()
        p_arr = bufs.pilot_arr(pilot_b)
        in_len = len(sbq1)
        batch_in, batch_in_mv = bufs.ensure_batch_in(in_len)
        batch_in_mv[:in_len] = sbq1

        written = ctypes.c_uint32(0)
        max_attempts = 4
        for attempt in range(max_attempts):
            out_buf = bufs.batch_out_buf
            out_cap = len(out_buf)
            rc = int(
                self._ffi.lib.sb_eval_batch(
                    h,
                    p_arr,
                    len(pilot_b),
                    batch_in,
                    in_len,
                    flags,
                    out_buf,
                    out_cap,
                    ctypes.byref(written),
                )
            )
            if rc == SB_RC_SPACE:
                needed = int(written.value)
                if attempt + 1 >= max_attempts or needed <= out_cap:
                    raise SpecBankError(SB_RC_SPACE, "batch output buffer resize loop exceeded")
                bufs.ensure_batch_out(needed)
                continue
            if rc != SB_RC_OK:
                self._ffi.raise_for_rc(rc)
            n_written = int(written.value)
            if n_written < 0 or n_written > out_cap:
                raise SpecBankWireError(
                    f"FFI sb_eval_batch reported written={n_written} exceeding out_cap={out_cap}"
                )
            pilot_name = pilot if isinstance(pilot, str) else pilot.decode("utf-8", errors="replace")
            return _decode_sbr1_checked(
                bufs.batch_out_mv[:n_written],
                expected_count=expected_count,
                pilot=pilot_name,
            )
        raise SpecBankError(SB_RC_SPACE, "batch output buffer resize loop exceeded")

    def reload(self, pilot: str, force: bool) -> ReloadResult:
        h = self._handle()
        pilot_b = _encode_pilot(pilot)
        bufs = self._bufs()
        p_arr = bufs.pilot_arr(pilot_b)
        new_gen = ctypes.c_uint64(0)
        new_seq = ctypes.c_uint64(0)
        bank_pos = ctypes.c_uint8(0)
        verified = ctypes.c_uint8(0)
        rc = int(
            self._ffi.lib.sb_reload(
                h,
                p_arr,
                len(pilot_b),
                1 if force else 0,
                ctypes.byref(new_gen),
                ctypes.byref(new_seq),
                ctypes.byref(bank_pos),
                ctypes.byref(verified),
            )
        )
        if rc < 0:
            self._ffi.raise_for_rc(rc)
        if rc not in (0, 1):
            raise SpecBankWireError(f"bad sb_reload return code: {rc}")
        bp = int(bank_pos.value)
        ver = int(verified.value)
        if bp not in (0, 1):
            raise SpecBankWireError(f"bad sb_reload bank_pos: {bp}")
        if ver not in (0, 1):
            raise SpecBankWireError(f"bad sb_reload verified byte: {ver}")
        return ReloadResult(
            updated=(rc == 1),
            gen=int(new_gen.value),
            ledger_seq=int(new_seq.value),
            bank_pos=bp,
            verified=bool(ver),
        )

    def status(self, pilot: str) -> dict[str, Any]:
        h = self._handle()
        pilot_b = _encode_pilot(pilot)
        bufs = self._bufs()
        p_arr = bufs.pilot_arr(pilot_b)
        written = ctypes.c_uint32(0)
        max_attempts = 4
        for attempt in range(max_attempts):
            s_buf = bufs.status_buf
            s_cap = len(s_buf)
            rc = int(
                self._ffi.lib.sb_status_json(
                    h,
                    p_arr,
                    len(pilot_b),
                    s_buf,
                    s_cap,
                    ctypes.byref(written),
                )
            )
            if rc == SB_RC_SPACE:
                needed = int(written.value)
                if attempt + 1 >= max_attempts or needed <= s_cap:
                    raise SpecBankError(SB_RC_SPACE, "status JSON buffer resize loop exceeded")
                bufs.ensure_status(needed)
                continue
            if rc != SB_RC_OK:
                self._ffi.raise_for_rc(rc)
            n_written = int(written.value)
            if n_written < 0 or n_written > s_cap:
                raise SpecBankWireError(
                    f"FFI sb_status_json reported written={n_written} exceeding cap={s_cap}"
                )
            raw = bufs.status_mv[:n_written].tobytes().decode("utf-8")
            return json.loads(raw)
        raise SpecBankError(SB_RC_SPACE, "status JSON buffer resize loop exceeded")

    def close(self) -> None:
        with self._close_lock:
            self._finalizer()


_FatalInfo = tuple[str, int, str]


def _fatal_info_from_exc(exc: Exception) -> _FatalInfo:
    if isinstance(exc, SpecBankWireError):
        return ("wire", 0, str(exc))
    if isinstance(exc, SpecBankError):
        return ("error", exc.rc, exc.detail)
    return ("error", SB_RC_HOST_ERR, str(exc))


def _build_fatal_exc(info: _FatalInfo) -> Exception:
    kind, rc, detail = info
    if kind == "wire":
        return SpecBankWireError(detail)
    return SpecBankError(rc, detail)


def _read_exact_stream(
    proc: subprocess.Popen[bytes], n: int, stderr_chunks: list[bytes]
) -> bytes:
    stdout = proc.stdout
    if stdout is None:
        raise SpecBankError(SB_RC_INVALID_HANDLE, "IPC stdout closed")
    buf = bytearray(n)
    mv = memoryview(buf)
    got = 0
    while got < n:
        chunk = stdout.read(n - got)
        if not chunk:
            rc_code = proc.poll()
            detail = f"unexpected EOF from specbank serve (exit_code={rc_code})"
            if os.environ.get("SPECBANK_DEBUG_STDERR") == "1" and stderr_chunks:
                raw_tail = b"".join(stderr_chunks).decode("utf-8", errors="replace")
                safe_tail = "".join(
                    ch if ch >= " " and ch != "\x7f" else " " for ch in raw_tail
                ).strip()[:256]
                if safe_tail:
                    detail = f"{detail} (stderr={safe_tail!r})"
            raise SpecBankError(SB_RC_HOST_ERR, detail)
        mv[got : got + len(chunk)] = chunk
        got += len(chunk)
    return bytes(buf)


def _ipc_io_worker(
    req_q: queue.Queue[Any],
    proc: subprocess.Popen[bytes],
    stderr_chunks: list[bytes],
) -> None:
    """Disposable static I/O worker holding ZERO reference to _IpcBackend (V2-S1-05 & W8-S5-03).

    Isolates blocking stdin write / stdout read from caller threads so timeouts remain
    strictly bounded even if a helper spawns a grandchild that inherits stdout.
    """
    while True:
        item = req_q.get()
        if item is None:
            return
        op, req_id, frame, deadline, done_ev, result_box = item
        try:
            # W10-S2-02: Check absolute monotonic deadline BEFORE writing a single byte to stdin!
            if time.monotonic() > deadline:
                result_box.append(("err", ("error", SB_RC_HOST_ERR, f"IPC op={op} timed out before dispatch")))
                done_ev.set()
                return
            stdin = proc.stdin
            if stdin is None or stdin.closed:
                result_box.append(("err", ("error", SB_RC_INVALID_HANDLE, "IPC stdin closed")))
                done_ev.set()
                return
            try:
                _write_all(stdin, frame)
            except (OSError, ValueError) as exc:
                result_box.append(("err", ("error", SB_RC_HOST_ERR, f"IPC write failed: {exc}")))
                done_ev.set()
                return

            hdr = _read_exact_stream(proc, 24, stderr_chunks)
            resp_op, resp_flags, resp_id, resp_len, rc = decode_sbx1_header(hdr)
            if resp_flags != SBX_FLAG_RESP or resp_op != op or resp_id != req_id:
                raise SpecBankWireError(
                    f"SBX1 frame mismatch: got op={resp_op} flags={resp_flags} id={resp_id}, want op={op} id={req_id}"
                )
            if resp_len > SB_MAX_IPC_RESP_BODY:
                raise SpecBankError(
                    SB_RC_LIMIT, f"SBX1 response body {resp_len} exceeds {SB_MAX_IPC_RESP_BODY}"
                )
            resp_body = _read_exact_stream(proc, resp_len, stderr_chunks) if resp_len else b""
            result_box.append(("ok", rc, resp_body))
            done_ev.set()
            if op == SB_OP_CLOSE:
                return
        except Exception as exc:
            result_box.append(("err", _fatal_info_from_exc(exc)))
            done_ev.set()
            return


class _IpcBackend:
    """Crash-isolated binary SBX1 stdio transport over `specbank serve --stdio --binary`."""

    def __init__(
        self,
        root: str,
        state: str | None,
        pilots_dir: str | None,
        bin_path: str | os.PathLike[str] | None,
        *,
        timeout_s: float = _DEFAULT_IPC_TIMEOUT_S,
        startup_timeout_s: float = _DEFAULT_IPC_STARTUP_TIMEOUT_S,
    ) -> None:
        self._timeout_s = _validate_timeout_s(timeout_s, "timeout_s")
        self._startup_timeout_s = _validate_timeout_s(startup_timeout_s, "startup_timeout_s")
        exe = Path(bin_path).resolve() if bin_path is not None else default_bin_path()
        if not exe.is_file():
            raise FileNotFoundError(f"specbank binary not found: {exe}")
        if sys.platform != "win32" and not os.access(exe, os.X_OK):
            raise PermissionError(f"specbank binary is not executable: {exe}")
        argv = [str(exe), "--root", root]
        if state is not None:
            argv.extend(["--state", state])
        if pilots_dir is not None:
            argv.extend(["--pilots-dir", pilots_dir])
        argv.extend(["serve", "--stdio", "--binary"])

        creationflags = 0
        if sys.platform == "win32":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            bufsize=0,
            creationflags=creationflags,
        )
        self._proc_box: list[subprocess.Popen[bytes] | None] = [self._proc]
        self._req_q: queue.Queue[Any] = queue.Queue()
        self._lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._reap_lock = threading.Lock()
        # W8-S5-04: Store immutable (kind, rc, detail) only — never retain live Exception instances.
        self._fatal_info: _FatalInfo | None = None
        self._closing = False
        self._rpc_seq = 0
        self._active_rpc_token = 0
        self._active_done_ev: threading.Event | None = None
        self._next_id = 1
        self._stderr_chunks: list[bytes] = []
        self._stderr_thread = threading.Thread(
            target=_drain_stderr_stream,
            args=(self._proc.stderr, self._stderr_chunks),
            name="specbank-ipc-stderr",
            daemon=True,
        )
        self._stderr_thread.start()
        self._io_thread = threading.Thread(
            target=_ipc_io_worker,
            args=(self._req_q, self._proc, self._stderr_chunks),
            name="specbank-ipc-io",
            daemon=True,
        )
        self._io_thread.start()
        # Register finalizer immediately after worker/Popen so any init failure or GC reaps cleanly.
        self._finalizer = weakref.finalize(
            self, _finalize_ipc_proc, self._proc_box, self._req_q, self._io_thread
        )

        # Mandatory HELLO handshake bounded by startup_timeout_s; abort via kill/reap on failure.
        try:
            body = self._rpc(
                SB_OP_HELLO,
                _HELLO_REQ_HDR.pack(SB_EMBED_ABI_VERSION),
                timeout_s=self._startup_timeout_s,
            )
            if len(body) != 8:
                raise SpecBankWireError(f"bad HELLO response length: {len(body)}")
            abi_ver, _caps = _HELLO_RESP_HDR.unpack(body)
            if abi_ver != SB_EMBED_ABI_VERSION:
                raise SpecBankWireError(
                    f"IPC ABI version mismatch: expected {SB_EMBED_ABI_VERSION}, got {abi_ver}"
                )
        except Exception as exc:
            self._abort_channel(_fatal_info_from_exc(exc))
            raise

    def _abort_channel(self, fatal_info: _FatalInfo | None = None) -> None:
        """Invalidate the ordered IPC channel and kill/reap the helper outside self._lock.

        Safe to call from queued callers or close(). Retains cleanup ownership in _proc_box
        until proc.poll() is not None, wakes any in-flight waiter via _active_done_ev, and
        avoids closing stdout/stderr while a disposable I/O worker is blocked on an inherited pipe.
        """
        with self._state_lock:
            if self._fatal_info is None and fatal_info is not None:
                self._fatal_info = fatal_info
            ev = self._active_done_ev
        if ev is not None:
            ev.set()
        try:
            self._req_q.put_nowait(None)
        except Exception:
            pass
        with self._reap_lock:
            with self._state_lock:
                proc = self._proc_box[0]
            if proc is not None:
                # W10-S2-01: Kill and reap helper FIRST before closing busy pipes so Windows CRT
                # never blocks inside close() while the I/O worker is stuck in a stdin write.
                try:
                    if proc.poll() is None:
                        proc.kill()
                    if proc.poll() is None:
                        try:
                            proc.wait(timeout=1.0)
                        except subprocess.TimeoutExpired:
                            pass
                except Exception:
                    pass
                if proc.poll() is not None:
                    with self._state_lock:
                        self._proc_box[0] = None
                    if self._io_thread.is_alive():
                        self._io_thread.join(timeout=0.05)
                    if not self._io_thread.is_alive():
                        for stream in (proc.stdin, proc.stdout, proc.stderr):
                            if stream is not None and not stream.closed:
                                try:
                                    stream.close()
                                except Exception:
                                    pass

    def _current_fatal(self) -> _FatalInfo | None:
        with self._state_lock:
            return self._fatal_info

    def _rpc(
        self, op: int, body: bytes | bytearray, *, timeout_s: float | None = None
    ) -> bytes:
        eff_timeout = self._timeout_s if timeout_s is None else _validate_timeout_s(timeout_s, "timeout_s")
        deadline = time.monotonic() + eff_timeout

        with self._state_lock:
            if self._fatal_info is not None:
                raise _build_fatal_exc(self._fatal_info)
            if self._closing or self._proc_box[0] is None:
                raise SpecBankError(SB_RC_INVALID_HANDLE, "SpecBank IPC client is closed")

        wait_budget = max(0.0, deadline - time.monotonic())
        if not self._lock.acquire(timeout=wait_budget):
            timeout_info: _FatalInfo = (
                "error",
                SB_RC_HOST_ERR,
                f"IPC op={op} timed out after {eff_timeout:.3f}s waiting for channel",
            )
            self._abort_channel(timeout_info)
            raise _build_fatal_exc(timeout_info)

        try:
            with self._state_lock:
                if self._fatal_info is not None:
                    raise _build_fatal_exc(self._fatal_info)
                if self._closing or self._proc_box[0] is None:
                    raise SpecBankError(SB_RC_INVALID_HANDLE, "SpecBank IPC client is closed")

            req_id = self._next_id
            self._next_id += 1
            frame = encode_sbx1_frame(op, SBX_FLAG_REQ, req_id, 0, body)

            # W8-S5-02: Recompute remaining budget AFTER encoding the request frame.
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                timeout_info = (
                    "error",
                    SB_RC_HOST_ERR,
                    f"IPC op={op} timed out after {eff_timeout:.3f}s",
                )
                self._abort_channel(timeout_info)
                raise _build_fatal_exc(timeout_info)

            done_ev = threading.Event()
            result_box: list[Any] = []
            with self._state_lock:
                if self._fatal_info is not None:
                    raise _build_fatal_exc(self._fatal_info)
                if self._closing or self._proc_box[0] is None:
                    raise SpecBankError(SB_RC_INVALID_HANDLE, "SpecBank IPC client is closed")
                self._rpc_seq += 1
                rpc_token = self._rpc_seq
                self._active_rpc_token = rpc_token
                self._active_done_ev = done_ev

            self._req_q.put((op, req_id, frame, deadline, done_ev, result_box))
            # W8-S5-03 / W10-S2-02: Bounded wait against absolute monotonic deadline independent of pipe EOF.
            done_ev.wait(timeout=max(0.0, deadline - time.monotonic()))

            # W8-S5-02: Completion vs expiry compete ONCE under _state_lock with per-RPC token & deadline.
            now = time.monotonic()
            outcome_err: _FatalInfo | None = None
            with self._state_lock:
                if self._active_rpc_token == rpc_token:
                    self._active_rpc_token = 0
                    self._active_done_ev = None
                if self._fatal_info is not None:
                    outcome_err = self._fatal_info
                elif not result_box or now > deadline:
                    outcome_err = (
                        "error",
                        SB_RC_HOST_ERR,
                        f"IPC op={op} timed out after {eff_timeout:.3f}s",
                    )
                    self._fatal_info = outcome_err

            if outcome_err is not None:
                self._abort_channel(outcome_err)
                raise _build_fatal_exc(outcome_err)

            res = result_box[0]
            if res[0] == "err":
                err_info: _FatalInfo = res[1]
                self._abort_channel(err_info)
                raise _build_fatal_exc(err_info)

            _, rc, resp_body = res
            if rc < 0:
                msg = resp_body.decode("utf-8", errors="replace") if resp_body else ""
                raise SpecBankError(rc, msg)
            return resp_body
        finally:
            self._lock.release()

    def _kill_unclean(self) -> None:
        self._abort_channel(("error", SB_RC_INVALID_HANDLE, "SpecBank IPC client closed"))

    def eval(
        self, pilot: str, data: bytes, flags: int, *, timeout_s: float | None = None
    ) -> EvalResult:
        pilot_b = _encode_pilot(pilot)
        if len(data) > SB_MAX_SINGLE_IN:
            raise SpecBankError(
                SB_RC_LIMIT, f"input length {len(data)} exceeds {SB_MAX_SINGLE_IN}"
            )
        req = _EVAL_REQ_HDR.pack(len(pilot_b), flags, len(data)) + pilot_b + data
        resp = self._rpc(SB_OP_EVAL, req, timeout_s=timeout_s)
        if len(resp) < 64:
            raise SpecBankWireError(f"EVAL response too short: {len(resp)}")
        meta = decode_meta_bytes(memoryview(resp)[:64])
        payload = resp[64:]
        if meta.outcome_kind == SB_OUTCOME_OK:
            if len(payload) != meta.out_len:
                raise SpecBankWireError(
                    f"EVAL payload len {len(payload)} != meta.out_len {meta.out_len}"
                )
        elif payload:
            raise SpecBankWireError(
                f"EVAL non-Ok outcome carried {len(payload)} unexpected trailing bytes"
            )
        pilot_name = pilot if isinstance(pilot, str) else pilot.decode("utf-8", errors="replace")
        return EvalResult(meta=meta, data=payload, pilot=pilot_name)

    def eval_batch(
        self,
        pilot: str,
        items: Sequence[bytes | str],
        flags: int,
        *,
        timeout_s: float | None = None,
    ) -> BatchResult:
        pilot_b = _encode_pilot(pilot)
        sbq1 = encode_sbq1(items)
        expected_count = _sbq1_expected_count(sbq1)
        max_framed = SB_MAX_BATCH_IN - 6 - len(pilot_b)
        if len(sbq1) > max_framed:
            raise SpecBankError(
                SB_RC_LIMIT,
                f"SBQ1 framed payload {len(sbq1)} exceeds IPC limit {max_framed} bytes",
            )
        req = _BATCH_REQ_HDR.pack(len(pilot_b), flags) + pilot_b + sbq1
        resp = self._rpc(SB_OP_EVAL_BATCH, req, timeout_s=timeout_s)
        pilot_name = pilot if isinstance(pilot, str) else pilot.decode("utf-8", errors="replace")
        return _decode_sbr1_checked(resp, expected_count=expected_count, pilot=pilot_name)

    def reload(
        self, pilot: str, force: bool, *, timeout_s: float | None = None
    ) -> ReloadResult:
        pilot_b = _encode_pilot(pilot)
        req = _RELOAD_REQ_HDR.pack(len(pilot_b), 1 if force else 0, 0) + pilot_b
        resp = self._rpc(SB_OP_RELOAD, req, timeout_s=timeout_s)
        if len(resp) != 20:
            raise SpecBankWireError(f"RELOAD response must be 20 bytes, got {len(resp)}")
        updated, bank_pos, verified, status, gen, ledger_seq = _RELOAD_RESP_HDR.unpack(resp)
        if updated not in (0, 1) or verified not in (0, 1):
            raise SpecBankWireError(
                f"bad RELOAD bool bytes: updated={updated}, verified={verified}"
            )
        if bank_pos not in (0, 1):
            raise SpecBankWireError(f"bad RELOAD bank_pos: {bank_pos}")
        if status not in (0, 1, 2):
            raise SpecBankWireError(f"bad RELOAD status: {status}")
        return ReloadResult(
            updated=bool(updated),
            gen=gen,
            ledger_seq=ledger_seq,
            bank_pos=bank_pos,
            verified=bool(verified),
            status=status,
        )

    def status(self, pilot: str, *, timeout_s: float | None = None) -> dict[str, Any]:
        pilot_b = _encode_pilot(pilot)
        req = _STATUS_REQ_HDR.pack(len(pilot_b)) + pilot_b
        resp = self._rpc(SB_OP_STATUS, req, timeout_s=timeout_s)
        return json.loads(resp.decode("utf-8"))

    def close(self) -> None:
        acquired = self._lock.acquire(timeout=0.3)
        if not acquired:
            # A stalled RPC holds self._lock: mark closing and abort channel (wakes caller & reaps child).
            with self._state_lock:
                self._closing = True
            self._abort_channel(
                ("error", SB_RC_INVALID_HANDLE, "SpecBank IPC client closed while RPC in flight")
            )
            return
        detached_box: list[subprocess.Popen[bytes] | None] = [None]
        try:
            with self._state_lock:
                if self._closing:
                    return
                self._closing = True
                proc = self._proc_box[0]
            if (
                proc is not None
                and proc.poll() is None
                and proc.stdin is not None
                and not proc.stdin.closed
            ):
                req_id = self._next_id
                self._next_id += 1
                frame = encode_sbx1_frame(SB_OP_CLOSE, SBX_FLAG_REQ, req_id, 0, b"")
                done_ev = threading.Event()
                result_box: list[Any] = []
                with self._state_lock:
                    self._rpc_seq += 1
                    rpc_token = self._rpc_seq
                    self._active_rpc_token = rpc_token
                    self._active_done_ev = done_ev
                try:
                    close_deadline = time.monotonic() + 0.3
                    self._req_q.put((SB_OP_CLOSE, req_id, frame, close_deadline, done_ev, result_box))
                    done_ev.wait(timeout=max(0.0, close_deadline - time.monotonic()))
                except Exception:
                    pass
                finally:
                    with self._state_lock:
                        if self._active_rpc_token == rpc_token:
                            self._active_rpc_token = 0
                            self._active_done_ev = None
            # W8-S5-05: Retire channel & detach process under _state_lock BEFORE releasing self._lock!
            with self._state_lock:
                if self._fatal_info is None:
                    self._fatal_info = ("error", SB_RC_INVALID_HANDLE, "SpecBank IPC client is closed")
                detached_box[0] = self._proc_box[0]
                self._proc_box[0] = None
            try:
                self._req_q.put_nowait(None)
            except Exception:
                pass
        finally:
            self._lock.release()
        if detached_box[0] is not None:
            with self._reap_lock:
                _finalize_ipc_proc(detached_box, self._req_q, self._io_thread)
                if detached_box[0] is not None and detached_box[0].poll() is None:
                    # Retain ownership in _proc_box if somehow still unreaped
                    with self._state_lock:
                        if self._proc_box[0] is None:
                            self._proc_box[0] = detached_box[0]
        if self._proc_box[0] is None:
            self._finalizer.detach()


def _require_bool(val: Any, name: str) -> bool:
    if not isinstance(val, bool):
        raise TypeError(f"{name} must be a bool, got {type(val).__name__}")
    return val


class SpecBank:
    """Zero-dependency SpecBank v2 embedding client (Python 3.10+)."""

    def __init__(
        self,
        root: str | os.PathLike[str],
        state: str | os.PathLike[str] | None = None,
        pilots_dir: str | os.PathLike[str] | None = None,
        dll_path: str | os.PathLike[str] | None = None,
        bin_path: str | os.PathLike[str] | None = None,
        transport: str = "ffi",
        allow_degraded: bool = False,
        timeout_s: float = _DEFAULT_IPC_TIMEOUT_S,
        startup_timeout_s: float = _DEFAULT_IPC_STARTUP_TIMEOUT_S,
    ) -> None:
        if transport not in ("ffi", "ipc"):
            raise ValueError(f"transport must be 'ffi' or 'ipc', got {transport!r}")
        allow_degraded_b = _require_bool(allow_degraded, "allow_degraded")
        timeout_f = _validate_timeout_s(timeout_s, "timeout_s")
        startup_timeout_f = _validate_timeout_s(startup_timeout_s, "startup_timeout_s")
        root_s = _validate_path_arg(root, required=True, name="root")
        assert root_s is not None
        state_s = _validate_path_arg(state, required=False, name="state")
        pilots_s = _validate_path_arg(pilots_dir, required=False, name="pilots_dir")
        self.transport = transport
        self.allow_degraded = allow_degraded_b
        self.timeout_s = timeout_f
        self.startup_timeout_s = startup_timeout_f
        if transport == "ffi":
            self._backend: _FfiBackend | _IpcBackend = _FfiBackend(
                root_s, state_s, pilots_s, dll_path
            )
        else:
            self._backend = _IpcBackend(
                root_s,
                state_s,
                pilots_s,
                bin_path,
                timeout_s=timeout_f,
                startup_timeout_s=startup_timeout_f,
            )

    def _build_flags(
        self,
        *,
        canary: bool,
        warm: bool,
        auto_reload: bool,
        allow_degraded: bool | None,
    ) -> int:
        canary_b = _require_bool(canary, "canary")
        warm_b = _require_bool(warm, "warm")
        auto_reload_b = _require_bool(auto_reload, "auto_reload")
        effective_degraded = _require_bool(
            self.allow_degraded if allow_degraded is None else allow_degraded,
            "allow_degraded",
        )
        flags = 0
        if not canary_b:
            flags |= SB_FLAG_NO_CANARY
        if warm_b:
            flags |= SB_FLAG_WARM
        if auto_reload_b:
            flags |= SB_FLAG_AUTO_RELOAD
        if effective_degraded:
            flags |= SB_FLAG_ALLOW_DEGRADED
        return flags

    def eval(
        self,
        pilot: str,
        data: bytes | bytearray | memoryview | str,
        *,
        canary: bool = True,
        auto_reload: bool = False,
        allow_degraded: bool | None = None,
        timeout_s: float | None = None,
    ) -> EvalResult:
        eff_timeout = None if timeout_s is None else _validate_timeout_s(timeout_s, "timeout_s")
        raw = coerce_bytes(data)
        flags = self._build_flags(
            canary=canary,
            warm=False,
            auto_reload=auto_reload,
            allow_degraded=allow_degraded,
        )
        if isinstance(self._backend, _IpcBackend):
            return self._backend.eval(pilot, raw, flags, timeout_s=eff_timeout)
        return self._backend.eval(pilot, raw, flags)

    def eval_batch(
        self,
        pilot: str,
        items: Sequence[bytes | bytearray | memoryview | str],
        *,
        canary: bool = True,
        warm: bool = False,
        auto_reload: bool = False,
        allow_degraded: bool | None = None,
        timeout_s: float | None = None,
    ) -> BatchResult:
        eff_timeout = None if timeout_s is None else _validate_timeout_s(timeout_s, "timeout_s")
        flags = self._build_flags(
            canary=canary,
            warm=warm,
            auto_reload=auto_reload,
            allow_degraded=allow_degraded,
        )
        if isinstance(self._backend, _IpcBackend):
            return self._backend.eval_batch(pilot, items, flags, timeout_s=eff_timeout)
        return self._backend.eval_batch(pilot, items, flags)

    def reload(
        self,
        pilot: str,
        force: bool = False,
        *,
        timeout_s: float | None = None,
    ) -> ReloadResult:
        eff_timeout = None if timeout_s is None else _validate_timeout_s(timeout_s, "timeout_s")
        force_b = _require_bool(force, "force")
        if isinstance(self._backend, _IpcBackend):
            return self._backend.reload(pilot, force_b, timeout_s=eff_timeout)
        return self._backend.reload(pilot, force_b)

    def status(self, pilot: str, *, timeout_s: float | None = None) -> dict[str, Any]:
        eff_timeout = None if timeout_s is None else _validate_timeout_s(timeout_s, "timeout_s")
        if isinstance(self._backend, _IpcBackend):
            return self._backend.status(pilot, timeout_s=eff_timeout)
        return self._backend.status(pilot)

    def close(self) -> None:
        self._backend.close()

    def __enter__(self) -> SpecBank:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
