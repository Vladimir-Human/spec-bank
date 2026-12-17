# START_MODULE_CONTRACT
# Module: M-SDK-PY (sdk/python/specbank/_wire.py)
# Purpose: Zero-dependency binary wire codecs (SBQ1, SBR1, SBX1, SbEvalMeta) and strict pilot output
#   decoders (price48, hygiene32, swm24, shrinkflation) matching SpecBank v2 SPEC-V2.md §2.2-§2.4.
# Scope: Constants, SpecBankError hierarchy, dataclasses, checked LE struct packing/unpacking.
# Depends: Python 3.13 stdlib only (dataclasses, struct, typing).
# Links: M-SDK-PY, M-FFI, M-SERVE, R-SDK.python-ctypes-parity, R-SDK.one-snapshot-batch.
# END_MODULE_CONTRACT
# START_MODULE_MAP
# Constants (SB_EMBED_ABI_VERSION, SB_RC_*, SB_FLAG_*, SB_OUTCOME_*, SB_TRAP_*, SB_OP_*, limits)
# SpecBankError, SpecBankWireError
# EvalMeta, EvalResult, BatchSnapshot, BatchItem, BatchResult, ReloadResult
# encode_sbq1, decode_sbr1, decode_meta_bytes, encode_sbx1_frame, decode_sbx1_header
# decode_price48, decode_hygiene32, decode_swm24, decode_shrinkflation, decode_output
# END_MODULE_MAP

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Sequence

# START_BLOCK_CONSTANTS
SB_EMBED_ABI_VERSION = 1

# Return codes (int32)
SB_RC_OK = 0
SB_RC_NULL_PTR = -1
SB_RC_INVALID_HANDLE = -2
SB_RC_SPACE = -3
SB_RC_BAD_FORMAT = -4
SB_RC_LIMIT = -5
SB_RC_BAD_ARG = -6
SB_RC_NOT_READY = -7
SB_RC_INTEGRITY = -8
SB_RC_HOST_ERR = -9
SB_RC_PANIC = -99

RC_NAMES: dict[int, str] = {
    SB_RC_OK: "SB_RC_OK",
    SB_RC_NULL_PTR: "SB_RC_NULL_PTR",
    SB_RC_INVALID_HANDLE: "SB_RC_INVALID_HANDLE",
    SB_RC_SPACE: "SB_RC_SPACE",
    SB_RC_BAD_FORMAT: "SB_RC_BAD_FORMAT",
    SB_RC_LIMIT: "SB_RC_LIMIT",
    SB_RC_BAD_ARG: "SB_RC_BAD_ARG",
    SB_RC_NOT_READY: "SB_RC_NOT_READY",
    SB_RC_INTEGRITY: "SB_RC_INTEGRITY",
    SB_RC_HOST_ERR: "SB_RC_HOST_ERR",
    SB_RC_PANIC: "SB_RC_PANIC",
}

# Evaluation flags (uint32)
SB_FLAG_NO_CANARY = 1 << 0
SB_FLAG_WARM = 1 << 1
SB_FLAG_AUTO_RELOAD = 1 << 2
SB_FLAG_ALLOW_DEGRADED = 1 << 3
SB_KNOWN_FLAGS = 0x0F

# Outcome kinds (uint32)
SB_OUTCOME_OK = 1
SB_OUTCOME_SLOT_ERR = 2
SB_OUTCOME_TRAP = 3
SB_OUTCOME_ABI_VIOLATION = 4
SB_OUTCOME_HOST_REJECT = 5

OUTCOME_NAMES: dict[int, str] = {
    SB_OUTCOME_OK: "Ok",
    SB_OUTCOME_SLOT_ERR: "SlotErr",
    SB_OUTCOME_TRAP: "Trap",
    SB_OUTCOME_ABI_VIOLATION: "AbiViolation",
    SB_OUTCOME_HOST_REJECT: "HostReject",
}

# Trap kinds (uint32)
SB_TRAP_NONE = 0
SB_TRAP_FUEL_EXHAUSTED = 1
SB_TRAP_MEMORY_OOB = 2
SB_TRAP_INT_DIV_BY_ZERO = 3
SB_TRAP_INT_OVERFLOW = 4
SB_TRAP_UNREACHABLE = 5
SB_TRAP_STACK_OVERFLOW = 6
SB_TRAP_INTERRUPTED = 7
SB_TRAP_OTHER = 8

TRAP_NAMES: dict[int, str] = {
    SB_TRAP_NONE: "None",
    SB_TRAP_FUEL_EXHAUSTED: "FuelExhausted",
    SB_TRAP_MEMORY_OOB: "MemoryOob",
    SB_TRAP_INT_DIV_BY_ZERO: "IntDivByZero",
    SB_TRAP_INT_OVERFLOW: "IntOverflow",
    SB_TRAP_UNREACHABLE: "Unreachable",
    SB_TRAP_STACK_OVERFLOW: "StackOverflow",
    SB_TRAP_INTERRUPTED: "Interrupted",
    SB_TRAP_OTHER: "Other",
}

# Bank positions (uint8)
SB_BANK_A = 0
SB_BANK_B = 1

# Bank status (uint8)
SB_STATUS_HEALTHY = 0
SB_STATUS_DEGRADED = 1
SB_STATUS_DEGRADED_NEEDS_HEAL = 2

STATUS_NAMES: dict[int, str] = {
    SB_STATUS_HEALTHY: "HEALTHY",
    SB_STATUS_DEGRADED: "DEGRADED",
    SB_STATUS_DEGRADED_NEEDS_HEAL: "DEGRADED_NEEDS_HEAL",
}

# IPC SBX1 opcodes (uint16)
SB_OP_HELLO = 1
SB_OP_EVAL = 2
SB_OP_EVAL_BATCH = 3
SB_OP_RELOAD = 4
SB_OP_STATUS = 5
SB_OP_CLOSE = 6

SBX_FLAG_REQ = 0
SBX_FLAG_RESP = 1

# Hard limits (SPEC-V2.md §2.2-§2.3)
SB_MAX_PATH_BYTES = 4096
SB_MAX_PILOT_BYTES = 128
SB_MAX_SINGLE_IN = 1 * 1024 * 1024
SB_MAX_BATCH_ITEMS = 4096
SB_MAX_BATCH_IN = 16 * 1024 * 1024
SB_MAX_BATCH_OUT = 32 * 1024 * 1024
SB_MAX_IPC_REQ_BODY = 16 * 1024 * 1024
SB_MAX_IPC_RESP_BODY = 32 * 1024 * 1024
SB_MAX_OPEN_HANDLES = 64
SB_MAX_LAST_ERROR = 512

_META_STRUCT = struct.Struct("<IiIIQQQQQBBBBI")
_SBQ1_HDR_STRUCT = struct.Struct("<4sIII")
_U32_STRUCT = struct.Struct("<I")
_SBR1_HDR_STRUCT = struct.Struct("<4sIIBBBBQQ32s32s")
_SBR1_ITEM_STRUCT = struct.Struct("<IiIIQQQ")
_SBX1_HDR_STRUCT = struct.Struct("<4sHHQIi")
_PRICE48_STRUCT = struct.Struct("<BBBBIqqQqii")
_HYGIENE32_STRUCT = struct.Struct("<8I")
_SWM24_HDR_STRUCT = struct.Struct("<IIIIQ")
_SWM24_DESC_STRUCT = struct.Struct("<IIQHBBI")
_SHRINK48_STRUCT = struct.Struct("<BBBBHHIIQQQQ")
_SHRINK_SPAN_STRUCT = struct.Struct("<II")

assert _META_STRUCT.size == 64
assert _SBQ1_HDR_STRUCT.size == 16
assert _SBR1_HDR_STRUCT.size == 96
assert _SBR1_ITEM_STRUCT.size == 40
assert _SBX1_HDR_STRUCT.size == 24
assert _PRICE48_STRUCT.size == 48
assert _HYGIENE32_STRUCT.size == 32
assert _SWM24_HDR_STRUCT.size == 24
assert _SWM24_DESC_STRUCT.size == 24
assert _SHRINK48_STRUCT.size == 48
assert _SHRINK_SPAN_STRUCT.size == 8
# END_BLOCK_CONSTANTS


# START_BLOCK_TYPES
class SpecBankError(RuntimeError):
    """Error returned from SpecBank FFI or IPC transport."""

    def __init__(self, rc: int, message: str = "", err_code: int = 0) -> None:
        self.rc = int(rc)
        self.err_code = int(err_code)
        self.rc_name = RC_NAMES.get(self.rc, f"SB_RC({self.rc})")
        self.detail = message
        full = f"{self.rc_name} ({self.rc})"
        if self.err_code:
            full += f" [err_code={self.err_code}]"
        if message:
            full += f": {message}"
        super().__init__(full)


class SpecBankWireError(ValueError):
    """Strict wire format validation failure."""


@dataclass(frozen=True, slots=True)
class EvalMeta:
    outcome_kind: int
    slot_ret: int
    out_len: int
    trap_kind: int
    fuel_used: int
    fuel_budget: int
    elapsed_ns: int
    gen: int
    ledger_seq: int
    bank_pos: int
    verified: bool
    used_warm: bool
    status: int
    err_code: int

    @property
    def ok(self) -> bool:
        return self.outcome_kind == SB_OUTCOME_OK

    @property
    def bank_name(self) -> str:
        return "A" if self.bank_pos == SB_BANK_A else "B"

    @property
    def outcome_name(self) -> str:
        return OUTCOME_NAMES.get(self.outcome_kind, f"Unknown({self.outcome_kind})")

    @property
    def trap_name(self) -> str:
        return TRAP_NAMES.get(self.trap_kind, f"Unknown({self.trap_kind})")

    @property
    def status_name(self) -> str:
        return STATUS_NAMES.get(self.status, f"Unknown({self.status})")


@dataclass(frozen=True, slots=True)
class EvalResult:
    meta: EvalMeta
    data: bytes
    pilot: str | None = None

    @property
    def ok(self) -> bool:
        return self.meta.outcome_kind == SB_OUTCOME_OK

    @property
    def ret(self) -> int:
        return self.meta.slot_ret

    @property
    def out(self) -> bytes:
        return self.data

    def decode(
        self, pilot: str | None = None, raw_input: bytes | None = None
    ) -> dict[str, Any]:
        if not self.ok:
            raise SpecBankWireError(
                f"cannot decode non-Ok outcome ({self.meta.outcome_name}, ret={self.meta.slot_ret})"
            )
        target = pilot if pilot is not None else self.pilot
        if not target:
            raise SpecBankWireError("decode() requires a pilot name")
        return decode_output(target, self.data, raw_input=raw_input)


@dataclass(frozen=True, slots=True)
class BatchSnapshot:
    flags: int
    count: int
    bank_pos: int
    verified: bool
    used_warm: bool
    status: int
    gen: int
    ledger_seq: int
    wasm_sha256: bytes
    spec_sha256: bytes

    @property
    def bank_name(self) -> str:
        return "A" if self.bank_pos == SB_BANK_A else "B"

    @property
    def status_name(self) -> str:
        return STATUS_NAMES.get(self.status, f"Unknown({self.status})")

    @property
    def wasm_sha256_hex(self) -> str:
        return self.wasm_sha256.hex()

    @property
    def spec_sha256_hex(self) -> str:
        return self.spec_sha256.hex()


@dataclass(frozen=True, slots=True)
class BatchItem:
    outcome_kind: int
    slot_ret: int
    out_len: int
    trap_kind: int
    fuel_used: int
    fuel_budget: int
    elapsed_ns: int
    data: bytes
    pilot: str | None = None

    @property
    def ok(self) -> bool:
        return self.outcome_kind == SB_OUTCOME_OK

    @property
    def out(self) -> bytes:
        return self.data

    @property
    def outcome_name(self) -> str:
        return OUTCOME_NAMES.get(self.outcome_kind, f"Unknown({self.outcome_kind})")

    @property
    def trap_name(self) -> str:
        return TRAP_NAMES.get(self.trap_kind, f"Unknown({self.trap_kind})")

    def decode(
        self, pilot: str | None = None, raw_input: bytes | None = None
    ) -> dict[str, Any]:
        if not self.ok:
            raise SpecBankWireError(
                f"cannot decode non-Ok outcome ({self.outcome_name}, ret={self.slot_ret})"
            )
        target = pilot if pilot is not None else self.pilot
        if not target:
            raise SpecBankWireError("decode() requires a pilot name")
        return decode_output(target, self.data, raw_input=raw_input)


@dataclass(frozen=True, slots=True)
class BatchResult:
    snapshot: BatchSnapshot
    items: list[BatchItem]


@dataclass(frozen=True, slots=True)
class ReloadResult:
    updated: bool
    gen: int
    ledger_seq: int
    bank_pos: int
    verified: bool
    status: int | None = None

    @property
    def bank_name(self) -> str:
        return "A" if self.bank_pos == SB_BANK_A else "B"
# END_BLOCK_TYPES


# START_BLOCK_BATCH_AND_IPC_CODECS
def _as_byte_view(buf: bytes | bytearray | memoryview) -> memoryview:
    """Normalize any bytes-like buffer (including typed/non-B memoryviews) to a 1-D unsigned byte view."""
    mv = memoryview(buf)
    if mv.format == "B" and mv.ndim == 1 and mv.c_contiguous:
        return mv
    if mv.c_contiguous:
        return mv.cast("B")
    return memoryview(mv.tobytes())


def coerce_bytes(data: bytes | bytearray | memoryview | str) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytearray, memoryview)):
        return _as_byte_view(data).tobytes()
    raise TypeError(f"expected bytes-like or str, got {type(data).__name__}")


def build_validated_eval_meta(
    *,
    outcome_kind: int,
    slot_ret: int,
    out_len: int,
    trap_kind: int,
    fuel_used: int,
    fuel_budget: int,
    elapsed_ns: int,
    gen: int,
    ledger_seq: int,
    bank_pos: int,
    verified: int,
    used_warm: int,
    status: int,
    err_code: int,
) -> EvalMeta:
    if outcome_kind not in (
        SB_OUTCOME_OK,
        SB_OUTCOME_SLOT_ERR,
        SB_OUTCOME_TRAP,
        SB_OUTCOME_ABI_VIOLATION,
        SB_OUTCOME_HOST_REJECT,
    ):
        raise SpecBankWireError(f"bad SbEvalMeta outcome_kind: {outcome_kind}")
    if trap_kind not in TRAP_NAMES:
        raise SpecBankWireError(f"bad SbEvalMeta trap_kind: {trap_kind}")
    if outcome_kind == SB_OUTCOME_OK:
        if trap_kind != SB_TRAP_NONE or slot_ret != out_len:
            raise SpecBankWireError(
                f"inconsistent Ok SbEvalMeta: slot_ret={slot_ret}, out_len={out_len}, trap_kind={trap_kind}"
            )
    elif out_len != 0:
        raise SpecBankWireError(
            f"non-Ok SbEvalMeta has non-zero out_len={out_len}"
        )
    if bank_pos not in (SB_BANK_A, SB_BANK_B):
        raise SpecBankWireError(f"bad SbEvalMeta bank_pos: {bank_pos}")
    if verified not in (0, 1) or used_warm not in (0, 1):
        raise SpecBankWireError(
            f"bad SbEvalMeta bool bytes: verified={verified}, used_warm={used_warm}"
        )
    if status not in (SB_STATUS_HEALTHY, SB_STATUS_DEGRADED, SB_STATUS_DEGRADED_NEEDS_HEAL):
        raise SpecBankWireError(f"bad SbEvalMeta status: {status}")
    return EvalMeta(
        outcome_kind=outcome_kind,
        slot_ret=slot_ret,
        out_len=out_len,
        trap_kind=trap_kind,
        fuel_used=fuel_used,
        fuel_budget=fuel_budget,
        elapsed_ns=elapsed_ns,
        gen=gen,
        ledger_seq=ledger_seq,
        bank_pos=bank_pos,
        verified=bool(verified),
        used_warm=bool(used_warm),
        status=status,
        err_code=err_code,
    )


def decode_meta_bytes(buf: bytes | bytearray | memoryview) -> EvalMeta:
    mv = _as_byte_view(buf)
    if len(mv) != 64:
        raise SpecBankWireError(f"SbEvalMeta must be 64 bytes, got {len(mv)}")
    (
        outcome_kind,
        slot_ret,
        out_len,
        trap_kind,
        fuel_used,
        fuel_budget,
        elapsed_ns,
        gen,
        ledger_seq,
        bank_pos,
        verified,
        used_warm,
        status,
        err_code,
    ) = _META_STRUCT.unpack_from(mv, 0)
    return build_validated_eval_meta(
        outcome_kind=outcome_kind,
        slot_ret=slot_ret,
        out_len=out_len,
        trap_kind=trap_kind,
        fuel_used=fuel_used,
        fuel_budget=fuel_budget,
        elapsed_ns=elapsed_ns,
        gen=gen,
        ledger_seq=ledger_seq,
        bank_pos=bank_pos,
        verified=verified,
        used_warm=used_warm,
        status=status,
        err_code=err_code,
    )


def encode_sbq1(items: Sequence[bytes | bytearray | memoryview | str]) -> bytearray:
    """Encode items into SBQ1 batch request frame (SPEC-V2.md §2.3)."""
    count = len(items)
    if count < 1 or count > SB_MAX_BATCH_ITEMS:
        raise SpecBankError(
            SB_RC_LIMIT, f"batch count {count} out of range 1..={SB_MAX_BATCH_ITEMS}"
        )
    raw_items: list[bytes] = []
    total = 16
    for x in items:
        raw = coerce_bytes(x)
        total += 4 + len(raw)
        if total > SB_MAX_BATCH_IN:
            raise SpecBankError(
                SB_RC_LIMIT, f"SBQ1 batch exceeds {SB_MAX_BATCH_IN} bytes"
            )
        raw_items.append(raw)
    out = bytearray(total)
    _SBQ1_HDR_STRUCT.pack_into(out, 0, b"SBQ1", 0, count, 0)
    off = 16
    for raw in raw_items:
        n = len(raw)
        _U32_STRUCT.pack_into(out, off, n)
        off += 4
        if n:
            out[off : off + n] = raw
            off += n
    return out


def decode_sbr1(
    buf: bytes | bytearray | memoryview, *, pilot: str | None = None
) -> BatchResult:
    """Strictly decode an SBR1 batch response frame."""
    mv = _as_byte_view(buf)
    total = len(mv)
    if total < 96 or total > SB_MAX_BATCH_OUT:
        raise SpecBankWireError(f"invalid SBR1 size: {total}")
    (
        magic,
        flags,
        count,
        bank_pos,
        verified,
        used_warm,
        status,
        gen,
        ledger_seq,
        wasm_sha,
        spec_sha,
    ) = _SBR1_HDR_STRUCT.unpack_from(mv, 0)
    if magic != b"SBR1":
        raise SpecBankWireError(f"bad SBR1 magic: {magic!r}")
    if count < 1 or count > SB_MAX_BATCH_ITEMS:
        raise SpecBankWireError(f"bad SBR1 count: {count}")
    if bank_pos not in (SB_BANK_A, SB_BANK_B):
        raise SpecBankWireError(f"bad SBR1 bank_pos: {bank_pos}")
    if verified not in (0, 1) or used_warm not in (0, 1):
        raise SpecBankWireError(f"bad SBR1 boolean byte: verified={verified}, used_warm={used_warm}")
    if status not in (SB_STATUS_HEALTHY, SB_STATUS_DEGRADED, SB_STATUS_DEGRADED_NEEDS_HEAL):
        raise SpecBankWireError(f"bad SBR1 status: {status}")

    snap = BatchSnapshot(
        flags=flags,
        count=count,
        bank_pos=bank_pos,
        verified=bool(verified),
        used_warm=bool(used_warm),
        status=status,
        gen=gen,
        ledger_seq=ledger_seq,
        wasm_sha256=bytes(wasm_sha),
        spec_sha256=bytes(spec_sha),
    )

    items: list[BatchItem] = []
    off = 96
    for idx in range(count):
        if off + 40 > total:
            raise SpecBankWireError(f"truncated SBR1 item header at index {idx}")
        (
            outcome_kind,
            slot_ret,
            out_len,
            trap_kind,
            fuel_used,
            fuel_budget,
            elapsed_ns,
        ) = _SBR1_ITEM_STRUCT.unpack_from(mv, off)
        off += 40
        if outcome_kind not in (
            SB_OUTCOME_OK,
            SB_OUTCOME_SLOT_ERR,
            SB_OUTCOME_TRAP,
            SB_OUTCOME_ABI_VIOLATION,
            SB_OUTCOME_HOST_REJECT,
        ):
            raise SpecBankWireError(f"bad SBR1 item {idx} outcome_kind={outcome_kind}")
        if trap_kind not in TRAP_NAMES:
            raise SpecBankWireError(f"bad SBR1 item {idx} trap_kind={trap_kind}")
        if outcome_kind == SB_OUTCOME_OK:
            if trap_kind != SB_TRAP_NONE or slot_ret != out_len:
                raise SpecBankWireError(
                    f"inconsistent Ok SBR1 item {idx}: slot_ret={slot_ret}, out_len={out_len}, trap_kind={trap_kind}"
                )
            if off + out_len > total:
                raise SpecBankWireError(f"truncated SBR1 item payload at index {idx}")
            data = mv[off : off + out_len].tobytes()
            off += out_len
        else:
            if out_len != 0:
                raise SpecBankWireError(
                    f"non-Ok SBR1 item {idx} has non-zero out_len={out_len}"
                )
            data = b""
        items.append(
            BatchItem(
                outcome_kind=outcome_kind,
                slot_ret=slot_ret,
                out_len=out_len,
                trap_kind=trap_kind,
                fuel_used=fuel_used,
                fuel_budget=fuel_budget,
                elapsed_ns=elapsed_ns,
                data=data,
                pilot=pilot,
            )
        )
    if off != total:
        raise SpecBankWireError(f"trailing bytes in SBR1: consumed {off}, total {total}")
    return BatchResult(snapshot=snap, items=items)


def encode_sbx1_frame(op: int, flags: int, req_id: int, rc: int, body: bytes | bytearray) -> bytes:
    if len(body) > SB_MAX_IPC_REQ_BODY:
        raise SpecBankError(SB_RC_LIMIT, f"SBX1 request body exceeds {SB_MAX_IPC_REQ_BODY} bytes")
    hdr = _SBX1_HDR_STRUCT.pack(b"SBX1", op, flags, req_id, len(body), rc)
    return hdr + bytes(body)


def decode_sbx1_header(hdr: bytes | bytearray | memoryview) -> tuple[int, int, int, int, int]:
    mv = _as_byte_view(hdr)
    if len(mv) != 24:
        raise SpecBankWireError(f"SBX1 header must be 24 bytes, got {len(mv)}")
    magic, op, flags, req_id, body_len, rc = _SBX1_HDR_STRUCT.unpack_from(mv, 0)
    if magic != b"SBX1":
        raise SpecBankWireError(f"bad SBX1 magic: {magic!r}")
    return op, flags, req_id, body_len, rc
# END_BLOCK_BATCH_AND_IPC_CODECS


# START_BLOCK_PILOT_DECODERS
_PRICE_UNITS = {0: "none", 1: "g", 2: "ml", 3: "pcs"}
_PRICE_BASES = {0: "none", 1: "per_kg", 2: "per_l", 3: "per_pcs"}
_SWM_STATUSES = {
    0: "OK",
    1: "TRUNC",
    2: "MAGIC",
    3: "VER",
    4: "FLAGS",
    5: "TYPE",
    6: "LEN",
    7: "CRC",
    8: "REPLAY",
}


def decode_price48(b: bytes | bytearray | memoryview) -> dict[str, Any]:
    """Strict 48-byte LE decoder for ru-price-normalizer (mirrors src/pilot.rs::decode_price)."""
    mv = _as_byte_view(b)
    if len(mv) != 48:
        raise SpecBankWireError(f"price48: expected 48 bytes, got {len(mv)}")
    (
        ver,
        flags,
        unit,
        basis,
        pack_count,
        price_kop,
        old_kop,
        qty_milli,
        unit_price_kop,
        disc_claim_bp,
        disc_calc_bp,
    ) = _PRICE48_STRUCT.unpack_from(mv, 0)
    if ver != 1:
        raise SpecBankWireError(f"price48: bad ver {ver}")
    if (flags & ~0x07) != 0:
        raise SpecBankWireError(f"price48: reserved flag bits set: 0x{flags:02x}")
    if unit > 3 or basis > 3:
        raise SpecBankWireError(f"price48: bad unit={unit} basis={basis}")
    has_old = (flags & 0x01) != 0
    has_qty = (flags & 0x02) != 0
    has_claim = (flags & 0x04) != 0
    if not has_qty and (
        unit != 0 or basis != 0 or qty_milli != 0 or unit_price_kop != 0 or pack_count != 1
    ):
        raise SpecBankWireError("price48: absent qty fields not normalized")
    if not has_old and (old_kop != 0 or disc_calc_bp != 0):
        raise SpecBankWireError("price48: absent old price fields not zero")
    if not has_claim and disc_claim_bp != 0:
        raise SpecBankWireError("price48: absent claim field not zero")
    return {
        "ver": ver,
        "flags": flags,
        "has_old": has_old,
        "has_qty": has_qty,
        "has_claim": has_claim,
        "unit": _PRICE_UNITS[unit],
        "unit_code": unit,
        "basis": _PRICE_BASES[basis],
        "basis_code": basis,
        "pack_count": pack_count,
        "price_kop": price_kop,
        "old_kop": old_kop,
        "qty_milli": qty_milli,
        "unit_price_kop": unit_price_kop,
        "disc_claim_bp": disc_claim_bp,
        "disc_calc_bp": disc_calc_bp,
    }


def decode_hygiene32(b: bytes | bytearray | memoryview) -> dict[str, Any]:
    """Strict 32+N byte LE decoder for ru-text-hygiene (mirrors src/pilot.rs::decode_hygiene)."""
    mv = _as_byte_view(b)
    if len(mv) < 32:
        raise SpecBankWireError(f"hygiene32: expected >=32 bytes, got {len(mv)}")
    (
        clean_len,
        word_count,
        stripped_invisibles,
        normalized_spaces,
        normalized_punct,
        em_dash_count,
        homoglyph_words,
        homoglyph_chars,
    ) = _HYGIENE32_STRUCT.unpack_from(mv, 0)
    if clean_len != len(mv) - 32:
        raise SpecBankWireError(
            f"hygiene32: clean_len {clean_len} != tail len {len(mv) - 32}"
        )
    try:
        clean_utf8 = mv[32:].tobytes().decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SpecBankWireError(f"hygiene32: cleaned payload is not valid UTF-8: {exc}") from exc
    return {
        "clean_len": clean_len,
        "word_count": word_count,
        "stripped_invisibles": stripped_invisibles,
        "normalized_spaces": normalized_spaces,
        "normalized_punct": normalized_punct,
        "em_dash_count": em_dash_count,
        "homoglyph_words": homoglyph_words,
        "homoglyph_chars": homoglyph_chars,
        "clean_utf8": clean_utf8,
    }


def decode_swm24(
    b: bytes | bytearray | memoryview,
    *,
    raw_input: bytes | bytearray | memoryview | None = None,
) -> dict[str, Any]:
    """Strict 24+24*K byte LE decoder for swm-frame-codec (mirrors src/pilot.rs::decode_swm)."""
    mv = _as_byte_view(b)
    if len(mv) < 24 or (len(mv) - 24) % 24 != 0:
        raise SpecBankWireError(f"swm24: bad output len {len(mv)}")
    ver, status, frames_ok, err_off, last_seq = _SWM24_HDR_STRUCT.unpack_from(mv, 0)
    if ver != 1 or status > 8:
        raise SpecBankWireError(f"swm24: bad ver={ver} or status={status}")
    if frames_ok != (len(mv) - 24) // 24:
        raise SpecBankWireError(
            f"swm24: frames_ok {frames_ok} != descriptor count {(len(mv) - 24) // 24}"
        )
    if status == 0 and err_off != 0xFFFFFFFF:
        raise SpecBankWireError(
            f"swm24: status=0 requires err_off=0xFFFFFFFF, got {err_off}"
        )
    frames: list[dict[str, Any]] = []
    input_len = len(_as_byte_view(raw_input)) if raw_input is not None else None
    for idx in range(frames_ok):
        base = 24 + idx * 24
        payload_off, plen, seq, msg_type, flags, reserved, crc32 = (
            _SWM24_DESC_STRUCT.unpack_from(mv, base)
        )
        if reserved != 0 or (flags & 0xFC) != 0 or not (1 <= msg_type <= 64):
            raise SpecBankWireError(
                f"swm24: bad descriptor {idx} reserved={reserved} flags={flags} type={msg_type}"
            )
        if payload_off < 28:
            raise SpecBankWireError(
                f"swm24: descriptor {idx} payload_off={payload_off} < 28"
            )
        if input_len is not None and payload_off + plen + 4 > input_len:
            raise SpecBankWireError(
                f"swm24: descriptor {idx} slice [{payload_off}, {payload_off + plen}+4) exceeds input {input_len}"
            )
        frames.append(
            {
                "payload_off": payload_off,
                "plen": plen,
                "seq": seq,
                "msg_type": msg_type,
                "flags": flags,
                "crc32": f"{crc32:08x}",
            }
        )
    return {
        "ver": ver,
        "status": status,
        "status_name": _SWM_STATUSES[status],
        "frames_ok": frames_ok,
        "err_off": err_off,
        "last_seq": last_seq,
        "frames": frames,
    }


_SHRINK_FAMILIES = {0: "none", 1: "kg", 2: "l", 3: "pcs"}


def decode_shrinkflation(b: bytes | bytearray | memoryview) -> dict[str, Any]:
    """Strict 48+8*K byte LE decoder for custom-pilots/ru-unit-shrinkflation."""
    mv = _as_byte_view(b)
    if len(mv) < 48 or len(mv) > 48 + 512 * 8:
        raise SpecBankWireError(f"shrinkflation: bad output len {len(mv)}")
    (
        ver,
        flags,
        primary_family,
        family_order,
        span_count,
        reserved,
        cleaned_cp_len,
        invisibles_stripped,
        kg_micro,
        l_micro,
        pcs_micro,
        primary_qty_micro,
    ) = _SHRINK48_STRUCT.unpack_from(mv, 0)
    if ver != 1:
        raise SpecBankWireError(f"shrinkflation: bad ver {ver}")
    if reserved != 0:
        raise SpecBankWireError(f"shrinkflation: non-zero reserved {reserved}")
    if primary_family > 3:
        raise SpecBankWireError(f"shrinkflation: bad primary_family {primary_family}")
    if (family_order & 0xC0) != 0:
        raise SpecBankWireError(f"shrinkflation: reserved family_order bits set: 0x{family_order:02x}")
    if span_count > 512:
        raise SpecBankWireError(f"shrinkflation: span_count {span_count} > 512")
    expected_len = 48 + span_count * 8
    if len(mv) != expected_len:
        raise SpecBankWireError(
            f"shrinkflation: expected {expected_len} bytes for {span_count} spans, got {len(mv)}"
        )

    has_kg = (flags & 0x01) != 0
    has_l = (flags & 0x02) != 0
    has_pcs = (flags & 0x04) != 0
    ambig_kg = (flags & 0x08) != 0
    ambig_l = (flags & 0x10) != 0
    ambig_pcs = (flags & 0x20) != 0
    has_multipack = (flags & 0x40) != 0
    had_invisibles = (flags & 0x80) != 0

    if (has_kg and ambig_kg) or (has_l and ambig_l) or (has_pcs and ambig_pcs):
        raise SpecBankWireError(f"shrinkflation: HAS_* and AMBIG_* overlap in flags 0x{flags:02x}")
    if has_kg != (kg_micro > 0) or has_l != (l_micro > 0) or has_pcs != (pcs_micro > 0):
        raise SpecBankWireError("shrinkflation: HAS_* flag disagrees with *_micro > 0")
    if had_invisibles != (invisibles_stripped > 0):
        raise SpecBankWireError("shrinkflation: HAD_INVISIBLES disagrees with invisibles_stripped > 0")

    expected_primary = {0: 0, 1: kg_micro, 2: l_micro, 3: pcs_micro}[primary_family]
    if primary_qty_micro != expected_primary:
        raise SpecBankWireError(
            f"shrinkflation: primary_qty_micro {primary_qty_micro} != expected {expected_primary}"
        )

    order_slots = [
        family_order & 0x03,
        (family_order >> 2) & 0x03,
        (family_order >> 4) & 0x03,
    ]
    family_order_names = [_SHRINK_FAMILIES[c] for c in order_slots if c != 0]

    spans: list[tuple[int, int]] = []
    for idx in range(span_count):
        start_cp, end_cp = _SHRINK_SPAN_STRUCT.unpack_from(mv, 48 + idx * 8)
        if not (start_cp < end_cp <= cleaned_cp_len):
            raise SpecBankWireError(
                f"shrinkflation: invalid span {idx}: [{start_cp}, {end_cp}) vs cleaned_cp_len={cleaned_cp_len}"
            )
        spans.append((start_cp, end_cp))

    return {
        "ver": ver,
        "flags": flags,
        "has_kg": has_kg,
        "has_l": has_l,
        "has_pcs": has_pcs,
        "ambig_kg": ambig_kg,
        "ambig_l": ambig_l,
        "ambig_pcs": ambig_pcs,
        "has_multipack": has_multipack,
        "had_invisibles": had_invisibles,
        "primary_family": _SHRINK_FAMILIES[primary_family],
        "primary_family_code": primary_family,
        "family_order": family_order,
        "family_order_names": family_order_names,
        "span_count": span_count,
        "cleaned_cp_len": cleaned_cp_len,
        "invisibles_stripped": invisibles_stripped,
        "kg_micro": kg_micro,
        "l_micro": l_micro,
        "pcs_micro": pcs_micro,
        "primary_qty_micro": primary_qty_micro,
        "spans": spans,
    }


def decode_output(
    pilot: str,
    b: bytes | bytearray | memoryview,
    *,
    raw_input: bytes | bytearray | memoryview | None = None,
) -> dict[str, Any]:
    if pilot in ("ru-price-normalizer", "price48"):
        return decode_price48(b)
    if pilot in ("ru-text-hygiene", "hygiene32"):
        return decode_hygiene32(b)
    if pilot in ("swm-frame-codec", "swm24"):
        return decode_swm24(b, raw_input=raw_input)
    if pilot in ("ru-unit-shrinkflation", "shrinkflation"):
        return decode_shrinkflation(b)
    raise SpecBankWireError(f"no built-in wire decoder for pilot {pilot!r}")
# END_BLOCK_PILOT_DECODERS
