#!/usr/bin/env python3
# START_MODULE_CONTRACT
# Module: M-SDK-PY-TEST (tests/sdk_python.py)
# Purpose: Comprehensive end-to-end and security red-check test suite for the zero-dependency
#   Python 3.13 SpecBank v2 SDK (`sdk/python/specbank` + `specbank_ffi.dll`).
# Scope: Verifies SbEvalMeta layout, all 3 pilots golden parity, embedded NUL safety,
#   SBQ1/SBR1 batch F-mode vs W-mode parity + 1000-item throughput, SB_RC_SPACE resize,
#   DEGRADED admission gate vs allow_degraded, Bank A->B hot-reload & rollback monotonicity,
#   SB_FLAG_AUTO_RELOAD tamper fail-closed + cache eviction, sanitized sb_last_error,
#   raw FFI pointer/overlap/flag/handle/path security checks, read-only FS check,
#   multi-threaded safety, and optional IPC transport parity.
# Depends: Python 3.13 stdlib, target/release/specbank(.exe), target/release/specbank_ffi.dll.
# Links: M-SDK-PY, M-FFI, M-RUNTIME, R-SDK.python-ctypes-parity, R-SDK.cabi-soundness,
#   R-SDK.one-snapshot-batch, R-SDK.live-reload-monotonic, R-SDK.read-only-runtime.
# END_MODULE_CONTRACT

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))

import specbank  # noqa: E402
from specbank import (  # noqa: E402
    FfiLibrary,
    SB_BANK_A,
    SB_BANK_B,
    SB_EMBED_ABI_VERSION,
    SB_FLAG_ALLOW_DEGRADED,
    SB_FLAG_AUTO_RELOAD,
    SB_FLAG_NO_CANARY,
    SB_FLAG_WARM,
    SB_OUTCOME_HOST_REJECT,
    SB_OUTCOME_OK,
    SB_OUTCOME_SLOT_ERR,
    SB_RC_BAD_ARG,
    SB_RC_BAD_FORMAT,
    SB_RC_HOST_ERR,
    SB_RC_INTEGRITY,
    SB_RC_INVALID_HANDLE,
    SB_RC_LIMIT,
    SB_RC_NOT_READY,
    SB_RC_NULL_PTR,
    SB_RC_OK,
    SB_RC_SPACE,
    SB_STATUS_HEALTHY,
    SbEvalMeta,
    SpecBank,
    SpecBankError,
    decode_hygiene32,
    decode_price48,
    decode_shrinkflation,
    decode_swm24,
    encode_sbq1,
    SpecBankWireError,
    verify_meta_layout,
)

PILOTS = ("ru-price-normalizer", "ru-text-hygiene", "swm-frame-codec")


def find_specbank_bin() -> Path:
    exe = "specbank.exe" if sys.platform == "win32" else "specbank"
    p = REPO_ROOT / "target" / "release" / exe
    if not p.is_file():
        raise FileNotFoundError(f"missing release binary: {p}")
    return p


def find_dll_path() -> Path:
    from specbank._ffi import _default_lib_name

    p = REPO_ROOT / "target" / "release" / _default_lib_name()
    if not p.is_file():
        raise FileNotFoundError(f"missing release FFI library: {p}")
    return p


def run_cli(bin_path: Path, state_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    cmd = [str(bin_path), "--root", str(REPO_ROOT), "--state", str(state_dir), *args]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"CLI failed (rc={proc.returncode}): {' '.join(cmd)}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def _assert_no_raw_home_paths(obj: object) -> None:
    if isinstance(obj, str):
        for pat in ("C:\\Users\\", "C:/Users/", "/Users/", "/home/"):
            assert pat not in obj, f"raw home path prefix {pat!r} leaked in string: {obj!r}"
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_raw_home_paths(k)
            _assert_no_raw_home_paths(v)
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_raw_home_paths(item)


def load_golden_vectors(pilot: str) -> list[tuple[str, bytes, int, bytes]]:
    path = REPO_ROOT / "pilots" / pilot / "golden.jsonl"
    vectors: list[tuple[str, bytes, int, bytes]] = []
    for raw_line in path.read_text(encoding="utf-8").split("\n"):
        line = raw_line.rstrip("\r").strip()
        if not line:
            continue
        rec = json.loads(line)
        if "in_hex" in rec and rec["in_hex"] is not None:
            inp = bytes.fromhex(rec["in_hex"])
        else:
            inp = rec["in_utf8"].encode("utf-8")
        ret = int(rec["ret"])
        out = bytes.fromhex(rec["out_hex"]) if rec.get("out_hex") else b""
        vectors.append((rec["id"], inp, ret, out))
    assert vectors, f"no golden vectors for {pilot}"
    return vectors


def snapshot_tree(root: Path) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        st = p.stat()
        snap[rel] = (st.st_size, st.st_mtime_ns)
    return snap


def test_abi_and_static_guards(dll_path: Path) -> None:
    verify_meta_layout()
    assert ctypes.sizeof(SbEvalMeta) == 64
    assert ctypes.alignment(SbEvalMeta) == 8

    # Static guard: zero c_char_p in Python FFI binding
    ffi_src = (REPO_ROOT / "sdk" / "python" / "specbank" / "_ffi.py").read_text(encoding="utf-8")
    assert "c_char_p" not in ffi_src, "sdk/python/specbank/_ffi.py MUST NOT use c_char_p"

    ffi = FfiLibrary(dll_path)
    assert int(ffi.lib.sb_embed_abi_version()) == SB_EMBED_ABI_VERSION

    # Shrinkflation 48+8*K LE wire decoder strict checks
    import struct
    good_shrink = struct.pack(
        "<BBBBHHIIQQQQII",
        1, 0xC1, 1, 0x01, 1, 0, 12, 2, 450_000, 0, 0, 450_000, 6, 11
    )
    ds = decode_shrinkflation(good_shrink)
    assert ds["primary_family"] == "kg" and ds["kg_micro"] == 450_000
    assert ds["has_kg"] and ds["has_multipack"] and ds["had_invisibles"]
    assert ds["spans"] == [(6, 11)]
    # Red-check: HAS_KG + AMBIG_KG overlap rejected
    bad_shrink = struct.pack("<BBBBHHIIQQQQ", 1, 0x09, 1, 0x01, 0, 0, 10, 0, 450_000, 0, 0, 450_000)
    try:
        decode_shrinkflation(bad_shrink)
        raise AssertionError("expected SpecBankWireError on HAS_KG|AMBIG_KG")
    except SpecBankWireError:
        pass
    print("[PASS] test_abi_and_static_guards")


def test_golden_parity_and_decoders(state_dir: Path, dll_path: Path) -> None:
    with SpecBank(REPO_ROOT, state=state_dir, dll_path=dll_path, transport="ffi") as sb:
        for pilot in PILOTS:
            vectors = load_golden_vectors(pilot)
            for vec_id, inp, want_ret, want_out in vectors:
                res = sb.eval(pilot, inp)
                assert res.meta.gen == 1, f"{pilot}:{vec_id} gen={res.meta.gen}"
                assert res.meta.bank_pos == SB_BANK_A
                assert res.meta.verified is True
                assert res.meta.used_warm is False
                assert res.meta.status == SB_STATUS_HEALTHY
                if want_ret >= 0:
                    assert res.meta.outcome_kind == SB_OUTCOME_OK, f"{pilot}:{vec_id} got {res.meta}"
                    assert res.meta.slot_ret == want_ret
                    assert res.meta.out_len == len(want_out)
                    assert res.data == want_out, f"{pilot}:{vec_id} output byte mismatch"
                    assert res.meta.fuel_used > 0
                    decoded = res.decode(pilot, raw_input=inp)
                    assert isinstance(decoded, dict)
                else:
                    assert res.meta.outcome_kind == SB_OUTCOME_SLOT_ERR, f"{pilot}:{vec_id} got {res.meta}"
                    assert res.meta.slot_ret == want_ret
                    assert res.data == b""

        # Explicit vertical check from sdk-cabi.md §6.1
        sample = "Молоко 1\u202f299,90 ₽ / 450 г (было 1 599 ₽)"
        r = sb.eval("ru-price-normalizer", sample)
        assert r.ok and len(r.data) == 48
        d = decode_price48(r.data)
        assert d["price_kop"] == 129990, d
        assert d["unit_price_kop"] == 288867, d
        # V2-S1-07: Typed memoryview(.cast('I')) MUST measure bytes, not elements
        assert decode_price48(memoryview(r.data).cast("I")) == d

        # Edge cases: empty input, invalid UTF-8, 4097-B price, 131073-B HostReject
        r_empty = sb.eval("ru-text-hygiene", b"")
        assert r_empty.ok
        dh = decode_hygiene32(r_empty.data)
        assert dh["clean_len"] == 0 and dh["clean_utf8"] == ""
        assert decode_hygiene32(memoryview(r_empty.data).cast("I")) == dh

        r_bad_utf8 = sb.eval("ru-text-hygiene", b"\xff\xfe")
        assert r_bad_utf8.meta.outcome_kind == SB_OUTCOME_SLOT_ERR
        assert r_bad_utf8.meta.slot_ret == -4

        r_long_price = sb.eval("ru-price-normalizer", b"a" * 4097)
        assert r_long_price.meta.outcome_kind == SB_OUTCOME_SLOT_ERR
        assert r_long_price.meta.slot_ret == -5

        r_too_big = sb.eval("ru-price-normalizer", b"a" * 131073)
        assert r_too_big.meta.outcome_kind == SB_OUTCOME_HOST_REJECT
        assert r_too_big.data == b""

        # Embedded NUL safety on SWM binary stream + typed memoryview check
        swm_vectors = load_golden_vectors("swm-frame-codec")
        nul_vec = next(v for v in swm_vectors if b"\x00" in v[1] and v[2] >= 0)
        r_swm = sb.eval("swm-frame-codec", nul_vec[1])
        assert r_swm.ok and r_swm.data == nul_vec[3]
        ds = decode_swm24(r_swm.data, raw_input=nul_vec[1])
        assert ds["ver"] == 1
        assert decode_swm24(memoryview(r_swm.data).cast("I"), raw_input=memoryview(nul_vec[1])) == ds

        # V2-S1-06: Pilot length > 128 -> SB_RC_LIMIT (-5); empty -> SB_RC_BAD_ARG (-6)
        try:
            sb.eval("a" * 129, b"x")
            raise AssertionError("expected SB_RC_LIMIT for 129-byte pilot")
        except SpecBankError as exc:
            assert exc.rc == SB_RC_LIMIT, f"expected SB_RC_LIMIT, got {exc}"
        try:
            sb.eval("", b"x")
            raise AssertionError("expected SB_RC_BAD_ARG for empty pilot")
        except SpecBankError as exc:
            assert exc.rc == SB_RC_BAD_ARG, f"expected SB_RC_BAD_ARG, got {exc}"

        # Read-only status JSON check (no raw home paths in any decoded string)
        st = sb.status("ru-price-normalizer")
        assert st["pilot"] == "ru-price-normalizer"
        assert st["gen"] == 1
        assert st["verified"] is True
        _assert_no_raw_home_paths(st)
    print("[PASS] test_golden_parity_and_decoders")


def test_batch_1000_parity_and_throughput(state_dir: Path, dll_path: Path) -> None:
    vectors = load_golden_vectors("ru-price-normalizer")
    base_inputs = [v[1] for v in vectors]
    items = [base_inputs[i % len(base_inputs)] for i in range(1000)]

    with SpecBank(REPO_ROOT, state=state_dir, dll_path=dll_path, transport="ffi") as sb:
        t0 = time.perf_counter()
        res_f = sb.eval_batch("ru-price-normalizer", items, canary=True, warm=False)
        dt_f = time.perf_counter() - t0

        t1 = time.perf_counter()
        res_w = sb.eval_batch("ru-price-normalizer", items, canary=True, warm=True)
        dt_w = time.perf_counter() - t1

        assert res_f.snapshot.count == 1000
        assert len(res_f.items) == 1000
        assert res_f.snapshot.verified is True
        assert res_f.snapshot.used_warm is False
        assert res_w.snapshot.count == 1000
        assert len(res_w.items) == 1000
        assert res_w.snapshot.verified is True
        assert res_w.snapshot.used_warm is True
        assert res_f.snapshot.gen == res_w.snapshot.gen == 1
        assert res_f.snapshot.ledger_seq == res_w.snapshot.ledger_seq
        assert res_f.snapshot.wasm_sha256 == res_w.snapshot.wasm_sha256
        assert len(res_f.snapshot.wasm_sha256) == 32
        assert len(res_f.snapshot.spec_sha256) == 32

        for idx, (a, b) in enumerate(zip(res_f.items, res_w.items, strict=True)):
            _vid, _vin, exp_ret, exp_out = vectors[idx % len(vectors)]
            exp_kind = SB_OUTCOME_OK if exp_ret >= 0 else SB_OUTCOME_SLOT_ERR
            assert a.outcome_kind == b.outcome_kind == exp_kind, f"idx={idx}"
            assert a.slot_ret == b.slot_ret == exp_ret, f"idx={idx}"
            assert a.data == b.data == (exp_out if exp_ret >= 0 else b""), f"idx={idx}"
            assert a.fuel_used == b.fuel_used, f"idx={idx}"

        # V2-S1-16: Force SB_RC_SPACE batch auto-resize retry loop inside _FfiBackend.eval_batch
        bufs = sb._backend._bufs()
        bufs.batch_out_buf = (ctypes.c_uint8 * 64)()
        bufs.batch_out_mv = memoryview(bufs.batch_out_buf).cast("B")
        res_resized = sb.eval_batch("ru-price-normalizer", items[:32], canary=True, warm=True)
        assert len(bufs.batch_out_buf) >= 96 + 32 * 40, "batch_out_buf must have auto-resized"
        assert [x.data for x in res_resized.items] == [x.data for x in res_w.items[:32]]

        us_f = (dt_f * 1e6) / 1000.0
        us_w = (dt_w * 1e6) / 1000.0
        print(f"[PASS] test_batch_1000_parity_and_throughput (F={us_f:.2f} us/item, W={us_w:.2f} us/item)")


def test_readonly_filesystem_invariant(state_dir: Path, dll_path: Path) -> None:
    # Remove .lock if present so we prove FFI NEVER creates .lock or mutates state/
    for pilot in PILOTS:
        lock_file = state_dir / pilot / ".lock"
        if lock_file.exists():
            lock_file.unlink()
    before = snapshot_tree(state_dir)
    with SpecBank(REPO_ROOT, state=state_dir, dll_path=dll_path, transport="ffi") as sb:
        for pilot in PILOTS:
            st = sb.status(pilot)
            assert st["verified"] is True
            r = sb.eval(pilot, b"100 \xe2\x82\xbd" if pilot == "ru-price-normalizer" else b"hello")
            assert r.meta.gen == 1
            sb.reload(pilot, force=True)
    after = snapshot_tree(state_dir)
    assert before == after, f"read-only invariant violated!\nbefore={before}\nafter={after}"
    print("[PASS] test_readonly_filesystem_invariant")


def test_degraded_admission_and_live_reload(bin_path: Path, dll_path: Path, tmp_root: Path) -> None:
    # 1. Faulty init -> default MUST reject with SB_RC_NOT_READY, allow_degraded forces F-mode
    faulty_state = tmp_root / "state_faulty"
    run_cli(bin_path, faulty_state, "init", "ru-price-normalizer", "--from", "faulty")

    with SpecBank(REPO_ROOT, state=faulty_state, dll_path=dll_path, allow_degraded=False) as sb:
        try:
            sb.eval("ru-price-normalizer", "Молоко 100 ₽")
            raise AssertionError("expected SB_RC_NOT_READY on faulty bank")
        except SpecBankError as exc:
            assert exc.rc == SB_RC_NOT_READY, f"expected SB_RC_NOT_READY, got {exc}"

    with SpecBank(REPO_ROOT, state=faulty_state, dll_path=dll_path, allow_degraded=True) as sb:
        res = sb.eval("ru-price-normalizer", "Молоко 100 ₽")
        assert res.meta.verified is False
        assert res.meta.used_warm is False
        assert res.meta.status != SB_STATUS_HEALTHY
        # Even if warm=True is passed, unverified bank MUST force F-mode!
        bres = sb.eval_batch("ru-price-normalizer", ["Молоко 100 ₽", "Хлеб 50 ₽"], warm=True)
        assert bres.snapshot.verified is False
        assert bres.snapshot.used_warm is False

    # 2. Live A -> fault B (revokes admission!) -> rollback A (restores gen=3 verified!)
    reload_state = tmp_root / "state_reload"
    run_cli(bin_path, reload_state, "init", "ru-price-normalizer", "--from", "good")
    with SpecBank(REPO_ROOT, state=reload_state, dll_path=dll_path, allow_degraded=False) as sb:
        r1 = sb.eval("ru-price-normalizer", "Молоко 100 ₽")
        assert r1.ok and r1.meta.gen == 1 and r1.meta.bank_pos == SB_BANK_A and r1.meta.verified

        rel_noop = sb.reload("ru-price-normalizer", force=False)
        assert rel_noop.updated is False and rel_noop.gen == 1

        # Owner installs faulty into B and swaps (gen=2, DEGRADED_NEEDS_HEAL)
        run_cli(bin_path, reload_state, "fault", "ru-price-normalizer")
        rel_b = sb.reload("ru-price-normalizer", force=False)
        assert rel_b.updated is True and rel_b.gen == 2 and rel_b.bank_pos == SB_BANK_B and rel_b.verified is False

        # Admission must now be revoked for default allow_degraded=False!
        try:
            sb.eval("ru-price-normalizer", "Молоко 100 ₽")
            raise AssertionError("expected SB_RC_NOT_READY after fault swap to B")
        except SpecBankError as exc:
            assert exc.rc == SB_RC_NOT_READY, f"expected SB_RC_NOT_READY, got {exc}"

        # Owner rolls back to verified Bank A (gen=3, HEALTHY)
        run_cli(bin_path, reload_state, "rollback", "ru-price-normalizer")
        rel_a = sb.reload("ru-price-normalizer", force=False)
        assert rel_a.updated is True and rel_a.gen == 3 and rel_a.bank_pos == SB_BANK_A and rel_a.verified is True

        r3 = sb.eval("ru-price-normalizer", "Молоко 100 ₽")
        assert r3.ok and r3.meta.gen == 3 and r3.meta.bank_pos == SB_BANK_A and r3.meta.verified

        # W7-S4-03: Identify active Bank A explicitly via head.json (never sorted(glob)[0]),
        # verify initial SHA-256 digests, isolate head-only refresh, test standby B separately,
        # and then verify active Bank A tamper fails closed SB_RC_INTEGRITY + evicts cache.
        head_file = reload_state / "ru-price-normalizer" / "head.json"
        head_bytes = head_file.read_bytes()
        head_doc = json.loads(head_bytes.decode("utf-8"))
        assert head_doc["active"] == "A", f"expected head.active=='A', got {head_doc['active']!r}"
        assert head_doc["gen"] == 3, f"expected head.gen==3, got {head_doc['gen']!r}"
        bank_a_sha = head_doc["banks"]["A"]["wasm_sha256"]
        bank_b_sha = head_doc["banks"]["B"]["wasm_sha256"]
        assert bank_a_sha and bank_b_sha and bank_a_sha != bank_b_sha

        banks_dir = reload_state / "ru-price-normalizer" / "banks"
        bank_a_wasm = banks_dir / f"{bank_a_sha}.wasm"
        bank_b_wasm = banks_dir / f"{bank_b_sha}.wasm"
        assert bank_a_wasm.is_file() and bank_b_wasm.is_file()
        bank_a_orig = bank_a_wasm.read_bytes()
        bank_b_orig = bank_b_wasm.read_bytes()
        assert hashlib.sha256(bank_a_orig).hexdigest() == bank_a_sha
        assert hashlib.sha256(bank_b_orig).hexdigest() == bank_b_sha

        # 2a. Control: head-only whitespace change (both banks intact) MUST refresh cleanly.
        head_file.write_bytes(head_bytes + b" ")
        r_head_only = sb.eval("ru-price-normalizer", "Молоко 100 ₽", auto_reload=True)
        assert (
            r_head_only.ok
            and r_head_only.meta.gen == 3
            and r_head_only.meta.bank_pos == SB_BANK_A
            and r_head_only.meta.verified
        )

        # 2b. Standby Bank B tamper (with active A intact) -> SB_RC_INTEGRITY; restoring B recovers.
        bad_b = bytearray(bank_b_orig)
        bad_b[-1] ^= 0xFF
        bank_b_wasm.write_bytes(bytes(bad_b))
        head_file.write_bytes(head_bytes + b"  ")
        try:
            sb.eval("ru-price-normalizer", "Молоко 100 ₽", auto_reload=True)
            raise AssertionError("expected SB_RC_INTEGRITY after standby Bank B tamper")
        except SpecBankError as exc:
            assert exc.rc == SB_RC_INTEGRITY, f"expected SB_RC_INTEGRITY on standby tamper, got {exc}"
        bank_b_wasm.write_bytes(bank_b_orig)
        head_file.write_bytes(head_bytes)
        r_restored = sb.eval("ru-price-normalizer", "Молоко 100 ₽", auto_reload=True)
        assert r_restored.ok and r_restored.meta.gen == 3 and r_restored.meta.bank_pos == SB_BANK_A
        # Repopulated cache serves auto_reload=False cleanly before active-bank tamper.
        assert sb.eval("ru-price-normalizer", "Молоко 100 ₽", auto_reload=False).ok

        # 2c. Active Bank A tamper (exact banks/<banks.A.wasm_sha256>.wasm, standby B intact) ->
        # auto_reload MUST fail closed SB_RC_INTEGRITY + evict cache!
        bad_a = bytearray(bank_a_orig)
        bad_a[-1] ^= 0xFF
        bank_a_wasm.write_bytes(bytes(bad_a))
        head_file.write_bytes(head_bytes + b" ")

        try:
            sb.eval("ru-price-normalizer", "Молоко 100 ₽", auto_reload=True)
            raise AssertionError("expected SB_RC_INTEGRITY after active Bank A tamper + auto_reload")
        except SpecBankError as exc:
            assert exc.rc == SB_RC_INTEGRITY, f"expected SB_RC_INTEGRITY, got {exc}"
            assert len(exc.detail.encode("utf-8")) <= 512
            assert "C:\\Users\\" not in exc.detail and "C:/Users/" not in exc.detail

        # Cache MUST have been evicted — subsequent eval WITHOUT auto_reload must NOT serve stale Arc!
        try:
            sb.eval("ru-price-normalizer", "Молоко 100 ₽", auto_reload=False)
            raise AssertionError("expected fail-closed after cache eviction, not stale Arc")
        except SpecBankError as exc:
            assert exc.rc == SB_RC_INTEGRITY, f"expected SB_RC_INTEGRITY after eviction, got {exc}"

    print("[PASS] test_degraded_admission_and_live_reload")


def test_raw_ffi_security_and_edge_cases(state_dir: Path, dll_path: Path) -> None:
    ffi = FfiLibrary(dll_path)
    lib = ffi.lib

    # Reject UNC, device prefix, embedded NUL on sb_open
    for bad in (b"\\\\server\\share\\x", b"\\\\?\\C:\\temp", b"\\\\.\\pipe\\x", b"C:\\foo\x00bar"):
        arr = (ctypes.c_uint8 * len(bad)).from_buffer_copy(bad)
        h_bad = int(lib.sb_open(arr, len(bad), None, 0, None, 0))
        assert h_bad == 0, f"sb_open should reject {bad!r}"
        msg, _ = ffi.last_error()
        assert len(msg.encode("utf-8")) <= 512
        assert "C:\\Users\\" not in msg

    # Open valid handle
    root_b = str(REPO_ROOT).encode("utf-8")
    state_b = str(state_dir).encode("utf-8")
    root_arr = (ctypes.c_uint8 * len(root_b)).from_buffer_copy(root_b)
    state_arr = (ctypes.c_uint8 * len(state_b)).from_buffer_copy(state_b)
    h = int(lib.sb_open(root_arr, len(root_b), state_arr, len(state_b), None, 0))
    assert h != 0

    pilot_b = b"ru-price-normalizer"
    pilot_arr = (ctypes.c_uint8 * len(pilot_b)).from_buffer_copy(pilot_b)
    in_b = "Молоко 100 ₽".encode("utf-8")
    in_arr = (ctypes.c_uint8 * len(in_b)).from_buffer_copy(in_b)
    written = ctypes.c_uint32(0)
    meta = SbEvalMeta()

    try:
        # 1. Size probe: out_buf == NULL, out_cap == 0 -> SB_RC_SPACE + fresh written == 48
        written.value = 0xDEADBEEF
        rc = int(lib.sb_eval(h, pilot_arr, len(pilot_b), in_arr, len(in_b), None, 0, 0, ctypes.byref(written), ctypes.byref(meta)))
        assert rc == SB_RC_SPACE, f"expected SB_RC_SPACE, got {rc}"
        assert int(written.value) == 48

        # 2. cap == 47 -> SB_RC_SPACE, cap == 48 -> SB_RC_OK (poison written before each call)
        buf47 = (ctypes.c_uint8 * 47)()
        written.value = 0xDEADBEEF
        rc = int(lib.sb_eval(h, pilot_arr, len(pilot_b), in_arr, len(in_b), buf47, 47, 0, ctypes.byref(written), ctypes.byref(meta)))
        assert rc == SB_RC_SPACE and int(written.value) == 48

        buf48 = (ctypes.c_uint8 * 48)()
        written.value = 0xDEADBEEF
        rc = int(lib.sb_eval(h, pilot_arr, len(pilot_b), in_arr, len(in_b), buf48, 48, 0, ctypes.byref(written), ctypes.byref(meta)))
        assert rc == SB_RC_OK and int(written.value) == 48
        assert decode_price48(bytes(buf48))["price_kop"] == 10000

        # 3. Unknown flag bit -> SB_RC_BAD_ARG
        rc = int(lib.sb_eval(h, pilot_arr, len(pilot_b), in_arr, len(in_b), buf48, 48, 0x10, ctypes.byref(written), ctypes.byref(meta)))
        assert rc == SB_RC_BAD_ARG

        # 4. Null required out-pointers -> SB_RC_NULL_PTR
        rc = int(lib.sb_eval(h, pilot_arr, len(pilot_b), in_arr, len(in_b), buf48, 48, 0, None, ctypes.byref(meta)))
        assert rc == SB_RC_NULL_PTR
        rc = int(lib.sb_eval(h, pilot_arr, len(pilot_b), in_arr, len(in_b), buf48, 48, 0, ctypes.byref(written), None))
        assert rc == SB_RC_NULL_PTR

        # 5. Overlapping out_buf and written_out -> SB_RC_BAD_ARG (Binding Tightening #1)
        big = (ctypes.c_uint8 * 256)()
        overlap_written = ctypes.cast(ctypes.addressof(big) + 16, ctypes.POINTER(ctypes.c_uint32))
        rc = int(lib.sb_eval(h, pilot_arr, len(pilot_b), in_arr, len(in_b), big, 256, 0, overlap_written, ctypes.byref(meta)))
        assert rc == SB_RC_BAD_ARG, f"expected SB_RC_BAD_ARG on overlapping out_buf/written_out, got {rc}"

        # Overlapping out_buf and meta_out -> SB_RC_BAD_ARG
        overlap_meta = ctypes.cast(ctypes.addressof(big) + 64, ctypes.POINTER(SbEvalMeta))
        rc = int(lib.sb_eval(h, pilot_arr, len(pilot_b), in_arr, len(in_b), big, 256, 0, ctypes.byref(written), overlap_meta))
        assert rc == SB_RC_BAD_ARG, f"expected SB_RC_BAD_ARG on overlapping out_buf/meta_out, got {rc}"

        # 6. Malformed SBQ1 batch -> SB_RC_BAD_FORMAT
        bad_sbq = (ctypes.c_uint8 * 16).from_buffer_copy(b"NOPE" + b"\x00" * 12)
        rc = int(lib.sb_eval_batch(h, pilot_arr, len(pilot_b), bad_sbq, 16, 0, big, 256, ctypes.byref(written)))
        assert rc == SB_RC_BAD_FORMAT

        # 7. Invalid handle -> SB_RC_INVALID_HANDLE
        rc = int(lib.sb_eval(0, pilot_arr, len(pilot_b), in_arr, len(in_b), buf48, 48, 0, ctypes.byref(written), ctypes.byref(meta)))
        assert rc == SB_RC_INVALID_HANDLE
        rc = int(lib.sb_eval(999999, pilot_arr, len(pilot_b), in_arr, len(in_b), buf48, 48, 0, ctypes.byref(written), ctypes.byref(meta)))
        assert rc == SB_RC_INVALID_HANDLE
    finally:
        rc1 = int(lib.sb_close(h))
        assert rc1 == SB_RC_OK
        rc2 = int(lib.sb_close(h))
        assert rc2 == SB_RC_INVALID_HANDLE

    # W6-S6-06: _FfiBackend.eval MUST verify written == meta.out_len (Ok) and written == 0 (non-Ok).
    with SpecBank(REPO_ROOT, state=state_dir, dll_path=dll_path, transport="ffi") as sb_chk:
        ffi_lib = sb_chk._backend._ffi.lib
        orig_sb_eval = ffi_lib.sb_eval
        try:
            def _fake_ok_written_mismatch(
                _h, _p, _pl, _in, _il, _out, _oc, _fl, written_ref, meta_ref
            ):
                m = meta_ref._obj
                m.outcome_kind = SB_OUTCOME_OK
                m.slot_ret = 48
                m.out_len = 48
                m.trap_kind = 0
                m.bank_pos = SB_BANK_A
                m.verified = 1
                m.used_warm = 0
                m.status = SB_STATUS_HEALTHY
                written_ref._obj.value = 40
                return SB_RC_OK

            ffi_lib.sb_eval = _fake_ok_written_mismatch
            try:
                sb_chk.eval("ru-price-normalizer", "Молоко 100 ₽")
                raise AssertionError("W6-S6-06 expected SpecBankWireError on Ok written != meta.out_len")
            except SpecBankWireError as exc:
                assert "meta.out_len" in str(exc), f"unexpected error detail: {exc}"

            def _fake_non_ok_nonzero_written(
                _h, _p, _pl, _in, _il, _out, _oc, _fl, written_ref, meta_ref
            ):
                m = meta_ref._obj
                m.outcome_kind = SB_OUTCOME_SLOT_ERR
                m.slot_ret = -1
                m.out_len = 0
                m.trap_kind = 0
                m.bank_pos = SB_BANK_A
                m.verified = 1
                m.used_warm = 0
                m.status = SB_STATUS_HEALTHY
                written_ref._obj.value = 4
                return SB_RC_OK

            ffi_lib.sb_eval = _fake_non_ok_nonzero_written
            try:
                sb_chk.eval("ru-price-normalizer", "Молоко 100 ₽")
                raise AssertionError("W6-S6-06 expected SpecBankWireError on non-Ok non-zero written")
            except SpecBankWireError as exc:
                assert "non-Ok" in str(exc), f"unexpected error detail: {exc}"
        finally:
            ffi_lib.sb_eval = orig_sb_eval

    print("[PASS] test_raw_ffi_security_and_edge_cases")


def test_multithreaded_shared_client(state_dir: Path, dll_path: Path) -> None:
    sample = "Молоко 1\u202f299,90 ₽ / 450 г (было 1 599 ₽)"
    errors: list[Exception] = []
    with SpecBank(REPO_ROOT, state=state_dir, dll_path=dll_path, transport="ffi") as sb:
        want = sb.eval("ru-price-normalizer", sample).data

        def worker(tid: int) -> None:
            try:
                for i in range(40):
                    r = sb.eval("ru-price-normalizer", sample)
                    assert r.ok and r.data == want, f"thread {tid} iter {i} mismatch"
                for _ in range(5):
                    br = sb.eval_batch("ru-price-normalizer", [sample] * 16, warm=True)
                    assert br.snapshot.count == 16 and br.snapshot.used_warm is True
                    assert all(it.ok and it.data == want for it in br.items)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert not errors, f"multithreaded errors: {errors}"
    print("[PASS] test_multithreaded_shared_client")


def test_python_ipc_transport_parity(state_dir: Path, dll_path: Path, bin_path: Path) -> None:
    sample = "Молоко 1\u202f299,90 ₽ / 450 г (было 1 599 ₽)"
    with (
        SpecBank(REPO_ROOT, state=state_dir, dll_path=dll_path, transport="ffi") as sb_ffi,
        SpecBank(REPO_ROOT, state=state_dir, bin_path=bin_path, transport="ipc") as sb_ipc,
    ):
        r_ffi = sb_ffi.eval("ru-price-normalizer", sample)
        r_ipc = sb_ipc.eval("ru-price-normalizer", sample)
        assert r_ffi.ok and r_ipc.ok
        assert r_ffi.data == r_ipc.data
        assert r_ffi.meta.gen == r_ipc.meta.gen
        assert r_ffi.meta.fuel_used == r_ipc.meta.fuel_used

        b_ffi = sb_ffi.eval_batch("ru-price-normalizer", [sample, "Хлеб 50 ₽", "bad"], warm=True)
        b_ipc = sb_ipc.eval_batch("ru-price-normalizer", [sample, "Хлеб 50 ₽", "bad"], warm=True)
        assert b_ffi.snapshot.gen == b_ipc.snapshot.gen
        assert b_ffi.snapshot.wasm_sha256 == b_ipc.snapshot.wasm_sha256
        assert [x.data for x in b_ffi.items] == [x.data for x in b_ipc.items]
        assert [x.slot_ret for x in b_ffi.items] == [x.slot_ret for x in b_ipc.items]

        rel = sb_ipc.reload("ru-price-normalizer", force=False)
        assert rel.updated is False and rel.gen == 1 and rel.verified is True
        st = sb_ipc.status("ru-price-normalizer")
        assert st["pilot"] == "ru-price-normalizer" and st["gen"] == 1

        # W6-S6-05: SBR1 count mismatch (1-item response to 2-item request) MUST raise
        # SpecBankWireError on BOTH FFI and IPC transports.
        from specbank.client import _BATCH_REQ_HDR
        from specbank._wire import SB_OP_EVAL_BATCH

        pilot_b = b"ru-price-normalizer"
        sbq1_one = encode_sbq1([sample])
        raw_1_sbr1 = sb_ipc._backend._rpc(
            SB_OP_EVAL_BATCH,
            _BATCH_REQ_HDR.pack(len(pilot_b), 0) + pilot_b + sbq1_one,
        )

        # FFI count mismatch check
        ffi_lib = sb_ffi._backend._ffi.lib
        orig_sb_eval_batch = ffi_lib.sb_eval_batch
        try:
            def _fake_ffi_batch(_h, _p, _pl, _in, _il, _fl, out_buf, out_cap, written_ref):
                assert out_cap >= len(raw_1_sbr1)
                ctypes.memmove(out_buf, raw_1_sbr1, len(raw_1_sbr1))
                written_ref._obj.value = len(raw_1_sbr1)
                return SB_RC_OK

            ffi_lib.sb_eval_batch = _fake_ffi_batch
            try:
                sb_ffi.eval_batch("ru-price-normalizer", [sample, "Хлеб 50 ₽"])
                raise AssertionError("W6-S6-05 expected SpecBankWireError on FFI SBR1 count mismatch")
            except SpecBankWireError as exc:
                assert "SBR1 count mismatch" in str(exc), f"unexpected error: {exc}"
        finally:
            ffi_lib.sb_eval_batch = orig_sb_eval_batch

        # IPC count mismatch check
        orig_ipc_rpc = sb_ipc._backend._rpc
        try:
            sb_ipc._backend._rpc = lambda op, body, *, timeout_s=None: raw_1_sbr1
            try:
                sb_ipc.eval_batch("ru-price-normalizer", [sample, "Хлеб 50 ₽"])
                raise AssertionError("W6-S6-05 expected SpecBankWireError on IPC SBR1 count mismatch")
            except SpecBankWireError as exc:
                assert "SBR1 count mismatch" in str(exc), f"unexpected error: {exc}"
        finally:
            sb_ipc._backend._rpc = orig_ipc_rpc

    # W6-S6-03: Configurable IPC timeouts + invalid timeout red-checks + real OS pipe deadline tests.
    for bad_type in (True, False, "5"):
        for kw in ({"timeout_s": bad_type}, {"startup_timeout_s": bad_type}):
            try:
                SpecBank(REPO_ROOT, state=state_dir, bin_path=bin_path, transport="ipc", **kw)  # type: ignore[arg-type]
                raise AssertionError(f"expected TypeError for {kw}")
            except TypeError:
                pass
    for bad_val in (0, -1, -0.5, float("nan"), float("inf"), float("-inf")):
        for kw in ({"timeout_s": bad_val}, {"startup_timeout_s": bad_val}):
            try:
                SpecBank(REPO_ROOT, state=state_dir, bin_path=bin_path, transport="ipc", **kw)
                raise AssertionError(f"expected ValueError for {kw}")
            except ValueError:
                pass

    import specbank.client as sb_client_mod

    orig_popen = sb_client_mod.subprocess.Popen

    # Case A: Stalled HELLO exceeds startup_timeout_s -> SB_RC_HOST_ERR + child reaped.
    spawned_hello: list[subprocess.Popen[bytes]] = []
    try:
        def _popen_stall_hello(_argv, **kwargs):
            p = orig_popen(
                [sys.executable, "-u", "-c", "import time; time.sleep(30)"],
                **kwargs,
            )
            spawned_hello.append(p)
            return p

        sb_client_mod.subprocess.Popen = _popen_stall_hello
        t0 = time.monotonic()
        try:
            SpecBank(
                REPO_ROOT,
                state=state_dir,
                bin_path=bin_path,
                transport="ipc",
                startup_timeout_s=0.25,
            )
            raise AssertionError("W6-S6-03 expected startup timeout on stalled HELLO")
        except SpecBankError as exc:
            dt = time.monotonic() - t0
            assert exc.rc == SB_RC_HOST_ERR, f"expected SB_RC_HOST_ERR, got {exc}"
            assert "timed out" in str(exc).lower(), f"unexpected timeout detail: {exc}"
            assert dt < 2.5, f"stalled HELLO took too long to time out: {dt:.2f}s"
        assert len(spawned_hello) == 1
        assert spawned_hello[0].poll() is not None, "stalled HELLO child must be reaped"
    finally:
        sb_client_mod.subprocess.Popen = orig_popen
        for p in spawned_hello:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=2.0)

    # Case B: Stalled EVAL (12 partial header bytes) + queued 2nd thread + post-timeout rejection.
    stall_eval_stub = (
        "import struct, sys, time\n"
        "r, w = sys.stdin.buffer, sys.stdout.buffer\n"
        "def read_exact(n):\n"
        "    b = bytearray()\n"
        "    while len(b) < n:\n"
        "        c = r.read(n - len(b))\n"
        "        if not c:\n"
        "            sys.exit(0)\n"
        "        b.extend(c)\n"
        "    return bytes(b)\n"
        "hdr = read_exact(24)\n"
        "magic, op, flags, req_id, body_len, _rc = struct.unpack('<4sHHQIi', hdr)\n"
        "_ = read_exact(body_len)\n"
        "resp_body = struct.pack('<II', 1, 0)\n"
        "w.write(struct.pack('<4sHHQIi', b'SBX1', op, 1, req_id, len(resp_body), 0) + resp_body)\n"
        "w.flush()\n"
        "hdr2 = read_exact(24)\n"
        "_, _, _, _, body_len2, _ = struct.unpack('<4sHHQIi', hdr2)\n"
        "_ = read_exact(body_len2)\n"
        "w.write(b'SBX1\\x02\\x00\\x01\\x00\\x02\\x00\\x00\\x00')\n"
        "w.flush()\n"
        "time.sleep(30)\n"
    )
    spawned_eval: list[subprocess.Popen[bytes]] = []
    sb_stall: SpecBank | None = None
    try:
        def _popen_stall_eval(_argv, **kwargs):
            p = orig_popen(
                [sys.executable, "-u", "-c", stall_eval_stub],
                **kwargs,
            )
            spawned_eval.append(p)
            return p

        sb_client_mod.subprocess.Popen = _popen_stall_eval
        sb_stall = SpecBank(
            REPO_ROOT,
            state=state_dir,
            bin_path=bin_path,
            transport="ipc",
            timeout_s=0.35,
            startup_timeout_s=5.0,
        )
        # Per-call invalid timeout_s rejected cleanly before touching channel
        try:
            sb_stall.eval("ru-price-normalizer", sample, timeout_s=0)
            raise AssertionError("expected ValueError for per-call timeout_s=0")
        except ValueError:
            pass

        results: dict[str, Exception | str] = {}
        t1_started = threading.Event()

        def _t1_eval() -> None:
            t1_started.set()
            try:
                sb_stall.eval("ru-price-normalizer", sample, timeout_s=0.45)
                results["t1"] = "unexpected_ok"
            except Exception as exc:
                results["t1"] = exc

        def _t2_status() -> None:
            t1_started.wait(timeout=1.0)
            time.sleep(0.05)
            try:
                sb_stall.status("ru-price-normalizer", timeout_s=0.25)
                results["t2"] = "unexpected_ok"
            except Exception as exc:
                results["t2"] = exc

        t_start = time.monotonic()
        th1 = threading.Thread(target=_t1_eval)
        th2 = threading.Thread(target=_t2_status)
        th1.start()
        th2.start()
        th1.join(timeout=3.0)
        th2.join(timeout=3.0)
        elapsed = time.monotonic() - t_start
        assert not th1.is_alive() and not th2.is_alive(), "timeout threads hung"
        assert elapsed < 2.5, f"stalled EVAL + queued status took too long: {elapsed:.2f}s"
        for k in ("t1", "t2"):
            err = results.get(k)
            assert isinstance(err, SpecBankError), f"{k} expected SpecBankError, got {err!r}"
            assert err.rc == SB_RC_HOST_ERR, f"{k} expected SB_RC_HOST_ERR, got {err}"
            assert "timed out" in str(err).lower(), f"{k} unexpected detail: {err}"
        assert len(spawned_eval) == 1
        assert spawned_eval[0].poll() is not None, "stalled EVAL child must be reaped"

        # 3rd call on invalidated channel MUST fail immediately without writing or blocking.
        # W8-S5-04: Repeated post-timeout calls MUST raise fresh Exception instances with bounded
        # traceback depth (immutable _fatal_info, zero retained request buffers or chained frames).
        assert isinstance(sb_stall._backend._fatal_info, tuple)
        assert not isinstance(sb_stall._backend._fatal_info, BaseException)
        caught_excs: list[SpecBankError] = []
        tb_depths: list[int] = []
        for _ in range(15):
            t3 = time.monotonic()
            try:
                sb_stall.eval("ru-price-normalizer", b"X" * 4096)
                raise AssertionError("expected immediate error on invalidated IPC channel")
            except SpecBankError as exc:
                assert exc.rc == SB_RC_HOST_ERR
                assert (time.monotonic() - t3) < 0.5
                caught_excs.append(exc)
                depth = 0
                tb = exc.__traceback__
                while tb is not None:
                    depth += 1
                    tb = tb.tb_next
                tb_depths.append(depth)
        assert len({id(e) for e in caught_excs}) == 15, (
            "W8-S5-04 post-timeout calls must construct fresh exceptions"
        )
        assert max(tb_depths) == min(tb_depths), f"W8-S5-04 traceback depth grew: {tb_depths}"
        import gc as _gc_chk
        import weakref as _wr_chk

        exc_wr = _wr_chk.ref(caught_excs[-1])
        caught_excs.clear()
        _gc_chk.collect()
        assert exc_wr() is None, "W8-S5-04 backend must not retain raised exception instances"
        sb_stall.close()
    finally:
        sb_client_mod.subprocess.Popen = orig_popen
        if sb_stall is not None:
            sb_stall.close()
        for p in spawned_eval:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=2.0)

    # W8-S5-03 / W10-S2-03: Helper spawns a short-lived (4s) grandchild inheriting stdout pipe and then stalls ->
    # killing the direct helper does NOT produce stdout EOF, yet caller MUST still unblock within timeout_s
    # AND direct helper MUST be reaped (no numeric PID-file kill; short sleeper exits cleanly on its own!).
    inherited_pipe_stub = (
        "import struct, subprocess, sys, time\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(4.0)'], close_fds=False)\n"
        "r, w = sys.stdin.buffer, sys.stdout.buffer\n"
        "def read_exact(n):\n"
        "    b = bytearray()\n"
        "    while len(b) < n:\n"
        "        c = r.read(n - len(b))\n"
        "        if not c:\n"
        "            sys.exit(0)\n"
        "        b.extend(c)\n"
        "    return bytes(b)\n"
        "hdr = read_exact(24)\n"
        "magic, op, flags, req_id, body_len, _rc = struct.unpack('<4sHHQIi', hdr)\n"
        "_ = read_exact(body_len)\n"
        "resp_body = struct.pack('<II', 1, 0)\n"
        "w.write(struct.pack('<4sHHQIi', b'SBX1', op, 1, req_id, len(resp_body), 0) + resp_body)\n"
        "w.flush()\n"
        "hdr2 = read_exact(24)\n"
        "_, _, _, _, body_len2, _ = struct.unpack('<4sHHQIi', hdr2)\n"
        "_ = read_exact(body_len2)\n"
        "time.sleep(30)\n"
    )
    spawned_inh: list[subprocess.Popen[bytes]] = []
    sb_inh: SpecBank | None = None
    try:
        def _popen_inh(_argv, **kwargs):
            p = orig_popen([sys.executable, "-u", "-c", inherited_pipe_stub], **kwargs)
            spawned_inh.append(p)
            return p

        sb_client_mod.subprocess.Popen = _popen_inh
        sb_inh = SpecBank(
            REPO_ROOT,
            state=state_dir,
            bin_path=bin_path,
            transport="ipc",
            timeout_s=0.3,
            startup_timeout_s=5.0,
        )
        t_inh = time.monotonic()
        try:
            sb_inh.eval("ru-price-normalizer", sample, timeout_s=0.3)
            raise AssertionError("W8-S5-03 expected timeout despite grandchild holding stdout")
        except SpecBankError as exc:
            dt_inh = time.monotonic() - t_inh
            assert exc.rc == SB_RC_HOST_ERR
            assert "timed out" in str(exc).lower()
            assert dt_inh < 1.5, f"W8-S5-03 blocked on inherited stdout pipe ({dt_inh:.2f}s)"
        assert len(spawned_inh) == 1
        assert spawned_inh[0].poll() is not None, "W8-S5-03 direct helper must be reaped"
        sb_inh.close()
    finally:
        sb_client_mod.subprocess.Popen = orig_popen
        if sb_inh is not None:
            sb_inh.close()
        for p in spawned_inh:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=2.0)

    # W8-S5-05: close() retires the channel & detaches process under _state_lock BEFORE releasing
    # self._lock, so a queued caller racing with close() fails cleanly with SB_RC_INVALID_HANDLE.
    sb_close_race = SpecBank(REPO_ROOT, state=state_dir, bin_path=bin_path, transport="ipc")
    close_entered_fin = threading.Event()
    release_fin = threading.Event()
    orig_finalize = sb_client_mod._finalize_ipc_proc
    race_results: dict[str, Any] = {}
    try:
        def _gated_finalize(proc_box, req_q=None, io_thread=None):
            close_entered_fin.set()
            release_fin.wait(timeout=2.0)
            return orig_finalize(proc_box, req_q, io_thread)

        sb_client_mod._finalize_ipc_proc = _gated_finalize

        def _do_close() -> None:
            try:
                sb_close_race.close()
                race_results["close"] = "ok"
            except Exception as exc:
                race_results["close"] = exc

        t_close = threading.Thread(target=_do_close)
        t_close.start()
        assert close_entered_fin.wait(timeout=3.0), "close() did not reach finalizer"
        # At this exact point, close() has released self._lock but has NOT finished finalizing the process!
        # Any RPC entering now MUST see the channel already retired (SB_RC_INVALID_HANDLE), never start I/O.
        try:
            sb_close_race.status("ru-price-normalizer")
            raise AssertionError("W8-S5-05 expected SB_RC_INVALID_HANDLE while close() finalizes")
        except SpecBankError as exc:
            assert exc.rc == SB_RC_INVALID_HANDLE, f"W8-S5-05 expected SB_RC_INVALID_HANDLE, got {exc}"
        release_fin.set()
        t_close.join(timeout=3.0)
        assert not t_close.is_alive() and race_results.get("close") == "ok", race_results
    finally:
        release_fin.set()
        sb_client_mod._finalize_ipc_proc = orig_finalize
        sb_close_race.close()

    # V2-S1-08: Explicit empty string paths MUST fail closed with SB_RC_BAD_ARG on both transports
    for transport in ("ffi", "ipc"):
        for kwargs in (
            {"root": ""},
            {"root": REPO_ROOT, "state": ""},
            {"root": REPO_ROOT, "state": state_dir, "pilots_dir": ""},
        ):
            try:
                SpecBank(dll_path=dll_path, bin_path=bin_path, transport=transport, **kwargs)
                raise AssertionError(f"expected SB_RC_BAD_ARG for {transport} {kwargs}")
            except SpecBankError as exc:
                assert exc.rc == SB_RC_BAD_ARG, f"expected SB_RC_BAD_ARG, got {exc}"

    # V2-S1-04: Short-write stream check on _write_all
    from specbank.client import _write_all

    class _ShortWriter:
        def __init__(self, chunk_limit: int) -> None:
            self.chunk_limit = chunk_limit
            self.written = bytearray()
            self.flushed = False

        def write(self, data: memoryview) -> int:
            take = min(len(data), self.chunk_limit)
            self.written.extend(data[:take])
            return take

        def flush(self) -> None:
            self.flushed = True

    sw = _ShortWriter(7)
    payload = b"0123456789abcdefghijklmnopqrstuvwxyz"
    _write_all(sw, payload)
    assert bytes(sw.written) == payload and sw.flushed

    class _ZeroWriter:
        def write(self, data: memoryview) -> int:
            return 0

        def flush(self) -> None:
            pass

    try:
        _write_all(_ZeroWriter(), b"abc")
        raise AssertionError("expected OSError on 0-byte write")
    except OSError:
        pass

    # V2-S1-05: Dropping IPC SpecBank without explicit close() MUST allow GC + weakref.finalize cleanup
    import gc
    import weakref

    sb_gc = SpecBank(REPO_ROOT, state=state_dir, bin_path=bin_path, transport="ipc")
    proc_ref = sb_gc._backend._proc
    weak_client = weakref.ref(sb_gc)
    weak_backend = weakref.ref(sb_gc._backend)
    assert sb_gc.eval("ru-price-normalizer", sample).ok
    # EvalResult.decode() works without explicit pilot AND non-str/bytes pilot raises TypeError
    r_auto = sb_gc.eval("ru-price-normalizer", sample)
    assert r_auto.decode()["price_kop"] == r_auto.decode("ru-price-normalizer")["price_kop"]
    try:
        sb_gc.eval(123, sample)  # type: ignore[arg-type]
        raise AssertionError("expected TypeError for non-str/bytes pilot")
    except TypeError:
        pass
    # Strict bool enforcement (reject truthy strings like "false" across init/eval/eval_batch/reload)
    for kwargs in ({"allow_degraded": "false"},):
        try:
            SpecBank(REPO_ROOT, state=state_dir, bin_path=bin_path, transport="ipc", **kwargs)  # type: ignore[arg-type]
            raise AssertionError(f"expected TypeError for {kwargs}")
        except TypeError:
            pass
    for bad_call in (
        lambda: sb_gc.eval("ru-price-normalizer", sample, allow_degraded="false"),  # type: ignore[arg-type]
        lambda: sb_gc.eval("ru-price-normalizer", sample, canary="false"),  # type: ignore[arg-type]
        lambda: sb_gc.eval("ru-price-normalizer", sample, auto_reload="false"),  # type: ignore[arg-type]
        lambda: sb_gc.eval_batch("ru-price-normalizer", [sample], warm="false"),  # type: ignore[arg-type]
        lambda: sb_gc.reload("ru-price-normalizer", "false"),  # type: ignore[arg-type]
    ):
        try:
            bad_call()
            raise AssertionError("expected TypeError for non-bool flag")
        except TypeError:
            pass
    # IPC single-eval oversize preflight returns SB_RC_LIMIT without writing over stdio
    try:
        sb_gc.eval("ru-price-normalizer", b"x" * (1_048_576 + 1))
        raise AssertionError("expected SB_RC_LIMIT on oversize IPC eval")
    except SpecBankError as exc:
        assert exc.rc == SB_RC_LIMIT, f"expected SB_RC_LIMIT, got {exc.rc}"
    del sb_gc
    gc.collect()
    assert weak_client() is None and weak_backend() is None, "stderr thread kept _IpcBackend alive"
    assert proc_ref.wait(timeout=2.0) == 0, "finalizer must cleanly reap IPC child"

    print("[PASS] test_python_ipc_transport_parity")


def main() -> int:
    if not __debug__:
        raise SystemExit("Refusing to run Python SDK tests with -O / PYTHONOPTIMIZE (asserts disabled)")
    bin_path = find_specbank_bin()
    dll_path = find_dll_path()
    tmp_root = Path(tempfile.mkdtemp(prefix="specbank-py-sdk-"))
    try:
        state_dir = tmp_root / "state"
        for pilot in PILOTS:
            run_cli(bin_path, state_dir, "init", pilot, "--from", "good")

        test_abi_and_static_guards(dll_path)
        test_golden_parity_and_decoders(state_dir, dll_path)
        test_batch_1000_parity_and_throughput(state_dir, dll_path)
        test_readonly_filesystem_invariant(state_dir, dll_path)
        test_degraded_admission_and_live_reload(bin_path, dll_path, tmp_root)
        test_raw_ffi_security_and_edge_cases(state_dir, dll_path)
        test_multithreaded_shared_client(state_dir, dll_path)
        test_python_ipc_transport_parity(state_dir, dll_path, bin_path)
        print("ALL PYTHON SDK TESTS PASSED")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
