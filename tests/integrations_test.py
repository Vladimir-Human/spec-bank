#!/usr/bin/env python3
# START_MODULE_CONTRACT
# Module: M-INTEG-TEST (tests/integrations_test.py)
# Purpose: Self-contained unit, parity, fallback, ReDoS, wire-validation, compiler/Gate0-4,
#   and optional upstream-repo test suite for `custom-pilots/ru-unit-shrinkflation/`,
#   `integrations/ru_marketplace/`, and `integrations/humanizer_ru/`.
# Scope: Passes 100% with OR without `--repo-path` / `--humanizer-repo-path`; never writes
#   to upstream repos; asserts zero hardcoded personal paths across all owned files.
# Depends: Python 3.13 stdlib, integrations.*, custom-pilots/ru-unit-shrinkflation,
#   SpecBank release binary & DLL (gracefully verified when present).
# Links: M-INTEG, M-CUSTOM-PILOT, M-SDK-PY, R-INTEG.shrinkflation-parity,
#   R-INTEG.humanizer-narrow-parity.
# END_MODULE_CONTRACT
# START_MODULE_MAP
# Helpers                 find_bin, find_dll, find_clang, compile_wasm, run_v8_batch
# test_no_personal_paths  Static scan asserting zero hardcoded user-profile directory paths
# test_pilot_artifacts    Verifies 8 pilot files, oracle.sha256, --oracle/--golden/--bench, wire decoders
# test_clang_and_mutants  Reproducible Clang 22.1.8 build, zero warnings, Gate 0 layout, faulty & m1 killed
# test_ru_marketplace_modes Off/shadow/verified modes, lazy SDK import, NFKC, ReDoS, fallback & quarantine
# test_humanizer_modes    Off/shadow/verified modes, narrow guard, 7 gaps, live FFI parity, guard red-check
# test_live_custom_gates  Full specbank init/witness/verify(faulty+m1) + FFI/IPC 1000-title batch parity
# test_harness_cli        Runs verify_parity.py & hygiene_audit.py with & without --repo-path
# END_MODULE_MAP

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
PILOT_DIR = REPO_ROOT / "custom-pilots" / "ru-unit-shrinkflation"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))

from integrations.humanizer_ru.hygiene_adapter import (  # noqa: E402
    HumanizerHygieneAdapter,
    MAX_HYGIENE_BYTES,
    is_narrow_prose_eligible,
    strip_invisibles_chunk_py,
    strip_invisibles_narrow_subn,
)
from integrations.humanizer_ru.hygiene_audit import (  # noqa: E402
    DOCUMENTED_GAP_CASES,
    run_audit,
)
from integrations.ru_marketplace.unit_price_adapter import (  # noqa: E402
    PILOT_NAME,
    QuantitySpec,
    UnitPriceAdapter,
    decode_shrinkflation48,
    py_extract_quantities,
    py_strip_quantity_tokens,
)
from integrations.ru_marketplace.verify_parity import (  # noqa: E402
    BUILTIN_CONFLICT_PAIRS,
    BUILTIN_PARITY_VECTORS,
    build_catalog_1000,
    extract_upstream_test_vectors,
    run_parity_and_bench,
)


def _check(cond: bool, msg: str = "check failed") -> None:
    """Explicit non-assert check that cannot be stripped by Python -O / PYTHONOPTIMIZE (S4-008)."""
    if not cond:
        raise AssertionError(msg)


# START_BLOCK_HELPERS
def _find_bin() -> Path | None:
    exe = "specbank.exe" if sys.platform == "win32" else "specbank"
    p = REPO_ROOT / "target" / "release" / exe
    return p if p.is_file() else None


def _find_dll() -> Path | None:
    from specbank._ffi import _default_lib_name

    p = REPO_ROOT / "target" / "release" / _default_lib_name()
    return p if p.is_file() else None


def _find_clang() -> Path | None:
    env = os.environ.get("SPECBANK_CLANG")
    if env and Path(env).is_file():
        return Path(env)
    for fixed in (
        Path(r"C:\Program Files\LLVM\bin\clang.exe"),
        Path("/usr/lib/llvm-22/bin/clang"),
        Path("/usr/lib/llvm-21/bin/clang"),
        Path("/usr/lib/llvm-20/bin/clang"),
        Path("/opt/homebrew/opt/llvm/bin/clang"),
    ):
        if fixed.is_file():
            return fixed
    for name in ("clang-22", "clang-21", "clang-20", "clang"):
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


def _compile_slot_wasm(clang: Path, src_path: Path, out_wasm: Path) -> bytes:
    with tempfile.TemporaryDirectory(prefix="sb-itest-cc-") as td:
        tmp = Path(td)
        shutil.copyfile(REPO_ROOT / "include" / "slot_abi.h", tmp / "slot_abi.h")
        shutil.copyfile(src_path, tmp / "slot.c")
        argv = [
            str(clang),
            "--no-default-config",
            "--target=wasm32",
            "-std=c99",
            "-ffreestanding",
            "-nostdinc",
            "-nostdlib",
            "-fno-builtin",
            "-funsigned-char",
            "-O2",
            "-mcpu=mvp",
            "-mbulk-memory",
            "-mbulk-memory-opt",
            "-msign-ext",
            "-mmutable-globals",
            "-fvisibility=hidden",
            "-Wall",
            "-Wextra",
            "-Wvla",
            "-Werror",
            f"-I{tmp}",
            "-Wl,--no-entry",
            "-Wl,--stack-first",
            "-Wl,-z,stack-size=32768",
            "-Wl,--initial-memory=1048576",
            "-Wl,--max-memory=1048576",
            "-Wl,--strip-all",
            "-Wl,--gc-sections",
            "-Wl,--fatal-warnings",
            "-Wl,--export=slot_abi_version",
            "-Wl,--export=slot_cap_flags",
            "-Wl,--export=slot_in_ptr",
            "-Wl,--export=slot_in_cap",
            "-Wl,--export=slot_out_ptr",
            "-Wl,--export=slot_out_cap",
            "-Wl,--export=slot_reset",
            "-Wl,--export=slot_eval",
            "-o",
            str(out_wasm),
            str(tmp / "slot.c"),
        ]
        proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", check=False)
        assert proc.returncode == 0, f"clang failed on {src_path.name}: {proc.stderr}"
        assert proc.stderr.strip() == "", f"clang warnings on {src_path.name}: {proc.stderr}"
        return out_wasm.read_bytes()


def _parse_wasm_sections(wasm: bytes) -> list[tuple[int, int]]:
    assert wasm[:4] == b"\x00asm"
    pos = 8
    secs: list[tuple[int, int]] = []
    while pos < len(wasm):
        sid = wasm[pos]
        pos += 1
        sz = 0
        shift = 0
        while True:
            byte = wasm[pos]
            pos += 1
            sz |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                break
            shift += 7
        secs.append((sid, sz))
        pos += sz
    return secs


def _eval_wasm_node(wasm_path: Path, inputs: list[bytes]) -> list[tuple[int, bytes]]:
    req = bytearray(struct.pack("<I", len(inputs)))
    for b in inputs:
        req += struct.pack("<I", len(b)) + b
    js = (
        "const fs=require('fs');"
        "const wasm=fs.readFileSync(process.argv[1]);"
        "const stdin=fs.readFileSync(0);"
        "(async()=>{"
        "const {instance}=await WebAssembly.instantiate(wasm);"
        "const ex=instance.exports;"
        "const mem=new Uint8Array(ex.memory.buffer);"
        "const inPtr=ex.slot_in_ptr(), outPtr=ex.slot_out_ptr(), inCap=ex.slot_in_cap();"
        "const count=stdin.readUInt32LE(0); let off=4; const chunks=[];"
        "for(let i=0;i<count;i++){"
        "const n=stdin.readUInt32LE(off); off+=4;"
        "const inp=stdin.subarray(off, off+n); off+=n;"
        "if(n<=inCap) mem.set(inp, inPtr);"
        "const ret=ex.slot_eval(n);"
        "const h=Buffer.allocUnsafe(4); h.writeInt32LE(ret, 0); chunks.push(h);"
        "if(ret>=0) chunks.push(Buffer.from(mem.subarray(outPtr, outPtr+ret)));"
        "}"
        "process.stdout.write(Buffer.concat(chunks));"
        "})();"
    )
    proc = subprocess.run(["node", "-e", js, str(wasm_path)], input=bytes(req), capture_output=True, check=True)
    out = proc.stdout
    pos = 0
    res: list[tuple[int, bytes]] = []
    for _ in inputs:
        (ret,) = struct.unpack_from("<i", out, pos)
        pos += 4
        if ret >= 0:
            payload = out[pos : pos + ret]
            pos += ret
        else:
            payload = b""
        res.append((ret, payload))
    assert pos == len(out)
    return res
# END_BLOCK_HELPERS


# START_BLOCK_TESTS
def test_no_hardcoded_personal_paths() -> None:
    """Assert zero hardcoded user-profile paths in Cargo.toml, custom-pilots/, integrations/, and this test."""
    owned_roots = [
        REPO_ROOT / "Cargo.toml",
        PILOT_DIR,
        REPO_ROOT / "integrations",
        Path(__file__).resolve(),
    ]
    pat = re.compile(
        r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+|[A-Za-z]:/Users/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+",
        re.I,
    )
    for root in owned_roots:
        files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file()]
        for f in files:
            if "__pycache__" in f.parts or f.suffix == ".pyc":
                continue
            txt = f.read_text(encoding="utf-8", errors="strict")
            m = pat.search(txt)
            assert m is None, f"hardcoded personal path {m.group(0)!r} found in {f.relative_to(REPO_ROOT)}"


def test_custom_pilot_artifacts_and_oracle() -> None:
    """Verify all 8 pilot files, pinned oracle.sha256, binary batch --oracle, and strict wire decoders."""
    required = [
        "SPEC.md",
        "spec.json",
        "slot.c",
        "faulty.c",
        "golden.jsonl",
        "hidden/witness_hidden.jsonl",
        "mutants/m1.c",
        "bench/ref.py",
    ]
    for rel in required:
        assert (PILOT_DIR / rel).is_file(), f"missing required pilot file: {rel}"

    spec = json.loads((PILOT_DIR / "spec.json").read_text(encoding="utf-8"))
    assert spec["name"] == PILOT_NAME
    assert spec["lang"] == "c99"
    assert spec["abi"] == 1
    assert spec["caps"] == 3
    assert spec["max_in"] == 65536
    assert spec["out_kind"] == "shrinkflation"
    assert spec["oracle"]["kind"] == "python"
    assert spec["oracle"]["script"] == "bench/ref.py"

    ref_py = PILOT_DIR / "bench" / "ref.py"
    actual_sha = hashlib.sha256(ref_py.read_bytes()).hexdigest()
    assert spec["oracle"]["sha256"] == actual_sha, "oracle.sha256 in spec.json does not match bench/ref.py"

    # Load golden vectors and verify bench/ref.py --oracle binary batch protocol under -I -B -X utf8
    golden_rows = [
        json.loads(line)
        for line in (PILOT_DIR / "golden.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(golden_rows) >= 45
    inputs = [
        bytes.fromhex(r["in_hex"]) if "in_hex" in r else r["in_utf8"].encode("utf-8")
        for r in golden_rows
    ]
    req = bytearray(struct.pack("<I", len(inputs)))
    for b in inputs:
        req += struct.pack("<I", len(b)) + b

    proc = subprocess.run(
        [sys.executable, "-I", "-B", "-X", "utf8", str(ref_py), "--oracle"],
        input=bytes(req),
        capture_output=True,
        check=True,
    )
    out = proc.stdout
    pos = 0
    import specbank  # noqa: E402

    for row in golden_rows:
        (ret,) = struct.unpack_from("<i", out, pos)
        pos += 4
        assert ret == row["ret"], f"{row['id']}: oracle ret {ret} != golden {row['ret']}"
        if ret >= 0:
            payload = out[pos : pos + ret]
            pos += ret
            assert payload.hex() == row["out_hex"], f"{row['id']}: oracle bytes != golden"
            # Both SDK decoder and adapter decoder MUST accept every valid golden payload!
            dec_adapter = decode_shrinkflation48(payload)
            dec_sdk = specbank.decode_shrinkflation(payload)
            assert dec_sdk["ver"] == 1
            assert dec_sdk["span_count"] == len(dec_adapter.spans)
            assert dec_sdk["spans"] == list(dec_adapter.spans)
    assert pos == len(out)

    # Verify --golden and --bench CLI modes of bench/ref.py:
    # 1. Retain isolated `-I -B` CLI invocation.
    g_proc = subprocess.run(
        [sys.executable, "-I", "-B", str(ref_py), "--golden"],
        capture_output=True,
        timeout=30,
        check=True,
    )
    _check(b"\r\n" not in g_proc.stdout, "S5-32: isolated --golden emitted CRLF instead of LF")
    expected_golden_bytes = (
        "\n".join(json.dumps(r, ensure_ascii=False) for r in golden_rows) + "\n"
    ).encode("utf-8")
    _check(
        g_proc.stdout == expected_golden_bytes,
        "isolated --golden raw UTF-8 LF bytes differ from golden.jsonl",
    )

    # 2. W5R2-S5-05: Controlled child explicitly reconfiguring captured stdout to CP1252 + CRLF
    #    (works identically on UTF-8 Linux/macOS and Windows, unaffected by `-I` ignoring PYTHON* env).
    cp1252_driver = "\n".join(
        [
            "import importlib.util, sys",
            "sys.dont_write_bytecode = True",
            "sys.stdout.reconfigure(encoding='cp1252', errors='strict', newline='\\r\\n')",
            "enc = (sys.stdout.encoding or '').lower().replace('_', '-')",
            "if enc != 'cp1252':",
            "    raise SystemExit(f'W5R2-S5-05 precondition failed: stdout encoding is {enc!r}, expected cp1252')",
            "# Negative control: an uncorrected text writer MUST fail on Cyrillic under CP1252",
            "try:",
            "    sys.stdout.write('Кофе 250 г\\n')",
            "    raise SystemExit('W5R2-S5-05 precondition failed: cp1252 text stream accepted Cyrillic')",
            "except UnicodeEncodeError:",
            "    pass",
            "spec = importlib.util.spec_from_file_location('_shrink_ref_cp1252', sys.argv[1])",
            "assert spec is not None and spec.loader is not None",
            "mod = importlib.util.module_from_spec(spec)",
            "spec.loader.exec_module(mod)",
            "mod.emit_golden()",
        ]
    )
    cp_proc = subprocess.run(
        [sys.executable, "-I", "-B", "-c", cp1252_driver, str(ref_py)],
        capture_output=True,
        timeout=30,
        check=False,
    )
    _check(
        cp_proc.returncode == 0,
        f"W5R2-S5-05 CP1252 controlled --golden run failed (rc={cp_proc.returncode}): "
        f"{cp_proc.stderr.decode('utf-8', errors='replace')}",
    )
    _check(b"\r\n" not in cp_proc.stdout, "W5R2-S5-05: CP1252 --golden emitted CRLF instead of LF")
    _check(
        "Кофе".encode("utf-8") in cp_proc.stdout,
        "W5R2-S5-05: expected UTF-8 Cyrillic payload missing from CP1252 --golden output",
    )
    _check(
        cp_proc.stdout == expected_golden_bytes,
        "W5R2-S5-05: CP1252 --golden raw bytes do not match expected UTF-8 LF golden output",
    )
    b_proc = subprocess.run(
        [sys.executable, "-I", "-B", "-X", "utf8", str(ref_py), "--bench"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=True,
    )
    b_json = json.loads(b_proc.stdout)
    _check(b_json["iters"] == 1000 and b_json["elapsed_s"] >= 0.0, f"bad --bench output: {b_json}")

    # Strict decoder red-checks (corrupt version, reserved, contradictory flags, bad span, S5-08, S5-09)
    good_payload = bytes.fromhex(golden_rows[1]["out_hex"])
    empty_payload = bytes.fromhex(golden_rows[0]["out_hex"])
    _check(len(empty_payload) == 48, "G-SHR-001 expected 48-byte empty payload")
    # S5-08: Typed memoryview (12 u32 elements == 48 bytes) MUST succeed; 192-byte view & non-contiguous MUST fail
    dec_mv_i = decode_shrinkflation48(memoryview(empty_payload).cast("I"))
    _check(dec_mv_i.quantities == {} and dec_mv_i.spans == (), "S5-08: cast('I') 48B view failed")
    for bad_buf in (
        memoryview(empty_payload + b"\x00" * 144).cast("I"),  # 48 u32 elements == 192 bytes
        memoryview(empty_payload * 2)[::2],  # non-C-contiguous view
    ):
        try:
            decode_shrinkflation48(bad_buf)
        except ValueError:
            pass
        else:
            raise AssertionError("S5-08: decode_shrinkflation48 accepted invalid memoryview")

    # S5-09 + W5R2-S4-01: Enforce primary_family priority kg > l > pcs AND span_count >= resolved + 2*ambig
    kg_l_good = struct.pack(
        "<BBBBHHIIQQQQIIII",
        1, 0x03, 1, 0x09, 2, 0, 10, 0,
        1_000_000, 1_000_000, 0, 1_000_000,
        0, 4, 5, 9,
    )
    _check(decode_shrinkflation48(kg_l_good).quantities == {"kg": 1.0, "l": 1.0}, "S5-09 positive control failed")
    kg_l_bad_primary = struct.pack(
        "<BBBBHHIIQQQQIIII",
        1, 0x03, 2, 0x09, 2, 0, 10, 0,  # primary_family=2 (l) despite HAS_KG!
        1_000_000, 1_000_000, 0, 1_000_000,
        0, 4, 5, 9,
    )
    kg_l_too_few_spans = struct.pack(
        "<BBBBHHIIQQQQII",
        1, 0x03, 1, 0x09, 1, 0, 10, 0,  # 2 resolved families but only 1 span!
        1_000_000, 1_000_000, 0, 1_000_000,
        0, 5,
    )
    narrow_span_1 = struct.pack(
        "<BBBBHHIIQQQQII",
        1, 0x01, 1, 0x01, 1, 0, 10, 0,  # 1-scalar span [0, 1) impossible for any quantity token!
        1_000_000, 0, 0, 1_000_000,
        0, 1,
    )
    multipack_narrow_span = struct.pack(
        "<BBBBHHIIQQQQII",
        1, 0x41, 1, 0x01, 1, 0, 10, 0,  # FLAG_HAS_MULTIPACK with only 2-scalar span [0, 2)!
        1_000_000, 0, 0, 1_000_000,
        0, 2,
    )
    for bad_rec, msg in (
        (kg_l_bad_primary, "S5-09: accepted primary_family=l when kg is also resolved"),
        (kg_l_too_few_spans, "W5R2-S4-01: accepted span_count < resolved + 2*ambiguous"),
        (narrow_span_1, "W10-S5-03: accepted span narrower than 2 cleaned scalars"),
        (multipack_narrow_span, "W10-S5-03: accepted FLAG_HAS_MULTIPACK without any span >= 4 cleaned scalars"),
    ):
        try:
            decode_shrinkflation48(bad_rec)
        except ValueError:
            pass
        else:
            raise AssertionError(msg)

    for mutator in [
        lambda b: b[:40],  # truncated header
        lambda b: bytes([2]) + b[1:],  # bad ver
        lambda b: b[:6] + b"\x01\x00" + b[8:],  # non-zero reserved
        lambda b: bytes([1, 0x09]) + b[2:],  # HAS_KG + AMBIG_KG overlap
        lambda b: b + b"\x00",  # trailing byte
    ]:
        bad = mutator(good_payload)
        failed = False
        try:
            decode_shrinkflation48(bad)
        except ValueError:
            failed = True
        _check(failed, "decode_shrinkflation48 accepted malformed payload")


def test_clang_compile_and_mutant_kills() -> None:
    """Compile slot.c (reproducible!), faulty.c, and m1.c under LLVM clang >= 20 and verify kills."""
    clang = _find_clang()
    assert clang is not None, "missing LLVM clang >= 20 toolchain"
    assert shutil.which("node") is not None, "missing node executable on PATH"
    with tempfile.TemporaryDirectory(prefix="sb-itest-wasm-") as td:
        tmp = Path(td)
        w1 = _compile_slot_wasm(clang, PILOT_DIR / "slot.c", tmp / "slot1.wasm")
        w2 = _compile_slot_wasm(clang, PILOT_DIR / "slot.c", tmp / "slot2.wasm")
        assert w1 == w2, "slot.c build is not deterministic/reproducible"
        assert len(w1) <= 131_072
        secs = _parse_wasm_sections(w1)
        sec_ids = {sid for sid, _sz in secs}
        # Gate 0 section discipline: no imports(2), no tables(4), no start(8), no elements(9), no custom(0)
        assert not (sec_ids & {0, 2, 4, 8, 9}), f"forbidden wasm section in slot.wasm: {secs}"

        wf = _compile_slot_wasm(clang, PILOT_DIR / "faulty.c", tmp / "faulty.wasm")
        wm = _compile_slot_wasm(clang, PILOT_DIR / "mutants" / "m1.c", tmp / "m1.wasm")
        assert len(wf) <= 131_072 and len(wm) <= 131_072

        golden_rows = [
            json.loads(line)
            for line in (PILOT_DIR / "golden.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        inputs = [
            bytes.fromhex(r["in_hex"]) if "in_hex" in r else r["in_utf8"].encode("utf-8")
            for r in golden_rows
        ]
        slot_res = _eval_wasm_node(tmp / "slot1.wasm", inputs)
        for row, (ret, payload) in zip(golden_rows, slot_res):
            assert ret == row["ret"], f"slot.wasm {row['id']} ret mismatch"
            if ret >= 0:
                assert payload.hex() == row["out_hex"], f"slot.wasm {row['id']} bytes mismatch"

        # Verify faulty.c is killed on 3.5 л.с., 8500G, and 11-16 кг
        faulty_probes = [
            "Триммер бензиновый 3.5 л.с.",
            "AMD RYZEN 5 8500G",
            "Подгузники Pampers 11-16 кг, 5 размер XL, 44 шт",
        ]
        faulty_res = _eval_wasm_node(tmp / "faulty.wasm", [s.encode("utf-8") for s in faulty_probes])
        slot_probe_res = _eval_wasm_node(tmp / "slot1.wasm", [s.encode("utf-8") for s in faulty_probes])
        for label, f_out, s_out in zip(faulty_probes, faulty_res, slot_probe_res):
            assert f_out != s_out, f"faulty.c was NOT caught on {label!r}"

        # Verify mutants/m1.c is killed on 80 г/м2 and 2000 г.в.
        m1_probes = [
            "Бумага офисная А4 80 г/м2 500 листов",
            "Автомобиль 2000 г.в.",
        ]
        m1_res = _eval_wasm_node(tmp / "m1.wasm", [s.encode("utf-8") for s in m1_probes])
        slot_m1_res = _eval_wasm_node(tmp / "slot1.wasm", [s.encode("utf-8") for s in m1_probes])
        for label, m_out, s_out in zip(m1_probes, m1_res, slot_m1_res):
            _check(m_out != s_out, f"mutants/m1.c was NOT killed on {label!r}")

        # S5-01, S5-02, S5-03 direct compiled slot.wasm vs bench/ref.py parity + expected values
        import importlib.util

        old_dwb = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            spec = importlib.util.spec_from_file_location("_shrink_ref_wasm_ro", PILOT_DIR / "bench" / "ref.py")
            _check(spec is not None and spec.loader is not None, "could not load bench/ref.py")
            ref_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(ref_mod)
        finally:
            sys.dont_write_bytecode = old_dwb

        s5_slot_cases: list[tuple[str, dict[str, float], tuple[tuple[int, int], ...]]] = [
            # S5-01: Unicode lowercase pair (ā U+0101 vs A) + Greek/Cyrillic extended
            ("\u0101 1000G", {}, ()),
            ("A 1000G", {"kg": 1.0}, ((2, 7),)),
            ("\u03b1 1000G", {}, ()),
            ("\u0457 1000G", {}, ()),
            # S5-02: U+0482 Cyrillic thousands sign is not \w; real Russian word suffix still blocked
            ("нагрузка\u0482 7 кг", {"kg": 7.0}, ((10, 14),)),
            ("нагрузка 7 кг", {}, ()),
            # S5-03: Optional dot directly before recognized multipliers x/х/×/* and spaced x
            ("500 г.x2", {"kg": 1.0}, ((0, 8),)),
            ("500 г.х2", {"kg": 1.0}, ((0, 8),)),
            ("500 г.×2", {"kg": 1.0}, ((0, 8),)),
            ("500 г.*2", {"kg": 1.0}, ((0, 8),)),
            ("500 г. x2", {"kg": 1.0}, ((0, 9),)),
            ("500 г.x2шт", {"kg": 1.0}, ((0, 10),)),
            ("500 г.x2a", {"kg": 0.5}, ((0, 5),)),
            ("500 г.xyz", {"kg": 0.5}, ((0, 5),)),
        ]
        s5_inputs = [s.encode("utf-8") for s, _q, _sp in s5_slot_cases]
        s5_wasm = _eval_wasm_node(tmp / "slot1.wasm", s5_inputs)
        for (title, exp_q, exp_spans), (w_ret, w_bytes) in zip(s5_slot_cases, s5_wasm):
            r_ret, r_bytes = ref_mod.eval_one(title.encode("utf-8"))
            _check((w_ret, w_bytes) == (r_ret, r_bytes), f"slot.wasm != ref.py on {title!r}")
            dec = decode_shrinkflation48(w_bytes)
            _check(dec.quantities == exp_q, f"{title!r}: got qty {dec.quantities} != {exp_q}")
            _check(dec.spans == exp_spans, f"{title!r}: got spans {dec.spans} != {exp_spans}")
            _check(py_extract_quantities(title) == exp_q, f"py_extract_quantities mismatch on {title!r}")


def test_off_mode_never_imports_specbank() -> None:
    """In default 'off' mode (unset, 'off', or unknown env), neither adapter imports specbank or loads DLL (S4-008)."""
    child_env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONOPTIMIZE"}

    # 1. Unset env vars -> default 'off' + zero specbank import (explicit non-assert checks!)
    unset_env = {k: v for k, v in child_env.items() if k not in ("COMPARE_SPECBANK", "HUMANIZER_SPECBANK")}
    code_unset = "\n".join(
        [
            "import sys",
            "sys.path.insert(0, sys.argv[1])",
            "from integrations.ru_marketplace.unit_price_adapter import UnitPriceAdapter",
            "from integrations.humanizer_ru.hygiene_adapter import HumanizerHygieneAdapter",
            "u = UnitPriceAdapter()",
            "if not (u.mode == 'off' and u.extract_quantities('Кофе 250 г') == {'kg': 0.25}):",
            "    raise SystemExit('unit_price unset off check failed')",
            "h = HumanizerHygieneAdapter()",
            "if not (h.mode == 'off' and h.strip_invisibles_chunk('а\\u200bб') == ('аб', 1)):",
            "    raise SystemExit('hygiene unset off check failed')",
            "if 'specbank' in sys.modules:",
            "    raise SystemExit('specbank was imported in default unset off mode!')",
        ]
    )
    subprocess.run(
        [sys.executable, "-X", "utf8", "-c", code_unset, str(REPO_ROOT)],
        env=unset_env,
        timeout=30,
        check=True,
    )

    # 2. Explicit 'off' and 'unknown_mode' -> zero specbank import (explicit non-assert checks!)
    code_explicit = "\n".join(
        [
            "import os, sys",
            "sys.path.insert(0, sys.argv[1])",
            "os.environ['COMPARE_SPECBANK'] = 'off'",
            "os.environ['HUMANIZER_SPECBANK'] = 'unknown_mode'",
            "from integrations.ru_marketplace.unit_price_adapter import UnitPriceAdapter",
            "from integrations.humanizer_ru.hygiene_adapter import HumanizerHygieneAdapter",
            "u = UnitPriceAdapter()",
            "if not (u.mode == 'off' and u.extract_quantities('Кофе 250 г') == {'kg': 0.25}):",
            "    raise SystemExit('unit_price explicit off check failed')",
            "h = HumanizerHygieneAdapter()",
            "if not (h.mode == 'off' and h.strip_invisibles_chunk('а\\u200bб') == ('аб', 1)):",
            "    raise SystemExit('hygiene unknown_mode off check failed')",
            "if 'specbank' in sys.modules:",
            "    raise SystemExit('specbank was imported in off/unknown mode!')",
        ]
    )
    subprocess.run(
        [sys.executable, "-X", "utf8", "-c", code_explicit, str(REPO_ROOT)],
        env=child_env,
        timeout=30,
        check=True,
    )

    # 3. S4-008 red-check: running this test runner with -O MUST fail fast with non-zero exit
    opt_proc = subprocess.run(
        [sys.executable, "-O", "-X", "utf8", str(Path(__file__).resolve())],
        env=child_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    _check(opt_proc.returncode != 0, "S4-008: tests/integrations_test.py MUST refuse -O / PYTHONOPTIMIZE")


def test_unit_price_adapter_fallbacks_and_redos() -> None:
    """Verify fallback on missing DLL/state, poisoned/corrupt client, NFKC, and 20KB ReDoS."""
    # 1. Missing DLL/state -> transparent pure-Python fallback
    with UnitPriceAdapter(
        mode="verified",
        root=REPO_ROOT,
        state=REPO_ROOT / "nonexistent-state-dir-xyz",
        dll_path=REPO_ROOT / "nonexistent.dll",
    ) as adapter:
        assert not adapter.specbank_active
        assert adapter.extract_quantities("Кофе в зернах 250 г") == {"kg": 0.25}
        assert adapter.extract_quantity("Вода питьевая 6 шт по 0,5 л") == QuantitySpec(3.0, "l")
        assert adapter.strip_quantity_tokens("Кофе 1 кг (1000 г)") == py_strip_quantity_tokens("Кофе 1 кг (1000 г)")
        assert adapter.extract_quantities(None) == {}
        assert adapter.extract_quantities(True) == {}
        assert adapter.extract_quantities("Кофе ５００ ㎏") == {"kg": 500.0}
        # ReDoS + 5000-digit probe
        t0 = time.perf_counter()
        assert adapter.extract_quantities("9" * 5000 + " г") == {}
        assert adapter.extract_quantities(" " * 15000 + "до " + " " * 5000 + "1 кг") == {"kg": 1.0}
        assert time.perf_counter() - t0 < 0.5

    # 2. Corrupt/trapping mock client -> transparent fallback + bank quarantine
    class _BrokenClient:
        def eval(self, _pilot: str, _raw: bytes, **_kw: Any) -> Any:
            meta = types.SimpleNamespace(outcome_kind=1, slot_ret=48, gen=1, bank_pos=0, ledger_seq=1)
            return types.SimpleNamespace(ok=True, meta=meta, data=b"\x99" * 48)  # bad ver

        def eval_batch(self, _pilot: str, _items: Any, **_kw: Any) -> Any:
            raise RuntimeError("simulated batch transport error")

    with UnitPriceAdapter(mode="verified", client=_BrokenClient()) as broken:
        assert broken.extract_quantities("Молоко 930 мл") == {"l": 0.93}
        assert broken.telemetry.specbank_fallback >= 1
        assert broken.extract_quantities_batch(["Кофе 250 г", "Вода 1 л"]) == [{"kg": 0.25}, {"l": 1.0}]


def test_humanizer_adapter_narrow_parity_and_guard() -> None:
    """Verify narrow-alphabet guard, 7 documented gaps, live ru-text-hygiene FFI, and guard red-check."""
    # Gap cases MUST be ineligible
    for case in DOCUMENTED_GAP_CASES:
        assert not is_narrow_prose_eligible(case["text"]), f"gap {case['id']} must not be narrow-eligible"
    # Oversize > 131072 B MUST be ineligible (never sliced!)
    assert not is_narrow_prose_eligible("а" * (MAX_HYGIENE_BYTES // 2 + 1))

    # Red-check: mock client returning normalized_spaces=1 MUST trigger guard rejection & fallback!
    class _SneakyNormClient:
        def eval(self, _pilot: str, _raw: bytes, **_kw: Any) -> Any:
            # hygiene32 header with normalized_spaces = 1 (violates narrow guard!)
            payload = struct.pack("<8I", 2, 1, 0, 1, 0, 0, 0, 0) + b"ok"
            meta = types.SimpleNamespace(outcome_kind=1, slot_ret=len(payload), gen=1, bank_pos=0, ledger_seq=1)
            return types.SimpleNamespace(ok=True, meta=meta, data=payload)

    with HumanizerHygieneAdapter(mode="verified", client=_SneakyNormClient()) as sneaky:
        assert sneaky.strip_invisibles_chunk("тест\u200bок") == ("тесток", 1)
        assert sneaky.telemetry.guard_rejections >= 1
        assert sneaky.telemetry.specbank_fallback >= 1
        assert len(sneaky.telemetry.incompatible_banks) == 1

    # Live FFI audit against ru-text-hygiene (no upstream repo needed)
    rep = run_audit(repo_path=None)
    assert rep["ok"], f"hygiene_audit failed: {rep}"
    assert rep["upstream_status"] == "skipped_no_repo_path"
    assert rep["gap_guard_ok"] is True
    assert rep["narrow_mismatches"] == 0
    if _find_bin() is not None and _find_dll() is not None:
        assert rep["verified_telemetry"]["specbank_ok"] > 0
        assert rep["shadow_telemetry"]["shadow_matches"] == rep["narrow_cases_checked"]
        assert rep["shadow_telemetry"]["shadow_mismatches"] == 0


def test_live_custom_pilot_gates_and_sdk_batch() -> None:
    """Test custom pilot G0-G4, witness, faulty/m1 kills, and FFI/IPC against release artifacts."""
    exe = _find_bin()
    dll = _find_dll()
    assert exe is not None, "missing release specbank binary"
    assert dll is not None, "missing release specbank_ffi shared library"

    with tempfile.TemporaryDirectory(prefix="sb-itest-custom-") as td:
        st = Path(td)
        base = [
            str(exe),
            "--root",
            str(REPO_ROOT),
            "--state",
            str(st),
            "--pilots-dir",
            str(REPO_ROOT / "custom-pilots"),
            "--allow-external-oracle",
        ]
        init_proc = subprocess.run(
            base + ["init", PILOT_NAME, "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert init_proc.returncode == 0, f"custom init failed: {init_proc.stdout} {init_proc.stderr}"
        init_json = json.loads(init_proc.stdout)
        assert init_json["ok"] is True
        gates = init_json["head"]["banks"]["A"]["gates"]
        assert all(gates[g] == "pass" for g in ("g0", "g1", "g2", "g3", "g4")), f"gates failed: {gates}"

        # Witness check (13 hidden vectors + 50 fuzz rounds)
        wit_proc = subprocess.run(
            base + ["witness", PILOT_NAME, "--rounds", "50", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert wit_proc.returncode == 0, f"custom witness failed: {wit_proc.stdout} {wit_proc.stderr}"
        wit_json = json.loads(wit_proc.stdout)
        assert wit_json["ok"] is True and wit_json["report"]["clean"] is True

        # Verify faulty.c rejected at Gate 1 via `specbank heal --src`
        f_proc = subprocess.run(
            base + ["heal", PILOT_NAME, "--src", str(PILOT_DIR / "faulty.c"), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert f_proc.returncode != 0, "faulty.c MUST be rejected at Gate 1!"
        f_json = json.loads(f_proc.stdout)
        f_receipt = f_json["receipt"]
        assert str(f_receipt["stage"]).upper() == "G1", f"expected G1 reject for faulty.c: {f_receipt}"
        assert str(f_receipt["verdict"]).upper() == "REJECTED"

        # Verify mutants/m1.c killed at Gate 1 via `specbank heal --src`
        m_proc = subprocess.run(
            base + ["heal", PILOT_NAME, "--src", str(PILOT_DIR / "mutants" / "m1.c"), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert m_proc.returncode != 0, "mutants/m1.c MUST be killed by gates!"
        m_json = json.loads(m_proc.stdout)
        m_receipt = m_json["receipt"]
        assert str(m_receipt["stage"]).upper() == "G1", f"expected G1 kill for m1.c: {m_receipt}"
        assert str(m_receipt["verdict"]).upper() == "REJECTED"

        # Live FFI & IPC adapter parity + 1,000-title batch + Wave 6/Slice 5 edge probes
        live_edge_probes = [
            "999 г (1 кг)",
            "0.0025 г",
            "0.5015 г",
            "Кофе ٥٠٠ г",
            "č 1000G",
            "\u0101 1000G",
            "A 1000G",
            "нагрузка\u0482 7 кг",
            "500 г.x2",
            "500 г.х2",
            "500 г.×2",
            "500 г.*2",
            "500 г. x2",
            "100000000000.001 kg",
            "3 x 1234567890.123 kg",
            "İ500 г",
            "ı500 г",
            "Нагрузкаβ 7 кг",
            "Загрузка漢 7 кг",
            "A\u200b\u030a 1 kg",
            "😀 1 кг",
            "LAVAZZA 1000G",
        ]
        catalog = build_catalog_1000()
        py_catalog_baseline = [py_extract_quantities(t) for t in catalog]
        fast_path_controls = (
            "Кофе в зернах 250 г",
            "LAVAZZA 1000G",
            "😀 1 кг",
        )

        def _verify_live_adapter_single_and_batch(adapter: UnitPriceAdapter, label: str) -> None:
            _check(adapter.specbank_active, f"{label} adapter did not activate")
            # W5R2-S5-02: snapshot counters BEFORE the very first single-item call!
            calls_0 = adapter.telemetry.specbank_calls
            ok_0 = adapter.telemetry.specbank_ok
            fb_0 = adapter.telemetry.specbank_fallback
            pol_0 = adapter.telemetry.policy_python_routed

            # 1. Known fast-path controls MUST hit SpecBank (zero fallback, zero policy routing)
            for ctrl in fast_path_controls:
                got_q = adapter.extract_quantities(ctrl)
                exp_q = py_extract_quantities(ctrl)
                _check(
                    got_q == exp_q and list(got_q.keys()) == list(exp_q.keys()),
                    f"{label} control mismatch on {ctrl!r}: got={got_q!r} exp={exp_q!r}",
                )
                _check(
                    adapter.strip_quantity_tokens(ctrl) == py_strip_quantity_tokens(ctrl),
                    f"{label} control strip mismatch on {ctrl!r}",
                )
            _check(
                adapter.telemetry.specbank_ok - ok_0 == 2 * len(fast_path_controls),
                f"{label}: expected {2 * len(fast_path_controls)} fast-path single ok hits, "
                f"got {adapter.telemetry.specbank_ok - ok_0}",
            )
            _check(
                adapter.telemetry.specbank_fallback - fb_0 == 0,
                f"{label}: unexpected fallback on fast-path controls ({adapter.telemetry.specbank_fallback - fb_0})",
            )
            _check(
                adapter.telemetry.policy_python_routed - pol_0 == 0,
                f"{label}: fast-path controls must not policy-route ({adapter.telemetry.policy_python_routed - pol_0})",
            )

            # 2. Full single-item parity sweep + conflicts (zero fallback; policy routing accounted separately)
            for text in BUILTIN_PARITY_VECTORS + live_edge_probes:
                got = adapter.extract_quantities(text)
                exp = py_extract_quantities(text)
                _check(
                    got == exp and list(got.keys()) == list(exp.keys()),
                    f"{label} single mismatch on {text!r}: got={got!r} exp={exp!r}",
                )
                _check(
                    adapter.strip_quantity_tokens(text) == py_strip_quantity_tokens(text),
                    f"{label} strip mismatch on {text!r}",
                )
            _check(adapter.quantities_conflict("999 г (1 кг)", "2 кг") is False, "conflict check failed")
            for a, b, exp_c in BUILTIN_CONFLICT_PAIRS:
                _check(adapter.quantities_conflict(a, b) is exp_c, f"conflict mismatch on {(a, b)!r}")

            single_calls = adapter.telemetry.specbank_calls - calls_0
            single_ok = adapter.telemetry.specbank_ok - ok_0
            single_fb = adapter.telemetry.specbank_fallback - fb_0
            single_pol = adapter.telemetry.policy_python_routed - pol_0
            _check(single_fb == 0, f"{label}: single-item fallback delta must be 0, got {single_fb}")
            _check(
                len(adapter.telemetry.incompatible_banks) == 0,
                f"{label}: single-item quarantine non-empty: {adapter.telemetry.incompatible_banks}",
            )
            _check(
                single_calls > 0 and single_ok == single_calls,
                f"{label}: expected 100% single SpecBank ok ({single_ok}/{single_calls})",
            )
            _check(
                single_pol > 0,
                f"{label}: expected >0 intentionally policy_python_routed edge probes, got {single_pol}",
            )

            # 3. 1,000-title catalog batch + edge-probe batch (existing S4-007 checks preserved verbatim)
            ok_before = adapter.telemetry.specbank_ok
            fb_before = adapter.telemetry.specbank_fallback
            bcalls_before = adapter.telemetry.batch_calls
            batch_out = adapter.extract_quantities_batch(catalog, warm=True, canary=False)
            _check(len(batch_out) == 1000, f"{label}: expected 1000 batch items, got {len(batch_out)}")
            for idx, (got_item, exp_item) in enumerate(zip(batch_out, py_catalog_baseline)):
                if got_item != exp_item or list(got_item.keys()) != list(exp_item.keys()):
                    raise AssertionError(
                        f"{label}: catalog batch mismatch at index {idx} ({catalog[idx]!r}): "
                        f"got={got_item!r} exp={exp_item!r}"
                    )
            _check(
                adapter.telemetry.specbank_ok - ok_before == 1000,
                f"{label}: expected catalog batch_ok_delta==1000, got {adapter.telemetry.specbank_ok - ok_before}",
            )
            _check(
                adapter.telemetry.specbank_fallback - fb_before == 0,
                f"{label}: unexpected catalog batch fallback {adapter.telemetry.specbank_fallback - fb_before}",
            )
            _check(
                adapter.telemetry.batch_calls - bcalls_before == 1,
                f"{label}: expected catalog batch_calls_delta==1, got {adapter.telemetry.batch_calls - bcalls_before}",
            )

            ok_edge_before = adapter.telemetry.specbank_ok
            fb_edge_before = adapter.telemetry.specbank_fallback
            edge_batch = adapter.extract_quantities_batch(live_edge_probes, warm=True, canary=False)
            _check(
                edge_batch == [py_extract_quantities(t) for t in live_edge_probes],
                f"{label}: edge_batch mismatch",
            )
            _check(
                adapter.telemetry.specbank_ok > ok_edge_before,
                f"{label}: edge_batch specbank_ok did not advance",
            )
            _check(
                adapter.telemetry.specbank_fallback == fb_edge_before,
                f"{label}: edge_batch unexpected fallback",
            )

        for transport in ("ffi", "ipc"):
            with UnitPriceAdapter(
                mode="verified",
                root=REPO_ROOT,
                state=st,
                pilots_dir=REPO_ROOT / "custom-pilots",
                dll_path=dll,
                bin_path=exe,
                transport=transport,
            ) as adapter:
                _verify_live_adapter_single_and_batch(adapter, transport)

        # W5R2-S5-02 / W8-S5-09 negative control: prove delegated batch works on this fixture FIRST,
        # then require the exact single-item telemetry assertion (never swallowing unrelated errors)!
        import specbank as _sb_mod

        class _SingleFailBatchOkClient:
            def __init__(self, inner: Any) -> None:
                self._inner = inner
                self.single_eval_calls = 0
                self.batch_eval_calls = 0

            def eval(self, *_a: Any, **_kw: Any) -> Any:
                self.single_eval_calls += 1
                raise RuntimeError("injected single-item transport failure")

            def eval_batch(self, *a: Any, **kw: Any) -> Any:
                self.batch_eval_calls += 1
                return self._inner.eval_batch(*a, **kw)

        with _sb_mod.SpecBank(
            root=REPO_ROOT,
            state=st,
            pilots_dir=REPO_ROOT / "custom-pilots",
            dll_path=dll,
            transport="ffi",
            allow_degraded=False,
        ) as real_ffi:
            bad_client = _SingleFailBatchOkClient(real_ffi)
            with UnitPriceAdapter(mode="verified", client=bad_client) as bad_ad:
                _check(bad_ad.specbank_active, "W8-S5-09 precondition: bad_ad did not activate")
                ctrl_batch = bad_ad.extract_quantities_batch(list(fast_path_controls), warm=True, canary=False)
                _check(
                    ctrl_batch == [py_extract_quantities(t) for t in fast_path_controls],
                    "W8-S5-09 precondition: delegated batch failed on control client",
                )
                _check(
                    bad_client.batch_eval_calls == 1 and bad_ad.telemetry.specbank_fallback == 0,
                    f"W8-S5-09 precondition: expected clean delegated batch (calls={bad_client.batch_eval_calls}, fb={bad_ad.telemetry.specbank_fallback})",
                )
                try:
                    _verify_live_adapter_single_and_batch(bad_ad, "single-fail-control")
                except AssertionError as exc:
                    msg = str(exc)
                    if "fast-path single ok hits" not in msg and "unexpected fallback on fast-path controls" not in msg:
                        raise
                else:
                    raise AssertionError(
                        "W5R2-S5-02 gate MUST reject a transport whose single calls fall back while batch succeeds"
                    )
                _check(
                    bad_client.single_eval_calls >= len(fast_path_controls),
                    f"W8-S5-09: expected injected single calls >= {len(fast_path_controls)}, got {bad_client.single_eval_calls}",
                )

        # Also verify Bank A/B fault -> stage (proves witness firewall clean!) -> heal swap lifecycle
        flt_proc = subprocess.run(
            base + ["fault", PILOT_NAME, "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert flt_proc.returncode == 0, f"custom fault failed: {flt_proc.stdout} {flt_proc.stderr}"
        flt_json = json.loads(flt_proc.stdout)
        flt_active = flt_json["head"]["active"]
        flt_gen = flt_json["head"]["gen"]
        stg_proc = subprocess.run(
            base + ["stage", PILOT_NAME, "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert stg_proc.returncode == 0, f"custom stage failed: {stg_proc.stdout} {stg_proc.stderr}"
        heal_proc = subprocess.run(
            base + ["heal", PILOT_NAME, "--src", str(PILOT_DIR / "slot.c"), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert heal_proc.returncode == 0, f"custom heal from slot.c failed: {heal_proc.stdout} {heal_proc.stderr}"
        heal_json = json.loads(heal_proc.stdout)
        assert heal_json["ok"] is True, f"heal not ok: {heal_json}"
        assert heal_json["head"]["active"] != flt_active, f"heal did not swap banks: {heal_json}"
        assert heal_json["head"]["gen"] == flt_gen + 1, f"heal gen did not advance: {heal_json}"
        assert heal_json["head"]["status"] == "HEALTHY", f"heal not HEALTHY: {heal_json}"


def test_integration_security_and_adapter_regressions() -> None:
    """Targeted regression tests for Wave 6 Slice 4 audit findings V2-S4-01..06."""
    import importlib.util

    # Load bench/ref.py read-only so mock clients emit real 48 + 8*K slot payloads
    old_dwb = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("_shrink_ref_ro", PILOT_DIR / "bench" / "ref.py")
        assert spec is not None and spec.loader is not None
        ref_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ref_mod)
    finally:
        sys.dont_write_bytecode = old_dwb

    class _OracleClient:
        def __init__(self, gen: int = 1) -> None:
            self.gen = gen

        def _one(self, raw: bytes) -> tuple[int, bytes]:
            return ref_mod.eval_one(raw)

        def eval(self, _pilot: str, raw: bytes, **_kw: Any) -> Any:
            ret, data = self._one(raw)
            meta = types.SimpleNamespace(
                outcome_kind=1 if ret >= 0 else 2,
                slot_ret=ret,
                gen=self.gen,
                bank_pos=0,
                ledger_seq=self.gen,
            )
            return types.SimpleNamespace(ok=(ret >= 0), meta=meta, data=data)

        def eval_batch(self, _pilot: str, items: list[bytes], **_kw: Any) -> Any:
            snap = types.SimpleNamespace(
                gen=self.gen,
                bank_pos=0,
                wasm_sha256_hex=f"{self.gen:064x}",
                spec_sha256_hex=f"{self.gen:064x}",
            )
            out_items = []
            for raw in items:
                ret, data = self._one(raw)
                out_items.append(types.SimpleNamespace(ok=(ret >= 0), slot_ret=ret, data=data))
            return types.SimpleNamespace(snapshot=snap, items=out_items)

    # V2-S4-01, V2-S4-02, V2-S4-03, V2-NV-04/06/07 across verified + shadow, single + batch
    edge_cases = [
        ("999 г (1 кг)", {}),
        ("0.0025 г", {"kg": 3e-06}),
        ("0.5015 г", {"kg": 0.000501}),
        ("Кофе ٥٠٠ г", {"kg": 0.5}),
        ("č 1000G", {}),
        ("İ500 г", {}),
        ("ı500 г", {}),
        ("Нагрузкаβ 7 кг", {}),
        ("Загрузка漢 7 кг", {}),
        ("A\u200b\u030a 1 kg", {"kg": 1.0}),
        ("Кофе 500\u2028 г", {"kg": 0.5}),
    ]
    for mode in ("verified", "shadow"):
        with UnitPriceAdapter(mode=mode, client=_OracleClient()) as ad:
            for title, expected in edge_cases:
                assert py_extract_quantities(title) == expected, (title, py_extract_quantities(title), expected)
                assert ad.extract_quantities(title) == expected, (mode, title)
                assert ad.strip_quantity_tokens(title) == py_strip_quantity_tokens(title), (mode, title)
            assert ad.quantities_conflict("999 г (1 кг)", "2 кг") is False
            batch_titles = [t for t, _e in edge_cases] + ["LAVAZZA 1000G", "😀 1 кг"]
            batch_got = ad.extract_quantities_batch(batch_titles, warm=True, canary=False)
            assert batch_got == [e for _t, e in edge_cases] + [{"kg": 1.0}, {"kg": 1.0}], (mode, batch_got)
            strip_got = ad.strip_quantity_tokens_batch(batch_titles, warm=True, canary=False)
            assert strip_got == [py_strip_quantity_tokens(t) for t in batch_titles], (mode, strip_got)
            assert ad.telemetry.specbank_fallback == 0, (mode, ad.telemetry.to_dict())
            assert ad.telemetry.shadow_mismatches == 0, (mode, ad.telemetry.to_dict())
            assert len(ad.telemetry.incompatible_banks) == 0, (mode, ad.telemetry.to_dict())

    # Positive controls for V2-S4-03/V2-NV-04/06: ASCII, Cyrillic, and emoji stay on fast SpecBank WASM path
    with UnitPriceAdapter(mode="verified", client=_OracleClient()) as pos_ad:
        assert pos_ad.extract_quantities("LAVAZZA 1000G") == {"kg": 1.0}
        assert pos_ad.extract_quantities("😀 1 кг") == {"kg": 1.0}
        assert pos_ad.telemetry.specbank_ok == 2
        assert pos_ad.telemetry.policy_python_routed == 0
        assert pos_ad.telemetry.specbank_fallback == 0

    # V2-S4-04: Stale response with mismatched cleaned_cp_len MUST NOT raise IndexError or credit specbank_ok
    stale_ret, stale_payload = ref_mod.eval_one("1000 г".encode("utf-8"))
    assert stale_ret >= 48

    class _StaleClient:
        def eval(self, _pilot: str, _raw: bytes, **_kw: Any) -> Any:
            meta = types.SimpleNamespace(outcome_kind=1, slot_ret=stale_ret, gen=1, bank_pos=0, ledger_seq=1)
            return types.SimpleNamespace(ok=True, meta=meta, data=stale_payload)

        def eval_batch(self, _pilot: str, items: list[bytes], **_kw: Any) -> Any:
            snap = types.SimpleNamespace(
                gen=1, bank_pos=0, wasm_sha256_hex="1" * 64, spec_sha256_hex="2" * 64
            )
            out_items = [
                types.SimpleNamespace(ok=True, slot_ret=stale_ret, data=stale_payload) for _ in items
            ]
            return types.SimpleNamespace(snapshot=snap, items=out_items)

    for mode in ("verified", "shadow"):
        with UnitPriceAdapter(mode=mode, client=_StaleClient()) as stale_ad:
            assert stale_ad.strip_quantity_tokens("1 г") == py_strip_quantity_tokens("1 г")
            assert stale_ad.extract_quantities("1 г") == {"kg": 0.001}
            assert stale_ad.strip_quantity_tokens_batch(["1 г"]) == [py_strip_quantity_tokens("1 г")]
            assert stale_ad.extract_quantities_batch(["1 г"]) == [{"kg": 0.001}]
            assert stale_ad.telemetry.specbank_ok == 0
            assert stale_ad.telemetry.specbank_fallback >= 4
            assert len(stale_ad.telemetry.incompatible_banks) >= 1

    # V2-S4-05: Quarantined gen-1 bank MUST recover immediately on gen-2 reload for single calls (BOTH adapters)
    good_ret, good_payload = ref_mod.eval_one("Кофе 250 г".encode("utf-8"))

    class _ReloadUnitClient:
        def __init__(self) -> None:
            self.gen = 1

        def eval(self, _pilot: str, _raw: bytes, **_kw: Any) -> Any:
            if self.gen == 1:
                meta = types.SimpleNamespace(outcome_kind=1, slot_ret=48, gen=1, bank_pos=0, ledger_seq=1)
                return types.SimpleNamespace(ok=True, meta=meta, data=b"\x99" * 48)
            meta = types.SimpleNamespace(outcome_kind=1, slot_ret=good_ret, gen=2, bank_pos=1, ledger_seq=2)
            return types.SimpleNamespace(ok=True, meta=meta, data=good_payload)

    rc_u = _ReloadUnitClient()
    with UnitPriceAdapter(mode="verified", client=rc_u) as ad_u:
        assert ad_u.extract_quantities("Кофе 250 г") == {"kg": 0.25}
        assert ad_u.telemetry.specbank_ok == 0 and ad_u.telemetry.specbank_fallback == 1
        assert ad_u.extract_quantities("Кофе 250 г") == {"kg": 0.25}
        assert ad_u.telemetry.specbank_ok == 0 and ad_u.telemetry.specbank_fallback == 2
        rc_u.gen = 2
        assert ad_u.extract_quantities("Кофе 250 г") == {"kg": 0.25}
        assert ad_u.telemetry.specbank_ok == 1 and ad_u.telemetry.specbank_fallback == 2

    class _ReloadHygieneClient:
        def __init__(self) -> None:
            self.gen = 1

        def eval(self, _pilot: str, raw: bytes, **_kw: Any) -> Any:
            if self.gen == 1:
                # normalized_spaces=1 triggers narrow-guard quarantine on gen-1
                payload = struct.pack("<8I", 2, 1, 0, 1, 0, 0, 0, 0) + b"ok"
                meta = types.SimpleNamespace(outcome_kind=1, slot_ret=len(payload), gen=1, bank_pos=0, ledger_seq=1)
                return types.SimpleNamespace(ok=True, meta=meta, data=payload)
            clean_txt, stripped = strip_invisibles_narrow_subn(raw.decode("utf-8"))
            clean_b = clean_txt.encode("utf-8")
            payload = struct.pack("<8I", len(clean_b), 1, stripped, 0, 0, 0, 0, 0) + clean_b
            meta = types.SimpleNamespace(outcome_kind=1, slot_ret=len(payload), gen=2, bank_pos=1, ledger_seq=2)
            return types.SimpleNamespace(ok=True, meta=meta, data=payload)

    rc_h = _ReloadHygieneClient()
    with HumanizerHygieneAdapter(mode="verified", client=rc_h) as ad_h:
        assert ad_h.strip_invisibles_chunk("тест\u200bок") == ("тесток", 1)
        assert ad_h.telemetry.specbank_ok == 0 and ad_h.telemetry.specbank_fallback == 1
        assert ad_h.strip_invisibles_chunk("тест\u200bок") == ("тесток", 1)
        assert ad_h.telemetry.specbank_ok == 0 and ad_h.telemetry.specbank_fallback == 2
        rc_h.gen = 2
        assert ad_h.strip_invisibles_chunk("тест\u200bок") == ("тесток", 1)
        assert ad_h.telemetry.specbank_ok == 1 and ad_h.telemetry.specbank_fallback == 2

    # V2-S4-06: Failing-transport harnesses MUST fail closed (ok=False, parity_pct=None, benchmarks=None)
    class _FailingTransportClient:
        def eval(self, _pilot: str, _raw: bytes, **_kw: Any) -> Any:
            raise RuntimeError("simulated single transport failure")

        def eval_batch(self, _pilot: str, _items: Any, **_kw: Any) -> Any:
            raise RuntimeError("simulated batch transport failure")

    p_fail = run_parity_and_bench(repo_path=None, verified_client=_FailingTransportClient())
    assert p_fail["ok"] is False, f"verify_parity must fail closed on fallback: {p_fail}"
    assert p_fail["fallback_ok"] is True
    assert p_fail["specbank_status"] == "specbank_fallback_detected"
    assert p_fail["parity"]["parity_pct"] is None
    assert p_fail["abba_batch_1000"] is None

    h_fail = run_audit(repo_path=None, verified_client=_FailingTransportClient())
    _check(h_fail["ok"] is False, f"hygiene_audit must fail closed on fallback: {h_fail}")
    _check(h_fail["fallback_ok"] is True, "h_fail fallback_ok")
    _check(h_fail["specbank_status"] == "specbank_fallback_detected", "h_fail status")
    _check(h_fail["specbank_parity_pct"] is None, "h_fail parity_pct")
    _check(h_fail["benchmarks_200_narrow_chunks"]["py_char_loop_vs_specbank_warm_batch"] is None, "h_fail bench1")
    _check(h_fail["benchmarks_200_narrow_chunks"]["py_drop5_subn_vs_specbank_warm_batch"] is None, "h_fail bench2")
    _check(
        h_fail["benchmarks_200_narrow_chunks"]["honest_verdict"] == "specbank_transport_failed_fallback_only",
        "h_fail honest_verdict",
    )

    # --- Slice 5 Regression Checks (S5-01/02/03/07/11/12/13/14/15/16/17/22/23/24/25/27) ---

    # S5-07: Large-magnitude single & multipack binary64 parity (int/int + >2**53 Python routing)
    big_ret, big_payload = ref_mod.eval_one("100000000000.001 kg".encode("utf-8"))
    _check(big_ret >= 48, "S5-07 ref eval failed")
    _check(
        decode_shrinkflation48(big_payload).quantities == {"kg": 100000000000.001},
        f"S5-07 decode precision loss: {decode_shrinkflation48(big_payload).quantities}",
    )
    s5_parity_cases = [
        ("\u0101 1000G", {}),
        ("A 1000G", {"kg": 1.0}),
        ("нагрузка\u0482 7 кг", {"kg": 7.0}),
        ("500 г.x2", {"kg": 1.0}),
        ("500 г.х2", {"kg": 1.0}),
        ("500 г.×2", {"kg": 1.0}),
        ("500 г.*2", {"kg": 1.0}),
        ("500 г. x2", {"kg": 1.0}),
        ("100000000000.001 kg", {"kg": 100000000000.001}),
        ("3 x 1234567890.123 kg", py_extract_quantities("3 x 1234567890.123 kg")),
    ]
    for mode in ("verified", "shadow"):
        with UnitPriceAdapter(mode=mode, client=_OracleClient()) as ad_s5:
            for title, expected in s5_parity_cases:
                _check(ad_s5.extract_quantities(title) == expected, f"S5 single mismatch ({mode}, {title!r})")
                _check(
                    ad_s5.strip_quantity_tokens(title) == py_strip_quantity_tokens(title),
                    f"S5 strip mismatch ({mode}, {title!r})",
                )
            batch_titles = [t for t, _e in s5_parity_cases]
            _check(
                ad_s5.extract_quantities_batch(batch_titles, warm=True, canary=False)
                == [e for _t, e in s5_parity_cases],
                f"S5 batch mismatch ({mode})",
            )
            _check(ad_s5.telemetry.specbank_fallback == 0, f"S5 unexpected fallback ({mode})")
            _check(ad_s5.telemetry.shadow_mismatches == 0, f"S5 unexpected shadow mismatch ({mode})")

    # S5-11: Unified quarantine key across single (eval) and batch (eval_batch) in BOTH directions
    class _SplitModeUnitClient:
        def __init__(self, fail_single: bool, fail_batch: bool) -> None:
            self.fail_single = fail_single
            self.fail_batch = fail_batch

        def eval(self, _pilot: str, raw: bytes, **_kw: Any) -> Any:
            ret, data = (stale_ret, stale_payload) if self.fail_single else ref_mod.eval_one(raw)
            meta = types.SimpleNamespace(outcome_kind=1, slot_ret=ret, gen=7, bank_pos=1, ledger_seq=99)
            return types.SimpleNamespace(ok=True, meta=meta, data=data)

        def eval_batch(self, _pilot: str, items: list[bytes], **_kw: Any) -> Any:
            snap = types.SimpleNamespace(
                gen=7, bank_pos=1, wasm_sha256_hex="a" * 64, spec_sha256_hex="b" * 64
            )
            out = []
            for raw in items:
                ret, data = (stale_ret, stale_payload) if self.fail_batch else ref_mod.eval_one(raw)
                out.append(types.SimpleNamespace(ok=True, slot_ret=ret, data=data))
            return types.SimpleNamespace(snapshot=snap, items=out)

    # Single fail -> batch blocked on same (gen=7, bank_pos=1)
    with UnitPriceAdapter(mode="verified", client=_SplitModeUnitClient(True, False)) as u_sb:
        _check(u_sb.extract_quantities("1 г") == {"kg": 0.001}, "S5-11 unit single->batch step 1")
        _check(u_sb.extract_quantities_batch(["Кофе 250 г"]) == [{"kg": 0.25}], "S5-11 unit single->batch step 2")
        _check(u_sb.telemetry.specbank_ok == 0 and u_sb.telemetry.specbank_fallback == 2, "S5-11 unit single->batch")
    # Batch fail -> single blocked on same (gen=7, bank_pos=1)
    with UnitPriceAdapter(mode="verified", client=_SplitModeUnitClient(False, True)) as u_bs:
        _check(u_bs.extract_quantities_batch(["1 г"]) == [{"kg": 0.001}], "S5-11 unit batch->single step 1")
        _check(u_bs.extract_quantities("Кофе 250 г") == {"kg": 0.25}, "S5-11 unit batch->single step 2")
        _check(u_bs.telemetry.specbank_ok == 0 and u_bs.telemetry.specbank_fallback == 2, "S5-11 unit batch->single")

    def _hyg_ok_payload(raw: bytes) -> bytes:
        clean_txt, stripped = strip_invisibles_narrow_subn(raw.decode("utf-8"))
        cb = clean_txt.encode("utf-8")
        return struct.pack("<8I", len(cb), 1, stripped, 0, 0, 0, 0, 0) + cb

    hyg_bad_payload = struct.pack("<8I", 2, 1, 0, 1, 0, 0, 0, 0) + b"ok"

    class _SplitModeHygieneClient:
        def __init__(self, fail_single: bool, fail_batch: bool) -> None:
            self.fail_single = fail_single
            self.fail_batch = fail_batch

        def eval(self, _pilot: str, raw: bytes, **_kw: Any) -> Any:
            data = hyg_bad_payload if self.fail_single else _hyg_ok_payload(raw)
            meta = types.SimpleNamespace(outcome_kind=1, slot_ret=len(data), gen=9, bank_pos=0, ledger_seq=5)
            return types.SimpleNamespace(ok=True, meta=meta, data=data)

        def eval_batch(self, _pilot: str, items: list[bytes], **_kw: Any) -> Any:
            snap = types.SimpleNamespace(
                gen=9, bank_pos=0, wasm_sha256_hex="c" * 64, spec_sha256_hex="d" * 64
            )
            out = []
            for raw in items:
                data = hyg_bad_payload if self.fail_batch else _hyg_ok_payload(raw)
                out.append(types.SimpleNamespace(ok=True, slot_ret=len(data), data=data))
            return types.SimpleNamespace(snapshot=snap, items=out)

    with HumanizerHygieneAdapter(mode="verified", client=_SplitModeHygieneClient(True, False)) as h_sb:
        _check(h_sb.strip_invisibles_chunk("а\u200bб") == ("аб", 1), "S5-11 hyg single->batch step 1")
        _check(h_sb.strip_invisibles_batch(["а\u200bб"]) == [("аб", 1)], "S5-11 hyg single->batch step 2")
        _check(h_sb.telemetry.specbank_ok == 0 and h_sb.telemetry.specbank_fallback == 2, "S5-11 hyg single->batch")
    with HumanizerHygieneAdapter(mode="verified", client=_SplitModeHygieneClient(False, True)) as h_bs:
        _check(h_bs.strip_invisibles_batch(["а\u200bб"]) == [("аб", 1)], "S5-11 hyg batch->single step 1")
        _check(h_bs.strip_invisibles_chunk("а\u200bб") == ("аб", 1), "S5-11 hyg batch->single step 2")
        _check(h_bs.telemetry.specbank_ok == 0 and h_bs.telemetry.specbank_fallback == 2, "S5-11 hyg batch->single")

    # S5-12: Atomic per-snapshot batch discard (bad item FIRST and bad item LAST) across BOTH adapters
    for bad_idx in (0, 1):
        class _MixedUnitBatchClient:
            def eval_batch(self, _pilot: str, items: list[bytes], **_kw: Any) -> Any:
                snap = types.SimpleNamespace(
                    gen=11, bank_pos=0, wasm_sha256_hex="e" * 64, spec_sha256_hex="f" * 64
                )
                out = []
                for idx, raw in enumerate(items):
                    if idx == bad_idx:
                        out.append(types.SimpleNamespace(ok=True, slot_ret=stale_ret, data=stale_payload))
                    else:
                        # Valid-looking payload with a poisoned quantity (99 kg instead of actual) to prove discard!
                        r_poison, b_poison = ref_mod.eval_one(b"99 kg")
                        # Match cleaned_cp_len of "10 kg" (5 chars) so only snapshot atomicity rejects it!
                        out.append(types.SimpleNamespace(ok=True, slot_ret=r_poison, data=b_poison))
                return types.SimpleNamespace(snapshot=snap, items=out)

        titles_s12 = ["1 г", "10 kg"] if bad_idx == 0 else ["10 kg", "1 г"]
        with UnitPriceAdapter(mode="verified", client=_MixedUnitBatchClient()) as u12:
            got_q = u12.extract_quantities_batch(titles_s12)
            _check(got_q == [py_extract_quantities(t) for t in titles_s12], f"S5-12 unit extract bad_idx={bad_idx}")
            _check(u12.telemetry.specbank_ok == 0, f"S5-12 unit extract credited compromised ok (bad_idx={bad_idx})")
            _check(u12.telemetry.specbank_fallback == 2, f"S5-12 unit extract fallback != 2 (bad_idx={bad_idx})")
            _check(len(u12.telemetry.incompatible_banks) == 1, "S5-12 unit extract did not quarantine")
        with UnitPriceAdapter(mode="verified", client=_MixedUnitBatchClient()) as u12s:
            got_s = u12s.strip_quantity_tokens_batch(titles_s12)
            _check(got_s == [py_strip_quantity_tokens(t) for t in titles_s12], f"S5-12 unit strip bad_idx={bad_idx}")
            _check(u12s.telemetry.specbank_ok == 0 and u12s.telemetry.specbank_fallback == 2, "S5-12 unit strip")

        class _MixedHygieneBatchClient:
            def eval_batch(self, _pilot: str, items: list[bytes], **_kw: Any) -> Any:
                snap = types.SimpleNamespace(
                    gen=12, bank_pos=0, wasm_sha256_hex="e" * 64, spec_sha256_hex="f" * 64
                )
                out = []
                for idx, raw in enumerate(items):
                    data = hyg_bad_payload if idx == bad_idx else _hyg_ok_payload(raw)
                    out.append(types.SimpleNamespace(ok=True, slot_ret=len(data), data=data))
                return types.SimpleNamespace(snapshot=snap, items=out)

        with HumanizerHygieneAdapter(mode="verified", client=_MixedHygieneBatchClient()) as h12:
            got_h = h12.strip_invisibles_batch(["тест\u200b1", "тест\u200b2"])
            _check(got_h == [("тест1", 1), ("тест2", 1)], f"S5-12 hyg bad_idx={bad_idx}")
            _check(h12.telemetry.specbank_ok == 0 and h12.telemetry.specbank_fallback == 2, f"S5-12 hyg counts {bad_idx}")
            _check(len(h12.telemetry.incompatible_banks) == 1, "S5-12 hyg quarantine")

    # S5-13: Deduplicated shadow batch exception counts total original titles (sum(len(g))), not distinct calls
    with UnitPriceAdapter(mode="shadow", client=_FailingTransportClient()) as ad_s13:
        got_s13 = ad_s13.extract_quantities_batch(["Кофе 250 г"] * 3, deduplicate=True)
        _check(got_s13 == [{"kg": 0.25}] * 3, "S5-13 shadow batch return")
        _check(ad_s13.telemetry.dedup_hits == 2, f"S5-13 dedup_hits={ad_s13.telemetry.dedup_hits}")
        _check(
            ad_s13.telemetry.specbank_fallback == 3,
            f"S5-13 expected fallback==3 (total titles), got {ad_s13.telemetry.specbank_fallback}",
        )

    # S5-14: Offline strip_quantity_tokens_batch runs preparation before missing-client fallback
    with UnitPriceAdapter(
        mode="verified",
        root=REPO_ROOT,
        state=REPO_ROOT / "nonexistent-state-xyz",
        dll_path=REPO_ROOT / "nonexistent.dll",
    ) as ad_s14:
        _check(not ad_s14.specbank_active, "S5-14 expected inactive offline adapter")
        out_s14 = ad_s14.strip_quantity_tokens_batch(["1.1234 kg", "", "Кофе 250 г"])
        _check(
            out_s14 == [py_strip_quantity_tokens(x) for x in ["1.1234 kg", "", "Кофе 250 г"]],
            "S5-14 offline strip results",
        )
        _check(
            ad_s14.telemetry.policy_python_routed == 1 and ad_s14.telemetry.specbank_fallback == 1,
            f"S5-14 telemetry mismatch: {ad_s14.telemetry.to_dict()}",
        )

    # S5-15: Default verify_drop5=True catches silent ordinary-character loss ("ab", 0) for "abc"
    class _DropCharHygieneClient:
        def eval(self, _pilot: str, _raw: bytes, **_kw: Any) -> Any:
            payload = struct.pack("<8I", 2, 1, 0, 0, 0, 0, 0, 0) + b"ab"
            meta = types.SimpleNamespace(outcome_kind=1, slot_ret=len(payload), gen=15, bank_pos=0, ledger_seq=1)
            return types.SimpleNamespace(ok=True, meta=meta, data=payload)

    with HumanizerHygieneAdapter(mode="verified", client=_DropCharHygieneClient()) as ad_s15:
        _check(ad_s15.verify_drop5 is True, "S5-15: verify_drop5 MUST default to True")
        _check(ad_s15.strip_invisibles_chunk("abc") == ("abc", 0), "S5-15 failed to catch dropped char")
        _check(ad_s15.telemetry.guard_rejections >= 1, "S5-15 guard_rejections")
        _check(ad_s15.telemetry.specbank_ok == 0 and ad_s15.telemetry.specbank_fallback == 1, "S5-15 counters")
        _check(len(ad_s15.telemetry.incompatible_banks) == 1, "S5-15 quarantine")

    # S5-16: User fallback_fn raising on first invocation MUST be called ONCE (never replayed by transport catch)
    class _NotOkHygieneClient:
        def eval(self, _pilot: str, _raw: bytes, **_kw: Any) -> Any:
            meta = types.SimpleNamespace(outcome_kind=2, slot_ret=-4, gen=16, bank_pos=0, ledger_seq=1)
            return types.SimpleNamespace(ok=False, meta=meta, data=b"")

        def eval_batch(self, _pilot: str, items: list[bytes], **_kw: Any) -> Any:
            snap = types.SimpleNamespace(gen=16, bank_pos=0, wasm_sha256_hex="1" * 64, spec_sha256_hex="2" * 64)
            return types.SimpleNamespace(
                snapshot=snap,
                items=[types.SimpleNamespace(ok=False, slot_ret=-4, data=b"") for _ in items],
            )

    fb_calls = 0

    def _boom_fb(_c: str, _p: str, _n: str) -> tuple[str, int]:
        nonlocal fb_calls
        fb_calls += 1
        raise KeyError("user-fallback-boom")

    with HumanizerHygieneAdapter(mode="verified", client=_NotOkHygieneClient(), fallback_fn=_boom_fb) as ad_s16:
        try:
            ad_s16.strip_invisibles_chunk("тест")
        except KeyError:
            pass
        else:
            raise AssertionError("S5-16 single did not propagate user fallback exception")
        _check(fb_calls == 1, f"S5-16 single called fallback {fb_calls} times (expected 1)")
        fb_calls = 0
        try:
            ad_s16.strip_invisibles_batch(["тест1", "тест2"])
        except KeyError:
            pass
        else:
            raise AssertionError("S5-16 batch did not propagate user fallback exception")
        _check(fb_calls == 1, f"S5-16 batch called fallback {fb_calls} times (expected 1)")

    # S5-22: AST extractor maps @pytest.mark.parametrize columns for quantities_conflict(left, right)
    with tempfile.TemporaryDirectory(prefix="sb-itest-s522-") as td:
        tfile = Path(td) / "packages" / "compare-connector" / "tests" / "test_unit_price.py"
        tfile.parent.mkdir(parents=True, exist_ok=True)
        tfile.write_text(
            "import pytest\n"
            "@pytest.mark.parametrize(\n"
            "    'left, right, expected',\n"
            "    [\n"
            "        ('Кофе 1 кг', 'Кофе 250 г', True),\n"
            "        pytest.param('Молоко 1 л', 'Молоко 1000 мл', False, id='same-vol'),\n"
            "    ],\n"
            ")\n"
            "def test_param_conflicts(left, right, expected):\n"
            "    assert quantities_conflict(left, right) is expected\n",
            encoding="utf-8",
        )
        u_titles, u_pairs, u_raw = extract_upstream_test_vectors(Path(td))
        _check(
            u_pairs == [("Кофе 1 кг", "Кофе 250 г"), ("Молоко 1 л", "Молоко 1000 мл")],
            f"S5-22 parametrized conflict pairs not extracted: {u_pairs}",
        )
        _check(
            set(u_titles) == {"Кофе 1 кг", "Кофе 250 г", "Молоко 1 л", "Молоко 1000 мл"},
            f"S5-22 parametrized titles incomplete: {u_titles}",
        )
        _check(u_raw >= 4, f"S5-22 raw count too low: {u_raw}")

    # S5-23 + S5-24 + S5-25: Built-in conflict Booleans asserted, final-item shadow disagreement & batch precheck fail closed
    orig_pair0 = BUILTIN_CONFLICT_PAIRS[0]
    try:
        BUILTIN_CONFLICT_PAIRS[0] = (orig_pair0[0], orig_pair0[1], not orig_pair0[2])
        p_s23 = run_parity_and_bench(
            repo_path=None,
            verified_client=_OracleClient(gen=23),
            shadow_client=_OracleClient(gen=23),
        )
        _check(p_s23["ok"] is False, f"S5-23 flipped expected conflict Boolean MUST fail: {p_s23}")
        _check(
            p_s23["parity"]["conflict_mismatches"] == 1,
            f"S5-23 expected conflict_mismatches==1, got {p_s23['parity']}",
        )
    finally:
        BUILTIN_CONFLICT_PAIRS[0] = orig_pair0

    last_vec_raw = BUILTIN_PARITY_VECTORS[-1].encode("utf-8")

    class _FinalItemBadShadowClient(_OracleClient):
        def eval(self, _pilot: str, raw: bytes, **_kw: Any) -> Any:
            if raw == last_vec_raw:
                # Valid header with wrong quantity (99 kg) matching cleaned_cp_len of last vector
                n_cp = len(BUILTIN_PARITY_VECTORS[-1])
                bad_data = struct.pack(
                    "<BBBBHHIIQQQQII",
                    1, 0x01, 1, 0x01, 1, 0, n_cp, 0,
                    99_000_000, 0, 0, 99_000_000,
                    0, 2,
                )
                meta = types.SimpleNamespace(
                    outcome_kind=1, slot_ret=len(bad_data), gen=24, bank_pos=0, ledger_seq=24
                )
                return types.SimpleNamespace(ok=True, meta=meta, data=bad_data)
            return super().eval(_pilot, raw, **_kw)

    p_s24 = run_parity_and_bench(
        repo_path=None,
        verified_client=_OracleClient(gen=24),
        shadow_client=_FinalItemBadShadowClient(gen=24),
    )
    _check(p_s24["ok"] is False, f"S5-24 must fail on final-item shadow disagreement: {p_s24}")
    _check(p_s24["specbank_status"] != "verified_live", f"S5-24 must not claim verified_live: {p_s24}")
    _check(p_s24["parity"]["parity_pct"] != 100.0, f"S5-24 must not claim 100%: {p_s24}")
    _check(p_s24["parity"]["shadow_mismatches"] >= 1, f"S5-24 shadow_mismatches missing: {p_s24}")
    _check(p_s24["abba_batch_1000"] is None, f"S5-24 must suppress benchmark on mismatch: {p_s24}")

    class _OneBadBatchItemClient(_OracleClient):
        def eval_batch(self, _pilot: str, items: list[bytes], **_kw: Any) -> Any:
            res = super().eval_batch(_pilot, items, **_kw)
            if len(items) == 1000:
                # Replace item 0 with a well-formed wrong-quantity payload matching its exact cleaned_cp_len
                n_cp = len(items[0].decode("utf-8"))
                wrong = struct.pack(
                    "<BBBBHHIIQQQQII",
                    1, 0x01, 1, 0x01, 1, 0, n_cp, 0,
                    99_000_000, 0, 0, 99_000_000,
                    0, 2,
                )
                res.items[0] = types.SimpleNamespace(ok=True, slot_ret=len(wrong), data=wrong)
            return res

    p_s25 = run_parity_and_bench(
        repo_path=None,
        verified_client=_OneBadBatchItemClient(gen=25),
        shadow_client=_OracleClient(gen=25),
    )
    _check(p_s25["ok"] is False, f"S5-25 must fail on batch_1000_mismatches > 0: {p_s25}")
    _check(p_s25["parity"]["batch_1000_mismatches"] >= 1, f"S5-25 expected batch mismatch: {p_s25}")
    _check(p_s25["abba_batch_1000"] is None, f"S5-25 must not run/publish ABBA when batch precheck fails: {p_s25}")

    # S5-17 + S5-27: Clean-env CLI execution (no PYTHONPATH) + zero temp-dir leak on nonexistent/unlaunchable --bin
    clean_env = {k: v for k, v in os.environ.items() if k.upper() not in ("PYTHONPATH", "PYTHONOPTIMIZE")}
    for cli_args in (
        [str(REPO_ROOT / "integrations" / "ru_marketplace" / "verify_parity.py"), "--json"],
        [str(REPO_ROOT / "integrations" / "ru_marketplace" / "verify_parity.py"), "--transport", "ipc", "--json"],
        [str(REPO_ROOT / "integrations" / "humanizer_ru" / "hygiene_audit.py"), "--json"],
    ):
        c_proc = subprocess.run(
            [sys.executable, "-X", "utf8", *cli_args],
            env=clean_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
        _check(c_proc.returncode == 0, f"S5-17 clean-env CLI failed ({cli_args}): {c_proc.stderr}")
        c_json = json.loads(c_proc.stdout)
        _check(c_json.get("ok") is True, f"S5-17 clean-env CLI report not ok ({cli_args}): {c_json}")

    with tempfile.TemporaryDirectory(prefix="sb-itest-s527-tmp-") as iso_tmp:
        dummy_bad_bin = Path(iso_tmp) / "not-a-real-binary.exe"
        dummy_bad_bin.write_bytes(b"not-executable")
        leak_env = dict(clean_env)
        leak_env["TMP"] = iso_tmp
        leak_env["TEMP"] = iso_tmp
        leak_env["TMPDIR"] = iso_tmp
        for script_rel in (
            "integrations/ru_marketplace/verify_parity.py",
            "integrations/humanizer_ru/hygiene_audit.py",
        ):
            for bad_bin in (Path(iso_tmp) / "missing-specbank.exe", dummy_bad_bin):
                subprocess.run(
                    [
                        sys.executable,
                        "-X",
                        "utf8",
                        str(REPO_ROOT / script_rel),
                        "--state",
                        str(Path(iso_tmp) / "empty-state"),
                        "--bin",
                        str(bad_bin),
                        "--json",
                    ],
                    env=leak_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                    check=False,
                )
        leaked = [
            p.name
            for p in Path(iso_tmp).iterdir()
            if p.is_dir() and (p.name.startswith("sb-shrink-parity-") or p.name.startswith("sb-hygiene-audit-"))
        ]
        _check(not leaked, f"S5-27: leaked temp pilot directories after init launch failure: {leaked}")

    # W6R2-S6-01: Module constant TITLE inside @pytest.mark.parametrize test MUST resolve to TITLE (not 'kg'),
    # a discrepancy limited to TITLE MUST fail the parity gate, and unresolved dynamic calls MUST fail closed!
    with tempfile.TemporaryDirectory(prefix="sb-itest-w6r2s6-") as td_s6:
        pkg_root = Path(td_s6) / "packages" / "compare-connector"
        tfile = pkg_root / "tests" / "test_unit_price.py"
        up_file = pkg_root / "src" / "compare_connector" / "unit_price.py"
        tfile.parent.mkdir(parents=True, exist_ok=True)
        up_file.parent.mkdir(parents=True, exist_ok=True)
        tfile.write_text(
            "import pytest\n"
            'TITLE = "Какао 347 г"\n'
            '@pytest.mark.parametrize("expected", ["kg"])\n'
            "def test_mass(expected):\n"
            "    assert extract_quantity(TITLE).unit == expected\n",
            encoding="utf-8",
        )
        u_titles, u_pairs, u_raw = extract_upstream_test_vectors(Path(td_s6))
        _check(
            u_titles == ["Какао 347 г"],
            f"W6R2-S6-01: expected ['Какао 347 г'] (never parameter guess 'kg'), got {u_titles!r}",
        )
        _check(u_raw == 1 and u_pairs == [], f"W6R2-S6-01 unexpected raw/pairs: {u_raw}, {u_pairs}")

        # Build a synthetic upstream unit_price.py that agrees on everything EXCEPT "Какао 347 г"
        up_file.write_text(
            "from integrations.ru_marketplace.unit_price_adapter import (\n"
            "    py_extract_quantities, py_extract_quantity, py_strip_quantity_tokens, py_quantities_conflict,\n"
            ")\n"
            "def extract_quantities(title):\n"
            '    if title == "Какао 347 г":\n'
            '        return {"kg": 9.99}\n'
            "    return py_extract_quantities(title)\n"
            "def extract_quantity(title, preferred_unit=None):\n"
            "    return py_extract_quantity(title, preferred_unit=preferred_unit)\n"
            "def strip_quantity_tokens(title):\n"
            "    return py_strip_quantity_tokens(title)\n"
            "def quantities_conflict(a, b):\n"
            "    return py_quantities_conflict(a, b)\n",
            encoding="utf-8",
        )
        rep_disagree = run_parity_and_bench(
            repo_path=Path(td_s6),
            verified_client=_OracleClient(gen=61),
            shadow_client=_OracleClient(gen=61),
        )
        _check(
            rep_disagree["ok"] is False and rep_disagree["parity"]["qty_mismatches"] >= 1,
            f"W6R2-S6-01: discrepancy confined to module-const TITLE MUST fail gate: {rep_disagree}",
        )

        # Unresolvable dynamic argument MUST fail closed (upstream_ok=False, ok=False)
        tfile.write_text(
            "def make_title(): return 'Кофе 100 г'\n"
            "def test_dynamic():\n"
            "    assert extract_quantity(make_title()) is not None\n",
            encoding="utf-8",
        )
        rep_dyn = run_parity_and_bench(
            repo_path=Path(td_s6),
            verified_client=_OracleClient(gen=62),
            shadow_client=_OracleClient(gen=62),
        )
        _check(
            rep_dyn["ok"] is False
            and rep_dyn["upstream_ok"] is False
            and rep_dyn.get("upstream_unresolved_calls", 0) >= 1,
            f"W6R2-S6-01: unresolved dynamic upstream call MUST fail closed: {rep_dyn}",
        )


def test_harnesses_with_optional_upstream(
    repo_path: Path | None,
    humanizer_repo_path: Path | None,
) -> None:
    """Run verify_parity.py and hygiene_audit.py without and (if given) with upstream repos."""
    # Graceful skip without repo path
    p_no_repo = run_parity_and_bench(repo_path=None)
    assert p_no_repo["ok"] is True
    assert p_no_repo["upstream_status"] == "skipped_no_repo_path"
    if p_no_repo["specbank_active"]:
        assert p_no_repo["parity"]["parity_pct"] == 100.0
        abba = p_no_repo["abba_batch_1000"]
        assert abba is not None
        assert abba["warm_client_precondition"] is True
        assert "first_timed_python_ms" in abba and "first_timed_specbank_ms" in abba
        assert "cold_python_ms" not in abba and "cold_specbank_ms" not in abba
    else:
        assert p_no_repo["parity"]["parity_pct"] is None
        assert p_no_repo["abba_batch_1000"] is None
    assert p_no_repo["redos_probe"]["ok"] is True

    if repo_path is not None:
        p_up = run_parity_and_bench(repo_path=repo_path)
        assert p_up["ok"] is True, f"upstream ru-marketplace parity failed: {p_up}"
        assert p_up["upstream_status"] == "loaded_readonly"
        assert p_up["upstream_vectors_raw"] >= 90
        if p_up["specbank_active"]:
            assert p_up["parity"]["parity_pct"] == 100.0
        else:
            assert p_up["parity"]["parity_pct"] is None
        assert p_up["redos_probe"]["ok"] is True
        # Ensure paths are scrubbed
        serialized = json.dumps(p_up, ensure_ascii=False)
        assert str(repo_path.resolve()).lower() not in serialized.lower()

    if humanizer_repo_path is not None:
        h_up = run_audit(repo_path=humanizer_repo_path)
        assert h_up["ok"] is True, f"upstream humanizer-ru audit failed: {h_up}"
        assert h_up["upstream_status"] == "loaded_readonly"
        assert h_up["upstream_corpus"]["corpus_mismatches"] == 0
        if h_up["specbank_available"]:
            assert h_up["specbank_parity_pct"] == 100.0
        serialized = json.dumps(h_up, ensure_ascii=False)
        assert str(humanizer_repo_path.resolve()).lower() not in serialized.lower()


def main(argv: list[str] | None = None) -> int:
    if not __debug__:
        raise SystemExit("Refusing to run integration tests with Python -O / PYTHONOPTIMIZE (asserts disabled)")
    ap = argparse.ArgumentParser(description="SpecBank Phase 2 custom pilot & real-integrations test suite.")
    ap.add_argument("--repo-path", type=Path, default=None, help="Optional read-only path to ru-marketplace-mcp")
    ap.add_argument(
        "--humanizer-repo-path",
        type=Path,
        default=None,
        help="Optional read-only path to humanizer-ru",
    )
    args = ap.parse_args(argv)

    env_mkt = os.environ.get("RU_MARKETPLACE_REPO")
    env_hum = os.environ.get("HUMANIZER_RU_REPO")
    repo_path = args.repo_path if args.repo_path is not None else (Path(env_mkt) if env_mkt else None)
    hum_path = (
        args.humanizer_repo_path
        if args.humanizer_repo_path is not None
        else (Path(env_hum) if env_hum else None)
    )

    tests = [
        ("no_hardcoded_personal_paths", test_no_hardcoded_personal_paths),
        ("custom_pilot_artifacts_and_oracle", test_custom_pilot_artifacts_and_oracle),
        ("clang_compile_and_mutant_kills", test_clang_compile_and_mutant_kills),
        ("off_mode_never_imports_specbank", test_off_mode_never_imports_specbank),
        ("unit_price_adapter_fallbacks_and_redos", test_unit_price_adapter_fallbacks_and_redos),
        ("humanizer_adapter_narrow_parity_and_guard", test_humanizer_adapter_narrow_parity_and_guard),
        ("live_custom_pilot_gates_and_sdk_batch", test_live_custom_pilot_gates_and_sdk_batch),
        ("integration_security_and_adapter_regressions", test_integration_security_and_adapter_regressions),
        (
            "harnesses_with_optional_upstream",
            lambda: test_harnesses_with_optional_upstream(repo_path, hum_path),
        ),
    ]
    passed = 0
    skipped = 0
    for name, fn in tests:
        t0 = time.perf_counter()
        try:
            fn()
        except unittest.SkipTest as exc:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            skipped += 1
            print(f"SKIP {name} ({exc}; {dt_ms:.1f} ms)")
            continue
        dt_ms = (time.perf_counter() - t0) * 1000.0
        passed += 1
        print(f"PASS {name} ({dt_ms:.1f} ms)")
    if skipped == 0:
        print(f"OK: {passed}/{len(tests)} integration tests passed")
        return 0
    print(f"FAIL (UNEXPECTED SKIPS): {passed} passed, {skipped} skipped")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
# END_BLOCK_TESTS
