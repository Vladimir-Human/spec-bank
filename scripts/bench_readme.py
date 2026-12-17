#!/usr/bin/env python3
"""Reproducible benchmark harness for SpecBank v0.2.0 README and docs/benchmarks.md.

Measures and writes sanitized JSON (zero user paths) covering:
  1. Cold startup / Cranelift JIT compile latency (fresh process + fresh FFI handle)
  2. Explicitly warmed ABBA-interleaved median & p95 latency for batch=1 and batch=1000
     with BOTH canary=True and canary=False across:
       - Python ctypes FFI (F-mode and W-mode)
       - Python SBX1 binary stdio IPC (F-mode and W-mode)
       - Node.js 24 SBX1 binary stdio IPC (F-mode and W-mode)
  3. Custom pilot `ru-unit-shrinkflation` 1,000-title warm ABBA comparison vs Python regex
     (exact parity count, fallback count, canary=False and canary=True separately)
  4. Honest negative result on `humanizer-ru` (200 synthetic narrow-eligible Russian prose chunks):
     Python compiled `re.subn` vs SpecBank warm batch vs Python char-by-char loop.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))
sys.path.insert(0, str(REPO_ROOT))

from specbank import SpecBank  # noqa: E402
from specbank._ffi import _default_lib_name  # noqa: E402
from integrations.ru_marketplace.unit_price_adapter import (  # noqa: E402
    UnitPriceAdapter,
    py_extract_quantities,
)
from integrations.ru_marketplace.verify_parity import build_catalog_1000  # noqa: E402
from integrations.humanizer_ru.hygiene_adapter import (  # noqa: E402
    HumanizerHygieneAdapter,
    strip_invisibles_chunk_py,
    strip_invisibles_narrow_subn,
)
from integrations.humanizer_ru.hygiene_audit import DOCUMENTED_GAP_CASES  # noqa: E402


def _probe_cmd(argv: list[str]) -> str:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", timeout=10)
        if r.returncode == 0:
            line = (r.stdout or r.stderr).splitlines()[0].strip()
            return line
    except Exception:
        pass
    return "unavailable"


def _find_clang_version() -> str:
    # Match src/compiler.rs discovery order: explicit override -> Windows default / Unix PATH first -> fixed system prefixes.
    cands: list[str] = []
    if os.environ.get("SPECBANK_CLANG"):
        cands.append(os.environ["SPECBANK_CLANG"])
    elif sys.platform == "win32":
        cands.append(r"C:\Program Files\LLVM\bin\clang.exe")
        cands.extend(["clang.exe", "clang-22.exe", "clang-21.exe", "clang-20.exe"])
    else:
        cands.extend([
            "clang-22",
            "clang-21",
            "clang-20",
            "clang",
            "/usr/lib/llvm-22/bin/clang",
            "/usr/lib/llvm-21/bin/clang",
            "/usr/lib/llvm-20/bin/clang",
            "/opt/homebrew/opt/llvm/bin/clang",
            "/usr/local/opt/llvm/bin/clang",
        ])
    for c in cands:
        v = _probe_cmd([c, "--version"])
        if v != "unavailable":
            m = re.search(r"clang version\s+(\d+\.\d+(?:\.\d+)?)", v)
            if m and int(m.group(1).split(".")[0]) >= 20 and "apple" not in v.lower():
                return f"clang {m.group(1)}"
    return "unavailable"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _sha256_items(items: list[bytes]) -> str:
    h = hashlib.sha256()
    for item in items:
        h.update(len(item).to_bytes(4, "little"))
        h.update(item)
    return h.hexdigest()


def _detect_cpu_model() -> str:
    if sys.platform == "win32":
        try:
            import winreg  # type: ignore

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as k:
                val, _ = winreg.QueryValueEx(k, "ProcessorNameString")
                s = str(val).strip()
                if s:
                    return s
        except Exception:
            pass
    elif sys.platform == "darwin":
        v = _probe_cmd(["sysctl", "-n", "machdep.cpu.brand_string"])
        if v != "unavailable":
            return v
    else:
        try:
            for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.lower().startswith("model name") and ":" in line:
                    s = line.split(":", 1)[1].strip()
                    if s:
                        return s
        except Exception:
            pass
    return platform.processor() or "unknown"


def _pct(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = max(0, min(len(sorted_vals) - 1, math.ceil(p * len(sorted_vals)) - 1))
    return sorted_vals[idx]


def _summarize_us(samples_us: list[float], items_per_call: int) -> dict[str, Any]:
    s = sorted(samples_us)
    med = statistics.median(s)
    p95 = _pct(s, 0.95)
    out: dict[str, Any] = {
        "samples": len(s),
        "items_per_call": items_per_call,
        "median_total_us": round(med, 3),
        "p95_total_us": round(p95, 3),
        "median_us_per_item": round(med / items_per_call, 4),
    }
    if items_per_call == 1:
        out["p95_single_item_us"] = round(p95, 4)
        out["p95_us_per_item"] = round(p95, 4)
    else:
        out["p95_batch_us_per_item_amortized"] = round(p95 / items_per_call, 4)
    return out


def _abba_pair_us(
    fn_a: Callable[[], Any],
    fn_b: Callable[[], Any],
    *,
    warmup: int,
    rounds: int,
    check_a: Callable[[Any], None] | None = None,
    check_b: Callable[[Any], None] | None = None,
) -> tuple[list[float], list[float]]:
    for _ in range(warmup):
        ra = fn_a()
        if check_a is not None:
            check_a(ra)
        rb = fn_b()
        if check_b is not None:
            check_b(rb)
    ta: list[float] = []
    tb: list[float] = []
    order = ("A", "B", "B", "A", "B", "A", "A", "B")
    for _ in range(rounds):
        for tag in order:
            t0 = time.perf_counter_ns()
            if tag == "A":
                res = fn_a()
                dt_us = (time.perf_counter_ns() - t0) / 1000.0
                if check_a is not None:
                    check_a(res)
                ta.append(dt_us)
            else:
                res = fn_b()
                dt_us = (time.perf_counter_ns() - t0) / 1000.0
                if check_b is not None:
                    check_b(res)
                tb.append(dt_us)
    return ta, tb


def _check_eval_ok(res: Any) -> None:
    if not res.ok:
        raise RuntimeError(f"timed eval returned non-ok outcome: ret={res.ret}")


def _check_batch_ok(res: Any, expected_count: int, expected_warm: bool) -> None:
    if len(res.items) != expected_count:
        raise RuntimeError(f"timed batch count {len(res.items)} != {expected_count}")
    if res.snapshot.used_warm is not expected_warm:
        raise RuntimeError(
            f"timed batch used_warm={res.snapshot.used_warm} != {expected_warm}"
        )
    if not all(it.ok for it in res.items):
        raise RuntimeError("timed batch contained non-ok item")


def _build_price_corpus_1000() -> list[bytes]:
    templates = [
        "Молоко Домик в деревне 3.2% 930 мл — 119,90 ₽",
        "Кофе Jacobs Monarch 190 г 489.50 руб. было 649 ₽",
        "Сыр Российский 200 г 299.90 ₽ / шт",
        "Чай Greenfield 100 пак × 2 г — 349 ₽",
        "Вода Святой Источник 6 × 1,5 л 312,00 р.",
        "Масло сливочное 82.5% 180 г 239 ₽",
        "Шоколад Alpen Gold 85 г 89,99 ₽ было 129 ₽",
        "Йогурт греческий 140 г 74.50 ₽",
        "Хлеб Бородинский 350 г 62 ₽",
        "Пельмени Сибирская коллекция 700 г 599.00 руб.",
    ]
    out: list[bytes] = []
    for i in range(1000):
        base = templates[i % len(templates)]
        out.append(f"{base} #{i:04d}".encode("utf-8"))
    return out


def _measure_cold_jit(state_dir: Path, dll_path: Path, rounds: int = 5) -> dict[str, Any]:
    """Measure fresh-process cold load + Cranelift JIT compile + first eval latency."""
    code = (
        "import sys, time\n"
        f"sys.path.insert(0, {str(REPO_ROOT / 'sdk' / 'python')!r})\n"
        "from specbank import SpecBank\n"
        "t0 = time.perf_counter_ns()\n"
        f"sb = SpecBank(root={str(REPO_ROOT)!r}, state={str(state_dir)!r}, dll_path={str(dll_path)!r}, transport='ffi')\n"
        "t1 = time.perf_counter_ns()\n"
        "r = sb.eval('ru-price-normalizer', '299.90 ₽')\n"
        "t2 = time.perf_counter_ns()\n"
        "if not r.ok:\n"
        "    raise RuntimeError(f'cold eval failed: {r.ret}')\n"
        "sb.close()\n"
        "print(f'{(t1-t0)/1e6:.4f} {(t2-t1)/1e6:.4f} {(t2-t0)/1e6:.4f}')\n"
    )
    open_ms: list[float] = []
    first_eval_ms: list[float] = []
    total_ms: list[float] = []
    for _ in range(rounds):
        r = subprocess.run(
            [sys.executable, "-X", "utf8", "-c", code],
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
        a, b, c = (float(x) for x in r.stdout.strip().split())
        open_ms.append(a)
        first_eval_ms.append(b)
        total_ms.append(c)
    return {
        "samples": rounds,
        "pilot": "ru-price-normalizer",
        "description": "Fresh Python process: ctypes load + sb_open + first Slot::load Cranelift JIT + F-mode eval (min/median/max across 5 fresh processes; N=5 does not support tail p95)",
        "open_min_ms": round(min(open_ms), 3),
        "open_median_ms": round(statistics.median(open_ms), 3),
        "open_max_ms": round(max(open_ms), 3),
        "first_eval_with_jit_min_ms": round(min(first_eval_ms), 3),
        "first_eval_with_jit_median_ms": round(statistics.median(first_eval_ms), 3),
        "first_eval_with_jit_max_ms": round(max(first_eval_ms), 3),
        "total_cold_min_ms": round(min(total_ms), 3),
        "total_cold_median_ms": round(statistics.median(total_ms), 3),
        "total_cold_max_ms": round(max(total_ms), 3),
    }


def _measure_node_ipc(state_dir: Path, bin_path: Path, corpus_1000: list[bytes]) -> dict[str, Any]:
    """Run explicitly warmed ABBA benchmarks for Node.js 24 SBX1 binary stdio IPC."""
    node_script = r"""
import { readFileSync } from 'node:fs';
const { SpecBank } = await import(process.argv[1]);

const root = process.argv[2];
const state = process.argv[3];
const bin = process.argv[4];
const corpusPath = process.argv[5];
const items = JSON.parse(readFileSync(corpusPath, 'utf8')).map((s) => Buffer.from(s, 'utf8'));
const single = items[0];

function pct(sorted, p) {
  return sorted[Math.max(0, Math.min(sorted.length - 1, Math.ceil(p * sorted.length) - 1))];
}
function summarize(samplesUs, n) {
  const s = [...samplesUs].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  const med = s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
  const p95 = pct(s, 0.95);
  const out = {
    samples: s.length,
    items_per_call: n,
    median_total_us: Number(med.toFixed(3)),
    p95_total_us: Number(p95.toFixed(3)),
    median_us_per_item: Number((med / n).toFixed(4)),
  };
  if (n === 1) {
    out.p95_single_item_us = Number(p95.toFixed(4));
    out.p95_us_per_item = Number(p95.toFixed(4));
  } else {
    out.p95_batch_us_per_item_amortized = Number((p95 / n).toFixed(4));
  }
  return out;
}
async function abba(fnA, fnB, warmup, rounds, checkA, checkB) {
  for (let i = 0; i < warmup; i++) {
    const ra = await fnA(); if (checkA) checkA(ra);
    const rb = await fnB(); if (checkB) checkB(rb);
  }
  const ta = [], tb = [];
  const order = ['A','B','B','A','B','A','A','B'];
  for (let r = 0; r < rounds; r++) {
    for (const tag of order) {
      const t0 = process.hrtime.bigint();
      if (tag === 'A') {
        const res = await fnA();
        const dtUs = Number(process.hrtime.bigint() - t0) / 1000;
        if (checkA) checkA(res);
        ta.push(dtUs);
      } else {
        const res = await fnB();
        const dtUs = Number(process.hrtime.bigint() - t0) / 1000;
        if (checkB) checkB(res);
        tb.push(dtUs);
      }
    }
  }
  return [ta, tb];
}
function checkEvalOk(r) {
  if (!r || !r.ok) throw new Error('timed node eval returned non-ok');
}
function checkBatchOk(r, n, wantWarm) {
  if (!r || !r.items || r.items.length !== n) throw new Error('timed node batch wrong item count');
  if (r.snapshot.used_warm !== wantWarm) throw new Error('timed node batch used_warm mismatch');
  for (const it of r.items) { if (!it.ok) throw new Error('timed node batch non-ok item'); }
}

const sb = await SpecBank.open({ root, state, bin });
try {
  // Explicit warmup & pre-timing correctness assertions (ok + verified + used_warm F/W)
  const w0 = await sb.eval('ru-price-normalizer', single, { canary: true });
  if (!w0.ok || !w0.meta.verified || w0.meta.used_warm !== false) {
    throw new Error('node precheck failed on single F-mode eval');
  }
  const bf0 = await sb.evalBatch('ru-price-normalizer', items, { warm: false, canary: true });
  if (!bf0.snapshot.verified || bf0.snapshot.used_warm !== false || !bf0.items.every((it) => it.ok)) {
    throw new Error('node precheck failed on batch F-mode');
  }
  const bw0 = await sb.evalBatch('ru-price-normalizer', items, { warm: true, canary: true });
  if (!bw0.snapshot.verified || bw0.snapshot.used_warm !== true || !bw0.items.every((it) => it.ok)) {
    throw new Error('node precheck failed on batch W-mode');
  }

  // batch=1: F-mode vs W-mode (canary=true)
  const [b1FCan, b1WCan] = await abba(
    () => sb.eval('ru-price-normalizer', single, { canary: true }),
    () => sb.evalBatch('ru-price-normalizer', [single], { warm: true, canary: true }),
    20, 15, checkEvalOk, (r) => checkBatchOk(r, 1, true)
  );
  // batch=1: F-mode vs W-mode (canary=false)
  const [b1FNo, b1WNo] = await abba(
    () => sb.eval('ru-price-normalizer', single, { canary: false }),
    () => sb.evalBatch('ru-price-normalizer', [single], { warm: true, canary: false }),
    20, 15, checkEvalOk, (r) => checkBatchOk(r, 1, true)
  );
  // batch=1000: F-mode vs W-mode (canary=true)
  const [b1000FCan, b1000WCan] = await abba(
    () => sb.evalBatch('ru-price-normalizer', items, { warm: false, canary: true }),
    () => sb.evalBatch('ru-price-normalizer', items, { warm: true, canary: true }),
    2, 4, (r) => checkBatchOk(r, items.length, false), (r) => checkBatchOk(r, items.length, true)
  );
  // batch=1000: F-mode vs W-mode (canary=false)
  const [b1000FNo, b1000WNo] = await abba(
    () => sb.evalBatch('ru-price-normalizer', items, { warm: false, canary: false }),
    () => sb.evalBatch('ru-price-normalizer', items, { warm: true, canary: false }),
    2, 4, (r) => checkBatchOk(r, items.length, false), (r) => checkBatchOk(r, items.length, true)
  );

  console.log(JSON.stringify({
    batch_1: {
      canary_on: { f_mode: summarize(b1FCan, 1), w_mode: summarize(b1WCan, 1) },
      canary_off: { f_mode: summarize(b1FNo, 1), w_mode: summarize(b1WNo, 1) },
    },
    batch_1000: {
      canary_on: { f_mode: summarize(b1000FCan, 1000), w_mode: summarize(b1000WCan, 1000) },
      canary_off: { f_mode: summarize(b1000FNo, 1000), w_mode: summarize(b1000WNo, 1000) },
    },
  }));
} finally {
  await sb.close();
}
"""
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tf:
        json.dump([b.decode("utf-8") for b in corpus_1000], tf, ensure_ascii=False)
        corpus_file = Path(tf.name)
    try:
        sdk_uri = (REPO_ROOT / "sdk" / "node" / "specbank.mjs").as_uri()
        proc = subprocess.run(
            [
                "node",
                "--input-type=module",
                "-e",
                node_script,
                sdk_uri,
                str(REPO_ROOT),
                str(state_dir),
                str(bin_path),
                str(corpus_file),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
            timeout=120,
        )
        return json.loads(proc.stdout)
    finally:
        corpus_file.unlink(missing_ok=True)


def _measure_python_core(state_dir: Path, dll_path: Path, bin_path: Path, corpus_1000: list[bytes]) -> dict[str, Any]:
    single = corpus_1000[0]
    out: dict[str, Any] = {}
    for transport in ("ffi", "ipc"):
        with SpecBank(
            root=REPO_ROOT,
            state=state_dir,
            dll_path=dll_path,
            bin_path=bin_path,
            transport=transport,
        ) as sb:
            # Explicit warmup & pre-timing correctness assertions (ok + verified + used_warm F/W)
            r0 = sb.eval("ru-price-normalizer", single, canary=True)
            assert r0.ok and r0.meta.verified and r0.meta.used_warm is False
            bf0 = sb.eval_batch("ru-price-normalizer", corpus_1000, warm=False, canary=True)
            assert bf0.snapshot.verified and bf0.snapshot.used_warm is False
            assert all(it.ok for it in bf0.items)
            bw0 = sb.eval_batch("ru-price-normalizer", corpus_1000, warm=True, canary=True)
            assert bw0.snapshot.verified and bw0.snapshot.used_warm is True
            assert all(it.ok for it in bw0.items)

            b1_f_can, b1_w_can = _abba_pair_us(
                lambda: sb.eval("ru-price-normalizer", single, canary=True),
                lambda: sb.eval_batch("ru-price-normalizer", [single], warm=True, canary=True),
                warmup=25,
                rounds=15,
                check_a=_check_eval_ok,
                check_b=lambda r: _check_batch_ok(r, 1, True),
            )
            b1_f_no, b1_w_no = _abba_pair_us(
                lambda: sb.eval("ru-price-normalizer", single, canary=False),
                lambda: sb.eval_batch("ru-price-normalizer", [single], warm=True, canary=False),
                warmup=25,
                rounds=15,
                check_a=_check_eval_ok,
                check_b=lambda r: _check_batch_ok(r, 1, True),
            )
            b1000_f_can, b1000_w_can = _abba_pair_us(
                lambda: sb.eval_batch("ru-price-normalizer", corpus_1000, warm=False, canary=True),
                lambda: sb.eval_batch("ru-price-normalizer", corpus_1000, warm=True, canary=True),
                warmup=2,
                rounds=4,
                check_a=lambda r: _check_batch_ok(r, len(corpus_1000), False),
                check_b=lambda r: _check_batch_ok(r, len(corpus_1000), True),
            )
            b1000_f_no, b1000_w_no = _abba_pair_us(
                lambda: sb.eval_batch("ru-price-normalizer", corpus_1000, warm=False, canary=False),
                lambda: sb.eval_batch("ru-price-normalizer", corpus_1000, warm=True, canary=False),
                warmup=2,
                rounds=4,
                check_a=lambda r: _check_batch_ok(r, len(corpus_1000), False),
                check_b=lambda r: _check_batch_ok(r, len(corpus_1000), True),
            )
            out[f"python_{transport}"] = {
                "batch_1": {
                    "canary_on": {
                        "f_mode": _summarize_us(b1_f_can, 1),
                        "w_mode": _summarize_us(b1_w_can, 1),
                    },
                    "canary_off": {
                        "f_mode": _summarize_us(b1_f_no, 1),
                        "w_mode": _summarize_us(b1_w_no, 1),
                    },
                },
                "batch_1000": {
                    "canary_on": {
                        "f_mode": _summarize_us(b1000_f_can, 1000),
                        "w_mode": _summarize_us(b1000_w_can, 1000),
                    },
                    "canary_off": {
                        "f_mode": _summarize_us(b1000_f_no, 1000),
                        "w_mode": _summarize_us(b1000_w_no, 1000),
                    },
                },
            }
    return out


def _measure_shrinkflation(state_dir: Path, dll_path: Path) -> dict[str, Any]:
    titles = build_catalog_1000()
    assert len(titles) == 1000
    py_ref = [py_extract_quantities(t) for t in titles]

    results: dict[str, Any] = {"titles": len(titles)}
    with UnitPriceAdapter(
        mode="verified",
        root=REPO_ROOT,
        state=state_dir,
        pilots_dir=REPO_ROOT / "custom-pilots",
        dll_path=dll_path,
        transport="ffi",
    ) as adapter:
        # Warm parity + telemetry verification on all 1,000 titles for BOTH canary=False and canary=True
        if not adapter.specbank_active:
            raise RuntimeError("UnitPriceAdapter failed to activate SpecBank")
        for canary_chk in (False, True):
            ok_before = adapter.telemetry.specbank_ok
            fb_before = adapter.telemetry.specbank_fallback
            routed_before = adapter.telemetry.policy_python_routed
            sb_out = adapter.extract_quantities_batch(titles, warm=True, canary=canary_chk)
            specbank_ok_delta = adapter.telemetry.specbank_ok - ok_before
            error_fallbacks_per_1000 = adapter.telemetry.specbank_fallback - fb_before
            policy_python_routed_per_1000 = adapter.telemetry.policy_python_routed - routed_before
            if specbank_ok_delta != len(titles):
                raise RuntimeError(f"canary={canary_chk}: expected 1000 specbank_ok, got {specbank_ok_delta}")
            if error_fallbacks_per_1000 != 0:
                raise RuntimeError(f"canary={canary_chk}: unexpected error fallbacks: {error_fallbacks_per_1000}")
            matches = sum(
                1 for a, b in zip(py_ref, sb_out, strict=True) if a == b and list(a.keys()) == list(b.keys())
            )
            if matches != len(titles):
                raise RuntimeError(f"canary={canary_chk}: shrinkflation parity {matches}/{len(titles)}")
            if not canary_chk:
                results["parity_matches"] = matches
                results["parity_total"] = len(titles)
                results["key_order_parity"] = True
                results["error_fallbacks_per_1000"] = error_fallbacks_per_1000
                results["policy_python_routed_per_1000"] = policy_python_routed_per_1000
        results["policy_python_routed_reason"] = (
            "multi-span titles re-evaluated in Python for exact float64 math.isclose tie-breaking"
        )
        results["abba_schedule"] = "A,B,B,A,B,A,A,B"

        for label, canary_flag in (("canary_off", False), ("canary_on", True)):
            fb_start = adapter.telemetry.specbank_fallback
            ok_start = adapter.telemetry.specbank_ok
            py_us, sb_us = _abba_pair_us(
                lambda: [py_extract_quantities(t) for t in titles],
                lambda cf=canary_flag: adapter.extract_quantities_batch(titles, warm=True, canary=cf),
                warmup=2,
                rounds=5,
                check_a=lambda r: None if len(r) == len(titles) else (_ for _ in ()).throw(RuntimeError("py len mismatch")),
                check_b=lambda r: None if len(r) == len(titles) else (_ for _ in ()).throw(RuntimeError("sb len mismatch")),
            )
            expected_calls = (2 + len(sb_us)) * len(titles)
            if adapter.telemetry.specbank_fallback != fb_start:
                raise RuntimeError(f"shrinkflation {label}: fallback during timed loop")
            if adapter.telemetry.specbank_ok - ok_start != expected_calls:
                raise RuntimeError(
                    f"shrinkflation {label}: specbank_ok delta {adapter.telemetry.specbank_ok - ok_start} != {expected_calls}"
                )
            py_med_ms = statistics.median(py_us) / 1000.0
            py_p95_ms = _pct(sorted(py_us), 0.95) / 1000.0
            sb_med_ms = statistics.median(sb_us) / 1000.0
            sb_p95_ms = _pct(sorted(sb_us), 0.95) / 1000.0
            results[label] = {
                "warm_client_precondition": True,
                "canary": canary_flag,
                "samples_per_side": len(py_us),
                "python_regex_median_ms": round(py_med_ms, 3),
                "python_regex_p95_ms": round(py_p95_ms, 3),
                "python_regex_us_per_title": round(py_med_ms, 3),  # ms / 1000 == us / title
                "specbank_warm_batch_median_ms": round(sb_med_ms, 3),
                "specbank_warm_batch_p95_ms": round(sb_p95_ms, 3),
                "specbank_warm_batch_us_per_title": round(sb_med_ms, 3),
                "speedup_x": round(py_med_ms / sb_med_ms, 2) if sb_med_ms > 0 else None,
            }

    # Explicitly measure single-call F-mode overhead on the same custom pilot (caveat: speedup is batch-only)
    single_title = titles[0]
    with SpecBank(
        root=REPO_ROOT,
        state=state_dir,
        pilots_dir=REPO_ROOT / "custom-pilots",
        dll_path=dll_path,
        transport="ffi",
    ) as sb_single:
        r_chk = sb_single.eval("ru-unit-shrinkflation", single_title, canary=True)
        assert r_chk.ok and r_chk.meta.verified and r_chk.meta.used_warm is False
        s_off_us, s_on_us = _abba_pair_us(
            lambda: sb_single.eval("ru-unit-shrinkflation", single_title, canary=False),
            lambda: sb_single.eval("ru-unit-shrinkflation", single_title, canary=True),
            warmup=10,
            rounds=10,
        )
        results["single_call_f_mode_caveat"] = {
            "note": "Single-call sb.eval() on custom pilots runs F-mode per call; batch speedup applies only to warm eval_batch().",
            "canary_off": _summarize_us(s_off_us, 1),
            "canary_on": _summarize_us(s_on_us, 1),
        }
    return results


def _measure_humanizer_negative(state_dir: Path, dll_path: Path) -> dict[str, Any]:
    """Honest negative benchmark on 200 synthetic narrow-eligible Russian prose chunks (humanizer-ru v4.5.0 subset)."""
    bench_chunks = [
        (
            f"Абзац {i}: обычный русский текст с невиди\u200bмым знаком и мягким пере\u00adносом "
            "для честного замера скорости очистки без изменения смысла и пунктуации.\n"
        )
        for i in range(200)
    ]
    with HumanizerHygieneAdapter(
        mode="verified",
        root=REPO_ROOT,
        state=state_dir,
        dll_path=dll_path,
        verify_drop5=False,
    ) as adapter:
        if not adapter.specbank_active:
            raise RuntimeError("HumanizerHygieneAdapter failed to activate SpecBank")
        ref_subn = [strip_invisibles_narrow_subn(c) for c in bench_chunks]
        ref_loop = [strip_invisibles_chunk_py(c, "", "") for c in bench_chunks]
        for canary_chk in (False, True):
            ok_before = adapter.telemetry.specbank_ok
            fb_before = adapter.telemetry.specbank_fallback
            sb_chk = adapter.strip_invisibles_batch(bench_chunks, warm=True, canary=canary_chk)
            if not (ref_subn == ref_loop == sb_chk):
                raise RuntimeError(f"humanizer canary={canary_chk} narrow batch parity mismatch")
            if adapter.telemetry.specbank_ok - ok_before != len(bench_chunks):
                raise RuntimeError(f"humanizer canary={canary_chk} specbank_ok mismatch")
            if adapter.telemetry.specbank_fallback - fb_before != 0:
                raise RuntimeError(f"humanizer canary={canary_chk} fallback detected")

        arms: dict[str, Callable[[], list[str]]] = {
            "subn": lambda: [strip_invisibles_narrow_subn(c) for c in bench_chunks],
            "sb_off": lambda: adapter.strip_invisibles_batch(bench_chunks, warm=True, canary=False),
            "loop": lambda: [strip_invisibles_chunk_py(c, "", "") for c in bench_chunks],
            "sb_on": lambda: adapter.strip_invisibles_batch(bench_chunks, warm=True, canary=True),
        }
        fb_loop_start = adapter.telemetry.specbank_fallback
        ok_loop_start = adapter.telemetry.specbank_ok
        # Warmup all 4 arms
        for _ in range(3):
            for fn in arms.values():
                if len(fn()) != len(bench_chunks):
                    raise RuntimeError("humanizer warmup output length mismatch")
        # Balanced 4-way Latin-square schedule so all 4 arms share one interleaved session (zero cross-pair ratio drift)
        latin_square = (
            ("subn", "sb_off", "loop", "sb_on"),
            ("sb_off", "loop", "sb_on", "subn"),
            ("loop", "sb_on", "subn", "sb_off"),
            ("sb_on", "subn", "sb_off", "loop"),
        )
        samples: dict[str, list[float]] = {k: [] for k in arms}
        for _ in range(5):
            for perm in latin_square:
                for key in perm:
                    t0 = time.perf_counter_ns()
                    res_arm = arms[key]()
                    dt_us = (time.perf_counter_ns() - t0) / 1000.0
                    if len(res_arm) != len(bench_chunks):
                        raise RuntimeError(f"humanizer timed arm {key} output length mismatch")
                    samples[key].append(dt_us)
        if adapter.telemetry.specbank_fallback != fb_loop_start:
            raise RuntimeError("humanizer: fallback during timed 4-way loop")
        expected_sb_calls = (2 * (3 + len(samples["sb_off"]))) * len(bench_chunks)
        if adapter.telemetry.specbank_ok - ok_loop_start != expected_sb_calls:
            raise RuntimeError(
                f"humanizer: specbank_ok delta {adapter.telemetry.specbank_ok - ok_loop_start} != {expected_sb_calls}"
            )

    med_subn_ms = statistics.median(samples["subn"]) / 1000.0
    p95_subn_ms = _pct(sorted(samples["subn"]), 0.95) / 1000.0
    med_sb_off_ms = statistics.median(samples["sb_off"]) / 1000.0
    p95_sb_off_ms = _pct(sorted(samples["sb_off"]), 0.95) / 1000.0
    med_sb_on_ms = statistics.median(samples["sb_on"]) / 1000.0
    p95_sb_on_ms = _pct(sorted(samples["sb_on"]), 0.95) / 1000.0
    med_loop_ms = statistics.median(samples["loop"]) / 1000.0
    p95_loop_ms = _pct(sorted(samples["loop"]), 0.95) / 1000.0

    return {
        "upstream_ref": "humanizer-ru v4.5.0",
        "verdict": "default_off_recommended",
        "corpus_kind": "200 synthetic narrow-eligible Russian prose chunks (matching humanizer-ru v4.5.0 5-char narrow subset)",
        "chunks": len(bench_chunks),
        "corpus_sha256": _sha256_items([c.encode("utf-8") for c in bench_chunks]),
        "observed_fallbacks_in_200_chunks": 0,
        "documented_unicode_gap_cases": len(DOCUMENTED_GAP_CASES),
        "samples_per_arm": len(samples["subn"]),
        "schedule": "4-way balanced Latin square (5 rounds x 4 permutations = 20 samples/arm)",
        "python_re_subn_median_ms": round(med_subn_ms, 3),
        "python_re_subn_p95_ms": round(p95_subn_ms, 3),
        "specbank_warm_batch_canary_off_median_ms": round(med_sb_off_ms, 3),
        "specbank_warm_batch_canary_off_p95_ms": round(p95_sb_off_ms, 3),
        "specbank_warm_batch_canary_on_median_ms": round(med_sb_on_ms, 3),
        "specbank_warm_batch_canary_on_p95_ms": round(p95_sb_on_ms, 3),
        "python_char_loop_median_ms": round(med_loop_ms, 3),
        "python_char_loop_p95_ms": round(p95_loop_ms, 3),
        "re_subn_faster_than_specbank_canary_off_x": round(med_sb_off_ms / med_subn_ms, 2) if med_subn_ms > 0 else None,
        "re_subn_faster_than_specbank_canary_on_x": round(med_sb_on_ms / med_subn_ms, 2) if med_subn_ms > 0 else None,
        "specbank_canary_off_faster_than_char_loop_x": round(med_loop_ms / med_sb_off_ms, 2) if med_sb_off_ms > 0 else None,
        "char_loop_faster_than_specbank_canary_on_x": round(med_sb_on_ms / med_loop_ms, 2) if med_loop_ms > 0 else None,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproducible SpecBank v0.2.0 benchmark suite")
    ap.add_argument(
        "--out",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "results" / "v0.2.0-baseline.json",
        help="Primary sanitized JSON output path",
    )
    ap.add_argument(
        "--extra-out",
        type=Path,
        default=None,
        help="Optional secondary output path for handoff",
    )
    args = ap.parse_args()

    exe_name = "specbank.exe" if sys.platform == "win32" else "specbank"
    bin_path = REPO_ROOT / "target" / "release" / exe_name
    dll_path = REPO_ROOT / "target" / "release" / _default_lib_name()
    if not bin_path.is_file() or not dll_path.is_file():
        raise SystemExit(
            f"Missing release artifacts ({bin_path}, {dll_path}); run `cargo build --workspace --release --locked` first."
        )

    with tempfile.TemporaryDirectory(prefix="sb-bench-readme-") as td:
        state_dir = Path(td) / "state"
        for pilot in ("ru-price-normalizer", "ru-text-hygiene"):
            subprocess.run(
                [str(bin_path), "--root", str(REPO_ROOT), "--state", str(state_dir), "init", pilot, "--from", "good", "--json"],
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=120,
            )
        subprocess.run(
            [
                str(bin_path),
                "--root",
                str(REPO_ROOT),
                "--state",
                str(state_dir),
                "--pilots-dir",
                str(REPO_ROOT / "custom-pilots"),
                "--allow-external-oracle",
                "init",
                "ru-unit-shrinkflation",
                "--from",
                "good",
                "--json",
            ],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )

        corpus_1000 = _build_price_corpus_1000()
        shrink_titles_1000 = build_catalog_1000()
        slot_wasm_sha256: dict[str, str] = {}
        for p_name in ("ru-price-normalizer", "ru-text-hygiene", "ru-unit-shrinkflation"):
            head_j = json.loads((state_dir / p_name / "head.json").read_text(encoding="utf-8"))
            active_pos = str(head_j["active"])
            slot_wasm_sha256[p_name] = str(head_j["banks"][active_pos]["wasm_sha256"])

        cold = _measure_cold_jit(state_dir, dll_path, rounds=5)
        py_core = _measure_python_core(state_dir, dll_path, bin_path, corpus_1000)
        node_core = _measure_node_ipc(state_dir, bin_path, corpus_1000)
        shrink = _measure_shrinkflation(state_dir, dll_path)
        humanizer = _measure_humanizer_negative(state_dir, dll_path)

    payload: dict[str, Any] = {
        "schema": "specbank.readme_benchmarks.v1",
        "version": "0.2.0",
        "single_host_reported": True,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "os": f"{platform.system()} {platform.release()}",
            "os_build": platform.version(),
            "arch": platform.machine(),
            "cpu_model": _detect_cpu_model(),
            "cpu_logical_count": os.cpu_count(),
            "cpu_count": os.cpu_count(),
            "rustc": _probe_cmd(["rustc", "--version"]),
            "clang": _find_clang_version(),
            "python": f"Python {platform.python_version()}",
            "node": _probe_cmd(["node", "--version"]),
        },
        "measurement_identity": {
            "specbank_bin_sha256": _sha256_file(bin_path),
            "specbank_ffi_sha256": _sha256_file(dll_path),
            "runner_sha256": _sha256_file(Path(__file__).resolve()),
            "slot_wasm_sha256": slot_wasm_sha256,
            "price_corpus_1000_sha256": _sha256_items(corpus_1000),
            "shrinkflation_corpus_1000_sha256": _sha256_items([t.encode("utf-8") for t in shrink_titles_1000]),
            "abba_schedule": "A,B,B,A,B,A,A,B",
            "quantile_method": "nearest_rank_ceil_p_times_n_minus_1",
        },
        "cold_jit": cold,
        "core_warm_abba": {
            "pilot": "ru-price-normalizer",
            "warm_client_precondition": True,
            "abba_schedule": "A,B,B,A,B,A,A,B",
            "python_ffi": py_core["python_ffi"],
            "python_ipc": py_core["python_ipc"],
            "node_ipc": node_core,
        },
        "ru_unit_shrinkflation": shrink,
        "humanizer_ru_negative": humanizer,
    }

    # Fail closed if any host home path or machine hostname leaked into leaf string values OR JSON text.
    # Avoid matching bare `home_dir.name` against fixed schema keys (e.g. HOME=/home/runner vs `runner_sha256`).
    home_dir = Path.home()
    home_variants = {str(home_dir), home_dir.as_posix(), str(home_dir).replace("\\", "\\\\")}
    hostname = socket.gethostname()
    user_path_re = (
        re.compile(
            r"(?:/home/|/Users/|[A-Za-z]:(?:[/\\]|\\\\)Users(?:[/\\]|\\\\))"
            + re.escape(home_dir.name)
            + r"(?:[/\\]|\\\\|$)",
            re.I,
        )
        if home_dir.name
        else None
    )
    path_re = re.compile(r"[A-Za-z]:(?:[/\\]|\\\\)Users(?:[/\\]|\\\\)|/Users/|/home/", re.I)

    def _has_leak(s: str) -> bool:
        low = s.lower()
        if any(tok and tok.lower() in low for tok in home_variants):
            return True
        if len(hostname) >= 3 and hostname.lower() in low:
            return True
        if user_path_re is not None and user_path_re.search(s):
            return True
        if path_re.search(s):
            return True
        return False

    def _scan_leaves(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(k, str) and (any(tok and tok.lower() in k.lower() for tok in home_variants) or path_re.search(k)):
                    raise RuntimeError("sanitization check failed: host path detected in benchmark key")
                _scan_leaves(v)
        elif isinstance(obj, list):
            for v in obj:
                _scan_leaves(v)
        elif isinstance(obj, str):
            if _has_leak(obj):
                raise RuntimeError("sanitization check failed: host path or machine identity detected in benchmark leaf")

    _scan_leaves(payload)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if _has_leak(text):
        raise RuntimeError("sanitization check failed: host path or machine identity detected in benchmark JSON")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8", newline="\n")
    if args.extra_out is not None:
        args.extra_out.parent.mkdir(parents=True, exist_ok=True)
        args.extra_out.write_text(text, encoding="utf-8", newline="\n")

    print(f"Wrote sanitized benchmark JSON -> {args.out}")
    print(json.dumps({
        "cold_first_eval_jit_ms": cold["first_eval_with_jit_median_ms"],
        "py_ffi_b1_f_can_us": py_core["python_ffi"]["batch_1"]["canary_on"]["f_mode"]["median_us_per_item"],
        "py_ffi_b1_w_can_us": py_core["python_ffi"]["batch_1"]["canary_on"]["w_mode"]["median_us_per_item"],
        "py_ffi_b1000_w_off_us": py_core["python_ffi"]["batch_1000"]["canary_off"]["w_mode"]["median_us_per_item"],
        "node_ipc_b1000_w_off_us": node_core["batch_1000"]["canary_off"]["w_mode"]["median_us_per_item"],
        "shrink_canary_off": shrink["canary_off"],
        "humanizer_negative": humanizer,
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
