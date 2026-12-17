#!/usr/bin/env python3
# START_MODULE_CONTRACT
# Module: M-INTEG (integrations/humanizer_ru/hygiene_audit.py)
# Purpose: Read-only parity, documented semantic gap audit, and honest ABBA micro-benchmark
#   harness comparing SpecBank `ru-text-hygiene` against `humanizer-ru`'s `clean_paste.py`
#   and pure-Python `DROP5_RX.subn` baseline.
# Scope: Never writes to upstream `humanizer-ru`; gracefully skips upstream corpus when
#   `--repo-path` is absent; scrubs all local/user paths from output; reports honest telemetry
#   without false drop-in or speedup claims.
# Depends: Python 3.13 stdlib, integrations.humanizer_ru.hygiene_adapter, optional SpecBank DLL.
# Links: M-INTEG, R-INTEG.humanizer-narrow-parity.
# END_MODULE_CONTRACT
# START_MODULE_MAP
# DOCUMENTED_GAPS          Explicit catalog of semantic differences between ru-text-hygiene & humanizer-ru
# BUILTIN_NARROW_CASES     Exact-parity cases inside the provably identical narrow prose subset
# load_upstream_clean_paste() Read-only dynamic module load from --repo-path (zero edits)
# collect_upstream_corpus() Read-only collection of .txt/.md prose chunks from --repo-path
# run_audit()              Runs narrow parity, gap-guard verification, corpus telemetry, and ABBA timings
# main()                   CLI entry point (`--repo-path`, `--state`, `--bin`, `--dll`, `--json`)
# END_MODULE_MAP

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from integrations.humanizer_ru.hygiene_adapter import (  # noqa: E402
    HumanizerHygieneAdapter,
    is_narrow_prose_eligible,
    scrub_paths,
    strip_invisibles_chunk_py,
    strip_invisibles_narrow_subn,
)

# START_BLOCK_CASES_AND_GAPS
# Cases where ru-text-hygiene intentionally differs from humanizer-ru clean_paste.py:
# our narrow-alphabet guard MUST route ALL of these to Python fallback!
DOCUMENTED_GAP_CASES: list[dict[str, str]] = [
    {
        "id": "GAP-BRAILLE-U2800",
        "text": "А\u2800Б",
        "reason": "clean_paste replaces U+2800 between non-ws with ASCII space; ru-text-hygiene deletes it",
    },
    {
        "id": "GAP-EMOJI-ZWJ",
        "text": "👩\u200D💻 тест",
        "reason": "clean_paste preserves valid emoji ZWJ sequences; ru-text-hygiene strips U+200D unconditionally",
    },
    {
        "id": "GAP-TYPOGRAPHY-QUOTES",
        "text": "1\u202F000 “руб…”",
        "reason": "ru-text-hygiene rewrites NNBSP/curly quotes/ellipsis; clean_paste keeps typography intact",
    },
    {
        "id": "GAP-LTR-MARK",
        "text": "а\u200Eб",
        "reason": "clean_paste strips 39+ invisible/bidi codepoints including U+200E; ru-text-hygiene keeps U+200E",
    },
    {
        "id": "GAP-GREEK-HOMOGLYPH",
        "text": "м\u03bfре",
        "reason": "clean_paste repairs Greek omicron homoglyphs; ru-text-hygiene only flags 19 ASCII Latin lookalikes",
    },
    {
        "id": "GAP-EM-DASH",
        "text": "Слово — тире",
        "reason": "U+2014 excluded from narrow alphabet so clean_paste handles prose/punctuation untouched",
    },
    {
        "id": "GAP-GUILLEMETS",
        "text": "«Ёлочки» и текст",
        "reason": "Guillemets lie outside the narrow ASCII+Cyrillic+5-invisible guard alphabet",
    },
]

BUILTIN_NARROW_CASES: list[str] = [
    "",
    "Привет мир 123",
    "Простой русский текст без невидимых знаков.\nВторая строка\tс табом.\r\n",
    "с\u200bистема без пере\u00adносов и \u2060джойнеров\ufeff",
    "\ufeffНачало\u200b\u200c\u2060конец",
    "ASCII + Кириллица Ёё 2026: (test) [ok] - 100%!",
    "сло\u200bво " * 50,
    "Текст с мягким пере\u00adносом и ZWNJ\u200c в середине слова.",
]
# END_BLOCK_CASES_AND_GAPS


# START_BLOCK_UPSTREAM_READONLY
def _find_clean_paste(repo_path: Path) -> Path | None:
    candidates = [
        repo_path / "skills" / "humanizer-ru" / "scripts" / "clean_paste.py",
        repo_path / "scripts" / "clean_paste.py",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def load_upstream_clean_paste(repo_path: Path) -> Any | None:
    """Read-only load of humanizer-ru's clean_paste.py (never writes __pycache__ into upstream)."""
    script = _find_clean_paste(repo_path)
    if script is None:
        return None
    old_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("_upstream_clean_paste_ro", script)
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = old_dont_write


def collect_upstream_corpus(repo_path: Path, max_files: int = 80) -> list[tuple[str, str]]:
    """Read-only collection of Russian prose samples from humanizer-ru's eval/corpus."""
    samples: list[tuple[str, str]] = []
    human_dir = repo_path / "eval" / "corpus" / "human"
    if human_dir.is_dir():
        for path in sorted(human_dir.glob("*.txt"))[:max_files]:
            try:
                samples.append((f"corpus/human/{path.name}", path.read_text(encoding="utf-8")))
            except OSError:
                continue
    return samples
# END_BLOCK_UPSTREAM_READONLY


# START_BLOCK_SPEC_STATE_SETUP
def _bootstrap_local_sdk() -> None:
    """Ensure local sdk/python is on sys.path before optional SpecBank SDK discovery (S5-17)."""
    sdk_dir = str(REPO_ROOT / "sdk" / "python")
    if Path(sdk_dir).is_dir() and sdk_dir not in sys.path:
        sys.path.insert(0, sdk_dir)


def _sdk_available() -> bool:
    _bootstrap_local_sdk()
    try:
        import specbank  # type: ignore[import-not-found]

        return hasattr(specbank, "SpecBank")
    except Exception:
        return False


def _find_release_bin() -> Path | None:
    exe = "specbank.exe" if sys.platform == "win32" else "specbank"
    cand = REPO_ROOT / "target" / "release" / exe
    return cand if cand.is_file() else None


def _find_release_dll() -> Path | None:
    _bootstrap_local_sdk()
    try:
        from specbank._ffi import _default_lib_name
    except Exception:
        return None
    cand = REPO_ROOT / "target" / "release" / _default_lib_name()
    return cand if cand.is_file() else None


def _ensure_hygiene_state(
    state_dir: Path | None,
    bin_path: Path | None,
    *,
    stack: contextlib.ExitStack | None = None,
) -> tuple[Path | None, Path | None]:
    """Return (state_dir, temp_dir_to_cleanup). Initializes temporary healthy state if needed."""
    if state_dir is not None and (state_dir / "ru-text-hygiene" / "head.json").is_file():
        return state_dir, None
    default_state = REPO_ROOT / "state"
    if state_dir is None and (default_state / "ru-text-hygiene" / "head.json").is_file():
        return default_state, None
    exe = bin_path or _find_release_bin()
    if exe is None or not exe.is_file():
        return None, None
    tmp = Path(tempfile.mkdtemp(prefix="sb-hygiene-audit-"))
    if stack is not None:
        stack.callback(shutil.rmtree, tmp, True)
    try:
        proc = subprocess.run(
            [str(exe), "--root", str(REPO_ROOT), "--state", str(tmp), "init", "ru-text-hygiene"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        shutil.rmtree(tmp, ignore_errors=True)
        return None, None
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    if proc.returncode != 0 or not (tmp / "ru-text-hygiene" / "head.json").is_file():
        shutil.rmtree(tmp, ignore_errors=True)
        return None, None
    return tmp, (None if stack is not None else tmp)
# END_BLOCK_SPEC_STATE_SETUP


# START_BLOCK_AUDIT_AND_BENCH
def _abba_bench(fn_a: Any, fn_b: Any, rounds: int = 7) -> dict[str, Any]:
    """Interleaved ABBA/BAAB micro-benchmark returning median microseconds per call."""
    # Warmup
    fn_a()
    fn_b()
    times_a: list[float] = []
    times_b: list[float] = []
    order = ("A", "B", "B", "A", "B", "A", "A", "B")
    for r in range(rounds):
        for tag in order:
            t0 = time.perf_counter_ns()
            if tag == "A":
                fn_a()
                times_a.append((time.perf_counter_ns() - t0) / 1000.0)
            else:
                fn_b()
                times_b.append((time.perf_counter_ns() - t0) / 1000.0)
        _ = r
    med_a = statistics.median(times_a)
    med_b = statistics.median(times_b)
    return {
        "median_a_us": round(med_a, 2),
        "median_b_us": round(med_b, 2),
        "ratio_a_over_b": round(med_a / med_b, 3) if med_b > 0 else None,
        "samples_per_side": len(times_a),
    }


def run_audit(
    *,
    repo_path: Path | None = None,
    state_dir: Path | None = None,
    bin_path: Path | None = None,
    dll_path: Path | None = None,
    verified_client: Any | None = None,
    shadow_client: Any | None = None,
) -> dict[str, Any]:
    upstream_mod = None
    upstream_status = "skipped_no_repo_path"
    fallback_fn = strip_invisibles_chunk_py
    corpus_samples: list[tuple[str, str]] = []

    if repo_path is not None:
        if repo_path.is_dir():
            upstream_mod = load_upstream_clean_paste(repo_path)
            if upstream_mod is not None and hasattr(upstream_mod, "_strip_invisibles_chunk"):
                fallback_fn = upstream_mod._strip_invisibles_chunk
                upstream_status = "loaded_readonly"
                corpus_samples = collect_upstream_corpus(repo_path)
            else:
                upstream_status = "clean_paste_not_found"
        else:
            upstream_status = "repo_path_missing"

    with contextlib.ExitStack() as stack:
        if verified_client is not None or shadow_client is not None:
            resolved_state = state_dir
            resolved_dll = dll_path
            specbank_configured = True
            effective_shadow_client = shadow_client if shadow_client is not None else verified_client
        else:
            sdk_ok = _sdk_available()
            resolved_dll = dll_path if dll_path is not None else (_find_release_dll() if sdk_ok else None)
            if sdk_ok and resolved_dll is not None:
                resolved_state, _tmp = _ensure_hygiene_state(state_dir, bin_path, stack=stack)
            else:
                resolved_state = None
            specbank_configured = sdk_ok and resolved_state is not None and resolved_dll is not None
            effective_shadow_client = None

        # 1. Verify documented gaps are 100% routed to Python fallback (NOT narrow-eligible)
        upstream_requested = repo_path is not None
        upstream_loaded = upstream_status == "loaded_readonly"
        upstream_ok = (not upstream_requested) or upstream_loaded
        gap_results: list[dict[str, Any]] = []
        gap_guard_ok = True
        for case in DOCUMENTED_GAP_CASES:
            eligible = is_narrow_prose_eligible(case["text"])
            py_local = strip_invisibles_chunk_py(case["text"], "", "")
            py_upstream = fallback_fn(case["text"], "", "") if upstream_loaded else None
            local_matches_upstream = (py_local == py_upstream) if upstream_loaded else None
            if eligible or (upstream_loaded and not local_matches_upstream):
                gap_guard_ok = False
            gap_results.append({
                "id": case["id"],
                "narrow_eligible": eligible,
                "local_matches_upstream": local_matches_upstream,
                "reason": case["reason"],
            })

        # 2. Verify exact parity on narrow prose cases across Python ref, DROP5 subn, shadow, verified
        narrow_mismatches = 0
        with HumanizerHygieneAdapter(
            mode="verified" if specbank_configured else "off",
            root=REPO_ROOT,
            state=resolved_state,
            dll_path=resolved_dll,
            verify_drop5=True,
            fallback_fn=fallback_fn,
            client=verified_client,
        ) as verified_adapter, HumanizerHygieneAdapter(
            mode="shadow" if specbank_configured else "off",
            root=REPO_ROOT,
            state=resolved_state,
            dll_path=resolved_dll,
            fallback_fn=fallback_fn,
            client=effective_shadow_client,
        ) as shadow_adapter:
            v_ok_before_narrow = verified_adapter.telemetry.specbank_ok
            v_fb_before_narrow = verified_adapter.telemetry.specbank_fallback
            s_chk_before = shadow_adapter.telemetry.shadow_checked
            s_fb_before = shadow_adapter.telemetry.specbank_fallback

            for text in BUILTIN_NARROW_CASES:
                if not is_narrow_prose_eligible(text):
                    raise AssertionError(f"builtin narrow case unexpectedly ineligible: {text!r}")
                ref = fallback_fn(text, "", "")
                subn = strip_invisibles_narrow_subn(text)
                ver = verified_adapter.strip_invisibles_chunk(text, "", "")
                shd = shadow_adapter.strip_invisibles_chunk(text, "", "")
                if not (ref == subn == ver == shd):
                    narrow_mismatches += 1

            # Also verify gap cases via verified_adapter return exact Python results
            for case in DOCUMENTED_GAP_CASES:
                ref = fallback_fn(case["text"], "", "")
                ver = verified_adapter.strip_invisibles_chunk(case["text"], "", "")
                if ver != ref:
                    narrow_mismatches += 1

            narrow_ok_delta = verified_adapter.telemetry.specbank_ok - v_ok_before_narrow
            narrow_fb_delta = verified_adapter.telemetry.specbank_fallback - v_fb_before_narrow
            shadow_chk_delta = shadow_adapter.telemetry.shadow_checked - s_chk_before
            shadow_fb_delta = shadow_adapter.telemetry.specbank_fallback - s_fb_before

            # 3. Upstream corpus telemetry (eligibility ratio + 100% parity on real Russian texts)
            v_fb_before_corpus = verified_adapter.telemetry.specbank_fallback
            corpus_total = len(corpus_samples)
            corpus_eligible = 0
            corpus_ineligible = 0
            corpus_mismatches = 0
            corpus_lines_total = 0
            corpus_lines_eligible = 0
            for _name, doc in corpus_samples:
                if is_narrow_prose_eligible(doc):
                    corpus_eligible += 1
                else:
                    corpus_ineligible += 1
                if verified_adapter.strip_invisibles_chunk(doc, "", "") != fallback_fn(doc, "", ""):
                    corpus_mismatches += 1
                for line in doc.splitlines():
                    corpus_lines_total += 1
                    if is_narrow_prose_eligible(line):
                        corpus_lines_eligible += 1
            corpus_fb_delta = verified_adapter.telemetry.specbank_fallback - v_fb_before_corpus

            # 4. Honest ABBA micro-benchmark on 200 narrow prose paragraphs (batch vs char-loop vs subn)
            bench_chunks = [
                (
                    f"Абзац {i}: обычный русский текст с невиди\u200bмым знаком и мягким пере\u00adносом "
                    "для честного замера скорости очистки без изменения смысла и пунктуации.\n"
                )
                * 4
                for i in range(200)
            ]
            # Verify batch parity before benchmarking
            v_ok_before_batch = verified_adapter.telemetry.specbank_ok
            v_fb_before_batch = verified_adapter.telemetry.specbank_fallback
            batch_py = [fallback_fn(c, "", "") for c in bench_chunks]
            batch_subn = [strip_invisibles_narrow_subn(c) for c in bench_chunks]
            batch_sb = verified_adapter.strip_invisibles_batch(bench_chunks, warm=True, canary=False)
            batch_parity_ok = (batch_py == batch_subn == batch_sb)
            batch_ok_delta = verified_adapter.telemetry.specbank_ok - v_ok_before_batch
            batch_fb_delta = verified_adapter.telemetry.specbank_fallback - v_fb_before_batch

            bench_py_vs_sb: dict[str, Any] | None = None
            bench_subn_vs_sb: dict[str, Any] | None = None
            bench_ok_delta = 0
            bench_fb_delta = 0
            honest_verdict = "specbank_unavailable_python_fallback_only"
            if (
                specbank_configured
                and verified_adapter.specbank_active
                and batch_parity_ok
                and batch_ok_delta == len(bench_chunks)
                and batch_fb_delta == 0
            ):
                v_ok_before_bench = verified_adapter.telemetry.specbank_ok
                v_fb_before_bench = verified_adapter.telemetry.specbank_fallback
                cand_py_vs_sb = _abba_bench(
                    lambda: [fallback_fn(c, "", "") for c in bench_chunks],
                    lambda: verified_adapter.strip_invisibles_batch(bench_chunks, warm=True, canary=False),
                    rounds=5,
                )
                cand_subn_vs_sb = _abba_bench(
                    lambda: [strip_invisibles_narrow_subn(c) for c in bench_chunks],
                    lambda: verified_adapter.strip_invisibles_batch(bench_chunks, warm=True, canary=False),
                    rounds=5,
                )
                bench_ok_delta = verified_adapter.telemetry.specbank_ok - v_ok_before_bench
                bench_fb_delta = verified_adapter.telemetry.specbank_fallback - v_fb_before_bench
                # V2-S4-06: Suppress benchmark numbers if SpecBank fell back to Python during ABBA.
                if bench_ok_delta > 0 and bench_fb_delta == 0:
                    bench_py_vs_sb = cand_py_vs_sb
                    bench_subn_vs_sb = cand_subn_vs_sb
                    subn_us = bench_subn_vs_sb["median_a_us"]
                    sb_us = bench_subn_vs_sb["median_b_us"]
                    py_us = bench_py_vs_sb["median_a_us"]
                    if sb_us < subn_us and sb_us < py_us:
                        honest_verdict = (
                            "specbank_batch_faster_than_both_py_and_subn_on_narrow_subset"
                        )
                    elif sb_us < py_us:
                        honest_verdict = (
                            "specbank_batch_faster_than_char_loop_but_drop5_subn_remains_faster_default_off_recommended"
                        )
                    else:
                        honest_verdict = "python_remains_faster_keep_default_off"
                else:
                    honest_verdict = "specbank_transport_failed_fallback_only"

            fallback_ok = (
                gap_guard_ok
                and narrow_mismatches == 0
                and corpus_mismatches == 0
                and batch_parity_ok
                and shadow_adapter.telemetry.shadow_mismatches == 0
            )
            specbank_transport_clean = (
                verified_adapter.specbank_active
                and narrow_ok_delta == len(BUILTIN_NARROW_CASES)
                and narrow_fb_delta == 0
                and corpus_fb_delta == 0
                and batch_ok_delta == len(bench_chunks)
                and batch_fb_delta == 0
                and bench_ok_delta > 0
                and bench_fb_delta == 0
                and shadow_chk_delta == len(BUILTIN_NARROW_CASES)
                and shadow_fb_delta == 0
            )
            specbank_executed_cleanly = specbank_transport_clean and fallback_ok
            if not specbank_configured:
                specbank_status = "skipped_specbank_unavailable"
            elif not verified_adapter.specbank_active:
                specbank_status = "specbank_init_failed"
                honest_verdict = "specbank_transport_failed_fallback_only"
            elif not fallback_ok:
                specbank_status = "specbank_parity_mismatch"
                bench_py_vs_sb = None
                bench_subn_vs_sb = None
            elif not specbank_transport_clean:
                specbank_status = "specbank_fallback_detected"
                honest_verdict = "specbank_transport_failed_fallback_only"
                bench_py_vs_sb = None
                bench_subn_vs_sb = None
            else:
                specbank_status = "verified_live"

            specbank_parity_pct: float | None
            if not specbank_configured or not verified_adapter.specbank_active:
                specbank_parity_pct = None
            elif not fallback_ok:
                specbank_parity_pct = 0.0
            elif not specbank_transport_clean:
                specbank_parity_pct = None
            else:
                specbank_parity_pct = 100.0

            ok = (
                upstream_ok
                and fallback_ok
                and specbank_executed_cleanly
                and bench_py_vs_sb is not None
                and bench_subn_vs_sb is not None
                if specbank_configured
                else (upstream_ok and fallback_ok)
            )
            report = {
                "ok": ok,
                "fallback_ok": fallback_ok,
                "pilot": "ru-text-hygiene",
                "upstream_requested": upstream_requested,
                "upstream_ok": upstream_ok,
                "upstream_status": upstream_status,
                "specbank_configured": specbank_configured,
                "specbank_available": verified_adapter.specbank_active,
                "specbank_status": specbank_status,
                "specbank_parity_pct": specbank_parity_pct,
                "narrow_cases_checked": len(BUILTIN_NARROW_CASES),
                "narrow_mismatches": narrow_mismatches,
                "narrow_specbank_ok": narrow_ok_delta,
                "narrow_specbank_fallback": narrow_fb_delta,
                "batch_specbank_ok": batch_ok_delta,
                "batch_specbank_fallback": batch_fb_delta,
                "bench_specbank_ok": bench_ok_delta,
                "bench_specbank_fallback": bench_fb_delta,
                "gap_guard_ok": gap_guard_ok,
                "documented_gaps": gap_results,
                "upstream_corpus": {
                    "documents_checked": corpus_total,
                    "documents_narrow_eligible": corpus_eligible,
                    "documents_routed_to_python": corpus_ineligible,
                    "document_eligibility_pct": round(100.0 * corpus_eligible / corpus_total, 2)
                    if corpus_total
                    else 0.0,
                    "lines_checked": corpus_lines_total,
                    "lines_narrow_eligible": corpus_lines_eligible,
                    "line_eligibility_pct": round(100.0 * corpus_lines_eligible / corpus_lines_total, 2)
                    if corpus_lines_total
                    else 0.0,
                    "corpus_mismatches": corpus_mismatches,
                    "note": (
                        "Real Russian prose typically contains guillemets, em-dashes, or NBSP, "
                        "so whole documents routinely route to Python while clean narrow prose "
                        "chunks qualify for verified acceleration."
                    ),
                },
                "batch_200_parity_ok": batch_parity_ok,
                "benchmarks_200_narrow_chunks": {
                    "py_char_loop_vs_specbank_warm_batch": bench_py_vs_sb,
                    "py_drop5_subn_vs_specbank_warm_batch": bench_subn_vs_sb,
                    "honest_verdict": honest_verdict,
                },
                "verified_telemetry": verified_adapter.telemetry.to_dict(),
                "shadow_telemetry": shadow_adapter.telemetry.to_dict(),
                "not_substitutable": [
                    "clean_paste.py full pipeline (citations, UTM stripping, code-fence/literal masks, homoglyph repair)",
                    "lint_style.py (NFC/CRLF, rules.json stylometry, protected spans, mixed_script diagnostics)",
                    "check_facts.py (numeric/date/name fact comparison)",
                ],
            }
            return json.loads(scrub_paths(json.dumps(report, ensure_ascii=False), repo_path))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only parity, gap, and benchmark audit for humanizer-ru + SpecBank ru-text-hygiene."
    )
    ap.add_argument("--repo-path", type=Path, default=None, help="Optional read-only path to humanizer-ru repo")
    ap.add_argument("--state", type=Path, default=None, help="Optional SpecBank state dir")
    ap.add_argument("--bin", type=Path, default=None, help="Optional specbank binary path")
    ap.add_argument("--dll", type=Path, default=None, help="Optional specbank_ffi DLL path")
    ap.add_argument("--json", action="store_true", help="Emit compact JSON report only")
    args = ap.parse_args(argv)

    env_repo = os.environ.get("HUMANIZER_RU_REPO")
    repo_path = args.repo_path if args.repo_path is not None else (Path(env_repo) if env_repo else None)
    report = run_audit(
        repo_path=repo_path,
        state_dir=args.state,
        bin_path=args.bin,
        dll_path=args.dll,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False))
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
# END_BLOCK_AUDIT_AND_BENCH
