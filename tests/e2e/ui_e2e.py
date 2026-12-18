#!/usr/bin/env python3
"""
SpecBank Mission Control — Playwright Chromium E2E Verification (SPEC.md §7.2 + SPEC-V2.md §4.2)

Covers:
- R-SEC-UI.loopback, R-SEC-UI.host-check, R-SEC-UI.origin-token, R-SEC-UI.csp, R-SEC-UI.no-innerhtml
- R-UI.e2e-cycle, R-UI.testids
- R-UI-V2.diff-readonly-scrubbed, R-UI-V2.fleet-and-report, R-UI-V2.inbox-and-compare, R-UI-V2.literal-and-compat
- Full v1 lifecycle on ru-price-normalizer:
  init faulty -> eval (wrong price) -> XSS probe -> attack import (G0 red) & loop (G2 red)
  -> stage (witness_firewall_verified=true + Copy Prompt/Rel-Path) -> heal reference_fix (gen+1, A->B, G0..G4 green)
  -> eval (129990 / 288867) -> Compare A-vs-B (OUTPUTS DIFFER) -> Bank A vs B Diff drawer + fuel delta
  -> Export Audit Report JSON & MD downloads (allowlisted, zero host paths/token, external_requests==0)
  -> witness -> bench (positive ops/s & MB/s, SHA-256 parity)
  -> rollback (gen+1, B->A; diff direction stays A->B!) -> rollback (gen+1, A->B) + fresh bench
  -> upgraded presets (G-PRICE-056, ZWSP+Braille, G-SWM-011/012/014)
  -> Dot Inbox closed-loop heal on ru-text-hygiene with literal XSS comment in C99 source rendered safely in diff view
  -> fleet telemetry pills -> layout verification at 1440x900 and 1280x800
  -> 0 console errors, 0 page errors, 0 external network requests.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright

EXPECTED_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def find_binary(repo_root: Path, explicit_bin: str | None) -> Path:
    if explicit_bin:
        p = Path(explicit_bin)
        if not p.is_file():
            raise FileNotFoundError(f"Explicit specbank binary not found: {p}")
        return p
    for rel in [
        "target/release/specbank.exe",
        "target/debug/specbank.exe",
        "target/release/specbank",
        "target/debug/specbank",
    ]:
        cand = repo_root / rel
        if cand.is_file():
            return cand
    raise FileNotFoundError("Could not find built specbank binary in target/{release,debug}")


def raw_http_request(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes = b"",
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in headers.items():
            conn.putheader(k, v)
        if body:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        resp_body = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp_body
    finally:
        conn.close()


def run_security_http_probes(port: int) -> str:
    host = f"127.0.0.1:{port}"
    origin = f"http://127.0.0.1:{port}"
    payload = json.dumps({"pilot": "ru-price-normalizer"}).encode("utf-8")

    # 1. Exact CSP header & zero CORS on GET /
    st, hdrs, html = raw_http_request(port, "GET", "/", {"Host": host})
    assert st == 200, f"GET / expected 200, got {st}"
    assert hdrs.get("content-security-policy") == EXPECTED_CSP, (
        f"CSP mismatch: {hdrs.get('content-security-policy')!r}"
    )
    assert not any(k.startswith("access-control-") for k in hdrs), (
        f"Unexpected CORS header present: {hdrs}"
    )
    m = re.search(r'<meta name="sb-token" content="([0-9a-f]{64})">', html)
    assert m is not None, "Missing 64-hex sb-token meta tag in index.html"
    token = m.group(1)

    # 2. Bad Host -> 403
    st_host, _, _ = raw_http_request(port, "GET", "/", {"Host": "evil.com"})
    assert st_host == 403, f"Bad Host expected 403, got {st_host}"

    # 3. Token-less POST /api/rollback -> 403
    st_notok, _, _ = raw_http_request(
        port,
        "POST",
        "/api/rollback",
        {"Host": host, "Origin": origin, "Content-Type": "application/json"},
        payload,
    )
    assert st_notok == 403, f"Token-less POST expected 403, got {st_notok}"

    # 4. Bad Origin POST /api/rollback -> 403
    st_orig, _, _ = raw_http_request(
        port,
        "POST",
        "/api/rollback",
        {
            "Host": host,
            "Origin": "http://evil.com",
            "Content-Type": "application/json",
            "X-SpecBank-Token": token,
        },
        payload,
    )
    assert st_orig == 403, f"Bad Origin POST expected 403, got {st_orig}"

    # 5. v2 sensitive GETs require X-SpecBank-Token header & reject cross-site Sec-Fetch-Site / bad query params
    for sens_path in [
        "/api/diff?pilot=ru-price-normalizer",
        "/api/dot-inbox?pilot=ru-price-normalizer",
        "/api/report?pilot=ru-price-normalizer&format=json",
    ]:
        st_s, hdrs_s, _ = raw_http_request(port, "GET", sens_path, {"Host": host})
        assert st_s == 403, f"Token-less GET {sens_path} expected 403, got {st_s}"
        assert "content-disposition" not in hdrs_s, f"Error GET {sens_path} must not attach Content-Disposition"

    st_sfs, _, _ = raw_http_request(
        port,
        "GET",
        "/api/diff?pilot=ru-price-normalizer",
        {"Host": host, "X-SpecBank-Token": token, "Sec-Fetch-Site": "cross-site"},
    )
    assert st_sfs == 403, f"Cross-site Sec-Fetch-Site expected 403, got {st_sfs}"

    st_dup, _, _ = raw_http_request(
        port,
        "GET",
        "/api/diff?pilot=ru-price-normalizer&pilot=ru-text-hygiene",
        {"Host": host, "X-SpecBank-Token": token},
    )
    assert st_dup == 400, f"Duplicate query param expected 400, got {st_dup}"

    st_unk, _, _ = raw_http_request(port, "GET", "/api/fleet?extra=1", {"Host": host})
    assert st_unk == 400, f"Unknown query param on /api/fleet expected 400, got {st_unk}"

    st_fl, _, fl_body = raw_http_request(port, "GET", "/api/fleet", {"Host": host})
    assert st_fl == 200, f"GET /api/fleet expected 200, got {st_fl}"
    fl_json = json.loads(fl_body)
    assert fl_json.get("ok") is True and fl_json.get("dot_inbox_configured") is True

    return token


def build_dot_reply_md(binding: dict, c_src: str) -> str:
    block = json.dumps({"binding": binding, "root_cause": ["active_slot.c:1-5"]}, indent=2)
    clean_c = c_src.replace("\r\n", "\n")
    return (
        "Fixed candidate ready.\n\n"
        f"```json\n{block}\n```\n\n"
        f"```c\n/* SPECBANK_CANDIDATE_BEGIN */\n{clean_c}\n/* SPECBANK_CANDIDATE_END */\n```\n\n"
        "<!-- END_OF_REPORT -->\n"
    )


def save_screenshot(
    page,
    name: str,
    description: str,
    ui_dir: Path,
    brain_dir: Path | None,
    saved: list[tuple[Path, str]],
) -> None:
    ui_dir.mkdir(parents=True, exist_ok=True)
    target = ui_dir / name
    page.screenshot(path=str(target), full_page=True)
    if brain_dir is not None:
        brain_dir.mkdir(parents=True, exist_ok=True)
        brain_copy = brain_dir / name
        shutil.copy2(target, brain_copy)
        saved.append((brain_copy, description))
    else:
        saved.append((target, description))


def main() -> int:
    parser = argparse.ArgumentParser(description="SpecBank Mission Control Playwright E2E")
    if not __debug__:
        raise SystemExit("Refusing to run UI E2E suite with Python -O / PYTHONOPTIMIZE (asserts disabled)")
    parser.add_argument(
        "--bin",
        dest="binary",
        default=os.environ.get("SPECBANK_BIN") or None,
        help="Path to specbank binary (defaults to SPECBANK_BIN or target/{release,debug}/specbank)",
    )
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parents[2]),
        help="SpecBank repository root",
    )
    parser.add_argument(
        "--screens-dir",
        default=os.environ.get("SPECBANK_E2E_SCREENS_DIR", ""),
        help="Directory where fresh E2E PNG screenshots are written (defaults to .grace/evidence/ui)",
    )
    parser.add_argument(
        "--brain-dir",
        default=os.environ.get("SPECBANK_BRAIN_DIR", ""),
        help="Optional conversation brain directory for Screenshot copies",
    )
    args = parser.parse_args()

    repo_root = Path(args.root).resolve()
    binary = find_binary(repo_root, args.binary)
    ui_evidence_dir = Path(args.screens_dir).resolve() if args.screens_dir else (repo_root / ".grace" / "evidence" / "ui")
    brain_dir = Path(args.brain_dir).resolve() if args.brain_dir else None

    tmp_state = Path(tempfile.mkdtemp(prefix="specbank-e2e-state-"))
    tmp_inbox = Path(tempfile.mkdtemp(prefix="specbank-e2e-inbox-"))
    proc: subprocess.Popen[str] | None = None
    saved_screens: list[tuple[Path, str]] = []

    try:
        proc = subprocess.Popen(
            [
                str(binary),
                "--root",
                str(repo_root),
                "--state",
                str(tmp_state),
                "ui",
                "--port",
                "0",
                "--dot-inbox",
                str(tmp_inbox),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert proc.stdout is not None and proc.stderr is not None
        # S4-21: drain stdout and stderr on daemon threads so the 15s startup deadline is truly bounded.
        out_q: queue.Queue[str | None] = queue.Queue()
        stderr_lines: list[str] = []

        def _drain_stdout(pipe) -> None:
            try:
                for line in pipe:
                    out_q.put(line)
            finally:
                out_q.put(None)

        def _drain_stderr(pipe) -> None:
            for line in pipe:
                stderr_lines.append(line)

        threading.Thread(target=_drain_stdout, args=(proc.stdout,), daemon=True).start()
        threading.Thread(target=_drain_stderr, args=(proc.stderr,), daemon=True).start()

        url = ""
        deadline = time.monotonic() + 15.0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                line = out_q.get(timeout=min(remaining, 0.5))
            except queue.Empty:
                if proc.poll() is not None:
                    raise RuntimeError(
                        f"specbank ui exited prematurely ({proc.returncode}): {''.join(stderr_lines)}"
                    )
                continue
            if line is None:
                err_txt = "".join(stderr_lines)
                raise RuntimeError(
                    f"specbank ui closed stdout before emitting SPECBANK_UI_URL (rc={proc.poll()}): {err_txt}"
                )
            stripped = line.strip()
            if stripped.startswith("SPECBANK_UI_URL="):
                url = stripped.split("=", 1)[1].strip()
                break
        if not url:
            raise RuntimeError(
                f"Timed out after 15s waiting for SPECBANK_UI_URL from specbank ui: {''.join(stderr_lines)}"
            )

        parsed = urlparse(url)
        assert parsed.hostname == "127.0.0.1", f"Non-loopback URL: {url}"
        port = parsed.port
        assert port is not None

        # HTTP-level R-SEC-UI + R-UI-V2 checks against live server.
        session_token = run_security_http_probes(port)

        console_errors: list[str] = []
        page_errors: list[str] = []
        external_requests: list[str] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                viewport={"width": 1440, "height": 900},
                accept_downloads=True,
            )
            # V2-S3-13: monitor external requests across ALL pages in the BrowserContext.
            context.on(
                "request",
                lambda req: external_requests.append(req.url)
                if not req.url.startswith(f"http://127.0.0.1:{port}/")
                and req.url != f"http://127.0.0.1:{port}"
                and not req.url.startswith(f"blob:http://127.0.0.1:{port}/")
                and not req.url.startswith("data:")
                else None,
            )
            page = context.new_page()

            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            resp = page.goto(url, wait_until="networkidle")
            assert resp is not None and resp.status == 200
            assert resp.headers.get("content-security-policy") == EXPECTED_CSP

            # Verify layout at 1440x900 (no horizontal overflow).
            overflow_1440 = page.evaluate(
                "document.documentElement.scrollWidth - window.innerWidth"
            )
            assert overflow_1440 <= 2, f"Horizontal overflow at 1440x900: {overflow_1440}px"

            # Verify upgraded preset count on ru-price-normalizer (4 v1 + G-PRICE-056 = 5)
            assert page.locator('[data-testid="preset-chips"] button').count() == 5

            # 1. Init faulty on ru-price-normalizer
            page.locator('[data-testid="select-init-from"]').select_option("faulty")
            page.locator('[data-testid="btn-init"]').click()
            page.locator('[data-testid="gen-badge"]').filter(has_text="GEN 1").wait_for(timeout=30000)
            assert "ACTIVE: A" in page.locator('[data-testid="active-badge"]').inner_text()
            assert page.locator('[data-testid="status-badge"]').inner_text().strip() == "DEGRADED"

            # 2. Eval NBSP input on faulty Bank A -> wrong price (29990, not 129990)
            sample_input = "Молоко 1\u202F299,90 ₽ / 450 г (было 1 599 ₽)"
            page.locator('[data-testid="eval-mode"]').select_option("utf8")
            page.locator('[data-testid="eval-input"]').fill(sample_input)
            page.locator('[data-testid="btn-eval"]').click()
            eval_box = page.locator('[data-testid="eval-output"]')
            eval_box.filter(has_text="price_kop").wait_for(timeout=10000)
            faulty_eval_text = eval_box.inner_text()
            assert "29990" in faulty_eval_text and "129990" not in faulty_eval_text, (
                f"Expected faulty Bank A bug (29990), got:\n{faulty_eval_text}"
            )
            save_screenshot(
                page,
                "01-faulty-bank-a.png",
                "Bank A active DEGRADED with NBSP price bug (29990 instead of 129990)",
                ui_evidence_dir,
                brain_dir,
                saved_screens,
            )

            # 3. XSS probe -> window.__xss === undefined and literal payload rendered
            xss_payload = "<img src=x onerror=window.__xss=1>"
            page.locator('[data-testid="eval-input"]').fill(xss_payload)
            page.locator('[data-testid="btn-eval"]').click()
            eval_box.filter(has_text=xss_payload).wait_for(timeout=10000)
            xss_safe = page.evaluate("typeof window.__xss === 'undefined'")
            assert xss_safe, "XSS payload executed! window.__xss is defined!"

            # 4. Attack `import` (G0 red, bank_active_unchanged=true, gen stays 1)
            page.locator('[data-testid="select-attack"]').select_option("import")
            page.locator('[data-testid="btn-attack"]').click()
            receipt_box = page.locator('[data-testid="receipt-panel"]')
            receipt_box.filter(has_text="ERR_WASM_IMPORT_FORBIDDEN").wait_for(timeout=30000)
            assert (
                receipt_box.locator('[data-gate="g0"]').get_attribute("data-status") == "fail"
            ), "import attack must mark G0 fail"
            receipt_text_import = receipt_box.inner_text()
            assert "bank_active_unchanged" in receipt_text_import and "true" in receipt_text_import.lower()
            assert "GEN 1" in page.locator('[data-testid="gen-badge"]').inner_text()

            # 5. Attack `loop` (G2 red, bank_active_unchanged=true, gen stays 1)
            page.locator('[data-testid="select-attack"]').select_option("loop")
            page.locator('[data-testid="btn-attack"]').click()
            receipt_box.filter(has_text="ERR_FUEL_EXHAUSTED").wait_for(timeout=30000)
            assert (
                receipt_box.locator('[data-gate="g1"]').get_attribute("data-status") == "skip"
            ), "S4-17 loop attack must mark G1 skip"
            assert (
                receipt_box.locator('[data-gate="g2"]').get_attribute("data-status") == "fail"
            ), "loop attack must mark G2 fail"
            receipt_text_loop = receipt_box.inner_text()
            assert "bank_active_unchanged" in receipt_text_loop and "true" in receipt_text_loop.lower()
            assert "GEN 1" in page.locator('[data-testid="gen-badge"]').inner_text()
            save_screenshot(
                page,
                "02-attack-rejected.png",
                "Adversarial loop attack blocked at G2 (ERR_FUEL_EXHAUSTED); Bank A unchanged",
                ui_evidence_dir,
                brain_dir,
                saved_screens,
            )

            # 6. Stage incident pack -> witness_firewall_verified=true + v2 Copy Prompt / Copy Rel-Path buttons
            page.locator('[data-testid="btn-stage"]').click()
            receipt_box.filter(has_text="witness_firewall_verified=true").wait_for(timeout=20000)
            copy_prompt_btn = receipt_box.locator('[data-testid="btn-copy-prompt"]')
            assert copy_prompt_btn.is_visible()
            assert receipt_box.locator('[data-testid="btn-copy-pack-rel"]').is_visible()
            assert "state/ru-price-normalizer/incidents/" in receipt_box.inner_text()

            # V2-S3-17: keyboard focus on Copy Prompt MUST survive two completed 1s /api/state polls.
            copy_prompt_btn.focus()
            assert (
                page.evaluate(
                    "document.activeElement && document.activeElement.dataset && document.activeElement.dataset.testid"
                )
                == "btn-copy-prompt"
            )
            for _ in range(2):
                with page.expect_response(
                    lambda r: "/api/state" in r.url
                    and r.request.method == "GET"
                    and r.status == 200,
                    timeout=5000,
                ):
                    pass
            assert (
                page.evaluate(
                    "document.activeElement && document.activeElement.dataset && document.activeElement.dataset.testid"
                )
                == "btn-copy-prompt"
            ), "V2-S3-17: polling destroyed keyboard focus on Copy Prompt button"

            # 7. Heal standby via reference_fix -> gen 2, active B, HEALTHY, G0..G4 green
            page.locator('[data-testid="select-heal-source"]').select_option("reference_fix")
            page.locator('[data-testid="btn-heal"]').click()
            page.locator('[data-testid="gen-badge"]').filter(has_text="GEN 2").wait_for(timeout=60000)
            assert "ACTIVE: B" in page.locator('[data-testid="active-badge"]').inner_text()
            assert page.locator('[data-testid="status-badge"]').inner_text().strip() == "HEALTHY"
            card_b = page.locator('[data-testid="card-bank-b"]')
            for g in ["g0", "g1", "g2", "g3", "g4"]:
                assert (
                    card_b.locator(f'[data-gate="{g}"]').get_attribute("data-status") == "pass"
                ), f"Bank B gate {g} must be pass after heal"

            # 7b. Verify Fleet telemetry inside existing pilot pill updated cleanly
            page.locator('[data-testid="fleet-tele-ru-price-normalizer"]').filter(
                has_text="g2·B"
            ).wait_for(timeout=10000)
            assert (
                page.locator('[data-testid="pilot-ru-price-normalizer"] .fleet-dot').get_attribute(
                    "data-status"
                )
                == "HEALTHY"
            )

            # 8. Re-evaluate exact same NBSP input -> now 129990 / 288867!
            page.locator('[data-testid="eval-input"]').fill(sample_input)
            page.locator('[data-testid="btn-eval"]').click()
            eval_box.filter(has_text="129990").wait_for(timeout=10000)
            healed_text = eval_box.inner_text()
            assert "129990" in healed_text and "288867" in healed_text, (
                f"Expected healed price 129990 & unit_price 288867, got:\n{healed_text}"
            )
            save_screenshot(
                page,
                "03-healed-bank-b.png",
                "Bank B active HEALTHY (G0-G4 pass, GEN 2) with exact 129990 / 288867 eval",
                ui_evidence_dir,
                brain_dir,
                saved_screens,
            )

            # 8b. Compare A-vs-B toggle -> Bank B (129990) vs standby Bank A (29990) -> OUTPUTS DIFFER (V2-S3-14 exact kv)
            page.locator('[data-testid="toggle-compare"]').check()
            page.locator('[data-testid="btn-eval"]').click()
            cmp_box = page.locator('[data-testid="eval-compare-box"]')
            cmp_box.filter(has_text="OUTPUTS DIFFER").wait_for(timeout=10000)
            cmp_kv = dict(
                cmp_box.evaluate(
                    "el => Array.from(el.querySelectorAll('.kv-item')).map(it => ["
                    "(it.querySelector('.kv-key')?.textContent || '').trim(), "
                    "(it.querySelector('.kv-val')?.textContent || '').trim()])"
                )
            )
            assert cmp_kv.get("standby bank") == "A", (
                f"Expected standby bank == 'A', got {cmp_kv}"
            )
            assert cmp_kv.get("price_kop") == "29990", (
                f"Expected exact standby Bank A price_kop == '29990', got {cmp_kv}"
            )
            page.locator('[data-testid="toggle-compare"]').uncheck()

            # 8c. Expand Bank A vs Bank B Diff Drawer -> A left, B right, unified hunks + golden fuel delta
            # V2-S3-15: measure populated 1440x900 overflow BOTH closed and open (with diff fully loaded).
            overflow_1440_closed = page.evaluate(
                "document.documentElement.scrollWidth - window.innerWidth"
            )
            assert overflow_1440_closed <= 2, (
                f"Horizontal overflow at 1440x900 (populated, diff closed): {overflow_1440_closed}px"
            )
            page.locator('[data-testid="diff-summary"]').click()
            page.locator('[data-testid="diff-panel"][open]').wait_for(timeout=10000)
            diff_lines = page.locator('[data-testid="diff-lines"]')
            diff_lines.wait_for(timeout=15000)
            assert diff_lines.locator('[data-kind="hunk"]').count() >= 1
            assert diff_lines.locator('[data-kind="add"]').count() >= 1
            assert diff_lines.locator('[data-kind="del"]').count() >= 1
            diff_body = page.locator('[data-testid="diff-body"]')
            diff_body.filter(has_text="LEFT BANK A (STANDBY)").wait_for(timeout=10000)
            diff_body.filter(has_text="RIGHT BANK B (ACTIVE)").wait_for(timeout=10000)
            diff_body_text = diff_body.inner_text()
            assert "GOLDEN FUEL" in diff_body_text
            overflow_1440_open = page.evaluate(
                "document.documentElement.scrollWidth - window.innerWidth"
            )
            assert overflow_1440_open <= 2, (
                f"Horizontal overflow at 1440x900 (populated, diff open): {overflow_1440_open}px"
            )
            save_screenshot(
                page,
                "05-diff-and-compare.png",
                "Collapsible Bank A (left) vs Bank B (right) diff with golden fuel delta and A-vs-B compare",
                ui_evidence_dir,
                brain_dir,
                saved_screens,
            )

            # 8d. Export Audit Report (JSON & MD) via real browser downloads (zero host paths / token / external reqs)
            with page.expect_download(timeout=15000) as dl_json_info:
                page.locator('[data-testid="btn-export-json"]').click()
            dl_json = dl_json_info.value
            assert dl_json.suggested_filename == "specbank-ru-price-normalizer-g2.json", (
                f"Unexpected JSON filename: {dl_json.suggested_filename}"
            )
            dl_json_path = dl_json.path()
            assert dl_json_path is not None
            json_report_text = Path(dl_json_path).read_text(encoding="utf-8")
            json_report = json.loads(json_report_text)
            assert json_report["schema"] == "specbank.audit_report.v1"
            assert json_report["pilot"] == "ru-price-normalizer"
            assert json_report["gen"] == 2 and json_report["active"] == "B"
            assert session_token not in json_report_text
            assert str(tmp_state) not in json_report_text
            assert str(repo_root) not in json_report_text
            assert "hidden_commit" not in json_report_text

            with page.expect_download(timeout=15000) as dl_md_info:
                page.locator('[data-testid="btn-export-md"]').click()
            dl_md = dl_md_info.value
            assert dl_md.suggested_filename == "specbank-ru-price-normalizer-g2.md", (
                f"Unexpected MD filename: {dl_md.suggested_filename}"
            )
            dl_md_path = dl_md.path()
            assert dl_md_path is not None
            md_report_text = Path(dl_md_path).read_text(encoding="utf-8")
            assert "# SpecBank Audit Report — ru-price-normalizer" in md_report_text
            assert session_token not in md_report_text
            assert str(tmp_state) not in md_report_text

            # 8e. Upgraded preset G-PRICE-056 Overflow -> returns SLOT ERR -2 cleanly
            page.locator('[data-testid="preset-chips"] button', has_text="G-PRICE-056").click()
            assert (
                page.locator('[data-testid="eval-input"]').input_value()
                == "0,01 ₽ / 999999999999999.99 ₽"
            )
            page.locator('[data-testid="btn-eval"]').click()
            eval_box.filter(has_text="SLOT ERR -2").wait_for(timeout=10000)

            # 9. Witness run on Bank B -> assert clean=True, rolled_back=False, failed_count==0 (V2-S3-16)
            with page.expect_response(
                lambda r: r.url.endswith("/api/witness") and r.request.method == "POST",
                timeout=30000,
            ) as witness_resp_info:
                page.locator('[data-testid="btn-witness"]').click()
            witness_resp = witness_resp_info.value
            assert witness_resp.status == 200, f"Witness HTTP error: {witness_resp.status}"
            witness_payload = witness_resp.json()
            assert witness_payload.get("ok") is True, f"Witness not ok: {witness_payload}"
            assert witness_payload.get("clean") is True, f"Witness not clean: {witness_payload}"
            assert witness_payload.get("rolled_back") is False, f"Unexpected rollback: {witness_payload}"
            assert witness_payload.get("failed_count") == 0, f"Unexpected witness failures: {witness_payload}"
            page.locator('[data-testid="timeline-list"] [data-actor="WITNESS"]').first.wait_for(
                timeout=30000
            )
            # Test role filter chip WITNESS -> ALL
            page.locator('[data-testid="filter-WITNESS"]').click()
            witness_items = page.locator('[data-testid="timeline-list"] li[data-actor]')
            assert witness_items.count() >= 1
            for i in range(witness_items.count()):
                assert witness_items.nth(i).get_attribute("data-actor") == "WITNESS"
            page.locator('[data-testid="filter-ALL"]').click()

            # 10. ABBA Bench on verified Bank B -> positive ops/s & MB/s + SHA-256 parity
            page.locator('[data-testid="btn-bench"]').click()
            bench_box = page.locator('[data-testid="bench-panel"]')
            bench_box.filter(has_text="SHA-256 PARITY OK").wait_for(timeout=90000)
            bench_text = bench_box.inner_text()
            assert "ops/s" in bench_text and "MB/s" in bench_text
            nums = [float(x) for x in re.findall(r"([0-9]+\.[0-9]+)\s+ops/s", bench_text)]
            assert len(nums) >= 5 and all(v > 0.0 for v in nums), (
                f"Expected 5 positive ops/s treatments, got {nums} in:\n{bench_text}"
            )
            save_screenshot(
                page,
                "04-bench-and-timeline.png",
                "ABBA/BAAB throughput bars with SHA-256 parity and hash-chained ledger timeline",
                ui_evidence_dir,
                brain_dir,
                saved_screens,
            )

            # 11. Rollback (gen+1 -> GEN 3, active B -> A); diff panel MUST keep Bank A left & Bank B right!
            page.locator('[data-testid="btn-rollback"]').click()
            page.locator('[data-testid="gen-badge"]').filter(has_text="GEN 3").wait_for(timeout=20000)
            assert "ACTIVE: A" in page.locator('[data-testid="active-badge"]').inner_text()
            page.locator('[data-testid="diff-body"]').filter(
                has_text="LEFT BANK A (ACTIVE)"
            ).wait_for(timeout=15000)
            assert "RIGHT BANK B (STANDBY)" in page.locator('[data-testid="diff-body"]').inner_text()

            # V2-S3-08: stage at GEN 3 (shows Copy Prompt), then rollback to GEN 4 (no receipt) MUST clear Copy Prompt!
            page.locator('[data-testid="btn-stage"]').click()
            receipt_box.locator('[data-testid="btn-copy-prompt"]').wait_for(timeout=20000)

            # 11b. S4-20: Rollback back to verified Bank B (GEN 4) and assert a FRESH post-rollback
            # /api/bench call returns positive ops/s across all 5 treatments.
            page.locator('[data-testid="btn-rollback"]').click()
            page.locator('[data-testid="gen-badge"]').filter(has_text="GEN 4").wait_for(timeout=20000)
            assert "ACTIVE: B" in page.locator('[data-testid="active-badge"]').inner_text()
            assert receipt_box.locator('[data-testid="btn-copy-prompt"]').count() == 0, (
                "V2-S3-08: stale Copy Prompt button remained after rollback"
            )
            assert receipt_box.locator('[data-testid="btn-copy-pack-rel"]').count() == 0, (
                "V2-S3-08: stale Copy Rel-Path button remained after rollback"
            )
            with page.expect_response(
                lambda r: r.url.endswith("/api/bench") and r.request.method == "POST",
                timeout=90000,
            ) as bench_resp_info:
                page.locator('[data-testid="btn-bench"]').click()
            bench_resp = bench_resp_info.value
            assert bench_resp.status == 200, f"Post-rollback bench failed: {bench_resp.status}"
            bench_payload = bench_resp.json()
            assert bench_payload.get("ok") is True
            bench_data = bench_payload.get("bench", {})
            assert bench_data.get("sha_parity") is True
            post_treatments = bench_data.get("treatments", [])
            assert len(post_treatments) == 5 and all(
                float(t.get("ops_per_s", 0.0)) > 0.0 for t in post_treatments
            ), f"Post-rollback bench must return 5 positive ops/s treatments: {post_treatments}"

            # 11c. S4-03 + v2 Presets + Dot Inbox Heal + XSS-in-Source Diff Proof on ru-text-hygiene
            page.locator('[data-testid="pilot-swm-frame-codec"]').click()
            page.locator('[data-testid="status-badge"]').filter(has_text="UNINITIALIZED").wait_for(
                timeout=10000
            )
            assert page.locator('[data-testid="preset-chips"] button').count() == 6
            swm_chip_text = page.locator('[data-testid="preset-chips"]').inner_text()
            assert "G-SWM-011" in swm_chip_text and "G-SWM-012" in swm_chip_text and "G-SWM-014" in swm_chip_text

            page.locator('[data-testid="pilot-ru-text-hygiene"]').click()
            page.locator('[data-testid="status-badge"]').filter(has_text="UNINITIALIZED").wait_for(
                timeout=10000
            )
            assert "129990" not in page.locator('[data-testid="eval-output"]').inner_text()
            assert page.locator('[data-testid="preset-chips"] button').count() == 4
            # V2-S3-12: click ZWSP + Braille blank chip and verify exact string with all 3 stealth invisibles.
            hyg_chip = page.locator('[data-testid="preset-chips"] button', has_text="ZWSP + Braille blank")
            hyg_chip.click()
            assert page.locator('[data-testid="eval-input"]').input_value() == "Пр\u200Bи\u2800в\u00ADет", (
                f"V2-S3-12 unexpected hygiene preset value: {page.locator('[data-testid=\"eval-input\"]').input_value()!r}"
            )

            # Init faulty + Stage on ru-text-hygiene, drop Dot reply with literal XSS comment into --dot-inbox,
            # heal via 1-click Dot Inbox UI button, and prove diff panel renders XSS comment literally via textContent!
            page.locator('[data-testid="select-init-from"]').select_option("faulty")
            page.locator('[data-testid="btn-init"]').click()
            page.locator('[data-testid="gen-badge"]').filter(has_text="GEN 1").wait_for(timeout=30000)

            with page.expect_response(
                lambda r: r.url.endswith("/api/stage") and r.request.method == "POST",
                timeout=20000,
            ) as hyg_stage_info:
                page.locator('[data-testid="btn-stage"]').click()
            hyg_stage = hyg_stage_info.value.json()
            assert hyg_stage.get("ok") is True
            hyg_binding = hyg_stage["incident"]["binding"]

            diff_xss_line = "/* <img src=x onerror=window.__diff_xss=1> */"
            hyg_good_src = (repo_root / "pilots" / "ru-text-hygiene" / "slot.c").read_text(
                encoding="utf-8"
            )
            inbox_reply = build_dot_reply_md(hyg_binding, f"{diff_xss_line}\n{hyg_good_src}")
            (tmp_inbox / "ru-text-hygiene.md").write_text(inbox_reply, encoding="utf-8", newline="\n")

            page.locator('[data-testid="btn-inbox-refresh"]').click()
            inbox_panel = page.locator('[data-testid="dot-inbox-panel"]')
            inbox_panel.filter(has_text="ru-text-hygiene.md").wait_for(timeout=10000)
            inbox_panel.filter(has_text="BINDING MATCH").wait_for(timeout=10000)
            page.locator('[data-testid="btn-inbox-heal"]').first.click()
            page.locator('[data-testid="gen-badge"]').filter(has_text="GEN 2").wait_for(timeout=60000)
            assert "ACTIVE: B" in page.locator('[data-testid="active-badge"]').inner_text()
            assert page.locator('[data-testid="status-badge"]').inner_text().strip() == "HEALTHY"

            # Verify literal XSS comment in Bank B source renders safely in diff panel!
            page.locator('[data-testid="diff-lines"]').filter(has_text=diff_xss_line).wait_for(
                timeout=15000
            )
            diff_xss_safe = page.evaluate("typeof window.__diff_xss === 'undefined'")
            assert diff_xss_safe, "XSS payload inside C99 source executed in diff panel!"

            # Verify both fleet pills show live HEALTHY telemetry
            page.locator('[data-testid="fleet-tele-ru-text-hygiene"]').filter(
                has_text="g2·B"
            ).wait_for(timeout=10000)
            page.locator('[data-testid="pilot-ru-price-normalizer"]').click()
            page.locator('[data-testid="gen-badge"]').filter(has_text="GEN 4").wait_for(timeout=10000)

            # 12. V2-S3-15: Verify 1280x800 viewport layout (no horizontal overflow with populated diff open AND closed,
            # waiting explicitly on real DOM state instead of fixed sleeps).
            page.set_viewport_size({"width": 1280, "height": 800})
            page.locator('[data-testid="diff-panel"][open]').wait_for(timeout=15000)
            page.locator('[data-testid="diff-lines"]').wait_for(timeout=15000)
            page.locator('[data-testid="diff-body"]').filter(
                has_text="LEFT BANK A (STANDBY)"
            ).wait_for(timeout=15000)
            page.locator('[data-testid="diff-body"]').filter(
                has_text="RIGHT BANK B (ACTIVE)"
            ).wait_for(timeout=15000)
            overflow_1280_open = page.evaluate(
                "document.documentElement.scrollWidth - window.innerWidth"
            )
            assert overflow_1280_open <= 2, (
                f"Horizontal overflow at 1280x800 (diff open): {overflow_1280_open}px"
            )
            page.locator('[data-testid="diff-summary"]').click()
            page.locator('[data-testid="diff-panel"]:not([open])').wait_for(
                state="attached", timeout=10000
            )
            overflow_1280 = page.evaluate(
                "document.documentElement.scrollWidth - window.innerWidth"
            )
            assert overflow_1280 <= 2, f"Horizontal overflow at 1280x800 (diff closed): {overflow_1280}px"
            page.close()

            # 13. Dedicated error-path page verifying S4-16 (odd hex -> ERR: ERR_USAGE, never OK · ret=undefined)
            # and S4-04 (poll failure -> STALE status badge + banner, recovered on next ok poll).
            # V2-S3-13: attach console + pageerror listeners before goto(); external requests tracked on context.
            err_page = context.new_page()
            expected_err_console = {
                "allow_eval_400": False,
                "allow_state_500": False,
                "allow_state_abort": False,
            }

            def _on_err_console(msg):
                if msg.type != "error":
                    return
                loc_url = (msg.location or {}).get("url", "")
                txt = msg.text or ""
                if (
                    expected_err_console["allow_eval_400"]
                    and loc_url.endswith("/api/eval")
                    and "400" in txt
                ):
                    return
                if (
                    expected_err_console["allow_state_500"]
                    and "/api/state" in loc_url
                    and "500" in txt
                ):
                    return
                if (
                    expected_err_console["allow_state_abort"]
                    and ("/api/state" in loc_url or "ERR_ABORTED" in txt or "ERR_FAILED" in txt)
                ):
                    return
                console_errors.append(f"[err_page] {txt} ({loc_url})")

            err_page.on("console", _on_err_console)
            err_page.on("pageerror", lambda err: page_errors.append(f"[err_page] {err}"))
            err_page.goto(url, wait_until="networkidle")
            err_page.locator('[data-testid="gen-badge"]').filter(has_text="GEN 4").wait_for(timeout=10000)

            # S4-16: odd hex input -> HTTP 400 ERR_USAGE renders ERR: ERR_USAGE, not OK · ret=undefined
            err_page.locator('[data-testid="eval-mode"]').select_option("hex")
            err_page.locator('[data-testid="eval-input"]').fill("abc")
            expected_err_console["allow_eval_400"] = True
            err_page.locator('[data-testid="btn-eval"]').click()
            err_eval = err_page.locator('[data-testid="eval-output"]')
            err_eval.filter(has_text="ERR: ERR_USAGE").wait_for(timeout=10000)
            expected_err_console["allow_eval_400"] = False
            assert "ret=undefined" not in err_eval.inner_text()

            # S4-04: simulated /api/state 500 marks status badge STALE instead of leaving HEALTHY unmarked,
            # then clears STALE automatically once /api/state succeeds again.
            expected_err_console["allow_state_500"] = True
            err_page.route(
                "**/api/state*",
                lambda route: route.fulfill(
                    status=500,
                    content_type="application/json",
                    body='{"ok":false,"error_code":"ERR_TAMPERED","detail":"simulated state read failure"}',
                ),
            )
            err_page.locator('[data-testid="status-badge"]').filter(has_text="STALE").wait_for(
                timeout=10000
            )
            assert err_page.locator('[data-testid="status-badge"]').get_attribute("data-status") == "STALE"
            err_page.unroute("**/api/state*")
            err_page.locator('[data-testid="status-badge"]').filter(has_text="HEALTHY").wait_for(
                timeout=10000
            )
            expected_err_console["allow_state_500"] = False

            # W6-S6-01: Tab A local ACCEPTED heal receipt MUST be superseded by Tab B REJECTED receipt
            # on subsequent /api/state polls (monotone cursor + receipt identity reconciliation).
            err_page.locator('[data-testid="btn-fault"]').click()
            err_page.locator('[data-testid="gen-badge"]').filter(has_text="GEN 5").wait_for(
                timeout=30000
            )
            err_page.locator('[data-testid="select-heal-source"]').select_option("reference_fix")
            err_page.locator('[data-testid="btn-heal"]').click()
            err_receipt = err_page.locator('[data-testid="receipt-panel"]')
            err_receipt.filter(has_text="ACCEPTED").wait_for(timeout=60000)
            for g in ["g0", "g1", "g2", "g3", "g4"]:
                assert (
                    err_receipt.locator(f'[data-gate="{g}"]').get_attribute("data-status") == "pass"
                ), f"W6-S6-01 expected {g}=pass after local heal"

            # Simulate Tab B issuing POST /api/attack (kind=loop) on the same pilot.
            tab_b_host = f"127.0.0.1:{port}"
            tab_b_origin = f"http://127.0.0.1:{port}"
            st_atk, _, atk_body = raw_http_request(
                port,
                "POST",
                "/api/attack",
                {
                    "Host": tab_b_host,
                    "Origin": tab_b_origin,
                    "Content-Type": "application/json",
                    "X-SpecBank-Token": session_token,
                },
                json.dumps({"pilot": "ru-price-normalizer", "kind": "loop"}).encode("utf-8"),
                timeout=30.0,
            )
            assert st_atk == 200, f"W6-S6-01 Tab B /api/attack expected 200, got {st_atk}: {atk_body}"
            err_receipt.filter(has_text="ERR_FUEL_EXHAUSTED").wait_for(timeout=10000)
            assert (
                err_receipt.locator('[data-gate="g2"]').get_attribute("data-status") == "fail"
            ), "W6-S6-01 Tab B loop attack must mark G2 fail in Tab A"
            assert "ACCEPTED" not in err_receipt.inner_text(), (
                "W6-S6-01 stale local ACCEPTED receipt remained visible after Tab B REJECTED attack"
            )

            # W8-S5-01: Older cursor snapshot with changed ledger_tip (both ACCEPTED and null last_receipt)
            # MUST be rejected without overwriting the newer REJECTED receipt in the same pilot epoch.
            st_cur, _, cur_state_body = raw_http_request(
                port,
                "GET",
                "/api/state?pilot=ru-price-normalizer",
                {"Host": tab_b_host},
            )
            assert st_cur == 200, f"W8-S5-01 GET /api/state expected 200, got {st_cur}"
            cur_state_doc = json.loads(cur_state_body)
            cur_head = cur_state_doc["head"]
            regressed_accepted = json.loads(cur_state_body)
            regressed_accepted["head"]["ledger_seq"] = max(0, int(cur_head["ledger_seq"]) - 1)
            regressed_accepted["head"]["gen"] = max(1, int(cur_head["gen"]) - 1)
            regressed_accepted["head"]["ledger_tip"] = "a" * 64
            regressed_accepted["ledger_tail"] = []
            regressed_accepted["last_receipt"] = {
                "verdict": "ACCEPTED",
                "stage": "g4",
                "check": "canary",
                "error_code": None,
                "bank_active_unchanged": False,
                "bank_active_sha256": "b" * 64,
                "attempt": 1,
                "attempts_remaining": 2,
                "fuel_used": 100,
                "fuel_budget": 100000,
            }
            regressed_empty = json.loads(json.dumps(regressed_accepted))
            regressed_empty["last_receipt"] = None

            reg_payloads = [json.dumps(regressed_accepted), json.dumps(regressed_empty)]
            reg_served = {"n": 0}

            def _serve_regressed_state(route):
                if reg_served["n"] < len(reg_payloads):
                    body_str = reg_payloads[reg_served["n"]]
                    reg_served["n"] += 1
                    route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=body_str,
                    )
                    return
                route.continue_()

            err_page.route("**/api/state*", _serve_regressed_state)
            try:
                for _ in range(2):
                    with err_page.expect_response(
                        lambda r: "/api/state" in r.url
                        and r.request.method == "GET"
                        and r.status == 200,
                        timeout=5000,
                    ):
                        pass
                assert reg_served["n"] == 2, f"W8-S5-01 expected 2 regressed polls, got {reg_served['n']}"
                rec_after_reg = err_receipt.inner_text()
                assert "ERR_FUEL_EXHAUSTED" in rec_after_reg and "ACCEPTED" not in rec_after_reg, (
                    f"W8-S5-01 regressed snapshot overwrote newer REJECTED receipt:\n{rec_after_reg}"
                )
                assert (
                    err_receipt.locator('[data-gate="g2"]').get_attribute("data-status") == "fail"
                ), "W8-S5-01 regressed snapshot altered G2 fail gate status"
            finally:
                err_page.unroute("**/api/state*", _serve_regressed_state)

            # W10-S1-01: regressed polls do NOT advance lastSyncAt (may enter STALE_CURSOR);
            # wait for one live poll to restore HEALTHY before testing the hung-poll watchdog.
            err_page.locator('[data-testid="status-badge"]').filter(
                has_text="HEALTHY"
            ).wait_for(timeout=6000)

            # W6-S6-02: Hung /api/state poll triggers 4s overdue STALE watchdog, aborts at 10s deadline,
            # releases pollInFlight, retries cleanly, and recovers HEALTHY once unhung.
            expected_err_console["allow_state_abort"] = True
            held_state_routes = []

            def _hang_first_state(route):
                if not held_state_routes:
                    held_state_routes.append(route)
                    return
                route.continue_()

            err_page.route("**/api/state*", _hang_first_state)
            try:
                err_page.locator('[data-testid="status-badge"]').filter(has_text="STALE").wait_for(
                    timeout=8000
                )
                assert (
                    err_page.locator('[data-testid="status-badge"]').get_attribute("data-status")
                    == "STALE"
                ), "W6-S6-02 overdue watchdog must set data-status=STALE"
                assert len(held_state_routes) == 1, "W6-S6-02 expected first /api/state to be held"
                # Do NOT fulfill held_state_routes[0]; the 10s AbortController + watchdog must abort it,
                # release pollInFlight, retry via _hang_first_state -> continue_(), and recover HEALTHY.
                err_page.locator('[data-testid="status-badge"]').filter(
                    has_text="HEALTHY"
                ).wait_for(timeout=15000)
            finally:
                for held_route in held_state_routes:
                    try:
                        held_route.abort()
                    except Exception:
                        pass
                err_page.unroute("**/api/state*", _hang_first_state)
                expected_err_console["allow_state_abort"] = False
            err_page.close()

            browser.close()

        assert not console_errors, f"Browser console errors detected: {console_errors}"
        assert not page_errors, f"Browser page errors detected: {page_errors}"
        assert not external_requests, f"External requests detected: {external_requests}"

        print(
            json.dumps(
                {
                    "ok": True,
                    "url": url,
                    "console_errors": len(console_errors),
                    "page_errors": len(page_errors),
                    "external_requests": len(external_requests),
                    "screens": [str(p) for p, _ in saved_screens],
                }
            )
        )
        for path, desc in saved_screens:
            print(f"Screenshot: {path} | {desc}")
        return 0
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        shutil.rmtree(tmp_state, ignore_errors=True)
        shutil.rmtree(tmp_inbox, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
