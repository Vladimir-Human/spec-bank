// START_MODULE_CONTRACT
// Module: tests/ui.rs
// Purpose: Security, functional, and red-check test suite covering M-UI, M-WEB, and M-BENCH.
// Covers: R-SEC-UI.loopback, R-SEC-UI.host-check, R-SEC-UI.origin-token, R-SEC-UI.csp,
//   R-SEC-UI.no-innerhtml, R-SEC-UI.static-embedded, R-SEC-UI.single-flight, R-UI.testids,
//   R-UI-V2.diff-readonly-scrubbed, R-UI-V2.fleet-and-report, R-UI-V2.inbox-and-compare,
//   R-UI-V2.literal-and-compat, R-BENCH.equal-before-time, R-BENCH.abba, R-BENCH.aa-noise-floor.
// END_MODULE_CONTRACT

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use specbank::bank::{Bank, BankCore, Ctx};
use specbank::bench;
use specbank::custom::{self, InputKind, PilotKey, ScaffoldOpts};
use specbank::diff::{
    self, DIFF_CONTEXT_LINES, DiffLimit, FuelDeltaCache, MAX_COMPARISONS, MAX_DIFF_LINES,
};
use specbank::error::{ErrCode, SbError};
use specbank::ledger;
use specbank::pilot::{self, PilotId};
use specbank::schema::{RECEIPT_SCHEMA, Receipt, ReceiptBinding, Verdict};
use specbank::ui::{
    CSP_HEADER, KeyLiveCache, LiveCache, MAX_BODY_BYTES, UiServeOpts, UiServer, constant_time_eq,
    finalize_heal_reload, finalize_witness_reload, generate_token, ledger_matches_head,
};
use specbank::witness::WitnessReport;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct TempState {
    dir: PathBuf,
}

impl TempState {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "specbank-ui-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp state dir");
        Self { dir }
    }
}

impl Drop for TempState {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct RawResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl RawResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn has_any_cors_header(&self) -> bool {
        self.headers
            .iter()
            .any(|(k, _)| k.to_ascii_lowercase().starts_with("access-control-"))
    }
}

fn send_raw(port: u16, raw_req: &str) -> RawResp {
    send_raw_timeout(port, raw_req, Duration::from_secs(5))
}

fn send_raw_timeout(port: u16, raw_req: &str, timeout: Duration) -> RawResp {
    const MAX_TEST_RESP_BYTES: usize = 8 * 1024 * 1024;

    fn read_more_before(
        stream: &mut TcpStream,
        buf: &mut Vec<u8>,
        deadline: Instant,
        max_bytes: usize,
    ) -> usize {
        let mut chunk = [0u8; 8192];
        loop {
            let now = Instant::now();
            assert!(
                now < deadline,
                "HTTP response timed out after reading {} bytes",
                buf.len()
            );
            let rem = deadline.saturating_duration_since(now);
            stream
                .set_read_timeout(Some(rem.max(Duration::from_millis(1))))
                .expect("set read timeout");
            match stream.read(&mut chunk) {
                Ok(0) => return 0,
                Ok(n) => {
                    assert!(
                        buf.len() + n <= max_bytes,
                        "HTTP response exceeded test bound of {max_bytes} bytes"
                    );
                    buf.extend_from_slice(&chunk[..n]);
                    return n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => panic!(
                    "HTTP response read failed after {} bytes (kind={:?}): {e}",
                    buf.len(),
                    e.kind()
                ),
            }
        }
    }

    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect loopback UI");
    stream
        .set_write_timeout(Some(timeout))
        .expect("set write timeout");
    stream.write_all(raw_req.as_bytes()).expect("write request");
    stream.flush().expect("flush request");

    let mut buf = Vec::new();
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = read_more_before(&mut stream, &mut buf, deadline, MAX_TEST_RESP_BYTES);
        assert!(
            n > 0,
            "premature EOF before HTTP header terminator (read {} bytes)",
            buf.len()
        );
    };

    let head_text = String::from_utf8(buf[..header_end].to_vec())
        .expect("HTTP response headers must be valid UTF-8");
    let mut lines = head_text.split("\r\n");
    let status_line = lines.next().expect("missing HTTP status line");
    let mut status_parts = status_line.splitn(3, ' ');
    let version = status_parts.next().expect("missing HTTP version");
    assert!(
        version == "HTTP/1.1" || version == "HTTP/1.0",
        "invalid HTTP version in status line: {status_line:?}"
    );
    let status_str = status_parts.next().expect("missing HTTP status code");
    assert!(
        status_str.len() == 3 && status_str.bytes().all(|b| b.is_ascii_digit()),
        "invalid HTTP status code in status line: {status_line:?}"
    );
    let status: u16 = status_str.parse().expect("parse HTTP status code");
    assert!(
        (100..=599).contains(&status),
        "out-of-range HTTP status code: {status}"
    );

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        let (k, v) = line
            .split_once(':')
            .unwrap_or_else(|| panic!("malformed HTTP header line: {line:?}"));
        let k_trim = k.trim();
        let v_trim = v.trim();
        assert!(!k_trim.is_empty(), "empty HTTP header name in {line:?}");
        if k_trim.eq_ignore_ascii_case("content-length") {
            let parsed: usize = v_trim
                .parse()
                .unwrap_or_else(|e| panic!("invalid Content-Length {v_trim:?}: {e}"));
            if let Some(prev) = content_length {
                assert_eq!(
                    prev, parsed,
                    "conflicting duplicate Content-Length headers: {prev} vs {parsed}"
                );
            }
            content_length = Some(parsed);
        }
        headers.push((k_trim.to_string(), v_trim.to_string()));
    }

    let body_start = header_end + 4;
    if let Some(expected_len) = content_length {
        let total_expected = body_start
            .checked_add(expected_len)
            .expect("Content-Length overflow");
        assert!(
            total_expected <= MAX_TEST_RESP_BYTES,
            "Content-Length {expected_len} exceeds test bound"
        );
        while buf.len() < total_expected {
            let n = read_more_before(&mut stream, &mut buf, deadline, MAX_TEST_RESP_BYTES);
            assert!(
                n > 0,
                "premature EOF in HTTP body: got {} of {} Content-Length bytes",
                buf.len() - body_start,
                expected_len
            );
        }
        assert_eq!(
            buf.len() - body_start,
            expected_len,
            "HTTP response body exceeded Content-Length ({expected_len})"
        );
    } else {
        loop {
            let n = read_more_before(&mut stream, &mut buf, deadline, MAX_TEST_RESP_BYTES);
            if n == 0 {
                break;
            }
        }
    }

    let body = String::from_utf8(buf[body_start..].to_vec())
        .expect("HTTP response body must be valid UTF-8");
    RawResp {
        status,
        headers,
        body,
    }
}

fn find_forbidden_dom_sinks(content: &str) -> Vec<&'static str> {
    const PATTERNS: [&str; 6] = [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
    ];
    PATTERNS
        .iter()
        .copied()
        .filter(|pat| content.contains(pat))
        .collect()
}

#[test]
fn r_sec_ui_loopback_csp_and_static_embedded() {
    let tmp = TempState::new("csp");
    let ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let srv = UiServer::start(ctx, 0).expect("start UI server");

    assert!(
        srv.url.starts_with("http://127.0.0.1:"),
        "UI URL must bind strictly to 127.0.0.1, got {}",
        srv.url
    );
    assert_eq!(srv.token.len(), 64);
    assert!(srv.token.bytes().all(|b| b.is_ascii_hexdigit()));

    // GET / — strict headers, zero CORS, injected token.
    let resp = send_raw(
        srv.port,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", srv.port),
    );
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("content-security-policy"), Some(CSP_HEADER));
    assert_eq!(resp.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(resp.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(
        resp.header("cross-origin-opener-policy"),
        Some("same-origin")
    );
    assert_eq!(
        resp.header("cross-origin-resource-policy"),
        Some("same-origin")
    );
    assert_eq!(resp.header("x-frame-options"), Some("DENY"));
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    assert!(!resp.has_any_cors_header(), "must never emit CORS headers");
    assert!(resp.body.contains(&format!(
        r#"<meta name="sb-token" content="{}">"#,
        srv.token
    )));
    assert!(!resp.body.contains("__SPECBANK_TOKEN__"));

    // GET /app.js and /style.css
    for path in ["/app.js", "/style.css"] {
        let r = send_raw(
            srv.port,
            &format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                srv.port
            ),
        );
        assert_eq!(r.status, 200, "asset {path} must return 200");
        assert_eq!(r.header("content-security-policy"), Some(CSP_HEADER));
        assert!(!r.has_any_cors_header());
    }

    // Path traversal red-checks — never join URLs to filesystem paths.
    for evil_path in [
        "/../../SPEC.md",
        "/%2e%2e/Cargo.toml",
        "/../web/index.html",
        "/SPEC.md",
    ] {
        let r = send_raw(
            srv.port,
            &format!(
                "GET {evil_path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                srv.port
            ),
        );
        assert_eq!(r.status, 404, "traversal path {evil_path} must return 404");
        assert!(!r.body.contains("FROZEN MASTER SPEC"));
        assert!(!r.body.contains("[package]"));
    }

    // Enum-validated pilot parameter on GET /api/state.
    let bad_pilot = send_raw(
        srv.port,
        &format!(
            "GET /api/state?pilot=../../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            srv.port
        ),
    );
    assert_eq!(bad_pilot.status, 400);
    assert!(bad_pilot.body.contains("ERR_UNKNOWN_PILOT"));

    srv.shutdown();
}

#[test]
fn r_sec_ui_host_check_blocks_dns_rebinding() {
    let tmp = TempState::new("host");
    let ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let srv = UiServer::start(ctx, 0).expect("start UI server");

    // Negative red-checks: bad Host / Origin / Sec-Fetch-Site headers MUST be 403 across ALL routes.
    let bad_hosts = [
        "GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n".to_string(),
        format!("GET / HTTP/1.1\r\nHost: evil.com:{}\r\n\r\n", srv.port),
        format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1.evil.test:{}\r\n\r\n",
            srv.port
        ),
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:9999\r\n\r\n".to_string(),
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_string(),
        "GET / HTTP/1.1\r\n\r\n".to_string(),
        format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nHost: evil.com\r\n\r\n",
            srv.port
        ),
        format!(
            "GET /api/state?pilot=ru-price-normalizer HTTP/1.1\r\nHost: rebind.attacker.test:{}\r\n\r\n",
            srv.port
        ),
        format!(
            "GET /api/state?pilot=ru-price-normalizer HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://rebind.attacker.test:{}\r\n\r\n",
            srv.port, srv.port
        ),
        format!(
            "GET /api/fleet HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nSec-Fetch-Site: cross-site\r\n\r\n",
            srv.port
        ),
        format!(
            "GET /api/diff?pilot=ru-price-normalizer HTTP/1.1\r\nHost: rebind.attacker.test:{}\r\nX-SpecBank-Token: {}\r\n\r\n",
            srv.port, srv.token
        ),
        format!(
            "POST /api/eval HTTP/1.1\r\nHost: rebind.attacker.test:{}\r\nOrigin: http://rebind.attacker.test:{}\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            srv.port, srv.port, srv.token
        ),
    ];
    for (idx, req) in bad_hosts.iter().enumerate() {
        let r = send_raw(srv.port, req);
        assert_eq!(
            r.status, 403,
            "expected 403 for bad Host case #{idx}, got status {}",
            r.status
        );
        assert_eq!(r.header("content-security-policy"), Some(CSP_HEADER));
        assert!(!r.has_any_cors_header());
    }

    // Positive: localhost:<port> and 127.0.0.1:<port> both pass.
    for good_host in [
        format!("127.0.0.1:{}", srv.port),
        format!("localhost:{}", srv.port),
    ] {
        let r = send_raw(
            srv.port,
            &format!("GET / HTTP/1.1\r\nHost: {good_host}\r\n\r\n"),
        );
        assert_eq!(r.status, 200, "good host {good_host} should succeed");
    }

    srv.shutdown();
}

#[test]
fn r_sec_ui_origin_token_and_content_type_csrf() {
    let tmp = TempState::new("csrf");
    let ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let srv = UiServer::start(ctx, 0).expect("start UI server");

    // Token randomness & constant-time comparison checks.
    let t1 = generate_token();
    let t2 = generate_token();
    assert_eq!(t1.len(), 64);
    assert_ne!(t1, t2);
    assert!(constant_time_eq(t1.as_bytes(), t1.as_bytes()));
    assert!(!constant_time_eq(t1.as_bytes(), t2.as_bytes()));
    assert!(!constant_time_eq(b"abc", b"abcd"));

    let body = r#"{"pilot":"ru-price-normalizer"}"#;
    let host = format!("127.0.0.1:{}", srv.port);
    let good_origin = format!("http://127.0.0.1:{}", srv.port);

    // 1. Missing Origin -> 403
    let r = send_raw(
        srv.port,
        &format!(
            "POST /api/rollback HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n{body}",
            srv.token,
            body.len()
        ),
    );
    assert_eq!(r.status, 403, "missing Origin must be 403");

    // 2. Evil Origin -> 403
    let r = send_raw(
        srv.port,
        &format!(
            "POST /api/rollback HTTP/1.1\r\nHost: {host}\r\nOrigin: http://evil.com\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n{body}",
            srv.token,
            body.len()
        ),
    );
    assert_eq!(r.status, 403, "cross-origin must be 403");
    assert!(!r.has_any_cors_header());

    // 3. Wrong scheme Origin (https vs http) -> 403
    let r = send_raw(
        srv.port,
        &format!(
            "POST /api/rollback HTTP/1.1\r\nHost: {host}\r\nOrigin: https://127.0.0.1:{}\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n{body}",
            srv.port,
            srv.token,
            body.len()
        ),
    );
    assert_eq!(r.status, 403, "scheme mismatch Origin must be 403");

    // 4. Missing X-SpecBank-Token -> 403
    let r = send_raw(
        srv.port,
        &format!(
            "POST /api/rollback HTTP/1.1\r\nHost: {host}\r\nOrigin: {good_origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(r.status, 403, "missing token must be 403");

    // 5. Wrong X-SpecBank-Token -> 403
    let r = send_raw(
        srv.port,
        &format!(
            "POST /api/rollback HTTP/1.1\r\nHost: {host}\r\nOrigin: {good_origin}\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n{body}",
            "0".repeat(64),
            body.len()
        ),
    );
    assert_eq!(r.status, 403, "wrong token must be 403");

    // 6. Wrong Content-Type (text/plain CSRF simple request) -> 403
    let r = send_raw(
        srv.port,
        &format!(
            "POST /api/rollback HTTP/1.1\r\nHost: {host}\r\nOrigin: {good_origin}\r\nContent-Type: text/plain\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n{body}",
            srv.token,
            body.len()
        ),
    );
    assert_eq!(r.status, 403, "non-JSON Content-Type must be 403");

    // 6b. Cross-site Sec-Fetch-Site on POST -> 403
    let r = send_raw(
        srv.port,
        &format!(
            "POST /api/rollback HTTP/1.1\r\nHost: {host}\r\nOrigin: {good_origin}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n{body}",
            srv.token,
            body.len()
        ),
    );
    assert_eq!(
        r.status, 403,
        "cross-site Sec-Fetch-Site on POST must be 403"
    );

    // 6c. Cross-origin Referer on POST -> 403
    let r = send_raw(
        srv.port,
        &format!(
            "POST /api/rollback HTTP/1.1\r\nHost: {host}\r\nOrigin: {good_origin}\r\nReferer: http://evil.example/page\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n{body}",
            srv.token,
            body.len()
        ),
    );
    assert_eq!(r.status, 403, "cross-origin Referer on POST must be 403");

    // 7. OPTIONS preflight rejected with 405 and zero CORS headers.
    let r = send_raw(
        srv.port,
        &format!(
            "OPTIONS /api/rollback HTTP/1.1\r\nHost: {host}\r\nOrigin: http://evil.com\r\n\r\n"
        ),
    );
    assert_eq!(r.status, 405);
    assert!(!r.has_any_cors_header());

    // 8. Oversized body (> 1 MiB) -> 413 Payload Too Large.
    let r = send_raw(
        srv.port,
        &format!(
            "POST /api/eval HTTP/1.1\r\nHost: {host}\r\nOrigin: {good_origin}\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n",
            srv.token,
            MAX_BODY_BYTES + 1
        ),
    );
    assert_eq!(r.status, 413, "body > 1 MiB must be 413");
    assert!(r.body.contains("ERR_INPUT_TOO_LARGE"));

    // 9. Unterminated oversized header flood (> 16 KiB without newline) -> 400 bounded reject.
    let flood = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nX-Flood: {}",
        "A".repeat(20_000)
    );
    let r = send_raw(srv.port, &flood);
    assert_eq!(r.status, 400, "oversized unterminated header must be 400");

    srv.shutdown();
}

#[test]
fn r_sec_ui_single_flight_mutation_lock_returns_409() {
    let tmp = TempState::new("lock");
    let ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let srv = UiServer::start(ctx, 0).expect("start UI server");

    let body = r#"{"pilot":"ru-price-normalizer"}"#;
    let req = format!(
        "POST /api/rollback HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n{body}",
        srv.port,
        srv.port,
        srv.token,
        body.len()
    );

    {
        let _held = srv.lock_mutations();
        let busy_resp = send_raw(srv.port, &req);
        assert_eq!(busy_resp.status, 409, "concurrent mutation must return 409");
        let v: Value = serde_json::from_str(&busy_resp.body).expect("JSON error");
        assert_eq!(v["ok"], false);
        assert_eq!(v["error_code"], "ERR_BUSY");
    }

    // Once released, the same request reaches the handler (ERR_STATE_MISSING -> 400, not 409).
    let after = send_raw(srv.port, &req);
    assert_eq!(after.status, 400);
    assert!(after.body.contains("ERR_STATE_MISSING"));

    // S4-05: strict explicit `from` on /api/init & `source` (+ no contradictory `reply`) on /api/heal.
    let host = format!("127.0.0.1:{}", srv.port);
    let orig = format!("http://127.0.0.1:{}", srv.port);
    let post = |path: &str, payload: &str| {
        send_raw(
            srv.port,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {orig}\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n{payload}",
                srv.token,
                payload.len()
            ),
        )
    };
    for bad_init in [
        r#"{"pilot":"ru-price-normalizer"}"#,
        r#"{"pilot":"ru-price-normalizer","from":123}"#,
        r#"{"pilot":"ru-price-normalizer","from":null}"#,
    ] {
        let r = post("/api/init", bad_init);
        assert_eq!(
            r.status, 400,
            "S4-05 missing/non-string from must 400: {bad_init}"
        );
        assert!(
            r.body.contains("ERR_USAGE"),
            "S4-05 expected ERR_USAGE: {}",
            r.body
        );
    }
    for bad_heal in [
        r#"{"pilot":"ru-price-normalizer","reply":"some dot reply"}"#,
        r#"{"pilot":"ru-price-normalizer","source":42}"#,
        r#"{"pilot":"ru-price-normalizer","source":"reference_fix","reply":"contradictory"}"#,
        r#"{"pilot":"ru-price-normalizer","source":"dot_reply","reply":"   "}"#,
    ] {
        let r = post("/api/heal", bad_heal);
        assert_eq!(
            r.status, 400,
            "S4-05 invalid heal payload must 400: {bad_heal}"
        );
        assert!(
            r.body.contains("ERR_USAGE"),
            "S4-05 expected ERR_USAGE: {}",
            r.body
        );
    }

    // S4-15: non-u64 witness rounds rejected with 400 ERR_USAGE (and u64 2^32 clamps to 20_000, not 1).
    let bad_rounds = post(
        "/api/witness",
        r#"{"pilot":"ru-price-normalizer","rounds":-5}"#,
    );
    assert_eq!(bad_rounds.status, 400);
    assert!(bad_rounds.body.contains("ERR_USAGE"));
    let str_rounds = post(
        "/api/witness",
        r#"{"pilot":"ru-price-normalizer","rounds":"10"}"#,
    );
    assert_eq!(str_rounds.status, 400);
    assert!(str_rounds.body.contains("ERR_USAGE"));
    // Valid u64 2^32 passes validation (reaches state check ERR_STATE_MISSING, not ERR_USAGE).
    let huge_rounds = post(
        "/api/witness",
        r#"{"pilot":"ru-price-normalizer","rounds":4294967296}"#,
    );
    assert!(huge_rounds.body.contains("ERR_STATE_MISSING"));

    // S4-18: GET /api/ledger?since=N is inclusive (seq >= since), matching CLI `cmd_ledger`.
    let init_ok = post(
        "/api/init",
        r#"{"pilot":"ru-price-normalizer","from":"faulty"}"#,
    );
    assert_eq!(init_ok.status, 200, "init faulty failed: {}", init_ok.body);
    let ledger_inc = send_raw(
        srv.port,
        &format!(
            "GET /api/ledger?pilot=ru-price-normalizer&since=1 HTTP/1.1\r\nHost: {host}\r\n\r\n"
        ),
    );
    assert_eq!(ledger_inc.status, 200);
    let lv: Value = serde_json::from_str(&ledger_inc.body).expect("ledger json");
    let entries = lv["entries"].as_array().expect("entries array");
    assert_eq!(
        entries.len(),
        1,
        "S4-18 since=1 must include seq=1: {:?}",
        entries
    );
    assert_eq!(entries[0]["seq"], 1);

    // S4-01 & S4-02: monotonic LiveCache publish prevents stale gen regression, and post-heal/witness
    // Bank::load errors evict stale cache and preserve original receipt/report + real error code.
    let cache = LiveCache::new();
    let ctx_cache = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let mut bank_loaded =
        Bank::load(&ctx_cache, PilotId::RuPriceNormalizer).expect("load initialized bank");
    let snap_g1 = bank_loaded.snapshot();
    assert_eq!(snap_g1.r#gen, 1);
    let ep1 = cache.bump_epoch_and_set(PilotId::RuPriceNormalizer, snap_g1.clone());
    assert_eq!(ep1, 1);

    // Advance bank to gen 2 via fault(), publish gen 2, then simulate a late GET trying to publish gen 1.
    let lock = specbank::fsx::lock_pilot(&ctx_cache.state, PilotId::RuPriceNormalizer)
        .expect("lock pilot");
    let new_gen = bank_loaded
        .fault(&ctx_cache, &lock)
        .expect("fault to gen 2");
    assert_eq!(new_gen, 2);
    drop(lock);
    let snap_g2 = bank_loaded.snapshot();
    assert_eq!(snap_g2.r#gen, 2);
    let (eff2, sup2) = cache.publish_monotonic(PilotId::RuPriceNormalizer, ep1, snap_g2);
    assert!(!sup2);
    assert_eq!(eff2.r#gen, 2);

    // Late stale publish of gen 1 MUST be marked superseded and MUST NOT regress cache back to gen 1.
    let (eff_late, sup_late) = cache.publish_monotonic(PilotId::RuPriceNormalizer, ep1, snap_g1);
    assert!(
        sup_late,
        "S4-01 stale gen 1 publish must report superseded=true"
    );
    assert_eq!(eff_late.r#gen, 2, "S4-01 must return newer gen 2 Arc");
    assert_eq!(
        cache
            .get(PilotId::RuPriceNormalizer)
            .expect("cached")
            .1
            .r#gen,
        2,
        "S4-01 cache must stay at gen 2"
    );

    // S4-02: Accepted heal whose post-heal Bank::load fails must evict cache, return 500 + real error_code,
    // NEVER fake 400 ERR_GOLDEN_MISMATCH, and preserve the ACCEPTED receipt.
    let accepted_receipt = Receipt {
        schema: RECEIPT_SCHEMA.to_string(),
        verdict: Verdict::Accepted,
        pilot: PilotId::RuPriceNormalizer.name().to_string(),
        incident_id: Some("inc-1".to_string()),
        stage: "g4".to_string(),
        check: "canary".to_string(),
        error_code: None,
        attempt: 1,
        attempts_remaining: 2,
        binding: ReceiptBinding {
            spec_sha256: "a".repeat(64),
            base_gen: 1,
            base_wasm_sha256: "b".repeat(64),
            candidate_src_sha256: "c".repeat(64),
            candidate_wasm_sha256: Some("d".repeat(64)),
        },
        engine: specbank::exec::ENGINE_ID.to_string(),
        seed: Some("0000000000000001".to_string()),
        failing_input: None,
        expected: None,
        actual: None,
        fuel_used: 100,
        fuel_budget: 1000,
        diagnostic: "ACCEPTED: gen 1 -> 2".to_string(),
        compiler_stderr_redacted: None,
        failure_fingerprint: "e".repeat(64),
        regression_delta: None,
        bank_active_unchanged: false,
        bank_active_sha256: "d".repeat(64),
        witness_summary: None,
    };
    let (st_h, _reason_h, body_h) = finalize_heal_reload(
        &cache,
        PilotId::RuPriceNormalizer,
        "reference_fix",
        ep1,
        accepted_receipt,
        Err(SbError::new(
            ErrCode::ErrBankHashMismatch,
            "simulated post-heal disk corruption",
        )),
    );
    assert_eq!(st_h, 500, "S4-02 bank reload fail must return 500, not 400");
    assert_eq!(body_h["ok"], false);
    assert_eq!(body_h["error_code"], "ERR_BANK_HASH_MISMATCH");
    assert_eq!(body_h["receipt"]["verdict"], "ACCEPTED");
    assert!(
        cache.get(PilotId::RuPriceNormalizer).is_none(),
        "S4-02 stale LiveCache entry must be evicted on heal reload error"
    );

    // S4-02 witness reload error also evicts stale cache & returns error preserving witness_report.
    let ep2 = cache.bump_epoch_and_set(PilotId::RuPriceNormalizer, bank_loaded.snapshot());
    let (st_w, _reason_w, body_w) = finalize_witness_reload(
        &cache,
        PilotId::RuPriceNormalizer,
        ep2,
        WitnessReport {
            clean: false,
            rolled_back: true,
            promoted_sha256: Some("f".repeat(64)),
            failed_count: 1,
            class: Some("SlotErr(-1)".to_string()),
            new_gen: 3,
        },
        Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "simulated post-witness reload error",
        )),
    );
    assert_eq!(st_w, 500);
    assert_eq!(body_w["ok"], false);
    assert_eq!(body_w["error_code"], "ERR_LEDGER_INTEGRITY");
    assert_eq!(body_w["witness_report"]["rolled_back"], true);
    assert!(
        cache.get(PilotId::RuPriceNormalizer).is_none(),
        "S4-02 stale LiveCache entry must be evicted on witness reload error"
    );

    srv.shutdown();
}

#[test]
fn r_sec_ui_no_innerhtml_zero_inline_and_frozen_testids() {
    // Red-check: prove our static scanner catches forbidden DOM sinks.
    assert!(!find_forbidden_dom_sinks("node.innerHTML = x;").is_empty());
    assert!(!find_forbidden_dom_sinks("eval('1+1')").is_empty());
    assert!(!find_forbidden_dom_sinks("new Function('return 1')").is_empty());

    let web_dir = repo_root().join("web");
    for file in ["index.html", "app.js", "style.css"] {
        let path = web_dir.join(file);
        let content =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let hits = find_forbidden_dom_sinks(&content);
        assert!(
            hits.is_empty(),
            "forbidden DOM sink(s) {:?} found in {}",
            hits,
            path.display()
        );
    }

    // Strict zero-inline check on web/index.html.
    let html = fs::read_to_string(web_dir.join("index.html")).expect("read index.html");
    assert!(
        !html.contains("<style"),
        "index.html must not have inline <style>"
    );
    assert!(
        !html.contains("style=\""),
        "index.html must not have inline style attributes"
    );
    assert!(
        !html.contains("onclick="),
        "index.html must not have inline event handlers"
    );
    assert!(
        !html.contains("onerror="),
        "index.html must not have inline event handlers"
    );
    assert!(html.contains(r#"<script src="/app.js" defer></script>"#));
    assert!(html.contains(r#"<link rel="stylesheet" href="/style.css">"#));

    // Frozen SPEC §7.2 data-testids check.
    let required_testids = [
        "pilot-switch",
        "pilot-ru-price-normalizer",
        "pilot-ru-text-hygiene",
        "pilot-swm-frame-codec",
        "gen-badge",
        "active-badge",
        "status-badge",
        "badge-witness-isolated",
        "badge-csp",
        "card-bank-a",
        "card-bank-b",
        "sha",
        "crc32",
        "wasm-bytes",
        "fuel-gauge",
        "btn-fault",
        "select-attack",
        "btn-attack",
        "btn-stage",
        "btn-heal",
        "btn-witness",
        "btn-rollback",
        "btn-bench",
        "btn-init",
        "eval-input",
        "eval-mode",
        "preset-chips",
        "btn-eval",
        "eval-output",
        "receipt-panel",
        "timeline-list",
        "filter-ALL",
        "filter-DOCTOR",
        "filter-OWNER",
        "filter-WITNESS",
        "filter-HOST",
        "bench-panel",
    ];
    for id in required_testids {
        assert!(
            html.contains(&format!(r#"data-testid="{id}""#)),
            "missing frozen data-testid=\"{id}\" in web/index.html"
        );
    }
}

#[test]
fn r_bench_parity_precheck_and_aa_noise_floor_redchecks() {
    let sha_ok = "a".repeat(64);
    let sha_bad = format!("{}b", "a".repeat(63));

    // Positive: all treatments match -> returns consensus SHA.
    let ok = bench::verify_parity_hashes(&[
        ("R", &sha_ok),
        ("W", &sha_ok),
        ("F", &sha_ok),
        ("P", &sha_ok),
        ("N", &sha_ok),
    ])
    .expect("matching hashes must pass");
    assert_eq!(ok, sha_ok);

    // Red-check: any single treatment mismatch -> ERR_ORACLE_MISMATCH before timing!
    let err = bench::verify_parity_hashes(&[
        ("R", &sha_ok),
        ("W", &sha_ok),
        ("F", &sha_bad),
        ("P", &sha_ok),
        ("N", &sha_ok),
    ])
    .expect_err("mismatched hash must fail closed");
    assert_eq!(err.code, ErrCode::ErrOracleMismatch);

    // Corpus binary framing check ([u32_le len][bytes]).
    let enc = bench::encode_corpus(&[b"abc".to_vec(), b"12345".to_vec()]);
    assert_eq!(enc.len(), 4 + 3 + 4 + 5);
    assert_eq!(&enc[0..4], &3u32.to_le_bytes());
    assert_eq!(&enc[4..7], b"abc");
    assert_eq!(&enc[7..11], &5u32.to_le_bytes());
    assert_eq!(&enc[11..16], b"12345");

    // A/A noise floor: clean ratios pass; noisy ratios MUST flag noisy = true!
    let clean = [1.001, 0.999, 1.002, 0.998, 1.000, 1.003, 0.997, 1.001];
    let aa_clean = bench::evaluate_aa_ratios(&clean, 42);
    assert!(
        !aa_clean.noisy,
        "tight A/A ratios should not be noisy: {aa_clean:?}"
    );
    assert!(aa_clean.ci_low >= bench::AA_CI_MIN && aa_clean.ci_high <= bench::AA_CI_MAX);

    let noisy = [0.82, 1.24, 0.89, 1.19, 0.85, 1.22, 0.91, 1.17];
    let aa_noisy = bench::evaluate_aa_ratios(&noisy, 42);
    assert!(
        aa_noisy.noisy,
        "wide A/A ratios MUST be flagged noisy: {aa_noisy:?}"
    );

    // Deterministic bootstrap CI check.
    let c1 = bench::compute_bootstrap_ci(&clean, 777, 10_000);
    let c2 = bench::compute_bootstrap_ci(&clean, 777, 10_000);
    assert_eq!(c1, c2);
    assert!(c1.1 <= c1.0 && c1.0 <= c1.2);

    // Monolithic 1 MiB Russian UTF-8 document MUST be chunked <= SLOT_IN_CAP (128 KiB) on UTF-8 whitespace boundaries.
    let para = "Проверка\u{00A0}гигиены текста — «SpecBank» iPhone 16 и пoдмена\u{200B}букв.\n";
    let mut big_doc = Vec::with_capacity(1_100_000);
    while big_doc.len() < 1_048_576 {
        big_doc.extend_from_slice(para.as_bytes());
    }
    let chunks = bench::normalize_bench_corpus(PilotId::RuTextHygiene, vec![big_doc.clone()]);
    assert!(
        chunks.len() >= 9,
        "1 MiB doc must split into >=9 chunks <= 128 KiB"
    );
    let mut rejoined = Vec::with_capacity(big_doc.len());
    for (idx, c) in chunks.iter().enumerate() {
        assert!(
            c.len() <= specbank::abi::IN_CAP as usize,
            "chunk {idx} len {} exceeds SLOT_IN_CAP {}",
            c.len(),
            specbank::abi::IN_CAP
        );
        let s = std::str::from_utf8(c).expect("every hygiene chunk must be valid UTF-8");
        if idx + 1 < chunks.len() {
            assert!(
                s.chars().last().is_some_and(char::is_whitespace),
                "non-final chunk {idx} must split on a UTF-8 whitespace boundary"
            );
        }
        rejoined.extend_from_slice(c);
    }
    assert_eq!(
        rejoined, big_doc,
        "chunking must preserve exact byte stream"
    );

    // S4-19: true p95 throughput must come from sorted per-sample rates (p95 >= median for positive rates).
    let skewed_ns = [100.0, 200.0, 400.0, 800.0, 1000.0];
    let (med_ops, p95_ops, med_mb, p95_mb) = bench::throughput_percentiles(&skewed_ns, 100, 1000);
    assert!(
        p95_ops > med_ops,
        "S4-19 p95 ops/s ({p95_ops}) must exceed median ({med_ops}), not be 5th percentile"
    );
    assert!(
        p95_mb > med_mb,
        "S4-19 p95 MB/s ({p95_mb}) must exceed median ({med_mb})"
    );

    // S4-09: hung child process MUST be killed & reaped within timeout deadline (never stalls UI lock).
    let py_bin = if let Ok(p) = std::env::var("SPECBANK_PYTHON") {
        if !p.is_empty() {
            p
        } else {
            "python".to_string()
        }
    } else {
        #[cfg(windows)]
        let cands: &[&str] = &["python", "py"];
        #[cfg(not(windows))]
        let cands: &[&str] = &["python3", "python"];
        cands
            .iter()
            .copied()
            .find(|b| {
                Command::new(b)
                    .arg("--version")
                    .output()
                    .is_ok_and(|o| o.status.success())
            })
            .unwrap_or(cands[0])
            .to_string()
    };
    let mut hang_cmd = Command::new(&py_bin);
    hang_cmd.arg("-c").arg("import time; time.sleep(30)");
    let t0 = Instant::now();
    let res = bench::run_command_with_timeout(&mut hang_cmd, Duration::from_millis(250));
    let elapsed = t0.elapsed();
    let (not_found, err) = res.expect_err("S4-09 hung child process must time out");
    assert!(!not_found, "python should exist on PATH");
    assert_eq!(err.code, ErrCode::ErrIo);
    assert!(
        err.detail.contains("timed out"),
        "expected timeout detail, got: {}",
        err.detail
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "S4-09 timeout took too long: {elapsed:?}"
    );
}

#[test]
fn r_bench_live_abba_and_parity_on_price_pilot() {
    let tmp = TempState::new("bench-live");
    let ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let _bank = Bank::init(&ctx, PilotId::RuPriceNormalizer, true, 0x5B_B34C)
        .expect("init good ru-price-normalizer");

    let res = bench::run(&ctx, PilotId::RuPriceNormalizer, false, 1)
        .expect("quick ABBA benchmark should succeed on good slot");
    assert_eq!(res["sha_parity"], true);
    assert_eq!(res["mode"], "quick");
    let treatments = res["treatments"].as_array().expect("treatments array");
    assert_eq!(
        treatments.len(),
        5,
        "must report all 5 treatments W/F/R/P/N"
    );
    for t in treatments {
        let ops = t["ops_per_s"].as_f64().unwrap_or(0.0);
        let p95_ops = t["p95_ops_per_s"].as_f64().unwrap_or(0.0);
        let mb = t["mb_per_s"].as_f64().unwrap_or(0.0);
        let p95_mb = t["p95_mb_per_s"].as_f64().unwrap_or(0.0);
        assert!(ops > 0.0, "positive ops/s: {t}");
        assert!(mb > 0.0, "positive MB/s: {t}");
        assert!(
            p95_ops >= ops - 1e-6,
            "S4-19 p95 ops/s must be >= median: {t}"
        );
        assert!(p95_mb >= mb - 1e-6, "S4-19 p95 MB/s must be >= median: {t}");
        assert!(t["p50_us"].as_f64().unwrap_or(0.0) >= 0.0);
        // S4-08: verify latency_kind and latency_complete tagging.
        let id = t["id"].as_str().unwrap_or("");
        if matches!(id, "W" | "F" | "R") {
            assert_eq!(t["latency_kind"], "per_call", "in-proc latency_kind: {t}");
            assert_eq!(t["latency_complete"], true, "in-proc latency_complete: {t}");
            assert!(t["latency_calls"].as_u64().unwrap_or(0) >= 16);
        } else {
            assert_eq!(
                t["latency_kind"], "pass_mean_approx",
                "external latency_kind: {t}"
            );
            assert_eq!(
                t["latency_complete"], false,
                "external latency_complete: {t}"
            );
        }
    }
    let pairs = res["abba_pairs"].as_array().expect("abba_pairs array");
    assert_eq!(pairs.len(), 4);
    assert!(res["aa_noise_floor"]["bounds"].is_array());

    // bench-last.json persisted atomically.
    let saved_path = Path::new(&tmp.dir)
        .join("ru-price-normalizer")
        .join("bench-last.json");
    assert!(saved_path.is_file(), "bench-last.json must exist");
}

fn post_json(srv: &UiServer, path: &str, payload: &str) -> RawResp {
    let host = format!("127.0.0.1:{}", srv.port);
    let orig = format!("http://127.0.0.1:{}", srv.port);
    send_raw_timeout(
        srv.port,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {orig}\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n{payload}",
            srv.token,
            payload.len()
        ),
        Duration::from_secs(60),
    )
}

fn get_with_token(srv: &UiServer, path: &str) -> RawResp {
    let host = format!("127.0.0.1:{}", srv.port);
    send_raw_timeout(
        srv.port,
        &format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nX-SpecBank-Token: {}\r\n\r\n",
            srv.token
        ),
        Duration::from_secs(30),
    )
}

fn apply_unified_hunks(a: &[&str], diff_res: &diff::UnifiedDiff) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur_a = 0usize; // 0-based next index in `a`
    for h in &diff_res.hunks {
        let h_start_0 = if h.a_count == 0 {
            h.a_start
        } else {
            h.a_start - 1
        };
        while cur_a < h_start_0 {
            out.push(a[cur_a].to_string());
            cur_a += 1;
        }
        for line in &h.lines {
            match line.kind {
                "same" => {
                    assert_eq!(a[cur_a], line.text);
                    out.push(line.text.clone());
                    cur_a += 1;
                }
                "del" => {
                    assert_eq!(a[cur_a], line.text);
                    cur_a += 1;
                }
                "add" => {
                    out.push(line.text.clone());
                }
                other => panic!("unexpected diff line kind: {other}"),
            }
        }
    }
    while cur_a < a.len() {
        out.push(a[cur_a].to_string());
        cur_a += 1;
    }
    out
}

fn build_valid_dot_reply(binding_val: &Value, c_src: &str) -> String {
    let json_block = serde_json::to_string_pretty(&serde_json::json!({
        "binding": binding_val,
        "root_cause": ["active_slot.c:1-5"]
    }))
    .expect("serialize binding json");
    format!(
        "Fixed candidate ready.\n\n```json\n{json_block}\n```\n\n```c\n/* SPECBANK_CANDIDATE_BEGIN */\n{c_src}\n/* SPECBANK_CANDIDATE_END */\n```\n\n<!-- END_OF_REPORT -->\n"
    )
}

#[test]
fn r_ui_v2_diff_myers_hunks_limits_and_rollback_direction() {
    // 1. Pure Myers unit tests + round-trip reconstruction property across edge cases.
    let cases: Vec<(Vec<&str>, Vec<&str>)> = vec![
        (vec![], vec![]),
        (vec!["a", "b"], vec!["a", "b"]),
        (vec![], vec!["x", "y"]),
        (vec!["x", "y"], vec![]),
        (vec!["a", "b", "c"], vec!["a", "X", "c"]),
        (
            vec![
                "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12",
            ],
            vec![
                "1", "TWO", "3", "4", "5", "6", "7", "8", "9", "10", "ELEVEN", "12",
            ],
        ),
        (
            vec!["head", "mid1", "mid2", "tail"],
            vec!["NEW0", "head", "mid2", "NEW1", "tail", "NEW2"],
        ),
    ];
    for (a, b) in &cases {
        let d =
            diff::compute_unified_diff(a, b, DIFF_CONTEXT_LINES, MAX_COMPARISONS, MAX_DIFF_LINES)
                .expect("small diff must succeed");
        let reconstructed = apply_unified_hunks(a, &d);
        let expected: Vec<String> = b.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            reconstructed, expected,
            "Myers hunk round-trip failed for {a:?} -> {b:?}"
        );
    }

    // Limit red-checks: comparison budget & line cap return Err with zero partial output.
    let big_a: Vec<String> = (0..300).map(|i| format!("line_a_{i}")).collect();
    let big_b: Vec<String> = (0..300).map(|i| format!("line_b_{i}")).collect();
    let a_refs: Vec<&str> = big_a.iter().map(String::as_str).collect();
    let b_refs: Vec<&str> = big_b.iter().map(String::as_str).collect();
    assert_eq!(
        diff::compute_unified_diff(&a_refs, &b_refs, 3, 50, 2000),
        Err(DiffLimit::Comparisons)
    );
    assert_eq!(
        diff::compute_unified_diff(&a_refs, &b_refs, 3, MAX_COMPARISONS, 10),
        Err(DiffLimit::Lines)
    );

    // 2. Live HTTP GET /api/diff security, query strictness, fuel delta cache & rollback direction.
    let tmp = TempState::new("diff-v2");
    let ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let srv = UiServer::start(ctx, 0).expect("start UI");
    let host = format!("127.0.0.1:{}", srv.port);

    // Missing token -> 403
    let no_tok = send_raw(
        srv.port,
        &format!("GET /api/diff?pilot=ru-price-normalizer HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(no_tok.status, 403);

    // Evil Origin on sensitive GET -> 403
    let bad_orig = send_raw(
        srv.port,
        &format!(
            "GET /api/diff?pilot=ru-price-normalizer HTTP/1.1\r\nHost: {host}\r\nOrigin: http://evil.com\r\nX-SpecBank-Token: {}\r\n\r\n",
            srv.token
        ),
    );
    assert_eq!(bad_orig.status, 403);

    // Cross-site Sec-Fetch-Site -> 403
    let bad_sfs = send_raw(
        srv.port,
        &format!(
            "GET /api/diff?pilot=ru-price-normalizer HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: cross-site\r\nX-SpecBank-Token: {}\r\n\r\n",
            srv.token
        ),
    );
    assert_eq!(bad_sfs.status, 403);

    // Duplicate & unknown query params -> 400 ERR_USAGE
    let dup_q = get_with_token(
        &srv,
        "/api/diff?pilot=ru-price-normalizer&pilot=ru-text-hygiene",
    );
    assert_eq!(dup_q.status, 400);
    assert!(dup_q.body.contains("ERR_USAGE"));
    let unk_q = get_with_token(&srv, "/api/diff?pilot=ru-price-normalizer&extra=1");
    assert_eq!(unk_q.status, 400);
    assert!(unk_q.body.contains("ERR_USAGE"));

    // Uninitialized -> available: false, reason: UNINITIALIZED
    let uninit = get_with_token(&srv, "/api/diff?pilot=ru-price-normalizer");
    assert_eq!(uninit.status, 200);
    let uv: Value = serde_json::from_str(&uninit.body).expect("json");
    assert_eq!(uv["available"], false);
    assert_eq!(uv["reason"], "UNINITIALIZED");

    // Init faulty (Bank A only) -> NO_STANDBY
    assert_eq!(
        post_json(
            &srv,
            "/api/init",
            r#"{"pilot":"ru-price-normalizer","from":"faulty"}"#
        )
        .status,
        200
    );
    let single = get_with_token(&srv, "/api/diff?pilot=ru-price-normalizer");
    assert_eq!(single.status, 200);
    let sv: Value = serde_json::from_str(&single.body).expect("json");
    assert_eq!(sv["ok"], true);
    assert_eq!(sv["available"], false);
    assert_eq!(sv["single_bank"], true);
    assert_eq!(sv["reason"], "NO_STANDBY");

    // Heal to Bank B -> Bank A (left, standby) vs Bank B (right, active)
    let heal_r = post_json(
        &srv,
        "/api/heal",
        r#"{"pilot":"ru-price-normalizer","source":"reference_fix"}"#,
    );
    assert_eq!(heal_r.status, 200, "heal failed: {}", heal_r.body);

    let d1_resp = get_with_token(&srv, "/api/diff?pilot=ru-price-normalizer");
    assert_eq!(d1_resp.status, 200, "diff1 failed: {}", d1_resp.body);
    let d1: Value = serde_json::from_str(&d1_resp.body).expect("diff1 json");
    assert_eq!(d1["ok"], true);
    assert_eq!(d1["available"], true);
    assert_eq!(d1["from"], "A");
    assert_eq!(d1["to"], "B");
    assert_eq!(d1["active"], "B");
    assert_eq!(d1["bank_a"]["active"], false);
    assert_eq!(d1["bank_b"]["active"], true);
    assert!(!d1["hunks"].as_array().expect("hunks").is_empty());
    assert_eq!(
        d1["fuel_delta_cached"], false,
        "1st call must compute fuel delta"
    );
    assert!(d1["fuel_delta"]["a_mismatches"].as_u64().unwrap_or(0) > 0);
    assert_eq!(d1["fuel_delta"]["b_mismatches"], 0);
    let wasm_delta_before = d1["wasm_bytes_delta"].as_i64().expect("wasm_bytes_delta");
    let fuel_delta_before = d1["fuel_delta"]["delta_fuel"].as_i64().expect("delta_fuel");

    // 2nd call hits FuelDeltaCache (zero WASM re-execution).
    let d2_resp = get_with_token(&srv, "/api/diff?pilot=ru-price-normalizer");
    assert_eq!(d2_resp.status, 200);
    let d2: Value = serde_json::from_str(&d2_resp.body).expect("diff2 json");
    assert_eq!(
        d2["fuel_delta_cached"], true,
        "2nd call must hit in-memory fuel cache"
    );

    // Rollback B -> A: Bank A stays LEFT, Bank B stays RIGHT, delta signs MUST NOT flip!
    assert_eq!(
        post_json(&srv, "/api/rollback", r#"{"pilot":"ru-price-normalizer"}"#).status,
        200
    );
    let d3_resp = get_with_token(&srv, "/api/diff?pilot=ru-price-normalizer");
    assert_eq!(d3_resp.status, 200);
    let d3: Value = serde_json::from_str(&d3_resp.body).expect("diff3 json");
    assert_eq!(d3["from"], "A");
    assert_eq!(d3["to"], "B");
    assert_eq!(d3["active"], "A");
    assert_eq!(d3["bank_a"]["active"], true);
    assert_eq!(d3["bank_b"]["active"], false);
    assert_eq!(d3["wasm_bytes_delta"].as_i64(), Some(wasm_delta_before));
    assert_eq!(
        d3["fuel_delta"]["delta_fuel"].as_i64(),
        Some(fuel_delta_before)
    );
    assert_eq!(d3["fuel_delta_cached"], true);

    // Strictly read-only: deleting head.json triggers 409 recovery_required without recreating head.json.
    let head_path = tmp.dir.join("ru-price-normalizer").join("head.json");
    fs::remove_file(&head_path).expect("remove head.json");
    let rec_resp = get_with_token(&srv, "/api/diff?pilot=ru-price-normalizer");
    assert_eq!(
        rec_resp.status, 409,
        "missing head.json must return 409: {}",
        rec_resp.body
    );
    assert!(rec_resp.body.contains("recovery_required"));
    assert!(
        !head_path.exists(),
        "GET /api/diff must NEVER auto-repair head.json"
    );

    srv.shutdown();
}

#[test]
fn r_ui_v2_diff_fail_closed_secret_witness_and_sha_before_lf() {
    // 1. Scrubber red-checks: API key, home path, and real hidden witness vector fail closed.
    let hidden = diff::load_pilot_hidden_inputs(
        &repo_root(),
        &PilotKey::Builtin(PilotId::RuPriceNormalizer),
        None,
    )
    .expect("load hidden inputs oracle-free");
    assert!(!hidden.is_empty());

    let syn_sk = ["const char *k = \"sk", "-1234567890abcdef1234\";"].concat();
    let sec_err = diff::scrub_bytes_fail_closed("test", syn_sk.as_bytes(), &hidden)
        .expect_err("secret must fail closed");
    assert_eq!(sec_err.code, ErrCode::ErrSecretLeak);
    assert!(!sec_err.detail.contains("1234567890abcdef"));

    let home_err =
        diff::scrub_bytes_fail_closed("test", br#"// C:\Users\alice\repo\slot.c"#, &hidden)
            .expect_err("home path must fail closed");
    assert_eq!(home_err.code, ErrCode::ErrSecretLeak);
    assert!(!home_err.detail.contains("alice"));

    let sample_hidden = hidden
        .iter()
        .find(|v| v.len() >= 12)
        .expect("long hidden vector");
    let wit_err = diff::scrub_bytes_fail_closed("test", sample_hidden, &hidden)
        .expect_err("hidden witness vector must fail closed");
    assert_eq!(wit_err.code, ErrCode::ErrWitnessLeak);

    // 2. SHA-256 verified BEFORE LF normalization: changing `\n` -> `\r\n` on disk fails closed!
    let tmp = TempState::new("diff-sha-lf");
    let ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let srv = UiServer::start(ctx, 0).expect("start UI");

    assert_eq!(
        post_json(
            &srv,
            "/api/init",
            r#"{"pilot":"ru-price-normalizer","from":"faulty"}"#
        )
        .status,
        200
    );
    assert_eq!(
        post_json(
            &srv,
            "/api/heal",
            r#"{"pilot":"ru-price-normalizer","source":"reference_fix"}"#
        )
        .status,
        200
    );

    let st_resp = send_raw(
        srv.port,
        &format!(
            "GET /api/state?pilot=ru-price-normalizer HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            srv.port
        ),
    );
    let st_v: Value = serde_json::from_str(&st_resp.body).expect("state json");
    let src_sha_a = st_v["cards"]["A"]["src_sha256"]
        .as_str()
        .expect("src_sha_a");
    let src_path = tmp
        .dir
        .join("ru-price-normalizer")
        .join("sources")
        .join(format!("{src_sha_a}.c"));
    let orig_text = fs::read_to_string(&src_path).expect("read bank A source");
    let crlf_text = orig_text.replace("\r\n", "\n").replace('\n', "\r\n");
    assert_ne!(orig_text.as_bytes(), crlf_text.as_bytes());
    fs::write(&src_path, crlf_text.as_bytes()).expect("rewrite with CRLF");

    let tampered = get_with_token(&srv, "/api/diff?pilot=ru-price-normalizer");
    assert_eq!(
        tampered.status, 500,
        "CRLF tamper must fail SHA check BEFORE LF normalization: {}",
        tampered.body
    );
    assert!(tampered.body.contains("ERR_BANK_HASH_MISMATCH"));

    // Restore original Bank A source, then rollback to faulty Bank A (so active WASM differs from
    // good slot.c and doesn't trip convergence cycle) and heal with a C comment containing a secret
    // pattern to verify GET /api/diff fails closed with ERR_SECRET_LEAK and emits zero partial diff.
    fs::write(&src_path, orig_text.as_bytes()).expect("restore bank A source");
    assert_eq!(
        post_json(&srv, "/api/rollback", r#"{"pilot":"ru-price-normalizer"}"#).status,
        200
    );
    let st2 = post_json(&srv, "/api/stage", r#"{"pilot":"ru-price-normalizer"}"#);
    assert_eq!(st2.status, 200);
    let st2_v: Value = serde_json::from_str(&st2.body).expect("stage json");
    let good_src = fs::read_to_string(repo_root().join("pilots/ru-price-normalizer/slot.c"))
        .expect("read slot.c");
    let syn_comment = ["/* sk", "-9876543210fedcba9876 */"].concat();
    let secret_src = format!("{syn_comment}\n{good_src}");
    let reply_md = build_valid_dot_reply(&st2_v["incident"]["binding"], &secret_src);
    let heal_sec = post_json(
        &srv,
        "/api/heal",
        &serde_json::json!({
            "pilot": "ru-price-normalizer",
            "source": "dot_reply",
            "reply": reply_md
        })
        .to_string(),
    );
    assert_eq!(
        heal_sec.status, 200,
        "heal with secret comment failed: {}",
        heal_sec.body
    );

    let leak_resp = get_with_token(&srv, "/api/diff?pilot=ru-price-normalizer");
    assert_eq!(
        leak_resp.status, 500,
        "secret in bank source must fail closed: {}",
        leak_resp.body
    );
    assert!(leak_resp.body.contains("ERR_SECRET_LEAK"));
    assert!(!leak_resp.body.contains("9876543210fedcba"));
    assert!(!leak_resp.body.contains("hunks"));

    srv.shutdown();
}

#[test]
fn r_ui_v2_fleet_readonly_custom_pilot_and_allowlisted_report() {
    let tmp = TempState::new("fleet-report");
    let custom_dir = TempState::new("fleet-custom-pilots");
    let scaffold = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "demo-custom-ui".to_string(),
        dir: custom_dir.dir.clone(),
        input_kind: InputKind::Utf8,
        in_repo: false,
        repo_root: repo_root(),
    })
    .expect("scaffold temp custom pilot");
    assert!(scaffold.dir.join("spec.json").is_file());

    let ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let srv = UiServer::start_with_opts(
        ctx,
        UiServeOpts {
            port: 0,
            dot_inbox: None,
            pilots_dir: Some(custom_dir.dir.clone()),
        },
    )
    .expect("start UI with pilots_dir");
    let host = format!("127.0.0.1:{}", srv.port);

    // Unknown query param on /api/fleet -> 400 ERR_USAGE
    let bad_fleet = send_raw(
        srv.port,
        &format!("GET /api/fleet?extra=1 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(bad_fleet.status, 400);
    assert!(bad_fleet.body.contains("ERR_USAGE"));

    // Valid /api/fleet lists 3 built-ins + 1 custom pilot, creating ZERO .lock files.
    let fl1 = send_raw(
        srv.port,
        &format!("GET /api/fleet HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(fl1.status, 200);
    let fv1: Value = serde_json::from_str(&fl1.body).expect("fleet json");
    let pilots = fv1["pilots"].as_array().expect("pilots array");
    assert_eq!(pilots.len(), 4, "3 built-ins + 1 custom pilot: {fv1}");
    assert!(
        pilots
            .iter()
            .any(|p| p["pilot"] == "demo-custom-ui" && p["kind"] == "custom")
    );
    assert!(!tmp.dir.join("ru-price-normalizer").join(".lock").exists());

    // Init + heal ru-price-normalizer, init ru-text-hygiene then delete head.json -> RECOVERY_REQUIRED.
    assert_eq!(
        post_json(
            &srv,
            "/api/init",
            r#"{"pilot":"ru-price-normalizer","from":"faulty"}"#
        )
        .status,
        200
    );
    assert_eq!(
        post_json(
            &srv,
            "/api/heal",
            r#"{"pilot":"ru-price-normalizer","source":"reference_fix"}"#
        )
        .status,
        200
    );
    assert_eq!(
        post_json(
            &srv,
            "/api/init",
            r#"{"pilot":"ru-text-hygiene","from":"faulty"}"#
        )
        .status,
        200
    );
    let hyg_head = tmp.dir.join("ru-text-hygiene").join("head.json");
    fs::remove_file(&hyg_head).expect("remove hygiene head.json");

    // Poll fleet multiple times: ru-price-normalizer HEALTHY g2 B, ru-text-hygiene RECOVERY_REQUIRED without auto-repair.
    for _ in 0..5 {
        let fl = send_raw(
            srv.port,
            &format!("GET /api/fleet HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert_eq!(fl.status, 200);
        let fv: Value = serde_json::from_str(&fl.body).expect("fleet json");
        let arr = fv["pilots"].as_array().expect("pilots");
        let p1 = arr
            .iter()
            .find(|x| x["pilot"] == "ru-price-normalizer")
            .expect("p1");
        assert_eq!(p1["status"], "HEALTHY");
        assert_eq!(p1["gen"], 2);
        assert_eq!(p1["active"], "B");
        assert_eq!(p1["has_standby"], true);

        let p2 = arr
            .iter()
            .find(|x| x["pilot"] == "ru-text-hygiene")
            .expect("p2");
        assert_eq!(p2["status"], "RECOVERY_REQUIRED");
        assert_eq!(p2["recovery_required"], true);
    }
    assert!(
        !hyg_head.exists(),
        "GET /api/fleet must NEVER auto-repair head.json"
    );

    // GET /api/report security checks: token required, no Content-Disposition on errors, 409 on recovery_required.
    let rep_notok = send_raw(
        srv.port,
        &format!(
            "GET /api/report?pilot=ru-price-normalizer&format=json HTTP/1.1\r\nHost: {host}\r\n\r\n"
        ),
    );
    assert_eq!(rep_notok.status, 403);
    assert!(rep_notok.header("content-disposition").is_none());

    let rep_bad_fmt = get_with_token(&srv, "/api/report?pilot=ru-price-normalizer&format=html");
    assert_eq!(rep_bad_fmt.status, 400);
    assert!(rep_bad_fmt.header("content-disposition").is_none());

    let rep_dup = get_with_token(
        &srv,
        "/api/report?pilot=ru-price-normalizer&format=json&format=md",
    );
    assert_eq!(rep_dup.status, 400);
    assert!(rep_dup.header("content-disposition").is_none());

    let rep_rec = get_with_token(&srv, "/api/report?pilot=ru-text-hygiene&format=json");
    assert_eq!(rep_rec.status, 409);
    assert!(rep_rec.header("content-disposition").is_none());
    assert!(!hyg_head.exists());

    // Valid JSON & MD reports: exact headers, deterministic bytes, zero host paths / token / hidden_commit / seed.
    let rep_j1 = get_with_token(&srv, "/api/report?pilot=ru-price-normalizer&format=json");
    let rep_j2 = get_with_token(&srv, "/api/report?pilot=ru-price-normalizer&format=json");
    assert_eq!(rep_j1.status, 200, "report json failed: {}", rep_j1.body);
    assert_eq!(
        rep_j1.body, rep_j2.body,
        "audit report JSON must be deterministic"
    );
    assert_eq!(rep_j1.header("content-security-policy"), Some(CSP_HEADER));
    assert!(!rep_j1.has_any_cors_header());
    assert_eq!(
        rep_j1.header("content-disposition"),
        Some(r#"attachment; filename="specbank-ru-price-normalizer-g2.json""#)
    );
    let rj: Value = serde_json::from_str(&rep_j1.body).expect("parse report json");
    assert_eq!(rj["schema"], "specbank.audit_report.v1");
    assert_eq!(rj["pilot"], "ru-price-normalizer");
    assert_eq!(rj["gen"], 2);
    assert_eq!(rj["active"], "B");
    assert_eq!(rj["status"], "HEALTHY");
    assert_eq!(rj["last_heal"]["verdict"], "ACCEPTED");

    let rep_m = get_with_token(&srv, "/api/report?pilot=ru-price-normalizer&format=md");
    assert_eq!(rep_m.status, 200, "report md failed: {}", rep_m.body);
    assert_eq!(
        rep_m.header("content-disposition"),
        Some(r#"attachment; filename="specbank-ru-price-normalizer-g2.md""#)
    );
    assert!(
        rep_m
            .body
            .contains("# SpecBank Audit Report — ru-price-normalizer")
    );

    for body in [&rep_j1.body, &rep_m.body] {
        assert!(!body.contains(&srv.token), "report leaked session token");
        assert!(
            !body.contains(&tmp.dir.display().to_string()),
            "report leaked state path"
        );
        assert!(
            !body.contains(&repo_root().display().to_string()),
            "report leaked repo path"
        );
        assert!(!body.contains("Users"), "report leaked home path");
        assert!(
            !body.contains("hidden_commit"),
            "report leaked hidden_commit"
        );
        assert!(
            !body.contains("witness_hidden"),
            "report leaked witness_hidden"
        );
    }

    srv.shutdown();
}

#[test]
fn r_ui_v2_stage_prompt_compare_and_dot_inbox() {
    let tmp = TempState::new("inbox-compare");
    let inbox_tmp = TempState::new("inbox-dir");

    // Verify unconfigured inbox first, then configured inbox.
    let ctx_no = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let srv_no = UiServer::start(ctx_no, 0).expect("start UI without inbox");
    let uncfg = get_with_token(&srv_no, "/api/dot-inbox?pilot=ru-price-normalizer");
    assert_eq!(uncfg.status, 200);
    let uncfg_v: Value = serde_json::from_str(&uncfg.body).expect("json");
    assert_eq!(uncfg_v["configured"], false);
    assert_eq!(uncfg_v["files"].as_array().expect("files").len(), 0);
    let heal_uncfg = post_json(
        &srv_no,
        "/api/heal",
        r#"{"pilot":"ru-price-normalizer","source":"dot_inbox","inbox_file":"ru-price-normalizer.md"}"#,
    );
    assert_eq!(heal_uncfg.status, 400);
    assert!(heal_uncfg.body.contains("ERR_USAGE"));
    srv_no.shutdown();

    // Start server with real --dot-inbox dir.
    let ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let srv = UiServer::start_with_opts(
        ctx,
        UiServeOpts {
            port: 0,
            dot_inbox: Some(inbox_tmp.dir.clone()),
            pilots_dir: None,
        },
    )
    .expect("start UI with dot_inbox");
    let host = format!("127.0.0.1:{}", srv.port);

    // Token-less GET /api/dot-inbox -> 403; duplicate query -> 400.
    let no_tok = send_raw(
        srv.port,
        &format!("GET /api/dot-inbox?pilot=ru-price-normalizer HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(no_tok.status, 403);
    let dup_q = get_with_token(
        &srv,
        "/api/dot-inbox?pilot=ru-price-normalizer&pilot=ru-text-hygiene",
    );
    assert_eq!(dup_q.status, 400);

    // Init faulty (Bank A), stage pack -> v1 `dir` intact + scrubbed `prompt_md` + relative `pack_rel`.
    assert_eq!(
        post_json(
            &srv,
            "/api/init",
            r#"{"pilot":"ru-price-normalizer","from":"faulty"}"#
        )
        .status,
        200
    );
    let stage_r = post_json(&srv, "/api/stage", r#"{"pilot":"ru-price-normalizer"}"#);
    assert_eq!(stage_r.status, 200, "stage failed: {}", stage_r.body);
    let sv: Value = serde_json::from_str(&stage_r.body).expect("stage json");
    assert!(
        sv["dir"].as_str().is_some_and(|s| !s.is_empty()),
        "v1 dir must remain"
    );
    let pack_rel = sv["pack_rel"].as_str().expect("pack_rel");
    assert!(pack_rel.starts_with("state/ru-price-normalizer/incidents/"));
    assert!(!pack_rel.contains('\\') && !pack_rel.contains(':'));
    let prompt_md = sv["prompt_md"].as_str().expect("prompt_md");
    assert!(prompt_md.contains("ru-price-normalizer"));
    assert!(!prompt_md.contains("Users"));

    // Compare A vs B on single bank -> standby: null, compare_match: UNAVAILABLE.
    let cmp_single = post_json(
        &srv,
        "/api/eval",
        r#"{"pilot":"ru-price-normalizer","input_utf8":"100 ₽","compare":true}"#,
    );
    assert_eq!(cmp_single.status, 200);
    let cs_v: Value = serde_json::from_str(&cmp_single.body).expect("cmp single");
    assert!(cs_v["standby"].is_null());
    assert_eq!(cs_v["outputs_differ"], false);
    assert_eq!(cs_v["compare_match"], "UNAVAILABLE");

    // Write valid Dot reply with a literal XSS comment in C99 source into dot_inbox.
    let good_src = fs::read_to_string(repo_root().join("pilots/ru-price-normalizer/slot.c"))
        .expect("read slot.c");
    let xss_src = format!("/* <img src=x onerror=window.__diff_xss=1> */\n{good_src}");
    let reply_md = build_valid_dot_reply(&sv["incident"]["binding"], &xss_src);
    let inbox_file_path = inbox_tmp.dir.join("ru-price-normalizer.md");
    fs::write(&inbox_file_path, reply_md.as_bytes()).expect("write inbox reply");

    // GET /api/dot-inbox returns metadata ONLY (no raw markdown, no host path).
    let scan_r = get_with_token(&srv, "/api/dot-inbox?pilot=ru-price-normalizer");
    assert_eq!(scan_r.status, 200, "scan failed: {}", scan_r.body);
    assert!(!scan_r.body.contains("SPECBANK_CANDIDATE_BEGIN"));
    assert!(!scan_r.body.contains(&inbox_tmp.dir.display().to_string()));
    let scan_v: Value = serde_json::from_str(&scan_r.body).expect("scan json");
    assert_eq!(scan_v["configured"], true);
    let files = scan_v["files"].as_array().expect("files");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["name"], "ru-price-normalizer.md");
    assert_eq!(files[0]["binding_matches_head"], true);
    let entry_id = files[0]["entry_id"].as_str().expect("entry_id");
    assert_eq!(entry_id.len(), 64);

    // Contradictory POST /api/heal + duplicate JSON keys red-checks -> 400 ERR_USAGE.
    for bad in [
        r#"{"pilot":"ru-price-normalizer","source":"dot_inbox","inbox_file":"ru-price-normalizer.md","reply":"nope"}"#,
        r#"{"pilot":"ru-price-normalizer","source":"reference_fix","inbox_file":"ru-price-normalizer.md"}"#,
        r#"{"pilot":"ru-price-normalizer","source":"dot_reply","reply":"abc","inbox_file":"ru-price-normalizer.md"}"#,
        r#"{"pilot":"ru-price-normalizer","source":"reference_fix","source":"dot_inbox"}"#,
    ] {
        let br = post_json(&srv, "/api/heal", bad);
        assert_eq!(br.status, 400, "bad heal must 400: {bad} -> {}", br.body);
        assert!(br.body.contains("ERR_USAGE"));
    }

    // TOCTOU entry_id mismatch -> 409 ERR_STALE_INCIDENT without consuming attempt.
    let toctou = post_json(
        &srv,
        "/api/heal",
        &serde_json::json!({
            "pilot": "ru-price-normalizer",
            "source": "dot_inbox",
            "inbox_file": "ru-price-normalizer.md",
            "entry_id": "0".repeat(64)
        })
        .to_string(),
    );
    assert_eq!(
        toctou.status, 409,
        "TOCTOU mismatch must return 409: {}",
        toctou.body
    );
    assert!(toctou.body.contains("ERR_STALE_INCIDENT"));

    // Valid dot_inbox heal -> 200 OK, Bank B promoted HEALTHY gen 2!
    let ok_heal = post_json(
        &srv,
        "/api/heal",
        &serde_json::json!({
            "pilot": "ru-price-normalizer",
            "source": "dot_inbox",
            "inbox_file": "ru-price-normalizer.md",
            "entry_id": entry_id
        })
        .to_string(),
    );
    assert_eq!(
        ok_heal.status, 200,
        "dot_inbox heal failed: {}",
        ok_heal.body
    );
    let hv: Value = serde_json::from_str(&ok_heal.body).expect("heal json");
    assert_eq!(hv["ok"], true);
    assert_eq!(hv["gen"], 2);
    assert_eq!(hv["active"], "B");
    assert_eq!(hv["status"], "HEALTHY");
    assert_eq!(hv["source_label"], "dot_inbox");

    // Verify single eval sets last_eval, then compare:true on NBSP input differs WITHOUT clobbering last_eval!
    let ev1 = post_json(
        &srv,
        "/api/eval",
        r#"{"pilot":"ru-price-normalizer","input_utf8":"100 ₽"}"#,
    );
    assert_eq!(ev1.status, 200);
    let cmp_diff = post_json(
        &srv,
        "/api/eval",
        &serde_json::json!({
            "pilot": "ru-price-normalizer",
            "input_utf8": "Молоко 1\u{202F}299,90 ₽ / 450 г",
            "compare": true
        })
        .to_string(),
    );
    assert_eq!(
        cmp_diff.status, 200,
        "compare eval failed: {}",
        cmp_diff.body
    );
    let cd: Value = serde_json::from_str(&cmp_diff.body).expect("cmp diff json");
    assert_eq!(cd["bank"], "B");
    assert_eq!(cd["decoded"]["price_kop"], 129990);
    assert_eq!(cd["standby"]["bank"], "A");
    assert_eq!(cd["standby"]["decoded"]["price_kop"], 29990);
    assert_eq!(cd["outputs_differ"], true);
    assert_eq!(cd["compare_match"], "DIFFERENT");
    assert!(cd["fuel_delta"].is_i64());

    // Single-bank last_eval must still reflect `100 ₽` (price_kop == 10000), not clobbered by compare!
    let st_after = send_raw(
        srv.port,
        &format!("GET /api/state?pilot=ru-price-normalizer HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    let st_after_v: Value = serde_json::from_str(&st_after.body).expect("state json");
    assert_eq!(st_after_v["last_eval"]["decoded"]["price_kop"], 10000);

    // Compare on simple input where both banks agree -> EQUAL.
    let cmp_eq = post_json(
        &srv,
        "/api/eval",
        r#"{"pilot":"ru-price-normalizer","input_utf8":"100 ₽","compare":true}"#,
    );
    assert_eq!(cmp_eq.status, 200);
    let ce: Value = serde_json::from_str(&cmp_eq.body).expect("cmp eq json");
    assert_eq!(ce["outputs_differ"], false);
    assert_eq!(ce["compare_match"], "EQUAL");

    // Duplicate JSON key & non-boolean compare on /api/eval -> 400 ERR_USAGE.
    let dup_ev = post_json(
        &srv,
        "/api/eval",
        r#"{"pilot":"ru-price-normalizer","pilot":"ru-text-hygiene","input_utf8":"100 ₽"}"#,
    );
    assert_eq!(dup_ev.status, 400);
    let bad_cmp = post_json(
        &srv,
        "/api/eval",
        r#"{"pilot":"ru-price-normalizer","input_utf8":"100 ₽","compare":"yes"}"#,
    );
    assert_eq!(bad_cmp.status, 400);

    srv.shutdown();

    // Reparse-point red-check (cross-platform): NTFS junction / Unix symlink passed as --dot-inbox MUST fail closed.
    {
        let j_parent = TempState::new("inbox-junc");
        let j_link = j_parent.dir.join("link-inbox");
        #[cfg(windows)]
        {
            let st = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &j_link.to_string_lossy(),
                    &inbox_tmp.dir.to_string_lossy(),
                ])
                .status()
                .expect("create NTFS junction");
            assert!(st.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&inbox_tmp.dir, &j_link).expect("create symlink");
        }
        let ctx_j = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
        let err = match UiServer::start_with_opts(
            ctx_j,
            UiServeOpts {
                port: 0,
                dot_inbox: Some(j_link),
                pilots_dir: None,
            },
        ) {
            Ok(_) => panic!("reparse/symlink dot_inbox must fail closed"),
            Err(e) => e,
        };
        assert_eq!(err.code, ErrCode::ErrReparsePoint);
    }
}

#[test]
fn r_ui_v2_frozen_testids_presets_and_zero_sinks() {
    let web_dir = repo_root().join("web");
    let html = fs::read_to_string(web_dir.join("index.html")).expect("read index.html");
    let js = fs::read_to_string(web_dir.join("app.js")).expect("read app.js");
    let css = fs::read_to_string(web_dir.join("style.css")).expect("read style.css");

    // Zero external URLs anywhere in web/*
    for (name, body) in [("index.html", &html), ("app.js", &js), ("style.css", &css)] {
        assert!(
            !body.contains("http://"),
            "external http:// found in {name}"
        );
        assert!(
            !body.contains("https://"),
            "external https:// found in {name}"
        );
    }

    // Frozen card testids appear strictly twice (Bank A + Bank B) — never duplicated in diff/fleet.
    for card_tid in ["sha", "crc32", "wasm-bytes", "fuel-gauge"] {
        let needle = format!(r#"data-testid="{card_tid}""#);
        assert_eq!(
            html.matches(&needle).count(),
            2,
            "frozen card testid {card_tid} must occur strictly twice in web/index.html"
        );
    }

    // Required new v2 testids present.
    for v2_tid in [
        "diff-panel",
        "dot-inbox-panel",
        "toggle-compare",
        "btn-export-json",
        "btn-export-md",
    ] {
        assert!(
            html.contains(&format!(r#"data-testid="{v2_tid}""#)),
            "missing v2 data-testid=\"{v2_tid}\" in web/index.html"
        );
    }

    // Verify exact golden preset payloads match pilots/<p>/golden.jsonl byte-for-byte.
    let price_vecs =
        pilot::load_vectors(&repo_root().join("pilots/ru-price-normalizer/golden.jsonl"))
            .expect("load price golden");
    let p056 = price_vecs
        .iter()
        .find(|v| v.id == "G-PRICE-056")
        .expect("G-PRICE-056");
    let p056_str = std::str::from_utf8(&p056.input).expect("utf8");
    assert!(
        js.contains(p056_str),
        "G-PRICE-056 preset missing from web/app.js"
    );

    let swm_vecs = pilot::load_vectors(&repo_root().join("pilots/swm-frame-codec/golden.jsonl"))
        .expect("load swm golden");
    for id in ["G-SWM-011", "G-SWM-012", "G-SWM-014"] {
        let v = swm_vecs.iter().find(|x| x.id == id).expect(id);
        let hx = specbank::abi::hex(&v.input);
        assert!(
            js.contains(&hx),
            "SWM preset {id} ({hx}) missing from web/app.js"
        );
    }

    // Hygiene ZWSP + Braille + soft hyphen (U+00AD) preset present verbatim (SPEC-V2.md §4.2, V2-S3-12).
    assert!(
        js.contains(r#"Пр\u200Bи\u2800в\u00ADет"#),
        "hygiene ZWSP+Braille+soft-hyphen preset missing from web/app.js"
    );

    // Fleet pill accessible text distinguishes TAMPERED/ERROR from UNINITIALIZED (V2-S3-18).
    assert!(
        js.contains(r#""TAMPER""#),
        "TAMPER telemetry label missing from web/app.js"
    );
    assert!(
        js.contains(r#""aria-label""#),
        "pilot pill aria-label missing from web/app.js"
    );
}

#[test]
fn r_ui_v2_audit_cache_consistency_singleflight_and_fleet_recovery() {
    let tmp = TempState::new("audit-v2-fixes");
    let ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open ctx");
    let key = PilotKey::Builtin(PilotId::RuPriceNormalizer);

    // 1. V2-S3-01: KeyLiveCache & LiveCache load -> evict -> late publish MUST NOT resurrect g1!
    let mut bank_v1 =
        Bank::init(&ctx, PilotId::RuPriceNormalizer, false, 7).expect("init faulty g1");
    let snap_v1_g1 = bank_v1.snapshot();
    let core_g1 = BankCore::load(&ctx, &key, None).expect("load core g1");
    let snap_core_g1 = core_g1.snapshot();
    let head_g1 = core_g1.head().clone();
    let ledger_path = specbank::bank::ledger_path_for_key(&ctx, &key);
    let (entries_g1, tip_g1) =
        ledger::read_verified_for_key_with_tip(&ledger_path).expect("read g1 ledger");

    let key_cache = KeyLiveCache::new();
    let v1_cache = LiveCache::new();
    let ep_before_evict = key_cache.bump_epoch_and_set(&key, snap_core_g1.clone());
    let v1_ep_before_evict =
        v1_cache.bump_epoch_and_set(PilotId::RuPriceNormalizer, snap_v1_g1.clone());

    // Simulate concurrent GET capturing ep_before_evict, then heal reload fails -> evict().
    key_cache.evict(&key);
    v1_cache.evict(PilotId::RuPriceNormalizer);
    assert!(key_cache.get(&key).is_none());
    assert!(v1_cache.get(PilotId::RuPriceNormalizer).is_none());
    assert!(key_cache.current_epoch(&key) > ep_before_evict);
    assert!(v1_cache.current_epoch(PilotId::RuPriceNormalizer) > v1_ep_before_evict);

    // Late stale publish using pre-evict epoch MUST be rejected even though slot is empty!
    let (late_opt, late_sup) =
        key_cache.publish_monotonic(&key, ep_before_evict, snap_core_g1.clone());
    assert!(
        late_sup,
        "V2-S3-01 KeyLiveCache late publish after evict must be superseded"
    );
    assert!(
        late_opt.is_none(),
        "V2-S3-01 empty tombstoned slot must not return stale Arc"
    );
    assert!(
        key_cache.get(&key).is_none(),
        "V2-S3-01 stale g1 MUST NOT be resurrected into KeyLiveCache"
    );

    let (_v1_late_arc, v1_late_sup) = v1_cache.publish_monotonic(
        PilotId::RuPriceNormalizer,
        v1_ep_before_evict,
        snap_v1_g1.clone(),
    );
    assert!(
        v1_late_sup,
        "V2-S3-01 LiveCache late publish after evict must be superseded"
    );
    assert!(
        v1_cache.get(PilotId::RuPriceNormalizer).is_none(),
        "V2-S3-01 stale g1 MUST NOT be resurrected into LiveCache"
    );

    // 2. V2-S3-02: ledger_matches_head rejects mixed-generation (head g1 + ledger g2).
    assert!(ledger_matches_head(&head_g1, &entries_g1, &tip_g1));
    let lock = specbank::fsx::lock_pilot(&ctx.state, PilotId::RuPriceNormalizer).expect("lock");
    let g2 = bank_v1.fault(&ctx, &lock).expect("fault to g2");
    assert_eq!(g2, 2);
    drop(lock);
    let core_g2 = BankCore::load(&ctx, &key, None).expect("load core g2");
    let head_g2 = core_g2.head().clone();
    let (entries_g2, tip_g2) =
        ledger::read_verified_for_key_with_tip(&ledger_path).expect("read g2 ledger");
    assert!(
        !ledger_matches_head(&head_g1, &entries_g2, &tip_g2),
        "V2-S3-02 must reject mixed g1 head with g2 ledger"
    );
    assert!(ledger_matches_head(&head_g2, &entries_g2, &tip_g2));

    // Fresh publish under post-evict epoch installs g2 cleanly.
    let ep_after_evict = key_cache.current_epoch(&key);
    let (fresh_opt, fresh_sup) =
        key_cache.publish_monotonic(&key, ep_after_evict, core_g2.snapshot());
    assert!(!fresh_sup);
    assert_eq!(fresh_opt.expect("g2 installed").r#gen, 2);

    // 3. V2-S3-03: single-read parse_golden_vectors_bytes parity + malformed red-checks.
    let pdir = repo_root().join("pilots").join("ru-price-normalizer");
    let golden_path = pdir.join("golden.jsonl");
    let golden_raw = fs::read(&golden_path).expect("read golden bytes");
    let parsed_bytes =
        diff::parse_golden_vectors_bytes(&golden_raw, "golden.jsonl").expect("parse bytes");
    let parsed_path = pilot::load_vectors(&golden_path).expect("load vectors");
    assert_eq!(parsed_bytes.len(), parsed_path.len());
    for (a, b) in parsed_bytes.iter().zip(parsed_path.iter()) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.input, b.input);
        assert_eq!(a.expect, b.expect);
    }
    for bad in [
        &[0xffu8, 0xfeu8][..],
        br#"{"id":"x","in_utf8":"a","in_hex":"61","ret":0}"#,
        br#"{"id":"x","in_utf8":"a","ret":4}"#,
        br#"{"id":"x","in_utf8":"a","ret":4,"out_hex":"00"}"#,
    ] {
        let err = diff::parse_golden_vectors_bytes(bad, "bad.jsonl")
            .expect_err("malformed golden bytes must fail");
        assert_eq!(err.code, ErrCode::ErrIo);
    }

    // 4. V2-S3-04: FuelDeltaCache single-flight concurrent first miss + deterministic INCOMPLETE/MISSING cache.
    let ro = Arc::new(Bank::load_readonly(&ctx, &key, None).expect("load readonly g2"));
    let fuel_cache = Arc::new(FuelDeltaCache::new());
    let n_threads = 4usize;
    let barrier = Arc::new(Barrier::new(n_threads));
    let mut handles = Vec::with_capacity(n_threads);
    for _ in 0..n_threads {
        let cache_c = Arc::clone(&fuel_cache);
        let ro_c = Arc::clone(&ro);
        let bar_c = Arc::clone(&barrier);
        let pdir_c = pdir.clone();
        let key_c = key.clone();
        handles.push(thread::spawn(move || {
            let info_a = ro_c.head.banks.a.as_ref().expect("bank A");
            let info_b = ro_c.head.banks.b.as_ref().expect("bank B");
            let (slot_a, slot_b) = match ro_c.head.active {
                specbank::bank::BankPos::A => {
                    (&ro_c.active_slot, ro_c.standby_slot.as_ref().expect("B"))
                }
                specbank::bank::BankPos::B => {
                    (ro_c.standby_slot.as_ref().expect("A"), &ro_c.active_slot)
                }
            };
            bar_c.wait();
            diff::compute_golden_fuel_delta(
                &cache_c,
                &pdir_c,
                &key_c,
                &ro_c.spec,
                &ro_c.head.spec_sha,
                &info_a.wasm_sha256,
                &info_b.wasm_sha256,
                slot_a,
                slot_b,
            )
            .expect("single-flight compute")
        }));
    }
    let mut results = Vec::new();
    for h in handles {
        results.push(h.join().expect("thread join"));
    }
    let first_delta = results[0].0.clone().expect("computed delta");
    for (d, reason, _cached) in &results {
        assert_eq!(d.as_ref(), Some(&first_delta));
        assert!(reason.is_none());
    }
    assert_eq!(
        fuel_cache.misses_computed(),
        1,
        "V2-S3-04 concurrent misses must execute exactly 1 single-flight computation"
    );
    assert_eq!(
        fuel_cache.wasm_eval_calls(),
        2 * parsed_bytes.len(),
        "V2-S3-04 4 concurrent callers must invoke WASM 2*N times, not 8*N"
    );

    // Deterministic INCOMPLETE (tiny fuel budget forcing deterministic FuelExhausted) MUST be cached!
    let mut tiny_spec = ro.spec.clone();
    tiny_spec.fuel_base = 1;
    tiny_spec.fuel_per_byte = 0;
    let info_a = ro.head.banks.a.as_ref().expect("bank A");
    let info_b = ro.head.banks.b.as_ref().expect("bank B");
    let (slot_a, slot_b) = match ro.head.active {
        specbank::bank::BankPos::A => (&ro.active_slot, ro.standby_slot.as_ref().expect("B")),
        specbank::bank::BankPos::B => (ro.standby_slot.as_ref().expect("A"), &ro.active_slot),
    };
    let calls_before_inc = fuel_cache.wasm_eval_calls();
    let inc1 = diff::compute_golden_fuel_delta(
        &fuel_cache,
        &pdir,
        &key,
        &tiny_spec,
        "tiny-fuel-spec-sha",
        &info_a.wasm_sha256,
        &info_b.wasm_sha256,
        slot_a,
        slot_b,
    )
    .expect("incomplete 1");
    assert_eq!(inc1, (None, Some("INCOMPLETE"), false));
    let calls_after_inc1 = fuel_cache.wasm_eval_calls();
    assert!(calls_after_inc1 > calls_before_inc);

    let inc2 = diff::compute_golden_fuel_delta(
        &fuel_cache,
        &pdir,
        &key,
        &tiny_spec,
        "tiny-fuel-spec-sha",
        &info_a.wasm_sha256,
        &info_b.wasm_sha256,
        slot_a,
        slot_b,
    )
    .expect("incomplete 2");
    assert_eq!(inc2, (None, Some("INCOMPLETE"), true));
    assert_eq!(
        fuel_cache.wasm_eval_calls(),
        calls_after_inc1,
        "V2-S3-04 repeated deterministic INCOMPLETE must hit cache with 0 WASM calls"
    );

    // Deterministic MISSING (empty golden.jsonl) MUST also be cached.
    let empty_pdir = TempState::new("empty-golden");
    fs::write(empty_pdir.dir.join("golden.jsonl"), b"").expect("write empty golden");
    let misses_before_empty = fuel_cache.misses_computed();
    let m1 = diff::compute_golden_fuel_delta(
        &fuel_cache,
        &empty_pdir.dir,
        &key,
        &ro.spec,
        &ro.head.spec_sha,
        &info_a.wasm_sha256,
        &info_b.wasm_sha256,
        slot_a,
        slot_b,
    )
    .expect("missing 1");
    let m2 = diff::compute_golden_fuel_delta(
        &fuel_cache,
        &empty_pdir.dir,
        &key,
        &ro.spec,
        &ro.head.spec_sha,
        &info_a.wasm_sha256,
        &info_b.wasm_sha256,
        slot_a,
        slot_b,
    )
    .expect("missing 2");
    assert_eq!(m1, (None, Some("MISSING"), false));
    assert_eq!(m2, (None, Some("MISSING"), true));
    assert_eq!(fuel_cache.misses_computed(), misses_before_empty + 1);

    // 5. V2-S3-05: GET /api/fleet MUST NOT cache error outcomes as permanent TAMPERED!
    let active_wasm_sha = ro.head.active_info().expect("active").wasm_sha256.clone();
    let wasm_path = tmp
        .dir
        .join("ru-price-normalizer")
        .join("banks")
        .join(format!("{active_wasm_sha}.wasm"));
    let wasm_backup = tmp.dir.join("ru-price-normalizer").join("temp_moved.wasm");
    fs::rename(&wasm_path, &wasm_backup).expect("temporarily move wasm aside");

    let srv_ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("open srv ctx");
    let srv = UiServer::start(srv_ctx, 0).expect("start UI for fleet recovery");
    let host = format!("127.0.0.1:{}", srv.port);

    // Poll 1: missing bank wasm -> error status (NOT cached under head_sha+ledger_len!)
    let fl_err = send_raw(
        srv.port,
        &format!("GET /api/fleet HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(fl_err.status, 200);
    let fl_err_v: Value = serde_json::from_str(&fl_err.body).expect("fleet err json");
    let p_err = fl_err_v["pilots"]
        .as_array()
        .expect("pilots")
        .iter()
        .find(|x| x["pilot"] == "ru-price-normalizer")
        .expect("pilot row");
    assert!(
        p_err["status"] == "ERROR" || p_err["status"] == "TAMPERED",
        "expected ERROR or TAMPERED while wasm unavailable, got {p_err}"
    );

    // Restore wasm WITHOUT touching head.json or ledger.jsonl (exact same head_sha + ledger_len!).
    fs::rename(&wasm_backup, &wasm_path).expect("restore wasm");

    // Poll 2 on the SAME server instance MUST immediately recover (not stuck on cached TAMPERED!).
    let fl_ok = send_raw(
        srv.port,
        &format!("GET /api/fleet HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(fl_ok.status, 200);
    let fl_ok_v: Value = serde_json::from_str(&fl_ok.body).expect("fleet ok json");
    let p_ok = fl_ok_v["pilots"]
        .as_array()
        .expect("pilots")
        .iter()
        .find(|x| x["pilot"] == "ru-price-normalizer")
        .expect("pilot row");
    assert_eq!(
        p_ok["status"], "DEGRADED",
        "V2-S3-05 fleet must immediately recover after transient read error without head change: {p_ok}"
    );
    assert_eq!(p_ok["gen"], 2);

    // 6. GET /api/state must remain strictly read-only (never create .lock) and POST /api/eval
    //    must immediately observe an external CLI rollback WITHOUT polling GET /api/state first!
    let lock_path = tmp.dir.join("ru-price-normalizer").join(".lock");
    let _ = fs::remove_file(&lock_path);
    let st_ro = send_raw(
        srv.port,
        &format!("GET /api/state?pilot=ru-price-normalizer HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(st_ro.status, 200);
    assert!(
        !lock_path.exists(),
        "GET /api/state must never create .lock on read-only path"
    );
    let st_ro_v: Value = serde_json::from_str(&st_ro.body).expect("state json");
    let gen_before = st_ro_v["head"]["gen"].as_u64().expect("gen before");

    // Warm /api/eval cache at gen_before, then perform an external Bank::rollback directly on disk
    let eval_body = r#"{"pilot":"ru-price-normalizer","input_utf8":"Молоко 100 ₽"}"#;
    let ev_req = format!(
        "POST /api/eval HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Type: application/json\r\nX-SpecBank-Token: {}\r\nContent-Length: {}\r\n\r\n{eval_body}",
        srv.token,
        eval_body.len()
    );
    let ev1 = send_raw(srv.port, &ev_req);
    assert_eq!(ev1.status, 200);
    let ev1_v: Value = serde_json::from_str(&ev1.body).expect("ev1 json");
    assert_eq!(ev1_v["gen"].as_u64(), Some(gen_before));

    // External CLI-style rollback on disk (advances gen_before -> gen_before + 1)
    {
        let ext_ctx = Ctx::open(&repo_root(), Some(&tmp.dir)).expect("ext ctx");
        let ext_lock =
            specbank::fsx::lock_pilot(&ext_ctx.state, PilotId::RuPriceNormalizer).expect("lock");
        let mut ext_bank = Bank::load(&ext_ctx, PilotId::RuPriceNormalizer).expect("ext load");
        ext_bank
            .rollback(
                &ext_ctx,
                &ext_lock,
                specbank::schema::Actor::Owner,
                "external cli rollback",
            )
            .expect("ext rollback");
    }

    // Directly POST /api/eval WITHOUT calling GET /api/state — MUST observe new gen!
    let ev2 = send_raw(srv.port, &ev_req);
    assert_eq!(ev2.status, 200);
    let ev2_v: Value = serde_json::from_str(&ev2.body).expect("ev2 json");
    assert_eq!(
        ev2_v["gen"].as_u64(),
        Some(gen_before + 1),
        "POST /api/eval must observe external CLI rollback without /api/state poll: {ev2_v}"
    );

    srv.shutdown();
}
