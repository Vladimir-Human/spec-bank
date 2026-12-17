// START_MODULE_CONTRACT
// Module: M-BENCH
// Purpose: Rigorous ABBA/BAAB + A/A noise-floor benchmark comparing Core WASM (F/W), Native Rust reference (R),
//   Python (P: ref.py), and Node.js (N: ref.mjs).
// Scope: SHA-256 output parity precheck before any timing (R-BENCH.equal-before-time), warmup stabilization,
//   interleaved ABBA/BAAB superblocks (R-BENCH.abba), A/A null blocks with 10,000-resample 95% bootstrap CI
//   against [0.98, 1.02] noise-floor bounds (R-BENCH.aa-noise-floor), p50/p95/p99 latency, and atomic
//   persistence to state/<p>/bench-last.json.
// Depends: M-BANK, M-REFERENCE, M-PILOT, M-EXEC, M-FSX, M-SCHEMA, M-ABI, M-ERROR
// Links: R-BENCH.equal-before-time, R-BENCH.abba, R-BENCH.aa-noise-floor, DF-BENCH
// END_MODULE_CONTRACT
// START_MODULE_MAP
// run                     execute quick or full benchmark for a pilot and persist state/<p>/bench-last.json
// chunk_utf8_whitespace   split oversized UTF-8 documents on whitespace boundaries <= max_bytes (<= SLOT_IN_CAP)
// normalize_bench_corpus  enforce per-call <= SLOT_IN_CAP chunking identically across W/F/R/P/N
// encode_corpus           pack corpus items into [u32_le len][raw bytes] binary format for ref.py / ref.mjs
// verify_parity_hashes    fail-closed SHA-256 equality gate across all treatments before timing
// compute_bootstrap_ci    deterministic SplitMix64 percentile bootstrap 95% CI on median
// evaluate_aa_ratios      A/A null-block noise-floor verdict against [0.98, 1.02]
// throughput_percentiles  compute true median/p95 ops/s and MB/s over sorted per-sample rates (S4-19)
// run_command_with_timeout bounded subprocess runner with deadline + guaranteed kill/reap (S4-09)
// percentile              linear-interpolated percentile helper (p50, p95, p99)
// END_MODULE_MAP

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::abi::hex;
use crate::bank::{Bank, Ctx};
use crate::error::{ErrCode, SbError, SbResult};
use crate::exec::{CallOpts, Outcome, Slot, WarmInstance};
use crate::fsx::atomic_write;
use crate::pilot::{self, PilotId, Spec};
use crate::reference;
use crate::schema::now_utc;

pub const AA_CI_MIN: f64 = 0.98;
pub const AA_CI_MAX: f64 = 1.02;
pub const BOOTSTRAP_RESAMPLES: usize = 10_000;
pub const EXTERNAL_SCRIPT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_SCRIPT_OUTPUT_BYTES: usize = 256 * 1024;

// START_BLOCK_STATS_PRNG
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }
}

pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let clamped = p.clamp(0.0, 1.0);
    let pos = clamped * ((sorted.len() - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let frac = pos - (lo as f64);
        sorted[lo] * (1.0 - frac) + sorted[hi] * frac
    }
}

pub fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut s: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if s.is_empty() {
        return 0.0;
    }
    s.sort_by(|a, b| a.total_cmp(b));
    percentile(&s, 0.5)
}

// START_CONTRACT: compute_bootstrap_ci
// PURPOSE: Deterministic percentile 95% bootstrap confidence interval on the sample median.
// INPUTS: samples (&[f64]), seed (u64), resamples (usize).
// OUTPUTS: (median, ci_low_2_5, ci_high_97_5).
// SIDE_EFFECTS: None.
// END_CONTRACT
pub fn compute_bootstrap_ci(samples: &[f64], seed: u64, resamples: usize) -> (f64, f64, f64) {
    let clean: Vec<f64> = samples.iter().copied().filter(|v| v.is_finite()).collect();
    if clean.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let med = median(&clean);
    if clean.len() == 1 || resamples == 0 {
        return (med, med, med);
    }
    let n = clean.len();
    let mut rng = SplitMix64::new(seed);
    let mut draw = Vec::with_capacity(n);
    let mut boot = Vec::with_capacity(resamples);
    for _ in 0..resamples {
        draw.clear();
        for _ in 0..n {
            draw.push(clean[rng.next_usize(n)]);
        }
        draw.sort_by(|a, b| a.total_cmp(b));
        boot.push(percentile(&draw, 0.5));
    }
    boot.sort_by(|a, b| a.total_cmp(b));
    let ci_low = percentile(&boot, 0.025);
    let ci_high = percentile(&boot, 0.975);
    (med, ci_low, ci_high)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AaResult {
    pub median_ratio: f64,
    pub ci_low: f64,
    pub ci_high: f64,
    pub noisy: bool,
    pub blocks: usize,
}

/// Evaluate A/A null-block ratios against SPEC §7.3 bounds [0.98, 1.02].
pub fn evaluate_aa_ratios(ratios: &[f64], seed: u64) -> AaResult {
    let (median_ratio, ci_low, ci_high) = compute_bootstrap_ci(ratios, seed, BOOTSTRAP_RESAMPLES);
    let noisy = ratios.is_empty() || ci_low < AA_CI_MIN || ci_high > AA_CI_MAX;
    AaResult {
        median_ratio,
        ci_low,
        ci_high,
        noisy,
        blocks: ratios.len(),
    }
}

/// Compute true median (p50) and p95 throughput (`ops/s` and `MB/s`) from per-pass durations (S4-19).
/// Computes rates per individual measurement first, sorts rates ascending, then extracts p50 and p95.
pub fn throughput_percentiles(
    pass_samples_ns: &[f64],
    corpus_items: usize,
    corpus_bytes: usize,
) -> (f64, f64, f64, f64) {
    if pass_samples_ns.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    let mut ops_rates: Vec<f64> = Vec::with_capacity(pass_samples_ns.len());
    let mut mb_rates: Vec<f64> = Vec::with_capacity(pass_samples_ns.len());
    for &ns in pass_samples_ns {
        if ns.is_finite() && ns > 0.0 {
            let denom = ns.max(1.0);
            ops_rates.push((corpus_items as f64) * 1e9 / denom);
            mb_rates.push((corpus_bytes as f64) * 1000.0 / denom);
        }
    }
    ops_rates.sort_by(|a, b| a.total_cmp(b));
    mb_rates.sort_by(|a, b| a.total_cmp(b));
    (
        percentile(&ops_rates, 0.50),
        percentile(&ops_rates, 0.95),
        percentile(&mb_rates, 0.50),
        percentile(&mb_rates, 0.95),
    )
}
// END_BLOCK_STATS_PRNG

// START_BLOCK_CORPUS_AND_PARITY
/// Split a UTF-8 byte slice into chunks of at most `max_bytes` bytes (when each scalar fits),
/// breaking cleanly on UTF-8 whitespace boundaries without splitting multi-byte code points.
pub fn chunk_utf8_whitespace(bytes: &[u8], max_bytes: usize) -> Vec<Vec<u8>> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let cap = max_bytes.max(1);
    if bytes.len() <= cap {
        return vec![bytes.to_vec()];
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        // Non-UTF-8 fallback: fixed byte chunks <= cap.
        return bytes.chunks(cap).map(|c| c.to_vec()).collect();
    };
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < text.len() {
        let rem = text.len() - start;
        if rem <= cap {
            chunks.push(text.as_bytes()[start..].to_vec());
            break;
        }
        // Largest valid UTF-8 char boundary <= start + cap.
        let mut limit = start + cap;
        while limit > start && !text.is_char_boundary(limit) {
            limit -= 1;
        }
        let window = &text[start..limit];
        // Prefer splitting right after the last whitespace character in the window.
        let mut split_at = None;
        for (idx, ch) in window.char_indices().rev() {
            if ch.is_whitespace() {
                let end = idx + ch.len_utf8();
                if end > 0 {
                    split_at = Some(start + end);
                    break;
                }
            }
        }
        let next = match split_at {
            Some(pos) if pos > start => pos,
            _ => {
                if limit > start {
                    limit
                } else {
                    // Single char larger than cap (impossible for cap >= 4), advance one char safely.
                    let ch = text[start..].chars().next().unwrap();
                    start + ch.len_utf8()
                }
            }
        };
        chunks.push(text.as_bytes()[start..next].to_vec());
        start = next;
    }
    chunks
}

/// Normalize benchmark corpus before encoding so every item fits strictly within `SLOT_IN_CAP`
/// (`128 KiB`) across ALL 5 treatments (`W`, `F`, `R`, `P`, `N`) identically.
pub fn normalize_bench_corpus(p: PilotId, raw: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let max_in = crate::abi::IN_CAP as usize;
    match p {
        PilotId::RuTextHygiene => {
            let mut out = Vec::with_capacity(raw.len());
            for item in raw {
                if item.len() <= max_in {
                    out.push(item);
                } else {
                    out.extend(chunk_utf8_whitespace(&item, max_in));
                }
            }
            out
        }
        _ => raw,
    }
}

/// Encode corpus items into `[u32_le len][raw bytes]` framing shared with ref.py / ref.mjs.
pub fn encode_corpus(corpus: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = corpus.iter().map(|v| 4 + v.len()).sum();
    let mut buf = Vec::with_capacity(total);
    for item in corpus {
        buf.extend_from_slice(&(item.len() as u32).to_le_bytes());
        buf.extend_from_slice(item);
    }
    buf
}

fn hash_outcome(hasher: &mut Sha256, outcome: &Outcome, label: &str) -> SbResult<()> {
    match outcome {
        Outcome::Ok(out) => {
            let ret = i32::try_from(out.len()).map_err(|_| {
                SbError::new(
                    ErrCode::ErrOracleMismatch,
                    format!("{label}: output len exceeds i32::MAX"),
                )
            })?;
            hasher.update(ret.to_le_bytes());
            hasher.update(out);
            Ok(())
        }
        Outcome::SlotErr(code) => {
            hasher.update(code.to_le_bytes());
            Ok(())
        }
        Outcome::Trap(kind) => Err(SbError::new(
            ErrCode::ErrOracleMismatch,
            format!("{label}: trap during parity precheck ({kind:?})"),
        )),
        Outcome::AbiViolation(detail) => Err(SbError::new(
            ErrCode::ErrOracleMismatch,
            format!("{label}: ABI violation during parity precheck ({detail})"),
        )),
        Outcome::HostReject(code) => Err(SbError::new(
            ErrCode::ErrOracleMismatch,
            format!("{label}: host reject during parity precheck ({code})"),
        )),
    }
}

/// Fail-closed SHA-256 parity check across all benchmark treatments before any timing.
pub fn verify_parity_hashes(hashes: &[(&str, &str)]) -> SbResult<String> {
    let Some((baseline_id, baseline_sha)) = hashes.first().copied() else {
        return Err(SbError::new(
            ErrCode::ErrOracleMismatch,
            "no treatment hashes provided for parity precheck",
        ));
    };
    if baseline_sha.len() != 64 || !baseline_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SbError::new(
            ErrCode::ErrOracleMismatch,
            format!("invalid baseline SHA-256 from {baseline_id}: {baseline_sha}"),
        ));
    }
    let expected = baseline_sha.to_ascii_lowercase();
    for &(id, sha) in &hashes[1..] {
        let got = sha.to_ascii_lowercase();
        if got != expected {
            return Err(SbError::new(
                ErrCode::ErrOracleMismatch,
                format!(
                    "SHA-256 output parity mismatch before timing: {id}={got} != {baseline_id}={expected}"
                ),
            ));
        }
    }
    Ok(expected)
}

struct TempCorpusFile {
    path: PathBuf,
}

impl TempCorpusFile {
    fn create(dir: &Path, p: PilotId, bytes: &[u8]) -> SbResult<Self> {
        fs::create_dir_all(dir)?;
        for _attempt in 0..16u32 {
            let rand_hex = crate::fsx::try_random_hex64()?;
            let path = dir.join(format!(
                "specbank-bench-{}-{}-{}.bin",
                p.name(),
                std::process::id(),
                &rand_hex[..16]
            ));
            let mut oo = fs::OpenOptions::new();
            oo.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                oo.mode(0o600);
            }
            match oo.open(&path) {
                Ok(mut f) => {
                    // Install Drop guard BEFORE writing so partial data is removed on any write error.
                    let guard = Self { path };
                    f.write_all(bytes)?;
                    f.flush()?;
                    drop(f);
                    return Ok(guard);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(SbError::from(e)),
            }
        }
        Err(SbError::new(
            ErrCode::ErrIo,
            "failed to allocate unique temporary benchmark corpus file",
        ))
    }
}

impl Drop for TempCorpusFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
// END_BLOCK_CORPUS_AND_PARITY

// START_BLOCK_TREATMENTS
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Treatment {
    W,
    F,
    R,
    P,
    N,
}

impl Treatment {
    const ALL: [Treatment; 5] = [
        Treatment::W,
        Treatment::F,
        Treatment::R,
        Treatment::P,
        Treatment::N,
    ];

    fn id(self) -> &'static str {
        match self {
            Treatment::W => "W",
            Treatment::F => "F",
            Treatment::R => "R",
            Treatment::P => "P",
            Treatment::N => "N",
        }
    }

    fn label(&self, py_label: &str, node_label: &str) -> String {
        match self {
            Treatment::W => "Core WASM (Warm)".to_string(),
            Treatment::F => "Core WASM (Fresh)".to_string(),
            Treatment::R => "Native Rust Ref".to_string(),
            Treatment::P => py_label.to_string(),
            Treatment::N => node_label.to_string(),
        }
    }
}

#[derive(serde::Deserialize)]
struct ExternalBenchOut {
    ns_per_iter: f64,
    out_sha256: String,
}

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

#[cfg(unix)]
struct UnixBenchPgrpGuard(i32);
#[cfg(unix)]
impl Drop for UnixBenchPgrpGuard {
    fn drop(&mut self) {
        if self.0 > 0 {
            unsafe {
                let _ = kill(-self.0, 9);
            }
        }
    }
}

struct PipeRead {
    bytes: Vec<u8>,
    truncated: bool,
    io_err: Option<String>,
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    mut reader: R,
    cap: usize,
) -> (mpsc::Receiver<PipeRead>, thread::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel();
    let handle = thread::Builder::new()
        .name("specbank-bench-pipe".to_string())
        .spawn(move || {
            let mut captured = Vec::new();
            let mut truncated = false;
            let mut io_err = None;
            let mut chunk = [0u8; 4096];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if captured.len() < cap {
                            let take = (cap - captured.len()).min(n);
                            captured.extend_from_slice(&chunk[..take]);
                            if take < n {
                                truncated = true;
                            }
                        } else if n > 0 {
                            truncated = true;
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        io_err = Some(e.to_string());
                        break;
                    }
                }
            }
            let _ = tx.send(PipeRead {
                bytes: captured,
                truncated,
                io_err,
            });
        })
        .expect("spawn pipe reader thread");
    (rx, handle)
}

type CmdRunOut = (ExitStatus, Vec<u8>, Vec<u8>);
type CmdRunErr = (bool /*not_found*/, SbError);

/// Spawn a subprocess in its own Windows Job Object / Unix process group with piped stdout/stderr,
/// bounded concurrent draining, a single monotonic wall deadline, and guaranteed process-tree
/// termination + reap on timeout or error.
pub fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
) -> Result<CmdRunOut, CmdRunErr> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let not_found = e.kind() == std::io::ErrorKind::NotFound;
            return Err((not_found, SbError::from(e)));
        }
    };
    #[cfg(windows)]
    let win_job = match crate::fsx::WinJobGuard::try_create_and_assign(&child) {
        Ok(job) => job,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err((
                false,
                SbError::new(
                    ErrCode::ErrIo,
                    format!("benchmark job object assignment failed: {err}"),
                ),
            ));
        }
    };
    #[cfg(unix)]
    let pgrp_guard = UnixBenchPgrpGuard(i32::try_from(child.id()).unwrap_or(0));

    let out_reader = child
        .stdout
        .take()
        .map(|s| spawn_bounded_reader(s, MAX_SCRIPT_OUTPUT_BYTES));
    let err_reader = child
        .stderr
        .take()
        .map(|s| spawn_bounded_reader(s, MAX_SCRIPT_OUTPUT_BYTES));

    let terminate_tree = |child: &mut std::process::Child| {
        #[cfg(windows)]
        win_job.terminate();
        #[cfg(unix)]
        if pgrp_guard.0 > 0 {
            unsafe {
                let _ = kill(-pgrp_guard.0, 9);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_tree(&mut child);
                    if let Some((rx, h)) = out_reader
                        && rx.recv_timeout(Duration::from_millis(200)).is_ok()
                    {
                        let _ = h.join();
                    }
                    if let Some((rx, h)) = err_reader
                        && rx.recv_timeout(Duration::from_millis(200)).is_ok()
                    {
                        let _ = h.join();
                    }
                    return Err((
                        false,
                        SbError::new(
                            ErrCode::ErrIo,
                            format!(
                                "benchmark child process timed out after {} ms",
                                timeout.as_millis()
                            ),
                        ),
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                terminate_tree(&mut child);
                return Err((false, SbError::from(e)));
            }
        }
    };

    let drain_one = |reader: Option<(mpsc::Receiver<PipeRead>, thread::JoinHandle<()>)>,
                     label: &str|
     -> Result<PipeRead, CmdRunErr> {
        let Some((rx, handle)) = reader else {
            return Ok(PipeRead {
                bytes: Vec::new(),
                truncated: false,
                io_err: None,
            });
        };
        let rem = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(res) => {
                let _ = handle.join();
                if let Some(err) = res.io_err {
                    return Err((
                        false,
                        SbError::new(
                            ErrCode::ErrIo,
                            format!("benchmark child {label} read error: {err}"),
                        ),
                    ));
                }
                Ok(res)
            }
            Err(_) => Err((
                false,
                SbError::new(
                    ErrCode::ErrIo,
                    format!(
                        "benchmark child {label} pipe did not close within {} ms deadline",
                        timeout.as_millis()
                    ),
                ),
            )),
        }
    };

    let out_res = match drain_one(out_reader, "stdout") {
        Ok(r) => r,
        Err(err) => {
            terminate_tree(&mut child);
            return Err(err);
        }
    };
    let err_res = match drain_one(err_reader, "stderr") {
        Ok(r) => r,
        Err(err) => {
            terminate_tree(&mut child);
            return Err(err);
        }
    };
    if out_res.truncated {
        return Err((
            false,
            SbError::new(
                ErrCode::ErrIo,
                format!(
                    "benchmark child stdout exceeded {MAX_SCRIPT_OUTPUT_BYTES} byte capture limit"
                ),
            ),
        ));
    }

    Ok((status, out_res.bytes, err_res.bytes))
}

fn probe_runtime_label(
    runtime: &str,
    fallback_args: Option<(&str, &[&str])>,
    fallback_prefix: &str,
    script_name: &str,
) -> String {
    let try_probe = |bin: &str, pre_args: &[&str]| -> Option<String> {
        let mut cmd = Command::new(bin);
        for a in pre_args {
            cmd.arg(a);
        }
        cmd.arg("--version");
        let (st, out, err) = run_command_with_timeout(&mut cmd, Duration::from_secs(5)).ok()?;
        if !st.success() {
            return None;
        }
        let raw = if !out.is_empty() {
            String::from_utf8_lossy(&out).into_owned()
        } else {
            String::from_utf8_lossy(&err).into_owned()
        };
        let line = raw.lines().find(|l| !l.trim().is_empty())?.trim();
        // Extract clean version token only (never leak paths or banners).
        let ver = line
            .split_whitespace()
            .find(|tok| tok.chars().any(|c| c.is_ascii_digit()))?;
        let clean: String = ver
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .take(32)
            .collect();
        if clean.is_empty() {
            None
        } else {
            Some(format!("{fallback_prefix} {clean} ({script_name})"))
        }
    };
    if let Some(lbl) = try_probe(runtime, &[]) {
        return lbl;
    }
    if let Some((fb, pre)) = fallback_args
        && let Some(lbl) = try_probe(fb, pre)
    {
        return lbl;
    }
    format!("{fallback_prefix} ({script_name})")
}

fn python_runtime_pair() -> (String, Option<(&'static str, &'static [&'static str])>) {
    if let Ok(custom) = std::env::var("SPECBANK_PYTHON")
        && !custom.is_empty()
    {
        return (custom, None);
    }
    #[cfg(windows)]
    {
        ("python".to_string(), Some(("py", &["-3"][..])))
    }
    #[cfg(not(windows))]
    {
        ("python3".to_string(), Some(("python", &[][..])))
    }
}

fn run_external_script(
    runtime: &str,
    fallback_args: Option<(&str, &[&str])>,
    script: &Path,
    corpus_path: &Path,
    reps: u32,
) -> SbResult<ExternalBenchOut> {
    if !script.is_file() {
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!("benchmark reference script missing: {}", script.display()),
        ));
    }
    let reps_s = reps.max(1).to_string();
    let mut cmd = Command::new(runtime);
    cmd.arg(script)
        .arg("--bench")
        .arg(corpus_path)
        .arg("--reps")
        .arg(&reps_s);
    let (status, stdout_bytes, stderr_bytes) =
        match run_command_with_timeout(&mut cmd, EXTERNAL_SCRIPT_TIMEOUT) {
            Ok(o) => o,
            Err((true, _)) => {
                if let Some((fb, pre_args)) = fallback_args {
                    let mut fb_cmd = Command::new(fb);
                    for a in pre_args {
                        fb_cmd.arg(a);
                    }
                    fb_cmd
                        .arg(script)
                        .arg("--bench")
                        .arg(corpus_path)
                        .arg("--reps")
                        .arg(&reps_s);
                    match run_command_with_timeout(&mut fb_cmd, EXTERNAL_SCRIPT_TIMEOUT) {
                        Ok(o) => o,
                        Err((true, fe)) => {
                            return Err(SbError::new(
                                ErrCode::ErrToolchainMissing,
                                format!("failed to invoke {runtime} or {fb}: {fe}"),
                            ));
                        }
                        Err((false, fe)) => return Err(fe),
                    }
                } else {
                    return Err(SbError::new(
                        ErrCode::ErrToolchainMissing,
                        format!("runtime '{runtime}' not found on PATH"),
                    ));
                }
            }
            Err((false, e)) => return Err(e),
        };

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        let snippet: String = stderr.chars().take(300).collect();
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!(
                "{} exited with {:?}: {}",
                script.display(),
                status.code(),
                snippet.trim()
            ),
        ));
    }

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let line = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    let parsed: ExternalBenchOut = serde_json::from_str(line).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!(
                "invalid JSON from {} ({e}): {}",
                script.display(),
                line.chars().take(200).collect::<String>()
            ),
        )
    })?;
    if !parsed.ns_per_iter.is_finite() || parsed.ns_per_iter <= 0.0 {
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!("non-positive ns_per_iter from {}", script.display()),
        ));
    }
    Ok(parsed)
}

struct BenchEnv<'a> {
    pilot: PilotId,
    spec: &'a Spec,
    slot: &'a Slot,
    warm: WarmInstance,
    corpus: &'a [Vec<u8>],
    corpus_path: &'a Path,
    py_script: PathBuf,
    node_script: PathBuf,
    reps: BTreeMap<Treatment, u32>,
    expected_sha: Option<String>,
}

impl<'a> BenchEnv<'a> {
    fn precheck_one(&mut self, t: Treatment) -> SbResult<(String, f64)> {
        match t {
            Treatment::R => {
                let start = Instant::now();
                let mut h = Sha256::new();
                for item in self.corpus {
                    let out = reference::eval(self.pilot, item);
                    hash_outcome(&mut h, &out, "R")?;
                }
                let ns = start.elapsed().as_nanos().max(1) as f64;
                Ok((hex(&h.finalize()), ns))
            }
            Treatment::F => {
                let start = Instant::now();
                let mut h = Sha256::new();
                for item in self.corpus {
                    let opts = CallOpts {
                        fuel: self.spec.fuel_budget(item.len()),
                        canary: false,
                    };
                    let (out, _) = self.slot.call_fresh(item, opts);
                    hash_outcome(&mut h, &out, "F")?;
                }
                let ns = start.elapsed().as_nanos().max(1) as f64;
                Ok((hex(&h.finalize()), ns))
            }
            Treatment::W => {
                let start = Instant::now();
                let mut h = Sha256::new();
                for item in self.corpus {
                    let opts = CallOpts {
                        fuel: self.spec.fuel_budget(item.len()),
                        canary: false,
                    };
                    let (out, _) = self.warm.call(item, opts);
                    hash_outcome(&mut h, &out, "W")?;
                }
                let ns = start.elapsed().as_nanos().max(1) as f64;
                Ok((hex(&h.finalize()), ns))
            }
            Treatment::P => {
                let (py_bin, py_fb) = python_runtime_pair();
                let out =
                    run_external_script(&py_bin, py_fb, &self.py_script, self.corpus_path, 1)?;
                Ok((out.out_sha256, out.ns_per_iter))
            }
            Treatment::N => {
                let out =
                    run_external_script("node", None, &self.node_script, self.corpus_path, 1)?;
                Ok((out.out_sha256, out.ns_per_iter))
            }
        }
    }

    fn measure_block(&mut self, t: Treatment) -> SbResult<f64> {
        let reps = *self.reps.get(&t).unwrap_or(&1);
        match t {
            Treatment::R => {
                let start = Instant::now();
                let mut sink: usize = 0;
                for _ in 0..reps {
                    for item in self.corpus {
                        match reference::eval(self.pilot, item) {
                            Outcome::Ok(b) => sink = sink.wrapping_add(b.len()),
                            Outcome::SlotErr(c) => sink = sink.wrapping_add(c as usize),
                            other => {
                                return Err(SbError::new(
                                    ErrCode::ErrOracleMismatch,
                                    format!("R unexpected outcome during bench: {other:?}"),
                                ));
                            }
                        }
                    }
                }
                std::hint::black_box(sink);
                Ok(start.elapsed().as_nanos().max(1) as f64 / (reps as f64))
            }
            Treatment::F => {
                let start = Instant::now();
                let mut sink: usize = 0;
                for _ in 0..reps {
                    for item in self.corpus {
                        let opts = CallOpts {
                            fuel: self.spec.fuel_budget(item.len()),
                            canary: false,
                        };
                        let (out, _) = self.slot.call_fresh(item, opts);
                        match out {
                            Outcome::Ok(b) => sink = sink.wrapping_add(b.len()),
                            Outcome::SlotErr(c) => sink = sink.wrapping_add(c as usize),
                            other => {
                                return Err(SbError::new(
                                    ErrCode::ErrOracleMismatch,
                                    format!("F unexpected outcome during bench: {other:?}"),
                                ));
                            }
                        }
                    }
                }
                std::hint::black_box(sink);
                Ok(start.elapsed().as_nanos().max(1) as f64 / (reps as f64))
            }
            Treatment::W => {
                let start = Instant::now();
                let mut sink: usize = 0;
                for _ in 0..reps {
                    for item in self.corpus {
                        let opts = CallOpts {
                            fuel: self.spec.fuel_budget(item.len()),
                            canary: false,
                        };
                        let (out, _) = self.warm.call(item, opts);
                        match out {
                            Outcome::Ok(b) => sink = sink.wrapping_add(b.len()),
                            Outcome::SlotErr(c) => sink = sink.wrapping_add(c as usize),
                            other => {
                                return Err(SbError::new(
                                    ErrCode::ErrOracleMismatch,
                                    format!("W unexpected outcome during bench: {other:?}"),
                                ));
                            }
                        }
                    }
                }
                std::hint::black_box(sink);
                Ok(start.elapsed().as_nanos().max(1) as f64 / (reps as f64))
            }
            Treatment::P => {
                let (py_bin, py_fb) = python_runtime_pair();
                let out =
                    run_external_script(&py_bin, py_fb, &self.py_script, self.corpus_path, reps)?;
                if let Some(ref exp) = self.expected_sha
                    && out.out_sha256 != *exp
                {
                    return Err(SbError::new(
                        ErrCode::ErrOracleMismatch,
                        format!(
                            "P output digest drifted during measurement: {} != {exp}",
                            out.out_sha256
                        ),
                    ));
                }
                Ok(out.ns_per_iter)
            }
            Treatment::N => {
                let out =
                    run_external_script("node", None, &self.node_script, self.corpus_path, reps)?;
                if let Some(ref exp) = self.expected_sha
                    && out.out_sha256 != *exp
                {
                    return Err(SbError::new(
                        ErrCode::ErrOracleMismatch,
                        format!(
                            "N output digest drifted during measurement: {} != {exp}",
                            out.out_sha256
                        ),
                    ));
                }
                Ok(out.ns_per_iter)
            }
        }
    }

    fn warmup(&mut self, full: bool) -> SbResult<serde_json::Value> {
        if !full {
            // SPEC §7.3 --quick: warm-up 500 ms across in-process treatments.
            let budget_per = Duration::from_millis(167);
            let mut iters = 0u64;
            for t in [Treatment::W, Treatment::F, Treatment::R] {
                let end = Instant::now() + budget_per;
                while Instant::now() < end {
                    let _ = self.measure_block(t)?;
                    iters += 1;
                }
            }
            return Ok(json!({
                "mode": "fixed_500ms",
                "converged": true,
                "iterations": iters
            }));
        }

        // SPEC §7.3 --full: warm-up until 5 consecutive 250 ms window medians within ±3% (cap 60 s).
        let cap = Instant::now() + Duration::from_secs(60);
        let mut window_medians: Vec<f64> = Vec::new();
        let mut converged = false;
        while Instant::now() < cap {
            let win_end = Instant::now() + Duration::from_millis(250);
            let mut win_samples = Vec::new();
            while Instant::now() < win_end || win_samples.is_empty() {
                win_samples.push(self.measure_block(Treatment::W)?);
            }
            window_medians.push(median(&win_samples));
            if window_medians.len() >= 5 {
                let tail = &window_medians[window_medians.len() - 5..];
                let m = median(tail);
                if m > 0.0 && tail.iter().all(|&x| ((x - m) / m).abs() <= 0.03) {
                    converged = true;
                    break;
                }
            }
        }
        Ok(json!({
            "mode": "adaptive_250ms_x5_3pct",
            "converged": converged,
            "windows": window_medians.len()
        }))
    }

    fn measure_latency_inproc(
        &mut self,
        t: Treatment,
        full: bool,
    ) -> SbResult<(f64, f64, f64, usize, bool)> {
        // S4-08: in --full mode, always collect the full >= 10,000 individual call latency samples
        // (no 256 MiB truncation). In --quick mode, cap total bytes for UI responsiveness.
        let calls = if full {
            10_000usize
        } else {
            let total_corpus_bytes: usize = self.corpus.iter().map(|v| v.len()).sum();
            let avg_item = (total_corpus_bytes / self.corpus.len().max(1)).max(1);
            let cap_by_bytes = ((32 * 1024 * 1024) / avg_item).max(16);
            1_000usize.min(cap_by_bytes)
        };

        let mut samples_us = Vec::with_capacity(calls);
        for i in 0..calls {
            let item = &self.corpus[i % self.corpus.len()];
            let opts = CallOpts {
                fuel: self.spec.fuel_budget(item.len()),
                canary: false,
            };
            let start = Instant::now();
            let outcome = match t {
                Treatment::W => std::hint::black_box(self.warm.call(item, opts)).0,
                Treatment::F => std::hint::black_box(self.slot.call_fresh(item, opts)).0,
                Treatment::R => std::hint::black_box(reference::eval(self.pilot, item)),
                Treatment::P | Treatment::N => unreachable!(),
            };
            let dt_us = start.elapsed().as_nanos() as f64 / 1_000.0;
            match outcome {
                Outcome::Ok(_) | Outcome::SlotErr(_) => {}
                other => {
                    return Err(SbError::new(
                        ErrCode::ErrOracleMismatch,
                        format!(
                            "{} unexpected outcome during latency pass: {other:?}",
                            t.id()
                        ),
                    ));
                }
            }
            if t == Treatment::W && self.warm.poisoned() {
                return Err(SbError::new(
                    ErrCode::ErrOracleMismatch,
                    "W warm instance became poisoned during latency pass",
                ));
            }
            samples_us.push(dt_us);
        }
        samples_us.sort_by(|a, b| a.total_cmp(b));
        let complete = if full { calls >= 10_000 } else { calls >= 16 };
        Ok((
            percentile(&samples_us, 0.50),
            percentile(&samples_us, 0.95),
            percentile(&samples_us, 0.99),
            calls,
            complete,
        ))
    }
}
// END_BLOCK_TREATMENTS

// START_BLOCK_RUNNER
fn calibrate_reps(t: Treatment, single_pass_ns: f64, full: bool) -> u32 {
    let target_ns: f64 = match (t, full) {
        (Treatment::P | Treatment::N, false) => 25_000_000.0,
        (Treatment::P | Treatment::N, true) => 60_000_000.0,
        (_, false) => 12_000_000.0,
        (_, true) => 40_000_000.0,
    };
    let max_reps: u32 = match (t, full) {
        (Treatment::P | Treatment::N, false) => 64,
        (Treatment::P | Treatment::N, true) => 256,
        (_, false) => 512,
        (_, true) => 4096,
    };
    let est = (target_ns / single_pass_ns.max(1.0)).round() as u32;
    est.clamp(1, max_reps)
}

// START_CONTRACT: run
// PURPOSE: Execute SHA-256 parity precheck, warmup, ABBA/BAAB superblocks, A/A noise floor, and latency measurement.
// INPUTS: ctx (&Ctx), p (PilotId), full (bool), mb (u32).
// OUTPUTS: SbResult<serde_json::Value> persisted to state/<p>/bench-last.json.
// SIDE_EFFECTS: Spawns python/node reference scripts, creates/deletes temp corpus file, writes bench-last.json.
// END_CONTRACT
pub fn run(ctx: &Ctx, p: PilotId, full: bool, mb: u32) -> SbResult<serde_json::Value> {
    let spec = pilot::load_spec(&ctx.root, p)?;
    let bank = Bank::load(ctx, p)?;
    let slot = bank.active();
    let warm = slot.warm()?;

    let corpus_mb = if mb == 0 { 1 } else { mb };
    let corpus = normalize_bench_corpus(p, pilot::bench_corpus(p, corpus_mb));
    if corpus.is_empty() {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            format!("empty bench corpus for pilot {}", p.name()),
        ));
    }
    let corpus_items = corpus.len();
    let corpus_bytes: usize = corpus.iter().map(|v| v.len()).sum();

    let encoded = encode_corpus(&corpus);
    let tmp_dir = std::env::temp_dir();
    let tmp_corpus = TempCorpusFile::create(&tmp_dir, p, &encoded)?;

    let pdir = pilot::pilot_dir(&ctx.root, p);
    let (py_bin, py_fb) = python_runtime_pair();
    let py_label = probe_runtime_label(&py_bin, py_fb, "Python", "ref.py");
    let node_label = probe_runtime_label("node", None, "Node", "ref.mjs");
    let mut env = BenchEnv {
        pilot: p,
        spec: &spec,
        slot,
        warm,
        corpus: &corpus,
        corpus_path: &tmp_corpus.path,
        py_script: pdir.join("bench").join("ref.py"),
        node_script: pdir.join("bench").join("ref.mjs"),
        reps: BTreeMap::new(),
        expected_sha: None,
    };

    // Step 1: R-BENCH.equal-before-time — verify SHA-256 equality across ALL 5 treatments BEFORE timing.
    let mut precheck_hashes: Vec<(&'static str, String)> = Vec::with_capacity(5);
    for t in [
        Treatment::R,
        Treatment::W,
        Treatment::F,
        Treatment::P,
        Treatment::N,
    ] {
        let (sha, single_ns) = env.precheck_one(t)?;
        env.reps.insert(t, calibrate_reps(t, single_ns, full));
        precheck_hashes.push((t.id(), sha));
    }
    let hash_refs: Vec<(&str, &str)> = precheck_hashes
        .iter()
        .map(|(id, s)| (*id, s.as_str()))
        .collect();
    let output_sha256 = verify_parity_hashes(&hash_refs)?;
    env.expected_sha = Some(output_sha256.clone());

    // Step 2: Warm-up.
    let warmup_info = env.warmup(full)?;

    // Step 3: Interleaved ABBA / BAAB superblocks (R-BENCH.abba).
    let superblocks: usize = if full { 20 } else { 3 };
    let pairs: [(&str, Treatment, Treatment); 4] = [
        ("W_vs_F", Treatment::W, Treatment::F),
        ("W_vs_R", Treatment::W, Treatment::R),
        ("W_vs_P", Treatment::W, Treatment::P),
        ("W_vs_N", Treatment::W, Treatment::N),
    ];

    let mut samples_by_treatment: BTreeMap<Treatment, Vec<f64>> = BTreeMap::new();
    for t in Treatment::ALL {
        samples_by_treatment.insert(t, Vec::new());
    }

    let mut abba_json = Vec::with_capacity(pairs.len());
    for (pair_idx, &(pair_name, ta, tb)) in pairs.iter().enumerate() {
        let mut block_ratios = Vec::with_capacity(superblocks);
        for sb in 0..superblocks {
            let (a1, a2, b1, b2) = if sb % 2 == 0 {
                // ABBA
                let a1 = env.measure_block(ta)?;
                let b1 = env.measure_block(tb)?;
                let b2 = env.measure_block(tb)?;
                let a2 = env.measure_block(ta)?;
                (a1, a2, b1, b2)
            } else {
                // BAAB
                let b1 = env.measure_block(tb)?;
                let a1 = env.measure_block(ta)?;
                let a2 = env.measure_block(ta)?;
                let b2 = env.measure_block(tb)?;
                (a1, a2, b1, b2)
            };
            samples_by_treatment.get_mut(&ta).unwrap().extend([a1, a2]);
            samples_by_treatment.get_mut(&tb).unwrap().extend([b1, b2]);
            let a_mean = 0.5 * (a1 + a2);
            let b_mean = 0.5 * (b1 + b2);
            if a_mean > 0.0 {
                block_ratios.push(b_mean / a_mean);
            }
        }
        let seed = 0x5B_ABBA_0000u64 ^ ((pair_idx as u64 + 1) * 0x9e37_79b9);
        let (med_ratio, ci_low, ci_high) =
            compute_bootstrap_ci(&block_ratios, seed, BOOTSTRAP_RESAMPLES);
        abba_json.push(json!({
            "pair": pair_name,
            "a": ta.id(),
            "b": tb.id(),
            "pattern": if superblocks > 1 { "ABBA/BAAB" } else { "ABBA" },
            "superblocks": superblocks,
            "median_ratio": med_ratio,
            "ci_low": ci_low,
            "ci_high": ci_high,
        }));
    }

    // Step 4: A/A noise-floor null blocks per treatment (R-BENCH.aa-noise-floor).
    let aa_blocks: usize = if full { 20 } else { 3 };
    let mut aa_results: BTreeMap<Treatment, AaResult> = BTreeMap::new();
    let mut noisy_treatments: Vec<&'static str> = Vec::new();
    for (idx, t) in Treatment::ALL.iter().copied().enumerate() {
        let mut null_ratios = Vec::with_capacity(aa_blocks);
        for _ in 0..aa_blocks {
            let x1 = env.measure_block(t)?;
            let x2 = env.measure_block(t)?;
            samples_by_treatment.get_mut(&t).unwrap().extend([x1, x2]);
            if x1 > 0.0 {
                null_ratios.push(x2 / x1);
            }
        }
        let seed = 0x5BAA_0000_u64 ^ ((idx as u64 + 1) * 0x85eb_ca6b);
        let aa = evaluate_aa_ratios(&null_ratios, seed);
        if aa.noisy {
            noisy_treatments.push(t.id());
        }
        aa_results.insert(t, aa);
    }

    // Step 5: Per-call latency distribution (p50 / p95 / p99 µs) & true rate throughput percentiles.
    let mut treatments_json = Vec::with_capacity(Treatment::ALL.len());
    for t in Treatment::ALL {
        let mut pass_samples = samples_by_treatment.remove(&t).unwrap_or_default();
        pass_samples.sort_by(|a, b| a.total_cmp(b));
        let med_pass_ns = percentile(&pass_samples, 0.50).max(1.0);
        let mean_pass_ns =
            (pass_samples.iter().sum::<f64>() / (pass_samples.len().max(1) as f64)).max(1.0);
        let ns_per_op = med_pass_ns / (corpus_items as f64);
        let avg_op_us = (mean_pass_ns / (corpus_items as f64)) / 1_000.0;
        // S4-19: compute true p50 & p95 throughput over sorted per-sample rates (not 1 / p95_time).
        let (ops_per_s, p95_ops_per_s, mb_per_s, p95_mb_per_s) =
            throughput_percentiles(&pass_samples, corpus_items, corpus_bytes);

        let (p50_us, p95_us, p99_us, latency_calls, latency_kind, latency_complete) = match t {
            Treatment::W | Treatment::F | Treatment::R => {
                let (p50, p95, p99, calls, complete) = env.measure_latency_inproc(t, full)?;
                (p50, p95, p99, calls, "per_call", complete)
            }
            Treatment::P | Treatment::N => {
                // S4-08: ref.{py,mjs} --bench outputs pass-level ns_per_iter (excluding startup);
                // tag explicitly as pass_mean_approx so pass means are never mislabeled as per-call tails.
                let mut per_op_us: Vec<f64> = pass_samples
                    .iter()
                    .map(|&ns| (ns / (corpus_items as f64)) / 1_000.0)
                    .collect();
                per_op_us.sort_by(|a, b| a.total_cmp(b));
                (
                    percentile(&per_op_us, 0.50),
                    percentile(&per_op_us, 0.95),
                    percentile(&per_op_us, 0.99),
                    pass_samples.len(),
                    "pass_mean_approx",
                    false,
                )
            }
        };

        let aa = &aa_results[&t];
        treatments_json.push(json!({
            "id": t.id(),
            "label": t.label(&py_label, &node_label),
            "reps_per_block": env.reps.get(&t).copied().unwrap_or(1),
            "ns_per_pass_median": med_pass_ns,
            "ns_per_op_median": ns_per_op,
            "avg_op_us": avg_op_us,
            "ops_per_s": ops_per_s,
            "mb_per_s": mb_per_s,
            "p95_ops_per_s": p95_ops_per_s,
            "p95_mb_per_s": p95_mb_per_s,
            "p50_us": p50_us,
            "p95_us": p95_us,
            "p99_us": p99_us,
            "latency_calls": latency_calls,
            "latency_kind": latency_kind,
            "latency_complete": latency_complete,
            "aa_median_ratio": aa.median_ratio,
            "aa_ci_low": aa.ci_low,
            "aa_ci_high": aa.ci_high,
            "aa_noisy": aa.noisy,
        }));
    }

    let aa_summary = format!(
        "{}/{} noisy (bounds [{:.2}, {:.2}])",
        noisy_treatments.len(),
        Treatment::ALL.len(),
        AA_CI_MIN,
        AA_CI_MAX
    );

    let result = json!({
        "schema": "specbank.bench.v1",
        "pilot": p.name(),
        "mode": if full { "full" } else { "quick" },
        "ts": now_utc(),
        "engine": crate::exec::ENGINE_ID,
        "corpus_items": corpus_items,
        "corpus_bytes": corpus_bytes,
        "sha_parity": true,
        "output_sha256": output_sha256,
        "superblocks": superblocks,
        "warmup": warmup_info,
        "treatments": treatments_json,
        "abba_pairs": abba_json,
        "aa_noise_floor": {
            "noisy": !noisy_treatments.is_empty(),
            "noisy_treatments": noisy_treatments,
            "bounds": [AA_CI_MIN, AA_CI_MAX],
            "summary": aa_summary,
        }
    });

    // Persist state/<p>/bench-last.json atomically if the pilot state directory exists.
    let pilot_state_dir = ctx.state.join(p.name());
    if pilot_state_dir.is_dir() {
        let bench_path = pilot_state_dir.join("bench-last.json");
        let pretty = serde_json::to_vec_pretty(&result)
            .map_err(|e| SbError::new(ErrCode::ErrIo, format!("serialize bench JSON: {e}")))?;
        atomic_write(&bench_path, &pretty)?;
    }

    Ok(result)
}
// END_BLOCK_RUNNER
