// START_MODULE_CONTRACT
// Module: M-DIFF
// Purpose: Read-only bounded A-left/B-right C99 source diff and cached public-golden fuel delta
//   for Mission Control UI v2 (SPEC-V2.md §4.1).
// Scope:
//   - Strictly read-only via Bank::load_readonly (never creates .lock or repairs head.json).
//   - Bank A is ALWAYS left, Bank B is ALWAYS right regardless of active bank or rollback.
//   - Reads state/<p>/sources/<src_sha256>.c (<= 65536 B/side, open-handle single-link no-reparse,
//     SHA-256 verified BEFORE LF normalization, rejects NUL and bare CR).
//   - Pure-Rust bounded Myers/LCS line diff (context=3, <= 2_000_000 comparisons, <= 2_000 lines, <= 256 KiB payload).
//   - Fail-closed secret, home-path & hidden-witness scrub on both sources and serialized diff output.
//   - Public-golden fuel delta cached by (pilot, a_wasm_sha, b_wasm_sha, spec_sha, golden_sha) (cap 64 entries).
// Depends: M-BANK, M-CUSTOM, M-DOCTOR, M-PILOT, M-FSX, M-ABI, M-EXEC, M-ERROR
// Links: R-UI-V2.diff-readonly-scrubbed, DF-UI
// Keywords: myers diff, unified hunks, bank A left, bank B right, fuel delta cache, secret scrub, witness firewall
// END_MODULE_CONTRACT
// START_MODULE_MAP
// MAX_SOURCE_BYTES         65_536 B per-bank C source cap
// MAX_COMPARISONS          2_000_000 Myers/LCS comparison budget
// MAX_DIFF_LINES           2_000 max unified diff output lines
// MAX_PAYLOAD_BYTES        262_144 (256 KiB) max serialized diff JSON payload
// FUEL_CACHE_CAP           64 max cached public-golden fuel delta entries
// DIFF_CONTEXT_LINES       3 unified diff context lines
// DiffLimit                bounded limit exceedance classifier (Comparisons | Lines | Payload)
// DiffLine / DiffHunk / UnifiedDiff   pure unified diff data structures
// compute_unified_diff     pure bounded Myers/LCS unified diff engine
// detect_eol               EOL classifier (LF | CRLF | MIXED | NONE) + bare-CR detection
// VerifiedSource           open-handle verified bank C source
// read_verified_source     bounded, reparse-free, single-link, SHA-verified C source reader
// load_pilot_hidden_inputs oracle-free hidden witness input loader for scrubbing
// scrub_bytes_fail_closed  fail-closed home-path, secret pattern, and witness needle scanner
// FuelDelta / CachedFuelOutcome / FuelDeltaCache  in-memory single-flight LRU cache for public-golden fuel deltas
// parse_golden_vectors_bytes                      single-read JSONL vector parser (zero TOCTOU vs SHA)
// compute_golden_fuel_delta                       cached public-golden-only F-mode fuel delta evaluator
// END_MODULE_MAP

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::abi;
use crate::bank::{Bank, BankInfo, BankPos, Ctx};
use crate::custom::{self, PilotKey};
use crate::doctor;
use crate::error::{ErrCode, SbError, SbResult};
use crate::exec::{CallOpts, Outcome, Slot, TrapKind};
use crate::fsx;
use crate::pilot::{self, Spec, Vector};

pub const MAX_SOURCE_BYTES: usize = 65_536;
pub const MAX_COMPARISONS: usize = 2_000_000;
pub const MAX_DIFF_LINES: usize = 2_000;
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const FUEL_CACHE_CAP: usize = 64;
pub const DIFF_CONTEXT_LINES: usize = 3;
pub const MAX_GOLDEN_FUEL_VECTORS: usize = 1_024;
pub const MAX_GOLDEN_FILE_BYTES: u64 = 8 * 1024 * 1024;

// START_BLOCK_MYERS_DIFF
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffLimit {
    Comparisons,
    Lines,
    Payload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditOp {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffLine {
    pub kind: &'static str,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffHunk {
    pub header: String,
    pub a_start: usize,
    pub a_count: usize,
    pub b_start: usize,
    pub b_count: usize,
    pub lines: Vec<DiffLine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnifiedDiff {
    pub identical: bool,
    pub src_lines_a: usize,
    pub src_lines_b: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub total_diff_lines: usize,
    pub comparisons: usize,
    pub hunks: Vec<DiffHunk>,
}

/// Detect line-ending convention and whether bare CR (CR not followed by LF) is present.
pub fn detect_eol(s: &str) -> (&'static str, bool, bool) {
    let bytes = s.as_bytes();
    let mut has_lf = false;
    let mut has_crlf = false;
    let mut has_bare_cr = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                has_crlf = true;
                i += 2;
                continue;
            }
            has_bare_cr = true;
        } else if bytes[i] == b'\n' {
            has_lf = true;
        }
        i += 1;
    }
    let final_lf = bytes.ends_with(b"\n");
    let eol = match (has_lf, has_crlf, has_bare_cr) {
        (false, false, false) => "NONE",
        (true, false, false) => "LF",
        (false, true, false) => "CRLF",
        _ => "MIXED",
    };
    (eol, final_lf, has_bare_cr)
}

/// Normalize CRLF -> LF (called ONLY after SHA-256 verification of exact on-disk bytes).
pub fn normalize_crlf_to_lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// Split an LF-normalized string into lines without dropping an empty last line before a trailing LF.
pub fn split_lf_lines(s: &str) -> Vec<&str> {
    if s.is_empty() {
        return Vec::new();
    }
    let trimmed = s.strip_suffix('\n').unwrap_or(s);
    trimmed.split('\n').collect()
}

fn trace_get(row: &[u32], d: usize, k: isize) -> usize {
    row[(k + d as isize) as usize] as usize
}

// START_CONTRACT: compute_unified_diff
// PURPOSE: Compute a bounded Myers shortest-edit-script unified diff (context lines configurable)
//   between line slices `a` (left / Bank A) and `b` (right / Bank B) without exceeding comparison
//   or emitted line caps.
// INPUTS: a (&[&str]), b (&[&str]), context (usize), max_comparisons (usize), max_diff_lines (usize).
// OUTPUTS: Result<UnifiedDiff, DiffLimit> (zero partial output on limit exceedance).
// SIDE_EFFECTS: Pure in-memory computation.
// END_CONTRACT
pub fn compute_unified_diff(
    a: &[&str],
    b: &[&str],
    context: usize,
    max_comparisons: usize,
    max_diff_lines: usize,
) -> Result<UnifiedDiff, DiffLimit> {
    let mut comparisons: usize = 0;

    // 1. Trim common prefix and suffix first to keep near-identical files O(N).
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() {
        comparisons += 1;
        if comparisons > max_comparisons {
            return Err(DiffLimit::Comparisons);
        }
        if a[prefix] == b[prefix] {
            prefix += 1;
        } else {
            break;
        }
    }

    let mut suffix = 0usize;
    let rem_a = a.len() - prefix;
    let rem_b = b.len() - prefix;
    while suffix < rem_a && suffix < rem_b {
        comparisons += 1;
        if comparisons > max_comparisons {
            return Err(DiffLimit::Comparisons);
        }
        if a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix] {
            suffix += 1;
        } else {
            break;
        }
    }

    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];
    let n = a_mid.len();
    let m = b_mid.len();

    if n == 0 && m == 0 {
        return Ok(UnifiedDiff {
            identical: true,
            src_lines_a: a.len(),
            src_lines_b: b.len(),
            lines_added: 0,
            lines_removed: 0,
            total_diff_lines: 0,
            comparisons,
            hunks: Vec::new(),
        });
    }

    // Build middle edit script via bounded Myers O((N+M)D) search.
    let mut mid_ops: Vec<EditOp> = Vec::new();
    if n == 0 {
        if m > max_diff_lines {
            return Err(DiffLimit::Lines);
        }
        for j in 0..m {
            mid_ops.push(EditOp::Insert(prefix + j));
        }
    } else if m == 0 {
        if n > max_diff_lines {
            return Err(DiffLimit::Lines);
        }
        for i in 0..n {
            mid_ops.push(EditOp::Delete(prefix + i));
        }
    } else {
        // Every edit step emits 1 added or removed line, so D > max_diff_lines can never fit.
        let max_d = (n + m).min(max_diff_lines);
        let offset = max_d as isize;
        let mut v: Vec<u32> = vec![0u32; 2 * max_d + 1];
        let mut trace: Vec<Vec<u32>> = Vec::new();
        let mut d_found: Option<usize> = None;

        'outer: for d in 0..=max_d {
            let d_i = d as isize;
            let mut k = -d_i;
            while k <= d_i {
                comparisons += 1;
                if comparisons > max_comparisons {
                    return Err(DiffLimit::Comparisons);
                }
                let ki = (offset + k) as usize;
                let mut x: usize = if d == 0 {
                    0
                } else if k == -d_i || (k != d_i && v[ki - 1] < v[ki + 1]) {
                    v[ki + 1] as usize
                } else {
                    (v[ki - 1] as usize) + 1
                };
                let mut y: usize = (x as isize - k) as usize;
                while x < n && y < m {
                    comparisons += 1;
                    if comparisons > max_comparisons {
                        return Err(DiffLimit::Comparisons);
                    }
                    if a_mid[x] == b_mid[y] {
                        x += 1;
                        y += 1;
                    } else {
                        break;
                    }
                }
                v[ki] = x as u32;
                if x >= n && y >= m {
                    let lo = (offset - d_i) as usize;
                    let hi = (offset + d_i) as usize;
                    trace.push(v[lo..=hi].to_vec());
                    d_found = Some(d);
                    break 'outer;
                }
                k += 2;
            }
            let lo = (offset - d_i) as usize;
            let hi = (offset + d_i) as usize;
            trace.push(v[lo..=hi].to_vec());
        }

        let Some(d_final) = d_found else {
            return Err(DiffLimit::Lines);
        };

        // Backtrack from (n, m) down to (0, 0) using saved trace rows.
        let mut x = n;
        let mut y = m;
        let mut rev_ops: Vec<EditOp> = Vec::with_capacity(n + m);
        for d in (1..=d_final).rev() {
            let d_i = d as isize;
            let k = x as isize - y as isize;
            let prev = &trace[d - 1];
            let prev_k = if k == -d_i
                || (k != d_i && trace_get(prev, d - 1, k - 1) < trace_get(prev, d - 1, k + 1))
            {
                k + 1
            } else {
                k - 1
            };
            let prev_x = trace_get(prev, d - 1, prev_k);
            let prev_y = (prev_x as isize - prev_k) as usize;
            let (mid_x, mid_y) = if prev_k == k + 1 {
                (prev_x, prev_y + 1)
            } else {
                (prev_x + 1, prev_y)
            };
            while x > mid_x && y > mid_y {
                x -= 1;
                y -= 1;
                rev_ops.push(EditOp::Equal(prefix + x, prefix + y));
            }
            if prev_k == k + 1 {
                rev_ops.push(EditOp::Insert(prefix + prev_y));
            } else {
                rev_ops.push(EditOp::Delete(prefix + prev_x));
            }
            x = prev_x;
            y = prev_y;
        }
        while x > 0 && y > 0 {
            x -= 1;
            y -= 1;
            rev_ops.push(EditOp::Equal(prefix + x, prefix + y));
        }
        rev_ops.reverse();
        mid_ops = rev_ops;
    }

    // Reassemble full op stream (prefix + mid + suffix).
    let mut ops: Vec<EditOp> = Vec::with_capacity(prefix + mid_ops.len() + suffix);
    for i in 0..prefix {
        ops.push(EditOp::Equal(i, i));
    }
    ops.extend(mid_ops);
    let suf_a_start = a.len() - suffix;
    let suf_b_start = b.len() - suffix;
    for s in 0..suffix {
        ops.push(EditOp::Equal(suf_a_start + s, suf_b_start + s));
    }

    // Precompute 0-based (a_before, b_before) line positions for exact unified hunk headers.
    let mut a_before = Vec::with_capacity(ops.len());
    let mut b_before = Vec::with_capacity(ops.len());
    let mut ca = 0usize;
    let mut cb = 0usize;
    let mut lines_added = 0usize;
    let mut lines_removed = 0usize;
    let mut change_indices: Vec<usize> = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        a_before.push(ca);
        b_before.push(cb);
        match *op {
            EditOp::Equal(_, _) => {
                ca += 1;
                cb += 1;
            }
            EditOp::Delete(_) => {
                ca += 1;
                lines_removed += 1;
                change_indices.push(idx);
            }
            EditOp::Insert(_) => {
                cb += 1;
                lines_added += 1;
                change_indices.push(idx);
            }
        }
    }

    if change_indices.is_empty() {
        return Ok(UnifiedDiff {
            identical: true,
            src_lines_a: a.len(),
            src_lines_b: b.len(),
            lines_added: 0,
            lines_removed: 0,
            total_diff_lines: 0,
            comparisons,
            hunks: Vec::new(),
        });
    }

    // Merge overlapping/adjacent context windows into unified hunks.
    let last_idx = ops.len() - 1;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for ci in change_indices {
        let start = ci.saturating_sub(context);
        let end = ci.saturating_add(context).min(last_idx);
        if let Some(prev) = ranges.last_mut()
            && start <= prev.1.saturating_add(1)
        {
            if end > prev.1 {
                prev.1 = end;
            }
            continue;
        }
        ranges.push((start, end));
    }

    let mut hunks: Vec<DiffHunk> = Vec::with_capacity(ranges.len());
    let mut total_diff_lines = 0usize;
    for (start, end) in ranges {
        let mut a_count = 0usize;
        let mut b_count = 0usize;
        let mut lines = Vec::with_capacity(end - start + 1);
        for op in &ops[start..=end] {
            match *op {
                EditOp::Equal(ai, bi) => {
                    a_count += 1;
                    b_count += 1;
                    lines.push(DiffLine {
                        kind: "same",
                        old_line: Some(ai + 1),
                        new_line: Some(bi + 1),
                        text: a[ai].to_string(),
                    });
                }
                EditOp::Delete(ai) => {
                    a_count += 1;
                    lines.push(DiffLine {
                        kind: "del",
                        old_line: Some(ai + 1),
                        new_line: None,
                        text: a[ai].to_string(),
                    });
                }
                EditOp::Insert(bi) => {
                    b_count += 1;
                    lines.push(DiffLine {
                        kind: "add",
                        old_line: None,
                        new_line: Some(bi + 1),
                        text: b[bi].to_string(),
                    });
                }
            }
        }
        // Count hunk header + diff lines against the strict MAX_DIFF_LINES cap.
        total_diff_lines = total_diff_lines.saturating_add(1 + lines.len());
        if total_diff_lines > max_diff_lines {
            return Err(DiffLimit::Lines);
        }

        let a_start = if a_count == 0 {
            a_before[start]
        } else {
            a_before[start] + 1
        };
        let b_start = if b_count == 0 {
            b_before[start]
        } else {
            b_before[start] + 1
        };
        let header = format!("@@ -{a_start},{a_count} +{b_start},{b_count} @@");
        hunks.push(DiffHunk {
            header,
            a_start,
            a_count,
            b_start,
            b_count,
            lines,
        });
    }

    Ok(UnifiedDiff {
        identical: false,
        src_lines_a: a.len(),
        src_lines_b: b.len(),
        lines_added,
        lines_removed,
        total_diff_lines,
        comparisons,
        hunks,
    })
}
// END_BLOCK_MYERS_DIFF

// START_BLOCK_SOURCE_AND_SCRUB
pub struct VerifiedSource {
    pub raw_bytes: Vec<u8>,
    pub normalized_lf: String,
    pub eol: &'static str,
    pub final_lf: bool,
}

// START_CONTRACT: read_verified_source
// PURPOSE: Strictly read-only, open-handle verified reader for `state/<p>/sources/<src_sha256>.c`.
//   Verifies SHA-256 on raw on-disk bytes BEFORE any CRLF->LF normalization.
// INPUTS: state_dir (&Path), key (&PilotKey), expected_sha256 (&str).
// OUTPUTS: SbResult<VerifiedSource>.
// SIDE_EFFECTS: Read-only filesystem access; never creates files or locks.
// END_CONTRACT
pub fn read_verified_source(
    state_dir: &Path,
    key: &PilotKey,
    expected_sha256: &str,
) -> SbResult<VerifiedSource> {
    if !fsx::is_valid_sha256_hex(expected_sha256) {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            "invalid bank source SHA-256 identifier",
        ));
    }
    let pdir = state_dir.join(key.name());
    let sdir = pdir.join("sources");
    let path = sdir.join(format!("{expected_sha256}.c"));
    fsx::check_no_reparse(&pdir)?;
    fsx::check_no_reparse(&sdir)?;
    fsx::check_no_reparse(&path)?;

    let file = File::open(&path).map_err(|_| {
        SbError::new(
            ErrCode::ErrBankHashMismatch,
            "verified bank source artifact is missing on disk",
        )
    })?;
    let declared_len = fsx::check_handle_regular_single_link(&file, MAX_SOURCE_BYTES as u64)?;
    let mut raw_bytes = Vec::with_capacity(declared_len as usize);
    file.take(MAX_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut raw_bytes)?;
    if raw_bytes.len() > MAX_SOURCE_BYTES {
        return Err(SbError::new(
            ErrCode::ErrSourceTooLarge,
            format!("bank source exceeds {MAX_SOURCE_BYTES} byte cap"),
        ));
    }

    // Verify exact SHA-256 BEFORE LF normalization.
    let actual_sha = abi::sha256_hex(&raw_bytes);
    if actual_sha != expected_sha256 {
        return Err(SbError::new(
            ErrCode::ErrBankHashMismatch,
            "bank source SHA-256 mismatch against verified head",
        ));
    }

    if raw_bytes.contains(&0) {
        return Err(SbError::new(
            ErrCode::ErrSourceEncoding,
            "bank source contains NUL byte",
        ));
    }
    let text = std::str::from_utf8(&raw_bytes)
        .map_err(|_| SbError::new(ErrCode::ErrSourceEncoding, "bank source is not valid UTF-8"))?;
    let (eol, final_lf, has_bare_cr) = detect_eol(text);
    if has_bare_cr {
        return Err(SbError::new(
            ErrCode::ErrSourceEncoding,
            "bank source contains bare CR line endings",
        ));
    }
    let normalized_lf = normalize_crlf_to_lf(text);
    Ok(VerifiedSource {
        raw_bytes,
        normalized_lf,
        eol,
        final_lf,
    })
}

/// Load raw hidden witness inputs for a pilot WITHOUT invoking any oracle (`R-CUSTOM.witness-firewall-no-exec`).
pub fn load_pilot_hidden_inputs(
    root: &Path,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
) -> SbResult<Vec<Vec<u8>>> {
    let pdir = custom::resolve_pilot_dir(root, key, pilots_dir)?;
    let hdir = pdir.join("hidden");
    let hpath = hdir.join("witness_hidden.jsonl");
    fsx::check_no_reparse(&hdir)?;
    fsx::check_no_reparse(&hpath)?;
    if !hpath.exists() {
        return Ok(Vec::new());
    }
    pilot::load_hidden_inputs_only(&hpath)
}

/// Fail-closed scanner checking home paths, secret patterns, and hidden witness needles.
/// Never echoes matched secret or witness values in error diagnostics.
pub fn scrub_bytes_fail_closed(label: &str, bytes: &[u8], hidden: &[Vec<u8>]) -> SbResult<()> {
    if doctor::rewrite_home(bytes).1 > 0 {
        return Err(SbError::new(
            ErrCode::ErrSecretLeak,
            format!("{label}: host home path forbidden"),
        ));
    }
    if let Some(pat) = doctor::find_secret(bytes) {
        return Err(SbError::new(
            ErrCode::ErrSecretLeak,
            format!("{label}: secret pattern {pat}"),
        ));
    }
    let needles = doctor::witness_needles(hidden);
    for (_idx, kind, needle) in &needles {
        if doctor::contains(bytes, needle) {
            return Err(SbError::new(
                ErrCode::ErrWitnessLeak,
                format!("{label}: hidden witness content forbidden ({kind})"),
            ));
        }
    }
    Ok(())
}
// END_BLOCK_SOURCE_AND_SCRUB

// START_BLOCK_FUEL_CACHE
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FuelDelta {
    pub corpus_sha256: String,
    pub vectors: usize,
    pub a_total_fuel: u64,
    pub b_total_fuel: u64,
    pub delta_fuel: i64,
    pub a_max_fuel: u64,
    pub b_max_fuel: u64,
    pub max_delta_fuel: i64,
    pub a_pass: usize,
    pub b_pass: usize,
    pub a_mismatches: usize,
    pub b_mismatches: usize,
    pub outputs_differ_count: usize,
}

type FuelCacheKey = (String, String, String, String, String);

/// Deterministic cached outcome for a `(pilot, a_sha, b_sha, spec_sha, golden_sha)` key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CachedFuelOutcome {
    Computed(FuelDelta),
    Reason(&'static str),
}

struct InflightSlot {
    done: Mutex<Option<Option<CachedFuelOutcome>>>,
    cvar: Condvar,
}

impl InflightSlot {
    fn new() -> Self {
        Self {
            done: Mutex::new(None),
            cvar: Condvar::new(),
        }
    }

    fn finish(&self, outcome: Option<CachedFuelOutcome>) {
        let mut g = self.done.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(outcome);
        self.cvar.notify_all();
    }

    fn wait(&self) -> Option<CachedFuelOutcome> {
        let mut g = self.done.lock().unwrap_or_else(|e| e.into_inner());
        while g.is_none() {
            g = self.cvar.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        g.clone().flatten()
    }
}

struct FuelCacheState {
    entries: VecDeque<(FuelCacheKey, CachedFuelOutcome)>,
    inflight: HashMap<FuelCacheKey, Arc<InflightSlot>>,
}

struct InflightGuard<'a> {
    cache: &'a FuelDeltaCache,
    key: FuelCacheKey,
    slot: Arc<InflightSlot>,
    completed: bool,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut st = self.cache.state.lock().unwrap_or_else(|e| e.into_inner());
                if st
                    .inflight
                    .get(&self.key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &self.slot))
                {
                    st.inflight.remove(&self.key);
                }
            }
            self.slot.finish(None);
        }
    }
}

fn insert_lru(
    entries: &mut VecDeque<(FuelCacheKey, CachedFuelOutcome)>,
    cap: usize,
    key: FuelCacheKey,
    outcome: CachedFuelOutcome,
) {
    if let Some(pos) = entries.iter().position(|(k, _)| k == &key) {
        entries.remove(pos);
    } else if entries.len() >= cap {
        entries.pop_front();
    }
    entries.push_back((key, outcome));
}

/// Bounded in-memory LRU + single-flight cache of public-golden fuel deltas keyed by
/// `(pilot, a_wasm_sha, b_wasm_sha, spec_sha, golden_sha)`.
pub struct FuelDeltaCache {
    cap: usize,
    state: Mutex<FuelCacheState>,
    wasm_calls: AtomicUsize,
    misses_computed: AtomicUsize,
}

impl FuelDeltaCache {
    pub fn new() -> Self {
        Self::with_capacity(FUEL_CACHE_CAP)
    }

    pub fn with_capacity(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            state: Mutex::new(FuelCacheState {
                entries: VecDeque::with_capacity(cap),
                inflight: HashMap::new(),
            }),
            wasm_calls: AtomicUsize::new(0),
            misses_computed: AtomicUsize::new(0),
        }
    }

    pub fn get_outcome(
        &self,
        pilot: &str,
        a_sha: &str,
        b_sha: &str,
        spec_sha: &str,
        golden_sha: &str,
    ) -> Option<CachedFuelOutcome> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let pos = st.entries.iter().position(|(k, _)| {
            k.0 == pilot && k.1 == a_sha && k.2 == b_sha && k.3 == spec_sha && k.4 == golden_sha
        })?;
        let item = st.entries.remove(pos)?;
        let val = item.1.clone();
        st.entries.push_back(item);
        Some(val)
    }

    pub fn get(
        &self,
        pilot: &str,
        a_sha: &str,
        b_sha: &str,
        spec_sha: &str,
        golden_sha: &str,
    ) -> Option<FuelDelta> {
        match self.get_outcome(pilot, a_sha, b_sha, spec_sha, golden_sha) {
            Some(CachedFuelOutcome::Computed(delta)) => Some(delta),
            _ => None,
        }
    }

    pub fn insert(
        &self,
        pilot: String,
        a_sha: String,
        b_sha: String,
        spec_sha: String,
        golden_sha: String,
        val: FuelDelta,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        insert_lru(
            &mut st.entries,
            self.cap,
            (pilot, a_sha, b_sha, spec_sha, golden_sha),
            CachedFuelOutcome::Computed(val),
        );
    }

    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total WASM `call_fresh` invocations performed by this cache (for single-flight verification).
    pub fn wasm_eval_calls(&self) -> usize {
        self.wasm_calls.load(Ordering::Relaxed)
    }

    /// Total single-flight cache-miss evaluations executed by this cache.
    pub fn misses_computed(&self) -> usize {
        self.misses_computed.load(Ordering::Relaxed)
    }
}

impl Default for FuelDeltaCache {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Deserialize)]
struct RawGoldenVectorLine {
    id: String,
    in_utf8: Option<String>,
    in_hex: Option<String>,
    ret: i32,
    out_hex: Option<String>,
}

/// Parses `golden.jsonl` vectors strictly from an already-read byte buffer (eliminating TOCTOU
/// between `corpus_sha256` hashing and vector evaluation) while preserving `pilot::load_vectors`
/// schema validation and error codes.
fn parse_golden_vectors_bytes_capped(
    raw: &[u8],
    label: &str,
    max_vectors: Option<usize>,
) -> SbResult<Option<Vec<Vector>>> {
    let content = std::str::from_utf8(raw).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("vector file {label} is not valid UTF-8: {e}"),
        )
    })?;
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(cap) = max_vectors
            && out.len() >= cap
        {
            return Ok(None);
        }
        let rec: RawGoldenVectorLine = serde_json::from_str(trimmed).map_err(|e| {
            SbError::new(
                ErrCode::ErrIo,
                format!("vector JSON parse error {label}:{} {e}", idx + 1),
            )
        })?;
        let input = match (rec.in_hex, rec.in_utf8) {
            (Some(h), None) => pilot::hex_decode(&h)?,
            (None, Some(u)) => u.into_bytes(),
            _ => {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!(
                        "vector {} must specify exactly one of in_hex or in_utf8",
                        rec.id
                    ),
                ));
            }
        };
        let expect = if rec.ret < 0 {
            Outcome::SlotErr(rec.ret)
        } else {
            let bytes = match rec.out_hex {
                Some(h) => pilot::hex_decode(&h)?,
                None if rec.ret == 0 => Vec::new(),
                None => {
                    return Err(SbError::new(
                        ErrCode::ErrIo,
                        format!("vector {} missing out_hex for ret={}", rec.id, rec.ret),
                    ));
                }
            };
            if bytes.len() != rec.ret as usize {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!(
                        "vector {} out_hex len {} != ret {}",
                        rec.id,
                        bytes.len(),
                        rec.ret
                    ),
                ));
            }
            Outcome::Ok(bytes)
        };
        out.push(Vector {
            id: rec.id,
            input,
            expect,
        });
    }
    Ok(Some(out))
}

pub fn parse_golden_vectors_bytes(raw: &[u8], label: &str) -> SbResult<Vec<Vector>> {
    Ok(parse_golden_vectors_bytes_capped(raw, label, None)?
        .expect("uncapped parse always returns Some"))
}

fn outcome_is_transient_trap(out: &Outcome) -> bool {
    matches!(out, Outcome::Trap(TrapKind::Interrupted | TrapKind::Other))
}

fn unpack_cached_outcome(
    outcome: CachedFuelOutcome,
    cached: bool,
) -> (Option<FuelDelta>, Option<&'static str>, bool) {
    match outcome {
        CachedFuelOutcome::Computed(delta) => (Some(delta), None, cached),
        CachedFuelOutcome::Reason(reason) => (None, Some(reason), cached),
    }
}

/// Evaluate ONLY public `golden.jsonl` (NEVER `promoted.jsonl` or `hidden/`) on Bank A (left) and
/// Bank B (right), using single-flight deduplication and a single bounded read so concurrent or
/// repeated diff requests never duplicate WASM execution or mismatch `corpus_sha256`.
#[allow(clippy::too_many_arguments)]
pub fn compute_golden_fuel_delta(
    cache: &FuelDeltaCache,
    pilot_dir: &Path,
    key: &PilotKey,
    spec: &Spec,
    spec_sha: &str,
    a_wasm_sha: &str,
    b_wasm_sha: &str,
    slot_a: &Slot,
    slot_b: &Slot,
) -> SbResult<(Option<FuelDelta>, Option<&'static str>, bool)> {
    let golden_path = pilot_dir.join("golden.jsonl");
    let golden_bytes = fsx::read_file_bounded(&golden_path, MAX_GOLDEN_FILE_BYTES)?;
    let golden_sha = abi::sha256_hex(&golden_bytes);

    let cache_key: FuelCacheKey = (
        key.name().to_string(),
        a_wasm_sha.to_string(),
        b_wasm_sha.to_string(),
        spec_sha.to_string(),
        golden_sha.clone(),
    );

    // Single-flight acquire: hit cache, wait on active peer, or claim leader slot (never holding
    // the cache mutex while WASM executes).
    let mut guard = loop {
        let wait_slot = {
            let mut st = cache.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = st.entries.iter().position(|(k, _)| k == &cache_key) {
                let item = st.entries.remove(pos).expect("position valid");
                let out = item.1.clone();
                st.entries.push_back(item);
                return Ok(unpack_cached_outcome(out, true));
            }
            if let Some(existing) = st.inflight.get(&cache_key) {
                Some(Arc::clone(existing))
            } else {
                let slot = Arc::new(InflightSlot::new());
                st.inflight.insert(cache_key.clone(), Arc::clone(&slot));
                break InflightGuard {
                    cache,
                    key: cache_key.clone(),
                    slot,
                    completed: false,
                };
            }
        };
        if let Some(slot) = wait_slot
            && let Some(outcome) = slot.wait()
        {
            return Ok(unpack_cached_outcome(outcome, true));
        }
        // Leader hit a transient error or panicked without caching; retry acquire.
    };

    cache.misses_computed.fetch_add(1, Ordering::Relaxed);

    // Parse strictly from the already-hashed `golden_bytes` (zero second open/read TOCTOU),
    // stopping immediately on record `MAX_GOLDEN_FUEL_VECTORS + 1` to avoid unbounded allocation.
    let maybe_vectors = parse_golden_vectors_bytes_capped(
        &golden_bytes,
        "golden.jsonl",
        Some(MAX_GOLDEN_FUEL_VECTORS),
    )?;

    let computed: Option<CachedFuelOutcome> = match maybe_vectors {
        None => Some(CachedFuelOutcome::Reason("INCOMPLETE")),
        Some(ref vectors) if vectors.is_empty() => Some(CachedFuelOutcome::Reason("MISSING")),
        Some(vectors) => {
            let mut a_total: u64 = 0;
            let mut b_total: u64 = 0;
            let mut a_max: u64 = 0;
            let mut b_max: u64 = 0;
            let mut a_pass: usize = 0;
            let mut b_pass: usize = 0;
            let mut a_mismatches: usize = 0;
            let mut b_mismatches: usize = 0;
            let mut outputs_differ_count: usize = 0;
            let mut early: Option<Option<CachedFuelOutcome>> = None;

            for v in &vectors {
                let fuel = spec.fuel_budget(v.input.len());
                let opts = CallOpts { fuel, canary: true };
                cache.wasm_calls.fetch_add(2, Ordering::Relaxed);
                let (out_a, st_a) = slot_a.call_fresh(&v.input, opts);
                let (out_b, st_b) = slot_b.call_fresh(&v.input, opts);

                // Distinguish transient host interruptions (do NOT cache) from deterministic
                // traps / ABI violations / overflows (cache as INCOMPLETE so repeats do 0 WASM).
                if outcome_is_transient_trap(&out_a) || outcome_is_transient_trap(&out_b) {
                    early = Some(None);
                    break;
                }
                let a_completed = matches!(out_a, Outcome::Ok(_) | Outcome::SlotErr(_));
                let b_completed = matches!(out_b, Outcome::Ok(_) | Outcome::SlotErr(_));
                if !a_completed || !b_completed {
                    early = Some(Some(CachedFuelOutcome::Reason("INCOMPLETE")));
                    break;
                }

                let Some(na) = a_total.checked_add(st_a.fuel_used) else {
                    early = Some(Some(CachedFuelOutcome::Reason("INCOMPLETE")));
                    break;
                };
                let Some(nb) = b_total.checked_add(st_b.fuel_used) else {
                    early = Some(Some(CachedFuelOutcome::Reason("INCOMPLETE")));
                    break;
                };
                a_total = na;
                b_total = nb;
                a_max = a_max.max(st_a.fuel_used);
                b_max = b_max.max(st_b.fuel_used);

                if out_a == v.expect {
                    a_pass += 1;
                } else {
                    a_mismatches += 1;
                }
                if out_b == v.expect {
                    b_pass += 1;
                } else {
                    b_mismatches += 1;
                }
                if out_a != out_b {
                    outputs_differ_count += 1;
                }
            }

            if let Some(early_out) = early {
                early_out
            } else {
                let delta_i128 = (b_total as i128) - (a_total as i128);
                let max_delta_i128 = (b_max as i128) - (a_max as i128);
                match (i64::try_from(delta_i128), i64::try_from(max_delta_i128)) {
                    (Ok(delta_fuel), Ok(max_delta_fuel)) => {
                        Some(CachedFuelOutcome::Computed(FuelDelta {
                            corpus_sha256: golden_sha,
                            vectors: vectors.len(),
                            a_total_fuel: a_total,
                            b_total_fuel: b_total,
                            delta_fuel,
                            a_max_fuel: a_max,
                            b_max_fuel: b_max,
                            max_delta_fuel,
                            a_pass,
                            b_pass,
                            a_mismatches,
                            b_mismatches,
                            outputs_differ_count,
                        }))
                    }
                    _ => Some(CachedFuelOutcome::Reason("INCOMPLETE")),
                }
            }
        }
    };

    match computed {
        Some(outcome) => {
            {
                let mut st = cache.state.lock().unwrap_or_else(|e| e.into_inner());
                insert_lru(
                    &mut st.entries,
                    cache.cap,
                    cache_key.clone(),
                    outcome.clone(),
                );
                if st
                    .inflight
                    .get(&cache_key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &guard.slot))
                {
                    st.inflight.remove(&cache_key);
                }
            }
            guard.slot.finish(Some(outcome.clone()));
            guard.completed = true;
            Ok(unpack_cached_outcome(outcome, false))
        }
        None => {
            // Transient interruption (e.g. host epoch timeout): do NOT cache; Drop wakes waiters.
            Ok((None, Some("INCOMPLETE"), false))
        }
    }
}
// END_BLOCK_FUEL_CACHE

// START_BLOCK_COMPUTE_DIFF
fn bank_side_meta(info: &BankInfo, is_active: bool, src: &VerifiedSource) -> Value {
    json!({
        "wasm_sha256": info.wasm_sha256,
        "crc32": info.crc32,
        "src_sha256": info.src_sha256,
        "wasm_bytes": info.wasm_bytes,
        "source_bytes": src.raw_bytes.len(),
        "gen_installed": info.gen_installed,
        "origin": info.origin,
        "verified": info.verified,
        "active": is_active,
        "eol": src.eol,
        "final_lf": src.final_lf,
    })
}

fn diff_limit_envelope(key: &PilotKey, head_gen: u64, active: BankPos) -> Value {
    json!({
        "ok": true,
        "pilot": key.name(),
        "gen": head_gen,
        "active": active.as_str(),
        "available": false,
        "single_bank": false,
        "reason": "DIFF_LIMIT",
    })
}

// START_CONTRACT: compute_diff
// PURPOSE: Compute strictly read-only, scrubbed, bounded Bank A (left) vs Bank B (right) C99
//   source diff and cached public-golden fuel delta for Mission Control `GET /api/diff`.
// INPUTS: ctx (&Ctx), key (&PilotKey), pilots_dir (Option<&Path>), cache (&FuelDeltaCache).
// OUTPUTS: SbResult<Value> (fail-closed on integrity, reparse, secret, or hidden-witness leak).
// SIDE_EFFECTS: Strictly read-only disk access (zero .lock creation, zero head.json repair);
//   updates in-memory FuelDeltaCache on public-golden cache miss.
// END_CONTRACT
pub fn compute_diff(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    cache: &FuelDeltaCache,
) -> SbResult<Value> {
    let ro = match Bank::load_readonly(ctx, key, pilots_dir) {
        Ok(b) => b,
        Err(e) if e.code == ErrCode::ErrStateMissing => {
            return Ok(json!({
                "ok": true,
                "pilot": key.name(),
                "gen": 0,
                "active": Value::Null,
                "available": false,
                "single_bank": false,
                "reason": "UNINITIALIZED",
            }));
        }
        Err(e) => return Err(e),
    };

    let head = &ro.head;
    let (Some(info_a), Some(info_b)) = (head.banks.a.as_ref(), head.banks.b.as_ref()) else {
        return Ok(json!({
            "ok": true,
            "pilot": key.name(),
            "gen": head.r#gen,
            "active": head.active.as_str(),
            "available": false,
            "single_bank": true,
            "reason": "NO_STANDBY",
        }));
    };

    // Bank A is ALWAYS left, Bank B is ALWAYS right regardless of which bank is currently active.
    let (slot_a, slot_b) = match head.active {
        BankPos::A => {
            let Some(ref sb) = ro.standby_slot else {
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    "standby slot B missing while head lists both banks",
                ));
            };
            (&ro.active_slot, sb)
        }
        BankPos::B => {
            let Some(ref sb) = ro.standby_slot else {
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    "standby slot A missing while head lists both banks",
                ));
            };
            (sb, &ro.active_slot)
        }
    };

    // Read and SHA-256 verify BOTH bank C99 sources BEFORE normalizing CRLF -> LF.
    let src_a = read_verified_source(&ctx.state, key, &info_a.src_sha256)?;
    let src_b = read_verified_source(&ctx.state, key, &info_b.src_sha256)?;

    // Fail-closed secret, home-path & hidden-witness scrub (oracle-free hidden input loader).
    let hidden = load_pilot_hidden_inputs(&ctx.root, key, pilots_dir)?;
    scrub_bytes_fail_closed("bank_a_source", &src_a.raw_bytes, &hidden)?;
    scrub_bytes_fail_closed("bank_b_source", &src_b.raw_bytes, &hidden)?;

    let lines_a = split_lf_lines(&src_a.normalized_lf);
    let lines_b = split_lf_lines(&src_b.normalized_lf);

    let unified = match compute_unified_diff(
        &lines_a,
        &lines_b,
        DIFF_CONTEXT_LINES,
        MAX_COMPARISONS,
        MAX_DIFF_LINES,
    ) {
        Ok(u) => u,
        Err(DiffLimit::Comparisons | DiffLimit::Lines | DiffLimit::Payload) => {
            return Ok(diff_limit_envelope(key, head.r#gen, head.active));
        }
    };

    // Detect EOL / trailing-LF-only differences so differing raw bytes are never mislabeled identical.
    let raw_identical = src_a.raw_bytes == src_b.raw_bytes;
    let eol_only = !raw_identical && unified.identical;
    let truly_identical = raw_identical && unified.identical;

    // Deterministic public-golden-only fuel delta (cached by pilot + WASM SHAs + spec_sha + golden_sha).
    let pdir = custom::resolve_pilot_dir(&ctx.root, key, pilots_dir)?;
    let (fuel_delta, fuel_delta_reason, fuel_delta_cached) = compute_golden_fuel_delta(
        cache,
        &pdir,
        key,
        &ro.spec,
        &head.spec_sha,
        &info_a.wasm_sha256,
        &info_b.wasm_sha256,
        slot_a,
        slot_b,
    )?;

    let wasm_bytes_delta = (info_b.wasm_bytes as i64) - (info_a.wasm_bytes as i64);
    let source_bytes_delta = (src_b.raw_bytes.len() as i64) - (src_a.raw_bytes.len() as i64);

    let payload = json!({
        "ok": true,
        "pilot": key.name(),
        "gen": head.r#gen,
        "ledger_seq": head.ledger_seq,
        "active": head.active.as_str(),
        "available": true,
        "single_bank": false,
        "from": "A",
        "to": "B",
        "identical": truly_identical,
        "eol_only": eol_only,
        "same_source": info_a.src_sha256 == info_b.src_sha256,
        "same_wasm": info_a.wasm_sha256 == info_b.wasm_sha256,
        "bank_a": bank_side_meta(info_a, head.active == BankPos::A, &src_a),
        "bank_b": bank_side_meta(info_b, head.active == BankPos::B, &src_b),
        "wasm_bytes_a": info_a.wasm_bytes,
        "wasm_bytes_b": info_b.wasm_bytes,
        "wasm_bytes_delta": wasm_bytes_delta,
        "source_bytes_a": src_a.raw_bytes.len(),
        "source_bytes_b": src_b.raw_bytes.len(),
        "source_bytes_delta": source_bytes_delta,
        "src_lines_a": unified.src_lines_a,
        "src_lines_b": unified.src_lines_b,
        "lines_added": unified.lines_added,
        "lines_removed": unified.lines_removed,
        "total_diff_lines": unified.total_diff_lines,
        "comparisons": unified.comparisons,
        "fuel_delta": fuel_delta,
        "fuel_delta_reason": fuel_delta_reason,
        "fuel_delta_cached": fuel_delta_cached,
        "hunks": unified.hunks,
    });

    // Enforce serialized payload cap (<= 256 KiB AFTER JSON escaping) and final fail-closed scrub.
    let serialized = serde_json::to_vec(&payload)
        .map_err(|e| SbError::new(ErrCode::ErrIo, format!("serialize diff payload: {e}")))?;
    if serialized.len() > MAX_PAYLOAD_BYTES {
        return Ok(diff_limit_envelope(key, head.r#gen, head.active));
    }
    scrub_bytes_fail_closed("diff_payload", &serialized, &hidden)?;

    Ok(payload)
}
// END_BLOCK_COMPUTE_DIFF
