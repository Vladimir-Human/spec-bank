// START_MODULE_CONTRACT
// Module: M-INBOX
// Purpose: Shared hardened Dot Inbox for SpecBank v2 (SPEC-V2.md §3.2), used by both CLI
//   (`ingest-dot`, `doctor-status`) and Mission Control UI (`--dot-inbox`, `/api/dot-inbox`,
//   `POST /api/heal {source:"dot_inbox"}`).
// Scope:
//   - Open-handle bounded reader (`read_inbox_file_bounded`): valid_name, .md, flat child,
//     reparse rejection on dir & file, pre-open symlink_metadata, canonicalize_no_reparse parent
//     containment, Win32 GetFileInformationByHandle single-link (nNumberOfLinks == 1) & size
//     <= 1 MiB check on the open handle, .take(cap + 1) EOF check, embedded NUL & UTF-8 check.
//   - Read-only metadata scanner (`scan_inbox`): Bank::load_readonly, flat top-level cap (256 dir
//     entries / 64 .md items), entry_id TOCTOU token, binding match & op_id already_ingested check,
//     never exposes raw Markdown or host paths.
//   - Single-lock idempotent ingestion (`ingest_entry`, `ingest_once`, `watch_loop`, `watch_loop_with_sink`):
//     lock_key_existing (never creates dirs/.lock for uninitialized pilots), pre-heal log headroom
//     reservation, content-addressed op_id dedup in `ingested_replies.jsonl`, two-phase `--with-witness`
//     completion & resume (never re-running heal), immutable `dot-archive/` receipt, `--archive-mode keep`
//     (default, inbox stays read-only) or safe non-overwriting `move` to `<inbox>/processed/<sha12>-<name>`,
//     auto-restage on G1-G4 reject, and per-file 400 ms torn-write debounce + `<!-- END_OF_REPORT -->`
//     stability with transient ErrLocked retry, rotating pagination over 256 entries, and bounded history.
//   - Strictly read-only `doctor_status` via `Bank::load_readonly`.
// Depends: M-ERROR, M-ABI, M-FSX, M-BANK, M-CUSTOM, M-ORACLE, M-DOCTOR, M-WITNESS, M-SCHEMA
// Links: R-INBOX.open-handle-contained, R-INBOX.idempotent-ingest, R-INBOX.readonly-status
// Keywords: dot inbox, open handle, nNumberOfLinks, TOCTOU, entry_id, op_id, debounce, watch
// END_MODULE_CONTRACT
// START_MODULE_MAP
// MAX_INBOX_FILE_BYTES, MAX_SCAN_DIR_ENTRIES, MAX_SCAN_MD_ITEMS, WATCH_DEBOUNCE_MS, WATCH_GRACE_MS
// MAX_WATCH_REPORT_HISTORY, MAX_INGESTED_LOG_BYTES
// ArchiveMode, IngestOpts, WatchOpts          configuration types
// InboxEntryMeta, IngestedRecord, IngestOutcome, WatchErrorItem, WatchReport   wire/report structs
// PilotDoctorStatus, DoctorStatusReport       read-only doctor-status structs
// read_inbox_file_bounded                     open-handle single-link bounded file reader
// compute_entry_id, compute_op_id             SPEC-V2.md §3.2 exact TOCTOU and idempotency digests
// match_inbox_filename                        <slug>.md / <slug>__<tag>.md resolver
// scan_inbox                                  read-only flat metadata scan (cap 256 / 64)
// ingest_entry, ingest_once                   single-lock idempotent ingest + two-phase witness resume
// watch_loop, watch_loop_with_sink            debounced rotating-page watcher with bounded history
// doctor_status                               strictly read-only pilot + inbox status report
// END_MODULE_MAP

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
#[cfg(not(unix))]
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::abi;
use crate::bank::{self, Bank, BankCore, Ctx, ReadonlyBank};
use crate::custom::{self, OraclePolicy, PilotKey};
use crate::doctor::{self, Candidate, Parsed, ReplyBody, SENTINEL};
use crate::error::{ErrCode, SbError, SbResult};
use crate::fsx::{self, PilotLockRef};
use crate::schema::{ActiveIncident, MAX_ATTEMPTS, Receipt, Verdict};
use crate::witness::{self, WitnessReport};

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

pub const MAX_INBOX_FILE_BYTES: u64 = 1_048_576;
pub const MAX_SCAN_DIR_ENTRIES: usize = 256;
pub const MAX_SCAN_MD_ITEMS: usize = 64;
pub const WATCH_DEBOUNCE_MS: u64 = 400;
pub const WATCH_GRACE_MS: u64 = 5_000;
pub const MAX_WATCH_REPORT_HISTORY: usize = 256;
pub const MAX_INGESTED_LOG_BYTES: u64 = 16 * 1024 * 1024;

const MAX_INGESTED_DETAIL_BYTES: usize = 512;
// Reserved byte headroom checked under lock BEFORE heal/save_unsat (V2-S2-11), covering up to two
// bounded IngestedRecord lines (interim witness_pending + final completed record).
const RESERVED_INGESTED_RECORD_HEADROOM: u64 = 8 * 1024;

fn is_false(b: &bool) -> bool {
    !*b
}

// START_BLOCK_TYPES
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArchiveMode {
    #[default]
    Keep,
    Move,
}

impl ArchiveMode {
    pub fn parse(s: &str) -> SbResult<Self> {
        match s {
            "keep" => Ok(ArchiveMode::Keep),
            "move" => Ok(ArchiveMode::Move),
            other => Err(SbError::new(
                ErrCode::ErrUsage,
                format!("unknown --archive-mode '{other}' (expected 'keep' or 'move')"),
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct IngestOpts {
    pub pilots_dir: Option<PathBuf>,
    pub allow_external_oracle: bool,
    pub with_witness: bool,
    pub witness_rounds: u32,
    pub archive_mode: ArchiveMode,
    pub seed: u64,
}

impl Default for IngestOpts {
    fn default() -> Self {
        Self {
            pilots_dir: None,
            allow_external_oracle: false,
            with_witness: false,
            witness_rounds: 200,
            archive_mode: ArchiveMode::Keep,
            seed: fsx::random_u64(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WatchOpts {
    pub ingest: IngestOpts,
    pub interval_ms: u64,
    pub max_ticks: Option<u64>,
    pub debounce_ms: u64,
    pub grace_ms: u64,
}

impl Default for WatchOpts {
    fn default() -> Self {
        Self {
            ingest: IngestOpts::default(),
            interval_ms: 1_000,
            max_ticks: None,
            debounce_ms: WATCH_DEBOUNCE_MS,
            grace_ms: WATCH_GRACE_MS,
        }
    }
}

/// Strictly metadata-only entry returned by `scan_inbox` and `GET /api/dot-inbox`:
/// NEVER carries raw Markdown content or host filesystem paths (SPEC-V2.md §3.2).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InboxEntryMeta {
    pub name: String,
    pub pilot: String,
    pub entry_id: String,
    pub bytes: u64,
    pub sha256_short: String,
    pub kind: String,
    pub binding_matches_head: bool,
    pub attempt: u32,
    pub base_gen: u64,
    pub already_ingested: bool,
}

/// Persistent idempotency record stored in `state/<p>/ingested_replies.jsonl` (zero raw Markdown,
/// zero absolute host paths; `detail` capped <= 512 B so pre-heal headroom reservation is exact).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IngestedRecord {
    pub ts: String,
    pub op_id: String,
    pub entry_id: String,
    pub pilot: String,
    pub filename: String,
    pub raw_sha256: String,
    pub body_kind: String,
    pub verdict: String,
    pub error_code: Option<ErrCode>,
    pub attempt_consumed: bool,
    pub base_gen: u64,
    pub current_gen: u64,
    pub receipt_rel: Option<String>,
    pub restaged_rel: Option<String>,
    pub archived_receipt_rel: Option<String>,
    pub detail: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub witness_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_wasm_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<WitnessReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heal_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_status: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub archive_pending: bool,
}

/// Result returned by `ingest_entry` / `ingest_once` (safe for `--json` and HTTP responses; zero
/// raw host paths).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IngestOutcome {
    pub pilot: String,
    pub filename: String,
    pub entry_id: String,
    pub op_id: String,
    pub verdict: String,
    pub deduplicated: bool,
    pub error_code: Option<ErrCode>,
    pub attempt_consumed: bool,
    pub base_gen: u64,
    pub current_gen: u64,
    pub receipt: Option<Receipt>,
    pub receipt_rel: Option<String>,
    pub restaged_rel: Option<String>,
    pub witness: Option<WitnessReport>,
    pub archived_receipt_rel: Option<String>,
    pub moved_to_name: Option<String>,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heal_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_status: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub archive_pending: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WatchErrorItem {
    pub filename: String,
    pub pilot: String,
    pub error_code: ErrCode,
    pub detail: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WatchReport {
    pub ticks: u64,
    pub outcomes: Vec<IngestOutcome>,
    pub errors: Vec<WatchErrorItem>,
    #[serde(default)]
    pub total_outcomes: u64,
    #[serde(default)]
    pub total_errors: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PilotDoctorStatus {
    pub pilot: String,
    pub initialized: bool,
    pub recovery_required: bool,
    pub r#gen: u64,
    pub active: Option<String>,
    pub status: String,
    pub verified_ready: bool,
    pub attempts_used: u32,
    pub attempts_remaining: u32,
    pub spec_sha: Option<String>,
    pub active_wasm_sha: Option<String>,
    pub ledger_seq: u64,
    pub promoted_count: u64,
    pub active_incident_id: Option<String>,
    pub active_incident_dir_rel: Option<String>,
    pub ingested_count: usize,
    pub pending_inbox_files: usize,
    #[serde(default)]
    pub actionable_inbox_files: usize,
    #[serde(default)]
    pub stale_inbox_files: usize,
    #[serde(default)]
    pub malformed_inbox_files: usize,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScanInboxResult {
    pub entries: Vec<InboxEntryMeta>,
    pub truncated: bool,
    pub skipped_count: usize,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DoctorStatusReport {
    pub pilots: Vec<PilotDoctorStatus>,
    pub inbox_configured: bool,
    pub inbox_files: Vec<InboxEntryMeta>,
    #[serde(default)]
    pub inbox_truncated: bool,
    #[serde(default)]
    pub inbox_skipped_count: usize,
}
// END_BLOCK_TYPES

// START_BLOCK_BOUNDED_READER
fn validate_inbox_filename(filename: &str) -> SbResult<()> {
    if !fsx::valid_name(filename) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid inbox filename: {filename}"),
        ));
    }
    if filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
        || filename.contains(':')
        || !filename.ends_with(".md")
    {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("inbox file must be a flat .md filename: {filename}"),
        ));
    }
    Ok(())
}

// START_CONTRACT: read_inbox_file_bounded
// Purpose: Hardened open-handle bounded reader for a flat `.md` file inside a canonicalized Dot
//   inbox directory (`R-INBOX.open-handle-contained`, SPEC-V2.md §3.2 & Binding Tightening #4).
// Inputs: inbox_canon (inbox directory path), filename (flat `.md` name), max_bytes (capped at 1 MiB).
// Outputs: Exact UTF-8 string bytes read from verified open handle (<= cap, zero NUL bytes).
// Side effects: Read-only filesystem metadata + open-handle Win32 single-link verification.
// END_CONTRACT
pub fn read_inbox_file_bounded(
    inbox_canon: &Path,
    filename: &str,
    max_bytes: u64,
) -> SbResult<String> {
    validate_inbox_filename(filename)?;
    let cap = max_bytes.min(MAX_INBOX_FILE_BYTES);

    fsx::validate_path_allow_verbatim_disk(inbox_canon)?;
    fsx::check_no_reparse(inbox_canon)?;
    let dir_meta = fs::symlink_metadata(inbox_canon)?;
    #[cfg(windows)]
    if (dir_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(SbError::new(
            ErrCode::ErrReparsePoint,
            "inbox directory is a reparse point",
        ));
    }
    if dir_meta.file_type().is_symlink() {
        return Err(SbError::new(
            ErrCode::ErrReparsePoint,
            "inbox directory is a symlink",
        ));
    }
    if !dir_meta.is_dir() {
        return Err(SbError::new(
            ErrCode::ErrIo,
            "inbox path is not a directory",
        ));
    }

    let canon_dir = fsx::canonicalize_no_reparse(inbox_canon)?;
    let candidate_path = canon_dir.join(filename);
    fsx::check_no_reparse(&candidate_path)?;

    let pre_meta = fs::symlink_metadata(&candidate_path).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("inbox file '{}' unavailable: {}", filename, e),
        )
    })?;
    #[cfg(windows)]
    if (pre_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(SbError::new(
            ErrCode::ErrReparsePoint,
            format!("inbox file '{}' is a reparse point", filename),
        ));
    }
    if pre_meta.file_type().is_symlink() {
        return Err(SbError::new(
            ErrCode::ErrReparsePoint,
            format!("inbox file '{}' is a symlink", filename),
        ));
    }
    if !pre_meta.is_file() {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("inbox entry '{}' is not a regular file", filename),
        ));
    }
    if pre_meta.len() > cap {
        return Err(SbError::new(
            ErrCode::ErrSourceTooLarge,
            format!(
                "inbox file '{}' size {} exceeds {} byte limit",
                filename,
                pre_meta.len(),
                cap
            ),
        ));
    }

    let canon_file = fsx::canonicalize_no_reparse(&candidate_path)?;
    if canon_file.parent() != Some(canon_dir.as_path()) {
        return Err(SbError::new(
            ErrCode::ErrReparsePoint,
            format!("inbox file '{}' escaped inbox directory", filename),
        ));
    }
    if canon_file.file_name() != Some(OsStr::new(filename)) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("inbox file '{}' canonical name mismatch", filename),
        ));
    }

    #[cfg(unix)]
    let file = fsx::open_readonly_nofollow_nonblock(&canon_file).map_err(|e| {
        #[cfg(target_os = "linux")]
        let is_eloop = e.raw_os_error() == Some(40);
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        let is_eloop = e.raw_os_error() == Some(62);
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        )))]
        let is_eloop = false;
        if is_eloop {
            SbError::new(
                ErrCode::ErrReparsePoint,
                format!("inbox file '{}' swapped to symlink on open", filename),
            )
        } else {
            SbError::from(e)
        }
    })?;
    #[cfg(not(unix))]
    let file = File::open(&canon_file)?;
    // Open-handle Win32 GetFileInformationByHandle check: regular disk file, non-reparse,
    // non-directory, nNumberOfLinks == 1 (blocks hard-link escape), and 64-bit size <= cap.
    let handle_size = fsx::check_handle_regular_single_link(&file, cap)?;

    let mut buf = Vec::with_capacity((handle_size as usize).min(cap as usize).min(65_536));
    file.take(cap.saturating_add(1)).read_to_end(&mut buf)?;
    if (buf.len() as u64) > cap {
        return Err(SbError::new(
            ErrCode::ErrSourceTooLarge,
            format!(
                "inbox file '{}' grew past {} byte limit during read",
                filename, cap
            ),
        ));
    }
    if buf.contains(&0u8) {
        return Err(SbError::new(
            ErrCode::ErrSourceEncoding,
            format!("inbox file '{}' contains embedded NUL byte", filename),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        SbError::new(
            ErrCode::ErrSourceEncoding,
            format!("inbox file '{}' is not valid UTF-8", filename),
        )
    })
}

/// Content + location TOCTOU token matching SPEC-V2.md §3.2 literally (V2-S2-09):
/// `sha256("sb/inbox/v2\0" || inbox_canon_sha || filename || raw_sha256)`.
pub fn compute_entry_id(inbox_canon: &Path, filename: &str, raw_bytes: &[u8]) -> String {
    let raw_dir = inbox_canon.to_string_lossy();
    #[cfg(windows)]
    let norm_dir = raw_dir.strip_prefix(r"\\?\").unwrap_or(&raw_dir);
    #[cfg(not(windows))]
    let norm_dir = raw_dir.as_ref();
    let inbox_canon_sha = abi::sha256_hex(norm_dir.as_bytes());
    let raw_sha = abi::sha256_hex(raw_bytes);
    let mut h = Sha256::new();
    h.update(b"sb/inbox/v2\0");
    h.update(inbox_canon_sha.as_bytes());
    h.update(filename.as_bytes());
    h.update(raw_sha.as_bytes());
    abi::hex(&h.finalize())
}

/// Content-addressed idempotency operation ID matching SPEC-V2.md §3.2 literally (V2-S2-09):
/// `sha256("sb/op/v2\0" || pilot || full_binding_json || body_kind || extracted_payload_sha256)`.
pub fn compute_op_id(key: &PilotKey, parsed: &Parsed) -> String {
    let binding_json = serde_json::to_string(&parsed.binding).unwrap_or_default();
    let (body_kind, payload_sha) = match &parsed.body {
        ReplyBody::Candidate(src) => ("candidate", abi::sha256_hex(src)),
        ReplyBody::Unsat(text) => ("unsat", abi::sha256_hex(text.as_bytes())),
    };
    let mut h = Sha256::new();
    h.update(b"sb/op/v2\0");
    h.update(key.name().as_bytes());
    h.update(binding_json.as_bytes());
    h.update(body_kind.as_bytes());
    h.update(payload_sha.as_bytes());
    abi::hex(&h.finalize())
}

/// Legacy pre-V2-S2-09 `op_id` format (extra `\0` field separators), checked ONLY when reading
/// historical `ingested_replies.jsonl` entries so previously logged operations stay deduplicated.
fn compute_legacy_op_id(key: &PilotKey, parsed: &Parsed) -> String {
    let binding_json = serde_json::to_string(&parsed.binding).unwrap_or_default();
    let (body_kind, payload_sha) = match &parsed.body {
        ReplyBody::Candidate(src) => ("candidate", abi::sha256_hex(src)),
        ReplyBody::Unsat(text) => ("unsat", abi::sha256_hex(text.as_bytes())),
    };
    let mut h = Sha256::new();
    h.update(b"sb/op/v2\0");
    h.update(key.name().as_bytes());
    h.update(b"\0");
    h.update(binding_json.as_bytes());
    h.update(b"\0");
    h.update(body_kind.as_bytes());
    h.update(b"\0");
    h.update(payload_sha.as_bytes());
    abi::hex(&h.finalize())
}

/// Matches `<slug>.md` or `<slug>__<tag>.md` to a valid `PilotKey` (built-ins checked first).
pub fn match_inbox_filename(filename: &str, pilots_dir: Option<&Path>) -> Option<PilotKey> {
    if validate_inbox_filename(filename).is_err() {
        return None;
    }
    let stem = filename.strip_suffix(".md")?;
    let slug = match stem.split_once("__") {
        Some((s, tag)) => {
            if tag.is_empty() {
                return None;
            }
            s
        }
        None => stem,
    };
    PilotKey::parse(slug, pilots_dir).ok()
}
// END_BLOCK_BOUNDED_READER

// START_BLOCK_IDEMPOTENCY_AND_ARCHIVE
fn ingested_log_path(ctx: &Ctx, key: &PilotKey) -> PathBuf {
    bank::pilot_state_dir_for_key(ctx, key).join("ingested_replies.jsonl")
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn load_ingested_records(ctx: &Ctx, key: &PilotKey) -> SbResult<Vec<IngestedRecord>> {
    let path = ingested_log_path(ctx, key);
    let Some(bytes) = fsx::read_file_bounded_opt(&path, MAX_INGESTED_LOG_BYTES)? else {
        return Ok(Vec::new());
    };
    let text = String::from_utf8(bytes).map_err(|_| {
        SbError::new(
            ErrCode::ErrTampered,
            format!("ingested_replies.jsonl for {} is not valid UTF-8", key),
        )
    })?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let rec: IngestedRecord = serde_json::from_str(t).map_err(|e| {
            SbError::new(
                ErrCode::ErrTampered,
                format!("ingested_replies.jsonl line {} malformed: {}", idx + 1, e),
            )
        })?;
        out.push(rec);
    }
    Ok(out)
}

fn find_ingested_op(
    ctx: &Ctx,
    key: &PilotKey,
    op_id: &str,
    legacy_op_id: &str,
) -> SbResult<Option<IngestedRecord>> {
    let recs = load_ingested_records(ctx, key)?;
    Ok(recs
        .into_iter()
        .rev()
        .find(|r| r.op_id == op_id || r.op_id == legacy_op_id))
}

/// Checks under lock BEFORE running heal/save_unsat that `ingested_replies.jsonl` has sufficient
/// headroom under the 16 MiB cap so an operation never consumes an attempt and then fails to log
/// `op_id` (V2-S2-11).
fn check_ingested_log_headroom(ctx: &Ctx, key: &PilotKey, reserve_bytes: u64) -> SbResult<()> {
    let path = ingested_log_path(ctx, key);
    fsx::check_no_reparse(&path)?;
    let existing_len = match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(SbError::new(
                    ErrCode::ErrReparsePoint,
                    "ingested_replies.jsonl is not a regular file",
                ));
            }
            meta.len()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(SbError::from(e)),
    };
    let projected = existing_len.saturating_add(reserve_bytes);
    if projected > MAX_INGESTED_LOG_BYTES {
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!(
                "ingested_replies.jsonl lacks headroom ({} + {} > {} bytes)",
                existing_len, reserve_bytes, MAX_INGESTED_LOG_BYTES
            ),
        ));
    }
    Ok(())
}

fn append_ingested_record<L: PilotLockRef>(
    ctx: &Ctx,
    key: &PilotKey,
    lock: &L,
    rec: &IngestedRecord,
) -> SbResult<()> {
    if lock.pilot_name() != key.name() {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            "ingested_replies lock pilot mismatch",
        ));
    }
    let mut bounded = rec.clone();
    bounded.detail = truncate_utf8_bytes(&bounded.detail, MAX_INGESTED_DETAIL_BYTES);
    let path = ingested_log_path(ctx, key);
    let mut buf = fsx::read_file_bounded_opt(&path, MAX_INGESTED_LOG_BYTES)?.unwrap_or_default();
    if !buf.is_empty() && !buf.ends_with(b"\n") {
        buf.push(b'\n');
    }
    let line = serde_json::to_string(&bounded)
        .map_err(|e| SbError::new(ErrCode::ErrIo, format!("serialize IngestedRecord: {e}")))?;
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    if (buf.len() as u64) > MAX_INGESTED_LOG_BYTES {
        return Err(SbError::new(
            ErrCode::ErrIo,
            "ingested_replies.jsonl exceeds 16 MiB cap",
        ));
    }
    fsx::atomic_write(&path, &buf)
}

fn replace_last_ingested_record<L: PilotLockRef>(
    ctx: &Ctx,
    key: &PilotKey,
    lock: &L,
    rec: &IngestedRecord,
) -> SbResult<()> {
    if lock.pilot_name() != key.name() {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            "ingested_replies lock pilot mismatch",
        ));
    }
    let mut bounded = rec.clone();
    bounded.detail = truncate_utf8_bytes(&bounded.detail, MAX_INGESTED_DETAIL_BYTES);
    let path = ingested_log_path(ctx, key);
    let mut recs = load_ingested_records(ctx, key)?;
    if let Some(slot) = recs.iter_mut().rev().find(|r| r.op_id == bounded.op_id) {
        *slot = bounded;
    } else {
        recs.push(bounded);
    }
    let mut buf = Vec::new();
    for item in &recs {
        let line = serde_json::to_string(item)
            .map_err(|e| SbError::new(ErrCode::ErrIo, format!("serialize IngestedRecord: {e}")))?;
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
    }
    if (buf.len() as u64) > MAX_INGESTED_LOG_BYTES {
        return Err(SbError::new(
            ErrCode::ErrIo,
            "ingested_replies.jsonl exceeds 16 MiB cap",
        ));
    }
    fsx::atomic_write(&path, &buf)
}

fn compact_utc_filename_ts(rfc3339: &str) -> String {
    rfc3339
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

fn write_dot_archive_receipt<L: PilotLockRef>(
    ctx: &Ctx,
    key: &PilotKey,
    lock: &L,
    rec: &IngestedRecord,
    full_detail: &str,
    receipt: Option<&Receipt>,
) -> SbResult<String> {
    if lock.pilot_name() != key.name() {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            "dot-archive lock pilot mismatch",
        ));
    }
    let adir = bank::pilot_state_dir_for_key(ctx, key).join("dot-archive");
    fsx::ensure_dir_no_reparse(&adir)?;
    let ts_part = compact_utc_filename_ts(&rec.ts);
    let sha12 = &rec.raw_sha256[..12.min(rec.raw_sha256.len())];
    let verdict_slug: String = rec
        .verdict
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let base_name = format!("{ts_part}-{sha12}-{verdict_slug}.json");
    let mut final_name = base_name;
    let mut seq = 1u32;
    loop {
        let p = adir.join(&final_name);
        fsx::check_no_reparse(&p)?;
        if !p.exists() {
            break;
        }
        final_name = format!("{ts_part}-{sha12}-{verdict_slug}-{seq}.json");
        seq += 1;
    }
    let payload = serde_json::json!({
        "schema": "specbank.dot_archive.v2",
        "record": rec,
        "full_detail": full_detail,
        "receipt": receipt,
        "witness": rec.witness,
    });
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| SbError::new(ErrCode::ErrIo, format!("serialize archive receipt: {e}")))?;
    fsx::atomic_write(&adir.join(&final_name), &bytes)?;
    Ok(format!("dot-archive/{final_name}"))
}

fn build_processed_name(sha12: &str, filename: &str, suffix: Option<u32>) -> SbResult<String> {
    let prefix = match suffix {
        None => format!("{sha12}-"),
        Some(n) => format!("{sha12}-{n}-"),
    };
    let stem = filename.strip_suffix(".md").unwrap_or(filename);
    let max_stem = 128usize.saturating_sub(prefix.len() + 3);
    // V2-S2-17: strip trailing dots after truncation so `<stem>.` + `.md` never produces `..md`.
    let mut trimmed_stem: String = stem
        .chars()
        .take(max_stem)
        .collect::<String>()
        .trim_end_matches('.')
        .to_string();
    if trimmed_stem.is_empty() {
        trimmed_stem.push('f');
    }
    let name = format!("{prefix}{trimmed_stem}.md");
    if !fsx::valid_name(&name) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid archived target filename: {name}"),
        ));
    }
    Ok(name)
}

/// Safely moves a processed inbox file into `<inbox>/processed/<sha12>-<name>` (unique
/// non-overwriting target, reparse-checked, Windows OS 5/32 rename retry).
fn archive_move_inbox_file(
    inbox_canon: &Path,
    filename: &str,
    raw_sha256: &str,
) -> SbResult<String> {
    validate_inbox_filename(filename)?;
    fsx::check_no_reparse(inbox_canon)?;
    let src = inbox_canon.join(filename);
    fsx::check_no_reparse(&src)?;

    let proc_dir = inbox_canon.join("processed");
    fsx::ensure_dir_no_reparse(&proc_dir)?;
    let proc_canon = fsx::canonicalize_no_reparse(&proc_dir)?;
    if proc_canon.parent() != Some(inbox_canon) {
        return Err(SbError::new(
            ErrCode::ErrReparsePoint,
            "inbox processed/ directory escaped inbox root",
        ));
    }

    let sha12 = &raw_sha256[..12.min(raw_sha256.len())];
    let mut target_name = build_processed_name(sha12, filename, None)?;
    let mut suffix = 1u32;

    #[cfg(unix)]
    {
        // Atomic no-overwrite move on POSIX: hard_link fails with AlreadyExists if destination
        // exists, eliminating any check-then-rename overwrite race. Refuses move if hard_link is
        // unsupported rather than risking destructive rename overwrite.
        loop {
            let dst = proc_canon.join(&target_name);
            fsx::check_no_reparse(&dst)?;
            match fs::hard_link(&src, &dst) {
                Ok(()) => {
                    if let Err(e) = fs::remove_file(&src) {
                        // Roll back the newly created hard link so nlink returns to 1 and retry is not wedged.
                        let _ = fs::remove_file(&dst);
                        return Err(SbError::new(
                            ErrCode::ErrIo,
                            format!(
                                "linked '{}' to processed/{} but failed removing source: {}",
                                filename, target_name, e
                            ),
                        ));
                    }
                    return Ok(target_name);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    target_name = build_processed_name(sha12, filename, Some(suffix))?;
                    suffix = suffix.checked_add(1).ok_or_else(|| {
                        SbError::new(ErrCode::ErrIo, "exhausted processed/ collision suffixes")
                    })?;
                }
                Err(e) => {
                    return Err(SbError::new(
                        ErrCode::ErrIo,
                        format!(
                            "failed atomic non-overwrite archive move of '{}' to processed/{}: {}",
                            filename, target_name, e
                        ),
                    ));
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        loop {
            let dst = proc_canon.join(&target_name);
            fsx::check_no_reparse(&dst)?;
            match fs::hard_link(&src, &dst) {
                Ok(()) => {
                    let mut rm_err: Option<std::io::Error> = None;
                    for attempt in 0..=5u32 {
                        match fs::remove_file(&src) {
                            Ok(()) => return Ok(target_name),
                            Err(e) => {
                                #[cfg(windows)]
                                let retryable = matches!(e.raw_os_error(), Some(5) | Some(32));
                                #[cfg(not(windows))]
                                let retryable = false;
                                if retryable && attempt < 5 {
                                    thread::sleep(Duration::from_millis(10u64 << attempt));
                                    rm_err = Some(e);
                                    continue;
                                }
                                rm_err = Some(e);
                                break;
                            }
                        }
                    }
                    // Roll back the newly created hard link so nNumberOfLinks returns to 1.
                    let _ = fs::remove_file(&dst);
                    return Err(SbError::new(
                        ErrCode::ErrIo,
                        format!(
                            "linked '{}' to processed/{} but failed removing source: {}",
                            filename,
                            target_name,
                            rm_err
                                .map(|e| e.to_string())
                                .unwrap_or_else(|| "unknown error".into())
                        ),
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    target_name = build_processed_name(sha12, filename, Some(suffix))?;
                    suffix = suffix.checked_add(1).ok_or_else(|| {
                        SbError::new(ErrCode::ErrIo, "exhausted processed/ collision suffixes")
                    })?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                    // Fallback on non-hardlink filesystems (only after confirming !dst.exists()).
                    if dst.exists() {
                        target_name = build_processed_name(sha12, filename, Some(suffix))?;
                        suffix = suffix.checked_add(1).ok_or_else(|| {
                            SbError::new(ErrCode::ErrIo, "exhausted processed/ collision suffixes")
                        })?;
                        continue;
                    }
                    let mut last_err: Option<std::io::Error> = None;
                    for attempt in 0..=5u32 {
                        match fs::rename(&src, &dst) {
                            Ok(()) => return Ok(target_name),
                            Err(re) => {
                                #[cfg(windows)]
                                let retryable = matches!(re.raw_os_error(), Some(5) | Some(32));
                                #[cfg(not(windows))]
                                let retryable = false;
                                if retryable && attempt < 5 {
                                    thread::sleep(Duration::from_millis(10u64 << attempt));
                                    last_err = Some(re);
                                    continue;
                                }
                                last_err = Some(re);
                                break;
                            }
                        }
                    }
                    return Err(SbError::new(
                        ErrCode::ErrIo,
                        format!(
                            "failed moving processed inbox file '{}' to processed/{}: {}",
                            filename,
                            target_name,
                            last_err
                                .map(|le| le.to_string())
                                .unwrap_or_else(|| "unknown error".into())
                        ),
                    ));
                }
                Err(e) => {
                    return Err(SbError::new(
                        ErrCode::ErrIo,
                        format!(
                            "failed moving processed inbox file '{}' to processed/{}: {}",
                            filename, target_name, e
                        ),
                    ));
                }
            }
        }
    }
}
// END_BLOCK_IDEMPOTENCY_AND_ARCHIVE

// START_BLOCK_SCAN_AND_STATUS
/// Strictly read-only flat metadata scan of `inbox_dir` (SPEC-V2.md §3.2):
/// - Uses `Bank::load_readonly` (never creates `.lock` or repairs `head.json`).
/// - Caps directory enumeration at 256 entries and returned `.md` entries at 64.
/// - Matches `<slug>.md` or `<slug>__<tag>.md` for valid built-in/custom pilots.
/// - Fails closed on reparse/tamper violations; returns metadata ONLY (zero Markdown, zero host paths).
pub fn scan_inbox(
    ctx: &Ctx,
    inbox_dir: &Path,
    key_filter: Option<&PilotKey>,
    pilots_dir: Option<&Path>,
) -> SbResult<Vec<InboxEntryMeta>> {
    Ok(scan_inbox_detailed(ctx, inbox_dir, key_filter, pilots_dir)?.entries)
}

/// Detailed read-only flat metadata scan of `inbox_dir`, surfacing explicit `truncated` and
/// `skipped_count` when the 256-entry directory window or 64-item `.md` cap is exceeded or
/// individual entries cannot be read.
pub fn scan_inbox_detailed(
    ctx: &Ctx,
    inbox_dir: &Path,
    key_filter: Option<&PilotKey>,
    pilots_dir: Option<&Path>,
) -> SbResult<ScanInboxResult> {
    fsx::validate_path_allow_verbatim_disk(inbox_dir)?;
    fsx::check_no_reparse(inbox_dir)?;
    let inbox_canon = fsx::canonicalize_no_reparse(inbox_dir)?;
    if !inbox_canon.is_dir() {
        return Err(SbError::new(
            ErrCode::ErrIo,
            "inbox directory does not exist or is not a directory",
        ));
    }

    let mut candidates: Vec<(String, PilotKey)> = Vec::new();
    let mut truncated = false;
    let mut skipped_count = 0usize;
    let rd = fs::read_dir(&inbox_canon)?;
    for (idx, ent_res) in rd.enumerate() {
        if idx >= MAX_SCAN_DIR_ENTRIES {
            truncated = true;
            skipped_count += 1;
            break;
        }
        let Ok(ent) = ent_res else {
            skipped_count += 1;
            continue;
        };
        let fname_os = ent.file_name();
        let Some(fname) = fname_os.to_str() else {
            continue;
        };
        let Some(key) = match_inbox_filename(fname, pilots_dir) else {
            continue;
        };
        if let Some(filter) = key_filter
            && &key != filter
        {
            continue;
        }
        candidates.push((fname.to_string(), key));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    if candidates.len() > MAX_SCAN_MD_ITEMS {
        truncated = true;
        skipped_count += candidates.len() - MAX_SCAN_MD_ITEMS;
        candidates.truncate(MAX_SCAN_MD_ITEMS);
    }

    let mut ro_cache: HashMap<PilotKey, Option<ReadonlyBank>> = HashMap::new();
    // Map op_id -> latest witness_pending flag (completed iff exists && !witness_pending).
    let mut op_cache: HashMap<PilotKey, HashMap<String, bool>> = HashMap::new();
    let mut out = Vec::with_capacity(candidates.len());

    for (fname, key) in candidates {
        let content = match read_inbox_file_bounded(&inbox_canon, &fname, MAX_INBOX_FILE_BYTES) {
            Ok(s) => s,
            Err(e) if matches!(e.code, ErrCode::ErrReparsePoint | ErrCode::ErrTampered) => {
                return Err(e);
            }
            Err(_) => {
                // Skip transiently locked, >1 MiB, or invalid-encoding entries during scan
                // (direct read_inbox_file_bounded / ingest_entry still report exact errors).
                skipped_count += 1;
                continue;
            }
        };

        if !ro_cache.contains_key(&key) {
            let loaded = match Bank::load_readonly(ctx, &key, pilots_dir) {
                Ok(rb) => Some(rb),
                Err(e) if e.code == ErrCode::ErrStateMissing => None,
                Err(e)
                    if e.code == ErrCode::ErrTampered && e.detail.contains("recovery_required") =>
                {
                    None
                }
                Err(e) => return Err(e),
            };
            ro_cache.insert(key.clone(), loaded);
        }
        if !op_cache.contains_key(&key) {
            let mut ops: HashMap<String, bool> = HashMap::new();
            for r in load_ingested_records(ctx, &key)? {
                ops.insert(r.op_id, r.witness_pending);
            }
            op_cache.insert(key.clone(), ops);
        }

        let raw_bytes = content.as_bytes();
        let raw_sha = abi::sha256_hex(raw_bytes);
        let entry_id = compute_entry_id(&inbox_canon, &fname, raw_bytes);
        let sha256_short = raw_sha[..12].to_string();
        let bytes = raw_bytes.len() as u64;

        let ro_opt = ro_cache.get(&key).and_then(|o| o.as_ref());
        let ingested_ops = op_cache.get(&key);

        let (kind, binding_matches_head, attempt, base_gen, already_ingested) =
            match doctor::parse_reply_full(&content) {
                Ok(parsed) => {
                    let kind = match parsed.body {
                        ReplyBody::Candidate(_) => "candidate",
                        ReplyBody::Unsat(_) => "unsat",
                    };
                    let op_id = compute_op_id(&key, &parsed);
                    let legacy_op_id = compute_legacy_op_id(&key, &parsed);
                    let already = ingested_ops.is_some_and(|m| {
                        m.get(&op_id)
                            .or_else(|| m.get(&legacy_op_id))
                            .is_some_and(|pending| !*pending)
                    });
                    let matches_head = ro_opt.is_some_and(|rb| {
                        doctor::current_binding_for_head(&rb.head) == parsed.binding
                    });
                    (
                        kind.to_string(),
                        matches_head,
                        parsed.binding.attempt,
                        parsed.binding.base_gen,
                        already,
                    )
                }
                Err(_) => ("malformed".to_string(), false, 0, 0, false),
            };

        out.push(InboxEntryMeta {
            name: fname,
            pilot: key.name().to_string(),
            entry_id,
            bytes,
            sha256_short,
            kind,
            binding_matches_head,
            attempt,
            base_gen,
            already_ingested,
        });
    }

    Ok(ScanInboxResult {
        entries: out,
        truncated,
        skipped_count,
    })
}

/// Strictly read-only status across built-in/custom pilots and optional Dot inbox
/// (`R-INBOX.readonly-status`): uses `Bank::load_readonly` exclusively, NEVER creates `.lock`,
/// NEVER repairs `head.json`, and NEVER mutates any file.
pub fn doctor_status(
    ctx: &Ctx,
    key_filter: Option<&PilotKey>,
    pilots_dir: Option<&Path>,
    inbox_dir: Option<&Path>,
) -> SbResult<DoctorStatusReport> {
    let keys = match key_filter {
        Some(k) => vec![k.clone()],
        None => custom::list_available_pilots(&ctx.root, pilots_dir)?,
    };

    let (inbox_configured, inbox_files, inbox_truncated, inbox_skipped_count) = match inbox_dir {
        Some(dir) => {
            let scan = scan_inbox_detailed(ctx, dir, key_filter, pilots_dir)?;
            (true, scan.entries, scan.truncated, scan.skipped_count)
        }
        None => (false, Vec::new(), false, 0),
    };

    let mut pilots = Vec::with_capacity(keys.len());
    for key in keys {
        let pdir = bank::pilot_state_dir_for_key(ctx, &key);
        fsx::check_no_reparse(&pdir)?;

        let (ingested_count, pending_witness_eids) = if pdir.exists() {
            let mut op_latest: HashMap<String, (String, bool)> = HashMap::new();
            for r in load_ingested_records(ctx, &key)? {
                op_latest.insert(r.op_id, (r.entry_id, r.witness_pending));
            }
            let completed = op_latest.values().filter(|(_, pending)| !*pending).count();
            let pw_eids: HashSet<String> = op_latest
                .into_values()
                .filter_map(|(eid, pending)| if pending { Some(eid) } else { None })
                .collect();
            (completed, pw_eids)
        } else {
            (0usize, HashSet::new())
        };

        let pending = inbox_files
            .iter()
            .filter(|f| f.pilot == key.name() && !f.already_ingested && f.kind != "malformed")
            .count();
        let actionable = inbox_files
            .iter()
            .filter(|f| {
                f.pilot == key.name()
                    && !f.already_ingested
                    && f.kind != "malformed"
                    && (f.binding_matches_head || pending_witness_eids.contains(&f.entry_id))
            })
            .count();
        let stale = inbox_files
            .iter()
            .filter(|f| {
                f.pilot == key.name()
                    && !f.already_ingested
                    && f.kind != "malformed"
                    && !f.binding_matches_head
                    && !pending_witness_eids.contains(&f.entry_id)
            })
            .count();
        let malformed = inbox_files
            .iter()
            .filter(|f| f.pilot == key.name() && f.kind == "malformed")
            .count();

        if !pdir.exists() {
            pilots.push(PilotDoctorStatus {
                pilot: key.name().to_string(),
                initialized: false,
                recovery_required: false,
                r#gen: 0,
                active: None,
                status: "UNINITIALIZED".to_string(),
                verified_ready: false,
                attempts_used: 0,
                attempts_remaining: MAX_ATTEMPTS,
                spec_sha: None,
                active_wasm_sha: None,
                ledger_seq: 0,
                promoted_count: 0,
                active_incident_id: None,
                active_incident_dir_rel: None,
                ingested_count: 0,
                pending_inbox_files: pending,
                actionable_inbox_files: actionable,
                stale_inbox_files: stale,
                malformed_inbox_files: malformed,
            });
            continue;
        }

        let active_inc =
            match fsx::read_file_bounded_opt(&pdir.join("active_incident.json"), 64 * 1024)? {
                None => None,
                Some(b) => {
                    let parsed: ActiveIncident = serde_json::from_slice(&b).map_err(|e| {
                        SbError::new(
                            ErrCode::ErrTampered,
                            format!("corrupt active_incident.json for {}: {e}", key.name()),
                        )
                    })?;
                    if !parsed.dir.starts_with("incidents/")
                        || parsed.dir.contains("..")
                        || parsed.dir.contains('\\')
                    {
                        return Err(SbError::new(
                            ErrCode::ErrTampered,
                            format!("corrupt active_incident.json dir for {}", key.name()),
                        ));
                    }
                    Some(parsed)
                }
            };

        match Bank::load_readonly(ctx, &key, pilots_dir) {
            Ok(rb) => {
                // A-S-01: when active_incident.json is absent after a committed stage ledger
                // entry, derive the active incident pointer read-only from the verified ledger.
                let active_inc = match active_inc {
                    Some(a) => Some(a),
                    None => doctor::recover_active_incident_from_ledger(
                        ctx,
                        &key,
                        &doctor::current_binding_for_head(&rb.head),
                    )?,
                };
                let status_str = serde_json::to_value(rb.head.status)
                    .ok()
                    .and_then(|v| v.as_str().map(|s| s.to_string()))
                    .unwrap_or_else(|| "UNKNOWN".to_string());
                pilots.push(PilotDoctorStatus {
                    pilot: key.name().to_string(),
                    initialized: true,
                    recovery_required: false,
                    r#gen: rb.head.r#gen,
                    active: Some(rb.head.active.as_str().to_string()),
                    status: status_str,
                    verified_ready: rb.is_verified_ready(),
                    attempts_used: rb.head.attempts_used,
                    attempts_remaining: MAX_ATTEMPTS.saturating_sub(rb.head.attempts_used),
                    spec_sha: Some(rb.head.spec_sha.clone()),
                    active_wasm_sha: Some(rb.active_info().wasm_sha256.clone()),
                    ledger_seq: rb.head.ledger_seq,
                    promoted_count: rb.head.promoted_count,
                    active_incident_id: active_inc.as_ref().map(|a| a.incident_id.clone()),
                    active_incident_dir_rel: active_inc.map(|a| a.dir),
                    ingested_count,
                    pending_inbox_files: pending,
                    actionable_inbox_files: actionable,
                    stale_inbox_files: stale,
                    malformed_inbox_files: malformed,
                });
            }
            Err(e) if e.code == ErrCode::ErrStateMissing => {
                pilots.push(PilotDoctorStatus {
                    pilot: key.name().to_string(),
                    initialized: false,
                    recovery_required: false,
                    r#gen: 0,
                    active: None,
                    status: "UNINITIALIZED".to_string(),
                    verified_ready: false,
                    attempts_used: 0,
                    attempts_remaining: MAX_ATTEMPTS,
                    spec_sha: None,
                    active_wasm_sha: None,
                    ledger_seq: 0,
                    promoted_count: 0,
                    active_incident_id: active_inc.as_ref().map(|a| a.incident_id.clone()),
                    active_incident_dir_rel: active_inc.map(|a| a.dir),
                    ingested_count,
                    pending_inbox_files: pending,
                    actionable_inbox_files: actionable,
                    stale_inbox_files: stale,
                    malformed_inbox_files: malformed,
                });
            }
            Err(e) if e.code == ErrCode::ErrTampered && e.detail.contains("recovery_required") => {
                pilots.push(PilotDoctorStatus {
                    pilot: key.name().to_string(),
                    initialized: true,
                    recovery_required: true,
                    r#gen: 0,
                    active: None,
                    status: "RECOVERY_REQUIRED".to_string(),
                    verified_ready: false,
                    attempts_used: 0,
                    attempts_remaining: 0,
                    spec_sha: None,
                    active_wasm_sha: None,
                    ledger_seq: 0,
                    promoted_count: 0,
                    active_incident_id: active_inc.as_ref().map(|a| a.incident_id.clone()),
                    active_incident_dir_rel: active_inc.map(|a| a.dir),
                    ingested_count,
                    pending_inbox_files: pending,
                    actionable_inbox_files: actionable,
                    stale_inbox_files: stale,
                    malformed_inbox_files: malformed,
                });
            }
            Err(e) => return Err(e),
        }
    }

    Ok(DoctorStatusReport {
        pilots,
        inbox_configured,
        inbox_files,
        inbox_truncated,
        inbox_skipped_count,
    })
}
// END_BLOCK_SCAN_AND_STATUS

// START_BLOCK_INGEST_AND_WATCH
fn state_rel_from_dir(pstate: &Path, dir: &Path) -> Option<String> {
    dir.strip_prefix(pstate)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
}

enum ReconciledWitness {
    RunNow,
    Clean(WitnessReport),
    RolledBack(WitnessReport),
    BothBanksFailed { detail: String },
}

fn reconstruct_witness_report_from_hit(
    pstate: &Path,
    hit_receipt_rel: Option<&str>,
    new_gen: u64,
) -> WitnessReport {
    if let Some(rel) = hit_receipt_rel {
        let norm = rel.replace('\\', "/");
        if let Some(fname) = norm.strip_prefix("receipts/")
            && fsx::valid_name(fname)
            && let Ok(Some(bytes)) =
                fsx::read_file_bounded_opt(&pstate.join("receipts").join(fname), 1024 * 1024)
            && let Ok(rec) = serde_json::from_slice::<Receipt>(&bytes)
        {
            return WitnessReport {
                clean: false,
                rolled_back: true,
                promoted_sha256: rec.failing_input.map(|fi| fi.sha256),
                failed_count: rec
                    .witness_summary
                    .as_ref()
                    .map(|ws| ws.failed_count)
                    .unwrap_or(1),
                class: rec.witness_summary.and_then(|ws| ws.class),
                new_gen,
            };
        }
    }
    WitnessReport {
        clean: false,
        rolled_back: true,
        promoted_sha256: None,
        failed_count: 1,
        class: None,
        new_gen,
    }
}

/// Completes a pending `--with-witness` step for an already-accepted `(expected_gen, expected_wasm_sha)`
/// snapshot without ever re-running `heal`, reconciling any already-committed witness rollback/hit
/// from the verified ledger on retry, invoking snapshot-bound `witness::run_for_key_bound`, and
/// persisting the durable `op_id` completion record BEFORE writing the optional `dot-archive/` receipt.
#[allow(clippy::too_many_arguments)]
fn complete_pending_witness(
    ctx: &Ctx,
    inbox_canon: &Path,
    key: &PilotKey,
    filename: &str,
    entry_id: String,
    op_id: String,
    raw_sha256: &str,
    pending_rec: IngestedRecord,
    receipt_opt: Option<Receipt>,
    full_heal_detail: String,
    opts: &IngestOpts,
) -> SbResult<IngestOutcome> {
    let policy = OraclePolicy::new(opts.allow_external_oracle);
    let pstate = bank::pilot_state_dir_for_key(ctx, key);

    let expected_gen = pending_rec.current_gen;
    let expected_sha = pending_rec.accepted_wasm_sha.clone().ok_or_else(|| {
        SbError::new(
            ErrCode::ErrStaleIncident,
            format!(
                "cannot resume pending witness for op {}: missing accepted_wasm_sha",
                &op_id[..12]
            ),
        )
    })?;

    // Check bank state and reconcile any already-committed witness outcome (e.g. rollback G -> G+1
    // that committed before a prior archive/log failure) under lock before invoking Witness.
    let reconciled = {
        let check_lock = fsx::lock_key_existing(&ctx.state, key)?;
        if let Some(latest) = find_ingested_op(ctx, key, &op_id, &op_id)?
            && !latest.witness_pending
        {
            return Err(SbError::new(
                ErrCode::ErrStaleIncident,
                format!(
                    "pending witness for op {} already completed concurrently",
                    &op_id[..12]
                ),
            ));
        }
        let bank = BankCore::load_locked(ctx, key, opts.pilots_dir.as_deref(), &check_lock)?;
        let entries = crate::ledger::read_verified_for_key(&bank::ledger_path_for_key(ctx, key))?;
        let swap_idx = entries.iter().rposition(|e| {
            e.event == "swap"
                && e.r#gen == expected_gen
                && e.cand_sha.as_deref() == Some(expected_sha.as_str())
        });

        if let Some(idx) = swap_idx {
            let after = &entries[idx + 1..];
            let witness_hit = after.iter().find(|e| {
                e.event == "witness_hit"
                    && e.r#gen == expected_gen
                    && e.cand_sha.as_deref() == Some(expected_sha.as_str())
            });
            let witness_rb = after.iter().find(|e| {
                e.event == "rollback"
                    && e.actor == crate::schema::Actor::Witness
                    && e.r#gen == expected_gen.saturating_add(1)
            });
            let witness_clean = after.iter().find(|e| {
                e.event == "witness_clean"
                    && e.actor == crate::schema::Actor::Witness
                    && e.r#gen == expected_gen
            });
            let other_gen_bumps = after.iter().any(|e| {
                crate::ledger::is_gen_bumping(&e.event)
                    && !(e.event == "rollback"
                        && e.actor == crate::schema::Actor::Witness
                        && e.r#gen == expected_gen.saturating_add(1))
            });

            if bank.head().r#gen == expected_gen.saturating_add(1)
                && !other_gen_bumps
                && let Some(hit) = witness_hit
                && witness_rb.is_some()
            {
                ReconciledWitness::RolledBack(reconstruct_witness_report_from_hit(
                    &pstate,
                    hit.receipt.as_deref(),
                    bank.head().r#gen,
                ))
            } else if bank.head().r#gen == expected_gen
                && bank.active_info().wasm_sha256 == expected_sha
                && !other_gen_bumps
            {
                if let Some(hit) = witness_hit
                    && bank.head().status == crate::bank::Status::DegradedNeedsHeal
                {
                    ReconciledWitness::BothBanksFailed {
                        detail: hit.detail.clone(),
                    }
                } else if witness_clean.is_some() {
                    ReconciledWitness::Clean(WitnessReport {
                        clean: true,
                        rolled_back: false,
                        promoted_sha256: None,
                        failed_count: 0,
                        class: None,
                        new_gen: expected_gen,
                    })
                } else {
                    ReconciledWitness::RunNow
                }
            } else {
                return Err(SbError::new(
                    ErrCode::ErrStaleIncident,
                    format!(
                        "cannot resume pending witness for op {}: bank moved from gen {} to gen {}",
                        &op_id[..12],
                        expected_gen,
                        bank.head().r#gen
                    ),
                ));
            }
        } else if bank.head().r#gen == expected_gen
            && bank.active_info().wasm_sha256 == expected_sha
        {
            ReconciledWitness::RunNow
        } else {
            return Err(SbError::new(
                ErrCode::ErrStaleIncident,
                format!(
                    "cannot resume pending witness for op {}: bank moved from gen {} to gen {}",
                    &op_id[..12],
                    expected_gen,
                    bank.head().r#gen
                ),
            ));
        }
    };

    let current_gen: u64;
    let mut restaged_rel = pending_rec.restaged_rel.clone();
    let mut witness_opt: Option<WitnessReport> = None;
    let mut full_detail = full_heal_detail;
    let mut final_error_code = pending_rec.error_code;
    let witness_status: String;

    match reconciled {
        ReconciledWitness::Clean(wrep) => {
            current_gen = wrep.new_gen;
            witness_status = "PASSED".to_string();
            witness_opt = Some(wrep);
        }
        ReconciledWitness::RolledBack(wrep) => {
            current_gen = wrep.new_gen;
            witness_status = "ROLLED_BACK".to_string();
            full_detail.push_str(&format!(
                " | witness hit: rolled back to gen {} (failed={})",
                wrep.new_gen, wrep.failed_count
            ));
            witness_opt = Some(wrep);
        }
        ReconciledWitness::BothBanksFailed { detail } => {
            witness_status = "BOTH_BANKS_FAILED".to_string();
            final_error_code = Some(ErrCode::ErrBothBanksFailed);
            full_detail.push_str(&format!(" | witness degraded: {}", detail));
            let lock = fsx::lock_key_existing(&ctx.state, key)?;
            current_gen = BankCore::load_locked(ctx, key, opts.pilots_dir.as_deref(), &lock)?
                .head()
                .r#gen;
            if restaged_rel.is_none() {
                match doctor::stage_for_key_locked(
                    ctx,
                    key,
                    opts.pilots_dir.as_deref(),
                    &lock,
                    None,
                ) {
                    Ok(dir) => {
                        restaged_rel = state_rel_from_dir(&pstate, &dir);
                    }
                    Err(se) => {
                        full_detail.push_str(&format!(
                            " | witness auto-restage failed ({}): {}",
                            se.code.as_str(),
                            se.detail
                        ));
                    }
                }
            }
        }
        ReconciledWitness::RunNow => {
            match witness::run_for_key_bound(
                ctx,
                key,
                opts.pilots_dir.as_deref(),
                opts.witness_rounds.max(1),
                Some(opts.seed),
                policy,
                expected_gen,
                &expected_sha,
            ) {
                Ok(wrep) => {
                    current_gen = wrep.new_gen;
                    if wrep.rolled_back {
                        witness_status = "ROLLED_BACK".to_string();
                        full_detail.push_str(&format!(
                            " | witness hit: rolled back to gen {} (failed={})",
                            wrep.new_gen, wrep.failed_count
                        ));
                    } else {
                        witness_status = "PASSED".to_string();
                    }
                    witness_opt = Some(wrep);
                }
                Err(e) if e.code == ErrCode::ErrBothBanksFailed => {
                    witness_status = "BOTH_BANKS_FAILED".to_string();
                    final_error_code = Some(ErrCode::ErrBothBanksFailed);
                    full_detail.push_str(&format!(" | witness degraded: {}", e.detail));
                    let lock = fsx::lock_key_existing(&ctx.state, key)?;
                    current_gen =
                        BankCore::load_locked(ctx, key, opts.pilots_dir.as_deref(), &lock)?
                            .head()
                            .r#gen;
                    match doctor::stage_for_key_locked(
                        ctx,
                        key,
                        opts.pilots_dir.as_deref(),
                        &lock,
                        None,
                    ) {
                        Ok(dir) => {
                            restaged_rel = state_rel_from_dir(&pstate, &dir);
                        }
                        Err(se) => {
                            full_detail.push_str(&format!(
                                " | witness auto-restage failed ({}): {}",
                                se.code.as_str(),
                                se.detail
                            ));
                        }
                    }
                }
                Err(e) => {
                    // Transient Witness/Oracle error or concurrent snapshot drift: leave
                    // `witness_pending: true` intact so retry resumes cleanly.
                    return Err(e);
                }
            }
        }
    }

    let final_lock = fsx::lock_key_existing(&ctx.state, key)?;
    // Re-check under final_lock against concurrent resume double-commit.
    if let Some(latest) = find_ingested_op(ctx, key, &op_id, &op_id)?
        && !latest.witness_pending
    {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            format!(
                "pending witness for op {} already completed concurrently",
                &op_id[..12]
            ),
        ));
    }
    let heal_verdict = pending_rec
        .heal_verdict
        .clone()
        .unwrap_or_else(|| pending_rec.verdict.clone());
    let mut final_rec = IngestedRecord {
        ts: fsx::utc_now_rfc3339(),
        op_id: op_id.clone(),
        entry_id: entry_id.clone(),
        pilot: key.name().to_string(),
        filename: filename.to_string(),
        raw_sha256: raw_sha256.to_string(),
        body_kind: pending_rec.body_kind,
        verdict: pending_rec.verdict.clone(),
        error_code: final_error_code,
        attempt_consumed: pending_rec.attempt_consumed,
        base_gen: pending_rec.base_gen,
        current_gen,
        receipt_rel: pending_rec.receipt_rel.clone(),
        restaged_rel: restaged_rel.clone(),
        archived_receipt_rel: None,
        detail: truncate_utf8_bytes(&full_detail, MAX_INGESTED_DETAIL_BYTES),
        witness_pending: false,
        accepted_wasm_sha: Some(expected_sha),
        witness: witness_opt.clone(),
        heal_verdict: Some(heal_verdict.clone()),
        witness_status: Some(witness_status.clone()),
        archive_pending: opts.archive_mode == ArchiveMode::Move,
    };
    // Persist durable completed op_id BEFORE writing optional dot-archive receipt.
    replace_last_ingested_record(ctx, key, &final_lock, &final_rec)?;
    let archived_rel = write_dot_archive_receipt(
        ctx,
        key,
        &final_lock,
        &final_rec,
        &full_detail,
        receipt_opt.as_ref(),
    )?;
    final_rec.archived_receipt_rel = Some(archived_rel.clone());
    let _ = replace_last_ingested_record(ctx, key, &final_lock, &final_rec);
    drop(final_lock);

    let (moved_to_name, archive_pending) = if opts.archive_mode == ArchiveMode::Move {
        let moved = archive_move_inbox_file(inbox_canon, filename, raw_sha256)?;
        final_rec.archive_pending = false;
        if let Ok(upd_lock) = fsx::lock_key_existing(&ctx.state, key) {
            let _ = replace_last_ingested_record(ctx, key, &upd_lock, &final_rec);
        }
        (Some(moved), false)
    } else {
        (None, false)
    };

    Ok(IngestOutcome {
        pilot: key.name().to_string(),
        filename: filename.to_string(),
        entry_id,
        op_id,
        verdict: pending_rec.verdict,
        deduplicated: false,
        error_code: final_error_code,
        attempt_consumed: pending_rec.attempt_consumed,
        base_gen: pending_rec.base_gen,
        current_gen,
        receipt: receipt_opt,
        receipt_rel: pending_rec.receipt_rel,
        restaged_rel,
        witness: witness_opt,
        archived_receipt_rel: Some(archived_rel),
        moved_to_name,
        detail: full_detail,
        heal_verdict: Some(heal_verdict),
        witness_status: Some(witness_status),
        archive_pending,
    })
}

/// Single-lock, content-addressed idempotent ingestion of one Dot reply file from `inbox_dir`.
/// - Verifies open-handle single-link bounded read, optional `expected_entry_id` TOCTOU match,
///   strict `parse_reply_full` (incl. duplicate JSON key rejection).
/// - Uses `fsx::lock_key_existing` (V2-S2-06): uninitialized pilots fail `ErrStateMissing` without
///   creating `state/<p>/` or `.lock`.
/// - Deduplicates by content-addressed `op_id` in `ingested_replies.jsonl` (anti-spin!), resuming
///   ONLY Witness if a prior `--with-witness` operation is `witness_pending` (V2-S2-10).
/// - Reserves `ingested_replies.jsonl` headroom under lock BEFORE calling heal/save_unsat (V2-S2-11).
/// - Leaves inbox 100% read-only under `ArchiveMode::Keep` (default) or safely moves under `Move`.
pub fn ingest_entry(
    ctx: &Ctx,
    inbox_dir: &Path,
    key: &PilotKey,
    filename: &str,
    expected_entry_id: Option<&str>,
    opts: &IngestOpts,
) -> SbResult<IngestOutcome> {
    fsx::validate_path_allow_verbatim_disk(inbox_dir)?;
    let matched_key =
        match_inbox_filename(filename, opts.pilots_dir.as_deref()).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrBadName,
                format!("inbox entry '{filename}' does not match <pilot>.md or <pilot>__<tag>.md"),
            )
        })?;
    if &matched_key != key {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            format!(
                "inbox entry '{filename}' belongs to pilot '{}', not '{}'",
                matched_key, key
            ),
        ));
    }
    let inbox_canon = fsx::canonicalize_no_reparse(inbox_dir)?;
    let content = read_inbox_file_bounded(&inbox_canon, filename, MAX_INBOX_FILE_BYTES)?;
    let raw_bytes = content.as_bytes();
    let raw_sha256 = abi::sha256_hex(raw_bytes);
    let entry_id = compute_entry_id(&inbox_canon, filename, raw_bytes);

    if let Some(want) = expected_entry_id
        && want != entry_id
    {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            format!("inbox entry_id mismatch (TOCTOU drift) for '{filename}'"),
        ));
    }

    let parsed = doctor::parse_reply_full(&content)?;
    let op_id = compute_op_id(key, &parsed);
    let legacy_op_id = compute_legacy_op_id(key, &parsed);
    let policy = OraclePolicy::new(opts.allow_external_oracle);
    let pstate = bank::pilot_state_dir_for_key(ctx, key);

    // V2-S2-06: never create pilot dir or `.lock` on an uninitialized pilot!
    let lock = fsx::lock_key_existing(&ctx.state, key)?;

    // Content-addressed idempotency check BEFORE compiling or consuming attempts (anti-spin!).
    if let Some(prev) = find_ingested_op(ctx, key, &op_id, &legacy_op_id)? {
        if prev.witness_pending {
            check_ingested_log_headroom(ctx, key, RESERVED_INGESTED_RECORD_HEADROOM / 2)?;
            drop(lock);
            if opts.with_witness {
                let prev_detail = prev.detail.clone();
                return complete_pending_witness(
                    ctx,
                    &inbox_canon,
                    key,
                    filename,
                    entry_id,
                    op_id,
                    &raw_sha256,
                    prev,
                    None,
                    prev_detail,
                    opts,
                );
            }
            return Err(SbError::new(
                ErrCode::ErrStaleIncident,
                format!(
                    "op {} has witness_pending; retry with --with-witness to complete",
                    &op_id[..12]
                ),
            ));
        }

        drop(lock);
        let moved_to_name = if opts.archive_mode == ArchiveMode::Move {
            let moved = archive_move_inbox_file(&inbox_canon, filename, &raw_sha256)?;
            if prev.archive_pending {
                let mut cleared = prev.clone();
                cleared.archive_pending = false;
                if let Ok(upd_lock) = fsx::lock_key_existing(&ctx.state, key) {
                    let _ = replace_last_ingested_record(ctx, key, &upd_lock, &cleared);
                }
            }
            Some(moved)
        } else {
            None
        };
        let heal_verdict = prev
            .heal_verdict
            .clone()
            .or_else(|| Some(prev.verdict.clone()));
        return Ok(IngestOutcome {
            pilot: key.name().to_string(),
            filename: filename.to_string(),
            entry_id,
            op_id: prev.op_id,
            verdict: prev.verdict,
            deduplicated: true,
            error_code: prev.error_code,
            attempt_consumed: false,
            base_gen: prev.base_gen,
            current_gen: prev.current_gen,
            receipt: None,
            receipt_rel: prev.receipt_rel,
            restaged_rel: prev.restaged_rel,
            witness: prev.witness,
            archived_receipt_rel: prev.archived_receipt_rel,
            moved_to_name,
            detail: format!("deduplicated (already ingested): {}", prev.detail),
            heal_verdict,
            witness_status: prev.witness_status,
            archive_pending: false,
        });
    }

    // V2-S2-11: reserve headroom BEFORE calling heal/save_unsat so attempts are never burned on a full log.
    check_ingested_log_headroom(ctx, key, RESERVED_INGESTED_RECORD_HEADROOM)?;

    let base_gen = BankCore::load_locked(ctx, key, opts.pilots_dir.as_deref(), &lock)?
        .head()
        .r#gen;

    let (
        verdict,
        body_kind,
        error_code,
        attempt_consumed,
        current_gen,
        accepted_wasm_sha,
        receipt_opt,
        receipt_rel,
        restaged_rel,
        full_detail,
    ) = match parsed.body {
        ReplyBody::Unsat(text) => {
            let unsat_rel = doctor::save_unsat_for_key_locked(
                ctx,
                key,
                opts.pilots_dir.as_deref(),
                &lock,
                &parsed.binding,
                &text,
            )?;
            let first_raw = text
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("UNSAT");
            let (home_rewritten, _) = doctor::rewrite_home(first_raw.as_bytes());
            let first_safe = crate::compiler::redact(&String::from_utf8_lossy(&home_rewritten));
            let first = first_safe
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("UNSAT")
                .to_string();
            (
                "UNSAT".to_string(),
                "unsat".to_string(),
                Some(ErrCode::ErrDoctorUnsat),
                false,
                base_gen,
                None,
                None,
                Some(unsat_rel.clone()),
                None,
                format!("{first}: saved to {unsat_rel}"),
            )
        }
        ReplyBody::Candidate(src) => {
            let (receipt, rel) = doctor::heal_for_key_locked_with_rel(
                ctx,
                key,
                opts.pilots_dir.as_deref(),
                &lock,
                Candidate {
                    src,
                    binding: parsed.binding.clone(),
                },
                opts.seed,
                policy,
            )?;
            let consumed = receipt.verdict == Verdict::Accepted
                || matches!(receipt.stage.as_str(), "g1" | "g2" | "g3" | "g4");
            let mut restaged: Option<String> = None;
            let mut diag = receipt.diagnostic.clone();
            if receipt.verdict == Verdict::Rejected
                && matches!(receipt.stage.as_str(), "g1" | "g2" | "g3" | "g4")
            {
                match doctor::restage_after_for_key_locked(
                    ctx,
                    key,
                    opts.pilots_dir.as_deref(),
                    &lock,
                    &receipt,
                ) {
                    Ok(Some(dir)) => {
                        restaged = state_rel_from_dir(&pstate, &dir);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        diag.push_str(&format!(" | auto-restage failed: {}", e.code.as_str()));
                    }
                }
            }
            let cur_bank = BankCore::load_locked(ctx, key, opts.pilots_dir.as_deref(), &lock)?;
            let cur_gen = cur_bank.head().r#gen;
            let acc_sha = if receipt.verdict == Verdict::Accepted {
                Some(cur_bank.active_info().wasm_sha256.clone())
            } else {
                None
            };
            let verdict_str = match receipt.verdict {
                Verdict::Accepted => "ACCEPTED",
                Verdict::Rejected => "REJECTED",
            };
            (
                verdict_str.to_string(),
                "candidate".to_string(),
                receipt.error_code,
                consumed,
                cur_gen,
                acc_sha,
                Some(receipt),
                Some(rel),
                restaged,
                diag,
            )
        }
    };

    // V2-S2-10: two-phase commit when ACCEPTED + `--with-witness`:
    // persist interim `witness_pending: true` before releasing lock, run Witness, then write final
    // archive + completed `IngestedRecord` with updated `current_gen`, `witness`, and `restaged_rel`.
    if verdict == "ACCEPTED" && opts.with_witness {
        let pending_rec = IngestedRecord {
            ts: fsx::utc_now_rfc3339(),
            op_id: op_id.clone(),
            entry_id: entry_id.clone(),
            pilot: key.name().to_string(),
            filename: filename.to_string(),
            raw_sha256: raw_sha256.clone(),
            body_kind,
            verdict: verdict.clone(),
            error_code,
            attempt_consumed,
            base_gen,
            current_gen,
            receipt_rel,
            restaged_rel,
            archived_receipt_rel: None,
            detail: truncate_utf8_bytes(&full_detail, MAX_INGESTED_DETAIL_BYTES),
            witness_pending: true,
            accepted_wasm_sha,
            witness: None,
            heal_verdict: Some(verdict),
            witness_status: Some("PENDING".to_string()),
            archive_pending: opts.archive_mode == ArchiveMode::Move,
        };
        append_ingested_record(ctx, key, &lock, &pending_rec)?;
        drop(lock);
        return complete_pending_witness(
            ctx,
            &inbox_canon,
            key,
            filename,
            entry_id,
            op_id,
            &raw_sha256,
            pending_rec,
            receipt_opt,
            full_detail,
            opts,
        );
    }

    let mut rec = IngestedRecord {
        ts: fsx::utc_now_rfc3339(),
        op_id: op_id.clone(),
        entry_id: entry_id.clone(),
        pilot: key.name().to_string(),
        filename: filename.to_string(),
        raw_sha256: raw_sha256.clone(),
        body_kind,
        verdict: verdict.clone(),
        error_code,
        attempt_consumed,
        base_gen,
        current_gen,
        receipt_rel: receipt_rel.clone(),
        restaged_rel: restaged_rel.clone(),
        archived_receipt_rel: None,
        detail: truncate_utf8_bytes(&full_detail, MAX_INGESTED_DETAIL_BYTES),
        witness_pending: false,
        accepted_wasm_sha,
        witness: None,
        heal_verdict: Some(verdict.clone()),
        witness_status: None,
        archive_pending: opts.archive_mode == ArchiveMode::Move,
    };
    // Persist durable op_id dedup record BEFORE writing optional dot-archive receipt so archive
    // I/O failure can never lose deduplication state after bank mutation.
    append_ingested_record(ctx, key, &lock, &rec)?;
    let archived_rel =
        write_dot_archive_receipt(ctx, key, &lock, &rec, &full_detail, receipt_opt.as_ref())?;
    rec.archived_receipt_rel = Some(archived_rel.clone());
    let _ = replace_last_ingested_record(ctx, key, &lock, &rec);
    drop(lock);

    let moved_to_name = if opts.archive_mode == ArchiveMode::Move {
        let moved = archive_move_inbox_file(&inbox_canon, filename, &raw_sha256)?;
        rec.archive_pending = false;
        if let Ok(upd_lock) = fsx::lock_key_existing(&ctx.state, key) {
            let _ = replace_last_ingested_record(ctx, key, &upd_lock, &rec);
        }
        Some(moved)
    } else {
        None
    };

    Ok(IngestOutcome {
        pilot: key.name().to_string(),
        filename: filename.to_string(),
        entry_id,
        op_id,
        verdict: verdict.clone(),
        deduplicated: false,
        error_code,
        attempt_consumed,
        base_gen,
        current_gen,
        receipt: receipt_opt,
        receipt_rel,
        restaged_rel,
        witness: None,
        archived_receipt_rel: Some(archived_rel),
        moved_to_name,
        detail: full_detail,
        heal_verdict: Some(verdict),
        witness_status: None,
        archive_pending: false,
    })
}

/// One-shot ingestion over `inbox_dir` (either a specific `--entry` or all matching entries).
pub fn ingest_once(
    ctx: &Ctx,
    inbox_dir: &Path,
    key_filter: Option<&PilotKey>,
    entry_filter: Option<&str>,
    opts: &IngestOpts,
) -> SbResult<Vec<IngestOutcome>> {
    if let Some(fname) = entry_filter {
        let matched = match_inbox_filename(fname, opts.pilots_dir.as_deref()).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrBadName,
                format!("inbox entry '{fname}' does not match <pilot>.md or <pilot>__<tag>.md"),
            )
        })?;
        if let Some(filter) = key_filter
            && &matched != filter
        {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "inbox entry '{fname}' belongs to pilot '{}', not '{}'",
                    matched, filter
                ),
            ));
        }
        let outcome = ingest_entry(ctx, inbox_dir, &matched, fname, None, opts)?;
        return Ok(vec![outcome]);
    }

    let scan = scan_inbox_detailed(ctx, inbox_dir, key_filter, opts.pilots_dir.as_deref())?;
    if scan.truncated {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            format!(
                "inbox scan truncated (exceeded {} dir entries or {} .md items; {} skipped); move/clean old files or pass --entry <file>",
                MAX_SCAN_DIR_ENTRIES, MAX_SCAN_MD_ITEMS, scan.skipped_count
            ),
        ));
    }
    let entries = scan.entries;
    let mut outcomes = Vec::new();
    for ent in entries {
        if ent.kind == "malformed" {
            continue;
        }
        let key = PilotKey::parse(&ent.pilot, opts.pilots_dir.as_deref())?;
        let resume_pending_witness = opts.with_witness
            && !ent.already_ingested
            && load_ingested_records(ctx, &key).ok().is_some_and(|recs| {
                let mut by_op: HashMap<String, (String, bool)> = HashMap::new();
                for r in recs {
                    by_op.insert(r.op_id, (r.entry_id, r.witness_pending));
                }
                by_op
                    .values()
                    .any(|(eid, pending)| *pending && eid == &ent.entry_id)
            });
        if !ent.already_ingested && !ent.binding_matches_head && !resume_pending_witness {
            continue;
        }
        match ingest_entry(ctx, inbox_dir, &key, &ent.name, Some(&ent.entry_id), opts) {
            Ok(outcome) => outcomes.push(outcome),
            Err(e)
                if matches!(
                    e.code,
                    ErrCode::ErrStaleIncident | ErrCode::ErrBindingMismatch
                ) =>
            {
                // Skip entries whose binding became stale mid-batch (e.g., an earlier entry bumped gen).
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(outcomes)
}

fn has_standalone_sentinel(content: &str) -> bool {
    let norm = content.replace("\r\n", "\n");
    if norm.contains('\r') {
        return false;
    }
    let text = norm.strip_prefix('\u{feff}').unwrap_or(&norm);
    text.split('\n')
        .rev()
        .find(|l| !l.trim().is_empty())
        .is_some_and(|last| last.trim_end() == SENTINEL)
}

fn file_mtime_ns(path: &Path) -> u128 {
    fs::symlink_metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileSample {
    len: u64,
    mtime_ns: u128,
    sha256: String,
}

struct WatchTrack {
    first_seen: Instant,
    last_sample: FileSample,
    stable_since: Instant,
    seen_count: u32,
    handled_sha: Option<String>,
    next_retry_at: Option<Instant>,
    locked_reported_sha: Option<String>,
}

fn push_bounded<T>(vec: &mut Vec<T>, item: T, bounded: bool) {
    if bounded && vec.len() >= MAX_WATCH_REPORT_HISTORY {
        vec.remove(0);
    }
    vec.push(item);
}

/// Debounced inbox watcher (`--watch [--interval-ms 1000] [--max-ticks N]`, SPEC-V2.md §3.2).
/// Delegates to `watch_loop_with_sink` with no-op streaming sinks.
pub fn watch_loop(
    ctx: &Ctx,
    inbox_dir: &Path,
    key_filter: Option<&PilotKey>,
    opts: &WatchOpts,
) -> SbResult<WatchReport> {
    watch_loop_with_sink(ctx, inbox_dir, key_filter, opts, |_| {}, |_| {})
}

/// Streaming debounced inbox watcher (`V2-S2-13..16`):
/// - Per-file `read_start` / `read_end` debounce timestamps (`read_start - stable_since >= debounce_ms`,
///   >=2 identical `(len, mtime, sha256)` reads, and fresh `first_seen` reset when a previously
///   > handled file receives new content in `keep` mode).
/// - Transient `ErrLocked` retries after bounded backoff without permanently skipping the file or
///   spamming duplicate errors.
/// - Retains `tracker` across ALL matching entries within the 256-entry scan and rotates through
///   64-entry pages per tick so file #65..#256 is never starved under `--archive-mode keep`.
/// - Streams outcomes/errors immediately to callbacks and bounds `WatchReport` history to
///   `MAX_WATCH_REPORT_HISTORY` (256) when `max_ticks.is_none()` (indefinite mode), while keeping
///   full collection for finite `max_ticks: Some(...)`.
pub fn watch_loop_with_sink<FO, FE>(
    ctx: &Ctx,
    inbox_dir: &Path,
    key_filter: Option<&PilotKey>,
    opts: &WatchOpts,
    on_outcome: FO,
    on_error: FE,
) -> SbResult<WatchReport>
where
    FO: FnMut(&IngestOutcome),
    FE: FnMut(&WatchErrorItem),
{
    watch_loop_until(
        ctx,
        inbox_dir,
        key_filter,
        opts,
        on_outcome,
        on_error,
        || false,
    )
}

/// Like `watch_loop_with_sink` with an explicit cooperative stop predicate `should_stop`
/// (supports clean shutdown and empirical testing of indefinite `max_ticks: None` mode).
pub fn watch_loop_until<FO, FE, FS>(
    ctx: &Ctx,
    inbox_dir: &Path,
    key_filter: Option<&PilotKey>,
    opts: &WatchOpts,
    mut on_outcome: FO,
    mut on_error: FE,
    mut should_stop: FS,
) -> SbResult<WatchReport>
where
    FO: FnMut(&IngestOutcome),
    FE: FnMut(&WatchErrorItem),
    FS: FnMut() -> bool,
{
    fsx::validate_path_allow_verbatim_disk(inbox_dir)?;
    let inbox_canon = fsx::canonicalize_no_reparse(inbox_dir)?;
    if !inbox_canon.is_dir() {
        return Err(SbError::new(
            ErrCode::ErrIo,
            "inbox directory does not exist or is not a directory",
        ));
    }

    let bounded_history = opts.max_ticks.is_none();
    let mut report = WatchReport {
        ticks: 0,
        outcomes: Vec::new(),
        errors: Vec::new(),
        total_outcomes: 0,
        total_errors: 0,
    };
    let mut tracker: HashMap<String, WatchTrack> = HashMap::new();
    let mut read_err_reported: HashMap<String, (u64, u128)> = HashMap::new();
    let mut page_offset: usize = 0;
    let debounce = Duration::from_millis(opts.debounce_ms);
    let grace = Duration::from_millis(opts.grace_ms);
    let interval = Duration::from_millis(opts.interval_ms.max(10));
    let lock_backoff = Duration::from_millis(opts.interval_ms.clamp(50, 1_000));

    loop {
        if should_stop() {
            break;
        }
        if let Some(max) = opts.max_ticks
            && report.ticks >= max
        {
            break;
        }

        fsx::check_no_reparse(&inbox_canon)?;
        let mut seen_all: Vec<(String, PilotKey)> = Vec::new();
        let rd = fs::read_dir(&inbox_canon)?;
        for (idx, ent_res) in rd.enumerate() {
            if idx >= MAX_SCAN_DIR_ENTRIES {
                break;
            }
            let Ok(ent) = ent_res else {
                continue;
            };
            let fname_os = ent.file_name();
            let Some(fname) = fname_os.to_str() else {
                continue;
            };
            let Some(key) = match_inbox_filename(fname, opts.ingest.pilots_dir.as_deref()) else {
                continue;
            };
            if let Some(filter) = key_filter
                && &key != filter
            {
                continue;
            }
            seen_all.push((fname.to_string(), key));
        }
        seen_all.sort_by(|a, b| a.0.cmp(&b.0));

        // V2-S2-15: retain tracker state across ALL present entries (up to 256), not just 1 page.
        let present_names: HashSet<String> = seen_all.iter().map(|(n, _)| n.clone()).collect();
        tracker.retain(|k, _| present_names.contains(k));
        read_err_reported.retain(|k, _| present_names.contains(k));

        // V2-S2-15: rotate through pages of up to 64 entries per tick so #65..#256 are never starved.
        let page: Vec<(String, PilotKey)> = if seen_all.is_empty() {
            page_offset = 0;
            Vec::new()
        } else if seen_all.len() <= MAX_SCAN_MD_ITEMS {
            page_offset = 0;
            seen_all
        } else {
            let total = seen_all.len();
            let start = page_offset % total;
            let mut slice = Vec::with_capacity(MAX_SCAN_MD_ITEMS);
            for offset in 0..MAX_SCAN_MD_ITEMS {
                slice.push(seen_all[(start + offset) % total].clone());
            }
            page_offset = (start + MAX_SCAN_MD_ITEMS) % total;
            slice
        };

        for (fname, key) in page {
            // V2-S2-13: capture per-file read_start / read_end timestamps individually.
            let read_start = Instant::now();
            let content = match read_inbox_file_bounded(&inbox_canon, &fname, MAX_INBOX_FILE_BYTES)
            {
                Ok(c) => {
                    read_err_reported.remove(&fname);
                    c
                }
                Err(e) if matches!(e.code, ErrCode::ErrReparsePoint | ErrCode::ErrTampered) => {
                    return Err(e);
                }
                Err(e)
                    if matches!(
                        e.code,
                        ErrCode::ErrSourceTooLarge
                            | ErrCode::ErrSourceEncoding
                            | ErrCode::ErrBadName
                    ) =>
                {
                    let fpath = inbox_canon.join(&fname);
                    let len = fs::symlink_metadata(&fpath).map(|m| m.len()).unwrap_or(0);
                    let fp = (len, file_mtime_ns(&fpath));
                    if read_err_reported.get(&fname) != Some(&fp) {
                        read_err_reported.insert(fname.clone(), fp);
                        let err_item = WatchErrorItem {
                            filename: fname,
                            pilot: key.name().to_string(),
                            error_code: e.code,
                            detail: e.detail,
                        };
                        on_error(&err_item);
                        report.total_errors = report.total_errors.saturating_add(1);
                        push_bounded(&mut report.errors, err_item, bounded_history);
                    }
                    continue;
                }
                Err(_) => continue,
            };

            let raw_bytes = content.as_bytes();
            let sample = FileSample {
                len: raw_bytes.len() as u64,
                mtime_ns: file_mtime_ns(&inbox_canon.join(&fname)),
                sha256: abi::sha256_hex(raw_bytes),
            };
            let sentinel_ok = has_standalone_sentinel(&content);
            let read_end = Instant::now();

            let entry = match tracker.get_mut(&fname) {
                Some(e) => {
                    if e.handled_sha.as_deref() == Some(sample.sha256.as_str()) {
                        continue;
                    }
                    if e.last_sample != sample {
                        // V2-S2-13: when a previously handled file receives new content in keep
                        // mode, start BOTH the grace window and stability window afresh.
                        // When an unhandled incomplete file mutates, keep `first_seen` anchored.
                        if e.handled_sha.is_some() {
                            e.first_seen = read_end;
                        }
                        e.last_sample = sample;
                        e.stable_since = read_end;
                        e.seen_count = 1;
                        e.handled_sha = None;
                        e.next_retry_at = None;
                        e.locked_reported_sha = None;
                        continue;
                    }
                    e.seen_count = e.seen_count.saturating_add(1);
                    e
                }
                None => {
                    tracker.insert(
                        fname.clone(),
                        WatchTrack {
                            first_seen: read_end,
                            last_sample: sample,
                            stable_since: read_end,
                            seen_count: 1,
                            handled_sha: None,
                            next_retry_at: None,
                            locked_reported_sha: None,
                        },
                    );
                    continue;
                }
            };

            let stable_for = read_start.saturating_duration_since(entry.stable_since);
            if entry.seen_count < 2 || stable_for < debounce {
                continue;
            }
            if entry.next_retry_at.is_some_and(|t| read_start < t) {
                continue;
            }

            if sentinel_ok {
                let expected_eid = compute_entry_id(&inbox_canon, &fname, raw_bytes);
                match ingest_entry(
                    ctx,
                    &inbox_canon,
                    &key,
                    &fname,
                    Some(&expected_eid),
                    &opts.ingest,
                ) {
                    Ok(outcome) => {
                        entry.handled_sha = Some(sample.sha256);
                        entry.next_retry_at = None;
                        entry.locked_reported_sha = None;
                        on_outcome(&outcome);
                        report.total_outcomes = report.total_outcomes.saturating_add(1);
                        push_bounded(&mut report.outcomes, outcome, bounded_history);
                    }
                    Err(e) if matches!(e.code, ErrCode::ErrReparsePoint | ErrCode::ErrTampered) => {
                        return Err(e);
                    }
                    // Transient lock/busy or witness/oracle outages must NOT mark `handled_sha`;
                    // retry after backoff and deduplicate error emission per `(fname, sha)`.
                    Err(e)
                        if matches!(e.code, ErrCode::ErrLocked | ErrCode::ErrBusy)
                            || (matches!(e.code, ErrCode::ErrOracleMismatch | ErrCode::ErrIo)
                                && (opts.ingest.with_witness
                                    || e.detail.contains("oracle_unavailable"))) =>
                    {
                        entry.next_retry_at = Some(Instant::now() + lock_backoff);
                        if entry.locked_reported_sha.as_deref() != Some(sample.sha256.as_str()) {
                            entry.locked_reported_sha = Some(sample.sha256);
                            let err_item = WatchErrorItem {
                                filename: fname,
                                pilot: key.name().to_string(),
                                error_code: e.code,
                                detail: e.detail,
                            };
                            on_error(&err_item);
                            report.total_errors = report.total_errors.saturating_add(1);
                            push_bounded(&mut report.errors, err_item, bounded_history);
                        }
                    }
                    Err(e) => {
                        entry.handled_sha = Some(sample.sha256);
                        entry.next_retry_at = None;
                        let err_item = WatchErrorItem {
                            filename: fname,
                            pilot: key.name().to_string(),
                            error_code: e.code,
                            detail: e.detail,
                        };
                        on_error(&err_item);
                        report.total_errors = report.total_errors.saturating_add(1);
                        push_bounded(&mut report.errors, err_item, bounded_history);
                    }
                }
            } else if read_start.saturating_duration_since(entry.first_seen) >= grace {
                entry.handled_sha = Some(sample.sha256);
                let err_item = WatchErrorItem {
                    filename: fname,
                    pilot: key.name().to_string(),
                    error_code: ErrCode::ErrDotReplyMalformed,
                    detail: "missing standalone END_OF_REPORT sentinel after grace timeout".into(),
                };
                on_error(&err_item);
                report.total_errors = report.total_errors.saturating_add(1);
                push_bounded(&mut report.errors, err_item, bounded_history);
            }
        }

        report.ticks += 1;
        if should_stop() {
            break;
        }
        if let Some(max) = opts.max_ticks
            && report.ticks >= max
        {
            break;
        }
        thread::sleep(interval);
    }

    Ok(report)
}
// END_BLOCK_INGEST_AND_WATCH
