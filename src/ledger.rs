// START_MODULE_CONTRACT
// Module: M-LEDGER
// Purpose: Append-only hash-chained `ledger.jsonl` WAL (SPEC.md §3.4, §5.3).
//   Every line commits to the SHA-256 of the preceding raw line bytes (without `\n`),
//   enforces strictly monotonic `gen` on active-changing events and constant `gen` on
//   non-active events, fails closed (`ERR_LEDGER_INTEGRITY`, exit 3) on any corruption
//   or torn tail, and supports explicit torn-tail repair (`--repair-torn-tail`).
// Scope: LedgerEntry serde model, chain verification, locked append, torn-tail repair.
// Depends: M-ERROR, M-ABI, M-FSX, M-PILOT, M-SCHEMA, M-BANK
// Links: R-SEC-LEDGER.hash-chain, R-SEC-LEDGER.gen-strict, R-LEDGER.append-only, R-LEDGER.torn-tail-fail-closed, R-FAILCLOSED.chain-break
// Keywords: ledger.jsonl, hash chain, prev, torn tail, repair, gen monotonicity, WAL
// END_MODULE_CONTRACT
// START_MODULE_MAP
// LedgerEntry              exact §5.3 compact JSONL record (frozen v1 PilotId)
// KeyLedgerEntry           PilotKey ledger record with 100% identical §5.3 JSON wire format
// GENESIS_PREV             64 zero hex characters for seq 1
// MAX_LEDGER_BYTES / LINES pre-read caps (32 MiB / 65536 lines)
// is_valid_event           validates the closed set of ledger event names
// is_gen_bumping           true for active-changing events (init, swap, rollback, fault_inject)
// verify_bytes[_for_key]   pure verification of raw ledger.jsonl bytes -> (entries, ledger_tip)
// read_verified[_for_key]  reads and verifies ledger.jsonl, returning all entries
// read_verified[_for_key]_with_tip  reads and verifies ledger.jsonl, returning (entries, tip_sha256)
// append[_for_key]         verifies lock + chain, fills v/seq/prev/ts, checks gen rule, syncs line
// repair_torn_tail[_for_key] truncates ONLY a final unterminated line and logs a `repair` event
// END_MODULE_MAP

use std::io::Write;
use std::path::Path;

use crate::abi;
use crate::bank::BankPos;
use crate::custom::PilotKey;
use crate::error::{ErrCode, SbError, SbResult};
use crate::fsx::{self, PilotLockRef, StateLock};
use crate::pilot::PilotId;
use crate::schema::{Actor, GateMarks};

/// Genesis `prev` value for `seq == 1` (SPEC.md §3.4).
pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Read-only ledger pre-read byte cap (32 MiB, SPEC-V2.md §2.1).
pub const MAX_LEDGER_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum ledger line count cap (SPEC-V2.md §2.1).
pub const MAX_LEDGER_LINES: usize = 65_536;

/// Exact §5.3 compact JSONL ledger line (fixed field order, no skipped fields).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LedgerEntry {
    #[serde(default)]
    pub v: u32,
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub ts: String,
    pub pilot: PilotId,
    pub event: String,
    pub actor: Actor,
    #[serde(rename = "gen")]
    pub r#gen: u64,
    pub active: BankPos,
    #[serde(default)]
    pub a_sha: Option<String>,
    #[serde(default)]
    pub b_sha: Option<String>,
    #[serde(default)]
    pub cand_sha: Option<String>,
    #[serde(default)]
    pub spec_sha: String,
    #[serde(default)]
    pub attempt: u32,
    #[serde(default)]
    pub gates: Option<GateMarks>,
    #[serde(default)]
    pub seed: Option<String>,
    #[serde(default)]
    pub receipt: Option<String>,
    #[serde(default)]
    pub promoted_count: u64,
    #[serde(default)]
    pub hidden_commit: Option<String>,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub prev: String,
}

/// PilotKey ledger record sharing the EXACT §5.3 JSON wire format as `LedgerEntry`
/// (`PilotKey` serializes transparently as a pilot slug string).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeyLedgerEntry {
    #[serde(default)]
    pub v: u32,
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub ts: String,
    pub pilot: PilotKey,
    pub event: String,
    pub actor: Actor,
    #[serde(rename = "gen")]
    pub r#gen: u64,
    pub active: BankPos,
    #[serde(default)]
    pub a_sha: Option<String>,
    #[serde(default)]
    pub b_sha: Option<String>,
    #[serde(default)]
    pub cand_sha: Option<String>,
    #[serde(default)]
    pub spec_sha: String,
    #[serde(default)]
    pub attempt: u32,
    #[serde(default)]
    pub gates: Option<GateMarks>,
    #[serde(default)]
    pub seed: Option<String>,
    #[serde(default)]
    pub receipt: Option<String>,
    #[serde(default)]
    pub promoted_count: u64,
    #[serde(default)]
    pub hidden_commit: Option<String>,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub prev: String,
}

impl From<LedgerEntry> for KeyLedgerEntry {
    fn from(e: LedgerEntry) -> Self {
        KeyLedgerEntry {
            v: e.v,
            seq: e.seq,
            ts: e.ts,
            pilot: PilotKey::Builtin(e.pilot),
            event: e.event,
            actor: e.actor,
            r#gen: e.r#gen,
            active: e.active,
            a_sha: e.a_sha,
            b_sha: e.b_sha,
            cand_sha: e.cand_sha,
            spec_sha: e.spec_sha,
            attempt: e.attempt,
            gates: e.gates,
            seed: e.seed,
            receipt: e.receipt,
            promoted_count: e.promoted_count,
            hidden_commit: e.hidden_commit,
            detail: e.detail,
            prev: e.prev,
        }
    }
}

impl TryFrom<KeyLedgerEntry> for LedgerEntry {
    type Error = SbError;

    fn try_from(e: KeyLedgerEntry) -> SbResult<Self> {
        let pilot = e.pilot.as_builtin().ok_or_else(|| {
            SbError::new(
                ErrCode::ErrUnknownPilot,
                format!(
                    "cannot convert custom pilot '{}' ledger entry to v1 PilotId",
                    e.pilot
                ),
            )
        })?;
        Ok(LedgerEntry {
            v: e.v,
            seq: e.seq,
            ts: e.ts,
            pilot,
            event: e.event,
            actor: e.actor,
            r#gen: e.r#gen,
            active: e.active,
            a_sha: e.a_sha,
            b_sha: e.b_sha,
            cand_sha: e.cand_sha,
            spec_sha: e.spec_sha,
            attempt: e.attempt,
            gates: e.gates,
            seed: e.seed,
            receipt: e.receipt,
            promoted_count: e.promoted_count,
            hidden_commit: e.hidden_commit,
            detail: e.detail,
            prev: e.prev,
        })
    }
}

// START_BLOCK_EVENT_RULES
/// Closed set of valid ledger event names (including non-quarantining `oracle_degrade`).
pub fn is_valid_event(event: &str) -> bool {
    matches!(
        event,
        "init"
            | "fault_inject"
            | "stage"
            | "heal_reject"
            | "swap"
            | "canary_pass"
            | "canary_fail"
            | "rollback"
            | "witness_clean"
            | "witness_hit"
            | "attack_reject"
            | "repair"
            | "oracle_degrade"
    )
}

/// Active-changing events that MUST strictly bump `gen = max_gen + 1` (§3.4).
pub fn is_gen_bumping(event: &str) -> bool {
    matches!(event, "init" | "swap" | "rollback" | "fault_inject")
}

fn sanitize_detail(detail: &str) -> String {
    detail
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .take(200)
        .collect()
}

fn validate_optional_sha(label: &str, v: &Option<String>, seq: u64) -> SbResult<()> {
    if let Some(s) = v
        && !fsx::is_valid_sha256_hex(s)
    {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            format!("seq {}: invalid {} sha256", seq, label),
        ));
    }
    Ok(())
}

/// Enforces `MAX_LEDGER_LINES` (65,536) and `MAX_LEDGER_BYTES` (32 MiB) BEFORE writing so an
/// append or torn-tail repair can never produce a ledger unreadable by `Bank::load_readonly` (V2-S2-07).
fn check_ledger_write_limits(existing_bytes: u64, add_bytes: u64, new_seq: u64) -> SbResult<()> {
    if new_seq > MAX_LEDGER_LINES as u64 {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            format!(
                "ledger seq {} would exceed maximum {} lines",
                new_seq, MAX_LEDGER_LINES
            ),
        ));
    }
    let total = existing_bytes
        .checked_add(add_bytes)
        .ok_or_else(|| SbError::new(ErrCode::ErrLedgerIntegrity, "ledger byte size overflow"))?;
    if total > MAX_LEDGER_BYTES {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            format!(
                "ledger size {} would exceed maximum {} bytes",
                total, MAX_LEDGER_BYTES
            ),
        ));
    }
    Ok(())
}

fn read_existing_ledger_bounded(path: &Path) -> SbResult<Option<Vec<u8>>> {
    fsx::read_file_bounded_opt(path, MAX_LEDGER_BYTES).map_err(|e| {
        if e.code == ErrCode::ErrSourceTooLarge {
            SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!(
                    "ledger {} exceeds maximum {} bytes",
                    path.display(),
                    MAX_LEDGER_BYTES
                ),
            )
        } else {
            e
        }
    })
}
// END_BLOCK_EVENT_RULES

// START_BLOCK_VERIFY
// START_CONTRACT: verify_bytes
// Purpose: Strictly verify raw `ledger.jsonl` bytes: trailing LF (no torn tail), no CRLF/empty
//   lines, valid JSON matching §5.3, unbroken SHA-256 hash chain over raw line bytes without `\n`,
//   monotonic 1-based `seq`, consistent pilot, and strict `gen` transition rules.
// Inputs: raw - exact bytes read from `ledger.jsonl`.
// Outputs: Ok((entries, ledger_tip_sha256)) or Err(ErrLedgerIntegrity).
// Side effects: None (pure).
// END_CONTRACT
pub fn verify_bytes(raw: &[u8]) -> SbResult<(Vec<LedgerEntry>, String)> {
    if raw.is_empty() {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "ledger is empty (0 bytes)",
        ));
    }
    if (raw.len() as u64) > MAX_LEDGER_BYTES {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            format!(
                "ledger size {} exceeds maximum {} bytes",
                raw.len(),
                MAX_LEDGER_BYTES
            ),
        ));
    }
    if !raw.ends_with(b"\n") {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "ledger has torn tail (missing trailing newline)",
        ));
    }

    let body = &raw[..raw.len() - 1];
    let mut entries = Vec::new();
    let mut expected_prev = GENESIS_PREV.to_string();
    let mut expected_pilot: Option<PilotId> = None;
    let mut max_gen: u64 = 0;

    for (expected_seq, line) in (1_u64..).zip(body.split(|&b| b == b'\n')) {
        if entries.len() >= MAX_LEDGER_LINES {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("ledger exceeds maximum {} lines", MAX_LEDGER_LINES),
            ));
        }
        if line.is_empty() {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: blank line in ledger", expected_seq),
            ));
        }
        if line.ends_with(b"\r") {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: unexpected CR in ledger line", expected_seq),
            ));
        }

        let entry: LedgerEntry = serde_json::from_slice(line).map_err(|e| {
            SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: malformed JSON: {}", expected_seq, e),
            )
        })?;

        if entry.v != 1 {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!(
                    "seq {}: unsupported schema version {}",
                    expected_seq, entry.v
                ),
            ));
        }
        if entry.seq != expected_seq {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!(
                    "seq mismatch: expected {}, found {}",
                    expected_seq, entry.seq
                ),
            ));
        }
        if entry.ts.is_empty() {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: missing timestamp", expected_seq),
            ));
        }
        if !is_valid_event(&entry.event) {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: unknown event '{}'", expected_seq, entry.event),
            ));
        }
        if entry.prev != expected_prev {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!(
                    "seq {}: hash chain break (expected prev {}, found {})",
                    expected_seq, expected_prev, entry.prev
                ),
            ));
        }
        if !fsx::is_valid_sha256_hex(&entry.spec_sha) {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: invalid spec_sha", expected_seq),
            ));
        }
        validate_optional_sha("a_sha", &entry.a_sha, expected_seq)?;
        validate_optional_sha("b_sha", &entry.b_sha, expected_seq)?;
        validate_optional_sha("cand_sha", &entry.cand_sha, expected_seq)?;
        validate_optional_sha("hidden_commit", &entry.hidden_commit, expected_seq)?;

        if expected_seq == 1 {
            if entry.event != "init" {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("seq 1 must be 'init', found '{}'", entry.event),
                ));
            }
            if entry.r#gen != 1 {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("seq 1 init must have gen 1, found {}", entry.r#gen),
                ));
            }
            expected_pilot = Some(entry.pilot);
            max_gen = 1;
        } else {
            if Some(entry.pilot) != expected_pilot {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("seq {}: pilot mismatch", expected_seq),
                ));
            }
            if entry.event == "init" {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("seq {}: duplicate 'init' event", expected_seq),
                ));
            }
            if is_gen_bumping(&entry.event) {
                if entry.r#gen != max_gen.saturating_add(1) {
                    return Err(SbError::new(
                        ErrCode::ErrLedgerIntegrity,
                        format!(
                            "seq {}: event '{}' must bump gen to {}, found {}",
                            expected_seq,
                            entry.event,
                            max_gen + 1,
                            entry.r#gen
                        ),
                    ));
                }
                max_gen = entry.r#gen;
            } else if entry.r#gen != max_gen {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!(
                        "seq {}: non-active event '{}' must keep gen {}, found {}",
                        expected_seq, entry.event, max_gen, entry.r#gen
                    ),
                ));
            }
        }

        expected_prev = abi::sha256_hex(line);
        entries.push(entry);
    }

    Ok((entries, expected_prev))
}

/// Reads and verifies `ledger.jsonl` with pre-read 32 MiB cap, returning all entries and tip SHA-256.
pub fn read_verified_with_tip(path: &Path) -> SbResult<(Vec<LedgerEntry>, String)> {
    let raw = match read_existing_ledger_bounded(path)? {
        Some(b) => b,
        None => {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("ledger not found: {}", path.display()),
            ));
        }
    };
    verify_bytes(&raw)
}

/// Reads and verifies `ledger.jsonl` (SPEC.md §8 frozen signature).
pub fn read_verified(path: &Path) -> SbResult<Vec<LedgerEntry>> {
    read_verified_with_tip(path).map(|(entries, _)| entries)
}
// END_BLOCK_VERIFY

// START_BLOCK_APPEND_AND_REPAIR
fn verify_lock_covers_path(path: &Path, lock: &StateLock, pilot: PilotId) -> SbResult<()> {
    if lock.pilot() != pilot {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            format!(
                "StateLock pilot {} does not match entry pilot {}",
                lock.pilot(),
                pilot
            ),
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| SbError::new(ErrCode::ErrIo, "ledger path has no parent directory"))?;
    let canon_parent = fsx::canonicalize_no_reparse(parent)?;
    if canon_parent != lock.pilot_dir() {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            format!(
                "StateLock dir {} does not match ledger dir {}",
                lock.pilot_dir().display(),
                canon_parent.display()
            ),
        ));
    }
    Ok(())
}

// START_CONTRACT: append
// Purpose: Append one hash-chained entry to `ledger.jsonl` under `StateLock`, validating the
//   entire existing chain first, filling `v`, `seq`, `prev`, `ts`, enforcing `gen` rules,
//   and calling `sync_all` before returning the persisted entry + its tip hash.
// Inputs: path (`ledger.jsonl`), lock (`StateLock`), entry (caller-populated payload).
// Outputs: Ok((persisted_entry, new_ledger_tip_sha256)) or fail-closed error.
// Side effects: Appends one compact JSON + `\n` line to `ledger.jsonl` and fsyncs.
// END_CONTRACT
pub fn append_with_tip(
    path: &Path,
    lock: &StateLock,
    mut entry: LedgerEntry,
) -> SbResult<(LedgerEntry, String)> {
    let _ledger_guard = lock
        .ledger_mutex()
        .lock()
        .map_err(|_| SbError::new(ErrCode::ErrIo, "pilot lock ledger mutex poisoned"))?;
    fsx::check_no_reparse(path)?;
    verify_lock_covers_path(path, lock, entry.pilot)?;

    if !is_valid_event(&entry.event) {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            format!("refusing to append unknown ledger event '{}'", entry.event),
        ));
    }
    if !fsx::is_valid_sha256_hex(&entry.spec_sha) {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "refusing to append entry with invalid spec_sha",
        ));
    }
    validate_optional_sha("a_sha", &entry.a_sha, entry.seq)?;
    validate_optional_sha("b_sha", &entry.b_sha, entry.seq)?;
    validate_optional_sha("cand_sha", &entry.cand_sha, entry.seq)?;
    validate_optional_sha("hidden_commit", &entry.hidden_commit, entry.seq)?;

    let existing_raw = read_existing_ledger_bounded(path)?;
    let existing_len = existing_raw.as_ref().map(|b| b.len() as u64).unwrap_or(0);

    match existing_raw {
        Some(raw) if !raw.is_empty() => {
            let (entries, tip) = verify_bytes(&raw)?;
            let last = entries.last().ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    "verified ledger has no entries",
                )
            })?;
            if last.pilot != entry.pilot {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!(
                        "pilot mismatch on append: ledger={}, entry={}",
                        last.pilot, entry.pilot
                    ),
                ));
            }
            if entry.event == "init" {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    "cannot append 'init' to non-empty ledger",
                ));
            }
            if is_gen_bumping(&entry.event) {
                let expected_gen = last.r#gen.saturating_add(1);
                if entry.r#gen != expected_gen {
                    return Err(SbError::new(
                        ErrCode::ErrLedgerIntegrity,
                        format!(
                            "active-changing event '{}' requires gen {}, got {}",
                            entry.event, expected_gen, entry.r#gen
                        ),
                    ));
                }
            } else if entry.r#gen != last.r#gen {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!(
                        "non-active event '{}' requires current gen {}, got {}",
                        entry.event, last.r#gen, entry.r#gen
                    ),
                ));
            }
            entry.v = 1;
            entry.seq = last.seq + 1;
            entry.prev = tip;
        }
        _ => {
            if entry.event != "init" || entry.r#gen != 1 {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!(
                        "first ledger entry must be event='init' gen=1, got event='{}' gen={}",
                        entry.event, entry.r#gen
                    ),
                ));
            }
            entry.v = 1;
            entry.seq = 1;
            entry.prev = GENESIS_PREV.to_string();
        }
    }

    if entry.ts.is_empty() {
        entry.ts = fsx::utc_now_rfc3339();
    }
    entry.detail = sanitize_detail(&entry.detail);

    let line_bytes = serde_json::to_vec(&entry).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("failed to serialize ledger entry: {}", e),
        )
    })?;
    let tip = abi::sha256_hex(&line_bytes);

    let mut to_write = Vec::with_capacity(line_bytes.len() + 1);
    to_write.extend_from_slice(&line_bytes);
    to_write.push(b'\n');

    check_ledger_write_limits(existing_len, to_write.len() as u64, entry.seq)?;

    let mut file = fsx::open_append_safe(path)?;
    file.write_all(&to_write)?;
    file.sync_all()?;
    drop(file);

    Ok((entry, tip))
}

/// Appends one entry to `ledger.jsonl` (SPEC.md §8 frozen signature).
pub fn append(path: &Path, lock: &StateLock, entry: LedgerEntry) -> SbResult<LedgerEntry> {
    append_with_tip(path, lock, entry).map(|(e, _)| e)
}

/// Truncates ONLY a trailing partial line lacking `\n` after verifying all preceding lines,
/// then appends a `repair` event (`--repair-torn-tail`, SPEC.md §3.4).
/// Returns `Ok(None)` if the ledger is already clean and valid; fails closed if earlier lines are corrupt.
pub fn repair_torn_tail(path: &Path, lock: &StateLock) -> SbResult<Option<LedgerEntry>> {
    let _ledger_guard = lock
        .ledger_mutex()
        .lock()
        .map_err(|_| SbError::new(ErrCode::ErrIo, "pilot lock ledger mutex poisoned"))?;
    fsx::check_no_reparse(path)?;
    let raw = match read_existing_ledger_bounded(path)? {
        Some(b) => b,
        None => {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("ledger not found: {}", path.display()),
            ));
        }
    };

    if raw.ends_with(b"\n") {
        let _ = verify_bytes(&raw)?;
        return Ok(None);
    }

    let last_nl = raw.iter().rposition(|&b| b == b'\n').ok_or_else(|| {
        SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "cannot repair torn tail: no complete lines exist in ledger",
        )
    })?;

    let valid_prefix = &raw[..=last_nl];
    let (entries, prefix_tip) = verify_bytes(valid_prefix)?;
    let last = entries.last().ok_or_else(|| {
        SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "no valid entries before torn tail",
        )
    })?;

    verify_lock_covers_path(path, lock, last.pilot)?;
    let truncated_bytes = raw.len() - valid_prefix.len();

    // S2-09: Assemble truncation + `repair` entry into ONE verified buffer and replace atomically.
    let repair_entry = LedgerEntry {
        v: 1,
        seq: last.seq + 1,
        ts: fsx::utc_now_rfc3339(),
        pilot: last.pilot,
        event: "repair".to_string(),
        actor: Actor::Host,
        r#gen: last.r#gen,
        active: last.active,
        a_sha: last.a_sha.clone(),
        b_sha: last.b_sha.clone(),
        cand_sha: None,
        spec_sha: last.spec_sha.clone(),
        attempt: 0,
        gates: None,
        seed: None,
        receipt: None,
        promoted_count: last.promoted_count,
        hidden_commit: last.hidden_commit.clone(),
        detail: sanitize_detail(&format!(
            "repaired torn tail ({} trailing bytes truncated)",
            truncated_bytes
        )),
        prev: prefix_tip,
    };

    let repair_line = serde_json::to_vec(&repair_entry).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("failed to serialize repair ledger entry: {}", e),
        )
    })?;
    check_ledger_write_limits(
        valid_prefix.len() as u64,
        (repair_line.len() + 1) as u64,
        repair_entry.seq,
    )?;
    let mut combined = Vec::with_capacity(valid_prefix.len() + repair_line.len() + 1);
    combined.extend_from_slice(valid_prefix);
    combined.extend_from_slice(&repair_line);
    combined.push(b'\n');

    // Verify full combined chain BEFORE replacing ledger.jsonl on disk.
    let _ = verify_bytes(&combined)?;
    fsx::atomic_write(path, &combined)?;
    Ok(Some(repair_entry))
}

// START_BLOCK_PILOT_KEY_LEDGER
/// Verifies raw `ledger.jsonl` bytes for any `PilotKey` (built-in or custom), enforcing the
/// exact §5.3 hash chain, `seq`, `gen`, and `MAX_LEDGER_LINES` (65536) bounds.
pub fn verify_bytes_for_key(raw: &[u8]) -> SbResult<(Vec<KeyLedgerEntry>, String)> {
    if raw.is_empty() {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "ledger is empty (0 bytes)",
        ));
    }
    if (raw.len() as u64) > MAX_LEDGER_BYTES {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            format!(
                "ledger size {} exceeds maximum {} bytes",
                raw.len(),
                MAX_LEDGER_BYTES
            ),
        ));
    }
    if !raw.ends_with(b"\n") {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "ledger has torn tail (missing trailing newline)",
        ));
    }

    let body = &raw[..raw.len() - 1];
    let mut entries = Vec::new();
    let mut expected_prev = GENESIS_PREV.to_string();
    let mut expected_pilot: Option<PilotKey> = None;
    let mut max_gen: u64 = 0;

    for (expected_seq, line) in (1_u64..).zip(body.split(|&b| b == b'\n')) {
        if entries.len() >= MAX_LEDGER_LINES {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("ledger exceeds maximum {} lines", MAX_LEDGER_LINES),
            ));
        }
        if line.is_empty() {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: blank line in ledger", expected_seq),
            ));
        }
        if line.ends_with(b"\r") {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: unexpected CR in ledger line", expected_seq),
            ));
        }

        let entry: KeyLedgerEntry = serde_json::from_slice(line).map_err(|e| {
            SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: malformed JSON: {}", expected_seq, e),
            )
        })?;

        if entry.v != 1 {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!(
                    "seq {}: unsupported schema version {}",
                    expected_seq, entry.v
                ),
            ));
        }
        if entry.seq != expected_seq {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!(
                    "seq mismatch: expected {}, found {}",
                    expected_seq, entry.seq
                ),
            ));
        }
        if entry.ts.is_empty() {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: missing timestamp", expected_seq),
            ));
        }
        if !is_valid_event(&entry.event) {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: unknown event '{}'", expected_seq, entry.event),
            ));
        }
        if entry.prev != expected_prev {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!(
                    "seq {}: hash chain break (expected prev {}, found {})",
                    expected_seq, expected_prev, entry.prev
                ),
            ));
        }
        if !fsx::is_valid_sha256_hex(&entry.spec_sha) {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("seq {}: invalid spec_sha", expected_seq),
            ));
        }
        validate_optional_sha("a_sha", &entry.a_sha, expected_seq)?;
        validate_optional_sha("b_sha", &entry.b_sha, expected_seq)?;
        validate_optional_sha("cand_sha", &entry.cand_sha, expected_seq)?;
        validate_optional_sha("hidden_commit", &entry.hidden_commit, expected_seq)?;

        if expected_seq == 1 {
            if entry.event != "init" {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("seq 1 must be 'init', found '{}'", entry.event),
                ));
            }
            if entry.r#gen != 1 {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("seq 1 init must have gen 1, found {}", entry.r#gen),
                ));
            }
            expected_pilot = Some(entry.pilot.clone());
            max_gen = 1;
        } else {
            if expected_pilot.as_ref() != Some(&entry.pilot) {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("seq {}: pilot mismatch", expected_seq),
                ));
            }
            if entry.event == "init" {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("seq {}: duplicate 'init' event", expected_seq),
                ));
            }
            if is_gen_bumping(&entry.event) {
                if entry.r#gen != max_gen.saturating_add(1) {
                    return Err(SbError::new(
                        ErrCode::ErrLedgerIntegrity,
                        format!(
                            "seq {}: event '{}' must bump gen to {}, found {}",
                            expected_seq,
                            entry.event,
                            max_gen + 1,
                            entry.r#gen
                        ),
                    ));
                }
                max_gen = entry.r#gen;
            } else if entry.r#gen != max_gen {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!(
                        "seq {}: non-active event '{}' must keep gen {}, found {}",
                        expected_seq, entry.event, max_gen, entry.r#gen
                    ),
                ));
            }
        }

        expected_prev = abi::sha256_hex(line);
        entries.push(entry);
    }

    Ok((entries, expected_prev))
}

/// Reads and verifies `ledger.jsonl` for any `PilotKey` with pre-read 32 MiB cap.
pub fn read_verified_for_key_with_tip(path: &Path) -> SbResult<(Vec<KeyLedgerEntry>, String)> {
    let raw = match read_existing_ledger_bounded(path)? {
        Some(b) => b,
        None => {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("ledger not found: {}", path.display()),
            ));
        }
    };
    verify_bytes_for_key(&raw)
}

/// Reads and verifies `ledger.jsonl` for any `PilotKey`.
pub fn read_verified_for_key(path: &Path) -> SbResult<Vec<KeyLedgerEntry>> {
    read_verified_for_key_with_tip(path).map(|(entries, _)| entries)
}

fn verify_lock_ref_covers_path<L: PilotLockRef>(
    path: &Path,
    lock: &L,
    pilot: &PilotKey,
) -> SbResult<()> {
    if lock.pilot_name() != pilot.name() {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            format!(
                "lock pilot {} does not match entry pilot {}",
                lock.pilot_name(),
                pilot
            ),
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| SbError::new(ErrCode::ErrIo, "ledger path has no parent directory"))?;
    let canon_parent = fsx::canonicalize_no_reparse(parent)?;
    if canon_parent != lock.pilot_dir() {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            format!(
                "lock dir {} does not match ledger dir {}",
                lock.pilot_dir().display(),
                canon_parent.display()
            ),
        ));
    }
    Ok(())
}

/// Appends one hash-chained `KeyLedgerEntry` under `KeyLock` (or `StateLock`).
pub fn append_for_key_with_tip<L: PilotLockRef>(
    path: &Path,
    lock: &L,
    mut entry: KeyLedgerEntry,
) -> SbResult<(KeyLedgerEntry, String)> {
    fsx::validate_pilot_key(&entry.pilot)?;
    let _ledger_guard = lock
        .ledger_mutex()
        .lock()
        .map_err(|_| SbError::new(ErrCode::ErrIo, "pilot lock ledger mutex poisoned"))?;
    fsx::check_no_reparse(path)?;
    verify_lock_ref_covers_path(path, lock, &entry.pilot)?;

    if !is_valid_event(&entry.event) {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            format!("refusing to append unknown ledger event '{}'", entry.event),
        ));
    }
    if !fsx::is_valid_sha256_hex(&entry.spec_sha) {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "refusing to append entry with invalid spec_sha",
        ));
    }
    validate_optional_sha("a_sha", &entry.a_sha, entry.seq)?;
    validate_optional_sha("b_sha", &entry.b_sha, entry.seq)?;
    validate_optional_sha("cand_sha", &entry.cand_sha, entry.seq)?;
    validate_optional_sha("hidden_commit", &entry.hidden_commit, entry.seq)?;

    let existing_raw = read_existing_ledger_bounded(path)?;
    let existing_len = existing_raw.as_ref().map(|b| b.len() as u64).unwrap_or(0);

    match existing_raw {
        Some(raw) if !raw.is_empty() => {
            let (entries, tip) = verify_bytes_for_key(&raw)?;
            let last = entries.last().ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    "verified ledger has no entries",
                )
            })?;
            if last.pilot != entry.pilot {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!(
                        "pilot mismatch on append: ledger={}, entry={}",
                        last.pilot, entry.pilot
                    ),
                ));
            }
            if entry.event == "init" {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    "cannot append 'init' to non-empty ledger",
                ));
            }
            if is_gen_bumping(&entry.event) {
                let expected_gen = last.r#gen.saturating_add(1);
                if entry.r#gen != expected_gen {
                    return Err(SbError::new(
                        ErrCode::ErrLedgerIntegrity,
                        format!(
                            "active-changing event '{}' requires gen {}, got {}",
                            entry.event, expected_gen, entry.r#gen
                        ),
                    ));
                }
            } else if entry.r#gen != last.r#gen {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!(
                        "non-active event '{}' requires current gen {}, got {}",
                        entry.event, last.r#gen, entry.r#gen
                    ),
                ));
            }
            entry.v = 1;
            entry.seq = last.seq + 1;
            entry.prev = tip;
        }
        _ => {
            if entry.event != "init" || entry.r#gen != 1 {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!(
                        "first ledger entry must be event='init' gen=1, got event='{}' gen={}",
                        entry.event, entry.r#gen
                    ),
                ));
            }
            entry.v = 1;
            entry.seq = 1;
            entry.prev = GENESIS_PREV.to_string();
        }
    }

    if entry.ts.is_empty() {
        entry.ts = fsx::utc_now_rfc3339();
    }
    entry.detail = sanitize_detail(&entry.detail);

    let line_bytes = serde_json::to_vec(&entry).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("failed to serialize ledger entry: {}", e),
        )
    })?;
    let tip = abi::sha256_hex(&line_bytes);

    let mut to_write = Vec::with_capacity(line_bytes.len() + 1);
    to_write.extend_from_slice(&line_bytes);
    to_write.push(b'\n');

    check_ledger_write_limits(existing_len, to_write.len() as u64, entry.seq)?;

    let mut file = fsx::open_append_safe(path)?;
    file.write_all(&to_write)?;
    file.sync_all()?;
    drop(file);

    Ok((entry, tip))
}

pub fn append_for_key<L: PilotLockRef>(
    path: &Path,
    lock: &L,
    entry: KeyLedgerEntry,
) -> SbResult<KeyLedgerEntry> {
    append_for_key_with_tip(path, lock, entry).map(|(e, _)| e)
}

/// Repairs ONLY a trailing partial line lacking `\n` for any `PilotKey` under lock.
pub fn repair_torn_tail_for_key<L: PilotLockRef>(
    path: &Path,
    lock: &L,
) -> SbResult<Option<KeyLedgerEntry>> {
    let _ledger_guard = lock
        .ledger_mutex()
        .lock()
        .map_err(|_| SbError::new(ErrCode::ErrIo, "pilot lock ledger mutex poisoned"))?;
    let raw = match read_existing_ledger_bounded(path)? {
        Some(b) => b,
        None => {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("ledger not found: {}", path.display()),
            ));
        }
    };

    if raw.ends_with(b"\n") {
        let _ = verify_bytes_for_key(&raw)?;
        return Ok(None);
    }

    let last_nl = raw.iter().rposition(|&b| b == b'\n').ok_or_else(|| {
        SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "cannot repair torn tail: no complete lines exist in ledger",
        )
    })?;

    let valid_prefix = &raw[..=last_nl];
    let (entries, prefix_tip) = verify_bytes_for_key(valid_prefix)?;
    let last = entries.last().ok_or_else(|| {
        SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "no valid entries before torn tail",
        )
    })?;

    verify_lock_ref_covers_path(path, lock, &last.pilot)?;
    let truncated_bytes = raw.len() - valid_prefix.len();

    let repair_entry = KeyLedgerEntry {
        v: 1,
        seq: last.seq + 1,
        ts: fsx::utc_now_rfc3339(),
        pilot: last.pilot.clone(),
        event: "repair".to_string(),
        actor: Actor::Host,
        r#gen: last.r#gen,
        active: last.active,
        a_sha: last.a_sha.clone(),
        b_sha: last.b_sha.clone(),
        cand_sha: None,
        spec_sha: last.spec_sha.clone(),
        attempt: 0,
        gates: None,
        seed: None,
        receipt: None,
        promoted_count: last.promoted_count,
        hidden_commit: last.hidden_commit.clone(),
        detail: sanitize_detail(&format!(
            "repaired torn tail ({} trailing bytes truncated)",
            truncated_bytes
        )),
        prev: prefix_tip,
    };

    let repair_line = serde_json::to_vec(&repair_entry).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("failed to serialize repair ledger entry: {}", e),
        )
    })?;
    check_ledger_write_limits(
        valid_prefix.len() as u64,
        (repair_line.len() + 1) as u64,
        repair_entry.seq,
    )?;
    let mut combined = Vec::with_capacity(valid_prefix.len() + repair_line.len() + 1);
    combined.extend_from_slice(valid_prefix);
    combined.extend_from_slice(&repair_line);
    combined.push(b'\n');

    let _ = verify_bytes_for_key(&combined)?;
    fsx::atomic_write(path, &combined)?;
    Ok(Some(repair_entry))
}
// END_BLOCK_PILOT_KEY_LEDGER
// END_BLOCK_APPEND_AND_REPAIR
