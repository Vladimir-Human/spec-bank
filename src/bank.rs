// START_MODULE_CONTRACT
// Module: M-BANK
// Purpose: Dual-bank (A/B) content-addressed WASM bank manager, RwLock-guarded Arc `LiveBank`
//   snapshot with lock-free WASM execution, ledger-replayed `Head` reconciliation with crash
//   recovery and fail-closed tamper detection, full SHA-256 + CRC32 re-verification of BOTH banks
//   on load/swap/rollback, CAS validation, quarantine enforcement, and `spec_sha` / `hidden_commit`
//   calculation.
// Scope: Ctx, Bank, LiveBank, LiveBankHolder, Head, BankInfo, BankPos, Status, spec_sha, store_source.
// Depends: M-ERROR, M-ABI, M-EXEC, M-COMPILER, M-FSX, M-LEDGER, M-PILOT, M-SCHEMA, M-ORACLE
// Links: R-GEN.monotonic, R-GEN.never-reused, R-LEDGER.crash-recover, R-FAILCLOSED.sha-both,
//   R-FAILCLOSED.exit3, R-SEC-LEDGER.content-addressed, R-SEC-LEDGER.rehash-before-load,
//   R-SEC-ROLES.binding-cas, R-SEC-ROLES.attempts-3, R-SEC-ROLES.cycle-quarantine
// Keywords: bank A, bank B, head.json, crash recovery, quarantine, CAS, LiveBank, RwLock, CRC32, spec_sha
// END_MODULE_CONTRACT
// START_MODULE_MAP
// BankPos / Status / BankSlots / QuarantineEntry / BankInfo / Head / KeyHead  §5.2 state structs
// Ctx::open / Ctx::open_readonly   state root setup; open_readonly has zero clang probe, zero .lock, rejects UNC/device/reparse
// LiveBank / LiveBankHolder        RwLock-guarded Arc snapshot with lock-free WASM execution (§7.2)
// ReadonlyBank / Bank::load_readonly  strictly read-only verified loader (caps, no .lock, no head auto-repair, spec_sha check)
// Bank::load / BankCore::load      DF-LOAD: verifies ledger chain, derives head, reconciles head.json, re-hashes BOTH banks
// Bank::init / fault / promote / rollback / record / set_status / check_cas  frozen v1 PilotId ops
// BankCore::{load, load_locked, init_from_build, fault, promote, rollback, record, set_status, check_cas}  PilotKey ops
// *_for_key                        path, spec_sha, hidden_commit, and source helpers for PilotKey
// END_MODULE_MAP

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use sha2::{Digest, Sha256};

use crate::abi;
use crate::compiler::{self, Build, Toolchain};
use crate::custom::{self, PilotKey};
use crate::error::{ErrCode, SbError, SbResult};
use crate::exec::{CallOpts, CallStats, ENGINE_ID, Engine, Outcome, Slot};
use crate::fsx::{self, PilotLockRef, StateLock};
use crate::ledger::{self, KeyLedgerEntry, LedgerEntry};
use crate::pilot::{self, PilotId, Spec};
use crate::schema::{Actor, GateMark, GateMarks, MAX_ATTEMPTS};

pub const BACKEND_KIND_V1: &str = "wasm_core_v1";
pub const MAX_HEAD_BYTES: u64 = 1024 * 1024;
pub const MAX_LEDGER_BYTES: u64 = ledger::MAX_LEDGER_BYTES;
pub const MAX_WASM_BYTES: u64 = 131_072;
pub const MAX_CONTRACT_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum BankPos {
    A,
    B,
}

impl BankPos {
    pub fn other(self) -> BankPos {
        match self {
            BankPos::A => BankPos::B,
            BankPos::B => BankPos::A,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            BankPos::A => "A",
            BankPos::B => "B",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Status {
    Healthy,
    Degraded,
    DegradedNeedsHeal,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BankSlots {
    #[serde(rename = "A")]
    pub a: Option<BankInfo>,
    #[serde(rename = "B")]
    pub b: Option<BankInfo>,
}

impl BankSlots {
    pub fn get(&self, pos: BankPos) -> Option<&BankInfo> {
        match pos {
            BankPos::A => self.a.as_ref(),
            BankPos::B => self.b.as_ref(),
        }
    }

    pub fn get_mut(&mut self, pos: BankPos) -> Option<&mut BankInfo> {
        match pos {
            BankPos::A => self.a.as_mut(),
            BankPos::B => self.b.as_mut(),
        }
    }

    pub fn set(&mut self, pos: BankPos, info: Option<BankInfo>) {
        match pos {
            BankPos::A => self.a = info,
            BankPos::B => self.b = info,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct QuarantineEntry {
    pub wasm_sha: String,
    pub spec_sha: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BankInfo {
    pub wasm_sha256: String,
    pub crc32: String,
    pub src_sha256: String,
    pub wasm_bytes: usize,
    pub gen_installed: u64,
    pub origin: String,
    pub verified: bool,
    pub gates: GateMarks,
    pub backend_kind: String,
    pub engine: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Head {
    pub v: u32,
    pub pilot: PilotId,
    #[serde(rename = "gen")]
    pub r#gen: u64,
    pub active: BankPos,
    pub status: Status,
    pub banks: BankSlots,
    pub spec_sha: String,
    pub ledger_seq: u64,
    pub ledger_tip: String,
    pub promoted_count: u64,
    pub attempts_used: u32,
    pub tried: Vec<String>,
    pub quarantine: Vec<QuarantineEntry>,
    pub hidden_commit: String,
}

pub struct Ctx {
    pub root: PathBuf,
    pub state: PathBuf,
    pub engine: Engine,
    pub toolchain: Option<Toolchain>,
    pub toolchain_error: Option<String>,
}

impl Ctx {
    /// Returns the located LLVM clang >= 20 toolchain, or propagates the exact actionable
    /// `compiler::locate()` diagnostic instead of a generic missing-toolchain error.
    pub fn require_toolchain(&self) -> SbResult<&Toolchain> {
        if let Some(ref tc) = self.toolchain {
            return Ok(tc);
        }
        let detail = match &self.toolchain_error {
            Some(msg) => msg.clone(),
            None => match compiler::locate() {
                Ok(_) => "clang toolchain not probed in read-only context".to_string(),
                Err(e) => e.detail,
            },
        };
        Err(SbError::new(ErrCode::ErrToolchainMissing, detail))
    }

    /// Opens a SpecBank context: validates and canonicalizes `state` root without reparse points,
    /// creates the shared wasmtime `Engine`, and probes the clang toolchain (optional).
    pub fn open(root: &Path, state: Option<&Path>) -> SbResult<Ctx> {
        if state.is_none() {
            // Check raw <root>/state BEFORE canonicalizing `root`, so a junctioned --root
            // cannot mask a reparse point on the default state root.
            fsx::check_no_reparse(&root.join("state"))?;
        }
        let root_canon = if root.exists() {
            fs::canonicalize(root)?
        } else {
            return Err(SbError::new(
                ErrCode::ErrIo,
                format!("specbank root does not exist: {}", root.display()),
            ));
        };

        let raw_state = state
            .map(PathBuf::from)
            .unwrap_or_else(|| root_canon.join("state"));
        fsx::check_no_reparse(&raw_state)?;

        let state_canon = canonicalize_state_root(&raw_state)?;
        let engine = Engine::new()?;
        let (toolchain, toolchain_error) = match compiler::locate() {
            Ok(tc) => (Some(tc), None),
            Err(err) => (None, Some(err.detail)),
        };

        Ok(Ctx {
            root: root_canon,
            state: state_canon,
            engine,
            toolchain,
            toolchain_error,
        })
    }

    /// Strictly read-only context opener for SDK FFI, `serve --stdio`, `doctor-status`, and UI GETs
    /// (SPEC-V2.md §2.1, D2-04). Rejects empty, NUL, UNC, Win32 device/verbatim paths, and any
    /// reparse point on `root` and `state`. NEVER probes `clang` (`toolchain: None`) and NEVER
    /// creates directories or `.lock` files. Accepts an optional shared process `Engine`.
    pub fn open_readonly(
        root: &Path,
        state: Option<&Path>,
        shared_engine: Option<Engine>,
    ) -> SbResult<Ctx> {
        fsx::validate_user_path(root)?;
        if let Some(s) = state {
            fsx::validate_user_path(s)?;
        }
        fsx::check_no_reparse(root)?;
        if state.is_none() {
            fsx::check_no_reparse(&root.join("state"))?;
        }
        if !root.is_dir() {
            return Err(SbError::new(
                ErrCode::ErrIo,
                format!("specbank root does not exist: {}", root.display()),
            ));
        }
        let root_canon = fsx::canonicalize_no_reparse(root)?;

        let raw_state = state
            .map(PathBuf::from)
            .unwrap_or_else(|| root_canon.join("state"));
        fsx::check_no_reparse(&raw_state)?;
        let state_canon = canonicalize_state_root(&raw_state)?;

        let engine = match shared_engine {
            Some(e) => e,
            None => Engine::new()?,
        };

        Ok(Ctx {
            root: root_canon,
            state: state_canon,
            engine,
            toolchain: None,
            toolchain_error: None,
        })
    }
}

/// Canonicalizes `state_root` once without following reparse points. If `state_root` does not
/// exist yet, canonicalizes its deepest existing ancestor (verified reparse-free) and joins tail.
fn canonicalize_state_root(state_root: &Path) -> SbResult<PathBuf> {
    fsx::check_no_reparse(state_root)?;
    let norm = fsx::lexical_normalize(state_root)?;
    fsx::check_no_reparse(&norm)?;
    if norm.exists() {
        return fsx::canonicalize_no_reparse(&norm);
    }
    let mut existing = norm.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
        } else {
            break;
        }
        match existing.parent() {
            Some(p) => existing = p,
            None => break,
        }
    }
    let mut out = if existing.exists() {
        fsx::canonicalize_no_reparse(existing)?
    } else {
        existing.to_path_buf()
    };
    for seg in tail.into_iter().rev() {
        out.push(seg);
    }
    fsx::check_no_reparse(&out)?;
    Ok(out)
}

// START_BLOCK_LIVE_SNAPSHOT
/// Immutable live serving snapshot shared via `Arc` under an `RwLock` holder for lock-free
/// concurrent WASM execution (SPEC.md §7.2).
pub struct LiveBank {
    pub pilot: PilotId,
    pub r#gen: u64,
    pub active_pos: BankPos,
    pub active_slot: Slot,
    pub standby_slot: Option<Slot>,
    pub spec: Spec,
}

impl LiveBank {
    pub fn eval(&self, input: &[u8], canary: bool) -> (Outcome, CallStats, u64) {
        let fuel = self.spec.fuel_budget(input.len());
        let (outcome, stats) = self
            .active_slot
            .call_fresh(input, CallOpts { fuel, canary });
        (outcome, stats, self.r#gen)
    }
}

/// `RwLock<Arc<LiveBank>>` holder: evals clone the `Arc` under a brief read lock and drop the
/// lock before executing WASM; swaps atomically replace the `Arc` under a write lock.
pub struct LiveBankHolder {
    inner: RwLock<Arc<LiveBank>>,
}

impl LiveBankHolder {
    pub fn new(initial: Arc<LiveBank>) -> Self {
        Self {
            inner: RwLock::new(initial),
        }
    }

    pub fn load(&self) -> Arc<LiveBank> {
        self.inner.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn swap(&self, next: Arc<LiveBank>) {
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        *guard = next;
    }

    pub fn eval(&self, input: &[u8], canary: bool) -> (Outcome, CallStats, u64) {
        let snap = self.load();
        snap.eval(input, canary)
    }
}
// END_BLOCK_LIVE_SNAPSHOT

// START_BLOCK_PATHS_AND_HASHES
pub fn pilot_state_dir(ctx: &Ctx, p: PilotId) -> PathBuf {
    ctx.state.join(p.name())
}

pub fn ledger_path(ctx: &Ctx, p: PilotId) -> PathBuf {
    pilot_state_dir(ctx, p).join("ledger.jsonl")
}

pub fn head_path(ctx: &Ctx, p: PilotId) -> PathBuf {
    pilot_state_dir(ctx, p).join("head.json")
}

pub fn promoted_path(ctx: &Ctx, p: PilotId) -> PathBuf {
    pilot_state_dir(ctx, p).join("promoted.jsonl")
}

pub fn witness_seed_path(ctx: &Ctx, p: PilotId) -> PathBuf {
    pilot_state_dir(ctx, p).join("witness.seed")
}

pub fn witness_consumed_path(ctx: &Ctx, p: PilotId) -> PathBuf {
    pilot_state_dir(ctx, p).join("witness_consumed.jsonl")
}

pub fn bank_wasm_path(ctx: &Ctx, p: PilotId, sha256: &str) -> SbResult<PathBuf> {
    if !fsx::is_valid_sha256_hex(sha256) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid bank wasm sha256: {}", sha256),
        ));
    }
    Ok(pilot_state_dir(ctx, p)
        .join("banks")
        .join(format!("{}.wasm", sha256)))
}

pub fn source_c_path(ctx: &Ctx, p: PilotId, sha256: &str) -> SbResult<PathBuf> {
    if !fsx::is_valid_sha256_hex(sha256) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid source sha256: {}", sha256),
        ));
    }
    Ok(pilot_state_dir(ctx, p)
        .join("sources")
        .join(format!("{}.c", sha256)))
}

fn spec_sha_with_promoted_bytes_and_raw_spec(
    ctx: &Ctx,
    p: PilotId,
    promoted_bytes: &[u8],
) -> SbResult<(String, Vec<u8>, PathBuf)> {
    if (promoted_bytes.len() as u64) > MAX_CONTRACT_FILE_BYTES {
        return Err(SbError::new(
            ErrCode::ErrSourceTooLarge,
            format!(
                "promoted.jsonl size {} exceeds {} byte limit",
                promoted_bytes.len(),
                MAX_CONTRACT_FILE_BYTES
            ),
        ));
    }
    let pname = p.name();
    let pdir = pilot::pilot_dir(&ctx.root, p);
    let spec_path = pdir.join("spec.json");

    let items: [(String, PathBuf, bool); 4] = [
        (
            "include/slot_abi.h".to_string(),
            ctx.root.join("include").join("slot_abi.h"),
            false,
        ),
        (
            format!("pilots/{}/spec.json", pname),
            spec_path.clone(),
            true,
        ),
        (
            format!("pilots/{}/SPEC.md", pname),
            pdir.join("SPEC.md"),
            false,
        ),
        (
            format!("pilots/{}/golden.jsonl", pname),
            pdir.join("golden.jsonl"),
            false,
        ),
    ];

    let mut hasher = Sha256::new();
    let mut spec_bytes = Vec::new();
    for (rel, path, is_spec) in items {
        let bytes = fsx::read_file_bounded(&path, MAX_CONTRACT_FILE_BYTES)?;
        hasher.update(rel.as_bytes());
        hasher.update(b"\n");
        hasher.update(format!("{}\n", bytes.len()).as_bytes());
        hasher.update(&bytes);
        if is_spec {
            spec_bytes = bytes;
        }
    }

    let prom_rel = format!("state/{}/promoted.jsonl", pname);
    hasher.update(prom_rel.as_bytes());
    hasher.update(b"\n");
    hasher.update(format!("{}\n", promoted_bytes.len()).as_bytes());
    hasher.update(promoted_bytes);

    Ok((abi::hex(&hasher.finalize()), spec_bytes, spec_path))
}

fn spec_sha_and_raw_spec_builtin(ctx: &Ctx, p: PilotId) -> SbResult<(String, Vec<u8>, PathBuf)> {
    let prom_path = promoted_path(ctx, p);
    let prom_bytes =
        fsx::read_file_bounded_opt(&prom_path, MAX_CONTRACT_FILE_BYTES)?.unwrap_or_default();
    spec_sha_with_promoted_bytes_and_raw_spec(ctx, p, &prom_bytes)
}

/// Computes `spec_sha` using explicit `promoted_bytes` (allowing `witness::run` to compute the
/// post-promotion `spec_sha` before modifying `promoted.jsonl` on disk).
pub fn spec_sha_with_promoted_bytes(
    ctx: &Ctx,
    p: PilotId,
    promoted_bytes: &[u8],
) -> SbResult<String> {
    spec_sha_with_promoted_bytes_and_raw_spec(ctx, p, promoted_bytes).map(|(sha, _, _)| sha)
}

/// Computes `spec_sha` per SPEC.md §5.2:
/// sha256 over, in order: `include/slot_abi.h`, `pilots/<p>/spec.json`, `pilots/<p>/SPEC.md`,
/// `pilots/<p>/golden.jsonl`, `state/<p>/promoted.jsonl` as `relpath \n byte_len \n bytes`.
pub fn spec_sha(ctx: &Ctx, p: PilotId) -> SbResult<String> {
    spec_sha_and_raw_spec_builtin(ctx, p).map(|(sha, _, _)| sha)
}

/// Computes `hidden_commit = sha256(witness_hidden.jsonl bytes || witness.seed)` (SPEC.md §5.8).
pub fn compute_hidden_commit(ctx: &Ctx, p: PilotId) -> SbResult<String> {
    let hidden_path = pilot::pilot_dir(&ctx.root, p)
        .join("hidden")
        .join("witness_hidden.jsonl");
    let seed_path = witness_seed_path(ctx, p);

    let hidden_bytes = fsx::read_file_bounded(&hidden_path, MAX_CONTRACT_FILE_BYTES)?;
    let seed_bytes = match fsx::read_file_bounded_opt(&seed_path, 4096)? {
        Some(b) => b,
        None => {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("failed reading witness.seed {}", seed_path.display()),
            ));
        }
    };

    let mut hasher = Sha256::new();
    hasher.update(&hidden_bytes);
    hasher.update(&seed_bytes);
    Ok(abi::hex(&hasher.finalize()))
}

/// Persists content-addressed candidate C source into `state/<p>/sources/<src_sha256>.c`.
/// Verifies SHA-256 if the file already exists (fail-closed on mismatch).
pub fn store_source(ctx: &Ctx, p: PilotId, lock: &StateLock, src: &[u8]) -> SbResult<String> {
    verify_lock_for_pilot(ctx, p, lock)?;
    if src.len() > 65_536 {
        return Err(SbError::new(
            ErrCode::ErrSourceTooLarge,
            format!("source size {} exceeds 65536 byte limit", src.len()),
        ));
    }
    let sha = abi::sha256_hex(src);
    let path = source_c_path(ctx, p, &sha)?;
    write_content_addressed(&path, src, &sha, 65_536)?;
    Ok(sha)
}

fn verify_stored_source_at(path: &Path, expected_src_sha: &str) -> SbResult<()> {
    let bytes = match fsx::read_file_bounded_opt(path, 65_536) {
        Ok(Some(b)) => b,
        Ok(None) => {
            return Err(SbError::new(
                ErrCode::ErrBankHashMismatch,
                format!(
                    "missing candidate source artifact {} (call store_source before promote)",
                    path.display()
                ),
            ));
        }
        Err(e) if e.code == ErrCode::ErrSourceTooLarge => {
            return Err(SbError::new(
                ErrCode::ErrSourceTooLarge,
                format!(
                    "candidate source artifact {} exceeds 65536 byte limit",
                    path.display()
                ),
            ));
        }
        Err(e) => return Err(e),
    };
    let actual = abi::sha256_hex(&bytes);
    if actual != expected_src_sha {
        return Err(SbError::new(
            ErrCode::ErrBankHashMismatch,
            format!(
                "candidate source SHA-256 mismatch at {}: expected {}, got {}",
                path.display(),
                expected_src_sha,
                actual
            ),
        ));
    }
    Ok(())
}

/// Writes an immutable content-addressed artifact; if it already exists, verifies its bounded
/// contents match `expected_sha` (fail-closed `ERR_BANK_HASH_MISMATCH` if corrupted on disk).
fn write_content_addressed(
    path: &Path,
    bytes: &[u8],
    expected_sha: &str,
    max_bytes: u64,
) -> SbResult<()> {
    fsx::check_no_reparse(path)?;
    match fsx::read_file_bounded_opt(path, max_bytes) {
        Ok(Some(existing)) => {
            let actual = abi::sha256_hex(&existing);
            if actual != expected_sha {
                return Err(SbError::new(
                    ErrCode::ErrBankHashMismatch,
                    format!(
                        "existing content-addressed artifact corrupted at {}: expected {}, got {}",
                        path.display(),
                        expected_sha,
                        actual
                    ),
                ));
            }
            return Ok(());
        }
        Ok(None) => {}
        Err(e) if e.code == ErrCode::ErrSourceTooLarge => {
            return Err(SbError::new(
                ErrCode::ErrBankHashMismatch,
                format!(
                    "existing content-addressed artifact at {} exceeds {} byte limit",
                    path.display(),
                    max_bytes
                ),
            ));
        }
        Err(e) => return Err(e),
    }
    fsx::atomic_write(path, bytes)
}

/// Reads `banks/<expected_sha>.wasm` (bounded `<= MAX_WASM_BYTES`) and verifies SHA-256 and optional CRC32.
fn read_verified_bank_bytes(
    ctx: &Ctx,
    p: PilotId,
    expected_sha: &str,
    expected_crc32: Option<&str>,
) -> SbResult<(Vec<u8>, String)> {
    let path = bank_wasm_path(ctx, p, expected_sha)?;
    let bytes = match fsx::read_file_bounded_opt(&path, MAX_WASM_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => {
            return Err(SbError::new(
                ErrCode::ErrBankHashMismatch,
                format!("missing bank artifact {}", path.display()),
            ));
        }
        Err(e) if e.code == ErrCode::ErrSourceTooLarge => {
            return Err(SbError::new(
                ErrCode::ErrBankHashMismatch,
                format!(
                    "bank artifact {} exceeds {} bytes",
                    path.display(),
                    MAX_WASM_BYTES
                ),
            ));
        }
        Err(e) => return Err(e),
    };
    let actual_sha = abi::sha256_hex(&bytes);
    if actual_sha != expected_sha {
        return Err(SbError::new(
            ErrCode::ErrBankHashMismatch,
            format!(
                "bank SHA-256 mismatch at {}: expected {}, got {}",
                path.display(),
                expected_sha,
                actual_sha
            ),
        ));
    }
    let actual_crc = abi::crc32_hex(&bytes);
    if let Some(exp_crc) = expected_crc32
        && actual_crc != exp_crc
    {
        return Err(SbError::new(
            ErrCode::ErrBankHashMismatch,
            format!(
                "bank CRC32 mismatch at {}: expected {}, got {}",
                path.display(),
                exp_crc,
                actual_crc
            ),
        ));
    }
    Ok((bytes, actual_crc))
}

fn verify_lock_for_pilot(ctx: &Ctx, p: PilotId, lock: &StateLock) -> SbResult<()> {
    if lock.pilot() != p {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            format!("StateLock is for {}, expected {}", lock.pilot(), p),
        ));
    }
    let pdir = pilot_state_dir(ctx, p);
    fsx::ensure_dir_no_reparse(&pdir)?;
    let canon = fsx::canonicalize_no_reparse(&pdir)?;
    if canon != lock.pilot_dir() {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            format!(
                "StateLock dir {} does not match pilot dir {}",
                lock.pilot_dir().display(),
                canon.display()
            ),
        ));
    }
    Ok(())
}

fn write_head_atomic(ctx: &Ctx, p: PilotId, head: &Head) -> SbResult<()> {
    let json = serde_json::to_vec_pretty(head).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("failed to serialize head.json: {}", e),
        )
    })?;
    fsx::atomic_write(&head_path(ctx, p), &json)
}
// END_BLOCK_PATHS_AND_HASHES

// START_BLOCK_LEDGER_REPLAY
/// Extracts `src=<64hex>` tag embedded in `init`/`fault_inject`/`swap` ledger detail strings.
fn extract_src_sha(detail: &str) -> String {
    for tok in detail.split_whitespace() {
        if let Some(rest) = tok.strip_prefix("src=")
            && fsx::is_valid_sha256_hex(rest)
        {
            return rest.to_string();
        }
    }
    String::new()
}

fn push_quarantine(quarantine: &mut Vec<QuarantineEntry>, wasm_sha: String, spec_sha: String) {
    let item = QuarantineEntry { wasm_sha, spec_sha };
    if !quarantine.contains(&item) {
        quarantine.push(item);
    }
}

fn is_fully_verified(gates: &GateMarks) -> bool {
    gates.pre_g4_ok() && gates.g4 == GateMark::Pass
}

fn invalidate_bank_verification(info: &mut BankInfo) {
    info.verified = false;
    info.gates = GateMarks::all_skip();
}

fn invalidate_all_banks(banks: &mut BankSlots) {
    for pos in [BankPos::A, BankPos::B] {
        if let Some(info) = banks.get_mut(pos) {
            invalidate_bank_verification(info);
        }
    }
}

/// Single state-transition reducer shared by BOTH `Bank::load` (ledger replay) and live mutations
/// (`init`/`fault`/`promote`/`rollback`/`record`), preventing any drift between WAL and `head.json`.
fn apply_entry_to_head(
    ctx: &Ctx,
    p: PilotId,
    head_opt: &mut Option<Head>,
    entry: &LedgerEntry,
    line_tip: &str,
    known_bank_meta: Option<(&str, usize, &str)>, // (crc32, wasm_bytes, src_sha256)
) -> SbResult<()> {
    match entry.event.as_str() {
        "init" => {
            let wasm_sha = match entry.active {
                BankPos::A => entry.a_sha.clone(),
                BankPos::B => entry.b_sha.clone(),
            }
            .ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    "init ledger entry missing active bank sha",
                )
            })?;
            let (crc32, wasm_bytes, src_sha256) = match known_bank_meta {
                Some((c, b, s)) => (c.to_string(), b, s.to_string()),
                None => {
                    let (bytes, crc) = read_verified_bank_bytes(ctx, p, &wasm_sha, None)?;
                    (crc, bytes.len(), extract_src_sha(&entry.detail))
                }
            };
            let gates = entry.gates.unwrap_or_else(GateMarks::all_skip);
            // S2-02: require completed G4 (`canary_pass`) before marking verified / HEALTHY.
            let verified = is_fully_verified(&gates);
            let info = BankInfo {
                wasm_sha256: wasm_sha,
                crc32,
                src_sha256,
                wasm_bytes,
                gen_installed: entry.r#gen,
                origin: "init".to_string(),
                verified,
                gates,
                backend_kind: BACKEND_KIND_V1.to_string(),
                engine: ENGINE_ID.to_string(),
            };
            let mut banks = BankSlots { a: None, b: None };
            banks.set(entry.active, Some(info));
            *head_opt = Some(Head {
                v: 1,
                pilot: entry.pilot,
                r#gen: entry.r#gen,
                active: entry.active,
                status: if verified {
                    Status::Healthy
                } else {
                    Status::Degraded
                },
                banks,
                spec_sha: entry.spec_sha.clone(),
                ledger_seq: entry.seq,
                ledger_tip: line_tip.to_string(),
                promoted_count: entry.promoted_count,
                attempts_used: 0,
                tried: Vec::new(),
                quarantine: Vec::new(),
                hidden_commit: entry.hidden_commit.clone().unwrap_or_default(),
            });
        }
        "fault_inject" | "swap" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "transition before init")
            })?;
            let spec_changed = entry.spec_sha != head.spec_sha;
            let target = entry.active;
            let wasm_sha = match target {
                BankPos::A => entry.a_sha.clone(),
                BankPos::B => entry.b_sha.clone(),
            }
            .ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("{} ledger entry missing target bank sha", entry.event),
                )
            })?;
            let (crc32, wasm_bytes, src_sha256) = match known_bank_meta {
                Some((c, b, s)) => (c.to_string(), b, s.to_string()),
                None => {
                    let (bytes, crc) = read_verified_bank_bytes(ctx, p, &wasm_sha, None)?;
                    (crc, bytes.len(), extract_src_sha(&entry.detail))
                }
            };
            let is_fault = entry.event == "fault_inject";
            let gates = entry.gates.unwrap_or_else(|| {
                if is_fault {
                    GateMarks {
                        g0: GateMark::Pass,
                        g1: GateMark::Skip,
                        g2: GateMark::Skip,
                        g3: GateMark::Skip,
                        g4: GateMark::Skip,
                    }
                } else {
                    GateMarks::pre_g4_pass()
                }
            });
            let verified = !is_fault && is_fully_verified(&gates);
            let info = BankInfo {
                wasm_sha256: wasm_sha,
                crc32,
                src_sha256,
                wasm_bytes,
                gen_installed: entry.r#gen,
                origin: if is_fault {
                    "fault".to_string()
                } else {
                    "heal".to_string()
                },
                verified,
                gates,
                backend_kind: BACKEND_KIND_V1.to_string(),
                engine: ENGINE_ID.to_string(),
            };
            if spec_changed && let Some(standby) = head.banks.get_mut(target.other()) {
                invalidate_bank_verification(standby);
            }
            head.banks.set(target, Some(info));
            head.active = target;
            head.r#gen = entry.r#gen;
            head.status = if verified {
                Status::Healthy
            } else {
                Status::Degraded
            };
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
            head.attempts_used = 0;
            head.tried.clear();
        }
        "rollback" => {
            let head = head_opt
                .as_mut()
                .ok_or_else(|| SbError::new(ErrCode::ErrLedgerIntegrity, "rollback before init"))?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
            }
            let target = entry.active;
            let expected_sha = match target {
                BankPos::A => entry.a_sha.as_deref(),
                BankPos::B => entry.b_sha.as_deref(),
            };
            let target_verified = {
                let info = head.banks.get(target).ok_or_else(|| {
                    SbError::new(
                        ErrCode::ErrLedgerIntegrity,
                        "rollback target bank missing in ledger replay",
                    )
                })?;
                if expected_sha != Some(info.wasm_sha256.as_str()) {
                    return Err(SbError::new(
                        ErrCode::ErrLedgerIntegrity,
                        "rollback target bank sha mismatch in ledger",
                    ));
                }
                info.verified
            };
            head.active = target;
            head.r#gen = entry.r#gen;
            head.status = if target_verified {
                Status::Healthy
            } else {
                Status::Degraded
            };
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
            head.attempts_used = 0;
            head.tried.clear();
        }
        "heal_reject" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "heal_reject before init")
            })?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
                if head.status == Status::Healthy {
                    head.status = Status::Degraded;
                }
            }
            // Attempt consumed iff gates.g1 != skip
            if entry.gates.as_ref().is_some_and(|g| g.g1 != GateMark::Skip) {
                head.attempts_used = head.attempts_used.saturating_add(1);
            }
            if let Some(ref sha) = entry.cand_sha
                && !head.tried.contains(sha)
            {
                head.tried.push(sha.clone());
            }
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        "canary_pass" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "canary_pass before init")
            })?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
            }
            let verified = if let Some(info) = head.banks.get_mut(head.active) {
                info.gates.g4 = GateMark::Pass;
                info.verified = is_fully_verified(&info.gates);
                info.verified
            } else {
                false
            };
            head.status = if verified {
                Status::Healthy
            } else {
                Status::Degraded
            };
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        "canary_fail" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "canary_fail before init")
            })?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
            }
            let active_sha = head.banks.get(head.active).map(|b| b.wasm_sha256.clone());
            if let Some(info) = head.banks.get_mut(head.active) {
                info.gates.g4 = GateMark::Fail;
                info.verified = false;
            }
            if let Some(failed_sha) = entry.cand_sha.clone().or(active_sha) {
                push_quarantine(&mut head.quarantine, failed_sha, entry.spec_sha.clone());
            }
            head.status = Status::Degraded;
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        "witness_hit" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "witness_hit before init")
            })?;
            let spec_changed = entry.spec_sha != head.spec_sha;
            let active_sha = head.banks.get(head.active).map(|b| b.wasm_sha256.clone());
            if spec_changed {
                invalidate_all_banks(&mut head.banks);
            } else if let Some(info) = head.banks.get_mut(head.active) {
                info.verified = false;
            }
            if let Some(failed_sha) = entry.cand_sha.clone().or(active_sha) {
                push_quarantine(&mut head.quarantine, failed_sha, entry.spec_sha.clone());
            }
            head.status = Status::DegradedNeedsHeal;
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        "oracle_degrade" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "oracle_degrade before init")
            })?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
            }
            if let Some(info) = head.banks.get_mut(head.active) {
                info.verified = false;
                info.gates.g4 = GateMark::Skip;
            }
            head.status = Status::Degraded;
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        "stage" | "witness_clean" | "attack_reject" | "repair" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("{} before init", entry.event),
                )
            })?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
                if head.status == Status::Healthy {
                    head.status = Status::Degraded;
                }
            }
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        other => {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("unknown event during replay: {}", other),
            ));
        }
    }

    Ok(())
}

/// Replays raw verified ledger bytes to derive `(current_head, previous_head_if_any)`.
fn replay_ledger_to_heads(ctx: &Ctx, p: PilotId, raw: &[u8]) -> SbResult<(Head, Option<Head>)> {
    let (entries, _final_tip) = ledger::verify_bytes(raw)?;
    let body = &raw[..raw.len() - 1];
    let lines: Vec<&[u8]> = body.split(|&b| b == b'\n').collect();
    if lines.len() != entries.len() {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "internal line count mismatch during ledger replay",
        ));
    }

    let mut head_opt: Option<Head> = None;
    let mut prev_head: Option<Head> = None;
    let total = entries.len();
    for (idx, (entry, line)) in entries.iter().zip(lines.iter()).enumerate() {
        if entry.pilot != p {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("ledger belongs to pilot {}, requested {}", entry.pilot, p),
            ));
        }
        if idx + 1 == total && total > 1 {
            prev_head = head_opt.clone();
        }
        let tip = abi::sha256_hex(line);
        apply_entry_to_head(ctx, p, &mut head_opt, entry, &tip, None)?;
    }

    let head = head_opt.ok_or_else(|| {
        SbError::new(ErrCode::ErrLedgerIntegrity, "empty ledger produced no head")
    })?;
    Ok((head, prev_head))
}
// END_BLOCK_LEDGER_REPLAY

// START_BLOCK_BANK_OPS
pub struct Bank {
    pilot: PilotId,
    head: Head,
    live: Arc<LiveBank>,
}

impl Bank {
    /// Internal loader called once `StateLock` ownership is established (via `load_locked`,
    /// `is_locked_by_current_thread`, or newly acquired lock during `Bank::load` reconciliation).
    fn load_under_verified_lock(ctx: &Ctx, p: PilotId) -> SbResult<Bank> {
        let pdir = pilot_state_dir(ctx, p);
        fsx::check_no_reparse(&pdir)?;
        if !pdir.exists() {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("pilot {} is not initialized", p),
            ));
        }

        let lpath = ledger_path(ctx, p);
        let hpath = head_path(ctx, p);
        fsx::check_no_reparse(&lpath)?;
        fsx::check_no_reparse(&hpath)?;

        if !lpath.exists() {
            if hpath.exists() {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("head.json exists without ledger.jsonl for {}", p),
                ));
            }
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("pilot {} has no ledger.jsonl", p),
            ));
        }

        let raw_ledger = fsx::read_file_bounded(&lpath, MAX_LEDGER_BYTES).map_err(|e| {
            if e.code == ErrCode::ErrSourceTooLarge {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!(
                        "ledger.jsonl for {} exceeds {} byte cap",
                        p, MAX_LEDGER_BYTES
                    ),
                )
            } else {
                e
            }
        })?;
        let (derived_head, prev_derived_head) = replay_ledger_to_heads(ctx, p, &raw_ledger)?;

        match fsx::read_file_bounded_opt(&hpath, MAX_HEAD_BYTES) {
            Ok(None) => {
                write_head_atomic(ctx, p, &derived_head)?;
            }
            Ok(Some(disk_bytes)) => {
                let disk_head: Head = serde_json::from_slice(&disk_bytes).map_err(|e| {
                    SbError::new(
                        ErrCode::ErrTampered,
                        format!("head.json malformed for {}: {}", p, e),
                    )
                })?;
                if disk_head == derived_head {
                    // Exact match.
                } else if prev_derived_head.as_ref() == Some(&disk_head) {
                    write_head_atomic(ctx, p, &derived_head)?;
                } else {
                    return Err(SbError::new(
                        ErrCode::ErrTampered,
                        format!(
                            "head.json diverged from ledger replay under lock for {} (disk seq={}, tip={}; ledger seq={}, tip={})",
                            p,
                            disk_head.ledger_seq,
                            disk_head.ledger_tip,
                            derived_head.ledger_seq,
                            derived_head.ledger_tip
                        ),
                    ));
                }
            }
            Err(e) if e.code == ErrCode::ErrSourceTooLarge => {
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    format!("head.json for {} exceeds {} byte cap", p, MAX_HEAD_BYTES),
                ));
            }
            Err(e) => return Err(e),
        }

        Self::finish_load_from_head_with_spec(ctx, p, derived_head, None)
    }

    fn finish_load_from_head_with_spec(
        ctx: &Ctx,
        p: PilotId,
        derived_head: Head,
        verified_spec: Option<(&[u8], &Path)>,
    ) -> SbResult<Bank> {
        // Verify disk contract files (including promoted.jsonl) match derived_head.spec_sha,
        // and parse Spec from the exact verified spec.json bytes (zero TOCTOU).
        let spec = match verified_spec {
            Some((spec_bytes, spec_path)) => pilot::parse_spec_bytes(p, spec_bytes, spec_path)?,
            None => {
                let (disk_spec_sha, spec_bytes, spec_path) = spec_sha_and_raw_spec_builtin(ctx, p)?;
                if disk_spec_sha != derived_head.spec_sha {
                    return Err(SbError::new(
                        ErrCode::ErrTampered,
                        format!(
                            "spec_sha mismatch for {}: head={}, disk={}",
                            p, derived_head.spec_sha, disk_spec_sha
                        ),
                    ));
                }
                pilot::parse_spec_bytes(p, &spec_bytes, &spec_path)?
            }
        };

        // Re-hash (SHA-256 + CRC32) AND audit/instantiate BOTH Bank A and Bank B!
        let active_info = derived_head.banks.get(derived_head.active).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrTampered,
                format!(
                    "active bank {:?} missing in head for {}",
                    derived_head.active, p
                ),
            )
        })?;
        let (active_bytes, _) =
            read_verified_bank_bytes(ctx, p, &active_info.wasm_sha256, Some(&active_info.crc32))?;
        let active_slot = Slot::load(&ctx.engine, &active_bytes, Some(&active_info.wasm_sha256))?;

        let standby_pos = derived_head.active.other();
        let standby_slot = if let Some(sinfo) = derived_head.banks.get(standby_pos) {
            let (sbytes, _) =
                read_verified_bank_bytes(ctx, p, &sinfo.wasm_sha256, Some(&sinfo.crc32))?;
            Some(Slot::load(&ctx.engine, &sbytes, Some(&sinfo.wasm_sha256))?)
        } else {
            None
        };

        let live = Arc::new(LiveBank {
            pilot: p,
            r#gen: derived_head.r#gen,
            active_pos: derived_head.active,
            active_slot,
            standby_slot,
            spec,
        });

        Ok(Bank {
            pilot: p,
            head: derived_head,
            live,
        })
    }

    /// Loads `Bank` while the caller already holds `StateLock` for `(ctx, p)`,
    /// ensuring crash recovery of missing or 1-behind `head.json` always completes immediately.
    pub fn load_locked(ctx: &Ctx, p: PilotId, lock: &StateLock) -> SbResult<Bank> {
        verify_lock_for_pilot(ctx, p, lock)?;
        Self::load_under_verified_lock(ctx, p)
    }

    // START_CONTRACT: Bank::load
    // Purpose: DF-LOAD (SPEC.md §5.1). Verifies ledger hash chain, derives Head (and prev Head),
    //   reconciles against `head.json` (on ANY mismatch or missing file, re-reads under pilot lock
    //   with bounded retry so concurrent writers never cause false ERR_TAMPERED; rewrites ONLY if
    //   missing or exactly 1 entry behind; fails closed `ERR_TAMPERED` exit 3 on confirmed
    //   divergence under lock), verifies disk `spec_sha == head.spec_sha`, then re-hashes
    //   (SHA-256 + CRC32) and loads via Gate 0 BOTH banks.
    // Inputs: ctx, pilot id.
    // Outputs: Ok(Bank) or fail-closed SbError.
    // Side effects: May atomically rewrite `head.json` on crash recovery (missing or 1-behind).
    // END_CONTRACT
    pub fn load(ctx: &Ctx, p: PilotId) -> SbResult<Bank> {
        let pdir = pilot_state_dir(ctx, p);
        fsx::check_no_reparse(&pdir)?;
        if !pdir.exists() {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("pilot {} is not initialized", p),
            ));
        }

        let lpath = ledger_path(ctx, p);
        let hpath = head_path(ctx, p);
        fsx::check_no_reparse(&lpath)?;
        fsx::check_no_reparse(&hpath)?;

        // If this thread already holds the pilot lock (e.g. doctor/oracle),
        // load & recover directly under that lock instead of skipping recovery on ErrLocked.
        let canon_pdir = match fsx::canonicalize_no_reparse(&pdir) {
            Ok(c) => c,
            Err(e) if e.code != ErrCode::ErrReparsePoint && !pdir.exists() => {
                return Err(SbError::new(
                    ErrCode::ErrStateMissing,
                    format!("pilot {} is not initialized", p),
                ));
            }
            Err(e) => return Err(e),
        };
        let canon_lock_path = canon_pdir.join(".lock");
        if fsx::is_locked_by_current_thread(&canon_lock_path) {
            return Self::load_under_verified_lock(ctx, p);
        }

        // Unlocked fast path when ledger, head.json, and disk spec_sha already match cleanly.
        if let Ok(raw_ledger) = fsx::read_file_bounded(&lpath, MAX_LEDGER_BYTES)
            && let Ok((derived_head, _)) = replay_ledger_to_heads(ctx, p, &raw_ledger)
            && let Ok(Some(disk_bytes)) = fsx::read_file_bounded_opt(&hpath, MAX_HEAD_BYTES)
            && let Ok(disk_head) = serde_json::from_slice::<Head>(&disk_bytes)
            && disk_head == derived_head
            && let Ok((disk_spec_sha, spec_bytes, spec_path)) =
                spec_sha_and_raw_spec_builtin(ctx, p)
            && disk_spec_sha == derived_head.spec_sha
        {
            return Self::finish_load_from_head_with_spec(
                ctx,
                p,
                derived_head,
                Some((&spec_bytes, &spec_path)),
            );
        }

        // On ANY unlocked mismatch (missing ledger during concurrent init, missing/lagging head,
        // or spec_sha drift), acquire existing pilot lock with bounded retry (~500 ms) so
        // concurrent writers finish cleanly before distinguishing crash recovery from tampering.
        let key = PilotKey::Builtin(p);
        let mut last_lock_err: Option<SbError> = None;
        for attempt in 0..25u32 {
            match fsx::lock_key_existing(&ctx.state, &key) {
                Ok(_lock) => return Self::load_under_verified_lock(ctx, p),
                Err(e) if e.code == ErrCode::ErrLocked && attempt < 24 => {
                    last_lock_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_lock_err.unwrap_or_else(|| {
            SbError::new(
                ErrCode::ErrLocked,
                format!("pilot {} lock held during head reconciliation", p),
            )
        }))
    }

    pub fn head(&self) -> &Head {
        &self.head
    }

    pub fn pilot(&self) -> PilotId {
        self.pilot
    }

    pub fn active(&self) -> &Slot {
        &self.live.active_slot
    }

    pub fn standby(&self) -> Option<&Slot> {
        self.live.standby_slot.as_ref()
    }

    pub fn active_info(&self) -> &BankInfo {
        self.head
            .banks
            .get(self.head.active)
            .expect("active bank info must exist")
    }

    pub fn standby_info(&self) -> Option<&BankInfo> {
        self.head.banks.get(self.head.active.other())
    }

    pub fn snapshot(&self) -> Arc<LiveBank> {
        Arc::clone(&self.live)
    }

    /// Reads and SHA-256 verifies the C source stored for bank `pos` (bounded `<= 65536` B).
    pub fn source(&self, ctx: &Ctx, pos: BankPos) -> SbResult<Vec<u8>> {
        let info = self.head.banks.get(pos).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrNoStandby,
                format!("no bank installed in position {:?}", pos),
            )
        })?;
        let path = source_c_path(ctx, self.pilot, &info.src_sha256)?;
        let bytes = fsx::read_file_bounded(&path, 65_536)?;
        let actual = abi::sha256_hex(&bytes);
        if actual != info.src_sha256 {
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!(
                    "bank source SHA mismatch at {}: expected {}, got {}",
                    path.display(),
                    info.src_sha256,
                    actual
                ),
            ));
        }
        Ok(bytes)
    }

    /// Evaluates input through the live serving path and tags output with `sample_gen`.
    pub fn eval(&self, input: &[u8], canary: bool) -> (Outcome, CallStats, u64) {
        self.live.eval(input, canary)
    }

    /// Re-verifies SHA-256 + CRC32 of BOTH Bank A and Bank B on disk (fail-closed exit 3).
    pub fn verify_both_banks_on_disk(&self, ctx: &Ctx) -> SbResult<()> {
        for pos in [BankPos::A, BankPos::B] {
            if let Some(info) = self.head.banks.get(pos) {
                let _ = read_verified_bank_bytes(
                    ctx,
                    self.pilot,
                    &info.wasm_sha256,
                    Some(&info.crc32),
                )?;
            }
        }
        Ok(())
    }

    /// §3.3.5 Compare-and-swap check + 3-attempt ceiling.
    pub fn check_cas(
        &self,
        spec_sha256: &str,
        base_gen: u64,
        base_wasm_sha256: &str,
        attempt: u32,
    ) -> SbResult<()> {
        if self.head.attempts_used >= MAX_ATTEMPTS {
            return Err(SbError::new(
                ErrCode::ErrAttemptsExhausted,
                format!(
                    "max heal attempts ({}) exhausted at gen {}",
                    MAX_ATTEMPTS, self.head.r#gen
                ),
            ));
        }
        let expected_attempt = self.head.attempts_used + 1;
        let active_sha = self.active_info().wasm_sha256.as_str();
        if spec_sha256 != self.head.spec_sha
            || base_gen != self.head.r#gen
            || base_wasm_sha256 != active_sha
            || attempt != expected_attempt
        {
            return Err(SbError::new(
                ErrCode::ErrStaleIncident,
                format!(
                    "CAS mismatch: got (spec={}, gen={}, wasm={}, attempt={}), expected (spec={}, gen={}, wasm={}, attempt={})",
                    spec_sha256,
                    base_gen,
                    base_wasm_sha256,
                    attempt,
                    self.head.spec_sha,
                    self.head.r#gen,
                    active_sha,
                    expected_attempt
                ),
            ));
        }
        Ok(())
    }

    pub fn is_quarantined(&self, wasm_sha256: &str, spec_sha256: &str) -> bool {
        self.head
            .quarantine
            .iter()
            .any(|q| q.wasm_sha == wasm_sha256 && q.spec_sha == spec_sha256)
    }

    pub fn is_tried(&self, wasm_sha256: &str) -> bool {
        self.head.tried.iter().any(|s| s == wasm_sha256)
    }

    /// S2-06: Verifies under `StateLock` that this in-memory `Bank` snapshot matches the current
    /// on-disk ledger tail `(seq, tip)` before performing any WAL or `head.json` mutation.
    fn verify_head_fresh_under_lock(&self, ctx: &Ctx) -> SbResult<()> {
        let (entries, tip) = ledger::read_verified_with_tip(&ledger_path(ctx, self.pilot))?;
        let last = entries.last().ok_or_else(|| {
            SbError::new(
                ErrCode::ErrLedgerIntegrity,
                "verified ledger has no entries",
            )
        })?;
        if last.seq != self.head.ledger_seq || tip != self.head.ledger_tip {
            return Err(SbError::new(
                ErrCode::ErrStaleIncident,
                format!(
                    "stale Bank snapshot for {}: snapshot (seq={}, tip={}), disk (seq={}, tip={})",
                    self.pilot, self.head.ledger_seq, self.head.ledger_tip, last.seq, tip
                ),
            ));
        }
        Ok(())
    }

    // START_CONTRACT: Bank::init
    // Purpose: Initializes a fresh pilot state directory (SPEC.md §5.9).
    //   `from_good=true` runs pre + G0..G3, installs Bank A at gen 1, then runs G4 -> HEALTHY.
    //   `from_good=false` runs pre + G0 only, installs Bank A at gen 1 -> DEGRADED (`verified=false`).
    // Inputs: ctx, pilot id, from_good flag, seed.
    // Outputs: Ok(Bank) or error (ErrStateExists if `state/<p>` already exists).
    // Side effects: Atomically reserves `state/<p>`, creates subdirs, witness.seed, promoted.jsonl,
    //   ledger.jsonl, head.json.
    // END_CONTRACT
    pub fn init(ctx: &Ctx, p: PilotId, from_good: bool, seed: u64) -> SbResult<Bank> {
        let pdir = pilot_state_dir(ctx, p);
        fsx::check_no_reparse(&ctx.state)?;
        fsx::check_no_reparse(&pdir)?;
        // S2-08: §5.9 requires `state/<p>` to be absent (never reuse leftover dirs/promoted.jsonl).
        if pdir.exists() {
            return Err(SbError::new(
                ErrCode::ErrStateExists,
                format!(
                    "pilot {} state directory already exists at {}",
                    p,
                    pdir.display()
                ),
            ));
        }

        let src_file = if from_good { "slot.c" } else { "faulty.c" };
        let src_path = pilot::pilot_dir(&ctx.root, p).join(src_file);
        let src_bytes = fsx::read_file_bounded(&src_path, 65_536)?;

        // Run compilation & gates BEFORE persisting ledger/head so failed builds leave clean state.
        let (build, gates) = if from_good {
            let (maybe_build, report) = crate::oracle::run_pre_g3(ctx, p, &src_bytes, seed);
            let build = maybe_build.ok_or_else(|| {
                let code = report
                    .receipt
                    .as_ref()
                    .and_then(|r| r.error_code)
                    .unwrap_or(ErrCode::ErrCompileFailed);
                let diag = report
                    .receipt
                    .as_ref()
                    .map(|r| r.diagnostic.clone())
                    .unwrap_or_else(|| "init good build failed".to_string());
                SbError::new(code, diag)
            })?;
            if let Some(ref receipt) = report.receipt {
                let code = receipt.error_code.unwrap_or(ErrCode::ErrGoldenMismatch);
                return Err(SbError::new(code, receipt.diagnostic.clone()));
            }
            if !report.marks.pre_g4_ok() {
                return Err(SbError::new(
                    ErrCode::ErrGoldenMismatch,
                    "init good did not pass G0..G3",
                ));
            }
            (build, report.marks)
        } else {
            let tc = ctx.require_toolchain()?;
            let build = compiler::compile(tc, &src_bytes)?;
            let marks = GateMarks {
                g0: GateMark::Pass,
                g1: GateMark::Skip,
                g2: GateMark::Skip,
                g3: GateMark::Skip,
                g4: GateMark::Skip,
            };
            (build, marks)
        };

        // G0 + G0b verification & instantiation on exact bytes before touching disk.
        let slot = Slot::load(&ctx.engine, &build.wasm, Some(&build.wasm_sha256))?;

        // Preflight contract files, witness_hidden.jsonl, CSPRNG, and artifact paths BEFORE creating pdir.
        let seed_hex = fsx::try_random_hex64()?;
        let (cur_spec_sha, spec_bytes, spec_path) =
            spec_sha_with_promoted_bytes_and_raw_spec(ctx, p, b"")?;
        let spec = pilot::parse_spec_bytes(p, &spec_bytes, &spec_path)?;
        let hidden_path = pilot::pilot_dir(&ctx.root, p)
            .join("hidden")
            .join("witness_hidden.jsonl");
        let hidden_bytes = fsx::read_file_bounded(&hidden_path, MAX_CONTRACT_FILE_BYTES)?;
        let hidden_commit = {
            let mut hasher = Sha256::new();
            hasher.update(&hidden_bytes);
            hasher.update(seed_hex.as_bytes());
            abi::hex(&hasher.finalize())
        };
        let wasm_path = bank_wasm_path(ctx, p, &build.wasm_sha256)?;
        let _ = source_c_path(ctx, p, &build.src_sha256)?;

        // Atomically reserve fresh pilot directory via `create_dir` (AlreadyExists -> ErrStateExists).
        fsx::ensure_dir_no_reparse(&ctx.state)?;
        match fs::create_dir(&pdir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(SbError::new(
                    ErrCode::ErrStateExists,
                    format!(
                        "pilot {} state directory already exists at {}",
                        p,
                        pdir.display()
                    ),
                ));
            }
            Err(e) => return Err(SbError::from(e)),
        }

        let init_commit = (|| -> SbResult<(StateLock, LedgerEntry, String, String, String)> {
            fsx::check_no_reparse(&pdir)?;
            for sub in ["banks", "sources", "receipts", "incidents"] {
                fsx::ensure_dir_no_reparse(&pdir.join(sub))?;
            }
            let lock = fsx::lock_pilot(&ctx.state, p)?;

            // Write fresh persistent witness.seed (never staged) and empty promoted.jsonl.
            let wseed_path = witness_seed_path(ctx, p);
            fsx::atomic_write(&wseed_path, seed_hex.as_bytes())?;
            let prom_path = promoted_path(ctx, p);
            fsx::atomic_write(&prom_path, b"")?;

            // Write order (§5.1): (1) banks/ + sources/ -> (2) ledger append -> (3) head.json
            write_content_addressed(&wasm_path, &build.wasm, &build.wasm_sha256, MAX_WASM_BYTES)?;
            let src_sha = store_source(ctx, p, &lock, &src_bytes)?;

            let crc32 = abi::crc32_hex(&build.wasm);
            let entry = LedgerEntry {
                v: 1,
                seq: 1,
                ts: String::new(),
                pilot: p,
                event: "init".to_string(),
                actor: Actor::Owner,
                r#gen: 1,
                active: BankPos::A,
                a_sha: Some(build.wasm_sha256.clone()),
                b_sha: None,
                cand_sha: Some(build.wasm_sha256.clone()),
                spec_sha: cur_spec_sha,
                attempt: 0,
                gates: Some(gates),
                seed: Some(format!("{:016x}", seed)),
                receipt: None,
                promoted_count: 0,
                hidden_commit: Some(hidden_commit),
                detail: format!(
                    "init {} src={}",
                    if from_good { "good" } else { "faulty" },
                    src_sha
                ),
                prev: String::new(),
            };

            let (persisted, tip) = ledger::append_with_tip(&ledger_path(ctx, p), &lock, entry)?;
            Ok((lock, persisted, tip, crc32, src_sha))
        })();

        let (lock, persisted, tip, crc32, src_sha) = match init_commit {
            Ok(v) => v,
            Err(e) => {
                // Lock (if acquired) has already dropped; remove the newly created pdir if WAL did not commit.
                let wal_committed = ledger::read_verified(&ledger_path(ctx, p)).is_ok();
                if !wal_committed && fsx::check_no_reparse(&pdir).is_ok() {
                    let _ = fs::remove_dir_all(&pdir);
                }
                return Err(e);
            }
        };
        let mut head_opt = None;
        apply_entry_to_head(
            ctx,
            p,
            &mut head_opt,
            &persisted,
            &tip,
            Some((&crc32, build.wasm.len(), &src_sha)),
        )?;
        let head = head_opt.expect("init entry must construct head");
        write_head_atomic(ctx, p, &head)?;

        let live = Arc::new(LiveBank {
            pilot: p,
            r#gen: head.r#gen,
            active_pos: head.active,
            active_slot: slot,
            standby_slot: None,
            spec,
        });
        let mut bank = Bank {
            pilot: p,
            head,
            live,
        };

        if from_good {
            let g4 = crate::oracle::run_g4(ctx, &mut bank, &lock, seed);
            if g4.marks.g4 != GateMark::Pass || g4.receipt.is_some() {
                let ledger_err = g4
                    .stats
                    .get("ledger_error")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let code = g4
                    .receipt
                    .as_ref()
                    .and_then(|r| r.error_code)
                    .unwrap_or_else(|| {
                        if ledger_err.is_some() {
                            ErrCode::ErrLedgerIntegrity
                        } else {
                            ErrCode::ErrCanaryFailed
                        }
                    });
                let diag = g4
                    .receipt
                    .as_ref()
                    .map(|r| r.diagnostic.clone())
                    .or(ledger_err)
                    .unwrap_or_else(|| "G4 canary failed during init".to_string());
                return Err(SbError::new(code, diag));
            }
        }

        Ok(bank)
    }

    /// Compiles `pilots/<p>/faulty.c` (pre+G0 only), installs into standby, swaps with gen+1
    /// (`origin:"fault"`, `verified:false`, `DEGRADED`, ledger `fault_inject` HOST).
    pub fn fault(&mut self, ctx: &Ctx, lock: &StateLock) -> SbResult<u64> {
        verify_lock_for_pilot(ctx, self.pilot, lock)?;
        self.verify_head_fresh_under_lock(ctx)?;
        self.verify_both_banks_on_disk(ctx)?;

        let tc = ctx.require_toolchain()?;
        let src_path = pilot::pilot_dir(&ctx.root, self.pilot).join("faulty.c");
        let src_bytes = fsx::read_file_bounded(&src_path, 65_536)?;

        let build = compiler::compile(tc, &src_bytes)?;
        let new_slot = Slot::load(&ctx.engine, &build.wasm, Some(&build.wasm_sha256))?;

        // Prepare standby slot, Spec, and LiveBank BEFORE WAL + head.json commit.
        let old_active_info = self.active_info().clone();
        let (old_bytes, _) = read_verified_bank_bytes(
            ctx,
            self.pilot,
            &old_active_info.wasm_sha256,
            Some(&old_active_info.crc32),
        )?;
        let standby_slot = Slot::load(&ctx.engine, &old_bytes, Some(&old_active_info.wasm_sha256))?;
        let spec = pilot::load_spec(&ctx.root, self.pilot)?;

        let wasm_path = bank_wasm_path(ctx, self.pilot, &build.wasm_sha256)?;
        write_content_addressed(&wasm_path, &build.wasm, &build.wasm_sha256, MAX_WASM_BYTES)?;
        let src_sha = store_source(ctx, self.pilot, lock, &src_bytes)?;

        let target = self.head.active.other();
        let new_gen = self.head.r#gen + 1;
        let cur_spec_sha = spec_sha(ctx, self.pilot)?;
        let crc32 = abi::crc32_hex(&build.wasm);

        let new_live = Arc::new(LiveBank {
            pilot: self.pilot,
            r#gen: new_gen,
            active_pos: target,
            active_slot: new_slot,
            standby_slot: Some(standby_slot),
            spec,
        });

        let (a_sha, b_sha) = match target {
            BankPos::A => (
                Some(build.wasm_sha256.clone()),
                self.head.banks.b.as_ref().map(|b| b.wasm_sha256.clone()),
            ),
            BankPos::B => (
                self.head.banks.a.as_ref().map(|b| b.wasm_sha256.clone()),
                Some(build.wasm_sha256.clone()),
            ),
        };

        let gates = GateMarks {
            g0: GateMark::Pass,
            g1: GateMark::Skip,
            g2: GateMark::Skip,
            g3: GateMark::Skip,
            g4: GateMark::Skip,
        };

        let entry = LedgerEntry {
            v: 1,
            seq: 0,
            ts: String::new(),
            pilot: self.pilot,
            event: "fault_inject".to_string(),
            actor: Actor::Host,
            r#gen: new_gen,
            active: target,
            a_sha,
            b_sha,
            cand_sha: Some(build.wasm_sha256.clone()),
            spec_sha: cur_spec_sha,
            attempt: 0,
            gates: Some(gates),
            seed: None,
            receipt: None,
            promoted_count: self.head.promoted_count,
            hidden_commit: Some(self.head.hidden_commit.clone()),
            detail: format!("fault_inject src={}", src_sha),
            prev: String::new(),
        };

        let (persisted, tip) = ledger::append_with_tip(&ledger_path(ctx, self.pilot), lock, entry)?;
        let mut head_opt = Some(self.head.clone());
        apply_entry_to_head(
            ctx,
            self.pilot,
            &mut head_opt,
            &persisted,
            &tip,
            Some((&crc32, build.wasm.len(), &src_sha)),
        )?;
        let new_head = head_opt.expect("head exists");
        write_head_atomic(ctx, self.pilot, &new_head)?;

        // Infallible post-commit in-memory swap (S2-07).
        self.head = new_head;
        self.live = new_live;

        Ok(new_gen)
    }

    // START_CONTRACT: Bank::promote
    // Purpose: Installs a G0-G3 verified candidate into the standby position and atomically swaps
    //   it active with gen+1. Enforces quarantine check, G0-G3 gate marks, SHA consistency,
    //   stale-snapshot guard (S2-06), and full re-verification of existing banks before swap.
    // Inputs: ctx, lock, build, gates (g0..g3 must be Pass), actor, attempt.
    // Outputs: Ok(new_gen) or Err(ErrQuarantined | ErrBankHashMismatch | ErrStaleIncident | ...).
    // Side effects: Writes banks/<sha>.wasm, appends `swap` to ledger, atomically writes head.json,
    //   swaps pre-built LiveBank Arc infallibly.
    // END_CONTRACT
    pub fn promote(
        &mut self,
        ctx: &Ctx,
        lock: &StateLock,
        build: &Build,
        gates: GateMarks,
        actor: Actor,
        attempt: u32,
    ) -> SbResult<u64> {
        verify_lock_for_pilot(ctx, self.pilot, lock)?;
        self.verify_head_fresh_under_lock(ctx)?;

        if !gates.pre_g4_ok() {
            return Err(SbError::new(
                ErrCode::ErrGoldenMismatch,
                "refusing promote: gates G0..G3 must all pass before writing standby",
            ));
        }
        let actual_wasm_sha = abi::sha256_hex(&build.wasm);
        if actual_wasm_sha != build.wasm_sha256 {
            return Err(SbError::new(
                ErrCode::ErrBankHashMismatch,
                format!(
                    "Build wasm_sha256 mismatch: declared {}, actual {}",
                    build.wasm_sha256, actual_wasm_sha
                ),
            ));
        }

        let (cur_spec_sha, spec_bytes, spec_path) = spec_sha_and_raw_spec_builtin(ctx, self.pilot)?;
        if cur_spec_sha != self.head.spec_sha {
            return Err(SbError::new(
                ErrCode::ErrStaleIncident,
                format!(
                    "refusing promote for {}: contract spec_sha changed on disk (head={}, disk={})",
                    self.pilot, self.head.spec_sha, cur_spec_sha
                ),
            ));
        }
        if self.is_quarantined(&build.wasm_sha256, &cur_spec_sha) {
            return Err(SbError::new(
                ErrCode::ErrQuarantined,
                format!(
                    "candidate {} is quarantined under spec {}",
                    build.wasm_sha256, cur_spec_sha
                ),
            ));
        }

        // Verify stored candidate C source exists (<= 65536 B) and matches build.src_sha256 before swap.
        let src_path = source_c_path(ctx, self.pilot, &build.src_sha256)?;
        verify_stored_source_at(&src_path, &build.src_sha256)?;

        // Re-verify existing active & standby banks before swapping.
        self.verify_both_banks_on_disk(ctx)?;

        // Audit + instantiate candidate and prepare standby slot + Spec BEFORE WAL commit.
        let new_slot = Slot::load(&ctx.engine, &build.wasm, Some(&build.wasm_sha256))?;
        let old_active_info = self.active_info().clone();
        let (old_bytes, _) = read_verified_bank_bytes(
            ctx,
            self.pilot,
            &old_active_info.wasm_sha256,
            Some(&old_active_info.crc32),
        )?;
        let standby_slot = Slot::load(&ctx.engine, &old_bytes, Some(&old_active_info.wasm_sha256))?;
        let spec = pilot::parse_spec_bytes(self.pilot, &spec_bytes, &spec_path)?;

        let wasm_path = bank_wasm_path(ctx, self.pilot, &build.wasm_sha256)?;
        write_content_addressed(&wasm_path, &build.wasm, &build.wasm_sha256, MAX_WASM_BYTES)?;

        let target = self.head.active.other();
        let new_gen = self.head.r#gen + 1;
        let crc32 = abi::crc32_hex(&build.wasm);

        let new_live = Arc::new(LiveBank {
            pilot: self.pilot,
            r#gen: new_gen,
            active_pos: target,
            active_slot: new_slot,
            standby_slot: Some(standby_slot),
            spec,
        });

        let (a_sha, b_sha) = match target {
            BankPos::A => (
                Some(build.wasm_sha256.clone()),
                self.head.banks.b.as_ref().map(|b| b.wasm_sha256.clone()),
            ),
            BankPos::B => (
                self.head.banks.a.as_ref().map(|b| b.wasm_sha256.clone()),
                Some(build.wasm_sha256.clone()),
            ),
        };

        let entry = LedgerEntry {
            v: 1,
            seq: 0,
            ts: String::new(),
            pilot: self.pilot,
            event: "swap".to_string(),
            actor,
            r#gen: new_gen,
            active: target,
            a_sha,
            b_sha,
            cand_sha: Some(build.wasm_sha256.clone()),
            spec_sha: cur_spec_sha,
            attempt,
            gates: Some(gates),
            seed: None,
            receipt: None,
            promoted_count: self.head.promoted_count,
            hidden_commit: Some(self.head.hidden_commit.clone()),
            detail: format!("promote attempt={} src={}", attempt, build.src_sha256),
            prev: String::new(),
        };

        let (persisted, tip) = ledger::append_with_tip(&ledger_path(ctx, self.pilot), lock, entry)?;
        let mut head_opt = Some(self.head.clone());
        apply_entry_to_head(
            ctx,
            self.pilot,
            &mut head_opt,
            &persisted,
            &tip,
            Some((&crc32, build.wasm.len(), &build.src_sha256)),
        )?;
        let new_head = head_opt.expect("head exists");
        write_head_atomic(ctx, self.pilot, &new_head)?;

        // Infallible post-commit in-memory swap (S2-07).
        self.head = new_head;
        self.live = new_live;

        Ok(new_gen)
    }

    // START_CONTRACT: Bank::rollback
    // Purpose: Re-verifies SHA-256 + CRC32 of BOTH Bank A and Bank B on disk, swaps active to
    //   standby, and strictly bumps `gen = head.gen + 1` (never reuses an older gen).
    // Inputs: ctx, lock, actor, detail.
    // Outputs: Ok(new_gen) or Err(ErrNoStandby | ErrBankHashMismatch | ErrStaleIncident | ...).
    // Side effects: Appends `rollback` to ledger, atomically writes head.json, swaps pre-built LiveBank Arc.
    // END_CONTRACT
    pub fn rollback(
        &mut self,
        ctx: &Ctx,
        lock: &StateLock,
        actor: Actor,
        detail: &str,
    ) -> SbResult<u64> {
        verify_lock_for_pilot(ctx, self.pilot, lock)?;
        self.verify_head_fresh_under_lock(ctx)?;

        let target = self.head.active.other();
        let target_info = self.head.banks.get(target).cloned().ok_or_else(|| {
            SbError::new(
                ErrCode::ErrNoStandby,
                format!("cannot rollback {}: no standby bank installed", self.pilot),
            )
        })?;
        let old_active_info = self.active_info().clone();

        // Full SHA-256 + CRC32 re-verification of BOTH banks + Spec load BEFORE WAL commit (S2-07)!
        let (target_bytes, _) = read_verified_bank_bytes(
            ctx,
            self.pilot,
            &target_info.wasm_sha256,
            Some(&target_info.crc32),
        )?;
        let (old_active_bytes, _) = read_verified_bank_bytes(
            ctx,
            self.pilot,
            &old_active_info.wasm_sha256,
            Some(&old_active_info.crc32),
        )?;

        let new_active_slot =
            Slot::load(&ctx.engine, &target_bytes, Some(&target_info.wasm_sha256))?;
        let new_standby_slot = Slot::load(
            &ctx.engine,
            &old_active_bytes,
            Some(&old_active_info.wasm_sha256),
        )?;
        let new_gen = self.head.r#gen + 1;
        let (cur_spec_sha, raw_spec, spec_path) = spec_sha_and_raw_spec_builtin(ctx, self.pilot)?;
        if cur_spec_sha != self.head.spec_sha {
            return Err(SbError::new(
                ErrCode::ErrStaleIncident,
                format!(
                    "refusing rollback for {}: contract spec_sha changed on disk (head={}, disk={})",
                    self.pilot, self.head.spec_sha, cur_spec_sha
                ),
            ));
        }
        let spec = pilot::parse_spec_bytes(self.pilot, &raw_spec, &spec_path)?;
        let new_live = Arc::new(LiveBank {
            pilot: self.pilot,
            r#gen: new_gen,
            active_pos: target,
            active_slot: new_active_slot,
            standby_slot: Some(new_standby_slot),
            spec,
        });

        let entry = LedgerEntry {
            v: 1,
            seq: 0,
            ts: String::new(),
            pilot: self.pilot,
            event: "rollback".to_string(),
            actor,
            r#gen: new_gen,
            active: target,
            a_sha: self.head.banks.a.as_ref().map(|b| b.wasm_sha256.clone()),
            b_sha: self.head.banks.b.as_ref().map(|b| b.wasm_sha256.clone()),
            cand_sha: None,
            spec_sha: cur_spec_sha,
            attempt: 0,
            gates: Some(target_info.gates),
            seed: None,
            receipt: None,
            promoted_count: self.head.promoted_count,
            hidden_commit: Some(self.head.hidden_commit.clone()),
            detail: detail.to_string(),
            prev: String::new(),
        };

        let (persisted, tip) = ledger::append_with_tip(&ledger_path(ctx, self.pilot), lock, entry)?;
        let mut head_opt = Some(self.head.clone());
        apply_entry_to_head(ctx, self.pilot, &mut head_opt, &persisted, &tip, None)?;
        let new_head = head_opt.expect("head exists");
        write_head_atomic(ctx, self.pilot, &new_head)?;

        // Infallible post-commit in-memory swap (S2-07).
        self.head = new_head;
        self.live = new_live;

        Ok(new_gen)
    }

    /// Appends a non-gen-bumping event (`stage`, `heal_reject`, `canary_pass`, `canary_fail`,
    /// `witness_clean`, `witness_hit`, `attack_reject`, `repair`) and updates `head.json`
    /// identically to ledger replay. Rejects stale `Bank` snapshots before writing (S2-06).
    pub fn record(&mut self, ctx: &Ctx, lock: &StateLock, mut entry: LedgerEntry) -> SbResult<()> {
        verify_lock_for_pilot(ctx, self.pilot, lock)?;
        self.verify_head_fresh_under_lock(ctx)?;
        if ledger::is_gen_bumping(&entry.event) {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!(
                    "active-changing event '{}' must use init/fault/promote/rollback, not record()",
                    entry.event
                ),
            ));
        }

        entry.v = 1;
        entry.pilot = self.pilot;
        entry.r#gen = self.head.r#gen;
        entry.active = self.head.active;
        entry.a_sha = self.head.banks.a.as_ref().map(|b| b.wasm_sha256.clone());
        entry.b_sha = self.head.banks.b.as_ref().map(|b| b.wasm_sha256.clone());
        // Only `witness_hit` (which appends to promoted.jsonl) may change spec_sha or promoted_count.
        if entry.event != "witness_hit" || entry.spec_sha.is_empty() {
            entry.spec_sha = self.head.spec_sha.clone();
        }
        if entry.event != "witness_hit" {
            entry.promoted_count = self.head.promoted_count;
        }
        if entry.hidden_commit.as_deref().is_some_and(|s| s.is_empty()) {
            entry.hidden_commit = None;
        }
        if entry.hidden_commit.is_none() && !self.head.hidden_commit.is_empty() {
            entry.hidden_commit = Some(self.head.hidden_commit.clone());
        }

        let (persisted, tip) = ledger::append_with_tip(&ledger_path(ctx, self.pilot), lock, entry)?;
        let mut head_opt = Some(self.head.clone());
        apply_entry_to_head(ctx, self.pilot, &mut head_opt, &persisted, &tip, None)?;
        let new_head = head_opt.expect("head exists");
        write_head_atomic(ctx, self.pilot, &new_head)?;
        self.head = new_head;
        Ok(())
    }

    /// Updates `head.status` atomically under lock while enforcing stale-snapshot check (S2-06)
    /// and ledger-replay consistency: refuses any unlogged status override that would diverge.
    pub fn set_status(&mut self, ctx: &Ctx, lock: &StateLock, s: Status) -> SbResult<()> {
        verify_lock_for_pilot(ctx, self.pilot, lock)?;
        self.verify_head_fresh_under_lock(ctx)?;
        if self.head.status != s {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!(
                    "refusing unlogged status change {:?} -> {:?} that would diverge from ledger replay",
                    self.head.status, s
                ),
            ));
        }
        write_head_atomic(ctx, self.pilot, &self.head)
    }

    // START_CONTRACT: Bank::load_readonly
    // Purpose: Strictly read-only bank loader shared by FFI, `serve --stdio`, `doctor-status`,
    //   `diff`, and UI GETs (SPEC-V2.md §2.1, D2-04). NEVER creates `.lock`, NEVER auto-repairs
    //   missing or 1-behind `head.json` (fails closed `ErrTampered("recovery_required...")`),
    //   enforces pre-read byte caps (`head.json <= 1 MiB`, `ledger.jsonl <= 32 MiB` / `<= 65536`
    //   lines, each `.wasm <= 131072 B`), checks `check_no_reparse` on state & contract paths,
    //   replays full ledger hash chain, verifies recomputed disk `spec_sha == head.spec_sha`, and
    //   re-hashes (SHA-256 + CRC32) + audits/compiles BOTH installed banks on the same buffer.
    // Inputs: ctx (read-only or normal Ctx), key (&PilotKey), pilots_dir (Option<&Path>).
    // Outputs: Ok(ReadonlyBank) or fail-closed SbError.
    // Side effects: ZERO filesystem writes, ZERO lock creation, ZERO clang invocation.
    // END_CONTRACT
    pub fn load_readonly(
        ctx: &Ctx,
        key: &PilotKey,
        pilots_dir: Option<&Path>,
    ) -> SbResult<ReadonlyBank> {
        fsx::validate_pilot_key(key)?;
        if let Some(pd) = pilots_dir {
            fsx::validate_path_allow_verbatim_disk(pd)?;
            fsx::check_no_reparse(pd)?;
        }
        fsx::check_no_reparse(&ctx.state)?;

        let pdir = pilot_state_dir_for_key(ctx, key);
        fsx::check_no_reparse(&pdir)?;
        if !pdir.exists() {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("pilot {} is not initialized", key),
            ));
        }

        let lpath = ledger_path_for_key(ctx, key);
        let hpath = head_path_for_key(ctx, key);
        let banks_dir = pdir.join("banks");
        fsx::check_no_reparse(&lpath)?;
        fsx::check_no_reparse(&hpath)?;
        fsx::check_no_reparse(&banks_dir)?;

        if !lpath.exists() {
            if hpath.exists() {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("head.json exists without ledger.jsonl for {}", key),
                ));
            }
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("pilot {} has no ledger.jsonl", key),
            ));
        }

        let raw_ledger = fsx::read_file_bounded(&lpath, MAX_LEDGER_BYTES).map_err(|e| {
            if e.code == ErrCode::ErrSourceTooLarge {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!(
                        "ledger.jsonl for {} exceeds {} byte cap",
                        key, MAX_LEDGER_BYTES
                    ),
                )
            } else {
                e
            }
        })?;
        let ledger_len = raw_ledger.len() as u64;
        let (derived_head, prev_derived_head) =
            replay_ledger_for_key_to_heads(ctx, key, &raw_ledger)?;

        let disk_bytes = match fsx::read_file_bounded_opt(&hpath, MAX_HEAD_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => {
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    format!(
                        "recovery_required: head.json missing for {} (read-only loader never repairs)",
                        key
                    ),
                ));
            }
            Err(e) if e.code == ErrCode::ErrSourceTooLarge => {
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    format!("head.json for {} exceeds {} byte cap", key, MAX_HEAD_BYTES),
                ));
            }
            Err(e) => return Err(e),
        };
        let head_bytes_sha256 = abi::sha256_hex(&disk_bytes);
        let disk_head: KeyHead = serde_json::from_slice(&disk_bytes).map_err(|e| {
            SbError::new(
                ErrCode::ErrTampered,
                format!("head.json malformed for {}: {}", key, e),
            )
        })?;
        if disk_head != derived_head {
            if prev_derived_head.as_ref() == Some(&disk_head) {
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    format!(
                        "recovery_required: head.json is 1 entry behind ledger for {} (OWNER must recover)",
                        key
                    ),
                ));
            }
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!(
                    "head.json diverged from ledger replay for {} (disk seq={}, tip={}; ledger seq={}, tip={})",
                    key,
                    disk_head.ledger_seq,
                    disk_head.ledger_tip,
                    derived_head.ledger_seq,
                    derived_head.ledger_tip
                ),
            ));
        }

        // Verify disk contract files (no reparse) match head.spec_sha, reading spec.json ONCE
        // so the verified bytes are the exact bytes parsed into `Spec` (zero TOCTOU).
        let (disk_spec_sha, spec_source) = spec_sha_and_spec_source_for_key(ctx, key, pilots_dir)?;
        if disk_spec_sha != derived_head.spec_sha {
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!(
                    "spec_sha mismatch for {}: head={}, disk={}",
                    key, derived_head.spec_sha, disk_spec_sha
                ),
            ));
        }
        let spec = spec_source.into_spec()?;

        // Re-hash (SHA-256 + CRC32) and Gate 0 audit/compile BOTH installed banks on the same buffer.
        let active_info = derived_head.banks.get(derived_head.active).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrTampered,
                format!(
                    "active bank {:?} missing in head for {}",
                    derived_head.active, key
                ),
            )
        })?;
        let (active_bytes, _) = read_verified_bank_bytes_for_key(
            ctx,
            key,
            &active_info.wasm_sha256,
            Some(&active_info.crc32),
        )?;
        let active_slot = Slot::load(&ctx.engine, &active_bytes, Some(&active_info.wasm_sha256))?;

        let standby_pos = derived_head.active.other();
        let standby_slot = if let Some(sinfo) = derived_head.banks.get(standby_pos) {
            let (sbytes, _) =
                read_verified_bank_bytes_for_key(ctx, key, &sinfo.wasm_sha256, Some(&sinfo.crc32))?;
            Some(Slot::load(&ctx.engine, &sbytes, Some(&sinfo.wasm_sha256))?)
        } else {
            None
        };

        Ok(ReadonlyBank {
            key: key.clone(),
            head: derived_head,
            head_bytes_sha256,
            ledger_len,
            spec,
            active_slot,
            standby_slot,
        })
    }

    /// Alias for `Bank::load_readonly` for callers preferring explicit `*_for_key` naming.
    pub fn load_readonly_for_key(
        ctx: &Ctx,
        key: &PilotKey,
        pilots_dir: Option<&Path>,
    ) -> SbResult<ReadonlyBank> {
        Self::load_readonly(ctx, key, pilots_dir)
    }
}
// END_BLOCK_BANK_OPS

// START_BLOCK_PILOT_KEY_BANK
/// PilotKey-compatible `head.json` struct sharing the EXACT §5.2 JSON wire format as `Head`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeyHead {
    pub v: u32,
    pub pilot: PilotKey,
    #[serde(rename = "gen")]
    pub r#gen: u64,
    pub active: BankPos,
    pub status: Status,
    pub banks: BankSlots,
    pub spec_sha: String,
    pub ledger_seq: u64,
    pub ledger_tip: String,
    pub promoted_count: u64,
    pub attempts_used: u32,
    pub tried: Vec<String>,
    pub quarantine: Vec<QuarantineEntry>,
    pub hidden_commit: String,
}

impl KeyHead {
    pub fn active_info(&self) -> Option<&BankInfo> {
        self.banks.get(self.active)
    }

    pub fn standby_info(&self) -> Option<&BankInfo> {
        self.banks.get(self.active.other())
    }

    pub fn is_quarantined(&self, wasm_sha256: &str, spec_sha256: &str) -> bool {
        self.quarantine
            .iter()
            .any(|q| q.wasm_sha == wasm_sha256 && q.spec_sha == spec_sha256)
    }

    /// Production SDK admission predicate (SPEC-V2.md §2.1, D2-05):
    /// `status == Healthy && active.verified && G0..G4 == Pass && !quarantined(active_sha, spec_sha)`.
    pub fn is_verified_ready(&self) -> bool {
        let Some(active) = self.active_info() else {
            return false;
        };
        self.status == Status::Healthy
            && active.verified
            && active.gates.pre_g4_ok()
            && active.gates.g4 == GateMark::Pass
            && !self.is_quarantined(&active.wasm_sha256, &self.spec_sha)
    }
}

impl From<Head> for KeyHead {
    fn from(h: Head) -> Self {
        KeyHead {
            v: h.v,
            pilot: PilotKey::Builtin(h.pilot),
            r#gen: h.r#gen,
            active: h.active,
            status: h.status,
            banks: h.banks,
            spec_sha: h.spec_sha,
            ledger_seq: h.ledger_seq,
            ledger_tip: h.ledger_tip,
            promoted_count: h.promoted_count,
            attempts_used: h.attempts_used,
            tried: h.tried,
            quarantine: h.quarantine,
            hidden_commit: h.hidden_commit,
        }
    }
}

impl TryFrom<KeyHead> for Head {
    type Error = SbError;

    fn try_from(h: KeyHead) -> SbResult<Self> {
        let pilot = h.pilot.as_builtin().ok_or_else(|| {
            SbError::new(
                ErrCode::ErrUnknownPilot,
                format!(
                    "cannot convert custom pilot '{}' head to v1 PilotId Head",
                    h.pilot
                ),
            )
        })?;
        Ok(Head {
            v: h.v,
            pilot,
            r#gen: h.r#gen,
            active: h.active,
            status: h.status,
            banks: h.banks,
            spec_sha: h.spec_sha,
            ledger_seq: h.ledger_seq,
            ledger_tip: h.ledger_tip,
            promoted_count: h.promoted_count,
            attempts_used: h.attempts_used,
            tried: h.tried,
            quarantine: h.quarantine,
            hidden_commit: h.hidden_commit,
        })
    }
}

/// Verified read-only bank snapshot returned by `Bank::load_readonly` (SPEC-V2.md §2.1).
pub struct ReadonlyBank {
    pub key: PilotKey,
    pub head: KeyHead,
    pub head_bytes_sha256: String,
    pub ledger_len: u64,
    pub spec: Spec,
    pub active_slot: Slot,
    pub standby_slot: Option<Slot>,
}

impl ReadonlyBank {
    pub fn active_info(&self) -> &BankInfo {
        self.head
            .banks
            .get(self.head.active)
            .expect("active bank info must exist")
    }

    pub fn standby_info(&self) -> Option<&BankInfo> {
        self.head.banks.get(self.head.active.other())
    }

    pub fn is_verified_ready(&self) -> bool {
        self.head.is_verified_ready()
    }

    pub fn eval(&self, input: &[u8], canary: bool) -> (Outcome, CallStats, u64) {
        let fuel = self.spec.fuel_budget(input.len());
        let (outcome, stats) = self
            .active_slot
            .call_fresh(input, CallOpts { fuel, canary });
        (outcome, stats, self.head.r#gen)
    }

    /// Reads and SHA-256 verifies the C source stored for bank `pos` (strictly read-only, bounded <= 65536 B).
    pub fn source(&self, ctx: &Ctx, pos: BankPos) -> SbResult<Vec<u8>> {
        let info = self.head.banks.get(pos).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrNoStandby,
                format!("no bank installed in position {:?}", pos),
            )
        })?;
        let path = source_c_path_for_key(ctx, &self.key, &info.src_sha256)?;
        let bytes = fsx::read_file_bounded(&path, 65_536)?;
        let actual = abi::sha256_hex(&bytes);
        if actual != info.src_sha256 {
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!(
                    "bank source SHA mismatch at {}: expected {}, got {}",
                    path.display(),
                    info.src_sha256,
                    actual
                ),
            ));
        }
        Ok(bytes)
    }
}

pub fn pilot_state_dir_for_key(ctx: &Ctx, key: &PilotKey) -> PathBuf {
    ctx.state.join(key.name())
}

pub fn ledger_path_for_key(ctx: &Ctx, key: &PilotKey) -> PathBuf {
    pilot_state_dir_for_key(ctx, key).join("ledger.jsonl")
}

pub fn head_path_for_key(ctx: &Ctx, key: &PilotKey) -> PathBuf {
    pilot_state_dir_for_key(ctx, key).join("head.json")
}

pub fn promoted_path_for_key(ctx: &Ctx, key: &PilotKey) -> PathBuf {
    pilot_state_dir_for_key(ctx, key).join("promoted.jsonl")
}

pub fn witness_seed_path_for_key(ctx: &Ctx, key: &PilotKey) -> PathBuf {
    pilot_state_dir_for_key(ctx, key).join("witness.seed")
}

pub fn witness_consumed_path_for_key(ctx: &Ctx, key: &PilotKey) -> PathBuf {
    pilot_state_dir_for_key(ctx, key).join("witness_consumed.jsonl")
}

pub fn bank_wasm_path_for_key(ctx: &Ctx, key: &PilotKey, sha256: &str) -> SbResult<PathBuf> {
    if !fsx::is_valid_sha256_hex(sha256) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid bank wasm sha256: {}", sha256),
        ));
    }
    Ok(pilot_state_dir_for_key(ctx, key)
        .join("banks")
        .join(format!("{}.wasm", sha256)))
}

pub fn source_c_path_for_key(ctx: &Ctx, key: &PilotKey, sha256: &str) -> SbResult<PathBuf> {
    if !fsx::is_valid_sha256_hex(sha256) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid source sha256: {}", sha256),
        ));
    }
    Ok(pilot_state_dir_for_key(ctx, key)
        .join("sources")
        .join(format!("{}.c", sha256)))
}

enum VerifiedSpecSource {
    BuiltinRaw(PilotId, Vec<u8>, PathBuf),
    CustomParsed(Spec),
}

impl VerifiedSpecSource {
    fn into_spec(self) -> SbResult<Spec> {
        match self {
            VerifiedSpecSource::BuiltinRaw(p, raw, path) => pilot::parse_spec_bytes(p, &raw, &path),
            VerifiedSpecSource::CustomParsed(spec) => Ok(spec),
        }
    }
}

fn parse_custom_spec_bytes(raw_bytes: &[u8], slug: &str) -> SbResult<custom::CustomSpec> {
    PilotKey::validate_custom_slug(slug)?;
    let raw_str = std::str::from_utf8(raw_bytes).map_err(|e| {
        SbError::new(
            ErrCode::ErrUsage,
            format!("custom spec.json is not valid UTF-8: {}", e),
        )
    })?;
    custom::reject_duplicate_json_keys(raw_str)?;
    let spec: custom::CustomSpec = serde_json::from_str(raw_str).map_err(|e| {
        SbError::new(
            ErrCode::ErrUsage,
            format!("invalid custom spec.json for '{}': {}", slug, e),
        )
    })?;
    spec.validate(slug)?;
    Ok(spec)
}

fn spec_sha_and_spec_source_for_key_with_promoted_bytes(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    promoted_bytes: &[u8],
) -> SbResult<(String, VerifiedSpecSource)> {
    if (promoted_bytes.len() as u64) > MAX_CONTRACT_FILE_BYTES {
        return Err(SbError::new(
            ErrCode::ErrSourceTooLarge,
            format!(
                "promoted.jsonl size {} exceeds {} byte limit",
                promoted_bytes.len(),
                MAX_CONTRACT_FILE_BYTES
            ),
        ));
    }
    match key {
        PilotKey::Builtin(p) => {
            let (sha, spec_bytes, spec_path) =
                spec_sha_with_promoted_bytes_and_raw_spec(ctx, *p, promoted_bytes)?;
            Ok((
                sha,
                VerifiedSpecSource::BuiltinRaw(*p, spec_bytes, spec_path),
            ))
        }
        PilotKey::Custom(slug) => {
            let pdir = custom::resolve_pilot_dir(&ctx.root, key, pilots_dir)?;
            // Read custom spec.json ONCE and both validate/parse and hash those exact bytes.
            let spec_path = pdir.join("spec.json");
            let spec_bytes = fsx::read_file_bounded(&spec_path, custom::MAX_CUSTOM_SPEC_BYTES)?;
            let cspec = parse_custom_spec_bytes(&spec_bytes, slug)?;

            let abi_path = ctx.root.join("include").join("slot_abi.h");
            let abi_bytes = fsx::read_file_bounded(&abi_path, MAX_CONTRACT_FILE_BYTES)?;
            let spec_md_bytes =
                fsx::read_file_bounded(&pdir.join("SPEC.md"), MAX_CONTRACT_FILE_BYTES)?;
            let golden_bytes =
                fsx::read_file_bounded(&pdir.join("golden.jsonl"), MAX_CONTRACT_FILE_BYTES)?;

            let hashed_items: [(String, &[u8]); 4] = [
                ("include/slot_abi.h".to_string(), &abi_bytes),
                (format!("custom/{}/spec.json", slug), &spec_bytes),
                (format!("custom/{}/SPEC.md", slug), &spec_md_bytes),
                (format!("custom/{}/golden.jsonl", slug), &golden_bytes),
            ];

            let mut hasher = Sha256::new();
            for (rel, bytes) in hashed_items {
                hasher.update(rel.as_bytes());
                hasher.update(b"\n");
                hasher.update(format!("{}\n", bytes.len()).as_bytes());
                hasher.update(bytes);
            }

            let prom_rel = format!("state/{}/promoted.jsonl", slug);
            hasher.update(prom_rel.as_bytes());
            hasher.update(b"\n");
            hasher.update(format!("{}\n", promoted_bytes.len()).as_bytes());
            hasher.update(promoted_bytes);

            let oracle_sha_str = if let Some(ref oc) = cspec.oracle {
                // Verify on-disk oracle bytes still match pinned oracle.sha256!
                let _ = custom::verify_oracle_artifact(&pdir, oc).map_err(SbError::from)?;
                oc.sha256.as_str()
            } else {
                ""
            };
            let oracle_rel = format!("custom/{}/oracle.sha256", slug);
            hasher.update(oracle_rel.as_bytes());
            hasher.update(b"\n");
            hasher.update(format!("{}\n", oracle_sha_str.len()).as_bytes());
            hasher.update(oracle_sha_str.as_bytes());

            Ok((
                abi::hex(&hasher.finalize()),
                VerifiedSpecSource::CustomParsed(cspec.to_spec()),
            ))
        }
    }
}

fn spec_sha_and_spec_source_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
) -> SbResult<(String, VerifiedSpecSource)> {
    let prom_path = promoted_path_for_key(ctx, key);
    let prom_bytes =
        fsx::read_file_bounded_opt(&prom_path, MAX_CONTRACT_FILE_BYTES)?.unwrap_or_default();
    spec_sha_and_spec_source_for_key_with_promoted_bytes(ctx, key, pilots_dir, &prom_bytes)
}

/// Computes `spec_sha` for any `PilotKey` using explicit `promoted_bytes`.
/// - Builtin: 100% identical to v1 `spec_sha_with_promoted_bytes` (+ bounded/reparse-checked reads).
/// - Custom: hashes `slot_abi.h`, `spec.json`, `SPEC.md`, `golden.jsonl`, `promoted.jsonl`, AND
///   verifies + hashes `oracle.sha256` against the actual oracle artifact on disk (SPEC-V2.md §3.1).
pub fn spec_sha_for_key_with_promoted_bytes(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    promoted_bytes: &[u8],
) -> SbResult<String> {
    spec_sha_and_spec_source_for_key_with_promoted_bytes(ctx, key, pilots_dir, promoted_bytes)
        .map(|(sha, _)| sha)
}

pub fn spec_sha_for_key(ctx: &Ctx, key: &PilotKey, pilots_dir: Option<&Path>) -> SbResult<String> {
    spec_sha_and_spec_source_for_key(ctx, key, pilots_dir).map(|(sha, _)| sha)
}

pub fn compute_hidden_commit_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
) -> SbResult<String> {
    let pdir = custom::resolve_pilot_dir(&ctx.root, key, pilots_dir)?;
    let hidden_path = pdir.join("hidden").join("witness_hidden.jsonl");
    let seed_path = witness_seed_path_for_key(ctx, key);

    let hidden_bytes = fsx::read_file_bounded(&hidden_path, MAX_CONTRACT_FILE_BYTES)?;
    let seed_bytes = match fsx::read_file_bounded_opt(&seed_path, 4096)? {
        Some(b) => b,
        None => {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("failed reading witness.seed {}", seed_path.display()),
            ));
        }
    };

    let mut hasher = Sha256::new();
    hasher.update(&hidden_bytes);
    hasher.update(&seed_bytes);
    Ok(abi::hex(&hasher.finalize()))
}

pub fn store_source_for_key<L: PilotLockRef>(
    ctx: &Ctx,
    key: &PilotKey,
    lock: &L,
    src: &[u8],
) -> SbResult<String> {
    verify_lock_ref_for_key(ctx, key, lock)?;
    if src.len() > 65_536 {
        return Err(SbError::new(
            ErrCode::ErrSourceTooLarge,
            format!("source size {} exceeds 65536 byte limit", src.len()),
        ));
    }
    let sha = abi::sha256_hex(src);
    let path = source_c_path_for_key(ctx, key, &sha)?;
    write_content_addressed(&path, src, &sha, 65_536)?;
    Ok(sha)
}

fn verify_lock_ref_for_key<L: PilotLockRef>(ctx: &Ctx, key: &PilotKey, lock: &L) -> SbResult<()> {
    if lock.pilot_name() != key.name() {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            format!("lock is for {}, expected {}", lock.pilot_name(), key),
        ));
    }
    let pdir = pilot_state_dir_for_key(ctx, key);
    fsx::ensure_dir_no_reparse(&pdir)?;
    let canon = fsx::canonicalize_no_reparse(&pdir)?;
    if canon != lock.pilot_dir() {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            format!(
                "lock dir {} does not match pilot dir {}",
                lock.pilot_dir().display(),
                canon.display()
            ),
        ));
    }
    Ok(())
}

fn write_key_head_atomic(ctx: &Ctx, key: &PilotKey, head: &KeyHead) -> SbResult<()> {
    let json = serde_json::to_vec_pretty(head).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("failed to serialize head.json: {}", e),
        )
    })?;
    fsx::atomic_write(&head_path_for_key(ctx, key), &json)
}

fn read_verified_bank_bytes_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    expected_sha: &str,
    expected_crc32: Option<&str>,
) -> SbResult<(Vec<u8>, String)> {
    let path = bank_wasm_path_for_key(ctx, key, expected_sha)?;
    let bytes = match fsx::read_file_bounded_opt(&path, MAX_WASM_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => {
            return Err(SbError::new(
                ErrCode::ErrBankHashMismatch,
                format!("missing bank artifact {}", path.display()),
            ));
        }
        Err(e) if e.code == ErrCode::ErrSourceTooLarge => {
            return Err(SbError::new(
                ErrCode::ErrBankHashMismatch,
                format!(
                    "bank artifact {} exceeds {} bytes",
                    path.display(),
                    MAX_WASM_BYTES
                ),
            ));
        }
        Err(e) => return Err(e),
    };
    let actual_sha = abi::sha256_hex(&bytes);
    if actual_sha != expected_sha {
        return Err(SbError::new(
            ErrCode::ErrBankHashMismatch,
            format!(
                "bank SHA-256 mismatch at {}: expected {}, got {}",
                path.display(),
                expected_sha,
                actual_sha
            ),
        ));
    }
    let actual_crc = abi::crc32_hex(&bytes);
    if let Some(exp_crc) = expected_crc32
        && actual_crc != exp_crc
    {
        return Err(SbError::new(
            ErrCode::ErrBankHashMismatch,
            format!(
                "bank CRC32 mismatch at {}: expected {}, got {}",
                path.display(),
                exp_crc,
                actual_crc
            ),
        ));
    }
    Ok((bytes, actual_crc))
}

fn apply_key_entry_to_head(
    ctx: &Ctx,
    key: &PilotKey,
    head_opt: &mut Option<KeyHead>,
    entry: &KeyLedgerEntry,
    line_tip: &str,
    known_bank_meta: Option<(&str, usize, &str)>,
) -> SbResult<()> {
    match entry.event.as_str() {
        "init" => {
            let wasm_sha = match entry.active {
                BankPos::A => entry.a_sha.clone(),
                BankPos::B => entry.b_sha.clone(),
            }
            .ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    "init ledger entry missing active bank sha",
                )
            })?;
            let (crc32, wasm_bytes, src_sha256) = match known_bank_meta {
                Some((c, b, s)) => (c.to_string(), b, s.to_string()),
                None => {
                    let (bytes, crc) = read_verified_bank_bytes_for_key(ctx, key, &wasm_sha, None)?;
                    (crc, bytes.len(), extract_src_sha(&entry.detail))
                }
            };
            let gates = entry.gates.unwrap_or_else(GateMarks::all_skip);
            let verified = is_fully_verified(&gates);
            let info = BankInfo {
                wasm_sha256: wasm_sha,
                crc32,
                src_sha256,
                wasm_bytes,
                gen_installed: entry.r#gen,
                origin: "init".to_string(),
                verified,
                gates,
                backend_kind: BACKEND_KIND_V1.to_string(),
                engine: ENGINE_ID.to_string(),
            };
            let mut banks = BankSlots { a: None, b: None };
            banks.set(entry.active, Some(info));
            *head_opt = Some(KeyHead {
                v: 1,
                pilot: entry.pilot.clone(),
                r#gen: entry.r#gen,
                active: entry.active,
                status: if verified {
                    Status::Healthy
                } else {
                    Status::Degraded
                },
                banks,
                spec_sha: entry.spec_sha.clone(),
                ledger_seq: entry.seq,
                ledger_tip: line_tip.to_string(),
                promoted_count: entry.promoted_count,
                attempts_used: 0,
                tried: Vec::new(),
                quarantine: Vec::new(),
                hidden_commit: entry.hidden_commit.clone().unwrap_or_default(),
            });
        }
        "fault_inject" | "swap" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "transition before init")
            })?;
            let spec_changed = entry.spec_sha != head.spec_sha;
            let target = entry.active;
            let wasm_sha = match target {
                BankPos::A => entry.a_sha.clone(),
                BankPos::B => entry.b_sha.clone(),
            }
            .ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("{} ledger entry missing target bank sha", entry.event),
                )
            })?;
            let (crc32, wasm_bytes, src_sha256) = match known_bank_meta {
                Some((c, b, s)) => (c.to_string(), b, s.to_string()),
                None => {
                    let (bytes, crc) = read_verified_bank_bytes_for_key(ctx, key, &wasm_sha, None)?;
                    (crc, bytes.len(), extract_src_sha(&entry.detail))
                }
            };
            let is_fault = entry.event == "fault_inject";
            let gates = entry.gates.unwrap_or_else(|| {
                if is_fault {
                    GateMarks {
                        g0: GateMark::Pass,
                        g1: GateMark::Skip,
                        g2: GateMark::Skip,
                        g3: GateMark::Skip,
                        g4: GateMark::Skip,
                    }
                } else {
                    GateMarks::pre_g4_pass()
                }
            });
            let verified = !is_fault && is_fully_verified(&gates);
            let info = BankInfo {
                wasm_sha256: wasm_sha,
                crc32,
                src_sha256,
                wasm_bytes,
                gen_installed: entry.r#gen,
                origin: if is_fault {
                    "fault".to_string()
                } else {
                    "heal".to_string()
                },
                verified,
                gates,
                backend_kind: BACKEND_KIND_V1.to_string(),
                engine: ENGINE_ID.to_string(),
            };
            if spec_changed && let Some(standby) = head.banks.get_mut(target.other()) {
                invalidate_bank_verification(standby);
            }
            head.banks.set(target, Some(info));
            head.active = target;
            head.r#gen = entry.r#gen;
            head.status = if verified {
                Status::Healthy
            } else {
                Status::Degraded
            };
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
            head.attempts_used = 0;
            head.tried.clear();
        }
        "rollback" => {
            let head = head_opt
                .as_mut()
                .ok_or_else(|| SbError::new(ErrCode::ErrLedgerIntegrity, "rollback before init"))?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
            }
            let target = entry.active;
            let expected_sha = match target {
                BankPos::A => entry.a_sha.as_deref(),
                BankPos::B => entry.b_sha.as_deref(),
            };
            let target_verified = {
                let info = head.banks.get(target).ok_or_else(|| {
                    SbError::new(
                        ErrCode::ErrLedgerIntegrity,
                        "rollback target bank missing in ledger replay",
                    )
                })?;
                if expected_sha != Some(info.wasm_sha256.as_str()) {
                    return Err(SbError::new(
                        ErrCode::ErrLedgerIntegrity,
                        "rollback target bank sha mismatch in ledger",
                    ));
                }
                info.verified
            };
            head.active = target;
            head.r#gen = entry.r#gen;
            head.status = if target_verified {
                Status::Healthy
            } else {
                Status::Degraded
            };
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
            head.attempts_used = 0;
            head.tried.clear();
        }
        "heal_reject" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "heal_reject before init")
            })?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
                if head.status == Status::Healthy {
                    head.status = Status::Degraded;
                }
            }
            if entry.gates.as_ref().is_some_and(|g| g.g1 != GateMark::Skip) {
                head.attempts_used = head.attempts_used.saturating_add(1);
            }
            if let Some(ref sha) = entry.cand_sha
                && !head.tried.contains(sha)
            {
                head.tried.push(sha.clone());
            }
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        "canary_pass" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "canary_pass before init")
            })?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
            }
            let verified = if let Some(info) = head.banks.get_mut(head.active) {
                info.gates.g4 = GateMark::Pass;
                info.verified = is_fully_verified(&info.gates);
                info.verified
            } else {
                false
            };
            head.status = if verified {
                Status::Healthy
            } else {
                Status::Degraded
            };
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        "canary_fail" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "canary_fail before init")
            })?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
            }
            let active_sha = head.banks.get(head.active).map(|b| b.wasm_sha256.clone());
            if let Some(info) = head.banks.get_mut(head.active) {
                info.gates.g4 = GateMark::Fail;
                info.verified = false;
            }
            if let Some(failed_sha) = entry.cand_sha.clone().or(active_sha) {
                push_quarantine(&mut head.quarantine, failed_sha, entry.spec_sha.clone());
            }
            head.status = Status::Degraded;
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        "witness_hit" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "witness_hit before init")
            })?;
            let spec_changed = entry.spec_sha != head.spec_sha;
            let active_sha = head.banks.get(head.active).map(|b| b.wasm_sha256.clone());
            if spec_changed {
                invalidate_all_banks(&mut head.banks);
            } else if let Some(info) = head.banks.get_mut(head.active) {
                info.verified = false;
            }
            if let Some(failed_sha) = entry.cand_sha.clone().or(active_sha) {
                push_quarantine(&mut head.quarantine, failed_sha, entry.spec_sha.clone());
            }
            head.status = Status::DegradedNeedsHeal;
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        "oracle_degrade" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(ErrCode::ErrLedgerIntegrity, "oracle_degrade before init")
            })?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
            }
            if let Some(info) = head.banks.get_mut(head.active) {
                info.verified = false;
                info.gates.g4 = GateMark::Skip;
            }
            head.status = Status::Degraded;
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        "stage" | "witness_clean" | "attack_reject" | "repair" => {
            let head = head_opt.as_mut().ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("{} before init", entry.event),
                )
            })?;
            if entry.spec_sha != head.spec_sha {
                invalidate_all_banks(&mut head.banks);
                if head.status == Status::Healthy {
                    head.status = Status::Degraded;
                }
            }
            head.spec_sha = entry.spec_sha.clone();
            head.ledger_seq = entry.seq;
            head.ledger_tip = line_tip.to_string();
            head.promoted_count = entry.promoted_count;
            if let Some(ref hc) = entry.hidden_commit {
                head.hidden_commit = hc.clone();
            }
        }
        other => {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("unknown event during replay: {}", other),
            ));
        }
    }
    Ok(())
}

fn replay_ledger_for_key_to_heads(
    ctx: &Ctx,
    key: &PilotKey,
    raw: &[u8],
) -> SbResult<(KeyHead, Option<KeyHead>)> {
    let (entries, _final_tip) = ledger::verify_bytes_for_key(raw)?;
    let body = &raw[..raw.len() - 1];
    let lines: Vec<&[u8]> = body.split(|&b| b == b'\n').collect();
    if lines.len() != entries.len() {
        return Err(SbError::new(
            ErrCode::ErrLedgerIntegrity,
            "internal line count mismatch during ledger replay",
        ));
    }

    let mut head_opt: Option<KeyHead> = None;
    let mut prev_head: Option<KeyHead> = None;
    let total = entries.len();
    for (idx, (entry, line)) in entries.iter().zip(lines.iter()).enumerate() {
        if &entry.pilot != key {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!("ledger belongs to pilot {}, requested {}", entry.pilot, key),
            ));
        }
        if idx + 1 == total && total > 1 {
            prev_head = head_opt.clone();
        }
        let tip = abi::sha256_hex(line);
        apply_key_entry_to_head(ctx, key, &mut head_opt, entry, &tip, None)?;
    }

    let head = head_opt.ok_or_else(|| {
        SbError::new(ErrCode::ErrLedgerIntegrity, "empty ledger produced no head")
    })?;
    Ok((head, prev_head))
}

/// Immutable Arc-shared live serving snapshot for any `PilotKey` (built-in or custom)
/// enabling lock-free concurrent WASM execution once cloned from an `RwLock` holder.
pub struct LiveBankCore {
    pub key: PilotKey,
    pub r#gen: u64,
    pub active_pos: BankPos,
    pub active_slot: Slot,
    pub standby_slot: Option<Slot>,
    pub spec: Spec,
}

impl LiveBankCore {
    pub fn eval(&self, input: &[u8], canary: bool) -> (Outcome, CallStats, u64) {
        let fuel = self.spec.fuel_budget(input.len());
        let (outcome, stats) = self
            .active_slot
            .call_fresh(input, CallOpts { fuel, canary });
        (outcome, stats, self.r#gen)
    }
}

/// Read-write dual-bank manager supporting any `PilotKey` (built-in or custom) with the exact
/// same WAL, crash recovery, quarantine, CAS, and dual-bank re-verification invariants as `Bank`.
pub struct BankCore {
    key: PilotKey,
    head: KeyHead,
    live: Arc<LiveBankCore>,
    pilots_dir: Option<PathBuf>,
}

impl BankCore {
    fn load_under_verified_lock(
        ctx: &Ctx,
        key: &PilotKey,
        pilots_dir: Option<&Path>,
    ) -> SbResult<BankCore> {
        let pdir = pilot_state_dir_for_key(ctx, key);
        fsx::check_no_reparse(&pdir)?;
        if !pdir.exists() {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("pilot {} is not initialized", key),
            ));
        }
        let lpath = ledger_path_for_key(ctx, key);
        let hpath = head_path_for_key(ctx, key);
        fsx::check_no_reparse(&lpath)?;
        fsx::check_no_reparse(&hpath)?;

        if !lpath.exists() {
            if hpath.exists() {
                return Err(SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("head.json exists without ledger.jsonl for {}", key),
                ));
            }
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("pilot {} has no ledger.jsonl", key),
            ));
        }

        let raw_ledger = fsx::read_file_bounded(&lpath, MAX_LEDGER_BYTES).map_err(|e| {
            if e.code == ErrCode::ErrSourceTooLarge {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!(
                        "ledger.jsonl for {} exceeds {} byte cap",
                        key, MAX_LEDGER_BYTES
                    ),
                )
            } else {
                e
            }
        })?;
        let (derived_head, prev_derived_head) =
            replay_ledger_for_key_to_heads(ctx, key, &raw_ledger)?;

        match fsx::read_file_bounded_opt(&hpath, MAX_HEAD_BYTES) {
            Ok(None) => {
                write_key_head_atomic(ctx, key, &derived_head)?;
            }
            Ok(Some(disk_bytes)) => {
                let disk_head: KeyHead = serde_json::from_slice(&disk_bytes).map_err(|e| {
                    SbError::new(
                        ErrCode::ErrTampered,
                        format!("head.json malformed for {}: {}", key, e),
                    )
                })?;
                if disk_head == derived_head {
                    // Exact match.
                } else if prev_derived_head.as_ref() == Some(&disk_head) {
                    write_key_head_atomic(ctx, key, &derived_head)?;
                } else {
                    return Err(SbError::new(
                        ErrCode::ErrTampered,
                        format!(
                            "head.json diverged from ledger replay under lock for {} (disk seq={}, tip={}; ledger seq={}, tip={})",
                            key,
                            disk_head.ledger_seq,
                            disk_head.ledger_tip,
                            derived_head.ledger_seq,
                            derived_head.ledger_tip
                        ),
                    ));
                }
            }
            Err(e) if e.code == ErrCode::ErrSourceTooLarge => {
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    format!("head.json for {} exceeds {} byte cap", key, MAX_HEAD_BYTES),
                ));
            }
            Err(e) => return Err(e),
        }

        Self::finish_load_from_head_with_spec(ctx, key, pilots_dir, derived_head, None)
    }

    fn finish_load_from_head_with_spec(
        ctx: &Ctx,
        key: &PilotKey,
        pilots_dir: Option<&Path>,
        derived_head: KeyHead,
        verified_spec: Option<VerifiedSpecSource>,
    ) -> SbResult<BankCore> {
        let spec = match verified_spec {
            Some(src) => src.into_spec()?,
            None => {
                let (disk_spec_sha, spec_source) =
                    spec_sha_and_spec_source_for_key(ctx, key, pilots_dir)?;
                if disk_spec_sha != derived_head.spec_sha {
                    return Err(SbError::new(
                        ErrCode::ErrTampered,
                        format!(
                            "spec_sha mismatch for {}: head={}, disk={}",
                            key, derived_head.spec_sha, disk_spec_sha
                        ),
                    ));
                }
                spec_source.into_spec()?
            }
        };

        let active_info = derived_head.banks.get(derived_head.active).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrTampered,
                format!(
                    "active bank {:?} missing in head for {}",
                    derived_head.active, key
                ),
            )
        })?;
        let (active_bytes, _) = read_verified_bank_bytes_for_key(
            ctx,
            key,
            &active_info.wasm_sha256,
            Some(&active_info.crc32),
        )?;
        let active_slot = Slot::load(&ctx.engine, &active_bytes, Some(&active_info.wasm_sha256))?;

        let standby_pos = derived_head.active.other();
        let standby_slot = if let Some(sinfo) = derived_head.banks.get(standby_pos) {
            let (sbytes, _) =
                read_verified_bank_bytes_for_key(ctx, key, &sinfo.wasm_sha256, Some(&sinfo.crc32))?;
            Some(Slot::load(&ctx.engine, &sbytes, Some(&sinfo.wasm_sha256))?)
        } else {
            None
        };

        let live = Arc::new(LiveBankCore {
            key: key.clone(),
            r#gen: derived_head.r#gen,
            active_pos: derived_head.active,
            active_slot,
            standby_slot,
            spec,
        });

        Ok(BankCore {
            key: key.clone(),
            head: derived_head,
            live,
            pilots_dir: pilots_dir.map(PathBuf::from),
        })
    }

    pub fn load_locked<L: PilotLockRef>(
        ctx: &Ctx,
        key: &PilotKey,
        pilots_dir: Option<&Path>,
        lock: &L,
    ) -> SbResult<BankCore> {
        verify_lock_ref_for_key(ctx, key, lock)?;
        Self::load_under_verified_lock(ctx, key, pilots_dir)
    }

    pub fn load(ctx: &Ctx, key: &PilotKey, pilots_dir: Option<&Path>) -> SbResult<BankCore> {
        fsx::validate_pilot_key(key)?;
        let pdir = pilot_state_dir_for_key(ctx, key);
        fsx::check_no_reparse(&pdir)?;
        if !pdir.exists() {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("pilot {} is not initialized", key),
            ));
        }

        let lpath = ledger_path_for_key(ctx, key);
        let hpath = head_path_for_key(ctx, key);
        fsx::check_no_reparse(&lpath)?;
        fsx::check_no_reparse(&hpath)?;

        let canon_pdir = match fsx::canonicalize_no_reparse(&pdir) {
            Ok(c) => c,
            Err(e) if e.code != ErrCode::ErrReparsePoint && !pdir.exists() => {
                return Err(SbError::new(
                    ErrCode::ErrStateMissing,
                    format!("pilot {} is not initialized", key),
                ));
            }
            Err(e) => return Err(e),
        };
        let canon_lock_path = canon_pdir.join(".lock");
        if fsx::is_locked_by_current_thread(&canon_lock_path) {
            return Self::load_under_verified_lock(ctx, key, pilots_dir);
        }

        if let Ok(raw_ledger) = fsx::read_file_bounded(&lpath, MAX_LEDGER_BYTES)
            && let Ok((derived_head, _)) = replay_ledger_for_key_to_heads(ctx, key, &raw_ledger)
            && let Ok(Some(disk_bytes)) = fsx::read_file_bounded_opt(&hpath, MAX_HEAD_BYTES)
            && let Ok(disk_head) = serde_json::from_slice::<KeyHead>(&disk_bytes)
            && disk_head == derived_head
            && let Ok((disk_spec_sha, spec_source)) =
                spec_sha_and_spec_source_for_key(ctx, key, pilots_dir)
            && disk_spec_sha == derived_head.spec_sha
        {
            return Self::finish_load_from_head_with_spec(
                ctx,
                key,
                pilots_dir,
                derived_head,
                Some(spec_source),
            );
        }

        let mut last_lock_err: Option<SbError> = None;
        for attempt in 0..25u32 {
            match fsx::lock_key_existing(&ctx.state, key) {
                Ok(_lock) => return Self::load_under_verified_lock(ctx, key, pilots_dir),
                Err(e) if e.code == ErrCode::ErrLocked && attempt < 24 => {
                    last_lock_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_lock_err.unwrap_or_else(|| {
            SbError::new(
                ErrCode::ErrLocked,
                format!("pilot {} lock held during head reconciliation", key),
            )
        }))
    }

    /// Initializes a fresh pilot state directory from an already-compiled & audited `Build` +
    /// `GateMarks` (works for both built-in and custom pilots; caller runs G4 afterwards if
    /// `from_good == true`, using the returned `KeyLock`).
    #[allow(clippy::too_many_arguments)]
    pub fn init_from_build(
        ctx: &Ctx,
        key: &PilotKey,
        pilots_dir: Option<&Path>,
        build: &Build,
        src_bytes: &[u8],
        gates: GateMarks,
        from_good: bool,
        seed: u64,
    ) -> SbResult<(BankCore, fsx::KeyLock)> {
        fsx::validate_pilot_key(key)?;
        if src_bytes.len() > 65_536 {
            return Err(SbError::new(
                ErrCode::ErrSourceTooLarge,
                format!(
                    "init_from_build source size {} exceeds 65536 byte limit",
                    src_bytes.len()
                ),
            ));
        }
        let actual_src_sha = abi::sha256_hex(src_bytes);
        if actual_src_sha != build.src_sha256 {
            return Err(SbError::new(
                ErrCode::ErrBankHashMismatch,
                format!(
                    "init_from_build src_bytes SHA-256 mismatch: build={}, actual={}",
                    build.src_sha256, actual_src_sha
                ),
            ));
        }

        let pdir = pilot_state_dir_for_key(ctx, key);
        fsx::check_no_reparse(&ctx.state)?;
        fsx::check_no_reparse(&pdir)?;
        if pdir.exists() {
            return Err(SbError::new(
                ErrCode::ErrStateExists,
                format!(
                    "pilot {} state directory already exists at {}",
                    key,
                    pdir.display()
                ),
            ));
        }

        let slot = Slot::load(&ctx.engine, &build.wasm, Some(&build.wasm_sha256))?;

        // Preflight contract files, witness_hidden.jsonl, CSPRNG, and artifact paths BEFORE creating pdir.
        let seed_hex = fsx::try_random_hex64()?;
        let (cur_spec_sha, spec_source) =
            spec_sha_and_spec_source_for_key_with_promoted_bytes(ctx, key, pilots_dir, b"")?;
        let spec = spec_source.into_spec()?;
        let contract_pdir = custom::resolve_pilot_dir(&ctx.root, key, pilots_dir)?;
        let hidden_path = contract_pdir.join("hidden").join("witness_hidden.jsonl");
        let hidden_bytes = fsx::read_file_bounded(&hidden_path, MAX_CONTRACT_FILE_BYTES)?;
        let hidden_commit = {
            let mut hasher = Sha256::new();
            hasher.update(&hidden_bytes);
            hasher.update(seed_hex.as_bytes());
            abi::hex(&hasher.finalize())
        };
        let wasm_path = bank_wasm_path_for_key(ctx, key, &build.wasm_sha256)?;
        let _ = source_c_path_for_key(ctx, key, &build.src_sha256)?;

        fsx::ensure_dir_no_reparse(&ctx.state)?;
        match fs::create_dir(&pdir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(SbError::new(
                    ErrCode::ErrStateExists,
                    format!(
                        "pilot {} state directory already exists at {}",
                        key,
                        pdir.display()
                    ),
                ));
            }
            Err(e) => return Err(SbError::from(e)),
        }

        let init_commit =
            (|| -> SbResult<(fsx::KeyLock, KeyLedgerEntry, String, String, String)> {
                fsx::check_no_reparse(&pdir)?;
                for sub in ["banks", "sources", "receipts", "incidents"] {
                    fsx::ensure_dir_no_reparse(&pdir.join(sub))?;
                }
                let lock = fsx::lock_key(&ctx.state, key)?;

                let wseed_path = witness_seed_path_for_key(ctx, key);
                fsx::atomic_write(&wseed_path, seed_hex.as_bytes())?;
                let prom_path = promoted_path_for_key(ctx, key);
                fsx::atomic_write(&prom_path, b"")?;

                write_content_addressed(
                    &wasm_path,
                    &build.wasm,
                    &build.wasm_sha256,
                    MAX_WASM_BYTES,
                )?;
                let src_sha = store_source_for_key(ctx, key, &lock, src_bytes)?;

                let crc32 = abi::crc32_hex(&build.wasm);
                let entry = KeyLedgerEntry {
                    v: 1,
                    seq: 1,
                    ts: String::new(),
                    pilot: key.clone(),
                    event: "init".to_string(),
                    actor: Actor::Owner,
                    r#gen: 1,
                    active: BankPos::A,
                    a_sha: Some(build.wasm_sha256.clone()),
                    b_sha: None,
                    cand_sha: Some(build.wasm_sha256.clone()),
                    spec_sha: cur_spec_sha,
                    attempt: 0,
                    gates: Some(gates),
                    seed: Some(format!("{:016x}", seed)),
                    receipt: None,
                    promoted_count: 0,
                    hidden_commit: Some(hidden_commit),
                    detail: format!(
                        "init {} src={}",
                        if from_good { "good" } else { "faulty" },
                        src_sha
                    ),
                    prev: String::new(),
                };

                let (persisted, tip) =
                    ledger::append_for_key_with_tip(&ledger_path_for_key(ctx, key), &lock, entry)?;
                Ok((lock, persisted, tip, crc32, src_sha))
            })();

        let (lock, persisted, tip, crc32, src_sha) = match init_commit {
            Ok(v) => v,
            Err(e) => {
                // Lock (if acquired) has already dropped; remove newly created pdir if WAL did not commit.
                let wal_committed =
                    ledger::read_verified_for_key(&ledger_path_for_key(ctx, key)).is_ok();
                if !wal_committed && fsx::check_no_reparse(&pdir).is_ok() {
                    let _ = fs::remove_dir_all(&pdir);
                }
                return Err(e);
            }
        };
        let mut head_opt = None;
        apply_key_entry_to_head(
            ctx,
            key,
            &mut head_opt,
            &persisted,
            &tip,
            Some((&crc32, build.wasm.len(), &src_sha)),
        )?;
        let head = head_opt.expect("init entry must construct head");
        write_key_head_atomic(ctx, key, &head)?;

        let live = Arc::new(LiveBankCore {
            key: key.clone(),
            r#gen: head.r#gen,
            active_pos: head.active,
            active_slot: slot,
            standby_slot: None,
            spec,
        });
        Ok((
            BankCore {
                key: key.clone(),
                head,
                live,
                pilots_dir: pilots_dir.map(PathBuf::from),
            },
            lock,
        ))
    }

    pub fn head(&self) -> &KeyHead {
        &self.head
    }

    pub fn key(&self) -> &PilotKey {
        &self.key
    }

    pub fn active(&self) -> &Slot {
        &self.live.active_slot
    }

    pub fn standby(&self) -> Option<&Slot> {
        self.live.standby_slot.as_ref()
    }

    pub fn active_info(&self) -> &BankInfo {
        self.head
            .banks
            .get(self.head.active)
            .expect("active bank info must exist")
    }

    pub fn standby_info(&self) -> Option<&BankInfo> {
        self.head.banks.get(self.head.active.other())
    }

    pub fn snapshot(&self) -> Arc<LiveBankCore> {
        Arc::clone(&self.live)
    }

    pub fn eval(&self, input: &[u8], canary: bool) -> (Outcome, CallStats, u64) {
        self.live.eval(input, canary)
    }

    pub fn source(&self, ctx: &Ctx, pos: BankPos) -> SbResult<Vec<u8>> {
        let info = self.head.banks.get(pos).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrNoStandby,
                format!("no bank installed in position {:?}", pos),
            )
        })?;
        let path = source_c_path_for_key(ctx, &self.key, &info.src_sha256)?;
        let bytes = fsx::read_file_bounded(&path, 65_536)?;
        let actual = abi::sha256_hex(&bytes);
        if actual != info.src_sha256 {
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!(
                    "bank source SHA mismatch at {}: expected {}, got {}",
                    path.display(),
                    info.src_sha256,
                    actual
                ),
            ));
        }
        Ok(bytes)
    }

    pub fn verify_both_banks_on_disk(&self, ctx: &Ctx) -> SbResult<()> {
        for pos in [BankPos::A, BankPos::B] {
            if let Some(info) = self.head.banks.get(pos) {
                let _ = read_verified_bank_bytes_for_key(
                    ctx,
                    &self.key,
                    &info.wasm_sha256,
                    Some(&info.crc32),
                )?;
            }
        }
        Ok(())
    }

    pub fn check_cas(
        &self,
        spec_sha256: &str,
        base_gen: u64,
        base_wasm_sha256: &str,
        attempt: u32,
    ) -> SbResult<()> {
        if self.head.attempts_used >= MAX_ATTEMPTS {
            return Err(SbError::new(
                ErrCode::ErrAttemptsExhausted,
                format!(
                    "max heal attempts ({}) exhausted at gen {}",
                    MAX_ATTEMPTS, self.head.r#gen
                ),
            ));
        }
        let expected_attempt = self.head.attempts_used + 1;
        let active_sha = self.active_info().wasm_sha256.as_str();
        if spec_sha256 != self.head.spec_sha
            || base_gen != self.head.r#gen
            || base_wasm_sha256 != active_sha
            || attempt != expected_attempt
        {
            return Err(SbError::new(
                ErrCode::ErrStaleIncident,
                format!(
                    "CAS mismatch: got (spec={}, gen={}, wasm={}, attempt={}), expected (spec={}, gen={}, wasm={}, attempt={})",
                    spec_sha256,
                    base_gen,
                    base_wasm_sha256,
                    attempt,
                    self.head.spec_sha,
                    self.head.r#gen,
                    active_sha,
                    expected_attempt
                ),
            ));
        }
        Ok(())
    }

    pub fn is_quarantined(&self, wasm_sha256: &str, spec_sha256: &str) -> bool {
        self.head.is_quarantined(wasm_sha256, spec_sha256)
    }

    pub fn is_tried(&self, wasm_sha256: &str) -> bool {
        self.head.tried.iter().any(|s| s == wasm_sha256)
    }

    fn verify_head_fresh_under_lock(&self, ctx: &Ctx) -> SbResult<()> {
        let (entries, tip) =
            ledger::read_verified_for_key_with_tip(&ledger_path_for_key(ctx, &self.key))?;
        let last = entries.last().ok_or_else(|| {
            SbError::new(
                ErrCode::ErrLedgerIntegrity,
                "verified ledger has no entries",
            )
        })?;
        if last.seq != self.head.ledger_seq || tip != self.head.ledger_tip {
            return Err(SbError::new(
                ErrCode::ErrStaleIncident,
                format!(
                    "stale BankCore snapshot for {}: snapshot (seq={}, tip={}), disk (seq={}, tip={})",
                    self.key, self.head.ledger_seq, self.head.ledger_tip, last.seq, tip
                ),
            ));
        }
        Ok(())
    }

    pub fn fault<L: PilotLockRef>(&mut self, ctx: &Ctx, lock: &L) -> SbResult<u64> {
        verify_lock_ref_for_key(ctx, &self.key, lock)?;
        self.verify_head_fresh_under_lock(ctx)?;
        self.verify_both_banks_on_disk(ctx)?;

        let tc = ctx.require_toolchain()?;
        let pdir = custom::resolve_pilot_dir(&ctx.root, &self.key, self.pilots_dir.as_deref())?;
        let src_path = pdir.join("faulty.c");
        let src_bytes = fsx::read_file_bounded(&src_path, 65_536)?;

        let build = compiler::compile(tc, &src_bytes)?;
        let new_slot = Slot::load(&ctx.engine, &build.wasm, Some(&build.wasm_sha256))?;

        let old_active_info = self.active_info().clone();
        let (old_bytes, _) = read_verified_bank_bytes_for_key(
            ctx,
            &self.key,
            &old_active_info.wasm_sha256,
            Some(&old_active_info.crc32),
        )?;
        let standby_slot = Slot::load(&ctx.engine, &old_bytes, Some(&old_active_info.wasm_sha256))?;
        let spec = custom::load_spec_for_key(&ctx.root, &self.key, self.pilots_dir.as_deref())?;

        let wasm_path = bank_wasm_path_for_key(ctx, &self.key, &build.wasm_sha256)?;
        write_content_addressed(&wasm_path, &build.wasm, &build.wasm_sha256, MAX_WASM_BYTES)?;
        let src_sha = store_source_for_key(ctx, &self.key, lock, &src_bytes)?;

        let target = self.head.active.other();
        let new_gen = self.head.r#gen + 1;
        let cur_spec_sha = spec_sha_for_key(ctx, &self.key, self.pilots_dir.as_deref())?;
        let crc32 = abi::crc32_hex(&build.wasm);

        let new_live = Arc::new(LiveBankCore {
            key: self.key.clone(),
            r#gen: new_gen,
            active_pos: target,
            active_slot: new_slot,
            standby_slot: Some(standby_slot),
            spec,
        });

        let (a_sha, b_sha) = match target {
            BankPos::A => (
                Some(build.wasm_sha256.clone()),
                self.head.banks.b.as_ref().map(|b| b.wasm_sha256.clone()),
            ),
            BankPos::B => (
                self.head.banks.a.as_ref().map(|b| b.wasm_sha256.clone()),
                Some(build.wasm_sha256.clone()),
            ),
        };

        let gates = GateMarks {
            g0: GateMark::Pass,
            g1: GateMark::Skip,
            g2: GateMark::Skip,
            g3: GateMark::Skip,
            g4: GateMark::Skip,
        };

        let entry = KeyLedgerEntry {
            v: 1,
            seq: 0,
            ts: String::new(),
            pilot: self.key.clone(),
            event: "fault_inject".to_string(),
            actor: Actor::Host,
            r#gen: new_gen,
            active: target,
            a_sha,
            b_sha,
            cand_sha: Some(build.wasm_sha256.clone()),
            spec_sha: cur_spec_sha,
            attempt: 0,
            gates: Some(gates),
            seed: None,
            receipt: None,
            promoted_count: self.head.promoted_count,
            hidden_commit: Some(self.head.hidden_commit.clone()),
            detail: format!("fault_inject src={}", src_sha),
            prev: String::new(),
        };

        let (persisted, tip) =
            ledger::append_for_key_with_tip(&ledger_path_for_key(ctx, &self.key), lock, entry)?;
        let mut head_opt = Some(self.head.clone());
        apply_key_entry_to_head(
            ctx,
            &self.key,
            &mut head_opt,
            &persisted,
            &tip,
            Some((&crc32, build.wasm.len(), &src_sha)),
        )?;
        let new_head = head_opt.expect("head exists");
        write_key_head_atomic(ctx, &self.key, &new_head)?;

        self.head = new_head;
        self.live = new_live;
        Ok(new_gen)
    }

    pub fn promote<L: PilotLockRef>(
        &mut self,
        ctx: &Ctx,
        lock: &L,
        build: &Build,
        gates: GateMarks,
        actor: Actor,
        attempt: u32,
    ) -> SbResult<u64> {
        verify_lock_ref_for_key(ctx, &self.key, lock)?;
        self.verify_head_fresh_under_lock(ctx)?;

        if !gates.pre_g4_ok() {
            return Err(SbError::new(
                ErrCode::ErrGoldenMismatch,
                "refusing promote: gates G0..G3 must all pass before writing standby",
            ));
        }
        let actual_wasm_sha = abi::sha256_hex(&build.wasm);
        if actual_wasm_sha != build.wasm_sha256 {
            return Err(SbError::new(
                ErrCode::ErrBankHashMismatch,
                format!(
                    "Build wasm_sha256 mismatch: declared {}, actual {}",
                    build.wasm_sha256, actual_wasm_sha
                ),
            ));
        }

        let (cur_spec_sha, spec_source) =
            spec_sha_and_spec_source_for_key(ctx, &self.key, self.pilots_dir.as_deref())?;
        if cur_spec_sha != self.head.spec_sha {
            return Err(SbError::new(
                ErrCode::ErrStaleIncident,
                format!(
                    "refusing promote for {}: contract spec_sha changed on disk (head={}, disk={})",
                    self.key, self.head.spec_sha, cur_spec_sha
                ),
            ));
        }
        if self.is_quarantined(&build.wasm_sha256, &cur_spec_sha) {
            return Err(SbError::new(
                ErrCode::ErrQuarantined,
                format!(
                    "candidate {} is quarantined under spec {}",
                    build.wasm_sha256, cur_spec_sha
                ),
            ));
        }

        // Verify stored candidate C source exists (<= 65536 B) and matches build.src_sha256 before swap.
        let src_path = source_c_path_for_key(ctx, &self.key, &build.src_sha256)?;
        verify_stored_source_at(&src_path, &build.src_sha256)?;

        self.verify_both_banks_on_disk(ctx)?;

        let new_slot = Slot::load(&ctx.engine, &build.wasm, Some(&build.wasm_sha256))?;
        let old_active_info = self.active_info().clone();
        let (old_bytes, _) = read_verified_bank_bytes_for_key(
            ctx,
            &self.key,
            &old_active_info.wasm_sha256,
            Some(&old_active_info.crc32),
        )?;
        let standby_slot = Slot::load(&ctx.engine, &old_bytes, Some(&old_active_info.wasm_sha256))?;
        let spec = spec_source.into_spec()?;

        let wasm_path = bank_wasm_path_for_key(ctx, &self.key, &build.wasm_sha256)?;
        write_content_addressed(&wasm_path, &build.wasm, &build.wasm_sha256, MAX_WASM_BYTES)?;

        let target = self.head.active.other();
        let new_gen = self.head.r#gen + 1;
        let crc32 = abi::crc32_hex(&build.wasm);

        let new_live = Arc::new(LiveBankCore {
            key: self.key.clone(),
            r#gen: new_gen,
            active_pos: target,
            active_slot: new_slot,
            standby_slot: Some(standby_slot),
            spec,
        });

        let (a_sha, b_sha) = match target {
            BankPos::A => (
                Some(build.wasm_sha256.clone()),
                self.head.banks.b.as_ref().map(|b| b.wasm_sha256.clone()),
            ),
            BankPos::B => (
                self.head.banks.a.as_ref().map(|b| b.wasm_sha256.clone()),
                Some(build.wasm_sha256.clone()),
            ),
        };

        let entry = KeyLedgerEntry {
            v: 1,
            seq: 0,
            ts: String::new(),
            pilot: self.key.clone(),
            event: "swap".to_string(),
            actor,
            r#gen: new_gen,
            active: target,
            a_sha,
            b_sha,
            cand_sha: Some(build.wasm_sha256.clone()),
            spec_sha: cur_spec_sha,
            attempt,
            gates: Some(gates),
            seed: None,
            receipt: None,
            promoted_count: self.head.promoted_count,
            hidden_commit: Some(self.head.hidden_commit.clone()),
            detail: format!("promote attempt={} src={}", attempt, build.src_sha256),
            prev: String::new(),
        };

        let (persisted, tip) =
            ledger::append_for_key_with_tip(&ledger_path_for_key(ctx, &self.key), lock, entry)?;
        let mut head_opt = Some(self.head.clone());
        apply_key_entry_to_head(
            ctx,
            &self.key,
            &mut head_opt,
            &persisted,
            &tip,
            Some((&crc32, build.wasm.len(), &build.src_sha256)),
        )?;
        let new_head = head_opt.expect("head exists");
        write_key_head_atomic(ctx, &self.key, &new_head)?;

        self.head = new_head;
        self.live = new_live;
        Ok(new_gen)
    }

    pub fn rollback<L: PilotLockRef>(
        &mut self,
        ctx: &Ctx,
        lock: &L,
        actor: Actor,
        detail: &str,
    ) -> SbResult<u64> {
        verify_lock_ref_for_key(ctx, &self.key, lock)?;
        self.verify_head_fresh_under_lock(ctx)?;

        let target = self.head.active.other();
        let target_info = self.head.banks.get(target).cloned().ok_or_else(|| {
            SbError::new(
                ErrCode::ErrNoStandby,
                format!("cannot rollback {}: no standby bank installed", self.key),
            )
        })?;
        let old_active_info = self.active_info().clone();

        let (target_bytes, _) = read_verified_bank_bytes_for_key(
            ctx,
            &self.key,
            &target_info.wasm_sha256,
            Some(&target_info.crc32),
        )?;
        let (old_active_bytes, _) = read_verified_bank_bytes_for_key(
            ctx,
            &self.key,
            &old_active_info.wasm_sha256,
            Some(&old_active_info.crc32),
        )?;

        let new_active_slot =
            Slot::load(&ctx.engine, &target_bytes, Some(&target_info.wasm_sha256))?;
        let new_standby_slot = Slot::load(
            &ctx.engine,
            &old_active_bytes,
            Some(&old_active_info.wasm_sha256),
        )?;
        let new_gen = self.head.r#gen + 1;
        let (cur_spec_sha, spec_source) =
            spec_sha_and_spec_source_for_key(ctx, &self.key, self.pilots_dir.as_deref())?;
        if cur_spec_sha != self.head.spec_sha {
            return Err(SbError::new(
                ErrCode::ErrStaleIncident,
                format!(
                    "refusing rollback for {}: contract spec_sha changed on disk (head={}, disk={})",
                    self.key, self.head.spec_sha, cur_spec_sha
                ),
            ));
        }
        let spec = spec_source.into_spec()?;
        let new_live = Arc::new(LiveBankCore {
            key: self.key.clone(),
            r#gen: new_gen,
            active_pos: target,
            active_slot: new_active_slot,
            standby_slot: Some(new_standby_slot),
            spec,
        });

        let entry = KeyLedgerEntry {
            v: 1,
            seq: 0,
            ts: String::new(),
            pilot: self.key.clone(),
            event: "rollback".to_string(),
            actor,
            r#gen: new_gen,
            active: target,
            a_sha: self.head.banks.a.as_ref().map(|b| b.wasm_sha256.clone()),
            b_sha: self.head.banks.b.as_ref().map(|b| b.wasm_sha256.clone()),
            cand_sha: None,
            spec_sha: cur_spec_sha,
            attempt: 0,
            gates: Some(target_info.gates),
            seed: None,
            receipt: None,
            promoted_count: self.head.promoted_count,
            hidden_commit: Some(self.head.hidden_commit.clone()),
            detail: detail.to_string(),
            prev: String::new(),
        };

        let (persisted, tip) =
            ledger::append_for_key_with_tip(&ledger_path_for_key(ctx, &self.key), lock, entry)?;
        let mut head_opt = Some(self.head.clone());
        apply_key_entry_to_head(ctx, &self.key, &mut head_opt, &persisted, &tip, None)?;
        let new_head = head_opt.expect("head exists");
        write_key_head_atomic(ctx, &self.key, &new_head)?;

        self.head = new_head;
        self.live = new_live;
        Ok(new_gen)
    }

    pub fn record<L: PilotLockRef>(
        &mut self,
        ctx: &Ctx,
        lock: &L,
        mut entry: KeyLedgerEntry,
    ) -> SbResult<()> {
        verify_lock_ref_for_key(ctx, &self.key, lock)?;
        self.verify_head_fresh_under_lock(ctx)?;
        if ledger::is_gen_bumping(&entry.event) {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!(
                    "active-changing event '{}' must use init/fault/promote/rollback, not record()",
                    entry.event
                ),
            ));
        }

        entry.v = 1;
        entry.pilot = self.key.clone();
        entry.r#gen = self.head.r#gen;
        entry.active = self.head.active;
        entry.a_sha = self.head.banks.a.as_ref().map(|b| b.wasm_sha256.clone());
        entry.b_sha = self.head.banks.b.as_ref().map(|b| b.wasm_sha256.clone());
        if entry.event != "witness_hit" || entry.spec_sha.is_empty() {
            entry.spec_sha = self.head.spec_sha.clone();
        }
        if entry.event != "witness_hit" {
            entry.promoted_count = self.head.promoted_count;
        }
        if entry.hidden_commit.as_deref().is_some_and(|s| s.is_empty()) {
            entry.hidden_commit = None;
        }
        if entry.hidden_commit.is_none() && !self.head.hidden_commit.is_empty() {
            entry.hidden_commit = Some(self.head.hidden_commit.clone());
        }

        let (persisted, tip) =
            ledger::append_for_key_with_tip(&ledger_path_for_key(ctx, &self.key), lock, entry)?;
        let mut head_opt = Some(self.head.clone());
        apply_key_entry_to_head(ctx, &self.key, &mut head_opt, &persisted, &tip, None)?;
        let new_head = head_opt.expect("head exists");
        write_key_head_atomic(ctx, &self.key, &new_head)?;
        self.head = new_head;
        Ok(())
    }

    /// Records a non-quarantining `"oracle_degrade"` ledger event that marks the pilot
    /// `Status::Degraded` without quarantining any bank SHA or moving the active bank/gen.
    pub fn record_oracle_degrade<L: PilotLockRef>(
        &mut self,
        ctx: &Ctx,
        lock: &L,
        reason: &str,
    ) -> SbResult<()> {
        let entry = KeyLedgerEntry {
            v: 1,
            seq: 0,
            ts: String::new(),
            pilot: self.key.clone(),
            event: "oracle_degrade".to_string(),
            actor: Actor::Host,
            r#gen: self.head.r#gen,
            active: self.head.active,
            a_sha: None,
            b_sha: None,
            cand_sha: None,
            spec_sha: self.head.spec_sha.clone(),
            attempt: 0,
            gates: None,
            seed: None,
            receipt: None,
            promoted_count: self.head.promoted_count,
            hidden_commit: None,
            detail: reason.to_string(),
            prev: String::new(),
        };
        self.record(ctx, lock, entry)
    }

    pub fn set_status<L: PilotLockRef>(&mut self, ctx: &Ctx, lock: &L, s: Status) -> SbResult<()> {
        verify_lock_ref_for_key(ctx, &self.key, lock)?;
        self.verify_head_fresh_under_lock(ctx)?;
        if self.head.status != s {
            return Err(SbError::new(
                ErrCode::ErrLedgerIntegrity,
                format!(
                    "refusing unlogged status change {:?} -> {:?} that would diverge from ledger replay",
                    self.head.status, s
                ),
            ));
        }
        write_key_head_atomic(ctx, &self.key, &self.head)
    }
}
// END_BLOCK_PILOT_KEY_BANK

#[cfg(test)]
mod state_model_tests {
    use super::{
        BankPos, Ctx, Head, KeyHead, Status, apply_entry_to_head, apply_key_entry_to_head,
    };
    use crate::abi;
    use crate::custom::PilotKey;
    use crate::error::ErrCode;
    use crate::ledger::{self, GENESIS_PREV, KeyLedgerEntry, LedgerEntry};
    use crate::oracle::SplitMix64;
    use crate::pilot::PilotId;
    use crate::runtime::shared_engine;
    use crate::schema::{Actor, GateMark, GateMarks};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    const TEST_PILOT: PilotId = PilotId::RuPriceNormalizer;
    const TEST_TS: &str = "2026-12-18T00:00:00Z";

    fn dummy_ctx() -> Ctx {
        Ctx {
            root: PathBuf::new(),
            state: PathBuf::new(),
            engine: shared_engine().expect("shared engine"),
            toolchain: None,
            toolchain_error: None,
        }
    }

    fn det_sha(tag: &str) -> String {
        abi::sha256_hex(tag.as_bytes())
    }

    fn all_gates_pass() -> GateMarks {
        GateMarks {
            g0: GateMark::Pass,
            g1: GateMark::Pass,
            g2: GateMark::Pass,
            g3: GateMark::Pass,
            g4: GateMark::Pass,
        }
    }

    fn g0_fail_gates() -> GateMarks {
        GateMarks {
            g0: GateMark::Fail,
            g1: GateMark::Skip,
            g2: GateMark::Skip,
            g3: GateMark::Skip,
            g4: GateMark::Skip,
        }
    }

    fn g1_fail_gates() -> GateMarks {
        GateMarks {
            g0: GateMark::Pass,
            g1: GateMark::Fail,
            g2: GateMark::Skip,
            g3: GateMark::Skip,
            g4: GateMark::Skip,
        }
    }

    /// Abstract owner-valid bank transition command lowered identically into v1 and v2 ledger
    /// entries and applied against an independent reference model.
    #[derive(Debug, Clone)]
    enum Cmd {
        Init {
            slot: BankPos,
            wasm_idx: usize,
            spec_idx: usize,
            fully_verified: bool,
        },
        Stage {
            spec_idx: usize,
        },
        HealReject {
            cand_idx: Option<usize>,
            spec_idx: usize,
            reached_g1: bool,
        },
        Swap {
            wasm_idx: usize,
            spec_idx: usize,
            fully_verified: bool,
        },
        FaultInject {
            wasm_idx: usize,
            spec_idx: usize,
        },
        CanaryPass {
            spec_idx: usize,
        },
        CanaryFail {
            cand_override: Option<usize>,
            spec_idx: usize,
        },
        WitnessHit {
            cand_override: Option<usize>,
            spec_idx: usize,
            bump_promoted: bool,
        },
        Rollback {
            spec_idx: usize,
        },
        OracleDegrade {
            spec_idx: usize,
        },
        WitnessClean {
            spec_idx: usize,
        },
        AttackReject {
            spec_idx: usize,
        },
        Repair {
            spec_idx: usize,
        },
    }

    impl Cmd {
        fn class_name(&self) -> &'static str {
            match self {
                Cmd::Init { .. } => "init",
                Cmd::Stage { .. } => "stage",
                Cmd::HealReject {
                    reached_g1: false, ..
                } => "heal_reject_pre_g1",
                Cmd::HealReject {
                    reached_g1: true, ..
                } => "heal_reject_g1",
                Cmd::Swap { .. } => "swap",
                Cmd::FaultInject { .. } => "fault_inject",
                Cmd::CanaryPass { .. } => "canary_pass",
                Cmd::CanaryFail { .. } => "canary_fail",
                Cmd::WitnessHit { .. } => "witness_hit",
                Cmd::Rollback { .. } => "rollback",
                Cmd::OracleDegrade { .. } => "oracle_degrade",
                Cmd::WitnessClean { .. } => "witness_clean",
                Cmd::AttackReject { .. } => "attack_reject",
                Cmd::Repair { .. } => "repair",
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RefBank {
        wasm_sha: String,
        pre_g4_ok: bool,
        g4_pass: bool,
        verified: bool,
    }

    /// Independent reference state model derived directly from the SpecBank state-machine contract
    /// (active slot, generation, contract version, per-slot verification marks, quarantine set,
    /// attempts/tried tracking, readiness predicate, and monotonic ledger seq).
    #[derive(Debug, Clone)]
    struct RefModel {
        active_slot: BankPos,
        generation: u64,
        seq: u64,
        contract_version: String,
        status: Status,
        slot_a: Option<RefBank>,
        slot_b: Option<RefBank>,
        quarantine: BTreeSet<(String, String)>,
        attempts_used: u32,
        tried: BTreeSet<String>,
        promoted_count: u64,
    }

    impl RefModel {
        fn slot(&self, pos: BankPos) -> Option<&RefBank> {
            match pos {
                BankPos::A => self.slot_a.as_ref(),
                BankPos::B => self.slot_b.as_ref(),
            }
        }

        fn slot_mut(&mut self, pos: BankPos) -> Option<&mut RefBank> {
            match pos {
                BankPos::A => self.slot_a.as_mut(),
                BankPos::B => self.slot_b.as_mut(),
            }
        }

        fn set_slot(&mut self, pos: BankPos, bank: Option<RefBank>) {
            match pos {
                BankPos::A => self.slot_a = bank,
                BankPos::B => self.slot_b = bank,
            }
        }

        fn invalidate_slot(bank: &mut RefBank) {
            bank.verified = false;
            bank.pre_g4_ok = false;
            bank.g4_pass = false;
        }

        fn invalidate_all(&mut self) {
            if let Some(a) = self.slot_a.as_mut() {
                Self::invalidate_slot(a);
            }
            if let Some(b) = self.slot_b.as_mut() {
                Self::invalidate_slot(b);
            }
        }

        fn has_standby(&self) -> bool {
            self.slot(self.active_slot.other()).is_some()
        }

        /// Independent admission/readiness predicate:
        /// `HEALTHY` status alone is NOT sufficient — active bank must be verified, pass G0..G4,
        /// and NOT be quarantined under the active contract version.
        fn is_ready(&self) -> bool {
            let Some(active) = self.slot(self.active_slot) else {
                return false;
            };
            self.status == Status::Healthy
                && active.verified
                && active.pre_g4_ok
                && active.g4_pass
                && !self
                    .quarantine
                    .contains(&(active.wasm_sha.clone(), self.contract_version.clone()))
        }
    }

    struct Harness {
        ctx: Ctx,
        wasm_pool: Vec<String>,
        spec_pool: Vec<String>,
        v1_head: Option<Head>,
        v2_head: Option<KeyHead>,
        model: Option<RefModel>,
        prev_tip: String,
        jsonl_v1: Vec<u8>,
        history: Vec<Cmd>,
    }

    impl Harness {
        fn new() -> Self {
            Self {
                ctx: dummy_ctx(),
                wasm_pool: (0..4).map(|i| det_sha(&format!("wasm-cand-{i}"))).collect(),
                spec_pool: (0..3).map(|i| det_sha(&format!("spec-ver-{i}"))).collect(),
                v1_head: None,
                v2_head: None,
                model: None,
                prev_tip: GENESIS_PREV.to_string(),
                jsonl_v1: Vec::new(),
                history: Vec::new(),
            }
        }

        fn wasm_sha(&self, idx: usize) -> String {
            self.wasm_pool[idx % self.wasm_pool.len()].clone()
        }

        fn spec_sha(&self, idx: usize) -> String {
            self.spec_pool[idx % self.spec_pool.len()].clone()
        }

        fn lower_and_step(&mut self, trace_name: &str, seed: u64, step: usize, cmd: Cmd) {
            self.history.push(cmd.clone());
            let prev_snapshot = self.model.clone();

            // Lower abstract command into an owner-valid v1 LedgerEntry using pre-state metadata.
            let (entry_v1, known_meta): (LedgerEntry, Option<(&str, usize, &str)>) = match &cmd {
                Cmd::Init {
                    slot,
                    wasm_idx,
                    spec_idx,
                    fully_verified,
                } => {
                    assert!(self.model.is_none(), "init must be step 0");
                    let wsha = self.wasm_sha(*wasm_idx);
                    let ssha = self.spec_sha(*spec_idx);
                    let gates = if *fully_verified {
                        all_gates_pass()
                    } else {
                        GateMarks::pre_g4_pass()
                    };
                    let (a_sha, b_sha) = match slot {
                        BankPos::A => (Some(wsha), None),
                        BankPos::B => (None, Some(wsha)),
                    };
                    (
                        LedgerEntry {
                            v: 1,
                            seq: 1,
                            ts: TEST_TS.to_string(),
                            pilot: TEST_PILOT,
                            event: "init".to_string(),
                            actor: Actor::Owner,
                            r#gen: 1,
                            active: *slot,
                            a_sha,
                            b_sha,
                            cand_sha: None,
                            spec_sha: ssha,
                            attempt: 0,
                            gates: Some(gates),
                            seed: None,
                            receipt: None,
                            promoted_count: 0,
                            hidden_commit: Some(det_sha("hidden-v0")),
                            detail: "init".to_string(),
                            prev: self.prev_tip.clone(),
                        },
                        Some(("a1b2c3d4", 4096, "src_init_sha")),
                    )
                }
                other => {
                    let m = self.model.as_ref().expect("model initialized");
                    let cur_a = m.slot_a.as_ref().map(|b| b.wasm_sha.clone());
                    let cur_b = m.slot_b.as_ref().map(|b| b.wasm_sha.clone());
                    let next_seq = m.seq + 1;
                    let base = |event: &str,
                                actor: Actor,
                                gen_val: u64,
                                active: BankPos,
                                a_sha: Option<String>,
                                b_sha: Option<String>,
                                cand_sha: Option<String>,
                                spec_sha: String,
                                gates: Option<GateMarks>,
                                promoted_count: u64| LedgerEntry {
                        v: 1,
                        seq: next_seq,
                        ts: TEST_TS.to_string(),
                        pilot: TEST_PILOT,
                        event: event.to_string(),
                        actor,
                        r#gen: gen_val,
                        active,
                        a_sha,
                        b_sha,
                        cand_sha,
                        spec_sha,
                        attempt: 0,
                        gates,
                        seed: None,
                        receipt: None,
                        promoted_count,
                        hidden_commit: None,
                        detail: event.to_string(),
                        prev: self.prev_tip.clone(),
                    };

                    match other {
                        Cmd::Stage { spec_idx } => (
                            base(
                                "stage",
                                Actor::Host,
                                m.generation,
                                m.active_slot,
                                cur_a,
                                cur_b,
                                None,
                                self.spec_sha(*spec_idx),
                                None,
                                m.promoted_count,
                            ),
                            None,
                        ),
                        Cmd::HealReject {
                            cand_idx,
                            spec_idx,
                            reached_g1,
                        } => (
                            base(
                                "heal_reject",
                                Actor::Host,
                                m.generation,
                                m.active_slot,
                                cur_a,
                                cur_b,
                                cand_idx.map(|i| self.wasm_sha(i)),
                                self.spec_sha(*spec_idx),
                                Some(if *reached_g1 {
                                    g1_fail_gates()
                                } else {
                                    g0_fail_gates()
                                }),
                                m.promoted_count,
                            ),
                            None,
                        ),
                        Cmd::Swap {
                            wasm_idx,
                            spec_idx,
                            fully_verified,
                        } => {
                            let target = m.active_slot.other();
                            let wsha = self.wasm_sha(*wasm_idx);
                            let (a_sha, b_sha) = match target {
                                BankPos::A => (Some(wsha), cur_b),
                                BankPos::B => (cur_a, Some(wsha)),
                            };
                            (
                                base(
                                    "swap",
                                    Actor::Owner,
                                    m.generation + 1,
                                    target,
                                    a_sha,
                                    b_sha,
                                    None,
                                    self.spec_sha(*spec_idx),
                                    Some(if *fully_verified {
                                        all_gates_pass()
                                    } else {
                                        GateMarks::pre_g4_pass()
                                    }),
                                    m.promoted_count,
                                ),
                                Some(("deadbeef", 4120, "src_swap_sha")),
                            )
                        }
                        Cmd::FaultInject { wasm_idx, spec_idx } => {
                            let target = m.active_slot.other();
                            let wsha = self.wasm_sha(*wasm_idx);
                            let (a_sha, b_sha) = match target {
                                BankPos::A => (Some(wsha), cur_b),
                                BankPos::B => (cur_a, Some(wsha)),
                            };
                            (
                                base(
                                    "fault_inject",
                                    Actor::Owner,
                                    m.generation + 1,
                                    target,
                                    a_sha,
                                    b_sha,
                                    None,
                                    self.spec_sha(*spec_idx),
                                    None,
                                    m.promoted_count,
                                ),
                                Some(("feedface", 3900, "src_fault_sha")),
                            )
                        }
                        Cmd::CanaryPass { spec_idx } => (
                            base(
                                "canary_pass",
                                Actor::Host,
                                m.generation,
                                m.active_slot,
                                cur_a,
                                cur_b,
                                None,
                                self.spec_sha(*spec_idx),
                                Some(all_gates_pass()),
                                m.promoted_count,
                            ),
                            None,
                        ),
                        Cmd::CanaryFail {
                            cand_override,
                            spec_idx,
                        } => (
                            base(
                                "canary_fail",
                                Actor::Host,
                                m.generation,
                                m.active_slot,
                                cur_a,
                                cur_b,
                                cand_override.map(|i| self.wasm_sha(i)),
                                self.spec_sha(*spec_idx),
                                None,
                                m.promoted_count,
                            ),
                            None,
                        ),
                        Cmd::WitnessHit {
                            cand_override,
                            spec_idx,
                            bump_promoted,
                        } => (
                            base(
                                "witness_hit",
                                Actor::Witness,
                                m.generation,
                                m.active_slot,
                                cur_a,
                                cur_b,
                                cand_override.map(|i| self.wasm_sha(i)),
                                self.spec_sha(*spec_idx),
                                None,
                                m.promoted_count + u64::from(*bump_promoted),
                            ),
                            None,
                        ),
                        Cmd::Rollback { spec_idx } => {
                            let target = m.active_slot.other();
                            assert!(
                                m.slot(target).is_some(),
                                "rollback command must only be generated when standby exists"
                            );
                            (
                                base(
                                    "rollback",
                                    Actor::Witness,
                                    m.generation + 1,
                                    target,
                                    cur_a,
                                    cur_b,
                                    None,
                                    self.spec_sha(*spec_idx),
                                    None,
                                    m.promoted_count,
                                ),
                                None,
                            )
                        }
                        Cmd::OracleDegrade { spec_idx } => (
                            base(
                                "oracle_degrade",
                                Actor::Host,
                                m.generation,
                                m.active_slot,
                                cur_a,
                                cur_b,
                                None,
                                self.spec_sha(*spec_idx),
                                None,
                                m.promoted_count,
                            ),
                            None,
                        ),
                        Cmd::WitnessClean { spec_idx } => (
                            base(
                                "witness_clean",
                                Actor::Witness,
                                m.generation,
                                m.active_slot,
                                cur_a,
                                cur_b,
                                None,
                                self.spec_sha(*spec_idx),
                                None,
                                m.promoted_count,
                            ),
                            None,
                        ),
                        Cmd::AttackReject { spec_idx } => (
                            base(
                                "attack_reject",
                                Actor::Host,
                                m.generation,
                                m.active_slot,
                                cur_a,
                                cur_b,
                                None,
                                self.spec_sha(*spec_idx),
                                None,
                                m.promoted_count,
                            ),
                            None,
                        ),
                        Cmd::Repair { spec_idx } => (
                            base(
                                "repair",
                                Actor::Host,
                                m.generation,
                                m.active_slot,
                                cur_a,
                                cur_b,
                                None,
                                self.spec_sha(*spec_idx),
                                None,
                                m.promoted_count,
                            ),
                            None,
                        ),
                        Cmd::Init { .. } => unreachable!(),
                    }
                }
            };

            let line_bytes = serde_json::to_vec(&entry_v1).expect("serialize v1 entry");
            let line_tip = abi::sha256_hex(&line_bytes);
            self.jsonl_v1.extend_from_slice(&line_bytes);
            self.jsonl_v1.push(b'\n');
            self.prev_tip = line_tip.clone();

            // Lower identical entry into v2 format via existing production From<LedgerEntry>.
            let entry_v2 = KeyLedgerEntry::from(entry_v1.clone());
            let key = PilotKey::Builtin(TEST_PILOT);

            // Drive BOTH production reducers.
            let r1 = apply_entry_to_head(
                &self.ctx,
                TEST_PILOT,
                &mut self.v1_head,
                &entry_v1,
                &line_tip,
                known_meta,
            );
            let r2 = apply_key_entry_to_head(
                &self.ctx,
                &key,
                &mut self.v2_head,
                &entry_v2,
                &line_tip,
                known_meta,
            );

            assert!(
                r1.is_ok() && r2.is_ok(),
                "[{trace_name} seed={seed} step={step}] reducer rejected valid cmd={cmd:?}: v1={r1:?} v2={r2:?}\nprefix={:?}",
                self.history
            );

            // Step the independent reference state model from abstract cmd semantics.
            self.step_ref_model(&cmd);

            // 1. Differential parity check: v1 projected into KeyHead MUST equal v2 byte-for-field.
            let v1_proj = KeyHead::from(self.v1_head.clone().expect("v1 head present"));
            let v2_cur = self.v2_head.clone().expect("v2 head present");
            assert_eq!(
                v1_proj, v2_cur,
                "[{trace_name} seed={seed} step={step}] v1/v2 DIFFERENTIAL PARITY MISMATCH after cmd={cmd:?}\nprefix={:?}",
                self.history
            );
            assert_eq!(
                v1_proj.is_verified_ready(),
                v2_cur.is_verified_ready(),
                "[{trace_name} seed={seed} step={step}] v1/v2 readiness mismatch after cmd={cmd:?}\nprefix={:?}",
                self.history
            );

            // 2. Independent reference oracle check against BOTH projections (using v1_proj & v2_cur).
            let m = self.model.as_ref().expect("ref model present");
            for (label, h) in [("v1", &v1_proj), ("v2", &v2_cur)] {
                assert_eq!(
                    h.active, m.active_slot,
                    "[{trace_name} seed={seed} step={step}] {label} active slot mismatch vs oracle after {cmd:?}\nprefix={:?}",
                    self.history
                );
                assert_eq!(
                    h.r#gen, m.generation,
                    "[{trace_name} seed={seed} step={step}] {label} generation mismatch vs oracle after {cmd:?}\nprefix={:?}",
                    self.history
                );
                assert_eq!(
                    h.ledger_seq, m.seq,
                    "[{trace_name} seed={seed} step={step}] {label} seq mismatch vs oracle after {cmd:?}\nprefix={:?}",
                    self.history
                );
                assert_eq!(
                    h.spec_sha, m.contract_version,
                    "[{trace_name} seed={seed} step={step}] {label} contract version mismatch vs oracle after {cmd:?}\nprefix={:?}",
                    self.history
                );
                assert_eq!(
                    h.status, m.status,
                    "[{trace_name} seed={seed} step={step}] {label} status mismatch vs oracle after {cmd:?}\nprefix={:?}",
                    self.history
                );
                assert_eq!(
                    h.attempts_used, m.attempts_used,
                    "[{trace_name} seed={seed} step={step}] {label} attempts_used mismatch vs oracle after {cmd:?}\nprefix={:?}",
                    self.history
                );
                assert_eq!(
                    h.promoted_count, m.promoted_count,
                    "[{trace_name} seed={seed} step={step}] {label} promoted_count mismatch vs oracle after {cmd:?}\nprefix={:?}",
                    self.history
                );

                let got_tried: BTreeSet<String> = h.tried.iter().cloned().collect();
                assert_eq!(
                    got_tried.len(),
                    h.tried.len(),
                    "[{trace_name} seed={seed} step={step}] {label} duplicate entries in tried after {cmd:?}\nprefix={:?}",
                    self.history
                );
                assert_eq!(
                    got_tried, m.tried,
                    "[{trace_name} seed={seed} step={step}] {label} tried set mismatch vs oracle after {cmd:?}\nprefix={:?}",
                    self.history
                );

                let got_quar: BTreeSet<(String, String)> = h
                    .quarantine
                    .iter()
                    .map(|q| (q.wasm_sha.clone(), q.spec_sha.clone()))
                    .collect();
                assert_eq!(
                    got_quar.len(),
                    h.quarantine.len(),
                    "[{trace_name} seed={seed} step={step}] {label} duplicate quarantine entry after {cmd:?}\nprefix={:?}",
                    self.history
                );
                assert_eq!(
                    got_quar, m.quarantine,
                    "[{trace_name} seed={seed} step={step}] {label} quarantine set mismatch vs oracle after {cmd:?}\nprefix={:?}",
                    self.history
                );

                for pos in [BankPos::A, BankPos::B] {
                    match (h.banks.get(pos), m.slot(pos)) {
                        (Some(got_b), Some(exp_b)) => {
                            assert_eq!(
                                got_b.wasm_sha256, exp_b.wasm_sha,
                                "[{trace_name} seed={seed} step={step}] {label} bank {pos:?} sha mismatch\nprefix={:?}",
                                self.history
                            );
                            assert_eq!(
                                got_b.verified, exp_b.verified,
                                "[{trace_name} seed={seed} step={step}] {label} bank {pos:?} verified mismatch\nprefix={:?}",
                                self.history
                            );
                            assert_eq!(
                                got_b.gates.pre_g4_ok(),
                                exp_b.pre_g4_ok,
                                "[{trace_name} seed={seed} step={step}] {label} bank {pos:?} pre_g4_ok mismatch\nprefix={:?}",
                                self.history
                            );
                            assert_eq!(
                                got_b.gates.g4 == GateMark::Pass,
                                exp_b.g4_pass,
                                "[{trace_name} seed={seed} step={step}] {label} bank {pos:?} g4_pass mismatch\nprefix={:?}",
                                self.history
                            );
                        }
                        (None, None) => {}
                        (got_b, exp_b) => panic!(
                            "[{trace_name} seed={seed} step={step}] {label} bank {pos:?} presence mismatch: got={got_b:?} exp={exp_b:?}\nprefix={:?}",
                            self.history
                        ),
                    }
                }

                // Independent readiness predicate check (not merely `status == Healthy`).
                assert_eq!(
                    h.is_verified_ready(),
                    m.is_ready(),
                    "[{trace_name} seed={seed} step={step}] {label} readiness mismatch vs oracle after {cmd:?}\nprefix={:?}",
                    self.history
                );

                // Explicit selection-integrity & monotonicity checks against prior state.
                if let Some(prev) = &prev_snapshot {
                    if ledger::is_gen_bumping(&entry_v1.event) {
                        assert_eq!(
                            h.r#gen,
                            prev.generation + 1,
                            "[{trace_name} seed={seed} step={step}] {label} gen did not bump by +1 on {}",
                            entry_v1.event
                        );
                    } else {
                        assert_eq!(
                            h.r#gen, prev.generation,
                            "[{trace_name} seed={seed} step={step}] {label} non-active event {} mutated gen",
                            entry_v1.event
                        );
                        assert_eq!(
                            h.active, prev.active_slot,
                            "[{trace_name} seed={seed} step={step}] {label} non-active event {} mutated active slot",
                            entry_v1.event
                        );
                    }
                }
            }
        }

        fn step_ref_model(&mut self, cmd: &Cmd) {
            match cmd {
                Cmd::Init {
                    slot,
                    wasm_idx,
                    spec_idx,
                    fully_verified,
                } => {
                    let bank = RefBank {
                        wasm_sha: self.wasm_sha(*wasm_idx),
                        pre_g4_ok: true,
                        g4_pass: *fully_verified,
                        verified: *fully_verified,
                    };
                    let mut m = RefModel {
                        active_slot: *slot,
                        generation: 1,
                        seq: 1,
                        contract_version: self.spec_sha(*spec_idx),
                        status: if *fully_verified {
                            Status::Healthy
                        } else {
                            Status::Degraded
                        },
                        slot_a: None,
                        slot_b: None,
                        quarantine: BTreeSet::new(),
                        attempts_used: 0,
                        tried: BTreeSet::new(),
                        promoted_count: 0,
                    };
                    m.set_slot(*slot, Some(bank));
                    self.model = Some(m);
                }
                Cmd::Stage { spec_idx }
                | Cmd::WitnessClean { spec_idx }
                | Cmd::AttackReject { spec_idx }
                | Cmd::Repair { spec_idx } => {
                    let new_spec = self.spec_sha(*spec_idx);
                    let m = self.model.as_mut().expect("model");
                    if new_spec != m.contract_version {
                        m.invalidate_all();
                        if m.status == Status::Healthy {
                            m.status = Status::Degraded;
                        }
                    }
                    m.contract_version = new_spec;
                    m.seq += 1;
                }
                Cmd::HealReject {
                    cand_idx,
                    spec_idx,
                    reached_g1,
                } => {
                    let new_spec = self.spec_sha(*spec_idx);
                    let cand_sha = cand_idx.map(|i| self.wasm_sha(i));
                    let m = self.model.as_mut().expect("model");
                    if new_spec != m.contract_version {
                        m.invalidate_all();
                        if m.status == Status::Healthy {
                            m.status = Status::Degraded;
                        }
                    }
                    if *reached_g1 {
                        m.attempts_used += 1;
                    }
                    if let Some(sha) = cand_sha {
                        m.tried.insert(sha);
                    }
                    m.contract_version = new_spec;
                    m.seq += 1;
                }
                Cmd::Swap {
                    wasm_idx,
                    spec_idx,
                    fully_verified,
                } => {
                    let new_spec = self.spec_sha(*spec_idx);
                    let wsha = self.wasm_sha(*wasm_idx);
                    let m = self.model.as_mut().expect("model");
                    let target = m.active_slot.other();
                    if new_spec != m.contract_version
                        && let Some(standby) = m.slot_mut(target.other())
                    {
                        RefModel::invalidate_slot(standby);
                    }
                    m.set_slot(
                        target,
                        Some(RefBank {
                            wasm_sha: wsha,
                            pre_g4_ok: true,
                            g4_pass: *fully_verified,
                            verified: *fully_verified,
                        }),
                    );
                    m.active_slot = target;
                    m.generation += 1;
                    m.seq += 1;
                    m.status = if *fully_verified {
                        Status::Healthy
                    } else {
                        Status::Degraded
                    };
                    m.contract_version = new_spec;
                    m.attempts_used = 0;
                    m.tried.clear();
                }
                Cmd::FaultInject { wasm_idx, spec_idx } => {
                    let new_spec = self.spec_sha(*spec_idx);
                    let wsha = self.wasm_sha(*wasm_idx);
                    let m = self.model.as_mut().expect("model");
                    let target = m.active_slot.other();
                    if new_spec != m.contract_version
                        && let Some(standby) = m.slot_mut(target.other())
                    {
                        RefModel::invalidate_slot(standby);
                    }
                    m.set_slot(
                        target,
                        Some(RefBank {
                            wasm_sha: wsha,
                            pre_g4_ok: false,
                            g4_pass: false,
                            verified: false,
                        }),
                    );
                    m.active_slot = target;
                    m.generation += 1;
                    m.seq += 1;
                    m.status = Status::Degraded;
                    m.contract_version = new_spec;
                    m.attempts_used = 0;
                    m.tried.clear();
                }
                Cmd::CanaryPass { spec_idx } => {
                    let new_spec = self.spec_sha(*spec_idx);
                    let m = self.model.as_mut().expect("model");
                    if new_spec != m.contract_version {
                        m.invalidate_all();
                    }
                    let verified = if let Some(b) = m.slot_mut(m.active_slot) {
                        b.g4_pass = true;
                        b.verified = b.pre_g4_ok && b.g4_pass;
                        b.verified
                    } else {
                        false
                    };
                    m.status = if verified {
                        Status::Healthy
                    } else {
                        Status::Degraded
                    };
                    m.contract_version = new_spec;
                    m.seq += 1;
                }
                Cmd::CanaryFail {
                    cand_override,
                    spec_idx,
                } => {
                    let new_spec = self.spec_sha(*spec_idx);
                    let cand_sha = cand_override.map(|i| self.wasm_sha(i));
                    let m = self.model.as_mut().expect("model");
                    if new_spec != m.contract_version {
                        m.invalidate_all();
                    }
                    let active_sha = m.slot(m.active_slot).map(|b| b.wasm_sha.clone());
                    if let Some(b) = m.slot_mut(m.active_slot) {
                        b.g4_pass = false;
                        b.verified = false;
                    }
                    if let Some(failed) = cand_sha.or(active_sha) {
                        m.quarantine.insert((failed, new_spec.clone()));
                    }
                    m.status = Status::Degraded;
                    m.contract_version = new_spec;
                    m.seq += 1;
                }
                Cmd::WitnessHit {
                    cand_override,
                    spec_idx,
                    bump_promoted,
                } => {
                    let new_spec = self.spec_sha(*spec_idx);
                    let cand_sha = cand_override.map(|i| self.wasm_sha(i));
                    let m = self.model.as_mut().expect("model");
                    let active_sha = m.slot(m.active_slot).map(|b| b.wasm_sha.clone());
                    if new_spec != m.contract_version {
                        m.invalidate_all();
                    } else if let Some(b) = m.slot_mut(m.active_slot) {
                        b.verified = false;
                    }
                    if let Some(failed) = cand_sha.or(active_sha) {
                        m.quarantine.insert((failed, new_spec.clone()));
                    }
                    m.status = Status::DegradedNeedsHeal;
                    m.contract_version = new_spec;
                    m.promoted_count += u64::from(*bump_promoted);
                    m.seq += 1;
                }
                Cmd::Rollback { spec_idx } => {
                    let new_spec = self.spec_sha(*spec_idx);
                    let m = self.model.as_mut().expect("model");
                    if new_spec != m.contract_version {
                        m.invalidate_all();
                    }
                    let target = m.active_slot.other();
                    let target_verified = m.slot(target).expect("standby exists").verified;
                    m.active_slot = target;
                    m.generation += 1;
                    m.seq += 1;
                    m.status = if target_verified {
                        Status::Healthy
                    } else {
                        Status::Degraded
                    };
                    m.contract_version = new_spec;
                    m.attempts_used = 0;
                    m.tried.clear();
                }
                Cmd::OracleDegrade { spec_idx } => {
                    let new_spec = self.spec_sha(*spec_idx);
                    let m = self.model.as_mut().expect("model");
                    if new_spec != m.contract_version {
                        m.invalidate_all();
                    }
                    if let Some(b) = m.slot_mut(m.active_slot) {
                        b.verified = false;
                        b.g4_pass = false;
                    }
                    m.status = Status::Degraded;
                    m.contract_version = new_spec;
                    m.seq += 1;
                }
            }
        }
    }

    #[test]
    fn v1_v2_reducer_mandatory_traces_and_oracle() {
        // Trace 1: init -> stage -> heal_reject (pre-G1 skip + G1-reaching attempt).
        {
            let mut h = Harness::new();
            let cmds = vec![
                Cmd::Init {
                    slot: BankPos::A,
                    wasm_idx: 0,
                    spec_idx: 0,
                    fully_verified: true,
                },
                Cmd::Stage { spec_idx: 0 },
                Cmd::HealReject {
                    cand_idx: Some(1),
                    spec_idx: 0,
                    reached_g1: false,
                },
                Cmd::HealReject {
                    cand_idx: Some(2),
                    spec_idx: 0,
                    reached_g1: true,
                },
            ];
            for (step, c) in cmds.into_iter().enumerate() {
                h.lower_and_step("mandatory-init-stage-reject", 0, step, c);
            }
            let head = h.v2_head.as_ref().unwrap();
            assert_eq!(head.active, BankPos::A);
            assert_eq!(head.r#gen, 1);
            assert_eq!(head.attempts_used, 1);
            assert_eq!(head.tried.len(), 2);
            assert!(head.is_verified_ready());
        }

        // Trace 2: init -> swap -> canary_pass.
        {
            let mut h = Harness::new();
            h.lower_and_step(
                "mandatory-swap-canary",
                0,
                0,
                Cmd::Init {
                    slot: BankPos::A,
                    wasm_idx: 0,
                    spec_idx: 0,
                    fully_verified: true,
                },
            );
            h.lower_and_step(
                "mandatory-swap-canary",
                0,
                1,
                Cmd::Swap {
                    wasm_idx: 1,
                    spec_idx: 0,
                    fully_verified: false,
                },
            );
            assert!(!h.v2_head.as_ref().unwrap().is_verified_ready());
            assert_eq!(h.v2_head.as_ref().unwrap().status, Status::Degraded);
            h.lower_and_step(
                "mandatory-swap-canary",
                0,
                2,
                Cmd::CanaryPass { spec_idx: 0 },
            );
            let head = h.v2_head.as_ref().unwrap();
            assert_eq!(head.active, BankPos::B);
            assert_eq!(head.r#gen, 2);
            assert_eq!(head.status, Status::Healthy);
            assert!(head.is_verified_ready());
        }

        // Trace 3: two banks -> witness_hit changes contract -> rollback (standby must NOT be ready).
        {
            let mut h = Harness::new();
            let cmds = vec![
                Cmd::Init {
                    slot: BankPos::A,
                    wasm_idx: 0,
                    spec_idx: 0,
                    fully_verified: true,
                },
                Cmd::Swap {
                    wasm_idx: 1,
                    spec_idx: 0,
                    fully_verified: true,
                },
                Cmd::WitnessHit {
                    cand_override: None,
                    spec_idx: 1,
                    bump_promoted: true,
                },
                Cmd::Rollback { spec_idx: 1 },
            ];
            for (step, c) in cmds.into_iter().enumerate() {
                h.lower_and_step("mandatory-witness-contract-rollback", 0, step, c);
            }
            let head = h.v2_head.as_ref().unwrap();
            assert_eq!(head.active, BankPos::A);
            assert_eq!(head.r#gen, 3);
            assert_eq!(head.status, Status::Degraded);
            assert!(!head.is_verified_ready());
            assert!(head.is_quarantined(&h.wasm_sha(1), &h.spec_sha(1)));
        }

        // Trace 4: canary_fail -> quarantine -> rollback (gen strictly increments; healthy standby restored).
        {
            let mut h = Harness::new();
            let cmds = vec![
                Cmd::Init {
                    slot: BankPos::A,
                    wasm_idx: 0,
                    spec_idx: 0,
                    fully_verified: true,
                },
                Cmd::Swap {
                    wasm_idx: 1,
                    spec_idx: 0,
                    fully_verified: false,
                },
                Cmd::CanaryFail {
                    cand_override: None,
                    spec_idx: 0,
                },
                Cmd::Rollback { spec_idx: 0 },
            ];
            for (step, c) in cmds.into_iter().enumerate() {
                h.lower_and_step("mandatory-canary-fail-quarantine", 0, step, c);
            }
            let head = h.v2_head.as_ref().unwrap();
            assert_eq!(head.active, BankPos::A);
            assert_eq!(head.r#gen, 3);
            assert_eq!(head.status, Status::Healthy);
            assert!(head.is_verified_ready());
            assert!(head.is_quarantined(&h.wasm_sha(1), &h.spec_sha(0)));
        }

        // Trace 5: repeated candidate attempt (tried deduplicates; attempts count G1-reaching only)
        // + oracle_degrade (must NOT quarantine) + quarantined active readiness separation.
        {
            let mut h = Harness::new();
            let cmds = vec![
                Cmd::Init {
                    slot: BankPos::A,
                    wasm_idx: 0,
                    spec_idx: 0,
                    fully_verified: true,
                },
                Cmd::HealReject {
                    cand_idx: Some(2),
                    spec_idx: 0,
                    reached_g1: true,
                },
                Cmd::HealReject {
                    cand_idx: Some(2),
                    spec_idx: 0,
                    reached_g1: true,
                },
                Cmd::OracleDegrade { spec_idx: 0 },
            ];
            for (step, c) in cmds.into_iter().enumerate() {
                h.lower_and_step("mandatory-repeated-attempt-oracle-degrade", 0, step, c);
            }
            let head = h.v2_head.as_ref().unwrap();
            assert_eq!(head.attempts_used, 2);
            assert_eq!(head.tried.len(), 1);
            assert!(head.quarantine.is_empty());
            assert_eq!(head.status, Status::Degraded);
            assert!(!head.is_verified_ready());

            // Quarantine wasm_idx 1 under spec_idx 0, then swap wasm_idx 1 back in as Healthy:
            // `status == Healthy` alone MUST NOT pass readiness when active SHA is quarantined!
            h.lower_and_step(
                "mandatory-quarantine-readiness",
                0,
                4,
                Cmd::Swap {
                    wasm_idx: 1,
                    spec_idx: 0,
                    fully_verified: false,
                },
            );
            h.lower_and_step(
                "mandatory-quarantine-readiness",
                0,
                5,
                Cmd::CanaryFail {
                    cand_override: None,
                    spec_idx: 0,
                },
            );
            h.lower_and_step(
                "mandatory-quarantine-readiness",
                0,
                6,
                Cmd::Swap {
                    wasm_idx: 1,
                    spec_idx: 0,
                    fully_verified: true,
                },
            );
            let qhead = h.v2_head.as_ref().unwrap();
            assert_eq!(qhead.status, Status::Healthy);
            assert!(
                !qhead.is_verified_ready(),
                "quarantined active bank MUST fail is_verified_ready() even when status == Healthy"
            );
        }
    }

    #[test]
    fn v1_v2_reducer_seeded_splitmix64_32x64_and_oracle() {
        const SEEDS: u64 = 32;
        const STEPS: usize = 64;
        let mut hits: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut contract_changes_hit = 0usize;

        for seed_idx in 0..SEEDS {
            let seed = 0x51EC_BA00_0000_0001u64 ^ seed_idx.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut rng = SplitMix64(seed);
            let mut h = Harness::new();

            let mut cur_spec_idx = (rng.next_u64() % 3) as usize;
            let init_cmd = Cmd::Init {
                slot: if (rng.next_u64() & 1) == 0 {
                    BankPos::A
                } else {
                    BankPos::B
                },
                wasm_idx: (rng.next_u64() % 4) as usize,
                spec_idx: cur_spec_idx,
                fully_verified: (rng.next_u64() & 1) == 0,
            };
            *hits.entry(init_cmd.class_name()).or_insert(0) += 1;
            h.lower_and_step("seeded-32x64", seed, 0, init_cmd);

            for step in 1..STEPS {
                let has_standby = h.model.as_ref().unwrap().has_standby();
                let pick = rng.next_u64() % 13;
                let wasm_idx = (rng.next_u64() % 4) as usize;
                let cand_opt = if rng.next_u64().is_multiple_of(4) {
                    None
                } else {
                    Some((rng.next_u64() % 4) as usize)
                };
                // Change contract version periodically (especially on witness_hit) so stale-gate
                // invalidation across all arms is exercised.
                let next_spec_idx = if rng.next_u64().is_multiple_of(9) {
                    (cur_spec_idx + 1) % 3
                } else {
                    cur_spec_idx
                };
                let cmd = match pick {
                    0 => Cmd::Stage {
                        spec_idx: next_spec_idx,
                    },
                    1 => Cmd::HealReject {
                        cand_idx: cand_opt,
                        spec_idx: next_spec_idx,
                        reached_g1: false,
                    },
                    2 => Cmd::HealReject {
                        cand_idx: cand_opt,
                        spec_idx: next_spec_idx,
                        reached_g1: true,
                    },
                    3 => Cmd::Swap {
                        wasm_idx,
                        spec_idx: next_spec_idx,
                        fully_verified: (rng.next_u64() & 1) == 0,
                    },
                    4 => Cmd::FaultInject {
                        wasm_idx,
                        spec_idx: next_spec_idx,
                    },
                    5 => Cmd::CanaryPass {
                        spec_idx: next_spec_idx,
                    },
                    6 => Cmd::CanaryFail {
                        cand_override: cand_opt,
                        spec_idx: next_spec_idx,
                    },
                    7 => Cmd::WitnessHit {
                        cand_override: cand_opt,
                        spec_idx: if (rng.next_u64() & 1) == 0 {
                            (cur_spec_idx + 1) % 3
                        } else {
                            cur_spec_idx
                        },
                        bump_promoted: (rng.next_u64() & 1) == 0,
                    },
                    8 if has_standby => Cmd::Rollback {
                        spec_idx: next_spec_idx,
                    },
                    8 => Cmd::Swap {
                        wasm_idx,
                        spec_idx: next_spec_idx,
                        fully_verified: false,
                    },
                    9 => Cmd::OracleDegrade {
                        spec_idx: next_spec_idx,
                    },
                    10 => Cmd::WitnessClean {
                        spec_idx: next_spec_idx,
                    },
                    11 => Cmd::AttackReject {
                        spec_idx: next_spec_idx,
                    },
                    _ => Cmd::Repair {
                        spec_idx: next_spec_idx,
                    },
                };
                let prev_spec = h.model.as_ref().unwrap().contract_version.clone();
                *hits.entry(cmd.class_name()).or_insert(0) += 1;
                h.lower_and_step("seeded-32x64", seed, step, cmd);
                let new_spec = &h.model.as_ref().unwrap().contract_version;
                if new_spec != &prev_spec {
                    contract_changes_hit += 1;
                    cur_spec_idx = h
                        .spec_pool
                        .iter()
                        .position(|s| s == new_spec)
                        .expect("spec in pool");
                }
            }

            // Confirm the serialized JSONL trace is accepted by BOTH v1 and v2 ledger verifiers.
            let (v1_entries, v1_tip) = ledger::verify_bytes(&h.jsonl_v1)
                .unwrap_or_else(|e| panic!("seed={seed}: v1 ledger verify failed: {e}"));
            let (v2_entries, v2_tip) = ledger::verify_bytes_for_key(&h.jsonl_v1)
                .unwrap_or_else(|e| panic!("seed={seed}: v2 ledger verify failed: {e}"));
            assert_eq!(v1_entries.len(), STEPS);
            assert_eq!(v2_entries.len(), STEPS);
            assert_eq!(v1_tip, v2_tip);
            assert_eq!(v1_tip, h.v2_head.as_ref().unwrap().ledger_tip);
        }

        // Inconclusive-run guard: every required event class MUST have been exercised.
        let required_classes = [
            "init",
            "stage",
            "heal_reject_pre_g1",
            "heal_reject_g1",
            "swap",
            "fault_inject",
            "canary_pass",
            "canary_fail",
            "witness_hit",
            "rollback",
            "oracle_degrade",
            "witness_clean",
            "attack_reject",
            "repair",
        ];
        for cls in required_classes {
            let count = hits.get(cls).copied().unwrap_or(0);
            assert!(
                count > 0,
                "seeded run inconclusive: required event class '{cls}' was hit 0 times (hits={hits:?})"
            );
        }
        assert!(
            contract_changes_hit > 0,
            "seeded run inconclusive: zero contract-version changes exercised"
        );
    }

    #[test]
    fn v1_v2_reducer_invalid_inputs_parity() {
        let ctx = dummy_ctx();
        let key = PilotKey::Builtin(TEST_PILOT);
        let tip = det_sha("invalid-tip");
        let spec_sha = det_sha("spec-0");
        let sha_a = det_sha("bank-a");
        let sha_wrong = det_sha("bank-wrong");

        let make_entry =
            |event: &str, active: BankPos, a_sha: Option<String>, b_sha: Option<String>| {
                LedgerEntry {
                    v: 1,
                    seq: 2,
                    ts: TEST_TS.to_string(),
                    pilot: TEST_PILOT,
                    event: event.to_string(),
                    actor: Actor::Host,
                    r#gen: 2,
                    active,
                    a_sha,
                    b_sha,
                    cand_sha: None,
                    spec_sha: spec_sha.clone(),
                    attempt: 0,
                    gates: None,
                    seed: None,
                    receipt: None,
                    promoted_count: 0,
                    hidden_commit: None,
                    detail: event.to_string(),
                    prev: GENESIS_PREV.to_string(),
                }
            };

        // 1. Pre-init transitions must fail in both v1 and v2 on disposable empty states.
        for ev in [
            "swap",
            "fault_inject",
            "rollback",
            "heal_reject",
            "canary_pass",
            "canary_fail",
            "witness_hit",
            "oracle_degrade",
            "stage",
            "bogus_event",
        ] {
            let e1 = make_entry(ev, BankPos::A, Some(sha_a.clone()), None);
            let e2 = KeyLedgerEntry::from(e1.clone());
            let mut h1: Option<Head> = None;
            let mut h2: Option<KeyHead> = None;
            let r1 = apply_entry_to_head(
                &ctx,
                TEST_PILOT,
                &mut h1,
                &e1,
                &tip,
                Some(("11111111", 64, "s")),
            );
            let r2 = apply_key_entry_to_head(
                &ctx,
                &key,
                &mut h2,
                &e2,
                &tip,
                Some(("11111111", 64, "s")),
            );
            assert_eq!(r1.unwrap_err().code, ErrCode::ErrLedgerIntegrity);
            assert_eq!(r2.unwrap_err().code, ErrCode::ErrLedgerIntegrity);
        }

        // 2. Init missing active bank SHA fails in both reducers.
        {
            let mut e1 = make_entry("init", BankPos::A, None, None);
            e1.seq = 1;
            e1.r#gen = 1;
            let e2 = KeyLedgerEntry::from(e1.clone());
            let mut h1: Option<Head> = None;
            let mut h2: Option<KeyHead> = None;
            assert_eq!(
                apply_entry_to_head(
                    &ctx,
                    TEST_PILOT,
                    &mut h1,
                    &e1,
                    &tip,
                    Some(("11111111", 64, "s"))
                )
                .unwrap_err()
                .code,
                ErrCode::ErrLedgerIntegrity
            );
            assert_eq!(
                apply_key_entry_to_head(
                    &ctx,
                    &key,
                    &mut h2,
                    &e2,
                    &tip,
                    Some(("11111111", 64, "s"))
                )
                .unwrap_err()
                .code,
                ErrCode::ErrLedgerIntegrity
            );
        }

        // Establish a valid initialized head with only Bank A populated.
        let mut base_h1: Option<Head> = None;
        let mut base_h2: Option<KeyHead> = None;
        let mut init_e1 = make_entry("init", BankPos::A, Some(sha_a.clone()), None);
        init_e1.seq = 1;
        init_e1.r#gen = 1;
        let init_e2 = KeyLedgerEntry::from(init_e1.clone());
        apply_entry_to_head(
            &ctx,
            TEST_PILOT,
            &mut base_h1,
            &init_e1,
            &tip,
            Some(("11111111", 64, "s")),
        )
        .unwrap();
        apply_key_entry_to_head(
            &ctx,
            &key,
            &mut base_h2,
            &init_e2,
            &tip,
            Some(("11111111", 64, "s")),
        )
        .unwrap();

        // 3. Disposable clones: rollback to missing Bank B, rollback with wrong SHA on Bank A,
        //    swap missing target SHA, and unknown event name.
        let invalid_post_init = vec![
            make_entry(
                "rollback",
                BankPos::B,
                Some(sha_a.clone()),
                Some(sha_wrong.clone()),
            ),
            make_entry("rollback", BankPos::A, Some(sha_wrong), None),
            make_entry("swap", BankPos::B, Some(sha_a), None),
            make_entry("not_a_real_event", BankPos::A, None, None),
        ];
        for e1 in invalid_post_init {
            let e2 = KeyLedgerEntry::from(e1.clone());
            let mut h1 = base_h1.clone();
            let mut h2 = base_h2.clone();
            let r1 = apply_entry_to_head(
                &ctx,
                TEST_PILOT,
                &mut h1,
                &e1,
                &tip,
                Some(("22222222", 64, "s")),
            );
            let r2 = apply_key_entry_to_head(
                &ctx,
                &key,
                &mut h2,
                &e2,
                &tip,
                Some(("22222222", 64, "s")),
            );
            assert_eq!(r1.unwrap_err().code, ErrCode::ErrLedgerIntegrity);
            assert_eq!(r2.unwrap_err().code, ErrCode::ErrLedgerIntegrity);
        }
    }
}
