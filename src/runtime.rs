// START_MODULE_CONTRACT
// Module: M-RUNTIME (src/runtime.rs)
// Purpose: Strictly read-only SpecBank v2 embedding runtime (`SlotRuntime`, `LiveSnapshot`,
//   `LiveKeyCache`, lazy process-wide `Engine`, SBQ1/SBR1 batch codec, sanitized error mapping)
//   shared by `crates/specbank-ffi` (`specbank_ffi.dll`) and `src/serve.rs` (`specbank serve --stdio`).
// Scope:
//   - Zero `unsafe` code; zero filesystem writes; zero clang probing; zero `.lock` creation.
//   - Single lazy shared `wasmtime::Engine` + ticker heartbeat watchdog (`is_ticker_alive()`).
//   - Default admission gate admits ONLY `HEALTHY && verified && G0..G4 == Pass && !quarantined`;
//     opt-in `SB_FLAG_ALLOW_DEGRADED` permits unverified/degraded snapshots and forces F-mode
//     (`used_warm = false`) whenever `snap.verified == false` (verified snapshots with
//     `SB_FLAG_WARM` still run W-mode).
//   - Stack-scoped `WarmInstance` inside `eval_batch` (ONLY if `verified == true`, recreated on trap,
//     dropped on return — ZERO `thread_local!` Engine/Instance pinning).
//   - Strict monotonic high-water reload check (`gen`, `ledger_seq`, `ledger_tip`, `active_wasm_sha`)
//     with fail-closed cache eviction on any tamper/reparse/regression error.
// Depends: M-ERROR, M-ABI, M-EXEC, M-FSX, M-BANK, M-CUSTOM, M-DOCTOR, M-PILOT
// Links: R-SDK.read-only-runtime, R-SDK.one-snapshot-batch, R-SDK.live-reload-monotonic,
//   R-SDK.cabi-soundness
// Keywords: SlotRuntime, LiveSnapshot, LiveKeyCache, shared_engine, SBQ1, SBR1, monotonic reload,
//   fail-closed eviction, ticker watchdog, caller-owned
// END_MODULE_CONTRACT
// START_MODULE_MAP
// Constants (SB_EMBED_ABI_VERSION, SB_RC_*, SB_FLAG_*, SB_OUTCOME_*, SB_TRAP_*, SB_BANK_*, SB_STATUS_*, limits)
// shared_engine                    process-wide lazy Engine singleton (1 ticker thread per process)
// LiveSnapshot / ReloadOutcome     immutable Arc-shared bank snapshot & reload status
// LiveKeyCache                     monotonic (epoch, gen, ledger_seq) PilotKey cache with fail-closed evict
// EvalMetaWire                     64-byte exact LE wire encoder matching SbEvalMeta
// parse_sbq1 / encode_sbr1_header  SBQ1/SBR1 batch request parser and response framing helpers
// map_sb_error_rc / err_code_index / sanitize_error_msg   stable FFI/IPC return codes and home-scrubbed errors
// SlotRuntime                      open_readonly, parse_pilot, eval_one, eval_batch, reload, status_json
// END_MODULE_MAP

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use serde_json::json;

use crate::abi;
use crate::bank::{self, Bank, BankPos, Ctx, ReadonlyBank, Status};
use crate::custom::{self, PilotKey};
use crate::doctor;
use crate::error::{ErrCode, SbError, SbResult};
use crate::exec::{CallOpts, CallStats, Engine, Outcome, Slot, TrapKind, WarmInstance};
use crate::fsx;
use crate::pilot::{self, Spec};

// START_BLOCK_CONSTANTS
pub const SB_EMBED_ABI_VERSION: u32 = 1;

pub const SB_RC_OK: i32 = 0;
pub const SB_RC_NULL_PTR: i32 = -1;
pub const SB_RC_INVALID_HANDLE: i32 = -2;
pub const SB_RC_SPACE: i32 = -3;
pub const SB_RC_BAD_FORMAT: i32 = -4;
pub const SB_RC_LIMIT: i32 = -5;
pub const SB_RC_BAD_ARG: i32 = -6;
pub const SB_RC_NOT_READY: i32 = -7;
pub const SB_RC_INTEGRITY: i32 = -8;
pub const SB_RC_HOST_ERR: i32 = -9;
pub const SB_RC_PANIC: i32 = -99;

pub const SB_FLAG_NO_CANARY: u32 = 1 << 0;
pub const SB_FLAG_WARM: u32 = 1 << 1;
pub const SB_FLAG_AUTO_RELOAD: u32 = 1 << 2;
pub const SB_FLAG_ALLOW_DEGRADED: u32 = 1 << 3;
pub const SB_KNOWN_FLAGS: u32 = 0x0F;

pub const SB_OUTCOME_OK: u32 = 1;
pub const SB_OUTCOME_SLOT_ERR: u32 = 2;
pub const SB_OUTCOME_TRAP: u32 = 3;
pub const SB_OUTCOME_ABI_VIOLATION: u32 = 4;
pub const SB_OUTCOME_HOST_REJECT: u32 = 5;

pub const SB_TRAP_NONE: u32 = 0;
pub const SB_TRAP_FUEL_EXHAUSTED: u32 = 1;
pub const SB_TRAP_MEMORY_OOB: u32 = 2;
pub const SB_TRAP_INT_DIV_BY_ZERO: u32 = 3;
pub const SB_TRAP_INT_OVERFLOW: u32 = 4;
pub const SB_TRAP_UNREACHABLE: u32 = 5;
pub const SB_TRAP_STACK_OVERFLOW: u32 = 6;
pub const SB_TRAP_INTERRUPTED: u32 = 7;
pub const SB_TRAP_OTHER: u32 = 8;

pub const SB_BANK_A: u8 = 0;
pub const SB_BANK_B: u8 = 1;

pub const SB_STATUS_HEALTHY: u8 = 0;
pub const SB_STATUS_DEGRADED: u8 = 1;
pub const SB_STATUS_DEGRADED_NEEDS_HEAL: u8 = 2;

pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_PILOT_BYTES: usize = 128;
pub const MAX_SINGLE_IN: usize = 1024 * 1024;
pub const MAX_BATCH_ITEMS: usize = 4096;
pub const MAX_BATCH_IN: usize = 16 * 1024 * 1024;
pub const MAX_BATCH_OUT: usize = 32 * 1024 * 1024;
pub const MAX_LAST_ERROR_BYTES: usize = 512;
pub const MAX_HEAD_BYTES: u64 = 1024 * 1024;
pub const MAX_LEDGER_BYTES: u64 = 32 * 1024 * 1024;
// END_BLOCK_CONSTANTS

// START_BLOCK_SHARED_ENGINE
static SHARED_ENGINE: OnceLock<Engine> = OnceLock::new();
static SHARED_ENGINE_INIT_MU: Mutex<()> = Mutex::new(());

/// Process-wide lazy `wasmtime::Engine` singleton (one `specbank-epoch` ticker thread per process).
/// Transient initialization failures are NOT cached, so a subsequent call can retry cleanly.
pub fn shared_engine() -> SbResult<Engine> {
    if let Some(eng) = SHARED_ENGINE.get() {
        return Ok(eng.clone());
    }
    let _guard = SHARED_ENGINE_INIT_MU
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(eng) = SHARED_ENGINE.get() {
        return Ok(eng.clone());
    }
    let eng = Engine::new()?;
    let _ = SHARED_ENGINE.set(eng.clone());
    Ok(eng)
}
// END_BLOCK_SHARED_ENGINE

// START_BLOCK_ERROR_MAPPING
/// 1-based index into `ErrCode::ALL` (`1..=57`), or `0` if not found.
pub fn err_code_index(code: ErrCode) -> u32 {
    ErrCode::ALL
        .iter()
        .position(|&c| c == code)
        .map(|i| (i + 1) as u32)
        .unwrap_or(0)
}

/// Maps `SbError` onto the frozen `SB_RC_*` return code table.
pub fn map_sb_error_rc(err: &SbError) -> i32 {
    if err.detail.starts_with("bad_format:") {
        return SB_RC_BAD_FORMAT;
    }
    if err.detail.starts_with("limit:") {
        return SB_RC_LIMIT;
    }
    if err.detail.starts_with("not_ready:") {
        return SB_RC_NOT_READY;
    }
    match err.code {
        ErrCode::ErrStateMissing | ErrCode::ErrQuarantined => SB_RC_NOT_READY,
        ErrCode::ErrTampered
        | ErrCode::ErrLedgerIntegrity
        | ErrCode::ErrBankHashMismatch
        | ErrCode::ErrReparsePoint
        | ErrCode::ErrWasmInvalid
        | ErrCode::ErrWasmImportForbidden
        | ErrCode::ErrWasmStartSectionForbidden
        | ErrCode::ErrWasmMemoryLimit
        | ErrCode::ErrWasmTableForbidden
        | ErrCode::ErrWasmGlobalForbidden
        | ErrCode::ErrWasmExportMismatch
        | ErrCode::ErrWasmOpcodeForbidden
        | ErrCode::ErrWasmFloatForbidden
        | ErrCode::ErrWasmRecursion
        | ErrCode::ErrWasmTooLarge
        | ErrCode::ErrWasmDataLayout
        | ErrCode::ErrAbiVersion
        | ErrCode::ErrAbiGeometry => SB_RC_INTEGRITY,
        ErrCode::ErrUsage | ErrCode::ErrUnknownPilot | ErrCode::ErrBadName => SB_RC_BAD_ARG,
        ErrCode::ErrInputTooLarge | ErrCode::ErrSourceTooLarge => SB_RC_LIMIT,
        ErrCode::ErrDotReplyMalformed => SB_RC_BAD_FORMAT,
        _ => SB_RC_HOST_ERR,
    }
}

/// Sanitizes an error message for `sb_last_error` / IPC error frames:
/// rewrites Windows user home prefixes via `doctor::rewrite_home`, redacts POSIX `/Users/` or
/// `/home/` prefixes and any secret pattern via `doctor::find_secret`, removes control chars,
/// and caps output cleanly at `<= 512` UTF-8 bytes.
pub fn sanitize_error_msg(raw: &str) -> String {
    let (rewritten, _) = doctor::rewrite_home(raw.as_bytes());
    let mut s = String::from_utf8_lossy(&rewritten).into_owned();
    // Collapse ASCII control chars (including NUL/CR/LF) to single spaces.
    s = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if doctor::find_secret(s.as_bytes()).is_some() {
        s = "redacted host error".to_string();
    }
    if s.len() > MAX_LAST_ERROR_BYTES {
        let mut cut = MAX_LAST_ERROR_BYTES;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

pub fn bank_pos_u8(pos: BankPos) -> u8 {
    match pos {
        BankPos::A => SB_BANK_A,
        BankPos::B => SB_BANK_B,
    }
}

pub fn status_u8(status: Status) -> u8 {
    match status {
        Status::Healthy => SB_STATUS_HEALTHY,
        Status::Degraded => SB_STATUS_DEGRADED,
        Status::DegradedNeedsHeal => SB_STATUS_DEGRADED_NEEDS_HEAL,
    }
}

pub fn trap_kind_u32(kind: TrapKind) -> u32 {
    match kind {
        TrapKind::FuelExhausted => SB_TRAP_FUEL_EXHAUSTED,
        TrapKind::MemoryOob => SB_TRAP_MEMORY_OOB,
        TrapKind::IntDivByZero => SB_TRAP_INT_DIV_BY_ZERO,
        TrapKind::IntOverflow => SB_TRAP_INT_OVERFLOW,
        TrapKind::Unreachable => SB_TRAP_UNREACHABLE,
        TrapKind::StackOverflow => SB_TRAP_STACK_OVERFLOW,
        TrapKind::Interrupted => SB_TRAP_INTERRUPTED,
        TrapKind::Other => SB_TRAP_OTHER,
    }
}

pub fn encode_outcome_fields(outcome: &Outcome) -> (u32, i32, u32, u32, u32) {
    match outcome {
        Outcome::Ok(bytes) => (
            SB_OUTCOME_OK,
            bytes.len() as i32,
            bytes.len() as u32,
            SB_TRAP_NONE,
            0,
        ),
        Outcome::SlotErr(code) => (SB_OUTCOME_SLOT_ERR, *code, 0, SB_TRAP_NONE, 0),
        Outcome::Trap(kind) => (
            SB_OUTCOME_TRAP,
            0,
            0,
            trap_kind_u32(*kind),
            err_code_index(if *kind == TrapKind::FuelExhausted {
                ErrCode::ErrFuelExhausted
            } else {
                ErrCode::ErrTrap
            }),
        ),
        Outcome::AbiViolation(_) => (
            SB_OUTCOME_ABI_VIOLATION,
            0,
            0,
            SB_TRAP_NONE,
            err_code_index(ErrCode::ErrAbiViolation),
        ),
        Outcome::HostReject(code) => (
            SB_OUTCOME_HOST_REJECT,
            0,
            0,
            SB_TRAP_NONE,
            err_code_index(*code),
        ),
    }
}

/// Encodes the exact 64-byte LE layout of `SbEvalMeta` (`SPEC-V2.md §2.2`).
pub fn encode_meta_le(
    snap: &LiveSnapshot,
    outcome: &Outcome,
    stats: &CallStats,
    used_warm: bool,
) -> [u8; 64] {
    let (outcome_kind, slot_ret, out_len, trap_kind, err_code) = encode_outcome_fields(outcome);
    let mut buf = [0u8; 64];
    buf[0..4].copy_from_slice(&outcome_kind.to_le_bytes());
    buf[4..8].copy_from_slice(&slot_ret.to_le_bytes());
    buf[8..12].copy_from_slice(&out_len.to_le_bytes());
    buf[12..16].copy_from_slice(&trap_kind.to_le_bytes());
    buf[16..24].copy_from_slice(&stats.fuel_used.to_le_bytes());
    buf[24..32].copy_from_slice(&stats.fuel_budget.to_le_bytes());
    buf[32..40].copy_from_slice(&stats.elapsed_ns.to_le_bytes());
    buf[40..48].copy_from_slice(&snap.r#gen.to_le_bytes());
    buf[48..56].copy_from_slice(&snap.ledger_seq.to_le_bytes());
    buf[56] = bank_pos_u8(snap.active_pos);
    buf[57] = if snap.verified { 1 } else { 0 };
    buf[58] = if used_warm { 1 } else { 0 };
    buf[59] = status_u8(snap.status);
    buf[60..64].copy_from_slice(&err_code.to_le_bytes());
    buf
}
// END_BLOCK_ERROR_MAPPING

// START_BLOCK_LIVE_SNAPSHOT_AND_CACHE
/// Immutable `Arc`-shared verified snapshot published by `SlotRuntime` (`SPEC-V2.md §2.1`).
pub struct LiveSnapshot {
    pub key: PilotKey,
    pub r#gen: u64,
    pub ledger_seq: u64,
    pub ledger_tip: String,
    pub spec_sha: String,
    pub active_pos: BankPos,
    pub active_wasm_sha: String,
    pub active_crc32: String,
    pub status: Status,
    pub verified: bool,
    pub active_slot: Slot,
    pub standby_slot: Option<Slot>,
    pub spec: Spec,
    pub head_bytes_sha256: String,
    pub ledger_len: u64,
    wasm_sha_raw: [u8; 32],
    spec_sha_raw: [u8; 32],
}

impl LiveSnapshot {
    fn from_readonly(rb: ReadonlyBank) -> SbResult<Self> {
        let verified = rb.is_verified_ready();
        let (active_wasm_sha, active_crc32) = {
            let active_info = rb
                .head
                .active_info()
                .ok_or_else(|| SbError::new(ErrCode::ErrTampered, "active bank info missing"))?;
            (active_info.wasm_sha256.clone(), active_info.crc32.clone())
        };
        let wasm_sha_raw = decode_sha256_32(&active_wasm_sha)?;
        let spec_sha_raw = decode_sha256_32(&rb.head.spec_sha)?;
        Ok(LiveSnapshot {
            key: rb.key,
            r#gen: rb.head.r#gen,
            ledger_seq: rb.head.ledger_seq,
            ledger_tip: rb.head.ledger_tip,
            spec_sha: rb.head.spec_sha,
            active_pos: rb.head.active,
            active_wasm_sha,
            active_crc32,
            status: rb.head.status,
            verified,
            active_slot: rb.active_slot,
            standby_slot: rb.standby_slot,
            spec: rb.spec,
            head_bytes_sha256: rb.head_bytes_sha256,
            ledger_len: rb.ledger_len,
            wasm_sha_raw,
            spec_sha_raw,
        })
    }

    pub fn wasm_sha_raw(&self) -> &[u8; 32] {
        &self.wasm_sha_raw
    }

    pub fn spec_sha_raw(&self) -> &[u8; 32] {
        &self.spec_sha_raw
    }
}

impl std::fmt::Debug for LiveSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveSnapshot")
            .field("key", &self.key)
            .field("gen", &self.r#gen)
            .field("ledger_seq", &self.ledger_seq)
            .field("active_pos", &self.active_pos)
            .field("status", &self.status)
            .field("verified", &self.verified)
            .finish()
    }
}

fn decode_sha256_32(hex_str: &str) -> SbResult<[u8; 32]> {
    let bytes = pilot::hex_decode(hex_str)?;
    if bytes.len() != 32 {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!("expected 32-byte sha256 digest, got {}", bytes.len()),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[derive(Debug, Clone)]
struct HighWater {
    r#gen: u64,
    ledger_seq: u64,
    ledger_tip: String,
    active_wasm_sha: String,
}

impl HighWater {
    fn from_snap(s: &LiveSnapshot) -> Self {
        HighWater {
            r#gen: s.r#gen,
            ledger_seq: s.ledger_seq,
            ledger_tip: s.ledger_tip.clone(),
            active_wasm_sha: s.active_wasm_sha.clone(),
        }
    }
}

struct CacheState {
    entries: HashMap<PilotKey, (u64, Option<Arc<LiveSnapshot>>)>,
    high_water: HashMap<PilotKey, HighWater>,
}

/// Monotonic `(epoch, gen, ledger_seq)` RCU cache keyed by `PilotKey`.
/// Stores `(epoch, Option<Arc<LiveSnapshot>>)` and `high_water` under ONE `RwLock` so `evict()`
/// atomically bumps the per-key epoch and retains a tombstone — a superseded in-flight load from an
/// older epoch can never resurrect stale state after eviction.
pub struct LiveKeyCache {
    state: RwLock<CacheState>,
}

impl LiveKeyCache {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(CacheState {
                entries: HashMap::new(),
                high_water: HashMap::new(),
            }),
        }
    }

    pub fn current_epoch(&self, key: &PilotKey) -> u64 {
        let r = self.state.read().unwrap_or_else(|e| e.into_inner());
        r.entries.get(key).map(|(ep, _)| *ep).unwrap_or(0)
    }

    pub fn get(&self, key: &PilotKey) -> Option<(u64, Arc<LiveSnapshot>)> {
        let r = self.state.read().unwrap_or_else(|e| e.into_inner());
        match r.entries.get(key) {
            Some((ep, Some(arc))) => Some((*ep, Arc::clone(arc))),
            _ => None,
        }
    }

    /// Checks strict monotonicity against previously accepted high-water mark, verifies
    /// `loaded_epoch` has not been superseded by an eviction, updates high-water, and publishes
    /// `snap` atomically. On ANY regression/fork, evicts cache fail-closed and bumps epoch!
    pub fn check_and_publish(
        &self,
        key: &PilotKey,
        loaded_epoch: u64,
        snap: Arc<LiveSnapshot>,
    ) -> SbResult<(Arc<LiveSnapshot>, bool /* updated */)> {
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        let mut changed = true;
        if let Some(hw) = st.high_water.get(key) {
            if snap.r#gen < hw.r#gen {
                let prior_gen = hw.r#gen;
                Self::evict_locked(&mut st, key);
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    format!(
                        "rollback regression for {}: gen {} < prior {}",
                        key, snap.r#gen, prior_gen
                    ),
                ));
            }
            if snap.ledger_seq < hw.ledger_seq {
                let prior_seq = hw.ledger_seq;
                Self::evict_locked(&mut st, key);
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    format!(
                        "rollback regression for {}: ledger_seq {} < prior {}",
                        key, snap.ledger_seq, prior_seq
                    ),
                ));
            }
            if snap.ledger_seq == hw.ledger_seq && snap.ledger_tip != hw.ledger_tip {
                let seq = snap.ledger_seq;
                Self::evict_locked(&mut st, key);
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    format!(
                        "ledger fork detected for {}: same seq {} with divergent tip",
                        key, seq
                    ),
                ));
            }
            if snap.r#gen == hw.r#gen && snap.active_wasm_sha != hw.active_wasm_sha {
                let g = snap.r#gen;
                Self::evict_locked(&mut st, key);
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    format!(
                        "active wasm sha changed for {} without gen bump (gen={})",
                        key, g
                    ),
                ));
            }
            if snap.r#gen == hw.r#gen
                && snap.ledger_seq == hw.ledger_seq
                && snap.ledger_tip == hw.ledger_tip
            {
                changed = false;
            }
        }

        if let Some((cur_ep, cur_opt)) = st.entries.get(key) {
            // An eviction bumped cur_ep past loaded_epoch: refuse stale in-flight publication!
            if *cur_ep > loaded_epoch {
                if let Some(cur_arc) = cur_opt {
                    return Ok((Arc::clone(cur_arc), false));
                }
                return Err(SbError::new(
                    ErrCode::ErrBusy,
                    format!(
                        "stale reload for {} superseded by concurrent eviction (epoch {} < {})",
                        key, loaded_epoch, cur_ep
                    ),
                ));
            }
            if let Some(cur_arc) = cur_opt {
                let cur_ord = (*cur_ep, cur_arc.r#gen, cur_arc.ledger_seq);
                let new_ord = (loaded_epoch, snap.r#gen, snap.ledger_seq);
                if cur_ord > new_ord {
                    return Ok((Arc::clone(cur_arc), false));
                }
                if cur_ord == new_ord && cur_arc.head_bytes_sha256 == snap.head_bytes_sha256 {
                    return Ok((Arc::clone(cur_arc), false));
                }
            }
        }

        st.high_water
            .insert(key.clone(), HighWater::from_snap(&snap));
        let ret = Arc::clone(&snap);
        st.entries.insert(key.clone(), (loaded_epoch, Some(snap)));
        Ok((ret, changed))
    }

    fn evict_locked(st: &mut CacheState, key: &PilotKey) {
        let next_ep = st
            .entries
            .get(key)
            .map(|(ep, _)| ep.saturating_add(1))
            .unwrap_or(1);
        st.entries.insert(key.clone(), (next_ep, None));
    }

    /// Fail-closed cache eviction: bumps per-key epoch and installs tombstone while preserving
    /// high-water mark so neither rollbacks nor superseded in-flight loads can resurrect stale state.
    pub fn evict(&self, key: &PilotKey) {
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        Self::evict_locked(&mut st, key);
    }
}

impl Default for LiveKeyCache {
    fn default() -> Self {
        Self::new()
    }
}

pub enum ReloadOutcome {
    Unchanged(Arc<LiveSnapshot>),
    Updated(Arc<LiveSnapshot>),
}

impl ReloadOutcome {
    pub fn snapshot(&self) -> &Arc<LiveSnapshot> {
        match self {
            ReloadOutcome::Unchanged(s) | ReloadOutcome::Updated(s) => s,
        }
    }

    pub fn updated(&self) -> bool {
        matches!(self, ReloadOutcome::Updated(_))
    }
}
// END_BLOCK_LIVE_SNAPSHOT_AND_CACHE

// START_BLOCK_BATCH_WIRE
/// Parses an `SBQ1` batch request frame into zero-copy input slices (`SPEC-V2.md §2.3`).
pub fn parse_sbq1(batch_in: &[u8]) -> SbResult<Vec<&[u8]>> {
    if batch_in.len() > MAX_BATCH_IN {
        return Err(SbError::new(
            ErrCode::ErrInputTooLarge,
            format!(
                "limit: SBQ1 length {} exceeds {} bytes",
                batch_in.len(),
                MAX_BATCH_IN
            ),
        ));
    }
    if batch_in.len() < 16 {
        return Err(SbError::new(
            ErrCode::ErrDotReplyMalformed,
            format!(
                "bad_format: SBQ1 shorter than 16 B header ({})",
                batch_in.len()
            ),
        ));
    }
    if &batch_in[0..4] != b"SBQ1" {
        return Err(SbError::new(
            ErrCode::ErrDotReplyMalformed,
            "bad_format: bad SBQ1 magic",
        ));
    }
    let flags = u32::from_le_bytes(batch_in[4..8].try_into().unwrap());
    let count = u32::from_le_bytes(batch_in[8..12].try_into().unwrap()) as usize;
    let reserved = u32::from_le_bytes(batch_in[12..16].try_into().unwrap());
    if flags != 0 || reserved != 0 {
        return Err(SbError::new(
            ErrCode::ErrDotReplyMalformed,
            format!("bad_format: SBQ1 flags ({flags}) and reserved ({reserved}) must be 0"),
        ));
    }
    if count == 0 {
        return Err(SbError::new(
            ErrCode::ErrDotReplyMalformed,
            "bad_format: SBQ1 count must be >= 1",
        ));
    }
    if count > MAX_BATCH_ITEMS {
        return Err(SbError::new(
            ErrCode::ErrInputTooLarge,
            format!("limit: SBQ1 count {count} exceeds {MAX_BATCH_ITEMS}"),
        ));
    }

    let mut items = Vec::with_capacity(count);
    let mut off = 16usize;
    for idx in 0..count {
        let len_end = off.checked_add(4).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrDotReplyMalformed,
                "bad_format: SBQ1 offset overflow",
            )
        })?;
        if len_end > batch_in.len() {
            return Err(SbError::new(
                ErrCode::ErrDotReplyMalformed,
                format!("bad_format: truncated SBQ1 item length at index {idx}"),
            ));
        }
        let item_len = u32::from_le_bytes(batch_in[off..len_end].try_into().unwrap()) as usize;
        let item_end = len_end.checked_add(item_len).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrDotReplyMalformed,
                "bad_format: SBQ1 item end overflow",
            )
        })?;
        if item_end > batch_in.len() {
            return Err(SbError::new(
                ErrCode::ErrDotReplyMalformed,
                format!("bad_format: truncated SBQ1 item payload at index {idx}"),
            ));
        }
        items.push(&batch_in[len_end..item_end]);
        off = item_end;
    }
    if off != batch_in.len() {
        return Err(SbError::new(
            ErrCode::ErrDotReplyMalformed,
            format!(
                "bad_format: trailing {} bytes in SBQ1 frame",
                batch_in.len() - off
            ),
        ));
    }
    Ok(items)
}

fn write_sbr1_header(
    out: &mut Vec<u8>,
    snap: &LiveSnapshot,
    flags: u32,
    count: u32,
    used_warm: bool,
) {
    out.extend_from_slice(b"SBR1");
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.push(bank_pos_u8(snap.active_pos));
    out.push(if snap.verified { 1 } else { 0 });
    out.push(if used_warm { 1 } else { 0 });
    out.push(status_u8(snap.status));
    out.extend_from_slice(&snap.r#gen.to_le_bytes());
    out.extend_from_slice(&snap.ledger_seq.to_le_bytes());
    out.extend_from_slice(snap.wasm_sha_raw());
    out.extend_from_slice(snap.spec_sha_raw());
}
// END_BLOCK_BATCH_WIRE

// START_BLOCK_SLOT_RUNTIME
/// Strictly read-only embedding runtime shared by `specbank_ffi.dll` and `specbank serve --stdio`.
pub struct SlotRuntime {
    ctx: Ctx,
    pilots_dir: Option<PathBuf>,
    cache: LiveKeyCache,
    reload_locks: Mutex<HashMap<PilotKey, Arc<Mutex<()>>>>,
}

impl SlotRuntime {
    // START_CONTRACT: SlotRuntime::open_readonly
    // PURPOSE: Initialize a strictly read-only SpecBank embedding runtime using the process-wide
    //   shared `Engine`, validating `root`, optional `state`, and optional `pilots_dir` against
    //   NUL/UNC/device prefixes and NTFS reparse points without ever probing clang or creating `.lock`.
    // INPUTS: root (&Path), state (Option<&Path>), pilots_dir (Option<&Path>).
    // OUTPUTS: SbResult<SlotRuntime>.
    // SIDE_EFFECTS: Lazily starts the single process-wide wasmtime Engine on first call; zero FS writes.
    // END_CONTRACT
    pub fn open_readonly(
        root: &Path,
        state: Option<&Path>,
        pilots_dir: Option<&Path>,
    ) -> SbResult<Self> {
        let engine = shared_engine()?;
        let ctx = Ctx::open_readonly(root, state, Some(engine))?;
        let pilots_canon = match pilots_dir {
            Some(pd) => Some(custom::validate_pilots_dir(pd)?),
            None => None,
        };
        Ok(SlotRuntime {
            ctx,
            pilots_dir: pilots_canon,
            cache: LiveKeyCache::new(),
            reload_locks: Mutex::new(HashMap::new()),
        })
    }

    pub fn ctx(&self) -> &Ctx {
        &self.ctx
    }

    pub fn pilots_dir(&self) -> Option<&Path> {
        self.pilots_dir.as_deref()
    }

    pub fn parse_pilot(&self, name: &str) -> SbResult<PilotKey> {
        if name.is_empty() {
            return Err(SbError::new(
                ErrCode::ErrUnknownPilot,
                "pilot name must not be empty",
            ));
        }
        if name.len() > MAX_PILOT_BYTES {
            return Err(SbError::new(
                ErrCode::ErrUnknownPilot,
                format!("limit: pilot name length {} out of range", name.len()),
            ));
        }
        PilotKey::parse(name, self.pilots_dir.as_deref())
    }

    fn reload_lock_for(&self, key: &PilotKey) -> Arc<Mutex<()>> {
        let mut map = self.reload_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    fn check_ticker_watchdog(&self) -> SbResult<()> {
        if !self.ctx.engine.is_ticker_alive() {
            return Err(SbError::new(
                ErrCode::ErrIo,
                "ticker_stalled: epoch ticker heartbeat stopped",
            ));
        }
        Ok(())
    }

    fn check_flags(flags: u32) -> SbResult<()> {
        if (flags & !SB_KNOWN_FLAGS) != 0 {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!("unknown flag bits set: 0x{:08x}", flags),
            ));
        }
        Ok(())
    }

    fn check_admission(snap: &LiveSnapshot, flags: u32) -> SbResult<()> {
        if (flags & SB_FLAG_ALLOW_DEGRADED) == 0 && !snap.verified {
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!(
                    "not_ready: pilot {} is {:?} (verified=false; pass SB_FLAG_ALLOW_DEGRADED to opt in)",
                    snap.key, snap.status
                ),
            ));
        }
        Ok(())
    }

    fn fast_disk_fingerprint(&self, key: &PilotKey) -> SbResult<(String, u64)> {
        if let Some(pd) = self.pilots_dir.as_deref() {
            fsx::check_no_reparse(pd)?;
        }
        fsx::check_no_reparse(&self.ctx.state)?;
        let pdir = bank::pilot_state_dir_for_key(&self.ctx, key);
        let hpath = bank::head_path_for_key(&self.ctx, key);
        let lpath = bank::ledger_path_for_key(&self.ctx, key);
        fsx::check_no_reparse(&pdir)?;
        fsx::check_no_reparse(&hpath)?;
        fsx::check_no_reparse(&lpath)?;

        let head_bytes = match fsx::read_file_bounded_opt(&hpath, MAX_HEAD_BYTES)? {
            Some(b) => b,
            None => {
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    format!("recovery_required: head.json missing for {}", key),
                ));
            }
        };
        let head_sha = abi::sha256_hex(&head_bytes);
        let ledger_file = File::open(&lpath).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SbError::new(
                    ErrCode::ErrLedgerIntegrity,
                    format!("ledger.jsonl missing for {}", key),
                )
            } else {
                SbError::from(e)
            }
        })?;
        let ledger_len = fsx::check_handle_regular(&ledger_file, MAX_LEDGER_BYTES)?;
        Ok((head_sha, ledger_len))
    }

    // START_CONTRACT: SlotRuntime::reload
    // PURPOSE: Refresh a pilot's read-only snapshot with fast-path `(sha256(head.json), ledger_len)`
    //   skip when unchanged, full `Bank::load_readonly` verification on change or `force == true`,
    //   strict monotonicity enforcement, and fail-closed cache eviction on any error.
    // INPUTS: key (&PilotKey), force (bool).
    // OUTPUTS: SbResult<ReloadOutcome>.
    // SIDE_EFFECTS: Zero disk writes; updates or evicts in-memory `LiveKeyCache`.
    // END_CONTRACT
    pub fn reload(&self, key: &PilotKey, force: bool) -> SbResult<ReloadOutcome> {
        if !force && let Some((_, cached)) = self.cache.get(key) {
            match self.fast_disk_fingerprint(key) {
                Ok((head_sha, ledger_len))
                    if head_sha == cached.head_bytes_sha256 && ledger_len == cached.ledger_len =>
                {
                    return Ok(ReloadOutcome::Unchanged(cached));
                }
                Ok(_) => {
                    // Disk changed; fall through to serialized full reload.
                }
                Err(e) => {
                    self.cache.evict(key);
                    return Err(e);
                }
            }
        }

        let lock = self.reload_lock_for(key);
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());

        // Re-check fast path under per-pilot reload lock so concurrent callers do not double-JIT.
        if !force && let Some((_, cached)) = self.cache.get(key) {
            match self.fast_disk_fingerprint(key) {
                Ok((head_sha, ledger_len))
                    if head_sha == cached.head_bytes_sha256 && ledger_len == cached.ledger_len =>
                {
                    return Ok(ReloadOutcome::Unchanged(cached));
                }
                Ok(_) => {}
                Err(e) => {
                    self.cache.evict(key);
                    return Err(e);
                }
            }
        }

        let epoch = self.cache.current_epoch(key);
        let rb = match Bank::load_readonly(&self.ctx, key, self.pilots_dir.as_deref()) {
            Ok(rb) => rb,
            Err(e) => {
                self.cache.evict(key);
                return Err(e);
            }
        };
        let snap = match LiveSnapshot::from_readonly(rb) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                self.cache.evict(key);
                return Err(e);
            }
        };

        let (published, changed) = self.cache.check_and_publish(key, epoch, snap)?;
        if changed {
            Ok(ReloadOutcome::Updated(published))
        } else {
            Ok(ReloadOutcome::Unchanged(published))
        }
    }

    fn resolve_snapshot(&self, key: &PilotKey, flags: u32) -> SbResult<Arc<LiveSnapshot>> {
        if (flags & SB_FLAG_AUTO_RELOAD) != 0 {
            let out = self.reload(key, false)?;
            return Ok(Arc::clone(out.snapshot()));
        }
        if let Some((_, cached)) = self.cache.get(key) {
            return Ok(cached);
        }
        let out = self.reload(key, true)?;
        Ok(Arc::clone(out.snapshot()))
    }

    /// Evaluates one input in F-mode (`used_warm` is always `false`).
    pub fn eval_one(
        &self,
        key: &PilotKey,
        input: &[u8],
        flags: u32,
    ) -> SbResult<(Arc<LiveSnapshot>, Outcome, CallStats, bool)> {
        Self::check_flags(flags)?;
        self.check_ticker_watchdog()?;
        if input.len() > MAX_SINGLE_IN {
            return Err(SbError::new(
                ErrCode::ErrInputTooLarge,
                format!(
                    "limit: input length {} exceeds {} bytes",
                    input.len(),
                    MAX_SINGLE_IN
                ),
            ));
        }

        let snap = self.resolve_snapshot(key, flags)?;
        Self::check_admission(&snap, flags)?;
        self.check_ticker_watchdog()?;

        let fuel = snap.spec.fuel_budget(input.len());
        let canary = (flags & SB_FLAG_NO_CANARY) == 0;
        let (outcome, stats) = snap
            .active_slot
            .call_fresh(input, CallOpts { fuel, canary });
        Ok((snap, outcome, stats, false))
    }

    /// Evaluates an `SBQ1` batch pinned to ONE `Arc<LiveSnapshot>`, returning `SBR1` bytes.
    pub fn eval_batch(&self, key: &PilotKey, batch_in: &[u8], flags: u32) -> SbResult<Vec<u8>> {
        self.eval_batch_with_after_first_hook(key, batch_in, flags, || {})
    }

    /// Deterministic test hook sharing the exact `eval_batch` code path, invoking `after_first`
    /// once immediately after item 0 finishes (proving mid-batch cache swaps never split a batch).
    #[doc(hidden)]
    pub fn eval_batch_with_after_first_hook<F: FnOnce()>(
        &self,
        key: &PilotKey,
        batch_in: &[u8],
        flags: u32,
        after_first: F,
    ) -> SbResult<Vec<u8>> {
        Self::check_flags(flags)?;
        self.check_ticker_watchdog()?;
        let items = parse_sbq1(batch_in)?;

        let snap = self.resolve_snapshot(key, flags)?;
        Self::check_admission(&snap, flags)?;
        self.check_ticker_watchdog()?;

        // W-mode policy:
        // - An unverified bank (`snap.verified == false`, admitted only via `SB_FLAG_ALLOW_DEGRADED`)
        //   ALWAYS forces F-mode (`use_warm = false`), even if `SB_FLAG_WARM` is set.
        // - A verified bank (`snap.verified == true`) with `SB_FLAG_WARM` runs W-mode (including when
        //   `SB_FLAG_ALLOW_DEGRADED | SB_FLAG_WARM` are both passed).
        let use_warm = if !snap.verified {
            false
        } else {
            (flags & SB_FLAG_WARM) != 0
        };
        let canary = (flags & SB_FLAG_NO_CANARY) == 0;

        // Stack-scoped WarmInstance: dropped automatically on return, ZERO thread_local! pinning.
        let mut warm_inst: Option<WarmInstance> = if use_warm {
            Some(snap.active_slot.warm()?)
        } else {
            None
        };

        let mut out = Vec::with_capacity((96 + items.len() * 88).min(1024 * 1024));
        write_sbr1_header(&mut out, &snap, flags, items.len() as u32, use_warm);
        let mut hook = Some(after_first);

        for (idx, item) in items.into_iter().enumerate() {
            self.check_ticker_watchdog()?;
            let fuel = snap.spec.fuel_budget(item.len());
            let opts = CallOpts { fuel, canary };
            let (outcome, stats) = if use_warm {
                if warm_inst.as_ref().is_none_or(|w| w.poisoned()) {
                    warm_inst = Some(snap.active_slot.warm()?);
                }
                let w = warm_inst.as_mut().expect("warm instance initialized");
                let res = w.call(item, opts);
                if w.poisoned() {
                    warm_inst = None;
                }
                res
            } else {
                snap.active_slot.call_fresh(item, opts)
            };

            let (outcome_kind, slot_ret, out_len, trap_kind, _err_code) =
                encode_outcome_fields(&outcome);
            let payload: &[u8] = match &outcome {
                Outcome::Ok(bytes) => bytes.as_slice(),
                _ => &[],
            };
            let need = out
                .len()
                .checked_add(40)
                .and_then(|v| v.checked_add(payload.len()))
                .ok_or_else(|| {
                    SbError::new(ErrCode::ErrSourceTooLarge, "limit: SBR1 size overflow")
                })?;
            if need > MAX_BATCH_OUT {
                return Err(SbError::new(
                    ErrCode::ErrSourceTooLarge,
                    format!("limit: SBR1 output {need} exceeds {MAX_BATCH_OUT} bytes"),
                ));
            }
            out.extend_from_slice(&outcome_kind.to_le_bytes());
            out.extend_from_slice(&slot_ret.to_le_bytes());
            out.extend_from_slice(&out_len.to_le_bytes());
            out.extend_from_slice(&trap_kind.to_le_bytes());
            out.extend_from_slice(&stats.fuel_used.to_le_bytes());
            out.extend_from_slice(&stats.fuel_budget.to_le_bytes());
            out.extend_from_slice(&stats.elapsed_ns.to_le_bytes());
            if !payload.is_empty() {
                out.extend_from_slice(payload);
            }
            if idx == 0
                && let Some(f) = hook.take()
            {
                f();
            }
        }
        Ok(out)
    }

    /// Strictly read-only status JSON snapshot (zero host paths, zero hidden data).
    pub fn status_json(&self, key: &PilotKey) -> SbResult<Vec<u8>> {
        let rel = self.reload(key, false)?;
        let snap = rel.snapshot();
        let status_str = match snap.status {
            Status::Healthy => "HEALTHY",
            Status::Degraded => "DEGRADED",
            Status::DegradedNeedsHeal => "DEGRADED_NEEDS_HEAL",
        };
        let payload = json!({
            "pilot": snap.key.name(),
            "gen": snap.r#gen,
            "ledger_seq": snap.ledger_seq,
            "ledger_tip": snap.ledger_tip,
            "spec_sha": snap.spec_sha,
            "active_bank": snap.active_pos.as_str(),
            "bank_pos": bank_pos_u8(snap.active_pos),
            "active_wasm_sha256": snap.active_wasm_sha,
            "active_crc32": snap.active_crc32,
            "status": status_str,
            "status_code": status_u8(snap.status),
            "verified": snap.verified,
            "has_standby": snap.standby_slot.is_some(),
            "engine": self.ctx.engine.id(),
            "ticker_alive": self.ctx.engine.is_ticker_alive(),
        });
        serde_json::to_vec(&payload).map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))
    }
}
// END_BLOCK_SLOT_RUNTIME

#[cfg(test)]
mod sbq1_tests {
    use super::{
        MAX_BATCH_IN, MAX_BATCH_ITEMS, SB_RC_BAD_FORMAT, SB_RC_LIMIT, map_sb_error_rc, parse_sbq1,
    };
    use crate::error::ErrCode;
    use crate::oracle::SplitMix64;

    /// Independent reference SBQ1 frame encoder (SPEC-V2.md §2.3):
    /// 16-byte LE header (`b"SBQ1"`, flags: u32, count: u32, reserved: u32)
    /// followed by `count` items of `(len: u32 LE, payload[len])`.
    fn encode_sbq1_ref(flags: u32, reserved: u32, items: &[&[u8]]) -> Vec<u8> {
        let total = 16usize + items.iter().map(|s| 4 + s.len()).sum::<usize>();
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(b"SBQ1");
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
        buf.extend_from_slice(&reserved.to_le_bytes());
        for item in items {
            buf.extend_from_slice(&(item.len() as u32).to_le_bytes());
            buf.extend_from_slice(item);
        }
        buf
    }

    #[test]
    fn parse_sbq1_roundtrip_and_malformed_rejection() {
        // 1. Valid round-trips: single empty item, multiple empty items, binary/NUL/UTF-8 payloads.
        let fixed_cases: Vec<Vec<&[u8]>> = vec![
            vec![b""],
            vec![b"", b"", b""],
            vec![b"299.90 \xe2\x82\xbd", b"", b"\x00\xff\x01\xfe", b"hello"],
        ];
        for items in &fixed_cases {
            let frame = encode_sbq1_ref(0, 0, items);
            let parsed = parse_sbq1(&frame).expect("valid SBQ1 frame must parse");
            assert_eq!(parsed.len(), items.len());
            for (got, want) in parsed.iter().zip(items.iter()) {
                assert_eq!(got, want);
            }
            // Every strict prefix of a valid frame must be rejected without panicking.
            for cut in 0..frame.len() {
                let err = parse_sbq1(&frame[..cut]).expect_err("truncated SBQ1 must fail");
                assert_eq!(err.code, ErrCode::ErrDotReplyMalformed);
                assert_eq!(map_sb_error_rc(&err), SB_RC_BAD_FORMAT);
            }
            // Any trailing byte(s) must be rejected without panicking.
            for extra in [&[0u8][..], &[0u8, 0, 0, 0][..], b"trail"] {
                let mut bad = frame.clone();
                bad.extend_from_slice(extra);
                let err = parse_sbq1(&bad).expect_err("trailing SBQ1 bytes must fail");
                assert_eq!(err.code, ErrCode::ErrDotReplyMalformed);
                assert_eq!(map_sb_error_rc(&err), SB_RC_BAD_FORMAT);
            }
        }

        // 2. Deterministic SplitMix64 round-trip batches (varying counts and binary item lengths).
        let mut rng = SplitMix64(0x5342_5131_5445_5354);
        for _ in 0..64 {
            let count = (rng.next_u64() % 16) as usize + 1;
            let mut owned: Vec<Vec<u8>> = Vec::with_capacity(count);
            for _ in 0..count {
                let len = (rng.next_u64() % 65) as usize;
                let mut item = vec![0u8; len];
                for b in &mut item {
                    *b = (rng.next_u64() & 0xff) as u8;
                }
                owned.push(item);
            }
            let refs: Vec<&[u8]> = owned.iter().map(|v| v.as_slice()).collect();
            let frame = encode_sbq1_ref(0, 0, &refs);
            let parsed = parse_sbq1(&frame).expect("seeded SBQ1 frame must parse");
            assert_eq!(parsed, refs);
        }

        // 3. Exact cap boundaries: MAX_BATCH_ITEMS (4096) and MAX_BATCH_IN (16 MiB).
        let max_items: Vec<&[u8]> = vec![b""; MAX_BATCH_ITEMS];
        let max_count_frame = encode_sbq1_ref(0, 0, &max_items);
        let parsed_max_count = parse_sbq1(&max_count_frame).expect("MAX_BATCH_ITEMS must pass");
        assert_eq!(parsed_max_count.len(), MAX_BATCH_ITEMS);
        assert!(parsed_max_count.iter().all(|s| s.is_empty()));

        let over_items: Vec<&[u8]> = vec![b""; MAX_BATCH_ITEMS + 1];
        let over_count_frame = encode_sbq1_ref(0, 0, &over_items);
        let err = parse_sbq1(&over_count_frame).expect_err("MAX_BATCH_ITEMS + 1 must fail");
        assert_eq!(err.code, ErrCode::ErrInputTooLarge);
        assert_eq!(map_sb_error_rc(&err), SB_RC_LIMIT);

        let exact_payload = vec![0x42u8; MAX_BATCH_IN - 20];
        let exact_bytes_frame = encode_sbq1_ref(0, 0, &[exact_payload.as_slice()]);
        assert_eq!(exact_bytes_frame.len(), MAX_BATCH_IN);
        let parsed_exact = parse_sbq1(&exact_bytes_frame).expect("exact MAX_BATCH_IN must pass");
        assert_eq!(parsed_exact.len(), 1);
        assert_eq!(parsed_exact[0].len(), exact_payload.len());

        let mut over_bytes_frame = exact_bytes_frame;
        over_bytes_frame.push(0);
        assert_eq!(over_bytes_frame.len(), MAX_BATCH_IN + 1);
        let err = parse_sbq1(&over_bytes_frame).expect_err("MAX_BATCH_IN + 1 must fail");
        assert_eq!(err.code, ErrCode::ErrInputTooLarge);
        assert_eq!(map_sb_error_rc(&err), SB_RC_LIMIT);

        // 4. Malformed header & overflow rejection without panic.
        // Empty & short headers (< 16 bytes)
        for len in 0..16usize {
            let err = parse_sbq1(&vec![0u8; len]).expect_err("short header must fail");
            assert_eq!(err.code, ErrCode::ErrDotReplyMalformed);
            assert_eq!(map_sb_error_rc(&err), SB_RC_BAD_FORMAT);
        }

        // Bad magic
        for magic in [b"SBQ2", b"SBR1", b"sbq1", b"\0\0\0\0"] {
            let mut bad = encode_sbq1_ref(0, 0, &[b"x"]);
            bad[0..4].copy_from_slice(magic);
            let err = parse_sbq1(&bad).expect_err("bad magic must fail");
            assert_eq!(err.code, ErrCode::ErrDotReplyMalformed);
            assert_eq!(map_sb_error_rc(&err), SB_RC_BAD_FORMAT);
        }

        // Non-zero flags / reserved
        let bad_flags = encode_sbq1_ref(1, 0, &[b"x"]);
        assert_eq!(
            parse_sbq1(&bad_flags).unwrap_err().code,
            ErrCode::ErrDotReplyMalformed
        );
        let bad_reserved = encode_sbq1_ref(0, 1, &[b"x"]);
        assert_eq!(
            parse_sbq1(&bad_reserved).unwrap_err().code,
            ErrCode::ErrDotReplyMalformed
        );

        // Zero item count
        let zero_count = encode_sbq1_ref(0, 0, &[]);
        assert_eq!(
            parse_sbq1(&zero_count).unwrap_err().code,
            ErrCode::ErrDotReplyMalformed
        );

        // Huge u32::MAX item length (checked_add / bounds guard without panic)
        let mut huge_len = Vec::new();
        huge_len.extend_from_slice(b"SBQ1");
        huge_len.extend_from_slice(&0u32.to_le_bytes());
        huge_len.extend_from_slice(&1u32.to_le_bytes());
        huge_len.extend_from_slice(&0u32.to_le_bytes());
        huge_len.extend_from_slice(&u32::MAX.to_le_bytes());
        let err = parse_sbq1(&huge_len).expect_err("u32::MAX item_len must fail");
        assert_eq!(err.code, ErrCode::ErrDotReplyMalformed);
        assert_eq!(map_sb_error_rc(&err), SB_RC_BAD_FORMAT);
    }
}
