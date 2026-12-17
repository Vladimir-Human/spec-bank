// START_MODULE_CONTRACT
// Module: M-UI
// Purpose: Zero-dependency loopback Mission Control HTTP server (SPEC.md §7.2 + SPEC-V2.md §4.2)
//   enforcing all R-SEC-UI and R-UI-V2 defenses and serving the embedded dark engineering
//   observatory UI + JSON control-plane API.
// Scope:
//   - Bind 127.0.0.1 exclusively (no --bind, no 0.0.0.0); prints SPECBANK_UI_URL=http://127.0.0.1:<port>.
//   - Preserves frozen `ui::serve(ctx, port)` as thin wrapper over `ui::serve_with_opts(ctx, UiServeOpts)`.
//   - Strict Host allowlist (127.0.0.1:<port> | localhost:<port>) on every request (DNS-rebinding defense).
//   - Strict POST CSRF barrier: exact Origin, Content-Type: application/json, constant-time X-SpecBank-Token,
//     no query parameters on POST, raw JSON duplicate-key rejection.
//   - Sensitive new GETs (`/api/diff`, `/api/dot-inbox`, `/api/report`) require X-SpecBank-Token header,
//     matching Origin if present, Sec-Fetch-Site == same-origin if present, strict query parsing (no unknown
//     or duplicate keys), and strictly read-only `Bank::load_readonly` (409 on recovery_required).
//   - `GET /api/fleet` enumerates built-ins + custom pilots strictly read-only without `Bank::load` per poll.
//   - `GET /api/report?pilot=<p>&format=json|md` emits allowlisted, server-scrubbed attachment (<= 64 KiB,
//     zero host paths, zero CSRF token, zero witness/secret leaks, never attached on error responses).
//   - `POST /api/eval {compare: true}` evaluates both active and standby slots lock-free on one cloned Arc.
//   - `POST /api/stage` keeps v1 `dir` while adding scrubbed `prompt_md` and relative `pack_rel`.
//   - `POST /api/heal` keeps S4-05 mutual exclusion and adds `source: "dot_inbox"` via shared `M-INBOX`.
//   - Zero CORS headers; strict zero-inline CSP + nosniff + no-referrer + COOP/CORP same-origin + no-store.
//   - Static web assets embedded via include_str!; never joins URL paths to the filesystem.
// Depends: M-BANK, M-CUSTOM, M-DIFF, M-INBOX, M-LEDGER, M-FSX, M-DOCTOR, M-WITNESS, M-ORACLE, M-BENCH,
//   M-PILOT, M-SCHEMA, M-WEB, M-ABI, M-ERROR
// Links: R-SEC-UI.loopback, R-SEC-UI.host-check, R-SEC-UI.origin-token, R-SEC-UI.csp, R-SEC-UI.no-innerhtml,
//   R-SEC-UI.static-embedded, R-SEC-UI.single-flight, R-UI.e2e-cycle, R-UI.testids,
//   R-UI-V2.diff-readonly-scrubbed, R-UI-V2.fleet-and-report, R-UI-V2.inbox-and-compare,
//   R-UI-V2.literal-and-compat, DF-UI, DF-EVAL
// Keywords: mission control, loopback http, csrf token, csp strict, fleet cache, diff api, dot inbox, audit report
// END_MODULE_CONTRACT
// START_MODULE_MAP
// UiServeOpts          options for `serve_with_opts` / `UiServer::start_with_opts` (port, dot_inbox, pilots_dir)
// serve                frozen blocking CLI entry point (`specbank ui [--port N]`)
// serve_with_opts      v2 blocking CLI entry point (`specbank ui [--port N] [--dot-inbox D]`)
// UiServer             controllable loopback server handle for tests & embedding
// LiveCache            frozen monotonic (epoch, gen) RCU snapshot cache for PilotId (S4-01/S4-02)
// generate_token       per-launch 32-byte OS-keyed SipHash token rendered as 64 lowercase hex chars
// constant_time_eq     constant-time byte slice equality for X-SpecBank-Token verification
// CSP_HEADER           frozen strict zero-inline Content-Security-Policy string
// MAX_BODY_BYTES       1 MiB request body ceiling
// MAX_REPORT_BYTES     64 KiB public audit report ceiling
// finalize_heal_reload     frozen post-heal reload finalizer (S4-02)
// finalize_witness_reload  frozen post-witness reload finalizer (S4-02)
// END_MODULE_MAP

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;
use serde_json::{Value, json};

use crate::abi;
use crate::bank::{
    self, Bank, BankCore, BankInfo, BankPos, Ctx, KeyHead, LiveBank, LiveBankCore, Status,
};
use crate::bench;
use crate::compiler;
use crate::custom::{self, OraclePolicy, PilotKey};
use crate::diff::{self, FuelDeltaCache};
use crate::doctor;
use crate::error::{ErrCode, SbError, SbResult};
use crate::exec::{CallOpts, Outcome};
use crate::fsx;
use crate::inbox;
use crate::ledger;
use crate::oracle;
use crate::pilot::PilotId;
use crate::schema::{
    self, Actor, Binding, GateMark, GateMarks, Incident, MAX_ATTEMPTS, Receipt, Verdict,
};
use crate::witness;

pub const INDEX_HTML: &str = include_str!("../web/index.html");
pub const APP_JS: &str = include_str!("../web/app.js");
pub const STYLE_CSS: &str = include_str!("../web/style.css");

pub const CSP_HEADER: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
pub const MAX_BODY_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_CONNECTIONS: usize = 16;
pub const MAX_REPORT_BYTES: usize = 64 * 1024; // 64 KiB
const MAX_STAGE_PROMPT_BYTES: u64 = 512 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Default)]
pub struct UiServeOpts {
    pub port: u16,
    pub dot_inbox: Option<PathBuf>,
    pub pilots_dir: Option<PathBuf>,
}

// START_BLOCK_SECURITY_PRIMITIVES
/// Fallibly generate a 32-byte per-launch CSRF token from the host OS CSPRNG (`fsx::try_random_hex64`).
pub fn try_generate_token() -> SbResult<String> {
    fsx::try_random_hex64()
}

/// Generate 32-byte per-launch CSRF token from the host OS CSPRNG (`fsx::try_random_hex64`).
pub fn generate_token() -> String {
    try_generate_token().expect("OS CSPRNG unavailable for UI CSRF token")
}

/// Constant-time comparison for CSRF token verification (R-SEC-UI.origin-token).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

fn normalize_host_for_port(host: &str, port: u16) -> &str {
    let h = host.trim();
    if port == 80 {
        h.strip_suffix(":80").unwrap_or(h)
    } else {
        h
    }
}

fn is_allowed_host(host: &str, port: u16) -> bool {
    let h = host.trim();
    if port == 80 && (h.eq_ignore_ascii_case("127.0.0.1") || h.eq_ignore_ascii_case("localhost")) {
        return true;
    }
    let expected_ip = format!("127.0.0.1:{port}");
    let expected_lh = format!("localhost:{port}");
    h.eq_ignore_ascii_case(&expected_ip) || h.eq_ignore_ascii_case(&expected_lh)
}

fn is_allowed_origin(origin: &str, port: u16) -> bool {
    let o = origin.trim();
    if port == 80
        && (o.eq_ignore_ascii_case("http://127.0.0.1")
            || o.eq_ignore_ascii_case("http://localhost"))
    {
        return true;
    }
    let expected_ip = format!("http://127.0.0.1:{port}");
    let expected_lh = format!("http://localhost:{port}");
    o.eq_ignore_ascii_case(&expected_ip) || o.eq_ignore_ascii_case(&expected_lh)
}

fn origin_matches_host(origin: &str, host_val: &str, port: u16) -> bool {
    if !is_allowed_origin(origin, port) {
        return false;
    }
    let o = origin.trim();
    if o.len() < 7 || !o[..7].eq_ignore_ascii_case("http://") {
        return false;
    }
    let origin_authority = &o[7..];
    normalize_host_for_port(origin_authority, port)
        .eq_ignore_ascii_case(normalize_host_for_port(host_val, port))
}

fn referer_matches_host(referer: &str, host_val: &str, port: u16) -> bool {
    let r = referer.trim();
    if r.len() < 7 || !r[..7].eq_ignore_ascii_case("http://") {
        return false;
    }
    let rest = &r[7..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    is_allowed_host(authority, port)
        && normalize_host_for_port(authority, port)
            .eq_ignore_ascii_case(normalize_host_for_port(host_val, port))
}

fn is_json_content_type(ct: &str) -> bool {
    let media = ct.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("application/json")
}

fn canonicalize_opt_dir(dir: &Path, label: &str) -> SbResult<PathBuf> {
    fsx::validate_path_allow_verbatim_disk(dir)?;
    fsx::check_no_reparse(dir)?;
    let meta = fs::symlink_metadata(dir).map_err(|_| {
        SbError::new(
            ErrCode::ErrIo,
            format!("{label} directory does not exist: {}", dir.display()),
        )
    })?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!("{label} path is not a regular directory"),
        ));
    }
    let canon = fsx::canonicalize_no_reparse(dir)?;
    fsx::check_no_reparse(&canon)?;
    Ok(canon)
}
// END_BLOCK_SECURITY_PRIMITIVES

// START_BLOCK_SERVER_STATE
/// Monotonic `(epoch, gen)` live-bank RCU snapshot cache (S4-01 / S4-02, frozen v1 PilotId API).
/// Stores `(epoch, Option<Arc<LiveBank>>)` under ONE `RwLock` so `evict()` bumps the epoch and
/// retains the tombstone; late publications from older epochs can never resurrect a stale snapshot.
type LiveBankSlots = HashMap<PilotId, (u64, Option<Arc<LiveBank>>)>;

pub struct LiveCache {
    slots: RwLock<LiveBankSlots>,
}

impl LiveCache {
    pub fn new() -> Self {
        Self {
            slots: RwLock::new(HashMap::new()),
        }
    }

    pub fn current_epoch(&self, pilot: PilotId) -> u64 {
        let r = self.slots.read().unwrap_or_else(|e| e.into_inner());
        r.get(&pilot).map(|(ep, _)| *ep).unwrap_or(0)
    }

    pub fn get(&self, pilot: PilotId) -> Option<(u64, Arc<LiveBank>)> {
        let r = self.slots.read().unwrap_or_else(|e| e.into_inner());
        r.get(&pilot)
            .and_then(|(ep, opt)| opt.as_ref().map(|arc| (*ep, Arc::clone(arc))))
    }

    /// Bump epoch (e.g. fresh `init` under `mutation_lock`) and install the new snapshot.
    pub fn bump_epoch_and_set(&self, pilot: PilotId, snap: Arc<LiveBank>) -> u64 {
        let mut w = self.slots.write().unwrap_or_else(|e| e.into_inner());
        let next_ep = w
            .get(&pilot)
            .map(|(ep, _)| *ep)
            .unwrap_or(0)
            .saturating_add(1);
        w.insert(pilot, (next_ep, Some(snap)));
        next_ep
    }

    /// Atomically compare `(cached.epoch, cached.gen)` vs `(loaded_epoch, snap.gen)` under ONE
    /// write lock. Never regresses to an older `(epoch, gen)` and never resurrects a snapshot
    /// into a slot invalidated by `evict()` (epoch tombstoned). Returns `(effective_arc, superseded)`
    /// where `superseded == true` means a strictly newer snapshot or eviction already occurred.
    pub fn publish_monotonic(
        &self,
        pilot: PilotId,
        loaded_epoch: u64,
        snap: Arc<LiveBank>,
    ) -> (Arc<LiveBank>, bool) {
        let mut w = self.slots.write().unwrap_or_else(|e| e.into_inner());
        if let Some((cur_ep, cur_opt)) = w.get(&pilot) {
            if loaded_epoch < *cur_ep {
                return (cur_opt.as_ref().map(Arc::clone).unwrap_or(snap), true);
            }
            if loaded_epoch == *cur_ep
                && let Some(cur_arc) = cur_opt
            {
                if cur_arc.r#gen > snap.r#gen {
                    return (Arc::clone(cur_arc), true);
                }
                if cur_arc.r#gen == snap.r#gen {
                    return (Arc::clone(cur_arc), false);
                }
            }
        }
        let ret = Arc::clone(&snap);
        w.insert(pilot, (loaded_epoch, Some(snap)));
        (ret, false)
    }

    /// Evict cached snapshot on post-mutation reload failure, bumping the slot epoch and leaving
    /// an empty tombstone so late loads from older epochs can never resurrect stale Arcs (S4-02).
    pub fn evict(&self, pilot: PilotId) {
        let mut w = self.slots.write().unwrap_or_else(|e| e.into_inner());
        let next_ep = w
            .get(&pilot)
            .map(|(ep, _)| *ep)
            .unwrap_or(0)
            .saturating_add(1);
        w.insert(pilot, (next_ep, None));
    }
}

impl Default for LiveCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Monotonic `(epoch, gen)` RCU live-bank cache supporting both built-in and custom `PilotKey`s.
/// Stores `(epoch, Option<Arc<LiveBankCore>>)` under one `RwLock`; `evict()` bumps the epoch and
/// keeps an empty tombstone so late publications from older epochs are rejected fail-closed.
pub type KeyLiveBankSlots = HashMap<PilotKey, (u64, Option<Arc<LiveBankCore>>)>;

pub struct KeyLiveCache {
    slots: RwLock<KeyLiveBankSlots>,
}

impl KeyLiveCache {
    pub fn new() -> Self {
        Self {
            slots: RwLock::new(HashMap::new()),
        }
    }

    pub fn current_epoch(&self, key: &PilotKey) -> u64 {
        let r = self.slots.read().unwrap_or_else(|e| e.into_inner());
        r.get(key).map(|(ep, _)| *ep).unwrap_or(0)
    }

    pub fn get(&self, key: &PilotKey) -> Option<(u64, Arc<LiveBankCore>)> {
        let r = self.slots.read().unwrap_or_else(|e| e.into_inner());
        r.get(key)
            .and_then(|(ep, opt)| opt.as_ref().map(|arc| (*ep, Arc::clone(arc))))
    }

    pub fn bump_epoch_and_set(&self, key: &PilotKey, snap: Arc<LiveBankCore>) -> u64 {
        let mut w = self.slots.write().unwrap_or_else(|e| e.into_inner());
        let next_ep = w.get(key).map(|(ep, _)| *ep).unwrap_or(0).saturating_add(1);
        w.insert(key.clone(), (next_ep, Some(snap)));
        next_ep
    }

    /// Atomically publishes `snap` if `(loaded_epoch, snap.gen)` is not superseded by a newer
    /// snapshot OR an eviction epoch bump. Returns `(effective_snapshot_opt, superseded)`.
    /// When evicted with no replacement yet, returns `(None, true)` and leaves the slot empty.
    pub fn publish_monotonic(
        &self,
        key: &PilotKey,
        loaded_epoch: u64,
        snap: Arc<LiveBankCore>,
    ) -> (Option<Arc<LiveBankCore>>, bool) {
        let mut w = self.slots.write().unwrap_or_else(|e| e.into_inner());
        if let Some((cur_ep, cur_opt)) = w.get(key) {
            if loaded_epoch < *cur_ep {
                return (cur_opt.as_ref().map(Arc::clone), true);
            }
            if loaded_epoch == *cur_ep
                && let Some(cur_arc) = cur_opt
            {
                if cur_arc.r#gen > snap.r#gen {
                    return (Some(Arc::clone(cur_arc)), true);
                }
                if cur_arc.r#gen == snap.r#gen {
                    return (Some(Arc::clone(cur_arc)), false);
                }
            }
        }
        let ret = Arc::clone(&snap);
        w.insert(key.clone(), (loaded_epoch, Some(snap)));
        (Some(ret), false)
    }

    pub fn evict(&self, key: &PilotKey) {
        let mut w = self.slots.write().unwrap_or_else(|e| e.into_inner());
        let next_ep = w.get(key).map(|(ep, _)| *ep).unwrap_or(0).saturating_add(1);
        w.insert(key.clone(), (next_ep, None));
    }

    fn replace_if_unchanged(
        &self,
        key: &PilotKey,
        expected_epoch: u64,
        expected_identity: Option<(u64, &str)>,
        snap: Arc<LiveBankCore>,
        reuse_if_same: bool,
    ) -> (Option<Arc<LiveBankCore>>, bool) {
        let mut w = self.slots.write().unwrap_or_else(|e| e.into_inner());
        let matches_expected = match w.get(key) {
            Some((ep, opt)) => {
                *ep == expected_epoch
                    && opt.as_ref().map(|a| (a.r#gen, a.active_slot.sha256())) == expected_identity
            }
            None => expected_epoch == 0 && expected_identity.is_none(),
        };
        if !matches_expected {
            let cur = w.get(key).and_then(|(_, opt)| opt.as_ref().map(Arc::clone));
            return (cur, true);
        }
        if reuse_if_same
            && let Some((_, Some(cur_arc))) = w.get(key)
            && cur_arc.r#gen == snap.r#gen
            && cur_arc.active_pos == snap.active_pos
            && cur_arc.active_slot.sha256() == snap.active_slot.sha256()
            && cur_arc.standby_slot.as_ref().map(|s| s.sha256())
                == snap.standby_slot.as_ref().map(|s| s.sha256())
        {
            return (Some(Arc::clone(cur_arc)), false);
        }
        let next_ep = expected_epoch.saturating_add(1);
        let ret = Arc::clone(&snap);
        w.insert(key.clone(), (next_ep, Some(snap)));
        (Some(ret), false)
    }

    fn evict_if_unchanged(
        &self,
        key: &PilotKey,
        expected_epoch: u64,
        expected_identity: Option<(u64, &str)>,
    ) -> bool {
        let mut w = self.slots.write().unwrap_or_else(|e| e.into_inner());
        let matches_expected = match w.get(key) {
            Some((ep, opt)) => {
                *ep == expected_epoch
                    && opt.as_ref().map(|a| (a.r#gen, a.active_slot.sha256())) == expected_identity
            }
            None => expected_epoch == 0 && expected_identity.is_none(),
        };
        if !matches_expected {
            return false;
        }
        let next_ep = expected_epoch.saturating_add(1);
        w.insert(key.clone(), (next_ep, None));
        true
    }
}

impl Default for KeyLiveCache {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
struct CachedFleetRow {
    head_sha: String,
    ledger_len: u64,
    row: Value,
}

#[derive(Clone)]
struct CachedReceipt {
    ledger_seq: u64,
    ledger_tip: String,
    receipt: Receipt,
}

#[derive(Clone, PartialEq, Eq)]
struct LiveDiskFingerprint {
    head_sha: String,
    ledger_len: u64,
    ledger_mtime: Option<SystemTime>,
    r#gen: u64,
    active: BankPos,
    active_wasm_sha: String,
    standby_wasm_sha: Option<String>,
}

impl LiveDiskFingerprint {
    fn matches_snapshot(&self, snap: &LiveBankCore) -> bool {
        self.r#gen == snap.r#gen
            && self.active == snap.active_pos
            && self.active_wasm_sha == snap.active_slot.sha256()
            && self.standby_wasm_sha.as_deref() == snap.standby_slot.as_ref().map(|s| s.sha256())
    }
}

fn probe_live_disk_fingerprint(ctx: &Ctx, key: &PilotKey) -> SbResult<LiveDiskFingerprint> {
    let pdir = bank::pilot_state_dir_for_key(ctx, key);
    let head_path = bank::head_path_for_key(ctx, key);
    let ledger_path = bank::ledger_path_for_key(ctx, key);
    fsx::check_no_reparse(&pdir)?;
    fsx::check_no_reparse(&head_path)?;
    fsx::check_no_reparse(&ledger_path)?;

    let head_bytes = fsx::read_file_bounded(&head_path, bank::MAX_HEAD_BYTES)?;
    let head_sha = abi::sha256_hex(&head_bytes);
    let head: KeyHead = serde_json::from_slice(&head_bytes).map_err(|e| {
        SbError::new(
            ErrCode::ErrTampered,
            format!("head.json malformed for {}: {}", key, e),
        )
    })?;
    let active_wasm_sha = head
        .active_info()
        .ok_or_else(|| {
            SbError::new(
                ErrCode::ErrTampered,
                format!("active bank {:?} missing in head for {}", head.active, key),
            )
        })?
        .wasm_sha256
        .clone();
    let standby_wasm_sha = head.standby_info().map(|b| b.wasm_sha256.clone());

    let ledger_meta = fs::symlink_metadata(&ledger_path)?;
    if !ledger_meta.is_file() || ledger_meta.file_type().is_symlink() {
        return Err(SbError::new(
            ErrCode::ErrReparsePoint,
            format!("ledger.jsonl is not a regular file for {}", key),
        ));
    }
    let ledger_len = ledger_meta.len();
    if ledger_len > bank::MAX_LEDGER_BYTES {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!("ledger.jsonl for {} exceeds size cap", key),
        ));
    }
    let ledger_mtime = ledger_meta.modified().ok();

    Ok(LiveDiskFingerprint {
        head_sha,
        ledger_len,
        ledger_mtime,
        r#gen: head.r#gen,
        active: head.active,
        active_wasm_sha,
        standby_wasm_sha,
    })
}

struct UiState {
    ctx: Ctx,
    port: u16,
    token: String,
    dot_inbox: Option<PathBuf>,
    pilots_dir: Option<PathBuf>,
    active_conns: AtomicUsize,
    mutation_lock: Mutex<()>,
    live_banks: KeyLiveCache,
    live_fingerprints: RwLock<HashMap<PilotKey, LiveDiskFingerprint>>,
    fleet_cache: Mutex<HashMap<PilotKey, CachedFleetRow>>,
    fuel_diff_cache: FuelDeltaCache,
    last_evals: RwLock<HashMap<PilotKey, Value>>,
    last_receipts: RwLock<HashMap<PilotKey, CachedReceipt>>,
}

impl UiState {
    fn new_with_opts(ctx: Ctx, port: u16, opts: &UiServeOpts) -> SbResult<Self> {
        let dot_inbox = match opts.dot_inbox {
            Some(ref d) => {
                let canon = canonicalize_opt_dir(d, "dot_inbox")?;
                // Refuse inbox nested inside state/ or containing state/ (containment).
                if canon.starts_with(&ctx.state) || ctx.state.starts_with(&canon) {
                    return Err(SbError::new(
                        ErrCode::ErrUsage,
                        "dot_inbox must not overlap with SpecBank state directory",
                    ));
                }
                Some(canon)
            }
            None => None,
        };
        let pilots_dir = match opts.pilots_dir {
            Some(ref d) => Some(canonicalize_opt_dir(d, "pilots_dir")?),
            None => None,
        };
        let token = try_generate_token()?;
        Ok(Self {
            ctx,
            port,
            token,
            dot_inbox,
            pilots_dir,
            active_conns: AtomicUsize::new(0),
            mutation_lock: Mutex::new(()),
            live_banks: KeyLiveCache::new(),
            live_fingerprints: RwLock::new(HashMap::new()),
            fleet_cache: Mutex::new(HashMap::new()),
            fuel_diff_cache: FuelDeltaCache::new(),
            last_evals: RwLock::new(HashMap::new()),
            last_receipts: RwLock::new(HashMap::new()),
        })
    }

    fn set_live_fingerprint(&self, key: &PilotKey, fp: LiveDiskFingerprint) {
        self.live_fingerprints
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone(), fp);
    }

    fn clear_live_fingerprint(&self, key: &PilotKey) {
        self.live_fingerprints
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }

    fn has_live_fingerprint(&self, key: &PilotKey, fp: &LiveDiskFingerprint) -> bool {
        self.live_fingerprints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .is_some_and(|cached| cached == fp)
    }

    fn refresh_live_fingerprint(&self, key: &PilotKey, snap: &LiveBankCore) {
        match probe_live_disk_fingerprint(&self.ctx, key) {
            Ok(fp) if fp.matches_snapshot(snap) => self.set_live_fingerprint(key, fp),
            _ => self.clear_live_fingerprint(key),
        }
    }

    fn get_or_load_live(&self, key: &PilotKey) -> SbResult<Arc<LiveBankCore>> {
        for _attempt in 0..3 {
            let prev = self.live_banks.get(key);
            let ep = prev
                .as_ref()
                .map(|(e, _)| *e)
                .unwrap_or_else(|| self.live_banks.current_epoch(key));

            if let Some((_, ref snap)) = prev
                && let Ok(disk_fp) = probe_live_disk_fingerprint(&self.ctx, key)
                && disk_fp.matches_snapshot(snap)
                && self.has_live_fingerprint(key, &disk_fp)
            {
                return Ok(Arc::clone(snap));
            }

            let expected_identity = prev
                .as_ref()
                .map(|(_, s)| (s.r#gen, s.active_slot.sha256().to_string()));

            let ro = match Bank::load_readonly(&self.ctx, key, self.pilots_dir.as_deref()) {
                Ok(b) => b,
                Err(e) => {
                    if self.live_banks.evict_if_unchanged(
                        key,
                        ep,
                        expected_identity.as_ref().map(|(g, s)| (*g, s.as_str())),
                    ) {
                        self.clear_live_fingerprint(key);
                    }
                    return Err(e);
                }
            };

            let bank::ReadonlyBank {
                key: ro_key,
                head,
                head_bytes_sha256,
                ledger_len,
                spec,
                active_slot,
                standby_slot,
            } = ro;
            let snap = Arc::new(LiveBankCore {
                key: ro_key,
                r#gen: head.r#gen,
                active_pos: head.active,
                active_slot,
                standby_slot,
                spec,
            });
            // Confirm disk did not change underneath Bank::load_readonly before publishing.
            let post_fp = match probe_live_disk_fingerprint(&self.ctx, key) {
                Ok(fp)
                    if fp.head_sha == head_bytes_sha256
                        && fp.ledger_len == ledger_len
                        && fp.matches_snapshot(&snap) =>
                {
                    fp
                }
                _ => continue,
            };
            let reuse_if_same = self.has_live_fingerprint(key, &post_fp);
            match self.live_banks.replace_if_unchanged(
                key,
                ep,
                expected_identity.as_ref().map(|(g, s)| (*g, s.as_str())),
                snap,
                reuse_if_same,
            ) {
                (Some(effective), false) => {
                    self.set_live_fingerprint(key, post_fp);
                    return Ok(effective);
                }
                (_, true) => continue,
                (None, false) => {
                    unreachable!("replace_if_unchanged only returns None when superseded")
                }
            }
        }
        Err(SbError::new(
            ErrCode::ErrBusy,
            "live bank snapshot repeatedly invalidated by concurrent mutation; retry",
        ))
    }

    fn invalidate_fleet(&self, key: &PilotKey) {
        self.fleet_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }

    fn set_last_eval(&self, key: &PilotKey, val: Value) {
        let mut w = self.last_evals.write().unwrap_or_else(|e| e.into_inner());
        w.insert(key.clone(), val);
    }

    fn get_last_eval(&self, key: &PilotKey) -> Option<Value> {
        let r = self.last_evals.read().unwrap_or_else(|e| e.into_inner());
        r.get(key).cloned()
    }

    fn current_ledger_cursor(&self, key: &PilotKey) -> Option<(u64, String)> {
        let lpath = bank::ledger_path_for_key(&self.ctx, key);
        match ledger::read_verified_for_key_with_tip(&lpath) {
            Ok((entries, tip)) => {
                let seq = entries.last().map(|e| e.seq).unwrap_or(0);
                Some((seq, tip))
            }
            Err(e) if e.code == ErrCode::ErrStateMissing => {
                Some((0, ledger::GENESIS_PREV.to_string()))
            }
            Err(_) => None,
        }
    }

    fn set_last_receipt(
        &self,
        key: &PilotKey,
        ledger_seq: u64,
        ledger_tip: String,
        receipt: Receipt,
    ) {
        let mut w = self
            .last_receipts
            .write()
            .unwrap_or_else(|e| e.into_inner());
        w.insert(
            key.clone(),
            CachedReceipt {
                ledger_seq,
                ledger_tip,
                receipt,
            },
        );
    }

    fn clear_last_receipt(&self, key: &PilotKey) {
        self.last_receipts
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }

    fn get_last_receipt(
        &self,
        key: &PilotKey,
        ledger_seq: u64,
        ledger_tip: &str,
    ) -> Option<Receipt> {
        let r = self.last_receipts.read().unwrap_or_else(|e| e.into_inner());
        r.get(key)
            .filter(|c| c.ledger_seq == ledger_seq && c.ledger_tip == ledger_tip)
            .map(|c| c.receipt.clone())
    }

    fn clear_cached_results(&self, key: &PilotKey) {
        self.last_evals
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
        self.last_receipts
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
        self.invalidate_fleet(key);
    }
}

struct ConnGuard {
    state: Arc<UiState>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.state.active_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct UiServer {
    pub url: String,
    pub port: u16,
    pub token: String,
    state: Arc<UiState>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl UiServer {
    /// Start Mission Control in a background thread (loopback 127.0.0.1 only, frozen v1 entrypoint).
    pub fn start(ctx: Ctx, port: u16) -> SbResult<UiServer> {
        Self::start_with_opts(
            ctx,
            UiServeOpts {
                port,
                dot_inbox: None,
                pilots_dir: None,
            },
        )
    }

    /// Start Mission Control with v2 options (`dot_inbox`, `pilots_dir`) in a background thread.
    pub fn start_with_opts(ctx: Ctx, opts: UiServeOpts) -> SbResult<UiServer> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), opts.port);
        let listener = TcpListener::bind(addr)?;
        let actual_port = listener.local_addr()?.port();
        let url = format!("http://127.0.0.1:{actual_port}");
        let state = Arc::new(UiState::new_with_opts(ctx, actual_port, &opts)?);
        let token = state.token.clone();
        let shutdown = Arc::new(AtomicBool::new(false));

        let st_bg = Arc::clone(&state);
        let sd_bg = Arc::clone(&shutdown);
        let handle = thread::Builder::new()
            .name(format!("specbank-ui-{actual_port}"))
            .spawn(move || {
                accept_loop(listener, st_bg, sd_bg);
            })
            .map_err(|e| SbError::new(ErrCode::ErrIo, format!("spawn UI accept thread: {e}")))?;

        Ok(UiServer {
            url,
            port: actual_port,
            token,
            state,
            shutdown,
            handle: Some(handle),
        })
    }

    /// Acquire the server's real single-flight mutation lock (for deterministic 409 concurrency tests).
    pub fn lock_mutations(&self) -> MutexGuard<'_, ()> {
        self.state
            .mutation_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn stop_inner(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let Some(h) = self.handle.take() else {
            return;
        };
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        let _ = h.join();
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.state.active_conns.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }
}

impl Drop for UiServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

// START_CONTRACT: serve
// PURPOSE: Frozen blocking CLI entry point (`specbank ui [--port 7317|0]`) bound exclusively to 127.0.0.1.
// INPUTS: ctx (Ctx), port (u16).
// OUTPUTS: SbResult<()> (runs until listener error or process termination).
// SIDE_EFFECTS: Delegates to `serve_with_opts` with default v2 options.
// END_CONTRACT
pub fn serve(ctx: Ctx, port: u16) -> SbResult<()> {
    serve_with_opts(
        ctx,
        UiServeOpts {
            port,
            dot_inbox: None,
            pilots_dir: None,
        },
    )
}

// START_CONTRACT: serve_with_opts
// PURPOSE: Blocking CLI entry point (`specbank ui [--port N] [--dot-inbox D] [--pilots-dir P]`)
//   bound exclusively to 127.0.0.1.
// INPUTS: ctx (Ctx), opts (UiServeOpts).
// OUTPUTS: SbResult<()> (fails closed on invalid/reparse dot_inbox or pilots_dir before binding).
// SIDE_EFFECTS: Binds loopback TCP port, prints SPECBANK_UI_URL=http://127.0.0.1:<port>, spawns worker threads.
// END_CONTRACT
pub fn serve_with_opts(ctx: Ctx, opts: UiServeOpts) -> SbResult<()> {
    // Validate & canonicalize options BEFORE binding socket so bad --dot-inbox fails cleanly.
    let state_pre = UiState::new_with_opts(ctx, opts.port, &opts)?;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), opts.port);
    let listener = TcpListener::bind(addr)?;
    let actual_port = listener.local_addr()?.port();
    let mut state_final = state_pre;
    state_final.port = actual_port;
    let state = Arc::new(state_final);
    let shutdown = Arc::new(AtomicBool::new(false));

    println!("SPECBANK_UI_URL=http://127.0.0.1:{actual_port}");
    let _ = io::stdout().flush();

    accept_loop(listener, state, shutdown);
    Ok(())
}

fn accept_loop(listener: TcpListener, state: Arc<UiState>, shutdown: Arc<AtomicBool>) {
    for incoming in listener.incoming() {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let stream = match incoming {
            Ok(s) => s,
            Err(_) => continue,
        };
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let prev = state.active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONNECTIONS {
            state.active_conns.fetch_sub(1, Ordering::AcqRel);
            let mut s = stream;
            let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
            let resp = HttpResponse::json(
                503,
                "Service Unavailable",
                json!({"ok": false, "error_code": "ERR_BUSY", "detail": "too many concurrent connections"}),
            );
            let _ = resp.write_to(&mut s);
            continue;
        }

        let st = Arc::clone(&state);
        let spawn_res = thread::Builder::new()
            .name("specbank-ui-conn".to_string())
            .spawn(move || {
                let _guard = ConnGuard {
                    state: Arc::clone(&st),
                };
                handle_connection(stream, &st);
            });
        if spawn_res.is_err() {
            state.active_conns.fetch_sub(1, Ordering::AcqRel);
        }
    }
}
// END_BLOCK_SERVER_STATE

// START_BLOCK_HTTP_CODEC
struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, Vec<String>>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn single_header(&self, name: &str) -> Result<Option<&str>, &'static str> {
        match self.headers.get(name) {
            None => Ok(None),
            Some(v) if v.len() == 1 => Ok(Some(v[0].as_str())),
            Some(_) => Err("duplicate header"),
        }
    }

    /// Strict v2 query parameter parser: rejects empty segments, unknown keys, duplicate keys,
    /// invalid percent-encoding, and embedded NUL bytes.
    fn strict_query_params(&self, allowed_keys: &[&str]) -> SbResult<HashMap<String, String>> {
        let mut out = HashMap::new();
        if self.query.is_empty() {
            return Ok(out);
        }
        for pair in self.query.split('&') {
            if pair.is_empty() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "empty query parameter segment",
                ));
            }
            let Some((raw_k, raw_v)) = pair.split_once('=') else {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "malformed query parameter (expected key=value)",
                ));
            };
            let k = strict_percent_decode(raw_k)?;
            let v = strict_percent_decode(raw_v)?;
            if !allowed_keys.contains(&k.as_str()) {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    format!("unknown query parameter '{k}'"),
                ));
            }
            if out.contains_key(&k) {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    format!("duplicate query parameter '{k}'"),
                ));
            }
            out.insert(k, v);
        }
        Ok(out)
    }
}

fn strict_percent_decode(s: &str) -> SbResult<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "truncated percent-escape in query parameter",
                ));
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "invalid percent-escape in query parameter",
                ));
            };
            let b = (hi << 4) | lo;
            if b == 0 {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "embedded NUL byte in query parameter",
                ));
            }
            out.push(b);
            i += 3;
            continue;
        }
        if bytes[i] == 0 {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                "embedded NUL byte in query parameter",
            ));
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out)
        .map_err(|_| SbError::new(ErrCode::ErrUsage, "non-UTF-8 bytes in query parameter"))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_bytes(s: &str) -> SbResult<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            "input_hex must have an even number of hex digits",
        ));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])
            .ok_or_else(|| SbError::new(ErrCode::ErrUsage, "invalid hex character in input_hex"))?;
        let lo = hex_nibble(pair[1])
            .ok_or_else(|| SbError::new(ErrCode::ErrUsage, "invalid hex character in input_hex"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Typed attachment descriptor for `Content-Disposition` (never constructed from arbitrary user strings
/// and never attached to 4xx/5xx error responses).
enum Attachment {
    PublicReport {
        pilot: String,
        r#gen: u64,
        ext: &'static str,
    },
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    attachment: Option<Attachment>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn static_asset(content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type,
            attachment: None,
            body,
        }
    }

    fn report_attachment(
        content_type: &'static str,
        pilot: String,
        r#gen: u64,
        ext: &'static str,
        body: Vec<u8>,
    ) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type,
            attachment: Some(Attachment::PublicReport { pilot, r#gen, ext }),
            body,
        }
    }

    fn json(status: u16, reason: &'static str, val: Value) -> Self {
        let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            attachment: None,
            body,
        }
    }

    fn ok_json(val: Value) -> Self {
        Self::json(200, "OK", val)
    }

    fn err_json(status: u16, reason: &'static str, code: &str, detail: impl Into<String>) -> Self {
        Self::json(
            status,
            reason,
            json!({
                "ok": false,
                "error_code": code,
                "detail": detail.into(),
            }),
        )
    }

    fn from_sb_err(err: SbError) -> Self {
        let (status, reason) = http_status_for_error(err.code);
        Self::err_json(status, reason, err.code.as_str(), err.detail)
    }

    fn from_readonly_err(err: SbError) -> Self {
        if err.code == ErrCode::ErrTampered && err.detail.contains("recovery_required") {
            return Self::err_json(
                409,
                "Conflict",
                "ERR_TAMPERED",
                "recovery_required: ledger ahead of head.json; owner recovery required",
            );
        }
        Self::from_sb_err(err)
    }

    fn write_to(&self, stream: &mut TcpStream) -> io::Result<()> {
        let disp_hdr = match (&self.attachment, self.status) {
            (
                Some(Attachment::PublicReport {
                    pilot,
                    r#gen: gen_num,
                    ext,
                }),
                200,
            ) => {
                format!(
                    "Content-Disposition: attachment; filename=\"specbank-{pilot}-g{gen_num}.{ext}\"\r\n"
                )
            }
            _ => String::new(),
        };
        // Strict R-SEC-UI headers on EVERY response; ZERO CORS headers ever.
        let header = format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             {}\
             Content-Security-Policy: {}\r\n\
             X-Frame-Options: DENY\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Referrer-Policy: no-referrer\r\n\
             Cross-Origin-Opener-Policy: same-origin\r\n\
             Cross-Origin-Resource-Policy: same-origin\r\n\
             Cache-Control: no-store\r\n\
             Connection: close\r\n\
             \r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len(),
            disp_hdr,
            CSP_HEADER,
        );
        stream.write_all(header.as_bytes())?;
        stream.write_all(&self.body)?;
        stream.flush()
    }
}

fn http_status_for_error(code: ErrCode) -> (u16, &'static str) {
    match code {
        ErrCode::ErrBusy
        | ErrCode::ErrLocked
        | ErrCode::ErrStaleIncident
        | ErrCode::ErrAttemptsExhausted => (409, "Conflict"),
        ErrCode::ErrInputTooLarge | ErrCode::ErrSourceTooLarge => (413, "Payload Too Large"),
        ErrCode::ErrTampered
        | ErrCode::ErrLedgerIntegrity
        | ErrCode::ErrBankHashMismatch
        | ErrCode::ErrReparsePoint
        | ErrCode::ErrSecretLeak
        | ErrCode::ErrWitnessLeak
        | ErrCode::ErrBothBanksFailed
        | ErrCode::ErrToolchainMissing
        | ErrCode::ErrIo => (500, "Internal Server Error"),
        _ => (400, "Bad Request"),
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_len: usize,
    deadline: Instant,
) -> Result<Option<String>, HttpResponse> {
    let mut line = Vec::new();
    loop {
        if Instant::now() > deadline {
            return Err(HttpResponse::err_json(
                408,
                "Request Timeout",
                "ERR_IO",
                "header read timed out",
            ));
        }
        let available = reader.fill_buf().map_err(|_| {
            HttpResponse::err_json(400, "Bad Request", "ERR_USAGE", "failed reading headers")
        })?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            return Err(HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                "truncated HTTP header line",
            ));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take_len = pos + 1;
            if line.len() + take_len > max_len {
                return Err(HttpResponse::err_json(
                    400,
                    "Bad Request",
                    "ERR_USAGE",
                    "HTTP headers exceed 16 KiB limit",
                ));
            }
            line.extend_from_slice(&available[..take_len]);
            reader.consume(take_len);
            let s = String::from_utf8(line).map_err(|_| {
                HttpResponse::err_json(400, "Bad Request", "ERR_USAGE", "non-UTF-8 HTTP header")
            })?;
            return Ok(Some(s));
        } else {
            let take_len = available.len();
            if line.len() + take_len > max_len {
                return Err(HttpResponse::err_json(
                    400,
                    "Bad Request",
                    "ERR_USAGE",
                    "HTTP headers exceed 16 KiB limit",
                ));
            }
            line.extend_from_slice(available);
            reader.consume(take_len);
        }
    }
}

fn read_http_request(stream: &TcpStream) -> Result<HttpRequest, HttpResponse> {
    let deadline = Instant::now() + READ_TIMEOUT;
    let mut reader = BufReader::new(stream);
    let Some(req_line) = read_bounded_line(&mut reader, 4096, deadline)? else {
        return Err(HttpResponse::err_json(
            400,
            "Bad Request",
            "ERR_USAGE",
            "empty connection",
        ));
    };
    let parts: Vec<&str> = req_line.trim_end_matches(['\r', '\n']).split(' ').collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
        return Err(HttpResponse::err_json(
            400,
            "Bad Request",
            "ERR_USAGE",
            "malformed HTTP request line",
        ));
    }
    let method = parts[0].to_string();
    let target = parts[1];
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    let mut header_bytes = req_line.len();
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(header_bytes);
        if remaining == 0 {
            return Err(HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                "headers exceed 16 KiB limit",
            ));
        }
        let Some(line) = read_bounded_line(&mut reader, remaining, deadline)? else {
            return Err(HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                "truncated HTTP headers",
            ));
        };
        header_bytes += line.len();
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            return Err(HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                "malformed header line",
            ));
        };
        let key = name.trim().to_ascii_lowercase();
        headers.entry(key).or_default().push(val.trim().to_string());
    }

    if headers.contains_key("transfer-encoding") {
        return Err(HttpResponse::err_json(
            400,
            "Bad Request",
            "ERR_USAGE",
            "Transfer-Encoding is not supported",
        ));
    }

    let content_len = match headers.get("content-length") {
        None => 0usize,
        Some(vals) if vals.len() == 1 => vals[0].parse::<usize>().map_err(|_| {
            HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                "invalid Content-Length header",
            )
        })?,
        Some(_) => {
            return Err(HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                "duplicate Content-Length header",
            ));
        }
    };

    if content_len > MAX_BODY_BYTES {
        return Err(HttpResponse::err_json(
            413,
            "Payload Too Large",
            "ERR_INPUT_TOO_LARGE",
            format!("request body exceeds {} byte limit", MAX_BODY_BYTES),
        ));
    }

    let mut body = vec![0u8; content_len];
    let mut filled = 0usize;
    while filled < content_len {
        if Instant::now() > deadline {
            return Err(HttpResponse::err_json(
                408,
                "Request Timeout",
                "ERR_IO",
                "body read timed out",
            ));
        }
        let got = reader.read(&mut body[filled..]).map_err(|_| {
            HttpResponse::err_json(400, "Bad Request", "ERR_USAGE", "truncated request body")
        })?;
        if got == 0 {
            return Err(HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                "truncated request body",
            ));
        }
        filled += got;
    }

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}
// END_BLOCK_HTTP_CODEC

// START_BLOCK_DISPATCH
fn handle_connection(mut stream: TcpStream, state: &UiState) {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));

    let resp = match read_http_request(&stream) {
        Ok(req) => route_request(req, state),
        Err(err_resp) => err_resp,
    };
    let _ = resp.write_to(&mut stream);
}

fn check_sensitive_get(
    req: &HttpRequest,
    state: &UiState,
    host_val: &str,
) -> Result<(), HttpResponse> {
    // 1. Constant-time X-SpecBank-Token header required (never accepted via URL query param).
    match req.single_header("x-specbank-token") {
        Ok(Some(tok)) if constant_time_eq(tok.as_bytes(), state.token.as_bytes()) => {}
        _ => {
            return Err(HttpResponse::err_json(
                403,
                "Forbidden",
                "ERR_USAGE",
                "missing or invalid X-SpecBank-Token",
            ));
        }
    }
    // 2. If Origin header is present, it must match exact loopback scheme + Host.
    match req.single_header("origin") {
        Ok(None) => {}
        Ok(Some(origin)) if origin_matches_host(origin, host_val, state.port) => {}
        _ => {
            return Err(HttpResponse::err_json(
                403,
                "Forbidden",
                "ERR_USAGE",
                "forbidden Origin header on sensitive GET",
            ));
        }
    }
    // 3. If Sec-Fetch-Site header is present, require exact same-origin.
    match req.single_header("sec-fetch-site") {
        Ok(None) => {}
        Ok(Some(sfs)) if sfs.trim().eq_ignore_ascii_case("same-origin") => {}
        _ => {
            return Err(HttpResponse::err_json(
                403,
                "Forbidden",
                "ERR_USAGE",
                "forbidden Sec-Fetch-Site header on sensitive GET",
            ));
        }
    }
    Ok(())
}

fn route_request(req: HttpRequest, state: &UiState) -> HttpResponse {
    // R-SEC-UI.host-check: strict Host validation on EVERY request (DNS-rebinding defense).
    let host_val = match req.single_header("host") {
        Ok(Some(host)) if is_allowed_host(host, state.port) => host.trim().to_string(),
        _ => {
            return HttpResponse::err_json(
                403,
                "Forbidden",
                "ERR_USAGE",
                "forbidden or missing Host header",
            );
        }
    };

    match req.method.as_str() {
        "GET" => route_get(&req, state, &host_val),
        "POST" => {
            // R-SEC-UI.origin-token: every POST requires exact Origin matching server origin & Host,
            // Content-Type: application/json, constant-time X-SpecBank-Token, and same-origin
            // Sec-Fetch-Site / Referer when present.
            match req.single_header("origin") {
                Ok(Some(origin)) if origin_matches_host(origin, &host_val, state.port) => {}
                _ => {
                    return HttpResponse::err_json(
                        403,
                        "Forbidden",
                        "ERR_USAGE",
                        "forbidden or missing Origin header",
                    );
                }
            }
            match req.single_header("sec-fetch-site") {
                Ok(None) => {}
                Ok(Some(sfs)) if sfs.trim().eq_ignore_ascii_case("same-origin") => {}
                _ => {
                    return HttpResponse::err_json(
                        403,
                        "Forbidden",
                        "ERR_USAGE",
                        "forbidden Sec-Fetch-Site header on POST",
                    );
                }
            }
            match req.single_header("referer") {
                Ok(None) => {}
                Ok(Some(r)) if referer_matches_host(r, &host_val, state.port) => {}
                _ => {
                    return HttpResponse::err_json(
                        403,
                        "Forbidden",
                        "ERR_USAGE",
                        "forbidden Referer header on POST",
                    );
                }
            }
            match req.single_header("content-type") {
                Ok(Some(ct)) if is_json_content_type(ct) => {}
                _ => {
                    return HttpResponse::err_json(
                        403,
                        "Forbidden",
                        "ERR_USAGE",
                        "Content-Type must be application/json",
                    );
                }
            }
            match req.single_header("x-specbank-token") {
                Ok(Some(tok)) if constant_time_eq(tok.as_bytes(), state.token.as_bytes()) => {}
                _ => {
                    return HttpResponse::err_json(
                        403,
                        "Forbidden",
                        "ERR_USAGE",
                        "missing or invalid X-SpecBank-Token",
                    );
                }
            }
            route_post(&req, state)
        }
        _ => HttpResponse::err_json(
            405,
            "Method Not Allowed",
            "ERR_USAGE",
            format!("HTTP method {} is not allowed", req.method),
        ),
    }
}

fn route_get(req: &HttpRequest, state: &UiState, host_val: &str) -> HttpResponse {
    if !req.body.is_empty() {
        return HttpResponse::err_json(
            400,
            "Bad Request",
            "ERR_USAGE",
            "GET request must not carry a body",
        );
    }
    // Reject cross-origin Origin, Sec-Fetch-Site, or Referer headers on EVERY GET route.
    match req.single_header("origin") {
        Ok(None) => {}
        Ok(Some(origin)) if origin_matches_host(origin, host_val, state.port) => {}
        _ => {
            return HttpResponse::err_json(
                403,
                "Forbidden",
                "ERR_USAGE",
                "forbidden Origin header on GET",
            );
        }
    }
    match req.single_header("sec-fetch-site") {
        Ok(None) => {}
        Ok(Some(sfs))
            if sfs.trim().eq_ignore_ascii_case("same-origin")
                || sfs.trim().eq_ignore_ascii_case("none") => {}
        _ => {
            return HttpResponse::err_json(
                403,
                "Forbidden",
                "ERR_USAGE",
                "forbidden Sec-Fetch-Site header on GET",
            );
        }
    }
    match req.single_header("referer") {
        Ok(None) => {}
        Ok(Some(r)) if referer_matches_host(r, host_val, state.port) => {}
        _ => {
            return HttpResponse::err_json(
                403,
                "Forbidden",
                "ERR_USAGE",
                "forbidden Referer header on GET",
            );
        }
    }
    // R-SEC-UI.static-embedded: exact allowlist, zero filesystem joins; GET has zero side effects.
    match req.path.as_str() {
        "/" => {
            let html = INDEX_HTML.replace("__SPECBANK_TOKEN__", &state.token);
            HttpResponse::static_asset("text/html; charset=utf-8", html.into_bytes())
        }
        "/app.js" => HttpResponse::static_asset(
            "application/javascript; charset=utf-8",
            APP_JS.as_bytes().to_vec(),
        ),
        "/style.css" => {
            HttpResponse::static_asset("text/css; charset=utf-8", STYLE_CSS.as_bytes().to_vec())
        }
        "/api/state" => handle_get_state(req, state),
        "/api/ledger" => handle_get_ledger(req, state),
        "/api/fleet" => handle_get_fleet(req, state),
        "/api/diff" => {
            if let Err(resp) = check_sensitive_get(req, state, host_val) {
                return resp;
            }
            handle_get_diff(req, state)
        }
        "/api/dot-inbox" => {
            if let Err(resp) = check_sensitive_get(req, state, host_val) {
                return resp;
            }
            handle_get_dot_inbox(req, state)
        }
        "/api/report" => {
            if let Err(resp) = check_sensitive_get(req, state, host_val) {
                return resp;
            }
            handle_get_report(req, state)
        }
        _ => HttpResponse::err_json(404, "Not Found", "ERR_USAGE", "route not found"),
    }
}

fn route_post(req: &HttpRequest, state: &UiState) -> HttpResponse {
    if !req.query.is_empty() {
        return HttpResponse::err_json(
            400,
            "Bad Request",
            "ERR_USAGE",
            "POST requests must not include query parameters",
        );
    }
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => {
            return HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                "request body must be valid UTF-8 JSON",
            );
        }
    };
    if let Err(e) = custom::reject_duplicate_json_keys(body_str) {
        return HttpResponse::err_json(400, "Bad Request", "ERR_USAGE", e.detail);
    }
    let payload: Value = match serde_json::from_str::<Value>(body_str) {
        Ok(v) if v.is_object() => v,
        _ => {
            return HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                "request body must be a JSON object",
            );
        }
    };

    if req.path == "/api/eval" {
        return handle_post_eval(&payload, state);
    }

    // R-SEC-UI.single-flight: single-flight mutation lock for all state-changing operations.
    let _guard = match state.mutation_lock.try_lock() {
        Ok(g) => g,
        Err(TryLockError::WouldBlock) => {
            return HttpResponse::err_json(
                409,
                "Conflict",
                "ERR_BUSY",
                "another SpecBank mutation is currently in flight",
            );
        }
        Err(TryLockError::Poisoned(p)) => p.into_inner(),
    };

    match req.path.as_str() {
        "/api/init" => handle_post_init(&payload, state),
        "/api/fault" => handle_post_fault(&payload, state),
        "/api/attack" => handle_post_attack(&payload, state),
        "/api/stage" => handle_post_stage(&payload, state),
        "/api/heal" => handle_post_heal(&payload, state),
        "/api/witness" => handle_post_witness(&payload, state),
        "/api/rollback" => handle_post_rollback(&payload, state),
        "/api/bench" => handle_post_bench(&payload, state),
        _ => HttpResponse::err_json(404, "Not Found", "ERR_USAGE", "route not found"),
    }
}
// END_BLOCK_DISPATCH

// START_BLOCK_API_HANDLERS
fn parse_pilot_key(raw: Option<&str>, pilots_dir: Option<&Path>) -> SbResult<PilotKey> {
    let s = raw.ok_or_else(|| SbError::new(ErrCode::ErrUnknownPilot, "missing pilot parameter"))?;
    PilotKey::parse(s, pilots_dir)
}

fn card_json(info: Option<&BankInfo>, is_active: bool) -> Value {
    match info {
        None => Value::Null,
        Some(b) => json!({
            "sha256": b.wasm_sha256,
            "wasm_sha256": b.wasm_sha256,
            "crc32": b.crc32,
            "src_sha256": b.src_sha256,
            "wasm_bytes": b.wasm_bytes,
            "mem_pages": abi::MEM_PAGES,
            "gen_installed": b.gen_installed,
            "origin": b.origin,
            "verified": b.verified,
            "gates": b.gates,
            "active": is_active,
            "backend_kind": b.backend_kind,
            "engine": b.engine,
        }),
    }
}

fn load_bench_last(ctx: &Ctx, key: &PilotKey) -> Value {
    let path = ctx.state.join(key.name()).join("bench-last.json");
    if fsx::check_no_reparse(&path).is_err() {
        return Value::Null;
    }
    match fsx::read_file_bounded(&path, 2 * 1024 * 1024) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    }
}

fn load_latest_receipt_from_disk(
    ctx: &Ctx,
    key: &PilotKey,
    tail: &[ledger::KeyLedgerEntry],
) -> Option<Value> {
    let pdir = ctx.state.join(key.name());
    for entry in tail.iter().rev() {
        if let Some(rel) = &entry.receipt {
            let norm = rel.replace('\\', "/");
            let Some(file_name) = norm.strip_prefix("receipts/") else {
                continue;
            };
            if !fsx::valid_name(file_name) {
                continue;
            }
            let path = pdir.join("receipts").join(file_name);
            if fsx::check_no_reparse(&path).is_err() {
                continue;
            }
            if let Ok(bytes) = fsx::read_file_bounded(&path, 1024 * 1024)
                && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
            {
                return Some(val);
            }
        }
    }
    None
}

fn fleet_row_from_head(key: &PilotKey, head: &KeyHead) -> Value {
    let active_verified = head.active_info().is_some_and(|b| b.verified);
    let has_standby = head.standby_info().is_some();
    json!({
        "pilot": key.name(),
        "kind": if key.is_custom() { "custom" } else { "builtin" },
        "initialized": true,
        "status": head.status,
        "gen": head.r#gen,
        "ledger_seq": head.ledger_seq,
        "active": head.active.as_str(),
        "verified": active_verified && head.is_verified_ready(),
        "has_standby": has_standby,
        "attempts_used": head.attempts_used,
        "promoted_count": head.promoted_count,
        "recovery_required": false,
    })
}

fn fleet_row_special(key: &PilotKey, initialized: bool, status: &str, recovery: bool) -> Value {
    json!({
        "pilot": key.name(),
        "kind": if key.is_custom() { "custom" } else { "builtin" },
        "initialized": initialized,
        "status": status,
        "gen": 0,
        "ledger_seq": 0,
        "active": Value::Null,
        "verified": false,
        "has_standby": false,
        "attempts_used": 0,
        "promoted_count": 0,
        "recovery_required": recovery,
    })
}

/// Strictly read-only `GET /api/fleet` summary across built-in and custom pilots.
/// Never calls `Bank::load`, never creates `.lock`, never auto-repairs `head.json`,
/// and caches verified rows by `(sha256(head.json), ledger_len)` so repeated polls do zero re-JIT.
fn handle_get_fleet(req: &HttpRequest, state: &UiState) -> HttpResponse {
    if let Err(e) = req.strict_query_params(&[]) {
        return HttpResponse::from_sb_err(e);
    }
    let pilots = match custom::list_available_pilots(&state.ctx.root, state.pilots_dir.as_deref()) {
        Ok(list) => list,
        Err(e) => return HttpResponse::from_sb_err(e),
    };

    let mut rows = Vec::with_capacity(pilots.len());
    for key in pilots {
        let pdir = bank::pilot_state_dir_for_key(&state.ctx, &key);
        let head_path = bank::head_path_for_key(&state.ctx, &key);
        let ledger_path = bank::ledger_path_for_key(&state.ctx, &key);

        if fsx::check_no_reparse(&pdir).is_err()
            || fsx::check_no_reparse(&head_path).is_err()
            || fsx::check_no_reparse(&ledger_path).is_err()
        {
            state.invalidate_fleet(&key);
            rows.push(fleet_row_special(&key, true, "TAMPERED", false));
            continue;
        }

        let head_exists = head_path.exists();
        let ledger_exists = ledger_path.exists();
        if !pdir.exists() || (!head_exists && !ledger_exists) {
            state.invalidate_fleet(&key);
            rows.push(fleet_row_special(&key, false, "UNINITIALIZED", false));
            continue;
        }
        if ledger_exists && !head_exists {
            state.invalidate_fleet(&key);
            rows.push(fleet_row_special(&key, true, "RECOVERY_REQUIRED", true));
            continue;
        }

        // Lightweight fingerprint check: hash head.json bytes (<= 1 MiB) + ledger.jsonl byte len.
        let head_bytes = match fsx::read_file_bounded(&head_path, 1024 * 1024) {
            Ok(b) => b,
            Err(e) => {
                state.invalidate_fleet(&key);
                let st = if matches!(
                    e.code,
                    ErrCode::ErrIo | ErrCode::ErrBusy | ErrCode::ErrLocked
                ) {
                    "ERROR"
                } else {
                    "TAMPERED"
                };
                rows.push(fleet_row_special(&key, true, st, false));
                continue;
            }
        };
        let ledger_len = match fs::symlink_metadata(&ledger_path) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => m.len(),
            Ok(_) => {
                state.invalidate_fleet(&key);
                rows.push(fleet_row_special(&key, true, "TAMPERED", false));
                continue;
            }
            Err(_) => {
                state.invalidate_fleet(&key);
                rows.push(fleet_row_special(&key, true, "ERROR", false));
                continue;
            }
        };
        let head_sha = abi::sha256_hex(&head_bytes);

        if let Some(hit) = {
            let guard = state.fleet_cache.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .get(&key)
                .filter(|c| c.head_sha == head_sha && c.ledger_len == ledger_len)
                .map(|c| c.row.clone())
        } {
            rows.push(hit);
            continue;
        }

        // Cache miss (first view or state changed): verify strictly read-only via Bank::load_readonly.
        // Cache ONLY verified `Ok(ro)` rows; NEVER cache error outcomes so transient IO failures recover.
        match Bank::load_readonly(&state.ctx, &key, state.pilots_dir.as_deref()) {
            Ok(ro) => {
                let row = fleet_row_from_head(&key, &ro.head);
                state
                    .fleet_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        key,
                        CachedFleetRow {
                            head_sha,
                            ledger_len,
                            row: row.clone(),
                        },
                    );
                rows.push(row);
            }
            Err(e) => {
                state.invalidate_fleet(&key);
                let row = if e.code == ErrCode::ErrStateMissing {
                    fleet_row_special(&key, false, "UNINITIALIZED", false)
                } else if e.code == ErrCode::ErrTampered && e.detail.contains("recovery_required") {
                    fleet_row_special(&key, true, "RECOVERY_REQUIRED", true)
                } else if matches!(
                    e.code,
                    ErrCode::ErrIo | ErrCode::ErrBusy | ErrCode::ErrLocked
                ) {
                    fleet_row_special(&key, true, "ERROR", false)
                } else {
                    fleet_row_special(&key, true, "TAMPERED", false)
                };
                rows.push(row);
            }
        }
    }

    HttpResponse::ok_json(json!({
        "ok": true,
        "dot_inbox_configured": state.dot_inbox.is_some(),
        "pilots": rows,
    }))
}

fn handle_get_diff(req: &HttpRequest, state: &UiState) -> HttpResponse {
    let params = match req.strict_query_params(&["pilot"]) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let key = match parse_pilot_key(
        params.get("pilot").map(String::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(k) => k,
        Err(e) => return HttpResponse::from_sb_err(e),
    };

    match diff::compute_diff(
        &state.ctx,
        &key,
        state.pilots_dir.as_deref(),
        &state.fuel_diff_cache,
    ) {
        Ok(val) => HttpResponse::ok_json(val),
        Err(e) => HttpResponse::from_readonly_err(e),
    }
}

fn handle_get_dot_inbox(req: &HttpRequest, state: &UiState) -> HttpResponse {
    let params = match req.strict_query_params(&["pilot"]) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let key_filter = match params.get("pilot") {
        Some(p) => match parse_pilot_key(Some(p.as_str()), state.pilots_dir.as_deref()) {
            Ok(k) => Some(k),
            Err(e) => return HttpResponse::from_sb_err(e),
        },
        None => None,
    };

    let Some(ref inbox_canon) = state.dot_inbox else {
        return HttpResponse::ok_json(json!({
            "ok": true,
            "configured": false,
            "files": [],
        }));
    };

    if let Some(ref k) = key_filter {
        let head_path = bank::head_path_for_key(&state.ctx, k);
        let ledger_path = bank::ledger_path_for_key(&state.ctx, k);
        if fsx::check_no_reparse(&head_path).is_ok()
            && fsx::check_no_reparse(&ledger_path).is_ok()
            && ledger_path.exists()
            && !head_path.exists()
        {
            return HttpResponse::err_json(
                409,
                "Conflict",
                "ERR_TAMPERED",
                "recovery_required: ledger ahead of head.json; owner recovery required",
            );
        }
    }

    match inbox::scan_inbox(
        &state.ctx,
        inbox_canon,
        key_filter.as_ref(),
        state.pilots_dir.as_deref(),
    ) {
        Ok(files) => HttpResponse::ok_json(json!({
            "ok": true,
            "configured": true,
            "files": files,
        })),
        Err(e) => HttpResponse::from_readonly_err(e),
    }
}

// START_BLOCK_PUBLIC_REPORT
#[derive(Serialize)]
struct PublicBankCard {
    wasm_sha256: String,
    crc32: String,
    wasm_bytes: usize,
    gen_installed: u64,
    origin: String,
    verified: bool,
    active: bool,
    gates: GateMarks,
}

#[derive(Serialize)]
struct PublicHealSummary {
    verdict: Verdict,
    stage: String,
    error_code: Option<String>,
    attempt: u32,
    base_gen: u64,
    bank_active_unchanged: bool,
}

#[derive(Serialize)]
struct PublicLedgerRow {
    seq: u64,
    r#gen: u64,
    actor: Actor,
    event: String,
    active: String,
}

#[derive(Serialize)]
struct PublicLedgerSummary {
    total_entries: usize,
    last_seq: u64,
    last_event: String,
    last_actor: Actor,
    recent: Vec<PublicLedgerRow>,
}

#[derive(Serialize)]
struct PublicAuditReport {
    schema: &'static str,
    pilot: String,
    kind: &'static str,
    r#gen: u64,
    ledger_seq: u64,
    active: &'static str,
    status: Status,
    spec_sha: String,
    attempts_used: u32,
    promoted_count: u64,
    bank_a: Option<PublicBankCard>,
    bank_b: Option<PublicBankCard>,
    last_heal: Option<PublicHealSummary>,
    ledger_summary: PublicLedgerSummary,
}

fn public_bank_card(info: Option<&BankInfo>, is_active: bool) -> Option<PublicBankCard> {
    info.map(|b| PublicBankCard {
        wasm_sha256: b.wasm_sha256.clone(),
        crc32: b.crc32.clone(),
        wasm_bytes: b.wasm_bytes,
        gen_installed: b.gen_installed,
        origin: b.origin.clone(),
        verified: b.verified,
        active: is_active,
        gates: b.gates,
    })
}

fn load_latest_heal_summary(
    ctx: &Ctx,
    key: &PilotKey,
    entries: &[ledger::KeyLedgerEntry],
) -> Option<PublicHealSummary> {
    let pdir = ctx.state.join(key.name());
    for (idx, entry) in entries.iter().enumerate().rev() {
        match entry.event.as_str() {
            "canary_pass" => {
                // Only report a heal summary when canary_pass follows an actual Doctor swap.
                if let Some(swap) = entries[..idx]
                    .iter()
                    .rev()
                    .find(|e| e.event == "swap" && e.r#gen == entry.r#gen)
                    && swap.actor == Actor::Doctor
                {
                    return Some(PublicHealSummary {
                        verdict: Verdict::Accepted,
                        stage: "g4".to_string(),
                        error_code: None,
                        attempt: swap.attempt.max(1),
                        base_gen: swap.r#gen.saturating_sub(1),
                        bank_active_unchanged: false,
                    });
                }
            }
            "heal_reject" | "canary_fail" => {
                if let Some(ref rel) = entry.receipt {
                    let norm = rel.replace('\\', "/");
                    if let Some(file_name) = norm.strip_prefix("receipts/")
                        && fsx::valid_name(file_name)
                    {
                        let path = pdir.join("receipts").join(file_name);
                        if fsx::check_no_reparse(&path).is_ok()
                            && let Ok(bytes) = fsx::read_file_bounded(&path, 1024 * 1024)
                            && let Ok(r) = serde_json::from_slice::<Receipt>(&bytes)
                            && r.pilot == key.name()
                            && r.incident_id.is_some()
                        {
                            return Some(PublicHealSummary {
                                verdict: r.verdict,
                                stage: r.stage,
                                error_code: r.error_code.map(|c| c.as_str().to_string()),
                                attempt: r.attempt,
                                base_gen: r.binding.base_gen,
                                bank_active_unchanged: r.bank_active_unchanged,
                            });
                        }
                    }
                }
                return Some(PublicHealSummary {
                    verdict: Verdict::Rejected,
                    stage: if entry.event == "canary_fail" {
                        "g4".to_string()
                    } else {
                        "heal".to_string()
                    },
                    error_code: None,
                    attempt: entry.attempt.max(1),
                    base_gen: entry.r#gen,
                    bank_active_unchanged: true,
                });
            }
            _ => {}
        }
    }
    None
}

fn gate_mark_str(m: GateMark) -> &'static str {
    match m {
        GateMark::Pass => "PASS",
        GateMark::Fail => "FAIL",
        GateMark::Skip => "SKIP",
    }
}

fn render_report_markdown(rep: &PublicAuditReport) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str(&format!("# SpecBank Audit Report — {}\n\n", rep.pilot));
    out.push_str(&format!(
        "- schema: `{}`\n- kind: `{}`\n- gen: `{}`\n- ledger_seq: `{}`\n- active: `{}`\n- status: `{:?}`\n- spec_sha: `{}`\n- attempts_used: `{}` / `{}`\n- promoted_count: `{}`\n\n",
        rep.schema,
        rep.kind,
        rep.r#gen,
        rep.ledger_seq,
        rep.active,
        rep.status,
        rep.spec_sha,
        rep.attempts_used,
        MAX_ATTEMPTS,
        rep.promoted_count,
    ));

    out.push_str("## Banks\n\n");
    for (label, card) in [("A", &rep.bank_a), ("B", &rep.bank_b)] {
        match card {
            None => out.push_str(&format!("- Bank {label}: EMPTY\n")),
            Some(c) => out.push_str(&format!(
                "- Bank {label}: role={} verified={} gen_installed={} origin={} wasm_bytes={} crc32={} wasm_sha256={} gates=[G0:{} G1:{} G2:{} G3:{} G4:{}]\n",
                if c.active { "ACTIVE" } else { "STANDBY" },
                c.verified,
                c.gen_installed,
                c.origin,
                c.wasm_bytes,
                c.crc32,
                c.wasm_sha256,
                gate_mark_str(c.gates.g0),
                gate_mark_str(c.gates.g1),
                gate_mark_str(c.gates.g2),
                gate_mark_str(c.gates.g3),
                gate_mark_str(c.gates.g4),
            )),
        }
    }

    out.push_str("\n## Last Heal\n\n");
    match &rep.last_heal {
        None => out.push_str("- none\n"),
        Some(h) => out.push_str(&format!(
            "- verdict={:?} stage={} error_code={} base_gen={} attempt={} bank_active_unchanged={}\n",
            h.verdict,
            h.stage,
            h.error_code.as_deref().unwrap_or("NONE"),
            h.base_gen,
            h.attempt,
            h.bank_active_unchanged,
        )),
    }

    out.push_str(&format!(
        "\n## Ledger Summary ({} entries, last seq={})\n\n",
        rep.ledger_summary.total_entries, rep.ledger_summary.last_seq
    ));
    for row in &rep.ledger_summary.recent {
        out.push_str(&format!(
            "- #{} gen={} active={} actor={:?} event={}\n",
            row.seq, row.r#gen, row.active, row.actor, row.event
        ));
    }
    out
}

fn check_report_no_host_paths_or_token(state: &UiState, bytes: &[u8]) -> SbResult<()> {
    if doctor::contains(bytes, state.token.as_bytes()) {
        return Err(SbError::new(
            ErrCode::ErrSecretLeak,
            "audit report contained session token",
        ));
    }
    let mut forbidden_paths: Vec<String> = Vec::new();
    for p in [
        Some(&state.ctx.root),
        Some(&state.ctx.state),
        state.dot_inbox.as_ref(),
        state.pilots_dir.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        let raw = p.to_string_lossy();
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        if stripped.len() >= 4 {
            forbidden_paths.push(stripped.to_string());
            forbidden_paths.push(stripped.replace('\\', "/"));
            forbidden_paths.push(stripped.replace('\\', r"\\"));
        }
    }
    for fp in &forbidden_paths {
        if !fp.is_empty() && doctor::contains(bytes, fp.as_bytes()) {
            return Err(SbError::new(
                ErrCode::ErrSecretLeak,
                "audit report contained host filesystem path",
            ));
        }
    }
    Ok(())
}

/// Checks that a verified ledger snapshot `(entries, tip)` belongs to the exact same committed
/// state as `head` (preventing mixed-generation documents on concurrent mutation).
pub fn ledger_matches_head(head: &KeyHead, entries: &[ledger::KeyLedgerEntry], tip: &str) -> bool {
    if head.ledger_seq == 0 {
        return entries.is_empty()
            && tip == ledger::GENESIS_PREV
            && head.ledger_tip == ledger::GENESIS_PREV;
    }
    let Some(last) = entries.last() else {
        return false;
    };
    last.seq == head.ledger_seq
        && last.r#gen == head.r#gen
        && last.active == head.active
        && tip == head.ledger_tip
}

fn handle_get_report(req: &HttpRequest, state: &UiState) -> HttpResponse {
    let params = match req.strict_query_params(&["pilot", "format"]) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let key = match parse_pilot_key(
        params.get("pilot").map(String::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(k) => k,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let format = match params.get("format").map(String::as_str) {
        Some("json") => "json",
        Some("md") => "md",
        Some(other) => {
            return HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                format!("format must be 'json' or 'md', got '{other}'"),
            );
        }
        None => {
            return HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                "missing required 'format' query parameter ('json' or 'md')",
            );
        }
    };

    let ledger_path = bank::ledger_path_for_key(&state.ctx, &key);
    let mut consistent: Option<(bank::ReadonlyBank, Vec<ledger::KeyLedgerEntry>)> = None;
    for _attempt in 0..3 {
        let ro = match Bank::load_readonly(&state.ctx, &key, state.pilots_dir.as_deref()) {
            Ok(b) => b,
            Err(e) => return HttpResponse::from_readonly_err(e),
        };
        let (entries, tip) = match ledger::read_verified_for_key_with_tip(&ledger_path) {
            Ok(v) => v,
            Err(e) => return HttpResponse::from_sb_err(e),
        };
        if ledger_matches_head(&ro.head, &entries, &tip) {
            consistent = Some((ro, entries));
            break;
        }
    }
    let Some((ro, entries)) = consistent else {
        return HttpResponse::err_json(
            409,
            "Conflict",
            ErrCode::ErrBusy.as_str(),
            "concurrent state mutation while assembling report; retry",
        );
    };

    let tail_start = entries.len().saturating_sub(20);
    let recent: Vec<PublicLedgerRow> = entries[tail_start..]
        .iter()
        .map(|e| PublicLedgerRow {
            seq: e.seq,
            r#gen: e.r#gen,
            actor: e.actor,
            event: e.event.clone(),
            active: e.active.as_str().to_string(),
        })
        .collect();
    let (last_seq, last_event, last_actor) = entries
        .last()
        .map(|e| (e.seq, e.event.clone(), e.actor))
        .unwrap_or((0, "none".to_string(), Actor::Owner));

    let head = &ro.head;
    let report = PublicAuditReport {
        schema: "specbank.audit_report.v1",
        pilot: key.name().to_string(),
        kind: if key.is_custom() { "custom" } else { "builtin" },
        r#gen: head.r#gen,
        ledger_seq: head.ledger_seq,
        active: head.active.as_str(),
        status: head.status,
        spec_sha: head.spec_sha.clone(),
        attempts_used: head.attempts_used,
        promoted_count: head.promoted_count,
        bank_a: public_bank_card(head.banks.a.as_ref(), head.active == BankPos::A),
        bank_b: public_bank_card(head.banks.b.as_ref(), head.active == BankPos::B),
        last_heal: load_latest_heal_summary(&state.ctx, &key, &entries),
        ledger_summary: PublicLedgerSummary {
            total_entries: entries.len(),
            last_seq,
            last_event,
            last_actor,
            recent,
        },
    };

    let (content_type, mut out_bytes) = if format == "json" {
        match serde_json::to_vec_pretty(&report) {
            Ok(mut b) => {
                b.push(b'\n');
                ("application/json; charset=utf-8", b)
            }
            Err(e) => {
                return HttpResponse::err_json(
                    500,
                    "Internal Server Error",
                    "ERR_IO",
                    format!("serialize audit report: {e}"),
                );
            }
        }
    } else {
        (
            "text/markdown; charset=utf-8",
            render_report_markdown(&report).into_bytes(),
        )
    };

    if out_bytes.len() > MAX_REPORT_BYTES {
        return HttpResponse::err_json(
            500,
            "Internal Server Error",
            "ERR_IO",
            format!("audit report exceeds {MAX_REPORT_BYTES} byte limit"),
        );
    }

    // Fail-closed security scrub: zero home paths, zero host paths, zero CSRF token,
    // zero secret patterns, zero hidden witness needles.
    if let Err(e) = check_report_no_host_paths_or_token(state, &out_bytes) {
        return HttpResponse::from_sb_err(e);
    }
    let hidden =
        match diff::load_pilot_hidden_inputs(&state.ctx.root, &key, state.pilots_dir.as_deref()) {
            Ok(h) => h,
            Err(e) => return HttpResponse::from_sb_err(e),
        };
    if let Err(e) = diff::scrub_bytes_fail_closed("audit_report", &out_bytes, &hidden) {
        return HttpResponse::from_sb_err(e);
    }
    // Strip any accidental BOM (ensure clean UTF-8 output).
    if out_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        out_bytes.drain(0..3);
    }

    HttpResponse::report_attachment(
        content_type,
        key.name().to_string(),
        head.r#gen,
        format,
        out_bytes,
    )
}
// END_BLOCK_PUBLIC_REPORT

fn handle_get_state(req: &HttpRequest, state: &UiState) -> HttpResponse {
    let params = match req.strict_query_params(&["pilot"]) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let key = match parse_pilot_key(
        params.get("pilot").map(String::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };

    let last_bench = load_bench_last(&state.ctx, &key);
    let last_eval = state.get_last_eval(&key).unwrap_or(Value::Null);
    let ui_meta = json!({
        "host": "127.0.0.1",
        "csp": "strict",
        "dot_inbox_configured": state.dot_inbox.is_some(),
    });

    // Strictly read-only load (never acquires `.lock` or repairs `head.json` on GET), verifying
    // the ledger tail matches `head` on the exact same generation/tip before publishing monotonically.
    let ledger_path = bank::ledger_path_for_key(&state.ctx, &key);
    let mut consistent: Option<(KeyHead, Vec<ledger::KeyLedgerEntry>)> = None;
    for _attempt in 0..3 {
        let prev = state.live_banks.get(&key);
        let ep = prev
            .as_ref()
            .map(|(e, _)| *e)
            .unwrap_or_else(|| state.live_banks.current_epoch(&key));
        let expected_identity = prev
            .as_ref()
            .map(|(_, s)| (s.r#gen, s.active_slot.sha256().to_string()));
        let ro = match Bank::load_readonly(&state.ctx, &key, state.pilots_dir.as_deref()) {
            Ok(b) => b,
            Err(e) if e.code == ErrCode::ErrStateMissing => {
                if state.live_banks.evict_if_unchanged(
                    &key,
                    ep,
                    expected_identity.as_ref().map(|(g, s)| (*g, s.as_str())),
                ) {
                    state.clear_live_fingerprint(&key);
                }
                return HttpResponse::ok_json(json!({
                    "ok": true,
                    "pilot": key.name(),
                    "initialized": false,
                    "head": Value::Null,
                    "cards": { "A": Value::Null, "B": Value::Null },
                    "status": "UNINITIALIZED",
                    "ledger_tail": [],
                    "last_receipt": Value::Null,
                    "last_eval": last_eval,
                    "last_bench": last_bench,
                    "ui": ui_meta,
                }));
            }
            Err(e) => {
                if state.live_banks.evict_if_unchanged(
                    &key,
                    ep,
                    expected_identity.as_ref().map(|(g, s)| (*g, s.as_str())),
                ) {
                    state.clear_live_fingerprint(&key);
                }
                return HttpResponse::from_readonly_err(e);
            }
        };
        let (entries, tip) = match ledger::read_verified_for_key_with_tip(&ledger_path) {
            Ok(v) => v,
            Err(e) => return HttpResponse::from_sb_err(e),
        };
        if !ledger_matches_head(&ro.head, &entries, &tip) {
            continue;
        }
        let bank::ReadonlyBank {
            key: ro_key,
            head,
            head_bytes_sha256,
            ledger_len,
            spec,
            active_slot,
            standby_slot,
        } = ro;
        let snap = Arc::new(LiveBankCore {
            key: ro_key,
            r#gen: head.r#gen,
            active_pos: head.active,
            active_slot,
            standby_slot,
            spec,
        });
        let post_fp = probe_live_disk_fingerprint(&state.ctx, &key)
            .ok()
            .filter(|fp| {
                fp.head_sha == head_bytes_sha256
                    && fp.ledger_len == ledger_len
                    && fp.matches_snapshot(&snap)
            });
        let reuse_if_same = post_fp
            .as_ref()
            .is_some_and(|fp| state.has_live_fingerprint(&key, fp));
        let (_effective, superseded) = state.live_banks.replace_if_unchanged(
            &key,
            ep,
            expected_identity.as_ref().map(|(g, s)| (*g, s.as_str())),
            snap,
            reuse_if_same,
        );
        if superseded {
            continue;
        }
        if let Some(fp) = post_fp {
            state.set_live_fingerprint(&key, fp);
        } else {
            state.clear_live_fingerprint(&key);
        }
        consistent = Some((head, entries));
        break;
    }
    let Some((head, entries)) = consistent else {
        return HttpResponse::err_json(
            409,
            "Conflict",
            ErrCode::ErrBusy.as_str(),
            "concurrent state mutation while reading state; retry",
        );
    };
    let tail_start = entries.len().saturating_sub(50);
    let ledger_tail = &entries[tail_start..];

    let last_receipt = state
        .get_last_receipt(&key, head.ledger_seq, &head.ledger_tip)
        .and_then(|r| serde_json::to_value(r).ok())
        .or_else(|| load_latest_receipt_from_disk(&state.ctx, &key, &entries))
        .unwrap_or(Value::Null);

    let card_a = card_json(head.banks.a.as_ref(), head.active == BankPos::A);
    let card_b = card_json(head.banks.b.as_ref(), head.active == BankPos::B);

    HttpResponse::ok_json(json!({
        "ok": true,
        "pilot": key.name(),
        "initialized": true,
        "head": head,
        "cards": { "A": card_a, "B": card_b },
        "status": head.status,
        "ledger_tail": ledger_tail,
        "last_receipt": last_receipt,
        "last_eval": last_eval,
        "last_bench": last_bench,
        "ui": ui_meta,
    }))
}

fn handle_get_ledger(req: &HttpRequest, state: &UiState) -> HttpResponse {
    let params = match req.strict_query_params(&["pilot", "since"]) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let key = match parse_pilot_key(
        params.get("pilot").map(String::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let since: u64 = match params.get("since") {
        None => 0,
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                return HttpResponse::err_json(
                    400,
                    "Bad Request",
                    "ERR_USAGE",
                    format!("invalid 'since' query parameter '{s}' (expected unsigned integer)"),
                );
            }
        },
    };

    let ledger_path = bank::ledger_path_for_key(&state.ctx, &key);
    if !ledger_path.exists() {
        return HttpResponse::ok_json(json!({
            "ok": true,
            "pilot": key.name(),
            "since": since,
            "entries": [],
        }));
    }
    let entries = match ledger::read_verified_for_key(&ledger_path) {
        Ok(v) => v,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    // S4-18: inclusive `since` boundary matching CLI `cmd_ledger` (`since=0` returns all seq>=1).
    let filtered: Vec<_> = entries.into_iter().filter(|e| e.seq >= since).collect();
    HttpResponse::ok_json(json!({
        "ok": true,
        "pilot": key.name(),
        "since": since,
        "entries": filtered,
    }))
}

fn outcome_to_fields(outcome: &Outcome) -> (bool, Value, Value, Value) {
    match outcome {
        Outcome::Ok(bytes) => (
            true,
            Value::from(bytes.len() as i32),
            Value::from(abi::hex(bytes)),
            Value::Null,
        ),
        Outcome::SlotErr(code) => (true, Value::from(*code), Value::Null, Value::Null),
        Outcome::Trap(kind) => (
            false,
            Value::Null,
            Value::Null,
            Value::from(schema::trap_name(*kind)),
        ),
        Outcome::AbiViolation(msg) => (
            false,
            Value::Null,
            Value::Null,
            Value::from(format!("AbiViolation:{msg}")),
        ),
        Outcome::HostReject(code) => (
            false,
            Value::from(abi::E_IN_LEN),
            Value::Null,
            Value::from(code.as_str()),
        ),
    }
}

fn handle_post_eval(payload: &Value, state: &UiState) -> HttpResponse {
    let key = match parse_pilot_key(
        payload.get("pilot").and_then(Value::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };

    let compare = match payload.get("compare") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                "'compare' must be a boolean",
            );
        }
    };

    let has_utf8 = payload.get("input_utf8").is_some();
    let has_hex = payload.get("input_hex").is_some();
    if has_utf8 && has_hex {
        return HttpResponse::err_json(
            400,
            "Bad Request",
            "ERR_USAGE",
            "specify exactly one of input_utf8 or input_hex",
        );
    }

    let input: Vec<u8> = if let Some(utf8) = payload.get("input_utf8").and_then(Value::as_str) {
        utf8.as_bytes().to_vec()
    } else if let Some(hx) = payload.get("input_hex").and_then(Value::as_str) {
        match decode_hex_bytes(hx) {
            Ok(b) => b,
            Err(e) => return HttpResponse::from_sb_err(e),
        }
    } else {
        return HttpResponse::err_json(
            400,
            "Bad Request",
            "ERR_USAGE",
            "expected input_utf8 or input_hex",
        );
    };

    // RCU snapshot: verify committed head.json identity before reusing cached Arc, release lock BEFORE running WASM.
    let live = match state.get_or_load_live(&key) {
        Ok(s) => s,
        Err(e) => return HttpResponse::from_readonly_err(e),
    };
    let fuel_budget = live.spec.fuel_budget(input.len());
    let opts = CallOpts {
        fuel: fuel_budget,
        canary: true,
    };
    let (outcome, stats) = live.active_slot.call_fresh(&input, opts);
    let sample_gen = live.r#gen;
    let decoded = custom::decode_for_key(&key, &outcome);
    let (ok, ret, out_hex, trap) = outcome_to_fields(&outcome);

    if !compare {
        let result = json!({
            "ok": ok,
            "pilot": key.name(),
            "ret": ret,
            "out_hex": out_hex,
            "decoded": decoded,
            "trap": trap,
            "fuel_used": stats.fuel_used,
            "fuel_budget": stats.fuel_budget,
            "elapsed_us": stats.elapsed_ns / 1_000,
            "gen": live.r#gen,
            "sample_gen": sample_gen,
            "bank": live.active_pos.as_str(),
        });
        state.set_last_eval(&key, result.clone());
        return HttpResponse::ok_json(result);
    }

    // Compare A vs B on the exact same pinned Arc snapshot (lock-free, fresh instances, identical budget).
    // Does NOT clobber server-side single-bank `last_eval`.
    let (standby_val, outputs_differ, compare_match, fuel_delta) = match live.standby_slot.as_ref()
    {
        None => (Value::Null, false, "UNAVAILABLE", Value::Null),
        Some(sb_slot) => {
            let (sb_outcome, sb_stats) = sb_slot.call_fresh(&input, opts);
            let sb_decoded = custom::decode_for_key(&key, &sb_outcome);
            let (sb_ok, sb_ret, sb_out_hex, sb_trap) = outcome_to_fields(&sb_outcome);

            let (cmp_match, differs, f_delta) = match (&outcome, &sb_outcome) {
                (Outcome::Ok(a), Outcome::Ok(b)) => {
                    let fd = (sb_stats.fuel_used as i64).saturating_sub(stats.fuel_used as i64);
                    if a == b {
                        ("EQUAL", false, Value::from(fd))
                    } else {
                        ("DIFFERENT", true, Value::from(fd))
                    }
                }
                (Outcome::SlotErr(a), Outcome::SlotErr(b)) => {
                    let fd = (sb_stats.fuel_used as i64).saturating_sub(stats.fuel_used as i64);
                    if a == b {
                        ("EQUAL", false, Value::from(fd))
                    } else {
                        ("DIFFERENT", true, Value::from(fd))
                    }
                }
                (Outcome::Ok(_), Outcome::SlotErr(_)) | (Outcome::SlotErr(_), Outcome::Ok(_)) => {
                    let fd = (sb_stats.fuel_used as i64).saturating_sub(stats.fuel_used as i64);
                    ("DIFFERENT", true, Value::from(fd))
                }
                // Any Trap / AbiViolation / HostReject is INDETERMINATE (never called "equal").
                _ => ("INDETERMINATE", true, Value::Null),
            };

            let sb_json = json!({
                "bank": live.active_pos.other().as_str(),
                "ok": sb_ok,
                "ret": sb_ret,
                "out_hex": sb_out_hex,
                "decoded": sb_decoded,
                "trap": sb_trap,
                "fuel_used": sb_stats.fuel_used,
                "fuel_budget": sb_stats.fuel_budget,
                "elapsed_us": sb_stats.elapsed_ns / 1_000,
            });
            (sb_json, differs, cmp_match, f_delta)
        }
    };

    HttpResponse::ok_json(json!({
        "ok": ok,
        "pilot": key.name(),
        "ret": ret,
        "out_hex": out_hex,
        "decoded": decoded,
        "trap": trap,
        "fuel_used": stats.fuel_used,
        "fuel_budget": stats.fuel_budget,
        "elapsed_us": stats.elapsed_ns / 1_000,
        "gen": live.r#gen,
        "sample_gen": sample_gen,
        "bank": live.active_pos.as_str(),
        "standby": standby_val,
        "outputs_differ": outputs_differ,
        "compare_match": compare_match,
        "fuel_delta": fuel_delta,
    }))
}

fn handle_post_init(payload: &Value, state: &UiState) -> HttpResponse {
    let key = match parse_pilot_key(
        payload.get("pilot").and_then(Value::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    // S4-05: require explicit string `from` in {"good", "faulty"}; never coerce missing/non-string.
    let Some(from) = payload.get("from").and_then(Value::as_str) else {
        return HttpResponse::err_json(
            400,
            "Bad Request",
            "ERR_USAGE",
            "missing or non-string 'from' parameter (expected 'good' or 'faulty')",
        );
    };
    let from_good = match from {
        "good" => true,
        "faulty" => false,
        other => {
            return HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                format!("from must be 'good' or 'faulty', got '{other}'"),
            );
        }
    };

    let init_seed = match fsx::try_random_u64() {
        Ok(s) => s,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let (gen_out, active_out, status_out) = match key {
        PilotKey::Builtin(pilot) => {
            let bank = match Bank::init(&state.ctx, pilot, from_good, init_seed) {
                Ok(b) => b,
                Err(e) => return HttpResponse::from_sb_err(e),
            };
            let core = match BankCore::load(&state.ctx, &key, state.pilots_dir.as_deref()) {
                Ok(c) => c,
                Err(e) => return HttpResponse::from_sb_err(e),
            };
            let snap = core.snapshot();
            state.live_banks.bump_epoch_and_set(&key, Arc::clone(&snap));
            state.refresh_live_fingerprint(&key, &snap);
            state.clear_cached_results(&key);
            let h = bank.head();
            (h.r#gen, h.active.as_str(), h.status)
        }
        PilotKey::Custom(_) => {
            if from_good {
                return HttpResponse::err_json(
                    400,
                    "Bad Request",
                    "ERR_USAGE",
                    "UI init 'good' for custom pilots requires CLI `specbank init --pilots-dir ... --allow-external-oracle`",
                );
            }
            let tc = match state.ctx.require_toolchain() {
                Ok(t) => t,
                Err(e) => return HttpResponse::from_sb_err(e),
            };
            let pdir =
                match custom::resolve_pilot_dir(&state.ctx.root, &key, state.pilots_dir.as_deref())
                {
                    Ok(d) => d,
                    Err(e) => return HttpResponse::from_sb_err(e),
                };
            let src_path = pdir.join("faulty.c");
            let src_bytes = match fsx::read_file_bounded(&src_path, 65_536) {
                Ok(b) => b,
                Err(e) => return HttpResponse::from_sb_err(e),
            };
            let build = match compiler::compile(tc, &src_bytes) {
                Ok(b) => b,
                Err(e) => return HttpResponse::from_sb_err(e),
            };
            let gates = GateMarks {
                g0: GateMark::Pass,
                g1: GateMark::Skip,
                g2: GateMark::Skip,
                g3: GateMark::Skip,
                g4: GateMark::Skip,
            };
            let (core, _lock) = match BankCore::init_from_build(
                &state.ctx,
                &key,
                state.pilots_dir.as_deref(),
                &build,
                &src_bytes,
                gates,
                false,
                init_seed,
            ) {
                Ok(x) => x,
                Err(e) => return HttpResponse::from_sb_err(e),
            };
            let snap = core.snapshot();
            state.live_banks.bump_epoch_and_set(&key, Arc::clone(&snap));
            state.refresh_live_fingerprint(&key, &snap);
            state.clear_cached_results(&key);
            let h = core.head();
            (h.r#gen, h.active.as_str(), h.status)
        }
    };

    HttpResponse::ok_json(json!({
        "ok": true,
        "pilot": key.name(),
        "from": from,
        "gen": gen_out,
        "active": active_out,
        "status": status_out,
    }))
}

fn require_initialized(ctx: &Ctx, key: &PilotKey) -> SbResult<()> {
    let pdir = bank::pilot_state_dir_for_key(ctx, key);
    fsx::check_no_reparse(&pdir)?;
    if !pdir.join("ledger.jsonl").exists() {
        return Err(SbError::new(
            ErrCode::ErrStateMissing,
            format!("pilot {} is not initialized", key.name()),
        ));
    }
    Ok(())
}

fn handle_post_fault(payload: &Value, state: &UiState) -> HttpResponse {
    let key = match parse_pilot_key(
        payload.get("pilot").and_then(Value::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    if let Err(e) = require_initialized(&state.ctx, &key) {
        return HttpResponse::from_sb_err(e);
    }
    let lock = match fsx::lock_key(&state.ctx.state, &key) {
        Ok(l) => l,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let mut bank = match BankCore::load_locked(&state.ctx, &key, state.pilots_dir.as_deref(), &lock)
    {
        Ok(b) => b,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let ep = state.live_banks.current_epoch(&key);
    let new_gen = match bank.fault(&state.ctx, &lock) {
        Ok(g) => g,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let snap = bank.snapshot();
    state
        .live_banks
        .publish_monotonic(&key, ep, Arc::clone(&snap));
    state.refresh_live_fingerprint(&key, &snap);
    state.invalidate_fleet(&key);

    HttpResponse::ok_json(json!({
        "ok": true,
        "pilot": key.name(),
        "gen": new_gen,
        "active": bank.head().active.as_str(),
        "status": bank.head().status,
    }))
}

fn handle_post_attack(payload: &Value, state: &UiState) -> HttpResponse {
    let key = match parse_pilot_key(
        payload.get("pilot").and_then(Value::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let Some(pilot) = key.as_builtin() else {
        return HttpResponse::err_json(
            400,
            "Bad Request",
            "ERR_USAGE",
            "attack probe via UI is supported for built-in pilots",
        );
    };
    let Some(kind) = payload.get("kind").and_then(Value::as_str) else {
        return HttpResponse::err_json(400, "Bad Request", "ERR_USAGE", "missing attack kind");
    };
    if !fsx::valid_name(kind)
        || !kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return HttpResponse::err_json(400, "Bad Request", "ERR_BAD_NAME", "invalid attack kind");
    }

    let receipt = match oracle::attack(&state.ctx, pilot, kind) {
        Ok(r) => r,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    if let Some((seq, tip)) = state.current_ledger_cursor(&key) {
        state.set_last_receipt(&key, seq, tip, receipt.clone());
    } else {
        state.clear_last_receipt(&key);
    }
    state.invalidate_fleet(&key);

    HttpResponse::ok_json(json!({
        "ok": true,
        "pilot": key.name(),
        "kind": kind,
        "receipt": receipt,
    }))
}

fn handle_post_stage(payload: &Value, state: &UiState) -> HttpResponse {
    let key = match parse_pilot_key(
        payload.get("pilot").and_then(Value::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    if let Err(e) = require_initialized(&state.ctx, &key) {
        return HttpResponse::from_sb_err(e);
    }
    let inc_dir = match doctor::stage_for_key(&state.ctx, &key, state.pilots_dir.as_deref(), None) {
        Ok(d) => d,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let inc_path = inc_dir.join("incident.json");
    if let Err(e) = fsx::check_no_reparse(&inc_path) {
        return HttpResponse::from_sb_err(e);
    }
    let inc_bytes = match fsx::read_file_bounded(&inc_path, 1024 * 1024) {
        Ok(b) => b,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let inc: Incident = match serde_json::from_slice(&inc_bytes) {
        Ok(i) => i,
        Err(e) => {
            return HttpResponse::err_json(
                500,
                "Internal Server Error",
                "ERR_IO",
                format!("parse staged incident.json: {e}"),
            );
        }
    };

    // Binding Security Tightening #3: keep v1 `dir` compat AND add scrubbed `prompt_md` + relative `pack_rel`.
    let prompt_path = inc_dir.join("prompt-doctor.md");
    let prompt_bytes = match fsx::read_file_bounded(&prompt_path, MAX_STAGE_PROMPT_BYTES) {
        Ok(b) => b,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let hidden =
        match diff::load_pilot_hidden_inputs(&state.ctx.root, &key, state.pilots_dir.as_deref()) {
            Ok(h) => h,
            Err(e) => return HttpResponse::from_sb_err(e),
        };
    if let Err(e) = diff::scrub_bytes_fail_closed("stage_prompt_md", &prompt_bytes, &hidden) {
        return HttpResponse::from_sb_err(e);
    }
    let prompt_md = match String::from_utf8(prompt_bytes) {
        Ok(s) => s,
        Err(_) => {
            return HttpResponse::err_json(
                500,
                "Internal Server Error",
                "ERR_IO",
                "staged prompt-doctor.md is not valid UTF-8",
            );
        }
    };

    let pack_rel = format!("state/{}/incidents/{}", key.name(), inc.incident_id);
    let file_names: Vec<String> = inc.files.iter().map(|f| f.rel.clone()).collect();
    state.invalidate_fleet(&key);

    HttpResponse::ok_json(json!({
        "ok": true,
        "pilot": key.name(),
        "incident_id": inc.incident_id,
        "dir": inc_dir.display().to_string(),
        "pack_rel": pack_rel,
        "prompt_md": prompt_md,
        "witness_firewall_verified": inc.secret_scrub.witness_firewall_verified,
        "home_paths_rewritten": inc.secret_scrub.home_paths_rewritten,
        "files": file_names,
        "incident": inc,
    }))
}

/// Finalize a `/api/heal` HTTP response given the post-heal `Bank::load` outcome (S4-02, frozen v1).
/// Never turns a post-accept reload error into a fake `ERR_GOLDEN_MISMATCH` rejection, and evicts
/// the stale `LiveCache` entry so subsequent evals never serve an outdated `Arc<LiveBank>`.
pub fn finalize_heal_reload(
    cache: &LiveCache,
    pilot: PilotId,
    source: &str,
    loaded_epoch: u64,
    receipt: Receipt,
    reload: SbResult<Bank>,
) -> (u16, &'static str, Value) {
    match reload {
        Ok(bank) => {
            cache.publish_monotonic(pilot, loaded_epoch, bank.snapshot());
            let head = bank.head();
            if receipt.verdict == Verdict::Accepted {
                (
                    200,
                    "OK",
                    json!({
                        "ok": true,
                        "pilot": pilot.name(),
                        "source": source,
                        "source_label": match source {
                            "reference_fix" => "local DOCTOR stand-in",
                            "dot_inbox" => "dot_inbox",
                            _ => "dot_reply",
                        },
                        "gen": head.r#gen,
                        "active": head.active.as_str(),
                        "status": head.status,
                        "receipt": receipt,
                    }),
                )
            } else {
                let err_code = receipt
                    .error_code
                    .map(|c| c.as_str())
                    .unwrap_or("ERR_GOLDEN_MISMATCH");
                (
                    400,
                    "Bad Request",
                    json!({
                        "ok": false,
                        "error_code": err_code,
                        "detail": receipt.diagnostic,
                        "receipt": receipt,
                    }),
                )
            }
        }
        Err(load_err) => {
            cache.evict(pilot);
            let (status, reason) = http_status_for_error(load_err.code);
            (
                status,
                reason,
                json!({
                    "ok": false,
                    "error_code": load_err.code.as_str(),
                    "detail": format!(
                        "heal produced {:?} receipt, but reloading bank failed: {}",
                        receipt.verdict, load_err.detail
                    ),
                    "heal_verdict": receipt.verdict,
                    "receipt": receipt,
                }),
            )
        }
    }
}

fn finalize_heal_reload_key(
    cache: &KeyLiveCache,
    key: &PilotKey,
    source: &str,
    loaded_epoch: u64,
    receipt: Receipt,
    reload: SbResult<BankCore>,
) -> (u16, &'static str, Value) {
    match reload {
        Ok(bank) => {
            cache.publish_monotonic(key, loaded_epoch, bank.snapshot());
            let head = bank.head();
            if receipt.verdict == Verdict::Accepted {
                (
                    200,
                    "OK",
                    json!({
                        "ok": true,
                        "pilot": key.name(),
                        "source": source,
                        "source_label": match source {
                            "reference_fix" => "local DOCTOR stand-in",
                            "dot_inbox" => "dot_inbox",
                            _ => "dot_reply",
                        },
                        "gen": head.r#gen,
                        "active": head.active.as_str(),
                        "status": head.status,
                        "receipt": receipt,
                    }),
                )
            } else {
                let err_code = receipt
                    .error_code
                    .map(|c| c.as_str())
                    .unwrap_or("ERR_GOLDEN_MISMATCH");
                (
                    400,
                    "Bad Request",
                    json!({
                        "ok": false,
                        "error_code": err_code,
                        "detail": receipt.diagnostic,
                        "receipt": receipt,
                    }),
                )
            }
        }
        Err(load_err) => {
            cache.evict(key);
            let (status, reason) = http_status_for_error(load_err.code);
            (
                status,
                reason,
                json!({
                    "ok": false,
                    "error_code": load_err.code.as_str(),
                    "detail": format!(
                        "heal produced {:?} receipt, but reloading bank failed: {}",
                        receipt.verdict, load_err.detail
                    ),
                    "heal_verdict": receipt.verdict,
                    "receipt": receipt,
                }),
            )
        }
    }
}

/// Finalize a `/api/witness` HTTP response given the post-witness `Bank::load` outcome (S4-02, frozen v1).
/// Evicts stale `LiveCache` entry and surfaces the reload error while preserving `witness_report`.
pub fn finalize_witness_reload(
    cache: &LiveCache,
    pilot: PilotId,
    loaded_epoch: u64,
    report: witness::WitnessReport,
    reload: SbResult<Bank>,
) -> (u16, &'static str, Value) {
    match reload {
        Ok(bank) => {
            cache.publish_monotonic(pilot, loaded_epoch, bank.snapshot());
            (
                200,
                "OK",
                json!({
                    "ok": true,
                    "pilot": pilot.name(),
                    "clean": report.clean,
                    "rolled_back": report.rolled_back,
                    "promoted_sha256": report.promoted_sha256,
                    "failed_count": report.failed_count,
                    "class": report.class,
                    "new_gen": report.new_gen,
                }),
            )
        }
        Err(load_err) => {
            cache.evict(pilot);
            let (status, reason) = http_status_for_error(load_err.code);
            (
                status,
                reason,
                json!({
                    "ok": false,
                    "error_code": load_err.code.as_str(),
                    "detail": format!(
                        "witness completed, but reloading bank failed: {}",
                        load_err.detail
                    ),
                    "witness_report": report,
                }),
            )
        }
    }
}

fn finalize_witness_reload_key(
    cache: &KeyLiveCache,
    key: &PilotKey,
    loaded_epoch: u64,
    report: witness::WitnessReport,
    reload: SbResult<BankCore>,
) -> (u16, &'static str, Value) {
    match reload {
        Ok(bank) => {
            cache.publish_monotonic(key, loaded_epoch, bank.snapshot());
            (
                200,
                "OK",
                json!({
                    "ok": true,
                    "pilot": key.name(),
                    "clean": report.clean,
                    "rolled_back": report.rolled_back,
                    "promoted_sha256": report.promoted_sha256,
                    "failed_count": report.failed_count,
                    "class": report.class,
                    "new_gen": report.new_gen,
                }),
            )
        }
        Err(load_err) => {
            cache.evict(key);
            let (status, reason) = http_status_for_error(load_err.code);
            (
                status,
                reason,
                json!({
                    "ok": false,
                    "error_code": load_err.code.as_str(),
                    "detail": format!(
                        "witness completed, but reloading bank failed: {}",
                        load_err.detail
                    ),
                    "witness_report": report,
                }),
            )
        }
    }
}

fn handle_post_heal(payload: &Value, state: &UiState) -> HttpResponse {
    let key = match parse_pilot_key(
        payload.get("pilot").and_then(Value::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };

    // S4-05 + v2: strict explicit `source` in {"reference_fix", "dot_reply", "dot_inbox"} and
    // mutual exclusion rejecting every contradictory field combination.
    let Some(source) = payload.get("source").and_then(Value::as_str) else {
        return HttpResponse::err_json(
            400,
            "Bad Request",
            "ERR_USAGE",
            "missing or non-string 'source' parameter (expected 'reference_fix', 'dot_reply', or 'dot_inbox')",
        );
    };

    match source {
        "reference_fix" => {
            if payload.get("reply").is_some_and(|v| !v.is_null())
                || payload.get("inbox_file").is_some()
                || payload.get("entry_id").is_some()
            {
                return HttpResponse::err_json(
                    400,
                    "Bad Request",
                    "ERR_USAGE",
                    "contradictory parameters: 'reply', 'inbox_file', and 'entry_id' are not allowed when source is 'reference_fix'",
                );
            }
        }
        "dot_reply" => {
            if payload.get("inbox_file").is_some() || payload.get("entry_id").is_some() {
                return HttpResponse::err_json(
                    400,
                    "Bad Request",
                    "ERR_USAGE",
                    "contradictory parameters: 'inbox_file' and 'entry_id' are not allowed when source is 'dot_reply'",
                );
            }
            match payload.get("reply").and_then(Value::as_str) {
                Some(r) if !r.trim().is_empty() => {}
                Some(_) => {
                    return HttpResponse::err_json(
                        400,
                        "Bad Request",
                        "ERR_USAGE",
                        "empty 'reply' markdown for dot_reply heal",
                    );
                }
                None => {
                    return HttpResponse::err_json(
                        400,
                        "Bad Request",
                        "ERR_USAGE",
                        "missing or non-string 'reply' markdown for dot_reply heal",
                    );
                }
            }
        }
        "dot_inbox" => {
            if payload.get("reply").is_some() {
                return HttpResponse::err_json(
                    400,
                    "Bad Request",
                    "ERR_USAGE",
                    "contradictory parameters: 'reply' is not allowed when source is 'dot_inbox'",
                );
            }
            if state.dot_inbox.is_none() {
                return HttpResponse::err_json(
                    400,
                    "Bad Request",
                    "ERR_USAGE",
                    "dot_inbox is not configured (launch specbank ui with --dot-inbox <dir>)",
                );
            }
            match payload.get("inbox_file").and_then(Value::as_str) {
                Some(f) if !f.trim().is_empty() => {}
                _ => {
                    return HttpResponse::err_json(
                        400,
                        "Bad Request",
                        "ERR_USAGE",
                        "missing or non-string 'inbox_file' for dot_inbox heal",
                    );
                }
            }
            if let Some(eid_val) = payload.get("entry_id")
                && !eid_val.is_null()
            {
                match eid_val.as_str() {
                    Some(s) if fsx::is_valid_sha256_hex(s) => {}
                    _ => {
                        return HttpResponse::err_json(
                            400,
                            "Bad Request",
                            "ERR_USAGE",
                            "'entry_id' must be a 64-character lowercase hex digest",
                        );
                    }
                }
            }
        }
        other => {
            return HttpResponse::err_json(
                400,
                "Bad Request",
                "ERR_USAGE",
                format!("unknown heal source '{other}'"),
            );
        }
    }

    if let Err(e) = require_initialized(&state.ctx, &key) {
        return HttpResponse::from_sb_err(e);
    }

    let heal_seed = match fsx::try_random_u64() {
        Ok(s) => s,
        Err(e) => return HttpResponse::from_sb_err(e),
    };

    let receipt = match source {
        "reference_fix" => {
            let bank = match BankCore::load(&state.ctx, &key, state.pilots_dir.as_deref()) {
                Ok(b) => b,
                Err(e) => return HttpResponse::from_sb_err(e),
            };
            let head = bank.head();
            let active_info = match head.banks.get(head.active) {
                Some(info) => info,
                None => {
                    return HttpResponse::err_json(
                        500,
                        "Internal Server Error",
                        "ERR_TAMPERED",
                        "active bank metadata missing in head",
                    );
                }
            };
            let pdir =
                match custom::resolve_pilot_dir(&state.ctx.root, &key, state.pilots_dir.as_deref())
                {
                    Ok(d) => d,
                    Err(e) => return HttpResponse::from_sb_err(e),
                };
            let src_path = pdir.join("slot.c");
            if let Err(e) = fsx::check_no_reparse(&src_path) {
                return HttpResponse::from_sb_err(e);
            }
            let src = match fsx::read_file_bounded(&src_path, 65_536) {
                Ok(b) => b,
                Err(e) => return HttpResponse::from_sb_err(e),
            };
            let binding = Binding {
                spec_sha256: head.spec_sha.clone(),
                abi_h_sha256: abi::abi_h_sha256(),
                base_gen: head.r#gen,
                base_bank: head.active.as_str().to_string(),
                base_wasm_sha256: active_info.wasm_sha256.clone(),
                base_source_sha256: active_info.src_sha256.clone(),
                attempt: head.attempts_used + 1,
                max_attempts: MAX_ATTEMPTS,
            };
            match doctor::heal_for_key(
                &state.ctx,
                &key,
                state.pilots_dir.as_deref(),
                doctor::Candidate { src, binding },
                heal_seed,
                OraclePolicy::default(),
            ) {
                Ok(r) => r,
                Err(e) => return HttpResponse::from_sb_err(e),
            }
        }
        "dot_reply" => {
            let reply = payload
                .get("reply")
                .and_then(Value::as_str)
                .expect("validated dot_reply");
            match doctor::heal_from_dot_for_key(
                &state.ctx,
                &key,
                state.pilots_dir.as_deref(),
                reply,
                heal_seed,
                OraclePolicy::default(),
            ) {
                Ok(r) => r,
                Err(e) => return HttpResponse::from_sb_err(e),
            }
        }
        "dot_inbox" => {
            let inbox_canon = state.dot_inbox.as_deref().expect("validated dot_inbox");
            let inbox_file = payload
                .get("inbox_file")
                .and_then(Value::as_str)
                .expect("validated inbox_file");
            if let Some(file_key) =
                inbox::match_inbox_filename(inbox_file, state.pilots_dir.as_deref())
                && file_key != key
            {
                return HttpResponse::err_json(
                    400,
                    "Bad Request",
                    "ERR_USAGE",
                    format!(
                        "inbox_file '{}' belongs to pilot '{}', not '{}'",
                        inbox_file,
                        file_key.name(),
                        key.name()
                    ),
                );
            }
            let reply_text = match inbox::read_inbox_file_bounded(
                inbox_canon,
                inbox_file,
                inbox::MAX_INBOX_FILE_BYTES,
            ) {
                Ok(s) => s,
                Err(e) => return HttpResponse::from_sb_err(e),
            };
            if let Some(expected_eid) = payload.get("entry_id").and_then(Value::as_str) {
                let actual_eid =
                    inbox::compute_entry_id(inbox_canon, inbox_file, reply_text.as_bytes());
                if !constant_time_eq(expected_eid.as_bytes(), actual_eid.as_bytes()) {
                    return HttpResponse::err_json(
                        409,
                        "Conflict",
                        "ERR_STALE_INCIDENT",
                        "inbox file changed on disk since scan (entry_id TOCTOU mismatch)",
                    );
                }
            }
            match doctor::heal_from_dot_for_key(
                &state.ctx,
                &key,
                state.pilots_dir.as_deref(),
                &reply_text,
                heal_seed,
                OraclePolicy::default(),
            ) {
                Ok(r) => r,
                Err(e) => return HttpResponse::from_sb_err(e),
            }
        }
        _ => unreachable!(),
    };
    state.invalidate_fleet(&key);

    let ep = state.live_banks.current_epoch(&key);
    let reload = BankCore::load(&state.ctx, &key, state.pilots_dir.as_deref());
    match &reload {
        Ok(b) => state.set_last_receipt(
            &key,
            b.head().ledger_seq,
            b.head().ledger_tip.clone(),
            receipt.clone(),
        ),
        Err(_) => {
            if let Some((seq, tip)) = state.current_ledger_cursor(&key) {
                state.set_last_receipt(&key, seq, tip, receipt.clone());
            } else {
                state.clear_last_receipt(&key);
            }
        }
    }
    let reload_snap = reload.as_ref().ok().map(BankCore::snapshot);
    let (status, reason, body) =
        finalize_heal_reload_key(&state.live_banks, &key, source, ep, receipt, reload);
    if let Some(snap) = reload_snap {
        state.refresh_live_fingerprint(&key, &snap);
    } else {
        state.clear_live_fingerprint(&key);
    }
    HttpResponse::json(status, reason, body)
}

fn handle_post_witness(payload: &Value, state: &UiState) -> HttpResponse {
    let key = match parse_pilot_key(
        payload.get("pilot").and_then(Value::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    // S4-15: require valid u64 if present and clamp in u64 BEFORE narrowing to u32.
    let rounds: u32 = match payload.get("rounds") {
        None | Some(Value::Null) => 2000,
        Some(v) => match v.as_u64() {
            Some(r) => r.clamp(1, 20_000) as u32,
            None => {
                return HttpResponse::err_json(
                    400,
                    "Bad Request",
                    "ERR_USAGE",
                    "rounds must be a non-negative integer",
                );
            }
        },
    };

    if let Err(e) = require_initialized(&state.ctx, &key) {
        return HttpResponse::from_sb_err(e);
    }

    let report = match witness::run_for_key(
        &state.ctx,
        &key,
        state.pilots_dir.as_deref(),
        rounds,
        None,
        OraclePolicy::default(),
    ) {
        Ok(r) => r,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    state.invalidate_fleet(&key);
    let ep = state.live_banks.current_epoch(&key);
    let reload = BankCore::load(&state.ctx, &key, state.pilots_dir.as_deref());
    let reload_snap = reload.as_ref().ok().map(BankCore::snapshot);
    let (status, reason, body) =
        finalize_witness_reload_key(&state.live_banks, &key, ep, report, reload);
    if let Some(snap) = reload_snap {
        state.refresh_live_fingerprint(&key, &snap);
    } else {
        state.clear_live_fingerprint(&key);
    }
    HttpResponse::json(status, reason, body)
}

fn handle_post_rollback(payload: &Value, state: &UiState) -> HttpResponse {
    let key = match parse_pilot_key(
        payload.get("pilot").and_then(Value::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    if let Err(e) = require_initialized(&state.ctx, &key) {
        return HttpResponse::from_sb_err(e);
    }
    let lock = match fsx::lock_key(&state.ctx.state, &key) {
        Ok(l) => l,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let mut bank = match BankCore::load_locked(&state.ctx, &key, state.pilots_dir.as_deref(), &lock)
    {
        Ok(b) => b,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let ep = state.live_banks.current_epoch(&key);
    let new_gen = match bank.rollback(&state.ctx, &lock, Actor::Owner, "UI manual rollback") {
        Ok(g) => g,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let snap = bank.snapshot();
    state
        .live_banks
        .publish_monotonic(&key, ep, Arc::clone(&snap));
    state.refresh_live_fingerprint(&key, &snap);
    state.invalidate_fleet(&key);

    HttpResponse::ok_json(json!({
        "ok": true,
        "pilot": key.name(),
        "gen": new_gen,
        "active": bank.head().active.as_str(),
        "status": bank.head().status,
    }))
}

fn handle_post_bench(payload: &Value, state: &UiState) -> HttpResponse {
    let key = match parse_pilot_key(
        payload.get("pilot").and_then(Value::as_str),
        state.pilots_dir.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    let Some(pilot) = key.as_builtin() else {
        return HttpResponse::err_json(
            400,
            "Bad Request",
            "ERR_USAGE",
            "ABBA bench in UI is supported for built-in pilots",
        );
    };
    if let Err(e) = require_initialized(&state.ctx, &key) {
        return HttpResponse::from_sb_err(e);
    }
    // SPEC §7.2: /api/bench runs quick mode only.
    let bench_val = match bench::run(&state.ctx, pilot, false, 1) {
        Ok(v) => v,
        Err(e) => return HttpResponse::from_sb_err(e),
    };
    HttpResponse::ok_json(json!({
        "ok": true,
        "pilot": key.name(),
        "bench": bench_val,
    }))
}
// END_BLOCK_API_HANDLERS
