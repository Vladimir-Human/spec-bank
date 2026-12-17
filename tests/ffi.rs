// START_MODULE_CONTRACT
// Module: M-FFI-TEST (tests/ffi.rs)
// Purpose: Comprehensive Rust integration and adversarial security test suite for SpecBank v2's
//   read-only embedding runtime (`src/runtime.rs`), C-ABI cdylib (`crates/specbank-ffi`,
//   `include/specbank_embed.h`), `Engine::is_ticker_alive()` (`src/exec.rs`), and stdio IPC
//   server (`src/serve.rs`).
// Links: M-RUNTIME, M-FFI, M-SERVE, M-EXEC, R-SDK.read-only-runtime, R-SDK.cabi-soundness,
//   R-SDK.one-snapshot-batch, R-SDK.live-reload-monotonic, R-SDK.node-ipc-parity
// END_MODULE_CONTRACT

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::mem::{align_of, offset_of, size_of};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use specbank::bank::{Bank, Ctx, Status};
use specbank::custom::PilotKey;
use specbank::error::ErrCode;
use specbank::exec::{Engine, Outcome};
use specbank::fsx;
use specbank::ledger::LedgerEntry;
use specbank::pilot::PilotId;
use specbank::runtime::{
    MAX_BATCH_ITEMS, MAX_LAST_ERROR_BYTES, SB_BANK_A, SB_BANK_B, SB_EMBED_ABI_VERSION,
    SB_FLAG_ALLOW_DEGRADED, SB_FLAG_AUTO_RELOAD, SB_FLAG_NO_CANARY, SB_FLAG_WARM, SB_KNOWN_FLAGS,
    SB_OUTCOME_ABI_VIOLATION, SB_OUTCOME_HOST_REJECT, SB_OUTCOME_OK, SB_OUTCOME_SLOT_ERR,
    SB_OUTCOME_TRAP, SB_RC_BAD_ARG, SB_RC_BAD_FORMAT, SB_RC_HOST_ERR, SB_RC_INTEGRITY,
    SB_RC_INVALID_HANDLE, SB_RC_LIMIT, SB_RC_NOT_READY, SB_RC_NULL_PTR, SB_RC_OK, SB_RC_PANIC,
    SB_RC_SPACE, SB_STATUS_DEGRADED, SB_STATUS_DEGRADED_NEEDS_HEAL, SB_STATUS_HEALTHY,
    SB_TRAP_FUEL_EXHAUSTED, SB_TRAP_INT_DIV_BY_ZERO, SB_TRAP_INT_OVERFLOW, SB_TRAP_INTERRUPTED,
    SB_TRAP_MEMORY_OOB, SB_TRAP_NONE, SB_TRAP_OTHER, SB_TRAP_STACK_OVERFLOW, SB_TRAP_UNREACHABLE,
    SlotRuntime, err_code_index, map_sb_error_rc, sanitize_error_msg,
};
use specbank::schema::Actor;
use specbank::serve::{
    SB_OP_CLOSE, SB_OP_EVAL, SB_OP_EVAL_BATCH, SB_OP_HELLO, SB_OP_RELOAD, SB_OP_STATUS,
    SBX_FLAG_REQ, SBX_FLAG_RESP, SBX1_HEADER_LEN, SBX1_MAGIC, serve_binary_io, serve_ndjson_io,
};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let rnd = fsx::random_u64();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = base.join(format!(
                "specbank-ffi-test-{tag}-{pid}-{n}-{nanos:x}-{rnd:016x}"
            ));
            match fs::create_dir(&path) {
                Ok(()) => return TempDir { path },
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create exclusive temp dir {}: {e}", path.display()),
            }
        }
        panic!("failed to acquire exclusive temp dir for tag {tag}");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn init_pilot_state(state_dir: &Path, pilot: PilotId, good: bool) {
    let ctx = Ctx::open(&repo_root(), Some(state_dir)).expect("Ctx::open");
    let bank = Bank::init(&ctx, pilot, good, 0x1234_5678).expect("Bank::init");
    if good {
        assert!(bank.active_info().verified, "good init must be verified");
    }
}

fn build_sbq1(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"SBQ1");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for it in items {
        out.extend_from_slice(&(it.len() as u32).to_le_bytes());
        out.extend_from_slice(it);
    }
    out
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, (u64, u128)> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, (u64, u128)>) {
        if let Ok(entries) = fs::read_dir(cur) {
            for ent in entries.flatten() {
                let p = ent.path();
                let rel = p
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let md = fs::symlink_metadata(&p).unwrap();
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                out.insert(rel, (md.len(), mtime));
                if md.is_dir() {
                    walk(base, &p, out);
                }
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(root, root, &mut map);
    map
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for ent in fs::read_dir(src).expect("read_dir src") {
        let ent = ent.expect("entry");
        let sp = ent.path();
        let dp = dst.join(ent.file_name());
        if ent.file_type().expect("ft").is_dir() {
            copy_dir_recursive(&sp, &dp);
        } else {
            fs::copy(&sp, &dp).expect("copy file");
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct CSbEvalMeta {
    outcome_kind: u32,
    slot_ret: i32,
    out_len: u32,
    trap_kind: u32,
    fuel_used: u64,
    fuel_budget: u64,
    elapsed_ns: u64,
    r#gen: u64,
    ledger_seq: u64,
    bank_pos: u8,
    verified: u8,
    used_warm: u8,
    status: u8,
    err_code: u32,
}

mod native_ffi {
    use super::CSbEvalMeta;
    use std::path::Path;

    pub struct LoadedFfi {
        pub sb_embed_abi_version: unsafe extern "C" fn() -> u32,
        pub sb_open:
            unsafe extern "C" fn(*const u8, usize, *const u8, usize, *const u8, usize) -> u64,
        pub sb_eval: unsafe extern "C" fn(
            u64,
            *const u8,
            usize,
            *const u8,
            usize,
            *mut u8,
            u32,
            u32,
            *mut u32,
            *mut CSbEvalMeta,
        ) -> i32,
        pub sb_eval_batch: unsafe extern "C" fn(
            u64,
            *const u8,
            usize,
            *const u8,
            usize,
            u32,
            *mut u8,
            u32,
            *mut u32,
        ) -> i32,
        pub sb_reload: unsafe extern "C" fn(
            u64,
            *const u8,
            usize,
            u32,
            *mut u64,
            *mut u64,
            *mut u8,
            *mut u8,
        ) -> i32,
        pub sb_status_json:
            unsafe extern "C" fn(u64, *const u8, usize, *mut u8, u32, *mut u32) -> i32,
        pub sb_last_error: unsafe extern "C" fn(*mut u8, u32, *mut u32, *mut u32) -> i32,
        pub sb_close: unsafe extern "C" fn(u64) -> i32,
    }

    #[cfg(windows)]
    pub fn load_dll(path: &Path) -> LoadedFfi {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;

        type HModule = *mut core::ffi::c_void;
        type FarProc = *const core::ffi::c_void;

        unsafe extern "system" {
            fn LoadLibraryW(lp_lib_file_name: *const u16) -> HModule;
            fn GetProcAddress(h_module: HModule, lp_proc_name: *const u8) -> FarProc;
        }

        unsafe fn sym<T>(h: HModule, name: &[u8]) -> T {
            let p = unsafe { GetProcAddress(h, name.as_ptr()) };
            assert!(
                !p.is_null(),
                "missing DLL symbol {:?}",
                std::str::from_utf8(name)
            );
            unsafe { std::mem::transmute_copy(&p) }
        }

        let mut wide: Vec<u16> = OsStr::new(path).encode_wide().collect();
        wide.push(0);
        let h = unsafe { LoadLibraryW(wide.as_ptr()) };
        assert!(!h.is_null(), "LoadLibraryW failed for {}", path.display());
        unsafe {
            LoadedFfi {
                sb_embed_abi_version: sym(h, b"sb_embed_abi_version\0"),
                sb_open: sym(h, b"sb_open\0"),
                sb_eval: sym(h, b"sb_eval\0"),
                sb_eval_batch: sym(h, b"sb_eval_batch\0"),
                sb_reload: sym(h, b"sb_reload\0"),
                sb_status_json: sym(h, b"sb_status_json\0"),
                sb_last_error: sym(h, b"sb_last_error\0"),
                sb_close: sym(h, b"sb_close\0"),
            }
        }
    }

    #[cfg(unix)]
    pub fn load_dll(path: &Path) -> LoadedFfi {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        const RTLD_NOW: core::ffi::c_int = 2;

        #[cfg_attr(target_os = "linux", link(name = "dl"))]
        unsafe extern "C" {
            fn dlopen(
                filename: *const core::ffi::c_char,
                flag: core::ffi::c_int,
            ) -> *mut core::ffi::c_void;
            fn dlsym(
                handle: *mut core::ffi::c_void,
                symbol: *const core::ffi::c_char,
            ) -> *mut core::ffi::c_void;
            fn dlerror() -> *const core::ffi::c_char;
        }

        unsafe fn sym<T>(h: *mut core::ffi::c_void, name: &[u8]) -> T {
            let p = unsafe { dlsym(h, name.as_ptr().cast()) };
            assert!(
                !p.is_null(),
                "missing shared lib symbol {:?}",
                std::str::from_utf8(name)
            );
            unsafe { std::mem::transmute_copy(&p) }
        }

        let cpath = CString::new(path.as_os_str().as_bytes()).expect("valid C path");
        let h = unsafe { dlopen(cpath.as_ptr(), RTLD_NOW) };
        if h.is_null() {
            let err_ptr = unsafe { dlerror() };
            let err_msg = if err_ptr.is_null() {
                "unknown dlopen error".to_string()
            } else {
                unsafe { std::ffi::CStr::from_ptr(err_ptr) }
                    .to_string_lossy()
                    .into_owned()
            };
            panic!("dlopen failed for {}: {err_msg}", path.display());
        }
        unsafe {
            LoadedFfi {
                sb_embed_abi_version: sym(h, b"sb_embed_abi_version\0"),
                sb_open: sym(h, b"sb_open\0"),
                sb_eval: sym(h, b"sb_eval\0"),
                sb_eval_batch: sym(h, b"sb_eval_batch\0"),
                sb_reload: sym(h, b"sb_reload\0"),
                sb_status_json: sym(h, b"sb_status_json\0"),
                sb_last_error: sym(h, b"sb_last_error\0"),
                sb_close: sym(h, b"sb_close\0"),
            }
        }
    }
}

fn derive_profile_dir_from_exe(exe: &Path) -> Option<PathBuf> {
    let dir = exe.parent()?;
    // Classic Cargo layout: <profile_dir>/deps/<test_exe>
    if dir.file_name().and_then(|n| n.to_str()) == Some("deps") {
        return dir.parent().map(Path::to_path_buf);
    }
    // Cargo 1.97+ fine-grained build-dir layout:
    // <profile_dir>/build/<pkg>/<hash>/out/<test_exe>
    if dir.file_name().and_then(|n| n.to_str()) == Some("out") {
        for anc in dir.ancestors().skip(1) {
            if anc.file_name().and_then(|n| n.to_str()) == Some("build")
                && let Some(profile_dir) = anc.parent()
            {
                return Some(profile_dir.to_path_buf());
            }
        }
    }
    Some(dir.to_path_buf())
}

fn locate_ffi_dll() -> PathBuf {
    #[cfg(windows)]
    let lib_name = "specbank_ffi.dll";
    #[cfg(target_os = "macos")]
    let lib_name = "libspecbank_ffi.dylib";
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let lib_name = "libspecbank_ffi.so";

    let profile_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| derive_profile_dir_from_exe(&exe))
        .unwrap_or_else(|| {
            let target_dir = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| repo_root().join("target"));
            let profile = if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            };
            target_dir.join(profile)
        });

    let cand = profile_dir.join(lib_name);
    if cand.is_file() {
        return cand;
    }
    let build_hint = if cfg!(debug_assertions) {
        "cargo build --workspace"
    } else {
        "cargo build --workspace --release"
    };
    panic!(
        "{lib_name} not built for current profile at {}; run `{build_hint}` first",
        cand.display()
    );
}

// START_BLOCK_TESTS

#[test]
fn ffi_embed_header_and_meta_layout_exact() {
    // 1. Exact SbEvalMeta layout assertions
    assert_eq!(size_of::<CSbEvalMeta>(), 64);
    assert_eq!(align_of::<CSbEvalMeta>(), 8);
    assert_eq!(offset_of!(CSbEvalMeta, outcome_kind), 0);
    assert_eq!(offset_of!(CSbEvalMeta, slot_ret), 4);
    assert_eq!(offset_of!(CSbEvalMeta, out_len), 8);
    assert_eq!(offset_of!(CSbEvalMeta, trap_kind), 12);
    assert_eq!(offset_of!(CSbEvalMeta, fuel_used), 16);
    assert_eq!(offset_of!(CSbEvalMeta, fuel_budget), 24);
    assert_eq!(offset_of!(CSbEvalMeta, elapsed_ns), 32);
    assert_eq!(offset_of!(CSbEvalMeta, r#gen), 40);
    assert_eq!(offset_of!(CSbEvalMeta, ledger_seq), 48);
    assert_eq!(offset_of!(CSbEvalMeta, bank_pos), 56);
    assert_eq!(offset_of!(CSbEvalMeta, verified), 57);
    assert_eq!(offset_of!(CSbEvalMeta, used_warm), 58);
    assert_eq!(offset_of!(CSbEvalMeta, status), 59);
    assert_eq!(offset_of!(CSbEvalMeta, err_code), 60);

    // 2. Cross-check include/specbank_embed.h against Rust constants by binding each #define NAME -> VALUE (V2-S1-13)
    let header = fs::read_to_string(repo_root().join("include").join("specbank_embed.h"))
        .expect("read include/specbank_embed.h");
    let mut defines = BTreeMap::<String, String>::new();
    for raw_line in header.lines() {
        let without_comment = raw_line.split("/*").next().unwrap_or(raw_line).trim();
        let Some(rest) = without_comment.strip_prefix("#define") else {
            continue;
        };
        let rest = rest.trim_start();
        let mut parts = rest.splitn(2, char::is_whitespace);
        let Some(name) = parts.next() else { continue };
        let Some(val) = parts.next() else { continue };
        defines.insert(name.to_string(), val.trim().to_string());
    }
    for (macro_name, expected_token) in [
        ("SB_EMBED_ABI_VERSION", format!("{}u", SB_EMBED_ABI_VERSION)),
        ("SB_RC_OK", format!("{SB_RC_OK}")),
        ("SB_RC_NULL_PTR", format!("({SB_RC_NULL_PTR})")),
        ("SB_RC_INVALID_HANDLE", format!("({SB_RC_INVALID_HANDLE})")),
        ("SB_RC_SPACE", format!("({SB_RC_SPACE})")),
        ("SB_RC_BAD_FORMAT", format!("({SB_RC_BAD_FORMAT})")),
        ("SB_RC_LIMIT", format!("({SB_RC_LIMIT})")),
        ("SB_RC_BAD_ARG", format!("({SB_RC_BAD_ARG})")),
        ("SB_RC_NOT_READY", format!("({SB_RC_NOT_READY})")),
        ("SB_RC_INTEGRITY", format!("({SB_RC_INTEGRITY})")),
        ("SB_RC_HOST_ERR", format!("({SB_RC_HOST_ERR})")),
        ("SB_RC_PANIC", format!("({SB_RC_PANIC})")),
        ("SB_KNOWN_FLAGS", format!("0x{:02X}u", SB_KNOWN_FLAGS)),
        ("SB_OUTCOME_OK", format!("{SB_OUTCOME_OK}u")),
        ("SB_OUTCOME_SLOT_ERR", format!("{SB_OUTCOME_SLOT_ERR}u")),
        ("SB_OUTCOME_TRAP", format!("{SB_OUTCOME_TRAP}u")),
        (
            "SB_OUTCOME_ABI_VIOLATION",
            format!("{SB_OUTCOME_ABI_VIOLATION}u"),
        ),
        (
            "SB_OUTCOME_HOST_REJECT",
            format!("{SB_OUTCOME_HOST_REJECT}u"),
        ),
        ("SB_TRAP_NONE", format!("{SB_TRAP_NONE}u")),
        (
            "SB_TRAP_FUEL_EXHAUSTED",
            format!("{SB_TRAP_FUEL_EXHAUSTED}u"),
        ),
        ("SB_TRAP_MEMORY_OOB", format!("{SB_TRAP_MEMORY_OOB}u")),
        (
            "SB_TRAP_INT_DIV_BY_ZERO",
            format!("{SB_TRAP_INT_DIV_BY_ZERO}u"),
        ),
        ("SB_TRAP_INT_OVERFLOW", format!("{SB_TRAP_INT_OVERFLOW}u")),
        ("SB_TRAP_UNREACHABLE", format!("{SB_TRAP_UNREACHABLE}u")),
        (
            "SB_TRAP_STACK_OVERFLOW",
            format!("{SB_TRAP_STACK_OVERFLOW}u"),
        ),
        ("SB_TRAP_INTERRUPTED", format!("{SB_TRAP_INTERRUPTED}u")),
        ("SB_TRAP_OTHER", format!("{SB_TRAP_OTHER}u")),
        ("SB_BANK_A", format!("{SB_BANK_A}u")),
        ("SB_BANK_B", format!("{SB_BANK_B}u")),
        ("SB_STATUS_HEALTHY", format!("{SB_STATUS_HEALTHY}u")),
        ("SB_STATUS_DEGRADED", format!("{SB_STATUS_DEGRADED}u")),
        (
            "SB_STATUS_DEGRADED_NEEDS_HEAL",
            format!("{SB_STATUS_DEGRADED_NEEDS_HEAL}u"),
        ),
    ] {
        assert_eq!(
            defines.get(macro_name).map(String::as_str),
            Some(expected_token.as_str()),
            "header macro {macro_name} value mismatch"
        );
    }
    assert!(
        !header.contains("sb_free"),
        "header MUST NOT export sb_free"
    );

    // 3. Static safety checks on crates/specbank-ffi/src/lib.rs
    let ffi_src = fs::read_to_string(
        repo_root()
            .join("crates")
            .join("specbank-ffi")
            .join("src")
            .join("lib.rs"),
    )
    .expect("read ffi lib.rs");
    assert!(ffi_src.contains("cfg(panic = \"abort\")"));
    assert!(ffi_src.contains("compile_error!"));
    assert!(ffi_src.contains("std::mem::forget(payload)"));
    assert!(ffi_src.contains("GetModuleHandleExW"));
    assert!(!ffi_src.contains("fn sb_free"));
}

#[test]
fn runtime_readonly_zero_writes_no_lock_no_clang_and_ticker_alive() {
    // Engine ticker heartbeat watchdog check (bounded monotonic poll up to 2s)
    let eng = Engine::new().expect("Engine::new");
    assert!(eng.is_ticker_alive());
    let hb0 = eng.ticker_heartbeat();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut hb1 = hb0;
    while hb1 <= hb0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        hb1 = eng.ticker_heartbeat();
    }
    assert!(
        eng.is_ticker_alive(),
        "ticker thread must remain alive (hb0={hb0}, hb1={hb1})"
    );
    assert!(
        hb1 > hb0,
        "ticker heartbeat must advance within 2s (hb0={hb0}, hb1={hb1}, alive={})",
        eng.is_ticker_alive()
    );

    let tmp = TempDir::new("readonly");
    let state_dir = tmp.path.join("state");
    init_pilot_state(&state_dir, PilotId::RuPriceNormalizer, true);

    // Delete .lock to prove read-only runtime NEVER creates .lock
    let lock_file = state_dir.join("ru-price-normalizer").join(".lock");
    if lock_file.exists() {
        fs::remove_file(&lock_file).expect("remove .lock");
    }

    let before = snapshot_tree(&state_dir);
    let rt = SlotRuntime::open_readonly(&repo_root(), Some(&state_dir), None)
        .expect("SlotRuntime::open_readonly");
    assert!(
        rt.ctx().toolchain.is_none(),
        "read-only ctx MUST NOT probe clang"
    );

    let key = PilotKey::Builtin(PilotId::RuPriceNormalizer);
    let (snap, outcome, stats, used_warm) = rt
        .eval_one(
            &key,
            "Молоко 1\u{202f}299,90 ₽ / 450 г (было 1 599 ₽)".as_bytes(),
            0,
        )
        .expect("eval_one");
    assert!(!used_warm);
    assert!(snap.verified);
    assert_eq!(snap.r#gen, 1);
    assert!(stats.fuel_used > 0);
    let Outcome::Ok(bytes) = outcome else {
        panic!("expected Ok, got {outcome:?}");
    };
    assert_eq!(bytes.len(), 48);

    let _ = rt.reload(&key, false).expect("fast reload");
    let _ = rt.reload(&key, true).expect("force reload");
    let st = rt.status_json(&key).expect("status_json");
    assert!(
        std::str::from_utf8(&st)
            .unwrap()
            .contains("\"verified\":true")
    );

    let after = snapshot_tree(&state_dir);
    assert_eq!(
        before, after,
        "SlotRuntime MUST NOT write or create any file in state/"
    );
    assert!(!lock_file.exists(), "SlotRuntime MUST NOT recreate .lock");

    // Missing head.json -> MUST fail closed (recovery_required -> SB_RC_INTEGRITY) and NEVER repair
    let head_file = state_dir.join("ru-price-normalizer").join("head.json");
    fs::remove_file(&head_file).expect("remove head.json");
    let err = rt
        .reload(&key, true)
        .err()
        .expect("missing head must fail closed");
    assert_eq!(map_sb_error_rc(&err), SB_RC_INTEGRITY);
    assert!(
        !head_file.exists(),
        "read-only reload MUST NOT auto-repair head.json"
    );
}

#[test]
fn runtime_admission_degraded_gate_and_allow_degraded_forces_f_mode() {
    let tmp = TempDir::new("degraded");
    let state_dir = tmp.path.join("state");
    init_pilot_state(&state_dir, PilotId::RuPriceNormalizer, false);

    let rt =
        SlotRuntime::open_readonly(&repo_root(), Some(&state_dir), None).expect("open_readonly");
    let key = PilotKey::Builtin(PilotId::RuPriceNormalizer);

    // Default flags=0 rejects DEGRADED/unverified bank with SB_RC_NOT_READY
    let err = rt
        .eval_one(&key, "Молоко 100 ₽".as_bytes(), 0)
        .expect_err("faulty bank must fail closed by default");
    assert_eq!(map_sb_error_rc(&err), SB_RC_NOT_READY);

    let sbq = build_sbq1(&["Молоко 100 ₽".as_bytes(), "Хлеб 50 ₽".as_bytes()]);
    let berr = rt
        .eval_batch(&key, &sbq, SB_FLAG_WARM)
        .expect_err("faulty bank batch must fail closed by default");
    assert_eq!(map_sb_error_rc(&berr), SB_RC_NOT_READY);

    // Opt-in SB_FLAG_ALLOW_DEGRADED succeeds in F-mode; SB_FLAG_WARM MUST still force used_warm == 0
    let (snap, outcome, _stats, used_warm) = rt
        .eval_one(&key, "Молоко 100 ₽".as_bytes(), SB_FLAG_ALLOW_DEGRADED)
        .expect("allow_degraded eval_one");
    assert!(!snap.verified);
    assert!(!used_warm);
    assert_ne!(snap.status, Status::Healthy);
    assert!(matches!(outcome, Outcome::Ok(_)));

    let sbr1 = rt
        .eval_batch(&key, &sbq, SB_FLAG_ALLOW_DEGRADED | SB_FLAG_WARM)
        .expect("allow_degraded eval_batch");
    assert_eq!(&sbr1[0..4], b"SBR1");
    assert_eq!(sbr1[13], 0, "verified byte must be 0");
    assert_eq!(
        sbr1[14], 0,
        "unverified bank MUST force used_warm = 0 even with SB_FLAG_WARM"
    );
}

#[test]
fn runtime_one_snapshot_batch_parity_and_caps() {
    let tmp = TempDir::new("batch");
    let state_dir = tmp.path.join("state");
    init_pilot_state(&state_dir, PilotId::RuPriceNormalizer, true);

    let rt =
        SlotRuntime::open_readonly(&repo_root(), Some(&state_dir), None).expect("open_readonly");
    let key = PilotKey::Builtin(PilotId::RuPriceNormalizer);

    let oversize = vec![b'a'; 131_073];
    let items: [&[u8]; 4] = [
        "Молоко 1\u{202f}299,90 ₽ / 450 г (было 1 599 ₽)".as_bytes(),
        b"",
        b"bad price",
        oversize.as_slice(),
    ];
    let sbq = build_sbq1(&items);

    let sbr_f = rt.eval_batch(&key, &sbq, 0).expect("F-mode batch");
    let sbr_w = rt
        .eval_batch(&key, &sbq, SB_FLAG_WARM)
        .expect("W-mode batch");
    assert_eq!(&sbr_f[0..4], b"SBR1");
    assert_eq!(&sbr_w[0..4], b"SBR1");
    assert_eq!(u32::from_le_bytes(sbr_f[8..12].try_into().unwrap()), 4);
    assert_eq!(sbr_f[12], SB_BANK_A);
    assert_eq!(sbr_f[13], 1);
    assert_eq!(sbr_f[14], 0);
    assert_eq!(sbr_w[14], 1);
    assert_eq!(
        &sbr_f[32..96],
        &sbr_w[32..96],
        "wasm_sha + spec_sha must match"
    );

    // Verify item 0=Ok(48), item 1=SlotErr, item 2=SlotErr, item 3=HostReject and exact parity F vs W
    let mut off_f = 96usize;
    let mut off_w = 96usize;
    let expected_kinds = [
        SB_OUTCOME_OK,
        SB_OUTCOME_SLOT_ERR,
        SB_OUTCOME_SLOT_ERR,
        SB_OUTCOME_HOST_REJECT,
    ];
    for (idx, &want_kind) in expected_kinds.iter().enumerate() {
        let kf = u32::from_le_bytes(sbr_f[off_f..off_f + 4].try_into().unwrap());
        let kw = u32::from_le_bytes(sbr_w[off_w..off_w + 4].try_into().unwrap());
        assert_eq!(kf, want_kind, "item {idx} F kind");
        assert_eq!(kw, want_kind, "item {idx} W kind");
        let rf = i32::from_le_bytes(sbr_f[off_f + 4..off_f + 8].try_into().unwrap());
        let rw = i32::from_le_bytes(sbr_w[off_w + 4..off_w + 8].try_into().unwrap());
        assert_eq!(rf, rw, "item {idx} slot_ret");
        let lf = u32::from_le_bytes(sbr_f[off_f + 8..off_f + 12].try_into().unwrap()) as usize;
        let lw = u32::from_le_bytes(sbr_w[off_w + 8..off_w + 12].try_into().unwrap()) as usize;
        assert_eq!(lf, lw);
        off_f += 40;
        off_w += 40;
        assert_eq!(&sbr_f[off_f..off_f + lf], &sbr_w[off_w..off_w + lw]);
        off_f += lf;
        off_w += lw;
    }
    assert_eq!(off_f, sbr_f.len());
    assert_eq!(off_w, sbr_w.len());

    // Malformed SBQ1 red-checks
    assert_eq!(
        map_sb_error_rc(
            &rt.eval_batch(&key, b"NOPE\0\0\0\0\x01\0\0\0\0\0\0\0", 0)
                .unwrap_err()
        ),
        SB_RC_BAD_FORMAT
    );
    assert_eq!(
        map_sb_error_rc(
            &rt.eval_batch(&key, b"SBQ1\x01\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0", 0)
                .unwrap_err()
        ),
        SB_RC_BAD_FORMAT
    );
    assert_eq!(
        map_sb_error_rc(
            &rt.eval_batch(&key, b"SBQ1\0\0\0\0\0\0\0\0\0\0\0\0", 0)
                .unwrap_err()
        ),
        SB_RC_BAD_FORMAT
    );
    // count = MAX_BATCH_ITEMS + 1 -> SB_RC_LIMIT
    let mut over_count = Vec::new();
    over_count.extend_from_slice(b"SBQ1");
    over_count.extend_from_slice(&0u32.to_le_bytes());
    over_count.extend_from_slice(&((MAX_BATCH_ITEMS as u32) + 1).to_le_bytes());
    over_count.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        map_sb_error_rc(&rt.eval_batch(&key, &over_count, 0).unwrap_err()),
        SB_RC_LIMIT
    );

    // Trailing garbage byte -> SB_RC_BAD_FORMAT
    let mut trailing = sbq.clone();
    trailing.push(0xAA);
    assert_eq!(
        map_sb_error_rc(&rt.eval_batch(&key, &trailing, 0).unwrap_err()),
        SB_RC_BAD_FORMAT
    );
}

#[test]
fn runtime_live_reload_monotonic_and_tamper_eviction() {
    let tmp = TempDir::new("reload");
    let state_dir = tmp.path.join("state");
    let gen1_backup = tmp.path.join("state_gen1_backup");
    init_pilot_state(&state_dir, PilotId::RuPriceNormalizer, true);
    copy_dir_recursive(&state_dir, &gen1_backup);

    let rt =
        SlotRuntime::open_readonly(&repo_root(), Some(&state_dir), None).expect("open_readonly");
    let key = PilotKey::Builtin(PilotId::RuPriceNormalizer);

    let r1 = rt.reload(&key, false).expect("initial reload");
    assert!(r1.updated());
    assert_eq!(r1.snapshot().r#gen, 1);
    assert!(r1.snapshot().verified);

    // Fast path unchanged
    let r1_again = rt.reload(&key, false).expect("fast unchanged");
    assert!(!r1_again.updated());

    // OWNER faults Bank B -> gen=2, bank=B, verified=false -> admission revoked!
    let owner_ctx = Ctx::open(&repo_root(), Some(&state_dir)).expect("owner ctx");
    {
        let lock = fsx::lock_pilot(&owner_ctx.state, PilotId::RuPriceNormalizer).expect("lock");
        let mut bank =
            Bank::load_locked(&owner_ctx, PilotId::RuPriceNormalizer, &lock).expect("load_locked");
        bank.fault(&owner_ctx, &lock).expect("Bank::fault");
    }

    let r2 = rt.reload(&key, false).expect("reload after fault");
    assert!(r2.updated());
    assert_eq!(r2.snapshot().r#gen, 2);
    assert_eq!(r2.snapshot().active_pos, specbank::bank::BankPos::B);
    assert!(!r2.snapshot().verified);
    assert_eq!(
        map_sb_error_rc(&rt.eval_one(&key, "Молоко 100 ₽".as_bytes(), 0).unwrap_err()),
        SB_RC_NOT_READY
    );

    // OWNER rolls back to Bank A -> gen=3, bank=A, verified=true -> admission restored!
    {
        let lock = fsx::lock_pilot(&owner_ctx.state, PilotId::RuPriceNormalizer).expect("lock");
        let mut bank =
            Bank::load_locked(&owner_ctx, PilotId::RuPriceNormalizer, &lock).expect("load_locked");
        bank.rollback(&owner_ctx, &lock, Actor::Owner, "restore A")
            .expect("Bank::rollback");
    }
    let r3 = rt.reload(&key, false).expect("reload after rollback");
    assert!(r3.updated());
    assert_eq!(r3.snapshot().r#gen, 3);
    assert!(r3.snapshot().verified);

    // Same-gen witness_hit with higher ledger_seq revokes admission!
    {
        let lock = fsx::lock_pilot(&owner_ctx.state, PilotId::RuPriceNormalizer).expect("lock");
        let mut bank =
            Bank::load_locked(&owner_ctx, PilotId::RuPriceNormalizer, &lock).expect("load_locked");
        let entry = LedgerEntry {
            v: 1,
            seq: 0,
            ts: String::new(),
            pilot: PilotId::RuPriceNormalizer,
            event: "witness_hit".to_string(),
            actor: Actor::Witness,
            r#gen: bank.head().r#gen,
            active: bank.head().active,
            a_sha: None,
            b_sha: None,
            cand_sha: Some(bank.active_info().wasm_sha256.clone()),
            spec_sha: bank.head().spec_sha.clone(),
            attempt: 0,
            gates: None,
            seed: None,
            receipt: None,
            promoted_count: bank.head().promoted_count,
            hidden_commit: None,
            detail: "simulated witness hit".to_string(),
            prev: String::new(),
        };
        bank.record(&owner_ctx, &lock, entry)
            .expect("record witness_hit");
    }
    let r3_hit = rt
        .reload(&key, false)
        .expect("reload after same-gen witness_hit");
    assert!(r3_hit.updated());
    assert_eq!(r3_hit.snapshot().r#gen, 3);
    assert!(r3_hit.snapshot().ledger_seq > r3.snapshot().ledger_seq);
    assert!(
        !r3_hit.snapshot().verified,
        "same-gen witness_hit MUST revoke admission"
    );
    assert_eq!(
        map_sb_error_rc(&rt.eval_one(&key, "Молоко 100 ₽".as_bytes(), 0).unwrap_err()),
        SB_RC_NOT_READY
    );

    // Rollback regression red-check: overwrite state/ back to gen=1 -> MUST fail closed SB_RC_INTEGRITY!
    fs::remove_dir_all(&state_dir).unwrap();
    copy_dir_recursive(&gen1_backup, &state_dir);
    let reg_err = rt
        .reload(&key, true)
        .err()
        .expect("gen regression must fail closed");
    assert_eq!(map_sb_error_rc(&reg_err), SB_RC_INTEGRITY);
    // Cache must be evicted -> eval_one without auto-reload also fails closed!
    let after_evict = rt.eval_one(&key, "Молоко 100 ₽".as_bytes(), 0).unwrap_err();
    assert_eq!(map_sb_error_rc(&after_evict), SB_RC_INTEGRITY);

    // Fresh runtime + SB_FLAG_AUTO_RELOAD tamper fail-closed + eviction test (Tightening #1)
    let rt2 = SlotRuntime::open_readonly(&repo_root(), Some(&state_dir), None).expect("rt2");
    assert!(rt2.eval_one(&key, "Молоко 100 ₽".as_bytes(), 0).is_ok());

    let banks_dir = state_dir.join("ru-price-normalizer").join("banks");
    let wasm_path = fs::read_dir(&banks_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("wasm"))
        .expect("wasm file");
    let mut raw = fs::read(&wasm_path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;
    fs::write(&wasm_path, &raw).unwrap();
    let head_path = state_dir.join("ru-price-normalizer").join("head.json");
    let mut hb = fs::read(&head_path).unwrap();
    hb.push(b' ');
    fs::write(&head_path, &hb).unwrap();

    let tamper_err = rt2
        .eval_one(&key, "Молоко 100 ₽".as_bytes(), SB_FLAG_AUTO_RELOAD)
        .unwrap_err();
    assert_eq!(map_sb_error_rc(&tamper_err), SB_RC_INTEGRITY);
    // Subsequent call WITHOUT SB_FLAG_AUTO_RELOAD MUST NOT serve stale cached Arc!
    let evicted_err = rt2
        .eval_one(&key, "Молоко 100 ₽".as_bytes(), 0)
        .unwrap_err();
    assert_eq!(map_sb_error_rc(&evicted_err), SB_RC_INTEGRITY);

    // Junction / symlink rejection on state/
    {
        let junc_parent = tmp.path.join("junc_wrap");
        fs::create_dir_all(&junc_parent).unwrap();
        let junc_path = junc_parent.join("state_link");
        #[cfg(windows)]
        {
            let status = Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(&junc_path)
                .arg(&gen1_backup)
                .status()
                .expect("mklink /J");
            assert!(status.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&gen1_backup, &junc_path).expect("unix symlink");
        }
        let jerr = SlotRuntime::open_readonly(&repo_root(), Some(&junc_path), None)
            .err()
            .expect("junction/symlink state dir MUST be rejected");
        assert_eq!(jerr.code, ErrCode::ErrReparsePoint);
        assert_eq!(map_sb_error_rc(&jerr), SB_RC_INTEGRITY);
        #[cfg(windows)]
        let _ = fs::remove_dir(&junc_path);
        #[cfg(not(windows))]
        let _ = fs::remove_file(&junc_path);
    }
}

#[test]
fn ffi_dll_cabi_soundness_overlap_limits_and_sanitized_errors() {
    let dll_path = locate_ffi_dll();
    let dll = native_ffi::load_dll(&dll_path);
    assert_eq!(
        unsafe { (dll.sb_embed_abi_version)() },
        SB_EMBED_ABI_VERSION
    );

    let tmp = TempDir::new("dll");
    let state_dir = tmp.path.join("state");
    init_pilot_state(&state_dir, PilotId::RuPriceNormalizer, true);
    init_pilot_state(&state_dir, PilotId::RuTextHygiene, true);

    let root_s = repo_root().to_string_lossy().into_owned();
    let state_s = state_dir.to_string_lossy().into_owned();

    // 1. Reject UNC, device prefixes, embedded NUL, and nonexistent home path in sb_open +
    //    verify non-empty, accurately coded, sanitized sb_last_error diagnostics.
    let usage_code = err_code_index(ErrCode::ErrUsage);
    let io_code = err_code_index(ErrCode::ErrIo);
    assert_ne!(usage_code, 0, "ErrUsage must map to a non-zero err_code");
    assert_ne!(io_code, 0, "ErrIo must map to a non-zero err_code");

    #[cfg(windows)]
    let missing_home: &[u8] = b"C:\\Users\\alice\\sb-missing-root-probe";
    #[cfg(not(windows))]
    let missing_home: &[u8] = b"/home/alice/sb-missing-root-probe";

    for (label, bad, expected_ecode, forbidden_markers) in [
        (
            "unc",
            &b"\\\\server\\share\\x"[..],
            usage_code,
            &["server", "share"][..],
        ),
        (
            "verbatim-win32",
            &b"\\\\?\\C:\\Users\\alice\\secret"[..],
            usage_code,
            &["C:\\Users\\alice", "alice"][..],
        ),
        (
            "device-pipe",
            &b"\\\\.\\pipe\\test"[..],
            usage_code,
            &["pipe"][..],
        ),
        (
            "embedded-nul",
            &b"C:\\Users\\alice\\foo\0bar"[..],
            0u32, // transport-level read_utf8_arg rejection sets ecode=0
            &["C:\\Users\\alice", "alice"][..],
        ),
        (
            "missing-home-path",
            missing_home,
            io_code,
            &["C:\\Users\\alice", "/home/alice", "alice"][..],
        ),
    ] {
        let h_bad = unsafe {
            (dll.sb_open)(
                bad.as_ptr(),
                bad.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            )
        };
        assert_eq!(h_bad, 0, "sb_open must reject {label}");
        let mut ebuf = [0u8; MAX_LAST_ERROR_BYTES];
        let mut ewritten = 0u32;
        let mut ecode = u32::MAX;
        let erc = unsafe {
            (dll.sb_last_error)(
                ebuf.as_mut_ptr(),
                ebuf.len() as u32,
                &mut ewritten,
                &mut ecode,
            )
        };
        assert_eq!(erc, SB_RC_OK, "sb_last_error failed for {label}");
        assert!(
            ewritten > 0 && (ewritten as usize) <= MAX_LAST_ERROR_BYTES,
            "expected non-empty bounded diagnostic for {label}, got ewritten={ewritten}"
        );
        assert_eq!(ecode, expected_ecode, "unexpected err_code for {label}");
        let emsg = std::str::from_utf8(&ebuf[..ewritten as usize]).unwrap();
        for marker in forbidden_markers {
            assert!(
                !emsg.contains(marker),
                "raw path marker {marker:?} leaked for {label}: {emsg}"
            );
        }
        if label == "embedded-nul" {
            assert!(
                emsg.contains("NUL"),
                "expected NUL diagnostic for {label}, got: {emsg}"
            );
        } else {
            assert_ne!(
                ecode, 0,
                "SbError rejection {label} must report a non-zero err_code"
            );
        }
        if label == "missing-home-path" {
            assert!(
                emsg.contains("<HOME>"),
                "expected <HOME> home-dir rewrite for {label}, got: {emsg}"
            );
        }
    }

    // Also unit-test sanitize_error_msg directly for Windows/POSIX home rewrite, secret redaction, and 512 B UTF-8 cap
    let s1 = sanitize_error_msg("failed at C:\\Users\\alice\\secret\\file.txt");
    assert!(s1.contains("<HOME>\\secret\\file.txt") && !s1.contains("alice"));
    let s1_linux = sanitize_error_msg("failed at /home/runner/spec-bank/head.json");
    assert!(
        s1_linux.contains("<HOME>/spec-bank/head.json") && !s1_linux.contains("runner"),
        "linux home rewrite failed: {s1_linux}"
    );
    let s1_mac = sanitize_error_msg("failed at /Users/alice/proj/head.json");
    assert!(
        s1_mac.contains("<HOME>/proj/head.json") && !s1_mac.contains("alice"),
        "macos home rewrite failed: {s1_mac}"
    );
    let syn_tok = ["token ghp", "_1234567890abcdef leaked"].concat();
    let s2 = sanitize_error_msg(&syn_tok);
    assert_eq!(s2, "redacted host error");
    let s3 = sanitize_error_msg(&"Ж".repeat(400));
    assert!(s3.len() <= MAX_LAST_ERROR_BYTES);
    assert!(std::str::from_utf8(s3.as_bytes()).is_ok());

    // 2. Open valid handle and test all C-ABI exports + overlap + alignment + size-probe
    let h = unsafe {
        (dll.sb_open)(
            root_s.as_ptr(),
            root_s.len(),
            state_s.as_ptr(),
            state_s.len(),
            std::ptr::null(),
            0,
        )
    };
    assert_ne!(h, 0);

    let pilot = b"ru-price-normalizer";
    let inp = "Молоко 1\u{202f}299,90 ₽ / 450 г (было 1 599 ₽)".as_bytes();
    let mut written = 0u32;
    let mut meta = CSbEvalMeta::default();

    // Size probe: out_buf == NULL, out_cap == 0 -> SB_RC_SPACE + written == 48 + meta.out_len == 48
    let rc_probe = unsafe {
        (dll.sb_eval)(
            h,
            pilot.as_ptr(),
            pilot.len(),
            inp.as_ptr(),
            inp.len(),
            std::ptr::null_mut(),
            0,
            0,
            &mut written,
            &mut meta,
        )
    };
    assert_eq!(rc_probe, SB_RC_SPACE);
    assert_eq!(written, 48);
    assert_eq!(meta.out_len, 48);

    // Exact 48 B buffer -> SB_RC_OK
    let mut out48 = [0u8; 48];
    let rc_ok = unsafe {
        (dll.sb_eval)(
            h,
            pilot.as_ptr(),
            pilot.len(),
            inp.as_ptr(),
            inp.len(),
            out48.as_mut_ptr(),
            48,
            0,
            &mut written,
            &mut meta,
        )
    };
    assert_eq!(rc_ok, SB_RC_OK);
    assert_eq!(written, 48);
    assert_eq!(meta.outcome_kind, SB_OUTCOME_OK);
    assert_eq!(meta.slot_ret, 48);
    assert_eq!(meta.r#gen, 1);
    assert_eq!(meta.bank_pos, SB_BANK_A);
    assert_eq!(meta.verified, 1);
    assert_eq!(meta.used_warm, 0);

    // Input-equals-output buffer (in_ptr == out_buf): SAFE because eval runs before writing out_buf!
    let mut shared_io = [0u8; 128];
    shared_io[..inp.len()].copy_from_slice(inp);
    let rc_alias = unsafe {
        (dll.sb_eval)(
            h,
            pilot.as_ptr(),
            pilot.len(),
            shared_io.as_ptr(),
            inp.len(),
            shared_io.as_mut_ptr(),
            128,
            0,
            &mut written,
            &mut meta,
        )
    };
    assert_eq!(rc_alias, SB_RC_OK);
    assert_eq!(written, 48);
    assert_eq!(&shared_io[..48], &out48);

    // Zero-length input with NULL in_ptr on ru-text-hygiene -> SB_RC_OK (32 bytes)
    let hyg = b"ru-text-hygiene";
    let mut hyg_out = [0u8; 64];
    let rc_empty = unsafe {
        (dll.sb_eval)(
            h,
            hyg.as_ptr(),
            hyg.len(),
            std::ptr::null(),
            0,
            hyg_out.as_mut_ptr(),
            64,
            0,
            &mut written,
            &mut meta,
        )
    };
    assert_eq!(rc_empty, SB_RC_OK);
    assert_eq!(written, 32);

    // Non-zero len with NULL in_ptr -> SB_RC_NULL_PTR
    let rc_null_in = unsafe {
        (dll.sb_eval)(
            h,
            hyg.as_ptr(),
            hyg.len(),
            std::ptr::null(),
            5,
            hyg_out.as_mut_ptr(),
            64,
            0,
            &mut written,
            &mut meta,
        )
    };
    assert_eq!(rc_null_in, SB_RC_NULL_PTR);

    // Unaligned meta_out -> SB_RC_NULL_PTR (guaranteed misaligned via #[repr(align(8))] + 1, V2-S1-15)
    #[repr(align(8))]
    struct AlignedBuf([u8; 128]);
    let mut raw_aligned = AlignedBuf([0u8; 128]);
    let bad_meta_ptr = unsafe { raw_aligned.0.as_mut_ptr().add(1) as *mut CSbEvalMeta };
    assert!(
        !bad_meta_ptr.is_aligned(),
        "test pointer must be misaligned"
    );
    let rc_unaligned = unsafe {
        (dll.sb_eval)(
            h,
            pilot.as_ptr(),
            pilot.len(),
            inp.as_ptr(),
            inp.len(),
            out48.as_mut_ptr(),
            48,
            0,
            &mut written,
            bad_meta_ptr,
        )
    };
    assert_eq!(rc_unaligned, SB_RC_NULL_PTR);

    // Overlapping out_buf and written_out -> SB_RC_BAD_ARG (Binding Tightening #1)
    let mut arena = [0u64; 32]; // 256 B, 8-byte aligned
    let arena_ptr = arena.as_mut_ptr() as *mut u8;
    let overlap_written = unsafe { arena_ptr.add(16) as *mut u32 };
    let rc_ov1 = unsafe {
        (dll.sb_eval)(
            h,
            pilot.as_ptr(),
            pilot.len(),
            inp.as_ptr(),
            inp.len(),
            arena_ptr,
            256,
            0,
            overlap_written,
            &mut meta,
        )
    };
    assert_eq!(rc_ov1, SB_RC_BAD_ARG);

    let overlap_meta = unsafe { arena_ptr.add(64) as *mut CSbEvalMeta };
    let rc_ov2 = unsafe {
        (dll.sb_eval)(
            h,
            pilot.as_ptr(),
            pilot.len(),
            inp.as_ptr(),
            inp.len(),
            arena_ptr,
            256,
            0,
            &mut written,
            overlap_meta,
        )
    };
    assert_eq!(rc_ov2, SB_RC_BAD_ARG);

    // Unknown flag bit -> SB_RC_BAD_ARG
    let rc_flag = unsafe {
        (dll.sb_eval)(
            h,
            pilot.as_ptr(),
            pilot.len(),
            inp.as_ptr(),
            inp.len(),
            out48.as_mut_ptr(),
            48,
            0x80,
            &mut written,
            &mut meta,
        )
    };
    assert_eq!(rc_flag, SB_RC_BAD_ARG);

    // sb_reload + sb_status_json + sb_eval_batch
    let (mut ng, mut ns, mut bp, mut ver) = (0u64, 0u64, 0u8, 0u8);
    let rc_rel = unsafe {
        (dll.sb_reload)(
            h,
            pilot.as_ptr(),
            pilot.len(),
            0,
            &mut ng,
            &mut ns,
            &mut bp,
            &mut ver,
        )
    };
    assert_eq!(rc_rel, SB_RC_OK);
    assert_eq!(ng, 1);
    assert_eq!(bp, SB_BANK_A);
    assert_eq!(ver, 1);

    let mut st_buf = [0u8; 4096];
    let rc_st = unsafe {
        (dll.sb_status_json)(
            h,
            pilot.as_ptr(),
            pilot.len(),
            st_buf.as_mut_ptr(),
            4096,
            &mut written,
        )
    };
    assert_eq!(rc_st, SB_RC_OK);
    assert!(
        std::str::from_utf8(&st_buf[..written as usize])
            .unwrap()
            .contains("\"pilot\":\"ru-price-normalizer\"")
    );

    let sbq = build_sbq1(&[inp, inp]);
    let mut sbr = [0u8; 1024];
    let rc_b = unsafe {
        (dll.sb_eval_batch)(
            h,
            pilot.as_ptr(),
            pilot.len(),
            sbq.as_ptr(),
            sbq.len(),
            SB_FLAG_WARM | SB_FLAG_NO_CANARY,
            sbr.as_mut_ptr(),
            1024,
            &mut written,
        )
    };
    assert_eq!(rc_b, SB_RC_OK);
    assert_eq!(&sbr[..4], b"SBR1");

    // Close and verify double-close -> SB_RC_INVALID_HANDLE
    assert_eq!(unsafe { (dll.sb_close)(h) }, SB_RC_OK);
    assert_eq!(unsafe { (dll.sb_close)(h) }, SB_RC_INVALID_HANDLE);

    // 3. MAX_OPEN_HANDLES = 64 enforcement
    let mut handles = Vec::with_capacity(64);
    for _ in 0..64 {
        let hi = unsafe {
            (dll.sb_open)(
                root_s.as_ptr(),
                root_s.len(),
                state_s.as_ptr(),
                state_s.len(),
                std::ptr::null(),
                0,
            )
        };
        assert_ne!(hi, 0, "handle open within limit 64 must succeed");
        handles.push(hi);
    }
    let h65 = unsafe {
        (dll.sb_open)(
            root_s.as_ptr(),
            root_s.len(),
            state_s.as_ptr(),
            state_s.len(),
            std::ptr::null(),
            0,
        )
    };
    assert_eq!(h65, 0, "65th open handle MUST fail");
    for hi in handles {
        assert_eq!(unsafe { (dll.sb_close)(hi) }, SB_RC_OK);
    }
}

#[test]
fn serve_sbx1_binary_and_ndjson_protocol_and_security() {
    let tmp = TempDir::new("serve");
    let state_dir = tmp.path.join("state");
    init_pilot_state(&state_dir, PilotId::RuPriceNormalizer, true);
    let rt =
        SlotRuntime::open_readonly(&repo_root(), Some(&state_dir), None).expect("open_readonly");

    let mk_frame = |op: u16, flags: u16, id: u64, body: &[u8]| -> Vec<u8> {
        let mut v = Vec::with_capacity(SBX1_HEADER_LEN + body.len());
        v.extend_from_slice(SBX1_MAGIC);
        v.extend_from_slice(&op.to_le_bytes());
        v.extend_from_slice(&flags.to_le_bytes());
        v.extend_from_slice(&id.to_le_bytes());
        v.extend_from_slice(&(body.len() as u32).to_le_bytes());
        v.extend_from_slice(&0i32.to_le_bytes());
        v.extend_from_slice(body);
        v
    };

    // 1. Full valid session: HELLO -> EVAL -> bad SBQ1 (no desync!) -> EVAL_BATCH -> RELOAD -> STATUS -> CLOSE
    let pilot = b"ru-price-normalizer";
    let inp = "Молоко 1\u{202f}299,90 ₽ / 450 г (было 1 599 ₽)".as_bytes();
    let mut stream = Vec::new();
    stream.extend_from_slice(&mk_frame(SB_OP_HELLO, SBX_FLAG_REQ, 1, &1u32.to_le_bytes()));

    let mut eval_body = Vec::new();
    eval_body.extend_from_slice(&(pilot.len() as u16).to_le_bytes());
    eval_body.extend_from_slice(&0u32.to_le_bytes());
    eval_body.extend_from_slice(&(inp.len() as u32).to_le_bytes());
    eval_body.extend_from_slice(pilot);
    eval_body.extend_from_slice(inp);
    stream.extend_from_slice(&mk_frame(SB_OP_EVAL, SBX_FLAG_REQ, 2, &eval_body));

    // Malformed SBQ1 inside valid EVAL_BATCH frame -> returns SB_RC_BAD_FORMAT without desync!
    let mut bad_batch = Vec::new();
    bad_batch.extend_from_slice(&(pilot.len() as u16).to_le_bytes());
    bad_batch.extend_from_slice(&0u32.to_le_bytes());
    bad_batch.extend_from_slice(pilot);
    bad_batch.extend_from_slice(b"NOPE0123456789ab");
    stream.extend_from_slice(&mk_frame(SB_OP_EVAL_BATCH, SBX_FLAG_REQ, 3, &bad_batch));

    let mut good_batch = Vec::new();
    good_batch.extend_from_slice(&(pilot.len() as u16).to_le_bytes());
    good_batch.extend_from_slice(&SB_FLAG_WARM.to_le_bytes());
    good_batch.extend_from_slice(pilot);
    good_batch.extend_from_slice(&build_sbq1(&[inp]));
    stream.extend_from_slice(&mk_frame(SB_OP_EVAL_BATCH, SBX_FLAG_REQ, 4, &good_batch));

    let mut rel_body = Vec::new();
    rel_body.extend_from_slice(&(pilot.len() as u16).to_le_bytes());
    rel_body.push(0);
    rel_body.push(0);
    rel_body.extend_from_slice(pilot);
    stream.extend_from_slice(&mk_frame(SB_OP_RELOAD, SBX_FLAG_REQ, 5, &rel_body));

    let mut st_body = Vec::new();
    st_body.extend_from_slice(&(pilot.len() as u16).to_le_bytes());
    st_body.extend_from_slice(pilot);
    stream.extend_from_slice(&mk_frame(SB_OP_STATUS, SBX_FLAG_REQ, 6, &st_body));

    stream.extend_from_slice(&mk_frame(SB_OP_CLOSE, SBX_FLAG_REQ, 7, &[]));

    let mut out = Vec::new();
    serve_binary_io(&rt, &mut Cursor::new(&stream), &mut out).expect("serve_binary_io");

    // Parse all 7 response frames
    let mut off = 0usize;
    let mut responses = Vec::new();
    while off < out.len() {
        assert_eq!(&out[off..off + 4], SBX1_MAGIC);
        let op = u16::from_le_bytes(out[off + 4..off + 6].try_into().unwrap());
        let fl = u16::from_le_bytes(out[off + 6..off + 8].try_into().unwrap());
        let id = u64::from_le_bytes(out[off + 8..off + 16].try_into().unwrap());
        let blen = u32::from_le_bytes(out[off + 16..off + 20].try_into().unwrap()) as usize;
        let rc = i32::from_le_bytes(out[off + 20..off + 24].try_into().unwrap());
        assert_eq!(fl, SBX_FLAG_RESP);
        let body = out[off + 24..off + 24 + blen].to_vec();
        off += 24 + blen;
        responses.push((op, id, rc, body));
    }
    assert_eq!(responses.len(), 7);
    assert_eq!(responses[0].2, SB_RC_OK);
    assert_eq!(responses[1].2, SB_RC_OK);
    assert_eq!(responses[1].3.len(), 64 + 48);
    assert_eq!(responses[2].2, SB_RC_BAD_FORMAT);
    assert_eq!(responses[3].2, SB_RC_OK);
    assert_eq!(&responses[3].3[..4], b"SBR1");
    assert_eq!(responses[4].2, SB_RC_OK);
    assert_eq!(responses[4].3.len(), 20);
    assert_eq!(responses[5].2, SB_RC_OK);
    assert_eq!(responses[6].2, SB_RC_OK);

    // 2. Clean EOF immediately exits Ok(()) in < 100 ms
    let t0 = Instant::now();
    let mut eof_out = Vec::new();
    serve_binary_io(&rt, &mut Cursor::new(&[][..]), &mut eof_out).expect("clean EOF");
    assert!(t0.elapsed() < Duration::from_millis(100));
    assert!(eof_out.is_empty());

    // 3. Protocol violation red-checks (bad magic, initial id != 1, duplicate id, body_len > 16 MiB, truncated)
    let mut sink = Vec::new();
    assert!(
        serve_binary_io(
            &rt,
            &mut Cursor::new(b"NOPE00000000000000000000"),
            &mut sink
        )
        .is_err()
    );

    // V2-S1-10: first SBX1 frame MUST start at id == 1 (id == 2 rejected immediately with 0 responses)
    let start_at_2 = mk_frame(SB_OP_HELLO, SBX_FLAG_REQ, 2, &1u32.to_le_bytes());
    let mut s2_out = Vec::new();
    assert!(serve_binary_io(&rt, &mut Cursor::new(&start_at_2), &mut s2_out).is_err());
    assert!(
        s2_out.is_empty(),
        "first frame id!=1 must reject before emitting any response"
    );

    // Duplicate id after valid id == 1 -> rejected after 1st response
    let mut dup_id = mk_frame(SB_OP_HELLO, SBX_FLAG_REQ, 1, &1u32.to_le_bytes());
    dup_id.extend_from_slice(&mk_frame(SB_OP_HELLO, SBX_FLAG_REQ, 1, &1u32.to_le_bytes()));
    let mut dup_id_out = Vec::new();
    assert!(serve_binary_io(&rt, &mut Cursor::new(&dup_id), &mut dup_id_out).is_err());
    assert_eq!(
        dup_id_out.len(),
        32,
        "first valid HELLO (id=1) succeeds, duplicate id=1 fails closed"
    );

    // W5R2-S5-04: Valid HELLO session prefix + instrumented reader forbidding post-header reads
    // + body allocation counter verifying BOTH sides of the configured limit (zero allocs/reads over limit).
    struct GuardedReader<'a> {
        data: &'a [u8],
        pos: usize,
        forbid_after: usize,
        read_past_limit: bool,
    }
    impl<'a> std::io::Read for GuardedReader<'a> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.forbid_after {
                self.read_past_limit = true;
                return Err(std::io::Error::other(
                    "W5R2-S5-04 violation: reader attempted to read body bytes after over-limit header",
                ));
            }
            let avail = (self.forbid_after - self.pos).min(out.len());
            out[..avail].copy_from_slice(&self.data[self.pos..self.pos + avail]);
            self.pos += avail;
            Ok(avail)
        }
    }

    let hello_prefix = mk_frame(SB_OP_HELLO, SBX_FLAG_REQ, 1, &1u32.to_le_bytes());

    // (a) Real MAX_IPC_REQ_BODY + 1 and 20 MiB over production `serve_binary_io`:
    for claimed_len in [specbank::serve::MAX_IPC_REQ_BODY + 1, 20 * 1024 * 1024] {
        let mut wire = hello_prefix.clone();
        let mut over_hdr = [0u8; SBX1_HEADER_LEN];
        over_hdr[0..4].copy_from_slice(SBX1_MAGIC);
        over_hdr[4..6].copy_from_slice(&SB_OP_EVAL.to_le_bytes());
        over_hdr[8..16].copy_from_slice(&2u64.to_le_bytes());
        over_hdr[16..20].copy_from_slice(&(claimed_len as u32).to_le_bytes());
        wire.extend_from_slice(&over_hdr);
        let guard_end = wire.len();
        wire.extend_from_slice(b"FORBIDDEN_BODY_BYTES");

        let mut guarded = GuardedReader {
            data: &wire,
            pos: 0,
            forbid_after: guard_end,
            read_past_limit: false,
        };
        let mut out_over = Vec::new();
        let err = serve_binary_io(&rt, &mut guarded, &mut out_over)
            .expect_err("over-limit SBX1 header must fail before reading body");
        assert_eq!(
            err.code,
            ErrCode::ErrInputTooLarge,
            "expected ErrInputTooLarge, got {err:?}"
        );
        assert!(
            err.detail.contains("exceeds"),
            "unexpected detail: {}",
            err.detail
        );
        assert!(
            !guarded.read_past_limit,
            "reader must not touch body bytes past over-limit header"
        );
        assert_eq!(guarded.pos, guard_end);
        assert_eq!(
            out_over.len(),
            32,
            "only HELLO response must be emitted before fail-closed"
        );
    }

    // (b) Exact boundary check (`limit` vs `limit + 1`) counting body allocations directly:
    let mut exact_64_eval_body = Vec::new();
    // 10-byte EVAL header + 19-byte pilot + 35-byte UTF-8 input ("   ...100 ₽") == 64 bytes
    let mut padded_inp = vec![b' '; 28];
    padded_inp.extend_from_slice("100 ₽".as_bytes()); // 28 + 7 = 35 bytes
    assert_eq!(10 + pilot.len() + padded_inp.len(), 64);
    exact_64_eval_body.extend_from_slice(&(pilot.len() as u16).to_le_bytes());
    exact_64_eval_body.extend_from_slice(&0u32.to_le_bytes());
    exact_64_eval_body.extend_from_slice(&(padded_inp.len() as u32).to_le_bytes());
    exact_64_eval_body.extend_from_slice(pilot);
    exact_64_eval_body.extend_from_slice(&padded_inp);
    assert_eq!(exact_64_eval_body.len(), 64);

    let mut at_limit_wire = hello_prefix.clone();
    at_limit_wire.extend_from_slice(&mk_frame(SB_OP_EVAL, SBX_FLAG_REQ, 2, &exact_64_eval_body));
    at_limit_wire.extend_from_slice(&mk_frame(SB_OP_CLOSE, SBX_FLAG_REQ, 3, &[]));
    let mut at_limit_allocs = Vec::new();
    let mut at_limit_out = Vec::new();
    specbank::serve::serve_binary_io_with_hooks(
        &rt,
        &mut Cursor::new(&at_limit_wire),
        &mut at_limit_out,
        64,
        |n| {
            at_limit_allocs.push(n);
            vec![0u8; n]
        },
    )
    .expect("exact body_len == limit (64) must succeed");
    assert_eq!(
        at_limit_allocs,
        vec![4, 64],
        "at-limit session allocates HELLO (4B) + EVAL (64B)"
    );
    // Verify the EVAL response frame at offset 32 succeeded with SB_RC_OK.
    let eval_rc = i32::from_le_bytes(at_limit_out[32 + 20..32 + 24].try_into().unwrap());
    assert_eq!(eval_rc, SB_RC_OK, "at-limit EVAL must return SB_RC_OK");

    let mut over_65_wire = hello_prefix;
    let mut over_65_hdr = [0u8; SBX1_HEADER_LEN];
    over_65_hdr[0..4].copy_from_slice(SBX1_MAGIC);
    over_65_hdr[4..6].copy_from_slice(&SB_OP_EVAL.to_le_bytes());
    over_65_hdr[8..16].copy_from_slice(&2u64.to_le_bytes());
    over_65_hdr[16..20].copy_from_slice(&65u32.to_le_bytes());
    over_65_wire.extend_from_slice(&over_65_hdr);
    let guard_65_end = over_65_wire.len();
    over_65_wire.extend_from_slice(&[0xAB; 65]);

    let mut guarded_65 = GuardedReader {
        data: &over_65_wire,
        pos: 0,
        forbid_after: guard_65_end,
        read_past_limit: false,
    };
    let mut over_65_allocs = Vec::new();
    let mut over_65_out = Vec::new();
    let err_65 = specbank::serve::serve_binary_io_with_hooks(
        &rt,
        &mut guarded_65,
        &mut over_65_out,
        64,
        |n| {
            over_65_allocs.push(n);
            vec![0u8; n]
        },
    )
    .expect_err("body_len == limit + 1 (65) must fail before allocation");
    assert_eq!(err_65.code, ErrCode::ErrInputTooLarge);
    assert_eq!(
        over_65_allocs,
        vec![4],
        "over-limit frame must perform ZERO body allocations"
    );
    assert!(
        !guarded_65.read_past_limit,
        "over-limit frame must perform ZERO body reads"
    );
    assert_eq!(guarded_65.pos, guard_65_end);
    assert_eq!(over_65_out.len(), 32);

    // Truncated header (10 bytes) -> fail closed with ErrDotReplyMalformed
    let mut trunc_hdr = [0u8; 10];
    trunc_hdr[0..4].copy_from_slice(SBX1_MAGIC);
    let trunc_err = serve_binary_io(&rt, &mut Cursor::new(&trunc_hdr[..]), &mut sink)
        .expect_err("truncated header must fail");
    assert_eq!(trunc_err.code, ErrCode::ErrDotReplyMalformed);

    // 4. Diagnostic NDJSON mode: decimal string ids/gen/ledger_seq + strict type/truncation/dup-key red-checks
    let nd_in = concat!(
        "{\"id\":\"1\",\"op\":\"hello\",\"abi_ver\":1}\n",
        "{\"id\":\"2\",\"op\":\"hello\",\"abi_ver\":\"bad\"}\n",
        "{\"id\":\"3\",\"op\":\"eval\",\"pilot\":\"ru-price-normalizer\",\"in_utf8\":\"Молоко 100 ₽\"}\n",
        "{\"id\":\"4\",\"op\":\"eval\",\"pilot\":\"ru-price-normalizer\",\"in_utf8\":\"100 ₽\",\"flags\":4294967296}\n",
        "{\"id\":\"5\",\"op\":\"eval\",\"pilot\":\"ru-price-normalizer\",\"in_utf8\":\"100 ₽\",\"flags\":-1}\n",
        "{\"id\":\"6\",\"op\":\"eval\",\"pilot\":\"ru-price-normalizer\",\"in_utf8\":\"100 ₽\",\"in_hex\":\"31\"}\n",
        "{\"id\":\"7\",\"op\":\"eval\",\"pilot\":\"ru-price-normalizer\",\"in_hex\":123}\n",
        "{\"id\":\"8\",\"op\":\"eval_batch\",\"pilot\":\"ru-price-normalizer\",\"sbq1_hex\":\"00\",\"flags\":\"warm\"}\n",
        "{\"id\":\"9\",\"op\":\"reload\",\"pilot\":\"ru-price-normalizer\",\"force\":\"true\"}\n",
        "{\"id\":\"10\",\"op\":\"status\",\"pilot\":\"ru-price-normalizer\"}\n",
        "{\"id\":\"11\",\"op\":\"close\"}\n"
    );
    let mut nd_out = Vec::new();
    serve_ndjson_io(&rt, &mut Cursor::new(nd_in.as_bytes()), &mut nd_out).expect("ndjson");
    let nd_str = String::from_utf8(nd_out).unwrap();
    let lines: Vec<serde_json::Value> = nd_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 11);
    assert_eq!(lines[0]["rc"], SB_RC_OK);
    assert_eq!(lines[1]["rc"], SB_RC_BAD_ARG); // abi_ver: "bad"
    assert_eq!(lines[2]["rc"], SB_RC_OK);
    assert_eq!(lines[2]["meta"]["gen"], "1");
    assert!(lines[2]["meta"]["ledger_seq"].is_string());
    assert_eq!(lines[2]["out_hex"].as_str().unwrap().len(), 96);
    assert_eq!(lines[3]["rc"], SB_RC_BAD_ARG); // flags: 1<<32 truncation blocked
    assert_eq!(lines[4]["rc"], SB_RC_BAD_ARG); // flags: -1
    assert_eq!(lines[5]["rc"], SB_RC_BAD_ARG); // contradictory in_utf8 + in_hex
    assert_eq!(lines[6]["rc"], SB_RC_BAD_FORMAT); // non-string in_hex
    assert_eq!(lines[7]["rc"], SB_RC_BAD_ARG); // non-u32 batch flags
    assert_eq!(lines[8]["rc"], SB_RC_BAD_ARG); // non-bool force
    assert_eq!(lines[9]["rc"], SB_RC_OK);
    // V2-S1-03: NDJSON status nested gen and ledger_seq MUST be decimal strings
    assert_eq!(lines[9]["status"]["gen"], "1");
    assert!(lines[9]["status"]["gen"].is_string());
    assert!(lines[9]["status"]["ledger_seq"].is_string());
    assert_eq!(lines[10]["op"], "close");

    // V2-S1-10: NDJSON first frame id != "1" MUST fail closed
    let mut nd_bad_start = Vec::new();
    assert!(
        serve_ndjson_io(
            &rt,
            &mut Cursor::new(b"{\"id\":\"2\",\"op\":\"hello\",\"abi_ver\":1}\n"),
            &mut nd_bad_start
        )
        .is_err()
    );

    // Duplicate JSON keys in NDJSON request MUST fail closed!
    let mut dup_out = Vec::new();
    assert!(
        serve_ndjson_io(
            &rt,
            &mut Cursor::new(b"{\"id\":\"1\",\"op\":\"hello\",\"abi_ver\":1,\"abi_ver\":2}\n"),
            &mut dup_out
        )
        .is_err()
    );
}

#[test]
fn runtime_concurrent_batch_pinned_to_single_snapshot() {
    use std::sync::Arc;

    let tmp = TempDir::new("concurrent");
    let state_dir = tmp.path.join("state");
    init_pilot_state(&state_dir, PilotId::RuPriceNormalizer, true);

    let rt = Arc::new(
        SlotRuntime::open_readonly(&repo_root(), Some(&state_dir), None).expect("open_readonly"),
    );
    let key = PilotKey::Builtin(PilotId::RuPriceNormalizer);
    // Warm up snapshot gen=1 (Bank A) and capture golden gen=1 output bytes
    let r1 = rt.reload(&key, false).expect("initial reload");
    assert_eq!(r1.snapshot().r#gen, 1);
    let gen1_sha = r1.snapshot().wasm_sha_raw().to_vec();

    let inp = "Молоко 1\u{202f}299,90 ₽ / 450 г (было 1 599 ₽)".as_bytes();
    let (_, want_outcome, _, _) = rt.eval_one(&key, inp, 0).expect("gen1 baseline");
    let Outcome::Ok(want_gen1_bytes) = want_outcome else {
        panic!("expected Ok baseline on gen=1");
    };
    assert_eq!(want_gen1_bytes.len(), 48);

    // Fault Bank B (gen=2) on disk BEFORE starting the batch so our mid-batch hook can immediately
    // publish gen=2 into `rt`'s LiveKeyCache synchronously after item 0 (V2-S1-14: zero race, real cache swap).
    let owner_ctx = Ctx::open(&repo_root(), Some(&state_dir)).expect("owner ctx");
    {
        let lock = fsx::lock_pilot(&owner_ctx.state, PilotId::RuPriceNormalizer).expect("lock");
        let mut bank =
            Bank::load_locked(&owner_ctx, PilotId::RuPriceNormalizer, &lock).expect("load_locked");
        bank.fault(&owner_ctx, &lock).expect("Bank::fault");
    }

    let batch_items: Vec<&[u8]> = vec![inp; 128];
    let sbq = build_sbq1(&batch_items);

    let rt_hook = Arc::clone(&rt);
    let key_hook = key.clone();
    let sbr1 = rt
        .eval_batch_with_after_first_hook(&key, &sbq, SB_FLAG_WARM, move || {
            // Mutate `rt`'s LiveKeyCache to gen=2 (Bank B, unverified) right after item 0!
            let r2 = rt_hook.reload(&key_hook, false).expect("mid-batch reload");
            assert!(r2.updated());
            assert_eq!(r2.snapshot().r#gen, 2);
            assert_eq!(r2.snapshot().active_pos, specbank::bank::BankPos::B);
            assert!(!r2.snapshot().verified);
        })
        .expect("in-flight batch on pinned gen=1 snapshot must complete cleanly");

    assert_eq!(&sbr1[0..4], b"SBR1");
    let count = u32::from_le_bytes(sbr1[8..12].try_into().unwrap());
    assert_eq!(count, 128);
    let batch_gen = u64::from_le_bytes(sbr1[16..24].try_into().unwrap());
    assert_eq!(batch_gen, 1, "in-flight batch MUST stay pinned to gen=1");
    assert_eq!(sbr1[12], SB_BANK_A);
    assert_eq!(&sbr1[32..64], gen1_sha.as_slice());

    // Verify ALL 128 items (including items 1..128 run AFTER LiveKeyCache flipped to gen=2)
    // produced the exact 48-byte gen=1 output!
    let mut off = 96usize;
    for idx in 0..128usize {
        let kind = u32::from_le_bytes(sbr1[off..off + 4].try_into().unwrap());
        let out_len = u32::from_le_bytes(sbr1[off + 8..off + 12].try_into().unwrap()) as usize;
        assert_eq!(kind, SB_OUTCOME_OK, "item {idx} must be Ok");
        assert_eq!(out_len, 48, "item {idx} must be 48 bytes");
        off += 40;
        assert_eq!(
            &sbr1[off..off + 48],
            want_gen1_bytes.as_slice(),
            "item {idx} bytes must match gen=1"
        );
        off += 48;
    }
    assert_eq!(off, sbr1.len());

    // Immediately after batch returns (WITHOUT calling reload again!), default eval MUST observe
    // the already-published gen=2 unverified Bank B (SB_RC_NOT_READY), and allow_degraded sees gen=2!
    let next_err = rt.eval_one(&key, inp, 0).unwrap_err();
    assert_eq!(map_sb_error_rc(&next_err), SB_RC_NOT_READY);
    let (snap2, _, _, _) = rt
        .eval_one(&key, inp, SB_FLAG_ALLOW_DEGRADED)
        .expect("allow_degraded observes gen=2");
    assert_eq!(snap2.r#gen, 2);
    assert_eq!(snap2.active_pos, specbank::bank::BankPos::B);
    assert!(!snap2.verified);

    // Unverified bank with ALLOW_DEGRADED | WARM MUST force F-mode (used_warm == 0).
    let sbq_one = build_sbq1(&[inp]);
    let sbr_deg = rt
        .eval_batch(&key, &sbq_one, SB_FLAG_ALLOW_DEGRADED | SB_FLAG_WARM)
        .expect("degraded batch allowed with ALLOW_DEGRADED");
    assert_eq!(
        sbr_deg[14], 0,
        "unverified bank MUST force F-mode even when SB_FLAG_WARM is set"
    );

    // NDJSON leading-zero id `"01"` rejected & duplicate-key error never echoes key text.
    let mut bad_id_in = Cursor::new(b"{\"id\":\"01\",\"op\":\"hello\"}\n".to_vec());
    let mut bad_id_out = Vec::new();
    let id_err = serve_ndjson_io(&rt, &mut bad_id_in, &mut bad_id_out).unwrap_err();
    assert_eq!(id_err.code, ErrCode::ErrDotReplyMalformed);

    let mut dup_in = Cursor::new(
        b"{\"id\":\"1\",\"secret_dup_key\":1,\"secret_dup_key\":2,\"op\":\"hello\"}\n".to_vec(),
    );
    let mut dup_out = Vec::new();
    let dup_err = serve_ndjson_io(&rt, &mut dup_in, &mut dup_out).unwrap_err();
    assert_eq!(dup_err.code, ErrCode::ErrDotReplyMalformed);
    assert!(
        !dup_err.detail.contains("secret_dup_key"),
        "duplicate-key error must not echo untrusted key name: {}",
        dup_err.detail
    );
}
// END_BLOCK_TESTS
