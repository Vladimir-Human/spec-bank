// START_MODULE_CONTRACT
// Module: tests/custom.rs
// Purpose: Comprehensive positive + adversarial red-check test suite for Phase 2 M-FSX, M-BANK
//   read-only loading, M-PILOT load_hidden_inputs_only, M-WITNESS PilotKey, and M-CUSTOM.
// Links: R-SDK.read-only-runtime, R-CUSTOM.slug-and-isolation, R-CUSTOM.oracle-opt-in-contained,
//   R-CUSTOM.oracle-error-isolation, R-CUSTOM.witness-firewall-no-exec, R-INBOX.open-handle-contained
// END_MODULE_CONTRACT

use std::ffi::OsString;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use specbank::abi;
use specbank::bank::{self, Bank, BankCore, BankPos, Ctx, Status};
use specbank::compiler;
use specbank::custom::{
    self, CustomOracle, InputKind, OracleError, OracleKind, OraclePolicy, OracleProvider, PilotKey,
    ScaffoldOpts,
};
use specbank::error::ErrCode;
use specbank::exec::{CallOpts, Engine, Outcome, Slot};
use specbank::fsx;
use specbank::ledger::{self, KeyLedgerEntry};
use specbank::pilot::{self, PilotId};
use specbank::schema::{Actor, GateMark, GateMarks};
use specbank::witness;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
    junctions: Vec<PathBuf>,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let rnd = fsx::random_u64();
        let path = std::env::temp_dir().join(format!("sb-custom-{tag}-{pid}-{id}-{rnd:08x}"));
        fs::create_dir_all(&path).expect("create temp dir");
        TempDir {
            path,
            junctions: Vec::new(),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn make_junction(&mut self, link: PathBuf, target: &Path) {
        #[cfg(windows)]
        {
            let status = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link.to_string_lossy(),
                    &target.to_string_lossy(),
                ])
                .status()
                .expect("spawn mklink /J");
            assert!(status.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, &link).expect("create symlink");
        }
        self.junctions.push(link);
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        for j in &self.junctions {
            let _ = fs::remove_dir(j).or_else(|_| fs::remove_file(j));
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

// ============================================================================
// 1. Open-handle Win32 single-link verification & KeyLock (M-FSX)
// ============================================================================

#[test]
fn fsx_open_handle_single_link_accepts_regular_and_rejects_hardlink_and_oversize() {
    let tmp = TempDir::new("single-link");
    let regular = tmp.path().join("reply.md");
    fs::write(&regular, b"hello specbank").expect("write regular");

    // Valid single-link file at exact cap passes and returns exact size.
    let f = File::open(&regular).expect("open regular");
    let sz = fsx::check_handle_regular_single_link(&f, 14).expect("single link at exact cap");
    assert_eq!(sz, 14);

    // Oversized by 1 byte fails closed with ErrSourceTooLarge.
    let err_over = fsx::check_handle_regular_single_link(&f, 13)
        .expect_err("file 1 byte over max_bytes must fail");
    assert_eq!(err_over.code, ErrCode::ErrSourceTooLarge);
    drop(f);

    // Hard-link red-check: create a second hard link -> nNumberOfLinks == 2 -> MUST reject!
    let hard = tmp.path().join("reply_hardlink.md");
    fs::hard_link(&regular, &hard).expect("create NTFS hard link");

    let f_link = File::open(&hard).expect("open hard link");
    let err_hl = fsx::check_handle_regular_single_link(&f_link, 1_048_576)
        .expect_err("hard-linked file (nNumberOfLinks==2) must be rejected");
    assert_eq!(err_hl.code, ErrCode::ErrReparsePoint);
    assert_eq!(err_hl.exit_code(), 3);
    assert!(
        err_hl.detail.contains("nNumberOfLinks=2") || err_hl.detail.contains("nlink=2"),
        "expected link count in detail, got: {}",
        err_hl.detail
    );

    // Original path also has nNumberOfLinks == 2 until the second link is removed.
    let f_orig = File::open(&regular).expect("open orig while hard-linked");
    let err_orig = fsx::check_handle_regular_single_link(&f_orig, 1_048_576)
        .expect_err("original with hard link must also fail");
    assert_eq!(err_orig.code, ErrCode::ErrReparsePoint);
    drop(f_link);
    drop(f_orig);

    // After unlinking the hard link, nNumberOfLinks returns to 1 and passes again.
    fs::remove_file(&hard).expect("remove hard link");
    let f_restored = File::open(&regular).expect("open restored");
    assert_eq!(
        fsx::check_handle_regular_single_link(&f_restored, 1_048_576).unwrap(),
        14
    );
}

#[test]
fn fsx_key_lock_shares_mutual_exclusion_with_v1_state_lock() {
    let tmp = TempDir::new("keylock");
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);

    // Holding v1 StateLock blocks KeyLock for the same builtin pilot.
    let state_lock = fsx::lock_pilot(tmp.path(), p).expect("acquire v1 StateLock");
    let err = fsx::lock_key(tmp.path(), &key)
        .err()
        .expect("KeyLock must fail ErrLocked while StateLock is held");
    assert_eq!(err.code, ErrCode::ErrLocked);
    assert_eq!(err.exit_code(), 5);
    drop(state_lock);

    // Holding KeyLock blocks v1 StateLock for the same builtin pilot.
    let key_lock = fsx::lock_key(tmp.path(), &key).expect("acquire KeyLock");
    let err2 = fsx::lock_pilot(tmp.path(), p)
        .err()
        .expect("StateLock must fail ErrLocked while KeyLock is held");
    assert_eq!(err2.code, ErrCode::ErrLocked);
    drop(key_lock);

    // Custom key lock works independently.
    let custom_key = PilotKey::Custom("alpha-pilot".to_string());
    let clock = fsx::lock_key(tmp.path(), &custom_key).expect("acquire custom KeyLock");
    assert_eq!(clock.key(), &custom_key);
    assert!(
        fsx::lock_key(tmp.path(), &custom_key).is_err(),
        "second custom KeyLock must fail ErrLocked"
    );
}

// ============================================================================
// 2. True Read-Only Ctx::open_readonly & Bank::load_readonly (R-SDK.read-only-runtime)
// ============================================================================

#[test]
fn readonly_ctx_rejects_bad_paths_and_skips_clang_probe() {
    let tmp = TempDir::new("ro-ctx");
    let root = repo_root();
    let missing_state = tmp.path().join("never_created_state");

    // Valid read-only open: toolchain MUST be None (zero clang probe), state dir NOT created.
    let shared = Engine::new().expect("engine");
    let ctx =
        Ctx::open_readonly(&root, Some(&missing_state), Some(shared)).expect("Ctx::open_readonly");
    assert!(
        ctx.toolchain.is_none(),
        "open_readonly must never probe clang"
    );
    assert!(
        !missing_state.exists(),
        "open_readonly must never create state dir"
    );

    // Reject empty path.
    let err_empty = Ctx::open_readonly(Path::new(""), None, None)
        .err()
        .expect("empty root must fail");
    assert_eq!(err_empty.code, ErrCode::ErrUsage);

    // Reject UNC & Win32 device/verbatim prefixes.
    for bad in [
        r"\\server\share\specbank",
        r"\\.\C:\specbank",
        r"\\?\C:\specbank",
        "//server/share/specbank",
    ] {
        let err = Ctx::open_readonly(Path::new(bad), None, None)
            .err()
            .unwrap_or_else(|| panic!("expected rejection for {}", bad));
        assert_eq!(err.code, ErrCode::ErrUsage, "bad path {}", bad);

        let err_st = Ctx::open_readonly(&root, Some(Path::new(bad)), None)
            .err()
            .unwrap_or_else(|| panic!("expected state rejection for {}", bad));
        assert_eq!(err_st.code, ErrCode::ErrUsage, "bad state {}", bad);
    }

    // Reject embedded NUL byte.
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let nul_os = OsString::from_wide(&[b'C' as u16, b':' as u16, b'\\' as u16, 0, b'x' as u16]);
        let err_nul = Ctx::open_readonly(Path::new(&nul_os), None, None)
            .err()
            .expect("embedded NUL must fail");
        assert_eq!(err_nul.code, ErrCode::ErrUsage);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let nul_os = OsString::from_vec(b"/tmp/sb\0bad".to_vec());
        let err_nul = Ctx::open_readonly(Path::new(&nul_os), None, None)
            .err()
            .expect("embedded NUL must fail");
        assert_eq!(err_nul.code, ErrCode::ErrUsage);
    }

    // Reject NTFS junction (Windows) or symlink (Unix) on state root.
    {
        let mut tmp_j = TempDir::new("ro-junc");
        let real_target = tmp_j.path().join("real_state");
        fs::create_dir_all(&real_target).unwrap();
        let junc = tmp_j.path().join("junc_state");
        tmp_j.make_junction(junc.clone(), &real_target);

        let err_j = Ctx::open_readonly(&root, Some(&junc), None)
            .err()
            .expect("reparse/symlink state must fail");
        assert_eq!(err_j.code, ErrCode::ErrReparsePoint);
        assert_eq!(err_j.exit_code(), 3);
    }
}

#[test]
fn bank_load_readonly_never_creates_lock_or_repairs_head_and_detects_tamper() {
    let tmp = TempDir::new("ro-bank");
    let root = repo_root();
    let state = tmp.path().join("state");
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);

    // Initialize a real healthy pilot using normal Ctx::open + Bank::init.
    let rw_ctx = Ctx::open(&root, Some(&state)).expect("rw ctx");
    let mut rw_bank = Bank::init(&rw_ctx, p, true, 42).expect("init good");
    let lock = fsx::lock_pilot(&rw_ctx.state, p).expect("lock for fault");
    let _ = rw_bank.fault(&rw_ctx, &lock).expect("inject standby/fault");
    drop(lock);

    // Delete .lock so we can prove Bank::load_readonly NEVER recreates it!
    let lock_file = bank::pilot_state_dir(&rw_ctx, p).join(".lock");
    if lock_file.exists() {
        fs::remove_file(&lock_file).expect("remove .lock");
    }
    assert!(!lock_file.exists());

    let ro_ctx = Ctx::open_readonly(&root, Some(&state), None).expect("ro ctx");
    let ro = Bank::load_readonly(&ro_ctx, &key, None).expect("load_readonly healthy/degraded");
    assert_eq!(ro.key, key);
    assert_eq!(ro.head.r#gen, 2);
    assert!(
        !ro.is_verified_ready(),
        "faulty active bank must NOT be verified_ready"
    );
    assert!(ro.standby_slot.is_some());
    assert!(
        !lock_file.exists(),
        "Bank::load_readonly MUST NEVER create .lock!"
    );

    // Red-check 1: missing head.json -> fails closed ErrTampered("recovery_required") and does NOT recreate head.json!
    let hpath = bank::head_path(&rw_ctx, p);
    let saved_head = fs::read(&hpath).expect("save head.json");
    fs::remove_file(&hpath).expect("delete head.json");

    let err_missing = Bank::load_readonly(&ro_ctx, &key, None)
        .err()
        .expect("missing head.json must fail closed in load_readonly");
    assert_eq!(err_missing.code, ErrCode::ErrTampered);
    assert!(
        err_missing.detail.contains("recovery_required"),
        "expected recovery_required, got: {}",
        err_missing.detail
    );
    assert!(
        !hpath.exists(),
        "load_readonly must NEVER recreate head.json"
    );
    assert!(
        !lock_file.exists(),
        "load_readonly must NEVER create .lock on error"
    );

    // Red-check 2: oversized head.json (> 1 MiB) -> fails closed ErrTampered before parse.
    let huge = vec![b' '; (bank::MAX_HEAD_BYTES as usize) + 16];
    fs::write(&hpath, &huge).expect("write oversized head.json");
    let err_huge = Bank::load_readonly(&ro_ctx, &key, None)
        .err()
        .expect("oversized head.json must fail closed");
    assert_eq!(err_huge.code, ErrCode::ErrTampered);

    // Restore valid head.json, then tamper standby bank bytes -> fails closed ErrBankHashMismatch!
    fs::write(&hpath, &saved_head).expect("restore head.json");
    let standby_sha = ro.standby_info().unwrap().wasm_sha256.clone();
    let standby_path = bank::bank_wasm_path(&rw_ctx, p, &standby_sha).unwrap();
    let mut standby_bytes = fs::read(&standby_path).unwrap();
    let saved_standby = standby_bytes.clone();
    standby_bytes[0] ^= 0xFF;
    fs::write(&standby_path, &standby_bytes).unwrap();

    let err_sb = Bank::load_readonly(&ro_ctx, &key, None)
        .err()
        .expect("tampered standby bank must fail closed");
    assert_eq!(err_sb.code, ErrCode::ErrBankHashMismatch);
    assert_eq!(err_sb.exit_code(), 3);
    fs::write(&standby_path, &saved_standby).unwrap();

    // Red-check 3: 1-behind head.json (append a non-gen `stage` entry to ledger without updating head.json)
    // -> load_readonly MUST fail closed ErrTampered("recovery_required") without repairing disk!
    {
        let llock = fsx::lock_pilot(&rw_ctx.state, p).expect("lock");
        let entry = specbank::ledger::LedgerEntry {
            v: 1,
            seq: 0,
            ts: String::new(),
            pilot: p,
            event: "stage".to_string(),
            actor: Actor::Owner,
            r#gen: ro.head.r#gen,
            active: ro.head.active,
            a_sha: ro.head.banks.a.as_ref().map(|b| b.wasm_sha256.clone()),
            b_sha: ro.head.banks.b.as_ref().map(|b| b.wasm_sha256.clone()),
            cand_sha: None,
            spec_sha: ro.head.spec_sha.clone(),
            attempt: 0,
            gates: None,
            seed: None,
            receipt: None,
            promoted_count: ro.head.promoted_count,
            hidden_commit: Some(ro.head.hidden_commit.clone()),
            detail: "simulate crash before head write".to_string(),
            prev: String::new(),
        };
        ledger::append(&bank::ledger_path(&rw_ctx, p), &llock, entry).unwrap();
    }
    let err_behind = Bank::load_readonly(&ro_ctx, &key, None)
        .err()
        .expect("1-behind head.json must fail closed in load_readonly");
    assert_eq!(err_behind.code, ErrCode::ErrTampered);
    assert!(err_behind.detail.contains("recovery_required"));
    // Verify disk head.json was NOT mutated by load_readonly!
    assert_eq!(fs::read(&hpath).unwrap(), saved_head);
}

// ============================================================================
// 3. PilotKey, Strict CustomSpec & Raw JSON Duplicate-Key Rejection (R-CUSTOM.slug-and-isolation)
// ============================================================================

#[test]
fn custom_pilot_key_slug_validation_and_zero_builtin_shadowing() {
    let tmp = TempDir::new("slug");
    let pilots_dir = tmp.path().join("custom-pilots");
    fs::create_dir_all(&pilots_dir).unwrap();

    // Create a shadow folder named after a built-in pilot inside custom-pilots/.
    let shadow_dir = pilots_dir.join("ru-price-normalizer");
    fs::create_dir_all(&shadow_dir).unwrap();
    fs::write(shadow_dir.join("spec.json"), b"{}").unwrap();

    // Parsing built-in ALWAYS resolves to Builtin, NEVER Custom!
    let parsed = PilotKey::parse("ru-price-normalizer", Some(&pilots_dir)).expect("parse builtin");
    assert_eq!(parsed, PilotKey::Builtin(PilotId::RuPriceNormalizer));

    // Create one real custom pilot folder.
    let real_dir = pilots_dir.join("demo-sum");
    fs::create_dir_all(&real_dir).unwrap();
    fs::write(real_dir.join("spec.json"), b"{}").unwrap();

    // Without pilots_dir, custom pilot is rejected with ErrUnknownPilot.
    assert_eq!(
        PilotKey::parse("demo-sum", None).unwrap_err().code,
        ErrCode::ErrUnknownPilot
    );
    // With pilots_dir, it resolves cleanly.
    let parsed_c = PilotKey::parse("demo-sum", Some(&pilots_dir)).expect("parse custom");
    assert_eq!(parsed_c, PilotKey::Custom("demo-sum".to_string()));

    // list_available_pilots lists 3 built-ins + demo-sum and NEVER duplicates shadow builtin.
    let avail = custom::list_available_pilots(&repo_root(), Some(&pilots_dir)).unwrap();
    assert_eq!(avail.len(), 4);
    assert_eq!(avail[3], PilotKey::Custom("demo-sum".to_string()));

    // Negative slug red-checks:
    let bad_slugs = [
        "",
        "a",                   // len < 2
        &"a".repeat(33),       // len > 32
        "Upper-Case",          // uppercase
        "under_score",         // underscore
        "1starts-digit",       // starts with digit
        "-leading-dash",       // leading dash
        "trailing-dash-",      // trailing dash
        "double--dash",        // double dash
        "../escape",           // traversal
        "a.b",                 // dot
        "state",               // reserved
        "target",              // reserved
        "con",                 // Windows device name
        "nul",                 // Windows device name
        "com1",                // Windows device name
        "lpt9",                // Windows device name
        "ru-price-normalizer", // built-in shadowing
        "пилот",               // non-ASCII
    ];
    for s in bad_slugs {
        assert!(
            PilotKey::validate_custom_slug(s).is_err(),
            "slug {:?} MUST be rejected",
            s
        );
    }

    // Transparent serde matches v1 wire format byte-for-byte.
    let b_json = serde_json::to_string(&PilotKey::Builtin(PilotId::SwmFrameCodec)).unwrap();
    assert_eq!(b_json, "\"swm-frame-codec\"");
    let c_json = serde_json::to_string(&PilotKey::Custom("demo-sum".into())).unwrap();
    assert_eq!(c_json, "\"demo-sum\"");
    assert_eq!(
        serde_json::from_str::<PilotKey>(&b_json).unwrap(),
        PilotKey::Builtin(PilotId::SwmFrameCodec)
    );
    assert_eq!(
        serde_json::from_str::<PilotKey>(&c_json).unwrap(),
        PilotKey::Custom("demo-sum".into())
    );
}

#[test]
fn custom_spec_rejects_duplicate_keys_unknown_fields_bad_fuel_and_reserved_abi_codes() {
    // 1. Raw JSON duplicate-key detector (top-level, nested, \uXXXX escaped).
    assert!(custom::reject_duplicate_json_keys(r#"{"a":1,"b":{"c":2}}"#).is_ok());
    assert!(custom::reject_duplicate_json_keys(r#"{"a":1,"a":2}"#).is_err());
    assert!(custom::reject_duplicate_json_keys(r#"{"o":{"k":"x","k":"y"}}"#).is_err());
    assert!(custom::reject_duplicate_json_keys(r#"{"\u0061":1,"a":2}"#).is_err());
    assert!(custom::reject_duplicate_json_keys(r#"[{"x":1,"x":2}]"#).is_err());

    let tmp = TempDir::new("bad-spec");
    let pdir = tmp.path().join("bad-pilot");
    fs::create_dir_all(&pdir).unwrap();
    let sha = abi::sha256_hex(b"dummy");

    let write_and_load = |json: &str| {
        fs::write(pdir.join("spec.json"), json).unwrap();
        custom::load_custom_spec(&pdir, "bad-pilot")
    };

    // Valid baseline succeeds.
    let valid = format!(
        r#"{{
            "name": "bad-pilot",
            "lang": "c99",
            "abi": 1,
            "caps": 3,
            "max_in": 4096,
            "fuel_base": 50000,
            "fuel_per_byte": 200,
            "canary_k": 64,
            "fuzz_n": 1000,
            "error_codes": [-1, -5],
            "out_kind": "opaque",
            "input_kind": "bytes",
            "oracle": {{"kind": "python", "script": "bench/ref.py", "sha256": "{sha}"}},
            "laws": ["deterministic"]
        }}"#
    );
    assert!(write_and_load(&valid).is_ok());

    // Duplicate key in spec.json rejected!
    let dup = valid.replace(r#""abi": 1,"#, r#""abi": 1, "abi": 1,"#);
    assert!(write_and_load(&dup).is_err(), "duplicate key must fail");

    // Unknown field rejected (deny_unknown_fields)!
    let unk = valid.replace(r#""abi": 1,"#, r#""abi": 1, "shell_cmd": "whoami","#);
    assert!(write_and_load(&unk).is_err(), "unknown field must fail");

    // Unknown oracle kind ("shell") rejected!
    let bad_kind = valid.replace(r#""python""#, r#""shell""#);
    assert!(
        write_and_load(&bad_kind).is_err(),
        "shell oracle kind must fail"
    );

    // Reserved ABI error codes (-100, -101, -102) rejected!
    for reserved in [-100, -101, -102, 0, 5] {
        let bad_ec = valid.replace("[-1, -5]", &format!("[-1, {}]", reserved));
        assert!(
            write_and_load(&bad_ec).is_err(),
            "error_code {} must be rejected",
            reserved
        );
    }

    // Fuel bounds: fuel_base = 0, > 10M, fuel_per_byte > 10_000, overflow -> all rejected!
    assert!(write_and_load(&valid.replace("50000", "0")).is_err());
    assert!(write_and_load(&valid.replace("50000", "10000001")).is_err());
    assert!(write_and_load(&valid.replace("200", "10001")).is_err());
    assert!(write_and_load(&valid.replace("50000", "18446744073709551615")).is_err());

    // Unknown law rejected!
    let bad_law = valid.replace(r#""deterministic""#, r#""arbitrary-exec""#);
    assert!(write_and_load(&bad_law).is_err());

    // Oracle path traversal rejected!
    let bad_path = valid.replace(r#""bench/ref.py""#, r#""../escape.py""#);
    assert!(write_and_load(&bad_path).is_err());
}

// ============================================================================
// 4. Scaffold (`specbank new`), External Oracle Containment, Binary-Hijack Defense,
//    WasmRef Self-Oracle Rejection, OracleError Isolation & Witness Firewall
// ============================================================================

#[test]
fn custom_scaffold_refuses_repo_pilots_without_flag_and_builds_verified_pilot() {
    let tmp = TempDir::new("scaffold");
    let root = repo_root();

    // Red-check: refusing to scaffold into <repo_root>/pilots without --in-repo!
    // Use an isolated temporary repo root so a regression can NEVER touch the real checkout.
    let fake_repo = tmp.path().join("fake-repo");
    let fake_repo_pilots = fake_repo.join("pilots");
    fs::create_dir_all(&fake_repo_pilots).expect("create isolated fake repo pilots/");
    let err_repo = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "demo-sum".into(),
        dir: fake_repo_pilots.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: fake_repo,
    })
    .expect_err("scaffold into repo pilots/ must be refused without --in-repo");
    assert_eq!(err_repo.code, ErrCode::ErrUsage);
    assert!(
        fs::read_dir(&fake_repo_pilots)
            .expect("read isolated fake repo pilots/")
            .next()
            .is_none(),
        "refused scaffold must leave isolated repo pilots/ directory empty"
    );

    // Scaffold into external custom-pilots dir (Bytes + Utf8).
    let pilots_dir = tmp.path().join("custom-pilots");
    let rep_bytes = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "sum-bytes".into(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect("scaffold sum-bytes");
    assert_eq!(rep_bytes.files.len(), 8);
    assert!(fsx::is_valid_sha256_hex(&rep_bytes.oracle_sha256));

    // Refuses overwriting existing directory!
    let err_dup = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "sum-bytes".into(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect_err("scaffold must refuse overwriting existing dir");
    assert_eq!(err_dup.code, ErrCode::ErrStateExists);

    let rep_utf8 = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "utf8-count".into(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Utf8,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect("scaffold utf8-count");
    assert_eq!(rep_utf8.files.len(), 8);

    // Compile scaffolded slot.c and faulty.c with Clang, run G0, G1, Python oracle (--allow-external-oracle),
    // laws, BankCore::init_from_build, Bank::load_readonly, and witness::run_for_key!
    let state = tmp.path().join("state");
    let ctx = Ctx::open(&root, Some(&state)).expect("ctx");
    let tc = ctx.toolchain.as_ref().expect("clang toolchain required");

    let key = PilotKey::parse("utf8-count", Some(&pilots_dir)).expect("parse utf8-count");
    let pdir = custom::resolve_pilot_dir(&root, &key, Some(&pilots_dir)).unwrap();
    let cspec = custom::load_custom_spec(&pdir, "utf8-count").expect("load_custom_spec");
    let spec = cspec.to_spec();

    // Without --allow-external-oracle, opening python oracle MUST fail closed ErrUsage!
    let err_optin =
        OracleProvider::open(&ctx, &key, Some(&pilots_dir), OraclePolicy::default(), &[])
            .err()
            .expect("python oracle must require --allow-external-oracle");
    assert!(matches!(err_optin, OracleError::OptInRequired(_)));
    assert_eq!(
        specbank::error::SbError::from(err_optin).code,
        ErrCode::ErrUsage
    );

    // Witness firewall check: hidden_inputs_for_key succeeds with ZERO oracle execution!
    let hidden_raw = witness::hidden_inputs_for_key(&ctx, &key, Some(&pilots_dir))
        .expect("hidden_inputs_for_key must work without oracle opt-in");
    assert_eq!(hidden_raw.len(), 2);

    // Compile slot.c -> passes G0, golden G1, oracle diff, and custom laws!
    let slot_src = fs::read(pdir.join("slot.c")).unwrap();
    let build_good = compiler::compile(tc, &slot_src).expect("compile scaffold slot.c");
    let slot_good = Slot::load(&ctx.engine, &build_good.wasm, Some(&build_good.wasm_sha256))
        .expect("G0+G0b pass on scaffold slot.c");

    let golden = pilot::load_vectors(&pdir.join("golden.jsonl")).expect("load golden");
    for v in &golden {
        let (actual, _) = slot_good.call_fresh(
            &v.input,
            CallOpts {
                fuel: spec.fuel_budget(v.input.len()),
                canary: true,
            },
        );
        assert_eq!(actual, v.expect, "golden {} mismatch", v.id);
    }

    // With explicit opt-in, Python oracle evaluates batch cleanly and matches slot_good 100%!
    let mut oracle =
        OracleProvider::open(&ctx, &key, Some(&pilots_dir), OraclePolicy::new(true), &[])
            .expect("open opt-in python oracle");
    let corpus = custom::fuzz_inputs_for_key(
        &key,
        &spec,
        cspec.input_kind,
        &golden.iter().map(|v| v.input.clone()).collect::<Vec<_>>(),
        777,
        64,
    );
    assert!(
        !corpus.is_empty(),
        "fuzz_inputs_for_key must produce a non-empty corpus"
    );
    assert_eq!(corpus.len(), 64, "expected exact 64 fuzz inputs");
    let expected = oracle.try_eval_batch(&corpus).expect("python batch eval");
    assert_eq!(
        expected.len(),
        corpus.len(),
        "oracle batch output count must match corpus length"
    );
    for (inp, exp) in corpus.iter().zip(expected.iter()) {
        let (actual, _) = slot_good.call_fresh(
            inp,
            CallOpts {
                fuel: spec.fuel_budget(inp.len()),
                canary: true,
            },
        );
        assert_eq!(actual, *exp);
    }

    // Custom laws ("deterministic", "reject-invalid-utf8") pass on slot_good!
    let law_counts = custom::check_custom_laws(&slot_good, &spec, &cspec.laws, 99, 64)
        .expect("custom laws pass on slot_good");
    assert_eq!(law_counts.get("deterministic"), Some(&64));
    assert_eq!(law_counts.get("reject-invalid-utf8"), Some(&64));

    // faulty.c compiles through G0 but fails golden G1!
    let faulty_src = fs::read(pdir.join("faulty.c")).unwrap();
    let build_faulty = compiler::compile(tc, &faulty_src).expect("compile faulty.c");
    let slot_faulty = Slot::load(
        &ctx.engine,
        &build_faulty.wasm,
        Some(&build_faulty.wasm_sha256),
    )
    .expect("faulty passes G0");
    let any_g1_fail = golden.iter().any(|v| {
        let (actual, _) = slot_faulty.call_fresh(
            &v.input,
            CallOpts {
                fuel: spec.fuel_budget(v.input.len()),
                canary: true,
            },
        );
        actual != v.expect
    });
    assert!(any_g1_fail, "scaffold faulty.c must fail G1 golden");

    // BankCore::init_from_build + canary_pass + Bank::load_readonly + witness::run_for_key!
    let (mut bank_core, lock) = BankCore::init_from_build(
        &ctx,
        &key,
        Some(&pilots_dir),
        &build_good,
        &slot_src,
        GateMarks::pre_g4_pass(),
        true,
        42,
    )
    .expect("init_from_build custom");
    let canary_entry = KeyLedgerEntry {
        v: 1,
        seq: 0,
        ts: String::new(),
        pilot: key.clone(),
        event: "canary_pass".into(),
        actor: Actor::Host,
        r#gen: 1,
        active: BankPos::A,
        a_sha: None,
        b_sha: None,
        cand_sha: None,
        spec_sha: bank_core.head().spec_sha.clone(),
        attempt: 0,
        gates: Some(GateMarks {
            g0: GateMark::Pass,
            g1: GateMark::Pass,
            g2: GateMark::Pass,
            g3: GateMark::Pass,
            g4: GateMark::Pass,
        }),
        seed: None,
        receipt: None,
        promoted_count: 0,
        hidden_commit: None,
        detail: "canary pass".into(),
        prev: String::new(),
    };
    bank_core
        .record(&ctx, &lock, canary_entry)
        .expect("record canary_pass");
    drop(lock);

    let ro_ctx = Ctx::open_readonly(&root, Some(&state), None).expect("ro ctx");
    let ro = Bank::load_readonly(&ro_ctx, &key, Some(&pilots_dir)).expect("load_readonly custom");
    assert!(ro.is_verified_ready());
    assert_eq!(ro.head.status, Status::Healthy);

    // Witness clean pass on custom pilot with opt-in oracle!
    let wrep = witness::run_for_key(
        &ctx,
        &key,
        Some(&pilots_dir),
        16,
        Some(123),
        OraclePolicy::new(true),
    )
    .expect("witness clean on custom pilot");
    assert!(wrep.clean);
    assert!(!wrep.rolled_back);

    // Editing oracle file on disk invalidates load_readonly fail-closed!
    let ref_path = pdir.join("bench").join("ref.py");
    let saved_ref = fs::read(&ref_path).unwrap();
    let mut tampered_ref = saved_ref.clone();
    tampered_ref.extend_from_slice(b"\n# tampered\n");
    fs::write(&ref_path, &tampered_ref).unwrap();
    let err_oracle_edit = Bank::load_readonly(&ro_ctx, &key, Some(&pilots_dir))
        .err()
        .expect("tampered custom oracle must fail load_readonly");
    assert_eq!(err_oracle_edit.code, ErrCode::ErrTampered);
    fs::write(&ref_path, &saved_ref).unwrap();
}

#[test]
fn custom_oracle_binary_hijack_env_clear_timeout_bad_framing_and_node_support() {
    let tmp = TempDir::new("oracle-sec");
    let root = repo_root();

    // 1. Windows CWD / forbidden-dir binary-hijack defense red-check!
    let hijack_dir = tmp.path().join("evil-pilots-dir");
    fs::create_dir_all(&hijack_dir).unwrap();
    #[cfg(windows)]
    let fake_exe = hijack_dir.join("python.exe");
    #[cfg(not(windows))]
    let fake_exe = hijack_dir.join("python3");
    fs::write(&fake_exe, b"not a real python").unwrap();

    let hijack_err = custom::resolve_safe_interpreter(
        OracleKind::Python,
        std::slice::from_ref(&hijack_dir),
        Some(hijack_dir.as_os_str()),
    )
    .expect_err("interpreter inside forbidden pilots_dir must be rejected");
    assert!(matches!(hijack_err, OracleError::BinaryHijackBlocked(_)));

    // Relative PATH entry `.` when CWD would match is never searched blindly.
    let rel_path = OsString::from(".");
    let rel_err = custom::resolve_safe_interpreter(OracleKind::Python, &[], Some(&rel_path))
        .expect_err("relative-only PATH must not resolve interpreter");
    assert!(matches!(
        rel_err,
        OracleError::BinaryHijackBlocked(_) | OracleError::SpawnFailed(_)
    ));

    // 2. Verify env_clear (PATH/USERPROFILE) + isolated temp CWD in ONE real Python oracle execution!
    let pilots_dir = tmp.path().join("pilots");
    let pdir = pilots_dir.join("env-check");
    fs::create_dir_all(pdir.join("bench")).unwrap();
    let pilot_dir_py_lit = serde_json::to_string(&pdir.to_string_lossy().into_owned()).unwrap();
    let script = format!(
        r#"import os, struct, sys
stdin = sys.stdin.buffer
stdout = sys.stdout.buffer
(count,) = struct.unpack("<I", stdin.read(4))
# Fail loudly if parent env leaked OR if resolved CWD is inside pilot dir!
if "SPECBANK_ORACLE_ENV_LEAK_TEST" in os.environ:
    sys.stderr.write("ENV_LEAKED")
    sys.exit(9)
if "PATH" in os.environ or "USERPROFILE" in os.environ:
    sys.stderr.write("PARENT_ENV_NOT_CLEARED")
    sys.exit(11)
cwd_real = os.path.normcase(os.path.realpath(os.getcwd()))
pilot_real = os.path.normcase(os.path.realpath({pilot_dir_py_lit}))
if cwd_real == pilot_real or cwd_real.startswith(pilot_real + os.sep):
    sys.stderr.write("CWD_NOT_ISOLATED")
    sys.exit(10)
out = []
for _ in range(count):
    (n,) = struct.unpack("<I", stdin.read(4))
    data = stdin.read(n)
    out.append(struct.pack("<i", len(data)))
    out.append(data)
stdout.write(b"".join(out))
stdout.flush()
"#
    );
    let script_path = pdir.join("bench").join("ref.py");
    fs::write(&script_path, script.as_bytes()).unwrap();
    let sha = abi::sha256_hex(script.as_bytes());
    let spec_json = serde_json::json!({
        "name": "env-check",
        "lang": "c99",
        "abi": 1,
        "caps": 3,
        "max_in": 4096,
        "fuel_base": 50000,
        "fuel_per_byte": 200,
        "canary_k": 64,
        "fuzz_n": 100,
        "error_codes": [-1],
        "out_kind": "echo",
        "input_kind": "bytes",
        "oracle": {"kind": "python", "script": "bench/ref.py", "sha256": sha},
        "laws": ["deterministic"]
    });
    fs::write(pdir.join("spec.json"), spec_json.to_string()).unwrap();

    let eng = Engine::new().unwrap();
    let cspec = custom::load_custom_spec(&pdir, "env-check").unwrap();
    let mut oracle = CustomOracle::open(
        &eng,
        &pdir,
        Some(&pilots_dir),
        &tmp.path().join("state"),
        &cspec,
        OraclePolicy::new(true),
        &[],
    )
    .expect("open env-check oracle");
    let res = oracle
        .try_eval_batch(&[b"abc".to_vec(), b"".to_vec()])
        .expect("env_clear + isolated CWD python oracle must succeed");
    assert_eq!(res, vec![Outcome::Ok(b"abc".to_vec()), Outcome::Ok(vec![])]);

    // 3. Timeout enforcement red-check (400 ms cap kills 10 s sleeper!).
    let sleep_script = "import time; time.sleep(10)\n";
    fs::write(&script_path, sleep_script.as_bytes()).unwrap();
    let sha_sleep = abi::sha256_hex(sleep_script.as_bytes());
    let mut cspec_sleep = cspec.clone();
    cspec_sleep.oracle.as_mut().unwrap().sha256 = sha_sleep;
    let mut oracle_sleep = CustomOracle::open(
        &eng,
        &pdir,
        Some(&pilots_dir),
        &tmp.path().join("state"),
        &cspec_sleep,
        OraclePolicy {
            allow_external_oracle: true,
            timeout_ms: 350,
        },
        &[],
    )
    .expect("open sleeper oracle");
    let err_to = oracle_sleep
        .try_eval_one(b"x")
        .expect_err("sleeping oracle must time out");
    assert!(matches!(err_to, OracleError::Timeout { .. }));

    // 4. Bad framing (trailing bytes) red-check!
    let trail_script = r#"import struct, sys
sys.stdin.buffer.read()
sys.stdout.buffer.write(struct.pack("<i", 1) + b"A" + b"EXTRA")
"#;
    fs::write(&script_path, trail_script.as_bytes()).unwrap();
    let mut cspec_trail = cspec.clone();
    cspec_trail.oracle.as_mut().unwrap().sha256 = abi::sha256_hex(trail_script.as_bytes());
    let mut oracle_trail = CustomOracle::open(
        &eng,
        &pdir,
        Some(&pilots_dir),
        &tmp.path().join("state"),
        &cspec_trail,
        OraclePolicy::new(true),
        &[],
    )
    .unwrap();
    let err_trail = oracle_trail
        .try_eval_one(b"x")
        .expect_err("trailing stdout bytes must fail BadFraming");
    assert!(matches!(err_trail, OracleError::BadFraming(_)));

    // 5. Node.js oracle (`--no-addons` + binary batch framing) works end-to-end!
    let node_dir = pilots_dir.join("node-echo");
    fs::create_dir_all(node_dir.join("bench")).unwrap();
    let node_script = r#"const fs = require("node:fs");
const buf = fs.readFileSync(0);
const count = buf.readUInt32LE(0);
let off = 4;
const chunks = [];
for (let i = 0; i < count; i++) {
  const len = buf.readUInt32LE(off);
  off += 4;
  const item = buf.subarray(off, off + len);
  off += len;
  const hdr = Buffer.allocUnsafe(4);
  hdr.writeInt32LE(item.length, 0);
  chunks.push(hdr, item);
}
fs.writeFileSync(1, Buffer.concat(chunks));
"#;
    let node_script_path = node_dir.join("bench").join("ref.js");
    fs::write(&node_script_path, node_script.as_bytes()).unwrap();
    let node_sha = abi::sha256_hex(node_script.as_bytes());
    let node_spec_json = serde_json::json!({
        "name": "node-echo",
        "lang": "c99",
        "abi": 1,
        "caps": 3,
        "max_in": 4096,
        "fuel_base": 50000,
        "fuel_per_byte": 200,
        "canary_k": 64,
        "fuzz_n": 100,
        "error_codes": [-1],
        "out_kind": "echo",
        "input_kind": "bytes",
        "oracle": {"kind": "node", "script": "bench/ref.js", "sha256": node_sha},
        "laws": ["deterministic"]
    });
    fs::write(node_dir.join("spec.json"), node_spec_json.to_string()).unwrap();

    let node_cspec = custom::load_custom_spec(&node_dir, "node-echo").unwrap();
    let mut node_oracle = CustomOracle::open(
        &eng,
        &node_dir,
        Some(&pilots_dir),
        &tmp.path().join("state"),
        &node_cspec,
        OraclePolicy::new(true),
        &[],
    )
    .expect("open node oracle");
    let node_res = node_oracle
        .try_eval_batch(&[b"node-ok".to_vec()])
        .expect("node oracle batch eval");
    assert_eq!(node_res, vec![Outcome::Ok(b"node-ok".to_vec())]);
    let _ = root;
}

#[test]
fn custom_wasm_ref_oracle_rejects_self_sha_and_isolates_oracle_trap_from_candidate_trap() {
    let tmp = TempDir::new("wasm-ref");
    let root = repo_root();
    let state = tmp.path().join("state");
    let ctx = Ctx::open(&root, Some(&state)).expect("ctx");
    let tc = ctx.toolchain.as_ref().expect("clang toolchain");

    // Compile two distinct C99 modules:
    // 1) trapping_ref.c -> exhausts fuel (TrapKind::FuelExhausted) on in[0] == 0 via 200k-step LCG
    // 2) candidate.c    -> also exhausts fuel on in[0] == 0 (different WASM SHA!)
    let ref_c = r#"#include "slot_abi.h"
static void slot_reset_impl(void) {}
static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    if (cap < 1u) return SLOT_E_OUT_CAP;
    if (n >= 2u && in[0] == 0u) {
        u32 s = (u32)in[1];
        for (u32 k = 0; k < 200000u; k++) {
            s = (s * 1103515245u + 12345u) ^ (u32)in[k & 1u];
        }
        out[0] = (u8)(s & 0xFFu);
        return 1;
    }
    if (n >= 2u && in[0] == 1u) {
        out[0] = in[1];
        return 1;
    }
    out[0] = (u8)(n & 0xFFu);
    return 1;
}
SLOT_DEFINE()
"#;
    let cand_c = r#"#include "slot_abi.h"
static void slot_reset_impl(void) {}
static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    if (cap < 2u) return SLOT_E_OUT_CAP;
    if (n >= 2u && in[0] == 0u) {
        u32 s = (u32)in[1] + 7u;
        for (u32 k = 0; k < 200000u; k++) {
            s = (s * 1664525u + 1013904223u) ^ (u32)in[k & 1u];
        }
        out[0] = (u8)(s & 0xFFu);
        return 1;
    }
    if (n >= 2u && in[0] == 1u) {
        out[0] = in[1];
        return 1;
    }
    out[0] = (u8)(n & 0xFFu);
    if (n == 99999u) { out[1] = 0xAAu; }
    return 1;
}
SLOT_DEFINE()
"#;
    let build_ref = compiler::compile(tc, ref_c.as_bytes()).expect("compile ref_c");
    let build_cand = compiler::compile(tc, cand_c.as_bytes()).expect("compile cand_c");
    assert_ne!(build_ref.wasm_sha256, build_cand.wasm_sha256);

    let pilots_dir = tmp.path().join("custom-pilots");
    let pdir = pilots_dir.join("trap-iso");
    fs::create_dir_all(pdir.join("hidden")).unwrap();
    fs::create_dir_all(pdir.join("oracle")).unwrap();

    fs::write(pdir.join("oracle").join("ref.wasm"), &build_ref.wasm).unwrap();
    fs::write(pdir.join("SPEC.md"), "# trap-iso\n").unwrap();
    fs::write(pdir.join("slot.c"), cand_c.as_bytes()).unwrap();
    fs::write(pdir.join("faulty.c"), cand_c.as_bytes()).unwrap();
    fs::write(
        pdir.join("golden.jsonl"),
        "{\"id\":\"G-001\",\"in_utf8\":\"ok\",\"ret\":1,\"out_hex\":\"02\"}\n",
    )
    .unwrap();
    // Hidden vector (hex 0005) triggers IntDivByZero trap in BOTH oracle AND candidate!
    fs::write(
        pdir.join("hidden").join("witness_hidden.jsonl"),
        "{\"id\":\"W-001\",\"encoding\":\"hex\",\"in\":\"0005\",\"repeat\":null,\"expect_ret\":1}\n",
    )
    .unwrap();
    let spec_json = serde_json::json!({
        "name": "trap-iso",
        "lang": "c99",
        "abi": 1,
        "caps": 3,
        "max_in": 4096,
        "fuel_base": 50000,
        "fuel_per_byte": 200,
        "canary_k": 64,
        "fuzz_n": 100,
        "error_codes": [-1],
        "out_kind": "byte1",
        "input_kind": "bytes",
        "oracle": {"kind": "wasm_ref", "wasm": "oracle/ref.wasm", "sha256": build_ref.wasm_sha256},
        "laws": ["deterministic"]
    });
    fs::write(pdir.join("spec.json"), spec_json.to_string()).unwrap();

    let key = PilotKey::parse("trap-iso", Some(&pilots_dir)).expect("parse trap-iso");

    // 1. wasm_ref works in ZERO-TRUST default mode (NO allow_external_oracle!)
    //    AND rejects self-oracle when forbidden_wasm_shas contains oracle.sha256!
    let err_self = OracleProvider::open(
        &ctx,
        &key,
        Some(&pilots_dir),
        OraclePolicy::default(),
        &[build_ref.wasm_sha256.as_str()],
    )
    .err()
    .expect("wasm_ref matching candidate/bank SHA must fail closed");
    assert!(matches!(err_self, OracleError::SameArtifactAsCandidate(_)));

    // 2. Opening with different candidate SHA succeeds cleanly!
    let mut oracle = OracleProvider::open(
        &ctx,
        &key,
        Some(&pilots_dir),
        OraclePolicy::default(),
        &[build_cand.wasm_sha256.as_str()],
    )
    .expect("wasm_ref default zero-trust open");
    assert_eq!(oracle.try_eval_one(b"ok").unwrap(), Outcome::Ok(vec![2]));
    assert_eq!(
        oracle.try_eval_one(&[0x01, 0x05]).unwrap(),
        Outcome::Ok(vec![5])
    );
    let trap_err = oracle.try_eval_one(&[0x00, 0x05]).expect_err(
        "trapping wasm_ref oracle MUST return Err(OracleError::WasmTrap), never Outcome::Trap",
    );
    assert!(matches!(trap_err, OracleError::WasmTrap(_)));

    // 3. Witness red-check: initialize BankCore with candidate (which ALSO traps on "TRAP").
    //    witness::run_for_key MUST fail closed with ErrOracleMismatch("oracle_unavailable: ...")
    //    instead of "double-trap PASS", MUST NOT promote any counterexample, MUST NOT consume
    //    the hidden vector, and MUST NOT append to ledger!
    let (_bc, lock) = BankCore::init_from_build(
        &ctx,
        &key,
        Some(&pilots_dir),
        &build_cand,
        cand_c.as_bytes(),
        GateMarks::pre_g4_pass(),
        true,
        1,
    )
    .expect("init trap-iso");
    drop(lock);

    let ledger_before = fs::read(bank::ledger_path_for_key(&ctx, &key)).unwrap();
    let err_wit = witness::run_for_key(
        &ctx,
        &key,
        Some(&pilots_dir),
        0,
        Some(1),
        OraclePolicy::default(),
    )
    .expect_err("witness with trapping oracle must fail closed, never double-trap PASS");
    assert_eq!(err_wit.code, ErrCode::ErrOracleMismatch);
    assert!(err_wit.detail.contains("oracle_unavailable"));

    // Zero side effects on promoted.jsonl, witness_consumed.jsonl, or ledger.jsonl!
    assert!(
        fs::read(bank::promoted_path_for_key(&ctx, &key))
            .unwrap()
            .is_empty(),
        "oracle error must NEVER promote a counterexample"
    );
    assert!(
        !bank::witness_consumed_path_for_key(&ctx, &key).exists(),
        "oracle error must NEVER mark a hidden vector consumed"
    );
    assert_eq!(
        fs::read(bank::ledger_path_for_key(&ctx, &key)).unwrap(),
        ledger_before,
        "oracle error must NEVER append to ledger"
    );
}

#[test]
fn witness_firewall_load_hidden_inputs_only_never_executes_oracle() {
    let tmp = TempDir::new("wf-no-exec");
    let root = repo_root();
    let pilots_dir = tmp.path().join("custom-pilots");
    let pdir = pilots_dir.join("no-exec");
    fs::create_dir_all(pdir.join("hidden")).unwrap();
    fs::create_dir_all(pdir.join("bench")).unwrap();

    // Oracle script that writes a canary file if EVER executed.
    let canary_file = tmp.path().join("ORACLE_WAS_EXECUTED.flag");
    let canary_script = format!(
        "open({:?}, 'w').write('BOOM')\n",
        canary_file.to_string_lossy()
    );
    fs::write(pdir.join("bench").join("ref.py"), canary_script.as_bytes()).unwrap();
    let sha = abi::sha256_hex(canary_script.as_bytes());
    let spec_json = serde_json::json!({
        "name": "no-exec",
        "lang": "c99",
        "abi": 1,
        "caps": 3,
        "max_in": 4096,
        "fuel_base": 50000,
        "fuel_per_byte": 200,
        "canary_k": 64,
        "fuzz_n": 100,
        "error_codes": [-1],
        "out_kind": "opaque",
        "input_kind": "utf8",
        "oracle": {"kind": "python", "script": "bench/ref.py", "sha256": sha},
        "laws": ["deterministic"]
    });
    fs::write(pdir.join("spec.json"), spec_json.to_string()).unwrap();

    // Hidden file with utf8, hex, AND repeat encodings (and bogus expect_ret that would fail if checked!).
    let hidden_path = pdir.join("hidden").join("witness_hidden.jsonl");
    fs::write(
        &hidden_path,
        concat!(
            "{\"id\":\"H-1\",\"encoding\":\"utf8\",\"in\":\"секретный-вектор\",\"repeat\":null,\"expect_ret\":999}\n",
            "{\"id\":\"H-2\",\"encoding\":\"hex\",\"in\":\"deadbeef\",\"repeat\":null}\n",
            "{\"id\":\"H-3\",\"encoding\":\"repeat\",\"in\":\"ff\",\"repeat\":{\"pattern_hex\":\"aa\",\"count\":4}}\n"
        ),
    )
    .unwrap();

    let raw = pilot::load_hidden_inputs_only(&hidden_path).expect("load_hidden_inputs_only");
    assert_eq!(raw.len(), 3);
    assert_eq!(raw[0], "секретный-вектор".as_bytes());
    assert_eq!(raw[1], vec![0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(raw[2], vec![0xAA, 0xAA, 0xAA, 0xAA, 0xFF]);
    assert!(
        !canary_file.exists(),
        "load_hidden_inputs_only MUST NEVER execute any oracle"
    );

    // Also via witness::hidden_inputs_for_key on custom pilot (using read-only Ctx)!
    let ro_ctx = Ctx::open_readonly(&root, Some(&tmp.path().join("state")), None).unwrap();
    let key = PilotKey::parse("no-exec", Some(&pilots_dir)).unwrap();
    let w_inputs = witness::hidden_inputs_for_key(&ro_ctx, &key, Some(&pilots_dir))
        .expect("witness::hidden_inputs_for_key");
    assert_eq!(w_inputs, raw);
    assert!(
        !canary_file.exists(),
        "witness::hidden_inputs_for_key MUST NEVER execute any oracle"
    );

    // And built-in witness::hidden_inputs returns exact hidden vectors with zero oracle calls.
    let builtin_hidden =
        witness::hidden_inputs(&ro_ctx, PilotId::RuPriceNormalizer).expect("builtin hidden_inputs");
    assert!(!builtin_hidden.is_empty());
}

#[test]
fn bank_core_custom_full_lifecycle_fault_witness_rollback_and_torn_tail_repair() {
    let tmp = TempDir::new("custom-lifecycle");
    let root = repo_root();
    let pilots_dir = tmp.path().join("custom-pilots");
    let state = tmp.path().join("state");

    custom::scaffold_pilot(&ScaffoldOpts {
        slug: "sum-bytes".into(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect("scaffold sum-bytes");

    let ctx = Ctx::open(&root, Some(&state)).expect("ctx");
    let tc = ctx.toolchain.as_ref().expect("clang toolchain");
    let key = PilotKey::parse("sum-bytes", Some(&pilots_dir)).expect("parse custom");
    let pdir = custom::resolve_pilot_dir(&root, &key, Some(&pilots_dir)).unwrap();
    let slot_src = fs::read(pdir.join("slot.c")).unwrap();
    let build_good = compiler::compile(tc, &slot_src).expect("compile slot.c");

    // 1. Init Bank A good + canary_pass -> gen 1 HEALTHY.
    let (mut bank_core, lock) = BankCore::init_from_build(
        &ctx,
        &key,
        Some(&pilots_dir),
        &build_good,
        &slot_src,
        GateMarks::pre_g4_pass(),
        true,
        42,
    )
    .expect("init BankCore");
    bank_core
        .record(
            &ctx,
            &lock,
            KeyLedgerEntry {
                v: 1,
                seq: 0,
                ts: String::new(),
                pilot: key.clone(),
                event: "canary_pass".into(),
                actor: Actor::Host,
                r#gen: 1,
                active: BankPos::A,
                a_sha: None,
                b_sha: None,
                cand_sha: None,
                spec_sha: bank_core.head().spec_sha.clone(),
                attempt: 0,
                gates: Some(GateMarks {
                    g0: GateMark::Pass,
                    g1: GateMark::Pass,
                    g2: GateMark::Pass,
                    g3: GateMark::Pass,
                    g4: GateMark::Pass,
                }),
                seed: None,
                receipt: None,
                promoted_count: 0,
                hidden_commit: None,
                detail: "init canary pass".into(),
                prev: String::new(),
            },
        )
        .expect("canary_pass");

    // 2. Inject faulty.c into Bank B -> gen 2 DEGRADED, Bank A standby.
    let gen2 = bank_core.fault(&ctx, &lock).expect("fault custom pilot");
    assert_eq!(gen2, 2);
    assert_eq!(bank_core.head().active, BankPos::B);
    assert_eq!(bank_core.head().status, Status::Degraded);
    drop(lock);

    // 3. witness::run_for_key detects faulty Bank B via Python oracle, promotes 1 counterexample,
    //    quarantines faulty Bank B, checks Bank A, and auto-rolls back to Bank A at gen 3
    //    (Bank A stays Degraded / !is_verified_ready() until re-verified against the changed contract)!
    let wrep = witness::run_for_key(
        &ctx,
        &key,
        Some(&pilots_dir),
        16,
        Some(7),
        OraclePolicy::new(true),
    )
    .expect("witness hit + rollback on custom pilot");
    assert!(!wrep.clean);
    assert!(wrep.rolled_back);
    assert_eq!(wrep.new_gen, 3);
    assert!(wrep.promoted_sha256.is_some());

    // 4. Verify Bank::load_readonly matches gen 3 DEGRADED (unverified under new spec_sha) + promoted_count == 1!
    let ro_ctx = Ctx::open_readonly(&root, Some(&state), None).expect("ro ctx");
    let ro =
        Bank::load_readonly(&ro_ctx, &key, Some(&pilots_dir)).expect("load_readonly post-rollback");
    assert_eq!(ro.head.r#gen, 3);
    assert_eq!(ro.head.active, BankPos::A);
    assert_eq!(ro.head.promoted_count, 1);
    assert_eq!(ro.head.status, Status::Degraded);
    assert!(!ro.is_verified_ready());

    // 5. Torn-tail repair for PilotKey works cleanly and logs a `repair` event!
    let lpath = bank::ledger_path_for_key(&ctx, &key);
    let mut raw = fs::read(&lpath).unwrap();
    raw.extend_from_slice(b"{\"v\":1,\"seq\":999,\"torn");
    fs::write(&lpath, &raw).unwrap();

    // Read-only loader MUST fail closed on torn tail!
    let err_torn = Bank::load_readonly(&ro_ctx, &key, Some(&pilots_dir))
        .err()
        .expect("torn tail must fail load_readonly");
    assert_eq!(err_torn.code, ErrCode::ErrLedgerIntegrity);

    let rlock = fsx::lock_key(&ctx.state, &key).unwrap();
    let repaired = ledger::repair_torn_tail_for_key(&lpath, &rlock)
        .expect("repair torn tail")
        .expect("repair entry returned");
    assert_eq!(repaired.event, "repair");
    drop(rlock);

    // BankCore::load recovers 1-behind head.json cleanly after repair!
    let recovered =
        BankCore::load(&ctx, &key, Some(&pilots_dir)).expect("BankCore recover after repair");
    assert_eq!(recovered.head().ledger_seq, repaired.seq);
    assert_eq!(recovered.head().r#gen, 3);

    // And now load_readonly succeeds again!
    let ro_after = Bank::load_readonly(&ro_ctx, &key, Some(&pilots_dir))
        .expect("load_readonly after recovery");
    assert_eq!(ro_after.head.ledger_seq, repaired.seq);
}

// ============================================================================
// 5. Wave 6 Audit Regression Tests (V2-S2-01, 03, 04, 06, 07, 08)
// ============================================================================

#[test]
fn fsx_lock_key_existing_fails_missing_without_creating_state_dir() {
    let tmp = TempDir::new("lock-existing");
    let root = repo_root();
    let state = tmp.path().join("state");
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);

    // Uninitialized state dir: lock_key_existing MUST return ErrStateMissing and NEVER create dir or .lock!
    let err = fsx::lock_key_existing(&state, &key)
        .err()
        .expect("lock_key_existing must fail on missing state dir");
    assert_eq!(err.code, ErrCode::ErrStateMissing);
    assert!(!state.exists(), "state dir must not be created");
    assert!(
        !state.join(key.name()).exists(),
        "pilot dir must not be created"
    );

    // Subsequent Bank::init MUST succeed cleanly (not bricked with ErrStateExists!).
    let ctx = Ctx::open(&root, Some(&state)).expect("ctx");
    let _bank = Bank::init(&ctx, p, false, 7).expect("init after failed lock_key_existing");

    // Once initialized, lock_key_existing succeeds and shares exclusion with lock_pilot.
    let klock = fsx::lock_key_existing(&ctx.state, &key).expect("lock_key_existing on initialized");
    assert_eq!(
        fsx::lock_pilot(&ctx.state, p).err().unwrap().code,
        ErrCode::ErrLocked
    );
    drop(klock);
}

#[test]
fn custom_oracle_timeout_kills_orphaned_grandchild_holding_stdout_pipe() {
    let tmp = TempDir::new("grandchild-timeout");
    let pilots_dir = tmp.path().join("pilots");
    let pdir = pilots_dir.join("orphan-pipe");
    fs::create_dir_all(pdir.join("bench")).unwrap();

    // Direct child writes valid output, spawns a 10s grandchild inheriting stdout pipe, and exits 0 immediately!
    let script = r#"import struct, subprocess, sys
stdin = sys.stdin.buffer
(count,) = struct.unpack("<I", stdin.read(4))
for _ in range(count):
    (n,) = struct.unpack("<I", stdin.read(4))
    _ = stdin.read(n)
subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(10)"],
    stdin=subprocess.DEVNULL,
    stdout=sys.stdout.buffer,
    stderr=sys.stderr.buffer,
    close_fds=False,
)
sys.stdout.buffer.write(struct.pack("<i", 1) + b"X")
sys.stdout.buffer.flush()
sys.exit(0)
"#;
    let script_path = pdir.join("bench").join("ref.py");
    fs::write(&script_path, script.as_bytes()).unwrap();
    let sha = abi::sha256_hex(script.as_bytes());
    let spec_json = serde_json::json!({
        "name": "orphan-pipe",
        "lang": "c99",
        "abi": 1,
        "caps": 3,
        "max_in": 4096,
        "fuel_base": 50000,
        "fuel_per_byte": 200,
        "canary_k": 64,
        "fuzz_n": 100,
        "error_codes": [-1],
        "out_kind": "opaque",
        "input_kind": "bytes",
        "oracle": {"kind": "python", "script": "bench/ref.py", "sha256": sha},
        "laws": ["deterministic"]
    });
    fs::write(pdir.join("spec.json"), spec_json.to_string()).unwrap();

    let eng = Engine::new().unwrap();
    let cspec = custom::load_custom_spec(&pdir, "orphan-pipe").unwrap();
    let mut oracle = CustomOracle::open(
        &eng,
        &pdir,
        Some(&pilots_dir),
        &tmp.path().join("state"),
        &cspec,
        OraclePolicy {
            allow_external_oracle: true,
            timeout_ms: 450,
        },
        &[],
    )
    .expect("open orphan-pipe oracle");

    let t0 = std::time::Instant::now();
    let err = oracle
        .try_eval_one(b"hello")
        .expect_err("orphaned grandchild holding stdout pipe past deadline must return Timeout");
    let elapsed = t0.elapsed();
    assert!(matches!(err, OracleError::Timeout { timeout_ms: 450 }));
    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "oracle timed out in {:?}; must not hang 10s waiting for grandchild pipe EOF",
        elapsed
    );
}

#[test]
fn bank_rollback_refuses_mutated_spec_sha_without_reverification() {
    let tmp = TempDir::new("rollback-spec-change");
    let root = repo_root();
    let pilots_dir = tmp.path().join("custom-pilots");
    let state = tmp.path().join("state");

    custom::scaffold_pilot(&ScaffoldOpts {
        slug: "rb-guard".into(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect("scaffold rb-guard");

    let ctx = Ctx::open(&root, Some(&state)).expect("ctx");
    let tc = ctx.toolchain.as_ref().expect("clang toolchain");
    let key = PilotKey::parse("rb-guard", Some(&pilots_dir)).expect("parse");
    let pdir = custom::resolve_pilot_dir(&root, &key, Some(&pilots_dir)).unwrap();
    let slot_src = fs::read(pdir.join("slot.c")).unwrap();
    let build_good = compiler::compile(tc, &slot_src).expect("compile slot.c");

    let (mut bank_core, lock) = BankCore::init_from_build(
        &ctx,
        &key,
        Some(&pilots_dir),
        &build_good,
        &slot_src,
        GateMarks::pre_g4_pass(),
        true,
        42,
    )
    .expect("init");
    let gen2 = bank_core.fault(&ctx, &lock).expect("fault -> gen 2");
    assert_eq!(gen2, 2);

    // Mutate golden.jsonl on disk (contract changes S1 -> S2).
    let golden_path = pdir.join("golden.jsonl");
    let saved_golden = fs::read(&golden_path).unwrap();
    let mut mutated = saved_golden.clone();
    mutated.extend_from_slice(
        b"{\"id\":\"G-999\",\"in_hex\":\"02\",\"ret\":4,\"out_hex\":\"02000000\"}\n",
    );
    fs::write(&golden_path, &mutated).unwrap();

    // Rollback MUST fail closed ErrStaleIncident instead of stamping S2 onto old S1 marks!
    let ledger_before = fs::read(bank::ledger_path_for_key(&ctx, &key)).unwrap();
    let err = bank_core
        .rollback(&ctx, &lock, Actor::Owner, "stale contract rollback")
        .expect_err("rollback with mutated contract spec_sha must fail ErrStaleIncident");
    assert_eq!(err.code, ErrCode::ErrStaleIncident);
    assert_eq!(bank_core.head().r#gen, 2);
    assert_eq!(
        fs::read(bank::ledger_path_for_key(&ctx, &key)).unwrap(),
        ledger_before
    );

    // Restoring S1 allows rollback to proceed cleanly.
    fs::write(&golden_path, &saved_golden).unwrap();
    let gen3 = bank_core
        .rollback(&ctx, &lock, Actor::Owner, "valid rollback")
        .expect("rollback succeeds when contract matches head.spec_sha");
    assert_eq!(gen3, 3);
}

#[test]
fn witness_standby_oracle_failure_leaves_zero_disk_mutations_and_unconsumed_hidden() {
    let tmp = TempDir::new("wit-standby-fail");
    let root = repo_root();
    let pilots_dir = tmp.path().join("custom-pilots");
    let state = tmp.path().join("state");

    custom::scaffold_pilot(&ScaffoldOpts {
        slug: "wit-atomic".into(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect("scaffold wit-atomic");

    // Replace bench/ref.py with an oracle that succeeds on batch #1 (small active witness batch,
    // count <= 32) and fails (exit 7) on batch #2 (standby G3a batch, count > 100)!
    let pdir = pilots_dir.join("wit-atomic");
    let flaky_oracle = r#"import struct, sys
MAX_IN = 4096
stdin = sys.stdin.buffer
stdout = sys.stdout.buffer
(count,) = struct.unpack("<I", stdin.read(4))
if count > 50:
    sys.stderr.write("SIMULATED_STANDBY_ORACLE_OUTAGE")
    sys.exit(7)
out = []
for _ in range(count):
    (n,) = struct.unpack("<I", stdin.read(4))
    data = stdin.read(n)
    if len(data) > MAX_IN:
        out.append(struct.pack("<i", -5))
    else:
        out.append(struct.pack("<i", 4) + struct.pack("<I", sum(data) & 0xFFFFFFFF))
stdout.write(b"".join(out))
stdout.flush()
"#;
    let ref_path = pdir.join("bench").join("ref.py");
    fs::write(&ref_path, flaky_oracle.as_bytes()).unwrap();
    let new_oracle_sha = abi::sha256_hex(flaky_oracle.as_bytes());
    let spec_path = pdir.join("spec.json");
    let mut spec_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&spec_path).unwrap()).unwrap();
    spec_val["oracle"]["sha256"] = serde_json::Value::String(new_oracle_sha);
    fs::write(&spec_path, serde_json::to_vec_pretty(&spec_val).unwrap()).unwrap();

    let ctx = Ctx::open(&root, Some(&state)).expect("ctx");
    let tc = ctx.toolchain.as_ref().expect("clang toolchain");
    let key = PilotKey::parse("wit-atomic", Some(&pilots_dir)).expect("parse");
    let slot_src = fs::read(pdir.join("slot.c")).unwrap();
    let build_good = compiler::compile(tc, &slot_src).expect("compile slot.c");

    let (mut bank_core, lock) = BankCore::init_from_build(
        &ctx,
        &key,
        Some(&pilots_dir),
        &build_good,
        &slot_src,
        GateMarks::pre_g4_pass(),
        true,
        42,
    )
    .expect("init");
    let _ = bank_core
        .fault(&ctx, &lock)
        .expect("fault -> Bank B faulty, Bank A good standby");
    drop(lock);

    let ledger_before = fs::read(bank::ledger_path_for_key(&ctx, &key)).unwrap();
    let head_before = fs::read(bank::head_path_for_key(&ctx, &key)).unwrap();

    // Run witness with rounds=0 (only the 2 hidden inputs -> count=2 succeeds; standby check -> count>200 fails!).
    let err = witness::run_for_key(
        &ctx,
        &key,
        Some(&pilots_dir),
        0,
        Some(1),
        OraclePolicy::new(true),
    )
    .expect_err("oracle outage during standby verify must fail closed");
    assert_eq!(err.code, ErrCode::ErrOracleMismatch);
    assert!(err.detail.contains("oracle_unavailable"));

    // ZERO disk mutations: promoted.jsonl empty, witness_consumed.jsonl absent, ledger & head untouched,
    // no witness receipt written!
    assert!(
        fs::read(bank::promoted_path_for_key(&ctx, &key))
            .unwrap()
            .is_empty(),
        "V2-S2-01: standby oracle outage must NOT write promoted.jsonl"
    );
    assert!(
        !bank::witness_consumed_path_for_key(&ctx, &key).exists(),
        "V2-S2-01: standby oracle outage must NOT consume hidden vector"
    );
    assert_eq!(
        fs::read(bank::ledger_path_for_key(&ctx, &key)).unwrap(),
        ledger_before,
        "V2-S2-01: standby oracle outage must NOT write witness_hit to ledger"
    );
    assert_eq!(
        fs::read(bank::head_path_for_key(&ctx, &key)).unwrap(),
        head_before,
        "V2-S2-01: standby oracle outage must NOT mutate head.json"
    );
    let receipts_dir = bank::pilot_state_dir_for_key(&ctx, &key).join("receipts");
    assert_eq!(
        fs::read_dir(&receipts_dir).unwrap().count(),
        0,
        "V2-S2-01: standby oracle outage must NOT leave witness receipt"
    );
}

#[test]
fn ledger_append_and_repair_refuse_exceeding_max_bytes_before_write() {
    let tmp = TempDir::new("ledger-max-bytes");
    let key = PilotKey::Custom("cap-test".into());
    let lock = fsx::lock_key(tmp.path(), &key).expect("lock");
    let lpath = tmp.path().join("cap-test").join("ledger.jsonl");

    let sha = "a".repeat(64);
    let init_entry = KeyLedgerEntry {
        v: 1,
        seq: 1,
        ts: "2026-12-16T00:00:00Z".into(),
        pilot: key.clone(),
        event: "init".into(),
        actor: Actor::Owner,
        r#gen: 1,
        active: BankPos::A,
        a_sha: Some(sha.clone()),
        b_sha: None,
        cand_sha: Some(sha.clone()),
        spec_sha: sha.clone(),
        attempt: 0,
        gates: None,
        seed: None,
        receipt: None,
        promoted_count: 0,
        hidden_commit: None,
        detail: "init".into(),
        prev: ledger::GENESIS_PREV.into(),
    };
    let mut base_json = serde_json::to_vec(&init_entry).unwrap();
    // Pad with valid JSON whitespace before the closing '}' so line 1 is (32 MiB - 64 B), valid JSON!
    assert_eq!(base_json.pop(), Some(b'}'));
    let target_len = (ledger::MAX_LEDGER_BYTES as usize) - 64;
    let pad = target_len - base_json.len() - 2; // '}' + '\n'
    base_json.extend(std::iter::repeat_n(b' ', pad));
    base_json.push(b'}');
    base_json.push(b'\n');
    assert_eq!(base_json.len(), target_len);
    fs::write(&lpath, &base_json).unwrap();

    // Existing file is valid and readable under MAX_LEDGER_BYTES.
    let (entries, _) =
        ledger::read_verified_for_key_with_tip(&lpath).expect("valid 32MiB-64B ledger");
    assert_eq!(entries.len(), 1);

    // Appending seq 2 (~300 B) would exceed 32 MiB -> MUST fail closed ErrLedgerIntegrity BEFORE writing!
    let next_entry = KeyLedgerEntry {
        seq: 0,
        event: "stage".into(),
        detail: "exceeds 32 MiB".into(),
        ..init_entry.clone()
    };
    let err_app = ledger::append_for_key(&lpath, &lock, next_entry)
        .expect_err("append exceeding MAX_LEDGER_BYTES must fail closed");
    assert_eq!(err_app.code, ErrCode::ErrLedgerIntegrity);
    assert_eq!(
        fs::metadata(&lpath).unwrap().len() as usize,
        target_len,
        "V2-S2-07: failed append must not modify ledger.jsonl on disk"
    );

    // Appending a tiny torn tail and calling repair_torn_tail_for_key would also exceed 32 MiB -> fails closed!
    let mut torn = base_json.clone();
    torn.extend_from_slice(b"{\"torn\":1");
    fs::write(&lpath, &torn).unwrap();
    let err_rep = ledger::repair_torn_tail_for_key(&lpath, &lock)
        .expect_err("repair exceeding MAX_LEDGER_BYTES must fail closed");
    assert_eq!(err_rep.code, ErrCode::ErrLedgerIntegrity);
    assert_eq!(
        fs::metadata(&lpath).unwrap().len() as usize,
        torn.len(),
        "V2-S2-07: failed repair must not overwrite ledger.jsonl"
    );
}

#[test]
fn witness_refuses_promoted_jsonl_exceeding_16mib_contract_cap() {
    let tmp = TempDir::new("prom-cap");
    let root = repo_root();
    let pilots_dir = tmp.path().join("custom-pilots");
    let state = tmp.path().join("state");

    custom::scaffold_pilot(&ScaffoldOpts {
        slug: "prom-cap".into(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect("scaffold prom-cap");

    let ctx = Ctx::open(&root, Some(&state)).expect("ctx");
    let tc = ctx.toolchain.as_ref().expect("clang toolchain");
    let key = PilotKey::parse("prom-cap", Some(&pilots_dir)).expect("parse");
    let pdir = custom::resolve_pilot_dir(&root, &key, Some(&pilots_dir)).unwrap();
    let slot_src = fs::read(pdir.join("slot.c")).unwrap();
    let build_good = compiler::compile(tc, &slot_src).expect("compile slot.c");

    // 1. Direct guard in spec_sha_for_key_with_promoted_bytes rejects > 16 MiB!
    let over_cap = vec![b' '; (bank::MAX_CONTRACT_FILE_BYTES as usize) + 1];
    let err_sha =
        bank::spec_sha_for_key_with_promoted_bytes(&ctx, &key, Some(&pilots_dir), &over_cap)
            .expect_err("spec_sha_for_key_with_promoted_bytes must reject > 16 MiB");
    assert_eq!(err_sha.code, ErrCode::ErrSourceTooLarge);

    // 2. End-to-end Witness guard: fill promoted.jsonl to (16 MiB - 32 B) valid JSONL;
    //    witness_hit trying to append another line MUST fail ErrSourceTooLarge with 0 disk mutations!
    let (mut bank_core, lock) = BankCore::init_from_build(
        &ctx,
        &key,
        Some(&pilots_dir),
        &build_good,
        &slot_src,
        GateMarks::pre_g4_pass(),
        true,
        42,
    )
    .expect("init");
    let _ = bank_core
        .fault(&ctx, &lock)
        .expect("fault -> faulty Bank B");

    let prom_path = bank::promoted_path_for_key(&ctx, &key);
    let mut line =
        b"{\"id\":\"W-PAD-0\",\"in_hex\":\"42\",\"ret\":4,\"out_hex\":\"42000000\"".to_vec();
    let target_len = (bank::MAX_CONTRACT_FILE_BYTES as usize) - 32;
    let pad = target_len - line.len() - 2; // '}' + '\n'
    line.extend(std::iter::repeat_n(b' ', pad));
    line.push(b'}');
    line.push(b'\n');
    assert_eq!(line.len(), target_len);
    fs::write(&prom_path, &line).unwrap();

    // Sync ledger/head spec_sha to the padded promoted.jsonl so BankCore::load succeeds legitimately
    // and witness::run_for_key reaches the 16 MiB append cap check rather than failing disk tamper.
    let new_spec_sha =
        bank::spec_sha_for_key_with_promoted_bytes(&ctx, &key, Some(&pilots_dir), &line)
            .expect("spec_sha for padded promoted.jsonl");
    let h = bank_core.head().clone();
    bank_core
        .record(
            &ctx,
            &lock,
            KeyLedgerEntry {
                v: 1,
                seq: 0,
                ts: String::new(),
                pilot: key.clone(),
                event: "witness_hit".into(),
                actor: Actor::Witness,
                r#gen: h.r#gen,
                active: h.active,
                a_sha: h.banks.a.as_ref().map(|b| b.wasm_sha256.clone()),
                b_sha: h.banks.b.as_ref().map(|b| b.wasm_sha256.clone()),
                cand_sha: None,
                spec_sha: new_spec_sha,
                attempt: 0,
                gates: None,
                seed: None,
                receipt: None,
                promoted_count: 1,
                hidden_commit: None,
                detail: "sync padded promoted.jsonl for cap test".into(),
                prev: String::new(),
            },
        )
        .expect("record witness_hit to sync spec_sha");
    drop(lock);

    let ledger_before = fs::read(bank::ledger_path_for_key(&ctx, &key)).unwrap();
    let err_wit = witness::run_for_key(
        &ctx,
        &key,
        Some(&pilots_dir),
        0,
        Some(1),
        OraclePolicy::new(true),
    )
    .expect_err("witness pushing promoted.jsonl past 16 MiB must fail closed");
    assert_eq!(err_wit.code, ErrCode::ErrSourceTooLarge);
    assert_eq!(
        fs::metadata(&prom_path).unwrap().len() as usize,
        target_len,
        "V2-S2-08: promoted.jsonl must remain untouched on cap failure"
    );
    assert_eq!(
        fs::read(bank::ledger_path_for_key(&ctx, &key)).unwrap(),
        ledger_before,
        "V2-S2-08: ledger.jsonl must remain untouched on cap failure"
    );
}
