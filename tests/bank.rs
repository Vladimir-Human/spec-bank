// START_MODULE_CONTRACT
// Module: tests/bank.rs
// Purpose: Positive + negative red-check test suite for M-FSX, M-LEDGER, M-BANK, M-WITNESS.
// Links: R-SEC-FS.no-reparse, R-SEC-FS.host-names, R-SEC-FS.atomic-write, R-SEC-FS.try-lock,
//   R-SEC-LEDGER.hash-chain, R-SEC-LEDGER.gen-strict, R-SEC-LEDGER.content-addressed,
//   R-SEC-LEDGER.rehash-before-load, R-GEN.monotonic, R-GEN.never-reused, R-LEDGER.append-only,
//   R-LEDGER.crash-recover, R-LEDGER.torn-tail-fail-closed, R-FAILCLOSED.sha-both,
//   R-FAILCLOSED.chain-break, R-FAILCLOSED.exit3, R-SEC-ROLES.binding-cas,
//   R-SEC-ROLES.attempts-3, R-SEC-ROLES.cycle-quarantine, R-WITNESS.promote-one,
//   R-WITNESS.rollback-on-hit, R-WITNESS.both-fail-degraded, R-SEC-ROLES.witness-summary-only,
//   R-GOLDEN.promoted-permanent
// END_MODULE_CONTRACT

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use specbank::abi;
use specbank::bank::{self, Bank, BankPos, Ctx, Head, LiveBankHolder, Status};
use specbank::compiler;
use specbank::error::ErrCode;
use specbank::fsx;
use specbank::ledger::{self, GENESIS_PREV, LedgerEntry};
use specbank::pilot::{self, PilotId};
use specbank::schema::{Actor, GateMark, GateMarks, Receipt};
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
        let path = std::env::temp_dir().join(format!("sb-bank-{tag}-{pid}-{id}-{rnd:08x}"));
        fs::create_dir_all(&path).expect("create temp dir");
        TempDir {
            path,
            junctions: Vec::new(),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn register_junction(&mut self, j: PathBuf) {
        self.junctions.push(j);
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Remove NTFS junctions / Unix symlinks first without touching their targets.
        for j in &self.junctions {
            #[cfg(windows)]
            let _ = fs::remove_dir(j);
            #[cfg(not(windows))]
            let _ = fs::remove_file(j);
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_dir_link(link: &Path, target: &Path) {
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("spawn mklink /J");
        assert!(
            status.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("unix symlink dir");
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn dummy_sha(hex_digit: char) -> String {
    std::iter::repeat_n(hex_digit, 64).collect()
}

fn make_entry(
    pilot: PilotId,
    event: &str,
    actor: Actor,
    r#gen: u64,
    active: BankPos,
    a_sha: Option<String>,
    b_sha: Option<String>,
) -> LedgerEntry {
    LedgerEntry {
        v: 1,
        seq: 0,
        ts: String::new(),
        pilot,
        event: event.to_string(),
        actor,
        r#gen,
        active,
        a_sha,
        b_sha,
        cand_sha: None,
        spec_sha: dummy_sha('a'),
        attempt: 0,
        gates: None,
        seed: None,
        receipt: None,
        promoted_count: 0,
        hidden_commit: None,
        detail: format!("test {event}"),
        prev: String::new(),
    }
}

// ============================================================================
// 1. M-FSX tests (R-SEC-FS.*)
// ============================================================================

#[test]
fn fsx_valid_name_accepts_host_names_and_rejects_bad_and_device_names() {
    // Valid host-generated names
    assert!(fsx::valid_name("ru-price-normalizer"));
    assert!(fsx::valid_name("ru-text-hygiene"));
    assert!(fsx::valid_name("swm-frame-codec"));
    assert!(fsx::valid_name("gen-3-a1"));
    assert!(fsx::valid_name("gen-3-a1.json"));
    assert!(fsx::valid_name("head.json"));
    assert!(fsx::valid_name("witness.seed"));
    assert!(fsx::valid_name(&dummy_sha('f')));
    assert!(fsx::valid_name(&format!("{}.wasm", dummy_sha('0'))));
    assert!(fsx::valid_name(&format!("{}.c", dummy_sha('9'))));

    // Invalid names: empty, traversal, ADS, trailing dot/space, separators, reserved Windows device names
    let bad = [
        "",
        ".",
        "..",
        ".lock",
        "foo..bar",
        "foo:ads",
        "file.txt:zone.identifier",
        "foo.",
        "foo ",
        "foo bar",
        "a/b",
        "a\\b",
        "CON",
        "con",
        "CON.json",
        "PRN",
        "prn.wasm",
        "AUX",
        "NUL",
        "nul.txt",
        "COM1",
        "com5.json",
        "COM9",
        "LPT1",
        "lpt9.wasm",
        "CONIN$",
        "CONOUT$",
        &"a".repeat(129),
    ];
    for name in bad {
        assert!(
            !fsx::valid_name(name),
            "expected valid_name({name:?}) == false"
        );
    }
}

#[test]
fn fsx_atomic_write_replaces_cleanly_and_rejects_bad_names() {
    let tmp = TempDir::new("atomic");
    let target = tmp.path().join("head.json");

    fsx::atomic_write(&target, b"{\"v\":1}").expect("first atomic_write");
    assert_eq!(fs::read(&target).unwrap(), b"{\"v\":1}");

    fsx::atomic_write(&target, b"{\"v\":2}").expect("replace atomic_write");
    assert_eq!(fs::read(&target).unwrap(), b"{\"v\":2}");

    // Ensure zero stray .tmp files left behind
    let entries: Vec<String> = fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["head.json".to_string()]);

    // Bad name rejected with ErrBadName (exit 3)
    let err = fsx::atomic_write(&tmp.path().join("CON.json"), b"x").unwrap_err();
    assert_eq!(err.code, ErrCode::ErrBadName);
    assert_eq!(err.exit_code(), 3);

    let err_ads = fsx::atomic_write(&tmp.path().join("bad:ads"), b"x").unwrap_err();
    assert_eq!(err_ads.code, ErrCode::ErrBadName);

    // S2-13 regression: if create_new collides with an existing tmp file, MUST NOT unlink it!
    let existing_tmp = tmp.path().join("head.json.collision.tmp");
    fs::write(&existing_tmp, b"DO_NOT_DELETE").unwrap();
    let err_col = fsx::atomic_write_via_tmp(&target, &existing_tmp, b"{\"v\":99}").unwrap_err();
    assert_eq!(err_col.code, ErrCode::ErrIo);
    assert_eq!(
        fs::read(&existing_tmp).unwrap(),
        b"DO_NOT_DELETE",
        "create_new AlreadyExists must never unlink pre-existing file"
    );
    assert_eq!(fs::read(&target).unwrap(), b"{\"v\":2}");
}

#[test]
fn fsx_windows_ntfs_junction_reparse_point_rejected_fail_closed() {
    let mut tmp = TempDir::new("junction");
    let real_dir = tmp.path().join("real_state");
    fs::create_dir_all(&real_dir).unwrap();
    let link_dir = tmp.path().join("junc_state");
    tmp.register_junction(link_dir.clone());

    // Create NTFS junction on Windows or directory symlink on Unix.
    create_dir_link(&link_dir, &real_dir);

    // Positive: real dir passes
    fsx::check_no_reparse(&real_dir).expect("real dir must pass reparse check");

    // Negative red-check 1: junction itself rejected (exit 3)
    let err = fsx::check_no_reparse(&link_dir).unwrap_err();
    assert_eq!(err.code, ErrCode::ErrReparsePoint);
    assert_eq!(err.exit_code(), 3);

    // Negative red-check 2: nested non-existent child inside junction rejected!
    let nested = link_dir.join("ru-price-normalizer").join("head.json");
    let err_nested = fsx::check_no_reparse(&nested).unwrap_err();
    assert_eq!(err_nested.code, ErrCode::ErrReparsePoint);

    // Negative red-check 3: Ctx::open rejects junction as state root
    let err_ctx = Ctx::open(&repo_root(), Some(&link_dir))
        .err()
        .expect("Ctx::open must reject junction");
    assert_eq!(err_ctx.code, ErrCode::ErrReparsePoint);
    assert_eq!(err_ctx.exit_code(), 3);

    // Negative red-check 4: atomic_write refuses to write through junction
    let err_wr = fsx::atomic_write(&link_dir.join("head.json"), b"{}").unwrap_err();
    assert_eq!(err_wr.code, ErrCode::ErrReparsePoint);

    // Negative red-check 5 (Red-Team Break #1 regression): Win32 `nonexistent\..\junc` bypass!
    let traversal_junc = tmp.path().join("nonexistent").join("..").join("junc_state");
    let err_trav = fsx::check_no_reparse(&traversal_junc).unwrap_err();
    assert_eq!(err_trav.code, ErrCode::ErrReparsePoint);

    let traversal_sub = traversal_junc.join("new_subdir");
    let err_trav_sub = Ctx::open(&repo_root(), Some(&traversal_sub))
        .err()
        .expect("Ctx::open must reject nonexistent\\..\\junc\\new_subdir");
    assert_eq!(err_trav_sub.code, ErrCode::ErrReparsePoint);
    assert_eq!(err_trav_sub.exit_code(), 3);

    // Negative red-check 6: `<junc>\..\real_state` traversal through junction rejected!
    let junc_parent = link_dir.join("..").join("real_state");
    let err_jp = fsx::check_no_reparse(&junc_parent).unwrap_err();
    assert_eq!(err_jp.code, ErrCode::ErrReparsePoint);
}

#[test]
fn fsx_lock_pilot_is_exclusive_persistent_zero_byte_and_os_locked() {
    let tmp = TempDir::new("lock");
    let state = tmp.path().join("state");

    let lock1 = fsx::lock_pilot(&state, PilotId::RuPriceNormalizer).expect("first lock");
    let lock_file_path = lock1.lock_path().to_path_buf();
    assert!(lock_file_path.exists());
    assert_eq!(fs::metadata(&lock_file_path).unwrap().len(), 0);

    // Second lock on same pilot -> ErrLocked (exit 5)
    let err = fsx::lock_pilot(&state, PilotId::RuPriceNormalizer)
        .err()
        .expect("second lock must fail");
    assert_eq!(err.code, ErrCode::ErrLocked);
    assert_eq!(err.exit_code(), 5);

    // OS-level try_lock on an independent handle MUST also report WouldBlock
    let probe_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_file_path)
        .expect("open .lock for OS lock probe");
    assert!(
        matches!(probe_file.try_lock(), Err(fs::TryLockError::WouldBlock)),
        "expected OS-level File::try_lock to return WouldBlock while StateLock is held"
    );
    drop(probe_file);

    // Independent pilot lock succeeds concurrently
    let _other = fsx::lock_pilot(&state, PilotId::SwmFrameCodec).expect("other pilot lock");

    // Dropping lock1 keeps persistent 0-byte .lock file and allows re-acquisition
    drop(lock1);
    assert!(
        lock_file_path.exists(),
        ".lock sidecar must never be deleted"
    );
    assert_eq!(fs::metadata(&lock_file_path).unwrap().len(), 0);

    let _lock2 = fsx::lock_pilot(&state, PilotId::RuPriceNormalizer).expect("reacquire lock");
}

// ============================================================================
// 2. M-LEDGER tests (R-SEC-LEDGER.*, R-LEDGER.*, R-GEN.*)
// ============================================================================

#[test]
fn ledger_hash_chain_verify_tamper_gen_monotonic_and_torn_tail_repair() {
    let tmp = TempDir::new("ledger");
    let state = tmp.path().join("state");
    let p = PilotId::RuPriceNormalizer;
    let lock = fsx::lock_pilot(&state, p).unwrap();
    let lpath = state.join(p.name()).join("ledger.jsonl");

    let sha_a = dummy_sha('1');
    let sha_b = dummy_sha('2');

    // Seq 1: init (gen 1)
    let e1 = ledger::append(
        &lpath,
        &lock,
        make_entry(
            p,
            "init",
            Actor::Owner,
            1,
            BankPos::A,
            Some(sha_a.clone()),
            None,
        ),
    )
    .expect("append init");
    assert_eq!(e1.seq, 1);
    assert_eq!(e1.prev, GENESIS_PREV);

    // Confirm exact §5.3 JSON key `"gen"` (not `"r#gen"`)
    let raw_line1 = fs::read_to_string(&lpath).unwrap();
    assert!(
        raw_line1.contains("\"gen\":1"),
        "JSON must use key 'gen': {raw_line1}"
    );
    assert!(!raw_line1.contains("r#gen"));

    // Negative red-check: non-active event trying to bump gen -> rejected!
    let bad_stage = make_entry(
        p,
        "stage",
        Actor::Owner,
        2,
        BankPos::A,
        Some(sha_a.clone()),
        None,
    );
    let err = ledger::append(&lpath, &lock, bad_stage).unwrap_err();
    assert_eq!(err.code, ErrCode::ErrLedgerIntegrity);
    assert_eq!(err.exit_code(), 3);

    // Negative red-check: active-changing event NOT bumping gen -> rejected!
    let bad_swap = make_entry(
        p,
        "swap",
        Actor::Doctor,
        1,
        BankPos::B,
        Some(sha_a.clone()),
        Some(sha_b.clone()),
    );
    assert_eq!(
        ledger::append(&lpath, &lock, bad_swap).unwrap_err().code,
        ErrCode::ErrLedgerIntegrity
    );

    // Negative red-check: duplicate init -> rejected!
    let dup_init = make_entry(
        p,
        "init",
        Actor::Owner,
        2,
        BankPos::A,
        Some(sha_a.clone()),
        None,
    );
    assert_eq!(
        ledger::append(&lpath, &lock, dup_init).unwrap_err().code,
        ErrCode::ErrLedgerIntegrity
    );

    // Seq 2: stage (gen 1)
    let e2 = ledger::append(
        &lpath,
        &lock,
        make_entry(
            p,
            "stage",
            Actor::Owner,
            1,
            BankPos::A,
            Some(sha_a.clone()),
            None,
        ),
    )
    .expect("append stage");
    assert_eq!(e2.seq, 2);

    // Seq 3: swap (gen 2)
    let e3 = ledger::append(
        &lpath,
        &lock,
        make_entry(
            p,
            "swap",
            Actor::Doctor,
            2,
            BankPos::B,
            Some(sha_a.clone()),
            Some(sha_b.clone()),
        ),
    )
    .expect("append swap");
    assert_eq!(e3.seq, 3);
    assert_eq!(e3.r#gen, 2);

    // Seq 4: rollback (gen 3, strictly monotonic!)
    let e4 = ledger::append(
        &lpath,
        &lock,
        make_entry(
            p,
            "rollback",
            Actor::Owner,
            3,
            BankPos::A,
            Some(sha_a.clone()),
            Some(sha_b.clone()),
        ),
    )
    .expect("append rollback");
    assert_eq!(e4.seq, 4);
    assert_eq!(e4.r#gen, 3);

    let verified = ledger::read_verified(&lpath).expect("verify clean chain");
    assert_eq!(verified.len(), 4);
    let clean_bytes = fs::read(&lpath).unwrap();

    // Negative red-check: tamper 1 byte in line 2 -> hash chain breaks at line 3 (exit 3)!
    let mut tampered = String::from_utf8(clean_bytes.clone()).unwrap();
    tampered = tampered.replacen("test stage", "test stXge", 1);
    fs::write(&lpath, tampered.as_bytes()).unwrap();
    let err = ledger::read_verified(&lpath).unwrap_err();
    assert_eq!(err.code, ErrCode::ErrLedgerIntegrity);
    assert_eq!(err.exit_code(), 3);

    // Negative red-check: torn tail on an ALREADY-tampered file -> repair refuses!
    let mut tampered_torn = tampered.into_bytes();
    tampered_torn.extend_from_slice(b"{\"v\":1,\"seq\":5,\"torn");
    fs::write(&lpath, &tampered_torn).unwrap();
    assert_eq!(
        ledger::repair_torn_tail(&lpath, &lock).unwrap_err().code,
        ErrCode::ErrLedgerIntegrity
    );

    // Restore clean bytes + append torn tail (missing \n) -> read_verified fails closed!
    let mut torn = clean_bytes.clone();
    torn.extend_from_slice(b"{\"v\":1,\"seq\":5,\"partial_write");
    fs::write(&lpath, &torn).unwrap();
    assert_eq!(
        ledger::read_verified(&lpath).unwrap_err().code,
        ErrCode::ErrLedgerIntegrity
    );

    // Explicit repair_torn_tail truncates ONLY partial line and logs `repair` event in ONE atomic replace (S2-09)
    let repaired = ledger::repair_torn_tail(&lpath, &lock)
        .expect("repair torn tail")
        .expect("should return repair entry");
    assert_eq!(repaired.event, "repair");
    assert_eq!(repaired.seq, 5);
    assert_eq!(repaired.r#gen, 3);
    let expected_prev = abi::sha256_hex(
        clean_bytes[..clean_bytes.len() - 1]
            .split(|&b| b == b'\n')
            .next_back()
            .unwrap(),
    );
    assert_eq!(repaired.prev, expected_prev);

    // Idempotent when already clean -> Ok(None)
    assert!(ledger::repair_torn_tail(&lpath, &lock).unwrap().is_none());

    let after_repair = ledger::read_verified(&lpath).expect("chain valid after repair");
    assert_eq!(after_repair.len(), 5);
}

// ============================================================================
// 3. M-BANK tests (R-GEN.*, R-FAILCLOSED.*, R-LEDGER.crash-recover, R-SEC-ROLES.*)
// ============================================================================

#[test]
fn bank_full_lifecycle_cas_quarantine_crash_recover_tamper_and_rcu_eval() {
    let tmp = TempDir::new("bank-life");
    let state = tmp.path().join("state");
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let tc = ctx
        .toolchain
        .as_ref()
        .expect("clang toolchain must be present");
    let p = PilotId::RuPriceNormalizer;

    // S2-08 regression: Bank::init MUST reject a leftover `state/<p>` dir containing stale `promoted.jsonl`
    // (never silently reusing leftover state with promoted_count: 0!)
    let leftover_pdir = state.join(p.name());
    fs::create_dir_all(&leftover_pdir).unwrap();
    let stale_prom = leftover_pdir.join("promoted.jsonl");
    fs::write(
        &stale_prom,
        b"{\"id\":\"STALE\",\"in_hex\":\"31\",\"ret\":-1,\"out_hex\":\"\"}\n",
    )
    .unwrap();
    let err_leftover = Bank::init(&ctx, p, false, 0x1122_3344)
        .err()
        .expect("init must reject leftover pilot directory");
    assert_eq!(err_leftover.code, ErrCode::ErrStateExists);
    assert!(
        stale_prom.exists(),
        "init must not clobber or clear leftover state"
    );
    fs::remove_dir_all(&leftover_pdir).unwrap();

    // 1. Init from faulty -> Bank A, gen 1, DEGRADED
    let mut bank = Bank::init(&ctx, p, false, 0x1122_3344).expect("init faulty");
    assert_eq!(bank.head().r#gen, 1);
    assert_eq!(bank.head().active, BankPos::A);
    assert_eq!(bank.head().status, Status::Degraded);
    assert!(bank.standby().is_none());

    // Confirm serialized head.json matches §5.2 exact key names
    let head_json_text = fs::read_to_string(bank::head_path(&ctx, p)).unwrap();
    let head_val: serde_json::Value = serde_json::from_str(&head_json_text).unwrap();
    assert_eq!(head_val["gen"], 1);
    assert_eq!(head_val["active"], "A");
    assert_eq!(head_val["status"], "DEGRADED");
    assert!(head_val["banks"]["A"].is_object());
    assert!(head_val["banks"]["B"].is_null());

    // RCU LiveBankHolder lock-free eval tags sample_gen == 1
    let holder = LiveBankHolder::new(bank.snapshot());
    let sample_in = "Молоко 1\u{202F}299,90 ₽ / 450 г".as_bytes();
    let (_out1, _st1, sgen1) = holder.eval(sample_in, true);
    assert_eq!(sgen1, 1);

    // 2. CAS checks (§3.3.5)
    let spec_s = bank.head().spec_sha.clone();
    let a_sha = bank.active_info().wasm_sha256.clone();
    bank.check_cas(&spec_s, 1, &a_sha, 1)
        .expect("exact CAS matches");
    assert_eq!(
        bank.check_cas(&spec_s, 0, &a_sha, 1).unwrap_err().code,
        ErrCode::ErrStaleIncident
    );
    assert_eq!(
        bank.check_cas(&dummy_sha('0'), 1, &a_sha, 1)
            .unwrap_err()
            .code,
        ErrCode::ErrStaleIncident
    );
    assert_eq!(
        bank.check_cas(&spec_s, 1, &dummy_sha('0'), 1)
            .unwrap_err()
            .code,
        ErrCode::ErrStaleIncident
    );
    assert_eq!(
        bank.check_cas(&spec_s, 1, &a_sha, 2).unwrap_err().code,
        ErrCode::ErrStaleIncident
    );

    // 3. Attempts counting & 3-attempt cap: lint/G0 reject (g1=skip) does NOT consume attempt;
    //    G1-G3 rejects (g1!=skip) DO consume attempts and populate `tried`.
    let lock = fsx::lock_pilot(&ctx.state, p).unwrap();
    let mut lint_rej = make_entry(p, "heal_reject", Actor::Doctor, 1, BankPos::A, None, None);
    lint_rej.gates = Some(GateMarks::all_skip());
    bank.record(&ctx, &lock, lint_rej).unwrap();
    assert_eq!(
        bank.head().attempts_used,
        0,
        "g1=skip reject must not consume attempt"
    );

    for i in 1..=3u32 {
        let mut g1_rej = make_entry(p, "heal_reject", Actor::Doctor, 1, BankPos::A, None, None);
        g1_rej.attempt = i;
        g1_rej.cand_sha = Some(dummy_sha(char::from_digit(i, 16).unwrap()));
        g1_rej.gates = Some(GateMarks {
            g0: GateMark::Pass,
            g1: GateMark::Fail,
            g2: GateMark::Skip,
            g3: GateMark::Skip,
            g4: GateMark::Skip,
        });
        bank.record(&ctx, &lock, g1_rej).unwrap();
    }
    assert_eq!(bank.head().attempts_used, 3);
    assert_eq!(bank.head().tried.len(), 3);
    let exh = bank.check_cas(&spec_s, 1, &a_sha, 4).unwrap_err();
    assert_eq!(exh.code, ErrCode::ErrAttemptsExhausted);
    assert_eq!(exh.exit_code(), 5);

    // 4. Promote good slot.c into Bank B -> gen 2, active B, attempts_used resets to 0!
    let good_src = fs::read(root.join("pilots").join(p.name()).join("slot.c")).unwrap();
    let good_build = compiler::compile(tc, &good_src).expect("compile good slot.c");
    let stored_src_sha = bank::store_source(&ctx, p, &lock, &good_src).unwrap();
    assert_eq!(stored_src_sha, good_build.src_sha256);

    // Negative red-check: promote refuses unverified gate marks (g1=Skip)
    let bad_promote = bank.promote(
        &ctx,
        &lock,
        &good_build,
        GateMarks::all_skip(),
        Actor::Doctor,
        1,
    );
    assert!(bad_promote.is_err());

    let gen2 = bank
        .promote(
            &ctx,
            &lock,
            &good_build,
            GateMarks::pre_g4_pass(),
            Actor::Doctor,
            1,
        )
        .expect("promote good slot into B");
    assert_eq!(gen2, 2);
    assert_eq!(bank.head().r#gen, 2);
    assert_eq!(bank.head().active, BankPos::B);
    // S2-02 regression: pre-G4 promote stays DEGRADED / verified=false even across restart until canary_pass!
    assert_eq!(bank.head().status, Status::Degraded);
    assert!(!bank.active_info().verified);
    assert_eq!(bank.head().attempts_used, 0);
    assert!(bank.head().tried.is_empty());
    assert_eq!(bank.source(&ctx, BankPos::B).unwrap(), good_src);

    // Reload BEFORE canary_pass (simulating crash between swap and G4) -> MUST still be DEGRADED / !verified!
    let pre_g4_reload = Bank::load_locked(&ctx, p, &lock).expect("reload pre-G4 under lock");
    assert_eq!(pre_g4_reload.head().status, Status::Degraded);
    assert!(!pre_g4_reload.active_info().verified);

    // Record canary_pass -> upgrades Bank B to verified=true and Status::Healthy!
    let mut cpass = make_entry(p, "canary_pass", Actor::Host, 2, BankPos::B, None, None);
    cpass.cand_sha = Some(good_build.wasm_sha256.clone());
    bank.record(&ctx, &lock, cpass).expect("record canary_pass");
    assert_eq!(bank.head().status, Status::Healthy);
    assert!(bank.active_info().verified);
    let post_g4_reload = Bank::load_locked(&ctx, p, &lock).expect("reload post-G4");
    assert_eq!(post_g4_reload.head().status, Status::Healthy);
    assert!(post_g4_reload.active_info().verified);

    // S2-06 regression: stale Bank snapshot at same gen MUST fail with ErrStaleIncident before mutating WAL!
    let mut stale_snap = Bank::load_locked(&ctx, p, &lock).expect("load snapshot 2");
    let stage_e = make_entry(p, "stage", Actor::Owner, 2, BankPos::B, None, None);
    bank.record(&ctx, &lock, stage_e.clone())
        .expect("snapshot 1 advances ledger");
    let seq_before_stale = bank.head().ledger_seq;
    let stale_err = stale_snap
        .record(&ctx, &lock, stage_e)
        .expect_err("stale snapshot record must be rejected");
    assert_eq!(stale_err.code, ErrCode::ErrStaleIncident);
    assert_eq!(stale_err.exit_code(), 5);
    assert_eq!(
        stale_snap
            .set_status(&ctx, &lock, Status::Healthy)
            .unwrap_err()
            .code,
        ErrCode::ErrStaleIncident
    );
    assert_eq!(
        ledger::read_verified(&bank::ledger_path(&ctx, p))
            .unwrap()
            .len() as u64,
        seq_before_stale,
        "stale snapshot must not append to ledger"
    );

    // Update RCU snapshot -> eval tags sample_gen == 2
    holder.swap(bank.snapshot());
    let (_out2, _st2, sgen2) = holder.eval(sample_in, true);
    assert_eq!(sgen2, 2);

    // Snapshot head at seq before canary_fail for crash-recovery tests
    let head_one_behind: Head = bank.head().clone();

    // 5. Simulate G4 canary_fail -> quarantines B's SHA -> rollback bumps gen monotonically to 3!
    let mut cfail = make_entry(p, "canary_fail", Actor::Host, 2, BankPos::B, None, None);
    cfail.cand_sha = Some(good_build.wasm_sha256.clone());
    bank.record(&ctx, &lock, cfail).unwrap();
    assert!(bank.is_quarantined(&good_build.wasm_sha256, &spec_s));

    // Negative red-check: set_status refuses unlogged status divergence that would brick Bank::load
    assert_eq!(
        bank.set_status(&ctx, &lock, Status::Healthy)
            .unwrap_err()
            .code,
        ErrCode::ErrLedgerIntegrity
    );

    // S2-04 regression: recovery while caller ALREADY holds StateLock on current thread MUST rewrite head.json!
    let head_before_rollback = bank.head().clone();
    fsx::atomic_write(
        &bank::head_path(&ctx, p),
        &serde_json::to_vec_pretty(&head_one_behind).unwrap(),
    )
    .unwrap();
    let locked_rec = Bank::load(&ctx, p).expect("same-thread locked Bank::load must recover");
    assert_eq!(locked_rec.head(), &head_before_rollback);
    let disk_after_locked: Head =
        serde_json::from_slice(&fs::read(bank::head_path(&ctx, p)).unwrap()).unwrap();
    assert_eq!(
        disk_after_locked, head_before_rollback,
        "S2-04: locked Bank::load must persist recovered head.json"
    );
    drop(lock);

    // S2-05 regression: concurrent writer holding StateLock while head lags -> Bank::load retries
    // under lock instead of raising a false ErrTampered, and returns ErrLocked if held past retry cap.
    fsx::atomic_write(
        &bank::head_path(&ctx, p),
        &serde_json::to_vec_pretty(&head_one_behind).unwrap(),
    )
    .unwrap();
    {
        let state_bg = ctx.state.clone();
        let root_bg = root.clone();
        let h_target = head_before_rollback.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            let wlock = fsx::lock_pilot(&state_bg, p).expect("writer lock");
            tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
            let wctx = Ctx::open(&root_bg, Some(&state_bg)).unwrap();
            fsx::atomic_write(
                &bank::head_path(&wctx, p),
                &serde_json::to_vec_pretty(&h_target).unwrap(),
            )
            .unwrap();
            drop(wlock);
        });
        rx.recv().unwrap();
        let loaded = Bank::load(&ctx, p).expect("S2-05: Bank::load must wait briefly and succeed");
        assert_eq!(loaded.head(), &head_before_rollback);
        writer.join().unwrap();
    }
    // And when writer holds lock past bounded retry with mismatch, Bank::load returns ErrLocked (NOT ErrTampered)!
    fsx::atomic_write(
        &bank::head_path(&ctx, p),
        &serde_json::to_vec_pretty(&head_one_behind).unwrap(),
    )
    .unwrap();
    {
        let state_bg = ctx.state.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let holder_t = std::thread::spawn(move || -> bool {
            let _wlock = fsx::lock_pilot(&state_bg, p).expect("long holder lock");
            tx.send(()).unwrap();
            matches!(
                done_rx.recv_timeout(std::time::Duration::from_secs(15)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            )
        });
        rx.recv().unwrap();
        let lock_err = Bank::load(&ctx, p)
            .err()
            .expect("must fail while other thread holds lock");
        let _ = done_tx.send(());
        let holder_timed_out = holder_t.join().unwrap();
        assert!(
            !holder_timed_out,
            "S3-BANK-08: Bank::load hung past bounded retry watchdog"
        );
        assert_eq!(lock_err.code, ErrCode::ErrLocked);
    }

    // Crash-recovery test (unlocked): write head.json 1 entry behind -> Bank::load recovers AND rewrites disk!
    fsx::atomic_write(
        &bank::head_path(&ctx, p),
        &serde_json::to_vec_pretty(&head_one_behind).unwrap(),
    )
    .unwrap();
    let recovered = Bank::load(&ctx, p).expect("Bank::load must recover 1-behind head.json");
    assert_eq!(recovered.head(), &head_before_rollback);
    let disk_after_1behind: Head =
        serde_json::from_slice(&fs::read(bank::head_path(&ctx, p)).unwrap()).unwrap();
    assert_eq!(disk_after_1behind, head_before_rollback);

    // Crash-recovery test (unlocked): missing head.json -> Bank::load recovers AND recreates disk file!
    fs::remove_file(bank::head_path(&ctx, p)).unwrap();
    let recovered2 = Bank::load(&ctx, p).expect("Bank::load must recover missing head.json");
    assert_eq!(recovered2.head(), &head_before_rollback);
    assert!(
        bank::head_path(&ctx, p).exists(),
        "head.json must be rewritten on crash recovery"
    );

    // S2-07 regression: if preparing standby fails (e.g., active wasm tampered on disk before rollback),
    // rollback MUST fail BEFORE writing WAL or head.json, leaving both disk and in-memory Bank intact!
    let b_path_early = bank::bank_wasm_path(&ctx, p, &good_build.wasm_sha256).unwrap();
    let b_orig_early = fs::read(&b_path_early).unwrap();
    let mut b_corrupt = b_orig_early.clone();
    b_corrupt[0] ^= 0x55;
    fs::write(&b_path_early, &b_corrupt).unwrap();
    let seq_before_s207 = bank.head().ledger_seq;
    {
        let lock_s207 = fsx::lock_pilot(&ctx.state, p).unwrap();
        let err_s207 = bank
            .rollback(&ctx, &lock_s207, Actor::Owner, "s207 precheck")
            .unwrap_err();
        assert_eq!(err_s207.code, ErrCode::ErrBankHashMismatch);
    }
    assert_eq!(bank.head().ledger_seq, seq_before_s207);
    assert_eq!(bank.head().active, BankPos::B);
    assert_eq!(
        ledger::read_verified(&bank::ledger_path(&ctx, p))
            .unwrap()
            .len() as u64,
        seq_before_s207,
        "S2-07: failed pre-commit preparation must not append to ledger"
    );
    fs::write(&b_path_early, &b_orig_early).unwrap();

    // Rollback -> active A, gen 3 (NEVER reuses gen 1!)
    let lock = fsx::lock_pilot(&ctx.state, p).unwrap();
    let gen3 = bank
        .rollback(&ctx, &lock, Actor::Host, "g4 canary failed")
        .expect("rollback to A");
    assert_eq!(gen3, 3);
    assert_eq!(bank.head().r#gen, 3);
    assert_eq!(bank.head().active, BankPos::A);
    assert!(bank.is_quarantined(&good_build.wasm_sha256, &spec_s));

    // Quarantine enforcement: trying to re-promote the quarantined SHA under same spec -> ErrQuarantined!
    let q_err = bank
        .promote(
            &ctx,
            &lock,
            &good_build,
            GateMarks::pre_g4_pass(),
            Actor::Doctor,
            1,
        )
        .unwrap_err();
    assert_eq!(q_err.code, ErrCode::ErrQuarantined);

    drop(lock);

    // 6. Tamper red-checks (BOTH Bank A active AND Bank B standby, PLUS head.json divergence)
    let a_path = bank::bank_wasm_path(&ctx, p, &a_sha).unwrap();
    let b_path = bank::bank_wasm_path(&ctx, p, &good_build.wasm_sha256).unwrap();
    let orig_a = fs::read(&a_path).unwrap();
    let orig_b = fs::read(&b_path).unwrap();

    // Tamper ACTIVE bank (A) -> Bank::load fails closed ErrBankHashMismatch (exit 3)
    let mut bad_a = orig_a.clone();
    bad_a[0] ^= 0xFF;
    fs::write(&a_path, &bad_a).unwrap();
    let err_a = Bank::load(&ctx, p)
        .err()
        .expect("tampered active bank must fail");
    assert_eq!(err_a.code, ErrCode::ErrBankHashMismatch);
    assert_eq!(err_a.exit_code(), 3);
    fs::write(&a_path, &orig_a).unwrap();

    // Tamper STANDBY bank (B) -> BOTH Bank::load AND bank.rollback fail closed ErrBankHashMismatch (exit 3)
    let mut bad_b = orig_b.clone();
    bad_b[0] ^= 0xFF;
    fs::write(&b_path, &bad_b).unwrap();
    let err_b = Bank::load(&ctx, p)
        .err()
        .expect("tampered standby bank must fail");
    assert_eq!(err_b.code, ErrCode::ErrBankHashMismatch);
    assert_eq!(err_b.exit_code(), 3);
    {
        let lock2 = fsx::lock_pilot(&ctx.state, p).unwrap();
        let rb_err = bank
            .rollback(&ctx, &lock2, Actor::Owner, "should fail")
            .unwrap_err();
        assert_eq!(rb_err.code, ErrCode::ErrBankHashMismatch);
    }
    fs::write(&b_path, &orig_b).unwrap();

    // Tamper head.json (arbitrary divergence, e.g. flipped active or forged tip) -> ErrTampered (exit 3)
    let mut forged = bank.head().clone();
    forged.active = BankPos::B;
    fsx::atomic_write(
        &bank::head_path(&ctx, p),
        &serde_json::to_vec_pretty(&forged).unwrap(),
    )
    .unwrap();
    let err_t = Bank::load(&ctx, p)
        .err()
        .expect("forged head.json must fail closed");
    assert_eq!(err_t.code, ErrCode::ErrTampered);
    assert_eq!(err_t.exit_code(), 3);

    // Restore valid head.json and confirm clean load
    fsx::atomic_write(
        &bank::head_path(&ctx, p),
        &serde_json::to_vec_pretty(bank.head()).unwrap(),
    )
    .unwrap();
    let final_load = Bank::load(&ctx, p).expect("clean load after restore");
    assert_eq!(final_load.head().r#gen, 3);
    assert_eq!(final_load.head().active, BankPos::A);
}

// ============================================================================
// 4. M-WITNESS tests (R-WITNESS.*, R-GOLDEN.promoted-permanent, R-SEC-ROLES.witness-summary-only)
// ============================================================================

#[test]
fn witness_hit_promotes_one_redacts_receipt_quarantines_and_rolls_back() {
    let tmp = TempDir::new("witness-rb");
    let state = tmp.path().join("state");
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;

    // 1. Init GOOD Bank A (gen 1), then inject FAULT into Bank B (gen 2, active B, healthy standby A)
    let mut bank = Bank::init(&ctx, p, true, 0xCAFE_BABE).expect("init good");
    assert_eq!(bank.head().r#gen, 1);
    assert_eq!(bank.head().status, Status::Healthy);
    let good_sha = bank.active_info().wasm_sha256.clone();
    let old_spec_sha = bank.head().spec_sha.clone();

    let fault_gen = {
        let lock = fsx::lock_pilot(&ctx.state, p).unwrap();
        bank.fault(&ctx, &lock).expect("fault inject into B")
    };
    assert_eq!(fault_gen, 2);
    assert_eq!(bank.head().active, BankPos::B);
    assert_eq!(bank.head().status, Status::Degraded);
    let faulty_sha = bank.active_info().wasm_sha256.clone();

    // 2. Run independent Witness against active faulty Bank B
    let report =
        witness::run(&ctx, p, 128, Some(0xDEAD_BEEF)).expect("witness run should rollback");
    assert!(!report.clean);
    assert!(report.rolled_back);
    assert!(report.failed_count >= 1);
    assert!(report.class.is_some());
    assert_eq!(
        report.new_gen, 3,
        "witness rollback must monotonically bump gen to 3"
    );
    let promoted_sha = report
        .promoted_sha256
        .clone()
        .expect("promoted_sha256 present");

    // 3. Verify promoted.jsonl has EXACTLY ONE counterexample & spec_sha changed
    let prom_text = fs::read_to_string(bank::promoted_path(&ctx, p)).unwrap();
    let prom_lines: Vec<&str> = prom_text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        prom_lines.len(),
        1,
        "witness must promote exactly ONE counterexample"
    );

    let reloaded = Bank::load(&ctx, p).expect("reload after witness rollback");
    assert_eq!(reloaded.head().r#gen, 3);
    assert_eq!(reloaded.head().active, BankPos::A);
    // Witness promotion changes spec_sha, so prior standby verification is invalidated until re-verified.
    assert_eq!(reloaded.head().status, Status::Degraded);
    assert!(!reloaded.active_info().verified);
    assert_eq!(reloaded.active().sha256(), good_sha);
    assert_eq!(reloaded.head().promoted_count, 1);
    assert_ne!(
        reloaded.head().spec_sha,
        old_spec_sha,
        "promoted counterexample must change spec_sha to invalidate older incidents"
    );
    assert!(
        reloaded.is_quarantined(&faulty_sha, &reloaded.head().spec_sha),
        "failed active SHA must be quarantined under new spec_sha"
    );

    // 4. Verify witness receipt redaction firewall:
    //    Receipt has stage="witness", witness_summary={failed_count, class}, and contains ONLY the
    //    one promoted vector — NEVER any other unpromoted hidden vector!
    let receipts_dir = bank::pilot_state_dir(&ctx, p).join("receipts");
    let mut witness_receipts: Vec<PathBuf> = fs::read_dir(&receipts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("witness-"))
        })
        .collect();
    assert_eq!(witness_receipts.len(), 1);
    let receipt_bytes = fs::read(witness_receipts.pop().unwrap()).unwrap();
    let receipt_text = String::from_utf8(receipt_bytes.clone()).unwrap();
    let receipt: Receipt = serde_json::from_slice(&receipt_bytes).unwrap();
    assert_eq!(receipt.stage, "witness");
    // S2-10: `check` MUST be `"diff"` per §5.6 frozen enum and matched in fingerprint!
    assert_eq!(receipt.check, "diff");
    assert_eq!(
        receipt.failure_fingerprint,
        Receipt::fingerprint("witness", "diff", receipt.error_code, Some(&promoted_sha))
    );
    // S2-11: after confirmed rollback, receipt reports bank_active_unchanged=false and new active good_sha!
    assert!(!receipt.bank_active_unchanged);
    assert_eq!(receipt.bank_active_sha256, good_sha);
    let ws = receipt.witness_summary.expect("witness_summary present");
    assert_eq!(ws.failed_count, report.failed_count);
    assert_eq!(ws.class, report.class);

    // S2-03 regression: load_promoted_required MUST fail closed on missing/empty/wrong-SHA promoted.jsonl!
    let prom_path = bank::promoted_path(&ctx, p);
    assert!(witness::load_promoted_required(&prom_path, &promoted_sha).is_ok());
    assert!(witness::load_promoted_required(&prom_path, &dummy_sha('0')).is_err());
    assert!(
        witness::load_promoted_required(&tmp.path().join("missing.jsonl"), &promoted_sha).is_err()
    );

    // S2-01 regression: even if witness_consumed.jsonl is missing (crash right after WAL commit),
    // hidden_inputs STILL excludes SHAs already present in promoted.jsonl!
    let consumed_path = bank::witness_consumed_path(&ctx, p);
    let saved_consumed = fs::read(&consumed_path).unwrap();
    fs::remove_file(&consumed_path).unwrap();
    let hidden_without_consumed = witness::hidden_inputs(&ctx, p).unwrap();
    assert!(
        hidden_without_consumed
            .iter()
            .all(|h| abi::sha256_hex(h) != promoted_sha),
        "S2-01: hidden_inputs must union promoted.jsonl SHAs"
    );
    fs::write(&consumed_path, &saved_consumed).unwrap();

    // Firewall check: promoted vector is removed from unconsumed hidden_inputs (so next `stage`
    // can stage it), while ALL remaining unconsumed hidden vectors stay absent from witness receipt!
    let unconsumed_hidden = witness::hidden_inputs(&ctx, p).unwrap();
    assert!(
        !unconsumed_hidden.is_empty(),
        "remaining unconsumed hidden pool must stay non-empty"
    );
    for h_in in &unconsumed_hidden {
        let h_sha = abi::sha256_hex(h_in);
        assert_ne!(
            h_sha, promoted_sha,
            "promoted vector must be removed from unconsumed hidden_inputs"
        );
        assert!(
            !receipt_text.contains(&h_sha),
            "unpromoted hidden sha256 leaked in witness receipt"
        );
        if h_in.len() >= 8 {
            let h_hex = abi::hex(h_in);
            assert!(
                !receipt_text.contains(&h_hex),
                "unpromoted hidden hex leaked in witness receipt"
            );
        }
    }

    // 5. S2-12 regression: mark 2 probes of seed 0x1357_9BDF as consumed, run clean Witness with 10 probes,
    //    verify witness_clean logs exact actual evaluated count `probes=8` (not `probes=10`)!
    let clean_seed = 0x1357_9BDFu64;
    let probe_sample = pilot::fuzz_inputs(p, clean_seed, 10);
    let mut extra_consumed = fs::read_to_string(&consumed_path).unwrap();
    let mut skipped_unique = std::collections::HashSet::new();
    for inp in probe_sample.iter().take(2) {
        let s = abi::sha256_hex(inp);
        skipped_unique.insert(s.clone());
        extra_consumed.push_str(&format!("{{\"sha256\":\"{s}\"}}\n"));
    }
    let expected_checked = probe_sample
        .iter()
        .filter(|inp| !skipped_unique.contains(&abi::sha256_hex(inp)))
        .count();
    fsx::atomic_write(&consumed_path, extra_consumed.as_bytes()).unwrap();

    let clean_report = witness::run(&ctx, p, 10, Some(clean_seed)).expect("clean witness run");
    assert!(clean_report.clean);
    assert!(!clean_report.rolled_back);
    assert_eq!(clean_report.failed_count, 0);
    assert_eq!(clean_report.new_gen, 3);
    let ledger_entries = ledger::read_verified(&bank::ledger_path(&ctx, p)).unwrap();
    let last_clean = ledger_entries.last().unwrap();
    assert_eq!(last_clean.event, "witness_clean");
    assert!(
        last_clean
            .detail
            .contains(&format!("probes={expected_checked}")),
        "S2-12: expected probes={expected_checked} in detail '{}'",
        last_clean.detail
    );
}

#[test]
fn witness_hit_without_valid_standby_sets_degraded_needs_heal_and_exits_3() {
    let tmp = TempDir::new("witness-nostandby");
    let state = tmp.path().join("state");
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;

    // Init faulty Bank A with NO standby
    let bank = Bank::init(&ctx, p, false, 0x2233_4455).expect("init faulty");
    let faulty_sha = bank.active_info().wasm_sha256.clone();

    // S2-01 regression: if receipt write fails (simulate by replacing `receipts` dir with a regular file),
    // witness::run MUST fail without writing promoted.jsonl or witness_consumed.jsonl!
    let receipts_dir = bank::pilot_state_dir(&ctx, p).join("receipts");
    fs::remove_dir(&receipts_dir).unwrap();
    fs::write(&receipts_dir, b"block-receipt-dir").unwrap();
    assert!(
        witness::run(&ctx, p, 64, Some(0x9988_7766)).is_err(),
        "witness::run must fail when receipt cannot be written"
    );
    assert!(
        fs::read(bank::promoted_path(&ctx, p)).unwrap().is_empty(),
        "S2-01: promoted.jsonl must remain untouched if receipt write fails"
    );
    assert!(
        !bank::witness_consumed_path(&ctx, p).exists(),
        "S2-01: witness_consumed.jsonl must not mark input consumed before WAL commit"
    );
    fs::remove_file(&receipts_dir).unwrap();
    fs::create_dir(&receipts_dir).unwrap();

    let err = witness::run(&ctx, p, 64, Some(0x9988_7766))
        .expect_err("witness hit without standby must fail closed");
    assert_eq!(err.code, ErrCode::ErrBothBanksFailed);
    assert_eq!(err.exit_code(), 3);

    // S2-11 regression: when no rollback occurs, witness receipt MUST report bank_active_unchanged=true!
    let w_receipts: Vec<PathBuf> = fs::read_dir(&receipts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("witness-"))
        })
        .collect();
    assert_eq!(w_receipts.len(), 1);
    let r: Receipt = serde_json::from_slice(&fs::read(&w_receipts[0]).unwrap()).unwrap();
    assert_eq!(r.stage, "witness");
    assert_eq!(r.check, "diff");
    assert!(
        r.bank_active_unchanged,
        "S2-11: no rollback -> bank_active_unchanged must be true"
    );
    assert_eq!(r.bank_active_sha256, faulty_sha);

    // State remains consistent and reloads cleanly as DEGRADED_NEEDS_HEAL with 1 promoted vector & quarantine
    let reloaded = Bank::load(&ctx, p).expect("Bank::load after both-fail");
    assert_eq!(reloaded.head().status, Status::DegradedNeedsHeal);
    assert_eq!(reloaded.head().promoted_count, 1);
    assert_eq!(reloaded.head().r#gen, 1);
    assert!(reloaded.is_quarantined(&faulty_sha, &reloaded.head().spec_sha));
}

#[test]
fn witness_both_banks_faulty_refuses_rollback_sets_degraded_needs_heal_exit_3() {
    let tmp = TempDir::new("witness-both-faulty");
    let state = tmp.path().join("state");
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;

    // Install faulty Bank A (gen 1), then inject faulty Bank B (gen 2) so BOTH A and B are broken
    let mut bank = Bank::init(&ctx, p, false, 0x3344_5566).expect("init faulty A");
    {
        let lock = fsx::lock_pilot(&ctx.state, p).unwrap();
        let g2 = bank.fault(&ctx, &lock).expect("fault inject B");
        assert_eq!(g2, 2);
    }
    assert_eq!(bank.head().active, BankPos::B);
    assert!(bank.standby().is_some());

    // Witness hits B, tests standby A (which ALSO fails G1), refuses rollback -> ErrBothBanksFailed (exit 3)
    let err = witness::run(&ctx, p, 64, Some(0x7788_99AA))
        .expect_err("witness with both banks faulty must fail closed");
    assert_eq!(err.code, ErrCode::ErrBothBanksFailed);
    assert_eq!(err.exit_code(), 3);

    let reloaded = Bank::load(&ctx, p).expect("Bank::load after both-banks-fail");
    assert_eq!(reloaded.head().status, Status::DegradedNeedsHeal);
    assert_eq!(
        reloaded.head().active,
        BankPos::B,
        "must not rollback to failing standby"
    );
    assert_eq!(
        reloaded.head().r#gen,
        2,
        "gen must not bump when rollback refused"
    );
    assert_eq!(reloaded.head().promoted_count, 1);
}
