// START_MODULE_CONTRACT
// Module: tests/inbox.rs
// Purpose: Comprehensive positive + negative red-check test suite for SpecBank v2 M-INBOX,
//   raw JSON duplicate-key rejection (Binding Security Tightening #2), single-lock doctor::*_locked
//   factoring, open-handle Win32 single-link / reparse / size / NUL checks (Binding Tightening #4),
//   TOCTOU entry_id drift, op_id idempotency anti-spin, --archive-mode keep vs move, debounced
//   --watch --max-ticks torn-write & grace-timeout handling, strictly read-only doctor_status &
//   scan_inbox, and OracleError isolation (no double-trap PASS, no attempt burn, wasm_ref self-check).
// Links: R-INBOX.open-handle-contained, R-INBOX.idempotent-ingest, R-INBOX.readonly-status,
//   R-CUSTOM.oracle-error-isolation, R-CUSTOM.oracle-opt-in-contained
// END_MODULE_CONTRACT

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use specbank::abi;
use specbank::bank::{self, Bank, BankCore, BankPos, Ctx, Status};
use specbank::compiler;
use specbank::custom::{self, InputKind, OracleError, OraclePolicy, PilotKey, ScaffoldOpts};
use specbank::doctor::{self, BEGIN_MARK, Candidate, END_MARK, SENTINEL};
use specbank::error::ErrCode;
use specbank::exec::{Outcome, TrapKind};
use specbank::fsx;
use specbank::inbox::{
    self, ArchiveMode, IngestOpts, MAX_INBOX_FILE_BYTES, MAX_SCAN_MD_ITEMS, WatchOpts,
};
use specbank::ledger;
use specbank::oracle::{self, Exec, ExecId, FallibleExec};
use specbank::pilot::{self, PilotId};
use specbank::schema::{Binding, GateMark, GateMarks, Incident, MAX_ATTEMPTS, Verdict};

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
        let path = std::env::temp_dir().join(format!("sb-inbox-{tag}-{pid}-{id}-{rnd:08x}"));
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
        for j in &self.junctions {
            let _ = fs::remove_dir(j).or_else(|_| fs::remove_file(j));
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn format_dot_candidate(binding: &Binding, root_cause: &[&str], code: &str) -> String {
    let payload = serde_json::json!({
        "binding": binding,
        "root_cause": root_cause,
    });
    format!(
        "checked: clang compile + public golden vectors\n\
         not checked: hidden witness pool\n\
         assumptions: none\n\
         ```json\n\
         {}\n\
         ```\n\
         ```c\n\
         {}\n\
         {}\n\
         {}\n\
         ```\n\
         {}\n",
        serde_json::to_string_pretty(&payload).unwrap(),
        BEGIN_MARK,
        code,
        END_MARK,
        SENTINEL
    )
}

fn format_dot_unsat(binding: &Binding, header: &str, body: &str) -> String {
    let payload = serde_json::json!({
        "binding": binding,
        "root_cause": ["pilot_spec.md:10: clause conflict"],
    });
    format!(
        "checked: spec analysis\n\
         ```json\n\
         {}\n\
         ```\n\
         ```text\n\
         {}\n\
         {}\n\
         ```\n\
         {}\n",
        serde_json::to_string_pretty(&payload).unwrap(),
        header,
        body,
        SENTINEL
    )
}

fn make_junction(link: &Path, target: &Path) {
    #[cfg(windows)]
    {
        let out = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("spawn mklink /J");
        assert!(
            out.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("create symlink");
    }
}

fn normalize_path_for_leak_check(s: &str) -> String {
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(s);
    stripped.replace('\\', "/").to_lowercase()
}

fn assert_json_no_path_leak(val: &serde_json::Value, forbidden_root: &Path) {
    let mut needles = Vec::new();
    let raw = normalize_path_for_leak_check(&forbidden_root.to_string_lossy());
    if !raw.is_empty() {
        needles.push(raw);
    }
    if let Ok(canon) = fs::canonicalize(forbidden_root) {
        let c = normalize_path_for_leak_check(&canon.to_string_lossy());
        if !c.is_empty() && !needles.contains(&c) {
            needles.push(c);
        }
    }
    assert!(
        !needles.is_empty(),
        "forbidden_root produced empty leak-check needle"
    );

    fn walk(v: &serde_json::Value, needles: &[String], path: &str) {
        match v {
            serde_json::Value::String(s) => {
                let norm = normalize_path_for_leak_check(s);
                for needle in needles {
                    assert!(
                        !norm.contains(needle),
                        "host temp path leaked in decoded JSON string at {path}: {s:?}"
                    );
                }
            }
            serde_json::Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    walk(item, needles, &format!("{path}[{i}]"));
                }
            }
            serde_json::Value::Object(map) => {
                for (k, item) in map {
                    let norm_k = normalize_path_for_leak_check(k);
                    for needle in needles {
                        assert!(
                            !norm_k.contains(needle),
                            "host temp path leaked in decoded JSON key at {path}.{k}: {k:?}"
                        );
                    }
                    walk(item, needles, &format!("{path}.{k}"));
                }
            }
            _ => {}
        }
    }

    walk(val, &needles, "$");
}

// ============================================================================
// 1. Open-handle single-link, junction, >1 MiB, NUL, invalid UTF-8, traversal
// ============================================================================
#[test]
fn inbox_open_handle_rejects_hard_link_junction_oversized_nul_and_traversal() {
    let mut tmp = TempDir::new("open-handle");
    let inbox_dir = tmp.path().join("inbox");
    fs::create_dir_all(&inbox_dir).unwrap();
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&outside_dir).unwrap();

    // Positive baseline: valid flat .md file succeeds.
    let valid_path = inbox_dir.join("ru-price-normalizer.md");
    fs::write(&valid_path, "hello dot inbox\n<!-- END_OF_REPORT -->\n").unwrap();
    let got =
        inbox::read_inbox_file_bounded(&inbox_dir, "ru-price-normalizer.md", MAX_INBOX_FILE_BYTES)
            .expect("valid inbox file must read cleanly");
    assert!(got.contains("hello dot inbox"));

    // Exact 1 MiB (1_048_576 B) succeeds; 1 MiB + 1 B MUST fail with ErrSourceTooLarge!
    let exact_1m = "a".repeat(MAX_INBOX_FILE_BYTES as usize);
    fs::write(inbox_dir.join("ru-price-normalizer__1m.md"), &exact_1m).unwrap();
    let read_1m = inbox::read_inbox_file_bounded(
        &inbox_dir,
        "ru-price-normalizer__1m.md",
        MAX_INBOX_FILE_BYTES,
    )
    .expect("exact 1 MiB file must be accepted");
    assert_eq!(read_1m.len(), MAX_INBOX_FILE_BYTES as usize);

    let over_1m = "a".repeat(MAX_INBOX_FILE_BYTES as usize + 1);
    fs::write(inbox_dir.join("ru-price-normalizer__over.md"), &over_1m).unwrap();
    let err_over = inbox::read_inbox_file_bounded(
        &inbox_dir,
        "ru-price-normalizer__over.md",
        MAX_INBOX_FILE_BYTES,
    )
    .unwrap_err();
    assert_eq!(err_over.code, ErrCode::ErrSourceTooLarge);

    // Embedded NUL byte MUST fail closed with ErrSourceEncoding.
    fs::write(
        inbox_dir.join("ru-price-normalizer__nul.md"),
        b"checked: ok\0hidden\n<!-- END_OF_REPORT -->\n",
    )
    .unwrap();
    let err_nul = inbox::read_inbox_file_bounded(
        &inbox_dir,
        "ru-price-normalizer__nul.md",
        MAX_INBOX_FILE_BYTES,
    )
    .unwrap_err();
    assert_eq!(err_nul.code, ErrCode::ErrSourceEncoding);

    // Invalid UTF-8 bytes MUST fail closed with ErrSourceEncoding.
    fs::write(
        inbox_dir.join("ru-price-normalizer__badutf8.md"),
        [0xFFu8, 0xFE, 0x80, 0x0A],
    )
    .unwrap();
    let err_utf8 = inbox::read_inbox_file_bounded(
        &inbox_dir,
        "ru-price-normalizer__badutf8.md",
        MAX_INBOX_FILE_BYTES,
    )
    .unwrap_err();
    assert_eq!(err_utf8.code, ErrCode::ErrSourceEncoding);

    // Bad names / traversal / ADS / reserved device names / non-.md MUST fail closed (ErrBadName).
    for bad in [
        "../outside.md",
        "sub/ru-price-normalizer.md",
        "sub\\ru-price-normalizer.md",
        "ru-price-normalizer.md:ads",
        "CON.md",
        "NUL.md",
        ".hidden.md",
        "ru-price-normalizer.txt",
        "ru-price-normalizer.MD",
        "",
    ] {
        let e = inbox::read_inbox_file_bounded(&inbox_dir, bad, MAX_INBOX_FILE_BYTES).unwrap_err();
        assert_eq!(
            e.code,
            ErrCode::ErrBadName,
            "expected ErrBadName for {:?}",
            bad
        );
    }

    // Hard-link red-check (nNumberOfLinks > 1): MUST fail closed with ErrReparsePoint!
    let secret_outside = outside_dir.join("secret_source.md");
    fs::write(&secret_outside, "outside secret file\n").unwrap();
    let hardlink_in_inbox = inbox_dir.join("ru-price-normalizer__hardlink.md");
    fs::hard_link(&secret_outside, &hardlink_in_inbox).expect("create NTFS hard link");
    let err_hl = inbox::read_inbox_file_bounded(
        &inbox_dir,
        "ru-price-normalizer__hardlink.md",
        MAX_INBOX_FILE_BYTES,
    )
    .unwrap_err();
    assert_eq!(
        err_hl.code,
        ErrCode::ErrReparsePoint,
        "hard link (nNumberOfLinks > 1) MUST be rejected via GetFileInformationByHandle"
    );
    assert_eq!(err_hl.exit_code(), 3);

    // scan_inbox MUST also fail closed when a hard-linked matching .md is present!
    let state = tmp.path().join("state");
    let ctx_ro = Ctx::open_readonly(&repo_root(), Some(&state), None).unwrap();
    let err_scan_hl = inbox::scan_inbox(&ctx_ro, &inbox_dir, None, None).unwrap_err();
    assert_eq!(err_scan_hl.code, ErrCode::ErrReparsePoint);
    fs::remove_file(&hardlink_in_inbox).unwrap();

    // Cross-platform junction/symlink red-check: link as inbox root AND linked child dir MUST fail closed!
    {
        let junc_inbox = tmp.path().join("junc-inbox");
        tmp.register_junction(junc_inbox.clone());
        make_junction(&junc_inbox, &inbox_dir);

        let err_j_read = inbox::read_inbox_file_bounded(
            &junc_inbox,
            "ru-price-normalizer.md",
            MAX_INBOX_FILE_BYTES,
        )
        .unwrap_err();
        assert_eq!(err_j_read.code, ErrCode::ErrReparsePoint);
        assert_eq!(err_j_read.exit_code(), 3);

        let err_j_scan = inbox::scan_inbox(&ctx_ro, &junc_inbox, None, None).unwrap_err();
        assert_eq!(err_j_scan.code, ErrCode::ErrReparsePoint);

        let junc_child = inbox_dir.join("ru-price-normalizer__junc.md");
        tmp.register_junction(junc_child.clone());
        make_junction(&junc_child, &outside_dir);
        let err_jc = inbox::read_inbox_file_bounded(
            &inbox_dir,
            "ru-price-normalizer__junc.md",
            MAX_INBOX_FILE_BYTES,
        )
        .unwrap_err();
        assert_eq!(err_jc.code, ErrCode::ErrReparsePoint);
        let _ = fs::remove_dir(&junc_child).or_else(|_| fs::remove_file(&junc_child));
    }
}

// ============================================================================
// 2. Raw JSON duplicate-key rejection on Dot reply JSON blocks (Tightening #2)
// ============================================================================
#[test]
fn dot_reply_rejects_duplicate_json_keys_including_unicode_escape() {
    let b = Binding {
        spec_sha256: "a".repeat(64),
        abi_h_sha256: abi::abi_h_sha256(),
        base_gen: 1,
        base_bank: "A".to_string(),
        base_wasm_sha256: "b".repeat(64),
        base_source_sha256: "c".repeat(64),
        attempt: 1,
        max_attempts: MAX_ATTEMPTS,
    };
    let code = "int x = 1;";

    // Positive: valid JSON with unique keys parses cleanly (and sibling array objects with same keys ok).
    doctor::reject_duplicate_json_keys(r#"{"a":1,"b":[{"k":1},{"k":2}]}"#)
        .expect("unique keys per object must pass");
    let valid_reply = format_dot_candidate(&b, &["active_slot.c:1: ok"], code);
    doctor::parse_reply_full(&valid_reply).expect("valid Dot reply must parse");

    // Negative 1: top-level duplicate `binding` key (would otherwise silently overwrite in serde_json::Value).
    let b_json = serde_json::to_string(&b).unwrap();
    let dup_top = format!(
        "checked: ok\n\
         ```json\n\
         {{\"binding\": {b_json}, \"binding\": {b_json}, \"root_cause\": [\"active_slot.c:1: x\"]}}\n\
         ```\n\
         ```c\n\
         {BEGIN_MARK}\n\
         {code}\n\
         {END_MARK}\n\
         ```\n\
         {SENTINEL}\n"
    );
    let err_top = doctor::parse_reply_full(&dup_top).unwrap_err();
    assert_eq!(err_top.code, ErrCode::ErrDotReplyMalformed);
    assert!(
        err_top.detail.contains("duplicate"),
        "got: {}",
        err_top.detail
    );

    // Negative 2: nested duplicate key inside `binding` (`base_gen` repeated).
    let dup_nested = format!(
        "checked: ok\n\
         ```json\n\
         {{\"binding\": {{\"spec_sha256\":\"{}\",\"abi_h_sha256\":\"{}\",\"base_gen\":99,\"base_gen\":1,\"base_bank\":\"A\",\"base_wasm_sha256\":\"{}\",\"base_source_sha256\":\"{}\",\"attempt\":1,\"max_attempts\":3}}, \"root_cause\": [\"active_slot.c:1: x\"]}}\n\
         ```\n\
         ```c\n\
         {BEGIN_MARK}\n\
         {code}\n\
         {END_MARK}\n\
         ```\n\
         {SENTINEL}\n",
        b.spec_sha256, b.abi_h_sha256, b.base_wasm_sha256, b.base_source_sha256
    );
    let err_nested = doctor::parse_reply_full(&dup_nested).unwrap_err();
    assert_eq!(err_nested.code, ErrCode::ErrDotReplyMalformed);

    // Negative 3: Unicode-escape key aliasing (`\u0062ase_gen` == `base_gen` and `\u0062inding` == `binding`).
    let dup_unicode = format!(
        "checked: ok\n\
         ```json\n\
         {{\"binding\": {{\"spec_sha256\":\"{}\",\"abi_h_sha256\":\"{}\",\"base_gen\":1,\"\\u0062ase_gen\":2,\"base_bank\":\"A\",\"base_wasm_sha256\":\"{}\",\"base_source_sha256\":\"{}\",\"attempt\":1,\"max_attempts\":3}}, \"root_cause\": [\"active_slot.c:1: x\"]}}\n\
         ```\n\
         ```c\n\
         {BEGIN_MARK}\n\
         {code}\n\
         {END_MARK}\n\
         ```\n\
         {SENTINEL}\n",
        b.spec_sha256, b.abi_h_sha256, b.base_wasm_sha256, b.base_source_sha256
    );
    let err_uni = doctor::parse_reply_full(&dup_unicode).unwrap_err();
    assert_eq!(err_uni.code, ErrCode::ErrDotReplyMalformed);
}

// ============================================================================
// 3. Strictly read-only scan_inbox & doctor_status, metadata hygiene & caps
// ============================================================================
#[test]
fn inbox_scan_and_doctor_status_strictly_readonly_metadata_only_and_capped() {
    let tmp = TempDir::new("scan-readonly");
    let state = tmp.path().join("state");
    let inbox_dir = tmp.path().join("inbox");
    fs::create_dir_all(&inbox_dir).unwrap();
    fs::create_dir_all(inbox_dir.join("processed")).unwrap();
    let root = repo_root();
    let seed = 0x2026_1216_1001_0001u64;
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);

    // Initialize faulty + stage incident, then remove .lock to prove read-only NEVER recreates it!
    {
        let ctx = Ctx::open(&root, Some(&state)).unwrap();
        let _ = Bank::init(&ctx, p, false, seed).unwrap();
        let pack = doctor::stage(&ctx, p, None).unwrap();
        let inc: Incident =
            serde_json::from_slice(&fs::read(pack.join("incident.json")).unwrap()).unwrap();
        let good_src = fs::read_to_string(pilot::pilot_dir(&root, p).join("slot.c")).unwrap();

        let cand_md = format_dot_candidate(&inc.binding, &["active_slot.c:10: fix"], &good_src);
        let unsat_md = format_dot_unsat(&inc.binding, "UNSAT", "clause conflict");
        fs::write(inbox_dir.join("ru-price-normalizer.md"), &cand_md).unwrap();
        fs::write(inbox_dir.join("ru-price-normalizer__unsat.md"), &unsat_md).unwrap();
        fs::write(
            inbox_dir.join("ru-price-normalizer__broken.md"),
            "not a dot reply\n",
        )
        .unwrap();
        fs::write(inbox_dir.join("unrelated.txt"), "ignore me").unwrap();
    }
    let lock_path = state.join(p.name()).join(".lock");
    if lock_path.exists() {
        fs::remove_file(&lock_path).unwrap();
    }
    assert!(!lock_path.exists(), ".lock removed before read-only check");

    let before_hashes = oracle::tree_hashes(&state).unwrap();
    let ctx_ro = Ctx::open_readonly(&root, Some(&state), None).unwrap();
    assert!(
        ctx_ro.toolchain.is_none(),
        "open_readonly must not probe clang"
    );

    let entries = inbox::scan_inbox(&ctx_ro, &inbox_dir, Some(&key), None).unwrap();
    assert_eq!(entries.len(), 3);

    // Verify metadata-only contract: ZERO raw Markdown and ZERO host paths in decoded JSON!
    let serialized = serde_json::to_string(&entries).unwrap();
    assert!(!serialized.contains(BEGIN_MARK));
    assert!(!serialized.contains("slot_impl"));
    let entries_json = serde_json::to_value(&entries).unwrap();
    assert_json_no_path_leak(&entries_json, tmp.path());

    let main_ent = entries
        .iter()
        .find(|e| e.name == "ru-price-normalizer.md")
        .unwrap();
    assert_eq!(main_ent.kind, "candidate");
    assert!(main_ent.binding_matches_head);
    assert_eq!(main_ent.attempt, 1);
    assert_eq!(main_ent.base_gen, 1);
    assert!(!main_ent.already_ingested);
    assert_eq!(main_ent.entry_id.len(), 64);

    let unsat_ent = entries
        .iter()
        .find(|e| e.name == "ru-price-normalizer__unsat.md")
        .unwrap();
    assert_eq!(unsat_ent.kind, "unsat");
    assert!(unsat_ent.binding_matches_head);

    let bad_ent = entries
        .iter()
        .find(|e| e.name == "ru-price-normalizer__broken.md")
        .unwrap();
    assert_eq!(bad_ent.kind, "malformed");
    assert!(!bad_ent.binding_matches_head);

    // doctor_status MUST be 100% read-only (no .lock created, exact same state hashes).
    let dstat = inbox::doctor_status(&ctx_ro, None, None, Some(&inbox_dir)).unwrap();
    assert!(dstat.inbox_configured);
    assert_eq!(dstat.pilots.len(), 3);
    let ps = dstat.pilots.iter().find(|x| x.pilot == p.name()).unwrap();
    assert!(ps.initialized);
    assert!(!ps.recovery_required);
    assert_eq!(ps.r#gen, 1);
    assert_eq!(ps.attempts_used, 0);
    assert_eq!(ps.pending_inbox_files, 2); // candidate + unsat (malformed excluded)
    assert!(
        ps.active_incident_dir_rel
            .as_deref()
            .unwrap()
            .starts_with("incidents/")
    );
    assert!(
        !lock_path.exists(),
        "read-only scan_inbox/doctor_status must NEVER create .lock"
    );
    assert_eq!(oracle::tree_hashes(&state).unwrap(), before_hashes);

    // Test 1-behind head.json (missing head.json) -> doctor_status reports recovery_required without repairing!
    let hpath = state.join(p.name()).join("head.json");
    let saved_head = fs::read(&hpath).unwrap();
    fs::remove_file(&hpath).unwrap();
    let dstat_rec = inbox::doctor_status(&ctx_ro, Some(&key), None, None).unwrap();
    assert!(dstat_rec.pilots[0].recovery_required);
    assert_eq!(dstat_rec.pilots[0].status, "RECOVERY_REQUIRED");
    assert!(
        !hpath.exists(),
        "doctor_status must NEVER auto-repair missing head.json"
    );
    assert!(
        !lock_path.exists(),
        "doctor_status must NEVER create .lock even on recovery_required"
    );
    fs::write(&hpath, saved_head).unwrap();

    // Verify 64 .md item cap on scan_inbox.
    let cap_inbox = tmp.path().join("cap-inbox");
    fs::create_dir_all(&cap_inbox).unwrap();
    for i in 0..72u32 {
        fs::write(
            cap_inbox.join(format!("ru-price-normalizer__f{i:03}.md")),
            "short\n",
        )
        .unwrap();
    }
    let capped = inbox::scan_inbox(&ctx_ro, &cap_inbox, Some(&key), None).unwrap();
    assert_eq!(capped.len(), MAX_SCAN_MD_ITEMS);
}

// ============================================================================
// 4. TOCTOU entry_id mismatch + single-lock doctor::*_locked verification
// ============================================================================
#[test]
fn inbox_entry_id_toctou_mismatch_and_single_lock_doctor_helpers() {
    let tmp = TempDir::new("toctou-lock");
    let state = tmp.path().join("state");
    let inbox_dir = tmp.path().join("inbox");
    fs::create_dir_all(&inbox_dir).unwrap();
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).unwrap();
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);
    let seed = 0x2026_1216_2002_0002u64;

    let _ = Bank::init(&ctx, p, false, seed).unwrap();

    // Prove single-lock doctor::stage_locked + save_unsat_locked work under ONE StateLock!
    let binding = {
        let lock = fsx::lock_pilot(&ctx.state, p).unwrap();
        let pack =
            doctor::stage_locked(&ctx, p, &lock, None).expect("stage_locked under StateLock");
        let inc: Incident =
            serde_json::from_slice(&fs::read(pack.join("incident.json")).unwrap()).unwrap();
        let unsat_rel =
            doctor::save_unsat_locked(&ctx, p, &lock, &inc.binding, "UNSAT\nlocked test")
                .expect("save_unsat_locked under same StateLock");
        assert!(unsat_rel.ends_with("/doctor-unsat.md"));
        inc.binding
    };

    let good_src = fs::read_to_string(pilot::pilot_dir(&root, p).join("slot.c")).unwrap();
    let reply_v1 = format_dot_candidate(&binding, &["active_slot.c:10: v1"], &good_src);
    let fpath = inbox_dir.join("ru-price-normalizer.md");
    fs::write(&fpath, &reply_v1).unwrap();

    let scanned = inbox::scan_inbox(&ctx, &inbox_dir, Some(&key), None).unwrap();
    let eid_v1 = scanned[0].entry_id.clone();

    // Mutate file AFTER scan (simulating TOCTOU replacement on disk).
    let reply_v2 = format_dot_candidate(&binding, &["active_slot.c:10: v2 drifted"], &good_src);
    fs::write(&fpath, &reply_v2).unwrap();

    let opts = IngestOpts {
        seed,
        ..IngestOpts::default()
    };
    let err_toctou = inbox::ingest_entry(
        &ctx,
        &inbox_dir,
        &key,
        "ru-price-normalizer.md",
        Some(&eid_v1),
        &opts,
    )
    .unwrap_err();
    assert_eq!(err_toctou.code, ErrCode::ErrStaleIncident);
    assert_eq!(err_toctou.exit_code(), 5);
    assert_eq!(Bank::load(&ctx, p).unwrap().head().r#gen, 1);
    assert_eq!(Bank::load(&ctx, p).unwrap().head().attempts_used, 0);

    // Also prove doctor::heal_locked works directly under a single caller-held StateLock!
    let lock = fsx::lock_pilot(&ctx.state, p).unwrap();
    let parsed = doctor::parse_dot_reply(&reply_v2).unwrap();
    let rec =
        doctor::heal_locked(&ctx, p, &lock, parsed, seed).expect("heal_locked under StateLock");
    assert_eq!(rec.verdict, Verdict::Accepted);
    drop(lock);
    assert_eq!(Bank::load(&ctx, p).unwrap().head().r#gen, 2);
}

// ============================================================================
// 5. Idempotency op_id anti-spin, UNSAT, auto-restage, keep vs move, witness
// ============================================================================
#[test]
fn inbox_idempotent_op_id_anti_spin_auto_restage_and_archive_modes() {
    let tmp = TempDir::new("idempotent-modes");
    let state = tmp.path().join("state");
    let inbox_dir = tmp.path().join("inbox");
    fs::create_dir_all(&inbox_dir).unwrap();
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).unwrap();
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);
    let seed = 0x2026_1216_3003_0003u64;

    let _ = Bank::init(&ctx, p, false, seed).unwrap();
    let pack1 = doctor::stage(&ctx, p, None).unwrap();
    let inc1: Incident =
        serde_json::from_slice(&fs::read(pack1.join("incident.json")).unwrap()).unwrap();

    // (a) UNSAT ingest with ArchiveMode::Keep -> 0 attempt consumed, file stays in inbox, dedup on repeat.
    let unsat_md = format_dot_unsat(&inc1.binding, "SPEC_CONFLICT", "conflict clause A vs B");
    fs::write(inbox_dir.join("ru-price-normalizer__unsat.md"), &unsat_md).unwrap();
    let opts_keep = IngestOpts {
        archive_mode: ArchiveMode::Keep,
        seed,
        ..IngestOpts::default()
    };
    let u1 = inbox::ingest_entry(
        &ctx,
        &inbox_dir,
        &key,
        "ru-price-normalizer__unsat.md",
        None,
        &opts_keep,
    )
    .unwrap();
    assert_eq!(u1.verdict, "UNSAT");
    assert_eq!(u1.error_code, Some(ErrCode::ErrDoctorUnsat));
    assert!(!u1.deduplicated);
    assert!(!u1.attempt_consumed);
    assert!(u1.moved_to_name.is_none());
    assert!(inbox_dir.join("ru-price-normalizer__unsat.md").exists());
    assert_eq!(Bank::load(&ctx, p).unwrap().head().attempts_used, 0);

    // Repeat UNSAT with same content under a DIFFERENT filename -> same content-addressed op_id -> deduplicated!
    fs::write(inbox_dir.join("ru-price-normalizer__unsat2.md"), &unsat_md).unwrap();
    let u2 = inbox::ingest_entry(
        &ctx,
        &inbox_dir,
        &key,
        "ru-price-normalizer__unsat2.md",
        None,
        &opts_keep,
    )
    .unwrap();
    assert!(u2.deduplicated);
    assert_eq!(u2.op_id, u1.op_id);

    // (b) G1-failing candidate -> consumes attempt 1, auto-restages gen-1-a2 under single lock,
    //     writes immutable dot-archive receipt, and deduplicates on repeat (anti-spin!).
    let bad_c = "#include \"slot_abi.h\"\nstatic i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap){(void)in;(void)n;(void)out;(void)cap;return -1;}\nstatic void slot_reset_impl(void){}\nSLOT_DEFINE()\n";
    let g1_md = format_dot_candidate(&inc1.binding, &["active_slot.c:1: bad attempt"], bad_c);
    fs::write(inbox_dir.join("ru-price-normalizer__g1.md"), &g1_md).unwrap();

    let r1 = inbox::ingest_entry(
        &ctx,
        &inbox_dir,
        &key,
        "ru-price-normalizer__g1.md",
        None,
        &opts_keep,
    )
    .unwrap();
    assert_eq!(r1.verdict, "REJECTED");
    assert!(!r1.deduplicated);
    assert_eq!(r1.error_code, Some(ErrCode::ErrGoldenMismatch));
    assert!(r1.attempt_consumed);
    assert_eq!(r1.restaged_rel.as_deref(), Some("incidents/gen-1-a2"));
    assert!(
        r1.archived_receipt_rel
            .as_deref()
            .unwrap()
            .starts_with("dot-archive/")
    );
    assert!(inbox_dir.join("ru-price-normalizer__g1.md").exists()); // ArchiveMode::Keep
    assert_eq!(Bank::load(&ctx, p).unwrap().head().attempts_used, 1);

    let ledger_len_after_g1 = ledger::read_verified(&bank::ledger_path(&ctx, p))
        .unwrap()
        .len();

    // Anti-spin check: re-ingest SAME file AND a renamed copy with slightly different prose line
    // (same binding + same extracted C source -> exact same content-addressed op_id!).
    let r1_dup = inbox::ingest_entry(
        &ctx,
        &inbox_dir,
        &key,
        "ru-price-normalizer__g1.md",
        None,
        &opts_keep,
    )
    .unwrap();
    assert!(r1_dup.deduplicated);
    assert!(!r1_dup.attempt_consumed);
    assert_eq!(r1_dup.op_id, r1.op_id);

    let g1_reformatted = g1_md.replace("assumptions: none", "assumptions: reformatted prose");
    fs::write(
        inbox_dir.join("ru-price-normalizer__g1_copy.md"),
        &g1_reformatted,
    )
    .unwrap();
    let r1_copy = inbox::ingest_entry(
        &ctx,
        &inbox_dir,
        &key,
        "ru-price-normalizer__g1_copy.md",
        None,
        &opts_keep,
    )
    .unwrap();
    assert!(
        r1_copy.deduplicated,
        "same binding + C payload must dedup across filenames/prose"
    );
    assert_eq!(r1_copy.op_id, r1.op_id);
    assert_eq!(Bank::load(&ctx, p).unwrap().head().attempts_used, 1);
    assert_eq!(
        ledger::read_verified(&bank::ledger_path(&ctx, p))
            .unwrap()
            .len(),
        ledger_len_after_g1,
        "dedup must not append extra ledger events"
    );

    // Verify scan_inbox now reports `already_ingested == true` for the ingested reply!
    let scanned_after = inbox::scan_inbox(&ctx, &inbox_dir, Some(&key), None).unwrap();
    let g1_meta = scanned_after
        .iter()
        .find(|e| e.name == "ru-price-normalizer__g1.md")
        .unwrap();
    assert!(g1_meta.already_ingested);

    // (c) Valid fix for auto-restaged attempt 2 with ArchiveMode::Move + --with-witness!
    let inc2: Incident = serde_json::from_slice(
        &fs::read(
            state
                .join(p.name())
                .join("incidents")
                .join("gen-1-a2")
                .join("incident.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(inc2.binding.attempt, 2);
    let good_src = fs::read_to_string(pilot::pilot_dir(&root, p).join("slot.c")).unwrap();
    let fix_md = format_dot_candidate(
        &inc2.binding,
        &["active_slot.c:182-198: full fix"],
        &good_src,
    );
    let fix_sha12 = &abi::sha256_hex(fix_md.as_bytes())[..12];
    fs::write(inbox_dir.join("ru-price-normalizer.md"), &fix_md).unwrap();

    let opts_move = IngestOpts {
        archive_mode: ArchiveMode::Move,
        with_witness: true,
        witness_rounds: 20,
        seed,
        ..IngestOpts::default()
    };
    let ok_res = inbox::ingest_entry(
        &ctx,
        &inbox_dir,
        &key,
        "ru-price-normalizer.md",
        None,
        &opts_move,
    )
    .unwrap();
    assert_eq!(ok_res.verdict, "ACCEPTED");
    assert!(!ok_res.deduplicated);
    assert_eq!(ok_res.base_gen, 1);
    assert_eq!(ok_res.current_gen, 2);
    assert!(ok_res.witness.as_ref().is_some_and(|w| w.clean));
    assert_eq!(
        ok_res.moved_to_name.as_deref(),
        Some(format!("{fix_sha12}-ru-price-normalizer.md").as_str())
    );
    assert!(!inbox_dir.join("ru-price-normalizer.md").exists());
    let moved_path = inbox_dir
        .join("processed")
        .join(ok_res.moved_to_name.as_deref().unwrap());
    assert!(moved_path.is_file());

    // Non-overwriting target check: dropping the exact same file again under Move deduplicates AND
    // moves to a unique suffixed filename without overwriting the first processed file!
    fs::write(inbox_dir.join("ru-price-normalizer.md"), &fix_md).unwrap();
    let ok_res_2 = inbox::ingest_entry(
        &ctx,
        &inbox_dir,
        &key,
        "ru-price-normalizer.md",
        None,
        &opts_move,
    )
    .unwrap();
    assert!(ok_res_2.deduplicated);
    assert_ne!(ok_res_2.moved_to_name, ok_res.moved_to_name);
    assert!(moved_path.is_file());
    assert!(
        inbox_dir
            .join("processed")
            .join(ok_res_2.moved_to_name.as_deref().unwrap())
            .is_file()
    );

    // Verify immutable dot-archive receipt has zero raw Markdown and zero host paths in decoded JSON.
    let arch_path = state
        .join(p.name())
        .join(ok_res.archived_receipt_rel.as_deref().unwrap());
    let arch_text = fs::read_to_string(&arch_path).unwrap();
    assert!(!arch_text.contains(BEGIN_MARK));
    let arch_json: serde_json::Value = serde_json::from_str(&arch_text).unwrap();
    assert_json_no_path_leak(&arch_json, tmp.path());
}

// ============================================================================
// 6. --watch --max-ticks torn-write debounce (400 ms) + grace timeout
// ============================================================================
#[test]
fn inbox_watch_loop_debounces_torn_write_and_ingests_live() {
    let tmp = TempDir::new("watch-debounce");
    let state = tmp.path().join("state");
    let inbox_dir = tmp.path().join("inbox");
    fs::create_dir_all(&inbox_dir).unwrap();
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).unwrap();
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);
    let seed = 0x2026_1216_4004_0004u64;

    let _ = Bank::init(&ctx, p, false, seed).unwrap();
    let pack = doctor::stage(&ctx, p, None).unwrap();
    let inc: Incident =
        serde_json::from_slice(&fs::read(pack.join("incident.json")).unwrap()).unwrap();
    let good_src = fs::read_to_string(pilot::pilot_dir(&root, p).join("slot.c")).unwrap();
    let full_reply =
        format_dot_candidate(&inc.binding, &["active_slot.c:182: live fix"], &good_src);

    // Stage a torn partial write WITHOUT <!-- END_OF_REPORT --> first (slice raw bytes so multibyte UTF-8 never panics).
    let target = inbox_dir.join("ru-price-normalizer.md");
    let full_bytes = full_reply.as_bytes();
    let half = full_bytes.len() / 2;
    fs::write(&target, &full_bytes[..half]).unwrap();

    // Background thread finishes the write after 200 ms (simulating Dot finishing Direct-to-Disk write).
    let target_bg = target.clone();
    let full_bg = full_reply.clone();
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        fs::write(&target_bg, &full_bg).unwrap();
    });

    let wopts = WatchOpts {
        ingest: IngestOpts {
            archive_mode: ArchiveMode::Keep,
            seed,
            ..IngestOpts::default()
        },
        interval_ms: 80,
        max_ticks: Some(20),
        debounce_ms: 400,
        grace_ms: 5_000,
    };
    let rep = inbox::watch_loop(&ctx, &inbox_dir, Some(&key), &wopts).unwrap();
    writer.join().unwrap();

    assert_eq!(rep.ticks, 20);
    assert_eq!(
        rep.errors.len(),
        0,
        "unexpected watch errors: {:?}",
        rep.errors
    );
    assert_eq!(
        rep.outcomes.len(),
        1,
        "watch_loop must ingest exactly once after debounce + sentinel, not spin"
    );
    assert_eq!(rep.outcomes[0].verdict, "ACCEPTED");
    assert!(!rep.outcomes[0].deduplicated);

    let healed = Bank::load(&ctx, p).unwrap();
    assert_eq!(healed.head().r#gen, 2);
    assert_eq!(healed.head().active, BankPos::B);
    assert_eq!(healed.head().status, Status::Healthy);

    // Grace timeout red-check: truncated file missing END_OF_REPORT classified malformed once!
    let trunc_inbox = tmp.path().join("trunc-inbox");
    fs::create_dir_all(&trunc_inbox).unwrap();
    fs::write(
        trunc_inbox.join("ru-price-normalizer__trunc.md"),
        "checked: incomplete without sentinel\n```json\n{}\n```\n",
    )
    .unwrap();
    let grace_opts = WatchOpts {
        ingest: IngestOpts {
            seed,
            ..IngestOpts::default()
        },
        interval_ms: 60,
        max_ticks: Some(10),
        debounce_ms: 100,
        grace_ms: 250,
    };
    let rep_trunc = inbox::watch_loop(&ctx, &trunc_inbox, Some(&key), &grace_opts).unwrap();
    assert_eq!(rep_trunc.outcomes.len(), 0);
    assert_eq!(rep_trunc.errors.len(), 1);
    assert_eq!(
        rep_trunc.errors[0].error_code,
        ErrCode::ErrDotReplyMalformed
    );
}

// ============================================================================
// 7. OracleError isolation: no double-trap PASS, no attempt burn, wasm_ref self-check
// ============================================================================
struct TrappingCand;
impl Exec for TrappingCand {
    fn id(&self) -> ExecId {
        ExecId {
            kind: "test_cand",
            artifact_sha256: "0".repeat(64),
        }
    }
    fn eval(&mut self, _input: &[u8]) -> Outcome {
        Outcome::Trap(TrapKind::MemoryOob)
    }
}

struct ErrOracle;
impl FallibleExec for ErrOracle {
    fn try_eval_batch(&mut self, _inputs: &[Vec<u8>]) -> Result<Vec<Outcome>, OracleError> {
        Err(OracleError::WasmTrap(TrapKind::MemoryOob))
    }
}

struct TrapOutcomeOracle;
impl FallibleExec for TrapOutcomeOracle {
    fn try_eval_batch(&mut self, inputs: &[Vec<u8>]) -> Result<Vec<Outcome>, OracleError> {
        Ok(vec![Outcome::Trap(TrapKind::MemoryOob); inputs.len()])
    }
}

struct TimeoutOracle;
impl FallibleExec for TimeoutOracle {
    fn try_eval_batch(&mut self, _inputs: &[Vec<u8>]) -> Result<Vec<Outcome>, OracleError> {
        Err(OracleError::Timeout { timeout_ms: 30_000 })
    }
}

#[test]
fn oracle_error_isolation_blocks_double_trap_pass_attempt_burn_and_self_oracle() {
    // (a) Unit proof: oracle trap/timeout NEVER matches candidate trap ("double-trap PASS" impossible!)
    let corpus = vec![b"probe".to_vec()];
    let mut cand = TrappingCand;
    let err1 = oracle::diff_fallible(&mut ErrOracle, &mut cand, &corpus)
        .err()
        .expect("ErrOracle MUST fail with OracleError, never match TrappingCand");
    assert_eq!(err1, OracleError::WasmTrap(TrapKind::MemoryOob));

    let err2 = oracle::diff_fallible(&mut TrapOutcomeOracle, &mut cand, &corpus)
        .err()
        .expect("even an oracle returning Outcome::Trap MUST fail with OracleError");
    assert_eq!(err2, OracleError::WasmTrap(TrapKind::MemoryOob));

    let err3 = oracle::diff_fallible(&mut TimeoutOracle, &mut cand, &corpus)
        .err()
        .expect("TimeoutOracle MUST fail with OracleError");
    assert_eq!(err3, OracleError::Timeout { timeout_ms: 30_000 });

    // (b) End-to-end custom pilot: opt-in required + crashing oracle NEVER consumes heal attempt
    //     or marks candidate as tried!
    let tmp = TempDir::new("oracle-iso");
    let pilots_dir = tmp.path().join("custom-pilots");
    let state = tmp.path().join("state");
    fs::create_dir_all(&pilots_dir).unwrap();
    let root = repo_root();
    let seed = 0x2026_1216_5005_0005u64;

    let scaf = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "echo-iso".to_string(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect("scaffold custom pilot");

    let key = PilotKey::parse("echo-iso", Some(&pilots_dir)).expect("parse custom key");
    let ctx = Ctx::open(&root, Some(&state)).unwrap();
    let tc = ctx.toolchain.as_ref().expect("clang required");

    // Initialize custom pilot from faulty.c (pre+G0 only).
    let faulty_src = fs::read(scaf.dir.join("faulty.c")).unwrap();
    let good_src = fs::read(scaf.dir.join("slot.c")).unwrap();
    let faulty_build = compiler::compile(tc, &faulty_src).unwrap();
    let faulty_marks = GateMarks {
        g0: GateMark::Pass,
        g1: GateMark::Skip,
        g2: GateMark::Skip,
        g3: GateMark::Skip,
        g4: GateMark::Skip,
    };
    let (_bank_init, lock_init) = BankCore::init_from_build(
        &ctx,
        &key,
        Some(&pilots_dir),
        &faulty_build,
        &faulty_src,
        faulty_marks,
        false,
        seed,
    )
    .expect("init_from_build custom faulty");
    drop(lock_init);

    // Stage incident for custom pilot — MUST succeed WITHOUT allow_external_oracle (witness firewall never runs oracle!).
    let pack = doctor::stage_for_key(&ctx, &key, Some(&pilots_dir), None)
        .expect("stage_for_key must succeed without oracle execution");
    let inc: Incident =
        serde_json::from_slice(&fs::read(pack.join("incident.json")).unwrap()).unwrap();

    // Case 1: Heal without --allow-external-oracle -> ErrUsage, 0 attempts consumed, tried empty!
    let err_no_opt = doctor::heal_for_key(
        &ctx,
        &key,
        Some(&pilots_dir),
        Candidate {
            src: good_src.clone(),
            binding: inc.binding.clone(),
        },
        seed,
        OraclePolicy::new(false),
    )
    .unwrap_err();
    assert_eq!(err_no_opt.code, ErrCode::ErrUsage);
    let b_after_opt = BankCore::load(&ctx, &key, Some(&pilots_dir)).unwrap();
    assert_eq!(b_after_opt.head().attempts_used, 0);
    assert!(b_after_opt.head().tried.is_empty());

    // Case 2: Crashing external Python oracle -> ErrOracleMismatch ("oracle_unavailable"),
    //         0 attempts consumed, candidate NOT added to head.tried!
    let crash_dir = tmp.path().join("crash-pilots");
    fs::create_dir_all(&crash_dir).unwrap();
    let scaf_crash = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "crash-iso".to_string(),
        dir: crash_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .unwrap();
    let crash_script = b"import sys\nsys.stderr.write('simulated oracle crash\\n')\nsys.exit(1)\n";
    let ref_py_path = scaf_crash.dir.join("bench").join("ref.py");
    fs::write(&ref_py_path, crash_script).unwrap();
    let crash_sha = abi::sha256_hex(crash_script);
    let spec_path = scaf_crash.dir.join("spec.json");
    let mut spec_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&spec_path).unwrap()).unwrap();
    spec_val["oracle"]["sha256"] = serde_json::json!(crash_sha);
    fs::write(&spec_path, serde_json::to_vec_pretty(&spec_val).unwrap()).unwrap();

    let crash_key = PilotKey::parse("crash-iso", Some(&crash_dir)).unwrap();
    let crash_faulty = fs::read(scaf_crash.dir.join("faulty.c")).unwrap();
    let crash_good = fs::read(scaf_crash.dir.join("slot.c")).unwrap();
    let crash_faulty_build = compiler::compile(tc, &crash_faulty).unwrap();
    let (_, lock_c) = BankCore::init_from_build(
        &ctx,
        &crash_key,
        Some(&crash_dir),
        &crash_faulty_build,
        &crash_faulty,
        faulty_marks,
        false,
        seed,
    )
    .unwrap();
    drop(lock_c);

    let crash_pack = doctor::stage_for_key(&ctx, &crash_key, Some(&crash_dir), None).unwrap();
    let crash_inc: Incident =
        serde_json::from_slice(&fs::read(crash_pack.join("incident.json")).unwrap()).unwrap();

    let err_crash = doctor::heal_for_key(
        &ctx,
        &crash_key,
        Some(&crash_dir),
        Candidate {
            src: crash_good.clone(),
            binding: crash_inc.binding.clone(),
        },
        seed,
        OraclePolicy::new(true),
    )
    .unwrap_err();
    assert_eq!(err_crash.code, ErrCode::ErrOracleMismatch);
    assert!(
        err_crash.detail.contains("oracle_unavailable"),
        "expected oracle_unavailable detail, got: {}",
        err_crash.detail
    );
    let b_crash = BankCore::load(&ctx, &crash_key, Some(&crash_dir)).unwrap();
    assert_eq!(
        b_crash.head().attempts_used,
        0,
        "crashing oracle MUST NOT consume a heal attempt"
    );
    assert!(
        b_crash.head().tried.is_empty(),
        "crashing oracle MUST NOT poison head.tried"
    );

    // Case 3: wasm_ref self-oracle (oracle.sha256 == candidate_wasm_sha256) MUST be rejected!
    let self_dir = tmp.path().join("self-pilots");
    fs::create_dir_all(&self_dir).unwrap();
    let scaf_self = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "self-iso".to_string(),
        dir: self_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .unwrap();
    let self_good_src = fs::read(scaf_self.dir.join("slot.c")).unwrap();
    let self_good_build = compiler::compile(tc, &self_good_src).unwrap();
    fs::write(scaf_self.dir.join("oracle_ref.wasm"), &self_good_build.wasm).unwrap();
    let self_spec_path = scaf_self.dir.join("spec.json");
    let mut self_spec_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&self_spec_path).unwrap()).unwrap();
    self_spec_val["oracle"] = serde_json::json!({
        "kind": "wasm_ref",
        "wasm": "oracle_ref.wasm",
        "sha256": self_good_build.wasm_sha256,
    });
    fs::write(
        &self_spec_path,
        serde_json::to_vec_pretty(&self_spec_val).unwrap(),
    )
    .unwrap();

    let self_key = PilotKey::parse("self-iso", Some(&self_dir)).unwrap();
    let err_self = oracle::run_pre_g3_for_key(
        &ctx,
        &self_key,
        Some(&self_dir),
        &self_good_src,
        seed,
        OraclePolicy::new(false),
    )
    .unwrap_err();
    assert_eq!(err_self.code, ErrCode::ErrOracleMismatch);
    assert!(
        err_self.detail.contains("oracle_unavailable"),
        "self-oracle must fail closed with oracle_unavailable, got: {}",
        err_self.detail
    );
}

// ============================================================================
// 8. ingest_once batch/entry filtering + G4 post-swap OracleError isolation
// ============================================================================
#[test]
fn inbox_ingest_once_and_g4_oracle_outage_rolls_back_without_quarantine() {
    let tmp = TempDir::new("ingest-once-g4");
    let state = tmp.path().join("state");
    let inbox_dir = tmp.path().join("inbox");
    fs::create_dir_all(&inbox_dir).unwrap();
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).unwrap();
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);
    let seed = 0x2026_1216_6006_0006u64;

    let _ = Bank::init(&ctx, p, false, seed).unwrap();
    let pack = doctor::stage(&ctx, p, None).unwrap();
    let inc: Incident =
        serde_json::from_slice(&fs::read(pack.join("incident.json")).unwrap()).unwrap();
    let good_src = fs::read_to_string(pilot::pilot_dir(&root, p).join("slot.c")).unwrap();

    // Populate inbox with a malformed file, a stale file (gen 99), and a valid fix file.
    fs::write(inbox_dir.join("ru-price-normalizer__bad.md"), "malformed\n").unwrap();
    let mut stale_b = inc.binding.clone();
    stale_b.base_gen = 99;
    let stale_md = format_dot_candidate(&stale_b, &["active_slot.c:1: stale"], &good_src);
    fs::write(inbox_dir.join("ru-price-normalizer__stale.md"), &stale_md).unwrap();
    let valid_md = format_dot_candidate(&inc.binding, &["active_slot.c:182: fix"], &good_src);
    fs::write(inbox_dir.join("ru-price-normalizer__valid.md"), &valid_md).unwrap();

    let opts = IngestOpts {
        archive_mode: ArchiveMode::Keep,
        seed,
        ..IngestOpts::default()
    };

    // Explicit --entry on stale file fails loudly with ErrStaleIncident.
    let err_explicit_stale = inbox::ingest_once(
        &ctx,
        &inbox_dir,
        Some(&key),
        Some("ru-price-normalizer__stale.md"),
        &opts,
    )
    .unwrap_err();
    assert_eq!(err_explicit_stale.code, ErrCode::ErrStaleIncident);

    // Batch ingest_once skips stale & malformed, ingests valid fix once, advances gen 1 -> 2.
    let res1 = inbox::ingest_once(&ctx, &inbox_dir, Some(&key), None, &opts).unwrap();
    assert_eq!(res1.len(), 1);
    assert_eq!(res1[0].filename, "ru-price-normalizer__valid.md");
    assert_eq!(res1[0].verdict, "ACCEPTED");
    assert!(!res1[0].deduplicated);
    assert_eq!(Bank::load(&ctx, p).unwrap().head().r#gen, 2);

    // Second batch ingest_once deduplicates cleanly without spinning.
    let res2 = inbox::ingest_once(&ctx, &inbox_dir, Some(&key), None, &opts).unwrap();
    assert_eq!(res2.len(), 1);
    assert!(res2[0].deduplicated);
    assert_eq!(res2[0].op_id, res1[0].op_id);

    // G4 post-swap OracleError isolation: oracle outage during G4 rolls back safely to standby
    // WITHOUT emitting canary_pass and WITHOUT quarantining the innocent candidate!
    let pilots_dir = tmp.path().join("g4-pilots");
    fs::create_dir_all(&pilots_dir).unwrap();
    let scaf = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "g4-outage".to_string(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .unwrap();
    let crash_py = b"import sys\nsys.exit(2)\n";
    fs::write(scaf.dir.join("bench").join("ref.py"), crash_py).unwrap();
    let crash_sha = abi::sha256_hex(crash_py);
    let spec_path = scaf.dir.join("spec.json");
    let mut sv: serde_json::Value = serde_json::from_slice(&fs::read(&spec_path).unwrap()).unwrap();
    sv["oracle"]["sha256"] = serde_json::json!(crash_sha);
    fs::write(&spec_path, serde_json::to_vec_pretty(&sv).unwrap()).unwrap();

    let ckey = PilotKey::parse("g4-outage", Some(&pilots_dir)).unwrap();
    let tc = ctx.toolchain.as_ref().expect("clang required");
    let faulty_src = fs::read(scaf.dir.join("faulty.c")).unwrap();
    let good_c_src = fs::read(scaf.dir.join("slot.c")).unwrap();
    let faulty_bld = compiler::compile(tc, &faulty_src).unwrap();
    let good_bld = compiler::compile(tc, &good_c_src).unwrap();
    let init_marks = GateMarks {
        g0: GateMark::Pass,
        g1: GateMark::Skip,
        g2: GateMark::Skip,
        g3: GateMark::Skip,
        g4: GateMark::Skip,
    };
    let (mut core, lock) = BankCore::init_from_build(
        &ctx,
        &ckey,
        Some(&pilots_dir),
        &faulty_bld,
        &faulty_src,
        init_marks,
        false,
        seed,
    )
    .unwrap();
    bank::store_source_for_key(&ctx, &ckey, &lock, &good_c_src).unwrap();
    let gen2 = core
        .promote(
            &ctx,
            &lock,
            &good_bld,
            GateMarks::pre_g4_pass(),
            specbank::schema::Actor::Doctor,
            1,
        )
        .unwrap();
    assert_eq!(gen2, 2);
    assert_eq!(core.head().active, BankPos::B);

    // Run G4 with crashing oracle -> MUST fail closed ErrOracleMismatch, rollback to A (gen 3),
    // and leave quarantine EMPTY (no false quarantine of candidate)!
    let err_g4 = oracle::run_g4_for_key(
        &ctx,
        &mut core,
        &lock,
        Some(&pilots_dir),
        seed,
        OraclePolicy::new(true),
    )
    .unwrap_err();
    assert_eq!(err_g4.code, ErrCode::ErrOracleMismatch);
    assert!(err_g4.detail.contains("oracle_unavailable"));
    assert_eq!(core.head().r#gen, 3);
    assert_eq!(core.head().active, BankPos::A);
    assert!(
        core.head().quarantine.is_empty(),
        "G4 oracle outage MUST NOT quarantine candidate WASM"
    );
    drop(lock);
}

// ============================================================================
// 9. Wave 6 V2-S2-02: G4 shrink OracleError rolls back without quarantine
// ============================================================================
#[test]
fn inbox_g4_shrink_oracle_failure_rolls_back_without_quarantine() {
    let tmp = TempDir::new("w6-s2-02");
    let pilots_dir = tmp.path().join("pilots");
    let state = tmp.path().join("state");
    fs::create_dir_all(&pilots_dir).unwrap();
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).unwrap();
    let tc = ctx.toolchain.as_ref().expect("clang required");
    let seed = 0x2026_1216_7001_0001u64;

    let scaf = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "g4-shrink-oe".to_string(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .unwrap();

    // Deterministic oracle that returns a mismatching value on the initial G4 batch (count > 1),
    // forcing G4 into shrink_for_key, and then crashes (exit 1) when shrink calls try_eval_one (count == 1).
    let shrink_crash_py = [
        "import struct, sys",
        "data = sys.stdin.buffer.read()",
        "cnt = struct.unpack_from('<I', data, 0)[0]",
        "if cnt == 1:",
        "    sys.stderr.write('shrink oracle outage\\n')",
        "    sys.exit(1)",
        "out = bytearray()",
        "for _ in range(cnt):",
        "    payload = b'MISMATCH'",
        "    out += struct.pack('<i', len(payload)) + payload",
        "sys.stdout.buffer.write(out)",
        "",
    ]
    .join("\n");
    let shrink_crash_py = shrink_crash_py.as_bytes();
    fs::write(scaf.dir.join("bench").join("ref.py"), shrink_crash_py).unwrap();
    let sha = abi::sha256_hex(shrink_crash_py);
    let spec_path = scaf.dir.join("spec.json");
    let mut sv: serde_json::Value = serde_json::from_slice(&fs::read(&spec_path).unwrap()).unwrap();
    sv["oracle"]["sha256"] = serde_json::json!(sha);
    fs::write(&spec_path, serde_json::to_vec_pretty(&sv).unwrap()).unwrap();

    let key = PilotKey::parse("g4-shrink-oe", Some(&pilots_dir)).unwrap();
    let faulty_src = fs::read(scaf.dir.join("faulty.c")).unwrap();
    let good_src = fs::read(scaf.dir.join("slot.c")).unwrap();
    let faulty_bld = compiler::compile(tc, &faulty_src).unwrap();
    let good_bld = compiler::compile(tc, &good_src).unwrap();
    let init_marks = GateMarks {
        g0: GateMark::Pass,
        g1: GateMark::Skip,
        g2: GateMark::Skip,
        g3: GateMark::Skip,
        g4: GateMark::Skip,
    };
    let (mut core, lock) = BankCore::init_from_build(
        &ctx,
        &key,
        Some(&pilots_dir),
        &faulty_bld,
        &faulty_src,
        init_marks,
        false,
        seed,
    )
    .unwrap();
    bank::store_source_for_key(&ctx, &key, &lock, &good_src).unwrap();
    let gen2 = core
        .promote(
            &ctx,
            &lock,
            &good_bld,
            GateMarks::pre_g4_pass(),
            specbank::schema::Actor::Doctor,
            1,
        )
        .unwrap();
    assert_eq!(gen2, 2);

    let err = oracle::run_g4_for_key(
        &ctx,
        &mut core,
        &lock,
        Some(&pilots_dir),
        seed,
        OraclePolicy::new(true),
    )
    .unwrap_err();
    assert_eq!(err.code, ErrCode::ErrOracleMismatch);
    assert!(
        err.detail.contains("oracle_unavailable") && err.detail.contains("shrink oracle outage"),
        "expected shrink oracle outage detail (not syntax error), got: {}",
        err.detail
    );
    assert_eq!(core.head().r#gen, 3, "must auto-rollback to previous bank");
    assert_eq!(core.head().active, BankPos::A);
    assert!(
        core.head().quarantine.is_empty(),
        "V2-S2-02: shrink OracleError MUST NOT quarantine candidate or emit canary_fail"
    );
    let ledger_entries =
        ledger::read_verified_for_key(&bank::ledger_path_for_key(&ctx, &key)).unwrap();
    assert!(
        !ledger_entries.iter().any(|e| e.event == "canary_fail"),
        "V2-S2-02: canary_fail must not be recorded on shrink OracleError"
    );
    drop(lock);
}

// ============================================================================
// 10. Wave 6 V2-S2-05, 06B, 09, 11, 12, 17 regression checks
// ============================================================================
#[test]
fn inbox_stage_lock_formulas_headroom_unsat_and_move_trim() {
    use sha2::{Digest, Sha256};

    let tmp = TempDir::new("w6-s2-multi");
    let root = repo_root();
    let seed = 0x2026_1216_7002_0002u64;

    // --- V2-S2-09: Known-answer SHA-256 verification matching SPEC-V2.md §3.2 literally ---
    let fake_inbox = Path::new(r"C:\specbank-kat\inbox");
    let fname = "ru-price-normalizer__kat.md";
    let raw = b"kat-raw-bytes\n<!-- END_OF_REPORT -->\n";
    let expected_entry_id = {
        let dir_sha = abi::sha256_hex(fake_inbox.to_string_lossy().as_bytes());
        let raw_sha = abi::sha256_hex(raw);
        let mut h = Sha256::new();
        h.update(b"sb/inbox/v2\0");
        h.update(dir_sha.as_bytes());
        h.update(fname.as_bytes());
        h.update(raw_sha.as_bytes());
        abi::hex(&h.finalize())
    };
    assert_eq!(
        inbox::compute_entry_id(fake_inbox, fname, raw),
        expected_entry_id,
        "V2-S2-09: entry_id must match SPEC-V2.md:283 exact concatenation"
    );
    #[cfg(windows)]
    assert_eq!(
        inbox::compute_entry_id(Path::new(r"\\?\C:\specbank-kat\inbox"), fname, raw),
        expected_entry_id,
        "V2-S2-09: verbatim \\\\?\\ prefix must normalize cleanly"
    );

    let kat_binding = Binding {
        spec_sha256: "1".repeat(64),
        abi_h_sha256: "2".repeat(64),
        base_gen: 7,
        base_bank: "A".to_string(),
        base_wasm_sha256: "3".repeat(64),
        base_source_sha256: "4".repeat(64),
        attempt: 1,
        max_attempts: MAX_ATTEMPTS,
    };
    let kat_code = "int kat = 42;";
    let kat_reply = format_dot_candidate(&kat_binding, &["active_slot.c:1: kat"], kat_code);
    let kat_parsed = doctor::parse_reply_full(&kat_reply).unwrap();
    let kat_src = match &kat_parsed.body {
        doctor::ReplyBody::Candidate(s) => s.as_slice(),
        _ => panic!("expected candidate"),
    };
    let kat_key = PilotKey::Builtin(PilotId::RuPriceNormalizer);
    let expected_op_id = {
        let bj = serde_json::to_string(&kat_binding).unwrap();
        let psha = abi::sha256_hex(kat_src);
        let mut h = Sha256::new();
        h.update(b"sb/op/v2\0");
        h.update(kat_key.name().as_bytes());
        h.update(bj.as_bytes());
        h.update(b"candidate");
        h.update(psha.as_bytes());
        abi::hex(&h.finalize())
    };
    assert_eq!(
        inbox::compute_op_id(&kat_key, &kat_parsed),
        expected_op_id,
        "V2-S2-09: op_id must match SPEC-V2.md:287 exact concatenation"
    );

    // --- V2-S2-06B: ingest before init returns ErrStateMissing & NEVER creates state/<p> or .lock ---
    let state_uninit = tmp.path().join("state-uninit");
    let inbox_uninit = tmp.path().join("inbox-uninit");
    fs::create_dir_all(&inbox_uninit).unwrap();
    fs::write(inbox_uninit.join("ru-price-normalizer.md"), &kat_reply).unwrap();
    let ctx_u = Ctx::open(&root, Some(&state_uninit)).unwrap();
    let err_u = inbox::ingest_entry(
        &ctx_u,
        &inbox_uninit,
        &kat_key,
        "ru-price-normalizer.md",
        None,
        &IngestOpts {
            seed,
            ..IngestOpts::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_u.code, ErrCode::ErrStateMissing);
    assert!(
        !state_uninit.join(kat_key.name()).exists(),
        "V2-S2-06: ingest on uninitialized pilot must NOT create pilot dir or .lock"
    );
    // Subsequent Bank::init MUST succeed cleanly (no false ErrStateExists)!
    let _ = Bank::init(&ctx_u, PilotId::RuPriceNormalizer, false, seed)
        .expect("V2-S2-06: Bank::init must succeed after failed pre-init ingest");

    // --- V2-S2-05: stage fails ErrTampered (exit 3) when SPEC.md drifts after init ---
    let pilots_dir = tmp.path().join("s05-pilots");
    let state_s05 = tmp.path().join("state-s05");
    fs::create_dir_all(&pilots_dir).unwrap();
    let scaf = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "spec-drift".to_string(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .unwrap();
    let ckey = PilotKey::parse("spec-drift", Some(&pilots_dir)).unwrap();
    let ctx_s05 = Ctx::open(&root, Some(&state_s05)).unwrap();
    let tc = ctx_s05.toolchain.as_ref().expect("clang");
    let fsrc = fs::read(scaf.dir.join("faulty.c")).unwrap();
    let fbld = compiler::compile(tc, &fsrc).unwrap();
    let (_, lock_s05) = BankCore::init_from_build(
        &ctx_s05,
        &ckey,
        Some(&pilots_dir),
        &fbld,
        &fsrc,
        GateMarks {
            g0: GateMark::Pass,
            g1: GateMark::Skip,
            g2: GateMark::Skip,
            g3: GateMark::Skip,
            g4: GateMark::Skip,
        },
        false,
        seed,
    )
    .unwrap();
    drop(lock_s05);

    // Mutate SPEC.md only -> spec_sha diverges from head.spec_sha -> load/stage MUST fail closed!
    let mut spec_md = fs::read_to_string(scaf.dir.join("SPEC.md")).unwrap();
    spec_md.push_str("\n<!-- mutated spec text -->\n");
    fs::write(scaf.dir.join("SPEC.md"), spec_md).unwrap();
    let err_stage = doctor::stage_for_key(&ctx_s05, &ckey, Some(&pilots_dir), None).unwrap_err();
    assert_eq!(err_stage.code, ErrCode::ErrTampered);
    assert_eq!(err_stage.exit_code(), 3);
    assert!(
        !state_s05
            .join("spec-drift")
            .join("active_incident.json")
            .exists(),
        "stale/tampered stage must not publish active_incident.json"
    );

    // --- V2-S2-12: Two distinct UNSAT replies for same incident keep distinct immutable files ---
    let state_main = tmp.path().join("state-main");
    let inbox_main = tmp.path().join("inbox-main");
    fs::create_dir_all(&inbox_main).unwrap();
    let ctx_m = Ctx::open(&root, Some(&state_main)).unwrap();
    let p = PilotId::RuPriceNormalizer;
    let pkey = PilotKey::Builtin(p);
    let _ = Bank::init(&ctx_m, p, false, seed).unwrap();
    let pack = doctor::stage(&ctx_m, p, None).unwrap();
    let inc: Incident =
        serde_json::from_slice(&fs::read(pack.join("incident.json")).unwrap()).unwrap();

    let unsat_a = format_dot_unsat(&inc.binding, "UNSAT", "first explanation alpha");
    let unsat_b = format_dot_unsat(&inc.binding, "SPEC_CONFLICT", "second explanation beta");
    fs::write(inbox_main.join("ru-price-normalizer__u1.md"), &unsat_a).unwrap();
    fs::write(inbox_main.join("ru-price-normalizer__u2.md"), &unsat_b).unwrap();
    let opts_keep = IngestOpts {
        archive_mode: ArchiveMode::Keep,
        seed,
        ..IngestOpts::default()
    };
    let ra = inbox::ingest_entry(
        &ctx_m,
        &inbox_main,
        &pkey,
        "ru-price-normalizer__u1.md",
        None,
        &opts_keep,
    )
    .unwrap();
    let rb = inbox::ingest_entry(
        &ctx_m,
        &inbox_main,
        &pkey,
        "ru-price-normalizer__u2.md",
        None,
        &opts_keep,
    )
    .unwrap();
    assert_ne!(
        ra.receipt_rel, rb.receipt_rel,
        "V2-S2-12: distinct UNSAT replies must get distinct immutable paths"
    );
    let path_a = state_main
        .join(p.name())
        .join(ra.receipt_rel.as_deref().unwrap());
    let path_b = state_main
        .join(p.name())
        .join(rb.receipt_rel.as_deref().unwrap());
    assert!(
        fs::read_to_string(&path_a)
            .unwrap()
            .contains("first explanation alpha")
    );
    assert!(
        fs::read_to_string(&path_b)
            .unwrap()
            .contains("second explanation beta")
    );
    // Re-ingest first UNSAT -> returns its original immutable path still holding alpha!
    let ra_dup = inbox::ingest_entry(
        &ctx_m,
        &inbox_main,
        &pkey,
        "ru-price-normalizer__u1.md",
        None,
        &opts_keep,
    )
    .unwrap();
    assert!(ra_dup.deduplicated);
    assert_eq!(ra_dup.receipt_rel, ra.receipt_rel);

    // --- V2-S2-11: Pre-heal headroom check rejects near-full ingested_replies.jsonl BEFORE burning attempt ---
    let log_path = state_main.join(p.name()).join("ingested_replies.jsonl");
    let orig_log = fs::read(&log_path).unwrap();
    // Pad with valid JSONL dummy records right up to MAX_INGESTED_LOG_BYTES - 1024.
    let mut padded = orig_log.clone();
    let pad_rec = serde_json::json!({
        "ts": "2026-12-16T00:00:00Z",
        "op_id": "0".repeat(64),
        "entry_id": "0".repeat(64),
        "pilot": p.name(),
        "filename": "pad.md",
        "raw_sha256": "0".repeat(64),
        "body_kind": "unsat",
        "verdict": "UNSAT",
        "error_code": null,
        "attempt_consumed": false,
        "base_gen": 1,
        "current_gen": 1,
        "receipt_rel": null,
        "restaged_rel": null,
        "archived_receipt_rel": null,
        "detail": "x".repeat(400),
    })
    .to_string();
    let line_bytes = format!("{pad_rec}\n");
    while (padded.len() as u64) + (line_bytes.len() as u64) < inbox::MAX_INGESTED_LOG_BYTES - 1024 {
        padded.extend_from_slice(line_bytes.as_bytes());
    }
    fs::write(&log_path, &padded).unwrap();

    let bad_c = "#include \"slot_abi.h\"\nstatic i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap){(void)in;(void)n;(void)out;(void)cap;return -1;}\nstatic void slot_reset_impl(void){}\nSLOT_DEFINE()\n";
    let g1_md = format_dot_candidate(&inc.binding, &["active_slot.c:1: bad"], bad_c);
    fs::write(inbox_main.join("ru-price-normalizer__headroom.md"), &g1_md).unwrap();
    let err_hr = inbox::ingest_entry(
        &ctx_m,
        &inbox_main,
        &pkey,
        "ru-price-normalizer__headroom.md",
        None,
        &opts_keep,
    )
    .unwrap_err();
    assert_eq!(err_hr.code, ErrCode::ErrIo);
    assert!(
        err_hr.detail.contains("headroom"),
        "expected headroom error, got: {}",
        err_hr.detail
    );
    assert_eq!(
        Bank::load(&ctx_m, p).unwrap().head().attempts_used,
        0,
        "V2-S2-11: full ingested_replies.jsonl MUST NOT burn a heal attempt"
    );
    fs::write(&log_path, &orig_log).unwrap();

    // --- V2-S2-17: Long filename with `.` at truncation boundary 112 moves cleanly (no `..md`) ---
    // Stem length 115: "ru-price-normalizer__" (21) + 90 'a's (total 111) + '.' (idx 111 -> 112th char!) + "xyz" (total 115) + ".md" = 118 <= 128!
    let long_fname = format!("ru-price-normalizer__{}.xyz.md", "a".repeat(90));
    assert!(fsx::valid_name(&long_fname));
    let good_src = fs::read_to_string(pilot::pilot_dir(&root, p).join("slot.c")).unwrap();
    let good_md = format_dot_candidate(&inc.binding, &["active_slot.c:182: fix"], &good_src);
    fs::write(inbox_main.join(&long_fname), &good_md).unwrap();
    let moved_res = inbox::ingest_entry(
        &ctx_m,
        &inbox_main,
        &pkey,
        &long_fname,
        None,
        &IngestOpts {
            archive_mode: ArchiveMode::Move,
            seed,
            ..IngestOpts::default()
        },
    )
    .expect("V2-S2-17: truncated stem ending in '.' must trim trailing '.' before '.md'");
    let moved_name = moved_res.moved_to_name.as_deref().expect("moved target");
    assert!(fsx::valid_name(moved_name));
    assert!(!moved_name.contains("..md"));
    assert!(inbox_main.join("processed").join(moved_name).is_file());
}

// ============================================================================
// 11. Wave 6 V2-S2-10: Two-phase --with-witness rollback caching & outage resume
// ============================================================================
#[test]
fn inbox_with_witness_two_phase_rollback_and_resume() {
    let tmp = TempDir::new("w6-s2-10");
    let pilots_dir = tmp.path().join("pilots");
    let state = tmp.path().join("state");
    let inbox_dir = tmp.path().join("inbox");
    fs::create_dir_all(&pilots_dir).unwrap();
    fs::create_dir_all(&inbox_dir).unwrap();
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).unwrap();
    let tc = ctx.toolchain.as_ref().expect("clang");
    let seed = 0x2026_1216_7003_0003u64;

    // --- Part A: Witness rollback updates cached current_gen (G+2) & witness report ---
    let scaf_rb = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "wit-rb".to_string(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .unwrap();
    // Append a distinctive hidden vector that `almost_good.c` gets wrong while `slot.c` (bank A) gets right.
    let secret_marker = "WIT_RB_SECRET_991122";
    let hidden_path = scaf_rb.dir.join("hidden").join("witness_hidden.jsonl");
    let mut hraw = fs::read_to_string(&hidden_path).unwrap();
    if !hraw.ends_with('\n') {
        hraw.push('\n');
    }
    hraw.push_str(&format!(
        "{}\n",
        serde_json::json!({"id": "H-RB-1", "encoding": "utf8", "in": secret_marker})
    ));
    fs::write(&hidden_path, hraw).unwrap();

    let key_rb = PilotKey::parse("wit-rb", Some(&pilots_dir)).unwrap();
    let good_src = fs::read(scaf_rb.dir.join("slot.c")).unwrap();
    let good_bld = compiler::compile(tc, &good_src).unwrap();
    let (mut core_rb, lock_rb) = BankCore::init_from_build(
        &ctx,
        &key_rb,
        Some(&pilots_dir),
        &good_bld,
        &good_src,
        GateMarks::pre_g4_pass(),
        true,
        seed,
    )
    .unwrap();
    let g4_init = oracle::run_g4_for_key(
        &ctx,
        &mut core_rb,
        &lock_rb,
        Some(&pilots_dir),
        seed,
        OraclePolicy::new(true),
    )
    .unwrap();
    assert_eq!(g4_init.marks.g4, GateMark::Pass);
    // Keep `good_src` as active Bank A (gen 1) so when `almost_good` heals into Bank B (gen 2),
    // Bank A (`good_src`) is the standby bank that passes Witness verification for rollback (gen 3)!
    drop(lock_rb);

    let pack_rb = doctor::stage_for_key(&ctx, &key_rb, Some(&pilots_dir), None).unwrap();
    let inc_rb: Incident =
        serde_json::from_slice(&fs::read(pack_rb.join("incident.json")).unwrap()).unwrap();

    // Candidate identical to scaffold slot.c EXCEPT when input == "WIT_RB_SECRET_991122" (20 B) -> flips byte 0!
    // Passes G0..G4 (hidden vector never in golden/fuzz/canary), caught by Witness -> rolls back to A (gen 3)!
    let good_str = String::from_utf8(good_src.clone()).unwrap();
    let almost_good = good_str.replace(
        "for (u32 i = 0; i < n; i++) {",
        "if (n == 20 && in[0] == 'W' && in[1] == 'I' && in[2] == 'T' && in[3] == '_' && in[4] == 'R' && in[5] == 'B') { out[0] = 0xFF; return 1; }\n    for (u32 i = 0; i < n; i++) {",
    );
    assert_ne!(
        almost_good, good_str,
        "replacement must inject hidden-only bug"
    );

    let rb_md = format_dot_candidate(&inc_rb.binding, &["active_slot.c:10: almost"], &almost_good);
    fs::write(inbox_dir.join("wit-rb.md"), &rb_md).unwrap();
    let opts_wit = IngestOpts {
        pilots_dir: Some(pilots_dir.clone()),
        allow_external_oracle: true,
        with_witness: true,
        witness_rounds: 16,
        archive_mode: ArchiveMode::Keep,
        seed,
    };
    let res_rb = inbox::ingest_entry(&ctx, &inbox_dir, &key_rb, "wit-rb.md", None, &opts_wit)
        .expect("ingest with witness rollback must succeed and report rollback");
    assert_eq!(res_rb.verdict, "ACCEPTED");
    assert_eq!(res_rb.base_gen, 1);
    assert_eq!(
        res_rb.current_gen, 3,
        "V2-S2-10: gen 1 -> heal 2 -> witness rollback 3"
    );
    assert!(
        res_rb
            .witness
            .as_ref()
            .is_some_and(|w| w.rolled_back && w.new_gen == 3),
        "V2-S2-10: witness rollback must be captured"
    );

    // Repeat ingest MUST return cached gen 3 AND witness report (not stale gen 2 / None)!
    let res_rb_dup = inbox::ingest_entry(&ctx, &inbox_dir, &key_rb, "wit-rb.md", None, &opts_wit)
        .expect("dedup repeat must return final post-witness record");
    assert!(res_rb_dup.deduplicated);
    assert_eq!(res_rb_dup.current_gen, 3);
    assert!(
        res_rb_dup
            .witness
            .as_ref()
            .is_some_and(|w| w.rolled_back && w.new_gen == 3)
    );

    // --- Part B: Transient Witness OracleError leaves witness_pending & resumes ONLY Witness ---
    let scaf_res = custom::scaffold_pilot(&ScaffoldOpts {
        slug: "wit-resume".to_string(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .unwrap();
    let orig_ref = fs::read_to_string(scaf_res.dir.join("bench").join("ref.py")).unwrap();
    // Script crashes ONLY when batch size < 30 (Witness batch: hidden + 8 rounds) when flag file exists.
    let crash_flag = tmp.path().join("trigger_witness_crash.flag");
    fs::write(&crash_flag, "1").unwrap();
    let flag_py_lit = serde_json::to_string(&crash_flag.to_string_lossy().into_owned()).unwrap();
    let flaky_prefix = [
        "import io, os, struct, sys".to_string(),
        format!("if os.path.exists({flag_py_lit}):"),
        "    _raw = sys.stdin.buffer.read()".to_string(),
        "    _cnt = struct.unpack_from('<I', _raw, 0)[0]".to_string(),
        "    if _cnt < 30:".to_string(),
        "        sys.stderr.write('transient witness outage\\n')".to_string(),
        "        sys.exit(1)".to_string(),
        "    sys.stdin = type('S', (), {'buffer': io.BytesIO(_raw)})()".to_string(),
        String::new(),
    ]
    .join("\n");
    let flaky_ref = format!("{flaky_prefix}{orig_ref}");
    fs::write(
        scaf_res.dir.join("bench").join("ref.py"),
        flaky_ref.as_bytes(),
    )
    .unwrap();
    let flaky_sha = abi::sha256_hex(flaky_ref.as_bytes());
    let sp = scaf_res.dir.join("spec.json");
    let mut sv: serde_json::Value = serde_json::from_slice(&fs::read(&sp).unwrap()).unwrap();
    sv["oracle"]["sha256"] = serde_json::json!(flaky_sha);
    fs::write(&sp, serde_json::to_vec_pretty(&sv).unwrap()).unwrap();

    let key_res = PilotKey::parse("wit-resume", Some(&pilots_dir)).unwrap();
    let fsrc = fs::read(scaf_res.dir.join("faulty.c")).unwrap();
    let gsrc = fs::read_to_string(scaf_res.dir.join("slot.c")).unwrap();
    let fbld = compiler::compile(tc, &fsrc).unwrap();
    let (_, lres) = BankCore::init_from_build(
        &ctx,
        &key_res,
        Some(&pilots_dir),
        &fbld,
        &fsrc,
        GateMarks {
            g0: GateMark::Pass,
            g1: GateMark::Skip,
            g2: GateMark::Skip,
            g3: GateMark::Skip,
            g4: GateMark::Skip,
        },
        false,
        seed,
    )
    .unwrap();
    drop(lres);

    let pack_res = doctor::stage_for_key(&ctx, &key_res, Some(&pilots_dir), None).unwrap();
    let inc_res: Incident =
        serde_json::from_slice(&fs::read(pack_res.join("incident.json")).unwrap()).unwrap();
    let res_md = format_dot_candidate(&inc_res.binding, &["active_slot.c:1: fix"], &gsrc);
    fs::write(inbox_dir.join("wit-resume.md"), &res_md).unwrap();

    // First run: heal succeeds (gen 1 -> 2), Witness crashes (batch < 30: hidden + 8 rounds) -> ErrOracleMismatch!
    let opts_res = IngestOpts {
        pilots_dir: Some(pilots_dir.clone()),
        allow_external_oracle: true,
        with_witness: true,
        witness_rounds: 8,
        archive_mode: ArchiveMode::Keep,
        seed,
    };
    let err_wit = inbox::ingest_entry(&ctx, &inbox_dir, &key_res, "wit-resume.md", None, &opts_res)
        .unwrap_err();
    assert_eq!(
        err_wit.code,
        ErrCode::ErrOracleMismatch,
        "detail={}",
        err_wit.detail
    );
    assert!(
        err_wit.detail.contains("transient witness outage"),
        "expected transient witness outage detail (not syntax error), got: {}",
        err_wit.detail
    );
    assert_eq!(
        BankCore::load(&ctx, &key_res, Some(&pilots_dir))
            .unwrap()
            .head()
            .r#gen,
        2,
        "expected gen 2 before witness crash, err_wit.detail={}",
        err_wit.detail
    );
    let scan_pending =
        inbox::scan_inbox(&ctx, &inbox_dir, Some(&key_res), Some(&pilots_dir)).unwrap();
    assert!(
        !scan_pending[0].already_ingested,
        "V2-S2-10: witness_pending operation must NOT appear already_ingested"
    );

    // Clear outage flag -> ingest_once resumes ONLY Witness (zero extra swap!), marks completed!
    fs::remove_file(&crash_flag).unwrap();
    let resumed = inbox::ingest_once(&ctx, &inbox_dir, Some(&key_res), None, &opts_res).unwrap();
    assert_eq!(resumed.len(), 1);
    assert!(!resumed[0].deduplicated);
    assert_eq!(resumed[0].current_gen, 2);
    assert!(resumed[0].witness.as_ref().is_some_and(|w| w.clean));

    let swaps = ledger::read_verified_for_key(&bank::ledger_path_for_key(&ctx, &key_res))
        .unwrap()
        .into_iter()
        .filter(|e| e.event == "swap")
        .count();
    assert_eq!(
        swaps, 1,
        "V2-S2-10: resuming witness_pending must NEVER re-run heal/swap"
    );

    let dedup_final =
        inbox::ingest_entry(&ctx, &inbox_dir, &key_res, "wit-resume.md", None, &opts_res).unwrap();
    assert!(dedup_final.deduplicated);
    assert!(dedup_final.witness.as_ref().is_some_and(|w| w.clean));
}

// ============================================================================
// 12. Wave 6 V2-S2-13, 14, 15, 16: watch ErrLocked retry, 65+ page rotation,
//     replaced-file grace reset, and indefinite bounded history + streaming sink
// ============================================================================
#[test]
fn inbox_watch_errlocked_retry_pagination_replace_and_bounded_history() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new("w6-watch");
    let root = repo_root();
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);
    let seed = 0x2026_1216_7004_0004u64;
    let good_src = fs::read_to_string(pilot::pilot_dir(&root, p).join("slot.c")).unwrap();

    // --- V2-S2-14: Transient ErrLocked does NOT permanently skip the file or spam errors ---
    {
        let state = tmp.path().join("state-lock");
        let inbox_dir = tmp.path().join("inbox-lock");
        fs::create_dir_all(&inbox_dir).unwrap();
        let ctx = Ctx::open(&root, Some(&state)).unwrap();
        let _ = Bank::init(&ctx, p, false, seed).unwrap();
        let pack = doctor::stage(&ctx, p, None).unwrap();
        let inc: Incident =
            serde_json::from_slice(&fs::read(pack.join("incident.json")).unwrap()).unwrap();
        let fix_md = format_dot_candidate(&inc.binding, &["active_slot.c:182: fix"], &good_src);
        fs::write(inbox_dir.join("ru-price-normalizer.md"), &fix_md).unwrap();

        // Hold pilot lock across initial stable ticks (~450 ms), then release!
        let state_bg = state.clone();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let lock_holder = thread::spawn(move || {
            let lock = fsx::lock_pilot(&state_bg, p).unwrap();
            locked_tx.send(()).unwrap();
            thread::sleep(Duration::from_millis(450));
            drop(lock);
        });
        locked_rx.recv().unwrap();

        let rep = inbox::watch_loop(
            &ctx,
            &inbox_dir,
            Some(&key),
            &WatchOpts {
                ingest: IngestOpts {
                    archive_mode: ArchiveMode::Keep,
                    seed,
                    ..IngestOpts::default()
                },
                interval_ms: 60,
                max_ticks: Some(25),
                debounce_ms: 120,
                grace_ms: 5_000,
            },
        )
        .unwrap();
        lock_holder.join().unwrap();

        assert_eq!(
            rep.outcomes.len(),
            1,
            "V2-S2-14: file must be ingested once lock releases (errors={:?})",
            rep.errors
        );
        assert_eq!(rep.outcomes[0].verdict, "ACCEPTED");
        assert!(
            rep.errors.len() <= 1,
            "V2-S2-14: ErrLocked error must be deduplicated, got {:?}",
            rep.errors
        );
        if let Some(err) = rep.errors.first() {
            assert_eq!(err.error_code, ErrCode::ErrLocked);
        }
        assert_eq!(Bank::load(&ctx, p).unwrap().head().r#gen, 2);
    }

    // --- V2-S2-15: 66th file in keep mode is reached via rotating 64-entry pagination ---
    {
        let state = tmp.path().join("state-page");
        let inbox_dir = tmp.path().join("inbox-page");
        fs::create_dir_all(&inbox_dir).unwrap();
        let ctx = Ctx::open(&root, Some(&state)).unwrap();
        let _ = Bank::init(&ctx, p, false, seed).unwrap();
        let pack = doctor::stage(&ctx, p, None).unwrap();
        let inc: Incident =
            serde_json::from_slice(&fs::read(pack.join("incident.json")).unwrap()).unwrap();
        let fix_md = format_dot_candidate(&inc.binding, &["active_slot.c:182: fix"], &good_src);

        // 65 malformed files sorting alphabetically BEFORE "ru-price-normalizer__zz_66.md"!
        for i in 0..65u32 {
            fs::write(
                inbox_dir.join(format!("ru-price-normalizer__a{i:03}.md")),
                "malformed\n<!-- END_OF_REPORT -->\n",
            )
            .unwrap();
        }
        fs::write(inbox_dir.join("ru-price-normalizer__zz_66.md"), &fix_md).unwrap();

        let rep = inbox::watch_loop(
            &ctx,
            &inbox_dir,
            Some(&key),
            &WatchOpts {
                ingest: IngestOpts {
                    archive_mode: ArchiveMode::Keep,
                    seed,
                    ..IngestOpts::default()
                },
                interval_ms: 40,
                max_ticks: Some(14),
                debounce_ms: 80,
                grace_ms: 5_000,
            },
        )
        .unwrap();
        assert!(
            rep.outcomes
                .iter()
                .any(|o| o.filename == "ru-price-normalizer__zz_66.md" && o.verdict == "ACCEPTED"),
            "V2-S2-15: 66th file must NOT be starved in keep mode (outcomes={:?})",
            rep.outcomes
        );
        assert_eq!(Bank::load(&ctx, p).unwrap().head().r#gen, 2);
    }

    // --- V2-S2-13: Replaced previously-handled file gets a fresh grace window ---
    {
        let state = tmp.path().join("state-rep");
        let inbox_dir = tmp.path().join("inbox-rep");
        fs::create_dir_all(&inbox_dir).unwrap();
        let ctx = Ctx::open(&root, Some(&state)).unwrap();
        let _ = Bank::init(&ctx, p, false, seed).unwrap();
        let pack = doctor::stage(&ctx, p, None).unwrap();
        let inc: Incident =
            serde_json::from_slice(&fs::read(pack.join("incident.json")).unwrap()).unwrap();
        let fix_md = format_dot_candidate(&inc.binding, &["active_slot.c:182: fix"], &good_src);

        let fpath = inbox_dir.join("ru-price-normalizer.md");
        // Initial malformed file handled quickly (~150 ms); after 450 ms (> grace_ms=350!), replace with
        // partial write (no sentinel), then 180 ms later finish full valid fix with sentinel!
        fs::write(&fpath, "bad\n<!-- END_OF_REPORT -->\n").unwrap();
        let fpath_bg = fpath.clone();
        let fix_bg = fix_md.clone();
        let replacer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(450));
            let fix_bytes = fix_bg.as_bytes();
            fs::write(&fpath_bg, &fix_bytes[..fix_bytes.len() / 2]).unwrap();
            thread::sleep(Duration::from_millis(160));
            fs::write(&fpath_bg, &fix_bg).unwrap();
        });

        let rep = inbox::watch_loop(
            &ctx,
            &inbox_dir,
            Some(&key),
            &WatchOpts {
                ingest: IngestOpts {
                    archive_mode: ArchiveMode::Keep,
                    seed,
                    ..IngestOpts::default()
                },
                interval_ms: 40,
                max_ticks: Some(26),
                debounce_ms: 100,
                grace_ms: 350,
            },
        )
        .unwrap();
        replacer.join().unwrap();

        assert_eq!(
            rep.outcomes.len(),
            1,
            "V2-S2-13: replaced file must get fresh grace window and ingest cleanly (errors={:?})",
            rep.errors
        );
        assert_eq!(rep.outcomes[0].verdict, "ACCEPTED");
        assert_eq!(
            rep.errors.len(),
            1,
            "only initial bad doc should error, not premature grace timeout on replacement"
        );
    }

    // --- V2-S2-16: Indefinite watch (max_ticks: None) streams events and bounds report vecs ---
    {
        let state = tmp.path().join("state-bound");
        let inbox_dir = tmp.path().join("inbox-bound");
        fs::create_dir_all(&inbox_dir).unwrap();
        let ctx = Ctx::open(&root, Some(&state)).unwrap();
        let _ = Bank::init(&ctx, p, false, seed).unwrap();

        // Populate 200 distinct malformed files, then once 200 errors stream out, rewrite 70 of
        // them with new malformed content -> 270 total errors > MAX_WATCH_REPORT_HISTORY (256)!
        for i in 0..200u32 {
            fs::write(
                inbox_dir.join(format!("ru-price-normalizer__e{i:03}.md")),
                format!("bad-v1-{i}\n<!-- END_OF_REPORT -->\n"),
            )
            .unwrap();
        }
        let stop = Arc::new(AtomicBool::new(false));
        let timed_out = Arc::new(AtomicBool::new(false));
        let mut streamed_errors: u64 = 0;
        let mut mutated_second_wave = false;
        let inbox_ref = inbox_dir.clone();
        let stop_ref = Arc::clone(&stop);
        let timed_out_stop = Arc::clone(&timed_out);
        let deadline = Instant::now() + Duration::from_secs(30);

        let rep = inbox::watch_loop_until(
            &ctx,
            &inbox_dir,
            Some(&key),
            &WatchOpts {
                ingest: IngestOpts {
                    archive_mode: ArchiveMode::Keep,
                    seed,
                    ..IngestOpts::default()
                },
                interval_ms: 10,
                max_ticks: None, // indefinite mode -> sliding window cap MUST engage!
                debounce_ms: 10,
                grace_ms: 500,
            },
            |_| {},
            |_err| {
                streamed_errors += 1;
                if streamed_errors == 200 && !mutated_second_wave {
                    mutated_second_wave = true;
                    for i in 0..70u32 {
                        fs::write(
                            inbox_ref.join(format!("ru-price-normalizer__e{i:03}.md")),
                            format!("bad-v2-{i}\n<!-- END_OF_REPORT -->\n"),
                        )
                        .unwrap();
                    }
                }
                if streamed_errors >= 270 {
                    stop_ref.store(true, Ordering::SeqCst);
                }
            },
            || {
                if stop.load(Ordering::SeqCst) {
                    true
                } else if Instant::now() >= deadline {
                    timed_out_stop.store(true, Ordering::SeqCst);
                    true
                } else {
                    false
                }
            },
        )
        .unwrap();

        assert!(
            !timed_out.load(Ordering::SeqCst),
            "V2-S2-16: indefinite watch hit 30s safety deadline before reaching 270 errors (streamed_errors={streamed_errors}, ticks={})",
            rep.ticks
        );
        assert!(streamed_errors >= 270);
        assert_eq!(rep.total_errors, streamed_errors);
        assert_eq!(
            rep.errors.len(),
            inbox::MAX_WATCH_REPORT_HISTORY,
            "V2-S2-16: indefinite watch MUST bound retained report errors at MAX_WATCH_REPORT_HISTORY (256)"
        );

        // scan_inbox_detailed surfaces truncated + exact skipped_count when > 64 entries exist (200 distinct files - 64 cap = 136).
        let det = inbox::scan_inbox_detailed(&ctx, &inbox_dir, Some(&key), None).unwrap();
        assert!(det.truncated, "200 files must set truncated=true");
        assert_eq!(det.entries.len(), MAX_SCAN_MD_ITEMS);
        assert_eq!(
            det.skipped_count, 136,
            "expected exact skipped_count == 136 (200 distinct files - 64 page cap), got {}",
            det.skipped_count
        );

        // Direct ingest_entry validates filename matches key.
        let wrong_key = PilotKey::Builtin(PilotId::RuTextHygiene);
        let pair_err = inbox::ingest_entry(
            &ctx,
            &inbox_dir,
            &wrong_key,
            "ru-price-normalizer__e000.md",
            None,
            &IngestOpts::default(),
        )
        .unwrap_err();
        assert_eq!(pair_err.code, ErrCode::ErrUsage);

        // Corrupt active_incident.json fails closed with ErrTampered instead of silent None.
        let inc_path = state.join(p.name()).join("active_incident.json");
        fs::write(&inc_path, b"{corrupt json").unwrap();
        let corrupt_err = inbox::doctor_status(&ctx, Some(&key), None, None).unwrap_err();
        assert_eq!(corrupt_err.code, ErrCode::ErrTampered);
        let _ = fs::remove_file(&inc_path);
    }
}
