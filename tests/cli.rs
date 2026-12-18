// START_MODULE_CONTRACT
// PURPOSE: End-to-end CLI integration tests for SpecBank covering every §7.1 subcommand,
//   all six exit codes (0, 1, 2, 3, 4, 5), --json output, tamper/torn-tail fail-closed
//   behavior, UNSAT preservation, auto-stage retries, witness rollback, bench, and verify.
// SCOPE: Spawns the compiled `specbank` binary against isolated temporary state directories.
//   Never mutates repo `state/` or `.grace/evidence/`.
// DEPENDS: specbank::{fsx, pilot}; serde_json; std::{env, fs, path, process, time}.
// LINKS: M-CLI; M-ERROR; M-LEDGER; M-BANK; M-DOCTOR; M-WITNESS; M-BENCH;
//   R-FAILCLOSED.exit3; R-LEDGER.torn-tail-fail-closed; R-GEN.monotonic; R-GEN.never-reused;
//   R-EVIDENCE.code-hash-bound; R-SEC-ROLES.binding-cas; R-SEC-ROLES.doctor-one-file;
//   R-SEC-FS.try-lock; R-DIFF.mutants-killed.
// KEYWORDS: CLI end-to-end, exit codes 0 1 2 3 4 5, tamper, torn tail, auto-stage, UNSAT.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// TempState: RAII temp directory helper with unique per-test naming.
// run_sb / run_sb_env: Subprocess helper executing CARGO_BIN_EXE_specbank and parsing JSON.
// cli_usage_and_unknown_pilot_exit2: Exit 2 on usage errors and unknown pilots; exit 0 on --help.
// cli_toolchain_missing_exit4: Exit 4 when SPECBANK_CLANG points to a missing binary.
// cli_build_good_and_reject_evil: Exit 0 on good slot (no state writes), exit 1 on evil C fixture.
// cli_init_status_fault_attack_rollback_ledger_cycle: Full lifecycle + monotonic gen + attack exit 1.
// cli_stage_heal_unsat_stale_and_auto_stage: Stage -> Dot UNSAT -> reject + auto-stage -> stale exit 5 -> heal exit 0.
// cli_witness_rollback_and_both_fail_exit3: Witness hit rollback (gen+1) and no-standby DEGRADED_NEEDS_HEAL exit 3.
// cli_tamper_bank_ledger_and_torn_tail_repair: Tampered bank/ledger/torn-tail exit 3 + --repair-torn-tail recovery.
// cli_lock_held_exit5: Holding pilot .lock causes CLI mutation to fail with ERR_LOCKED exit 5.
// cli_bench_and_verify_code_hash_bound: Quick bench JSON + verify --quick --json code_hash & PASS verdict.
// cli_v2_new_scaffold_and_custom_pilot_lifecycle: v2 `new`, `--pilots-dir`, `--allow-external-oracle`, custom lifecycle.
// cli_v2_serve_stdio_binary_ndjson_and_usage: v2 `serve --stdio` usage, read-only NDJSON, binary EOF exit.
// cli_v2_ingest_dot_doctor_status_and_ui_dot_inbox: v2 `doctor-status`, `ingest-dot` keep/dedup/move/watch, `ui --dot-inbox`.
// cli_v2_code_hash_lockstep_with_verify_mjs: v2 exact `code_hash` lockstep across Rust CLI & verify.mjs incl. build.rs & provenance.
// cli_v2_find_repo_root_from_external_cwd: Cargo target/{release,debug} exe discovers repo root from external CWD without --root.
// cli_sb_p1_7_no_cwd_autodiscovery_and_duplicate_root_rejected: SB-P1-7 CWD non-poisoning, strict root signature, duplicate --root exit 2.
// cli_as06_as12_verify_build_provenance_and_scratch_state_guards: A-S-06 compiled-binary provenance mismatch & A-S-12 scratch state guards.
// cli_as06_verify_installed_archive_bundle_source_tree_present_false: A-S-06 binary-only release bundle verify --quick with source_tree_present=false & strict fail-closed once src/ or Cargo.toml exists.
// cli_as03_heal_returns_lock_pinned_head_matching_receipt: A-S-03 heal ACCEPTED returns lock-pinned head matching committed receipt.
// END_MODULE_MAP

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use specbank::fsx;
use specbank::pilot::PilotId;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempState {
    dir: PathBuf,
}

impl TempState {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "specbank-cli-test-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempState {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn sb_bin() -> &'static str {
    env!("CARGO_BIN_EXE_specbank")
}

struct RunOut {
    code: i32,
    stdout_bytes: Vec<u8>,
    stdout: String,
    stderr: String,
}

impl RunOut {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.stdout_bytes).unwrap_or_else(|e| {
            panic!(
                "expected valid UTF-8 JSON on stdout (exit={}), err={e}\nstdout={}\nstderr={}",
                self.code, self.stdout, self.stderr
            )
        })
    }
}

fn run_cmd_bounded(mut cmd: Command, timeout: std::time::Duration, label: &str) -> RunOut {
    use std::io::Read;
    let mut child = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {label}: {e}"));
    let mut out_pipe = child.stdout.take().expect("piped stdout");
    let mut err_pipe = child.stderr.take().expect("piped stderr");
    let out_t = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let err_t = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait().expect("try_wait child") {
            Some(st) => break st,
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let stdout_b = out_t.join().unwrap_or_default();
                    let stderr_b = err_t.join().unwrap_or_default();
                    panic!(
                        "S3-CLI-01: {label} timed out after {:?}\nstdout={}\nstderr={}",
                        timeout,
                        String::from_utf8_lossy(&stdout_b),
                        String::from_utf8_lossy(&stderr_b)
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        }
    };
    let stdout_bytes = out_t.join().unwrap_or_default();
    let stderr_bytes = err_t.join().unwrap_or_default();
    RunOut {
        code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        stdout_bytes,
    }
}

fn run_sb_env(state: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> RunOut {
    let mut cmd = Command::new(sb_bin());
    cmd.arg("--root")
        .arg(repo_root())
        .arg("--state")
        .arg(state)
        .args(args)
        .env("SPECBANK_NO_WRITE_EVIDENCE", "1");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let label = format!("specbank {}", args.join(" "));
    run_cmd_bounded(cmd, std::time::Duration::from_secs(180), &label)
}

fn run_sb(state: &Path, args: &[&str]) -> RunOut {
    run_sb_env(state, args, &[])
}

#[test]
fn cli_usage_and_unknown_pilot_exit2() {
    let tmp = TempState::new("usage");

    let help = run_sb(tmp.path(), &["--help"]);
    assert_eq!(help.code, 0, "stderr={}", help.stderr);
    assert!(help.stdout.contains("Usage: specbank"));

    // V2-S5-12: `--help --json` and `--json --help` must behave identically (exit 0 JSON)
    let help_json_after = run_sb(tmp.path(), &["--help", "--json"]);
    let help_json_before = run_sb(tmp.path(), &["--json", "--help"]);
    assert_eq!(help_json_after.code, 0, "stderr={}", help_json_after.stderr);
    assert_eq!(
        help_json_before.code, 0,
        "stderr={}",
        help_json_before.stderr
    );
    assert_eq!(help_json_after.json(), help_json_before.json());
    assert_eq!(help_json_after.json()["ok"], true);
    assert!(
        help_json_after.json()["usage"]
            .as_str()
            .unwrap_or("")
            .contains("Usage: specbank")
    );

    let no_cmd = run_sb(tmp.path(), &["--json"]);
    assert_eq!(no_cmd.code, 2);
    assert_eq!(no_cmd.json()["error_code"], "ERR_USAGE");

    let bad_cmd = run_sb(tmp.path(), &["bogus-cmd", "--json"]);
    assert_eq!(bad_cmd.code, 2);
    assert_eq!(bad_cmd.json()["error_code"], "ERR_USAGE");

    let bad_seed = run_sb(tmp.path(), &["--seed", "zzzz", "status", "--json"]);
    assert_eq!(bad_seed.code, 2);
    assert_eq!(bad_seed.json()["error_code"], "ERR_USAGE");

    let bad_pilot = run_sb(tmp.path(), &["status", "nonexistent-pilot", "--json"]);
    assert_eq!(bad_pilot.code, 2);
    assert_eq!(bad_pilot.json()["error_code"], "ERR_UNKNOWN_PILOT");

    let bad_heal = run_sb(tmp.path(), &["heal", "ru-price-normalizer", "--json"]);
    assert_eq!(bad_heal.code, 2);
    assert_eq!(bad_heal.json()["error_code"], "ERR_USAGE");

    // S4-07: missing path/value before --json must NOT consume --json as a literal path
    let mut cmd_state_flag = Command::new(sb_bin());
    let out_sf = cmd_state_flag
        .args([
            "--root",
            &repo_root().to_string_lossy(),
            "--state",
            "--json",
            "status",
        ])
        .output()
        .expect("spawn specbank --state --json");
    assert_eq!(out_sf.status.code(), Some(2));
    let sf_json: Value =
        serde_json::from_slice(&out_sf.stdout).expect("JSON error on --state --json");
    assert_eq!(sf_json["error_code"], "ERR_USAGE");
    assert!(
        !repo_root().join("--json").exists(),
        "must not create literal --json dir"
    );

    let mut cmd_root_flag = Command::new(sb_bin());
    let out_rf = cmd_root_flag
        .args(["--root", "--json", "status"])
        .output()
        .expect("spawn specbank --root --json");
    assert_eq!(out_rf.status.code(), Some(2));
    let rf_json: Value =
        serde_json::from_slice(&out_rf.stdout).expect("JSON error on --root --json");
    assert_eq!(rf_json["error_code"], "ERR_USAGE");

    let bad_src_flag = run_sb(
        tmp.path(),
        &["build", "ru-price-normalizer", "--src", "--json"],
    );
    assert_eq!(bad_src_flag.code, 2);
    assert_eq!(bad_src_flag.json()["error_code"], "ERR_USAGE");

    let empty_state = Command::new(sb_bin())
        .args([
            "--root",
            &repo_root().to_string_lossy(),
            "--state",
            "",
            "--json",
            "status",
        ])
        .output()
        .expect("spawn specbank --state empty");
    assert_eq!(empty_state.status.code(), Some(2));
    let es_json: Value =
        serde_json::from_slice(&empty_state.stdout).expect("JSON error on empty --state");
    assert_eq!(es_json["error_code"], "ERR_USAGE");
}

fn create_dir_link(link: &Path, target: &Path) {
    #[cfg(windows)]
    {
        let st = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()
            .expect("mklink /J");
        assert!(st.success(), "mklink /J failed");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("unix symlink dir");
    }
}

fn remove_dir_link(link: &Path) {
    #[cfg(windows)]
    let _ = fs::remove_dir(link);
    #[cfg(not(windows))]
    let _ = fs::remove_file(link);
}

#[test]
fn cli_toolchain_missing_exit4() {
    let tmp = TempState::new("toolchain4");
    let slot = repo_root().join("pilots/ru-price-normalizer/slot.c");
    let slot_s = slot.to_string_lossy().into_owned();
    #[cfg(windows)]
    let missing_clang = r"C:\definitely-nonexistent-specbank-clang-9999.exe";
    #[cfg(not(windows))]
    let missing_clang = "/definitely-nonexistent-specbank-clang-9999";
    let res = run_sb_env(
        tmp.path(),
        &["build", "ru-price-normalizer", "--src", &slot_s, "--json"],
        &[("SPECBANK_CLANG", missing_clang)],
    );
    assert_eq!(res.code, 4, "stdout={} stderr={}", res.stdout, res.stderr);
    assert_eq!(res.json()["error_code"], "ERR_TOOLCHAIN_MISSING");

    // Verify --version / -V
    let ver_txt = Command::new(sb_bin())
        .arg("--version")
        .output()
        .expect("specbank --version");
    assert_eq!(ver_txt.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&ver_txt.stdout).trim(),
        format!("specbank {}", env!("CARGO_PKG_VERSION"))
    );
    let ver_short = Command::new(sb_bin())
        .args(["-V", "--json"])
        .output()
        .expect("specbank -V --json");
    assert_eq!(ver_short.status.code(), Some(0));
    let vj: Value = serde_json::from_slice(&ver_short.stdout).expect("version json");
    assert_eq!(vj["ok"], true);
    assert_eq!(vj["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn cli_build_good_and_reject_evil() {
    let tmp = TempState::new("build");
    let state = tmp.path().join("state");

    let good = repo_root().join("pilots/ru-price-normalizer/slot.c");
    let good_s = good.to_string_lossy().into_owned();
    let ok = run_sb(
        &state,
        &["build", "ru-price-normalizer", "--src", &good_s, "--json"],
    );
    assert_eq!(ok.code, 0, "stdout={} stderr={}", ok.stdout, ok.stderr);
    let j = ok.json();
    assert_eq!(j["ok"], true);
    assert_eq!(j["audit"]["mem_pages"], 16);
    assert_eq!(j["geometry"]["in_cap"], 131072);
    assert!(!state.exists(), "build must not create state dir");

    // Verify `specbank eval` (F-mode, --warm, --utf8 with dash prefix, --hex, read-only)
    let eval_state = tmp.path().join("eval-state");
    assert_eq!(
        run_sb(
            &eval_state,
            &["init", "ru-price-normalizer", "--from", "good", "--json"]
        )
        .code,
        0
    );
    let ev_f = run_sb(
        &eval_state,
        &[
            "eval",
            "ru-price-normalizer",
            "--utf8",
            "299.90 ₽",
            "--json",
        ],
    );
    assert_eq!(
        ev_f.code, 0,
        "stdout={} stderr={}",
        ev_f.stdout, ev_f.stderr
    );
    let ev_fj = ev_f.json();
    assert_eq!(ev_fj["ok"], true);
    assert_eq!(ev_fj["meta"]["used_warm"], false);
    assert_eq!(ev_fj["decoded"]["price_kop"], 29990);
    let ev_w = run_sb(
        &eval_state,
        &[
            "eval",
            "ru-price-normalizer",
            "--utf8",
            "299.90 ₽",
            "--warm",
            "--json",
        ],
    );
    assert_eq!(
        ev_w.code, 0,
        "stdout={} stderr={}",
        ev_w.stdout, ev_w.stderr
    );
    let ev_wj = ev_w.json();
    assert_eq!(ev_wj["ok"], true);
    assert_eq!(ev_wj["meta"]["used_warm"], true);
    assert_eq!(ev_wj["out_hex"], ev_fj["out_hex"]);
    let ev_hex = run_sb(
        &eval_state,
        &[
            "eval",
            "ru-price-normalizer",
            "--hex",
            "3239392e393020e282bd",
            "--json",
        ],
    );
    assert_eq!(ev_hex.code, 0);
    assert_eq!(ev_hex.json()["out_hex"], ev_fj["out_hex"]);

    let evil = repo_root().join("fixtures/evil/embed.c");
    let evil_s = evil.to_string_lossy().into_owned();
    let rej = run_sb(
        &state,
        &["build", "ru-price-normalizer", "--src", &evil_s, "--json"],
    );
    assert_eq!(rej.code, 1, "stdout={} stderr={}", rej.stdout, rej.stderr);
    assert_eq!(rej.json()["error_code"], "ERR_FORBIDDEN_DIRECTIVE");
}

#[test]
fn cli_init_status_fault_attack_rollback_ledger_cycle() {
    let tmp = TempState::new("lifecycle");
    let state = tmp.path().join("state");

    let st0 = run_sb(&state, &["status", "--json"]);
    assert_eq!(st0.code, 0);
    assert_eq!(
        st0.json()["pilots"]["ru-price-normalizer"]["status"],
        "UNINITIALIZED"
    );

    let init = run_sb(
        &state,
        &[
            "--seed",
            "0000000000001234",
            "init",
            "ru-price-normalizer",
            "--from",
            "good",
            "--json",
        ],
    );
    assert_eq!(
        init.code, 0,
        "stdout={} stderr={}",
        init.stdout, init.stderr
    );
    let ij = init.json();
    assert_eq!(ij["head"]["gen"], 1);
    assert_eq!(ij["head"]["active"], "A");
    assert_eq!(ij["head"]["status"], "HEALTHY");

    let st1 = run_sb(&state, &["status", "ru-price-normalizer", "--json"]);
    assert_eq!(st1.code, 0);
    assert_eq!(st1.json()["head"]["gen"], 1);

    let fault = run_sb(&state, &["fault", "ru-price-normalizer", "--json"]);
    assert_eq!(
        fault.code, 0,
        "stdout={} stderr={}",
        fault.stdout, fault.stderr
    );
    let fj = fault.json();
    assert_eq!(fj["gen"], 2);
    assert_eq!(fj["head"]["active"], "B");
    assert_eq!(fj["head"]["status"], "DEGRADED");

    let atk1 = run_sb(
        &state,
        &["attack", "ru-price-normalizer", "import", "--json"],
    );
    assert_eq!(
        atk1.code, 1,
        "stdout={} stderr={}",
        atk1.stdout, atk1.stderr
    );
    let a1j = atk1.json();
    assert_eq!(a1j["receipt"]["error_code"], "ERR_WASM_IMPORT_FORBIDDEN");
    assert_eq!(a1j["receipt"]["bank_active_unchanged"], true);

    let atk2 = run_sb(&state, &["attack", "ru-price-normalizer", "loop", "--json"]);
    assert_eq!(
        atk2.code, 1,
        "stdout={} stderr={}",
        atk2.stdout, atk2.stderr
    );
    let a2j = atk2.json();
    assert_eq!(a2j["receipt"]["error_code"], "ERR_FUEL_EXHAUSTED");
    assert_eq!(a2j["receipt"]["bank_active_unchanged"], true);

    let rb = run_sb(&state, &["rollback", "ru-price-normalizer", "--json"]);
    assert_eq!(rb.code, 0, "stdout={} stderr={}", rb.stdout, rb.stderr);
    let rj = rb.json();
    assert_eq!(
        rj["gen"], 3,
        "rollback gen must be strictly monotonic (3, never 1)"
    );
    assert_eq!(rj["head"]["active"], "A");
    assert_eq!(rj["head"]["status"], "HEALTHY");

    let led = run_sb(
        &state,
        &["ledger", "ru-price-normalizer", "--since", "2", "--json"],
    );
    assert_eq!(led.code, 0, "stdout={} stderr={}", led.stdout, led.stderr);
    let lj = led.json();
    let entries = lj["entries"].as_array().expect("entries array");
    assert!(entries.len() >= 4, "entries={entries:?}");
    let events: Vec<&str> = entries.iter().filter_map(|e| e["event"].as_str()).collect();
    assert!(events.contains(&"fault_inject"));
    assert!(events.contains(&"attack_reject"));
    assert!(events.contains(&"rollback"));
}

#[test]
fn cli_stage_heal_unsat_stale_and_auto_stage() {
    let tmp = TempState::new("heal");
    let state = tmp.path().join("state");

    let init = run_sb(
        &state,
        &["init", "ru-price-normalizer", "--from", "faulty", "--json"],
    );
    assert_eq!(
        init.code, 0,
        "stdout={} stderr={}",
        init.stdout, init.stderr
    );

    let stg = run_sb(&state, &["stage", "ru-price-normalizer", "--json"]);
    assert_eq!(stg.code, 0, "stdout={} stderr={}", stg.stdout, stg.stderr);
    let sj = stg.json();
    assert_eq!(
        sj["incident"]["secret_scrub"]["witness_firewall_verified"],
        true
    );
    let inc1_dir = PathBuf::from(sj["dir"].as_str().expect("stage dir"));
    let inc1_json = inc1_dir.join("incident.json");
    assert!(inc1_json.is_file());
    let binding_str = serde_json::to_string_pretty(&sj["incident"]["binding"]).unwrap();

    // 1) Dot UNSAT reply: exit 1, doctor-unsat.md saved, 0 attempts consumed
    let unsat_path = tmp.path().join("unsat-reply.md");
    let unsat_reply = format!(
        "checked: SPEC.md §6.1\nnot checked: hidden\nassumptions: none\n\n```json\n{{\"binding\": {binding_str}, \"root_cause\": [\"active_slot.c:10\"]}}\n```\n\n```text\nUNSAT\nclause: demo conflict\n```\n\n<!-- END_OF_REPORT -->\n"
    );
    fs::write(&unsat_path, unsat_reply).unwrap();
    let unsat_s = unsat_path.to_string_lossy().into_owned();
    let inc1_s = inc1_json.to_string_lossy().into_owned();
    let ures = run_sb(
        &state,
        &[
            "heal",
            "ru-price-normalizer",
            "--from-dot",
            &unsat_s,
            "--incident",
            &inc1_s,
            "--json",
        ],
    );
    assert_eq!(
        ures.code, 1,
        "stdout={} stderr={}",
        ures.stdout, ures.stderr
    );
    assert_eq!(ures.json()["error_code"], "ERR_DOCTOR_UNSAT");
    assert!(
        inc1_dir.join("doctor-unsat.md").is_file(),
        "UNSAT text must be saved to doctor-unsat.md"
    );
    let st_after_unsat = run_sb(&state, &["status", "ru-price-normalizer", "--json"]);
    assert_eq!(st_after_unsat.json()["head"]["attempts_used"], 0);

    // 2) Failed heal with mutant: exit 1, attempt consumed, attempt 2 auto-staged
    let mutant = repo_root().join("pilots/ru-price-normalizer/mutants/m1.c");
    let mutant_s = mutant.to_string_lossy().into_owned();
    let bad_heal = run_sb(
        &state,
        &[
            "--seed",
            "0000000000005678",
            "heal",
            "ru-price-normalizer",
            "--src",
            &mutant_s,
            "--incident",
            &inc1_s,
            "--json",
        ],
    );
    assert_eq!(
        bad_heal.code, 1,
        "stdout={} stderr={}",
        bad_heal.stdout, bad_heal.stderr
    );
    let bhj = bad_heal.json();
    assert_eq!(bhj["receipt"]["verdict"], "REJECTED");
    assert_eq!(bhj["receipt"]["attempts_remaining"], 2);
    let next_dir = bhj["next_incident_dir"]
        .as_str()
        .expect("CLI must auto-stage attempt 2");
    assert!(Path::new(next_dir).join("incident.json").is_file());

    // 3) Reusing stale attempt-1 incident.json -> ERR_STALE_INCIDENT exit 5
    let good = repo_root().join("pilots/ru-price-normalizer/slot.c");
    let good_s = good.to_string_lossy().into_owned();
    let stale = run_sb(
        &state,
        &[
            "heal",
            "ru-price-normalizer",
            "--src",
            &good_s,
            "--incident",
            &inc1_s,
            "--json",
        ],
    );
    assert_eq!(
        stale.code, 5,
        "stdout={} stderr={}",
        stale.stdout, stale.stderr
    );
    assert_eq!(stale.json()["error_code"], "ERR_STALE_INCIDENT");

    // 4) Valid heal using auto-staged attempt-2 incident -> ACCEPTED exit 0
    let inc2_s = Path::new(next_dir)
        .join("incident.json")
        .to_string_lossy()
        .into_owned();
    let ok_heal = run_sb(
        &state,
        &[
            "--seed",
            "0000000000005678",
            "heal",
            "ru-price-normalizer",
            "--src",
            &good_s,
            "--incident",
            &inc2_s,
            "--json",
        ],
    );
    assert_eq!(
        ok_heal.code, 0,
        "stdout={} stderr={}",
        ok_heal.stdout, ok_heal.stderr
    );
    let ohj = ok_heal.json();
    assert_eq!(ohj["receipt"]["verdict"], "ACCEPTED");
    assert_eq!(ohj["head"]["gen"], 2);
    assert_eq!(ohj["head"]["active"], "B");
    assert_eq!(ohj["head"]["status"], "HEALTHY");
}

#[test]
fn cli_witness_rollback_and_both_fail_exit3() {
    let tmp = TempState::new("witness");
    let state1 = tmp.path().join("state1");
    assert_eq!(
        run_sb(
            &state1,
            &["init", "ru-price-normalizer", "--from", "good", "--json"]
        )
        .code,
        0
    );
    assert_eq!(
        run_sb(&state1, &["fault", "ru-price-normalizer", "--json"]).code,
        0
    );
    let w1 = run_sb(
        &state1,
        &[
            "--seed",
            "000000000000abcd",
            "witness",
            "ru-price-normalizer",
            "--rounds",
            "100",
            "--json",
        ],
    );
    assert_eq!(w1.code, 0, "stdout={} stderr={}", w1.stdout, w1.stderr);
    let w1j = w1.json();
    assert_eq!(w1j["report"]["clean"], false);
    assert_eq!(w1j["report"]["rolled_back"], true);
    assert_eq!(w1j["report"]["new_gen"], 3);
    assert!(state1.join("ru-price-normalizer/promoted.jsonl").is_file());

    // No standby + faulty active -> witness must escalate to DEGRADED_NEEDS_HEAL exit 3
    let state2 = tmp.path().join("state2");
    assert_eq!(
        run_sb(
            &state2,
            &["init", "ru-price-normalizer", "--from", "faulty", "--json"]
        )
        .code,
        0
    );
    let w2 = run_sb(
        &state2,
        &[
            "--seed",
            "000000000000abcd",
            "witness",
            "ru-price-normalizer",
            "--rounds",
            "50",
            "--json",
        ],
    );
    assert_eq!(w2.code, 3, "stdout={} stderr={}", w2.stdout, w2.stderr);
    let st2 = run_sb(&state2, &["status", "ru-price-normalizer", "--json"]);
    assert_eq!(st2.code, 0);
    assert_eq!(st2.json()["head"]["status"], "DEGRADED_NEEDS_HEAL");
}

#[test]
fn cli_tamper_bank_ledger_and_torn_tail_repair() {
    let tmp = TempState::new("tamper");
    let state = tmp.path().join("state");

    let init = run_sb(
        &state,
        &["init", "ru-price-normalizer", "--from", "good", "--json"],
    );
    assert_eq!(init.code, 0);
    let active_sha = init.json()["head"]["banks"]["A"]["wasm_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let bank_file = state.join(format!("ru-price-normalizer/banks/{active_sha}.wasm"));
    let orig_bank = fs::read(&bank_file).unwrap();

    // 1) Corrupt 1 byte of active bank -> exit 3 ERR_BANK_HASH_MISMATCH
    let mut corrupt = orig_bank.clone();
    corrupt[0] ^= 0xff;
    fs::write(&bank_file, &corrupt).unwrap();
    let tb = run_sb(&state, &["status", "ru-price-normalizer", "--json"]);
    assert_eq!(tb.code, 3, "stdout={} stderr={}", tb.stdout, tb.stderr);
    assert_eq!(tb.json()["error_code"], "ERR_BANK_HASH_MISMATCH");
    fs::write(&bank_file, &orig_bank).unwrap();

    // 2) Corrupt 1 byte in ledger.jsonl -> exit 3 ERR_LEDGER_INTEGRITY
    let ledger_file = state.join("ru-price-normalizer/ledger.jsonl");
    let orig_ledger = fs::read(&ledger_file).unwrap();
    let mut bad_ledger = String::from_utf8(orig_ledger.clone()).unwrap();
    bad_ledger = bad_ledger.replacen("\"init\"", "\"swap\"", 1);
    fs::write(&ledger_file, bad_ledger.as_bytes()).unwrap();
    let tl = run_sb(&state, &["status", "ru-price-normalizer", "--json"]);
    assert_eq!(tl.code, 3, "stdout={} stderr={}", tl.stdout, tl.stderr);
    assert_eq!(tl.json()["error_code"], "ERR_LEDGER_INTEGRITY");
    fs::write(&ledger_file, &orig_ledger).unwrap();

    // 3) Append torn tail (missing newline) -> exit 3, then --repair-torn-tail -> exit 0
    let mut torn = orig_ledger.clone();
    torn.extend_from_slice(b"{\"v\":1,\"seq\":999,\"torn\":");
    fs::write(&ledger_file, &torn).unwrap();
    let tt = run_sb(&state, &["ledger", "ru-price-normalizer", "--json"]);
    assert_eq!(tt.code, 3, "stdout={} stderr={}", tt.stdout, tt.stderr);
    assert_eq!(tt.json()["error_code"], "ERR_LEDGER_INTEGRITY");

    let rep = run_sb(
        &state,
        &[
            "ledger",
            "ru-price-normalizer",
            "--repair-torn-tail",
            "--json",
        ],
    );
    assert_eq!(rep.code, 0, "stdout={} stderr={}", rep.stdout, rep.stderr);
    let rj = rep.json();
    assert_eq!(rj["repaired"], true);
    assert_eq!(rj["entry"]["event"], "repair");

    let after = run_sb(&state, &["status", "ru-price-normalizer", "--json"]);
    assert_eq!(
        after.code, 0,
        "stdout={} stderr={}",
        after.stdout, after.stderr
    );
}

#[test]
fn cli_lock_held_exit5() {
    let tmp = TempState::new("lock");
    let state = tmp.path().join("state");
    assert_eq!(
        run_sb(
            &state,
            &["init", "ru-price-normalizer", "--from", "good", "--json"]
        )
        .code,
        0
    );
    let _guard = fsx::lock_pilot(&state, PilotId::RuPriceNormalizer).expect("acquire lock");
    let res = run_sb(&state, &["fault", "ru-price-normalizer", "--json"]);
    assert_eq!(res.code, 5, "stdout={} stderr={}", res.stdout, res.stderr);
    assert_eq!(res.json()["error_code"], "ERR_LOCKED");
}

#[test]
fn cli_reparse_point_exit3() {
    let tmp = TempState::new("reparse");
    let real_dir = tmp.path().join("real");
    let junc_dir = tmp.path().join("junc");
    fs::create_dir_all(&real_dir).unwrap();
    let real_slot = real_dir.join("slot.c");
    fs::copy(
        repo_root().join("pilots/ru-price-normalizer/slot.c"),
        &real_slot,
    )
    .unwrap();

    create_dir_link(&junc_dir, &real_dir);

    // 1) --state pointing at junction/symlink -> exit 3 ERR_REPARSE_POINT
    let st = run_sb(&junc_dir, &["status", "--json"]);
    assert_eq!(st.code, 3, "stdout={} stderr={}", st.stdout, st.stderr);
    assert_eq!(st.json()["error_code"], "ERR_REPARSE_POINT");

    // 2) --src traversing junction/symlink -> exit 3 ERR_REPARSE_POINT
    let junc_slot = junc_dir.join("slot.c");
    let junc_slot_s = junc_slot.to_string_lossy().into_owned();
    let clean_state = tmp.path().join("clean-state");
    let bld = run_sb(
        &clean_state,
        &[
            "build",
            "ru-price-normalizer",
            "--src",
            &junc_slot_s,
            "--json",
        ],
    );
    assert_eq!(bld.code, 3, "stdout={} stderr={}", bld.stdout, bld.stderr);
    assert_eq!(bld.json()["error_code"], "ERR_REPARSE_POINT");

    // 3) V2-S5-02: fleet `status` with a junction/symlink at state/<pilot> must fail closed exit 3 (never UNINITIALIZED)
    fs::create_dir_all(&clean_state).unwrap();
    let pilot_junc = clean_state.join("ru-price-normalizer");
    create_dir_link(&pilot_junc, &real_dir);
    let fleet_st = run_sb(&clean_state, &["status", "--json"]);
    remove_dir_link(&pilot_junc);
    assert_eq!(
        fleet_st.code, 3,
        "fleet status on junction pilot dir must exit 3; stdout={} stderr={}",
        fleet_st.stdout, fleet_st.stderr
    );
    assert_eq!(fleet_st.json()["error_code"], "ERR_REPARSE_POINT");

    // Remove link before TempState drop
    remove_dir_link(&junc_dir);
}

#[test]
fn cli_bench_and_verify_code_hash_bound() {
    let tmp = TempState::new("bench-verify");
    let state = tmp.path().join("state");
    assert_eq!(
        run_sb(
            &state,
            &["init", "swm-frame-codec", "--from", "good", "--json"]
        )
        .code,
        0
    );
    let b = run_sb(
        &state,
        &["bench", "swm-frame-codec", "--quick", "--mb", "1", "--json"],
    );
    assert_eq!(b.code, 0, "stdout={} stderr={}", b.stdout, b.stderr);
    let bj = b.json();
    assert!(bj.is_object(), "bench must return JSON object: {bj}");

    let vstate = tmp.path().join("vstate");
    let v = run_sb(
        &vstate,
        &["--seed", "000000000000cafe", "verify", "--quick", "--json"],
    );
    assert_eq!(v.code, 0, "stdout={} stderr={}", v.stdout, v.stderr);
    let vj = v.json();
    assert_eq!(vj["schema"], "specbank.evidence.v1");
    assert_eq!(vj["verdict"], "PASS");
    let hash = vj["code_hash"].as_str().expect("code_hash");
    assert_eq!(hash.len(), 16);
    assert!(
        hash.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_eq!(vj["tamper_test"]["pass"], true);
    let pilots = vj["pilots"].as_object().expect("pilots map");
    assert_eq!(pilots.len(), 3);
    for p in ["ru-price-normalizer", "ru-text-hygiene", "swm-frame-codec"] {
        assert_eq!(pilots[p]["faulty_rejected_at"], "g1");
        let muts = pilots[p]["mutants"].as_array().expect("mutants array");
        assert!(!muts.is_empty());
        assert!(
            muts.iter()
                .all(|m| matches!(m["killed_by"].as_str(), Some("g1" | "g2" | "g3")))
        );
    }
    let negs = vj["negative_proofs"].as_array().expect("negative_proofs");
    assert!(negs.len() >= 15);
    let mut seen_negs = std::collections::BTreeSet::new();
    for n in negs {
        let fx = n["fixture"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("negative proof missing fixture: {n}"));
        assert!(
            seen_negs.insert(fx.to_string()),
            "duplicate negative proof fixture {fx}: {n}"
        );
        assert_eq!(n["state_unchanged"], true, "state changed: {n}");
        let exp = n["expected"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("missing expected string: {n}"));
        let act = n["actual"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("missing actual string: {n}"));
        assert_eq!(exp, act, "expected != actual: {n}");
    }

    // S4-13: isolated verify_state must contain the forwarded public promoted.jsonl for V8 parity
    let prom = vstate.join("ru-price-normalizer/promoted.jsonl");
    assert!(
        prom.is_file(),
        "verify must forward witness-promoted vector to verify_state/promoted.jsonl"
    );
    let prom_vecs = specbank::pilot::load_vectors(&prom).expect("valid promoted.jsonl");
    assert!(
        !prom_vecs.is_empty(),
        "promoted.jsonl must contain >= 1 promoted vector"
    );
}

#[test]
fn cli_heal_restage_error_not_masked() {
    // S4-06: when restage_after fails after a rejected heal, CLI must surface the restage error
    // and its exit code while preserving the original rejection receipt.
    let tmp = TempState::new("restage-err");
    let state = tmp.path().join("state");
    assert_eq!(
        run_sb(
            &state,
            &["init", "ru-price-normalizer", "--from", "faulty", "--json"]
        )
        .code,
        0
    );

    let inc_dir = state.join("ru-price-normalizer").join("incidents");
    let _ = fs::remove_dir_all(&inc_dir);
    let target = tmp.path().join("junc-target");
    fs::create_dir_all(&target).unwrap();
    create_dir_link(&inc_dir, &target);

    let mutant = repo_root().join("pilots/ru-price-normalizer/mutants/m1.c");
    let mutant_s = mutant.to_string_lossy().into_owned();
    let res = run_sb(
        &state,
        &["heal", "ru-price-normalizer", "--src", &mutant_s, "--json"],
    );
    remove_dir_link(&inc_dir);

    assert_eq!(
        res.code, 3,
        "restage ERR_REPARSE_POINT must exit 3 (not masked as 1); stdout={} stderr={}",
        res.stdout, res.stderr
    );
    let j = res.json();
    assert_eq!(j["ok"], false);
    assert_eq!(j["receipt"]["verdict"], "REJECTED");
    assert!(j["next_incident_dir"].is_null());
    assert_eq!(j["restage_error_code"], "ERR_REPARSE_POINT");
    assert!(!j["restage_error_detail"].as_str().unwrap_or("").is_empty());
}

fn copy_tree_filtered(src: &Path, dst: &Path) {
    let src_canon = fs::canonicalize(src).expect("canonicalize copy src");
    if let Some(dst_parent) = dst.parent()
        && let Ok(parent_canon) = fs::canonicalize(dst_parent)
    {
        let cand_dst = parent_canon.join(dst.file_name().unwrap_or_default());
        assert!(
            !cand_dst.starts_with(&src_canon),
            "S3-CLI-31: refusing recursive copy where dst ({}) overlaps src ({})",
            cand_dst.display(),
            src_canon.display()
        );
    }
    fs::create_dir_all(dst).expect("mkdir dst");
    let dst_canon = fs::canonicalize(dst).expect("canonicalize copy dst");
    assert!(
        !dst_canon.starts_with(&src_canon),
        "S3-CLI-31: dst ({}) must not be inside src ({})",
        dst_canon.display(),
        src_canon.display()
    );
    for ent in fs::read_dir(src).expect("read_dir") {
        let ent = ent.expect("read_dir entry");
        let name = ent.file_name();
        let ns = name.to_string_lossy();
        if matches!(
            ns.as_ref(),
            ".git" | "target" | "state" | "evidence" | "__pycache__" | "node_modules" | ".tmp"
        ) {
            continue;
        }
        let sp = ent.path();
        let dp = dst.join(&name);
        let meta = fs::symlink_metadata(&sp).expect("symlink_metadata");
        if meta.is_dir() {
            copy_tree_filtered(&sp, &dp);
        } else if meta.is_file() {
            fs::copy(&sp, &dp).expect("copy file");
        }
    }
}

struct ChildKillGuard(Option<std::process::Child>);
impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[test]
fn cli_verify_mid_run_edit_and_verify_mjs_guards() {
    let tmp = TempState::new("verify-guards");

    // Part A (S4-12, S3-CLI-17, S3-CLI-18): standalone `specbank verify` must fail closed if a normative file changes mid-run
    // and must NOT write .grace/evidence/evidence.json.
    let repo_copy = tmp.path().join("repo-copy");
    copy_tree_filtered(&repo_root(), &repo_copy);
    let vstate = tmp.path().join("vstate");

    let mut child = Command::new(sb_bin())
        .arg("--root")
        .arg(&repo_copy)
        .arg("--state")
        .arg(&vstate)
        .env_remove("SPECBANK_NO_WRITE_EVIDENCE")
        .args(["--seed", "000000000000beef", "verify", "--json"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn specbank verify");
    let mut out_pipe = child.stdout.take().expect("piped stdout");
    let mut err_pipe = child.stderr.take().expect("piped stderr");
    let out_t = std::thread::spawn(move || {
        use std::io::Read;
        let mut b = Vec::new();
        let _ = out_pipe.read_to_end(&mut b);
        b
    });
    let err_t = std::thread::spawn(move || {
        use std::io::Read;
        let mut b = Vec::new();
        let _ = err_pipe.read_to_end(&mut b);
        b
    });
    let mut guard = ChildKillGuard(Some(child));

    // Wait deterministically until pilot 1 has initialized (mid-run, well before final code_hash check)
    let trigger_file = vstate.join("ru-price-normalizer/head.json");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !trigger_file.is_file() && std::time::Instant::now() < deadline {
        if guard
            .0
            .as_mut()
            .unwrap()
            .try_wait()
            .expect("try_wait")
            .is_some()
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    assert!(
        trigger_file.is_file(),
        "pilot 1 head.json did not appear during verify"
    );

    let style = repo_copy.join("web/style.css");
    let mut css = fs::read_to_string(&style).expect("read copied style.css");
    css.push_str("\n/* mid-run-edit-regression */\n");
    fs::write(&style, css).expect("write mid-run edit");

    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let status = loop {
        if let Some(st) = guard
            .0
            .as_mut()
            .unwrap()
            .try_wait()
            .expect("try_wait verify")
        {
            guard.0 = None;
            break st;
        }
        assert!(
            std::time::Instant::now() < wait_deadline,
            "S3-CLI-17: mid-run verify child timed out"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let stdout_b = out_t.join().unwrap_or_default();
    let stderr_b = err_t.join().unwrap_or_default();
    assert_eq!(
        status.code(),
        Some(3),
        "mid-run edit must fail closed exit 3; stdout={} stderr={}",
        String::from_utf8_lossy(&stdout_b),
        String::from_utf8_lossy(&stderr_b)
    );
    let j: Value = serde_json::from_slice(&stdout_b).expect("valid JSON error");
    assert_eq!(j["error_code"], "ERR_TAMPERED");
    let detail = j["detail"].as_str().unwrap_or("");
    let before_h = detail
        .split("before=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap_or("");
    let after_h = detail
        .split("after=")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_hexdigit()).next())
        .unwrap_or("");
    assert!(
        before_h.len() == 16
            && after_h.len() == 16
            && before_h != after_h
            && before_h.bytes().all(|b| b.is_ascii_hexdigit())
            && after_h.bytes().all(|b| b.is_ascii_hexdigit()),
        "S3-CLI-19 detail must report distinct 16-hex before/after hashes: {detail}"
    );
    assert!(
        !repo_copy.join(".grace/evidence/evidence.json").exists(),
        "mid-run edited verify must never write evidence.json"
    );

    // Part B (S4-10, S4-11, S4-13, S4-14, S4-22, V2-S5-07/08/09/14): test verify.mjs exported guards in isolated temp dir
    let mjs_tmp = tmp.path().join("mjs-guards");
    fs::create_dir_all(&mjs_tmp).unwrap();
    let verify_path = repo_root().join("verify.mjs");
    let script = r#"
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, existsSync, rmSync, utimesSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
const m = await import(pathToFileURL(process.env.VERIFY_MJS_PATH).href);
const dir = process.env.MJS_TMP;
const hash = '0123456789abcdef';

// S4-11: multiline Python traceback is sanitized to a single valid runtime.log verdict line
const tb = 'exit=1:\nTraceback (most recent call last):\r\n  File "ui_e2e.py", line 42\r\nAssertionError: boom';
const line = m.formatRuntimeVerdict('2026-12-16T06:00:00.000Z', 'R-UI.e2e-cycle', false, tb, hash);
assert.ok(!line.includes('\n') && !line.includes('\r'), 'verdict line must be single-line');
const parsed = m.parseRuntimeLog(line + '\n', hash);
assert.equal(parsed.malformed, 0);
assert.equal(parsed.verdicts.length, 1);
assert.equal(parsed.byInvariant['R-UI.e2e-cycle'].last, 'fail');
assert.throws(() => m.appendRuntimeVerdicts(join(dir, 'bad.log'), ['line1\nline2']), /invalid runtime verdict/);

// S4-14 & V2-S5-07: inter-process lock blocks contention, NEVER steals a live PID's aged lock, reclaims dead PID, and appendHistory is append-only (>200 preserved)
const lockPath = join(dir, '.verify.lock');
m.withEvidenceLockSync(() => {
  assert.ok(existsSync(lockPath));
  assert.throws(() => m.withEvidenceLockSync(() => {}, { lockPath, timeoutMs: 80 }), /timed out/);
}, { lockPath });
assert.ok(!existsSync(lockPath), 'lock must be removed in finally');

// V2-S5-07: aged lock owned by live process.pid MUST NOT be stolen even when staleMs=1
writeFileSync(lockPath, JSON.stringify({ pid: process.pid, token: 'live-owner', at: '2020-01-01T00:00:00.000Z' }) + '\n', 'utf8');
const oldTime = new Date(Date.now() - 3_600_000);
utimesSync(lockPath, oldTime, oldTime);
assert.throws(
  () => m.withEvidenceLockSync(() => {}, { lockPath, staleMs: 1, timeoutMs: 80 }),
  /timed out/,
  'must refuse to steal aged lock of live PID'
);
assert.ok(existsSync(lockPath), 'live PID lock file must still exist');
assert.equal(JSON.parse(readFileSync(lockPath, 'utf8')).token, 'live-owner');
rmSync(lockPath, { force: true });

// V2-S5-07: lock owned by dead PID IS reclaimed cleanly
writeFileSync(lockPath, JSON.stringify({ pid: 99999999, token: 'dead-owner', at: '2020-01-01T00:00:00.000Z' }) + '\n', 'utf8');
let ranAfterDead = false;
m.withEvidenceLockSync(() => { ranAfterDead = true; }, { lockPath, timeoutMs: 500 });
assert.equal(ranAfterDead, true, 'dead PID lock must be reclaimed');
assert.ok(!existsSync(lockPath), 'reclaimed lock must be cleaned up on release');

const histPath = join(dir, 'history.jsonl');
for (let i = 0; i < 205; i++) {
  m.appendHistory({ at: `2026-12-16T00:00:00.${String(i).padStart(3, '0')}Z`, codeHash: hash, ok: true, tests: {}, invariants: {}, failed: [], notes: [] }, histPath);
}
const histLines = readFileSync(histPath, 'utf8').trim().split('\n');
assert.equal(histLines.length, 205, 'appendHistory must not drop oldest entries at 200');
assert.equal(JSON.parse(histLines[0]).at, '2026-12-16T00:00:00.000Z');

// S4-22: 3-impl golden cannot report ok when Rust G1 did not pass
const badThree = m.evaluateThreeImplPilot({ pass: true, goldenCount: 57, pyChecked: 57, jsChecked: 57 }, false);
assert.equal(badThree.ok, false);
assert.ok(badThree.detail.includes('rust=fail'));
const okThree = m.evaluateThreeImplPilot({ pass: true, goldenCount: 57, pyChecked: 57, jsChecked: 57 }, true);
assert.equal(okThree.ok, true);
assert.ok(okThree.detail.includes('rust=ok'));

// S4-13: V8 parity fails closed specifically on missing promoted.jsonl for ru-price-normalizer with a real bank
const vstateDir = process.env.VSTATE_DIR;
const promFile = join(vstateDir, 'ru-price-normalizer', 'promoted.jsonl');
rmSync(promFile, { force: true });
const head = JSON.parse(readFileSync(join(vstateDir, 'ru-price-normalizer', 'head.json'), 'utf8'));
const goodSha = head.banks.A.wasm_sha256;
const v8Miss = m.runV8Parity(vstateDir, {
  pilots: {
    'ru-price-normalizer': { good_wasm_sha256: goodSha },
  },
});
assert.equal(v8Miss.pass, false);
assert.ok(
  v8Miss.notes.some((n) => n.includes('expected >= 1 witness-promoted vector')),
  'must fail specifically on missing promoted.jsonl, got: ' + JSON.stringify(v8Miss.notes)
);

// Behavioral tests of canPublishEvidence (refuses CLI error JSON, incomplete/array pilots, mismatched code_hash, lock-wait edit, --quick, midRunEdit)
const validEv = {
  schema: 'specbank.evidence.v1',
  code_hash: hash,
  pilots: {
    'ru-price-normalizer': { gates: {} },
    'ru-text-hygiene': { gates: {} },
    'swm-frame-codec': { gates: {} },
  },
};
const cliErrJson = { ok: false, error_code: 'ERR_TOOLCHAIN_MISSING', detail: 'clang missing' };
assert.equal(m.canPublishEvidence(validEv, { hashBefore: hash, hashLocked: hash, midRunEdit: false, wantQuick: false }), true);
assert.equal(m.canPublishEvidence({ ...validEv, pilots: {} }, { hashBefore: hash, hashLocked: hash, midRunEdit: false, wantQuick: false }), false, 'empty pilots must never publish');
assert.equal(m.canPublishEvidence({ ...validEv, pilots: [] }, { hashBefore: hash, hashLocked: hash, midRunEdit: false, wantQuick: false }), false, 'array pilots must never publish');
assert.equal(m.canPublishEvidence(cliErrJson, { hashBefore: hash, hashLocked: hash, midRunEdit: false, wantQuick: false }), false, 'CLI error JSON must never publish');
assert.equal(m.canPublishEvidence(validEv, { hashBefore: hash, hashLocked: hash, midRunEdit: false, wantQuick: true }), false, '--quick must never publish');
assert.equal(m.canPublishEvidence(validEv, { hashBefore: hash, hashLocked: hash, midRunEdit: true, wantQuick: false }), false, 'midRunEdit must never publish');
assert.equal(m.canPublishEvidence(validEv, { hashBefore: hash, hashLocked: 'fedcba9876543210', midRunEdit: false, wantQuick: false }), false, 'hashLocked drift must never publish');
assert.equal(m.canPublishEvidence({ ...validEv, code_hash: 'fedcba9876543210' }, { hashBefore: hash, hashLocked: hash, midRunEdit: false, wantQuick: false }), false, 'evidence code_hash mismatch must never publish');

// CRLF vs LF normalized codeHash equivalence on repo_copy
const copyDir = process.env.REPO_COPY;
const h1 = m.computeCodeHash(copyDir).codeHash;
const cssPath = join(copyDir, 'web', 'style.css');
const lf = readFileSync(cssPath, 'utf8').replace(/\r\n/g, '\n');
writeFileSync(cssPath, lf.replace(/\n/g, '\r\n'), 'utf8');
const h2 = m.computeCodeHash(copyDir).codeHash;
assert.equal(h1, h2, 'codeHash must be CRLF/LF invariant');
console.log('MJS_GUARDS_OK');
"#;
    let node_out = Command::new("node")
        .args(["--input-type=module", "-e", script])
        .env("VERIFY_MJS_PATH", &verify_path)
        .env("MJS_TMP", &mjs_tmp)
        .env("REPO_COPY", &repo_copy)
        .env("VSTATE_DIR", &vstate)
        .output()
        .expect("run node verify.mjs guards");
    assert!(
        node_out.status.success(),
        "node verify.mjs guards failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&node_out.stdout),
        String::from_utf8_lossy(&node_out.stderr)
    );
    assert!(String::from_utf8_lossy(&node_out.stdout).contains("MJS_GUARDS_OK"));
}

#[test]
fn cli_v2_new_scaffold_and_custom_pilot_lifecycle() {
    let tmp = TempState::new("v2-custom");
    let state = tmp.path().join("state");
    let pdir = tmp.path().join("my-pilots");
    let pdir_s = pdir.to_string_lossy().into_owned();

    // 1) V2-S5-01: `new` MUST require explicit `--dir <pilots-dir>` (never fall back to global `--pilots-dir`)
    let no_dir = run_sb(
        &state,
        &["--pilots-dir", &pdir_s, "new", "demo-missing-dir", "--json"],
    );
    assert_eq!(
        no_dir.code, 2,
        "new without explicit --dir must exit 2; stdout={} stderr={}",
        no_dir.stdout, no_dir.stderr
    );
    assert_eq!(no_dir.json()["error_code"], "ERR_USAGE");
    assert!(!pdir.join("demo-missing-dir").exists());

    // 1b) S3-CLI-23: Refuses scaffolding inside repo pilots/ without --in-repo (using isolated fake repo root!)
    let fake_repo = tmp.path().join("fake-repo");
    let fake_pilots = fake_repo.join("pilots");
    fs::create_dir_all(&fake_pilots).expect("mkdir fake-repo/pilots");
    let mut bad_cmd = Command::new(sb_bin());
    bad_cmd
        .arg("--root")
        .arg(&fake_repo)
        .arg("--state")
        .arg(&state)
        .args(["new", "demo-blocked", "--dir"])
        .arg(&fake_pilots)
        .arg("--json")
        .env("SPECBANK_NO_WRITE_EVIDENCE", "1");
    let bad_in_repo = run_cmd_bounded(
        bad_cmd,
        std::time::Duration::from_secs(30),
        "specbank new --dir fake-repo/pilots",
    );
    assert_eq!(
        bad_in_repo.code, 2,
        "stdout={} stderr={}",
        bad_in_repo.stdout, bad_in_repo.stderr
    );
    assert_eq!(bad_in_repo.json()["error_code"], "ERR_USAGE");
    assert_eq!(
        fs::read_dir(&fake_pilots)
            .expect("read fake pilots")
            .count(),
        0,
        "isolated fake-repo/pilots must remain untouched on refused scaffold"
    );

    // 2) Scaffold working custom pilot in isolated dir
    let scaf = run_sb(
        &state,
        &[
            "new",
            "demo-sum",
            "--dir",
            &pdir_s,
            "--input-kind",
            "bytes",
            "--json",
        ],
    );
    assert_eq!(
        scaf.code, 0,
        "stdout={} stderr={}",
        scaf.stdout, scaf.stderr
    );
    let sj = scaf.json();
    assert_eq!(sj["ok"], true);
    assert_eq!(sj["pilot"], "demo-sum");
    assert_eq!(sj["files"].as_array().map(|a| a.len()), Some(8));
    assert_eq!(sj["oracle_sha256"].as_str().map(|s| s.len()), Some(64));

    // 3) External Python oracle MUST fail closed without --allow-external-oracle
    let no_optin = run_sb(
        &state,
        &[
            "--pilots-dir",
            &pdir_s,
            "init",
            "demo-sum",
            "--from",
            "good",
            "--json",
        ],
    );
    assert_eq!(
        no_optin.code, 2,
        "external oracle without opt-in must exit 2; stdout={} stderr={}",
        no_optin.stdout, no_optin.stderr
    );
    assert_eq!(no_optin.json()["error_code"], "ERR_USAGE");

    // 4) Full custom pilot lifecycle with --allow-external-oracle
    let init = run_sb(
        &state,
        &[
            "--pilots-dir",
            &pdir_s,
            "--allow-external-oracle",
            "--seed",
            "0000000000002468",
            "init",
            "demo-sum",
            "--from",
            "good",
            "--json",
        ],
    );
    assert_eq!(
        init.code, 0,
        "stdout={} stderr={}",
        init.stdout, init.stderr
    );
    assert_eq!(init.json()["head"]["gen"], 1);
    assert_eq!(init.json()["head"]["status"], "HEALTHY");

    let st = run_sb(&state, &["--pilots-dir", &pdir_s, "status", "--json"]);
    assert_eq!(st.code, 0, "stdout={} stderr={}", st.stdout, st.stderr);
    let stj = st.json();
    assert_eq!(stj["pilots"]["demo-sum"]["gen"], 1);
    assert_eq!(
        stj["pilots"]["ru-price-normalizer"]["status"],
        "UNINITIALIZED"
    );

    let flt = run_sb(
        &state,
        &["--pilots-dir", &pdir_s, "fault", "demo-sum", "--json"],
    );
    assert_eq!(flt.code, 0, "stdout={} stderr={}", flt.stdout, flt.stderr);
    assert_eq!(flt.json()["gen"], 2);
    assert_eq!(flt.json()["head"]["status"], "DEGRADED");

    let wit = run_sb(
        &state,
        &[
            "--pilots-dir",
            &pdir_s,
            "--allow-external-oracle",
            "--seed",
            "0000000000002468",
            "witness",
            "demo-sum",
            "--rounds",
            "50",
            "--json",
        ],
    );
    assert_eq!(wit.code, 0, "stdout={} stderr={}", wit.stdout, wit.stderr);
    let wj = wit.json();
    assert_eq!(wj["report"]["clean"], false);
    assert_eq!(wj["report"]["rolled_back"], true);
    assert_eq!(wj["report"]["new_gen"], 3);

    let rb = run_sb(
        &state,
        &["--pilots-dir", &pdir_s, "rollback", "demo-sum", "--json"],
    );
    assert_eq!(rb.code, 0, "stdout={} stderr={}", rb.stdout, rb.stderr);
    assert_eq!(rb.json()["gen"], 4);

    let led = run_sb(
        &state,
        &["--pilots-dir", &pdir_s, "ledger", "demo-sum", "--json"],
    );
    assert_eq!(led.code, 0, "stdout={} stderr={}", led.stdout, led.stderr);
    assert!(led.json()["count"].as_u64().unwrap_or(0) >= 4);

    // 5) --pilots-dir NTFS junction (Windows) or symlink (Unix) rejected fail-closed exit 3
    {
        let junc = tmp.path().join("pilots-junc");
        #[cfg(windows)]
        {
            let st_mk = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junc.to_string_lossy(),
                    &pdir.to_string_lossy(),
                ])
                .status()
                .expect("mklink /J");
            assert!(st_mk.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&pdir, &junc).expect("create symlink");
        }
        let junc_s = junc.to_string_lossy().into_owned();
        let bad_pd = run_sb(&state, &["--pilots-dir", &junc_s, "status", "--json"]);
        let _ = fs::remove_dir(&junc).or_else(|_| fs::remove_file(&junc));
        assert_eq!(
            bad_pd.code, 3,
            "reparse/symlink --pilots-dir must exit 3; stdout={} stderr={}",
            bad_pd.stdout, bad_pd.stderr
        );
        assert_eq!(bad_pd.json()["error_code"], "ERR_REPARSE_POINT");
    }
}

#[test]
fn cli_v2_serve_stdio_binary_ndjson_and_usage() {
    use std::io::Write;

    let tmp = TempState::new("v2-serve");
    let state = tmp.path().join("state");

    // 1) Usage validation
    let no_stdio = run_sb(&state, &["serve", "--json"]);
    assert_eq!(no_stdio.code, 2);
    assert_eq!(no_stdio.json()["error_code"], "ERR_USAGE");

    let both_modes = run_sb(
        &state,
        &["serve", "--stdio", "--binary", "--ndjson", "--json"],
    );
    assert_eq!(both_modes.code, 2);
    assert_eq!(both_modes.json()["error_code"], "ERR_USAGE");

    let with_json = run_sb(&state, &["serve", "--stdio", "--json"]);
    assert_eq!(with_json.code, 2);
    assert_eq!(with_json.json()["error_code"], "ERR_USAGE");

    // 2) Initialize a healthy bank, remove .lock to verify serve stays strictly read-only
    assert_eq!(
        run_sb(
            &state,
            &["init", "ru-price-normalizer", "--from", "good", "--json"]
        )
        .code,
        0
    );
    let lock_file = state.join("ru-price-normalizer/.lock");
    let _ = fs::remove_file(&lock_file);

    #[cfg(windows)]
    let bad_clang = r"C:\definitely-nonexistent-specbank-clang-9999.exe";
    #[cfg(not(windows))]
    let bad_clang = "/definitely-nonexistent-specbank-clang-9999";

    // 3) Read-only --ndjson session with missing SPECBANK_CLANG (must NOT probe clang or create .lock)
    let mut child = Command::new(sb_bin())
        .arg("--root")
        .arg(repo_root())
        .arg("--state")
        .arg(&state)
        .args(["serve", "--stdio", "--ndjson"])
        .env("SPECBANK_CLANG", bad_clang)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn specbank serve --stdio --ndjson");
    {
        let stdin = child.stdin.as_mut().expect("stdin pipe");
        writeln!(stdin, "{{\"id\":\"1\",\"op\":\"hello\",\"abi_ver\":1}}").unwrap();
        writeln!(
            stdin,
            "{{\"id\":\"2\",\"op\":\"status\",\"pilot\":\"ru-price-normalizer\"}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"id\":\"3\",\"op\":\"eval\",\"pilot\":\"ru-price-normalizer\",\"in_utf8\":\"Молоко 100 ₽\"}}"
        )
        .unwrap();
        writeln!(stdin, "{{\"id\":\"4\",\"op\":\"close\"}}").unwrap();
    }
    let out = child.wait_with_output().expect("wait serve ndjson");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid ndjson resp"))
        .collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["rc"], 0);
    assert_eq!(lines[1]["rc"], 0);
    assert_eq!(lines[2]["rc"], 0);
    assert_eq!(lines[2]["meta"]["gen"], "1");
    assert_eq!(lines[3]["rc"], 0);
    assert!(!lock_file.exists(), "serve must not create .lock");

    // 4) Default --binary exits 0 immediately on stdin EOF with zero stray stdout bytes
    let mut bchild = Command::new(sb_bin())
        .arg("--root")
        .arg(repo_root())
        .arg("--state")
        .arg(&state)
        .args(["serve", "--stdio"])
        .env("SPECBANK_CLANG", bad_clang)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn specbank serve --stdio");
    drop(bchild.stdin.take());
    let bout = bchild.wait_with_output().expect("wait serve binary eof");
    assert_eq!(bout.status.code(), Some(0));
    assert!(
        bout.stdout.is_empty(),
        "binary EOF must emit 0 stdout bytes"
    );
}

#[test]
fn cli_v2_ingest_dot_doctor_status_and_ui_dot_inbox() {
    let tmp = TempState::new("v2-inbox");
    let state = tmp.path().join("state");
    let inbox = tmp.path().join("dot-inbox");
    fs::create_dir_all(&inbox).unwrap();
    let inbox_s = inbox.to_string_lossy().into_owned();

    // 1) Init faulty bank and stage incident
    assert_eq!(
        run_sb(
            &state,
            &["init", "ru-price-normalizer", "--from", "faulty", "--json"]
        )
        .code,
        0
    );
    let stg = run_sb(&state, &["stage", "ru-price-normalizer", "--json"]);
    assert_eq!(stg.code, 0, "stdout={} stderr={}", stg.stdout, stg.stderr);
    let binding_str = serde_json::to_string_pretty(&stg.json()["incident"]["binding"]).unwrap();
    let good_c = fs::read_to_string(repo_root().join("pilots/ru-price-normalizer/slot.c")).unwrap();
    let reply_name = "ru-price-normalizer__fix1.md";
    let reply_path = inbox.join(reply_name);
    let reply_body = format!(
        "checked: SPEC.md §6.1\nnot checked: hidden\nassumptions: none\n\n```json\n{{\"binding\": {binding_str}, \"root_cause\": [\"active_slot.c:1\"]}}\n```\n\n```c\n/* SPECBANK_CANDIDATE_BEGIN */\n{good_c}\n/* SPECBANK_CANDIDATE_END */\n```\n\n<!-- END_OF_REPORT -->\n"
    );
    fs::write(&reply_path, reply_body).unwrap();

    // 2) doctor-status MUST be strictly read-only (works with missing clang and creates zero .lock)
    let lock_file = state.join("ru-price-normalizer/.lock");
    let _ = fs::remove_file(&lock_file);
    #[cfg(windows)]
    let bad_clang = r"C:\definitely-nonexistent-specbank-clang-9999.exe";
    #[cfg(not(windows))]
    let bad_clang = "/definitely-nonexistent-specbank-clang-9999";
    let ds = run_sb_env(
        &state,
        &[
            "doctor-status",
            "ru-price-normalizer",
            "--inbox",
            &inbox_s,
            "--json",
        ],
        &[("SPECBANK_CLANG", bad_clang)],
    );
    assert_eq!(ds.code, 0, "stdout={} stderr={}", ds.stdout, ds.stderr);
    let dsj = ds.json();
    assert_eq!(dsj["ok"], true);
    assert_eq!(dsj["inbox_configured"], true);
    assert_eq!(dsj["inbox_files"].as_array().map(|a| a.len()), Some(1));
    assert_eq!(dsj["pilots"][0]["pending_inbox_files"], 1);
    assert!(
        !ds.stdout.contains("SPECBANK_CANDIDATE_BEGIN"),
        "doctor-status must never echo raw Markdown"
    );
    assert!(!lock_file.exists(), "doctor-status must not create .lock");

    // 3) ingest-dot default (--archive-mode keep): heals gen 1 -> 2 and keeps inbox file untouched
    let ing1 = run_sb(
        &state,
        &[
            "ingest-dot",
            "--dir",
            &inbox_s,
            "--pilot",
            "ru-price-normalizer",
            "--json",
        ],
    );
    assert_eq!(
        ing1.code, 0,
        "stdout={} stderr={}",
        ing1.stdout, ing1.stderr
    );
    let ij1 = ing1.json();
    assert_eq!(ij1["count"], 1);
    assert_eq!(ij1["outcomes"][0]["verdict"], "ACCEPTED");
    assert_eq!(ij1["outcomes"][0]["deduplicated"], false);
    assert_eq!(ij1["outcomes"][0]["current_gen"], 2);
    assert!(
        reply_path.is_file(),
        "default archive-mode keep must leave inbox file untouched"
    );

    // 4) Re-running ingest-dot on same file deduplicates by op_id without bumping gen
    let ing2 = run_sb(
        &state,
        &[
            "ingest-dot",
            "--dir",
            &inbox_s,
            "--pilot",
            "ru-price-normalizer",
            "--json",
        ],
    );
    assert_eq!(
        ing2.code, 0,
        "stdout={} stderr={}",
        ing2.stdout, ing2.stderr
    );
    let ij2 = ing2.json();
    assert_eq!(ij2["outcomes"][0]["deduplicated"], true);
    assert_eq!(ij2["outcomes"][0]["current_gen"], 2);

    // 5) --archive-mode move archives processed file safely into processed/<sha12>-<name>
    let ing_mv = run_sb(
        &state,
        &[
            "ingest-dot",
            "--dir",
            &inbox_s,
            "--entry",
            reply_name,
            "--archive-mode",
            "move",
            "--json",
        ],
    );
    assert_eq!(
        ing_mv.code, 0,
        "stdout={} stderr={}",
        ing_mv.stdout, ing_mv.stderr
    );
    let moved_name = ing_mv.json()["outcomes"][0]["moved_to_name"]
        .as_str()
        .expect("moved_to_name")
        .to_string();
    assert!(!reply_path.exists());
    assert!(inbox.join("processed").join(&moved_name).is_file());

    // 6) V2-S5-13: --interval-ms and --max-ticks MUST fail exit 2 without --watch
    let bad_iv = run_sb(
        &state,
        &[
            "ingest-dot",
            "--dir",
            &inbox_s,
            "--interval-ms",
            "20",
            "--json",
        ],
    );
    assert_eq!(
        bad_iv.code, 2,
        "stdout={} stderr={}",
        bad_iv.stdout, bad_iv.stderr
    );
    assert_eq!(bad_iv.json()["error_code"], "ERR_USAGE");

    let bad_mt = run_sb(
        &state,
        &[
            "ingest-dot",
            "--dir",
            &inbox_s,
            "--max-ticks",
            "2",
            "--json",
        ],
    );
    assert_eq!(
        bad_mt.code, 2,
        "stdout={} stderr={}",
        bad_mt.stdout, bad_mt.stderr
    );
    assert_eq!(bad_mt.json()["error_code"], "ERR_USAGE");

    // 6b) --watch --max-ticks exits cleanly
    let wat = run_sb(
        &state,
        &[
            "ingest-dot",
            "--dir",
            &inbox_s,
            "--watch",
            "--interval-ms",
            "20",
            "--max-ticks",
            "2",
            "--json",
        ],
    );
    assert_eq!(wat.code, 0, "stdout={} stderr={}", wat.stdout, wat.stderr);
    assert_eq!(wat.json()["ticks"], 2);

    // 7) `ui --dot-inbox <junction/symlink>` fails closed exit 3 BEFORE binding
    {
        let junc = tmp.path().join("inbox-junc");
        #[cfg(windows)]
        {
            let st_mk = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junc.to_string_lossy(),
                    &inbox.to_string_lossy(),
                ])
                .status()
                .expect("mklink /J");
            assert!(st_mk.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&inbox, &junc).expect("create symlink");
        }
        let junc_s = junc.to_string_lossy().into_owned();
        let bad_ui = run_sb(
            &state,
            &["ui", "--port", "0", "--dot-inbox", &junc_s, "--json"],
        );
        let _ = fs::remove_dir(&junc).or_else(|_| fs::remove_file(&junc));
        assert_eq!(
            bad_ui.code, 3,
            "reparse/symlink --dot-inbox must fail closed exit 3; stdout={} stderr={}",
            bad_ui.stdout, bad_ui.stderr
        );
        assert_eq!(bad_ui.json()["error_code"], "ERR_REPARSE_POINT");
    }
}

#[test]
fn cli_v2_code_hash_lockstep_with_verify_mjs() {
    let tmp = TempState::new("v2-codehash");
    let vstate = tmp.path().join("vstate");
    let v = run_sb(
        &vstate,
        &["--seed", "0000000000001337", "verify", "--quick", "--json"],
    );
    assert_eq!(v.code, 0, "stdout={} stderr={}", v.stdout, v.stderr);
    let vj = v.json();
    let cli_hash = vj["code_hash"].as_str().expect("code_hash").to_string();
    let built_sha = vj["built_source_sha256"]
        .as_str()
        .expect("built_source_sha256")
        .to_string();
    let disk_sha = vj["disk_source_sha256"]
        .as_str()
        .expect("disk_source_sha256")
        .to_string();
    let binary_sha = vj["binary_sha256"]
        .as_str()
        .expect("binary_sha256")
        .to_string();
    assert_eq!(vj["source_tree_present"], true);
    assert_eq!(built_sha.len(), 64);
    assert_eq!(built_sha, disk_sha);
    assert!(built_sha.starts_with(&cli_hash));
    assert_eq!(
        binary_sha,
        specbank::abi::sha256_hex(&fs::read(sb_bin()).expect("read sb_bin")),
        "A-S-06: binary_sha256 must match compiled specbank binary"
    );

    let verify_path = repo_root().join("verify.mjs");
    let script = r#"
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
const m = await import(pathToFileURL(process.env.VERIFY_MJS_PATH).href);
const root = process.env.REPO_ROOT;
const files = m.normativeCodeFiles(root);
assert.ok(files.includes('build.rs'), 'A-S-06: build.rs must be in normativeCodeFiles');
for (const prefix of ['crates/', 'sdk/', 'integrations/', 'custom-pilots/']) {
  assert.ok(files.some((f) => f.startsWith(prefix)), 'missing Phase 2 prefix in normativeCodeFiles: ' + prefix);
}
const { codeHash, fullSha256 } = m.computeCodeHash(root);
assert.equal(codeHash, process.env.CLI_HASH, 'verify.mjs and specbank CLI code_hash drifted');
assert.equal(fullSha256, process.env.CLI_BUILT_SHA, 'A-S-06: verify.mjs fullSha256 must equal built_source_sha256');
const okEv = {
  schema: 'specbank.evidence.v1',
  code_hash: codeHash,
  source_tree_present: true,
  built_source_sha256: fullSha256,
  disk_source_sha256: fullSha256,
  binary_sha256: process.env.CLI_BIN_SHA,
  pilots: { 'ru-price-normalizer': { gates: {} }, 'ru-text-hygiene': { gates: {} }, 'swm-frame-codec': { gates: {} } },
};
assert.equal(
  m.canPublishEvidence(okEv, { hashBefore: codeHash, hashLocked: codeHash, fullHashBefore: fullSha256, fullHashLocked: fullSha256, binarySha256: process.env.CLI_BIN_SHA, midRunEdit: false, wantQuick: false }),
  true,
  'valid provenance evidence must be publishable'
);
assert.equal(
  m.canPublishEvidence({ ...okEv, source_tree_present: false }, { hashBefore: codeHash, hashLocked: codeHash, fullHashBefore: fullSha256, fullHashLocked: fullSha256, binarySha256: process.env.CLI_BIN_SHA, midRunEdit: false, wantQuick: false }),
  false,
  'A-S-06: source_tree_present=false must block publishing'
);
assert.equal(
  m.canPublishEvidence(okEv, { hashBefore: codeHash, hashLocked: codeHash, fullHashBefore: fullSha256, fullHashLocked: '1'.repeat(64), binarySha256: process.env.CLI_BIN_SHA, midRunEdit: false, wantQuick: false }),
  false,
  'A-S-06: fullHashLocked drift must block publishing'
);
assert.equal(
  m.canPublishEvidence({ ...okEv, built_source_sha256: '0'.repeat(64) }, { hashBefore: codeHash, hashLocked: codeHash, fullHashBefore: fullSha256, fullHashLocked: fullSha256, binarySha256: process.env.CLI_BIN_SHA, midRunEdit: false, wantQuick: false }),
  false,
  'A-S-06: mismatched built_source_sha256 must block publishing'
);
assert.equal(
  m.canPublishEvidence({ ...okEv, binary_sha256: 'f'.repeat(64) }, { hashBefore: codeHash, hashLocked: codeHash, fullHashBefore: fullSha256, fullHashLocked: fullSha256, binarySha256: process.env.CLI_BIN_SHA, midRunEdit: false, wantQuick: false }),
  false,
  'A-S-06: mismatched binary_sha256 must block publishing'
);

// V2-S5-03: utf8Cmp matches Rust UTF-8 byte order (non-BMP U+1F380 F0... > BMP U+FF21 EF...), unlike UTF-16 code units
assert.ok(m.utf8Cmp('\u{1F380}', '\u{FF21}') > 0, 'utf8Cmp must sort non-BMP after U+FF21 like Rust UTF-8');
assert.ok('\u{1F380}' < '\u{FF21}', 'JS UTF-16 comparison is inverted for non-BMP vs U+FF21');

// V2-S5-05 & V2-S5-06: red-check parseScriptSuiteOutput (exit, sentinel, duplicates, count mismatch, FAIL/SKIP)
const okPy = m.parseScriptSuiteOutput(
  'tests/sdk_python.py',
  '[PASS] test_a\n[PASS] test_b (1.2 us/item)\nALL PYTHON SDK TESTS PASSED\n',
  /^\[PASS\]\s+([A-Za-z0-9_]+)\b/,
  /^ALL PYTHON SDK TESTS PASSED$/,
  0,
);
assert.equal(okPy.ok, true);
assert.equal(okPy.passedCount, 2);
assert.equal(okPy.failedCount, 0);
assert.equal(okPy.skippedCount, 0);
assert.deepEqual(okPy.results.map((r) => r.title), ['test_a', 'test_b']);

const dupPy = m.parseScriptSuiteOutput(
  'tests/sdk_python.py',
  '[PASS] test_a\n[PASS] test_a\nALL PYTHON SDK TESTS PASSED\n',
  /^\[PASS\]\s+([A-Za-z0-9_]+)\b/,
  /^ALL PYTHON SDK TESTS PASSED$/,
  0,
);
assert.equal(dupPy.ok, false, 'duplicate test names must fail closed');
assert.deepEqual(dupPy.duplicateTitles, ['test_a']);

const badCounts = m.parseScriptSuiteOutput(
  'tests/integrations_test.py',
  'PASS a\nPASS b\nOK: 2/3 integration tests passed\n',
  /^PASS\s+([A-Za-z0-9_]+)\b/,
  /^OK:\s+(\d+)\/(\d+)\s+integration tests passed$/,
  0,
);
assert.equal(badCounts.ok, false, 'OK: 2/3 mismatch must fail closed');
assert.equal(badCounts.sentinelCountsOk, false);

const forgedCount = m.parseScriptSuiteOutput(
  'tests/integrations_test.py',
  'PASS a\nPASS b\nOK: 3/3 integration tests passed\n',
  /^PASS\s+([A-Za-z0-9_]+)\b/,
  /^OK:\s+(\d+)\/(\d+)\s+integration tests passed$/,
  0,
);
assert.equal(forgedCount.ok, false, 'sentinel count != parsed count must fail closed');
assert.equal(forgedCount.sentinelCountsOk, false);

const failAndSkip = m.parseScriptSuiteOutput(
  'tests/integrations_test.py',
  'PASS a\nFAIL b\nSKIP c\nOK: 1/3 integration tests passed\n',
  /^PASS\s+([A-Za-z0-9_]+)\b/,
  /^OK:\s+(\d+)\/(\d+)\s+integration tests passed$/,
  1,
);
assert.equal(failAndSkip.ok, false);
assert.equal(failAndSkip.passedCount, 1);
assert.equal(failAndSkip.failedCount, 1);
assert.equal(failAndSkip.skippedCount, 1);

const okInteg = m.parseScriptSuiteOutput(
  'tests/integrations_test.py',
  'PASS a\nPASS b\nOK: 2/2 integration tests passed\n',
  /^PASS\s+([A-Za-z0-9_]+)\b/,
  /^OK:\s+(\d+)\/(\d+)\s+integration tests passed$/,
  0,
);
assert.equal(okInteg.ok, true);
assert.equal(okInteg.passedCount, 2);

const noSentinel = m.parseScriptSuiteOutput(
  'tests/sdk_python.py',
  '[PASS] test_a\n',
  /^\[PASS\]\s+([A-Za-z0-9_]+)\b/,
  /^ALL PYTHON SDK TESTS PASSED$/,
  0,
);
assert.equal(noSentinel.ok, false, 'missing sentinel must fail closed');

const nonZero = m.parseScriptSuiteOutput(
  'tests/sdk_python.py',
  '[PASS] test_a\nALL PYTHON SDK TESTS PASSED\n',
  /^\[PASS\]\s+([A-Za-z0-9_]+)\b/,
  /^ALL PYTHON SDK TESTS PASSED$/,
  1,
);
assert.equal(nonZero.ok, false, 'non-zero exit must fail closed');

const emptyPass = m.parseScriptSuiteOutput(
  'tests/sdk_python.py',
  'ALL PYTHON SDK TESTS PASSED\n',
  /^\[PASS\]\s+([A-Za-z0-9_]+)\b/,
  /^ALL PYTHON SDK TESTS PASSED$/,
  0,
);
assert.equal(emptyPass.ok, false, '0 parsed tests must fail closed');

// V2-S5-16: red-check bidirectional graph/requirements link enforcement (fails on broken graph, clean on real repo)
const synReq = m.parseRequirementsXml('<requirements><requirement id="R-X" status="accepted"><says>x</says><invariant id="R-X.a" owner="M-A" proof="test">a</invariant></requirement></requirements>');
const badGraph = m.parseGraphXml('<graph><module id="M-A" requirements="R-OTHER" /></graph>');
const synVerif = m.parseVerificationXml('<verification><entry id="V-1"><test file="t.rs" title="t1" requirements="R-X.a" /></entry></verification>');
const badTrace = m.traceGrace(synReq, badGraph, synVerif, [{ file: 't.rs', title: 't1', ok: true, skipped: false }], { byInvariant: {}, verdicts: [], malformed: 0 });
assert.deepEqual(badTrace.missingReverseLinks, ['M-A->R-X'], 'missing reverse link must be caught');

const realReq = m.parseRequirementsXml(readFileSync(join(root, '.grace', 'context', 'requirements.xml'), 'utf8'));
const realGraph = m.parseGraphXml(readFileSync(join(root, '.grace', 'graph', 'index.xml'), 'utf8'));
const realVerif = m.parseVerificationXml(readFileSync(join(root, '.grace', 'verification', 'index.xml'), 'utf8'));
const realTrace = m.traceGrace(realReq, realGraph, realVerif, [], { byInvariant: {}, verdicts: [], malformed: 0 });
assert.deepEqual(realTrace.missingReverseLinks, [], 'real repo graph must have zero missing reverse links');

console.log('LOCKSTEP_OK:' + codeHash);
"#;
    let out = Command::new("node")
        .args(["--input-type=module", "-e", script])
        .env("VERIFY_MJS_PATH", &verify_path)
        .env("REPO_ROOT", repo_root())
        .env("CLI_HASH", &cli_hash)
        .env("CLI_BUILT_SHA", &built_sha)
        .env("CLI_BIN_SHA", &binary_sha)
        .output()
        .expect("run node code_hash lockstep check");
    assert!(
        out.status.success(),
        "code_hash lockstep check failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("LOCKSTEP_OK:"));
}

#[test]
fn cli_v2_find_repo_root_from_external_cwd() {
    let ext_cwd = TempState::new("ext-cwd");
    let mut cmd = Command::new(sb_bin());
    cmd.current_dir(ext_cwd.path())
        .args(["doctor-status", "--json"]);
    let res = run_cmd_bounded(
        cmd,
        std::time::Duration::from_secs(30),
        "doctor-status from external CWD without --root",
    );
    assert_eq!(
        res.code, 0,
        "specbank doctor-status --json must auto-discover repo root from external CWD without --root; stdout={} stderr={}",
        res.stdout, res.stderr
    );
    let j = res.json();
    assert_eq!(j["ok"], true);
    assert!(
        j["pilots"]
            .as_array()
            .map(|a| a.len() >= 3)
            .unwrap_or(false),
        "expected >=3 built-in pilots in doctor-status JSON: {j}"
    );
}

#[test]
fn cli_sb_p1_7_no_cwd_autodiscovery_and_duplicate_root_rejected() {
    let tmp = TempState::new("sb-p1-7");
    let fake_cwd = tmp.path().join("unrelated-rust-proj");
    fs::create_dir_all(fake_cwd.join("pilots")).unwrap();
    fs::write(
        fake_cwd.join("Cargo.toml"),
        "[package]\nname = \"unrelated-game\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let state = tmp.path().join("state");

    // 1) Unrelated Cargo.toml + empty pilots/ in CWD must NEVER poison root discovery:
    //    binary resolves canonical current_exe() ancestor and initializes cleanly.
    let mut init_cmd = Command::new(sb_bin());
    init_cmd
        .current_dir(&fake_cwd)
        .arg("--state")
        .arg(&state)
        .args(["init", "ru-price-normalizer", "--from", "good", "--json"]);
    let init_res = run_cmd_bounded(
        init_cmd,
        std::time::Duration::from_secs(60),
        "init from unrelated Rust project CWD",
    );
    assert_eq!(
        init_res.code, 0,
        "SB-P1-7: unrelated CWD Cargo.toml+pilots/ must not hijack root; stdout={} stderr={}",
        init_res.stdout, init_res.stderr
    );
    assert_eq!(init_res.json()["ok"], true);

    // 2) Duplicate --root rejected with exit 2 ERR_USAGE
    let root = repo_root();
    let mut dup_cmd = Command::new(sb_bin());
    dup_cmd
        .arg("--root")
        .arg(&root)
        .arg("--root")
        .arg(&root)
        .args(["status", "--json"]);
    let dup_res = run_cmd_bounded(
        dup_cmd,
        std::time::Duration::from_secs(30),
        "duplicate --root",
    );
    assert_eq!(
        dup_res.code, 2,
        "SB-P1-7: duplicate --root must exit 2; stdout={} stderr={}",
        dup_res.stdout, dup_res.stderr
    );
    assert_eq!(dup_res.json()["error_code"], "ERR_USAGE");

    // 3) Explicit --root pointing to fake Rust project rejected with exit 2 ERR_USAGE
    let mut bad_root_cmd = Command::new(sb_bin());
    bad_root_cmd
        .arg("--root")
        .arg(&fake_cwd)
        .args(["status", "--json"]);
    let bad_root_res = run_cmd_bounded(
        bad_root_cmd,
        std::time::Duration::from_secs(30),
        "fake --root",
    );
    assert_eq!(
        bad_root_res.code, 2,
        "SB-P1-7: fake --root must fail strict root check exit 2; stdout={} stderr={}",
        bad_root_res.stdout, bad_root_res.stderr
    );
    assert_eq!(bad_root_res.json()["error_code"], "ERR_USAGE");
}

#[test]
fn cli_as06_as12_verify_build_provenance_and_scratch_state_guards() {
    let tmp = TempState::new("as06-as12");
    let root = repo_root();

    // 1) A-S-12: verify refuses non-empty --state dir with exit 2 ERR_USAGE BEFORE touching it
    let non_empty = tmp.path().join("non-empty-state");
    fs::create_dir_all(&non_empty).unwrap();
    let sentinel = non_empty.join("keep.txt");
    fs::write(&sentinel, b"do-not-touch").unwrap();
    let res_ne = run_sb(&non_empty, &["verify", "--quick", "--json"]);
    assert_eq!(
        res_ne.code, 2,
        "A-S-12: non-empty --state must exit 2; stdout={} stderr={}",
        res_ne.stdout, res_ne.stderr
    );
    assert_eq!(res_ne.json()["error_code"], "ERR_USAGE");
    assert_eq!(fs::read(&sentinel).unwrap(), b"do-not-touch");
    assert_eq!(fs::read_dir(&non_empty).unwrap().count(), 1);

    // 2) A-S-12: verify refuses live <root>/state path even when empty/nonexistent
    let live_state = root.join("state");
    let res_live = run_sb(&live_state, &["verify", "--quick", "--json"]);
    assert_eq!(
        res_live.code, 2,
        "A-S-12: <root>/state must exit 2; stdout={} stderr={}",
        res_live.stdout, res_live.stderr
    );
    assert_eq!(res_live.json()["error_code"], "ERR_USAGE");

    // 3) A-S-06: modified normative source on disk mismatches compiled BUILT_SOURCE_SHA256 ->
    //    exit 3 ERR_TAMPERED with BUILD_SOURCE_MISMATCH before running gates or writing evidence.
    let repo_copy = tmp.path().join("stale-repo-copy");
    copy_tree_filtered(&root, &repo_copy);
    let style = repo_copy.join("web/style.css");
    let mut css = fs::read_to_string(&style).expect("read copied style.css");
    css.push_str("\n/* a-s-06-stale-binary-redcheck */\n");
    fs::write(&style, css).expect("mutate copied style.css");
    let fresh_state = tmp.path().join("fresh-vstate");
    let mut stale_cmd = Command::new(sb_bin());
    stale_cmd
        .arg("--root")
        .arg(&repo_copy)
        .arg("--state")
        .arg(&fresh_state)
        .env_remove("SPECBANK_NO_WRITE_EVIDENCE")
        .args(["verify", "--quick", "--json"]);
    let res_stale = run_cmd_bounded(
        stale_cmd,
        std::time::Duration::from_secs(30),
        "verify with stale compiled binary",
    );
    assert_eq!(
        res_stale.code, 3,
        "A-S-06: stale binary vs modified source must exit 3; stdout={} stderr={}",
        res_stale.stdout, res_stale.stderr
    );
    let sj = res_stale.json();
    assert_eq!(sj["error_code"], "ERR_TAMPERED");
    assert!(
        sj["detail"]
            .as_str()
            .unwrap_or("")
            .contains("BUILD_SOURCE_MISMATCH"),
        "A-S-06 detail must contain BUILD_SOURCE_MISMATCH: {sj}"
    );
    assert!(
        !repo_copy.join(".grace/evidence/evidence.json").exists(),
        "A-S-06: stale verify must NEVER write evidence.json"
    );
    assert!(
        !fresh_state.exists(),
        "A-S-06: stale verify must fail before creating scratch state"
    );
}

#[test]
fn cli_as06_verify_installed_archive_bundle_source_tree_present_false() {
    let tmp = TempState::new("as06-installed-archive");
    let root = repo_root();
    let bundle = tmp.path().join("specbank-installed-bundle");
    let exe_name = if cfg!(windows) {
        "specbank.exe"
    } else {
        "specbank"
    };

    // Assemble a binary-only release archive layout (NO Cargo.toml, src/, build.rs, .grace/, etc.).
    fs::create_dir_all(bundle.join("bin")).unwrap();
    fs::create_dir_all(bundle.join("include")).unwrap();
    fs::copy(sb_bin(), bundle.join("bin").join(exe_name)).unwrap();
    fs::copy(
        root.join("include/slot_abi.h"),
        bundle.join("include/slot_abi.h"),
    )
    .unwrap();
    fs::copy(
        root.join("include/specbank_embed.h"),
        bundle.join("include/specbank_embed.h"),
    )
    .unwrap();
    copy_tree_filtered(&root.join("pilots"), &bundle.join("pilots"));
    copy_tree_filtered(&root.join("fixtures"), &bundle.join("fixtures"));
    copy_tree_filtered(&root.join("sdk"), &bundle.join("sdk"));
    fs::copy(root.join("LICENSE"), bundle.join("LICENSE")).unwrap();
    fs::copy(
        root.join("THIRD_PARTY_NOTICES.md"),
        bundle.join("THIRD_PARTY_NOTICES.md"),
    )
    .unwrap();
    fs::copy(root.join("README.md"), bundle.join("README.md")).unwrap();

    let outside_cwd = tmp.path().join("outside-cwd");
    fs::create_dir_all(&outside_cwd).unwrap();
    let vstate = tmp.path().join("verify-state");
    let bundle_bin = bundle.join("bin").join(exe_name);

    // 1) Binary-only release archive passes `verify --quick --json` with source_tree_present=false
    //    and reports authentic built_source_sha256 != disk_source_sha256 without writing .grace/.
    let mut cmd = Command::new(&bundle_bin);
    cmd.current_dir(&outside_cwd)
        .arg("--state")
        .arg(&vstate)
        .env_remove("SPECBANK_NO_WRITE_EVIDENCE")
        .args(["--seed", "0000000000001337", "verify", "--quick", "--json"]);
    let res = run_cmd_bounded(
        cmd,
        std::time::Duration::from_secs(120),
        "installed archive verify --quick",
    );
    assert_eq!(
        res.code, 0,
        "installed release bundle verify --quick must pass; stdout={} stderr={}",
        res.stdout, res.stderr
    );
    let j = res.json();
    assert_eq!(j["verdict"], "PASS");
    assert_eq!(
        j["source_tree_present"], false,
        "installed bundle must explicitly report source_tree_present=false: {j}"
    );
    let built_sha = j["built_source_sha256"]
        .as_str()
        .expect("built_source_sha256");
    let disk_sha = j["disk_source_sha256"]
        .as_str()
        .expect("disk_source_sha256");
    assert_eq!(built_sha.len(), 64);
    assert_eq!(disk_sha.len(), 64);
    assert_ne!(
        built_sha, disk_sha,
        "installed bundle must never fake built_source_sha256 == disk_source_sha256"
    );
    assert_eq!(
        j["binary_sha256"].as_str().unwrap_or(""),
        specbank::abi::sha256_hex(&fs::read(&bundle_bin).expect("read bundle bin"))
    );
    assert!(
        !bundle.join(".grace").exists(),
        "installed bundle verify must never create .grace/"
    );

    // 2) Adding `src/` activates strict A-S-06 source freshness enforcement -> exit 3 BUILD_SOURCE_MISMATCH.
    fs::create_dir_all(bundle.join("src")).unwrap();
    let vstate_src = tmp.path().join("verify-state-src");
    let mut cmd_src = Command::new(&bundle_bin);
    cmd_src
        .current_dir(&outside_cwd)
        .arg("--state")
        .arg(&vstate_src)
        .args(["verify", "--quick", "--json"]);
    let res_src = run_cmd_bounded(
        cmd_src,
        std::time::Duration::from_secs(30),
        "installed archive with src/ triggers BUILD_SOURCE_MISMATCH",
    );
    assert_eq!(
        res_src.code, 3,
        "presence of src/ must strictly enforce A-S-06; stdout={} stderr={}",
        res_src.stdout, res_src.stderr
    );
    assert_eq!(res_src.json()["error_code"], "ERR_TAMPERED");
    assert!(
        res_src.json()["detail"]
            .as_str()
            .unwrap_or("")
            .contains("BUILD_SOURCE_MISMATCH")
    );
    fs::remove_dir_all(bundle.join("src")).unwrap();

    // 3) Adding `Cargo.toml` also activates strict A-S-06 enforcement -> exit 3 BUILD_SOURCE_MISMATCH.
    fs::write(
        bundle.join("Cargo.toml"),
        "[package]\nname = \"specbank\"\nversion = \"0.2.1\"\n",
    )
    .unwrap();
    let vstate_toml = tmp.path().join("verify-state-toml");
    let mut cmd_toml = Command::new(&bundle_bin);
    cmd_toml
        .current_dir(&outside_cwd)
        .arg("--state")
        .arg(&vstate_toml)
        .args(["verify", "--quick", "--json"]);
    let res_toml = run_cmd_bounded(
        cmd_toml,
        std::time::Duration::from_secs(30),
        "installed archive with Cargo.toml triggers BUILD_SOURCE_MISMATCH",
    );
    assert_eq!(
        res_toml.code, 3,
        "presence of Cargo.toml must strictly enforce A-S-06; stdout={} stderr={}",
        res_toml.stdout, res_toml.stderr
    );
    assert_eq!(res_toml.json()["error_code"], "ERR_TAMPERED");
    assert!(
        res_toml.json()["detail"]
            .as_str()
            .unwrap_or("")
            .contains("BUILD_SOURCE_MISMATCH")
    );
}

#[test]
fn cli_as03_heal_returns_lock_pinned_head_matching_receipt() {
    let tmp = TempState::new("as03-heal-head");
    let state = tmp.path().join("state");
    let init = run_sb(
        &state,
        &[
            "--seed",
            "000000000000a503",
            "init",
            "ru-price-normalizer",
            "--from",
            "faulty",
            "--json",
        ],
    );
    assert_eq!(
        init.code, 0,
        "stdout={} stderr={}",
        init.stdout, init.stderr
    );
    let stg = run_sb(&state, &["stage", "ru-price-normalizer", "--json"]);
    assert_eq!(stg.code, 0, "stdout={} stderr={}", stg.stdout, stg.stderr);

    let good_src = repo_root().join("pilots/ru-price-normalizer/slot.c");
    let heal = run_sb(
        &state,
        &[
            "--seed",
            "000000000000a503",
            "heal",
            "ru-price-normalizer",
            "--src",
            good_src.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(
        heal.code, 0,
        "stdout={} stderr={}",
        heal.stdout, heal.stderr
    );
    let hj = heal.json();
    assert_eq!(hj["ok"], true);
    assert_eq!(hj["receipt"]["verdict"], "ACCEPTED");
    let base_gen = hj["receipt"]["binding"]["base_gen"].as_u64().unwrap();
    assert_eq!(
        hj["head"]["gen"].as_u64().unwrap(),
        base_gen + 1,
        "A-S-03: lock-pinned head.gen must equal receipt base_gen + 1"
    );
    let active_pos = hj["head"]["active"].as_str().unwrap();
    assert_eq!(
        hj["head"]["banks"][active_pos]["wasm_sha256"], hj["receipt"]["bank_active_sha256"],
        "A-S-03: lock-pinned head active sha must match committed receipt"
    );
}

#[test]
fn cli_ffi_binary_provenance_guards() {
    let tmp = TempState::new("ffi-prov-guards");
    let verify_path = repo_root().join("verify.mjs");
    let script = r#"
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const m = await import(pathToFileURL(process.env.VERIFY_MJS_PATH).href);
const dir = process.env.PROV_TMP;
const srcA = 'a'.repeat(64);
const srcB = 'b'.repeat(64);
const cliSha = 'c'.repeat(64);
const ffiA = 'd'.repeat(64);
const ffiB = 'e'.repeat(64);

// 1. CLI arg parser accepts valid --expected-ffi-sha256, --ffi-provenance & --expected-target, rejects malformed/duplicates/unknown
const hostTarget = m.detectHostTarget();
assert.ok(typeof hostTarget === 'string' && hostTarget.length > 0 && hostTarget !== 'unknown', `bad hostTarget: ${hostTarget}`);
const wrongTarget = hostTarget === 'aarch64-unknown-linux-gnu'
  ? 'x86_64-pc-windows-msvc'
  : 'aarch64-unknown-linux-gnu';

const okCli = m.parseVerifyCliArgs([
  '--ci',
  '--expected-ffi-sha256', ffiA.toUpperCase(),
  '--ffi-provenance', join(dir, 'p.json'),
  '--expected-target', hostTarget,
]);
assert.equal(okCli.error, null);
assert.equal(okCli.expectedFfiSha256, ffiA);
assert.equal(okCli.expectedTarget, hostTarget);
assert.ok(m.parseVerifyCliArgs(['--ci', '--expected-ffi-sha256', 'not-hex']).error);
assert.ok(m.parseVerifyCliArgs(['--ci', '--expected-ffi-sha256', ffiA, '--expected-ffi-sha256', ffiA]).error);
assert.ok(m.parseVerifyCliArgs(['--ci', '--ffi-provenance', '']).error);
assert.ok(m.parseVerifyCliArgs(['--ci', '--expected-target', 'unknown']).error, 'unknown target must be rejected');
assert.ok(m.parseVerifyCliArgs(['--ci', '--expected-target', 'bad']).error, 'malformed target must be rejected');
assert.ok(m.parseVerifyCliArgs(['--ci', '--expected-target', hostTarget, '--expected-target', hostTarget]).error);

// 2. --ci without explicit binding MUST label FFI provenance `unchecked` and never fabricate expectedSha256
const ciUnchecked = m.verifyFfiProvenance({
  mode: 'ci',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiA,
  builtSha256: null,
  expectedSha256: null,
  provenance: null,
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(ciUnchecked.status, 'unchecked');
assert.equal(ciUnchecked.ok, true);
assert.equal(ciUnchecked.binding, 'none');
assert.equal(ciUnchecked.actualSha256, ffiA);
assert.equal(ciUnchecked.expectedSha256, null);

// 3. --ci with matching --expected-ffi-sha256 verifies cleanly; wrong digest or mid-run swap fails closed
const ciExpOk = m.verifyFfiProvenance({
  mode: 'ci',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiA,
  expectedSha256: ffiA,
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(ciExpOk.status, 'verified');
assert.equal(ciExpOk.ok, true);

const ciExpMismatch = m.verifyFfiProvenance({
  mode: 'ci',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiA,
  expectedSha256: ffiB,
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(ciExpMismatch.status, 'fail');
assert.equal(ciExpMismatch.ok, false);

// 4. --ci with provenance JSON strictly validates schema, sourceSha256, host target, profile, binarySha256, and ffiBinarySha256
const provFile = join(dir, 'prov.json');
writeFileSync(provFile, JSON.stringify({
  schema: m.FFI_PROVENANCE_SCHEMA,
  sourceSha256: srcA,
  target: hostTarget,
  profile: 'release',
  binarySha256: cliSha,
  ffiBinarySha256: ffiA,
}), 'utf8');
const loaded = m.loadFfiProvenanceFile(provFile);
assert.equal(loaded.ok, true, loaded.error || '');

const ciProvOk = m.verifyFfiProvenance({
  mode: 'ci',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiA,
  expectedSha256: ffiA,
  provenance: loaded.provenance,
  expectedTarget: hostTarget,
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(ciProvOk.status, 'verified', JSON.stringify(ciProvOk.notes));
assert.equal(ciProvOk.target, hostTarget);

// Missing schema or bogus schema MUST fail closed in both loadFfiProvenanceFile and verifyFfiProvenance
const noSchemaFile = join(dir, 'prov-no-schema.json');
writeFileSync(noSchemaFile, JSON.stringify({
  sourceSha256: srcA,
  target: hostTarget,
  profile: 'release',
  binarySha256: cliSha,
  ffiBinarySha256: ffiA,
}), 'utf8');
assert.equal(m.loadFfiProvenanceFile(noSchemaFile).ok, false, 'missing schema must fail closed');

const bogusSchemaFile = join(dir, 'prov-bogus-schema.json');
writeFileSync(bogusSchemaFile, JSON.stringify({
  schema: 'bogus.schema.v999',
  sourceSha256: srcA,
  target: hostTarget,
  profile: 'release',
  binarySha256: cliSha,
  ffiBinarySha256: ffiA,
}), 'utf8');
assert.equal(m.loadFfiProvenanceFile(bogusSchemaFile).ok, false, 'bogus schema must fail closed');
const ciBogusSchema = m.verifyFfiProvenance({
  mode: 'ci',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiA,
  provenance: { ...loaded.provenance, schema: 'bogus.schema.v999' },
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(ciBogusSchema.status, 'fail');
assert.equal(ciBogusSchema.ok, false);

// Target "unknown" and cross-OS/arch target mismatches MUST fail closed
const unknownTargetFile = join(dir, 'prov-unknown-target.json');
writeFileSync(unknownTargetFile, JSON.stringify({
  schema: m.FFI_PROVENANCE_SCHEMA,
  sourceSha256: srcA,
  target: 'unknown',
  profile: 'release',
  binarySha256: cliSha,
  ffiBinarySha256: ffiA,
}), 'utf8');
assert.equal(m.loadFfiProvenanceFile(unknownTargetFile).ok, false, 'unknown target must fail closed');

const ciCrossTargetDefault = m.verifyFfiProvenance({
  mode: 'ci',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiA,
  provenance: { ...loaded.provenance, target: wrongTarget },
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(ciCrossTargetDefault.status, 'fail', 'cross-OS/arch target must fail against default hostTarget');
assert.ok(ciCrossTargetDefault.notes.some((n) => n.includes('target mismatch')));

const ciCrossTargetSynthetic = m.verifyFfiProvenance({
  mode: 'ci',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiA,
  provenance: { ...loaded.provenance, target: 'aarch64-unknown-linux-gnu' },
  hostTarget: 'x86_64-pc-windows-msvc',
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(ciCrossTargetSynthetic.status, 'fail');
assert.ok(ciCrossTargetSynthetic.notes.some((n) => n.includes('target mismatch')));

const ciBadExpectedTarget = m.verifyFfiProvenance({
  mode: 'ci',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiA,
  expectedTarget: wrongTarget,
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(ciBadExpectedTarget.status, 'fail', '--expected-target disagreeing with host must fail closed');

// Producer sourceSha256 mismatch MUST fail even when DLL bytes match
const ciProvSrcBad = m.verifyFfiProvenance({
  mode: 'ci',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiA,
  provenance: { ...loaded.provenance, sourceSha256: srcB },
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(ciProvSrcBad.status, 'fail');
assert.equal(ciProvSrcBad.ok, false);

// Conflicting --expected-ffi-sha256 vs provenance.ffiBinarySha256 MUST fail
const ciProvConflict = m.verifyFfiProvenance({
  mode: 'ci',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiA,
  expectedSha256: ffiB,
  provenance: loaded.provenance,
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(ciProvConflict.status, 'fail');

// 5. Local mode: matching built->locked passes; mid-run DLL swap blocks both verifyFfiProvenance & canPublishEvidence
const localOk = m.verifyFfiProvenance({
  mode: 'local',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiA,
  builtSha256: ffiA,
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(localOk.status, 'verified');

const localDrift = m.verifyFfiProvenance({
  mode: 'local',
  actualBeforeSha256: ffiA,
  actualAfterSha256: ffiB,
  builtSha256: ffiA,
  fullSourceSha256Before: srcA,
  fullSourceSha256After: srcA,
  cliBinarySha256: cliSha,
});
assert.equal(localDrift.status, 'fail');

const okEv = {
  schema: 'specbank.evidence.v1',
  code_hash: srcA.slice(0, 16),
  source_tree_present: true,
  built_source_sha256: srcA,
  disk_source_sha256: srcA,
  binary_sha256: cliSha,
  pilots: { 'ru-price-normalizer': { gates: {} }, 'ru-text-hygiene': { gates: {} }, 'swm-frame-codec': { gates: {} } },
};
assert.equal(m.canPublishEvidence(okEv, {
  hashBefore: srcA.slice(0, 16),
  hashLocked: srcA.slice(0, 16),
  fullHashBefore: srcA,
  fullHashLocked: srcA,
  binarySha256: cliSha,
  ffiBinarySha256Before: ffiA,
  ffiBinarySha256Locked: ffiA,
  ffiProvenanceOk: true,
  midRunEdit: false,
  wantQuick: false,
}), true);
assert.equal(m.canPublishEvidence(okEv, {
  hashBefore: srcA.slice(0, 16),
  hashLocked: srcA.slice(0, 16),
  fullHashBefore: srcA,
  fullHashLocked: srcA,
  binarySha256: cliSha,
  ffiBinarySha256Before: ffiA,
  ffiBinarySha256Locked: ffiB,
  ffiProvenanceOk: true,
  midRunEdit: false,
  wantQuick: false,
}), false, 'FFI library drift before publication must block canPublishEvidence');

console.log('FFI_PROVENANCE_GUARDS_OK');
"#;
    let out = Command::new("node")
        .args(["--input-type=module", "-e", script])
        .env("VERIFY_MJS_PATH", &verify_path)
        .env("PROV_TMP", tmp.path())
        .output()
        .expect("run node ffi provenance guards");
    assert!(
        out.status.success(),
        "ffi provenance guards failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("FFI_PROVENANCE_GUARDS_OK"));
}

#[test]
fn cli_verify_ci_separates_mapped_and_verified_requirements() {
    let verify_path = repo_root().join("verify.mjs");
    let script = r#"
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const m = await import(pathToFileURL(process.env.VERIFY_MJS_PATH).href);
const root = dirname(process.env.VERIFY_MJS_PATH);

const reqParsed = m.parseRequirementsXml(readFileSync(join(root, '.grace/context/requirements.xml'), 'utf8'));
const graphParsed = m.parseGraphXml(readFileSync(join(root, '.grace/graph/index.xml'), 'utf8'));
const verifParsed = m.parseVerificationXml(readFileSync(join(root, '.grace/verification/index.xml'), 'utf8'));
const hash = '0123456789abcdef';
const ts = '2026-12-18T22:00:00.000Z';
const runtimeText = [
  m.formatRuntimeVerdict(ts, 'R-DIFF.v8-parity', true, 'pilots=3/3', hash),
  m.formatRuntimeVerdict(ts, 'R-EVIDENCE.runtime-log', true, 'mode=ci verdict=PASS', hash),
].join('\n') + '\n';
const runtimeParsed = m.parseRuntimeLog(runtimeText, hash);

// --ci static trace MUST report mapped and verified separately in requirements[]
const ciTrace = m.traceGraceStatic(reqParsed, graphParsed, verifParsed, runtimeParsed, { requireUiLog: false });
const ciRows = m.summarizeRequirementRows(ciTrace.reqStates);

const rAbi = ciRows.find((r) => r.id === 'R-ABI');
assert.ok(rAbi, 'R-ABI must exist');
assert.equal(rAbi.state, 'mapped');
assert.ok(rAbi.mapped >= 1 && rAbi.mapped === rAbi.total, `expected mapped-only R-ABI, got ${JSON.stringify(rAbi)}`);
assert.equal(rAbi.verified, 0, `mapped-only R-ABI MUST have verified === 0, got ${JSON.stringify(rAbi)}`);

const rDiff = ciRows.find((r) => r.id === 'R-DIFF');
assert.ok(rDiff, 'R-DIFF must exist');
assert.equal(rDiff.verified, 1, `R-DIFF has 1 log-verified invariant (v8-parity), got ${JSON.stringify(rDiff)}`);
assert.equal(rDiff.mapped, 3, `R-DIFF has 3 test-mapped invariants, got ${JSON.stringify(rDiff)}`);
assert.equal(rDiff.total, 4);

const sumVerified = ciRows.reduce((acc, r) => acc + r.verified, 0);
const sumMapped = ciRows.reduce((acc, r) => acc + r.mapped, 0);
assert.equal(sumVerified, ciTrace.invCounts.verified, 'sum(requirements[].verified) must equal invariants.verified');
assert.equal(sumMapped, ciTrace.invCounts.mapped, 'sum(requirements[].mapped) must equal invariants.mapped');

// Normal mode trace MUST also emit mapped === 0 alongside verified counts
const normalRows = m.summarizeRequirementRows([
  {
    id: 'R-SYNTH',
    status: 'accepted',
    state: 'verified',
    invariants: [{ state: 'verified' }, { state: 'verified' }],
  },
]);
assert.deepEqual(normalRows, [{ id: 'R-SYNTH', status: 'accepted', state: 'verified', verified: 2, mapped: 0, total: 2 }]);
console.log('CI_MAPPED_VERIFIED_SEPARATION_OK');
"#;
    let out = Command::new("node")
        .args(["--input-type=module", "-e", script])
        .env("VERIFY_MJS_PATH", &verify_path)
        .output()
        .expect("run node ci mapped/verified check");
    assert!(
        out.status.success(),
        "ci mapped/verified check failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("CI_MAPPED_VERIFIED_SEPARATION_OK"));
}

#[test]
fn cli_verify_rejects_shrunk_evil_fixtures_and_builtin_mutants() {
    let tmp = TempState::new("verify-shrinkage");
    let root = repo_root();
    let bundle = tmp.path().join("specbank-bundle");
    let exe_name = if cfg!(windows) {
        "specbank.exe"
    } else {
        "specbank"
    };

    fs::create_dir_all(bundle.join("bin")).unwrap();
    fs::create_dir_all(bundle.join("include")).unwrap();
    fs::copy(sb_bin(), bundle.join("bin").join(exe_name)).unwrap();
    fs::copy(
        root.join("include/slot_abi.h"),
        bundle.join("include/slot_abi.h"),
    )
    .unwrap();
    fs::copy(
        root.join("include/specbank_embed.h"),
        bundle.join("include/specbank_embed.h"),
    )
    .unwrap();
    copy_tree_filtered(&root.join("pilots"), &bundle.join("pilots"));
    copy_tree_filtered(&root.join("fixtures"), &bundle.join("fixtures"));
    copy_tree_filtered(&root.join("sdk"), &bundle.join("sdk"));

    let outside_cwd = tmp.path().join("outside-cwd");
    fs::create_dir_all(&outside_cwd).unwrap();
    let bundle_bin = bundle.join("bin").join(exe_name);

    // 1) Delete 1 required evil fixture -> `specbank verify --quick --json` MUST fail closed (exit 3, ERR_TAMPERED)
    let mem_grow = bundle.join("fixtures/evil/mem_grow.wat");
    let saved_mem_grow = fs::read(&mem_grow).unwrap();
    fs::remove_file(&mem_grow).unwrap();
    let mut cmd_evil = Command::new(&bundle_bin);
    cmd_evil
        .current_dir(&outside_cwd)
        .arg("--state")
        .arg(tmp.path().join("state-missing-evil"))
        .env_remove("SPECBANK_NO_WRITE_EVIDENCE")
        .args(["--seed", "0000000000001337", "verify", "--quick", "--json"]);
    let res_evil = run_cmd_bounded(
        cmd_evil,
        std::time::Duration::from_secs(120),
        "verify --quick missing required evil fixture",
    );
    assert_eq!(
        res_evil.code, 3,
        "missing required evil fixture must exit 3; stdout={} stderr={}",
        res_evil.stdout, res_evil.stderr
    );
    let je = res_evil.json();
    assert_eq!(je["error_code"], "ERR_TAMPERED");
    assert!(
        je["detail"].as_str().unwrap_or("").contains("mem_grow.wat"),
        "detail must mention missing fixture mem_grow.wat: {je}"
    );
    fs::write(&mem_grow, &saved_mem_grow).unwrap();

    // 2) Delete 1 required built-in mutant (m2.c) -> `specbank verify --quick --json` MUST fail closed (exit 3, ERR_TAMPERED)
    let m2 = bundle.join("pilots/ru-price-normalizer/mutants/m2.c");
    fs::remove_file(&m2).unwrap();
    let mut cmd_mut = Command::new(&bundle_bin);
    cmd_mut
        .current_dir(&outside_cwd)
        .arg("--state")
        .arg(tmp.path().join("state-missing-mutant"))
        .env_remove("SPECBANK_NO_WRITE_EVIDENCE")
        .args(["--seed", "0000000000001337", "verify", "--quick", "--json"]);
    let res_mut = run_cmd_bounded(
        cmd_mut,
        std::time::Duration::from_secs(120),
        "verify --quick missing required built-in mutant",
    );
    assert_eq!(
        res_mut.code, 3,
        "missing required built-in mutant m2.c must exit 3; stdout={} stderr={}",
        res_mut.stdout, res_mut.stderr
    );
    let jm = res_mut.json();
    assert_eq!(jm["error_code"], "ERR_TAMPERED");
    assert!(
        jm["detail"].as_str().unwrap_or("").contains("m2.c"),
        "detail must mention missing mutant m2.c: {jm}"
    );
}
