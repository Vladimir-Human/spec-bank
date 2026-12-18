// START_MODULE_CONTRACT
// PURPOSE: Hand-written zero-clap CLI entrypoint for SpecBank implementing all v1 (§7.1) and v2
//   subcommands (`serve`, `new`, `ingest-dot`, `doctor-status`, `ui --dot-inbox`), global
//   `--pilots-dir` / `--allow-external-oracle`, `PilotKey` dispatch, exact exit codes (0..5),
//   --json output, --seed determinism, UNSAT persistence, auto-staging, and `specbank verify`.
// SCOPE: CLI argument parsing, workspace root discovery, seed generation, command dispatch,
//   JSON/text rendering, normalized-LF code_hash calculation (lockstep with verify.mjs), and
//   exit code mapping.
// DEPENDS: specbank::{abi, audit, bank, bench, compiler, custom, doctor, error, exec, fsx, inbox,
//   ledger, oracle, pilot, schema, serve, ui, witness}; serde_json; sha2; std.
// LINKS: M-CLI; M-ERROR; M-ABI; M-EXEC; M-AUDIT; M-COMPILER; M-FSX; M-LEDGER; M-BANK; M-SCHEMA;
//   M-ORACLE; M-DOCTOR; M-WITNESS; M-PILOT; M-REFERENCE; M-LAWS; M-BENCH; M-UI; M-CUSTOM;
//   M-INBOX; M-SERVE; M-RUNTIME; R-FAILCLOSED.exit3; R-LEDGER.torn-tail-fail-closed;
//   R-DIFF.mutants-killed; R-EVIDENCE.code-hash-bound; R-EVIDENCE.runtime-log;
//   R-CUSTOM.slug-and-isolation; R-CUSTOM.oracle-opt-in-contained; R-INBOX.idempotent-ingest;
//   R-INBOX.readonly-status; DF-BUILD; DF-HEAL; DF-STAGE; DF-WITNESS; DF-EVAL; DF-LOAD;
//   DF-ATTACK; DF-BENCH; DF-EVIDENCE; DF-UI.
// KEYWORDS: specbank CLI, exit codes, hand-written parser, verify, serve, new, ingest-dot,
//   doctor-status, pilots-dir, allow-external-oracle, code_hash.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// GlobalOpts, Command: Parsed CLI arguments and subcommand AST (v1 + v2; duplicate --root rejected).
// parse_args: Hand-written argument parser accepting global flags before or after the subcommand.
// find_repo_root, is_specbank_root, parse_seed_hex, random_seed_u64: Strict exe-only root discovery (SB-P1-7) & seeds.
// has_source_tree, compute_code_hash_full, compute_code_hash, compute_current_exe_sha256, validate_verify_scratch_state: Build provenance & scratch-state guards (A-S-06, A-S-12).
// cmd_status..cmd_verify: Subcommand handlers supporting built-in PilotId and custom PilotKey (A-S-03 lock-pinned heal head).
// cmd_new, cmd_ingest_dot, cmd_doctor_status: Phase 2 scaffold, Dot inbox ingest/watch, read-only status.
// main: Top-level entry point with --json and human-readable error/output formatting.
// END_MODULE_MAP

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcCommand, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use specbank::abi;
use specbank::bank::{self, Bank, BankCore, Ctx};
use specbank::bench;
use specbank::compiler;
use specbank::custom::{self, InputKind, OraclePolicy, PilotKey, ScaffoldOpts};
use specbank::doctor::{self, Candidate};
use specbank::error::{ErrCode, SbError, SbResult};
use specbank::exec::{ENGINE_ID, Outcome, Slot};
use specbank::fsx;
use specbank::inbox::{self, ArchiveMode, IngestOpts, WatchOpts};
use specbank::ledger;
use specbank::oracle;
use specbank::pilot::{self, PilotId};
use specbank::runtime::{SB_FLAG_ALLOW_DEGRADED, SB_FLAG_NO_CANARY, SB_FLAG_WARM, SlotRuntime};
use specbank::schema::{
    Actor, EVIDENCE_SCHEMA, EvFeqW, EvG1, EvG2, EvG3, EvG4, EvGates, Evidence, EvidenceToolchain,
    GateMark, GateMarks, Incident, MAX_ATTEMPTS, MutantKill, NegativeProof, PassFlag,
    PilotEvidence, SecurityTest, Verdict, now_utc,
};
use specbank::serve::{self, ServeMode, ServeOpts};
use specbank::ui;
use specbank::witness;

// START_BLOCK_CLI_TYPES
#[derive(Debug, Clone)]
struct GlobalOpts {
    root: Option<PathBuf>,
    state: Option<PathBuf>,
    pilots_dir: Option<PathBuf>,
    allow_external_oracle: bool,
    json: bool,
    seed: Option<u64>,
}

#[derive(Debug, Clone)]
enum Command {
    Help,
    Version,
    Status {
        pilot: Option<String>,
    },
    Eval {
        pilot: String,
        input: Vec<u8>,
        warm: bool,
        allow_degraded: bool,
        no_canary: bool,
    },
    Init {
        pilot: String,
        from_good: bool,
    },
    Build {
        pilot: String,
        src: PathBuf,
    },
    Fault {
        pilot: String,
    },
    Attack {
        pilot: String,
        kind: String,
    },
    Stage {
        pilot: String,
        retry_from: Option<PathBuf>,
    },
    Heal {
        pilot: String,
        from_dot: Option<PathBuf>,
        src: Option<PathBuf>,
        incident: Option<PathBuf>,
    },
    Witness {
        pilot: String,
        rounds: u32,
    },
    Rollback {
        pilot: String,
    },
    Ledger {
        pilot: String,
        since: Option<u64>,
        repair_torn_tail: bool,
    },
    Bench {
        pilot: String,
        full: bool,
        mb: u32,
    },
    Ui {
        port: u16,
        dot_inbox: Option<PathBuf>,
    },
    Serve {
        mode: ServeMode,
    },
    New {
        slug: String,
        dir: PathBuf,
        input_kind: InputKind,
        in_repo: bool,
    },
    IngestDot {
        dir: PathBuf,
        pilot: Option<String>,
        entry: Option<String>,
        with_witness: bool,
        witness_rounds: u32,
        archive_mode: ArchiveMode,
        watch: bool,
        interval_ms: u64,
        max_ticks: Option<u64>,
    },
    DoctorStatus {
        pilot: Option<String>,
        inbox: Option<PathBuf>,
    },
    Verify {
        quick: bool,
    },
}

struct CmdOutput {
    exit_code: u8,
    json: Value,
    text: String,
}
// END_BLOCK_CLI_TYPES

// START_BLOCK_CLI_PARSER
fn usage_text() -> &'static str {
    "Usage: specbank [--root <repo>] [--state <dir>] [--pilots-dir <dir>] [--allow-external-oracle] [--json] [--seed <hex16>] <command>\n\
Options:\n\
  -V, --version                  Print specbank version\n\
  -h, --help                     Print this help message\n\
Commands:\n\
  status [<pilot>]\n\
  eval <pilot> (--utf8 <text> | --hex <hex>) [--warm] [--allow-degraded] [--no-canary]\n\
  init <pilot> [--from good|faulty]\n\
  build <pilot> --src <file>\n\
  fault <pilot>\n\
  attack <pilot> <kind>\n\
  stage <pilot> [--retry-from <receipt.json>]\n\
  heal <pilot> (--from-dot <reply.md> | --src <slot.c>) [--incident <incident.json>]\n\
  witness <pilot> [--rounds N]\n\
  rollback <pilot>\n\
  ledger <pilot> [--since N] [--repair-torn-tail]\n\
  bench <pilot> [--quick|--full] [--mb N]\n\
  ui [--port 7317|0] [--dot-inbox <dir>]\n\
  serve --stdio [--binary|--ndjson]\n\
  new <slug> --dir <pilots-dir> [--input-kind utf8|bytes] [--in-repo]\n\
  ingest-dot --dir <inbox> [--pilot <p>] [--entry <name> | --watch [--interval-ms N] [--max-ticks N]] [--with-witness] [--witness-rounds 200] [--archive-mode keep|move]\n\
  doctor-status [<pilot>] [--inbox <dir>]\n\
  verify [--quick]\n"
}

fn parse_seed_hex(raw: &str) -> SbResult<u64> {
    let trimmed = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 16 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            format!("invalid --seed '{raw}': expected 1..=16 hex digits"),
        ));
    }
    u64::from_str_radix(trimmed, 16)
        .map_err(|e| SbError::new(ErrCode::ErrUsage, format!("invalid --seed '{raw}': {e}")))
}

fn random_seed_u64() -> u64 {
    fsx::random_u64()
}

fn parse_pilot_key(raw: &str, pilots_dir: Option<&Path>) -> SbResult<PilotKey> {
    PilotKey::parse(raw, pilots_dir)
}

fn next_val(args: &[String], i: &mut usize, flag: &str) -> SbResult<String> {
    *i += 1;
    let val = args
        .get(*i)
        .ok_or_else(|| SbError::new(ErrCode::ErrUsage, format!("missing value for {flag}")))?;
    if val.is_empty() || val.starts_with('-') {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            format!(
                "missing value for {flag} (got '{val}'; pass './{val}' for dash-prefixed paths)"
            ),
        ));
    }
    Ok(val.clone())
}

fn is_freeform_value_flag(tok: &str) -> bool {
    matches!(tok, "--utf8" | "--hex")
}

fn has_json_flag_os(raw_os: &[std::ffi::OsString]) -> bool {
    let mut i = 0usize;
    let mut seen_cmd = false;
    while i < raw_os.len() {
        let Some(s) = raw_os[i].to_str() else {
            i += 1;
            continue;
        };
        if s == "--json" {
            return true;
        }
        if matches!(s, "--root" | "--state" | "--pilots-dir" | "--seed") {
            if raw_os
                .get(i + 1)
                .is_some_and(|v| !v.to_str().is_some_and(|vs| vs.starts_with('-')))
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if seen_cmd && is_freeform_value_flag(s) {
            i += 2;
            continue;
        }
        if !seen_cmd && !s.starts_with('-') {
            seen_cmd = true;
        }
        i += 1;
    }
    false
}

fn next_val_os(
    args: &[std::ffi::OsString],
    i: &mut usize,
    flag: &str,
) -> SbResult<std::ffi::OsString> {
    *i += 1;
    let val = args
        .get(*i)
        .ok_or_else(|| SbError::new(ErrCode::ErrUsage, format!("missing value for {flag}")))?;
    if val.is_empty() || val.to_str().is_some_and(|s| s.starts_with('-')) {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            format!(
                "missing value for {flag} (got '{}'; pass './...' for dash-prefixed paths)",
                val.to_string_lossy()
            ),
        ));
    }
    Ok(val.clone())
}

fn require_utf8_arg(raw: &std::ffi::OsString, context: &str) -> SbResult<String> {
    raw.clone().into_string().map_err(|_| {
        SbError::new(
            ErrCode::ErrUsage,
            format!("{context} contains invalid UTF-8"),
        )
    })
}

fn parse_args_os(args: &[std::ffi::OsString]) -> SbResult<(GlobalOpts, Command)> {
    let mut globals = GlobalOpts {
        root: None,
        state: None,
        pilots_dir: None,
        allow_external_oracle: false,
        json: false,
        seed: None,
    };
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let s = match args[i].to_str() {
            Some(v) => v,
            None => {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "CLI argument contains invalid UTF-8 (only --root/--state/--pilots-dir accept non-UTF-8 OS paths)",
                ));
            }
        };
        match s {
            "--root" => {
                let val = PathBuf::from(next_val_os(args, &mut i, "--root")?);
                if globals.root.is_some() {
                    return Err(SbError::new(
                        ErrCode::ErrUsage,
                        "duplicate --root option is not allowed",
                    ));
                }
                globals.root = Some(val);
            }
            "--state" => globals.state = Some(PathBuf::from(next_val_os(args, &mut i, "--state")?)),
            "--pilots-dir" => {
                globals.pilots_dir = Some(PathBuf::from(next_val_os(args, &mut i, "--pilots-dir")?))
            }
            "--allow-external-oracle" => globals.allow_external_oracle = true,
            "--json" => globals.json = true,
            "--seed" => {
                let raw_seed = next_val_os(args, &mut i, "--seed")?;
                let seed_str = require_utf8_arg(&raw_seed, "--seed")?;
                globals.seed = Some(parse_seed_hex(&seed_str)?);
            }
            "-h" | "--help" => {
                globals.json = globals.json || has_json_flag_os(args);
                return Ok((globals, Command::Help));
            }
            "-V" | "--version" => {
                globals.json = globals.json || has_json_flag_os(args);
                return Ok((globals, Command::Version));
            }
            _ => {
                if !rest.is_empty() && is_freeform_value_flag(s) {
                    rest.push(s.to_string());
                    if i + 1 < args.len() {
                        i += 1;
                        rest.push(require_utf8_arg(&args[i], s)?);
                    }
                } else {
                    rest.push(s.to_string());
                }
            }
        }
        i += 1;
    }

    if rest.is_empty() {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            "missing command (try --help)",
        ));
    }

    let cmd = rest[0].as_str();
    let sub = &rest[1..];
    let parsed = match cmd {
        "status" => {
            if sub.len() > 1 {
                return Err(SbError::new(ErrCode::ErrUsage, "usage: status [<pilot>]"));
            }
            Command::Status {
                pilot: sub.first().cloned(),
            }
        }
        "eval" => {
            if sub.is_empty() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "usage: eval <pilot> (--utf8 <text> | --hex <hex>) [--warm] [--allow-degraded] [--no-canary]",
                ));
            }
            let pilot = sub[0].clone();
            let mut input_utf8: Option<String> = None;
            let mut input_hex: Option<String> = None;
            let mut warm = false;
            let mut allow_degraded = false;
            let mut no_canary = false;
            let mut j = 1;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--utf8" => {
                        j += 1;
                        let v = sub.get(j).ok_or_else(|| {
                            SbError::new(ErrCode::ErrUsage, "missing value for --utf8")
                        })?;
                        input_utf8 = Some(v.clone());
                    }
                    "--hex" => {
                        j += 1;
                        let v = sub.get(j).ok_or_else(|| {
                            SbError::new(ErrCode::ErrUsage, "missing value for --hex")
                        })?;
                        input_hex = Some(v.clone());
                    }
                    "--warm" => warm = true,
                    "--allow-degraded" => allow_degraded = true,
                    "--no-canary" => no_canary = true,
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown eval arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            let input = match (input_utf8, input_hex) {
                (Some(_), Some(_)) => {
                    return Err(SbError::new(
                        ErrCode::ErrUsage,
                        "eval: pass either --utf8 or --hex, not both",
                    ));
                }
                (Some(s), None) => s.into_bytes(),
                (None, Some(h)) => pilot::hex_decode(&h)?,
                (None, None) => {
                    return Err(SbError::new(
                        ErrCode::ErrUsage,
                        "usage: eval <pilot> (--utf8 <text> | --hex <hex>) [--warm] [--allow-degraded] [--no-canary]",
                    ));
                }
            };
            Command::Eval {
                pilot,
                input,
                warm,
                allow_degraded,
                no_canary,
            }
        }
        "init" => {
            if sub.is_empty() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "usage: init <pilot> [--from good|faulty]",
                ));
            }
            let pilot = sub[0].clone();
            let mut from_good = true;
            let mut j = 1;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--from" => {
                        let v = next_val(sub, &mut j, "--from")?;
                        match v.as_str() {
                            "good" => from_good = true,
                            "faulty" => from_good = false,
                            _ => {
                                return Err(SbError::new(
                                    ErrCode::ErrUsage,
                                    format!("invalid --from '{v}': expected good|faulty"),
                                ));
                            }
                        }
                    }
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown init arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            Command::Init { pilot, from_good }
        }
        "build" => {
            if sub.is_empty() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "usage: build <pilot> --src <file>",
                ));
            }
            let pilot = sub[0].clone();
            let mut src = None;
            let mut j = 1;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--src" => src = Some(PathBuf::from(next_val(sub, &mut j, "--src")?)),
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown build arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            let src =
                src.ok_or_else(|| SbError::new(ErrCode::ErrUsage, "build requires --src <file>"))?;
            Command::Build { pilot, src }
        }
        "fault" => {
            if sub.len() != 1 {
                return Err(SbError::new(ErrCode::ErrUsage, "usage: fault <pilot>"));
            }
            Command::Fault {
                pilot: sub[0].clone(),
            }
        }
        "attack" => {
            if sub.len() != 2 {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "usage: attack <pilot> <kind>",
                ));
            }
            Command::Attack {
                pilot: sub[0].clone(),
                kind: sub[1].clone(),
            }
        }
        "stage" => {
            if sub.is_empty() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "usage: stage <pilot> [--retry-from <receipt.json>]",
                ));
            }
            let pilot = sub[0].clone();
            let mut retry_from = None;
            let mut j = 1;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--retry-from" => {
                        retry_from = Some(PathBuf::from(next_val(sub, &mut j, "--retry-from")?))
                    }
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown stage arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            Command::Stage { pilot, retry_from }
        }
        "heal" => {
            if sub.is_empty() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "usage: heal <pilot> (--from-dot <reply.md> | --src <slot.c>) [--incident <incident.json>]",
                ));
            }
            let pilot = sub[0].clone();
            let mut from_dot = None;
            let mut src = None;
            let mut incident = None;
            let mut j = 1;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--from-dot" => {
                        from_dot = Some(PathBuf::from(next_val(sub, &mut j, "--from-dot")?))
                    }
                    "--src" => src = Some(PathBuf::from(next_val(sub, &mut j, "--src")?)),
                    "--incident" => {
                        incident = Some(PathBuf::from(next_val(sub, &mut j, "--incident")?))
                    }
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown heal arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            if from_dot.is_some() == src.is_some() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "heal requires exactly one of --from-dot <reply.md> or --src <slot.c>",
                ));
            }
            Command::Heal {
                pilot,
                from_dot,
                src,
                incident,
            }
        }
        "witness" => {
            if sub.is_empty() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "usage: witness <pilot> [--rounds N]",
                ));
            }
            let pilot = sub[0].clone();
            let mut rounds: u32 = 2000;
            let mut j = 1;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--rounds" => {
                        let v = next_val(sub, &mut j, "--rounds")?;
                        rounds = v.parse::<u32>().map_err(|e| {
                            SbError::new(ErrCode::ErrUsage, format!("invalid --rounds '{v}': {e}"))
                        })?;
                    }
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown witness arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            Command::Witness { pilot, rounds }
        }
        "rollback" => {
            if sub.len() != 1 {
                return Err(SbError::new(ErrCode::ErrUsage, "usage: rollback <pilot>"));
            }
            Command::Rollback {
                pilot: sub[0].clone(),
            }
        }
        "ledger" => {
            if sub.is_empty() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "usage: ledger <pilot> [--since N] [--repair-torn-tail]",
                ));
            }
            let pilot = sub[0].clone();
            let mut since = None;
            let mut repair_torn_tail = false;
            let mut j = 1;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--since" => {
                        let v = next_val(sub, &mut j, "--since")?;
                        since = Some(v.parse::<u64>().map_err(|e| {
                            SbError::new(ErrCode::ErrUsage, format!("invalid --since '{v}': {e}"))
                        })?);
                    }
                    "--repair-torn-tail" => repair_torn_tail = true,
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown ledger arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            Command::Ledger {
                pilot,
                since,
                repair_torn_tail,
            }
        }
        "bench" => {
            if sub.is_empty() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "usage: bench <pilot> [--quick|--full] [--mb N]",
                ));
            }
            let pilot = sub[0].clone();
            let mut full = false;
            let mut saw_mode = false;
            let mut mb: u32 = 1;
            let mut j = 1;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--quick" => {
                        if saw_mode && full {
                            return Err(SbError::new(
                                ErrCode::ErrUsage,
                                "cannot combine --quick and --full",
                            ));
                        }
                        full = false;
                        saw_mode = true;
                    }
                    "--full" => {
                        if saw_mode && !full {
                            return Err(SbError::new(
                                ErrCode::ErrUsage,
                                "cannot combine --quick and --full",
                            ));
                        }
                        full = true;
                        saw_mode = true;
                    }
                    "--mb" => {
                        let v = next_val(sub, &mut j, "--mb")?;
                        mb = v.parse::<u32>().map_err(|e| {
                            SbError::new(ErrCode::ErrUsage, format!("invalid --mb '{v}': {e}"))
                        })?;
                        if mb == 0 {
                            return Err(SbError::new(ErrCode::ErrUsage, "--mb must be >= 1"));
                        }
                    }
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown bench arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            Command::Bench { pilot, full, mb }
        }
        "ui" => {
            let mut port: u16 = 7317;
            let mut dot_inbox: Option<PathBuf> = None;
            let mut j = 0;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--port" => {
                        let v = next_val(sub, &mut j, "--port")?;
                        port = v.parse::<u16>().map_err(|e| {
                            SbError::new(ErrCode::ErrUsage, format!("invalid --port '{v}': {e}"))
                        })?;
                    }
                    "--dot-inbox" => {
                        dot_inbox = Some(PathBuf::from(next_val(sub, &mut j, "--dot-inbox")?));
                    }
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown ui arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            Command::Ui { port, dot_inbox }
        }
        "serve" => {
            let mut stdio = false;
            let mut mode: Option<ServeMode> = None;
            let mut j = 0;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--stdio" => stdio = true,
                    "--binary" => {
                        if mode == Some(ServeMode::Ndjson) {
                            return Err(SbError::new(
                                ErrCode::ErrUsage,
                                "cannot combine --binary and --ndjson",
                            ));
                        }
                        mode = Some(ServeMode::Binary);
                    }
                    "--ndjson" => {
                        if mode == Some(ServeMode::Binary) {
                            return Err(SbError::new(
                                ErrCode::ErrUsage,
                                "cannot combine --binary and --ndjson",
                            ));
                        }
                        mode = Some(ServeMode::Ndjson);
                    }
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown serve arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            if !stdio {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "usage: serve --stdio [--binary|--ndjson]",
                ));
            }
            Command::Serve {
                mode: mode.unwrap_or(ServeMode::Binary),
            }
        }
        "new" => {
            if sub.is_empty() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "usage: new <slug> --dir <pilots-dir> [--input-kind utf8|bytes] [--in-repo]",
                ));
            }
            let slug = sub[0].clone();
            let mut dir: Option<PathBuf> = None;
            let mut input_kind = InputKind::Bytes;
            let mut in_repo = false;
            let mut j = 1;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--dir" => dir = Some(PathBuf::from(next_val(sub, &mut j, "--dir")?)),
                    "--input-kind" => {
                        let v = next_val(sub, &mut j, "--input-kind")?;
                        input_kind = match v.as_str() {
                            "utf8" => InputKind::Utf8,
                            "bytes" => InputKind::Bytes,
                            _ => {
                                return Err(SbError::new(
                                    ErrCode::ErrUsage,
                                    format!("invalid --input-kind '{v}': expected utf8|bytes"),
                                ));
                            }
                        };
                    }
                    "--in-repo" => in_repo = true,
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown new arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            let dir = dir.ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrUsage,
                    "usage: new <slug> --dir <pilots-dir> [--input-kind utf8|bytes] [--in-repo]",
                )
            })?;
            Command::New {
                slug,
                dir,
                input_kind,
                in_repo,
            }
        }
        "ingest-dot" => {
            let mut dir: Option<PathBuf> = None;
            let mut pilot: Option<String> = None;
            let mut entry: Option<String> = None;
            let mut with_witness = false;
            let mut witness_rounds: u32 = 200;
            let mut archive_mode = ArchiveMode::Keep;
            let mut watch = false;
            let mut interval_ms: u64 = 1000;
            let mut interval_ms_set = false;
            let mut max_ticks: Option<u64> = None;
            let mut j = 0;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--dir" => dir = Some(PathBuf::from(next_val(sub, &mut j, "--dir")?)),
                    "--pilot" => pilot = Some(next_val(sub, &mut j, "--pilot")?),
                    "--entry" => entry = Some(next_val(sub, &mut j, "--entry")?),
                    "--with-witness" => with_witness = true,
                    "--witness-rounds" => {
                        let v = next_val(sub, &mut j, "--witness-rounds")?;
                        witness_rounds = v.parse::<u32>().map_err(|e| {
                            SbError::new(
                                ErrCode::ErrUsage,
                                format!("invalid --witness-rounds '{v}': {e}"),
                            )
                        })?;
                    }
                    "--archive-mode" => {
                        let v = next_val(sub, &mut j, "--archive-mode")?;
                        archive_mode = ArchiveMode::parse(&v)?;
                    }
                    "--watch" => watch = true,
                    "--interval-ms" => {
                        let v = next_val(sub, &mut j, "--interval-ms")?;
                        interval_ms = v.parse::<u64>().map_err(|e| {
                            SbError::new(
                                ErrCode::ErrUsage,
                                format!("invalid --interval-ms '{v}': {e}"),
                            )
                        })?;
                        interval_ms_set = true;
                    }
                    "--max-ticks" => {
                        let v = next_val(sub, &mut j, "--max-ticks")?;
                        max_ticks = Some(v.parse::<u64>().map_err(|e| {
                            SbError::new(
                                ErrCode::ErrUsage,
                                format!("invalid --max-ticks '{v}': {e}"),
                            )
                        })?);
                    }
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown ingest-dot arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            let dir = dir.ok_or_else(|| {
                SbError::new(ErrCode::ErrUsage, "ingest-dot requires --dir <inbox>")
            })?;
            if watch && entry.is_some() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "cannot combine --watch and --entry in ingest-dot",
                ));
            }
            if !watch && (interval_ms_set || max_ticks.is_some()) {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    "--interval-ms and --max-ticks require --watch in ingest-dot",
                ));
            }
            Command::IngestDot {
                dir,
                pilot,
                entry,
                with_witness,
                witness_rounds,
                archive_mode,
                watch,
                interval_ms,
                max_ticks,
            }
        }
        "doctor-status" => {
            let mut pilot: Option<String> = None;
            let mut inbox: Option<PathBuf> = None;
            let mut j = 0;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--inbox" => inbox = Some(PathBuf::from(next_val(sub, &mut j, "--inbox")?)),
                    other if !other.starts_with('-') && pilot.is_none() => {
                        pilot = Some(other.to_string());
                    }
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown doctor-status arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            Command::DoctorStatus { pilot, inbox }
        }
        "verify" => {
            let mut quick = false;
            let mut j = 0;
            while j < sub.len() {
                match sub[j].as_str() {
                    "--quick" => quick = true,
                    other => {
                        return Err(SbError::new(
                            ErrCode::ErrUsage,
                            format!("unknown verify arg '{other}'"),
                        ));
                    }
                }
                j += 1;
            }
            Command::Verify { quick }
        }
        other => {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!("unknown command '{other}' (try --help)"),
            ));
        }
    };

    Ok((globals, parsed))
}

fn is_regular_file(p: &Path) -> bool {
    fs::symlink_metadata(p)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

fn cargo_toml_is_specbank(dir: &Path) -> bool {
    let p = dir.join("Cargo.toml");
    if !is_regular_file(&p) {
        return false;
    }
    let Ok(bytes) = fsx::read_file_bounded(&p, 256 * 1024) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let mut in_package = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line == "[package]";
            continue;
        }
        if in_package
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "name"
            && v.trim() == "\"specbank\""
        {
            return true;
        }
    }
    false
}

/// Strict SpecBank root signature (SB-P1-7):
/// Requires BOTH `pilots/ru-price-normalizer/spec.json` (regular file) AND either:
/// - Source checkout: `Cargo.toml` `[package]` with `name = "specbank"` + `include/slot_abi.h`, OR
/// - Release install layout: `pilots/ru-price-normalizer/slot.c` (regular file).
///
/// Plain `Cargo.toml` + empty `pilots/` ALWAYS returns `false`.
fn is_specbank_root(dir: &Path) -> bool {
    let price_dir = dir.join("pilots").join("ru-price-normalizer");
    if !is_regular_file(&price_dir.join("spec.json")) {
        return false;
    }
    let is_source_checkout =
        cargo_toml_is_specbank(dir) && is_regular_file(&dir.join("include").join("slot_abi.h"));
    let is_release_layout = is_regular_file(&price_dir.join("slot.c"));
    is_source_checkout || is_release_layout
}

/// Converts a canonicalized Windows `\\?\X:\...` verbatim disk path back to normal `X:\...`
/// ONLY after all security checks passed and only when re-canonicalizing matches identically,
/// preserving compatibility with `Ctx::open_readonly` (`validate_user_path`).
fn normalize_local_disk_path(canon: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = canon.to_str()
            && s.len() >= 6
            && s.starts_with(r"\\?\")
            && s.as_bytes()[4].is_ascii_alphabetic()
            && s.as_bytes()[5] == b':'
        {
            let stripped = PathBuf::from(&s[4..]);
            if fs::canonicalize(&stripped).ok().as_ref() == Some(&canon) {
                return stripped;
            }
        }
    }
    canon
}

fn find_repo_root(
    explicit: Option<&Path>,
    state_opt: Option<&Path>,
    allow_state_only: bool,
) -> SbResult<PathBuf> {
    // (a) Explicit --root <dir>: validate, reject reparse points, canonicalize, and enforce strict SpecBank signature.
    if let Some(p) = explicit {
        fsx::validate_user_path(p)?;
        fsx::check_no_reparse(p)?;
        let canon = fs::canonicalize(p).map_err(|e| {
            SbError::new(
                ErrCode::ErrUsage,
                format!("--root '{}' not found or inaccessible: {e}", p.display()),
            )
        })?;
        fsx::check_no_reparse(&canon)?;
        if !is_specbank_root(&canon) {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "--root '{}' is not a valid SpecBank root (requires pilots/ru-price-normalizer/spec.json plus specbank package or release layout)",
                    p.display()
                ),
            ));
        }
        return Ok(normalize_local_disk_path(canon));
    }

    // (b) Canonical env::current_exe() searching bounded ancestors (.take(4)) for strict SpecBank root signature.
    //     NEVER searches env::current_dir() (SB-P1-7: eliminates CWD hijacking by unrelated projects).
    if let Ok(exe_raw) = env::current_exe()
        && let Ok(exe) = fs::canonicalize(&exe_raw)
        && let Some(exe_dir) = exe.parent()
    {
        for ancestor in exe_dir.ancestors().take(4) {
            if is_specbank_root(ancestor) && fsx::check_no_reparse(ancestor).is_ok() {
                return Ok(normalize_local_disk_path(ancestor.to_path_buf()));
            }
        }
    }

    // (c) Read-only `--state-only` fallback (`status`, `doctor-status`, `serve`, `eval` ONLY — never `verify` or `heal`).
    if allow_state_only && let Some(st) = state_opt {
        fsx::validate_user_path(st)?;
        fsx::check_no_reparse(st)?;
        if st.is_dir() {
            let canon = fsx::canonicalize_no_reparse(st)?;
            return Ok(normalize_local_disk_path(canon));
        }
        if let Some(parent) = st.parent()
            && parent.is_dir()
        {
            fsx::check_no_reparse(parent)?;
            let canon = fsx::canonicalize_no_reparse(parent)?;
            return Ok(normalize_local_disk_path(canon));
        }
    }

    Err(SbError::new(
        ErrCode::ErrUsage,
        "could not locate SpecBank root from binary layout; pass --root <dir>",
    ))
}
// END_BLOCK_CLI_PARSER

// START_BLOCK_CODE_HASH_AND_UTILS
fn walk_normative(dir: &Path, root: &Path, out: &mut Vec<(String, PathBuf)>) -> SbResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(SbError::new(
                ErrCode::ErrIo,
                format!(
                    "normative code directory is not a regular directory: {}",
                    dir.display()
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(SbError::from(e)),
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|a| a.file_name());
    for ent in entries {
        let name = ent.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git" | "target" | "state" | "__pycache__" | "node_modules" | ".tmp"
        ) {
            continue;
        }
        let path = ent.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(SbError::new(
                ErrCode::ErrReparsePoint,
                format!(
                    "symlink forbidden in normative code tree: {}",
                    path.display()
                ),
            ));
        }
        if meta.is_dir() {
            walk_normative(&path, root, out)?;
        } else if meta.is_file() {
            let rel_native = path
                .strip_prefix(root)
                .map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))?
                .to_path_buf();
            let mut parts: Vec<String> = Vec::new();
            for comp in rel_native.components() {
                match comp {
                    std::path::Component::Normal(seg) => {
                        let s = seg.to_str().ok_or_else(|| {
                            SbError::new(
                                ErrCode::ErrIo,
                                format!("non-UTF-8 normative path: {}", rel_native.display()),
                            )
                        })?;
                        if s.contains('/') || s.contains('\\') {
                            return Err(SbError::new(
                                ErrCode::ErrIo,
                                format!("ambiguous path separator in normative entry: {s}"),
                            ));
                        }
                        parts.push(s.to_string());
                    }
                    _ => {
                        return Err(SbError::new(
                            ErrCode::ErrIo,
                            format!(
                                "unexpected path component in normative tree: {}",
                                rel_native.display()
                            ),
                        ));
                    }
                }
            }
            out.push((parts.join("/"), rel_native));
        } else {
            return Err(SbError::new(
                ErrCode::ErrIo,
                format!(
                    "unexpected non-regular entry in normative code tree: {}",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

fn normalize_lf_bytes(raw: &[u8]) -> Vec<u8> {
    if raw.contains(&0) {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\r' && i + 1 < raw.len() && raw[i + 1] == b'\n' {
            i += 1;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

/// Returns true whenever any source-checkout marker exists under `root` (checked with
/// `symlink_metadata` so symlinks cannot conceal a source tree from A-S-06 verification).
/// Installed binary-only release archives ship only `bin/`, `lib/`, `include/`, `sdk/`, `pilots/`,
/// `fixtures/`, and legal/README docs.
fn has_source_tree(root: &Path) -> bool {
    [
        "Cargo.toml",
        "src",
        "build.rs",
        "Cargo.lock",
        "verify.mjs",
        "crates",
        ".grace",
    ]
    .iter()
    .any(|rel| fs::symlink_metadata(root.join(rel)).is_ok())
}

/// Computes the exact full 64-hex normalized-LF source SHA-256 shared with build.rs and verify.mjs (R-EVIDENCE.code-hash-bound, A-S-06).
fn compute_code_hash_full(root: &Path) -> SbResult<String> {
    let mut rels: Vec<(String, PathBuf)> = Vec::new();
    for single in [
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        "verify.mjs",
        ".grace/context/requirements.xml",
        ".grace/graph/index.xml",
        ".grace/verification/index.xml",
    ] {
        let p = root.join(single);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => {
                rels.push((single.to_string(), PathBuf::from(single)));
            }
            Ok(m) if m.file_type().is_symlink() => {
                return Err(SbError::new(
                    ErrCode::ErrReparsePoint,
                    format!("symlink forbidden for normative file: {single}"),
                ));
            }
            Ok(_) => {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!("mandatory normative path is not a regular file: {single}"),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(SbError::from(e)),
        }
    }
    for dir in [
        "src",
        "include",
        "tests",
        "pilots",
        "web",
        "templates",
        "fixtures",
        "crates",
        "sdk",
        "integrations",
        "custom-pilots",
    ] {
        walk_normative(&root.join(dir), root, &mut rels)?;
    }
    rels.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    rels.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    for pair in rels.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(SbError::new(
                ErrCode::ErrIo,
                format!("duplicate normalized normative key: {}", pair[0].0),
            ));
        }
    }

    let mut hasher = Sha256::new();
    for (norm_key, native_rel) in &rels {
        let raw = fs::read(root.join(native_rel))?;
        let norm = normalize_lf_bytes(&raw);
        hasher.update(norm_key.as_bytes());
        hasher.update(b"\n");
        hasher.update(&norm);
    }
    Ok(abi::hex(&hasher.finalize()))
}

fn compute_current_exe_sha256() -> SbResult<String> {
    use std::io::Read;
    let exe = env::current_exe().map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("failed resolving current executable path: {e}"),
        )
    })?;
    let canon = fs::canonicalize(&exe).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!(
                "failed canonicalizing current executable '{}': {e}",
                exe.display()
            ),
        )
    })?;
    let mut f = fs::File::open(&canon).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!(
                "failed opening current executable '{}': {e}",
                canon.display()
            ),
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(abi::hex(&hasher.finalize()))
}

fn canonical_compare_string(path: &Path) -> SbResult<String> {
    let norm = fsx::lexical_normalize(path)?;
    let resolved = if norm.exists() {
        normalize_local_disk_path(fsx::canonicalize_no_reparse(&norm)?)
    } else {
        let mut cur = norm.as_path();
        let mut tail = Vec::new();
        while !cur.exists() {
            let Some(name) = cur.file_name() else {
                break;
            };
            tail.push(name.to_os_string());
            let Some(parent) = cur.parent() else {
                break;
            };
            cur = parent;
        }
        let mut base = if cur.exists() {
            normalize_local_disk_path(fsx::canonicalize_no_reparse(cur)?)
        } else {
            cur.to_path_buf()
        };
        for seg in tail.into_iter().rev() {
            base.push(seg);
        }
        base
    };
    let s = resolved.to_string_lossy().replace('\\', "/");
    let trimmed = s.trim_end_matches('/').to_string();
    #[cfg(windows)]
    {
        Ok(trimmed.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        Ok(trimmed)
    }
}

/// A-S-12: `specbank verify` must operate ONLY on an isolated scratch state dir.
/// Rejects `<root>/state` (or overlapping paths) and any existing non-empty directory
/// BEFORE opening or writing anything, so live working banks are never mutated.
fn validate_verify_scratch_state(root: &Path, explicit_state: &Path) -> SbResult<()> {
    fsx::validate_user_path(explicit_state)?;
    fsx::check_no_reparse(explicit_state)?;
    let state_cmp = canonical_compare_string(explicit_state)?;
    let live_cmp = canonical_compare_string(&root.join("state"))?;
    let overlaps = state_cmp == live_cmp
        || state_cmp.starts_with(&format!("{live_cmp}/"))
        || live_cmp.starts_with(&format!("{state_cmp}/"));
    if overlaps {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            format!(
                "verify refuses to use or overlap live repository state directory '{}'; pass a fresh empty scratch --state directory or omit --state",
                root.join("state").display()
            ),
        ));
    }
    match fs::symlink_metadata(explicit_state) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SbError::from(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SbError::new(
                    ErrCode::ErrReparsePoint,
                    format!("verify --state '{}' is a symlink", explicit_state.display()),
                ));
            }
            if !meta.is_dir() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    format!(
                        "verify --state '{}' exists and is not a directory",
                        explicit_state.display()
                    ),
                ));
            }
            if fs::read_dir(explicit_state)?.next().is_some() {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    format!(
                        "verify requires a non-existent or empty scratch --state directory; refusing to mutate non-empty '{}'",
                        explicit_state.display()
                    ),
                ));
            }
            Ok(())
        }
    }
}

fn probe_cmd_version(bin: &str, args: &[&str]) -> String {
    match ProcCommand::new(bin).args(args).output() {
        Ok(out) if out.status.success() => {
            let s = String::from_utf8_lossy(&out.stdout);
            let first = s.lines().next().unwrap_or("").trim();
            if !first.is_empty() {
                first.to_string()
            } else {
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .next()
                    .unwrap_or("unknown")
                    .trim()
                    .to_string()
            }
        }
        _ => "unavailable".to_string(),
    }
}

fn probe_python_version() -> String {
    if let Ok(custom) = env::var("SPECBANK_PYTHON")
        && !custom.is_empty()
    {
        let v = probe_cmd_version(&custom, &["--version"]);
        if v != "unavailable" {
            return v;
        }
    }
    #[cfg(windows)]
    let candidates: &[(&str, &[&str])] =
        &[("python", &["--version"]), ("py", &["-3", "--version"])];
    #[cfg(not(windows))]
    let candidates: &[(&str, &[&str])] = &[("python3", &["--version"]), ("python", &["--version"])];
    for (bin, args) in candidates {
        let v = probe_cmd_version(bin, args);
        if v != "unavailable" {
            return v;
        }
    }
    "unavailable".to_string()
}

#[allow(clippy::too_many_arguments)]
fn cmd_eval(
    root: &Path,
    state: Option<&Path>,
    pilots_dir: Option<&Path>,
    pilot_raw: &str,
    input: &[u8],
    warm: bool,
    allow_degraded: bool,
    no_canary: bool,
) -> SbResult<CmdOutput> {
    let rt = SlotRuntime::open_readonly(root, state, pilots_dir)?;
    let key = rt.parse_pilot(pilot_raw)?;
    let mut flags = 0u32;
    if allow_degraded {
        flags |= SB_FLAG_ALLOW_DEGRADED;
    }
    if no_canary {
        flags |= SB_FLAG_NO_CANARY;
    }
    struct EvalProvenance {
        gen_num: u64,
        ledger_seq: u64,
        bank: &'static str,
        verified: bool,
    }
    let (prov, outcome, stats, used_warm) = if warm {
        flags |= SB_FLAG_WARM;
        // Run single-item SBQ1 through eval_batch so --warm exercises the exact W-mode admission policy,
        // and decode snapshot provenance directly from the SBR1 header (zero second-reload TOCTOU).
        let mut sbq1 = Vec::with_capacity(20 + input.len());
        sbq1.extend_from_slice(b"SBQ1");
        sbq1.extend_from_slice(&0u32.to_le_bytes());
        sbq1.extend_from_slice(&1u32.to_le_bytes());
        sbq1.extend_from_slice(&0u32.to_le_bytes());
        sbq1.extend_from_slice(&(input.len() as u32).to_le_bytes());
        sbq1.extend_from_slice(input);
        let sbr1 = rt.eval_batch(&key, &sbq1, flags)?;
        if sbr1.len() < 136 || &sbr1[0..4] != b"SBR1" {
            return Err(SbError::new(
                ErrCode::ErrIo,
                "internal error: truncated or invalid SBR1 response",
            ));
        }
        let bank_str = match sbr1[12] {
            specbank::runtime::SB_BANK_A => "A",
            specbank::runtime::SB_BANK_B => "B",
            other => {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!("internal error: invalid SBR1 bank_pos {other}"),
                ));
            }
        };
        let verified = match sbr1[13] {
            0 => false,
            1 => true,
            other => {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!("internal error: invalid SBR1 verified flag {other}"),
                ));
            }
        };
        let used_warm = match sbr1[14] {
            0 => false,
            1 => true,
            other => {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!("internal error: invalid SBR1 used_warm flag {other}"),
                ));
            }
        };
        let gen_u64 = u64::from_le_bytes(sbr1[16..24].try_into().unwrap());
        let ledger_seq = u64::from_le_bytes(sbr1[24..32].try_into().unwrap());
        let outcome_kind = u32::from_le_bytes(sbr1[96..100].try_into().unwrap());
        let slot_ret = i32::from_le_bytes(sbr1[100..104].try_into().unwrap());
        let out_len = u32::from_le_bytes(sbr1[104..108].try_into().unwrap()) as usize;
        let trap_kind = u32::from_le_bytes(sbr1[108..112].try_into().unwrap());
        let fuel_used = u64::from_le_bytes(sbr1[112..120].try_into().unwrap());
        let fuel_budget = u64::from_le_bytes(sbr1[120..128].try_into().unwrap());
        let elapsed_ns = u64::from_le_bytes(sbr1[128..136].try_into().unwrap());
        let end_off = 136usize.checked_add(out_len).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrIo,
                "internal error: SBR1 payload length overflow",
            )
        })?;
        if end_off > sbr1.len() {
            return Err(SbError::new(
                ErrCode::ErrIo,
                "internal error: truncated SBR1 payload",
            ));
        }
        let payload = sbr1[136..end_off].to_vec();
        let outcome = match outcome_kind {
            specbank::runtime::SB_OUTCOME_OK => Outcome::Ok(payload),
            specbank::runtime::SB_OUTCOME_SLOT_ERR => Outcome::SlotErr(slot_ret),
            specbank::runtime::SB_OUTCOME_TRAP => Outcome::Trap(match trap_kind {
                specbank::runtime::SB_TRAP_FUEL_EXHAUSTED => {
                    specbank::exec::TrapKind::FuelExhausted
                }
                specbank::runtime::SB_TRAP_MEMORY_OOB => specbank::exec::TrapKind::MemoryOob,
                specbank::runtime::SB_TRAP_INT_DIV_BY_ZERO => {
                    specbank::exec::TrapKind::IntDivByZero
                }
                specbank::runtime::SB_TRAP_INT_OVERFLOW => specbank::exec::TrapKind::IntOverflow,
                specbank::runtime::SB_TRAP_UNREACHABLE => specbank::exec::TrapKind::Unreachable,
                specbank::runtime::SB_TRAP_STACK_OVERFLOW => {
                    specbank::exec::TrapKind::StackOverflow
                }
                specbank::runtime::SB_TRAP_INTERRUPTED => specbank::exec::TrapKind::Interrupted,
                _ => specbank::exec::TrapKind::Other,
            }),
            specbank::runtime::SB_OUTCOME_ABI_VIOLATION => {
                Outcome::AbiViolation("abi violation".into())
            }
            _ => Outcome::HostReject(ErrCode::ErrInputTooLarge),
        };
        let stats = specbank::exec::CallStats {
            fuel_used,
            fuel_budget,
            elapsed_ns,
        };
        let prov = EvalProvenance {
            gen_num: gen_u64,
            ledger_seq,
            bank: bank_str,
            verified,
        };
        (prov, outcome, stats, used_warm)
    } else {
        let (snap, outcome, stats, used_warm) = rt.eval_one(&key, input, flags)?;
        let prov = EvalProvenance {
            gen_num: snap.r#gen,
            ledger_seq: snap.ledger_seq,
            bank: snap.active_pos.as_str(),
            verified: snap.verified,
        };
        (prov, outcome, stats, used_warm)
    };

    let decoded = custom::decode_for_key(&key, &outcome);
    let (ok, out_hex, outcome_str, slot_ret) = match &outcome {
        Outcome::Ok(bytes) => (true, abi::hex(bytes), "ok", bytes.len() as i32),
        Outcome::SlotErr(code) => (false, String::new(), "slot_err", *code),
        Outcome::Trap(_) => (false, String::new(), "trap", 0),
        Outcome::AbiViolation(_) => (false, String::new(), "abi_violation", 0),
        Outcome::HostReject(_) => (false, String::new(), "host_reject", 0),
    };
    let mode_label = if used_warm { "W" } else { "F" };
    let text = if ok {
        format!(
            "{} [gen={} bank={} mode={} fuel={}/{}] ok ({} B): {}",
            key.name(),
            prov.gen_num,
            prov.bank,
            mode_label,
            stats.fuel_used,
            stats.fuel_budget,
            slot_ret,
            serde_json::to_string(&decoded).unwrap_or_else(|_| out_hex.clone())
        )
    } else {
        format!(
            "{} [gen={} bank={} mode={} fuel={}/{}] {} (ret={}): {}",
            key.name(),
            prov.gen_num,
            prov.bank,
            mode_label,
            stats.fuel_used,
            stats.fuel_budget,
            outcome_str,
            slot_ret,
            serde_json::to_string(&decoded).unwrap_or_default()
        )
    };
    Ok(CmdOutput {
        exit_code: if ok { 0 } else { 1 },
        json: json!({
            "ok": ok,
            "pilot": key.name(),
            "outcome": outcome_str,
            "slot_ret": slot_ret,
            "out_hex": out_hex,
            "decoded": decoded,
            "meta": {
                "gen": prov.gen_num,
                "ledger_seq": prov.ledger_seq,
                "bank": prov.bank,
                "verified": prov.verified,
                "used_warm": used_warm,
                "fuel_used": stats.fuel_used,
                "fuel_budget": stats.fuel_budget,
                "elapsed_ns": stats.elapsed_ns,
            }
        }),
        text,
    })
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> SbResult<()> {
    fs::create_dir_all(dst)?;
    for ent in fs::read_dir(src)?.flatten() {
        let name = ent.file_name();
        if name == ".lock" {
            continue;
        }
        let s = ent.path();
        let d = dst.join(&name);
        let meta = fs::symlink_metadata(&s)?;
        if meta.is_dir() {
            copy_dir_recursive(&s, &d)?;
        } else if meta.is_file() {
            fs::copy(&s, &d)?;
        }
    }
    Ok(())
}

fn make_temp_state_dir(prefix: &str) -> SbResult<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let rnd = random_seed_u64();
    let raw_tmp = env::temp_dir();
    let base = if raw_tmp.is_absolute() {
        raw_tmp
    } else {
        env::current_dir()?.join(raw_tmp)
    };
    let dir = base.join(format!(
        "{prefix}-{}-{nanos}-{rnd:016x}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn web_text_is_xss_clean(text: &str, is_html: bool) -> bool {
    let needles = [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "javascript:",
    ];
    if needles.iter().any(|n| text.contains(n)) {
        return false;
    }
    if is_html {
        let lower = text.to_ascii_lowercase();
        if lower.contains("javascript:") {
            return false;
        }
        // Reject inline HTML event handler attributes (` on<alpha>+=` inside a tag).
        let bytes = lower.as_bytes();
        let mut i = 0usize;
        while i + 4 < bytes.len() {
            if bytes[i].is_ascii_whitespace() && bytes[i + 1] == b'o' && bytes[i + 2] == b'n' {
                let mut j = i + 3;
                while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                    j += 1;
                }
                if j > i + 3 {
                    let mut k = j;
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < bytes.len() && bytes[k] == b'=' {
                        return false;
                    }
                }
            }
            i += 1;
        }
    }
    true
}

fn check_web_zero_innerhtml(root: &Path) -> bool {
    // Always verify the exact UI assets embedded in this binary (covers installed archives without `web/`).
    if !web_text_is_xss_clean(specbank::ui::INDEX_HTML, true)
        || !web_text_is_xss_clean(specbank::ui::APP_JS, false)
        || !web_text_is_xss_clean(specbank::ui::STYLE_CSS, false)
    {
        return false;
    }
    // When running from a source checkout that includes `web/`, also verify on-disk files.
    let web_dir = root.join("web");
    if !web_dir.is_dir() {
        return true;
    }
    for req in ["index.html", "app.js", "style.css"] {
        if !web_dir.join(req).is_file() {
            return false;
        }
    }
    let mut files = Vec::new();
    if walk_normative(&web_dir, root, &mut files).is_err() {
        return false;
    }
    for (norm_key, native_rel) in files {
        let Ok(text) = fs::read_to_string(root.join(&native_rel)) else {
            return false;
        };
        let is_html = norm_key.ends_with(".html") || norm_key.ends_with(".htm");
        if !web_text_is_xss_clean(&text, is_html) {
            return false;
        }
    }
    true
}
// END_BLOCK_CODE_HASH_AND_UTILS

// START_BLOCK_SUBCOMMANDS
fn cmd_status(
    ctx: &Ctx,
    pilot_arg: Option<&str>,
    pilots_dir: Option<&Path>,
) -> SbResult<CmdOutput> {
    if let Some(raw) = pilot_arg {
        let key = parse_pilot_key(raw, pilots_dir)?;
        if let Some(p) = key.as_builtin() {
            let bank = Bank::load(ctx, p)?;
            let h = bank.head();
            let active_sha = h
                .banks
                .get(h.active)
                .map(|b| &b.wasm_sha256[..12])
                .unwrap_or("-");
            let standby_sha = h
                .banks
                .get(h.active.other())
                .map(|b| &b.wasm_sha256[..12])
                .unwrap_or("-");
            let text = format!(
                "pilot={} gen={} active={} status={:?} active_sha={} standby_sha={} promoted={} attempts={}/{}",
                h.pilot,
                h.r#gen,
                h.active.as_str(),
                h.status,
                active_sha,
                standby_sha,
                h.promoted_count,
                h.attempts_used,
                MAX_ATTEMPTS
            );
            return Ok(CmdOutput {
                exit_code: 0,
                json: json!({"ok": true, "pilot": p.name(), "head": h}),
                text,
            });
        }
        let bank = BankCore::load(ctx, &key, pilots_dir)?;
        let h = bank.head();
        let active_sha = h
            .banks
            .get(h.active)
            .map(|b| &b.wasm_sha256[..12])
            .unwrap_or("-");
        let standby_sha = h
            .banks
            .get(h.active.other())
            .map(|b| &b.wasm_sha256[..12])
            .unwrap_or("-");
        let text = format!(
            "pilot={} gen={} active={} status={:?} active_sha={} standby_sha={} promoted={} attempts={}/{}",
            h.pilot,
            h.r#gen,
            h.active.as_str(),
            h.status,
            active_sha,
            standby_sha,
            h.promoted_count,
            h.attempts_used,
            MAX_ATTEMPTS
        );
        return Ok(CmdOutput {
            exit_code: 0,
            json: json!({"ok": true, "pilot": key.name(), "head": h}),
            text,
        });
    }

    let mut pilots_json = serde_json::Map::new();
    let mut lines = Vec::new();
    let keys = custom::list_available_pilots(&ctx.root, pilots_dir)?;
    for key in keys {
        let pdir = ctx.state.join(key.name());
        fsx::check_no_reparse(&pdir)?;
        let has_pdir = pdir.try_exists()?;
        let has_state = if has_pdir {
            pdir.join("ledger.jsonl").try_exists()? || pdir.join("head.json").try_exists()?
        } else {
            false
        };
        if has_state {
            if let Some(p) = key.as_builtin() {
                let bank = Bank::load(ctx, p)?;
                let h = bank.head();
                let active_sha = h
                    .banks
                    .get(h.active)
                    .map(|b| &b.wasm_sha256[..12])
                    .unwrap_or("-");
                lines.push(format!(
                    "{:<20} gen={:<3} active={} status={:?} sha={} promoted={}",
                    p.name(),
                    h.r#gen,
                    h.active.as_str(),
                    h.status,
                    active_sha,
                    h.promoted_count
                ));
                pilots_json.insert(
                    p.name().to_string(),
                    serde_json::to_value(h).unwrap_or(Value::Null),
                );
            } else {
                let bank = BankCore::load(ctx, &key, pilots_dir)?;
                let h = bank.head();
                let active_sha = h
                    .banks
                    .get(h.active)
                    .map(|b| &b.wasm_sha256[..12])
                    .unwrap_or("-");
                lines.push(format!(
                    "{:<20} gen={:<3} active={} status={:?} sha={} promoted={}",
                    key.name(),
                    h.r#gen,
                    h.active.as_str(),
                    h.status,
                    active_sha,
                    h.promoted_count
                ));
                pilots_json.insert(
                    key.name().to_string(),
                    serde_json::to_value(h).unwrap_or(Value::Null),
                );
            }
        } else {
            lines.push(format!("{:<20} UNINITIALIZED", key.name()));
            pilots_json.insert(key.name().to_string(), json!({"status": "UNINITIALIZED"}));
        }
    }
    Ok(CmdOutput {
        exit_code: 0,
        json: json!({"ok": true, "pilots": pilots_json}),
        text: lines.join("\n"),
    })
}

fn cmd_init(
    ctx: &Ctx,
    pilot_raw: &str,
    from_good: bool,
    seed: u64,
    pilots_dir: Option<&Path>,
    policy: OraclePolicy,
) -> SbResult<CmdOutput> {
    let key = parse_pilot_key(pilot_raw, pilots_dir)?;
    if let Some(p) = key.as_builtin() {
        let bank = Bank::init(ctx, p, from_good, seed)?;
        let h = bank.head();
        let text = format!(
            "initialized {} from {} -> gen={} active={} status={:?} sha={}",
            p.name(),
            if from_good { "good" } else { "faulty" },
            h.r#gen,
            h.active.as_str(),
            h.status,
            bank.active().sha256()
        );
        return Ok(CmdOutput {
            exit_code: 0,
            json: json!({"ok": true, "pilot": p.name(), "from": if from_good { "good" } else { "faulty" }, "head": h}),
            text,
        });
    }

    let pdir = bank::pilot_state_dir_for_key(ctx, &key);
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

    let src_file = if from_good { "slot.c" } else { "faulty.c" };
    let src_path = custom::resolve_pilot_dir(&ctx.root, &key, pilots_dir)?.join(src_file);
    let src_bytes = fsx::read_file_bounded(&src_path, 65_536)?;

    let (mut bank, lock) = if from_good {
        let (maybe_build, report) =
            oracle::run_pre_g3_for_key(ctx, &key, pilots_dir, &src_bytes, seed, policy)?;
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
        BankCore::init_from_build(
            ctx,
            &key,
            pilots_dir,
            &build,
            &src_bytes,
            report.marks,
            true,
            seed,
        )?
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
        BankCore::init_from_build(
            ctx, &key, pilots_dir, &build, &src_bytes, marks, false, seed,
        )?
    };

    if from_good {
        let g4 = oracle::run_g4_for_key(ctx, &mut bank, &lock, pilots_dir, seed, policy)?;
        if g4.marks.g4 != GateMark::Pass || g4.receipt.is_some() {
            let code = g4
                .receipt
                .as_ref()
                .and_then(|r| r.error_code)
                .unwrap_or(ErrCode::ErrCanaryFailed);
            let diag = g4
                .receipt
                .as_ref()
                .map(|r| r.diagnostic.clone())
                .unwrap_or_else(|| "G4 canary failed during init".to_string());
            return Err(SbError::new(code, diag));
        }
    }

    let h = bank.head();
    let text = format!(
        "initialized {} from {} -> gen={} active={} status={:?} sha={}",
        key.name(),
        if from_good { "good" } else { "faulty" },
        h.r#gen,
        h.active.as_str(),
        h.status,
        bank.active().sha256()
    );
    Ok(CmdOutput {
        exit_code: 0,
        json: json!({"ok": true, "pilot": key.name(), "from": if from_good { "good" } else { "faulty" }, "head": h}),
        text,
    })
}

fn cmd_build(
    ctx: &Ctx,
    pilot_raw: &str,
    src_path: &Path,
    pilots_dir: Option<&Path>,
) -> SbResult<CmdOutput> {
    let key = parse_pilot_key(pilot_raw, pilots_dir)?;
    let src = fsx::read_file_bounded(src_path, 65_536)?;
    let tc = ctx.require_toolchain()?;
    let build = compiler::compile(tc, &src)?;
    let slot = Slot::load(&ctx.engine, &build.wasm, Some(&build.wasm_sha256))?;
    let audit = slot.audit_report();
    let geom = slot.geometry();
    let text = format!(
        "build ok ({}) wasm_sha={} bytes={} funcs={} sp_init={} in=[{},+{}) out=[{},+{}) compile_ms={}",
        key.name(),
        &build.wasm_sha256[..12],
        build.wasm.len(),
        audit.funcs,
        geom.sp_init,
        geom.in_ptr,
        geom.in_cap,
        geom.out_ptr,
        geom.out_cap,
        build.compile_ms
    );
    Ok(CmdOutput {
        exit_code: 0,
        json: json!({
            "ok": true,
            "pilot": key.name(),
            "build": {
                "wasm_sha256": build.wasm_sha256,
                "src_sha256": build.src_sha256,
                "wasm_bytes": build.wasm.len(),
                "compile_ms": build.compile_ms,
                "stderr_redacted": build.stderr_redacted
            },
            "audit": audit,
            "geometry": geom
        }),
        text,
    })
}

fn cmd_fault(ctx: &Ctx, pilot_raw: &str, pilots_dir: Option<&Path>) -> SbResult<CmdOutput> {
    let key = parse_pilot_key(pilot_raw, pilots_dir)?;
    if let Some(p) = key.as_builtin() {
        let lock = fsx::lock_pilot(&ctx.state, p)?;
        let mut bank = Bank::load(ctx, p)?;
        let new_gen = bank.fault(ctx, &lock)?;
        let h = bank.head();
        let text = format!(
            "fault injected on {} -> gen={} active={} status={:?}",
            p.name(),
            new_gen,
            h.active.as_str(),
            h.status
        );
        return Ok(CmdOutput {
            exit_code: 0,
            json: json!({"ok": true, "pilot": p.name(), "gen": new_gen, "head": h}),
            text,
        });
    }
    let lock = fsx::lock_key(&ctx.state, &key)?;
    let mut bank = BankCore::load_locked(ctx, &key, pilots_dir, &lock)?;
    let new_gen = bank.fault(ctx, &lock)?;
    let h = bank.head();
    let text = format!(
        "fault injected on {} -> gen={} active={} status={:?}",
        key.name(),
        new_gen,
        h.active.as_str(),
        h.status
    );
    Ok(CmdOutput {
        exit_code: 0,
        json: json!({"ok": true, "pilot": key.name(), "gen": new_gen, "head": h}),
        text,
    })
}

fn cmd_attack(
    ctx: &Ctx,
    pilot_raw: &str,
    kind: &str,
    pilots_dir: Option<&Path>,
    policy: OraclePolicy,
) -> SbResult<CmdOutput> {
    let key = parse_pilot_key(pilot_raw, pilots_dir)?;
    let receipt = oracle::attack_for_key(ctx, &key, pilots_dir, kind, policy)?;
    let code_str = receipt
        .error_code
        .map(|c| c.as_str())
        .unwrap_or("ERR_UNKNOWN");
    let text = format!(
        "attack '{}' REJECTED at {}/{} ({}) bank_active_unchanged={}",
        kind, receipt.stage, receipt.check, code_str, receipt.bank_active_unchanged
    );
    // SPEC.md §7.1: exit 1 = gate/attack rejected or check failed (receipt written)
    Ok(CmdOutput {
        exit_code: 1,
        json: json!({"ok": false, "rejected": true, "pilot": key.name(), "kind": kind, "receipt": receipt}),
        text,
    })
}

fn cmd_stage(
    ctx: &Ctx,
    pilot_raw: &str,
    retry_from: Option<&Path>,
    pilots_dir: Option<&Path>,
) -> SbResult<CmdOutput> {
    let key = parse_pilot_key(pilot_raw, pilots_dir)?;
    if let Some(rf) = retry_from {
        fsx::check_no_reparse(rf)?;
    }
    let dir = doctor::stage_for_key(ctx, &key, pilots_dir, retry_from)?;
    let inc_bytes = fs::read(dir.join("incident.json"))?;
    let inc: Value = serde_json::from_slice(&inc_bytes)
        .map_err(|e| SbError::new(ErrCode::ErrIo, format!("invalid staged incident.json: {e}")))?;
    let inc_id = inc["incident_id"].as_str().unwrap_or("");
    let text = format!("staged {} -> {} ({})", key.name(), dir.display(), inc_id);
    Ok(CmdOutput {
        exit_code: 0,
        json: json!({"ok": true, "pilot": key.name(), "dir": dir.to_string_lossy(), "incident": inc}),
        text,
    })
}

fn load_incident_file(path: &Path) -> SbResult<Incident> {
    let bytes = fsx::read_file_bounded(path, 1 << 20)?;
    serde_json::from_slice(&bytes).map_err(|e| {
        SbError::new(
            ErrCode::ErrBindingMismatch,
            format!("invalid incident.json {}: {e}", path.display()),
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn cmd_heal(
    ctx: &Ctx,
    pilot_raw: &str,
    from_dot: Option<&Path>,
    src_path: Option<&Path>,
    incident_path: Option<&Path>,
    seed: u64,
    pilots_dir: Option<&Path>,
    policy: OraclePolicy,
) -> SbResult<CmdOutput> {
    let key = parse_pilot_key(pilot_raw, pilots_dir)?;
    if let Some(ip) = incident_path {
        fsx::check_no_reparse(ip)?;
    }
    let (receipt, committed_head) = if let Some(dot_path) = from_dot {
        let reply_bytes = fsx::read_file_bounded(dot_path, 1 << 20)?;
        let reply = String::from_utf8(reply_bytes).map_err(|_| {
            SbError::new(
                ErrCode::ErrDotReplyMalformed,
                format!("dot reply {} is not valid UTF-8", dot_path.display()),
            )
        })?;
        if let Some(ip) = incident_path {
            let inc = load_incident_file(ip)?;
            let parsed = doctor::parse_reply_full(&reply)?;
            if parsed.binding != inc.binding {
                return Err(SbError::new(
                    ErrCode::ErrBindingMismatch,
                    "Dot reply binding does not match --incident incident.json",
                ));
            }
        }
        doctor::heal_from_dot_for_key_with_head(ctx, &key, pilots_dir, &reply, seed, policy)?
    } else {
        let sp = src_path.expect("validated by parse_args");
        let src = fsx::read_file_bounded(sp, 65_536)?;
        let binding = doctor::binding_for_src_for_key(ctx, &key, pilots_dir, incident_path)?;
        doctor::heal_for_key_with_head(
            ctx,
            &key,
            pilots_dir,
            Candidate { src, binding },
            seed,
            policy,
        )?
    };

    if receipt.verdict == Verdict::Accepted {
        // A-S-03: use the committed KeyHead captured under the pilot lock during promotion/G4
        // instead of performing an unlocked post-promote reload.
        let active_sha = committed_head
            .banks
            .get(committed_head.active)
            .map(|b| b.wasm_sha256.as_str())
            .unwrap_or(&receipt.bank_active_sha256);
        let text = format!(
            "heal ACCEPTED ({}) -> gen={} active={} status={:?} sha={}",
            key.name(),
            committed_head.r#gen,
            committed_head.active.as_str(),
            committed_head.status,
            active_sha
        );
        return Ok(CmdOutput {
            exit_code: 0,
            json: json!({"ok": true, "pilot": key.name(), "receipt": receipt, "head": committed_head}),
            text,
        });
    }

    // SPEC.md §7.1: On a failed heal, auto-stage attempt+1 incident if attempts remain and an attempt was consumed.
    let (next_incident_dir, restage_err) =
        match doctor::restage_after_for_key(ctx, &key, pilots_dir, &receipt) {
            Ok(dir) => (dir, None),
            Err(e) => (None, Some(e)),
        };

    let exit_code = if let Some(ref re) = restage_err {
        re.exit_code() as u8
    } else {
        receipt.error_code.map(|c| c.exit_code() as u8).unwrap_or(1)
    };
    let code_str = receipt
        .error_code
        .map(|c| c.as_str())
        .unwrap_or("ERR_GOLDEN_MISMATCH");
    let mut text = format!(
        "heal REJECTED ({}) at {}/{} ({}) attempts_remaining={}: {}",
        key.name(),
        receipt.stage,
        receipt.check,
        code_str,
        receipt.attempts_remaining,
        receipt.diagnostic
    );
    if let Some(ref dir) = next_incident_dir {
        text.push_str(&format!("\nnext incident staged: {}", dir.display()));
    }
    if let Some(ref re) = restage_err {
        text.push_str(&format!(
            "\nnext incident restage failed ({}): {}",
            re.code.as_str(),
            re.detail
        ));
    }
    let mut payload = json!({
        "ok": false,
        "pilot": key.name(),
        "receipt": receipt,
        "next_incident_dir": next_incident_dir.as_ref().map(|d| d.to_string_lossy().to_string())
    });
    if let Some(ref re) = restage_err {
        payload["restage_error_code"] = json!(re.code.as_str());
        payload["restage_error_detail"] = json!(re.detail);
    }
    Ok(CmdOutput {
        exit_code,
        json: payload,
        text,
    })
}

fn cmd_witness(
    ctx: &Ctx,
    pilot_raw: &str,
    rounds: u32,
    seed: Option<u64>,
    pilots_dir: Option<&Path>,
    policy: OraclePolicy,
) -> SbResult<CmdOutput> {
    let key = parse_pilot_key(pilot_raw, pilots_dir)?;
    let rep = witness::run_for_key(ctx, &key, pilots_dir, rounds, seed, policy)?;
    let exit_code = if !rep.clean && !rep.rolled_back { 3 } else { 0 };
    let text = if rep.clean {
        format!(
            "witness {} CLEAN (gen={}, rounds={})",
            key.name(),
            rep.new_gen,
            rounds
        )
    } else if rep.rolled_back {
        format!(
            "witness {} HIT (failed={}, class={}) -> promoted={} ROLLED BACK to gen={}",
            key.name(),
            rep.failed_count,
            rep.class.as_deref().unwrap_or("mismatch"),
            rep.promoted_sha256.as_deref().unwrap_or("-"),
            rep.new_gen
        )
    } else {
        format!(
            "witness {} HIT (failed={}, class={}) -> DEGRADED_NEEDS_HEAL (both banks failed)",
            key.name(),
            rep.failed_count,
            rep.class.as_deref().unwrap_or("mismatch")
        )
    };
    Ok(CmdOutput {
        exit_code,
        json: json!({"ok": exit_code == 0, "pilot": key.name(), "report": rep}),
        text,
    })
}

fn cmd_rollback(ctx: &Ctx, pilot_raw: &str, pilots_dir: Option<&Path>) -> SbResult<CmdOutput> {
    let key = parse_pilot_key(pilot_raw, pilots_dir)?;
    if let Some(p) = key.as_builtin() {
        let lock = fsx::lock_pilot(&ctx.state, p)?;
        let mut bank = Bank::load(ctx, p)?;
        let new_gen = bank.rollback(ctx, &lock, Actor::Owner, "manual CLI rollback")?;
        let h = bank.head();
        let text = format!(
            "rollback {} -> gen={} active={} status={:?}",
            p.name(),
            new_gen,
            h.active.as_str(),
            h.status
        );
        return Ok(CmdOutput {
            exit_code: 0,
            json: json!({"ok": true, "pilot": p.name(), "gen": new_gen, "head": h}),
            text,
        });
    }
    let lock = fsx::lock_key(&ctx.state, &key)?;
    let mut bank = BankCore::load_locked(ctx, &key, pilots_dir, &lock)?;
    let new_gen = bank.rollback(ctx, &lock, Actor::Owner, "manual CLI rollback")?;
    let h = bank.head();
    let text = format!(
        "rollback {} -> gen={} active={} status={:?}",
        key.name(),
        new_gen,
        h.active.as_str(),
        h.status
    );
    Ok(CmdOutput {
        exit_code: 0,
        json: json!({"ok": true, "pilot": key.name(), "gen": new_gen, "head": h}),
        text,
    })
}

fn cmd_ledger(
    ctx: &Ctx,
    pilot_raw: &str,
    since: Option<u64>,
    repair_torn_tail: bool,
    pilots_dir: Option<&Path>,
) -> SbResult<CmdOutput> {
    let key = parse_pilot_key(pilot_raw, pilots_dir)?;
    let lpath = bank::ledger_path_for_key(ctx, &key);
    if let Some(p) = key.as_builtin() {
        if repair_torn_tail {
            let lock = fsx::lock_pilot(&ctx.state, p)?;
            let repaired = ledger::repair_torn_tail(&lpath, &lock)?;
            drop(lock);
            // Reconcile head.json with the newly appended repair entry
            let _ = Bank::load(ctx, p)?;
            let text = match &repaired {
                Some(e) => format!(
                    "repaired torn tail on {} (logged seq={}): {}",
                    p.name(),
                    e.seq,
                    e.detail
                ),
                None => format!("ledger on {} is already clean (no torn tail)", p.name()),
            };
            return Ok(CmdOutput {
                exit_code: 0,
                json: json!({"ok": true, "pilot": p.name(), "repaired": repaired.is_some(), "entry": repaired}),
                text,
            });
        }

        let entries = ledger::read_verified(&lpath)?;
        let min_seq = since.unwrap_or(1);
        let filtered: Vec<_> = entries.into_iter().filter(|e| e.seq >= min_seq).collect();
        let mut lines = Vec::with_capacity(filtered.len());
        for e in &filtered {
            lines.push(format!(
                "#{:<4} {} gen={:<3} active={} {:<14} {:<7} {}",
                e.seq,
                e.ts,
                e.r#gen,
                e.active.as_str(),
                e.event,
                e.actor.as_str(),
                e.detail
            ));
        }
        return Ok(CmdOutput {
            exit_code: 0,
            json: json!({"ok": true, "pilot": p.name(), "count": filtered.len(), "entries": filtered}),
            text: lines.join("\n"),
        });
    }

    if repair_torn_tail {
        let lock = fsx::lock_key(&ctx.state, &key)?;
        let repaired = ledger::repair_torn_tail_for_key(&lpath, &lock)?;
        drop(lock);
        let _ = BankCore::load(ctx, &key, pilots_dir)?;
        let text = match &repaired {
            Some(e) => format!(
                "repaired torn tail on {} (logged seq={}): {}",
                key.name(),
                e.seq,
                e.detail
            ),
            None => format!("ledger on {} is already clean (no torn tail)", key.name()),
        };
        return Ok(CmdOutput {
            exit_code: 0,
            json: json!({"ok": true, "pilot": key.name(), "repaired": repaired.is_some(), "entry": repaired}),
            text,
        });
    }

    let entries = ledger::read_verified_for_key(&lpath)?;
    let min_seq = since.unwrap_or(1);
    let filtered: Vec<_> = entries.into_iter().filter(|e| e.seq >= min_seq).collect();
    let mut lines = Vec::with_capacity(filtered.len());
    for e in &filtered {
        lines.push(format!(
            "#{:<4} {} gen={:<3} active={} {:<14} {:<7} {}",
            e.seq,
            e.ts,
            e.r#gen,
            e.active.as_str(),
            e.event,
            e.actor.as_str(),
            e.detail
        ));
    }
    Ok(CmdOutput {
        exit_code: 0,
        json: json!({"ok": true, "pilot": key.name(), "count": filtered.len(), "entries": filtered}),
        text: lines.join("\n"),
    })
}

fn cmd_bench(
    ctx: &Ctx,
    pilot_raw: &str,
    full: bool,
    mb: u32,
    pilots_dir: Option<&Path>,
) -> SbResult<CmdOutput> {
    let key = parse_pilot_key(pilot_raw, pilots_dir)?;
    let p = key.as_builtin().ok_or_else(|| {
        SbError::new(
            ErrCode::ErrUsage,
            format!(
                "bench supports built-in pilots only (got custom pilot '{}'); run the custom pilot's bench/ref.py or integration benchmark",
                key.name()
            ),
        )
    })?;
    let result = bench::run(ctx, p, full, mb)?;
    let text = format!(
        "bench {} ({}, {} MB): {}",
        p.name(),
        if full { "full" } else { "quick" },
        mb,
        serde_json::to_string(&result).unwrap_or_default()
    );
    Ok(CmdOutput {
        exit_code: 0,
        json: result,
        text,
    })
}

fn cmd_new(
    root: &Path,
    slug: String,
    dir: PathBuf,
    input_kind: InputKind,
    in_repo: bool,
) -> SbResult<CmdOutput> {
    let rep = custom::scaffold_pilot(&ScaffoldOpts {
        slug,
        dir,
        input_kind,
        in_repo,
        repo_root: root.to_path_buf(),
    })?;
    let text = format!(
        "scaffolded custom pilot '{}' -> {} ({} files, oracle_sha256={})",
        rep.slug,
        rep.dir.display(),
        rep.files.len(),
        &rep.oracle_sha256[..12]
    );
    Ok(CmdOutput {
        exit_code: 0,
        json: json!({
            "ok": true,
            "pilot": rep.slug,
            "dir": rep.dir.to_string_lossy(),
            "files": rep.files,
            "oracle_sha256": rep.oracle_sha256
        }),
        text,
    })
}

#[allow(clippy::too_many_arguments)]
fn cmd_ingest_dot(
    ctx: &Ctx,
    dir: &Path,
    pilot: Option<&str>,
    entry: Option<&str>,
    with_witness: bool,
    witness_rounds: u32,
    archive_mode: ArchiveMode,
    watch: bool,
    interval_ms: u64,
    max_ticks: Option<u64>,
    pilots_dir: Option<&Path>,
    allow_external_oracle: bool,
    seed: u64,
) -> SbResult<CmdOutput> {
    let key_filter = pilot.map(|p| parse_pilot_key(p, pilots_dir)).transpose()?;
    let ingest = IngestOpts {
        pilots_dir: pilots_dir.map(PathBuf::from),
        allow_external_oracle,
        with_witness,
        witness_rounds,
        archive_mode,
        seed,
    };

    if watch {
        let wopts = WatchOpts {
            ingest,
            interval_ms,
            max_ticks,
            ..WatchOpts::default()
        };
        let rep = inbox::watch_loop(ctx, dir, key_filter.as_ref(), &wopts)?;
        let exit_code = if let Some(first_err) = rep.errors.first() {
            first_err.error_code.exit_code() as u8
        } else {
            0
        };
        let text = format!(
            "ingest-dot --watch finished: ticks={} outcomes={} errors={}",
            rep.ticks,
            rep.outcomes.len(),
            rep.errors.len()
        );
        return Ok(CmdOutput {
            exit_code,
            json: json!({
                "ok": exit_code == 0,
                "watch": true,
                "ticks": rep.ticks,
                "outcomes": rep.outcomes,
                "errors": rep.errors
            }),
            text,
        });
    }

    let outcomes = inbox::ingest_once(ctx, dir, key_filter.as_ref(), entry, &ingest)?;
    let mut exit_code: u8 = 0;
    let mut lines = Vec::with_capacity(outcomes.len());
    for o in &outcomes {
        if !o.deduplicated && o.verdict != "ACCEPTED" && exit_code == 0 {
            exit_code = o.error_code.map(|c| c.exit_code() as u8).unwrap_or(1);
        }
        lines.push(format!(
            "{} [{}] {} gen={}->{}{}: {}",
            o.filename,
            o.pilot,
            o.verdict,
            o.base_gen,
            o.current_gen,
            if o.deduplicated { " (dedup)" } else { "" },
            o.detail
        ));
    }
    let text = if lines.is_empty() {
        "ingest-dot: 0 matching entries ingested".to_string()
    } else {
        lines.join("\n")
    };
    Ok(CmdOutput {
        exit_code,
        json: json!({
            "ok": exit_code == 0,
            "count": outcomes.len(),
            "outcomes": outcomes
        }),
        text,
    })
}

fn cmd_doctor_status(
    root: &Path,
    state: Option<&Path>,
    pilot: Option<&str>,
    inbox_dir: Option<&Path>,
    pilots_dir: Option<&Path>,
) -> SbResult<CmdOutput> {
    let ctx = Ctx::open_readonly(root, state, None)?;
    let key_filter = pilot.map(|p| parse_pilot_key(p, pilots_dir)).transpose()?;
    let rep = inbox::doctor_status(&ctx, key_filter.as_ref(), pilots_dir, inbox_dir)?;
    let mut lines = Vec::with_capacity(rep.pilots.len());
    for p in &rep.pilots {
        lines.push(format!(
            "{:<24} status={:<19} gen={:<3} active={} attempts={}/{} pending_inbox={}",
            p.pilot,
            p.status,
            p.r#gen,
            p.active.as_deref().unwrap_or("-"),
            p.attempts_used,
            MAX_ATTEMPTS,
            p.pending_inbox_files
        ));
    }
    Ok(CmdOutput {
        exit_code: 0,
        json: json!({
            "ok": true,
            "pilots": rep.pilots,
            "inbox_configured": rep.inbox_configured,
            "inbox_files": rep.inbox_files
        }),
        text: lines.join("\n"),
    })
}

fn run_tamper_selfcheck(root: &Path, src_pilot_state: &Path, base_tmp: &Path) -> bool {
    let p = PilotId::RuPriceNormalizer;
    let check_bank = || -> bool {
        let st = base_tmp.join("tamper-bank");
        let dst = st.join(p.name());
        if copy_dir_recursive(src_pilot_state, &dst).is_err() {
            return false;
        }
        let Ok(ctx) = Ctx::open(root, Some(&st)) else {
            return false;
        };
        let Ok(bank) = Bank::load(&ctx, p) else {
            return false;
        };
        let sha = bank.active().sha256().to_string();
        let bpath = dst.join("banks").join(format!("{sha}.wasm"));
        let Ok(mut bytes) = fs::read(&bpath) else {
            return false;
        };
        if bytes.is_empty() {
            return false;
        }
        bytes[0] ^= 0xff;
        if fs::write(&bpath, &bytes).is_err() {
            return false;
        }
        matches!(Bank::load(&ctx, p), Err(e) if e.code == ErrCode::ErrBankHashMismatch)
    };

    let check_ledger = || -> bool {
        let st = base_tmp.join("tamper-ledger");
        let dst = st.join(p.name());
        if copy_dir_recursive(src_pilot_state, &dst).is_err() {
            return false;
        }
        let lpath = dst.join("ledger.jsonl");
        let Ok(mut text) = fs::read_to_string(&lpath) else {
            return false;
        };
        if !text.contains("\"init\"") {
            return false;
        }
        text = text.replacen("\"init\"", "\"swap\"", 1);
        if fs::write(&lpath, text.as_bytes()).is_err() {
            return false;
        }
        let Ok(ctx) = Ctx::open(root, Some(&st)) else {
            return false;
        };
        matches!(Bank::load(&ctx, p), Err(e) if e.code == ErrCode::ErrLedgerIntegrity)
    };

    let check_torn_tail = || -> bool {
        let st = base_tmp.join("tamper-torn");
        let dst = st.join(p.name());
        if copy_dir_recursive(src_pilot_state, &dst).is_err() {
            return false;
        }
        let lpath = dst.join("ledger.jsonl");
        let Ok(mut bytes) = fs::read(&lpath) else {
            return false;
        };
        bytes.extend_from_slice(b"{\"v\":1,\"seq\":999,\"torn\":");
        if fs::write(&lpath, &bytes).is_err() {
            return false;
        }
        let Ok(ctx) = Ctx::open(root, Some(&st)) else {
            return false;
        };
        if !matches!(Bank::load(&ctx, p), Err(e) if e.code == ErrCode::ErrLedgerIntegrity) {
            return false;
        }
        let Ok(lock) = fsx::lock_pilot(&st, p) else {
            return false;
        };
        if !matches!(ledger::repair_torn_tail(&lpath, &lock), Ok(Some(_))) {
            return false;
        }
        drop(lock);
        Bank::load(&ctx, p).is_ok()
    };

    check_bank() && check_ledger() && check_torn_tail()
}

fn run_witness_rollback_selfcheck(root: &Path, base_tmp: &Path, seed: u64) -> Option<Vec<u8>> {
    let st = base_tmp.join("witness-rollback");
    let ctx = Ctx::open(root, Some(&st)).ok()?;
    let p = PilotId::RuPriceNormalizer;
    Bank::init(&ctx, p, true, seed).ok()?;
    let lock = fsx::lock_pilot(&st, p).ok()?;
    let mut bank = Bank::load(&ctx, p).ok()?;
    bank.fault(&ctx, &lock).ok()?;
    drop(lock);
    let rep = witness::run(&ctx, p, 200, Some(seed)).ok()?;
    if rep.clean || !rep.rolled_back || rep.promoted_sha256.is_none() || rep.new_gen != 3 {
        return None;
    }
    let reloaded = Bank::load(&ctx, p).ok()?;
    if reloaded.head().r#gen != 3 || reloaded.head().promoted_count < 1 {
        return None;
    }
    let prom_path = st.join(p.name()).join("promoted.jsonl");
    let vecs = pilot::load_vectors(&prom_path).ok()?;
    if vecs.is_empty() {
        return None;
    }
    // Verify the rolled-back good bank passes every promoted vector in Wasmtime (S4-13)
    for v in &vecs {
        let (out, _, _) = reloaded.eval(&v.input, true);
        if out != v.expect {
            return None;
        }
    }
    fs::read(&prom_path).ok()
}

fn cmd_verify(
    root: &Path,
    explicit_state: Option<&Path>,
    quick: bool,
    seed: u64,
) -> SbResult<CmdOutput> {
    // A-S-12: Validate scratch state BEFORE opening/writing anything.
    if let Some(st) = explicit_state {
        validate_verify_scratch_state(root, st)?;
    }

    // A-S-06: Strictly verify compiled binary provenance matches live normative source tree
    // BEFORE checks whenever a source tree is present. Installed binary-only release bundles
    // (no Cargo.toml/src/build.rs/Cargo.lock/verify.mjs/crates/.grace) still hash their on-disk
    // bundled assets and emit explicit `source_tree_present: false` without faking a match or
    // writing `.grace/evidence/evidence.json`.
    let source_tree_present = has_source_tree(root);
    let built_source_sha256 = specbank::build_info::BUILT_SOURCE_SHA256.to_string();
    let disk_source_sha256 = compute_code_hash_full(root)?;
    let code_hash = disk_source_sha256[..16].to_string();
    let binary_sha256 = compute_current_exe_sha256()?;
    if source_tree_present && built_source_sha256 != disk_source_sha256 {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!(
                "BUILD_SOURCE_MISMATCH: running binary was built from source {built_source_sha256} (profile={}, target={}, rustc={}) but target root '{}' has on-disk source {disk_source_sha256}; rebuild specbank before verifying",
                specbank::build_info::BUILT_PROFILE,
                specbank::build_info::BUILT_TARGET,
                specbank::build_info::BUILT_RUSTC_VERSION,
                root.display()
            ),
        ));
    }

    let tc = compiler::locate()?;

    let owned_tmp = if explicit_state.is_none() {
        Some(make_temp_state_dir("specbank-verify-cli")?)
    } else {
        None
    };
    let verify_state = explicit_state
        .map(PathBuf::from)
        .unwrap_or_else(|| owned_tmp.clone().expect("created above"));
    let selfcheck_tmp = make_temp_state_dir("specbank-selfcheck")?;

    let result = (|| -> SbResult<Evidence> {
        let vctx = Ctx::open(root, Some(&verify_state))?;
        let mut pilots_ev = BTreeMap::new();
        let mut all_pilots_ok = true;
        let mut validator_features_hex = String::from("0x0");

        for (idx, p) in PilotId::ALL.iter().copied().enumerate() {
            let p_seed = seed.wrapping_add((idx as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let bank = Bank::init(&vctx, p, true, p_seed)?;
            let good_sha = bank.active().sha256().to_string();
            validator_features_hex =
                format!("0x{:x}", bank.active().audit_report().validator_features);

            let good_src = fs::read(pilot::pilot_dir(root, p).join("slot.c"))?;
            let (maybe_build, rep) = oracle::run_pre_g3(&vctx, p, &good_src, p_seed);
            let pre_g3_ok = maybe_build.is_some() && rep.receipt.is_none() && rep.marks.pre_g4_ok();

            let g1_n = rep.stats["g1"]["n"].as_u64().unwrap_or(0) as usize;
            let g2_c2 = rep.stats["g2"]["c2"].as_u64().unwrap_or(0) as usize;
            let g2_fuzz = rep.stats["g2"]["fuzz_n"].as_u64().unwrap_or(0) as usize;
            let fwd = rep.stats["g2"]["f_eq_w"]["fwd"].as_bool().unwrap_or(false);
            let rev = rep.stats["g2"]["f_eq_w"]["rev"].as_bool().unwrap_or(false);
            let shuf = rep.stats["g2"]["f_eq_w"]["shuf"].as_bool().unwrap_or(false);
            let fuel_max = rep.stats["g2"]["fuel_max"].as_u64().unwrap_or(0);
            let fuel_ratio_max = rep.stats["g2"]["fuel_ratio_max"].as_f64().unwrap_or(0.0);
            let g3_n = rep.stats["g3"]["n"].as_u64().unwrap_or(0) as usize;
            let mut laws_map = BTreeMap::new();
            if let Some(obj) = rep.stats["g3"]["laws"].as_object() {
                for (k, v) in obj {
                    laws_map.insert(k.clone(), v.as_u64().unwrap_or(0) as u32);
                }
            }

            let spec = pilot::load_spec(root, p)?;
            let g4_ok = bank.head().status == specbank::bank::Status::Healthy;

            let mut_vals = oracle::mutant_matrix(&vctx, p, p_seed)?;
            let mut faulty_rejected_at = String::from("survived");
            let mut mutants = Vec::new();
            let mut all_killed = !mut_vals.is_empty();
            for mv in &mut_vals {
                let file = mv["file"].as_str().unwrap_or("").to_string();
                let killed = mv["killed"].as_bool().unwrap_or(false);
                let killed_by = mv["killed_by"].as_str().unwrap_or("survived").to_string();
                if !killed {
                    all_killed = false;
                }
                if file == "faulty.c" {
                    faulty_rejected_at = killed_by;
                } else {
                    mutants.push(MutantKill { file, killed_by });
                }
            }

            let pilot_ok = pre_g3_ok
                && g4_ok
                && all_killed
                && faulty_rejected_at == "g1"
                && !mutants.is_empty();
            if !pilot_ok {
                all_pilots_ok = false;
            }

            pilots_ev.insert(
                p.name().to_string(),
                PilotEvidence {
                    good_wasm_sha256: good_sha,
                    gates: EvGates {
                        g0: "pass".to_string(),
                        g1: EvG1 {
                            pass: pre_g3_ok,
                            n: g1_n,
                        },
                        g2: EvG2 {
                            pass: pre_g3_ok && fwd && rev && shuf,
                            c2: g2_c2,
                            fuzz_n: g2_fuzz,
                            f_eq_w: EvFeqW { fwd, rev, shuf },
                        },
                        g3: EvG3 {
                            pass: pre_g3_ok && !laws_map.is_empty(),
                            n: g3_n,
                            laws: laws_map,
                        },
                        g4: EvG4 {
                            pass: g4_ok,
                            k: spec.canary_k,
                        },
                    },
                    seed: format!("{p_seed:016x}"),
                    fuel_max,
                    fuel_ratio_max,
                    faulty_rejected_at,
                    mutants,
                    v8_parity: false,
                },
            );
        }

        // Negative proofs over fixtures/evil/*
        let neg_vals = oracle::negative_proofs(&vctx)?;
        let mut negative_proofs = Vec::with_capacity(neg_vals.len());
        let mut neg_all_ok = !neg_vals.is_empty();
        for nv in &neg_vals {
            let fixture = nv["fixture"].as_str().unwrap_or("").to_string();
            let expected = nv["expected"].as_str().unwrap_or("").to_string();
            let actual = nv["actual"].as_str().unwrap_or("").to_string();
            let state_unchanged = nv["state_unchanged"].as_bool().unwrap_or(false);
            let pass = nv["pass"].as_bool().unwrap_or(false);
            if !pass || !state_unchanged {
                neg_all_ok = false;
            }
            negative_proofs.push(NegativeProof {
                fixture,
                expected,
                actual,
                state_unchanged,
            });
        }

        let has_neg_pass = |fname: &str| -> bool {
            neg_vals.iter().any(|nv| {
                nv["fixture"].as_str() == Some(fname) && nv["pass"].as_bool().unwrap_or(false)
            })
        };

        // Security tests
        let syn_probe = ["leaked sk", "-1234567890abcdef1234 token"]
            .concat()
            .into_bytes();
        let mut scrub_secret_files = vec![("probe.txt".to_string(), syn_probe)];
        let scrub_secret_ok = matches!(
            doctor::scrub(&mut scrub_secret_files, &[]),
            Err(e) if e.code == ErrCode::ErrSecretLeak
        );

        let hidden = witness::hidden_inputs(&vctx, PilotId::RuPriceNormalizer)?;
        let witness_fw_ok = if let Some(sample) = hidden.iter().find(|h| h.len() >= 8) {
            let mut fw_files = vec![("pack-1.txt".to_string(), sample.clone())];
            matches!(
                doctor::scrub(&mut fw_files, &hidden),
                Err(e) if e.code == ErrCode::ErrWitnessLeak
            )
        } else {
            false
        };

        let web_no_innerhtml_ok = check_web_zero_innerhtml(root);
        let promoted_bytes = run_witness_rollback_selfcheck(root, &selfcheck_tmp, seed);
        let witness_rollback_ok = promoted_bytes.is_some();

        let security_tests = vec![
            SecurityTest {
                id: "R-SEC-CC.lint-embed".into(),
                pass: has_neg_pass("embed.c"),
            },
            SecurityTest {
                id: "R-SEC-CC.lint-asm-incbin".into(),
                pass: has_neg_pass("incbin.c"),
            },
            SecurityTest {
                id: "R-SEC-CC.lint-paste".into(),
                pass: has_neg_pass("paste_asm.c") && has_neg_pass("paste_pragma.c"),
            },
            SecurityTest {
                id: "R-SEC-CC.lint-comment-directive".into(),
                pass: has_neg_pass("comment_embed.c"),
            },
            SecurityTest {
                id: "R-SEC-CC.lint-file-macros".into(),
                pass: has_neg_pass("file_macro.c"),
            },
            SecurityTest {
                id: "R-SEC-ROLES.scrub-fail-closed".into(),
                pass: scrub_secret_ok,
            },
            SecurityTest {
                id: "R-SEC-ROLES.hidden-never-staged".into(),
                pass: witness_fw_ok,
            },
            SecurityTest {
                id: "R-SEC-UI.no-innerhtml".into(),
                pass: web_no_innerhtml_ok,
            },
            SecurityTest {
                id: "R-WITNESS.rollback-on-hit".into(),
                pass: witness_rollback_ok,
            },
        ];
        let sec_all_ok = security_tests.iter().all(|s| s.pass);

        // Tamper test on isolated copy of initialized ru-price-normalizer (before forwarding promoted.jsonl)
        let tamper_pass = run_tamper_selfcheck(
            root,
            &verify_state.join(PilotId::RuPriceNormalizer.name()),
            &selfcheck_tmp,
        );

        // S4-13: Forward sanitized public promoted.jsonl from isolated witness selfcheck into
        // verify_state/ru-price-normalizer/promoted.jsonl and verify on the good bank so V8 parity
        // executes the exact promoted vector(s) too.
        let mut promoted_handoff_ok = false;
        if let Some(ref pbytes) = promoted_bytes {
            let p = PilotId::RuPriceNormalizer;
            let good_bank = Bank::load(&vctx, p)?;
            let prom_dst = verify_state.join(p.name()).join("promoted.jsonl");
            fsx::atomic_write(&prom_dst, pbytes)?;
            let pvecs = pilot::load_vectors(&prom_dst)?;
            promoted_handoff_ok = !pvecs.is_empty()
                && pvecs
                    .iter()
                    .all(|v| good_bank.eval(&v.input, true).0 == v.expect);
        }

        let overall_pass =
            all_pilots_ok && neg_all_ok && sec_all_ok && tamper_pass && promoted_handoff_ok;

        Ok(Evidence {
            schema: EVIDENCE_SCHEMA.to_string(),
            ts: now_utc(),
            code_hash: code_hash.clone(),
            source_tree_present,
            built_source_sha256: built_source_sha256.clone(),
            disk_source_sha256: disk_source_sha256.clone(),
            binary_sha256: binary_sha256.clone(),
            toolchain: EvidenceToolchain {
                clang: tc.version.clone(),
                rustc: probe_cmd_version("rustc", &["--version"]),
                engine: ENGINE_ID.to_string(),
                wasmparser: "0.263.0".to_string(),
                validator_features: validator_features_hex,
                node: probe_cmd_version("node", &["--version"]),
                python: probe_python_version(),
            },
            pilots: pilots_ev,
            negative_proofs,
            security_tests,
            tamper_test: PassFlag { pass: tamper_pass },
            ui_e2e: None,
            verdict: if overall_pass { "PASS" } else { "FAIL" }.to_string(),
        })
    })();

    let _ = fs::remove_dir_all(&selfcheck_tmp);
    if let Some(ref tmp) = owned_tmp {
        let _ = fs::remove_dir_all(tmp);
    }

    let ev = result?;
    // S4-12 + A-S-06: Recompute full normalized-LF source SHA-256 and executable SHA-256 AFTER checks
    // before publishing PASS or writing evidence.json.
    let source_tree_after = has_source_tree(root);
    if source_tree_after != source_tree_present {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!(
                "BUILD_SOURCE_MISMATCH: source tree presence changed mid-verify (before={source_tree_present} after={source_tree_after})"
            ),
        ));
    }
    let disk_after_full = compute_code_hash_full(root)?;
    let code_hash_after = &disk_after_full[..16];
    if disk_after_full != disk_source_sha256 {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!(
                "mid-run code edit detected during verify: before={code_hash} after={code_hash_after} (before_sha256={disk_source_sha256} after_sha256={disk_after_full})"
            ),
        ));
    }
    if source_tree_present && disk_after_full != built_source_sha256 {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!(
                "BUILD_SOURCE_MISMATCH: post-verify source {disk_after_full} != built {built_source_sha256}"
            ),
        ));
    }
    let binary_sha_after = compute_current_exe_sha256()?;
    if binary_sha_after != binary_sha256 {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!(
                "BUILD_SOURCE_MISMATCH: running executable changed mid-verify (before={binary_sha256} after={binary_sha_after})"
            ),
        ));
    }

    let skip_write = quick
        || !source_tree_present
        || env::var("SPECBANK_NO_WRITE_EVIDENCE").as_deref() == Ok("1");
    if !skip_write {
        let ev_path = root.join(".grace").join("evidence").join("evidence.json");
        let pretty = serde_json::to_string_pretty(&ev)
            .map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))?;
        fsx::atomic_write(&ev_path, format!("{pretty}\n").as_bytes())?;
    }

    let exit_code = if ev.verdict == "PASS" { 0 } else { 1 };
    let text = format!(
        "specbank verify: verdict={} code_hash={} pilots={} negative={} sec={} tamper={}",
        ev.verdict,
        ev.code_hash,
        ev.pilots.len(),
        ev.negative_proofs.len(),
        ev.security_tests.len(),
        ev.tamper_test.pass
    );
    Ok(CmdOutput {
        exit_code,
        json: serde_json::to_value(&ev).unwrap_or(Value::Null),
        text,
    })
}
// END_BLOCK_SUBCOMMANDS

// START_BLOCK_MAIN
fn run_cli(globals: GlobalOpts, cmd: Command) -> SbResult<CmdOutput> {
    if matches!(cmd, Command::Help) {
        return Ok(CmdOutput {
            exit_code: 0,
            json: json!({"ok": true, "usage": usage_text()}),
            text: usage_text().trim_end().to_string(),
        });
    }
    if matches!(cmd, Command::Version) {
        let ver = env!("CARGO_PKG_VERSION");
        return Ok(CmdOutput {
            exit_code: 0,
            json: json!({"ok": true, "name": "specbank", "version": ver}),
            text: format!("specbank {ver}"),
        });
    }

    let allow_state_only = matches!(
        cmd,
        Command::Status { .. }
            | Command::DoctorStatus { .. }
            | Command::Serve { .. }
            | Command::Eval { .. }
    );
    let root = find_repo_root(
        globals.root.as_deref(),
        globals.state.as_deref(),
        allow_state_only,
    )?;
    let seed = globals.seed.unwrap_or_else(random_seed_u64);

    if let Command::Eval {
        pilot,
        input,
        warm,
        allow_degraded,
        no_canary,
    } = cmd
    {
        return cmd_eval(
            &root,
            globals.state.as_deref(),
            globals.pilots_dir.as_deref(),
            &pilot,
            &input,
            warm,
            allow_degraded,
            no_canary,
        );
    }

    if let Command::Serve { mode } = cmd {
        if globals.json {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                "serve --stdio cannot be combined with --json",
            ));
        }
        serve::run_stdio(ServeOpts {
            root,
            state: globals.state,
            pilots_dir: globals.pilots_dir,
            mode,
        })?;
        return Ok(CmdOutput {
            exit_code: 0,
            json: Value::Null,
            text: String::new(),
        });
    }

    if let Command::New {
        slug,
        dir,
        input_kind,
        in_repo,
    } = cmd
    {
        return cmd_new(&root, slug, dir, input_kind, in_repo);
    }

    if let Command::DoctorStatus { pilot, inbox } = cmd {
        let pilots_canon = globals
            .pilots_dir
            .as_deref()
            .map(custom::validate_pilots_dir)
            .transpose()?;
        return cmd_doctor_status(
            &root,
            globals.state.as_deref(),
            pilot.as_deref(),
            inbox.as_deref(),
            pilots_canon.as_deref(),
        );
    }

    if let Command::Verify { quick } = cmd {
        return cmd_verify(&root, globals.state.as_deref(), quick, seed);
    }

    let pilots_canon = globals
        .pilots_dir
        .as_deref()
        .map(custom::validate_pilots_dir)
        .transpose()?;
    let pilots_dir = pilots_canon.as_deref();
    let policy = OraclePolicy::new(globals.allow_external_oracle);
    let ctx = Ctx::open(&root, globals.state.as_deref())?;
    match cmd {
        Command::Help
        | Command::Version
        | Command::Eval { .. }
        | Command::Serve { .. }
        | Command::New { .. }
        | Command::DoctorStatus { .. }
        | Command::Verify { .. } => unreachable!(),
        Command::Status { pilot } => cmd_status(&ctx, pilot.as_deref(), pilots_dir),
        Command::Init { pilot, from_good } => {
            cmd_init(&ctx, &pilot, from_good, seed, pilots_dir, policy)
        }
        Command::Build { pilot, src } => cmd_build(&ctx, &pilot, &src, pilots_dir),
        Command::Fault { pilot } => cmd_fault(&ctx, &pilot, pilots_dir),
        Command::Attack { pilot, kind } => cmd_attack(&ctx, &pilot, &kind, pilots_dir, policy),
        Command::Stage { pilot, retry_from } => {
            cmd_stage(&ctx, &pilot, retry_from.as_deref(), pilots_dir)
        }
        Command::Heal {
            pilot,
            from_dot,
            src,
            incident,
        } => cmd_heal(
            &ctx,
            &pilot,
            from_dot.as_deref(),
            src.as_deref(),
            incident.as_deref(),
            seed,
            pilots_dir,
            policy,
        ),
        Command::Witness { pilot, rounds } => {
            cmd_witness(&ctx, &pilot, rounds, globals.seed, pilots_dir, policy)
        }
        Command::Rollback { pilot } => cmd_rollback(&ctx, &pilot, pilots_dir),
        Command::Ledger {
            pilot,
            since,
            repair_torn_tail,
        } => cmd_ledger(&ctx, &pilot, since, repair_torn_tail, pilots_dir),
        Command::Bench { pilot, full, mb } => cmd_bench(&ctx, &pilot, full, mb, pilots_dir),
        Command::IngestDot {
            dir,
            pilot,
            entry,
            with_witness,
            witness_rounds,
            archive_mode,
            watch,
            interval_ms,
            max_ticks,
        } => cmd_ingest_dot(
            &ctx,
            &dir,
            pilot.as_deref(),
            entry.as_deref(),
            with_witness,
            witness_rounds,
            archive_mode,
            watch,
            interval_ms,
            max_ticks,
            pilots_dir,
            globals.allow_external_oracle,
            seed,
        ),
        Command::Ui { port, dot_inbox } => {
            ui::serve_with_opts(
                ctx,
                ui::UiServeOpts {
                    port,
                    dot_inbox,
                    pilots_dir: pilots_canon,
                },
            )?;
            Ok(CmdOutput {
                exit_code: 0,
                json: json!({"ok": true}),
                text: String::new(),
            })
        }
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<std::ffi::OsString> = env::args_os().skip(1).collect();
    let want_json_fallback = has_json_flag_os(&raw_args);

    let (globals, cmd) = match parse_args_os(&raw_args) {
        Ok(v) => v,
        Err(e) => {
            if want_json_fallback {
                println!(
                    "{}",
                    json!({"ok": false, "error_code": e.code.as_str(), "detail": e.detail})
                );
            } else {
                eprintln!("{e}");
            }
            return ExitCode::from(e.exit_code() as u8);
        }
    };

    let want_json = globals.json;
    match run_cli(globals, cmd) {
        Ok(out) => {
            if want_json {
                println!(
                    "{}",
                    serde_json::to_string(&out.json).unwrap_or_else(|_| "{}".into())
                );
            } else if !out.text.is_empty() {
                println!("{}", out.text);
            }
            ExitCode::from(out.exit_code)
        }
        Err(e) => {
            if want_json {
                println!(
                    "{}",
                    json!({"ok": false, "error_code": e.code.as_str(), "detail": e.detail})
                );
            } else {
                eprintln!("{e}");
            }
            ExitCode::from(e.exit_code() as u8)
        }
    }
}
// END_BLOCK_MAIN
