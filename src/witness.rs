// START_MODULE_CONTRACT
// Module: M-WITNESS
// Purpose: Independent hidden Witness runner (SPEC.md §3.3, §5.6, §5.8).
//   Reads `pilots/<p>/hidden/witness_hidden.jsonl` (skipping consumed vectors) plus
//   deterministic seeded probes from `state/<p>/witness.seed`, evaluates active bank (F-mode)
//   against `RustReference`. On reproducible hit: promotes ONLY the ONE shortest counterexample
//   to `state/<p>/promoted.jsonl`, marks it consumed in `witness_consumed.jsonl`, writes a
//   redacted `{stage:"witness", failed_count, class}` receipt (never leaking other hidden inputs),
//   quarantines the failed active SHA, and tests standby (G0 + G1 + G3a) -> rollback (gen+1,
//   actor WITNESS) or sets `DEGRADED_NEEDS_HEAL` + fails closed `ERR_BOTH_BANKS_FAILED` (exit 3).
// Scope: WitnessReport, run, hidden_inputs.
// Depends: M-ERROR, M-ABI, M-EXEC, M-BANK, M-FSX, M-LEDGER, M-PILOT, M-REFERENCE, M-ORACLE, M-SCHEMA
// Links: R-WITNESS.promote-one, R-WITNESS.rollback-on-hit, R-WITNESS.both-fail-degraded,
//   R-SEC-ROLES.hidden-never-staged, R-SEC-ROLES.witness-summary-only, R-GOLDEN.promoted-permanent
// Keywords: witness, hidden pool, counterexample promotion, promoted.jsonl, rollback, quarantine, firewall
// END_MODULE_CONTRACT
// START_MODULE_MAP
// WitnessReport           summary returned by witness::run (never carries unpromoted hidden inputs)
// run                     full hidden + seeded witness check for frozen v1 PilotId
// run_for_key             full hidden + seeded witness check for PilotKey (built-in or custom with OracleError isolation)
// run_for_key_bound       locked snapshot-bound witness check verifying (expected_gen, expected_wasm_sha) before exec/commit
// hidden_inputs           returns raw hidden input bytes via load_hidden_inputs_only (ZERO oracle calls)
// hidden_inputs_for_key   returns raw hidden input bytes for PilotKey via load_hidden_inputs_only (ZERO oracle calls)
// END_MODULE_MAP

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::abi;
use crate::bank::{self, Bank, BankCore, Ctx, Status};
use crate::custom::{self, InputKind, OraclePolicy, OracleProvider, PilotKey};
use crate::error::{ErrCode, SbError, SbResult};
use crate::exec::{CallOpts, CallStats, ENGINE_ID, Outcome, Slot, TrapKind};
use crate::fsx;
use crate::ledger::{KeyLedgerEntry, LedgerEntry};
use crate::oracle::{self, RustReference, WasmSlotF};
use crate::pilot::{self, PilotId, Spec, Vector};
use crate::reference;
use crate::schema::{
    Actor, FailingInput, MAX_ATTEMPTS, RECEIPT_SCHEMA, Receipt, ReceiptBinding, Verdict,
    WitnessSummary, outcome_actual, outcome_expected, trap_name,
};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WitnessReport {
    pub clean: bool,
    pub rolled_back: bool,
    pub promoted_sha256: Option<String>,
    pub failed_count: usize,
    pub class: Option<String>,
    pub new_gen: u64,
}

#[derive(Debug, Clone)]
struct FailureHit {
    input: Vec<u8>,
    sha256: String,
    expected: Outcome,
    actual: Outcome,
    stats: CallStats,
}

// START_BLOCK_HELPERS
/// Loads SHAs already promoted in `state/<p>/promoted.jsonl` (empty if file absent or 0 B).
fn load_promoted_shas(path: &Path) -> SbResult<HashSet<String>> {
    fsx::check_no_reparse(path)?;
    let mut set = HashSet::new();
    match fs::read(path) {
        Ok(b) if b.is_empty() => return Ok(set),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(set),
        Err(e) => return Err(SbError::from(e)),
    }
    let vecs = pilot::load_vectors(path)?;
    for v in vecs {
        set.insert(abi::sha256_hex(&v.input));
    }
    Ok(set)
}

/// Returns the raw hidden input bytes of unconsumed vectors in `pilots/<p>/hidden/witness_hidden.jsonl`
/// (filtering out vectors recorded in `witness_consumed.jsonl` OR already present in `promoted.jsonl`,
/// so a crash between WAL commit and consumed-log update never self-trips `stage`; S2-01).
/// Uses `pilot::load_hidden_inputs_only` with ZERO oracle calls (`R-CUSTOM.witness-firewall-no-exec`).
/// Reserved strictly for `doctor::scrub` witness-firewall checks (SPEC.md §3.3.8, §8).
pub fn hidden_inputs(ctx: &Ctx, p: PilotId) -> SbResult<Vec<Vec<u8>>> {
    hidden_inputs_for_key(ctx, &PilotKey::Builtin(p), None)
}

/// Returns raw unconsumed hidden input bytes for any `PilotKey` (built-in or custom) with
/// ZERO oracle execution (`R-CUSTOM.witness-firewall-no-exec`).
pub fn hidden_inputs_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
) -> SbResult<Vec<Vec<u8>>> {
    let path = custom::resolve_pilot_dir(&ctx.root, key, pilots_dir)?
        .join("hidden")
        .join("witness_hidden.jsonl");
    let mut excluded = load_consumed_shas(&bank::witness_consumed_path_for_key(ctx, key))?;
    excluded.extend(load_promoted_shas(&bank::promoted_path_for_key(ctx, key))?);
    let raw_inputs = pilot::load_hidden_inputs_only(&path)?;
    Ok(raw_inputs
        .into_iter()
        .filter(|inp| !excluded.contains(&abi::sha256_hex(inp)))
        .collect())
}

fn classify_failure(actual: &Outcome) -> (ErrCode, String) {
    match actual {
        Outcome::Ok(_) | Outcome::SlotErr(_) => (
            ErrCode::ErrOracleMismatch,
            "ERR_ORACLE_MISMATCH".to_string(),
        ),
        Outcome::Trap(TrapKind::FuelExhausted) => {
            (ErrCode::ErrFuelExhausted, "ERR_FUEL_EXHAUSTED".to_string())
        }
        Outcome::Trap(k) => (ErrCode::ErrTrap, format!("ERR_TRAP:{}", trap_name(*k))),
        Outcome::AbiViolation(_) => (ErrCode::ErrAbiViolation, "ERR_ABI_VIOLATION".to_string()),
        Outcome::HostReject(c) => (*c, c.as_str().to_string()),
    }
}

fn load_consumed_shas(path: &Path) -> SbResult<HashSet<String>> {
    fsx::check_no_reparse(path)?;
    let mut set = HashSet::new();
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(set),
        Err(e) => return Err(SbError::from(e)),
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
            && let Some(sha) = val.get("sha256").and_then(|v| v.as_str())
        {
            set.insert(sha.to_string());
            continue;
        }
        if fsx::is_valid_sha256_hex(trimmed) {
            set.insert(trimmed.to_string());
        }
    }
    Ok(set)
}

fn append_consumed_sha(path: &Path, sha256: &str) -> SbResult<()> {
    let existing_set = load_consumed_shas(path)?;
    if existing_set.contains(sha256) {
        return Ok(());
    }
    let mut content = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(SbError::from(e)),
    };
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    let rec = serde_json::json!({
        "sha256": sha256,
        "ts": fsx::utc_now_rfc3339(),
    });
    content.push_str(&rec.to_string());
    content.push('\n');
    fsx::atomic_write(path, content.as_bytes())
}

/// Prepares updated `promoted.jsonl` bytes in memory (deduplicated by input SHA-256) without
/// writing to disk yet (S2-01, V2-S2-08). Enforces `bank::MAX_CONTRACT_FILE_BYTES` (16 MiB)
/// BEFORE returning so Witness can never write a `promoted.jsonl` unreadable by `Bank::load_readonly`.
/// Returns `(promoted_vector_id, total_promoted_count, prev_bytes, new_bytes, projected_vectors)`.
#[allow(clippy::type_complexity)]
fn prepare_promoted_update(
    path: &Path,
    input: &[u8],
    input_sha: &str,
    expected: &Outcome,
) -> SbResult<(String, u64, Option<Vec<u8>>, Vec<u8>, Vec<Vector>)> {
    let prev_bytes = fsx::read_file_bounded_opt(path, bank::MAX_CONTRACT_FILE_BYTES)?;
    let mut existing_vecs = match &prev_bytes {
        Some(raw) if !raw.is_empty() => pilot::load_vectors(path)?,
        _ => Vec::new(),
    };

    for v in &existing_vecs {
        if abi::sha256_hex(&v.input) == input_sha {
            let bytes = prev_bytes.clone().unwrap_or_default();
            if (bytes.len() as u64) > bank::MAX_CONTRACT_FILE_BYTES {
                return Err(SbError::new(
                    ErrCode::ErrSourceTooLarge,
                    format!(
                        "promoted.jsonl size {} exceeds {} byte limit",
                        bytes.len(),
                        bank::MAX_CONTRACT_FILE_BYTES
                    ),
                ));
            }
            let count = existing_vecs.len() as u64;
            let id = v.id.clone();
            return Ok((id, count, prev_bytes, bytes, existing_vecs));
        }
    }

    let id = format!("W-PROM-{}", &input_sha[..12]);
    let (ret, out_hex) = match expected {
        Outcome::Ok(bytes) => (bytes.len() as i32, abi::hex(bytes)),
        Outcome::SlotErr(code) => (*code, String::new()),
        _ => {
            return Err(SbError::new(
                ErrCode::ErrIo,
                "reference oracle returned non-Ok/non-SlotErr outcome for promoted vector",
            ));
        }
    };

    let line_obj = serde_json::json!({
        "id": id,
        "in_hex": abi::hex(input),
        "ret": ret,
        "out_hex": out_hex,
        "note": "promoted by witness",
    });

    let mut content = match &prev_bytes {
        Some(b) => String::from_utf8(b.clone()).map_err(|e| {
            SbError::new(
                ErrCode::ErrIo,
                format!("promoted.jsonl is not valid UTF-8: {}", e),
            )
        })?,
        None => String::new(),
    };
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(&line_obj.to_string());
    content.push('\n');

    let new_bytes = content.into_bytes();
    if (new_bytes.len() as u64) > bank::MAX_CONTRACT_FILE_BYTES {
        return Err(SbError::new(
            ErrCode::ErrSourceTooLarge,
            format!(
                "promoted.jsonl would grow to {} bytes, exceeding {} byte limit",
                new_bytes.len(),
                bank::MAX_CONTRACT_FILE_BYTES
            ),
        ));
    }

    existing_vecs.push(Vector {
        id: id.clone(),
        input: input.to_vec(),
        expect: expected.clone(),
    });
    let new_count = existing_vecs.len() as u64;
    Ok((id, new_count, prev_bytes, new_bytes, existing_vecs))
}

/// Fail-closed loader for `promoted.jsonl` after `witness_hit` (S2-03): verifies no reparse,
/// requires readable non-empty file, valid vector lines, and presence of `required_sha`.
pub fn load_promoted_required(prom_path: &Path, required_sha: &str) -> SbResult<Vec<Vector>> {
    fsx::check_no_reparse(prom_path)?;
    let raw = fs::read(prom_path).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!(
                "failed reading promoted.jsonl {}: {}",
                prom_path.display(),
                e
            ),
        )
    })?;
    if raw.is_empty() {
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!(
                "promoted.jsonl is unexpectedly empty at {}",
                prom_path.display()
            ),
        ));
    }
    let vecs = pilot::load_vectors(prom_path)?;
    if !vecs
        .iter()
        .any(|v| abi::sha256_hex(&v.input) == required_sha)
    {
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!(
                "promoted.jsonl missing required counterexample SHA {}",
                required_sha
            ),
        ));
    }
    Ok(vecs)
}

fn derive_probe_seed(witness_seed_bytes: &[u8], cur_gen: u64, seq: u64, rounds: u32) -> u64 {
    let mut h = Sha256::new();
    h.update(witness_seed_bytes);
    h.update(cur_gen.to_le_bytes());
    h.update(seq.to_le_bytes());
    h.update(rounds.to_le_bytes());
    let digest = h.finalize();
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

/// Verifies standby bank with G0 + G1(golden ∪ promoted) + G3a differential check (SPEC.md §5.8).
/// Fails closed if `promoted.jsonl` cannot be read or does not contain `required_promoted_sha` (S2-03).
fn verify_standby_for_rollback(
    ctx: &Ctx,
    p: PilotId,
    spec: &Spec,
    standby_wasm_sha: &str,
    standby_crc32: &str,
    probe_seed: u64,
    required_promoted_sha: &str,
) -> bool {
    let wasm_path = match bank::bank_wasm_path(ctx, p, standby_wasm_sha) {
        Ok(path) => path,
        Err(_) => return false,
    };
    if fsx::check_no_reparse(&wasm_path).is_err() {
        return false;
    }
    let bytes = match fs::read(&wasm_path) {
        Ok(b) => b,
        Err(_) => return false,
    };
    if abi::sha256_hex(&bytes) != standby_wasm_sha || abi::crc32_hex(&bytes) != standby_crc32 {
        return false;
    }

    // G0 + G0b
    let slot = match Slot::load(&ctx.engine, &bytes, Some(standby_wasm_sha)) {
        Ok(s) => s,
        Err(_) => return false,
    };

    // G1: golden ∪ promoted (fail closed on any promoted.jsonl read error or missing chosen SHA!)
    let golden_path = pilot::pilot_dir(&ctx.root, p).join("golden.jsonl");
    let mut g1_vecs: Vec<Vector> = match pilot::load_vectors(&golden_path) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let prom_path = bank::promoted_path(ctx, p);
    let mut promoted_vecs = match load_promoted_required(&prom_path, required_promoted_sha) {
        Ok(v) => v,
        Err(_) => return false,
    };
    g1_vecs.append(&mut promoted_vecs);

    for v in &g1_vecs {
        let fuel = spec.fuel_budget(v.input.len());
        let (actual, _) = slot.call_fresh(&v.input, CallOpts { fuel, canary: true });
        if actual != v.expect {
            return false;
        }
    }

    // G3a: differential check against RustReference using the exact same golden ∪ promoted corpus
    let mut corpus: Vec<Vec<u8>> = g1_vecs.into_iter().map(|v| v.input).collect();
    corpus.extend(pilot::boundary_inputs(p));
    corpus.extend(pilot::fuzz_inputs(
        p,
        probe_seed ^ 0x9E37_79B9_7F4A_7C15,
        256,
    ));

    let mut ref_exec = RustReference { pilot: p };
    let mut cand_exec = WasmSlotF { slot: &slot, spec };
    let diff = oracle::diff(&mut ref_exec, &mut cand_exec, &corpus);
    diff.first_mismatch.is_none()
}
// END_BLOCK_HELPERS

// START_BLOCK_WITNESS_RUN
// START_CONTRACT: witness::run
// Purpose: Execute independent Witness check against active bank using unconsumed hidden vectors
//   and deterministic seeded probes (SPEC.md §5.8).
// Inputs: ctx, pilot id, rounds (number of deterministic probes), optional explicit seed.
// Outputs:
//   - Ok(WitnessReport { clean: true, .. }) on clean pass (ledger `witness_clean`, gen unchanged)
//   - Ok(WitnessReport { clean: false, rolled_back: true, .. }) on hit with passing standby
//     (promoted 1 vector, quarantined active SHA, rolled back with gen+1, actor WITNESS)
//   - Err(ErrBothBanksFailed) (exit 3) on hit when standby is absent or fails G0+G1+G3a
//     (promoted 1 vector, quarantined active SHA, status = DEGRADED_NEEDS_HEAL)
// Side effects: Updates promoted.jsonl, witness_consumed.jsonl, receipts/witness-<seq>.json,
//   ledger.jsonl, head.json under pilot StateLock.
// END_CONTRACT
pub fn run(ctx: &Ctx, p: PilotId, rounds: u32, seed: Option<u64>) -> SbResult<WitnessReport> {
    run_builtin_inner(ctx, p, rounds, seed, None)
}

fn run_builtin_inner(
    ctx: &Ctx,
    p: PilotId,
    rounds: u32,
    seed: Option<u64>,
    expected_snapshot: Option<(u64, &str)>,
) -> SbResult<WitnessReport> {
    let pdir = bank::pilot_state_dir(ctx, p);
    fsx::check_no_reparse(&ctx.state)?;
    fsx::check_no_reparse(&pdir)?;
    if !pdir.exists() || !pdir.is_dir() {
        return Err(SbError::new(
            ErrCode::ErrStateMissing,
            format!("pilot {} is not initialized (missing state dir)", p),
        ));
    }
    let lock = fsx::lock_pilot(&ctx.state, p)?;
    // S2-04: use load_locked so any 1-behind/missing head.json recovers cleanly under our lock.
    let mut bank = Bank::load_locked(ctx, p, &lock)?;
    if let Some((expected_gen, expected_wasm_sha)) = expected_snapshot
        && (bank.head().r#gen != expected_gen
            || bank.active_info().wasm_sha256 != expected_wasm_sha)
    {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            format!(
                "witness snapshot mismatch for {}: expected gen {} sha {}, found gen {} sha {}",
                p,
                expected_gen,
                expected_wasm_sha,
                bank.head().r#gen,
                bank.active_info().wasm_sha256
            ),
        ));
    }
    let spec = pilot::load_spec(&ctx.root, p)?;

    let seed_path = bank::witness_seed_path(ctx, p);
    fsx::check_no_reparse(&seed_path)?;
    let witness_seed_bytes = fs::read(&seed_path).map_err(|e| {
        SbError::new(
            ErrCode::ErrStateMissing,
            format!("missing witness.seed at {}: {}", seed_path.display(), e),
        )
    })?;
    let hidden_commit = bank::compute_hidden_commit(ctx, p)?;

    let consumed_path = bank::witness_consumed_path(ctx, p);
    let prom_path = bank::promoted_path(ctx, p);
    let mut consumed = load_consumed_shas(&consumed_path)?;
    // S2-01: also skip SHAs already committed in promoted.jsonl on recovery.
    consumed.extend(load_promoted_shas(&prom_path)?);

    let hidden_path = pilot::pilot_dir(&ctx.root, p)
        .join("hidden")
        .join("witness_hidden.jsonl");
    let all_hidden = pilot::load_hidden(&hidden_path)?;
    let active_hidden: Vec<Vector> = all_hidden
        .into_iter()
        .filter(|v| !consumed.contains(&abi::sha256_hex(&v.input)))
        .collect();

    let probe_seed = seed.unwrap_or_else(|| {
        derive_probe_seed(
            &witness_seed_bytes,
            bank.head().r#gen,
            bank.head().ledger_seq,
            rounds,
        )
    });
    let probes = pilot::fuzz_inputs(p, probe_seed, rounds);

    let mut failures: Vec<FailureHit> = Vec::new();
    let mut seen_fail_shas: HashSet<String> = HashSet::new();

    // 1. Evaluate unconsumed hidden pool against active bank (F-mode, canary=true).
    for v in &active_hidden {
        let (actual, stats, _) = bank.eval(&v.input, true);
        let expected = v.expect.clone();
        if actual != expected {
            let sha = abi::sha256_hex(&v.input);
            if seen_fail_shas.insert(sha.clone()) {
                failures.push(FailureHit {
                    input: v.input.clone(),
                    sha256: sha,
                    expected,
                    actual,
                    stats,
                });
            }
        }
    }

    // 2. Evaluate deterministic seeded probes against active bank vs RustReference (skip consumed).
    let mut probes_checked: usize = 0;
    for input in &probes {
        let sha = abi::sha256_hex(input);
        if consumed.contains(&sha) {
            continue;
        }
        probes_checked += 1;
        let (actual, stats, _) = bank.eval(input, true);
        let expected = reference::eval(p, input);
        if actual != expected && seen_fail_shas.insert(sha.clone()) {
            failures.push(FailureHit {
                input: input.clone(),
                sha256: sha,
                expected,
                actual,
                stats,
            });
        }
    }

    // 3. Re-run failures twice to confirm deterministic reproduction (§5.8).
    let mut reproducible: Vec<FailureHit> = Vec::new();
    for hit in failures {
        let (r1, _, _) = bank.eval(&hit.input, true);
        let (r2, _, _) = bank.eval(&hit.input, true);
        if r1 != hit.expected && r2 != hit.expected {
            reproducible.push(hit);
        }
    }

    // W6R2-S4-04: Fail closed if zero cases were evaluated (never record `witness_clean` on empty coverage).
    let hidden_checked = active_hidden.len();
    let generated_checked = probes_checked;
    if hidden_checked + generated_checked == 0 {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            "witness no-coverage: 0 unconsumed hidden cases and 0 unconsumed generated probes evaluated; refusing to record witness_clean",
        ));
    }

    if reproducible.is_empty() {
        let entry = LedgerEntry {
            v: 1,
            seq: 0,
            ts: String::new(),
            pilot: p,
            event: "witness_clean".to_string(),
            actor: Actor::Witness,
            r#gen: bank.head().r#gen,
            active: bank.head().active,
            a_sha: None,
            b_sha: None,
            cand_sha: None,
            spec_sha: bank.head().spec_sha.clone(),
            attempt: 0,
            gates: None,
            seed: Some(format!("{:016x}", probe_seed)),
            receipt: None,
            promoted_count: bank.head().promoted_count,
            hidden_commit: Some(hidden_commit),
            // S2-12: report exact count of actually evaluated probes.
            detail: format!(
                "witness clean hidden={} probes={}",
                hidden_checked, generated_checked
            ),
            prev: String::new(),
        };
        bank.record(ctx, &lock, entry)?;
        return Ok(WitnessReport {
            clean: true,
            rolled_back: false,
            promoted_sha256: None,
            failed_count: 0,
            class: None,
            new_gen: bank.head().r#gen,
        });
    }

    // 4. Pick the single shortest failing input to promote (§5.8).
    reproducible.sort_by(|a, b| {
        a.input
            .len()
            .cmp(&b.input.len())
            .then(a.sha256.cmp(&b.sha256))
    });
    let failed_count = reproducible.len();
    let chosen = reproducible[0].clone();
    let (err_code, class_str) = classify_failure(&chosen.actual);

    // S2-01: Prepare promoted.jsonl update + new spec_sha in memory BEFORE writing any files.
    let (promoted_id, new_promoted_count, prev_prom_bytes, new_prom_bytes, _projected_vecs) =
        prepare_promoted_update(&prom_path, &chosen.input, &chosen.sha256, &chosen.expected)?;
    let new_spec_sha = bank::spec_sha_with_promoted_bytes(ctx, p, &new_prom_bytes)?;

    let active_wasm_sha = bank.active_info().wasm_sha256.clone();
    let active_src_sha = bank.active_info().src_sha256.clone();
    let next_seq = bank.head().ledger_seq + 1;
    let receipt_rel = format!("receipts/witness-{}.json", next_seq);
    let receipt_path = bank::pilot_state_dir(ctx, p).join(&receipt_rel);

    // Emit redacted witness receipt: ONLY the ONE promoted vector + {failed_count, class} summary.
    // S2-10: `check = "diff"` per §5.6 frozen enum; S2-11: `bank_active_unchanged = true` until rollback succeeds.
    let mut receipt = Receipt {
        schema: RECEIPT_SCHEMA.to_string(),
        verdict: Verdict::Rejected,
        pilot: p.name().to_string(),
        incident_id: None,
        stage: "witness".to_string(),
        check: "diff".to_string(),
        error_code: Some(err_code),
        attempt: 0,
        attempts_remaining: MAX_ATTEMPTS.saturating_sub(bank.head().attempts_used),
        binding: ReceiptBinding {
            spec_sha256: new_spec_sha.clone(),
            base_gen: bank.head().r#gen,
            base_wasm_sha256: active_wasm_sha.clone(),
            candidate_src_sha256: active_src_sha,
            candidate_wasm_sha256: Some(active_wasm_sha.clone()),
        },
        engine: ENGINE_ID.to_string(),
        seed: Some(format!("{:016x}", probe_seed)),
        failing_input: Some(FailingInput::from_bytes(
            Some(promoted_id),
            &chosen.input,
            false,
        )),
        expected: Some(outcome_expected(
            &chosen.expected,
            pilot::decode(p, &chosen.expected),
        )),
        actual: Some(outcome_actual(
            &chosen.actual,
            pilot::decode(p, &chosen.actual),
        )),
        fuel_used: chosen.stats.fuel_used,
        fuel_budget: chosen.stats.fuel_budget,
        diagnostic: format!(
            "witness detected {} failure(s), class={}, promoted 1 counterexample ({})",
            failed_count,
            class_str,
            &chosen.sha256[..12]
        ),
        compiler_stderr_redacted: None,
        failure_fingerprint: Receipt::fingerprint(
            "witness",
            "diff",
            Some(err_code),
            Some(&chosen.sha256),
        ),
        regression_delta: None,
        bank_active_unchanged: true,
        bank_active_sha256: active_wasm_sha.clone(),
        witness_summary: Some(WitnessSummary {
            failed_count,
            class: Some(class_str.clone()),
        }),
    };

    // S2-01 write order: (1) receipt -> (2) promoted.jsonl -> (3) WAL witness_hit (restore promoted if WAL fails) -> (4) witness_consumed.jsonl LAST.
    fsx::atomic_write(&receipt_path, receipt.to_json_pretty().as_bytes())?;
    if let Err(e) = fsx::atomic_write(&prom_path, &new_prom_bytes) {
        let _ = fs::remove_file(&receipt_path);
        return Err(e);
    }

    // Append `witness_hit` (quarantines active SHA under new_spec_sha & sets DEGRADED_NEEDS_HEAL).
    let hit_entry = LedgerEntry {
        v: 1,
        seq: 0,
        ts: String::new(),
        pilot: p,
        event: "witness_hit".to_string(),
        actor: Actor::Witness,
        r#gen: bank.head().r#gen,
        active: bank.head().active,
        a_sha: None,
        b_sha: None,
        cand_sha: Some(active_wasm_sha.clone()),
        spec_sha: new_spec_sha,
        attempt: 0,
        gates: None,
        seed: Some(format!("{:016x}", probe_seed)),
        receipt: Some(receipt_rel),
        promoted_count: new_promoted_count,
        hidden_commit: Some(hidden_commit),
        detail: format!(
            "witness hit promoted={} failed={} class={}",
            &chosen.sha256[..12],
            failed_count,
            class_str
        ),
        prev: String::new(),
    };
    if let Err(e) = bank.record(ctx, &lock, hit_entry) {
        // S2-01: Revert promoted.jsonl + receipt ONLY if the WAL did NOT commit `next_seq`.
        // If ledger append already succeeded (e.g., head.json write failed), keep both files
        // intact so crash recovery reconciles cleanly without split-brain.
        let wal_uncommitted = crate::ledger::read_verified(&bank::ledger_path(ctx, p))
            .ok()
            .is_some_and(|entries| entries.last().is_none_or(|le| le.seq < next_seq));
        if wal_uncommitted {
            match prev_prom_bytes {
                Some(prev) => {
                    let _ = fsx::atomic_write(&prom_path, &prev);
                }
                None => {
                    let _ = fs::remove_file(&prom_path);
                }
            }
            let _ = fs::remove_file(&receipt_path);
        }
        return Err(e);
    }

    // 5. Commit rollback or DEGRADED_NEEDS_HEAL BEFORE updating witness_consumed.jsonl so a
    //    consumed-log write error never aborts a verified rollback, and treat a committed rollback
    //    event as authoritative (never mask it behind a post-rollback receipt rewrite error).
    if let Some(standby_info) = bank.standby_info().cloned()
        && verify_standby_for_rollback(
            ctx,
            p,
            &spec,
            &standby_info.wasm_sha256,
            &standby_info.crc32,
            probe_seed,
            &chosen.sha256,
        )
    {
        let new_gen = bank.rollback(
            ctx,
            &lock,
            Actor::Witness,
            &format!("witness rollback promoted={}", &chosen.sha256[..12]),
        )?;
        // Update receipt after confirmed rollback to reflect actual active bank change;
        // rollback is already committed in the ledger so warn rather than masking it with Err.
        receipt.bank_active_unchanged = false;
        receipt.bank_active_sha256 = standby_info.wasm_sha256;
        if let Err(re) = fsx::atomic_write(&receipt_path, receipt.to_json_pretty().as_bytes()) {
            eprintln!(
                "specbank warning: witness rollback committed to gen {new_gen}, but updating witness receipt seq {next_seq} failed: {re}"
            );
        }
        if let Err(ce) = append_consumed_sha(&consumed_path, &chosen.sha256) {
            eprintln!(
                "specbank warning: witness rollback committed to gen {new_gen}, but updating witness_consumed.jsonl failed: {ce}"
            );
        }
        return Ok(WitnessReport {
            clean: false,
            rolled_back: true,
            promoted_sha256: Some(chosen.sha256),
            failed_count,
            class: Some(class_str),
            new_gen,
        });
    }

    // Standby missing or failed verification -> status is already DEGRADED_NEEDS_HEAL from witness_hit;
    // commit status before updating consumed log so consumed-log errors cannot mask ErrBothBanksFailed.
    bank.set_status(ctx, &lock, Status::DegradedNeedsHeal)?;
    if let Err(ce) = append_consumed_sha(&consumed_path, &chosen.sha256) {
        eprintln!(
            "specbank warning: witness_hit committed, but updating witness_consumed.jsonl failed: {ce}"
        );
    }
    Err(SbError::new(
        ErrCode::ErrBothBanksFailed,
        format!(
            "witness hit ({} failed, class={}); standby absent or failed verification; status=DEGRADED_NEEDS_HEAL",
            failed_count, class_str
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
fn verify_standby_for_key_rollback(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    spec: &Spec,
    input_kind: InputKind,
    oracle: &mut OracleProvider,
    standby_wasm_sha: &str,
    standby_crc32: &str,
    probe_seed: u64,
    projected_promoted: &[Vector],
    required_promoted_sha: &str,
) -> SbResult<bool> {
    if !projected_promoted
        .iter()
        .any(|v| abi::sha256_hex(&v.input) == required_promoted_sha)
    {
        return Ok(false);
    }
    let wasm_path = bank::bank_wasm_path_for_key(ctx, key, standby_wasm_sha)?;
    let bytes = match fsx::read_file_bounded(&wasm_path, bank::MAX_WASM_BYTES) {
        Ok(b) => b,
        Err(_) => return Ok(false),
    };
    if abi::sha256_hex(&bytes) != standby_wasm_sha || abi::crc32_hex(&bytes) != standby_crc32 {
        return Ok(false);
    }
    let slot = match Slot::load(&ctx.engine, &bytes, Some(standby_wasm_sha)) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };

    let pdir = custom::resolve_pilot_dir(&ctx.root, key, pilots_dir)?;
    let golden_path = pdir.join("golden.jsonl");
    let mut g1_vecs = match pilot::load_vectors(&golden_path) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    let golden_inputs: Vec<Vec<u8>> = g1_vecs.iter().map(|v| v.input.clone()).collect();
    g1_vecs.extend_from_slice(projected_promoted);

    for v in &g1_vecs {
        let fuel = spec.fuel_budget(v.input.len());
        let (actual, _) = slot.call_fresh(&v.input, CallOpts { fuel, canary: true });
        if actual != v.expect {
            return Ok(false);
        }
    }

    let mut corpus: Vec<Vec<u8>> = g1_vecs.into_iter().map(|v| v.input).collect();
    corpus.extend(custom::boundary_inputs_for_key(key, spec, input_kind));
    corpus.extend(custom::fuzz_inputs_for_key(
        key,
        spec,
        input_kind,
        &golden_inputs,
        probe_seed ^ 0x9E37_79B9_7F4A_7C15,
        256,
    ));

    // OracleError propagates loudly BEFORE any disk mutation (V2-S2-01)!
    let expected = oracle.try_eval_batch(&corpus).map_err(SbError::from)?;
    if expected.len() != corpus.len() {
        return Err(SbError::new(
            ErrCode::ErrOracleMismatch,
            "oracle_unavailable: standby batch output count mismatch",
        ));
    }
    for (inp, exp) in corpus.iter().zip(expected.iter()) {
        let fuel = spec.fuel_budget(inp.len());
        let (actual, _) = slot.call_fresh(inp, CallOpts { fuel, canary: true });
        if actual != *exp {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Independent hidden Witness runner for any `PilotKey` (built-in or custom).
/// - For `PilotKey::Builtin(p)`: delegates directly to frozen `witness::run`.
/// - For `PilotKey::Custom(_)`: enforces `R-CUSTOM.oracle-error-isolation` — any `OracleError`
///   fails closed BEFORE mutating `promoted.jsonl`, `witness_consumed.jsonl`, ledger, or head!
pub fn run_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    rounds: u32,
    seed: Option<u64>,
    policy: OraclePolicy,
) -> SbResult<WitnessReport> {
    if let Some(p) = key.as_builtin() {
        return run_builtin_inner(ctx, p, rounds, seed, None);
    }
    run_custom_inner(ctx, key, pilots_dir, rounds, seed, policy, None)
}

/// Snapshot-bound hidden Witness runner for any `PilotKey` (built-in or custom).
/// Acquires the pilot lock ONCE and verifies `head.gen == expected_gen` and active
/// `wasm_sha256 == expected_wasm_sha` under lock before executing or committing anything,
/// returning `ErrStaleIncident` on mismatch so concurrent promotion can never race Witness.
#[allow(clippy::too_many_arguments)]
pub fn run_for_key_bound(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    rounds: u32,
    seed_override: Option<u64>,
    policy: OraclePolicy,
    expected_gen: u64,
    expected_wasm_sha: &str,
) -> SbResult<WitnessReport> {
    if let Some(p) = key.as_builtin() {
        return run_builtin_inner(
            ctx,
            p,
            rounds,
            seed_override,
            Some((expected_gen, expected_wasm_sha)),
        );
    }
    run_custom_inner(
        ctx,
        key,
        pilots_dir,
        rounds,
        seed_override,
        policy,
        Some((expected_gen, expected_wasm_sha)),
    )
}

fn run_custom_inner(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    rounds: u32,
    seed: Option<u64>,
    policy: OraclePolicy,
    expected_snapshot: Option<(u64, &str)>,
) -> SbResult<WitnessReport> {
    let lock = fsx::lock_key_existing(&ctx.state, key)?;
    let mut bank = BankCore::load_locked(ctx, key, pilots_dir, &lock)?;
    if let Some((expected_gen, expected_wasm_sha)) = expected_snapshot
        && (bank.head().r#gen != expected_gen
            || bank.active_info().wasm_sha256 != expected_wasm_sha)
    {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            format!(
                "witness snapshot mismatch for {}: expected gen {} sha {}, found gen {} sha {}",
                key,
                expected_gen,
                expected_wasm_sha,
                bank.head().r#gen,
                bank.active_info().wasm_sha256
            ),
        ));
    }
    let cspec = custom::load_custom_spec_for_key(&ctx.root, key, pilots_dir)?
        .ok_or_else(|| SbError::new(ErrCode::ErrUnknownPilot, "missing custom spec"))?;
    let spec = cspec.to_spec();

    // Reject wasm_ref self-oracle matching active or standby banks!
    let mut forbidden_shas: Vec<String> = Vec::new();
    forbidden_shas.push(bank.active_info().wasm_sha256.clone());
    if let Some(sb) = bank.standby_info() {
        forbidden_shas.push(sb.wasm_sha256.clone());
    }
    let forbidden_refs: Vec<&str> = forbidden_shas.iter().map(|s| s.as_str()).collect();
    let mut oracle = OracleProvider::open(ctx, key, pilots_dir, policy, &forbidden_refs)
        .map_err(SbError::from)?;

    let seed_path = bank::witness_seed_path_for_key(ctx, key);
    let witness_seed_bytes = match fsx::read_file_bounded_opt(&seed_path, 4096)? {
        Some(b) => b,
        None => {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("missing witness.seed at {}", seed_path.display()),
            ));
        }
    };
    let hidden_commit = bank::compute_hidden_commit_for_key(ctx, key, pilots_dir)?;

    let consumed_path = bank::witness_consumed_path_for_key(ctx, key);
    let prom_path = bank::promoted_path_for_key(ctx, key);
    let mut consumed = load_consumed_shas(&consumed_path)?;
    consumed.extend(load_promoted_shas(&prom_path)?);

    let pdir = custom::resolve_pilot_dir(&ctx.root, key, pilots_dir)?;
    let hidden_path = pdir.join("hidden").join("witness_hidden.jsonl");
    let raw_hidden = pilot::load_hidden_inputs_only(&hidden_path)?;
    let active_hidden: Vec<Vec<u8>> = raw_hidden
        .into_iter()
        .filter(|inp| !consumed.contains(&abi::sha256_hex(inp)))
        .collect();

    let golden_inputs: Vec<Vec<u8>> = pilot::load_vectors(&pdir.join("golden.jsonl"))?
        .into_iter()
        .map(|v| v.input)
        .collect();

    let probe_seed = seed.unwrap_or_else(|| {
        derive_probe_seed(
            &witness_seed_bytes,
            bank.head().r#gen,
            bank.head().ledger_seq,
            rounds,
        )
    });
    let raw_probes = custom::fuzz_inputs_for_key(
        key,
        &spec,
        cspec.input_kind,
        &golden_inputs,
        probe_seed,
        rounds,
    );
    let active_probes: Vec<Vec<u8>> = raw_probes
        .into_iter()
        .filter(|inp| !consumed.contains(&abi::sha256_hex(inp)))
        .collect();

    // W6R2-S4-04: Fail closed if zero cases would be evaluated (never record `witness_clean` on empty coverage).
    let hidden_checked = active_hidden.len();
    let generated_checked = active_probes.len();
    if hidden_checked + generated_checked == 0 {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            "witness no-coverage: 0 unconsumed hidden cases and 0 unconsumed generated probes evaluated; refusing to record witness_clean",
        ));
    }

    // Evaluate ALL hidden + probe inputs against oracle in ONE batch BEFORE touching any state.
    // On ANY OracleError -> return immediately with zero promotions / zero consumed / zero ledger changes!
    let mut all_inputs = Vec::with_capacity(hidden_checked + generated_checked);
    all_inputs.extend(active_hidden.iter().cloned());
    all_inputs.extend(active_probes.iter().cloned());

    let expected_outcomes = oracle.try_eval_batch(&all_inputs).map_err(SbError::from)?;
    if expected_outcomes.len() != all_inputs.len() {
        return Err(SbError::new(
            ErrCode::ErrOracleMismatch,
            "oracle_unavailable: batch output count mismatch",
        ));
    }

    let mut failures: Vec<FailureHit> = Vec::new();
    let mut seen_fail_shas: HashSet<String> = HashSet::new();

    for (input, expected) in all_inputs.into_iter().zip(expected_outcomes) {
        let (actual, stats, _) = bank.eval(&input, true);
        if actual != expected {
            let sha = abi::sha256_hex(&input);
            if seen_fail_shas.insert(sha.clone()) {
                failures.push(FailureHit {
                    input,
                    sha256: sha,
                    expected,
                    actual,
                    stats,
                });
            }
        }
    }

    // Re-run failures twice to confirm deterministic reproduction.
    let mut reproducible: Vec<FailureHit> = Vec::new();
    for hit in failures {
        let (r1, _, _) = bank.eval(&hit.input, true);
        let (r2, _, _) = bank.eval(&hit.input, true);
        if r1 != hit.expected && r2 != hit.expected {
            reproducible.push(hit);
        }
    }

    if reproducible.is_empty() {
        let entry = KeyLedgerEntry {
            v: 1,
            seq: 0,
            ts: String::new(),
            pilot: key.clone(),
            event: "witness_clean".to_string(),
            actor: Actor::Witness,
            r#gen: bank.head().r#gen,
            active: bank.head().active,
            a_sha: None,
            b_sha: None,
            cand_sha: None,
            spec_sha: bank.head().spec_sha.clone(),
            attempt: 0,
            gates: None,
            seed: Some(format!("{:016x}", probe_seed)),
            receipt: None,
            promoted_count: bank.head().promoted_count,
            hidden_commit: Some(hidden_commit),
            detail: format!(
                "witness clean hidden={} probes={}",
                hidden_checked, generated_checked
            ),
            prev: String::new(),
        };
        bank.record(ctx, &lock, entry)?;
        return Ok(WitnessReport {
            clean: true,
            rolled_back: false,
            promoted_sha256: None,
            failed_count: 0,
            class: None,
            new_gen: bank.head().r#gen,
        });
    }

    reproducible.sort_by(|a, b| {
        a.input
            .len()
            .cmp(&b.input.len())
            .then(a.sha256.cmp(&b.sha256))
    });
    let failed_count = reproducible.len();
    let chosen = reproducible[0].clone();
    let (err_code, class_str) = classify_failure(&chosen.actual);

    let (promoted_id, new_promoted_count, prev_prom_bytes, new_prom_bytes, projected_promoted) =
        prepare_promoted_update(&prom_path, &chosen.input, &chosen.sha256, &chosen.expected)?;
    let new_spec_sha =
        bank::spec_sha_for_key_with_promoted_bytes(ctx, key, pilots_dir, &new_prom_bytes)?;

    // V2-S2-01: Verify standby against the projected promoted corpus IN MEMORY BEFORE writing
    // receipt, promoted.jsonl, witness_hit WAL, or witness_consumed.jsonl! Any OracleError
    // aborts cleanly with ZERO state mutation, ZERO promotion, and ZERO consumed vectors.
    let standby_rollback_target: Option<String> =
        if let Some(standby_info) = bank.standby_info().cloned() {
            if verify_standby_for_key_rollback(
                ctx,
                key,
                pilots_dir,
                &spec,
                cspec.input_kind,
                &mut oracle,
                &standby_info.wasm_sha256,
                &standby_info.crc32,
                probe_seed,
                &projected_promoted,
                &chosen.sha256,
            )? {
                Some(standby_info.wasm_sha256)
            } else {
                None
            }
        } else {
            None
        };

    let active_wasm_sha = bank.active_info().wasm_sha256.clone();
    let active_src_sha = bank.active_info().src_sha256.clone();
    let next_seq = bank.head().ledger_seq + 1;
    let receipt_rel = format!("receipts/witness-{}.json", next_seq);
    let receipt_path = bank::pilot_state_dir_for_key(ctx, key).join(&receipt_rel);

    let mut receipt = Receipt {
        schema: RECEIPT_SCHEMA.to_string(),
        verdict: Verdict::Rejected,
        pilot: key.name().to_string(),
        incident_id: None,
        stage: "witness".to_string(),
        check: "diff".to_string(),
        error_code: Some(err_code),
        attempt: 0,
        attempts_remaining: MAX_ATTEMPTS.saturating_sub(bank.head().attempts_used),
        binding: ReceiptBinding {
            spec_sha256: new_spec_sha.clone(),
            base_gen: bank.head().r#gen,
            base_wasm_sha256: active_wasm_sha.clone(),
            candidate_src_sha256: active_src_sha,
            candidate_wasm_sha256: Some(active_wasm_sha.clone()),
        },
        engine: ENGINE_ID.to_string(),
        seed: Some(format!("{:016x}", probe_seed)),
        failing_input: Some(FailingInput::from_bytes(
            Some(promoted_id),
            &chosen.input,
            false,
        )),
        expected: Some(outcome_expected(
            &chosen.expected,
            custom::decode_for_key(key, &chosen.expected),
        )),
        actual: Some(outcome_actual(
            &chosen.actual,
            custom::decode_for_key(key, &chosen.actual),
        )),
        fuel_used: chosen.stats.fuel_used,
        fuel_budget: chosen.stats.fuel_budget,
        diagnostic: format!(
            "witness detected {} failure(s), class={}, promoted 1 counterexample ({})",
            failed_count,
            class_str,
            &chosen.sha256[..12]
        ),
        compiler_stderr_redacted: None,
        failure_fingerprint: Receipt::fingerprint(
            "witness",
            "diff",
            Some(err_code),
            Some(&chosen.sha256),
        ),
        regression_delta: None,
        bank_active_unchanged: true,
        bank_active_sha256: active_wasm_sha.clone(),
        witness_summary: Some(WitnessSummary {
            failed_count,
            class: Some(class_str.clone()),
        }),
    };

    fsx::atomic_write(&receipt_path, receipt.to_json_pretty().as_bytes())?;
    if let Err(e) = fsx::atomic_write(&prom_path, &new_prom_bytes) {
        let _ = fs::remove_file(&receipt_path);
        return Err(e);
    }

    let hit_entry = KeyLedgerEntry {
        v: 1,
        seq: 0,
        ts: String::new(),
        pilot: key.clone(),
        event: "witness_hit".to_string(),
        actor: Actor::Witness,
        r#gen: bank.head().r#gen,
        active: bank.head().active,
        a_sha: None,
        b_sha: None,
        cand_sha: Some(active_wasm_sha),
        spec_sha: new_spec_sha,
        attempt: 0,
        gates: None,
        seed: Some(format!("{:016x}", probe_seed)),
        receipt: Some(receipt_rel),
        promoted_count: new_promoted_count,
        hidden_commit: Some(hidden_commit),
        detail: format!(
            "witness hit promoted={} failed={} class={}",
            &chosen.sha256[..12],
            failed_count,
            class_str
        ),
        prev: String::new(),
    };
    if let Err(e) = bank.record(ctx, &lock, hit_entry) {
        let wal_uncommitted =
            crate::ledger::read_verified_for_key(&bank::ledger_path_for_key(ctx, key))
                .ok()
                .is_some_and(|entries| entries.last().is_none_or(|le| le.seq < next_seq));
        if wal_uncommitted {
            match prev_prom_bytes {
                Some(prev) => {
                    let _ = fsx::atomic_write(&prom_path, &prev);
                }
                None => {
                    let _ = fs::remove_file(&prom_path);
                }
            }
            let _ = fs::remove_file(&receipt_path);
        }
        return Err(e);
    }

    if let Some(standby_wasm_sha) = standby_rollback_target {
        let new_gen = bank.rollback(
            ctx,
            &lock,
            Actor::Witness,
            &format!("witness rollback promoted={}", &chosen.sha256[..12]),
        )?;
        receipt.bank_active_unchanged = false;
        receipt.bank_active_sha256 = standby_wasm_sha;
        if let Err(re) = fsx::atomic_write(&receipt_path, receipt.to_json_pretty().as_bytes()) {
            eprintln!(
                "specbank warning: witness rollback committed to gen {new_gen}, but updating witness receipt seq {next_seq} failed: {re}"
            );
        }
        if let Err(ce) = append_consumed_sha(&consumed_path, &chosen.sha256) {
            eprintln!(
                "specbank warning: witness rollback committed to gen {new_gen}, but updating witness_consumed.jsonl failed: {ce}"
            );
        }
        return Ok(WitnessReport {
            clean: false,
            rolled_back: true,
            promoted_sha256: Some(chosen.sha256),
            failed_count,
            class: Some(class_str),
            new_gen,
        });
    }

    bank.set_status(ctx, &lock, Status::DegradedNeedsHeal)?;
    if let Err(ce) = append_consumed_sha(&consumed_path, &chosen.sha256) {
        eprintln!(
            "specbank warning: witness_hit committed, but updating witness_consumed.jsonl failed: {ce}"
        );
    }
    Err(SbError::new(
        ErrCode::ErrBothBanksFailed,
        format!(
            "witness hit ({} failed, class={}); standby absent or failed verification; status=DEGRADED_NEEDS_HEAL",
            failed_count, class_str
        ),
    ))
}
// END_BLOCK_WITNESS_RUN
