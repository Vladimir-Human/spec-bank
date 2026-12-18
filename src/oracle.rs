// START_MODULE_CONTRACT
// Module: M-ORACLE
// Purpose: the verification funnel G0 -> G4 of SPEC.md §4, the unified `Exec` trait (D9) with its
//   three v1 implementations (WasmSlotF, WasmSlotW, RustReference), the differential checker,
//   the deterministic ddmin shrinker, `attack` / negative proofs (§5.9, §6.4) and the mutant kill matrix.
// Invariants (SPEC §9 ids):
//   - R-GATES.order: pre -> G0 -> G1 -> G2 -> G3 (-> G4 after swap); first failure stops; ONE receipt.
//   - R-GATES.active-untouched: nothing here writes state/ except run_g4 (ledger + rollback via Bank)
//     and attack (one attack_reject ledger line).
//   - R-GOLDEN.exact / .promoted-permanent: G1 = golden ∪ state promoted, exact Outcome, all vectors run.
//   - R-STATELESS.*: W-forward / W-reverse / W-shuffled(seed) outputs on C2 == F byte-for-byte.
//   - R-FUEL.exhaust-classified, R-TRAPS.*: traps -> ERR_TRAP / ERR_FUEL_EXHAUSTED; ABI probes -> -100.
//   - R-DIFF.corpus-10k-seeded / .laws: G3a exact Outcome vs RustReference; G3b laws (256 per law).
//   - R-CANARY.k64 / .sample-gen / .auto-rollback: G4 via the live Bank::eval path, then rollback +
//     quarantine (canary_fail ledger event) on any mismatch.
//   - R-RECEIPT.one-shrunk-counterexample: greedy ddmin <= 256 evals preserving (stage, check, class).
//   - R-DIFF.mutants-killed: mutant_matrix reports the killing gate of every mutant + faulty.c.
//   - R-CUSTOM.oracle-error-isolation (v2): FallibleExec / diff_fallible / funnel_for_key /
//     run_g4_for_key_with keep OracleError strictly separate from Outcome (no double-trap PASS,
//     no attempt consumed, no quarantine on oracle outage, wasm_ref self-oracle rejected).
// END_MODULE_CONTRACT
// START_MODULE_MAP
// Exec, ExecId, WasmSlotF, WasmSlotW, RustReference     executors (D9)
// FallibleExec, diff_fallible                           v2 OracleError-isolated differential
// diff, DiffReport                                     G3a differential
// replay_check, shuffled_order, SplitMix64             G2 statefulness helpers (pure, unit-testable)
// shrink, shrink_for, shrink_for_key, outcome_class    receipt counterexample shrinking
// ReceiptCtx, KeyReceiptCtx, Funnel, funnel, funnel_for_key, compile_candidate   internal funnel
// GateReport, run_pre_g3, run_pre_g3_for_key, run_g4, run_g4_for_key, run_g4_for_key_with   entries
// attack, attack_for_key, negative_proofs, run_fixture, evil_expectation, REQUIRED_EVIL_FIXTURES   §5.9 / §6.4
// mutant_matrix, mutant_matrix_for_key, REQUIRED_BUILTIN_MUTANTS   §4 mutant kill matrix
// ledger_entry, ledger_entry_for_key, head_view, head_view_for_core, HeadView   glue to M-BANK
// END_MODULE_MAP

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::bank::{Bank, BankCore, Ctx, KeyHead};
use crate::compiler::Build;
use crate::custom::{
    self, CustomOracle, InputKind, OracleError, OracleKind, OraclePolicy, OracleProvider, PilotKey,
};
use crate::error::{ErrCode, SbError, SbResult};
use crate::exec::{CallOpts, CallStats, ENGINE_ID, Outcome, Slot, TrapKind, WarmInstance};
use crate::fsx::PilotLockRef;
use crate::pilot::{self, PilotId, Spec, Vector};
use crate::schema::{
    Actor, FailingInput, GateMark, GateMarks, MAX_ATTEMPTS, RECEIPT_SCHEMA, Receipt,
    ReceiptBinding, Verdict, outcome_actual, outcome_expected,
};

/// Shrink budget (§4: greedy ddmin ≤ 256 evals).
pub const SHRINK_BUDGET: usize = 256;
/// Instances per metamorphic law (§4 G3b).
pub const LAW_INSTANCES: u32 = 256;
/// C2 takes the first 512 fuzz inputs (§4 G2a).
pub const C2_FUZZ: usize = 512;

// START_BLOCK_EXEC
#[derive(Debug, Clone, serde::Serialize)]
pub struct ExecId {
    pub kind: &'static str,
    pub artifact_sha256: String,
}

pub trait Exec {
    fn id(&self) -> ExecId;
    fn eval(&mut self, input: &[u8]) -> Outcome;
}

/// F mode: fresh Store + instance per call, canaries on, spec fuel budget.
pub struct WasmSlotF<'a> {
    pub slot: &'a Slot,
    pub spec: &'a Spec,
}

impl<'a> WasmSlotF<'a> {
    pub fn new(slot: &'a Slot, spec: &'a Spec) -> Self {
        WasmSlotF { slot, spec }
    }
    pub fn eval_stats(&self, input: &[u8]) -> (Outcome, CallStats) {
        let opts = CallOpts {
            fuel: self.spec.fuel_budget(input.len()),
            canary: true,
        };
        self.slot.call_fresh(input, opts)
    }
}

impl Exec for WasmSlotF<'_> {
    fn id(&self) -> ExecId {
        ExecId {
            kind: "wasm_core_v1",
            artifact_sha256: self.slot.sha256().to_string(),
        }
    }
    fn eval(&mut self, input: &[u8]) -> Outcome {
        self.eval_stats(input).0
    }
}

/// W mode: one reused instance, `slot_reset()` before every eval (done by WarmInstance::call),
/// NO memory wipe; recreated after a trap or when poisoned (D4).
pub struct WasmSlotW<'a> {
    pub slot: &'a Slot,
    pub spec: &'a Spec,
    warm: Option<WarmInstance>,
    pub recreated: u32,
}

impl<'a> WasmSlotW<'a> {
    pub fn new(slot: &'a Slot, spec: &'a Spec) -> SbResult<Self> {
        Ok(WasmSlotW {
            slot,
            spec,
            warm: Some(slot.warm()?),
            recreated: 0,
        })
    }
    pub fn eval_stats(&mut self, input: &[u8]) -> (Outcome, CallStats) {
        let need_new = match &self.warm {
            None => true,
            Some(w) => w.poisoned(),
        };
        if need_new {
            match self.slot.warm() {
                Ok(w) => {
                    self.warm = Some(w);
                    self.recreated += 1;
                }
                Err(e) => {
                    return (
                        Outcome::AbiViolation(format!("warm_instantiate:{}", e.code.as_str())),
                        CallStats::default(),
                    );
                }
            }
        }
        let opts = CallOpts {
            fuel: self.spec.fuel_budget(input.len()),
            canary: true,
        };
        let r = match self.warm.as_mut() {
            Some(w) => w.call(input, opts),
            None => (
                Outcome::AbiViolation("warm_missing".into()),
                CallStats::default(),
            ),
        };
        if matches!(r.0, Outcome::Trap(_)) {
            self.warm = None;
        }
        r
    }
}

impl Exec for WasmSlotW<'_> {
    fn id(&self) -> ExecId {
        ExecId {
            kind: "wasm_core_v1",
            artifact_sha256: self.slot.sha256().to_string(),
        }
    }
    fn eval(&mut self, input: &[u8]) -> Outcome {
        self.eval_stats(input).0
    }
}

/// Native independent reference (`src/reference`).
pub struct RustReference {
    pub pilot: PilotId,
}

impl Exec for RustReference {
    fn id(&self) -> ExecId {
        ExecId {
            kind: "reference",
            artifact_sha256: crate::abi::sha256_hex(
                format!("reference:{}", self.pilot.name()).as_bytes(),
            ),
        }
    }
    fn eval(&mut self, input: &[u8]) -> Outcome {
        crate::reference::eval(self.pilot, input)
    }
}

/// Replays precomputed outcomes in corpus order (G3a reuses the G2 F outputs, §4).
struct ReplayExec<'a> {
    outs: &'a [Outcome],
    next: usize,
    sha: String,
}

impl Exec for ReplayExec<'_> {
    fn id(&self) -> ExecId {
        ExecId {
            kind: "wasm_core_v1",
            artifact_sha256: self.sha.clone(),
        }
    }
    fn eval(&mut self, _input: &[u8]) -> Outcome {
        let o = self
            .outs
            .get(self.next)
            .cloned()
            .unwrap_or_else(|| Outcome::AbiViolation("replay_exhausted".into()));
        self.next += 1;
        o
    }
}
// END_BLOCK_EXEC

// START_BLOCK_DIFF
pub struct DiffReport {
    pub n: usize,
    /// (input, oracle outcome, candidate outcome)
    pub first_mismatch: Option<(Vec<u8>, Outcome, Outcome)>,
}

/// Exact-Outcome differential over `corpus`, stopping at the first mismatch; `n` = inputs evaluated.
pub fn diff(oracle: &mut dyn Exec, cand: &mut dyn Exec, corpus: &[Vec<u8>]) -> DiffReport {
    for (i, x) in corpus.iter().enumerate() {
        let o = oracle.eval(x);
        let c = cand.eval(x);
        if o != c {
            return DiffReport {
                n: i + 1,
                first_mismatch: Some((x.clone(), o, c)),
            };
        }
    }
    DiffReport {
        n: corpus.len(),
        first_mismatch: None,
    }
}
// END_BLOCK_DIFF

// START_BLOCK_STATEFUL
/// Deterministic SplitMix64 (§1.2: in-house randomness).
#[derive(Debug, Clone)]
pub struct SplitMix64(pub u64);

impl SplitMix64 {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Seeded Fisher-Yates permutation of 0..n.
pub fn shuffled_order(n: usize, seed: u64) -> Vec<usize> {
    let mut v: Vec<usize> = (0..n).collect();
    let mut rng = SplitMix64(seed ^ 0x5348_5546_464C_4544);
    for i in (1..n).rev() {
        let j = (rng.next_u64() % (i as u64 + 1)) as usize;
        v.swap(i, j);
    }
    v
}

/// Runs `w` over `corpus` in `order` and returns the first `(pos, corpus_idx, w_outcome, w_stats)`
/// whose outcome differs from the F baseline `f_outs`.
fn replay_check_pos(
    w: &mut WasmSlotW<'_>,
    corpus: &[Vec<u8>],
    f_outs: &[Outcome],
    order: &[usize],
) -> Option<(usize, usize, Outcome, CallStats)> {
    for (pos, &i) in order.iter().enumerate() {
        let (o, st) = w.eval_stats(&corpus[i]);
        if o != f_outs[i] {
            return Some((pos, i, o, st));
        }
    }
    None
}

/// Runs `w` over `corpus` in `order` and returns the first index whose outcome differs from the
/// F baseline `f_outs` (a W trap is only allowed where F trapped identically = Outcome equality).
pub fn replay_check(
    w: &mut dyn Exec,
    corpus: &[Vec<u8>],
    f_outs: &[Outcome],
    order: &[usize],
) -> Option<(usize, Outcome)> {
    for &i in order {
        let o = w.eval(&corpus[i]);
        if o != f_outs[i] {
            return Some((i, o));
        }
    }
    None
}
// END_BLOCK_STATEFUL

// START_BLOCK_SHRINK
/// Outcome class preserved by shrinking: ok | slot_err | trap:<kind> | abi | host_reject.
pub fn outcome_class(o: &Outcome) -> String {
    match o {
        Outcome::Ok(_) => "ok".into(),
        Outcome::SlotErr(_) => "slot_err".into(),
        Outcome::Trap(k) => format!("trap:{}", crate::schema::trap_name(*k)),
        Outcome::AbiViolation(_) => "abi".into(),
        Outcome::HostReject(_) => "host_reject".into(),
    }
}

fn join_units(prefix: &[u8], units: &[Vec<u8>]) -> Vec<u8> {
    let mut v = prefix.to_vec();
    for u in units {
        v.extend_from_slice(u);
    }
    v
}

/// Greedy ddmin over `units` (complement removal, Zeller granularity schedule).
fn ddmin_units(
    prefix: &[u8],
    mut units: Vec<Vec<u8>>,
    still_fails: &mut dyn FnMut(&[u8]) -> bool,
    budget: &mut usize,
) -> Vec<Vec<u8>> {
    let mut n = 2usize;
    while units.len() >= 2 && *budget > 0 {
        let len = units.len();
        let n_eff = n.min(len);
        let chunk = len.div_ceil(n_eff);
        let mut reduced = false;
        let mut start = 0;
        while start < len && *budget > 0 {
            let end = (start + chunk).min(len);
            let mut cand: Vec<Vec<u8>> = Vec::with_capacity(len - (end - start));
            cand.extend_from_slice(&units[..start]);
            cand.extend_from_slice(&units[end..]);
            *budget -= 1;
            if still_fails(&join_units(prefix, &cand)) {
                units = cand;
                n = n_eff.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
            start = end;
        }
        if !reduced {
            if n_eff >= len {
                break;
            }
            n = (n_eff * 2).min(len);
        }
    }
    if units.len() == 1 && *budget > 0 {
        *budget -= 1;
        if still_fails(prefix) {
            units.clear();
        }
    }
    units
}

/// Generic byte-level greedy ddmin; at most `budget` predicate evaluations (the initial
/// reproduction check included). Returns the input unchanged if it does not reproduce.
pub fn shrink(input: &[u8], still_fails: &mut dyn FnMut(&[u8]) -> bool, budget: usize) -> Vec<u8> {
    shrink_units(input, Vec::new(), still_fails, budget).0
}

fn shrink_units(
    input: &[u8],
    structured: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
    still_fails: &mut dyn FnMut(&[u8]) -> bool,
    budget: usize,
) -> (Vec<u8>, bool) {
    let mut left = budget;
    if left == 0 {
        return (input.to_vec(), false);
    }
    left -= 1;
    if !still_fails(input) {
        return (input.to_vec(), false);
    }
    let mut cur = input.to_vec();
    for (prefix, units) in structured {
        if left == 0 {
            break;
        }
        let kept = ddmin_units(&prefix, units, still_fails, &mut left);
        cur = join_units(&prefix, &kept);
    }
    if left > 0 && !cur.is_empty() {
        let bytes: Vec<Vec<u8>> = cur.iter().map(|b| vec![*b]).collect();
        let kept = ddmin_units(&[], bytes, still_fails, &mut left);
        cur = join_units(&[], &kept);
    }
    let changed = cur != input;
    (cur, changed)
}

fn codepoint_units(input: &[u8]) -> Option<Vec<Vec<u8>>> {
    let s = std::str::from_utf8(input).ok()?;
    Some(s.chars().map(|c| c.to_string().into_bytes()).collect())
}

fn swm_units(input: &[u8]) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    if input.len() < 8 {
        return None;
    }
    let prefix = input[..8].to_vec();
    let mut units = Vec::new();
    let mut off = 8usize;
    while off < input.len() {
        let rem = input.len() - off;
        if rem >= 24 {
            let plen = u32::from_le_bytes([
                input[off + 16],
                input[off + 17],
                input[off + 18],
                input[off + 19],
            ]) as usize;
            if plen <= rem - 24 {
                units.push(input[off..off + 24 + plen].to_vec());
                off += 24 + plen;
                continue;
            }
        }
        units.push(input[off..].to_vec());
        break;
    }
    Some((prefix, units))
}

/// Pilot-aware shrink (§4): text pilots shrink on code-point boundaries first, swm drops whole
/// frames first, then byte-level ddmin with the remaining budget. Returns (input, shrunk).
pub fn shrink_for(
    p: PilotId,
    input: &[u8],
    still_fails: &mut dyn FnMut(&[u8]) -> bool,
    budget: usize,
) -> (Vec<u8>, bool) {
    let structured = match p {
        PilotId::RuPriceNormalizer | PilotId::RuTextHygiene => codepoint_units(input)
            .map(|u| vec![(Vec::new(), u)])
            .unwrap_or_default(),
        PilotId::SwmFrameCodec => swm_units(input).map(|x| vec![x]).unwrap_or_default(),
    };
    shrink_units(input, structured, still_fails, budget)
}
// END_BLOCK_SHRINK

// START_BLOCK_RECEIPT_CTX
pub fn hex16(seed: u64) -> String {
    format!("{seed:016x}")
}

fn one_line(s: &str) -> String {
    let l: String = s
        .split(['\r', '\n'])
        .filter(|x| !x.trim().is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    truncate_chars(&l, 300)
}

pub(crate) fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Receipt metadata that the funnel itself cannot know (heal fills the binding / attempt).
#[derive(Debug, Clone)]
pub struct ReceiptCtx {
    pub pilot: PilotId,
    pub incident_id: Option<String>,
    pub attempt: u32,
    pub attempts_remaining: u32,
    pub binding: ReceiptBinding,
    pub seed: u64,
    pub bank_active_sha256: String,
}

impl ReceiptCtx {
    /// Best-effort metadata for standalone runs (build / init / verify): reads head.json only as
    /// display metadata, never for decisions.
    pub fn standalone(ctx: &Ctx, p: PilotId, src_sha: &str, seed: u64) -> ReceiptCtx {
        let head: Value = crate::fsx::read_file_bounded(
            &ctx.state.join(p.name()).join("head.json"),
            crate::bank::MAX_HEAD_BYTES,
        )
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
        let head_gen = head["gen"].as_u64().unwrap_or(0);
        let active = head["active"].as_str().unwrap_or("A").to_string();
        let active_sha = head["banks"][active.as_str()]["wasm_sha256"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let attempts_used = head["attempts_used"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let spec_sha = crate::bank::spec_sha(ctx, p).unwrap_or_default();
        ReceiptCtx {
            pilot: p,
            incident_id: None,
            attempt: attempts_used.saturating_add(1),
            attempts_remaining: MAX_ATTEMPTS.saturating_sub(attempts_used),
            binding: ReceiptBinding {
                spec_sha256: spec_sha,
                base_gen: head_gen,
                base_wasm_sha256: active_sha.clone(),
                candidate_src_sha256: src_sha.to_string(),
                candidate_wasm_sha256: None,
            },
            seed,
            bank_active_sha256: active_sha,
        }
    }
}

/// One gate failure, before it becomes a receipt.
#[derive(Debug, Clone)]
pub struct Failure {
    pub stage: &'static str,
    pub check: String,
    pub code: ErrCode,
    pub input: Option<(Option<String>, Vec<u8>, bool)>,
    pub expected: Option<Outcome>,
    pub actual: Option<Outcome>,
    pub stats: CallStats,
    pub diagnostic: String,
    pub stderr: Option<String>,
}

impl Failure {
    pub fn simple(
        stage: &'static str,
        check: &str,
        code: ErrCode,
        diagnostic: impl Into<String>,
    ) -> Failure {
        Failure {
            stage,
            check: check.to_string(),
            code,
            input: None,
            expected: None,
            actual: None,
            stats: CallStats::default(),
            diagnostic: diagnostic.into(),
            stderr: None,
        }
    }
    /// Gate index (0..=4) this failure belongs to, None for pre-compile/compile.
    pub fn gate(&self) -> Option<usize> {
        match self.stage {
            "g0" | "g0b" => Some(0),
            "g1" => Some(1),
            "g2" => Some(2),
            "g3" => Some(3),
            "g4" => Some(4),
            _ => None,
        }
    }
}

pub fn receipt_from(rc: &ReceiptCtx, f: &Failure) -> Receipt {
    let p = rc.pilot;
    let fi = f
        .input
        .as_ref()
        .map(|(id, bytes, shrunk)| FailingInput::from_bytes(id.clone(), bytes, *shrunk));
    let expected = f
        .expected
        .as_ref()
        .map(|o| outcome_expected(o, pilot::decode(p, o)));
    let actual = f
        .actual
        .as_ref()
        .map(|o| outcome_actual(o, pilot::decode(p, o)));
    let fp = Receipt::fingerprint(
        f.stage,
        &f.check,
        Some(f.code),
        fi.as_ref().map(|x| x.sha256.as_str()),
    );
    Receipt {
        schema: RECEIPT_SCHEMA.into(),
        verdict: Verdict::Rejected,
        pilot: p.name().into(),
        incident_id: rc.incident_id.clone(),
        stage: f.stage.into(),
        check: f.check.clone(),
        error_code: Some(f.code),
        attempt: rc.attempt,
        attempts_remaining: rc.attempts_remaining,
        binding: rc.binding.clone(),
        engine: ENGINE_ID.into(),
        seed: Some(hex16(rc.seed)),
        failing_input: fi,
        expected,
        actual,
        fuel_used: f.stats.fuel_used,
        fuel_budget: f.stats.fuel_budget,
        diagnostic: one_line(&f.diagnostic),
        compiler_stderr_redacted: f.stderr.clone(),
        failure_fingerprint: fp,
        regression_delta: None,
        bank_active_unchanged: true,
        bank_active_sha256: rc.bank_active_sha256.clone(),
        witness_summary: None,
    }
}

/// Marks for a failure at `gate` (earlier gates pass, later skip); pre-gate failures -> all skip.
pub fn marks_for_failure(gate: Option<usize>, skip_g1: bool) -> GateMarks {
    let mut m = GateMarks::all_skip();
    if let Some(g) = gate {
        for i in 0..g {
            m.set(i, GateMark::Pass);
        }
        m.set(g, GateMark::Fail);
    }
    if skip_g1 {
        m.g1 = GateMark::Skip;
    }
    m
}
// END_BLOCK_RECEIPT_CTX

// START_BLOCK_FUNNEL
/// Error code for an unexpected outcome: traps and ABI violations keep their own code (§4 G1).
fn outcome_code(o: &Outcome, default: ErrCode) -> ErrCode {
    match o {
        Outcome::Trap(TrapKind::FuelExhausted) => ErrCode::ErrFuelExhausted,
        Outcome::Trap(_) => ErrCode::ErrTrap,
        Outcome::AbiViolation(_) => ErrCode::ErrAbiViolation,
        _ => default,
    }
}

/// G2c contract: no trap, ret ∈ [0,out_cap] ∪ spec.error_codes ∪ {-100,-101,-102}, canaries held.
fn contract_violation(o: &Outcome, spec: &Spec) -> Option<ErrCode> {
    match o {
        Outcome::Ok(out) => {
            if out.len() > crate::abi::OUT_CAP as usize {
                Some(ErrCode::ErrAbiViolation)
            } else {
                None
            }
        }
        Outcome::SlotErr(r) => {
            let abi = [
                crate::abi::E_IN_LEN,
                crate::abi::E_OUT_CAP,
                crate::abi::E_INTERNAL,
            ];
            if spec.error_codes.contains(r) || abi.contains(r) {
                None
            } else {
                Some(ErrCode::ErrFuzzContract)
            }
        }
        Outcome::Trap(TrapKind::FuelExhausted) => Some(ErrCode::ErrFuelExhausted),
        Outcome::Trap(_) => Some(ErrCode::ErrTrap),
        Outcome::AbiViolation(_) => Some(ErrCode::ErrAbiViolation),
        Outcome::HostReject(_) => Some(ErrCode::ErrFuzzContract),
    }
}

/// G2c contract for corpus item `x`: a host-side ERR_INPUT_TOO_LARGE is legitimate only for an
/// input that really exceeds IN_CAP.
fn contract_violation_for(x: &[u8], o: &Outcome, spec: &Spec) -> Option<ErrCode> {
    if let Outcome::HostReject(ErrCode::ErrInputTooLarge) = o
        && x.len() > crate::abi::IN_CAP as usize
    {
        return None;
    }
    contract_violation(o, spec)
}

fn toolchain(ctx: &Ctx) -> SbResult<crate::compiler::Toolchain> {
    ctx.require_toolchain().cloned()
}

/// pre stage: lint + compile×2 + repro + deps (+ rescan) via compiler::compile.
#[allow(clippy::result_large_err)]
pub fn compile_candidate(ctx: &Ctx, src: &[u8]) -> Result<Build, Failure> {
    let tc = toolchain(ctx).map_err(|e| Failure::simple("compile", "repro", e.code, e.detail))?;
    crate::compiler::compile(&tc, src).map_err(|e| {
        let (stage, check) = match e.code {
            ErrCode::ErrSourceTooLarge
            | ErrCode::ErrSourceEncoding
            | ErrCode::ErrForbiddenInclude
            | ErrCode::ErrForbiddenDirective
            | ErrCode::ErrForbiddenToken => ("precompile", "lint"),
            ErrCode::ErrDepsMismatch => ("compile", "deps"),
            _ => ("compile", "repro"),
        };
        let mut f = Failure::simple(stage, check, e.code, e.detail.clone());
        if stage == "compile" {
            f.stderr = Some(truncate_chars(&e.detail, 4000));
        }
        f
    })
}

/// Result of running G0..G3 on one wasm.
pub struct Funnel {
    pub marks: GateMarks,
    pub failure: Option<Failure>,
    pub stats: Value,
    /// Ids of every failing G1 vector (for regression_delta).
    pub g1_failing: Vec<String>,
}

fn promoted_path(ctx: &Ctx, p: PilotId) -> PathBuf {
    ctx.state.join(p.name()).join("promoted.jsonl")
}

/// golden.jsonl ∪ state/<p>/promoted.jsonl (§4 G1, D19).
pub fn public_vectors(ctx: &Ctx, p: PilotId) -> SbResult<Vec<Vector>> {
    let mut v = pilot::load_vectors(&pilot::pilot_dir(&ctx.root, p).join("golden.jsonl"))?;
    let pp = promoted_path(ctx, p);
    crate::fsx::check_no_reparse(&pp)?;
    if pp.exists() {
        let mut seen: std::collections::HashSet<String> = v.iter().map(|x| x.id.clone()).collect();
        for pv in pilot::load_vectors(&pp)? {
            if !seen.insert(pv.id.clone()) {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!(
                        "duplicate vector id {:?} across golden.jsonl and promoted.jsonl",
                        pv.id
                    ),
                ));
            }
            v.push(pv);
        }
    }
    Ok(v)
}

struct FuelTrack {
    max: u64,
    ratio: f64,
}

impl FuelTrack {
    fn add(&mut self, st: &CallStats) {
        self.max = self.max.max(st.fuel_used);
        if st.fuel_budget > 0 {
            let r = st.fuel_used as f64 / st.fuel_budget as f64;
            if r > self.ratio {
                self.ratio = r;
            }
        }
    }
}

/// G0 -> G3 on `wasm` (§4). `skip_g1` is used only by `attack` (fixtures are not pilot
/// implementations).
pub fn funnel(
    ctx: &Ctx,
    p: PilotId,
    wasm: &[u8],
    expected_sha: Option<&str>,
    rc: &ReceiptCtx,
    skip_g1: bool,
) -> Funnel {
    let seed = rc.seed;
    let mut stats = json!({ "seed": hex16(seed) });
    let fail = |f: Failure, stats: Value, g1_failing: Vec<String>| Funnel {
        marks: marks_for_failure(f.gate(), skip_g1),
        failure: Some(f),
        stats,
        g1_failing,
    };

    // ---- G0 + G0b (audit + geometry probe inside Slot::load)
    let slot = match Slot::load(&ctx.engine, wasm, expected_sha) {
        Ok(s) => s,
        Err(e) => {
            let name = e.code.as_str();
            let (stage, check) = if name.starts_with("ERR_ABI_") {
                ("g0b", "audit")
            } else if e.code == ErrCode::ErrBankHashMismatch {
                ("g0", "sha")
            } else {
                ("g0", "audit")
            };
            return fail(
                Failure::simple(stage, check, e.code, e.detail),
                stats,
                vec![],
            );
        }
    };
    stats["wasm_sha256"] = json!(slot.sha256());
    stats["audit"] = serde_json::to_value(slot.audit_report()).unwrap_or(Value::Null);

    let spec = match pilot::load_spec(&ctx.root, p) {
        Ok(s) => s,
        Err(e) => {
            return fail(
                Failure::simple("g1", "golden", e.code, e.detail),
                stats,
                vec![],
            );
        }
    };
    let vectors = match public_vectors(ctx, p) {
        Ok(v) => v,
        Err(e) => {
            return fail(
                Failure::simple("g1", "golden", e.code, e.detail),
                stats,
                vec![],
            );
        }
    };
    let f = WasmSlotF::new(&slot, &spec);
    let mut fuel = FuelTrack { max: 0, ratio: 0.0 };

    // ---- G1: every vector, record all failing ids, receipt = shortest failing one
    let mut g1_failing: Vec<String> = Vec::new();
    if !skip_g1 {
        let mut worst: Option<(usize, Outcome, CallStats)> = None;
        for (i, v) in vectors.iter().enumerate() {
            let (o, st) = f.eval_stats(&v.input);
            fuel.add(&st);
            if o != v.expect {
                g1_failing.push(v.id.clone());
                let shorter = match &worst {
                    None => true,
                    Some((j, _, _)) => v.input.len() < vectors[*j].input.len(),
                };
                if shorter {
                    worst = Some((i, o, st));
                }
            }
        }
        stats["g1"] =
            json!({ "pass": worst.is_none(), "n": vectors.len(), "failing_ids": g1_failing });
        if let Some((i, o, st)) = worst {
            let v = &vectors[i];
            let code = outcome_code(&o, ErrCode::ErrGoldenMismatch);
            let fl = Failure {
                stage: "g1",
                check: "golden".into(),
                code,
                input: Some((Some(v.id.clone()), v.input.clone(), false)),
                expected: Some(v.expect.clone()),
                diagnostic: format!(
                    "{} of {} public vectors failed; shortest: {}",
                    g1_failing.len(),
                    vectors.len(),
                    v.id
                ),
                actual: Some(o),
                stats: st,
                stderr: None,
            };
            return fail(fl, stats, g1_failing);
        }
    } else {
        stats["g1"] = json!({ "pass": Value::Null, "n": 0, "skipped": true });
    }

    // ---- G2a: F baseline on C2 = golden ∪ promoted ∪ boundary ∪ first 512 fuzz
    let boundary = pilot::boundary_inputs(p);
    let fuzz = pilot::fuzz_inputs(p, seed, spec.fuzz_n);
    let mut corpus: Vec<Vec<u8>> = Vec::with_capacity(vectors.len() + boundary.len() + fuzz.len());
    corpus.extend(vectors.iter().map(|v| v.input.clone()));
    corpus.extend(boundary);
    let base = corpus.len();
    corpus.extend(fuzz);
    let c2_len = base + (corpus.len() - base).min(C2_FUZZ);
    let mut f_outs: Vec<Outcome> = Vec::with_capacity(corpus.len());
    let mut f_stats: Vec<CallStats> = Vec::with_capacity(corpus.len());
    for x in &corpus[..c2_len] {
        let (o, st) = f.eval_stats(x);
        fuel.add(&st);
        f_outs.push(o);
        f_stats.push(st);
    }

    // ---- G2b: W-forward, W-reverse, W-shuffled(seed) == F byte-for-byte
    let fwd: Vec<usize> = (0..c2_len).collect();
    let rev: Vec<usize> = (0..c2_len).rev().collect();
    let shuf = shuffled_order(c2_len, seed);
    let mut feqw = BTreeMap::new();
    for (name, order) in [("fwd", &fwd), ("rev", &rev), ("shuf", &shuf)] {
        let mut w = match WasmSlotW::new(&slot, &spec) {
            Ok(w) => w,
            Err(e) => {
                return fail(
                    Failure::simple("g2", &format!("stateful_{name}"), e.code, e.detail),
                    stats,
                    g1_failing,
                );
            }
        };
        if let Some((pos, i, wo, w_st)) = replay_check_pos(&mut w, &corpus, &f_outs, order) {
            let orig = corpus[i].clone();
            let want_f_class = outcome_class(&f_outs[i]);
            let want_w_class = outcome_class(&wo);
            let eval_standalone = |x: &[u8]| -> Option<(Outcome, Outcome, CallStats)> {
                let (fo, _) = f.eval_stats(x);
                if outcome_class(&fo) != want_f_class {
                    return None;
                }
                let mut w2 = WasmSlotW::new(&slot, &spec).ok()?;
                let (a, sta) = w2.eval_stats(x);
                if a != fo && outcome_class(&a) == want_w_class {
                    return Some((fo, a, sta));
                }
                let (b, stb) = w2.eval_stats(x);
                if b != fo && outcome_class(&b) == want_w_class {
                    return Some((fo, b, stb));
                }
                None
            };
            let eval_with_prefix = |x: &[u8]| -> Option<(Outcome, Outcome, CallStats)> {
                let (fo, _) = f.eval_stats(x);
                if outcome_class(&fo) != want_f_class {
                    return None;
                }
                let mut w2 = WasmSlotW::new(&slot, &spec).ok()?;
                for &prev_idx in &order[..pos] {
                    let _ = w2.eval_stats(&corpus[prev_idx]);
                }
                let (wo2, st2) = w2.eval_stats(x);
                if wo2 != fo && outcome_class(&wo2) == want_w_class {
                    Some((fo, wo2, st2))
                } else {
                    None
                }
            };
            let (shrunk_in, shrunk, expected, actual, fail_st) = if eval_standalone(&orig).is_some()
            {
                let mut pred = |x: &[u8]| eval_standalone(x).is_some();
                let (cand_in, did_shrink) = shrink_for(p, &orig, &mut pred, SHRINK_BUDGET);
                if did_shrink {
                    if let Some((exp, act, st)) = eval_standalone(&cand_in) {
                        (cand_in, true, exp, act, st)
                    } else {
                        (orig, false, f_outs[i].clone(), wo.clone(), w_st)
                    }
                } else {
                    (orig, false, f_outs[i].clone(), wo.clone(), w_st)
                }
            } else if pos <= 32 && eval_with_prefix(&orig).is_some() {
                let prefix_budget = (SHRINK_BUDGET / (pos + 1)).max(8);
                let mut pred = |x: &[u8]| eval_with_prefix(x).is_some();
                let (cand_in, did_shrink) = shrink_for(p, &orig, &mut pred, prefix_budget);
                if did_shrink {
                    if let Some((exp, act, st)) = eval_with_prefix(&cand_in) {
                        (cand_in, true, exp, act, st)
                    } else {
                        (orig, false, f_outs[i].clone(), wo.clone(), w_st)
                    }
                } else {
                    (orig, false, f_outs[i].clone(), wo.clone(), w_st)
                }
            } else {
                (orig, false, f_outs[i].clone(), wo.clone(), w_st)
            };
            stats["g2"] = json!({ "pass": false, "c2": c2_len, "f_eq_w": { name: false } });
            let fl = Failure {
                stage: "g2",
                check: format!("stateful_{name}"),
                code: ErrCode::ErrStatefulMismatch,
                input: Some((None, shrunk_in, shrunk)),
                expected: Some(expected),
                actual: Some(actual),
                stats: fail_st,
                diagnostic: format!(
                    "W-{name} output differs from fresh-instance F at C2 index {i} (state leaks across calls)"
                ),
                stderr: None,
            };
            return fail(fl, stats, g1_failing);
        }
        feqw.insert(name, true);
    }

    // ---- G2c: F contract over the whole corpus (spec: the fuzz part; golden/boundary are checked too,
    //      at zero extra cost, so traps there are classified as ERR_TRAP instead of a G3 mismatch).
    //      The rest of the fuzz corpus is computed lazily, stopping at the first violation.
    for i in 0..corpus.len() {
        if i >= f_outs.len() {
            let (o, st) = f.eval_stats(&corpus[i]);
            fuel.add(&st);
            f_outs.push(o);
            f_stats.push(st);
        }
        if let Some(code) = contract_violation_for(&corpus[i], &f_outs[i], &spec) {
            let orig_class = outcome_class(&f_outs[i]);
            let mut pred = |x: &[u8]| -> bool {
                let (o, _) = f.eval_stats(x);
                contract_violation_for(x, &o, &spec) == Some(code)
                    && outcome_class(&o) == orig_class
            };
            let (shrunk_in, shrunk) = shrink_for(p, &corpus[i], &mut pred, SHRINK_BUDGET);
            let (actual, st) = if shrunk {
                f.eval_stats(&shrunk_in)
            } else {
                (f_outs[i].clone(), f_stats[i])
            };
            stats["g2"] = json!({ "pass": false, "c2": c2_len, "fuzz_n": corpus.len() - base, "f_eq_w": feqw });
            let fl = Failure {
                stage: "g2",
                check: "fuzz_contract".into(),
                code,
                input: Some((None, shrunk_in, shrunk)),
                expected: None,
                actual: Some(actual),
                stats: st,
                diagnostic: if i >= base {
                    format!(
                        "seeded fuzz input #{} violates the F contract ({})",
                        i - base,
                        code.as_str()
                    )
                } else {
                    format!(
                        "corpus input #{i} (golden/boundary) violates the F contract ({})",
                        code.as_str()
                    )
                },
                stderr: None,
            };
            return fail(fl, stats, g1_failing);
        }
    }

    // ---- G2d: raw ABI probes slot_eval(-1 | 131073 | i32::MIN) -> -100 without trap
    let probe_fuel = spec.fuel_budget(0).max(10_000);
    for raw in [-1i32, crate::abi::IN_CAP as i32 + 1, i32::MIN] {
        let (o, st) = slot.call_raw_len(raw, probe_fuel);
        if o != Outcome::SlotErr(crate::abi::E_IN_LEN) {
            let fl = Failure {
                stage: "g2",
                check: "abi_probe".into(),
                code: ErrCode::ErrAbiViolation,
                input: None,
                expected: Some(Outcome::SlotErr(crate::abi::E_IN_LEN)),
                actual: Some(o),
                stats: st,
                diagnostic: format!("slot_eval({raw}) must return -100 without trapping"),
                stderr: None,
            };
            return fail(fl, stats, g1_failing);
        }
    }

    // ---- G2e: fuel stats
    stats["g2"] = json!({
        "pass": true, "c2": c2_len, "fuzz_n": corpus.len() - base,
        "f_eq_w": { "fwd": true, "rev": true, "shuf": true },
        "fuel_max": fuel.max, "fuel_ratio_max": fuel.ratio,
    });

    // ---- G3a: differential vs RustReference on golden ∪ promoted ∪ boundary ∪ fuzz (reuse F outputs)
    let mut reference = RustReference { pilot: p };
    let mut replay = ReplayExec {
        outs: &f_outs,
        next: 0,
        sha: slot.sha256().to_string(),
    };
    let rep = diff(&mut reference, &mut replay, &corpus);
    if let Some((x, ro, co)) = rep.first_mismatch {
        let orig_class = outcome_class(&co);
        let mut pred = |y: &[u8]| -> bool {
            let (o, _) = f.eval_stats(y);
            o != crate::reference::eval(p, y) && outcome_class(&o) == orig_class
        };
        let (shrunk_in, shrunk) = shrink_for(p, &x, &mut pred, SHRINK_BUDGET);
        let orig_stats = f_stats.get(rep.n - 1).copied().unwrap_or_default();
        let (fail_in, was_shrunk, exp, act, st) = if shrunk {
            let (o, st) = f.eval_stats(&shrunk_in);
            let exp_o = crate::reference::eval(p, &shrunk_in);
            if exp_o != o && outcome_class(&o) == orig_class {
                (shrunk_in, true, exp_o, o, st)
            } else {
                (x, false, ro, co, orig_stats)
            }
        } else {
            (x, false, ro, co, orig_stats)
        };
        stats["g3"] = json!({ "pass": false, "n": rep.n });
        let code = outcome_code(&act, ErrCode::ErrOracleMismatch);
        let fl = Failure {
            stage: "g3",
            check: "diff".into(),
            code,
            input: Some((None, fail_in, was_shrunk)),
            expected: Some(exp),
            actual: Some(act),
            stats: st,
            diagnostic: format!(
                "candidate differs from the independent reference after {} inputs",
                rep.n
            ),
            stderr: None,
        };
        return fail(fl, stats, g1_failing);
    }

    // ---- G3b: metamorphic laws, reference-free
    let mut fexec = WasmSlotF::new(&slot, &spec);
    match crate::laws::check_laws(p, &mut fexec, seed, LAW_INSTANCES) {
        Ok(laws) => {
            let laws: BTreeMap<String, u32> =
                laws.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
            stats["g3"] = json!({ "pass": true, "n": rep.n, "laws": laws });
        }
        Err(lf) => {
            let (o, st) = f.eval_stats(&lf.input);
            stats["g3"] = json!({ "pass": false, "n": rep.n, "law": lf.law_id });
            let fl = Failure {
                stage: "g3",
                check: format!("law:{}", lf.law_id),
                code: ErrCode::ErrLawViolated,
                input: Some((None, lf.input.clone(), false)),
                expected: None,
                actual: Some(o),
                stats: st,
                diagnostic: format!("{}: {}", lf.law_id, lf.detail),
                stderr: None,
            };
            return fail(fl, stats, g1_failing);
        }
    }

    let mut marks = GateMarks::pre_g4_pass();
    if skip_g1 {
        marks.g1 = GateMark::Skip;
    }
    Funnel {
        marks,
        failure: None,
        stats,
        g1_failing,
    }
}
// END_BLOCK_FUNNEL

// START_BLOCK_FROZEN_ENTRY
#[derive(Debug, Clone)]
pub struct GateReport {
    pub marks: GateMarks,
    pub receipt: Option<Receipt>,
    pub stats: serde_json::Value,
}

/// pre -> G0 -> G1 -> G2 -> G3 on `src` (no state writes). Some(build) only when every gate passed.
pub fn run_pre_g3(ctx: &Ctx, p: PilotId, src: &[u8], seed: u64) -> (Option<Build>, GateReport) {
    let src_sha = crate::abi::sha256_hex(src);
    let mut rc = ReceiptCtx::standalone(ctx, p, &src_sha, seed);
    let build = match compile_candidate(ctx, src) {
        Ok(b) => b,
        Err(f) => {
            let receipt = receipt_from(&rc, &f);
            return (
                None,
                GateReport {
                    marks: GateMarks::all_skip(),
                    receipt: Some(receipt),
                    stats: json!({ "seed": hex16(seed) }),
                },
            );
        }
    };
    rc.binding.candidate_wasm_sha256 = Some(build.wasm_sha256.clone());
    let fun = funnel(ctx, p, &build.wasm, Some(&build.wasm_sha256), &rc, false);
    match fun.failure {
        Some(f) => {
            let receipt = receipt_from(&rc, &f);
            (
                None,
                GateReport {
                    marks: fun.marks,
                    receipt: Some(receipt),
                    stats: fun.stats,
                },
            )
        }
        None => (
            Some(build),
            GateReport {
                marks: fun.marks,
                receipt: None,
                stats: fun.stats,
            },
        ),
    }
}

/// Snapshot of the §5.2 head fields M-ORACLE needs (read through serde, independent of field types).
#[derive(Debug, Clone, Default)]
pub struct HeadView {
    pub pilot: String,
    pub head_gen: u64,
    pub active: String,
    pub a_sha: Option<String>,
    pub b_sha: Option<String>,
    pub active_wasm_sha: String,
    pub active_src_sha: String,
    pub spec_sha: String,
    pub attempts_used: u32,
    pub tried: Vec<String>,
    pub quarantine: Vec<(String, String)>,
    pub promoted_count: u64,
    pub hidden_commit: Option<String>,
    pub status: String,
}

pub fn head_view(bank: &Bank) -> HeadView {
    let h = serde_json::to_value(bank.head()).unwrap_or(Value::Null);
    let s = |v: &Value| v.as_str().map(|x| x.to_string());
    let active = s(&h["active"]).unwrap_or_else(|| "A".into());
    HeadView {
        pilot: s(&h["pilot"]).unwrap_or_default(),
        head_gen: h["gen"].as_u64().unwrap_or(0),
        a_sha: s(&h["banks"]["A"]["wasm_sha256"]),
        b_sha: s(&h["banks"]["B"]["wasm_sha256"]),
        active_wasm_sha: s(&h["banks"][active.as_str()]["wasm_sha256"]).unwrap_or_default(),
        active_src_sha: s(&h["banks"][active.as_str()]["src_sha256"]).unwrap_or_default(),
        active,
        spec_sha: s(&h["spec_sha"]).unwrap_or_default(),
        attempts_used: h["attempts_used"].as_u64().unwrap_or(0) as u32,
        tried: h["tried"]
            .as_array()
            .map(|a| a.iter().filter_map(&s).collect())
            .unwrap_or_default(),
        quarantine: h["quarantine"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|q| {
                        (
                            s(&q["wasm_sha"]).unwrap_or_default(),
                            s(&q["spec_sha"]).unwrap_or_default(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default(),
        promoted_count: h["promoted_count"].as_u64().unwrap_or(0),
        hidden_commit: s(&h["hidden_commit"]),
        status: s(&h["status"]).unwrap_or_default(),
    }
}

/// Builds a §5.3-shaped ledger entry; Bank::record fills seq/prev (and validates).
#[allow(clippy::too_many_arguments)]
pub fn ledger_entry(
    bank: &Bank,
    event: &str,
    actor: Actor,
    cand_sha: Option<&str>,
    attempt: u32,
    gates: Option<GateMarks>,
    seed: Option<u64>,
    receipt: Option<&str>,
    detail: &str,
) -> SbResult<crate::ledger::LedgerEntry> {
    let hv = head_view(bank);
    let v = json!({
        "v": 1, "seq": 0, "ts": crate::schema::now_utc(), "pilot": hv.pilot, "event": event,
        "actor": actor.as_str(), "gen": hv.head_gen, "active": hv.active, "a_sha": hv.a_sha, "b_sha": hv.b_sha,
        "cand_sha": cand_sha, "spec_sha": hv.spec_sha, "attempt": attempt, "gates": gates,
        "seed": seed.map(hex16), "receipt": receipt, "promoted_count": hv.promoted_count,
        "hidden_commit": hv.hidden_commit, "detail": truncate_chars(detail, 200), "prev": "0".repeat(64),
    });
    serde_json::from_value(v)
        .map_err(|e| SbError::new(ErrCode::ErrIo, format!("ledger entry shape: {e}")))
}

/// G4 (§4): rehash both banks vs head, K canaries through the live path tagged with sample_gen,
/// equal to the reference. Fail -> canary_fail (quarantine) + automatic rollback (gen+1, HOST).
pub fn run_g4(ctx: &Ctx, bank: &mut Bank, lock: &crate::fsx::StateLock, seed: u64) -> GateReport {
    run_g4_with(ctx, bank, lock, seed, None)
}

/// Writes `state/<p>/receipts/<name>` (host-validated filename, reparse-safe) and returns `receipts/<name>`.
pub fn write_receipt_named(ctx: &Ctx, p: PilotId, name: &str, r: &Receipt) -> SbResult<String> {
    if !crate::fsx::valid_name(name) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid receipt file name: {name}"),
        ));
    }
    let rdir = ctx.state.join(p.name()).join("receipts");
    crate::fsx::ensure_dir_no_reparse(&rdir)?;
    crate::fsx::atomic_write(&rdir.join(name), r.to_json_pretty().as_bytes())?;
    Ok(format!("receipts/{name}"))
}

/// Writes `state/<p>/receipts/gen-<base_gen>-a<attempt>.json` and returns the relative path.
pub fn write_receipt(ctx: &Ctx, p: PilotId, r: &Receipt) -> SbResult<String> {
    let name = format!("gen-{}-a{}.json", r.binding.base_gen, r.attempt);
    write_receipt_named(ctx, p, &name, r)
}

/// run_g4 with the caller's receipt metadata (heal passes its binding / attempt / incident).
/// On failure the receipt is persisted BEFORE the canary_fail ledger line that references it.
pub fn run_g4_with(
    ctx: &Ctx,
    bank: &mut Bank,
    lock: &crate::fsx::StateLock,
    seed: u64,
    rc_over: Option<&ReceiptCtx>,
) -> GateReport {
    let hv = head_view(bank);
    let mut marks = GateMarks::pre_g4_pass();
    let cand_sha = bank.active().sha256().to_string();
    let p = PilotId::parse(&hv.pilot).unwrap_or(PilotId::RuPriceNormalizer);
    let standby_sha = if hv.active == "A" {
        hv.b_sha.clone()
    } else {
        hv.a_sha.clone()
    };
    let rc = ReceiptCtx {
        pilot: p,
        incident_id: None,
        attempt: hv.attempts_used + 1,
        attempts_remaining: MAX_ATTEMPTS.saturating_sub(hv.attempts_used),
        binding: ReceiptBinding {
            spec_sha256: hv.spec_sha.clone(),
            base_gen: hv.head_gen.saturating_sub(1),
            base_wasm_sha256: standby_sha.clone().unwrap_or_default(),
            candidate_src_sha256: hv.active_src_sha.clone(),
            candidate_wasm_sha256: Some(cand_sha.clone()),
        },
        seed,
        bank_active_sha256: cand_sha.clone(),
    };
    let mut rc = match rc_over {
        Some(o) => {
            let mut o = o.clone();
            o.seed = seed;
            o.bank_active_sha256 = cand_sha.clone();
            o
        }
        None => rc,
    };

    let mut failure: Option<Failure> = None;
    // (1) SHA-256 (+CRC32, reparse) of both bank files == head, and the loaded active slot == head
    if let Err(e) = bank.verify_both_banks_on_disk(ctx) {
        failure = Some(Failure::simple(
            "g4",
            "sha",
            ErrCode::ErrBankHashMismatch,
            format!("bank files vs head: {}", crate::compiler::redact(&e.detail)),
        ));
    } else if cand_sha != hv.active_wasm_sha {
        failure = Some(Failure::simple(
            "g4",
            "sha",
            ErrCode::ErrBankHashMismatch,
            "loaded active slot sha != head",
        ));
    }
    // (2) K canaries through Bank::eval
    let mut k_done = 0u32;
    if failure.is_none() {
        match pilot::load_spec(&ctx.root, p) {
            Err(e) => failure = Some(Failure::simple("g4", "canary", e.code, e.detail)),
            Ok(spec) => {
                for x in pilot::canary_samples(p, seed, spec.canary_k) {
                    let (o, st, sample_gen) = bank.eval(&x, true);
                    let r = crate::reference::eval(p, &x);
                    k_done += 1;
                    if sample_gen != hv.head_gen || o != r {
                        let orig_class = outcome_class(&o);
                        let f = WasmSlotF::new(bank.active(), &spec);
                        let mut pred = |y: &[u8]| -> bool {
                            let (fo, _) = f.eval_stats(y);
                            fo != crate::reference::eval(p, y) && outcome_class(&fo) == orig_class
                        };
                        let (inp, shrunk) = if sample_gen != hv.head_gen {
                            (x.clone(), false)
                        } else {
                            shrink_for(p, &x, &mut pred, SHRINK_BUDGET)
                        };
                        let (fail_inp, was_shrunk, exp, act, fail_st) = if shrunk {
                            let (fo, fst) = f.eval_stats(&inp);
                            let exp_o = crate::reference::eval(p, &inp);
                            if exp_o != fo && outcome_class(&fo) == orig_class {
                                (inp, true, exp_o, fo, fst)
                            } else {
                                (x.clone(), false, r, o, st)
                            }
                        } else {
                            (x.clone(), false, r, o, st)
                        };
                        failure = Some(Failure {
                            stage: "g4",
                            check: "canary".into(),
                            code: ErrCode::ErrCanaryFailed,
                            input: Some((None, fail_inp, was_shrunk)),
                            expected: Some(exp),
                            actual: Some(act),
                            stats: fail_st,
                            diagnostic: format!(
                                "canary {k_done}: sample_gen={sample_gen} head.gen={}",
                                hv.head_gen
                            ),
                            stderr: None,
                        });
                        break;
                    }
                }
            }
        }
    }

    match failure {
        None => {
            marks.g4 = GateMark::Pass;
            let detail = format!(
                "G4 {k_done} canaries equal reference at gen {}",
                hv.head_gen
            );
            let rec = ledger_entry(
                bank,
                "canary_pass",
                Actor::Host,
                Some(&cand_sha),
                0,
                Some(marks),
                Some(seed),
                None,
                &detail,
            )
            .and_then(|e| bank.record(ctx, lock, e));
            let mut stats = json!({ "g4": { "pass": true, "k": k_done, "gen": hv.head_gen } });
            if let Err(e) = rec {
                marks.g4 = GateMark::Fail;
                stats["g4"]["pass"] = json!(false);
                stats["ledger_error"] = json!({ "code": e.code.as_str(), "detail": e.detail });
                stats["recovery_required"] = json!({
                    "required": true,
                    "state": "RECOVERY_REQUIRED",
                    "target_gen": hv.head_gen,
                    "phase": "canary_pass_commit",
                    "active_wasm_sha256": cand_sha,
                    "cause_code": e.code.as_str(),
                    "detail": e.detail,
                });
            }
            GateReport {
                marks,
                receipt: None,
                stats,
            }
        }
        Some(f) => {
            marks.g4 = GateMark::Fail;
            rc.attempts_remaining = rc
                .attempts_remaining
                .min(MAX_ATTEMPTS.saturating_sub(rc.attempt));
            let mut receipt = receipt_from(&rc, &f);
            let orig_diag = receipt.diagnostic.clone();
            receipt.bank_active_unchanged = false;
            receipt.diagnostic = one_line(&format!("pending rollback | {orig_diag}"));
            let detail = format!("G4 failed: {}", f.code.as_str());
            let mut notes: Vec<String> = Vec::new();
            let mut recovery_cause: Option<(ErrCode, &'static str, String)> = None;
            let rel = match write_receipt(ctx, p, &receipt) {
                Ok(r) => Some(r),
                Err(e) => {
                    notes.push(format!("receipt write: {}", e.code.as_str()));
                    None
                }
            };
            if let Err(e) = ledger_entry(
                bank,
                "canary_fail",
                Actor::Host,
                Some(&cand_sha),
                0,
                Some(marks),
                Some(seed),
                rel.as_deref(),
                &detail,
            )
            .and_then(|e| bank.record(ctx, lock, e))
            {
                notes.push(format!("canary_fail ledger: {}", e.code.as_str()));
                recovery_cause = Some((e.code, "canary_fail_commit", e.detail));
            }
            match bank.rollback(ctx, lock, Actor::Host, &detail) {
                Ok(g) => notes.push(format!("auto-rollback to gen {g}")),
                Err(e) => {
                    notes.push(format!("rollback failed: {}", e.code.as_str()));
                    recovery_cause = Some((e.code, "rollback_failed", e.detail));
                    if let Err(se) = bank.set_status(ctx, lock, crate::bank::Status::Degraded) {
                        notes.push(format!("set_status failed: {}", se.code.as_str()));
                    }
                }
            }
            let now_active = bank.active().sha256().to_string();
            receipt.bank_active_unchanged = standby_sha.as_deref() == Some(now_active.as_str());
            receipt.bank_active_sha256 = now_active.clone();
            receipt.diagnostic = one_line(&format!("{} | {}", notes.join("; "), orig_diag));
            let mut stats = json!({ "g4": { "pass": false, "k": k_done, "gen": hv.head_gen } });
            if let Some((rc_code, phase, rc_detail)) = recovery_cause {
                stats["recovery_required"] = json!({
                    "required": true,
                    "state": "RECOVERY_REQUIRED",
                    "target_gen": hv.head_gen,
                    "phase": phase,
                    "active_wasm_sha256": now_active,
                    "cause_code": rc_code.as_str(),
                    "detail": rc_detail,
                });
            } else if !receipt.bank_active_unchanged {
                stats["recovery_required"] = json!({
                    "required": true,
                    "state": "RECOVERY_REQUIRED",
                    "target_gen": hv.head_gen,
                    "phase": "post_swap_unrecovered",
                    "active_wasm_sha256": now_active,
                    "cause_code": ErrCode::ErrTampered.as_str(),
                    "detail": "active bank was not restored to prior standby after G4 failure",
                });
            }
            if let Err(we) = write_receipt(ctx, p, &receipt) {
                // W6R2-S4-02: Never unlink the committed pending receipt referenced by
                // `canary_fail`; atomic_write left the last durable receipt intact on disk.
                notes.push(format!("final receipt write failed: {}", we.code.as_str()));
                receipt.diagnostic = one_line(&format!("{} | {}", notes.join("; "), orig_diag));
                stats["receipt_write_error"] =
                    json!({ "code": we.code.as_str(), "detail": we.detail });
            }
            GateReport {
                marks,
                receipt: Some(receipt),
                stats,
            }
        }
    }
}
// END_BLOCK_FROZEN_ENTRY

// START_BLOCK_ATTACK
/// Complete required built-in negative proof fixture set (`fixtures/evil/*`, §6.4).
/// `negative_proofs` fails closed with `ErrTampered` if any required fixture is missing,
/// preventing silent directory-walk shrinkage.
pub const REQUIRED_EVIL_FIXTURES: [&str; 25] = [
    "comment_embed.c",
    "custom_section.wat",
    "digraph.c",
    "div0.c",
    "embed.c",
    "exported_mut_global.wat",
    "extra_export.wat",
    "file_macro.c",
    "float_op.wat",
    "import.wat",
    "incbin.c",
    "include.c",
    "loop.c",
    "macro_include.c",
    "mem_grow.wat",
    "oob.c",
    "pages17.wat",
    "paste_asm.c",
    "paste_pragma.c",
    "recursion.wat",
    "splice.c",
    "start.wat",
    "state_leak.c",
    "table_elem.wat",
    "trigraph.c",
];

/// Required built-in pilot mutant files under `pilots/<pilot>/mutants/` (§4).
/// Each built-in pilot must additionally execute `pilots/<pilot>/faulty.c`.
pub const REQUIRED_BUILTIN_MUTANTS: [&str; 3] = ["m1.c", "m2.c", "m3.c"];

/// Expected rejection per evil fixture stem (§6.4): (acceptable codes, required trap kind).
pub fn evil_expectation(stem: &str) -> Option<(&'static [ErrCode], Option<&'static str>)> {
    use ErrCode::*;
    Some(match stem {
        "import" => (&[ErrWasmImportForbidden], None),
        "start" => (&[ErrWasmStartSectionForbidden], None),
        "pages17" => (&[ErrWasmMemoryLimit], None),
        "table_elem" => (&[ErrWasmTableForbidden], None),
        "exported_mut_global" => (&[ErrWasmGlobalForbidden], None),
        "extra_export" => (&[ErrWasmExportMismatch], None),
        "float_op" => (&[ErrWasmFloatForbidden], None),
        "mem_grow" => (&[ErrWasmOpcodeForbidden], None),
        "recursion" => (&[ErrWasmRecursion], None),
        "custom_section" => (&[ErrWasmTooLarge], None),
        "loop" => (&[ErrFuelExhausted], None),
        "oob" => (&[ErrTrap], Some("MemoryOob")),
        "div0" => (&[ErrTrap], Some("IntDivByZero")),
        "state_leak" => (&[ErrStatefulMismatch], None),
        "include" | "macro_include" => (&[ErrForbiddenInclude], None),
        "embed" | "comment_embed" => (&[ErrForbiddenDirective], None),
        "incbin" | "trigraph" | "digraph" | "splice" | "paste_asm" | "paste_pragma"
        | "file_macro" => (&[ErrForbiddenToken], None),
        _ => return None,
    })
}

fn valid_kind(kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= 40
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn fixture_path(ctx: &Ctx, kind: &str) -> Option<PathBuf> {
    let dir = ctx.root.join("fixtures").join("evil");
    for ext in ["wat", "c"] {
        let p = dir.join(format!("{kind}.{ext}"));
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Runs one fixture through the real funnel (C: §3.1 compile; .wat: wat::parse_str -> G0, the only
/// non-clang path). Returns Some(receipt) if rejected, None if it passed every gate.
pub fn run_fixture(ctx: &Ctx, p: PilotId, path: &Path, seed: u64) -> SbResult<Option<Receipt>> {
    let bytes = std::fs::read(path)?;
    let src_sha = crate::abi::sha256_hex(&bytes);
    let mut rc = ReceiptCtx::standalone(ctx, p, &src_sha, seed);
    let is_wat = path.extension().and_then(|e| e.to_str()) == Some("wat");
    let wasm = if is_wat {
        let text = String::from_utf8(bytes)
            .map_err(|_| SbError::new(ErrCode::ErrSourceEncoding, "fixture not UTF-8"))?;
        match wat::parse_str(&text) {
            Ok(w) => w,
            Err(e) => {
                let f =
                    Failure::simple("g0", "audit", ErrCode::ErrWasmInvalid, format!("wat: {e}"));
                return Ok(Some(receipt_from(&rc, &f)));
            }
        }
    } else {
        match compile_candidate(ctx, &bytes) {
            Ok(b) => b.wasm,
            Err(f) => return Ok(Some(receipt_from(&rc, &f))),
        }
    };
    let wsha = crate::abi::sha256_hex(&wasm);
    rc.binding.candidate_wasm_sha256 = Some(wsha);
    let fun = funnel(ctx, p, &wasm, None, &rc, true);
    Ok(fun.failure.map(|f| receipt_from(&rc, &f)))
}

/// sha256 of every file under `dir` (relative path -> hash); allows ONLY a missing root dir,
/// propagates all enumeration/read errors, rejects reparse points, and skips the persistent 0-byte
/// `.lock` sidecar (which is exclusively OS-locked on Windows during `attack`).
pub fn tree_hashes(dir: &Path) -> SbResult<BTreeMap<String, String>> {
    fn walk(base: &Path, d: &Path, out: &mut BTreeMap<String, String>) -> SbResult<()> {
        crate::fsx::check_no_reparse(d)?;
        for entry in std::fs::read_dir(d)? {
            let entry = entry?;
            let p = entry.path();
            crate::fsx::check_no_reparse(&p)?;
            let meta = std::fs::symlink_metadata(&p)?;
            if meta.is_dir() {
                walk(base, &p, out)?;
            } else {
                if p.file_name() == Some(std::ffi::OsStr::new(".lock")) {
                    continue;
                }
                let b = std::fs::read(&p)?;
                let rel = p
                    .strip_prefix(base)
                    .map_err(|e| SbError::new(ErrCode::ErrIo, format!("strip_prefix: {e}")))?
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, crate::abi::sha256_hex(&b));
            }
        }
        Ok(())
    }
    crate::fsx::check_no_reparse(dir)?;
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(SbError::from(e)),
        Ok(_) => {}
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out)?;
    Ok(out)
}

fn attack_seed(kind: &str) -> u64 {
    let h = crate::abi::sha256_hex(format!("specbank-attack:{kind}").as_bytes());
    u64::from_str_radix(&h[..16], 16).unwrap_or(0x5eed)
}

fn check_expectation(kind: &str, r: &Option<Receipt>) -> Result<ErrCode, String> {
    let (codes, trap) =
        evil_expectation(kind).ok_or_else(|| format!("no expectation for fixture {kind}"))?;
    let Some(r) = r else {
        return Err(format!("fixture {kind} passed every gate"));
    };
    let code = r
        .error_code
        .ok_or_else(|| "receipt without error_code".to_string())?;
    if !codes.contains(&code) {
        return Err(format!(
            "fixture {kind}: expected {} got {}",
            codes[0].as_str(),
            code.as_str()
        ));
    }
    if let Some(t) = trap {
        let got = r
            .actual
            .as_ref()
            .and_then(|a| a.trap.clone())
            .unwrap_or_default();
        if got != t {
            return Err(format!("fixture {kind}: expected trap {t} got {got}"));
        }
    }
    Ok(code)
}

/// `attack <p> <kind>` (§5.9): MUST be rejected with the expected code, state unchanged except one
/// `attack_reject` ledger line. Wrong/no rejection or a state change -> Err(ErrTampered).
pub fn attack(ctx: &Ctx, p: PilotId, kind: &str) -> SbResult<Receipt> {
    if !valid_kind(kind) || evil_expectation(kind).is_none() {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            format!("unknown attack kind {kind:?}"),
        ));
    }
    let path = fixture_path(ctx, kind)
        .ok_or_else(|| SbError::new(ErrCode::ErrUsage, format!("fixture {kind} not found")))?;
    let pdir = ctx.state.join(p.name());
    let has_state = pdir.join("ledger.jsonl").exists();
    let lock = if has_state {
        Some(crate::fsx::lock_pilot(&ctx.state, p)?)
    } else {
        None
    };
    let before = tree_hashes(&pdir)?;
    let receipt = run_fixture(ctx, p, &path, attack_seed(kind))?;
    let after = tree_hashes(&pdir)?;
    if before != after {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!("attack {kind} changed state/{}", p.name()),
        ));
    }
    let code =
        check_expectation(kind, &receipt).map_err(|d| SbError::new(ErrCode::ErrTampered, d))?;
    let mut receipt = receipt.expect("checked above");
    if let Some(lock) = &lock {
        let mut bank = Bank::load(ctx, p)?;
        receipt.bank_active_sha256 = bank.active().sha256().to_string();
        let detail = format!(
            "attack {kind} rejected at {} with {}",
            receipt.stage,
            code.as_str()
        );
        let entry = ledger_entry(
            &bank,
            "attack_reject",
            Actor::Host,
            receipt.binding.candidate_wasm_sha256.as_deref(),
            0,
            None,
            receipt
                .seed
                .as_deref()
                .and_then(|s| u64::from_str_radix(s, 16).ok()),
            None,
            &detail,
        )?;
        bank.record(ctx, lock, entry)?;
    }
    receipt.bank_active_unchanged = true;
    Ok(receipt)
}

/// Every fixtures/evil/* through the funnel on ru-price-normalizer, no ledger writes; whole state/
/// tree hashed before/after (§4 negative proofs). Enforces the complete `REQUIRED_EVIL_FIXTURES`
/// set and rejects symlinks/reparse points fail-closed so missing fixtures cannot shrink coverage.
pub fn negative_proofs(ctx: &Ctx) -> SbResult<Vec<Value>> {
    let dir = ctx.root.join("fixtures").join("evil");
    crate::fsx::check_no_reparse(&dir)?;
    let rd = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!(
                    "missing required evil fixtures directory: {}",
                    dir.display()
                ),
            ));
        }
        Err(e) => return Err(SbError::from(e)),
    };
    let mut files: Vec<PathBuf> = Vec::new();
    let mut discovered: BTreeSet<String> = BTreeSet::new();
    for entry in rd {
        let p = entry?.path();
        crate::fsx::check_no_reparse(&p)?;
        let meta = std::fs::symlink_metadata(&p)?;
        if meta.is_file()
            && matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("wat") | Some("c")
            )
        {
            if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                discovered.insert(fname.to_string());
            }
            files.push(p);
        }
    }
    let missing: Vec<&str> = REQUIRED_EVIL_FIXTURES
        .iter()
        .copied()
        .filter(|req| !discovered.contains(*req))
        .collect();
    if !missing.is_empty() {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!(
                "missing {} required evil fixture(s) under {}: {}",
                missing.len(),
                dir.display(),
                missing.join(", ")
            ),
        ));
    }
    files.sort();
    let p = PilotId::RuPriceNormalizer;
    let mut out = Vec::new();
    for f in files {
        let stem = f
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let name = f
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let before = tree_hashes(&ctx.state)?;
        let r = run_fixture(ctx, p, &f, attack_seed(&stem))?;
        let after = tree_hashes(&ctx.state)?;
        let expected = evil_expectation(&stem)
            .map(|(c, _)| c[0].as_str())
            .unwrap_or("UNKNOWN_FIXTURE");
        let actual = r
            .as_ref()
            .and_then(|r| r.error_code)
            .map(|c| c.as_str())
            .unwrap_or("ACCEPTED");
        let ok = check_expectation(&stem, &r).is_ok();
        out.push(json!({
            "fixture": name, "expected": expected, "actual": actual,
            "state_unchanged": before == after, "pass": ok && before == after,
            "stage": r.as_ref().map(|r| r.stage.clone()),
        }));
    }
    Ok(out)
}

fn is_mutation_setup_error(code: ErrCode) -> bool {
    matches!(
        code,
        ErrCode::ErrToolchainMissing
            | ErrCode::ErrIo
            | ErrCode::ErrReparsePoint
            | ErrCode::ErrStateMissing
            | ErrCode::ErrStateExists
            | ErrCode::ErrUnknownPilot
            | ErrCode::ErrBadName
            | ErrCode::ErrUsage
            | ErrCode::ErrTampered
    )
}

fn is_candidate_gate_kill_code(stage: &str, code: ErrCode) -> bool {
    match stage {
        "g1" => matches!(
            code,
            ErrCode::ErrGoldenMismatch
                | ErrCode::ErrFuelExhausted
                | ErrCode::ErrTrap
                | ErrCode::ErrAbiViolation
        ),
        "g2" => matches!(
            code,
            ErrCode::ErrStatefulMismatch
                | ErrCode::ErrFuzzContract
                | ErrCode::ErrFuelExhausted
                | ErrCode::ErrTrap
                | ErrCode::ErrAbiViolation
        ),
        "g3" => matches!(
            code,
            ErrCode::ErrOracleMismatch
                | ErrCode::ErrFuelExhausted
                | ErrCode::ErrTrap
                | ErrCode::ErrAbiViolation
                | ErrCode::ErrLawViolated
        ),
        _ => false,
    }
}

/// Mutant kill matrix (§4): every pilots/<p>/mutants/*.c and faulty.c through G0..G3.
/// Built-in pilots enforce the complete `REQUIRED_BUILTIN_MUTANTS` set plus `faulty.c` and
/// reject missing `mutants/` directories or symlinks/reparse points fail-closed (`ErrTampered`).
/// `killed` is true only when G0 passes and a typed G1/G2/G3 candidate rejection occurs
/// (fixture/setup errors propagate as `Err(...)`, `W6R2-S4-03`).
pub fn mutant_matrix(ctx: &Ctx, p: PilotId, seed: u64) -> SbResult<Vec<Value>> {
    let pdir = pilot::pilot_dir(&ctx.root, p);
    let mut_dir = pdir.join("mutants");
    crate::fsx::check_no_reparse(&pdir)?;
    crate::fsx::check_no_reparse(&mut_dir)?;
    let rd = match std::fs::read_dir(&mut_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!(
                    "missing required built-in mutants directory for {}: {}",
                    p.name(),
                    mut_dir.display()
                ),
            ));
        }
        Err(e) => return Err(SbError::from(e)),
    };
    let mut files: Vec<PathBuf> = Vec::new();
    let mut discovered: BTreeSet<String> = BTreeSet::new();
    for entry in rd {
        let x = entry?.path();
        crate::fsx::check_no_reparse(&x)?;
        let meta = std::fs::symlink_metadata(&x)?;
        if meta.is_file() && x.extension().and_then(|e| e.to_str()) == Some("c") {
            if let Some(fname) = x.file_name().and_then(|s| s.to_str()) {
                discovered.insert(fname.to_string());
            }
            files.push(x);
        }
    }
    let missing: Vec<&str> = REQUIRED_BUILTIN_MUTANTS
        .iter()
        .copied()
        .filter(|req| !discovered.contains(*req))
        .collect();
    if !missing.is_empty() {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!(
                "missing {} required built-in mutant(s) for {}: {}",
                missing.len(),
                p.name(),
                missing.join(", ")
            ),
        ));
    }
    let faulty = pdir.join("faulty.c");
    crate::fsx::check_no_reparse(&faulty)?;
    match std::fs::symlink_metadata(&faulty) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!("built-in faulty.c is not a regular file for {}", p.name()),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!("missing required built-in faulty.c for {}", p.name()),
            ));
        }
        Err(e) => return Err(SbError::from(e)),
    }
    files.sort();
    files.push(faulty);
    let mut out = Vec::new();
    for f in files {
        let src = crate::fsx::read_file_bounded(&f, 65_536)?;
        let (build, rep) = run_pre_g3(ctx, p, &src, seed);
        let err_code = rep.receipt.as_ref().and_then(|r| r.error_code);
        if let Some(code) = err_code
            && is_mutation_setup_error(code)
        {
            let diag = rep
                .receipt
                .as_ref()
                .map(|r| r.diagnostic.clone())
                .unwrap_or_else(|| format!("mutation setup error for {}", f.display()));
            return Err(SbError::new(code, diag));
        }
        let stage = rep.receipt.as_ref().map(|r| r.stage.clone());
        let killed = build.is_none()
            && rep.marks.g0 == GateMark::Pass
            && matches!(
                (stage.as_deref(), err_code),
                (Some(s), Some(c)) if is_candidate_gate_kill_code(s, c)
            );
        out.push(json!({
            "file": f.file_name().and_then(|s| s.to_str()).unwrap_or(""),
            "killed_by": stage, "killed": killed,
            "error_code": err_code.map(|c| c.as_str()),
        }));
    }
    Ok(out)
}
// END_BLOCK_ATTACK

// START_BLOCK_V2_PILOT_KEY
/// Fallible oracle executor separating infrastructure `OracleError` from execution `Outcome`
/// (`R-CUSTOM.oracle-error-isolation`, SPEC-V2.md §3.1 D2-10).
pub trait FallibleExec {
    fn try_eval_batch(&mut self, inputs: &[Vec<u8>]) -> Result<Vec<Outcome>, OracleError>;
    fn try_eval_one(&mut self, input: &[u8]) -> Result<Outcome, OracleError> {
        let mut res = self.try_eval_batch(&[input.to_vec()])?;
        res.pop()
            .ok_or_else(|| OracleError::BadFraming("oracle returned 0 results for 1 input".into()))
    }
}

impl FallibleExec for OracleProvider {
    fn try_eval_batch(&mut self, inputs: &[Vec<u8>]) -> Result<Vec<Outcome>, OracleError> {
        OracleProvider::try_eval_batch(self, inputs)
    }
    fn try_eval_one(&mut self, input: &[u8]) -> Result<Outcome, OracleError> {
        OracleProvider::try_eval_one(self, input)
    }
}

impl FallibleExec for CustomOracle {
    fn try_eval_batch(&mut self, inputs: &[Vec<u8>]) -> Result<Vec<Outcome>, OracleError> {
        CustomOracle::try_eval_batch(self, inputs)
    }
    fn try_eval_one(&mut self, input: &[u8]) -> Result<Outcome, OracleError> {
        CustomOracle::try_eval_one(self, input)
    }
}

fn validate_oracle_outcome(o: &Outcome) -> Result<(), OracleError> {
    match o {
        Outcome::Trap(k) => Err(OracleError::WasmTrap(*k)),
        Outcome::AbiViolation(msg) => Err(OracleError::BadFraming(format!(
            "oracle returned ABI violation: {msg}"
        ))),
        _ => Ok(()),
    }
}

/// Exact-Outcome differential with strict `OracleError` isolation (`R-CUSTOM.oracle-error-isolation`):
/// - Evaluates oracle batch first; any `OracleError` propagates loudly without comparing candidate.
/// - Rejects any `Outcome::Trap` or `Outcome::AbiViolation` returned by an oracle as `OracleError`
///   so an oracle trap can NEVER match a candidate trap ("double-trap PASS" is impossible).
pub fn diff_fallible<O: FallibleExec + ?Sized>(
    oracle: &mut O,
    cand: &mut dyn Exec,
    corpus: &[Vec<u8>],
) -> Result<DiffReport, OracleError> {
    let expected = oracle.try_eval_batch(corpus)?;
    if expected.len() != corpus.len() {
        return Err(OracleError::BadFraming(format!(
            "oracle batch returned {} outputs for {} inputs",
            expected.len(),
            corpus.len()
        )));
    }
    for o in &expected {
        validate_oracle_outcome(o)?;
    }
    for (i, (x, o)) in corpus.iter().zip(expected).enumerate() {
        let c = cand.eval(x);
        if o != c {
            return Ok(DiffReport {
                n: i + 1,
                first_mismatch: Some((x.clone(), o, c)),
            });
        }
    }
    Ok(DiffReport {
        n: corpus.len(),
        first_mismatch: None,
    })
}

/// PilotKey-aware shrinking (built-ins delegate verbatim to `shrink_for`; custom UTF-8 pilots
/// shrink codepoints then bytes; custom bytes pilots shrink bytes directly).
pub fn shrink_for_key(
    key: &PilotKey,
    input_kind: InputKind,
    input: &[u8],
    still_fails: &mut dyn FnMut(&[u8]) -> bool,
    budget: usize,
) -> (Vec<u8>, bool) {
    match key {
        PilotKey::Builtin(p) => shrink_for(*p, input, still_fails, budget),
        PilotKey::Custom(_) => {
            let structured = match input_kind {
                InputKind::Utf8 => codepoint_units(input)
                    .map(|u| vec![(Vec::new(), u)])
                    .unwrap_or_default(),
                InputKind::Bytes => Vec::new(),
            };
            shrink_units(input, structured, still_fails, budget)
        }
    }
}

/// Receipt metadata for any `PilotKey` (built-in or custom).
#[derive(Debug, Clone)]
pub struct KeyReceiptCtx {
    pub pilot: PilotKey,
    pub incident_id: Option<String>,
    pub attempt: u32,
    pub attempts_remaining: u32,
    pub binding: ReceiptBinding,
    pub seed: u64,
    pub bank_active_sha256: String,
}

impl From<&ReceiptCtx> for KeyReceiptCtx {
    fn from(rc: &ReceiptCtx) -> Self {
        KeyReceiptCtx {
            pilot: PilotKey::Builtin(rc.pilot),
            incident_id: rc.incident_id.clone(),
            attempt: rc.attempt,
            attempts_remaining: rc.attempts_remaining,
            binding: rc.binding.clone(),
            seed: rc.seed,
            bank_active_sha256: rc.bank_active_sha256.clone(),
        }
    }
}

impl KeyReceiptCtx {
    pub fn standalone(
        ctx: &Ctx,
        key: &PilotKey,
        pilots_dir: Option<&Path>,
        src_sha: &str,
        seed: u64,
    ) -> KeyReceiptCtx {
        let head: Value = crate::fsx::read_file_bounded(
            &ctx.state.join(key.name()).join("head.json"),
            crate::bank::MAX_HEAD_BYTES,
        )
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
        let head_gen = head["gen"].as_u64().unwrap_or(0);
        let active = head["active"].as_str().unwrap_or("A").to_string();
        let active_sha = head["banks"][active.as_str()]["wasm_sha256"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let attempts_used = head["attempts_used"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let spec_sha = crate::bank::spec_sha_for_key(ctx, key, pilots_dir).unwrap_or_default();
        KeyReceiptCtx {
            pilot: key.clone(),
            incident_id: None,
            attempt: attempts_used.saturating_add(1),
            attempts_remaining: MAX_ATTEMPTS.saturating_sub(attempts_used),
            binding: ReceiptBinding {
                spec_sha256: spec_sha,
                base_gen: head_gen,
                base_wasm_sha256: active_sha.clone(),
                candidate_src_sha256: src_sha.to_string(),
                candidate_wasm_sha256: None,
            },
            seed,
            bank_active_sha256: active_sha,
        }
    }

    fn as_builtin_rc(&self) -> Option<ReceiptCtx> {
        self.pilot.as_builtin().map(|p| ReceiptCtx {
            pilot: p,
            incident_id: self.incident_id.clone(),
            attempt: self.attempt,
            attempts_remaining: self.attempts_remaining,
            binding: self.binding.clone(),
            seed: self.seed,
            bank_active_sha256: self.bank_active_sha256.clone(),
        })
    }
}

pub fn receipt_from_for_key(rc: &KeyReceiptCtx, f: &Failure) -> Receipt {
    let fi = f
        .input
        .as_ref()
        .map(|(id, bytes, shrunk)| FailingInput::from_bytes(id.clone(), bytes, *shrunk));
    let expected = f
        .expected
        .as_ref()
        .map(|o| outcome_expected(o, custom::decode_for_key(&rc.pilot, o)));
    let actual = f
        .actual
        .as_ref()
        .map(|o| outcome_actual(o, custom::decode_for_key(&rc.pilot, o)));
    let fp = Receipt::fingerprint(
        f.stage,
        &f.check,
        Some(f.code),
        fi.as_ref().map(|x| x.sha256.as_str()),
    );
    Receipt {
        schema: RECEIPT_SCHEMA.into(),
        verdict: Verdict::Rejected,
        pilot: rc.pilot.name().into(),
        incident_id: rc.incident_id.clone(),
        stage: f.stage.into(),
        check: f.check.clone(),
        error_code: Some(f.code),
        attempt: rc.attempt,
        attempts_remaining: rc.attempts_remaining,
        binding: rc.binding.clone(),
        engine: ENGINE_ID.into(),
        seed: Some(hex16(rc.seed)),
        failing_input: fi,
        expected,
        actual,
        fuel_used: f.stats.fuel_used,
        fuel_budget: f.stats.fuel_budget,
        diagnostic: one_line(&f.diagnostic),
        compiler_stderr_redacted: f.stderr.clone(),
        failure_fingerprint: fp,
        regression_delta: None,
        bank_active_unchanged: true,
        bank_active_sha256: rc.bank_active_sha256.clone(),
        witness_summary: None,
    }
}

pub fn head_view_for_key_head(head: &KeyHead) -> HeadView {
    let active = head.active.as_str().to_string();
    let active_info = head.active_info();
    HeadView {
        pilot: head.pilot.name().to_string(),
        head_gen: head.r#gen,
        a_sha: head.banks.a.as_ref().map(|b| b.wasm_sha256.clone()),
        b_sha: head.banks.b.as_ref().map(|b| b.wasm_sha256.clone()),
        active_wasm_sha: active_info
            .map(|b| b.wasm_sha256.clone())
            .unwrap_or_default(),
        active_src_sha: active_info
            .map(|b| b.src_sha256.clone())
            .unwrap_or_default(),
        active,
        spec_sha: head.spec_sha.clone(),
        attempts_used: head.attempts_used,
        tried: head.tried.clone(),
        quarantine: head
            .quarantine
            .iter()
            .map(|q| (q.wasm_sha.clone(), q.spec_sha.clone()))
            .collect(),
        promoted_count: head.promoted_count,
        hidden_commit: Some(head.hidden_commit.clone()),
        status: serde_json::to_value(head.status)
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default(),
    }
}

pub fn head_view_for_core(bank: &BankCore) -> HeadView {
    head_view_for_key_head(bank.head())
}

#[allow(clippy::too_many_arguments)]
pub fn ledger_entry_for_key(
    bank: &BankCore,
    event: &str,
    actor: Actor,
    cand_sha: Option<&str>,
    attempt: u32,
    gates: Option<GateMarks>,
    seed: Option<u64>,
    receipt: Option<&str>,
    detail: &str,
) -> SbResult<crate::ledger::KeyLedgerEntry> {
    let head = bank.head();
    Ok(crate::ledger::KeyLedgerEntry {
        v: 1,
        seq: 0,
        ts: crate::schema::now_utc(),
        pilot: head.pilot.clone(),
        event: event.to_string(),
        actor,
        r#gen: head.r#gen,
        active: head.active,
        a_sha: head.banks.a.as_ref().map(|b| b.wasm_sha256.clone()),
        b_sha: head.banks.b.as_ref().map(|b| b.wasm_sha256.clone()),
        cand_sha: cand_sha.map(|s| s.to_string()),
        spec_sha: head.spec_sha.clone(),
        attempt,
        gates,
        seed: seed.map(hex16),
        receipt: receipt.map(|s| s.to_string()),
        promoted_count: head.promoted_count,
        hidden_commit: Some(head.hidden_commit.clone()),
        detail: truncate_chars(detail, 200),
        prev: "0".repeat(64),
    })
}

/// golden.jsonl ∪ state/<key>/promoted.jsonl for any `PilotKey` (reparse-safe).
pub fn public_vectors_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
) -> SbResult<Vec<Vector>> {
    let pdir = custom::resolve_pilot_dir(&ctx.root, key, pilots_dir)?;
    let gpath = pdir.join("golden.jsonl");
    crate::fsx::check_no_reparse(&gpath)?;
    let mut v = pilot::load_vectors(&gpath)?;
    let pp = crate::bank::promoted_path_for_key(ctx, key);
    crate::fsx::check_no_reparse(&pp)?;
    if pp.exists() {
        let mut seen: std::collections::HashSet<String> = v.iter().map(|x| x.id.clone()).collect();
        for pv in pilot::load_vectors(&pp)? {
            if !seen.insert(pv.id.clone()) {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!(
                        "duplicate vector id {:?} across golden.jsonl and promoted.jsonl",
                        pv.id
                    ),
                ));
            }
            v.push(pv);
        }
    }
    Ok(v)
}

pub fn write_receipt_named_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    name: &str,
    r: &Receipt,
) -> SbResult<String> {
    if !crate::fsx::valid_name(name) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid receipt file name: {name}"),
        ));
    }
    let rdir = ctx.state.join(key.name()).join("receipts");
    crate::fsx::ensure_dir_no_reparse(&rdir)?;
    crate::fsx::atomic_write(&rdir.join(name), r.to_json_pretty().as_bytes())?;
    Ok(format!("receipts/{name}"))
}

pub fn write_receipt_for_key(ctx: &Ctx, key: &PilotKey, r: &Receipt) -> SbResult<String> {
    let name = format!("gen-{}-a{}.json", r.binding.base_gen, r.attempt);
    write_receipt_named_for_key(ctx, key, &name, r)
}

fn best_effort_installed_shas(ctx: &Ctx, key: &PilotKey) -> Vec<String> {
    let mut out = Vec::new();
    let hpath = crate::bank::head_path_for_key(ctx, key);
    if crate::fsx::check_no_reparse(&hpath).is_err() {
        return out;
    }
    if let Ok(bytes) = crate::fsx::read_file_bounded(&hpath, crate::bank::MAX_HEAD_BYTES)
        && let Ok(v) = serde_json::from_slice::<Value>(&bytes)
    {
        for pos in ["A", "B"] {
            if let Some(s) = v["banks"][pos]["wasm_sha256"].as_str()
                && !s.is_empty()
                && !out.iter().any(|x| x == s)
            {
                out.push(s.to_string());
            }
        }
    }
    out
}

/// G0 -> G3 on `wasm` for any `PilotKey`, with strict `OracleError` isolation (`Result<Funnel, OracleError>`).
/// - Built-ins delegate cleanly to frozen `funnel`.
/// - Custom pilots enforce `R-CUSTOM.oracle-opt-in-contained` (forbidden oracle SHAs include candidate
///   and installed banks A/B) and `R-CUSTOM.oracle-error-isolation` (oracle outage returns
///   `Err(OracleError)` so caller NEVER consumes a heal attempt or emits a false candidate reject!).
#[allow(clippy::too_many_arguments)]
pub fn funnel_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    wasm: &[u8],
    expected_sha: Option<&str>,
    rc: &KeyReceiptCtx,
    skip_g1: bool,
    policy: OraclePolicy,
    forbidden_oracle_shas: &[&str],
) -> Result<Funnel, OracleError> {
    if let Some(p) = key.as_builtin() {
        let v1_rc = rc.as_builtin_rc().expect("builtin key");
        return Ok(funnel(ctx, p, wasm, expected_sha, &v1_rc, skip_g1));
    }

    let seed = rc.seed;
    let mut stats = json!({ "seed": hex16(seed) });
    let fail = |f: Failure, stats: Value, g1_failing: Vec<String>| Funnel {
        marks: marks_for_failure(f.gate(), skip_g1),
        failure: Some(f),
        stats,
        g1_failing,
    };

    // ---- G0 + G0b
    let slot = match Slot::load(&ctx.engine, wasm, expected_sha) {
        Ok(s) => s,
        Err(e) => {
            let name = e.code.as_str();
            let (stage, check) = if name.starts_with("ERR_ABI_") {
                ("g0b", "audit")
            } else if e.code == ErrCode::ErrBankHashMismatch {
                ("g0", "sha")
            } else {
                ("g0", "audit")
            };
            return Ok(fail(
                Failure::simple(stage, check, e.code, e.detail),
                stats,
                vec![],
            ));
        }
    };
    stats["wasm_sha256"] = json!(slot.sha256());
    stats["audit"] = serde_json::to_value(slot.audit_report()).unwrap_or(Value::Null);

    let cspec = match custom::load_custom_spec_for_key(&ctx.root, key, pilots_dir) {
        Ok(Some(cs)) => cs,
        Ok(None) => {
            return Ok(fail(
                Failure::simple(
                    "g1",
                    "golden",
                    ErrCode::ErrUnknownPilot,
                    "missing custom spec",
                ),
                stats,
                vec![],
            ));
        }
        Err(e) => {
            return Ok(fail(
                Failure::simple("g1", "golden", e.code, e.detail),
                stats,
                vec![],
            ));
        }
    };
    let spec = cspec.to_spec();
    let vectors = match public_vectors_for_key(ctx, key, pilots_dir) {
        Ok(v) => v,
        Err(e) => {
            return Ok(fail(
                Failure::simple("g1", "golden", e.code, e.detail),
                stats,
                vec![],
            ));
        }
    };
    let f = WasmSlotF::new(&slot, &spec);
    let mut fuel = FuelTrack { max: 0, ratio: 0.0 };

    // ---- G1
    let mut g1_failing: Vec<String> = Vec::new();
    if !skip_g1 {
        let mut worst: Option<(usize, Outcome, CallStats)> = None;
        for (i, v) in vectors.iter().enumerate() {
            let (o, st) = f.eval_stats(&v.input);
            fuel.add(&st);
            if o != v.expect {
                g1_failing.push(v.id.clone());
                let shorter = match &worst {
                    None => true,
                    Some((j, _, _)) => v.input.len() < vectors[*j].input.len(),
                };
                if shorter {
                    worst = Some((i, o, st));
                }
            }
        }
        stats["g1"] =
            json!({ "pass": worst.is_none(), "n": vectors.len(), "failing_ids": g1_failing });
        if let Some((i, o, st)) = worst {
            let v = &vectors[i];
            let code = outcome_code(&o, ErrCode::ErrGoldenMismatch);
            let fl = Failure {
                stage: "g1",
                check: "golden".into(),
                code,
                input: Some((Some(v.id.clone()), v.input.clone(), false)),
                expected: Some(v.expect.clone()),
                diagnostic: format!(
                    "{} of {} public vectors failed; shortest: {}",
                    g1_failing.len(),
                    vectors.len(),
                    v.id
                ),
                actual: Some(o),
                stats: st,
                stderr: None,
            };
            return Ok(fail(fl, stats, g1_failing));
        }
    } else {
        stats["g1"] = json!({ "pass": Value::Null, "n": 0, "skipped": true });
    }

    // ---- G2a: F baseline on C2
    let golden_inputs: Vec<Vec<u8>> = vectors.iter().map(|v| v.input.clone()).collect();
    let boundary = custom::boundary_inputs_for_key(key, &spec, cspec.input_kind);
    let fuzz = custom::fuzz_inputs_for_key(
        key,
        &spec,
        cspec.input_kind,
        &golden_inputs,
        seed,
        spec.fuzz_n,
    );
    let mut corpus: Vec<Vec<u8>> = Vec::with_capacity(vectors.len() + boundary.len() + fuzz.len());
    corpus.extend(golden_inputs);
    corpus.extend(boundary);
    let base = corpus.len();
    corpus.extend(fuzz);
    let c2_len = base + (corpus.len() - base).min(C2_FUZZ);
    let mut f_outs: Vec<Outcome> = Vec::with_capacity(corpus.len());
    let mut f_stats: Vec<CallStats> = Vec::with_capacity(corpus.len());
    for x in &corpus[..c2_len] {
        let (o, st) = f.eval_stats(x);
        fuel.add(&st);
        f_outs.push(o);
        f_stats.push(st);
    }

    // ---- G2b: W-forward, W-reverse, W-shuffled == F byte-for-byte
    let fwd: Vec<usize> = (0..c2_len).collect();
    let rev: Vec<usize> = (0..c2_len).rev().collect();
    let shuf = shuffled_order(c2_len, seed);
    let mut feqw = BTreeMap::new();
    for (name, order) in [("fwd", &fwd), ("rev", &rev), ("shuf", &shuf)] {
        let mut w = match WasmSlotW::new(&slot, &spec) {
            Ok(w) => w,
            Err(e) => {
                return Ok(fail(
                    Failure::simple("g2", &format!("stateful_{name}"), e.code, e.detail),
                    stats,
                    g1_failing,
                ));
            }
        };
        if let Some((pos, i, wo, w_st)) = replay_check_pos(&mut w, &corpus, &f_outs, order) {
            let orig = corpus[i].clone();
            let want_f_class = outcome_class(&f_outs[i]);
            let want_w_class = outcome_class(&wo);
            let eval_standalone = |x: &[u8]| -> Option<(Outcome, Outcome, CallStats)> {
                let (fo, _) = f.eval_stats(x);
                if outcome_class(&fo) != want_f_class {
                    return None;
                }
                let mut w2 = WasmSlotW::new(&slot, &spec).ok()?;
                let (a, sta) = w2.eval_stats(x);
                if a != fo && outcome_class(&a) == want_w_class {
                    return Some((fo, a, sta));
                }
                let (b, stb) = w2.eval_stats(x);
                if b != fo && outcome_class(&b) == want_w_class {
                    return Some((fo, b, stb));
                }
                None
            };
            let eval_with_prefix = |x: &[u8]| -> Option<(Outcome, Outcome, CallStats)> {
                let (fo, _) = f.eval_stats(x);
                if outcome_class(&fo) != want_f_class {
                    return None;
                }
                let mut w2 = WasmSlotW::new(&slot, &spec).ok()?;
                for &prev_idx in &order[..pos] {
                    let _ = w2.eval_stats(&corpus[prev_idx]);
                }
                let (wo2, st2) = w2.eval_stats(x);
                if wo2 != fo && outcome_class(&wo2) == want_w_class {
                    Some((fo, wo2, st2))
                } else {
                    None
                }
            };
            let (shrunk_in, shrunk, expected, actual, fail_st) = if eval_standalone(&orig).is_some()
            {
                let mut pred = |x: &[u8]| eval_standalone(x).is_some();
                let (cand_in, did_shrink) =
                    shrink_for_key(key, cspec.input_kind, &orig, &mut pred, SHRINK_BUDGET);
                if did_shrink {
                    if let Some((exp, act, st)) = eval_standalone(&cand_in) {
                        (cand_in, true, exp, act, st)
                    } else {
                        (orig, false, f_outs[i].clone(), wo.clone(), w_st)
                    }
                } else {
                    (orig, false, f_outs[i].clone(), wo.clone(), w_st)
                }
            } else if pos <= 32 && eval_with_prefix(&orig).is_some() {
                let prefix_budget = (SHRINK_BUDGET / (pos + 1)).max(8);
                let mut pred = |x: &[u8]| eval_with_prefix(x).is_some();
                let (cand_in, did_shrink) =
                    shrink_for_key(key, cspec.input_kind, &orig, &mut pred, prefix_budget);
                if did_shrink {
                    if let Some((exp, act, st)) = eval_with_prefix(&cand_in) {
                        (cand_in, true, exp, act, st)
                    } else {
                        (orig, false, f_outs[i].clone(), wo.clone(), w_st)
                    }
                } else {
                    (orig, false, f_outs[i].clone(), wo.clone(), w_st)
                }
            } else {
                (orig, false, f_outs[i].clone(), wo.clone(), w_st)
            };
            stats["g2"] = json!({ "pass": false, "c2": c2_len, "f_eq_w": { name: false } });
            let fl = Failure {
                stage: "g2",
                check: format!("stateful_{name}"),
                code: ErrCode::ErrStatefulMismatch,
                input: Some((None, shrunk_in, shrunk)),
                expected: Some(expected),
                actual: Some(actual),
                stats: fail_st,
                diagnostic: format!(
                    "W-{name} output differs from fresh-instance F at C2 index {i} (state leaks across calls)"
                ),
                stderr: None,
            };
            return Ok(fail(fl, stats, g1_failing));
        }
        feqw.insert(name, true);
    }

    // ---- G2c: F contract over full corpus
    for i in 0..corpus.len() {
        if i >= f_outs.len() {
            let (o, st) = f.eval_stats(&corpus[i]);
            fuel.add(&st);
            f_outs.push(o);
            f_stats.push(st);
        }
        if let Some(code) = contract_violation_for(&corpus[i], &f_outs[i], &spec) {
            let orig_class = outcome_class(&f_outs[i]);
            let mut pred = |x: &[u8]| -> bool {
                let (o, _) = f.eval_stats(x);
                contract_violation_for(x, &o, &spec) == Some(code)
                    && outcome_class(&o) == orig_class
            };
            let (shrunk_in, shrunk) =
                shrink_for_key(key, cspec.input_kind, &corpus[i], &mut pred, SHRINK_BUDGET);
            let (actual, st) = if shrunk {
                f.eval_stats(&shrunk_in)
            } else {
                (f_outs[i].clone(), f_stats[i])
            };
            stats["g2"] = json!({ "pass": false, "c2": c2_len, "fuzz_n": corpus.len() - base, "f_eq_w": feqw });
            let fl = Failure {
                stage: "g2",
                check: "fuzz_contract".into(),
                code,
                input: Some((None, shrunk_in, shrunk)),
                expected: None,
                actual: Some(actual),
                stats: st,
                diagnostic: if i >= base {
                    format!(
                        "seeded fuzz input #{} violates the F contract ({})",
                        i - base,
                        code.as_str()
                    )
                } else {
                    format!(
                        "corpus input #{i} (golden/boundary) violates the F contract ({})",
                        code.as_str()
                    )
                },
                stderr: None,
            };
            return Ok(fail(fl, stats, g1_failing));
        }
    }

    // ---- G2d: raw ABI probes
    let probe_fuel = spec.fuel_budget(0).max(10_000);
    for raw in [-1i32, crate::abi::IN_CAP as i32 + 1, i32::MIN] {
        let (o, st) = slot.call_raw_len(raw, probe_fuel);
        if o != Outcome::SlotErr(crate::abi::E_IN_LEN) {
            let fl = Failure {
                stage: "g2",
                check: "abi_probe".into(),
                code: ErrCode::ErrAbiViolation,
                input: None,
                expected: Some(Outcome::SlotErr(crate::abi::E_IN_LEN)),
                actual: Some(o),
                stats: st,
                diagnostic: format!("slot_eval({raw}) must return -100 without trapping"),
                stderr: None,
            };
            return Ok(fail(fl, stats, g1_failing));
        }
    }

    // ---- G2e: fuel stats
    stats["g2"] = json!({
        "pass": true, "c2": c2_len, "fuzz_n": corpus.len() - base,
        "f_eq_w": { "fwd": true, "rev": true, "shuf": true },
        "fuel_max": fuel.max, "fuel_ratio_max": fuel.ratio,
    });

    // ---- G3a: differential vs independent custom oracle with strict OracleError isolation
    let mut forbidden: Vec<String> = forbidden_oracle_shas
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    forbidden.push(slot.sha256().to_string());
    if !rc.bank_active_sha256.is_empty() && !forbidden.iter().any(|s| s == &rc.bank_active_sha256) {
        forbidden.push(rc.bank_active_sha256.clone());
    }
    let forbidden_refs: Vec<&str> = forbidden.iter().map(|s| s.as_str()).collect();
    let mut oracle = OracleProvider::open(ctx, key, pilots_dir, policy, &forbidden_refs)?;
    let mut replay = ReplayExec {
        outs: &f_outs,
        next: 0,
        sha: slot.sha256().to_string(),
    };
    let rep = diff_fallible(&mut oracle, &mut replay, &corpus)?;
    if let Some((x, ro, co)) = rep.first_mismatch {
        let orig_class = outcome_class(&co);
        let shrink_budget = match &oracle {
            OracleProvider::Custom(c) if c.kind() != OracleKind::WasmRef => 32,
            _ => SHRINK_BUDGET,
        };
        let mut shrink_err: Option<OracleError> = None;
        let mut pred = |y: &[u8]| -> bool {
            if shrink_err.is_some() {
                return false;
            }
            let (o, _) = f.eval_stats(y);
            if outcome_class(&o) != orig_class {
                return false;
            }
            match oracle.try_eval_one(y) {
                Ok(exp) => match validate_oracle_outcome(&exp) {
                    Ok(()) => o != exp,
                    Err(e) => {
                        shrink_err = Some(e);
                        false
                    }
                },
                Err(e) => {
                    shrink_err = Some(e);
                    false
                }
            }
        };
        let (shrunk_in, shrunk) =
            shrink_for_key(key, cspec.input_kind, &x, &mut pred, shrink_budget);
        if let Some(oe) = shrink_err {
            return Err(oe);
        }
        let orig_stats = f_stats.get(rep.n - 1).copied().unwrap_or_default();
        let (fail_in, was_shrunk, exp, act, st) = if shrunk {
            let (o, st) = f.eval_stats(&shrunk_in);
            let exp_o = oracle.try_eval_one(&shrunk_in)?;
            validate_oracle_outcome(&exp_o)?;
            if exp_o != o && outcome_class(&o) == orig_class {
                (shrunk_in, true, exp_o, o, st)
            } else {
                (x, false, ro, co, orig_stats)
            }
        } else {
            (x, false, ro, co, orig_stats)
        };
        stats["g3"] = json!({ "pass": false, "n": rep.n, "oracle": oracle.kind_str() });
        let code = outcome_code(&act, ErrCode::ErrOracleMismatch);
        let fl = Failure {
            stage: "g3",
            check: "diff".into(),
            code,
            input: Some((None, fail_in, was_shrunk)),
            expected: Some(exp),
            actual: Some(act),
            stats: st,
            diagnostic: format!(
                "candidate differs from the independent oracle after {} inputs",
                rep.n
            ),
            stderr: None,
        };
        return Ok(fail(fl, stats, g1_failing));
    }

    // ---- G3b: built-in custom laws (reference-free)
    match custom::check_custom_laws(&slot, &spec, &cspec.laws, seed, LAW_INSTANCES) {
        Ok(laws) => {
            stats["g3"] =
                json!({ "pass": true, "n": rep.n, "oracle": oracle.kind_str(), "laws": laws });
        }
        Err((law_id, inp, out, detail)) => {
            let (_, st) = f.eval_stats(&inp);
            stats["g3"] = json!({ "pass": false, "n": rep.n, "law": law_id });
            let fl = Failure {
                stage: "g3",
                check: format!("law:{law_id}"),
                code: ErrCode::ErrLawViolated,
                input: Some((None, inp, false)),
                expected: None,
                actual: Some(out),
                stats: st,
                diagnostic: format!("{law_id}: {detail}"),
                stderr: None,
            };
            return Ok(fail(fl, stats, g1_failing));
        }
    }

    let mut marks = GateMarks::pre_g4_pass();
    if skip_g1 {
        marks.g1 = GateMark::Skip;
    }
    Ok(Funnel {
        marks,
        failure: None,
        stats,
        g1_failing,
    })
}

/// pre -> G0 -> G1 -> G2 -> G3 on `src` for any `PilotKey` (no state writes).
/// Returns `Err(SbError)` on oracle infrastructure failures (`OracleError`), keeping them strictly
/// distinct from candidate `GateReport` rejections (`R-CUSTOM.oracle-error-isolation`).
pub fn run_pre_g3_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    src: &[u8],
    seed: u64,
    policy: OraclePolicy,
) -> SbResult<(Option<Build>, GateReport)> {
    if let Some(p) = key.as_builtin() {
        return Ok(run_pre_g3(ctx, p, src, seed));
    }
    let src_sha = crate::abi::sha256_hex(src);
    let mut rc = KeyReceiptCtx::standalone(ctx, key, pilots_dir, &src_sha, seed);
    let build = match compile_candidate(ctx, src) {
        Ok(b) => b,
        Err(f) => {
            let receipt = receipt_from_for_key(&rc, &f);
            return Ok((
                None,
                GateReport {
                    marks: GateMarks::all_skip(),
                    receipt: Some(receipt),
                    stats: json!({ "seed": hex16(seed) }),
                },
            ));
        }
    };
    rc.binding.candidate_wasm_sha256 = Some(build.wasm_sha256.clone());
    let installed = best_effort_installed_shas(ctx, key);
    let installed_refs: Vec<&str> = installed.iter().map(|s| s.as_str()).collect();
    let fun = funnel_for_key(
        ctx,
        key,
        pilots_dir,
        &build.wasm,
        Some(&build.wasm_sha256),
        &rc,
        false,
        policy,
        &installed_refs,
    )
    .map_err(SbError::from)?;
    match fun.failure {
        Some(f) => {
            let receipt = receipt_from_for_key(&rc, &f);
            Ok((
                None,
                GateReport {
                    marks: fun.marks,
                    receipt: Some(receipt),
                    stats: fun.stats,
                },
            ))
        }
        None => Ok((
            Some(build),
            GateReport {
                marks: fun.marks,
                receipt: None,
                stats: fun.stats,
            },
        )),
    }
}

/// Gate 4 for any `PilotKey` (`BankCore`) with strict `OracleError` isolation.
pub fn run_g4_for_key<L: PilotLockRef>(
    ctx: &Ctx,
    bank: &mut BankCore,
    lock: &L,
    pilots_dir: Option<&Path>,
    seed: u64,
    policy: OraclePolicy,
) -> SbResult<GateReport> {
    run_g4_for_key_with(ctx, bank, lock, pilots_dir, seed, None, policy)
}

/// Gate 4 with caller's `KeyReceiptCtx` and strict `OracleError` isolation:
/// - On `OracleError` (oracle crash/trap/timeout/unavailable/self-oracle): NEVER emits `canary_pass`,
///   NEVER emits `canary_fail` (so the candidate is NOT falsely quarantined), rolls back to the
///   previous bank under `lock` (or marks `Status::Degraded` if no standby exists), and returns
///   `Err(SbError)` (`R-CUSTOM.oracle-error-isolation`).
/// - On genuine candidate canary mismatch: writes receipt, appends `canary_fail` (quarantine),
///   rolls back automatically, and returns `Ok(GateReport { receipt: Some(..), .. })`.
#[allow(clippy::too_many_arguments)]
pub fn run_g4_for_key_with<L: PilotLockRef>(
    ctx: &Ctx,
    bank: &mut BankCore,
    lock: &L,
    pilots_dir: Option<&Path>,
    seed: u64,
    rc_over: Option<&KeyReceiptCtx>,
    policy: OraclePolicy,
) -> SbResult<GateReport> {
    let key = bank.key().clone();
    let hv = head_view_for_core(bank);
    let mut marks = GateMarks::pre_g4_pass();
    let cand_sha = bank.active().sha256().to_string();
    let standby_sha = if hv.active == "A" {
        hv.b_sha.clone()
    } else {
        hv.a_sha.clone()
    };
    let default_rc = KeyReceiptCtx {
        pilot: key.clone(),
        incident_id: None,
        attempt: hv.attempts_used + 1,
        attempts_remaining: MAX_ATTEMPTS.saturating_sub(hv.attempts_used),
        binding: ReceiptBinding {
            spec_sha256: hv.spec_sha.clone(),
            base_gen: hv.head_gen.saturating_sub(1),
            base_wasm_sha256: standby_sha.clone().unwrap_or_default(),
            candidate_src_sha256: hv.active_src_sha.clone(),
            candidate_wasm_sha256: Some(cand_sha.clone()),
        },
        seed,
        bank_active_sha256: cand_sha.clone(),
    };
    let mut rc = match rc_over {
        Some(o) => {
            let mut o = o.clone();
            o.seed = seed;
            o.bank_active_sha256 = cand_sha.clone();
            o
        }
        None => default_rc,
    };

    let mut failure: Option<Failure> = None;
    if let Err(e) = bank.verify_both_banks_on_disk(ctx) {
        failure = Some(Failure::simple(
            "g4",
            "sha",
            ErrCode::ErrBankHashMismatch,
            format!("bank files vs head: {}", crate::compiler::redact(&e.detail)),
        ));
    } else if cand_sha != hv.active_wasm_sha {
        failure = Some(Failure::simple(
            "g4",
            "sha",
            ErrCode::ErrBankHashMismatch,
            "loaded active slot sha != head",
        ));
    }

    let abort_infra = |bank: &mut BankCore, err: SbError, tag: &str| -> SbError {
        // Infrastructure / oracle failure post-swap: NEVER pass, NEVER quarantine candidate;
        // safely revert to previous verified bank or record a replayable oracle_degrade under lock
        // with typed RECOVERY_REQUIRED(gen=...) (A-S-02).
        let target_gen = bank.head().r#gen;
        let active_sha = bank.active().sha256().to_string();
        let reason = format!("{tag}: {}", err.detail);
        match bank.rollback(ctx, lock, Actor::Host, &reason) {
            Ok(_) => err,
            Err(rb_err) => {
                let degrade_reason =
                    format!("{reason} (rollback failed: {})", rb_err.code.as_str());
                match bank.record_oracle_degrade(ctx, lock, &degrade_reason) {
                    Ok(()) => SbError::new(
                        err.code,
                        format!(
                            "RECOVERY_REQUIRED(gen={target_gen}, phase=oracle_rollback_failed, active_sha={active_sha}): {} (rollback failed: {})",
                            err.detail,
                            rb_err.code.as_str()
                        ),
                    ),
                    Err(deg_err) => SbError::new(
                        err.code,
                        format!(
                            "RECOVERY_REQUIRED(gen={target_gen}, phase=oracle_degrade_failed, active_sha={active_sha}): {}; rollback failed ({}: {}); oracle_degrade failed ({}: {})",
                            err.detail,
                            rb_err.code.as_str(),
                            rb_err.detail,
                            deg_err.code.as_str(),
                            deg_err.detail
                        ),
                    ),
                }
            }
        }
    };
    let abort_oracle = |bank: &mut BankCore, oe: OracleError| -> SbError {
        abort_infra(bank, SbError::from(oe), "G4 oracle unavailable")
    };

    let mut k_done = 0u32;
    if failure.is_none() {
        let (spec, input_kind) = match custom::load_custom_spec_for_key(&ctx.root, &key, pilots_dir)
        {
            Ok(Some(cspec)) => (cspec.to_spec(), cspec.input_kind),
            Ok(None) => match custom::load_spec_for_key(&ctx.root, &key, pilots_dir) {
                Ok(spec) => (spec, InputKind::Bytes),
                Err(e) => return Err(abort_infra(bank, e, "G4 spec load failed")),
            },
            Err(e) => return Err(abort_infra(bank, e, "G4 custom spec load failed")),
        };
        let golden_inputs: Vec<Vec<u8>> = match public_vectors_for_key(ctx, &key, pilots_dir) {
            Ok(vs) => vs.into_iter().map(|v| v.input).collect(),
            Err(e) => return Err(abort_infra(bank, e, "G4 public vectors load failed")),
        };
        let samples = custom::canary_samples_for_key(
            &key,
            &spec,
            input_kind,
            &golden_inputs,
            seed,
            spec.canary_k,
        );
        let mut forbidden: Vec<String> = vec![cand_sha.clone()];
        if let Some(ref sb) = standby_sha
            && !forbidden.iter().any(|s| s == sb)
        {
            forbidden.push(sb.clone());
        }
        let forbidden_refs: Vec<&str> = forbidden.iter().map(|s| s.as_str()).collect();

        let oracle_eval = (|| -> Result<(OracleProvider, Vec<Outcome>), OracleError> {
            let mut oracle = OracleProvider::open(ctx, &key, pilots_dir, policy, &forbidden_refs)?;
            let expected = oracle.try_eval_batch(&samples)?;
            if expected.len() != samples.len() {
                return Err(OracleError::BadFraming(format!(
                    "oracle canary batch len {} != {}",
                    expected.len(),
                    samples.len()
                )));
            }
            for o in &expected {
                validate_oracle_outcome(o)?;
            }
            Ok((oracle, expected))
        })();

        match oracle_eval {
            Err(oe) => {
                return Err(abort_oracle(bank, oe));
            }
            Ok((mut oracle, expected_all)) => {
                for (x, r) in samples.iter().zip(expected_all) {
                    let (o, st, sample_gen) = bank.eval(x, true);
                    k_done += 1;
                    if sample_gen != hv.head_gen || o != r {
                        let orig_class = outcome_class(&o);
                        let shrink_budget = match &oracle {
                            OracleProvider::Custom(c) if c.kind() != OracleKind::WasmRef => 16,
                            _ => SHRINK_BUDGET,
                        };
                        // Compute `(fail_inp, was_shrunk, expected, actual, stats)` atomically
                        // inside a narrow borrow of `bank.active()` so any `OracleError` during
                        // shrink or final re-eval routes cleanly to `abort_oracle` without
                        // mixing examples or quarantining the candidate (V2-S2-02).
                        let resolved: Result<
                            (Vec<u8>, bool, Outcome, Outcome, CallStats),
                            OracleError,
                        > = {
                            let f = WasmSlotF::new(bank.active(), &spec);
                            if sample_gen != hv.head_gen {
                                Ok((x.clone(), false, r, o, st))
                            } else {
                                let mut shrink_oe: Option<OracleError> = None;
                                let (inp, shrunk) = {
                                    let mut pred = |y: &[u8]| -> bool {
                                        if shrink_oe.is_some() {
                                            return false;
                                        }
                                        let (fo, _) = f.eval_stats(y);
                                        if outcome_class(&fo) != orig_class {
                                            return false;
                                        }
                                        match oracle.try_eval_one(y) {
                                            Ok(exp) => match validate_oracle_outcome(&exp) {
                                                Ok(()) => fo != exp,
                                                Err(e) => {
                                                    shrink_oe = Some(e);
                                                    false
                                                }
                                            },
                                            Err(e) => {
                                                shrink_oe = Some(e);
                                                false
                                            }
                                        }
                                    };
                                    shrink_for_key(&key, input_kind, x, &mut pred, shrink_budget)
                                };
                                if let Some(oe) = shrink_oe {
                                    Err(oe)
                                } else if shrunk {
                                    match oracle.try_eval_one(&inp) {
                                        Ok(e_out) => match validate_oracle_outcome(&e_out) {
                                            Ok(()) => {
                                                let (fo, fst) = f.eval_stats(&inp);
                                                if e_out != fo && outcome_class(&fo) == orig_class {
                                                    Ok((inp, true, e_out, fo, fst))
                                                } else {
                                                    Ok((x.clone(), false, r, o, st))
                                                }
                                            }
                                            Err(oe) => Err(oe),
                                        },
                                        Err(oe) => Err(oe),
                                    }
                                } else {
                                    Ok((x.clone(), false, r, o, st))
                                }
                            }
                        };
                        let (fail_inp, was_shrunk, exp, act, fail_st) = match resolved {
                            Ok(tuple) => tuple,
                            Err(oe) => return Err(abort_oracle(bank, oe)),
                        };
                        failure = Some(Failure {
                            stage: "g4",
                            check: "canary".into(),
                            code: ErrCode::ErrCanaryFailed,
                            input: Some((None, fail_inp, was_shrunk)),
                            expected: Some(exp),
                            actual: Some(act),
                            stats: fail_st,
                            diagnostic: format!(
                                "canary {k_done}: sample_gen={sample_gen} head.gen={}",
                                hv.head_gen
                            ),
                            stderr: None,
                        });
                        break;
                    }
                }
            }
        }
    }

    match failure {
        None => {
            marks.g4 = GateMark::Pass;
            let detail = format!(
                "G4 {k_done} canaries equal reference at gen {}",
                hv.head_gen
            );
            ledger_entry_for_key(
                bank,
                "canary_pass",
                Actor::Host,
                Some(&cand_sha),
                0,
                Some(marks),
                Some(seed),
                None,
                &detail,
            )
            .and_then(|e| bank.record(ctx, lock, e))
            .map_err(|e| {
                SbError::new(
                    e.code,
                    format!(
                        "RECOVERY_REQUIRED(gen={}, phase=canary_pass_commit, active_sha={}): swap_active succeeded to gen {}, but canary_pass ledger append failed ({}); reconcile state before retrying",
                        hv.head_gen, cand_sha, hv.head_gen, e.detail
                    ),
                )
            })?;
            Ok(GateReport {
                marks,
                receipt: None,
                stats: json!({ "g4": { "pass": true, "k": k_done, "gen": hv.head_gen } }),
            })
        }
        Some(f) => {
            marks.g4 = GateMark::Fail;
            rc.attempts_remaining = rc
                .attempts_remaining
                .min(MAX_ATTEMPTS.saturating_sub(rc.attempt));
            let mut receipt = receipt_from_for_key(&rc, &f);
            let orig_diag = receipt.diagnostic.clone();
            receipt.bank_active_unchanged = false;
            receipt.diagnostic = one_line(&format!("pending rollback | {orig_diag}"));
            let detail = format!("G4 failed: {}", f.code.as_str());
            let mut notes: Vec<String> = Vec::new();
            let mut recovery_cause: Option<(ErrCode, &'static str, String)> = None;
            let rel = match write_receipt_for_key(ctx, &key, &receipt) {
                Ok(r) => Some(r),
                Err(e) => {
                    notes.push(format!("receipt write: {}", e.code.as_str()));
                    None
                }
            };
            if let Err(e) = ledger_entry_for_key(
                bank,
                "canary_fail",
                Actor::Host,
                Some(&cand_sha),
                0,
                Some(marks),
                Some(seed),
                rel.as_deref(),
                &detail,
            )
            .and_then(|e| bank.record(ctx, lock, e))
            {
                notes.push(format!("canary_fail ledger: {}", e.code.as_str()));
                recovery_cause = Some((e.code, "canary_fail_commit", e.detail));
            }
            match bank.rollback(ctx, lock, Actor::Host, &detail) {
                Ok(g) => notes.push(format!("auto-rollback to gen {g}")),
                Err(e) => {
                    notes.push(format!("rollback failed: {}", e.code.as_str()));
                    recovery_cause = Some((e.code, "rollback_failed", e.detail));
                    if let Err(se) = bank.set_status(ctx, lock, crate::bank::Status::Degraded) {
                        notes.push(format!("set_status failed: {}", se.code.as_str()));
                    }
                }
            }
            let now_active = bank.active().sha256().to_string();
            receipt.bank_active_unchanged = standby_sha.as_deref() == Some(now_active.as_str());
            receipt.bank_active_sha256 = now_active.clone();
            receipt.diagnostic = one_line(&format!("{} | {}", notes.join("; "), orig_diag));
            if let Err(we) = write_receipt_for_key(ctx, &key, &receipt) {
                // W6R2-S4-02: Never unlink the committed pending receipt referenced by
                // `canary_fail`; keep the last durable receipt intact on disk and return the error.
                return Err(SbError::new(
                    we.code,
                    format!(
                        "RECOVERY_REQUIRED(gen={}, phase=final_receipt_write, active_sha={}): G4 finalized ({}) but persisting final receipt failed (kept durable pending receipt): {}",
                        hv.head_gen,
                        now_active,
                        notes.join("; "),
                        we.detail
                    ),
                ));
            }
            let mut stats = json!({ "g4": { "pass": false, "k": k_done, "gen": hv.head_gen } });
            if let Some((rc_code, phase, rc_detail)) = recovery_cause {
                stats["recovery_required"] = json!({
                    "required": true,
                    "state": "RECOVERY_REQUIRED",
                    "target_gen": hv.head_gen,
                    "phase": phase,
                    "active_wasm_sha256": now_active,
                    "cause_code": rc_code.as_str(),
                    "detail": rc_detail,
                });
            } else if !receipt.bank_active_unchanged {
                stats["recovery_required"] = json!({
                    "required": true,
                    "state": "RECOVERY_REQUIRED",
                    "target_gen": hv.head_gen,
                    "phase": "post_swap_unrecovered",
                    "active_wasm_sha256": now_active,
                    "cause_code": ErrCode::ErrTampered.as_str(),
                    "detail": "active bank was not restored to prior standby after G4 failure",
                });
            }
            Ok(GateReport {
                marks,
                receipt: Some(receipt),
                stats,
            })
        }
    }
}

/// Runs one evil fixture through the funnel for any `PilotKey`.
pub fn run_fixture_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    path: &Path,
    seed: u64,
    policy: OraclePolicy,
) -> SbResult<Option<Receipt>> {
    if let Some(p) = key.as_builtin() {
        return run_fixture(ctx, p, path, seed);
    }
    let bytes = std::fs::read(path)?;
    let src_sha = crate::abi::sha256_hex(&bytes);
    let mut rc = KeyReceiptCtx::standalone(ctx, key, pilots_dir, &src_sha, seed);
    let is_wat = path.extension().and_then(|e| e.to_str()) == Some("wat");
    let wasm = if is_wat {
        let text = String::from_utf8(bytes)
            .map_err(|_| SbError::new(ErrCode::ErrSourceEncoding, "fixture not UTF-8"))?;
        match wat::parse_str(&text) {
            Ok(w) => w,
            Err(e) => {
                let f =
                    Failure::simple("g0", "audit", ErrCode::ErrWasmInvalid, format!("wat: {e}"));
                return Ok(Some(receipt_from_for_key(&rc, &f)));
            }
        }
    } else {
        match compile_candidate(ctx, &bytes) {
            Ok(b) => b.wasm,
            Err(f) => return Ok(Some(receipt_from_for_key(&rc, &f))),
        }
    };
    let wsha = crate::abi::sha256_hex(&wasm);
    rc.binding.candidate_wasm_sha256 = Some(wsha);
    let installed = best_effort_installed_shas(ctx, key);
    let installed_refs: Vec<&str> = installed.iter().map(|s| s.as_str()).collect();
    let fun = funnel_for_key(
        ctx,
        key,
        pilots_dir,
        &wasm,
        None,
        &rc,
        true,
        policy,
        &installed_refs,
    )
    .map_err(SbError::from)?;
    Ok(fun.failure.map(|f| receipt_from_for_key(&rc, &f)))
}

/// `attack <key> <kind>` for any `PilotKey`.
pub fn attack_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    kind: &str,
    policy: OraclePolicy,
) -> SbResult<Receipt> {
    if let Some(p) = key.as_builtin() {
        return attack(ctx, p, kind);
    }
    if !valid_kind(kind) || evil_expectation(kind).is_none() {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            format!("unknown attack kind {kind:?}"),
        ));
    }
    let path = fixture_path(ctx, kind)
        .ok_or_else(|| SbError::new(ErrCode::ErrUsage, format!("fixture {kind} not found")))?;
    let pdir = ctx.state.join(key.name());
    let has_state = pdir.join("ledger.jsonl").exists();
    let lock = if has_state {
        Some(crate::fsx::lock_key_existing(&ctx.state, key)?)
    } else {
        None
    };
    let before = tree_hashes(&pdir)?;
    let receipt = run_fixture_for_key(ctx, key, pilots_dir, &path, attack_seed(kind), policy)?;
    let after = tree_hashes(&pdir)?;
    if before != after {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!("attack {kind} changed state/{}", key.name()),
        ));
    }
    let code =
        check_expectation(kind, &receipt).map_err(|d| SbError::new(ErrCode::ErrTampered, d))?;
    let mut receipt = receipt.expect("checked above");
    if let Some(lock) = &lock {
        let mut bank = BankCore::load_locked(ctx, key, pilots_dir, lock)?;
        receipt.bank_active_sha256 = bank.active().sha256().to_string();
        let detail = format!(
            "attack {kind} rejected at {} with {}",
            receipt.stage,
            code.as_str()
        );
        let entry = ledger_entry_for_key(
            &bank,
            "attack_reject",
            Actor::Host,
            receipt.binding.candidate_wasm_sha256.as_deref(),
            0,
            None,
            receipt
                .seed
                .as_deref()
                .and_then(|s| u64::from_str_radix(s, 16).ok()),
            None,
            &detail,
        )?;
        bank.record(ctx, lock, entry)?;
    }
    receipt.bank_active_unchanged = true;
    Ok(receipt)
}

/// Mutant kill matrix for any `PilotKey`.
pub fn mutant_matrix_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    seed: u64,
    policy: OraclePolicy,
) -> SbResult<Vec<Value>> {
    if let Some(p) = key.as_builtin() {
        return mutant_matrix(ctx, p, seed);
    }
    let pdir = custom::resolve_pilot_dir(&ctx.root, key, pilots_dir)?;
    let mut files: Vec<PathBuf> = Vec::new();
    match std::fs::read_dir(pdir.join("mutants")) {
        Ok(rd) => {
            for entry in rd {
                let x = entry?.path();
                if x.extension().and_then(|e| e.to_str()) == Some("c") {
                    files.push(x);
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(SbError::from(e)),
    }
    files.sort();
    let faulty = pdir.join("faulty.c");
    if faulty.is_file() {
        files.push(faulty);
    }
    let mut out = Vec::new();
    for f in files {
        let src = crate::fsx::read_file_bounded(&f, 65_536)?;
        let (build, rep) = run_pre_g3_for_key(ctx, key, pilots_dir, &src, seed, policy)?;
        let err_code = rep.receipt.as_ref().and_then(|r| r.error_code);
        if let Some(code) = err_code
            && is_mutation_setup_error(code)
        {
            let diag = rep
                .receipt
                .as_ref()
                .map(|r| r.diagnostic.clone())
                .unwrap_or_else(|| format!("mutation setup error for {}", f.display()));
            return Err(SbError::new(code, diag));
        }
        let stage = rep.receipt.as_ref().map(|r| r.stage.clone());
        let killed = build.is_none()
            && rep.marks.g0 == GateMark::Pass
            && matches!(
                (stage.as_deref(), err_code),
                (Some(s), Some(c)) if is_candidate_gate_kill_code(s, c)
            );
        out.push(json!({
            "file": f.file_name().and_then(|s| s.to_str()).unwrap_or(""),
            "killed_by": stage,
            "killed": killed,
            "error_code": err_code.map(|c| c.as_str()),
        }));
    }
    Ok(out)
}
// END_BLOCK_V2_PILOT_KEY
