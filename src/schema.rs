// START_MODULE_CONTRACT
// Module: M-SCHEMA
// Purpose: serde structs for the SpecBank protocol documents of SPEC.md §5:
//   receipt.json (§5.6), incident.json + manifest.json + active_incident.json (§5.4),
//   evidence.json (§5.7), plus the shared Actor / GateMark / GateMarks / Binding types.
//   head.json (bank::Head) and ledger.jsonl (ledger::LedgerEntry) live in src/bank.rs and src/ledger.rs.
// Invariants:
//   - Field names and field order equal SPEC.md §5 exactly; serde output is compact JSON.
//   - Actor serializes "OWNER|DOCTOR|WITNESS|HOST"; GateMark "pass|fail|skip".
//   - Binding is parsed with deny_unknown_fields: a DOCTOR echo with extra/missing keys is malformed.
//   - Optional extras (Receipt.witness_summary) are skipped when None, so §5.6 output stays exact.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// Actor, GateMark, GateMarks          shared enums (ledger + receipts + BankInfo.gates)
// Binding                             incident binding tuple (§5.4) echoed by DOCTOR (§5.5)
// Verdict, Receipt, ReceiptBinding    receipt.json (§5.6)
// FailingInput, Expected, Actual      receipt / incident evidence pieces
// RegressionDelta, WitnessSummary     retry + witness feedback
// Incident, AbiConstraints, FailureEvidence, FailingExample, FileEntry, SecretScrub   incident.json
// ManifestEntry, ActiveIncident       manifest.json, active_incident.json
// Evidence (+ sub-structs)            .grace/evidence/evidence.json (§5.7)
// outcome_expected / outcome_actual   Outcome -> Expected/Actual with pilot decode
// now_utc                             RFC 3339 UTC timestamp without external crates
// END_MODULE_MAP

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ErrCode;
use crate::exec::{Outcome, TrapKind};

pub const RECEIPT_SCHEMA: &str = "specbank.receipt.v1";
pub const INCIDENT_SCHEMA: &str = "specbank.incident.v1";
pub const EVIDENCE_SCHEMA: &str = "specbank.evidence.v1";
pub const MAX_ATTEMPTS: u32 = 3;
pub const MAX_HEX_CHARS: usize = 1024;

// START_BLOCK_SHARED_ENUMS
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Actor {
    Owner,
    Doctor,
    Witness,
    Host,
}

impl Actor {
    pub fn as_str(self) -> &'static str {
        match self {
            Actor::Owner => "OWNER",
            Actor::Doctor => "DOCTOR",
            Actor::Witness => "WITNESS",
            Actor::Host => "HOST",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GateMark {
    Pass,
    Fail,
    Skip,
}

impl GateMark {
    pub fn as_str(self) -> &'static str {
        match self {
            GateMark::Pass => "pass",
            GateMark::Fail => "fail",
            GateMark::Skip => "skip",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateMarks {
    pub g0: GateMark,
    pub g1: GateMark,
    pub g2: GateMark,
    pub g3: GateMark,
    pub g4: GateMark,
}

impl GateMarks {
    pub fn all_skip() -> GateMarks {
        GateMarks {
            g0: GateMark::Skip,
            g1: GateMark::Skip,
            g2: GateMark::Skip,
            g3: GateMark::Skip,
            g4: GateMark::Skip,
        }
    }
    /// Gates 0..=3 pass, G4 not yet run (the marks handed to `Bank::promote`).
    pub fn pre_g4_pass() -> GateMarks {
        GateMarks {
            g0: GateMark::Pass,
            g1: GateMark::Pass,
            g2: GateMark::Pass,
            g3: GateMark::Pass,
            g4: GateMark::Skip,
        }
    }
    pub fn try_get(&self, gate: u8) -> Option<GateMark> {
        match gate {
            0 => Some(self.g0),
            1 => Some(self.g1),
            2 => Some(self.g2),
            3 => Some(self.g3),
            4 => Some(self.g4),
            _ => None,
        }
    }
    pub fn try_set(&mut self, gate: u8, m: GateMark) -> bool {
        match gate {
            0 => self.g0 = m,
            1 => self.g1 = m,
            2 => self.g2 = m,
            3 => self.g3 = m,
            4 => self.g4 = m,
            _ => return false,
        }
        true
    }
    pub fn get(&self, gate: usize) -> GateMark {
        u8::try_from(gate)
            .ok()
            .and_then(|g| self.try_get(g))
            .unwrap_or(GateMark::Skip)
    }
    pub fn set(&mut self, gate: usize, m: GateMark) {
        if let Ok(g) = u8::try_from(gate) {
            let _ = self.try_set(g, m);
        }
    }
    /// True when every gate in 0..=3 passed.
    pub fn pre_g4_ok(&self) -> bool {
        [self.g0, self.g1, self.g2, self.g3]
            .iter()
            .all(|m| *m == GateMark::Pass)
    }
}
// END_BLOCK_SHARED_ENUMS

// START_BLOCK_BINDING
/// Incident binding (§5.4) — the CAS tuple DOCTOR must echo verbatim (§5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub spec_sha256: String,
    pub abi_h_sha256: String,
    pub base_gen: u64,
    pub base_bank: String,
    pub base_wasm_sha256: String,
    pub base_source_sha256: String,
    pub attempt: u32,
    pub max_attempts: u32,
}
// END_BLOCK_BINDING

// START_BLOCK_RECEIPT
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Accepted,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptBinding {
    pub spec_sha256: String,
    pub base_gen: u64,
    pub base_wasm_sha256: String,
    pub candidate_src_sha256: String,
    pub candidate_wasm_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailingInput {
    pub vector_id: Option<String>,
    pub len: usize,
    pub sha256: String,
    pub hex: String,
    pub utf8: Option<String>,
    pub shrunk: bool,
}

impl FailingInput {
    pub fn from_bytes(vector_id: Option<String>, input: &[u8], shrunk: bool) -> FailingInput {
        let mut hex = crate::abi::hex(input);
        hex.truncate(MAX_HEX_CHARS);
        FailingInput {
            vector_id,
            len: input.len(),
            sha256: crate::abi::sha256_hex(input),
            hex,
            utf8: std::str::from_utf8(input).ok().map(|s| s.to_string()),
            shrunk,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Expected {
    pub ret: i32,
    pub out_hex: Option<String>,
    pub decoded: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Actual {
    pub ret: Option<i32>,
    pub out_hex: Option<String>,
    pub decoded: Option<Value>,
    pub trap: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionDelta {
    pub newly_fixed: Vec<String>,
    pub newly_broken: Vec<String>,
    pub still_failing: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessSummary {
    pub failed_count: usize,
    pub class: Option<String>,
}

/// receipt.json (§5.6). `error_code` is null only for an ACCEPTED receipt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub schema: String,
    pub verdict: Verdict,
    pub pilot: String,
    pub incident_id: Option<String>,
    pub stage: String,
    pub check: String,
    pub error_code: Option<ErrCode>,
    pub attempt: u32,
    pub attempts_remaining: u32,
    pub binding: ReceiptBinding,
    pub engine: String,
    pub seed: Option<String>,
    pub failing_input: Option<FailingInput>,
    pub expected: Option<Expected>,
    pub actual: Option<Actual>,
    pub fuel_used: u64,
    pub fuel_budget: u64,
    pub diagnostic: String,
    pub compiler_stderr_redacted: Option<String>,
    pub failure_fingerprint: String,
    pub regression_delta: Option<RegressionDelta>,
    pub bank_active_unchanged: bool,
    pub bank_active_sha256: String,
    /// Witness receipts only (§5.6 last paragraph): hidden failures as a count + class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_summary: Option<WitnessSummary>,
}

impl Receipt {
    /// `sha256(stage|check|error_code|failing_input.sha256)` (§5.6).
    pub fn fingerprint(
        stage: &str,
        check: &str,
        code: Option<ErrCode>,
        input_sha: Option<&str>,
    ) -> String {
        let s = format!(
            "{}|{}|{}|{}",
            stage,
            check,
            code.map(|c| c.as_str()).unwrap_or(""),
            input_sha.unwrap_or("")
        );
        crate::abi::sha256_hex(s.as_bytes())
    }
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }
}
// END_BLOCK_RECEIPT

// START_BLOCK_INCIDENT
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiConstraints {
    pub c_standard: String,
    pub target: String,
    pub allowed_includes: Vec<String>,
    pub max_source_bytes: u32,
    pub max_wasm_bytes: u32,
    pub memory_pages: u32,
    pub zero_imports: bool,
    pub no_float: bool,
    pub no_recursion: bool,
    pub no_function_pointers: bool,
    pub fuel_base: u64,
    pub fuel_per_byte: u64,
}

impl AbiConstraints {
    pub fn v1(fuel_base: u64, fuel_per_byte: u64) -> AbiConstraints {
        AbiConstraints {
            c_standard: "c99".into(),
            target: "wasm32".into(),
            allowed_includes: vec!["slot_abi.h".into()],
            max_source_bytes: 65536,
            max_wasm_bytes: 131072,
            memory_pages: crate::abi::MEM_PAGES,
            zero_imports: true,
            no_float: true,
            no_recursion: true,
            no_function_pointers: true,
            fuel_base,
            fuel_per_byte,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FailingExample {
    pub vector_id: String,
    pub input_hex: String,
    pub input_utf8: Option<String>,
    pub expected: Expected,
    pub actual: Actual,
    pub fuel_used: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FailureEvidence {
    pub failing_examples: Vec<FailingExample>,
    pub prior_receipt: Option<Value>,
    pub witness_summary: Option<WitnessSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub rel: String,
    pub sha256: String,
    pub bytes: usize,
    pub lines: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretScrub {
    pub scanned: bool,
    pub home_paths_rewritten: usize,
    pub witness_firewall_verified: bool,
}

/// incident.json (`specbank.incident.v1`, §5.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub schema: String,
    pub incident_id: String,
    pub created_utc: String,
    pub pilot: String,
    pub binding: Binding,
    pub abi_constraints: AbiConstraints,
    pub trigger: String,
    pub failure_evidence: FailureEvidence,
    pub files: Vec<FileEntry>,
    pub secret_scrub: SecretScrub,
}

/// One line of manifest.json (dot-harness format).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub rel: String,
    pub lines: usize,
    pub sha256: String,
}

/// state/<p>/active_incident.json pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveIncident {
    pub incident_id: String,
    pub dir: String,
}
// END_BLOCK_INCIDENT

// START_BLOCK_EVIDENCE
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceToolchain {
    pub clang: String,
    pub rustc: String,
    pub engine: String,
    pub wasmparser: String,
    pub validator_features: String,
    pub node: String,
    pub python: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvG1 {
    pub pass: bool,
    pub n: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvFeqW {
    pub fwd: bool,
    pub rev: bool,
    pub shuf: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvG2 {
    pub pass: bool,
    pub c2: usize,
    pub fuzz_n: usize,
    pub f_eq_w: EvFeqW,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvG3 {
    pub pass: bool,
    pub n: usize,
    pub laws: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvG4 {
    pub pass: bool,
    pub k: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvGates {
    pub g0: String,
    pub g1: EvG1,
    pub g2: EvG2,
    pub g3: EvG3,
    pub g4: EvG4,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutantKill {
    pub file: String,
    pub killed_by: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PilotEvidence {
    pub good_wasm_sha256: String,
    pub gates: EvGates,
    pub seed: String,
    pub fuel_max: u64,
    pub fuel_ratio_max: f64,
    pub faulty_rejected_at: String,
    pub mutants: Vec<MutantKill>,
    pub v8_parity: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegativeProof {
    pub fixture: String,
    pub expected: String,
    pub actual: String,
    pub state_unchanged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityTest {
    pub id: String,
    pub pass: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassFlag {
    pub pass: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiE2e {
    pub pass: bool,
    pub screens: Vec<String>,
}

/// .grace/evidence/evidence.json (`specbank.evidence.v1`, §5.7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub schema: String,
    pub ts: String,
    pub code_hash: String,
    #[serde(default)]
    pub source_tree_present: bool,
    #[serde(default)]
    pub built_source_sha256: String,
    #[serde(default)]
    pub disk_source_sha256: String,
    #[serde(default)]
    pub binary_sha256: String,
    pub toolchain: EvidenceToolchain,
    pub pilots: BTreeMap<String, PilotEvidence>,
    pub negative_proofs: Vec<NegativeProof>,
    pub security_tests: Vec<SecurityTest>,
    pub tamper_test: PassFlag,
    pub ui_e2e: Option<UiE2e>,
    pub verdict: String,
}
// END_BLOCK_EVIDENCE

// START_BLOCK_OUTCOME_VIEWS
pub fn trap_name(k: TrapKind) -> &'static str {
    match k {
        TrapKind::FuelExhausted => "FuelExhausted",
        TrapKind::MemoryOob => "MemoryOob",
        TrapKind::IntDivByZero => "IntDivByZero",
        TrapKind::IntOverflow => "IntOverflow",
        TrapKind::Unreachable => "Unreachable",
        TrapKind::StackOverflow => "StackOverflow",
        TrapKind::Interrupted => "Interrupted",
        TrapKind::Other => "Other",
    }
}

/// Expected view of a reference / golden outcome (Ok or SlotErr).
pub fn outcome_expected(o: &Outcome, decoded: Value) -> Expected {
    match o {
        Outcome::Ok(out) => Expected {
            ret: out.len() as i32,
            out_hex: Some(crate::abi::hex(out)),
            decoded,
        },
        Outcome::SlotErr(r) => Expected {
            ret: *r,
            out_hex: None,
            decoded,
        },
        Outcome::HostReject(c) => Expected {
            ret: crate::abi::E_IN_LEN,
            out_hex: None,
            decoded: Value::String(c.as_str().into()),
        },
        Outcome::Trap(k) => Expected {
            ret: 0,
            out_hex: None,
            decoded: Value::String(trap_name(*k).into()),
        },
        Outcome::AbiViolation(s) => Expected {
            ret: 0,
            out_hex: None,
            decoded: Value::String(s.clone()),
        },
    }
}

/// Actual view of a candidate outcome.
pub fn outcome_actual(o: &Outcome, decoded: Value) -> Actual {
    match o {
        Outcome::Ok(out) => Actual {
            ret: Some(out.len() as i32),
            out_hex: Some(crate::abi::hex(out)),
            decoded: Some(decoded),
            trap: None,
        },
        Outcome::SlotErr(r) => Actual {
            ret: Some(*r),
            out_hex: None,
            decoded: None,
            trap: None,
        },
        Outcome::Trap(k) => Actual {
            ret: None,
            out_hex: None,
            decoded: None,
            trap: Some(trap_name(*k).into()),
        },
        Outcome::AbiViolation(s) => Actual {
            ret: None,
            out_hex: None,
            decoded: Some(Value::String(format!("abi_violation:{s}"))),
            trap: None,
        },
        Outcome::HostReject(c) => Actual {
            ret: None,
            out_hex: None,
            decoded: Some(Value::String(c.as_str().into())),
            trap: None,
        },
    }
}
// END_BLOCK_OUTCOME_VIEWS

// START_BLOCK_TIME
/// Current UTC time as `YYYY-MM-DDTHH:MM:SSZ` (no chrono; civil-from-days algorithm).
pub fn now_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    fmt_utc(secs)
}

pub fn fmt_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}
// END_BLOCK_TIME
