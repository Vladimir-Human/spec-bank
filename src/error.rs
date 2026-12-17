// START_MODULE_CONTRACT
// Module: M-ERROR
// Purpose: the single closed set of SpecBank error codes (SPEC.md §8) and their CLI exit codes (§7.1).
// Invariants:
//   - serde name == as_str() == "ERR_" + SCREAMING_SNAKE of the variant (tested in tests/core.rs).
//   - exit codes: 1 reject/check failed, 2 usage, 3 fail-closed, 4 toolchain missing, 5 stale/locked/busy/exhausted.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// ErrCode            closed enum of every ERR_* in SPEC.md
// ErrCode::ALL       every variant (for exhaustive tests)
// ErrCode::exit_code CLI exit code
// ErrCode::as_str    wire name
// SbError / SbResult error value carried through the crate
// END_MODULE_MAP

use std::fmt;

macro_rules! err_codes {
    ($( $v:ident => $s:literal => $exit:literal ),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
        #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
        pub enum ErrCode { $( $v ),+ }

        impl ErrCode {
            /// Every variant, in declaration order.
            pub const ALL: &'static [ErrCode] = &[ $( ErrCode::$v ),+ ];

            /// CLI exit code (SPEC.md §7.1).
            pub fn exit_code(self) -> i32 {
                match self { $( ErrCode::$v => $exit ),+ }
            }

            /// Wire name, e.g. `ERR_WASM_IMPORT_FORBIDDEN`.
            pub fn as_str(self) -> &'static str {
                match self { $( ErrCode::$v => $s ),+ }
            }

            /// Inverse of `as_str`.
            pub fn parse(s: &str) -> Option<ErrCode> {
                match s { $( $s => Some(ErrCode::$v), )+ _ => None }
            }
        }
    };
}

// START_BLOCK_ERR_TABLE
err_codes! {
    ErrUsage => "ERR_USAGE" => 2,
    ErrUnknownPilot => "ERR_UNKNOWN_PILOT" => 2,
    ErrToolchainMissing => "ERR_TOOLCHAIN_MISSING" => 4,
    ErrSourceTooLarge => "ERR_SOURCE_TOO_LARGE" => 1,
    ErrSourceEncoding => "ERR_SOURCE_ENCODING" => 1,
    ErrForbiddenInclude => "ERR_FORBIDDEN_INCLUDE" => 1,
    ErrForbiddenDirective => "ERR_FORBIDDEN_DIRECTIVE" => 1,
    ErrForbiddenToken => "ERR_FORBIDDEN_TOKEN" => 1,
    ErrCompileFailed => "ERR_COMPILE_FAILED" => 1,
    ErrCompileTimeout => "ERR_COMPILE_TIMEOUT" => 1,
    ErrNonReproducible => "ERR_NON_REPRODUCIBLE" => 1,
    ErrDepsMismatch => "ERR_DEPS_MISMATCH" => 1,
    ErrWasmInvalid => "ERR_WASM_INVALID" => 1,
    ErrWasmImportForbidden => "ERR_WASM_IMPORT_FORBIDDEN" => 1,
    ErrWasmStartSectionForbidden => "ERR_WASM_START_SECTION_FORBIDDEN" => 1,
    ErrWasmMemoryLimit => "ERR_WASM_MEMORY_LIMIT" => 1,
    ErrWasmTableForbidden => "ERR_WASM_TABLE_FORBIDDEN" => 1,
    ErrWasmGlobalForbidden => "ERR_WASM_GLOBAL_FORBIDDEN" => 1,
    ErrWasmExportMismatch => "ERR_WASM_EXPORT_MISMATCH" => 1,
    ErrWasmOpcodeForbidden => "ERR_WASM_OPCODE_FORBIDDEN" => 1,
    ErrWasmFloatForbidden => "ERR_WASM_FLOAT_FORBIDDEN" => 1,
    ErrWasmRecursion => "ERR_WASM_RECURSION" => 1,
    ErrWasmTooLarge => "ERR_WASM_TOO_LARGE" => 1,
    ErrWasmDataLayout => "ERR_WASM_DATA_LAYOUT" => 1,
    ErrAbiVersion => "ERR_ABI_VERSION" => 1,
    ErrAbiGeometry => "ERR_ABI_GEOMETRY" => 1,
    ErrInputTooLarge => "ERR_INPUT_TOO_LARGE" => 1,
    ErrGoldenMismatch => "ERR_GOLDEN_MISMATCH" => 1,
    ErrStatefulMismatch => "ERR_STATEFUL_MISMATCH" => 1,
    ErrFuzzContract => "ERR_FUZZ_CONTRACT" => 1,
    ErrTrap => "ERR_TRAP" => 1,
    ErrFuelExhausted => "ERR_FUEL_EXHAUSTED" => 1,
    ErrAbiViolation => "ERR_ABI_VIOLATION" => 1,
    ErrOracleMismatch => "ERR_ORACLE_MISMATCH" => 1,
    ErrLawViolated => "ERR_LAW_VIOLATED" => 1,
    ErrCanaryFailed => "ERR_CANARY_FAILED" => 1,
    ErrQuarantined => "ERR_QUARANTINED" => 1,
    ErrConvergenceCycle => "ERR_CONVERGENCE_CYCLE" => 1,
    ErrDotReplyMalformed => "ERR_DOT_REPLY_MALFORMED" => 1,
    ErrDoctorUnsat => "ERR_DOCTOR_UNSAT" => 1,
    ErrBindingMismatch => "ERR_BINDING_MISMATCH" => 1,
    ErrStaleIncident => "ERR_STALE_INCIDENT" => 5,
    ErrAttemptsExhausted => "ERR_ATTEMPTS_EXHAUSTED" => 5,
    ErrLocked => "ERR_LOCKED" => 5,
    ErrBusy => "ERR_BUSY" => 5,
    ErrNoStandby => "ERR_NO_STANDBY" => 1,
    ErrLedgerIntegrity => "ERR_LEDGER_INTEGRITY" => 3,
    ErrBankHashMismatch => "ERR_BANK_HASH_MISMATCH" => 3,
    ErrTampered => "ERR_TAMPERED" => 3,
    ErrReparsePoint => "ERR_REPARSE_POINT" => 3,
    ErrBadName => "ERR_BAD_NAME" => 3,
    ErrStateMissing => "ERR_STATE_MISSING" => 1,
    ErrStateExists => "ERR_STATE_EXISTS" => 1,
    ErrSecretLeak => "ERR_SECRET_LEAK" => 3,
    ErrWitnessLeak => "ERR_WITNESS_LEAK" => 3,
    ErrBothBanksFailed => "ERR_BOTH_BANKS_FAILED" => 3,
    ErrIo => "ERR_IO" => 1,
}
// END_BLOCK_ERR_TABLE

impl fmt::Display for ErrCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error value carried through the crate: a closed code plus a one-line human detail.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SbError {
    pub code: ErrCode,
    pub detail: String,
}

impl SbError {
    pub fn new(code: ErrCode, detail: impl Into<String>) -> Self {
        SbError {
            code,
            detail: detail.into(),
        }
    }
    pub fn exit_code(&self) -> i32 {
        self.code.exit_code()
    }
}

impl fmt::Display for SbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.detail)
    }
}

impl std::error::Error for SbError {}

impl From<std::io::Error> for SbError {
    fn from(e: std::io::Error) -> Self {
        SbError::new(ErrCode::ErrIo, e.to_string())
    }
}

pub type SbResult<T> = Result<T, SbError>;
