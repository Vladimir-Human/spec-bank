// START_MODULE_CONTRACT
// Module: M-CUSTOM
// Purpose: Zero-regression PilotKey wrapper (preserving frozen v1 PilotId: Copy), strict custom
//   pilot spec.json loader with raw JSON duplicate-key rejection and checked fuel bounds,
//   hardened oracle provider (wasm_ref default + opt-in python/node with Windows CWD hijack
//   defense, isolated env/CWD, timeout, binary batch framing, and OracleError isolation),
//   deterministic custom fuzz/canary/law/decoder helpers, and `specbank new` scaffold generator.
// Scope: PilotKey, CustomSpec, InputKind, OracleKind, OracleConfig, OracleError, OraclePolicy,
//   CustomOracle, OracleProvider, reject_duplicate_json_keys, scaffold_pilot.
// Depends: M-ERROR, M-ABI, M-EXEC, M-FSX, M-PILOT, M-REFERENCE
// Links: R-CUSTOM.slug-and-isolation, R-CUSTOM.oracle-opt-in-contained,
//   R-CUSTOM.oracle-error-isolation, R-CUSTOM.witness-firewall-no-exec
// Keywords: PilotKey, CustomSpec, duplicate-key, wasm_ref, python, node, OracleError,
//   binary-hijack, env_clear, scaffold, custom-pilots
// END_MODULE_CONTRACT
// START_MODULE_MAP
// PilotKey                     zero-regression Builtin(PilotId) | Custom(String) key
// reject_duplicate_json_keys   RFC-8259 raw JSON duplicate object key detector (nested + escapes)
// CustomSpec / OracleConfig    strict deny_unknown_fields custom spec.json contract + bounds check
// OracleError / OraclePolicy   infrastructure error type strictly separate from execution Outcome
// CustomOracle / OracleProvider wasm_ref + opt-in contained python/node binary-batch oracle runner
// resolve_safe_interpreter     PATH-only interpreter resolver defeating Windows CWD binary hijack
// boundary/fuzz/canary/decode  deterministic PilotKey corpus, laws, and safe non-HTML decoder
// scaffold_pilot               atomic non-overwriting `specbank new` starter pilot generator
// END_MODULE_MAP

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::abi;
use crate::bank::Ctx;
use crate::error::{ErrCode, SbError, SbResult};
use crate::exec::{CallOpts, Engine, Outcome, Slot, TrapKind};
use crate::fsx;
use crate::pilot::{self, PilotId, Spec};
use crate::reference;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const MAX_CUSTOM_SPEC_BYTES: u64 = 32 * 1024;
pub const MAX_CUSTOM_FUEL_BASE: u64 = 10_000_000;
pub const MAX_CUSTOM_FUEL_PER_BYTE: u64 = 10_000;
pub const MAX_CUSTOM_TOTAL_FUEL: u64 = 1_500_000_000;
pub const MAX_CUSTOM_CANARY_K: u32 = 256;
pub const MAX_CUSTOM_FUZZ_N: u32 = 50_000;
pub const MAX_CUSTOM_ERROR_CODES: usize = 64;
pub const MAX_ORACLE_SCRIPT_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_ORACLE_WASM_BYTES: u64 = 131_072;
pub const MAX_ORACLE_STDOUT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_ORACLE_STDERR_BYTES: usize = 64 * 1024;
pub const DEFAULT_ORACLE_TIMEOUT_MS: u64 = 30_000;
pub const MAX_PILOTS_DIR_SCAN: usize = 256;

pub const ALLOWED_CUSTOM_LAWS: &[&str] = &["deterministic", "reject-invalid-utf8"];

const RESERVED_SLUGS: &[&str] = &[
    "state",
    "target",
    "pilots",
    "custom-pilots",
    "hidden",
    "banks",
    "sources",
    "receipts",
    "incidents",
    "processed",
    "all",
    "default",
];

// START_BLOCK_PILOT_KEY
/// Zero-regression pilot identifier: preserves frozen v1 `PilotId: Copy` while supporting
/// custom declarative pilots loaded from `--pilots-dir` (SPEC-V2.md §3.1, D2-08).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PilotKey {
    Builtin(PilotId),
    Custom(String),
}

impl PilotKey {
    pub fn name(&self) -> &str {
        match self {
            PilotKey::Builtin(p) => p.name(),
            PilotKey::Custom(s) => s.as_str(),
        }
    }

    pub fn as_builtin(&self) -> Option<PilotId> {
        match self {
            PilotKey::Builtin(p) => Some(*p),
            PilotKey::Custom(_) => None,
        }
    }

    pub fn is_custom(&self) -> bool {
        matches!(self, PilotKey::Custom(_))
    }

    /// Strict ASCII slug validator: `^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`, length 2..=32,
    /// passing `fsx::valid_name`, rejecting built-in names, reserved names, and Windows device names.
    pub fn validate_custom_slug(s: &str) -> SbResult<()> {
        if !(2..=32).contains(&s.len()) {
            return Err(SbError::new(
                ErrCode::ErrUnknownPilot,
                format!("custom pilot slug '{}' length must be 2..=32 bytes", s),
            ));
        }
        let bytes = s.as_bytes();
        if !bytes[0].is_ascii_lowercase() {
            return Err(SbError::new(
                ErrCode::ErrUnknownPilot,
                format!(
                    "custom pilot slug '{}' must start with lowercase ASCII letter",
                    s
                ),
            ));
        }
        if bytes[bytes.len() - 1] == b'-' {
            return Err(SbError::new(
                ErrCode::ErrUnknownPilot,
                format!("custom pilot slug '{}' must not end with '-'", s),
            ));
        }
        let mut prev_dash = false;
        for &b in bytes {
            if b == b'-' {
                if prev_dash {
                    return Err(SbError::new(
                        ErrCode::ErrUnknownPilot,
                        format!("custom pilot slug '{}' must not contain '--'", s),
                    ));
                }
                prev_dash = true;
            } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
                prev_dash = false;
            } else {
                return Err(SbError::new(
                    ErrCode::ErrUnknownPilot,
                    format!(
                        "custom pilot slug '{}' contains forbidden byte 0x{:02x}",
                        s, b
                    ),
                ));
            }
        }
        if !fsx::valid_name(s) {
            return Err(SbError::new(
                ErrCode::ErrUnknownPilot,
                format!("custom pilot slug '{}' rejected by host filename policy", s),
            ));
        }
        if PilotId::parse(s).is_some() {
            return Err(SbError::new(
                ErrCode::ErrUnknownPilot,
                format!("custom pilot slug '{}' cannot shadow built-in pilot", s),
            ));
        }
        if RESERVED_SLUGS.contains(&s) {
            return Err(SbError::new(
                ErrCode::ErrUnknownPilot,
                format!("custom pilot slug '{}' is reserved", s),
            ));
        }
        Ok(())
    }

    /// Parses a pilot name into `PilotKey`. Always checks built-in `PilotId::parse` FIRST so
    /// built-ins can NEVER be shadowed. For custom slugs, requires `<pilots_dir>/<slug>/spec.json`
    /// to exist as a regular file with zero reparse points.
    pub fn parse(s: &str, pilots_dir: Option<&Path>) -> SbResult<PilotKey> {
        if let Some(p) = PilotId::parse(s) {
            return Ok(PilotKey::Builtin(p));
        }
        Self::validate_custom_slug(s)?;
        let dir = pilots_dir.ok_or_else(|| {
            SbError::new(
                ErrCode::ErrUnknownPilot,
                format!("unknown pilot '{}' (no --pilots-dir configured)", s),
            )
        })?;
        fsx::validate_path_allow_verbatim_disk(dir)?;
        fsx::check_no_reparse(dir)?;
        let pdir = dir.join(s);
        fsx::check_no_reparse(&pdir)?;
        let spec_path = pdir.join("spec.json");
        fsx::check_no_reparse(&spec_path)?;
        let meta = fs::symlink_metadata(&spec_path).map_err(|_| {
            SbError::new(
                ErrCode::ErrUnknownPilot,
                format!("unknown custom pilot '{}': spec.json not found", s),
            )
        })?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(SbError::new(
                ErrCode::ErrUnknownPilot,
                format!("custom pilot '{}' spec.json is not a regular file", s),
            ));
        }
        Ok(PilotKey::Custom(s.to_string()))
    }

    /// Parses a wire/state pilot string (`head.json`, `ledger.jsonl`) without consulting disk.
    pub fn from_wire_name(s: &str) -> SbResult<PilotKey> {
        if let Some(p) = PilotId::parse(s) {
            return Ok(PilotKey::Builtin(p));
        }
        Self::validate_custom_slug(s)?;
        Ok(PilotKey::Custom(s.to_string()))
    }
}

impl From<PilotId> for PilotKey {
    fn from(p: PilotId) -> Self {
        PilotKey::Builtin(p)
    }
}

impl fmt::Display for PilotKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl serde::Serialize for PilotKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> serde::Deserialize<'de> for PilotKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        PilotKey::from_wire_name(&s).map_err(de::Error::custom)
    }
}

/// Validates and canonicalizes a user-supplied `--pilots-dir` path (rejecting empty, NUL,
/// UNC, Win32 device prefixes, and any reparse point).
pub fn validate_pilots_dir(dir: &Path) -> SbResult<PathBuf> {
    fsx::validate_user_path(dir)?;
    fsx::check_no_reparse(dir)?;
    if !dir.is_dir() {
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!(
                "pilots_dir does not exist or is not a directory: {}",
                dir.display()
            ),
        ));
    }
    fsx::canonicalize_no_reparse(dir)
}

/// Resolves the contract directory for a `PilotKey` with reparse protection.
pub fn resolve_pilot_dir(
    root: &Path,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
) -> SbResult<PathBuf> {
    match key {
        PilotKey::Builtin(p) => {
            let dir = pilot::pilot_dir(root, *p);
            fsx::check_no_reparse(&dir)?;
            Ok(dir)
        }
        PilotKey::Custom(slug) => {
            PilotKey::validate_custom_slug(slug)?;
            let base = pilots_dir.ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrUnknownPilot,
                    format!("custom pilot '{}' requires --pilots-dir", slug),
                )
            })?;
            fsx::validate_path_allow_verbatim_disk(base)?;
            fsx::check_no_reparse(base)?;
            let dir = base.join(slug);
            fsx::check_no_reparse(&dir)?;
            if !dir.is_dir() {
                return Err(SbError::new(
                    ErrCode::ErrUnknownPilot,
                    format!("custom pilot '{}' directory not found", slug),
                ));
            }
            Ok(dir)
        }
    }
}

/// Lists all available pilots: the 3 built-ins first, followed by sorted valid custom pilots
/// discovered directly under `pilots_dir` (flat scan capped at 256 entries, zero built-in shadowing).
pub fn list_available_pilots(_root: &Path, pilots_dir: Option<&Path>) -> SbResult<Vec<PilotKey>> {
    let mut out: Vec<PilotKey> = PilotId::ALL
        .iter()
        .copied()
        .map(PilotKey::Builtin)
        .collect();
    let Some(dir) = pilots_dir else {
        return Ok(out);
    };
    fsx::validate_path_allow_verbatim_disk(dir)?;
    fsx::check_no_reparse(dir)?;
    if !dir.is_dir() {
        return Ok(out);
    }

    let mut custom = Vec::new();
    let rd = fs::read_dir(dir)?;
    for (idx, ent_res) in rd.enumerate() {
        if idx >= MAX_PILOTS_DIR_SCAN {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "pilots_dir contains more than {} directory entries; refusing truncated discovery",
                    MAX_PILOTS_DIR_SCAN
                ),
            ));
        }
        let ent = ent_res?;
        let fname = ent.file_name();
        let Some(slug) = fname.to_str() else {
            continue;
        };
        if PilotKey::validate_custom_slug(slug).is_err() {
            continue;
        }
        let pdir = ent.path();
        if fsx::check_no_reparse(&pdir).is_err() {
            continue;
        }
        let spec_path = pdir.join("spec.json");
        if fsx::check_no_reparse(&spec_path).is_err() {
            continue;
        }
        if fs::symlink_metadata(&spec_path)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        {
            custom.push(slug.to_string());
        }
    }
    custom.sort();
    for slug in custom {
        out.push(PilotKey::Custom(slug));
    }
    Ok(out)
}
// END_BLOCK_PILOT_KEY

// START_BLOCK_JSON_DUP_KEYS
struct NoDupKeys;

impl<'de> Deserialize<'de> for NoDupKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NoDupVisitor;
        impl<'de> Visitor<'de> for NoDupVisitor {
            type Value = NoDupKeys;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value with unique object keys")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(NoDupKeys)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(NoDupKeys)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(NoDupKeys)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(NoDupKeys)
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(NoDupKeys)
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(NoDupKeys)
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(NoDupKeys)
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                NoDupKeys::deserialize(d)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<NoDupKeys>()?.is_some() {}
                Ok(NoDupKeys)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut seen = HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!(
                            "duplicate JSON object key '{}'",
                            key
                        )));
                    }
                    let _ = map.next_value::<NoDupKeys>()?;
                }
                Ok(NoDupKeys)
            }
        }
        deserializer.deserialize_any(NoDupVisitor)
    }
}

/// Rejects any duplicate JSON object key at any nesting depth (including `\uXXXX`-escaped
/// duplicates) BEFORE `serde_json::Value` or struct deserialization (SPEC-V2.md Tightening #2).
pub fn reject_duplicate_json_keys(raw: &str) -> SbResult<()> {
    serde_json::from_str::<NoDupKeys>(raw)
        .map(|_| ())
        .map_err(|e| {
            SbError::new(
                ErrCode::ErrUsage,
                format!("invalid JSON or duplicate key rejected: {}", e),
            )
        })
}
// END_BLOCK_JSON_DUP_KEYS

// START_BLOCK_CUSTOM_SPEC
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InputKind {
    Utf8,
    #[default]
    Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OracleKind {
    WasmRef,
    Python,
    Node,
}

impl OracleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            OracleKind::WasmRef => "wasm_ref",
            OracleKind::Python => "python",
            OracleKind::Node => "node",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleConfig {
    pub kind: OracleKind,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub wasm: Option<String>,
    pub sha256: String,
}

impl OracleConfig {
    pub fn rel_path(&self) -> Option<&str> {
        match self.kind {
            OracleKind::WasmRef => self.wasm.as_deref(),
            OracleKind::Python | OracleKind::Node => self.script.as_deref(),
        }
    }

    pub fn validate(&self) -> SbResult<()> {
        if !fsx::is_valid_sha256_hex(&self.sha256) {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                "oracle.sha256 must be 64 lowercase hex characters",
            ));
        }
        match self.kind {
            OracleKind::WasmRef => {
                if self.wasm.is_none() || self.script.is_some() {
                    return Err(SbError::new(
                        ErrCode::ErrUsage,
                        "oracle kind 'wasm_ref' requires 'wasm' field and forbids 'script'",
                    ));
                }
            }
            OracleKind::Python | OracleKind::Node => {
                if self.script.is_none() || self.wasm.is_some() {
                    return Err(SbError::new(
                        ErrCode::ErrUsage,
                        format!(
                            "oracle kind '{}' requires 'script' field and forbids 'wasm'",
                            self.kind.as_str()
                        ),
                    ));
                }
            }
        }
        let rel = self.rel_path().unwrap_or("");
        validate_relative_pilot_subpath(rel)?;
        Ok(())
    }
}

/// Validates a relative file path inside `<pilots_dir>/<slug>/`: forward-slash segments only,
/// non-empty, no drive/colon/backslash/traversal, and every segment passes `fsx::valid_name`.
fn validate_relative_pilot_subpath(rel: &str) -> SbResult<Vec<&str>> {
    if rel.is_empty() || rel.len() > 256 {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            "oracle relative path must be 1..=256 bytes",
        ));
    }
    if rel.starts_with('/') || rel.ends_with('/') || rel.contains('\\') || rel.contains(':') {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid oracle relative path '{}'", rel),
        ));
    }
    let segs: Vec<&str> = rel.split('/').collect();
    if segs.is_empty() || segs.len() > 8 {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("oracle relative path '{}' has invalid segment depth", rel),
        ));
    }
    for seg in &segs {
        if !fsx::valid_name(seg) {
            return Err(SbError::new(
                ErrCode::ErrBadName,
                format!("oracle path segment '{}' rejected by valid_name", seg),
            ));
        }
    }
    Ok(segs)
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomSpec {
    pub name: String,
    pub lang: String,
    pub abi: u32,
    pub caps: u32,
    pub max_in: u32,
    pub fuel_base: u64,
    pub fuel_per_byte: u64,
    pub canary_k: u32,
    pub fuzz_n: u32,
    pub error_codes: Vec<i32>,
    pub out_kind: String,
    #[serde(default)]
    pub input_kind: InputKind,
    #[serde(default)]
    pub oracle: Option<OracleConfig>,
    #[serde(default)]
    pub laws: Vec<String>,
}

impl CustomSpec {
    pub fn validate(&self, expected_slug: &str) -> SbResult<()> {
        PilotKey::validate_custom_slug(expected_slug)?;
        if self.name != expected_slug {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "custom spec.json name '{}' does not match directory slug '{}'",
                    self.name, expected_slug
                ),
            ));
        }
        if self.lang != "c99" {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!("custom spec lang must be 'c99', got '{}'", self.lang),
            ));
        }
        if self.abi != abi::ABI_VERSION {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "custom spec abi must be {}, got {}",
                    abi::ABI_VERSION,
                    self.abi
                ),
            ));
        }
        if self.caps != abi::CAPS_V1 {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "custom spec caps must be {}, got {}",
                    abi::CAPS_V1,
                    self.caps
                ),
            ));
        }
        if self.max_in == 0 || self.max_in > abi::IN_CAP {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "custom spec max_in {} out of bounds 1..={}",
                    self.max_in,
                    abi::IN_CAP
                ),
            ));
        }
        if self.fuel_base == 0 || self.fuel_base > MAX_CUSTOM_FUEL_BASE {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "custom spec fuel_base {} out of bounds 1..={}",
                    self.fuel_base, MAX_CUSTOM_FUEL_BASE
                ),
            ));
        }
        if self.fuel_per_byte > MAX_CUSTOM_FUEL_PER_BYTE {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "custom spec fuel_per_byte {} exceeds {}",
                    self.fuel_per_byte, MAX_CUSTOM_FUEL_PER_BYTE
                ),
            ));
        }
        let worst_fuel = self
            .fuel_per_byte
            .checked_mul(abi::IN_CAP as u64)
            .and_then(|v| self.fuel_base.checked_add(v))
            .ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrUsage,
                    "custom spec fuel budget arithmetic overflow",
                )
            })?;
        if worst_fuel > MAX_CUSTOM_TOTAL_FUEL {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "custom spec worst-case fuel {} exceeds ceiling {}",
                    worst_fuel, MAX_CUSTOM_TOTAL_FUEL
                ),
            ));
        }
        if self.canary_k == 0 || self.canary_k > MAX_CUSTOM_CANARY_K {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "custom spec canary_k {} out of bounds 1..={}",
                    self.canary_k, MAX_CUSTOM_CANARY_K
                ),
            ));
        }
        if self.fuzz_n == 0 || self.fuzz_n > MAX_CUSTOM_FUZZ_N {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "custom spec fuzz_n {} out of bounds 1..={}",
                    self.fuzz_n, MAX_CUSTOM_FUZZ_N
                ),
            ));
        }
        if self.error_codes.len() > MAX_CUSTOM_ERROR_CODES {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!(
                    "custom spec error_codes count {} exceeds {}",
                    self.error_codes.len(),
                    MAX_CUSTOM_ERROR_CODES
                ),
            ));
        }
        let mut seen_codes = HashSet::new();
        for &code in &self.error_codes {
            if code >= 0 {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    format!("custom spec error_code {} must be < 0", code),
                ));
            }
            if matches!(code, abi::E_IN_LEN | abi::E_OUT_CAP | abi::E_INTERNAL) {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    format!(
                        "custom spec error_code {} collides with reserved ABI code",
                        code
                    ),
                ));
            }
            if !seen_codes.insert(code) {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    format!("custom spec contains duplicate error_code {}", code),
                ));
            }
        }
        if self.out_kind.is_empty()
            || self.out_kind.len() > 64
            || !self
                .out_kind
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                format!("custom spec invalid out_kind '{}'", self.out_kind),
            ));
        }
        let mut seen_laws = HashSet::new();
        for law in &self.laws {
            if !ALLOWED_CUSTOM_LAWS.contains(&law.as_str()) {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    format!(
                        "custom spec unknown law '{}' (allowed: {:?})",
                        law, ALLOWED_CUSTOM_LAWS
                    ),
                ));
            }
            if !seen_laws.insert(law.as_str()) {
                return Err(SbError::new(
                    ErrCode::ErrUsage,
                    format!("custom spec duplicate law '{}'", law),
                ));
            }
        }
        if seen_laws.contains("reject-invalid-utf8") && self.error_codes.is_empty() {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                "custom spec law 'reject-invalid-utf8' requires at least one declared negative error_code",
            ));
        }
        if let Some(ref oracle) = self.oracle {
            oracle.validate()?;
        }
        Ok(())
    }

    pub fn to_spec(&self) -> Spec {
        Spec {
            name: self.name.clone(),
            lang: self.lang.clone(),
            abi: self.abi,
            caps: self.caps,
            max_in: self.max_in,
            fuel_base: self.fuel_base,
            fuel_per_byte: self.fuel_per_byte,
            canary_k: self.canary_k,
            fuzz_n: self.fuzz_n,
            error_codes: self.error_codes.clone(),
            out_kind: self.out_kind.clone(),
        }
    }
}

/// Parses and validates `<pilot_dir>/spec.json` strictly (bounded `<= 32 KiB`, no reparse,
/// duplicate-key check, `deny_unknown_fields`, checked fuel & error code bounds).
pub fn load_custom_spec(pilot_dir: &Path, slug: &str) -> SbResult<CustomSpec> {
    PilotKey::validate_custom_slug(slug)?;
    fsx::check_no_reparse(pilot_dir)?;
    let spec_path = pilot_dir.join("spec.json");
    let raw_bytes = fsx::read_file_bounded(&spec_path, MAX_CUSTOM_SPEC_BYTES)?;
    let raw_str = std::str::from_utf8(&raw_bytes).map_err(|e| {
        SbError::new(
            ErrCode::ErrUsage,
            format!("custom spec.json is not valid UTF-8: {}", e),
        )
    })?;
    reject_duplicate_json_keys(raw_str)?;
    let spec: CustomSpec = serde_json::from_str(raw_str).map_err(|e| {
        SbError::new(
            ErrCode::ErrUsage,
            format!("invalid custom spec.json for '{}': {}", slug, e),
        )
    })?;
    spec.validate(slug)?;
    Ok(spec)
}

/// Loads `Option<CustomSpec>` for a `PilotKey` (`None` for Builtin, `Some` for Custom).
pub fn load_custom_spec_for_key(
    root: &Path,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
) -> SbResult<Option<CustomSpec>> {
    match key {
        PilotKey::Builtin(_) => Ok(None),
        PilotKey::Custom(slug) => {
            let pdir = resolve_pilot_dir(root, key, pilots_dir)?;
            Ok(Some(load_custom_spec(&pdir, slug)?))
        }
    }
}

/// Loads unified v1 `Spec` for any `PilotKey` (built-in or custom).
pub fn load_spec_for_key(root: &Path, key: &PilotKey, pilots_dir: Option<&Path>) -> SbResult<Spec> {
    match key {
        PilotKey::Builtin(p) => {
            let spec_path = pilot::pilot_dir(root, *p).join("spec.json");
            fsx::check_no_reparse(&spec_path)?;
            pilot::load_spec(root, *p)
        }
        PilotKey::Custom(slug) => {
            let pdir = resolve_pilot_dir(root, key, pilots_dir)?;
            Ok(load_custom_spec(&pdir, slug)?.to_spec())
        }
    }
}

/// Resolves and containment-checks the oracle artifact path strictly inside `pilot_dir`.
pub fn resolve_oracle_path(pilot_dir: &Path, oracle: &OracleConfig) -> SbResult<PathBuf> {
    oracle.validate()?;
    let rel = oracle.rel_path().ok_or_else(|| {
        SbError::new(
            ErrCode::ErrUsage,
            "oracle missing script/wasm relative path",
        )
    })?;
    let segs = validate_relative_pilot_subpath(rel)?;
    let canon_pilot = fsx::canonicalize_no_reparse(pilot_dir)?;
    let mut path = canon_pilot.clone();
    for seg in segs {
        path.push(seg);
        fsx::check_no_reparse(&path)?;
    }
    let canon_oracle = fsx::canonicalize_no_reparse(&path)?;
    if !path_starts_with_os(&canon_oracle, &canon_pilot) || canon_oracle == canon_pilot {
        return Err(SbError::new(
            ErrCode::ErrReparsePoint,
            "oracle path escapes pilot directory",
        ));
    }
    Ok(canon_oracle)
}

/// Reads and SHA-256 verifies the oracle artifact file bytes against `oracle.sha256`.
pub fn verify_oracle_artifact(
    pilot_dir: &Path,
    oracle: &OracleConfig,
) -> Result<(PathBuf, Vec<u8>), OracleError> {
    let path = resolve_oracle_path(pilot_dir, oracle)
        .map_err(|e| OracleError::ContainmentViolation(e.detail))?;
    let cap = match oracle.kind {
        OracleKind::WasmRef => MAX_ORACLE_WASM_BYTES,
        OracleKind::Python | OracleKind::Node => MAX_ORACLE_SCRIPT_BYTES,
    };
    let bytes = fsx::read_file_bounded(&path, cap)
        .map_err(|e| OracleError::ContainmentViolation(e.detail))?;
    let actual_sha = abi::sha256_hex(&bytes);
    if actual_sha != oracle.sha256 {
        return Err(OracleError::HashMismatch {
            expected: oracle.sha256.clone(),
            actual: actual_sha,
        });
    }
    Ok((path, bytes))
}
// END_BLOCK_CUSTOM_SPEC

// START_BLOCK_ORACLE_PROVIDER
/// Infrastructure error returned by custom oracle providers — strictly separate from execution
/// `Outcome` so oracle failures can NEVER match candidate traps ("double-trap PASS"), consume heal
/// attempts, promote counterexamples, or consume hidden vectors (`R-CUSTOM.oracle-error-isolation`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum OracleError {
    OptInRequired(String),
    SameArtifactAsCandidate(String),
    HashMismatch {
        expected: String,
        actual: String,
    },
    ContainmentViolation(String),
    BinaryHijackBlocked(String),
    SpawnFailed(String),
    Timeout {
        timeout_ms: u64,
    },
    NonZeroExit {
        code: Option<i32>,
        stderr_redacted: String,
    },
    BadFraming(String),
    WasmTrap(TrapKind),
    WasmLoadFailed(String),
    OutputLimitExceeded(String),
    Io(String),
}

impl fmt::Display for OracleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OracleError::OptInRequired(m) => write!(f, "opt-in required: {}", m),
            OracleError::SameArtifactAsCandidate(m) => write!(f, "oracle_unavailable: {}", m),
            OracleError::HashMismatch { expected, actual } => write!(
                f,
                "oracle_unavailable: sha256 mismatch (expected {}, actual {})",
                expected, actual
            ),
            OracleError::ContainmentViolation(m) => {
                write!(f, "oracle_unavailable: containment violation: {}", m)
            }
            OracleError::BinaryHijackBlocked(m) => {
                write!(f, "oracle_unavailable: binary hijack blocked: {}", m)
            }
            OracleError::SpawnFailed(m) => write!(f, "oracle_unavailable: spawn failed: {}", m),
            OracleError::Timeout { timeout_ms } => {
                write!(f, "oracle_unavailable: timeout after {} ms", timeout_ms)
            }
            OracleError::NonZeroExit {
                code,
                stderr_redacted,
            } => write!(
                f,
                "oracle_unavailable: exited {:?} ({})",
                code, stderr_redacted
            ),
            OracleError::BadFraming(m) => write!(f, "oracle_unavailable: bad framing: {}", m),
            OracleError::WasmTrap(k) => write!(f, "oracle_unavailable: wasm_ref trapped {:?}", k),
            OracleError::WasmLoadFailed(m) => {
                write!(f, "oracle_unavailable: wasm_ref load failed: {}", m)
            }
            OracleError::OutputLimitExceeded(m) => {
                write!(f, "oracle_unavailable: output limit exceeded: {}", m)
            }
            OracleError::Io(m) => write!(f, "oracle_unavailable: io error: {}", m),
        }
    }
}

impl std::error::Error for OracleError {}

impl From<OracleError> for SbError {
    fn from(err: OracleError) -> Self {
        let code = match &err {
            OracleError::OptInRequired(_) => ErrCode::ErrUsage,
            OracleError::ContainmentViolation(_) | OracleError::BinaryHijackBlocked(_) => {
                ErrCode::ErrReparsePoint
            }
            OracleError::HashMismatch { .. } => ErrCode::ErrTampered,
            _ => ErrCode::ErrOracleMismatch,
        };
        SbError::new(code, err.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OraclePolicy {
    pub allow_external_oracle: bool,
    pub timeout_ms: u64,
}

impl Default for OraclePolicy {
    fn default() -> Self {
        Self {
            allow_external_oracle: false,
            timeout_ms: DEFAULT_ORACLE_TIMEOUT_MS,
        }
    }
}

impl OraclePolicy {
    pub fn new(allow_external_oracle: bool) -> Self {
        Self {
            allow_external_oracle,
            timeout_ms: DEFAULT_ORACLE_TIMEOUT_MS,
        }
    }
}

#[cfg(windows)]
fn path_starts_with_os(child: &Path, ancestor: &Path) -> bool {
    let c = strip_verbatim_prefix(&child.to_string_lossy()).to_ascii_lowercase();
    let a = strip_verbatim_prefix(&ancestor.to_string_lossy()).to_ascii_lowercase();
    let a_trimmed = a.trim_end_matches(['\\', '/']);
    if c == a_trimmed {
        return true;
    }
    if let Some(rest) = c.strip_prefix(a_trimmed) {
        return rest.starts_with('\\') || rest.starts_with('/');
    }
    false
}

#[cfg(not(windows))]
fn path_starts_with_os(child: &Path, ancestor: &Path) -> bool {
    child.starts_with(ancestor)
}

#[cfg(windows)]
fn strip_verbatim_prefix(s: &str) -> &str {
    s.strip_prefix(r"\\?\").unwrap_or(s)
}

fn is_windows_apps_alias(p: &Path) -> bool {
    #[cfg(windows)]
    {
        p.to_string_lossy()
            .to_ascii_lowercase()
            .contains(r"\microsoft\windowsapps\")
    }
    #[cfg(not(windows))]
    {
        let _ = p;
        false
    }
}

/// Resolves an absolute `python` or `node` executable strictly from absolute `PATH` entries
/// BEFORE `env_clear()`, defeating Windows CWD binary hijacking and rejecting binaries located
/// inside any forbidden directory (`--pilots-dir`, pilot dir, `state/`, or current working dir)
/// or backed by a reparse point (SPEC-V2.md §3.1).
pub fn resolve_safe_interpreter(
    kind: OracleKind,
    forbidden_dirs: &[PathBuf],
    path_env: Option<&OsStr>,
) -> Result<PathBuf, OracleError> {
    let exe_names: &[&str] = match kind {
        OracleKind::Python => {
            #[cfg(windows)]
            {
                &["python.exe", "python3.exe"]
            }
            #[cfg(not(windows))]
            {
                &["python3", "python"]
            }
        }
        OracleKind::Node => {
            #[cfg(windows)]
            {
                &["node.exe"]
            }
            #[cfg(not(windows))]
            {
                &["node"]
            }
        }
        OracleKind::WasmRef => {
            return Err(OracleError::SpawnFailed(
                "wasm_ref does not use an external interpreter".into(),
            ));
        }
    };

    let mut norm_forbidden: Vec<PathBuf> = Vec::new();
    let mut push_forbidden = |d: &Path| {
        if let Ok(n) = fsx::lexical_normalize(d) {
            norm_forbidden.push(n);
        }
        if let Ok(c) = fs::canonicalize(d) {
            norm_forbidden.push(c);
        }
    };
    for d in forbidden_dirs {
        push_forbidden(d);
    }
    if let Ok(cwd) = std::env::current_dir() {
        push_forbidden(&cwd);
    }
    if let Ok(abs_tmp) = crate::compiler::abs_temp_dir() {
        push_forbidden(&abs_tmp);
    }
    push_forbidden(&std::env::temp_dir());

    let path_val = match path_env {
        Some(p) => p.to_os_string(),
        None => std::env::var_os("PATH").ok_or_else(|| {
            OracleError::SpawnFailed("PATH environment variable is missing".into())
        })?,
    };

    let mut saw_blocked_reparse: Option<String> = None;

    for raw_dir in std::env::split_paths(&path_val) {
        if raw_dir.as_os_str().is_empty() {
            continue;
        }
        // Reject relative PATH entries (including `.`) if they contain a hijack binary; never search CWD!
        if !raw_dir.is_absolute() {
            for name in exe_names {
                let cand = raw_dir.join(name);
                if fs::symlink_metadata(&cand).is_ok() {
                    return Err(OracleError::BinaryHijackBlocked(format!(
                        "relative PATH entry '{}' resolves interpreter '{}'",
                        raw_dir.display(),
                        name
                    )));
                }
            }
            continue;
        }

        for name in exe_names {
            let cand = raw_dir.join(name);
            let Ok(_meta) = fs::symlink_metadata(&cand) else {
                continue;
            };
            if is_windows_apps_alias(&cand) {
                continue;
            }
            if let Ok(norm_cand) = fsx::lexical_normalize(&cand)
                && norm_forbidden
                    .iter()
                    .any(|forb| path_starts_with_os(&norm_cand, forb))
            {
                return Err(OracleError::BinaryHijackBlocked(format!(
                    "interpreter '{}' lies inside forbidden directory",
                    name
                )));
            }
            // Canonicalize PATH interpreter (allowing OS-managed symlinks like
            // `/usr/bin/python3 -> python3.12` and Homebrew Cellar symlinks) while
            // strictly blocking targets inside any untrusted repo/pilot/state/temp dir.
            match fs::canonicalize(&cand) {
                Ok(canon) => {
                    let Ok(canon_meta) = fs::metadata(&canon) else {
                        continue;
                    };
                    if !canon_meta.is_file() {
                        continue;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if (canon_meta.permissions().mode() & 0o111) == 0 {
                            continue;
                        }
                    }
                    if norm_forbidden
                        .iter()
                        .any(|forb| path_starts_with_os(&canon, forb))
                    {
                        return Err(OracleError::BinaryHijackBlocked(format!(
                            "canonical interpreter '{}' lies inside forbidden directory",
                            name
                        )));
                    }
                    return Ok(canon);
                }
                Err(_) => {
                    saw_blocked_reparse = Some(format!(
                        "interpreter '{}' at PATH entry could not be canonicalized",
                        name
                    ));
                }
            }
        }
    }

    if let Some(msg) = saw_blocked_reparse {
        return Err(OracleError::BinaryHijackBlocked(msg));
    }
    Err(OracleError::SpawnFailed(format!(
        "no safe '{}' interpreter found on PATH",
        kind.as_str()
    )))
}

#[allow(clippy::large_enum_variant)]
enum OracleBackend {
    WasmRef {
        slot: Slot,
        spec: Spec,
    },
    External {
        kind: OracleKind,
        exe_path: PathBuf,
        script_name: String,
        script_bytes: Vec<u8>,
        timeout_ms: u64,
    },
}

pub struct CustomOracle {
    kind: OracleKind,
    sha256: String,
    backend: OracleBackend,
}

impl CustomOracle {
    /// Opens a hardened custom oracle provider (`wasm_ref` zero-trust default or opt-in
    /// contained `python`/`node`). Rejects `wasm_ref` self-oracle matching any SHA in
    /// `forbidden_wasm_shas` (candidate SHA, bank A SHA, bank B SHA).
    pub fn open(
        engine: &Engine,
        pilot_dir: &Path,
        pilots_dir: Option<&Path>,
        state_dir: &Path,
        spec: &CustomSpec,
        policy: OraclePolicy,
        forbidden_wasm_shas: &[&str],
    ) -> Result<CustomOracle, OracleError> {
        let oracle_cfg = spec.oracle.as_ref().ok_or_else(|| {
            OracleError::ContainmentViolation(format!(
                "custom pilot '{}' spec.json has no oracle section",
                spec.name
            ))
        })?;
        oracle_cfg
            .validate()
            .map_err(|e| OracleError::ContainmentViolation(e.detail))?;

        let (oracle_path, bytes) = verify_oracle_artifact(pilot_dir, oracle_cfg)?;

        match oracle_cfg.kind {
            OracleKind::WasmRef => {
                if forbidden_wasm_shas
                    .iter()
                    .any(|&s| !s.is_empty() && s == oracle_cfg.sha256)
                {
                    return Err(OracleError::SameArtifactAsCandidate(
                        "wasm_ref oracle sha256 must differ from candidate and installed banks A/B"
                            .into(),
                    ));
                }
                let slot = Slot::load(engine, &bytes, Some(&oracle_cfg.sha256))
                    .map_err(|e| OracleError::WasmLoadFailed(e.to_string()))?;
                Ok(CustomOracle {
                    kind: OracleKind::WasmRef,
                    sha256: oracle_cfg.sha256.clone(),
                    backend: OracleBackend::WasmRef {
                        slot,
                        spec: spec.to_spec(),
                    },
                })
            }
            OracleKind::Python | OracleKind::Node => {
                if !policy.allow_external_oracle {
                    return Err(OracleError::OptInRequired(format!(
                        "external '{}' oracle requires explicit --allow-external-oracle",
                        oracle_cfg.kind.as_str()
                    )));
                }
                let mut forbidden = vec![pilot_dir.to_path_buf(), state_dir.to_path_buf()];
                if let Some(pd) = pilots_dir {
                    forbidden.push(pd.to_path_buf());
                }
                let exe_path = resolve_safe_interpreter(oracle_cfg.kind, &forbidden, None)?;
                let script_name = oracle_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .filter(|s| fsx::valid_name(s))
                    .map(str::to_string)
                    .unwrap_or_else(|| match oracle_cfg.kind {
                        OracleKind::Python => "oracle.py".to_string(),
                        OracleKind::Node => "oracle.js".to_string(),
                        OracleKind::WasmRef => unreachable!(),
                    });
                Ok(CustomOracle {
                    kind: oracle_cfg.kind,
                    sha256: oracle_cfg.sha256.clone(),
                    backend: OracleBackend::External {
                        kind: oracle_cfg.kind,
                        exe_path,
                        script_name,
                        script_bytes: bytes,
                        timeout_ms: policy.timeout_ms.max(50),
                    },
                })
            }
        }
    }

    pub fn open_for_ctx(
        ctx: &Ctx,
        key: &PilotKey,
        pilots_dir: Option<&Path>,
        spec: &CustomSpec,
        policy: OraclePolicy,
        forbidden_wasm_shas: &[&str],
    ) -> Result<CustomOracle, OracleError> {
        let pdir = resolve_pilot_dir(&ctx.root, key, pilots_dir)
            .map_err(|e| OracleError::ContainmentViolation(e.detail))?;
        Self::open(
            &ctx.engine,
            &pdir,
            pilots_dir,
            &ctx.state,
            spec,
            policy,
            forbidden_wasm_shas,
        )
    }

    pub fn oracle_sha256(&self) -> &str {
        &self.sha256
    }

    pub fn kind(&self) -> OracleKind {
        self.kind
    }

    /// Evaluates a batch of inputs against the oracle. Infrastructure errors (trap, crash,
    /// timeout, invalid framing) ALWAYS return `Err(OracleError)` and NEVER synthesize `Outcome`.
    pub fn try_eval_batch(&mut self, inputs: &[Vec<u8>]) -> Result<Vec<Outcome>, OracleError> {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        match &self.backend {
            OracleBackend::WasmRef { slot, spec } => {
                let mut out = Vec::with_capacity(inputs.len());
                for inp in inputs {
                    let fuel = spec.fuel_budget(inp.len());
                    let (outcome, _) = slot.call_fresh(inp, CallOpts { fuel, canary: true });
                    match outcome {
                        Outcome::Ok(_) | Outcome::SlotErr(_) | Outcome::HostReject(_) => {
                            out.push(outcome)
                        }
                        Outcome::Trap(k) => return Err(OracleError::WasmTrap(k)),
                        Outcome::AbiViolation(m) => return Err(OracleError::WasmLoadFailed(m)),
                    }
                }
                Ok(out)
            }
            OracleBackend::External {
                kind,
                exe_path,
                script_name,
                script_bytes,
                timeout_ms,
            } => run_external_oracle_batch(
                *kind,
                exe_path,
                script_name,
                script_bytes,
                inputs,
                *timeout_ms,
            ),
        }
    }

    pub fn try_eval_one(&mut self, input: &[u8]) -> Result<Outcome, OracleError> {
        let mut res = self.try_eval_batch(&[input.to_vec()])?;
        res.pop()
            .ok_or_else(|| OracleError::BadFraming("oracle returned 0 results for 1 input".into()))
    }
}

struct TempOracleDir {
    path: PathBuf,
    snapshot_path: Option<PathBuf>,
}

impl TempOracleDir {
    fn create() -> Result<Self, OracleError> {
        let pid = std::process::id();
        let rnd = fsx::try_random_u64()
            .map_err(|e| OracleError::Io(format!("failed generating oracle temp nonce: {e}")))?;
        let base_tmp = crate::compiler::abs_temp_dir()
            .map_err(|e| OracleError::Io(format!("failed resolving oracle temp dir: {e}")))?;
        let path = base_tmp.join(format!("sb-oracle-cwd-{}-{:016x}", pid, rnd));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map_err(|e| OracleError::Io(format!("failed creating oracle temp CWD: {}", e)))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(&path)
                .map_err(|e| OracleError::Io(format!("failed creating oracle temp CWD: {}", e)))?;
        }
        Ok(Self {
            path,
            snapshot_path: None,
        })
    }

    fn stage_script(
        &mut self,
        script_name: &str,
        script_bytes: &[u8],
    ) -> Result<PathBuf, OracleError> {
        let snapshot_path = self.path.join(script_name);
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&snapshot_path)
                .map_err(|e| {
                    OracleError::Io(format!("failed creating oracle script snapshot: {}", e))
                })?;
            f.write_all(script_bytes).map_err(|e| {
                OracleError::Io(format!("failed writing oracle script snapshot: {}", e))
            })?;
            f.sync_all().map_err(|e| {
                OracleError::Io(format!("failed syncing oracle script snapshot: {}", e))
            })?;
        }
        self.snapshot_path = Some(snapshot_path.clone());
        if let Ok(meta) = fs::symlink_metadata(&snapshot_path)
            && meta.is_file()
            && !meta.file_type().is_symlink()
        {
            let mut perms = meta.permissions();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(0o400);
            }
            #[cfg(not(unix))]
            {
                perms.set_readonly(true);
            }
            let _ = fs::set_permissions(&snapshot_path, perms);
        }
        Ok(snapshot_path)
    }
}

impl Drop for TempOracleDir {
    fn drop(&mut self) {
        if let Some(ref sp) = self.snapshot_path
            && fsx::check_no_reparse(sp).is_ok()
            && let Ok(meta) = fs::symlink_metadata(sp)
            && meta.is_file()
            && !meta.file_type().is_symlink()
        {
            let mut perms = meta.permissions();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(0o600);
            }
            #[cfg(not(unix))]
            {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
            }
            let _ = fs::set_permissions(sp, perms);
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn read_capped(mut reader: impl Read, cap: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut exceeded = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > cap {
                    let keep = cap.saturating_sub(buf.len());
                    buf.extend_from_slice(&chunk[..keep]);
                    exceeded = true;
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok((buf, exceeded))
}

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

#[cfg(unix)]
struct UnixPgrpGuard {
    pid: u32,
}

#[cfg(unix)]
impl UnixPgrpGuard {
    fn new(pid: u32) -> Self {
        Self { pid }
    }

    fn terminate(&self) {
        kill_process_tree(self.pid);
    }
}

#[cfg(unix)]
impl Drop for UnixPgrpGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn kill_process_tree(pid: u32) {
    #[cfg(windows)]
    {
        let sys_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let taskkill = sys_root.join("System32").join("taskkill.exe");
        let mut cmd = Command::new(taskkill);
        cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.status();
    }
    #[cfg(unix)]
    {
        if let Ok(pgid) = i32::try_from(pid)
            && pgid > 0
        {
            // SIGKILL = 9 across POSIX; negative pgid kills the child's entire process group.
            unsafe {
                let _ = kill(-pgid, 9);
            }
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
    }
}

fn sanitize_stderr_preview(bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let redacted = crate::compiler::redact(&raw);
    let cleaned: String = redacted
        .chars()
        .filter_map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                Some(' ')
            } else if c.is_ascii_control() || c.is_control() {
                None
            } else {
                Some(c)
            }
        })
        .take(400)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "no stderr".to_string()
    } else {
        trimmed.to_string()
    }
}

fn run_external_oracle_batch(
    kind: OracleKind,
    exe_path: &Path,
    script_name: &str,
    script_bytes: &[u8],
    inputs: &[Vec<u8>],
    timeout_ms: u64,
) -> Result<Vec<Outcome>, OracleError> {
    // Handle ABI-oversized inputs locally on host without shipping unbounded buffers to child.
    let mut child_indices = Vec::new();
    let mut results: Vec<Option<Outcome>> = vec![None; inputs.len()];
    for (idx, inp) in inputs.iter().enumerate() {
        if inp.len() > abi::IN_CAP as usize {
            results[idx] = Some(Outcome::HostReject(ErrCode::ErrInputTooLarge));
        } else {
            child_indices.push(idx);
        }
    }
    if child_indices.is_empty() {
        return Ok(results.into_iter().map(|o| o.unwrap()).collect());
    }

    // Encode binary batch stdin: [u32_le count] followed by [u32_le in_len][in_bytes]*.
    let count = u32::try_from(child_indices.len())
        .map_err(|_| OracleError::BadFraming("batch count exceeds u32".into()))?;
    let total_in_bytes: usize = child_indices
        .iter()
        .map(|&i| 4usize + inputs[i].len())
        .sum::<usize>()
        + 4;
    let mut payload = Vec::with_capacity(total_in_bytes);
    payload.extend_from_slice(&count.to_le_bytes());
    for &i in &child_indices {
        let len = inputs[i].len() as u32;
        payload.extend_from_slice(&len.to_le_bytes());
        payload.extend_from_slice(&inputs[i]);
    }

    let mut clean_cwd = TempOracleDir::create()?;
    let snapshot_path = clean_cwd.stage_script(script_name, script_bytes)?;

    let mut cmd = Command::new(exe_path);
    match kind {
        OracleKind::Python => {
            cmd.args(["-I", "-B", "-X", "utf8"]);
        }
        OracleKind::Node => {
            cmd.arg("--no-addons");
        }
        OracleKind::WasmRef => unreachable!(),
    }
    cmd.arg(&snapshot_path)
        .arg("--oracle")
        .current_dir(&clean_cwd.path)
        .env_clear()
        .env("TEMP", &clean_cwd.path)
        .env("TMP", &clean_cwd.path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        if let Some(sr) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", sr);
        }
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.env("TMPDIR", &clean_cwd.path);
        cmd.process_group(0);
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    let mut child = cmd
        .spawn()
        .map_err(|e| OracleError::SpawnFailed(e.to_string()))?;
    let child_pid = child.id();

    // Attach to a KILL_ON_JOB_CLOSE Job Object on Windows (fail closed if assignment fails!)
    // or a Unix process-group guard so descendants are always terminated before `clean_cwd` drops.
    #[cfg(windows)]
    let job_guard = match fsx::WinJobGuard::try_create_and_assign(&child) {
        Ok(g) => g,
        Err(e) => {
            kill_process_tree(child_pid);
            let _ = child.kill();
            let _ = child.wait();
            return Err(OracleError::SpawnFailed(format!(
                "failed assigning oracle child to Windows Job Object: {}",
                e
            )));
        }
    };
    #[cfg(unix)]
    let pgrp_guard = UnixPgrpGuard::new(child_pid);

    let kill_all = |child: &mut std::process::Child| {
        #[cfg(windows)]
        job_guard.terminate();
        #[cfg(unix)]
        pgrp_guard.terminate();
        #[cfg(not(unix))]
        kill_process_tree(child_pid);
        let _ = child.kill();
        let _ = child.wait();
    };

    let mut stdin_pipe = match child.stdin.take() {
        Some(p) => p,
        None => {
            kill_all(&mut child);
            return Err(OracleError::SpawnFailed(
                "failed to capture child stdin".into(),
            ));
        }
    };
    let stdout_pipe = match child.stdout.take() {
        Some(p) => p,
        None => {
            kill_all(&mut child);
            return Err(OracleError::SpawnFailed(
                "failed to capture child stdout".into(),
            ));
        }
    };
    let stderr_pipe = match child.stderr.take() {
        Some(p) => p,
        None => {
            kill_all(&mut child);
            return Err(OracleError::SpawnFailed(
                "failed to capture child stderr".into(),
            ));
        }
    };

    let (writer_tx, writer_rx) = mpsc::sync_channel::<std::io::Result<()>>(1);
    let (stdout_tx, stdout_rx) = mpsc::sync_channel::<std::io::Result<(Vec<u8>, bool)>>(1);
    let (stderr_tx, stderr_rx) = mpsc::sync_channel::<std::io::Result<(Vec<u8>, bool)>>(1);

    thread::spawn(move || {
        let res = stdin_pipe
            .write_all(&payload)
            .and_then(|()| stdin_pipe.flush());
        drop(stdin_pipe);
        let _ = writer_tx.send(res);
    });
    thread::spawn(move || {
        let res = read_capped(stdout_pipe, MAX_ORACLE_STDOUT_BYTES);
        let _ = stdout_tx.send(res);
    });
    thread::spawn(move || {
        let res = read_capped(stderr_pipe, MAX_ORACLE_STDERR_BYTES);
        let _ = stderr_tx.send(res);
    });

    // 1. Bound child exit to the shared deadline.
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    kill_all(&mut child);
                    return Err(OracleError::Timeout { timeout_ms });
                }
                thread::sleep(Duration::from_millis(5).min(deadline - now));
            }
            Err(e) => {
                kill_all(&mut child);
                return Err(OracleError::Io(format!("wait failed: {}", e)));
            }
        }
    };

    // 2. Bound ALL 3 pipe I/O completions (stdout, stderr, stdin writer) to the EXACT same
    //    shared deadline so an orphaned grandchild keeping pipes open can never hang.
    let rem_stdout = deadline.saturating_duration_since(Instant::now());
    let stdout_res = match stdout_rx.recv_timeout(rem_stdout) {
        Ok(v) => v,
        Err(_) => {
            kill_all(&mut child);
            return Err(OracleError::Timeout { timeout_ms });
        }
    };

    let rem_stderr = deadline.saturating_duration_since(Instant::now());
    let stderr_res = match stderr_rx.recv_timeout(rem_stderr) {
        Ok(v) => v,
        Err(_) => {
            kill_all(&mut child);
            return Err(OracleError::Timeout { timeout_ms });
        }
    };

    let rem_writer = deadline.saturating_duration_since(Instant::now());
    let writer_res = match writer_rx.recv_timeout(rem_writer) {
        Ok(v) => v,
        Err(_) => {
            kill_all(&mut child);
            return Err(OracleError::Timeout { timeout_ms });
        }
    };

    if Instant::now() > deadline {
        kill_all(&mut child);
        return Err(OracleError::Timeout { timeout_ms });
    }

    // Explicitly terminate any lingering non-pipe descendant before cleaning temp CWD.
    #[cfg(windows)]
    drop(job_guard);
    #[cfg(unix)]
    drop(pgrp_guard);

    if !status.success() {
        let stderr_bytes = stderr_res.map(|(b, _)| b).unwrap_or_default();
        return Err(OracleError::NonZeroExit {
            code: status.code(),
            stderr_redacted: sanitize_stderr_preview(&stderr_bytes),
        });
    }
    if let Err(e) = writer_res {
        return Err(OracleError::Io(format!("oracle stdin write failed: {}", e)));
    }
    let (stdout_bytes, stdout_exceeded) =
        stdout_res.map_err(|e| OracleError::Io(format!("oracle stdout read failed: {}", e)))?;
    let (_stderr_bytes, _) =
        stderr_res.map_err(|e| OracleError::Io(format!("oracle stderr read failed: {}", e)))?;
    if stdout_exceeded {
        return Err(OracleError::OutputLimitExceeded(format!(
            "oracle stdout exceeded {} bytes",
            MAX_ORACLE_STDOUT_BYTES
        )));
    }

    // Parse exact stdout binary framing: count * ([i32_le ret][if ret >= 0: ret bytes]).
    let mut cursor: usize = 0;
    for &orig_idx in &child_indices {
        if cursor + 4 > stdout_bytes.len() {
            return Err(OracleError::BadFraming(format!(
                "truncated oracle stdout header at item {} (cursor={}, total={})",
                orig_idx,
                cursor,
                stdout_bytes.len()
            )));
        }
        let ret = i32::from_le_bytes(
            stdout_bytes[cursor..cursor + 4]
                .try_into()
                .expect("4 bytes"),
        );
        cursor += 4;
        if ret < 0 {
            results[orig_idx] = Some(Outcome::SlotErr(ret));
        } else {
            let len = ret as u32;
            if len > abi::OUT_CAP {
                return Err(OracleError::BadFraming(format!(
                    "oracle output len {} exceeds OUT_CAP {}",
                    len,
                    abi::OUT_CAP
                )));
            }
            let len_usize = len as usize;
            if cursor + len_usize > stdout_bytes.len() {
                return Err(OracleError::BadFraming(format!(
                    "truncated oracle payload at item {} (need {}, left {})",
                    orig_idx,
                    len_usize,
                    stdout_bytes.len() - cursor
                )));
            }
            results[orig_idx] = Some(Outcome::Ok(
                stdout_bytes[cursor..cursor + len_usize].to_vec(),
            ));
            cursor += len_usize;
        }
    }
    if cursor != stdout_bytes.len() {
        return Err(OracleError::BadFraming(format!(
            "oracle stdout has {} unexpected trailing byte(s)",
            stdout_bytes.len() - cursor
        )));
    }

    Ok(results.into_iter().map(|o| o.unwrap()).collect())
}

/// Unified fallible oracle provider covering both built-in `RustReference` and hardened
/// `CustomOracle` (`wasm_ref` / opt-in `python` / `node`).
#[allow(clippy::large_enum_variant)]
pub enum OracleProvider {
    Builtin(PilotId),
    Custom(CustomOracle),
}

impl OracleProvider {
    pub fn open(
        ctx: &Ctx,
        key: &PilotKey,
        pilots_dir: Option<&Path>,
        policy: OraclePolicy,
        forbidden_wasm_shas: &[&str],
    ) -> Result<OracleProvider, OracleError> {
        match key {
            PilotKey::Builtin(p) => Ok(OracleProvider::Builtin(*p)),
            PilotKey::Custom(slug) => {
                let pdir = resolve_pilot_dir(&ctx.root, key, pilots_dir)
                    .map_err(|e| OracleError::ContainmentViolation(e.detail))?;
                let cspec = load_custom_spec(&pdir, slug)
                    .map_err(|e| OracleError::ContainmentViolation(e.detail))?;
                let oracle = CustomOracle::open(
                    &ctx.engine,
                    &pdir,
                    pilots_dir,
                    &ctx.state,
                    &cspec,
                    policy,
                    forbidden_wasm_shas,
                )?;
                Ok(OracleProvider::Custom(oracle))
            }
        }
    }

    pub fn try_eval_batch(&mut self, inputs: &[Vec<u8>]) -> Result<Vec<Outcome>, OracleError> {
        match self {
            OracleProvider::Builtin(p) => {
                Ok(inputs.iter().map(|inp| reference::eval(*p, inp)).collect())
            }
            OracleProvider::Custom(c) => c.try_eval_batch(inputs),
        }
    }

    pub fn try_eval_one(&mut self, input: &[u8]) -> Result<Outcome, OracleError> {
        match self {
            OracleProvider::Builtin(p) => Ok(reference::eval(*p, input)),
            OracleProvider::Custom(c) => c.try_eval_one(input),
        }
    }

    pub fn artifact_sha256(&self) -> String {
        match self {
            OracleProvider::Builtin(p) => {
                abi::sha256_hex(format!("reference:{}", p.name()).as_bytes())
            }
            OracleProvider::Custom(c) => c.oracle_sha256().to_string(),
        }
    }

    pub fn kind_str(&self) -> &'static str {
        match self {
            OracleProvider::Builtin(_) => "reference",
            OracleProvider::Custom(c) => c.kind().as_str(),
        }
    }
}
// END_BLOCK_ORACLE_PROVIDER

// START_BLOCK_CUSTOM_CORPUS_LAWS_DECODE
#[derive(Clone)]
struct LocalSplitMix64(u64);

impl LocalSplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn usize_below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
}

fn custom_slug_seed(slug: &str, seed: u64) -> u64 {
    let mut h = Sha256::new();
    h.update(b"sb/custom-fuzz/v2\0");
    h.update(slug.as_bytes());
    h.update(seed.to_le_bytes());
    let d = h.finalize();
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

/// Deterministic boundary inputs for any `PilotKey` (built-in delegates unchanged to `pilot`).
pub fn boundary_inputs_for_key(key: &PilotKey, spec: &Spec, input_kind: InputKind) -> Vec<Vec<u8>> {
    match key {
        PilotKey::Builtin(p) => pilot::boundary_inputs(*p),
        PilotKey::Custom(_) => {
            let max_in = (spec.max_in as usize).min(abi::IN_CAP as usize);
            let mut v = vec![
                b"".to_vec(),
                b" ".to_vec(),
                b"0".to_vec(),
                b"a".to_vec(),
                vec![0u8; 1],
                vec![0xFFu8; 1],
                vec![0x00, 0x01, 0x02, 0xFF],
            ];
            if input_kind == InputKind::Utf8 {
                v.push("Привет мир 123".as_bytes().to_vec());
                v.push("\u{200B}\u{00A0}500 г".as_bytes().to_vec());
                // Invalid UTF-8 sequences
                v.push(vec![0x80]);
                v.push(vec![0xC0, 0xAF]);
                v.push(vec![0xED, 0xA0, 0x80]);
                v.push(vec![0xF4, 0x90, 0x80, 0x80]);
                v.push(vec![0xF0, 0x9F, 0x98]);
            }
            if max_in > 1 {
                v.push(vec![b'a'; max_in - 1]);
            }
            v.push(vec![b'a'; max_in]);
            if max_in < abi::IN_CAP as usize {
                v.push(vec![b'a'; max_in + 1]);
            }
            v
        }
    }
}

/// Deterministic seeded fuzz corpus for any `PilotKey` (built-in delegates unchanged to `pilot`;
/// custom uses versioned slug-domain SplitMix64 mixing golden mutations, boundaries, and random data).
pub fn fuzz_inputs_for_key(
    key: &PilotKey,
    spec: &Spec,
    input_kind: InputKind,
    golden_inputs: &[Vec<u8>],
    seed: u64,
    n: u32,
) -> Vec<Vec<u8>> {
    match key {
        PilotKey::Builtin(p) => pilot::fuzz_inputs(*p, seed, n),
        PilotKey::Custom(slug) => {
            let mut rng = LocalSplitMix64::new(custom_slug_seed(slug, seed));
            let max_in = (spec.max_in as usize).min(abi::IN_CAP as usize);
            let mut out = Vec::with_capacity(n as usize);
            let utf8_tokens = [
                " ",
                "0",
                "1",
                "500",
                "999",
                "г",
                "кг",
                "мл",
                "л",
                "шт",
                "₽",
                "Молоко",
                "Сыр",
                "x",
                "×",
                "-",
                "/",
                ".",
                ",",
                "\u{00A0}",
                "\u{200B}",
                "abc",
                "XYZ",
            ];
            for i in 0..n {
                let mut item = if !golden_inputs.is_empty() && i % 3 == 0 {
                    // Mutate a golden input deterministically.
                    let base = &golden_inputs[rng.usize_below(golden_inputs.len())];
                    let mut m = base.clone();
                    if !m.is_empty() {
                        match rng.usize_below(4) {
                            0 => {
                                let pos = rng.usize_below(m.len());
                                m[pos] ^= (1u8 << rng.usize_below(8)).max(1);
                            }
                            1 => {
                                let cut = rng.usize_below(m.len());
                                m.truncate(cut);
                            }
                            2 => {
                                m.push(rng.next_u64() as u8);
                            }
                            _ => {
                                let pos = rng.usize_below(m.len());
                                m.insert(pos, b' ');
                            }
                        }
                    }
                    m
                } else if input_kind == InputKind::Utf8 && i % 5 != 4 {
                    let toks = rng.usize_below(10) + 1;
                    let mut s = String::new();
                    for t in 0..toks {
                        if t > 0 {
                            s.push(' ');
                        }
                        s.push_str(utf8_tokens[rng.usize_below(utf8_tokens.len())]);
                    }
                    let mut b = s.into_bytes();
                    if i % 10 == 7 && !b.is_empty() {
                        b.push(0xFE); // occasional invalid UTF-8
                    }
                    b
                } else {
                    let cap = max_in.clamp(1, 256);
                    let len = rng.usize_below(cap + 1);
                    (0..len).map(|_| rng.next_u64() as u8).collect()
                };
                if item.len() > abi::IN_CAP as usize {
                    item.truncate(abi::IN_CAP as usize);
                }
                out.push(item);
            }
            out
        }
    }
}

/// Deterministic Gate 4 canary samples for any `PilotKey`.
pub fn canary_samples_for_key(
    key: &PilotKey,
    spec: &Spec,
    input_kind: InputKind,
    golden_inputs: &[Vec<u8>],
    seed: u64,
    k: u32,
) -> Vec<Vec<u8>> {
    match key {
        PilotKey::Builtin(p) => pilot::canary_samples(*p, seed, k),
        PilotKey::Custom(_) => fuzz_inputs_for_key(
            key,
            spec,
            input_kind,
            golden_inputs,
            seed ^ 0x4341_4E41_5259_5F31,
            k,
        ),
    }
}

/// Safe non-HTML JSON decoder for any `PilotKey` (built-in delegates unchanged to `pilot::decode`).
pub fn decode_for_key(key: &PilotKey, outcome: &Outcome) -> Value {
    match key {
        PilotKey::Builtin(p) => pilot::decode(*p, outcome),
        PilotKey::Custom(_) => match outcome {
            Outcome::SlotErr(code) => {
                let name = match *code {
                    abi::E_IN_LEN => "SLOT_E_IN_LEN",
                    abi::E_OUT_CAP => "SLOT_E_OUT_CAP",
                    abi::E_INTERNAL => "SLOT_E_INTERNAL",
                    _ => "E_DOMAIN",
                };
                json!({"error_code": code, "error_name": name})
            }
            Outcome::Trap(kind) => json!({"trap": kind}),
            Outcome::AbiViolation(msg) => json!({"abi_violation": msg}),
            Outcome::HostReject(code) => json!({"host_reject": code}),
            Outcome::Ok(bytes) => {
                let mut hex_str = abi::hex(bytes);
                let truncated = hex_str.len() > 512;
                hex_str.truncate(512);
                json!({
                    "len": bytes.len(),
                    "hex": hex_str,
                    "truncated": truncated,
                })
            }
        },
    }
}

pub type CustomLawFailure = (String, Vec<u8>, Outcome, String);

/// Evaluates built-in custom metamorphic/contract laws (`"deterministic"`, `"reject-invalid-utf8"`)
/// for Gate 3b without calling any external oracle.
pub fn check_custom_laws(
    slot: &Slot,
    spec: &Spec,
    laws: &[String],
    seed: u64,
    instances: u32,
) -> Result<BTreeMap<String, u32>, CustomLawFailure> {
    let mut counts = BTreeMap::new();
    let max_in = (spec.max_in as usize).min(abi::IN_CAP as usize).max(1);

    for law in laws {
        match law.as_str() {
            "deterministic" => {
                let mut rng = LocalSplitMix64::new(seed ^ 0x4445_5445_524D_3031);
                for _ in 0..instances {
                    let len = rng.usize_below(max_in.min(128) + 1);
                    let inp: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
                    let fuel = spec.fuel_budget(inp.len());
                    let (o1, _) = slot.call_fresh(&inp, CallOpts { fuel, canary: true });
                    let (o2, _) = slot.call_fresh(&inp, CallOpts { fuel, canary: true });
                    if o1 != o2 {
                        return Err((
                            law.clone(),
                            inp,
                            o2,
                            format!(
                                "non-deterministic output across two fresh F calls: first={:?}",
                                o1
                            ),
                        ));
                    }
                }
                counts.insert(law.clone(), instances);
            }
            "reject-invalid-utf8" => {
                let bad_seqs: [&[u8]; 6] = [
                    &[0x80],
                    &[0xFF],
                    &[0xC0, 0xAF],
                    &[0xED, 0xA0, 0x80],
                    &[0xF4, 0x90, 0x80, 0x80],
                    &[0xF0, 0x9F, 0x98],
                ];
                let mut rng = LocalSplitMix64::new(seed ^ 0x5554_4638_4241_4431);
                for i in 0..instances {
                    let bad = bad_seqs[(i as usize) % bad_seqs.len()];
                    let prefix_len = rng.usize_below(max_in.saturating_sub(bad.len()).min(32) + 1);
                    let mut inp = vec![b'a'; prefix_len];
                    inp.extend_from_slice(bad);
                    if inp.len() > max_in {
                        inp.truncate(max_in);
                    }
                    let fuel = spec.fuel_budget(inp.len());
                    let (out, _) = slot.call_fresh(&inp, CallOpts { fuel, canary: true });
                    match out {
                        Outcome::SlotErr(c) if c < 0 && spec.error_codes.contains(&c) => {}
                        other => {
                            return Err((
                                law.clone(),
                                inp,
                                other,
                                "invalid UTF-8 input must return a declared negative domain error code"
                                    .to_string(),
                            ));
                        }
                    }
                }
                counts.insert(law.clone(), instances);
            }
            other => {
                return Err((
                    other.to_string(),
                    Vec::new(),
                    Outcome::AbiViolation("unknown_law".into()),
                    format!("unsupported custom law '{}'", other),
                ));
            }
        }
    }
    Ok(counts)
}
// END_BLOCK_CUSTOM_CORPUS_LAWS_DECODE

// START_BLOCK_SCAFFOLD
#[derive(Debug, Clone)]
pub struct ScaffoldOpts {
    pub slug: String,
    pub dir: PathBuf,
    pub input_kind: InputKind,
    pub in_repo: bool,
    pub repo_root: PathBuf,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScaffoldReport {
    pub slug: String,
    pub dir: PathBuf,
    pub files: Vec<String>,
    pub oracle_sha256: String,
}

/// Scaffolds a working declarative custom pilot (`specbank new <slug> --dir <dir>`).
/// Refuses writing into `<repo_root>/pilots` unless `opts.in_repo == true`, refuses overwriting
/// existing directories, and publishes via atomic staging dir rename.
pub fn scaffold_pilot(opts: &ScaffoldOpts) -> SbResult<ScaffoldReport> {
    PilotKey::validate_custom_slug(&opts.slug)?;
    fsx::validate_user_path(&opts.dir)?;
    fsx::check_no_reparse(&opts.dir)?;

    let norm_dir = fsx::lexical_normalize(&opts.dir)?;
    let repo_pilots = fsx::lexical_normalize(&opts.repo_root.join("pilots"))?;
    let hits_repo_pilots = path_starts_with_os(&norm_dir, &repo_pilots)
        || (opts.dir.exists()
            && opts.repo_root.join("pilots").exists()
            && fsx::canonicalize_no_reparse(&opts.dir)
                .ok()
                .zip(fsx::canonicalize_no_reparse(&opts.repo_root.join("pilots")).ok())
                .is_some_and(|(d, rp)| path_starts_with_os(&d, &rp)));

    if hits_repo_pilots && !opts.in_repo {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            "refusing to scaffold custom pilot into repo pilots/ directory without --in-repo",
        ));
    }

    fsx::ensure_dir_no_reparse(&opts.dir)?;
    let base_canon = fsx::canonicalize_no_reparse(&opts.dir)?;
    let final_dir = base_canon.join(&opts.slug);
    fsx::check_no_reparse(&final_dir)?;
    if final_dir.exists() {
        return Err(SbError::new(
            ErrCode::ErrStateExists,
            format!(
                "custom pilot directory already exists: {}",
                final_dir.display()
            ),
        ));
    }

    let pid = std::process::id();
    let rnd = fsx::try_random_u64()?;
    let stage_name = format!("sb-new-{}-{}-{:016x}", opts.slug, pid, rnd);
    let stage_dir = base_canon.join(&stage_name);
    fs::create_dir(&stage_dir)?;

    let build_res = (|| -> SbResult<(Vec<String>, String)> {
        fsx::ensure_dir_no_reparse(&stage_dir.join("hidden"))?;
        fsx::ensure_dir_no_reparse(&stage_dir.join("mutants"))?;
        fsx::ensure_dir_no_reparse(&stage_dir.join("bench"))?;

        let (
            ref_py,
            slot_c,
            faulty_c,
            mutant_c,
            golden_jsonl,
            hidden_jsonl,
            spec_md,
            laws,
            err_codes,
        ) = match opts.input_kind {
            InputKind::Bytes => scaffold_bytes_templates(&opts.slug),
            InputKind::Utf8 => scaffold_utf8_templates(&opts.slug),
        };

        let oracle_sha256 = abi::sha256_hex(ref_py.as_bytes());
        let spec_json = serde_json::to_string_pretty(&json!({
            "name": opts.slug,
            "lang": "c99",
            "abi": abi::ABI_VERSION,
            "caps": abi::CAPS_V1,
            "max_in": 4096,
            "fuel_base": 50000,
            "fuel_per_byte": 200,
            "canary_k": 64,
            "fuzz_n": 1000,
            "error_codes": err_codes,
            "out_kind": if opts.input_kind == InputKind::Utf8 { "utf8_stats8" } else { "sum_u32le" },
            "input_kind": opts.input_kind,
            "oracle": {
                "kind": "python",
                "script": "bench/ref.py",
                "sha256": oracle_sha256,
            },
            "laws": laws,
        }))
        .map_err(|e| SbError::new(ErrCode::ErrIo, format!("serialize spec.json: {}", e)))?
            + "\n";

        let files_data: [(&str, String); 8] = [
            ("spec.json", spec_json),
            ("SPEC.md", spec_md),
            ("slot.c", slot_c),
            ("faulty.c", faulty_c),
            ("golden.jsonl", golden_jsonl),
            ("hidden/witness_hidden.jsonl", hidden_jsonl),
            ("mutants/m1.c", mutant_c),
            ("bench/ref.py", ref_py),
        ];

        let mut written = Vec::with_capacity(files_data.len());
        for (rel, content) in files_data {
            let p = stage_dir.join(rel);
            fsx::atomic_write(&p, content.as_bytes())?;
            written.push(rel.to_string());
        }

        // Validate the freshly generated spec.json strictly before publishing.
        let _ = load_custom_spec(&stage_dir, &opts.slug)?;
        Ok((written, oracle_sha256))
    })();

    let (files, oracle_sha256) = match build_res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(e);
        }
    };

    // Publish atomically without overwriting an existing directory.
    if final_dir.exists() {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(SbError::new(
            ErrCode::ErrStateExists,
            format!(
                "custom pilot directory already exists: {}",
                final_dir.display()
            ),
        ));
    }
    if let Err(e) = fs::rename(&stage_dir, &final_dir) {
        let _ = fs::remove_dir_all(&stage_dir);
        if final_dir.exists() {
            return Err(SbError::new(
                ErrCode::ErrStateExists,
                format!(
                    "custom pilot directory already exists: {}",
                    final_dir.display()
                ),
            ));
        }
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!(
                "failed publishing scaffold dir {}: {}",
                final_dir.display(),
                e
            ),
        ));
    }

    Ok(ScaffoldReport {
        slug: opts.slug.clone(),
        dir: final_dir,
        files,
        oracle_sha256,
    })
}

#[allow(clippy::type_complexity)]
fn scaffold_bytes_templates(
    slug: &str,
) -> (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Vec<&'static str>,
    Vec<i32>,
) {
    let ref_py = r#"import json
import struct
import sys
import time

MAX_IN = 4096


def eval_one(data: bytes) -> tuple[int, bytes]:
    if len(data) > MAX_IN:
        return (-5, b"")
    total = sum(data) & 0xFFFFFFFF
    return (4, struct.pack("<I", total))


def run_oracle() -> None:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    hdr = stdin.read(4)
    if len(hdr) != 4:
        sys.exit(2)
    (count,) = struct.unpack("<I", hdr)
    out_chunks = []
    for _ in range(count):
        lh = stdin.read(4)
        if len(lh) != 4:
            sys.exit(2)
        (n,) = struct.unpack("<I", lh)
        data = stdin.read(n)
        if len(data) != n:
            sys.exit(2)
        ret, payload = eval_one(data)
        out_chunks.append(struct.pack("<i", ret))
        if ret >= 0:
            out_chunks.append(payload)
    stdout.write(b"".join(out_chunks))
    stdout.flush()


def main() -> None:
    args = sys.argv[1:]
    if "--oracle" in args:
        run_oracle()
        return
    if "--golden" in args:
        samples = [b"", b"A", b"abc", bytes([255, 255]), b"x" * 4097]
        for idx, s in enumerate(samples, 1):
            ret, out = eval_one(s)
            print(json.dumps({"id": f"G-{idx:03d}", "in_hex": s.hex(), "ret": ret, "out_hex": out.hex()}))
        return
    if "--bench" in args:
        payload = b"specbank" * 128
        t0 = time.perf_counter()
        for _ in range(1000):
            eval_one(payload)
        dt = time.perf_counter() - t0
        print(json.dumps({"iters": 1000, "elapsed_s": dt}))
        return
    sys.exit(1)


if __name__ == "__main__":
    main()
"#
    .to_string();

    let slot_c = r#"#include "slot_abi.h"

static void slot_reset_impl(void) {
}

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    if (n > 4096u) return -5;
    if (cap < 4u) return SLOT_E_OUT_CAP;
    u32 sum = 0;
    for (u32 i = 0; i < n; i++) {
        sum += (u32)in[i];
    }
    sb_put_le32(out, sum);
    return 4;
}

SLOT_DEFINE()
"#
    .to_string();

    let faulty_c = r#"#include "slot_abi.h"

static void slot_reset_impl(void) {
}

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    if (n > 4096u) return -5;
    if (cap < 4u) return SLOT_E_OUT_CAP;
    /* Deliberate starter bug: skips last byte when n > 0 */
    u32 sum = 0;
    u32 limit = n > 0u ? n - 1u : 0u;
    for (u32 i = 0; i < limit; i++) {
        sum += (u32)in[i];
    }
    sb_put_le32(out, sum);
    return 4;
}

SLOT_DEFINE()
"#
    .to_string();

    let mutant_c = r#"#include "slot_abi.h"

static void slot_reset_impl(void) {
}

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    if (cap < 4u) return SLOT_E_OUT_CAP;
    /* Mutant: forgets max_in = 4096 domain check */
    u32 sum = 0;
    for (u32 i = 0; i < n; i++) {
        sum += (u32)in[i];
    }
    sb_put_le32(out, sum);
    return 4;
}

SLOT_DEFINE()
"#
    .to_string();

    let over_hex = "78".repeat(4097);
    let golden_jsonl = format!(
        concat!(
            "{{\"id\":\"G-001\",\"in_hex\":\"\",\"ret\":4,\"out_hex\":\"00000000\"}}\n",
            "{{\"id\":\"G-002\",\"in_hex\":\"41\",\"ret\":4,\"out_hex\":\"41000000\"}}\n",
            "{{\"id\":\"G-003\",\"in_hex\":\"616263\",\"ret\":4,\"out_hex\":\"26010000\"}}\n",
            "{{\"id\":\"G-004\",\"in_hex\":\"ffff\",\"ret\":4,\"out_hex\":\"fe010000\"}}\n",
            "{{\"id\":\"G-005\",\"in_hex\":\"{}\",\"ret\":-5}}\n"
        ),
        over_hex
    );

    let hidden_jsonl = concat!(
        "{\"id\":\"W-001\",\"encoding\":\"hex\",\"in\":\"01020304\",\"repeat\":null,\"expect_ret\":4}\n",
        "{\"id\":\"W-002\",\"encoding\":\"repeat\",\"in\":\"\",\"repeat\":{\"pattern_hex\":\"ff\",\"count\":4097},\"expect_ret\":-5}\n"
    )
    .to_string();

    let spec_md = format!(
        "# Custom Pilot `{slug}`\n\n## Contract\n- Input: raw bytes, `max_in = 4096` (`> 4096` returns `-5`).\n- Output: 4-byte little-endian `u32` sum of input octets modulo 2^32.\n"
    );

    (
        ref_py,
        slot_c,
        faulty_c,
        mutant_c,
        golden_jsonl,
        hidden_jsonl,
        spec_md,
        vec!["deterministic"],
        vec![-5],
    )
}

#[allow(clippy::type_complexity)]
fn scaffold_utf8_templates(
    slug: &str,
) -> (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Vec<&'static str>,
    Vec<i32>,
) {
    let ref_py = r#"import json
import struct
import sys
import time

MAX_IN = 4096


def eval_one(data: bytes) -> tuple[int, bytes]:
    if len(data) > MAX_IN:
        return (-5, b"")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return (-4, b"")
    return (8, struct.pack("<II", len(data), len(text)))


def run_oracle() -> None:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    hdr = stdin.read(4)
    if len(hdr) != 4:
        sys.exit(2)
    (count,) = struct.unpack("<I", hdr)
    out_chunks = []
    for _ in range(count):
        lh = stdin.read(4)
        if len(lh) != 4:
            sys.exit(2)
        (n,) = struct.unpack("<I", lh)
        data = stdin.read(n)
        if len(data) != n:
            sys.exit(2)
        ret, payload = eval_one(data)
        out_chunks.append(struct.pack("<i", ret))
        if ret >= 0:
            out_chunks.append(payload)
    stdout.write(b"".join(out_chunks))
    stdout.flush()


def main() -> None:
    args = sys.argv[1:]
    if "--oracle" in args:
        run_oracle()
        return
    if "--golden" in args:
        samples = [b"", b"hello", "Привет".encode("utf-8"), b"\xff\xfe", b"a" * 4097]
        for idx, s in enumerate(samples, 1):
            ret, out = eval_one(s)
            print(json.dumps({"id": f"G-{idx:03d}", "in_hex": s.hex(), "ret": ret, "out_hex": out.hex()}))
        return
    if "--bench" in args:
        payload = "Привет SpecBank ".encode("utf-8") * 32
        t0 = time.perf_counter()
        for _ in range(1000):
            eval_one(payload)
        dt = time.perf_counter() - t0
        print(json.dumps({"iters": 1000, "elapsed_s": dt}))
        return
    sys.exit(1)


if __name__ == "__main__":
    main()
"#
    .to_string();

    let slot_c = r#"#include "slot_abi.h"

static void slot_reset_impl(void) {
}

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    if (n > 4096u) return -5;
    if (cap < 8u) return SLOT_E_OUT_CAP;
    u32 i = 0;
    u32 chars = 0;
    while (i < n) {
        u8 b0 = in[i];
        if (b0 < 0x80u) {
            i += 1u;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1u >= n || (in[i + 1u] & 0xC0u) != 0x80u) return -4;
            i += 2u;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2u >= n) return -4;
            u8 b1 = in[i + 1u], b2 = in[i + 2u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return -4;
            if (b0 == 0xE0u && b1 < 0xA0u) return -4;
            if (b0 == 0xEDu && b1 >= 0xA0u) return -4;
            i += 3u;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3u >= n) return -4;
            u8 b1 = in[i + 1u], b2 = in[i + 2u], b3 = in[i + 3u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return -4;
            if (b0 == 0xF0u && b1 < 0x90u) return -4;
            if (b0 == 0xF4u && b1 >= 0x90u) return -4;
            i += 4u;
        } else {
            return -4;
        }
        chars += 1u;
    }
    sb_put_le32(out, n);
    sb_put_le32(out + 4, chars);
    return 8;
}

SLOT_DEFINE()
"#
    .to_string();

    let faulty_c = r#"#include "slot_abi.h"

static void slot_reset_impl(void) {
}

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    (void)in;
    if (n > 4096u) return -5;
    if (cap < 8u) return SLOT_E_OUT_CAP;
    /* Deliberate starter bug: treats bytes as chars without UTF-8 validation */
    sb_put_le32(out, n);
    sb_put_le32(out + 4, n);
    return 8;
}

SLOT_DEFINE()
"#
    .to_string();

    let mutant_c = faulty_c.clone();

    let over_hex = "61".repeat(4097);
    let golden_jsonl = format!(
        concat!(
            "{{\"id\":\"G-001\",\"in_utf8\":\"\",\"ret\":8,\"out_hex\":\"0000000000000000\"}}\n",
            "{{\"id\":\"G-002\",\"in_utf8\":\"hello\",\"ret\":8,\"out_hex\":\"0500000005000000\"}}\n",
            "{{\"id\":\"G-003\",\"in_utf8\":\"Привет\",\"ret\":8,\"out_hex\":\"0c00000006000000\"}}\n",
            "{{\"id\":\"G-004\",\"in_hex\":\"fffe\",\"ret\":-4}}\n",
            "{{\"id\":\"G-005\",\"in_hex\":\"{}\",\"ret\":-5}}\n"
        ),
        over_hex
    );

    let hidden_jsonl = concat!(
        "{\"id\":\"W-001\",\"encoding\":\"utf8\",\"in\":\"SpecBank Тест\",\"repeat\":null,\"expect_ret\":8}\n",
        "{\"id\":\"W-002\",\"encoding\":\"hex\",\"in\":\"eda080\",\"repeat\":null,\"expect_ret\":-4}\n"
    )
    .to_string();

    let spec_md = format!(
        "# Custom Pilot `{slug}`\n\n## Contract\n- Input: valid UTF-8, `max_in = 4096` (invalid UTF-8 -> `-4`, `> 4096` -> `-5`).\n- Output: 8 bytes (`u32_le byte_len`, `u32_le scalar_count`).\n"
    );

    (
        ref_py,
        slot_c,
        faulty_c,
        mutant_c,
        golden_jsonl,
        hidden_jsonl,
        spec_md,
        vec!["deterministic", "reject-invalid-utf8"],
        vec![-4, -5],
    )
}
// END_BLOCK_SCAFFOLD
