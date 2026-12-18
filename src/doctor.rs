// START_MODULE_CONTRACT
// Module: M-DOCTOR
// Purpose: DOCTOR-facing protocol of SPEC.md §3.3 / §5.4 / §5.5 / §5.9:
//   `stage` builds the allowlisted incident pack (exactly 8 files) behind a fail-closed secret
//   scrubber + hidden-witness firewall; `parse_dot_reply` strictly parses a Dot reply;
//   `heal` runs CAS -> lint/compile -> cycle/quarantine -> G0..G3 -> promote -> G4 under the lock.
// Invariants (SPEC §9 ids):
//   - R-SEC-ROLES.doctor-one-file: only the bytes between the candidate markers are used.
//   - R-SEC-ROLES.binding-cas / .attempts-3: (spec_sha256, base_gen, base_wasm_sha256, attempt)
//     must equal head (ERR_STALE_INCIDENT / ERR_ATTEMPTS_EXHAUSTED); the full binding must equal the
//     current incident binding (ERR_BINDING_MISMATCH). An attempt is consumed only at G1+.
//   - R-SEC-ROLES.cycle-quarantine: tried SHA (or the base itself) -> ERR_CONVERGENCE_CYCLE,
//     quarantined SHA -> ERR_QUARANTINED; neither consumes an attempt.
//   - R-SEC-ROLES.hidden-never-staged / .scrub-fail-closed: the pack is built from an explicit
//     allowlist; scrub() runs on the FINAL bytes; any secret -> ERR_SECRET_LEAK, any hidden
//     witness needle -> ERR_WITNESS_LEAK; nothing is written when the scrub fails.
//   - R-SEC-ROLES.witness-summary-only: packs carry only public vectors + one promoted vector.
//   - Dot reply: final non-empty line == `<!-- END_OF_REPORT -->` outside any fence, exactly one
//     json block + one c/UNSAT/SPEC_CONFLICT block, ≤5 prose lines, nothing else.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// TEMPLATE, SENTINEL, BEGIN_MARK, END_MARK, PACK_FILES   constants
// Candidate, parse_dot_reply, parse_reply_full, Parsed, ReplyBody   Dot reply parser (§5.5, SB-P1-5)
// reject_duplicate_json_keys                            raw JSON duplicate-key validator (v2)
// scrub, rewrite_home, find_secret, witness_needles     fail-closed scrubber + firewall (§3.3.7-8)
// current_binding, current_binding_for_head, incident_id_for, binding_for_src, recover_active_incident_from_ledger   binding & pointer recovery helpers (A-S-01)
// render_prompt, stage, stage_locked                    incident pack (§5.4) + pre-lock retry prep (A-S-04)
// G4RecoveryRequired, g4_recovery_required, check_g4_commit_error   post-swap G4 recovery guard (A-S-02)
// heal, heal_locked, save_unsat_locked, heal_from_dot, restage_after, restage_after_locked   heal flow (§5.9)
// *_for_key / *_for_key_locked / *_with_head            v2 PilotKey wrappers/cores (OracleError-isolated, lock-pinned head A-S-03)
// END_MODULE_MAP

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};

use crate::bank::{Bank, BankCore, BankPos, Ctx, KeyHead};
use crate::custom::{self, OraclePolicy, PilotKey};
use crate::error::{ErrCode, SbError, SbResult};
use crate::fsx::PilotLockRef;
use crate::oracle::{self, Failure, KeyReceiptCtx, ReceiptCtx, WasmSlotF};
use crate::pilot::{self, PilotId, Vector};
use crate::schema::{
    AbiConstraints, ActiveIncident, Actor, Binding, FailingExample, FailureEvidence, FileEntry,
    GateMarks, INCIDENT_SCHEMA, Incident, MAX_ATTEMPTS, ManifestEntry, RECEIPT_SCHEMA, Receipt,
    ReceiptBinding, RegressionDelta, SecretScrub, Verdict, WitnessSummary,
};

pub const TEMPLATE: &str = include_str!("../templates/prompt-doctor.md");
pub const SENTINEL: &str = "<!-- END_OF_REPORT -->";
pub const BEGIN_MARK: &str = "/* SPECBANK_CANDIDATE_BEGIN */";
pub const END_MARK: &str = "/* SPECBANK_CANDIDATE_END */";
/// The pack allowlist (§5.4): exactly these files, never a glob.
pub const PACK_FILES: [&str; 8] = [
    "incident.json",
    "prompt-doctor.md",
    "slot_abi.h",
    "active_slot.c",
    "pilot_spec.md",
    "public_vectors.jsonl",
    "pack-1.txt",
    "manifest.json",
];
const MAX_REPLY_BYTES: usize = 1 << 20;
const MAX_PROSE_LINES: usize = 5;
pub const MAX_RETRY_RECEIPT_BYTES: u64 = 1024 * 1024;

// START_BLOCK_DOT_REPLY
pub struct Candidate {
    pub src: Vec<u8>,
    pub binding: Binding,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ReplyBody {
    Candidate(Vec<u8>),
    /// Full UNSAT / SPEC_CONFLICT block text.
    Unsat(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    pub binding: Binding,
    pub root_cause: Vec<String>,
    pub body: ReplyBody,
}

fn malformed(d: impl Into<String>) -> SbError {
    SbError::new(ErrCode::ErrDotReplyMalformed, d)
}

fn is_citation(s: &str) -> bool {
    // "<file>:<line>" or "<file>:<line>-<line>" prefix, file without whitespace,
    // with canonical positive 1-based line numbers (`start >= 1`, `start <= end`).
    let mut parts = s.splitn(3, ':');
    let file = parts.next().unwrap_or("");
    let line = parts.next().unwrap_or("").trim_end();
    let parse_pos = |x: &str| -> Option<u32> {
        if x.is_empty() || x.starts_with('0') || !x.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        x.parse::<u32>().ok().filter(|&v| v >= 1)
    };
    let line_ok = match line.split_once('-') {
        Some((a, b)) => matches!((parse_pos(a), parse_pos(b)), (Some(s), Some(e)) if s <= e),
        None => parse_pos(line).is_some(),
    };
    !file.is_empty() && !file.chars().any(char::is_whitespace) && line_ok
}

fn count_occ(hay: &str, needle: &str) -> usize {
    hay.matches(needle).count()
}

struct NoDupJson;

impl<'de> DeserializeSeed<'de> for NoDupJson {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(NoDupVisitor)
    }
}

struct NoDupVisitor;

impl<'de> Visitor<'de> for NoDupVisitor {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a valid JSON value without duplicate object keys")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_string<E>(self, _: String) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        NoDupJson.deserialize(d)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(NoDupJson)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = HashSet::new();
        while let Some(k) = map.next_key::<String>()? {
            if !seen.insert(k.clone()) {
                return Err(de::Error::custom(format!("duplicate JSON key {k:?}")));
            }
            map.next_value_seed(NoDupJson)?;
        }
        Ok(())
    }
}

/// Validates raw JSON text and fails closed on ANY duplicate object key at any nesting level
/// (including Unicode-escaped aliases like `\u0062inding` vs `binding`), before `serde_json::Value`
/// can silently overwrite earlier keys (SPEC-V2.md Binding Security Tightening #2).
pub fn reject_duplicate_json_keys(raw: &str) -> SbResult<()> {
    let mut de = serde_json::Deserializer::from_str(raw);
    NoDupJson
        .deserialize(&mut de)
        .map_err(|e| malformed(format!("json block: {e}")))?;
    de.end()
        .map_err(|e| malformed(format!("json block: {e}")))?;
    Ok(())
}

fn validate_binding_fields(b: &Binding) -> SbResult<()> {
    for (field, val) in [
        ("spec_sha256", b.spec_sha256.as_str()),
        ("abi_h_sha256", b.abi_h_sha256.as_str()),
        ("base_wasm_sha256", b.base_wasm_sha256.as_str()),
        ("base_source_sha256", b.base_source_sha256.as_str()),
    ] {
        if !crate::fsx::is_valid_sha256_hex(val) {
            return Err(malformed(format!(
                "binding.{field} must be a 64-character lowercase hex SHA-256"
            )));
        }
    }
    if b.base_bank != "A" && b.base_bank != "B" {
        return Err(malformed(format!(
            "binding.base_bank must be \"A\" or \"B\", got {:?}",
            b.base_bank
        )));
    }
    if b.base_gen == 0 {
        return Err(malformed("binding.base_gen must be >= 1"));
    }
    if b.attempt == 0 {
        return Err(malformed("binding.attempt must be >= 1"));
    }
    if b.max_attempts == 0 {
        return Err(malformed("binding.max_attempts must be >= 1"));
    }
    Ok(())
}

/// Strict canonical `heal-v2` / §5.5 parser returning the binding and either the candidate bytes
/// or the negative (`UNSAT` / `SPEC_CONFLICT`) text (SB-P1-5).
pub fn parse_reply_full(reply: &str) -> SbResult<Parsed> {
    if reply.len() > MAX_REPLY_BYTES {
        return Err(malformed("reply larger than 1 MiB"));
    }
    if reply.contains('\0') {
        return Err(malformed("NUL byte forbidden in reply"));
    }
    if reply.starts_with('\u{feff}') {
        return Err(malformed("UTF-8 BOM forbidden in canonical reply"));
    }
    if reply.contains('\r') {
        return Err(malformed(
            "CR / CRLF line endings forbidden in canonical reply (LF-only required)",
        ));
    }

    // Require single literal `<!-- END_OF_REPORT -->` on the final line plus 0 or 1 trailing LF.
    let without_trailing_lf = reply.strip_suffix('\n').unwrap_or(reply);
    let before_sentinel = match without_trailing_lf.strip_suffix(SENTINEL) {
        Some("") => "",
        Some(prefix) => match prefix.strip_suffix('\n') {
            Some(p) => p,
            None => {
                return Err(malformed(
                    "final line must be the standalone literal END_OF_REPORT sentinel",
                ));
            }
        },
        None => {
            return Err(malformed(
                "reply must end with literal <!-- END_OF_REPORT --> followed by 0 or 1 LF",
            ));
        }
    };

    struct Block {
        info: String,
        content: Vec<String>,
    }
    let mut blocks: Vec<Block> = Vec::new();
    let mut open: Option<Block> = None;
    let mut prose_before = 0usize;
    let mut stray_after = 0usize;
    let mut blocked: Option<String> = None;

    if !before_sentinel.is_empty() {
        for l in before_sentinel.split('\n') {
            match open.as_mut() {
                None => {
                    let ts = l.trim_start();
                    if ts.starts_with("~~~") {
                        return Err(malformed("tilde code fences are forbidden"));
                    }
                    if let Some(stripped) = l.strip_prefix("```") {
                        if stripped.starts_with('`') {
                            return Err(malformed("fence with more than three backticks"));
                        }
                        if stripped.chars().any(char::is_whitespace) {
                            return Err(malformed(
                                "code fence tag must not contain whitespace or extra tokens",
                            ));
                        }
                        open = Some(Block {
                            info: stripped.to_string(),
                            content: Vec::new(),
                        });
                    } else if ts.starts_with("```") {
                        return Err(malformed("indented code fences are forbidden"));
                    } else if l.trim() == SENTINEL {
                        return Err(malformed("duplicate END_OF_REPORT sentinel"));
                    } else if !ts.is_empty() {
                        if ts.starts_with("BLOCKED") {
                            blocked = Some(ts.trim_end().to_string());
                        }
                        if blocks.is_empty() {
                            prose_before += 1;
                        } else {
                            stray_after += 1;
                        }
                    }
                }
                Some(b) => {
                    if l == "```" {
                        blocks.push(open.take().expect("open block"));
                    } else if l.trim() == "```" {
                        return Err(malformed(
                            "closing code fence must be literal ``` without surrounding whitespace",
                        ));
                    } else {
                        b.content.push(l.to_string());
                    }
                }
            }
        }
    }
    if open.is_some() {
        return Err(malformed(
            "unterminated code fence: the sentinel must be outside every fence",
        ));
    }
    if let Some(b) = blocked
        && blocks.is_empty()
    {
        return Err(malformed(format!(
            "DOCTOR reported {}",
            oracle::truncate_chars(&b, 160)
        )));
    }
    if prose_before > MAX_PROSE_LINES {
        return Err(malformed(format!(
            "{prose_before} prose lines before the json block (max {MAX_PROSE_LINES})"
        )));
    }
    if stray_after > 0 {
        return Err(malformed(
            "text outside the two fenced blocks after the status lines",
        ));
    }
    if blocks.len() != 2 {
        return Err(malformed(format!(
            "expected exactly 2 fenced blocks (json + c|UNSAT|SPEC_CONFLICT), found {}",
            blocks.len()
        )));
    }

    // Block 1: exact ```json block with ONLY {"binding": {...}, "root_cause": [...]}
    if blocks[0].info != "json" {
        return Err(malformed("first fenced block must be ```json"));
    }
    let json_raw = blocks[0].content.join("\n");
    reject_duplicate_json_keys(&json_raw)?;
    let v: Value =
        serde_json::from_str(&json_raw).map_err(|e| malformed(format!("json block: {e}")))?;
    let obj = v
        .as_object()
        .ok_or_else(|| malformed("json block is not an object"))?;
    if let Some(k) = obj.keys().find(|k| *k != "binding" && *k != "root_cause") {
        return Err(malformed(format!("unexpected key {k:?} in json block")));
    }
    let binding: Binding = serde_json::from_value(
        obj.get("binding")
            .cloned()
            .ok_or_else(|| malformed("json block lacks binding"))?,
    )
    .map_err(|e| malformed(format!("binding echo: {e}")))?;
    validate_binding_fields(&binding)?;
    let root_cause: Vec<String> = match obj.get("root_cause") {
        None => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(|s| s.to_string())
                    .ok_or_else(|| malformed("root_cause entries must be strings"))
            })
            .collect::<SbResult<_>>()?,
        Some(_) => return Err(malformed("root_cause must be an array")),
    };

    // Block 2: strict mutually-exclusive dispatch by fence info tag (SB-P1-5).
    let b2 = &blocks[1];
    let body = match b2.info.as_str() {
        "c" => {
            // ONLY candidate path; ```c\nUNSAT MUST fail with ErrDotReplyMalformed!
            let mut code = b2.content.join("\n");
            code.push('\n');
            if count_occ(&code, BEGIN_MARK) != 1 || count_occ(&code, END_MARK) != 1 {
                return Err(malformed(
                    "c block must contain exactly one SPECBANK_CANDIDATE_BEGIN and one _END marker",
                ));
            }
            let b = code.find(BEGIN_MARK).expect("counted") + BEGIN_MARK.len();
            let e = code.find(END_MARK).expect("counted");
            if e < b {
                return Err(malformed("SPECBANK_CANDIDATE_END precedes _BEGIN"));
            }
            let src = code.as_bytes()[b..e].to_vec();
            if src.iter().all(|c| c.is_ascii_whitespace()) {
                return Err(malformed("empty candidate between markers"));
            }
            if root_cause.is_empty() || !root_cause.iter().all(|c| is_citation(c)) {
                return Err(malformed("root_cause must list file:line citations"));
            }
            ReplyBody::Candidate(src)
        }
        "" | "text" | "txt" => {
            // ONLY negative path: first non-empty line MUST be strictly UNSAT or SPEC_CONFLICT,
            // followed by non-empty rationale lines (bare marker alone is rejected).
            let first_idx = b2
                .content
                .iter()
                .position(|l| !l.trim().is_empty())
                .ok_or_else(|| malformed("empty second fenced block"))?;
            let first_line = b2.content[first_idx].trim();
            if first_line != "UNSAT" && first_line != "SPEC_CONFLICT" {
                return Err(malformed(
                    "untagged/text second fenced block must start with UNSAT or SPEC_CONFLICT",
                ));
            }
            let has_rationale = b2.content[first_idx + 1..]
                .iter()
                .any(|l| !l.trim().is_empty());
            if !has_rationale {
                return Err(malformed(
                    "UNSAT / SPEC_CONFLICT block must include non-empty rationale after the marker line",
                ));
            }
            if !root_cause.iter().all(|c| is_citation(c)) {
                return Err(malformed("root_cause must list file:line citations"));
            }
            ReplyBody::Unsat(b2.content.join("\n"))
        }
        "UNSAT" | "SPEC_CONFLICT" => {
            // ONLY negative path: if first non-empty line is UNSAT or SPEC_CONFLICT, it MUST match
            // b2.info; and there MUST be non-empty rationale text (bare marker alone is rejected).
            let first_idx = b2
                .content
                .iter()
                .position(|l| !l.trim().is_empty())
                .ok_or_else(|| {
                    malformed("tagged UNSAT / SPEC_CONFLICT block must contain non-empty rationale")
                })?;
            let first_line = b2.content[first_idx].trim();
            let text = if first_line == "UNSAT" || first_line == "SPEC_CONFLICT" {
                if first_line != b2.info {
                    return Err(malformed(format!(
                        "mismatched negative tag ```{} with first line {}",
                        b2.info, first_line
                    )));
                }
                let has_rationale = b2.content[first_idx + 1..]
                    .iter()
                    .any(|l| !l.trim().is_empty());
                if !has_rationale {
                    return Err(malformed(
                        "UNSAT / SPEC_CONFLICT block must include non-empty rationale after the marker line",
                    ));
                }
                b2.content.join("\n")
            } else {
                format!("{}\n{}", b2.info, b2.content.join("\n"))
            };
            if !root_cause.iter().all(|c| is_citation(c)) {
                return Err(malformed("root_cause must list file:line citations"));
            }
            ReplyBody::Unsat(text)
        }
        other => {
            return Err(malformed(format!(
                "unsupported second fenced block tag {other:?} (expected c, empty/text/txt with UNSAT|SPEC_CONFLICT, or UNSAT|SPEC_CONFLICT)"
            )));
        }
    };
    Ok(Parsed {
        binding,
        root_cause,
        body,
    })
}

/// §8 frozen entry: Candidate on success; UNSAT/SPEC_CONFLICT -> ERR_DOCTOR_UNSAT (detail = text).
pub fn parse_dot_reply(reply: &str) -> SbResult<Candidate> {
    let p = parse_reply_full(reply)?;
    match p.body {
        ReplyBody::Candidate(src) => Ok(Candidate {
            src,
            binding: p.binding,
        }),
        ReplyBody::Unsat(text) => Err(SbError::new(ErrCode::ErrDoctorUnsat, text)),
    }
}
// END_BLOCK_DOT_REPLY

// START_BLOCK_SCRUB
fn is_name_byte(b: u8) -> bool {
    !matches!(
        b,
        b'\\'
            | b'/'
            | b'"'
            | b'\''
            | b' '
            | b'\t'
            | b'\r'
            | b'\n'
            | b'<'
            | b'>'
            | b'|'
            | b'`'
            | b':'
            | b','
            | b';'
            | b'('
            | b')'
            | b'*'
            | b'?'
    )
}

fn env_home_variants(raw: &str) -> Vec<Vec<u8>> {
    let trimmed = raw.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() || trimmed == "/" || trimmed == "\\" {
        return Vec::new();
    }
    let mut out: Vec<Vec<u8>> = Vec::new();
    for v in [
        trimmed.replace('\\', "\\\\"),
        trimmed.to_string(),
        trimmed.replace('\\', "/"),
        trimmed.replace('/', "\\"),
    ] {
        let vb = v.into_bytes();
        if !vb.is_empty() && !out.contains(&vb) {
            out.push(vb);
        }
    }
    // Longest first so JSON-escaped `\\` matches before single `\`.
    out.sort_by_key(|a| std::cmp::Reverse(a.len()));
    out
}

fn rewrite_env_homes(bytes: &[u8]) -> (Vec<u8>, usize) {
    let mut needles: Vec<Vec<u8>> = Vec::new();
    for var in ["USERPROFILE", "HOME"] {
        if let Some(val) = std::env::var_os(var)
            && let Some(s) = val.to_str()
        {
            for v in env_home_variants(s) {
                if !needles.contains(&v) {
                    needles.push(v);
                }
            }
        }
    }
    if needles.is_empty() {
        return (bytes.to_vec(), 0);
    }
    needles.sort_by_key(|a| std::cmp::Reverse(a.len()));

    let mut out = Vec::with_capacity(bytes.len());
    let mut n = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let mut matched_len: Option<usize> = None;
        for needle in &needles {
            let nl = needle.len();
            if i + nl <= bytes.len() {
                // Case-insensitive match for Windows drive paths; exact match for POSIX paths.
                let is_win = nl >= 2 && needle[0].is_ascii_alphabetic() && needle[1] == b':';
                let eq = if is_win {
                    bytes[i..i + nl].eq_ignore_ascii_case(needle)
                } else {
                    &bytes[i..i + nl] == needle.as_slice()
                };
                if eq {
                    let next = bytes.get(i + nl).copied();
                    let at_boundary = next.is_none_or(|b| !is_name_byte(b));
                    if at_boundary {
                        matched_len = Some(nl);
                        break;
                    }
                }
            }
        }
        if let Some(nl) = matched_len {
            out.extend_from_slice(b"<HOME>");
            n += 1;
            i += nl;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    (out, n)
}

/// Rewrites host home directories (`$USERPROFILE`, `$HOME` including spaced usernames,
/// `X:\Users\<name>` with `\`, `/`, or `\\`, plus POSIX `/Users/<name>` and `/home/<name>`)
/// to `<HOME>`.
pub fn rewrite_home(bytes: &[u8]) -> (Vec<u8>, usize) {
    let (step1, mut n) = rewrite_env_homes(bytes);
    let b = step1.as_slice();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        // 1. Windows `X:\Users\<name>` (with `\`, `/`, or JSON-escaped `\\`)
        if i + 2 < b.len() && b[i].is_ascii_alphabetic() && b[i + 1] == b':' {
            let mut j = i + 2;
            let s0 = j;
            while j < b.len() && (b[j] == b'\\' || b[j] == b'/') {
                j += 1;
            }
            if j > s0 && j + 5 <= b.len() && b[j..j + 5].eq_ignore_ascii_case(b"users") {
                let mut k = j + 5;
                let s1 = k;
                while k < b.len() && (b[k] == b'\\' || b[k] == b'/') {
                    k += 1;
                }
                let s2 = k;
                let quote = if i > 0 && matches!(b[i - 1], b'"' | b'\'' | b'`') {
                    Some(b[i - 1])
                } else {
                    None
                };
                while k < b.len() {
                    let c = b[k];
                    if let Some(q) = quote {
                        if c == q || matches!(c, b'\\' | b'/' | b'\r' | b'\n') {
                            break;
                        }
                    } else if !is_name_byte(c) {
                        break;
                    }
                    k += 1;
                }
                if k > s1 && s2 > s1 && k > s2 {
                    out.extend_from_slice(b"<HOME>");
                    n += 1;
                    i = k;
                    continue;
                }
            }
        }
        // 2. POSIX `/Users/<name>` and `/home/<name>`
        let unix_prefix_len = if b[i..].starts_with(b"/Users/") {
            Some(7usize)
        } else if b[i..].starts_with(b"/home/") {
            Some(6usize)
        } else {
            None
        };
        if let Some(plen) = unix_prefix_len {
            let mut k = i + plen;
            let s2 = k;
            let quote = if i > 0 && matches!(b[i - 1], b'"' | b'\'' | b'`') {
                Some(b[i - 1])
            } else {
                None
            };
            while k < b.len() {
                let c = b[k];
                if let Some(q) = quote {
                    if c == q || matches!(c, b'\\' | b'/' | b'\r' | b'\n') {
                        break;
                    }
                } else if !is_name_byte(c) {
                    break;
                }
                k += 1;
            }
            if k > s2 {
                out.extend_from_slice(b"<HOME>");
                n += 1;
                i = k;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    (out, n)
}

fn run_len(b: &[u8], from: usize, ok: impl Fn(u8) -> bool) -> usize {
    b[from.min(b.len())..]
        .iter()
        .take_while(|c| ok(**c))
        .count()
}

fn find_all<'a>(hay: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let n = needle.len();
    (0..hay.len().saturating_sub(n.saturating_sub(1)))
        .filter(move |&i| n > 0 && hay.len() >= n && &hay[i..i + n] == needle)
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    let first = needle[0];
    let last = hay.len() - needle.len();
    let mut i = 0;
    while i <= last {
        match hay[i..=last].iter().position(|b| *b == first) {
            None => return false,
            Some(off) => {
                i += off;
                if &hay[i..i + needle.len()] == needle {
                    return true;
                }
                i += 1;
            }
        }
    }
    false
}

/// First secret pattern of §3.3.7 found in `b` (pattern name only, never the match).
pub fn find_secret(b: &[u8]) -> Option<&'static str> {
    for (lit, name) in [
        (&b"ghp_"[..], "ghp_"),
        (b"github_pat_", "github_pat_"),
        (b"/Users/", "/Users/"),
        (b"/home/", "/home/"),
        (b"auth.json", "auth.json"),
        (b".codex", ".codex"),
        (b".env", ".env"),
        (b"witness_hidden", "witness_hidden"),
    ] {
        if contains(b, lit) {
            return Some(name);
        }
    }
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    for i in find_all(b, b"sk-") {
        if run_len(b, i + 3, word) >= 16 {
            return Some("sk-");
        }
    }
    for i in find_all(b, b"AKIA") {
        if run_len(b, i + 4, |c| c.is_ascii_digit() || c.is_ascii_uppercase()) >= 16 {
            return Some("AKIA");
        }
    }
    for i in find_all(b, b"AIza") {
        if run_len(b, i + 4, word) >= 20 {
            return Some("AIza");
        }
    }
    for i in find_all(b, b"Bearer") {
        let ws = run_len(b, i + 6, |c| c.is_ascii_whitespace());
        if ws >= 1 && run_len(b, i + 6 + ws, |c| !c.is_ascii_whitespace()) >= 16 {
            return Some("Bearer");
        }
    }
    for i in find_all(b, b"eyJ") {
        let a = run_len(b, i + 3, word);
        if a >= 1 && b.get(i + 3 + a) == Some(&b'.') {
            let c = run_len(b, i + 4 + a, word);
            if c >= 1 && b.get(i + 4 + a + c) == Some(&b'.') {
                return Some("JWT");
            }
        }
    }
    for i in find_all(b, b"-----BEGIN ") {
        let s = i + 11;
        let r = run_len(b, s, |c| c.is_ascii_uppercase() || c == b' ');
        if b[s..s + r].ends_with(b"PRIVATE KEY") && b[s + r..].starts_with(b"-----") {
            return Some("PRIVATE KEY");
        }
    }
    None
}

/// Firewall needles per hidden input:
/// sha256 hex; 1..3 B -> quoted JSON token "<hex>"; ≥4 B -> lower+upper hex; ≥8 B -> raw bytes and
/// the serde_json-escaped UTF-8 form. Empty inputs are skipped.
pub fn witness_needles(hidden: &[Vec<u8>]) -> Vec<(usize, &'static str, Vec<u8>)> {
    let mut out = Vec::new();
    for (i, x) in hidden.iter().enumerate() {
        if x.is_empty() {
            continue;
        }
        let sha = crate::abi::sha256_hex(x);
        out.push((i, "sha256", sha.clone().into_bytes()));
        out.push((i, "sha256", sha.to_uppercase().into_bytes()));
        let hex = crate::abi::hex(x);
        if x.len() < 4 {
            out.push((i, "hex_token", format!("\"{hex}\"").into_bytes()));
            out.push((
                i,
                "hex_token",
                format!("\"{}\"", hex.to_uppercase()).into_bytes(),
            ));
        } else {
            out.push((i, "hex", hex.clone().into_bytes()));
            out.push((i, "hex", hex.to_uppercase().into_bytes()));
        }
        if x.len() >= 8 {
            out.push((i, "raw", x.clone()));
            if let Ok(s) = std::str::from_utf8(x) {
                let esc = serde_json::to_string(s).unwrap_or_default();
                let esc = esc
                    .strip_prefix('"')
                    .and_then(|t| t.strip_suffix('"'))
                    .unwrap_or(&esc)
                    .as_bytes()
                    .to_vec();
                if esc != *x {
                    out.push((i, "json_escaped", esc));
                }
            }
        }
    }
    out
}

/// Fail-closed scrub of FINAL pack bytes: home paths rewritten in place, then any secret pattern ->
/// ERR_SECRET_LEAK, any hidden-witness needle -> ERR_WITNESS_LEAK (details never echo the data).
pub fn scrub(files: &mut [(String, Vec<u8>)], hidden_inputs: &[Vec<u8>]) -> SbResult<Value> {
    let mut rewritten = 0usize;
    for (_, bytes) in files.iter_mut() {
        let (nb, n) = rewrite_home(bytes);
        *bytes = nb;
        rewritten += n;
    }
    for (rel, bytes) in files.iter() {
        if let Some(pat) = find_secret(bytes) {
            return Err(SbError::new(
                ErrCode::ErrSecretLeak,
                format!("{rel}: secret pattern {pat}"),
            ));
        }
    }
    let needles = witness_needles(hidden_inputs);
    for (rel, bytes) in files.iter() {
        for (idx, kind, n) in &needles {
            if contains(bytes, n) {
                return Err(SbError::new(
                    ErrCode::ErrWitnessLeak,
                    format!("{rel}: hidden vector #{idx} present ({kind})"),
                ));
            }
        }
    }
    Ok(
        json!({ "scanned": true, "home_paths_rewritten": rewritten, "witness_firewall_verified": true }),
    )
}
// END_BLOCK_SCRUB

// START_BLOCK_BINDING
fn pos_of(s: &str) -> BankPos {
    if s == "B" { BankPos::B } else { BankPos::A }
}

/// The binding a fresh incident would carry right now (head + abi hash + attempt = used+1).
pub fn current_binding(bank: &Bank) -> Binding {
    let hv = oracle::head_view(bank);
    Binding {
        spec_sha256: hv.spec_sha.clone(),
        abi_h_sha256: crate::abi::abi_h_sha256(),
        base_gen: hv.head_gen,
        base_bank: hv.active.clone(),
        base_wasm_sha256: hv.active_wasm_sha.clone(),
        base_source_sha256: hv.active_src_sha.clone(),
        attempt: hv.attempts_used + 1,
        max_attempts: MAX_ATTEMPTS,
    }
}

/// `<p>-g<G>-a<N>-<8hex>`; the suffix is derived from the binding, so heal can recompute it.
pub fn incident_id_for(p: PilotId, b: &Binding) -> String {
    let bj = serde_json::to_string(b).unwrap_or_default();
    format!(
        "{}-g{}-a{}-{}",
        p.name(),
        b.base_gen,
        b.attempt,
        &crate::abi::sha256_hex(bj.as_bytes())[..8]
    )
}

fn incident_dir_name(b: &Binding) -> String {
    format!("gen-{}-a{}", b.base_gen, b.attempt)
}

fn read_incident(path: &Path) -> SbResult<Incident> {
    crate::fsx::check_no_reparse(path)?;
    let bytes = std::fs::read(path)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| SbError::new(ErrCode::ErrStaleIncident, format!("incident.json: {e}")))
}

/// Typed recovery-required descriptor emitted when G4 fails after a committed swap (A-S-02).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct G4RecoveryRequired {
    pub target_gen: u64,
    pub phase: String,
    pub active_wasm_sha256: String,
    pub cause_code: ErrCode,
    pub detail: String,
}

fn parse_staged_detail(detail: &str) -> Option<(String, Option<String>, Option<String>)> {
    let rest = detail.strip_prefix("staged ")?;
    let mut parts = rest.split_whitespace();
    let inc_id = parts.next()?.to_string();
    if inc_id.is_empty() {
        return None;
    }
    let toks: Vec<&str> = parts.collect();
    let dir_rel = toks
        .iter()
        .find_map(|tok| tok.strip_prefix("dir=").map(|s| s.to_string()));
    let manifest_sha = toks
        .iter()
        .find_map(|tok| tok.strip_prefix("manifest_sha="))
        .filter(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .map(|s| s.to_string());
    Some((inc_id, dir_rel, manifest_sha))
}

fn is_safe_incident_dir_rel(rel: &str) -> bool {
    if let Some(sub) = rel.strip_prefix("incidents/") {
        !sub.is_empty()
            && !sub.contains('/')
            && !sub.contains('\\')
            && !sub.contains("..")
            && crate::fsx::valid_name(sub)
    } else {
        false
    }
}

fn verify_staged_incident_dir(
    pstate: &Path,
    dir_rel: &str,
    expected_id: &str,
    binding: &Binding,
    expected_manifest_sha: Option<&str>,
) -> SbResult<bool> {
    if !is_safe_incident_dir_rel(dir_rel) {
        return Ok(false);
    }
    let dir = pstate.join(dir_rel);
    crate::fsx::check_no_reparse(&dir)?;
    if !dir.is_dir() {
        return Ok(false);
    }
    // U-13: Verify exact PACK_FILES allowlist (no missing files, no extra/stray entries, no symlinks).
    let mut seen: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        let fp = entry.path();
        crate::fsx::check_no_reparse(&fp)?;
        let Ok(fname) = entry.file_name().into_string() else {
            return Ok(false);
        };
        if !PACK_FILES.contains(&fname.as_str()) {
            return Ok(false);
        }
        let Ok(meta) = std::fs::symlink_metadata(&fp) else {
            return Ok(false);
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Ok(false);
        }
        seen.push(fname);
    }
    seen.sort_unstable();
    seen.dedup();
    if seen.len() != PACK_FILES.len() {
        return Ok(false);
    }

    // Verify manifest.json digest against ledger manifest_sha= pin (when present) and verify EVERY pack file SHA-256!
    let manifest_bytes = crate::fsx::read_file_bounded(&dir.join("manifest.json"), 1 << 20)?;
    if let Some(exp_sha) = expected_manifest_sha
        && crate::abi::sha256_hex(&manifest_bytes) != exp_sha
    {
        return Ok(false);
    }
    let Ok(manifest_entries) = serde_json::from_slice::<Vec<ManifestEntry>>(&manifest_bytes) else {
        return Ok(false);
    };
    let mut verified_files = std::collections::HashSet::new();
    let mut incident_bytes: Option<Vec<u8>> = None;
    for ent in &manifest_entries {
        if ent.rel == "manifest.json"
            || !PACK_FILES.contains(&ent.rel.as_str())
            || !verified_files.insert(ent.rel.clone())
        {
            return Ok(false);
        }
        let fbytes = crate::fsx::read_file_bounded(&dir.join(&ent.rel), 16 << 20)?;
        if crate::abi::sha256_hex(&fbytes) != ent.sha256 || line_count(&fbytes) != ent.lines {
            return Ok(false);
        }
        if ent.rel == "incident.json" {
            incident_bytes = Some(fbytes);
        }
    }
    if verified_files.len() != PACK_FILES.len() - 1 {
        return Ok(false);
    }
    let Some(inc_bytes) = incident_bytes else {
        return Ok(false);
    };
    let Ok(inc) = serde_json::from_slice::<Incident>(&inc_bytes) else {
        return Ok(false);
    };
    Ok(inc.incident_id == expected_id && inc.binding == *binding)
}

/// Pure read-only derivation of the committed active incident pointer from verified `ledger.jsonl`
/// and `incidents/` on disk (A-S-01: committed ledger is authoritative; `active_incident.json` is
/// a derived projection that can be recovered without minting a new ID if pointer write failed).
pub fn recover_active_incident_from_ledger(
    ctx: &Ctx,
    key: &PilotKey,
    binding: &Binding,
) -> SbResult<Option<ActiveIncident>> {
    let lpath = crate::bank::ledger_path_for_key(ctx, key);
    if !lpath.exists() {
        return Ok(None);
    }
    let entries = crate::ledger::read_verified_for_key(&lpath)?;
    let expected_id = incident_id_for_key(key, binding);
    let pstate = ctx.state.join(key.name());

    for e in entries.iter().rev() {
        if crate::ledger::is_gen_bumping(&e.event)
            || e.r#gen != binding.base_gen
            || e.spec_sha != binding.spec_sha256
        {
            break;
        }
        if e.event == "heal_reject"
            && e.gates
                .as_ref()
                .is_some_and(|g| g.g1 != crate::schema::GateMark::Skip)
        {
            break;
        }
        if e.event == "stage" && e.attempt == binding.attempt {
            let Some((inc_id, dir_rel_opt, manifest_sha_opt)) = parse_staged_detail(&e.detail)
            else {
                continue;
            };
            if inc_id != expected_id {
                continue;
            }
            if let Some(rel) = dir_rel_opt {
                if verify_staged_incident_dir(
                    &pstate,
                    &rel,
                    &expected_id,
                    binding,
                    manifest_sha_opt.as_deref(),
                )? {
                    return Ok(Some(ActiveIncident {
                        incident_id: expected_id,
                        dir: rel,
                    }));
                }
                return Err(SbError::new(
                    ErrCode::ErrTampered,
                    format!(
                        "committed stage ledger entry seq={} references missing or corrupt incident dir '{}'",
                        e.seq, rel
                    ),
                ));
            }
            // Legacy stage ledger entry without `dir=`: scan gen-<G>-a<N>[-r<rev>] highest rev first.
            let inc_root = pstate.join("incidents");
            crate::fsx::check_no_reparse(&inc_root)?;
            if inc_root.is_dir() {
                let base_name = incident_dir_name(binding);
                let mut candidates: Vec<(u64, String)> = Vec::new();
                for ent in std::fs::read_dir(&inc_root)?.flatten() {
                    let fname = ent.file_name().to_string_lossy().to_string();
                    if fname == base_name {
                        candidates.push((0, format!("incidents/{fname}")));
                    } else if let Some(rest) = fname.strip_prefix(&format!("{base_name}-r"))
                        && let Ok(rev) = rest.parse::<u64>()
                    {
                        candidates.push((rev, format!("incidents/{fname}")));
                    }
                }
                candidates.sort_by_key(|(rev, _)| std::cmp::Reverse(*rev));
                for (_, rel) in candidates {
                    if verify_staged_incident_dir(
                        &pstate,
                        &rel,
                        &expected_id,
                        binding,
                        manifest_sha_opt.as_deref(),
                    )? {
                        return Ok(Some(ActiveIncident {
                            incident_id: expected_id,
                            dir: rel,
                        }));
                    }
                }
            }
            return Ok(None);
        }
    }
    Ok(None)
}

fn read_active_incident_ptr_opt(pstate: &Path) -> SbResult<Option<ActiveIncident>> {
    let ptr = pstate.join("active_incident.json");
    crate::fsx::check_no_reparse(&ptr)?;
    let Some(bytes) = crate::fsx::read_file_bounded_opt(&ptr, 64 * 1024)? else {
        return Ok(None);
    };
    match serde_json::from_slice::<ActiveIncident>(&bytes) {
        Ok(a) if is_safe_incident_dir_rel(&a.dir) => Ok(Some(a)),
        _ => Ok(None),
    }
}

fn committed_incident_matches_prior(pstate: &Path, dir_rel: &str, prior: Option<&Receipt>) -> bool {
    let Ok(bytes) =
        crate::fsx::read_file_bounded(&pstate.join(dir_rel).join("incident.json"), 1 << 20)
    else {
        return false;
    };
    let Ok(inc) = serde_json::from_slice::<Incident>(&bytes) else {
        return false;
    };
    match prior {
        None => true,
        Some(r) => {
            let expected = serde_json::to_value(r).ok();
            inc.failure_evidence.prior_receipt == expected
        }
    }
}

fn write_active_incident_ptr(pstate: &Path, ptr: &ActiveIncident) -> SbResult<()> {
    let ptr_bytes =
        serde_json::to_vec_pretty(ptr).map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))?;
    crate::fsx::atomic_write(&pstate.join("active_incident.json"), &ptr_bytes)
}

/// Binding for `heal --src`: explicit incident file, else the active incident pointer (or
/// recovered committed stage ledger entry), else the current head.
pub fn binding_for_src(ctx: &Ctx, p: PilotId, incident: Option<&Path>) -> SbResult<Binding> {
    if let Some(path) = incident {
        return Ok(read_incident(path)?.binding);
    }
    let pdir = ctx.state.join(p.name());
    let ptr = pdir.join("active_incident.json");
    crate::fsx::check_no_reparse(&ptr)?;
    if ptr.exists() {
        let a: ActiveIncident = serde_json::from_slice(&std::fs::read(&ptr)?).map_err(|e| {
            SbError::new(
                ErrCode::ErrStaleIncident,
                format!("active_incident.json: {e}"),
            )
        })?;
        if is_safe_incident_dir_rel(&a.dir) {
            let path = pdir.join(&a.dir).join("incident.json");
            if path.exists() {
                return Ok(read_incident(&path)?.binding);
            }
        }
    }
    let bank = Bank::load(ctx, p)?;
    let cur = current_binding(&bank);
    if let Some(recovered) = recover_active_incident_from_ledger(ctx, &PilotKey::Builtin(p), &cur)?
    {
        return Ok(read_incident(&pdir.join(&recovered.dir).join("incident.json"))?.binding);
    }
    Ok(cur)
}
// END_BLOCK_BINDING

// START_BLOCK_STAGE
fn line_count(b: &[u8]) -> usize {
    if b.is_empty() {
        0
    } else {
        b.iter().filter(|c| **c == b'\n').count()
            + usize::from(*b.last().expect("non-empty") != b'\n')
    }
}

fn file_entry(rel: &str, b: &[u8]) -> FileEntry {
    FileEntry {
        rel: rel.into(),
        sha256: crate::abi::sha256_hex(b),
        bytes: b.len(),
        lines: line_count(b),
    }
}

fn clang_argv_display() -> String {
    let args = crate::compiler::clang_args(Path::new("SBTMPDIR"));
    let mut s = String::from("clang");
    for a in args {
        s.push(' ');
        s.push_str(
            &a.to_string_lossy()
                .replace('\\', "/")
                .replace("SBTMPDIR", "<tmp>"),
        );
    }
    s
}

fn describe_input(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => format!("utf8 {}", serde_json::to_string(s).unwrap_or_default()),
        Err(_) => format!("hex {}", crate::abi::hex(b)),
    }
}

fn describe_outcome_expected(e: &crate::schema::Expected) -> String {
    format!(
        "ret {} out_hex {}",
        e.ret,
        e.out_hex.as_deref().unwrap_or("-")
    )
}

fn describe_outcome_actual(a: &crate::schema::Actual) -> String {
    match &a.trap {
        Some(t) => format!("trap {t}"),
        None => format!(
            "ret {} out_hex {}",
            a.ret.map(|r| r.to_string()).unwrap_or_else(|| "-".into()),
            a.out_hex.as_deref().unwrap_or("-")
        ),
    }
}

/// Fills templates/prompt-doctor.md in a single pass; every template placeholder MUST be known,
/// while literal `{{` inside dynamic evidence (e.g. a failing vector containing `{{`) never trips
/// or double-substitutes.
#[allow(clippy::too_many_arguments)]
pub fn render_prompt(
    incident_id: &str,
    p: PilotId,
    binding: &Binding,
    failure_summary: &str,
    retry_section: &str,
    fuel_base: u64,
    fuel_per_byte: u64,
    error_codes: &[i32],
    clang_argv: &str,
) -> SbResult<String> {
    let codes: Vec<String> = error_codes.iter().map(|c| c.to_string()).collect();
    let attempt_s = binding.attempt.to_string();
    let max_attempts_s = binding.max_attempts.to_string();
    let binding_json = serde_json::to_string_pretty(binding).unwrap_or_default();
    let fuel_s = format!("fuel_base={fuel_base}, fuel_per_byte={fuel_per_byte}");
    let err_codes_s = format!(
        "{} (pilot) and -100 -101 -102 (ABI, emitted by SLOT_DEFINE)",
        codes.join(" ")
    );

    let mut out =
        String::with_capacity(TEMPLATE.len() + failure_summary.len() + retry_section.len() + 512);
    let mut rest = TEMPLATE;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or_else(|| {
            SbError::new(
                ErrCode::ErrIo,
                "prompt-doctor template has an unclosed placeholder",
            )
        })?;
        let key = &after[..end];
        let val = match key {
            "INCIDENT_ID" => incident_id,
            "PILOT" => p.name(),
            "ATTEMPT" => &attempt_s,
            "MAX_ATTEMPTS" => &max_attempts_s,
            "BINDING_JSON" => &binding_json,
            "FAILURE_SUMMARY" => failure_summary,
            "RETRY_SECTION" => retry_section,
            "FUEL" => &fuel_s,
            "ERROR_CODES" => &err_codes_s,
            "CLANG_ARGV" => clang_argv,
            _ => {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!("prompt-doctor template has an unknown placeholder {{{{{key}}}}}"),
                ));
            }
        };
        out.push_str(val);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn retry_section(r: &Receipt) -> String {
    let mut s = String::from("\n- Previous attempt (host receipt, public data only):\n");
    s.push_str(&format!(
        "  - attempt {} rejected at {} / {} with {}: {}\n",
        r.attempt,
        r.stage,
        r.check,
        r.error_code.map(|c| c.as_str()).unwrap_or("-"),
        r.diagnostic
    ));
    if let Some(fi) = &r.failing_input {
        s.push_str(&format!(
            "  - failing input ({} bytes, shrunk={}): hex {}\n",
            fi.len, fi.shrunk, fi.hex
        ));
    }
    if let Some(e) = &r.expected {
        s.push_str(&format!("  - expected: {}\n", describe_outcome_expected(e)));
    }
    if let Some(a) = &r.actual {
        s.push_str(&format!("  - actual: {}\n", describe_outcome_actual(a)));
    }
    if let Some(d) = &r.regression_delta {
        s.push_str(&format!(
            "  - regression_delta: newly_fixed {:?}; newly_broken {:?}; still_failing {:?}\n",
            d.newly_fixed, d.newly_broken, d.still_failing
        ));
    }
    s
}

struct PreparedRetryReceipt {
    canon_path: PathBuf,
    sha256: String,
    receipt: Receipt,
}

/// Bounds, validates, and parses `--retry-from` receipt bytes BEFORE acquiring the pilot lock
/// (A-S-04): rejects reparse points, outside-receipts escapes, >1 MiB files, duplicate JSON keys,
/// and non-REJECTED receipts; returns its content digest so the locked stage can verify identity
/// and binding rev under lock.
fn prepare_retry_receipt(
    ctx: &Ctx,
    pilot_name: &str,
    path: &Path,
) -> SbResult<PreparedRetryReceipt> {
    crate::fsx::validate_path_allow_verbatim_disk(path)?;
    crate::fsx::check_no_reparse(path)?;
    let rdir = ctx.state.join(pilot_name).join("receipts");
    crate::fsx::check_no_reparse(&rdir)?;
    let canon_dir = std::fs::canonicalize(&rdir)
        .map_err(|_| SbError::new(ErrCode::ErrBadName, "no receipts dir"))?;
    let canon = std::fs::canonicalize(path)
        .map_err(|_| SbError::new(ErrCode::ErrBadName, "retry receipt not found"))?;
    if !canon.starts_with(&canon_dir) || canon == canon_dir {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            "retry receipt must live under state/<p>/receipts/",
        ));
    }
    crate::fsx::check_no_reparse(&canon)?;
    let raw = crate::fsx::read_file_bounded(&canon, MAX_RETRY_RECEIPT_BYTES)?;
    let sha256 = crate::abi::sha256_hex(&raw);
    let raw_str = std::str::from_utf8(&raw)
        .map_err(|_| SbError::new(ErrCode::ErrBadName, "retry receipt is not valid UTF-8"))?;
    reject_duplicate_json_keys(raw_str).map_err(|e| {
        SbError::new(
            ErrCode::ErrBadName,
            format!("retry receipt JSON invalid: {}", e.detail),
        )
    })?;
    let r: Receipt = serde_json::from_str(raw_str).map_err(|e| {
        SbError::new(
            ErrCode::ErrBadName,
            format!("retry receipt is not receipt.v1: {e}"),
        )
    })?;
    if r.schema != RECEIPT_SCHEMA || r.pilot != pilot_name {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            "retry receipt schema/pilot mismatch",
        ));
    }
    if r.verdict != Verdict::Rejected || r.error_code.is_none() {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            "retry receipt must be a REJECTED receipt with an error_code",
        ));
    }
    Ok(PreparedRetryReceipt {
        canon_path: canon,
        sha256,
        receipt: r,
    })
}

/// Re-verifies retry receipt digest and binding rev UNDER the pilot lock (A-S-04).
fn verify_prepared_retry_under_lock(
    prep: &PreparedRetryReceipt,
    binding: &Binding,
) -> SbResult<()> {
    crate::fsx::check_no_reparse(&prep.canon_path)?;
    let locked_raw = crate::fsx::read_file_bounded(&prep.canon_path, MAX_RETRY_RECEIPT_BYTES)?;
    let locked_sha = crate::abi::sha256_hex(&locked_raw);
    if locked_sha != prep.sha256 {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            "retry receipt digest changed before pilot lock was acquired",
        ));
    }
    verify_retry_receipt_binding(&prep.receipt, binding)
}

fn verify_retry_receipt_binding(r: &Receipt, binding: &Binding) -> SbResult<()> {
    if r.binding.spec_sha256 != binding.spec_sha256 {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            "retry receipt spec_sha256 does not match current pilot spec",
        ));
    }
    let same_gen = r.binding.base_gen == binding.base_gen
        && r.binding.base_wasm_sha256 == binding.base_wasm_sha256;
    let rolled_back_g4 = r.stage == "g4"
        && r.binding.base_gen.saturating_add(2) == binding.base_gen
        && r.binding.base_wasm_sha256 == binding.base_wasm_sha256;
    let unrolled_g4 = r.stage == "g4"
        && r.binding.base_gen.saturating_add(1) == binding.base_gen
        && r.binding.candidate_wasm_sha256.as_deref() == Some(binding.base_wasm_sha256.as_str());
    if !(same_gen || rolled_back_g4 || unrolled_g4) {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            format!(
                "retry receipt base_gen={} does not match current head gen={}",
                r.binding.base_gen, binding.base_gen
            ),
        ));
    }
    Ok(())
}

fn verify_failing_example_input_clean(v: &Vector) -> SbResult<()> {
    let (_, rw_n) = rewrite_home(&v.input);
    if rw_n > 0 || find_secret(&v.input).is_some() {
        return Err(SbError::new(
            ErrCode::ErrSecretLeak,
            format!(
                "failing public vector {} contains a home path or secret pattern; refusing to stage divergent input_utf8/input_hex",
                v.id
            ),
        ));
    }
    Ok(())
}

fn latest_witness_summary(ctx: &Ctx, p: PilotId) -> Option<WitnessSummary> {
    let rdir = ctx.state.join(p.name()).join("receipts");
    crate::fsx::check_no_reparse(&rdir).ok()?;
    let mut best: Option<(u64, WitnessSummary)> = None;
    for e in std::fs::read_dir(rdir).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(seq) = name
            .strip_prefix("witness-")
            .and_then(|s| s.strip_suffix(".json"))
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        let path = e.path();
        if crate::fsx::check_no_reparse(&path).is_err() {
            continue;
        }
        let Ok(b) = std::fs::read(&path) else {
            continue;
        };
        let Ok(v) = serde_json::from_slice::<Value>(&b) else {
            continue;
        };
        let ws = &v["witness_summary"];
        if let Some(n) = ws["failed_count"].as_u64() {
            let s = WitnessSummary {
                failed_count: n as usize,
                class: ws["class"].as_str().map(|x| x.to_string()),
            };
            if best.as_ref().map(|(b, _)| seq > *b).unwrap_or(true) {
                best = Some((seq, s));
            }
        }
    }
    best.map(|(_, s)| s)
}

fn ensure_dir(dir: &Path) -> SbResult<()> {
    crate::fsx::ensure_dir_no_reparse(dir)
}

struct CleanupDir(Option<PathBuf>);

impl Drop for CleanupDir {
    fn drop(&mut self) {
        if let Some(ref d) = self.0 {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

fn rename_dir_retry(src: &Path, dst: &Path) -> SbResult<()> {
    let mut last_err: Option<std::io::Error> = None;
    for attempt in 0..=5u32 {
        match std::fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let retryable = matches!(e.raw_os_error(), Some(5) | Some(32));
                if retryable && attempt < 5 {
                    std::thread::sleep(std::time::Duration::from_millis(10u64 << attempt));
                    last_err = Some(e);
                    continue;
                }
                last_err = Some(e);
                break;
            }
        }
    }
    Err(SbError::new(
        ErrCode::ErrIo,
        format!(
            "rename staged pack {} -> {} failed: {}",
            src.display(),
            dst.display(),
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown".into())
        ),
    ))
}

fn verify_lock_pilot(p: PilotId, lock: &crate::fsx::StateLock) -> SbResult<()> {
    if lock.pilot() != p {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            format!(
                "state lock pilot mismatch: expected {}, got {}",
                p.name(),
                lock.pilot().name()
            ),
        ));
    }
    Ok(())
}

fn lock_pilot_existing(state_dir: &Path, p: PilotId) -> SbResult<crate::fsx::StateLock> {
    let pdir = state_dir.join(p.name());
    crate::fsx::check_no_reparse(state_dir)?;
    crate::fsx::check_no_reparse(&pdir)?;
    if !pdir.exists() || !pdir.is_dir() {
        return Err(SbError::new(
            ErrCode::ErrStateMissing,
            format!("pilot {} is not initialized (missing state dir)", p.name()),
        ));
    }
    crate::fsx::lock_pilot(state_dir, p)
}

/// `stage <p> [--retry-from receipt]` (§5.4): bounds & parses `--retry-from` BEFORE acquiring
/// pilot lock (A-S-04), recovers uncommitted active pointer from ledger without minting a new ID
/// (A-S-01), builds the 8-file pack behind fail-closed scrubbing, and commits ledger + pointer.
pub fn stage(ctx: &Ctx, p: PilotId, retry_from: Option<&Path>) -> SbResult<PathBuf> {
    let pdir = ctx.state.join(p.name());
    crate::fsx::check_no_reparse(&ctx.state)?;
    crate::fsx::check_no_reparse(&pdir)?;
    if !pdir.exists() || !pdir.is_dir() {
        return Err(SbError::new(
            ErrCode::ErrStateMissing,
            format!("pilot {} is not initialized (missing state dir)", p.name()),
        ));
    }
    // A-S-04: bound & parse retry receipt BEFORE acquiring pilot lock.
    let prepared = match retry_from {
        Some(path) => Some(prepare_retry_receipt(ctx, p.name(), path)?),
        None => None,
    };
    let lock = lock_pilot_existing(&ctx.state, p)?;
    stage_locked_with_prepared(ctx, p, &lock, prepared.as_ref())
}

/// Single-lock `stage` helper for callers (such as `src/inbox.rs`) that already hold `StateLock`.
pub fn stage_locked(
    ctx: &Ctx,
    p: PilotId,
    lock: &crate::fsx::StateLock,
    retry_from: Option<&Path>,
) -> SbResult<PathBuf> {
    let prepared = match retry_from {
        Some(path) => Some(prepare_retry_receipt(ctx, p.name(), path)?),
        None => None,
    };
    stage_locked_with_prepared(ctx, p, lock, prepared.as_ref())
}

fn stage_locked_with_prepared(
    ctx: &Ctx,
    p: PilotId,
    lock: &crate::fsx::StateLock,
    prepared: Option<&PreparedRetryReceipt>,
) -> SbResult<PathBuf> {
    verify_lock_pilot(p, lock)?;
    let mut bank = Bank::load(ctx, p)?;
    let hv = oracle::head_view(&bank);
    if hv.attempts_used >= MAX_ATTEMPTS {
        return Err(SbError::new(
            ErrCode::ErrAttemptsExhausted,
            format!("{} attempts used at gen {}", hv.attempts_used, hv.head_gen),
        ));
    }
    let fresh_spec = crate::bank::spec_sha(ctx, p)?;
    if fresh_spec != hv.spec_sha {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            "pilot spec files changed since head was written",
        ));
    }
    let binding = current_binding(&bank);
    let incident_id = incident_id_for(p, &binding);
    let prior = match prepared {
        Some(prep) => {
            verify_prepared_retry_under_lock(prep, &binding)?;
            Some(prep.receipt.clone())
        }
        None => None,
    };

    // A-S-01: If a `stage` ledger entry already committed for this exact `(gen, spec_sha, attempt)`
    // but `active_incident.json` is missing or stale (pointer write failed after ledger commit),
    // recover the pointer atomically WITHOUT minting a new incident directory or ledger entry.
    let pstate = ctx.state.join(p.name());
    if let Some(committed_ptr) =
        recover_active_incident_from_ledger(ctx, &PilotKey::Builtin(p), &binding)?
    {
        let existing_ptr = read_active_incident_ptr_opt(&pstate)?;
        if existing_ptr.as_ref() != Some(&committed_ptr)
            && committed_incident_matches_prior(&pstate, &committed_ptr.dir, prior.as_ref())
        {
            write_active_incident_ptr(&pstate, &committed_ptr)?;
            return Ok(pstate.join(&committed_ptr.dir));
        }
    }
    let spec = pilot::load_spec(&ctx.root, p)?;
    let pdir_src = pilot::pilot_dir(&ctx.root, p);
    let golden_bytes = std::fs::read(pdir_src.join("golden.jsonl"))?;
    let golden_ids: Vec<String> = pilot::load_vectors(&pdir_src.join("golden.jsonl"))?
        .into_iter()
        .map(|v| v.id)
        .collect();
    let vectors: Vec<Vector> = oracle::public_vectors(ctx, p)?;

    // failing examples of the active bank (F mode), shortest first, ≤ 3
    let f = WasmSlotF::new(bank.active(), &spec);
    let mut fails: Vec<(usize, crate::exec::Outcome, crate::exec::CallStats)> = Vec::new();
    for (i, v) in vectors.iter().enumerate() {
        let (o, st) = f.eval_stats(&v.input);
        if o != v.expect {
            fails.push((i, o, st));
        }
    }
    fails.sort_by_key(|(i, _, _)| (vectors[*i].input.len(), *i));
    let total_failing = fails.len();
    let from_promoted = fails
        .iter()
        .any(|(i, _, _)| !golden_ids.contains(&vectors[*i].id));
    let mut examples: Vec<FailingExample> = Vec::new();
    for (i, o, st) in fails.iter().take(3) {
        let v = &vectors[*i];
        verify_failing_example_input_clean(v)?;
        examples.push(FailingExample {
            vector_id: v.id.clone(),
            input_hex: crate::abi::hex(&v.input),
            input_utf8: std::str::from_utf8(&v.input).ok().map(|s| s.to_string()),
            expected: crate::schema::outcome_expected(&v.expect, pilot::decode(p, &v.expect)),
            actual: crate::schema::outcome_actual(o, pilot::decode(p, o)),
            fuel_used: st.fuel_used,
        });
    }
    let trigger = if prior.is_some() {
        "retry"
    } else if from_promoted {
        "witness_promoted"
    } else if total_failing > 0 {
        "golden_failure"
    } else {
        "manual"
    };
    let witness_summary = if trigger == "witness_promoted" {
        latest_witness_summary(ctx, p)
    } else {
        None
    };

    // prompt
    let mut summary = format!(
        "  - {total_failing} of {} public vectors fail on active_slot.c.\n",
        vectors.len()
    );
    for ex in &examples {
        let v = vectors
            .iter()
            .find(|v| v.id == ex.vector_id)
            .expect("example from vectors");
        summary.push_str(&format!(
            "  - {}: input {} -> expected {}; actual {}\n",
            ex.vector_id,
            describe_input(&v.input),
            describe_outcome_expected(&ex.expected),
            describe_outcome_actual(&ex.actual)
        ));
    }
    let retry = prior.as_ref().map(retry_section).unwrap_or_default();
    let prompt = render_prompt(
        &incident_id,
        p,
        &binding,
        summary.trim_end(),
        &retry,
        spec.fuel_base,
        spec.fuel_per_byte,
        &spec.error_codes,
        &clang_argv_display(),
    )?;

    // base files (home paths rewritten first so incident.json can record the count)
    let active_src = bank.source(ctx, pos_of(&hv.active))?;
    let mut public = golden_bytes.clone();
    let pp = ctx.state.join(p.name()).join("promoted.jsonl");
    crate::fsx::check_no_reparse(&pp)?;
    if pp.exists() {
        if !public.is_empty() && *public.last().expect("non-empty") != b'\n' {
            public.push(b'\n');
        }
        public.extend(std::fs::read(&pp)?);
    }
    let mut base: Vec<(String, Vec<u8>)> = vec![
        ("prompt-doctor.md".into(), prompt.into_bytes()),
        (
            "slot_abi.h".into(),
            crate::abi::SLOT_ABI_H.as_bytes().to_vec(),
        ),
        ("active_slot.c".into(), active_src),
        (
            "pilot_spec.md".into(),
            std::fs::read(pdir_src.join("SPEC.md"))?,
        ),
        ("public_vectors.jsonl".into(), public),
    ];
    let mut home_rewrites = 0usize;
    for (_, b) in base.iter_mut() {
        let (nb, n) = rewrite_home(b);
        *b = nb;
        home_rewrites += n;
    }

    let mut incident = Incident {
        schema: INCIDENT_SCHEMA.into(),
        incident_id: incident_id.clone(),
        created_utc: crate::schema::now_utc(),
        pilot: p.name().into(),
        binding: binding.clone(),
        abi_constraints: AbiConstraints::v1(spec.fuel_base, spec.fuel_per_byte),
        trigger: trigger.into(),
        failure_evidence: FailureEvidence {
            failing_examples: examples,
            prior_receipt: prior
                .as_ref()
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)),
            witness_summary,
        },
        files: base.iter().map(|(r, b)| file_entry(r, b)).collect(),
        secret_scrub: SecretScrub {
            scanned: true,
            home_paths_rewritten: home_rewrites,
            witness_firewall_verified: true,
        },
    };
    let mut inc_bytes = serde_json::to_vec_pretty(&incident)
        .map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))?;
    let (rw, n2) = rewrite_home(&inc_bytes);
    if n2 > 0 {
        incident.secret_scrub.home_paths_rewritten = home_rewrites + n2;
        inc_bytes = rewrite_home(
            &serde_json::to_vec_pretty(&incident)
                .map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))?,
        )
        .0;
    } else {
        inc_bytes = rw;
    }

    // pack-1.txt (dot-harness format) + manifest.json
    let mut text_files: Vec<(String, Vec<u8>)> = Vec::new();
    text_files.push(base[0].clone());
    text_files.push(("incident.json".into(), inc_bytes.clone()));
    text_files.extend(base[1..].iter().cloned());
    let mut pack = Vec::new();
    for (rel, b) in &text_files {
        pack.extend(
            format!(
                "=== FILE: {} | LINES: 1..{} | SHA256: {} ===\n",
                rel,
                line_count(b),
                &crate::abi::sha256_hex(b)[..12]
            )
            .into_bytes(),
        );
        pack.extend_from_slice(b);
        if !b.ends_with(b"\n") {
            pack.push(b'\n');
        }
    }
    let mut all = text_files.clone();
    all.push(("pack-1.txt".into(), pack));
    let manifest: Vec<ManifestEntry> = all
        .iter()
        .map(|(rel, b)| ManifestEntry {
            rel: rel.clone(),
            lines: line_count(b),
            sha256: crate::abi::sha256_hex(b),
        })
        .collect();
    all.push((
        "manifest.json".into(),
        serde_json::to_vec_pretty(&manifest)
            .map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))?,
    ));

    // allowlist + final fail-closed scrub on the exact bytes that will be written
    let mut names: Vec<&str> = all.iter().map(|(r, _)| r.as_str()).collect();
    names.sort_unstable();
    let mut allow = PACK_FILES.to_vec();
    allow.sort_unstable();
    if names != allow {
        return Err(SbError::new(
            ErrCode::ErrIo,
            "pack does not match the §5.4 allowlist",
        ));
    }
    let hidden = crate::witness::hidden_inputs(ctx, p)?;
    let before: Vec<Vec<u8>> = all.iter().map(|(_, b)| b.clone()).collect();
    scrub(&mut all, &hidden)?;
    if all.iter().map(|(_, b)| b.clone()).collect::<Vec<_>>() != before {
        return Err(SbError::new(
            ErrCode::ErrSecretLeak,
            "final scrub had to rewrite assembled pack bytes",
        ));
    }

    // Stage all 8 files into a fresh sibling temp dir, verify exact allowlist, then atomically
    // publish without overwriting any previously published incident dir in-place (S3-03).
    let pstate = ctx.state.join(p.name());
    let incidents_root = pstate.join("incidents");
    ensure_dir(&incidents_root)?;
    let base_name = incident_dir_name(&binding);
    let mut final_name = base_name.clone();
    crate::fsx::check_no_reparse(&incidents_root.join(&final_name))?;
    if incidents_root.join(&final_name).exists() {
        let mut rev = bank.head().ledger_seq + 1;
        loop {
            let cand_name = format!("{base_name}-r{rev}");
            let cand_path = incidents_root.join(&cand_name);
            crate::fsx::check_no_reparse(&cand_path)?;
            if !cand_path.exists() {
                final_name = cand_name;
                break;
            }
            rev += 1;
        }
    }
    let dir_rel = format!("incidents/{final_name}");
    let dir = incidents_root.join(&final_name);
    let tmp_name = format!(
        "tmp-{base_name}-{}-{:08x}",
        std::process::id(),
        crate::fsx::random_u64() as u32
    );
    let tmp_dir = incidents_root.join(&tmp_name);
    let mut tmp_guard = CleanupDir(Some(tmp_dir.clone()));
    ensure_dir(&tmp_dir)?;
    for (rel, b) in &all {
        crate::fsx::atomic_write(&tmp_dir.join(rel), b)?;
    }
    let mut seen: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&tmp_dir)? {
        let entry = entry?;
        let path = entry.path();
        crate::fsx::check_no_reparse(&path)?;
        let fname = entry.file_name().into_string().map_err(|_| {
            SbError::new(
                ErrCode::ErrTampered,
                "non-UTF-8 file in staged incident dir",
            )
        })?;
        if !PACK_FILES.contains(&fname.as_str()) {
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!("unexpected file in incident dir: {fname}"),
            ));
        }
        seen.push(fname);
    }
    seen.sort_unstable();
    if seen.len() != PACK_FILES.len() {
        return Err(SbError::new(
            ErrCode::ErrIo,
            "staged incident dir missing allowlist files",
        ));
    }
    let manifest_sha = all
        .iter()
        .find(|(r, _)| r == "manifest.json")
        .map(|(_, b)| crate::abi::sha256_hex(b))
        .ok_or_else(|| SbError::new(ErrCode::ErrIo, "missing manifest.json bytes"))?;
    let entry = oracle::ledger_entry(
        &bank,
        "stage",
        Actor::Owner,
        None,
        binding.attempt,
        None,
        None,
        None,
        &format!("staged {incident_id} ({trigger}) dir={dir_rel} manifest_sha={manifest_sha}"),
    )?;
    rename_dir_retry(&tmp_dir, &dir)?;
    tmp_guard.0 = None;
    if let Err(err) = bank.record(ctx, lock, entry) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(err);
    }
    let ptr = ActiveIncident {
        incident_id: incident_id.clone(),
        dir: dir_rel.clone(),
    };
    write_active_incident_ptr(&pstate, &ptr)?;
    Ok(dir)
}
// END_BLOCK_STAGE

// START_BLOCK_HEAL
fn g1_failing_ids(
    slot: &crate::exec::Slot,
    spec: &crate::pilot::Spec,
    vectors: &[Vector],
) -> Vec<String> {
    let f = WasmSlotF::new(slot, spec);
    vectors
        .iter()
        .filter(|v| f.eval_stats(&v.input).0 != v.expect)
        .map(|v| v.id.clone())
        .collect()
}

fn delta(base: &[String], cand: &[String]) -> RegressionDelta {
    let mut d = RegressionDelta {
        newly_fixed: base.iter().filter(|x| !cand.contains(x)).cloned().collect(),
        newly_broken: cand.iter().filter(|x| !base.contains(x)).cloned().collect(),
        still_failing: base.iter().filter(|x| cand.contains(x)).cloned().collect(),
    };
    d.newly_fixed.sort();
    d.newly_broken.sort();
    d.still_failing.sort();
    d
}

/// Inspects a post-swap `oracle::GateReport` and extracts typed `G4RecoveryRequired` whenever G4
/// failed to commit `canary_pass` OR failed to roll back/restore the prior active bank (A-S-02).
pub fn g4_recovery_required(new_gen: u64, g4: &oracle::GateReport) -> Option<G4RecoveryRequired> {
    if let Some(rr) = g4.stats.get("recovery_required")
        && rr.get("required").and_then(Value::as_bool) == Some(true)
    {
        let target_gen = rr
            .get("target_gen")
            .and_then(Value::as_u64)
            .unwrap_or(new_gen);
        let phase = rr
            .get("phase")
            .and_then(Value::as_str)
            .unwrap_or("g4_post_swap")
            .to_string();
        let active_wasm_sha256 = rr
            .get("active_wasm_sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let cause_code = rr
            .get("cause_code")
            .and_then(Value::as_str)
            .and_then(ErrCode::parse)
            .unwrap_or(ErrCode::ErrTampered);
        let detail = rr
            .get("detail")
            .and_then(Value::as_str)
            .unwrap_or("post-swap G4 did not complete cleanly")
            .to_string();
        return Some(G4RecoveryRequired {
            target_gen,
            phase,
            active_wasm_sha256,
            cause_code,
            detail,
        });
    }
    if let Some(le) = g4.stats.get("ledger_error") {
        let code_s = le["code"]
            .as_str()
            .or_else(|| le.as_str())
            .unwrap_or("ERR_IO");
        let cause_code = ErrCode::parse(code_s).unwrap_or(ErrCode::ErrIo);
        let detail = le["detail"]
            .as_str()
            .unwrap_or("canary_pass ledger append failed")
            .to_string();
        return Some(G4RecoveryRequired {
            target_gen: new_gen,
            phase: "canary_pass_commit".to_string(),
            active_wasm_sha256: String::new(),
            cause_code,
            detail,
        });
    }
    if g4.receipt.is_none() && g4.marks.g4 != crate::schema::GateMark::Pass {
        return Some(G4RecoveryRequired {
            target_gen: new_gen,
            phase: "g4_incomplete".to_string(),
            active_wasm_sha256: String::new(),
            cause_code: ErrCode::ErrIo,
            detail: "G4 commit did not reach Pass".to_string(),
        });
    }
    None
}

/// Fail-closed check after `oracle::run_g4_with`: if `canary_pass` failed to commit to the
/// ledger or post-swap rollback failed, return a typed `RECOVERY_REQUIRED(gen=...)` error
/// instead of silently emitting `Verdict::Accepted` or auto-retrying (S3-01, A-S-02).
pub fn check_g4_commit_error(new_gen: u64, g4: &oracle::GateReport) -> SbResult<()> {
    if let Some(rec) = g4_recovery_required(new_gen, g4) {
        let msg = if rec.phase == "canary_pass_commit" {
            format!(
                "RECOVERY_REQUIRED(gen={}, phase={}, active_sha={}): swap_active succeeded to gen {}, but canary_pass ledger append failed ({}); reconcile state before retrying",
                rec.target_gen, rec.phase, rec.active_wasm_sha256, rec.target_gen, rec.detail
            )
        } else {
            format!(
                "RECOVERY_REQUIRED(gen={}, phase={}, active_sha={}): swap_active succeeded to gen {}, but G4 did not complete cleanly ({}); reconcile state before retrying",
                rec.target_gen, rec.phase, rec.active_wasm_sha256, rec.target_gen, rec.detail
            )
        };
        return Err(SbError::new(rec.cause_code, msg));
    }
    Ok(())
}

fn write_receipt(
    ctx: &Ctx,
    p: PilotId,
    base_gen: u64,
    attempt: u32,
    r: &Receipt,
) -> SbResult<String> {
    debug_assert!(r.binding.base_gen == base_gen && r.attempt == attempt);
    oracle::write_receipt(ctx, p, r)
}

/// `heal` (§5.9): lock -> CAS -> lint/compile×2 -> cycle/quarantine -> G0..G3 -> store source ->
/// promote (swap, gen+1) -> G4 (canary_pass or auto-rollback). Candidate rejections return
/// Ok(REJECTED receipt, written to receipts/); CAS / lock / integrity problems return Err.
pub fn heal(ctx: &Ctx, p: PilotId, cand: Candidate, seed: u64) -> SbResult<Receipt> {
    let lock = lock_pilot_existing(&ctx.state, p)?;
    heal_locked(ctx, p, &lock, cand, seed)
}

/// Single-lock `heal` helper for callers (such as `src/inbox.rs`) that already hold `StateLock`.
pub fn heal_locked(
    ctx: &Ctx,
    p: PilotId,
    lock: &crate::fsx::StateLock,
    cand: Candidate,
    seed: u64,
) -> SbResult<Receipt> {
    verify_lock_pilot(p, lock)?;
    let mut bank = Bank::load(ctx, p)?;
    let hv = oracle::head_view(&bank);
    let b = &cand.binding;
    bank.check_cas(&b.spec_sha256, b.base_gen, &b.base_wasm_sha256, b.attempt)?;
    let fresh_spec = crate::bank::spec_sha(ctx, p)?;
    if fresh_spec != hv.spec_sha {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            "pilot spec files changed since head was written",
        ));
    }
    let expected = current_binding(&bank);
    if *b != expected {
        return Err(SbError::new(
            ErrCode::ErrBindingMismatch,
            "echoed binding differs from the current incident binding",
        ));
    }
    let attempt = b.attempt;
    let incident_id = incident_id_for(p, b);
    let base_gen = hv.head_gen;
    let mut rc = ReceiptCtx {
        pilot: p,
        incident_id: Some(incident_id.clone()),
        attempt,
        attempts_remaining: MAX_ATTEMPTS.saturating_sub(hv.attempts_used),
        binding: ReceiptBinding {
            spec_sha256: hv.spec_sha.clone(),
            base_gen,
            base_wasm_sha256: hv.active_wasm_sha.clone(),
            candidate_src_sha256: crate::abi::sha256_hex(&cand.src),
            candidate_wasm_sha256: None,
        },
        seed,
        bank_active_sha256: hv.active_wasm_sha.clone(),
    };

    // reject helper: receipt + heal_reject ledger line (attempt consumed iff the failure is at G1+)
    let reject = |bank: &mut Bank,
                  rc: &mut ReceiptCtx,
                  f: Failure,
                  regression: Option<RegressionDelta>|
     -> SbResult<Receipt> {
        let consumed = f.gate().map(|g| g >= 1).unwrap_or(false);
        if consumed {
            rc.attempts_remaining = MAX_ATTEMPTS.saturating_sub(attempt);
        }
        let marks = oracle::marks_for_failure(f.gate(), false);
        let mut r = oracle::receipt_from(rc, &f);
        r.regression_delta = regression;
        let rel = if consumed {
            write_receipt(ctx, p, base_gen, attempt, &r)?
        } else {
            let next_seq = bank.head().ledger_seq + 1;
            let name = format!("gen-{base_gen}-a{attempt}-seq{next_seq}.json");
            oracle::write_receipt_named(ctx, p, &name, &r)?
        };
        let detail = format!("{} at {}/{}", f.code.as_str(), f.stage, f.check);
        let entry = oracle::ledger_entry(
            bank,
            "heal_reject",
            Actor::Doctor,
            rc.binding.candidate_wasm_sha256.as_deref(),
            attempt,
            Some(marks),
            Some(seed),
            Some(&rel),
            &detail,
        )?;
        bank.record(ctx, lock, entry)?;
        Ok(r)
    };

    // pre: lint + compile×2 + repro + deps
    let build = match oracle::compile_candidate(ctx, &cand.src) {
        Ok(bld) => bld,
        Err(f) => return reject(&mut bank, &mut rc, f, None),
    };
    let wsha = build.wasm_sha256.clone();
    rc.binding.candidate_wasm_sha256 = Some(wsha.clone());
    if bank.is_quarantined(&wsha, &hv.spec_sha) {
        let f = Failure::simple(
            "compile",
            "sha",
            ErrCode::ErrQuarantined,
            "candidate wasm is quarantined under this spec",
        );
        return reject(&mut bank, &mut rc, f, None);
    }
    if bank.is_tried(&wsha) || wsha == hv.active_wasm_sha {
        let f = Failure::simple(
            "compile",
            "sha",
            ErrCode::ErrConvergenceCycle,
            "candidate wasm already tried at this base gen",
        );
        return reject(&mut bank, &mut rc, f, None);
    }

    // G0..G3
    let fun = oracle::funnel(ctx, p, &build.wasm, Some(&wsha), &rc, false);
    let spec = pilot::load_spec(&ctx.root, p)?;
    let vectors = oracle::public_vectors(ctx, p)?;
    let base_failing = g1_failing_ids(bank.active(), &spec, &vectors);
    if let Some(f) = fun.failure {
        let reg = if f.gate().map(|g| g >= 1).unwrap_or(false) {
            Some(delta(&base_failing, &fun.g1_failing))
        } else {
            None
        };
        return reject(&mut bank, &mut rc, f, reg);
    }

    // promote + G4
    crate::bank::store_source(ctx, p, lock, &cand.src)?;
    let new_gen = bank.promote(ctx, lock, &build, fun.marks, Actor::Doctor, attempt)?;
    let mut rc4 = rc.clone();
    rc4.attempts_remaining = MAX_ATTEMPTS.saturating_sub(attempt);
    let g4 = oracle::run_g4_with(ctx, &mut bank, lock, seed, Some(&rc4));
    let g4_rec = g4_recovery_required(new_gen, &g4);
    let reg = Some(delta(&base_failing, &[]));
    let receipt = match g4.receipt {
        Some(mut r) => {
            r.incident_id = Some(incident_id);
            r.attempt = attempt;
            r.attempts_remaining = MAX_ATTEMPTS.saturating_sub(attempt);
            r.binding = rc.binding.clone();
            r.regression_delta = reg;
            if let Some(rec) = g4_rec {
                let _ = write_receipt(ctx, p, base_gen, attempt, &r);
                return Err(SbError::new(
                    rec.cause_code,
                    format!(
                        "RECOVERY_REQUIRED(gen={}, phase={}, active_sha={}): swap_active succeeded to gen {}, G4 failed and recovery is required ({}); reconcile state before retrying",
                        rec.target_gen,
                        rec.phase,
                        rec.active_wasm_sha256,
                        rec.target_gen,
                        rec.detail
                    ),
                ));
            }
            r
        }
        None => {
            check_g4_commit_error(new_gen, &g4)?;
            let now = oracle::head_view(&bank);
            Receipt {
                schema: RECEIPT_SCHEMA.into(),
                verdict: Verdict::Accepted,
                pilot: p.name().into(),
                incident_id: Some(incident_id),
                stage: "g4".into(),
                check: "canary".into(),
                error_code: None,
                attempt,
                attempts_remaining: MAX_ATTEMPTS.saturating_sub(attempt),
                binding: rc.binding.clone(),
                engine: crate::exec::ENGINE_ID.into(),
                seed: Some(oracle::hex16(seed)),
                failing_input: None,
                expected: None,
                actual: None,
                fuel_used: 0,
                fuel_budget: 0,
                diagnostic: format!(
                    "ACCEPTED: gen {base_gen} -> {new_gen}, active {} (G0-G4 pass, {} canaries)",
                    now.active,
                    g4.stats["g4"]["k"].as_u64().unwrap_or(0)
                ),
                compiler_stderr_redacted: None,
                failure_fingerprint: Receipt::fingerprint("g4", "canary", None, None),
                regression_delta: reg,
                bank_active_unchanged: false,
                bank_active_sha256: now.active_wasm_sha,
                witness_summary: None,
            }
        }
    };
    write_receipt(ctx, p, base_gen, attempt, &receipt)?;
    Ok(receipt)
}

/// Single-lock UNSAT/SPEC_CONFLICT persistence helper: validates CAS + spec_sha + current binding,
/// writes `doctor-unsat.md` into the active incident directory (zero attempt consumed), and returns
/// its state-relative path (`incidents/.../doctor-unsat.md`).
pub fn save_unsat_locked(
    ctx: &Ctx,
    p: PilotId,
    lock: &crate::fsx::StateLock,
    binding: &Binding,
    text: &str,
) -> SbResult<String> {
    verify_lock_pilot(p, lock)?;
    // Only an UNSAT bound to the CURRENT incident is stored (no directories for stale bindings).
    let bank = Bank::load(ctx, p)?;
    bank.check_cas(
        &binding.spec_sha256,
        binding.base_gen,
        &binding.base_wasm_sha256,
        binding.attempt,
    )?;
    let fresh_spec = crate::bank::spec_sha(ctx, p)?;
    if fresh_spec != bank.head().spec_sha {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            "pilot spec files changed since head was written",
        ));
    }
    if *binding != current_binding(&bank) {
        return Err(SbError::new(
            ErrCode::ErrBindingMismatch,
            "UNSAT reply bound to a different incident",
        ));
    }
    let pstate = ctx.state.join(p.name());
    let incidents = pstate.join("incidents");
    ensure_dir(&incidents)?;
    let cur_id = incident_id_for(p, binding);
    let mut dir_rel = format!("incidents/{}", incident_dir_name(binding));
    let ptr = pstate.join("active_incident.json");
    crate::fsx::check_no_reparse(&ptr)?;
    let mut matched_ptr = false;
    if ptr.exists()
        && let Ok(a) = serde_json::from_slice::<ActiveIncident>(&std::fs::read(&ptr)?)
        && a.incident_id == cur_id
        && is_safe_incident_dir_rel(&a.dir)
    {
        dir_rel = a.dir;
        matched_ptr = true;
    }
    if !matched_ptr
        && let Some(recovered) =
            recover_active_incident_from_ledger(ctx, &PilotKey::Builtin(p), binding)?
    {
        write_active_incident_ptr(&pstate, &recovered)?;
        dir_rel = recovered.dir;
    }
    let dir = pstate.join(&dir_rel);
    ensure_dir(&dir)?;
    crate::fsx::atomic_write(&dir.join("doctor-unsat.md"), text.as_bytes())?;
    Ok(format!("{dir_rel}/doctor-unsat.md"))
}

/// `heal --from-dot reply.md`: parse; UNSAT/SPEC_CONFLICT text is saved to
/// state/<p>/incidents/gen-<G>-a<N>/doctor-unsat.md and returned as ERR_DOCTOR_UNSAT (no attempt).
pub fn heal_from_dot(ctx: &Ctx, p: PilotId, reply: &str, seed: u64) -> SbResult<Receipt> {
    let parsed = parse_reply_full(reply)?;
    match parsed.body {
        ReplyBody::Candidate(src) => heal(
            ctx,
            p,
            Candidate {
                src,
                binding: parsed.binding,
            },
            seed,
        ),
        ReplyBody::Unsat(text) => {
            let lock = lock_pilot_existing(&ctx.state, p)?;
            let rel = save_unsat_locked(ctx, p, &lock, &parsed.binding, &text)?;
            let first = text
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("UNSAT")
                .to_string();
            Err(SbError::new(
                ErrCode::ErrDoctorUnsat,
                format!("{first}: saved to {rel}"),
            ))
        }
    }
}

/// After a REJECTED heal at G1..G4 with attempts left, stage the next incident with the receipt as
/// retry context (§7.1: the CLI auto-stages attempt+1). Returns the new pack dir, if any.
pub fn restage_after(ctx: &Ctx, p: PilotId, r: &Receipt) -> SbResult<Option<PathBuf>> {
    if r.verdict != Verdict::Rejected || !matches!(r.stage.as_str(), "g1" | "g2" | "g3" | "g4") {
        return Ok(None);
    }
    let lock = lock_pilot_existing(&ctx.state, p)?;
    restage_after_locked(ctx, p, &lock, r)
}

/// Single-lock `restage_after` helper for callers holding `StateLock`.
pub fn restage_after_locked(
    ctx: &Ctx,
    p: PilotId,
    lock: &crate::fsx::StateLock,
    r: &Receipt,
) -> SbResult<Option<PathBuf>> {
    verify_lock_pilot(p, lock)?;
    if r.verdict != Verdict::Rejected || !matches!(r.stage.as_str(), "g1" | "g2" | "g3" | "g4") {
        return Ok(None);
    }
    if r.stage == "g4" && !r.bank_active_unchanged {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!(
                "RECOVERY_REQUIRED(gen={}): refusing silent retry after unrecovered post-swap G4 failure",
                r.binding.base_gen.saturating_add(1)
            ),
        ));
    }
    let bank = Bank::load(ctx, p)?;
    if oracle::head_view(&bank).attempts_used >= MAX_ATTEMPTS {
        return Ok(None);
    }
    drop(bank);
    let path = ctx
        .state
        .join(p.name())
        .join("receipts")
        .join(format!("gen-{}-a{}.json", r.binding.base_gen, r.attempt));
    stage_locked(ctx, p, lock, Some(&path)).map(Some)
}

/// Marks used for heal rejections before G0 (exported for tests / UI).
pub fn pre_gate_marks() -> GateMarks {
    GateMarks::all_skip()
}
// END_BLOCK_HEAL

// START_BLOCK_V2_PILOT_KEY
fn verify_lock_key<L: PilotLockRef>(key: &PilotKey, lock: &L) -> SbResult<()> {
    if lock.pilot_name() != key.name() {
        return Err(SbError::new(
            ErrCode::ErrLocked,
            format!(
                "pilot lock mismatch: expected {}, got {}",
                key.name(),
                lock.pilot_name()
            ),
        ));
    }
    Ok(())
}

/// Binding derived from a `KeyHead` (works cleanly for read-only `ReadonlyBank` and `BankCore`).
pub fn current_binding_for_head(head: &KeyHead) -> Binding {
    let hv = oracle::head_view_for_key_head(head);
    Binding {
        spec_sha256: hv.spec_sha,
        abi_h_sha256: crate::abi::abi_h_sha256(),
        base_gen: hv.head_gen,
        base_bank: hv.active,
        base_wasm_sha256: hv.active_wasm_sha,
        base_source_sha256: hv.active_src_sha,
        attempt: hv.attempts_used + 1,
        max_attempts: MAX_ATTEMPTS,
    }
}

/// Binding derived from a loaded `BankCore`.
pub fn current_binding_for_core(bank: &BankCore) -> Binding {
    current_binding_for_head(bank.head())
}

/// `<key>-g<G>-a<N>-<8hex>` deterministic incident ID for any `PilotKey`.
pub fn incident_id_for_key(key: &PilotKey, b: &Binding) -> String {
    let bj = serde_json::to_string(b).unwrap_or_default();
    format!(
        "{}-g{}-a{}-{}",
        key.name(),
        b.base_gen,
        b.attempt,
        &crate::abi::sha256_hex(bj.as_bytes())[..8]
    )
}

/// Binding for `heal --src` on any `PilotKey`.
pub fn binding_for_src_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    incident: Option<&Path>,
) -> SbResult<Binding> {
    if let Some(p) = key.as_builtin() {
        return binding_for_src(ctx, p, incident);
    }
    if let Some(path) = incident {
        return Ok(read_incident(path)?.binding);
    }
    let pdir = ctx.state.join(key.name());
    let ptr = pdir.join("active_incident.json");
    crate::fsx::check_no_reparse(&ptr)?;
    if ptr.exists() {
        let a: ActiveIncident = serde_json::from_slice(&std::fs::read(&ptr)?).map_err(|e| {
            SbError::new(
                ErrCode::ErrStaleIncident,
                format!("active_incident.json: {e}"),
            )
        })?;
        if is_safe_incident_dir_rel(&a.dir) {
            let path = pdir.join(&a.dir).join("incident.json");
            if path.exists() {
                return Ok(read_incident(&path)?.binding);
            }
        }
    }
    let bank = BankCore::load(ctx, key, pilots_dir)?;
    let cur = current_binding_for_core(&bank);
    if let Some(recovered) = recover_active_incident_from_ledger(ctx, key, &cur)? {
        return Ok(read_incident(&pdir.join(&recovered.dir).join("incident.json"))?.binding);
    }
    Ok(cur)
}

#[allow(clippy::too_many_arguments)]
pub fn render_prompt_for_key(
    incident_id: &str,
    key: &PilotKey,
    binding: &Binding,
    failure_summary: &str,
    retry_section: &str,
    fuel_base: u64,
    fuel_per_byte: u64,
    error_codes: &[i32],
    clang_argv: &str,
) -> SbResult<String> {
    let codes: Vec<String> = error_codes.iter().map(|c| c.to_string()).collect();
    let attempt_s = binding.attempt.to_string();
    let max_attempts_s = binding.max_attempts.to_string();
    let binding_json = serde_json::to_string_pretty(binding).unwrap_or_default();
    let fuel_s = format!("fuel_base={fuel_base}, fuel_per_byte={fuel_per_byte}");
    let err_codes_s = format!(
        "{} (pilot) and -100 -101 -102 (ABI, emitted by SLOT_DEFINE)",
        codes.join(" ")
    );

    let mut out =
        String::with_capacity(TEMPLATE.len() + failure_summary.len() + retry_section.len() + 512);
    let mut rest = TEMPLATE;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or_else(|| {
            SbError::new(
                ErrCode::ErrIo,
                "prompt-doctor template has an unclosed placeholder",
            )
        })?;
        let k = &after[..end];
        let val = match k {
            "INCIDENT_ID" => incident_id,
            "PILOT" => key.name(),
            "ATTEMPT" => &attempt_s,
            "MAX_ATTEMPTS" => &max_attempts_s,
            "BINDING_JSON" => &binding_json,
            "FAILURE_SUMMARY" => failure_summary,
            "RETRY_SECTION" => retry_section,
            "FUEL" => &fuel_s,
            "ERROR_CODES" => &err_codes_s,
            "CLANG_ARGV" => clang_argv,
            _ => {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!("prompt-doctor template has an unknown placeholder {{{{{k}}}}}"),
                ));
            }
        };
        out.push_str(val);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn latest_witness_summary_for_key(ctx: &Ctx, key: &PilotKey) -> Option<WitnessSummary> {
    let rdir = ctx.state.join(key.name()).join("receipts");
    crate::fsx::check_no_reparse(&rdir).ok()?;
    let mut best: Option<(u64, WitnessSummary)> = None;
    for e in std::fs::read_dir(rdir).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(seq) = name
            .strip_prefix("witness-")
            .and_then(|s| s.strip_suffix(".json"))
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        let path = e.path();
        if crate::fsx::check_no_reparse(&path).is_err() {
            continue;
        }
        let Ok(b) = std::fs::read(&path) else {
            continue;
        };
        let Ok(v) = serde_json::from_slice::<Value>(&b) else {
            continue;
        };
        let ws = &v["witness_summary"];
        if let Some(n) = ws["failed_count"].as_u64() {
            let s = WitnessSummary {
                failed_count: n as usize,
                class: ws["class"].as_str().map(|x| x.to_string()),
            };
            if best.as_ref().map(|(b, _)| seq > *b).unwrap_or(true) {
                best = Some((seq, s));
            }
        }
    }
    best.map(|(_, s)| s)
}

/// `stage` for any `PilotKey` (zero oracle calls: witness firewall reads raw hidden bytes via
/// `witness::hidden_inputs_for_key` -> `pilot::load_hidden_inputs_only`). Bounds and parses
/// `--retry-from` BEFORE acquiring pilot lock (A-S-04).
pub fn stage_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    retry_from: Option<&Path>,
) -> SbResult<PathBuf> {
    let pdir = ctx.state.join(key.name());
    crate::fsx::check_no_reparse(&ctx.state)?;
    crate::fsx::check_no_reparse(&pdir)?;
    if !pdir.exists() || !pdir.is_dir() {
        return Err(SbError::new(
            ErrCode::ErrStateMissing,
            format!(
                "pilot {} is not initialized (missing state dir)",
                key.name()
            ),
        ));
    }
    // A-S-04: bound & parse retry receipt BEFORE acquiring pilot lock.
    let prepared = match retry_from {
        Some(path) => Some(prepare_retry_receipt(ctx, key.name(), path)?),
        None => None,
    };
    let lock = crate::fsx::lock_key_existing(&ctx.state, key)?;
    stage_for_key_locked_with_prepared(ctx, key, pilots_dir, &lock, prepared.as_ref())
}

/// Single-lock `stage` helper for any `PilotKey` (`StateLock` or `KeyLock`).
pub fn stage_for_key_locked<L: PilotLockRef>(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    lock: &L,
    retry_from: Option<&Path>,
) -> SbResult<PathBuf> {
    let prepared = match retry_from {
        Some(path) => Some(prepare_retry_receipt(ctx, key.name(), path)?),
        None => None,
    };
    stage_for_key_locked_with_prepared(ctx, key, pilots_dir, lock, prepared.as_ref())
}

fn stage_for_key_locked_with_prepared<L: PilotLockRef>(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    lock: &L,
    prepared: Option<&PreparedRetryReceipt>,
) -> SbResult<PathBuf> {
    verify_lock_key(key, lock)?;
    let mut bank = BankCore::load_locked(ctx, key, pilots_dir, lock)?;
    let hv = oracle::head_view_for_core(&bank);
    if hv.attempts_used >= MAX_ATTEMPTS {
        return Err(SbError::new(
            ErrCode::ErrAttemptsExhausted,
            format!("{} attempts used at gen {}", hv.attempts_used, hv.head_gen),
        ));
    }
    let fresh_spec = crate::bank::spec_sha_for_key(ctx, key, pilots_dir)?;
    if fresh_spec != hv.spec_sha {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            "pilot spec files changed since head was written",
        ));
    }
    let binding = current_binding_for_core(&bank);
    let incident_id = incident_id_for_key(key, &binding);
    let prior = match prepared {
        Some(prep) => {
            verify_prepared_retry_under_lock(prep, &binding)?;
            Some(prep.receipt.clone())
        }
        None => None,
    };
    // A-S-01: recover missing/stale `active_incident.json` from committed stage ledger entry
    // without minting a new incident directory or ledger entry.
    let pstate = ctx.state.join(key.name());
    if let Some(committed_ptr) = recover_active_incident_from_ledger(ctx, key, &binding)? {
        let existing_ptr = read_active_incident_ptr_opt(&pstate)?;
        if existing_ptr.as_ref() != Some(&committed_ptr)
            && committed_incident_matches_prior(&pstate, &committed_ptr.dir, prior.as_ref())
        {
            write_active_incident_ptr(&pstate, &committed_ptr)?;
            return Ok(pstate.join(&committed_ptr.dir));
        }
    }
    let spec = custom::load_spec_for_key(&ctx.root, key, pilots_dir)?;
    let pdir_src = custom::resolve_pilot_dir(&ctx.root, key, pilots_dir)?;
    let golden_path = pdir_src.join("golden.jsonl");
    crate::fsx::check_no_reparse(&golden_path)?;
    let golden_bytes = std::fs::read(&golden_path)?;
    let golden_ids: Vec<String> = pilot::load_vectors(&golden_path)?
        .into_iter()
        .map(|v| v.id)
        .collect();
    let vectors: Vec<Vector> = oracle::public_vectors_for_key(ctx, key, pilots_dir)?;

    let f = WasmSlotF::new(bank.active(), &spec);
    let mut fails: Vec<(usize, crate::exec::Outcome, crate::exec::CallStats)> = Vec::new();
    for (i, v) in vectors.iter().enumerate() {
        let (o, st) = f.eval_stats(&v.input);
        if o != v.expect {
            fails.push((i, o, st));
        }
    }
    fails.sort_by_key(|(i, _, _)| (vectors[*i].input.len(), *i));
    let total_failing = fails.len();
    let from_promoted = fails
        .iter()
        .any(|(i, _, _)| !golden_ids.contains(&vectors[*i].id));
    let mut examples: Vec<FailingExample> = Vec::new();
    for (i, o, st) in fails.iter().take(3) {
        let v = &vectors[*i];
        verify_failing_example_input_clean(v)?;
        examples.push(FailingExample {
            vector_id: v.id.clone(),
            input_hex: crate::abi::hex(&v.input),
            input_utf8: std::str::from_utf8(&v.input).ok().map(|s| s.to_string()),
            expected: crate::schema::outcome_expected(
                &v.expect,
                custom::decode_for_key(key, &v.expect),
            ),
            actual: crate::schema::outcome_actual(o, custom::decode_for_key(key, o)),
            fuel_used: st.fuel_used,
        });
    }
    let trigger = if prior.is_some() {
        "retry"
    } else if from_promoted {
        "witness_promoted"
    } else if total_failing > 0 {
        "golden_failure"
    } else {
        "manual"
    };
    let witness_summary = if trigger == "witness_promoted" {
        latest_witness_summary_for_key(ctx, key)
    } else {
        None
    };

    let mut summary = format!(
        "  - {total_failing} of {} public vectors fail on active_slot.c.\n",
        vectors.len()
    );
    for ex in &examples {
        let v = vectors
            .iter()
            .find(|v| v.id == ex.vector_id)
            .expect("example from vectors");
        summary.push_str(&format!(
            "  - {}: input {} -> expected {}; actual {}\n",
            ex.vector_id,
            describe_input(&v.input),
            describe_outcome_expected(&ex.expected),
            describe_outcome_actual(&ex.actual)
        ));
    }
    let retry = prior.as_ref().map(retry_section).unwrap_or_default();
    let prompt = render_prompt_for_key(
        &incident_id,
        key,
        &binding,
        summary.trim_end(),
        &retry,
        spec.fuel_base,
        spec.fuel_per_byte,
        &spec.error_codes,
        &clang_argv_display(),
    )?;

    let active_src = bank.source(ctx, pos_of(&hv.active))?;
    let mut public = golden_bytes.clone();
    let pp = crate::bank::promoted_path_for_key(ctx, key);
    crate::fsx::check_no_reparse(&pp)?;
    if pp.exists() {
        if !public.is_empty() && *public.last().expect("non-empty") != b'\n' {
            public.push(b'\n');
        }
        public.extend(std::fs::read(&pp)?);
    }
    let spec_md_path = pdir_src.join("SPEC.md");
    crate::fsx::check_no_reparse(&spec_md_path)?;
    let mut base: Vec<(String, Vec<u8>)> = vec![
        ("prompt-doctor.md".into(), prompt.into_bytes()),
        (
            "slot_abi.h".into(),
            crate::abi::SLOT_ABI_H.as_bytes().to_vec(),
        ),
        ("active_slot.c".into(), active_src),
        ("pilot_spec.md".into(), std::fs::read(&spec_md_path)?),
        ("public_vectors.jsonl".into(), public),
    ];
    let mut home_rewrites = 0usize;
    for (_, b) in base.iter_mut() {
        let (nb, n) = rewrite_home(b);
        *b = nb;
        home_rewrites += n;
    }

    let mut incident = Incident {
        schema: INCIDENT_SCHEMA.into(),
        incident_id: incident_id.clone(),
        created_utc: crate::schema::now_utc(),
        pilot: key.name().into(),
        binding: binding.clone(),
        abi_constraints: AbiConstraints::v1(spec.fuel_base, spec.fuel_per_byte),
        trigger: trigger.into(),
        failure_evidence: FailureEvidence {
            failing_examples: examples,
            prior_receipt: prior
                .as_ref()
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)),
            witness_summary,
        },
        files: base.iter().map(|(r, b)| file_entry(r, b)).collect(),
        secret_scrub: SecretScrub {
            scanned: true,
            home_paths_rewritten: home_rewrites,
            witness_firewall_verified: true,
        },
    };
    let mut inc_bytes = serde_json::to_vec_pretty(&incident)
        .map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))?;
    let (rw, n2) = rewrite_home(&inc_bytes);
    if n2 > 0 {
        incident.secret_scrub.home_paths_rewritten = home_rewrites + n2;
        inc_bytes = rewrite_home(
            &serde_json::to_vec_pretty(&incident)
                .map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))?,
        )
        .0;
    } else {
        inc_bytes = rw;
    }

    let mut text_files: Vec<(String, Vec<u8>)> = Vec::new();
    text_files.push(base[0].clone());
    text_files.push(("incident.json".into(), inc_bytes));
    text_files.extend(base[1..].iter().cloned());
    let mut pack = Vec::new();
    for (rel, b) in &text_files {
        pack.extend(
            format!(
                "=== FILE: {} | LINES: 1..{} | SHA256: {} ===\n",
                rel,
                line_count(b),
                &crate::abi::sha256_hex(b)[..12]
            )
            .into_bytes(),
        );
        pack.extend_from_slice(b);
        if !b.ends_with(b"\n") {
            pack.push(b'\n');
        }
    }
    let mut all = text_files;
    all.push(("pack-1.txt".into(), pack));
    let manifest: Vec<ManifestEntry> = all
        .iter()
        .map(|(rel, b)| ManifestEntry {
            rel: rel.clone(),
            lines: line_count(b),
            sha256: crate::abi::sha256_hex(b),
        })
        .collect();
    all.push((
        "manifest.json".into(),
        serde_json::to_vec_pretty(&manifest)
            .map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))?,
    ));

    let mut names: Vec<&str> = all.iter().map(|(r, _)| r.as_str()).collect();
    names.sort_unstable();
    let mut allow = PACK_FILES.to_vec();
    allow.sort_unstable();
    if names != allow {
        return Err(SbError::new(
            ErrCode::ErrIo,
            "pack does not match the §5.4 allowlist",
        ));
    }
    let hidden = crate::witness::hidden_inputs_for_key(ctx, key, pilots_dir)?;
    let before: Vec<Vec<u8>> = all.iter().map(|(_, b)| b.clone()).collect();
    scrub(&mut all, &hidden)?;
    if all.iter().map(|(_, b)| b.clone()).collect::<Vec<_>>() != before {
        return Err(SbError::new(
            ErrCode::ErrSecretLeak,
            "final scrub had to rewrite assembled pack bytes",
        ));
    }

    let pstate = ctx.state.join(key.name());
    let incidents_root = pstate.join("incidents");
    ensure_dir(&incidents_root)?;
    let base_name = incident_dir_name(&binding);
    let mut final_name = base_name.clone();
    crate::fsx::check_no_reparse(&incidents_root.join(&final_name))?;
    if incidents_root.join(&final_name).exists() {
        let mut rev = bank.head().ledger_seq + 1;
        loop {
            let cand_name = format!("{base_name}-r{rev}");
            let cand_path = incidents_root.join(&cand_name);
            crate::fsx::check_no_reparse(&cand_path)?;
            if !cand_path.exists() {
                final_name = cand_name;
                break;
            }
            rev += 1;
        }
    }
    let dir_rel = format!("incidents/{final_name}");
    let dir = incidents_root.join(&final_name);
    let tmp_name = format!(
        "tmp-{base_name}-{}-{:08x}",
        std::process::id(),
        crate::fsx::random_u64() as u32
    );
    let tmp_dir = incidents_root.join(&tmp_name);
    let mut tmp_guard = CleanupDir(Some(tmp_dir.clone()));
    ensure_dir(&tmp_dir)?;
    for (rel, b) in &all {
        crate::fsx::atomic_write(&tmp_dir.join(rel), b)?;
    }
    let mut seen: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&tmp_dir)? {
        let entry = entry?;
        let path = entry.path();
        crate::fsx::check_no_reparse(&path)?;
        let fname = entry.file_name().into_string().map_err(|_| {
            SbError::new(
                ErrCode::ErrTampered,
                "non-UTF-8 file in staged incident dir",
            )
        })?;
        if !PACK_FILES.contains(&fname.as_str()) {
            return Err(SbError::new(
                ErrCode::ErrTampered,
                format!("unexpected file in incident dir: {fname}"),
            ));
        }
        seen.push(fname);
    }
    seen.sort_unstable();
    if seen.len() != PACK_FILES.len() {
        return Err(SbError::new(
            ErrCode::ErrIo,
            "staged incident dir missing allowlist files",
        ));
    }
    let manifest_sha = all
        .iter()
        .find(|(r, _)| r == "manifest.json")
        .map(|(_, b)| crate::abi::sha256_hex(b))
        .ok_or_else(|| SbError::new(ErrCode::ErrIo, "missing manifest.json bytes"))?;
    let entry = oracle::ledger_entry_for_key(
        &bank,
        "stage",
        Actor::Owner,
        None,
        binding.attempt,
        None,
        None,
        None,
        &format!("staged {incident_id} ({trigger}) dir={dir_rel} manifest_sha={manifest_sha}"),
    )?;
    rename_dir_retry(&tmp_dir, &dir)?;
    tmp_guard.0 = None;
    if let Err(err) = bank.record(ctx, lock, entry) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(err);
    }
    let ptr = ActiveIncident {
        incident_id: incident_id.clone(),
        dir: dir_rel,
    };
    write_active_incident_ptr(&pstate, &ptr)?;
    Ok(dir)
}

/// `heal` for any `PilotKey`, preserving `OracleError` isolation (no attempt consumed on oracle outage).
pub fn heal_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    cand: Candidate,
    seed: u64,
    policy: OraclePolicy,
) -> SbResult<Receipt> {
    let (r, _head) = heal_for_key_with_head(ctx, key, pilots_dir, cand, seed, policy)?;
    Ok(r)
}

/// `heal` for any `PilotKey` returning `(Receipt, KeyHead)` where `KeyHead` is captured atomically
/// under the pilot lock after commit (A-S-03: callers never need an unlocked post-promote reload).
pub fn heal_for_key_with_head(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    cand: Candidate,
    seed: u64,
    policy: OraclePolicy,
) -> SbResult<(Receipt, KeyHead)> {
    let lock = crate::fsx::lock_key_existing(&ctx.state, key)?;
    let (r, _rel, head) =
        heal_for_key_locked_with_rel_and_head(ctx, key, pilots_dir, &lock, cand, seed, policy)?;
    Ok((r, head))
}

/// Single-lock `heal` helper for any `PilotKey`.
pub fn heal_for_key_locked<L: PilotLockRef>(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    lock: &L,
    cand: Candidate,
    seed: u64,
    policy: OraclePolicy,
) -> SbResult<Receipt> {
    let (r, _rel, _head) =
        heal_for_key_locked_with_rel_and_head(ctx, key, pilots_dir, lock, cand, seed, policy)?;
    Ok(r)
}

/// Single-lock `heal` helper for any `PilotKey` returning `(Receipt, receipt_rel_path)`.
/// Strictly isolates `OracleError` (returns `Err(SbError)` without consuming attempt or writing `heal_reject`).
pub fn heal_for_key_locked_with_rel<L: PilotLockRef>(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    lock: &L,
    cand: Candidate,
    seed: u64,
    policy: OraclePolicy,
) -> SbResult<(Receipt, String)> {
    let (r, rel, _head) =
        heal_for_key_locked_with_rel_and_head(ctx, key, pilots_dir, lock, cand, seed, policy)?;
    Ok((r, rel))
}

/// Single-lock `heal` core for any `PilotKey` returning `(Receipt, receipt_rel_path, KeyHead)`
/// pinned to the committed head captured under the lock (A-S-03).
pub fn heal_for_key_locked_with_rel_and_head<L: PilotLockRef>(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    lock: &L,
    cand: Candidate,
    seed: u64,
    policy: OraclePolicy,
) -> SbResult<(Receipt, String, KeyHead)> {
    verify_lock_key(key, lock)?;
    let mut bank = BankCore::load_locked(ctx, key, pilots_dir, lock)?;
    let hv = oracle::head_view_for_core(&bank);
    let b = &cand.binding;
    bank.check_cas(&b.spec_sha256, b.base_gen, &b.base_wasm_sha256, b.attempt)?;
    let fresh_spec = crate::bank::spec_sha_for_key(ctx, key, pilots_dir)?;
    if fresh_spec != hv.spec_sha {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            "pilot spec files changed since head was written",
        ));
    }
    let expected = current_binding_for_core(&bank);
    if *b != expected {
        return Err(SbError::new(
            ErrCode::ErrBindingMismatch,
            "echoed binding differs from the current incident binding",
        ));
    }
    let attempt = b.attempt;
    let incident_id = incident_id_for_key(key, b);
    let base_gen = hv.head_gen;
    let mut rc = KeyReceiptCtx {
        pilot: key.clone(),
        incident_id: Some(incident_id.clone()),
        attempt,
        attempts_remaining: MAX_ATTEMPTS.saturating_sub(hv.attempts_used),
        binding: ReceiptBinding {
            spec_sha256: hv.spec_sha.clone(),
            base_gen,
            base_wasm_sha256: hv.active_wasm_sha.clone(),
            candidate_src_sha256: crate::abi::sha256_hex(&cand.src),
            candidate_wasm_sha256: None,
        },
        seed,
        bank_active_sha256: hv.active_wasm_sha.clone(),
    };

    let reject = |bank: &mut BankCore,
                  rc: &mut KeyReceiptCtx,
                  f: Failure,
                  regression: Option<RegressionDelta>|
     -> SbResult<(Receipt, String, KeyHead)> {
        let consumed = f.gate().map(|g| g >= 1).unwrap_or(false);
        if consumed {
            rc.attempts_remaining = MAX_ATTEMPTS.saturating_sub(attempt);
        }
        let marks = oracle::marks_for_failure(f.gate(), false);
        let mut r = oracle::receipt_from_for_key(rc, &f);
        r.regression_delta = regression;
        let rel = if consumed {
            oracle::write_receipt_for_key(ctx, key, &r)?
        } else {
            let next_seq = bank.head().ledger_seq + 1;
            let name = format!("gen-{base_gen}-a{attempt}-seq{next_seq}.json");
            oracle::write_receipt_named_for_key(ctx, key, &name, &r)?
        };
        let detail = format!("{} at {}/{}", f.code.as_str(), f.stage, f.check);
        let entry = oracle::ledger_entry_for_key(
            bank,
            "heal_reject",
            Actor::Doctor,
            rc.binding.candidate_wasm_sha256.as_deref(),
            attempt,
            Some(marks),
            Some(seed),
            Some(&rel),
            &detail,
        )?;
        bank.record(ctx, lock, entry)?;
        let committed_head = bank.head().clone();
        Ok((r, rel, committed_head))
    };

    let build = match oracle::compile_candidate(ctx, &cand.src) {
        Ok(bld) => bld,
        Err(f) => return reject(&mut bank, &mut rc, f, None),
    };
    let wsha = build.wasm_sha256.clone();
    rc.binding.candidate_wasm_sha256 = Some(wsha.clone());
    if bank.is_quarantined(&wsha, &hv.spec_sha) {
        let f = Failure::simple(
            "compile",
            "sha",
            ErrCode::ErrQuarantined,
            "candidate wasm is quarantined under this spec",
        );
        return reject(&mut bank, &mut rc, f, None);
    }
    if bank.is_tried(&wsha) || wsha == hv.active_wasm_sha {
        let f = Failure::simple(
            "compile",
            "sha",
            ErrCode::ErrConvergenceCycle,
            "candidate wasm already tried at this base gen",
        );
        return reject(&mut bank, &mut rc, f, None);
    }

    let mut installed_shas: Vec<String> = Vec::new();
    if let Some(ref s) = hv.a_sha {
        installed_shas.push(s.clone());
    }
    if let Some(ref s) = hv.b_sha {
        installed_shas.push(s.clone());
    }
    let installed_refs: Vec<&str> = installed_shas.iter().map(|s| s.as_str()).collect();

    // OracleError propagates as Err(SbError) WITHOUT consuming an attempt or recording heal_reject!
    let fun = oracle::funnel_for_key(
        ctx,
        key,
        pilots_dir,
        &build.wasm,
        Some(&wsha),
        &rc,
        false,
        policy,
        &installed_refs,
    )
    .map_err(SbError::from)?;

    let spec = custom::load_spec_for_key(&ctx.root, key, pilots_dir)?;
    let vectors = oracle::public_vectors_for_key(ctx, key, pilots_dir)?;
    let base_failing = g1_failing_ids(bank.active(), &spec, &vectors);
    if let Some(f) = fun.failure {
        let reg = if f.gate().map(|g| g >= 1).unwrap_or(false) {
            Some(delta(&base_failing, &fun.g1_failing))
        } else {
            None
        };
        return reject(&mut bank, &mut rc, f, reg);
    }

    // promote + G4 (with OracleError isolation)
    crate::bank::store_source_for_key(ctx, key, lock, &cand.src)?;
    let new_gen = bank.promote(ctx, lock, &build, fun.marks, Actor::Doctor, attempt)?;
    let mut rc4 = rc.clone();
    rc4.attempts_remaining = MAX_ATTEMPTS.saturating_sub(attempt);
    let g4 =
        oracle::run_g4_for_key_with(ctx, &mut bank, lock, pilots_dir, seed, Some(&rc4), policy)?;
    let g4_rec = g4_recovery_required(new_gen, &g4);
    let reg = Some(delta(&base_failing, &[]));
    let receipt = match g4.receipt {
        Some(mut r) => {
            r.incident_id = Some(incident_id);
            r.attempt = attempt;
            r.attempts_remaining = MAX_ATTEMPTS.saturating_sub(attempt);
            r.binding = rc.binding.clone();
            r.regression_delta = reg;
            if let Some(rec) = g4_rec {
                let _ = oracle::write_receipt_for_key(ctx, key, &r);
                return Err(SbError::new(
                    rec.cause_code,
                    format!(
                        "RECOVERY_REQUIRED(gen={}, phase={}, active_sha={}): swap_active succeeded to gen {}, G4 failed and recovery is required ({}); reconcile state before retrying",
                        rec.target_gen,
                        rec.phase,
                        rec.active_wasm_sha256,
                        rec.target_gen,
                        rec.detail
                    ),
                ));
            }
            r
        }
        None => {
            check_g4_commit_error(new_gen, &g4)?;
            let now = oracle::head_view_for_core(&bank);
            Receipt {
                schema: RECEIPT_SCHEMA.into(),
                verdict: Verdict::Accepted,
                pilot: key.name().into(),
                incident_id: Some(incident_id),
                stage: "g4".into(),
                check: "canary".into(),
                error_code: None,
                attempt,
                attempts_remaining: MAX_ATTEMPTS.saturating_sub(attempt),
                binding: rc.binding.clone(),
                engine: crate::exec::ENGINE_ID.into(),
                seed: Some(oracle::hex16(seed)),
                failing_input: None,
                expected: None,
                actual: None,
                fuel_used: 0,
                fuel_budget: 0,
                diagnostic: format!(
                    "ACCEPTED: gen {base_gen} -> {new_gen}, active {} (G0-G4 pass, {} canaries)",
                    now.active,
                    g4.stats["g4"]["k"].as_u64().unwrap_or(0)
                ),
                compiler_stderr_redacted: None,
                failure_fingerprint: Receipt::fingerprint("g4", "canary", None, None),
                regression_delta: reg,
                bank_active_unchanged: false,
                bank_active_sha256: now.active_wasm_sha,
                witness_summary: None,
            }
        }
    };
    let rel = oracle::write_receipt_for_key(ctx, key, &receipt)?;
    let committed_head = bank.head().clone();
    Ok((receipt, rel, committed_head))
}

/// Single-lock UNSAT/SPEC_CONFLICT saver for any `PilotKey`.
pub fn save_unsat_for_key_locked<L: PilotLockRef>(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    lock: &L,
    binding: &Binding,
    text: &str,
) -> SbResult<String> {
    verify_lock_key(key, lock)?;
    let bank = BankCore::load_locked(ctx, key, pilots_dir, lock)?;
    bank.check_cas(
        &binding.spec_sha256,
        binding.base_gen,
        &binding.base_wasm_sha256,
        binding.attempt,
    )?;
    let fresh_spec = crate::bank::spec_sha_for_key(ctx, key, pilots_dir)?;
    if fresh_spec != bank.head().spec_sha {
        return Err(SbError::new(
            ErrCode::ErrStaleIncident,
            "pilot spec files changed since head was written",
        ));
    }
    if *binding != current_binding_for_core(&bank) {
        return Err(SbError::new(
            ErrCode::ErrBindingMismatch,
            "UNSAT reply bound to a different incident",
        ));
    }
    let pstate = ctx.state.join(key.name());
    let incidents = pstate.join("incidents");
    ensure_dir(&incidents)?;
    let cur_id = incident_id_for_key(key, binding);
    let mut dir_rel = format!("incidents/{}", incident_dir_name(binding));
    let ptr = pstate.join("active_incident.json");
    crate::fsx::check_no_reparse(&ptr)?;
    let mut matched_ptr = false;
    if ptr.exists()
        && let Ok(a) = serde_json::from_slice::<ActiveIncident>(&std::fs::read(&ptr)?)
        && a.incident_id == cur_id
        && is_safe_incident_dir_rel(&a.dir)
    {
        dir_rel = a.dir;
        matched_ptr = true;
    }
    if !matched_ptr && let Some(recovered) = recover_active_incident_from_ledger(ctx, key, binding)?
    {
        write_active_incident_ptr(&pstate, &recovered)?;
        dir_rel = recovered.dir;
    }
    let dir = pstate.join(&dir_rel);
    ensure_dir(&dir)?;
    // V2-S2-12: persist immutable content-addressed UNSAT file so distinct UNSAT replies for
    // the same incident never clobber earlier op_id links, while also updating `doctor-unsat.md`
    // as the latest pointer for backward compatibility.
    let text_sha = crate::abi::sha256_hex(text.as_bytes());
    let imm_name = format!("doctor-unsat-{text_sha}.md");
    crate::fsx::atomic_write(&dir.join(&imm_name), text.as_bytes())?;
    crate::fsx::atomic_write(&dir.join("doctor-unsat.md"), text.as_bytes())?;
    Ok(format!("{dir_rel}/{imm_name}"))
}

/// `heal --from-dot` for any `PilotKey`.
pub fn heal_from_dot_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    reply: &str,
    seed: u64,
    policy: OraclePolicy,
) -> SbResult<Receipt> {
    let (r, _head) = heal_from_dot_for_key_with_head(ctx, key, pilots_dir, reply, seed, policy)?;
    Ok(r)
}

/// `heal --from-dot` for any `PilotKey` returning `(Receipt, KeyHead)` captured under the lock
/// (A-S-03).
pub fn heal_from_dot_for_key_with_head(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    reply: &str,
    seed: u64,
    policy: OraclePolicy,
) -> SbResult<(Receipt, KeyHead)> {
    let parsed = parse_reply_full(reply)?;
    match parsed.body {
        ReplyBody::Candidate(src) => heal_for_key_with_head(
            ctx,
            key,
            pilots_dir,
            Candidate {
                src,
                binding: parsed.binding,
            },
            seed,
            policy,
        ),
        ReplyBody::Unsat(text) => {
            let lock = crate::fsx::lock_key_existing(&ctx.state, key)?;
            let rel =
                save_unsat_for_key_locked(ctx, key, pilots_dir, &lock, &parsed.binding, &text)?;
            let first = text
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("UNSAT")
                .to_string();
            Err(SbError::new(
                ErrCode::ErrDoctorUnsat,
                format!("{first}: saved to {rel}"),
            ))
        }
    }
}

/// `restage_after` for any `PilotKey`.
pub fn restage_after_for_key(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    r: &Receipt,
) -> SbResult<Option<PathBuf>> {
    if r.verdict != Verdict::Rejected || !matches!(r.stage.as_str(), "g1" | "g2" | "g3" | "g4") {
        return Ok(None);
    }
    let lock = crate::fsx::lock_key_existing(&ctx.state, key)?;
    restage_after_for_key_locked(ctx, key, pilots_dir, &lock, r)
}

/// Single-lock `restage_after` for any `PilotKey`.
pub fn restage_after_for_key_locked<L: PilotLockRef>(
    ctx: &Ctx,
    key: &PilotKey,
    pilots_dir: Option<&Path>,
    lock: &L,
    r: &Receipt,
) -> SbResult<Option<PathBuf>> {
    verify_lock_key(key, lock)?;
    if r.verdict != Verdict::Rejected || !matches!(r.stage.as_str(), "g1" | "g2" | "g3" | "g4") {
        return Ok(None);
    }
    if r.stage == "g4" && !r.bank_active_unchanged {
        return Err(SbError::new(
            ErrCode::ErrTampered,
            format!(
                "RECOVERY_REQUIRED(gen={}): refusing silent retry after unrecovered post-swap G4 failure",
                r.binding.base_gen.saturating_add(1)
            ),
        ));
    }
    let bank = BankCore::load_locked(ctx, key, pilots_dir, lock)?;
    if oracle::head_view_for_core(&bank).attempts_used >= MAX_ATTEMPTS {
        return Ok(None);
    }
    drop(bank);
    let path = ctx
        .state
        .join(key.name())
        .join("receipts")
        .join(format!("gen-{}-a{}.json", r.binding.base_gen, r.attempt));
    stage_for_key_locked(ctx, key, pilots_dir, lock, Some(&path)).map(Some)
}
// END_BLOCK_V2_PILOT_KEY
