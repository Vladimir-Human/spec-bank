// START_MODULE_CONTRACT
// Module: tests/gates.rs
// Purpose: Comprehensive positive + negative red-check test suite for M-SCHEMA, M-ORACLE, M-DOCTOR,
//   and templates/prompt-doctor.md covering Gate 0..4, ddmin shrinking (including empty input),
//   W != F state-leak rejection, Witness firewall (planted canary + promoted vector coexistence),
//   --from-dot parser (sentinel / line-range citations / UNSAT / SPEC_CONFLICT / malformed),
//   CAS / binding / convergence cycle / quarantine, stage --retry-from reparse rejection,
//   negative proofs, mutant kill matrix, and G4 canary + auto-rollback + quarantine.
// Links: R-GATES.order, R-GATES.active-untouched, R-GOLDEN.exact, R-GOLDEN.promoted-permanent,
//   R-STATELESS.*, R-FUEL.exhaust-classified, R-TRAPS.*, R-DIFF.corpus-10k-seeded, R-DIFF.laws,
//   R-DIFF.mutants-killed, R-CANARY.k64, R-CANARY.sample-gen, R-CANARY.auto-rollback,
//   R-RECEIPT.one-shrunk-counterexample, R-SEC-ROLES.*, R-SEC-FS.no-reparse
// END_MODULE_CONTRACT

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use specbank::abi;
use specbank::bank::{self, Bank, BankPos, Ctx, Status};
use specbank::compiler;
use specbank::doctor::{
    self, BEGIN_MARK, Candidate, END_MARK, PACK_FILES, ReplyBody, SENTINEL, TEMPLATE,
};
use specbank::error::ErrCode;
use specbank::exec::{Outcome, TrapKind};
use specbank::fsx;
use specbank::ledger;
use specbank::oracle::{self, Exec, ExecId};
use specbank::pilot::{self, PilotId};
use specbank::reference;
use specbank::schema::{
    Actor, Binding, FailingInput, GateMark, GateMarks, INCIDENT_SCHEMA, Incident, MAX_ATTEMPTS,
    MAX_HEX_CHARS, ManifestEntry, RECEIPT_SCHEMA, Receipt, Verdict,
};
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
        let path = std::env::temp_dir().join(format!("sb-gates-{tag}-{pid}-{id}-{rnd:08x}"));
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
        let mk = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("mklink /J");
        assert!(mk.status.success(), "mklink /J failed");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("unix symlink dir");
    }
}

fn remove_dir_link(link: &Path) {
    #[cfg(windows)]
    fs::remove_dir(link).unwrap();
    #[cfg(not(windows))]
    fs::remove_file(link).unwrap();
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn dummy_binding() -> Binding {
    Binding {
        spec_sha256: "a".repeat(64),
        abi_h_sha256: abi::abi_h_sha256(),
        base_gen: 1,
        base_bank: "A".to_string(),
        base_wasm_sha256: "b".repeat(64),
        base_source_sha256: "c".repeat(64),
        attempt: 1,
        max_attempts: MAX_ATTEMPTS,
    }
}

fn format_dot_candidate(binding: &Binding, root_cause: &[&str], code: &str) -> String {
    let payload = serde_json::json!({
        "binding": binding,
        "root_cause": root_cause,
    });
    format!(
        "checked: clang compile + public golden vectors pass\n\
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
        "root_cause": ["pilot_spec.md:12-18: conflicting clause"],
    });
    format!(
        "checked: analyzed pilot_spec.md\n\
         not checked: compilation\n\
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

/// Copies the minimal files needed for a pilot (`include/slot_abi.h` + `pilots/<p>/*`) into a
/// temporary repo root so tests can safely plant canaries without touching the real repo.
fn copy_mini_repo(dst_root: &Path, p: PilotId) {
    let src_root = repo_root();
    fs::create_dir_all(dst_root.join("include")).unwrap();
    fs::copy(
        src_root.join("include").join("slot_abi.h"),
        dst_root.join("include").join("slot_abi.h"),
    )
    .unwrap();

    let src_pdir = pilot::pilot_dir(&src_root, p);
    let dst_pdir = pilot::pilot_dir(dst_root, p);
    fs::create_dir_all(dst_pdir.join("hidden")).unwrap();
    for f in ["spec.json", "SPEC.md", "golden.jsonl", "slot.c", "faulty.c"] {
        fs::copy(src_pdir.join(f), dst_pdir.join(f)).unwrap();
    }
    fs::copy(
        src_pdir.join("hidden").join("witness_hidden.jsonl"),
        dst_pdir.join("hidden").join("witness_hidden.jsonl"),
    )
    .unwrap();
}

// ============================================================================
// 1. M-SCHEMA & Prompt Template tests (§5.4, §5.5, §5.6)
// ============================================================================

#[test]
fn schema_wire_formats_fingerprint_hex_cap_and_prompt_template() {
    // Exact enum wire encodings
    assert_eq!(serde_json::to_string(&Actor::Owner).unwrap(), "\"OWNER\"");
    assert_eq!(serde_json::to_string(&Actor::Doctor).unwrap(), "\"DOCTOR\"");
    assert_eq!(
        serde_json::to_string(&Actor::Witness).unwrap(),
        "\"WITNESS\""
    );
    assert_eq!(serde_json::to_string(&Actor::Host).unwrap(), "\"HOST\"");
    assert_eq!(serde_json::to_string(&GateMark::Pass).unwrap(), "\"pass\"");
    assert_eq!(serde_json::to_string(&GateMark::Fail).unwrap(), "\"fail\"");
    assert_eq!(serde_json::to_string(&GateMark::Skip).unwrap(), "\"skip\"");
    assert_eq!(
        serde_json::to_string(&Verdict::Accepted).unwrap(),
        "\"ACCEPTED\""
    );
    assert_eq!(
        serde_json::to_string(&Verdict::Rejected).unwrap(),
        "\"REJECTED\""
    );

    // GateMarks helpers
    let pre = GateMarks::pre_g4_pass();
    assert!(pre.pre_g4_ok());
    assert_eq!(pre.g4, GateMark::Skip);
    let skip = GateMarks::all_skip();
    assert!(!skip.pre_g4_ok());

    // Binding deny_unknown_fields red-check
    let b = dummy_binding();
    let mut val = serde_json::to_value(&b).unwrap();
    val.as_object_mut()
        .unwrap()
        .insert("extra".into(), serde_json::json!(1));
    assert!(
        serde_json::from_value::<Binding>(val).is_err(),
        "Binding must deny unknown fields"
    );

    // Receipt::fingerprint exact formula sha256(stage|check|error_code|failing_input.sha256)
    let input_sha = abi::sha256_hex(b"hello");
    let fp = Receipt::fingerprint(
        "g1",
        "golden",
        Some(ErrCode::ErrGoldenMismatch),
        Some(&input_sha),
    );
    let expected_fp =
        abi::sha256_hex(format!("g1|golden|ERR_GOLDEN_MISMATCH|{input_sha}").as_bytes());
    assert_eq!(fp, expected_fp);

    // FailingInput hex cap <= 1024 hex chars
    let big = vec![0xABu8; 2048];
    let fi = FailingInput::from_bytes(None, &big, false);
    assert_eq!(fi.len, 2048);
    assert_eq!(fi.hex.len(), MAX_HEX_CHARS);
    assert_eq!(fi.sha256, abi::sha256_hex(&big));
    assert!(fi.utf8.is_none());

    // Outcome classification preserves trap kinds (used by shrinker & receipts)
    assert_eq!(oracle::outcome_class(&Outcome::Ok(vec![1])), "ok");
    assert_eq!(oracle::outcome_class(&Outcome::SlotErr(-1)), "slot_err");
    assert_eq!(
        oracle::outcome_class(&Outcome::Trap(TrapKind::FuelExhausted)),
        "trap:FuelExhausted"
    );
    assert_eq!(
        oracle::outcome_class(&Outcome::Trap(TrapKind::MemoryOob)),
        "trap:MemoryOob"
    );
    assert_eq!(
        oracle::outcome_class(&Outcome::Trap(TrapKind::IntDivByZero)),
        "trap:IntDivByZero"
    );
    assert_eq!(
        oracle::outcome_class(&Outcome::AbiViolation("x".into())),
        "abi"
    );
    assert_eq!(
        oracle::outcome_class(&Outcome::HostReject(ErrCode::ErrInputTooLarge)),
        "host_reject"
    );

    // Prompt template §5.5 + S3-11 checks: all 5 blocks, accurate G1/G2/G3/WITNESS wording,
    // required policies, zero banned words, 100% rendered
    for req in [
        "## 1. ENVIRONMENT",
        "## 2. MODE",
        "## 3. TASK",
        "## 4. HOST WILL RUN",
        "## 5. OUTPUT",
        "SCOPE WALL",
        "NO SUBSTITUTION",
        "SPEC CONFLICT",
        "AN EXPERT WOULD NOT SHIP",
        "SELF-CHECK",
        "public_vectors.jsonl",
        "first 512 seeded fuzz inputs",
        "WITNESS",
        BEGIN_MARK,
        END_MARK,
        SENTINEL,
    ] {
        assert!(TEMPLATE.contains(req), "prompt-doctor.md missing {req:?}");
    }
    assert!(
        !TEMPLATE.contains("every public golden vector plus every hidden witness vector"),
        "S3-11: prompt-doctor.md must not claim hidden witness vectors run inside C2/G2b"
    );
    let lower = TEMPLATE.to_ascii_lowercase();
    for banned in ["exploit", "attack", "bypass", "jailbreak"] {
        assert!(
            !lower.contains(banned),
            "prompt-doctor.md must not contain banned word {banned:?}"
        );
    }

    let rendered = doctor::render_prompt(
        "ru-price-normalizer-g1-a1-deadbeef",
        PilotId::RuPriceNormalizer,
        &b,
        "  - 2 of 40 public vectors fail.",
        "",
        50_000,
        400,
        &[-1, -2, -3, -4, -5, -6, -7],
        "clang --target=wasm32 ...",
    )
    .expect("render_prompt must consume all placeholders");
    assert!(
        !rendered.contains("{{"),
        "unfilled placeholder left in rendered prompt"
    );
    assert!(rendered.contains("ru-price-normalizer-g1-a1-deadbeef"));

    // Red-Team Break #5 regression: literal `{{` / `{{RETRY_SECTION}}` inside failing vector evidence
    // MUST NOT trip placeholder error and MUST NOT be double-substituted!
    let rendered_braces = doctor::render_prompt(
        "ru-price-normalizer-g1-a1-deadbeef",
        PilotId::RuPriceNormalizer,
        &b,
        "  - G-001: input utf8 \"100 ₽ {{RETRY_SECTION}} {{UNCLOSED\"",
        "\n- Previous attempt: diagnostic contains {{CLANG_ARGV}}\n",
        50_000,
        400,
        &[-1, -2, -3, -4, -5, -6, -7],
        "clang --target=wasm32 ...",
    )
    .expect("literal {{ in failure_summary/retry_section must not DoS stage");
    assert!(rendered_braces.contains("{{RETRY_SECTION}} {{UNCLOSED"));
    assert!(rendered_braces.contains("diagnostic contains {{CLANG_ARGV}}"));
}

// ============================================================================
// 2. M-ORACLE unit tests: ddmin shrinker (incl. empty input), diff, replay_check
// ============================================================================

#[test]
fn ddmin_shrinker_respects_budget_shrinks_to_minimal_and_tests_empty_input() {
    // 1. Minimal non-empty needle buried inside 120 bytes
    let mut input = vec![b'x'; 50];
    input.extend_from_slice(b"BOOM");
    input.extend_from_slice(&[b'y'; 66]);
    let mut calls = 0usize;
    let shrunk = oracle::shrink(
        &input,
        &mut |x| {
            calls += 1;
            x.windows(4).any(|w| w == b"BOOM")
        },
        256,
    );
    assert_eq!(shrunk, b"BOOM");
    assert!(calls <= 256, "shrink exceeded budget: {calls}");

    // 2. Always-failing predicate MUST shrink all the way down to EMPTY input b""!
    let mut empty_calls = 0usize;
    let shrunk_empty = oracle::shrink(
        b"abcdefghijkl",
        &mut |_| {
            empty_calls += 1;
            true
        },
        256,
    );
    assert_eq!(shrunk_empty, b"", "shrink must test and reach empty input");
    assert!(empty_calls <= 256);

    // 3. Single-byte input with always-failing predicate MUST shrink to b""!
    let shrunk_one = oracle::shrink(b"Z", &mut |_| true, 16);
    assert_eq!(shrunk_one, b"", "1-byte input must shrink to empty input");

    // 4. Empty input stays empty with shrunk=false
    let (res_empty, did_shrink) =
        oracle::shrink_for(PilotId::RuPriceNormalizer, b"", &mut |_| true, 16);
    assert_eq!(res_empty, b"");
    assert!(!did_shrink);

    // 5. Strict budget enforcement: budget=0 -> 0 calls; budget=5 -> <= 5 calls
    let mut c0 = 0usize;
    let r0 = oracle::shrink(
        b"abcdef",
        &mut |_| {
            c0 += 1;
            true
        },
        0,
    );
    assert_eq!(c0, 0);
    assert_eq!(r0, b"abcdef");

    let mut c5 = 0usize;
    let _ = oracle::shrink(
        &[b'a'; 64],
        &mut |_| {
            c5 += 1;
            true
        },
        5,
    );
    assert!(c5 <= 5, "shrink exceeded budget 5: {c5}");

    // 6. Non-reproducing input returns unchanged in 1 call
    let mut c_no = 0usize;
    let r_no = oracle::shrink(
        b"no-fail",
        &mut |_| {
            c_no += 1;
            false
        },
        256,
    );
    assert_eq!(c_no, 1);
    assert_eq!(r_no, b"no-fail");

    // 7. Text pilot code-point-aware shrink keeps valid UTF-8 Cyrillic unit intact
    let ru_in = "Привет мир 1234567890 ₽ ёлка".as_bytes();
    let (ru_shrunk, changed) = oracle::shrink_for(
        PilotId::RuPriceNormalizer,
        ru_in,
        &mut |x| std::str::from_utf8(x).is_ok_and(|s| s.contains('₽')),
        256,
    );
    assert!(changed);
    assert_eq!(ru_shrunk, "₽".as_bytes());

    // 8. SWM frame-aware shrink drops extraneous whole frames while keeping the failing frame
    let f1 = reference::swm::encode_frame(0, 1, 1, b"frame-one-clean");
    let f2 = reference::swm::encode_frame(0, 2, 2, b"BAD");
    let f3 = reference::swm::encode_frame(0, 3, 3, b"frame-three-clean");
    let stream = reference::swm::encode_stream(0, &[f1, f2.clone(), f3]);
    let (swm_shrunk, swm_changed) = oracle::shrink_for(
        PilotId::SwmFrameCodec,
        &stream,
        &mut |x| {
            // Fails iff stream has 8-byte envelope + a valid frame containing "BAD"
            x.len() >= 8 + f2.len() && x.windows(3).any(|w| w == b"BAD")
        },
        256,
    );
    assert!(swm_changed);
    assert!(swm_shrunk.len() < stream.len());
    assert!(swm_shrunk.windows(3).any(|w| w == b"BAD"));
}

type MockEvalFn = Box<dyn FnMut(&[u8]) -> Outcome>;

struct MockExec {
    kind: &'static str,
    f: MockEvalFn,
}

impl Exec for MockExec {
    fn id(&self) -> ExecId {
        ExecId {
            kind: self.kind,
            artifact_sha256: "0".repeat(64),
        }
    }
    fn eval(&mut self, input: &[u8]) -> Outcome {
        (self.f)(input)
    }
}

#[test]
fn diff_replay_check_and_shuffled_order_unit_checks() {
    let corpus: Vec<Vec<u8>> = (0u8..16).map(|i| vec![i, i.wrapping_mul(3)]).collect();
    let f_outs: Vec<Outcome> = corpus.iter().map(|x| Outcome::Ok(x.clone())).collect();

    // diff clean
    let mut o1 = MockExec {
        kind: "reference",
        f: Box::new(|x| Outcome::Ok(x.to_vec())),
    };
    let mut c1 = MockExec {
        kind: "wasm_core_v1",
        f: Box::new(|x| Outcome::Ok(x.to_vec())),
    };
    let rep = oracle::diff(&mut o1, &mut c1, &corpus);
    assert_eq!(rep.n, 16);
    assert!(rep.first_mismatch.is_none());

    // diff stops at first mismatch
    let mut o2 = MockExec {
        kind: "reference",
        f: Box::new(|x| Outcome::Ok(x.to_vec())),
    };
    let mut c2 = MockExec {
        kind: "wasm_core_v1",
        f: Box::new(|x| {
            if x[0] == 7 {
                Outcome::SlotErr(-1)
            } else {
                Outcome::Ok(x.to_vec())
            }
        }),
    };
    let rep2 = oracle::diff(&mut o2, &mut c2, &corpus);
    assert_eq!(rep2.n, 8);
    let (mi, mo, mc) = rep2.first_mismatch.expect("mismatch at index 7");
    assert_eq!(mi, corpus[7]);
    assert_eq!(mo, Outcome::Ok(corpus[7].clone()));
    assert_eq!(mc, Outcome::SlotErr(-1));

    // shuffled_order determinism and permutation
    let s1 = oracle::shuffled_order(32, 0x1234_5678);
    let s2 = oracle::shuffled_order(32, 0x1234_5678);
    let s3 = oracle::shuffled_order(32, 0x9999_AAAA);
    assert_eq!(s1, s2);
    assert_ne!(s1, s3);
    let mut sorted = s1.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, (0..32).collect::<Vec<_>>());

    // replay_check detects stateful drift across calls
    let mut call_n = 0u32;
    let mut leaky = MockExec {
        kind: "wasm_core_v1",
        f: Box::new(move |x| {
            call_n += 1;
            if call_n >= 4 {
                Outcome::Ok(vec![0xFF])
            } else {
                Outcome::Ok(x.to_vec())
            }
        }),
    };
    let rev: Vec<usize> = (0..corpus.len()).rev().collect();
    let hit = oracle::replay_check(&mut leaky, &corpus, &f_outs, &rev).expect("must catch W != F");
    assert_eq!(hit.0, rev[3]);
    assert_eq!(hit.1, Outcome::Ok(vec![0xFF]));
}

// ============================================================================
// 3. M-DOCTOR unit tests: Dot reply parser, scrubber, witness firewall needles
// ============================================================================

#[test]
fn dot_reply_parser_accepts_valid_and_line_ranges_and_rejects_malformed() {
    let b = dummy_binding();
    let good_c = "#include \"slot_abi.h\"\nstatic i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap){(void)in;(void)n;(void)out;(void)cap;return 0;}\nstatic void slot_reset_impl(void){}\nSLOT_DEFINE()";

    // Positive 1: LF + single-line AND range citations (file:42 and file:42-48)
    let reply = format_dot_candidate(
        &b,
        &[
            "active_slot.c:42: single-line citation",
            "active_slot.c:182-198: range citation for GPT-6.3 Astra",
        ],
        good_c,
    );
    let cand = doctor::parse_dot_reply(&reply).expect("valid reply with line ranges must parse");
    assert_eq!(cand.binding, b);
    assert_eq!(std::str::from_utf8(&cand.src).unwrap().trim(), good_c);

    // Positive 2 (SB-P1-5): canonical heal-v2 is raw LF-only; UTF-8 BOM, CRLF, bare CR, and NUL
    // are ALL strictly rejected with ErrDotReplyMalformed.
    let bom_reply = format!("\u{FEFF}{reply}");
    let crlf_reply = reply.replace('\n', "\r\n");
    let nul_reply = reply.replacen("checked:", "checked:\0", 1);
    for (label, bad_enc) in [
        ("UTF-8 BOM", bom_reply),
        ("CRLF line endings", crlf_reply),
        ("embedded NUL byte", nul_reply),
    ] {
        let err = doctor::parse_dot_reply(&bad_enc)
            .err()
            .unwrap_or_else(|| panic!("SB-P1-5: {label} must fail closed"));
        assert_eq!(
            err.code,
            ErrCode::ErrDotReplyMalformed,
            "SB-P1-5: {label} expected ErrDotReplyMalformed, got {err:?}"
        );
    }

    // Positive 2b (S3-09): exact bytes between markers preserved (including trailing spaces/tabs!)
    let ws_code = "#include \"slot_abi.h\"   \nstatic i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap){(void)in;(void)n;(void)out;(void)cap;return 0;}\t  \nstatic void slot_reset_impl(void){}\t\nSLOT_DEFINE()  ";
    let ws_reply = format_dot_candidate(&b, &["active_slot.c:1-4: keep whitespace"], ws_code);
    let cand_ws =
        doctor::parse_dot_reply(&ws_reply).expect("reply with trailing spaces/tabs must parse");
    assert_eq!(
        cand_ws.src,
        format!("\n{ws_code}\n").as_bytes(),
        "S3-09: parse_dot_reply must preserve trailing spaces/tabs byte-for-byte between markers"
    );

    // Positive 3: UNSAT and SPEC_CONFLICT return ReplyBody::Unsat / ErrDoctorUnsat
    let unsat_txt = format_dot_unsat(&b, "UNSAT", "clause §6.1: impossible under 1 MiB");
    let parsed_unsat = doctor::parse_reply_full(&unsat_txt).expect("UNSAT must parse");
    assert!(matches!(parsed_unsat.body, ReplyBody::Unsat(ref s) if s.starts_with("UNSAT")));
    let err_u = doctor::parse_dot_reply(&unsat_txt)
        .err()
        .expect("parse_dot_reply -> ErrDoctorUnsat");
    assert_eq!(err_u.code, ErrCode::ErrDoctorUnsat);
    assert_eq!(err_u.exit_code(), 1);

    let conflict_txt = format_dot_unsat(&b, "SPEC_CONFLICT", "clause A vs clause B");
    let err_c = doctor::parse_dot_reply(&conflict_txt)
        .err()
        .expect("SPEC_CONFLICT -> ErrDoctorUnsat");
    assert_eq!(err_c.code, ErrCode::ErrDoctorUnsat);

    // Positive 3b (INT-01 alignment): untagged ```\nUNSAT AND tagged ```UNSAT / ```SPEC_CONFLICT
    // paired with Block 1 ```json binding MUST all parse cleanly to ReplyBody::Unsat.
    let binding_json = serde_json::to_string_pretty(&serde_json::json!({
        "binding": &b,
        "root_cause": ["pilot_spec.md:12: unreachable"],
    }))
    .unwrap();
    for (label, b2_fence) in [
        ("untagged UNSAT", "```\nUNSAT\nclause §6.1 unreachable\n```"),
        (
            "text-tagged UNSAT",
            "```text\nUNSAT\nclause §6.1 unreachable\n```",
        ),
        (
            "txt-tagged SPEC_CONFLICT",
            "```txt\nSPEC_CONFLICT\nclause A vs clause B\n```",
        ),
        ("tagged UNSAT", "```UNSAT\nclause §6.1 unreachable\n```"),
        (
            "tagged UNSAT with matching header",
            "```UNSAT\nUNSAT\nclause §6.1 unreachable\n```",
        ),
        (
            "tagged SPEC_CONFLICT",
            "```SPEC_CONFLICT\nclause A vs clause B\n```",
        ),
    ] {
        let rep = format!(
            "checked: pilot_spec.md\nnot checked: compilation\n```json\n{binding_json}\n```\n{b2_fence}\n{SENTINEL}\n"
        );
        let parsed = doctor::parse_reply_full(&rep)
            .unwrap_or_else(|e| panic!("{label} must parse cleanly, got {e:?}"));
        assert!(
            matches!(parsed.body, ReplyBody::Unsat(ref s) if s.starts_with("UNSAT") || s.starts_with("SPEC_CONFLICT")),
            "{label} parsed unexpected body: {:?}",
            parsed.body
        );
    }

    // Negative red-checks -> ALL must return ErrDotReplyMalformed!
    let malformed_cases: Vec<(&str, String)> = vec![
        (
            "bare UNSAT without json binding block",
            format!(
                "checked: spec\nnot checked: compile\n```UNSAT\nmissing binding\n```\n{SENTINEL}\n"
            ),
        ),
        ("missing sentinel", reply.replace(SENTINEL, "")),
        ("text after sentinel", format!("{reply}trailing chatter\n")),
        ("duplicate sentinel", format!("{SENTINEL}\n{reply}")),
        ("bare CR", reply.replace('\n', "\r")),
        (
            "too many prose lines",
            format!("l1\nl2\nl3\nl4\nl5\nl6\n{reply}"),
        ),
        (
            "sentinel inside unclosed fence",
            reply.replace("```\n<!-- END_OF_REPORT -->", "<!-- END_OF_REPORT -->"),
        ),
        ("missing BEGIN marker", reply.replace(BEGIN_MARK, "")),
        ("missing END marker", reply.replace(END_MARK, "")),
        (
            "inverted markers",
            format_dot_candidate(&b, &["active_slot.c:1: x"], "")
                .replace(BEGIN_MARK, "TMP")
                .replace(END_MARK, BEGIN_MARK)
                .replace("TMP", END_MARK),
        ),
        (
            "empty candidate body",
            format_dot_candidate(&b, &["active_slot.c:1: x"], "   \n  "),
        ),
        (
            "bad citation without line",
            format_dot_candidate(&b, &["active_slot.c: no line number"], good_c),
        ),
        (
            "bad citation range missing end",
            format_dot_candidate(&b, &["active_slot.c:42-: trailing dash"], good_c),
        ),
        (
            "empty root_cause for candidate",
            format_dot_candidate(&b, &[], good_c),
        ),
        (
            "stray text between blocks",
            reply.replacen("```\n```c", "```\nstray prose\n```c", 1),
        ),
        (
            "extra json key",
            reply.replacen("\"root_cause\":", "\"extra_key\": 1, \"root_cause\":", 1),
        ),
        (
            "extra binding key",
            reply.replacen(
                "\"max_attempts\": 3",
                "\"max_attempts\": 3, \"bogus\": 1",
                1,
            ),
        ),
        (
            "BLOCKED reply",
            format!("BLOCKED: subagent unavailable\n{SENTINEL}\n"),
        ),
        // SB-P1-5 golden corpus: Block 2 strict tag dispatch & canonical framing
        (
            "SB-P1-5: ```c fence containing UNSAT must NEVER classify as UNSAT",
            format!(
                "checked: spec\nnot checked: compile\n```json\n{binding_json}\n```\n```c\nUNSAT\nclause unreachable\n```\n{SENTINEL}\n"
            ),
        ),
        (
            "SB-P1-5: ```c fence containing SPEC_CONFLICT must NEVER classify as UNSAT",
            format!(
                "checked: spec\nnot checked: compile\n```json\n{binding_json}\n```\n```c\nSPEC_CONFLICT\nclause A vs B\n```\n{SENTINEL}\n"
            ),
        ),
        (
            "SB-P1-5: ```UNSAT fence with conflicting SPEC_CONFLICT marker",
            format!(
                "checked: spec\nnot checked: compile\n```json\n{binding_json}\n```\n```UNSAT\nSPEC_CONFLICT\nwrong marker\n```\n{SENTINEL}\n"
            ),
        ),
        (
            "SB-P1-5: ```SPEC_CONFLICT fence with conflicting UNSAT marker",
            format!(
                "checked: spec\nnot checked: compile\n```json\n{binding_json}\n```\n```SPEC_CONFLICT\nUNSAT\nwrong marker\n```\n{SENTINEL}\n"
            ),
        ),
        (
            "SB-P1-5: untagged UNSAT without rationale",
            format!(
                "checked: spec\nnot checked: compile\n```json\n{binding_json}\n```\n```\nUNSAT\n```\n{SENTINEL}\n"
            ),
        ),
        (
            "SB-P1-5: tagged UNSAT with empty body",
            format!(
                "checked: spec\nnot checked: compile\n```json\n{binding_json}\n```\n```UNSAT\n   \n```\n{SENTINEL}\n"
            ),
        ),
        (
            "SB-P1-5: tagged UNSAT with marker line only and no rationale",
            format!(
                "checked: spec\nnot checked: compile\n```json\n{binding_json}\n```\n```UNSAT\nUNSAT\n```\n{SENTINEL}\n"
            ),
        ),
        (
            "SB-P1-5: unsupported Block 2 language tag",
            format!(
                "checked: spec\nnot checked: compile\n```json\n{binding_json}\n```\n```python\nUNSAT\nreason\n```\n{SENTINEL}\n"
            ),
        ),
        (
            "SB-P1-5: uppercase JSON tag on Block 1",
            reply.replacen("```json", "```JSON", 1),
        ),
        (
            "SB-P1-5: tilde fence rejected",
            reply.replacen("```c", "~~~c", 1),
        ),
        (
            "SB-P1-5: double trailing LF after sentinel",
            format!("{reply}\n"),
        ),
        (
            "SB-P1-5: non-64-hex spec_sha256 in binding",
            reply.replacen(&b.spec_sha256, "short_sha", 1),
        ),
        (
            "SB-P1-5: invalid base_bank marker in binding",
            reply.replacen("\"base_bank\": \"A\"", "\"base_bank\": \"C\"", 1),
        ),
    ];
    for (label, bad) in malformed_cases {
        let err = doctor::parse_dot_reply(&bad)
            .err()
            .unwrap_or_else(|| panic!("malformed case {label:?} unexpectedly parsed"));
        assert_eq!(
            err.code,
            ErrCode::ErrDotReplyMalformed,
            "case {label:?} returned {:?} instead of ErrDotReplyMalformed",
            err.code
        );
    }
}

#[test]
fn scrub_home_rewrite_secrets_and_witness_firewall_needles_including_trailing_quote() {
    // 1. Home path rewriting across Windows (\, /, \\) and POSIX (/home/<user>, /Users/<user>)
    let raw = br#"path=C:\Users\alice\repo alt=D:/Users/bob/x json="C:\\Users\\carol\\z""#;
    let (rewritten, count) = doctor::rewrite_home(raw);
    assert_eq!(count, 3);
    assert_eq!(
        String::from_utf8(rewritten).unwrap(),
        r#"path=<HOME>\repo alt=<HOME>/x json="<HOME>\\z""#
    );
    let unix_raw = b"linux=/home/runner/spec-bank mac=/Users/alice/proj";
    let (unix_rewritten, unix_count) = doctor::rewrite_home(unix_raw);
    assert_eq!(unix_count, 2);
    assert_eq!(doctor::find_secret(&unix_rewritten), None);
    assert_eq!(
        String::from_utf8(unix_rewritten).unwrap(),
        "linux=<HOME>/spec-bank mac=<HOME>/proj"
    );

    // 2. Every secret pattern -> ErrSecretLeak (exit 3), never echoing secret value
    //    (Assembled at runtime so zero synthetic secret literals appear in source or rodata.)
    let secrets: Vec<Vec<u8>> = vec![
        ["token sk", "-AbCdEfGh1234567890"].concat().into_bytes(),
        ["ghp", "_1234567890abcdef"].concat().into_bytes(),
        ["github_pat", "_11AABBCCDD"].concat().into_bytes(),
        ["AKIA", "IOSFODNN7EXAMPLE"].concat().into_bytes(),
        ["AIza", "SyA1234567890abcdefghi"].concat().into_bytes(),
        b"Authorization: Bearer supersecrettoken123456".to_vec(),
        ["jwt eyJ", "hbGciOiJIUzI1NiJ9.", "eyJ", "zdWIiOiIxIn0.sig"]
            .concat()
            .into_bytes(),
        ["-----BEGIN ", "RSA PRIVATE KEY-----\nMIIE..."]
            .concat()
            .into_bytes(),
        ["-----BEGIN ", "PRIVATE KEY-----\nMIIE..."]
            .concat()
            .into_bytes(),
        b"bare /Users/ without segment".to_vec(),
        b"bare /home/ without segment".to_vec(),
        b"see auth.json for creds".to_vec(),
        b"dir .codex/config".to_vec(),
        b"check .env or witness_hidden".to_vec(),
    ];
    for pat in &secrets {
        let mut files = vec![("active_slot.c".to_string(), pat.clone())];
        let err = doctor::scrub(&mut files, &[]).err().unwrap_or_else(|| {
            panic!(
                "secret pattern {:?} was not rejected",
                String::from_utf8_lossy(pat)
            )
        });
        assert_eq!(err.code, ErrCode::ErrSecretLeak);
        assert_eq!(err.exit_code(), 3);
    }
    // Unrewritten POSIX home paths are still directly caught by find_secret:
    assert_eq!(doctor::find_secret(b"/Users/alice/secret"), Some("/Users/"));
    assert_eq!(doctor::find_secret(b"/home/bob/secret"), Some("/home/"));

    // 3. Witness firewall needles: empty exempt; 1..3 B quoted token only; >=4 B hex; >=8 B raw + json_escaped
    //    CRITICAL: hidden input ending in '"' MUST NOT corrupt its JSON-escaped needle!
    let hidden_trailing_quote = b"price 100 \"quoted\"".to_vec(); // len 18, ends in '"'
    let hidden_short = vec![0x0Au8, 0x0Bu8]; // len 2 -> only quoted "\"0a0b\"" & sha256
    let hidden_med = vec![0xDE, 0xAD, 0xBE, 0xEF]; // len 4 -> hex lower/upper & sha256
    let hidden_list = vec![
        Vec::new(),
        hidden_short.clone(),
        hidden_med.clone(),
        hidden_trailing_quote.clone(),
    ];

    // Verify exact json_escaped needle for hidden input ending in '"' preserves trailing `\"`
    let needles = doctor::witness_needles(&hidden_list);
    let expected_json_esc = br#"price 100 \"quoted\""#.to_vec();
    assert!(
        needles
            .iter()
            .any(|(_, kind, bytes)| *kind == "json_escaped" && *bytes == expected_json_esc),
        "json_escaped needle for trailing-quote hidden input was corrupted: {:?}",
        needles
            .iter()
            .filter(|(_, k, _)| *k == "json_escaped")
            .map(|(_, _, b)| String::from_utf8_lossy(b).into_owned())
            .collect::<Vec<_>>()
    );

    // Clean pack with bare "0a0b" substring (unquoted) MUST pass (short inputs only check quoted JSON token)
    let mut clean_files = vec![(
        "incident.json".to_string(),
        b"normal hex 0a0b in comment".to_vec(),
    )];
    let scrub_ok =
        doctor::scrub(&mut clean_files, &hidden_list).expect("clean pack must pass scrub");
    assert_eq!(scrub_ok["witness_firewall_verified"], true);

    // Quoted short hex token "\"0a0b\"" -> ErrWitnessLeak (exit 3)
    let mut leak_short = vec![(
        "public_vectors.jsonl".to_string(),
        br#"{"in_hex":"0a0b"}"#.to_vec(),
    )];
    let err_s = doctor::scrub(&mut leak_short, &hidden_list).unwrap_err();
    assert_eq!(err_s.code, ErrCode::ErrWitnessLeak);
    assert_eq!(err_s.exit_code(), 3);

    // Uppercase 4-byte hex "DEADBEEF" -> ErrWitnessLeak
    let mut leak_med = vec![("pack-1.txt".to_string(), b"found DEADBEEF here".to_vec())];
    assert_eq!(
        doctor::scrub(&mut leak_med, &hidden_list).unwrap_err().code,
        ErrCode::ErrWitnessLeak
    );

    // JSON-escaped trailing-quote hidden input inside JSON string -> ErrWitnessLeak (exit 3)
    let mut leak_json = vec![(
        "incident.json".to_string(),
        br#"{"input_utf8":"price 100 \"quoted\""}"#.to_vec(),
    )];
    let err_j = doctor::scrub(&mut leak_json, &hidden_list).unwrap_err();
    assert_eq!(err_j.code, ErrCode::ErrWitnessLeak);
    assert_eq!(err_j.exit_code(), 3);
    assert!(
        !err_j.detail.contains("quoted"),
        "ErrWitnessLeak detail must never echo hidden input text: {}",
        err_j.detail
    );

    // SHA-256 of hidden input -> ErrWitnessLeak
    let hsha = abi::sha256_hex(&hidden_trailing_quote);
    let mut leak_sha = vec![("manifest.json".to_string(), hsha.into_bytes())];
    assert_eq!(
        doctor::scrub(&mut leak_sha, &hidden_list).unwrap_err().code,
        ErrCode::ErrWitnessLeak
    );
}

// ============================================================================
// 4. Real Funnel Tests: Gate 1, Gate 2 (W != F state leak + fuzz contract),
//    Gate 3 (diff + laws), Negative Proofs, Mutant Kill Matrix
// ============================================================================

#[test]
fn funnel_g0_to_g3_accepts_good_and_catches_g1_g2_state_leak_g2_contract_and_g3_diff() {
    let tmp = TempDir::new("funnel");
    let state = tmp.path().join("state");
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;
    let seed = 0x51EC_BA00_0000_0001u64;

    let good_src = fs::read(pilot::pilot_dir(&root, p).join("slot.c")).unwrap();
    let good_text = String::from_utf8(good_src.clone()).unwrap();
    let faulty_src = fs::read(pilot::pilot_dir(&root, p).join("faulty.c")).unwrap();

    // 1. Good slot.c passes pre + G0..G3 completely
    let (good_build, good_rep) = oracle::run_pre_g3(&ctx, p, &good_src, seed);
    assert!(
        good_build.is_some(),
        "good slot.c failed: {:?}",
        good_rep.receipt
    );
    assert!(good_rep.receipt.is_none());
    assert_eq!(good_rep.marks, GateMarks::pre_g4_pass());
    assert_eq!(good_rep.stats["g1"]["pass"], true);
    assert_eq!(good_rep.stats["g2"]["pass"], true);
    assert_eq!(good_rep.stats["g2"]["f_eq_w"]["fwd"], true);
    assert_eq!(good_rep.stats["g2"]["f_eq_w"]["rev"], true);
    assert_eq!(good_rep.stats["g2"]["f_eq_w"]["shuf"], true);
    assert_eq!(good_rep.stats["g3"]["pass"], true);

    // 2. Gate 1 rejection on faulty.c (marks: g0=Pass, g1=Fail, g2..g4=Skip)
    let (bad_b1, rep1) = oracle::run_pre_g3(&ctx, p, &faulty_src, seed);
    assert!(bad_b1.is_none());
    assert_eq!(rep1.marks.g0, GateMark::Pass);
    assert_eq!(rep1.marks.g1, GateMark::Fail);
    assert_eq!(rep1.marks.g2, GateMark::Skip);
    assert_eq!(rep1.marks.g3, GateMark::Skip);
    let r1 = rep1.receipt.expect("G1 receipt");
    assert_eq!(r1.schema, RECEIPT_SCHEMA);
    assert_eq!(r1.verdict, Verdict::Rejected);
    assert_eq!(r1.stage, "g1");
    assert_eq!(r1.check, "golden");
    assert_eq!(r1.error_code, Some(ErrCode::ErrGoldenMismatch));
    assert!(r1.failing_input.is_some());
    assert!(rep1.stats["g1"]["failing_ids"].as_array().unwrap().len() >= 2);

    // 3. Gate 2b W != F state leak rejection: passes G1 (F-mode fresh calls always see ctr==1),
    //    caught at G2b (W-mode reused instance sees ctr>1)!
    let spec = pilot::load_spec(&root, p).unwrap();
    let stateful_text = good_text
        .replacen(
            "static void slot_reset_impl(void) {",
            "static u32 sb_state_leak_ctr = 0u;\nstatic void slot_reset_impl(void) {",
            1,
        )
        .replacen(
            "    return 48;\n}",
            "    sb_state_leak_ctr++;\n    if (sb_state_leak_ctr > 1u) { out[8] ^= 1u; }\n    return 48;\n}",
            1,
        );
    assert_ne!(
        stateful_text, good_text,
        "failed to inject state leak into slot.c"
    );
    let (bad_b2, rep2) = oracle::run_pre_g3(&ctx, p, stateful_text.as_bytes(), seed);
    assert!(bad_b2.is_none());
    assert_eq!(rep2.marks.g0, GateMark::Pass);
    assert_eq!(rep2.marks.g1, GateMark::Pass);
    assert_eq!(rep2.marks.g2, GateMark::Fail);
    assert_eq!(rep2.marks.g3, GateMark::Skip);
    let r2 = rep2.receipt.expect("G2 stateful receipt");
    assert_eq!(r2.stage, "g2");
    assert_eq!(r2.check, "stateful_fwd");
    assert_eq!(r2.error_code, Some(ErrCode::ErrStatefulMismatch));
    let fi2 = r2.failing_input.as_ref().expect("G2 failing_input");
    assert_eq!(
        r2.fuel_budget,
        spec.fuel_budget(fi2.len),
        "S3-08: G2b fuel_budget must match final shrunk failing_input length"
    );

    // 3b (S3-05 + S3-08): G2b shrink MUST preserve BOTH original (F, W) outcome classes AND
    //     fuel stats for the final shrunk input. On call > 1: long inputs (n > 20) return
    //     SlotErr(-1) (class slot_err), whereas short inputs (n <= 20) trap IntDivByZero
    //     (class trap:IntDivByZero). Shrinking MUST NOT swap slot_err into trap:IntDivByZero!
    let class_guard_text = good_text
        .replacen(
            "static void slot_reset_impl(void) {",
            "static u32 sb_cls_ctr = 0u;\nstatic void slot_reset_impl(void) {",
            1,
        )
        .replacen(
            "    out[0] = 1u;\n",
            "    sb_cls_ctr++;\n    if (sb_cls_ctr > 1u) {\n        if (n > 20u) return -1;\n        volatile u32 z = 0u;\n        out[0] = (u8)(1u / z);\n    }\n    out[0] = 1u;\n",
            1,
        );
    let (bad_b2_cls, rep2_cls) = oracle::run_pre_g3(&ctx, p, class_guard_text.as_bytes(), seed);
    assert!(bad_b2_cls.is_none());
    assert_eq!(rep2_cls.marks.g1, GateMark::Pass);
    assert_eq!(rep2_cls.marks.g2, GateMark::Fail);
    let r2_cls = rep2_cls.receipt.expect("G2 class-guard receipt");
    assert_eq!(r2_cls.error_code, Some(ErrCode::ErrStatefulMismatch));
    let act_cls = r2_cls.actual.as_ref().expect("actual outcome");
    let fi_cls = r2_cls.failing_input.as_ref().expect("failing_input");
    assert_eq!(
        r2_cls.fuel_budget,
        spec.fuel_budget(fi_cls.len),
        "S3-08: class-guarded G2b fuel_budget must match final input length"
    );
    // S3-GATES-09: Unconditionally assert that G2b first diverges on n > 20 with SlotErr(-1) and
    // shrinking preserves BOTH the original slot_err class (never switching to trap) AND n > 20!
    assert!(
        fi_cls.len > 20,
        "S3-GATES-09: shrinker must not shrink below n>20 into the trap class (len={})",
        fi_cls.len
    );
    assert_eq!(
        act_cls.trap, None,
        "S3-05/S3-GATES-09: shrink must never switch slot_err into a trap"
    );
    assert_eq!(act_cls.ret, Some(-1));

    // Pick a deterministic non-golden Ok fuzz input for G2c and G3a targeted injections
    let golden = pilot::load_vectors(&pilot::pilot_dir(&root, p).join("golden.jsonl")).unwrap();
    let fuzz = pilot::fuzz_inputs(p, seed, 256);
    let target = fuzz
        .iter()
        .find(|x| {
            x.len() >= 6
                && matches!(reference::eval(p, x), Outcome::Ok(_))
                && !golden.iter().any(|g| {
                    g.input.len() == x.len()
                        && g.input[0] == x[0]
                        && g.input[1] == x[1]
                        && g.input[g.input.len() - 1] == x[x.len() - 1]
                })
        })
        .expect("must find non-golden Ok fuzz input")
        .clone();
    let cond = format!(
        "if (n == {}u && in[0] == {}u && in[1] == {}u && in[n - 1u] == {}u)",
        target.len(),
        target[0],
        target[1],
        target[target.len() - 1]
    );

    // 4. Gate 2c fuzz contract rejection (unlisted negative return code -77 on non-golden fuzz input)
    let bad_ret_text = good_text.replacen(
        "    out[0] = 1u;\n",
        &format!("    {cond} return -77;\n    out[0] = 1u;\n"),
        1,
    );
    let (bad_b2c, rep2c) = oracle::run_pre_g3(&ctx, p, bad_ret_text.as_bytes(), seed);
    assert!(bad_b2c.is_none());
    assert_eq!(rep2c.marks.g1, GateMark::Pass);
    assert_eq!(rep2c.marks.g2, GateMark::Fail);
    let r2c = rep2c.receipt.expect("G2c contract receipt");
    assert_eq!(r2c.stage, "g2");
    assert_eq!(r2c.check, "fuzz_contract");
    assert_eq!(r2c.error_code, Some(ErrCode::ErrFuzzContract));

    // 5. Gate 3a differential rejection (passes G1 + G2, flips 1 byte on non-golden fuzz input!)
    let g3_text = good_text.replacen(
        "    return 48;\n}",
        &format!("    {cond} {{ out[8] ^= 1u; }}\n    return 48;\n}}"),
        1,
    );
    let (bad_b3, rep3) = oracle::run_pre_g3(&ctx, p, g3_text.as_bytes(), seed);
    assert!(bad_b3.is_none());
    assert_eq!(rep3.marks.g0, GateMark::Pass);
    assert_eq!(rep3.marks.g1, GateMark::Pass);
    assert_eq!(rep3.marks.g2, GateMark::Pass);
    assert_eq!(rep3.marks.g3, GateMark::Fail);
    let r3 = rep3.receipt.expect("G3 diff receipt");
    assert_eq!(r3.stage, "g3");
    assert_eq!(r3.check, "diff");
    assert_eq!(r3.error_code, Some(ErrCode::ErrOracleMismatch));
    assert!(r3.failing_input.is_some());
    assert!(r3.expected.is_some());
    assert!(r3.actual.is_some());

    // 6. Mutant kill matrix on ru-price-normalizer: 100% killed by G1..G3!
    let matrix = oracle::mutant_matrix(&ctx, p, seed).expect("mutant_matrix");
    assert!(matrix.len() >= 4, "expected m1..m3 + faulty.c");
    for row in &matrix {
        assert_eq!(row["killed"], true, "mutant not killed by G1..G3: {row}");
    }
}

#[test]
fn negative_proofs_and_attack_reject_all_evil_fixtures_without_mutating_state() {
    let tmp = TempDir::new("negproofs");
    let state = tmp.path().join("state");
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;

    // Init pilot so state/ exists and we can verify attack leaves everything untouched except 1 ledger line
    let bank = Bank::init(&ctx, p, false, 0xAAAA_BBBB).expect("init faulty");
    let active_sha = bank.active().sha256().to_string();
    let gen_before = bank.head().r#gen;
    let seq_before = bank.head().ledger_seq;

    let r_imp = oracle::attack(&ctx, p, "import").expect("attack import must reject cleanly");
    assert_eq!(r_imp.error_code, Some(ErrCode::ErrWasmImportForbidden));
    assert!(r_imp.bank_active_unchanged);
    assert_eq!(r_imp.bank_active_sha256, active_sha);

    let r_state =
        oracle::attack(&ctx, p, "state_leak").expect("attack state_leak must reject cleanly");
    assert_eq!(r_state.error_code, Some(ErrCode::ErrStatefulMismatch));
    assert_eq!(r_state.stage, "g2");
    assert!(r_state.bank_active_unchanged);

    let reloaded = Bank::load(&ctx, p).expect("reload after attacks");
    assert_eq!(reloaded.head().r#gen, gen_before);
    assert_eq!(reloaded.head().ledger_seq, seq_before + 2);

    // Full negative_proofs suite: every fixture in fixtures/evil/* passes with typed non-null
    // codes, unique fixture coverage, and leaves state/ byte-identical!
    let state_before_neg =
        oracle::tree_hashes(&state).expect("snapshot state before negative_proofs");
    let proofs = oracle::negative_proofs(&ctx).expect("negative_proofs");
    let mut disk_evil: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for ent in fs::read_dir(root.join("fixtures/evil")).expect("read fixtures/evil") {
        let ent = ent.expect("evil fixture dir entry");
        let nm = ent.file_name().to_string_lossy().into_owned();
        if nm.ends_with(".c") || nm.ends_with(".wat") {
            disk_evil.insert(nm);
        }
    }
    assert!(
        proofs.len() >= disk_evil.len() && proofs.len() >= 25,
        "expected >= {} evil fixtures, got {}",
        disk_evil.len(),
        proofs.len()
    );
    let mut seen_fixtures: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for row in &proofs {
        let fx = row["fixture"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("missing fixture name in row: {row}"));
        assert!(
            seen_fixtures.insert(fx.to_string()),
            "duplicate negative proof row for fixture {fx}: {row}"
        );
        assert_eq!(row["pass"], true, "negative proof failed: {row}");
        assert_eq!(
            row["state_unchanged"], true,
            "negative proof mutated state: {row}"
        );
        let exp = row["expected"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("missing/non-string expected in row: {row}"));
        let act = row["actual"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("missing/non-string actual in row: {row}"));
        assert_eq!(exp, act, "negative proof expected != actual: {row}");
    }
    for fx in &disk_evil {
        assert!(
            seen_fixtures.iter().any(|s| s == fx || s.ends_with(fx)),
            "fixtures/evil/{fx} missing from negative_proofs output"
        );
    }
    let state_after_neg =
        oracle::tree_hashes(&state).expect("snapshot state after negative_proofs");
    assert_eq!(
        state_before_neg, state_after_neg,
        "negative_proofs must leave state tree byte-identical"
    );

    // S3-04 regression: tree_hashes must allow missing root, skip .lock while held,
    // propagate read errors on unreadable regular files, and reject reparse points!
    assert!(
        oracle::tree_hashes(&tmp.path().join("does-not-exist"))
            .expect("missing root -> empty map")
            .is_empty()
    );
    {
        let _held = fsx::lock_pilot(&ctx.state, p).expect("hold pilot lock");
        let map = oracle::tree_hashes(&state.join(p.name()))
            .expect("tree_hashes must skip exclusively locked .lock sidecar");
        assert!(map.contains_key("head.json"));
        assert!(!map.contains_key(".lock"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let lock_tmp = TempDir::new("tree-hash-err");
        let locked_file = lock_tmp.path().join("unreadable.bin");
        fs::write(&locked_file, b"secret").unwrap();
        // Open with share_mode(0) so fs::read inside tree_hashes fails with sharing violation!
        let _excl = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_file)
            .expect("open exclusively");
        let err_read = oracle::tree_hashes(lock_tmp.path())
            .expect_err("tree_hashes must propagate read errors instead of dropping files");
        assert_eq!(err_read.code, ErrCode::ErrIo);
        drop(_excl);
    }
    // Reparse point (Windows junction / Unix symlink) inside scanned dir -> ErrReparsePoint (exit 3)
    {
        let mut rp_tmp = TempDir::new("tree-hash-rp");
        let junc_target = tmp.path().join("junc_tree_target");
        fs::create_dir_all(&junc_target).unwrap();
        let junc_sub = rp_tmp.path().join("junc_sub");
        rp_tmp.register_junction(junc_sub.clone());
        #[cfg(windows)]
        {
            let mk = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&junc_sub)
                .arg(&junc_target)
                .output()
                .expect("mklink /J");
            assert!(mk.status.success());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&junc_target, &junc_sub).expect("create symlink");
        }
        let err_rp = oracle::tree_hashes(rp_tmp.path())
            .expect_err("tree_hashes must reject reparse points / symlinks");
        assert_eq!(err_rp.code, ErrCode::ErrReparsePoint);
    }
}

// ============================================================================
// 5. Stage, Witness Firewall (Planted Canary + Promoted Coexistence),
//    --retry-from Reparse Rejection, --from-dot Heal Lifecycle,
//    UNSAT / SPEC_CONFLICT, Cycle / Quarantine, and G4 Canary + Auto-Rollback
// ============================================================================

#[test]
fn stage_coexists_with_promoted_vector_and_trips_fail_closed_on_planted_canary() {
    let p = PilotId::RuPriceNormalizer;

    // Part A: Real witness promotion -> stage SUCCEEDS with promoted vector in public_vectors.jsonl,
    //         while all remaining unpromoted hidden vectors remain completely absent!
    let tmp = TempDir::new("stage-prom");
    let state = tmp.path().join("state");
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");

    let _bank = Bank::init(&ctx, p, false, 0x1111_2222).expect("init faulty");
    // Witness hits faulty Bank A -> promotes 1 hidden vector & marks it consumed (exit 3 no standby)
    let w_err = witness::run(&ctx, p, 32, Some(0x3333_4444)).unwrap_err();
    assert_eq!(w_err.code, ErrCode::ErrBothBanksFailed);

    let pack_dir =
        doctor::stage(&ctx, p, None).expect("stage MUST succeed after witness promotion");
    // Exact 8-file allowlist independently pinned in test (W7-S4-12)
    const EXPECTED_PACK_FILES: [&str; 8] = [
        "active_slot.c",
        "incident.json",
        "manifest.json",
        "pack-1.txt",
        "pilot_spec.md",
        "prompt-doctor.md",
        "public_vectors.jsonl",
        "slot_abi.h",
    ];
    let mut actual_files: Vec<String> = fs::read_dir(&pack_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    actual_files.sort();
    assert_eq!(
        actual_files,
        EXPECTED_PACK_FILES
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
        "staged pack files must match the independently pinned 8-file allowlist"
    );
    let mut impl_pack_files: Vec<&str> = PACK_FILES.to_vec();
    impl_pack_files.sort_unstable();
    assert_eq!(impl_pack_files, EXPECTED_PACK_FILES);

    // Check incident.json metadata + promoted trigger + witness summary
    let inc: Incident =
        serde_json::from_slice(&fs::read(pack_dir.join("incident.json")).unwrap()).unwrap();
    assert_eq!(inc.schema, INCIDENT_SCHEMA);
    assert_eq!(inc.trigger, "witness_promoted");
    assert!(inc.secret_scrub.scanned);
    assert!(inc.secret_scrub.witness_firewall_verified);
    assert!(inc.failure_evidence.witness_summary.is_some());

    // Verify manifest.json covers exact 7 unique payloads (no duplicates, no omissions) + exact digests
    let verify_manifest =
        |dir: &Path, entries: &[ManifestEntry], expected_all: &[&str]| -> Result<(), String> {
            let expected_payloads: BTreeSet<&str> = expected_all
                .iter()
                .copied()
                .filter(|name| *name != "manifest.json")
                .collect();
            if entries.len() != expected_payloads.len() {
                return Err(format!(
                    "expected {} manifest entries, got {}",
                    expected_payloads.len(),
                    entries.len()
                ));
            }
            let mut seen = BTreeSet::new();
            for m in entries {
                if !seen.insert(m.rel.as_str()) {
                    return Err(format!("duplicate manifest entry: {}", m.rel));
                }
                let b = fs::read(dir.join(&m.rel))
                    .map_err(|e| format!("missing manifest file {}: {e}", m.rel))?;
                let got_sha = abi::sha256_hex(&b);
                if got_sha != m.sha256 {
                    return Err(format!(
                        "manifest sha mismatch for {}: expected {}, got {}",
                        m.rel, m.sha256, got_sha
                    ));
                }
            }
            if seen != expected_payloads {
                return Err(format!(
                    "manifest entries {:?} do not match expected payloads {:?}",
                    seen, expected_payloads
                ));
            }
            Ok(())
        };

    let manifest: Vec<ManifestEntry> =
        serde_json::from_slice(&fs::read(pack_dir.join("manifest.json")).unwrap()).unwrap();
    verify_manifest(&pack_dir, &manifest, &EXPECTED_PACK_FILES)
        .expect("real staged manifest must cover all 7 unique payloads with matching digests");

    // W7-S4-12 negative control: a 7-row manifest with a duplicated valid entry and an omitted
    // payload still has valid per-row digests and len==7, yet MUST be rejected!
    let mut dup_omit_manifest = manifest.clone();
    assert!(dup_omit_manifest.len() >= 2);
    let last_idx = dup_omit_manifest.len() - 1;
    dup_omit_manifest[last_idx] = dup_omit_manifest[0].clone();
    let neg_err = verify_manifest(&pack_dir, &dup_omit_manifest, &EXPECTED_PACK_FILES)
        .expect_err("duplicate-and-omission manifest control must fail verification");
    assert!(
        neg_err.contains("duplicate"),
        "expected duplicate diagnostic, got: {neg_err}"
    );

    // Promoted vector MUST appear in public_vectors.jsonl; unpromoted hidden vectors MUST NOT appear anywhere!
    let promoted_text = fs::read_to_string(bank::promoted_path(&ctx, p)).unwrap();
    let staged_public = fs::read_to_string(pack_dir.join("public_vectors.jsonl")).unwrap();
    assert!(
        staged_public.contains(promoted_text.trim()),
        "promoted vector missing from staged public_vectors.jsonl"
    );
    let remaining_hidden = witness::hidden_inputs(&ctx, p).unwrap();
    assert!(!remaining_hidden.is_empty());
    let mut all_pack_bytes: Vec<(String, Vec<u8>)> = PACK_FILES
        .iter()
        .map(|f| (f.to_string(), fs::read(pack_dir.join(f)).unwrap()))
        .collect();
    doctor::scrub(&mut all_pack_bytes, &remaining_hidden).expect("all staged files pass firewall");

    // Part B: Planted hidden canary in active_slot.c -> doctor::stage MUST fail closed
    //         with ErrWitnessLeak (exit 3) and write ZERO files to incidents/!
    let tmp_canary = TempDir::new("stage-canary");
    let mini_root = tmp_canary.path().join("repo");
    let mini_state = tmp_canary.path().join("state");
    copy_mini_repo(&mini_root, p);

    let canary_str = "planted_canary_hidden_99887766\"";
    let hidden_path = pilot::pilot_dir(&mini_root, p)
        .join("hidden")
        .join("witness_hidden.jsonl");
    let mut hidden_raw = fs::read_to_string(&hidden_path).unwrap();
    if !hidden_raw.ends_with('\n') {
        hidden_raw.push('\n');
    }
    hidden_raw.push_str(&format!(
        "{}\n",
        serde_json::json!({
            "id": "W-PRICE-CANARY-PLANT",
            "encoding": "utf8",
            "in": canary_str,
        })
    ));
    fs::write(&hidden_path, hidden_raw).unwrap();

    // Plant the canary inside faulty.c (active_slot.c) as a harmless C comment
    let faulty_path = pilot::pilot_dir(&mini_root, p).join("faulty.c");
    let mut faulty_raw = fs::read_to_string(&faulty_path).unwrap();
    faulty_raw.push_str(&format!("\n/* leak test: {canary_str} */\n"));
    fs::write(&faulty_path, faulty_raw).unwrap();

    let mini_ctx = Ctx::open(&mini_root, Some(&mini_state)).expect("mini Ctx::open");
    let _ = Bank::init(&mini_ctx, p, false, 0x5555_6666).expect("mini init faulty");

    let leak_err = doctor::stage(&mini_ctx, p, None)
        .expect_err("stage MUST fail closed on planted witness canary");
    assert_eq!(leak_err.code, ErrCode::ErrWitnessLeak);
    assert_eq!(leak_err.exit_code(), 3);
    assert!(
        !mini_state
            .join(p.name())
            .join("incidents")
            .join("gen-1-a1")
            .exists(),
        "stage must not write incident dir when witness firewall trips"
    );
    assert!(
        !mini_state
            .join(p.name())
            .join("active_incident.json")
            .exists(),
        "stage must not write active_incident.json when witness firewall trips"
    );
}

#[test]
fn heal_from_dot_lifecycle_unsat_cycle_cas_retry_reparse_and_g4_auto_rollback_quarantine() {
    let mut tmp = TempDir::new("heal-full");
    let state = tmp.path().join("state");
    let root = repo_root();
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;
    let seed = 0x2026_1216_0000_0007u64;

    let bank0 = Bank::init(&ctx, p, false, seed).expect("init faulty");
    let faulty_sha = bank0.active().sha256().to_string();
    let faulty_src = fs::read_to_string(pilot::pilot_dir(&root, p).join("faulty.c")).unwrap();
    let good_src = fs::read_to_string(pilot::pilot_dir(&root, p).join("slot.c")).unwrap();

    // 1. Stage gen-1-a1 + S3-03 re-stage non-clobber check:
    //    Re-staging at the same (gen, attempt) MUST publish into a fresh sibling dir (gen-1-a1-r<seq>),
    //    flip active_incident.json atomically, and leave pack1 completely untouched!
    let pack1 = doctor::stage(&ctx, p, None).expect("stage gen-1-a1");
    let inc1: Incident =
        serde_json::from_slice(&fs::read(pack1.join("incident.json")).unwrap()).unwrap();
    let pack1_inc_bytes = fs::read(pack1.join("incident.json")).unwrap();
    let pack1_man_bytes = fs::read(pack1.join("manifest.json")).unwrap();
    let b1 = inc1.binding.clone();
    assert_eq!(b1.base_gen, 1);
    assert_eq!(b1.attempt, 1);

    let pack1_restaged = doctor::stage(&ctx, p, None).expect("re-stage same gen/attempt");
    assert_ne!(
        pack1_restaged, pack1,
        "S3-03: re-stage must publish to a fresh immutable dir instead of overwriting pack1 in-place"
    );
    assert_eq!(
        fs::read(pack1.join("incident.json")).unwrap(),
        pack1_inc_bytes,
        "S3-03: prior published pack incident.json must stay byte-identical"
    );
    assert_eq!(
        fs::read(pack1.join("manifest.json")).unwrap(),
        pack1_man_bytes,
        "S3-03: prior published pack manifest.json must stay byte-identical"
    );

    // 2. Stale UNSAT reply (wrong base_gen) -> ErrStaleIncident (exit 5), ZERO dirs/files written!
    let mut stale_b = b1.clone();
    stale_b.base_gen = 99;
    let stale_unsat = format_dot_unsat(&stale_b, "UNSAT", "stale attempt");
    let err_su = doctor::heal_from_dot(&ctx, p, &stale_unsat, seed).unwrap_err();
    assert_eq!(err_su.code, ErrCode::ErrStaleIncident);
    assert_eq!(err_su.exit_code(), 5);
    assert!(
        !state
            .join(p.name())
            .join("incidents")
            .join("gen-99-a1")
            .exists()
    );

    // 3. Binding mismatch (CAS tuple matches, non-CAS field differs) -> ErrBindingMismatch (exit 1)
    let mut mismatch_b = b1.clone();
    mismatch_b.base_bank = "B".to_string();
    let mismatch_reply = format_dot_candidate(&mismatch_b, &["active_slot.c:10: x"], &good_src);
    let err_bm = doctor::heal_from_dot(&ctx, p, &mismatch_reply, seed).unwrap_err();
    assert_eq!(err_bm.code, ErrCode::ErrBindingMismatch);
    assert_eq!(err_bm.exit_code(), 1);

    // 4. Valid UNSAT bound to current incident -> ErrDoctorUnsat (exit 1), saves doctor-unsat.md
    //    into the active published pack dir (`pack1_restaged`), consumes ZERO attempts!
    let valid_unsat = format_dot_unsat(&b1, "SPEC_CONFLICT", "clause A contradicts clause B");
    let err_vu = doctor::heal_from_dot(&ctx, p, &valid_unsat, seed).unwrap_err();
    assert_eq!(err_vu.code, ErrCode::ErrDoctorUnsat);
    assert_eq!(err_vu.exit_code(), 1);
    let unsat_file = pack1_restaged.join("doctor-unsat.md");
    assert!(
        unsat_file.exists(),
        "doctor-unsat.md must be saved into active published pack dir"
    );
    assert!(
        fs::read_to_string(&unsat_file)
            .unwrap()
            .contains("SPEC_CONFLICT")
    );
    assert_eq!(Bank::load(&ctx, p).unwrap().head().attempts_used, 0);

    // 5. Resubmitting active bank's exact faulty.c -> ERR_CONVERGENCE_CYCLE, ZERO attempts consumed!
    let same_reply = format_dot_candidate(&b1, &["active_slot.c:182: unchanged"], &faulty_src);
    let r_same =
        doctor::heal_from_dot(&ctx, p, &same_reply, seed).expect("returns REJECTED receipt");
    assert_eq!(r_same.verdict, Verdict::Rejected);
    assert_eq!(r_same.error_code, Some(ErrCode::ErrConvergenceCycle));
    assert_eq!(Bank::load(&ctx, p).unwrap().head().attempts_used, 0);

    // 6. Lint-failing candidate -> precompile reject, ZERO attempts consumed!
    let lint_bad = "#include <stdio.h>\nSLOT_DEFINE()\n";
    let lint_reply = format_dot_candidate(&b1, &["active_slot.c:1: bad include"], lint_bad);
    let r_lint =
        doctor::heal_from_dot(&ctx, p, &lint_reply, seed).expect("returns REJECTED receipt");
    assert_eq!(r_lint.verdict, Verdict::Rejected);
    assert_eq!(r_lint.stage, "precompile");
    assert_eq!(r_lint.error_code, Some(ErrCode::ErrForbiddenInclude));
    assert_eq!(Bank::load(&ctx, p).unwrap().head().attempts_used, 0);

    // 7. Distinct G1-failing candidate (different wasm SHA from active) -> consumes attempt 1!
    let bad_c_distinct = "#include \"slot_abi.h\"\nstatic i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap){(void)in;(void)n;(void)out;(void)cap;return -1;}\nstatic void slot_reset_impl(void){}\nSLOT_DEFINE()\n";
    let g1_reply = format_dot_candidate(
        &b1,
        &["active_slot.c:182-198: partial attempt"],
        bad_c_distinct,
    );
    let r_g1 =
        doctor::heal_from_dot(&ctx, p, &g1_reply, seed).expect("returns G1 REJECTED receipt");
    assert_eq!(r_g1.verdict, Verdict::Rejected);
    assert_eq!(r_g1.stage, "g1");
    assert_eq!(r_g1.error_code, Some(ErrCode::ErrGoldenMismatch));
    assert!(r_g1.regression_delta.is_some());
    assert_eq!(r_g1.attempts_remaining, MAX_ATTEMPTS - 1);
    assert_eq!(Bank::load(&ctx, p).unwrap().head().attempts_used, 1);

    // S3-02 regression: all 3 sequential rejects at (base_gen=1, attempt=1) MUST have 3 distinct,
    // non-overwritten receipt files on disk matching their exact ledger references!
    let rej_entries: Vec<_> = ledger::read_verified(&bank::ledger_path(&ctx, p))
        .unwrap()
        .into_iter()
        .filter(|e| e.event == "heal_reject")
        .collect();
    assert_eq!(rej_entries.len(), 3);
    let mut seen_receipts = std::collections::HashSet::new();
    let expected_codes = [
        ErrCode::ErrConvergenceCycle,
        ErrCode::ErrForbiddenInclude,
        ErrCode::ErrGoldenMismatch,
    ];
    for (entry, want_code) in rej_entries.iter().zip(expected_codes.iter()) {
        let rel = entry
            .receipt
            .as_deref()
            .expect("heal_reject must reference receipt");
        assert!(
            seen_receipts.insert(rel.to_string()),
            "S3-02: duplicate receipt path clobbered earlier reject: {rel}"
        );
        let stored: Receipt =
            serde_json::from_slice(&fs::read(state.join(p.name()).join(rel)).unwrap()).unwrap();
        assert_eq!(
            stored.error_code,
            Some(*want_code),
            "S3-02: receipt {rel} was overwritten with another candidate's error_code"
        );
    }

    // 8. Auto-restage with --retry-from + security checks (outside dir & NTFS junction reparse rejection!)
    let pack2 = doctor::restage_after(&ctx, p, &r_g1)
        .expect("restage_after")
        .expect("attempt 2 pack staged");
    let inc2: Incident =
        serde_json::from_slice(&fs::read(pack2.join("incident.json")).unwrap()).unwrap();
    assert_eq!(inc2.trigger, "retry");
    assert_eq!(inc2.binding.attempt, 2);
    assert!(inc2.failure_evidence.prior_receipt.is_some());

    // Negative red-check: --retry-from outside state/<p>/receipts/ -> ErrBadName (exit 3)
    let r1_path = state.join(p.name()).join("receipts").join("gen-1-a1.json");
    let outside_path = tmp.path().join("escaped-receipt.json");
    fs::copy(&r1_path, &outside_path).unwrap();
    let err_out = doctor::stage(&ctx, p, Some(&outside_path)).unwrap_err();
    assert_eq!(err_out.code, ErrCode::ErrBadName);
    assert_eq!(err_out.exit_code(), 3);

    // Negative red-check (cross-platform): --retry-from via NTFS junction / Unix symlink -> ErrReparsePoint (exit 3)!
    {
        let junc_receipts = tmp.path().join("junc_receipts");
        tmp.register_junction(junc_receipts.clone());
        #[cfg(windows)]
        {
            let mk = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&junc_receipts)
                .arg(state.join(p.name()).join("receipts"))
                .output()
                .expect("spawn mklink /J");
            assert!(
                mk.status.success(),
                "mklink /J failed: {}",
                String::from_utf8_lossy(&mk.stderr)
            );
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(state.join(p.name()).join("receipts"), &junc_receipts)
                .expect("create symlink");
        }
        let err_j = doctor::stage(&ctx, p, Some(&junc_receipts.join("gen-1-a1.json"))).unwrap_err();
        assert_eq!(err_j.code, ErrCode::ErrReparsePoint);
        assert_eq!(err_j.exit_code(), 3);
    }

    // 9. Resubmitting the SAME tried bad_c_distinct at attempt 2 -> ERR_CONVERGENCE_CYCLE, no attempt consumed!
    let b2 = inc2.binding.clone();
    let dup_reply = format_dot_candidate(&b2, &["active_slot.c:1: retry same"], bad_c_distinct);
    let r_dup = doctor::heal_from_dot(&ctx, p, &dup_reply, seed).expect("returns REJECTED receipt");
    assert_eq!(r_dup.error_code, Some(ErrCode::ErrConvergenceCycle));
    assert_eq!(Bank::load(&ctx, p).unwrap().head().attempts_used, 1);

    // 10. Valid fix via --from-dot (with line-range citation) -> G0..G4 PASS, ACCEPTED, gen 1 -> 2, active A -> B!
    let fix_reply = format_dot_candidate(
        &b2,
        &[
            "active_slot.c:182-198: handle all SPEC SP separators",
            "active_slot.c:295-298: scale 1-digit fraction by 10",
        ],
        &good_src,
    );
    let r_ok = doctor::heal_from_dot(&ctx, p, &fix_reply, seed).expect("good heal must succeed");
    assert_eq!(r_ok.verdict, Verdict::Accepted);
    assert_eq!(r_ok.stage, "g4");
    assert_eq!(r_ok.error_code, None);
    assert!(!r_ok.bank_active_unchanged);

    // S3-06 regression: stage --retry-from an ACCEPTED receipt MUST be rejected (ErrBadName, exit 3)!
    let accepted_receipt_path = state.join(p.name()).join("receipts").join("gen-1-a2.json");
    assert!(accepted_receipt_path.is_file());
    let err_acc = doctor::stage(&ctx, p, Some(&accepted_receipt_path))
        .expect_err("S3-06: stage --retry-from ACCEPTED receipt must fail");
    assert_eq!(err_acc.code, ErrCode::ErrBadName);
    assert_eq!(err_acc.exit_code(), 3);

    let mut bank_good = Bank::load(&ctx, p).expect("reload healthy bank");
    assert_eq!(bank_good.head().r#gen, 2);
    assert_eq!(bank_good.head().active, BankPos::B);
    assert_eq!(bank_good.head().status, Status::Healthy);
    assert_eq!(bank_good.head().attempts_used, 0);
    let good_sha = bank_good.active().sha256().to_string();
    assert_ne!(good_sha, faulty_sha);

    // 11. G4 Canary Failure + Auto-Rollback + Permanent Quarantine!
    //     Promote a G0-valid bad slot into standby position A (simulating a post-swap canary failure),
    //     then call oracle::run_g4 -> MUST fail with ErrCanaryFailed, persist receipt BEFORE canary_fail,
    //     quarantine the bad SHA, and auto-rollback gen 3 -> 4 back to healthy Bank B!
    let tc = ctx.toolchain.as_ref().expect("clang toolchain");
    let bad_build = compiler::compile(tc, bad_c_distinct.as_bytes()).expect("compile bad G4 slot");
    let bad_sha = bad_build.wasm_sha256.clone();
    {
        let lock = fsx::lock_pilot(&ctx.state, p).unwrap();
        bank::store_source(&ctx, p, &lock, bad_c_distinct.as_bytes())
            .expect("store source before promote");
        let g3 = bank_good
            .promote(
                &ctx,
                &lock,
                &bad_build,
                GateMarks::pre_g4_pass(),
                Actor::Doctor,
                1,
            )
            .expect("promote bad slot into A for G4 test");
        assert_eq!(g3, 3);
        assert_eq!(bank_good.head().active, BankPos::A);

        let g4_rep = oracle::run_g4(&ctx, &mut bank_good, &lock, seed ^ 0x4444);
        assert_eq!(g4_rep.marks.g4, GateMark::Fail);
        let g4_r = g4_rep.receipt.expect("G4 failure receipt");
        assert_eq!(g4_r.verdict, Verdict::Rejected);
        assert_eq!(g4_r.stage, "g4");
        assert_eq!(g4_r.check, "canary");
        assert_eq!(g4_r.error_code, Some(ErrCode::ErrCanaryFailed));
        assert!(
            g4_r.bank_active_unchanged,
            "active must roll back to previous bank B"
        );
        assert_eq!(g4_r.bank_active_sha256, good_sha);
        let g4_fi = g4_r.failing_input.as_ref().expect("G4 failing_input");
        let pspec = pilot::load_spec(&root, p).unwrap();
        assert_eq!(
            g4_r.fuel_budget,
            pspec.fuel_budget(g4_fi.len),
            "S3-08: G4 fuel_budget must match final shrunk failing_input length"
        );
    }

    // Verify rolled-back state, ledger ordering, receipt existence, and permanent quarantine!
    let after_rb = Bank::load(&ctx, p).expect("reload after G4 auto-rollback");
    assert_eq!(
        after_rb.head().r#gen,
        4,
        "auto-rollback must monotonically bump gen 3 -> 4"
    );
    assert_eq!(after_rb.head().active, BankPos::B);
    assert_eq!(after_rb.head().status, Status::Healthy);
    assert_eq!(after_rb.active().sha256(), good_sha);
    assert!(
        after_rb.is_quarantined(&bad_sha, &after_rb.head().spec_sha),
        "failed G4 candidate must be quarantined under spec_sha"
    );

    let entries = ledger::read_verified(&bank::ledger_path(&ctx, p)).expect("verified ledger");
    let cfail = entries.iter().rev().nth(1).expect("canary_fail entry");
    let rb_entry = entries.last().expect("rollback entry");
    assert_eq!(cfail.event, "canary_fail");
    assert_eq!(cfail.actor, Actor::Host);
    let ref_receipt = cfail
        .receipt
        .as_deref()
        .expect("canary_fail must reference receipt");
    assert!(
        state.join(p.name()).join(ref_receipt).exists(),
        "receipt referenced by canary_fail must exist on disk: {ref_receipt}"
    );
    assert_eq!(rb_entry.event, "rollback");
    assert_eq!(rb_entry.actor, Actor::Host);
    assert_eq!(rb_entry.r#gen, 4);

    // 12. Quarantine enforcement via doctor::heal: submitting the quarantined bad slot -> ErrQuarantined,
    //     ZERO attempts consumed!
    let b_cur = doctor::current_binding(&after_rb);
    let r_quar = doctor::heal(
        &ctx,
        p,
        Candidate {
            src: bad_c_distinct.as_bytes().to_vec(),
            binding: b_cur,
        },
        seed,
    )
    .expect("quarantined heal returns REJECTED receipt");
    assert_eq!(r_quar.verdict, Verdict::Rejected);
    assert_eq!(r_quar.error_code, Some(ErrCode::ErrQuarantined));
    assert_eq!(Bank::load(&ctx, p).unwrap().head().attempts_used, 0);

    // 13. G4 SHA tamper detection: corrupt active bank file on disk right before run_g4 ->
    //     G4 catches ErrBankHashMismatch at g4/sha, quarantines alt_sha, and rollback fails closed
    //     (refusing to swap while disk is tampered) leaving status=Degraded!
    let alt_bad_c = "#include \"slot_abi.h\"\nstatic i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap){(void)in;(void)n;(void)out;(void)cap;return -2;}\nstatic void slot_reset_impl(void){}\nSLOT_DEFINE()\n";
    let alt_build = compiler::compile(tc, alt_bad_c.as_bytes()).expect("compile alt bad slot");
    let alt_sha = alt_build.wasm_sha256.clone();
    let mut bank_t = Bank::load(&ctx, p).unwrap();
    {
        let lock = fsx::lock_pilot(&ctx.state, p).unwrap();
        bank::store_source(&ctx, p, &lock, alt_bad_c.as_bytes())
            .expect("store alt source before promote");
        let g5 = bank_t
            .promote(
                &ctx,
                &lock,
                &alt_build,
                GateMarks::pre_g4_pass(),
                Actor::Doctor,
                1,
            )
            .expect("promote alt slot");
        assert_eq!(g5, 5);
        // Corrupt the active bank file on disk before run_g4 verifies both banks
        let alt_path = bank::bank_wasm_path(&ctx, p, &alt_sha).unwrap();
        let orig = fs::read(&alt_path).unwrap();
        let mut corrupt = orig.clone();
        corrupt[0] ^= 0xFF;
        fs::write(&alt_path, &corrupt).unwrap();

        let g4_sha = oracle::run_g4(&ctx, &mut bank_t, &lock, seed ^ 0x8888);
        assert_eq!(g4_sha.marks.g4, GateMark::Fail);
        let r_sha = g4_sha.receipt.expect("G4 sha failure receipt");
        assert_eq!(r_sha.stage, "g4");
        assert_eq!(r_sha.check, "sha");
        assert_eq!(r_sha.error_code, Some(ErrCode::ErrBankHashMismatch));
        // Bank::rollback re-hashes BOTH banks on disk, so while disk is still tampered it fails closed!
        assert!(!r_sha.bank_active_unchanged);
        assert!(
            r_sha
                .diagnostic
                .contains("rollback failed: ERR_BANK_HASH_MISMATCH")
        );
        assert_eq!(bank_t.head().status, Status::Degraded);
        assert_eq!(bank_t.head().r#gen, 5);
        // Restore bytes so Bank::load re-hashing of both banks succeeds cleanly and confirms quarantine
        fs::write(&alt_path, &orig).unwrap();
    }
    let after_sha = Bank::load(&ctx, p).expect("reload after restoring tampered bank file");
    assert_eq!(after_sha.head().r#gen, 5);
    assert_eq!(after_sha.head().status, Status::Degraded);
    assert!(after_sha.is_quarantined(&alt_sha, &after_sha.head().spec_sha));

    // 14 (S3-01 regression): When all G4 canaries pass but recording `canary_pass` to ledger fails
    //     (simulated via read-only ledger.jsonl), run_g4 MUST mark g4=Fail (keep receipt=None, no
    //     rollback, populate stats["ledger_error"]), and doctor::check_g4_commit_error MUST return Err
    //     explicitly reporting swap_active succeeded while canary_pass append failed!
    let mut bank_ro = Bank::load(&ctx, p).unwrap();
    {
        let lock = fsx::lock_pilot(&ctx.state, p).unwrap();
        let g6 = bank_ro
            .rollback(
                &ctx,
                &lock,
                Actor::Owner,
                "restore healthy B for S3-01 check",
            )
            .expect("rollback to healthy B");
        assert_eq!(g6, 6);
        let lpath = bank::ledger_path(&ctx, p);
        let mut perms = fs::metadata(&lpath).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&lpath, perms).unwrap();
        // S3-GATES-20: verify OS actually enforces read-only denial (privileged Linux root with
        // CAP_DAC_OVERRIDE ignores 0444); fall back to replacing ledger path with a directory so
        // append deterministically fails with EISDIR even under UID 0!
        let mut moved_backup: Option<PathBuf> = None;
        let ro_enforced = fs::OpenOptions::new().append(true).open(&lpath).is_err();
        if !ro_enforced {
            let bak = lpath.with_extension("jsonl.s3_20_bak");
            fs::rename(&lpath, &bak).expect("move ledger aside for root fallback");
            fs::create_dir(&lpath)
                .expect("replace ledger path with dir for deterministic write error");
            moved_backup = Some(bak);
        }

        let g4_ro = oracle::run_g4(&ctx, &mut bank_ro, &lock, seed ^ 0x9999);

        // Immediately restore ledger & write permission before asserting so TempDir cleanup always succeeds
        if let Some(bak) = moved_backup {
            let _ = fs::remove_dir(&lpath);
            fs::rename(&bak, &lpath).expect("restore ledger from backup");
        }
        let mut perms_rw = fs::metadata(&lpath).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms_rw.set_mode(0o644);
        }
        #[cfg(not(unix))]
        {
            #[allow(clippy::permissions_set_readonly_false)]
            perms_rw.set_readonly(false);
        }
        fs::set_permissions(&lpath, perms_rw).unwrap();

        assert_eq!(
            g4_ro.marks.g4,
            GateMark::Fail,
            "S3-01: g4 mark must be Fail on ledger error"
        );
        assert!(
            g4_ro.receipt.is_none(),
            "S3-01: ledger write error must not fabricate a candidate failure receipt"
        );
        assert_eq!(
            bank_ro.head().r#gen,
            6,
            "S3-01: ledger error must not trigger spurious rollback"
        );
        assert!(
            g4_ro.stats.get("ledger_error").is_some(),
            "S3-01: stats must carry structured ledger_error"
        );
        let commit_err = doctor::check_g4_commit_error(6, &g4_ro)
            .expect_err("S3-01: doctor::heal must refuse Accepted on canary_pass ledger failure");
        assert!(commit_err.detail.contains("swap_active succeeded to gen 6"));
        assert!(
            commit_err
                .detail
                .contains("canary_pass ledger append failed")
        );
    }
}

#[test]
fn write_receipt_and_stage_ensure_dir_reject_reparse_points_before_creation() {
    let mut tmp = TempDir::new("reparse-dirs");
    let root = repo_root();
    let state = tmp.path().join("state");
    let p = PilotId::RuPriceNormalizer;

    // Initialize clean pilot state
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let _bank = Bank::init(&ctx, p, false, 0x7777_8888).expect("init faulty");
    let pdir = state.join(p.name());

    // Replace `receipts` dir with a junction/symlink -> oracle::write_receipt MUST reject ErrReparsePoint (exit 3)!
    let receipts_dir = pdir.join("receipts");
    fs::remove_dir_all(&receipts_dir).unwrap();
    let outside_target = tmp.path().join("outside_receipts");
    fs::create_dir_all(&outside_target).unwrap();
    tmp.register_junction(receipts_dir.clone());
    create_dir_link(&receipts_dir, &outside_target);

    let rc = oracle::ReceiptCtx::standalone(&ctx, p, &"0".repeat(64), 1);
    let sample_r = oracle::receipt_from(
        &rc,
        &oracle::Failure::simple("g1", "golden", ErrCode::ErrGoldenMismatch, "test"),
    );
    let err_wr = oracle::write_receipt(&ctx, p, &sample_r).unwrap_err();
    assert_eq!(err_wr.code, ErrCode::ErrReparsePoint);
    assert_eq!(err_wr.exit_code(), 3);
    assert!(
        fs::read_dir(&outside_target).unwrap().next().is_none(),
        "write_receipt must never write through a reparse point"
    );

    // Replace `incidents` dir with a junction/symlink -> doctor::stage MUST reject ErrReparsePoint (exit 3)!
    remove_dir_link(&receipts_dir);
    fs::create_dir_all(&receipts_dir).unwrap();
    let incidents_dir = pdir.join("incidents");
    fs::remove_dir_all(&incidents_dir).unwrap();
    let outside_inc = tmp.path().join("outside_incidents");
    fs::create_dir_all(&outside_inc).unwrap();
    tmp.register_junction(incidents_dir.clone());
    create_dir_link(&incidents_dir, &outside_inc);

    let err_st = doctor::stage(&ctx, p, None).unwrap_err();
    assert_eq!(err_st.code, ErrCode::ErrReparsePoint);
    assert_eq!(err_st.exit_code(), 3);
    assert!(
        fs::read_dir(&outside_inc).unwrap().next().is_none(),
        "stage ensure_dir must never create subdirs through a reparse point"
    );
}

#[test]
fn w6r2_premature_stage_leaves_no_dir_and_subsequent_init_succeeds() {
    use specbank::bank::BankCore;
    use specbank::custom::{self, InputKind, OraclePolicy, PilotKey, ScaffoldOpts};

    let tmp = TempDir::new("w6r2-premature-stage");
    let root = repo_root();
    let state = tmp.path().join("state");
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;

    // 1. v1 doctor::stage on uninitialized built-in pilot -> ErrStateMissing, ZERO dir created!
    let err_v1 = doctor::stage(&ctx, p, None)
        .expect_err("premature v1 doctor::stage must return ErrStateMissing");
    assert_eq!(err_v1.code, ErrCode::ErrStateMissing);
    assert!(
        !state.join(p.name()).exists(),
        "premature v1 doctor::stage must not create pilot state directory"
    );

    // Also verify premature witness::run does not poison state dir
    let err_wit = witness::run(&ctx, p, 4, Some(1))
        .expect_err("premature witness::run must return ErrStateMissing");
    assert_eq!(err_wit.code, ErrCode::ErrStateMissing);
    assert!(
        !state.join(p.name()).exists(),
        "premature witness::run must not create pilot state directory"
    );

    // Subsequent v1 Bank::init MUST succeed cleanly!
    let bank = Bank::init(&ctx, p, true, 0x5151_6262)
        .expect("Bank::init must succeed after premature stage");
    assert_eq!(bank.head().r#gen, 1);

    // 2. v2 doctor::stage_for_key on uninitialized custom pilot -> ErrStateMissing, ZERO dir created!
    let pilots_dir = tmp.path().join("custom-pilots");
    fs::create_dir_all(&pilots_dir).unwrap();
    let slug = "w6r2-stage-fresh";
    custom::scaffold_pilot(&ScaffoldOpts {
        slug: slug.to_string(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect("scaffold custom pilot");
    let key = PilotKey::parse(slug, Some(&pilots_dir)).expect("PilotKey::parse");

    let err_v2 = doctor::stage_for_key(&ctx, &key, Some(&pilots_dir), None)
        .expect_err("premature stage_for_key must return ErrStateMissing");
    assert_eq!(err_v2.code, ErrCode::ErrStateMissing);
    assert!(
        !state.join(key.name()).exists(),
        "premature stage_for_key must not create pilot state directory"
    );

    // Subsequent BankCore::init_from_build MUST succeed cleanly!
    let src = fs::read(pilots_dir.join(slug).join("slot.c")).unwrap();
    let policy = OraclePolicy {
        allow_external_oracle: true,
        timeout_ms: 15_000,
    };
    let (build, rep) =
        oracle::run_pre_g3_for_key(&ctx, &key, Some(&pilots_dir), &src, 0x7373_8484, policy)
            .expect("pre_g3 for custom pilot");
    let build = build.expect("good custom slot must pass pre..G3");
    let (core, _lock) = BankCore::init_from_build(
        &ctx,
        &key,
        Some(&pilots_dir),
        &build,
        &src,
        rep.marks,
        true,
        0x7373_8484,
    )
    .expect("BankCore::init_from_build must succeed after premature stage_for_key");
    assert_eq!(core.head().r#gen, 1);
}

#[test]
fn w6r2_custom_mutant_matrix_propagates_malformed_golden_and_credits_genuine_kill() {
    use specbank::custom::{self, InputKind, OraclePolicy, PilotKey, ScaffoldOpts};

    let tmp = TempDir::new("w6r2-mut-matrix");
    let root = repo_root();
    let state = tmp.path().join("state");
    let pilots_dir = tmp.path().join("custom-pilots");
    fs::create_dir_all(&pilots_dir).unwrap();
    let slug = "w6r2-mut-check";
    custom::scaffold_pilot(&ScaffoldOpts {
        slug: slug.to_string(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect("scaffold custom pilot");

    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let key = PilotKey::parse(slug, Some(&pilots_dir)).expect("PilotKey::parse");
    let policy = OraclePolicy {
        allow_external_oracle: true,
        timeout_ms: 15_000,
    };

    // 1. Positive control: valid golden.jsonl -> genuine mutant kill(s) credited cleanly
    let rows = oracle::mutant_matrix_for_key(&ctx, &key, Some(&pilots_dir), 0x1234_5678, policy)
        .expect("valid custom mutant matrix must succeed");
    assert!(
        !rows.is_empty(),
        "scaffolded pilot must have at least faulty.c / mutants"
    );
    for row in &rows {
        assert_eq!(
            row["killed"].as_bool(),
            Some(true),
            "genuine mutant must be killed: {row}"
        );
        assert!(
            matches!(row["killed_by"].as_str(), Some("g1" | "g2" | "g3")),
            "genuine mutant must be killed at g1/g2/g3: {row}"
        );
    }

    // 2. W6R2-S4-03 negative control: corrupt golden.jsonl with malformed JSON -> MUST propagate
    //    Err(ErrIo) instead of falsely crediting a G1 killed mutant!
    let golden_path = pilots_dir.join(slug).join("golden.jsonl");
    fs::write(&golden_path, "{not valid json\n").unwrap();
    let err = oracle::mutant_matrix_for_key(&ctx, &key, Some(&pilots_dir), 0x1234_5678, policy)
        .expect_err("malformed golden.jsonl must return Err, never kill credit");
    assert_eq!(
        err.code,
        ErrCode::ErrIo,
        "expected ErrIo on malformed golden.jsonl, got {err:?}"
    );
}

#[test]
fn w6r2_witness_zero_coverage_fails_closed_while_hidden_only_succeeds() {
    use specbank::bank::BankCore;
    use specbank::custom::{self, InputKind, OraclePolicy, PilotKey, ScaffoldOpts};

    let tmp = TempDir::new("w6r2-witness-cov");
    let root = repo_root();
    let state = tmp.path().join("state");
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;

    // 1. Built-in good pilot: hidden-only check (rounds=0) with unconsumed hidden cases SUCCEEDS!
    let _bank = Bank::init(&ctx, p, true, 0x2468_1357).expect("init good");
    let hidden_only = witness::run(&ctx, p, 0, Some(0x1111))
        .expect("hidden-only check (rounds=0) must succeed while hidden cases remain");
    assert!(hidden_only.clean);
    let ledger_before =
        ledger::read_verified(&bank::ledger_path(&ctx, p)).expect("verified ledger");
    assert_eq!(ledger_before.last().unwrap().event, "witness_clean");
    let clean_count_before = ledger_before
        .iter()
        .filter(|e| e.event == "witness_clean")
        .count();

    // 2. Exhaust all hidden cases into witness_consumed.jsonl, then run rounds=0 -> MUST fail closed
    //    WITHOUT appending witness_clean!
    let remaining = witness::hidden_inputs(&ctx, p).expect("hidden inputs");
    assert!(!remaining.is_empty());
    let mut consumed_lines = String::new();
    for inp in &remaining {
        consumed_lines.push_str(&format!("{{\"sha256\":\"{}\"}}\n", abi::sha256_hex(inp)));
    }
    fs::write(bank::witness_consumed_path(&ctx, p), consumed_lines).unwrap();
    assert!(
        witness::hidden_inputs(&ctx, p).unwrap().is_empty(),
        "hidden pool must now be exhausted"
    );

    let err_empty = witness::run(&ctx, p, 0, Some(0x2222))
        .expect_err("exhausted hidden pool + rounds=0 must fail closed (no coverage)");
    assert_eq!(err_empty.code, ErrCode::ErrUsage);
    assert!(
        err_empty.detail.contains("no-coverage") || err_empty.detail.contains("0 unconsumed"),
        "expected no-coverage detail, got: {}",
        err_empty.detail
    );
    let ledger_after = ledger::read_verified(&bank::ledger_path(&ctx, p)).expect("verified ledger");
    assert_eq!(
        ledger_after.len(),
        ledger_before.len(),
        "empty witness run must not append any ledger event"
    );
    assert_eq!(
        ledger_after
            .iter()
            .filter(|e| e.event == "witness_clean")
            .count(),
        clean_count_before,
        "empty witness run must not record witness_clean"
    );

    // 3. Same pilot with rounds > 0 still succeeds cleanly even with exhausted hidden pool!
    let probes_only = witness::run(&ctx, p, 4, Some(0x3333))
        .expect("witness with generated rounds > 0 must succeed after hidden exhaustion");
    assert!(probes_only.clean);

    // 4. Custom pilot symmetry: empty hidden pool + rounds=0 fails closed without witness_clean!
    let pilots_dir = tmp.path().join("custom-pilots");
    fs::create_dir_all(&pilots_dir).unwrap();
    let slug = "w6r2-wit-empty";
    custom::scaffold_pilot(&ScaffoldOpts {
        slug: slug.to_string(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect("scaffold custom pilot");
    let key = PilotKey::parse(slug, Some(&pilots_dir)).expect("PilotKey::parse");
    let policy = OraclePolicy {
        allow_external_oracle: true,
        timeout_ms: 15_000,
    };
    let src = fs::read(pilots_dir.join(slug).join("slot.c")).unwrap();
    let (build, rep) =
        oracle::run_pre_g3_for_key(&ctx, &key, Some(&pilots_dir), &src, 0x4444, policy)
            .expect("pre_g3");
    let build = build.expect("good custom build");
    let (_core, lock) = BankCore::init_from_build(
        &ctx,
        &key,
        Some(&pilots_dir),
        &build,
        &src,
        rep.marks,
        true,
        0x4444,
    )
    .expect("init custom");
    drop(lock);

    // Hidden-only check succeeds while hidden case exists
    let c_hidden_only =
        witness::run_for_key(&ctx, &key, Some(&pilots_dir), 0, Some(0x5555), policy)
            .expect("custom hidden-only check must succeed while hidden cases remain");
    assert!(c_hidden_only.clean);

    // Mark all custom hidden cases consumed -> rounds=0 must fail closed without witness_clean!
    let c_rem = witness::hidden_inputs_for_key(&ctx, &key, Some(&pilots_dir)).unwrap();
    assert!(!c_rem.is_empty());
    let mut c_consumed = String::new();
    for inp in &c_rem {
        c_consumed.push_str(&format!("{{\"sha256\":\"{}\"}}\n", abi::sha256_hex(inp)));
    }
    fs::write(bank::witness_consumed_path_for_key(&ctx, &key), c_consumed).unwrap();
    let c_ledger_before =
        ledger::read_verified_for_key(&bank::ledger_path_for_key(&ctx, &key)).unwrap();
    let c_err = witness::run_for_key(&ctx, &key, Some(&pilots_dir), 0, Some(0x6666), policy)
        .expect_err("custom exhausted hidden + rounds=0 must fail closed");
    assert_eq!(c_err.code, ErrCode::ErrUsage);
    let c_ledger_after =
        ledger::read_verified_for_key(&bank::ledger_path_for_key(&ctx, &key)).unwrap();
    assert_eq!(
        c_ledger_after.len(),
        c_ledger_before.len(),
        "custom empty witness run must not append witness_clean"
    );
    let c_probes_only =
        witness::run_for_key(&ctx, &key, Some(&pilots_dir), 4, Some(0x7777), policy).expect(
            "custom witness with generated rounds > 0 must succeed after hidden exhaustion",
        );
    assert!(c_probes_only.clean);
}

#[test]
fn council_as01_active_incident_pointer_recovery_without_minting_new_id() {
    use specbank::custom::PilotKey;
    use specbank::inbox;

    let tmp = TempDir::new("as01-ptr-recover");
    let root = repo_root();
    let state = tmp.path().join("state");
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);
    let _bank = Bank::init(&ctx, p, false, 0xA501).expect("init faulty");

    let pack1 = doctor::stage(&ctx, p, None).expect("initial stage");
    let pstate = state.join(p.name());
    let ptr_path = pstate.join("active_incident.json");
    let orig_ptr: specbank::schema::ActiveIncident =
        serde_json::from_slice(&fs::read(&ptr_path).expect("read active_incident.json"))
            .expect("parse active_incident.json");
    let ledger_len_after_stage = ledger::read_verified(&bank::ledger_path(&ctx, p))
        .expect("read ledger")
        .len();

    // 1) Simulate crash after committed ledger write but before active_incident.json publish:
    fs::remove_file(&ptr_path).expect("remove active_incident.json");

    // 1a) Strictly read-only doctor_status MUST recover active_incident_id/dir from verified ledger
    //     with ZERO writes and ZERO .lock creation!
    let lock_file = pstate.join(".lock");
    let _ = fs::remove_file(&lock_file);
    let ctx_ro = Ctx::open_readonly(&root, Some(&state), None).expect("Ctx::open_readonly");
    let dstat = inbox::doctor_status(&ctx_ro, Some(&key), None, None).expect("doctor_status");
    assert_eq!(dstat.pilots.len(), 1);
    assert_eq!(
        dstat.pilots[0].active_incident_id.as_deref(),
        Some(orig_ptr.incident_id.as_str()),
        "A-S-01: doctor_status must recover active_incident_id read-only from ledger"
    );
    assert_eq!(
        dstat.pilots[0].active_incident_dir_rel.as_deref(),
        Some(orig_ptr.dir.as_str()),
        "A-S-01: doctor_status must recover active_incident_dir_rel read-only from ledger"
    );
    assert!(
        !ptr_path.exists(),
        "doctor_status must stay strictly read-only"
    );
    assert!(!lock_file.exists(), "doctor_status must never create .lock");

    // 1b) binding_for_src recovers the committed incident binding
    let recovered_b = doctor::binding_for_src(&ctx, p, None).expect("binding_for_src");
    let inc_orig: Incident =
        serde_json::from_slice(&fs::read(pack1.join("incident.json")).unwrap()).unwrap();
    assert_eq!(recovered_b, inc_orig.binding);

    // 1c) Next doctor::stage recovers active_incident.json pointing to exact pack1 WITHOUT minting
    //     a sibling dir or appending another stage ledger entry.
    let pack_rec = doctor::stage(&ctx, p, None).expect("recovering stage");
    assert_eq!(pack_rec, pack1, "A-S-01: must recover existing pack1 dir");
    let healed_ptr: specbank::schema::ActiveIncident =
        serde_json::from_slice(&fs::read(&ptr_path).unwrap()).unwrap();
    assert_eq!(healed_ptr, orig_ptr);
    let ledger_len_after_rec = ledger::read_verified(&bank::ledger_path(&ctx, p))
        .unwrap()
        .len();
    assert_eq!(
        ledger_len_after_rec, ledger_len_after_stage,
        "A-S-01: pointer recovery must NOT append a duplicate stage ledger entry"
    );
    let inc_dirs: Vec<_> = fs::read_dir(pstate.join("incidents"))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(
        inc_dirs.len(),
        1,
        "A-S-01: pointer recovery must NOT mint a new incident dir"
    );

    // 2) Corrupt active_incident.json: doctor_status still fails closed (ErrTampered),
    //    while stage_for_key repairs the pointer from the verified ledger without minting.
    fs::write(&ptr_path, b"{corrupt_json").unwrap();
    let err_ro = inbox::doctor_status(&ctx_ro, Some(&key), None, None).unwrap_err();
    assert_eq!(err_ro.code, ErrCode::ErrTampered);
    let pack_rec2 = doctor::stage_for_key(&ctx, &key, None, None).expect("stage_for_key recover");
    assert_eq!(pack_rec2, pack1);
    let healed_ptr2: specbank::schema::ActiveIncident =
        serde_json::from_slice(&fs::read(&ptr_path).unwrap()).unwrap();
    assert_eq!(healed_ptr2, orig_ptr);
    assert_eq!(
        ledger::read_verified(&bank::ledger_path(&ctx, p))
            .unwrap()
            .len(),
        ledger_len_after_stage
    );
}

#[test]
fn council_as02_g4_post_swap_recovery_required_refuses_silent_retry() {
    use specbank::custom::PilotKey;

    let tmp = TempDir::new("as02-g4-recovery");
    let root = repo_root();
    let state = tmp.path().join("state");
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);
    let bank = Bank::init(&ctx, p, false, 0xA502).expect("init faulty");
    let active_sha = bank.active().sha256().to_string();

    // 1) Structured rollback failure report -> typed G4RecoveryRequired + RECOVERY_REQUIRED(gen=...)
    let g4_rollback_fail = oracle::GateReport {
        marks: GateMarks {
            g0: GateMark::Pass,
            g1: GateMark::Pass,
            g2: GateMark::Pass,
            g3: GateMark::Pass,
            g4: GateMark::Fail,
        },
        receipt: None,
        stats: serde_json::json!({
            "recovery_required": {
                "required": true,
                "phase": "rollback_failed",
                "target_gen": 7,
                "active_wasm_sha256": active_sha,
                "cause_code": "ERR_BANK_HASH_MISMATCH",
                "detail": "rollback failed: ERR_BANK_HASH_MISMATCH: tampered standby",
            }
        }),
    };
    let rec = doctor::g4_recovery_required(7, &g4_rollback_fail)
        .expect("must extract typed G4RecoveryRequired");
    assert_eq!(rec.target_gen, 7);
    assert_eq!(rec.phase, "rollback_failed");
    assert_eq!(rec.cause_code, ErrCode::ErrBankHashMismatch);
    let err = doctor::check_g4_commit_error(7, &g4_rollback_fail)
        .expect_err("must return typed RECOVERY_REQUIRED error");
    assert_eq!(err.code, ErrCode::ErrBankHashMismatch);
    assert!(
        err.detail.contains("RECOVERY_REQUIRED(gen=7"),
        "expected RECOVERY_REQUIRED(gen=7...), got: {}",
        err.detail
    );

    // 2) restage_after & restage_after_for_key MUST refuse silent retry when a G4 rejected receipt
    //    reports bank_active_unchanged == false (post-swap failure left unrecovered).
    let rc = oracle::ReceiptCtx::standalone(&ctx, p, &active_sha, 1);
    let mut bad_r = oracle::receipt_from(
        &rc,
        &oracle::Failure::simple("g4", "canary", ErrCode::ErrCanaryFailed, "rollback failed"),
    );
    bad_r.bank_active_unchanged = false;
    let e1 = doctor::restage_after(&ctx, p, &bad_r)
        .expect_err("restage_after must refuse silent retry after unrecovered post-swap G4");
    assert_eq!(e1.code, ErrCode::ErrTampered);
    assert!(e1.detail.contains("RECOVERY_REQUIRED(gen="));

    let e2 = doctor::restage_after_for_key(&ctx, &key, None, &bad_r).expect_err(
        "restage_after_for_key must refuse silent retry after unrecovered post-swap G4",
    );
    assert_eq!(e2.code, ErrCode::ErrTampered);
    assert!(e2.detail.contains("RECOVERY_REQUIRED(gen="));
}

#[test]
fn council_as04_retry_from_bounded_and_parsed_before_lock_and_digest_checked_under_lock() {
    use specbank::custom::PilotKey;

    let tmp = TempDir::new("as04-retry-prelock");
    let root = repo_root();
    let state = tmp.path().join("state");
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);
    let _bank = Bank::init(&ctx, p, false, 0xA504).expect("init faulty");
    let rdir = state.join(p.name()).join("receipts");
    fs::create_dir_all(&rdir).unwrap();

    // Oversized (> 1 MiB) retry file
    let big_path = rdir.join("oversized.json");
    fs::write(
        &big_path,
        vec![b' '; (doctor::MAX_RETRY_RECEIPT_BYTES as usize) + 64],
    )
    .unwrap();

    // Duplicate-key JSON retry file
    let dup_path = rdir.join("dup.json");
    fs::write(
        &dup_path,
        b"{\"schema\":\"specbank.receipt.v1\",\"schema\":\"specbank.receipt.v1\"}",
    )
    .unwrap();

    // Outside-receipts escape file
    let outside_path = tmp.path().join("outside.json");
    fs::write(&outside_path, b"{}").unwrap();

    // Hold the pilot lock exclusively while calling doctor::stage / stage_for_key!
    // If parsing/bounding happened AFTER locking, these calls would fail with ErrLocked.
    let held_lock = fsx::lock_pilot(&state, p).expect("hold pilot lock");

    let e_big = doctor::stage(&ctx, p, Some(&big_path))
        .expect_err("oversized --retry-from must be rejected before lock");
    assert_eq!(
        e_big.code,
        ErrCode::ErrSourceTooLarge,
        "A-S-04: oversized receipt must fail with ErrSourceTooLarge before ErrLocked, got {e_big:?}"
    );

    let e_dup = doctor::stage_for_key(&ctx, &key, None, Some(&dup_path))
        .expect_err("duplicate-key --retry-from must be rejected before lock");
    assert_eq!(
        e_dup.code,
        ErrCode::ErrBadName,
        "A-S-04: duplicate-key receipt must fail with ErrBadName before ErrLocked, got {e_dup:?}"
    );

    let e_out = doctor::stage(&ctx, p, Some(&outside_path))
        .expect_err("outside --retry-from must be rejected before lock");
    assert_eq!(
        e_out.code,
        ErrCode::ErrBadName,
        "A-S-04: outside receipt must fail with ErrBadName before ErrLocked, got {e_out:?}"
    );

    // Confirm lock IS genuinely held (normal stage without --retry-from hits ErrLocked).
    let e_lock = doctor::stage(&ctx, p, None).expect_err("stage without retry must hit ErrLocked");
    assert_eq!(e_lock.code, ErrCode::ErrLocked);
    drop(held_lock);
}

#[test]
fn council_as05_duplicate_and_empty_vector_ids_rejected_on_ingest() {
    use specbank::custom::PilotKey;

    let tmp = TempDir::new("as05-dup-vectors");
    let root = repo_root();
    let state = tmp.path().join("state");
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);
    let _bank = Bank::init(&ctx, p, true, 0xA505).expect("init good");

    // 0) Sanity: valid distinct IDs load cleanly (proves negative checks below trip strictly on ID rules)
    let ok_jsonl = tmp.path().join("ok_golden.jsonl");
    fs::write(
        &ok_jsonl,
        concat!(
            "{\"id\":\"v_ok_1\",\"in_utf8\":\"100\",\"ret\":0,\"out_hex\":\"\"}\n",
            "{\"id\":\"v_ok_2\",\"in_utf8\":\"200\",\"ret\":0,\"out_hex\":\"\"}\n"
        ),
    )
    .unwrap();
    assert_eq!(
        pilot::load_vectors(&ok_jsonl)
            .expect("distinct ids must load")
            .len(),
        2
    );

    // 1) Duplicate vector id inside a single JSONL file -> ErrIo
    let dup_jsonl = tmp.path().join("dup_golden.jsonl");
    fs::write(
        &dup_jsonl,
        concat!(
            "{\"id\":\"v_dup\",\"in_utf8\":\"100\",\"ret\":0,\"out_hex\":\"\"}\n",
            "{\"id\":\"v_dup\",\"in_utf8\":\"200\",\"ret\":0,\"out_hex\":\"\"}\n"
        ),
    )
    .unwrap();
    let err_dup = pilot::load_vectors(&dup_jsonl).expect_err("duplicate vector id must fail");
    assert_eq!(err_dup.code, ErrCode::ErrIo);
    assert!(
        err_dup.detail.contains("duplicate vector id"),
        "unexpected detail: {}",
        err_dup.detail
    );

    // 2) Empty vector id -> ErrIo
    let empty_id_jsonl = tmp.path().join("empty_id.jsonl");
    fs::write(
        &empty_id_jsonl,
        "{\"id\":\"   \",\"in_utf8\":\"100\",\"ret\":0,\"out_hex\":\"\"}\n",
    )
    .unwrap();
    let err_empty = pilot::load_vectors(&empty_id_jsonl).expect_err("empty vector id must fail");
    assert_eq!(err_empty.code, ErrCode::ErrIo);
    assert!(
        err_empty.detail.contains("missing non-empty id"),
        "unexpected detail: {}",
        err_empty.detail
    );

    // 3) Duplicate vector id across golden ∪ promoted -> rejected by both public_vectors paths
    let golden_first = pilot::load_vectors(&pilot::pilot_dir(&root, p).join("golden.jsonl"))
        .expect("load real golden")
        .into_iter()
        .next()
        .expect("at least one golden vector");
    let promoted = state.join(p.name()).join("promoted.jsonl");
    fs::write(
        &promoted,
        format!(
            "{{\"id\":\"{}\",\"in_utf8\":\"100\",\"ret\":0,\"out_hex\":\"\"}}\n",
            golden_first.id
        ),
    )
    .unwrap();
    let err_pub = oracle::public_vectors(&ctx, p)
        .expect_err("golden ∪ promoted duplicate id must fail in public_vectors");
    assert_eq!(err_pub.code, ErrCode::ErrIo);
    assert!(err_pub.detail.contains("duplicate vector id"));

    let err_pub_key = oracle::public_vectors_for_key(&ctx, &key, None)
        .expect_err("golden ∪ promoted duplicate id must fail in public_vectors_for_key");
    assert_eq!(err_pub_key.code, ErrCode::ErrIo);
    assert!(err_pub_key.detail.contains("duplicate vector id"));
}

#[test]
fn w4b_u13_incident_recovery_verifies_manifest_and_pack_digests() {
    use specbank::custom::PilotKey;

    let tmp = TempDir::new("w4b-u13-manifest-pin");
    let root = repo_root();
    let state = tmp.path().join("state");
    let ctx = Ctx::open(&root, Some(&state)).expect("Ctx::open");
    let p = PilotId::RuPriceNormalizer;
    let key = PilotKey::Builtin(p);
    let _bank = Bank::init(&ctx, p, false, 0x4B13).expect("init faulty");

    let pack_dir = doctor::stage(&ctx, p, None).expect("stage");
    let inc: Incident =
        serde_json::from_slice(&fs::read(pack_dir.join("incident.json")).unwrap()).unwrap();
    let ptr_path = state.join(p.name()).join("active_incident.json");
    fs::remove_file(&ptr_path).expect("remove active_incident.json");

    // 0) Clean staged dir recovers cleanly from ledger manifest_sha= pin.
    let clean = doctor::recover_active_incident_from_ledger(&ctx, &key, &inc.binding)
        .expect("clean recovery must succeed");
    assert!(clean.is_some());

    // 1) Corrupt pack-1.txt while keeping incident.json untouched -> ErrTampered!
    let pack1_path = pack_dir.join("pack-1.txt");
    let orig_pack1 = fs::read(&pack1_path).unwrap();
    fs::write(&pack1_path, b"corrupted pack bytes\n").unwrap();
    let err_corrupt = doctor::recover_active_incident_from_ledger(&ctx, &key, &inc.binding)
        .expect_err("corrupted pack-1.txt must fail closed with ErrTampered");
    assert_eq!(err_corrupt.code, ErrCode::ErrTampered);
    fs::write(&pack1_path, &orig_pack1).unwrap();

    // 2) Unexpected stray file inside staged incident dir -> ErrTampered!
    let stray = pack_dir.join("stray.txt");
    fs::write(&stray, b"stray\n").unwrap();
    let err_stray = doctor::recover_active_incident_from_ledger(&ctx, &key, &inc.binding)
        .expect_err("stray file in incident dir must fail closed with ErrTampered");
    assert_eq!(err_stray.code, ErrCode::ErrTampered);
    fs::remove_file(&stray).unwrap();

    // 3) Tampered self-consistent manifest.json + pack-1.txt (mismatches ledger manifest_sha=) -> ErrTampered!
    let man_path = pack_dir.join("manifest.json");
    let orig_man = fs::read(&man_path).unwrap();
    let new_pack1 = b"self-consistent tampered pack\n";
    fs::write(&pack1_path, new_pack1).unwrap();
    let mut entries: Vec<specbank::schema::ManifestEntry> =
        serde_json::from_slice(&orig_man).unwrap();
    for ent in &mut entries {
        if ent.rel == "pack-1.txt" {
            ent.sha256 = abi::sha256_hex(new_pack1);
            ent.lines = 1;
        }
    }
    fs::write(&man_path, serde_json::to_vec_pretty(&entries).unwrap()).unwrap();
    let err_man = doctor::recover_active_incident_from_ledger(&ctx, &key, &inc.binding).expect_err(
        "rewritten manifest.json disagreeing with ledger manifest_sha= must fail ErrTampered",
    );
    assert_eq!(err_man.code, ErrCode::ErrTampered);
    fs::write(&pack1_path, &orig_pack1).unwrap();
    fs::write(&man_path, &orig_man).unwrap();
}

#[test]
fn w4b_u08_heal_v2_fence_whitespace_and_base_gen_zero_parity() {
    let sha = "a".repeat(64);
    let valid_binding = format!(
        "{{\"spec_sha256\":\"{sha}\",\"abi_h_sha256\":\"{sha}\",\"base_gen\":1,\"base_bank\":\"A\",\"base_wasm_sha256\":\"{sha}\",\"base_source_sha256\":\"{sha}\",\"attempt\":1,\"max_attempts\":3}}"
    );
    let zero_gen_binding = format!(
        "{{\"spec_sha256\":\"{sha}\",\"abi_h_sha256\":\"{sha}\",\"base_gen\":0,\"base_bank\":\"A\",\"base_wasm_sha256\":\"{sha}\",\"base_source_sha256\":\"{sha}\",\"attempt\":1,\"max_attempts\":3}}"
    );
    let bad_vectors = [
        (
            "indented-fence",
            format!(
                "  ```json\n{{\"binding\":{valid_binding},\"root_cause\":[\"slot.c:1\"]}}\n```\n```c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n```\n<!-- END_OF_REPORT -->\n"
            ),
        ),
        (
            "trailing-space-opener",
            format!(
                "```json \n{{\"binding\":{valid_binding},\"root_cause\":[\"slot.c:1\"]}}\n```\n```c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n```\n<!-- END_OF_REPORT -->\n"
            ),
        ),
        (
            "padded-closer",
            format!(
                "```json\n{{\"binding\":{valid_binding},\"root_cause\":[\"slot.c:1\"]}}\n``` \n```c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n```\n<!-- END_OF_REPORT -->\n"
            ),
        ),
        (
            "base-gen-zero",
            format!(
                "```json\n{{\"binding\":{zero_gen_binding},\"root_cause\":[\"slot.c:1\"]}}\n```\n```c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n```\n<!-- END_OF_REPORT -->\n"
            ),
        ),
    ];
    for (label, raw) in bad_vectors {
        let err = doctor::parse_reply_full(&raw)
            .expect_err(&format!("U-08 parity: {label} must fail closed"));
        assert_eq!(err.code, ErrCode::ErrDotReplyMalformed, "{label}: {err:?}");
    }
}

#[test]
fn oracle_rejects_missing_required_evil_fixture_or_builtin_mutant() {
    use specbank::custom::{self, InputKind, OraclePolicy, PilotKey, ScaffoldOpts};

    // 1. Exact built-in inventory consistency
    assert_eq!(oracle::REQUIRED_EVIL_FIXTURES.len(), 25);
    let mut uniq_evil = BTreeSet::new();
    for fname in oracle::REQUIRED_EVIL_FIXTURES {
        assert!(
            uniq_evil.insert(fname),
            "duplicate required evil fixture {fname}"
        );
        let stem = Path::new(fname)
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("fixture stem");
        assert!(
            oracle::evil_expectation(stem).is_some(),
            "REQUIRED_EVIL_FIXTURES entry {fname} lacks evil_expectation"
        );
    }
    assert_eq!(oracle::REQUIRED_BUILTIN_MUTANTS, ["m1.c", "m2.c", "m3.c"]);

    // Helper to copy a directory recursively
    fn copy_dir(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for ent in fs::read_dir(src).unwrap() {
            let ent = ent.unwrap();
            let sp = ent.path();
            let dp = dst.join(ent.file_name());
            if sp.is_dir() {
                copy_dir(&sp, &dp);
            } else if sp.is_file() {
                fs::copy(&sp, &dp).unwrap();
            }
        }
    }

    let tmp = TempDir::new("oracle-shrinkage");
    let root = repo_root();
    let fake_root = tmp.path().join("fake-root");
    let state = tmp.path().join("state");
    copy_dir(
        &root.join("fixtures/evil"),
        &fake_root.join("fixtures/evil"),
    );
    copy_dir(
        &root.join("pilots/ru-price-normalizer"),
        &fake_root.join("pilots/ru-price-normalizer"),
    );

    let ctx = Ctx::open(&fake_root, Some(&state)).expect("Ctx::open fake_root");
    let p = PilotId::RuPriceNormalizer;

    // 2. Deleting 1 required evil fixture fails negative_proofs closed with ErrTampered
    let mem_grow = fake_root.join("fixtures/evil/mem_grow.wat");
    let saved_mem_grow = fs::read(&mem_grow).unwrap();
    fs::remove_file(&mem_grow).unwrap();
    let err_evil =
        oracle::negative_proofs(&ctx).expect_err("missing mem_grow.wat must fail negative_proofs");
    assert_eq!(err_evil.code, ErrCode::ErrTampered);
    assert!(
        err_evil.detail.contains("mem_grow.wat"),
        "detail must name missing fixture: {}",
        err_evil.detail
    );
    fs::write(&mem_grow, &saved_mem_grow).unwrap();

    // 3. Deleting 1 required built-in mutant (m2.c) fails mutant_matrix closed with ErrTampered
    let m2_path = fake_root.join("pilots/ru-price-normalizer/mutants/m2.c");
    let saved_m2 = fs::read(&m2_path).unwrap();
    fs::remove_file(&m2_path).unwrap();
    let err_m2 = oracle::mutant_matrix(&ctx, p, 0x1234_5678)
        .expect_err("missing m2.c must fail built-in mutant_matrix");
    assert_eq!(err_m2.code, ErrCode::ErrTampered);
    assert!(
        err_m2.detail.contains("m2.c"),
        "detail must name missing mutant: {}",
        err_m2.detail
    );
    fs::write(&m2_path, &saved_m2).unwrap();

    // 4. Deleting the entire built-in mutants/ directory fails closed (no NotFound swallow!)
    let mut_dir = fake_root.join("pilots/ru-price-normalizer/mutants");
    fs::remove_dir_all(&mut_dir).unwrap();
    let err_mut_dir = oracle::mutant_matrix(&ctx, p, 0x1234_5678)
        .expect_err("missing built-in mutants/ dir must fail mutant_matrix");
    assert_eq!(err_mut_dir.code, ErrCode::ErrTampered);
    copy_dir(&root.join("pilots/ru-price-normalizer/mutants"), &mut_dir);

    // 5. Deleting built-in faulty.c fails closed with ErrTampered
    let faulty_path = fake_root.join("pilots/ru-price-normalizer/faulty.c");
    let saved_faulty = fs::read(&faulty_path).unwrap();
    fs::remove_file(&faulty_path).unwrap();
    let err_faulty = oracle::mutant_matrix(&ctx, p, 0x1234_5678)
        .expect_err("missing built-in faulty.c must fail mutant_matrix");
    assert_eq!(err_faulty.code, ErrCode::ErrTampered);
    assert!(
        err_faulty.detail.contains("faulty.c"),
        "detail must name missing faulty.c: {}",
        err_faulty.detail
    );
    fs::write(&faulty_path, &saved_faulty).unwrap();

    // 6. Optional custom pilot mutants remain optional (no mutants/ dir and no faulty.c -> Ok([]))
    let pilots_dir = tmp.path().join("custom-pilots");
    fs::create_dir_all(&pilots_dir).unwrap();
    let slug = "opt-mut-custom";
    custom::scaffold_pilot(&ScaffoldOpts {
        slug: slug.to_string(),
        dir: pilots_dir.clone(),
        input_kind: InputKind::Bytes,
        in_repo: false,
        repo_root: root.clone(),
    })
    .expect("scaffold custom pilot");
    let custom_dir = pilots_dir.join(slug);
    let _ = fs::remove_dir_all(custom_dir.join("mutants"));
    let _ = fs::remove_file(custom_dir.join("faulty.c"));
    let key = PilotKey::parse(slug, Some(&pilots_dir)).expect("PilotKey::parse");
    let policy = OraclePolicy {
        allow_external_oracle: true,
        timeout_ms: 15_000,
    };
    let custom_rows =
        oracle::mutant_matrix_for_key(&ctx, &key, Some(&pilots_dir), 0x1234_5678, policy)
            .expect("custom pilot without mutants/ or faulty.c must remain optional");
    assert!(custom_rows.is_empty());
}
