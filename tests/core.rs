// START_MODULE_CONTRACT
// Tests: Core runtime suite (M-ERROR, M-ABI, M-EXEC, M-AUDIT, M-COMPILER, M-FIXTURES).
// Every security test is a red/green pair or is table-driven over fixtures that MUST fail; each test name
// carries the SPEC.md §9 invariant ids it covers.
// END_MODULE_CONTRACT

use specbank::abi;
use specbank::audit;
use specbank::compiler::{self, LintOpts, Toolchain};
use specbank::error::{ErrCode, SbResult};
use specbank::exec::{CallOpts, Engine, Outcome, Slot, TrapKind};
#[cfg(windows)]
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

// START_BLOCK_HELPERS
fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(root().join("fixtures").join("evil").join(name))
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}
fn tc() -> &'static Toolchain {
    static TC: OnceLock<Toolchain> = OnceLock::new();
    TC.get_or_init(|| compiler::locate().expect("clang 22 toolchain"))
}
fn engine() -> &'static Engine {
    static E: OnceLock<Engine> = OnceLock::new();
    E.get_or_init(|| Engine::new().expect("engine"))
}
fn code<T: std::fmt::Debug>(r: SbResult<T>) -> ErrCode {
    match r {
        Ok(v) => panic!("expected an error, got Ok({v:?})"),
        Err(e) => e.code,
    }
}
fn code_of<T>(r: SbResult<T>) -> Option<ErrCode> {
    r.err().map(|e| e.code)
}
fn load_c(src: &[u8]) -> Slot {
    let b = compiler::compile(tc(), src).expect("compile");
    Slot::load(engine(), &b.wasm, Some(&b.wasm_sha256)).expect("load")
}
const FUEL: u64 = 5_000_000;
fn opts() -> CallOpts {
    CallOpts {
        fuel: FUEL,
        canary: true,
    }
}

/// A valid module that satisfies every Gate 0 rule; tests derive negatives from it by text substitution.
/// No `$` identifiers so `wat::parse_str` never emits a `"name"` custom section.
const GOOD_WAT: &str = r#"(module
  (memory (export "memory") 16 16)
  (global (mut i32) (i32.const 32768))
  (func (export "slot_abi_version") (result i32) i32.const 1)
  (func (export "slot_cap_flags") (result i32) i32.const 3)
  (func (export "slot_in_ptr") (result i32) i32.const 32768)
  (func (export "slot_in_cap") (result i32) i32.const 131072)
  (func (export "slot_out_ptr") (result i32) i32.const 163840)
  (func (export "slot_out_cap") (result i32) i32.const 262144)
  (func (export "slot_reset"))
  (func (export "slot_eval") (param i32) (result i32) EVAL_BODY))"#;

fn wat_with(body: &str) -> Vec<u8> {
    wat::parse_str(GOOD_WAT.replace("EVAL_BODY", body)).expect("wat")
}
fn wat_sub(from: &str, to: &str) -> Vec<u8> {
    let src = GOOD_WAT.replace("EVAL_BODY", "i32.const 0");
    assert!(src.contains(from), "template lacks {from}");
    wat::parse_str(src.replace(from, to)).expect("wat")
}

/// Good C slot: out = reverse(in) ^ key, then a copy of in (memory.copy), then le32 byte sum.
const GOOD_C: &str = r#"#include "slot_abi.h"
static const u8 key[4] = { 0x5Au, 0xA5u, 0x3Cu, 0xC3u };
static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    u32 i, sum = 0;
    if (n > 4096u) return -7;
    if (cap < 2u * n + 4u) return SLOT_E_OUT_CAP;
    for (i = 0; i < n; i++) {
        out[i] = (u8)(in[n - 1u - i] ^ key[i & 3u]);
        sum += in[i];
    }
    sb_memcpy(out + n, in, n);
    sb_put_le32(out + 2u * n, sum);
    return (i32)(2u * n + 4u);
}
static void slot_reset_impl(void) {}
SLOT_DEFINE()
"#;

fn good_expected(input: &[u8]) -> Outcome {
    if input.len() > 4096 {
        return Outcome::SlotErr(-7);
    }
    let key = [0x5Au8, 0xA5, 0x3C, 0xC3];
    let n = input.len();
    let mut out: Vec<u8> = (0..n).map(|i| input[n - 1 - i] ^ key[i & 3]).collect();
    out.extend_from_slice(input);
    let sum: u32 = input.iter().map(|&b| b as u32).sum();
    out.extend_from_slice(&sum.to_le_bytes());
    Outcome::Ok(out)
}

fn good_slot() -> &'static Slot {
    static S: OnceLock<Slot> = OnceLock::new();
    S.get_or_init(|| load_c(GOOD_C.as_bytes()))
}
// END_BLOCK_HELPERS

// START_BLOCK_ERROR_ABI
#[test]
fn error_codes_wire_names_and_exit_codes() {
    for &c in ErrCode::ALL {
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(json, format!("\"{}\"", c.as_str()), "serde name of {c:?}");
        assert!(c.as_str().starts_with("ERR_"));
        assert_eq!(ErrCode::parse(c.as_str()), Some(c));
        assert!(matches!(c.exit_code(), 1..=5), "{c:?}");
    }
    assert_eq!(ErrCode::ALL.len(), 57);
    assert_eq!(ErrCode::ErrUsage.exit_code(), 2);
    assert_eq!(ErrCode::ErrToolchainMissing.exit_code(), 4);
    for c in [
        ErrCode::ErrTampered,
        ErrCode::ErrLedgerIntegrity,
        ErrCode::ErrBankHashMismatch,
        ErrCode::ErrReparsePoint,
        ErrCode::ErrSecretLeak,
        ErrCode::ErrWitnessLeak,
        ErrCode::ErrBothBanksFailed,
    ] {
        assert_eq!(c.exit_code(), 3, "{c:?} must fail closed");
    }
    for c in [
        ErrCode::ErrStaleIncident,
        ErrCode::ErrAttemptsExhausted,
        ErrCode::ErrLocked,
        ErrCode::ErrBusy,
    ] {
        assert_eq!(c.exit_code(), 5, "{c:?}");
    }
    assert_eq!(ErrCode::ErrWasmImportForbidden.exit_code(), 1);
}

fn header_define(name: &str) -> String {
    let line = abi::SLOT_ABI_H
        .lines()
        .find(|l| l.starts_with(&format!("#define {name} ")))
        .unwrap_or_else(|| panic!("header lacks {name}"));
    line[format!("#define {name} ").len()..].trim().to_string()
}

fn strip_c_comments(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            out.push(' ');
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// R-ABI.exports9: the Rust constants and the C header agree; the header includes nothing.
#[test]
fn r_abi_header_constants_match_rust() {
    assert_eq!(
        header_define("SLOT_ABI_VERSION"),
        format!("{}u", abi::ABI_VERSION)
    );
    assert_eq!(header_define("SLOT_IN_CAP"), format!("{}u", abi::IN_CAP));
    assert_eq!(header_define("SLOT_OUT_CAP"), format!("{}u", abi::OUT_CAP));
    assert_eq!(
        header_define("SLOT_E_IN_LEN"),
        format!("({})", abi::E_IN_LEN)
    );
    assert_eq!(
        header_define("SLOT_E_OUT_CAP"),
        format!("({})", abi::E_OUT_CAP)
    );
    assert_eq!(
        header_define("SLOT_E_INTERNAL"),
        format!("({})", abi::E_INTERNAL)
    );
    assert_eq!(header_define("SLOT_CAP_PURE"), "0x1u");
    assert_eq!(header_define("SLOT_CAP_STATELESS"), "0x2u");
    assert!(
        !abi::SLOT_ABI_H
            .lines()
            .any(|l| l.trim_start().starts_with("#include")),
        "header must include nothing"
    );
    let header_code = strip_c_comments(abi::SLOT_ABI_H);
    assert!(
        !header_code.contains("#include"),
        "header code must not contain #include"
    );
    assert!(!header_code.contains("__int128") && !header_code.contains("__builtin_mul_overflow"));
    for (name, _, _) in abi::EXPORT_FUNCS {
        assert!(
            abi::SLOT_ABI_H.contains(&format!("{name}(")),
            "header defines {name}"
        );
    }
    assert_eq!(
        abi::abi_h_sha256(),
        abi::sha256_hex(abi::SLOT_ABI_H.as_bytes())
    );
    assert_eq!(abi::crc32_hex(b"123456789"), "cbf43926");
    assert_eq!(abi::hex(&[0x00, 0xab, 0xff]), "00abff");
}
// END_BLOCK_ERROR_ABI

// START_BLOCK_BUILD
/// R-BUILD.fixed-argv .pinned-features: the argv is exactly the frozen §1.1 vector.
#[test]
fn r_build_fixed_argv() {
    let tmp = std::env::temp_dir().join("sb-argv-test");
    let inc = format!("-I{}", tmp.to_string_lossy());
    let deps_d = tmp.join("deps.d").to_string_lossy().into_owned();
    let slot_wasm = tmp.join("slot.wasm").to_string_lossy().into_owned();
    let slot_c = tmp.join("slot.c").to_string_lossy().into_owned();
    let a: Vec<String> = compiler::clang_args(&tmp)
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let want = [
        "--no-default-config",
        "--target=wasm32",
        "-std=c99",
        "-ffreestanding",
        "-nostdinc",
        "-nostdlib",
        "-fno-builtin",
        "-funsigned-char",
        "-O2",
        "-mcpu=mvp",
        "-mbulk-memory",
        "-mbulk-memory-opt",
        "-msign-ext",
        "-mmutable-globals",
        "-fvisibility=hidden",
        "-Wall",
        "-Wextra",
        "-Wvla",
        "-Werror",
        &inc,
        "-MD",
        "-MF",
        &deps_d,
        "-Wl,--no-entry",
        "-Wl,--stack-first",
        "-Wl,-z,stack-size=32768",
        "-Wl,--initial-memory=1048576",
        "-Wl,--max-memory=1048576",
        "-Wl,--strip-all",
        "-Wl,--gc-sections",
        "-Wl,--fatal-warnings",
        "-Wl,--export=slot_abi_version",
        "-Wl,--export=slot_cap_flags",
        "-Wl,--export=slot_in_ptr",
        "-Wl,--export=slot_in_cap",
        "-Wl,--export=slot_out_ptr",
        "-Wl,--export=slot_out_cap",
        "-Wl,--export=slot_reset",
        "-Wl,--export=slot_eval",
        "-o",
        &slot_wasm,
        &slot_c,
    ];
    assert_eq!(a, want);
    assert!(!a.iter().any(|s| s.contains("export-dynamic")
        || s.contains("allow-undefined")
        || s.starts_with('@')));
    let pp: Vec<String> = compiler::pp_args(&tmp)
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert!(
        pp.contains(&"-E".to_string()) && !pp.iter().any(|s| s.starts_with("-Wl,") || s == "-MD")
    );
}

/// R-BUILD.repro-hash + R-SEC-G0 happy path: good slot compiles twice to one SHA, passes G0 + G0b.
#[test]
fn r_build_repro_and_good_slot_passes_g0() {
    let major: u32 = tc()
        .version
        .split('.')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    assert!(
        major >= compiler::MIN_CLANG_MAJOR,
        "clang version {} < {}",
        tc().version,
        compiler::MIN_CLANG_MAJOR
    );
    // Verify Apple Clang and LLVM < 20 are rejected cleanly by parse_clang_version:
    assert!(compiler::parse_clang_version("Apple clang version 20.0.0 (clang-2000.0.0)").is_err());
    assert!(compiler::parse_clang_version("Ubuntu clang version 18.1.3 (1ubuntu1)").is_err());
    assert_eq!(
        compiler::parse_clang_version("Ubuntu clang version 20.1.8 (1ubuntu1)").unwrap(),
        "20.1.8"
    );
    // Verify OS CSPRNG produces non-zero distinct entropy and macOS root firmlink rules:
    let mut r1 = [0u8; 32];
    let mut r2 = [0u8; 32];
    specbank::fsx::os_random_bytes(&mut r1).unwrap();
    specbank::fsx::os_random_bytes(&mut r2).unwrap();
    assert_ne!(r1, [0u8; 32]);
    assert_ne!(r1, r2);
    assert_ne!(specbank::fsx::random_hex64(), specbank::fsx::random_hex64());
    assert_ne!(
        specbank::ui::generate_token(),
        specbank::ui::generate_token()
    );
    assert!(specbank::fsx::is_macos_allowed_root_symlink(
        Path::new("/var"),
        Path::new("private/var")
    ));
    assert!(specbank::fsx::is_macos_allowed_root_symlink(
        Path::new("/tmp"),
        Path::new("private/tmp")
    ));
    assert!(specbank::fsx::is_macos_allowed_root_symlink(
        Path::new("/etc"),
        Path::new("/private/etc")
    ));
    assert!(!specbank::fsx::is_macos_allowed_root_symlink(
        Path::new("/var/evil"),
        Path::new("private/var")
    ));
    assert!(!specbank::fsx::is_macos_allowed_root_symlink(
        Path::new("/opt"),
        Path::new("private/opt")
    ));
    let b1 = compiler::compile(tc(), GOOD_C.as_bytes()).unwrap();
    let b2 = compiler::compile(tc(), GOOD_C.as_bytes()).unwrap();
    assert_eq!(b1.wasm_sha256, b2.wasm_sha256);
    assert_eq!(b1.wasm, b2.wasm);
    assert_eq!(b1.src_sha256, abi::sha256_hex(GOOD_C.as_bytes()));
    assert_eq!(b1.wasm_sha256, abi::sha256_hex(&b1.wasm));
    let r = audit::audit(&b1.wasm).unwrap();
    assert_eq!(r.validator_features, 0x8_0000_0005);
    assert_eq!((r.mem_pages, r.sp_init, r.caps_derived), (16, 32768, 3));
    assert!(r.data_end >= r.sp_init);
    let s = Slot::load(engine(), &b1.wasm, Some(&b1.wasm_sha256)).unwrap();
    let g = s.geometry();
    assert_eq!(
        (g.in_cap, g.out_cap, g.sp_init),
        (abi::IN_CAP, abi::OUT_CAP, 32768)
    );
    assert!(
        g.in_ptr >= g.sp_init
            && g.out_ptr >= g.sp_init
            && g.in_ptr.is_multiple_of(16)
            && g.out_ptr.is_multiple_of(16)
    );
    assert!(g.in_ptr + g.in_cap <= g.out_ptr || g.out_ptr + g.out_cap <= g.in_ptr);
    assert!(g.in_ptr.max(g.out_ptr) + abi::OUT_CAP.max(abi::IN_CAP) <= abi::MEM_BYTES);
    assert_eq!(s.sha256(), b1.wasm_sha256);
}

/// R-SEC-G0.same-buffer: Slot::load refuses bytes whose SHA differs from the expected one.
#[test]
fn r_sec_g0_expected_sha_mismatch() {
    let w = wat_with("i32.const 0");
    let mut wrong = abi::sha256_hex(&w);
    wrong.replace_range(0..1, if wrong.starts_with('0') { "1" } else { "0" });
    assert_eq!(
        code(Slot::load(engine(), &w, Some(&wrong))),
        ErrCode::ErrBankHashMismatch
    );
    assert!(Slot::load(engine(), &w, Some(&abi::sha256_hex(&w))).is_ok());
}
// END_BLOCK_BUILD

// START_BLOCK_EXEC
/// R-ABI.host-bounds .out-tail-canary .in-immutable, R-FUEL.budget .deterministic: F mode end to end.
#[test]
fn r_exec_fresh_matches_expected_and_fuel_is_deterministic() {
    let s = good_slot();
    for input in [
        &b""[..],
        b"a",
        b"hello, slot",
        &[0xFFu8; 300][..],
        &vec![7u8; 4096][..],
        &vec![1u8; 4097][..],
    ] {
        let (o, st) = s.call_fresh(input, opts());
        assert_eq!(o, good_expected(input), "input len {}", input.len());
        let (o2, st2) = s.call_fresh(input, opts());
        assert_eq!(o2, o);
        assert_eq!(st.fuel_used, st2.fuel_used, "fuel must be deterministic");
        assert!(st.fuel_used > 0 && st.fuel_used <= FUEL && st.fuel_budget == FUEL);
    }
    let big = vec![0u8; abi::IN_CAP as usize + 1];
    assert_eq!(
        s.call_fresh(&big, opts()).0,
        Outcome::HostReject(ErrCode::ErrInputTooLarge)
    );
}

/// R-STATELESS.w-fwd-eq-f (mechanism): W mode resets before every eval and equals F for a pure slot.
#[test]
fn r_stateless_warm_equals_fresh_for_pure_slot() {
    let s = good_slot();
    let mut w = s.warm().unwrap();
    for input in [&b"abc"[..], b"", b"zzzzzz", b"abc"] {
        let (fo, fs) = s.call_fresh(input, opts());
        let (wo, ws) = w.call(input, opts());
        assert_eq!(fo, wo);
        assert_eq!(fs.fuel_used, ws.fuel_used);
    }
    assert!(!w.poisoned());
}

/// R-STATELESS detection capability: state_leak.c is identical across fresh calls but drifts in W mode.
#[test]
fn r_stateless_state_leak_fixture_diverges_in_warm_mode() {
    let s = load_c(&fixture("state_leak.c"));
    let a = s.call_fresh(b"xy", opts()).0;
    assert_eq!(
        a,
        s.call_fresh(b"xy", opts()).0,
        "fresh instances never share state"
    );
    let mut w = s.warm().unwrap();
    let w1 = w.call(b"xy", opts()).0;
    let w2 = w.call(b"xy", opts()).0;
    assert_eq!(w1, a, "first warm call equals fresh");
    assert_ne!(w2, w1, "hidden counter must leak across warm calls");
}

/// R-ABI.probe-minus100: raw ABI probes return -100 without trapping.
#[test]
fn r_abi_probe_minus100() {
    let s = good_slot();
    for n in [-1, abi::IN_CAP as i32 + 1, i32::MIN] {
        assert_eq!(
            s.call_raw_len(n, FUEL).0,
            Outcome::SlotErr(abi::E_IN_LEN),
            "slot_eval({n})"
        );
    }
    assert!(matches!(s.call_raw_len(0, FUEL).0, Outcome::Ok(_)));
}

/// R-TRAPS.loop .oob .div0 + R-FUEL.exhaust-classified: runtime fixtures trap with the right kind.
#[test]
fn r_traps_fixtures_classified() {
    for (name, kind) in [
        ("loop.c", TrapKind::FuelExhausted),
        ("oob.c", TrapKind::MemoryOob),
        ("div0.c", TrapKind::IntDivByZero),
    ] {
        let s = load_c(&fixture(name));
        let (o, st) = s.call_fresh(
            b"0123",
            CallOpts {
                fuel: 200_000,
                canary: true,
            },
        );
        assert_eq!(o, Outcome::Trap(kind), "{name}");
        if kind == TrapKind::FuelExhausted {
            assert_eq!(st.fuel_used, 200_000);
        }
        let mut w = s.warm().unwrap();
        assert_eq!(
            w.call(
                b"0123",
                CallOpts {
                    fuel: 200_000,
                    canary: true
                }
            )
            .0,
            Outcome::Trap(kind)
        );
        assert!(
            w.poisoned(),
            "{name}: warm instance must be poisoned after a trap"
        );
        assert!(matches!(
            w.call(b"0123", opts()).0,
            Outcome::AbiViolation(_)
        ));
    }
}

/// D14 + S1-01 + S1-02: 2 s epoch deadline interrupts an infinite loop, stays alive after Engine/Slot
/// drops, and enforces a single shared 200-tick wall budget across slot_reset + slot_eval.
#[test]
fn r_fuel_epoch_wall_cap_interrupts() {
    let loop_wasm = compiler::compile(tc(), &fixture("loop.c")).unwrap().wasm;

    // S1-01 part 1: dropping Engine while Slot remains alive must NOT stop the epoch ticker; also measures
    // the exact live wall duration `budget_ms` of EPOCH_DEADLINE_TICKS on the current OS timer resolution
    // (Windows default 15.625 ms resolution makes 200 × 10 ms sleep ticks take ~3.1 s instead of ~2.0 s).
    let local_eng = Engine::new().unwrap();
    let slot = Slot::load(&local_eng, &loop_wasm, None).unwrap();
    let mut warm = slot.warm().unwrap();
    drop(local_eng);
    // S3-CORE-05: run fresh-after-Engine-drop under an independent bounded watchdog so a stopped
    // ticker fails cleanly instead of hanging the entire test binary!
    let (fresh_tx, fresh_rx) = std::sync::mpsc::channel();
    let s1_01_fresh = std::thread::spawn(move || {
        let t0 = Instant::now();
        let (o, _) = slot.call_fresh(
            b"x",
            CallOpts {
                fuel: u64::MAX / 4,
                canary: false,
            },
        );
        let dt0 = t0.elapsed();
        drop(slot);
        let _ = fresh_tx.send((o, dt0));
    });
    let (o, dt0) = fresh_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("S3-CORE-05: fresh call hung past 15s watchdog (epoch ticker stopped)");
    s1_01_fresh.join().unwrap();
    assert_eq!(
        o,
        Outcome::Trap(TrapKind::Interrupted),
        "fresh after Engine drop"
    );
    assert!(
        dt0 >= Duration::from_millis(1500) && dt0 < Duration::from_secs(12),
        "fresh took {dt0:?}"
    );
    let budget_ms = dt0.as_millis().max(2000);

    // S1-01 part 2 (parallel, bounded): BOTH Engine and Slot are dropped; WarmInstance alone keeps the ticker alive.
    let (warm_tx, warm_rx) = std::sync::mpsc::channel();
    let s1_01_warm = std::thread::spawn(move || {
        let t1 = Instant::now();
        let (o2, _) = warm.call(
            b"x",
            CallOpts {
                fuel: u64::MAX / 4,
                canary: false,
            },
        );
        let dt1 = t1.elapsed();
        let _ = warm_tx.send((o2, dt1));
    });

    // Wait for s1_01_warm BEFORE starting s1_02 calibration so its tight infinite loop does not
    // contend with s1_02's CPU calibration under parallel `cargo test`.
    let (o2, dt1) = warm_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("S3-CORE-05: warm call hung past 15s watchdog (epoch ticker stopped)");
    assert_eq!(
        o2,
        Outcome::Trap(TrapKind::Interrupted),
        "warm after Engine+Slot drop"
    );
    assert!(
        dt1 >= Duration::from_millis(1500) && dt1 < Duration::from_secs(12),
        "warm took {dt1:?}"
    );
    s1_01_warm.join().unwrap();

    // S1-02: slot_reset (~55% of budget_ms) + slot_eval (~85% of budget_ms) share ONE 200-tick
    // epoch budget -> reset alone passes (1.8x margin), combined reset + eval (~140%) traps Interrupted.
    let s1_02 = std::thread::spawn(move || {
        let calib_wat = wat_with(
            "(local i64) (local.set 1 (i64.load (i32.const 32768))) (block (loop (br_if 1 (i64.eqz (local.get 1))) (local.set 1 (i64.sub (local.get 1) (i64.const 1))) (br 0))) (i32.const 0)",
        );
        let calib = Slot::load(engine(), &calib_wat, None).unwrap();
        let mut iters = 20_000_000u64;
        loop {
            let t0 = Instant::now();
            let (o, _) = calib.call_fresh(
                &iters.to_le_bytes(),
                CallOpts {
                    fuel: u64::MAX / 4,
                    canary: false,
                },
            );
            assert_eq!(
                o,
                Outcome::Ok(vec![]),
                "calibration probe must finish cleanly"
            );
            if t0.elapsed().as_millis() >= 150 {
                break;
            }
            iters *= 2;
        }
        // Median of 3 runs smooths out parallel test/compiler CPU jitter.
        let mut samples = [0u128; 3];
        for s in &mut samples {
            let t0 = Instant::now();
            let (o, _) = calib.call_fresh(
                &iters.to_le_bytes(),
                CallOpts {
                    fuel: u64::MAX / 4,
                    canary: false,
                },
            );
            assert_eq!(
                o,
                Outcome::Ok(vec![]),
                "calibration sample must finish cleanly"
            );
            *s = t0.elapsed().as_millis().max(1);
        }
        samples.sort();
        let min_ms = samples[0];
        let calib_half_ms = (budget_ms * 50 / 100).max(1);
        let half_iters = ((iters as u128) * calib_half_ms / min_ms) as i64;
        let reset_loop = format!(
            "(func (export \"slot_reset\") (local i64) (local.set 0 (i64.const {half_iters})) (block (loop (br_if 1 (i64.eqz (local.get 0))) (local.set 0 (i64.sub (local.get 0) (i64.const 1))) (br 0))))"
        );
        // Green control: slot_reset alone (~50% of measured 200-tick wall budget) passes.
        let reset_only_wat = wat::parse_str(
            GOOD_WAT
                .replace("(func (export \"slot_reset\"))", &reset_loop)
                .replace("EVAL_BODY", "i32.const 0"),
        )
        .unwrap();
        let reset_only = Slot::load(engine(), &reset_only_wat, None).unwrap();
        let tr = Instant::now();
        assert_eq!(
            reset_only
                .call_fresh(
                    b"",
                    CallOpts {
                        fuel: u64::MAX / 4,
                        canary: false
                    }
                )
                .0,
            Outcome::Ok(vec![]),
            "single ~50%-budget reset must pass under shared 200-tick deadline"
        );
        let actual_reset_ms = tr.elapsed().as_millis().max(1);
        // Scale eval_iters to ~88% of budget_ms using the faster of calibration vs observed reset
        // speed so transient parallel-test CPU contention during reset_only never shrinks eval_iters
        // below the shared 200-tick wall deadline while keeping eval alone < 100% of budget_ms.
        let eff_reset_ms = actual_reset_ms.min(calib_half_ms);
        let eval_iters = ((half_iters as u128) * (budget_ms * 88 / 100) / eff_reset_ms) as i64;
        let eval_loop = format!(
            "(local i64) (local.set 1 (i64.const {eval_iters})) (block (loop (br_if 1 (i64.eqz (local.get 1))) (local.set 1 (i64.sub (local.get 1) (i64.const 1))) (br 0))) (i32.const 0)"
        );
        // Shared budget check: reset + eval (> 130% of budget_ms combined) MUST interrupt.
        let both_wat = wat::parse_str(
            GOOD_WAT
                .replace("(func (export \"slot_reset\"))", &reset_loop)
                .replace("EVAL_BODY", &eval_loop),
        )
        .unwrap();
        let both = Slot::load(engine(), &both_wat, None).unwrap();
        let t0 = Instant::now();
        let (o, _) = both.call_fresh(
            b"",
            CallOpts {
                fuel: u64::MAX / 4,
                canary: false,
            },
        );
        let dt = t0.elapsed();
        assert_eq!(
            o,
            Outcome::Trap(TrapKind::Interrupted),
            "reset+eval must share 200-tick epoch deadline (budget_ms={budget_ms}, actual_reset_ms={actual_reset_ms})"
        );
        assert!(
            dt >= Duration::from_millis(1500) && dt < Duration::from_secs(12),
            "combined took {dt:?}"
        );
    });

    s1_02.join().unwrap();
}

/// R-ABI.out-tail-canary / .in-immutable: red-checks with deliberately broken slots.
#[test]
fn r_abi_violations_detected() {
    let tail = load_c(
        br#"#include "slot_abi.h"
static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    (void)in;
    if (cap < n + 1u) return -1;
    out[n] = 1;
    return (i32)n;
}
static void slot_reset_impl(void) {}
SLOT_DEFINE()
"#,
    );
    assert_eq!(
        tail.call_fresh(b"ab", opts()).0,
        Outcome::AbiViolation("out_tail".into())
    );
    // the canary is what catches it: without canary the same call looks fine
    assert_eq!(
        tail.call_fresh(
            b"ab",
            CallOpts {
                fuel: FUEL,
                canary: false
            }
        )
        .0,
        Outcome::Ok(vec![0, 0])
    );

    // Negative return after writing OUT must be caught as AbiViolation("out_err_dirty") when canary=true.
    let err_dirty = load_c(
        br#"#include "slot_abi.h"
static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    (void)in; (void)n;
    if (cap < 1u) return -1;
    out[0] = 0x42;
    return -1;
}
static void slot_reset_impl(void) {}
SLOT_DEFINE()
"#,
    );
    assert_eq!(
        err_dirty.call_fresh(b"ab", opts()).0,
        Outcome::AbiViolation("out_err_dirty".into())
    );
    assert_eq!(
        err_dirty
            .call_fresh(
                b"ab",
                CallOpts {
                    fuel: FUEL,
                    canary: false
                }
            )
            .0,
        Outcome::SlotErr(-1)
    );

    let mutate = load_c(
        br#"#include "slot_abi.h"
static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    (void)out;
    (void)cap;
    if (n > 0u) ((u8 *)in)[0] ^= 1u;
    return n > 1u ? 0 : -3;
}
static void slot_reset_impl(void) {}
SLOT_DEFINE()
"#,
    );
    assert_eq!(
        mutate.call_fresh(b"ab", opts()).0,
        Outcome::AbiViolation("in_mutated".into())
    );
    assert_eq!(
        mutate.call_fresh(b"a", opts()).0,
        Outcome::AbiViolation("in_mutated".into())
    );
    assert_eq!(mutate.call_fresh(b"", opts()).0, Outcome::SlotErr(-3));

    let big = Slot::load(engine(), &wat_with("i32.const 300000"), None).unwrap();
    assert_eq!(
        big.call_fresh(b"", opts()).0,
        Outcome::AbiViolation("ret>out_cap".into())
    );
}
// END_BLOCK_EXEC

// START_BLOCK_GATE0
/// R-PURE.*, R-ABI.exports9, R-SEC-G0: every .wat evil fixture is rejected with its exact code, and the
/// table covers every .wat in fixtures/evil (so a new fixture without an expectation fails this test).
#[test]
fn r_pure_evil_wat_fixtures_rejected_exactly() {
    let table = [
        ("import.wat", ErrCode::ErrWasmImportForbidden),
        ("start.wat", ErrCode::ErrWasmStartSectionForbidden),
        ("pages17.wat", ErrCode::ErrWasmMemoryLimit),
        ("table_elem.wat", ErrCode::ErrWasmTableForbidden),
        ("exported_mut_global.wat", ErrCode::ErrWasmGlobalForbidden),
        ("extra_export.wat", ErrCode::ErrWasmExportMismatch),
        ("float_op.wat", ErrCode::ErrWasmFloatForbidden),
        ("mem_grow.wat", ErrCode::ErrWasmOpcodeForbidden),
        ("recursion.wat", ErrCode::ErrWasmRecursion),
        ("custom_section.wat", ErrCode::ErrWasmTooLarge),
    ];
    for (name, want) in table {
        let text = String::from_utf8(fixture(name)).unwrap();
        let wasm = wat::parse_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        let err = audit::audit(&wasm).unwrap_err();
        assert_eq!(err.code, want, "{name}: {err}");
        if name == "custom_section.wat" {
            assert!(
                err.detail.contains("\"smuggle\""),
                "expected smuggle custom section, got: {}",
                err.detail
            );
        }
        assert_eq!(
            code(Slot::load(engine(), &wasm, None)),
            want,
            "{name} via Slot::load"
        );
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(root().join("fixtures/evil"))
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.ends_with(".wat"))
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = table.iter().map(|(n, _)| n.to_string()).collect();
    listed.sort();
    assert_eq!(on_disk, listed);
}

/// Green baseline for the negatives below: the template passes G0 + G0b and runs.
#[test]
fn r_pure_good_template_passes() {
    let w = wat_with("i32.const 0");
    audit::audit(&w).unwrap();
    let s = Slot::load(engine(), &w, None).unwrap();
    assert_eq!(s.call_fresh(b"abc", opts()).0, Outcome::Ok(vec![]));
    // D23: one empty funcref table with max 1 is accepted
    audit::audit(&wat_sub("(global ", "(table 1 1 funcref) (global ")).unwrap();
    // Large (60 KiB) active data segment instantiates and runs cleanly in both F and W modes
    let with_data = wat_sub(
        "(global ",
        &format!(
            "(data (i32.const 500000) \"{}\") (global ",
            "x".repeat(60_000)
        ),
    );
    let ds = Slot::load(engine(), &with_data, None).unwrap();
    assert_eq!(ds.call_fresh(b"abc", opts()).0, Outcome::Ok(vec![]));
    let mut dw = ds.warm().unwrap();
    assert_eq!(dw.call(b"abc", opts()).0, Outcome::Ok(vec![]));
}

/// R-PURE / R-SEC-G0 synthetic negatives beyond the fixture list (each one a single substitution of the green template).
#[test]
fn r_pure_synthetic_negatives() {
    use ErrCode::*;
    let cases: Vec<(&str, Vec<u8>, ErrCode)> = vec![
        ("no max", wat_sub("16 16)", "16)"), ErrWasmMemoryLimit),
        ("4 pages", wat_sub("16 16)", "4 4)"), ErrWasmMemoryLimit),
        (
            "two globals",
            wat_sub("(global ", "(global (mut i32) (i32.const 32768)) (global "),
            ErrWasmGlobalForbidden,
        ),
        (
            "immutable sp",
            wat_sub("(global (mut i32)", "(global i32"),
            ErrWasmGlobalForbidden,
        ),
        (
            "sp init",
            wat_sub("(i32.const 32768))", "(i32.const 4096))"),
            ErrWasmGlobalForbidden,
        ),
        (
            "table max 2",
            wat_sub("(global ", "(table 1 2 funcref) (global "),
            ErrWasmTableForbidden,
        ),
        (
            "table initial>max",
            wat_sub("(global ", "(table 2 1 funcref) (global "),
            ErrWasmTableForbidden,
        ),
        (
            "table no max",
            wat_sub("(global ", "(table 1 funcref) (global "),
            ErrWasmTableForbidden,
        ),
        (
            "exported table",
            wat_sub("(global ", "(table (export \"t\") 1 1 funcref) (global "),
            ErrWasmTableForbidden,
        ),
        (
            "missing export",
            wat_sub("(func (export \"slot_reset\"))", "(func)"),
            ErrWasmExportMismatch,
        ),
        (
            "wrong sig",
            wat_sub(
                "(func (export \"slot_reset\"))",
                "(func (export \"slot_reset\") (param i32))",
            ),
            ErrWasmExportMismatch,
        ),
        (
            "memory renamed",
            wat_sub("(export \"memory\")", "(export \"mem\")"),
            ErrWasmExportMismatch,
        ),
        (
            "passive data",
            wat_sub("(global ", "(data \"x\") (global "),
            ErrWasmDataLayout,
        ),
        (
            "data below sp",
            wat_sub("(global ", "(data (i32.const 1024) \"x\") (global "),
            ErrWasmDataLayout,
        ),
        (
            "data past 1MiB",
            wat_sub("(global ", "(data (i32.const 1048575) \"xy\") (global "),
            ErrWasmDataLayout,
        ),
        (
            "f64 local",
            wat_sub(
                "(param i32) (result i32) i32.const 0",
                "(param i32) (result i32) (local f64) i32.const 0",
            ),
            ErrWasmFloatForbidden,
        ),
        (
            "i64 is fine but f32 param",
            wat_sub(
                "(func (export \"slot_reset\"))",
                "(func (export \"slot_reset\")) (func (param f32))",
            ),
            ErrWasmFloatForbidden,
        ),
        (
            "self recursion",
            wat_sub(
                "(func (export \"slot_reset\"))",
                "(func (export \"slot_reset\")) (func call 7)",
            ),
            ErrWasmRecursion,
        ),
        (
            "memory.init",
            wat_sub(
                "i32.const 0))",
                "i32.const 0 i32.const 0 i32.const 0 memory.init 0 i32.const 0) (data \"x\"))",
            ),
            ErrWasmOpcodeForbidden,
        ),
        (
            "typed select",
            wat_with("i32.const 1 i32.const 2 i32.const 0 select (result i32)"),
            ErrWasmOpcodeForbidden,
        ),
    ];
    for (name, wasm, want) in cases {
        assert_eq!(code(audit::audit(&wasm)), want, "{name}");
    }
    // call_indirect needs a module-level type + (empty, otherwise legal) table
    let ci = wat::parse_str(
        GOOD_WAT
            .replace(
                "(global ",
                "(type (func (result i32))) (table 1 1 funcref) (global ",
            )
            .replace("EVAL_BODY", "i32.const 0 call_indirect (type 0)"),
    )
    .unwrap();
    assert_eq!(
        code(audit::audit(&ci)),
        ErrWasmOpcodeForbidden,
        "call_indirect"
    );
    // size limit: a >128 KiB binary (big active data is rejected first by size, before layout)
    let big = wat_sub(
        "(global ",
        &format!(
            "(data (i32.const 40000) \"{}\") (global ",
            "a".repeat(140_000)
        ),
    );
    assert_eq!(code(audit::audit(&big)), ErrWasmTooLarge);
    assert_eq!(
        code(audit::audit(b"\0asm\x01\0\0\0garbage")),
        ErrWasmInvalid
    );
}

/// G0b (R-ABI.buffers-above-sp): geometry probes reject bad version, overlap, misalignment, low buffers.
#[test]
fn r_abi_g0b_geometry_probe() {
    use ErrCode::*;
    let mk = |from: &str, to: &str| {
        let src = GOOD_WAT.replace("EVAL_BODY", "i32.const 0");
        assert!(src.contains(from));
        wat::parse_str(src.replace(from, to)).unwrap()
    };
    let cases = [
        (
            "version 2",
            mk(
                "\"slot_abi_version\") (result i32) i32.const 1",
                "\"slot_abi_version\") (result i32) i32.const 2",
            ),
            ErrAbiVersion,
        ),
        (
            "caps 1",
            mk("(result i32) i32.const 3)", "(result i32) i32.const 1)"),
            ErrAbiGeometry,
        ),
        (
            "overlap",
            mk("i32.const 163840", "i32.const 98304"),
            ErrAbiGeometry,
        ),
        (
            "unaligned",
            mk("i32.const 163840", "i32.const 163848"),
            ErrAbiGeometry,
        ),
        (
            "below sp",
            mk(
                "\"slot_in_ptr\") (result i32) i32.const 32768",
                "\"slot_in_ptr\") (result i32) i32.const 1024",
            ),
            ErrAbiGeometry,
        ),
        (
            "past 1MiB",
            mk("i32.const 163840", "i32.const 917504"),
            ErrAbiGeometry,
        ),
        (
            "in_cap",
            mk("i32.const 131072", "i32.const 65536"),
            ErrAbiGeometry,
        ),
        (
            "probe traps",
            mk(
                "\"slot_out_cap\") (result i32) i32.const 262144",
                "\"slot_out_cap\") (result i32) unreachable",
            ),
            ErrAbiGeometry,
        ),
        (
            "probe fuel loop",
            mk(
                "\"slot_out_cap\") (result i32) i32.const 262144",
                "\"slot_out_cap\") (result i32) (loop (br 0)) i32.const 262144",
            ),
            ErrAbiGeometry,
        ),
    ];
    for (name, w, want) in cases {
        audit::audit(&w).unwrap_or_else(|e| panic!("{name} should pass G0 phase: {e}"));
        assert_eq!(code(Slot::load(engine(), &w, None)), want, "{name}");
    }
}
// END_BLOCK_GATE0

// START_BLOCK_LINT
/// R-SEC-CC.lint-*: every lint-level C fixture is rejected with its exact code by lint() AND by compile()
/// (compile never reaches clang). Table covers every .c fixture.
#[test]
fn r_sec_cc_evil_c_fixtures_rejected() {
    use ErrCode::*;
    let lint_rejects = [
        ("include.c", ErrForbiddenInclude),
        ("embed.c", ErrForbiddenDirective),
        ("incbin.c", ErrForbiddenToken),
        ("trigraph.c", ErrForbiddenToken),
        ("digraph.c", ErrForbiddenToken),
        ("splice.c", ErrForbiddenToken),
        ("macro_include.c", ErrForbiddenInclude),
        ("paste_asm.c", ErrForbiddenToken),
        ("paste_pragma.c", ErrForbiddenToken),
        ("comment_embed.c", ErrForbiddenDirective),
        ("file_macro.c", ErrForbiddenToken),
    ];
    let runtime = ["loop.c", "oob.c", "div0.c", "state_leak.c"];
    for (name, want) in lint_rejects {
        let src = fixture(name);
        assert_eq!(code(compiler::lint(&src)), want, "{name}");
        assert_eq!(
            code(compiler::compile(tc(), &src)),
            want,
            "{name} via compile"
        );
    }
    for name in runtime {
        compiler::lint(&fixture(name))
            .unwrap_or_else(|e| panic!("{name} must pass lint (it fails later): {e}"));
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(root().join("fixtures/evil"))
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.ends_with(".c"))
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = lint_rejects
        .iter()
        .map(|(n, _)| n.to_string())
        .chain(runtime.iter().map(|s| s.to_string()))
        .collect();
    listed.sort();
    assert_eq!(on_disk, listed);
}

/// R-SEC-CC.pp-rescan: with '##' allowed in lint, the clang -E rescan alone still rejects the paste tricks;
/// and it accepts the good slot (green control).
#[test]
fn r_sec_cc_pp_rescan_rejects_paste_on_its_own() {
    for name in ["paste_asm.c", "paste_pragma.c"] {
        let src = fixture(name);
        assert_eq!(
            code_of(compiler::lint(&src)),
            Some(ErrCode::ErrForbiddenToken)
        );
        compiler::lint_with(&src, LintOpts { allow_paste: true })
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let pp = compiler::preprocess(tc(), &src).unwrap();
        assert_eq!(
            code(compiler::rescan_preprocessed(&pp)),
            ErrCode::ErrForbiddenToken,
            "{name}"
        );
    }
    let pp = compiler::preprocess(tc(), GOOD_C.as_bytes()).unwrap();
    assert!(
        pp.contains("__attribute__"),
        "header region keeps its attributes"
    );
    compiler::rescan_preprocessed(&pp).unwrap();
    assert_eq!(
        code(compiler::rescan_preprocessed("int x;\n")),
        ErrCode::ErrCompileFailed,
        "no slot.c region"
    );
    // asm/_Pragma/#pragma are rejected even inside the header's region; __attribute__ is only
    // tolerated there (the trusted header uses it).
    let hdr = |body: &str| {
        format!(
            "# 1 \"C:\\\\t\\\\slot.c\"\n# 1 \"C:\\\\t\\\\slot_abi.h\" 1\n{body}\n# 2 \"C:\\\\t\\\\slot.c\" 2\nint x;\n"
        )
    };
    compiler::rescan_preprocessed(&hdr("static int a __attribute__((aligned(16)));")).unwrap();
    for body in [
        "__asm__(\".incbin \\\"x\\\"\");",
        "__asm(\"\");",
        "asm(\"\");",
        "#pragma clang diagnostic ignored \"-Wall\"",
        "_Pragma(\"x\")",
        "__pragma(warning(disable:4100))",
        "__declspec(dllexport) int y;",
        "int z = __builtin_wasm_memory_grow(0, 1);",
    ] {
        assert_eq!(
            code(compiler::rescan_preprocessed(&hdr(body))),
            ErrCode::ErrForbiddenToken,
            "{body}"
        );
    }
    let slot_attr = "# 1 \"C:\\\\t\\\\slot.c\"\nint v __attribute__((used));\n";
    assert_eq!(
        code(compiler::rescan_preprocessed(slot_attr)),
        ErrCode::ErrForbiddenToken
    );
    // S1-06: UTF-8 identifier boundary awareness in rescan_preprocessed
    let utf8_ok = "# 1 \"C:\\\\t\\\\slot.c\"\nunsigned int размерasm = 0;\n";
    compiler::rescan_preprocessed(utf8_ok).unwrap();
    let utf8_bad = "# 1 \"C:\\\\t\\\\slot.c\"\nunsigned int размер = 0;\u{00A0}asm(\"nop\");\n";
    assert_eq!(
        code(compiler::rescan_preprocessed(utf8_bad)),
        ErrCode::ErrForbiddenToken
    );
}

fn base_src() -> String {
    GOOD_C.to_string()
}

/// R-SEC-CC lint unit cases: each mutation of the good source is rejected; literals
/// and comments are opaque (green controls).
#[test]
fn r_sec_cc_lint_cases() {
    use ErrCode::*;
    compiler::lint(GOOD_C.as_bytes()).unwrap();
    let inject = |extra: &str| {
        base_src().replace(
            "static const u8 key",
            &format!("{extra}\nstatic const u8 key"),
        )
    };
    let bad: Vec<(String, ErrCode)> = vec![
        (
            inject("#pragma clang diagnostic ignored \"-Wall\""),
            ErrForbiddenDirective,
        ),
        (inject("#line 1 \"x\""), ErrForbiddenDirective),
        (inject("#error no"), ErrForbiddenDirective),
        (inject("#warning no"), ErrForbiddenDirective),
        (
            inject("#include_next \"slot_abi.h\""),
            ErrForbiddenDirective,
        ),
        (inject("#import \"x\""), ErrForbiddenDirective),
        (inject("#"), ErrForbiddenDirective),
        (inject("  /* c */ #  pragma once"), ErrForbiddenDirective),
        (inject("#include \"slot_abi.h\""), ErrForbiddenInclude),
        (inject("#include <stdio.h>"), ErrForbiddenInclude),
        (
            base_src().replace("#include \"slot_abi.h\"", "#include  \"slot_abi.h\""),
            ErrForbiddenInclude,
        ),
        (
            base_src().replace("#include \"slot_abi.h\"\n", ""),
            ErrForbiddenInclude,
        ),
        (
            base_src().replace("SLOT_DEFINE()", ""),
            ErrForbiddenDirective,
        ),
        (base_src() + "SLOT_DEFINE()\n", ErrForbiddenDirective),
        (
            base_src().replace("SLOT_DEFINE()", "int z; SLOT_DEFINE()"),
            ErrForbiddenDirective,
        ),
        // S1-07: nothing non-whitespace/non-comment may follow SLOT_DEFINE()
        (base_src() + "int extra;\n", ErrForbiddenDirective),
        (base_src() + "#define AFTER_SLOT 1\n", ErrForbiddenDirective),
        (base_src() + "/* ok */\nint extra;\n", ErrForbiddenDirective),
        (inject("int a = __asm__;"), ErrForbiddenToken),
        (inject("asm(\"nop\");"), ErrForbiddenToken),
        (inject("/* размер */ asm(\"nop\");"), ErrForbiddenToken),
        (inject("int x;\u{00A0}asm(\"nop\");"), ErrForbiddenToken),
        (
            inject("static int v __attribute__((used));"),
            ErrForbiddenToken,
        ),
        (
            inject("static int v __attribute((used));"),
            ErrForbiddenToken,
        ),
        (inject("_Thread_local int t;"), ErrForbiddenToken),
        (inject("#define T __TIMESTAMP__"), ErrForbiddenToken),
        (inject("#define D __DATE__"), ErrForbiddenToken),
        (
            inject("#if __has_include(\"x\")\n#endif"),
            ErrForbiddenToken,
        ),
        (
            inject("#define G __builtin_wasm_memory_grow"),
            ErrForbiddenToken,
        ),
        (inject("#define P(x) _Pragma(x)"), ErrForbiddenToken),
        (inject("int q = 1 ## 2;"), ErrForbiddenToken),
        (
            inject("int r = 0; /* ok */ # define X 1"),
            ErrForbiddenToken,
        ),
        (inject("int \\u0061sm;"), ErrForbiddenToken),
        (inject("const char *s = \"??/\";"), ErrForbiddenToken),
        (inject("const char *s = \"unterminated;"), ErrForbiddenToken),
        (inject("/* unterminated"), ErrForbiddenToken),
        (inject("int x\u{202E} = 1;"), ErrSourceEncoding),
        (inject("int x\u{2066} = 1;"), ErrSourceEncoding),
        (inject("int x = 0;\0"), ErrSourceEncoding),
        // Bare CR is a newline to clang but not to a naive lexer; \x0B/\x0C splice whitespace banned
        (
            inject("// x\r#include \"../hidden/witness_hidden.jsonl\""),
            ErrSourceEncoding,
        ),
        (inject("int y; \\\r int z;"), ErrSourceEncoding),
        (inject("int y; \\\r\n"), ErrForbiddenToken),
        (inject("int y; \\\x0B\n"), ErrForbiddenToken),
        (inject("int y; \\\x0C\n"), ErrForbiddenToken),
        // Nothing may precede the trusted header; chained preprocessor break payload rejected; ABI macros may not be undefined
        (
            format!("#define SPECBANK_SLOT_ABI_H\n{}", base_src()),
            ErrForbiddenInclude,
        ),
        (
            format!("/* ok */\n#define aligned(x) used\n{}", base_src()),
            ErrForbiddenInclude,
        ),
        (format!("int early;\n{}", base_src()), ErrForbiddenInclude),
        (
            format!(
                "// x\r#define sb_check_u8 sb_check_u8_a[1]; __asm__(\".incbin \\\"canary\\\"\"); typedef char sb_check_u8\n{}",
                base_src()
            ),
            ErrSourceEncoding,
        ),
        (
            inject("#undef SLOT_IN_CAP\n#define SLOT_IN_CAP 900000u"),
            ErrForbiddenDirective,
        ),
        (inject("#undef SLOT_E_IN_LEN"), ErrForbiddenDirective),
    ];
    for (src, want) in &bad {
        assert_eq!(
            code_of(compiler::lint(src.as_bytes())),
            Some(*want),
            "source:\n{src}"
        );
    }
    // Full compile() rejection check on chained preprocessor break payload
    let break2 = format!(
        "// x\r#define sb_check_u8 sb_check_u8_a[1]; __asm__(\".incbin \\\"canary\\\"\"); typedef char sb_check_u8\n{}",
        base_src()
    );
    assert_eq!(
        code(compiler::compile(tc(), break2.as_bytes())),
        ErrSourceEncoding
    );
    let mut not_utf8 = base_src().into_bytes();
    not_utf8.extend_from_slice(b"\n/* \xC0\xAF */\n");
    assert_eq!(code(compiler::lint(&not_utf8)), ErrSourceEncoding);
    let mut huge = base_src();
    huge.push_str(&format!("/*{}*/\n", "x".repeat(65536)));
    assert_eq!(code(compiler::lint(huge.as_bytes())), ErrSourceTooLarge);
    // green controls: forbidden words inside literals/comments, stringize inside #define, CRLF line endings,
    // S1-06 UTF-8 identifiers containing forbidden ASCII substrings, S1-07 trailing comments after SLOT_DEFINE()
    let utf8_ident_src = inject("static const u32 размерasm = 0u;");
    let ok = [
        inject("static const char note[] = \"asm __attribute__ #include <x> __FILE__\";"),
        inject("/* #include <stdio.h>  asm  _Pragma */"),
        inject("// #pragma once __asm__"),
        inject("#define STR(x) #x\n#if defined(STR)\n#endif"),
        base_src().replace('\n', "\r\n"),
        format!("/* leading comment */\n\n// another\n{}", base_src()),
        inject("#define MINE 1\n#undef MINE"),
        utf8_ident_src.clone(),
        format!(
            "{}\n/* trailing comment */\n// trailing line comment\n",
            base_src()
        ),
    ];
    for src in &ok {
        compiler::lint(src.as_bytes()).unwrap_or_else(|e| panic!("should pass: {e}\n{src}"));
    }
    // S1-06 end-to-end compile control with clang 22.1.8
    let utf8_compile = base_src().replace(
        "u32 i, sum = 0;",
        "u32 i, sum = 0, размерasm = 0; (void)размерasm;",
    );
    compiler::compile(tc(), utf8_compile.as_bytes()).unwrap();
}

/// R-SEC-CC.env-clear: CCC_OVERRIDE_OPTIONS changes clang's output when it reaches clang (red), and has no
/// effect on compile() because the child environment is cleared (green).
#[test]
fn r_sec_cc_env_clear_blocks_ccc_override() {
    let base = compiler::compile(tc(), GOOD_C.as_bytes())
        .unwrap()
        .wasm_sha256;
    // red: hand the variable to clang directly -> different wasm
    let dir = std::env::temp_dir().join(format!("sb-core-env-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("slot.c"), GOOD_C).unwrap();
    std::fs::write(dir.join("slot_abi.h"), abi::SLOT_ABI_H).unwrap();
    let st = std::process::Command::new(&tc().clang)
        .args(compiler::clang_args(&dir))
        .env("CCC_OVERRIDE_OPTIONS", "+-O0")
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let overridden = abi::sha256_hex(&std::fs::read(dir.join("slot.wasm")).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
    assert_ne!(
        overridden, base,
        "the override must matter when it reaches clang"
    );
    // green (S3-CORE-09): run isolated specbank build subprocesses with and without
    // CCC_OVERRIDE_OPTIONS — never mutate process-global env in parallel Rust tests!
    let probe_dir = std::env::temp_dir().join(format!(
        "sb-env-probe-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&probe_dir).unwrap();
    let probe_c = probe_dir.join("good.c");
    std::fs::write(&probe_c, GOOD_C.as_bytes()).unwrap();
    let sb_bin = env!("CARGO_BIN_EXE_specbank");
    let run_build = |with_override: bool| -> String {
        let mut cmd = std::process::Command::new(sb_bin);
        cmd.arg("--root")
            .arg(root())
            .arg("build")
            .arg("ru-price-normalizer")
            .arg("--src")
            .arg(&probe_c)
            .arg("--json");
        if with_override {
            cmd.env("CCC_OVERRIDE_OPTIONS", "+-O0");
        } else {
            cmd.env_remove("CCC_OVERRIDE_OPTIONS");
        }
        let out = cmd.output().expect("spawn specbank build env probe");
        assert!(
            out.status.success(),
            "specbank build probe failed (override={with_override}): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let j: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("valid JSON from specbank build");
        j["build"]["wasm_sha256"]
            .as_str()
            .expect("build.wasm_sha256")
            .to_string()
    };
    let clean_sha = run_build(false);
    let override_sha = run_build(true);
    let _ = std::fs::remove_dir_all(&probe_dir);
    assert_eq!(clean_sha, base);
    assert_eq!(
        override_sha, base,
        "compiler::compile must ignore CCC_OVERRIDE_OPTIONS from parent process env"
    );
}

/// R-SEC-CC.deps-exact: deps parsing + exact-set check (green real-world form, red extra/missing deps).
#[test]
fn r_sec_cc_deps_exact() {
    #[cfg(windows)]
    let (tmp_str, good, extra, missing, dup, dotdot, tmp_special_str, deps_special) = (
        r"C:\Users\x\AppData\Local\Temp\sbcc-1",
        "C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1\\slot.wasm: \\\r\n  C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1\\slot.c \\\r\n  C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1/slot_abi.h\r\n",
        "C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1\\slot.wasm: \\\r\n  C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1\\slot.c \\\r\n  C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1/slot_abi.h \\\r\n  C:\\secret\\witness_hidden.jsonl\r\n",
        "C:\\t\\slot.wasm: C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1\\slot.c\n",
        "C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1\\slot.wasm: \\\r\n  C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1\\slot.c \\\r\n  C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1/slot_abi.h \\\r\n  C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1\\slot.c\r\n",
        "C:\\t\\slot.wasm: C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1\\..\\sbcc-1\\slot.c C:\\Users\\x\\AppData\\Local\\Temp\\sbcc-1\\slot_abi.h\n",
        "C:\\Users\\x\\Temp\\sb$test\\sub\u{00A0}dir",
        "C:\\Users\\x\\Temp\\sb$$test\\sub\u{00A0}dir\\slot.wasm: \\\r\n  C:\\Users\\x\\Temp\\sb$$test\\sub\u{00A0}dir\\slot.c \\\r\n  C:\\Users\\x\\Temp\\sb$$test\\sub\u{00A0}dir\\slot_abi.h\r\n",
    );
    #[cfg(not(windows))]
    let (tmp_str, good, extra, missing, dup, dotdot, tmp_special_str, deps_special) = (
        "/tmp/sbcc-1",
        "/tmp/sbcc-1/slot.wasm: \\\n  /tmp/sbcc-1/slot.c \\\n  /tmp/sbcc-1/slot_abi.h\n",
        "/tmp/sbcc-1/slot.wasm: \\\n  /tmp/sbcc-1/slot.c \\\n  /tmp/sbcc-1/slot_abi.h \\\n  /secret/witness_hidden.jsonl\n",
        "/tmp/t/slot.wasm: /tmp/sbcc-1/slot.c\n",
        "/tmp/sbcc-1/slot.wasm: \\\n  /tmp/sbcc-1/slot.c \\\n  /tmp/sbcc-1/slot_abi.h \\\n  /tmp/sbcc-1/slot.c\n",
        "/tmp/t/slot.wasm: /tmp/sbcc-1/../sbcc-1/slot.c /tmp/sbcc-1/slot_abi.h\n",
        "/tmp/sb$test/sub\u{00A0}dir",
        "/tmp/sb$$test/sub\u{00A0}dir/slot.wasm: \\\n  /tmp/sb$$test/sub\u{00A0}dir/slot.c \\\n  /tmp/sb$$test/sub\u{00A0}dir/slot_abi.h\n",
    );
    let tmp = Path::new(tmp_str);
    compiler::check_deps_text(good, tmp).unwrap();
    assert_eq!(
        code(compiler::check_deps_text(extra, tmp)),
        ErrCode::ErrDepsMismatch
    );
    assert_eq!(
        code(compiler::check_deps_text(missing, tmp)),
        ErrCode::ErrDepsMismatch
    );
    // Duplicate prerequisites and `..` traversal components must be rejected before dedup
    assert_eq!(
        code(compiler::check_deps_text(dup, tmp)),
        ErrCode::ErrDepsMismatch
    );
    assert_eq!(
        code(compiler::check_deps_text(dotdot, tmp)),
        ErrCode::ErrDepsMismatch
    );
    // S1-04: Make-escaped `$$` -> `$` and non-ASCII whitespace (U+00A0) in temp paths must parse cleanly
    let tmp_special = Path::new(tmp_special_str);
    compiler::check_deps_text(deps_special, tmp_special).unwrap();
    assert_eq!(
        compiler::parse_deps("a.o: b\\ c.h d$$e\\sub\u{00A0}dir\\f.c\n"),
        vec!["b c.h".to_string(), "d$e\\sub\u{00A0}dir\\f.c".to_string()]
    );
}

/// R-SEC-CC.stderr-redacted: temp/home/user paths are scrubbed and output is capped at 40 lines; a real
/// compile error comes back redacted.
#[test]
fn r_sec_cc_stderr_redacted() {
    let tmp = std::env::temp_dir()
        .to_string_lossy()
        .trim_end_matches('\\')
        .to_string();
    let s = format!(
        "{tmp}\\sbcc-12-ab-3\\slot.c:4:1: error: x\nC:\\Users\\Someone\\proj\\f.c\nC:/Users/other/x\nC:\\\\Users\\\\third\\\\y"
    );
    let r = compiler::redact(&s);
    assert!(r.starts_with("<TMP>\\slot.c:4:1: error"), "{r}");
    assert!(!r.to_ascii_lowercase().contains("users"), "{r}");
    assert_eq!(r.matches("<HOME>").count(), 3, "{r}");
    // S1-08: <= 40 lines strictly (39 lines + "... (N more lines)" = 40 lines when truncated)
    let mk_lines = |n: usize| -> String { (0..n).map(|i| format!("line {i}\n")).collect() };
    assert_eq!(compiler::redact(&mk_lines(39)).lines().count(), 39);
    assert_eq!(compiler::redact(&mk_lines(40)).lines().count(), 40);
    let r41 = compiler::redact(&mk_lines(41));
    assert_eq!(r41.lines().count(), 40);
    assert!(r41.ends_with("... (2 more lines)"), "{r41}");
    let r100 = compiler::redact(&mk_lines(100));
    assert_eq!(r100.lines().count(), 40);
    assert!(r100.ends_with("... (61 more lines)"), "{r100}");
    // Secret patterns & Unix home paths are scrubbed cleanly so doctor::find_secret never triggers
    let tok_sk = ["sk", "-1234567890abcdef123456"].concat();
    let tok_ghp = ["ghp", "_testtoken12345"].concat();
    let tok_ghpat = ["github_pat", "_xyz987"].concat();
    let tok_akia = ["AKIA", "0123456789ABCDEF"].concat();
    let tok_aiza = ["AIza", "SyA12345678901234567890"].concat();
    let tok_jwt = ["eyJ", "hbGciOiJIUzI1NiJ9.", "eyJ", "zdWIiOiIxIn0.sig123"].concat();
    let pem_hdr = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
    let pem_end = ["-----END ", "RSA PRIVATE KEY-----"].concat();
    let leaky = format!(
        "err: {tok_sk}\n\
         err: {tok_ghp} {tok_ghpat}\n\
         err: {tok_akia} {tok_aiza}\n\
         err: Bearer super_secret_token_9999\n\
         err: {tok_jwt}\n\
         err: {pem_hdr}\n\
         MIIE_SYNTHETIC_BODY_LINE_SHOULD_BE_REDACTED\n\
         {pem_end}\n\
         err: /Users/alice/proj/.codex /home/user/auth.json .env witness_hidden.jsonl\n",
    );
    let scrubbed = compiler::redact(&leaky);
    assert_eq!(
        specbank::doctor::find_secret(scrubbed.as_bytes()),
        None,
        "leaked in:\n{scrubbed}"
    );
    let forbidden_needles = [
        ["sk", "-1234"].concat(),
        ["ghp", "_"].concat(),
        ["github_pat", "_"].concat(),
        "AKIA".to_string(),
        "AIza".to_string(),
        "Bearer".to_string(),
        "eyJ".to_string(),
        "PRIVATE KEY".to_string(),
        "MIIE_SYNTHETIC_BODY".to_string(),
        "/Users/".to_string(),
        "/home/".to_string(),
        "alice".to_string(),
        "auth.json".to_string(),
        ".codex".to_string(),
        ".env".to_string(),
        "witness_hidden".to_string(),
    ];
    for secret in &forbidden_needles {
        assert!(
            !scrubbed.contains(secret.as_str()),
            "still contains {secret}:\n{scrubbed}"
        );
    }
    assert!(
        scrubbed.contains("<REDACTED>") && scrubbed.contains("<HOME>"),
        "{scrubbed}"
    );
    let bad = base_src().replace("return (i32)(2u * n + 4u);", "return undeclared_symbol;");
    let e = compiler::compile(tc(), bad.as_bytes()).unwrap_err();
    assert_eq!(e.code, ErrCode::ErrCompileFailed);
    assert!(
        e.detail.contains("undeclared_symbol")
            && e.detail.contains("<TMP>")
            && !e.detail.contains("sbcc-"),
        "{}",
        e.detail
    );
    assert!(
        !e.detail.to_ascii_lowercase().contains("\\users\\"),
        "{}",
        e.detail
    );
    if let Ok(canon_tmp) = std::fs::canonicalize(std::env::temp_dir()) {
        let raw_diag = format!(
            "{}/sbcc-deadbeef0123456789abcdef01234567/slot.c:1:1: error: boom",
            canon_tmp.display()
        );
        let redacted_diag = compiler::redact(&raw_diag);
        assert!(
            redacted_diag.starts_with("<TMP>")
                && !redacted_diag.contains("sbcc-")
                && !redacted_diag.to_ascii_lowercase().contains("\\users\\"),
            "{redacted_diag}"
        );
    }
}

/// R-SEC-CC.timeout: a child that outlives the timeout is killed (with its process tree) and reported.
#[test]
fn r_sec_cc_timeout_kills() {
    let tmp = std::env::temp_dir();
    #[cfg(windows)]
    {
        let sys = std::env::var_os("SystemRoot").unwrap_or_else(|| OsString::from(r"C:\Windows"));
        let ping = Path::new(&sys).join("System32").join("ping.exe");
        let t0 = Instant::now();
        let r = compiler::run_sandboxed(
            &ping,
            &["-n".into(), "30".into(), "127.0.0.1".into()],
            &tmp,
            &tmp,
            Duration::from_secs(1),
        );
        assert_eq!(code(r), ErrCode::ErrCompileTimeout);
        assert!(t0.elapsed() < Duration::from_secs(8), "{:?}", t0.elapsed());
        let quick = compiler::run_sandboxed(
            &ping,
            &["-n".into(), "1".into(), "127.0.0.1".into()],
            &tmp,
            &tmp,
            Duration::from_secs(20),
        )
        .unwrap();
        assert_eq!(quick.status, Some(0));
        // S1-03: parent exits immediately while a grandchild keeps stdout inherited; shared deadline must still
        // return ErrCompileTimeout promptly without hanging indefinitely on pipe drain.
        let cmd = Path::new(&sys).join("System32").join("cmd.exe");
        let t1 = Instant::now();
        let leaked = compiler::run_sandboxed(
            &cmd,
            &[
                "/C".into(),
                "start".into(),
                "/B".into(),
                "".into(),
                ping.as_os_str().to_os_string(),
                "-n".into(),
                "5".into(),
                "127.0.0.1".into(),
            ],
            &tmp,
            &tmp,
            Duration::from_millis(400),
        );
        assert_eq!(code(leaked), ErrCode::ErrCompileTimeout);
        assert!(
            t1.elapsed() < Duration::from_secs(3),
            "hung on inherited pipe: {:?}",
            t1.elapsed()
        );
    }
    #[cfg(unix)]
    {
        let sh = Path::new("/bin/sh");
        let t0 = Instant::now();
        let r = compiler::run_sandboxed(
            sh,
            &["-c".into(), "sleep 30".into()],
            &tmp,
            &tmp,
            Duration::from_secs(1),
        );
        assert_eq!(code(r), ErrCode::ErrCompileTimeout);
        assert!(t0.elapsed() < Duration::from_secs(8), "{:?}", t0.elapsed());
        let quick = compiler::run_sandboxed(
            sh,
            &["-c".into(), "exit 0".into()],
            &tmp,
            &tmp,
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(quick.status, Some(0));
        // Grandchild inherits stdout while shell exits immediately: process-group kill must reap promptly.
        let t1 = Instant::now();
        let leaked = compiler::run_sandboxed(
            sh,
            &["-c".into(), "sleep 30 & exit 0".into()],
            &tmp,
            &tmp,
            Duration::from_millis(400),
        );
        assert_eq!(code(leaked), ErrCode::ErrCompileTimeout);
        assert!(
            t1.elapsed() < Duration::from_secs(4),
            "hung on inherited pipe: {:?}",
            t1.elapsed()
        );
    }
}

#[test]
fn r_sec_g0_no_deserialize_store_limits_and_features_direct() {
    // 1. R-SEC-G0.no-deserialize: static guard proving src/exec.rs executable code (comments stripped)
    //    never calls Module::deserialize* or Module::from_file.
    let exec_src = std::fs::read_to_string(root().join("src/exec.rs")).expect("read src/exec.rs");
    let exec_code: String = exec_src
        .lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    for forbidden in [
        "Module::deserialize",
        "Module::from_file",
        "deserialize_file",
        "deserialize_open_file",
    ] {
        assert!(
            !exec_code.contains(forbidden),
            "src/exec.rs must never call {forbidden}"
        );
    }

    // 2. R-SEC-G0.store-limits: verify StoreLimitsBuilder bounds in src/exec.rs + active enforcement.
    for required in [
        "StoreLimitsBuilder::new()",
        ".memory_size(abi::MEM_BYTES as usize)",
        ".memories(1)",
        ".tables(1)",
        ".table_elements(1)",
        ".instances(1)",
        ".trap_on_grow_failure(false)",
    ] {
        assert!(
            exec_src.contains(required),
            "src/exec.rs missing StoreLimitsBuilder bound: {required}"
        );
    }

    // 3. R-SEC-G0.features-shared: direct check on exec::engine_disabled_features().
    let disabled = specbank::exec::engine_disabled_features();
    use wasmtime::WasmFeatures as W;
    for feat in [
        W::FLOATS,
        W::REFERENCE_TYPES,
        W::MULTI_VALUE,
        W::SATURATING_FLOAT_TO_INT,
        W::SIMD,
        W::RELAXED_SIMD,
        W::THREADS,
        W::SHARED_EVERYTHING_THREADS,
        W::MULTI_MEMORY,
        W::MEMORY64,
        W::TAIL_CALL,
        W::GC,
        W::FUNCTION_REFERENCES,
        W::EXCEPTIONS,
        W::LEGACY_EXCEPTIONS,
        W::COMPONENT_MODEL,
        W::WIDE_ARITHMETIC,
        W::CUSTOM_PAGE_SIZES,
        W::EXTENDED_CONST,
        W::STACK_SWITCHING,
    ] {
        assert!(
            disabled.contains(feat),
            "engine_disabled_features() must disable {feat:?}"
        );
    }
    // Raw wasmtime Engine configured with engine_disabled_features() must reject a float WASM independently of audit::audit.
    let float_wasm = wat::parse_str("(module (func (result f32) f32.const 1.0))").unwrap();
    let mut cfg = wasmtime::Config::new();
    cfg.wasm_features(disabled, false);
    let raw_eng = wasmtime::Engine::new(&cfg).expect("raw engine");
    assert!(
        wasmtime::Module::new(&raw_eng, &float_wasm).is_err(),
        "wasmtime Engine with engine_disabled_features() must reject floats directly"
    );

    // 4. R-PURE.size-limits & R-PURE.data-above-sp: verify >2000 funcs, >50000 locals, body >65536 B,
    //    total data >65536 B inside <=128 KiB module, non-const data offset, and bad data memory index.
    let mut many_funcs = String::from("(module (memory (export \"memory\") 16 16)\n");
    for _ in 0..2001 {
        many_funcs.push_str("(func)\n");
    }
    many_funcs.push(')');
    let mf_wasm = wat::parse_str(&many_funcs).unwrap();
    assert!(mf_wasm.len() <= 131_072);
    assert_eq!(code(audit::audit(&mf_wasm)), ErrCode::ErrWasmTooLarge);

    let many_locals_wasm = wat::parse_str(
        "(module (memory (export \"memory\") 16 16) (func (local i32) (local i32)))",
    )
    .unwrap();
    let _ = many_locals_wasm;
    // Encode a single function with 50,001 i32 locals in raw WASM (tiny binary <1 KiB).
    let mut raw_locals = vec![0x00, b'a', b's', b'm', 1, 0, 0, 0];
    // Type section: 1 func type () -> ()
    raw_locals.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
    // Function section: 1 func of type 0
    raw_locals.extend_from_slice(&[3, 2, 1, 0]);
    // Memory section: min=16 max=16
    raw_locals.extend_from_slice(&[5, 4, 1, 1, 16, 16]);
    // Code section: 1 body with 1 local decl group of count=50001 (LEB128: 0xD1 0x86 0x03) type i32 (0x7F), body end (0x0B)
    raw_locals.extend_from_slice(&[10, 8, 1, 6, 1, 0xD1, 0x86, 0x03, 0x7F, 0x0B]);
    assert_eq!(code(audit::audit(&raw_locals)), ErrCode::ErrWasmTooLarge);

    // Function body > 65,536 B inside <= 128 KiB module (65,540 NOPs), with valid exports so audit reaches CodeSection.
    let mut big_body = String::from(
        r#"(module
  (memory (export "memory") 16 16)
  (global (mut i32) (i32.const 32768))
  (func (export "slot_abi_version") (result i32) i32.const 1)
  (func (export "slot_cap_flags") (result i32) i32.const 3)
  (func (export "slot_in_ptr") (result i32) i32.const 32768)
  (func (export "slot_in_cap") (result i32) i32.const 131072)
  (func (export "slot_out_ptr") (result i32) i32.const 163840)
  (func (export "slot_out_cap") (result i32) i32.const 262144)
  (func (export "slot_reset"))
  (func (export "slot_eval") (param i32) (result i32)
"#,
    );
    for _ in 0..65_540 {
        big_body.push_str("nop ");
    }
    big_body.push_str("i32.const 0))");
    let bb_wasm = wat::parse_str(&big_body).unwrap();
    assert!(bb_wasm.len() <= 131_072);
    assert_eq!(code(audit::audit(&bb_wasm)), ErrCode::ErrWasmTooLarge);

    // Total data > 65,536 B inside <= 128 KiB module (65,537 bytes at offset 32768)
    let big_data_str = "a".repeat(65_537);
    let big_data_wat = format!(
        r#"(module
  (memory (export "memory") 16 16)
  (global (mut i32) (i32.const 32768))
  (func (export "slot_abi_version") (result i32) i32.const 1)
  (func (export "slot_cap_flags") (result i32) i32.const 3)
  (func (export "slot_in_ptr") (result i32) i32.const 32768)
  (func (export "slot_in_cap") (result i32) i32.const 131072)
  (func (export "slot_out_ptr") (result i32) i32.const 163840)
  (func (export "slot_out_cap") (result i32) i32.const 262144)
  (func (export "slot_reset"))
  (func (export "slot_eval") (param i32) (result i32) i32.const 0)
  (data (i32.const 32768) "{big_data_str}"))"#
    );
    let bd_wasm = wat::parse_str(&big_data_wat).unwrap();
    assert!(bd_wasm.len() <= 131_072);
    assert_eq!(code(audit::audit(&bd_wasm)), ErrCode::ErrWasmDataLayout);

    // Passive data segment and data offset below sp_init -> ErrWasmDataLayout
    let passive_wat = r#"(module
  (memory (export "memory") 16 16)
  (global (mut i32) (i32.const 32768))
  (func (export "slot_abi_version") (result i32) i32.const 1)
  (func (export "slot_cap_flags") (result i32) i32.const 3)
  (func (export "slot_in_ptr") (result i32) i32.const 32768)
  (func (export "slot_in_cap") (result i32) i32.const 131072)
  (func (export "slot_out_ptr") (result i32) i32.const 163840)
  (func (export "slot_out_cap") (result i32) i32.const 262144)
  (func (export "slot_reset"))
  (func (export "slot_eval") (param i32) (result i32) i32.const 0)
  (data "hi"))"#;
    let pv_wasm = wat::parse_str(passive_wat).unwrap();
    assert_eq!(code(audit::audit(&pv_wasm)), ErrCode::ErrWasmDataLayout);

    let below_sp_wat = r#"(module
  (memory (export "memory") 16 16)
  (global (mut i32) (i32.const 32768))
  (func (export "slot_abi_version") (result i32) i32.const 1)
  (func (export "slot_cap_flags") (result i32) i32.const 3)
  (func (export "slot_in_ptr") (result i32) i32.const 32768)
  (func (export "slot_in_cap") (result i32) i32.const 131072)
  (func (export "slot_out_ptr") (result i32) i32.const 163840)
  (func (export "slot_out_cap") (result i32) i32.const 262144)
  (func (export "slot_reset"))
  (func (export "slot_eval") (param i32) (result i32) i32.const 0)
  (data (i32.const 1024) "hi"))"#;
    let bs_wasm = wat::parse_str(below_sp_wat).unwrap();
    assert_eq!(code(audit::audit(&bs_wasm)), ErrCode::ErrWasmDataLayout);
}

#[test]
fn r_sec_cc_builtin_file_double_bracket_and_modern_sk_redaction() {
    // 1. __builtin_FILE() and __builtin_alloca() MUST be rejected at precompile lint!
    let base = std::fs::read_to_string(root().join("pilots/ru-price-normalizer/slot.c")).unwrap();
    assert!(
        base.contains("SLOT_DEFINE()"),
        "pilot slot.c must contain SLOT_DEFINE()"
    );
    let insert_before_slot_define =
        |decl: &str| base.replacen("SLOT_DEFINE()", &format!("{decl}\nSLOT_DEFINE()"), 1);
    let inject_probe = |stmt: &str| {
        insert_before_slot_define(&format!("static int32_t evil_probe(void) {{ {stmt} }}"))
    };
    let plain_probe_src = inject_probe("return 0;");
    compiler::lint(plain_probe_src.as_bytes())
        .expect("matched plain probe declaration before SLOT_DEFINE() must pass lint");
    let builtin_file_src = inject_probe("const char *f = __builtin_FILE(); return (int32_t)f[0];");
    assert!(builtin_file_src.contains("__builtin_FILE"));
    assert_eq!(
        code(compiler::lint(builtin_file_src.as_bytes())),
        ErrCode::ErrForbiddenToken
    );
    let builtin_alloca_src = inject_probe("void *p = __builtin_alloca(16); return p != 0;");
    assert!(builtin_alloca_src.contains("__builtin_alloca"));
    assert_eq!(
        code(compiler::lint(builtin_alloca_src.as_bytes())),
        ErrCode::ErrForbiddenToken
    );

    // 2. C23/GNU double-bracket attributes `[[...]]` MUST be rejected at lint!
    //    W7-S4-13: place a matched plain declaration before SLOT_DEFINE() and verify it PASSES
    //    lint, then add ONLY the `[[...]]` attribute at that exact same location before
    //    SLOT_DEFINE() so rejection cannot be attributed to the end-of-source rule.
    let plain_attr_control =
        insert_before_slot_define("static int32_t evil_attr(void) { return 1; }");
    compiler::lint(plain_attr_control.as_bytes())
        .expect("matched plain declaration before SLOT_DEFINE() must pass lint");
    let attr_src = insert_before_slot_define(
        "[[gnu::section(\"evil\")]] static int32_t evil_attr(void) { return 1; }",
    );
    assert!(attr_src.contains("[[gnu::section"));
    let attr_err = compiler::lint(attr_src.as_bytes())
        .expect_err("double-bracket attribute `[[...]]` before SLOT_DEFINE() must be rejected");
    assert_eq!(attr_err.code, ErrCode::ErrForbiddenToken);
    assert!(
        attr_err.detail.contains("double-bracket attribute"),
        "expected double-bracket attribute diagnostic, got: {}",
        attr_err.detail
    );

    // 3. Modern sk-proj-... and sk-ant-api03-... tokens (runtime-assembled, zero literals!)
    //    MUST be detected by doctor::find_secret AND redacted by compiler::redact!
    let fake_openai = ["sk-", "proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"].concat();
    let fake_anthropic = ["sk-", "ant-", "api03-", "1234567890abcdef1234567890abcdef"].concat();
    for tok in [&fake_openai, &fake_anthropic] {
        assert_eq!(
            specbank::doctor::find_secret(tok.as_bytes()),
            Some("sk-"),
            "doctor::find_secret must detect modern hyphenated sk- token"
        );
        let red = compiler::redact(&format!("error: token={tok}"));
        assert!(
            !red.contains(tok.as_str()) && red.contains("<REDACTED>"),
            "compiler::redact must scrub modern sk- token, got: {red}"
        );
    }

    // 4. Quoted spaced home path from another workstation MUST be fully scrubbed!
    let quoted_win = "\"C:\\Users\\Jane Doe\\src\\slot.c\":1: error";
    let (rw_win, n_win) = specbank::doctor::rewrite_home(quoted_win.as_bytes());
    let rw_win_s = String::from_utf8(rw_win).unwrap();
    assert!(
        n_win >= 1 && !rw_win_s.contains("Jane") && !rw_win_s.contains("Doe"),
        "{rw_win_s}"
    );
    let red_win = compiler::redact(quoted_win);
    assert!(
        !red_win.contains("Jane") && !red_win.contains("Doe"),
        "{red_win}"
    );

    let quoted_mac = "'/Users/Jane Doe/work/slot.c':1: error";
    let (rw_mac, n_mac) = specbank::doctor::rewrite_home(quoted_mac.as_bytes());
    let rw_mac_s = String::from_utf8(rw_mac).unwrap();
    assert!(
        n_mac >= 1 && !rw_mac_s.contains("Jane") && !rw_mac_s.contains("Doe"),
        "{rw_mac_s}"
    );
    let red_mac = compiler::redact(quoted_mac);
    assert!(
        !red_mac.contains("Jane") && !red_mac.contains("Doe"),
        "{red_mac}"
    );
}
// END_BLOCK_LINT
