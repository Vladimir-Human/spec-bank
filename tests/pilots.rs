// START_MODULE_CONTRACT
// Module: tests/pilots.rs
// Purpose: End-to-end verification of all 3 SpecBank pilots (ru-price-normalizer, ru-text-hygiene, swm-frame-codec):
//   freestanding C99 compilation & Gate 0, Gate 1 golden exactness, Gate 2 statelessness/fuzz/ABI probes,
//   Gate 3a differential parity against RustReference, Gate 3b metamorphic laws, hidden witness traps,
//   Bank A faulty.c rejection, 100% mutant kill matrix (R-ORACLE-KILL), fuel calibration (>=4x worst-case),
//   strict binary decoding, witness firewall non-collision, and 3-impl (Rust/Python/Node/WASM) byte-exact parity.
// Links: R-PILOT-PRICE, R-PILOT-HYGIENE, R-PILOT-SWM, R-DIFF.laws, R-DIFF.mutants-killed, R-FUEL, R-STATELESS, R-SEC-ROLES
// END_MODULE_CONTRACT

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use specbank::abi::{self, IN_CAP};
use specbank::compiler;
use specbank::doctor;
use specbank::error::ErrCode;
use specbank::exec::{CallOpts, Engine, Outcome, Slot};
use specbank::laws;
use specbank::oracle::{Exec, RustReference, WasmSlotF, WasmSlotW, diff};
use specbank::pilot::{
    PilotId, bench_corpus, boundary_inputs, canary_samples, decode, fuzz_inputs, load_hidden,
    load_spec, load_vectors, pilot_dir,
};
use specbank::reference;
use specbank::reference::swm::{encode_frame, encode_stream, ieee_crc32};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn compile_and_load(engine: &Engine, tc: &compiler::Toolchain, path: &Path) -> Slot {
    let src = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let build = compiler::compile(tc, &src)
        .unwrap_or_else(|e| panic!("compile {} failed: {e}", path.display()));
    Slot::load(engine, &build.wasm, Some(&build.wasm_sha256))
        .unwrap_or_else(|e| panic!("Gate 0 load {} failed: {e}", path.display()))
}

fn corpus_sha(outcomes: &[Outcome]) -> String {
    let mut h = Sha256::new();
    for o in outcomes {
        match o {
            Outcome::Ok(b) => {
                h.update((b.len() as i32).to_le_bytes());
                h.update(b);
            }
            Outcome::SlotErr(code) => {
                h.update(code.to_le_bytes());
            }
            other => panic!("unexpected outcome during parity hash: {other:?}"),
        }
    }
    abi::hex(&h.finalize())
}

#[test]
fn swm_ieee_crc32_check_value() {
    // SPEC.md §6.3: crc32("123456789") == 0xCBF43926 MUST be a unit test in reference and in slot.c golden.
    assert_eq!(ieee_crc32(b"123456789"), 0xCBF4_3926);

    // Also verify golden.jsonl has the "123456789" payload frame and slot.c validates its exact CRC.
    let root = repo_root();
    let tc = compiler::locate().expect("clang 22.1.8 required");
    let engine = Engine::new().expect("wasmtime engine");
    let slot = compile_and_load(
        &engine,
        &tc,
        &pilot_dir(&root, PilotId::SwmFrameCodec).join("slot.c"),
    );
    let spec = load_spec(&root, PilotId::SwmFrameCodec).expect("load spec");

    let frame = encode_frame(0, 1, 1, b"123456789");
    let stream = encode_stream(0, &[frame]);
    let (out, _) = slot.call_fresh(
        &stream,
        CallOpts {
            fuel: spec.fuel_budget(stream.len()),
            canary: true,
        },
    );
    assert_eq!(out, reference::eval(PilotId::SwmFrameCodec, &stream));
    let dec = decode(PilotId::SwmFrameCodec, &out);
    assert_eq!(dec["status"], 0);
    assert_eq!(dec["frames_ok"], 1);
}

#[test]
fn all_three_pilots_good_slots_pass_g0_g1_g2_g3_hidden_and_fuel() {
    let root = repo_root();
    let tc = compiler::locate().expect("clang 22.1.8 required");
    let engine = Engine::new().expect("wasmtime engine");

    for p in PilotId::ALL {
        let pdir = pilot_dir(&root, p);
        let spec = load_spec(&root, p).expect("load spec");
        assert_eq!(spec.abi, 1);
        assert_eq!(spec.caps, 3);

        let slot = compile_and_load(&engine, &tc, &pdir.join("slot.c"));

        // Gate 1: golden.jsonl exact match (>=40 vectors per pilot)
        let golden = load_vectors(&pdir.join("golden.jsonl")).expect("load golden");
        assert!(
            golden.len() >= 40,
            "{p}: expected >=40 golden vectors, got {}",
            golden.len()
        );
        for v in &golden {
            assert_eq!(
                reference::eval(p, &v.input),
                v.expect,
                "{p} reference mismatch on golden {}",
                v.id
            );
            let (act, stats) = slot.call_fresh(
                &v.input,
                CallOpts {
                    fuel: spec.fuel_budget(v.input.len()),
                    canary: true,
                },
            );
            assert_eq!(act, v.expect, "{p} slot.c mismatch on golden {}", v.id);
            assert!(
                stats.fuel_used <= stats.fuel_budget,
                "{p} golden {} fuel {} > budget {}",
                v.id,
                stats.fuel_used,
                stats.fuel_budget
            );
        }

        // Hidden witness traps: slot.c == RustReference on every vector
        let hidden =
            load_hidden(&pdir.join("hidden").join("witness_hidden.jsonl")).expect("load hidden");
        assert!(hidden.len() >= 10, "{p}: expected >=10 hidden vectors");
        for v in &hidden {
            let (act, stats) = slot.call_fresh(
                &v.input,
                CallOpts {
                    fuel: spec.fuel_budget(v.input.len()),
                    canary: true,
                },
            );
            assert_eq!(act, v.expect, "{p} slot.c mismatch on hidden {}", v.id);
            // SPEC §6.1: 102 400 B digit flood -> -5 with fuel < 200 000
            if p == PilotId::RuPriceNormalizer && v.input.len() == 102_400 {
                assert_eq!(act, Outcome::SlotErr(-5));
                assert!(
                    stats.fuel_used < 200_000,
                    "price 102400 B flood fuel {} >= 200000",
                    stats.fuel_used
                );
            }
            // SPEC §6.2: 64 KiB alternating invisibles + malformed tail -> -4 well under fuel
            if p == PilotId::RuTextHygiene && v.input.len() > 60_000 {
                assert_eq!(act, Outcome::SlotErr(-4));
                assert!(
                    stats.fuel_used * 4 <= stats.fuel_budget,
                    "hygiene 64KiB tail fuel {} not well under budget {}",
                    stats.fuel_used,
                    stats.fuel_budget
                );
            }
        }

        // Gate 2d: Raw ABI probes (-1, 131073, i32::MIN) -> -100 without trap
        for raw_len in [-1i32, (IN_CAP as i32) + 1, i32::MIN] {
            let (out, _) = slot.call_raw_len(raw_len, 100_000);
            assert_eq!(
                out,
                Outcome::SlotErr(abi::E_IN_LEN),
                "{p} raw_len={raw_len} expected -100, got {out:?}"
            );
        }

        // Gate 2a/b: F vs W-forward, W-reverse, W-shuffled on golden + boundary + 256 fuzz
        let boundary = boundary_inputs(p);
        let fuzz = fuzz_inputs(p, 0x5EED_2026_1216, 2000);
        let mut c2: Vec<Vec<u8>> = golden.iter().map(|v| v.input.clone()).collect();
        c2.extend(boundary.iter().cloned());
        c2.extend(fuzz.iter().take(256).cloned());

        let mut f_outs = Vec::with_capacity(c2.len());
        let mut max_ratio: f64 = 0.0;
        let mut max_fuel: u64 = 0;
        for inp in &c2 {
            let budget = spec.fuel_budget(inp.len());
            let (o, st) = slot.call_fresh(
                inp,
                CallOpts {
                    fuel: budget,
                    canary: true,
                },
            );
            assert_eq!(o, reference::eval(p, inp), "{p} F vs Ref mismatch on C2");
            let ratio = st.fuel_used as f64 / budget.max(1) as f64;
            if ratio > max_ratio {
                max_ratio = ratio;
            }
            if st.fuel_used > max_fuel {
                max_fuel = st.fuel_used;
            }
            f_outs.push(o);
        }

        println!(
            "[fuel-calibration] {p}: max_fuel={max_fuel} max_ratio={max_ratio:.4} (headroom={:.2}x)",
            if max_ratio > 0.0 {
                1.0 / max_ratio
            } else {
                0.0
            }
        );
        // Verify >= 4x fuel headroom on worst-case boundary inputs
        assert!(
            max_ratio <= 0.25,
            "{p}: max fuel/budget ratio {:.4} exceeds 0.25 (max_fuel={}) — recalibrate spec.json!",
            max_ratio,
            max_fuel
        );

        let mut warm_fwd = WasmSlotW::new(&slot, &spec).expect("warm fwd");
        for (idx, inp) in c2.iter().enumerate() {
            assert_eq!(
                warm_fwd.eval(inp),
                f_outs[idx],
                "{p} W-fwd != F at C2[{idx}]"
            );
        }
        let mut warm_rev = WasmSlotW::new(&slot, &spec).expect("warm rev");
        for (idx, inp) in c2.iter().enumerate().rev() {
            assert_eq!(
                warm_rev.eval(inp),
                f_outs[idx],
                "{p} W-rev != F at C2[{idx}]"
            );
        }
        let mut warm_shuf = WasmSlotW::new(&slot, &spec).expect("warm shuf");
        let n_c2 = c2.len();
        let mut perm: Vec<usize> = (0..n_c2).collect();
        let mut s = 0xCAFE_BABE_1234_5678u64;
        for i in (1..n_c2).rev() {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let j = (s as usize) % (i + 1);
            perm.swap(i, j);
        }
        for &idx in &perm {
            assert_eq!(
                warm_shuf.eval(&c2[idx]),
                f_outs[idx],
                "{p} W-shuf != F at C2[{idx}]"
            );
        }

        // Gate 3a: Differential oracle check on full 2000 seeded fuzz corpus + 64 canaries
        let mut ref_exec = RustReference { pilot: p };
        let mut wasm_exec = WasmSlotF {
            slot: &slot,
            spec: &spec,
        };
        let dr = diff(&mut ref_exec, &mut wasm_exec, &fuzz);
        assert!(
            dr.first_mismatch.is_none(),
            "{p} G3a diff mismatch: {:?}",
            dr.first_mismatch
        );
        let canaries = canary_samples(p, 0xABCD_EF01_2345_6789, spec.canary_k);
        let dr_can = diff(&mut ref_exec, &mut wasm_exec, &canaries);
        assert!(
            dr_can.first_mismatch.is_none(),
            "{p} canary diff mismatch: {:?}",
            dr_can.first_mismatch
        );

        // Gate 3b: Metamorphic laws (256 per law) pass on BOTH RustReference and WasmSlotF
        let law_res_ref = laws::check_laws(p, &mut ref_exec, 0x9988_7766, 256)
            .unwrap_or_else(|f| panic!("{p} reference failed law {}: {}", f.law_id, f.detail));
        assert_eq!(law_res_ref.len(), 3);
        let law_res_wasm = laws::check_laws(p, &mut wasm_exec, 0x9988_7766, 256)
            .unwrap_or_else(|f| panic!("{p} slot.c failed law {}: {}", f.law_id, f.detail));
        assert_eq!(law_res_wasm, law_res_ref);
    }
}

#[test]
fn bank_a_faulty_seeds_pass_g0_and_exhibit_exact_spec_bugs() {
    let root = repo_root();
    let tc = compiler::locate().expect("clang 22.1.8 required");
    let engine = Engine::new().expect("wasmtime engine");

    // 1. ru-price-normalizer/faulty.c: passes G0, fails both exact SPEC §6.1 bugs + G1 + L-PRICE-SEP
    {
        let p = PilotId::RuPriceNormalizer;
        let pdir = pilot_dir(&root, p);
        let spec = load_spec(&root, p).unwrap();
        let slot = compile_and_load(&engine, &tc, &pdir.join("faulty.c"));

        // Bug 1: NNBSP U+202F separator misparsed -> 29990 instead of 129990
        let inp1 = "Молоко 1\u{202F}299,90 ₽ / 450 г".as_bytes();
        let (out1, _) = slot.call_fresh(
            inp1,
            CallOpts {
                fuel: spec.fuel_budget(inp1.len()),
                canary: true,
            },
        );
        let d1 = decode(p, &out1);
        assert_eq!(d1["price_kop"], 29990, "faulty.c bug #1 must misread NNBSP");
        assert_ne!(out1, reference::eval(p, inp1));

        // Bug 2: single fraction digit read literally (299,5 -> 29905 instead of 29950)
        let inp2 = "299,5 ₽".as_bytes();
        let (out2, _) = slot.call_fresh(
            inp2,
            CallOpts {
                fuel: spec.fuel_budget(inp2.len()),
                canary: true,
            },
        );
        let d2 = decode(p, &out2);
        assert_eq!(
            d2["price_kop"], 29905,
            "faulty.c bug #2 must read 299,5 as 29905"
        );
        assert_ne!(out2, reference::eval(p, inp2));

        // Law L-PRICE-SEP must catch faulty.c!
        let mut wf = WasmSlotF {
            slot: &slot,
            spec: &spec,
        };
        let law_err = laws::check_laws(p, &mut wf, 0x1234, 64).unwrap_err();
        assert_eq!(law_err.law_id, "L-PRICE-SEP");
    }

    // 2. ru-text-hygiene/faulty.c: passes G0, fails both exact SPEC §6.2 bugs + L-HYG-INVIS
    {
        let p = PilotId::RuTextHygiene;
        let pdir = pilot_dir(&root, p);
        let spec = load_spec(&root, p).unwrap();
        let slot = compile_and_load(&engine, &tc, &pdir.join("faulty.c"));

        // Bug 1: misses U+2800 and U+00AD
        let inp1 = "а\u{2800}б\u{00AD}в".as_bytes();
        let (out1, _) = slot.call_fresh(
            inp1,
            CallOpts {
                fuel: spec.fuel_budget(inp1.len()),
                canary: true,
            },
        );
        let d1 = decode(p, &out1);
        assert_eq!(d1["stripped_invisibles"], 0);
        assert_ne!(out1, reference::eval(p, inp1));

        // Bug 2: confusable set only {a, e} -> Мoсква (Latin 'o') missed
        let inp2 = "Мoсква".as_bytes();
        let (out2, _) = slot.call_fresh(
            inp2,
            CallOpts {
                fuel: spec.fuel_budget(inp2.len()),
                canary: true,
            },
        );
        let d2 = decode(p, &out2);
        assert_eq!(d2["homoglyph_words"], 0);
        assert_ne!(out2, reference::eval(p, inp2));

        // Law L-HYG-INVIS must catch faulty.c!
        let mut wf = WasmSlotF {
            slot: &slot,
            spec: &spec,
        };
        let law_err = laws::check_laws(p, &mut wf, 0x1234, 64).unwrap_err();
        assert_eq!(law_err.law_id, "L-HYG-INVIS");
    }

    // 3. swm-frame-codec/faulty.c: passes G0, fails both exact SPEC §6.3 bugs + L-SWM-TRUNC
    {
        let p = PilotId::SwmFrameCodec;
        let pdir = pilot_dir(&root, p);
        let spec = load_spec(&root, p).unwrap();
        let slot = compile_and_load(&engine, &tc, &pdir.join("faulty.c"));

        // Bug 1: rem - 23 off-by-one misclassifies 1-byte truncated CRC as CRC(7) instead of TRUNC(1)
        let mut s1 = encode_stream(0, &[encode_frame(0, 1, 1, b"hello")]);
        s1.pop();
        let (out1, _) = slot.call_fresh(
            &s1,
            CallOpts {
                fuel: spec.fuel_budget(s1.len()),
                canary: true,
            },
        );
        assert_eq!(decode(p, &out1)["status"], 7);
        assert_eq!(decode(p, &reference::eval(p, &s1))["status"], 1);

        // Bug 2: seq < last accepts equal seq (5 -> 5)
        let s2 = encode_stream(5, &[encode_frame(0, 1, 5, b"dup")]);
        let (out2, _) = slot.call_fresh(
            &s2,
            CallOpts {
                fuel: spec.fuel_budget(s2.len()),
                canary: true,
            },
        );
        assert_eq!(decode(p, &out2)["status"], 0);
        assert_eq!(decode(p, &reference::eval(p, &s2))["status"], 8);

        // Law L-SWM-TRUNC must catch faulty.c!
        let mut wf = WasmSlotF {
            slot: &slot,
            spec: &spec,
        };
        let law_err = laws::check_laws(p, &mut wf, 0x1234, 64).unwrap_err();
        assert_eq!(law_err.law_id, "L-SWM-TRUNC");
    }
}

#[test]
fn mutant_kill_matrix_100_percent() {
    // R-DIFF.mutants-killed / R-ORACLE-KILL: every mutant compiles cleanly, passes G0, and is killed by G1-G3.
    let root = repo_root();
    let tc = compiler::locate().expect("clang 22.1.8 required");
    let engine = Engine::new().expect("wasmtime engine");

    for p in PilotId::ALL {
        let pdir = pilot_dir(&root, p);
        let spec = load_spec(&root, p).unwrap();
        let golden = load_vectors(&pdir.join("golden.jsonl")).unwrap();
        let boundary = boundary_inputs(p);
        let fuzz = fuzz_inputs(p, 0xDEAD_BEEF_1234, 512);

        let mut candidates = vec![pdir.join("faulty.c")];
        for m in ["m1.c", "m2.c", "m3.c"] {
            candidates.push(pdir.join("mutants").join(m));
        }

        for cpath in candidates {
            let slot = compile_and_load(&engine, &tc, &cpath);
            let mut killed_by: Option<&str> = None;

            // Check G1
            for v in &golden {
                let (act, _) = slot.call_fresh(
                    &v.input,
                    CallOpts {
                        fuel: spec.fuel_budget(v.input.len()),
                        canary: true,
                    },
                );
                if act != v.expect {
                    killed_by = Some("g1");
                    break;
                }
            }

            // Check G3a diff if survived G1
            if killed_by.is_none() {
                let mut ref_exec = RustReference { pilot: p };
                let mut wasm_exec = WasmSlotF {
                    slot: &slot,
                    spec: &spec,
                };
                if diff(&mut ref_exec, &mut wasm_exec, &boundary)
                    .first_mismatch
                    .is_some()
                    || diff(&mut ref_exec, &mut wasm_exec, &fuzz)
                        .first_mismatch
                        .is_some()
                {
                    killed_by = Some("g3a");
                }
            }

            // Check G3b laws if survived G3a
            if killed_by.is_none() {
                let mut wasm_exec = WasmSlotF {
                    slot: &slot,
                    spec: &spec,
                };
                if laws::check_laws(p, &mut wasm_exec, 0x1111, 128).is_err() {
                    killed_by = Some("g3b");
                }
            }

            assert!(
                killed_by.is_some(),
                "SURVIVED MUTANT (R-ORACLE-KILL failure): {}",
                cpath.display()
            );
        }
    }
}

#[test]
fn three_impl_golden_and_bench_corpus_byte_exact_parity() {
    let root = repo_root();
    let tc = compiler::locate().expect("clang 22.1.8 required");
    let engine = Engine::new().expect("wasmtime engine");
    let tmp = std::env::temp_dir().join(format!("sb-pilot-parity-{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp);

    for p in PilotId::ALL {
        let pdir = pilot_dir(&root, p);
        let spec = load_spec(&root, p).unwrap();
        let slot = compile_and_load(&engine, &tc, &pdir.join("slot.c"));
        let gpath = pdir.join("golden.jsonl");
        let py_script = pdir.join("bench").join("ref.py");
        let js_script = pdir.join("bench").join("ref.mjs");

        fn python_cmd() -> Command {
            if let Ok(p) = std::env::var("SPECBANK_PYTHON")
                && !p.is_empty()
            {
                return Command::new(p);
            }
            #[cfg(windows)]
            let candidates: &[&str] = &["python", "py"];
            #[cfg(not(windows))]
            let candidates: &[&str] = &["python3", "python"];
            for bin in candidates {
                if Command::new(bin)
                    .arg("--version")
                    .output()
                    .is_ok_and(|o| o.status.success())
                {
                    return Command::new(bin);
                }
            }
            Command::new(candidates[0])
        }

        // 1. ref.py --golden and ref.mjs --golden must both pass 100%
        let py_g = python_cmd()
            .arg(&py_script)
            .arg("--golden")
            .arg(&gpath)
            .output()
            .expect("invoke python ref.py --golden");
        assert!(
            py_g.status.success(),
            "{p} ref.py --golden failed: {} {}",
            String::from_utf8_lossy(&py_g.stdout),
            String::from_utf8_lossy(&py_g.stderr)
        );
        let js_g = Command::new("node")
            .arg(&js_script)
            .arg("--golden")
            .arg(&gpath)
            .output()
            .expect("invoke node ref.mjs --golden");
        assert!(
            js_g.status.success(),
            "{p} ref.mjs --golden failed: {} {}",
            String::from_utf8_lossy(&js_g.stdout),
            String::from_utf8_lossy(&js_g.stderr)
        );

        // 2. Encode bench_corpus(p, 1) + boundary_inputs(p) and verify 4-way SHA-256 parity:
        //    RustReference == WasmSlotF == Python ref.py == Node ref.mjs!
        let mut items = bench_corpus(p, 1);
        items.extend(boundary_inputs(p));
        let mut bin = Vec::new();
        for it in &items {
            bin.extend_from_slice(&(it.len() as u32).to_le_bytes());
            bin.extend_from_slice(it);
        }
        let cpath = tmp.join(format!("{}.bin", p.name()));
        fs::write(&cpath, &bin).unwrap();

        let ref_outs: Vec<Outcome> = items.iter().map(|it| reference::eval(p, it)).collect();
        let wasm_outs: Vec<Outcome> = items
            .iter()
            .map(|it| {
                slot.call_fresh(
                    it,
                    CallOpts {
                        fuel: spec.fuel_budget(it.len()),
                        canary: false,
                    },
                )
                .0
            })
            .collect();
        let sha_ref = corpus_sha(&ref_outs);
        let sha_wasm = corpus_sha(&wasm_outs);
        assert_eq!(
            sha_wasm, sha_ref,
            "{p}: WASM != RustReference on corpus+boundary"
        );

        let py_b = python_cmd()
            .arg(&py_script)
            .arg("--bench")
            .arg(&cpath)
            .arg("--reps")
            .arg("1")
            .output()
            .expect("invoke python ref.py --bench");
        assert!(
            py_b.status.success(),
            "{p} ref.py --bench failed: {}",
            String::from_utf8_lossy(&py_b.stderr)
        );
        let py_json: serde_json::Value =
            serde_json::from_slice(&py_b.stdout).expect("parse py bench json");
        assert_eq!(
            py_json["out_sha256"].as_str().unwrap(),
            sha_ref,
            "{p}: Python ref.py != RustReference on corpus+boundary"
        );
        assert!(py_json["ns_per_iter"].as_f64().unwrap() > 0.0);

        let js_b = Command::new("node")
            .arg(&js_script)
            .arg("--bench")
            .arg(&cpath)
            .arg("--reps")
            .arg("1")
            .output()
            .expect("invoke node ref.mjs --bench");
        assert!(
            js_b.status.success(),
            "{p} ref.mjs --bench failed: {}",
            String::from_utf8_lossy(&js_b.stderr)
        );
        let js_json: serde_json::Value =
            serde_json::from_slice(&js_b.stdout).expect("parse js bench json");
        assert_eq!(
            js_json["out_sha256"].as_str().unwrap(),
            sha_ref,
            "{p}: Node ref.mjs != RustReference on corpus+boundary"
        );
        assert!(js_json["ns_per_iter"].as_f64().unwrap() > 0.0);

        // S3-10 regression: truncated corpus length prefix & truncated record MUST exit non-zero
        let trunc_hdr = tmp.join(format!("{}-trunc-hdr.bin", p.name()));
        fs::write(&trunc_hdr, [0x05u8, 0x00]).unwrap();
        let trunc_rec = tmp.join(format!("{}-trunc-rec.bin", p.name()));
        let mut bad_rec = Vec::new();
        bad_rec.extend_from_slice(&10u32.to_le_bytes());
        bad_rec.extend_from_slice(b"1234");
        fs::write(&trunc_rec, &bad_rec).unwrap();

        for bad_path in [&trunc_hdr, &trunc_rec] {
            let py_err = python_cmd()
                .arg(&py_script)
                .arg("--bench")
                .arg(bad_path)
                .arg("--reps")
                .arg("1")
                .output()
                .expect("invoke python ref.py on truncated corpus");
            assert!(
                !py_err.status.success(),
                "{p} ref.py must reject truncated corpus {}",
                bad_path.display()
            );
            let js_err = Command::new("node")
                .arg(&js_script)
                .arg("--bench")
                .arg(bad_path)
                .arg("--reps")
                .arg("1")
                .output()
                .expect("invoke node ref.mjs on truncated corpus");
            assert!(
                !js_err.status.success(),
                "{p} ref.mjs must reject truncated corpus {}",
                bad_path.display()
            );
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn witness_firewall_clean_on_all_pilot_public_files_and_catches_canary() {
    let root = repo_root();
    let abi_h = fs::read(root.join("include").join("slot_abi.h")).unwrap();

    for p in PilotId::ALL {
        let pdir = pilot_dir(&root, p);
        let hidden_vecs = load_hidden(&pdir.join("hidden").join("witness_hidden.jsonl")).unwrap();
        let hidden_inputs: Vec<Vec<u8>> = hidden_vecs.iter().map(|v| v.input.clone()).collect();

        let mut files = vec![
            ("slot_abi.h".to_string(), abi_h.clone()),
            (
                "pilot_spec.md".to_string(),
                fs::read(pdir.join("SPEC.md")).unwrap(),
            ),
            (
                "spec.json".to_string(),
                fs::read(pdir.join("spec.json")).unwrap(),
            ),
            (
                "public_vectors.jsonl".to_string(),
                fs::read(pdir.join("golden.jsonl")).unwrap(),
            ),
            (
                "active_slot.c".to_string(),
                fs::read(pdir.join("slot.c")).unwrap(),
            ),
            (
                "faulty_slot.c".to_string(),
                fs::read(pdir.join("faulty.c")).unwrap(),
            ),
        ];

        let scrub_ok = doctor::scrub(&mut files, &hidden_inputs);
        assert!(
            scrub_ok.is_ok(),
            "{p}: witness firewall tripped on public pilot files: {:?}",
            scrub_ok.err()
        );

        // Red-check: planting a hidden vector into a pack file MUST fail closed with ErrWitnessLeak!
        let canary_input = hidden_inputs
            .iter()
            .find(|x| x.len() >= 8)
            .expect("at least one >=8B hidden vector");
        let mut leaked = vec![("leaked.txt".to_string(), canary_input.clone())];
        let err = doctor::scrub(&mut leaked, &hidden_inputs).unwrap_err();
        assert_eq!(err.code, ErrCode::ErrWitnessLeak);
    }

    // S3-07 regression: outer ancestor named after another pilot must NOT hijack hidden pilot inference,
    // and explicit pilot field mismatching the path pilot must fail closed.
    let tmp = std::env::temp_dir().join(format!("sb-s307-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let nested_dir = tmp
        .join("ru-price-normalizer")
        .join("work")
        .join("swm-frame-codec")
        .join("hidden");
    fs::create_dir_all(&nested_dir).unwrap();
    let nested_file = nested_dir.join("witness_hidden.jsonl");
    // 8-byte envelope only -> SwmFrameCodec returns Ok(24 B), whereas RuPriceNormalizer would return SlotErr(-1)
    let swm_env = 42u64.to_le_bytes();
    fs::write(
        &nested_file,
        format!(
            "{{\"id\":\"W-NESTED-1\",\"encoding\":\"hex\",\"in\":\"{}\",\"repeat\":null,\"expect_ret\":24}}\n",
            abi::hex(&swm_env)
        ),
    )
    .unwrap();
    let loaded =
        load_hidden(&nested_file).expect("nested hidden path must infer innermost swm-frame-codec");
    assert_eq!(loaded.len(), 1);
    assert_eq!(
        loaded[0].expect,
        reference::eval(PilotId::SwmFrameCodec, &swm_env)
    );

    // Mismatched explicit pilot field vs path pilot -> ErrUnknownPilot
    let mismatch_dir = tmp.join("ru-text-hygiene").join("hidden");
    fs::create_dir_all(&mismatch_dir).unwrap();
    let mismatch_file = mismatch_dir.join("witness_hidden.jsonl");
    fs::write(
        &mismatch_file,
        "{\"id\":\"W-MIS-1\",\"pilot\":\"swm-frame-codec\",\"encoding\":\"utf8\",\"in\":\"hi\",\"repeat\":null}\n",
    )
    .unwrap();
    let mis_err = load_hidden(&mismatch_file).unwrap_err();
    assert_eq!(mis_err.code, ErrCode::ErrUnknownPilot);

    // Unknown pilot field -> ErrUnknownPilot
    let bogus_file = mismatch_dir.join("bogus.jsonl");
    fs::write(
        &bogus_file,
        "{\"id\":\"W-BOGUS-1\",\"pilot\":\"not-a-pilot\",\"encoding\":\"utf8\",\"in\":\"hi\",\"repeat\":null}\n",
    )
    .unwrap();
    let bogus_err = load_hidden(&bogus_file).unwrap_err();
    assert_eq!(bogus_err.code, ErrCode::ErrUnknownPilot);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn price_extreme_discount_and_overflow_bounds() {
    let root = repo_root();
    let tc = compiler::locate().expect("clang 22.1.8 required");
    let engine = Engine::new().expect("wasmtime engine");
    let p = PilotId::RuPriceNormalizer;
    let spec = load_spec(&root, p).unwrap();
    let slot = compile_and_load(&engine, &tc, &pilot_dir(&root, p).join("slot.c"));

    // Max valid boundary: 0,01 ₽ vs 100000000 ₽ -> disc_calc_bp = 10000
    let max_disc = "0,01 ₽ (было 100000000 ₽)".as_bytes();
    let (out1, _) = slot.call_fresh(
        max_disc,
        CallOpts {
            fuel: spec.fuel_budget(max_disc.len()),
            canary: true,
        },
    );
    assert_eq!(out1, reference::eval(p, max_disc));
    let d1 = decode(p, &out1);
    assert_eq!(d1["price_kop"], 1);
    assert_eq!(d1["old_kop"], 10_000_000_000i64);
    assert_eq!(d1["disc_calc_bp"], 10_000);

    // Max valid boundary: 99999999,99 ₽ vs 100000000 ₽ -> disc_calc_bp = 0
    let min_disc = "99999999,99 ₽ (было 100000000 ₽)".as_bytes();
    let (out2, _) = slot.call_fresh(
        min_disc,
        CallOpts {
            fuel: spec.fuel_budget(min_disc.len()),
            canary: true,
        },
    );
    assert_eq!(out2, reference::eval(p, min_disc));
    let d2 = decode(p, &out2);
    assert_eq!(d2["disc_calc_bp"], 0);

    // Extreme 15-digit Dot Astra regressions -> -2 (E_OVERFLOW), zero u64 wrap or trap
    for case in [
        "0,01 ₽ (было 100000000,01 ₽)",
        "0,01 ₽ / 999999999999999.99 ₽",
        "999999999999999.98 ₽ / 999999999999999.99 ₽",
    ] {
        let inp = case.as_bytes();
        let (o, _) = slot.call_fresh(
            inp,
            CallOpts {
                fuel: spec.fuel_budget(inp.len()),
                canary: true,
            },
        );
        assert_eq!(o, Outcome::SlotErr(-2), "case {case} must return -2");
        assert_eq!(reference::eval(p, inp), Outcome::SlotErr(-2));
    }
}

#[test]
fn strict_wire_decode_rejects_malformed_outputs() {
    // Price: wrong length, bad ver, reserved flag bits
    assert!(
        decode(PilotId::RuPriceNormalizer, &Outcome::Ok(vec![0u8; 47]))["decode_error"].is_string()
    );
    let mut bad_flags = vec![0u8; 48];
    bad_flags[0] = 1;
    bad_flags[1] = 0x80; // reserved bit
    assert!(
        decode(PilotId::RuPriceNormalizer, &Outcome::Ok(bad_flags))["decode_error"].is_string()
    );

    // Hygiene: bad clean_len, non-UTF8 payload
    assert!(
        decode(PilotId::RuTextHygiene, &Outcome::Ok(vec![0u8; 31]))["decode_error"].is_string()
    );
    let mut bad_utf8 = vec![0u8; 34];
    bad_utf8[0..4].copy_from_slice(&2u32.to_le_bytes());
    bad_utf8[32] = 0xFF;
    bad_utf8[33] = 0xFE;
    assert!(decode(PilotId::RuTextHygiene, &Outcome::Ok(bad_utf8))["decode_error"].is_string());

    // SWM: bad reserved byte in descriptor, status=0 with err_off != 0xFFFFFFFF
    let mut bad_swm = vec![0u8; 48];
    bad_swm[0..4].copy_from_slice(&1u32.to_le_bytes());
    bad_swm[4..8].copy_from_slice(&0u32.to_le_bytes()); // status 0
    bad_swm[8..12].copy_from_slice(&1u32.to_le_bytes()); // frames_ok 1
    bad_swm[12..16].copy_from_slice(&0u32.to_le_bytes()); // bad err_off (must be 0xFFFFFFFF)
    assert!(decode(PilotId::SwmFrameCodec, &Outcome::Ok(bad_swm))["decode_error"].is_string());

    let mut bad_rsvd = vec![0u8; 48];
    bad_rsvd[0..4].copy_from_slice(&1u32.to_le_bytes());
    bad_rsvd[8..12].copy_from_slice(&1u32.to_le_bytes());
    bad_rsvd[12..16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    bad_rsvd[24 + 16..24 + 18].copy_from_slice(&1u16.to_le_bytes());
    bad_rsvd[24 + 19] = 1; // reserved byte non-zero
    assert!(decode(PilotId::SwmFrameCodec, &Outcome::Ok(bad_rsvd))["decode_error"].is_string());
}
