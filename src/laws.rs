// START_MODULE_CONTRACT
// Module: M-LAWS
// Purpose: Reference-free metamorphic laws for Gate 3b (SPEC.md §6.1–§6.3, §4 G3b).
// Scope:
//   - ru-price-normalizer: L-PRICE-SEP, L-PRICE-DEC, L-PRICE-UNIT
//   - ru-text-hygiene:     L-HYG-IDEMP, L-HYG-INVIS, L-HYG-LATIN
//   - swm-frame-codec:     L-SWM-BITFLIP, L-SWM-SWAP, L-SWM-TRUNC
// Depends: M-PILOT, M-ORACLE, M-EXEC, M-REFERENCE (swm frame encoder only)
// Links: R-DIFF.laws, R-PILOT-PRICE, R-PILOT-HYGIENE, R-PILOT-SWM
// END_MODULE_CONTRACT
// START_MODULE_MAP
// LawFailure  failure descriptor (law_id, failing input bytes, human detail)
// check_laws  runs per_law deterministic seeded checks for each law of pilot p
// END_MODULE_MAP

use std::collections::BTreeMap;

use crate::exec::Outcome;
use crate::oracle::Exec;
use crate::pilot::{HYG_INVIS, PRICE_SPS, PilotId, SplitMix64};
use crate::reference::swm::{encode_frame, encode_stream};

#[derive(Debug, Clone)]
pub struct LawFailure {
    pub law_id: &'static str,
    pub input: Vec<u8>,
    pub detail: String,
}

pub fn check_laws(
    p: PilotId,
    cand: &mut dyn Exec,
    seed: u64,
    per_law: u32,
) -> Result<BTreeMap<&'static str, u32>, LawFailure> {
    let mut rng = SplitMix64::new(seed ^ 0x4C41_5753_5F47_3342);
    let mut counts = BTreeMap::new();
    match p {
        PilotId::RuPriceNormalizer => {
            check_price_sep(cand, &mut rng, per_law)?;
            counts.insert("L-PRICE-SEP", per_law);
            check_price_dec(cand, &mut rng, per_law)?;
            counts.insert("L-PRICE-DEC", per_law);
            check_price_unit(cand, &mut rng, per_law)?;
            counts.insert("L-PRICE-UNIT", per_law);
        }
        PilotId::RuTextHygiene => {
            check_hyg_idemp(cand, &mut rng, per_law)?;
            counts.insert("L-HYG-IDEMP", per_law);
            check_hyg_invis(cand, &mut rng, per_law)?;
            counts.insert("L-HYG-INVIS", per_law);
            check_hyg_latin(cand, &mut rng, per_law)?;
            counts.insert("L-HYG-LATIN", per_law);
        }
        PilotId::SwmFrameCodec => {
            check_swm_bitflip(cand, &mut rng, per_law)?;
            counts.insert("L-SWM-BITFLIP", per_law);
            check_swm_swap(cand, &mut rng, per_law)?;
            counts.insert("L-SWM-SWAP", per_law);
            check_swm_trunc(cand, &mut rng, per_law)?;
            counts.insert("L-SWM-TRUNC", per_law);
        }
    }
    Ok(counts)
}

// START_BLOCK_PRICE_LAWS
fn fmt_grouped_with(val: u64, sp: char) -> String {
    let s = val.to_string();
    if s.len() <= 3 {
        return s;
    }
    let mut out = String::with_capacity(s.len() + 6);
    let rem = s.len() % 3;
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (idx + 3 - rem).is_multiple_of(3) {
            out.push(sp);
        }
        out.push(ch);
    }
    out
}

fn check_price_sep(cand: &mut dyn Exec, rng: &mut SplitMix64, n: u32) -> Result<(), LawFailure> {
    for _ in 0..n {
        let idx1 = rng.usize_below(PRICE_SPS.len());
        let mut idx2 = rng.usize_below(PRICE_SPS.len() - 1);
        if idx2 >= idx1 {
            idx2 += 1;
        }
        let sp1 = PRICE_SPS[idx1];
        let sp2 = PRICE_SPS[idx2];
        let val = rng.u64_range(1_000, 9_999_999);
        let frac = rng.u64_range(0, 99);
        let qty = rng.u64_range(50, 2000);
        let a = format!(
            "Товар {},{:02} ₽ / {} г",
            fmt_grouped_with(val, sp1),
            frac,
            qty
        )
        .into_bytes();
        let b = format!(
            "Товар {},{:02} ₽ / {} г",
            fmt_grouped_with(val, sp2),
            frac,
            qty
        )
        .into_bytes();

        let ra = cand.eval(&a);
        let rb = cand.eval(&b);
        match (&ra, &rb) {
            (Outcome::Ok(ba), Outcome::Ok(bb)) if ba.len() == 48 && ba == bb => {}
            _ => {
                return Err(LawFailure {
                    law_id: "L-PRICE-SEP",
                    input: b,
                    detail: format!(
                        "swapping thousands separator U+{:04X} -> U+{:04X} changed outcome ({:?} vs {:?})",
                        sp1 as u32, sp2 as u32, ra, rb
                    ),
                });
            }
        }
    }
    Ok(())
}

fn check_price_dec(cand: &mut dyn Exec, rng: &mut SplitMix64, n: u32) -> Result<(), LawFailure> {
    for _ in 0..n {
        let val = rng.u64_range(1, 99_999);
        let old = val + rng.u64_range(5, 5_000);
        let one_digit = rng.usize_below(2) == 0;
        let f1 = if one_digit {
            format!("{}", rng.u64_range(0, 9))
        } else {
            format!("{:02}", rng.u64_range(0, 99))
        };
        let f2 = format!("{:02}", rng.u64_range(0, 99));
        let a = format!("Цена {},{} ₽ (было {},{} руб.)", val, f1, old, f2).into_bytes();
        let b = format!("Цена {}.{} ₽ (было {}.{} руб.)", val, f1, old, f2).into_bytes();
        let ra = cand.eval(&a);
        let rb = cand.eval(&b);
        match (&ra, &rb) {
            (Outcome::Ok(ba), Outcome::Ok(bb)) if ba.len() == 48 && ba == bb => {}
            _ => {
                return Err(LawFailure {
                    law_id: "L-PRICE-DEC",
                    input: b,
                    detail: format!(
                        "swapping ',' <-> '.' changed outcome ({:?} vs {:?})",
                        ra, rb
                    ),
                });
            }
        }
    }
    Ok(())
}

fn check_price_unit(cand: &mut dyn Exec, rng: &mut SplitMix64, n: u32) -> Result<(), LawFailure> {
    for _ in 0..n {
        let price = rng.u64_range(10, 50_000);
        let kop = rng.u64_range(0, 99);
        let q_g = rng.u64_range(1, 50_000);
        let kg_int = q_g / 1000;
        let kg_rem = q_g % 1000;
        let kg_str = if kg_rem == 0 {
            format!("{}", kg_int)
        } else if kg_rem.is_multiple_of(100) {
            format!("{},{}", kg_int, kg_rem / 100)
        } else if kg_rem.is_multiple_of(10) {
            format!("{},{:02}", kg_int, kg_rem / 10)
        } else {
            format!("{},{:03}", kg_int, kg_rem)
        };
        let a = format!("{},{:02} ₽ / {} г", price, kop, q_g).into_bytes();
        let b = format!("{},{:02} ₽ / {} кг", price, kop, kg_str).into_bytes();
        let ra = cand.eval(&a);
        let rb = cand.eval(&b);
        match (&ra, &rb) {
            (Outcome::Ok(ba), Outcome::Ok(bb))
                if ba.len() == 48 && bb.len() == 48 && ba[24..40] == bb[24..40] => {}
            _ => {
                return Err(LawFailure {
                    law_id: "L-PRICE-UNIT",
                    input: b,
                    detail: format!(
                        "{} г vs {} кг changed qty_milli/unit_price_kop ({:?} vs {:?})",
                        q_g, kg_str, ra, rb
                    ),
                });
            }
        }
    }
    Ok(())
}
// END_BLOCK_PRICE_LAWS

// START_BLOCK_HYGIENE_LAWS
fn gen_valid_hyg_text(rng: &mut SplitMix64) -> String {
    const TOKENS: [&str; 12] = [
        "Привет",
        "мир",
        "Москва",
        "работа",
        "ёжик",
        "тест",
        "iPhone",
        "RTX",
        "Мoсква",
        "кoд",
        "OpenAI",
        "«кавычки»",
    ];
    const SEPS: [&str; 8] = [
        " ",
        "\u{00A0}",
        "\u{202F}",
        "\u{2009}",
        "\u{2007}",
        " \u{2014} ",
        "\u{2026} ",
        " \u{201C}",
    ];
    let count = rng.usize_below(7) + 1;
    let mut s = String::new();
    for i in 0..count {
        if i > 0 {
            s.push_str(rng.pick(&SEPS));
        }
        s.push_str(rng.pick(&TOKENS));
        if rng.usize_below(3) == 0 {
            s.push(*rng.pick(&HYG_INVIS));
        }
    }
    if rng.usize_below(2) == 0 {
        s.push('\u{201D}');
    }
    s
}

fn hyg_header(b: &[u8]) -> Option<[u32; 8]> {
    if b.len() < 32 {
        return None;
    }
    let mut h = [0u32; 8];
    for (i, slot) in h.iter_mut().enumerate() {
        *slot = u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
    }
    if h[0] as usize != b.len() - 32 {
        return None;
    }
    Some(h)
}

fn check_hyg_idemp(cand: &mut dyn Exec, rng: &mut SplitMix64, n: u32) -> Result<(), LawFailure> {
    for _ in 0..n {
        let input = gen_valid_hyg_text(rng).into_bytes();
        let r1 = cand.eval(&input);
        let Outcome::Ok(b1) = r1 else {
            return Err(LawFailure {
                law_id: "L-HYG-IDEMP",
                input,
                detail: format!("first eval failed on valid UTF-8: {:?}", r1),
            });
        };
        let Some(h1) = hyg_header(&b1) else {
            return Err(LawFailure {
                law_id: "L-HYG-IDEMP",
                input,
                detail: "first eval produced malformed hygiene header".into(),
            });
        };
        let clean1 = b1[32..].to_vec();
        let r2 = cand.eval(&clean1);
        let Outcome::Ok(b2) = r2 else {
            return Err(LawFailure {
                law_id: "L-HYG-IDEMP",
                input: clean1,
                detail: format!("second eval failed on clean output: {:?}", r2),
            });
        };
        let Some(h2) = hyg_header(&b2) else {
            return Err(LawFailure {
                law_id: "L-HYG-IDEMP",
                input: clean1,
                detail: "second eval produced malformed hygiene header".into(),
            });
        };
        if &b2[32..] != clean1.as_slice()
            || h2[2] != 0
            || h2[3] != 0
            || h2[4] != 0
            || h2[1] != h1[1]
            || h2[5] != h1[5]
            || h2[6] != h1[6]
            || h2[7] != h1[7]
        {
            return Err(LawFailure {
                law_id: "L-HYG-IDEMP",
                input,
                detail: format!(
                    "eval(clean) not idempotent: h1={:?} h2={:?} clean_eq={}",
                    h1,
                    h2,
                    &b2[32..] == clean1.as_slice()
                ),
            });
        }
    }
    Ok(())
}

fn check_hyg_invis(cand: &mut dyn Exec, rng: &mut SplitMix64, n: u32) -> Result<(), LawFailure> {
    for _ in 0..n {
        let base = gen_valid_hyg_text(rng);
        let base_bytes = base.as_bytes().to_vec();
        let r1 = cand.eval(&base_bytes);
        let Outcome::Ok(b1) = r1 else {
            return Err(LawFailure {
                law_id: "L-HYG-INVIS",
                input: base_bytes,
                detail: format!("base eval failed: {:?}", r1),
            });
        };
        let Some(h1) = hyg_header(&b1) else {
            return Err(LawFailure {
                law_id: "L-HYG-INVIS",
                input: base_bytes,
                detail: "malformed base header".into(),
            });
        };

        let mut chars: Vec<char> = base.chars().collect();
        if (h1[2] as usize) > chars.len() {
            return Err(LawFailure {
                law_id: "L-HYG-INVIS",
                input: base_bytes,
                detail: format!(
                    "base invisible count {} exceeds input scalar count {}",
                    h1[2],
                    chars.len()
                ),
            });
        }
        let k = (rng.usize_below(8) + 1) as u32;
        for _ in 0..k {
            let pos = rng.usize_below(chars.len() + 1);
            let inv = *rng.pick(&HYG_INVIS);
            chars.insert(pos, inv);
        }
        let mutated: String = chars.into_iter().collect();
        let mut_bytes = mutated.into_bytes();
        let r2 = cand.eval(&mut_bytes);
        let Outcome::Ok(b2) = r2 else {
            return Err(LawFailure {
                law_id: "L-HYG-INVIS",
                input: mut_bytes,
                detail: format!("mutated eval failed: {:?}", r2),
            });
        };
        let Some(h2) = hyg_header(&b2) else {
            return Err(LawFailure {
                law_id: "L-HYG-INVIS",
                input: mut_bytes,
                detail: "malformed mutated header".into(),
            });
        };

        if b2[32..] != b1[32..]
            || h1[2].checked_add(k) != Some(h2[2])
            || h2[1] != h1[1]
            || h2[6] != h1[6]
            || h2[7] != h1[7]
        {
            return Err(LawFailure {
                law_id: "L-HYG-INVIS",
                input: mut_bytes,
                detail: format!(
                    "inserting {} invisibles broke invariance: h1={:?} h2={:?} clean_eq={}",
                    k,
                    h1,
                    h2,
                    b2[32..] == b1[32..]
                ),
            });
        }
    }
    Ok(())
}

fn check_hyg_latin(cand: &mut dyn Exec, rng: &mut SplitMix64, n: u32) -> Result<(), LawFailure> {
    for _ in 0..n {
        let base = gen_valid_hyg_text(rng);
        let base_bytes = base.as_bytes().to_vec();
        let r1 = cand.eval(&base_bytes);
        let Outcome::Ok(b1) = r1 else {
            return Err(LawFailure {
                law_id: "L-HYG-LATIN",
                input: base_bytes,
                detail: format!("base eval failed: {:?}", r1),
            });
        };
        let Some(h1) = hyg_header(&b1) else {
            return Err(LawFailure {
                law_id: "L-HYG-LATIN",
                input: base_bytes,
                detail: "malformed base header".into(),
            });
        };

        let mut ext = base;
        ext.push_str(" iPhone RTX");
        let ext_bytes = ext.into_bytes();
        let r2 = cand.eval(&ext_bytes);
        let Outcome::Ok(b2) = r2 else {
            return Err(LawFailure {
                law_id: "L-HYG-LATIN",
                input: ext_bytes,
                detail: format!("extended eval failed: {:?}", r2),
            });
        };
        let Some(h2) = hyg_header(&b2) else {
            return Err(LawFailure {
                law_id: "L-HYG-LATIN",
                input: ext_bytes,
                detail: "malformed extended header".into(),
            });
        };

        if h2[6] != h1[6] || h2[7] != h1[7] {
            return Err(LawFailure {
                law_id: "L-HYG-LATIN",
                input: ext_bytes,
                detail: format!(
                    "appending ' iPhone RTX' changed homoglyphs: ({},{}) -> ({},{})",
                    h1[6], h1[7], h2[6], h2[7]
                ),
            });
        }
    }
    Ok(())
}
// END_BLOCK_HYGIENE_LAWS

// START_BLOCK_SWM_LAWS
fn swm_hdr(b: &[u8]) -> Option<(u32, u32, u32, u64)> {
    if b.len() < 24 {
        return None;
    }
    let ver = u32::from_le_bytes(b[0..4].try_into().unwrap());
    let status = u32::from_le_bytes(b[4..8].try_into().unwrap());
    let frames_ok = u32::from_le_bytes(b[8..12].try_into().unwrap());
    let err_off = u32::from_le_bytes(b[12..16].try_into().unwrap());
    let last_seq = u64::from_le_bytes(b[16..24].try_into().unwrap());
    if ver != 1 || status > 8 {
        return None;
    }
    let expected_desc_bytes = (frames_ok as usize).checked_mul(24)?;
    if b.len() - 24 != expected_desc_bytes {
        return None;
    }
    Some((status, frames_ok, err_off, last_seq))
}

fn rand_frame(rng: &mut SplitMix64, seq: u64) -> Vec<u8> {
    let plen = rng.usize_below(64);
    let mut payload = vec![0u8; plen];
    for b in &mut payload {
        *b = rng.next_u64() as u8;
    }
    let flags = (rng.next_u64() & 0x03) as u8;
    let msg_type = (rng.usize_below(64) + 1) as u16;
    encode_frame(flags, msg_type, seq, &payload)
}

fn check_swm_bitflip(cand: &mut dyn Exec, rng: &mut SplitMix64, n: u32) -> Result<(), LawFailure> {
    for _ in 0..n {
        let prev = rng.u64_range(0, 100_000);
        let seq = prev + rng.u64_range(1, 500);
        let frame = rand_frame(rng, seq);
        let stream = encode_stream(prev, &[frame]);

        let r0 = cand.eval(&stream);
        match &r0 {
            Outcome::Ok(b) if matches!(swm_hdr(b), Some((0, 1, 0xFFFF_FFFF, s)) if s == seq) => {}
            _ => {
                return Err(LawFailure {
                    law_id: "L-SWM-BITFLIP",
                    input: stream,
                    detail: format!("valid 1-frame stream not accepted: {:?}", r0),
                });
            }
        }

        let mut flipped = stream;
        let byte_idx = 8 + rng.usize_below(flipped.len() - 8);
        let bit = 1u8 << rng.usize_below(8);
        flipped[byte_idx] ^= bit;

        let r1 = cand.eval(&flipped);
        match &r1 {
            Outcome::Ok(b) if matches!(swm_hdr(b), Some((st, _, _, _)) if st != 0) => {}
            _ => {
                return Err(LawFailure {
                    law_id: "L-SWM-BITFLIP",
                    input: flipped,
                    detail: format!(
                        "bitflip at byte {} bit 0x{:02x} was not rejected: {:?}",
                        byte_idx, bit, r1
                    ),
                });
            }
        }
    }
    Ok(())
}

fn check_swm_swap(cand: &mut dyn Exec, rng: &mut SplitMix64, n: u32) -> Result<(), LawFailure> {
    for _ in 0..n {
        let prev = rng.u64_range(0, 100_000);
        let c1 = prev + rng.u64_range(1, 500);
        let c2 = c1 + rng.u64_range(1, 500);
        let f1 = rand_frame(rng, c1);
        let f2 = rand_frame(rng, c2);

        let good = encode_stream(prev, &[f1.clone(), f2.clone()]);
        let r0 = cand.eval(&good);
        match &r0 {
            Outcome::Ok(b) if matches!(swm_hdr(b), Some((0, 2, 0xFFFF_FFFF, s)) if s == c2) => {}
            _ => {
                return Err(LawFailure {
                    law_id: "L-SWM-SWAP",
                    input: good,
                    detail: format!("valid 2-frame stream rejected: {:?}", r0),
                });
            }
        }

        let second_off = (8 + f2.len()) as u32;
        let swapped = encode_stream(prev, &[f2, f1]);
        let r1 = cand.eval(&swapped);
        match &r1 {
            Outcome::Ok(b) if matches!(swm_hdr(b), Some((8, 1, eo, s)) if eo == second_off && s == c2) =>
                {}
            _ => {
                return Err(LawFailure {
                    law_id: "L-SWM-SWAP",
                    input: swapped,
                    detail: format!(
                        "swapped frames expected status=8 frames_ok=1 err_off={} last_seq={}, got {:?}",
                        second_off, c2, r1
                    ),
                });
            }
        }
    }
    Ok(())
}

fn check_swm_trunc(cand: &mut dyn Exec, rng: &mut SplitMix64, n: u32) -> Result<(), LawFailure> {
    for i in 0..n {
        let prev = rng.u64_range(0, 100_000);
        let k = (rng.usize_below(4) + 1) as u32;
        let mut seq = prev;
        let mut frames = Vec::with_capacity(k as usize);
        for _ in 0..k {
            seq += rng.u64_range(1, 500);
            frames.push(rand_frame(rng, seq));
        }
        let full = encode_stream(prev, &frames);
        let r0 = cand.eval(&full);
        match &r0 {
            Outcome::Ok(b) if matches!(swm_hdr(b), Some((0, f, 0xFFFF_FFFF, _)) if f == k) => {}
            _ => {
                return Err(LawFailure {
                    law_id: "L-SWM-TRUNC",
                    input: full,
                    detail: format!("valid {}-frame stream rejected: {:?}", k, r0),
                });
            }
        }

        // Always cover cut == 1 explicitly as well as uniform 1..=23
        let cut = if i % 4 == 0 {
            1
        } else {
            rng.usize_below(23) + 1
        };
        let mut trunc = full;
        trunc.truncate(trunc.len() - cut);
        let r1 = cand.eval(&trunc);
        match &r1 {
            Outcome::Ok(b) if matches!(swm_hdr(b), Some((1, f, _, _)) if f == k - 1) => {}
            _ => {
                return Err(LawFailure {
                    law_id: "L-SWM-TRUNC",
                    input: trunc,
                    detail: format!(
                        "cutting {} tail bytes of {}-frame stream expected status=1 frames_ok={}, got {:?}",
                        cut,
                        k,
                        k - 1,
                        r1
                    ),
                });
            }
        }
    }
    Ok(())
}
// END_BLOCK_SWM_LAWS
