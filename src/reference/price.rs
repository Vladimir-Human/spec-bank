// START_MODULE_CONTRACT
// Module: M-REFERENCE (src/reference/price.rs)
// Purpose: Normative pure-Rust reference oracle for ru-price-normalizer (SPEC.md §6.1).
// Scope: Strict UTF-8 validation, Russian price/old-price/quantity/discount-claim parsing, exact error precedence, overflow-free unit pricing, 48-byte LE output.
// Depends: M-ABI, M-ERROR, M-EXEC
// Links: R-PILOT-PRICE.wire, R-PILOT-PRICE.witness-traps, R-PILOT-PRICE.three-impl-golden, R-DIFF
// END_MODULE_CONTRACT
// START_MODULE_MAP
// eval          normative reference entry point for ru-price-normalizer
// parse_num     longest-match grouped/plain decimal number lexer
// match_amount  currency suffix matcher (₽, руб[.], р.)
// match_unit    unit suffix matcher (г, гр, кг, мл, л, шт)
// END_MODULE_MAP

use crate::abi::IN_CAP;
use crate::error::ErrCode;
use crate::exec::Outcome;

pub const MAX_IN: usize = 4096;
pub const MAX_PRICE_KOP: u64 = 10_000_000_000;
pub const MAX_QTY_MILLI: u64 = 1_000_000_000_000;
pub const MAX_PACK_COUNT: u64 = 1000;

pub const E_NO_PRICE: i32 = -1;
pub const E_OVERFLOW: i32 = -2;
pub const E_NONPOSITIVE: i32 = -3;
pub const E_UTF8: i32 = -4;
pub const E_TOO_LONG: i32 = -5;
pub const E_DISCOUNT: i32 = -6;
pub const E_BAD_DECIMAL: i32 = -7;

#[derive(Debug, Clone, Copy)]
struct ParsedNum {
    sign: bool,
    int_val: u64,
    frac_val: u64,
    frac_digits: u32,
    start: usize,
    end: usize,
}

#[derive(Debug, Clone, Copy)]
struct ParsedQty {
    pack_sign: bool,
    pack_count: u64,
    val_sign: bool,
    int_val: u64,
    frac_val: u64,
    frac_digits: u32,
    unit: u8,
    basis: u8,
    scale: u64,
}

#[inline]
fn is_sp(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '\u{00A0}' | '\u{202F}' | '\u{2009}' | '\u{2007}'
    )
}

#[inline]
fn is_letter(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '\u{0410}'..='\u{044F}' | '\u{0401}' | '\u{0451}')
}

#[inline]
fn fold_char(c: char) -> char {
    if c.is_ascii_uppercase() {
        c.to_ascii_lowercase()
    } else if ('\u{0410}'..='\u{042F}').contains(&c) {
        char::from_u32(c as u32 + 0x20).unwrap_or(c)
    } else if c == '\u{0401}' {
        '\u{0451}'
    } else {
        c
    }
}

#[inline]
fn is_sign(c: char) -> bool {
    matches!(c, '-' | '\u{2212}')
}

#[inline]
fn is_mul_sep(c: char) -> bool {
    matches!(fold_char(c), 'x' | '\u{0445}' | '\u{00D7}')
}

// START_BLOCK_LEXER
fn parse_num(chars: &[char], pos: usize) -> Result<ParsedNum, i32> {
    let len = chars.len();
    let sign = pos > 0 && is_sign(chars[pos - 1]);

    let mut cur = pos;
    let mut k = 0usize;
    let mut int_val: u64 = 0;
    while cur < len && chars[cur].is_ascii_digit() {
        k += 1;
        if k <= 15 {
            int_val = int_val * 10 + (chars[cur] as u64 - b'0' as u64);
        }
        cur += 1;
    }

    let mut int_digits = k;
    if k <= 3 {
        while cur + 4 <= len
            && is_sp(chars[cur])
            && chars[cur + 1].is_ascii_digit()
            && chars[cur + 2].is_ascii_digit()
            && chars[cur + 3].is_ascii_digit()
            && (cur + 4 == len || !chars[cur + 4].is_ascii_digit())
        {
            let d1 = chars[cur + 1] as u64 - b'0' as u64;
            let d2 = chars[cur + 2] as u64 - b'0' as u64;
            let d3 = chars[cur + 3] as u64 - b'0' as u64;
            int_digits += 3;
            if int_digits <= 15 {
                int_val = int_val * 1000 + d1 * 100 + d2 * 10 + d3;
            }
            cur += 4;
        }
    }

    if int_digits > 15 {
        return Err(E_OVERFLOW);
    }

    let mut frac_val: u64 = 0;
    let mut frac_digits: u32 = 0;
    if cur + 1 < len && (chars[cur] == ',' || chars[cur] == '.') && chars[cur + 1].is_ascii_digit()
    {
        cur += 1;
        while cur < len && chars[cur].is_ascii_digit() {
            if frac_digits < 3 {
                frac_val = frac_val * 10 + (chars[cur] as u64 - b'0' as u64);
            }
            frac_digits += 1;
            cur += 1;
        }
    }

    Ok(ParsedNum {
        sign,
        int_val,
        frac_val,
        frac_digits,
        start: pos,
        end: cur,
    })
}

fn match_currency(chars: &[char], p: usize) -> Option<usize> {
    let len = chars.len();
    if p >= len {
        return None;
    }
    if chars[p] == '\u{20BD}' {
        return Some(p + 1);
    }
    // 'руб' ['.']
    if p + 3 <= len
        && fold_char(chars[p]) == 'р'
        && fold_char(chars[p + 1]) == 'у'
        && fold_char(chars[p + 2]) == 'б'
    {
        if p + 3 < len && chars[p + 3] == '.' {
            return Some(p + 4);
        }
        if p + 3 == len || !is_letter(chars[p + 3]) {
            return Some(p + 3);
        }
    }
    // 'р.'
    if p + 2 <= len && fold_char(chars[p]) == 'р' && chars[p + 1] == '.' {
        return Some(p + 2);
    }
    None
}

/// Returns (end_pos, unit_code, basis_code, scale_to_milli).
fn match_unit(chars: &[char], p: usize) -> Option<(usize, u8, u8, u64)> {
    let len = chars.len();
    if p >= len {
        return None;
    }
    let c0 = fold_char(chars[p]);
    if p + 2 <= len {
        let c1 = fold_char(chars[p + 1]);
        let boundary = p + 2 == len || !is_letter(chars[p + 2]);
        if boundary {
            match (c0, c1) {
                ('г', 'р') => return Some((p + 2, 1, 1, 1_000)),
                ('к', 'г') => return Some((p + 2, 1, 1, 1_000_000)),
                ('м', 'л') => return Some((p + 2, 2, 2, 1_000)),
                ('ш', 'т') => return Some((p + 2, 3, 3, 1_000)),
                _ => {}
            }
        }
    }
    let boundary1 = p + 1 == len || !is_letter(chars[p + 1]);
    if boundary1 {
        match c0 {
            'г' => return Some((p + 1, 1, 1, 1_000)),
            'л' => return Some((p + 1, 2, 2, 1_000_000)),
            _ => {}
        }
    }
    None
}
// END_BLOCK_LEXER

// START_BLOCK_EVAL
// START_CONTRACT: eval
// Purpose: Parse Russian retail price string into 48-byte LE record with exact SPEC.md §6.1 error precedence.
// Inputs: raw bytes (max 4096 B; >131072 returns HostReject to mirror ABI host guard).
// Outputs: Outcome::Ok(48 bytes) or Outcome::SlotErr(-1..-7).
// Side effects: none.
// END_CONTRACT
pub fn eval(input: &[u8]) -> Outcome {
    if input.len() > IN_CAP as usize {
        return Outcome::HostReject(ErrCode::ErrInputTooLarge);
    }
    if input.len() > MAX_IN {
        return Outcome::SlotErr(E_TOO_LONG);
    }
    let Ok(text) = std::str::from_utf8(input) else {
        return Outcome::SlotErr(E_UTF8);
    };
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();

    let mut price: Option<ParsedNum> = None;
    let mut old_price: Option<ParsedNum> = None;
    let mut qty: Option<ParsedQty> = None;
    let mut claim: Option<ParsedNum> = None;
    let mut pending_pack: Option<(ParsedNum, usize)> = None;

    let mut i = 0usize;
    while i < len {
        if !chars[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let num = match parse_num(&chars, i) {
            Ok(n) => n,
            Err(code) => return Outcome::SlotErr(code),
        };
        let mut p = num.end;
        while p < len && is_sp(chars[p]) {
            p += 1;
        }

        if let Some(curr_end) = match_currency(&chars, p) {
            if num.frac_digits >= 3 {
                return Outcome::SlotErr(E_BAD_DECIMAL);
            }
            if price.is_none() {
                price = Some(num);
            } else if old_price.is_none() {
                old_price = Some(num);
            }
            pending_pack = None;
            i = curr_end;
            continue;
        }

        if num.end < len && chars[num.end] == '%' && num.frac_digits <= 2 {
            if claim.is_none() {
                claim = Some(num);
            }
            pending_pack = None;
            i = num.end + 1;
            continue;
        }

        if num.frac_digits <= 3
            && let Some((unit_end, unit, basis, scale)) = match_unit(&chars, p)
        {
            if qty.is_none() {
                let attached_pack = pending_pack.and_then(|(pn, sep_end)| {
                    let adjacent = (!num.sign && sep_end == num.start)
                        || (num.sign && sep_end + 1 == num.start);
                    if adjacent { Some(pn) } else { None }
                });
                let (pack_sign, pack_count) = match attached_pack {
                    Some(pn) => (pn.sign, pn.int_val),
                    None => (false, 1),
                };
                qty = Some(ParsedQty {
                    pack_sign,
                    pack_count,
                    val_sign: num.sign,
                    int_val: num.int_val,
                    frac_val: num.frac_val,
                    frac_digits: num.frac_digits,
                    unit,
                    basis,
                    scale,
                });
            }
            pending_pack = None;
            i = unit_end;
            continue;
        }

        if num.frac_digits == 0 && p < len && is_mul_sep(chars[p]) {
            let mut q = p + 1;
            while q < len && is_sp(chars[q]) {
                q += 1;
            }
            pending_pack = Some((num, q));
            i = q;
            continue;
        }

        pending_pack = None;
        i = num.end;
    }

    // Precedence 4: -1 no price
    let Some(pr) = price else {
        return Outcome::SlotErr(E_NO_PRICE);
    };

    // Precedence 5: -3 SIGN on price / old / QTY
    if pr.sign {
        return Outcome::SlotErr(E_NONPOSITIVE);
    }
    if let Some(op) = old_price
        && op.sign
    {
        return Outcome::SlotErr(E_NONPOSITIVE);
    }
    if let Some(q) = qty
        && (q.pack_sign || q.val_sign)
    {
        return Outcome::SlotErr(E_NONPOSITIVE);
    }

    let amount_to_kop = |n: ParsedNum| -> u64 {
        let fk = match n.frac_digits {
            0 => 0,
            1 => n.frac_val * 10,
            _ => n.frac_val,
        };
        n.int_val * 100 + fk
    };

    let price_kop = amount_to_kop(pr);
    // Precedence 6: -3 price 0
    if price_kop == 0 {
        return Outcome::SlotErr(E_NONPOSITIVE);
    }
    // Precedence 7: -2 price > 10^10 (and old > 10^10)
    if price_kop > MAX_PRICE_KOP {
        return Outcome::SlotErr(E_OVERFLOW);
    }
    let old_kop: u64 = match old_price {
        Some(op) => {
            let ok = amount_to_kop(op);
            if ok > MAX_PRICE_KOP {
                return Outcome::SlotErr(E_OVERFLOW);
            }
            ok
        }
        None => 0,
    };

    // Precedence 8 & 9: pack count / qty_milli range (-2), qty_milli == 0 (-3)
    let mut pack_count: u32 = 1;
    let mut unit: u8 = 0;
    let mut basis: u8 = 0;
    let mut qty_milli: u64 = 0;
    if let Some(q) = qty {
        if q.pack_count < 1 || q.pack_count > MAX_PACK_COUNT {
            return Outcome::SlotErr(E_OVERFLOW);
        }
        let frac3 = match q.frac_digits {
            0 => 0,
            1 => q.frac_val * 100,
            2 => q.frac_val * 10,
            _ => q.frac_val,
        };
        let single_qty = if q.scale == 1_000 {
            if q.int_val > MAX_QTY_MILLI / 1_000 {
                return Outcome::SlotErr(E_OVERFLOW);
            }
            q.int_val * 1_000 + frac3
        } else {
            if q.int_val > MAX_QTY_MILLI / 1_000_000 {
                return Outcome::SlotErr(E_OVERFLOW);
            }
            q.int_val * 1_000_000 + frac3 * 1_000
        };
        if single_qty > MAX_QTY_MILLI {
            return Outcome::SlotErr(E_OVERFLOW);
        }
        let total = q.pack_count * single_qty;
        if total > MAX_QTY_MILLI {
            return Outcome::SlotErr(E_OVERFLOW);
        }
        if total == 0 {
            return Outcome::SlotErr(E_NONPOSITIVE);
        }
        pack_count = q.pack_count as u32;
        unit = q.unit;
        basis = q.basis;
        qty_milli = total;
    }

    // Precedence 10: -6 claim range (0 < bp < 10000)
    let mut disc_claim_bp: i32 = 0;
    if let Some(cl) = claim {
        if cl.int_val >= 100 {
            return Outcome::SlotErr(E_DISCOUNT);
        }
        let fk = match cl.frac_digits {
            0 => 0,
            1 => cl.frac_val * 10,
            _ => cl.frac_val,
        };
        let bp = cl.int_val * 100 + fk;
        if bp == 0 || bp >= 10_000 {
            return Outcome::SlotErr(E_DISCOUNT);
        }
        disc_claim_bp = bp as i32;
    }

    // Precedence 11 & 12: -6 old <= price, -6 claim mismatch
    let mut disc_calc_bp: i32 = 0;
    if old_price.is_some() {
        if old_kop <= price_kop {
            return Outcome::SlotErr(E_DISCOUNT);
        }
        let diff = (old_kop - price_kop) as u128;
        let old128 = old_kop as u128;
        let calc = (diff * 10_000u128 + old128 / 2u128) / old128;
        disc_calc_bp = calc as i32;
        if claim.is_some() && (disc_calc_bp - disc_claim_bp).abs() > 100 {
            return Outcome::SlotErr(E_DISCOUNT);
        }
    }

    // Unit price (round half up, overflow-free by bounds)
    let unit_price_kop: i64 = if qty.is_some() {
        let numer = if basis == 3 {
            price_kop * 1_000 + qty_milli / 2
        } else {
            price_kop * 1_000_000 + qty_milli / 2
        };
        (numer / qty_milli) as i64
    } else {
        0
    };

    let mut flags: u8 = 0;
    if old_price.is_some() {
        flags |= 0x01;
    }
    if qty.is_some() {
        flags |= 0x02;
    }
    if claim.is_some() {
        flags |= 0x04;
    }

    let mut out = vec![0u8; 48];
    out[0] = 1;
    out[1] = flags;
    out[2] = unit;
    out[3] = basis;
    out[4..8].copy_from_slice(&pack_count.to_le_bytes());
    out[8..16].copy_from_slice(&(price_kop as i64).to_le_bytes());
    out[16..24].copy_from_slice(&(old_kop as i64).to_le_bytes());
    out[24..32].copy_from_slice(&qty_milli.to_le_bytes());
    out[32..40].copy_from_slice(&unit_price_kop.to_le_bytes());
    out[40..44].copy_from_slice(&disc_claim_bp.to_le_bytes());
    out[44..48].copy_from_slice(&disc_calc_bp.to_le_bytes());

    Outcome::Ok(out)
}
// END_BLOCK_EVAL
