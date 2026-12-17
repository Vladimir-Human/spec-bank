# Pilot Specification: `ru-price-normalizer`

## Overview
Deterministic freestanding C99 (wasm32, ABI v1) parser and normalizer for Russian retail price tags. Converts a UTF-8 price tag string (up to 4096 bytes) into a fixed 48-byte little-endian binary record, or returns a negative error code (`-1..-7`).

## ABI Contract
- Include only `#include "slot_abi.h"`.
- Implement `static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap);` and `static void slot_reset_impl(void);`, ending with `SLOT_DEFINE()`.
- Pure, stateless, deterministic, zero floats, zero recursion, zero function pointers, zero VLAs, zero libc.
- Never modify `in`; never write `out` at indices `>= return value`.

## Normative Grammar & Rules
1. **Length & UTF-8:**
   - If `n > 4096`, return `-5` (`E_TOO_LONG`) immediately (before scanning bytes).
   - Validate strict RFC 3629 UTF-8 over all `n` bytes (reject overlong encodings, UTF-16 surrogates `U+D800..U+DFFF`, code points `> U+10FFFF`, truncated multi-byte sequences, stray continuation bytes, invalid lead bytes). On any failure, return `-4` (`E_UTF8`).
2. **Character Classes:**
   - `SP` = `{U+0020, U+0009, U+00A0, U+202F, U+2009, U+2007}`.
   - `D` = ASCII digits `'0'..'9'`.
   - `LETTER` = ASCII `'A'..'Z'`, `'a'..'z'`, Cyrillic `U+0410..U+044F`, `U+0401` (`Ё`), `U+0451` (`ё`).
   - Case-folding (keyword matching only): ASCII `A..Z -> a..z`, Cyrillic `А..Я -> а..я`, `Ё -> ё`.
   - `SIGN` = `'-'` (`U+002D`) or `'−'` (`U+2212`) immediately before a `NUM` (no whitespace between `SIGN` and `NUM`).
   - Multiplication separator: `'x'`/`'X'` (`U+0078`/`U+0058`), Cyrillic `'х'`/`'Х'` (`U+0445`/`U+0425`), or `'×'` (`U+00D7`).
3. **NUM Lexing (longest match, left to right):**
   - Integer part: either `D{1,3}(SP D{3})+` (each group is a single `SP` followed by exactly 3 digits not followed by a 4th digit) or `D+`.
   - If the integer part has `> 15` digits, return `-2` (`E_OVERFLOW`) immediately as a lexing error.
   - Optional fractional part: `','` or `'.'` immediately followed by `1+` digits (a `','`/`'.'` not followed by a digit is ordinary punctuation).
4. **AMOUNT:**
   - `NUM`, `SP*`, then currency suffix: `'₽'` (`U+20BD`), or case-folded `'руб.'`, or case-folded `'руб'` (followed by end or non-`LETTER`), or case-folded `'р.'`.
   - Fraction digits on an AMOUNT: `0` -> `0` kopecks, `1` -> `digit * 10` (e.g. `349,5` = `34950` kopecks), `2` -> exact `00..99`, `>= 3` -> return `-7` (`E_BAD_DECIMAL`) immediately as a lexing error.
   - First `AMOUNT` = current price (`price_kop`), second `AMOUNT` = old price (`old_kop`), third and later amounts are ignored (after checking their lexing errors).
   - No `AMOUNT` found -> `-1` (`E_NO_PRICE`).
   - `SIGN` immediately before price or old price -> `-3` (`E_NONPOSITIVE`).
5. **QTY:**
   - First `[NUM SP* (x|х|×) SP*] NUM SP* UNIT` where neither `NUM` is part of an `AMOUNT`, the optional pack `NUM` has `0` fraction digits, the quantity `NUM` has `<= 3` fraction digits, and case-folded `UNIT` is in `{"г", "гр", "кг", "мл", "л", "шт"}` (longest match: `"гр"` before `"г"`) followed by end or non-`LETTER` (including `'.'`).
   - Scaling to milli-units (`qty_milli`):
     - `г`, `гр`: `unit=1 (g)`, `basis=1 (per_kg)`, scale `1000` (mg)
     - `кг`: `unit=1 (g)`, `basis=1 (per_kg)`, scale `1_000_000` (mg)
     - `мл`: `unit=2 (ml)`, `basis=2 (per_l)`, scale `1000` (uL)
     - `л`: `unit=2 (ml)`, `basis=2 (per_l)`, scale `1_000_000` (uL)
     - `шт`: `unit=3 (pcs)`, `basis=3 (per_pcs)`, scale `1000` (milli-pcs)
   - Pack count `N` defaults to `1`; must satisfy `1 <= N <= 1000` else `-2`.
   - `qty_milli = N * value_milli` (checked against overflow and `> 10^12` -> `-2`).
   - `SIGN` on pack count or quantity value -> `-3`; `qty_milli == 0` -> `-3`.
6. **CLAIM:**
   - First `optional SIGN, NUM (<= 2 fraction digits), '%'` (no whitespace before `'%'`, `NUM` not part of `AMOUNT`).
   - `disc_claim_bp = int_val * 100 + frac_bp` (where 1 frac digit multiplies by 10, 2 frac digits exact). Must satisfy `0 < disc_claim_bp < 10000`, else `-6` (`E_DISCOUNT`).
7. **Bounds & Discount Validation:**
   - `price_kop == 0` -> `-3`; `price_kop > 10^10` -> `-2`; if old price present and `old_kop > 10^10` -> `-2`.
   - If old price present: `old_kop <= price_kop` -> `-6` (`E_DISCOUNT`).
   - `disc_calc_bp = floor(((old_kop - price_kop) * 10000 + old_kop / 2) / old_kop)` (computed overflow-free via 2-limb / 128-bit arithmetic).
   - If both old price and claim are present and `|disc_calc_bp - disc_claim_bp| > 100` -> `-6`.
8. **Error Precedence (first match wins):**
   1. `-5` too long (`n > 4096`)
   2. `-4` invalid UTF-8
   3. Lexing errors in input order (`> 15` integer digits -> `-2`; `>= 3` decimal digits on an `AMOUNT` -> `-7`)
   4. `-1` no price
   5. `-3` `SIGN` on price, old price, or `QTY` (pack or value)
   6. `-3` `price_kop == 0`
   7. `-2` `price_kop > 10^10` (or `old_kop > 10^10`)
   8. `-2` pack count outside `1..1000` or `qty_milli > 10^12`
   9. `-3` `qty_milli == 0`
   10. `-6` claim outside `1..9999` bp
   11. `-6` `old_kop <= price_kop`
   12. `-6` `|disc_calc_bp - disc_claim_bp| > 100`
9. **Unit Price Calculation (overflow-free `u64`, round half up):**
   - If no `QTY`: `unit_price_kop = 0`.
   - If `basis` is `per_kg` (1) or `per_l` (2): `(price_kop * 1_000_000 + qty_milli / 2) / qty_milli`.
   - If `basis` is `per_pcs` (3): `(price_kop * 1_000 + qty_milli / 2) / qty_milli`.

## Wire Output (48 bytes little-endian, return `48`)
| Offset | Type | Field | Notes |
|---|---|---|---|
| 0 | `u8` | `ver` | Always `1` |
| 1 | `u8` | `flags` | `b0=has_old`, `b1=has_qty`, `b2=has_claim`; upper 5 bits `0` |
| 2 | `u8` | `unit` | `0=none`, `1=g`, `2=ml`, `3=pcs` |
| 3 | `u8` | `basis` | `0=none`, `1=per_kg`, `2=per_l`, `3=per_pcs` |
| 4 | `u32` | `pack_count` | `1` when no `QTY` |
| 8 | `i64` | `price_kop` | Current price in kopecks |
| 16 | `i64` | `old_kop` | Old price in kopecks (`0` if absent) |
| 24 | `u64` | `qty_milli` | Quantity in mg / uL / milli-pcs (`0` if absent) |
| 32 | `i64` | `unit_price_kop` | Rounded kopecks per kg / L / pc (`0` if absent) |
| 40 | `i32` | `disc_claim_bp` | Claimed discount in basis points (`0` if absent) |
| 44 | `i32` | `disc_calc_bp` | Calculated discount in basis points (`0` if absent) |

## Worked Example
Input: `"Сыр 2\u202F450,75 ₽ / 750 г (было 3 000 ₽)"`
- `price_kop = 245075`, `old_kop = 300000`, `qty_milli = 750000`, `unit = 1`, `basis = 1`, `pack_count = 1`
- `unit_price_kop = (245075 * 1000000 + 375000) / 750000 = 326767`
- `disc_calc_bp = (54925 * 10000 + 150000) / 300000 = 1831`
