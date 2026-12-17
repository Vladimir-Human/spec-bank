# Pilot Specification: `ru-unit-shrinkflation`

## Overview
Deterministic freestanding C99 (wasm32, ABI v1) product-title unit-quantity and shrinkflation extractor mirroring `compare-connector`'s `unit_price.py`. Validates input size (`<= 65536` bytes) and strict RFC 3629 UTF-8, strips 28 invisible/bidi format characters, extracts unambiguous canonical package quantities across `kg`, `l`, and `pcs` (including 40 RU/EN/pack units, 29 pack containers, and 3 multipack syntaxes), enforces all 7 marketplace false-positive guards, collapses equivalent repeats, omits ambiguous same-family contradictions, and emits exact Unicode scalar span offsets (`start_cp`, `end_cp`) for `strip_quantity_tokens`.

## ABI Contract
- Include only `#include "slot_abi.h"` as the first non-blank line.
- Implement `static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap);` and `static void slot_reset_impl(void);`, ending with standalone `SLOT_DEFINE()`.
- Pure, stateless, deterministic, zero floats, zero recursion, zero function pointers, zero VLAs, zero libc, zero `memory.grow`.
- Never modify `in`; never write `out` at indices `>= return value`.

## Error Codes
1. `-5` (`E_IN_LEN`): `n > 65536` (checked BEFORE UTF-8 decoding).
2. `-4` (`E_UTF8`): invalid RFC 3629 UTF-8 byte sequence (overlong encodings, UTF-16 surrogates `U+D800..U+DFFF`, code points `> U+10FFFF`, truncated sequences, stray continuation bytes).
3. `-2` (`E_OVERFLOW`): computed `total_micro` exceeds `UINT64_MAX` OR validated span count exceeds `512`.

## Normative Rules
1. **Invisible/Bidi Stripping:**
   - Remove all occurrences of the 28 format code points: `U+00AD`, `U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+206F`, `U+FEFF`.
   - Record the count in `invisibles_stripped` and set `flags |= 0x80` iff `invisibles_stripped > 0`.
   - All subsequent scanning and `(start_cp, end_cp)` offsets operate on the cleaned Unicode scalar sequence (`cleaned_cp_len`).
   - Callers passing non-ASCII text MUST execute in exact order: `strip 28 invisibles -> NFKC -> UTF-8 -> slot_eval` (matching `unit_price._clean_text`, e.g. `'A\u200B\u030A'` strips `U+200B` before NFKC composes `'Å'`).
2. **Units (40 entries) & Pack Containers (29 entries):**
   - `kg` (family `1`, scale `1`): `кг`, `килограмм`, `килограмма`, `килограммов`, `kg`.
   - `g` (family `1`, scale `0.001`): `г`, `гр`, `грамм`, `грамма`, `граммов`, `g`, `gr`, `gram`, `grams`.
   - `l` (family `2`, scale `1`): `л`, `литр`, `литра`, `литров`, `l`.
   - `ml` (family `2`, scale `0.001`): `мл`, `ml`.
   - `pcs` (family `3`, scale `1`): `шт`, `штук`, `штуки`, `штука`, `pcs`, `pc`, `таб`, `табл`, `таблеток`, `таблетки`, `таблетка`, `капс`, `капсул`, `капсулы`, `капсула`, `рул`, `рулон`, `рулона`, `рулонов`.
   - Pack containers (case-insensitive ASCII+Cyrillic): `шт`, `уп`, `упак`, `упаковок`, `упаковки`, `упаковка`, `пач`, `пачек`, `пачки`, `пачка`, `пакет`, `пакетик`, `пакетиков`, `пакетики`, `пакетика`, `пакетов`, `пакета`, `бут`, `бутылок`, `бутылки`, `бутылка`, `бан`, `банок`, `банки`, `банка`, `рул`, `рулон`, `рулонов`, `рулона`.
3. **4-Pass Extraction Order:**
   - Pass 1 (count-first multipack): `(?<![EDGE]) count (?:\s{0,4}PACK\.?)? \s{0,4}[x×х*]\s{0,4} num gap unit dot? (?![EDGE])`
   - Pass 2 (`по` multipack): `(?<![EDGE]) count (?:\s{0,4}PACK\.?)? \s{1,4}по\s{1,4} num gap unit dot? (?![EDGE])`
   - Pass 3 (unit-first multipack): `(?<![EDGE]) num gap unit dot? \s{0,4}[x×х*]\s{0,4} count (?:\s{0,4}PACK\.?)? (?![EDGE])`
   - Pass 4 (single quantity): `(?<![EDGE]) num gap unit dot? (?![EDGE])`
   - `count` must be `1..=1000`; `num` matches `[0-9]{1,12}(?:[.,][0-9]{1,6})?` with strictly positive value.
   - Each validated match in Passes 1–3 blanks its span `[start_cp, end_cp)` to `' '` before the next pass runs.
   - Within a pass, scanning advances to `match_end` after each regex match (matching `re.finditer`).
4. **All 7 False-Positive Guards** (evaluated against `before = cleaned[max(0, start-64):start]` and `after = cleaned[end:end+48]`):
   1. Range before: `[0-9]\s*[-–—]\s*\Z` in `before` (e.g. `0-18 кг`, `11-16 кг`).
   2. Capacity before: `до|от|макс(?:имальн\w*)?|нагрузк\w*|выдержива\w*|загрузк\w*|грузопод[ъь][её]мност\w*|весом\s+до` + `\s+\Z` in `before` (e.g. `загрузка до 7 кг`).
   3. Range after: `\A\s*[-–—]\s*NUM\s*UNIT(?![EDGE])` in `after`.
   4. Compound denominator after: `\A\s*/\s*(?:[A-Za-zА-Яа-яЁё]|NUM\s*(?:ч(?:ас\w*)?|мин\w*|сек\w*|сут\w*|дн\w*|км|м[23]?|см[23]?)(?![EDGE]))` in `after` (e.g. `80 г/м2`, `300 мл/ч`, `20 г/мин`, `50 л/мин`).
   5. Horsepower: single Cyrillic `л` with trailing `.` (inside match or at `after[0]`) followed by `\.?\s*с(?:\.|(?![EDGE]))` (e.g. `3.5 л.с.`, `7 л. с.`, while keeping `1 л с крышкой`).
   6. Attached Latin `g`/`G` and `PC`: attached `g`/`G` in tech-spec set `{2,3,4,5,6,2.4,5.8,8,12,16,24,32,48,64,96,128,256,512}`, attached uppercase `G` when text contains any lowercase letter or integer `<=9` digits `>= 2000` (e.g. `5G`, `5600G`, `8500G`, while keeping `LAVAZZA 1000G`), and attached uppercase `PC` (`6PC+8EC`).
   7. Years: 4-digit integer `1950..=2099` with single Cyrillic `г` (except bare `2000 г` without `.` and without `\.?\s*в\.?(?![EDGE])`; blocks `2025 г.`, `2000 г.в.`, keeps `2000 г`).
5. **Fixed-Point Micro-Unit Arithmetic & Family Resolution:**
   - Values are computed in exact integer micro-units (`1e-6` of canonical unit `kg`/`l`/`pcs`).
   - Milli-scale units (`g`, `ml`) divide by `1000` with round-half-to-even; values rounding to `0` are skipped.
   - Within each family (`kg`, `l`, `pcs`), subsequent values are compared to the first seen value `first` using overflow-free tolerance `|v - first| <= 1 || |v - first| * 1000 <= max(v, first)` (mirroring `rel_tol=1e-3, abs_tol=1e-6`).
   - If all values in a family agree, the family resolves to `first` (`HAS_*`); if any disagrees, the family is marked ambiguous (`AMBIG_*`) and its resolved `*_micro` is `0`.
   - All validated match spans (including ambiguous families) are preserved in pass order for `strip_quantity_tokens`.

## Wire Output (`48 + span_count * 8` bytes little-endian)
- Header (`48` bytes, `struct.Struct("<BBBBHHIIQQQQ")`):
  - `[0]` (`u8`): `ver` (`== 1`)
  - `[1]` (`u8`): `flags` (`0x01=HAS_KG`, `0x02=HAS_L`, `0x04=HAS_PCS`, `0x08=AMBIG_KG`, `0x10=AMBIG_L`, `0x20=AMBIG_PCS`, `0x40=HAS_MULTIPACK`, `0x80=HAD_INVISIBLES`)
  - `[2]` (`u8`): `primary_family` (`0=none, 1=kg, 2=l, 3=pcs`, priority `kg > l > pcs`)
  - `[3]` (`u8`): `family_order` (2-bit packed first-seen resolved family order in bits `0..5`, bits `6..7 == 0`)
  - `[4..6]` (`u16`): `span_count` (`0..=512`)
  - `[6..8]` (`u16`): `reserved` (`== 0`)
  - `[8..12]` (`u32`): `cleaned_cp_len`
  - `[12..16]` (`u32`): `invisibles_stripped`
  - `[16..24]` (`u64`): `kg_micro` (`0` iff `!(flags & 0x01)`)
  - `[24..32]` (`u64`): `l_micro` (`0` iff `!(flags & 0x02)`)
  - `[32..40]` (`u64`): `pcs_micro` (`0` iff `!(flags & 0x04)`)
  - `[40..48]` (`u64`): `primary_qty_micro` (`0` iff `primary_family == 0`)
- Tail (`span_count * 8` bytes, each span `<II`):
  - `[48 + i*8 .. 48 + i*8 + 4]` (`u32`): `start_cp`
  - `[48 + i*8 + 4 .. 48 + i*8 + 8]` (`u32`): `end_cp` (`0 <= start_cp < end_cp <= cleaned_cp_len`)
