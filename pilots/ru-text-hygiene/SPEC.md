# Pilot Specification: `ru-text-hygiene`

## Overview
Deterministic freestanding C99 (wasm32, ABI v1) UTF-8 text hygiene normalizer and mixed-script Cyrillic/Latin homoglyph detector. Validates strict RFC 3629 UTF-8, strips invisible characters before word tokenization, normalizes typography spaces/quotes/ellipsis, counts stylometry metrics, and detects mixed-script homoglyph attacks with zero false positives on pure Latin technical tokens.

## ABI Contract
- Include only `#include "slot_abi.h"`.
- Implement `static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap);` and `static void slot_reset_impl(void);`, ending with `SLOT_DEFINE()`.
- Pure, stateless, deterministic, zero floats, zero recursion, zero function pointers, zero VLAs, zero libc.
- Never modify `in`; never write `out` at indices `>= return value`.

## Normative Rules
1. **Strict RFC 3629 UTF-8 Validation:**
   - Reject overlong sequences (2-byte `< U+0080`, 3-byte `< U+0800`, 4-byte `< U+10000`), UTF-16 surrogates (`U+D800..U+DFFF`), code points `> U+10FFFF`, truncated multi-byte sequences, stray continuation bytes, and invalid lead bytes.
   - On any invalid byte sequence, return `-4` (`E_UTF8`) and emit no output.
2. **Invisible Character Stripping (BEFORE word tokenization):**
   - Strip each occurrence of the 7 invisible code points, incrementing `stripped_invisibles` by 1 per removed character and emitting 0 bytes:
     - `U+00AD` (SOFT HYPHEN)
     - `U+200B` (ZERO WIDTH SPACE)
     - `U+200C` (ZERO WIDTH NON-JOINER)
     - `U+200D` (ZERO WIDTH JOINER)
     - `U+2060` (WORD JOINER)
     - `U+2800` (BRAILLE PATTERN BLANK)
     - `U+FEFF` (BOM / ZERO WIDTH NO-BREAK SPACE)
   - Because stripping occurs before tokenization, invisibles embedded inside a word do not split that word.
3. **Space, Punctuation, and Em-Dash Normalization:**
   - Non-standard spaces -> ASCII `' '` (`0x20`), `normalized_spaces += 1` per source char:
     - `U+00A0`, `U+202F`, `U+2009`, `U+2007`.
   - Curly quotes and horizontal ellipsis (`normalized_punct += 1` per source char):
     - `U+201C`, `U+201D`, `U+201E` -> `'"'` (`0x22`)
     - `U+2018`, `U+2019`, `U+201A` -> `'\''` (`0x27`)
     - `U+2026` -> `"..."` (3 ASCII dots; increments `normalized_punct` by 1, not 3)
   - Em-dash `U+2014`: copied verbatim (UTF-8 `E2 80 94`), `em_dash_count += 1`.
   - Guillemets (`«`, `»`), emojis, digits, and all other valid Unicode scalar values: copied verbatim.
4. **Word Tokenization & Mixed-Script Homoglyph Detection (on the cleaned stream):**
   - `LETTER` = ASCII `'A'..'Z'`, `'a'..'z'`, or Cyrillic `U+0410..U+044F`, `U+0401` (`Ё`), `U+0451` (`ё`).
   - A `WORD` is a maximal contiguous run of `LETTER` characters in the cleaned stream.
   - `word_count` = total count of words.
   - Frozen confusable Latin lookalike set (19 characters):
     `A B C E H K M O P T X Y a c e o p x y`
   - A word is flagged as a homoglyph word **iff** it contains at least one Cyrillic letter **AND** at least one Latin letter from the 19-char confusable set.
   - When a word is flagged: `homoglyph_words += 1`, and `homoglyph_chars += count of those confusable Latin letters in that word`.
   - Pure Latin words (e.g. `MacBook`, `NVMe`, `CUDA`, `Rust`) and pure Cyrillic words are NEVER flagged.
   - Mixed Cyrillic + non-confusable Latin (e.g. `файлz`) is NOT flagged unless it also contains a confusable Latin letter.

## Wire Output (`32 + clean_len` bytes little-endian)
- Header (`32` bytes = `8 x u32` little-endian):
  - `[0..4]`: `clean_len`
  - `[4..8]`: `word_count`
  - `[8..12]`: `stripped_invisibles`
  - `[12..16]`: `normalized_spaces`
  - `[16..20]`: `normalized_punct`
  - `[20..24]`: `em_dash_count`
  - `[24..28]`: `homoglyph_words`
  - `[28..32]`: `homoglyph_chars`
- Payload (`[32 .. 32 + clean_len]`): cleaned UTF-8 bytes.
- Return value: `32 + clean_len` (always `<= n + 32`).
