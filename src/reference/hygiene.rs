// START_MODULE_CONTRACT
// Module: M-REFERENCE (src/reference/hygiene.rs)
// Purpose: Normative pure-Rust reference oracle for ru-text-hygiene (SPEC.md §6.2).
// Scope: Strict RFC 3629 UTF-8, invisible stripping before tokenization, space/punct normalization, mixed Cyrillic/Latin homoglyph detection, 32+clean_len LE output.
// Depends: M-ABI, M-ERROR, M-EXEC
// Links: R-PILOT-HYGIENE.wire, R-PILOT-HYGIENE.witness-traps, R-PILOT-HYGIENE.three-impl-golden, R-DIFF
// END_MODULE_CONTRACT
// START_MODULE_MAP
// eval                normative reference entry point for ru-text-hygiene
// is_confusable_latin frozen 19-char Latin lookalike set ABCEHKMOPTXYaceopxy
// END_MODULE_MAP

use crate::abi::IN_CAP;
use crate::error::ErrCode;
use crate::exec::Outcome;

pub const E_UTF8: i32 = -4;

#[inline]
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{2800}' | '\u{FEFF}'
    )
}

#[inline]
fn is_norm_space(c: char) -> bool {
    matches!(c, '\u{00A0}' | '\u{202F}' | '\u{2009}' | '\u{2007}')
}

#[inline]
fn is_cyrillic_letter(c: char) -> bool {
    matches!(c, '\u{0410}'..='\u{044F}' | '\u{0401}' | '\u{0451}')
}

#[inline]
pub fn is_confusable_latin(c: char) -> bool {
    matches!(
        c,
        'A' | 'B'
            | 'C'
            | 'E'
            | 'H'
            | 'K'
            | 'M'
            | 'O'
            | 'P'
            | 'T'
            | 'X'
            | 'Y'
            | 'a'
            | 'c'
            | 'e'
            | 'o'
            | 'p'
            | 'x'
            | 'y'
    )
}

// START_BLOCK_EVAL
// START_CONTRACT: eval
// Purpose: Validate UTF-8, strip invisibles, normalize spaces/quotes/ellipsis, detect mixed-script homoglyphs.
// Inputs: raw bytes (max 131072 B).
// Outputs: Outcome::Ok(32 + clean_len bytes) or Outcome::SlotErr(-4).
// Side effects: none.
// END_CONTRACT
pub fn eval(input: &[u8]) -> Outcome {
    if input.len() > IN_CAP as usize {
        return Outcome::HostReject(ErrCode::ErrInputTooLarge);
    }
    let Ok(text) = std::str::from_utf8(input) else {
        return Outcome::SlotErr(E_UTF8);
    };

    let mut clean = String::with_capacity(input.len());
    let mut word_count: u32 = 0;
    let mut stripped_invisibles: u32 = 0;
    let mut normalized_spaces: u32 = 0;
    let mut normalized_punct: u32 = 0;
    let mut em_dash_count: u32 = 0;
    let mut homoglyph_words: u32 = 0;
    let mut homoglyph_chars: u32 = 0;

    let mut in_word = false;
    let mut word_has_cyr = false;
    let mut word_conf_lat: u32 = 0;

    let flush_word = |in_w: &mut bool,
                      has_c: &mut bool,
                      conf_l: &mut u32,
                      wc: &mut u32,
                      hw: &mut u32,
                      hc: &mut u32| {
        if *in_w {
            *wc += 1;
            if *has_c && *conf_l > 0 {
                *hw += 1;
                *hc += *conf_l;
            }
            *in_w = false;
            *has_c = false;
            *conf_l = 0;
        }
    };

    for ch in text.chars() {
        if is_invisible(ch) {
            stripped_invisibles += 1;
            continue;
        }
        if is_norm_space(ch) {
            flush_word(
                &mut in_word,
                &mut word_has_cyr,
                &mut word_conf_lat,
                &mut word_count,
                &mut homoglyph_words,
                &mut homoglyph_chars,
            );
            clean.push(' ');
            normalized_spaces += 1;
            continue;
        }
        match ch {
            '\u{201C}' | '\u{201D}' | '\u{201E}' => {
                flush_word(
                    &mut in_word,
                    &mut word_has_cyr,
                    &mut word_conf_lat,
                    &mut word_count,
                    &mut homoglyph_words,
                    &mut homoglyph_chars,
                );
                clean.push('"');
                normalized_punct += 1;
                continue;
            }
            '\u{2018}' | '\u{2019}' | '\u{201A}' => {
                flush_word(
                    &mut in_word,
                    &mut word_has_cyr,
                    &mut word_conf_lat,
                    &mut word_count,
                    &mut homoglyph_words,
                    &mut homoglyph_chars,
                );
                clean.push('\'');
                normalized_punct += 1;
                continue;
            }
            '\u{2026}' => {
                flush_word(
                    &mut in_word,
                    &mut word_has_cyr,
                    &mut word_conf_lat,
                    &mut word_count,
                    &mut homoglyph_words,
                    &mut homoglyph_chars,
                );
                clean.push_str("...");
                normalized_punct += 1;
                continue;
            }
            '\u{2014}' => {
                flush_word(
                    &mut in_word,
                    &mut word_has_cyr,
                    &mut word_conf_lat,
                    &mut word_count,
                    &mut homoglyph_words,
                    &mut homoglyph_chars,
                );
                clean.push('\u{2014}');
                em_dash_count += 1;
                continue;
            }
            _ => {}
        }

        clean.push(ch);
        if is_cyrillic_letter(ch) {
            in_word = true;
            word_has_cyr = true;
        } else if ch.is_ascii_alphabetic() {
            in_word = true;
            if is_confusable_latin(ch) {
                word_conf_lat += 1;
            }
        } else {
            flush_word(
                &mut in_word,
                &mut word_has_cyr,
                &mut word_conf_lat,
                &mut word_count,
                &mut homoglyph_words,
                &mut homoglyph_chars,
            );
        }
    }

    flush_word(
        &mut in_word,
        &mut word_has_cyr,
        &mut word_conf_lat,
        &mut word_count,
        &mut homoglyph_words,
        &mut homoglyph_chars,
    );

    let clean_bytes = clean.as_bytes();
    let clean_len = clean_bytes.len() as u32;
    let mut out = Vec::with_capacity(32 + clean_bytes.len());
    out.extend_from_slice(&clean_len.to_le_bytes());
    out.extend_from_slice(&word_count.to_le_bytes());
    out.extend_from_slice(&stripped_invisibles.to_le_bytes());
    out.extend_from_slice(&normalized_spaces.to_le_bytes());
    out.extend_from_slice(&normalized_punct.to_le_bytes());
    out.extend_from_slice(&em_dash_count.to_le_bytes());
    out.extend_from_slice(&homoglyph_words.to_le_bytes());
    out.extend_from_slice(&homoglyph_chars.to_le_bytes());
    out.extend_from_slice(clean_bytes);

    Outcome::Ok(out)
}
// END_BLOCK_EVAL
