#include "slot_abi.h"

/* ru-text-hygiene: freestanding C99 wasm32 slot (ABI v1) */

#define HYG_E_UTF8 (-4)

static void slot_reset_impl(void) {
    /* Pure and stateless: no persistent mutable state. */
}

static bool utf8_next(const u8 *s, u32 n, u32 pos, u32 *cp_out, u32 *len_out) {
    u8 b0, b1, b2, b3;
    if (pos >= n) return false;
    b0 = s[pos];
    if (b0 < 0x80u) {
        *cp_out = (u32)b0;
        *len_out = 1u;
        return true;
    }
    if (b0 >= 0xC2u && b0 <= 0xDFu) {
        if (pos + 2u > n) return false;
        b1 = s[pos + 1u];
        if ((b1 & 0xC0u) != 0x80u) return false;
        *cp_out = (((u32)(b0 & 0x1Fu)) << 6) | (u32)(b1 & 0x3Fu);
        *len_out = 2u;
        return true;
    }
    if (b0 >= 0xE0u && b0 <= 0xEFu) {
        if (pos + 3u > n) return false;
        b1 = s[pos + 1u];
        b2 = s[pos + 2u];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return false;
        if (b0 == 0xE0u && b1 < 0xA0u) return false;
        if (b0 == 0xEDu && b1 > 0x9Fu) return false;
        *cp_out = (((u32)(b0 & 0x0Fu)) << 12) | (((u32)(b1 & 0x3Fu)) << 6) | (u32)(b2 & 0x3Fu);
        *len_out = 3u;
        return true;
    }
    if (b0 >= 0xF0u && b0 <= 0xF4u) {
        if (pos + 4u > n) return false;
        b1 = s[pos + 1u];
        b2 = s[pos + 2u];
        b3 = s[pos + 3u];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return false;
        if (b0 == 0xF0u && b1 < 0x90u) return false;
        if (b0 == 0xF4u && b1 > 0x8Fu) return false;
        *cp_out = (((u32)(b0 & 0x07u)) << 18) | (((u32)(b1 & 0x3Fu)) << 12) |
                  (((u32)(b2 & 0x3Fu)) << 6) | (u32)(b3 & 0x3Fu);
        *len_out = 4u;
        return true;
    }
    return false;
}

static bool is_invisible(u32 cp) {
    return cp == 0x00ADu || cp == 0x200Bu || cp == 0x200Cu || cp == 0x200Du ||
           cp == 0x2060u || cp == 0x2800u || cp == 0xFEFFu;
}

static bool is_norm_space(u32 cp) {
    return cp == 0x00A0u || cp == 0x202Fu || cp == 0x2009u || cp == 0x2007u;
}

static bool is_cyrillic(u32 cp) {
    return (cp >= 0x0410u && cp <= 0x044Fu) || cp == 0x0401u || cp == 0x0451u;
}

static bool is_ascii_alpha(u32 cp) {
    return (cp >= (u32)'A' && cp <= (u32)'Z') || (cp >= (u32)'a' && cp <= (u32)'z');
}

static bool is_confusable_latin(u32 cp) {
    switch (cp) {
        case 'A': case 'B': case 'C': case 'E': case 'H': case 'K':
        case 'M': case 'O': case 'P': case 'T': case 'X': case 'Y':
        case 'a': case 'c': case 'e': case 'o': case 'p': case 'x': case 'y':
            return true;
        default:
            return false;
    }
}

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    u32 pos = 0u;
    u32 cp = 0u;
    u32 clen = 0u;
    u32 out_len = 0u;

    u32 word_count = 0u;
    u32 stripped_invisibles = 0u;
    u32 normalized_spaces = 0u;
    u32 normalized_punct = 0u;
    u32 em_dash_count = 0u;
    u32 homoglyph_words = 0u;
    u32 homoglyph_chars = 0u;

    bool in_word = false;
    bool word_has_cyr = false;
    u32 word_conf_lat = 0u;

    if (cap < 32u || n > cap - 32u) return SLOT_E_OUT_CAP;

    /* Pass 1: strict RFC 3629 UTF-8 validation (never writes OUT on error). */
    while (pos < n) {
        if (!utf8_next(in, n, pos, &cp, &clen)) return HYG_E_UTF8;
        pos += clen;
    }

    /* Pass 2: strip invisibles, normalize spaces/punct, tokenize cleaned stream. */
    pos = 0u;
    while (pos < n) {
        utf8_next(in, n, pos, &cp, &clen);

        if (is_invisible(cp)) {
            stripped_invisibles++;
            pos += clen;
            continue;
        }

        if (is_norm_space(cp)) {
            if (in_word) {
                word_count++;
                if (word_has_cyr && word_conf_lat > 0u) {
                    homoglyph_words++;
                    homoglyph_chars += word_conf_lat;
                }
                in_word = false;
                word_has_cyr = false;
                word_conf_lat = 0u;
            }
            out[32u + out_len++] = (u8)' ';
            normalized_spaces++;
            pos += clen;
            continue;
        }

        if (cp == 0x201Cu || cp == 0x201Du || cp == 0x201Eu) {
            if (in_word) {
                word_count++;
                if (word_has_cyr && word_conf_lat > 0u) {
                    homoglyph_words++;
                    homoglyph_chars += word_conf_lat;
                }
                in_word = false;
                word_has_cyr = false;
                word_conf_lat = 0u;
            }
            out[32u + out_len++] = (u8)'"';
            normalized_punct++;
            pos += clen;
            continue;
        }

        if (cp == 0x2018u || cp == 0x2019u || cp == 0x201Au) {
            if (in_word) {
                word_count++;
                if (word_has_cyr && word_conf_lat > 0u) {
                    homoglyph_words++;
                    homoglyph_chars += word_conf_lat;
                }
                in_word = false;
                word_has_cyr = false;
                word_conf_lat = 0u;
            }
            out[32u + out_len++] = (u8)'\'';
            normalized_punct++;
            pos += clen;
            continue;
        }

        if (cp == 0x2026u) {
            if (in_word) {
                word_count++;
                if (word_has_cyr && word_conf_lat > 0u) {
                    homoglyph_words++;
                    homoglyph_chars += word_conf_lat;
                }
                in_word = false;
                word_has_cyr = false;
                word_conf_lat = 0u;
            }
            out[32u + out_len++] = (u8)'.';
            out[32u + out_len++] = (u8)'.';
            out[32u + out_len++] = (u8)'.';
            normalized_punct++;
            pos += clen;
            continue;
        }

        if (cp == 0x2014u) {
            if (in_word) {
                word_count++;
                if (word_has_cyr && word_conf_lat > 0u) {
                    homoglyph_words++;
                    homoglyph_chars += word_conf_lat;
                }
                in_word = false;
                word_has_cyr = false;
                word_conf_lat = 0u;
            }
            out[32u + out_len++] = in[pos];
            out[32u + out_len++] = in[pos + 1u];
            out[32u + out_len++] = in[pos + 2u];
            em_dash_count++;
            pos += clen;
            continue;
        }

        /* Copy verbatim */
        {
            u32 k;
            for (k = 0u; k < clen; k++) {
                out[32u + out_len++] = in[pos + k];
            }
        }

        if (is_cyrillic(cp)) {
            in_word = true;
            word_has_cyr = true;
        } else if (is_ascii_alpha(cp)) {
            in_word = true;
            if (is_confusable_latin(cp)) {
                word_conf_lat++;
            }
        } else {
            if (in_word) {
                word_count++;
                if (word_has_cyr && word_conf_lat > 0u) {
                    homoglyph_words++;
                    homoglyph_chars += word_conf_lat;
                }
                in_word = false;
                word_has_cyr = false;
                word_conf_lat = 0u;
            }
        }

        pos += clen;
    }

    if (in_word) {
        word_count++;
        if (word_has_cyr && word_conf_lat > 0u) {
            homoglyph_words++;
            homoglyph_chars += word_conf_lat;
        }
    }

    sb_put_le32(out + 0, out_len);
    sb_put_le32(out + 4, word_count);
    sb_put_le32(out + 8, stripped_invisibles);
    sb_put_le32(out + 12, normalized_spaces);
    sb_put_le32(out + 16, normalized_punct);
    sb_put_le32(out + 20, em_dash_count);
    sb_put_le32(out + 24, homoglyph_words);
    sb_put_le32(out + 28, homoglyph_chars);
    return (i32)(32u + out_len);
}

SLOT_DEFINE()
