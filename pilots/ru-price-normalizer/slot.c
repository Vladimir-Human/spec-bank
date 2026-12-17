#include "slot_abi.h"

/* ru-price-normalizer: freestanding C99 wasm32 slot (ABI v1) */

#define PR_MAX_IN        4096u
#define PR_MAX_PRICE_KOP 10000000000ull
#define PR_MAX_QTY_MILLI 1000000000000ull
#define PR_MAX_PACK      1000ull

#define PR_E_NO_PRICE    (-1)
#define PR_E_OVERFLOW    (-2)
#define PR_E_NONPOSITIVE (-3)
#define PR_E_UTF8        (-4)
#define PR_E_TOO_LONG    (-5)
#define PR_E_DISCOUNT    (-6)
#define PR_E_BAD_DECIMAL (-7)

typedef struct {
    bool sign;
    u64 int_val;
    u64 frac_val;
    u32 frac_digits;
    u32 start;
    u32 end;
} pr_num_t;

typedef struct {
    bool present;
    bool pack_sign;
    u64 pack_count;
    bool val_sign;
    u64 int_val;
    u64 frac_val;
    u32 frac_digits;
    u8 unit;
    u8 basis;
    u64 scale;
} pr_qty_t;

static void slot_reset_impl(void) {
    /* Pure and stateless: no persistent mutable state. */
}

static bool utf8_next_valid(const u8 *s, u32 n, u32 pos, u32 *cp_out, u32 *next_out) {
    u8 b0, b1, b2, b3;
    if (pos >= n) return false;
    b0 = s[pos];
    if (b0 < 0x80u) {
        *cp_out = (u32)b0;
        *next_out = pos + 1u;
        return true;
    }
    if (b0 >= 0xC2u && b0 <= 0xDFu) {
        if (pos + 2u > n) return false;
        b1 = s[pos + 1u];
        if ((b1 & 0xC0u) != 0x80u) return false;
        *cp_out = (((u32)(b0 & 0x1Fu)) << 6) | (u32)(b1 & 0x3Fu);
        *next_out = pos + 2u;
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
        *next_out = pos + 3u;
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
        *next_out = pos + 4u;
        return true;
    }
    return false;
}

static bool validate_utf8(const u8 *s, u32 n) {
    u32 pos = 0u;
    u32 cp = 0u;
    u32 next = 0u;
    while (pos < n) {
        if (!utf8_next_valid(s, n, pos, &cp, &next)) return false;
        pos = next;
    }
    return true;
}

static bool is_digit_byte(u8 b) {
    return b >= (u8)'0' && b <= (u8)'9';
}

static bool is_sp_cp(u32 cp) {
    return cp == 0x0020u || cp == 0x0009u || cp == 0x00A0u ||
           cp == 0x202Fu || cp == 0x2009u || cp == 0x2007u;
}

static bool is_letter_cp(u32 cp) {
    return (cp >= (u32)'A' && cp <= (u32)'Z') ||
           (cp >= (u32)'a' && cp <= (u32)'z') ||
           (cp >= 0x0410u && cp <= 0x044Fu) ||
           cp == 0x0401u || cp == 0x0451u;
}

static u32 fold_cp(u32 cp) {
    if (cp >= (u32)'A' && cp <= (u32)'Z') return cp + 32u;
    if (cp >= 0x0410u && cp <= 0x042Fu) return cp + 0x20u;
    if (cp == 0x0401u) return 0x0451u;
    return cp;
}

static bool is_mul_sep_cp(u32 cp) {
    u32 f = fold_cp(cp);
    return f == (u32)'x' || f == 0x0445u || f == 0x00D7u;
}

static bool has_sign_before(const u8 *s, u32 pos) {
    if (pos >= 1u && s[pos - 1u] == (u8)'-') return true;
    if (pos >= 3u && s[pos - 3u] == 0xE2u && s[pos - 2u] == 0x88u && s[pos - 1u] == 0x92u) {
        return true;
    }
    return false;
}

static bool is_pack_adjacent(const u8 *s, u32 sep_end, u32 num_start, bool num_sign) {
    if (!num_sign) return sep_end == num_start;
    if (sep_end + 1u == num_start && s[sep_end] == (u8)'-') return true;
    if (sep_end + 3u == num_start && s[sep_end] == 0xE2u &&
        s[sep_end + 1u] == 0x88u && s[sep_end + 2u] == 0x92u) {
        return true;
    }
    return false;
}

static u32 skip_sp(const u8 *s, u32 n, u32 pos) {
    u32 cp = 0u;
    u32 next = 0u;
    while (pos < n) {
        if (!utf8_next_valid(s, n, pos, &cp, &next)) break;
        if (!is_sp_cp(cp)) break;
        pos = next;
    }
    return pos;
}

static bool is_letter_at(const u8 *s, u32 n, u32 pos) {
    u32 cp = 0u;
    u32 next = 0u;
    if (pos >= n) return false;
    if (!utf8_next_valid(s, n, pos, &cp, &next)) return false;
    return is_letter_cp(cp);
}

static i32 parse_num(const u8 *s, u32 n, u32 pos, pr_num_t *out) {
    u32 cur = pos;
    u32 k = 0u;
    u32 int_digits = 0u;
    u64 int_val = 0ull;
    u64 frac_val = 0ull;
    u32 frac_digits = 0u;

    out->sign = has_sign_before(s, pos);
    out->start = pos;

    while (cur < n && is_digit_byte(s[cur])) {
        k++;
        if (k <= 15u) {
            int_val = int_val * 10ull + (u64)(s[cur] - (u8)'0');
        }
        cur++;
    }
    int_digits = k;

    if (k <= 3u) {
        while (cur < n) {
            u32 sp_cp = 0u;
            u32 sp_next = 0u;
            if (!utf8_next_valid(s, n, cur, &sp_cp, &sp_next)) break;
            if (!is_sp_cp(sp_cp)) break;
            if (sp_next + 3u > n) break;
            if (!is_digit_byte(s[sp_next]) ||
                !is_digit_byte(s[sp_next + 1u]) ||
                !is_digit_byte(s[sp_next + 2u])) {
                break;
            }
            if (sp_next + 3u < n && is_digit_byte(s[sp_next + 3u])) break;

            int_digits += 3u;
            if (int_digits <= 15u) {
                u64 d1 = (u64)(s[sp_next] - (u8)'0');
                u64 d2 = (u64)(s[sp_next + 1u] - (u8)'0');
                u64 d3 = (u64)(s[sp_next + 2u] - (u8)'0');
                int_val = int_val * 1000ull + d1 * 100ull + d2 * 10ull + d3;
            }
            cur = sp_next + 3u;
        }
    }

    if (int_digits > 15u) {
        return PR_E_OVERFLOW;
    }

    if (cur + 1u < n && (s[cur] == (u8)',' || s[cur] == (u8)'.') && is_digit_byte(s[cur + 1u])) {
        cur++;
        while (cur < n && is_digit_byte(s[cur])) {
            if (frac_digits < 3u) {
                frac_val = frac_val * 10ull + (u64)(s[cur] - (u8)'0');
            }
            frac_digits++;
            cur++;
        }
    }

    out->int_val = int_val;
    out->frac_val = frac_val;
    out->frac_digits = frac_digits;
    out->end = cur;
    return 0;
}

static bool match_currency(const u8 *s, u32 n, u32 pos, u32 *end_out) {
    u32 cp0 = 0u, p1 = 0u;
    u32 cp1 = 0u, p2 = 0u;
    u32 cp2 = 0u, p3 = 0u;
    if (pos >= n || !utf8_next_valid(s, n, pos, &cp0, &p1)) return false;

    if (cp0 == 0x20BDu) {
        *end_out = p1;
        return true;
    }
    if (fold_cp(cp0) == 0x0440u) {
        /* Try 'руб'[.] first, then 'р.' */
        if (p1 < n && utf8_next_valid(s, n, p1, &cp1, &p2)) {
            if (fold_cp(cp1) == 0x0443u && p2 < n && utf8_next_valid(s, n, p2, &cp2, &p3)) {
                if (fold_cp(cp2) == 0x0431u) {
                    if (p3 < n && s[p3] == (u8)'.') {
                        *end_out = p3 + 1u;
                        return true;
                    }
                    if (!is_letter_at(s, n, p3)) {
                        *end_out = p3;
                        return true;
                    }
                }
            }
            if (cp1 == (u32)'.') {
                *end_out = p2;
                return true;
            }
        }
    }
    return false;
}

static bool match_unit(const u8 *s, u32 n, u32 pos, u32 *end_out, u8 *unit_out, u8 *basis_out, u64 *scale_out) {
    u32 cp0 = 0u, p1 = 0u;
    u32 cp1 = 0u, p2 = 0u;
    u32 f0, f1;
    if (pos >= n || !utf8_next_valid(s, n, pos, &cp0, &p1)) return false;
    f0 = fold_cp(cp0);

    if (p1 < n && utf8_next_valid(s, n, p1, &cp1, &p2)) {
        f1 = fold_cp(cp1);
        if (!is_letter_at(s, n, p2)) {
            if (f0 == 0x0433u && f1 == 0x0440u) {
                *end_out = p2; *unit_out = 1u; *basis_out = 1u; *scale_out = 1000ull;
                return true;
            }
            if (f0 == 0x043Au && f1 == 0x0433u) {
                *end_out = p2; *unit_out = 1u; *basis_out = 1u; *scale_out = 1000000ull;
                return true;
            }
            if (f0 == 0x043Cu && f1 == 0x043Bu) {
                *end_out = p2; *unit_out = 2u; *basis_out = 2u; *scale_out = 1000ull;
                return true;
            }
            if (f0 == 0x0448u && f1 == 0x0442u) {
                *end_out = p2; *unit_out = 3u; *basis_out = 3u; *scale_out = 1000ull;
                return true;
            }
        }
    }

    if (!is_letter_at(s, n, p1)) {
        if (f0 == 0x0433u) {
            *end_out = p1; *unit_out = 1u; *basis_out = 1u; *scale_out = 1000ull;
            return true;
        }
        if (f0 == 0x043Bu) {
            *end_out = p1; *unit_out = 2u; *basis_out = 2u; *scale_out = 1000000ull;
            return true;
        }
    }
    return false;
}

static u64 amount_to_kop(const pr_num_t *num) {
    u64 fk = 0ull;
    if (num->frac_digits == 1u) fk = num->frac_val * 10ull;
    else if (num->frac_digits >= 2u) fk = num->frac_val;
    return num->int_val * 100ull + fk;
}

/* Exact 2-limb 128-bit product a * b (no __int128 / __multi3 libcall). */
static void mul_u64_u32(u64 a, u32 b, u64 *hi_out, u64 *lo_out) {
    u64 a_lo = a & 0xFFFFFFFFull;
    u64 a_hi = a >> 32;
    u64 p0 = a_lo * (u64)b;
    u64 p1 = a_hi * (u64)b + (p0 >> 32);
    *lo_out = (p1 << 32) | (p0 & 0xFFFFFFFFull);
    *hi_out = p1 >> 32;
}

/* Exact overflow-free floor(((old_kop - price_kop) * 10000 + old_kop / 2) / old_kop) for 0 < price_kop < old_kop. */
static i32 calc_discount_bp(u64 old_kop, u64 price_kop) {
    u64 diff = old_kop - price_kop;
    u64 half = old_kop >> 1;
    u64 t_hi = 0ull, t_lo = 0ull;
    u32 lo_q = 0u, hi_q = 10000u;

    mul_u64_u32(diff, 10000u, &t_hi, &t_lo);
    t_lo += half;
    if (t_lo < half) t_hi += 1ull;

    while (lo_q < hi_q) {
        u32 mid = lo_q + (hi_q - lo_q + 1u) / 2u;
        u64 m_hi = 0ull, m_lo = 0ull;
        mul_u64_u32(old_kop, mid, &m_hi, &m_lo);
        if (m_hi < t_hi || (m_hi == t_hi && m_lo <= t_lo)) {
            lo_q = mid;
        } else {
            hi_q = mid - 1u;
        }
    }
    return (i32)lo_q;
}

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    bool has_price = false;
    bool has_old = false;
    bool has_claim = false;
    bool has_pending_pack = false;
    pr_num_t price_num;
    pr_num_t old_num;
    pr_num_t claim_num;
    pr_num_t pack_num;
    u32 pack_sep_end = 0u;
    pr_qty_t qty;
    u32 i = 0u;

    u64 price_kop = 0ull;
    u64 old_kop = 0ull;
    u32 pack_count = 1u;
    u8 unit = 0u;
    u8 basis = 0u;
    u64 qty_milli = 0ull;
    i64 unit_price_kop = 0;
    i32 disc_claim_bp = 0;
    i32 disc_calc_bp = 0;
    u8 flags = 0u;

    if (n > PR_MAX_IN) return PR_E_TOO_LONG;
    if (cap < 48u) return SLOT_E_OUT_CAP;
    if (!validate_utf8(in, n)) return PR_E_UTF8;

    sb_memset(&price_num, 0, sizeof(price_num));
    sb_memset(&old_num, 0, sizeof(old_num));
    sb_memset(&claim_num, 0, sizeof(claim_num));
    sb_memset(&pack_num, 0, sizeof(pack_num));
    sb_memset(&qty, 0, sizeof(qty));

    while (i < n) {
        pr_num_t num;
        i32 err;
        u32 p, curr_end, unit_end;
        u8 u_code = 0u, b_code = 0u;
        u64 u_scale = 0ull;
        u32 cp = 0u, next = 0u;

        if (!is_digit_byte(in[i])) {
            utf8_next_valid(in, n, i, &cp, &next);
            i = next;
            continue;
        }

        err = parse_num(in, n, i, &num);
        if (err < 0) return err;

        p = skip_sp(in, n, num.end);

        if (match_currency(in, n, p, &curr_end)) {
            if (num.frac_digits >= 3u) return PR_E_BAD_DECIMAL;
            if (!has_price) {
                price_num = num;
                has_price = true;
            } else if (!has_old) {
                old_num = num;
                has_old = true;
            }
            has_pending_pack = false;
            i = curr_end;
            continue;
        }

        if (num.end < n && in[num.end] == (u8)'%' && num.frac_digits <= 2u) {
            if (!has_claim) {
                claim_num = num;
                has_claim = true;
            }
            has_pending_pack = false;
            i = num.end + 1u;
            continue;
        }

        if (num.frac_digits <= 3u && match_unit(in, n, p, &unit_end, &u_code, &b_code, &u_scale)) {
            if (!qty.present) {
                qty.present = true;
                if (has_pending_pack && is_pack_adjacent(in, pack_sep_end, num.start, num.sign)) {
                    qty.pack_sign = pack_num.sign;
                    qty.pack_count = pack_num.int_val;
                } else {
                    qty.pack_sign = false;
                    qty.pack_count = 1ull;
                }
                qty.val_sign = num.sign;
                qty.int_val = num.int_val;
                qty.frac_val = num.frac_val;
                qty.frac_digits = num.frac_digits;
                qty.unit = u_code;
                qty.basis = b_code;
                qty.scale = u_scale;
            }
            has_pending_pack = false;
            i = unit_end;
            continue;
        }

        if (num.frac_digits == 0u && p < n && utf8_next_valid(in, n, p, &cp, &next) && is_mul_sep_cp(cp)) {
            pack_num = num;
            pack_sep_end = skip_sp(in, n, next);
            has_pending_pack = true;
            i = pack_sep_end;
            continue;
        }

        has_pending_pack = false;
        i = num.end;
    }

    if (!has_price) return PR_E_NO_PRICE;

    if (price_num.sign) return PR_E_NONPOSITIVE;
    if (has_old && old_num.sign) return PR_E_NONPOSITIVE;
    if (qty.present && (qty.pack_sign || qty.val_sign)) return PR_E_NONPOSITIVE;

    price_kop = amount_to_kop(&price_num);
    if (price_kop == 0ull) return PR_E_NONPOSITIVE;
    if (price_kop > PR_MAX_PRICE_KOP) return PR_E_OVERFLOW;

    if (has_old) {
        old_kop = amount_to_kop(&old_num);
        if (old_kop > PR_MAX_PRICE_KOP) return PR_E_OVERFLOW;
    }

    if (qty.present) {
        u64 frac3 = 0ull;
        u64 single_qty = 0ull;
        u64 total_qty = 0ull;
        if (qty.pack_count < 1ull || qty.pack_count > PR_MAX_PACK) return PR_E_OVERFLOW;
        if (qty.frac_digits == 1u) frac3 = qty.frac_val * 100ull;
        else if (qty.frac_digits == 2u) frac3 = qty.frac_val * 10ull;
        else if (qty.frac_digits == 3u) frac3 = qty.frac_val;

        if (qty.scale == 1000ull) {
            if (qty.int_val > PR_MAX_QTY_MILLI / 1000ull) return PR_E_OVERFLOW;
            single_qty = qty.int_val * 1000ull + frac3;
        } else {
            if (qty.int_val > PR_MAX_QTY_MILLI / 1000000ull) return PR_E_OVERFLOW;
            single_qty = qty.int_val * 1000000ull + frac3 * 1000ull;
        }
        if (single_qty > PR_MAX_QTY_MILLI) return PR_E_OVERFLOW;
        if (!sb_mul_u64_checked(qty.pack_count, single_qty, &total_qty)) return PR_E_OVERFLOW;
        if (total_qty > PR_MAX_QTY_MILLI) return PR_E_OVERFLOW;
        if (total_qty == 0ull) return PR_E_NONPOSITIVE;

        pack_count = (u32)qty.pack_count;
        unit = qty.unit;
        basis = qty.basis;
        qty_milli = total_qty;
    }

    if (has_claim) {
        u64 fk = 0ull;
        u64 bp = 0ull;
        if (claim_num.int_val >= 100ull) return PR_E_DISCOUNT;
        if (claim_num.frac_digits == 1u) fk = claim_num.frac_val * 10ull;
        else if (claim_num.frac_digits >= 2u) fk = claim_num.frac_val;
        bp = claim_num.int_val * 100ull + fk;
        if (bp == 0ull || bp >= 10000ull) return PR_E_DISCOUNT;
        disc_claim_bp = (i32)bp;
    }

    if (has_old) {
        i32 delta;
        if (old_kop <= price_kop) return PR_E_DISCOUNT;
        disc_calc_bp = calc_discount_bp(old_kop, price_kop);
        if (has_claim) {
            delta = disc_calc_bp - disc_claim_bp;
            if (delta < 0) delta = -delta;
            if (delta > 100) return PR_E_DISCOUNT;
        }
    }

    if (qty.present) {
        u64 mul = (basis == 3u) ? 1000ull : 1000000ull;
        u64 scaled = 0ull;
        if (!sb_mul_u64_checked(price_kop, mul, &scaled)) return PR_E_OVERFLOW;
        unit_price_kop = (i64)((scaled + qty_milli / 2ull) / qty_milli);
    }

    if (has_old) flags |= 0x01u;
    if (qty.present) flags |= 0x02u;
    if (has_claim) flags |= 0x04u;

    out[0] = 1u;
    out[1] = flags;
    out[2] = unit;
    out[3] = basis;
    sb_put_le32(out + 4, pack_count);
    sb_put_le64(out + 8, (u64)price_kop);
    sb_put_le64(out + 16, (u64)old_kop);
    sb_put_le64(out + 24, qty_milli);
    sb_put_le64(out + 32, (u64)unit_price_kop);
    sb_put_le32(out + 40, (u32)disc_claim_bp);
    sb_put_le32(out + 44, (u32)disc_calc_bp);
    return 48;
}

SLOT_DEFINE()
