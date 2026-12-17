#!/usr/bin/env python3
"""Independent Python 3 reference baseline for ru-price-normalizer (SPEC.md §6.1)."""
import hashlib
import json
import struct
import sys
import time

MAX_IN = 4096
MAX_PRICE_KOP = 10_000_000_000
MAX_QTY_MILLI = 1_000_000_000_000
MAX_PACK = 1000

E_NO_PRICE = -1
E_OVERFLOW = -2
E_NONPOSITIVE = -3
E_UTF8 = -4
E_TOO_LONG = -5
E_DISCOUNT = -6
E_BAD_DECIMAL = -7

SPS = frozenset((" ", "\t", "\u00A0", "\u202F", "\u2009", "\u2007"))
SIGNS = frozenset(("-", "\u2212"))
MUL_SEPS = frozenset(("x", "X", "\u0445", "\u0425", "\u00D7"))


def is_digit(c: str) -> bool:
    return "0" <= c <= "9"


def is_letter(c: str) -> bool:
    o = ord(c)
    return (
        (0x41 <= o <= 0x5A)
        or (0x61 <= o <= 0x7A)
        or (0x0410 <= o <= 0x044F)
        or o == 0x0401
        or o == 0x0451
    )


def fold_char(c: str) -> str:
    o = ord(c)
    if 0x41 <= o <= 0x5A:
        return chr(o + 32)
    if 0x0410 <= o <= 0x042F:
        return chr(o + 0x20)
    if o == 0x0401:
        return "\u0451"
    return c


def parse_num(s: str, pos: int):
    n = len(s)
    sign = pos > 0 and s[pos - 1] in SIGNS
    cur = pos
    k = 0
    int_val = 0
    while cur < n and is_digit(s[cur]):
        k += 1
        if k <= 15:
            int_val = int_val * 10 + (ord(s[cur]) - 48)
        cur += 1
    int_digits = k
    if k <= 3:
        while (
            cur + 4 <= n
            and s[cur] in SPS
            and is_digit(s[cur + 1])
            and is_digit(s[cur + 2])
            and is_digit(s[cur + 3])
            and (cur + 4 == n or not is_digit(s[cur + 4]))
        ):
            int_digits += 3
            if int_digits <= 15:
                int_val = (
                    int_val * 1000
                    + (ord(s[cur + 1]) - 48) * 100
                    + (ord(s[cur + 2]) - 48) * 10
                    + (ord(s[cur + 3]) - 48)
                )
            cur += 4
    if int_digits > 15:
        return None, E_OVERFLOW

    frac_val = 0
    frac_digits = 0
    if cur + 1 < n and (s[cur] == "," or s[cur] == ".") and is_digit(s[cur + 1]):
        cur += 1
        while cur < n and is_digit(s[cur]):
            if frac_digits < 3:
                frac_val = frac_val * 10 + (ord(s[cur]) - 48)
            frac_digits += 1
            cur += 1
    return (sign, int_val, frac_val, frac_digits, pos, cur), 0


def match_currency(s: str, p: int):
    n = len(s)
    if p >= n:
        return None
    if s[p] == "\u20BD":
        return p + 1
    if (
        p + 3 <= n
        and fold_char(s[p]) == "р"
        and fold_char(s[p + 1]) == "у"
        and fold_char(s[p + 2]) == "б"
    ):
        if p + 3 < n and s[p + 3] == ".":
            return p + 4
        if p + 3 == n or not is_letter(s[p + 3]):
            return p + 3
    if p + 2 <= n and fold_char(s[p]) == "р" and s[p + 1] == ".":
        return p + 2
    return None


def match_unit(s: str, p: int):
    n = len(s)
    if p >= n:
        return None
    c0 = fold_char(s[p])
    if p + 2 <= n and (p + 2 == n or not is_letter(s[p + 2])):
        c1 = fold_char(s[p + 1])
        if c0 == "г" and c1 == "р":
            return p + 2, 1, 1, 1000
        if c0 == "к" and c1 == "г":
            return p + 2, 1, 1, 1_000_000
        if c0 == "м" and c1 == "л":
            return p + 2, 2, 2, 1000
        if c0 == "ш" and c1 == "т":
            return p + 2, 3, 3, 1000
    if p + 1 == n or not is_letter(s[p + 1]):
        if c0 == "г":
            return p + 1, 1, 1, 1000
        if c0 == "л":
            return p + 1, 2, 2, 1_000_000
    return None


def eval_bytes(data: bytes):
    if len(data) > MAX_IN:
        return E_TOO_LONG, b""
    try:
        s = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return E_UTF8, b""

    n = len(s)
    price = None
    old_price = None
    qty = None
    claim = None
    pending_pack = None

    i = 0
    while i < n:
        if not is_digit(s[i]):
            i += 1
            continue
        num, err = parse_num(s, i)
        if err < 0:
            return err, b""
        sign, int_val, frac_val, frac_digits, start, end = num
        p = end
        while p < n and s[p] in SPS:
            p += 1

        curr_end = match_currency(s, p)
        if curr_end is not None:
            if frac_digits >= 3:
                return E_BAD_DECIMAL, b""
            if price is None:
                price = num
            elif old_price is None:
                old_price = num
            pending_pack = None
            i = curr_end
            continue

        if end < n and s[end] == "%" and frac_digits <= 2:
            if claim is None:
                claim = num
            pending_pack = None
            i = end + 1
            continue

        if frac_digits <= 3:
            um = match_unit(s, p)
            if um is not None:
                unit_end, u_code, b_code, u_scale = um
                if qty is None:
                    pack_sign = False
                    pack_count = 1
                    if pending_pack is not None:
                        pn, sep_end = pending_pack
                        adjacent = (not sign and sep_end == start) or (sign and sep_end + 1 == start)
                        if adjacent:
                            pack_sign = pn[0]
                            pack_count = pn[1]
                    qty = (pack_sign, pack_count, sign, int_val, frac_val, frac_digits, u_code, b_code, u_scale)
                pending_pack = None
                i = unit_end
                continue

        if frac_digits == 0 and p < n and s[p] in MUL_SEPS:
            q = p + 1
            while q < n and s[q] in SPS:
                q += 1
            pending_pack = (num, q)
            i = q
            continue

        pending_pack = None
        i = end

    if price is None:
        return E_NO_PRICE, b""
    if price[0]:
        return E_NONPOSITIVE, b""
    if old_price is not None and old_price[0]:
        return E_NONPOSITIVE, b""
    if qty is not None and (qty[0] or qty[2]):
        return E_NONPOSITIVE, b""

    def to_kop(num):
        fk = num[2] * 10 if num[3] == 1 else (num[2] if num[3] >= 2 else 0)
        return num[1] * 100 + fk

    price_kop = to_kop(price)
    if price_kop == 0:
        return E_NONPOSITIVE, b""
    if price_kop > MAX_PRICE_KOP:
        return E_OVERFLOW, b""

    old_kop = 0
    if old_price is not None:
        old_kop = to_kop(old_price)
        if old_kop > MAX_PRICE_KOP:
            return E_OVERFLOW, b""

    pack_count = 1
    unit = 0
    basis = 0
    qty_milli = 0
    if qty is not None:
        _, pc, _, q_int, q_frac, q_fd, u_code, b_code, u_scale = qty
        if pc < 1 or pc > MAX_PACK:
            return E_OVERFLOW, b""
        frac3 = q_frac * 100 if q_fd == 1 else (q_frac * 10 if q_fd == 2 else (q_frac if q_fd == 3 else 0))
        if u_scale == 1000:
            single_qty = q_int * 1000 + frac3
        else:
            single_qty = q_int * 1_000_000 + frac3 * 1000
        if single_qty > MAX_QTY_MILLI:
            return E_OVERFLOW, b""
        total = pc * single_qty
        if total > MAX_QTY_MILLI:
            return E_OVERFLOW, b""
        if total == 0:
            return E_NONPOSITIVE, b""
        pack_count = pc
        unit = u_code
        basis = b_code
        qty_milli = total

    disc_claim_bp = 0
    if claim is not None:
        if claim[1] >= 100:
            return E_DISCOUNT, b""
        fk = claim[2] * 10 if claim[3] == 1 else (claim[2] if claim[3] >= 2 else 0)
        bp = claim[1] * 100 + fk
        if bp <= 0 or bp >= 10_000:
            return E_DISCOUNT, b""
        disc_claim_bp = bp

    disc_calc_bp = 0
    if old_price is not None:
        if old_kop <= price_kop:
            return E_DISCOUNT, b""
        disc_calc_bp = ((old_kop - price_kop) * 10_000 + old_kop // 2) // old_kop
        if claim is not None and abs(disc_calc_bp - disc_claim_bp) > 100:
            return E_DISCOUNT, b""

    unit_price_kop = 0
    if qty is not None:
        mul = 1000 if basis == 3 else 1_000_000
        unit_price_kop = (price_kop * mul + qty_milli // 2) // qty_milli

    flags = (1 if old_price is not None else 0) | (2 if qty is not None else 0) | (4 if claim is not None else 0)
    out = struct.pack(
        "<BBBBIqqQqii",
        1,
        flags,
        unit,
        basis,
        pack_count,
        price_kop,
        old_kop,
        qty_milli,
        unit_price_kop,
        disc_claim_bp,
        disc_calc_bp,
    )
    return 48, out


def load_corpus(path: str):
    raw = open(path, "rb").read()
    items = []
    off = 0
    n = len(raw)
    while off < n:
        if n - off < 4:
            raise ValueError(f"truncated corpus length prefix at offset {off} (remaining {n - off} < 4)")
        (ln,) = struct.unpack_from("<I", raw, off)
        off += 4
        if ln > n - off:
            raise ValueError(f"truncated corpus record at offset {off}: declared {ln} > remaining {n - off}")
        items.append(raw[off : off + ln])
        off += ln
    return items


def run_bench(corpus_path: str, reps: int):
    items = load_corpus(corpus_path)
    reps = max(1, reps)
    h = hashlib.sha256()
    for it in items:
        ret, out = eval_bytes(it)
        h.update(struct.pack("<i", ret))
        if ret >= 0:
            h.update(out)
    sha = h.hexdigest()

    t0 = time.perf_counter_ns()
    for _ in range(reps):
        for it in items:
            eval_bytes(it)
    elapsed = max(1, time.perf_counter_ns() - t0)
    print(json.dumps({"ns_per_iter": elapsed / reps, "out_sha256": sha}))


def run_golden(path: str):
    checked = 0
    failed = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            v = json.loads(line)
            checked += 1
            has_hex = v.get("in_hex") is not None
            has_utf8 = v.get("in_utf8") is not None
            if has_hex == has_utf8:
                raise ValueError(f"record {v.get('id', checked)} must declare exactly one of in_hex or in_utf8")
            data = bytes.fromhex(v["in_hex"]) if has_hex else v["in_utf8"].encode("utf-8")
            ret, out = eval_bytes(data)
            exp_ret = v["ret"]
            exp_hex = (v.get("out_hex") or "").lower()
            act_hex = out.hex() if ret >= 0 else ""
            if ret != exp_ret or (exp_ret >= 0 and act_hex != exp_hex):
                failed.append({"id": v["id"], "exp_ret": exp_ret, "act_ret": ret, "exp_hex": exp_hex, "act_hex": act_hex})
    ok = checked > 0 and len(failed) == 0
    print(json.dumps({"ok": ok, "checked": checked, "failed": failed}))
    sys.exit(0 if ok else 1)


def main():
    args = sys.argv[1:]
    if "--bench" in args:
        idx = args.index("--bench")
        corpus = args[idx + 1]
        reps = int(args[args.index("--reps") + 1]) if "--reps" in args else 1
        if reps < 1:
            sys.stderr.write(f"invalid --reps: {reps}\n")
            sys.exit(2)
        run_bench(corpus, reps)
    elif "--golden" in args:
        idx = args.index("--golden")
        run_golden(args[idx + 1])
    else:
        sys.stderr.write("usage: ref.py (--bench <corpus> --reps N | --golden <golden.jsonl>)\n")
        sys.exit(2)


if __name__ == "__main__":
    main()
