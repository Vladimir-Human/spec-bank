#!/usr/bin/env python3
"""Independent Python 3 reference baseline for ru-text-hygiene (SPEC.md §6.2)."""
import hashlib
import json
import struct
import sys
import time

E_UTF8 = -4
INVISIBLES = frozenset(("\u00AD", "\u200B", "\u200C", "\u200D", "\u2060", "\u2800", "\uFEFF"))
NORM_SPACES = frozenset(("\u00A0", "\u202F", "\u2009", "\u2007"))
DQUOTES = frozenset(("\u201C", "\u201D", "\u201E"))
SQUOTES = frozenset(("\u2018", "\u2019", "\u201A"))
CONFUSABLE = frozenset("ABCEHKMOPTXYaceopxy")


def eval_bytes(data: bytes):
    try:
        s = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return E_UTF8, b""

    out_chars = []
    word_count = 0
    stripped = 0
    norm_spaces = 0
    norm_punct = 0
    em_dash = 0
    hom_words = 0
    hom_chars = 0

    in_word = False
    has_cyr = False
    conf_lat = 0

    for ch in s:
        if ch in INVISIBLES:
            stripped += 1
            continue
        if ch in NORM_SPACES:
            if in_word:
                word_count += 1
                if has_cyr and conf_lat > 0:
                    hom_words += 1
                    hom_chars += conf_lat
                in_word = False
                has_cyr = False
                conf_lat = 0
            out_chars.append(" ")
            norm_spaces += 1
            continue
        if ch in DQUOTES:
            if in_word:
                word_count += 1
                if has_cyr and conf_lat > 0:
                    hom_words += 1
                    hom_chars += conf_lat
                in_word = False
                has_cyr = False
                conf_lat = 0
            out_chars.append('"')
            norm_punct += 1
            continue
        if ch in SQUOTES:
            if in_word:
                word_count += 1
                if has_cyr and conf_lat > 0:
                    hom_words += 1
                    hom_chars += conf_lat
                in_word = False
                has_cyr = False
                conf_lat = 0
            out_chars.append("'")
            norm_punct += 1
            continue
        if ch == "\u2026":
            if in_word:
                word_count += 1
                if has_cyr and conf_lat > 0:
                    hom_words += 1
                    hom_chars += conf_lat
                in_word = False
                has_cyr = False
                conf_lat = 0
            out_chars.append("...")
            norm_punct += 1
            continue
        if ch == "\u2014":
            if in_word:
                word_count += 1
                if has_cyr and conf_lat > 0:
                    hom_words += 1
                    hom_chars += conf_lat
                in_word = False
                has_cyr = False
                conf_lat = 0
            out_chars.append(ch)
            em_dash += 1
            continue

        out_chars.append(ch)
        o = ord(ch)
        if (0x0410 <= o <= 0x044F) or o == 0x0401 or o == 0x0451:
            in_word = True
            has_cyr = True
        elif (0x41 <= o <= 0x5A) or (0x61 <= o <= 0x7A):
            in_word = True
            if ch in CONFUSABLE:
                conf_lat += 1
        elif in_word:
            word_count += 1
            if has_cyr and conf_lat > 0:
                hom_words += 1
                hom_chars += conf_lat
            in_word = False
            has_cyr = False
            conf_lat = 0

    if in_word:
        word_count += 1
        if has_cyr and conf_lat > 0:
            hom_words += 1
            hom_chars += conf_lat

    clean = "".join(out_chars).encode("utf-8")
    hdr = struct.pack(
        "<8I",
        len(clean),
        word_count,
        stripped,
        norm_spaces,
        norm_punct,
        em_dash,
        hom_words,
        hom_chars,
    )
    out = hdr + clean
    return len(out), out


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
        corpus = args[args.index("--bench") + 1]
        reps = int(args[args.index("--reps") + 1]) if "--reps" in args else 1
        if reps < 1:
            sys.stderr.write(f"invalid --reps: {reps}\n")
            sys.exit(2)
        run_bench(corpus, reps)
    elif "--golden" in args:
        run_golden(args[args.index("--golden") + 1])
    else:
        sys.stderr.write("usage: ref.py (--bench <corpus> --reps N | --golden <golden.jsonl>)\n")
        sys.exit(2)


if __name__ == "__main__":
    main()
