#!/usr/bin/env python3
"""Independent Python 3 reference baseline for swm-frame-codec (SPEC.md §6.3)."""
import hashlib
import json
import struct
import sys
import time
import zlib

E_ENVELOPE = -1
MAX_PLEN = 65536


def eval_bytes(data: bytes):
    n = len(data)
    if n < 8:
        return E_ENVELOPE, b""
    (last_seq,) = struct.unpack_from("<Q", data, 0)
    off = 8
    status = 0
    frames = []
    mv = memoryview(data)

    while off < n:
        rem = n - off
        if rem < 24:
            status = 1
            break
        if data[off : off + 4] != b"SWM1":
            status = 2
            break
        ver = data[off + 4]
        if ver != 1:
            status = 3
            break
        flags = data[off + 5]
        if (flags & 0xFC) != 0:
            status = 4
            break
        (msg_type,) = struct.unpack_from("<H", data, off + 6)
        if msg_type < 1 or msg_type > 64:
            status = 5
            break
        (seq,) = struct.unpack_from("<Q", data, off + 8)
        (plen,) = struct.unpack_from("<I", data, off + 16)
        if plen > MAX_PLEN:
            status = 6
            break
        if plen > rem - 24:
            status = 1
            break
        calc_crc = zlib.crc32(mv[off : off + 20 + plen]) & 0xFFFFFFFF
        (wire_crc,) = struct.unpack_from("<I", data, off + 20 + plen)
        if calc_crc != wire_crc:
            status = 7
            break
        if seq <= last_seq:
            status = 8
            break
        frames.append((off + 20, plen, seq, msg_type, flags, wire_crc))
        last_seq = seq
        off += 24 + plen

    err_off = off if status != 0 else 0xFFFFFFFF
    parts = [struct.pack("<IIIIQ", 1, status, len(frames), err_off, last_seq)]
    for po, pl, sq, mt, fl, crc in frames:
        parts.append(struct.pack("<IIQHBBI", po, pl, sq, mt, fl, 0, crc))
    out = b"".join(parts)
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
