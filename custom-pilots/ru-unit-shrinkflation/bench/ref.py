#!/usr/bin/env python3
# START_MODULE_CONTRACT
# Module: M-CUSTOM-PILOT (custom-pilots/ru-unit-shrinkflation/bench/ref.py)
# Purpose: Self-contained Python 3.13 reference oracle, golden vector generator, and benchmark
#   driver for the flagship custom pilot `ru-unit-shrinkflation` (exact integer/span mirror
#   of compare-connector `unit_price.py`).
# Scope: Pure stdlib only (runs under `python -I -B -X utf8 --oracle` in isolated CWD with
#   cleared env); implements binary batch protocol `[u32 count][u32 len][bytes]* -> [i32 ret][bytes]*`.
# Depends: Python 3.13 stdlib (json, re, struct, sys, time).
# Links: M-CUSTOM-PILOT, M-CUSTOM, R-INTEG.shrinkflation-parity.
# END_MODULE_CONTRACT
# START_MODULE_MAP
# Constants & tables      MAX_IN, MAX_SPANS, E_*, UNIT_MAP (40 units), PACK_CONTAINERS (29)
# eval_one()              Exact byte-level oracle matching SPEC.md & slot.c 48+8*K LE wire format
# run_oracle()            SpecBank M-CUSTOM binary batch stdin/stdout protocol
# emit_golden()           Deterministic golden.jsonl vector generator
# run_bench()             1000-title pure-Python throughput benchmark
# END_MODULE_MAP

from __future__ import annotations

import json
import re
import struct
import sys
import time
from typing import Any

# START_BLOCK_CONTRACT_CONSTANTS
MAX_IN = 65_536
MAX_SPANS = 512
MAX_MULTIPACK_COUNT = 1000

E_OVERFLOW = -2
E_UTF8 = -4
E_IN_LEN = -5

FAM_NONE = 0
FAM_KG = 1
FAM_L = 2
FAM_PCS = 3

FLAG_HAS_KG = 0x01
FLAG_HAS_L = 0x02
FLAG_HAS_PCS = 0x04
FLAG_AMBIG_KG = 0x08
FLAG_AMBIG_L = 0x10
FLAG_AMBIG_PCS = 0x20
FLAG_HAS_MULTIPACK = 0x40
FLAG_HAD_INVISIBLES = 0x80

UINT64_MAX = (1 << 64) - 1

_HDR_STRUCT = struct.Struct("<BBBBHHIIQQQQ")
_SPAN_STRUCT = struct.Struct("<II")
assert _HDR_STRUCT.size == 48
assert _SPAN_STRUCT.size == 8

# Exact 28 invisible/bidi format codepoints from compare-connector unit_price.py
_INVISIBLE_FORMAT_RE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

# Exact 25 Unicode whitespace codepoints (Python str.isspace())
_PY_WS = (
    "\x09\x0a\x0b\x0c\x0d\x1c\x1d\x1e\x1f\x20\x85\xa0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)
_PY_WS_SET = frozenset(_PY_WS)

# ASCII + Cyrillic edge class (case-folded explicitly so ASCII/Cyrillic match C99 identically)
_EDGE_CLASS = "0-9A-Za-zА-Яа-яЁё"
_WORD_CLASS = "0-9A-Za-z_А-Яа-яЁё\u0400-\u0481\u048a-\u04ff\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u00ff"
_WS_CLASS = re.escape(_PY_WS)
_NUM = r"(?:[0-9]{1,12}(?:[.,][0-9]{1,6})?)"
_INT = r"(?:[1-9][0-9]{0,3})"

# Exact 40 unit entries from unit_price.py: (family_id, is_milli)
# is_milli == False -> factor 1.0 (kg, l, pcs); is_milli == True -> factor 0.001 (g, ml)
_UNIT_MAP: dict[str, tuple[int, bool]] = {
    "кг": (FAM_KG, False),
    "килограмм": (FAM_KG, False),
    "килограмма": (FAM_KG, False),
    "килограммов": (FAM_KG, False),
    "kg": (FAM_KG, False),
    "г": (FAM_KG, True),
    "гр": (FAM_KG, True),
    "грамм": (FAM_KG, True),
    "грамма": (FAM_KG, True),
    "граммов": (FAM_KG, True),
    "g": (FAM_KG, True),
    "gr": (FAM_KG, True),
    "gram": (FAM_KG, True),
    "grams": (FAM_KG, True),
    "л": (FAM_L, False),
    "литр": (FAM_L, False),
    "литра": (FAM_L, False),
    "литров": (FAM_L, False),
    "l": (FAM_L, False),
    "мл": (FAM_L, True),
    "ml": (FAM_L, True),
    "шт": (FAM_PCS, False),
    "штук": (FAM_PCS, False),
    "штуки": (FAM_PCS, False),
    "штука": (FAM_PCS, False),
    "pcs": (FAM_PCS, False),
    "pc": (FAM_PCS, False),
    "таб": (FAM_PCS, False),
    "табл": (FAM_PCS, False),
    "таблеток": (FAM_PCS, False),
    "таблетки": (FAM_PCS, False),
    "таблетка": (FAM_PCS, False),
    "капс": (FAM_PCS, False),
    "капсул": (FAM_PCS, False),
    "капсулы": (FAM_PCS, False),
    "капсула": (FAM_PCS, False),
    "рул": (FAM_PCS, False),
    "рулон": (FAM_PCS, False),
    "рулона": (FAM_PCS, False),
    "рулонов": (FAM_PCS, False),
}

_UNIT_ALT = "|".join(re.escape(u) for u in sorted(_UNIT_MAP, key=len, reverse=True))
_PACK_CONTAINER = (
    r"(?:шт|уп|упак(?:ов(?:ок|ки|ка))?|пач(?:ек|ки|ка)?|пакет(?:ик(?:ов|и|а)?|ов|а)?|"
    r"бут(?:ылок|ылки|ылка)?|бан(?:ок|ки|ка)?|рул(?:он(?:ов|а)?)?)"
)


def _ci_lit(pattern: str) -> str:
    """Case-insensitive match limited to ASCII + Cyrillic (exact match to C99 cp_lower)."""
    out: list[str] = []
    for ch in pattern:
        if "a" <= ch <= "z":
            out.append(f"[{ch}{ch.upper()}]")
        elif "а" <= ch <= "я":
            out.append(f"[{ch}{chr(ord(ch) - 0x20)}]")
        elif ch == "ё":
            out.append("[ёЁ]")
        else:
            out.append(ch)
    return "".join(out)


_UNIT_ALT_CI = "|".join(_ci_lit(u) for u in sorted(_UNIT_MAP, key=len, reverse=True))
_PACK_CONTAINERS = sorted(
    [
        "шт", "уп", "упак", "упаковок", "упаковки", "упаковка",
        "пач", "пачек", "пачки", "пачка",
        "пакет", "пакетик", "пакетиков", "пакетики", "пакетика", "пакетов", "пакета",
        "бут", "бутылок", "бутылки", "бутылка",
        "бан", "банок", "банки", "банка",
        "рул", "рулон", "рулонов", "рулона",
    ],
    key=len,
    reverse=True,
)
_PACK_ALT_CI = "|".join(_ci_lit(c) for c in _PACK_CONTAINERS)
_MUL_SEP = "[xX×хХ*]"

_MULTIPACK_COUNT_FIRST = re.compile(
    rf"(?<![{_EDGE_CLASS}])(?P<count>{_INT})(?:[{_WS_CLASS}]{{0,4}}(?:{_PACK_ALT_CI})\.?)?[{_WS_CLASS}]{{0,4}}{_MUL_SEP}[{_WS_CLASS}]{{0,4}}"
    rf"(?P<num>{_NUM})(?P<gap>[{_WS_CLASS}]{{0,4}})(?P<unit>{_UNIT_ALT_CI})(?P<dot>\.(?![{_EDGE_CLASS}]))?(?![{_EDGE_CLASS}])"
)
_MULTIPACK_PO = re.compile(
    rf"(?<![{_EDGE_CLASS}])(?P<count>{_INT})(?:[{_WS_CLASS}]{{0,4}}(?:{_PACK_ALT_CI})\.?)?[{_WS_CLASS}]{{1,4}}[пП][оО][{_WS_CLASS}]{{1,4}}"
    rf"(?P<num>{_NUM})(?P<gap>[{_WS_CLASS}]{{0,4}})(?P<unit>{_UNIT_ALT_CI})(?P<dot>\.(?![{_EDGE_CLASS}]))?(?![{_EDGE_CLASS}])"
)
_MULTIPACK_UNIT_FIRST = re.compile(
    rf"(?<![{_EDGE_CLASS}])(?P<num>{_NUM})(?P<gap>[{_WS_CLASS}]{{0,4}})(?P<unit>{_UNIT_ALT_CI})(?P<dot>\.(?:(?={_MUL_SEP})|(?![{_EDGE_CLASS}])))?"
    rf"[{_WS_CLASS}]{{0,4}}{_MUL_SEP}[{_WS_CLASS}]{{0,4}}(?P<count>{_INT})(?:[{_WS_CLASS}]{{0,4}}(?:{_PACK_ALT_CI})\.?)?(?![{_EDGE_CLASS}])"
)
_SINGLE_QTY = re.compile(
    rf"(?<![{_EDGE_CLASS}])(?P<num>{_NUM})(?P<gap>[{_WS_CLASS}]{{0,4}})(?P<unit>{_UNIT_ALT_CI})(?P<dot>\.(?![{_EDGE_CLASS}]))?(?![{_EDGE_CLASS}])"
)

_RANGE_BEFORE = re.compile(rf"[0-9][{_WS_CLASS}]*[-–—][{_WS_CLASS}]*\Z")
_CAPACITY_BEFORE = re.compile(
    rf"(?<![{_EDGE_CLASS}])(?:"
    rf"[дД][оО]|[оО][тТ]|[мМ][аА][кК][сС](?:[иИ][мМ][аА][лЛ][ьЬ][нН][{_WORD_CLASS}]*)?|"
    rf"[нН][аА][гГ][рР][уУ][зЗ][кК][{_WORD_CLASS}]*|"
    rf"[вВ][ыЫ][дД][еЕ][рР][жЖ][иИ][вВ][аА][{_WORD_CLASS}]*|"
    rf"[зЗ][аА][гГ][рР][уУ][зЗ][кК][{_WORD_CLASS}]*|"
    rf"[гГ][рР][уУ][зЗ][оО][пП][оО][дД][ъЪьЬ][еЕёЁ][мМ][нН][оО][сС][тТ][{_WORD_CLASS}]*|"
    rf"[вВ][еЕ][сС][оО][мМ][{_WS_CLASS}]+[дД][оО]"
    rf")[{_WS_CLASS}]+\Z"
)
_RANGE_AFTER = re.compile(
    rf"\A[{_WS_CLASS}]*[-–—][{_WS_CLASS}]*{_NUM}[{_WS_CLASS}]*(?:{_UNIT_ALT_CI})(?![{_EDGE_CLASS}])"
)
_YEAR_V_AFTER = re.compile(rf"\A\.?[{_WS_CLASS}]*[вВ]\.?(?![{_EDGE_CLASS}])")
_HORSEPOWER_AFTER = re.compile(rf"\A\.?[{_WS_CLASS}]*[сС](?:\.|(?![{_EDGE_CLASS}]))")
_COMPOUND_DENOM_AFTER = re.compile(
    rf"\A[{_WS_CLASS}]*/[{_WS_CLASS}]*(?:[A-Za-zА-Яа-яЁё]|{_NUM}[{_WS_CLASS}]*(?:"
    rf"[чЧ](?:[аА][сС][{_WORD_CLASS}]*)?|"
    rf"[мМ][иИ][нН][{_WORD_CLASS}]*|"
    rf"[сС][еЕ][кК][{_WORD_CLASS}]*|"
    rf"[сС][уУ][тТ][{_WORD_CLASS}]*|"
    rf"[дД][нН][{_WORD_CLASS}]*|"
    rf"[кК][мМ]|[мМ][23]?|[сС][мМ][23]?"
    rf")(?![{_EDGE_CLASS}]))"
)

_TECH_ATTACHED_G_NUMS = frozenset(
    {"2", "3", "4", "5", "6", "2.4", "5.8", "8", "12", "16", "24", "32", "48", "64", "96", "128", "256", "512"}
)
# END_BLOCK_CONTRACT_CONSTANTS


# START_BLOCK_ORACLE_LOGIC
def _is_lower_cp(cp: int) -> bool:
    return chr(cp).islower()


def _lower_unit(s: str) -> str:
    out: list[str] = []
    for ch in s:
        cp = ord(ch)
        if 0x41 <= cp <= 0x5A or 0x0410 <= cp <= 0x042F:
            out.append(chr(cp + 0x20))
        elif cp == 0x0401:
            out.append("ё")
        else:
            out.append(ch)
    return "".join(out)


def _parse_raw_micro(raw_num: str) -> int:
    """Parse \\d{1,12}(?:[.,]\\d{1,6})? into exact positive integer micro-units (0 if zero)."""
    norm = raw_num.replace(",", ".")
    if "." in norm:
        i_str, f_str = norm.split(".", 1)
        frac = int(f_str.ljust(6, "0"))
    else:
        i_str = norm
        frac = 0
    return int(i_str) * 1_000_000 + frac


def _scale_total_micro(count: int, raw_micro: int, is_milli: bool) -> int | None:
    """Compute round-half-to-even micro-units; returns None on u64 overflow, 0 if rounds to 0."""
    if not is_milli:
        total = count * raw_micro
        if total > UINT64_MAX:
            return None
        return total
    q, r = divmod(raw_micro, 1000)
    cr = count * r
    total = count * q + cr // 1000
    rem = cr % 1000
    if rem > 500 or (rem == 500 and (total & 1) == 1):
        total += 1
    if total > UINT64_MAX:
        return None
    return total


def _is_close_micro(v_micro: int, first_micro: int) -> bool:
    diff = abs(v_micro - first_micro)
    hi = max(v_micro, first_micro)
    return diff <= 1 or diff <= hi // 1000


def _is_false_positive(
    text: str,
    has_lower: bool,
    start: int,
    end: int,
    raw_num: str,
    gap: str,
    raw_unit: str,
    dot: str | None,
) -> bool:
    before = text[max(0, start - 64) : start]
    after = text[end : end + 48]
    if (
        _RANGE_BEFORE.search(before)
        or _CAPACITY_BEFORE.search(before)
        or _RANGE_AFTER.match(after)
        or _COMPOUND_DENOM_AFTER.match(after)
    ):
        return True

    unit_lower = _lower_unit(raw_unit)
    norm_num = raw_num.replace(",", ".")

    if unit_lower == "л" and (dot or after.startswith(".")) and _HORSEPOWER_AFTER.match(after):
        return True

    if unit_lower == "g" and not gap:
        if norm_num in _TECH_ATTACHED_G_NUMS:
            return True
        if raw_unit == "G":
            if has_lower:
                return True
            if norm_num.isascii() and norm_num.isdigit() and len(norm_num) <= 9 and int(norm_num) >= 2000:
                return True

    if unit_lower == "pc" and raw_unit == "PC" and not gap:
        return True

    if unit_lower == "г" and norm_num.isascii() and norm_num.isdigit() and len(norm_num) == 4:
        year = int(norm_num)
        if 1950 <= year <= 2099 and (year != 2000 or dot or _YEAR_V_AFTER.match(after)):
            return True

    return False


def eval_one(data: bytes) -> tuple[int, bytes]:
    """Evaluate one UTF-8 input according to custom-pilots/ru-unit-shrinkflation SPEC.md."""
    if len(data) > MAX_IN:
        return (E_IN_LEN, b"")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return (E_UTF8, b"")

    cleaned, invis_count = _INVISIBLE_FORMAT_RE.subn("", text)
    cp_len = len(cleaned)
    has_lower = any(ch.islower() for ch in cleaned)

    masked = list(cleaned)
    found: list[tuple[int, int, int, int, bool]] = []  # (start_cp, end_cp, fam, micro, is_multi)
    has_multipack = False

    def _blank(s: int, e: int) -> None:
        for idx in range(s, e):
            masked[idx] = " "

    for pattern in (_MULTIPACK_COUNT_FIRST, _MULTIPACK_PO, _MULTIPACK_UNIT_FIRST):
        current = "".join(masked)
        for m in pattern.finditer(current):
            count = int(m.group("count"))
            if count < 1 or count > MAX_MULTIPACK_COUNT:
                continue
            raw_num = m.group("num")
            raw_unit = m.group("unit")
            raw_micro = _parse_raw_micro(raw_num)
            if raw_micro == 0:
                continue
            if _is_false_positive(
                cleaned, has_lower, m.start(), m.end(), raw_num, m.group("gap"), raw_unit, m.group("dot")
            ):
                continue
            fam, is_milli = _UNIT_MAP[_lower_unit(raw_unit)]
            total_micro = _scale_total_micro(count, raw_micro, is_milli)
            if total_micro is None:
                return (E_OVERFLOW, b"")
            if total_micro > 0:
                if len(found) >= MAX_SPANS:
                    return (E_OVERFLOW, b"")
                found.append((m.start(), m.end(), fam, total_micro, True))
                has_multipack = True
                _blank(m.start(), m.end())

    current = "".join(masked)
    for m in _SINGLE_QTY.finditer(current):
        raw_num = m.group("num")
        raw_unit = m.group("unit")
        raw_micro = _parse_raw_micro(raw_num)
        if raw_micro == 0:
            continue
        if _is_false_positive(
            cleaned, has_lower, m.start(), m.end(), raw_num, m.group("gap"), raw_unit, m.group("dot")
        ):
            continue
        fam, is_milli = _UNIT_MAP[_lower_unit(raw_unit)]
        total_micro = _scale_total_micro(1, raw_micro, is_milli)
        if total_micro is None:
            return (E_OVERFLOW, b"")
        if total_micro > 0:
            if len(found) >= MAX_SPANS:
                return (E_OVERFLOW, b"")
            found.append((m.start(), m.end(), fam, total_micro, False))

    # Group by family preserving first-seen order; collapse equivalent repeats, omit conflicts
    grouped: dict[int, list[int]] = {}
    for _s, _e, fam, micro, _multi in found:
        grouped.setdefault(fam, []).append(micro)

    resolved: dict[int, int] = {}
    ambig: set[int] = set()
    for fam, vals in grouped.items():
        first = vals[0]
        if all(_is_close_micro(v, first) for v in vals[1:]):
            resolved[fam] = first
        else:
            ambig.add(fam)

    flags = 0
    if FAM_KG in resolved:
        flags |= FLAG_HAS_KG
    elif FAM_KG in ambig:
        flags |= FLAG_AMBIG_KG
    if FAM_L in resolved:
        flags |= FLAG_HAS_L
    elif FAM_L in ambig:
        flags |= FLAG_AMBIG_L
    if FAM_PCS in resolved:
        flags |= FLAG_HAS_PCS
    elif FAM_PCS in ambig:
        flags |= FLAG_AMBIG_PCS
    if has_multipack:
        flags |= FLAG_HAS_MULTIPACK
    if invis_count > 0:
        flags |= FLAG_HAD_INVISIBLES

    family_order = 0
    for shift_idx, fam in enumerate(resolved.keys()):
        family_order |= (fam & 0x03) << (shift_idx * 2)

    kg_micro = resolved.get(FAM_KG, 0)
    l_micro = resolved.get(FAM_L, 0)
    pcs_micro = resolved.get(FAM_PCS, 0)

    primary_family = FAM_NONE
    primary_qty_micro = 0
    for cand in (FAM_KG, FAM_L, FAM_PCS):
        if cand in resolved:
            primary_family = cand
            primary_qty_micro = resolved[cand]
            break

    out = bytearray(_HDR_STRUCT.size + len(found) * _SPAN_STRUCT.size)
    _HDR_STRUCT.pack_into(
        out,
        0,
        1,  # ver
        flags,
        primary_family,
        family_order,
        len(found),
        0,  # reserved
        cp_len,
        invis_count,
        kg_micro,
        l_micro,
        pcs_micro,
        primary_qty_micro,
    )
    off = _HDR_STRUCT.size
    for s_cp, e_cp, _fam, _micro, _multi in found:
        _SPAN_STRUCT.pack_into(out, off, s_cp, e_cp)
        off += _SPAN_STRUCT.size
    return (len(out), bytes(out))
# END_BLOCK_ORACLE_LOGIC


# START_BLOCK_CLI
def _read_exact(stream: Any, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF on oracle stdin")
        buf.extend(chunk)
    return bytes(buf)


def run_oracle() -> None:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    (count,) = struct.unpack("<I", _read_exact(stdin, 4))
    chunks: list[bytes] = []
    for _ in range(count):
        (in_len,) = struct.unpack("<I", _read_exact(stdin, 4))
        payload = _read_exact(stdin, in_len) if in_len else b""
        ret, out = eval_one(payload)
        chunks.append(struct.pack("<i", ret))
        if ret >= 0:
            chunks.append(out)
    stdout.write(b"".join(chunks))
    stdout.flush()


GOLDEN_SAMPLES: list[tuple[str, str | bytes, str]] = [
    ("G-SHR-001", "", "Empty input"),
    ("G-SHR-002", "Кофе в зернах 250 г", "Single weight in grams"),
    ("G-SHR-003", "Кофе в зернах 500 гр.", "Grams with trailing dot"),
    ("G-SHR-004", "Lavazza Qualita Oro 1000g", "Attached lowercase g"),
    ("G-SHR-005", "Чай черный 100 g", "Spaced Latin g"),
    ("G-SHR-006", "Кофе в зернах 1 кг", "Single kilogram"),
    ("G-SHR-007", "Крупа гречневая 1,5 кг", "Decimal comma kilogram"),
    ("G-SHR-008", "Корм сухой 2.5 kg", "Decimal dot English kg"),
    ("G-SHR-009", "Молоко пастеризованное 930 мл", "Shrinkflation 930 ml"),
    ("G-SHR-010", "Вода минеральная 500ml", "Attached English ml"),
    ("G-SHR-011", "Молоко 1 л", "Single litre"),
    ("G-SHR-012", "Сок апельсиновый 1,5 л", "Decimal litre"),
    ("G-SHR-013", "Масло моторное 4 L", "Uppercase L"),
    ("G-SHR-014", "Яйца куриные С1 30 шт", "Pack count sht"),
    ("G-SHR-015", "Яйца 10 шт.", "Pack count sht with dot"),
    ("G-SHR-016", "Батарейки AA 12 pcs", "English pcs"),
    ("G-SHR-017", "Таблетки для посудомоечной машины Finish 60 таб", "Tablets short"),
    ("G-SHR-018", "Капсулы для стирки Tide 30 капс", "Capsules short"),
    ("G-SHR-019", "Бумага туалетная Zewa 8 рул", "Rolls short"),
    ("G-SHR-020", "Вода газированная 6 × 0.5 л", "Multipack count-first Unicode times"),
    ("G-SHR-021", "Вода негазированная 6x500 мл", "Multipack count-first compact x"),
    ("G-SHR-022", "Корм влажный для кошек 12x85 г", "Multipack 12x85 g"),
    ("G-SHR-023", "Кофе молотый 2 х 250 гр", "Multipack Cyrillic kh"),
    ("G-SHR-024", "Вода питьевая 6 шт по 0,5 л", "Multipack po with container"),
    ("G-SHR-025", "Корм 24 пакетика по 85 г", "Multipack po with paketika"),
    ("G-SHR-026", "Вода минеральная 500 мл × 6 бут.", "Multipack unit-first with container dot"),
    ("G-SHR-027", "Салфетки влажные 3 x 20 шт", "Multipack pcs"),
    ("G-SHR-028", "Кофе в зернах 1 кг (1000 г)", "Equivalent unit repetition collapses"),
    ("G-SHR-029", "Подгузники Pampers 11-16 кг, 5 размер XL, 44 шт", "Diaper weight range ignored, pack kept"),
    ("G-SHR-030", "Смартфон Samsung Galaxy S25 5G 128 ГБ", "False positive guard: 5G and GB"),
    ("G-SHR-031", "Процессор AMD Ryzen 5 5600G OEM", "False positive guard: Ryzen 5600G mixed case"),
    ("G-SHR-032", "AMD RYZEN 5 8500G", "False positive guard: all-caps APU 8500G"),
    ("G-SHR-033", "LAVAZZA 1000G", "Positive control: all-caps 1000G is 1 kg"),
    ("G-SHR-034", "Процессор Intel 6PC+8EC", "False positive guard: attached uppercase PC"),
    ("G-SHR-035", "Триммер бензиновый 3.5 л.с.", "False positive guard: horsepower l.s."),
    ("G-SHR-036", "Мотоблок 7 л. с.", "False positive guard: spaced horsepower l. s."),
    ("G-SHR-037", "Молоко 1 л с крышкой", "Positive control: 1 l with Cyrillic s"),
    ("G-SHR-038", "Бумага офисная А4 80 г/м2 500 листов", "False positive guard: compound rate g/m2"),
    ("G-SHR-039", "Увлажнитель воздуха 300 мл/ч и утюг 20 г/мин", "False positive guard: ml/h and g/min"),
    ("G-SHR-040", "Стиральная машина загрузка до 7 кг и стул нагрузка до 120 кг", "False positive guard: capacity"),
    ("G-SHR-041", "Автокресло 0-18 кг и модель 2025 г. выпуска", "False positive guard: range and year"),
    ("G-SHR-042", "Автомобиль 2000 г.в.", "False positive guard: 2000 g.v."),
    ("G-SHR-043", "Кофе в зернах 2000 г", "Positive control: 2000 g bulk weight"),
    ("G-SHR-044", "Кофе в зернах 250 г / 500 г / 1 кг", "Ambiguous same-family omitted, spans preserved"),
    ("G-SHR-045", "Кофе 500\u200b г и Молоко 1\ufeff л", "Invisible chars stripped, multi-family order preserved"),
    ("G-SHR-046", "9" * 5000 + " г", "5000-digit probe returns empty safely"),
    ("G-SHR-047", " " * 15000 + "до " + " " * 5000 + "1 кг", "20 KB ReDoS window probe returns 1 kg"),
    ("G-SHR-048", b"\xff\xfe", "Invalid UTF-8 rejected with -4"),
    ("G-SHR-049", b"a" * 65537, "Oversized input > 65536 rejected with -5"),
    ("G-SHR-050", "1000 x 999999999999 кг", "u64 micro overflow returns -2"),
]


def emit_golden() -> None:
    stdout = sys.stdout.buffer
    for gid, sample, note in GOLDEN_SAMPLES:
        raw = sample.encode("utf-8") if isinstance(sample, str) else sample
        ret, out = eval_one(raw)
        rec: dict[str, Any] = {"id": gid}
        if isinstance(sample, str) and len(raw) <= 256:
            rec["in_utf8"] = sample
        else:
            rec["in_hex"] = raw.hex()
        rec["ret"] = ret
        if ret >= 0:
            rec["out_hex"] = out.hex()
        rec["note"] = note
        stdout.write((json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8"))
    stdout.flush()


def run_bench() -> None:
    titles = [
        "Кофе в зернах Lavazza 250 г".encode("utf-8"),
        "Вода питьевая 6 шт по 0,5 л".encode("utf-8"),
        "Подгузники Pampers 11-16 кг, 44 шт".encode("utf-8"),
        "Процессор AMD RYZEN 5 8500G".encode("utf-8"),
        "Триммер бензиновый 3.5 л.с.".encode("utf-8"),
        "Корм влажный для кошек 12x85 г".encode("utf-8"),
        "Бумага офисная А4 80 г/м2 500 листов".encode("utf-8"),
        "Молоко пастеризованное 930 мл".encode("utf-8"),
        "Кофе в зернах 1 кг (1000 г)".encode("utf-8"),
        "Стиральная машина загрузка до 7 кг".encode("utf-8"),
    ] * 100
    t0 = time.perf_counter()
    for item in titles:
        eval_one(item)
    dt = time.perf_counter() - t0
    print(json.dumps({"iters": len(titles), "elapsed_s": round(dt, 6), "us_per_item": round(dt * 1e6 / len(titles), 2)}))


def main() -> None:
    args = sys.argv[1:]
    if "--oracle" in args:
        run_oracle()
        return
    if "--golden" in args:
        emit_golden()
        return
    if "--bench" in args:
        run_bench()
        return
    sys.exit(1)


if __name__ == "__main__":
    main()
# END_BLOCK_CLI
