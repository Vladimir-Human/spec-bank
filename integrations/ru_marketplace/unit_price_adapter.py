# START_MODULE_CONTRACT
# Module: M-INTEG (integrations/ru_marketplace/unit_price_adapter.py)
# Purpose: Non-invasive opt-in SpecBank adapter for compare-connector's unit_price engine backed
#   by custom pilot `custom-pilots/ru-unit-shrinkflation` (48 + 8*K LE wire format).
# Scope: Mode dispatch (`COMPARE_SPECBANK=off|shadow|verified`, default `off`), zero SDK load
#   when `off`, ASCII-fast NFKC pre-normalization, strict 48+8*K wire validation, batch
#   deduplication & evaluation (`sb_eval_batch`), transparent pure-Python fallback, and
#   privacy-safe telemetry (never logs raw titles or host paths).
# Depends: Python 3.13 stdlib; optional local `sdk/python/specbank` loaded ONLY when mode != "off".
# Links: M-INTEG, M-CUSTOM-PILOT, M-SDK-PY, R-INTEG.shrinkflation-parity.
# END_MODULE_CONTRACT
# START_MODULE_MAP
# Constants & types       ENV_VAR, PILOT_NAME, UNIT_PRIORITY, QuantitySpec, ParsedTitle
# decode_shrinkflation48() Strict LE decoder for 48 + 8*K wire format (matches SPEC.md)
# Pure-Python reference   py_clean_text, py_extract_quantities, py_extract_quantity,
#                         py_strip_quantity_tokens, py_quantities_conflict
# UnitPriceTelemetry      Privacy-safe counters (zero raw titles logged)
# UnitPriceAdapter        Drop-in opt-in wrapper (single + batch + deduplicated index)
# scrub_paths()           Redacts home/repo paths from diagnostics
# END_MODULE_MAP

from __future__ import annotations

import math
import os
import re
import struct
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

# START_BLOCK_CONSTANTS_AND_WIRE
ENV_VAR = "COMPARE_SPECBANK"
PILOT_NAME = "ru-unit-shrinkflation"
VALID_MODES = frozenset({"off", "shadow", "verified"})
MAX_SHRINKFLATION_BYTES = 65_536
MAX_SPANS = 512
MAX_BATCH_ITEMS = 4096
MAX_BATCH_BYTES = 15 * 1024 * 1024

UnitName = Literal["kg", "l", "pcs"]
UNIT_PRIORITY: tuple[UnitName, ...] = ("kg", "l", "pcs")
_FAM_TO_UNIT: dict[int, UnitName] = {1: "kg", 2: "l", 3: "pcs"}
_QUANTITY_REL_TOL = 1e-3
_QUANTITY_ABS_TOL = 1e-6
_MAX_MULTIPACK_COUNT = 1000
_MAX_EXACT_MICRO = 1 << 53  # 9_007_199_254_740_992: binary64 exact integer ceiling (S5-07)
_MAX_EXACT_MULTIPACK_MICRO = 1_000_000_000_000_000  # 1e9 canonical units (multipack float64 headroom)

FLAG_HAS_KG = 0x01
FLAG_HAS_L = 0x02
FLAG_HAS_PCS = 0x04
FLAG_AMBIG_KG = 0x08
FLAG_AMBIG_L = 0x10
FLAG_AMBIG_PCS = 0x20
FLAG_HAS_MULTIPACK = 0x40
FLAG_HAD_INVISIBLES = 0x80

_HDR_STRUCT = struct.Struct("<BBBBHHIIQQQQ")
_SPAN_STRUCT = struct.Struct("<II")
assert _HDR_STRUCT.size == 48
assert _SPAN_STRUCT.size == 8


@dataclass(frozen=True)
class QuantitySpec:
    """Normalized positive package quantity in canonical unit ('kg', 'l', or 'pcs')."""

    quantity: float
    unit: UnitName


@dataclass(frozen=True)
class ParsedTitle:
    """Decoded result for one cleaned product title."""

    quantities: dict[UnitName, float]
    spans: tuple[tuple[int, int], ...]
    cleaned_cp_len: int
    invisibles_stripped: int
    has_multipack: bool
    ambiguous_families: tuple[UnitName, ...]
    max_micro: int = 0


def get_mode(override: str | None = None) -> str:
    """Resolve COMPARE_SPECBANK mode; defaults to 'off' on unset or unknown values."""
    raw = os.environ.get(ENV_VAR, "off") if override is None else override
    norm = str(raw).strip().lower()
    return norm if norm in VALID_MODES else "off"


def decode_shrinkflation48(buf: bytes | bytearray | memoryview) -> ParsedTitle:
    """Strict 48 + 8*K LE wire decoder for custom-pilots/ru-unit-shrinkflation."""
    raw_mv = memoryview(buf)
    if not raw_mv.c_contiguous:
        raise ValueError("shrinkflation48: buffer must be C-contiguous")
    mv = raw_mv.cast("B")
    if mv.nbytes < 48:
        raise ValueError(f"shrinkflation48: expected >=48 bytes, got {mv.nbytes}")
    (
        ver,
        flags,
        primary_family,
        family_order,
        span_count,
        reserved,
        cleaned_cp_len,
        invisibles_stripped,
        kg_micro,
        l_micro,
        pcs_micro,
        primary_qty_micro,
    ) = _HDR_STRUCT.unpack_from(mv, 0)

    if ver != 1:
        raise ValueError(f"shrinkflation48: bad ver {ver}")
    if reserved != 0:
        raise ValueError(f"shrinkflation48: non-zero reserved {reserved}")
    if primary_family > 3:
        raise ValueError(f"shrinkflation48: bad primary_family {primary_family}")
    if (family_order & 0xC0) != 0:
        raise ValueError(f"shrinkflation48: reserved high bits in family_order 0x{family_order:02x}")
    if span_count > MAX_SPANS:
        raise ValueError(f"shrinkflation48: span_count {span_count} > {MAX_SPANS}")
    expected_len = 48 + span_count * 8
    if mv.nbytes != expected_len:
        raise ValueError(f"shrinkflation48: len {mv.nbytes} != expected {expected_len}")

    has_kg = (flags & FLAG_HAS_KG) != 0
    has_l = (flags & FLAG_HAS_L) != 0
    has_pcs = (flags & FLAG_HAS_PCS) != 0
    ambig_kg = (flags & FLAG_AMBIG_KG) != 0
    ambig_l = (flags & FLAG_AMBIG_L) != 0
    ambig_pcs = (flags & FLAG_AMBIG_PCS) != 0
    had_invis = (flags & FLAG_HAD_INVISIBLES) != 0

    if (has_kg and ambig_kg) or (has_l and ambig_l) or (has_pcs and ambig_pcs):
        raise ValueError(f"shrinkflation48: contradictory HAS/AMBIG flags 0x{flags:02x}")
    if has_kg != (kg_micro > 0) or has_l != (l_micro > 0) or has_pcs != (pcs_micro > 0):
        raise ValueError("shrinkflation48: HAS flags disagree with micro quantities")
    if had_invis != (invisibles_stripped > 0):
        raise ValueError("shrinkflation48: HAD_INVISIBLES disagrees with invisibles_stripped")

    micro_by_fam = {1: kg_micro, 2: l_micro, 3: pcs_micro}
    expected_primary_fam = 1 if has_kg else (2 if has_l else (3 if has_pcs else 0))
    expected_primary_micro = micro_by_fam[expected_primary_fam] if expected_primary_fam != 0 else 0
    if primary_family != expected_primary_fam or primary_qty_micro != expected_primary_micro:
        raise ValueError(
            f"shrinkflation48: primary_family={primary_family} / primary_qty_micro={primary_qty_micro} "
            f"violates kg>l>pcs priority (expected fam={expected_primary_fam}, micro={expected_primary_micro})"
        )

    quantities: dict[UnitName, float] = {}
    seen_fams: set[int] = set()
    saw_zero = False
    for shift in (0, 2, 4):
        fam = (family_order >> shift) & 0x03
        if fam == 0:
            saw_zero = True
            continue
        if saw_zero or fam in seen_fams:
            raise ValueError(f"shrinkflation48: malformed family_order 0x{family_order:02x}")
        seen_fams.add(fam)
        if micro_by_fam[fam] == 0:
            raise ValueError(f"shrinkflation48: family_order references absent family {fam}")
        quantities[_FAM_TO_UNIT[fam]] = micro_by_fam[fam] / 1_000_000

    expected_fams = {f for f, v in micro_by_fam.items() if v > 0}
    if seen_fams != expected_fams:
        raise ValueError("shrinkflation48: family_order does not match resolved families")

    spans: list[tuple[int, int]] = []
    off = 48
    for _ in range(span_count):
        s_cp, e_cp = _SPAN_STRUCT.unpack_from(mv, off)
        off += 8
        # W10-S5-03: Shortest valid quantity token (e.g. "1г" / "1g") is >= 2 cleaned scalars.
        if e_cp <= s_cp or (e_cp - s_cp) < 2 or e_cp > cleaned_cp_len:
            raise ValueError(f"shrinkflation48: invalid span [{s_cp}, {e_cp}) for cp_len={cleaned_cp_len}")
        spans.append((s_cp, e_cp))

    ambig_list: list[UnitName] = []
    if ambig_kg:
        ambig_list.append("kg")
    if ambig_l:
        ambig_list.append("l")
    if ambig_pcs:
        ambig_list.append("pcs")

    # W5R2-S4-01 / W10-S5-03: enforce span-count cardinality & multipack span width (>= 4 scalars, e.g. "2x1г")
    min_spans = len(seen_fams) + 2 * len(ambig_list)
    if span_count < min_spans:
        raise ValueError(
            f"shrinkflation48: span_count={span_count} < required minimum {min_spans} "
            f"(resolved={len(seen_fams)}, ambiguous={len(ambig_list)})"
        )
    if span_count > 0 and len(seen_fams) == 0 and len(ambig_list) == 0:
        raise ValueError(f"shrinkflation48: {span_count} span(s) present without any resolved or ambiguous family")
    has_multipack = (flags & FLAG_HAS_MULTIPACK) != 0
    if has_multipack and (span_count == 0 or not any((e_cp - s_cp) >= 4 for s_cp, e_cp in spans)):
        raise ValueError("shrinkflation48: FLAG_HAS_MULTIPACK requires at least one span >= 4 cleaned scalars")

    return ParsedTitle(
        quantities=quantities,
        spans=tuple(spans),
        cleaned_cp_len=cleaned_cp_len,
        invisibles_stripped=invisibles_stripped,
        has_multipack=has_multipack,
        ambiguous_families=tuple(ambig_list),
        max_micro=max(kg_micro, l_micro, pcs_micro),
    )
# END_BLOCK_CONSTANTS_AND_WIRE


# START_BLOCK_PURE_PYTHON_FALLBACK
# Standalone exact mirror of compare_connector.unit_price pure functions so the adapter works
# cleanly with zero external repo dependencies when --repo-path is absent.
_EDGE = "0-9a-zа-яё"
_NUM = r"(?:\d{1,12}(?:[.,]\d{1,6})?)"
_INT = r"(?:[1-9]\d{0,3})"
_INVISIBLE_FORMAT_RE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]+")

_UNIT_MAP: dict[str, tuple[UnitName, float]] = {
    "кг": ("kg", 1.0),
    "килограмм": ("kg", 1.0),
    "килограмма": ("kg", 1.0),
    "килограммов": ("kg", 1.0),
    "kg": ("kg", 1.0),
    "г": ("kg", 0.001),
    "гр": ("kg", 0.001),
    "грамм": ("kg", 0.001),
    "грамма": ("kg", 0.001),
    "граммов": ("kg", 0.001),
    "g": ("kg", 0.001),
    "gr": ("kg", 0.001),
    "gram": ("kg", 0.001),
    "grams": ("kg", 0.001),
    "л": ("l", 1.0),
    "литр": ("l", 1.0),
    "литра": ("l", 1.0),
    "литров": ("l", 1.0),
    "l": ("l", 1.0),
    "мл": ("l", 0.001),
    "ml": ("l", 0.001),
    "шт": ("pcs", 1.0),
    "штук": ("pcs", 1.0),
    "штуки": ("pcs", 1.0),
    "штука": ("pcs", 1.0),
    "pcs": ("pcs", 1.0),
    "pc": ("pcs", 1.0),
    "таб": ("pcs", 1.0),
    "табл": ("pcs", 1.0),
    "таблеток": ("pcs", 1.0),
    "таблетки": ("pcs", 1.0),
    "таблетка": ("pcs", 1.0),
    "капс": ("pcs", 1.0),
    "капсул": ("pcs", 1.0),
    "капсулы": ("pcs", 1.0),
    "капсула": ("pcs", 1.0),
    "рул": ("pcs", 1.0),
    "рулон": ("pcs", 1.0),
    "рулона": ("pcs", 1.0),
    "рулонов": ("pcs", 1.0),
}
_UNIT_ALT = "|".join(re.escape(u) for u in sorted(_UNIT_MAP, key=len, reverse=True))
_PACK_CONTAINER = (
    r"(?:шт|уп|упак(?:ов(?:ок|ки|ка))?|пач(?:ек|ки|ка)?|пакет(?:ик(?:ов|и|а)?|ов|а)?|"
    r"бут(?:ылок|ылки|ылка)?|бан(?:ок|ки|ка)?|рул(?:он(?:ов|а)?)?)"
)

_MULTIPACK_COUNT_FIRST = re.compile(
    rf"(?<![{_EDGE}])(?P<count>{_INT})(?:\s{{0,4}}{_PACK_CONTAINER}\.?)?\s{{0,4}}[x×х*]\s{{0,4}}"
    rf"(?P<num>{_NUM})(?P<gap>\s{{0,4}})(?P<unit>{_UNIT_ALT})(?P<dot>\.(?![{_EDGE}]))?(?![{_EDGE}])",
    re.IGNORECASE,
)
_MULTIPACK_PO = re.compile(
    rf"(?<![{_EDGE}])(?P<count>{_INT})(?:\s{{0,4}}{_PACK_CONTAINER}\.?)?\s{{1,4}}по\s{{1,4}}"
    rf"(?P<num>{_NUM})(?P<gap>\s{{0,4}})(?P<unit>{_UNIT_ALT})(?P<dot>\.(?![{_EDGE}]))?(?![{_EDGE}])",
    re.IGNORECASE,
)
_MULTIPACK_UNIT_FIRST = re.compile(
    rf"(?<![{_EDGE}])(?P<num>{_NUM})(?P<gap>\s{{0,4}})(?P<unit>{_UNIT_ALT})(?P<dot>\.(?:(?=[x×х*])|(?![{_EDGE}])))?"
    rf"\s{{0,4}}[x×х*]\s{{0,4}}(?P<count>{_INT})(?:\s{{0,4}}{_PACK_CONTAINER}\.?)?(?![{_EDGE}])",
    re.IGNORECASE,
)
_SINGLE_QTY = re.compile(
    rf"(?<![{_EDGE}])(?P<num>{_NUM})(?P<gap>\s{{0,4}})(?P<unit>{_UNIT_ALT})(?P<dot>\.(?![{_EDGE}]))?(?![{_EDGE}])",
    re.IGNORECASE,
)

_RANGE_BEFORE = re.compile(r"\d\s*[-–—]\s*$")
_CAPACITY_BEFORE = re.compile(
    rf"(?<![{_EDGE}])(?:до|от|макс(?:имальн\w*)?|нагрузк\w*|выдержива\w*|загрузк\w*|грузопод[ъь][её]мност\w*|весом\s+до)\s+$",
    re.IGNORECASE,
)
_RANGE_AFTER = re.compile(rf"\s*[-–—]\s*{_NUM}\s*(?:{_UNIT_ALT})(?![{_EDGE}])", re.IGNORECASE)
_YEAR_V_AFTER = re.compile(rf"^\.?\s*в\.?(?![{_EDGE}])", re.IGNORECASE)
_HORSEPOWER_AFTER = re.compile(rf"^\.?\s*с(?:\.|(?![{_EDGE}]))", re.IGNORECASE)
_COMPOUND_DENOM_AFTER = re.compile(
    rf"^\s*/\s*(?:[a-zа-яё]|{_NUM}\s*(?:ч(?:ас\w*)?|мин\w*|сек\w*|сут\w*|дн\w*|км|м[23]?|см[23]?)(?![{_EDGE}]))",
    re.IGNORECASE,
)
_TECH_ATTACHED_G_NUMS = frozenset(
    {"2", "3", "4", "5", "6", "2.4", "5.8", "8", "12", "16", "24", "32", "48", "64", "96", "128", "256", "512"}
)


def py_clean_text(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, str):
        return ""
    stripped = _INVISIBLE_FORMAT_RE.sub("", value)
    if stripped.isascii():
        return stripped
    return stripped if unicodedata.is_normalized("NFKC", stripped) else unicodedata.normalize("NFKC", stripped)


def _py_parse_positive(raw: str) -> float | None:
    try:
        number = float(raw.replace(",", "."))
    except ValueError:
        return None
    return number if math.isfinite(number) and number > 0 else None


def _py_is_false_positive(
    text: str, start: int, end: int, raw_num: str, gap: str, raw_unit: str, dot: str | None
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
    unit_lower = raw_unit.lower()
    norm_num = raw_num.replace(",", ".")
    if unit_lower == "л" and (dot or after.startswith(".")) and _HORSEPOWER_AFTER.match(after):
        return True
    if unit_lower == "g" and not gap:
        if norm_num in _TECH_ATTACHED_G_NUMS:
            return True
        if raw_unit == "G":
            if any(ch.islower() for ch in text):
                return True
            if norm_num.isdigit() and len(norm_num) <= 9 and int(norm_num) >= 2000:
                return True
    if unit_lower == "pc" and raw_unit == "PC" and not gap:
        return True
    if unit_lower == "г" and norm_num.isdigit() and len(norm_num) == 4:
        year = int(norm_num)
        if 1950 <= year <= 2099 and (year != 2000 or dot or _YEAR_V_AFTER.match(after)):
            return True
    return False


def _py_scan_quantity_matches(text: str) -> list[tuple[int, int, UnitName, float]]:
    cleaned = py_clean_text(text)
    if not cleaned:
        return []
    masked = list(cleaned)
    found: list[tuple[int, int, UnitName, float]] = []

    def _blank(s: int, e: int) -> None:
        for idx in range(s, e):
            masked[idx] = " "

    for pattern in (_MULTIPACK_COUNT_FIRST, _MULTIPACK_PO, _MULTIPACK_UNIT_FIRST):
        current = "".join(masked)
        for m in pattern.finditer(current):
            count = int(m.group("count"))
            if count < 1 or count > _MAX_MULTIPACK_COUNT:
                continue
            raw_num, raw_unit = m.group("num"), m.group("unit")
            amount = _py_parse_positive(raw_num)
            if amount is None:
                continue
            if _py_is_false_positive(
                cleaned, m.start(), m.end(), raw_num, m.group("gap"), raw_unit, m.group("dot")
            ):
                continue
            unit, factor = _UNIT_MAP[raw_unit.lower()]
            total = round(count * amount * factor, 6)
            if math.isfinite(total) and total > 0:
                found.append((m.start(), m.end(), unit, total))
                _blank(m.start(), m.end())

    current = "".join(masked)
    for m in _SINGLE_QTY.finditer(current):
        raw_num, raw_unit = m.group("num"), m.group("unit")
        amount = _py_parse_positive(raw_num)
        if amount is None:
            continue
        if _py_is_false_positive(
            cleaned, m.start(), m.end(), raw_num, m.group("gap"), raw_unit, m.group("dot")
        ):
            continue
        unit, factor = _UNIT_MAP[raw_unit.lower()]
        total = round(amount * factor, 6)
        if math.isfinite(total) and total > 0:
            found.append((m.start(), m.end(), unit, total))

    return found


def py_extract_quantities(value: Any) -> dict[UnitName, float]:
    grouped: dict[UnitName, list[float]] = {}
    for _s, _e, unit, amount in _py_scan_quantity_matches(py_clean_text(value)):
        grouped.setdefault(unit, []).append(amount)
    resolved: dict[UnitName, float] = {}
    for unit, values in grouped.items():
        first = values[0]
        if all(math.isclose(v, first, rel_tol=_QUANTITY_REL_TOL, abs_tol=_QUANTITY_ABS_TOL) for v in values[1:]):
            resolved[unit] = first
    return resolved


def py_extract_quantity(value: Any, *, preferred_unit: UnitName | None = None) -> QuantitySpec | None:
    quantities = py_extract_quantities(value)
    if not quantities:
        return None
    if preferred_unit is not None and preferred_unit in quantities:
        return QuantitySpec(quantity=quantities[preferred_unit], unit=preferred_unit)
    for unit in UNIT_PRIORITY:
        if unit in quantities:
            return QuantitySpec(quantity=quantities[unit], unit=unit)
    return None


def py_strip_quantity_tokens(text: str) -> str:
    cleaned = py_clean_text(text)
    if not cleaned:
        return ""
    matches = _py_scan_quantity_matches(cleaned)
    if not matches:
        return cleaned
    chars = list(cleaned)
    for s, e, _u, _a in matches:
        for idx in range(s, e):
            chars[idx] = " "
    return "".join(chars)


def py_quantities_conflict(
    asked: Mapping[UnitName, float] | str,
    stated: Mapping[UnitName, float] | str,
) -> bool:
    left = py_extract_quantities(asked) if isinstance(asked, str) else asked
    right = py_extract_quantities(stated) if isinstance(stated, str) else stated
    if not (left and right):
        return False
    for unit in left.keys() & right.keys():
        if not math.isclose(left[unit], right[unit], rel_tol=_QUANTITY_REL_TOL, abs_tol=_QUANTITY_ABS_TOL):
            return True
    return False


def scrub_paths(text: str, repo_path: Path | None = None) -> str:
    """Redact local repo and user-home paths from diagnostics and reports."""
    out = str(text)
    replacements: list[tuple[str, str]] = []
    if repo_path is not None:
        rp = str(repo_path.resolve())
        replacements.extend([
            (rp, "<REPO>"),
            (rp.replace("\\", "/"), "<REPO>"),
            (rp.replace("\\", "\\\\"), "<REPO>"),
        ])
    home = str(Path.home())
    if home:
        replacements.extend([
            (home, "<HOME>"),
            (home.replace("\\", "/"), "<HOME>"),
            (home.replace("\\", "\\\\"), "<HOME>"),
        ])
    for needle, token in replacements:
        if needle:
            out = out.replace(needle, token)
            out = out.replace(needle.lower(), token)
    out = re.sub(r"[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[^\\/\s\"':]+", "<HOME>", out, flags=re.IGNORECASE)
    out = re.sub(r"/(?:Users|home)/[^/\s\"':]+", "<HOME>", out)
    return out
# END_BLOCK_PURE_PYTHON_FALLBACK


# START_BLOCK_ADAPTER
@dataclass
class UnitPriceTelemetry:
    """Privacy-safe adapter telemetry (never stores raw product titles or paths)."""

    mode: str = "off"
    total_items: int = 0
    specbank_calls: int = 0
    specbank_ok: int = 0
    specbank_fallback: int = 0
    policy_python_routed: int = 0
    batch_calls: int = 0
    dedup_hits: int = 0
    shadow_checked: int = 0
    shadow_matches: int = 0
    shadow_mismatches: int = 0
    incompatible_banks: set[str] = field(default_factory=set)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "total_items": self.total_items,
            "specbank_calls": self.specbank_calls,
            "specbank_ok": self.specbank_ok,
            "specbank_fallback": self.specbank_fallback,
            "policy_python_routed": self.policy_python_routed,
            "batch_calls": self.batch_calls,
            "dedup_hits": self.dedup_hits,
            "shadow_checked": self.shadow_checked,
            "shadow_matches": self.shadow_matches,
            "shadow_mismatches": self.shadow_mismatches,
            "incompatible_banks_count": len(self.incompatible_banks),
        }


_FOUR_FRAC_DIGITS_RX = re.compile(r"[0-9][.,][0-9]{4}")
# Fast C-engine precheck for V2-S4-03: ASCII, Cyrillic, and common Russian punctuation never
# contain non-ASCII digits, non-ASCII whitespace, or non-Cyrillic lowercase letters.
_NON_BASIC_CYR_RX = re.compile(r"[^\x00-\x7FА-Яа-яЁё×–—]")


def _import_specbank_sdk() -> Any:
    """Lazily import local sdk/python/specbank ONLY when mode != 'off'."""
    repo_root = Path(__file__).resolve().parents[2]
    sdk_dir = str(repo_root / "sdk" / "python")
    if sdk_dir not in sys.path:
        sys.path.insert(0, sdk_dir)
    import specbank as sb_mod  # type: ignore[import-not-found]
    return sb_mod


def _bank_quarantine_key(gen: int, bank_pos: int) -> str:
    """Canonical quarantine identity shared identically across single and batch evaluations (S5-11)."""
    return f"gen={int(gen)}:bank={int(bank_pos)}"


def _needs_python_qty_route(parsed: ParsedTitle) -> bool:
    """True when multi-span isclose or large-magnitude binary64 rounding needs Python exactness (V2-S4-01, S5-07)."""
    return (
        len(parsed.spans) > 1
        or parsed.max_micro > _MAX_EXACT_MICRO
        or (parsed.has_multipack and parsed.max_micro >= _MAX_EXACT_MULTIPACK_MICRO)
    )


def _has_unsupported_unicode_for_slot(cleaned: str) -> bool:
    """True if cleaned text has non-ASCII non-basic-Cyrillic alnum/lower/Cyrillic symbols or non-ASCII whitespace (S5-02)."""
    if _NON_BASIC_CYR_RX.search(cleaned) is None:
        return False
    return any(
        ord(ch) > 127
        and (
            (
                (ch.isalnum() or ch.islower() or ("\u0400" <= ch <= "\u04ff"))
                and not ("\u0410" <= ch <= "\u044f" or ch in "\u0401\u0451")
            )
            or ch.isspace()
        )
        for ch in cleaned
    )


def _prep_title_for_slot(value: Any) -> tuple[bytes | None, str]:
    """Normalize NFKC ONLY for non-ASCII inputs and encode strict UTF-8 <= 65536 B.

    Routes 4+ fractional-digit inputs (V2-S4-02) and non-ASCII Unicode digits / non-Cyrillic
    lowercase letters (V2-S4-03) cleanly to Python fallback via (None, cleaned).
    """
    if isinstance(value, bool) or not isinstance(value, str):
        return None, ""
    if value.isascii():
        if ("." in value or "," in value) and _FOUR_FRAC_DIGITS_RX.search(value) is not None:
            return None, value
        raw = value.encode("ascii")
        return (raw if len(raw) <= MAX_SHRINKFLATION_BYTES else None), value
    # Strip invisibles prior to NFKC only if invisibles are present, matching unit_price._clean_text.
    cleaned = _INVISIBLE_FORMAT_RE.sub("", value) if _INVISIBLE_FORMAT_RE.search(value) else value
    if not unicodedata.is_normalized("NFKC", cleaned):
        cleaned = unicodedata.normalize("NFKC", cleaned)
    if ("." in cleaned or "," in cleaned) and _FOUR_FRAC_DIGITS_RX.search(cleaned) is not None:
        return None, cleaned
    if _has_unsupported_unicode_for_slot(cleaned):
        return None, cleaned
    try:
        raw = cleaned.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return None, cleaned
    if len(raw) > MAX_SHRINKFLATION_BYTES:
        return None, cleaned
    return raw, cleaned


def _apply_spans(cleaned: str, spans: Sequence[tuple[int, int]]) -> str:
    if not cleaned or not spans:
        return cleaned
    n = len(cleaned)
    chars = list(cleaned)
    for s_cp, e_cp in spans:
        if not (0 <= s_cp <= e_cp <= n):
            raise ValueError(f"span [{s_cp}, {e_cp}) out of bounds for cleaned len {n}")
        for idx in range(s_cp, e_cp):
            chars[idx] = " "
    return "".join(chars)


class UnitPriceAdapter:
    """Drop-in opt-in SpecBank wrapper for ru-marketplace-mcp unit_price extraction.

    - Mode 'off' (default): zero SDK imports, zero DLL/IPC loads, direct Python reference.
    - Mode 'shadow': returns Python's exact result while comparing against SpecBank without
      logging titles, quarantining any incompatible bank snapshot on mismatch.
    - Mode 'verified': evaluates via `custom-pilots/ru-unit-shrinkflation` (single or warm
      `sb_eval_batch`) with transparent pure-Python fallback on any SDK/wire/limit error.
    """

    def __init__(
        self,
        *,
        mode: str | None = None,
        root: str | os.PathLike[str] | None = None,
        state: str | os.PathLike[str] | None = None,
        pilots_dir: str | os.PathLike[str] | None = None,
        dll_path: str | os.PathLike[str] | None = None,
        bin_path: str | os.PathLike[str] | None = None,
        transport: str = "ffi",
        fallback_module: Any | None = None,
        client: Any | None = None,
    ) -> None:
        self.mode = get_mode(mode)
        self._fb_mod = fallback_module
        self.telemetry = UnitPriceTelemetry(mode=self.mode)
        self._client: Any | None = None
        self._owns_client = False

        if self.mode == "off":
            return

        try:
            sb_mod = _import_specbank_sdk()
            if client is not None:
                self._client = client
                self._owns_client = False
            else:
                effective_root = Path(root) if root is not None else Path(__file__).resolve().parents[2]
                effective_pilots = (
                    Path(pilots_dir)
                    if pilots_dir is not None
                    else (effective_root / "custom-pilots")
                )
                self._client = sb_mod.SpecBank(
                    root=effective_root,
                    state=state,
                    pilots_dir=effective_pilots,
                    dll_path=dll_path,
                    bin_path=bin_path,
                    transport=transport,
                    allow_degraded=False,
                )
                self._owns_client = True
        except Exception:
            self._client = None
            self._owns_client = False

    @property
    def specbank_active(self) -> bool:
        return self.mode != "off" and self._client is not None

    def close(self) -> None:
        if self._owns_client and self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
        self._client = None
        self._owns_client = False

    def __enter__(self) -> UnitPriceAdapter:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _fb_extract_quantities(self, value: Any) -> dict[UnitName, float]:
        if self._fb_mod is not None:
            return dict(self._fb_mod.extract_quantities(value))
        return py_extract_quantities(value)

    def _fb_strip_quantity_tokens(self, text: str) -> str:
        if self._fb_mod is not None:
            return str(self._fb_mod.strip_quantity_tokens(text))
        return py_strip_quantity_tokens(text)

    def _eval_one_specbank(
        self,
        raw: bytes,
        expected_cp_len: int,
        *,
        canary: bool = True,
    ) -> tuple[ParsedTitle | None, str | None]:
        """Evaluate one prepared input; validates wire + cp_len/invisibles before crediting ok (V2-S4-04/05, S5-11)."""
        if self._client is None:
            return None, None
        try:
            self.telemetry.specbank_calls += 1
            res = self._client.eval(PILOT_NAME, raw, canary=canary)
            bank_key = _bank_quarantine_key(res.meta.gen, res.meta.bank_pos)
            if bank_key in self.telemetry.incompatible_banks or not res.ok:
                return None, bank_key
            if res.meta.slot_ret != len(res.data):
                self.telemetry.incompatible_banks.add(bank_key)
                return None, bank_key
            try:
                parsed = decode_shrinkflation48(res.data)
            except ValueError:
                self.telemetry.incompatible_banks.add(bank_key)
                return None, bank_key
            # V2-S4-04: Adapter already stripped invisibles; response cp_len MUST match cleaned len.
            if parsed.cleaned_cp_len != expected_cp_len or parsed.invisibles_stripped != 0:
                self.telemetry.incompatible_banks.add(bank_key)
                return None, bank_key
            self.telemetry.specbank_ok += 1
            return parsed, bank_key
        except Exception:
            return None, None

    def extract_quantities(self, value: Any, *, canary: bool = True) -> dict[UnitName, float]:
        """Return unambiguous canonical quantities keyed by unit family in first-seen order."""
        self.telemetry.total_items += 1
        if isinstance(value, bool) or not isinstance(value, str):
            return {}
        if self.mode == "off":
            return self._fb_extract_quantities(value)

        raw, cleaned = _prep_title_for_slot(value)
        if raw is None:
            self.telemetry.policy_python_routed += 1
            return self._fb_extract_quantities(value)

        if self.mode == "shadow":
            py_res = self._fb_extract_quantities(value)
            parsed, bank_key = self._eval_one_specbank(raw, len(cleaned), canary=canary)
            if parsed is not None:
                # V2-S4-01 / S5-07: Multi-span or large-magnitude titles route to Python for binary64 exactness.
                if _needs_python_qty_route(parsed):
                    self.telemetry.policy_python_routed += 1
                else:
                    self.telemetry.shadow_checked += 1
                    if parsed.quantities == py_res and list(parsed.quantities.keys()) == list(py_res.keys()):
                        self.telemetry.shadow_matches += 1
                    else:
                        self.telemetry.shadow_mismatches += 1
                        if bank_key:
                            self.telemetry.incompatible_banks.add(bank_key)
            else:
                self.telemetry.specbank_fallback += 1
            return py_res

        # mode == "verified"
        parsed, _bank_key = self._eval_one_specbank(raw, len(cleaned), canary=canary)
        if parsed is None:
            self.telemetry.specbank_fallback += 1
            return self._fb_extract_quantities(value)
        # V2-S4-01 / S5-07: Preserve exact Python binary64 rounding on multi-span or large-magnitude titles.
        if _needs_python_qty_route(parsed):
            self.telemetry.policy_python_routed += 1
            return self._fb_extract_quantities(value)
        return dict(parsed.quantities)

    def extract_quantity(
        self,
        value: Any,
        *,
        preferred_unit: UnitName | None = None,
        canary: bool = True,
    ) -> QuantitySpec | None:
        """Pick primary unambiguous QuantitySpec (respecting preferred_unit), or None."""
        quantities = self.extract_quantities(value, canary=canary)
        if not quantities:
            return None
        if preferred_unit is not None and preferred_unit in quantities:
            return QuantitySpec(quantity=quantities[preferred_unit], unit=preferred_unit)
        for unit in UNIT_PRIORITY:
            if unit in quantities:
                return QuantitySpec(quantity=quantities[unit], unit=unit)
        return None

    def strip_quantity_tokens(self, text: str, *, canary: bool = True) -> str:
        """Replace validated quantity expressions with ASCII spaces in cleaned title."""
        self.telemetry.total_items += 1
        if isinstance(text, bool) or not isinstance(text, str):
            return ""
        if self.mode == "off":
            return self._fb_strip_quantity_tokens(text)

        raw, cleaned = _prep_title_for_slot(text)
        if not cleaned:
            return ""
        if raw is None:
            self.telemetry.policy_python_routed += 1
            return self._fb_strip_quantity_tokens(text)

        if self.mode == "shadow":
            py_res = self._fb_strip_quantity_tokens(text)
            parsed, bank_key = self._eval_one_specbank(raw, len(cleaned), canary=canary)
            if parsed is not None:
                try:
                    sb_res = _apply_spans(cleaned, parsed.spans)
                except ValueError:
                    self.telemetry.specbank_fallback += 1
                    if bank_key:
                        self.telemetry.incompatible_banks.add(bank_key)
                    return py_res
                self.telemetry.shadow_checked += 1
                if sb_res == py_res:
                    self.telemetry.shadow_matches += 1
                else:
                    self.telemetry.shadow_mismatches += 1
                    if bank_key:
                        self.telemetry.incompatible_banks.add(bank_key)
            else:
                self.telemetry.specbank_fallback += 1
            return py_res

        parsed, bank_key = self._eval_one_specbank(raw, len(cleaned), canary=canary)
        if parsed is None:
            self.telemetry.specbank_fallback += 1
            return self._fb_strip_quantity_tokens(text)
        try:
            return _apply_spans(cleaned, parsed.spans)
        except ValueError:
            if bank_key:
                self.telemetry.incompatible_banks.add(bank_key)
            self.telemetry.specbank_fallback += 1
            return self._fb_strip_quantity_tokens(text)

    def quantities_conflict(
        self,
        asked: Mapping[UnitName, float] | str,
        stated: Mapping[UnitName, float] | str,
    ) -> bool:
        """Positive-evidence-on-both-sides quantity conflict check across shared families."""
        left = self.extract_quantities(asked) if isinstance(asked, str) else asked
        right = self.extract_quantities(stated) if isinstance(stated, str) else stated
        if not (left and right):
            return False
        for unit in left.keys() & right.keys():
            if not math.isclose(left[unit], right[unit], rel_tol=_QUANTITY_REL_TOL, abs_tol=_QUANTITY_ABS_TOL):
                return True
        return False

    def extract_quantities_batch(
        self,
        titles: Sequence[Any],
        *,
        warm: bool = True,
        canary: bool = False,
        deduplicate: bool = False,
    ) -> list[dict[UnitName, float]]:
        """Batch-extract quantities for a list of titles in 1 FFI/IPC crossing per <=4096 items."""
        n = len(titles)
        if n == 0:
            return []
        self.telemetry.total_items += n
        if self.mode == "off":
            return [self._fb_extract_quantities(t) for t in titles]

        results: list[dict[UnitName, float] | None] = [None] * n
        unique_map: dict[bytes, int] = {}
        unique_raws: list[bytes] = []
        unique_cp_lens: list[int] = []
        unique_indices: list[list[int]] = []
        policy_indices: list[int] = []

        for idx, val in enumerate(titles):
            if isinstance(val, bool) or not isinstance(val, str):
                results[idx] = {}
                continue
            raw, cleaned = _prep_title_for_slot(val)
            if raw is None:
                policy_indices.append(idx)
                continue
            if deduplicate:
                slot_i = unique_map.get(raw)
                if slot_i is not None:
                    self.telemetry.dedup_hits += 1
                    unique_indices[slot_i].append(idx)
                else:
                    unique_map[raw] = len(unique_raws)
                    unique_raws.append(raw)
                    unique_cp_lens.append(len(cleaned))
                    unique_indices.append([idx])
            else:
                unique_raws.append(raw)
                unique_cp_lens.append(len(cleaned))
                unique_indices.append([idx])

        for idx in policy_indices:
            self.telemetry.policy_python_routed += 1
            results[idx] = self._fb_extract_quantities(titles[idx])

        if self.mode == "shadow":
            for grp in unique_indices:
                first_res = self._fb_extract_quantities(titles[grp[0]])
                for idx in grp:
                    results[idx] = dict(first_res)

        if not unique_raws or self._client is None:
            if unique_raws and self.mode == "verified":
                for grp in unique_indices:
                    self.telemetry.specbank_fallback += len(grp)
                    first_res = self._fb_extract_quantities(titles[grp[0]])
                    for idx in grp:
                        results[idx] = dict(first_res)
            elif unique_raws and self.mode == "shadow":
                for grp in unique_indices:
                    self.telemetry.specbank_fallback += len(grp)
            return [r if r is not None else {} for r in results]

        pos = 0
        total_u = len(unique_raws)
        while pos < total_u:
            sub_raws: list[bytes] = []
            sub_cp_lens: list[int] = []
            sub_groups: list[list[int]] = []
            sub_bytes = 16
            while pos < total_u and len(sub_raws) < MAX_BATCH_ITEMS:
                raw = unique_raws[pos]
                need = 4 + len(raw)
                if sub_raws and sub_bytes + need > MAX_BATCH_BYTES:
                    break
                sub_raws.append(raw)
                sub_cp_lens.append(unique_cp_lens[pos])
                sub_groups.append(unique_indices[pos])
                sub_bytes += need
                pos += 1

            sub_total_titles = sum(len(grp) for grp in sub_groups)
            staged_parsed: list[ParsedTitle | None] | None = None
            bank_key: str | None = None
            snapshot_failed = False

            try:
                self.telemetry.batch_calls += 1
                self.telemetry.specbank_calls += len(sub_raws)
                batch_res = self._client.eval_batch(
                    PILOT_NAME,
                    sub_raws,
                    canary=canary,
                    warm=warm,
                )
                snap = batch_res.snapshot
                bank_key = _bank_quarantine_key(snap.gen, snap.bank_pos)
                if len(batch_res.items) != len(sub_raws) or bank_key in self.telemetry.incompatible_banks:
                    snapshot_failed = True
                else:
                    cand_list: list[ParsedTitle | None] = []
                    snapshot_compromised = False
                    for exp_cp_len, item in zip(sub_cp_lens, batch_res.items):
                        if item.ok:
                            if item.slot_ret != len(item.data):
                                snapshot_compromised = True
                                cand_list.append(None)
                                continue
                            try:
                                cand = decode_shrinkflation48(item.data)
                            except ValueError:
                                snapshot_compromised = True
                                cand_list.append(None)
                                continue
                            if cand.cleaned_cp_len == exp_cp_len and cand.invisibles_stripped == 0:
                                cand_list.append(cand)
                            else:
                                snapshot_compromised = True
                                cand_list.append(None)
                        else:
                            cand_list.append(None)
                    if snapshot_compromised:
                        self.telemetry.incompatible_banks.add(bank_key)
                        snapshot_failed = True
                    else:
                        staged_parsed = cand_list
            except Exception:
                snapshot_failed = True
                staged_parsed = None

            if snapshot_failed or staged_parsed is None:
                self.telemetry.specbank_fallback += sub_total_titles
                if self.mode == "verified":
                    for grp in sub_groups:
                        fb_val = self._fb_extract_quantities(titles[grp[0]])
                        for idx in grp:
                            results[idx] = dict(fb_val)
            elif self.mode == "shadow":
                st_ok = 0
                st_policy = 0
                st_fb = 0
                st_chk = 0
                st_match = 0
                st_mismatch = 0
                for grp, parsed in zip(sub_groups, staged_parsed):
                    if parsed is None:
                        st_fb += len(grp)
                    elif _needs_python_qty_route(parsed):
                        st_ok += 1
                        st_policy += len(grp)
                    else:
                        st_chk += 1
                        py_ref = results[grp[0]]
                        if (
                            py_ref is not None
                            and parsed.quantities == py_ref
                            and list(parsed.quantities.keys()) == list(py_ref.keys())
                        ):
                            st_match += 1
                            st_ok += 1
                        else:
                            st_mismatch += 1
                if st_mismatch > 0:
                    if bank_key is not None:
                        self.telemetry.incompatible_banks.add(bank_key)
                    self.telemetry.shadow_checked += st_chk
                    self.telemetry.shadow_mismatches += st_mismatch
                    self.telemetry.specbank_fallback += sub_total_titles
                else:
                    self.telemetry.specbank_ok += st_ok
                    self.telemetry.policy_python_routed += st_policy
                    self.telemetry.specbank_fallback += st_fb
                    self.telemetry.shadow_checked += st_chk
                    self.telemetry.shadow_matches += st_match
            else:
                for grp, parsed in zip(sub_groups, staged_parsed):
                    if parsed is None:
                        self.telemetry.specbank_fallback += len(grp)
                        fb_val = self._fb_extract_quantities(titles[grp[0]])
                        for idx in grp:
                            results[idx] = dict(fb_val)
                    elif _needs_python_qty_route(parsed):
                        # V2-S4-01 / S5-07: Route multi-span or large-magnitude titles to Python.
                        self.telemetry.specbank_ok += 1
                        self.telemetry.policy_python_routed += len(grp)
                        fb_val = self._fb_extract_quantities(titles[grp[0]])
                        for idx in grp:
                            results[idx] = dict(fb_val)
                    else:
                        self.telemetry.specbank_ok += 1
                        for idx in grp:
                            results[idx] = dict(parsed.quantities)

        return [r if r is not None else {} for r in results]

    def strip_quantity_tokens_batch(
        self,
        titles: Sequence[str],
        *,
        warm: bool = True,
        canary: bool = False,
    ) -> list[str]:
        """Batch-strip validated quantity spans across a sequence of titles."""
        n = len(titles)
        if n == 0:
            return []
        self.telemetry.total_items += n
        if self.mode == "off":
            return [self._fb_strip_quantity_tokens(t) for t in titles]

        results: list[str | None] = [None] * n
        prepped: list[tuple[int, bytes, str]] = []
        for idx, t in enumerate(titles):
            if isinstance(t, bool) or not isinstance(t, str):
                results[idx] = ""
                continue
            raw, cleaned = _prep_title_for_slot(t)
            if not cleaned:
                results[idx] = ""
                continue
            if raw is None:
                self.telemetry.policy_python_routed += 1
                results[idx] = self._fb_strip_quantity_tokens(t)
                continue
            prepped.append((idx, raw, cleaned))

        if self.mode == "shadow":
            for idx, _raw, _cleaned in prepped:
                results[idx] = self._fb_strip_quantity_tokens(titles[idx])

        if not prepped or self._client is None:
            if prepped:
                self.telemetry.specbank_fallback += len(prepped)
                if self.mode == "verified":
                    for idx, _raw, _cleaned in prepped:
                        results[idx] = self._fb_strip_quantity_tokens(titles[idx])
            return [r if r is not None else "" for r in results]

        pos = 0
        while pos < len(prepped):
            sub: list[tuple[int, bytes, str]] = []
            sub_bytes = 16
            while pos < len(prepped) and len(sub) < MAX_BATCH_ITEMS:
                idx, raw, cleaned = prepped[pos]
                need = 4 + len(raw)
                if sub and sub_bytes + need > MAX_BATCH_BYTES:
                    break
                sub.append((idx, raw, cleaned))
                sub_bytes += need
                pos += 1

            staged_strs: list[str | None] | None = None
            bank_key: str | None = None
            snapshot_failed = False

            try:
                self.telemetry.batch_calls += 1
                self.telemetry.specbank_calls += len(sub)
                batch_res = self._client.eval_batch(
                    PILOT_NAME,
                    [r for _i, r, _c in sub],
                    canary=canary,
                    warm=warm,
                )
                snap = batch_res.snapshot
                bank_key = _bank_quarantine_key(snap.gen, snap.bank_pos)
                if len(batch_res.items) != len(sub) or bank_key in self.telemetry.incompatible_banks:
                    snapshot_failed = True
                else:
                    cand_strs: list[str | None] = []
                    snapshot_compromised = False
                    for (_orig_idx, _raw, cleaned), item in zip(sub, batch_res.items):
                        if item.ok:
                            if item.slot_ret != len(item.data):
                                snapshot_compromised = True
                                cand_strs.append(None)
                                continue
                            try:
                                parsed = decode_shrinkflation48(item.data)
                                if parsed.cleaned_cp_len == len(cleaned) and parsed.invisibles_stripped == 0:
                                    cand_strs.append(_apply_spans(cleaned, parsed.spans))
                                else:
                                    snapshot_compromised = True
                                    cand_strs.append(None)
                            except ValueError:
                                snapshot_compromised = True
                                cand_strs.append(None)
                        else:
                            cand_strs.append(None)
                    if snapshot_compromised:
                        self.telemetry.incompatible_banks.add(bank_key)
                        snapshot_failed = True
                    else:
                        staged_strs = cand_strs
            except Exception:
                snapshot_failed = True
                staged_strs = None

            if snapshot_failed or staged_strs is None:
                self.telemetry.specbank_fallback += len(sub)
                if self.mode == "verified":
                    for orig_idx, _raw, _cleaned in sub:
                        results[orig_idx] = self._fb_strip_quantity_tokens(titles[orig_idx])
            elif self.mode == "shadow":
                st_ok = 0
                st_fb = 0
                st_chk = 0
                st_match = 0
                st_mismatch = 0
                for (orig_idx, _raw, _cleaned), sb_str in zip(sub, staged_strs):
                    if sb_str is None:
                        st_fb += 1
                    else:
                        st_chk += 1
                        if sb_str == results[orig_idx]:
                            st_match += 1
                            st_ok += 1
                        else:
                            st_mismatch += 1
                if st_mismatch > 0:
                    if bank_key is not None:
                        self.telemetry.incompatible_banks.add(bank_key)
                    self.telemetry.shadow_checked += st_chk
                    self.telemetry.shadow_mismatches += st_mismatch
                    self.telemetry.specbank_fallback += len(sub)
                else:
                    self.telemetry.specbank_ok += st_ok
                    self.telemetry.specbank_fallback += st_fb
                    self.telemetry.shadow_checked += st_chk
                    self.telemetry.shadow_matches += st_match
            else:
                for (orig_idx, _raw, _cleaned), sb_str in zip(sub, staged_strs):
                    if sb_str is None:
                        self.telemetry.specbank_fallback += 1
                        results[orig_idx] = self._fb_strip_quantity_tokens(titles[orig_idx])
                    else:
                        self.telemetry.specbank_ok += 1
                        results[orig_idx] = sb_str

        return [r if r is not None else "" for r in results]
# END_BLOCK_ADAPTER
