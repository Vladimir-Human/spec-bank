# START_MODULE_CONTRACT
# Module: M-INTEG (integrations/humanizer_ru/hygiene_adapter.py)
# Purpose: Non-invasive opt-in SpecBank adapter for the provably identical narrow Russian prose
#   subset of humanizer-ru's `_strip_invisibles_chunk` using v1 built-in pilot `ru-text-hygiene`.
# Scope: Mode dispatch (`HUMANIZER_SPECBANK=off|shadow|verified`, default `off`), strict
#   narrow-alphabet + byte-cap eligibility guard, strict hygiene32 wire validation
#   (`normalized_spaces == 0 && normalized_punct == 0`), transparent pure-Python fallback,
#   bank-version mismatch quarantine, and zero-text-logging telemetry.
# Depends: Python 3.13 stdlib; optional local `sdk/python/specbank` loaded ONLY when mode != "off".
# Links: M-INTEG, M-SDK-PY, R-INTEG.humanizer-narrow-parity.
# END_MODULE_CONTRACT
# START_MODULE_MAP
# Constants & regexes     ENV_VAR, VALID_MODES, MAX_HYGIENE_BYTES, NARROW_PROSE_RX, DROP5_RX
# get_mode()              Read HUMANIZER_SPECBANK (default "off", unknown -> "off")
# is_narrow_prose_eligible() Exact narrow-alphabet + UTF-8 byte-cap guard (no slicing)
# strip_invisibles_chunk_py() Standalone pure-Python reference matching clean_paste.py:187-248
# strip_invisibles_narrow_subn() Pure-Python DROP5_RX.subn baseline for honest comparison
# HygieneTelemetry        Structured privacy-safe telemetry (never stores raw input text)
# HumanizerHygieneAdapter Context-managed adapter supporting single + batch eval with fallback
# scrub_paths()           Redacts home/repo paths from diagnostics and reports
# END_MODULE_MAP

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

# START_BLOCK_CONSTANTS_AND_GUARDS
ENV_VAR = "HUMANIZER_SPECBANK"
PILOT_NAME = "ru-text-hygiene"
VALID_MODES = frozenset({"off", "shadow", "verified"})
MAX_HYGIENE_BYTES = 131_072
MAX_BATCH_ITEMS = 4096
MAX_BATCH_BYTES = 15 * 1024 * 1024  # Leave headroom under 16 MiB SBQ1 cap

# Provably identical narrow prose subset between clean_paste._strip_invisibles_chunk
# and SpecBank built-in pilot `ru-text-hygiene` (SPEC-V2.md §5, real-integrations.md §2).
# No IGNORECASE. Excludes U+2800 (space spoofer), U+200D (emoji ZWJ), NBSP/NNBSP/thin/figure
# spaces, curly quotes, ellipsis, em-dash, bidi/format marks, variation selectors, and tags.
NARROW_PROSE_RX = re.compile(
    r"[\x09\x0A\x0D\x20-\x7EА-Яа-яЁё\u00AD\u200B\u200C\u2060\uFEFF]*"
)

# Exact 5 unconditional invisibles shared identically by both implementations on the narrow set.
DROP5_RX = re.compile(r"[\u00AD\u200B\u200C\u2060\uFEFF]")

# Pure-Python reference tables matching humanizer-ru clean_paste.py:83-102, 173-248.
_INVISIBLE_CPS = frozenset({
    0x200B, 0x2060, 0xFEFF, 0x00AD,
    0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069, 0x180E, 0x034F, 0x061C,
    0x2061, 0x2062, 0x2063, 0x2064,
    0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F,
    0xFFF9, 0xFFFA, 0xFFFB, 0xFFFC,
    0xE200, 0xE201, 0xE202, 0xE203, 0xE204, 0xEA01, 0xEA02,
})
_SPACE_SPOOFERS = frozenset({0x2800, 0x3164, 0xFFA0, 0x115F, 0x1160})
_WS = frozenset(
    " \t\n\r\v\f\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
    "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
)
_ZWJ = 0x200D
_ZWNJ = 0x200C

FallbackFn = Callable[[str, str, str], tuple[str, int]]
# END_BLOCK_CONSTANTS_AND_GUARDS


# START_BLOCK_REFERENCE_PY
def get_mode(override: str | None = None) -> str:
    """Resolve HUMANIZER_SPECBANK mode; defaults to 'off' on unset or unknown values."""
    raw = os.environ.get(ENV_VAR, "off") if override is None else override
    norm = str(raw).strip().lower()
    return norm if norm in VALID_MODES else "off"


def _is_emoji(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or 0x2B00 <= cp <= 0x2BFF
        or 0x2190 <= cp <= 0x21FF
        or 0x25A0 <= cp <= 0x25FF
        or cp in (
            0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139,
            0x2934, 0x2935, 0x3030, 0x303D, 0x3297, 0x3299,
        )
        or 0x1F3FB <= cp <= 0x1F3FF
    )


def _ignorable_ahead(cp: int) -> bool:
    return (
        cp in _INVISIBLE_CPS
        or cp in _SPACE_SPOOFERS
        or cp in (_ZWJ, _ZWNJ)
        or 0xFE00 <= cp <= 0xFE0F
        or 0xE0000 <= cp <= 0xE007F
        or 0xE0100 <= cp <= 0xE01EF
    )


def strip_invisibles_chunk_py(chunk: str, prev_ch: str = "", next_ch: str = "") -> tuple[str, int]:
    """Pure-Python reference matching humanizer-ru clean_paste._strip_invisibles_chunk."""
    next_kept_pos = -1

    def _next_kept(idx: int) -> str:
        nonlocal next_kept_pos
        if next_kept_pos < idx:
            next_kept_pos = idx
            while next_kept_pos < len(chunk) and _ignorable_ahead(ord(chunk[next_kept_pos])):
                next_kept_pos += 1
        return chunk[next_kept_pos] if next_kept_pos < len(chunk) else next_ch

    out: list[str] = []
    removed = 0
    in_flag = False
    for i, ch in enumerate(chunk):
        cp = ord(ch)
        if in_flag and 0xE0020 <= cp <= 0xE007F:
            out.append(ch)
            if cp == 0xE007F:
                in_flag = False
            continue
        left_c = out[-1] if out else prev_ch
        if cp in (0x1F3F4, 0x1F3F3):
            in_flag = True
        elif not (in_flag and cp == 0xFE0F and left_c and ord(left_c) in (0x1F3F4, 0x1F3F3)):
            in_flag = False
        if cp in _SPACE_SPOOFERS:
            removed += 1
            if left_c and left_c not in _WS:
                right_c = _next_kept(i + 1)
                if right_c and right_c not in _WS:
                    out.append(" ")
            continue
        if (
            cp in _INVISIBLE_CPS
            or 0xFE00 <= cp <= 0xFE0E
            or 0xE0000 <= cp <= 0xE007F
            or 0xE0100 <= cp <= 0xE01EF
        ):
            removed += 1
            continue
        if cp == 0xFE0F:
            right_c = _next_kept(i + 1)
            if (left_c and _is_emoji(left_c)) or (
                bool(left_c) and left_c in "0123456789#*" and right_c == "\u20e3"
            ):
                out.append(ch)
                continue
            removed += 1
            continue
        if cp in (_ZWJ, _ZWNJ):
            if cp == _ZWJ:
                if out:
                    prev_ok = _is_emoji(out[-1]) or (
                        out[-1] == "\ufe0f"
                        and (
                            (len(out) >= 2 and _is_emoji(out[-2]))
                            or (len(out) == 1 and bool(prev_ch) and _is_emoji(prev_ch))
                        )
                    )
                else:
                    prev_ok = bool(prev_ch) and _is_emoji(prev_ch)
                right_c = _next_kept(i + 1)
                if prev_ok and right_c and _is_emoji(right_c):
                    out.append(ch)
                    continue
            removed += 1
            continue
        out.append(ch)
    return "".join(out), removed


def strip_invisibles_narrow_subn(chunk: str) -> tuple[str, int]:
    """Pure-Python regex baseline on the narrow 5-char subset (honest comparison baseline)."""
    return DROP5_RX.subn("", chunk)


def encode_narrow_prose_if_eligible(chunk: str) -> tuple[bytes | None, str | None]:
    """Return (utf8_bytes, None) iff chunk fits the narrow prose alphabet and <= 131072 bytes.

    Never slices or truncates input; returns (None, reason) on any non-narrow or oversized chunk.
    """
    if not isinstance(chunk, str):
        return None, "non_str"
    if NARROW_PROSE_RX.fullmatch(chunk) is None:
        return None, "non_narrow"
    try:
        raw = chunk.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return None, "invalid_utf8"
    if len(raw) > MAX_HYGIENE_BYTES:
        return None, "too_large"
    return raw, None


def is_narrow_prose_eligible(chunk: str) -> bool:
    """True iff chunk belongs strictly to the provably-identical narrow prose subset."""
    raw, _reason = encode_narrow_prose_if_eligible(chunk)
    return raw is not None


def scrub_paths(text: str, repo_path: Path | None = None) -> str:
    """Redact local repo and user-home paths from human-readable or JSON diagnostic text."""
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
# END_BLOCK_REFERENCE_PY


# START_BLOCK_ADAPTER
@dataclass
class HygieneTelemetry:
    """Privacy-safe telemetry counters (NEVER stores raw text or paths)."""

    mode: str = "off"
    total_chunks: int = 0
    eligible_chunks: int = 0
    ineligible_non_narrow: int = 0
    ineligible_too_large: int = 0
    specbank_calls: int = 0
    specbank_ok: int = 0
    specbank_fallback: int = 0
    guard_rejections: int = 0
    shadow_checked: int = 0
    shadow_matches: int = 0
    shadow_mismatches: int = 0
    incompatible_banks: set[str] = field(default_factory=set)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "total_chunks": self.total_chunks,
            "eligible_chunks": self.eligible_chunks,
            "ineligible_non_narrow": self.ineligible_non_narrow,
            "ineligible_too_large": self.ineligible_too_large,
            "specbank_calls": self.specbank_calls,
            "specbank_ok": self.specbank_ok,
            "specbank_fallback": self.specbank_fallback,
            "guard_rejections": self.guard_rejections,
            "shadow_checked": self.shadow_checked,
            "shadow_matches": self.shadow_matches,
            "shadow_mismatches": self.shadow_mismatches,
            "incompatible_banks_count": len(self.incompatible_banks),
        }


def _bank_quarantine_key(gen: int, bank_pos: int) -> str:
    """Canonical quarantine identity shared identically across single and batch calls (S5-11)."""
    return f"gen={int(gen)}:bank={int(bank_pos)}"


def _import_specbank_sdk() -> tuple[Any, Any]:
    """Lazily import local sdk/python/specbank ONLY when mode != 'off'."""
    repo_root = Path(__file__).resolve().parents[2]
    sdk_dir = str(repo_root / "sdk" / "python")
    if sdk_dir not in sys.path:
        sys.path.insert(0, sdk_dir)
    import specbank as sb_mod  # type: ignore[import-not-found]
    return sb_mod, sb_mod.decode_hygiene32


class HumanizerHygieneAdapter:
    """Non-invasive opt-in SpecBank wrapper for humanizer-ru narrow prose invisible stripping.

    - Mode 'off' (default): zero SDK imports, zero DLL/subprocess loads, direct Python fallback.
    - Mode 'shadow': returns Python's exact result; compares eligible narrow chunks against
      `ru-text-hygiene` without logging text and disables incompatible bank versions on mismatch.
    - Mode 'verified': uses `ru-text-hygiene` ONLY for narrow-alphabet chunks fitting <= 131072 B,
      verifying `normalized_spaces == 0 && normalized_punct == 0`, with transparent Python fallback.
    """

    def __init__(
        self,
        *,
        mode: str | None = None,
        root: str | os.PathLike[str] | None = None,
        state: str | os.PathLike[str] | None = None,
        dll_path: str | os.PathLike[str] | None = None,
        bin_path: str | os.PathLike[str] | None = None,
        transport: str = "ffi",
        verify_drop5: bool = True,
        fallback_fn: FallbackFn | None = None,
        client: Any | None = None,
    ) -> None:
        self.mode = get_mode(mode)
        self.verify_drop5 = bool(verify_drop5)
        self._fallback: FallbackFn = fallback_fn if fallback_fn is not None else strip_invisibles_chunk_py
        self.telemetry = HygieneTelemetry(mode=self.mode)
        self._client: Any | None = None
        self._owns_client = False
        self._decode_hygiene32: Any | None = None

        if self.mode == "off":
            return

        try:
            sb_mod, decode_fn = _import_specbank_sdk()
            self._decode_hygiene32 = decode_fn
            if client is not None:
                self._client = client
                self._owns_client = False
            else:
                effective_root = Path(root) if root is not None else Path(__file__).resolve().parents[2]
                self._client = sb_mod.SpecBank(
                    root=effective_root,
                    state=state,
                    dll_path=dll_path,
                    bin_path=bin_path,
                    transport=transport,
                    allow_degraded=False,
                )
                self._owns_client = True
        except Exception:
            # Transparent fallback if SDK, DLL, or initialized state is unavailable.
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

    def __enter__(self) -> HumanizerHygieneAdapter:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _validate_decoded(
        self,
        raw_in_len: int,
        slot_ret: int,
        data: bytes,
        chunk: str,
    ) -> tuple[str, int] | None:
        if self._decode_hygiene32 is None:
            return None
        if slot_ret != len(data) or slot_ret < 32:
            return None
        try:
            dec = self._decode_hygiene32(data)
        except Exception:
            return None
        clean_len = int(dec["clean_len"])
        if slot_ret != 32 + clean_len or clean_len > raw_in_len:
            return None
        # Mandatory narrow-subset safety guard (SPEC-V2.md §5):
        if dec["normalized_spaces"] != 0 or dec["normalized_punct"] != 0:
            self.telemetry.guard_rejections += 1
            return None
        result = (str(dec["clean_utf8"]), int(dec["stripped_invisibles"]))
        if self.verify_drop5:
            expected = strip_invisibles_narrow_subn(chunk)
            if result != expected:
                self.telemetry.guard_rejections += 1
                return None
        return result

    def strip_invisibles_chunk(
        self,
        chunk: str,
        prev_ch: str = "",
        next_ch: str = "",
        *,
        canary: bool = True,
    ) -> tuple[str, int]:
        """Drop-in compatible dispatcher for clean_paste._strip_invisibles_chunk on prose."""
        self.telemetry.total_chunks += 1
        if self.mode == "off":
            return self._fallback(chunk, prev_ch, next_ch)

        raw, reason = encode_narrow_prose_if_eligible(chunk)
        if raw is None:
            if reason == "too_large":
                self.telemetry.ineligible_too_large += 1
            else:
                self.telemetry.ineligible_non_narrow += 1
            return self._fallback(chunk, prev_ch, next_ch)

        self.telemetry.eligible_chunks += 1

        if self.mode == "shadow":
            py_res = self._fallback(chunk, prev_ch, next_ch)
            if self._client is None:
                self.telemetry.specbank_fallback += 1
                return py_res
            try:
                self.telemetry.specbank_calls += 1
                res = self._client.eval(PILOT_NAME, raw, canary=canary)
                bank_key = _bank_quarantine_key(res.meta.gen, res.meta.bank_pos)
                if bank_key in self.telemetry.incompatible_banks:
                    self.telemetry.specbank_fallback += 1
                else:
                    self.telemetry.shadow_checked += 1
                    if res.ok:
                        val = self._validate_decoded(len(raw), res.meta.slot_ret, res.data, chunk)
                        if val == py_res:
                            self.telemetry.shadow_matches += 1
                            self.telemetry.specbank_ok += 1
                        else:
                            self.telemetry.shadow_mismatches += 1
                            self.telemetry.incompatible_banks.add(bank_key)
                    else:
                        self.telemetry.shadow_mismatches += 1
                        self.telemetry.incompatible_banks.add(bank_key)
            except Exception:
                self.telemetry.specbank_fallback += 1
            return py_res

        # mode == "verified"
        if self._client is None:
            self.telemetry.specbank_fallback += 1
            return self._fallback(chunk, prev_ch, next_ch)

        val: tuple[str, int] | None = None
        try:
            self.telemetry.specbank_calls += 1
            res = self._client.eval(PILOT_NAME, raw, canary=canary)
            bank_key = _bank_quarantine_key(res.meta.gen, res.meta.bank_pos)
            if bank_key not in self.telemetry.incompatible_banks and res.ok:
                cand = self._validate_decoded(len(raw), res.meta.slot_ret, res.data, chunk)
                if cand is None:
                    self.telemetry.incompatible_banks.add(bank_key)
                else:
                    val = cand
        except Exception:
            val = None

        if val is not None:
            self.telemetry.specbank_ok += 1
            return val
        self.telemetry.specbank_fallback += 1
        return self._fallback(chunk, prev_ch, next_ch)

    def strip_invisibles_batch(
        self,
        chunks: Sequence[str],
        *,
        prev_chars: Sequence[str] | None = None,
        next_chars: Sequence[str] | None = None,
        warm: bool = True,
        canary: bool = False,
    ) -> list[tuple[str, int]]:
        """Batch-process prose chunks with strict order preservation and transparent fallback."""
        n = len(chunks)
        if n == 0:
            return []
        prevs = prev_chars if prev_chars is not None else [""] * n
        nexts = next_chars if next_chars is not None else [""] * n
        if len(prevs) != n or len(nexts) != n:
            raise ValueError("prev_chars and next_chars must match len(chunks)")

        self.telemetry.total_chunks += n
        if self.mode == "off":
            return [self._fallback(chunks[i], prevs[i], nexts[i]) for i in range(n)]

        results: list[tuple[str, int] | None] = [None] * n
        eligible: list[tuple[int, bytes]] = []
        for idx, ch in enumerate(chunks):
            raw, reason = encode_narrow_prose_if_eligible(ch)
            if raw is None:
                if reason == "too_large":
                    self.telemetry.ineligible_too_large += 1
                else:
                    self.telemetry.ineligible_non_narrow += 1
                results[idx] = self._fallback(ch, prevs[idx], nexts[idx])
            else:
                self.telemetry.eligible_chunks += 1
                eligible.append((idx, raw))

        if self.mode == "shadow":
            for idx, _raw in eligible:
                results[idx] = self._fallback(chunks[idx], prevs[idx], nexts[idx])

        if not eligible or self._client is None:
            if eligible and self.mode in ("verified", "shadow"):
                self.telemetry.specbank_fallback += len(eligible)
                if self.mode == "verified":
                    for idx, _raw in eligible:
                        results[idx] = self._fallback(chunks[idx], prevs[idx], nexts[idx])
            return [r for r in results if r is not None]

        # Split eligible items into bounded SBQ1 batches (<= 4096 items, <= 15 MiB payload).
        pos = 0
        while pos < len(eligible):
            sub: list[tuple[int, bytes]] = []
            sub_bytes = 16
            while pos < len(eligible) and len(sub) < MAX_BATCH_ITEMS:
                idx, raw = eligible[pos]
                need = 4 + len(raw)
                if sub and sub_bytes + need > MAX_BATCH_BYTES:
                    break
                sub.append((idx, raw))
                sub_bytes += need
                pos += 1

            staged_vals: list[tuple[str, int]] | None = None
            bank_key: str | None = None
            snapshot_failed = False
            snapshot_compromised = False
            invalid_count = 0

            try:
                self.telemetry.specbank_calls += len(sub)
                batch_res = self._client.eval_batch(
                    PILOT_NAME,
                    [raw for _idx, raw in sub],
                    canary=canary,
                    warm=warm,
                )
                snap = batch_res.snapshot
                bank_key = _bank_quarantine_key(snap.gen, snap.bank_pos)
                if len(batch_res.items) != len(sub) or bank_key in self.telemetry.incompatible_banks:
                    snapshot_failed = True
                else:
                    cand_vals: list[tuple[str, int]] = []
                    for (orig_idx, raw), item in zip(sub, batch_res.items):
                        chunk_text = chunks[orig_idx]
                        val = (
                            self._validate_decoded(len(raw), item.slot_ret, item.data, chunk_text)
                            if item.ok
                            else None
                        )
                        if val is None:
                            invalid_count += 1
                        else:
                            cand_vals.append(val)
                    if invalid_count > 0:
                        self.telemetry.incompatible_banks.add(bank_key)
                        snapshot_compromised = True
                        snapshot_failed = True
                    else:
                        staged_vals = cand_vals
            except Exception:
                snapshot_failed = True
                staged_vals = None

            if self.mode == "shadow":
                if snapshot_failed or staged_vals is None:
                    if snapshot_compromised:
                        self.telemetry.shadow_checked += len(sub)
                        self.telemetry.shadow_mismatches += invalid_count
                    self.telemetry.specbank_fallback += len(sub)
                else:
                    mismatches = sum(
                        1 for (orig_idx, _raw), val in zip(sub, staged_vals) if val != results[orig_idx]
                    )
                    self.telemetry.shadow_checked += len(sub)
                    if mismatches > 0:
                        if bank_key is not None:
                            self.telemetry.incompatible_banks.add(bank_key)
                        self.telemetry.shadow_mismatches += mismatches
                        self.telemetry.specbank_fallback += len(sub)
                    else:
                        self.telemetry.shadow_matches += len(sub)
                        self.telemetry.specbank_ok += len(sub)
            else:
                if snapshot_failed or staged_vals is None:
                    self.telemetry.specbank_fallback += len(sub)
                    for orig_idx, _raw in sub:
                        results[orig_idx] = self._fallback(
                            chunks[orig_idx], prevs[orig_idx], nexts[orig_idx]
                        )
                else:
                    self.telemetry.specbank_ok += len(sub)
                    for (orig_idx, _raw), val in zip(sub, staged_vals):
                        results[orig_idx] = val

        return [r if r is not None else ("", 0) for r in results]
# END_BLOCK_ADAPTER
