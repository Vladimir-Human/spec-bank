#!/usr/bin/env python3
# START_MODULE_CONTRACT
# Module: M-INTEG (integrations/ru_marketplace/verify_parity.py)
# Purpose: Read-only 100% parity verifier and ABBA/BAAB 1,000-title batch benchmark harness
#   comparing SpecBank `custom-pilots/ru-unit-shrinkflation` against `ru-marketplace-mcp`'s
#   real `unit_price.py` and ALL test vectors from `tests/test_unit_price.py`.
# Scope: Strictly read-only on upstream `--repo-path` (zero edits, `dont_write_bytecode=True`);
#   gracefully skips upstream repo vectors when `--repo-path` is omitted; scrubs all local/user
#   paths from JSON output.
# Depends: Python 3.13 stdlib, integrations.ru_marketplace.unit_price_adapter, SpecBank CLI/DLL.
# Links: M-INTEG, M-CUSTOM-PILOT, R-INTEG.shrinkflation-parity.
# END_MODULE_CONTRACT
# START_MODULE_MAP
# BUILTIN_PARITY_VECTORS     Self-contained 44-vector marketplace parity corpus (no repo needed)
# load_upstream_unit_price() Read-only loader for compare_connector.unit_price without bytecode writes
# extract_upstream_test_vectors() AST extractor reading 100% of test_unit_price.py string/pair vectors
# build_catalog_1000()       Realistic 1,000-title Russian marketplace batch benchmark corpus
# ensure_custom_pilot_state() Initializes temporary SpecBank state for ru-unit-shrinkflation
# run_parity_and_bench()     Executes 100% parity + conflict + ReDoS + ABBA 1,000-title benchmark
# main()                     CLI (`--repo-path`, `--state`, `--bin`, `--dll`, `--json`)
# END_MODULE_MAP

from __future__ import annotations

import argparse
import ast
import contextlib
import importlib.util
import itertools
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from integrations.ru_marketplace.unit_price_adapter import (  # noqa: E402
    PILOT_NAME,
    UNIT_PRIORITY,
    UnitPriceAdapter,
    py_extract_quantities,
    py_extract_quantity,
    py_quantities_conflict,
    py_strip_quantity_tokens,
    scrub_paths,
)

# START_BLOCK_BUILTIN_VECTORS
BUILTIN_PARITY_VECTORS: list[str] = [
    "Кофе в зернах 250 г",
    "Кофе в зернах 500 гр.",
    "Lavazza Qualita Oro 1000g",
    "Чай черный 100 g",
    "Кофе в зернах 1 кг",
    "Крупа гречневая 1,5 кг",
    "Корм сухой 2.5 kg",
    "Молоко пастеризованное 930 мл",
    "Вода минеральная 500ml",
    "Молоко 1 л",
    "Сок апельсиновый 1,5 л",
    "Масло моторное 4 L",
    "Яйца куриные С1 30 шт",
    "Яйца 10 шт.",
    "Батарейки AA 12 pcs",
    "Таблетки для посудомоечной машины Finish 60 таб",
    "Капсулы для стирки Tide 30 капс",
    "Бумага туалетная Zewa 8 рул",
    "Вода газированная 6 × 0.5 л",
    "Вода негазированная 6x500 мл",
    "Корм влажный для кошек 12x85 г",
    "Корм влажный 12 × 85 г",
    "Кофе молотый 2 х 250 гр",
    "Вода питьевая 6 шт по 0,5 л",
    "Корм 24 пакетика по 85 г",
    "Салфетки влажные 3 x 20 шт",
    "Кофе в зернах 1 кг (1000 г)",
    "Подгузники Pampers Premium Care для малышей 11-16 кг, 5 размер XL, 44 шт",
    "Смартфон Samsung Galaxy S25 5G 128 ГБ",
    "Роутер Keenetic 2.4 ГГц 5 ГГц Wi-Fi 6",
    "Блок питания 100 Вт USB-C",
    "Монитор игровой 1000 гц OLED",
    "Пауэрбанк Xiaomi 2000 мАч",
    "Смартфон Redmi Note 14 4G 256 ГБ",
    "Процессор AMD Ryzen 5 5600G OEM",
    "Видеокарта RTX 3060 12G GDDR6",
    "Автокресло Cybex Sirona G i-Size гр.0-1 (0-18 кг)",
    "Стиральная машина загрузка до 7 кг",
    "Стул офисный нагрузка до 120 кг",
    "Модель 2025 г. выпуска",
    "Книга издание 2024 г.",
    "Кофе в зернах Lavazza Qualita Oro",
    "Кофе в зернах 250 г / 500 г / 1 кг",
    "Чай 100 г или 200 г",
    "Кофе 500\u200b г",
    "Молоко 1\ufeff л",
    "AMD RYZEN 5 8500G",
    "AMD RYZEN 5 5500G",
    "AMD ATHLON 3000G",
    "Триммер бензиновый 3.5 л.с.",
    "Мотоблок 7 л.с.",
    "Бумага офисная А4 80 г/м2 500 листов",
    "Увлажнитель воздуха 300 мл/ч",
    "Утюг паровой 20 г/мин",
    "Насос 50 л/мин",
    "Автомобиль 2000 г.в.",
    "Молоко 1 л с крышкой",
    "Кофе в зернах 2000 г",
    "LAVAZZA 1000G",
    "Процессор Intel 6PC+8EC",
    "Вода минеральная 500 мл × 6 бут.",
    "Набор 500 мл + 250 г + 2 шт",
]

BUILTIN_CONFLICT_PAIRS: list[tuple[str, str, bool]] = [
    ("кофе в зернах 1 кг", "кофе в зернах 250 г", True),
    ("кофе в зернах 1 кг", "кофе в зернах 900 г", True),
    ("кофе в зернах 1 кг", "кофе в зернах 1000 г", False),
    ("яйца 30 шт", "яйца 10 шт", True),
    ("яйца 30 шт", "яйца 30 шт", False),
    ("кофе в зернах", "кофе в зернах 250 г", False),
    ("кофе в зернах 1 кг", "кофе в зернах арабика", False),
]


def build_catalog_1000() -> list[str]:
    """Generate 1,000 realistic Russian marketplace product titles for ABBA batch benchmarking."""
    templates = [
        "Кофе в зернах Lavazza Qualita Oro {n} г",
        "Молоко ультрапастеризованное Домик в деревне 3.2% {v} мл",
        "Вода питьевая Святой Источник {c} шт по 0,5 л",
        "Корм влажный для кошек Whiskas {c}x85 г говядина",
        "Подгузники Pampers Premium Care 11-16 кг, размер 5, {p} шт",
        "Процессор AMD RYZEN 5 8500G OEM AM5 партия {idx}",
        "Триммер бензиновый Patriot 3.5 л.с. модель {idx}",
        "Бумага офисная SvetoCopy А4 80 г/м2 {p} листов",
        "Увлажнитель воздуха Xiaomi 300 мл/ч Smart {idx}",
        "Стиральная машина LG загрузка до 7 кг 1200 об/мин #{idx}",
        "Кофе в зернах Paulig Arabica 1 кг (1000 г) упаковка {idx}",
        "Таблетки для посудомоечной машины Finish All in 1 {p} таб",
        "Капсулы для стирки Tide Альпийская свежесть {p} капс",
        "Вода газированная Боржоми 500 мл × {c} бут.",
        "Автокресло Cybex Sirona 0-18 кг группа 0/1 модель 2025 г. #{idx}",
        "Смартфон Samsung Galaxy S25 5G 256 ГБ черный #{idx}",
        "Масло моторное синтетическое Лукойл 5W-40 {l} л",
        "Бумага туалетная Zewa Deluxe 3 слоя {p} рул",
        "Утюг паровой Tefal 20 г/мин 2400 Вт серия {idx}",
        "Кофе молотый Jacobs Monarch 2 х 250 гр акция {idx}",
    ]
    out: list[str] = []
    for i in range(1000):
        tpl = templates[i % len(templates)]
        out.append(
            tpl.format(
                n=200 + (i % 8) * 100,
                v=900 + (i % 4) * 30,
                c=2 + (i % 11),
                p=10 + (i % 9) * 6,
                l=1 + (i % 5),
                idx=i + 1,
            )
        )
    return out
# END_BLOCK_BUILTIN_VECTORS


# START_BLOCK_UPSTREAM_READONLY
def load_upstream_unit_price(repo_path: Path) -> Any | None:
    """Read-only load of compare_connector.unit_price (stubbing only MarketOffer if needed)."""
    unit_price_py = (
        repo_path / "packages" / "compare-connector" / "src" / "compare_connector" / "unit_price.py"
    )
    if not unit_price_py.is_file():
        return None
    old_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    injected: list[str] = []
    try:
        # Provide lightweight stub for compare_connector.models_output.MarketOffer so loading
        # works in stdlib-only Python without pydantic/fastmcp installed AND without writing pyc.
        if "compare_connector" not in sys.modules:
            pkg = types.ModuleType("compare_connector")
            pkg.__path__ = []
            sys.modules["compare_connector"] = pkg
            injected.append("compare_connector")
        if "compare_connector.models_output" not in sys.modules:
            mo = types.ModuleType("compare_connector.models_output")

            @dataclass
            class _StubMarketOffer:
                source: str = ""
                product_id: str = ""
                title: str = ""
                price_rub: float | None = None
                currency: str = "rub"
                price_kind: str | None = None
                unit_price_rub: float | None = None
                unit_price_unit: str | None = None
                package_quantity: float | None = None

            mo.MarketOffer = _StubMarketOffer  # type: ignore[attr-defined]
            sys.modules["compare_connector.models_output"] = mo
            injected.append("compare_connector.models_output")

        spec = importlib.util.spec_from_file_location("_upstream_unit_price_ro", unit_price_py)
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        sys.modules["_upstream_unit_price_ro"] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        for name in injected:
            sys.modules.pop(name, None)
        sys.modules.pop("_upstream_unit_price_ro", None)
        sys.dont_write_bytecode = old_dont_write


def _eval_int_expr(
    node: ast.AST,
    env: dict[str, ast.AST] | None = None,
    _seen: frozenset[str] = frozenset(),
) -> int | None:
    if isinstance(node, ast.Name) and env is not None and node.id in env and node.id not in _seen:
        return _eval_int_expr(env[node.id], env, _seen | {node.id})
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        v = _eval_int_expr(node.operand, env, _seen)
        return -v if v is not None else None
    return None


def _eval_str_expr(
    node: ast.AST,
    env: dict[str, ast.AST] | None = None,
    _seen: frozenset[str] = frozenset(),
) -> str | None:
    """Safely evaluate constant string expressions (including `'9' * 5000 + ' г'`, module & parametrize bindings)."""
    if isinstance(node, ast.Name) and env is not None and node.id in env and node.id not in _seen:
        return _eval_str_expr(env[node.id], env, _seen | {node.id})
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_str_expr(node.left, env, _seen)
        right = _eval_str_expr(node.right, env, _seen)
        if left is not None and right is not None and len(left) + len(right) <= 256_000:
            return left + right
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        left_s = _eval_str_expr(node.left, env, _seen)
        right_i = _eval_int_expr(node.right, env, _seen)
        if left_s is not None and right_i is not None and 0 <= right_i <= 256_000 and len(left_s) * right_i <= 256_000:
            return left_s * right_i
        right_s = _eval_str_expr(node.right, env, _seen)
        left_i = _eval_int_expr(node.left, env, _seen)
        if right_s is not None and left_i is not None and 0 <= left_i <= 256_000 and len(right_s) * left_i <= 256_000:
            return right_s * left_i
    return None


def _parse_parametrize_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [part.strip() for part in node.value.split(",") if part.strip()]
    if isinstance(node, (ast.List, ast.Tuple)):
        names: list[str] = []
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value.strip():
                names.append(elt.value.strip())
        return names
    return []


def _unwrap_pytest_param(elt: ast.AST) -> list[ast.AST] | None:
    if isinstance(elt, ast.Call):
        fn = elt.func
        if (isinstance(fn, ast.Attribute) and fn.attr == "param") or (
            isinstance(fn, ast.Name) and fn.id == "param"
        ):
            return list(elt.args)
    return None


def _extract_parametrize_envs(
    decorators: list[ast.expr],
    module_consts: dict[str, ast.AST],
) -> tuple[list[dict[str, ast.AST]], bool]:
    """Expand @pytest.mark.parametrize decorators into (param_envs, truncated) (S5-22, W6R2-S6-01)."""
    per_dec_rows: list[list[dict[str, ast.AST]]] = []
    truncated = False
    for dec in decorators:
        if not isinstance(dec, ast.Call):
            continue
        is_param = (isinstance(dec.func, ast.Attribute) and dec.func.attr == "parametrize") or (
            isinstance(dec.func, ast.Name) and dec.func.id == "parametrize"
        )
        if not is_param:
            continue
        argnames_node: ast.AST | None = dec.args[0] if len(dec.args) >= 1 else None
        argvalues_node: ast.AST | None = dec.args[1] if len(dec.args) >= 2 else None
        for kw in dec.keywords:
            if kw.arg == "argnames" and argnames_node is None:
                argnames_node = kw.value
            elif kw.arg == "argvalues" and argvalues_node is None:
                argvalues_node = kw.value
        if argnames_node is None or argvalues_node is None:
            continue
        param_names = _parse_parametrize_names(argnames_node)
        if not param_names:
            continue
        if isinstance(argvalues_node, ast.Name) and argvalues_node.id in module_consts:
            argvalues_node = module_consts[argvalues_node.id]
        if not isinstance(argvalues_node, (ast.List, ast.Tuple)):
            truncated = True
            continue
        rows: list[dict[str, ast.AST]] = []
        for elt in argvalues_node.elts:
            unwrapped = _unwrap_pytest_param(elt)
            if len(param_names) == 1:
                val_node = unwrapped[0] if (unwrapped is not None and unwrapped) else elt
                rows.append({param_names[0]: val_node})
            else:
                if unwrapped is not None:
                    row_elts = unwrapped
                elif isinstance(elt, (ast.Tuple, ast.List)):
                    row_elts = list(elt.elts)
                else:
                    continue
                if len(row_elts) >= len(param_names):
                    rows.append(dict(zip(param_names, row_elts)))
        if rows:
            per_dec_rows.append(rows)

    if not per_dec_rows:
        return [{}], truncated
    combined: list[dict[str, ast.AST]] = []
    for idx, combo in enumerate(itertools.islice(itertools.product(*per_dec_rows), 10_001)):
        if idx >= 10_000:
            truncated = True
            break
        merged: dict[str, ast.AST] = {}
        for part in combo:
            merged.update(part)
        combined.append(merged)
    return (combined or [{}]), truncated


def _bind_target(target: ast.AST, val: ast.AST, env: dict[str, ast.AST]) -> bool:
    if isinstance(target, ast.Name):
        env[target.id] = val
        return True
    if isinstance(target, (ast.Tuple, ast.List)) and isinstance(val, (ast.Tuple, ast.List)):
        if len(target.elts) == len(val.elts):
            return all(_bind_target(t, v, env) for t, v in zip(target.elts, val.elts))
    return False


def _collect_calls_in_body(
    nodes: list[ast.AST],
    env: dict[str, ast.AST],
    titles: list[str],
    conflict_pairs: list[tuple[str, str]],
    unresolved: list[str] | None = None,
) -> bool:
    """Extract titles and conflict pairs from direct calls under module + parameter + local bindings."""
    matched_any = False
    local_env = dict(env)

    def _visit_expr_calls(expr: ast.AST, cur_env: dict[str, ast.AST]) -> None:
        nonlocal matched_any
        for node in ast.walk(expr):
            if not isinstance(node, ast.Call):
                continue
            fname: str | None = None
            if isinstance(node.func, ast.Name):
                fname = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fname = node.func.attr
            if fname is None:
                continue

            if fname in ("extract_quantity", "extract_quantities", "strip_quantity_tokens"):
                arg_node: ast.AST | None = node.args[0] if node.args else None
                if arg_node is None:
                    for kw in node.keywords:
                        if kw.arg in ("value", "text", "title"):
                            arg_node = kw.value
                            break
                if arg_node is not None:
                    s = _eval_str_expr(arg_node, cur_env)
                    if s is not None:
                        titles.append(s)
                        matched_any = True
                    elif not (isinstance(arg_node, ast.Constant) and arg_node.value is None):
                        if unresolved is not None:
                            unresolved.append(f"{fname}:L{getattr(node, 'lineno', 0)}")
            elif fname == "quantities_conflict":
                left_node: ast.AST | None = node.args[0] if len(node.args) >= 1 else None
                right_node: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
                for kw in node.keywords:
                    if kw.arg in ("asked", "left") and left_node is None:
                        left_node = kw.value
                    elif kw.arg in ("stated", "right") and right_node is None:
                        right_node = kw.value
                if left_node is not None and right_node is not None:
                    s1 = _eval_str_expr(left_node, cur_env)
                    s2 = _eval_str_expr(right_node, cur_env)
                    if s1 is not None and s2 is not None:
                        conflict_pairs.append((s1, s2))
                        titles.extend([s1, s2])
                        matched_any = True
                    elif unresolved is not None:
                        unresolved.append(f"{fname}:L{getattr(node, 'lineno', 0)}")
            elif fname == "MarketOffer":
                for kw in node.keywords:
                    if kw.arg == "title":
                        s = _eval_str_expr(kw.value, cur_env)
                        if s is not None:
                            titles.append(s)
                            matched_any = True
            elif fname in ("model_mismatch", "pick_card_candidate"):
                for arg in node.args:
                    s = _eval_str_expr(arg, cur_env)
                    if s is not None:
                        titles.append(s)
                        matched_any = True
                    elif isinstance(arg, ast.List):
                        for item in arg.elts:
                            if isinstance(item, ast.Tuple) and len(item.elts) >= 2:
                                cand = _eval_str_expr(item.elts[1], cur_env)
                                if cand is not None:
                                    titles.append(cand)
                                    matched_any = True

    def _visit_stmts(stmts: list[ast.AST], cur_env: dict[str, ast.AST]) -> None:
        nonlocal matched_any
        for stmt in stmts:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                _visit_expr_calls(stmt.value, cur_env)
                cur_env[stmt.targets[0].id] = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                _visit_expr_calls(stmt.value, cur_env)
                cur_env[stmt.target.id] = stmt.value
            elif isinstance(stmt, ast.For):
                iter_node: ast.AST = stmt.iter
                if isinstance(iter_node, ast.Name) and iter_node.id in cur_env:
                    iter_node = cur_env[iter_node.id]
                if isinstance(iter_node, (ast.List, ast.Tuple)):
                    for elt in iter_node.elts:
                        loop_env = dict(cur_env)
                        if _bind_target(stmt.target, elt, loop_env):
                            _visit_stmts(list(stmt.body), loop_env)
                    _visit_stmts(list(stmt.orelse), cur_env)
                else:
                    _visit_expr_calls(stmt, cur_env)
            elif isinstance(stmt, (ast.If, ast.With, ast.AsyncWith, ast.Try)):
                for child in ast.iter_child_nodes(stmt):
                    if isinstance(child, ast.stmt):
                        _visit_stmts([child], dict(cur_env))
                    else:
                        _visit_expr_calls(child, cur_env)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            else:
                _visit_expr_calls(stmt, cur_env)

    _visit_stmts(nodes, local_env)
    return matched_any


def _extract_upstream_test_vectors_detailed(
    repo_path: Path,
) -> tuple[list[str], list[tuple[str, str]], int, list[str], bool]:
    """Read-only AST extraction with module+parameter resolution and unresolved/truncation tracking (W6R2-S6-01)."""
    test_file = repo_path / "packages" / "compare-connector" / "tests" / "test_unit_price.py"
    if not test_file.is_file():
        return [], [], 0, [], False
    src = test_file.read_text(encoding="utf-8")
    tree = ast.parse(src, filename="test_unit_price.py")

    module_consts: dict[str, ast.AST] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            module_consts[stmt.targets[0].id] = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            module_consts[stmt.target.id] = stmt.value

    titles: list[str] = []
    conflict_pairs: list[tuple[str, str]] = []
    unresolved: list[str] = []
    truncated_any = False
    visited_funcs: set[int] = set()

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            visited_funcs.add(id(node))
            envs, trunc = _extract_parametrize_envs(node.decorator_list, module_consts)
            truncated_any = truncated_any or trunc
            for param_env in envs:
                # W6R2-S6-01: Merge module constants + parameter bindings (params shadow module consts);
                # never fall back to guessing the first parameter value when a call is unresolved!
                call_env = {**module_consts, **param_env}
                _collect_calls_in_body(list(node.body), call_env, titles, conflict_pairs, unresolved)

    # Also capture any module-level calls outside function definitions using module_consts
    top_stmts = [s for s in tree.body if id(s) not in visited_funcs and not isinstance(s, ast.ClassDef)]
    if top_stmts:
        _collect_calls_in_body(top_stmts, module_consts, titles, conflict_pairs, unresolved)

    total_extracted = len(titles)
    unique_titles = list(dict.fromkeys(titles))
    unique_conflicts = list(dict.fromkeys(conflict_pairs))
    unique_unresolved = list(dict.fromkeys(unresolved))
    return unique_titles, unique_conflicts, total_extracted, unique_unresolved, truncated_any


def extract_upstream_test_vectors(
    repo_path: Path,
) -> tuple[list[str], list[tuple[str, str]], int]:
    """Read-only AST extraction of EVERY title, parametrize case, and conflict pair in test_unit_price.py."""
    unique_titles, unique_conflicts, total_extracted, _unresolved, _truncated = (
        _extract_upstream_test_vectors_detailed(repo_path)
    )
    return unique_titles, unique_conflicts, total_extracted
# END_BLOCK_UPSTREAM_READONLY


# START_BLOCK_STATE_AND_BENCH
def _bootstrap_local_sdk() -> None:
    """Ensure local sdk/python is on sys.path before optional SpecBank SDK discovery (S5-17)."""
    sdk_dir = str(REPO_ROOT / "sdk" / "python")
    if Path(sdk_dir).is_dir() and sdk_dir not in sys.path:
        sys.path.insert(0, sdk_dir)


def _sdk_available() -> bool:
    _bootstrap_local_sdk()
    try:
        import specbank  # type: ignore[import-not-found]

        return hasattr(specbank, "SpecBank")
    except Exception:
        return False


def _find_release_bin() -> Path | None:
    exe = "specbank.exe" if sys.platform == "win32" else "specbank"
    cand = REPO_ROOT / "target" / "release" / exe
    return cand if cand.is_file() else None


def _find_release_dll() -> Path | None:
    _bootstrap_local_sdk()
    try:
        from specbank._ffi import _default_lib_name
    except Exception:
        return None
    cand = REPO_ROOT / "target" / "release" / _default_lib_name()
    return cand if cand.is_file() else None


def ensure_custom_pilot_state(
    state_dir: Path | None,
    bin_path: Path | None,
    *,
    stack: contextlib.ExitStack | None = None,
) -> tuple[Path | None, Path | None, str]:
    """Return (state_dir, temp_dir_to_cleanup, status_note)."""
    pilots_dir = REPO_ROOT / "custom-pilots"
    if state_dir is not None and (state_dir / PILOT_NAME / "head.json").is_file():
        return state_dir, None, "existing_state"
    default_state = REPO_ROOT / "state"
    if state_dir is None and (default_state / PILOT_NAME / "head.json").is_file():
        return default_state, None, "repo_state"

    exe = bin_path or _find_release_bin()
    if exe is None or not exe.is_file():
        return None, None, "specbank_bin_missing"

    tmp = Path(tempfile.mkdtemp(prefix="sb-shrink-parity-"))
    if stack is not None:
        stack.callback(shutil.rmtree, tmp, True)
    try:
        proc = subprocess.run(
            [
                str(exe),
                "--root",
                str(REPO_ROOT),
                "--state",
                str(tmp),
                "--pilots-dir",
                str(pilots_dir),
                "--allow-external-oracle",
                "init",
                PILOT_NAME,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired:
        shutil.rmtree(tmp, ignore_errors=True)
        return None, None, "init_timeout"
    except OSError:
        shutil.rmtree(tmp, ignore_errors=True)
        return None, None, "init_launch_failed"
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    if proc.returncode == 0 and (tmp / PILOT_NAME / "head.json").is_file():
        return tmp, (None if stack is not None else tmp), "initialized_temp_state"
    shutil.rmtree(tmp, ignore_errors=True)
    return None, None, f"init_failed_rc_{proc.returncode}"


def _abba_bench(fn_a: Any, fn_b: Any, rounds: int = 5) -> dict[str, Any]:
    """Interleaved ABBA + BAAB benchmark returning median/p95 ms and speedup ratio.

    Precondition: both callables run on an already-initialized warm client (after parity
    pre-checks); `first_timed_*_ms` records the first timed pass, not cold-process startup.
    """
    # First timed pass on warm client (V2-S4-15: not cold-process startup)
    t0 = time.perf_counter_ns()
    fn_a()
    first_timed_a_ms = (time.perf_counter_ns() - t0) / 1e6
    t0 = time.perf_counter_ns()
    fn_b()
    first_timed_b_ms = (time.perf_counter_ns() - t0) / 1e6

    # Warm interleaved ABBA + BAAB rounds
    times_a: list[float] = []
    times_b: list[float] = []
    order = ("A", "B", "B", "A", "B", "A", "A", "B")
    for _ in range(rounds):
        for tag in order:
            t0 = time.perf_counter_ns()
            if tag == "A":
                fn_a()
                times_a.append((time.perf_counter_ns() - t0) / 1e6)
            else:
                fn_b()
                times_b.append((time.perf_counter_ns() - t0) / 1e6)

    # A/A control check
    aa_1: list[float] = []
    aa_2: list[float] = []
    for _ in range(4):
        t0 = time.perf_counter_ns()
        fn_a()
        aa_1.append((time.perf_counter_ns() - t0) / 1e6)
        t0 = time.perf_counter_ns()
        fn_a()
        aa_2.append((time.perf_counter_ns() - t0) / 1e6)

    med_a = statistics.median(times_a)
    med_b = statistics.median(times_b)
    p95_a = sorted(times_a)[int(0.95 * (len(times_a) - 1))]
    p95_b = sorted(times_b)[int(0.95 * (len(times_b) - 1))]
    return {
        "warm_client_precondition": True,
        "first_timed_python_ms": round(first_timed_a_ms, 3),
        "first_timed_specbank_ms": round(first_timed_b_ms, 3),
        "median_python_ms": round(med_a, 3),
        "p95_python_ms": round(p95_a, 3),
        "median_specbank_ms": round(med_b, 3),
        "p95_specbank_ms": round(p95_b, 3),
        "us_per_title_python": round(med_a, 3),  # ms / 1000 titles == us / title
        "us_per_title_specbank": round(med_b, 3),
        "speedup_x": round(med_a / med_b, 2) if med_b > 0 else None,
        "aa_control_ratio": round(statistics.median(aa_1) / statistics.median(aa_2), 3)
        if statistics.median(aa_2) > 0
        else None,
        "samples_per_side": len(times_a),
    }


def run_parity_and_bench(
    *,
    repo_path: Path | None = None,
    state_dir: Path | None = None,
    bin_path: Path | None = None,
    dll_path: Path | None = None,
    transport: str = "ffi",
    verified_client: Any | None = None,
    shadow_client: Any | None = None,
) -> dict[str, Any]:
    upstream_mod = None
    upstream_status = "skipped_no_repo_path"
    upstream_vectors: list[str] = []
    upstream_conflicts: list[tuple[str, str]] = []
    upstream_raw_count = 0

    upstream_unresolved: list[str] = []
    upstream_truncated = False

    if repo_path is not None:
        if repo_path.is_dir():
            upstream_mod = load_upstream_unit_price(repo_path)
            if upstream_mod is not None:
                upstream_status = "loaded_readonly"
                (
                    upstream_vectors,
                    upstream_conflicts,
                    upstream_raw_count,
                    upstream_unresolved,
                    upstream_truncated,
                ) = _extract_upstream_test_vectors_detailed(repo_path)
            else:
                upstream_status = "unit_price_not_found"
        else:
            upstream_status = "repo_path_missing"

    ref_extract_quantities = (
        upstream_mod.extract_quantities if upstream_mod is not None else py_extract_quantities
    )
    ref_extract_quantity = (
        upstream_mod.extract_quantity if upstream_mod is not None else py_extract_quantity
    )
    ref_strip_quantity_tokens = (
        upstream_mod.strip_quantity_tokens if upstream_mod is not None else py_strip_quantity_tokens
    )
    ref_quantities_conflict = (
        upstream_mod.quantities_conflict if upstream_mod is not None else py_quantities_conflict
    )

    all_vectors = list(dict.fromkeys(BUILTIN_PARITY_VECTORS + upstream_vectors))
    builtin_pair_set = {(a, b) for a, b, _exp in BUILTIN_CONFLICT_PAIRS}
    extra_upstream_conflicts = [p for p in dict.fromkeys(upstream_conflicts) if p not in builtin_pair_set]
    conflict_pairs_checked = len(BUILTIN_CONFLICT_PAIRS) + len(extra_upstream_conflicts)

    with contextlib.ExitStack() as stack:
        if verified_client is not None or shadow_client is not None:
            resolved_state = state_dir
            state_note = "injected_client"
            resolved_dll = dll_path
            resolved_bin = bin_path or _find_release_bin()
            specbank_configured = True
            effective_shadow_client = shadow_client if shadow_client is not None else verified_client
        else:
            sdk_ok = _sdk_available()
            resolved_bin = bin_path or _find_release_bin()
            if not sdk_ok:
                resolved_state = None
                resolved_dll = None
                state_note = "sdk_unavailable"
                specbank_configured = False
            elif transport == "ipc":
                resolved_dll = None
                if resolved_bin is not None and resolved_bin.is_file():
                    resolved_state, _tmp, state_note = ensure_custom_pilot_state(
                        state_dir, resolved_bin, stack=stack
                    )
                else:
                    resolved_state = None
                    state_note = "specbank_bin_missing"
                specbank_configured = (
                    resolved_state is not None and resolved_bin is not None and resolved_bin.is_file()
                )
            else:
                resolved_dll = dll_path if dll_path is not None else _find_release_dll()
                if resolved_dll is not None and resolved_dll.is_file():
                    resolved_state, _tmp, state_note = ensure_custom_pilot_state(
                        state_dir, bin_path, stack=stack
                    )
                else:
                    resolved_state = None
                    state_note = "dll_missing"
                specbank_configured = (
                    resolved_state is not None and resolved_dll is not None and resolved_dll.is_file()
                )
            effective_shadow_client = None

        with UnitPriceAdapter(
            mode="verified" if specbank_configured else "off",
            root=REPO_ROOT,
            state=resolved_state,
            pilots_dir=REPO_ROOT / "custom-pilots",
            dll_path=resolved_dll,
            bin_path=resolved_bin,
            transport=transport,
            fallback_module=upstream_mod,
            client=verified_client,
        ) as verified, UnitPriceAdapter(
            mode="shadow" if specbank_configured else "off",
            root=REPO_ROOT,
            state=resolved_state,
            pilots_dir=REPO_ROOT / "custom-pilots",
            dll_path=resolved_dll,
            bin_path=resolved_bin,
            transport=transport,
            fallback_module=upstream_mod,
            client=effective_shadow_client,
        ) as shadow:
            qty_mismatches = 0
            order_mismatches = 0
            primary_mismatches = 0
            strip_mismatches = 0
            conflict_mismatches = 0

            # 1. Single-call exact parity on all vectors (builtin + upstream test_unit_price.py)
            v_ok_before_single = verified.telemetry.specbank_ok
            v_fb_before_single = verified.telemetry.specbank_fallback
            s_chk_before = shadow.telemetry.shadow_checked
            s_fb_before = shadow.telemetry.specbank_fallback

            for text in all_vectors:
                ref_qs = ref_extract_quantities(text)
                ver_qs = verified.extract_quantities(text)
                shd_qs = shadow.extract_quantities(text)
                if ver_qs != ref_qs or shd_qs != ref_qs:
                    qty_mismatches += 1
                if list(ver_qs.keys()) != list(ref_qs.keys()) or list(shd_qs.keys()) != list(ref_qs.keys()):
                    order_mismatches += 1

                for pref in (None, *UNIT_PRIORITY):
                    ref_q = ref_extract_quantity(text, preferred_unit=pref)
                    ver_q = verified.extract_quantity(text, preferred_unit=pref)
                    ref_pair = None if ref_q is None else (ref_q.quantity, ref_q.unit)
                    ver_pair = None if ver_q is None else (ver_q.quantity, ver_q.unit)
                    if ref_pair != ver_pair:
                        primary_mismatches += 1

                ref_st = ref_strip_quantity_tokens(text)
                ver_st = verified.strip_quantity_tokens(text)
                shd_st = shadow.strip_quantity_tokens(text)
                if ver_st != ref_st or shd_st != ref_st:
                    strip_mismatches += 1

            # 2a. Built-in conflict pairs: assert expected literal Boolean against each implementation (S5-23)
            for left, right, expected_conflict in BUILTIN_CONFLICT_PAIRS:
                ref_c = bool(ref_quantities_conflict(left, right))
                ver_c = bool(verified.quantities_conflict(left, right))
                shd_c = bool(shadow.quantities_conflict(left, right))
                if (
                    ref_c is not expected_conflict
                    or ver_c is not expected_conflict
                    or shd_c is not expected_conflict
                ):
                    conflict_mismatches += 1

            # 2b. Additional upstream conflict pairs: differential check
            for left, right in extra_upstream_conflicts:
                ref_c = bool(ref_quantities_conflict(left, right))
                ver_c = bool(verified.quantities_conflict(left, right))
                shd_c = bool(shadow.quantities_conflict(left, right))
                if ver_c != ref_c or shd_c != ref_c:
                    conflict_mismatches += 1

            # 3. ReDoS & 5000-digit probe check (< 0.5s, matching test_unit_price.py:326-329)
            t_redos = time.perf_counter()
            redos_5000 = verified.extract_quantities("9" * 5000 + " г")
            redos_20kb = verified.extract_quantities(" " * 15000 + "до " + " " * 5000 + "1 кг")
            redos_elapsed_ms = round((time.perf_counter() - t_redos) * 1000.0, 2)
            redos_ok = (redos_5000 == {} and redos_20kb == {"kg": 1.0} and redos_elapsed_ms < 500.0)

            single_specbank_ok = verified.telemetry.specbank_ok - v_ok_before_single
            single_specbank_fallback = verified.telemetry.specbank_fallback - v_fb_before_single
            shadow_checked_delta = shadow.telemetry.shadow_checked - s_chk_before
            shadow_fallback_delta = shadow.telemetry.specbank_fallback - s_fb_before

            # 4. 1,000-title batch parity + ABBA/BAAB benchmark
            catalog = build_catalog_1000()
            v_ok_before_batch = verified.telemetry.specbank_ok
            v_fb_before_batch = verified.telemetry.specbank_fallback
            ref_batch = [ref_extract_quantities(t) for t in catalog]
            ver_batch = verified.extract_quantities_batch(catalog, warm=True, canary=False)
            batch_1000_mismatches = (
                len(catalog)
                if len(ver_batch) != len(catalog)
                else sum(
                    1
                    for r, v in zip(ref_batch, ver_batch)
                    if r != v or list(r.keys()) != list(v.keys())
                )
            )
            ref_strip_batch = [ref_strip_quantity_tokens(t) for t in catalog]
            ver_strip_batch = verified.strip_quantity_tokens_batch(catalog, warm=True, canary=False)
            batch_1000_strip_mismatches = (
                len(catalog)
                if len(ver_strip_batch) != len(catalog)
                else sum(1 for r, v in zip(ref_strip_batch, ver_strip_batch) if r != v)
            )
            batch_specbank_ok = verified.telemetry.specbank_ok - v_ok_before_batch
            batch_specbank_fallback = verified.telemetry.specbank_fallback - v_fb_before_batch

            bench_1000: dict[str, Any] | None = None
            abba_specbank_ok = 0
            abba_specbank_fallback = 0
            if (
                specbank_configured
                and verified.specbank_active
                and len(ver_batch) == len(catalog)
                and batch_1000_mismatches == 0
                and batch_1000_strip_mismatches == 0
                and batch_specbank_ok > 0
                and batch_specbank_fallback == 0
            ):
                v_ok_before_abba = verified.telemetry.specbank_ok
                v_fb_before_abba = verified.telemetry.specbank_fallback
                cand_bench = _abba_bench(
                    lambda: [ref_extract_quantities(t) for t in catalog],
                    lambda: verified.extract_quantities_batch(catalog, warm=True, canary=False),
                    rounds=5,
                )
                abba_specbank_ok = verified.telemetry.specbank_ok - v_ok_before_abba
                abba_specbank_fallback = verified.telemetry.specbank_fallback - v_fb_before_abba
                # V2-S4-06 / S5-25: Suppress benchmark numbers if SpecBank fell back or precheck failed.
                if abba_specbank_ok > 0 and abba_specbank_fallback == 0:
                    bench_1000 = cand_bench

            shadow_mismatches = shadow.telemetry.shadow_mismatches
            total_mismatches = (
                qty_mismatches
                + order_mismatches
                + primary_mismatches
                + strip_mismatches
                + conflict_mismatches
                + batch_1000_mismatches
                + batch_1000_strip_mismatches
                + shadow_mismatches
            )
            fallback_ok = total_mismatches == 0 and redos_ok
            specbank_transport_clean = (
                verified.specbank_active
                and single_specbank_ok > 0
                and single_specbank_fallback == 0
                and batch_specbank_ok > 0
                and batch_specbank_fallback == 0
                and abba_specbank_ok > 0
                and abba_specbank_fallback == 0
                and shadow_checked_delta > 0
                and shadow_fallback_delta == 0
            )
            specbank_executed_cleanly = specbank_transport_clean and fallback_ok
            if not specbank_configured:
                specbank_status = "skipped_specbank_unavailable"
            elif not verified.specbank_active:
                specbank_status = "specbank_init_failed"
            elif total_mismatches > 0 or not redos_ok:
                specbank_status = "specbank_parity_mismatch"
                bench_1000 = None
            elif not specbank_transport_clean:
                specbank_status = "specbank_fallback_detected"
            else:
                specbank_status = "verified_live"

            # V2-S4-06 / S5-24: Never report 100.0% or verified_live when any check or shadow disagreed.
            parity_pct: float | None
            if not specbank_configured or not verified.specbank_active:
                parity_pct = None
            elif total_mismatches > 0 or not redos_ok:
                parity_pct = 0.0
            elif not specbank_transport_clean:
                parity_pct = None
            else:
                parity_pct = 100.0

            upstream_requested = repo_path is not None
            upstream_ok = (not upstream_requested) or (
                upstream_status == "loaded_readonly"
                and upstream_raw_count > 0
                and len(upstream_unresolved) == 0
                and not upstream_truncated
            )
            ok = (
                upstream_ok and fallback_ok and specbank_executed_cleanly and bench_1000 is not None
                if specbank_configured
                else (upstream_ok and fallback_ok)
            )
            report = {
                "ok": ok,
                "fallback_ok": fallback_ok,
                "pilot": PILOT_NAME,
                "transport": transport,
                "state_status": state_note,
                "specbank_configured": specbank_configured,
                "specbank_active": verified.specbank_active,
                "specbank_status": specbank_status,
                "upstream_requested": upstream_requested,
                "upstream_ok": upstream_ok,
                "upstream_status": upstream_status,
                "upstream_unresolved_calls": len(upstream_unresolved),
                "upstream_truncated": upstream_truncated,
                "vectors_total": len(all_vectors),
                "upstream_vectors_raw": upstream_raw_count,
                "upstream_vectors_unique": len(upstream_vectors),
                "conflict_pairs_checked": conflict_pairs_checked,
                "parity": {
                    "qty_mismatches": qty_mismatches,
                    "order_mismatches": order_mismatches,
                    "primary_mismatches": primary_mismatches,
                    "strip_mismatches": strip_mismatches,
                    "conflict_mismatches": conflict_mismatches,
                    "shadow_mismatches": shadow_mismatches,
                    "batch_1000_mismatches": batch_1000_mismatches,
                    "batch_1000_strip_mismatches": batch_1000_strip_mismatches,
                    "single_specbank_ok": single_specbank_ok,
                    "single_specbank_fallback": single_specbank_fallback,
                    "batch_specbank_ok": batch_specbank_ok,
                    "batch_specbank_fallback": batch_specbank_fallback,
                    "abba_specbank_ok": abba_specbank_ok,
                    "abba_specbank_fallback": abba_specbank_fallback,
                    "parity_pct": parity_pct,
                },
                "redos_probe": {
                    "ok": redos_ok,
                    "elapsed_ms": redos_elapsed_ms,
                },
                "abba_batch_1000": bench_1000,
                "verified_telemetry": verified.telemetry.to_dict(),
                "shadow_telemetry": shadow.telemetry.to_dict(),
            }
            return json.loads(scrub_paths(json.dumps(report, ensure_ascii=False), repo_path))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only 100% parity verifier and ABBA 1,000-title benchmark for ru-unit-shrinkflation."
    )
    ap.add_argument("--repo-path", type=Path, default=None, help="Optional read-only path to ru-marketplace-mcp")
    ap.add_argument("--state", type=Path, default=None, help="Optional SpecBank state dir")
    ap.add_argument("--bin", type=Path, default=None, help="Optional specbank binary path")
    ap.add_argument("--dll", type=Path, default=None, help="Optional specbank_ffi DLL path")
    ap.add_argument("--transport", choices=("ffi", "ipc"), default="ffi", help="SDK transport")
    ap.add_argument("--json", action="store_true", help="Emit compact JSON only")
    args = ap.parse_args(argv)

    env_repo = os.environ.get("RU_MARKETPLACE_REPO")
    repo_path = args.repo_path if args.repo_path is not None else (Path(env_repo) if env_repo else None)
    report = run_parity_and_bench(
        repo_path=repo_path,
        state_dir=args.state,
        bin_path=args.bin,
        dll_path=args.dll,
        transport=args.transport,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False))
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
# END_BLOCK_STATE_AND_BENCH
