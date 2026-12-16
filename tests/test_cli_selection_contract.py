"""One selection vocabulary for listing, planning, recollection and execution."""

from __future__ import annotations

import ast
import hashlib
from itertools import product
from pathlib import Path

from pkcs11_check.cli import list_tests_cmd, shard_cmd, test_cmd


def _option(flag: str, value: str | None) -> list[str]:
    if not value:
        return []
    if value[0] in "@-":
        return [f"{flag}={value}"]
    return [flag, value]


def test_discovery_execution_and_provenance_agree_on_selection() -> None:
    # Render argv only. A fictitious module path is never opened or run.
    values = (None, "", "arith or basic", "@tag", "-odd")
    module = Path("@arithmetic")
    prefix = ["--p11-module=@arithmetic", "--p11-interface", "auto", "--p11-slot", "3"]
    suffix = ["-q", "--tb=short", "--no-header", "-p", "no:cacheprovider"]
    for marker, match, category, slow in product(values, values, values, ("", "slow", "not slow")):
        skip, only = slow == "not slow", slow == "slow"
        effective = f"({marker}) and ({slow})" if marker and slow else marker or slow
        keyword = match if match else category
        selection = _option("-m", effective) + _option("-k", keyword)
        for mod in (module, None):
            rendered = list_tests_cmd._build_list_selection_args(
                marker=marker,
                match=match,
                category=category,
                skip_slow=skip,
                only_slow=only,
                module=mod,
                interface="auto",
                slot=3,
            )
            assert rendered == (prefix if mod else []) + selection
        facts = test_cmd._effective_run_selection(
            marker=marker,
            match=match,
            category=category,
            skip_slow=skip,
            only_slow=only,
            targets=["arithmetic"],
            slot=3,
        )
        expected: dict[str, object] = {"targets": ["arithmetic"], "slot_index": 3}
        if effective:
            expected["marker"] = effective
        if keyword:
            expected["keyword"] = keyword
        assert facts == expected
        argv = test_cmd._build_pytest_args(
            module=module,
            interface="auto",
            timeout=7,
            slot=3,
            category=category,
            match=match,
            marker=test_cmd._combine_marker(marker, skip_slow=skip, only_slow=only),
            include_pin_arg=False,
            pin=None,
            so_pin=None,
            destructive=False,
            ckr_strict=False,
            rv_trace=False,
            rv_trace_compact=None,
            output="text",
            output_file=None,
            include_machine_report_args=False,
            verbose=False,
            key_inject="off",
            wrap_key_source="bootstrap",
            wrap_key_label=None,
            wrap_key_handle=None,
            wrap_mech=None,
            wrap_rsa_bits=2048,
            wrap_oaep_hash="auto",
            allow_external_provision=False,
            external_provision_cmd=None,
            vendor_mechanism=None,
        )
        assert argv == prefix + ["--timeout", "7"] + selection + suffix


def test_baseline_digest_keeps_parameter_backslashes_and_v1_row_order() -> None:
    nodes = {r"ab\c.py::test[1\2]", "ab/a.py::test[3]", "ab0.py::test[4]"}
    expected = b"ab/a.py::test[3]\nab0.py::test[4]\nab/c.py::test[1\\2]\n"
    assert shard_cmd._disabled_content_digest(nodes) == hashlib.sha256(expected).hexdigest()


def test_selection_commands_do_not_import_one_another() -> None:
    # The cycle hid in two deferred imports, so import-time coverage isn't enough.
    modules = (test_cmd, list_tests_cmd, shard_cmd)
    commands = {m.__name__ for m in modules}
    edges = set()
    for module in modules:
        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                targets = {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                prefix = node.module or ""
                if node.level == 1:
                    prefix = ("pkcs11_check.cli." + prefix).rstrip(".")
                targets = {prefix, *(f"{prefix}.{a.name}" for a in node.names)}
            else:
                continue
            edges.update((module.__name__, dst) for dst in commands & targets)
    assert not edges
