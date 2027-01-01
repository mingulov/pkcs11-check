"""The conformance report has every different text of a failure, but not one line per vector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.report.__main__ import main
from pkcs11_check.report.sanitize import text_pattern


@pytest.mark.parametrize(
    ("one", "other"),
    [
        ("tag of 96 bits accepted", "tag of 32 bits accepted"),
        ("object 17 is left, handle 0x7f12", "object 9 is left, handle 0x1b"),
        ("rsa_2048_test.json:tc5-invalid: accepted", "rsa_2048_test.json:tc71-invalid: accepted"),
        ("EDDSA-tc1: accepted", "EDDSA-tc14: accepted"),
        ("check [ML-KEM-512-line87]", "check [ML-KEM-512-line173]"),
        ("got 2048-bit key in 1.5 s", "got 512-bit key in 12.25 s"),
        ("lengths [1, 2, 3] differ", "lengths [7] differ"),
        ("output b'\\x00a\\'b' is wrong", 'output b"zz" is wrong'),
        ("digest 00112233445566778899aabbccddeeff", "digest ffeeddccbbaa99887766554433221100"),
        ("iv=12, tag=16", "iv=1, tag=4"),
    ],
)
def test_texts_that_differ_only_in_numbers_are_one(one: str, other: str) -> None:
    assert text_pattern(one) == text_pattern(other)


@pytest.mark.parametrize(
    ("one", "other"),
    [
        ("SSL3_MD5_MAC sign with wrong key type", "SSL3_SHA1_MAC sign with wrong key type"),
        ("AES-128 key", "AES-256 key"),
        ("SHA-512/224 differs", "SHA-512/256 differs"),
        ("curve P-256 refused", "curve P-384 refused"),
        ("CKM_SHA256_HMAC", "CKM_SHA3_256_HMAC"),
        ("rsa_2048_test.json:tc5", "rsa_3072_test.json:tc5"),
        ("C_OpenSession(NULL) crashed", "C_GenerateRandom(NULL) crashed"),
        # A return code without a name is written with eight digits.
        ("Unexpected CK_RV 0x80000001", "Unexpected CK_RV 0x80000002"),
    ],
)
def test_names_and_return_codes_keep_texts_apart(one: str, other: str) -> None:
    assert text_pattern(one) != text_pattern(other)


def _record(text: str, **over: Any) -> dict[str, Any]:
    return {
        "schema": 1,
        "reason": "accepted_invalid",
        "outcome": "fail",
        "severity": "HIGH",
        "kind": "policy",
        "label": text,
        "summary": text,
        "operation": None,
        "mechanism": None,
        "expected_ckr": None,
        "actual_ckr": None,
        **over,
    }


def _report(
    tmp_path: Path, records: list[tuple[str, dict[str, Any]]], names: tuple[str, ...] = ("demo",)
) -> dict[str, str]:
    rows: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    rows += [
        {
            "$report_type": "TestReport",
            "nodeid": f"tests/test_x.py::{test}",
            "when": "call",
            "outcome": "failed",
            "user_properties": [["pkcs11_classification", [record]]],
        }
        for test, record in records
    ]
    rows.append({"$report_type": "SessionFinish", "exitstatus": 1})
    tmp_path.mkdir(exist_ok=True)
    log = tmp_path / "report.jsonl"
    log.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    out = tmp_path / "out"
    logs = [part for name in names for part in ("--report-log", f"{name}={log}")]
    assert main([*logs, "--out", str(out)]) == 0
    return {path.name: path.read_text(encoding="utf-8") for path in out.iterdir()}


@pytest.mark.parametrize("reason", ["accepted_invalid", "unclassified", "crash", "harness_error"])
def test_every_different_text_is_in_both_files(tmp_path: Path, reason: str) -> None:
    texts = ["MD5 sign", "MD5 verify", "SHA1 sign"]
    files = _report(tmp_path, [(f"test_{t[:4]}[{t}]", _record(t, reason=reason)) for t in texts])
    for name in ("demo.md", "demo.fail.md"):
        for text in texts:
            assert f"- 1 x {text} - tests/test_x.py::test_{text[:4]}[{text}]" in files[name], name
    assert "3 different texts" in files["demo.md"]


def test_a_long_group_is_shortened_only_in_the_main_report(tmp_path: Path) -> None:
    letters = [chr(ord("a") + n) for n in range(26)]
    records = [("test_a", _record(f"attribute {c}")) for c in letters for _ in range(2)]
    files = _report(tmp_path, records)
    shown = files["demo.md"].count(" x attribute ")
    assert 0 < shown < 26
    left = 26 - shown
    assert f"- {left} more texts with {2 * left} records: see demo.fail.md" in files["demo.md"]
    assert files["demo.fail.md"].count("- 2 x attribute ") == 26
    assert "more texts" not in files["demo.fail.md"]


def test_the_cases_of_a_vector_file_are_one_entry(tmp_path: Path) -> None:
    records = [
        (f"test_vectors[tc{n}]", _record(f"a_test.json:tc{n}: accepted {n} bytes", vector_id="x"))
        for n in range(500)
    ]
    records += [(f"test_other[{n}]", _record("a_test.json:tc1: accepted 1 bytes")) for n in (1, 2)]
    files = _report(tmp_path, records)
    text = files["demo.fail.md"]
    assert text.count("a_test.json") == 1
    assert "[502] test_x.py - a_test.json:tc0: accepted 0 bytes (and other numbers)\n" in text
    # Each function once, with a case to repeat and the number of its cases.
    assert "- tests/test_x.py::test_vectors[tc0] (500 cases)" in text
    assert "- tests/test_x.py::test_other[1] (2 cases)" in text
    (group,) = [json.loads(line) for line in files["demo.jsonl"].splitlines()]
    assert group["count"] == 502 and len(group["nodeids"]) == 5
    assert group["texts"] == [
        {
            "text": "a_test.json:tc0: accepted 0 bytes",
            "count": 502,
            "other_numbers": True,
            "tests": [
                {"nodeid": "tests/test_x.py::test_vectors[tc0]", "cases": 500},
                {"nodeid": "tests/test_x.py::test_other[1]", "cases": 2},
            ],
        }
    ]


@pytest.mark.parametrize("reason", ["accepted_invalid", "unclassified", "crash", "harness_error"])
def test_an_entry_says_that_its_texts_had_other_numbers(tmp_path: Path, reason: str) -> None:
    """Which attribute or size it was may be the point, and only the first one is shown."""
    sizes = [("test_a[1]", "RSA key of 1024 bits"), ("test_a[2]", "RSA key of 512 bits")]
    others = [("test_b", "attribute 0x108"), ("test_c[1]", "tag 16"), ("test_c[2]", "tag 16")]
    records = [(test, _record(text, reason=reason)) for test, text in (*sizes, *others)]
    files = _report(tmp_path, records)
    for name in ("demo.md", "demo.fail.md"):
        text = files[name]
        assert "- 2 x RSA key of 1024 bits (and other numbers) - tests/test_x.py::test_a[1]" in text
        assert "- 1 x attribute 0x108 - tests/test_x.py::test_b" in text
        assert "- 2 x tag 16 - tests/test_x.py::test_c[1]" in text
        assert "512" not in text
    files = _report(tmp_path / "alone", records[:2])
    for name in ("demo.md", "demo.fail.md"):
        (alone,) = (line for line in files[name].splitlines() if line.startswith("[2] "))
        assert "RSA key of 1024 bits (and other numbers)" in alone


def test_an_expected_failure_says_that_its_texts_had_other_numbers(tmp_path: Path) -> None:
    refused = {"outcome": "xfail", "reason": "not_operational"}
    records = [("test_a[1]", _record("no room for 30 keys", **refused))]
    records += [("test_a[2]", _record("no room for 20 keys", **refused))]
    records += [("test_b", _record("no room for keys", **refused))]
    records += [("test_c", _record("9 keys", operation="C_X", actual_ckr="CKR_Y", **refused))]
    text = _report(tmp_path, records)["demo.md"]
    assert "2 x no room for 30 keys (and other numbers) - tests/test_x.py::test_a[1]" in text
    assert "no room for keys - tests/test_x.py::test_b" in text
    assert text.count("and other numbers") == 1


def test_a_crash_text_names_the_last_call_that_returned(tmp_path: Path) -> None:
    trace = 'P11_RV_TRACE_JSON:[{"fn": "%s", "rv": 0}]'
    records = [
        ("test_null", _record(f"probe crashed\n{trace % call}", reason="crash"))
        for call in ("C_OpenSession", "C_GenerateRandom")
    ]
    files = _report(tmp_path, records)
    for call in ("C_OpenSession", "C_GenerateRandom"):
        assert f"- 1 x probe crashed [last call that returned: {call}]" in files["demo.md"]


def test_an_old_report_with_the_traceback_first_shows_the_error(tmp_path: Path) -> None:
    text = "/x/test_x.py:{}: in test_a\n    check()\nE   ValueError: {}\nE   more"
    records = [
        ("test_a", _record(text.format(n, name), reason="unclassified"))
        for n, name in ((3, "no key"), (9, "no session"))
    ]
    files = _report(tmp_path, records)
    for name in ("no key", "no session"):
        assert f"- 1 x ValueError: {name} - " in files["demo.md"]


def test_more_texts_change_no_comparison_of_modules(tmp_path: Path) -> None:
    """The groups stay as they are, so two modules still share a theme."""
    records = [("test_a", _record(text)) for text in ("MD5 sign", "SHA1 sign")]
    files = _report(tmp_path, records, names=("a", "b"))
    assert len(files["a.jsonl"].splitlines()) == 1
    assert files["_universal.md"].count("accepted_invalid") == 1
    assert "[2] accepted_invalid" in files["_universal.md"]


def test_a_run_without_failures_has_an_empty_list(tmp_path: Path) -> None:
    assert "no failures and no crashes" in _report(tmp_path, [])["demo.fail.md"]
