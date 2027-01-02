"""The page about one run. The cases are those that real runs of 70 modules showed."""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check._plugin_report_attach import _MEMORY_VERDICTS, _record_red_zones
from pkcs11_check.core.crash_codes import death_text
from pkcs11_check.raw import red_zones
from pkcs11_check.report.__main__ import main
from pkcs11_check.report.page import changes
from pkcs11_check.report.page.causes import causes
from pkcs11_check.report.page.compose import page, short_page
from pkcs11_check.report.page.crash import death_of, places_text
from pkcs11_check.report.page.mechanisms import _listed
from pkcs11_check.report.page.run import BAD, NoRunError, Run, read_run
from pkcs11_check.report.page.text import repeat_command, said
from tests._run_folders import FILE, finding, module_facts, refused, run_folder

OK = ("passed", None)


def _page(folder: Path, before: Path | None = None, **names: str) -> str:
    return page(read_run(folder), read_run(before) if before else None, **names)


def _measured(**operations: dict[str, Any]) -> dict[str, Any]:
    """A profile of AES_GCM: the operation and its numbers."""
    empty = {"right": 0, "wrong": 0, "refused": 0, "ran": 0, "codes": []}
    return {
        "mechanisms": {
            "CKM_AES_GCM": {
                "min_key_size": 16,
                "max_key_size": 32,
                "flags": 0x300,
                "unit": "bytes",
                "operations": {f"CKF_{k}": empty | v for k, v in operations.items()},
                "tried": {"worked": ["128", "256"], "refused": [], "unit": ["bits"]},
            }
        }
    }


def _with_profile(run: Run, profile: dict[str, Any]) -> Run:
    run.profile = profile
    return run


# --- the numbers -------------------------------------------------------------------------------


def test_the_first_line_has_the_numbers_of_the_results(tmp_path: Path) -> None:
    tests = {
        "test_a": OK,
        "test_b": ("failed", refused("C_Sign", "CKR_GENERAL_ERROR")),
        "test_c": ("xfailed", finding("xfail", "a small difference")),
        "test_d": ("skipped", "CKM_X not supported"),
    }
    text = _page(run_folder(tmp_path / "run", tests), name="Example 1.4")
    lines = text.split("\n")
    assert lines[0] == "## Example 1.4"
    assert lines[2] == "1 passed · 1 failed · 1 deviation · 1 skipped"


def test_a_run_without_failures_has_no_problems(tmp_path: Path) -> None:
    text = _page(run_folder(tmp_path / "run", {"test_a": OK}))
    assert "0 failed · 0 deviations" in text
    assert "### Problems" not in text and "Not complete" not in text


def test_each_bad_test_is_in_exactly_one_cause(tmp_path: Path) -> None:
    tests = {
        f"test_{number}[{number}]": (
            "failed",
            refused("C_Sign", "CKR_GENERAL_ERROR")
            if number % 3
            else finding("fail", f"no {number}"),
        )
        for number in range(30)
    } | {"test_dead": ("crashed", "This call of the module had not returned: C_Sign")}
    run = read_run(run_folder(tmp_path / "run", tests))
    names = [case.name for cause in causes(run.cases.values()) for case in cause.tests]
    assert sorted(names) == sorted(f"test_example.py::{name}" for name in tests)
    assert len(causes(run.cases.values())) == 3


def test_a_later_pass_does_not_erase_a_failure(tmp_path: Path) -> None:
    """A unit runs again after a crash, and the log has both tries. The results count the worst."""
    folder = run_folder(tmp_path / "run", {"test_a": ("failed", "first"), "test_b": OK})
    first, second = (folder / "report.jsonl").read_text(encoding="utf-8").splitlines()
    marks = [
        json.dumps({"$report_type": "IsolatedUnitReport", "target": FILE, "attempt": attempt})
        for attempt in (0, 1)
    ]
    again = json.dumps(json.loads(first) | {"outcome": "passed", "longrepr": None})
    (folder / "report.jsonl").write_text(
        "\n".join([marks[0], first, marks[1], again, second]) + "\n", encoding="utf-8"
    )
    assert "### Problems: 1 cause for 1 test" in _page(folder)


# --- causes ------------------------------------------------------------------------------------


def test_many_tests_with_one_answer_are_one_cause(tmp_path: Path) -> None:
    tests = {
        f"test_{n}": ("failed", refused("C_GenerateKeyPair", "CKR_USER_NOT_LOGGED_IN"))
        for n in range(107)
    }
    text = _page(run_folder(tmp_path / "run", tests))
    assert "### Problems: 1 cause for 107 tests" in text
    assert "`C_GenerateKeyPair` answered `CKR_USER_NOT_LOGGED_IN` · 107 tests" in text
    assert "pkcs11-check test --module MODULE 'test_example.py::test_0'" in text


@pytest.mark.parametrize(
    ("one", "other", "number"),
    [
        pytest.param("124270 bytes; the cap is 10", "9987 bytes; the cap is 10", 1, id="numbers"),
        pytest.param("CKM_AES_CBC: output differs", "CKM_DES_CBC: output differs", 1, id="names"),
        pytest.param("accepted a wrong tag", "accepted a wrong nonce", 2, id="other words"),
    ],
)
def test_texts_that_say_the_same_are_one_cause(
    tmp_path: Path, one: str, other: str, number: int
) -> None:
    tests = {f"test_{n}": ("failed", finding("fail", text)) for n, text in enumerate((one, other))}
    run = read_run(run_folder(tmp_path / "run", tests))
    assert len(causes(run.cases.values())) == number


@pytest.mark.parametrize(
    ("key", "values", "text"),
    [
        ("attribute", ("CKA_TOKEN", "CKA_CLASS"), "C_CopyObject with two values for {}"),
        ("curve", ("secp256r1", "secp521r1"), "{} public key import with a truncated point"),
        ("case", ("bad-sealed", "dab-both"), "{}: downgrade request accepted (protected)"),
        ("curve", ("ed25519", "ed448"), "KeyVer-{}-tc4: took a public key that is not valid"),
    ],
)
def test_one_fault_for_each_curve_or_attribute_is_one_cause(
    tmp_path: Path, key: str, values: tuple[str, str], text: str
) -> None:
    names = {"ed25519": "ED-25519", "ed448": "ED-448"}
    tests = {
        f"test_x[{one}]": (
            "xfailed",
            finding("xfail", text.format(names.get(one, one)), params={key: one}),
        )
        for one in values
    }
    run = read_run(run_folder(tmp_path / "run", tests))
    assert len(causes(run.cases.values(), {"xfailed"})) == 1


def test_a_bare_assertion_has_the_name_of_its_test(tmp_path: Path) -> None:
    text = "AssertionError: assert True is False"
    names = ("test_ro_flag[1]", "test_ro_flag[2]", "test_rw_flag")
    made = _page(run_folder(tmp_path / "run", {name: ("failed", text) for name in names}))
    assert "### Problems: 2 causes for 3 tests" in made
    assert r"<br>test\_ro\_flag: assert True is False" in made


@pytest.mark.parametrize(
    ("actual", "is_answer"),
    [
        ("7b0a487b2b83adb3e7e6eb416148a34b", False),
        ("32 bytes", False),
        ("session state 3", False),
        ("CKR_DEVICE_ERROR", True),
        ("0x80000105", True),
    ],
)
def test_only_a_return_code_is_an_answer(tmp_path: Path, actual: str, is_answer: bool) -> None:
    """The same field of a finding can have a length or the wrong data."""
    found = finding("fail", "the key is wrong", operation="C_UnwrapKey", actual_ckr=actual)
    text = _page(run_folder(tmp_path / "run", {"test_a": ("failed", found)}))
    assert (f"answered `{actual}`" in text) is is_answer


def test_a_cause_has_no_empty_line_before_its_command(tmp_path: Path) -> None:
    """In a comment GitHub makes a line break out of a new line, beside the one of ``<br>``."""
    found = finding("fail", "the key is wrong", operation="C_UnwrapKey")
    text = _page(run_folder(tmp_path / "run", {"test_a": ("failed", found)}))
    assert "the key is wrong<br>`pkcs11-check test " in text
    assert not re.search(r"\n\s*<br>", text)


def test_another_answer_or_function_is_another_cause(tmp_path: Path) -> None:
    calls = [("C_Sign", "CKR_A"), ("C_Sign", "CKR_B"), ("C_Verify", "CKR_A"), ("C_Sign", "CKR_A")]
    tests = {f"test_{n}": ("failed", refused(*call)) for n, call in enumerate(calls)}
    found = causes(read_run(run_folder(tmp_path / "run", tests)).cases.values())
    assert [len(one.tests) for one in found] == [2, 1, 1]


def test_a_crash_comes_first_and_then_the_severity(tmp_path: Path) -> None:
    tests = {
        "test_high": ("failed", finding("fail", "high one")),
        "test_critical": ("failed", finding("fail", "critical one", severity="CRITICAL")),
        "test_dead": ("crashed", "This call of the module had not returned: C_Encrypt\nmore"),
    }
    found = causes(read_run(run_folder(tmp_path / "run", tests)).cases.values())
    assert [one.severity for one in found] == ["", "CRITICAL", "HIGH"]
    assert found[0].function == "C_Encrypt"
    text = _page(tmp_path / "run")
    assert "the process died in `C_Encrypt` · 1 test" in text


# A crash as the reports have it: the call, the words of the process, then the stacks.
_DIED = """\
This call of the module had not returned: C_Encrypt (CKM_AES_GCM)
thread '<unnamed>' (1207) panicked at src/aes.rs:669:17:
\x1b[31minternal error: no such state\x1b[0m
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
Fatal Python error: Aborted

Thread 0x000073d9fdadda6c [pkcs11-check-ti] (most recent call first):
  File "/usr/lib/python3.14/threading.py", line 1024 in _bootstrap

Current thread's C stack trace (most recent call first):
  Binary file "/usr/lib/libpython3.14.so.1.0", at _Py_DumpStack+0x3e [0x7af01d8c7cee]
  Binary file "/usr/lib/libc.so.6", at +0x45330 [0x7af01d245330]
  Binary file "/usr/lib/libc.so.6", at abort+0x27 [0x7af01d2288ff]
  Binary file "/usr/lib/libcrypto.so.3", at SHA1_Update+0x12b [0x73d9fa4473aa]
  Binary file "/usr/lib/libcrypto.so.3", at +0x395914 [0x73d9fa4473ab]
  Binary file "/usr/lib/libcrypto.so.3", at EVP_Digest+0x96 [0x73d9fa4473ac]
  Binary file "/usr/lib/libcrypto.so.3", at SHA1+0x35 [0x73d9fa4473ad]
  Binary file "/opt/example/libexample.so", at C_Encrypt+0x139 [0x73d9fa432776]
  Binary file "/usr/lib/_ctypes.cpython-314-x86_64-linux-gnu.so", at +0x172db [0x7af01df592db]
  Binary file "/usr/lib/libc.so.6", at +0x3680 [0x7af01d203680]

Extension modules: _cffi_backend (total: 1)
"""
_CHECKED = """\
This call of the module had not returned: C_Sign
The module ended the test process with exit code 1 in test_example.py::test_a.
lib/sign.c:8012:5: runtime error: null pointer passed as argument 2
    #0 0x7ae47b1ef55e in encode_message lib/sign.c:8012
    #1 0x7ae47eefdaf5 in C_Sign lib/api.c:4096
    #2 0x7ae47c1d2a55 in ffi_call_unix64 (/lib64/libffi.so.8+0x7a55) (BuildId: 4ad5)
    #3 0x71d42c15d680 in __libc_start_call_main (/lib64/libc.so.6+0x3680) (BuildId: 8507)
"""


def test_a_crash_says_where_and_what_the_process_said(tmp_path: Path) -> None:
    text = _page(run_folder(tmp_path / "run", {"test_dead": ("crashed", _DIED)}))
    assert "- the process died in `C_Encrypt` · 1 test · `AES_GCM`<br>Aborted · thread" in text
    assert "src/aes.rs:669:17: · internal error: no such state" in text
    way = "libcrypto.so.3: SHA1_Update+0x12b ← +0x395914 ← … ← SHA1+0x35"
    assert f"<br>in `{way} ← libexample.so: C_Encrypt+0x139`" in text
    for noise in ("libpython", "libc.so", "RUST_BACKTRACE", "Extension modules", "0x73d9"):
        assert noise not in text


def test_the_stack_of_a_sanitizer_has_the_lines_of_the_source() -> None:
    death = death_of(_CHECKED)
    assert death.reason == "exit code 1"
    assert death.words == ["lib/sign.c:8012:5: runtime error: null pointer passed as argument 2"]
    assert places_text(death.places) == "sign.c:8012: encode_message ← api.c:4096: C_Sign"


def test_two_crashes_in_one_function_are_two_causes(tmp_path: Path) -> None:
    other = _DIED.replace("SHA1_Update+0x12b", "RAND_bytes+0x9")
    moved = _DIED.replace("SHA1_Update+0x12b", "SHA1_Update+0x99").replace("(1207)", "(1313)")
    tests = {f"test_{n}": ("crashed", text) for n, text in enumerate((_DIED, other, moved))}
    found = causes(read_run(run_folder(tmp_path / "run", tests)).cases.values())
    assert [len(one.tests) for one in found] == [2, 1]


def test_a_kill_from_outside_is_no_crash_of_the_module(tmp_path: Path) -> None:
    said_by_us = (
        f"This call of the module had not returned: C_Sign\nThe test process {death_text(-9)}."
    )
    text = _page(run_folder(tmp_path / "run", {"test_dead": ("crashed", said_by_us)}))
    assert "- the process was killed from outside in `C_Sign` · 1 test<br>signal 9" in text
    assert "usually memory ran out" in text and "the process died" not in text


def test_a_crash_without_details_is_still_there(tmp_path: Path) -> None:
    text = _page(run_folder(tmp_path / "run", {"test_dead": ("crashed", "it ended")}))
    assert "- the process died · 1 test<br>it ended" in text


def test_a_report_of_0_5_0_has_its_causes_from_the_text(tmp_path: Path) -> None:
    """There the call has no field of its own, and the module has no slot and token."""
    old = refused("C_Sign", "CKR_DEVICE_ERROR")
    del old["call"]
    advertised = finding("fail", "AES_GCM:sign: advertised but not operational")
    tests = {"test_a": ("failed", old), "test_b": ("failed", advertised)}
    facts = {"file": {"basename": "libexample.so"}, "library_version": "1.4"}
    text = _page(run_folder(tmp_path / "run", tests, version="0.5.0", module=facts))
    assert "`C_Sign` answered `CKR_DEVICE_ERROR`" in text
    assert "1 test · `AES_GCM`" in text
    assert "version 1.4" in text and "PIN length" not in text


# --- the end of the run ------------------------------------------------------------------------


def test_a_run_that_stopped_says_it_before_all_else(tmp_path: Path) -> None:
    folder = run_folder(
        tmp_path / "run", {"test_a": OK}, summary={"crash_limited": 36, "incomplete": True}
    )
    lines = _page(folder).split("\n")
    assert lines[4] == "⚠️ **Not complete:** 36 test(s) left out by the crash limit"


def test_a_crash_of_a_helper_process_is_not_forgotten(tmp_path: Path) -> None:
    text = _page(run_folder(tmp_path / "run", {"test_a": OK}, summary={"child_crash": 1}))
    assert "⚠️ 1 crash in a helper process" in text


# --- the module --------------------------------------------------------------------------------


def test_the_usual_facts_are_there(tmp_path: Path) -> None:
    text = _page(run_folder(tmp_path / "run", {"test_a": OK}))
    for part in (
        "Example Works · Example token library · version 1.4",
        "| Crypto library | OpenSSL 3.5.5 |",
        "`RNG` `LOGIN_REQUIRED` `USER_PIN_INITIALIZED` `TOKEN_INITIALIZED`",
        "| PIN length | 4 to 64 bytes |",
        "| Sessions | no limit |",
        "| Memory | not told |",
        "| Tested on | fedora 44 · x86\\_64 |",
    ):
        assert part in text


def test_values_that_cannot_be_right_get_a_warning(tmp_path: Path) -> None:
    facts = module_facts()
    facts["token"] |= {"min_pin_length": 4096, "max_pin_length": 4, "flags": 0x80000001}
    facts["mechanism_info"]["CKM_AES_GCM"] |= {"min_key_size": 32, "max_key_size": 16}
    text = _page(run_folder(tmp_path / "run", {"test_a": OK}, module=facts))
    assert "4096 to 4 bytes ⚠️ the smallest is above the largest" in text
    assert "`RNG` · ⚠️ not in the standard: `0x80000000`" in text
    assert "32 to 16 bytes ⚠️" in text


def test_numbers_outside_the_standard_have_their_origin(tmp_path: Path) -> None:
    info = {name: {"flags": 0x2800} for name in ("0x00004041", "0x80010001", "0x00004444")}
    facts = module_facts(mechanism_info=info)
    text = _page(run_folder(tmp_path / "run", {"test_a": OK}, module=facts))
    assert (
        "1 from the draft of 3.3 (`0x00004041`), 1 of the vendor (`0x80010001`), 1 unknown" in text
    )
    assert "`0x4041` ⚠️ draft 3.3: `COMP_KEM`" in text
    assert "`0x4444` ⚠️ not in the standard" in text
    assert "<b>Of the vendor</b>" in text and "<b>Unknown numbers</b>" in text


def test_not_supported_is_only_what_never_worked(tmp_path: Path) -> None:
    """The profile saw a refusal of both functions, but the tests used one of them well."""
    counts = {"function_coverage": {"ok_counts": {"C_VerifyInit": 107, "C_WrapKey": 0}}}
    run = read_run(run_folder(tmp_path / "run", {"test_a": OK}, coverage=counts))
    text = page(_with_profile(run, _measured() | {"not_offered": ["C_VerifyInit", "C_WrapKey"]}))
    assert "| Functions not supported | `C_WrapKey` |" in text


def test_post_quantum_comes_first_and_each_mechanism_once(tmp_path: Path) -> None:
    names = [
        *("CKM_AES_GCM", "CKM_ML_KEM", "CKM_SEED_CBC", "CKM_ARIA_CBC", "CKM_CAMELLIA_CBC"),
        *("CKM_SHA256", "CKM_SHA256_HMAC", "CKM_SHA256_RSA_PKCS", "CKM_HKDF_DERIVE"),
        *("CKM_DES3_CBC", "CKM_ECDSA", "CKM_CHACHA20", "CKM_DSA", "CKM_GENERIC_SECRET_KEY_GEN"),
    ]
    facts = module_facts(mechanism_info={name: {"flags": 0} for name in names})
    text = _page(run_folder(tmp_path / "run", {"test_a": OK}, module=facts))
    families = re.findall(r"<summary><b>([^<]+)</b> · (\d+)", text)
    assert families[0] == ("Post-quantum", "1")
    assert ("Camellia, ARIA and SEED", "3") in families
    assert sum(int(number) for _, number in families) == len(names)


def test_the_table_shows_what_was_tried_and_how_it_ended(tmp_path: Path) -> None:
    tests = {"test_a": ("failed", refused("C_Encrypt", "CKR_GENERAL_ERROR", "CKM_AES_GCM"))}
    run = read_run(run_folder(tmp_path / "run", tests))
    text = page(_with_profile(run, _measured(ENCRYPT={"right": 2}, DECRYPT={"wrong": 1})))
    row = next(line for line in text.split("\n") if line.startswith("| `AES_GCM`"))
    assert row == "| `AES_GCM` | 16 to 32 bytes | 128, 256 bits | ✅ | ❌ | ❌ 1 failed |"
    assert "seen only by the profile" not in text


@pytest.mark.parametrize(
    ("names", "text"),
    [
        (["P-521", "P-256", "P-1024"], "P-256, P-521, P-1024"),
        (["ML-DSA-87", "ML-DSA-44", "ML-DSA-65"], "ML-DSA: 44, 65, 87"),
        (["Ed448", "Ed25519ph", "Ed25519"], "Ed448, Ed25519, Ed25519ph"),
        (["L2048-N256", "L1024-N160"], "L1024-N160, L2048-N256"),
        ([], ""),
    ],
)
def test_names_are_in_their_order_and_short(names: list[str], text: str) -> None:
    assert _listed(names) == text


def test_a_wrong_result_that_only_the_profile_saw_is_a_problem(tmp_path: Path) -> None:
    run = read_run(run_folder(tmp_path / "run", {"test_a": OK}))
    text = page(_with_profile(run, _measured(ENCRYPT={"wrong": 1})))
    assert "- **wrong result**, seen only by the profile: `AES_GCM` encrypt" in text


# --- what changed ------------------------------------------------------------------------------


def _pair(tmp_path: Path, old: Any, new: Any, **more: Any) -> tuple[Path, Path]:
    before = run_folder(tmp_path / "old", {"test_a": old}, **more)
    return run_folder(tmp_path / "new", {"test_a": new}), before


REFUSED = finding("xfail", "AES_GCM is refused", mechanism="CKM_AES_GCM")
WRONG = finding("fail", "AES_GCM is wrong", mechanism="CKM_AES_GCM")


@pytest.mark.parametrize(
    ("old", "new", "way"),
    [
        (OK, ("failed", WRONG), "passed → failed"),
        (OK, ("xfailed", REFUSED), "passed → deviation"),
        (("xfailed", REFUSED), ("failed", WRONG), "deviation → failed"),
        (("failed", WRONG), ("crashed", "C_Encrypt did not return"), "failed → crashed"),
    ],
)
def test_worse_one_way_is_better_the_other_way(
    tmp_path: Path, old: Any, new: Any, way: str
) -> None:
    now, before = _pair(tmp_path, old, new)
    text = _page(now, before, since="v1.3.0")
    assert "### Since v1.3.0: 1 worse · 0 better · 0 new mechanisms · 0 gone" in text
    assert way in text
    back = _page(before, now)
    assert "0 worse · 1 better" in back
    assert " → ".join(reversed(way.split(" → "))) in back


@pytest.mark.parametrize(
    ("old", "new", "totals"),
    [
        (("skipped", "no"), ("failed", WRONG), "1 worse · 0 better"),
        (("skipped", "no"), ("xfailed", REFUSED), "1 worse · 0 better"),
        (("skipped", "no"), OK, "0 worse · 0 better"),
        (("failed", WRONG), ("skipped", "no"), "0 worse · 0 better"),
    ],
)
def test_a_test_that_did_not_run_before_is_only_new_when_it_fails(
    tmp_path: Path, old: Any, new: Any, totals: str
) -> None:
    assert totals in _page(*_pair(tmp_path, old, new))


@pytest.mark.parametrize(
    ("old", "new", "way"),
    [
        ({"right": 2}, {"right": 2, "refused": 1}, 0),
        ({"right": 2}, {"right": 1, "refused": 1}, -1),
        ({"right": 2, "refused": 1}, {"right": 3}, 1),
        ({"right": 2}, {"refused": 2}, -1),
        ({"right": 2}, {"right": 2, "wrong": 1}, -1),
    ],
)
def test_two_versions_of_this_tool_count_refusals_in_another_way(
    old: Any, new: Any, way: int
) -> None:
    """A refusal that the older version did not ask for, or called an error, is not worse."""
    assert (changes._direction(old, new, same_cases=False) or 0) == way


@pytest.mark.parametrize(
    ("loaded", "built", "same"),
    [
        ("OpenSSL 3.5.10", "openssl 3.5.10-1~deb13u1 (of the build)", True),
        ("OpenSSL 3.5.1", "openssl 3.5.10-1~deb13u1 (of the build)", False),
        ("OpenSSL 3.5", "openssl 3.5.10 (of the build)", False),
        ("OpenSSL 4.1.1", "openssl 3.5.10 (of the build)", False),
        ("OpenSSL 3.5.10", "OpenSSL 3.5.10", False),
    ],
)
def test_a_library_of_the_build_can_be_the_one_that_was_loaded(
    loaded: str, built: str, same: bool
) -> None:
    assert changes._is_same_library(loaded, built) is same
    assert changes._is_same_library(built, loaded) is same


def test_a_setting_that_the_older_version_did_not_record_is_no_change(tmp_path: Path) -> None:
    now, before = _pair(tmp_path, OK, OK)
    for folder, selection in (
        (now, {"marker": "x", "watch_memory": True}),
        (before, {"marker": "x"}),
    ):
        path = folder / "results.json"
        saved = json.loads(path.read_text(encoding="utf-8"))
        saved.setdefault("run", {})["selection"] = selection
        path.write_text(json.dumps(saved), encoding="utf-8")
    assert "other tests were chosen" not in _page(now, before)


def test_nothing_changed(tmp_path: Path) -> None:
    text = _page(*_pair(tmp_path, ("failed", WRONG), ("failed", WRONG)))
    assert "0 worse · 0 better · 0 new mechanisms · 0 gone" in text
    assert "Not only the module is different" not in text


def test_the_tests_and_the_profile_give_one_line_for_one_change(tmp_path: Path) -> None:
    now, before = (read_run(one) for one in _pair(tmp_path, OK, ("failed", WRONG)))
    _with_profile(before, _measured(ENCRYPT={"right": 2}))
    _with_profile(now, _measured(ENCRYPT={"wrong": 2}))
    assert "1 worse · 0 better" in page(now, before)


@pytest.mark.parametrize(
    ("old", "new", "totals"),
    [
        pytest.param({"right": 2}, {"right": 1, "wrong": 1}, "1 worse · 0 better", id="wrong"),
        pytest.param({"right": 2}, {"right": 1, "refused": 1}, "1 worse · 0 better", id="refused"),
        pytest.param({"right": 26}, {"right": 22}, "0 worse · 0 better", id="only fewer cases"),
        pytest.param({"wrong": 1}, {"right": 1}, "0 worse · 1 better", id="repaired"),
    ],
)
def test_changes_of_the_profile(
    tmp_path: Path, old: dict[str, int], new: dict[str, int], totals: str
) -> None:
    now, before = (read_run(one) for one in _pair(tmp_path, OK, OK))
    _with_profile(before, _measured(ENCRYPT=old))
    assert totals in page(_with_profile(now, _measured(ENCRYPT=new)), before)


def test_another_version_of_the_tool_counts_only_another_kind_of_result(tmp_path: Path) -> None:
    now, before = (read_run(one) for one in _pair(tmp_path, OK, OK, version="0.5.0"))
    _with_profile(before, _measured(ENCRYPT={"right": 5, "refused": 1}))
    _with_profile(now, _measured(ENCRYPT={"right": 9, "refused": 3}))
    text = page(now, before)
    assert "0 worse · 0 better" in text
    assert "⚠️ Not only the module is different: pkcs11-check 0.5.0 → 0.5.1." in text


def test_another_crypto_library_gets_a_warning(tmp_path: Path) -> None:
    other = module_facts(crypto_libraries=[{"name": "OpenSSL", "version": "4.1.1", "file": "x"}])
    text = _page(*_pair(tmp_path, OK, OK, module=other))
    assert "Not only the module is different: crypto library OpenSSL 4.1.1 → OpenSSL 3.5.5." in text


def test_equal_changes_of_many_mechanisms_are_one_line(tmp_path: Path) -> None:
    names = [f"CKM_{name}" for name in ("ECDSA", "ECDH1_DERIVE", "ECDSA_SHA256")]
    old = module_facts(
        mechanism_info={n: {"min_key_size": 160, "max_key_size": 521} for n in names}
    )
    new = module_facts(
        mechanism_info={n: {"min_key_size": 192, "max_key_size": 521} for n in names}
    )
    before = run_folder(tmp_path / "old", {"test_a": OK}, module=old)
    text = _page(run_folder(tmp_path / "new", {"test_a": OK}, module=new), before)
    lines = [line for line in text.split("\n") if "smallest key" in line]
    assert lines == ["- `ECDH1_DERIVE`, `ECDSA`, `ECDSA_SHA256` · smallest key · 160 → 192 bits"]


def test_new_and_gone_mechanisms(tmp_path: Path) -> None:
    info = {"CKM_AES_GCM": {"flags": 0x300}, "CKM_AES_CCM": {"flags": 0x300}}
    now, before = _pair(tmp_path, OK, OK, module=module_facts(mechanism_info=info))
    text = _page(now, before)
    assert "1 new mechanism · 1 gone" in text
    assert "- Post-quantum: `ML_DSA`" in text and "- AES: `AES_CCM`" in text


# --- the rest of the page ----------------------------------------------------------------------


def test_skipped_tests_have_a_reason_with_a_number(tmp_path: Path) -> None:
    tests = {
        "test_a": ("skipped", "CKM_ML_KEM not supported"),
        "test_b": ("skipped", "CKM_AES_CBC not supported"),
        "test_c": ("skipped", "Destructive test (use --destructive to enable)"),
    }
    text = _page(run_folder(tmp_path / "run", tests))
    assert "<summary>Not tested (3)</summary>" in text
    assert "- **2 not offered by the module**: … not supported (2)" in text
    assert "- **1 needs an option, a PIN or another set-up**: Destructive test" in text


def _a_memory_finding(how: Any, where: str) -> dict[str, Any]:
    """One as the watch itself makes it, so that a new form of its label is noticed here."""
    classification.clear()
    found = red_zones.Finding("C_Digest", None, how, where, "text", 0)
    red_zones._state.findings.append(found)
    _record_red_zones(SimpleNamespace(when="call", outcome="passed"))
    (record,) = classification.get_records()
    classification.clear()
    return asdict(record)


@pytest.mark.parametrize(
    ("more", "words"),
    [
        (
            {},
            "reads and writes beside the buffers of each call were watched, and nothing was found.",
        ),
        ({"memory_watch": "writes"}, "were watched, reads were not, and nothing was found."),
        ({"memory_watch": "off"}, "were not watched."),
    ],
)
def test_the_page_says_what_of_the_memory_was_watched(
    tmp_path: Path, more: dict[str, str], words: str
) -> None:
    folder = run_folder(tmp_path / "run", {"test_a": OK}, run={"selection": more})
    line = next(line for line in _page(folder).split("\n") if line.startswith("Memory: "))
    assert line.endswith(words)


@pytest.mark.parametrize("how", _MEMORY_VERDICTS)
@pytest.mark.parametrize(
    "where",
    [
        "argument 2 (CK_BYTE_PTR)",
        "data that argument 2 (CK_MECHANISM_PTR) points to with pNonce",
        "the buffer for CKA_VALUE",
        "ulValueLen of CKA_VALUE in its template",
    ],
)
def test_a_finding_of_the_memory_watch_is_counted(tmp_path: Path, how: str, where: str) -> None:
    folder = run_folder(tmp_path / "run", {"test_a": ("failed", _a_memory_finding(how, where))})
    assert "were watched, and **1 test found something**." in _page(folder)


def test_an_old_version_did_not_watch_the_memory(tmp_path: Path) -> None:
    assert "Memory: " not in _page(run_folder(tmp_path / "run", {"test_a": OK}, version="0.4.0"))


def test_the_short_form_fits_into_release_notes(tmp_path: Path) -> None:
    tests = {f"test_{n}": ("failed", finding("fail", "x" * n)) for n in range(1, 30)}
    now = read_run(run_folder(tmp_path / "new", tests))
    before = read_run(run_folder(tmp_path / "old", dict.fromkeys(tests, OK)))
    text = short_page(now, before, name="Example", since="v1")
    assert text.startswith("**Example**: 0 passed · 29 failed · 0 deviations")
    assert len(text.strip().split("\n")) <= 14
    assert "<details>" not in text and "- since v1: **" in text


# --- strange input -----------------------------------------------------------------------------


def test_text_of_the_module_has_no_meaning_in_the_page(tmp_path: Path) -> None:
    facts = module_facts(
        manufacturer_id="<img src=x>| `a` @someone",
        library_description="**bold**\n## title\x1b[31m\u202e",
    )
    tests = {"test_a[`|<b>]": ("failed", finding("fail", "</details><script>|\n# x"))}
    text = _page(run_folder(tmp_path / "run", tests, module=facts), name="<b>|x")
    assert not re.search(r"(?<!\\)<(?:img|script|/details><)", text)
    assert "\n## title" not in text and "**bold**" not in text
    assert "\x1b" not in text and "\u202e" not in text
    row = next(line for line in text.split("\n") if line.startswith("| Library"))
    assert len(re.findall(r"(?<!\\)\|", row)) == 3


def test_facts_of_another_kind_have_no_meaning_in_the_page(tmp_path: Path) -> None:
    bad = "<img src=x> | `b` [c](d)"
    facts = module_facts()
    facts["library_version"] = facts["manufacturer_id"] = bad
    facts["slot"] = {"flags": bad, "hardware_version": bad, "firmware_version": bad}
    numbers = ("max_session_count", "max_rw_session_count", "min_pin_length", "max_pin_length")
    facts["token"] |= {key: bad for key in (*numbers, "hardware_version", "flags", "model")}
    facts["mechanism_info"]["CKM_AES_GCM"] = {
        key: bad for key in ("min_key_size", "max_key_size", "unit", "flags")
    }
    tests = {"test_a": ("failed", finding("fail", bad, severity=bad))}
    text = _page(run_folder(tmp_path / "run", tests, module=facts))
    assert not re.search(r"(?<!\\)(?:<img|`b`|\[c)", text)


@pytest.mark.parametrize("name", ["test_a[it's]", "test_a[`id`]", "test_a[a|b]", "test_a[é]"])
def test_a_command_is_only_there_when_it_can_be_pasted(tmp_path: Path, name: str) -> None:
    assert repeat_command(name) == ""
    text = _page(run_folder(tmp_path / "run", {name: ("failed", finding("fail", "wrong"))}))
    assert "1 cause for 1 test" in text and "pkcs11-check test" not in text


@pytest.mark.parametrize(
    ("text", "rest"),
    [
        ("cannot open /home/anna/x.so", "cannot open x.so"),
        ("cannot open /home/anna example/my build/x.so now", "cannot open x.so now"),
        ("path:/srv/build/one/x.so", "path:x.so"),
        ("see file:///home/anna/x.so", "see x.so"),
        ("see file:///srv/build/x.so", "see x.so"),
        ("no folder /Users/anna/", "no folder"),
        ("no folder /home/anna, stop", "no folder /… stop"),
        (r"no C:\Users\Anna Example\x.dll here", "no x.dll here"),
        ("no C:/Users/anna/x.dll here", "no x.dll here"),
        (r"no \\server\share\x.dll here", "no x.dll here"),
        ("https://example.org/a/b/c stays", "https://example.org/a/b/c stays"),
        ("CKA_ID / CKA_LABEL and a/b/c stay", "CKA_ID / CKA_LABEL and a/b/c stay"),
        ("mode: AES/CBC/PKCS7", "mode: AES/CBC/PKCS7"),
    ],
)
def test_folders_are_left_out_in_each_form(text: str, rest: str) -> None:
    assert said(text).replace("\\", "") == rest


@pytest.mark.parametrize(
    "end",
    ["", " now", ", see a/b", ": no", "/", "/x.so", " example/x.so"]
    + [r"\n", r"\x00", r" and a\b", r" and a\b/c", r"\n and a/b", "'", '" x/y'],
)
@pytest.mark.parametrize(
    "folder",
    ["/home/", "/Users/", "/var/home/", "/export/home/", "/mnt/home/", "/mnt/c/Users/"]
    + ["C:/Users/", "C:\\Users\\", "c:\\users\\", "file:///home/", r"\\server\home\\"[:-1]],
)
def test_the_name_of_a_person_is_never_there(folder: str, end: str) -> None:
    assert "anna" not in said(f"cannot open {folder}anna{end}")
    assert "anna" not in said(f"path={folder}anna{end}")


def test_no_folder_of_the_person_who_ran_it(tmp_path: Path) -> None:
    text = "cannot open /home/someone/secret-project/build/libexample.so now"
    tests = {"test_a": ("failed", finding("fail", text)), "test_b": ("skipped", text)}
    made = _page(run_folder(tmp_path / "run", tests))
    assert "someone" not in made and "secret-project" not in made
    assert "cannot open libexample.so now" in made


def test_the_results_alone_are_enough_for_the_numbers(tmp_path: Path) -> None:
    folder = run_folder(tmp_path / "run", {"test_a": OK, "test_b": ("failed", WRONG)})
    (folder / "report.jsonl").unlink()
    text = _page(folder)
    assert "1 passed · 1 failed" in text
    assert "report.jsonl is missing, so the page has only the numbers" in text


def test_a_cut_log_is_used_and_named(tmp_path: Path) -> None:
    folder = run_folder(tmp_path / "run", {"test_a": OK, "test_b": ("failed", WRONG)})
    with (folder / "report.jsonl").open("a", encoding="utf-8") as log:
        log.write('{"$report_type": "TestRep')
    text = _page(folder)
    assert "1 cause for 1 test" in text and "report.jsonl has 1 damaged lines" in text


@pytest.mark.parametrize("content", ["", "{", "[]", '{"tool": "other"}', "[" * 100_000])
def test_a_folder_without_a_run_is_an_error(tmp_path: Path, content: str) -> None:
    (tmp_path / "results.json").write_text(content, encoding="utf-8")
    with pytest.raises(NoRunError):
        read_run(tmp_path)


@pytest.mark.parametrize("part", ["summary", "units", "provenance", "coverage", "run"])
@pytest.mark.parametrize("value", [None, [], {}, "text", 7])
def test_a_part_of_another_form_is_a_missing_part(tmp_path: Path, part: str, value: Any) -> None:
    folder = run_folder(tmp_path / "run", {"test_a": OK})
    data = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    (folder / "results.json").write_text(json.dumps(data | {part: value}), encoding="utf-8")
    assert _page(folder, folder).startswith("## ")
    assert short_page(read_run(folder))


def test_a_very_large_run_stays_below_the_limit_of_a_page(tmp_path: Path) -> None:
    """A summary of GitHub takes 1 MiB. Each of these failures has its own text."""
    letters = "abcdefghijklmnopqrstuvwxyz"
    tests = {
        f"test_{'n' * 200}[{n}]": (
            "failed" if n % 2 else "xfailed",
            finding(
                "fail" if n % 2 else "xfail",
                " ".join(letters[n // 26**k % 26] for k in range(4)) + " word" * 100,
            ),
        )
        for n in range(20_000)
    }
    info = {
        f"0x{n:08x}": {"min_key_size": 1, "max_key_size": 2, "flags": 0xFFFFFFFF}
        for n in range(5000)
    }
    folder = run_folder(tmp_path / "run", tests, module=module_facts(mechanism_info=info))
    text = _page(folder)
    assert "0 passed · 10,000 failed · 10,000 deviations" in text
    assert len(text.encode()) < 1 << 20
    assert "and 4000 more mechanisms" in text


# --- the command -------------------------------------------------------------------------------


def test_the_command_writes_the_page(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    now, before = _pair(tmp_path, OK, ("failed", WRONG))
    names = ["--name", "Example", "--before", str(before), "--before-name", "v1"]
    assert main(["page", str(now), *names]) == 0
    shown = capsys.readouterr().out
    assert shown.startswith("## Example\n") and "### Since v1" in shown
    target = tmp_path / "page.md"
    assert main(["page", str(now), *names, "--output", str(target)]) == 0
    assert target.read_text(encoding="utf-8") == shown
    assert main(["page", str(now), "--short"]) == 0
    assert capsys.readouterr().out.startswith("**libexample.so**: ")


def test_the_command_without_a_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["page", str(tmp_path)]) == 2
    assert "has no results.json" in capsys.readouterr().err


def test_a_damaged_older_run_does_not_stop_the_page(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    now = run_folder(tmp_path / "run", {"test_a": OK})
    assert main(["page", str(now), "--before", str(tmp_path / "none")]) == 0
    given = capsys.readouterr()
    assert "no comparison" in given.err and "### Since" not in given.out


def test_the_page_never_replaces_a_file_of_the_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    now = run_folder(tmp_path / "run", {"test_a": OK})
    old = (now / "results.json").read_bytes()
    assert main(["page", str(now), "--output", str(now / "results.json")]) == 2
    assert "would overwrite the input" in capsys.readouterr().err
    assert (now / "results.json").read_bytes() == old
    for _ in range(2):  # but its own page can be made again
        assert main(["page", str(now), "--output", str(now / "page.md")]) == 0


def test_bad_outcomes_are_the_same_everywhere() -> None:
    assert BAD == {"failed", "error", "crashed", "timeout"}
