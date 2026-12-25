"""A setup call of a probe that answers with an undefined code is a failure, not a refusal."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as t
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases._probes import _emit, secret_key_value_len
from pkcs11_check.testcases.security import conftest as security
from pkcs11_check.testcases.security import test_ffi_length_boundary as length
from pkcs11_check.testcases.security import test_operation_state_uaf as uaf
from tests._skip_assert import assert_xfails

NO_SKIP_OR_XFAIL = True

_SECURITY = Path(security.__file__).parent
_PROBES = _SECURITY.parent / "_probes"
_UNDEFINED = 0x1234
_REFUSED = f"SETUP_REFUSED:C_SignInit:0x{_UNDEFINED:08x}\n"


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


def _security_probes() -> list[Path]:
    """The probe files that the security tests name."""
    named: set[str] = set()
    for path in _SECURITY.glob("*.py"):
        named |= set(re.findall(r'"([a-z0-9_]+)"', path.read_text(encoding="utf-8")))
    return [
        path
        for path in sorted(_PROBES.glob("*.py"))
        if (path.stem in named or path.stem.startswith("_ffi_length"))
        and path.stem != "session"  # The start calls that all probes share are not judged here.
    ]


def test_no_setup_line_hides_a_code() -> None:
    """A line that prints whatever code came back goes through the common helper."""
    files = _security_probes()
    assert len(files) > 20
    printed = re.compile(
        r'print\(\s*f"(?:SETUP_XFAIL:|\{SETUP_XFAIL_PREFIX\})[^"]*\{([^{}"]*rv[^{}"]*)\}'
    )
    found = [
        f"{path.name}: {match.group(1)}"
        for path in files
        for match in printed.finditer(path.read_text(encoding="utf-8"))
        # Only called with a code from a list of known refusals.
        if (path.name, match.group(1)) != ("recover_length.py", "refusal_name(rv)")
    ]
    assert found == []


@pytest.mark.parametrize(
    ("rv", "line"),
    [
        (int(t.CKR_DEVICE_ERROR), "SETUP_XFAIL:key import rejected: CKR_DEVICE_ERROR\n"),
        (0x80000001, "SETUP_XFAIL:key import rejected: 0x80000001\n"),
        (_UNDEFINED, f"SETUP_REFUSED:C_CreateObject:0x{_UNDEFINED:08x}\n"),
    ],
)
def test_the_helper_keeps_the_line_for_a_defined_code(
    capsys: pytest.CaptureFixture[str], rv: int, line: str
) -> None:
    _emit.emit_setup_xfail("C_CreateObject", rv, "key import rejected")
    assert capsys.readouterr().out == line


def test_a_probe_reports_an_undefined_code(capsys: pytest.CaptureFixture[str]) -> None:
    raw = SimpleNamespace(C_CreateObject=lambda *_a: _UNDEFINED)
    with pytest.raises(secret_key_value_len._SetupXfailError):
        secret_key_value_len._create_base_key(raw, 1)
    assert capsys.readouterr().out == f"SETUP_REFUSED:C_CreateObject:0x{_UNDEFINED:08x}\n"


def test_an_error_known_by_its_call_goes_to_the_parent(capsys: pytest.CaptureFixture[str]) -> None:
    """Most recipes do not name the function themselves; the call layer saw it."""
    error = CkrAssertionError("refused", int(t.CKR_DEVICE_ERROR))
    error.called = "C_GenerateKeyPair"
    with _emit.refusals_go_to_the_parent():
        raise error
    assert capsys.readouterr().out == "SETUP_REFUSED:C_GenerateKeyPair:0x00000030\n"


def _common(stdout: str) -> None:
    security.assert_subprocess_no_crash(0, stdout, "", context="probe")


def _near_size_max(stdout: str) -> None:
    length._classify_unhonorable_length_outcome(
        0, stdout, "", label_op="C_Sign", reject_rvs=(), test_id="probe"
    )


def _stale_digest(stdout: str) -> None:
    uaf._check_digest_probe(0, stdout, "", context="probe")


def _stale_derive(stdout: str) -> None:
    uaf._check_derive_probe(0, stdout, "", context="probe")


@pytest.mark.parametrize("judge", [_common, _near_size_max, _stale_digest, _stale_derive])
def test_every_parent_judges_the_code(judge: Any) -> None:
    with pytest.raises(CkrAssertionError) as caught:
        judge(_REFUSED)
    assert (caught.value.rv, caught.value.operation) == (_UNDEFINED, "C_SignInit")
    assert_xfails(judge, "SETUP_XFAIL:C_SignInit rejected: CKR_DEVICE_ERROR\n")
