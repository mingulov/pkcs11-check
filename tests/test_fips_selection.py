"""What the markers ``fips`` and ``fips186_4_legacy`` select, and what the token smoke test sees."""

from __future__ import annotations

import json
from ctypes import POINTER, cast
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.cli.app import app
from pkcs11_check.cli.list_tests_cmd import enumerate_nodeids
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CK_TOKEN_INFO, CKR_DEVICE_ERROR, CKR_OK
from pkcs11_check.testcases.acvp.rsa.base_loader import with_legacy_mark
from pkcs11_check.testcases.test_vendor_extensions import TestFIPSMode as _TokenSmoke
from tests._plain_cli_runner import PIPED

_FLAGS = "test_session_validation_flags.py::TestSessionValidationFlags::"
_OBJECTS = "test_validation_objects.py::TestValidationObjects::"
_SELECTED = {
    _FLAGS + "test_get_session_validation_flags_returns_flags",
    _FLAGS + "test_flags_after_a_completed_digest[single]",
    _FLAGS + "test_flags_after_a_completed_digest[multipart]",
    _FLAGS + "test_flags_follow_the_last_completed_operation",
    _FLAGS + "test_flags_belong_to_their_session",
    *(
        _FLAGS + f"test_an_operation_that_did_not_complete_keeps_the_flags[{attempt}]"
        for attempt in ("update", "size-query", "cancel", "error")
    ),
    _OBJECTS + "test_validation_object_enumeration",
    _OBJECTS + "test_validation_type_is_known",
    _OBJECTS + "test_validation_level_is_readable",
    _OBJECTS + "test_validation_authority_type_is_known",
    _OBJECTS + "test_validation_module_id_is_string",
    _OBJECTS + "test_validation_objects_are_read_only",
}
_TOKEN_SMOKE = "test_vendor_extensions.py::TestFIPSMode::test_token_flags_readable"


def _listed(marker: str | None, *targets: str, match: str | None = None) -> set[str]:
    nodeids = enumerate_nodeids(
        list(targets),
        match=match,
        marker=marker,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
        include_disabled=True,
    )
    return {normalize_nodeid(each).rpartition("testcases/")[2] for each in nodeids}


def test_fips_selects_exactly_the_documented_checks() -> None:
    assert _listed("fips") == _SELECTED


def test_the_token_smoke_test_keeps_its_name_and_its_marker() -> None:
    files = ("test_vendor_extensions.py", "test_validation_objects.py")
    smoke = _listed("smoke", *files)
    assert _TOKEN_SMOKE in smoke
    assert not smoke & _SELECTED


@pytest.mark.parametrize(
    ("algorithm", "legacy"),
    [
        ("RSA-SigVer-FIPS186-2", True),
        ("RSA-SigGen-FIPS186-4", True),
        ("RSA-KeyGen-FIPS186-5", False),
    ],
)
def test_the_source_of_a_vector_decides_about_the_legacy_mark(algorithm: str, legacy: bool) -> None:
    vector = {"algorithm": algorithm}
    (parameter,) = with_legacy_mark([("tc1", vector)])
    values = parameter.values if legacy else parameter
    assert tuple(values) == ("tc1", vector)
    names = [mark.name for mark in getattr(parameter, "marks", ())]
    assert names == (["fips186_4_legacy"] if legacy else [])


def test_a_name_pattern_does_not_see_the_marker_of_the_validation_checks() -> None:
    """``--match`` finds what it found before these tests had a marker."""
    file = "test_validation_objects.py"
    objects = {each for each in _SELECTED if each.startswith(file)}
    assert _listed(None, file, match="fips") == set()
    assert _listed(None, file, match="not fips") == objects
    assert _listed("fips", file, match="not fips and type") == {
        each for each in objects if "type" in each
    }
    # Other markers are found as before.
    assert _listed(None, file, match="object and not fips") == objects
    assert _TOKEN_SMOKE in _listed(None, "test_vendor_extensions.py", match="fips")


def test_a_name_pattern_does_not_see_the_marker_of_a_vector(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vectors = tmp_path / "acvp" / "gen-val" / "json-files" / "RSA-KeyGen-FIPS186-4"
    vectors.mkdir(parents=True)
    test = {"tcId": 1, "n": "c1", "e": "010001"}
    projection = {"testGroups": [{"tgId": 1, "modulo": 2048, "tests": [test]}]}
    (vectors / "internalProjection.json").write_text(json.dumps(projection), encoding="utf-8")
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(tmp_path))
    file = "acvp/test_acvp_rsa_keygen.py"
    marked = _listed("fips186_4_legacy", file)
    assert len(marked) == 2
    assert _listed(None, file, match="legacy") == set()
    assert _listed(None, file, match="not legacy") == _listed(None, file) > marked


@pytest.mark.parametrize("marker", ["fips", "fips186_4_legacy", "key_is_a_means"])
def test_other_test_files_can_use_these_markers(tmp_path: Path, marker: str) -> None:
    (tmp_path / "test_own.py").write_text(
        "import pytest\n\n"
        f"@pytest.mark.{marker}\ndef test_marked():\n    pass\n\n"
        "def test_plain():\n    pass\n",
        encoding="utf-8",
    )
    (nodeid,) = _listed(marker, str(tmp_path / "test_own.py"))
    assert nodeid.endswith("test_own.py::test_marked")


def test_an_empty_listing_says_that_nothing_was_checked(tmp_path: Path) -> None:
    (tmp_path / "test_own.py").write_text("def test_plain():\n    pass\n", encoding="utf-8")
    result = PIPED.invoke(app, ["list-tests", "--marker", "fips", str(tmp_path)])
    assert result.exit_code == 0
    assert result.stdout == ""
    assert "0 node-ids matched (fips)" in result.stderr
    assert "Nothing was checked" in result.stderr


def _read_flags(rv: int, flags: int | None) -> int:
    """Run the smoke test on a module with this answer; the number of calls."""
    calls = 0

    def get_token_info(_slot: int, out: Any) -> int:
        nonlocal calls
        calls += 1
        if flags is not None:
            cast(out, POINTER(CK_TOKEN_INFO)).contents.flags = flags
        return rv

    raw = SimpleNamespace(C_GetTokenInfo=get_token_info)
    _TokenSmoke().test_token_flags_readable(SimpleNamespace(raw=raw, slot_id=0))
    return calls


@pytest.mark.parametrize("flags", [0, 0x40D])
def test_written_token_flags_pass_with_one_call(flags: int) -> None:
    assert _read_flags(CKR_OK, flags) == 1


def test_token_flags_that_were_never_written_are_a_failure() -> None:
    classification.clear()
    with pytest.raises(pytest.fail.Exception, match="without delivering flags"):
        _read_flags(CKR_OK, None)
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("self_contradiction", "C_GetTokenInfo")


def test_a_refused_token_info_keeps_its_code() -> None:
    with pytest.raises(CkrAssertionError) as err:
        _read_flags(CKR_DEVICE_ERROR, None)
    assert err.value.rv == CKR_DEVICE_ERROR
