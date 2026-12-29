"""Provider-free observation of the positive HKDF input path, not TLS stacks."""

from __future__ import annotations

import ctypes
import hmac
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_hkdf_data_kat as kat
from pkcs11_check.testcases import test_profiles as profiles
from tests._profile_inventory import Inventory


@pytest.fixture(autouse=True)
def _clear() -> Iterator[None]:
    C.clear()
    try:
        yield
    finally:
        C.clear()


def _word(value: int) -> bytes:
    return int(value).to_bytes(ctypes.sizeof(ck.CK_ULONG), sys.byteorder)


def _template(attrs: Any, n: int) -> dict[int, bytes]:
    values = {
        attrs[i].type: ctypes.string_at(attrs[i].pValue, attrs[i].ulValueLen) for i in range(n)
    }
    assert len(values) == n
    return values


class _PublicFlow(Inventory):
    """Accept only the fixed public base and one fixed session-only shape."""

    def __init__(self, ids: tuple[int, ...] = (1, 6), *, problem: str = "") -> None:
        super().__init__(ids, split=True)
        self.problem = problem
        self.imports = 0
        self.requests: list[bytes] = []
        self.destroyed: list[int] = []
        self.output = b""

    def C_CreateObject(self, sh: int, attrs: Any, count: int, out: Any) -> int:  # noqa: N802
        assert sh == 7 and self.pending is None
        self.imports += 1
        assert _template(attrs, count) == {
            ck.CKA_CLASS: _word(ck.CKO_SECRET_KEY),
            ck.CKA_KEY_TYPE: _word(ck.CKK_GENERIC_SECRET),
            ck.CKA_VALUE: bytes(range(32)),
            ck.CKA_TOKEN: b"\0",
            ck.CKA_DERIVE: b"\1",
            ck.CKA_SENSITIVE: b"\0",
            ck.CKA_EXTRACTABLE: b"\1",
        }
        if self.problem == "setup":
            return ck.CKR_TEMPLATE_INCONSISTENT
        ctypes.cast(out, ctypes.POINTER(ck.CK_ULONG))[0] = 91
        return ck.CKR_OK

    def C_DeriveKey(self, sh: int, ptr: Any, key: int, attrs: Any, count: int, out: Any) -> int:  # noqa: N802
        assert sh == 7 and key == 91
        assert _template(attrs, count) == {
            ck.CKA_CLASS: _word(ck.CKO_DATA),
            ck.CKA_TOKEN: b"\0",
            ck.CKA_VALUE_LEN: _word(12),
        }
        mechanism = ctypes.cast(ptr, ctypes.POINTER(ck.CK_MECHANISM)).contents
        assert mechanism.mechanism == ck.CKM_HKDF_DATA
        assert mechanism.ulParameterLen == ctypes.sizeof(ck.CK_HKDF_PARAMS)
        p = ctypes.cast(mechanism.pParameter, ctypes.POINTER(ck.CK_HKDF_PARAMS)).contents
        assert (p.bExtract, p.bExpand, p.prfHashMechanism) == (0, 1, ck.CKM_SHA256)
        assert (p.ulSaltType, p.pSalt, p.ulSaltLen, p.hSaltKey) == (
            ck.CKF_HKDF_SALT_NULL,
            None,
            0,
            0,
        )
        info = ctypes.string_at(p.pInfo, p.ulInfoLen)
        self.requests.append(info)
        if self.problem == "refused":
            return ck.CKR_MECHANISM_PARAM_INVALID
        if self.problem == "error":
            return ck.CKR_GENERAL_ERROR
        self.output = hmac.digest(bytes(range(32)), info + b"\x01", "sha256")[:12]
        if self.problem == "mismatch":
            self.output = bytes(12)
        ctypes.cast(out, ctypes.POINTER(ck.CK_ULONG))[0] = 92
        return ck.CKR_OK

    def C_GetAttributeValue(self, sh: int, obj: int, attrs: Any, count: int) -> int:  # noqa: N802
        if obj in self.objects:
            return super().C_GetAttributeValue(sh, obj, attrs, count)
        assert sh == 7 and obj in {91, 92}
        fields = (
            {
                ck.CKA_CLASS: _word(ck.CKO_SECRET_KEY),
                ck.CKA_KEY_TYPE: _word(ck.CKK_GENERIC_SECRET),
                ck.CKA_VALUE: bytes(range(32)),
            }
            if obj == 91
            else {ck.CKA_CLASS: _word(ck.CKO_DATA), ck.CKA_VALUE: self.output}
        )
        for index in range(count):
            item = attrs[index]
            data = fields[item.type]
            if item.pValue:
                assert item.ulValueLen >= len(data)
                ctypes.memmove(item.pValue, data, len(data))
            item.ulValueLen = len(data)
        return ck.CKR_OK

    def C_DestroyObject(self, sh: int, obj: int) -> int:  # noqa: N802
        assert sh == 7 and obj in {91, 92}
        self.destroyed.append(obj)
        return ck.CKR_OK


_IDS = ("oasis-iv", "oasis-quic-iv", "ietf-tls13-iv", "ietf-quic-v1-iv", "ietf-quic-v2-iv")


def _execute(
    raw: _PublicFlow,
    case_id: str,
    *,
    advertised: bool = True,
    outcome: str = "pass",
    version: str = "3.2",
) -> dict[str, Any]:
    assert tuple(case.name for case in kat._INFO_CASES) == _IDS
    (case,) = [row for row in kat._INFO_CASES if row.name == case_id]
    rs = SimpleNamespace(raw=raw, sh=7, has_mechanism=lambda n: advertised and n == "HKDF_DATA")
    request = SimpleNamespace(node=SimpleNamespace(user_properties=[]))
    run = kat.TestHKDFDataKAT().test_hkdf_info
    try:
        run(case, rs, version, request)
        observed = "pass"
    except pytest.skip.Exception:
        observed = "skip"
    except pytest.xfail.Exception:
        observed = "xfail"
    except pytest.fail.Exception:
        observed = "fail"
    except CkrAssertionError:
        observed = "error"
    assert observed == outcome
    ((name, record),) = request.node.user_properties
    assert name == "pkcs11_hkdf_info_v1"
    assert record["case"] == case_id and record["pinfo_hex"] == case.info.hex()
    assert record["role"] == (
        "profile-literal" if case_id.startswith("oasis-") else "interoperability"
    )
    assert record["profile_id"] == 6
    assert record["mechanism_listed"] is advertised
    assert record["compared"] is (record["matched"] is not None)
    return json.loads(json.dumps(record, allow_nan=False))


@pytest.mark.parametrize("case_id", _IDS)
def test_profile_and_interoperability_info_are_compared_separately(case_id: str) -> None:
    raw = _PublicFlow()
    record = _execute(raw, case_id)
    assert raw.read == {11, 12} and raw.closed == 1
    assert raw.imports == 1 and raw.requests == [bytes.fromhex(record["pinfo_hex"])]
    assert raw.destroyed == [92, 91]
    assert (record["profile_claim"], record["stage"], record["derive_rv"]) == (
        "observed",
        "comparison",
        0,
    )
    assert record["matched"] is True and not C.get_records()


@pytest.mark.parametrize("stage", ["unlisted", "unclaimed", "uncertain", "unavailable"])
def test_incomplete_prerequisites_are_not_derive_refusals(
    monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    raw = _PublicFlow((1,))
    if stage == "uncertain":
        monkeypatch.setattr(profiles, "_read_profile_ids_detailed", lambda _rs: ({1}, True))
    record = _execute(
        raw,
        "oasis-iv",
        advertised=stage != "unlisted",
        version="2.40" if stage == "unavailable" else "3.2",
        outcome="skip",
    )
    assert (
        record["profile_claim"]
        == {
            "unlisted": "not-queried",
            "unclaimed": "not-observed",
            "uncertain": "unknown",
            "unavailable": "not-applicable",
        }[stage]
    )
    assert record["derive_rv"] is None and record["matched"] is None
    assert not raw.imports and not raw.requests and not raw.destroyed
    assert not C.get_records()


def test_optional_protocol_case_does_not_imply_a_profile_claim() -> None:
    raw = _PublicFlow((1,))
    record = _execute(raw, "ietf-quic-v2-iv")
    assert record["profile_claim"] == "not-observed" and record["matched"] is True


@pytest.mark.parametrize("case_id", ["oasis-quic-iv", "ietf-quic-v2-iv"])
@pytest.mark.parametrize(
    ("problem", "outcome", "stage", "rv", "matched"),
    [
        ("setup", "xfail", "base-import", None, None),
        ("refused", "xfail", "derive", int(ck.CKR_MECHANISM_PARAM_INVALID), None),
        ("error", "error", "derive", int(ck.CKR_GENERAL_ERROR), None),
        ("mismatch", "fail", "comparison", 0, False),
    ],
)
def test_profile_evidence_preserves_stage_and_verdict(
    case_id: str, problem: str, outcome: str, stage: str, rv: int | None, matched: bool | None
) -> None:
    raw = _PublicFlow(problem=problem)
    record = _execute(raw, case_id, outcome=outcome)
    assert record["profile_claim"] == "observed"
    assert (record["stage"], record["derive_rv"], record["matched"]) == (stage, rv, matched)
    assert raw.imports == 1 and len(raw.requests) == (0 if problem == "setup" else 1)
    assert raw.destroyed == ({"setup": [], "mismatch": [92, 91]}.get(problem, [91]))
    if outcome == "xfail":
        (finding,) = C.get_records()
        assert finding.reason == "not_operational"
        assert finding.operation == ("C_CreateObject" if problem == "setup" else "C_DeriveKey")
        assert "profile" not in finding.summary.lower()
    if problem == "mismatch":
        assert C.get_records()[-1].reason == "oracle"


# Run the actual declaration, not a hand-authored report. This fixture
# supplies only the public arithmetic above, never a module or a token.
_CHILD = """\
from types import SimpleNamespace
import pytest
from tests.test_hkdf_profile_contract import _PublicFlow

@pytest.fixture
def p11_interface_version():
    return "3.2"

@pytest.fixture
def p11_raw_session(request):
    case = request.node.callspec.params["case"].name
    problem = {"oasis-iv": "setup", "ietf-quic-v1-iv": "refused"}.get(case, "")
    flow = _PublicFlow(problem=problem)
    return SimpleNamespace(raw=flow, sh=7, has_mechanism=lambda name: name == "HKDF_DATA")
"""


def test_real_report_log_distinguishes_five_inputs(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    source = "test_hkdf_data_kat.py"
    shutil.copy(repo / "src" / "pkcs11_check" / "testcases" / source, tmp_path / source)
    (tmp_path / "conftest.py").write_text(_CHILD, encoding="utf-8")
    log = tmp_path / "raw.jsonl"
    target = source + "::TestHKDFDataKAT::test_hkdf_info"
    child = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "pytest",
            target,
            "-q",
            "--confcutdir",
            str(tmp_path),
            "-o",
            "addopts=",
            "-p",
            "no:cacheprovider",
            "-p",
            "pytest_reportlog.plugin",
            "--report-log",
            str(log),
        ],
        cwd=tmp_path,
        env={
            **os.environ,
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            "PYTEST_ADDOPTS": "",
            "PYTHONPATH": os.pathsep.join([str(repo / "src"), str(repo)]),
        },
        capture_output=True,
        timeout=45,
        encoding="utf-8",
    )
    assert child.returncode == 0, child.stdout + child.stderr
    calls = [
        row
        for line in log.read_text(encoding="utf-8").splitlines()
        if (row := json.loads(line)).get("when") == "call"
    ]
    assert len(calls) == len(_IDS)
    assert {row["nodeid"] for row in calls} == {f"{target}[{name}]" for name in _IDS}
    for call in calls:
        (info,) = [v for k, v in call["user_properties"] if k == "pkcs11_hkdf_info_v1"]
        name = info["case"]
        assert call["nodeid"] == f"{target}[{name}]"
        if name in {"oasis-iv", "ietf-quic-v1-iv"}:
            assert call["outcome"] == "skipped" and call.get("wasxfail")
            assert info["stage"] == ("base-import" if name == "oasis-iv" else "derive")
            assert info["matched"] is None and not info["compared"]
        else:
            assert call["outcome"] == "passed"
            assert info["matched"] is True and info["compared"]
