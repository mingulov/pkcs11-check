"""The decision, not its sign, determines whether an answer was compared."""

from __future__ import annotations

import hmac as hmac_of_host
import runpy
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from pkcs11_check import classification
from pkcs11_check._vector_effect import VectorCase
from pkcs11_check.testcases import data
from pkcs11_check.testcases.acvp import acvp_loader
from tests.test_vector_coverage import W, audit, event

_MAC = hmac_of_host.digest(b"k", b"c", "sha256")


@pytest.fixture
def declarations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Load only the two promoted declarations, with no corpus or session."""
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    monkeypatch.setattr(acvp_loader, "load_acvp_vectors", lambda *_args: [])
    monkeypatch.setattr(data, "ACVP_DIR", tmp_path)
    folder = Path(acvp_loader.__file__).parent
    hmac = runpy.run_path(str(folder / "test_acvp_hmac.py"))
    slh = runpy.run_path(str(folder / "test_acvp_slhdsa.py"))
    return {
        "hmac": hmac["test_acvp_hmac"],
        **{name: slh[f"test_slhdsa_{name}"] for name in ("keygen", "sigver", "siggen")},
    }


@pytest.mark.parametrize(
    ("name", "answers", "outcome"),
    [
        ("hmac", [_MAC], "passed"),
        ("hmac", [b"b" * 32], "failed"),
        # The vector gives the first byte only, but the mechanism always gives 32.
        ("hmac", [_MAC[:1]], "failed"),
        ("hmac", [_MAC[:1] + bytes(31)], "failed"),
        ("hmac", [RuntimeError("no answer")], "interrupted"),
        ("keygen", [True], "passed"),
        ("keygen", [False], "failed"),
        ("sigver", [True], "passed"),
        ("sigver", [False], "failed"),
        ("siggen", [True, False], "passed"),
        ("siggen", [False], "failed"),
        ("siggen", [True, RuntimeError("no answer")], "interrupted"),
    ],
)
def test_declaration_records_the_terminal_comparison(
    declarations: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
    name: str,
    answers: list[object],
    outcome: str,
) -> None:
    # Plain values from a stand-in. No provider, keys, input dataset or crypto.
    case = VectorCase()
    session = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    run = declarations[name]
    result = Mock(side_effect=answers)
    release = Mock()

    def sign(*args: object, **kwargs: Any) -> bytes:
        kwargs["on_first_attempt"]()
        return result()

    hmac_operations = {
        "_sign_hmac_with_key_fallback": sign,
    }
    slh_operations = {
        "skip_unless_mechanism_flag": Mock(),
        "import_pqc_private_key": Mock(return_value=1),
        "import_pqc_public_key": Mock(return_value=2),
        "destroy_quietly": release,
        "sign_single": Mock(return_value=b"a"),
        "mech_sign_context": Mock(return_value=None),
        "verify_single": result,
    }
    operations = hmac_operations if name == "hmac" else slh_operations
    assert operations.keys() <= run.__globals__.keys()
    for key, value in operations.items():
        monkeypatch.setitem(run.__globals__, key, value)
    fields = {
        "mech_display": "SHA256_HMAC",
        "key": b"k",
        "mac_len_bits": 8,
        "mac_expected": _MAC[:1],
        "param_set": 1,
        "sk": b"a",
        "pk": b"b",
        "msg": b"c",
        "sig": b"d",
        "expected_pass": True,
    }

    def invoke() -> None:
        try:
            if name == "hmac":
                run(session, "synthetic", fields, case, request=request)
            else:
                run(session, "synthetic", fields, case)
        except (pytest.skip.Exception, pytest.xfail.Exception) as exc:
            pytest.fail(f"unexpected non-verdict: {exc}")

    if outcome == "passed":
        invoke()
    elif outcome == "interrupted":
        with pytest.raises(RuntimeError, match="no answer"):
            invoke()
    else:
        with pytest.raises(pytest.fail.Exception):
            invoke()
        assert classification.get_records()[-1].reason == "wrong_result"
    assert result.call_count == len(answers)
    assert release.call_count == {"hmac": 0, "keygen": 2, "sigver": 1, "siggen": 2}[name]
    verdict = "passed" if outcome == "passed" else "failed"
    row = audit(
        [event("setup"), event("call", verdict, dict(W, stage=case.stage)), event("teardown")],
        verdict,
    )
    assert row["attempted"] is True
    assert row["checked"] is (outcome != "interrupted")
    assert row["state"] == ("checked" if verdict == "passed" else "failed")
