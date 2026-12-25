"""Answers where a code without a clear meaning was judged too mildly, or too strictly.

A client needs exactly `CKR_NO_EVENT`, `CKR_USER_ALREADY_LOGGED_IN` or `CKR_BUFFER_TOO_SMALL`
to go on, so a vendor code instead of one of them is a failure. An error without a reason is no
ground for a skip. A module that stores an equal key only once does not contradict itself.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import known_state, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _well_formed as well_formed
from pkcs11_check.testcases import test_cctv_ed25519 as cctv_ed25519
from tests.test_unnamed_refusals import VENDOR, named, outcome
from tests.test_vendor_code_sites import gives, refusing, replace

NO_SKIP_OR_XFAIL = True
DEVICE = int(ck.CKR_DEVICE_ERROR)
FAILED = int(ck.CKR_FUNCTION_FAILED)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    def forget() -> None:
        C.clear()
        rv.ever_accepted.clear()
        known_state.forget_everything()
        rv.last_call.seen = None

    forget()
    known_state.session_opened(1, 0, True)
    known_state.logged_in(1, int(ck.CKU_USER))
    yield
    forget()


# --- An equal key that is still there --------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "again"), [(VENDOR, "xfail"), (FAILED, "xfail"), (DEVICE, "fail")]
)
def test_a_module_may_store_an_equal_key_only_once(
    monkeypatch: pytest.MonkeyPatch, code: int, again: str
) -> None:
    replace(monkeypatch, cctv_ed25519, _point=gives(b"point"), destroy_quietly=gives(None))
    monkeypatch.setattr(cctv_ed25519, "verify_eddsa_signature_with_supported_params", gives(True))
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=gives(True))
    vector = {"key": "00", "sig": "00", "msg": "a message", "flags": [], "number": 1}

    def test() -> str:
        return outcome(lambda: cctv_ed25519.test_ed25519_cctv(vector, rs, None))

    monkeypatch.setattr(cctv_ed25519, "provision_public_key", refusing(code, "C_CreateObject"))
    assert test() == "xfail", "the first answer"
    monkeypatch.setattr(cctv_ed25519, "provision_public_key", gives(7))
    assert test() == "pass"
    monkeypatch.setattr(cctv_ed25519, "provision_public_key", refusing(code, "C_CreateObject"))
    assert test() == again
    assert named(code)


def test_every_import_of_a_fixed_object_allows_for_an_equal_one() -> None:
    root = Path(well_formed.__file__).parent
    found, bare = 0, []
    for path in sorted(root.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if getattr(getattr(node, "func", None), "id", "") != "remembered_request":
                continue
            assert isinstance(node, ast.Call)
            if not any(getattr(arg, "value", None) == "import" for arg in node.args):
                continue
            found += 1
            told = {word.arg: ast.unparse(word.value) for word in node.keywords}
            if told.get("is_error") != "is_device_or_general_error":
                bare.append(f"{path.name}:{node.lineno}")
    assert found >= 6
    assert bare == []
