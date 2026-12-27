"""A signature with P-521 over a short digest, checked by the module and by the host."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_KEY_HANDLE_INVALID
from pkcs11_check.testcases import test_ec_known_answers as tested


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(tested, "import_ec_public_key", lambda *_args, **_kwargs: 5)
    monkeypatch.setattr(tested, "destroy_quietly", lambda *_args: None)
    session = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)

    def with_answer(answer: Any) -> None:
        def verify(*_args: Any, **_kwargs: Any) -> Any:
            if isinstance(answer, Exception):
                raise answer
            return answer

        monkeypatch.setattr(tested, "verify_single", verify)
        tested.test_ecdsa_with_a_digest_shorter_than_the_order(session, None)

    return with_answer


def test_a_refused_public_key_is_an_expected_failure(run: Any) -> None:
    """As in the test with the vectors beside it: the module offers what it cannot do."""
    refusal = CkrAssertionError("refused", CKR_KEY_HANDLE_INVALID, operation="C_VerifyInit")
    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        run(refusal)


def test_a_genuine_signature_that_is_called_wrong_is_a_failure(run: Any) -> None:
    with pytest.raises(pytest.fail.Exception):
        run(False)
