"""A nonce that the token does not take is a skip that names its length.

ChaCha20 has three variants: "64 for original, 96 for IETF and 192 for xchacha20 variant". No
flag announces them, and which values of a parameter are supported can vary from token to token.
Each token with the mechanism should take the 96 bits, and the AES counter has a range that the
standard sets, so for those a refusal stays a finding.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_cipher_known_answers as known
from pkcs11_check.testcases.wycheproof import test_wycheproof_chacha_counter as counter
from tests.test_unnamed_refusals import outcome

SESSION: Any = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda *_: True)
CASES = {case.name: case for case in (*known.COUNTERS, *known.OTHERS)}
ORIGINAL, IETF = CASES["ChaCha20-original-carry-32"], CASES["ChaCha20-32-bits-to-the-end"]
EXTENDED, AES_CTR = CASES["XChaCha20-Poly1305"], CASES["AES-CTR-32-bits-to-the-end"]


def _module(monkeypatch: pytest.MonkeyPatch, **answers: Any) -> None:
    """``encrypt`` and ``decrypt`` give the bytes, or raise the code, that they are set to."""

    def answer(name: str) -> Any:
        def run(*args: Any, **more: Any) -> bytes:
            value = answers[name]
            value = value(*args, **more) if callable(value) else value
            if isinstance(value, bytes):
                return value
            exc = CkrAssertionError("refused", int(value), f"C_{name.capitalize()}")
            exc.wanted_ok = True
            raise exc

        return run

    monkeypatch.setattr(known, "_import_key", lambda *_: 5)
    for module in (known, counter):
        monkeypatch.setattr(module, "destroy_quietly", lambda *_: None)
        for name in answers:
            monkeypatch.setattr(module, f"{name}_single", answer(name))
    monkeypatch.setattr(counter, "import_secret_key_negotiated", lambda *_a, **_k: 5)


def _known(case: Any) -> Any:
    if case in known.COUNTERS:
        return lambda: known.test_counter_that_carries_or_ends(SESSION, case)
    return lambda: known.test_wrap_padding_and_long_nonce(SESSION, case)


@pytest.mark.parametrize(("case", "bits"), [(ORIGINAL, 64), (EXTENDED, 192)], ids=["64", "192"])
def test_another_variant_that_is_refused(
    monkeypatch: pytest.MonkeyPatch, case: Any, bits: int
) -> None:
    _module(monkeypatch, encrypt=ck.CKR_MECHANISM_PARAM_INVALID)
    with pytest.raises(pytest.skip.Exception, match=f"a nonce of {bits} bits") as skipped:
        _known(case)()
    assert str(case.mechanism) in str(skipped.value)


@pytest.mark.parametrize("case", [IETF, AES_CTR], ids=lambda case: case.name)
def test_what_each_token_should_take(monkeypatch: pytest.MonkeyPatch, case: Any) -> None:
    _module(monkeypatch, encrypt=ck.CKR_MECHANISM_PARAM_INVALID)
    assert outcome(_known(case)) == "xfail"


@pytest.mark.parametrize("case", [ORIGINAL, EXTENDED], ids=lambda case: case.name)
def test_another_code_stays_a_finding(monkeypatch: pytest.MonkeyPatch, case: Any) -> None:
    _module(monkeypatch, encrypt=ck.CKR_DATA_LEN_RANGE)
    assert outcome(_known(case)) == "xfail"


@pytest.mark.parametrize("case", [ORIGINAL, EXTENDED], ids=lambda case: case.name)
def test_a_variant_that_works_in_one_direction_only(
    monkeypatch: pytest.MonkeyPatch, case: Any
) -> None:
    _module(monkeypatch, encrypt=case.ciphertext, decrypt=ck.CKR_MECHANISM_PARAM_INVALID)
    assert outcome(_known(case)) == "xfail"


def _row(nonce: int, result: str) -> dict[str, Any]:
    start = "ffffffff" if nonce == 12 else "ffffffffffffffff"
    texts = {"msg": bytes(64).hex(), "ct": bytes(64).hex()}
    given = {"key": bytes(32).hex(), "iv": bytes(nonce).hex(), "initialCounter": start}
    return {"tcId": 1, "result": result, **given, **texts}


@pytest.mark.parametrize("result", ["valid", "invalid"])
@pytest.mark.parametrize(("nonce", "expected"), [(24, "skip"), (12, "xfail")])
def test_the_cases_of_wycheproof(
    monkeypatch: pytest.MonkeyPatch, nonce: int, expected: str, result: str
) -> None:
    _module(monkeypatch, encrypt=ck.CKR_MECHANISM_PARAM_INVALID)
    row = _row(nonce, result)
    assert outcome(lambda: counter.test_chacha20_counter(SESSION, row)) == expected


# -- the end of the counter of AES-CTR -----------------------------------------------------


@pytest.mark.parametrize("operation", ["encrypt", "decrypt"])
def test_a_counter_of_two_bits_that_is_refused_at_all(
    monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    """The question about the end was never reached, so the finding must not name it."""
    _module(monkeypatch, **{operation: ck.CKR_MECHANISM_PARAM_INVALID})
    with pytest.raises(pytest.xfail.Exception, match="refuses a counter of 2 bits") as finding:
        known.test_counter_mode_ends_with_its_counter(SESSION, operation)
    assert "more blocks" not in str(finding.value)


def test_a_wrong_code_only_at_the_end_of_the_counter(monkeypatch: pytest.MonkeyPatch) -> None:
    def encrypt(_raw: Any, _sh: int, _key: int, _mechanism: int, data: bytes, **_more: Any) -> Any:
        return data if len(data) <= 4 * 16 else ck.CKR_MECHANISM_PARAM_INVALID

    _module(monkeypatch, encrypt=encrypt)
    with pytest.raises(pytest.xfail.Exception, match="more blocks than the counter has values"):
        known.test_counter_mode_ends_with_its_counter(SESSION, "encrypt")


def test_the_right_code_needs_no_second_request(monkeypatch: pytest.MonkeyPatch) -> None:
    sizes: list[int] = []

    def encrypt(_raw: Any, _sh: int, _key: int, _mechanism: int, data: bytes, **_more: Any) -> Any:
        sizes.append(len(data))
        return ck.CKR_DATA_LEN_RANGE

    _module(monkeypatch, encrypt=encrypt)
    known.test_counter_mode_ends_with_its_counter(SESSION, "encrypt")
    assert sizes == [5 * 16]
