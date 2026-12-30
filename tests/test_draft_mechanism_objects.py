"""The tests of the mechanism objects of the PKCS #11 3.3 draft, with right and wrong tokens."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.draft33 import (
    CKA_FLAGS,
    CKA_SUPPORTED_PARAMETER_SETS,
    CKM_FRODOKEM,
    CKM_FRODOKEM_KEY_PAIR_GEN,
)
from pkcs11_check.raw.rv import CkrAssertionError, ever_accepted
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_CLASS,
    CKA_MECHANISM_TYPE,
    CKF_DECAPSULATE,
    CKF_ENCAPSULATE,
    CKF_GENERATE_KEY_PAIR,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKO_MECHANISM,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_MECHANISM_INVALID,
)
from pkcs11_check.testcases import test_draft_mechanism_objects as subject
from tests._draft_kem_token import DraftKemToken

NO_SKIP_OR_XFAIL = True

_USES = {
    int(CKM_FRODOKEM_KEY_PAIR_GEN): int(CKF_GENERATE_KEY_PAIR),
    int(CKM_FRODOKEM): int(CKF_ENCAPSULATE | CKF_DECAPSULATE),
}
_HAS = ("FRODOKEM_640_SHAKE", "EFRODOKEM_976_AES")


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    before = set(ever_accepted)
    yield
    ever_accepted.clear()
    ever_accepted.update(before)
    C.clear()


def _array(*numbers: int) -> bytes:
    return b"".join(bytes(CK_ULONG(each)) for each in numbers)


class Token(DraftKemToken):
    """A token with two sets of FrodoKEM and an object for each of its two mechanisms."""

    def __init__(self, **changes: bytes | None) -> None:
        super().__init__(only=_HAS)
        numbers = [number for number, name in subject._SETS[CKM_FRODOKEM_KEY_PAIR_GEN].items()]
        names = list(subject._SETS[CKM_FRODOKEM_KEY_PAIR_GEN].values())
        self.sets = [numbers[names.index(each)] for each in _HAS]
        for handle, (mechanism, flags) in enumerate(_USES.items(), start=10):
            value: dict[Any, bytes | None] = {
                CKA_CLASS: _array(CKO_MECHANISM),
                CKA_MECHANISM_TYPE: _array(mechanism),
                CKA_FLAGS: changes.get("flags", _array(flags)),
                CKA_SUPPORTED_PARAMETER_SETS: changes.get("sets", _array(*self.sets)),
            }
            kept = {int(name): each for name, each in value.items() if each is not None}
            self.objects[handle] = {**self.defaults(), **kept}

    @staticmethod
    def defaults() -> dict[int, bytes]:
        from tests._fake_token import _DEFAULTS

        return dict(_DEFAULTS)


def _sets(token: Token, mechanism: Any = CKM_FRODOKEM_KEY_PAIR_GEN) -> None:
    subject.test_parameter_sets(token, mechanism)


def _end(run: Callable[[], None]) -> tuple[str, list[str]]:
    """How the test ends, and what it found."""
    try:
        run()
    except pytest.skip.Exception as exc:
        return f"skipped: {exc}", []
    except pytest.xfail.Exception:
        ended = "xfailed"
    except (pytest.fail.Exception, CkrAssertionError):
        ended = "failed"
    else:
        ended = "passed"
    return ended, [str(record.summary) for record in C.get_records()]


def test_a_token_that_tells_the_truth() -> None:
    token = Token()
    assert _end(lambda: subject.test_flags(token)) == ("passed", [])
    assert _end(lambda: _sets(token)) == ("passed", [])
    assert set(token.objects) == {10, 11}  # no key is left


def test_a_token_without_these_attributes() -> None:
    token = Token(flags=None, sets=None)
    for run, name in (
        (lambda: subject.test_flags(token), "CKA_FLAGS"),
        (lambda: _sets(token), "CKA_SUPPORTED_PARAMETER_SETS"),
    ):
        ended, found = _end(run)
        assert ended.startswith("skipped: No CKO_MECHANISM object has " + name) and not found


def test_a_mechanism_without_an_object() -> None:
    ended, _ = _end(lambda: _sets(Token(), CKM_ML_KEM_KEY_PAIR_GEN))
    assert ended == "skipped: The object of CKM_ML_KEM_KEY_PAIR_GEN has no list of parameter sets"


def test_other_flags_than_the_mechanism_has() -> None:
    ended, found = _end(lambda: subject.test_flags(Token(flags=_array(1))))
    assert ended == "xfailed"
    assert found[0] == (
        "CKM_FRODOKEM_KEY_PAIR_GEN: CKA_FLAGS is 0x1, and C_GetMechanismInfo gives 0x10000"
    )
    assert len(found) == 2


def test_a_mechanism_that_only_has_an_object(monkeypatch: pytest.MonkeyPatch) -> None:
    token = Token()
    monkeypatch.setattr(
        token, "C_GetMechanismInfo", lambda *_: int(CKR_MECHANISM_INVALID), raising=False
    )
    ended, found = _end(lambda: subject.test_flags(token))
    assert ended == "xfailed"
    assert "it has an object, and C_GetMechanismInfo returns CKR_MECHANISM_INVALID" in found[0]


@pytest.mark.parametrize("attribute", ["flags", "sets"])
def test_a_value_that_is_no_array_of_numbers(attribute: str) -> None:
    token = Token(**{attribute: bytes(7)})
    run = (lambda: subject.test_flags(token)) if attribute == "flags" else (lambda: _sets(token))
    ended, found = _end(run)
    assert ended == "failed" and "has 7 bytes" in found[0]


def test_flags_are_one_number() -> None:
    assert _end(lambda: subject.test_flags(Token(flags=_array(1, 2))))[0] == "failed"


def test_a_list_that_is_too_long_and_one_that_is_too_short() -> None:
    token = Token()
    ended, found = _end(lambda: _sets(Token(sets=_array(*token.sets, 3))))
    assert ended == "xfailed" and len(found) == 1
    assert found[0].endswith(
        "FRODOKEM_976_AES is in the list, and C_GenerateKeyPair returns "
        "CKR_PARAMETER_SET_NOT_SUPPORTED"
    )
    C.clear()
    ended, found = _end(lambda: _sets(Token(sets=_array(token.sets[0]))))
    assert ended == "xfailed" and len(found) == 1
    assert "EFRODOKEM_976_AES is not in the list, and C_GenerateKeyPair makes" in found[0]


def test_an_empty_list_names_no_set() -> None:
    ended, found = _end(lambda: _sets(Token(sets=b"")))
    assert ended == "xfailed" and len(found) == len(_HAS)


def test_an_attribute_that_is_called_sensitive(monkeypatch: pytest.MonkeyPatch) -> None:
    """There is nothing secret in it; the deviation is told, and the module is not failed."""
    token = Token()
    read = token.C_GetAttributeValue

    def refuses(sh: int, handle: int, rows: Any, count: int) -> int:
        if rows[0].type == CKA_FLAGS:
            return int(CKR_ATTRIBUTE_SENSITIVE)
        return read(sh, handle, rows, count)

    monkeypatch.setattr(token, "C_GetAttributeValue", refuses)
    assert _end(lambda: subject.test_flags(token))[0].startswith(("skipped", "xfailed"))
