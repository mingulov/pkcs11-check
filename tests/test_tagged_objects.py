"""What a worker left on the token is removed, and nothing of anybody else."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import compliance
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ID,
    CKA_LABEL,
    CKA_TOKEN,
    CKO_CERTIFICATE,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_FUNCTION_FAILED,
    CKR_OBJECT_HANDLE_INVALID,
)
from pkcs11_check.testcases import _tagged_objects
from pkcs11_check.testcases._probes import remove_tagged_objects
from tests._scripted_objects import Attributes, ObjectStore, through_the_call_layer, ulong

_TAG = b"p11chk-0123456789-"
_LABEL, _ID = int(CKA_LABEL), int(CKA_ID)


class _Token(ObjectStore):
    hidden: tuple[int, ...] = ()
    keeps = False
    ignores_the_template = False

    def matches(self, wanted: Attributes) -> list[int]:
        return super().matches({} if self.ignores_the_template else wanted)

    def C_GetAttributeValue(self, session: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
        if handle not in self.objects:
            return int(CKR_OBJECT_HANDLE_INVALID)
        if int(wanted[0].type) in self.hidden:
            return int(CKR_ATTRIBUTE_SENSITIVE)
        return super().C_GetAttributeValue(session, handle, wanted, n)

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        if self.keeps:
            return int(CKR_FUNCTION_FAILED)
        return super().C_DestroyObject(session, handle)


def _token(**settings: Any) -> _Token:
    token = _Token()
    kind = {int(CKA_CLASS): ulong(int(CKO_SECRET_KEY)), int(CKA_TOKEN): b"\1"}
    ours, theirs = _TAG + b"a1", b"p11chk-another-run-"
    token.objects |= {
        1: kind | {_LABEL: ours, _ID: ours},
        2: kind | {_LABEL: theirs, _ID: theirs},
        3: kind | {_LABEL: b"", _ID: b""},
        4: kind | {_LABEL: _TAG + b"b2", _ID: b""},
    }
    for name, value in settings.items():
        setattr(token, name, value)
    return token


def _remove(token: _Token) -> int:
    return remove_tagged_objects.remove(through_the_call_layer(token), 1, _TAG)


@pytest.mark.parametrize("ignores", [False, True])
def test_only_objects_with_the_tag_are_removed(ignores: bool) -> None:
    token = _token(ignores_the_template=ignores)
    assert _remove(token) == 0
    assert set(token.objects) == {2, 3}


def test_the_id_shows_the_tag_too() -> None:
    token = _token(hidden=(_LABEL,))
    _remove(token)
    assert set(token.objects) == {2, 3, 4}


def test_what_cannot_be_removed_or_told_apart_counts_as_left() -> None:
    assert _remove(_token(keeps=True)) == 2
    token = _token(hidden=(_LABEL, _ID))
    assert _remove(token) == 4 and len(token.objects) == 4


@pytest.mark.parametrize("kind", [CKO_SECRET_KEY, CKO_CERTIFICATE])
def test_an_object_that_hides_only_whether_it_is_of_the_token_is_not_counted(kind: int) -> None:
    token = _token()
    token.objects[5] = {int(CKA_CLASS): ulong(int(kind)), _LABEL: b"", _ID: b""}
    assert _remove(token) == 0
    assert 5 in token.objects


def test_other_objects_cost_one_call_each_and_a_slow_module_ends_the_look(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _token()
    certificate = {int(CKA_CLASS): ulong(int(CKO_CERTIFICATE)), int(CKA_TOKEN): b"\1"}
    token.objects |= {number: certificate | {_LABEL: b"x"} for number in range(10, 310)}
    calls: list[int] = []
    read = token.C_GetAttributeValue

    def counted(session: int, handle: int, *args: Any) -> int:
        calls.append(handle)
        return read(session, handle, *args)

    monkeypatch.setattr(token, "C_GetAttributeValue", counted)
    assert _remove(token) == 0
    assert sum(handle >= 10 for handle in calls) == 300
    calls.clear()
    monkeypatch.setattr(remove_tagged_objects, "_MOST_SECONDS", -1.0)
    assert _remove(token) == 0
    assert not any(handle >= 10 for handle in calls)


@pytest.mark.parametrize("shown", [True, False])
def test_half_an_object_counts_as_left_and_is_not_touched(shown: bool) -> None:
    """A damaged object may say that it is none of the token, or say nothing at all."""
    token = _token()
    damaged = {int(CKA_CLASS): ulong(int(CKO_SECRET_KEY)), int(CKA_TOKEN): b"\0"}
    token.objects[5] = damaged | {_LABEL: b"", _ID: b""} if shown else {}
    assert _remove(token) == 1
    assert set(token.objects) == {2, 3, 5}


@pytest.mark.parametrize(
    ("all_removed", "returned", "out", "notes"),
    [
        (True, None, "", 0),
        (False, 0, "LEFT:0\n", 0),
        (False, 0, "LEFT:3\n", 1),
        (False, 124, "", 1),
    ],
)
def test_the_test_removes_what_its_worker_did_not(
    monkeypatch: pytest.MonkeyPatch, all_removed: bool, returned: int | None, out: str, notes: int
) -> None:
    asked: list[str] = []

    def run_probe(_probe: str, params: dict[str, Any], **_: Any) -> Any:
        asked.append(params["tag"])
        return SimpleNamespace(returncode=returned, stdout=out)

    monkeypatch.setattr(_tagged_objects, "run_probe", run_probe)
    compliance.clear_notes()
    config = SimpleNamespace(module="m", slot=0, pin=None)
    with pytest.raises(InterruptedError), _tagged_objects.TaggedObjects(config) as left:
        left.all_removed = all_removed
        raise InterruptedError  # as after the time limit of the worker
    assert asked == ([] if all_removed else [left.tag])
    said = [each.description for each in compliance.get_notes()]
    assert len(said) == notes and all(left.tag in each for each in said)
    compliance.clear_notes()
