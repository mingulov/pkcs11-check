"""Certificates before the login: what the probe sees, and what the parent makes of it."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from pkcs11_check import classification, compliance
from pkcs11_check.raw.der import encode_ec_point
from pkcs11_check.raw.types_std import (
    CK_MECHANISM_TYPE,
    CKA_CLASS,
    CKA_EC_POINT,
    CKA_ID,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKA_VALUE,
    CKM_EC_KEY_PAIR_GEN,
    CKO_CERTIFICATE,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_USER_NOT_LOGGED_IN,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_USER_FUNCTIONS,
)
from pkcs11_check.testcases import _public_certificates as judge
from pkcs11_check.testcases import test_profiles
from pkcs11_check.testcases._probes import public_view
from tests._scripted_objects import Attributes, ObjectStore, parse, through_the_call_layer, ulong

_TAG = "p11chk-0123456789ab"
_CLASS, _PRIVATE, _ID = int(CKA_CLASS), int(CKA_PRIVATE), int(CKA_ID)
_CERTIFICATE = ulong(CKO_CERTIFICATE)


def _point() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    return encode_ec_point(key.x, key.y, 32)


class Token(ObjectStore):
    """A correct token, unless a test changes it. Private objects need the login."""

    user = True
    #: Classes that the token shows to the user only, although it was asked otherwise.
    login_only: tuple[int, ...] = ()
    refuses: dict[int, int] = {}
    changes: dict[int, Attributes] = {}
    search_without_login = int(CKR_OK)
    value_without_login = int(CKR_OK)
    stays_logged_in = False
    pages_of_one = False
    logout = int(CKR_OK)
    login = int(CKR_OK)
    #: Classes that the token makes although it answers with an error.
    half_made: tuple[int, ...] = ()
    #: Attributes that no object shows, and that no search finds.
    hides: tuple[int, ...] = ()
    keeps = False
    dead_after_login = False
    dead = False

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        kind = int.from_bytes(attributes[_CLASS], "little")
        if kind in self.refuses:
            return self.refuses[kind]
        attributes = attributes | self.changes.get(kind, {})
        if kind in self.login_only:
            attributes[_PRIVATE] = b"\1"
        rv = super().add(attributes, out, operation)
        if kind in self.half_made:
            out._obj.value = 0
            return int(CKR_FUNCTION_FAILED)
        return rv

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        if self.keeps:
            return int(CKR_FUNCTION_FAILED)
        return super().C_DestroyObject(session, handle)

    def C_GenerateKeyPair(  # noqa: N802
        self, session: int, mechanism: Any, pub: Any, n: int, priv: Any, m: int, *out: Any
    ) -> int:
        public = {_CLASS: ulong(CKO_PUBLIC_KEY), int(CKA_EC_POINT): _point()} | parse(pub, n)
        rv = self.add(public, out[0], "C_GenerateKeyPair")
        private = {_CLASS: ulong(CKO_PRIVATE_KEY)} | parse(priv, m)
        return rv or self.add(private, out[1], "C_GenerateKeyPair")

    def C_GetMechanismList(self, slot: int, out: Any, count: Any) -> int:  # noqa: N802
        count._obj.value = 1
        if out:
            out[0] = CK_MECHANISM_TYPE(CKM_EC_KEY_PAIR_GEN)
        return int(CKR_OK)

    def C_Login(self, *_: Any) -> int:  # noqa: N802
        if self.login:
            self.dead = self.dead_after_login
            return self.login
        self.user = True
        return int(CKR_OK)

    def C_Logout(self, session: int) -> int:  # noqa: N802
        if self.logout:
            return self.logout
        self.user = self.stays_logged_in
        return int(CKR_OK)

    def C_GetSessionInfo(self, session: int, info: Any) -> int:  # noqa: N802
        info._obj.state = CKS_RW_USER_FUNCTIONS if self.user else CKS_RW_PUBLIC_SESSION
        return int(CKR_OK)

    def matches(self, wanted: Attributes) -> list[int]:
        found = [] if wanted.keys() & set(self.hides) else super().matches(wanted)
        return [h for h in found if self.user or self.objects[h].get(_PRIVATE) != b"\1"]

    def C_FindObjectsInit(self, session: int, template: Any, count: int) -> int:  # noqa: N802
        if self.dead:
            return int(CKR_DEVICE_ERROR)
        if not self.user and self.search_without_login:
            return self.search_without_login
        return super().C_FindObjectsInit(session, template, count)

    def C_FindObjects(self, session: int, out: Any, capacity: int, count: Any) -> int:  # noqa: N802
        capacity = 1 if self.pages_of_one else capacity
        return super().C_FindObjects(session, out, capacity, count)

    def C_GetAttributeValue(self, session: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
        if not self.user and self.value_without_login and wanted[0].type == CKA_VALUE:
            wanted[0].ulValueLen = 2 ** (8 * len(ulong(0))) - 1
            return self.value_without_login
        if handle not in self.objects:
            return int(CKR_OBJECT_HANDLE_INVALID)
        everything = self.objects[handle]
        self.objects[handle] = {k: v for k, v in everything.items() if k not in self.hides}
        try:
            return super().C_GetAttributeValue(session, handle, wanted, n)
        finally:
            self.objects[handle] = everything


def _others(token: Token, *private: bytes) -> None:
    """Certificates of somebody else."""
    for number, each in enumerate(private, start=1):
        token.objects[number] = {
            _CLASS: _CERTIFICATE,
            int(CKA_TOKEN): b"\1",
            int(CKA_LABEL): b"theirs",
            int(CKA_VALUE): b"0",
            _PRIVATE: each,
        }


def _facts(
    capsys: pytest.CaptureFixture[str],
    *,
    pair: bool = False,
    pin: bytes | None = b"1234",
    others: tuple[bytes, ...] = (),
    **settings: Any,
) -> dict[str, Any]:
    token = type("_Changed", (Token,), settings)()
    token.user = pin is not None
    _others(token, *others)
    public_view.run(through_the_call_layer(token), 0, 1, tag=_TAG, pair=pair, pin=pin)
    assert set(token.objects) == set(range(1, len(others) + 1)), "only the objects of others stay"
    out = capsys.readouterr().out
    assert "theirs" not in out and _TAG not in out
    facts = judge.facts_in(out)
    assert facts["left"] == 0
    return facts


@pytest.fixture(autouse=True)
def _fresh() -> Any:
    classification.clear()
    compliance.clear_notes()
    yield
    classification.clear()
    compliance.clear_notes()


def _reason() -> str:
    return classification.get_records()[-1].reason


@pytest.mark.parametrize("pin", [b"1234", None])
@pytest.mark.parametrize("pages_of_one", [False, True])
def test_a_public_certificate_is_right(
    capsys: pytest.CaptureFixture[str], pin: bytes | None, pages_of_one: bool
) -> None:
    facts = _facts(capsys, pin=pin, pages_of_one=pages_of_one, others=(b"\0", b"\0"))
    assert facts["public"]["certificates"] == 3
    judge.judge_certificate(facts)
    assert not classification.get_records() and not compliance.get_notes()


def test_a_certificate_for_the_user_only_is_a_failure(capsys: pytest.CaptureFixture[str]) -> None:
    facts = _facts(capsys, login_only=(int(CKO_CERTIFICATE),), others=(b"\0",))
    assert facts["public"]["certificates"] == 1, "another one is visible"
    with pytest.raises(pytest.fail.Exception, match="does not find it, but with the login"):
        judge.judge_certificate(facts)
    assert _reason() == "self_contradiction"


def test_a_hidden_certificate_of_somebody_else_is_only_said(
    capsys: pytest.CaptureFixture[str],
) -> None:
    judge.judge_certificate(_facts(capsys, others=(b"\1",)))
    assert not classification.get_records()
    assert "1 more token certificates" in compliance.get_notes()[0].description


def test_a_refused_search_is_no_absence(capsys: pytest.CaptureFixture[str]) -> None:
    facts = _facts(capsys, search_without_login=int(CKR_USER_NOT_LOGGED_IN))
    assert "certificates" not in facts["public"]
    with pytest.raises(pytest.xfail.Exception, match="cannot be found"):
        judge.judge_certificate(facts)
    assert classification.get_records()[-1].actual_ckr == "CKR_USER_NOT_LOGGED_IN"


def test_a_login_that_stays_leaves_the_question_open(capsys: pytest.CaptureFixture[str]) -> None:
    facts = _facts(capsys, stays_logged_in=True, login_only=(int(CKO_CERTIFICATE),))
    with pytest.raises(pytest.skip.Exception, match="session state 3"):
        judge.judge_certificate(facts)


@pytest.mark.parametrize("rv", [CKR_USER_NOT_LOGGED_IN, CKR_ATTRIBUTE_SENSITIVE])
def test_a_value_that_is_refused_is_a_deviation(
    capsys: pytest.CaptureFixture[str], rv: int
) -> None:
    facts = _facts(capsys, value_without_login=int(rv))
    with pytest.raises(pytest.xfail.Exception, match="its value is refused"):
        judge.judge_certificate(facts)
    assert _reason() == "not_operational"


def test_another_value_is_a_failure(capsys: pytest.CaptureFixture[str]) -> None:
    changes = {int(CKO_CERTIFICATE): {int(CKA_VALUE): b"other"}}
    with pytest.raises(pytest.fail.Exception, match="is different"):
        judge.judge_certificate(_facts(capsys, changes=changes))


def test_a_token_that_takes_no_certificate_is_unknown(capsys: pytest.CaptureFixture[str]) -> None:
    refuses = {int(CKO_CERTIFICATE): int(CKR_TEMPLATE_INCONSISTENT)}
    facts = _facts(capsys, refuses=refuses, others=(b"\0", b"\1"))
    with pytest.raises(pytest.skip.Exception, match="it is not known"):
        judge.judge_certificate(facts)
    (said,) = compliance.get_notes()
    assert "1 token certificates were found and 1 of 1" in said.description
    assert "with it 2" in said.description
    with pytest.raises(pytest.skip.Exception, match="it is not known"):
        judge.judge_pair(_facts(capsys, refuses=refuses, pair=True))


@pytest.mark.parametrize("rv", [CKR_GENERAL_ERROR, CKR_FUNCTION_FAILED])
def test_an_error_instead_of_a_refusal_is_no_skip(
    capsys: pytest.CaptureFixture[str], rv: int
) -> None:
    facts = _facts(capsys, refuses={int(CKO_CERTIFICATE): int(rv)})
    with pytest.raises(pytest.xfail.Exception):
        judge.judge_certificate(facts)


@pytest.mark.parametrize(
    ("login_only", "keys"),
    [
        ((), {"private": "none", "public": "found"}),
        ((int(CKO_CERTIFICATE),), {"private": "none", "public": "found"}),
    ],
)
def test_the_public_key_is_a_witness(
    capsys: pytest.CaptureFixture[str], login_only: tuple[int, ...], keys: dict[str, str]
) -> None:
    facts = _facts(capsys, pair=True, login_only=login_only)
    assert facts["ids"] == {"equal": True, "lengths": [16, 16]}
    assert facts["public"]["keys"] == keys
    judge.judge_pair(facts)


def test_the_private_key_is_a_witness_too(capsys: pytest.CaptureFixture[str]) -> None:
    facts = _facts(
        capsys,
        pair=True,
        login_only=(int(CKO_PUBLIC_KEY),),
        changes={int(CKO_PRIVATE_KEY): {_PRIVATE: b"\0"}},
    )
    assert facts["public"]["keys"] == {"private": "found", "public": "none"}
    judge.judge_pair(facts)


def test_no_key_without_the_login_is_a_failure(capsys: pytest.CaptureFixture[str]) -> None:
    facts = _facts(capsys, pair=True, login_only=(int(CKO_PUBLIC_KEY),))
    with pytest.raises(pytest.fail.Exception, match="neither .* but with the login"):
        judge.judge_pair(facts)


@pytest.mark.parametrize("ident", [b"another", b""])
def test_another_id_of_the_certificate_is_a_failure(
    capsys: pytest.CaptureFixture[str], ident: bytes
) -> None:
    facts = _facts(capsys, pair=True, changes={int(CKO_CERTIFICATE): {_ID: ident}})
    with pytest.raises(pytest.fail.Exception, match="two different ones"):
        judge.judge_pair(facts)


def test_a_module_without_such_keys_is_unknown(capsys: pytest.CaptureFixture[str]) -> None:
    refuses = {int(CKO_PUBLIC_KEY): int(CKR_TEMPLATE_INCONSISTENT)}
    with pytest.raises(pytest.skip.Exception, match="no key pair on the token .*INCONSISTENT"):
        judge.judge_pair(_facts(capsys, pair=True, refuses=refuses))


def test_nothing_is_made_without_the_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    def never(*_: Any, **__: Any) -> Any:
        raise AssertionError("no process may start")

    monkeypatch.setattr(judge, "run_probe", never)
    for pids, reason in ((set(), "No CKO_PROFILE objects"), ({1}, "does not advertise")):
        monkeypatch.setattr(
            test_profiles, "_read_profile_ids_detailed", lambda _, pids=pids: (pids, False)
        )
        suite = test_profiles.TestPublicCertificates()
        with pytest.raises(pytest.skip.Exception, match=reason):
            suite.test_a_public_certificate_is_readable_without_login(object(), object())
        with pytest.raises(pytest.skip.Exception, match=reason):
            suite.test_a_key_is_found_by_the_id_of_its_certificate(object(), object())


def test_what_a_crashed_process_left_is_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    token = Token()
    _others(token, b"\0")
    seen: dict[str, str] = {}

    def crash(_: str, params: dict[str, Any], **__: Any) -> Any:
        seen["tag"] = params["tag"]
        for number, label in enumerate(public_view.labels_of(params["tag"]).values(), start=50):
            token.objects[number] = {_CLASS: _CERTIFICATE, int(CKA_LABEL): label}
        return SimpleNamespace(returncode=-11, stdout="", stderr="", observation=None)

    monkeypatch.setattr(judge, "run_probe", crash)
    rs = SimpleNamespace(raw=through_the_call_layer(token), sh=1)
    with pytest.raises(pytest.fail.Exception):
        judge.public_view(rs, SimpleNamespace(module="m", slot=0, pin=None), pair=False)
    assert _reason() == "crash"
    assert set(token.objects) == {1}


@pytest.mark.parametrize(
    ("pair", "half_made"),
    [
        (False, CKO_CERTIFICATE),
        (True, CKO_CERTIFICATE),
        (True, CKO_PUBLIC_KEY),
        (True, CKO_PRIVATE_KEY),
    ],
)
def test_an_object_that_was_made_with_an_error_is_removed(
    capsys: pytest.CaptureFixture[str], pair: bool, half_made: int
) -> None:
    facts = _facts(capsys, pair=pair, half_made=(int(half_made),), others=(b"\0",))
    assert facts["not_made"]["rv"] == CKR_FUNCTION_FAILED


@pytest.mark.parametrize("pair", [False, True])
def test_objects_without_a_label_are_removed(
    capsys: pytest.CaptureFixture[str], pair: bool
) -> None:
    _facts(capsys, pair=pair, hides=(int(CKA_LABEL),), others=(b"\0",))


def _run(token: Token, *, pair: bool = False) -> None:
    public_view.run(through_the_call_layer(token), 0, 1, tag=_TAG, pair=pair, pin=b"1234")


def test_a_handle_that_belongs_to_somebody_else_now_is_left_alone(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """After the logout the number of our object may be that of another one, without a label."""

    class Reuses(Token):
        def C_Logout(self, session: int) -> int:  # noqa: N802
            self.objects = {h: {_CLASS: _CERTIFICATE, int(CKA_TOKEN): b"\1"} for h in self.objects}
            return super().C_Logout(session)

    token = Reuses()
    _run(token)
    assert len(token.objects) == 1
    assert judge.facts_in(capsys.readouterr().out)["left"] == 1


@pytest.mark.parametrize("settings", [{"keeps": True}, {"hides": (CKA_LABEL, CKA_VALUE)}])
def test_what_stays_is_told(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, settings: dict[str, Any]
) -> None:
    token = type("_Changed", (Token,), settings)()
    _run(token)
    out = capsys.readouterr().out
    assert judge.facts_in(out)["left"] == 1
    done = SimpleNamespace(returncode=0, stdout=out, stderr="", observation=None)
    monkeypatch.setattr(judge, "run_probe", lambda *_, **__: done)
    rs = SimpleNamespace(raw=through_the_call_layer(token), sh=1)
    judge.public_view(rs, SimpleNamespace(module="m", slot=0, pin=None), pair=False)
    assert any("may be left" in each.description for each in compliance.get_notes())


@pytest.mark.parametrize("pair", [False, True])
@pytest.mark.parametrize(
    ("rv", "outcome"),
    [
        (CKR_FUNCTION_NOT_SUPPORTED, pytest.skip.Exception),
        (CKR_FUNCTION_FAILED, pytest.xfail.Exception),
        (CKR_DEVICE_ERROR, pytest.fail.Exception),
        (0x12345, pytest.fail.Exception),
    ],
)
def test_a_refused_logout_leaves_the_question_open(
    capsys: pytest.CaptureFixture[str], pair: bool, rv: int, outcome: type[BaseException]
) -> None:
    facts = _facts(capsys, pair=pair, logout=int(rv))
    assert facts["public"] is None
    with pytest.raises(outcome, match="not known .*C_Logout"):
        (judge.judge_pair if pair else judge.judge_certificate)(facts)
    for record in classification.get_records():
        assert record.operation == "C_Logout" and record.actual_ckr


def _view_without_second_login(
    capsys: pytest.CaptureFixture[str], rv: int, **settings: Any
) -> dict[str, Any]:
    _run(type("_Changed", (Token,), {"login": int(rv), **settings})())
    return judge.facts_in(capsys.readouterr().out)


@pytest.mark.parametrize("dead", [False, True])
@pytest.mark.parametrize(
    ("rv", "outcome"), [(CKR_FUNCTION_FAILED, "xfail"), (CKR_DEVICE_ERROR, "fail")]
)
def test_a_refused_second_login_has_a_record_of_its_own(
    capsys: pytest.CaptureFixture[str], rv: int, outcome: str, dead: bool
) -> None:
    facts = _view_without_second_login(capsys, rv, dead_after_login=dead)
    assert facts["public"]["own"]["value"] == "same" and facts["user"] is None
    judge.judge_certificate(facts)
    (record,) = classification.get_records()
    assert (record.operation, record.outcome) == ("C_Login", outcome)


def test_what_was_seen_before_the_refused_login_is_judged(
    capsys: pytest.CaptureFixture[str],
) -> None:
    facts = _view_without_second_login(
        capsys, CKR_FUNCTION_FAILED, login_only=(int(CKO_CERTIFICATE),)
    )
    with pytest.raises(pytest.fail.Exception, match="second login was refused"):
        judge.judge_certificate(facts)
    assert [each.operation for each in classification.get_records()] == ["C_Login", "C_FindObjects"]


def test_the_probe_starts_once_for_each_tag(monkeypatch: pytest.MonkeyPatch) -> None:
    """`run_probe` repeats only a start without a limit of its own."""
    seen: list[tuple[str, Any]] = []

    def start(_: str, params: dict[str, Any], **more: Any) -> Any:
        seen.append((params["tag"], more.get("timeout")))
        return SimpleNamespace(
            returncode=0, stdout=f"{public_view.LEFT}0", stderr="", observation=None
        )

    monkeypatch.setattr(judge, "run_probe", start)
    for _ in range(2):
        judge.public_view(object(), SimpleNamespace(module="m", slot=0, pin=None), pair=False)
    assert len({tag for tag, _ in seen}) == 2
    assert all(limit for _, limit in seen)
