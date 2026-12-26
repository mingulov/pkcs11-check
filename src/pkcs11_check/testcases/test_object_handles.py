"""Handles of dead objects and of live ones: each one names its own object or none.

A handle ends with its object: with C_DestroyObject, with the session that made a session object
(C_CloseSession, C_CloseAllSessions), and with C_Logout for a private one, "even if a user is
later logged back into the token" (PKCS#11, C_Logout).

`security/test_handle_reuse.py` uses such a handle while its number is still free. Here other
objects are made first. A module may give them the old number, which is noted and not judged. An
old handle with a number that no live object has must be refused: if it works, it reaches a dead
object or somebody else's.
"""

from __future__ import annotations

import ctypes
import json
import secrets
from collections.abc import Callable, Iterator
from ctypes import byref
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.bootstrap import close_session_quietly, login_user, open_session
from pkcs11_check.raw.pack import (
    PackedMechanism,
    PointerArg,
    attr_bytes,
    mech_ulong,
    template,
)
from pkcs11_check.raw.pack_mechanisms import mech_hkdf
from pkcs11_check.raw.recipes import (
    create_object,
    derive_key,
    destroy_labeled,
    destroy_object,
    destroy_quietly,
    find_objects,
    gen_ec_keypair,
    pack_attrs,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.same_object import read_or_none
from pkcs11_check.raw.types_std import (
    CK_ECMQV_DERIVE_PARAMS,
    CK_MECHANISM,
    CK_OBJECT_HANDLE,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EC_POINT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKD_NULL,
    CKF_HKDF_SALT_KEY,
    CKK_GENERIC_SECRET,
    CKM_CONCATENATE_BASE_AND_KEY,
    CKM_ECMQV_DERIVE,
    CKM_HKDF_DERIVE,
    CKM_SHA256,
    CKO_SECRET_KEY,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKU_USER,
)
from pkcs11_check.testcases._error_tuples import HANDLE_ERRORS, NO_ROOM_RVS
from pkcs11_check.testcases._further_session import READ_WRITE
from pkcs11_check.testcases._generated_key import secret_key_or_generate
from pkcs11_check.testcases._own_objects import (
    DATA,
    P256,
    PAIR,
    SECRET,
    InParts,
    KeyWork,
    Own,
    OwnObjects,
    cipher_work,
    label_of,
    mac_work,
    new_label,
)
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.conftest import (
    classify_refusal,
    get_pin_bytes,
    skip_if_token_write_protected,
    skip_refused,
)

pytestmark = [pytest.mark.keymgmt]

_SPEC = "PKCS#11 object handles"


def _fail(label: str, faults: list[str], operation: str | None, *, kind: str) -> NoReturn:
    fail_as(
        "self_contradiction",
        kind=kind,
        label=label,
        operation=operation,
        inherit_mechanism=False,
        summary="; ".join(faults),
    )


def _text(own: Own) -> str:
    return f"the {own.what} with handle {own.handle}"


# -- live objects --------------------------------------------------------------------------


class TestLiveHandles:
    """A handle "identifies an object": two objects that exist cannot share one."""

    def test_a_new_object_never_gets_the_handle_of_a_live_one(self, p11_raw_session: Any) -> None:
        """Objects are destroyed at the start, in the middle and at the end, and others made.

        A module that takes the number of its objects as the next handle, or the one after a
        free place, gives out a handle that is still in use only after such a deletion.
        """
        rs = p11_raw_session
        objects = OwnObjects(rs)
        live: list[Own] = []
        for kinds in ((SECRET, DATA, PAIR), (DATA, SECRET), (SECRET, DATA), (DATA, SECRET)):
            live += self._made(live, objects.make(kinds))
        if len(live) < 2:
            pytest.skip(f"the token keeps only {len(live)} object(s): none can share its handle")
        self._each_names_its_own(rs, live, "after they were made")
        for place, where in ((0, "start"), (len(live) // 2, "middle"), (-1, "end")):
            for _ in range(2):  # one place alone may get its own number back
                if len(live) > 1:
                    gone = live.pop(min(place, len(live) - 1))
                    destroy_object(rs.raw, rs.sh, gone.handle)
            objects.full = False
            made = objects.make((PAIR,)) if where == "middle" else []
            live += self._made(live, made or objects.make((SECRET, DATA)))
            self._each_names_its_own(rs, live, f"after deletions at the {where} of the list")

    @staticmethod
    def _made(live: list[Own], made: list[Own]) -> list[Own]:
        """``made``, whose handles no object of ``live`` or of ``made`` itself has."""
        for place, new in enumerate(made):
            for old in (*live, *made[:place]):
                if new.handle == old.handle:
                    _fail(
                        "handle of a live object",
                        [
                            f"a new {new.what} got the handle {new.handle}, which a {old.what} "
                            "still has that nobody destroyed"
                        ],
                        None,
                        kind="lifecycle",
                    )
        return made

    @staticmethod
    def _each_names_its_own(rs: Any, live: list[Own], when: str) -> None:
        labels = {own.label: own for own in live}
        for own in live:
            rv, label = label_of(rs.raw, rs.sh, own.handle)
            if rv == CKR_OK and label == own.label:
                continue
            said = f"C_GetAttributeValue returned {ckr_name(rv)}"
            if rv == CKR_OK:
                other = labels.get(label)
                said = "has the label of " + (_text(other) if other else "no object of this test")
            _fail(
                "handle of a live object",
                [f"{when}, {_text(own)} is not the object that was made with it: {said}"],
                "C_GetAttributeValue",
                kind="lifecycle",
            )


# -- old handles ---------------------------------------------------------------------------


class _OldHandles:
    """Uses the handles of dead objects while others live."""

    def __init__(self, rs: Any, work: KeyWork | None, live: list[Own], ended: str) -> None:
        self.rs, self.work, self.ended = rs, work, ended
        self.live = live
        self.numbers = {own.handle for own in live}
        self.labels = {own.label: own for own in live}
        #: What worked with each old handle, and what that shows.
        self.worked: dict[Own, list[tuple[str, str]]] = {}
        self.first: str | None = None
        self.crypto = False
        self.refusals: list[tuple[str, int]] = []

    def is_reused(self, own: Own) -> bool:
        """A new object has the number: every call is about that one now."""
        if own.handle not in self.numbers:
            return False
        note(
            f"handle number reused: a new object has the number of the {own.what} that ended "
            f"with {self.ended}",
            ComplianceLevel.STANDARD,
            reference=_SPEC,
        )
        return True

    def _answer(self, function: str, own: Own, rv: int, what: Callable[[], str]) -> None:
        if rv != CKR_OK:
            self.refusals.append((function, rv))
            return
        self.first = self.first or function
        self.worked.setdefault(own, []).append((function, what()))

    def _whose(self, own: Own, label: bytes) -> str:
        if (new := self.labels.get(label)) is not None:
            return f"it reached {_text(new)}"
        if label == own.label:
            return "the dead object can still be read"
        return "the label is of no object of this test"

    def read(self, own: Own) -> None:
        rv, label = label_of(self.rs.raw, self.rs.sh, own.handle)
        self._answer("C_GetAttributeValue", own, rv, lambda: self._whose(own, label))

    def _made_by(self, result: bytes) -> Own | None:
        """The new key that makes the same result."""
        assert self.work is not None
        for new in self.live:
            if new.what == SECRET:
                rv = self.work.start(self.rs.raw, self.rs.sh, new.handle)
                if rv == CKR_OK and self.work.finish(self.rs.raw, self.rs.sh) == (CKR_OK, result):
                    return new
        return None

    def work_with(self, own: Own) -> None:
        if self.work is None or own.what != SECRET:
            return
        name, rs = f"C_{self.work.name}Init", self.rs
        if (rv := self.work.start(rs.raw, rs.sh, own.handle)) != CKR_OK:
            self.refusals.append((name, rv))
            return
        # A module may look for the key only when it needs it.
        rv, result = self.work.finish(rs.raw, rs.sh)
        name = f"C_{self.work.name}"

        def whose() -> str:
            if (new := self._made_by(result)) is None:
                return "the result is that of no new secret key"
            self.crypto = True
            return f"the result is that of {_text(new)}"

        self._answer(name, own, rv, whose)

    def change(self, own: Own) -> None:
        """C_CopyObject, C_SetAttributeValue and C_DestroyObject, which may do harm."""
        raw, sh = self.rs.raw, self.rs.sh
        wanted, copy = template(attr_bytes(CKA_LABEL, label := new_label())), CK_OBJECT_HANDLE(0)
        rv = int(raw.C_CopyObject(sh, own.handle, wanted.ptr, wanted.count, byref(copy)))
        self._answer("C_CopyObject", own, rv, lambda: "it can be copied")
        for function, args in (
            ("C_SetAttributeValue", (wanted.ptr, wanted.count)),
            ("C_DestroyObject", ()),
        ):
            rv = int(getattr(raw, function)(sh, own.handle, *args))
            self._answer(function, own, rv, lambda: self._harmed(label))

    def _harmed(self, changed: bytes) -> str:
        for new in self.live:
            rv, label = label_of(self.rs.raw, self.rs.sh, new.handle)
            if rv != CKR_OK:
                return f"{_text(new)} is gone"
            if label == changed:
                return f"{_text(new)} was changed"
        return ""

    def _sentence(self, own: Own, found: list[tuple[str, str]]) -> str:
        functions = ", ".join(function for function, _ in found)
        shown = ", ".join(dict.fromkeys(what for _, what in found if what))
        return (
            f"the old handle {own.handle} of a {own.what} that ended with {self.ended} still "
            f"works, and no new object has this handle ({functions}): {shown}"
        )

    def judge(self) -> None:
        label = f"old handle after {self.ended}"
        if self.worked:
            faults = [self._sentence(own, found) for own, found in self.worked.items()]
            _fail(label, faults, self.first, kind="crypto" if self.crypto else "lifecycle")
        for function, rv in dict(self.refusals).items():
            classify_refusal(rv, HANDLE_ERRORS, label=f"{function}: {label}", operation=function)


def _new_session(rs: Any, pin: bytes | None) -> None:
    rs.sh = open_session(rs.raw, rs.slot_id, READ_WRITE)
    if pin is not None:
        login_user(rs.raw, rs.sh, CKU_USER, pin)


def _end(rs: Any, how: str, old: list[Own], pin: bytes | None) -> None:
    """End the objects ``old``, and leave a session in the same state as before."""
    raw = rs.raw
    if how == "C_DestroyObject":
        for own in old:
            destroy_object(raw, rs.sh, own.handle)
    elif how == "C_Logout":
        assert pin is not None
        expect_rv(raw.C_Logout(rs.sh), CKR_OK, operation=how)
        login_user(raw, rs.sh, CKU_USER, pin)
    else:
        argument = rs.sh if how == "C_CloseSession" else rs.slot_id
        expect_rv(getattr(raw, how)(argument), CKR_OK, operation=how)
        _new_session(rs, pin)


@pytest.fixture
def rs(p11_raw_session: Any) -> Iterator[Any]:
    """The session of the test. One that the test opened in its place is closed here."""
    own = p11_raw_session.sh
    yield p11_raw_session
    if p11_raw_session.sh != own:
        close_session_quietly(p11_raw_session.raw, p11_raw_session.sh)


class TestOldHandles:
    """A handle of a dead object, used after other objects were made."""

    @pytest.mark.parametrize(
        ("how", "others"),
        [
            ("C_DestroyObject", 12),
            ("C_Logout", 4),
            ("C_CloseSession", 4),
            ("C_CloseAllSessions", 4),
        ],
        ids=["destroy", "logout", "close", "close-all"],
    )
    def test_an_old_handle_reaches_no_new_object(
        self, rs: Any, p11_config: Any, how: str, others: int
    ) -> None:
        """``others`` is the number of new secret keys, and of new data objects."""
        pin = get_pin_bytes(p11_config)
        if how == "C_Logout" and pin is None:
            pytest.skip("C_Logout ends private objects, and no PIN is set for the login")
        objects = OwnObjects(rs, private=True if how == "C_Logout" else None)
        # The second secret key and data object take the places of the same kind in ``new``, if a
        # table is filled from its start; the others those of another kind.
        old = objects.make((DATA, SECRET, PAIR, SECRET, DATA))
        if how == "C_Logout":  # what the module calls public outlives it
            private = [read_or_none(rs.raw, rs.sh, own.handle, CKA_PRIVATE) for own in old]
            old = [own for own, told in zip(old, private, strict=True) if told == b"\x01"]
        if not old:
            pytest.skip("the module makes none of the objects of this test")
        _end(rs, how, old, pin)
        objects.full = False
        new = objects.make((PAIR,))
        for _ in range(others):
            new += objects.make((SECRET, DATA))
        after = _OldHandles(rs, objects.work, new, how)
        dead = [own for own in old if not after.is_reused(own)]
        for own in dead:
            after.read(own)
            after.work_with(own)
        for own in dead:
            after.change(own)
        after.judge()


# -- another process ------------------------------------------------------------------------


def _only(rs: Any, label: bytes) -> list[int]:
    """The objects with this label, also from a module that ignores the template."""
    found = find_objects(rs.raw, rs.sh, template(attr_bytes(CKA_LABEL, label)))
    return [each for each in found if read_or_none(rs.raw, rs.sh, each, CKA_LABEL) == label]


class TestObjectReplacedByAnotherProcess:
    """Token objects belong to every application that uses the token."""

    @pytest.mark.parametrize("kind", [SECRET, DATA], ids=["key", "data"])
    def test_an_old_handle_does_not_reach_the_object_in_its_place(
        self, rs: Any, p11_config: Any, kind: str
    ) -> None:
        """This process keeps its handle while another one destroys the object and makes others."""
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        objects = OwnObjects(rs, token=True)
        labels = [new_label() for _ in range(3)]
        made = objects.make((kind,))
        if not made:
            pytest.skip(f"the module makes no {kind} on the token")
        (old,) = made
        try:
            self._replace(p11_config, old, labels)
            self._judge(rs, objects.work, old, labels)
        finally:
            for label in (old.label, *labels):
                destroy_labeled(rs.raw, rs.sh, _only(rs, label), label)

    @staticmethod
    def _replace(p11_config: Any, old: Own, labels: list[bytes]) -> None:
        child = run_probe(
            "token_object_swap",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "old": old.label.hex(),
                "new": [label.hex() for label in labels],
                "kind": old.what,
            },
            pin=pin_from_config(p11_config),
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "another process replaces a token object"
        lines = [each for each in child.stdout.splitlines() if each.startswith("RESULT:")]
        assert_subprocess_completed(
            child.returncode,
            child.stdout,
            child.stderr,
            context=context,
            observation=child.observation,
        )
        if not lines:
            fail_as(
                "probe_incomplete",
                label=context,
                inherit_mechanism=False,
                summary=f"{context}: the process ended without a result",
            )
        done = json.loads(lines[-1].removeprefix("RESULT:"))
        if "rv" in done:
            skip_refused(
                int(done["rv"]),
                f"another process cannot use the token at the same time: {done['function']} "
                f"returned {ckr_name(int(done['rv']))}",
                label=context,
                operation=str(done["function"]),
            )
        if done["found"] == 0:
            pytest.skip("another process does not see the token objects of this one")
        if done["found"] != 1 or not done["made"]:
            pytest.skip(f"another process could not replace the object: {done}")

    @staticmethod
    def _judge(rs: Any, work: KeyWork | None, old: Own, labels: list[bytes]) -> None:
        # Before a search, which may make the module read the token again.
        rv, label = label_of(rs.raw, rs.sh, old.handle)
        started, result = -1, b""
        if work is not None and old.what == SECRET:
            started = work.start(rs.raw, rs.sh, old.handle)
            if started == CKR_OK:
                started, result = work.finish(rs.raw, rs.sh)
        new = [Own(each, name, old.what) for name in labels for each in _only(rs, name)]
        after = _OldHandles(rs, work, new, "C_DestroyObject in another process")
        if after.is_reused(old):
            return
        user = after._made_by(result) if started == CKR_OK else None
        faults = []
        if rv == CKR_OK and label in after.labels:
            faults.append(
                f"C_GetAttributeValue with the old handle {old.handle} reads "
                f"{_text(after.labels[label])}, which another process made"
            )
        if user is not None:
            faults.append(f"the old handle {old.handle} works with {_text(user)}")
        if faults:
            kind = "crypto" if user is not None else "lifecycle"
            _fail("token object replaced by another process", faults, None, kind=kind)
        if CKR_OK in (rv, started):
            # The standard does not say when an application notices what another one did.
            note(
                "a token object that another process destroyed can still be used here",
                ComplianceLevel.STANDARD,
                reference="PKCS#11 C_DestroyObject",
            )


# -- handles inside something else -------------------------------------------------------------


_DERIVED: dict[Any, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_GENERIC_SECRET,
    CKA_TOKEN: False,
    CKA_EXTRACTABLE: True,
    CKA_SENSITIVE: False,
}


def _raw_secret(rs: Any) -> list[int]:
    """A generic secret that can be derived from, and that has a value of its own."""
    attrs = {k: v for k, v in _DERIVED.items() if k != CKA_CLASS} | {CKA_DERIVE: True}
    value = {CKA_CLASS: CKO_SECRET_KEY, CKA_VALUE: secrets.token_bytes(32)}
    key = secret_key_or_generate(
        rs,
        lambda: create_object(rs.raw, rs.sh, value | attrs),
        key_type=int(CKK_GENERIC_SECRET),
        size=32,
        attrs=attrs,
    )
    return [key]


def _private_key(rs: Any) -> list[int]:
    """The private key, and then the public one, which has a handle too."""
    public, private = gen_ec_keypair(rs.raw, rs.sh, P256, None, {CKA_DERIVE: True})
    return [private, public]


def _more(rs: Any, make_key: Callable[[Any], list[int]], count: int) -> list[list[int]]:
    """``count`` keys, or fewer on a token that is full. It keeps room for one more object."""
    made: list[list[int]] = []
    for _ in range(count):
        try:
            made.append(make_key(rs))
        except CkrAssertionError as full:
            if full.rv not in NO_ROOM_RVS:
                raise
            for each in made.pop() if made else ():
                destroy_quietly(rs.raw, rs.sh, each)
            break
    if not made:
        pytest.skip("the token has no room for the objects of this test")
    return made


def _point(rs: Any) -> bytes:
    public, private = gen_ec_keypair(rs.raw, rs.sh, P256)
    destroy_quietly(rs.raw, rs.sh, private)
    point = read_or_none(rs.raw, rs.sh, public, CKA_EC_POINT) or b""
    destroy_quietly(rs.raw, rs.sh, public)
    return point[2:] if point[:2] == b"\x04\x41" else point


def _ecmqv(rs: Any) -> Callable[[int], PackedMechanism]:
    points = [to_ubyte_buf(_point(rs)) for _ in range(2)]

    def mechanism(second: int) -> PackedMechanism:
        params = CK_ECMQV_DERIVE_PARAMS()
        params.kdf, params.hPrivateData, params.ulPrivateDataLen = CKD_NULL, second, 32
        params.pPublicData, params.ulPublicDataLen = ctypes.addressof(points[0]), len(points[0])
        params.pPublicData2, params.ulPublicDataLen2 = ctypes.addressof(points[1]), len(points[1])
        pointer = PointerArg.to_storage(params)
        ck = CK_MECHANISM(CKM_ECMQV_DERIVE, pointer.pointer, ctypes.sizeof(params))
        packed = PackedMechanism(ck, storage=params, pointer_arg=pointer, params=params)
        packed._keepalive.extend(points)
        return packed

    return mechanism


def _hkdf(_rs: Any) -> Callable[[int], PackedMechanism]:
    return lambda second: mech_hkdf(
        CKM_HKDF_DERIVE, hash_mech=CKM_SHA256, salt_type=int(CKF_HKDF_SALT_KEY), salt_key=second
    )


def _concatenate(_rs: Any) -> Callable[[int], PackedMechanism]:
    return lambda second: mech_ulong(CKM_CONCATENATE_BASE_AND_KEY, second)


class TestOldHandlesInsideSomethingElse:
    """The handle of a dead key where it is not an argument of its own."""

    @pytest.mark.parametrize(
        ("mechanism", "packer", "make_key", "length"),
        [
            ("HKDF_DERIVE", _hkdf, _raw_secret, 32),
            ("CONCATENATE_BASE_AND_KEY", _concatenate, _raw_secret, None),
            ("ECMQV_DERIVE", _ecmqv, _private_key, 32),
        ],
        ids=["hkdf-salt-key", "key-to-concatenate", "ecmqv-second-key"],
    )
    def test_a_mechanism_parameter(
        self, rs: Any, mechanism: str, packer: Any, make_key: Any, length: int | None
    ) -> None:
        if not rs.has_mechanism(mechanism):
            pytest.skip(f"CKM_{mechanism} not supported")
        first = _more(rs, make_key, 2)
        if len(first) < 2:
            pytest.skip("the token has no room for two keys and a derived one")
        base, second = (each[0] for each in first)
        parameter = packer(rs)
        attrs = _DERIVED | ({CKA_VALUE_LEN: length} if length else {})

        def derive(key: int) -> int:
            packed = parameter(key)
            number = int(packed.ck.mechanism)
            return derive_key(rs.raw, rs.sh, base, number, attrs, mech_param=packed)

        def value_with(key: int) -> bytes | None:
            derived = derive(key)
            value = read_or_none(rs.raw, rs.sh, derived, CKA_VALUE)
            destroy_quietly(rs.raw, rs.sh, derived)
            return value

        try:
            before = value_with(second)
        except CkrAssertionError as refused:
            # Which parameters of a mechanism work "can vary from token to token".
            if refused.rv != CKR_MECHANISM_PARAM_INVALID:
                raise
            pytest.skip(f"CKM_{mechanism} does not support a key in its parameter here")
        destroy_object(rs.raw, rs.sh, second)
        made = _more(rs, make_key, 6)
        others = [each[0] for each in made]
        what = f"the key in the parameter of CKM_{mechanism}"
        new = [Own(handle, b"", "key") for each in made for handle in each]
        after = _OldHandles(rs, None, new, "C_DestroyObject")
        if after.is_reused(Own(second, b"", "key")):
            return
        packed, wanted = parameter(second), template(*pack_attrs(attrs))
        derived = CK_OBJECT_HANDLE(0)
        rv = int(
            rs.raw.C_DeriveKey(
                rs.sh, packed.byref(), base, wanted.ptr, wanted.count, byref(derived)
            )
        )
        label = f"old handle of {what}"
        if rv != CKR_OK:
            classify_refusal(rv, HANDLE_ERRORS, label=label, operation="C_DeriveKey")
            return
        value = read_or_none(rs.raw, rs.sh, derived.value, CKA_VALUE)
        user = next((key for key in others if value and value_with(key) == value), None)
        said = "nothing shows which key was used"
        if user is not None:
            said = f"the result is that of the new key with handle {user}"
        elif value and value == before:
            said = "the result is that of the dead key"
        text = (
            f"C_DeriveKey worked with the old handle {second} as {what}, which was destroyed, "
            f"and no new object has this handle: {said}"
        )
        _fail(label, [text], "C_DeriveKey", kind="lifecycle" if user is None else "crypto")

    @pytest.mark.parametrize("operation", ["Sign", "Encrypt"])
    def test_a_saved_operation(self, rs: Any, operation: str) -> None:
        """C_SetOperationState with the handle of a key that was destroyed since.

        A state that has the key in it needs no handle, so a module may not look at it. The
        result shows which key was used.
        """
        work = mac_work(rs) if operation == "Sign" else cipher_work(rs)
        if work is None:
            pytest.skip(f"no mechanism to {operation.lower()} with a secret key")
        objects = OwnObjects(rs, work=work)
        made = objects.make((SECRET,))
        if not made:
            pytest.skip(f"the module makes no secret key to {operation.lower()} with")
        (old,), parts = made, InParts(rs, operation)
        expect_rv(work.start(rs.raw, rs.sh, old.handle), CKR_OK)
        parts.update()
        state = parts.save()
        expected = parts.rest()
        if (rv := parts.restore(state, old.handle)) != CKR_OK:
            skip_refused(
                rv,
                f"the module does not restore this operation: {ckr_name(rv)}",
                label="C_SetOperationState with the right key",
                operation="C_SetOperationState",
            )
        if (restored := parts.rest()) != expected:
            _fail(
                "restored operation",
                [
                    f"C_{operation} gives another result after C_SetOperationState"
                    if restored
                    else f"C_{operation} fails after C_SetOperationState returned CKR_OK"
                ],
                "C_SetOperationState",
                kind="lifecycle",
            )
        destroy_object(rs.raw, rs.sh, old.handle)
        new: list[Own] = []
        for _ in range(6):
            new += objects.make((SECRET,))
        after = _OldHandles(rs, work, new, "C_DestroyObject")
        if after.is_reused(old):
            return
        rv = parts.restore(state, old.handle)
        label = "C_SetOperationState with the old handle of a key"
        if rv != CKR_OK:
            classify_refusal(rv, HANDLE_ERRORS, label=label, operation="C_SetOperationState")
            return
        result = parts.rest()
        if not result:
            return  # refused when the key was needed
        if result == expected:
            note(
                "C_SetOperationState does not look at the handle of a key that the saved state "
                "has in it",
                ComplianceLevel.STANDARD,
                reference="PKCS#11 C_SetOperationState",
            )
            return
        _fail(
            label,
            [
                f"C_SetOperationState took the old handle {old.handle}, which no object has, and "
                "the operation went on with another key"
            ],
            "C_SetOperationState",
            kind="crypto",
        )
