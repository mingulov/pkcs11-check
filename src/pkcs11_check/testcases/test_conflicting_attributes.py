"""CKA_TOKEN, CKA_PRIVATE and CKA_CLASS twice in one template, with different values.

These attributes say what an object is, how long it lives and who sees it. PKCS#11 v3.2 section
4.1.1 calls such a template inconsistent, so accepting it is a deviation. It is a failure when
the object contradicts itself: one part of the module has read the first value and another part
the last one, so a rule was checked for another object than the one that was made.

`test_attribute_fuzz.py` has the same for CKA_SENSITIVE. The functions here are all those that
make an object from a template.
"""

from __future__ import annotations

import ctypes
import secrets
import sys
from collections.abc import Callable, Iterator
from ctypes import byref
from dataclasses import dataclass, field
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.classification import Classification, record_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.bootstrap import close_session_quietly, login_user
from pkcs11_check.raw.pack import (
    PackedAttribute,
    PackedMechanism,
    attr_auto,
    attr_bytes,
    attr_ulong,
    mech_bytes,
    mech_simple,
    template,
)
from pkcs11_check.raw.pack_mechanisms import mech_ecdh, mech_string_data
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    gen_aes_key,
    gen_ec_keypair,
    gen_keypair,
    to_ubyte_buf,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_DERIVE,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_ENCAPSULATE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS_BITS,
    CKA_PARAMETER_SET,
    CKA_PRIVATE,
    CKA_PUBLIC_EXPONENT,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKD_NULL,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_AES_CBC_PAD,
    CKM_AES_ECB_ENCRYPT_DATA,
    CKM_AES_KEY_GEN,
    CKM_AES_KEY_WRAP,
    CKM_AES_KEY_WRAP_KWP,
    CKM_AES_KEY_WRAP_PAD,
    CKM_CONCATENATE_BASE_AND_DATA,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDH1_DERIVE,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_ML_KEM,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256_KEY_DERIVATION,
    CKO_DATA,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKP_ML_KEM_768,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_USER_NOT_LOGGED_IN,
    CKU_USER,
)
from pkcs11_check.testcases._attempts import Attempts
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._further_session import READ_ONLY, READ_WRITE, open_alongside
from pkcs11_check.testcases._own_objects import (
    DATA,
    P256,
    SECRET,
    OwnObjects,
    label_of,
    named,
    new_label,
)
from pkcs11_check.testcases._side_question import read_or_none
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases.conftest import (
    get_pin_bytes,
    negative_rv_record,
    skip_if_token_write_protected,
)

pytestmark = [pytest.mark.security]

type _Attrs = dict[Any, Any]


@dataclass(frozen=True)
class _Maker:
    """A valid request of one function, except for the attribute that a test gives twice."""

    function: str
    #: The template, without CKA_CLASS, CKA_TOKEN, CKA_PRIVATE and CKA_LABEL.
    attrs: _Attrs
    #: (session, template) -> (answer, handles of the new objects, the tested one first)
    call: Callable[[int, Any], tuple[int, list[int]]]
    object_class: int = int(CKO_SECRET_KEY)
    other_class: int = int(CKO_DATA)
    #: The label of the other key of a pair.
    second_label: bytes = b""

    def make(self, session: int, label: bytes, *given: PackedAttribute) -> tuple[int, list[int]]:
        """Ask for an object with ``given``, and with what every object needs besides."""
        types = {int(each.attribute.type) for each in given}
        common = [attr_bytes(CKA_LABEL, label)]
        if CKA_CLASS not in types and self.function != "C_CopyObject":
            common.append(attr_ulong(CKA_CLASS, self.object_class))
        if CKA_TOKEN not in types:
            common.append(attr_auto(CKA_TOKEN, False))
        own = [attr_auto(int(attr), value) for attr, value in self.attrs.items()]
        rv, made = self.call(session, template(*common, *own, *given))
        return rv, [each for each in made if each] if rv == CKR_OK else []


def _one(function: Callable[..., int], *before: Any, after: tuple[Any, ...] = ()) -> Any:
    """The call of a ``function`` that takes one template and gives one handle."""

    def call(session: int, wanted: Any) -> tuple[int, list[int]]:
        made = CK_OBJECT_HANDLE(0)
        rv = int(function(session, *before, wanted.ptr, wanted.count, *after, byref(made)))
        return rv, [int(made.value)]

    return call


@dataclass
class _Makers:
    """What a function needs, made once for its tests in a row.

    Only the keys of one function exist at a time: some tokens have room for few objects.
    """

    session: int = 0
    known: dict[str, _Maker] = field(default_factory=dict)
    #: The keys and objects that ``known`` uses.
    helpers: list[int] = field(default_factory=list)
    #: Values of an attribute that a function took alone, so that it is asked once.
    controls: set[tuple[str, int, object]] = field(default_factory=set)

    def of(self, rs: Any, name: str) -> _Maker:
        if self.session != rs.sh:
            self.session, self.known, self.helpers = rs.sh, {}, []
        if name not in self.known:
            self.release(rs)
            self.known[name] = getattr(self, f"_{name}")(rs)
        return self.known[name]

    def release(self, rs: Any) -> None:
        """Destroy the helpers. Before a logout too: private handles mean nothing after it."""
        for each in self.helpers:
            destroy_quietly(rs.raw, rs.sh, each)
        self.known, self.helpers = {}, []

    def _secret(self, rs: Any, *uses: int) -> int:
        key = gen_aes_key(rs.raw, rs.sh, 256, {CKA_TOKEN: False} | dict.fromkeys(uses, True))
        self.helpers.append(key)
        return key

    @staticmethod
    def _works(rs: Any, maker: _Maker) -> bool:
        """Whether the module takes the request without anything given twice."""
        rv, made = maker.make(rs.sh, new_label())
        for each in made:
            destroy_quietly(rs.raw, rs.sh, each)
        try:
            expect_rv(rv, CKR_OK, operation=maker.function)
        except CkrAssertionError as refused:
            if not is_clean_refusal(refused):
                raise
            return False
        return True

    def _first(self, rs: Any, what: str, makers: Iterator[_Maker]) -> _Maker:
        for maker in makers:
            if self._works(rs, maker):
                return maker
        pytest.skip(f"the module offers no way of this test to {what}")

    def _create(self, rs: Any) -> _Maker:
        call = _one(rs.raw.C_CreateObject)
        key = {CKA_KEY_TYPE: CKK_AES, CKA_VALUE: secrets.token_bytes(32)}
        data = {CKA_VALUE: b"conflicting"}
        name = "C_CreateObject"
        makers = (
            _Maker(name, key, call),
            _Maker(name, data, call, int(CKO_DATA), int(CKO_SECRET_KEY)),
        )
        return self._first(rs, "create an object", iter(makers))

    def _copy(self, rs: Any) -> _Maker:
        objects = OwnObjects(rs, private=False)  # a private one may never become public
        made = objects.make((SECRET,)) or objects.make((DATA,))
        if not made:
            pytest.skip("the module makes no object to copy")
        self.helpers.append(made[0].handle)
        both = int(CKO_SECRET_KEY), int(CKO_DATA)
        is_key = made[0].what == SECRET
        call = _one(rs.raw.C_CopyObject, made[0].handle)
        return _Maker("C_CopyObject", {}, call, *(both if is_key else both[::-1]))

    def _generate(self, rs: Any) -> _Maker:
        kinds = (
            ("AES_KEY_GEN", CKM_AES_KEY_GEN),
            ("GENERIC_SECRET_KEY_GEN", CKM_GENERIC_SECRET_KEY_GEN),
        )
        mechanism = next((number for name, number in kinds if rs.has_mechanism(name)), None)
        if mechanism is None:
            pytest.skip("no mechanism to generate a secret key")
        packed = mech_simple(mechanism)
        call = _one(rs.raw.C_GenerateKey, packed.byref())
        return _Maker("C_GenerateKey", {CKA_VALUE_LEN: 32}, call)

    def _pair(self, rs: Any, *, public: bool) -> _Maker:
        if rs.has_mechanism("EC_KEY_PAIR_GEN"):
            packed = mech_simple(CKM_EC_KEY_PAIR_GEN)
            needs: _Attrs = {CKA_EC_PARAMS: P256}
        elif rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            packed = mech_simple(CKM_RSA_PKCS_KEY_PAIR_GEN)
            needs = {CKA_MODULUS_BITS: 2048, CKA_PUBLIC_EXPONENT: b"\x01\x00\x01"}
        else:
            pytest.skip("no mechanism to generate an EC or RSA key pair")
        second_label = new_label()
        rest = {CKA_TOKEN: False, CKA_LABEL: second_label} | ({} if public else needs)
        other = template(*(attr_auto(int(attr), value) for attr, value in rest.items()))

        def call(session: int, wanted: Any) -> tuple[int, list[int]]:
            handles = CK_OBJECT_HANDLE(0), CK_OBJECT_HANDLE(0)
            first, second = (wanted, other) if public else (other, wanted)
            rv = int(
                rs.raw.C_GenerateKeyPair(
                    session,
                    packed.byref(),
                    first.ptr,
                    first.count,
                    second.ptr,
                    second.count,
                    *map(byref, handles),
                )
            )
            made = [int(each.value) for each in handles]
            return rv, made if public else made[::-1]

        classes = int(CKO_PUBLIC_KEY), int(CKO_PRIVATE_KEY)
        classes = classes if public else classes[::-1]
        attrs = needs if public else {}
        return _Maker("C_GenerateKeyPair", attrs, call, *classes, second_label)

    def _public(self, rs: Any) -> _Maker:
        return self._pair(rs, public=True)

    def _private(self, rs: Any) -> _Maker:
        return self._pair(rs, public=False)

    def _derive(self, rs: Any) -> _Maker:
        attrs = {CKA_KEY_TYPE: CKK_GENERIC_SECRET, CKA_VALUE_LEN: 32}

        def ways() -> Iterator[_Maker]:
            with_secret: tuple[tuple[str, Callable[[], PackedMechanism]], ...] = (
                (
                    "AES_ECB_ENCRYPT_DATA",
                    lambda: mech_string_data(CKM_AES_ECB_ENCRYPT_DATA, bytes(range(32))),
                ),
                ("SHA256_KEY_DERIVATION", lambda: mech_simple(CKM_SHA256_KEY_DERIVATION)),
                (
                    "CONCATENATE_BASE_AND_DATA",
                    lambda: mech_string_data(CKM_CONCATENATE_BASE_AND_DATA, bytes(8)),
                ),
            )
            for name, pack in with_secret:
                if rs.has_mechanism(name) and rs.has_mechanism("AES_KEY_GEN"):
                    packed = pack()
                    call = _one(rs.raw.C_DeriveKey, packed.byref(), self._secret(rs, CKA_DERIVE))
                    yield _Maker("C_DeriveKey", attrs, _keep(call, packed))
            if rs.has_mechanism("ECDH1_DERIVE") and rs.has_mechanism("EC_KEY_PAIR_GEN"):
                public, private = gen_ec_keypair(rs.raw, rs.sh, P256, None, {CKA_DERIVE: True})
                self.helpers += [public, private]
                point = read_or_none(rs.raw, rs.sh, public, CKA_EC_POINT) or b""
                point = point[2:] if point[:2] == b"\x04\x41" else point
                packed = mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=point)
                call = _one(rs.raw.C_DeriveKey, packed.byref(), private)
                yield _Maker("C_DeriveKey", attrs, _keep(call, packed))

        return self._first(rs, "derive a key", ways())

    def _unwrap(self, rs: Any) -> _Maker:
        def ways() -> Iterator[_Maker]:
            for name, number in (
                ("AES_KEY_WRAP", CKM_AES_KEY_WRAP),
                ("AES_KEY_WRAP_KWP", CKM_AES_KEY_WRAP_KWP),
                ("AES_KEY_WRAP_PAD", CKM_AES_KEY_WRAP_PAD),
                ("AES_CBC_PAD", CKM_AES_CBC_PAD),
            ):
                if not rs.has_mechanism(name) or not rs.has_mechanism("AES_KEY_GEN"):
                    continue
                raw, sh = rs.raw, rs.sh
                key = self._secret(rs, CKA_WRAP, CKA_UNWRAP)
                target = self._secret(rs, CKA_EXTRACTABLE)
                packed = (
                    mech_bytes(number, bytes(16)) if name == "AES_CBC_PAD" else mech_simple(number)
                )
                try:
                    blob = wrap_key(raw, sh, key, target, number, mech_param=packed)
                except CkrAssertionError as refused:
                    if not is_clean_refusal(refused):
                        raise
                    continue
                buffer = to_ubyte_buf(blob)
                call = _one(raw.C_UnwrapKey, packed.byref(), key, buffer, len(blob))
                yield _Maker("C_UnwrapKey", {CKA_KEY_TYPE: CKK_AES}, _keep(call, packed))

        return self._first(rs, "unwrap a key", ways())

    def _kem_pair(self, rs: Any, function: str) -> tuple[int, int]:
        if function not in rs.raw.available_function_names():
            pytest.skip(f"{function} is not in the function list")
        if not (rs.has_mechanism("ML_KEM") and rs.has_mechanism("ML_KEM_KEY_PAIR_GEN")):
            pytest.skip("CKM_ML_KEM not supported")
        public = {CKA_PARAMETER_SET: CKP_ML_KEM_768, CKA_ENCAPSULATE: True, CKA_TOKEN: False}
        private = {CKA_DECAPSULATE: True, CKA_TOKEN: False}
        pair = gen_keypair(rs.raw, rs.sh, CKM_ML_KEM_KEY_PAIR_GEN, [], [], public, private)
        self.helpers += pair
        return pair

    def _encapsulate(self, rs: Any) -> _Maker:
        public, _ = self._kem_pair(rs, "C_EncapsulateKey")
        packed, room = mech_simple(CKM_ML_KEM), (ctypes.c_ubyte * 2048)()

        def call(session: int, wanted: Any) -> tuple[int, list[int]]:
            size = CK_ULONG(len(room))
            encapsulate = _one(
                rs.raw.C_EncapsulateKey, packed.byref(), public, after=(room, byref(size))
            )
            made: tuple[int, list[int]] = encapsulate(session, wanted)
            return made

        attrs = {CKA_KEY_TYPE: CKK_GENERIC_SECRET, CKA_VALUE_LEN: 32}
        return _Maker("C_EncapsulateKey", attrs, call)

    def _decapsulate(self, rs: Any) -> _Maker:
        public, private = self._kem_pair(rs, "C_DecapsulateKey")
        packed, room = mech_simple(CKM_ML_KEM), (ctypes.c_ubyte * 2048)()
        attrs = {CKA_KEY_TYPE: CKK_GENERIC_SECRET, CKA_VALUE_LEN: 32}
        size = CK_ULONG(len(room))
        encapsulate = _one(
            rs.raw.C_EncapsulateKey, packed.byref(), public, after=(room, byref(size))
        )
        rv, secret = _Maker("C_EncapsulateKey", attrs, encapsulate).make(rs.sh, new_label())
        for each in secret:  # only the ciphertext is needed
            destroy_quietly(rs.raw, rs.sh, each)
        expect_rv(rv, CKR_OK, operation="C_EncapsulateKey")
        call = _one(rs.raw.C_DecapsulateKey, packed.byref(), private, after=(room, size.value))
        return _Maker("C_DecapsulateKey", attrs, _keep(call, packed))


def _keep(call: Any, *owned: Any) -> Any:
    """``call``, which keeps the memory alive that its arguments point to."""
    call.owned = owned
    return call


@pytest.fixture(scope="module")
def makers() -> _Makers:
    return _Makers()


_NAMES = {
    int(CKA_TOKEN): "CKA_TOKEN",
    int(CKA_PRIVATE): "CKA_PRIVATE",
    int(CKA_CLASS): "CKA_CLASS",
}
_KINDS = {int(CKA_TOKEN): "lifecycle", int(CKA_PRIVATE): "policy", int(CKA_CLASS): "metadata"}


class _Conflict:
    """One attribute twice, in both orders, for one function."""

    def __init__(
        self, rs: Any, makers: _Makers, function: str, attribute: int, pin: bytes | None
    ) -> None:
        self.rs, self.makers, self.function, self.pin = rs, makers, function, pin
        maker = self.maker
        self.attribute, self.name = int(attribute), _NAMES[int(attribute)]
        self.label = f"{maker.function} with two values for {self.name}"
        self.values: tuple[Any, Any] = (True, False)
        if attribute == CKA_CLASS:
            self.values = maker.object_class, maker.other_class
        #: Codes that are right for a refusal.
        self.right: tuple[int, ...] = (CKR_TEMPLATE_INCONSISTENT,)
        #: The class of an object never changes, so a copy may refuse the attribute at any time.
        self.never_taken = maker.function == "C_CopyObject" and attribute == CKA_CLASS
        if self.never_taken:
            self.right = (CKR_TEMPLATE_INCONSISTENT, CKR_ATTRIBUTE_READ_ONLY)

    @property
    def maker(self) -> _Maker:
        """Made again if a logout ended the private keys that it needs."""
        return self.makers.of(self.rs, self.function)

    def _given(self, *values: Any) -> list[PackedAttribute]:
        return [attr_auto(self.attribute, value) for value in values]

    def _read(self, session: int, handle: int) -> int | None:
        told = read_or_none(self.rs.raw, session, handle, self.attribute)
        return int.from_bytes(told, sys.byteorder) if told and len(told) <= 8 else None

    def _found(self, label: bytes, *more: PackedAttribute) -> list[int]:
        return named(self.rs.raw, self.rs.sh, label, *more)

    def _destroy(self, made: list[int]) -> None:
        for each in made:
            destroy_quietly(self.rs.raw, self.rs.sh, each)

    def _still_ours(self, made: list[int], label: bytes) -> list[int]:
        """Of the handles from before a logout, those that name an object of this test.

        The logout ended the private ones, and the login after it may have given their numbers
        to keys of the user.
        """
        ours = {label, self.maker.second_label} - {b""}
        return [h for h in made if label_of(self.rs.raw, self.rs.sh, h)[1] in ours]

    def _beside(self, flags: int, what: str) -> int | None:
        """A further session. A token without one has answered, and only ``what`` is not known."""
        try:
            return open_alongside(self.rs, flags=flags)
        except pytest.skip.Exception:
            note(
                f"the token gives no further session, so nothing shows whether {what}",
                ComplianceLevel.STANDARD,
                reference="PKCS#11 CKA_TOKEN",
            )
            return None

    def judge(self) -> None:
        refused: list[int] = []
        accepted: list[str | None] = []
        check = {
            int(CKA_TOKEN): self._token,
            int(CKA_PRIVATE): self._private,
            int(CKA_CLASS): self._class,
        }[self.attribute]
        with Attempts() as attempts:
            for order in (self.values, self.values[::-1]):
                label = new_label()
                with attempts.one():
                    rv, made = self.maker.make(self.rs.sh, label, *self._given(*order))
                    if rv != CKR_OK:
                        refused.append(rv)
                        continue
                    accepted.append(None)  # whatever the look at the object shows
                    try:
                        accepted[-1] = check(label, made, order)
                    finally:
                        if self.attribute == CKA_PRIVATE and self.pin is not None:
                            made = self._still_ours(made, label)
                        self._destroy(made)
            with attempts.one():
                if self.attribute == CKA_TOKEN and (wrong := self._read_only()):
                    accepted.append(wrong)
            records = [self._accepted(wrong) for wrong in dict.fromkeys(accepted)]
            shows_nothing = self._control() if refused else None
            if shows_nothing is None:
                records += self._refused(refused)
            elif not records:
                pytest.skip(shows_nothing)
            classification.raise_strongest(records)

    def _refused(self, refused: list[int]) -> list[Classification]:
        records = []
        for rv in dict.fromkeys(refused):
            record = negative_rv_record(
                rv, self.right, label=self.label, operation=self.maker.function
            )
            records += [record] if record is not None else []
        return records

    def _accepted(self, wrong: str | None) -> Classification:
        return record_as(
            "self_contradiction" if wrong else "honest_deviation",
            kind=_KINDS[self.attribute],
            label=self.label,
            operation=self.maker.function,
            inherit_mechanism=False,
            expected=CKR_TEMPLATE_INCONSISTENT,
            actual=CKR_OK,
            summary=f"{self.label} returned CKR_OK, and {wrong}" if wrong else None,
        )

    def _control(self) -> str | None:
        """Why a refusal shows nothing: the module does not take each value alone either."""
        if self.never_taken:
            return None
        # Of two classes only one fits the rest of the template.
        for value in self.values[:1] if self.attribute == CKA_CLASS else self.values:
            function = self.maker.function
            key = self.function, self.attribute, value
            if key in self.makers.controls:
                continue
            rv, made = self.maker.make(self.rs.sh, new_label(), *self._given(value))
            self._destroy(made)
            why = f"{function} refuses one value for {self.name} as well: {ckr_name(rv)}"
            if rv == CKR_USER_NOT_LOGGED_IN and self.pin is None:
                return f"{why}, and no PIN is set for a login"
            if rv in NO_ROOM_RVS:
                return f"the token has no room for one more object: {ckr_name(rv)}"
            try:
                expect_rv(rv, CKR_OK, operation=function)
            except CkrAssertionError as refused:
                # That it took the other value before is no contradiction: the two are compared.
                refused.accepted_before, refused.unless_before = False, ()
                if not is_clean_refusal(refused):
                    raise
                return why
            self.makers.controls.add(key)
        return None

    # -- does the object contradict itself? -------------------------------------------------

    def _class(self, label: bytes, made: list[int], order: tuple[Any, Any]) -> str | None:
        told = self._read(self.rs.sh, made[0])
        by_class = [
            value for value in self.values if self._found(label, attr_ulong(CKA_CLASS, value))
        ]
        if told is None or by_class == [told]:
            return None
        found = ", ".join(f"0x{value:x}" for value in by_class) or "none of the two"
        return f"the object says CKA_CLASS=0x{told:x}, but a search finds it with {found}"

    def _token(self, label: bytes, made: list[int], order: tuple[Any, Any]) -> str | None:
        """Make it again in a session that can be closed."""
        session = self._beside(READ_WRITE, "the object outlives its session")
        if session is None:
            return None
        try:
            again = new_label()
            rv, handles = self.maker.make(session, again, *self._given(*order))
            told = self._read(session, handles[0]) if rv == CKR_OK and handles else None
        finally:
            close_session_quietly(self.rs.raw, session)
        left = self._found(again)
        self._destroy(left)
        if told is None or bool(told) == bool(left):
            return None
        after = "still exists" if left else "is gone"
        return (
            f"the object says CKA_TOKEN={bool(told)}, but it {after} after its session was closed"
        )

    def _read_only(self) -> str | None:
        """A read-only session makes no token object, whatever value it reads first."""
        session = self._beside(READ_ONLY, "a read-only session makes a token object")
        if session is None:
            return None
        labels: list[bytes] = []
        try:
            for order in (self.values, self.values[::-1]):
                label = new_label()
                rv, _ = self.maker.make(session, label, *self._given(*order))
                if rv == CKR_OK:
                    labels.append(label)
        finally:
            close_session_quietly(self.rs.raw, session)
        left = [handle for label in labels for handle in self._found(label)]
        self._destroy(left)
        return "a read-only session made a token object" if left else None

    def _private(self, label: bytes, made: list[int], order: tuple[Any, Any]) -> str | None:
        told = self._read(self.rs.sh, made[0])
        if self.pin is None:
            note(
                "nobody logs in, so nothing shows whether the object is private",
                ComplianceLevel.STANDARD,
                reference="PKCS#11 CKA_PRIVATE",
            )
            return None
        self.makers.release(self.rs)
        expect_rv(self.rs.raw.C_Logout(self.rs.sh), CKR_OK, operation="C_Logout")
        try:
            found = self._found(label)
        finally:
            login_user(self.rs.raw, self.rs.sh, CKU_USER, self.pin)
        if told is None or bool(told) != bool(found):
            return None
        return (
            f"the object says CKA_PRIVATE={bool(told)}, but a search without a login "
            f"{'finds' if found else 'does not find'} it"
        )


class TestAttributeWithTwoValues:
    """Each function in both orders, and each value alone as a control."""

    # The nearest one changes last: the tests of one function follow each other.
    @pytest.mark.parametrize(
        "attribute", [CKA_TOKEN, CKA_PRIVATE, CKA_CLASS], ids=["token", "private", "class"]
    )
    @pytest.mark.parametrize(
        "function",
        [
            "create",
            "copy",
            "generate",
            "public",
            "private",
            "derive",
            "unwrap",
            "encapsulate",
            "decapsulate",
        ],
    )
    def test_the_object_does_not_contradict_itself(
        self,
        p11_module_session: Any,
        p11_config: Any,
        makers: _Makers,
        function: str,
        attribute: int,
    ) -> None:
        rs = p11_module_session
        if attribute == CKA_TOKEN:
            skip_if_token_write_protected(rs.raw, rs.slot_id)
        classification.set_params({"attribute": _NAMES[int(attribute)]})
        _Conflict(rs, makers, function, attribute, get_pin_bytes(p11_config)).judge()
