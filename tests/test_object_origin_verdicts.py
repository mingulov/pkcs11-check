"""What a copy, a derived key and a key pair say about themselves, with faulty modules."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest
from asn1crypto.core import (  # type: ignore[import-untyped]
    Integer,
    ObjectIdentifier,
    OctetString,
)
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import known_state
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.testcases import test_object_origin as origin
from pkcs11_check.testcases._public_key_info import difference, shows_the_key
from pkcs11_check.testcases._usable_sizes import reset_usable_sizes
from tests._scripted_objects import (
    Attributes,
    KeyMakingStore,
    parse,
    session,
    through_the_call_layer,
    ulong,
)
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True
NOT_KNOWN = b"\xff" * len(ulong(0))
LOCAL, MECHANISM = int(ck.CKA_LOCAL), int(ck.CKA_KEY_GEN_MECHANISM)
ALWAYS, NEVER = int(ck.CKA_ALWAYS_SENSITIVE), int(ck.CKA_NEVER_EXTRACTABLE)
SENSITIVE, EXTRACTABLE = int(ck.CKA_SENSITIVE), int(ck.CKA_EXTRACTABLE)
TOKEN, UNIQUE = int(ck.CKA_TOKEN), int(ck.CKA_UNIQUE_ID)
TRUE, FALSE = b"\1", b"\0"
GENERATED = {"C_GenerateKey", "C_GenerateKeyPair"}


class Module(KeyMakingStore):
    """It gives each object its history. ``fault`` is what it does wrong, or may leave out."""

    def __init__(self, fault: str = "") -> None:
        super().__init__(fault)
        self.owner: dict[int, int] = {}
        self.refused: set[int] = set()
        self.source: Attributes = {}
        self.session = 1

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        made = {SENSITIVE: FALSE, EXTRACTABLE: TRUE, TOKEN: FALSE} | attributes
        if operation == "C_CopyObject":
            made[NEVER] = TRUE if self._has(NEVER, made, self.source) else FALSE
            if self.fault == "copy claims a history":
                made[ALWAYS], made[NEVER] = made[SENSITIVE], FALSE
            if self.fault == "copy claims never extractable":
                made[NEVER] = TRUE
            if self.fault == "copy is not local":
                made |= {LOCAL: FALSE, MECHANISM: NOT_KNOWN}
            if self.fault == "copy stays in the session":
                made[TOKEN] = FALSE
            if self.fault == "copy says token and goes":
                self.fault = "goes"
        else:
            local = operation in GENERATED or self.fault == "all keys are local"
            made[LOCAL] = TRUE if local else FALSE
            named = local or self.fault == "names the mechanism"
            made[MECHANISM] = ulong(int(ck.CKM_AES_KEY_GEN)) if named else NOT_KNOWN
            made[ALWAYS] = made[SENSITIVE] if operation in GENERATED else FALSE
            made[NEVER] = FALSE if made[EXTRACTABLE] != FALSE else made[ALWAYS]
        made[UNIQUE] = b"id %d" % self._next_handle
        rv = super().add(made, out, operation)
        kept = made[TOKEN] == TRUE and not (operation == "C_CopyObject" and self.fault == "goes")
        self.owner[self._next_handle] = 0 if kept else self.session
        return rv

    @staticmethod
    def _has(history: int, made: Attributes, source: Attributes) -> bool:
        return source.get(history) == TRUE and made[EXTRACTABLE] == FALSE

    def C_CopyObject(self, sh: int, handle: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        self.source, self.session = self.objects[handle], sh
        if self.refused.intersection(parse(template, count)):
            return int(ck.CKR_ATTRIBUTE_READ_ONLY)
        return super().C_CopyObject(sh, handle, template, count, out)

    def C_GenerateKey(self, sh: int, *rest: Any) -> int:  # noqa: N802
        self.session = sh
        return super().C_GenerateKey(sh, *rest)

    def C_OpenSession(self, _slot: int, _flags: int, _app: Any, _notify: Any, out: Any) -> int:  # noqa: N802
        out._obj.value = 2
        return 0

    def C_CloseSession(self, sh: int) -> int:  # noqa: N802
        for handle in [each for each, owner in self.owner.items() if owner == sh]:
            self.objects.pop(handle, None)
        return 0

    def C_FindObjectsInit(self, sh: int, template: Any, count: int) -> int:  # noqa: N802
        if UNIQUE in parse(template, count):
            if self.fault == "no search by this":
                return int(ck.CKR_ATTRIBUTE_TYPE_INVALID)
            if self.fault in ("finds nothing", "finds all"):
                self._found = [] if self.fault == "finds nothing" else list(self.objects)
                return 0
        return super().C_FindObjectsInit(sh, template, count)


@pytest.fixture(autouse=True)
def _forget() -> Iterator[None]:
    known_state.forget_everything()
    reset_usable_sizes()
    yield
    C.clear()


def _run(test: Callable[[Any], None], module: Module) -> str:
    return outcome(lambda: test(session(through_the_call_layer(module))))


def _not_generated(function: str) -> Callable[[Any], None]:
    both = origin._ORIGIN if function == "C_DeriveKey" else origin._ORIGIN[1:]
    return lambda rs: origin.TestOrigin().test_key_that_was_not_generated(rs, function, both)


_COPY = origin.TestOrigin().test_copy_of_a_generated_key
_HISTORY = origin.TestCopies().test_copy_with_more_protection_keeps_the_history
_TO_TOKEN = origin.TestCopies().test_session_key_copied_to_the_token_stays
_MADE = ["C_DeriveKey", "C_UnwrapKey", "C_EncapsulateKey", "C_DecapsulateKey"]
_ALL = [_COPY, _HISTORY, _TO_TOKEN, origin.test_search_by_unique_id, *map(_not_generated, _MADE)]


@pytest.mark.parametrize("test", _ALL)
def test_a_right_module_passes(test: Callable[[Any], None]) -> None:
    module = Module()
    assert _run(test, module) == "pass", [each.summary for each in C.get_records()]
    assert C.get_records() == []
    assert not module.objects


@pytest.mark.parametrize(
    ("test", "fault", "verdict", "words"),
    [
        (_COPY, "copy is not local", "fail", "CKA_LOCAL of a copy of a generated key is CK_FALSE"),
        (_HISTORY, "copy claims a history", "fail", "CKA_ALWAYS_SENSITIVE"),
        (_HISTORY, "copy claims never extractable", "fail", "CKA_NEVER_EXTRACTABLE"),
        (_TO_TOKEN, "copy stays in the session", "fail", "and its CKA_TOKEN is CK_FALSE"),
        (_TO_TOKEN, "copy says token and goes", "fail", "it went away with the session"),
        (origin.test_search_by_unique_id, "finds nothing", "fail", "found nothing"),
        (origin.test_search_by_unique_id, "finds all", "fail", "2 objects, 1 of them"),
        (origin.test_search_by_unique_id, "no search by this", "xfail", "was refused"),
        (_not_generated("C_DeriveKey"), "all keys are local", "fail", "CKA_LOCAL of a key from"),
        *(
            (_not_generated(each), "names the mechanism", "fail", "is CKM_AES_KEY_GEN, but")
            for each in _MADE
        ),
    ],
)
def test_each_fault_is_found(
    test: Callable[[Any], None], fault: str, verdict: str, words: str
) -> None:
    module = Module(fault)
    assert _run(test, module) == verdict
    told = [each.summary for each in C.get_records()]
    assert any(words in each for each in told), told
    assert not module.objects


@pytest.mark.parametrize(
    ("refused", "right", "wrong"),
    [
        ({EXTRACTABLE}, "pass", "fail"),
        ({SENSITIVE}, "pass", "fail"),
        ({EXTRACTABLE, SENSITIVE}, "skip", "skip"),
    ],
)
def test_a_module_that_gives_a_copy_only_one_protection(
    refused: set[int], right: str, wrong: str
) -> None:
    claim = "copy claims a history" if SENSITIVE not in refused else "copy claims never extractable"
    for fault, verdict in (("", right), (claim, wrong)):
        module = Module(fault)
        module.refused = refused
        assert _run(_HISTORY, module) == verdict
        assert not module.objects


# --- CKA_PUBLIC_KEY_INFO ---------------------------------------------------------------------


def _info(key: Any) -> bytes:
    return bytes(key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))


def _octets(number: int) -> bytes:
    return number.to_bytes((number.bit_length() + 7) // 8, "big")


_RSA = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
_EC = ec.generate_private_key(ec.SECP256R1()).public_key()
_ED = ed25519.Ed25519PrivateKey.generate().public_key()
_POINT = _EC.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
_RAW = _ED.public_bytes(Encoding.Raw, PublicFormat.Raw)
_KEYS: dict[int, tuple[bytes, dict[int, bytes]]] = {
    int(ck.CKK_RSA): (
        _info(_RSA),
        {
            int(ck.CKA_MODULUS): _octets(_RSA.public_numbers().n),
            int(ck.CKA_PUBLIC_EXPONENT): b"\1\0\1",
        },
    ),
    int(ck.CKK_EC): (
        _info(_EC),
        {
            int(ck.CKA_EC_PARAMS): encode_named_curve_parameters("secp256r1"),
            int(ck.CKA_EC_POINT): b"\x04\x41" + _POINT,
        },
    ),
    int(ck.CKK_EC_EDWARDS): (
        _info(_ED),
        {
            int(ck.CKA_EC_PARAMS): encode_named_curve_parameters("ed25519"),
            int(ck.CKA_EC_POINT): _RAW,
        },
    ),
    int(ck.CKK_ML_DSA): (_info(_ED), {int(ck.CKA_VALUE): _RAW}),  # the form is the same
}


@pytest.mark.parametrize("key_type", _KEYS)
def test_every_wrong_bit_of_the_key_is_seen(key_type: int) -> None:
    info, attributes = _KEYS[key_type]
    assert shows_the_key(key_type, attributes.get)
    assert difference(info, key_type, attributes.get) == ""
    known_algorithm = key_type != ck.CKK_ML_DSA
    for place in range(0 if known_algorithm else 9, len(info)):
        if key_type == ck.CKK_RSA and place in (17, 18):
            continue  # the parameters, which are NULL or absent and say nothing
        wrong = info[:place] + bytes([info[place] ^ 1]) + info[place + 1 :]
        assert difference(wrong, key_type, attributes.get), place
    for broken in (info[:-1], info + b"\0", b"\0" * len(info), b"no DER"):
        assert difference(broken, key_type, attributes.get), broken


#: RFC 3279, 2.3.2 and 2.3.3: the key of these algorithms is a DER INTEGER in the BIT STRING.
_WITH_A_NUMBER = {
    int(ck.CKK_DSA): "1.2.840.10040.4.1",
    int(ck.CKK_DH): "1.2.840.113549.1.3.1",
    int(ck.CKK_X9_42_DH): "1.2.840.10046.2.1",
}


@pytest.mark.parametrize("first", [b"\x7f", b"\xff", b"\0\x7f"], ids=["low", "high", "padded"])
@pytest.mark.parametrize("key_type", _WITH_A_NUMBER)
def test_a_key_that_is_a_number(key_type: int, first: bytes) -> None:
    value = first + b"\x55" * 127
    number = int.from_bytes(value, "big")
    algorithm = b"\x30" + _with_length(ObjectIdentifier(_WITH_A_NUMBER[key_type]).dump())

    def told(key: bytes) -> str:
        info = b"\x30" + _with_length(algorithm + b"\x03" + _with_length(b"\0" + key))
        return difference(info, key_type, {int(ck.CKA_VALUE): value}.get)

    assert told(Integer(number).dump()) == ""
    assert told(Integer(number + 1).dump()) == "the key is another one"
    assert "no DER encoding" in told(value), "the number has no header"


def _with_length(contents: bytes) -> bytes:
    return bytes(OctetString(contents).dump()[1:])


def test_other_right_forms_of_a_point() -> None:
    _, attributes = _KEYS[int(ck.CKK_EC)]
    raw = attributes | {int(ck.CKA_EC_POINT): _POINT}
    packed = _EC.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    short = attributes | {int(ck.CKA_EC_POINT): b"\x04\x21" + packed}
    other = attributes | {int(ck.CKA_EC_POINT): b"\x04\x21" + bytes([packed[0] ^ 1]) + packed[1:]}
    told = [difference(_info(_EC), int(ck.CKK_EC), each.get) for each in (raw, short, other)]
    assert told == ["", "", "the point is another one"]


class _Pairs(Module):
    """Both keys show ``info``, or nothing."""

    def __init__(self, info: bytes, attributes: dict[int, bytes]) -> None:
        super().__init__()
        self.known = attributes | {int(ck.CKA_PUBLIC_KEY_INFO): info}

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        return super().add(attributes | self.known, out, operation)


@pytest.mark.parametrize(
    ("mechanism", "key_type"),
    [(ck.CKM_RSA_PKCS_KEY_PAIR_GEN, ck.CKK_RSA), (ck.CKM_EC_KEY_PAIR_GEN, ck.CKK_EC)],
)
def test_the_pair_of_a_module(mechanism: int, key_type: int) -> None:
    info, attributes = _KEYS[int(key_type)]

    def run(shown: bytes) -> str:
        module = _Pairs(shown, attributes)
        ended = _run(
            lambda rs: origin.test_public_key_info_is_the_public_key(rs, int(mechanism)), module
        )
        assert not module.objects
        return ended

    assert run(info) == "pass"
    assert run(b"") == "skip"
    assert run(info[:-8] + bytes([info[-8] ^ 1]) + info[-7:]) == "fail"
    assert [each.reason for each in C.get_records()] == ["wrong_result"] * 2
