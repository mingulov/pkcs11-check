"""Child probe: what a session without a login shows of a certificate and of its key.

The login state belongs to the application, so this process may log out without disturbing the
session of any other test. It makes its objects while the user is logged in, logs out, asks
C_GetSessionInfo whether the session is public now, looks, logs in again and looks once more.
That tells an object that is only there for the user from one that is not there at all, also on
a token that keeps its objects in the memory of one process.

It prints facts and no verdict, one JSON object for each line, and no content of an object:

* ``VIEW_NOT_MADE:``  the call that refused an object, with its code
* ``VIEW_IDS:``       whether certificate and private key have the same CKA_ID
* ``VIEW_THEIRS:``    the same for a pair that was on the token before, if none could be made
* ``VIEW_PUBLIC:`` / ``VIEW_USER:``  what `look` sees without and with the login
* ``VIEW_NO_STEP:``   a logout or a second login that was refused, with its code
* ``VIEW_LEFT:``      how many of the objects may still be there at the end, or null: not known
"""

from __future__ import annotations

import datetime
import json
import os
import secrets
from ctypes import byref
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from pkcs11_check.raw.bootstrap import login_user, logout
from pkcs11_check.raw.der import decode_ec_point, encode_ec_point
from pkcs11_check.raw.pack import PackedAttribute, attr_bool, attr_bytes, attr_ulong, template
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_quietly,
    find_objects,
    find_objects_exhaustive,
    gen_ec_keypair,
    gen_rsa_keypair,
    get_mechanism_list,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.same_object import read_or_none
from pkcs11_check.raw.types_std import (
    CK_SESSION_INFO,
    CKA_CLASS,
    CKA_EC_POINT,
    CKA_ID,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PRIVATE,
    CKA_PUBLIC_EXPONENT,
    CKA_PUBLIC_KEY_INFO,
    CKA_TOKEN,
    CKA_VALUE,
    CKM_EC_KEY_PAIR_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKO_CERTIFICATE,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
    CKU_USER,
)
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    refusal_for,
)
from pkcs11_check.testcases._ec_export import parse_provider_ec_point
from pkcs11_check.testcases._own_objects import P256, hides_the_label, label_of, named
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main
from pkcs11_check.testcases.x509.conftest import _build_cert_template

NOT_MADE, IDS = "VIEW_NOT_MADE:", "VIEW_IDS:"
PUBLIC, USER, LEFT = "VIEW_PUBLIC:", "VIEW_USER:", "VIEW_LEFT:"
NO_STEP, THEIRS = "VIEW_NO_STEP:", "VIEW_THEIRS:"
#: So many certificates of others are read, where the token has none of ours.
_SAMPLE = 4
#: So many certificates of others are compared with the keys until one has its private key.
_MOST_COMPARED = 8
#: A module may refuse a search for an attribute that its keys do not have.
_NO_SUCH_ATTRIBUTE = (CKR_ATTRIBUTE_TYPE_INVALID, CKR_TEMPLATE_INCONSISTENT)
_KEYS = {"private": CKO_PRIVATE_KEY, "public": CKO_PUBLIC_KEY}


def labels_of(tag: str) -> dict[str, bytes]:
    """The labels of the certificate and of the two keys of one run."""
    return {what: f"{tag}-{what[:3]}".encode() for what in ("certificate", *_KEYS)}


class NotMadeError(Exception):
    """The token did not take an object, or gave a public key that nobody can read."""

    def __init__(self, what: str, refused: CkrAssertionError | None) -> None:
        super().__init__(what)
        self.facts = {
            "what": what,
            "function": refused.operation or refused.called if refused else None,
            "rv": refused.rv if refused else None,
        }


@dataclass
class Own:
    """The objects of this process, and how to know them again."""

    labels: dict[str, bytes]
    certificate: bytes = b""
    ident: bytes = b""
    made: list[str] = field(default_factory=list)
    #: What the calls that made them returned.
    handles: list[int] = field(default_factory=list)
    #: A call answered with an error, and may have made an object all the same.
    doubt: bool = False
    #: Since a logout a handle may be that of another object.
    logged_out: bool = False


@dataclass
class Theirs:
    """A certificate and a private key of somebody else, with the same public key."""

    ident: bytes
    #: Public values by which a key is known, for each attribute the forms that are right.
    public: dict[int, tuple[bytes, ...]]


def _tell(mark: str, facts: object) -> None:
    print(f"{mark}{json.dumps(facts)}", flush=True)


def _certificate_for(public: ec.EllipticCurvePublicKey | rsa.RSAPublicKey) -> bytes:
    """A certificate for this public key, from an issuer whose key nobody keeps."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "p11check public view")])
    day = datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(day)
        .not_valid_after(day.replace(year=2049))
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    return made.public_bytes(serialization.Encoding.DER)


def _make_certificate(raw: Any, sh: int, own: Own) -> int:
    asked: dict[int, Any] = {
        CKA_TOKEN: True,
        CKA_PRIVATE: False,
        CKA_LABEL: own.labels["certificate"],
    }
    if own.ident:
        asked[CKA_ID] = own.ident
    try:
        handle = create_object(raw, sh, _build_cert_template(own.certificate, extra_attrs=asked))
    except CkrAssertionError as exc:
        own.doubt = True
        raise NotMadeError("certificate", exc) from exc
    own.made.append("certificate")
    own.handles.append(handle)
    return handle


def _make_pair(raw: Any, slot: int, sh: int, own: Own) -> tuple[int, int, int]:
    """A key pair of the token with ``own.ident``, on P-256 or else RSA, and its mechanism."""
    common = {CKA_TOKEN: True, CKA_ID: own.ident}
    public = common | {CKA_PRIVATE: False, CKA_LABEL: own.labels["public"]}
    private = common | {CKA_PRIVATE: True, CKA_LABEL: own.labels["private"]}
    offered = {int(each) for each in get_mechanism_list(raw, slot)}
    refused: CkrAssertionError | None = None
    for mechanism in (CKM_EC_KEY_PAIR_GEN, CKM_RSA_PKCS_KEY_PAIR_GEN):
        if mechanism not in offered:
            continue
        try:
            if mechanism == CKM_EC_KEY_PAIR_GEN:
                pair = gen_ec_keypair(raw, sh, P256, public, private)
            else:
                pair = gen_rsa_keypair(raw, sh, public_attrs=public, private_attrs=private)
        except CkrAssertionError as exc:
            own.doubt = True
            refused = refused or exc
            continue
        own.made += _KEYS
        own.handles += pair
        return *pair, mechanism
    raise NotMadeError("key pair", refused)


def _read(raw: Any, sh: int, handle: int, attribute: int) -> tuple[bytes | None, dict[str, Any]]:
    """The value if it was delivered, and how the module answered."""
    try:
        shown = read_attributes(raw, sh, handle, [attribute], verify_delivery=True)
    except CkrAssertionError as exc:
        return None, {"value": "refused", "rv": exc.rv, "length": None}
    # What this records ends with the process: the parent judges the facts.
    value = attr_or_record(
        shown, attribute, label="public view", inherit_mechanism=False, strict_delivery=True
    )
    if value is not MISSING_ATTRIBUTE:
        return bytes(value), {"value": "delivered", "rv": int(CKR_OK), "length": len(value)}
    refusal = refusal_for(shown, attribute)
    if refusal is None:
        return None, {"value": "undelivered", "rv": int(CKR_OK), "length": None}
    what = "refused" if refusal.leaked_len is None else "refused with data"
    return None, {"value": what, "rv": int(refusal.ckr), "length": refusal.reported_len}


def _public_key(
    raw: Any, sh: int, handle: int, mechanism: int
) -> ec.EllipticCurvePublicKey | rsa.RSAPublicKey:
    def value(attribute: int) -> bytes:
        return _read(raw, sh, handle, attribute)[0] or b""

    try:
        if mechanism == CKM_EC_KEY_PAIR_GEN:
            point = value(CKA_EC_POINT)
            return parse_provider_ec_point(point, ec.SECP256R1(), label="public key").public_key
        numbers = (int.from_bytes(value(a), "big") for a in (CKA_PUBLIC_EXPONENT, CKA_MODULUS))
        return rsa.RSAPublicNumbers(*numbers).public_key()
    except ValueError as exc:
        raise NotMadeError("readable public key", None) from exc


def make(raw: Any, slot: int, sh: int, own: Own, *, pair: bool) -> None:
    """Make the certificate, with ``pair`` also the keys that it belongs to."""
    if not pair:
        own.certificate = _certificate_for(ec.generate_private_key(ec.SECP256R1()).public_key())
        _make_certificate(raw, sh, own)
        return
    public, private, mechanism = _make_pair(raw, slot, sh, own)
    own.certificate = _certificate_for(_public_key(raw, sh, public, mechanism))
    certificate = _make_certificate(raw, sh, own)
    facts, ident = _compare_ids(raw, sh, certificate, private)
    _tell(IDS, facts)
    own.ident = ident or own.ident


def _compare_ids(raw: Any, sh: int, *handles: int) -> tuple[dict[str, Any], bytes | None]:
    """Whether certificate and private key show one CKA_ID, and that of the certificate."""
    one, other = (read_or_none(raw, sh, handle, CKA_ID) for handle in handles)
    known = one is not None and other is not None
    lengths = [None if each is None else len(each) for each in (one, other)]
    return {"equal": one == other if known else None, "lengths": lengths}, one


def _public_values(certificate: bytes | None) -> dict[int, tuple[bytes, ...]]:
    """What a key for this certificate shows of its public key. Nothing if it cannot be read."""
    try:
        public = x509.load_der_x509_certificate(certificate or b"").public_key()
        encoded = public.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    except (ValueError, UnsupportedAlgorithm):
        return {}
    values: dict[int, tuple[bytes, ...]] = {}
    if isinstance(public, rsa.RSAPublicKey):
        modulus = public.public_numbers().n
        values[int(CKA_MODULUS)] = (modulus.to_bytes((modulus.bit_length() + 7) // 8, "big"),)
    if isinstance(public, ec.EllipticCurvePublicKey):
        point = public.public_numbers()
        encoded_point = encode_ec_point(point.x, point.y, (public.key_size + 7) // 8)
        # The standard has the DER form. A module that shows the plain one means the same.
        values[int(CKA_EC_POINT)] = (encoded_point, decode_ec_point(encoded_point))
    values[int(CKA_PUBLIC_KEY_INFO)] = (encoded,)
    return values


def _has_public_value(
    raw: Any, sh: int, handle: int, public: dict[int, tuple[bytes, ...]]
) -> bool | None:
    """Whether a key has this public key. None if nobody can tell."""
    for attribute, right in public.items():
        if shown := read_or_none(raw, sh, handle, attribute):
            # One public key can have several encodings with its algorithm.
            return shown in right or (None if attribute == CKA_PUBLIC_KEY_INFO else False)
    return None


def _private_key_for(raw: Any, sh: int, public: dict[int, tuple[bytes, ...]]) -> int | None:
    """The token private key with this public key, by that value and nothing else."""
    for attribute in (CKA_MODULUS, CKA_PUBLIC_KEY_INFO):
        if attribute not in public:
            continue
        value = public[int(attribute)][0]
        wanted = template(
            attr_ulong(CKA_CLASS, CKO_PRIVATE_KEY),
            attr_bool(CKA_TOKEN, True),
            attr_bytes(attribute, value),
        )
        try:
            found = find_objects(raw, sh, wanted)
        except CkrAssertionError as exc:
            if exc.rv in _NO_SUCH_ATTRIBUTE:
                continue
            raise
        for handle in found:  # A search may leave out what it does not understand.
            if read_or_none(raw, sh, handle, attribute) == value:
                return handle
    return None


def find_theirs(raw: Any, sh: int) -> Theirs | None:
    """A pair that somebody stored, known by its public key and not by CKA_ID or a label.

    It is told, and returned if its CKA_ID is worth a search without a login.
    """
    examined = 0
    facts: dict[str, Any] = {}
    theirs = None
    kind = attr_ulong(CKA_CLASS, CKO_CERTIFICATE)
    try:
        for each in find_objects_exhaustive(raw, sh, template(kind, attr_bool(CKA_TOKEN, True))):
            if examined == _MOST_COMPARED:
                break
            examined += 1
            public = _public_values(_read(raw, sh, each, CKA_VALUE)[0])
            private = _private_key_for(raw, sh, public)
            if private is not None:
                facts["ids"], ident = _compare_ids(raw, sh, each, private)
                if facts["ids"]["equal"] and ident:
                    theirs = Theirs(ident, public)
                break
    except CkrAssertionError as exc:
        facts["refused"] = {"function": exc.operation or exc.called, "rv": exc.rv}
    _tell(THEIRS, facts | {"examined": examined})
    return theirs


def _their_key(raw: Any, sh: int, theirs: Theirs, what: str) -> str:
    """Whether a search for class and CKA_ID finds the key with the right public key."""
    wanted = template(attr_ulong(CKA_CLASS, _KEYS[what]), attr_bytes(CKA_ID, theirs.ident))
    answers = [_has_public_value(raw, sh, e, theirs.public) for e in find_objects(raw, sh, wanted)]
    if True in answers:
        return "found"
    return "unsure" if None in answers else "none"


def _value(raw: Any, sh: int, handle: int, wanted: bytes | None) -> dict[str, Any]:
    """Whether the certificate itself was delivered, and is ``wanted``."""
    value, facts = _read(raw, sh, handle, CKA_VALUE)
    if value is None:
        return facts
    right = "same" if wanted is None or value == wanted else "different"
    return facts | {"value": right if value else "empty"}


def _key(raw: Any, sh: int, own: Own, what: str) -> str:
    """Whether a search for class and CKA_ID, and nothing else, finds this key of ours."""
    wanted = template(attr_ulong(CKA_CLASS, _KEYS[what]), attr_bytes(CKA_ID, own.ident))
    answers = [label_of(raw, sh, each) for each in find_objects(raw, sh, wanted)]
    if (int(CKR_OK), own.labels[what]) in answers:
        return "found"
    return "unsure" if any(hides_the_label(*each) for each in answers) else "none"


def look(raw: Any, sh: int, own: Own, theirs: Theirs | None = None) -> dict[str, Any]:
    """The state of the session, and what it shows. A search that is refused ends it."""
    info = CK_SESSION_INFO()
    rv = int(raw.C_GetSessionInfo(sh, byref(info)))
    facts: dict[str, Any] = {"state": int(info.state) if rv == CKR_OK else None, "state_rv": rv}
    kind: PackedAttribute = attr_ulong(CKA_CLASS, CKO_CERTIFICATE)
    try:
        if theirs is not None:
            facts["keys"] = {what: _their_key(raw, sh, theirs, what) for what in _KEYS}
            return facts
        everybody = find_objects_exhaustive(raw, sh, template(kind, attr_bool(CKA_TOKEN, True)))
        facts["certificates"] = len(everybody)
        if "certificate" in own.made:
            ours = named(raw, sh, own.labels["certificate"], kind)
            facts["own"] = _value(raw, sh, ours[0], own.certificate) if ours else None
            if "public" in own.made:
                facts["keys"] = {what: _key(raw, sh, own, what) for what in _KEYS}
        else:
            sample = [_value(raw, sh, each, None) for each in everybody[:_SAMPLE]]
            facts["sample"] = [each["value"] for each in sample]
    except CkrAssertionError as exc:
        facts["refused"] = {"function": exc.operation or exc.called, "rv": exc.rv}
    return facts


def _unlabeled(raw: Any, sh: int, own: Own, ident: bytes) -> list[int]:
    """Our objects that do not show their label, known by the random CKA_ID or the certificate.

    Until the logout a handle that this process was given is enough.
    """
    content = [(CKA_ID, ident), (CKA_VALUE, own.certificate)]
    content = [(attribute, value) for attribute, value in content if value]
    candidates = list(own.handles)
    for attribute, value in content:
        candidates += find_objects(raw, sh, template(attr_bytes(attribute, value)))
    ours = []
    for handle in dict.fromkeys(candidates):
        if not hides_the_label(*label_of(raw, sh, handle)):
            continue
        given = handle in own.handles and not own.logged_out
        if given or any(read_or_none(raw, sh, handle, a) == value for a, value in content):
            ours.append(handle)
    return ours


def _clean(raw: Any, sh: int, own: Own, ident: bytes) -> int:
    """Remove our objects, and say how many may be left."""

    def destroy(handles: list[int]) -> int:
        return [destroy_quietly(raw, sh, each) for each in handles].count(int(CKR_OK))

    def labeled() -> list[int]:
        return [handle for label in own.labels.values() for handle in named(raw, sh, label)]

    if not own.handles and not own.doubt:
        return 0
    gone = destroy(labeled())
    if own.doubt or gone < len(own.handles):
        gone += destroy(_unlabeled(raw, sh, own, ident))
    return max(len(labeled()), len(own.handles) - gone)


def _view(raw: Any, sh: int, own: Own, pin: bytes | None, theirs: Theirs | None) -> bool:
    """Look without and with the login. Whether the module took the logout and the login."""
    function = "C_Logout"
    try:
        if pin is not None:
            own.logged_out = True  # perhaps also if the answer is an error
            logout(raw, sh)
        _tell(PUBLIC, look(raw, sh, own, theirs))
        if pin is not None:
            function = "C_Login"
            login_user(raw, sh, CKU_USER, pin)
    except CkrAssertionError as exc:
        _tell(NO_STEP, {"function": function, "rv": exc.rv})
        return False
    if pin is not None:
        _tell(USER, look(raw, sh, own, theirs))
    return True


def run(raw: Any, slot: int, sh: int, *, tag: str, pair: bool, pin: bytes | None) -> None:
    """The user is logged in if there is a ``pin``."""
    own = Own(labels_of(tag), ident=secrets.token_bytes(16) if pair else b"")
    ident = own.ident
    theirs: Theirs | None = None
    try:
        make(raw, slot, sh, own, pair=pair)
    except NotMadeError as exc:
        _tell(NOT_MADE, exc.facts)
        theirs = find_theirs(raw, sh) if pair else None
    served = True
    if "certificate" in own.made or not pair or theirs is not None:
        served = _view(raw, sh, own, pin, theirs)
    left: int | None = None
    try:
        left = _clean(raw, sh, own, ident)
    except CkrAssertionError:
        # After a refused step the parent judges that one, and cleans in its own session.
        if served:
            raise
    _tell(LEFT, left)


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    assert ctx.sh is not None and ctx.slot_id is not None  # known from Level.LOGIN on
    pin = os.environ.get("_P11CHECK_PIN")
    tag, pair = str(extra["tag"]), bool(extra["pair"])
    run(ctx.raw, ctx.slot_id, ctx.sh, tag=tag, pair=pair, pin=pin.encode() if pin else None)


if __name__ == "__main__":
    probe_main(_run_case, level=Level.LOGIN, bad_arguments=False)
