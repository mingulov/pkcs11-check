"""The composite ML-DSA of the draft of PKCS #11 3.3.

The module and software of its own check the signatures of each other. The software is checked
with the examples of the IETF draft that PKCS #11 names. A signature has two parts, and it is
only right if both are: that is what the scheme is for.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.draft33 import CKM_COMP_SIG, CKM_COMP_SIG_EXTERNAL_HASH
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_sign_context
from pkcs11_check.raw.recipes import sign_multipart, sign_single, verify_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_VALUE,
    CKF_SIGN,
    CKF_VERIFY,
    CKM,
    CKR_DATA_LEN_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases._draft import draft_mechanism_or_skip, require_refused
from pkcs11_check.testcases._draft_keys import (
    check_named_set,
    host_key,
    imported,
    new_pair,
    public_value,
    require_some_set,
)
from pkcs11_check.testcases._draft_signatures import DRAFT_SIGNATURES, DraftSignature
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases.conftest import CIPHER_OP_RUNTIME_REJECT_RVS, xfail_if_known_ckr

pytestmark = [pytest.mark.pqc, pytest.mark.sign, pytest.mark.key_is_a_means]

MESSAGE = b"The two parts of this signature stand or fall together."
_each_scheme = pytest.mark.parametrize("scheme", DRAFT_SIGNATURES, ids=lambda each: each.name)


@dataclass(frozen=True)
class _Form:
    """What a request gives: the message or its hash, and a context or none."""

    name: str
    mechanism: CKM = CKM_COMP_SIG
    context: bytes | None = None

    @property
    def is_hashed(self) -> bool:
        return self.mechanism == CKM_COMP_SIG_EXTERNAL_HASH

    def data(self, scheme: DraftSignature) -> bytes:
        return scheme.software.hash_of(MESSAGE) if self.is_hashed else MESSAGE

    def packed(self, offered: CKM) -> PackedMechanism:
        """The parameter is optional, so without a context there is none."""
        if self.context is None:
            return mech_simple(offered)
        return mech_sign_context(offered, context=self.context)


_PLAIN = _Form("message")
_WITH_CONTEXT = _Form("context", context=b"an application")
_HASHED = _Form("hash", CKM_COMP_SIG_EXTERNAL_HASH)
_HASHED_WITH_CONTEXT = _Form("hash-context", CKM_COMP_SIG_EXTERNAL_HASH, b"an application")
_each_form = pytest.mark.parametrize(
    "form", (_PLAIN, _WITH_CONTEXT, _HASHED, _HASHED_WITH_CONTEXT), ids=lambda form: form.name
)


def _label(scheme: DraftSignature, form: _Form, what: str) -> str:
    return f"{form.mechanism}: {what}, {scheme.name}"


def _sign(rs: Any, scheme: DraftSignature, form: _Form, private: int, data: bytes) -> bytes:
    mechanism = draft_mechanism_or_skip(rs, form.mechanism, use=CKF_SIGN)
    try:
        return sign_single(
            rs.raw, rs.sh, private, mechanism, data, mech_param=form.packed(mechanism)
        )
    except CkrAssertionError as exc:
        text = _label(scheme, form, f"no signature ({form.name})")
        xfail_if_known_ckr(exc, CIPHER_OP_RUNTIME_REJECT_RVS, text)
        raise


def _verify(
    rs: Any, scheme: DraftSignature, form: _Form, public: int, data: bytes, signature: bytes
) -> bool:
    mechanism = draft_mechanism_or_skip(rs, form.mechanism, use=CKF_VERIFY)
    try:
        return verify_single(
            *(rs.raw, rs.sh, public, mechanism, data, signature), mech_param=form.packed(mechanism)
        )
    except CkrAssertionError as exc:
        text = _label(scheme, form, f"a signature is not checked ({form.name})")
        fail_if_called_invalid(exc, label=text)
        xfail_if_known_ckr(exc, CIPHER_OP_RUNTIME_REJECT_RVS, text)
        raise


def _judge(scheme: DraftSignature, form: _Form, what: str, operation: str, summary: str) -> None:
    label = _label(scheme, form, what)
    C.fail_as(
        "wrong_result",
        kind="crypto",
        label=label,
        operation=operation,
        mechanism=str(form.mechanism),
        source=scheme.source,
        summary=f"{label}: {summary}",
    )


def _require_genuine(
    rs: Any, scheme: DraftSignature, form: _Form, public: int, signature: bytes, maker: str
) -> None:
    if not _verify(rs, scheme, form, public, form.data(scheme), signature):
        what = f"a signature from {maker} ({form.name})"
        _judge(scheme, form, what, "C_Verify", "C_Verify calls it invalid")


def _require_right(scheme: DraftSignature, form: _Form, public: bytes, signature: bytes) -> None:
    """The software takes a signature of the module."""
    digest = scheme.software.hash_of(MESSAGE)
    try:
        right = scheme.software.verify(public, digest, signature, form.context or b"")
    except ValueError:
        right = False
    if not right:
        what = f"a signature for another implementation ({form.name})"
        _judge(scheme, form, what, "C_Sign", "the other implementation calls it invalid")


def test_some_parameter_set_works(p11_module_session: Any) -> None:
    require_some_set(p11_module_session, DRAFT_SIGNATURES)


@_each_scheme
def test_key_pair(p11_module_session: Any, scheme: DraftSignature) -> None:
    """The new keys tell their set, and the public one knows the signature of the private one."""
    rs = p11_module_session
    with new_pair(rs, scheme) as (public, private):
        check_named_set(rs, scheme, public, "public")
        check_named_set(rs, scheme, private, "private")
        signature = _sign(rs, scheme, _PLAIN, private, MESSAGE)
        _require_genuine(rs, scheme, _PLAIN, public, signature, "this module")
        if _verify(rs, scheme, _PLAIN, public, MESSAGE + b"!", signature):
            _judge(scheme, _PLAIN, "another message", "C_Verify", "C_Verify takes the signature")


@_each_form
@_each_scheme
@pytest.mark.kat
def test_signature_of_the_module(
    p11_module_session: Any, scheme: DraftSignature, form: _Form
) -> None:
    rs = p11_module_session
    draft_mechanism_or_skip(rs, form.mechanism, use=CKF_SIGN)
    with new_pair(rs, scheme) as (public, private):
        signature = _sign(rs, scheme, form, private, form.data(scheme))
        _require_right(scheme, form, public_value(rs, scheme, public), signature)


@_each_form
@_each_scheme
@pytest.mark.kat
def test_signature_of_another_implementation(
    p11_module_session: Any, scheme: DraftSignature, form: _Form
) -> None:
    rs = p11_module_session
    draft_mechanism_or_skip(rs, form.mechanism, use=CKF_VERIFY)
    host = host_key(scheme)
    digest = scheme.software.hash_of(MESSAGE)
    signature = scheme.software.sign(host.private, digest, form.context or b"")
    with imported(rs, scheme, host) as public:
        _require_genuine(rs, scheme, form, public, signature, "the software")


@_each_scheme
@pytest.mark.kat
def test_private_key_of_another_implementation(
    p11_module_session: Any, scheme: DraftSignature
) -> None:
    rs = p11_module_session
    draft_mechanism_or_skip(rs, CKM_COMP_SIG, use=CKF_SIGN)
    host = host_key(scheme)
    with imported(rs, scheme, host, CKA_VALUE) as private:
        signature = _sign(rs, scheme, _PLAIN, private, MESSAGE)
    _require_right(scheme, _PLAIN, host.public, signature)


def _wrong_signatures(scheme: DraftSignature, host: Any) -> dict[str, bytes]:
    """Signatures that are wrong in one point only. The other part is always genuine."""
    software, digest = scheme.software, scheme.software.hash_of(MESSAGE)
    signature = software.sign(host.private, digest)
    of_another_message = software.sign(host.private, software.hash_of(b"another message"))
    first = software.first_signature_size
    return {
        "the ML-DSA part of another message": of_another_message[:first] + signature[first:],
        "the classical part of another message": signature[:first] + of_another_message[first:],
        "only the ML-DSA part": signature[:first],
        "only the classical part": signature[first:],
        "the last byte is missing": signature[:-1],
        "one byte more": signature + b"\0",
        "a context that the request does not name": software.sign(
            host.private, digest, b"an application"
        ),
    }


@_each_scheme
def test_a_wrong_part_makes_a_wrong_signature(
    p11_module_session: Any, scheme: DraftSignature
) -> None:
    """The draft of the IETF: valid "if and only if" both parts are."""
    rs = p11_module_session
    mechanism = draft_mechanism_or_skip(rs, CKM_COMP_SIG, use=CKF_VERIFY)
    host = host_key(scheme)
    genuine = scheme.software.sign(host.private, scheme.software.hash_of(MESSAGE))
    other_code: tuple[int, str] | None = None
    with imported(rs, scheme, host) as public:
        _require_genuine(rs, scheme, _PLAIN, public, genuine, "the software")
        for what, signature in _wrong_signatures(scheme, host).items():
            try:
                taken = verify_single(rs.raw, rs.sh, public, mechanism, MESSAGE, signature)
            except CkrAssertionError as exc:
                other_code = other_code or (exc.rv, f"{what}, {scheme.name}")
                continue
            if taken:
                label = _label(scheme, _PLAIN, what)
                C.fail_as(
                    "accepted_invalid",
                    kind="crypto",
                    label=label,
                    operation="C_Verify",
                    mechanism=str(mechanism),
                    source=scheme.source,
                    actual=CKR_OK,
                    summary=f"{label}: C_Verify takes the signature",
                )
    if other_code is not None:
        wanted = (CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE)
        require_refused(
            other_code[0], wanted, other_code[1], operation="C_Verify", mechanism=mechanism
        )


@_each_scheme
def test_message_in_parts(p11_module_session: Any, scheme: DraftSignature) -> None:
    """C_SignUpdate gives a signature over the whole message."""
    rs = p11_module_session
    mechanism = draft_mechanism_or_skip(rs, CKM_COMP_SIG, use=CKF_SIGN)
    with new_pair(rs, scheme) as (public, private):
        try:
            signature = sign_multipart(
                rs.raw, rs.sh, private, mechanism, [MESSAGE[:20], MESSAGE[20:]]
            )
        except CkrAssertionError as exc:
            text = _label(scheme, _PLAIN, "no signature for a message in two parts")
            xfail_if_known_ckr(exc, CIPHER_OP_RUNTIME_REJECT_RVS, text)
            raise
        _require_right(scheme, _PLAIN, public_value(rs, scheme, public), signature)


@_each_scheme
@pytest.mark.parametrize("change", (-64, -1, 1), ids=("none", "short", "long"))
def test_hash_with_a_wrong_length(
    p11_module_session: Any, scheme: DraftSignature, change: int
) -> None:
    """The module "MUST require" the length of the hash that belongs to the set."""
    rs = p11_module_session
    mechanism = draft_mechanism_or_skip(rs, CKM_COMP_SIG_EXTERNAL_HASH, use=CKF_SIGN)
    digest = scheme.software.hash_of(MESSAGE)
    data = (digest + b"\0")[: max(0, len(digest) + change)]
    with new_pair(rs, scheme) as (_, private):
        _sign(rs, scheme, _HASHED, private, digest)
        rv = _answer(rs, private, mechanism, data, mech_simple(mechanism))
    what = f"a hash of {len(data)} bytes in place of {len(digest)}, {scheme.name}"
    require_refused(rv, (CKR_DATA_LEN_RANGE,), what, operation="C_Sign", mechanism=mechanism)


@_each_scheme
def test_context_that_is_too_long(p11_module_session: Any, scheme: DraftSignature) -> None:
    """Its length has one byte in the signed text, so 255 bytes work and 256 cannot."""
    rs = p11_module_session
    mechanism = draft_mechanism_or_skip(rs, CKM_COMP_SIG, use=CKF_SIGN)
    longest = _Form("255 bytes of context", context=bytes(range(255)))
    with new_pair(rs, scheme) as (public, private):
        signature = _sign(rs, scheme, longest, private, MESSAGE)
        _require_right(scheme, longest, public_value(rs, scheme, public), signature)
        packed = mech_sign_context(mechanism, context=bytes(256))
        rv = _answer(rs, private, mechanism, MESSAGE, packed)
    require_refused(
        *(rv, (CKR_MECHANISM_PARAM_INVALID,), f"256 bytes of context, {scheme.name}"),
        operation="C_SignInit",
        mechanism=mechanism,
    )


def _answer(rs: Any, private: int, mechanism: CKM, data: bytes, packed: PackedMechanism) -> int:
    """The code for a request to sign."""
    try:
        sign_single(rs.raw, rs.sh, private, mechanism, data, mech_param=packed)
    except CkrAssertionError as exc:
        return int(exc.rv)
    return int(CKR_OK)
