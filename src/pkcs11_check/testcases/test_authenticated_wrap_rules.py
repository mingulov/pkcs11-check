"""C_WrapKeyAuthenticated and C_UnwrapKeyAuthenticated: another implementation, and the rules.

A module that only opens what it wrapped itself proves little: it may use another IV than it
reports, or a mode of its own. So the host opens what the module wrapped, and the module has to
open what the host wrapped.

The second part asks for the rules that C_WrapKey has too (PKCS#11 v3.2, sections 5.18.6 and
5.18.7): a key that must not leave the token stays there, and a key without CKA_WRAP or
CKA_UNWRAP does not do it. An ordinary key is wrapped first, so that a refusal says something.
"""

from __future__ import annotations

import ctypes
from collections.abc import Mapping
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check.classification import Classification, fail_as, raise_strongest, record_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    output_bytes,
    read_attributes,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_ID,
    CKA_LABEL,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKA_WRAP_WITH_TRUSTED,
    CKF_WRAP,
    CKG_GENERATE,
    CKG_NO_GENERATE,
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_UNEXTRACTABLE,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
)
from pkcs11_check.testcases._asked_attributes import fail_if_made_differently, fail_if_other
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._authenticated_wrap import (
    FLAGS,
    OTHER_PARAMETERS,
    UNWRAP,
    WRAP,
    Sealed,
    message_params,
    new_iv,
    unwrap,
    wrap,
    wrap_with_any_iv,
)
from pkcs11_check.testcases._error_tuples import not_permitted_rvs
from pkcs11_check.testcases._generated_iv import (
    CCM,
    GCM,
    PATTERN,
    TAG_LEN,
    UNWRAP_INTEGRITY_RVS,
    AeadCase,
)
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases._given_key_material import judge_given_material
from pkcs11_check.testcases._negotiation import negotiate_request
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases._wrap_keys import KeyStore, WrapKeys, is_this_key, value_or_cipher
from pkcs11_check.testcases._wrong_refusal import fail_if_it_happened, made_with_label
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    classify_refusal,
    gen_aes_key_or_xfail,
    skip_unless_mechanism_flag,
)

pytestmark = [pytest.mark.v32, pytest.mark.keymgmt, pytest.mark.wrap, pytest.mark.key_is_a_means]

_AAD = b"wrapped by one side, opened by the other"
_FIXED_BITS = 32
#: The usage flags differ from each other, so a module that sets all or none of them shows it.
_ASKED: dict[int, Any] = {
    CKA_LABEL: "authenticated unwrap",
    CKA_ID: b"\x51\x52\x53",
    CKA_SENSITIVE: True,
    CKA_EXTRACTABLE: False,
    CKA_ENCRYPT: False,
    CKA_DECRYPT: True,
}


@pytest.fixture(scope="module")
def wrap_keys(_p11_module_session_holder: Any) -> KeyStore:
    return KeyStore(_p11_module_session_holder)


def _listed(rs: Any, case: AeadCase) -> bool:
    """AES-CCM only with CKF_WRAP: many tokens have it for data alone."""
    if case is CCM:
        return bool(rs.has_mechanism_flag("AES_CCM", int(CKF_WRAP)))
    return bool(rs.has_mechanism("AES_GCM"))


def _require_listed(rs: Any, case: AeadCase) -> None:
    if not _listed(rs, case):
        pytest.skip(f"{case.name} is not offered for wrapping")


def _skip_if_not_offered(rs: Any, exc: CkrAssertionError, function: str, case: AeadCase) -> None:
    """After a refused valid request: skip if the module never said that it can do this."""
    if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip(f"{function} is not supported by the module")
    if exc.rv == CKR_MECHANISM_INVALID:
        skip_unless_mechanism_flag(rs, int(case.mechanism), int(FLAGS[function]))


def _ordinary_wrap(rs: Any, keys: WrapKeys, case: AeadCase) -> Sealed:
    if case.name not in keys.sealed:
        keys.sealed[case.name] = wrap_with_any_iv(rs, case, keys.wrapping, keys.ordinary)
    sealed: Sealed = keys.sealed[case.name]
    return sealed


def _working_case(rs: Any, keys: WrapKeys) -> AeadCase:
    """The first mechanism that wraps an ordinary key."""
    refused: tuple[CkrAssertionError, AeadCase] | None = None
    for case in (GCM, CCM):
        if not _listed(rs, case):
            continue
        try:
            _ordinary_wrap(rs, keys, case)
        except CkrAssertionError as exc:
            if not is_clean_refusal(exc):
                raise
            refused = refused or (exc, case)
        else:
            return case
    if refused is None:
        pytest.skip("neither AES-GCM nor AES-CCM is offered for wrapping")
    _skip_if_not_offered(rs, refused[0], WRAP, refused[1])
    raise refused[0]


# --- the host as the other side ---


def _host(case: AeadCase, value: bytes) -> AESGCM | AESCCM:
    return AESGCM(value) if case is GCM else AESCCM(value, tag_length=TAG_LEN)


def _host_wrap(case: AeadCase, wrapping_value: bytes, value: bytes, aad: bytes) -> Sealed:
    iv = new_iv()
    output = _host(case, wrapping_value).encrypt(iv, value, aad)
    return Sealed(iv, output[:-TAG_LEN], output[-TAG_LEN:])


def _known_wrapping_value(keys: WrapKeys) -> bytes:
    if keys.wrapping_value is None:
        pytest.skip(
            "not compared with another implementation: "
            "the module makes no wrapping key whose value is known"
        )
    return keys.wrapping_value


def _what_is_wrong(
    keys: WrapKeys, case: AeadCase, wrapping_value: bytes, sealed: Sealed, aad: bytes
) -> str | None:
    """Why the host does not get the ordinary key out of ``sealed``, or None if it does."""
    host, value = _host(case, wrapping_value), keys.ordinary_value
    try:
        opened = host.decrypt(sealed.iv, sealed.wrapped + sealed.tag, aad)
    except InvalidTag:
        pass
    else:
        if len(opened) == len(keys.host_key) and value in (None, opened):
            return None
        return f"the wrapped bytes hold {len(opened)} bytes that are not the value of the key"
    if value is not None:
        expected = host.encrypt(sealed.iv, value, aad)
        if sealed.wrapped == expected[:-TAG_LEN]:
            if aad and sealed.tag == host.encrypt(sealed.iv, value, b"")[-TAG_LEN:]:
                return "the tag does not cover the associated data"
            return f"the tag in {case.tag_field} is wrong"
    return (
        f"the wrapped bytes, the IV in {case.iv_field} and the tag in {case.tag_field} "
        "do not belong together"
    )


def _fail_unless_host_opens(keys: WrapKeys, case: AeadCase, sealed: Sealed, aad: bytes) -> None:
    value = _known_wrapping_value(keys)
    wrong = _what_is_wrong(keys, case, value, sealed, aad)
    if wrong is None:
        return
    fail_as(
        "wrong_result",
        kind="crypto",
        label=f"{case.name}: another implementation opens the wrapped key",
        operation=WRAP,
        mechanism=case.name,
        expected=f"{case.name} of the key",
        actual=wrong,
        summary=f"another implementation cannot open the key that {WRAP} wrapped with "
        f"{case.name}: {wrong}",
        detail={"iv": sealed.iv.hex(), "tag": sealed.tag.hex(), "aad": aad.hex()},
    )


_CASES = [
    pytest.param(GCM, b"", id="AES_GCM"),
    pytest.param(GCM, _AAD, id="AES_GCM-aad"),
    pytest.param(CCM, _AAD, id="AES_CCM-aad"),
]


class TestWithAnotherImplementation:
    @pytest.mark.needs_function(WRAP)
    @pytest.mark.parametrize(("case", "aad"), _CASES)
    def test_host_opens_the_wrapped_key(
        self, p11_module_session: Any, wrap_keys: KeyStore, case: AeadCase, aad: bytes
    ) -> None:
        rs = p11_module_session
        _require_listed(rs, case)
        keys = wrap_keys.keys(rs)
        _known_wrapping_value(keys)
        try:
            sealed = wrap_with_any_iv(rs, case, keys.wrapping, keys.ordinary, aad)
        except CkrAssertionError as exc:
            _skip_if_not_offered(rs, exc, WRAP, case)
            raise
        _fail_unless_host_opens(keys, case, sealed, aad)

    @pytest.mark.needs_function(UNWRAP)
    @pytest.mark.parametrize(("case", "aad"), _CASES)
    def test_module_opens_a_key_wrapped_by_the_host(
        self, p11_module_session: Any, wrap_keys: KeyStore, case: AeadCase, aad: bytes
    ) -> None:
        rs = p11_module_session
        _require_listed(rs, case)
        keys = wrap_keys.keys(rs)
        sealed = _host_wrap(case, _known_wrapping_value(keys), keys.host_key, aad)
        readable: dict[int, Any] = {CKA_ENCRYPT: True, CKA_EXTRACTABLE: True, CKA_SENSITIVE: False}
        try:
            key, _ = negotiate_request(
                lambda attrs: unwrap(rs, case, keys.wrapping, sealed, aad, attrs),
                [readable, {CKA_ENCRYPT: True}],
                label=f"{case.name} unwrap",
            )
        except CkrAssertionError as exc:
            _skip_if_not_offered(rs, exc, UNWRAP, case)
            fail_if_called_invalid(
                exc,
                label=f"{case.name}: key wrapped by another implementation",
                holds_valid_key=True,
                mechanism=case.name,
            )
            raise
        try:
            compared = value_or_cipher(rs, key, keys.host_key)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        if compared is None:
            note(
                f"{UNWRAP} opened a key of another implementation, but the module gives neither "
                "its value nor a block encrypted with it, so the value was not compared",
                ComplianceLevel.STANDARD,
            )
        elif compared[0] != compared[1]:
            fail_as(
                "wrong_result",
                kind="crypto",
                label=f"{case.name}: key wrapped by another implementation",
                operation=UNWRAP,
                mechanism=case.name,
                expected=compared[1],
                actual=compared[0],
                summary=f"{UNWRAP} with {case.name} made another key than the one that "
                "another implementation wrapped",
            )

    @pytest.mark.needs_function(UNWRAP)
    @pytest.mark.parametrize("case", [GCM, CCM], ids=["AES_GCM", "AES_CCM"])
    def test_wrong_tag_is_refused(
        self, p11_module_session: Any, wrap_keys: KeyStore, case: AeadCase
    ) -> None:
        """The same bytes with the right tag open first. The refused call leaves no key."""
        rs = p11_module_session
        _require_listed(rs, case)
        keys = wrap_keys.keys(rs)
        sealed = _to_open(rs, keys, case)
        destroy_quietly(rs.raw, rs.sh, _open(rs, keys.wrapping, case, sealed, {}))
        forged = sealed._replace(tag=sealed.tag[:-1] + bytes([sealed.tag[-1] ^ 1]))
        label, name = f"{UNWRAP} with a wrong {case.name} tag", new_label()
        rv = _unwrap_rv(rs, case, keys.wrapping, forged, {CKA_LABEL: name})
        if rv != CKR_OK and (left := made_with_label(rs, name)):
            fail_if_it_happened(
                rv, function=UNWRAP, label=label, happened=lambda: left, kind="lifecycle"
            )
        classify_refusal(
            rv,
            UNWRAP_INTEGRITY_RVS,
            label=label,
            kind="crypto",
            operation=UNWRAP,
            mechanism=case.name,
        )


def _to_open(rs: Any, keys: WrapKeys, case: AeadCase) -> Sealed:
    """A valid wrapped key, from the host if the value of the wrapping key is known."""
    if keys.wrapping_value is not None:
        return _host_wrap(case, keys.wrapping_value, keys.host_key, b"")
    try:
        return _ordinary_wrap(rs, keys, case)
    except CkrAssertionError as exc:
        _skip_if_not_offered(rs, exc, WRAP, case)
        raise


def _open(rs: Any, wrapping: int, case: AeadCase, sealed: Sealed, attrs: Mapping[int, Any]) -> int:
    """Unwrap a valid key."""
    try:
        return unwrap(rs, case, wrapping, sealed, b"", attrs)
    except CkrAssertionError as exc:
        _skip_if_not_offered(rs, exc, UNWRAP, case)
        fail_if_called_invalid(
            exc, label=f"{case.name}: valid wrapped key", holds_valid_key=True, mechanism=case.name
        )
        raise


def _unwrap_rv(
    rs: Any, case: AeadCase, wrapping: int, sealed: Sealed, attrs: Mapping[int, Any] | None = None
) -> int:
    try:
        key = unwrap(rs, case, wrapping, sealed, b"", attrs or {})
    except CkrAssertionError as exc:
        return int(exc.rv)
    destroy_quietly(rs.raw, rs.sh, key)
    return int(CKR_OK)


class TestRequestedAttributes:
    @pytest.mark.needs_function(WRAP)
    def test_fixed_bits_are_in_the_generated_iv(
        self, p11_module_session: Any, wrap_keys: KeyStore
    ) -> None:
        """Section 6.13.3: "the entire IV, including the fixed portion, is returned in pIV"."""
        rs = p11_module_session
        keys = wrap_keys.keys(rs)
        case = _working_case(rs, keys)
        try:
            sealed = wrap(
                rs,
                case,
                keys.wrapping,
                keys.ordinary,
                iv=PATTERN,
                generator=CKG_GENERATE,
                fixed=_FIXED_BITS,
            )
        except CkrAssertionError as exc:
            if exc.rv in OTHER_PARAMETERS:  # "Modules may also reject" too many of them
                pytest.skip(f"the module generates no IV with {_FIXED_BITS} fixed bits")
            raise
        fixed = _FIXED_BITS // 8
        if sealed.iv[:fixed] != PATTERN[:fixed]:
            fail_as(
                "wrong_result",
                kind="crypto",
                label=f"{case.name}: fixed bits of a generated IV",
                operation=WRAP,
                mechanism=case.name,
                expected=PATTERN[:fixed],
                actual=sealed.iv[:fixed],
                summary=f"{WRAP} did not keep the {_FIXED_BITS} fixed bits of the IV: "
                f"{case.iv_field} starts with {sealed.iv[:fixed].hex()}, "
                f"but {PATTERN[:fixed].hex()} was asked for",
            )
        if keys.wrapping_value is not None:
            _fail_unless_host_opens(keys, case, sealed, b"")

    @pytest.mark.needs_function(UNWRAP)
    def test_unwrapped_key_has_the_attributes_of_the_template(
        self, p11_module_session: Any, wrap_keys: KeyStore
    ) -> None:
        """Section 5.18.7: a call that cannot support the precise template fails."""
        rs = p11_module_session
        keys = wrap_keys.keys(rs)
        case = GCM if _listed(rs, GCM) else CCM
        _require_listed(rs, case)
        key = _open(rs, keys.wrapping, case, _to_open(rs, keys, case), _ASKED)
        try:
            told = read_attributes(rs.raw, rs.sh, key, list(_ASKED))
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        records = []
        for attribute, asked in _ASKED.items():
            value = attr_or_record(
                told, attribute, label="unwrapped key", mechanism=case.name, inherit_mechanism=False
            )
            if value is MISSING_ATTRIBUTE:
                continue
            if isinstance(asked, bool):
                fail_if_other(value, attribute, asked, UNWRAP)
            elif value != asked:
                records.append(_other_attribute(attribute, asked, value))
        raise_strongest(records)

    @pytest.mark.needs_function(UNWRAP)
    def test_template_with_another_value(
        self, p11_module_session: Any, wrap_keys: KeyStore
    ) -> None:
        """The value of the new key is the wrapped one, so the template must not have CKA_VALUE."""
        rs = p11_module_session
        keys = wrap_keys.keys(rs)
        case = GCM if _listed(rs, GCM) else CCM
        _require_listed(rs, case)
        sealed = _to_open(rs, keys, case)
        uses: dict[int, Any] = {CKA_ENCRYPT: True}
        destroy_quietly(rs.raw, rs.sh, _open(rs, keys.wrapping, case, sealed, uses))
        other = bytes(each ^ 0xFF for each in keys.host_key)

        def make(label: bytes) -> tuple[int]:
            attrs = {**uses, CKA_LABEL: label, CKA_VALUE: other}
            return (unwrap(rs, case, keys.wrapping, sealed, b"", attrs),)

        judge_given_material(rs, UNWRAP, CKA_VALUE, make, lambda key: is_this_key(rs, key, other))


def _other_attribute(attribute: int, asked: Any, told: Any) -> Classification:
    name = ATTR_NAMES[int(attribute)]
    return record_as(
        "wrong_result",
        kind="metadata",
        label=f"{UNWRAP}: {name} as asked for",
        operation=UNWRAP,
        inherit_mechanism=False,
        expected=repr(asked),
        actual=repr(told),
        summary=f"{UNWRAP} returned CKR_OK and made an object with {name}={told!r}, "
        f"although {asked!r} was asked for",
    )


def _wrap_into(rs: Any, keys: WrapKeys, params: PackedMechanism, out: Any, size: Any) -> int:
    """One call of C_WrapKeyAuthenticated with a buffer and a size of the caller."""
    return int(
        rs.raw.C_WrapKeyAuthenticated(
            rs.sh,
            params.byref(),
            keys.wrapping,
            keys.ordinary,
            None,
            0,
            out,
            ctypes.byref(size),
        )
    )


def _wrap_rv(rs: Any, keys: WrapKeys, case: AeadCase, wrapping: int, key: int) -> int:
    """Wrap as the ordinary key was wrapped; only the keys are different."""
    try:
        wrap_with_any_iv(rs, case, wrapping, key)
    except CkrAssertionError as exc:
        return int(exc.rv)
    return int(CKR_OK)


def _must_stay(
    rs: Any,
    wrap_keys: KeyStore,
    attribute: int,
    value: bool,
    protection: str,
    expected: tuple[int, ...],
) -> None:
    """A key that was made with ``attribute`` must not leave the token."""
    keys = wrap_keys.keys(rs)
    case = _working_case(rs, keys)
    attrs = {CKA_TOKEN: False, CKA_EXTRACTABLE: True, attribute: value}
    purpose = f"key with {protection}"
    try:
        key = gen_aes_key_or_xfail(rs, 128, attrs=attrs, purpose=purpose)
    except CkrAssertionError as exc:
        if exc.rv == CKR_ATTRIBUTE_TYPE_INVALID:
            pytest.skip(f"the module makes no {purpose}")
        raise
    label = f"{WRAP} of a {purpose}"
    try:
        rv = _wrap_rv(rs, keys, case, keys.wrapping, key)
        if rv == CKR_OK:
            fail_if_made_differently(rs, key, attribute, value, "C_GenerateKey")
            fail_as(
                "self_contradiction",
                kind="policy",
                label=label,
                operation=WRAP,
                mechanism=case.name,
                expected=expected,
                actual=CKR_OK,
                summary=f"{WRAP} wrapped a {purpose}: a protected key leaves the token",
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    classify_refusal(rv, expected, label=label, kind="policy", operation=WRAP, mechanism=case.name)


@pytest.mark.security
class TestRulesForTheKeys:
    @pytest.mark.needs_function(WRAP)
    def test_key_that_is_not_extractable_stays(
        self, p11_module_session: Any, wrap_keys: KeyStore
    ) -> None:
        _must_stay(
            p11_module_session,
            wrap_keys,
            CKA_EXTRACTABLE,
            False,
            "CKA_EXTRACTABLE=FALSE",
            (CKR_KEY_UNEXTRACTABLE, CKR_KEY_NOT_WRAPPABLE, CKR_ACTION_PROHIBITED),
        )

    @pytest.mark.needs_function(WRAP)
    def test_key_for_trusted_wrapping_keys_stays(
        self, p11_module_session: Any, wrap_keys: KeyStore
    ) -> None:
        """The wrapping key was made by the user, so it is not trusted."""
        _must_stay(
            p11_module_session,
            wrap_keys,
            CKA_WRAP_WITH_TRUSTED,
            True,
            "CKA_WRAP_WITH_TRUSTED=TRUE",
            (CKR_KEY_NOT_WRAPPABLE, CKR_ACTION_PROHIBITED),
        )

    @pytest.mark.needs_function(WRAP)
    def test_wrapping_key_without_permission_to_wrap(
        self, p11_module_session: Any, wrap_keys: KeyStore
    ) -> None:
        rs = p11_module_session
        keys = wrap_keys.keys(rs)
        case = _working_case(rs, keys)
        attrs = {CKA_TOKEN: False, CKA_WRAP: False, CKA_UNWRAP: True}
        wrapping = gen_aes_key_or_xfail(rs, 256, attrs=attrs, purpose="key without CKA_WRAP")
        try:
            rv = _wrap_rv(rs, keys, case, wrapping, keys.ordinary)
            if rv == CKR_OK:
                fail_if_made_differently(rs, wrapping, CKA_WRAP, False, "C_GenerateKey")
        finally:
            destroy_quietly(rs.raw, rs.sh, wrapping)
        _judge_permission(rv, WRAP, "CKA_WRAP", case)

    @pytest.mark.needs_function(UNWRAP)
    def test_wrapping_key_without_permission_to_unwrap(
        self, p11_module_session: Any, wrap_keys: KeyStore
    ) -> None:
        """It opens what the same key wrapped, and an ordinary key opens its own."""
        rs = p11_module_session
        keys = wrap_keys.keys(rs)
        case = _working_case(rs, keys)
        works = _open(rs, keys.wrapping, case, _ordinary_wrap(rs, keys, case), {})
        destroy_quietly(rs.raw, rs.sh, works)
        attrs = {CKA_TOKEN: False, CKA_WRAP: True, CKA_UNWRAP: False}
        wrapping = gen_aes_key_or_xfail(rs, 256, attrs=attrs, purpose="key without CKA_UNWRAP")
        try:
            sealed = wrap_with_any_iv(rs, case, wrapping, keys.ordinary)
            rv = _unwrap_rv(rs, case, wrapping, sealed)
            if rv == CKR_OK:
                fail_if_made_differently(rs, wrapping, CKA_UNWRAP, False, "C_GenerateKey")
        finally:
            destroy_quietly(rs.raw, rs.sh, wrapping)
        _judge_permission(rv, UNWRAP, "CKA_UNWRAP", case)


#: The lists of 5.18.6 and 5.18.7 have all these for a template that the wrapped key cannot fit.
_CANNOT_FIT = (
    CKR_TEMPLATE_INCONSISTENT,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
_GUARD = 64


@pytest.mark.negative
class TestWrongRequests:
    """A handle of no key, a small buffer and a wrong length. A right request goes first."""

    def _key(self, rs: Any) -> int:
        """A key that may wrap and be wrapped, so after its end only the handle is wrong."""
        attrs = {CKA_TOKEN: False, CKA_WRAP: True, CKA_UNWRAP: True, CKA_EXTRACTABLE: True}
        return gen_aes_key_or_xfail(rs, 256, attrs=attrs, purpose="key to destroy")

    def _destroy(self, rs: Any, key: int) -> int:
        expect_rv(rs.raw.C_DestroyObject(rs.sh, key), CKR_OK, operation="C_DestroyObject")
        return key

    def _judge_handle(self, rv: int, function: str, expected: int, what: str, name: str) -> None:
        classify_negative_rv(
            rv,
            (expected,),
            label=f"{function} with the handle of a destroyed {what}",
            kind="lifecycle",
            operation=function,
            mechanism=name,
        )

    @pytest.mark.needs_function(WRAP)
    def test_wrapping_key_that_is_gone(self, p11_module_session: Any, wrap_keys: KeyStore) -> None:
        rs, keys = p11_module_session, wrap_keys.keys(p11_module_session)
        case = _working_case(rs, keys)
        rv = _wrap_rv(rs, keys, case, self._destroy(rs, self._key(rs)), keys.ordinary)
        expected = int(CKR_WRAPPING_KEY_HANDLE_INVALID)
        self._judge_handle(rv, WRAP, expected, "wrapping key", case.name)

    @pytest.mark.needs_function(WRAP)
    def test_key_to_wrap_that_is_gone(self, p11_module_session: Any, wrap_keys: KeyStore) -> None:
        rs, keys = p11_module_session, wrap_keys.keys(p11_module_session)
        case = _working_case(rs, keys)
        rv = _wrap_rv(rs, keys, case, keys.wrapping, self._destroy(rs, self._key(rs)))
        self._judge_handle(rv, WRAP, int(CKR_KEY_HANDLE_INVALID), "key to wrap", case.name)

    @pytest.mark.needs_function(UNWRAP)
    def test_unwrapping_key_that_is_gone(
        self, p11_module_session: Any, wrap_keys: KeyStore
    ) -> None:
        rs, keys = p11_module_session, wrap_keys.keys(p11_module_session)
        case = _working_case(rs, keys)
        key = self._key(rs)
        try:
            sealed = wrap_with_any_iv(rs, case, key, keys.ordinary)
            opened = _open(rs, key, case, sealed, {})  # with this handle it works
            destroy_quietly(rs.raw, rs.sh, opened)
        finally:
            self._destroy(rs, key)
        rv = _unwrap_rv(rs, case, key, sealed)
        expected = int(CKR_UNWRAPPING_KEY_HANDLE_INVALID)
        self._judge_handle(rv, UNWRAP, expected, "unwrapping key", case.name)

    @pytest.mark.needs_function(WRAP)
    def test_small_buffer_and_then_a_right_one(
        self, p11_module_session: Any, wrap_keys: KeyStore
    ) -> None:
        """Section 5.2: CKR_BUFFER_TOO_SMALL and a size that is enough. The next call works."""
        rs, keys = p11_module_session, wrap_keys.keys(p11_module_session)
        case = _working_case(rs, keys)
        needed = len(_ordinary_wrap(rs, keys, case).wrapped)
        label = f"{WRAP} with a buffer of {needed - 1} bytes for {needed}"
        # The buffer is larger than the module is told, so that a fault does no harm here.
        filled = bytes([0xA5]) * (needed + _GUARD)
        for generator in (CKG_NO_GENERATE, CKG_GENERATE):
            params, out = message_params(case, new_iv(), generator=generator), to_ubyte_buf(filled)
            size = CK_ULONG(needed - 1)
            rv = _wrap_into(rs, keys, params, out, size)
            if rv not in OTHER_PARAMETERS:
                break
        classify_negative_rv(
            rv, (CKR_BUFFER_TOO_SMALL,), label=label, operation=WRAP, mechanism=case.name
        )
        past = bytes(out)[needed - 1 :] != filled[needed - 1 :]
        if past or size.value < needed:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=label,
                operation=WRAP,
                mechanism=case.name,
                expected=f"a size of at least {needed}",
                actual=f"the size {size.value}",
                summary=f"{label} answered CKR_BUFFER_TOO_SMALL "
                + ("but wrote past the buffer" if past else f"and the size {size.value}"),
            )
        size.value = min(size.value, len(out))
        again = _wrap_into(rs, keys, params, out, size)
        expect_rv(again, CKR_OK, operation=WRAP, context="the same call with enough room")
        sealed = Sealed(
            params.buffer_bytes(case.iv_buffer),
            output_bytes(WRAP, out, size.value),
            params.buffer_bytes(case.tag_buffer),
        )
        if keys.wrapping_value is not None:
            _fail_unless_host_opens(keys, case, sealed, b"")

    @pytest.mark.needs_function(UNWRAP)
    def test_template_with_another_length(
        self, p11_module_session: Any, wrap_keys: KeyStore
    ) -> None:
        """Section 5.18.7: without support for the precise template the call makes no key."""
        rs, keys = p11_module_session, wrap_keys.keys(p11_module_session)
        case = GCM if _listed(rs, GCM) else CCM
        _require_listed(rs, case)
        sealed = _to_open(rs, keys, case)
        destroy_quietly(rs.raw, rs.sh, _open(rs, keys.wrapping, case, sealed, {}))
        size = len(sealed.wrapped)
        other = 32 if size == 16 else 16
        classify_refusal(
            _unwrap_rv(rs, case, keys.wrapping, sealed, {CKA_VALUE_LEN: other}),
            _CANNOT_FIT,
            label=f"{UNWRAP} of a key of {size} bytes with CKA_VALUE_LEN {other}",
            kind="metadata",
            operation=UNWRAP,
            mechanism=case.name,
        )


def _judge_permission(rv: int, function: str, permission: str, case: AeadCase) -> None:
    classify_refusal(
        rv,
        not_permitted_rvs(function),
        label=f"{function} with {permission}=FALSE",
        kind="policy",
        operation=function,
        mechanism=case.name,
    )
