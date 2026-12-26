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
import itertools
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, NamedTuple

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check.classification import Classification, fail_as, raise_strongest, record_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import (
    mech_ccm_message_generated_nonce,
    mech_gcm_message_generated_iv,
)
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    encrypt_single,
    read_attributes,
    unwrap_key_authenticated,
    wrap_key_authenticated,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_WRAP,
    CKA_WRAP_WITH_TRUSTED,
    CKF_UNWRAP,
    CKF_WRAP,
    CKG,
    CKG_GENERATE,
    CKG_NO_GENERATE,
    CKK_AES,
    CKM_AES_ECB,
    CKM_AES_GCM,
    CKO_SECRET_KEY,
    CKR_ACTION_PROHIBITED,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_UNEXTRACTABLE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._asked_attributes import fail_if_made_differently, fail_if_other
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._generated_iv import (
    CCM,
    GCM,
    IV_LEN,
    PATTERN,
    TAG_LEN,
    UNWRAP_INTEGRITY_RVS,
    AeadCase,
    aes_key_with_value,
    key_with_value,
)
from pkcs11_check.testcases._generated_key import readable_key
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases._local_verify import read_value_if_given
from pkcs11_check.testcases._negotiation import negotiate_request
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases._usable_sizes import aes_len
from pkcs11_check.testcases._wrong_refusal import fail_if_it_happened, made_with_label
from pkcs11_check.testcases.conftest import (
    classify_refusal,
    gen_aes_key_or_xfail,
    skip_unless_mechanism_flag,
)

pytestmark = [pytest.mark.v32, pytest.mark.keymgmt, pytest.mark.wrap]

_WRAP = "C_WrapKeyAuthenticated"
_UNWRAP = "C_UnwrapKeyAuthenticated"
_FLAGS = {_WRAP: CKF_WRAP, _UNWRAP: CKF_UNWRAP}
_AAD = b"wrapped by one side, opened by the other"
_HOST_KEY = bytes(range(0x30, 0x50))
_FIXED_BITS = 32
#: What a module answers if it does not take this IV, generator or number of fixed bits.
_OTHER_PARAMETERS = (CKR_ARGUMENTS_BAD, CKR_MECHANISM_PARAM_INVALID)

#: The wrapped bytes say neither the class nor the type of the key, so the caller names both.
_AES_KEY: dict[int, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_AES,
    CKA_TOKEN: False,
}
#: The usage flags differ from each other, so a module that sets all or none of them shows it.
_ASKED: dict[int, Any] = {
    CKA_LABEL: "authenticated unwrap",
    CKA_ID: b"\x51\x52\x53",
    CKA_SENSITIVE: True,
    CKA_EXTRACTABLE: False,
    CKA_ENCRYPT: False,
    CKA_DECRYPT: True,
}

_iv_numbers = itertools.count(1)


class _Sealed(NamedTuple):
    """A wrapped key with what is needed to open it."""

    iv: bytes
    wrapped: bytes
    tag: bytes


@dataclass
class _Keys:
    """The keys that all tests of this file use, and what the module took with them."""

    wrapping: int
    wrapping_value: bytes | None
    ordinary: int
    ordinary_value: bytes | None
    #: A key of the host for the module to open. It has the size of the ordinary key.
    host_key: bytes
    #: By mechanism name: the ordinary key, wrapped without associated data.
    sealed: dict[str, _Sealed] = field(default_factory=dict)


class _KeyStore:
    """Makes the keys once for each session: they end with it."""

    def __init__(self, sessions: Any) -> None:
        self._sessions = sessions
        self._made: tuple[int, _Keys] | None = None

    def keys(self, rs: Any) -> _Keys:
        session = self._sessions.reopen_count
        if self._made is None or self._made[0] != session:
            self._made = (session, _make_keys(rs))
        return self._made[1]


@pytest.fixture(scope="module")
def wrap_keys(_p11_module_session_holder: Any) -> _KeyStore:
    return _KeyStore(_p11_module_session_holder)


def _make_keys(rs: Any) -> _Keys:
    attrs = {CKA_TOKEN: False, CKA_WRAP: True, CKA_UNWRAP: True}
    purpose = "authenticated wrapping key"
    wrapping, wrapping_value = key_with_value(
        rs,
        CKK_AES,
        attrs,
        purpose,
        lambda: gen_aes_key_or_xfail(rs, 256, attrs=attrs, purpose=purpose),
    )
    sensitive = {CKA_TOKEN: False, CKA_EXTRACTABLE: True}
    ordinary, value = aes_key_with_value(
        rs,
        128,
        lambda size: readable_key(rs, key_type=CKK_AES, size=size, attrs={CKA_TOKEN: False}),
        lambda: gen_aes_key_or_xfail(rs, 128, attrs=sensitive, purpose="key to wrap"),
    )
    host_key = _HOST_KEY[: len(value) if value else aes_len(ordinary)]
    return _Keys(wrapping, wrapping_value, ordinary, value, host_key)


def _listed(rs: Any, case: AeadCase) -> bool:
    """AES-CCM only with CKF_WRAP: many tokens have it for data alone."""
    if case is CCM:
        return bool(rs.has_mechanism_flag("AES_CCM", int(CKF_WRAP)))
    return bool(rs.has_mechanism("AES_GCM"))


def _require_listed(rs: Any, case: AeadCase) -> None:
    if not _listed(rs, case):
        pytest.skip(f"{case.name} is not offered for wrapping")


def _new_iv() -> bytes:
    """Never twice, because the wrapping key can be the same one."""
    return next(_iv_numbers).to_bytes(IV_LEN, "big")


def _params(
    case: AeadCase, iv: bytes, *, tag: bytes = b"", generator: CKG = CKG_NO_GENERATE, fixed: int = 0
) -> PackedMechanism:
    """The message parameters with ``iv`` and ``tag`` in the buffers that the module may write."""
    if case.mechanism == CKM_AES_GCM:
        packed = mech_gcm_message_generated_iv(
            case.mechanism,
            iv_len=len(iv),
            iv_fixed_bits=fixed,
            iv_generator=generator,
            tag_bits=TAG_LEN * 8,
        )
    else:
        packed = mech_ccm_message_generated_nonce(
            case.mechanism,
            data_len=0,  # as section 6.13.5 asks for with these two functions
            nonce_len=len(iv),
            nonce_fixed_bits=fixed,
            nonce_generator=generator,
            mac_len=TAG_LEN,
        )
    for name, data in ((case.iv_buffer, iv), (case.tag_buffer, tag)):
        storage, size = packed.buffer_storage(name)
        ctypes.memmove(storage, data, min(size, len(data)))
    return packed


def _wrap(
    rs: Any,
    case: AeadCase,
    wrapping: int,
    key: int,
    aad: bytes = b"",
    *,
    iv: bytes | None = None,
    generator: CKG = CKG_NO_GENERATE,
    fixed: int = 0,
) -> _Sealed:
    params = _params(case, iv or _new_iv(), generator=generator, fixed=fixed)
    wrapped = wrap_key_authenticated(
        rs.raw, rs.sh, wrapping, key, case.mechanism, aad=aad, mech_param=params
    )
    return _Sealed(
        params.buffer_bytes(case.iv_buffer), wrapped, params.buffer_bytes(case.tag_buffer)
    )


def _wrap_with_any_iv(
    rs: Any, case: AeadCase, wrapping: int, key: int, aad: bytes = b""
) -> _Sealed:
    """Wrap with an IV of the caller, or with a generated one if the module wants that."""
    try:
        return _wrap(rs, case, wrapping, key, aad)
    except CkrAssertionError as exc:
        if exc.rv not in _OTHER_PARAMETERS:
            raise
        return _wrap(rs, case, wrapping, key, aad, generator=CKG_GENERATE)


def _unwrap(
    rs: Any, case: AeadCase, wrapping: int, sealed: _Sealed, aad: bytes, attrs: Mapping[int, Any]
) -> int:
    return unwrap_key_authenticated(
        rs.raw,
        rs.sh,
        wrapping,
        sealed.wrapped,
        case.mechanism,
        attrs={**_AES_KEY, **attrs},
        aad=aad,
        mech_param=_params(case, sealed.iv, tag=sealed.tag),
    )


def _skip_if_not_offered(rs: Any, exc: CkrAssertionError, function: str, case: AeadCase) -> None:
    """After a refused valid request: skip if the module never said that it can do this."""
    if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip(f"{function} is not supported by the module")
    if exc.rv == CKR_MECHANISM_INVALID:
        skip_unless_mechanism_flag(rs, int(case.mechanism), int(_FLAGS[function]))


def _ordinary_wrap(rs: Any, keys: _Keys, case: AeadCase) -> _Sealed:
    if case.name not in keys.sealed:
        keys.sealed[case.name] = _wrap_with_any_iv(rs, case, keys.wrapping, keys.ordinary)
    return keys.sealed[case.name]


def _working_case(rs: Any, keys: _Keys) -> AeadCase:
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
    _skip_if_not_offered(rs, refused[0], _WRAP, refused[1])
    raise refused[0]


# --- the host as the other side ---


def _host(case: AeadCase, value: bytes) -> AESGCM | AESCCM:
    return AESGCM(value) if case is GCM else AESCCM(value, tag_length=TAG_LEN)


def _host_wrap(case: AeadCase, wrapping_value: bytes, value: bytes, aad: bytes) -> _Sealed:
    iv = _new_iv()
    output = _host(case, wrapping_value).encrypt(iv, value, aad)
    return _Sealed(iv, output[:-TAG_LEN], output[-TAG_LEN:])


def _known_wrapping_value(keys: _Keys) -> bytes:
    if keys.wrapping_value is None:
        pytest.skip(
            "not compared with another implementation: "
            "the module makes no wrapping key whose value is known"
        )
    return keys.wrapping_value


def _what_is_wrong(
    keys: _Keys, case: AeadCase, wrapping_value: bytes, sealed: _Sealed, aad: bytes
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


def _fail_unless_host_opens(keys: _Keys, case: AeadCase, sealed: _Sealed, aad: bytes) -> None:
    value = _known_wrapping_value(keys)
    wrong = _what_is_wrong(keys, case, value, sealed, aad)
    if wrong is None:
        return
    fail_as(
        "wrong_result",
        kind="crypto",
        label=f"{case.name}: another implementation opens the wrapped key",
        operation=_WRAP,
        mechanism=case.name,
        expected=f"{case.name} of the key",
        actual=wrong,
        summary=f"another implementation cannot open the key that {_WRAP} wrapped with "
        f"{case.name}: {wrong}",
        detail={"iv": sealed.iv.hex(), "tag": sealed.tag.hex(), "aad": aad.hex()},
    )


def _value_or_cipher(rs: Any, key: int, value: bytes) -> tuple[bytes, bytes] | None:
    """What the module and the host have for the same key: its value, else one block with it.

    None if the module gives neither.
    """
    told = read_value_if_given(rs, key, label="unwrapped key", secret=True)
    if told is not None:
        return told, value
    if not rs.has_mechanism("AES_ECB"):
        return None
    try:
        block = encrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, PATTERN + bytes(4))
    except CkrAssertionError as exc:
        if not is_clean_refusal(exc):
            raise
        return None
    context = Cipher(algorithms.AES(value), modes.ECB()).encryptor()  # nosec B305
    return block, context.update(PATTERN + bytes(4))


_CASES = [
    pytest.param(GCM, b"", id="AES_GCM"),
    pytest.param(GCM, _AAD, id="AES_GCM-aad"),
    pytest.param(CCM, _AAD, id="AES_CCM-aad"),
]


class TestWithAnotherImplementation:
    @pytest.mark.needs_function(_WRAP)
    @pytest.mark.parametrize(("case", "aad"), _CASES)
    def test_host_opens_the_wrapped_key(
        self, p11_module_session: Any, wrap_keys: _KeyStore, case: AeadCase, aad: bytes
    ) -> None:
        rs = p11_module_session
        _require_listed(rs, case)
        keys = wrap_keys.keys(rs)
        _known_wrapping_value(keys)
        try:
            sealed = _wrap_with_any_iv(rs, case, keys.wrapping, keys.ordinary, aad)
        except CkrAssertionError as exc:
            _skip_if_not_offered(rs, exc, _WRAP, case)
            raise
        _fail_unless_host_opens(keys, case, sealed, aad)

    @pytest.mark.needs_function(_UNWRAP)
    @pytest.mark.parametrize(("case", "aad"), _CASES)
    def test_module_opens_a_key_wrapped_by_the_host(
        self, p11_module_session: Any, wrap_keys: _KeyStore, case: AeadCase, aad: bytes
    ) -> None:
        rs = p11_module_session
        _require_listed(rs, case)
        keys = wrap_keys.keys(rs)
        sealed = _host_wrap(case, _known_wrapping_value(keys), keys.host_key, aad)
        readable: dict[int, Any] = {CKA_ENCRYPT: True, CKA_EXTRACTABLE: True, CKA_SENSITIVE: False}
        try:
            key, _ = negotiate_request(
                lambda attrs: _unwrap(rs, case, keys.wrapping, sealed, aad, attrs),
                [readable, {CKA_ENCRYPT: True}],
                label=f"{case.name} unwrap",
            )
        except CkrAssertionError as exc:
            _skip_if_not_offered(rs, exc, _UNWRAP, case)
            fail_if_called_invalid(
                exc,
                label=f"{case.name}: key wrapped by another implementation",
                holds_valid_key=True,
                mechanism=case.name,
            )
            raise
        try:
            compared = _value_or_cipher(rs, key, keys.host_key)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        if compared is None:
            note(
                f"{_UNWRAP} opened a key of another implementation, but the module gives neither "
                "its value nor a block encrypted with it, so the value was not compared",
                ComplianceLevel.STANDARD,
            )
        elif compared[0] != compared[1]:
            fail_as(
                "wrong_result",
                kind="crypto",
                label=f"{case.name}: key wrapped by another implementation",
                operation=_UNWRAP,
                mechanism=case.name,
                expected=compared[1],
                actual=compared[0],
                summary=f"{_UNWRAP} with {case.name} made another key than the one that "
                "another implementation wrapped",
            )

    @pytest.mark.needs_function(_UNWRAP)
    @pytest.mark.parametrize("case", [GCM, CCM], ids=["AES_GCM", "AES_CCM"])
    def test_wrong_tag_is_refused(
        self, p11_module_session: Any, wrap_keys: _KeyStore, case: AeadCase
    ) -> None:
        """The same bytes with the right tag open first. The refused call leaves no key."""
        rs = p11_module_session
        _require_listed(rs, case)
        keys = wrap_keys.keys(rs)
        sealed = _to_open(rs, keys, case)
        destroy_quietly(rs.raw, rs.sh, _open(rs, keys, case, sealed, {}))
        forged = sealed._replace(tag=sealed.tag[:-1] + bytes([sealed.tag[-1] ^ 1]))
        label, name = f"{_UNWRAP} with a wrong {case.name} tag", new_label()
        rv = _unwrap_rv(rs, case, keys.wrapping, forged, {CKA_LABEL: name})
        if rv != CKR_OK and (left := made_with_label(rs, name)):
            fail_if_it_happened(
                rv, function=_UNWRAP, label=label, happened=lambda: left, kind="lifecycle"
            )
        classify_refusal(
            rv,
            UNWRAP_INTEGRITY_RVS,
            label=label,
            kind="crypto",
            operation=_UNWRAP,
            mechanism=case.name,
        )


def _to_open(rs: Any, keys: _Keys, case: AeadCase) -> _Sealed:
    """A valid wrapped key, from the host if the value of the wrapping key is known."""
    if keys.wrapping_value is not None:
        return _host_wrap(case, keys.wrapping_value, keys.host_key, b"")
    try:
        return _ordinary_wrap(rs, keys, case)
    except CkrAssertionError as exc:
        _skip_if_not_offered(rs, exc, _WRAP, case)
        raise


def _open(rs: Any, keys: _Keys, case: AeadCase, sealed: _Sealed, attrs: Mapping[int, Any]) -> int:
    """Unwrap a valid key."""
    try:
        return _unwrap(rs, case, keys.wrapping, sealed, b"", attrs)
    except CkrAssertionError as exc:
        _skip_if_not_offered(rs, exc, _UNWRAP, case)
        fail_if_called_invalid(
            exc, label=f"{case.name}: valid wrapped key", holds_valid_key=True, mechanism=case.name
        )
        raise


def _unwrap_rv(
    rs: Any, case: AeadCase, wrapping: int, sealed: _Sealed, attrs: Mapping[int, Any] | None = None
) -> int:
    try:
        key = _unwrap(rs, case, wrapping, sealed, b"", attrs or {})
    except CkrAssertionError as exc:
        return int(exc.rv)
    destroy_quietly(rs.raw, rs.sh, key)
    return int(CKR_OK)


class TestRequestedAttributes:
    @pytest.mark.needs_function(_WRAP)
    def test_fixed_bits_are_in_the_generated_iv(
        self, p11_module_session: Any, wrap_keys: _KeyStore
    ) -> None:
        """Section 6.13.3: "the entire IV, including the fixed portion, is returned in pIV"."""
        rs = p11_module_session
        keys = wrap_keys.keys(rs)
        case = _working_case(rs, keys)
        try:
            sealed = _wrap(
                rs,
                case,
                keys.wrapping,
                keys.ordinary,
                iv=PATTERN,
                generator=CKG_GENERATE,
                fixed=_FIXED_BITS,
            )
        except CkrAssertionError as exc:
            if exc.rv in _OTHER_PARAMETERS:  # "Modules may also reject" too many of them
                pytest.skip(f"the module generates no IV with {_FIXED_BITS} fixed bits")
            raise
        fixed = _FIXED_BITS // 8
        if sealed.iv[:fixed] != PATTERN[:fixed]:
            fail_as(
                "wrong_result",
                kind="crypto",
                label=f"{case.name}: fixed bits of a generated IV",
                operation=_WRAP,
                mechanism=case.name,
                expected=PATTERN[:fixed],
                actual=sealed.iv[:fixed],
                summary=f"{_WRAP} did not keep the {_FIXED_BITS} fixed bits of the IV: "
                f"{case.iv_field} starts with {sealed.iv[:fixed].hex()}, "
                f"but {PATTERN[:fixed].hex()} was asked for",
            )
        if keys.wrapping_value is not None:
            _fail_unless_host_opens(keys, case, sealed, b"")

    @pytest.mark.needs_function(_UNWRAP)
    def test_unwrapped_key_has_the_attributes_of_the_template(
        self, p11_module_session: Any, wrap_keys: _KeyStore
    ) -> None:
        """Section 5.18.7: a call that cannot support the precise template fails."""
        rs = p11_module_session
        keys = wrap_keys.keys(rs)
        case = GCM if _listed(rs, GCM) else CCM
        _require_listed(rs, case)
        key = _open(rs, keys, case, _to_open(rs, keys, case), _ASKED)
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
                fail_if_other(value, attribute, asked, _UNWRAP)
            elif value != asked:
                records.append(_other_attribute(attribute, asked, value))
        raise_strongest(records)


def _other_attribute(attribute: int, asked: Any, told: Any) -> Classification:
    name = ATTR_NAMES[int(attribute)]
    return record_as(
        "wrong_result",
        kind="metadata",
        label=f"{_UNWRAP}: {name} as asked for",
        operation=_UNWRAP,
        inherit_mechanism=False,
        expected=repr(asked),
        actual=repr(told),
        summary=f"{_UNWRAP} returned CKR_OK and made an object with {name}={told!r}, "
        f"although {asked!r} was asked for",
    )


def _wrap_rv(rs: Any, keys: _Keys, case: AeadCase, wrapping: int, key: int) -> int:
    """Wrap as the ordinary key was wrapped; only the keys are different."""
    try:
        _wrap_with_any_iv(rs, case, wrapping, key)
    except CkrAssertionError as exc:
        return int(exc.rv)
    return int(CKR_OK)


def _must_stay(
    rs: Any,
    wrap_keys: _KeyStore,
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
    label = f"{_WRAP} of a {purpose}"
    try:
        rv = _wrap_rv(rs, keys, case, keys.wrapping, key)
        if rv == CKR_OK:
            fail_if_made_differently(rs, key, attribute, value, "C_GenerateKey")
            fail_as(
                "self_contradiction",
                kind="policy",
                label=label,
                operation=_WRAP,
                mechanism=case.name,
                expected=expected,
                actual=CKR_OK,
                summary=f"{_WRAP} wrapped a {purpose}: a protected key leaves the token",
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    classify_refusal(rv, expected, label=label, kind="policy", operation=_WRAP, mechanism=case.name)


@pytest.mark.security
class TestRulesForTheKeys:
    @pytest.mark.needs_function(_WRAP)
    def test_key_that_is_not_extractable_stays(
        self, p11_module_session: Any, wrap_keys: _KeyStore
    ) -> None:
        _must_stay(
            p11_module_session,
            wrap_keys,
            CKA_EXTRACTABLE,
            False,
            "CKA_EXTRACTABLE=FALSE",
            (CKR_KEY_UNEXTRACTABLE, CKR_KEY_NOT_WRAPPABLE, CKR_ACTION_PROHIBITED),
        )

    @pytest.mark.needs_function(_WRAP)
    def test_key_for_trusted_wrapping_keys_stays(
        self, p11_module_session: Any, wrap_keys: _KeyStore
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

    @pytest.mark.needs_function(_WRAP)
    def test_wrapping_key_without_permission_to_wrap(
        self, p11_module_session: Any, wrap_keys: _KeyStore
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
        _judge_permission(rv, _WRAP, "CKA_WRAP", case)

    @pytest.mark.needs_function(_UNWRAP)
    def test_wrapping_key_without_permission_to_unwrap(
        self, p11_module_session: Any, wrap_keys: _KeyStore
    ) -> None:
        """It opens what the same key wrapped, and an ordinary key opens its own."""
        rs = p11_module_session
        keys = wrap_keys.keys(rs)
        case = _working_case(rs, keys)
        destroy_quietly(rs.raw, rs.sh, _open(rs, keys, case, _ordinary_wrap(rs, keys, case), {}))
        attrs = {CKA_TOKEN: False, CKA_WRAP: True, CKA_UNWRAP: False}
        wrapping = gen_aes_key_or_xfail(rs, 256, attrs=attrs, purpose="key without CKA_UNWRAP")
        try:
            sealed = _wrap_with_any_iv(rs, case, wrapping, keys.ordinary)
            rv = _unwrap_rv(rs, case, wrapping, sealed)
            if rv == CKR_OK:
                fail_if_made_differently(rs, wrapping, CKA_UNWRAP, False, "C_GenerateKey")
        finally:
            destroy_quietly(rs.raw, rs.sh, wrapping)
        _judge_permission(rv, _UNWRAP, "CKA_UNWRAP", case)


def _judge_permission(rv: int, function: str, permission: str, case: AeadCase) -> None:
    classify_refusal(
        rv,
        (CKR_KEY_FUNCTION_NOT_PERMITTED,),
        label=f"{function} with {permission}=FALSE",
        kind="policy",
        operation=function,
        mechanism=case.name,
    )
