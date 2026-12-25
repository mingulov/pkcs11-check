"""A module that makes an object with another attribute than the test asked for.

Then the function that made the object is to blame, and not the search, the use of the key or
the read that follows and does what the object says.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any, NamedTuple

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.testcases import test_access_levels as levels
from pkcs11_check.testcases import test_key_usage_policy as usage
from pkcs11_check.testcases import test_mech_message as message
from pkcs11_check.testcases import test_mech_negative as negative
from pkcs11_check.testcases import test_session_state_machine as sessions
from pkcs11_check.testcases.ckr import test_ckr_decrypt, test_ckr_encrypt
from pkcs11_check.testcases.security import test_api_security as api_security
from pkcs11_check.testcases.x509 import test_lifecycle as x509
from tests._fake_token import FakeToken, decode_template

_CONFIG = SimpleNamespace(module="fake", slot=0, pin="1234")
_BYTE = {True: b"\x01", False: b"\x00"}


class _Token(FakeToken):
    """Logged in, with a search. ``instead`` is kept in place of what a template says."""

    def __init__(self, instead: dict[int, bool], *bugs: str) -> None:
        super().__init__(*bugs)
        self.instead = {int(name): _BYTE[value] for name, value in instead.items()}
        self.user = True
        self.reads: Counter[int] = Counter()
        self.found: list[int] = []

    def _store(self, attrs: Any, out: Any) -> int:
        kept = {name: value for name, value in self.instead.items() if name in attrs}
        ignored: dict[Any, bool] = {}
        if "uses_are_not_checked" in self.bugs:
            ignored["unrestricted"] = True
        if "value_is_shown" in self.bugs:
            ignored["leaks"] = True
        return super()._store({**attrs, **kept, **ignored}, out)

    def make_pair(self, _rs: Any, _bits: int, *_args: Any, **asked: Any) -> tuple[int, int]:
        """In place of `gen_rsa_keypair_or_xfail`."""
        made = []
        for part in ("public_attrs", "private_attrs"):
            out = SimpleNamespace(_obj=ck.CK_ULONG())
            attrs = {int(name): _BYTE[value] for name, value in asked[part].items()}
            self._store({**attrs, int(ck.CKA_VALUE): bytes(16)}, out)
            made.append(out._obj.value)
        return made[0], made[1]

    def C_CloseSession(self, _sh: int) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_Login(self, *_args: Any) -> int:  # noqa: N802
        self.user = True
        return int(ck.CKR_OK)

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        self.user = False
        return int(ck.CKR_OK)

    def C_FindObjectsInit(self, _sh: int, tmpl: Any, count: int) -> int:  # noqa: N802
        wanted = dict(decode_template(tmpl, count)).items()
        private = int(ck.CKA_PRIVATE)
        hidden = "search_shows_private" not in self.bugs and not self.user
        self.found = [
            handle
            for handle, its in self.objects.items()
            if wanted <= {k: v for k, v in its.items() if isinstance(v, bytes)}.items()
            and not (hidden and its.get(private) == b"\x01")
            and not ("search_hides_public" in self.bugs and not self.user)
        ]
        return int(ck.CKR_OK)

    def C_FindObjects(self, _sh: int, out: Any, room: int, count: Any) -> int:  # noqa: N802
        batch, self.found = self.found[:room], self.found[room:]
        for place, handle in enumerate(batch):
            out[place] = handle
        count._obj.value = len(batch)
        return int(ck.CKR_OK)

    def C_FindObjectsFinal(self, _sh: int) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_GetAttributeValue(self, sh: int, handle: int, tmpl: Any, count: int) -> int:  # noqa: N802
        self.reads.update({int(tmpl[i].type) for i in range(count) if not tmpl[i].pValue})
        if "attributes_not_told" in self.bugs:
            return int(ck.CKR_FUNCTION_NOT_SUPPORTED)
        if "attributes_fail" in self.bugs:
            return int(ck.CKR_DEVICE_ERROR)
        return super().C_GetAttributeValue(sh, handle, tmpl, count)

    def C_SetAttributeValue(self, _sh: int, handle: int, *_args: Any) -> int:  # noqa: N802
        fixed = self.objects[handle].get(int(ck.CKA_MODIFIABLE)) == b"\x00"
        ignored = "uses_are_not_checked" in self.bugs
        return int(ck.CKR_ATTRIBUTE_READ_ONLY if fixed and not ignored else ck.CKR_OK)

    def C_MessageEncryptInit(self, _sh: int, mech: Any, key: int) -> int:  # noqa: N802
        return self._allows(key, ck.CKA_ENCRYPT, mech._obj.mechanism)

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, mech: Any, base: int, tmpl: Any, count: int, out: Any
    ) -> int:
        rv = self._allows(base, ck.CKA_DERIVE, mech._obj.mechanism)
        return rv or self._store(dict(decode_template(tmpl, count)), out)

    def C_VerifyInit(self, _sh: int, mech: Any, key: int) -> int:  # noqa: N802
        return self._allows(key, ck.CKA_VERIFY, mech._obj.mechanism)


class _Case(NamedTuple):
    test: Callable[..., None]
    attribute: int
    #: The function that is to blame if the object is as asked for.
    other: str | None
    args: tuple[Any, ...] = ()
    maker: str = "C_GenerateKey"
    asked: bool = False
    #: The bug that makes ``other`` wrong.
    bug: str = "uses_are_not_checked"


_NEGATIVE = negative.TestMissingPermission()
_AES, _RSA = usage.TestAESKeyUsagePolicy(), usage.TestRSAKeyUsagePolicy()
_GIVEN = usage.TestGivenKeyUsagePolicy().test_key_only_does_what_its_template_allows
_LOGIN, _LOGOUT = sessions.TestLoginStateTransitions(), sessions.TestLogoutEffects()
_SHARED = sessions.TestConcurrentSessionLogin()
_PUBLIC, _MATRIX = levels.TestPublicSessionVisibility(), levels.TestAccessLevelMatrix()
_ENCRYPT = test_ckr_encrypt.TestEncryptInitErrors().test_key_function_not_permitted
_DECRYPT = test_ckr_decrypt.TestDecryptDataErrors().test_key_function_not_permitted
_MESSAGE = message.TestMessageEncrypt().test_message_encrypt_rejects_decrypt_only_key
_CERTIFICATE = x509.TestCertificateLifecycle().test_cert_modifiability
_PAIR = "C_GenerateKeyPair"
_CASES = [
    _Case(_NEGATIVE.test_encrypt_without_flag, ck.CKA_ENCRYPT, "C_EncryptInit"),
    _Case(_NEGATIVE.test_decrypt_without_flag, ck.CKA_DECRYPT, "C_DecryptInit"),
    _Case(_NEGATIVE.test_sign_without_flag, ck.CKA_SIGN, "C_SignInit"),
    _Case(_NEGATIVE.test_verify_without_flag, ck.CKA_VERIFY, "C_VerifyInit"),
    _Case(_NEGATIVE.test_wrap_without_flag, ck.CKA_WRAP, "C_WrapKey"),
    _Case(_NEGATIVE.test_derive_without_flag, ck.CKA_DERIVE, "C_DeriveKey"),
    _Case(_ENCRYPT, ck.CKA_ENCRYPT, "C_EncryptInit", (False,)),
    _Case(_DECRYPT, ck.CKA_DECRYPT, "C_DecryptInit", (False,)),
    _Case(_AES.test_encrypt_only_key_cannot_decrypt, ck.CKA_DECRYPT, "C_DecryptInit"),
    _Case(_AES.test_decrypt_only_key_cannot_encrypt, ck.CKA_ENCRYPT, "C_EncryptInit"),
    _Case(_AES.test_sign_only_key_cannot_encrypt, ck.CKA_ENCRYPT, "C_EncryptInit"),
    _Case(_GIVEN, ck.CKA_DECRYPT, "C_DecryptInit", ("imported", "encrypt"), "C_CreateObject"),
    _Case(_GIVEN, ck.CKA_ENCRYPT, "C_EncryptInit", ("unwrapped", "decrypt"), "C_UnwrapKey"),
    _Case(_RSA.test_sign_only_rsa_cannot_encrypt, ck.CKA_ENCRYPT, "C_EncryptInit", (), _PAIR),
    _Case(_RSA.test_encrypt_only_rsa_cannot_sign, ck.CKA_SIGN, "C_SignInit", (), _PAIR),
    _Case(_MESSAGE, ck.CKA_ENCRYPT, "C_MessageEncryptInit"),
    _Case(_CERTIFICATE, ck.CKA_MODIFIABLE, None, (b"der", "3.0"), "C_CreateObject"),
]
_CASES += [
    _Case(test, ck.CKA_PRIVATE, None, (_CONFIG,), asked=True, bug="search_shows_private")
    for test in (
        _LOGIN.test_logout_returns_to_public,
        _SHARED.test_logout_affects_all_sessions,
        _LOGOUT.test_private_session_key_invisible_after_logout,
        _PUBLIC.test_public_cannot_see_private_objects,
        _MATRIX.test_token_private_object_invisible_in_public,
        _MATRIX.test_session_private_object_invisible_after_logout,
    )
]
_REMAINS = _Case(
    _LOGOUT.test_public_object_remains_after_logout,
    ck.CKA_PRIVATE,
    "C_FindObjects",
    (_CONFIG,),
    "C_CreateObject",
    bug="search_hides_public",
)
_CASES.append(_REMAINS)
#: Without any attribute they do not get as far as that.
_READ_MORE = (
    _AES.test_decrypt_only_key_cannot_encrypt,
    _RSA.test_sign_only_rsa_cannot_encrypt,
    _RSA.test_encrypt_only_rsa_cannot_sign,
)


def _names(cases: list[_Case]) -> Any:
    ids = [f"{case.test.__name__}-{number}" for number, case in enumerate(cases)]
    return pytest.mark.parametrize("case", cases, ids=ids)


@pytest.fixture(autouse=True)
def _one_kind_of_keys(monkeypatch: pytest.MonkeyPatch) -> Any:
    def make_pair(rs: Any, *args: Any, **kwargs: Any) -> tuple[int, int]:
        pair: tuple[int, int] = rs.make_pair(rs, *args, **kwargs)
        return pair

    monkeypatch.setattr(usage, "gen_rsa_keypair_or_xfail", make_pair)
    flags = {"flags": int(ck.CKF_MESSAGE_ENCRYPT)}
    monkeypatch.setattr("pkcs11_check.raw.recipes.get_mechanism_info", lambda *_args: flags)
    monkeypatch.setattr(x509, "import_cert_object", _store_certificate)
    monkeypatch.setattr(message, "_require_message_functions", lambda *_args: None)
    monkeypatch.setattr(message, "_end_message_operation", lambda *_args: None)
    C.clear()
    yield
    C.clear()


def _store_certificate(raw: _Token, _sh: int, _der: bytes, **more: Any) -> int:
    out = SimpleNamespace(_obj=ck.CK_ULONG())
    attrs = {k: _BYTE[v] for k, v in more["extra_attrs"].items() if isinstance(v, bool)}
    raw._store({int(name): value for name, value in attrs.items()}, out)
    return int(out._obj.value)


def _run(case: _Case, token: _Token) -> C.Classification | str | None:
    """The finding of the test, the text of a plain assertion, or None if it passes."""
    try:
        case.test(token, *case.args)
    except pytest.fail.Exception:
        return C.strongest_record(C.get_records())
    except AssertionError as exc:
        return str(exc)
    return None


@_names(_CASES)
def test_the_function_that_made_the_object_is_blamed(case: _Case) -> None:
    finding = _run(case, _Token({case.attribute: not case.asked}))
    assert isinstance(finding, C.Classification), finding
    assert (finding.outcome, finding.operation) == ("fail", case.maker)
    made = f"{ATTR_NAMES[case.attribute]}={str(not case.asked).upper()}"
    assert made in str(finding.summary)
    # A protection that is lost is worse than one that nobody asked for.
    assert finding.severity == ("MEDIUM" if case is _REMAINS else "CRITICAL")


def _check_the_blame(case: _Case, token: _Token) -> None:
    finding = _run(case, token)
    if case.other is None:
        assert finding is not None
        assert isinstance(finding, str) or finding.operation != case.maker
    else:
        assert isinstance(finding, C.Classification), finding
        assert (finding.outcome, finding.operation) == ("fail", case.other)


@_names(_CASES)
def test_an_object_as_asked_for_leaves_the_blame_where_it_was(case: _Case) -> None:
    _check_the_blame(case, _Token({}, case.bug))


@_names([case for case in _CASES if case.test not in _READ_MORE])
def test_so_does_a_module_that_tells_no_attribute(case: _Case) -> None:
    _check_the_blame(case, _Token({}, case.bug, "attributes_not_told"))


@_names(_CASES)
def test_a_correct_module_is_not_asked(case: _Case) -> None:
    token = _Token({})
    assert _run(case, token) is None
    before_the_logout = 1 if case is _REMAINS else 0
    assert token.reads[int(case.attribute)] == before_the_logout


def test_an_error_of_the_read_before_the_logout_is_not_lost() -> None:
    with pytest.raises(AssertionError, match="CKR_DEVICE_ERROR"):
        _REMAINS.test(_Token({}, "attributes_fail"), *_REMAINS.args)


@pytest.mark.parametrize("kept", [None, ck.CKA_SENSITIVE, ck.CKA_EXTRACTABLE])
def test_a_value_that_can_be_read(kept: int | None) -> None:
    """The key was asked for as sensitive and as not extractable: either protects the value."""
    enforced = api_security.TestKeyUsageRestrictions().test_non_extractable_enforced
    case = _Case(enforced, 0, "C_GetAttributeValue")
    lost = {ck.CKA_SENSITIVE: False, ck.CKA_EXTRACTABLE: True}
    token = _Token({name: value for name, value in lost.items() if name != kept})
    if kept is not None:
        assert _run(case, token) is None
        token.bugs |= {"value_is_shown"}
    finding = _run(case, token)
    assert isinstance(finding, C.Classification)
    blamed = "C_GenerateKey" if kept is None else "C_GetAttributeValue"
    assert (finding.operation, finding.severity) == (blamed, "CRITICAL")
