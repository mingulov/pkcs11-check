"""The tests of authenticated wrapping find each fault, and leave a correct module alone."""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Callable, Generator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CK_CCM_MESSAGE_PARAMS,
    CK_GCM_MESSAGE_PARAMS,
    CK_ULONG,
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_SENSITIVE,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKA_WRAP_WITH_TRUSTED,
    CKG_NO_GENERATE,
    CKM_AES_GCM,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_UNEXTRACTABLE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
)
from pkcs11_check.testcases import test_authenticated_wrap_rules as rules
from pkcs11_check.testcases._generated_iv import CCM, GCM
from pkcs11_check.testcases._usable_sizes import reset_usable_sizes
from tests._fake_token import FakeToken, decode_template
from tests._skip_assert import assert_skips

_TRUE, _FALSE = b"\x01", b"\x00"
_NOT_SUPPORTED = {"no_function": CKR_FUNCTION_NOT_SUPPORTED, "no_wrap": CKR_MECHANISM_INVALID}


@pytest.fixture(autouse=True)
def _clear_classifications() -> Generator[None, None, None]:
    C.clear()
    yield
    C.clear()


class _WrapToken(FakeToken):
    """AES-GCM and AES-CCM with the two authenticated functions of PKCS#11 v3.2."""

    was_small = False

    def __init__(self, *bugs: str, **more: Any) -> None:
        super().__init__(*bugs, **more)
        self.gone: dict[int, dict[Any, bytes]] = {}

    def has_mechanism_flag(self, mechanism: str | int, flag: int) -> bool:
        return "no_flags" not in self.bugs and super().has_mechanism_flag(mechanism, flag)

    def _has_no_such_key(self, length: int) -> bool:
        """Whether the module has AES keys of one size, and this is another one."""
        sizes = [int(bug.removeprefix("only_aes_")) for bug in self.bugs if "only_aes_" in bug]
        return sizes != [] and length * 8 not in sizes

    def C_CreateObject(self, sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        if "no_import" in self.bugs:
            return int(CKR_TEMPLATE_INCONSISTENT)
        value = dict(decode_template(tmpl, count)).get(int(CKA_VALUE), b"")
        if self._has_no_such_key(len(value)):
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        return super().C_CreateObject(sh, tmpl, count, out)

    def C_GenerateKey(  # noqa: N802
        self, sh: int, mech: Any, tmpl: Any, count: int, out: Any
    ) -> int:
        attrs = dict(decode_template(tmpl, count))
        if "only_sensitive" in self.bugs and attrs.get(int(CKA_SENSITIVE)) == _FALSE:
            return int(CKR_TEMPLATE_INCONSISTENT)
        if "no_trusted" in self.bugs and int(CKA_WRAP_WITH_TRUSTED) in attrs:
            return int(CKR_ATTRIBUTE_TYPE_INVALID)
        if self._has_no_such_key(int.from_bytes(attrs[int(CKA_VALUE_LEN)], sys.byteorder)):
            return int(CKR_KEY_SIZE_RANGE)
        rv = super().C_GenerateKey(sh, mech, tmpl, count, out)
        made = self.objects[out._obj.value]
        made[int(CKA_VALUE)] = bytes([out._obj.value]) * made[int(CKA_VALUE_LEN)][0]
        if "only_sensitive" in self.bugs:
            made[int(CKA_SENSITIVE)] = _TRUE
        if "makes_extractable" in self.bugs:
            made[int(CKA_EXTRACTABLE)] = _TRUE
        return rv

    def C_DestroyObject(self, sh: int, handle: int) -> int:  # noqa: N802
        if "knows_gone_keys" in self.bugs and handle in self.objects:
            self.gone[handle] = self.objects[handle]
        return super().C_DestroyObject(sh, handle)

    def _key(self, handle: int) -> dict[Any, bytes] | None:
        return self.objects.get(handle) or self.gone.get(handle)

    def _operate(self, mech: Any, wrapping: int, usage: int) -> tuple[int, Any, Any, str, str]:
        """The return value, the cipher, the parameters, and the names of its IV and tag."""
        gcm = mech._obj.mechanism == CKM_AES_GCM
        kind = CK_GCM_MESSAGE_PARAMS if gcm else CK_CCM_MESSAGE_PARAMS
        params = ctypes.cast(mech._obj.pParameter, ctypes.POINTER(kind)).contents
        for bug, code in _NOT_SUPPORTED.items():
            if bug in self.bugs:
                return int(code), None, None, "", ""
        attrs = self._key(wrapping)
        if attrs is None:
            wraps = usage == CKA_WRAP
            unknown = (
                CKR_WRAPPING_KEY_HANDLE_INVALID if wraps else CKR_UNWRAPPING_KEY_HANDLE_INVALID
            )
            return int(unknown), None, None, "", ""
        ignored = "ignores_wrap" if usage == CKA_WRAP else "ignores_unwrap"
        if attrs.get(int(usage)) != _TRUE and ignored not in self.bugs:
            other = "other_code" in self.bugs
            code = CKR_MECHANISM_PARAM_INVALID if other else CKR_KEY_FUNCTION_NOT_PERMITTED
            return int(code), None, None, "", ""
        value = attrs[int(CKA_VALUE)]
        if gcm:
            return int(CKR_OK), AESGCM(value), params, "pIv", "pTag"
        assert params.ulDataLen == 0
        return int(CKR_OK), AESCCM(value, tag_length=16), params, "pNonce", "pMAC"

    def _used(self, iv: bytes, aad: bytes) -> tuple[bytes, bytes]:
        if "changes_iv" in self.bugs:
            iv = bytes([iv[0] ^ 1]) + iv[1:]
        return iv, b"" if "ignores_aad" in self.bugs else aad

    def C_WrapKeyAuthenticated(  # noqa: N802
        self, _sh: int, mech: Any, wrapping: int, key: int, aad: Any, aad_len: int, *output: Any
    ) -> int:
        rv, cipher, params, iv_name, tag_name = self._operate(mech, wrapping, CKA_WRAP)
        if rv != CKR_OK:
            return rv
        target = self._key(key)
        if target is None:
            return int(CKR_KEY_HANDLE_INVALID)
        if target[int(CKA_EXTRACTABLE)] == _FALSE and "gives_unextractable" not in self.bugs:
            return int(CKR_KEY_UNEXTRACTABLE)
        trusted_only = target.get(int(CKA_WRAP_WITH_TRUSTED)) == _TRUE
        if trusted_only and "ignores_trusted" not in self.bugs:
            return int(CKR_KEY_NOT_WRAPPABLE)
        gcm = iv_name == "pIv"
        generator = params.ivGenerator if gcm else params.nonceGenerator
        fixed = (params.ulIvFixedBits if gcm else params.ulNonceFixedBits) // 8
        address = ctypes.cast(getattr(params, iv_name), ctypes.c_void_p).value
        assert address is not None
        iv = ctypes.string_at(address, 12)
        if generator == CKG_NO_GENERATE and "only_generated_iv" in self.bugs:
            return int(CKR_MECHANISM_PARAM_INVALID)
        if fixed and "no_fixed_bits" in self.bugs:
            return int(CKR_MECHANISM_PARAM_INVALID)
        if generator != CKG_NO_GENERATE:
            kept = b"" if "loses_fixed_bits" in self.bugs else iv[:fixed]
            iv = kept + bytes(range(0x70, 0x70 + 12 - len(kept)))
        used_iv, used_aad = self._used(iv, ctypes.string_at(aad, aad_len) if aad_len else b"")
        sealed = cipher.encrypt(used_iv, target[int(CKA_VALUE)], used_aad)
        out, out_len = output
        room = out_len._obj.value if out else len(sealed)
        if room < len(sealed) - 16 and "takes_a_small_buffer" not in self.bugs:
            if "writes_past_the_buffer" in self.bugs:
                ctypes.memmove(out, sealed[:-16], len(sealed) - 16)
            self.was_small = True
            out_len._obj.value = room if "tells_no_size" in self.bugs else len(sealed) - 16
            return int(CKR_BUFFER_TOO_SMALL)
        if out and self.was_small and "spoils_the_next_call" in self.bugs:
            sealed = bytes(len(sealed))
        if out:
            ctypes.memmove(out, sealed[:-16], len(sealed) - 16)
            ctypes.memmove(address, iv, 12)
            tag = bytes(16) if "forgets_the_tag" in self.bugs else sealed[-16:]
            ctypes.memmove(getattr(params, tag_name), tag, 16)
        out_len._obj.value = len(sealed) - 16
        return int(CKR_OK)

    def C_UnwrapKeyAuthenticated(  # noqa: N802
        self,
        _sh: int,
        mech: Any,
        wrapping: int,
        wrapped: Any,
        length: int,
        tmpl: Any,
        count: int,
        aad: Any,
        aad_len: int,
        out: Any,
    ) -> int:
        rv, cipher, params, iv_name, tag_name = self._operate(mech, wrapping, CKA_UNWRAP)
        if rv != CKR_OK:
            return rv
        attrs = dict(decode_template(tmpl, count))
        if not {int(CKA_CLASS), int(CKA_KEY_TYPE)} <= attrs.keys():
            return int(CKR_TEMPLATE_INCOMPLETE)
        if "only_sensitive" in self.bugs and attrs.get(int(CKA_SENSITIVE)) == _FALSE:
            return int(CKR_TEMPLATE_INCONSISTENT)
        iv, used_aad = self._used(
            ctypes.string_at(getattr(params, iv_name), 12),
            ctypes.string_at(aad, aad_len) if aad_len else b"",
        )
        tag = ctypes.string_at(getattr(params, tag_name), 16)
        try:
            value = cipher.decrypt(iv, bytes(wrapped)[:length] + tag, used_aad)
        except InvalidTag:
            if "leaves_the_key" in self.bugs:
                self._store({**attrs, int(CKA_VALUE): bytes(length)}, ctypes.byref(CK_ULONG()))
            if "accepts_any_tag" not in self.bugs:
                return int(CKR_AEAD_DECRYPT_FAILED)
            value = bytes(length)
        wanted = attrs.pop(int(CKA_VALUE_LEN), None)
        if wanted and wanted[0] != length and "ignores_the_length" not in self.bugs:
            return int(CKR_TEMPLATE_INCONSISTENT)
        if "opens_another_key" in self.bugs:
            value = value[::-1]
        if "ignores_the_template" in self.bugs:
            attrs = {kind: attrs[kind] for kind in (int(CKA_CLASS), int(CKA_KEY_TYPE))}
        if "changes_the_label" in self.bugs and int(CKA_LABEL) in attrs:
            attrs[int(CKA_LABEL)] = b"another label"
        if "only_sensitive" in self.bugs:
            attrs.setdefault(int(CKA_SENSITIVE), _TRUE)
        return self._store({**attrs, int(CKA_VALUE): value}, out)


_other = rules.TestWithAnotherImplementation()
_asked = rules.TestRequestedAttributes()
_keys = rules.TestRulesForTheKeys()
_wrong = rules.TestWrongRequests()

#: Every test of the file, by a short name.
_TESTS: dict[str, Callable[[Any, Any], None]] = {
    "host opens GCM": lambda rs, k: _other.test_host_opens_the_wrapped_key(rs, k, GCM, b""),
    "host opens GCM, aad": lambda rs, k: _other.test_host_opens_the_wrapped_key(rs, k, GCM, b"a"),
    "host opens CCM, aad": lambda rs, k: _other.test_host_opens_the_wrapped_key(rs, k, CCM, b"a"),
    "module opens GCM": lambda rs, k: _other.test_module_opens_a_key_wrapped_by_the_host(
        rs, k, GCM, b""
    ),
    "module opens GCM, aad": lambda rs, k: _other.test_module_opens_a_key_wrapped_by_the_host(
        rs, k, GCM, b"a"
    ),
    "module opens CCM, aad": lambda rs, k: _other.test_module_opens_a_key_wrapped_by_the_host(
        rs, k, CCM, b"a"
    ),
    "wrong GCM tag": lambda rs, k: _other.test_wrong_tag_is_refused(rs, k, GCM),
    "wrong CCM tag": lambda rs, k: _other.test_wrong_tag_is_refused(rs, k, CCM),
    "fixed bits": _asked.test_fixed_bits_are_in_the_generated_iv,
    "template": _asked.test_unwrapped_key_has_the_attributes_of_the_template,
    "not extractable": _keys.test_key_that_is_not_extractable_stays,
    "trusted only": _keys.test_key_for_trusted_wrapping_keys_stays,
    "no CKA_WRAP": _keys.test_wrapping_key_without_permission_to_wrap,
    "no CKA_UNWRAP": _keys.test_wrapping_key_without_permission_to_unwrap,
    "wrapping key gone": _wrong.test_wrapping_key_that_is_gone,
    "key gone": _wrong.test_key_to_wrap_that_is_gone,
    "unwrapping key gone": _wrong.test_unwrapping_key_that_is_gone,
    "small buffer": _wrong.test_small_buffer_and_then_a_right_one,
    "another length": _wrong.test_template_with_another_length,
}
_COMPARED = [name for name in _TESTS if "opens" in name]


def _store() -> Any:
    return rules.KeyStore(SimpleNamespace(reopen_count=0))


def _outcomes(token: _WrapToken) -> dict[str, str]:
    """What each test says that does not pass, with one key store as in a run."""
    found = {}
    store = _store()
    for name, test in _TESTS.items():
        C.clear()
        try:
            test(token, store)
        except pytest.skip.Exception as skipped:
            found[name] = f"skip: {skipped}"
        except pytest.xfail.Exception as refused:  # before its base class
            found[name] = f"xfail: {refused}"
        except pytest.fail.Exception as failed:
            found[name] = f"{C.get_records()[-1].reason}: {failed}"
    return found


@pytest.mark.parametrize(
    "ways",
    [(), ("only_generated_iv",), ("no_import",), ("other_code",)],
    ids=["usual", "only its own IV", "no import", "another code for a missing permission"],
)
def test_correct_module_passes_all(ways: tuple[str, ...]) -> None:
    token = _WrapToken(*ways)
    assert _outcomes(token) == {}
    assert len(token.objects) == 2  # the two keys of the file


_ANOTHER = "another implementation cannot open"


@pytest.mark.parametrize(
    ("fault", "expected"),
    [
        (
            "changes_iv",
            {
                **dict.fromkeys(_COMPARED, "wrong_result: "),
                **dict.fromkeys(("wrong GCM tag", "wrong CCM tag"), "wrong_result: "),
                "fixed bits": f"wrong_result: {_ANOTHER}",
                "template": "wrong_result: ",
                "small buffer": f"wrong_result: {_ANOTHER}",
                "another length": "wrong_result: ",
            },
        ),
        (
            "ignores_aad",
            dict.fromkeys((name for name in _COMPARED if "aad" in name), "wrong_result: "),
        ),
        (
            "forgets_the_tag",
            {
                **dict.fromkeys(
                    (name for name in _COMPARED if name.startswith("host")), "wrong_result: "
                ),
                "fixed bits": f"wrong_result: {_ANOTHER}",
                "no CKA_UNWRAP": "wrong_result: ",
                "unwrapping key gone": "wrong_result: ",
                "small buffer": f"wrong_result: {_ANOTHER}",
            },
        ),
        ("loses_fixed_bits", {"fixed bits": "wrong_result: C_WrapKeyAuthenticated did not keep"}),
        (
            "opens_another_key",
            dict.fromkeys(
                (name for name in _COMPARED if name.startswith("module")),
                "wrong_result: C_UnwrapKeyAuthenticated with",
            ),
        ),
        (
            "accepts_any_tag",
            dict.fromkeys(("wrong GCM tag", "wrong CCM tag"), "accepted_invalid: "),
        ),
        (
            "leaves_the_key",
            dict.fromkeys(
                ("wrong GCM tag", "wrong CCM tag"),
                "self_contradiction: C_UnwrapKeyAuthenticated with a wrong",
            ),
        ),
        ("ignores_the_template", {"template": "self_contradiction: C_UnwrapKeyAuthenticated"}),
        (
            "changes_the_label",
            {"template": "wrong_result: C_UnwrapKeyAuthenticated returned CKR_OK and made an "},
        ),
        ("gives_unextractable", {"not extractable": "self_contradiction: C_WrapKeyAuthenticated"}),
        ("ignores_trusted", {"trusted only": "self_contradiction: C_WrapKeyAuthenticated"}),
        ("ignores_wrap", {"no CKA_WRAP": "accepted_invalid: C_WrapKeyAuthenticated"}),
        ("ignores_unwrap", {"no CKA_UNWRAP": "accepted_invalid: C_UnwrapKeyAuthenticated"}),
        (
            "knows_gone_keys",
            dict.fromkeys(
                ("wrapping key gone", "key gone", "unwrapping key gone"), "accepted_invalid: "
            ),
        ),
        ("takes_a_small_buffer", {"small buffer": "accepted_invalid: C_WrapKeyAuthenticated"}),
        ("tells_no_size", {"small buffer": "self_contradiction: C_WrapKeyAuthenticated"}),
        ("writes_past_the_buffer", {"small buffer": "self_contradiction: C_WrapKeyAuthenticated"}),
        ("spoils_the_next_call", {"small buffer": f"wrong_result: {_ANOTHER}"}),
        ("ignores_the_length", {"another length": "accepted_invalid: C_UnwrapKeyAuthenticated"}),
        ("makes_extractable", {"not extractable": "self_contradiction: C_GenerateKey"}),
    ],
)
def test_each_fault_fails_the_tests_that_it_concerns(fault: str, expected: dict[str, str]) -> None:
    token = _WrapToken(fault)
    found = _outcomes(token)
    assert found.keys() == expected.keys()
    for name, start in expected.items():
        assert found[name].startswith(start), found[name]
    assert len(token.objects) == 2


@pytest.mark.parametrize("bits", [128, 192, 256])
@pytest.mark.parametrize("ways", [(), ("no_import",)], ids=["with import", "without import"])
def test_a_correct_module_with_one_key_size_passes(bits: int, ways: tuple[str, ...]) -> None:
    token = _WrapToken(f"only_aes_{bits}", *ways)
    assert _outcomes(token) == {}
    lengths = {len(made[int(CKA_VALUE)]) for made in token.objects.values()}
    assert lengths == {bits // 8}


@pytest.mark.parametrize("bits", [128, 192, 256])
@pytest.mark.parametrize(
    "fault", ["forgets_the_tag", "ignores_aad", "ignores_wrap", "gives_unextractable"]
)
def test_a_fault_is_found_with_one_key_size_as_with_all(bits: int, fault: str) -> None:
    with_one = _outcomes(_WrapToken(fault, f"only_aes_{bits}"))
    reset_usable_sizes()  # the next one is another module
    assert with_one == _outcomes(_WrapToken(fault))
    assert with_one


def test_protected_key_that_leaves_the_token_is_critical() -> None:
    with pytest.raises(pytest.fail.Exception):
        _TESTS["not extractable"](_WrapToken("gives_unextractable"), _store())
    (record,) = C.get_records()
    assert (record.severity, record.operation) == ("CRITICAL", "C_WrapKeyAuthenticated")


def test_verdict_names_the_part_that_is_wrong() -> None:
    aad = _outcomes(_WrapToken("ignores_aad"))["host opens GCM, aad"]
    assert "the tag does not cover the associated data" in aad
    tag = _outcomes(_WrapToken("forgets_the_tag"))
    assert "the tag in pTag is wrong" in tag["host opens GCM"]
    assert "the tag in pMAC is wrong" in tag["host opens CCM, aad"]


def test_module_without_readable_keys_is_not_compared_but_keeps_the_rules() -> None:
    found = _outcomes(_WrapToken("no_import", "only_sensitive"))
    assert found.keys() == set(_COMPARED)
    assert all("not compared with another implementation" in text for text in found.values())
    found = _outcomes(_WrapToken("no_import", "only_sensitive", "accepts_any_tag"))
    assert found.keys() == {*_COMPARED, "wrong GCM tag", "wrong CCM tag"}


def test_module_with_only_sensitive_unwrapped_keys_is_compared_by_a_block() -> None:
    assert _outcomes(_WrapToken("only_sensitive")) == {}
    found = _outcomes(_WrapToken("only_sensitive", "opens_another_key"))
    assert found.keys() == {name for name in _COMPARED if name.startswith("module")}


@pytest.mark.parametrize(
    ("ways", "tests"),
    [
        (("no_function",), set(_TESTS)),
        (("no_wrap", "no_flags"), set(_TESTS)),
        (("no_fixed_bits",), {"fixed bits"}),
        (("no_trusted",), {"trusted only"}),
        (("no_flags",), {name for name in _TESTS if "CCM" in name}),
    ],
)
def test_what_a_module_need_not_offer_is_skipped(ways: tuple[str, ...], tests: set[str]) -> None:
    found = _outcomes(_WrapToken(*ways))
    assert found.keys() == tests
    assert all(text.startswith("skip: ") for text in found.values()), found


def test_ccm_takes_the_place_of_gcm() -> None:
    token = _WrapToken("gives_unextractable", absent=("AES_GCM",))
    assert _outcomes(token).keys() == {"not extractable", *(n for n in _TESTS if "GCM" in n)}
    C.clear()
    with pytest.raises(pytest.fail.Exception):
        _TESTS["not extractable"](token, _store())
    assert [record.mechanism for record in C.get_records()] == ["CKM_AES_CCM"]


def test_new_session_gets_new_keys() -> None:
    sessions = SimpleNamespace(reopen_count=1)
    store = rules.KeyStore(sessions)
    token = _WrapToken()
    first = store.keys(token)
    assert store.keys(token) is first
    sessions.reopen_count = 2
    assert store.keys(token).wrapping != first.wrapping


def test_no_mechanism_is_a_skip() -> None:
    token = _WrapToken(absent=("AES_GCM", "AES_CCM"))
    assert_skips(_TESTS["not extractable"], token, _store(), match="neither AES-GCM nor AES-CCM")
