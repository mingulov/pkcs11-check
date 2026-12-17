"""Offline contracts for omitted vs fixed storage attributes (PKCS #11 §4.4)."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check import compliance
from pkcs11_check.raw.types_std import (
    CK_BBOOL,
    CK_MECHANISM_PTR,
    CK_OBJECT_HANDLE_PTR,
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_KEY_TYPE,
    CKA_LOCAL,
    CKA_MODIFIABLE,
    CKA_MODULUS_BITS,
    CKA_PRIVATE,
    CKA_PUBLIC_EXPONENT,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKR_OK,
)
from pkcs11_check.testcases import test_access_control as access
from pkcs11_check.testcases import test_attribute_defaults as defaults


@pytest.fixture(autouse=True)
def _isolated() -> Iterator[None]:
    C.clear()
    compliance.clear_notes()
    try:
        yield
    finally:
        C.clear()
        compliance.clear_notes()


def _template(items: Any, n: int) -> dict[int, bytes]:
    result: dict[int, bytes] = {}
    for index in range(n):
        item = items[index]
        assert item.type not in result
        assert item.pValue and 0 < item.ulValueLen <= ctypes.sizeof(CK_ULONG)
        result[item.type] = ctypes.string_at(item.pValue, item.ulValueLen)
    assert CKA_PRIVATE not in result
    return result


class _Capture:
    def __init__(self) -> None:
        self.templates: list[dict[int, bytes]] = []
        self.destroyed: list[int] = []

    def generate(self, sh: int, mech: Any, attrs: Any, n: int, out: Any) -> int:
        assert sh == 1 and ctypes.cast(mech, CK_MECHANISM_PTR).contents.mechanism == CKM_AES_KEY_GEN
        self.templates.append(_template(attrs, n))
        ctypes.cast(out, CK_OBJECT_HANDLE_PTR).contents.value = len(self.templates)
        return int(CKR_OK)

    def generate_pair(
        self,
        sh: int,
        mech: Any,
        public: Any,
        n: int,
        private: Any,
        m: int,
        pub_out: Any,
        priv_out: Any,
    ) -> int:
        assert sh == 1
        assert ctypes.cast(mech, CK_MECHANISM_PTR).contents.mechanism == CKM_RSA_PKCS_KEY_PAIR_GEN
        self.templates.extend((_template(public, n), _template(private, m)))
        ctypes.cast(pub_out, CK_OBJECT_HANDLE_PTR).contents.value = 1
        ctypes.cast(priv_out, CK_OBJECT_HANDLE_PTR).contents.value = 2
        return int(CKR_OK)

    def destroy(self, sh: int, handle: int) -> int:
        assert sh == 1
        self.destroyed.append(handle)
        return int(CKR_OK)


@pytest.mark.parametrize("route", ["aes", "rsa", "secret"])
@pytest.mark.parametrize("case", ["true", "false", "missing", "malformed"])
def test_omitted_private_is_metadata(
    monkeypatch: pytest.MonkeyPatch, route: str, case: str, request: pytest.FixtureRequest
) -> None:
    start = len(request.node.user_properties)
    raw = _Capture()
    api = SimpleNamespace(
        C_GenerateKey=raw.generate, C_GenerateKeyPair=raw.generate_pair, C_DestroyObject=raw.destroy
    )
    rs = SimpleNamespace(raw=api, sh=1, has_mechanism=lambda _: True)
    target = 1 if route == "aes" else 2

    def read(_raw: Any, sh: int, handle: int, attrs: list[int]) -> dict[int, Any]:
        assert sh == 1 and handle == target and attrs == [CKA_PRIVATE]
        if case == "missing":
            return {}
        return {CKA_PRIVATE: 0 if case == "malformed" else case == "true"}

    monkeypatch.setattr(defaults, "read_attributes", read)
    monkeypatch.setattr(access, "read_attributes", read)

    def exercise() -> None:
        if route == "secret":
            access.TestPrivateAttribute().test_private_key_default_is_private(rs, request)
            return
        if route == "aes":
            aes = defaults.TestSecretKeyDefaults()
            fixture = aes.aes_key.__wrapped__(aes, rs)
            run = aes.test_private_default
        else:
            rsa = defaults.TestKeyPairDefaults()
            fixture = rsa.rsa_keypair.__wrapped__(rsa, rs)
            run = rsa.test_private_key_private
        context = next(fixture)
        try:
            run(context, request)
        finally:
            with pytest.raises(StopIteration):
                next(fixture)

    if case == "malformed":
        with pytest.raises(pytest.fail.Exception):
            exercise()
        assert [r.reason for r in C.get_records()] == ["wrong_result"]
    else:
        try:
            exercise()
        except (pytest.xfail.Exception, pytest.skip.Exception) as exc:
            pytest.fail(f"unexpected verdict for {case}: {exc}")
        if case == "missing":
            (record,) = C.get_records()
            assert record.operation == "C_GetAttributeValue" and record.outcome == "xfail"
        else:
            assert not C.get_records()
    assert not compliance.get_notes()
    observations = request.node.user_properties[start:]
    if case in {"true", "false"}:
        assert observations == [
            (
                "pkcs11_token_default",
                {
                    "attribute": "CKA_PRIVATE",
                    "object_class": "CKO_PRIVATE_KEY" if route == "rsa" else "CKO_SECRET_KEY",
                    "template": "omitted",
                    "value": case == "true",
                },
            )
        ]
        assert observations[0][1]["value"] is (case == "true")
    else:
        assert not observations
    assert raw.destroyed == list(range(1, target + 1))

    yes = bytes(CK_BBOOL(1))
    common = {
        CKA_VALUE_LEN: bytes(CK_ULONG(16)),
        CKA_KEY_TYPE: bytes(CK_ULONG(CKK_AES)),
        CKA_ENCRYPT: yes,
        CKA_DECRYPT: yes,
    }
    if route == "aes":
        assert raw.templates == [{**common, CKA_TOKEN: bytes(CK_BBOOL(0))}]
    elif route == "secret":
        assert raw.templates == [common, common]  # preflight, then the key under test
    else:
        assert raw.templates == [
            {
                CKA_MODULUS_BITS: bytes(CK_ULONG(2048)),
                CKA_PUBLIC_EXPONENT: bytes.fromhex("010001"),
                CKA_ENCRYPT: yes,
                CKA_VERIFY: yes,
            },
            {CKA_DECRYPT: yes, CKA_SIGN: yes},
        ]


def test_fixed_requested_and_generated_expectations_are_not_token_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = (SimpleNamespace(raw=object(), sh=1), 9)
    attrs = {CKA_MODIFIABLE: False, CKA_TOKEN: True, CKA_LOCAL: False}
    monkeypatch.setattr(defaults, "read_attributes", lambda *_a: attrs)
    tests = defaults.TestSecretKeyDefaults()
    with pytest.raises(AssertionError):
        tests.test_modifiable_default(key)
    with pytest.raises(AssertionError):
        tests.test_token_is_false(key)
    with pytest.raises(pytest.xfail.Exception):
        tests.test_local_is_true(key)
    assert [r.reason for r in C.get_records()] == ["honest_deviation"]
