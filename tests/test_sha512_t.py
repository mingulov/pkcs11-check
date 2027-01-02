"""SHA-512/t: the calculation of the host, and what faulty and unusual correct modules get."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterator
from ctypes import memmove, sizeof, string_at
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_mech_derive, test_mech_negative
from pkcs11_check.testcases import test_sha512_t as tests
from pkcs11_check.testcases._derivation_refusals import DERIVATIONS
from pkcs11_check.testcases._sha512_t import hmac_sha512_t, sha512_t
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import get_config
from tests._scripted_objects import ObjectStore, parse, session

VALUE = int(ck.CKA_VALUE)
OK = int(ck.CKR_OK)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


# Around the places where the padding needs another block.
@pytest.mark.parametrize("size", [0, 3, 111, 112, 127, 128, 200, 256])
def test_the_host_agrees_with_hashlib(size: int) -> None:
    message = bytes(range(256))[:size]
    for t in (224, 256):
        name = f"sha512_{t}"
        if name not in hashlib.algorithms_available:
            pytest.skip(f"hashlib has no {name}")
        assert sha512_t(t, message) == hashlib.new(name, message).digest()
        assert hmac_sha512_t(t, b"key", message) == hmac.new(b"key", message, name).digest()


def test_the_host_agrees_with_fips_180() -> None:
    """The examples that NIST gives for SHA-512/224 and SHA-512/256 of "abc"."""
    assert sha512_t(224, b"abc").hex() == "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"
    assert sha512_t(256, b"abc").hex() == (
        "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
    )


@pytest.mark.parametrize("t", [0, 12, 384, 512])
def test_the_host_has_no_value_for_another_t(t: int) -> None:
    with pytest.raises(ValueError):
        sha512_t(t, b"")


class _Module(ObjectStore):
    """The three mechanisms with real values. ``fault`` changes one answer."""

    t = 0
    key = b""

    def _start(self, mechanism: Any, key: int = 0) -> int:
        given = mechanism._obj
        self.given = given.ulParameterLen != 0
        if self.given:
            assert given.ulParameterLen == sizeof(ck.CK_ULONG)
            self.t = ck.CK_ULONG.from_address(given.pParameter).value
        else:
            self.t = 256
        self.key = self.objects[key][VALUE] if key else b""
        digest = given.mechanism == ck.CKM_SHA512_T
        if self.fault == "gives t only to the digest" and not digest:
            return int(ck.CKR_MECHANISM_PARAM_INVALID)
        if self.fault == "refuses all":
            return int(ck.CKR_MECHANISM_INVALID)
        if self._allowed() or self._accepts() or self.fault == "refuses late":
            return OK
        return int(ck.CKR_ARGUMENTS_BAD if self.fault == "says arguments" else self.refusal)

    refusal = ck.CKR_MECHANISM_PARAM_INVALID

    def _allowed(self) -> bool:
        return self.given and 0 < self.t < 512 and self.t != 384

    def _accepts(self) -> bool:
        """The one wrong request that the fault lets through."""
        what = f"t = {self.t}" if self.given else "no parameter"
        return self.fault in ("accepts any t", f"accepts {what}")

    def _late(self) -> bool:
        return self.fault == "refuses late" and not self._allowed()

    def _hash(self, message: bytes) -> bytes:
        if self.fault == "only cuts" or not self._allowed():
            return hashlib.sha512(message).digest()[: (self.t + 7) // 8]
        return sha512_t(self.t, message)

    def _give(self, value: bytes, out: Any, length: Any) -> int:
        if out is not None:
            memmove(out, value, len(value))
        length._obj.value = len(value)
        return OK

    def C_DigestInit(self, session: int, mechanism: Any) -> int:  # noqa: N802
        return self._start(mechanism)

    def C_Digest(self, session: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        if self._late():
            return int(self.refusal)
        return self._give(self._hash(string_at(data, size)), out, length)

    def _mac(self, message: bytes) -> bytes:
        if self.fault == "only cuts" or not self._allowed():
            return hmac.new(self.key, message, "sha512").digest()[: (self.t + 7) // 8]
        return hmac_sha512_t(self.t, self.key, message)

    def C_SignInit(self, session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._start(mechanism, key)

    def C_Sign(self, session: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        if self._late():
            return int(self.refusal)
        return self._give(self._mac(string_at(data, size)), out, length)

    def C_VerifyInit(self, session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._start(mechanism, key)

    def C_Verify(self, session: int, data: Any, size: int, mac: Any, length: int) -> int:  # noqa: N802
        if self._late():
            return int(self.refusal)
        right = string_at(mac, length) == self._mac(string_at(data, size))
        if self.fault == "accepts any MAC" or (right and self.fault != "refuses any MAC"):
            return OK
        if self.fault == "vendor code":
            return int(ck.CKR_VENDOR_DEFINED) + 5
        return int(ck.CKR_SIGNATURE_INVALID)

    def C_DeriveKey(  # noqa: N802
        self, session: int, mechanism: Any, base: int, template: Any, count: int, out: Any
    ) -> int:
        rv = self._start(mechanism, base)
        if rv == OK and self._late():
            rv = int(self.refusal)
        if rv != OK:
            return rv
        return self.add(parse(template, count) | {VALUE: self._hash(self.key)}, out, "C_DeriveKey")


def _value(kind: str, fault: str = "", t: int = 160) -> None:
    module = _Module(fault)
    try:
        if kind == "digest":
            tests.TestDigest().test_value(session(module), t, b"abc")
        elif kind == "hmac":
            tests.TestHmac().test_value(session(module), t)
        else:
            tests.TestKeyDerivation().test_value(session(module), t)
    finally:
        assert not module.objects


KINDS = ["digest", "hmac", "derivation"]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("t", [160, 256])
def test_the_right_value_passes(kind: str, t: int) -> None:
    _value(kind, t=t)
    assert not C.get_records()


@pytest.mark.parametrize("kind", KINDS)
def test_a_cut_sha_512_is_a_wrong_value(kind: str) -> None:
    """The likely mistake: the right length, but the initial value of SHA-512."""
    with pytest.raises(pytest.fail.Exception):
        _value(kind, "only cuts")
    (record,) = C.get_records()
    assert (record.reason, record.severity) == ("wrong_result", "CRITICAL")


@pytest.mark.parametrize(
    ("fault", "reason"),
    [("accepts any MAC", "accepted_invalid"), ("refuses any MAC", "wrong_result")],
)
def test_a_wrong_verdict_of_c_verify_fails(fault: str, reason: str) -> None:
    with pytest.raises(pytest.fail.Exception):
        _value("hmac", fault)
    (record,) = C.get_records()
    assert (record.reason, record.kind, record.operation) == (reason, "crypto", "C_Verify")


def test_a_vendor_code_for_a_changed_mac_is_an_expected_failure() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _value("hmac", "vendor code")


@pytest.mark.parametrize("kind", ["hmac", "derivation"])
def test_to_refuse_a_parameter_that_is_not_defined_is_on_record_and_no_failure(kind: str) -> None:
    _value("digest", "gives t only to the digest")
    with pytest.raises(pytest.xfail.Exception, match="does not say how"):
        _value(kind, "gives t only to the digest")


@pytest.mark.parametrize("kind", KINDS)
def test_another_refusal_is_left_to_the_common_rule(kind: str) -> None:
    with pytest.raises(CkrAssertionError) as caught:
        _value(kind, "refuses all")
    assert caught.value.rv == ck.CKR_MECHANISM_INVALID
    assert not C.get_records()


def _not_allowed(fault: str, t: int) -> None:
    tests.TestDigest().test_t_that_is_not_allowed(session(_Module(fault)), t)


@pytest.mark.parametrize("t", tests._NOT_ALLOWED)
@pytest.mark.parametrize("fault", ["", "refuses late", "says arguments"])
def test_a_refusal_of_a_wrong_t_passes(fault: str, t: int) -> None:
    _not_allowed(fault, t)
    assert not C.get_records()


@pytest.mark.parametrize("t", tests._NOT_ALLOWED)
def test_a_digest_with_a_wrong_t_fails(t: int) -> None:
    with pytest.raises(pytest.fail.Exception):
        _not_allowed("accepts any t", t)
    (record,) = C.get_records()
    assert (record.reason, record.operation) == ("accepted_invalid", "C_Digest")


def _negative(kind: str, fault: str, t: int | None) -> None:
    module = _Module(fault)
    try:
        if kind == "derivation":
            tests.TestKeyDerivation().test_t_that_is_not_allowed(session(module), t)
        else:
            assert t is not None
            tests.TestHmac().test_t_that_is_not_allowed(session(module), t, kind)
    finally:
        assert not module.objects


OPERATIONS = {"C_Sign": "C_Sign", "C_Verify": "C_Verify", "derivation": "C_DeriveKey"}
NEGATIVE = [(kind, t) for kind in OPERATIONS for t in tests._NOT_ALLOWED]
NEGATIVE.append(("derivation", None))


@pytest.mark.parametrize(("kind", "t"), NEGATIVE)
@pytest.mark.parametrize("fault", ["", "refuses late", "says arguments"])
def test_a_refusal_of_a_wrong_t_for_a_key_passes(fault: str, kind: str, t: int | None) -> None:
    _negative(kind, fault, t)
    assert not C.get_records()


@pytest.mark.parametrize(("kind", "t"), NEGATIVE)
def test_a_result_with_a_wrong_t_for_a_key_fails(kind: str, t: int | None) -> None:
    with pytest.raises(pytest.fail.Exception):
        _negative(kind, "accepts no parameter" if t is None else f"accepts t = {t}", t)
    (record,) = C.get_records()
    assert (record.reason, record.operation) == ("accepted_invalid", OPERATIONS[kind])


@pytest.mark.parametrize("kind", OPERATIONS)
def test_no_wrong_t_is_judged_where_the_valid_request_is_refused(kind: str) -> None:
    with pytest.raises(pytest.xfail.Exception, match="does not say how"):
        _negative(kind, "gives t only to the digest", 384)
    (record,) = C.get_records()
    assert record.reason == "not_operational"


def _entry() -> MechEntry:
    mechanism = ck.CKM_SHA512_T_KEY_DERIVATION
    return MechEntry(
        mech_id=int(mechanism),
        mech_name="SHA512_T_KEY_DERIVATION",
        flags=int(ck.CKF_DERIVE),
        min_key_size=0,
        max_key_size=0,
        config=get_config(int(mechanism)),
    )


def test_the_generic_tests_do_not_ask_for_a_derivation_without_t() -> None:
    """A module that refuses a request without t gets no verdict there but a skip."""
    module = _Module()
    generic = [
        lambda: test_mech_derive.TestMechDerive().test_derive_produces_key(
            session(module), _entry()
        ),
        lambda: test_mech_negative.TestBadParameters().test_registry_derive_missing_required_param(
            session(module), _entry()
        ),
        lambda: (
            test_mech_negative.TestBadParameters().test_registry_derive_malformed_required_param(
                session(module), _entry()
            )
        ),
    ]
    reasons = []
    for call in generic:
        with pytest.raises(pytest.skip.Exception) as skipped:
            call()
        reasons.append(str(skipped.value))
    assert "needs t" in reasons[0] and "test_sha512_t.py" in reasons[0]
    assert not C.get_records()


def test_the_other_derive_negatives_give_t() -> None:
    """test_mech_negative.py uses this parameter where it tests something else."""
    module = _Module()
    mech = DERIVATIONS[int(ck.CKM_SHA512_T_KEY_DERIVATION)].parameter(
        int(ck.CKM_SHA512_T_KEY_DERIVATION),
        None,  # type: ignore[arg-type]
    )
    assert mech is not None
    module.objects[1] = {VALUE: b"base"}
    assert module._start(mech.byref(), 1) == OK and module.t == 256
