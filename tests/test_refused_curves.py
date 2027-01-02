"""A refused curve is a skip, and one test judges the code that the module has for it.

PKCS#11 v3.2, section 6.3: no flag can announce a single curve, only the size of the field and
its kind. "If an attempt to create, generate, derive or unwrap an EC key of an unsupported curve is
made, the attempt should fail with the error code CKR_CURVE_NOT_SUPPORTED."
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import attr_bytes
from pkcs11_check.raw.pack_mechanisms import mech_ecdh
from pkcs11_check.testcases import test_ec_curves as curves
from pkcs11_check.testcases._import_negotiation import create_object_negotiated
from pkcs11_check.testcases.wycheproof import test_wycheproof_ecdh as ecdh
from tests.test_sizes_nobody_offered import _judged, _Module, _run, _Session

EC_GEN, ECDSA, ECDH = (
    int(each) for each in (ck.CKM_EC_KEY_PAIR_GEN, ck.CKM_ECDSA, ck.CKM_ECDH1_DERIVE)
)
PUBLIC_OF_PRIVATE = int(ck.CKM_PUB_KEY_FROM_PRIV_KEY)
ED_GEN, X_GEN = int(ck.CKM_EC_EDWARDS_KEY_PAIR_GEN), int(ck.CKM_EC_MONTGOMERY_KEY_PAIR_GEN)
PRIME, BINARY = int(ck.CKF_EC_F_P), int(ck.CKF_EC_F_2M)
VALUE, CURVE, DOMAIN = (
    int(each)
    for each in (
        ck.CKR_ATTRIBUTE_VALUE_INVALID,
        ck.CKR_CURVE_NOT_SUPPORTED,
        ck.CKR_DOMAIN_PARAMS_INVALID,
    )
)
FAILED, GENERAL = int(ck.CKR_FUNCTION_FAILED), int(ck.CKR_GENERAL_ERROR)
DEVICE = int(ck.CKR_DEVICE_ERROR)
#: The ranges of Kryoptic.
SIZES = {EC_GEN: (256, 521), ECDSA: (256, 521), ECDH: (256, 521), PUBLIC_OF_PRIVATE: (0, 0)}


class _Curves(_Module):
    """Refuses each key on a curve with ``code``, and says which fields it has with ``flags``."""

    def __init__(
        self,
        code: int = VALUE,
        sizes: dict[int, tuple[int, int]] | None = None,
        flags: dict[int, int] | None = None,
    ) -> None:
        super().__init__(SIZES if sizes is None else sizes, code)
        self.flags = {EC_GEN: PRIME, ECDSA: PRIME} if flags is None else flags
        self.refuses_objects = self.refuses_keygen = True
        self.takes: tuple[bytes, ...] = ()

    def _refuses(self, template: Any, count: int) -> bool:
        given = [
            ctypes.string_at(each.pValue, each.ulValueLen)
            for each in template[:count]
            if each.type == ck.CKA_EC_PARAMS
        ]
        return given[0] not in self.takes

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        return self._new(self.refuses_objects and self._refuses(tmpl, count), out)

    def C_GenerateKeyPair(self, *args: Any) -> int:  # noqa: N802
        return self._new(self.refuses_keygen and self._refuses(args[2], args[3]), *args[-2:])

    def C_GetMechanismInfo(self, slot: int, mechanism: int, out: Any) -> int:  # noqa: N802
        out._obj.flags = self.flags.get(int(mechanism), 0)
        return super().C_GetMechanismInfo(slot, mechanism, out)

    def C_DeriveKey(self, *_args: Any) -> int:  # noqa: N802
        return self.code


def _import(curve: str) -> Callable[[Any], None]:
    def test(rs: Any) -> None:
        key = {
            ck.CKA_CLASS: int(ck.CKO_PRIVATE_KEY),
            ck.CKA_KEY_TYPE: int(ck.CKK_EC),
            ck.CKA_EC_PARAMS: encode_named_curve_parameters(curve),
            ck.CKA_VALUE: b"\x02",
            ck.CKA_DERIVE: True,
        }
        create_object_negotiated(rs, key, purpose="EC private key")

    return test


def _generate(curve: str, mechanism: int = EC_GEN) -> Callable[[Any], None]:
    def test(rs: Any) -> None:
        of_curve = attr_bytes(ck.CKA_EC_PARAMS, encode_named_curve_parameters(curve))
        recipes.gen_keypair(rs.raw, rs.sh, mechanism, [of_curve], [], {}, {})

    return test


def _derive(curve: str) -> Callable[[Any], None]:
    """The module takes the key and then refuses to work with it."""

    def test(rs: Any) -> None:
        _take_key(curve)(rs)
        peer = mech_ecdh(ck.CKM_ECDH1_DERIVE, kdf=ck.CKD_NULL, public_data=b"\x04" + b"\x01" * 64)
        recipes.derive_key(rs.raw, rs.sh, 11, ck.CKM_ECDH1_DERIVE, attrs={}, mech_param=peer)

    return test


def _take_key(curve: str) -> Callable[[Any], None]:
    def take(rs: Any) -> None:
        rs.module.refuses_objects = False
        recipes.create_object(
            rs.raw,
            rs.sh,
            {
                ck.CKA_CLASS: int(ck.CKO_PRIVATE_KEY),
                ck.CKA_KEY_TYPE: int(ck.CKK_EC),
                ck.CKA_EC_PARAMS: encode_named_curve_parameters(curve),
                ck.CKA_VALUE: b"\x02",
                ck.CKA_DERIVE: True,
            },
        )
        rs.module.refuses_objects = True

    return take


def _session(module: _Curves) -> Any:
    rs: Any = _Session(module)
    rs.module = module
    return rs


def _both(test: Callable[[Any], None], module: _Curves) -> set[str]:
    """The outcomes of ``test``, if nobody judges the refusal and if it does so itself."""
    outcomes = set()
    for each in (test, _judged(test)):
        rv.ever_accepted.clear()
        C.clear()
        outcomes.add(_run(each, _session(module))[0])
    return outcomes


@pytest.mark.parametrize(
    ("ask", "code"),
    [(ask, code) for ask in (_import, _generate) for code in (VALUE, CURVE, DOMAIN)]
    + [(_derive, code) for code in (CURVE, DOMAIN)],
)
@pytest.mark.parametrize(
    ("curve", "says"), [("secp224r1", "256 to 521"), ("sect283k1", "CKF_EC_F_2M is not set")]
)
def test_a_curve_outside_what_the_token_announces(
    ask: Any, curve: str, says: str, code: int
) -> None:
    assert _both(ask(curve), _Curves(code)) == {"skipped"}
    C.clear()
    _outcome, text = _run(ask(curve), _session(_Curves(code)))
    assert curve in text and says in text


@pytest.mark.parametrize(
    ("curve", "outcome"),
    [("secp224r1", "skipped"), ("sect283k1", "skipped"), ("brainpoolp256r1", "xfail")],
)
def test_a_use_that_failed_without_a_reason(curve: str, outcome: str) -> None:
    """The code says "detailed information about why not is not available" (5.1.1)."""
    assert _run(_judged(_derive(curve)), _session(_Curves(FAILED)))[0] == outcome


@pytest.mark.parametrize("ask", [_import, _generate, _derive])
@pytest.mark.parametrize("curve", ["secp224r1", "sect283k1", "brainpoolp256r1"])
@pytest.mark.parametrize("code", [GENERAL, DEVICE])
def test_an_error_of_the_module_is_no_answer_about_a_curve(ask: Any, curve: str, code: int) -> None:
    assert "skipped" not in _both(ask(curve), _Curves(code))


@pytest.mark.parametrize("result", ["valid", "invalid", "acceptable"])
@pytest.mark.parametrize("code", [FAILED, DOMAIN, GENERAL])
def test_a_bad_peer_point_says_nothing_if_the_curve_is_refused(
    monkeypatch: pytest.MonkeyPatch, result: str, code: int
) -> None:
    def provision(rs: Any, *_args: Any, **_kwargs: Any) -> int:
        _take_key("sect283k1")(rs)
        return 11

    monkeypatch.setattr(ecdh, "provision_ec_private_key", provision)
    monkeypatch.setattr(ecdh, "decode_ec_public_point", lambda *_args: b"\x04" + bytes(72))
    monkeypatch.setattr(ecdh, "decode_ec_private_scalar", lambda *_args: b"\x02")
    monkeypatch.setattr(ecdh, "ec_params_for_curve", encode_named_curve_parameters)
    vector = {"_curve": "sect283k1", "_encoding": "asn", "public": "", "private": ""}
    vector |= {"shared": "", "result": result}

    def test(rs: Any) -> None:
        ecdh.test_ecdh(rs, None, f"tc1-{result}", vector)

    outcome, text = _run(test, _session(_Curves(code)))
    assert (outcome == "skipped") == (code != GENERAL), text


@pytest.mark.parametrize("ask", [_import, _generate])
def test_no_flag_can_announce_one_curve(ask: Any) -> None:
    """The vectors are skips, and `test_code_for_a_refused_curve` judges the code."""
    outcome, text = _run(ask("brainpoolp256r1"), _session(_Curves(VALUE)))
    assert outcome == "skipped" and "brainpoolp256r1" in text, text
    assert _both(ask("brainpoolp256r1"), _Curves(VALUE)) == {"skipped"}


def test_a_binary_curve_of_a_token_that_has_such_curves() -> None:
    both = dict.fromkeys((EC_GEN, ECDSA), PRIME | BINARY)
    assert _both(_derive("sect283k1"), _Curves(DOMAIN, flags=both)) == {"xfail"}
    only_told_by_the_others = {ECDH: 0, **both}
    assert _both(_derive("sect283k1"), _Curves(DOMAIN, flags=only_told_by_the_others)) == {"xfail"}
    assert _both(_derive("sect571k1"), _Curves(DOMAIN, flags=both)) == {"skipped"}


def test_a_token_that_sets_no_flag_for_curves_has_not_said_what_it_lacks() -> None:
    assert _both(_derive("sect283k1"), _Curves(DOMAIN, flags={})) == {"xfail"}


def test_a_key_that_was_taken_and_then_cannot_be_used_stays() -> None:
    assert _both(_derive("brainpoolp256r1"), _Curves(DOMAIN)) == {"xfail"}


def test_a_curve_on_which_the_token_makes_keys_is_not_the_reason() -> None:
    module = _Curves(VALUE)
    module.refuses_keygen = False
    assert _both(_import("secp256r1"), module) == {"xfail"}


def test_a_curve_that_worked_before_stays() -> None:
    module = _Curves(VALUE)
    rs = _session(module)
    module.refuses_objects = module.refuses_keygen = False
    _import("brainpoolp256r1")(rs)
    module.refuses_objects = module.refuses_keygen = True
    assert _run(_import("brainpoolp256r1"), rs)[0] != "skipped"
    C.clear()
    assert _run(_generate("brainpoolp256r1"), rs)[0] != "skipped"


@pytest.mark.parametrize(
    ("mechanism", "curve", "sizes", "outcome"),
    [
        (X_GEN, "x448", (255, 255), "skipped"),
        (X_GEN, "x448", (256, 448), "xfail"),
        (X_GEN, "x25519", (255, 255), "xfail"),
        (X_GEN, "x25519", (256, 448), "xfail"),
        (ED_GEN, "ed448", (256, 256), "skipped"),
        (ED_GEN, "ed448", (256, 456), "xfail"),
        (ED_GEN, "ed25519", (256, 456), "xfail"),
    ],
)
def test_curves_of_edwards_and_montgomery_have_one_size_each(
    mechanism: int, curve: str, sizes: tuple[int, int], outcome: str
) -> None:
    """Sections 6.3.10 and 6.3.11: "the only allowed values are 255 and 448"."""
    module = _Curves(DOMAIN, sizes={mechanism: sizes}, flags={})
    assert _both(_generate(curve, mechanism), module) == {outcome}


def _judge_the_code(module: _Curves, curve: str) -> tuple[str, str]:
    try:
        return _run(lambda rs: curves.test_code_for_a_refused_curve(rs, curve), _session(module))
    except pytest.skip.Exception as exc:
        return "skipped", str(exc)


@pytest.mark.parametrize(
    ("code", "curve", "outcome"),
    [
        (CURVE, "brainpoolp256r1", "passed"),
        (CURVE, "secp224r1", "passed"),
        (CURVE, "sect283k1", "passed"),
        (DOMAIN, "brainpoolp256r1", "skipped"),
        (VALUE, "brainpoolp256r1", "xfail"),
        (FAILED, "brainpoolp256r1", "xfail"),
        (DEVICE, "brainpoolp256r1", "xfail"),
        (VALUE, "secp224r1", "skipped"),
        (VALUE, "sect283k1", "skipped"),
        (GENERAL, "sect283k1", "xfail"),
    ],
)
def test_one_test_judges_the_code_for_a_curve(code: int, curve: str, outcome: str) -> None:
    module = _Curves(code)
    module.takes = (encode_named_curve_parameters("secp256r1"),)
    ended, text = _judge_the_code(module, curve)
    assert ended == outcome, text
    assert outcome == "passed" or curve in text


@pytest.mark.parametrize("curve", ["brainpoolp256r1", "secp256r1"])
def test_a_token_that_refuses_each_key_does_not_speak_of_a_curve(curve: str) -> None:
    outcome, text = _judge_the_code(_Curves(VALUE), curve)
    assert outcome == "skipped" and "the same for secp256r1" in text


@pytest.mark.parametrize("curve", ["brainpoolp256r1", "secp256r1"])
def test_a_token_may_have_none_of_the_curves(curve: str) -> None:
    """The code names the curve, so it needs no other curve to compare with."""
    assert _judge_the_code(_Curves(CURVE), curve)[0] == "passed"


def test_one_right_code_does_not_hide_another_refusal() -> None:
    class Mixed(_Curves):
        """It makes no pair and imports no key, with two codes."""

        def C_CreateObject(self, *args: Any) -> int:  # noqa: N802
            rv = super().C_CreateObject(*args)
            return other if rv == CURVE else rv

    for other, curve, outcome in (
        (VALUE, "brainpoolp256r1", "xfail"),
        (VALUE, "secp224r1", "skipped"),
        (DOMAIN, "brainpoolp256r1", "skipped"),
    ):
        module = Mixed(CURVE)
        module.takes = (encode_named_curve_parameters("secp256r1"),)
        C.clear()
        ended, text = _judge_the_code(module, curve)
        assert ended == outcome, text


def test_a_curve_that_is_there_gives_nothing_to_judge() -> None:
    module = _Curves()
    module.refuses_objects = module.refuses_keygen = False
    outcome, text = _judge_the_code(module, "secp256r1")
    assert outcome == "skipped" and "takes secp256r1" in text
