"""The signatures with the EC and Edwards private keys of our vectors are really compared."""

from __future__ import annotations

import functools
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from pkcs11_check.classification import Classification
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.key_encoding import ec_pkcs8_from_private
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_SIGN,
    CKF_VERIFY,
    CKK_EC,
    CKM_ECDSA_SHA1,
    CKM_ECDSA_SHA224,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
    CKM_EDDSA,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DATA_INVALID,
    CKR_DEVICE_ERROR,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases import test_mech_sign as mech_sign
from pkcs11_check.testcases._ec_export import coord_len_for_curve
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import get_config
from pkcs11_check.testcases.mechanism_vectors import load_positive_vectors

P256 = bytes.fromhex("06082a8648ce3d030107")
BRAINPOOL256 = bytes.fromhex("06092b2403030208010107")
SECP256K1 = bytes.fromhex("06052b8104000a")
ED448 = bytes.fromhex("06032b6571")

HASHES: dict[int, hashes.HashAlgorithm] = {
    int(CKM_ECDSA_SHA1): hashes.SHA1(),  # nosec B303
    int(CKM_ECDSA_SHA224): hashes.SHA224(),
    int(CKM_ECDSA_SHA256): hashes.SHA256(),
    int(CKM_ECDSA_SHA384): hashes.SHA384(),
    int(CKM_ECDSA_SHA512): hashes.SHA512(),
}


def _refuse(rv: int, operation: str) -> CkrAssertionError:
    return CkrAssertionError(f"Unexpected CK_RV {rv:#x}", int(rv), operation=operation)


class Module:
    """Signs like a correct module, until a test changes one thing."""

    def __init__(self) -> None:
        self.keys: list[Any] = []
        self.curves: list[bytes] = []
        self.refused_curves: dict[bytes, int] = {}
        self.change: Callable[[bytes], bytes] = lambda signature: signature
        self.hash: hashes.HashAlgorithm | None = None
        self.data: Callable[[bytes], bytes] = lambda data: data
        self.der = False
        self.ed448_takes_parameter = True
        self.ed448_takes_null = False
        self.sign_error: int | None = None

    def import_key(self, _rs: Any, _config: Any, **kw: Any) -> int:
        if kw["ec_params"] in self.refused_curves:
            raise _refuse(self.refused_curves[kw["ec_params"]], "C_CreateObject")
        der = ec_pkcs8_from_private(
            scalar=kw["value"], ec_params=kw["ec_params"], key_type=int(kw["key_type"])
        )
        self.keys.append(serialization.load_der_private_key(der, None))
        self.curves.append(kw["ec_params"])
        return len(self.keys)

    def sign(
        self, _raw: Any, _sh: int, key: int, mech: int, data: bytes, *, mech_param: Any = None
    ) -> bytes:
        private, data = self.keys[key - 1], self.data(data)
        if self.sign_error is not None:
            raise _refuse(self.sign_error, "C_Sign")
        if int(mech) == int(CKM_EDDSA):
            takes = self.ed448_takes_null if mech_param is None else self.ed448_takes_parameter
            if self.curves[key - 1] == ED448 and not takes:
                raise _refuse(int(CKR_MECHANISM_PARAM_INVALID), "C_SignInit")
            return self.change(private.sign(data))
        signature = private.sign(data, ec.ECDSA(self.hash or HASHES[int(mech)]))
        if self.der:
            return signature
        width = coord_len_for_curve(private.curve)
        r, s = utils.decode_dss_signature(signature)
        return self.change(r.to_bytes(width, "big") + s.to_bytes(width, "big"))


@pytest.fixture
def module(monkeypatch: pytest.MonkeyPatch) -> Module:
    one = Module()
    monkeypatch.setattr(mech_sign, "provision_ec_private_key", one.import_key)
    monkeypatch.setattr(mech_sign, "sign_single", one.sign)
    monkeypatch.setattr(mech_sign, "destroy_quietly", lambda *_args: None)
    return one


def _run(mechanism: int) -> None:
    entry = MechEntry(
        mech_id=int(mechanism),
        mech_name=ckm_name(mechanism).removeprefix("CKM_"),
        flags=int(CKF_SIGN | CKF_VERIFY),
        min_key_size=0,
        max_key_size=0,
        config=get_config(int(mechanism)),
    )
    rs: Any = SimpleNamespace(raw=object(), sh=1)
    mech_sign.TestMechSignKAT().test_kat_vector(rs, entry, None)


def _finding(caught: pytest.ExceptionInfo[BaseException]) -> Classification:
    finding = getattr(caught.value, "_pkcs11_check_classification", None)
    assert isinstance(finding, Classification)
    return finding


ALL = [*HASHES, int(CKM_EDDSA)]


@pytest.mark.parametrize("mechanism", ALL, ids=ckm_name)
def test_a_right_signature_passes_and_is_no_skip(module: Module, mechanism: int) -> None:
    _run(mechanism)
    rows = load_positive_vectors(get_config(mechanism).vector_file)  # type: ignore[union-attr]
    assert len(module.keys) == len(rows)


@pytest.mark.parametrize("mechanism", ALL, ids=ckm_name)
@pytest.mark.parametrize("what", ["bit", "data", "zero"])
def test_a_wrong_signature_fails(module: Module, mechanism: int, what: str) -> None:
    if what == "data":
        module.data = lambda data: data + b"x"
    elif what == "zero":
        module.change = lambda signature: bytes(len(signature))
    else:
        module.change = lambda signature: signature[:-1] + bytes([signature[-1] ^ 1])
    with pytest.raises(pytest.fail.Exception) as caught:
        _run(mechanism)
    finding = _finding(caught)
    assert (finding.reason, finding.kind, finding.operation) == ("wrong_result", "crypto", "C_Sign")
    assert finding.vector_id


def test_a_signature_over_another_hash_fails(module: Module) -> None:
    module.hash = hashes.SHA224()
    with pytest.raises(pytest.fail.Exception) as caught:
        _run(int(CKM_ECDSA_SHA256))
    assert _finding(caught).reason == "wrong_result"


def test_a_signature_of_a_wrong_length_fails(module: Module) -> None:
    module.change = lambda signature: signature[:-1]
    with pytest.raises(pytest.fail.Exception) as caught:
        _run(int(CKM_ECDSA_SHA384))
    assert _finding(caught).reason == "wrong_result"


def test_a_signature_in_der_is_a_deviation(module: Module) -> None:
    module.der = True
    with pytest.raises(pytest.xfail.Exception) as caught:
        _run(int(CKM_ECDSA_SHA256))
    assert _finding(caught).reason == "honest_deviation"


@pytest.mark.parametrize(
    "refusal", [CKR_CURVE_NOT_SUPPORTED, CKR_ATTRIBUTE_VALUE_INVALID], ids=["curve", "value"]
)
def test_a_module_without_an_optional_curve_passes_with_the_others(
    module: Module, refusal: int
) -> None:
    """The same call made a P-256 key. So the import works, and only this curve is missing."""
    module.refused_curves = dict.fromkeys((BRAINPOOL256, SECP256K1), int(refusal))
    _run(int(CKM_ECDSA_SHA256))
    assert set(module.curves) == {P256}


def test_a_wrong_signature_is_found_next_to_a_missing_curve(module: Module) -> None:
    module.refused_curves = {P256: int(CKR_CURVE_NOT_SUPPORTED)}
    module.change = lambda signature: bytes(len(signature))
    with pytest.raises(pytest.fail.Exception) as caught:
        _run(int(CKM_ECDSA_SHA256))
    assert "brainpool" in str(_finding(caught).vector_id)


def test_a_module_that_takes_no_curve_at_all_is_skipped(module: Module) -> None:
    refused = int(CKR_CURVE_NOT_SUPPORTED)
    module.refused_curves = dict.fromkeys((P256, BRAINPOOL256, SECP256K1), refused)
    with pytest.raises(pytest.skip.Exception, match="cannot import EC private key"):
        _run(int(CKM_ECDSA_SHA256))


def test_a_key_that_is_refused_as_invalid_without_any_accepted_one_xfails(module: Module) -> None:
    module.refused_curves = {P256: int(CKR_ATTRIBUTE_VALUE_INVALID)}
    with pytest.raises(pytest.xfail.Exception, match="key-import"):
        _run(int(CKM_ECDSA_SHA256))


@pytest.mark.parametrize(("parameter", "null"), [(True, False), (False, True), (True, True)])
def test_ed448_with_or_without_the_parameter(module: Module, parameter: bool, null: bool) -> None:
    """The standard requires CK_EDDSA_PARAMS for Ed448. A module may also do without it."""
    module.ed448_takes_parameter, module.ed448_takes_null = parameter, null
    _run(int(CKM_EDDSA))
    assert ED448 in module.curves


def test_ed448_that_takes_neither_form_xfails(module: Module) -> None:
    module.ed448_takes_parameter = False
    with pytest.raises(pytest.xfail.Exception, match="CKR_MECHANISM_PARAM_INVALID"):
        _run(int(CKM_EDDSA))


@pytest.mark.parametrize("mechanism", [int(CKM_ECDSA_SHA256), int(CKM_EDDSA)], ids=ckm_name)
def test_a_refused_signature_is_still_judged(module: Module, mechanism: int) -> None:
    module.sign_error = int(CKR_DEVICE_ERROR)
    with pytest.raises(pytest.xfail.Exception, match="CKR_DEVICE_ERROR"):
        _run(mechanism)
    module.sign_error = int(CKR_DATA_INVALID)
    with pytest.raises(pytest.fail.Exception):
        _run(mechanism)


def test_a_host_without_the_curve_does_not_judge(
    module: Module, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases import _ec_signature_answers as answers

    monkeypatch.setattr(answers, "host_key", lambda *_args: None)
    with pytest.raises(pytest.skip.Exception, match="this computer cannot check"):
        _run(int(CKM_ECDSA_SHA256))


@functools.cache
def _rows() -> list[tuple[str, dict[str, Any]]]:
    files = ("sha1", "p224", "sha256", "p384", "p521", "secp256k1")
    names = [f"ecdsa_{name}.json" for name in files] + ["eddsa.json"]
    return [(name, row) for name in names for row in load_positive_vectors(name)]


@pytest.mark.parametrize(("name", "row"), _rows(), ids=[row["id"] for _, row in _rows()])
def test_the_stored_signatures_are_right(name: str, row: dict[str, Any]) -> None:
    from pkcs11_check.testcases import _ec_signature_answers as answers
    from pkcs11_check.testcases.mechanism_vectors import vector_mechanism_id

    answers.judge_signature(
        row,
        bytes.fromhex(row["signature_hex"]),
        mechanism=vector_mechanism_id(row["mechanism_name"]),
        label=row["id"],
        source=name,
    )


def test_the_curve_secp256k1_is_used() -> None:
    """These rows were in a file that no mechanism named."""
    config = get_config(int(CKM_ECDSA_SHA256))
    assert config is not None
    curves = {row["ec_params_hex"] for row in load_positive_vectors(config.vector_file)}
    assert SECP256K1.hex() in curves
    assert int(CKK_EC) == int(config.key_type or 0)
