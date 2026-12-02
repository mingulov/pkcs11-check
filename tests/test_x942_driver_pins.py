"""x942 runtime-driver fakes characterization pins (W 52x3).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared x942 runtime-driver fakes helper).
Consumer: the x942 runtime-driver fakes shared helper (the nested party-import / derive /
readback fakes shared by the three typed-params meta-tests in
``tests/test_x942_dh_runtime_classification.py``) and the suite.

Characterization record (frozen): occurrences at 1040, 1484, 1586; fp
``a119d887cc07fa07``; all IN-PLACE. Each pin drives the real meta-test
(whose own asserts also run, the positive control) and then probes the
test-installed fakes with sabotaged inputs: every in-block assert must
fire, and the import fake's allocation shape is pinned exactly.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CK_X9_42_DH2_DERIVE_PARAMS,
    CK_X9_42_MQV_DERIVE_PARAMS,
    CKA_VALUE_LEN,
    CKM_X9_42_DH_HYBRID_DERIVE,
    CKM_X9_42_MQV_DERIVE,
)
from pkcs11_check.testcases import test_x942_dh
from tests import test_x942_dh_runtime_classification as mod

_Case = tuple[str, str, str, int, str]

CASES: tuple[_Case, ...] = (
    (
        "test_x942_extended_derive_tests_reach_c_derive_key_with_typed_params",
        "TestX942DHHybridDerive",
        "test_hybrid_derive_matches_between_parties",
        int(CKM_X9_42_DH_HYBRID_DERIVE),
        "dh2",
    ),
    (
        "test_x942_extended_derive_tests_reach_c_derive_key_with_typed_params",
        "TestX942MQVDerive",
        "test_mqv_derive_matches_between_parties",
        int(CKM_X9_42_MQV_DERIVE),
        "mqv",
    ),
    (
        "test_x942_extended_concatenate_kdf_other_info_uses_typed_params",
        "TestX942DHHybridDerive",
        "test_hybrid_derive_concatenate_other_info",
        int(CKM_X9_42_DH_HYBRID_DERIVE),
        "dh2",
    ),
    (
        "test_x942_extended_concatenate_kdf_other_info_uses_typed_params",
        "TestX942MQVDerive",
        "test_mqv_derive_concatenate_other_info",
        int(CKM_X9_42_MQV_DERIVE),
        "mqv",
    ),
    (
        "test_x942_extended_asn1_kdf_other_info_uses_typed_params",
        "TestX942DHHybridDerive",
        "test_hybrid_derive_asn1_other_info",
        int(CKM_X9_42_DH_HYBRID_DERIVE),
        "dh2",
    ),
    (
        "test_x942_extended_asn1_kdf_other_info_uses_typed_params",
        "TestX942MQVDerive",
        "test_mqv_derive_asn1_other_info",
        int(CKM_X9_42_MQV_DERIVE),
        "mqv",
    ),
)

IDS = [f"{c[0]}[{c[1]}]" for c in CASES]

_PARAM_TYPES: dict[str, type[Any]] = {
    "dh2": CK_X9_42_DH2_DERIVE_PARAMS,
    "mqv": CK_X9_42_MQV_DERIVE_PARAMS,
}


def _drive(monkeypatch: pytest.MonkeyPatch, case: _Case) -> dict[str, Any]:
    """Run one meta-test, then return its installed fakes for sabotage probing."""
    meta_name, cls_name, method_name, mechanism, shape = case
    pubs: list[bytes] = []
    real_dh2 = getattr(test_x942_dh, "_build_x942_dh2_derive_mech")
    real_mqv = getattr(test_x942_dh, "_build_x942_mqv_derive_mech")

    def _recording_builder(real: Any) -> Any:
        def _wrap(*args: Any, **kwargs: Any) -> Any:
            pubs.extend(entry for entry in args if isinstance(entry, bytes))
            return real(*args, **kwargs)

        return _wrap

    # The meta-test under drive does not patch the builders, so these spies
    # survive and observe the fake-issued public values in flight.
    monkeypatch.setattr(test_x942_dh, "_build_x942_dh2_derive_mech", _recording_builder(real_dh2))
    monkeypatch.setattr(test_x942_dh, "_build_x942_mqv_derive_mech", _recording_builder(real_mqv))
    getattr(mod, meta_name)(
        monkeypatch,
        getattr(test_x942_dh, cls_name),
        method_name,
        mechanism,
        _PARAM_TYPES[shape],
    )
    return {
        "import": getattr(test_x942_dh, "_import_x942_party_keys"),
        "derive": getattr(test_x942_dh, "derive_key"),
        "read": getattr(test_x942_dh, "read_attributes"),
        "mechanism": mechanism,
        "param_type": _PARAM_TYPES[shape],
        "pubs": pubs,
    }


def _valid_mech_param(mechanism: int, param_type: type[Any]) -> Any:
    params = param_type()
    params.ulPublicDataLen = 1
    params.ulPublicDataLen2 = 1
    return SimpleNamespace(ck=SimpleNamespace(mechanism=mechanism), params=params)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_m4_r16_import_shape(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """Each import fake allocates sequential handles with alice-then-bob prefixes."""
    fakes = _drive(monkeypatch, case)
    assert sorted(set(fakes["pubs"])) == [
        b"alice-public-1",
        b"alice-public-2",
        b"bob-public-1",
        b"bob-public-2",
    ]
    result = fakes["import"](object(), b"first", b"second")
    handles, pubs = result[:4], result[4:]
    assert handles == (110, 111, 112, 113)
    assert pubs[0] == b"bob-public-1"
    assert pubs[1] == b"bob-public-2"


_SABOTAGES = ["wrong_mechanism", "wrong_len", "wrong_param_type", "zero_lengths"]


@pytest.mark.parametrize("case", CASES, ids=IDS)
@pytest.mark.parametrize("sabotage", _SABOTAGES)
def test_m4_r16_derive_strictness(
    monkeypatch: pytest.MonkeyPatch, case: _Case, sabotage: str
) -> None:
    """Each derive fake rejects its sabotaged input and no other arm fires first."""
    fakes = _drive(monkeypatch, case)
    mechanism = fakes["mechanism"]
    attrs = {int(CKA_VALUE_LEN): 32}
    mech_param = _valid_mech_param(mechanism, fakes["param_type"])
    call_mechanism = mechanism
    if sabotage == "wrong_mechanism":
        call_mechanism = mechanism ^ 0xFF
    elif sabotage == "wrong_len":
        attrs[int(CKA_VALUE_LEN)] = 31
    elif sabotage == "wrong_param_type":
        mech_param = SimpleNamespace(ck=SimpleNamespace(mechanism=mechanism), params=object())
    elif sabotage == "zero_lengths":
        mech_param.params.ulPublicDataLen = 0
        mech_param.params.ulPublicDataLen2 = 0
    with pytest.raises(AssertionError):
        fakes["derive"](object(), 0, 0, call_mechanism, attrs=attrs, mech_param=mech_param)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_m4_r16_read_strictness(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """Each readback fake serves CKA_VALUE reads and rejects anything else."""
    fakes = _drive(monkeypatch, case)
    from pkcs11_check.raw.types_std import CKA_VALUE

    expected = (
        b"shared x9.42 extended asn1".ljust(32, b"\x00")
        if "asn1" in case[0]
        else b"shared x9.42 extended secret!".ljust(32, b"\x00")
    )
    served = fakes["read"](object(), 0, 108, [int(CKA_VALUE)])
    assert served[int(CKA_VALUE)] == expected
    with pytest.raises(AssertionError):
        fakes["read"](object(), 0, 108, [999])
