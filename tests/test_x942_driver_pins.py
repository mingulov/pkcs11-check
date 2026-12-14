"""x942 runtime-driver fakes characterization pins.

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding).
Each pin drives one real typed-params meta-test in
``tests/test_x942_dh_runtime_classification.py`` (whose own asserts are the
positive control), keeps the mechanism packets the meta-test built, and then
probes the test-installed fakes starting from those known-valid packets:
first the packets pass unmodified, then exactly one field at a time is
varied. The import fake's allocation shape is pinned exactly.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CK_X9_42_DH2_DERIVE_PARAMS,
    CK_X9_42_MQV_DERIVE_PARAMS,
    CKA_VALUE_LEN,
    CKD_NULL,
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
    packets: list[Any] = []
    real_dh2 = getattr(test_x942_dh, "_build_x942_dh2_derive_mech")
    real_mqv = getattr(test_x942_dh, "_build_x942_mqv_derive_mech")

    def _recording_builder(real: Any) -> Any:
        def _wrap(*args: Any, **kwargs: Any) -> Any:
            pubs.extend(entry for entry in args if isinstance(entry, bytes))
            packet = real(*args, **kwargs)
            packets.append(packet)
            return packet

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
        "packets": packets,
    }


def _family(case: _Case) -> str:
    """Classify a pin case by which length predicate its derive fake checks."""
    method = case[2]
    if method.endswith("matches_between_parties"):
        return "agreement"
    assert method.endswith(("concatenate_other_info", "asn1_other_info")), method
    return "asn1" if "asn1" in method else "concatenate"


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_import_shape(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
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
def test_derive_strictness(monkeypatch: pytest.MonkeyPatch, case: _Case, sabotage: str) -> None:
    """Each derive fake rejects one varied field of an otherwise valid packet."""
    fakes = _drive(monkeypatch, case)
    mechanism = fakes["mechanism"]
    attrs = {int(CKA_VALUE_LEN): 32}
    mech_param = fakes["packets"][0]
    call_mechanism = mechanism
    if sabotage == "wrong_mechanism":
        call_mechanism = mechanism ^ 0xFF
    elif sabotage == "wrong_len":
        attrs[int(CKA_VALUE_LEN)] = 31
    elif sabotage == "wrong_param_type":
        mech_param = SimpleNamespace(ck=SimpleNamespace(mechanism=mechanism), params=object())
    elif sabotage == "zero_lengths":
        # Keep the existing ID. Vary only the length predicate this fake owns:
        # KDF legs check OtherInfo length, agreement legs the public lengths.
        if _family(case) == "agreement":
            mech_param.params.ulPublicDataLen = 0
        else:
            mech_param.params.ulOtherInfoLen = 0
    if sabotage == "zero_lengths":
        # Pin the length predicate by name: the rewritten assert message
        # carries the field expression, so firing at the KDF-label check
        # (old generic seed) fails instead of passing vacuously.
        length_field = "ulPublicDataLen" if _family(case) == "agreement" else "ulOtherInfoLen"
        raises: Any = pytest.raises(AssertionError, match=length_field)
    else:
        raises = pytest.raises(AssertionError)
    with raises:
        fakes["derive"](object(), 0, 0, call_mechanism, attrs=attrs, mech_param=mech_param)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_read_strictness(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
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


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_built_packets_pass_before_any_change(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """Both meta-test packets are accepted unmodified, in handle order."""
    fakes = _drive(monkeypatch, case)
    mechanism = fakes["mechanism"]
    assert len(fakes["packets"]) == 2
    for handle, packet in enumerate(fakes["packets"], start=110):
        result = fakes["derive"](
            object(),
            0,
            0,
            mechanism,
            attrs={int(CKA_VALUE_LEN): 32},
            mech_param=packet,
        )
        assert result == handle


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_remaining_variant_fields_reject_one_change(
    monkeypatch: pytest.MonkeyPatch, case: _Case
) -> None:
    """The packed label and the other family predicates each fire alone."""
    fakes = _drive(monkeypatch, case)
    mechanism = fakes["mechanism"]
    packet = fakes["packets"][0]

    def probe(candidate: Any) -> None:
        fakes["derive"](
            object(),
            0,
            0,
            mechanism,
            attrs={int(CKA_VALUE_LEN): 32},
            mech_param=candidate,
        )

    relabeled = SimpleNamespace(ck=SimpleNamespace(mechanism=mechanism ^ 1), params=packet.params)
    with pytest.raises(AssertionError):
        probe(relabeled)
    family = _family(case)
    if family == "agreement":
        variations: list[tuple[str, Any]] = [("ulPublicDataLen2", 0)]
    else:
        variations = [("kdf", int(CKD_NULL)), ("pOtherInfo", None)]
        if family == "asn1":
            # Exact size, not just any positive size.
            variations.append(("ulOtherInfoLen", packet.params.ulOtherInfoLen + 1))
    for field, value in variations:
        with monkeypatch.context() as one:
            one.setattr(packet.params, field, value)
            with pytest.raises(AssertionError):
                probe(packet)
        probe(packet)
