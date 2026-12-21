"""Pointer-level controls for portable, bounded public Profile metadata."""

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.characterization.fields import DIGEST_METADATA_MECHANISMS
from pkcs11_check.raw.types_std import CKF_DIGEST, CKM_SHA256, CKR_FUNCTION_NOT_SUPPORTED
from pkcs11_check.testcases.characterization import probe_mechanism_metadata


@pytest.mark.parametrize(
    ("writes", "rv", "flags"),
    [
        (({"ulMinKeySize": 0, "ulMaxKeySize": 0, "flags": CKF_DIGEST},) * 2, 0, CKF_DIGEST),
        (({"ulMinKeySize": 0, "ulMaxKeySize": 0, "flags": 0},) * 2, 0, 0),
        (({"ulMinKeySize": 0, "ulMaxKeySize": 0},) * 2, 0, None),
        (({}, {}), 0, None),
        (({"flags": CKF_DIGEST}, {}), CKR_FUNCTION_NOT_SUPPORTED, None),
    ],
)
@pytest.mark.parametrize("mech", DIGEST_METADATA_MECHANISMS, ids=str)
def test_digest_metadata_does_not_invent_zero_flags_and_keeps_followup_ckr(writes, rv, flags, mech):
    calls: list[int] = []

    def info(slot: int, mechanism: int, out: Any) -> int:
        assert (slot, mechanism) == (7, mech)
        index = len(calls)
        calls.append(index)
        for key, value in writes[index].items():
            setattr(out._obj, key, value)
        return int(rv) if index else 0

    def count_one(id_value: int, output: Any, count: Any) -> int:
        count._obj.value = 1
        if output is not None:
            output[0] = id_value
        return 0

    raw = SimpleNamespace(
        C_GetMechanismInfo=info,
        C_GetSlotList=lambda present, out, count: count_one(7, out, count),
        C_GetMechanismList=lambda slot, out, count: count_one(mech, out, count),
        available_function_names=lambda: {"C_GetMechanismInfo", "C_GetMechanismList"},
    )
    props = {}
    probe_mechanism_metadata.test_advertised_digest_metadata(
        SimpleNamespace(raw=raw, check_selected_slot=lambda *a: None),
        SimpleNamespace(slot=0),
        props.__setitem__,
        mech,
    )
    observation = props["pkcs11_characterization_v2"]
    assert observation["context"].get("flags") == flags
    assert observation["ckr"] == 0
    assert calls == [0, 1]
    metadata = props["pkcs11_profile_fields_v1"]
    assert metadata["samples"][-1]["ckr"] == int(rv)
    if rv:
        assert metadata["samples"][0]["fields"] == {"flags": int(CKF_DIGEST)}
        assert observation["context"]["metadata_confirmation_ckr"] == int(rv)


@pytest.mark.parametrize("word_bits", [32, 64])
def test_portable_field_status_does_not_confuse_sentinels_zero_and_variation(word_bits):
    from pkcs11_check.core.characterization.fields import describe_fields, valid_fields

    high = 1 << (word_bits - 1)
    first = {
        "token_flags": high | 1,
        "max_session_count": 0,
        "session_count": 0,
        "free_public_memory": (1 << word_bits) - 1,
        "min_pin_length": 0,
    }
    second = {**first, "session_count": 1}
    receipt = {
        "operation": "C_GetTokenInfo",
        "word_bits": word_bits,
        "samples": [{"ckr": 0, "fields": first}, {"ckr": 0, "fields": second}],
    }
    assert valid_fields(receipt)
    fields = describe_fields(receipt)
    assert fields["max_session_count"]["meanings"] == ["effectively_infinite"] * 2
    assert fields["session_count"]["values"] == [0, 1]
    assert fields["session_count"]["status"] == "variable"
    assert fields["free_public_memory"]["meanings"] == ["unavailable_information"] * 2
    assert fields["manufacturer"]["status"] == "omitted_by_policy"
    assert fields["min_pin_length"]["meanings"] == ["value"] * 2
    bits = fields["token_flags"]["decoded_flags"]
    assert bits == [{"known_flags": ["CKF_RNG"], "unknown_flags": high}] * 2
    first["serial_number"] = "private"
    assert not valid_fields(receipt)


def test_token_metadata_keeps_dynamic_samples_and_no_identifying_string(tmp_path, capsys):
    import json
    from ctypes import sizeof

    from pkcs11_check.raw.types_std import CK_TOKEN_INFO, CKF_CLOCK_ON_TOKEN
    from pkcs11_check.report.profile import main
    from pkcs11_check.testcases.characterization import probe_public_platform
    from tests.test_characterization_native_profile import capture, phase, session

    def slots(present, out, count):
        assert present
        count._obj.value = 1
        if out is not None:
            out[0] = 0
        return 0

    call_count = 0

    def token(slot, out):
        nonlocal call_count
        call_count += 1
        assert slot == 0
        info = out._obj
        info.flags = CKF_CLOCK_ON_TOKEN
        info.ulMaxSessionCount = 0
        info.ulSessionCount = call_count - 1
        info.utcTime[:] = b"2026122112212200"
        info.label[:] = b"x" * 32
        info.serialNumber[:] = b"private-serial-1"
        return 0

    raw = SimpleNamespace(C_GetSlotList=slots, C_GetTokenInfo=token)
    props: list[list[Any]] = []
    probe_public_platform.test_token_metadata(
        SimpleNamespace(raw=raw, check_selected_slot=lambda *a: None),
        SimpleNamespace(slot=0),
        lambda k, v: props.append([k, v]),
    )
    assert call_count == 2 and sizeof(CK_TOKEN_INFO) > 0
    node = "testcases/characterization/probe_public_platform.py::test_token_metadata"
    call = {**phase("call", node=node), "user_properties": props}
    path = capture(
        tmp_path / "report", session(phase("setup", node=node), call, phase("teardown", node=node))
    )
    args = ["--report", str(path)]
    assert main([*args, "--json"]) == 0
    out = capsys.readouterr().out
    [attempt] = json.loads(out)["profiles"]["profile"]["attempts"]
    fields = attempt["field_evidence"]["field_status"]
    assert fields["session_count"]["values"] == [0, 1]
    assert fields["clock_format"]["values"] == ["valid_format"] * 2
    assert fields["serial_number"]["status"] == "omitted_by_policy"
    assert "private-serial-1" not in out and "2026122112212200" not in out
    assert main([*args, "--metadata-details"]) == 0
    text = capsys.readouterr().out
    assert "session_count: variable [0, 1]" in text
    assert "effectively_infinite" in text
    assert main([*args, "--summary"]) == 0
    compact = capsys.readouterr().out
    assert "Public metadata: 1 field receipt(s)" in compact
    assert "session_count:" not in compact


def test_malformed_producer_context_is_reported_without_leaking_unapproved_keys(tmp_path):
    import json

    from pkcs11_check.core.characterization.native_profile import profile_report
    from pkcs11_check.testcases.characterization._measure import record_error
    from tests.test_characterization_native_profile import CASE, capture, phase, session

    props = []
    record_error(
        lambda k, v: props.append([k, v]),
        "C_Digest",
        "C_TypoLeakedIdentifier",
        int(CKM_SHA256),
        0x54,
    )
    call = {**phase("call", "failed"), "user_properties": props}
    saved = profile_report(
        capture(tmp_path / "report", session(phase("setup"), call, phase("teardown")))
    )
    [attempt] = saved["attempts"]
    assert attempt["node"] == CASE and attempt["collection"] == "failed"
    assert attempt["producer_diagnostics"] == [{"reason": "invalid_error_receipt", "ckr": 0x54}]
    assert attempt.get("measurement_error") is None
    assert "TypoLeakedIdentifier" not in json.dumps(attempt)
