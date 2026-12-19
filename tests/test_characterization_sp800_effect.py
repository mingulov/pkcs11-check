"""Public SP800-108 workflow packing and effect, checked without a provider."""

from __future__ import annotations

import ctypes
import hmac
import sys
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.characterization.native_profile import compare_profiles, profile_report
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_PRF_DATA_PARAM,
    CK_SP800_108_BYTE_ARRAY,
    CK_SP800_108_COUNTER_FORMAT,
    CK_SP800_108_DKM_LENGTH,
    CK_SP800_108_DKM_LENGTH_FORMAT,
    CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS,
    CK_SP800_108_ITERATION_VARIABLE,
    CK_SP800_108_KDF_PARAMS,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_SHA256_HMAC,
    CKM_SP800_108_COUNTER_KDF,
    CKR_DEVICE_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases.characterization_disposable import probe_key_workflows
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from tests.test_characterization_disposable_workflows import WorkflowDouble
from tests.test_characterization_native_profile import capture, phase, session

_NODE = (
    "src/pkcs11_check/testcases/characterization_disposable/probe_key_workflows.py"
    "::test_sp800_108_counter_derive_and_use_nonextractable_aes128"
)
_LABEL = b"SP800-108 test label"
_CONTEXT = b"SP800-108 test context"


class CounterEffectDouble(WorkflowDouble):
    """Implement exactly one standard parameter shape over private in-memory test slots."""

    def __init__(self, mode: str) -> None:
        super().__init__()
        self.mode = mode
        self.wrong_output = mode == "mismatch"
        self.objects[999] = ({}, b"unrelated fake object")
        self.destroyed: list[int] = []

    def C_CreateObject(self, s, attrs, count, output) -> int:  # noqa: N802
        if self.mode == "import-rejected":
            self.operations.append("create")
            return int(CKR_TEMPLATE_INCONSISTENT)
        return super().C_CreateObject(s, attrs, count, output)

    def C_DestroyObject(self, s, handle) -> int:  # noqa: N802
        assert handle != 999
        self.destroyed.append(handle)
        return super().C_DestroyObject(s, handle)

    def C_DeriveKey(self, s, mechanism, base, attrs, count, out) -> int:  # noqa: N802
        assert s == 3 and base == 8
        self.operations.append("derive")
        key_fields, key = self.objects[base]
        assert key == bytes(range(32))
        assert key_fields[CKA_DERIVE] == key_fields[CKA_SENSITIVE] == b"\x01"
        assert key_fields[CKA_EXTRACTABLE] == b"\x00"
        assert int.from_bytes(key_fields[CKA_KEY_TYPE], sys.byteorder) == CKK_GENERIC_SECRET
        ck = mechanism._obj
        assert ck.mechanism == CKM_SP800_108_COUNTER_KDF
        assert ck.ulParameterLen == ctypes.sizeof(CK_SP800_108_KDF_PARAMS)
        params = CK_SP800_108_KDF_PARAMS.from_address(ck.pParameter)
        assert params.prfType == CKM_SHA256_HMAC
        assert not params.ulAdditionalDerivedKeys and not params.pAdditionalDerivedKeys
        assert params.ulNumberOfDataParams == 5
        a, b, c, d, e = (CK_PRF_DATA_PARAM * 5).from_address(params.pDataParams)
        assert a.type == CK_SP800_108_ITERATION_VARIABLE
        assert a.ulValueLen == ctypes.sizeof(CK_SP800_108_COUNTER_FORMAT)
        counter = CK_SP800_108_COUNTER_FORMAT.from_address(a.pValue)
        assert not counter.bLittleEndian and counter.ulWidthInBits == 32
        assert all(p.type == CK_SP800_108_BYTE_ARRAY for p in (b, c, d))
        segments = [ctypes.string_at(p.pValue, p.ulValueLen) for p in (b, c, d)]
        assert segments == [_LABEL, b"\0", _CONTEXT]
        assert e.type == CK_SP800_108_DKM_LENGTH
        assert e.ulValueLen == ctypes.sizeof(CK_SP800_108_DKM_LENGTH_FORMAT)
        length = CK_SP800_108_DKM_LENGTH_FORMAT.from_address(e.pValue)
        assert length.dkmLengthMethod == CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS
        assert not length.bLittleEndian and length.ulWidthInBits == 32

        if self.mode == "derive-rejected":
            return int(CKR_TEMPLATE_INCONSISTENT)
        if self.mode == "device-failure":
            return int(CKR_DEVICE_ERROR)
        value_fields = {
            int(a.type): ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]
        }
        assert CKA_VALUE not in value_fields
        assert value_fields[CKA_ENCRYPT] == value_fields[CKA_SENSITIVE] == b"\x01"
        assert value_fields[CKA_EXTRACTABLE] == b"\x00"
        assert int.from_bytes(value_fields[CKA_KEY_TYPE], sys.byteorder) == CKK_AES
        n = int.from_bytes(value_fields[CKA_VALUE_LEN], sys.byteorder)
        assert n == 16
        transcript = b"\0\0\0\1" + b"".join(segments) + (8 * n).to_bytes(4, "big")
        return self._create(attrs, count, out, hmac.digest(key, transcript, "sha256")[:n])

    def C_EncryptInit(self, s, mech, handle) -> int:  # noqa: N802
        assert handle == 9
        if self.mode == "effect-refused":
            self.operations.append("encrypt_init")
            return int(CKR_KEY_FUNCTION_NOT_PERMITTED)
        return super().C_EncryptInit(s, mech, handle)


@pytest.mark.parametrize(
    ("mode", "stage", "result", "steps", "operations", "destroyed"),
    [
        (
            "match",
            "C_Encrypt",
            "match",
            2,
            ["create", "derive", "encrypt_init", "encrypt", "destroy", "destroy"],
            [9, 8],
        ),
        (
            "mismatch",
            "C_Encrypt",
            "mismatch",
            2,
            ["create", "derive", "encrypt_init", "encrypt", "destroy", "destroy"],
            [9, 8],
        ),
        ("import-rejected", "C_CreateObject", None, None, ["create"], []),
        (
            "derive-rejected",
            "C_DeriveKey",
            "not_applicable",
            None,
            ["create", "derive", "destroy"],
            [8],
        ),
        (
            "effect-refused",
            "C_EncryptInit",
            "not_applicable",
            1,
            ["create", "derive", "encrypt_init", "destroy", "destroy"],
            [9, 8],
        ),
    ],
)
def test_sp800_effect_and_refusal_stages_stay_distinct(
    tmp_path: Path,
    mode: str,
    stage: str,
    result: str | None,
    steps: int | None,
    operations: list[str],
    destroyed: list[int],
) -> None:
    raw = CounterEffectDouble(mode)
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    values: list[dict[str, Any]] = []
    import_failed = mode == "import-rejected"
    try:
        with pytest.raises(pytest.skip.Exception) if import_failed else nullcontext():
            probe_key_workflows.test_sp800_108_counter_derive_and_use_nonextractable_aes128(
                objects, lambda _name, receipt: values.append(receipt)
            )
    finally:
        objects.close()
    assert raw.operations == operations and raw.destroyed == destroyed
    assert set(raw.objects) == {999}
    [receipt] = values
    context = receipt["context"]
    assert context["returned_stage"] == stage and context.get("completed_steps") == steps
    if mode == "import-rejected":
        assert receipt["mechanism"] is receipt["oracle"] is None
        assert receipt["operation"] == "C_CreateObject" and "advertised" not in context
    else:
        assert receipt["mechanism"] == "CKM_SP800_108_COUNTER_KDF"
        assert receipt["operation"] == "C_DeriveKey" and context["advertised"] is True
        assert receipt["oracle"]["comparison"] == result
        assert receipt["parameters"]["target_key_bits"] == 128
    wanted_ckr = {
        "import-rejected": CKR_TEMPLATE_INCONSISTENT,
        "derive-rejected": CKR_TEMPLATE_INCONSISTENT,
        "effect-refused": CKR_KEY_FUNCTION_NOT_PERMITTED,
    }
    assert receipt["ckr"] == int(wanted_ckr.get(mode, 0))

    raw_report = capture(
        tmp_path / "report.jsonl",
        session(
            phase("setup", node=_NODE),
            phase("call", "skipped" if import_failed else "passed", node=_NODE, facts=[receipt]),
            phase("teardown", node=_NODE, facts=[receipt]),
        ),
    )
    report = profile_report(raw_report)
    assert report["attempts"][0]["collection"] == ("skipped" if import_failed else "passed")
    [row] = compare_profiles({"profile": report})
    assert row["profiles"]["profile"]["partial"] == int(import_failed)
    expected = (
        result
        if mode in {"match", "mismatch"}
        else ("refused" if mode == "effect-refused" else "rejected")
    )
    assert row["profiles"]["profile"]["recorded"] == {expected: 1}


@pytest.mark.parametrize("missing", ("CKM_AES_ECB", "CKM_SP800_108_COUNTER_KDF"))
def test_sp800_missing_advertisement_creates_no_objects(missing: str) -> None:
    raw = CounterEffectDouble("match")
    objects = OwnedObjects(
        SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda name: name != missing)
    )
    values: list[dict[str, Any]] = []
    try:
        with pytest.raises(pytest.skip.Exception):
            probe_key_workflows.test_sp800_108_counter_derive_and_use_nonextractable_aes128(
                objects, lambda _name, value: values.append(value)
            )
    finally:
        objects.close()
    assert not raw.operations and not values and set(raw.objects) == {999}


def test_sp800_infrastructure_failure_is_not_a_measurement() -> None:
    raw = CounterEffectDouble("device-failure")
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    values: list[dict[str, Any]] = []
    try:
        with pytest.raises(CkrAssertionError) as failed:
            probe_key_workflows.test_sp800_108_counter_derive_and_use_nonextractable_aes128(
                objects, lambda _name, value: values.append(value)
            )
    finally:
        objects.close()
    assert failed.value.rv == CKR_DEVICE_ERROR
    assert values == [
        {
            "operation": "C_DeriveKey",
            "stage": "C_DeriveKey",
            "mechanism_id": int(CKM_SP800_108_COUNTER_KDF),
            "ckr": int(CKR_DEVICE_ERROR),
        }
    ]
    assert raw.destroyed == [8] and set(raw.objects) == {999}
