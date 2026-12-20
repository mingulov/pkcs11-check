"""One held ML-DSA-65 Sign case, using a local raw-binding double only."""

from __future__ import annotations

import ctypes
import json
import sys
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from pkcs11_check.core.characterization.native_profile import compare_profiles, profile_report
from pkcs11_check.raw.types_std import (
    CK_SIGN_ADDITIONAL_CONTEXT,
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_SEED,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_VALUE,
    CKH_HEDGE_PREFERRED,
    CKK_ML_DSA,
    CKM_ML_DSA,
    CKO_PRIVATE_KEY,
    CKP_ML_DSA_65,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases.characterization_disposable import probe_sign, probe_verify
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from tests.test_characterization_disposable_workflows import WorkflowDouble
from tests.test_characterization_native_profile import capture, phase, session

_CONTEXT = b"pkcs11-check-public-mldsa65"
_MESSAGE = b"pkcs11-check positive public signing workflow v1"
_NODE = (
    "src/pkcs11_check/testcases/characterization_disposable/probe_sign.py"
    "::test_mldsa65_sign_with_context_checked_by_host"
)


class MlDsaSignDouble(WorkflowDouble):
    """No C_Verify; the same returned signature must be checked by the host."""

    def __init__(self, mode: str) -> None:
        super().__init__()
        self.mode = mode
        self.context: bytes | None = None
        self.seed: bytes | None = None
        self.signature: bytes | None = None

    def C_CreateObject(self, s, attrs, count, output) -> int:  # noqa: N802
        fields = {int(a.type): ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
        assert int.from_bytes(fields[CKA_CLASS], sys.byteorder) == CKO_PRIVATE_KEY
        assert int.from_bytes(fields[CKA_KEY_TYPE], sys.byteorder) == CKK_ML_DSA
        assert int.from_bytes(fields[CKA_PARAMETER_SET], sys.byteorder) == CKP_ML_DSA_65
        assert fields[CKA_SIGN] == fields[CKA_SENSITIVE] == b"\x01"
        assert fields[CKA_EXTRACTABLE] == b"\x00"
        assert len(fields[CKA_SEED]) == 32 and CKA_VALUE not in fields
        self.seed = fields[CKA_SEED]
        if self.mode == "seed-refused":
            self.operations.append("create")
            return int(CKR_TEMPLATE_INCOMPLETE)
        return super().C_CreateObject(s, attrs, count, output)

    def C_SignInit(self, s, mechanism, handle) -> int:  # noqa: N802
        ck = mechanism._obj
        assert ck.mechanism == CKM_ML_DSA
        assert ck.ulParameterLen == ctypes.sizeof(CK_SIGN_ADDITIONAL_CONTEXT)
        params = CK_SIGN_ADDITIONAL_CONTEXT.from_address(ck.pParameter)
        assert params.hedgeVariant == CKH_HEDGE_PREFERRED
        self.context = ctypes.string_at(params.pContext, params.ulContextLen)
        assert self.context == _CONTEXT
        rc = super().C_SignInit(s, mechanism, handle)
        return int(CKR_MECHANISM_PARAM_INVALID) if self.mode == "init-rejected" else rc

    def C_Sign(self, s, data, size, out, length) -> int:  # noqa: N802
        assert s == 3 and self.initialized == (CKM_ML_DSA, 7)
        assert bytes(data[:size]) == _MESSAGE and length._obj.value == 3309
        assert self.seed is not None and self.context is not None
        self.operations.append("sign")
        if self.mode == "terminal-refused":
            return int(CKR_FUNCTION_NOT_SUPPORTED)
        key = mldsa.MLDSA65PrivateKey.from_seed_bytes(self.seed)
        context = self.context
        if self.mode == "wrong-context":
            context = bytes([context[0] ^ 1]) + context[1:]
        elif self.mode == "wrong-key":
            key = mldsa.MLDSA65PrivateKey.generate()
        self.signature = key.sign(bytes(data[:size]), context)
        if self.mode == "short-signature":
            self.signature = self.signature[:-1]
        return self._write(self.signature, out, length)


@pytest.mark.parametrize(
    ("mode", "stage", "result", "operations", "ckr"),
    [
        ("match", "C_Sign", "match", ["create", "sign_init", "sign", "destroy"], CKR_OK),
        ("wrong-context", "C_Sign", "mismatch", ["create", "sign_init", "sign", "destroy"], CKR_OK),
        ("wrong-key", "C_Sign", "mismatch", ["create", "sign_init", "sign", "destroy"], CKR_OK),
        (
            "short-signature",
            "C_Sign",
            "mismatch",
            ["create", "sign_init", "sign", "destroy"],
            CKR_OK,
        ),
        (
            "terminal-refused",
            "C_Sign",
            "not_applicable",
            ["create", "sign_init", "sign", "destroy"],
            CKR_FUNCTION_NOT_SUPPORTED,
        ),
        ("seed-refused", "C_CreateObject", None, ["create"], CKR_TEMPLATE_INCOMPLETE),
        (
            "init-rejected",
            "C_SignInit",
            "not_applicable",
            ["create", "sign_init", "destroy"],
            CKR_MECHANISM_PARAM_INVALID,
        ),
    ],
)
def test_mldsa65_output_must_match_origin_message_and_context(
    tmp_path: Path,
    mode: str,
    stage: str,
    result: str | None,
    operations: list[str],
    ckr: int,
) -> None:
    raw = MlDsaSignDouble(mode)
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    values: list[dict[str, Any]] = []
    import_failed = mode == "seed-refused"
    try:
        with pytest.raises(pytest.skip.Exception) if import_failed else nullcontext():
            probe_sign.test_mldsa65_sign_with_context_checked_by_host(
                objects, lambda _name, receipt: values.append(receipt)
            )
    finally:
        objects.close()
    assert raw.operations == operations and not raw.objects
    [receipt] = values
    assert receipt["ckr"] == ckr and receipt["context"]["returned_stage"] == stage
    if mode == "seed-refused":
        assert receipt["operation"] == "C_CreateObject"
        assert receipt["mechanism"] is receipt["oracle"] is None
        assert "advertised" not in receipt["context"]
    else:
        assert receipt["operation"] == "C_Sign" and receipt["mechanism"] == "CKM_ML_DSA"
        assert receipt["oracle"]["comparison"] == result
        assert receipt["parameters"]["context_length"] == len(_CONTEXT)
        assert receipt["parameters"]["signature_length"] == 3309
        assert receipt["parameters"]["check_method"] == "independent_implementation"
    if ckr == CKR_OK:
        assert receipt["context"]["returned_length"] == (
            3308 if mode == "short-signature" else 3309
        )
    else:
        assert "returned_length" not in receipt["context"]
    assert receipt["parameters"]["parameter_set"] == "ML-DSA-65"
    assert receipt["parameters"]["key_encoding"] == "mldsa-seed"
    report = profile_report(
        capture(
            tmp_path / "report.jsonl",
            session(
                phase("setup", node=_NODE),
                phase(
                    "call", "skipped" if import_failed else "passed", node=_NODE, facts=[receipt]
                ),
                phase("teardown", node=_NODE, facts=[receipt]),
            ),
        )
    )
    assert report["attempts"][0]["collection"] == ("skipped" if import_failed else "passed")
    [row] = compare_profiles({"profile": report})
    assert row["profiles"]["profile"]["partial"] == int(import_failed)
    label = "rejected" if stage in {"C_CreateObject", "C_SignInit"} else result
    assert row["profiles"]["profile"]["recorded"] == {
        "refused" if mode == "terminal-refused" else label: 1
    }
    encoded = json.dumps(report)
    for blob in (raw.seed, raw.signature, _MESSAGE, _CONTEXT):
        assert blob is None or blob.hex() not in encoded
    assert _MESSAGE.decode() not in encoded and _CONTEXT.decode() not in encoded


@pytest.mark.parametrize("reason", ("host", "mechanism"))
def test_mldsa65_unavailable_prerequisite_creates_no_objects(
    monkeypatch: pytest.MonkeyPatch,
    reason: str,
) -> None:
    raw = MlDsaSignDouble("match")
    objects = OwnedObjects(
        SimpleNamespace(
            raw=raw, sh=3, has_mechanism=lambda name: reason != "mechanism" and name == "CKM_ML_DSA"
        )
    )

    def unavailable() -> None:
        raise UnsupportedAlgorithm("synthetic host prerequisite")

    monkeypatch.setattr(
        probe_sign,
        "mldsa",
        SimpleNamespace(MLDSA65PrivateKey=SimpleNamespace(generate=unavailable)),
    )
    values: list[dict[str, Any]] = []
    try:
        with pytest.raises(pytest.skip.Exception):
            probe_sign.test_mldsa65_sign_with_context_checked_by_host(
                objects, lambda _name, receipt: values.append(receipt)
            )
    finally:
        objects.close()
    assert not raw.operations and not raw.objects
    if reason == "host":
        [claim] = values
        assert claim["reason"] == "host_oracle_unavailable"
        assert claim["operation"] == "C_Sign" and claim["operation_attempted"] is False
    else:
        assert not values  # no slot identity on this double


@pytest.mark.parametrize("operation", ("C_Sign", "C_Verify"))
@pytest.mark.parametrize("missing_part", ("create", "destroy", "init", "data"))
def test_ordinary_mldsa_missing_selected_entry_is_not_attempted(
    tmp_path: Path, operation: str, missing_part: str
) -> None:
    names = {
        "create": "C_CreateObject",
        "destroy": "C_DestroyObject",
        "init": f"{operation}Init",
        "data": operation,
    }
    missing = names[missing_part]

    def no_dispatch(*args: object) -> int:
        pytest.fail("No native call may run if a required selected entry is unavailable")

    raw = SimpleNamespace(
        available_function_names=lambda: set(names.values()) - {missing},
        **dict.fromkeys(names.values(), no_dispatch),
    )
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, slot_id=1, has_mechanism=lambda _: True))
    facts: list[tuple[str, dict[str, Any]]] = []

    def record(tag: str, receipt: dict[str, Any]) -> None:
        facts.append((tag, receipt))

    with pytest.raises(pytest.skip.Exception):
        if operation == "C_Sign":
            probe_sign.test_mldsa65_sign_with_context_checked_by_host(objects, record)
        else:
            probe_verify.test_mldsa_verify_public_signature(objects, record, "mldsa65-context")
    objects.close()

    node = (
        _NODE
        if operation == "C_Sign"
        else (
            "src/pkcs11_check/testcases/characterization_disposable/probe_verify.py"
            "::test_mldsa_verify_public_signature[mldsa65-context]"
        )
    )
    report = profile_report(
        capture(
            tmp_path / "report.jsonl",
            session(
                phase("setup", node=node),
                phase("call", "skipped", node=node, user_properties=facts),
                phase("teardown", node=node),
            ),
        )
    )
    assert report["source"]["invalid_observations"] == 0
    [attempt] = report["attempts"]
    assert attempt["collection"] == "skipped" and attempt["observations"] == []
    assert attempt["admission"]["operation"] == operation
    assert attempt["admission"]["operation_attempted"] is False
    assert attempt["admission"]["reason"] == "function_entry_point_unavailable"
    assert attempt["admission"]["prerequisite"] == missing
