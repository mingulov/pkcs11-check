"""Provider-free regression tests for disposable post-quantum Profile workflows."""

import ctypes
import hashlib
import hmac
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple, template_from_dict
from pkcs11_check.testcases.characterization_disposable import probe_pq
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from tests.test_characterization_native_profile import capture, phase, session


class PqDouble:
    """Fixed test outputs; validates call form and tracks every owned test handle."""

    def __init__(self, mode: str = "match", width: int = 768) -> None:
        self.mode = mode
        self.width = width
        self.calls: list[str] = []
        self.owned: set[int] = set()
        self.destroyed: list[int] = []
        self.initialized: tuple[int, int, bytes] | None = None

    def available_function_names(self) -> set[str]:
        names = {name for name in dir(self) if name.startswith("C_")}
        if self.mode == "missing-decap":
            names.remove("C_DecapsulateKey")
        return names

    def C_GetMechanismInfo(self, slot, mechanism, out) -> int:  # noqa: N802
        assert slot == 1
        flags = ck.CKF_GENERATE_KEY_PAIR | ck.CKF_ENCAPSULATE | ck.CKF_DECAPSULATE
        flags |= ck.CKF_SIGN | ck.CKF_VERIFY
        if self.mode == "unadvertised-decap":
            flags &= ~ck.CKF_DECAPSULATE
        out._obj.ulMinKeySize = out._obj.ulMaxKeySize = 0
        out._obj.flags = flags
        return ck.CKR_OK

    @staticmethod
    def attributes(attrs, count) -> dict[int, bytes]:
        return {int(a.type): ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}

    def C_GenerateKeyPair(self, s, mech, pub, pub_n, priv, priv_n, p, q) -> int:  # noqa: N802
        assert s == 3 and mech._obj.ulParameterLen == 0
        pub_attrs, priv_attrs = self.attributes(pub, pub_n), self.attributes(priv, priv_n)
        assert pub_attrs[ck.CKA_TOKEN] == priv_attrs[ck.CKA_TOKEN] == b"\0"
        assert priv_attrs[ck.CKA_SENSITIVE] == b"\x01"
        assert priv_attrs[ck.CKA_EXTRACTABLE] == b"\0"
        assert ck.CKA_PARAMETER_SET not in priv_attrs
        param = int.from_bytes(pub_attrs[ck.CKA_PARAMETER_SET], sys.byteorder)
        if mech._obj.mechanism == ck.CKM_ML_KEM_KEY_PAIR_GEN:
            assert param == {768: 1, 1088: 2, 1568: 3}[self.width]
            assert pub_attrs[ck.CKA_ENCAPSULATE] == priv_attrs[ck.CKA_DECAPSULATE] == b"\x01"
        else:
            assert mech._obj.mechanism in (ck.CKM_ML_DSA_KEY_PAIR_GEN, ck.CKM_SLH_DSA_KEY_PAIR_GEN)
            assert pub_attrs[ck.CKA_VERIFY] == priv_attrs[ck.CKA_SIGN] == b"\x01"
        p._obj.value, q._obj.value = 11, 12
        self.owned.update((11, 12))
        self.calls.append("generate")
        return ck.CKR_OK

    def _output_template(self, attrs, count) -> None:
        values = self.attributes(attrs, count)
        assert values[ck.CKA_TOKEN] == values[ck.CKA_EXTRACTABLE] == b"\0"
        assert values[ck.CKA_SENSITIVE] == values[ck.CKA_SIGN] == b"\x01"
        assert int.from_bytes(values[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_GENERIC_SECRET
        assert ck.CKA_VALUE not in values

    def C_EncapsulateKey(self, s, m, key, attrs, n, data, size, out) -> int:  # noqa: N802
        assert (s, key, m._obj.mechanism) == (3, 11, ck.CKM_ML_KEM)
        self._output_template(attrs, n)
        assert data is not None and size._obj.value == self.width
        self.calls.append("encapsulate")
        if self.mode == "encap-refused":
            return ck.CKR_MECHANISM_PARAM_INVALID
        data[:] = b"c" * self.width
        size._obj.value = self.width - (self.mode == "short")
        out._obj.value = 13
        self.owned.add(13)
        return ck.CKR_OK

    def C_DecapsulateKey(self, s, m, key, attrs, n, data, size, out) -> int:  # noqa: N802
        assert (s, key, m._obj.mechanism) == (3, 12, ck.CKM_ML_KEM)
        self._output_template(attrs, n)
        self.calls.append("decapsulate")
        assert size == self.width and bytes(data[:size]) == b"c" * self.width
        if self.mode == "decap-refused":
            return ck.CKR_MECHANISM_PARAM_INVALID
        out._obj.value = 14
        self.owned.add(14)
        return ck.CKR_OK

    @staticmethod
    def _signature_fields(mech) -> bytes:
        m = mech._obj
        if m.mechanism in (ck.CKM_HASH_ML_DSA, ck.CKM_HASH_SLH_DSA):
            assert m.ulParameterLen == ctypes.sizeof(ck.CK_HASH_SIGN_ADDITIONAL_CONTEXT)
            p = ck.CK_HASH_SIGN_ADDITIONAL_CONTEXT.from_address(m.pParameter)
            assert p.hash == ck.CKM_SHA256
        else:
            assert m.ulParameterLen == ctypes.sizeof(ck.CK_SIGN_ADDITIONAL_CONTEXT)
            p = ck.CK_SIGN_ADDITIONAL_CONTEXT.from_address(m.pParameter)
        return ctypes.string_at(p.pContext, p.ulContextLen)

    def C_SignInit(self, s, mech, key) -> int:  # noqa: N802
        assert s == 3 and key in self.owned
        m = int(mech._obj.mechanism)
        context = b"" if m == ck.CKM_SHA256_HMAC else self._signature_fields(mech)
        self.initialized = m, key, context
        self.calls.append("sign-init")
        return ck.CKR_OK

    def C_Sign(self, s, msg, n, out, length) -> int:  # noqa: N802
        assert s == 3 and out is not None and self.initialized is not None
        m, key, context = self.initialized
        if m == ck.CKM_SHA256_HMAC:
            assert length._obj.value == 32
            data = hmac.digest(
                b"wrong" if key == 14 and self.mode == "wrong-effect" else b"same",
                bytes(msg[:n]),
                "sha256",
            )
        else:
            assert key == 12 and context
            assert length._obj.value in (2420, 3309, 4627, 7856)
            inp = bytes(msg[:n])
            if m in (ck.CKM_HASH_ML_DSA, ck.CKM_HASH_SLH_DSA):
                assert inp == hashlib.sha256(probe_pq.MESSAGE).digest()
            else:
                assert inp == probe_pq.MESSAGE
            data = hashlib.shake_256(context + inp).digest(length._obj.value)
        self.calls.append("sign")
        out[: len(data)] = data
        length._obj.value = len(data)
        return ck.CKR_OK

    def C_VerifyInit(self, s, mech, key) -> int:  # noqa: N802
        assert s == 3 and key == 11
        self.initialized = int(mech._obj.mechanism), key, self._signature_fields(mech)
        self.calls.append("verify-init")
        return ck.CKR_OK

    def C_Verify(self, s, msg, n, sig, sig_n) -> int:  # noqa: N802
        assert s == 3 and self.initialized is not None
        _, _, context = self.initialized
        assert bytes(sig[:sig_n]) == hashlib.shake_256(context + bytes(msg[:n])).digest(sig_n)
        self.calls.append("verify")
        return ck.CKR_SIGNATURE_INVALID if self.mode == "wrong-effect" else ck.CKR_OK

    def C_DestroyObject(self, s, h) -> int:  # noqa: N802
        assert s == 3
        self.owned.remove(h)
        self.destroyed.append(h)
        return ck.CKR_OK


def _objects(raw: PqDouble) -> OwnedObjects:
    return OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=1),
            sh=3,
            slot_id=1,
            has_mechanism=lambda _: True,
        )
    )


@pytest.mark.parametrize(
    ("param_set", "width"), [("ML-KEM-512", 768), ("ML-KEM-768", 1088), ("ML-KEM-1024", 1568)]
)
def test_kem_single_bounded_call_and_round_trip(tmp_path: Path, param_set: str, width: int) -> None:
    raw = PqDouble(width=width)
    objects = _objects(raw)
    receipts: list[tuple[str, Any]] = []
    try:
        probe_pq.test_mlkem_owned_workflow(
            objects, lambda name, row: receipts.append((name, row)), param_set
        )
    finally:
        objects.close()
    assert raw.calls == [
        "generate",
        "encapsulate",
        "decapsulate",
        "sign-init",
        "sign",
        "sign-init",
        "sign",
    ]
    assert raw.destroyed == [14, 13, 12, 11] and not raw.owned
    observations = [row for tag, row in receipts if tag == "pkcs11_characterization_v2"]
    assert [row["operation"] for row in observations] == [
        "C_GenerateKeyPair",
        "C_EncapsulateKey",
        "C_DecapsulateKey",
        "C_Sign",
        "C_Sign",
    ]
    assert [row["oracle"]["comparison"] for row in observations] == [
        "not_applicable",
        "not_applicable",
        "not_applicable",
        "not_applicable",
        "match",
    ]
    assert all(valid_observation(row) for row in observations)
    assert "same-provider" in observations[-1]["oracle"]["id"]
    node = (
        "src/pkcs11_check/testcases/characterization_disposable/"
        "probe_pq.py::test_mlkem_owned_workflow"
    )
    data = profile_report(
        capture(
            tmp_path / "report.jsonl",
            session(
                phase("setup", node=node),
                phase("call", node=node, facts=observations),
                phase("teardown", node=node),
            ),
        ),
    )
    assert data["source"]["invalid_observations"] == 0
    [actual_attempt] = data["attempts"]
    assert actual_attempt["observations"] == observations
    assert "secret-key-material" not in json.dumps(data)


@pytest.mark.parametrize(
    ("mode", "calls", "stage", "ckr", "comparison", "cleanup"),
    [
        (
            "encap-refused",
            ["generate", "encapsulate"],
            "C_EncapsulateKey",
            ck.CKR_MECHANISM_PARAM_INVALID,
            "not_applicable",
            [12, 11],
        ),
        (
            "decap-refused",
            ["generate", "encapsulate", "decapsulate"],
            "C_DecapsulateKey",
            ck.CKR_MECHANISM_PARAM_INVALID,
            "not_applicable",
            [13, 12, 11],
        ),
        (
            "short",
            ["generate", "encapsulate"],
            "C_EncapsulateKey",
            ck.CKR_OK,
            "mismatch",
            [13, 12, 11],
        ),
        (
            "wrong-effect",
            ["generate", "encapsulate", "decapsulate", "sign-init", "sign", "sign-init", "sign"],
            "C_Sign",
            ck.CKR_OK,
            "mismatch",
            [14, 13, 12, 11],
        ),
    ],
)
def test_kem_keeps_prefix_and_owned_cleanup(
    mode: str, calls: list[str], stage: str, ckr: int, comparison: str, cleanup: list[int]
) -> None:
    raw = PqDouble(mode)
    objects = _objects(raw)
    receipts = []
    try:
        probe_pq.test_mlkem_owned_workflow(
            objects, lambda name, row: receipts.append((name, row)), "ML-KEM-512"
        )
    finally:
        objects.close()
    assert raw.calls == calls and raw.destroyed == cleanup and not raw.owned
    last = receipts[-1][1]
    assert last["operation"] == last["context"]["returned_stage"] == stage
    assert last["ckr"] == ckr and last["oracle"]["comparison"] == comparison


@pytest.mark.parametrize("mode", ["missing-decap", "unadvertised-decap"])
def test_kem_workflow_preflights_later_unavailable_steps_before_creating_keys(mode: str) -> None:
    raw = PqDouble(mode)
    objects = _objects(raw)
    receipts = []
    try:
        with pytest.raises(pytest.skip.Exception):
            probe_pq.test_mlkem_owned_workflow(
                objects, lambda name, row: receipts.append((name, row)), "ML-KEM-512"
            )
    finally:
        objects.close()
    assert raw.calls == [] and raw.destroyed == []
    assert len(receipts) == 1
    assert receipts[-1][1]["operation"] == "C_DecapsulateKey"


@pytest.mark.parametrize("family", ["ML-DSA-44", "SLH-DSA-SHA2-128s"])
@pytest.mark.parametrize("form", ["pure", "external-sha256", "named-sha256"])
@pytest.mark.parametrize("mode", ["match", "wrong-effect"])
def test_pq_signature_forms_and_same_provider_check(family: str, form: str, mode: str) -> None:
    raw = PqDouble(mode)
    objects = _objects(raw)
    receipts = []
    try:
        probe_pq.test_pq_generated_signature(
            objects, lambda name, row: receipts.append((name, row)), family, form
        )
    finally:
        objects.close()
    assert raw.calls == ["generate", "sign-init", "sign", "verify-init", "verify"]
    assert raw.destroyed == [12, 11] and not raw.owned
    observations = [row for _, row in receipts]
    assert all(valid_observation(row) for row in observations)
    assert [row["operation"] for row in observations] == ["C_GenerateKeyPair", "C_Sign", "C_Verify"]
    last = observations[-1]
    assert last["parameters"]["input_length"] == (
        32 if form == "external-sha256" else len(probe_pq.MESSAGE)
    )
    assert last["parameters"]["mechanism_parameters"] == "explicit"
    assert last["oracle"]["comparison"] == ("match" if mode == "match" else "not_applicable")
    assert "same-provider" in last["oracle"]["id"]


@pytest.mark.parametrize(
    "case",
    [
        "missing-output",
        "null-query",
        "wrong-width",
        "foreign-key",
        "persistent",
        "wrong-mechanism",
        "unbound-input",
    ],
)
def test_kem_guard_rejects_non_session_workflow_without_native_call(case: str) -> None:
    raw = PqDouble()
    objects = _objects(raw)
    guard = objects.session.raw
    pair = probe_pq._generate(
        objects,
        probe_pq.CryptoObservation(
            "C_GenerateKeyPair", ck.CKM_ML_KEM_KEY_PAIR_GEN, {}, "keygen", lambda *_: None
        ),
        int(ck.CKP_ML_KEM_512),
        ck.CKA_ENCAPSULATE,
        ck.CKA_DECAPSULATE,
    )
    assert pair == (11, 12)
    public, private = pair
    attributes = dict(probe_pq._SHARED_HMAC_KEY)
    if case == "persistent":
        attributes[ck.CKA_TOKEN] = True
    tpl = template_from_dict(attributes)
    mech = mech_simple(ck.CKM_SHA256_HMAC if case == "wrong-mechanism" else ck.CKM_ML_KEM)
    data = (ctypes.c_ubyte * 768)()
    size = ck.CK_ULONG(7 if case == "wrong-width" else 768)
    handle = ck.CK_OBJECT_HANDLE(0)
    try:
        with pytest.raises(AdmissionError):
            if case == "unbound-input":
                guard.C_DecapsulateKey(
                    3,
                    mech.byref(),
                    private,
                    tpl.ptr,
                    tpl.count,
                    ctypes.cast(data, ck.CK_BYTE_PTR),
                    768,
                    ctypes.byref(handle),
                )
            else:
                guard.C_EncapsulateKey(
                    3,
                    mech.byref(),
                    99 if case == "foreign-key" else public,
                    tpl.ptr,
                    tpl.count,
                    None if case == "null-query" else data,
                    ctypes.byref(size),
                    None if case == "missing-output" else ctypes.byref(handle),
                )
    finally:
        objects.close()
    assert raw.calls == ["generate"] and raw.destroyed == [12, 11]
