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
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.core.characterization.validation import mechanism_text
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple, template_from_dict
from pkcs11_check.raw.recipes import AttrReadResult
from pkcs11_check.testcases._local_verify import hash_ml_dsa_mu, ml_dsa_local
from pkcs11_check.testcases.characterization_disposable import probe_pq
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from pkcs11_check.testcases.characterization_disposable.probe_pq_vectors import load_positive_vector
from tests.test_characterization_native_profile import capture, phase, session


def _official_hashed_signatures() -> list[str]:
    path = Path(probe_pq.__file__).with_name("public_mldsa_signatures.json")
    return list(json.loads(path.read_text(encoding="utf-8"))["vectors"])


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
        if self.mode == "hmac-init-refused" and key == 14:
            return ck.CKR_MECHANISM_INVALID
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


class PqInteropDouble(PqDouble):
    """Call double performing ordinary crypto through the same published host API."""

    def __init__(self, mode: str = "match", width: int = 1088) -> None:
        super().__init__(mode, width)
        self.mlkem = (
            mlkem.MLKEM768PrivateKey if width == 1088 else mlkem.MLKEM1024PrivateKey
        ).from_seed_bytes(bytes(range(64)))
        self.mldsa: (
            mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey | None
        ) = None
        self.imported: bytes | None = None
        self.secret: bytes | None = None

    def C_CreateObject(self, s, attrs, count, output) -> int:  # noqa: N802
        fields = self.attributes(attrs, count)
        assert s == 3 and fields[ck.CKA_TOKEN] == b"\0"
        assert int.from_bytes(fields[ck.CKA_CLASS], sys.byteorder) == ck.CKO_PUBLIC_KEY
        assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_ML_KEM
        assert fields[ck.CKA_ENCAPSULATE] == b"\x01"
        self.imported = fields[ck.CKA_VALUE]
        output._obj.value = 11
        self.owned.add(11)
        self.calls.append("import-public")
        return ck.CKR_OK

    def C_GenerateKeyPair(self, s, mech, pub, pub_n, priv, priv_n, p, q) -> int:  # noqa: N802
        if mech._obj.mechanism == ck.CKM_ML_DSA_KEY_PAIR_GEN:
            parameter = int.from_bytes(
                self.attributes(pub, pub_n)[ck.CKA_PARAMETER_SET], sys.byteorder
            )
            cls = {
                1: mldsa.MLDSA44PrivateKey,
                2: mldsa.MLDSA65PrivateKey,
                3: mldsa.MLDSA87PrivateKey,
            }[parameter]
            self.mldsa = cls.from_seed_bytes(bytes(range(32)))
        return super().C_GenerateKeyPair(s, mech, pub, pub_n, priv, priv_n, p, q)

    def C_GetAttributeValue(self, s, key, attrs, count) -> int:  # noqa: N802
        if count == 2:
            assert (s, key, attrs[0].type, attrs[1].type) == (3, 11, ck.CKA_CLASS, ck.CKA_KEY_TYPE)
            self.calls.append("public-kind")
            if self.mode == "public-identity-refused":
                return ck.CKR_ATTRIBUTE_TYPE_INVALID
            object_class = ck.CKO_PRIVATE_KEY if self.mode == "wrong-class" else ck.CKO_PUBLIC_KEY
            key_kind = ck.CKK_ML_DSA if self.mldsa is not None else ck.CKK_ML_KEM
            if self.mode == "wrong-key-type":
                key_kind = ck.CKK_AES
            for attr, value in zip(attrs, (object_class, key_kind), strict=True):
                assert attr.ulValueLen == ctypes.sizeof(ck.CK_ULONG)
                ctypes.cast(attr.pValue, ctypes.POINTER(ck.CK_ULONG)).contents.value = value
            return ck.CKR_OK
        assert (s, key, count, attrs[0].type) == (3, 11, 1, ck.CKA_VALUE)
        self.calls.append("public-attribute")
        if self.mode == "bad-delivery":
            attrs[0].ulValueLen = ck.CK_UNAVAILABLE_INFORMATION
            return ck.CKR_ATTRIBUTE_TYPE_INVALID
        fixture = self.mldsa if self.mldsa is not None else self.mlkem
        data = fixture.public_key().public_bytes_raw()
        if attrs[0].pValue:
            assert attrs[0].ulValueLen == len(data)
            ctypes.memmove(attrs[0].pValue, data, len(data))
        attrs[0].ulValueLen = len(data)
        return ck.CKR_OK

    def C_EncapsulateKey(self, s, m, key, attrs, n, data, size, out) -> int:  # noqa: N802
        assert self.imported is not None
        cls = mlkem.MLKEM768PublicKey if self.width == 1088 else mlkem.MLKEM1024PublicKey
        self.secret, ciphertext = cls.from_public_bytes(self.imported).encapsulate()
        rv = super().C_EncapsulateKey(s, m, key, attrs, n, data, size, out)
        data[:] = ciphertext
        return rv

    def C_DecapsulateKey(self, s, m, key, attrs, n, data, size, out) -> int:  # noqa: N802
        assert (s, key, m._obj.mechanism) == (3, 12, ck.CKM_ML_KEM)
        self._output_template(attrs, n)
        assert size == self.width
        self.secret = self.mlkem.decapsulate(bytes(data[:size]))
        self.calls.append("decapsulate")
        out._obj.value = 14
        self.owned.add(14)
        return ck.CKR_OK

    def C_Sign(self, s, msg, n, out, length) -> int:  # noqa: N802
        assert s == 3 and out is not None and self.initialized is not None
        mid, key, context = self.initialized
        if mid == ck.CKM_SHA256_HMAC:
            assert key in (13, 14) and self.secret is not None
            answer = hmac.digest(self.secret, bytes(msg[:n]), "sha256")
        elif mid == ck.CKM_ML_DSA:
            assert key == 12 and self.mldsa is not None
            answer = self.mldsa.sign(bytes(msg[:n]), context)
        else:
            assert key == 12 and self.mldsa is not None
            name = mechanism_text(mid).removeprefix("CKM_HASH_ML_DSA").strip("_") or "SHA256"
            public = self.mldsa.public_key().public_bytes_raw()
            mu = hash_ml_dsa_mu(public, name, probe_pq.MESSAGE, context=context)
            answer = self.mldsa.sign_mu(mu)
        if self.mode == "wrong-effect":
            answer = bytes([answer[0] ^ 1]) + answer[1:]
        assert length._obj.value == len(answer)
        out[:] = answer
        self.calls.append("sign")
        return ck.CKR_OK

    def C_Verify(self, s, msg, n, sig, sig_n) -> int:  # noqa: N802
        self.calls.append("verify")
        return ck.CKR_SIGNATURE_INVALID if self.mode == "wrong-effect" else ck.CKR_OK


@pytest.mark.parametrize("form", ["external-sha256", "named-sha384", "named-shake128"])
@pytest.mark.parametrize("mode", ["match", "wrong-effect", "bad-delivery"])
def test_the_host_checks_a_hashed_mldsa_signature(form: str, mode: str) -> None:
    """Without it, a module that signs and verifies in the same wrong way looks right."""
    raw = PqInteropDouble(mode)
    objects = _objects(raw)
    rows = []
    try:
        probe_pq.test_pq_generated_signature(
            objects, lambda _, row: rows.append(row), "ML-DSA-65", form
        )
    finally:
        objects.close()
    assert all(valid_observation(row) for row in rows) and not raw.owned
    made, public, sign, verify = rows
    assert made["operation"] == "C_GenerateKeyPair" and verify["operation"] == "C_Verify"
    assert public["parameters"]["input_form"] == "C_GenerateKeyPair.CKM_ML_DSA_KEY_PAIR_GEN"
    checked = {"match": "match", "wrong-effect": "mismatch", "bad-delivery": "not_applicable"}
    assert (sign["operation"], sign["oracle"]["comparison"]) == ("C_Sign", checked[mode])
    assert sign["parameters"].get("check_method") == (
        None if mode == "bad-delivery" else "independent_implementation"
    )


@pytest.mark.parametrize("vector_id", _official_hashed_signatures())
def test_the_host_accepts_the_official_hashed_signatures(vector_id: str) -> None:
    vector = load_positive_vector(int(vector_id), "ml")
    assert vector.prehash is not None and vector.context is not None
    name = vector.prehash.replace("SHA2-", "SHA").replace("SHAKE-", "SHAKE").replace("-", "_")
    mu = hash_ml_dsa_mu(vector.public, name, vector.message, context=vector.context)
    parameter = probe_pq._SIGNATURES[vector.parameter_set].parameter
    assert ml_dsa_local(parameter, vector.public, mu, vector.signature, is_mu=True)
    other = hash_ml_dsa_mu(vector.public, name, vector.message, context=vector.context + b"x")
    assert not ml_dsa_local(parameter, vector.public, other, vector.signature, is_mu=True)


@pytest.mark.parametrize(("param_set", "width"), [("ML-KEM-768", 1088), ("ML-KEM-1024", 1568)])
@pytest.mark.parametrize("direction", ["encapsulate", "decapsulate"])
@pytest.mark.parametrize("mode", ["match", "wrong-effect"])
def test_mlkem_independent_host_effect_checks_the_actual_output(
    param_set: str,
    width: int,
    direction: str,
    mode: str,
) -> None:
    raw = PqInteropDouble(mode, width)
    objects = _objects(raw)
    receipts = []
    try:
        probe_pq.test_mlkem_independent_public_effect(
            objects,
            lambda name, row: receipts.append((name, row)),
            param_set,
            direction,
        )
    finally:
        objects.close()
    assert not raw.owned
    observations = [row for _, row in receipts]
    assert all(valid_observation(row) for row in observations)
    assert observations[-1]["operation"] == "C_Sign"
    assert observations[-1]["parameters"]["check_method"] == "independent_implementation"
    assert observations[-1]["oracle"]["comparison"] == ("match" if mode == "match" else "mismatch")
    maker = "C_EncapsulateKey" if direction == "encapsulate" else "C_DecapsulateKey"
    assert observations[-2]["operation"] == maker
    assert observations[-1]["parameters"]["input_form"] == f"{maker}.CKM_ML_KEM"
    if direction == "encapsulate":
        assert raw.calls == ["import-public", "encapsulate", "sign-init", "sign"]
    else:
        assert raw.calls[0] == "generate" and raw.calls[-3:] == ["decapsulate", "sign-init", "sign"]
        assert raw.calls.count("public-attribute") >= 2


@pytest.mark.parametrize("param_set", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
@pytest.mark.parametrize("mode", ["match", "wrong-effect", "bad-delivery"])
def test_mldsa_generated_signature_uses_independent_public_key(
    param_set: str,
    mode: str,
) -> None:
    raw = PqInteropDouble(mode)
    objects = _objects(raw)
    receipts = []
    try:
        probe_pq.test_mldsa_generated_signature_checked_by_host(
            objects,
            lambda name, row: receipts.append((name, row)),
            param_set,
        )
    finally:
        objects.close()
    assert raw.destroyed == [12, 11] and not raw.owned and "verify" not in raw.calls
    observations = [row for _, row in receipts]
    assert all(valid_observation(row) for row in observations)
    assert [row["operation"] for row in observations[:2]] == [
        "C_GenerateKeyPair",
        "C_GetAttributeValue",
    ]
    if mode == "bad-delivery":
        assert len(observations) == 2 and "sign" not in raw.calls
        assert observations[-1]["ckr"] == ck.CKR_ATTRIBUTE_TYPE_INVALID
    else:
        assert observations[-1]["parameters"]["check_method"] == "independent_implementation"
        assert observations[-1]["oracle"]["comparison"] == (
            "match" if mode == "match" else "mismatch"
        )


def test_missing_public_attribute_does_not_fall_through_to_conformance(monkeypatch) -> None:
    raw = PqInteropDouble()
    objects = _objects(raw)
    receipts = []

    def read_empty(_raw, _sh, key, kinds, *, verify_delivery):
        assert key == 11 and kinds == [ck.CKA_VALUE] and verify_delivery
        return AttrReadResult()

    def forbid_conformance(*_args, **_kwargs):
        pytest.fail("A plain public-attribute absence must remain a collection error")

    monkeypatch.setattr(probe_pq, "read_attributes", read_empty)
    monkeypatch.setattr(probe_pq, "attr_or_record", forbid_conformance)
    try:
        with pytest.raises(RuntimeError, match="Raw public key attribute delivery was unproved"):
            probe_pq.test_mldsa_generated_signature_checked_by_host(
                objects, lambda name, row: receipts.append((name, row)), "ML-DSA-44"
            )
    finally:
        objects.close()
    assert raw.calls == ["generate"] and raw.destroyed == [12, 11]
    [(_, primary)] = receipts
    assert primary["operation"] == "C_GenerateKeyPair" and primary["ckr"] == ck.CKR_OK


def test_pq_guard_never_reads_generated_private_value() -> None:
    raw = PqInteropDouble()
    objects = _objects(raw)
    pair = probe_pq._generate(
        objects,
        probe_pq.CryptoObservation(
            "C_GenerateKeyPair", ck.CKM_ML_KEM_KEY_PAIR_GEN, {}, "keygen", lambda *_: None
        ),
        int(ck.CKP_ML_KEM_768),
        ck.CKA_ENCAPSULATE,
        ck.CKA_DECAPSULATE,
    )
    assert pair == (11, 12)
    template = template_from_dict({ck.CKA_VALUE: b"x"})
    try:
        with pytest.raises(AdmissionError):
            objects.session.raw.C_GetAttributeValue(3, pair[1], template.ptr, template.count)
    finally:
        objects.close()
    assert raw.calls == ["generate"] and raw.destroyed == [12, 11]


@pytest.mark.parametrize("mode", ["wrong-class", "wrong-key-type"])
def test_guard_proves_public_class_and_key_type_before_value_read(mode: str) -> None:
    raw = PqInteropDouble(mode)
    objects = _objects(raw)
    receipts = []
    try:
        with pytest.raises(AdmissionError):
            probe_pq.test_mldsa_generated_signature_checked_by_host(
                objects, lambda name, row: receipts.append((name, row)), "ML-DSA-44"
            )
    finally:
        objects.close()
    assert raw.calls == ["generate", "public-kind"]
    assert raw.destroyed == [12, 11] and not raw.owned
    [(_, primary)] = receipts
    assert primary["operation"] == "C_GenerateKeyPair" and primary["ckr"] == ck.CKR_OK


def test_native_pq_public_read_distinguishes_identity_refusal_from_value_outcome(tmp_path):
    from pkcs11_check.core.characterization.native_profile import compare_profiles

    profiles = {}
    node = "testcases/characterization_disposable/probe_pq.py::generated_public"
    for mode in ("match", "bad-delivery", "public-identity-refused"):
        raw = PqInteropDouble(mode)
        objects = _objects(raw)
        receipts = []
        try:
            probe_pq.test_mldsa_generated_signature_checked_by_host(
                objects, lambda _name, row: receipts.append(row), "ML-DSA-44"
            )
        finally:
            objects.close()
        if mode == "public-identity-refused":
            assert raw.calls == ["generate", "public-kind"]
        elif mode == "bad-delivery":
            assert "public-attribute" in raw.calls and "sign" not in raw.calls
        assert receipts[0]["operation"] == "C_GenerateKeyPair"
        assert raw.destroyed == [12, 11]
        profiles[mode] = profile_report(
            capture(
                tmp_path / mode,
                session(
                    phase("setup", node=node),
                    phase("call", node=node, facts=receipts),
                    phase("teardown", node=node),
                ),
            )
        )
    attr = {
        row["scope"]["oracle"]: row
        for row in compare_profiles(profiles)
        if row["scope"]["operation"] == "C_GetAttributeValue"
    }
    assert set(attr) == {"standard-pq-public-class-type", "standard-pq-public-key-width"}
    read = attr["standard-pq-public-key-width"]["profiles"]
    assert read["match"]["recorded"] == {"match": 1}
    assert read["bad-delivery"]["recorded"] == {"rejected": 1}
    assert read["public-identity-refused"] is None
    prove = attr["standard-pq-public-class-type"]["profiles"]
    assert prove["public-identity-refused"]["recorded"] == {"rejected": 1}
    assert prove["bad-delivery"] is None and prove["match"] is None


def test_kem_comparison_identity_is_independent_of_sign_refusal():
    rows = []
    for mode in ("match", "hmac-init-refused"):
        objects = _objects(PqDouble(mode))
        receipts = []
        try:
            probe_pq.test_mlkem_owned_workflow(
                objects, lambda name, row: receipts.append(row), "ML-KEM-512"
            )
        finally:
            objects.close()
        rows.append(receipts[-1])
    good, refused = rows
    assert good["parameters"]["check_method"] == "same_provider_round_trip"
    assert good["parameters"] == refused["parameters"]
    assert good["oracle"]["comparison"] == "match"
    assert refused["oracle"]["comparison"] == "not_applicable"
    assert refused["context"]["returned_stage"] == "C_SignInit"


@pytest.mark.parametrize(
    ("parameter_set", "parameter", "width"),
    [
        ("SLH-DSA-SHAKE-128f", ck.CKP_SLH_DSA_SHAKE_128F, 17088),
        ("SLH-DSA-SHA2-192s", ck.CKP_SLH_DSA_SHA2_192S, 16224),
        ("SLH-DSA-SHA2-192f", ck.CKP_SLH_DSA_SHA2_192F, 35664),
        ("SLH-DSA-SHAKE-192f", ck.CKP_SLH_DSA_SHAKE_192F, 35664),
        ("SLH-DSA-SHA2-256s", ck.CKP_SLH_DSA_SHA2_256S, 29792),
        ("SLH-DSA-SHAKE-256s", ck.CKP_SLH_DSA_SHAKE_256S, 29792),
        ("SLH-DSA-SHA2-256f", ck.CKP_SLH_DSA_SHA2_256F, 49856),
        ("SLH-DSA-SHAKE-256f", ck.CKP_SLH_DSA_SHAKE_256F, 49856),
    ],
)
@pytest.mark.parametrize("short", [False, True])
def test_additional_slh_pure_sets_use_exact_public_width_and_owned_pair(
    parameter_set,
    parameter,
    width,
    short,
):
    class PureSlhDouble(PqDouble):
        def C_GenerateKeyPair(self, s, mech, pub, pub_n, priv, priv_n, p, q):  # noqa: N802
            fields = self.attributes(pub, pub_n)
            assert mech._obj.mechanism == ck.CKM_SLH_DSA_KEY_PAIR_GEN
            assert int.from_bytes(fields[ck.CKA_PARAMETER_SET], sys.byteorder) == parameter
            return super().C_GenerateKeyPair(s, mech, pub, pub_n, priv, priv_n, p, q)

        def C_Sign(self, s, msg, n, out, length):  # noqa: N802
            assert s == 3 and length._obj.value == width and len(out) == width
            assert self.initialized == (ck.CKM_SLH_DSA, 12, b"pkcs11-check")
            assert bytes(msg[:n]) == probe_pq.MESSAGE
            output = b"s" * (width - short)
            out[: len(output)] = output
            length._obj.value = len(output)
            self.calls.append("sign")
            return ck.CKR_OK

        def C_Verify(self, s, msg, n, sig, sn):  # noqa: N802
            assert s == 3 and self.initialized == (ck.CKM_SLH_DSA, 11, b"pkcs11-check")
            assert bytes(msg[:n]) == probe_pq.MESSAGE and sn == width
            assert bytes(sig[:sn]) == b"s" * width
            self.calls.append("verify")
            return ck.CKR_OK

    raw = PureSlhDouble()
    objects = _objects(raw)
    receipts = []
    try:
        probe_pq.test_pq_generated_signature(
            objects,
            lambda _, row: receipts.append(row),
            parameter_set,
            "pure",
        )
    finally:
        objects.close()
    assert raw.destroyed == [12, 11] and not raw.owned
    assert all(map(valid_observation, receipts))
    gen, sign, *verify = receipts
    assert gen["operation"] == "C_GenerateKeyPair"
    assert sign["operation"] == "C_Sign"
    assert sign["parameters"]["signature_length"] == width
    assert sign["context"]["returned_length"] == width - short
    assert sign["oracle"]["comparison"] == ("mismatch" if short else "not_applicable")
    if short:
        assert verify == [] and raw.calls == ["generate", "sign-init", "sign"]
    else:
        assert raw.calls == ["generate", "sign-init", "sign", "verify-init", "verify"]
        [result] = verify
        assert result["operation"] == "C_Verify"
        assert result["parameters"]["check_method"] == "same_provider_round_trip"
        assert result["oracle"]["comparison"] == "match"
