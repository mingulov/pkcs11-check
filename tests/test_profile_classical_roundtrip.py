"""One ordinary classical signature round trip through inert PKCS #11 calls."""

import ctypes
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_MESSAGE = b"pkcs11-check positive XEdDSA signature v1"
_SIGNATURE = bytes(range(64))


class XEdSignatureDouble:
    generator = ck.CKM_EC_MONTGOMERY_KEY_PAIR_GEN
    curve_params = b"\x06\x03\x2b\x65\x6e"
    message = _MESSAGE
    signature = _SIGNATURE

    def __init__(self, mode):
        self.mode = mode
        self.calls = []
        self.sign_mechanism = None

    def available_function_names(self):
        names = {
            "C_GenerateKeyPair",
            "C_GetMechanismInfo",
            "C_DestroyObject",
            "C_SignInit",
            "C_Sign",
            "C_VerifyInit",
            "C_Verify",
        }
        if self.mode == "missing-verify":
            names.remove("C_Verify")
        if self.mode == "missing-destroy":
            names.remove("C_DestroyObject")
        return names

    def C_GetMechanismInfo(self, slot, kind, output):  # noqa: N802
        assert (slot, kind) == (7, self.generator)
        output._obj.flags = ck.CKF_GENERATE_KEY_PAIR
        return ck.CKR_OK

    def C_GenerateKeyPair(self, sh, mech, pub, pn, priv, sn, out_pub, out_priv):  # noqa: N802
        self.calls.append("generate")
        assert sh == 3 and mech._obj.mechanism == self.generator
        assert mech._obj.ulParameterLen == 0 and not mech._obj.pParameter
        public = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in pub[:pn]}
        private = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in priv[:sn]}
        assert public == {
            ck.CKA_PRIVATE: b"\0",
            ck.CKA_TOKEN: b"\0",
            ck.CKA_VERIFY: b"\1",
            ck.CKA_EC_PARAMS: self.curve_params,
        }
        assert private == {
            ck.CKA_TOKEN: b"\0",
            ck.CKA_PRIVATE: b"\0",
            ck.CKA_SENSITIVE: b"\1",
            ck.CKA_EXTRACTABLE: b"\0",
            ck.CKA_SIGN: b"\1",
        }
        if self.mode == "generate-refused":
            return ck.CKR_TEMPLATE_INCONSISTENT
        out_pub._obj.value = 19
        out_priv._obj.value = 31
        return ck.CKR_OK

    def _parameter(self, mech):
        structure = mech._obj
        assert structure.mechanism == ck.CKM_XEDDSA
        assert structure.ulParameterLen == ctypes.sizeof(ck.CK_XEDDSA_PARAMS)
        return ck.CK_XEDDSA_PARAMS.from_address(structure.pParameter)

    def _assert_mechanism(self, mech):
        assert self._parameter(mech).hash == ck.CKM_SHA512

    def _modify_sign_parameter(self):
        self._parameter(self.sign_mechanism).hash = ck.CKM_SHA256

    def C_SignInit(self, sh, mech, handle):  # noqa: N802
        self.calls.append("sign-init")
        assert (sh, handle) == (3, 31)
        self._assert_mechanism(mech)
        self.sign_mechanism = mech
        return ck.CKR_OK

    def C_Sign(self, sh, data, n, signature, length):  # noqa: N802
        self.calls.append("sign")
        assert sh == 3 and bytes(data[:n]) == self.message
        width = len(self.signature)
        assert length._obj.value == len(signature) == width
        if self.mode == "short-buffer":
            length._obj.value = width + 1
            return ck.CKR_BUFFER_TOO_SMALL
        n = width - 1 if self.mode == "short-signature" else width
        signature[:n] = self.signature[:n]
        length._obj.value = n
        assert self.sign_mechanism is not None
        # The Verify init must get a fresh input structure, not the one
        # delivered to Sign init even if that call changed its fields.
        self._modify_sign_parameter()
        return ck.CKR_OK

    def C_VerifyInit(self, sh, mech, handle):  # noqa: N802
        self.calls.append("verify-init")
        assert (sh, handle) == (3, 19)
        self._assert_mechanism(mech)
        return ck.CKR_OK

    def C_Verify(self, sh, data, n, signature, width):  # noqa: N802
        self.calls.append("verify")
        assert sh == 3 and bytes(data[:n]) == self.message
        assert width == len(self.signature) and bytes(signature[:width]) == self.signature
        return ck.CKR_SIGNATURE_INVALID if self.mode == "verify-refused" else ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert sh == 3
        self.calls.append(("destroy", key))
        return ck.CKR_OK


@pytest.mark.parametrize("curve", ("X25519", "X448"))
@pytest.mark.parametrize(
    "mode,ops,terminal_ckr",
    [
        ("ok", ("C_GenerateKeyPair", "C_Sign", "C_Verify"), ck.CKR_OK),
        ("verify-refused", ("C_GenerateKeyPair", "C_Sign", "C_Verify"), ck.CKR_SIGNATURE_INVALID),
        ("generate-refused", ("C_GenerateKeyPair",), ck.CKR_TEMPLATE_INCONSISTENT),
        ("short-signature", ("C_GenerateKeyPair", "C_Sign"), ck.CKR_OK),
        ("short-buffer", ("C_GenerateKeyPair", "C_Sign"), ck.CKR_BUFFER_TOO_SMALL),
        ("missing-verify", (), None),
        ("missing-destroy", (), None),
    ],
)
def test_xeddsa_reports_production_and_same_provider_check_separately(
    mode, ops, terminal_ckr, curve
):
    from pkcs11_check.testcases.characterization_disposable import probe_classical_roundtrip as p

    class XEd448Double(XEdSignatureDouble):
        curve_params = b"\x06\x03\x2b\x65\x6f"
        signature = bytes(range(114))

    check = p.test_xeddsa_x25519_roundtrip if curve == "X25519" else p.test_xeddsa_x448_roundtrip
    provider = XEdSignatureDouble(mode) if curve == "X25519" else XEd448Double(mode)
    guard = SessionObjectGuard(provider, session=3, slot=7)
    objects = OwnedObjects(
        SimpleNamespace(raw=guard, sh=3, slot_id=7, has_mechanism=lambda _: True)
    )
    receipts = []
    record = lambda tag, row: receipts.append((tag, row))  # noqa: E731
    try:
        if mode.startswith("missing"):
            with pytest.raises(pytest.skip.Exception):
                check(objects, record)
        else:
            check(objects, record)
    finally:
        objects.close()
    measured = [row for tag, row in receipts if tag == OBSERVATION_PROPERTY]
    assert all(valid_observation(row) for row in measured)
    assert tuple(row["operation"] for row in measured) == ops
    if mode.startswith("missing"):
        [(tag, row)] = [(t, r) for t, r in receipts if t != OBSERVATION_PROPERTY]
        assert tag == "pkcs11_admission_v2" and row["operation_attempted"] is False
        assert row["prerequisite"] == (
            "C_Verify" if mode == "missing-verify" else "C_DestroyObject"
        )
    if mode.startswith("missing"):
        assert not provider.calls
        return
    assert measured[-1]["ckr"] == terminal_ckr
    if mode == "generate-refused":
        assert provider.calls == ["generate"]
        return
    if mode == "short-buffer":
        signature = measured[1]
        assert signature["context"]["cleanup_deferred_to_session_close"] is True
        assert signature["context"]["returned_length"] == len(provider.signature) + 1
        assert guard.is_destroy_deferred(31)
        assert provider.calls == ["generate", "sign-init", "sign", ("destroy", 19)]
        return
    assert provider.calls[-2:] == [("destroy", 31), ("destroy", 19)]
    if not ops or ops[-1] != "C_Verify":
        assert "verify" not in provider.calls
        assert measured[1]["oracle"]["comparison"] == (
            "mismatch" if mode == "short-signature" else "not_applicable"
        )
        return
    assert measured[1]["oracle"]["comparison"] == "not_applicable"
    assert measured[2]["parameters"]["check_method"] == "same_provider_round_trip"
    assert measured[2]["parameters"]["digest_name"] == "sha512"
    assert measured[2]["oracle"]["comparison"] == ("match" if mode == "ok" else "not_applicable")


_EDWARDS_CONTEXTS = (
    ("ed25519ctx", "Ed25519ctx", b"foo"),
    ("ed25519ph", "Ed25519ph", b""),
    ("ed25519ph-context", "Ed25519ph", b"foo"),
    ("ed448", "Ed448", b""),
    ("ed448-context", "Ed448", b"foo"),
    ("ed448ph", "Ed448ph", b""),
    ("ed448ph-context", "Ed448ph", b"foo"),
)


@pytest.mark.parametrize(
    "recipe_id,scheme,context", _EDWARDS_CONTEXTS, ids=[row[0] for row in _EDWARDS_CONTEXTS]
)
def test_edwards_contextual_sign_and_verify_use_the_same_public_parameters(
    recipe_id, scheme, context
):
    from pkcs11_check.testcases.characterization_disposable import probe_classical_roundtrip as p

    check = p.test_eddsa_generated_context_roundtrip
    curve25519 = scheme.startswith("Ed25519")
    prehash = scheme.endswith("ph")

    class EdwardsSignatureDouble(XEdSignatureDouble):
        generator = ck.CKM_EC_EDWARDS_KEY_PAIR_GEN
        curve_params = b"\x13\x0cedwards25519" if curve25519 else b"\x13\x0aedwards448"
        message = b"pkcs11-check positive RFC 8032 signature v1"
        signature = bytes(range(64 if curve25519 else 114))

        def _parameter(self, mech):
            structure = mech._obj
            assert structure.mechanism == ck.CKM_EDDSA
            assert structure.ulParameterLen == ctypes.sizeof(ck.CK_EDDSA_PARAMS)
            return ck.CK_EDDSA_PARAMS.from_address(structure.pParameter)

        def _assert_mechanism(self, mech):
            abi = self._parameter(mech)
            assert abi.phFlag == prehash and abi.ulContextDataLen == len(context)
            if context:
                assert ctypes.string_at(abi.pContextData, len(context)) == context
            else:
                assert not abi.pContextData

        def _modify_sign_parameter(self):
            self._parameter(self.sign_mechanism).phFlag = not prehash

    verify_parameters = []
    for mode in ("ok", "verify-refused"):
        module = EdwardsSignatureDouble(mode)
        objects = OwnedObjects(
            SimpleNamespace(
                raw=SessionObjectGuard(module, session=3, slot=7),
                sh=3,
                slot_id=7,
                has_mechanism=lambda _: True,
            )
        )
        records = []
        try:
            check(objects, lambda _, receipt: records.append(receipt), recipe_id)
        finally:
            objects.close()
        assert module.calls == [
            "generate",
            "sign-init",
            "sign",
            "verify-init",
            "verify",
            ("destroy", 31),
            ("destroy", 19),
        ]
        generation, sign, verify = records
        assert all(valid_observation(row) for row in records)
        assert generation["operation"] == "C_GenerateKeyPair"
        assert sign["operation"] == "C_Sign" and sign["oracle"]["comparison"] == "not_applicable"
        assert sign["parameters"]["input_form"] == "provider_message"
        assert verify["operation"] == "C_Verify"
        assert verify["ckr"] == (ck.CKR_OK if mode == "ok" else ck.CKR_SIGNATURE_INVALID)
        assert verify["oracle"]["comparison"] == ("match" if mode == "ok" else "not_applicable")
        for receipt in (sign, verify):
            params = receipt["parameters"]
            assert params["parameter_set"] == scheme and params["context_length"] == len(context)
            assert params["signature_length"] == len(module.signature)
            assert params["key_type"] == "CKK_EC_EDWARDS"
            assert params["key_encoding"] == "rfc8032-curve-name"
            if prehash:
                assert params["digest_name"] == ("sha512" if curve25519 else "shake256")
            else:
                assert "digest_name" not in params
        assert verify["parameters"]["check_method"] == "same_provider_round_trip"
        verify_parameters.append(verify["parameters"])
    assert verify_parameters[0] == verify_parameters[1]


def test_xeddsa_literal_sign_and_roundtrip_verify_keep_separate_offline_receipts(tmp_path, capsys):
    import json

    from pkcs11_check.report.profile import main
    from pkcs11_check.testcases.characterization_disposable import probe_classical_roundtrip as p
    from tests.test_characterization_native_profile import capture, phase, session

    args = []
    node = (
        "src/pkcs11_check/testcases/characterization_disposable/"
        "probe_classical_roundtrip.py::test_xeddsa_x25519_roundtrip"
    )
    for mode in ("ok", "verify-refused"):
        module = XEdSignatureDouble(mode)
        objects = OwnedObjects(
            SimpleNamespace(
                raw=SessionObjectGuard(module, session=3, slot=7),
                sh=3,
                slot_id=7,
                has_mechanism=lambda _: True,
            )
        )
        records = []
        try:
            p.test_xeddsa_x25519_roundtrip(objects, lambda _, receipt: records.append(receipt))
        finally:
            objects.close()
        report = tmp_path / f"{mode}.jsonl"
        capture(
            report,
            session(
                phase("setup", node=node),
                phase("call", node=node, facts=records),
                phase("teardown", node=node),
            ),
        )
        args.extend(("--report", f"{mode}={report}"))

    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert not data["input_errors"]
    for profile in data["profiles"].values():
        assert profile["source"]["invalid_observations"] == 0
        [attempt] = profile["attempts"]
        assert attempt["collection"] == "passed"
        assert [r["operation"] for r in attempt["observations"]] == [
            "C_GenerateKeyPair",
            "C_Sign",
            "C_Verify",
        ]
    by_operation = {row["scope"]["operation"]: row["profiles"] for row in data["matrix"]}
    assert by_operation["C_Sign"]["ok"]["recorded"] == {"returned": 1}
    assert by_operation["C_Sign"]["verify-refused"]["recorded"] == {"returned": 1}
    assert by_operation["C_Verify"]["ok"]["recorded"] == {"match": 1}
    assert by_operation["C_Verify"]["verify-refused"]["recorded"] == {"mismatch": 1}
    pairs = data["coverage"]["ok"]["operation_pairs"]
    # The round trip is one check of the signature and of the verification.
    assert pairs["round_trip_only"] == 2 and pairs["independently_matched"] == 0
    for extra in ([], ["--summary"]):
        assert main([*args, *extra]) == 0
        rendered = capsys.readouterr().out
        assert "CKM_XEDDSA" in rendered and "C_Verify" in rendered
