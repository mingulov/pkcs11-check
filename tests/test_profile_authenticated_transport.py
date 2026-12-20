"""Bounded positive AEAD transport expectations against an inert raw table."""

import ctypes
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check.core.characterization.admission import valid_prerequisite
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import _WRAP_TARGET
from tests.test_characterization_native_profile import capture, phase, session

_AAD = b"profile-aead-wrap"
_OPS = {"wrap": "C_WrapKeyAuthenticated", "unwrap": "C_UnwrapKeyAuthenticated"}


class TransportDouble:
    def __init__(self, mode, direction, status):
        self.alg = AESGCM if mode == "gcm" else AESCCM
        self.struct = ck.CK_GCM_MESSAGE_PARAMS if mode == "gcm" else ck.CK_CCM_MESSAGE_PARAMS
        self.kind = ck.CKM_AES_GCM if mode == "gcm" else ck.CKM_AES_CCM
        self.operation = _OPS[direction]
        self.direction, self.status = direction, status
        self.function_table_source = "C_GetFunctionList" if status == "legacy" else "C_GetInterface"
        self.interface_version = "3.1" if status == "wrong-version" else "3.2"
        self.keys = {}
        self.calls = []

    def available_function_names(self):
        # Includes an inert placeholder under NULL, so availability alone is not proof.
        names = {name for name in dir(self) if name.startswith("C_")}
        return names - {"C_Encrypt"} if self.status == "no-effect" else names

    def selected_function_list_names(self):
        return self.available_function_names() - (
            {self.operation} if self.status == "absent" else set()
        )

    def missing_function_list_names(self):
        return {self.operation} if self.status == "null" else set()

    def C_CreateObject(self, sh, ptr, n, handle):  # noqa: N802
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
        assert sh == 3 and fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == b"\x00"
        assert fields[ck.CKA_SENSITIVE] == b"\x01" and len(fields[ck.CKA_VALUE]) == 16
        role = ck.CKA_WRAP if self.direction == "wrap" else ck.CKA_UNWRAP
        if self.keys:
            assert self.direction == "wrap" and fields[ck.CKA_EXTRACTABLE] == b"\x01"
            assert fields[ck.CKA_VALUE] == _WRAP_TARGET
        else:
            assert fields[role] == b"\x01" and fields[ck.CKA_EXTRACTABLE] == b"\x00"
        handle._obj.value = 19 + len(self.keys)
        self.keys[handle._obj.value] = fields[ck.CKA_VALUE]
        self.calls.append("create")
        return ck.CKR_OK

    def _parameters(self, packed):
        mech = packed._obj
        assert mech.mechanism == self.kind and mech.ulParameterLen == ctypes.sizeof(self.struct)
        param = self.struct.from_address(mech.pParameter)
        if self.struct is ck.CK_GCM_MESSAGE_PARAMS:
            assert (param.ulIvLen, param.ulIvFixedBits, param.ivGenerator) == (
                12,
                0,
                ck.CKG_NO_GENERATE,
            )
            assert param.ulTagBits == 128
            return ctypes.string_at(param.pIv, 12), param.pTag
        assert (param.ulNonceLen, param.ulNonceFixedBits, param.nonceGenerator) == (
            12,
            0,
            ck.CKG_NO_GENERATE,
        )
        assert param.ulDataLen == 0 and param.ulMACLen == 16
        return ctypes.string_at(param.pNonce, 12), param.pMAC

    def C_WrapKeyAuthenticated(self, sh, mech, kek, target, aad, naad, out, length):  # noqa: N802
        assert (sh, kek, target, len(out), length._obj.value) == (3, 19, 20, 16, 16)
        nonce, tag = self._parameters(mech)
        assert bytes(aad[:naad]) == _AAD
        if self.status == "refused":
            self.calls.append("wrap-authenticated")
            return ck.CKR_KEY_NOT_WRAPPABLE  # Count untouched, still caller capacity.
        expected = self.alg(self.keys[kek]).encrypt(nonce, self.keys[target], _AAD)
        assert bytes(out) != expected[:16] and ctypes.string_at(tag, 16) != expected[16:]
        out[:16] = expected[:16]
        if self.status != "omitted-tag":
            ctypes.memmove(tag, expected[16:], 16)
        length._obj.value = 16
        if self.status == "moved-tag-pointer":
            param = self.struct.from_address(mech._obj.pParameter)
            if self.struct is ck.CK_GCM_MESSAGE_PARAMS:
                param.pTag = 1  # Inert output contrast, never dereferenced.
            else:
                param.pMAC = 1
        self.calls.append("wrap-authenticated")
        return ck.CKR_OK

    def C_UnwrapKeyAuthenticated(self, sh, mech, kek, data, n, ptr, count, aad, naad, key):  # noqa: N802
        assert (sh, kek, n, key._obj.value) == (3, 19, 16, 0)
        nonce, tag = self._parameters(mech)
        assert bytes(aad[:naad]) == _AAD
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:count]}
        assert ck.CKA_VALUE not in fields
        assert (
            fields[ck.CKA_EXTRACTABLE] == fields[ck.CKA_PRIVATE] == fields[ck.CKA_TOKEN] == b"\x00"
        )
        assert fields[ck.CKA_SENSITIVE] == fields[ck.CKA_ENCRYPT] == b"\x01"
        clear = self.alg(self.keys[kek]).decrypt(
            nonce, bytes(data[:n]) + ctypes.string_at(tag, 16), _AAD
        )
        assert clear == _WRAP_TARGET
        self.keys[20] = clear
        key._obj.value = 20
        self.calls.append("unwrap-authenticated")
        return ck.CKR_OK

    def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
        assert slot == 7 and kind in (self.kind, ck.CKM_AES_ECB)
        ptr._obj.flags = ck.CKF_ENCRYPT if kind == ck.CKM_AES_ECB else 0
        return ck.CKR_OK

    def C_EncryptInit(self, sh, mech, key):  # noqa: N802
        assert (sh, mech._obj.mechanism, key) == (3, ck.CKM_AES_ECB, 20)
        self.calls.append("effect-init")
        return ck.CKR_OK

    def C_Encrypt(self, sh, data, n, out, size):  # noqa: N802
        assert sh == 3 and n == 16 and size._obj.value == 16
        # Independent public-data effect of the inert positive unwrap fixture.
        cipher = Cipher(algorithms.AES(self.keys[20]), modes.ECB()).encryptor()  # nosec B305
        out[:16] = cipher.update(bytes(data[:n])) + cipher.finalize()
        self.calls.append("effect")
        return ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert sh == 3
        del self.keys[key]
        self.calls.append(("destroy", key))
        return ck.CKR_OK


def _exercise(mode, direction, status="normal"):
    from importlib.util import find_spec

    from pkcs11_check.testcases import characterization_disposable as pkg

    assert find_spec(f"{pkg.__name__}.probe_authenticated_transport"), (
        "No authenticated transport recipes"
    )
    from pkcs11_check.testcases.characterization_disposable import (
        probe_authenticated_transport as p,
    )

    raw = TransportDouble(mode, direction, status)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=7),
            sh=3,
            slot_id=7,
            has_mechanism=lambda _: True,
        )
    )
    props = []
    try:
        if status in {"absent", "null", "legacy", "wrong-version"}:
            with pytest.raises(pytest.skip.Exception):
                p.test_authenticated_key_transport(
                    objects, lambda name, row: props.append((name, row)), mode, direction
                )
        else:
            p.test_authenticated_key_transport(
                objects, lambda name, row: props.append((name, row)), mode, direction
            )
    finally:
        objects.close()
    assert not raw.keys
    return raw, props


@pytest.mark.parametrize("mode", ["gcm", "ccm"])
@pytest.mark.parametrize("direction", ["wrap", "unwrap"])
def test_authenticated_positive_native_shapes_and_aes_effect(mode, direction):
    raw, props = _exercise(mode, direction)
    rows = [r for tag, r in props if tag == "pkcs11_characterization_v2"]
    assert rows and all(map(valid_observation, rows))
    assert rows[0]["operation"] == rows[0]["context"]["returned_stage"] == _OPS[direction]
    if direction == "wrap":
        assert raw.calls == [
            "create",
            "create",
            "wrap-authenticated",
            ("destroy", 20),
            ("destroy", 19),
        ]
        assert rows[0]["oracle"]["comparison"] == "match"
    else:
        assert raw.calls == [
            "create",
            "unwrap-authenticated",
            "effect-init",
            "effect",
            ("destroy", 20),
            ("destroy", 19),
        ]
        assert rows[0]["oracle"]["comparison"] == "not_applicable"
        assert rows[1]["operation"] == "C_Encrypt" and rows[1]["oracle"]["comparison"] == "match"
    assert rows[-1]["parameters"]["check_method"] == "independent_implementation"


@pytest.mark.parametrize("status", ["legacy", "wrong-version", "absent", "null"])
def test_only_confirmed_nonnull_selected_v32_entry_can_import_objects(status):
    raw, [(tag, row)] = _exercise("gcm", "wrap", status)
    assert raw.calls == [] and tag == "pkcs11_admission_v2" and valid_prerequisite(row)
    assert row["reason"] == (
        "function_entry_point_unavailable"
        if status in {"absent", "null"}
        else "parameter_abi_unconfirmed"
    )


def test_omitted_tag_does_not_match_even_if_ciphertext_matches():
    _, [(_, row)] = _exercise("ccm", "wrap", "omitted-tag")
    assert row["ckr"] == ck.CKR_OK and row["oracle"]["comparison"] == "mismatch"


def test_unwrap_prefix_is_kept_without_its_companion_effect(tmp_path, capsys):
    from pkcs11_check.report.profile import main

    raw, props = _exercise("gcm", "unwrap", "no-effect")
    rows = [r for tag, r in props if tag == "pkcs11_characterization_v2"]
    [row] = rows
    assert valid_observation(row)
    assert row["operation"] == "C_UnwrapKeyAuthenticated" and row["ckr"] == ck.CKR_OK
    assert row["context"]["effect"] == "function-unavailable"
    assert raw.calls == ["create", "unwrap-authenticated", ("destroy", 20), ("destroy", 19)]
    node = (
        "src/pkcs11_check/testcases/characterization_disposable/"
        "probe_authenticated_transport.py::test_authenticated_key_transport[unwrap-gcm]"
    )
    p = tmp_path / "positive.jsonl"
    capture(
        p,
        session(
            phase("setup", node=node),
            phase("call", node=node, facts=rows),
            phase("teardown", node=node),
        ),
    )
    assert main(["--report", str(p), "--json"]) == 0
    assert "C_UnwrapKeyAuthenticated" in capsys.readouterr().out


@pytest.mark.parametrize("status", ["legacy", "null"])
def test_native_report_keeps_abi_and_function_prerequisites_distinct(tmp_path, status):
    from pkcs11_check.core.characterization.native_profile import profile_report

    _, props = _exercise("ccm", "wrap", status)
    expected = props[0][1]
    node = (
        "src/pkcs11_check/testcases/characterization_disposable/"
        "probe_authenticated_transport.py::test_authenticated_key_transport[wrap-ccm]"
    )
    output = capture(
        tmp_path / "not-attempted.jsonl",
        session(
            phase("setup", node=node),
            phase("call", "skipped", node=node, user_properties=props),
            phase("teardown", node=node),
        ),
    )
    data = profile_report(output)
    [attempt] = data["attempts"]
    assert attempt["observations"] == []
    assert attempt["collection"] == "skipped"
    assert attempt["admission"] == expected


def test_wrap_refusal_does_not_report_untouched_caller_length():
    _, [(_, row)] = _exercise("gcm", "wrap", "refused")
    assert row["ckr"] == ck.CKR_KEY_NOT_WRAPPABLE and valid_observation(row)
    assert row["parameters"]["output_capacity"] == 16
    assert row["parameters"]["check_method"] == "independent_implementation"
    assert "returned_length" not in row["context"]
    assert row["oracle"]["comparison"] == "not_applicable"


@pytest.mark.parametrize("mode", ["gcm", "ccm"])
def test_wrap_retains_original_tag_storage_and_does_not_follow_replaced_pointer(mode):
    _, [(_, row)] = _exercise(mode, "wrap", "moved-tag-pointer")
    assert row["ckr"] == ck.CKR_OK and valid_observation(row)
    assert row["oracle"]["comparison"] == "mismatch"
