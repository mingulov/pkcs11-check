"""Public CAVP AEAD transport expectations against an inert selected 3.2 table."""

import ctypes
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check.core.characterization.admission import valid_prerequisite
from pkcs11_check.core.characterization.choices import module_choices
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_OPS = {"wrap": "C_WrapKey", "unwrap": "C_UnwrapKey"}
_CHECKED = {
    "gcm": bytes.fromhex("93fe7d9e9bfd10348a5606e5cafa73540032a1dc85f1c9786925a2e71d8272dd"),
    "ccm": bytes.fromhex("8e4425ae573974f0f0693a188b525812eef08e3fb15f4227e0d989a4d587a8cf"),
}


class _SelectedDouble:
    def __init__(self, mode, direction, status, older=None):
        from pkcs11_check.testcases.characterization_disposable._ordinary_aead_fixture import (
            ORDINARY_AEAD_VECTORS,
        )

        self.kind = ck.CKM_AES_GCM if mode == "gcm" else ck.CKM_AES_CCM
        self.fixture = ORDINARY_AEAD_VECTORS[self.kind]
        self.host = AESGCM if mode == "gcm" else AESCCM
        self.expected = _CHECKED[mode]
        self.direction, self.status = direction, status
        self.function_table_source = "C_GetFunctionList" if status == "legacy" else "C_GetInterface"
        self.interface_version = "3.1" if status == "wrong-version" else "3.2"
        self.calls = []
        self.keys = {}
        self.older = older  # the answer to the older structure, if only that is known

    def available_function_names(self):
        names = {name for name in dir(self) if name.startswith("C_")}
        return names - {"C_Encrypt"} if self.status == "no-effect" else names

    def selected_function_list_names(self):
        return self.available_function_names() - (
            {_OPS[self.direction]} if self.status == "absent" else set()
        )

    def missing_function_list_names(self):
        return {_OPS[self.direction]} if self.status == "null" else set()

    def C_GetMechanismInfo(self, slot, kind, output):  # noqa: N802
        assert slot == 7
        output._obj.flags = (
            ck.CKF_ENCRYPT
            if kind == ck.CKM_AES_ECB
            else 0
            if self.status == "off-flag"
            else ck.CKF_WRAP | ck.CKF_UNWRAP
        )
        self.calls.append("mechanism-info")
        return ck.CKR_OK

    def C_CreateObject(self, sh, ptr, n, handle):  # noqa: N802
        attrs = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
        assert sh == 3 and attrs[ck.CKA_TOKEN] == attrs[ck.CKA_PRIVATE] == b"\x00"
        assert attrs[ck.CKA_SENSITIVE] == b"\x01"
        if self.keys:
            assert self.direction == "wrap" and attrs[ck.CKA_EXTRACTABLE] == b"\x01"
            assert attrs[ck.CKA_VALUE] == self.fixture.target
        else:
            assert attrs[ck.CKA_EXTRACTABLE] == b"\x00"
            assert attrs[ck.CKA_WRAP if self.direction == "wrap" else ck.CKA_UNWRAP] == b"\x01"
            assert attrs[ck.CKA_VALUE] == self.fixture.kek
        handle._obj.value = 19 + len(self.keys)
        self.keys[handle._obj.value] = attrs[ck.CKA_VALUE]
        self.calls.append("create")
        return ck.CKR_OK

    def _older_params(self, packed):
        """Nonce and AAD from the structure before version 3.2; None if it is another one."""
        gcm = self.kind == ck.CKM_AES_GCM
        struct = ck.CK_GCM_PARAMS if gcm else ck.CK_CCM_PARAMS
        mechanism = packed._obj
        if mechanism.ulParameterLen != ctypes.sizeof(struct):
            return None
        params = struct.from_address(mechanism.pParameter)
        if gcm:
            assert params.ulIvBits == 96 and params.ulTagBits == 128
            nonce = ctypes.string_at(params.pIv, params.ulIvLen)
        else:
            assert params.ulDataLen == 16 and params.ulMACLen == 16
            nonce = ctypes.string_at(params.pNonce, params.ulNonceLen)
        aad = ctypes.string_at(params.pAAD, params.ulAADLen)
        assert nonce == self.fixture.nonce and aad == self.fixture.aad
        return nonce, aad

    def _older_answer(self, packed):
        """What a module says that knows only the older structure; None if it takes it."""
        self.calls.append("transport")
        if self._older_params(packed) is None:
            return ck.CKR_MECHANISM_PARAM_INVALID
        return self.older

    def _checked_params(self, packed):
        if self.older is not None:
            return self._older_params(packed)
        mechanism = packed._obj
        assert mechanism.mechanism == self.kind
        if self.kind == ck.CKM_AES_GCM:
            struct = ck.CK_GCM_WRAP_PARAMS
            params = struct.from_address(mechanism.pParameter)
            assert params.ulIvFixedBits == 0 and params.ivGenerator == ck.CKG_NO_GENERATE
            assert params.ulTagBits == 128
            nonce = ctypes.string_at(params.pIv, params.ulIvLen)
        else:
            struct = ck.CK_CCM_WRAP_PARAMS
            params = struct.from_address(mechanism.pParameter)
            assert params.ulNonceFixedBits == 0 and params.nonceGenerator == ck.CKG_NO_GENERATE
            assert params.ulDataLen == 0 and params.ulMACLen == 16
            nonce = ctypes.string_at(params.pNonce, params.ulNonceLen)
        assert mechanism.ulParameterLen == ctypes.sizeof(struct)
        aad = ctypes.string_at(params.pAAD, params.ulAADLen)
        assert nonce == self.fixture.nonce and aad == self.fixture.aad
        return nonce, aad

    def C_WrapKey(self, sh, mech, kek, target, out, length):  # noqa: N802
        assert (sh, kek, target, len(out), length._obj.value) == (3, 19, 20, 32, 32)
        if self.older is not None and (rv := self._older_answer(mech)):
            return rv
        nonce, aad = self._checked_params(mech)
        self.calls.append("wrap")
        if self.status == "refused":
            return ck.CKR_KEY_NOT_WRAPPABLE
        payload = self.host(self.keys[kek]).encrypt(nonce, self.keys[target], aad)
        assert payload == self.expected and bytes(out) != payload
        if self.status == "partial":
            out[:-1] = payload[:-1]
        elif self.status == "wrong-bytes":
            out[:] = bytes((payload[0] ^ 1,)) + payload[1:]
        elif self.status == "wrong-width":
            length._obj.value = len(payload) - 1
        elif self.status != "untouched":
            out[:] = payload
        return ck.CKR_OK

    def C_UnwrapKey(self, sh, mech, kek, wrapped, size, ptr, n, handle):  # noqa: N802
        assert (sh, kek, size) == (3, 19, 32) and bytes(wrapped[:size]) == self.expected
        attrs = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
        assert ck.CKA_VALUE not in attrs and ck.CKA_VALUE_LEN not in attrs
        assert attrs[ck.CKA_TOKEN] == attrs[ck.CKA_PRIVATE] == attrs[ck.CKA_EXTRACTABLE] == b"\0"
        assert attrs[ck.CKA_SENSITIVE] == attrs[ck.CKA_ENCRYPT] == b"\1"
        if self.older is not None and (rv := self._older_answer(mech)):
            return rv
        nonce, aad = self._checked_params(mech)
        self.calls.append("unwrap")
        if self.status == "refused":
            return ck.CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT
        self.keys[20] = self.host(self.keys[kek]).decrypt(nonce, bytes(wrapped[:size]), aad)
        handle._obj.value = 20
        return ck.CKR_OK

    def C_EncryptInit(self, sh, mech, key):  # noqa: N802
        assert (sh, mech._obj.mechanism, key) == (3, ck.CKM_AES_ECB, 20)
        self.calls.append("effect-init")
        return ck.CKR_OK

    def C_Encrypt(self, sh, data, n, out, size):  # noqa: N802
        assert (sh, n, size._obj.value) == (3, 16, 16)
        cipher = Cipher(algorithms.AES(self.keys[20]), modes.ECB()).encryptor()  # nosec B305
        out[:16] = cipher.update(bytes(data[:n])) + cipher.finalize()
        self.calls.append("effect")
        return ck.CKR_OK

    def C_DestroyObject(self, sh, handle):  # noqa: N802
        assert sh == 3
        self.calls.append(("destroy", handle))
        del self.keys[handle]
        return ck.CKR_OK


def _run(mode, direction, status="ok", older=None, receipts=None):
    from pkcs11_check.testcases.characterization_disposable import probe_ordinary_aead_transport

    raw = _SelectedDouble(mode, direction, status, older)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=7),
            sh=3,
            slot_id=7,
            has_mechanism=lambda _: True,
        )
    )
    receipts = [] if receipts is None else receipts
    try:
        if status in {"legacy", "wrong-version", "null", "absent", "off-flag"}:
            with pytest.raises(pytest.skip.Exception):
                probe_ordinary_aead_transport.test_ordinary_aead_key_transport(
                    objects, lambda name, row: receipts.append(row), raw.kind, direction
                )
        else:
            probe_ordinary_aead_transport.test_ordinary_aead_key_transport(
                objects, lambda name, row: receipts.append(row), raw.kind, direction
            )
    finally:
        objects.close()
    assert not raw.keys
    return raw, receipts


@pytest.mark.parametrize("mode", ("gcm", "ccm"))
@pytest.mark.parametrize("direction", ("wrap", "unwrap"))
def test_known_public_vector_uses_ordinary_ct_and_appended_tag(mode, direction):
    raw, rows = _run(mode, direction)
    assert all(valid_observation(row) for row in rows)
    primary = rows[0]
    assert primary["operation"] == _OPS[direction] and primary["ckr"] == ck.CKR_OK
    assert primary["parameters"]["tag_layout"] == "appended"
    if direction == "wrap":
        assert len(rows) == 1 and primary["oracle"]["comparison"] == "match"
        assert primary["parameters"]["check_method"] == "known_answer"
        assert primary["context"]["returned_length"] == 32
        assert raw.calls == [
            "mechanism-info",
            "mechanism-info",
            "create",
            "create",
            "wrap",
            ("destroy", 20),
            ("destroy", 19),
        ]
    else:
        assert len(rows) == 2 and primary["oracle"]["comparison"] == "not_applicable"
        assert "check_method" not in primary["parameters"]
        assert rows[1]["operation"] == "C_Encrypt" and rows[1]["oracle"]["comparison"] == "match"
        assert rows[1]["parameters"]["check_method"] == "independent_implementation"
        assert raw.calls == [
            "mechanism-info",
            "mechanism-info",
            "create",
            "unwrap",
            "mechanism-info",
            "mechanism-info",
            "effect-init",
            "effect",
            ("destroy", 20),
            ("destroy", 19),
        ]
    assert all(
        value.hex() not in json.dumps(rows)
        for value in (
            raw.fixture.kek,
            raw.fixture.target,
            raw.fixture.nonce,
            raw.fixture.aad,
            raw.expected,
        )
    )


_NAMES = {"gcm": "CK_GCM_PARAMS", "ccm": "CK_CCM_PARAMS"}


@pytest.mark.parametrize("mode", ("gcm", "ccm"))
@pytest.mark.parametrize("direction", ("wrap", "unwrap"))
def test_the_structure_before_version_3_2_is_tried_after_a_refusal(mode, direction):
    raw, rows = _run(mode, direction, older=ck.CKR_OK)
    assert raw.calls.count("transport") == 2
    assert all(map(valid_observation, rows))
    assert rows[0]["operation"] == _OPS[direction] and rows[0]["ckr"] == ck.CKR_OK
    assert rows[0]["context"]["wrap_parameters"] == _NAMES[mode]
    assert rows[0]["context"]["other_parameters_ckr"] == ck.CKR_MECHANISM_PARAM_INVALID
    assert rows[-1]["oracle"]["comparison"] == "match"
    _, [wrong] = _run(mode, "wrap", "wrong-bytes", older=ck.CKR_OK)
    assert wrong["oracle"]["comparison"] == "mismatch"
    profile = {"attempts": [{"observations": rows}]}
    name = f"CKM_AES_{mode.upper()} parameters for wrapping"
    assert module_choices(profile)[name] == f"{_NAMES[mode]} as before version 3.2"


def test_the_structure_of_version_3_2_is_named_as_well():
    _, rows = _run("gcm", "wrap")
    assert rows[0]["context"]["wrap_parameters"] == "CK_GCM_WRAP_PARAMS"
    assert "other_parameters_ckr" not in rows[0]["context"]
    name = "CKM_AES_GCM parameters for wrapping"
    assert module_choices({"attempts": [{"observations": rows}]})[name] == "CK_GCM_WRAP_PARAMS"


@pytest.mark.parametrize("direction", ("wrap", "unwrap"))
def test_a_module_that_refuses_both_structures_reports_the_first_answer(direction):
    raw, [row] = _run("gcm", direction, older=ck.CKR_ARGUMENTS_BAD)
    assert valid_observation(row) and raw.calls.count("transport") == 2
    assert row["ckr"] == ck.CKR_MECHANISM_PARAM_INVALID
    assert row["context"]["wrap_parameters"] == "CK_GCM_WRAP_PARAMS"
    assert row["context"]["other_parameters_ckr"] == ck.CKR_ARGUMENTS_BAD
    assert "CKM_AES_GCM parameters for wrapping" not in module_choices(
        {"attempts": [{"observations": [row]}]}
    )


def test_another_refusal_of_the_older_structure_is_the_result():
    """The module took the structure then, so its answer is about the keys."""
    _, [row] = _run("gcm", "wrap", older=ck.CKR_KEY_NOT_WRAPPABLE)
    assert row["ckr"] == ck.CKR_KEY_NOT_WRAPPABLE and row["behavior"] == "rejected"
    assert row["context"]["wrap_parameters"] == "CK_GCM_PARAMS"
    assert row["context"]["other_parameters_ckr"] == ck.CKR_MECHANISM_PARAM_INVALID


@pytest.mark.parametrize("direction", ("wrap", "unwrap"))
def test_an_unexpected_answer_to_the_older_structure_is_not_lost(direction):
    rows = []
    with pytest.raises(CkrAssertionError) as failed:
        _run("gcm", direction, older=ck.CKR_DEVICE_ERROR, receipts=rows)
    assert failed.value.rv == ck.CKR_DEVICE_ERROR
    assert [row["ckr"] for row in rows] == [ck.CKR_DEVICE_ERROR]


@pytest.mark.parametrize("status", ("legacy", "wrong-version", "absent", "null", "off-flag"))
def test_version_and_ordinary_function_prerequisites_precede_import(status):
    raw, rows = _run("gcm", "wrap", status)
    assert raw.calls == (["mechanism-info"] * 2 if status == "off-flag" else [])
    [row] = rows
    assert valid_prerequisite(row)
    assert row["reason"] == (
        "parameter_abi_unconfirmed"
        if status in {"legacy", "wrong-version"}
        else "mechanism_flag_not_advertised"
        if status == "off-flag"
        else "function_entry_point_unavailable"
    )


def test_literal_wrap_refusal_cannot_invent_length_or_change_recipe():
    _, [positive] = _run("gcm", "wrap")
    _, [refused] = _run("gcm", "wrap", "refused")
    assert valid_observation(refused) and refused["ckr"] == ck.CKR_KEY_NOT_WRAPPABLE
    assert positive["parameters"] == refused["parameters"]
    assert "returned_length" not in refused["context"]


@pytest.mark.parametrize("mode", ("gcm", "ccm"))
@pytest.mark.parametrize(
    ("status", "comparison", "length"),
    (
        ("untouched", "not_applicable", None),
        ("partial", "not_applicable", None),
        ("wrong-bytes", "mismatch", 32),
        ("wrong-width", "mismatch", 31),
    ),
)
def test_success_keeps_only_proved_output_width_and_comparison(mode, status, comparison, length):
    raw, [observed] = _run(mode, "wrap", status)
    assert raw.calls.count("wrap") == 1
    assert valid_observation(observed) and observed["ckr"] == ck.CKR_OK
    assert observed["parameters"]["output_capacity"] == 32
    assert observed["context"].get("returned_length") == length
    assert observed["oracle"]["comparison"] == comparison
    if length is None:
        assert observed["context"]["effect"] == "output-delivery-unproven"
    else:
        assert "effect" not in observed["context"]


def test_unwrap_preserves_success_when_public_effect_is_unavailable():
    raw, [primary] = _run("ccm", "unwrap", "no-effect")
    assert valid_observation(primary) and primary["ckr"] == ck.CKR_OK
    assert primary["context"]["effect"] == "function-unavailable"
    assert raw.calls == [
        "mechanism-info",
        "mechanism-info",
        "create",
        "unwrap",
        ("destroy", 20),
        ("destroy", 19),
    ]


def test_saved_ordinary_rows_separate_nonattempt_refusal_and_authenticated(tmp_path, capsys):
    from pkcs11_check.core.characterization.admission import PREREQUISITE_PROPERTY
    from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY
    from pkcs11_check.report.profile import main
    from tests.test_characterization_native_profile import capture, phase, session
    from tests.test_profile_authenticated_transport import _exercise as authenticated

    outcomes = {
        "ok": None,
        "refused": None,
        "untouched": None,
        "partial": None,
        "wrong-bytes": None,
        "wrong-width": None,
        "wrong-version": "parameter_abi_unconfirmed",
        "null": "function_entry_point_unavailable",
        "off-flag": "mechanism_flag_not_advertised",
    }
    node = (
        "testcases/characterization_disposable/"
        "probe_ordinary_aead_transport.py::test_ordinary_aead_key_transport[wrap-CKM_AES_GCM]"
    )
    args = []
    for index, (label, reason) in enumerate(outcomes.items()):
        _, [row] = _run("gcm", "wrap", label)
        path = capture(
            tmp_path / f"{label}.jsonl",
            session(
                phase("setup", node=node),
                phase(
                    "call",
                    "skipped" if reason else "passed",
                    node=node,
                    duration=index / 10,
                    user_properties=[
                        [PREREQUISITE_PROPERTY if reason else OBSERVATION_PROPERTY, row]
                    ],
                ),
                phase("teardown", node=node),
            ),
        )
        args.extend(("--report", f"{label}={path}"))
    no_cross_credit = (
        "testcases/characterization_disposable/"
        "probe_authenticated_transport.py::test_authenticated_key_transport[wrap-gcm]"
    )
    _, auth_props = authenticated("gcm", "wrap", "normal")
    auth_path = capture(
        tmp_path / "authenticated.jsonl",
        session(
            phase("setup", node=no_cross_credit),
            phase("call", node=no_cross_credit, user_properties=auth_props),
            phase("teardown", node=no_cross_credit),
        ),
    )
    assert main([*args, "--report", f"authenticated={auth_path}", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert not data["input_errors"]
    for label, reason in outcomes.items():
        profile = data["profiles"][label]
        [attempt] = profile["attempts"]
        assert profile["source"]["invalid_observations"] == 0
        if reason:
            assert attempt["collection"] == "skipped" and not attempt["observations"]
            assert attempt["admission"]["reason"] == reason
        else:
            assert attempt["collection"] == "passed" and attempt["admission"] is None
            [observation] = attempt["observations"]
            assert observation["operation"] == "C_WrapKey"
            assert observation["ckr"] == (
                ck.CKR_KEY_NOT_WRAPPABLE if label == "refused" else ck.CKR_OK
            )
            if label in ("untouched", "partial"):
                assert observation["oracle"]["comparison"] == "not_applicable"
                assert observation["context"]["effect"] == "output-delivery-unproven"
                assert "returned_length" not in observation["context"]
            elif label in ("wrong-bytes", "wrong-width"):
                assert observation["oracle"]["comparison"] == "mismatch"
                assert observation["context"]["returned_length"] == (
                    31 if label == "wrong-width" else 32
                )
    operations = {row["scope"]["operation"]: row["profiles"] for row in data["matrix"]}
    assert operations["C_WrapKey"]["ok"]["recorded"] == {"match": 1}
    assert operations["C_WrapKey"]["refused"]["recorded"] == {"rejected": 1}
    assert operations["C_WrapKey"]["authenticated"] is None
    assert operations["C_WrapKeyAuthenticated"]["ok"] is None
    gcm_flags = next(row for row in data["mechanism_matrix"] if "CKM_AES_GCM" in row["names"])
    assert "CKF_WRAP" in gcm_flags["profiles"]["ok"]["operations"]
    assert "CKF_WRAP" not in (gcm_flags["profiles"].get("authenticated") or {}).get(
        "operations", {}
    )


@pytest.mark.parametrize("shape", ("authenticated-abi", "role-reversal", "wrong-capacity"))
def test_guard_keeps_ordinary_call_in_its_reviewed_host_shape(shape):
    from pkcs11_check.core.characterization.disposable_admission import AdmissionError
    from pkcs11_check.raw.pack import mech_gcm_message, mech_gcm_wrap
    from pkcs11_check.raw.recipes import import_secret_key
    from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import _OWNED

    mock = _SelectedDouble("gcm", "wrap", "ok")
    raw = SessionObjectGuard(mock, session=3, slot=7)
    fixture = mock.fixture
    kek = import_secret_key(raw, 3, ck.CKK_AES, fixture.kek, {**_OWNED, ck.CKA_WRAP: True})
    target = import_secret_key(
        raw, 3, ck.CKK_AES, fixture.target, {**_OWNED, ck.CKA_EXTRACTABLE: True}
    )
    mechanism = (
        mech_gcm_message(ck.CKM_AES_GCM, fixture.nonce)
        if shape == "authenticated-abi"
        else mech_gcm_wrap(ck.CKM_AES_GCM, fixture.nonce, aad=fixture.aad)
    )
    width = 32 if shape != "wrong-capacity" else 31
    first, second = (target, kek) if shape == "role-reversal" else (kek, target)
    try:
        with pytest.raises(AdmissionError):
            raw.C_WrapKey(
                3,
                mechanism.byref(),
                first,
                second,
                (ck.CK_BYTE * width)(),
                ctypes.byref(ck.CK_ULONG(width)),
            )
        assert mock.calls == ["create", "create"]
    finally:
        assert raw.C_DestroyObject(3, target) == raw.C_DestroyObject(3, kek) == ck.CKR_OK
