"""Profile-only AES-GCM capacity, IV and oracle binding controls."""

import ctypes
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check.core.characterization.admission import ERROR_PROPERTY
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import import_secret_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from pkcs11_check.testcases.characterization_disposable.probe_aes import aes_vector

_VECTOR = aes_vector("gcm", "aes_gcm_128_with_aad")
_KEY = bytes.fromhex(_VECTOR["key_hex"])
_PLAIN = bytes.fromhex(_VECTOR["plaintext_hex"])
_IV = bytes.fromhex(_VECTOR["params"]["iv_hex"])
_AAD = bytes.fromhex(_VECTOR["params"]["aad_hex"])
_CIPHER = bytes.fromhex(_VECTOR["ciphertext_hex"] + _VECTOR["tag_hex"])
_CHANGED = b"test-nonce12"


class Module:
    def __init__(self, mode):
        self.mode = mode
        self.calls = []
        self.destroyed = []
        self.destroy_attempts = []
        self.cancels = []
        self.next_key = 71
        self.pending = False
        self.drains = []

    def C_CreateObject(self, sh, attrs, count, output):  # noqa: N802
        assert sh == 7
        key = next(a for a in attrs[:count] if a.type == ck.CKA_VALUE)
        assert ctypes.string_at(key.pValue, key.ulValueLen) == _KEY
        output._obj.value = self.next_key
        self.next_key += 1
        return ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert sh == 7 and 70 <= key < self.next_key
        self.destroy_attempts.append(key)
        if self.pending and key == 71:
            return ck.CKR_OPERATION_ACTIVE
        self.destroyed.append(key)
        return ck.CKR_OK

    def available_function_names(self):
        return {"C_SessionCancel"} if self.mode.startswith("cancel-") else set()

    def C_SessionCancel(self, sh, flags):  # noqa: N802
        assert sh == 7 and self.pending
        self.cancels.append(flags)
        if self.mode == "cancel-error":
            return ck.CKR_OPERATION_CANCEL_FAILED
        self.pending = False
        return ck.CKR_OK

    def C_EncryptInit(self, sh, mechanism, key):  # noqa: N802
        assert sh == 7 and key == 71 and mechanism._obj.mechanism == ck.CKM_AES_GCM
        params = ctypes.cast(
            mechanism._obj.pParameter, ctypes.POINTER(ck.CK_AES_GCM_PARAMS)
        ).contents
        self.p = params
        self.buf = params.pIv
        assert ctypes.string_at(params.pAAD, params.ulAADLen) == _AAD
        assert params.ulTagBits == 128
        self.initial_iv = ctypes.string_at(self.buf, 12)
        self.initial = (int(params.ulIvLen), int(params.ulIvBits))
        if self.mode in ("init-write", "init-refuse", "stale", "device"):
            ctypes.memmove(self.buf, _CHANGED, 12)
            params.ulIvLen = 12
        if self.mode == "init-refuse":
            return ck.CKR_MECHANISM_PARAM_INVALID
        return ck.CKR_OK

    C_DecryptInit = C_EncryptInit

    def _output(self, data, n, out, length, encrypt):
        assert bytes(data[:n]) == (_PLAIN if encrypt else _CIPHER)
        capacity = length._obj.value if out is not None else None
        if self.pending:
            self.drains.append(capacity)
            assert capacity == 64
            if self.mode in ("drain-still-small", "cancel-ok", "cancel-error"):
                length._obj.value = 72
                return ck.CKR_BUFFER_TOO_SMALL
            self.pending = False
            if self.mode == "drain-error":
                return ck.CKR_DEVICE_ERROR
            if self.mode == "already-ended":
                return ck.CKR_OPERATION_NOT_INITIALIZED
            length._obj.value = 48 if encrypt else 32
            return ck.CKR_OK
        self.calls.append(capacity)
        if out is None:
            length._obj.value = 2**31 if self.mode == "large-query" else 48
            if self.mode == "query-too-small":
                self.pending = True
                return ck.CKR_BUFFER_TOO_SMALL
            if self.mode == "query-refuse":
                return ck.CKR_FUNCTION_NOT_SUPPORTED
            if self.mode == "query-write":
                ctypes.memmove(self.buf, _CHANGED, 12)
            return 0
        if self.mode in ("data-write", "data-refuse"):
            ctypes.memmove(self.buf, _CHANGED, 12)
        if self.mode == "replaced":
            self.p.pIv = None
        if self.mode == "device":
            return ck.CKR_DEVICE_ERROR
        if self.mode == "data-ordinary-refusal":
            return ck.CKR_FUNCTION_NOT_SUPPORTED
        if capacity < 32 or self.mode in (
            "sizing",
            "data-refuse",
            "drain-still-small",
            "cancel-ok",
            "cancel-error",
        ):
            length._obj.value = 48
            self.pending = True
            return ck.CKR_BUFFER_TOO_SMALL
        observed = ctypes.string_at(self.buf, 12)
        actual = AESGCM(_KEY).encrypt(observed, _PLAIN, _AAD) if encrypt else _PLAIN
        if self.mode in ("stale", "unresolved"):
            actual = _CIPHER
        if self.mode == "short":
            actual = actual[:32]
        if self.mode == "different":
            actual = bytes(len(actual))
        assert len(actual) <= capacity
        out[: len(actual)] = actual
        length._obj.value = len(actual)
        return 0

    def C_Encrypt(self, sh, data, n, out, length):  # noqa: N802
        return self._output(data, n, out, length, True)

    def C_Decrypt(self, sh, data, n, out, length):  # noqa: N802
        return self._output(data, n, out, length, False)


def run_case(plan, mode="ok"):
    from pkcs11_check.testcases.characterization_disposable import probe_gcm as probe

    raw = Module(mode)
    guarded = SessionObjectGuard(raw, session=7, slot=3)
    objects = OwnedObjects(
        SimpleNamespace(raw=guarded, sh=7, slot_id=3, has_mechanism=lambda n: n == "CKM_AES_GCM")
    )
    emitted = []
    try:
        probe.test_gcm_buffer_and_iv(objects, lambda k, v: emitted.append((k, v)), plan)
    finally:
        objects.close()
    assert raw.destroyed == [71]
    [(key, item)] = emitted
    assert key == "pkcs11_characterization_v2" and valid_observation(item), item
    encoded = json.dumps(item)
    assert all(v.hex() not in encoded for v in (_PLAIN, _CIPHER, _KEY, _IV, _AAD, _CHANGED))
    assert item["parameters"]["aad_length"] == 16 and item["parameters"]["tag_bits"] == 128
    assert item["parameters"]["tag_layout"] == "appended"
    assert (
        item["parameters"]["iv_capacity"] == 12 and item["parameters"]["iv_pointer_present"] is True
    )
    assert (item["parameters"]["iv_length"], item["parameters"]["iv_bits"]) == raw.initial
    assert item["parameters"]["aad_pointer_present"] is True
    return raw, item


@pytest.mark.parametrize(
    "plan,mode,calls,rv,returned",
    [
        ("decrypt-short", "ok", [31], 0x150, 48),
        ("decrypt-exact", "ok", [32], 0, 32),
        ("decrypt-exact", "sizing", [32], 0x150, 48),
        ("decrypt-upper", "ok", [48], 0, 32),
        ("decrypt-query", "ok", [None, 48], 0, 32),
        ("decrypt-query", "large-query", [None, 48], 0, 32),
        ("decrypt-query", "query-refuse", [None], 0x54, None),
        ("encrypt-query", "ok", [None, 48], 0, 48),
    ],
)
def test_query_and_data_have_distinct_lengths_and_returns(plan, mode, calls, rv, returned):
    raw, item = run_case(plan, mode)
    assert raw.calls == calls and item["ckr"] == rv
    facts = item["context"]
    assert item["parameters"]["input_length"] == (32 if plan.startswith("encrypt") else 48)
    if calls[0] is None:
        assert facts["query_ckr"] == (0x54 if returned is None else 0)
        if mode == "query-refuse":
            assert "query_length" not in facts
        else:
            assert facts["query_length"] == (2**31 if mode == "large-query" else 48)
    else:
        assert "query_ckr" not in facts
    if returned is None:
        assert "returned_length" not in facts and facts["output_pointer_present"] is False
    else:
        assert facts["output_pointer_present"] is True and facts["returned_length"] == returned
        assert item["parameters"]["output_capacity"] == calls[-1]
    assert item["oracle"]["comparison"] == ("not_applicable" if rv else "match")
    expected_method = "independent_implementation" if plan.startswith("encrypt") else "known_answer"
    assert item["parameters"]["check_method"] == expected_method


@pytest.mark.parametrize(
    "plan,mode,initial,at_init,after,comparison",
    [
        ("encrypt-exact", "ok", (12, 96), False, False, "match"),
        ("encrypt-exact", "short", (12, 96), False, False, "mismatch"),
        ("encrypt-exact", "different", (12, 96), False, False, "mismatch"),
        ("encrypt-strict", "init-write", (0, 96), True, True, "match"),
        ("encrypt-strict", "stale", (0, 96), True, True, "mismatch"),
        ("encrypt-strict", "unresolved", (0, 96), False, False, "not_applicable"),
        ("encrypt-zeroed", "data-write", (12, 0), False, True, "match"),
        ("encrypt-zeroed", "ok", (12, 0), False, False, "match"),
        ("encrypt-zeroed-bits", "data-write", (12, 96), False, True, "match"),
        ("encrypt-query", "query-write", (12, 96), False, True, "match"),
        ("encrypt-strict", "replaced", (0, 96), False, False, "not_applicable"),
    ],
)
def test_iv_writeback_is_compared_to_actual_output(plan, mode, initial, at_init, after, comparison):
    raw, item = run_case(plan, mode)
    assert raw.initial == initial and item["oracle"]["comparison"] == comparison
    assert raw.initial_iv == (_IV if plan in ("encrypt-exact", "encrypt-query") else bytes(12))
    facts = item["context"]
    assert facts["iv_changed_at_init"] == at_init and facts["iv_changed_after_data"] == after
    assert facts["iv_pointer_same"] == (mode != "replaced")
    if mode == "query-write":
        assert facts["iv_changed_at_query"] and not facts["iv_changed_on_data"]
    if comparison == "not_applicable":
        assert facts["iv_check"] == "unresolved"
    if mode == "init-write":
        assert facts["iv_length_at_init"] == 12 and facts["iv_check"] == "changed_buffer"


@pytest.mark.parametrize(
    "mode,rv,stage", [("init-refuse", 0x71, "C_EncryptInit"), ("data-refuse", 0x150, "C_Encrypt")]
)
def test_writeback_on_a_refusal_is_not_a_verified_encryption(mode, rv, stage):
    raw, item = run_case("encrypt-strict", mode)
    assert item["ckr"] == rv and item["context"]["returned_stage"] == stage
    assert item["oracle"]["comparison"] == "not_applicable"
    assert item["context"]["iv_changed_at_init"] == (mode == "init-refuse")
    if mode == "init-refuse":
        assert not raw.calls and "returned_length" not in item["context"]
    else:
        assert item["context"]["iv_changed_on_data"]


def test_ordinary_data_refusal_does_not_report_the_callers_length():
    raw, receipt = run_case("encrypt-exact", "data-ordinary-refusal")
    assert raw.calls == [48] and not raw.drains
    assert receipt["ckr"] == ck.CKR_FUNCTION_NOT_SUPPORTED
    assert receipt["context"]["returned_stage"] == "C_Encrypt"
    assert receipt["context"]["output_pointer_present"] is True
    assert receipt["parameters"]["output_capacity"] == 48
    assert "returned_length" not in receipt["context"]
    assert receipt["oracle"]["comparison"] == "not_applicable"


def test_unexpected_error_is_still_raised():
    with pytest.raises(CkrAssertionError) as err:
        run_case("encrypt-strict", "device")
    assert err.value.rv == ck.CKR_DEVICE_ERROR


def test_iv_and_output_evidence_is_observed_only_and_compared_offline(tmp_path):
    from pkcs11_check.core.characterization.coverage import comparison_index
    from pkcs11_check.core.characterization.native_profile import compare_profiles, profile_report
    from pkcs11_check.core.characterization.profile_auth import profile_user_authenticated
    from tests.test_characterization_native_profile import capture, phase, session

    results = {}
    for mode in ("ok", "sizing"):
        _, receipt = run_case("decrypt-exact", mode)
        assert not profile_user_authenticated()
        receipt["context"]["user_authenticated"] = True
        assert valid_observation(receipt)
        for key, bad in [
            ("query_ckr", True),
            ("returned_length", -1),
            ("iv_changed_at_init", 1),
            ("iv_check", "arbitrary"),
        ]:
            assert not valid_observation({**receipt, "context": {**receipt["context"], key: bad}})
        assert not valid_observation(
            {**receipt, "parameters": {**receipt["parameters"], "returned_length": 32}}
        )
        node = (
            "testcases/characterization_disposable/probe_gcm.py"
            "::test_gcm_buffer_and_iv[decrypt-exact]"
        )
        results[mode] = profile_report(
            capture(
                tmp_path / mode,
                session(
                    phase("setup", node=node),
                    phase("call", node=node, facts=[receipt]),
                    phase("teardown", node=node),
                ),
            )
        )
    matrix = compare_profiles(results)
    assert len(matrix) == 1 and comparison_index(matrix)["different"] == [0]
    assert matrix[0]["scope"]["parameters"]["output_capacity"] == 32
    assert "iv_changed_at_init" not in matrix[0]["scope"]["context"]
    for mode, returned in (("ok", 32), ("sizing", 48)):
        [outcome] = matrix[0]["profiles"][mode]["outcomes"]
        assert outcome["observed_context"]["returned_length"] == returned
    _, receipt = run_case("encrypt-query", "query-write")
    receipt["context"]["user_authenticated"] = True
    assert valid_observation(receipt)


@pytest.mark.parametrize(
    "plan,mode,cleanup",
    [
        ("decrypt-short", "ok", ck.CKR_OK),
        ("decrypt-exact", "sizing", ck.CKR_OK),
        ("encrypt-strict", "data-refuse", ck.CKR_OK),
        ("decrypt-query", "query-too-small", ck.CKR_OK),
        ("decrypt-query", "sizing", ck.CKR_OK),
        ("decrypt-short", "already-ended", ck.CKR_OPERATION_NOT_INITIALIZED),
    ],
)
def test_small_output_is_finished_before_owned_key_destruction(plan, mode, cleanup):
    raw, receipt = run_case(plan, mode)
    assert raw.drains == [64] and receipt["ckr"] == ck.CKR_BUFFER_TOO_SMALL
    facts = receipt["context"]
    assert facts["cleanup_ckr"] == cleanup and facts["cleanup_capacity"] == 64
    if cleanup == ck.CKR_OK:
        assert facts["cleanup_length"] == (48 if plan.startswith("encrypt") else 32)
    else:
        assert "cleanup_length" not in facts
    if mode == "query-too-small":
        assert "returned_length" not in facts and facts["query_length"] == 48
    elif facts["output_pointer_present"] and receipt["parameters"]["output_capacity"] == 48:
        assert "returned_length" not in facts  # the input and returned count are indistinguishable
    else:
        assert facts["returned_length"] == 48
    assert receipt["oracle"]["comparison"] == "not_applicable"
    assert valid_observation({**receipt, "context": {**facts, "user_authenticated": True}})


def test_cleanup_failure_still_fails():
    with pytest.raises(CkrAssertionError) as err:
        run_case("decrypt-short", "drain-error")
    assert err.value.rv == ck.CKR_DEVICE_ERROR


def test_authenticated_query_then_too_small_keeps_all_three_calls(tmp_path):
    from pkcs11_check.core.characterization.native_profile import compare_profiles, profile_report
    from tests.test_characterization_native_profile import capture, phase, session

    _, receipt = run_case("decrypt-query", "sizing")
    receipt["context"]["user_authenticated"] = True
    assert valid_observation(receipt)
    node = (
        "testcases/characterization_disposable/probe_gcm.py::test_gcm_buffer_and_iv[decrypt-query]"
    )
    report = profile_report(
        capture(
            tmp_path / "report.jsonl",
            session(
                phase("setup", node=node),
                phase("call", node=node, facts=[receipt]),
                phase("teardown", node=node),
            ),
        )
    )
    [row] = compare_profiles({"one": report})
    [outcome] = row["profiles"]["one"]["outcomes"]
    assert outcome["ckr"] == ck.CKR_BUFFER_TOO_SMALL
    facts = outcome["observed_context"]
    assert facts["query_ckr"] == 0 and facts["query_length"] == 48
    assert "returned_length" not in facts and facts["cleanup_length"] == 32
    assert facts["cleanup_ckr"] == 0


@pytest.mark.parametrize(
    "plan,flag", [("encrypt-query", ck.CKF_ENCRYPT), ("decrypt-query", ck.CKF_DECRYPT)]
)
@pytest.mark.parametrize("mode", ["drain-still-small", "cancel-ok", "cancel-error"])
def test_still_pending_cipher_uses_exact_cancel_or_defers_only_its_key(tmp_path, plan, flag, mode):
    from pkcs11_check.core.characterization.native_profile import compare_profiles, profile_report
    from pkcs11_check.testcases.characterization_disposable import probe_gcm as probe
    from tests.test_characterization_native_profile import capture, phase, session

    raw = Module(mode)
    guarded = SessionObjectGuard(raw, session=7, slot=3)
    objects = OwnedObjects(
        SimpleNamespace(raw=guarded, sh=7, slot_id=3, has_mechanism=lambda n: n == "CKM_AES_GCM")
    )
    emitted = []
    error = None
    raw.next_key = 70
    try:
        assert (
            objects.add(
                lambda: import_secret_key(
                    guarded,
                    7,
                    ck.CKK_AES,
                    _KEY,
                    {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False},
                )
            )
            == 70
        )
        try:
            probe.test_gcm_buffer_and_iv(objects, lambda k, v: emitted.append((k, v)), plan)
        except CkrAssertionError as exc:
            error = exc.rv
    finally:
        objects.close()

    assert raw.drains == [64]
    if mode == "cancel-ok":
        assert error is None and raw.cancels == [flag]
        assert raw.destroy_attempts == [71, 70] and raw.destroyed == [71, 70]
    else:
        expected = (
            ck.CKR_OPERATION_CANCEL_FAILED if mode == "cancel-error" else ck.CKR_BUFFER_TOO_SMALL
        )
        assert error == expected
        assert raw.cancels == ([flag] if mode == "cancel-error" else [])
        assert raw.destroy_attempts == [70] and raw.destroyed == [70]

    [receipt] = [item for key, item in emitted if key == OBSERVATION_PROPERTY]
    errors = [item for key, item in emitted if key == ERROR_PROPERTY]
    if error is None:
        assert not errors
    else:
        [cleanup_error] = errors
        assert cleanup_error["ckr"] == error
        assert cleanup_error["stage"] == (
            "C_SessionCancel" if mode == "cancel-error" else receipt["operation"]
        )
    receipt["context"]["user_authenticated"] = True
    assert valid_observation(receipt)
    assert receipt["ckr"] == ck.CKR_BUFFER_TOO_SMALL
    assert receipt["behavior"] == "rejected" and receipt["oracle"]["comparison"] == "not_applicable"
    facts = receipt["context"]
    assert facts["query_ckr"] == ck.CKR_OK and facts["query_length"] == 48
    assert "returned_length" not in facts
    assert facts["cleanup_ckr"] == ck.CKR_BUFFER_TOO_SMALL and facts["cleanup_length"] == 72
    if mode == "drain-still-small":
        assert "cleanup_cancel_ckr" not in facts
    else:
        assert facts["cleanup_cancel_ckr"] == (
            ck.CKR_OK if mode == "cancel-ok" else ck.CKR_OPERATION_CANCEL_FAILED
        )
    assert facts.get("cleanup_deferred_to_session_close", False) == (mode != "cancel-ok")

    node = f"testcases/characterization_disposable/probe_gcm.py::test_gcm_buffer_and_iv[{plan}]"
    report = profile_report(
        capture(
            tmp_path / "report.jsonl",
            session(
                phase("setup", node=node),
                phase(
                    "call",
                    node=node,
                    outcome="failed" if error is not None else "passed",
                    user_properties=emitted,
                ),
                phase("teardown", node=node),
            ),
        )
    )
    [attempt] = report["attempts"]
    assert attempt["collection"] == ("failed" if error is not None else "passed")
    assert attempt["observations"] == [receipt]
    assert attempt.get("measurement_error") == (errors[0] if errors else None)
    [row] = compare_profiles({"one": report})
    [outcome] = row["profiles"]["one"]["outcomes"]
    assert outcome["ckr"] == ck.CKR_BUFFER_TOO_SMALL
    for name in (
        "cleanup_ckr",
        "cleanup_length",
        "cleanup_cancel_ckr",
        "cleanup_deferred_to_session_close",
    ):
        assert outcome["observed_context"].get(name) == facts.get(name)
