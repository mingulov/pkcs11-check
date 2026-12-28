"""Owned lifecycle controls, with the actual disposable session guard in place."""

import ctypes
from importlib.util import find_spec
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import copy_object, set_attributes
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_PROBE = "pkcs11_check.testcases.characterization_disposable.probe_object_lifecycle"


def _fields(ptr, n):
    return {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}


class Module:
    def __init__(self, mode):
        self.mode = mode
        self.handles = {}
        self.calls = []
        self.updated = False

    def available_function_names(self):
        return {name for name in dir(self) if name.startswith("C_")}

    def C_GetMechanismInfo(self, slot, mechanism, ptr):  # noqa: N802
        assert (slot, mechanism) == (7, ck.CKM_AES_ECB)
        ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 16
        ptr._obj.flags = ck.CKF_ENCRYPT
        return ck.CKR_OK

    def C_CreateObject(self, sh, ptr, n, handle):  # noqa: N802
        fields = _fields(ptr, n)
        assert sh == 3 and fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == b"\0"
        assert fields[ck.CKA_SENSITIVE] == b"\1"
        assert fields[ck.CKA_EXTRACTABLE] == b"\0"
        self.handles[19] = fields
        handle._obj.value = 19
        self.calls.append("create")
        return ck.CKR_OK

    def C_GetObjectSize(self, sh, key, size):  # noqa: N802
        assert sh == 3 and key in self.handles
        self.calls.append(("size", key))
        if self.mode != "size-unwritten":
            size._obj.value = 75
        return ck.CKR_OK

    def C_CopyObject(self, sh, base, ptr, n, handle):  # noqa: N802
        assert sh == 3 and base == 19
        fields = _fields(ptr, n)
        assert fields == {ck.CKA_TOKEN: b"\0", ck.CKA_PRIVATE: b"\0"}
        self.calls.append("copy")
        if self.mode == "duplicate":
            handle._obj.value = 19
            return ck.CKR_OK
        if self.mode == "copy-refusal":
            return ck.CKR_ACTION_PROHIBITED
        self.handles[31] = self.handles[19].copy()
        handle._obj.value = 31
        return ck.CKR_OK

    def C_GetAttributeValue(self, sh, key, attrs, count):  # noqa: N802
        assert sh == 3
        self.calls.append(("read", key))
        for a in attrs[:count]:
            assert a.type == ck.CKA_LABEL
            if self.mode == "label-refused":
                a.ulValueLen = ck.CK_UNAVAILABLE_INFORMATION
                continue
            label = self.handles[key][a.type]
            if a.pValue and self.mode != "label-unwritten":
                assert a.ulValueLen >= len(label)
                ctypes.memmove(a.pValue, label, len(label))
            a.ulValueLen = len(label)
        return ck.CKR_ATTRIBUTE_TYPE_INVALID if self.mode == "label-refused" else ck.CKR_OK

    def C_SetAttributeValue(self, sh, key, ptr, n):  # noqa: N802
        assert (sh, key) == (3, 31)
        fields = _fields(ptr, n)
        assert list(fields) == [ck.CKA_LABEL]
        self.calls.append("set")
        if self.mode == "set-refusal":
            return ck.CKR_ATTRIBUTE_READ_ONLY
        if self.mode == "set-no-effect":
            return ck.CKR_OK
        self.handles[key].update(fields)
        self.updated = True
        return ck.CKR_OK

    def C_EncryptInit(self, sh, packed, key):  # noqa: N802
        assert sh == 3 and packed._obj.mechanism == ck.CKM_AES_ECB
        self.active = key
        return ck.CKR_OK

    def C_Encrypt(self, sh, data, n, out, length):  # noqa: N802
        assert sh == 3 and n == 16 and length._obj.value == 16
        crypt = Cipher(algorithms.AES(self.handles[self.active][ck.CKA_VALUE]), modes.ECB())  # nosec B305
        encrypt = crypt.encryptor()
        self.calls.append(("encrypt", self.active))
        result = encrypt.update(bytes(data[:n])) + encrypt.finalize()
        out[:16] = bytes(16) if self.active == 31 and self.mode == "wrong-copy-use" else result
        length._obj.value = 16
        return ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert sh == 3
        self.calls.append(("destroy", key))
        del self.handles[key]
        return ck.CKR_OK


def _exercise(mode="ok"):
    assert find_spec(_PROBE) is not None, "Missing owned lifecycle workflow"
    from pkcs11_check.testcases.characterization_disposable import probe_object_lifecycle as p

    raw = Module(mode)
    session = SimpleNamespace(
        raw=SessionObjectGuard(raw, session=3, slot=7),
        sh=3,
        slot_id=7,
        has_mechanism=lambda _: True,
    )
    objects = OwnedObjects(session)
    records = []
    try:
        try:
            p.test_owned_session_aes_lifecycle(objects, lambda k, v: records.append([k, v]))
        except AdmissionError:
            assert mode == "duplicate"
    finally:
        objects.close()
    assert not raw.handles
    assert all(
        valid_observation(row) for tag, row in records if tag == "pkcs11_characterization_v2"
    )
    return raw, [row for tag, row in records if tag == "pkcs11_characterization_v2"]


def test_lifecycle_separates_original_copy_and_effect():
    raw, rows = _exercise()
    assert raw.updated
    assert [row["parameters"]["check_method"] for row in rows[-2:]] == [
        "independent_implementation",
        "independent_implementation",
    ]
    by_operation = [row["operation"] for row in rows]
    assert by_operation == [
        "C_CreateObject",
        "C_GetObjectSize",
        "C_CopyObject",
        "C_GetObjectSize",
        "C_GetAttributeValue",
        "C_SetAttributeValue",
        "C_GetAttributeValue",
        "C_GetAttributeValue",
        "C_Encrypt",
        "C_Encrypt",
    ]
    assert [row["parameters"]["key_usage"] for row in rows[-2:]] == ["original", "copy"]
    assert [row["oracle"]["comparison"] for row in rows[-2:]] == ["match", "match"]
    assert raw.calls[-2:] == [("destroy", 31), ("destroy", 19)]
    assert "profile-lifecycle-" not in repr(rows)


def test_lifecycle_changed_copy_effect_does_not_change_original_match():
    _, rows = _exercise("wrong-copy-use")
    assert [row["oracle"]["comparison"] for row in rows[-2:]] == ["match", "mismatch"]


def test_lifecycle_missing_size_delivery_is_not_a_measured_zero():
    _, rows = _exercise("size-unwritten")
    assert all(
        "returned_length" not in row["context"]
        for row in rows
        if row["operation"] == "C_GetObjectSize"
    )


@pytest.mark.parametrize("mode", ("label-unwritten", "label-refused"))
def test_lifecycle_public_label_absence_is_a_profile_receipt_not_a_mismatch(mode):
    raw, rows = _exercise(mode)
    reads = [row for row in rows if row["operation"] == "C_GetAttributeValue"]
    assert len(reads) == 3 and raw.calls[-2:] == [("destroy", 31), ("destroy", 19)]
    for row in reads:
        assert row["oracle"]["comparison"] == "not_applicable"
        assert row["parameters"]["check_method"] == "public_invariant"
        if mode == "label-unwritten":
            assert row["ckr"] == ck.CKR_OK and row["context"]["effect"] == "delivery-unproved"
        else:
            assert row["ckr"] == ck.CKR_ATTRIBUTE_TYPE_INVALID and row["behavior"] == "refused"
    assert [row["oracle"]["comparison"] for row in rows[-2:]] == ["match", "match"]


def test_native_label_refusal_stays_comparable_at_its_own_lifecycle_phase(tmp_path):
    from pkcs11_check.core.characterization.native_profile import compare_profiles, profile_report
    from tests.test_characterization_native_profile import capture, phase, session

    node = "testcases/characterization_disposable/probe_object_lifecycle.py::owned_copy"
    profiles = {}
    for mode in ("ok", "label-refused", "label-unwritten"):
        _, rows = _exercise(mode)
        native = capture(
            tmp_path / mode,
            session(
                phase("setup", node=node),
                phase("call", node=node, facts=rows),
                phase("teardown", node=node),
            ),
        )
        profiles[mode] = profile_report(native)
    readbacks = [
        r for r in compare_profiles(profiles) if r["scope"]["operation"] == "C_GetAttributeValue"
    ]
    assert {r["scope"]["oracle"] for r in readbacks} == {
        "copied-label-delivery",
        "original-label-stable",
        "copied-label-updated",
    }
    assert len(readbacks) == 3
    for r in readbacks:
        assert r["scope"]["parameters"]["check_method"] == "public_invariant"
        assert r["profiles"]["ok"]["recorded"] == {"match": 1}
        assert r["profiles"]["label-refused"]["recorded"] == {"refused": 1}
        assert r["profiles"]["label-unwritten"]["recorded"] == {"returned": 1}


def test_lifecycle_refusal_and_no_effect_are_distinct():
    _, refused = _exercise("set-refusal")
    _, unchanged = _exercise("set-no-effect")
    assert refused[-1]["operation"] == "C_SetAttributeValue"
    assert refused[-1]["ckr"] == ck.CKR_ATTRIBUTE_READ_ONLY
    assert unchanged[-3]["operation"] == "C_GetAttributeValue"
    assert unchanged[-3]["oracle"]["comparison"] == "mismatch"


@pytest.mark.parametrize("mode", ["copy-refusal", "duplicate"])
def test_failed_copy_cleans_only_original(mode):
    raw, rows = _exercise(mode)
    if mode == "copy-refusal":
        assert rows[-1]["operation"] == "C_CopyObject"
        assert rows[-1]["ckr"] == ck.CKR_ACTION_PROHIBITED
    else:
        assert all(row["operation"] != "C_CopyObject" for row in rows)
    assert raw.calls[-1] == ("destroy", 19)


def test_guard_rejects_borrowed_copy_and_label_update_before_dispatch():
    raw = Module("ok")
    guard = SessionObjectGuard(raw, session=3, slot=7)
    with pytest.raises(AdmissionError, match="not owned"):
        copy_object(guard, 3, 999, {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False})
    with pytest.raises(AdmissionError, match="not owned"):
        set_attributes(guard, 3, 999, {ck.CKA_LABEL: "public-fixture"})
    assert not raw.calls


def test_missing_lifecycle_entry_survives_native_replay_without_a_mechanism(tmp_path):
    from pkcs11_check.core.characterization.admission import valid_prerequisite
    from pkcs11_check.core.characterization.native_profile import profile_report
    from pkcs11_check.testcases.characterization_disposable import probe_object_lifecycle as p
    from tests.test_characterization_native_profile import capture, phase, session

    raw = Module("ok")
    raw.available_function_names = lambda: {"C_CreateObject", "C_GetAttributeValue"}
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=7),
            sh=3,
            slot_id=7,
            has_mechanism=lambda _: True,
        )
    )
    records = []
    with pytest.raises(pytest.skip.Exception):
        p.test_owned_session_aes_lifecycle(objects, lambda k, v: records.append([k, v]))
    assert raw.calls == [] and not raw.handles
    [(_, item)] = records
    assert valid_prerequisite(item) and item["mechanism"] is None
    assert item["prerequisite"] == "C_GetObjectSize"
    for extra in (
        {"call_shape": "single"},
        {"operation": "C_CreateObject"},
        {"prerequisite": "C_GenerateKey"},
        {"mechanism_id": 0},
        {"prerequisite": ["C_GetObjectSize"]},
    ):
        assert not valid_prerequisite({**item, **extra})
    node = (
        "testcases/characterization_disposable/probe_object_lifecycle.py"
        "::test_owned_session_aes_lifecycle"
    )
    path = capture(
        tmp_path / "report.jsonl",
        session(
            phase("setup", node=node),
            phase("call", "skipped", node=node, user_properties=records),
            phase("teardown", node=node),
        ),
    )
    [attempt] = profile_report(path)["attempts"]
    assert attempt["collection"] == "skipped" and attempt["admission"] == item
    assert attempt["observations"] == []


def test_lifecycle_goes_on_in_a_read_write_session(monkeypatch):
    """Every call after the refusal uses the new session; the read-only one stays open."""
    sessions = []

    class Strict(Module):
        def C_OpenSession(self, slot, flags, _app, _notify, out):  # noqa: N802
            assert (slot, flags) == (7, ck.CKF_SERIAL_SESSION | ck.CKF_RW_SESSION)
            ctypes.cast(out, ctypes.POINTER(ctypes.c_ulong))[0] = 4
            return ck.CKR_OK

        def C_CloseSession(self, sh):  # noqa: N802
            self.calls.append(("close", sh))
            return ck.CKR_OK

        def __getattribute__(self, name):
            member = super().__getattribute__(name)
            if not name.startswith("C_") or name in (
                "C_OpenSession",
                "C_CloseSession",
                "C_GetMechanismInfo",
            ):
                return member

            def call(sh, *args):
                sessions.append(sh)
                if name == "C_CreateObject" and sh == 3:
                    return ck.CKR_SESSION_READ_ONLY
                assert sh == 4
                return member(3, *args)

            return call

    monkeypatch.setitem(globals(), "Module", Strict)
    raw, rows = _exercise()
    assert sessions[0] == 3 and set(sessions[1:]) == {4}
    assert (rows[0]["operation"], rows[0]["ckr"]) == ("C_CreateObject", ck.CKR_OK)
    assert all(row["context"]["observed_rw"] is True for row in rows)
    assert [row["oracle"]["comparison"] for row in rows[-2:]] == ["match", "match"]
    assert raw.calls[-1] == ("close", 4)
