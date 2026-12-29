"""Interoperability checks for distinct AES transport and cipher mechanisms."""

import ctypes
import sys
from importlib.util import find_spec
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import keywrap, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_PROBE = "pkcs11_check.testcases.characterization_disposable.probe_key_transport"
_VARIANTS = {
    "kw": ck.CKM_AES_KEY_WRAP,
    "pad": ck.CKM_AES_KEY_WRAP_PAD,
    "kwp": ck.CKM_AES_KEY_WRAP_KWP,
    "pkcs7": ck.CKM_AES_KEY_WRAP_PKCS7,
}
_KEYS = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
_TARGET = bytes.fromhex("00112233445566778899aabbccddeeff")


def _wrapped(variant, data):
    if variant == "kwp":
        return keywrap.aes_key_wrap_with_padding(_KEYS, data)
    if variant == "pkcs7-16":
        data += bytes([16 - len(data) % 16]) * (16 - len(data) % 16)
    if variant in ("pad", "pkcs7"):
        pad = padding.PKCS7(64).padder()
        data = pad.update(data) + pad.finalize()
    return keywrap.aes_key_wrap(_KEYS, data)


class Module:
    def __init__(self, variant, direction, mode="ok", form=None):
        self.variant = variant
        self.form = form or variant  # what CKM_AES_KEY_WRAP_PAD means to this module
        self.direction = direction
        self.handles = {}
        self.calls = []
        self.mode = mode
        self.answers = []  # what C_UnwrapKey says, one for each call

    def available_function_names(self):
        names = {
            "C_GetMechanismInfo",
            "C_CreateObject",
            "C_DestroyObject",
            "C_WrapKey",
            "C_UnwrapKey",
            "C_EncryptInit",
            "C_Encrypt",
            "C_DecryptInit",
            "C_Decrypt",
        }
        if self.mode == "missing":
            names.remove("C_UnwrapKey")
        return set(names)

    def C_GetMechanismInfo(self, slot, mechanism, ptr):  # noqa: N802
        assert slot == 7 and mechanism in (_VARIANTS[self.variant], ck.CKM_AES_ECB)
        ptr._obj.ulMinKeySize = 16
        ptr._obj.ulMaxKeySize = 32
        ptr._obj.flags = (
            0
            if self.mode == "flag"
            else {
                "wrap": ck.CKF_WRAP,
                "unwrap": ck.CKF_UNWRAP,
                "encrypt": ck.CKF_ENCRYPT,
                "decrypt": ck.CKF_DECRYPT,
            }[self.direction]
        )
        if mechanism == ck.CKM_AES_ECB:
            ptr._obj.flags = ck.CKF_ENCRYPT
        return ck.CKR_OK

    def C_CreateObject(self, sh, ptr, n, handle):  # noqa: N802
        assert sh == 3
        self.calls.append("create")
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
        assert fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == b"\0"
        assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_AES
        value = fields[ck.CKA_VALUE]
        if value == _KEYS:
            flag = {
                "wrap": ck.CKA_WRAP,
                "unwrap": ck.CKA_UNWRAP,
                "encrypt": ck.CKA_ENCRYPT,
                "decrypt": ck.CKA_DECRYPT,
            }[self.direction]
            assert fields[flag] == b"\1"
            assert fields[ck.CKA_EXTRACTABLE] == b"\0"
            handle._obj.value = 19
        else:
            assert self.direction == "wrap" and value == _TARGET
            assert fields[ck.CKA_EXTRACTABLE] == b"\1"
            handle._obj.value = 31
        self.handles[handle._obj.value] = value
        return ck.CKR_OK

    def _parameter(self, packed):
        mech = packed._obj
        assert mech.mechanism == _VARIANTS[self.variant]
        assert mech.ulParameterLen == 0 and not mech.pParameter

    def _write(self, result, out, length):
        assert out is not None
        assert length._obj.value >= len(result)
        if self.mode == "wrong":
            result = bytes(len(result))
        out[: len(result)] = result
        length._obj.value = len(result)
        return ck.CKR_OK

    def C_WrapKey(self, sh, packed, kek, target, out, length):  # noqa: N802
        assert (sh, kek, target) == (3, 19, 31)
        self.calls.append("wrap")
        self._parameter(packed)
        if self.mode == "refusal":
            return ck.CKR_KEY_NOT_WRAPPABLE
        if self.mode == "over-count":
            length._obj.value += 1
            return ck.CKR_OK
        return self._write(_wrapped(self.form, _TARGET), out, length)

    def C_UnwrapKey(self, sh, packed, kek, data, n, ptr, count, handle):  # noqa: N802
        assert (sh, kek) == (3, 19)
        self.calls.append("unwrap")
        self._parameter(packed)
        if self.mode == "refusal":
            return ck.CKR_WRAPPED_KEY_INVALID
        if self.answers:
            if (rv := self.answers.pop(0)) != ck.CKR_OK:
                return rv
        elif self.form != self.variant and bytes(data[:n]) != _wrapped(self.form, _TARGET):
            return ck.CKR_WRAPPED_KEY_INVALID
        assert bytes(data[:n]) == _wrapped(self.form, _TARGET)
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:count]}
        assert ck.CKA_VALUE not in fields
        assert fields[ck.CKA_EXTRACTABLE] == b"\0"
        assert fields[ck.CKA_SENSITIVE] == fields[ck.CKA_ENCRYPT] == b"\1"
        handle._obj.value = 31
        self.handles[31] = _TARGET
        return ck.CKR_OK

    def C_EncryptInit(self, sh, packed, key):  # noqa: N802
        self.calls.append("init")
        if self.direction == "unwrap":
            assert (sh, key, packed._obj.mechanism) == (3, 31, ck.CKM_AES_ECB)
        else:
            assert (sh, key) == (3, 19)
            self._parameter(packed)
        return ck.CKR_OK

    C_DecryptInit = C_EncryptInit

    def C_Encrypt(self, sh, data, n, out, length):  # noqa: N802
        assert sh == 3
        self.calls.append("encrypt")
        block = bytes(data[:n])
        if self.direction == "unwrap":
            assert block == bytes(range(16))
            enc = Cipher(algorithms.AES(self.handles[31]), modes.ECB()).encryptor()  # nosec B305
            return self._write(enc.update(block) + enc.finalize(), out, length)
        assert n == (16 if self.variant == "kw" else 20)
        return self._write(_wrapped(self.variant, block), out, length)

    def C_Decrypt(self, sh, data, n, out, length):  # noqa: N802
        assert sh == 3
        self.calls.append("decrypt")
        payload = bytes(range(16 if self.variant == "kw" else 20))
        assert bytes(data[:n]) == _wrapped(self.variant, payload)
        return self._write(payload, out, length)

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert sh == 3 and key in self.handles
        self.calls.append(("destroy", key))
        del self.handles[key]
        return ck.CKR_OK


def _measure(raw):
    return _measure_all(raw)[-1]


def _measure_all(raw, records=None):
    assert find_spec(_PROBE) is not None, "Missing dedicated key transport probe"
    from pkcs11_check.testcases.characterization_disposable import probe_key_transport as p

    session = SimpleNamespace(
        raw=SessionObjectGuard(raw, session=3, slot=7),
        sh=3,
        slot_id=7,
        has_mechanism=lambda _: True,
    )
    objects = OwnedObjects(session)
    records = [] if records is None else records
    try:
        try:
            p.test_aes_transport_direction(
                objects, lambda k, v: records.append([k, v]), raw.variant, raw.direction
            )
        except pytest.skip.Exception:
            assert raw.mode in ("missing", "flag")
    finally:
        objects.close()
    assert not raw.handles
    for tag, item in records:
        if tag == "pkcs11_characterization_v2":
            assert valid_observation(item), item
            assert _TARGET.hex() not in repr(item)
    rejected = [item for _, item in records if item.get("behavior") == "rejected"]
    if raw.direction == "unwrap" and len(records) == 2 and not rejected:
        assert records[0][1]["operation"] == "C_UnwrapKey" and records[0][1]["ckr"] == ck.CKR_OK
        assert records[1][1]["operation"] == "C_Encrypt"
        assert records[1][1]["parameters"]["input_form"] == (
            f"C_UnwrapKey.{_VARIANTS[raw.variant]}"
        )
    return records


@pytest.mark.parametrize(
    ("variant", "direction"),
    [
        (variant, direction)
        for variant in _VARIANTS
        for direction in ("wrap", "unwrap", "encrypt", "decrypt")
        if variant != "pad" or direction in ("wrap", "unwrap")
    ],
)
def test_independent_transport_direction(variant, direction):
    raw = Module(variant, direction)
    tag, item = _measure(raw)
    assert tag == "pkcs11_characterization_v2"
    assert (
        item["operation"]
        == {
            "wrap": "C_WrapKey",
            "unwrap": "C_Encrypt",
            "encrypt": "C_Encrypt",
            "decrypt": "C_Decrypt",
        }[direction]
    )
    assert item["parameters"]["mode"] == variant
    assert item["oracle"]["comparison"] == "match"
    expected_prefix = {
        "wrap": ["create", "create", "wrap", ("destroy", 31)],
        "unwrap": ["create", "unwrap", "init", "encrypt", ("destroy", 31)],
        "encrypt": ["create", "init", "encrypt"],
        "decrypt": ["create", "init", "decrypt"],
    }[direction]
    assert raw.calls == [*expected_prefix, ("destroy", 19)]


@pytest.mark.parametrize("form", ["pad", "kwp", "pkcs7-16"])
def test_every_reading_of_the_legacy_padding_is_right(form):
    """v2.40 names RFC 5649 for CKM_AES_KEY_WRAP_PAD, v3.0 PKCS #7 without a block size."""
    _, item = _measure(Module("pad", "wrap", form=form))
    assert item["oracle"]["comparison"] == "match"
    names = {"pad": "pkcs7", "kwp": "rfc5649", "pkcs7-16": "pkcs7-16"}
    assert item["context"]["wrap_padding"] == names[form]
    _, wrong = _measure(Module("pad", "wrap", "wrong", form=form))
    assert wrong["oracle"]["comparison"] == "mismatch"
    assert "wrap_padding" not in wrong["context"]


@pytest.mark.parametrize(("form", "tries"), [("kwp", 2), ("pkcs7-16", 3)])
def test_unwrap_offers_the_other_readings_of_the_legacy_padding(form, tries):
    raw = Module("pad", "unwrap", form=form)
    _, item = _measure(raw)
    assert raw.calls[: tries + 2] == ["create", *["unwrap"] * tries, "init"]
    assert item["operation"] == "C_Encrypt" and item["oracle"]["comparison"] == "match"
    assert item["parameters"]["mode"] == {"kwp": "pad-rfc5649", "pkcs7-16": "pad-pkcs7-16"}[form]


def test_unwrap_that_refuses_every_reading_reports_the_first_answer():
    raw = Module("pad", "unwrap", "refusal")
    _, item = _measure(raw)
    assert raw.calls == ["create", "unwrap", "unwrap", "unwrap", ("destroy", 19)]
    assert item["operation"] == "C_UnwrapKey" and item["ckr"] == ck.CKR_WRAPPED_KEY_INVALID
    assert item["parameters"]["mode"] == "pad"


def test_unwrap_keeps_an_unexpected_answer_to_one_of_the_readings():
    """The next reading can work, but the answer to the one before must not get lost."""
    raw = Module("pad", "unwrap", form="pkcs7-16")
    raw.answers = [ck.CKR_WRAPPED_KEY_INVALID, ck.CKR_DEVICE_ERROR, ck.CKR_OK]
    unexpected, unwrapped, used = [item for _, item in _measure_all(raw)]
    assert (unexpected["operation"], unexpected["ckr"]) == ("C_UnwrapKey", ck.CKR_DEVICE_ERROR)
    assert unexpected["behavior"] == "rejected"
    assert unexpected["parameters"]["mode"] == "pad-rfc5649"
    assert unwrapped["ckr"] == ck.CKR_OK
    assert used["oracle"]["comparison"] == "match"


def test_unwrap_that_no_reading_works_for_fails_with_the_unexpected_answer():
    """A clean refusal of the first reading does not hide what the module said to the next."""
    raw = Module("pad", "unwrap")
    raw.answers = [ck.CKR_WRAPPED_KEY_INVALID, ck.CKR_DEVICE_ERROR, 0x1234]
    records = []
    with pytest.raises(CkrAssertionError) as failed:
        _measure_all(raw, records)
    assert failed.value.rv == ck.CKR_DEVICE_ERROR
    (_, other), (name, error) = records
    assert other["ckr"] == 0x1234 and other["parameters"]["mode"] == "pad-pkcs7-16"
    assert name == "pkcs11_profile_error_v1" and error["ckr"] == ck.CKR_DEVICE_ERROR


def test_other_mechanisms_have_one_reading_only():
    raw = Module("kwp", "wrap", form="pkcs7")
    _, item = _measure(raw)
    assert item["oracle"]["comparison"] == "mismatch"
    raw = Module("kwp", "unwrap", "refusal")
    _measure(raw)
    assert raw.calls.count("unwrap") == 1


@pytest.mark.parametrize("direction", ["wrap", "unwrap", "encrypt", "decrypt"])
def test_changed_actual_output_does_not_match(direction):
    _, item = _measure(Module("kwp", direction, "wrong"))
    assert item["oracle"]["comparison"] == "mismatch"


@pytest.mark.parametrize("mode", ["over-count", "refusal"])
def test_wrap_capacity_and_refusal_do_not_create_verified_results(mode):
    raw = Module("kwp", "wrap", mode)
    _, item = _measure(raw)
    if mode == "over-count":
        assert item["oracle"]["comparison"] == "mismatch"
        assert item["context"]["returned_length"] > item["parameters"]["output_capacity"]
    else:
        assert item["oracle"]["comparison"] == "not_applicable"
        assert item["ckr"] == ck.CKR_KEY_NOT_WRAPPABLE
    assert raw.calls[-2:] == [("destroy", 31), ("destroy", 19)]


@pytest.mark.parametrize(
    "mode, reason",
    [("missing", "function_entry_point_unavailable"), ("flag", "mechanism_flag_not_advertised")],
)
def test_unwrap_unavailable_prerequisite_never_creates_objects(mode, reason):
    raw = Module("kwp", "unwrap", mode)
    tag, item = _measure(raw)
    assert tag == "pkcs11_admission_v2" and item["reason"] == reason
    assert raw.calls == []


@pytest.mark.parametrize(
    ("case", "mechanism"),
    (
        ("ecb", ck.CKM_AES_ECB),
        ("cbc", ck.CKM_AES_CBC),
        ("cbc-pad", ck.CKM_AES_CBC_PAD),
        ("ctr", ck.CKM_AES_CTR),
        ("des-ecb", ck.CKM_DES_ECB),
        ("des-cbc", ck.CKM_DES_CBC),
        ("des-cbc-pad", ck.CKM_DES_CBC_PAD),
        ("des3-cbc", ck.CKM_DES3_CBC),
        ("des3-cbc-pad", ck.CKM_DES3_CBC_PAD),
    ),
)
@pytest.mark.parametrize("direction", ("wrap", "unwrap"))
def test_classic_transport_checks_actual_output_with_typed_params(case, mechanism, direction):
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES

    from pkcs11_check.testcases.characterization_disposable import probe_key_transport as p

    family, mode = case.split("-", 1) if case.startswith("des") else ("aes", case)
    if family != "aes":
        assert hasattr(p, "test_classic_des_transport"), "Missing classic DES key transport"
    key_type, key_bytes, block = {
        "aes": (ck.CKK_AES, _KEYS, 16),
        "des": (ck.CKK_DES, bytes.fromhex("133457799bbcdff1"), 8),
        "des3": (ck.CKK_DES3, bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123"), 8),
    }[family]
    iv = bytes(range(96, 96 + block))

    class ClassicModule(Module):
        def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
            assert slot == 7 and kind in (mechanism, ck.CKM_AES_ECB)
            ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 16
            ptr._obj.flags = ck.CKF_ENCRYPT
            if kind == mechanism:
                ptr._obj.flags |= ck.CKF_WRAP | ck.CKF_UNWRAP
            return ck.CKR_OK

        def C_CreateObject(self, sh, ptr, n, handle):  # noqa: N802
            if family == "aes":
                return super().C_CreateObject(sh, ptr, n, handle)
            f = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
            if f[ck.CKA_VALUE] == _TARGET:
                return super().C_CreateObject(sh, ptr, n, handle)
            assert sh == 3 and f[ck.CKA_VALUE] == key_bytes
            assert int.from_bytes(f[ck.CKA_KEY_TYPE], sys.byteorder) == key_type
            assert f[ck.CKA_TOKEN] == f[ck.CKA_PRIVATE] == f[ck.CKA_EXTRACTABLE] == b"\0"
            assert f[ck.CKA_WRAP if direction == "wrap" else ck.CKA_UNWRAP] == b"\1"
            handle._obj.value = 19
            self.handles[19] = key_bytes
            self.calls.append("create")
            return ck.CKR_OK

        def _classic(self, packed):
            m = packed._obj
            assert m.mechanism == mechanism
            if mode == "ecb":
                assert m.ulParameterLen == 0 and not m.pParameter
                host_mode = modes.ECB()  # nosec B305
            elif mode == "ctr":
                assert m.ulParameterLen == ctypes.sizeof(ck.CK_AES_CTR_PARAMS)
                params = ck.CK_AES_CTR_PARAMS.from_address(m.pParameter)
                assert params.ulCounterBits == 128 and bytes(params.cb) == iv
                host_mode = modes.CTR(iv)
            else:
                assert m.ulParameterLen == block and ctypes.string_at(m.pParameter, block) == iv
                host_mode = modes.CBC(iv)
            data = _TARGET if mode != "cbc-pad" else _TARGET + bytes([block]) * block
            algorithm = (
                algorithms.AES(key_bytes)
                if family == "aes"
                else TripleDES(key_bytes * 3 if family == "des" else key_bytes)
            )
            enc = Cipher(algorithm, host_mode).encryptor()
            return enc.update(data) + enc.finalize()

        def C_WrapKey(self, sh, packed, kek, target, out, length):  # noqa: N802
            assert (sh, kek, target) == (3, 19, 31)
            self.calls.append("wrap")
            return self._write(self._classic(packed), out, length)

        def C_UnwrapKey(self, sh, packed, kek, data, n, attrs, count, out):  # noqa: N802
            assert (sh, kek) == (3, 19) and bytes(data[:n]) == self._classic(packed)
            f = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
            assert ck.CKA_VALUE not in f
            assert f[ck.CKA_SENSITIVE] == f[ck.CKA_ENCRYPT] == b"\1"
            assert f[ck.CKA_TOKEN] == f[ck.CKA_PRIVATE] == f[ck.CKA_EXTRACTABLE] == b"\0"
            if mode == "cbc-pad":
                assert ck.CKA_VALUE_LEN not in f
            else:
                assert int.from_bytes(f[ck.CKA_VALUE_LEN], sys.byteorder) == 16
            self.calls.append("unwrap")
            out._obj.value = 31
            self.handles[31] = _TARGET
            return ck.CKR_OK

    raw = ClassicModule(case, direction)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=7),
            sh=3,
            slot_id=7,
            has_mechanism=lambda _: True,
        )
    )
    receipts = []
    try:
        probe = p.test_classic_aes_transport if family == "aes" else p.test_classic_des_transport
        probe(objects, lambda name, row: receipts.append(row), case, direction)
    finally:
        objects.close()
    assert not raw.handles and all(map(valid_observation, receipts))
    assert receipts[0]["mechanism"] == str(mechanism)
    if direction == "wrap":
        assert len(receipts) == 1 and receipts[0]["operation"] == "C_WrapKey"
        assert raw.calls == ["create", "create", "wrap", ("destroy", 31), ("destroy", 19)]
    else:
        assert len(receipts) == 2 and receipts[0]["operation"] == "C_UnwrapKey"
        assert receipts[1]["operation"] == "C_Encrypt"
        assert raw.calls == [
            "create",
            "unwrap",
            "init",
            "encrypt",
            ("destroy", 31),
            ("destroy", 19),
        ]
    assert receipts[-1]["parameters"]["check_method"] == "independent_implementation"
    assert receipts[-1]["oracle"]["comparison"] == "match"


def test_des_wrap_second_import_refusal_names_actual_aes_recipient():
    from pkcs11_check.testcases.characterization_disposable import probe_key_transport as p

    class TargetDouble(Module):
        def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
            assert (slot, kind) == (7, ck.CKM_DES_ECB)
            ptr._obj.ulMinKeySize, ptr._obj.ulMaxKeySize = 8, 8
            ptr._obj.flags = ck.CKF_WRAP
            return ck.CKR_OK

        def C_CreateObject(self, sh, ptr, n, handle):  # noqa: N802
            attrs = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
            kind = int.from_bytes(attrs[ck.CKA_KEY_TYPE], sys.byteorder)
            assert sh == 3 and attrs[ck.CKA_TOKEN] == attrs[ck.CKA_PRIVATE] == b"\0"
            if kind == ck.CKK_DES:
                self.calls.append("create-des-kek")
                assert attrs[ck.CKA_WRAP] == b"\1" and attrs[ck.CKA_EXTRACTABLE] == b"\0"
                self.handles[19] = attrs[ck.CKA_VALUE]
                handle._obj.value = 19
                return ck.CKR_OK
            assert kind == ck.CKK_AES and attrs[ck.CKA_VALUE] == _TARGET
            assert attrs[ck.CKA_EXTRACTABLE] == b"\1"
            self.calls.append("refuse-aes-target")
            return ck.CKR_TEMPLATE_INCONSISTENT

    raw = TargetDouble("des-ecb", "wrap")
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=7),
            sh=3,
            slot_id=7,
            has_mechanism=lambda _: True,
        )
    )
    receipts = []
    try:
        with pytest.raises(pytest.skip.Exception):
            p.test_classic_des_transport(
                objects, lambda name, row: receipts.append(row), "des-ecb", "wrap"
            )
    finally:
        objects.close()
    [item] = receipts
    assert valid_observation(item)
    assert item["operation"] == "C_CreateObject" and item["mechanism"] is None
    assert item["ckr"] == ck.CKR_TEMPLATE_INCONSISTENT
    assert item["parameters"] == {
        "key_bits": 128,
        "key_usage": "wrap-target",
        "key_encoding": "aes",
    }
    assert raw.calls == ["create-des-kek", "refuse-aes-target", ("destroy", 19)]
