"""Strict positive-only RSA transport doubles for the existing disposable guard."""

import ctypes
import sys
from importlib.util import find_spec
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.characterization_disposable import probe_rsa
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import _WRAP_TARGET

_PROBE = "pkcs11_check.testcases.characterization_disposable.probe_rsa_transport"
_LABEL = b"pkcs11-check key transport"


class Module:
    def __init__(self, key, form, direction, mode):
        self.private = key
        self.form, self.direction, self.mode = form, direction, mode
        self.handles = {}
        self.calls = []
        self.mechanism = {
            "x509": ck.CKM_RSA_X_509,
            "pkcs": ck.CKM_RSA_PKCS,
        }.get(form, ck.CKM_RSA_PKCS_OAEP)
        self.pad = (
            padding.PKCS1v15()
            if form == "pkcs"
            else None
            if form == "x509"
            else padding.OAEP(
                algorithm=hashes.SHA256() if form != "oaep-sha1" else hashes.SHA1(),  # nosec B303
                mgf=padding.MGF1(hashes.SHA256() if form != "oaep-sha1" else hashes.SHA1()),  # nosec B303
                label=_LABEL if form.endswith("-label") else None,
            )
        )

    def available_function_names(self):
        return {name for name in dir(self) if name.startswith("C_")}

    def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
        assert slot == 7 and kind in (self.mechanism, ck.CKM_AES_ECB)
        ptr._obj.flags = (
            ck.CKF_ENCRYPT
            if kind == ck.CKM_AES_ECB
            else ck.CKF_WRAP
            if self.direction == "wrap"
            else ck.CKF_UNWRAP
        )
        ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 2048
        return ck.CKR_OK

    def _parameter(self, ref):
        mech = ref._obj
        assert mech.mechanism == self.mechanism
        if self.form in ("pkcs", "x509"):
            assert not mech.pParameter and mech.ulParameterLen == 0
            return
        assert mech.ulParameterLen == ctypes.sizeof(ck.CK_RSA_PKCS_OAEP_PARAMS)
        p = ck.CK_RSA_PKCS_OAEP_PARAMS.from_address(mech.pParameter)
        assert p.source == ck.CKZ_DATA_SPECIFIED
        if self.form == "oaep-sha1":
            assert (p.hashAlg, p.mgf) == (ck.CKM_SHA_1, ck.CKG_MGF1_SHA1)
        else:
            assert (p.hashAlg, p.mgf) == (ck.CKM_SHA256, ck.CKG_MGF1_SHA256)
        if self.form.endswith("-label"):
            assert ctypes.string_at(p.pSourceData, p.ulSourceDataLen) == _LABEL
        else:
            assert not p.pSourceData and p.ulSourceDataLen == 0

    def C_CreateObject(self, sh, ptr, n, handle):  # noqa: N802
        assert sh == 3
        f = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
        assert f[ck.CKA_TOKEN] == f[ck.CKA_PRIVATE] == b"\0"
        kind = int.from_bytes(f[ck.CKA_CLASS], sys.byteorder)
        if kind == ck.CKO_PUBLIC_KEY:
            assert self.direction == "wrap" and f[ck.CKA_WRAP] == b"\1"
            assert ck.CKA_PRIVATE_EXPONENT not in f
        elif kind == ck.CKO_PRIVATE_KEY:
            assert self.direction == "unwrap" and f[ck.CKA_UNWRAP] == b"\1"
            assert f[ck.CKA_EXTRACTABLE] == b"\0"
        else:
            assert kind == ck.CKO_SECRET_KEY and self.direction == "wrap"
            assert f[ck.CKA_VALUE] == _WRAP_TARGET and f[ck.CKA_EXTRACTABLE] == b"\1"
        handle._obj.value = 19 + len(self.handles)
        self.handles[handle._obj.value] = kind
        self.calls.append("create")
        return ck.CKR_OK

    def _raw_public_fixture(self):
        public = self.private.public_key().public_numbers()
        assert _WRAP_TARGET[0] == 0 and len(_WRAP_TARGET) == 16
        encoded = int.from_bytes(_WRAP_TARGET.rjust(256, b"\0"), "big")
        return pow(encoded, public.e, public.n).to_bytes(256, "big")

    def C_WrapKey(self, sh, ref, wrapping, target, out, length):  # noqa: N802
        assert (sh, wrapping, target) == (3, 19, 20)
        assert length._obj.value == 256
        self._parameter(ref)
        self.calls.append("wrap")
        if self.mode == "refused":
            return ck.CKR_KEY_NOT_WRAPPABLE
        plain = b"x" * len(_WRAP_TARGET) if self.mode == "different-key" else _WRAP_TARGET
        ciphertext = (
            self._raw_public_fixture()
            if self.form == "x509"
            else self.private.public_key().encrypt(plain, self.pad)
        )
        out[:256] = ciphertext
        length._obj.value = 256
        return ck.CKR_OK

    def C_UnwrapKey(self, sh, ref, wrapping, data, n, ptr, count, out):  # noqa: N802
        assert (sh, wrapping, n) == (3, 19, 256)
        self._parameter(ref)
        self.calls.append("unwrap")
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:count]}
        assert ck.CKA_VALUE not in fields
        assert fields[ck.CKA_EXTRACTABLE] == fields[ck.CKA_PRIVATE] == fields[ck.CKA_TOKEN] == b"\0"
        assert fields[ck.CKA_SENSITIVE] == fields[ck.CKA_ENCRYPT] == b"\1"
        if self.form == "x509":
            assert int.from_bytes(fields[ck.CKA_VALUE_LEN], sys.byteorder) == len(_WRAP_TARGET)
            assert bytes(data[:n]) == self._raw_public_fixture()
        else:
            assert ck.CKA_VALUE_LEN not in fields
            assert self.private.decrypt(bytes(data[:n]), self.pad) == _WRAP_TARGET
        out._obj.value = 20
        self.handles[20] = ck.CKO_SECRET_KEY
        return ck.CKR_OK

    def C_EncryptInit(self, sh, mech, handle):  # noqa: N802
        assert (sh, mech._obj.mechanism, handle) == (3, ck.CKM_AES_ECB, 20)
        self.calls.append("init")
        return ck.CKR_OK

    def C_Encrypt(self, sh, data, n, out, size):  # noqa: N802
        assert sh == 3 and n == 16 and size._obj.value == 16
        crypt = Cipher(algorithms.AES(_WRAP_TARGET), modes.ECB()).encryptor()  # nosec B305
        out[:16] = crypt.update(bytes(data[:n])) + crypt.finalize()
        self.calls.append("effect")
        return ck.CKR_OK

    def C_DestroyObject(self, sh, handle):  # noqa: N802
        assert sh == 3
        del self.handles[handle]
        self.calls.append(("destroy", handle))
        return ck.CKR_OK


def _exercise(monkeypatch, direction, form, mode="normal"):
    assert find_spec(_PROBE) is not None, "Missing RSA key transport profile"
    from pkcs11_check.testcases.characterization_disposable import probe_rsa_transport

    key = probe_rsa.new_key()
    monkeypatch.setattr(probe_rsa_transport, "new_key", lambda: key)
    raw = Module(key, form, direction, mode)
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
        probe_rsa_transport.test_rsa_key_transport(
            objects,
            lambda name, row: receipts.append((name, row)),
            form,
            direction,
        )
    finally:
        objects.close()
    assert not raw.handles
    rows = [row for tag, row in receipts if tag == "pkcs11_characterization_v2"]
    assert rows and all(map(valid_observation, rows))
    return raw, rows


@pytest.mark.parametrize("form", ("pkcs", "oaep-sha1", "oaep-sha256", "oaep-sha256-label", "x509"))
def test_rsa_wrap_checks_the_actual_ciphertext(monkeypatch, form):
    raw, (row,) = _exercise(monkeypatch, "wrap", form)
    assert row["operation"] == "C_WrapKey" and row["oracle"]["comparison"] == "match"
    assert row["parameters"]["check_method"] == "independent_implementation"
    if form == "x509":
        assert row["mechanism"] == "CKM_RSA_X_509"
        assert row["parameters"]["mechanism_parameters"] == "null"
    assert raw.calls == ["create", "create", "wrap", ("destroy", 20), ("destroy", 19)]


@pytest.mark.parametrize("form", ("pkcs", "oaep-sha1", "oaep-sha256", "oaep-sha256-label", "x509"))
def test_rsa_unwrap_anchors_the_independent_aes_effect(monkeypatch, form):
    raw, (primary, effect) = _exercise(monkeypatch, "unwrap", form)
    assert (primary["operation"], primary["ckr"]) == ("C_UnwrapKey", ck.CKR_OK)
    assert primary["oracle"]["comparison"] == "not_applicable"
    if form == "x509":
        assert primary["mechanism"] == "CKM_RSA_X_509"
        assert primary["parameters"]["mechanism_parameters"] == "null"
    assert effect["operation"] == "C_Encrypt" and effect["oracle"]["comparison"] == "match"
    assert raw.calls == ["create", "unwrap", "init", "effect", ("destroy", 20), ("destroy", 19)]


def test_a_valid_ciphertext_for_a_different_fixture_is_not_a_match(monkeypatch):
    _, (row,) = _exercise(monkeypatch, "wrap", "oaep-sha256", "different-key")
    assert row["oracle"]["comparison"] == "mismatch"


def test_clean_rsa_transport_refusal_has_no_oracle_verdict(monkeypatch):
    _, (row,) = _exercise(monkeypatch, "wrap", "pkcs", "refused")
    _, (positive,) = _exercise(monkeypatch, "wrap", "pkcs")
    assert row["parameters"] == positive["parameters"]
    assert row["ckr"] == ck.CKR_KEY_NOT_WRAPPABLE
    assert row["oracle"]["comparison"] == "not_applicable"


def test_rsa_unwrap_profile_replay_keeps_actual_consuming_aes_key_type(
    monkeypatch, tmp_path, capsys
):
    import json

    from pkcs11_check.report.profile import main
    from tests.test_characterization_native_profile import capture, phase, session

    _, rows = _exercise(monkeypatch, "unwrap", "pkcs")
    [producer, effect] = rows
    assert (
        producer["operation"] == "C_UnwrapKey" and producer["parameters"]["key_type"] == "CKK_RSA"
    )
    assert effect["operation"] == "C_Encrypt" and effect["mechanism"] == "CKM_AES_ECB"
    assert effect["parameters"]["input_form"] == "C_UnwrapKey.CKM_RSA_PKCS"
    assert effect["parameters"]["key_type"] == "CKK_AES" and effect["parameters"]["key_bits"] == 128
    node = (
        "src/pkcs11_check/testcases/characterization_disposable/"
        "probe_rsa_transport.py::test_rsa_key_transport[unwrap-pkcs]"
    )
    path = tmp_path / "rsa-unwrap.jsonl"
    capture(
        path,
        session(
            phase("setup", node=node),
            phase("call", node=node, facts=rows),
            phase("teardown", node=node),
        ),
    )
    assert main(["--report", f"fixture={path}", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["input_errors"] == []
    profile = data["profiles"]["fixture"]
    assert profile["source"]["invalid_observations"] == 0
    [attempt] = profile["attempts"]
    assert attempt["collection"] == "passed" and attempt["observations"] == rows
