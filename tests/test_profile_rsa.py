"""RSA interoperability receipts for separately measured directions and input forms."""

import ctypes
from types import SimpleNamespace

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard


@pytest.fixture(scope="module")
def host_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class Module:
    def __init__(self, host_key, mode):
        self.key = host_key
        self.mode = mode
        self.calls = []
        self.params = None
        self.label = None

    def available_function_names(self):
        return {
            "C_CreateObject",
            "C_DestroyObject",
            "C_SignInit",
            "C_Sign",
            "C_VerifyInit",
            "C_Verify",
            "C_EncryptInit",
            "C_Encrypt",
            "C_DecryptInit",
            "C_Decrypt",
        }

    def C_CreateObject(self, sh, ptr, n, out):  # noqa: N802
        self.calls.append("create")
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
        numbers = self.key.private_numbers()
        assert int.from_bytes(fields[ck.CKA_MODULUS], "big") == numbers.public_numbers.n
        assert int.from_bytes(fields[ck.CKA_PUBLIC_EXPONENT], "big") == 65537
        if ck.CKA_PRIVATE_EXPONENT in fields:
            assert int.from_bytes(fields[ck.CKA_PRIVATE_EXPONENT], "big") == numbers.d
            assert fields[ck.CKA_SENSITIVE] == b"\1" and fields[ck.CKA_EXTRACTABLE] == b"\0"
        self.fields = set(fields)
        if self.mode == "import":
            return ck.CKR_TEMPLATE_INCONSISTENT
        out._obj.value = 19
        return ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert (sh, key) == (3, 19)
        self.calls.append("destroy")
        return 0

    def _init(self, sh, packed, key):
        self.calls.append("init")
        assert sh == 3 and key == 19
        m = packed._obj
        self.mechanism = m.mechanism
        if self.mode == "init":
            return ck.CKR_MECHANISM_PARAM_INVALID
        if m.mechanism == ck.CKM_RSA_PKCS_OAEP:
            params = ctypes.cast(m.pParameter, ctypes.POINTER(ck.CK_RSA_PKCS_OAEP_PARAMS)).contents
            assert params.source == ck.CKZ_DATA_SPECIFIED
            self.label = (
                ctypes.string_at(params.pSourceData, params.ulSourceDataLen)
                if params.pSourceData
                else None
            )
            self.params = (params.hashAlg, params.mgf, params.ulSourceDataLen)
            if self.mode == "oaep-refusal":
                return ck.CKR_ARGUMENTS_BAD
        elif m.ulParameterLen:
            params = ctypes.cast(m.pParameter, ctypes.POINTER(ck.CK_RSA_PKCS_PSS_PARAMS)).contents
            self.params = (params.hashAlg, params.mgf, params.sLen)
        return 0

    C_EncryptInit = C_DecryptInit = C_SignInit = C_VerifyInit = _init

    def _signature(self, data):
        if self.mechanism == ck.CKM_SHA3_256_RSA_PKCS_PSS:
            assert self.params == (ck.CKM_SHA3_256, ck.CKG_MGF1_SHA3_256, 32)
            digest = hashes.SHA3_256()
            pad = padding.PSS(mgf=padding.MGF1(digest), salt_length=32)
        else:
            assert self.params is None
            assert self.mechanism in (ck.CKM_RSA_PKCS, ck.CKM_SHA256_RSA_PKCS, ck.CKM_RSA_X_509)
            if self.mechanism != ck.CKM_SHA256_RSA_PKCS:
                from pkcs11_check.testcases.characterization_disposable.probe_rsa import MESSAGE

                if self.mechanism == ck.CKM_RSA_X_509:
                    assert len(data) == 256 and data.startswith(b"\0\1\xff") and data[-52] == 0
                    data = data[-51:]
                assert len(data) == 51 and data.startswith(
                    bytes.fromhex("3031300d060960864801650304020105000420")
                )
                ctx = hashes.Hash(hashes.SHA256())
                ctx.update(MESSAGE)
                assert data[-32:] == ctx.finalize()
                data = MESSAGE
            digest = hashes.SHA256()
            pad = padding.PKCS1v15()
        return data, pad, digest

    def _write(self, output, size, result):
        assert size._obj.value == 256
        if self.mode == "device":
            return ck.CKR_DEVICE_ERROR
        if self.mode == "terminal":
            return ck.CKR_DATA_LEN_RANGE
        if self.mode == "wrong":
            result = bytes(len(result))
        output[: len(result)] = result
        size._obj.value = len(result)
        return 0

    def C_Sign(self, sh, data, n, output, size):  # noqa: N802
        self.calls.append("sign")
        assert ck.CKA_SIGN in self.fields and ck.CKA_PRIVATE_EXPONENT in self.fields
        return self._write(output, size, self.key.sign(*self._signature(bytes(data[:n]))))

    def C_Verify(self, sh, data, n, signature, length):  # noqa: N802
        self.calls.append("verify")
        assert ck.CKA_VERIFY in self.fields and ck.CKA_PRIVATE_EXPONENT not in self.fields
        self.key.public_key().verify(bytes(signature[:length]), *self._signature(bytes(data[:n])))
        return ck.CKR_SIGNATURE_INVALID if self.mode == "wrong" else 0

    def _encryption(self):
        if self.mechanism == ck.CKM_RSA_PKCS:
            return padding.PKCS1v15()
        assert self.mechanism == ck.CKM_RSA_PKCS_OAEP
        digest, mgf, n = self.params
        assert n == len(self.label or b"")
        return padding.OAEP(
            padding.MGF1(
                {
                    ck.CKG_MGF1_SHA1: hashes.SHA1(),  # nosec B303
                    ck.CKG_MGF1_SHA224: hashes.SHA224(),
                    ck.CKG_MGF1_SHA256: hashes.SHA256(),
                    ck.CKG_MGF1_SHA384: hashes.SHA384(),
                    ck.CKG_MGF1_SHA512: hashes.SHA512(),
                }[mgf]
            ),
            {
                ck.CKM_SHA_1: hashes.SHA1(),  # nosec B303
                ck.CKM_SHA224: hashes.SHA224(),
                ck.CKM_SHA256: hashes.SHA256(),
                ck.CKM_SHA384: hashes.SHA384(),
                ck.CKM_SHA512: hashes.SHA512(),
            }[digest],
            self.label,
        )

    def C_Encrypt(self, sh, data, n, output, size):  # noqa: N802
        self.calls.append("encrypt")
        assert ck.CKA_ENCRYPT in self.fields and ck.CKA_PRIVATE_EXPONENT not in self.fields
        return self._write(
            output, size, self.key.public_key().encrypt(bytes(data[:n]), self._encryption())
        )

    def C_Decrypt(self, sh, data, n, output, size):  # noqa: N802
        self.calls.append("decrypt")
        assert ck.CKA_DECRYPT in self.fields and ck.CKA_PRIVATE_EXPONENT in self.fields
        return self._write(output, size, self.key.decrypt(bytes(data[:n]), self._encryption()))


def measure(monkeypatch, host_key, form, direction, mode="ok"):
    from pkcs11_check.testcases.characterization_disposable import probe_rsa as p

    def generate():
        if mode == "host":
            raise UnsupportedAlgorithm("not available")
        return host_key

    monkeypatch.setattr(p, "new_key", generate)
    raw = Module(host_key, mode)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=1), sh=3, has_mechanism=lambda _: True
        )
    )
    values = []
    case = p.test_rsa_encryption if direction in ("encrypt", "decrypt") else p.test_rsa_signature
    try:
        try:
            case(objects, lambda k, v: values.append((k, v)), form, direction)
        except pytest.skip.Exception:
            assert mode in ("host", "import")
    finally:
        objects.close()
    [(tag, item)] = values
    if mode == "host":
        assert tag == "pkcs11_admission_v2" and item["reason"] == "host_oracle_unavailable"
    else:
        assert tag == "pkcs11_characterization_v2" and valid_observation(item), item
        assert str(host_key.private_numbers().d) not in repr(item)
    return raw, item


@pytest.mark.parametrize("direction", ("sign", "verify"))
@pytest.mark.parametrize("form", ("pkcs-sha256", "pss-sha3_256", "digest-info", "encoded"))
def test_signature_form_and_host_direction(monkeypatch, host_key, form, direction):
    raw, item = measure(monkeypatch, host_key, form, direction)
    assert raw.calls == ["create", "init", direction, "destroy"]
    assert item["oracle"]["comparison"] == "match"
    assert item["context"]["mechanism_id"] == raw.mechanism
    assert item["operation"] == "C_" + direction.title()
    if form == "pss-sha3_256":
        assert item["parameters"]["mgf_hash"] == "sha3_256"
        assert item["parameters"]["salt_length"] == 32
    _, wrong = measure(monkeypatch, host_key, form, direction, "wrong")
    if direction == "sign":
        assert wrong["oracle"]["comparison"] == "mismatch"
    else:
        assert wrong["ckr"] == ck.CKR_SIGNATURE_INVALID


@pytest.mark.parametrize("direction", ("encrypt", "decrypt"))
@pytest.mark.parametrize(
    "form,digest,mgf,label_form",
    [
        ("pkcs", None, None, None),
        ("oaep-sha1", "sha1", "sha1", "null"),
        ("oaep-sha1-label-one-byte", "sha1", "sha1", "one-byte"),
        ("oaep-sha1-label", "sha1", "sha1", "value"),
        ("oaep-sha1-mgf1-sha256", "sha1", "sha256", "null"),
        ("oaep-sha224", "sha224", "sha224", "null"),
        ("oaep-sha256", "sha256", "sha256", "null"),
        ("oaep-sha256-label-one-byte", "sha256", "sha256", "one-byte"),
        ("oaep-sha256-label", "sha256", "sha256", "value"),
        ("oaep-sha256-mgf1-sha1", "sha256", "sha1", "null"),
        ("oaep-sha384", "sha384", "sha384", "null"),
        ("oaep-sha512", "sha512", "sha512", "null"),
    ],
)
def test_external_rsa_encryption_and_decryption(
    monkeypatch, host_key, form, direction, digest, mgf, label_form
):
    raw, item = measure(monkeypatch, host_key, form, direction)
    assert raw.calls == ["create", "init", direction, "destroy"]
    assert item["oracle"]["comparison"] == "match"
    params = item["parameters"]
    if label_form is not None:
        assert params["label_pointer_present"] == (raw.label is not None) == (label_form != "null")
        assert params["label_length"] == len(raw.label or b"")
        assert params["label_length"] == {"null": 0, "one-byte": 1, "value": 17}[label_form]
        assert (params["digest_name"], params["mgf_hash"]) == (digest, mgf)
        assert not raw.label or raw.label.hex() not in repr(item)
        refused, rejected = measure(monkeypatch, host_key, form, direction, "oaep-refusal")
        assert refused.calls == ["create", "init", "destroy"]
        assert rejected["parameters"] == params and rejected["ckr"] == ck.CKR_ARGUMENTS_BAD
        assert rejected["context"]["returned_stage"] == rejected["operation"] + "Init"
    _, wrong = measure(monkeypatch, host_key, form, direction, "wrong")
    assert wrong["oracle"]["comparison"] == "mismatch"


def test_rsa_keeps_prerequisites_and_exact_returns(monkeypatch, host_key):
    from pkcs11_check.testcases.characterization_disposable import probe_rsa as p

    assert {
        "pkcs-md5",
        "pkcs-sha1",
        "pkcs-sha3_512",
        "pss-sha1",
        "pss-sha3_384",
        "digest-info",
        "encoded",
    } <= set(p.SIGNATURES)
    for form in (*p.SIGNATURES, *p.ENCRYPTION):
        direction = "encrypt" if form in p.ENCRYPTION else "sign"
        raw, item = measure(monkeypatch, host_key, form, direction, "init")
        assert raw.calls == ["create", "init", "destroy"]
        assert item["context"]["returned_stage"] == "C_" + direction.title() + "Init"
        assert item["ckr"] == ck.CKR_MECHANISM_PARAM_INVALID
    raw, item = measure(monkeypatch, host_key, "pkcs-sha256", "sign", "import")
    assert raw.calls == ["create"] and item["operation"] == "C_CreateObject"
    raw, item = measure(monkeypatch, host_key, "pkcs", "decrypt", "host")
    assert not raw.calls
    _, item = measure(monkeypatch, host_key, "oaep-sha256", "decrypt", "terminal")
    assert item["ckr"] == ck.CKR_DATA_LEN_RANGE and item["context"]["returned_stage"] == "C_Decrypt"
    with pytest.raises(CkrAssertionError):
        measure(monkeypatch, host_key, "pkcs-sha256", "sign", "device")


@pytest.mark.parametrize("form", ("x931-sha256", "x931-sha1-combined", "pkcs-ripemd160"))
def test_legacy_external_checks_use_provider_signature(monkeypatch, host_key, form):
    from pkcs11_check.testcases.characterization_disposable import probe_rsa as p

    def send(self, sh, data, n, out, size):
        self.calls.append("sign")
        assert (
            self.mechanism
            == {
                "x931-sha256": ck.CKM_RSA_X9_31,
                "x931-sha1-combined": ck.CKM_SHA1_RSA_X9_31,
                "pkcs-ripemd160": ck.CKM_RIPEMD160_RSA_PKCS,
            }[form]
        )
        if form == "x931-sha256":
            assert n == 33 and data[32] == 0x34
        else:
            assert bytes(data[:n]) == p.MESSAGE
        return self._write(out, size, bytes(256))

    monkeypatch.setattr(p, "new_key", lambda: host_key)
    monkeypatch.setattr(Module, "C_Sign", send)
    raw = Module(host_key, "ok")
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=1), sh=3, has_mechanism=lambda _: True
        )
    )
    values = []
    try:
        p.test_rsa_legacy_sign(objects, lambda _, v: values.append(v), form)
    finally:
        objects.close()
    [item] = values
    assert valid_observation(item)
    assert item["oracle"]["comparison"] == "mismatch"
    assert raw.calls == ["create", "init", "sign", "destroy"]


def test_recovery_init_requires_the_current_case_key():
    from pkcs11_check.core.characterization.disposable_admission import AdmissionError

    guard = SessionObjectGuard(SimpleNamespace(), session=3, slot=1)
    for operation in ("C_SignRecoverInit", "C_VerifyRecoverInit"):
        with pytest.raises(AdmissionError, match="not owned"):
            getattr(guard, operation)(3, None, 7)
        with pytest.raises(AdmissionError, match="different session"):
            getattr(guard, operation)(4, None, 7)


@pytest.mark.parametrize("form", ("digest-info", "encoded"))
@pytest.mark.parametrize("direction", ("sign", "verify"))
def test_recovery_stages_and_external_bytes(monkeypatch, host_key, form, direction):
    import hashlib

    from pkcs11_check.testcases.characterization_disposable import probe_rsa as p

    monkeypatch.setattr(p, "new_key", lambda: host_key)
    info = (
        bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(p.MESSAGE).digest()
    )
    encoded = b"\0\1" + b"\xff" * 202 + b"\0" + info
    data = info if form == "digest-info" else encoded
    signature = host_key.sign(p.MESSAGE, padding.PKCS1v15(), hashes.SHA256())
    operation = "C_" + direction.title() + "Recover"

    class Recover(Module):
        def available_function_names(self):
            entries = {
                "C_CreateObject",
                "C_DestroyObject",
                "C_GetMechanismInfo",
                operation + "Init",
            }
            return entries if self.mode == "missing" else entries | {operation}

        def C_GetMechanismInfo(self, slot, mechanism, info):  # noqa: N802
            assert slot == 1
            info._obj.ulMinKeySize = 1024
            info._obj.ulMaxKeySize = 4096
            info._obj.flags = (
                0 if self.mode == "flag" else ck.CKF_SIGN_RECOVER | ck.CKF_VERIFY_RECOVER
            )
            return 0

        def _recover(self, sh, source, n, out, size):
            self.calls.append("recover")
            assert bytes(source[:n]) == (data if direction == "sign" else signature)
            usage = ck.CKA_SIGN_RECOVER if direction == "sign" else ck.CKA_VERIFY_RECOVER
            assert usage in self.fields
            if self.mode == "refusal":
                return ck.CKR_FUNCTION_NOT_SUPPORTED
            return self._write(out, size, signature if direction == "sign" else data)

        C_SignRecoverInit = C_VerifyRecoverInit = Module._init
        C_SignRecover = C_VerifyRecover = _recover

    for mode in ("missing", "flag", "init", "refusal", "ok", "wrong"):
        raw = Recover(host_key, mode)
        objects = OwnedObjects(
            SimpleNamespace(
                raw=SessionObjectGuard(raw, session=3, slot=1),
                sh=3,
                slot_id=1,
                has_mechanism=lambda _: True,
            )
        )
        values = []
        try:
            try:
                p.test_rsa_recover(objects, lambda _, v: values.append(v), form, direction)
            except pytest.skip.Exception:
                assert mode in ("missing", "flag")
        finally:
            objects.close()
        [item] = values
        assert item["operation"] == operation
        if mode in ("missing", "flag"):
            assert not raw.calls and item["operation_attempted"] is False
            assert item["prerequisite"] == (
                operation if mode == "missing" else "CKF_" + direction.upper() + "_RECOVER"
            )
        else:
            assert valid_observation(item)
            assert raw.calls[-1] == "destroy"
            if mode == "init":
                assert (
                    item["context"]["returned_stage"] == operation + "Init"
                    and "recover" not in raw.calls
                )
            elif mode == "refusal":
                assert (
                    item["context"]["returned_stage"] == operation
                    and item["ckr"] == ck.CKR_FUNCTION_NOT_SUPPORTED
                )
            else:
                assert item["oracle"]["comparison"] == ("match" if mode == "ok" else "mismatch")


@pytest.mark.parametrize("direction", ("sign", "verify"))
@pytest.mark.parametrize(
    "cleanup,ckr",
    [
        ("cancel", ck.CKR_OK),
        ("cancel", ck.CKR_OPERATION_CANCEL_FAILED),
        ("cancel", ck.CKR_FUNCTION_NOT_SUPPORTED),
        ("retry", ck.CKR_OK),
        ("retry-with-cancel-entry", ck.CKR_OK),
        ("retry", ck.CKR_OPERATION_NOT_INITIALIZED),
        ("retry", ck.CKR_DEVICE_ERROR),
        ("retry", ck.CKR_BUFFER_TOO_SMALL),
    ],
)
def test_rsa_recovery_finishes_pending_buffer_refusal(
    monkeypatch, host_key, direction, cleanup, ckr, tmp_path, capsys
):
    import json

    from pkcs11_check.report.profile import main as report_main
    from pkcs11_check.testcases.characterization_disposable import probe_rsa as p
    from tests.test_characterization_native_profile import capture, phase
    from tests.test_characterization_native_profile import session as session_records

    operation = "C_" + direction.title() + "Recover"
    cleanup_stage = "C_SessionCancel" if cleanup == "cancel" else operation
    pending = ckr == ck.CKR_BUFFER_TOO_SMALL or (cleanup == "cancel" and ckr != ck.CKR_OK)
    # A module without C_SessionCancel says so; that is no failure of this measurement.
    succeeds = ckr in (
        ck.CKR_OK,
        ck.CKR_OPERATION_NOT_INITIALIZED,
        ck.CKR_FUNCTION_NOT_SUPPORTED,
    )
    monkeypatch.setattr(p, "new_key", lambda: host_key)

    class PendingRecovery(Module):
        active = False
        source = b""

        def available_function_names(self):
            optional = {"C_SessionCancel"} if cleanup != "retry" else set()
            return {
                "C_CreateObject",
                "C_DestroyObject",
                "C_GetMechanismInfo",
                operation,
                operation + "Init",
            } | optional

        def C_GetMechanismInfo(self, slot, mechanism, info):  # noqa: N802
            info._obj.ulMinKeySize = 1024
            info._obj.ulMaxKeySize = 4096
            info._obj.flags = ck.CKF_SIGN_RECOVER | ck.CKF_VERIFY_RECOVER
            return ck.CKR_OK

        def _recover(self, sh, source, n, out, size):
            assert sh == 3 and out is not None and size._obj.value == len(out)
            if not self.source:
                self.calls.append("recover")
                assert len(out) == 256
                self.source = bytes(source[:n])
                self.active = ckr != ck.CKR_OPERATION_NOT_INITIALIZED
                if self.active:
                    size._obj.value = 272
                return ck.CKR_BUFFER_TOO_SMALL
            self.calls.append("retry")
            assert bytes(source[:n]) == self.source and len(out) == 512
            if cleanup == "cancel" or ckr == ck.CKR_BUFFER_TOO_SMALL:
                size._obj.value = 528
                return ck.CKR_BUFFER_TOO_SMALL
            self.active = False
            if ckr == ck.CKR_OK:
                size._obj.value = 256
            return ckr

        def C_SessionCancel(self, sh, flag):  # noqa: N802
            self.calls.append("cancel")
            assert cleanup == "cancel" and sh == 3 and self.active
            assert flag == (ck.CKF_SIGN_RECOVER if direction == "sign" else ck.CKF_VERIFY_RECOVER)
            self.active = pending
            return ckr

        def C_DestroyObject(self, sh, handle):  # noqa: N802
            assert not self.active, "must not destroy a key while recovery is active"
            return super().C_DestroyObject(sh, handle)

        C_SignRecoverInit = C_VerifyRecoverInit = Module._init
        C_SignRecover = C_VerifyRecover = _recover

    raw = PendingRecovery(host_key, "ok")
    session = SimpleNamespace(
        raw=SessionObjectGuard(raw, session=3, slot=1),
        sh=3,
        slot_id=1,
        has_mechanism=lambda _: True,
    )
    objects = OwnedObjects(session)
    records = []

    def measure():
        p.test_rsa_recover(
            objects, lambda key, val: records.append((key, val)), "encoded", direction
        )

    try:
        if succeeds:
            measure()
        else:
            with pytest.raises(CkrAssertionError) as err:
                measure()
            assert err.value.rv == ckr and err.value.operation == cleanup_stage
    finally:
        objects.close()

    expected_calls = ["create", "init", "recover", "retry"]
    if cleanup == "cancel":
        expected_calls.append("cancel")
    if not pending:
        expected_calls.append("destroy")
    assert raw.calls == expected_calls
    [receipt] = [item for name, item in records if name == "pkcs11_characterization_v2"]
    assert valid_observation(receipt)
    assert receipt["ckr"] == ck.CKR_BUFFER_TOO_SMALL
    assert receipt["oracle"]["comparison"] == "not_applicable"
    ctx = receipt["context"]
    assert ctx.get("returned_length") == (None if ckr == ck.CKR_OPERATION_NOT_INITIALIZED else 272)
    assert ctx["cleanup_stage"] == operation and ctx["cleanup_capacity"] == 512
    assert ctx.get("cleanup_deferred_to_session_close", False) is pending
    assert not valid_observation(
        {**receipt, "parameters": {**receipt["parameters"], "cleanup_stage": operation}}
    )
    if cleanup == "cancel":
        assert ctx["cleanup_ckr"] == ck.CKR_BUFFER_TOO_SMALL and ctx["cleanup_length"] == 528
        assert ctx["cleanup_cancel_ckr"] == ckr
    else:
        assert ctx["cleanup_ckr"] == ckr and "cleanup_cancel_ckr" not in ctx
        expected_length = {ck.CKR_OK: 256, ck.CKR_BUFFER_TOO_SMALL: 528}.get(ckr)
        assert ctx.get("cleanup_length") == expected_length
    if not succeeds:
        [error] = [item for name, item in records if name == "pkcs11_profile_error_v1"]
        assert error["ckr"] == ckr and error["stage"] == cleanup_stage

    # Exercise the actual offline CLI over saved, run-bound double evidence.
    node = (
        f"testcases/characterization_disposable/probe_rsa.py::test_rsa_recover[{direction}-encoded]"
    )
    status = "passed" if succeeds else "failed"
    path = capture(
        tmp_path / "report.jsonl",
        session_records(
            phase("setup", node=node),
            phase("call", status, node=node, user_properties=records),
            phase("teardown", node=node),
        ),
    )
    args = ["--report", f"double={path}"]
    assert report_main([*args, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    [attempt] = report["profiles"]["double"]["attempts"]
    # These records have no close of the session, which would end what is still open.
    left_open = ckr == ck.CKR_FUNCTION_NOT_SUPPORTED
    collection = "inconclusive" if left_open else status
    assert attempt["collection"] == collection
    assert attempt["observations"] == [receipt]
    if not succeeds:
        assert attempt["measurement_error"] == error
    [comparison] = report["matrix"]
    assert "cleanup_stage" not in comparison["scope"]["context"]
    [outcome] = comparison["profiles"]["double"]["outcomes"]
    assert outcome["observed_context"]["cleanup_stage"] == operation
    assert report_main(args) == 0
    text_output = capsys.readouterr().out
    assert f"CKR=0x{ck.CKR_BUFFER_TOO_SMALL:x}" in text_output
    assert f'"cleanup_stage": "{operation}"' in text_output
    assert report_main([*args, "--summary"]) == 0
    summary = capsys.readouterr().out
    assert f"{collection}=1" in summary
    if not succeeds:
        assert f"at {cleanup_stage} CKR=0x{ckr:x}" in summary


@pytest.mark.parametrize("direction", ("encrypt", "decrypt"))
def test_rsa_x509_checks_full_width_and_has_no_padding(monkeypatch, host_key, direction):
    from pkcs11_check.testcases.characterization_disposable import probe_rsa as p

    monkeypatch.setattr(p, "new_key", lambda: host_key)
    plain = p.MESSAGE.rjust(256, b"\x00")
    pub = host_key.public_key().public_numbers()
    cipher = pow(int.from_bytes(plain, "big"), pub.e, pub.n).to_bytes(256, "big")

    class RawRSA(Module):
        def _process(self, sh, source, n, out, size):
            assert n == 256 and self.mechanism == ck.CKM_RSA_X_509
            assert bytes(source[:n]) == (plain if direction == "encrypt" else cipher)
            assert (ck.CKA_ENCRYPT if direction == "encrypt" else ck.CKA_DECRYPT) in self.fields
            return self._write(out, size, cipher if direction == "encrypt" else plain)

        C_Encrypt = C_Decrypt = _process

    for mode in ("ok", "wrong"):
        raw = RawRSA(host_key, mode)
        objects = OwnedObjects(
            SimpleNamespace(
                raw=SessionObjectGuard(raw, session=3, slot=1),
                sh=3,
                slot_id=1,
                has_mechanism=lambda _: True,
            )
        )
        values = []
        try:
            p.test_rsa_raw_cipher(objects, lambda _, v: values.append(v), direction)
        finally:
            objects.close()
        [item] = values
        assert valid_observation(item)
        assert (
            item["parameters"]["input_length"] == 256 and item["context"]["returned_length"] == 256
        )
        assert item["oracle"]["comparison"] == ("match" if mode == "ok" else "mismatch")


@pytest.mark.parametrize(
    "form,key_mechanism,digest,raw_input",
    [
        ("x931-sha256", ck.CKM_RSA_X9_31, "sha256", True),
        ("x931-sha1-combined", ck.CKM_SHA1_RSA_X9_31, "sha1", False),
        ("pkcs-ripemd160", ck.CKM_RIPEMD160_RSA_PKCS, "ripemd160", False),
    ],
)
def test_rsa_legacy_verify_uses_fixed_external_signature(form, key_mechanism, digest, raw_input):
    import hashlib

    from pkcs11_check.testcases._x931 import verify_x931_signature
    from pkcs11_check.testcases.characterization_disposable import probe_rsa as p

    class LegacyVerify:
        def __init__(self, mode):
            self.mode = mode
            self.calls = []

        def available_function_names(self):
            return {"C_CreateObject", "C_DestroyObject", "C_VerifyInit", "C_Verify"}

        def C_CreateObject(self, sh, ptr, n, out):  # noqa: N802
            self.calls.append("create")
            fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
            assert sh == 3 and fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == b"\0"
            assert fields[ck.CKA_VERIFY] == b"\1"
            assert ck.CKA_PRIVATE_EXPONENT not in fields and ck.CKA_VALUE not in fields
            self.modulus = int.from_bytes(fields[ck.CKA_MODULUS], "big")
            self.exponent = int.from_bytes(fields[ck.CKA_PUBLIC_EXPONENT], "big")
            assert self.modulus.bit_length() == 2048 and self.exponent == 65537
            out._obj.value = 19
            return ck.CKR_OK

        def C_VerifyInit(self, sh, packed, key):  # noqa: N802
            self.calls.append("init")
            assert (sh, key) == (3, 19)
            assert packed._obj.mechanism == key_mechanism and packed._obj.ulParameterLen == 0
            return ck.CKR_OK

        def C_Verify(self, sh, data, n, signature, length):  # noqa: N802
            self.calls.append("verify")
            assert sh == 3 and length == 256
            expected = hashlib.sha256(p.MESSAGE).digest() + b"\x34" if raw_input else p.MESSAGE
            assert bytes(data[:n]) == expected
            actual = bytes(signature[:length])
            if digest == "ripemd160":
                public = rsa.RSAPublicNumbers(self.exponent, self.modulus).public_key()
                info = public.recover_data_from_signature(actual, padding.PKCS1v15(), None)
                assert info == bytes.fromhex(
                    "3021300906052b24030201050004148748b53c9a2db8c8e93e2c275d1d5e62d52cc5c9"
                )
            else:
                assert (
                    verify_x931_signature(actual, self.exponent, self.modulus, p.MESSAGE, digest)
                    is None
                )
            return ck.CKR_SIGNATURE_INVALID if self.mode == "refused" else ck.CKR_OK

        def C_DestroyObject(self, sh, key):  # noqa: N802
            self.calls.append("destroy")
            assert (sh, key) == (3, 19)
            return ck.CKR_OK

    for mode in ("ok", "refused"):
        raw = LegacyVerify(mode)
        objects = OwnedObjects(
            SimpleNamespace(
                raw=SessionObjectGuard(raw, session=3, slot=1),
                sh=3,
                slot_id=1,
                has_mechanism=lambda _: True,
            )
        )
        records = []
        try:
            p.test_rsa_legacy_verify(objects, lambda _, receipt: records.append(receipt), form)
        finally:
            objects.close()
        [receipt] = records
        assert valid_observation(receipt)
        assert raw.calls == ["create", "init", "verify", "destroy"]
        assert receipt["operation"] == receipt["context"]["returned_stage"] == "C_Verify"
        assert receipt["context"]["mechanism_id"] == key_mechanism
        assert receipt["parameters"]["input_length"] == (33 if raw_input else len(p.MESSAGE))
        assert receipt["parameters"]["check_method"] == "known_answer"
        assert receipt["oracle"]["comparison"] == ("match" if mode == "ok" else "not_applicable")
        assert receipt["ckr"] == (ck.CKR_OK if mode == "ok" else ck.CKR_SIGNATURE_INVALID)


_PSS_HOST_CASES = (
    (
        "rsa2048-sha224-mgf-sha224-salt0",
        2048,
        hashes.SHA224,
        ck.CKM_SHA224,
        ck.CKM_SHA224_RSA_PKCS_PSS,
        hashes.SHA224,
        ck.CKG_MGF1_SHA224,
        0,
    ),
    (
        "rsa2048-sha224-mgf-sha224-salt20",
        2048,
        hashes.SHA224,
        ck.CKM_SHA224,
        ck.CKM_SHA224_RSA_PKCS_PSS,
        hashes.SHA224,
        ck.CKG_MGF1_SHA224,
        20,
    ),
    (
        "rsa2048-sha256-mgf-sha384-salt32",
        2048,
        hashes.SHA256,
        ck.CKM_SHA256,
        ck.CKM_SHA256_RSA_PKCS_PSS,
        hashes.SHA384,
        ck.CKG_MGF1_SHA384,
        32,
    ),
    (
        "rsa3072-sha256-mgf-sha256-salt32",
        3072,
        hashes.SHA256,
        ck.CKM_SHA256,
        ck.CKM_SHA256_RSA_PKCS_PSS,
        hashes.SHA256,
        ck.CKG_MGF1_SHA256,
        32,
    ),
    (
        "rsa4096-sha384-mgf-sha384-salt48",
        4096,
        hashes.SHA384,
        ck.CKM_SHA384,
        ck.CKM_SHA384_RSA_PKCS_PSS,
        hashes.SHA384,
        ck.CKG_MGF1_SHA384,
        48,
    ),
    (
        "rsa4096-sha512-mgf-sha512-salt32",
        4096,
        hashes.SHA512,
        ck.CKM_SHA512,
        ck.CKM_SHA512_RSA_PKCS_PSS,
        hashes.SHA512,
        ck.CKG_MGF1_SHA512,
        32,
    ),
    (
        "rsa4096-sha512-mgf-sha512-salt64",
        4096,
        hashes.SHA512,
        ck.CKM_SHA512,
        ck.CKM_SHA512_RSA_PKCS_PSS,
        hashes.SHA512,
        ck.CKG_MGF1_SHA512,
        64,
    ),
)
_PSS_MESSAGE = b"pkcs11-check positive public signing workflow v1"


@pytest.fixture(scope="module")
def pss_host_keys():
    return {
        size: rsa.generate_private_key(public_exponent=65537, key_size=size)
        for size in (2048, 3072, 4096)
    }


@pytest.mark.parametrize(
    "recipe_id,key_bits,hash_type,hash_id,combined_id,mgf_type,mgf_id,salt",
    _PSS_HOST_CASES,
    ids=[row[0] for row in _PSS_HOST_CASES],
)
@pytest.mark.parametrize("form", ("provider_message", "host_digest"))
def test_pss_host_sign_controls_check_emitted_signature_in_exact_positive_form(
    monkeypatch,
    pss_host_keys,
    recipe_id,
    key_bits,
    hash_type,
    hash_id,
    combined_id,
    mgf_type,
    mgf_id,
    salt,
    form,
):
    from pkcs11_check.testcases.characterization_disposable import probe_sign as p

    check = p.test_rsa_pss_sign_parameter_control
    key = pss_host_keys[key_bits]
    digest = hash_type()
    mgf_digest = mgf_type()
    pad = padding.PSS(mgf=padding.MGF1(mgf_digest), salt_length=salt)
    width = key_bits // 8
    raw_form = form == "host_digest"
    mechanism = ck.CKM_RSA_PKCS_PSS if raw_form else combined_id
    hasher = hashes.Hash(digest)
    hasher.update(_PSS_MESSAGE)
    expected_data = hasher.finalize() if raw_form else _PSS_MESSAGE
    monkeypatch.setattr(p, "_new_pss_host_key", lambda bits: pss_host_keys[bits])

    class PssDouble(Module):
        def available_function_names(self):
            return {"C_CreateObject", "C_DestroyObject", "C_SignInit", "C_Sign"}

        def C_CreateObject(self, sh, ptr, n, out):  # noqa: N802
            fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
            assert len(fields[ck.CKA_MODULUS]) == width
            assert fields[ck.CKA_SIGN] == b"\1"
            assert fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == b"\0"
            assert ck.CKA_VERIFY not in fields
            return super().C_CreateObject(sh, ptr, n, out)

        def C_SignInit(self, sh, packed, key_handle):  # noqa: N802
            assert packed._obj.mechanism == mechanism
            assert packed._obj.ulParameterLen == ctypes.sizeof(ck.CK_RSA_PKCS_PSS_PARAMS)
            params = ck.CK_RSA_PKCS_PSS_PARAMS.from_address(packed._obj.pParameter)
            assert (params.hashAlg, params.mgf, params.sLen) == (hash_id, mgf_id, salt)
            return super().C_SignInit(sh, packed, key_handle)

        def C_Sign(self, sh, src, n, dst, length):  # noqa: N802
            self.calls.append("sign")
            assert sh == 3 and length._obj.value == width == len(dst)
            assert bytes(src[:n]) == expected_data
            if self.mode == "buffer":
                length._obj.value = width + 1
                return ck.CKR_BUFFER_TOO_SMALL
            data = _PSS_MESSAGE if self.mode == "ok" else b"another ordinary public message"
            dst[:] = self.key.sign(data, pad, digest)
            return ck.CKR_OK

    parameters = []
    for mode, ckr, stage, comparison, calls in (
        ("ok", ck.CKR_OK, "C_Sign", "match", ["create", "init", "sign", "destroy"]),
        ("mismatch", ck.CKR_OK, "C_Sign", "mismatch", ["create", "init", "sign", "destroy"]),
        (
            "init",
            ck.CKR_MECHANISM_PARAM_INVALID,
            "C_SignInit",
            "not_applicable",
            ["create", "init", "destroy"],
        ),
        ("buffer", ck.CKR_BUFFER_TOO_SMALL, "C_Sign", "not_applicable", ["create", "init", "sign"]),
    ):
        raw = PssDouble(key, mode)
        guard = SessionObjectGuard(raw, session=3, slot=1)
        objects = OwnedObjects(
            SimpleNamespace(raw=guard, sh=3, slot_id=1, has_mechanism=lambda _: True)
        )
        receipts = []
        try:
            check(objects, lambda _, receipt: receipts.append(receipt), recipe_id, form)
        finally:
            objects.close()
        [receipt] = receipts
        assert valid_observation(receipt)
        assert raw.calls == calls and receipt["operation"] == "C_Sign"
        assert receipt["context"]["mechanism_id"] == mechanism
        assert receipt["context"]["returned_stage"] == stage
        assert receipt["ckr"] == ckr and receipt["oracle"]["comparison"] == comparison
        if mode == "buffer":
            assert receipt["context"]["cleanup_deferred_to_session_close"] is True
            assert receipt["context"]["returned_length"] == width + 1
            assert guard.is_destroy_deferred(19)
        params = receipt["parameters"]
        assert params["check_method"] == "independent_implementation"
        assert params["input_form"] == form and params["input_length"] == len(expected_data)
        assert params["key_bits"] == key_bits and params["signature_length"] == width
        assert params["digest_name"] == digest.name and params["mgf_hash"] == mgf_digest.name
        assert params["salt_length"] == salt
        parameters.append(params)
    assert all(params == parameters[0] for params in parameters)


def test_pss_host_control_cannot_start_if_local_oracle_is_unavailable(monkeypatch, pss_host_keys):
    from pkcs11_check.testcases.characterization_disposable import probe_sign as p

    def missing_algorithm(*_):
        raise UnsupportedAlgorithm("fixture oracle absent")

    host = SimpleNamespace(
        public_key=lambda: pss_host_keys[2048].public_key(),
        sign=missing_algorithm,
    )
    monkeypatch.setattr(p, "_new_pss_host_key", lambda bits: host)

    def unexpected_native(*_):
        raise AssertionError("A PSS operation started without an available independent host oracle")

    names = {"C_CreateObject", "C_DestroyObject", "C_SignInit", "C_Sign"}
    raw = SimpleNamespace(
        available_function_names=lambda: names, **dict.fromkeys(names, unexpected_native)
    )
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=1),
            sh=3,
            slot_id=1,
            has_mechanism=lambda _: True,
        )
    )
    receipts = []
    try:
        with pytest.raises(pytest.skip.Exception):
            p.test_rsa_pss_sign_parameter_control(
                objects,
                lambda tag, r: receipts.append((tag, r)),
                "rsa2048-sha224-mgf-sha224-salt0",
                "provider_message",
            )
    finally:
        objects.close()
    [(tag, receipt)] = receipts
    assert tag == "pkcs11_admission_v2" and receipt["reason"] == "host_oracle_unavailable"
    assert receipt["operation_attempted"] is False


@pytest.mark.parametrize(
    "probe,args,operation",
    (
        ("test_rsa_signature", ("pkcs-sha256", "sign"), "C_Sign"),
        ("test_rsa_signature", ("pkcs-sha256", "verify"), "C_Verify"),
        ("test_rsa_encryption", ("pkcs", "encrypt"), "C_Encrypt"),
        ("test_rsa_encryption", ("oaep-sha256", "decrypt"), "C_Decrypt"),
        ("test_rsa_raw_cipher", ("encrypt",), "C_Encrypt"),
        ("test_rsa_raw_cipher", ("decrypt",), "C_Decrypt"),
        ("test_rsa_legacy_sign", ("x931-sha256",), "C_Sign"),
        ("test_rsa_recover", ("digest-info", "sign"), "C_SignRecover"),
        ("test_rsa_recover", ("encoded", "verify"), "C_VerifyRecover"),
        ("test_rsa_legacy_verify", ("x931-sha256",), "C_Verify"),
    ),
)
@pytest.mark.parametrize("required", ("C_DestroyObject", "data"))
def test_rsa_missing_selected_entry_never_imports_key(
    monkeypatch, probe, args, operation, required
):
    from pkcs11_check.testcases.characterization_disposable import probe_rsa as p

    missing = operation if required == "data" else required

    def unexpected_native(*_):
        raise AssertionError("Native stage dispatched despite an unavailable selected entry")

    def unexpected_host_key():
        raise AssertionError("Host key preparation started before entry admission")

    entries = {
        "C_CreateObject",
        "C_DestroyObject",
        "C_GetMechanismInfo",
        operation + "Init",
        operation,
    }
    raw = SimpleNamespace(
        available_function_names=lambda: entries - {missing},
        **dict.fromkeys(entries, unexpected_native),
    )
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=1),
            sh=3,
            slot_id=1,
            has_mechanism=lambda _: True,
        )
    )
    monkeypatch.setattr(p, "new_key", unexpected_host_key)
    facts = []
    try:
        with pytest.raises(pytest.skip.Exception):
            getattr(p, probe)(objects, lambda tag, row: facts.append((tag, row)), *args)
    finally:
        objects.close()
    [(tag, row)] = facts
    assert tag == "pkcs11_admission_v2" and row["operation_attempted"] is False
    assert row["operation"] == operation and row["prerequisite"] == missing
    assert row["reason"] == "function_entry_point_unavailable"


def test_rsa_saved_admission_distinguishes_unavailable_function_from_callable_refusal(
    monkeypatch, host_key, tmp_path
):
    from pkcs11_check.core.characterization.native_profile import profile_report
    from pkcs11_check.testcases.characterization_disposable import probe_rsa as p
    from tests.test_characterization_native_profile import capture, phase, session

    class SignAvailabilityDouble(Module):
        def available_function_names(self):
            entries = {"C_CreateObject", "C_DestroyObject", "C_SignInit", "C_Sign"}
            return entries - {"C_Sign"} if self.mode == "missing" else entries

        def C_Sign(self, sh, source, n, output, size):  # noqa: N802
            self.calls.append("sign")
            assert sh == 3 and bytes(source[:n]) == p.MESSAGE
            return ck.CKR_FUNCTION_NOT_SUPPORTED

    monkeypatch.setattr(p, "new_key", lambda: host_key)
    rows = []
    node = (
        "src/pkcs11_check/testcases/characterization_disposable/"
        "probe_rsa.py::test_rsa_signature[sign-pkcs-sha256]"
    )
    for mode in ("missing", "callable-refusal"):
        raw = SignAvailabilityDouble(host_key, mode)
        objects = OwnedObjects(
            SimpleNamespace(
                raw=SessionObjectGuard(raw, session=3, slot=1),
                sh=3,
                slot_id=1,
                has_mechanism=lambda _: True,
            )
        )
        facts = []
        record = lambda tag, row: facts.append((tag, row))  # noqa: E731
        try:
            if mode == "missing":
                with pytest.raises(pytest.skip.Exception):
                    p.test_rsa_signature(objects, record, "pkcs-sha256", "sign")
            else:
                p.test_rsa_signature(objects, record, "pkcs-sha256", "sign")
        finally:
            objects.close()
        if mode == "missing":
            assert not raw.calls
        else:
            assert raw.calls == ["create", "init", "sign", "destroy"]
        rows.extend(
            (
                phase("setup", node=node),
                phase(
                    "call",
                    "skipped" if mode == "missing" else "passed",
                    node=node,
                    user_properties=facts,
                ),
                phase("teardown", node=node),
            )
        )
    result = profile_report(capture(tmp_path / "report.jsonl", session(*rows)))
    assert result["source"]["invalid_observations"] == 0
    missing, callable_refusal = result["attempts"]
    assert missing["collection"] == "skipped" and missing["observations"] == []
    assert missing["admission"]["prerequisite"] == "C_Sign"
    assert missing["admission"]["operation_attempted"] is False
    assert callable_refusal["collection"] == "passed" and callable_refusal["admission"] is None
    [receipt] = callable_refusal["observations"]
    assert receipt["operation"] == receipt["context"]["returned_stage"] == "C_Sign"
    assert receipt["behavior"] == "refused" and receipt["ckr"] == ck.CKR_FUNCTION_NOT_SUPPORTED
