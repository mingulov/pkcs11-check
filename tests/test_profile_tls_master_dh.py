"""Inert wire and receipt controls for the single-output TLS 1.2 DH chain."""

import ctypes
import sys
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.admission import ERROR_PROPERTY
from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import (
    mech_simple,
    mech_tls12_extended_master_key_derive,
    mech_tls12_master_key_derive,
    mech_tls_kdf,
    mech_ulong,
)
from pkcs11_check.raw.recipes import derive_key, import_secret_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization._measure import OBSERVATION_PROPERTY
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import (
    _AES_EFFECT,
    _OWNED,
)
from pkcs11_check.testcases.characterization_disposable.probe_tls_master_dh import (
    test_tls12_dh_master_public_effect as run_probe,
)
from pkcs11_check.testcases.characterization_disposable.probe_tls_master_version import (
    _versioned_tls_master_recipe,
)
from pkcs11_check.testcases.characterization_disposable.probe_tls_master_version import (
    test_tls12_versioned_master_public_effect as run_versioned,
)

_MASTER = ck.CKM_TLS12_MASTER_KEY_DERIVE_DH
_EXTENDED = ck.CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH
_VERSIONED = ck.CKM_TLS12_MASTER_KEY_DERIVE
_EXTENDED_VERSIONED = ck.CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE
_VERSIONED_IDS = (_VERSIONED, _EXTENDED_VERSIONED)
_VERSIONED_PMS = bytes((3, 3)) + bytes(range(1, 47))
# Independent OpenSSL EVP TLS1-PRF twice then AES-ECB of bytes(range(16)).
# This test's expected effect is not calculated by the Profile implementation.
_AES = {
    _MASTER: bytes.fromhex("4e71c5bca141422703dad0fbfc438c9f"),
    _EXTENDED: bytes.fromhex("71680ccd787da39622820ff042387284"),
    _VERSIONED: bytes.fromhex("ce62a2d537937771d3999ba5df16f95b"),
    _EXTENDED_VERSIONED: bytes.fromhex("50eb078c63f80c9dd7283f0751ae2857"),
}
_TRANSCRIPT_HASH = bytes.fromhex("e09ee66eb74340defa333ae09d9805f3c735c52094536aeaef3d73a8b5715bac")


def _fields(ptr, n):
    return {
        a.type: int.from_bytes(ctypes.string_at(a.pValue, a.ulValueLen), sys.byteorder)
        for a in ptr[:n]
        if a.type != ck.CKA_VALUE
    }


class Module:
    def __init__(self, mechanism, mode):
        self.mechanism = mechanism
        self.mode = mode
        self.calls = []
        self.next_import_handle = 19
        self.fail_destroy_once = False

    def available_function_names(self):
        return {
            "C_GetMechanismInfo",
            "C_CreateObject",
            "C_DeriveKey",
            "C_EncryptInit",
            "C_Encrypt",
            "C_DestroyObject",
        }

    def C_GetMechanismInfo(self, slot, mechanism, ptr):  # noqa: N802
        assert slot == 7 and mechanism in (self.mechanism, ck.CKM_TLS_KDF, ck.CKM_AES_ECB)
        if mechanism == ck.CKM_TLS_KDF and self.mode == "exporter-error" and ptr._obj.flags:
            return ck.CKR_DEVICE_ERROR
        if mechanism == ck.CKM_TLS_KDF and self.mode == "exporter-unproven":
            return ck.CKR_OK
        ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 48
        if mechanism == ck.CKM_AES_ECB:
            ptr._obj.flags = ck.CKF_ENCRYPT
        elif mechanism != ck.CKM_TLS_KDF or self.mode != "exporter-flag":
            ptr._obj.flags = ck.CKF_DERIVE
        return ck.CKR_OK

    def C_CreateObject(self, sh, ptr, n, handle):  # noqa: N802
        self.calls.append("create")
        fields = _fields(ptr, n)
        val = next(a for a in ptr[:n] if a.type == ck.CKA_VALUE)
        assert sh == 3 and fields[ck.CKA_DERIVE] == 1
        assert fields[ck.CKA_KEY_TYPE] == ck.CKK_GENERIC_SECRET
        assert fields[ck.CKA_SENSITIVE] == 1 and fields[ck.CKA_EXTRACTABLE] == 0
        pms = _VERSIONED_PMS if self.mechanism in _VERSIONED_IDS else bytes(range(1, 33))
        assert ctypes.string_at(val.pValue, val.ulValueLen) == pms
        handle._obj.value = self.next_import_handle
        return ck.CKR_OK

    def C_DeriveKey(self, sh, mechanism, base, ptr, n, handle):  # noqa: N802
        abi = mechanism._obj
        self.calls.append(("derive", abi.mechanism, base))
        fields = _fields(ptr, n)
        assert sh == 3 and not any(a.type == ck.CKA_VALUE for a in ptr[:n])
        assert fields[ck.CKA_SENSITIVE] == 1 and fields[ck.CKA_EXTRACTABLE] == 0
        assert fields[ck.CKA_PRIVATE] == fields[ck.CKA_TOKEN] == 0
        assert fields[ck.CKA_CLASS] == ck.CKO_SECRET_KEY
        if abi.mechanism == self.mechanism:
            assert base == 19 and fields[ck.CKA_KEY_TYPE] == ck.CKK_GENERIC_SECRET
            assert fields[ck.CKA_VALUE_LEN] == 48 and fields[ck.CKA_DERIVE] == 1
            assert not ({ck.CKA_ALLOWED_MECHANISMS, ck.CKA_ENCRYPT, ck.CKA_WRAP} & fields.keys())
            if self.mechanism in (_MASTER, _VERSIONED):
                assert abi.ulParameterLen == ctypes.sizeof(ck.CK_TLS12_MASTER_KEY_DERIVE_PARAMS)
                p = ck.CK_TLS12_MASTER_KEY_DERIVE_PARAMS.from_address(abi.pParameter)
                randoms = p.RandomInfo
                assert ctypes.string_at(randoms.pClientRandom, randoms.ulClientRandomLen) == bytes(
                    range(32)
                )
                assert ctypes.string_at(randoms.pServerRandom, randoms.ulServerRandomLen) == bytes(
                    range(80, 112)
                )
            else:
                assert abi.ulParameterLen == ctypes.sizeof(
                    ck.CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS
                )
                p = ck.CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS.from_address(abi.pParameter)
                assert ctypes.string_at(p.pSessionHash, p.ulSessionHashLen) == _TRANSCRIPT_HASH
            if self.mechanism in _VERSIONED_IDS:
                assert p.pVersion and ctypes.sizeof(ck.CK_VERSION) == 2
                version = ck.CK_VERSION.from_address(p.pVersion)
                assert (version.major, version.minor) not in ((3, 3), (0, 0))
                if self.mode != "missing-version-output":
                    version.major, version.minor = (
                        3,
                        2 if self.mode == "wrong-version-output" else 3,
                    )
                if self.mode == "rewritten-version-pointer":
                    p.pVersion = None
            else:
                assert not p.pVersion
            assert p.prfHashMechanism == ck.CKM_SHA256
            if self.mode == "master-refusal":
                return ck.CKR_KEY_FUNCTION_NOT_PERMITTED
            handle._obj.value = 21
        else:
            assert abi.mechanism == ck.CKM_TLS_KDF and base == 21
            assert (fields[ck.CKA_KEY_TYPE], fields[ck.CKA_VALUE_LEN]) == (ck.CKK_AES, 16)
            assert fields[ck.CKA_ENCRYPT] == 1
            p = ck.CK_TLS_KDF_PARAMS.from_address(abi.pParameter)
            assert not p.pContextData and not p.ulContextDataLength
            assert ctypes.string_at(p.pLabel, p.ulLabelLength) == b"EXPORTER-pkcs11-check-profile"
            assert p.prfMechanism == ck.CKM_SHA256
            assert ctypes.string_at(
                p.RandomInfo.pClientRandom, p.RandomInfo.ulClientRandomLen
            ) == bytes(range(32))
            assert ctypes.string_at(
                p.RandomInfo.pServerRandom, p.RandomInfo.ulServerRandomLen
            ) == bytes(range(80, 112))
            if self.mode == "exporter-refusal":
                return ck.CKR_KEY_FUNCTION_NOT_PERMITTED
            handle._obj.value = 31
        return ck.CKR_OK

    def C_EncryptInit(self, sh, mechanism, key):  # noqa: N802
        self.calls.append("effect-init")
        assert (sh, mechanism._obj.mechanism, key) == (3, ck.CKM_AES_ECB, 31)
        return ck.CKR_OK

    def C_Encrypt(self, sh, data, n, out, length):  # noqa: N802
        self.calls.append("effect")
        assert sh == 3 and bytes(data[:n]) == bytes(range(16)) and length._obj.value == 16
        out[:16] = bytes(16) if self.mode == "wrong" else _AES[self.mechanism]
        length._obj.value = 16
        return ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        self.calls.append(("destroy", key))
        assert sh == 3
        if key == 21 and self.fail_destroy_once:
            self.fail_destroy_once = False
            return ck.CKR_DEVICE_ERROR
        return ck.CKR_OK

    def C_GetObjectSize(self, sh, key, ptr):  # noqa: N802
        self.calls.append(("size", key))
        assert sh == 3
        ptr._obj.value = 48
        return ck.CKR_OK


def _case(mechanism, mode):
    raw = Module(mechanism, mode)
    session = SimpleNamespace(
        raw=SessionObjectGuard(raw, session=3, slot=7),
        sh=3,
        slot_id=7,
        has_mechanism=lambda name: mode != "exporter-absent" or name != "CKM_TLS_KDF",
    )
    return raw, session


def _run(mechanism, mode):
    raw, session = _case(mechanism, mode)
    objs = OwnedObjects(session)
    records = []
    try:
        try:
            case = run_versioned if mechanism in _VERSIONED_IDS else run_probe
            case(objs, lambda name, item: records.append((name, item)), mechanism)
        except CkrAssertionError as exc:
            assert mode == "exporter-error" and exc.rv == ck.CKR_DEVICE_ERROR
    finally:
        objs.close()
    for name, item in records:
        if name == OBSERVATION_PROPERTY:
            assert valid_observation(item), item
    return raw.calls, records


@pytest.mark.parametrize("mechanism", (_MASTER, _EXTENDED))
@pytest.mark.parametrize(("mode", "comparison"), [("ok", "match"), ("wrong", "mismatch")])
def test_tls_dh_chain_checks_effect_once_and_destroys_owned_handles(mechanism, mode, comparison):
    calls, records = _run(mechanism, mode)
    main, intermediate, effect = [item for name, item in records if name == OBSERVATION_PROPERTY]
    assert (main["operation"], main["mechanism"], main["ckr"]) == (
        "C_DeriveKey",
        str(mechanism),
        ck.CKR_OK,
    )
    assert (intermediate["operation"], intermediate["mechanism"], intermediate["ckr"]) == (
        "C_DeriveKey",
        "CKM_TLS_KDF",
        ck.CKR_OK,
    )
    assert main["oracle"]["comparison"] == intermediate["oracle"]["comparison"] == "not_applicable"
    assert (
        "check_method" not in main["parameters"]
        and "check_method" not in intermediate["parameters"]
    )
    assert effect["operation"] == "C_Encrypt" and effect["mechanism"] == "CKM_AES_ECB"
    assert effect["parameters"]["check_method"] == "independent_implementation"
    assert effect["parameters"]["input_form"] == "C_DeriveKey.CKM_TLS_KDF"
    assert effect["parameters"]["mode"] == str(mechanism)
    assert effect["oracle"]["comparison"] == comparison
    assert calls == [
        "create",
        ("derive", mechanism, 19),
        ("derive", ck.CKM_TLS_KDF, 21),
        "effect-init",
        "effect",
        ("destroy", 31),
        ("destroy", 21),
        ("destroy", 19),
    ]


@pytest.mark.parametrize(
    "mode",
    (
        "master-refusal",
        "exporter-refusal",
        "exporter-absent",
        "exporter-flag",
        "exporter-error",
        "exporter-unproven",
    ),
)
def test_tls_master_receipt_is_not_erased_by_an_unfinished_companion(mode):
    calls, records = _run(_MASTER, mode)
    observations = [item for name, item in records if name == OBSERVATION_PROPERTY]
    primary = observations[0]
    assert primary["operation"] == "C_DeriveKey" and primary["mechanism"] == str(_MASTER)
    assert "effect-init" not in calls
    assert "check_method" not in primary["parameters"]
    if mode == "master-refusal":
        assert primary["ckr"] == ck.CKR_KEY_FUNCTION_NOT_PERMITTED
        assert calls == ["create", ("derive", _MASTER, 19), ("destroy", 19)]
    else:
        assert primary["ckr"] == ck.CKR_OK and primary["behavior"] == "returned"
        assert calls[-2:] == [("destroy", 21), ("destroy", 19)]
        if mode == "exporter-refusal":
            assert len(observations) == 2 and ("derive", ck.CKM_TLS_KDF, 21) in calls
            assert observations[1]["mechanism"] == "CKM_TLS_KDF"
            assert observations[1]["ckr"] == ck.CKR_KEY_FUNCTION_NOT_PERMITTED
        else:
            assert len(observations) == 1 and ("derive", ck.CKM_TLS_KDF, 21) not in calls
        if mode == "exporter-error":
            assert [item for name, item in records if name == ERROR_PROPERTY] == [
                {
                    "operation": "C_GetMechanismInfo",
                    "stage": "C_GetMechanismInfo",
                    "mechanism_id": int(ck.CKM_TLS_KDF),
                    "ckr": int(ck.CKR_DEVICE_ERROR),
                }
            ]
        if mode == "exporter-unproven":
            assert primary["context"]["effect"] == "exporter-flags-unproven"


@pytest.mark.parametrize("mechanism", (_MASTER, _EXTENDED))
@pytest.mark.parametrize(
    "problem", ("version", "hash", "input-width", "output-width", "extractable", "borrowed")
)
def test_dh_master_guard_rejects_mismatched_host_recipe_without_native_dispatch(mechanism, problem):
    raw, session = _case(mechanism, "ok")
    base = import_secret_key(
        session.raw, 3, ck.CKK_GENERIC_SECRET, bytes(range(1, 33)), {**_OWNED, ck.CKA_DERIVE: True}
    )
    digest = ck.CKM_SHA_1 if problem == "hash" else ck.CKM_SHA256
    public = bytes(33 if problem == "input-width" else 32)
    if mechanism == _MASTER:
        p = mech_tls12_master_key_derive(
            mechanism, public, bytes(32), digest, with_version=problem == "version"
        )
    else:
        p = mech_tls12_extended_master_key_derive(
            mechanism, digest, public, with_version=problem == "version"
        )
    attrs = {
        **_OWNED,
        ck.CKA_CLASS: ck.CKO_SECRET_KEY,
        ck.CKA_KEY_TYPE: ck.CKK_GENERIC_SECRET,
        ck.CKA_DERIVE: True,
        ck.CKA_EXTRACTABLE: problem == "extractable",
        ck.CKA_VALUE_LEN: 47 if problem == "output-width" else 48,
    }
    try:
        with pytest.raises(AdmissionError):
            derive_key(
                session.raw,
                3,
                900 if problem == "borrowed" else base,
                mechanism,
                attrs,
                mech_param=p,
            )
        assert raw.calls == ["create"]
    finally:
        session.raw.C_DestroyObject(3, base)


def _produce_master(session, mechanism=_MASTER):
    pms = _VERSIONED_PMS if mechanism == _VERSIONED else bytes(range(1, 33))
    base = import_secret_key(
        session.raw, 3, ck.CKK_GENERIC_SECRET, pms, {**_OWNED, ck.CKA_DERIVE: True}
    )
    if mechanism == _VERSIONED:
        prepare, _, _, _ = _versioned_tls_master_recipe(mechanism)
    else:
        prepare = mech_tls12_master_key_derive(
            mechanism, bytes(range(32)), bytes(range(80, 112)), ck.CKM_SHA256, with_version=False
        )
    master = derive_key(
        session.raw,
        3,
        base,
        mechanism,
        {
            **_OWNED,
            ck.CKA_CLASS: ck.CKO_SECRET_KEY,
            ck.CKA_KEY_TYPE: ck.CKK_GENERIC_SECRET,
            ck.CKA_VALUE_LEN: 48,
            ck.CKA_DERIVE: True,
        },
        mech_param=prepare,
    )
    return base, master


@pytest.mark.parametrize(
    "use",
    ("aes", "size", "fixed-hash", "embedded", "legacy", "label", "context", "width", "extractable"),
)
@pytest.mark.parametrize("producer", (_MASTER, _VERSIONED))
def test_tls_master_has_no_generic_owned_handle_permissions(use, producer):
    mock, session = _case(producer, "ok")
    base, master = _produce_master(session, producer)
    raw = session.raw
    try:
        with pytest.raises(AdmissionError):
            if use == "aes":
                raw.C_EncryptInit(3, mech_simple(ck.CKM_AES_ECB).byref(), master)
            elif use == "size":
                raw.C_GetObjectSize(3, master, ctypes.byref(ck.CK_ULONG(0)))
            else:
                mechanism = ck.CKM_TLS_KDF
                params = None
                if use == "fixed-hash":
                    mechanism = ck.CKM_SHA256_KEY_DERIVATION
                elif use == "embedded":
                    mechanism = ck.CKM_CONCATENATE_BASE_AND_KEY
                    params = mech_ulong(mechanism, master)
                else:
                    if use == "legacy":
                        mechanism = ck.CKM_TLS12_KDF
                    params = mech_tls_kdf(
                        mechanism,
                        ck.CKM_SHA256,
                        b"EXPORTER-other" if use == "label" else b"EXPORTER-pkcs11-check-profile",
                        bytes(range(32)),
                        bytes(range(80, 112)),
                        context_data=b"profile-context" if use == "context" else None,
                    )
                derive_key(
                    raw,
                    3,
                    base if use == "embedded" else master,
                    mechanism,
                    {
                        **_AES_EFFECT,
                        ck.CKA_VALUE_LEN: 32 if use == "width" else 16,
                        ck.CKA_EXTRACTABLE: use == "extractable",
                    },
                    mech_param=params,
                )
        assert mock.calls == ["create", ("derive", producer, 19)]
    finally:
        assert raw.C_DestroyObject(3, master) == raw.C_DestroyObject(3, base) == ck.CKR_OK


def test_master_role_remains_on_failed_destroy_and_not_on_reused_ordinary_handle():
    mock, session = _case(_MASTER, "ok")
    base, master = _produce_master(session)
    raw = session.raw
    size = ck.CK_ULONG(0)
    mock.fail_destroy_once = True
    assert raw.C_DestroyObject(3, master) == ck.CKR_DEVICE_ERROR
    with pytest.raises(AdmissionError):
        raw.C_GetObjectSize(3, master, ctypes.byref(size))
    assert raw.C_DestroyObject(3, master) == ck.CKR_OK
    with pytest.raises(AdmissionError):
        raw.C_GetObjectSize(3, master, ctypes.byref(size))
    mock.next_import_handle = master
    ordinary = import_secret_key(
        raw, 3, ck.CKK_GENERIC_SECRET, bytes(range(1, 33)), {**_OWNED, ck.CKA_DERIVE: True}
    )
    assert raw.C_GetObjectSize(3, ordinary, ctypes.byref(size)) == ck.CKR_OK and size.value == 48
    assert mock.calls.count(("size", master)) == 1
    assert raw.C_DestroyObject(3, ordinary) == raw.C_DestroyObject(3, base) == ck.CKR_OK


@pytest.mark.parametrize("mechanism", _VERSIONED_IDS)
@pytest.mark.parametrize(
    ("mode", "comparison"),
    (
        ("ok", "match"),
        ("wrong-version-output", "mismatch"),
        ("missing-version-output", "mismatch"),
        ("rewritten-version-pointer", "mismatch"),
    ),
)
def test_tls_version_public_invariant_is_independent_of_actual_aes_comparison(
    mechanism, mode, comparison
):
    calls, records = _run(mechanism, mode)
    primary, exporter, effect = [item for name, item in records if name == OBSERVATION_PROPERTY]
    assert primary["operation"] == "C_DeriveKey" and primary["mechanism"] == str(mechanism)
    assert (
        primary["ckr"] == ck.CKR_OK and primary["parameters"]["check_method"] == "public_invariant"
    )
    assert primary["oracle"]["comparison"] == comparison
    assert exporter["ckr"] == ck.CKR_OK and exporter["oracle"]["comparison"] == "not_applicable"
    assert "check_method" not in exporter["parameters"]
    assert effect["operation"] == "C_Encrypt" and effect["mechanism"] == "CKM_AES_ECB"
    assert effect["parameters"]["check_method"] == "independent_implementation"
    assert effect["oracle"]["comparison"] == "match"
    assert calls == [
        "create",
        ("derive", mechanism, 19),
        ("derive", ck.CKM_TLS_KDF, 21),
        "effect-init",
        "effect",
        ("destroy", 31),
        ("destroy", 21),
        ("destroy", 19),
    ]


@pytest.mark.parametrize("mode", ("exporter-error", "exporter-absent", "master-refusal"))
def test_tls_versioned_primary_receipt_survives_absent_effect_or_returns_literal_refusal(mode):
    calls, records = _run(_VERSIONED, mode)
    [primary] = [item for name, item in records if name == OBSERVATION_PROPERTY]
    assert primary["parameters"]["check_method"] == "public_invariant"
    assert primary["ckr"] == (
        ck.CKR_KEY_FUNCTION_NOT_PERMITTED if mode == "master-refusal" else ck.CKR_OK
    )
    assert primary["oracle"]["comparison"] == (
        "not_applicable" if mode == "master-refusal" else "match"
    )
    assert "effect-init" not in calls
    assert calls[-1] == ("destroy", 19)


@pytest.mark.parametrize("mechanism", _VERSIONED_IDS)
@pytest.mark.parametrize(
    "shape", ("null", "different-backing", "ordinary-unregistered", "nonfresh")
)
def test_tls_version_requires_the_exact_bound_fresh_two_byte_scalar(mechanism, shape):
    module, session = _case(mechanism, "ok")
    raw = session.raw
    input_key = import_secret_key(
        raw, 3, ck.CKK_GENERIC_SECRET, _VERSIONED_PMS, {**_OWNED, ck.CKA_DERIVE: True}
    )
    params, version, _seed, _extended = _versioned_tls_master_recipe(mechanism)
    other = ck.CK_VERSION(0x5A, 0xC3)
    if shape == "null":
        params.params.pVersion = None
    if shape == "different-backing":
        params.params.pVersion = ctypes.addressof(other)
    if shape == "ordinary-unregistered":
        del params.ck._profile_tls_version_output
    if shape == "nonfresh":
        version.minor = 3
    attrs = {
        **_OWNED,
        ck.CKA_CLASS: ck.CKO_SECRET_KEY,
        ck.CKA_KEY_TYPE: ck.CKK_GENERIC_SECRET,
        ck.CKA_DERIVE: True,
        ck.CKA_VALUE_LEN: 48,
    }
    try:
        with pytest.raises(AdmissionError):
            derive_key(raw, 3, input_key, mechanism, attrs, mech_param=params)
        assert module.calls == ["create"]
    finally:
        assert raw.C_DestroyObject(3, input_key) == ck.CKR_OK
