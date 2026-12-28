"""RSA signing, verification and cipher directions with host interoperability checks."""

import hashlib
import json
from ctypes import Array, byref
from importlib.resources import files

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_oaep, mech_pss
from pkcs11_check.raw.recipes import (
    OutputLengthOverrunError,
    import_rsa_private_key,
    import_rsa_public_key,
    to_ubyte_buf,
)
from pkcs11_check.testcases._x931 import verify_x931_signature, x931_sign_input
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    RecordProperty,
    fail_measurement,
    public_vector_or_skip,
    unexpected_return,
)
from pkcs11_check.testcases.characterization_disposable._cipher import cipher_once
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)
from pkcs11_check.testcases.characterization_disposable.probe_sign import sign_and_check
from pkcs11_check.testcases.characterization_disposable.probe_verify import verify_positive

MESSAGE = b"pkcs11-check positive RSA interoperability"
_LABEL = b"pkcs11-check OAEP"
_WIDTH = 256
_HASHES: dict[str, hashes.HashAlgorithm] = {
    "sha1": hashes.SHA1(),  # nosec B303
    "sha224": hashes.SHA224(),
    "sha256": hashes.SHA256(),
    "sha384": hashes.SHA384(),
    "sha512": hashes.SHA512(),
    "sha3_224": hashes.SHA3_224(),
    "sha3_256": hashes.SHA3_256(),
    "sha3_384": hashes.SHA3_384(),
    "sha3_512": hashes.SHA3_512(),
}
SIGNATURES = (
    "digest-info",
    "encoded",
    "pkcs-md5",
    *(f"{scheme}-{name}" for scheme in ("pkcs", "pss") for name in _HASHES),
)
_OAEP_FORMS = {
    # Default label is NULL/0 (PKCS #11 OAEP parameter contract).
    "oaep-sha1": ("sha1", "sha1", None),
    "oaep-sha1-label-one-byte": ("sha1", "sha1", _LABEL[:1]),
    "oaep-sha1-label": ("sha1", "sha1", _LABEL),
    "oaep-sha1-mgf1-sha256": ("sha1", "sha256", None),
    "oaep-sha224": ("sha224", "sha224", None),
    "oaep-sha256": ("sha256", "sha256", None),
    "oaep-sha256-label-one-byte": ("sha256", "sha256", _LABEL[:1]),
    "oaep-sha256-label": ("sha256", "sha256", _LABEL),
    "oaep-sha256-mgf1-sha1": ("sha256", "sha1", None),
    "oaep-sha384": ("sha384", "sha384", None),
    "oaep-sha512": ("sha512", "sha512", None),
}
ENCRYPTION = ("pkcs", *_OAEP_FORMS)


def new_key() -> rsa.RSAPrivateKey:
    """Fresh host-only test material. No keys are stored in the observation."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def import_key(s: RawSession, key: rsa.RSAPrivateKey, usage: ck.CKA) -> int:
    """Import only the half and usage required by this operation."""
    attrs = {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, usage: True}
    public = key.public_key().public_numbers()
    n = public.n.to_bytes(_WIDTH, "big")
    e = public.e.to_bytes(3, "big")
    if usage in (ck.CKA_ENCRYPT, ck.CKA_VERIFY, ck.CKA_WRAP, ck.CKA_VERIFY_RECOVER):
        return import_rsa_public_key(s.raw, s.sh, n=n, e=e, attrs=attrs)
    assert usage in (ck.CKA_DECRYPT, ck.CKA_SIGN, ck.CKA_UNWRAP, ck.CKA_SIGN_RECOVER)
    private = key.private_numbers()
    return import_rsa_private_key(
        s.raw,
        s.sh,
        n=n,
        e=e,
        d=private.d.to_bytes(_WIDTH, "big"),
        p=private.p.to_bytes(_WIDTH // 2, "big"),
        q=private.q.to_bytes(_WIDTH // 2, "big"),
        dmp1=private.dmp1.to_bytes(_WIDTH // 2, "big"),
        dmq1=private.dmq1.to_bytes(_WIDTH // 2, "big"),
        iqmp=private.iqmp.to_bytes(_WIDTH // 2, "big"),
        attrs={**attrs, ck.CKA_SENSITIVE: True, ck.CKA_EXTRACTABLE: False},
    )


def _require_owned_operation(
    s: RawSession, obs: CryptoObservation, *, check_flag: bool = False
) -> None:
    obs.no_operation_if_unadvertised(s)
    entries = ["C_CreateObject", "C_DestroyObject", obs.operation + "Init", obs.operation]
    if check_flag:
        entries.append("C_GetMechanismInfo")
    obs.require_functions(s, *entries, check_flag=check_flag)


def _hash(name: str) -> ck.CKM:
    if name == "sha1":
        return ck.CKM_SHA_1
    mechanism: ck.CKM = getattr(ck, "CKM_" + name.upper())
    return mechanism


def _mgf(name: str) -> ck.CKG:
    mgf: ck.CKG = getattr(ck, "CKG_MGF1_" + name.upper())
    return mgf


def _signature_input(form: str) -> tuple[ck.CKM, str, str, bytes]:
    if form in ("digest-info", "encoded"):
        # RFC 8017, EMSA-PKCS1-v1_5, with a SHA-256 DigestInfo.
        info = (
            bytes.fromhex("3031300d060960864801650304020105000420")
            + hashlib.sha256(MESSAGE).digest()
        )
        if form == "digest-info":
            return ck.CKM_RSA_PKCS, "sha256", "host_digest_info", info
        encoded = b"\0\1" + b"\xff" * (_WIDTH - len(info) - 3) + b"\0" + info
        return ck.CKM_RSA_X_509, "sha256", "host_encoded_message", encoded
    scheme, name = form.split("-")
    suffix = "_RSA_PKCS_PSS" if scheme == "pss" else "_RSA_PKCS"
    mechanism: ck.CKM = getattr(ck, "CKM_" + name.upper() + suffix)
    return mechanism, name, "provider_message", MESSAGE


@pytest.mark.parametrize("form", SIGNATURES)
@pytest.mark.parametrize("direction", ("sign", "verify"))
def test_rsa_signature(
    disposable_objects: OwnedObjects, record_property: RecordProperty, form: str, direction: str
) -> None:
    """One host key, one independent check, one measured native direction."""
    s = disposable_objects.session
    sign = direction == "sign"
    mech, name, shape, data = _signature_input(form)
    digest = hashes.MD5() if name == "md5" else _HASHES[name]
    parameters: PublicFields = {
        "check_method": "independent_implementation",
        "key_type": "CKK_RSA",
        "key_bits": _WIDTH * 8,
        "key_usage": direction,
        "message_length": len(MESSAGE),
        "input_length": len(data),
        "signature_length": _WIDTH,
        "digest_name": name,
        "input_form": shape,
        "output_buffer": "single_known_capacity" if sign else "external_signature",
    }
    pad: padding.AsymmetricPadding
    if form.startswith("pss-"):
        parameters.update(mgf_hash=name, salt_length=digest.digest_size)
        pad = padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size)
        packed = mech_pss(mech, hash_mech=_hash(name), mgf=_mgf(name), salt_len=digest.digest_size)
    else:
        pad = padding.PKCS1v15()
        packed = mech_simple(mech)
    obs = CryptoObservation(
        "C_Sign" if sign else "C_Verify",
        mech,
        parameters,
        f"host-rsa2048-{form}-{'verify' if sign else 'signature'}",
        record_property,
        import_key_encoding="rsa-crt-integers" if sign else "rsa-public-integers",
    )
    _require_owned_operation(s, obs)
    try:
        private = new_key()
        public = private.public_key()
        # Establish host support before the provider call. This signature is
        # only an input for Verify. It can never confirm a Sign output.
        external = private.sign(MESSAGE, pad, digest)
        public.verify(external, MESSAGE, pad, digest)
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")

    def create() -> int:
        return import_key(s, private, ck.CKA_SIGN if sign else ck.CKA_VERIFY)

    if sign:
        sign_and_check(
            disposable_objects,
            obs,
            create,
            packed,
            data,
            _WIDTH,
            lambda actual: public.verify(actual, MESSAGE, pad, digest),
        )
    else:
        verify_positive(disposable_objects, obs, create, packed, data, external)


@pytest.mark.parametrize("form", ENCRYPTION)
@pytest.mark.parametrize("direction", ("encrypt", "decrypt"))
def test_rsa_encryption(
    disposable_objects: OwnedObjects, record_property: RecordProperty, form: str, direction: str
) -> None:
    """Host-decrypt the actual ciphertext or submit an independent ciphertext."""
    s = disposable_objects.session
    encrypt = direction == "encrypt"
    oaep = form in _OAEP_FORMS
    mech = ck.CKM_RSA_PKCS_OAEP if oaep else ck.CKM_RSA_PKCS
    parameters: PublicFields = {
        "check_method": "independent_implementation",
        "key_type": "CKK_RSA",
        "key_bits": _WIDTH * 8,
        "key_usage": direction,
        "message_length": len(MESSAGE),
        "input_length": len(MESSAGE) if encrypt else _WIDTH,
        "output_capacity": _WIDTH,
        "output_buffer": "single_known_capacity",
        "mode": "oaep" if oaep else "pkcs1-v1.5",
    }
    pad: padding.AsymmetricPadding
    if oaep:
        name, mgf, label = _OAEP_FORMS[form]
        pad = padding.OAEP(mgf=padding.MGF1(_HASHES[mgf]), algorithm=_HASHES[name], label=label)
        packed = mech_oaep(mech, hash_mech=_hash(name), mgf=_mgf(mgf), source_data=label)
        parameters.update(
            digest_name=name,
            mgf_hash=mgf,
            label_length=int(packed.params.ulSourceDataLen),
            label_pointer_present=bool(packed.params.pSourceData),
        )
    else:
        pad = padding.PKCS1v15()
        packed = mech_simple(mech)
    obs = CryptoObservation(
        "C_Encrypt" if encrypt else "C_Decrypt",
        mech,
        parameters,
        f"host-rsa2048-{form}-{'decrypt' if encrypt else 'ciphertext'}",
        record_property,
        import_key_encoding="rsa-public-integers" if encrypt else "rsa-crt-integers",
    )
    _require_owned_operation(s, obs)
    try:
        private = new_key()
        external = private.public_key().encrypt(MESSAGE, pad)
        assert private.decrypt(external, pad) == MESSAGE
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    data = MESSAGE if encrypt else external
    key = obs.import_handle(
        disposable_objects,
        lambda: import_key(s, private, ck.CKA_ENCRYPT if encrypt else ck.CKA_DECRYPT),
    )

    def check(actual: bytes) -> bool:
        if not encrypt:
            return actual == MESSAGE
        if len(actual) != _WIDTH:
            return False
        try:
            return private.decrypt(actual, pad) == MESSAGE
        except ValueError:
            return False

    cipher_once(s, obs, key, packed, data, _WIDTH, check)


@pytest.mark.parametrize("direction", ("encrypt", "decrypt"))
def test_rsa_raw_cipher(
    disposable_objects: OwnedObjects, record_property: RecordProperty, direction: str
) -> None:
    """Check both full-width CKM_RSA_X_509 directions with a public test block."""
    s = disposable_objects.session
    encrypt = direction == "encrypt"
    mech = ck.CKM_RSA_X_509
    obs = CryptoObservation(
        "C_Encrypt" if encrypt else "C_Decrypt",
        mech,
        {
            "check_method": "independent_implementation",
            "key_type": "CKK_RSA",
            "key_bits": _WIDTH * 8,
            "key_usage": direction,
            "message_length": len(MESSAGE),
            "input_length": _WIDTH,
            "output_capacity": _WIDTH,
            "output_buffer": "single_known_capacity",
            "mode": "raw-zero-extended",
        },
        "host-rsa2048-public-operation",
        record_property,
        import_key_encoding="rsa-public-integers" if encrypt else "rsa-crt-integers",
    )
    _require_owned_operation(s, obs)
    try:
        private = new_key()
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    public = private.public_key().public_numbers()
    plain = MESSAGE.rjust(_WIDTH, b"\x00")
    cipher = pow(int.from_bytes(plain, "big"), public.e, public.n).to_bytes(_WIDTH, "big")
    data, expected = (plain, cipher) if encrypt else (cipher, plain)
    key = obs.import_handle(
        disposable_objects,
        lambda: import_key(s, private, ck.CKA_ENCRYPT if encrypt else ck.CKA_DECRYPT),
    )
    cipher_once(s, obs, key, mech_simple(mech), data, _WIDTH, lambda actual: actual == expected)


@pytest.mark.parametrize("form", ("x931-sha256", "x931-sha1-combined", "pkcs-ripemd160"))
def test_rsa_legacy_sign(
    disposable_objects: OwnedObjects, record_property: RecordProperty, form: str
) -> None:
    """Check returned signatures with the X9.31 block oracle or a fixed DigestInfo."""
    s = disposable_objects.session
    mech, name = {
        "x931-sha256": (ck.CKM_RSA_X9_31, "sha256"),
        "x931-sha1-combined": (ck.CKM_SHA1_RSA_X9_31, "sha1"),
        "pkcs-ripemd160": (ck.CKM_RIPEMD160_RSA_PKCS, "ripemd160"),
    }[form]
    raw = mech == ck.CKM_RSA_X9_31
    data = x931_sign_input(MESSAGE, name) if raw else MESSAGE
    obs = CryptoObservation(
        "C_Sign",
        mech,
        {
            "check_method": "independent_implementation",
            "key_type": "CKK_RSA",
            "key_bits": _WIDTH * 8,
            "key_usage": "sign",
            "message_length": len(MESSAGE),
            "input_length": len(data),
            "signature_length": _WIDTH,
            "digest_name": name,
            "input_form": "host_digest_and_trailer" if raw else "provider_message",
            "output_buffer": "single_known_capacity",
        },
        f"host-rsa2048-{form}-verify",
        record_property,
        import_key_encoding="rsa-crt-integers",
    )
    _require_owned_operation(s, obs)
    try:
        private = new_key()
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    public = private.public_key()

    def check(actual: bytes) -> None:
        if name == "ripemd160":
            # DER DigestInfo, RIPEMD-160 OID and the fixed digest of MESSAGE.
            expected = bytes.fromhex(
                "3021300906052b24030201050004148748b53c9a2db8c8e93e2c275d1d5e62d52cc5c9"
            )
            if public.recover_data_from_signature(actual, padding.PKCS1v15(), None) != expected:
                raise InvalidSignature
        else:
            numbers = public.public_numbers()
            if verify_x931_signature(actual, numbers.e, numbers.n, MESSAGE, name) is not None:
                raise InvalidSignature

    sign_and_check(
        disposable_objects,
        obs,
        lambda: import_key(s, private, ck.CKA_SIGN),
        mech_simple(mech),
        data,
        _WIDTH,
        check,
    )


def _recovery_output(
    s: RawSession, operation: str, data: bytes, capacity: int
) -> tuple[int, int, Array[ck.CK_BYTE]]:
    output = (ck.CK_BYTE * capacity)()
    size = ck.CK_ULONG(capacity)
    call = getattr(s.raw, operation)
    rv = int(call(s.sh, to_ubyte_buf(data), len(data), output, byref(size)))
    return rv, int(size.value), output


def _finish_small_recovery(
    objects: OwnedObjects, obs: CryptoObservation, key: int, data: bytes, facts: PublicFields
) -> None:
    s = objects.session
    ended = False
    stage = obs.operation
    capacity = 2 * _WIDTH
    facts.update(cleanup_stage=stage, cleanup_capacity=capacity)
    try:
        # Use the original input once in a wider, fixed buffer. The reported
        # required length never controls allocation, and these bytes are discarded.
        cleanup, length, _ = _recovery_output(s, stage, data, capacity)
        facts["cleanup_ckr"] = cleanup
        if cleanup == ck.CKR_OK or (cleanup == ck.CKR_BUFFER_TOO_SMALL and length != capacity):
            facts["cleanup_length"] = length
        ended = cleanup not in (ck.CKR_BUFFER_TOO_SMALL, ck.CKR_PENDING)
        if not ended and "C_SessionCancel" in s.raw.available_function_names():
            # C_SessionCancel takes the exact CK_MECHANISM_INFO operation bit.
            stage = "C_SessionCancel"
            flag = (
                ck.CKF_SIGN_RECOVER if obs.operation == "C_SignRecover" else ck.CKF_VERIFY_RECOVER
            )
            cancel = int(s.raw.C_SessionCancel(s.sh, flag))
            facts["cleanup_cancel_ckr"] = cancel
            ended = cancel == ck.CKR_OK
            if not ended and cancel != ck.CKR_FUNCTION_NOT_SUPPORTED:
                fail_measurement(obs.record_property, stage, cancel, obs.mechanism)
            return
    finally:
        if not ended:
            objects.defer_destroy_until_session_close(key)
            facts["cleanup_deferred_to_session_close"] = True
        # Even if the cleanup call itself fails, this is still the measured return.
        obs.refusal_if_measured(int(ck.CKR_BUFFER_TOO_SMALL), obs.operation, facts=facts)
    if cleanup not in (ck.CKR_OK, ck.CKR_OPERATION_NOT_INITIALIZED):
        fail_measurement(obs.record_property, stage, cleanup, obs.mechanism)
    if cleanup == ck.CKR_OK and length > capacity:
        raise OutputLengthOverrunError(call=stage, capacity=capacity, reported=length)


@pytest.mark.parametrize("form", ("digest-info", "encoded"))
@pytest.mark.parametrize("direction", ("sign", "verify"))
def test_rsa_recover(
    disposable_objects: OwnedObjects, record_property: RecordProperty, form: str, direction: str
) -> None:
    """Check uncombined recovery calls against independent PKCS1 v1.5 values."""
    s = disposable_objects.session
    sign = direction == "sign"
    mech, name, shape, block = _signature_input(form)
    operation = "C_SignRecover" if sign else "C_VerifyRecover"
    init = operation + "Init"
    obs = CryptoObservation(
        operation,
        mech,
        {
            "check_method": "independent_implementation",
            "key_type": "CKK_RSA",
            "key_bits": _WIDTH * 8,
            "key_usage": direction + "-recover",
            "message_length": len(MESSAGE),
            "input_length": len(block) if sign else _WIDTH,
            "output_capacity": _WIDTH,
            "output_buffer": "single_known_capacity",
            "digest_name": name,
            "input_form": shape if sign else "host_signature",
            "mode": form,
        },
        f"host-rsa2048-{form}-{direction}-recover",
        record_property,
        import_key_encoding="rsa-crt-integers" if sign else "rsa-public-integers",
    )
    _require_owned_operation(s, obs, check_flag=True)
    try:
        private = new_key()
        external = private.sign(MESSAGE, padding.PKCS1v15(), hashes.SHA256())
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    data, expected = (block, external) if sign else (external, block)
    usage = ck.CKA_SIGN_RECOVER if sign else ck.CKA_VERIFY_RECOVER
    key = obs.import_handle(disposable_objects, lambda: import_key(s, private, usage))
    packed = mech_simple(mech)
    if sign:
        rv = int(s.raw.C_SignRecoverInit(s.sh, packed.byref(), key))
    else:
        rv = int(s.raw.C_VerifyRecoverInit(s.sh, packed.byref(), key))
    if rv:
        if not obs.refusal_if_measured(rv, init):
            raise unexpected_return(init, rv)
        return
    rv, length, output = _recovery_output(s, operation, data, _WIDTH)
    if rv:
        if rv == ck.CKR_BUFFER_TOO_SMALL:
            facts: PublicFields = {"returned_length": length} if length != _WIDTH else {}
            _finish_small_recovery(disposable_objects, obs, key, data, facts)
            return
        extra = () if sign else (int(ck.CKR_SIGNATURE_INVALID), int(ck.CKR_SIGNATURE_LEN_RANGE))
        if not obs.refusal_if_measured(rv, operation, extra_rejections=extra):
            raise unexpected_return(operation, rv)
        return
    if length > _WIDTH:
        raise OutputLengthOverrunError(call=operation, capacity=_WIDTH, reported=length)
    obs.complete(
        comparison="match" if bytes(output[:length]) == expected else "mismatch",
        facts={"returned_length": length},
    )


_LEGACY_VERIFY = {
    "x931-sha256": (ck.CKM_RSA_X9_31, "sha256", True),
    "x931-sha1-combined": (ck.CKM_SHA1_RSA_X9_31, "sha1", False),
    "pkcs-ripemd160": (ck.CKM_RIPEMD160_RSA_PKCS, "ripemd160", False),
}


def _legacy_public_vector(form: str) -> tuple[bytes, bytes, bytes]:
    path = files(__package__).joinpath("public_rsa_legacy.json")
    if not path.is_file():
        pytest.skip("Bundled legacy RSA signature unavailable; verification not attempted")
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["version"] == 1 and bytes.fromhex(doc["message_hex"]) == MESSAGE
    n = bytes.fromhex(doc["n_hex"])
    e = bytes.fromhex(doc["e_hex"])
    signature = bytes.fromhex(doc["signatures"][form])
    assert len(n) == len(signature) == _WIDTH and e == b"\x01\0\x01"
    return n, e, signature


@pytest.mark.parametrize("form", tuple(_LEGACY_VERIFY))
def test_rsa_legacy_verify(
    disposable_objects: OwnedObjects, record_property: RecordProperty, form: str
) -> None:
    """Verify one fixed positive OpenSSL signature without a provider Sign prerequisite."""
    s = disposable_objects.session
    mech, digest, raw_form = _LEGACY_VERIFY[form]
    data = x931_sign_input(MESSAGE, digest) if raw_form else MESSAGE
    obs = CryptoObservation(
        "C_Verify",
        mech,
        {
            "key_type": "CKK_RSA",
            "key_bits": _WIDTH * 8,
            "key_usage": "verify",
            "message_length": len(MESSAGE),
            "input_length": len(data),
            "signature_length": _WIDTH,
            "digest_name": digest,
            "input_form": "host_digest_and_trailer" if raw_form else "provider_message",
            "check_method": "known_answer",
        },
        f"fixed-positive-rsa2048-{form}-verify",
        record_property,
        import_key_encoding="rsa-public-integers",
    )
    _require_owned_operation(s, obs)
    n, e, signature = public_vector_or_skip(
        lambda: _legacy_public_vector(form), record_property, "C_Verify", mech
    )
    verify_positive(
        disposable_objects,
        obs,
        lambda: import_rsa_public_key(
            s.raw,
            s.sh,
            n=n,
            e=e,
            attrs={ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_VERIFY: True},
        ),
        mech_simple(mech),
        data,
        signature,
    )
