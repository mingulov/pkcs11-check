"""Positive classical Profile recipes checked using independent host operations."""

import ctypes
import hashlib
import sys
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, utils

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard


@pytest.fixture(scope="module")
def dsa_host_key():
    return dsa.generate_private_key(2048)


@pytest.mark.parametrize("direction", ("sign", "verify"))
@pytest.mark.parametrize(
    "family,curve,digest,form,mechanism",
    [
        ("dsa", "DSA", "sha256", "host_digest", ck.CKM_DSA),
        *(
            ("dsa", "DSA", digest, "provider_message", mechanism)
            for digest, mechanism in (
                ("sha1", ck.CKM_DSA_SHA1),
                ("sha224", ck.CKM_DSA_SHA224),
                ("sha256", ck.CKM_DSA_SHA256),
                ("sha384", ck.CKM_DSA_SHA384),
                ("sha512", ck.CKM_DSA_SHA512),
                ("sha3_224", ck.CKM_DSA_SHA3_224),
                ("sha3_256", ck.CKM_DSA_SHA3_256),
                ("sha3_384", ck.CKM_DSA_SHA3_384),
                ("sha3_512", ck.CKM_DSA_SHA3_512),
            )
        ),
        ("ec", "P-224", "sha224", "host_digest", ck.CKM_ECDSA),
        ("ec", "P-521", "sha512", "provider_message", ck.CKM_ECDSA_SHA512),
        ("ec", "P-384", "sha384", "host_digest", ck.CKM_ECDSA),
        ("ec", "P-384", "sha384", "provider_message", ck.CKM_ECDSA_SHA384),
        ("ec", "P-256", "sha1", "provider_message", ck.CKM_ECDSA_SHA1),
    ],
)
def test_classical_input_form_and_external_check(
    monkeypatch, dsa_host_key, direction, family, curve, digest, form, mechanism
):
    from pkcs11_check.testcases.characterization_disposable import probe_classical_signatures as p

    curve_and_oid = {
        "P-224": (ec.SECP224R1, bytes.fromhex("06052b81040021")),
        "P-256": (ec.SECP256R1, bytes.fromhex("06082a8648ce3d030107")),
        "P-384": (ec.SECP384R1, bytes.fromhex("06052b81040022")),
        "P-521": (ec.SECP521R1, bytes.fromhex("06052b81040023")),
    }
    sign = direction == "sign"
    host = dsa_host_key if family == "dsa" else ec.generate_private_key(curve_and_oid[curve][0]())
    public = host.public_key()
    numbers = public.public_numbers()
    parameter_bits = numbers.parameter_numbers.q.bit_length() if family == "dsa" else host.key_size
    width = (parameter_bits + 7) // 8
    algorithms = {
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
    digest_algorithm = algorithms[digest]
    hash_algorithm = digest_algorithm if family == "dsa" else ec.ECDSA(digest_algorithm)
    op = "C_Sign" if sign else "C_Verify"
    expected_data = hashlib.new(digest, p.MESSAGE).digest() if form == "host_digest" else p.MESSAGE
    if family == "dsa":
        monkeypatch.setattr(p, "_new_dsa_key", lambda: host)
    else:
        monkeypatch.setattr(p, "_new_ec_key", lambda actual: host)

    class ClassicalDouble:
        def __init__(self, mode):
            self.mode = mode
            self.calls = []

        def available_function_names(self):
            entries = {"C_CreateObject", "C_DestroyObject", op + "Init"}
            return entries | {op} if self.mode != "missing" else entries

        def C_CreateObject(self, sh, ptr, n, out):  # noqa: N802
            self.calls.append("create")
            fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
            assert sh == 3 and fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == b"\0"
            assert fields[ck.CKA_SIGN if sign else ck.CKA_VERIFY] == b"\1"
            actual_class = int.from_bytes(fields[ck.CKA_CLASS], byteorder=sys.byteorder)
            assert actual_class == (ck.CKO_PRIVATE_KEY if sign else ck.CKO_PUBLIC_KEY)
            # Only the half used by the one measured direction is imported.
            expected_key_type = ck.CKK_DSA if family == "dsa" else ck.CKK_EC
            assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == expected_key_type
            if sign:
                assert fields[ck.CKA_EXTRACTABLE] == b"\0" and fields[ck.CKA_SENSITIVE] == b"\1"
            if family == "dsa":
                params = numbers.parameter_numbers
                assert int.from_bytes(fields[ck.CKA_PRIME], "big") == params.p
                assert int.from_bytes(fields[ck.CKA_SUBPRIME], "big") == params.q
                assert int.from_bytes(fields[ck.CKA_BASE], "big") == params.g
                expected_value = host.private_numbers().x if sign else numbers.y
                assert int.from_bytes(fields[ck.CKA_VALUE], "big") == expected_value
            else:
                assert fields[ck.CKA_EC_PARAMS] == curve_and_oid[curve][1]
                if sign:
                    assert (
                        int.from_bytes(fields[ck.CKA_VALUE], "big")
                        == host.private_numbers().private_value
                    )
                else:
                    point = public.public_bytes(
                        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
                    )
                    header = (
                        bytes((4, len(point))) if len(point) < 128 else bytes((4, 129, len(point)))
                    )
                    assert fields[ck.CKA_EC_POINT] == header + point and ck.CKA_VALUE not in fields
            if self.mode == "import":
                return ck.CKR_TEMPLATE_INCONSISTENT
            out._obj.value = 19
            return ck.CKR_OK

        def C_DestroyObject(self, sh, key):  # noqa: N802
            self.calls.append("destroy")
            assert (sh, key) == (3, 19)
            return ck.CKR_OK

        def _init(self, sh, packed, key):
            self.calls.append("init")
            assert (sh, key) == (3, 19)
            assert packed._obj.mechanism == mechanism and packed._obj.ulParameterLen == 0
            return ck.CKR_OK

        C_SignInit = C_VerifyInit = _init

        def C_Sign(self, sh, source, n, out, length):  # noqa: N802
            self.calls.append("sign")
            assert bytes(source[:n]) == expected_data and length._obj.value == len(out) == 2 * width
            r, s = utils.decode_dss_signature(host.sign(p.MESSAGE, hash_algorithm))
            raw = (
                bytes(2 * width)
                if self.mode == "wrong"
                else r.to_bytes(width, "big") + s.to_bytes(width, "big")
            )
            out[: len(raw)] = raw
            return ck.CKR_OK

        def C_Verify(self, sh, source, n, signature, length):  # noqa: N802
            self.calls.append("verify")
            assert bytes(source[:n]) == expected_data and length == 2 * width
            raw = bytes(signature[:length])
            der = utils.encode_dss_signature(
                int.from_bytes(raw[:width], "big"), int.from_bytes(raw[width:], "big")
            )
            public.verify(der, p.MESSAGE, hash_algorithm)
            return ck.CKR_SIGNATURE_INVALID if self.mode == "wrong" else ck.CKR_OK

    for mode in ("ok", "wrong", "import", "missing"):
        raw = ClassicalDouble(mode)
        objects = OwnedObjects(
            SimpleNamespace(
                raw=SessionObjectGuard(raw, session=3, slot=1),
                sh=3,
                slot_id=1,
                has_mechanism=lambda _: True,
            )
        )
        records = []
        record = lambda name, value: records.append((name, value))  # noqa: E731
        selected = p.test_dsa_signature if family == "dsa" else p.test_ecdsa_signature
        args = (digest, form, direction) if family == "dsa" else (curve, digest, form, direction)
        try:
            if mode in ("import", "missing"):
                with pytest.raises(pytest.skip.Exception):
                    selected(objects, record, *args)
            else:
                selected(objects, record, *args)
        finally:
            objects.close()
        [(name, receipt)] = records
        if mode == "missing":
            assert not raw.calls and receipt["prerequisite"] == op
            continue
        assert name == "pkcs11_characterization_v2" and valid_observation(receipt)
        if mode == "import":
            assert raw.calls == ["create"] and receipt["operation"] == "C_CreateObject"
            assert "curve" not in receipt["context"] and receipt["oracle"] is None
            continue
        assert raw.calls == ["create", "init", direction, "destroy"]
        assert receipt["context"]["mechanism_id"] == mechanism
        assert receipt["parameters"]["input_length"] == len(expected_data)
        assert receipt["parameters"]["digest_name"] == digest
        assert receipt["parameters"]["check_method"] == "independent_implementation"
        assert receipt["parameters"]["signature_length"] == 2 * width
        assert receipt["oracle"]["comparison"] == (
            "match" if mode == "ok" else "mismatch" if sign else "not_applicable"
        )
        assert receipt["ckr"] == (
            ck.CKR_SIGNATURE_INVALID if mode == "wrong" and not sign else ck.CKR_OK
        )


@pytest.mark.parametrize(
    "curve,key_class", [("Ed25519", ed25519.Ed25519PrivateKey), ("Ed448", ed448.Ed448PrivateKey)]
)
def test_edwards_sign_null_is_a_distinct_checked_form(monkeypatch, curve, key_class):
    from pkcs11_check.testcases.characterization_disposable import probe_classical_signatures as p

    host = key_class.generate()
    monkeypatch.setattr(p, "_new_edwards_key", lambda actual_curve: host)

    class EdwardsDouble:
        def __init__(self, wrong):
            self.wrong = wrong
            self.calls = []

        def available_function_names(self):
            return {"C_CreateObject", "C_DestroyObject", "C_SignInit", "C_Sign"}

        def C_CreateObject(self, sh, ptr, n, out):  # noqa: N802
            self.calls.append("create")
            fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
            assert sh == 3 and fields[ck.CKA_VALUE] == host.private_bytes_raw()
            assert fields[ck.CKA_EC_PARAMS] == bytes.fromhex(
                "06032b6570" if curve == "Ed25519" else "06032b6571"
            )
            assert fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == b"\0"
            assert fields[ck.CKA_SENSITIVE] == b"\1" and fields[ck.CKA_EXTRACTABLE] == b"\0"
            out._obj.value = 19
            return ck.CKR_OK

        def C_DestroyObject(self, sh, key):  # noqa: N802
            self.calls.append("destroy")
            assert (sh, key) == (3, 19)
            return ck.CKR_OK

        def C_SignInit(self, sh, packed, key):  # noqa: N802
            self.calls.append("init")
            params = packed._obj
            assert (sh, key) == (3, 19) and params.mechanism == ck.CKM_EDDSA
            assert params.pParameter is None and params.ulParameterLen == 0
            return ck.CKR_OK

        def C_Sign(self, sh, source, n, out, length):  # noqa: N802
            self.calls.append("sign")
            assert bytes(source[:n]) == p.MESSAGE
            signature = host.sign(p.MESSAGE)
            assert length._obj.value == len(out) == len(signature)
            out[:] = bytes(len(out)) if self.wrong else signature
            return ck.CKR_OK

    for wrong in (False, True):
        raw = EdwardsDouble(wrong)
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
            p.test_eddsa_null_sign(objects, lambda _, receipt: records.append(receipt), curve)
        finally:
            objects.close()
        [receipt] = records
        assert valid_observation(receipt)
        assert raw.calls == ["create", "init", "sign", "destroy"]
        assert receipt["parameters"]["mechanism_parameters"] == "null"
        assert receipt["parameters"]["check_method"] == "independent_implementation"
        assert receipt["oracle"]["comparison"] == ("mismatch" if wrong else "match")


def test_new_classical_cases_require_full_disposable_selection():
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PIPED

    prefix = "testcases/characterization_disposable/probe_classical_signatures.py::"
    for opts in (["--quick"], ["--full"], ["--quick", "--disposable"]):
        result = PIPED.invoke(app, ["profile", "--list", *opts])
        assert result.exit_code == 0, (result.output, result.exception)
        assert not any(line.startswith(prefix) for line in result.stdout.splitlines())
    full = PIPED.invoke(app, ["profile", "--full", "--disposable", "--list"])
    assert full.exit_code == 0, (full.output, full.exception)
    nodes = [
        line.removeprefix(prefix) for line in full.stdout.splitlines() if line.startswith(prefix)
    ]
    assert len(nodes) == len(set(nodes)) == 52
    assert {node.partition("[")[0] for node in nodes} == {
        "test_dsa_signature",
        "test_ecdsa_signature",
        "test_eddsa_null_sign",
    }


@pytest.mark.parametrize("direction", ("sign", "verify"))
@pytest.mark.parametrize("host_stage", ("sign", "verify"))
def test_dsa_retires_unsupported_host_oracle_before_provider(
    monkeypatch, dsa_host_key, direction, host_stage
):
    from cryptography.exceptions import UnsupportedAlgorithm

    from pkcs11_check.testcases.characterization_disposable import probe_classical_signatures as p

    def unavailable(*_):
        raise UnsupportedAlgorithm("digest disabled by host policy")

    public = SimpleNamespace(
        public_numbers=dsa_host_key.public_key().public_numbers,
        verify=unavailable if host_stage == "verify" else dsa_host_key.public_key().verify,
    )
    unavailable_host = SimpleNamespace(
        public_key=lambda: public,
        key_size=dsa_host_key.key_size,
        private_numbers=dsa_host_key.private_numbers,
        sign=unavailable if host_stage == "sign" else dsa_host_key.sign,
    )
    monkeypatch.setattr(p, "_new_dsa_key", lambda: unavailable_host)
    op = "C_" + direction.title()

    def unexpected_native(*_):
        raise AssertionError("provider object creation happened before the host preflight")

    raw = SimpleNamespace(
        available_function_names=lambda: {"C_CreateObject", "C_DestroyObject", op + "Init", op},
        C_CreateObject=unexpected_native,
    )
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
        with pytest.raises(pytest.skip.Exception):
            p.test_dsa_signature(
                objects,
                lambda key, val: records.append((key, val)),
                "sha256",
                "host_digest",
                direction,
            )
    finally:
        objects.close()
    [(tag, receipt)] = records
    assert tag == "pkcs11_admission_v2" and receipt["reason"] == "host_oracle_unavailable"
    assert receipt["operation_attempted"] is False


_RFC8032_VERIFY = [
    (
        "ed25519ctx-foo",
        "Ed25519ctx",
        b"foo",
        bytes.fromhex("f726936d19c800494e3fdaff20b276a8"),
        "96df09e1fe6dc0818a4e2fec756d0c3a0c2a8ae0acbb2594b25a892819230f50",
    ),
    (
        "ed25519ctx-bar",
        "Ed25519ctx",
        b"bar",
        bytes.fromhex("f726936d19c800494e3fdaff20b276a8"),
        "5c3294427ef4094089259cea93a5989988222596854be3dead5f90bdac041790",
    ),
    (
        "ed25519ph-abc",
        "Ed25519ph",
        b"",
        b"abc",
        "499ad6884352539a47e9a82eedf0a4ba42a10baf9435ed256b8ae93c0b76dcab",
    ),
    (
        "ed448-rfc8032-one-byte",
        "Ed448",
        b"",
        b"\x03",
        "a609a83ed0140279f82a14068099fc329bd382ef615d3482f86633fed2d5bd47",
    ),
    (
        "ed448-rfc8032-context",
        "Ed448",
        b"foo",
        b"\x03",
        "1e78a1a628d998253c66c094a51d108a0c0f3430b11328887bee5606be67efec",
    ),
    (
        "ed448ph-abc",
        "Ed448ph",
        b"",
        b"abc",
        "3f02d63ce7effc729ed94a9003bb3f04291ec7d99ba62325311f3e351aea2237",
    ),
    (
        "ed448ph-abc-context",
        "Ed448ph",
        b"foo",
        b"abc",
        "9a400e67b329ec335b70476a64b741cbc878d67796ac9af604303d3a1349e0d5",
    ),
]


@pytest.mark.parametrize(
    "vector_id,instance,context,message,public_and_sig_sha256",
    _RFC8032_VERIFY,
    ids=[row[0] for row in _RFC8032_VERIFY],
)
def test_rfc8032_verify_keeps_public_fixture_context_and_provider_message(
    vector_id, instance, context, message, public_and_sig_sha256
):
    from pkcs11_check.testcases.characterization_disposable import probe_verify as p

    check = p.test_eddsa_verify_rfc8032_public_signature
    ed25519_case = instance.startswith("Ed25519")
    width = 32 if ed25519_case else 57
    curve_name = b"\x13\x0cedwards25519" if ed25519_case else b"\x13\x0aedwards448"
    prehash = instance.endswith("ph")

    class EdwardsVerifyDouble:
        def __init__(self, mode):
            self.mode = mode
            self.calls = []
            self.public = b""

        def available_function_names(self):
            functions = {"C_CreateObject", "C_DestroyObject", "C_VerifyInit", "C_Verify"}
            if self.mode == "missing":
                functions.remove("C_Verify")
            if self.mode == "missing-destroy":
                functions.remove("C_DestroyObject")
            return functions

        def C_CreateObject(self, sh, ptr, n, out):  # noqa: N802
            self.calls.append("create")
            fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
            assert sh == 3
            assert fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == b"\0"
            assert fields[ck.CKA_VERIFY] == b"\1"
            assert int.from_bytes(fields[ck.CKA_CLASS], sys.byteorder) == ck.CKO_PUBLIC_KEY
            assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_EC_EDWARDS
            assert ck.CKA_VALUE not in fields
            assert fields[ck.CKA_EC_PARAMS] == curve_name
            if fields[ck.CKA_EC_POINT][:2] == bytes([4, width]):
                return ck.CKR_ATTRIBUTE_VALUE_INVALID  # Not in the DER form.
            self.public = fields[ck.CKA_EC_POINT]
            assert len(self.public) == width
            out._obj.value = 19
            return ck.CKR_OK

        def C_VerifyInit(self, sh, packed, key):  # noqa: N802
            self.calls.append("init")
            assert (sh, key) == (3, 19)
            mech = packed._obj
            assert mech.mechanism == ck.CKM_EDDSA
            assert mech.ulParameterLen == ctypes.sizeof(ck.CK_EDDSA_PARAMS)
            params = ck.CK_EDDSA_PARAMS.from_address(mech.pParameter)
            assert params.phFlag == prehash and params.ulContextDataLen == len(context)
            if context:
                assert ctypes.string_at(params.pContextData, len(context)) == context
            else:
                assert not params.pContextData
            return ck.CKR_MECHANISM_PARAM_INVALID if self.mode == "init-refused" else ck.CKR_OK

        def C_Verify(self, sh, data, size, signature, signature_size):  # noqa: N802
            self.calls.append("verify")
            assert sh == 3
            assert size == len(message) and bytes(data[:size]) == message
            assert signature_size == 2 * width
            assert hashlib.sha256(self.public + bytes(signature[:signature_size])).hexdigest() == (
                public_and_sig_sha256
            )
            return ck.CKR_SIGNATURE_INVALID if self.mode == "verify-refused" else ck.CKR_OK

        def C_DestroyObject(self, sh, key):  # noqa: N802
            self.calls.append("destroy")
            assert (sh, key) == (3, 19)
            return ck.CKR_OK

    planned = []
    for mode, expected_calls, expected_ckr, expected_stage in (
        ("ok", ["create", "init", "verify", "destroy"], ck.CKR_OK, "C_Verify"),
        (
            "init-refused",
            ["create", "init", "destroy"],
            ck.CKR_MECHANISM_PARAM_INVALID,
            "C_VerifyInit",
        ),
        (
            "verify-refused",
            ["create", "init", "verify", "create", "destroy"],
            ck.CKR_SIGNATURE_INVALID,
            "C_Verify",
        ),
        ("missing", [], None, "C_Verify"),
        ("missing-destroy", [], None, "C_DestroyObject"),
    ):
        raw = EdwardsVerifyDouble(mode)
        objects = OwnedObjects(
            SimpleNamespace(
                raw=SessionObjectGuard(raw, session=3, slot=1),
                sh=3,
                slot_id=1,
                has_mechanism=lambda _: True,
            )
        )
        records = []
        record = lambda key, value: records.append((key, value))  # noqa: E731
        try:
            if mode.startswith("missing"):
                with pytest.raises(pytest.skip.Exception):
                    check(objects, record, vector_id)
            else:
                check(objects, record, vector_id)
        finally:
            objects.close()
        [(tag, receipt)] = records
        assert raw.calls == expected_calls
        if mode.startswith("missing"):
            assert tag == "pkcs11_admission_v2" and receipt["prerequisite"] == expected_stage
            continue
        assert tag == "pkcs11_characterization_v2" and valid_observation(receipt)
        assert receipt["operation"] == "C_Verify"
        assert receipt["context"]["returned_stage"] == expected_stage
        assert receipt["ckr"] == expected_ckr
        params = receipt["parameters"]
        assert params["mechanism_parameters"] == "explicit"
        assert params["fixture"] == f"rfc8032-{vector_id}"
        assert params["parameter_set"] == instance and params["context_length"] == len(context)
        assert params["signature_length"] == 2 * width and params["message_length"] == len(message)
        assert params["input_form"] == "provider_message"
        assert params["point_encoding"] == "raw"
        assert params["key_encoding"] == "edwards-public-point-curve-name"
        assert params["check_method"] == "known_answer"
        if prehash:
            assert params["digest_name"] == ("sha512" if ed25519_case else "shake256")
        else:
            assert "digest_name" not in params
        assert receipt["oracle"]["comparison"] == ("match" if mode == "ok" else "not_applicable")
        planned.append(params)
    assert planned[0] == planned[1] == planned[2]


@pytest.mark.parametrize("form", ("provider_message", "host_digest"))
def test_dsa1024_rfc6979_verify_exact_public_input(form):
    from pkcs11_check.testcases.characterization_disposable import probe_verify

    check = probe_verify.test_dsa_verify_rfc6979_public_signature
    raw_form = form == "host_digest"
    mechanism = ck.CKM_DSA if raw_form else ck.CKM_DSA_SHA1
    message = b"sample"
    supplied = bytes.fromhex("8151325dcdbae9e0ff95f9f9658432dbedfdb209") if raw_form else message
    signature = bytes.fromhex(
        "2e1a0c2562b2912caaf89186fb0f42001585da5529efb6b0aff2d7a68eb70ca313022253b9a88df5"
    )

    class DsaPublicDouble:
        def __init__(self, mode):
            self.mode = mode
            self.calls = []
            self.public = None

        def available_function_names(self):
            return {"C_CreateObject", "C_DestroyObject", "C_VerifyInit", "C_Verify"}

        def C_CreateObject(self, sh, ptr, n, key):  # noqa: N802
            self.calls.append("create")
            fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
            assert sh == 3 and fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == b"\0"
            assert fields[ck.CKA_VERIFY] == b"\1"
            assert int.from_bytes(fields[ck.CKA_CLASS], sys.byteorder) == ck.CKO_PUBLIC_KEY
            assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_DSA
            assert ck.CKA_SIGN not in fields
            components = tuple(
                fields[attr] for attr in (ck.CKA_PRIME, ck.CKA_SUBPRIME, ck.CKA_BASE, ck.CKA_VALUE)
            )
            assert tuple(map(len, components)) == (128, 20, 128, 128)
            assert hashlib.sha256(b"".join(components)).hexdigest() == (
                "baaf8aca47c328a676ef3ee2bd9e2a5f49894d4974a88a7928b25b567c1da604"
            )
            p_int, q, g, y = (int.from_bytes(part, "big") for part in components)
            self.public = dsa.DSAPublicNumbers(y, dsa.DSAParameterNumbers(p_int, q, g)).public_key()
            key._obj.value = 19
            return ck.CKR_OK

        def C_VerifyInit(self, sh, packed, key):  # noqa: N802
            self.calls.append("init")
            assert (sh, key) == (3, 19)
            assert packed._obj.mechanism == mechanism
            assert packed._obj.ulParameterLen == 0 and not packed._obj.pParameter
            return ck.CKR_OK

        def C_Verify(self, sh, data, n, sig, sn):  # noqa: N802
            self.calls.append("verify")
            assert sh == 3 and bytes(data[:n]) == supplied
            assert sn == 40 and bytes(sig[:sn]) == signature
            assert self.public is not None
            self.public.verify(
                utils.encode_dss_signature(
                    int.from_bytes(signature[:20], "big"), int.from_bytes(signature[20:], "big")
                ),
                message,
                hashes.SHA1(),  # nosec B303
            )
            return ck.CKR_SIGNATURE_INVALID if self.mode == "refused" else ck.CKR_OK

        def C_DestroyObject(self, sh, key):  # noqa: N802
            self.calls.append("destroy")
            assert (sh, key) == (3, 19)
            return ck.CKR_OK

    planned = []
    for mode in ("ok", "refused"):
        module = DsaPublicDouble(mode)
        objects = OwnedObjects(
            SimpleNamespace(
                raw=SessionObjectGuard(module, session=3, slot=1),
                sh=3,
                slot_id=1,
                has_mechanism=lambda _: True,
            )
        )
        receipts = []
        try:
            check(objects, lambda _, row: receipts.append(row), form)
        finally:
            objects.close()
        [actual] = receipts
        assert valid_observation(actual)
        assert module.calls == ["create", "init", "verify", "destroy"]
        assert actual["operation"] == "C_Verify" and actual["context"]["mechanism_id"] == mechanism
        assert actual["ckr"] == (ck.CKR_OK if mode == "ok" else ck.CKR_SIGNATURE_INVALID)
        assert actual["oracle"]["comparison"] == ("match" if mode == "ok" else "not_applicable")
        p = actual["parameters"]
        assert p["check_method"] == "known_answer"
        assert p["key_bits"] == 1024 and p["parameter_set"] == "L1024-N160"
        assert p["signature_length"] == 40 and p["input_length"] == len(supplied)
        assert p["digest_name"] == "sha1" and p["input_form"] == form
        planned.append(p)
    assert planned[0] == planned[1]


@pytest.mark.parametrize(
    "case,args,operation",
    (
        ("test_dsa_signature", ("sha256", "host_digest", "verify"), "C_Verify"),
        ("test_ecdsa_signature", ("P-384", "sha384", "host_digest", "sign"), "C_Sign"),
        ("test_eddsa_null_sign", ("Ed25519",), "C_Sign"),
    ),
)
def test_classical_unavailable_destroy_never_starts_preparation(monkeypatch, case, args, operation):
    from pkcs11_check.testcases.characterization_disposable import probe_classical_signatures as p

    def unexpected(*_):
        raise AssertionError("Native or host work dispatched before required destructor admission")

    for name in ("_new_dsa_key", "_new_ec_key", "_new_edwards_key"):
        monkeypatch.setattr(p, name, unexpected)
    entries = {"C_CreateObject", operation + "Init", operation}
    raw = SimpleNamespace(
        available_function_names=lambda: entries,
        C_DestroyObject=unexpected,
        **dict.fromkeys(entries, unexpected),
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
            getattr(p, case)(objects, lambda tag, row: receipts.append((tag, row)), *args)
    finally:
        objects.close()
    [(tag, admission)] = receipts
    assert tag == "pkcs11_admission_v2" and admission["operation"] == operation
    assert admission["prerequisite"] == "C_DestroyObject" and not admission["operation_attempted"]
