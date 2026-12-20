"""Use the actual fixed bundled positive SLH-DSA inputs through a raw call double."""

import ctypes
import hashlib
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.characterization.admission import valid_prerequisite
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.characterization_disposable import probe_pq_vectors as vectors
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from tests.test_profile_pq import PqDouble


class SlhVectorDouble(PqDouble):
    def __init__(self, vector, form: str, rv: int, parameter_set=ck.CKP_SLH_DSA_SHA2_128S) -> None:
        super().__init__()
        self.vector = vector
        self.form = form
        self.rv = rv
        self.parameter_set = parameter_set

    def C_CreateObject(self, s, attrs, count, out) -> int:  # noqa: N802
        words = self.attributes(attrs, count)
        assert s == 3 and words[ck.CKA_TOKEN] == words[ck.CKA_PRIVATE] == b"\0"
        assert words[ck.CKA_VERIFY] == b"\1"
        assert int.from_bytes(words[ck.CKA_CLASS], sys.byteorder) == ck.CKO_PUBLIC_KEY
        assert int.from_bytes(words[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_SLH_DSA
        assert int.from_bytes(words[ck.CKA_PARAMETER_SET], sys.byteorder) == self.parameter_set
        assert words[ck.CKA_VALUE] == self.vector.public
        assert ck.CKA_SEED not in words
        self.calls.append("create-public")
        out._obj.value = 11
        self.owned.add(11)
        return ck.CKR_OK

    def C_VerifyInit(self, s, mechanism, key) -> int:  # noqa: N802
        assert s == 3 and key == 11
        packed = mechanism._obj
        key = {
            "pure": ck.CKM_SLH_DSA,
            "external-sha3_256": ck.CKM_HASH_SLH_DSA,
            "named-sha3_256": ck.CKM_HASH_SLH_DSA_SHA3_256,
        }[self.form]
        assert packed.mechanism == key
        if self.form == "external-sha3_256":
            assert packed.ulParameterLen == ctypes.sizeof(ck.CK_HASH_SIGN_ADDITIONAL_CONTEXT)
            ctx = ck.CK_HASH_SIGN_ADDITIONAL_CONTEXT.from_address(packed.pParameter)
            assert ctx.hash == ck.CKM_SHA3_256
        else:
            assert packed.ulParameterLen == ctypes.sizeof(ck.CK_SIGN_ADDITIONAL_CONTEXT)
            ctx = ck.CK_SIGN_ADDITIONAL_CONTEXT.from_address(packed.pParameter)
        assert (ctypes.string_at(ctx.pContext, ctx.ulContextLen) if ctx.pContext else b"") == (
            self.vector.context
        )
        self.calls.append("verify-init")
        return ck.CKR_OK

    def C_Verify(self, s, data, n, sig, sn) -> int:  # noqa: N802
        assert s == 3 and bytes(sig[:sn]) == self.vector.signature
        message = self.vector.message
        if self.form == "external-sha3_256":
            message = hashlib.sha3_256(message).digest()
        assert bytes(data[:n]) == message
        self.calls.append("verify")
        return self.rv


@pytest.mark.parametrize(
    ("vector_id", "form"),
    [(258, "pure"), (271, "external-sha3_256"), (271, "named-sha3_256")],
)
@pytest.mark.parametrize("rv", [ck.CKR_OK, ck.CKR_SIGNATURE_INVALID])
def test_slh_positive_fixed_vector_exercises_exact_call_form(
    vector_id: int,
    form: str,
    rv: int,
) -> None:
    vector = vectors.load_positive_vector(vector_id)
    raw = SlhVectorDouble(vector, form, rv)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=1),
            sh=3,
            slot_id=1,
            has_mechanism=lambda _: True,
        )
    )
    receipts: list[tuple[str, Any]] = []
    try:
        vectors.test_slhdsa_verify_acvp_public_signature(
            objects, lambda name, row: receipts.append((name, row)), vector_id, form
        )
    finally:
        objects.close()
    assert raw.calls == ["create-public", "verify-init", "verify"] and raw.destroyed == [11]
    [(_, row)] = receipts
    assert valid_observation(row)
    assert row["operation"] == row["context"]["returned_stage"] == "C_Verify"
    assert row["parameters"]["check_method"] == "known_answer"
    assert row["ckr"] == rv
    assert row["oracle"]["comparison"] == ("match" if rv == ck.CKR_OK else "not_applicable")
    assert str(vector_id) in row["oracle"]["id"]


@pytest.mark.parametrize(
    ("vector_id", "expected"),
    [
        (258, "79fde11a729969bc19b0f62b0c75c86bda52ed528341d0acd6b35dde364fcbfc"),
        (271, "0c41503fa75d59ad288e2843e9db852b3a2191a8443c9100b2814f6c7fc52e5b"),
    ],
)
def test_nist_public_fixture_bytes_are_pinned(vector_id: int, expected: str) -> None:
    v = vectors.load_positive_vector(vector_id)
    assert hashlib.sha256(v.public + v.message + v.context + v.signature).hexdigest() == expected


@pytest.mark.parametrize(
    ("case", "parameter_set", "expected"),
    [
        (
            33,
            ck.CKP_SLH_DSA_SHA2_192F,
            "09345e7a45990d44865adb1a7c0d17e42ca369a8a01dd6cc35990bc1dac5e3a8",
        ),
        (
            98,
            ck.CKP_SLH_DSA_SHAKE_128F,
            "09f4e3370f9c57a9217e05e38eab07827a1852fb0d8ab84baea1fef9c26ab11d",
        ),
        (
            120,
            ck.CKP_SLH_DSA_SHAKE_192F,
            "b283d50af73b6a071733a3d64ecebc6decaef2c1299f43500113a27c852b4d9f",
        ),
        (
            148,
            ck.CKP_SLH_DSA_SHAKE_256F,
            "6bc7bd3e56e488727108a6e462702378b2ac213d3b454d0c2d54721b97875a02",
        ),
        (
            309,
            ck.CKP_SLH_DSA_SHA2_256S,
            "d33719b26bef44003f16416727e127b9b72f026cf15fe04daaf5bb74e6be17c7",
        ),
        (
            405,
            ck.CKP_SLH_DSA_SHAKE_256S,
            "0f6e38508d12d984883997b823b5e497008c3066d0bfda5019cf74b69e624f34",
        ),
    ],
)
def test_remaining_slh_parameter_sets_have_pinned_public_verification(
    case, parameter_set, expected
):
    v = vectors.load_positive_vector(case)
    assert v.prehash is None
    assert hashlib.sha256(v.public + v.message + v.context + v.signature).hexdigest() == expected
    raw = SlhVectorDouble(v, "pure", ck.CKR_OK, parameter_set)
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
        vectors.test_slhdsa_verify_acvp_public_signature(
            objects, lambda name, row: receipts.append((name, row)), case, "pure"
        )
    finally:
        objects.close()
    assert raw.calls == ["create-public", "verify-init", "verify"] and raw.destroyed == [11]
    [(_, row)] = receipts
    assert valid_observation(row)
    assert row["operation"] == row["context"]["returned_stage"] == "C_Verify"
    assert row["ckr"] == ck.CKR_OK and row["oracle"]["comparison"] == "match"
    assert row["parameters"]["check_method"] == "known_answer"
    assert row["oracle"]["id"] == f"nist-acvp-slh-dsa-sigver-tc{case}"


@pytest.mark.parametrize(
    ("family", "case", "named", "mechanism", "key_type", "parameter_set", "digest"),
    [
        ("ml", 16, True, ck.CKM_HASH_ML_DSA_SHAKE256, ck.CKK_ML_DSA, ck.CKP_ML_DSA_44, None),
        ("ml", 19, False, ck.CKM_HASH_ML_DSA, ck.CKK_ML_DSA, ck.CKP_ML_DSA_44, "sha3_224"),
        ("ml", 23, True, ck.CKM_HASH_ML_DSA_SHA512, ck.CKK_ML_DSA, ck.CKP_ML_DSA_44, None),
        ("ml", 55, False, ck.CKM_HASH_ML_DSA, ck.CKK_ML_DSA, ck.CKP_ML_DSA_65, "sha224"),
        ("ml", 82, True, ck.CKM_HASH_ML_DSA_SHA256, ck.CKK_ML_DSA, ck.CKP_ML_DSA_87, None),
        ("ml", 90, False, ck.CKM_HASH_ML_DSA, ck.CKK_ML_DSA, ck.CKP_ML_DSA_87, "sha3_256"),
        (
            "slh",
            15,
            True,
            ck.CKM_HASH_SLH_DSA_SHAKE128,
            ck.CKK_SLH_DSA,
            ck.CKP_SLH_DSA_SHA2_128F,
            None,
        ),
        (
            "slh",
            380,
            False,
            ck.CKM_HASH_SLH_DSA,
            ck.CKK_SLH_DSA,
            ck.CKP_SLH_DSA_SHAKE_192S,
            "sha384",
        ),
        (
            "slh",
            351,
            False,
            ck.CKM_HASH_SLH_DSA,
            ck.CKK_SLH_DSA,
            ck.CKP_SLH_DSA_SHAKE_128S,
            "sha512_224",
        ),
        (
            "slh",
            295,
            False,
            ck.CKM_HASH_SLH_DSA,
            ck.CKK_SLH_DSA,
            ck.CKP_SLH_DSA_SHA2_192S,
            "sha512_256",
        ),
        (
            "slh",
            75,
            False,
            ck.CKM_HASH_SLH_DSA,
            ck.CKK_SLH_DSA,
            ck.CKP_SLH_DSA_SHA2_256F,
            "sha3_512",
        ),
        (
            "slh",
            75,
            True,
            ck.CKM_HASH_SLH_DSA_SHA3_512,
            ck.CKK_SLH_DSA,
            ck.CKP_SLH_DSA_SHA2_256F,
            None,
        ),
    ],
)
def test_fixed_signature_uses_a_public_key_and_the_nist_message_or_digest(
    family,
    case,
    named,
    mechanism,
    key_type,
    parameter_set,
    digest,
):
    assert hasattr(vectors, "test_mldsa_verify_acvp_public_signature"), (
        "No fixed ML-DSA prehash cases"
    )
    vector = vectors.load_positive_vector(case, family)

    class PublicVerifyDouble(SlhVectorDouble):
        def C_CreateObject(self, s, attrs, count, out) -> int:  # noqa: N802
            fields = self.attributes(attrs, count)
            assert s == 3
            assert fields[ck.CKA_PRIVATE] == fields[ck.CKA_TOKEN] == b"\x00"
            assert fields[ck.CKA_VERIFY] == b"\x01" and ck.CKA_SEED not in fields
            assert int.from_bytes(fields[ck.CKA_CLASS], sys.byteorder) == ck.CKO_PUBLIC_KEY
            assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == key_type
            assert int.from_bytes(fields[ck.CKA_PARAMETER_SET], sys.byteorder) == parameter_set
            assert fields[ck.CKA_VALUE] == vector.public
            self.calls.append("create-public")
            out._obj.value = 11
            self.owned.add(11)
            return ck.CKR_OK

        def C_VerifyInit(self, s, packed, key) -> int:  # noqa: N802
            assert (s, key, packed._obj.mechanism) == (3, 11, mechanism)
            params_type = (
                ck.CK_SIGN_ADDITIONAL_CONTEXT if named else ck.CK_HASH_SIGN_ADDITIONAL_CONTEXT
            )
            assert packed._obj.ulParameterLen == ctypes.sizeof(params_type)
            ctx = params_type.from_address(packed._obj.pParameter)
            assert bool(ctx.pContext) == bool(vector.context)
            if ctx.pContext:
                assert ctypes.string_at(ctx.pContext, ctx.ulContextLen) == vector.context
            else:
                assert ctx.ulContextLen == 0
            if not named:
                assert (
                    ctx.hash
                    == {
                        "sha224": ck.CKM_SHA224,
                        "sha384": ck.CKM_SHA384,
                        "sha3_224": ck.CKM_SHA3_224,
                        "sha3_256": ck.CKM_SHA3_256,
                        "sha512_224": ck.CKM_SHA512_224,
                        "sha512_256": ck.CKM_SHA512_256,
                        "sha3_512": ck.CKM_SHA3_512,
                    }[digest]
                )
            self.calls.append("verify-init")
            return ck.CKR_OK

        def C_Verify(self, s, data, n, sig, sn) -> int:  # noqa: N802
            independently_computed = {
                351: "c0856a3234033a602f6b9ea09880114ab70b9f9dc2676ff61bca7296",
                295: "7b88f77015e13897f416506d6744f86d6270558be9082df561dcde30cd735b41",
                75: (
                    "29dc9f07177c7f1a8f55be4090cf788fd93b1d945633a5d2d57ba0369b21a91300"
                    "432053ed74a4f21a1138311fe9c8ea5fe870fe5f60ab2804a0c7689e631732"
                ),
            }
            if named:
                expected = vector.message
            elif case in independently_computed:
                expected = bytes.fromhex(independently_computed[case])
            else:
                expected = hashlib.new(digest, vector.message).digest()
            assert s == 3 and bytes(data[:n]) == expected and bytes(sig[:sn]) == vector.signature
            self.calls.append("verify")
            return ck.CKR_OK

    raw = PublicVerifyDouble(vector, "unused", ck.CKR_OK)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=1),
            sh=3,
            slot_id=1,
            has_mechanism=lambda _: True,
        )
    )
    receipts = []
    probe = (
        vectors.test_mldsa_verify_acvp_public_signature
        if family == "ml"
        else vectors.test_slhdsa_verify_acvp_public_signature
    )
    form = ("named-" if named else "external-") + {
        16: "shake256",
        19: "sha3_224",
        23: "sha512",
        55: "sha224",
        82: "sha256",
        90: "sha3_256",
        15: "shake128",
        380: "sha384",
        351: "sha512_224",
        295: "sha512_256",
        75: "sha3_512",
    }[case]
    try:
        probe(objects, lambda name, row: receipts.append(row), case, form)
    finally:
        objects.close()
    [row] = receipts
    assert raw.destroyed == [11]
    assert raw.calls == ["create-public", "verify-init", "verify"]
    assert valid_observation(row)
    assert row["parameters"]["check_method"] == "known_answer"
    assert row["oracle"]["comparison"] == "match"
    assert row["oracle"]["id"].startswith(f"nist-acvp-{family}-dsa-sigver")


@pytest.mark.parametrize(
    ("family", "case", "expected"),
    (
        ("ml", 16, "f773f68da2f2766f43924aa0ca2b2f2eff26e29c912ae4d10b227677d2f1e3fb"),
        ("ml", 19, "b668aaba8a0d54b7111263aabbe50bac968f99475029302962cf871d9d891105"),
        ("ml", 23, "fdfe2fd2fd7ba9cb564042c28c76ed6ed6113c327a9a12665849d6fc6896ef18"),
        ("ml", 55, "f2bf0df84daca58262ed9c6fa1f42eefe6e0fb2da596fa2a7471c315ef16a86a"),
        ("ml", 82, "1cafb41c6ad3f80c97da9a877ab53caeb393eb9a332672ff1da7664cfb6138e4"),
        ("ml", 90, "03fa67a40c366fa2cb772e184ab436dd220686da2ab5a43489e855f2956c3c5b"),
        ("slh", 15, "5451c6e3f03870b1263dec82ded047ad759cfd00bb8111cb09a376182df62d74"),
        ("slh", 380, "26db397184fb49e81fb07fec8dfd06e90db22c3e36aa2dcecd97651f1a21e03e"),
        ("slh", 351, "410df2e3c877803e6bfa84eb0d0bfc81ae4edb343f72ba73d6b0be23d0427a0e"),
        ("slh", 295, "3ed1432bdd3460d1465f33705b31c28c8f6704a5a4fc962a52ad4da5568e0a1a"),
        ("slh", 75, "dd5ce2d9629f9c62ad955b25b9766a4a3cddabd0a5e765aab0b3f011f0e629cb"),
    ),
)
def test_extended_nist_public_fixture_bytes_are_pinned(family, case, expected):
    v = vectors.load_positive_vector(case, family)
    assert hashlib.sha256(v.public + v.message + v.context + v.signature).hexdigest() == expected


def test_missing_host_external_prehash_never_creates_a_provider_object(monkeypatch):
    raw = SlhVectorDouble(vectors.load_positive_vector(351), "unused", ck.CKR_OK)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=1),
            sh=3,
            slot_id=1,
            has_mechanism=lambda _: True,
        )
    )

    def no_host_digest(name, message):
        assert name == "sha512_224" and message == raw.vector.message
        raise ValueError("Not supported by the host")

    monkeypatch.setattr(vectors.hashlib, "new", no_host_digest)
    receipts = []
    try:
        with pytest.raises(pytest.skip.Exception):
            vectors.test_slhdsa_verify_acvp_public_signature(
                objects, lambda name, row: receipts.append((name, row)), 351, "external-sha512_224"
            )
    finally:
        objects.close()
    [(tag, row)] = receipts
    assert tag == "pkcs11_admission_v2" and valid_prerequisite(row)
    assert row["operation"] == "C_Verify" and row["reason"] == "host_oracle_unavailable"
    assert not raw.calls and not raw.destroyed
