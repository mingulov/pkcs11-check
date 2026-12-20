"""Use the actual fixed bundled positive SLH-DSA inputs through a raw call double."""

import ctypes
import hashlib
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.characterization_disposable import probe_pq_vectors as vectors
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from tests.test_profile_pq import PqDouble


class SlhVectorDouble(PqDouble):
    def __init__(self, vector, form: str, rv: int) -> None:
        super().__init__()
        self.vector = vector
        self.form = form
        self.rv = rv

    def C_CreateObject(self, s, attrs, count, out) -> int:  # noqa: N802
        words = self.attributes(attrs, count)
        assert s == 3 and words[ck.CKA_TOKEN] == words[ck.CKA_PRIVATE] == b"\0"
        assert words[ck.CKA_VERIFY] == b"\1"
        assert int.from_bytes(words[ck.CKA_CLASS], sys.byteorder) == ck.CKO_PUBLIC_KEY
        assert int.from_bytes(words[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_SLH_DSA
        assert (
            int.from_bytes(words[ck.CKA_PARAMETER_SET], sys.byteorder) == ck.CKP_SLH_DSA_SHA2_128S
        )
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
