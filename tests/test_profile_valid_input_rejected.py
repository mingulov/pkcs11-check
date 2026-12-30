"""A module that calls correct input invalid has a wrong result, and is not only refusing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.characterization.observation import observed_label, valid_observation
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CKM,
    CKM_AES_GCM,
    CKM_AES_GMAC,
    CKM_AES_KEY_WRAP_PAD,
    CKM_AES_KEY_WRAP_PKCS7,
    CKM_EDDSA,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA256_RSA_PKCS_PSS,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_WRAPPED_KEY_INVALID,
)
from pkcs11_check.report.__main__ import main
from pkcs11_check.testcases.characterization_disposable._crypto import CryptoObservation
from tests.test_characterization_native_profile import observation
from tests.test_profile_differences import _FOLDER, _case, _report

GMAC = _FOLDER + "probe_symmetric.py::test_block_mac_positive[verify-aes_gmac]"


def _label(operation: str, mechanism: CKM, rv: int, stage: str = "", **parameters: Any) -> str:
    values: list[Any] = []
    recorder = CryptoObservation(
        operation, mechanism, parameters, "example", lambda _name, value: values.append(value)
    )
    assert recorder.refusal_if_measured(int(rv), stage or operation, extra_rejections=(int(rv),))
    [value] = values
    assert valid_observation(value), value
    assert value["behavior"] in ("rejected", "refused")
    return observed_label(value)


@pytest.mark.parametrize(
    ("operation", "mechanism", "rv", "stage"),
    [
        ("C_Verify", CKM_SHA256_RSA_PKCS_PSS, CKR_SIGNATURE_INVALID, "C_Verify"),
        ("C_Verify", CKM_AES_GMAC, CKR_SIGNATURE_INVALID, "C_VerifyFinal"),
        ("C_Decrypt", CKM_RSA_PKCS_OAEP, CKR_ENCRYPTED_DATA_INVALID, "C_Decrypt"),
        ("C_Decrypt", CKM_AES_GCM, CKR_AEAD_DECRYPT_FAILED, "C_Decrypt"),
        ("C_UnwrapKey", CKM_AES_KEY_WRAP_PKCS7, CKR_WRAPPED_KEY_INVALID, "C_UnwrapKey"),
    ],
    ids=lambda value: ckr_name(value) if isinstance(value, int) else str(value),
)
def test_correct_input_that_is_called_invalid_is_wrong(
    operation: str, mechanism: CKM, rv: int, stage: str
) -> None:
    assert _label(operation, mechanism, rv, stage) == "mismatch"


@pytest.mark.parametrize(
    ("operation", "mechanism", "rv", "parameters"),
    [
        # A limit or a policy: nothing is said about the input itself.
        ("C_Verify", CKM_AES_GMAC, CKR_SIGNATURE_LEN_RANGE, {}),
        ("C_Verify", CKM_AES_GMAC, CKR_MECHANISM_INVALID, {}),
        # The module can read the key in the other permitted form, or take Ed25519ctx.
        ("C_Verify", CKM_EDDSA, CKR_SIGNATURE_INVALID, {"curve": "Ed25519"}),
        ("C_Verify", CKM_EDDSA, CKR_SIGNATURE_INVALID, {"curve": "Ed448"}),
        # Two forms of padding are permitted, and the input has only one of them.
        ("C_UnwrapKey", CKM_AES_KEY_WRAP_PAD, CKR_WRAPPED_KEY_INVALID, {}),
        ("C_Decrypt", CKM_AES_KEY_WRAP_PAD, CKR_ENCRYPTED_DATA_INVALID, {}),
    ],
)
def test_a_limit_or_another_permitted_form_is_not_wrong(
    operation: str, mechanism: CKM, rv: int, parameters: dict[str, Any]
) -> None:
    assert _label(operation, mechanism, rv, **parameters) in ("rejected", "refused")


@pytest.mark.parametrize("curve", ["Ed25519", "Ed448"])
def test_a_pair_that_rejects_its_own_signature_is_wrong(curve: str) -> None:
    """Module and key are the same for both calls, so there is no other permitted form."""
    own = {"curve": curve, "check_method": "same_provider_round_trip"}
    assert _label("C_Verify", CKM_EDDSA, CKR_SIGNATURE_INVALID, **own) == "mismatch"
    assert _label("C_Verify", CKM_EDDSA, CKR_MECHANISM_INVALID, **own) == "rejected"


def test_every_view_calls_it_wrong(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def verified(ckr: int) -> dict[str, Any]:
        item = observation("match" if ckr == 0 else "not_applicable", mechanism="CKM_AES_GMAC")
        item.update(operation="C_Verify", ckr=ckr, behavior="rejected" if ckr else "returned")
        item["context"].update(
            profile="disposable", mechanism_id=int(CKM_AES_GMAC), returned_stage="C_Verify"
        )
        assert valid_observation(item)
        return item

    old = _report(tmp_path / "old", _case(GMAC, verified(int(CKR_SIGNATURE_INVALID))))
    new = _report(tmp_path / "new", _case(GMAC, verified(0)))
    reports = ["--report", f"old={old.parent}", "--report", f"new={new.parent}"]
    assert main(["profile", "--differences", *reports]) == 0
    text = capsys.readouterr().out
    assert "Wrong result in at least one report (1)" in text
    assert "old  mismatch  C_Verify CKR_SIGNATURE_INVALID" in text
    assert main(["profile", "--summary", *reports]) == 0
    text = capsys.readouterr().out
    assert "1 mismatched, 0 refused or rejected" in text
    assert "C_Verify mismatch CKR_SIGNATURE_INVALID" in text
    assert main(["profile", *reports]) == 0
    assert "measured mismatch (count=1); CKR_SIGNATURE_INVALID" in capsys.readouterr().out
