"""Where the standard permits more than one behavior, the report names the one of the module."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.characterization.choices import module_choices
from pkcs11_check.raw.types_std import (
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
)
from pkcs11_check.report.__main__ import main
from tests.test_characterization_native_profile import phase
from tests.test_profile_differences import SIGN, _case, _report


def _seen(operation: str, *, ckr: int = 0, **more: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "operation": operation,
        "mechanism": more.pop("mechanism", None),
        "ckr": ckr,
        "behavior": "rejected" if ckr else "returned",
        "parameters": more.pop("parameters", {}),
        "context": {"profile": "disposable", **more},
    }
    return item


def _choices(*observations: dict[str, Any]) -> dict[str, str]:
    return module_choices({"attempts": [{"observations": [item]} for item in observations]})


@pytest.mark.parametrize(
    ("facts", "name", "answer"),
    [
        ({"cts_variant": "CS3"}, "CKM_AES_CTS", "CS3"),
        ({"wrap_padding": "pkcs7"}, "CKM_AES_KEY_WRAP_PAD", "pads as PKCS #7"),
        (
            {"wrap_padding": "pkcs7-16"},
            "CKM_AES_KEY_WRAP_PAD",
            "pads as PKCS #7 to blocks of 16 bytes",
        ),
        ({"wrap_padding": "rfc5649"}, "CKM_AES_KEY_WRAP_PAD", "pads as RFC 5649"),
        (
            {"effect": "signed-as-ed25519ctx"},
            "Ed25519 with a parameter but no context",
            "signs as Ed25519ctx",
        ),
        (
            {"effect": "signed-as-ed25519"},
            "Ed25519 with a parameter but no context",
            "signs as plain Ed25519",
        ),
    ],
)
def test_a_recorded_fact_becomes_an_answer(facts: dict[str, str], name: str, answer: str) -> None:
    assert _choices(_seen("C_Encrypt", **facts))[name] == answer


def test_different_answers_of_one_module_are_all_named() -> None:
    seen = [_seen("C_Encrypt", cts_variant=name) for name in ("CS3", "CS1", "CS3")]
    assert _choices(*seen)["CKM_AES_CTS"] == "CS1, CS3"


def test_a_refused_variant_of_cts_says_so() -> None:
    refused = _seen("C_Encrypt", ckr=0x70, cts_variant="unknown")
    assert _choices(refused)["CKM_AES_CTS"] == "refused with CKR_MECHANISM_INVALID"
    taken = _seen("C_Encrypt", cts_variant="CS1")
    assert _choices(refused, taken)["CKM_AES_CTS"] == "CS1"
    unclear = _seen("C_Encrypt", cts_variant="unknown")
    assert _choices(refused, unclear)["CKM_AES_CTS"] == "refused with CKR_MECHANISM_INVALID"


def test_an_input_that_cannot_tell_the_variant_adds_nothing() -> None:
    seen = [_seen("C_Encrypt", cts_variant=name) for name in ("CS1", "unknown")]
    assert _choices(*seen)["CKM_AES_CTS"] == "CS1"
    assert _choices(seen[1])["CKM_AES_CTS"] == "unknown"


def test_session_objects_and_the_state_of_a_session() -> None:
    needs = _seen("C_Encrypt", observed_rw=True)
    assert _choices(needs)["Session objects"] == "only in a read/write session"
    assert _choices(_seen("C_Encrypt"))["Session objects"] == "also in a read-only session"
    for reported, answer in ((True, "read/write"), (False, "read-only")):
        info = _seen("C_GetSessionInfo", profile="common", observed_rw=reported)
        info["parameters"] = {"requested_rw": False}
        choices = _choices(info)
        assert choices == {"A read-only session is reported as": answer}


def test_the_forms_of_keys() -> None:
    def verified(form: str) -> dict[str, Any]:
        parameters = {"curve": "Ed25519", "point_encoding": form}
        return _seen("C_Verify", parameters=parameters)

    assert _choices(verified("der"), verified("raw"))["Edwards public keys"] == "DER, raw"
    assert _choices(verified("raw"))["Edwards public keys"] == "raw"
    seed = {"parameter_set": "ML-DSA-65", "key_encoding": "mldsa-seed"}
    name = "ML-DSA private key from its seed alone"
    assert _choices(_seen("C_Sign", parameters=seed))[name] == "accepted"
    refused = _seen("C_CreateObject", ckr=0xD0, parameters=seed)
    assert _choices(refused)[name] == "refused with CKR_TEMPLATE_INCOMPLETE"


def _curve(operation: str, form: str, ckr: int = 0, curve: str = "Ed448") -> dict[str, Any]:
    kind = "rfc8032" if operation == "C_GenerateKeyPair" else "edwards-public-point"
    parameters = {
        "curve": curve,
        "key_encoding": f"{kind}-{form}",
        "key_usage": "verify",
        "point_encoding": "raw",
    }
    return _seen(operation, ckr=ckr, parameters=parameters)


def test_a_curve_that_is_given_by_its_name() -> None:
    name = "Ed448 given by its name"
    made, made_by_oid = (_curve("C_GenerateKeyPair", form) for form in ("curve-name", "oid"))
    not_made = _curve("C_GenerateKeyPair", "curve-name", 0x140)
    taken, taken_by_oid = (_curve("C_Verify", form, 0xC0) for form in ("curve-name", "oid"))
    not_taken = _curve("C_CreateObject", "curve-name", 0x140)
    assert _choices(made, taken)[name] == "generates key pairs, imports public keys"
    mixed = _choices(made, not_taken, taken_by_oid)
    assert mixed[name] == "generates key pairs, refuses to import public keys"
    neither = _choices(not_made, not_taken, made_by_oid, taken_by_oid)
    assert neither[name] == "refuses to generate key pairs, refuses to import public keys"


def test_a_curve_that_is_refused_in_every_form_says_nothing_about_its_name() -> None:
    refused = [
        _curve(operation, form, 0x140)
        for operation in ("C_GenerateKeyPair", "C_CreateObject")
        for form in ("curve-name", "oid")
    ]
    assert not [name for name in _choices(*refused) if "by its name" in name]
    other = _curve("C_GenerateKeyPair", "oid", curve="Ed25519")
    assert not [name for name in _choices(*refused, other) if "by its name" in name]
    known = _curve("C_GenerateKeyPair", "curve-name", curve="Ed25519")
    named = {name: text for name, text in _choices(*refused, known).items() if "by its" in name}
    assert named == {"Ed25519 given by its name": "generates key pairs"}


def test_a_private_or_generated_key_says_nothing_about_public_keys() -> None:
    name = "Ed448 given by its name"
    parameters = {"curve": "Ed448", "key_encoding": "rfc8032-curve-name", "key_usage": "verify"}
    assert name not in _choices(_seen("C_Verify", parameters=parameters))  # Of a new pair.
    parameters["key_usage"] = "sign"
    assert name not in _choices(_seen("C_CreateObject", ckr=0x13, parameters=parameters))


def test_a_rejected_operation_is_no_accepted_form() -> None:
    rejected = _seen("C_Verify", ckr=0xC0, parameters={"curve": "Ed25519", "point_encoding": "der"})
    assert "Edwards public keys" not in _choices(rejected)


def _signed(effect: str) -> dict[str, Any]:
    from tests.test_characterization_native_profile import observation

    item = observation("match", mechanism="CKM_EDDSA")
    item["operation"] = "C_Sign"
    item["context"].update(
        profile="disposable", mechanism_id=0x1057, returned_stage="C_Sign", effect=effect
    )
    return item


def test_summary_json_and_differences_show_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = _report(tmp_path / "old", _case(SIGN, _signed("signed-as-ed25519")))
    new = _report(tmp_path / "new", _case(SIGN, _signed("signed-as-ed25519ctx")))
    one = ["--report", f"new={new.parent}"]
    assert main(["profile", "--summary", *one]) == 0
    text = capsys.readouterr().out
    assert "Choices where the standard permits more than one" in text
    assert "Ed25519 with a parameter but no context: signs as Ed25519ctx" in text
    assert main(["profile", "--json", *one]) == 0
    choices = json.loads(capsys.readouterr().out)["choices"]["new"]
    assert choices["Ed25519 with a parameter but no context"] == "signs as Ed25519ctx"
    assert main(["profile", "--differences", "--report", f"old={old.parent}", *one]) == 0
    text = capsys.readouterr().out
    assert "Different choices" in text
    assert "old: signs as plain Ed25519; new: signs as Ed25519ctx" in text
    assert "Session objects" not in text  # The same in both.


def test_the_summary_counts_a_case_that_was_skipped_without_a_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Such a case must not disappear: hundreds of them can mean that nothing was measured."""
    silent = [
        phase("setup", "skipped", node=SIGN, longrepr=["file", 1, "Skipped: why"]),
        phase("teardown", node=SIGN),
    ]
    run = _report(tmp_path / "run", silent)
    assert main(["profile", "--summary", "--report", f"run={run.parent}"]) == 0
    assert "Not attempted  no recorded reason=1" in capsys.readouterr().out


def _made(operation: str, ckr: int) -> dict[str, Any]:
    behavior = "returned" if ckr == 0 else "rejected"
    return {**_seen(operation, ckr=ckr), "operation": operation, "behavior": behavior}


def test_a_module_that_makes_no_session_object_says_so_for_each_call() -> None:
    """The profile asks for session objects only, so it cannot show that token objects work."""
    name = "Session objects from C_GenerateKeyPair"
    refused = _made("C_GenerateKeyPair", 0x13)
    assert _choices(refused, refused)[name] == "refused with CKR_ATTRIBUTE_VALUE_INVALID"
    other = _made("C_GenerateKeyPair", 0xD1)
    assert _choices(refused, other)[name] == (
        "refused with CKR_ATTRIBUTE_VALUE_INVALID, refused with CKR_TEMPLATE_INCONSISTENT"
    )
    assert name not in _choices(refused, _made("C_GenerateKeyPair", 0))
    # A case records what it did with its object, and that says not which call made it.
    assert name not in _choices(refused, _seen("C_Sign"))
    assert name not in _choices(refused, _made("C_CreateObject", 0))
    assert name in _choices(refused, _seen("C_Digest", profile="common"))
    # These say nothing about the kind of the object.
    for ckr in (0x54, 0x30, 0x70, 0x62):
        assert name not in _choices(_made("C_GenerateKeyPair", ckr))
        assert name not in _choices(refused, _made("C_GenerateKeyPair", ckr))


def _hkdf(encoding: str, size: int, ckr: int = 0, stage: str = "C_DeriveKey") -> dict[str, Any]:
    return _seen(
        "C_DeriveKey",
        ckr=ckr,
        mechanism="CKM_HKDF_DERIVE",
        parameters={"key_encoding": encoding, "key_bits": 8 * size, "digest_name": "sha256"},
        returned_stage=stage,
    )


def test_the_base_keys_that_hkdf_takes() -> None:
    right = _hkdf("generic-secret", 32)
    found = _choices(
        right,
        _hkdf("generic-secret", 16),
        _hkdf("generic-secret", 64, CKR_KEY_SIZE_RANGE),
        _hkdf("hkdf", 32),
        _hkdf("aes", 32, CKR_KEY_TYPE_INCONSISTENT),
    )
    assert {name: answer for name, answer in found.items() if name.startswith("HKDF")} == {
        "HKDF base keys shorter than the hash": "taken",
        "HKDF base keys longer than the hash": "refused with CKR_KEY_SIZE_RANGE",
        "HKDF base keys of type CKK_HKDF": "taken",
        "HKDF base keys of type CKK_AES": "refused with CKR_KEY_TYPE_INCONSISTENT",
    }


def test_a_refused_base_key_is_a_choice_only_if_hkdf_works_and_got_the_key() -> None:
    refused = _hkdf("hkdf", 32, CKR_MECHANISM_INVALID)
    no_key = _hkdf("hkdf", 32, CKR_MECHANISM_INVALID, stage="C_CreateObject")
    right = _hkdf("generic-secret", 32)
    for seen in ((refused,), (right, no_key), (_hkdf("generic-secret", 32, 5), refused)):
        assert not [name for name in _choices(*seen) if name.startswith("HKDF")]
