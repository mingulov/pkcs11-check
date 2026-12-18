"""Known-answer Encrypt is its own operation, not a Decrypt round trip."""

from __future__ import annotations

import inspect
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_mech_encrypt as encrypt
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog
from pkcs11_check.testcases.mechanism_selection import ENCRYPT_ROUNDTRIP
from pkcs11_check.testcases.mechanism_vectors import load_positive_vectors

_ENCRYPT = int(ck.CKF_ENCRYPT)
_DECRYPT = int(ck.CKF_DECRYPT)


def _catalog(name: str, flags: int) -> MechanismCatalog:
    return MechanismCatalog.from_manifest(SimpleNamespace(mechanism_info={name: {"flags": flags}}))


@pytest.mark.parametrize(
    ("name", "flags", "kat", "roundtrip"),
    [
        ("AES_CBC", _ENCRYPT, True, False),
        ("AES_CBC", _DECRYPT, False, False),
        ("AES_CBC", _ENCRYPT | _DECRYPT, True, True),
        ("RSA_PKCS", _ENCRYPT, False, False),
    ],
)
def test_encryption_kat_admission_is_not_roundtrip_admission(
    name: str, flags: int, kat: bool, roundtrip: bool
) -> None:
    catalog = _catalog(name, flags)
    assert bool(catalog.filter_for_scenario(ENCRYPT_ROUNDTRIP)) is roundtrip
    assert bool(catalog.filter_for_scenario("encrypt_kat")) is kat


def test_only_the_known_answer_node_uses_new_fixture_selection() -> None:
    assert (
        "mech_encrypt_kat_entry"
        in inspect.signature(encrypt.TestMechEncryptKAT.test_kat_vector).parameters
    )
    assert (
        "mech_encrypt_entry"
        in inspect.signature(encrypt.TestMechEncryptRoundtrip.test_roundtrip).parameters
    )


def test_packaged_aes_cbc_needs_encrypt_permission_only(monkeypatch: pytest.MonkeyPatch) -> None:
    (entry,) = _catalog("AES_CBC", _ENCRYPT).all_entries()
    inputs = {bytes.fromhex(r["key_hex"]): r for r in load_positive_vectors("aes_cbc.json")}
    rs = SimpleNamespace(raw=object(), sh=17)
    events: list[str] = []
    live: dict[int, dict[str, Any]] = {}

    def setup(session: Any, kind: int, value: bytes, *, attrs: dict[int, bool]) -> int:
        assert session is rs and kind == ck.CKK_AES
        assert attrs == {ck.CKA_ENCRYPT: True, ck.CKA_TOKEN: False}
        live[6] = inputs[value]
        events.append("one-way import")
        return 6

    def encrypt_only(raw: Any, sh: int, key: int, mech: int, data: bytes, **_kwargs: Any) -> bytes:
        assert raw is rs.raw and sh == 17 and mech == ck.CKM_AES_CBC
        v = live[key]
        assert data.hex() == v["plaintext_hex"]
        c = Cipher(
            algorithms.AES(bytes.fromhex(v["key_hex"])),
            modes.CBC(bytes.fromhex(v["params"]["iv_hex"])),
        ).encryptor()
        events.append(v["id"])
        return c.update(data) + c.finalize()

    def release(raw: Any, sh: int, key: int) -> None:
        assert raw is rs.raw and sh == 17
        del live[key]
        events.append("release")

    def forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("an Encrypt KAT does not Decrypt")

    monkeypatch.setattr(encrypt, "import_secret_key_negotiated", setup)
    monkeypatch.setattr(encrypt, "encrypt_single", encrypt_only)
    monkeypatch.setattr(encrypt, "decrypt_single", forbidden)
    monkeypatch.setattr(encrypt, "destroy_quietly", release)
    encrypt.TestMechEncryptKAT().test_kat_vector(rs, entry)
    assert events == [
        event for row in inputs.values() for event in ("one-way import", row["id"], "release")
    ]
    assert len(inputs) == 3 and not live


def test_a_foreign_vector_is_not_a_passing_encrypt_kat(monkeypatch: pytest.MonkeyPatch) -> None:
    (entry,) = _catalog("AES_CBC", _ENCRYPT | _DECRYPT).all_entries()
    (source_row, *_) = load_positive_vectors("aes_ecb.json")
    unrelated = {**source_row, "mechanism_name": "CKM_AES_ECB"}
    import pkcs11_check.testcases.mechanism_vectors as vectors

    monkeypatch.setattr(vectors, "load_positive_vectors", lambda _: [unrelated])

    def do_not_import(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("no legitimate known answer was selected")

    monkeypatch.setattr(encrypt, "import_secret_key_negotiated", do_not_import)
    with pytest.raises(pytest.skip.Exception, match="no eligible"):
        encrypt.TestMechEncryptKAT().test_kat_vector(SimpleNamespace(raw=object(), sh=17), entry)


@pytest.mark.parametrize("policy_refusal", [True, False], ids=["policy-refusal", "wrong-answer"])
def test_encrypt_actual_refusal_or_wrong_answer_is_not_a_passing_kat(
    monkeypatch: pytest.MonkeyPatch,
    policy_refusal: bool,
) -> None:
    from pkcs11_check import classification
    from pkcs11_check.raw.rv import CkrAssertionError
    from pkcs11_check.testcases import _capability_claims

    (entry,) = _catalog("AES_CBC", _ENCRYPT).all_entries()
    events: list[str] = []
    monkeypatch.setattr(encrypt, "import_secret_key_negotiated", lambda *_a, **_k: 6)
    monkeypatch.setattr(encrypt, "destroy_quietly", lambda *_a: events.append("release"))
    monkeypatch.setattr(_capability_claims, "_validation_objects_present", lambda _session: "True")

    def observe(*_args: Any, **_kwargs: Any) -> bytes:
        events.append("encrypt")
        if policy_refusal:
            raise CkrAssertionError(
                "known validation policy", int(ck.CKR_OPERATION_NOT_VALIDATED), "C_EncryptInit"
            )
        return b""

    monkeypatch.setattr(encrypt, "encrypt_single", observe)
    classification.clear()
    try:
        rs = SimpleNamespace(raw=object(), sh=17)
        if policy_refusal:
            with pytest.raises(pytest.skip.Exception, match="known answer.*not checked"):
                encrypt.TestMechEncryptKAT().test_kat_vector(rs, entry)
            records = classification.get_records()
            assert [
                (record.reason, record.operation, record.actual_ckr, record.vector_id)
                for record in records
            ] == [
                ("sanctioned_refusal", "C_EncryptInit", "CKR_OPERATION_NOT_VALIDATED", row["id"])
                for row in load_positive_vectors("aes_cbc.json")
            ]
        else:
            with pytest.raises(pytest.fail.Exception, match="KAT ciphertext mismatch"):
                encrypt.TestMechEncryptKAT().test_kat_vector(rs, entry)
            assert [(r.reason, r.operation, r.vector_id) for r in classification.get_records()] == [
                ("wrong_result", "C_Encrypt", row["id"])
                for row in load_positive_vectors("aes_cbc.json")
            ]
    finally:
        classification.clear()
    assert events == ["encrypt", "release"] * 3


def test_no_usable_encrypt_parameters_do_not_make_passing_kat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (entry,) = _catalog("AES_CBC", _ENCRYPT).all_entries()
    events: list[str] = []
    monkeypatch.setattr(encrypt, "import_secret_key_negotiated", lambda *_a, **_k: 6)
    monkeypatch.setattr(encrypt, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(encrypt, "build_params_from_vector", lambda *_args: "SKIP")
    monkeypatch.setattr(encrypt, "encrypt_single", lambda *_a, **_k: events.append("encrypt"))
    with pytest.raises(pytest.skip.Exception, match="No usable Encrypt KAT parameters"):
        encrypt.TestMechEncryptKAT().test_kat_vector(SimpleNamespace(raw=object(), sh=17), entry)
    assert not events


@pytest.mark.parametrize(
    ("first_stage", "wrong_later", "expected"),
    [
        ("C_EncryptInit", False, "partial"),
        ("C_EncryptInit", True, "wrong"),
        ("C_Encrypt", False, "unknown"),
        ("C_CreateObject", False, "setup"),
        ("C_CreateObject", True, "wrong"),
    ],
    ids=[
        "clean-init",
        "later-wrong-answer",
        "terminal-unknown",
        "clean-setup",
        "wrong-after-setup",
    ],
)
def test_first_vector_does_not_misstate_other_encrypt_widths(
    monkeypatch: pytest.MonkeyPatch, first_stage: str, wrong_later: bool, expected: str
) -> None:
    from pkcs11_check import classification
    from pkcs11_check.raw.rv import CkrAssertionError
    from pkcs11_check.testcases import _capability_claims
    from tests._skip_assert import assert_skips, assert_xfails

    (entry,) = _catalog("AES_CBC", _ENCRYPT).all_entries()
    rows = load_positive_vectors("aes_cbc.json")
    fixture = {bytes.fromhex(row["key_hex"]): row for row in rows}
    observed: list[tuple[str, str]] = []
    live: dict[int, dict[str, Any]] = {}

    def setup(_session: Any, kind: int, value: bytes, *, attrs: dict[int, bool]) -> int:
        assert kind == ck.CKK_AES and attrs == {ck.CKA_ENCRYPT: True, ck.CKA_TOKEN: False}
        row = fixture[value]
        observed.append(("setup", row["id"]))
        if len(value) == 16 and first_stage == "C_CreateObject":
            raise CkrAssertionError(
                "recorded template refusal", int(ck.CKR_TEMPLATE_INCONSISTENT), first_stage
            )
        live[9] = row
        return 9

    def encrypt_only(
        _raw: Any, _session: int, handle: int, _mech: int, data: bytes, **_kwargs: Any
    ) -> bytes:
        row = live[handle]
        assert data.hex() == row["plaintext_hex"]
        observed.append(("encrypt", row["id"]))
        if row["id"] == "aes_cbc_128_2blocks":
            raise CkrAssertionError(
                "recorded validation policy", int(ck.CKR_OPERATION_NOT_VALIDATED), first_stage
            )
        if wrong_later and row["id"] == "aes_cbc_256_2blocks":
            return b""
        return bytes.fromhex(row["ciphertext_hex"])

    def release(_raw: Any, _session: int, handle: int) -> None:
        observed.append(("release", live.pop(handle)["id"]))

    monkeypatch.setattr(encrypt, "import_secret_key_negotiated", setup)
    monkeypatch.setattr(encrypt, "encrypt_single", encrypt_only)
    monkeypatch.setattr(encrypt, "destroy_quietly", release)
    monkeypatch.setattr(_capability_claims, "_validation_objects_present", lambda _: "True")
    body = encrypt.TestMechEncryptKAT().test_kat_vector
    rs = SimpleNamespace(raw=object(), sh=17)
    if expected == "partial":
        exc = assert_skips(body, rs, entry, match="known answer.*not checked")
        assert "aes_cbc_192_2blocks" in str(exc) and "aes_cbc_256_2blocks" in str(exc)
    elif expected == "wrong":
        try:
            with pytest.raises(
                pytest.fail.Exception, match="KAT ciphertext mismatch for aes_cbc_256"
            ):
                body(rs, entry)
        except pytest.skip.Exception as exc:
            pytest.fail(f"early refusal masked a later known mismatch: {exc}")
    elif expected == "unknown":
        exc = assert_skips(body, rs, entry, match="known answer.*not checked")
        assert "not run" in str(exc) and "aes_cbc_192_2blocks" in str(exc)
    else:
        exc = assert_xfails(body, rs, entry, match="advertised but not operational")
        assert "aes_cbc_192_2blocks" in str(exc) and "aes_cbc_256_2blocks" in str(exc)

    rec, *extra = classification.get_records()
    assert [(r.reason, r.operation, r.vector_id) for r in extra] == (
        [("wrong_result", "C_Encrypt", "aes_cbc_256_2blocks")] if wrong_later else []
    )
    assert (rec.operation, rec.source, rec.vector_id) == (
        first_stage,
        "aes_cbc.json",
        "aes_cbc_128_2blocks",
    )
    assert rec.reason == (
        "not_operational" if first_stage == "C_CreateObject" else "sanctioned_refusal"
    )
    if expected == "unknown":
        wanted = [("setup", rows[0]["id"]), ("encrypt", rows[0]["id"]), ("release", rows[0]["id"])]
    else:
        wanted = [
            (stage, row["id"])
            for row in rows
            for stage in (
                ("setup",)
                if first_stage == "C_CreateObject" and row is rows[0]
                else ("setup", "encrypt", "release")
            )
        ]
    assert observed == wanted and not live
