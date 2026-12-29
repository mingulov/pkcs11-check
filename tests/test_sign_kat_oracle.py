"""One sign KAT may compare a fixed output or verify a known positive.

Only existing positive fixtures are used. Synthetic operation boundaries
return the fixture's answer; they do not execute or assess cryptography.
"""

from __future__ import annotations

from collections import Counter
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_mech_sign as sign
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog
from pkcs11_check.testcases.mechanism_selection import MAC_KAT, SIGN_VERIFY_ROUNDTRIP
from pkcs11_check.testcases.mechanism_vectors import load_positive_vectors
from tests._scripted_objects import ObjectStore, session, through_the_call_layer


def _trace(name: str, patch: pytest.MonkeyPatch) -> Counter[str]:
    catalog = MechanismCatalog.from_manifest(
        SimpleNamespace(mechanism_info={name: {"flags": int(ck.CKF_SIGN | ck.CKF_VERIFY)}})
    )
    (entry,) = catalog.filter_for_scenario(SIGN_VERIFY_ROUNDTRIP)
    assert entry.mech_name == name
    cfg = entry.config
    assert cfg is not None and cfg.vector_file
    rows = load_positive_vectors(cfg.vector_file)
    assert rows
    events: Counter[str] = Counter()
    rs = SimpleNamespace(raw=object(), sh=1)

    def stub(label: str) -> Any:
        def record(*args: Any, **kw: Any) -> int:
            events[label] += 1
            return 2 if label == "public" else 1

        return record

    def vector(mid: int, data: bytes, index: int) -> bytes:
        row = rows[index]
        assert int(mid) == int(entry.mech_id) and data == bytes.fromhex(row["input_hex"])
        return bytes.fromhex(row["signature_hex"] if "signature_hex" in row else row["mac_hex"])

    def sign_one(raw: object, sh: int, key: int, mid: int, data: bytes, **kw: Any) -> bytes:
        answer = vector(mid, data, events["sign"])
        events["sign"] += 1
        return answer

    def verify(
        raw: object, sh: int, key: int, mid: int, data: bytes, result: bytes, **kw: Any
    ) -> bool:
        assert result == vector(mid, data, events["verify"])
        events["verify"] += 1
        return True

    compare = sign.assert_correct

    def check(**kw: Any) -> None:
        compare(**kw)
        events["compare"] += 1

    patch.setattr(sign, "import_secret_key_negotiated", stub("mac"))
    patch.setattr(sign, "provision_ec_private_key", stub("ec"))
    patch.setattr(sign, "provision_rsa_private_key", stub("rsa"))
    patch.setattr(sign, "import_rsa_public_key_negotiated", stub("public"))
    patch.setattr(sign, "destroy_quietly", stub("destroy"))
    patch.setattr(sign, "sign_single", sign_one)
    patch.setattr(sign, "verify_single", verify)
    patch.setattr(sign, "assert_correct", check)
    judge = sign.judge_signature

    def judged(*args: Any, **kw: Any) -> bool:
        told = judge(*args, **kw)
        events["compare"] += told
        return told

    patch.setattr(sign, "judge_signature", judged)
    sign.TestMechSignKAT().test_kat_vector(rs, entry, None)
    return events


@pytest.mark.parametrize(
    "name",
    ["ECDSA_SHA256", "EDDSA", "SHA256_RSA_PKCS", "SHA256_RSA_PKCS_PSS", "SHA256_HMAC"],
)
def test_known_answer_has_oracle(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    try:
        calls = _trace(name, monkeypatch)
    except pytest.skip.Exception as exc:
        # A labelled absence of an oracle beats a misleading KAT pass.
        assert name in {"ECDSA_SHA256", "EDDSA"} and "known answer" in str(exc).lower()
        return
    assert calls["compare"] + calls["verify"] > 0, (
        "no comparison or reference verification: " + name
    )


@pytest.mark.parametrize("name", ["SHA256_RSA_PKCS", "SHA256_RSA_PKCS_PSS", "SHA256_HMAC"])
def test_missing_kat_parameters_cannot_count_as_a_comparison(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases import mechanism_helpers

    catalog = MechanismCatalog.from_manifest(
        SimpleNamespace(mechanism_info={name: {"flags": int(ck.CKF_SIGN | ck.CKF_VERIFY)}})
    )
    (entry,) = catalog.filter_for_scenario(SIGN_VERIFY_ROUNDTRIP)
    calls: Counter[str] = Counter()

    def mark_forbidden(*_a: Any, **_k: Any) -> Any:
        pytest.fail("unusable fixture must not attempt cryptography or claim a comparison")

    monkeypatch.setattr(mechanism_helpers, "build_params_from_vector", lambda *_a: "SKIP")
    monkeypatch.setattr(sign, "build_params_from_vector", lambda *_a: "SKIP")
    monkeypatch.setattr(sign, "import_secret_key_negotiated", lambda *_a, **_k: 19)
    monkeypatch.setattr(sign, "destroy_quietly", lambda *_a: calls.update(["cleanup"]))
    monkeypatch.setattr(sign, "sign_single", mark_forbidden)
    monkeypatch.setattr(sign, "verify_single", mark_forbidden)
    monkeypatch.setattr(sign, "assert_correct", mark_forbidden)
    with pytest.raises(pytest.skip.Exception, match="no comparison executed"):
        sign.TestMechSignKAT().test_kat_vector(SimpleNamespace(raw=object(), sh=1), entry, None)
    assert bool(calls["cleanup"]) == (name == "SHA256_HMAC")


@pytest.mark.parametrize("correct", [True, False])
def test_a_skipped_parameter_row_does_not_hide_the_next_verify(
    monkeypatch: pytest.MonkeyPatch, correct: bool
) -> None:
    from pkcs11_check.testcases import mechanism_helpers
    from pkcs11_check.testcases.mechanism_selection import MAC_KAT

    catalog = MechanismCatalog.from_manifest(
        SimpleNamespace(mechanism_info={"SHA256_RSA_PKCS_PSS": {"flags": int(ck.CKF_VERIFY)}})
    )
    (entry,) = catalog.filter_for_scenario(MAC_KAT)
    assert entry.config is not None and entry.config.vector_file is not None
    rows = load_positive_vectors(entry.config.vector_file)
    first_id = rows[0]["id"]
    published = [bytes.fromhex(v["signature_hex"]) for v in rows[1:]]
    original_builder = mechanism_helpers.build_params_from_vector
    verified: list[bytes] = []
    destroyed: list[int] = []

    def build(mechanism: Any, param_recipe: Any, row: dict[str, Any]) -> Any:
        return "SKIP" if row["id"] == first_id else original_builder(mechanism, param_recipe, row)

    def verify(
        _raw: Any, _sh: int, key: int, _mech: int, _value: bytes, answer: bytes, **_kw: Any
    ) -> bool:
        assert key == 17
        verified.append(answer)
        return correct

    monkeypatch.setattr(mechanism_helpers, "build_params_from_vector", build)
    monkeypatch.setattr(sign, "import_rsa_public_key_negotiated", lambda *_a, **_kw: 17)
    monkeypatch.setattr(sign, "verify_single", verify)
    monkeypatch.setattr(sign, "destroy_quietly", lambda _raw, _sh, key: destroyed.append(key))
    rs = SimpleNamespace(raw=object(), sh=1)
    if correct:
        from tests._skip_assert import assert_skips

        exc = assert_skips(
            sign.TestMechSignKAT().test_kat_vector,
            rs,
            entry,
            None,
            match="known answer.*not checked",
        )
        assert f"unusable parameters or fixture: {first_id}" in str(exc)
        assert verified == published
    else:
        with pytest.raises(pytest.fail.Exception, match="KAT verify failed") as mismatch:
            sign.TestMechSignKAT().test_kat_vector(rs, entry, None)
        assert f"unusable parameters or fixture: {first_id}" in str(mismatch.value)
        assert "wrong verification verdict: " + ", ".join(v["id"] for v in rows[1:]) in str(
            mismatch.value
        )
        assert verified == published
    assert destroyed == [17] * len(verified)


@pytest.mark.parametrize("unavailable", [False, True], ids=["refused", "no-create"])
def test_later_mac_import_refusal_does_not_hide_a_wrong_tag(
    monkeypatch: pytest.MonkeyPatch,
    unavailable: bool,
) -> None:
    import hmac

    from pkcs11_check import classification
    from pkcs11_check.testcases import mechanism_vectors

    actual_import = sign.import_secret_key_negotiated
    (entry,) = MechanismCatalog.from_manifest(
        SimpleNamespace(mechanism_info={"SHA256_HMAC": {"flags": int(ck.CKF_SIGN | ck.CKF_VERIFY)}})
    ).filter_for_scenario(SIGN_VERIFY_ROUNDTRIP)
    assert entry.config is not None and entry.config.vector_file == "hmac_sha256.json"
    (first,) = load_positive_vectors(entry.config.vector_file)
    key = bytes.fromhex(first["key_hex"])

    def new_row(label: str, data: bytes) -> dict[str, Any]:
        return {
            **first,
            "id": label,
            "input_hex": data.hex(),
            "mac_hex": hmac.digest(key, data, "sha256").hex(),
        }

    rows = [
        first,
        new_row("second-input", b"second public input"),
        new_row("third-input", b"third public input"),
    ]
    monkeypatch.setattr(mechanism_vectors, "load_positive_vectors", lambda _: rows)
    imports: list[bytes] = []
    compared: list[bytes] = []
    destroyed: list[int] = []

    def setup(_rs: Any, _kind: int, value: bytes, **_kwargs: Any) -> int:
        imports.append(value)
        if len(imports) == 2:
            rv = ck.CKR_FUNCTION_NOT_SUPPORTED if unavailable else ck.CKR_TEMPLATE_INCONSISTENT
            raw = SimpleNamespace(C_CreateObject=lambda *_: rv)
            return actual_import(SimpleNamespace(raw=raw, sh=1), _kind, value, **_kwargs)
        return 17

    def wrong(
        _raw: Any, _sh: int, key_handle: int, _mech: int, data: bytes, **_kwargs: Any
    ) -> bytes:
        assert key_handle == 17
        compared.append(data)
        expected = hmac.digest(key, data, "sha256")
        return bytes([expected[0] ^ 1]) + expected[1:]

    monkeypatch.setattr(sign, "import_secret_key_negotiated", setup)
    monkeypatch.setattr(sign, "sign_single", wrong)
    monkeypatch.setattr(
        sign, "destroy_quietly", lambda _raw, _sh, key_handle: destroyed.append(key_handle)
    )
    classification.clear()
    try:
        try:
            sign.TestMechSignKAT().test_kat_vector(SimpleNamespace(raw=object(), sh=1), entry, None)
        except (pytest.xfail.Exception, pytest.skip.Exception):
            pytest.fail("a later setup refusal hid the earlier wrong MAC")
        except pytest.fail.Exception as exc:
            assert "not run: third-input" in str(exc)
        else:
            pytest.fail("no terminal wrong tag was reported")
        assert [(r.reason, r.operation, r.vector_id) for r in classification.get_records()] == [
            ("wrong_result", "C_Sign", first["id"])
        ] + ([] if unavailable else [("not_operational", "C_CreateObject", "second-input")])
    finally:
        classification.clear()
    assert imports == [key, key] and compared == [bytes.fromhex(first["input_hex"])]
    assert destroyed == [17]


class _NoImport(ObjectStore):
    def C_CreateObject(self, *_args: Any) -> int:  # noqa: N802
        return int(ck.CKR_FUNCTION_NOT_SUPPORTED)


@pytest.mark.parametrize("worked", [False, True])
@pytest.mark.parametrize("name", ["SHA256_HMAC", "SHA256_RSA_PKCS_PSS"])
def test_a_skip_for_a_missing_import_names_the_function(
    monkeypatch: pytest.MonkeyPatch, name: str, worked: bool
) -> None:
    """The reason of a known-answer test is a text of its own: the mark must not get lost."""
    flags = int(ck.CKF_SIGN if name == "SHA256_HMAC" else ck.CKF_VERIFY)
    catalog = MechanismCatalog.from_manifest(
        SimpleNamespace(mechanism_info={name: {"flags": flags}})
    )
    (entry,) = catalog.filter_for_scenario(MAC_KAT)
    judge = recipes._set_missing

    def refuse(exc: rv.CkrAssertionError, call: rv.ObjectCall) -> None:
        if worked:
            rv.note_object_call(call)
        judge(exc, call)

    monkeypatch.setattr(recipes, "_set_missing", refuse)
    rs = session(through_the_call_layer(_NoImport()))
    if worked:  # then it is no skip at all
        with pytest.raises(rv.CkrAssertionError) as refused:
            sign.TestMechSignKAT().test_kat_vector(rs, entry, None)
        assert refused.value.accepted_before
    else:
        with pytest.raises(pytest.skip.Exception, match=r"\[C_CreateObject for .*: CKR_FUNCTION"):
            sign.TestMechSignKAT().test_kat_vector(rs, entry, None)
    assert classification.get_records() == []
