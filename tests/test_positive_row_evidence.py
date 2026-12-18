"""A grouped KAT refusal names its exact row and typed stage.

The AES-CBC known-answer test checks three fixed rows inside one item. When a
provider refuses one row at C_EncryptInit, the record must say which row
was refused (file + case id) and at which operation, rather than collapsing
different inputs. A sanctioned Init policy refusal retains its compliance
note, leaves the grouped result incomplete, and must not suppress the other
applicable rows. Ordinary local setup failures stay plain failures.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw import recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.testcases import _import_negotiation, mechanism_vectors, test_mech_encrypt
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog
from pkcs11_check.testcases.mechanism_selection import ENCRYPT_KAT, ENCRYPT_ROUNDTRIP
from tests._skip_assert import assert_skips, assert_xfails

_VECTORS = "aes_cbc.json"


class _ScriptedProvider:
    """Outcomes and public case lengths only; outputs echo the fixtures."""

    def __init__(self, mode: str, target: int) -> None:
        self.mode = mode
        self.target = target
        self.started: list[int] = []
        self.answered: list[int] = []
        self.disposed: list[int] = []
        self.rows = {
            len(row["key_hex"]) // 2: row
            for row in mechanism_vectors.load_positive_vectors(_VECTORS)
        }
        assert set(self.rows) == {16, 24, 32}

    def setup(self, rs: Any, kind: int, data: bytes, **kw: Any) -> int:
        assert kind == ck.CKK_AES
        size = len(data)
        if self.mode == "local" and self.target == size:
            raise AssertionError("ordinary local setup error")
        return size

    def C_EncryptInit(self, session: int, mech: Any, count: int) -> int:  # noqa: N802
        assert session == 7 and mech._obj.mechanism == ck.CKM_AES_CBC
        self.started.append(count)
        if count == self.target and self.mode == "range":
            return int(ck.CKR_KEY_SIZE_RANGE)
        if count == self.target and self.mode == "policy":
            return int(ck.CKR_OPERATION_NOT_VALIDATED)
        return int(ck.CKR_OK)

    def answer(self, raw: Any, function: str, session: int, *args: Any, **kw: Any) -> bytes:
        assert raw is self and function == "C_Encrypt" and session == 7
        size = self.started[-1]
        assert bytes(args[0]) == bytes.fromhex(self.rows[size]["plaintext_hex"])
        self.answered.append(size)
        return bytes.fromhex(self.rows[size]["ciphertext_hex"])

    def C_DestroyObject(self, session: int, count: int) -> int:  # noqa: N802
        assert session == 7
        self.disposed.append(count)
        return int(ck.CKR_OK)

    # Policy-24 stub: an empty validation inventory through the real reader,
    # so the sanctioned-refusal path observes presence "False" honestly.
    def C_FindObjectsInit(self, session: int, tmpl: Any, count: int) -> int:  # noqa: N802
        assert session == 7
        return int(ck.CKR_OK)

    def C_FindObjects(self, session: int, handles: Any, cap: int, found: Any) -> int:  # noqa: N802
        assert session == 7
        found._obj.value = 0
        return int(ck.CKR_OK)

    def C_FindObjectsFinal(self, session: int) -> int:  # noqa: N802
        assert session == 7
        return int(ck.CKR_OK)

    def run(self, only: int | None = None) -> None:
        spec = {
            "flags": int(ck.CKF_ENCRYPT | ck.CKF_DECRYPT),
            "min_key_size": 16,
            "max_key_size": 32,
        }
        catalog = MechanismCatalog.from_manifest(SimpleNamespace(mechanism_info={"AES_CBC": spec}))
        (entry,) = catalog.filter_for_scenario(ENCRYPT_ROUNDTRIP)
        assert entry.config is not None and entry.config.vector_file == _VECTORS
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(test_mech_encrypt, "import_secret_key_negotiated", self.setup)
            patch.setattr(recipes, "_two_call_output", self.answer)
            if only is not None:
                patch.setattr(
                    mechanism_vectors,
                    "load_positive_vectors",
                    lambda _: [self.rows[only]],
                )
            rs = SimpleNamespace(sh=7, raw=self)
            test_mech_encrypt.TestMechEncryptKAT().test_kat_vector(rs, entry)


@pytest.fixture
def _clean_ledger() -> Any:
    classification.clear()
    compliance.clear_notes()
    try:
        yield
    finally:
        classification.clear()
        compliance.clear_notes()


def _refusal(mode: str, target: int) -> classification.Classification:
    probe = _ScriptedProvider(mode, target)
    if mode == "range":
        exc = assert_xfails(probe.run, match="advertised but not operational")
        expected_checked = [size for size in (16, 24, 32) if size != target]
        assert probe.started == [16, 24, 32]
        assert probe.answered == expected_checked
        assert "checked: " + ", ".join(probe.rows[size]["id"] for size in expected_checked) in str(
            exc
        )
        assert not compliance.get_notes()
        outcome, reason, ckr = ("xfail", "not_operational", ck.CKR_KEY_SIZE_RANGE)
    else:
        exc = assert_skips(probe.run, match="known answer.*not checked")
        expected_checked = [size for size in (16, 24, 32) if size != target]
        assert probe.started == [16, 24, 32]
        assert probe.answered == expected_checked
        assert "checked: " + ", ".join(probe.rows[size]["id"] for size in expected_checked) in str(
            exc
        )
        (note,) = compliance.get_notes()
        assert "CKO_VALIDATION objects present: False" in note.description
        outcome, reason, ckr = ("pass", "sanctioned_refusal", ck.CKR_OPERATION_NOT_VALIDATED)
    assert target in probe.started and probe.started == probe.disposed
    assert target not in probe.answered
    (record,) = classification.get_records()
    assert (record.outcome, record.reason, record.actual_ckr) == (
        outcome,
        reason,
        ckr_name(ckr),
    )
    return record


@pytest.mark.usefixtures("_clean_ledger")
@pytest.mark.parametrize(
    ("mode", "target"), [("range", 16), ("range", 24), ("range", 32), ("policy", 24)]
)
def test_refusal_names_its_row(mode: str, target: int) -> None:
    record = _refusal(mode, target)
    assert record.vector_id == f"aes_cbc_{target * 8}_2blocks"
    assert record.source and record.source.endswith(_VECTORS)


@pytest.mark.usefixtures("_clean_ledger")
@pytest.mark.parametrize("mode", ["range", "policy"])
def test_refusal_names_its_stage(mode: str) -> None:
    assert _refusal(mode, 24).operation == "C_EncryptInit"


@pytest.mark.usefixtures("_clean_ledger")
@pytest.mark.parametrize("only", [None, 16, 24, 32])
def test_clean_rows_compare_without_records(only: int | None) -> None:
    probe = _ScriptedProvider("clean", 0)
    probe.run(only)
    assert probe.started == probe.answered == probe.disposed
    assert sorted(probe.answered) == ([only] if only else [16, 24, 32])
    assert not classification.get_records() and not compliance.get_notes()


@pytest.mark.usefixtures("_clean_ledger")
def test_local_setup_failure_is_not_a_refusal() -> None:
    probe = _ScriptedProvider("local", 24)
    with pytest.raises(AssertionError, match="ordinary local setup error"):
        probe.run()
    assert 24 not in probe.started and probe.started == probe.disposed
    assert not classification.get_records()


class _RawGroupedEncrypt(_ScriptedProvider):
    """Use the actual object, Init, output and cleanup recipes."""

    def __init__(self, mode: str) -> None:
        super().__init__("range" if mode in ("init", "init-then-wrong") else mode, 16)
        self.case = mode
        self.cancellations = 0

    def C_CreateObject(self, session: int, attributes: Any, count: int, out: Any) -> int:  # noqa: N802
        assert session == 7
        size = next(attr.ulValueLen for attr in attributes[:count] if attr.type == ck.CKA_VALUE)
        assert size in self.rows
        out._obj.value = size
        return int(ck.CKR_OK)

    def C_EncryptInit(self, session: int, mech: Any, count: int) -> int:  # noqa: N802
        rv = super().C_EncryptInit(session, mech, count)
        if self.case == "uncertain-init" and count == self.target:
            return int(ck.CKR_DEVICE_ERROR)
        return rv

    def C_Encrypt(  # noqa: N802
        self, session: int, data: Any, size: int, output: Any, output_len: Any
    ) -> int:
        count = self.started[-1]
        row = self.rows[count]
        assert session == 7 and bytes(data[:size]).hex() == row["plaintext_hex"]
        if self.case == "terminal" and count == self.target:
            return int(ck.CKR_KEY_SIZE_RANGE)
        ciphertext = bytes.fromhex(row["ciphertext_hex"])
        output_len._obj.value = len(ciphertext)
        if output is not None:
            self.answered.append(count)
            if (self.case == "wrong" and count == 16) or (
                self.case == "init-then-wrong" and count == 32
            ):
                ciphertext = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
            output[: len(ciphertext)] = ciphertext
        return int(ck.CKR_OK)

    def C_SessionCancel(self, session: int, flags: int) -> int:  # noqa: N802
        assert session == 7 and flags == ck.CKF_ENCRYPT
        self.cancellations += 1
        return int(ck.CKR_OK)

    def run(self, only: int | None = None) -> None:
        assert only is None
        catalog = MechanismCatalog.from_manifest(
            SimpleNamespace(mechanism_info={"AES_CBC": {"flags": int(ck.CKF_ENCRYPT)}})
        )
        (entry,) = catalog.filter_for_scenario(ENCRYPT_KAT)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(_import_negotiation, "_IMPORT_SHAPE_WINNERS", {})
            test_mech_encrypt.TestMechEncryptKAT().test_kat_vector(
                SimpleNamespace(sh=7, raw=self), entry
            )


@pytest.mark.usefixtures("_clean_ledger")
@pytest.mark.parametrize("mode", ["init-then-wrong", "wrong"])
def test_grouped_raw_encrypt_keeps_wrong_output_and_other_applied_rows(mode: str) -> None:
    probe = _RawGroupedEncrypt(mode)
    target = 32 if mode == "init-then-wrong" else 16
    with pytest.raises(pytest.fail.Exception, match="KAT ciphertext mismatch") as captured:
        probe.run()
    records = classification.get_records()
    assert [(r.outcome, r.reason, r.operation, r.vector_id, r.actual_ckr) for r in records] == (
        [
            (
                "xfail",
                "not_operational",
                "C_EncryptInit",
                probe.rows[16]["id"],
                "CKR_KEY_SIZE_RANGE",
            ),
            ("fail", "wrong_result", "C_Encrypt", probe.rows[32]["id"], None),
        ]
        if mode == "init-then-wrong"
        else [("fail", "wrong_result", "C_Encrypt", probe.rows[16]["id"], None)]
    )
    assert f"wrong ciphertext: {probe.rows[target]['id']}" in str(captured.value)
    assert "not run" not in str(captured.value)
    assert probe.started == probe.disposed == [16, 24, 32]
    assert probe.answered == ([24, 32] if mode == "init-then-wrong" else [16, 24, 32])


@pytest.mark.usefixtures("_clean_ledger")
@pytest.mark.parametrize(
    ("mode", "stage", "rv", "cancellations"),
    [
        ("terminal", "C_Encrypt", "CKR_KEY_SIZE_RANGE", 1),
        ("uncertain-init", "C_EncryptInit", "CKR_DEVICE_ERROR", 0),
    ],
)
def test_grouped_raw_encrypt_names_rows_not_run_after_uncertain_state(
    mode: str, stage: str, rv: str, cancellations: int
) -> None:
    probe = _RawGroupedEncrypt(mode)
    exc = assert_xfails(probe.run, match="advertised but not operational")
    untouched = ", ".join(probe.rows[size]["id"] for size in (24, 32))
    assert f"not run: {untouched}" in str(exc)
    (record,) = classification.get_records()
    assert (record.operation, record.actual_ckr, record.vector_id) == (
        stage,
        rv,
        probe.rows[16]["id"],
    )
    assert probe.started == probe.disposed == [16]
    assert probe.answered == [] and probe.cancellations == cancellations
