"""A grouped KAT refusal names its exact row and typed stage.

The AES-CBC known-answer test checks three fixed rows inside one item. When a
provider refuses one row at C_EncryptInit, the record must say which row
stopped (file + case id) and at which operation -- otherwise three different
refusals collapse into one identical object. A sanctioned policy refusal on
the same row still passes with its compliance note; it is not a comparison
of all three answers. Ordinary local setup failures stay plain failures.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw import recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.testcases import mechanism_vectors, test_mech_encrypt
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog
from pkcs11_check.testcases.mechanism_selection import ENCRYPT_ROUNDTRIP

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
        with pytest.raises(pytest.xfail.Exception):
            probe.run()
        assert not compliance.get_notes()
        outcome, reason, ckr = ("xfail", "not_operational", ck.CKR_KEY_SIZE_RANGE)
    else:
        probe.run()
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
