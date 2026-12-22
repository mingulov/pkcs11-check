"""In-process info coverage using inert whole-field metadata doubles only."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli import info_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.loader import RawSlot
from pkcs11_check.core.pkcs11_uri import parse_pkcs11_uri
from pkcs11_check.raw.bootstrap import UnconfirmedSlotListError
from pkcs11_check.raw.types_std import (
    CK_SLOT_INFO,
    CK_TOKEN_INFO,
    CK_ULONG,
    CKF_TOKEN_INITIALIZED,
    CKR_TOKEN_NOT_PRESENT,
)

CLI = CliRunner()


class _Raw:
    def __init__(self):
        self.labels = {0: b"A [private]+ label", 71: b"Another fixture"}
        self.serials = {0: b"000512", 71: b"000513"}
        self.token_reads = []
        self.slot_reads = []
        self.removed = set()
        self.fail_advisory = False

    def C_GetTokenInfo(self, raw_id, out):  # noqa: N802
        self.token_reads.append(raw_id)
        if raw_id in self.removed:
            return int(CKR_TOKEN_NOT_PRESENT)
        row = ctypes.cast(out, ctypes.POINTER(CK_TOKEN_INFO)).contents
        row.label[:] = self.labels[raw_id].ljust(32, b" ")
        row.manufacturerID[:] = b"Fixture owner".ljust(32, b" ")
        row.model[:] = b"Demo".ljust(16, b" ")
        row.serialNumber[:] = self.serials[raw_id].ljust(16, b" ")
        row.flags = CKF_TOKEN_INITIALIZED
        return 0

    def C_GetSlotInfo(self, raw_id, out):  # noqa: N802
        self.slot_reads.append(raw_id)
        if self.fail_advisory:
            raise ValueError("000512 is private even in the optional metadata exception")
        row = ctypes.cast(out, ctypes.POINTER(CK_SLOT_INFO)).contents
        row.slotDescription[:] = b"Bench".ljust(64, b" ")
        row.manufacturerID[:] = b"Fixture owner".ljust(32, b" ")
        return 0

    def C_GetMechanismList(self, raw_id, mechanisms, count):  # noqa: N802
        assert raw_id in self.labels
        ctypes.cast(count, ctypes.POINTER(CK_ULONG)).contents.value = 0
        return 0


@pytest.fixture
def fake_info(tmp_path, monkeypatch):
    raw = _Raw()
    private_file = tmp_path / "inert-module-placeholder"
    private_file.write_text("not a module\n", encoding="utf-8")
    state = SimpleNamespace(raw=raw, positions=(0, 71), partial=False, progress=[], calls=[])

    def get_slots(*, token_present):
        assert token_present
        if state.partial:
            raise UnconfirmedSlotListError("private data in an inventory reason", state.positions)
        return [RawSlot(raw_id, raw) for raw_id in state.positions]

    module = SimpleNamespace(
        path=private_file,
        interface_version="2.40",
        raw=raw,
        get_interface_list=lambda: [],
        get_slots=get_slots,
    )

    def inline(fn, *args):
        assert fn is info_cmd._collect_module_info
        state.calls.append(args[2:])
        return fn(*args)

    monkeypatch.setattr(info_cmd, "load_module", lambda *a, **k: module)
    monkeypatch.setattr(info_cmd, "_run_isolated", inline)
    monkeypatch.setattr(info_cmd, "_sender", lambda kind, row: state.progress.append((kind, row)))
    state.args = ["info", "--module", str(private_file)]
    return state


def _selectors(output):
    return [
        parse_pkcs11_uri(line.strip().removeprefix("URI: "))
        for line in output.splitlines()
        if line.strip().startswith("URI: pkcs11:")
    ]


def test_normal_info_never_reads_slot_selector_details_or_shows_serial(fake_info):
    result = CLI.invoke(app, fake_info.args)
    assert result.exit_code == 0, result.output
    assert fake_info.calls == [()]
    assert fake_info.raw.token_reads == [0, 71] and fake_info.raw.slot_reads == []
    assert not _selectors(result.output) and "000512" not in result.output


def test_explicit_uri_is_exact_copyable_and_secret_stays_out_of_progress(fake_info):
    result = CLI.invoke(app, [*fake_info.args, "--show-uri"], env={"COLUMNS": "40"})
    assert result.exit_code == 0, result.output
    assert fake_info.calls == [(True,)]
    rows = _selectors(result.output)
    assert [uri.token for uri in rows] == ["A [private]+ label", "Another fixture"]
    assert all(uri.serial is None and uri.slot_id is None for uri in rows)
    assert "%5Bprivate%5D%2B" in result.output and "000512" not in result.output
    assert fake_info.raw.slot_reads == [0, 0, 71, 71]
    assert "pkcs11:" not in repr(fake_info.progress) and "000512" not in repr(fake_info.progress)


def test_stable_disambiguation_can_use_confirmed_serial_and_zero_can_be_transient(fake_info):
    fake_info.raw.labels[71] = fake_info.raw.labels[0]
    unique = CLI.invoke(app, [*fake_info.args, "--show-uri"])
    assert unique.exit_code == 0, unique.output
    assert [uri.serial for uri in _selectors(unique.output)] == ["000512", "000513"]
    fake_info.raw.serials[71] = fake_info.raw.serials[0]
    fallback = CLI.invoke(app, [*fake_info.args, "--show-uri"])
    assert fallback.exit_code == 0, fallback.output
    assert [uri.slot_id for uri in _selectors(fallback.output)] == [0, 71]
    assert "transient" in fallback.output and "000512" not in fallback.output


def test_unknown_inventory_extent_prevents_claiming_a_unique_uri(fake_info):
    fake_info.partial = True  # Full-looking prefix; true inventory extent remains unconfirmed.
    result = CLI.invoke(app, [*fake_info.args, "--show-uri"])
    assert result.exit_code == 0, result.output  # Same as stock for these readable prefix rows.
    assert not _selectors(result.output) and "unavailable" in result.output
    assert (
        "unconfirmed" in result.output
        and "private data in an inventory reason" not in result.output
    )


def test_unknown_hole_and_confirmed_removal_are_not_copyable(fake_info):
    fake_info.partial = True
    fake_info.positions = (0, None, 71)
    fake_info.raw.removed = {71}
    result = CLI.invoke(app, [*fake_info.args, "--show-uri"])
    assert result.exit_code == 3  # Stock partial-inventory outcome stays visible.
    assert "CKR_TOKEN_NOT_PRESENT" in result.output
    assert not _selectors(result.output) and "000512" not in result.output
    assert 71 not in fake_info.raw.slot_reads  # No advisory call to a confirmed-absent token.


def test_metadata_exception_is_advisory_without_raw_failure_text(fake_info):
    fake_info.raw.fail_advisory = True
    result = CLI.invoke(app, [*fake_info.args, "--show-uri"])
    assert result.exit_code == 0, result.output
    assert not _selectors(result.output) and "unavailable" in result.output
    assert "000512" not in result.output and "optional metadata exception" not in result.output


def test_duplicate_returned_raw_slot_never_claims_unique_uri(fake_info):
    fake_info.positions = (0, 0)
    result = CLI.invoke(app, [*fake_info.args, "--show-uri"])
    assert result.exit_code == 0, result.output
    assert not _selectors(result.output) and "unavailable" in result.output
    assert "000512" not in result.output


def test_interruption_never_renders_final_only_private_uri(fake_info, monkeypatch):
    def interrupted(fn, *args):
        completed_view = fn(*args)
        # Even if the render receives a full-looking prefix, partial remains a hard gate.
        raise info_cmd.InfoQueryCrashError(9, completed_view)

    monkeypatch.setattr(info_cmd, "_run_isolated", interrupted)
    result = CLI.invoke(app, [*fake_info.args, "--show-uri"])
    assert result.exit_code == 3
    assert "Slot positions observed before interruption" in result.output
    assert not _selectors(result.output) and "000512" not in result.output
