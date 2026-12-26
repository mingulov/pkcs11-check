"""Frozen, local read-only callbacks exercising discovery through the info collector."""

import ctypes
from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check.cli import info_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.loader import P11Module, RawSlot, decode_token_field
from pkcs11_check.core.target_binding import _text
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.bootstrap import get_slot_ids
from tests._plain_cli_runner import PlainCliRunner


class Raw:
    def __init__(self, mode="good", broken=7):
        self.mode = mode
        self.broken = broken
        self.visited = []

    def C_GetTokenInfo(self, slot, info):  # noqa: N802
        self.visited.append(slot)
        if slot == self.broken and self.mode == "no-token":
            return ck.CKR_TOKEN_NOT_PRESENT
        if slot != self.broken or self.mode != "unwritten":
            info._obj.flags = ck.CKF_TOKEN_INITIALIZED
        return ck.CKR_OK

    def C_GetMechanismList(self, slot, out, count):  # noqa: N802
        if slot == self.broken and self.mode == "no-list":
            return ck.CKR_FUNCTION_FAILED
        count._obj.value = 0
        return ck.CKR_OK


@pytest.mark.parametrize("mode", ["no-token", "unwritten", "no-list"])
@pytest.mark.parametrize("position", [2, 7, 42])
def test_info_retains_other_slots_without_initialization_advice(
    monkeypatch, mode, position, capsys
):
    raw = Raw(mode, position)
    slots = [RawSlot(slot, raw) for slot in (2, 7, 42)]
    module = SimpleNamespace(
        path="module",
        interface_version="2.40",
        get_interface_list=lambda: [],
        get_slots=lambda **_: slots,
    )
    monkeypatch.setattr(info_cmd, "load_module", lambda *a, **k: module)
    info = info_cmd._collect_module_info("module", "auto")
    assert len(info.slots) == 3
    assert set(raw.visited) == {2, 7, 42}
    target = info.slots[(2, 7, 42).index(position)]
    assert target.errors and (target.initialized is None or mode == "no-list")
    info_cmd._render_module_info(info)
    rendered = capsys.readouterr().out
    assert "initialize it" not in rendered
    assert all(f"Slot {i}" in rendered for i in range(3))


@pytest.mark.parametrize(
    "mode,expected",
    [
        ("no-export", "not_available"),
        ("empty", "returned"),
        ("count-refusal", "count_refused"),
        ("fill-refusal", "fill_refused"),
        ("no-count", "unconfirmed_count"),
    ],
)
def test_interface_list_empty_states_are_not_synonyms(mode, expected):
    def query(out, count):
        if mode == "count-refusal":
            return ck.CKR_FUNCTION_FAILED
        if out is None and mode != "no-count":
            count._obj.value = int(mode != "empty")
        return ck.CKR_OK if out is None else ck.CKR_FUNCTION_NOT_SUPPORTED

    raw = SimpleNamespace(
        available_function_names=lambda: [] if mode == "no-export" else ["C_GetInterfaceList"],
        C_GetInterfaceList=query,
    )
    module = P11Module(Path("module"), raw)
    report = module.inspect_interfaces()
    assert report.status == expected
    assert report.entries == ()
    assert module.get_interface_list() == []


_NAME = ctypes.create_string_buffer(b"PKCS 11")
_TABLES = {key: ck.CK_VERSION(3, minor) for key, minor in (("A", 0), ("B", 1), ("C", 1), ("D", 2))}


def _interfaces(*fills, name=_NAME):
    """A module whose two fills return the given rows: (table key, flags or None for unwritten)."""
    calls = iter(fills)

    def query(out, count):
        if out is None:
            count._obj.value = len(fills[0])
            return ck.CKR_OK
        rows = next(calls)
        for index, (table, flags) in enumerate(rows):
            out[index].pInterfaceName = ctypes.addressof(name)
            out[index].pFunctionList = ctypes.addressof(_TABLES[table])
            if flags is not None:
                out[index].flags = flags
        count._obj.value = len(rows)
        return ck.CKR_OK

    raw = SimpleNamespace(
        interface_version="3.1",
        available_function_names=lambda: ["C_GetInterfaceList"],
        C_GetInterfaceList=query,
    )
    return P11Module(Path("module"), raw)


_A, _B, _C, _D = ("A", 0), ("B", 0), ("C", 0), ("D", 0)


@pytest.mark.parametrize(
    "first,second,status,entries,flags",
    [
        ((_A, _B), (_A, _B), "returned", ["3.0", "3.1"], [0, 0]),
        ((_A, _B), (_B, _A), "returned", ["3.0", "3.1"], [0, 0]),
        ((_A, _B, _D), (_D, _A, _B), "returned", ["3.0", "3.1", "3.2"], [0, 0, 0]),
        ((_A, _A), (_A, _A), "returned", ["3.0", "3.0"], [0, 0]),
        # One table listed twice with different flags keeps each pairing.
        ((("A", 0), ("A", 1)), (("A", 1), ("A", 0)), "returned", ["3.0", "3.0"], [0, 1]),
        # Same version, two tables, different flags.
        ((("B", 0), ("C", 1)), (("C", 1), ("B", 0)), "returned", ["3.1", "3.1"], [0, 1]),
        ((_A, _B), (_A, _C), "partial", ["3.0"], [0]),
        ((_A, _B), (_A, _A), "partial", ["3.0"], [0]),
        ((_A, _A, _B), (_A, _B, _B), "partial", ["3.0", "3.1"], [0, 0]),
        # A changed flag is unconfirmed, whether or not the row moved.
        ((("A", 1), _B), (("A", 0), _B), "returned", ["3.0", "3.1"], [None, 0]),
        ((("A", 1), _B), (_B, ("A", 0)), "returned", ["3.0", "3.1"], [None, 0]),
    ],
)
def test_interface_list_order_is_not_a_change(first, second, status, entries, flags):
    report = _interfaces(first, second).inspect_interfaces()
    assert report.status == status
    assert [f"{major}.{minor}" for _, major, minor in report.entries] == entries
    assert list(report.flags) == flags


def test_moved_row_does_not_confirm_an_unwritten_flags_word():
    # The second fill never writes the flags: each row keeps what the caller put there.
    report = _interfaces((("A", 0), ("B", 0)), (("B", None), ("A", None))).inspect_interfaces()
    assert list(report.flags) == [None, None]


@pytest.mark.parametrize("second,exit_code", [((_B, _A), None), ((_A, _C), 3)])
def test_info_exit_status_for_a_reordered_interface_list(monkeypatch, second, exit_code):
    module = _interfaces((_A, _B), second)
    monkeypatch.setattr(info_cmd, "load_module", lambda *a, **k: module)
    monkeypatch.setattr(info_cmd, "positioned_slots", lambda *a, **k: [])
    monkeypatch.setattr(info_cmd, "_run_isolated", lambda fn, *args, **kwargs: fn(*args))
    result = PlainCliRunner().invoke(app, ["info", "--module", __file__])
    assert result.exit_code == (exit_code or 0), result.output


@pytest.mark.parametrize(
    "value,shown",
    [
        (b"vault", "vault"),
        (b"  vault", "  vault"),
        (b"vault\t", "vault\t"),
        (b"\nvault\n", "\nvault\n"),
        (b"vault\x00", "vault\x00"),
        (b" w\xc3\xa9 ", " w\u00e9"),
        (b"a\xc2\xa0", "a\u00a0"),
        (b"", ""),
        (b" bad\xff", " bad\\xff"),
    ],
)
def test_only_the_blank_padding_of_a_token_field_is_removed(value, shown):
    padded = value.ljust(32, b" ")
    assert decode_token_field(padded) == shown
    # Where the bytes are valid and have no NUL, the URI shows the same text.
    if b"\xff" not in value and b"\x00" not in value:
        assert _text({"label": padded}, {"label": "token"}) == {"token": shown}

    class Raw:
        def C_GetTokenInfo(self, slot, info):  # noqa: N802
            for member in ("label", "manufacturerID", "model"):
                ctypes.memset(getattr(info._obj, member), 0x20, len(getattr(info._obj, member)))
                ctypes.memmove(getattr(info._obj, member), value, min(len(value), 16))
            return ck.CKR_OK

    token = RawSlot(0, Raw()).get_token()
    assert (token.label, token.manufacturer_id, token.model) == (shown, shown, shown)


@pytest.mark.parametrize("name", [b"PKCS 11", b" PKCS 11 ", b"V\t", b"V\xff "])
def test_interface_name_keeps_every_byte_before_the_terminator(name):
    module = _interfaces((_A,), (_A,), name=ctypes.create_string_buffer(name))
    ((shown, _, _),) = module.inspect_interfaces().entries
    assert shown == name.decode("utf-8", errors="backslashreplace")


@pytest.mark.parametrize("label,found", [("  vault", [1]), ("vault", [0, 1]), ("other", [])])
def test_label_filter_sees_leading_blanks(label, found):
    labels = (b"vault", b"  vault")

    class Raw:
        def C_GetSlotList(self, present, out, count):  # noqa: N802
            if out is not None:
                out[0], out[1] = 0, 1
            count._obj.value = 2
            return ck.CKR_OK

        def C_GetTokenInfo(self, slot, info):  # noqa: N802
            ctypes.memmove(info._obj.label, labels[slot].ljust(32, b" "), 32)
            return ck.CKR_OK

    assert get_slot_ids(Raw(), label=label) == found


def _rendered(monkeypatch, capsys, module):
    monkeypatch.setattr(info_cmd, "load_module", lambda *a, **k: module)
    monkeypatch.setattr(info_cmd, "positioned_slots", lambda *a, **k: [])
    info_cmd._render_module_info(info_cmd._collect_module_info("module", "auto"))
    return capsys.readouterr().out


def test_entries_of_one_version_are_told_apart(monkeypatch, capsys):
    # (first flags, second flags) of three entries: 1, unconfirmed and 0.
    module = _interfaces((("B", 1), ("C", 1), ("A", 0)), (("B", 1), ("C", 0), ("A", 0)))
    module.requested_interface = "auto"
    module._raw.function_table_source = "C_GetFunctionList"
    out = _rendered(monkeypatch, capsys, module)
    assert "1. PKCS 11 v3.1, flags 0x1 (CKF_INTERFACE_FORK_SAFE)" in out
    assert "2. PKCS 11 v3.1, flags unknown" in out
    assert "3. PKCS 11 v3.0, flags 0x0" in out
    assert "Requested interface: auto" in out
    assert "Function table: v3.1 from C_GetFunctionList" in out
    assert "Which listed entry that table is was not observed" in out


def test_partial_interface_list_stays_visible(monkeypatch, capsys):
    out = _rendered(monkeypatch, capsys, _interfaces((_A, _B), (_A, _C)))
    assert "1. PKCS 11 v3.0, flags 0x0" in out
    assert "Interface enumeration: partial" in out
    assert "1 of 2 entries confirmed" in out
    # Nothing was observed about the selector, so nothing is said.
    assert "Requested interface" not in out and "Function table" not in out
