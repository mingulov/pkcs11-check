"""``info --show-uri``: the URI and the displayed token come from one observation."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.cli import info_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.loader import RawSlot
from pkcs11_check.core.pkcs11_uri import parse_pkcs11_uri
from tests._plain_cli_runner import PlainCliRunner
from tests._token_double import TokenDouble, token


@pytest.fixture
def info(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    raw = TokenDouble({0: token("alpha", "000A")})
    module_file = tmp_path / "inert-module"
    module_file.write_text("not a module\n", encoding="utf-8")
    module = SimpleNamespace(
        path=module_file,
        interface_version="2.40",
        raw=raw,
        get_interface_list=lambda: [],
        get_slots=lambda *, token_present: [RawSlot(i, raw) for i in raw.tokens],
    )
    state = SimpleNamespace(raw=raw, progress=[])

    def inline(fn: Any, *args: Any, **_more: Any) -> Any:
        return fn(*args)

    monkeypatch.setattr(info_cmd, "load_module", lambda *a, **k: module)
    monkeypatch.setattr(info_cmd, "_run_isolated", inline)
    monkeypatch.setattr(info_cmd, "_sender", lambda kind, row: state.progress.append((kind, row)))

    def run(*extra: str) -> Any:
        return PlainCliRunner().invoke(
            app, ["info", "--module", str(module_file), *extra], env={"COLUMNS": "40"}
        )

    state.run = run
    return state


def blocks(output: str) -> list[tuple[str, str | None]]:
    """(displayed label, printed URI or None) for every slot block."""
    found: list[tuple[str, str | None]] = []
    for line in output.splitlines():
        if match := re.match(r"\s*Slot \d+: (.*)$", line):
            found.append((match.group(1).strip(), None))
        elif line.strip().startswith("URI: "):
            found[-1] = (found[-1][0], line.strip().removeprefix("URI: ").split()[0])
    return found


@pytest.mark.parametrize("swap_after", range(6))
def test_a_token_swapped_between_reads_never_gets_another_tokens_uri(
    info: Any, swap_after: int
) -> None:
    def swap(earlier_reads: int) -> None:
        if earlier_reads == swap_after:
            info.raw.tokens[0] = token("bravo", "000B")

    info.raw.before_token_read = swap
    result = info.run("--show-uri")

    assert result.exit_code == 0, result.output
    ((label, printed),) = blocks(result.output)
    assert label in {"alpha", "bravo"}
    if printed is None:
        assert "URI unavailable" in result.output
    else:
        assert parse_pkcs11_uri(printed).token == label


def test_a_swap_between_the_two_confirming_reads_withholds_the_uri_and_says_why(
    info: Any,
) -> None:
    info.raw.before_token_read = lambda n: (
        info.raw.tokens.__setitem__(0, token("bravo", "000B")) if n == 1 else None
    )
    result = info.run("--show-uri")

    assert result.exit_code == 0, result.output
    assert blocks(result.output) == [("alpha", None)]
    assert "URI unavailable: token information changed between two reads" in result.output


def test_plain_info_reads_nothing_more_and_shows_no_serial_or_uri(info: Any) -> None:
    result = info.run()

    assert result.exit_code == 0, result.output
    assert info.raw.token_reads == [0] and info.raw.slot_reads == []
    assert "000A" not in result.output and "pkcs11:" not in result.output
    assert "URI" not in result.output


def test_serial_is_printed_only_when_needed_to_tell_tokens_apart(info: Any) -> None:
    info.raw.tokens = {0: token("Lab A", "000731"), 7: token("Lab B", "000732")}
    result = info.run("--show-uri")
    assert result.exit_code == 0, result.output
    assert [uri for _, uri in blocks(result.output)] == [
        "pkcs11:token=Lab%20A",
        "pkcs11:token=Lab%20B",
    ]
    assert "000731" not in result.output

    info.raw.tokens = {0: token("Lab A", "000731"), 7: token("Lab A", "000732")}
    result = info.run("--show-uri")
    assert [uri for _, uri in blocks(result.output)] == [
        "pkcs11:token=Lab%20A;serial=000731",
        "pkcs11:token=Lab%20A;serial=000732",
    ]
    assert "000731" not in repr(info.progress), "serials must stay out of partial output"


def test_transient_slot_id_uri_is_marked(info: Any) -> None:
    info.raw.tokens = {0: token("Lab A", "000731"), 71: token("Lab A", "000731")}
    result = info.run("--show-uri")
    assert [uri for _, uri in blocks(result.output)] == ["pkcs11:slot-id=0", "pkcs11:slot-id=71"]
    assert "transient" in result.output


def test_interrupted_output_carries_no_uri(info: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupted(fn: Any, *args: Any, **_more: Any) -> Any:
        fn(*args)
        stream = info_cmd._InfoStream()
        for event in info.progress:
            stream.observe(*event)
        raise info_cmd.InfoQueryCrashError(9, stream.snapshot())

    monkeypatch.setattr(info_cmd, "_run_isolated", interrupted)
    result = info.run("--show-uri")
    assert result.exit_code == 3
    assert "pkcs11:" not in result.output and "000A" not in result.output
