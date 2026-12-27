"""A mistake in the choice of the tests is told before the module is loaded and the PIN sent."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

GOOD = "test_slot.py"


def _run(monkeypatch: pytest.MonkeyPatch, folder: Path, *args: str) -> tuple[int, str]:
    module = folder / "m.so"
    module.write_bytes(b"")
    monkeypatch.chdir(folder)

    def first_look(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("the module is loaded")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", first_look)
    result = PlainCliRunner().invoke(app, ["test", "--module", str(module), "--pin", "1", *args])
    return result.exit_code, result.output + repr(result.exception)


@pytest.mark.parametrize(
    ("args", "told"),
    [
        (("test_not_there.py",), "pytest target not found: test_not_there.py"),
        ((GOOD, "no/folder"), "pytest target not found: no/folder"),
        (("test_not_there.py::test_x",), "pytest target not found: test_not_there.py::test_x"),
        ((GOOD, "--match", "a and"), "--match cannot be read: a and: "),
        ((GOOD, "--category", "a or"), "--category cannot be read: a or: "),
        ((GOOD, "--marker", "(a"), "--marker cannot be read: (a: "),
        ((GOOD, "--policy-file", "bad.policy"), "invalid JSON in bad.policy"),
    ],
)
@pytest.mark.parametrize("isolation", ["auto", "none"])
def test_a_mistake_is_told_before_the_module_is_loaded(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    args: tuple[str, ...],
    told: str,
    isolation: str,
) -> None:
    (tmp_path / "bad.policy").write_text("{bad", encoding="utf-8")
    code, output = _run(monkeypatch, tmp_path, *args, "--isolation", isolation)
    if isolation == "none" and "--policy-file" in args:  # nothing reads it then
        assert "the module is loaded" in output
        return
    assert (code, "the module is loaded" in output) == (2, False), output
    assert told in output.replace("\n", " ")


@pytest.mark.parametrize(
    "args",
    [
        (),
        (GOOD,),
        (f"{GOOD}::test_whatever",),
        (GOOD, "--match", "a and not (b or c)", "--marker", "slow", "--skip-slow"),
        (GOOD, "--policy-file", "not-there-yet.policy"),
    ],
)
def test_a_right_choice_goes_on(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, args: tuple[str, ...]
) -> None:
    assert "the module is loaded" in _run(monkeypatch, tmp_path, *args)[1]
