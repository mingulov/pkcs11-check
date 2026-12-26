"""The list of module pins that a person looks at before a release."""

from __future__ import annotations

import importlib.util
import re
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

_ROOT = Path(__file__).resolve().parents[1]


def _script() -> ModuleType:
    path = _ROOT / "scripts" / "check_module_versions.py"
    spec = importlib.util.spec_from_file_location("check_module_versions", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ref(name: str, commit: str = "a" * 40) -> str:
    return f"{commit}\trefs/tags/{name}\n"


def test_every_pin_is_found_in_the_files_that_hold_it() -> None:
    script = _script()
    for pin in script.PINS:
        text = (_ROOT / pin.file).read_text(encoding="utf-8")
        found = re.findall(pin.pattern, text, re.M)
        assert len(found) == 1, pin.module


def test_the_newest_release_is_chosen_by_number_not_by_spelling() -> None:
    script = _script()
    refs = _ref("v2.9.0") + _ref("v2.11.0") + _ref("v2.11.0^{}") + _ref("v3.0.0-rc1")
    assert script.newest_tag(refs, r"v(\d+(?:\.\d+)*)") == "2.11.0"
    refs = _ref("NSS_3_99_RTM") + _ref("NSS_3_135_RTM") + _ref("NSS_3_136_BETA1")
    assert script.newest_tag(refs, r"NSS_(\d+(?:_\d+)*)_RTM") == "3.135"
    assert script.newest_tag("", r"v(\d+)") is None


def test_a_pinned_commit_is_shown_as_its_release() -> None:
    script = _script()
    refs = _ref("v2.11.0", "1" * 40) + _ref("v2.11.0^{}", "2" * 40)
    assert script.release_of(refs, "2" * 40, r"v(\d+(?:\.\d+)*)") == "2.11.0"
    assert script.release_of(refs, "3" * 40, r"v(\d+(?:\.\d+)*)") is None


def test_a_trailing_zero_does_not_make_a_version_older() -> None:
    script = _script()
    assert script.same_version("3.135.0", "3.135")
    assert not script.same_version("3.135.1", "3.135")
    assert not script.same_version("3.13", "3.135")


def test_a_server_that_cannot_be_reached_fails_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    script = _script()

    def offline(*_args: object, **_kwargs: object) -> None:
        raise subprocess.CalledProcessError(128, "git")

    monkeypatch.setattr(script.subprocess, "run", offline)
    assert script.main() == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == len(script.PINS) and all("unknown" in line for line in lines)
