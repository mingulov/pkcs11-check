"""``list-tests --preview-effects``: what the selected tests may do to a token.

The statements in ``testcases/data/effects.toml`` come from a person. These tests keep them
complete for the reviewed families, and keep everything else visible as unknown.
"""

from __future__ import annotations

import importlib
import inspect
import json
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import list_tests_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.effects import (
    METADATA,
    NO_ENTRY,
    NONE_FOUND,
    NOT_SHIPPED,
    UNKNOWN,
    CaseEffects,
    EffectsError,
    parse_effects,
    preview_effects,
    shipped_effects,
)
from pkcs11_check.core.moved_tests import MovedTests, parse_moved_tests, shipped_moved_tests
from pkcs11_check.core.nodeids import test_level as without_parameters
from pkcs11_check.core.nodeids import testcases_tail as tail_of
from pkcs11_check.core.test_selection import get_testcases_root
from tests._plain_cli_runner import PlainCliRunner

_ROOT = get_testcases_root()
_DIGEST = "testcases/test_digest.py::TestDigestProperties::test_sha256_deterministic"
_DIGEST_KEY = "testcases/test_digest.py::TestDigestKey::test_digest_key_256bit"
_TOKEN_COPY = "testcases/test_access_control.py::TestCopyObject::test_copy_token_object_stays_token"
_ENCRYPTION = "testcases/test_async_sessions.py::TestResults::test_encryption"
_OTHER = "testcases/test_access_control.py::TestCopyableAttribute::test_default_key_copyable_flag"


def _pair(nodeid: str) -> tuple[str, str]:
    return f"src/pkcs11_check/{nodeid}", str(_ROOT.parent / nodeid.partition("::")[0])


def _one(nodeid: str, moved: MovedTests | None = None) -> CaseEffects:
    metadata = shipped_effects() if moved is None else parse_effects(_data(), moved)
    (case,) = preview_effects([_pair(nodeid)], metadata, _ROOT)
    return case


def _data() -> dict[str, Any]:
    return tomllib.loads(METADATA.read_text(encoding="utf-8"))


def _kinds(case: CaseEffects) -> dict[str, str | None]:
    return {effect.kind: effect.when for effect in case.effects}


@pytest.fixture(scope="module")
def pairs() -> list[tuple[str, str]]:
    """What pytest collects from the files of the reviewed families."""
    scopes = [scope for each in shipped_effects().families.values() for scope in each]
    files = sorted({scope.partition("::")[0].removeprefix("testcases/") for scope in scopes})
    return list_tests_cmd._selected_pairs(
        [str(_ROOT / file) for file in files],
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
        include_disabled=True,
    )


def test_every_test_of_a_reviewed_family_has_an_entry(pairs: list[tuple[str, str]]) -> None:
    metadata = shipped_effects()
    collected = {without_parameters(tail_of(shown)) for shown, _file in pairs}
    reviewed = {each for each in collected if metadata.family_of(each) is not None}
    assert reviewed - set(metadata.tests) == set(), "review these tests, see effects.toml"
    assert set(metadata.tests) - reviewed == set(), "these entries name no test"
    for scopes in metadata.families.values():
        for scope in scopes:
            assert any(each.startswith(f"{scope}::") for each in reviewed), scope


def test_the_entries_name_the_session_fixture_of_the_test() -> None:
    for nodeid, entry in shipped_effects().tests.items():
        file, family, method = nodeid.split("::")
        dotted = file.removesuffix(".py").replace("/", ".")
        module = importlib.import_module(f"pkcs11_check.{dotted}")
        wanted = inspect.signature(getattr(getattr(module, family), method)).parameters
        own = "p11_raw_session" in wanted
        assert own == (entry.fixture == "p11_raw_session"), nodeid


def test_a_persistent_object_without_the_destructive_marker_is_shown() -> None:
    assert _kinds(_one(_TOKEN_COPY)) == {"token-write": None, "session-object": None}
    source = inspect.getsource(
        importlib.import_module("pkcs11_check.testcases.test_access_control")
    )
    assert "destructive" not in source


def test_a_pure_digest_has_no_effect_but_that_of_its_fixture() -> None:
    case = _one(_DIGEST)
    assert _kinds(case) == {NONE_FOUND: None}
    assert case.reviewed is not None and case.reviewed.fixture == "p11_raw_session"
    (login,) = shipped_effects().fixtures["p11_raw_session"]
    assert (login.kind, login.when) == ("token-wide", "a PIN is configured")


def test_a_write_on_a_fallback_way_is_conditional() -> None:
    found = _kinds(_one(_ENCRYPTION))
    assert found["session-object"] is None
    assert "refuses to import" in (found["token-write"] or "")


def test_a_token_with_one_session() -> None:
    def text(nodeid: str) -> str:
        (found,) = [each for each in _one(nodeid).effects if each.kind == "extra-sessions"]
        return found.text()

    visibility = "testcases/test_access_levels.py::TestAccessLevelMatrix"
    assert text(_ENCRYPTION).endswith("not carried out if the token allows fewer than 2")
    alone = text(f"{visibility}::test_token_public_object_visible_in_public")
    assert alone.endswith("the test closes its own first")
    assert "extra-sessions" not in _kinds(_one(_TOKEN_COPY))


def test_what_nobody_reviewed_is_unknown(tmp_path: Path) -> None:
    assert _kinds(_one(_OTHER)) == {UNKNOWN: None}
    new = _one("testcases/test_digest.py::TestDigestKey::test_new[a]")
    assert (new.family, [each.why for each in new.effects]) == ("digest", [NO_ENTRY])
    # A file of the user with the name of a reviewed one.
    own = tmp_path / "testcases" / "test_digest.py"
    pair = f"testcases/test_digest.py::{_DIGEST.partition('::')[2]}", str(own)
    (case,) = preview_effects([pair], shipped_effects(), _ROOT)
    assert [(each.kind, each.why) for each in case.effects] == [(UNKNOWN, NOT_SHIPPED)]


def test_an_entry_follows_a_reviewed_move() -> None:
    record = {
        "type": "move",
        "old": "testcases/test_digest.py::",
        "new": ["testcases/digest/test_digest.py::"],
        "release": "x",
        "reason": "synthetic",
        "reassess": False,
    }
    moved = parse_moved_tests({"schema": 1, "records": [record]})
    new = _DIGEST_KEY.replace("testcases/", "testcases/digest/")
    assert _kinds(_one(new, moved)) == _kinds(_one(_DIGEST_KEY))
    assert _one(new, moved).family == "digest"


def _set(*path: Any, to: Any) -> Callable[[dict[str, Any]], None]:
    def change(data: dict[str, Any]) -> None:
        place: Any = data
        for step in path[:-1]:
            place = place[step]
        place[path[-1]] = to

    return change


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (_set("version", to=2), "version 2, this program reads 1"),
        (_set("version", to=True), "no version"),
        (_set("tests", to=[]), "unknown key 'tests'"),
        (_set("test", 0, "fixture", to="other"), "no fixture 'other'"),
        (_set("test", 0, "sessions", to={"most": 1, "needed": 2}), "1 <= needed <= most"),
        (_set("test", 0, "effects", to=[{"kind": "none", "why": "x"}]), "unknown kind 'none'"),
        (_set("test", 0, "effects", to=[{"kind": "token-write"}]), "'why' is missing"),
        (_set("test", 0, "ids", to=[_DIGEST, _DIGEST]), "two entries"),
        (_set("test", 0, "ids", to=[_OTHER]), "in no family"),
    ],
)
def test_a_damaged_file_is_refused(change: Callable[[dict[str, Any]], None], message: str) -> None:
    data = _data()
    change(data)
    with pytest.raises(EffectsError, match=message.replace("<", ".")):
        parse_effects(data, shipped_moved_tests())


def _run(args: list[str]) -> Any:
    return PlainCliRunner().invoke(app, ["list-tests", *args])


def test_the_preview_has_the_selection_of_the_listing(
    pairs: list[tuple[str, str]], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The same targets, filters and disabled entries, also with old paths, and no module."""
    asked: list[Any] = []

    def collect(targets: list[str], args: list[str], **_kw: Any) -> list[tuple[str, str]]:
        asked.append((targets, args))
        return pairs

    disabled = tmp_path / "disabled.txt"
    old = "testcases/test_sha3.py::TestSHA3Digest::test_sha3_abc[SHA3_256]"
    disabled.write_text(f"{_DIGEST}\n{old}\n", encoding="utf-8")
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(disabled))
    monkeypatch.setattr(list_tests_cmd, "collect_pytest_nodeids_with_files", collect)
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.chdir(empty)

    args = [str(_ROOT / "test_sha3.py"), "--match", "digest or copy", "--skip-slow"]
    listing = _run(args)
    preview = _run([*args, "--preview-effects", "--output", "json"])
    assert (listing.exit_code, preview.exit_code) == (0, 0), preview.output
    data = json.loads(preview.stdout)
    ids = [case["id"] for case in data["cases"]]
    assert ids == listing.stdout.splitlines()
    assert data["selected"] == len(ids) == len(pairs) - 2
    assert asked[0] == asked[1]
    assert [Path(each) for each in asked[0][0]] == [_ROOT / "digest" / "test_sha3.py"]
    assert "--p11-module" not in asked[0][1]
    assert data["basis"]["selection"] == "static"
    assert list(empty.iterdir()) == []

    with_disabled = _run([*args, "--preview-effects", "--include-disabled", "--output", "json"])
    assert json.loads(with_disabled.stdout)["selected"] == len(pairs)


def test_the_output(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    chosen = [_pair(each) for each in (_DIGEST, _DIGEST_KEY, _TOKEN_COPY, _OTHER)]
    monkeypatch.setattr(
        list_tests_cmd, "collect_pytest_nodeids_with_files", lambda *_a, **_kw: chosen
    )
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(tmp_path))
    shown = _run(["--preview-effects"])
    lines = shown.stdout.splitlines()
    assert lines[0] == (
        "Effects of 4 selected tests, from reviewed statements (no module was loaded)"
    )
    totals = [" ".join(line.split()) for line in lines[2:8]]
    assert totals == [
        "may write to the token 2 (1 only under a condition)",
        "create session objects 2",
        "want more than one session at once 0",
        "change something for the whole token or application 0",
        "reviewed, none of these effects found 1",
        "unknown, not reviewed 1",
    ]
    assert f"    src/pkcs11_check/{_TOKEN_COPY}" in lines
    assert "    src/pkcs11_check/testcases/test_access_control.py: 1" in lines
    assert "read-only" not in shown.stdout and "harmless" not in shown.stdout

    module = tmp_path / "module.so"
    data = json.loads(
        _run(["--preview-effects", "--output", "json", "--module", str(module)]).stdout
    )
    assert data["version"] == 1
    assert (data["basis"]["selection"], data["basis"]["module"]) == ("module", str(module))
    assert (data["totals"]["token-write"], data["conditional"]["token-write"]) == (2, 1)
    assert data["totals"]["unknown"] == 1
    assert data["cases"][0]["sessions"] == {"most": 1, "needed": 1}


@pytest.mark.parametrize(
    "args", [["--output", "json"], ["--preview-effects", "--check-moves"]], ids=["output", "both"]
)
def test_options_that_do_not_fit_are_refused(args: list[str]) -> None:
    assert _run(args).exit_code == 2
