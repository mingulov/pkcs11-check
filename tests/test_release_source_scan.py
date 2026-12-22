"""Release source checks retain line-level evidence, not syntax trees."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests import test_release_hygiene as hygiene

# These inputs are parsed, never executed.
_SOURCE = """\
try:
    pass
except Exception:
    pass
except ValueError:
    pass
subprocess.run([], shell=True)
subprocess.call([], shell=False)
subprocess.Popen([], shell=1)
hashlib.sha1()
hashlib.sha1(usedforsecurity=False)
hashlib.sha1(usedforsecurity=0)
"""


def test_scan_keeps_typed_literals_and_line_order() -> None:
    assert hygiene._scan_source(_SOURCE) == {
        "swallowed": [3],
        "shell": [7],
        "sha1": [10, 12],
    }


def test_reuse_findings_only_while_source_matches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    one = tmp_path / "first.py"
    two = tmp_path / "second.py"
    for source in (one, two):
        source.write_text(_SOURCE, encoding="utf-8")
    monkeypatch.setattr(hygiene, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(hygiene, "SOURCE_DIRS", [tmp_path])
    scan = hygiene._scan_source
    calls = []

    def record(text: str) -> dict[str, list[int]]:
        calls.append(text)
        return scan(text)

    monkeypatch.setattr(hygiene, "_scan_source", record)
    cache: dict[bytes, dict[str, list[int]]] = {}
    assert hygiene._offenders(cache, "swallowed") == ["first.py:3", "second.py:3"]
    assert hygiene._offenders(cache, "shell") == ["first.py:7", "second.py:7"]
    assert hygiene._offenders(cache, "sha1") == [
        "first.py:10",
        "first.py:12",
        "second.py:10",
        "second.py:12",
    ]
    assert calls == [_SOURCE]

    # Same-length source edit, a removed path and a newly added copy.
    changed = _SOURCE.replace("shell=True", "shell=None")
    assert len(changed) == len(_SOURCE)
    one.write_text(changed, encoding="utf-8")
    two.rename(tmp_path / "third.py")
    assert hygiene._offenders(cache, "shell") == ["third.py:7"]
    assert calls == [_SOURCE, changed]


_RULES = ("swallowed", "shell", "sha1")


def _use_tree(monkeypatch: pytest.MonkeyPatch, root: Path, *names: str) -> None:
    monkeypatch.setattr(hygiene, "REPO_ROOT", root)
    monkeypatch.setattr(hygiene, "SOURCE_DIRS", [root / name for name in names])


def test_findings_keep_path_order_walk_order_and_multiplicity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src"
    tests = tmp_path / "tests"
    src.mkdir()
    tests.mkdir()
    _use_tree(monkeypatch, tmp_path, "src", "tests")
    # CRLF endings and a non-ASCII comment do not move line numbers.
    (src / "z.py").write_bytes(
        (
            "# caf\u00e9\r\n"
            "try:\r\n"
            "    try: run()\r\n"
            "    except Exception: pass\r\n"
            "except Exception: pass\r\n"
            "subprocess.run(shell=True, shell=True)\r\n"
            "subprocess.run(shell=1)\r\n"
            "hashlib.sha1(usedforsecurity=0)\r\n"
            "hashlib.sha1(usedforsecurity=False)\r\n"
        ).encode()
    )
    (src / "a.py").write_bytes(b"subprocess.call(shell=True)")
    (tests / "a.py").write_bytes(b"subprocess.run(shell=True)\n")

    cache: dict[bytes, dict[str, list[int]]] = {}
    z = Path("src", "z.py")
    # ast.walk is breadth first: the outer handler is reported before the inner one.
    assert hygiene._offenders(cache, "swallowed") == [f"{z}:5", f"{z}:4"]
    assert hygiene._offenders(cache, "shell") == [
        f"{Path('src', 'a.py')}:1",
        f"{z}:6",
        f"{z}:6",
        f"{Path('tests', 'a.py')}:1",
    ]
    assert hygiene._offenders(cache, "sha1") == [f"{z}:8"]


def test_edits_and_new_files_are_seen_after_the_first_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tree(monkeypatch, tmp_path, ".")
    one = tmp_path / "one.py"
    one.write_bytes(b"value = 1\n")
    cache: dict[bytes, dict[str, list[int]]] = {}
    assert hygiene._offenders(cache, "swallowed") == []

    (tmp_path / "added.py").write_bytes(b"subprocess.run([], shell=True)\n")
    assert hygiene._offenders(cache, "shell") == ["added.py:1"]

    one.write_bytes(b"hashlib.sha1()\n")
    assert hygiene._offenders(cache, "sha1") == ["one.py:1"]

    (tmp_path / "added.py").unlink()
    assert hygiene._offenders(cache, "shell") == []


@pytest.mark.parametrize(
    ("content", "error"),
    [
        pytest.param(b"def broken(:\n", SyntaxError, id="syntax"),
        pytest.param(b"# \xff\n", UnicodeDecodeError, id="encoding"),
        pytest.param(None, OSError, id="unreadable"),
    ],
)
def test_read_and_parse_failures_reach_every_rule_and_are_not_reused(
    content: bytes | None,
    error: type[Exception],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_tree(monkeypatch, tmp_path, ".")
    source = tmp_path / "broken.py"
    if content is None:
        source.mkdir()  # listed by rglob, but reading a directory fails
    else:
        source.write_bytes(content)
    cache: dict[bytes, dict[str, list[int]]] = {}
    for rule in _RULES:
        with pytest.raises(error):
            hygiene._offenders(cache, rule)
    assert cache == {}

    if content is None:
        source.rmdir()
    source.write_bytes(b"subprocess.run([], shell=True)\n")
    assert hygiene._offenders(cache, "shell") == ["broken.py:1"]
