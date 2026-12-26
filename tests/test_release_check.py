"""Unit tests for the release-state checks, over synthetic repositories."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.release_check import extract_notes, main, verify

CLEAN_CHANGELOG = """# Changelog

## [0.1.9] - 2026-08-01

New things.

### Added

- A thing.

## [0.1.8] - 2026-07-30

Old things.
"""

CLEAN_PYPROJECT = """[project]
name = "pkcs11-check"
dynamic = ["version"]
"""


def _make_repo(
    tmp_path: Path,
    *,
    version: str = "0.1.9",
    changelog: str = CLEAN_CHANGELOG,
    pyproject: str = CLEAN_PYPROJECT,
) -> Path:
    package = tmp_path / "src" / "pkcs11_check"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(
        f'"""pkcs11-check."""\n\n__version__ = "{version}"\n', encoding="utf-8"
    )
    (tmp_path / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    (tmp_path / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    return tmp_path


def test_clean_repo_reports_no_problems(tmp_path: Path) -> None:
    assert verify(_make_repo(tmp_path), "0.1.9") == []


def test_requested_version_accepts_a_leading_v(tmp_path: Path) -> None:
    assert verify(_make_repo(tmp_path), "v0.1.9") == []


def test_requested_version_mismatch_is_reported(tmp_path: Path) -> None:
    problems = verify(_make_repo(tmp_path), "0.2.0")
    assert [problem.location for problem in problems] == ["input"]
    assert "0.2.0" in problems[0].message


def test_self_consistency_check_needs_no_requested_version(tmp_path: Path) -> None:
    assert verify(_make_repo(tmp_path), None) == []


def test_static_project_version_is_reported(tmp_path: Path) -> None:
    pyproject = '[project]\nname = "pkcs11-check"\nversion = "0.1.9"\ndynamic = ["version"]\n'
    problems = verify(_make_repo(tmp_path, pyproject=pyproject), "0.1.9")
    assert any("[project].version is set" in problem.message for problem in problems)


def test_missing_dynamic_version_is_reported(tmp_path: Path) -> None:
    pyproject = '[project]\nname = "pkcs11-check"\n'
    problems = verify(_make_repo(tmp_path, pyproject=pyproject), "0.1.9")
    assert any("dynamic" in problem.message for problem in problems)


def test_changelog_top_entry_must_match_the_package(tmp_path: Path) -> None:
    changelog = "# Changelog\n\n## [0.1.8] - 2026-07-30\n\nOld.\n"
    problems = verify(_make_repo(tmp_path, changelog=changelog), "0.1.9")
    assert any(problem.location == "CHANGELOG.md" for problem in problems)


def test_changelog_date_must_be_iso(tmp_path: Path) -> None:
    changelog = "# Changelog\n\n## [0.1.9] - 01/08/2026\n\nNew.\n"
    problems = verify(_make_repo(tmp_path, changelog=changelog), "0.1.9")
    assert any("ISO date" in problem.message for problem in problems)


def test_version_must_exceed_the_previous_entry(tmp_path: Path) -> None:
    changelog = (
        "# Changelog\n\n## [0.1.7] - 2026-08-01\n\nNew.\n\n## [0.1.8] - 2026-07-30\n\nOld.\n"
    )
    problems = verify(_make_repo(tmp_path, version="0.1.7", changelog=changelog), "0.1.7")
    assert any("not greater than" in problem.message for problem in problems)


def test_non_numeric_package_version_is_reported(tmp_path: Path) -> None:
    problems = verify(_make_repo(tmp_path, version="0.1.9rc1"), "0.1.9rc1")
    assert any("is not X.Y.Z" in problem.message for problem in problems)


def test_missing_changelog_heading_is_reported(tmp_path: Path) -> None:
    problems = verify(_make_repo(tmp_path, changelog="# Changelog\n\nNothing here.\n"), "0.1.9")
    assert any("no '## [X.Y.Z] - DATE' heading" in problem.message for problem in problems)


def test_dateless_heading_is_reported(tmp_path: Path) -> None:
    changelog = "# Changelog\n\n## [Unreleased]\n\nUpcoming.\n\n## [0.1.9] - 2026-08-01\n\nNew.\n"
    problems = verify(_make_repo(tmp_path, changelog=changelog), "0.1.9")
    assert any("[Unreleased]" in problem.message for problem in problems)


def test_non_numeric_top_version_is_blamed_not_the_previous_entry(tmp_path: Path) -> None:
    changelog = (
        "# Changelog\n\n## [Unreleased] - 2026-08-01\n\nUpcoming.\n\n"
        "## [0.1.8] - 2026-07-30\n\nOld.\n"
    )
    problems = verify(_make_repo(tmp_path, version="0.1.9", changelog=changelog), "0.1.9")
    assert any(
        "entry 'Unreleased' is not a numeric version" in problem.message for problem in problems
    )
    assert not any("previous entry" in problem.message for problem in problems)


def test_extract_notes_returns_the_section_body(tmp_path: Path) -> None:
    notes = extract_notes(_make_repo(tmp_path), "0.1.9")
    assert notes.startswith("New things.")
    assert "- A thing." in notes


def test_extract_notes_stops_at_the_next_heading(tmp_path: Path) -> None:
    notes = extract_notes(_make_repo(tmp_path), "0.1.9")
    assert "Old things." not in notes
    assert "## [0.1.8]" not in notes


def test_extract_notes_reads_an_older_section_too(tmp_path: Path) -> None:
    assert extract_notes(_make_repo(tmp_path), "0.1.8").strip() == "Old things."


def test_extract_notes_raises_when_the_section_is_absent(tmp_path: Path) -> None:
    with pytest.raises(LookupError, match=r"0\.2\.0"):
        extract_notes(_make_repo(tmp_path), "0.2.0")


def test_cli_exits_zero_on_a_clean_repo(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    assert main(["--repo-root", str(repo), "--version", "0.1.9"]) == 0


def test_cli_exits_nonzero_on_a_mismatch(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    assert main(["--repo-root", str(repo), "--version", "0.2.0"]) == 1


def test_cli_writes_the_notes_file(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    notes = tmp_path / "notes.md"
    assert main(["--repo-root", str(repo), "--version", "v0.1.9", "--notes-out", str(notes)]) == 0
    assert "A thing." in notes.read_text(encoding="utf-8")


def test_cli_rejects_notes_without_a_version(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    notes = tmp_path / "notes.md"
    assert main(["--repo-root", str(repo), "--notes-out", str(notes)]) == 1
    assert not notes.exists()


@pytest.mark.parametrize("version", ["0.4.1", "0.4.2", "0.5.0.dev0", "0.5.0.dev21"])
def test_working_versions_need_no_public_entry(tmp_path: Path, version: str) -> None:
    repo = _make_repo(tmp_path, version=version)
    assert verify(repo) == []
    assert verify(repo, version)
    assert verify(repo, "0.1.9")
    notes = tmp_path / "out.md"
    assert main(["--repo-root", str(repo), "--version", version, "--notes-out", str(notes)]) == 1
    assert not notes.exists()


@pytest.mark.parametrize("version", ["0.1.8", "0.1.9.dev1", "0.2.0.dev", "0.2.0.dev01", "0.2.0rc1"])
def test_reject_stale_or_invalid_working_versions(tmp_path: Path, version: str) -> None:
    assert verify(_make_repo(tmp_path, version=version))


@pytest.mark.parametrize("version", ["0.2.0.dev1", "0.2.0rc1"])
def test_prerelease_cannot_be_a_public_entry(tmp_path: Path, version: str) -> None:
    repo = _make_repo(tmp_path, version=version, changelog=f"## [{version}] - 2026-01-01\n\nHi.")
    assert verify(repo)
    assert verify(repo, version)


def test_release_requires_a_nonempty_summary(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, changelog="## [0.1.9] - 2026-01-01\n")
    assert verify(repo, "0.1.9")


def test_detail_page_must_match_the_release_and_be_final(tmp_path: Path) -> None:
    link = "[Full notes](docs/releases/0.1.9.md)"
    repo = _make_repo(tmp_path, changelog=CLEAN_CHANGELOG.replace("New things.", f"New.\n\n{link}"))
    assert verify(repo, "0.1.9")
    page = repo / "docs/releases/0.1.9.md"
    page.parent.mkdir(parents=True)
    for title in ("0.1.9 (draft)", "0.1.8"):
        page.write_text(f"# pkcs11-check {title}\n\nDetails.", encoding="utf-8")
        assert verify(repo, "0.1.9")
    page.write_text("# pkcs11-check 0.1.9\n\nDetails.", encoding="utf-8")
    assert verify(repo, "0.1.9") == []
    assert "blob/v0.1.9/docs/releases/0.1.9.md" in extract_notes(repo, "0.1.9")
    (repo / "CHANGELOG.md").write_text(CLEAN_CHANGELOG, encoding="utf-8")
    assert verify(repo, "0.1.9")


def test_wrong_details_link_and_invalid_history_cannot_ship(tmp_path: Path) -> None:
    for old, new in [
        ("Old things.", "[Details](docs/releases/0.1.9.md)"),
        ("0.1.8", "0.1.9"),
        ("2026-07-30", "2026-02-30"),
        ("New things.", "## Extra heading"),
    ]:
        root = tmp_path / old
        assert verify(_make_repo(root, changelog=CLEAN_CHANGELOG.replace(old, new)), "0.1.9")


def test_long_release_notes_warn_without_failing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_repo(tmp_path, changelog=CLEAN_CHANGELOG.replace("New things.", "word " * 251))
    assert main(["--repo-root", str(repo), "--version", "0.1.9"]) == 0
    assert "::warning::" in capsys.readouterr().out


@pytest.mark.parametrize("heading", [" ## [Unreleased]", "##\t[Unreleased]", "   ## Draft"])
def test_other_level_two_headings_never_leak_into_a_release(tmp_path: Path, heading: str) -> None:
    changelog = CLEAN_CHANGELOG.replace("New things.", f"New.\n\n{heading}\n\nNot ready.")
    assert verify(_make_repo(tmp_path, changelog=changelog), "0.1.9")


@pytest.mark.parametrize("summary", ["<!-- TODO -->", "- [Details](docs/releases/0.1.9.md)"])
def test_a_comment_or_a_link_is_not_a_summary(tmp_path: Path, summary: str) -> None:
    changelog = f"## [0.1.9] - 2026-08-01\n\n{summary}\n"
    repo = _make_repo(tmp_path, changelog=changelog)
    page = repo / "docs/releases/0.1.9.md"
    page.parent.mkdir(parents=True)
    page.write_text("# pkcs11-check 0.1.9\n\nDetails.", encoding="utf-8")
    assert any("empty summary" in problem.message for problem in verify(repo, "0.1.9"))
