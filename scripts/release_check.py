"""Release-state checks: the one place that knows what a correct version looks like.

Called two ways:

* ``tests/test_release_hygiene.py`` runs :func:`verify` with ``requested=None`` on every push,
  allowing development ahead of the latest public release.
* The manual publishing workflows run this module as a script with ``--version X.Y.Z``
  before they upload artifacts, tag a release, or create a GitHub Release.

Standard library only, deliberately: the workflow runs this with the runner's ``python3``
before any ``uv sync``, so a third-party import would break the release.
"""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

NUMBER = r"(?:0|[1-9][0-9]*)"
VERSION_RE = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}")
DEV_VERSION_RE = re.compile(rf"{VERSION_RE.pattern}\.dev{NUMBER}")
DETAIL_LINK_RE = re.compile(r"\]\((docs/releases/[^)]+)\)")
RELEASE_URL = "https://github.com/mingulov/pkcs11-check/blob/v"
CHANGELOG_HEADING_RE = re.compile(r"^## \[(?P<version>[^\]]+)\] - (?P<date>\S+)\s*$")


@dataclass(frozen=True)
class Problem:
    """One reason the repository is not in a releasable state."""

    location: str
    message: str

    def __str__(self) -> str:
        return f"{self.location}: {self.message}"


def read_package_version(repo_root: Path) -> str | None:
    """Return ``__version__`` from the package ``__init__``, or None if absent.

    Parsed with ``ast`` rather than imported: the workflow runs this before the package is
    necessarily installed, and importing would drag in the whole module tree.
    """
    init_path = repo_root / "src" / "pkcs11_check" / "__init__.py"
    tree = ast.parse(init_path.read_text(encoding="utf-8"), filename=str(init_path))
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if (
                isinstance(target, ast.Name)
                and target.id == "__version__"
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                return node.value.value
    return None


def _sections(repo_root: Path) -> list[tuple[str, str]]:
    """Split at every level-two heading so validation and publication agree."""
    text = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
    sections = []
    for section in re.split(r"^(?= {0,3}##[ \t])", text, flags=re.MULTILINE)[1:]:
        header, _, body = section.partition("\n")
        sections.append((header, body.strip()))
    return sections


def extract_notes(repo_root: Path, version: str) -> str:
    """Render one section for GitHub Releases, with links pinned to its release tag."""
    for header, body in _sections(repo_root):
        match = CHANGELOG_HEADING_RE.fullmatch(header)
        if match and match["version"] == version:
            return DETAIL_LINK_RE.sub(rf"]({RELEASE_URL}{version}/\1)", body) + "\n"
    raise LookupError(f"CHANGELOG.md has no '## [{version}] - DATE' section")


def _version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _check_pyproject_is_dynamic(repo_root: Path) -> list[Problem]:
    """The version must come from the package, never be duplicated in pyproject."""
    with (repo_root / "pyproject.toml").open("rb") as handle:
        config = tomllib.load(handle)
    project = config.get("project", {})
    problems: list[Problem] = []
    if "version" in project:
        problems.append(
            Problem(
                "pyproject.toml",
                "[project].version is set; the version must come only from "
                "src/pkcs11_check/__init__.py via [tool.hatch.version]",
            )
        )
    if "version" not in project.get("dynamic", []):
        problems.append(Problem("pyproject.toml", '[project].dynamic must contain "version"'))
    return problems


def _check_summary(repo_root: Path, version: str, body: str) -> list[Problem]:
    """A small release can stand alone. A detailed one needs a working, final page."""
    problems: list[Problem] = []
    relative = f"docs/releases/{version}.md"
    page = repo_root / relative
    visible = re.sub(r"<!--.*?-->", "", body, flags=re.DOTALL)
    links = DETAIL_LINK_RE.findall(visible)
    summary = re.sub(r"\[[^\]]*\]\([^)]+\)", "", visible)
    if not re.search(r"\w", summary):
        problems.append(Problem("CHANGELOG.md", f"empty summary for {version}"))
    if links or page.is_file():
        if links != [relative] or not page.is_file():
            problems.append(
                Problem("CHANGELOG.md", f"{version} needs one working link to {relative}")
            )
        else:
            title, _, details = page.read_text(encoding="utf-8").partition("\n")
            if title != f"# pkcs11-check {version}" or not details.strip():
                problems.append(Problem(relative, f"expected final notes for {version}"))
    return problems


def _check_changelog(repo_root: Path, version: str, *, publishing: bool) -> list[Problem]:
    problems: list[Problem] = []
    previous = None
    top = None
    for header, body in _sections(repo_root):
        match = CHANGELOG_HEADING_RE.fullmatch(header)
        if not match:
            problems.append(Problem("CHANGELOG.md", f"heading {header!r} is malformed"))
            continue
        entry, date = match["version"], match["date"]
        if not VERSION_RE.fullmatch(entry):
            problems.append(Problem("CHANGELOG.md", f"entry {entry!r} is not a numeric version"))
            continue
        if top is None:
            top = entry
        problems.extend(_check_summary(repo_root, entry, body))
        try:
            if dt.date.fromisoformat(date).isoformat() != date:
                raise ValueError
        except ValueError:
            problems.append(Problem("CHANGELOG.md", f"entry date {date!r} is not an ISO date"))
        if previous is not None and _version_tuple(previous) <= _version_tuple(entry):
            problems.append(
                Problem(
                    "CHANGELOG.md",
                    f"version {previous} is not greater than the previous entry {entry}",
                )
            )
        previous = entry

    if top is None:
        return [*problems, Problem("CHANGELOG.md", "no '## [X.Y.Z] - DATE' heading found")]
    base = version.partition(".dev")[0]
    if top != version and (publishing or _version_tuple(base) <= _version_tuple(top)):
        problems.append(
            Problem("CHANGELOG.md", f"first entry is {top!r} but the package declares {version!r}")
        )
    return problems


def verify(repo_root: Path, requested: str | None = None) -> list[Problem]:
    """Return every reason the repository is not releasable, empty list when it is.

    With ``requested=None`` this checks self-consistency only, which is what the per-push
    meta-test needs. With a version string it also checks the repository declares that version.
    """
    package_version = read_package_version(repo_root)
    if package_version is None:
        return [Problem("src/pkcs11_check/__init__.py", "no __version__ assignment found")]
    if not VERSION_RE.fullmatch(package_version) and not (
        requested is None and DEV_VERSION_RE.fullmatch(package_version)
    ):
        return [
            Problem(
                "src/pkcs11_check/__init__.py",
                f"__version__ {package_version!r} is not X.Y.Z"
                + (" or X.Y.Z.devN" if requested is None else ""),
            )
        ]

    problems = _check_pyproject_is_dynamic(repo_root)
    problems.extend(_check_changelog(repo_root, package_version, publishing=requested is not None))

    if requested is not None:
        normalized = requested[1:] if requested.startswith("v") else requested
        if normalized != package_version:
            problems.append(
                Problem(
                    "input",
                    f"requested version {requested!r} but the package declares {package_version!r}",
                )
            )
    return problems


def main(argv: list[str] | None = None) -> int:
    """Verify the release state, optionally writing the release notes. 0 = OK, 1 = problems."""
    parser = argparse.ArgumentParser(description="Check the repository is releasable.")
    parser.add_argument("--version", help="version being released, e.g. 0.1.9 or v0.1.9")
    parser.add_argument("--notes-out", type=Path, help="write the CHANGELOG section to this path")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="repository root (defaults to the parent of scripts/)",
    )
    args = parser.parse_args(argv)

    if args.notes_out is not None and args.version is None:
        print("::error::--notes-out requires --version", file=sys.stderr)
        return 1

    problems = verify(args.repo_root, args.version)
    for problem in problems:
        print(f"::error::{problem}", file=sys.stderr)
    if problems:
        return 1

    if args.version is not None:
        version = args.version[1:] if args.version.startswith("v") else args.version
        notes = extract_notes(args.repo_root, version)
        if len(notes.split()) > 250:
            print(f"::warning::{version} exceeds 250 words. Consider a separate notes page.")
        if args.notes_out is not None:
            args.notes_out.write_text(notes, encoding="utf-8")

    print(f"release check OK: {read_package_version(args.repo_root)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
