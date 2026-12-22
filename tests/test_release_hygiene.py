"""Release-readiness hygiene checks for public artifacts and masking patterns."""

from __future__ import annotations

import ast
import re
import subprocess
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PUBLIC_DOCS = [
    REPO_ROOT / "README.md",
    REPO_ROOT / "CHANGELOG.md",
    *sorted((REPO_ROOT / "docs").rglob("*.md")),
]
SOURCE_DIRS = [REPO_ROOT / "src", REPO_ROOT / "tests"]
SOURCES_TOML = REPO_ROOT / "src/pkcs11_check/testcases/data/sources.toml"
THIRD_PARTY_LICENSES_MD = REPO_ROOT / "THIRD_PARTY_LICENSES.md"
PYPROJECT_TOML = REPO_ROOT / "pyproject.toml"


def _python_files() -> list[Path]:
    files: list[Path] = []
    for directory in SOURCE_DIRS:
        files.extend(sorted(directory.rglob("*.py")))
    return files


def test_public_docs_do_not_reference_workstation_paths_or_agent_plans() -> None:
    banned = ("/home/user", "/home/", "ScheduleWakeup", "/loop", "superpowers/")
    offenders: list[str] = []
    for path in PUBLIC_DOCS:
        text = path.read_text(encoding="utf-8")
        for token in banned:
            if token in text:
                offenders.append(f"{path.relative_to(REPO_ROOT)} contains {token!r}")
    assert offenders == []


@dataclass
class _RawHygieneResult:
    exception_pass: list[str] = field(default_factory=list)
    shell_true: list[str] = field(default_factory=list)
    sha1_context: list[str] = field(default_factory=list)


def _collect_raw_hygiene(tree: ast.Module, path: Path, result: _RawHygieneResult) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            if (
                isinstance(node.type, ast.Name)
                and node.type.id == "Exception"
                and len(node.body) == 1
                and isinstance(node.body[0], ast.Pass)
            ):
                result.exception_pass.append(f"{path}:{node.lineno}")
            continue
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        module_name = getattr(node.func.value, "id", None)
        if module_name == "subprocess" and node.func.attr in {
            "run",
            "Popen",
            "call",
            "check_call",
            "check_output",
        }:
            for keyword in node.keywords:
                if (
                    keyword.arg == "shell"
                    and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is True
                ):
                    result.shell_true.append(f"{path}:{node.lineno}")
        elif module_name == "hashlib" and node.func.attr == "sha1":
            has_context = any(
                keyword.arg == "usedforsecurity"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is False
                for keyword in node.keywords
            )
            if not has_context:
                result.sha1_context.append(f"{path}:{node.lineno}")


def _scan_raw_source_hygiene() -> _RawHygieneResult:
    result = _RawHygieneResult()
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        _collect_raw_hygiene(tree, path.relative_to(REPO_ROOT), result)
    return result


@pytest.fixture(scope="module")
def raw_hygiene() -> Callable[[], _RawHygieneResult]:
    # Only successful scans are cached, and only for this module invocation.
    # A bad source still fails each named test during its call, not its setup.
    return cache(_scan_raw_source_hygiene)


def test_no_exact_exception_pass_swallows(raw_hygiene: Callable[[], _RawHygieneResult]) -> None:
    offenders = raw_hygiene().exception_pass
    assert offenders == []


def test_source_subprocess_calls_do_not_use_shell_true(
    raw_hygiene: Callable[[], _RawHygieneResult],
) -> None:
    offenders = raw_hygiene().shell_true
    assert offenders == []


def test_sha1_calls_declare_non_security_use(raw_hygiene: Callable[[], _RawHygieneResult]) -> None:
    offenders = raw_hygiene().sha1_context
    assert offenders == []


def test_legacy_crypto_reference_calls_are_explicitly_annotated() -> None:
    offenders: list[str] = []
    for path in _python_files():
        source_lines = path.read_text(encoding="utf-8").splitlines()
        tree = ast.parse("\n".join(source_lines))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not isinstance(node.func, ast.Attribute):
                continue
            module_name = getattr(node.func.value, "id", None)
            if module_name == "hashes" and node.func.attr == "SHA1":
                expected = "# nosec B303"
            elif module_name == "modes" and node.func.attr == "ECB":
                expected = "# nosec B305"
            else:
                continue
            if expected not in source_lines[node.lineno - 1]:
                offenders.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno}")
    assert offenders == []


def test_raw_hygiene_scan_preserves_order_and_multiplicity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src"
    tests = tmp_path / "tests"
    src.mkdir()
    tests.mkdir()
    monkeypatch.setitem(globals(), "REPO_ROOT", tmp_path)
    monkeypatch.setitem(globals(), "SOURCE_DIRS", [src, tests])
    (src / "z.py").write_bytes(
        (
            "# café\r\n"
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

    result = _scan_raw_source_hygiene()
    z = src.relative_to(tmp_path) / "z.py"
    assert result.exception_pass == [f"{z}:5", f"{z}:4"]  # ast.walk is breadth first.
    assert result.shell_true == [
        f"{src.relative_to(tmp_path) / 'a.py'}:1",
        f"{z}:6",
        f"{z}:6",
        f"{tests.relative_to(tmp_path) / 'a.py'}:1",
    ]
    assert result.sha1_context == [f"{z}:8"]


def test_third_party_sources_carry_license_metadata() -> None:
    """Every source in sources.toml must declare `license` and `license_files`."""
    with open(SOURCES_TOML, "rb") as f:
        sources = tomllib.load(f)
    offenders: list[str] = []
    for name, entry in sources.items():
        license_id = entry.get("license")
        if not isinstance(license_id, str) or not license_id:
            offenders.append(f"{name}: missing or empty `license`")
        license_files = entry.get("license_files")
        if not isinstance(license_files, list):
            offenders.append(f"{name}: missing `license_files` list")
            continue
        for path in license_files:
            if not isinstance(path, str) or not path:
                offenders.append(f"{name}: invalid license_files entry {path!r}")
                continue
            if path.startswith("/") or ".." in path.split("/"):
                offenders.append(f"{name}: license_files path must be repo-relative, got {path!r}")
        repo = entry.get("repo")
        commit = entry.get("commit")
        if isinstance(repo, str) and isinstance(commit, str):
            for path in license_files:
                if not isinstance(path, str):
                    continue
                url = f"https://github.com/{repo}/blob/{commit}/{path}"
                parsed = urlsplit(url)
                if parsed.scheme != "https" or not parsed.netloc or not parsed.path:
                    offenders.append(f"{name}: constructed URL is malformed: {url}")
    assert offenders == []


_LICENSE_TOKEN_SPLIT = re.compile(r"\s+(?:AND|OR)\s+|\(|\)")
_HEADING_RE = re.compile(r"^#{2,4} ", flags=re.MULTILINE)
_SOURCE_HEADING_RE = re.compile(r"^### `([^`]+)`")


def _source_sections(text: str) -> dict[str, str]:
    """Map each `### `repo`` heading to its section body (heading included)."""
    bounds = [match.start() for match in _HEADING_RE.finditer(text)] + [len(text)]
    sections: dict[str, str] = {}
    for start, end in zip(bounds, bounds[1:]):
        block = text[start:end]
        match = _SOURCE_HEADING_RE.match(block)
        if match:
            sections[match.group(1)] = block
    return sections


def _license_sync_gaps(text: str, sources: dict[str, Any]) -> list[str]:
    """Structured sources.toml fields missing from THIRD_PARTY_LICENSES.md.

    Each source owns a `### `repo`` section; its license tokens and license
    files must appear inside that section, so a value pasted under the wrong
    source is still reported.
    """
    gaps: list[str] = []
    sections = _source_sections(text)
    for name, entry in sources.items():
        repo = entry.get("repo")
        if not isinstance(repo, str):
            continue
        section = sections.get(repo)
        if section is None:
            gaps.append(f"source `{name}` (repo {repo}) has no dedicated section")
            continue
        for token in _LICENSE_TOKEN_SPLIT.split(entry.get("license", "")):
            token = token.strip()
            if token and token not in section:
                gaps.append(f"source `{name}` license token {token} not in its section")
        for license_file in entry.get("license_files", []):
            if isinstance(license_file, str) and license_file not in section:
                gaps.append(f"source `{name}` license file {license_file} not in its section")
    if "pkcs11-headers" not in text:
        gaps.append("pkcs11-headers not mentioned")
    headings = re.findall(r"^### `([^`]+)`", text, flags=re.MULTILINE)
    known_repos = {
        *(e.get("repo") for e in sources.values() if isinstance(e.get("repo"), str)),
        "latchset/pkcs11-headers",
    }
    for heading in headings:
        if "/" in heading and heading not in known_repos:
            gaps.append(f"stale source heading `{heading}` not in sources.toml")
    return gaps


def test_third_party_licenses_md_lists_every_source() -> None:
    """THIRD_PARTY_LICENSES.md must mirror each source's structured fields."""
    assert THIRD_PARTY_LICENSES_MD.is_file(), "THIRD_PARTY_LICENSES.md missing"
    text = THIRD_PARTY_LICENSES_MD.read_text(encoding="utf-8")
    assert text.strip(), "THIRD_PARTY_LICENSES.md is empty"
    with open(SOURCES_TOML, "rb") as f:
        sources = tomllib.load(f)
    assert _license_sync_gaps(text, sources) == []


def test_license_sync_check_catches_drifted_attribution() -> None:
    """The sync check must fail when a license id or file goes missing."""
    text = THIRD_PARTY_LICENSES_MD.read_text(encoding="utf-8")
    with open(SOURCES_TOML, "rb") as f:
        sources = tomllib.load(f)
    assert _license_sync_gaps(text, sources) == []
    drifted = text.replace("BSD-1-Clause", "REDACTED").replace("ed25519/LICENSE", "REDACTED")
    gaps = _license_sync_gaps(drifted, sources)
    assert any("BSD-1-Clause" in gap for gap in gaps)
    assert any("ed25519/LICENSE" in gap for gap in gaps)


def test_license_sync_check_catches_swapped_attribution() -> None:
    """The sync check must fail when licenses are assigned to the wrong source."""
    sources = {
        "alpha": {"repo": "org/alpha", "license": "MIT", "license_files": ["ALPHA-LICENSE"]},
        "beta": {
            "repo": "org/beta",
            "license": "Apache-2.0",
            "license_files": ["BETA-LICENSE"],
        },
    }
    correct = (
        "### `org/alpha` - MIT\n\nALPHA-LICENSE\n\n"
        "### `org/beta` - Apache-2.0\n\nBETA-LICENSE\n\n"
        "pkcs11-headers\n"
    )
    assert _license_sync_gaps(correct, sources) == []
    swapped = (
        "### `org/alpha` - Apache-2.0\n\nBETA-LICENSE\n\n"
        "### `org/beta` - MIT\n\nALPHA-LICENSE\n\n"
        "pkcs11-headers\n"
    )
    gaps = _license_sync_gaps(swapped, sources)
    assert any("alpha" in gap and "MIT" in gap for gap in gaps)
    assert any("alpha" in gap and "ALPHA-LICENSE" in gap for gap in gaps)
    assert any("beta" in gap and "Apache-2.0" in gap for gap in gaps)
    assert any("beta" in gap and "BETA-LICENSE" in gap for gap in gaps)


def test_pyproject_lists_third_party_licenses_in_license_files() -> None:
    """pyproject.toml must include THIRD_PARTY_LICENSES.md in [project].license-files."""
    with open(PYPROJECT_TOML, "rb") as f:
        config = tomllib.load(f)
    license_files = config.get("project", {}).get("license-files")
    assert isinstance(license_files, list), "[project].license-files must be a list"
    assert "THIRD_PARTY_LICENSES.md" in license_files


def test_bundled_pkcs11_header_declares_public_domain() -> None:
    """The bundled PKCS#11 header must carry its public-domain declaration intact."""
    header = REPO_ROOT / "third_party/pkcs11-headers/3.2/pkcs11.h"
    assert header.is_file(), f"missing {header}"
    first_line = header.open(encoding="utf-8").readline().strip()
    assert first_line == "/* This file is in the Public Domain */", (
        f"unexpected first line of pkcs11.h: {first_line!r}"
    )


def test_pqc_xfails_explain_module_or_spec_context() -> None:
    generic = {
        "ML-DSA sign failed",
        "ML-DSA produced identical signatures (deterministic mode?)",
        "SLH-DSA key generation failed",
        "SLH-DSA sign failed",
    }
    offenders: list[str] = []
    path = REPO_ROOT / "src/pkcs11_check/testcases/test_pqc_sign.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr != "xfail" or getattr(node.func.value, "id", None) != "pytest":
            continue
        if not node.args or not isinstance(node.args[0], ast.Constant):
            continue
        reason = node.args[0].value
        if isinstance(reason, str) and reason in generic:
            offenders.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno}: {reason}")
    assert offenders == []


def test_version_is_consistent_across_release_files() -> None:
    """The version in __init__.py, pyproject.toml and CHANGELOG.md must agree on every push.

    This is the same check the release workflow runs, so drift fails in normal CI rather than
    being discovered at release time.
    """
    from scripts.release_check import verify

    problems = verify(REPO_ROOT, None)
    assert not problems, "release version state is inconsistent:\n" + "\n".join(
        str(problem) for problem in problems
    )


def test_frozen_no_dev_export_contains_runtime_benchmark_plugin() -> None:
    """The published no-dev dependency export must install pytest-benchmark."""
    result = subprocess.run(
        ["uv", "export", "--frozen", "--no-dev", "--no-annotate", "--no-header"],
        cwd=REPO_ROOT,
        capture_output=True,
        check=False,
        encoding="utf-8",
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert any(line.startswith("pytest-benchmark==") for line in result.stdout.splitlines())
