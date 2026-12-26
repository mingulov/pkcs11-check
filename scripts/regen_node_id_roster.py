#!/usr/bin/env python3
"""Regenerate a pinned node-id roster for the stability guard.

Run once per release, from anywhere (the tag — not the worktree — is collected)::

    uv run --frozen --no-sync python scripts/regen_node_id_roster.py \\
        --tag vX.Y.Z --out tests/_node_id_roster.vX_Y_Z.json

The script resolves ``--tag`` to its commit, collects the test ids in a
detached temp worktree AT that commit with the same shared collector the
guard uses (stub vector data, disabled nodes included, selection env
scrubbed, required plugins explicit, cache disabled), and writes
``json.dumps(roster, indent=1) + "\\n"`` with keys
``tag``/``inputs``/``nodeids``/``roster_schema`` and sorted unique
test-level ``testcases/``-rooted ids. A dirty worktree cannot masquerade
as a tag: uncommitted state never enters the temp worktree.

Two cross-version pins make foreign-tree collection faithful:
``PYTHONPATH`` is set to exactly the worktree's ``src`` so the
collection subprocess imports the tag's own package end-to-end
(without this it imports the INSTALLED package and dies with
ImportPathMismatchError on the worktree's conftest), and collection
runs with the worktree as its cwd (relative target, so bracketed
checkout paths never reach pytest as selectors). The v0.3.2 output is
the genesis set plus the 66 vector-gated ACVP ids the stub recipe
additionally collects (pinned by the suite's exact-set delta test).

Refusals (exit 1 with a message, never silent): an existing ``--out``
(there is no ``--force``; delete the file yourself if you mean it), a
non-v ``--tag``, a v-prefixed input that is not a literal tag (a branch
or revision expression is refused even when it resolves), a tag that
cannot map to a roster filename (a separator, ``..``, controls, or an
empty body — ``_`` and ``-`` are legal stem characters), an
unresolvable ``--tag``, a tag tree without ``testcases/``, a collection
with skips or bare files, an empty id set, a tag whose own guard test
fails or is skipped (a skipped guard certifies nothing; pre-guard tags
skip this check). The write is exclusive
and atomic in one step (stage tmp, then hard-link it to ``--out``: a
crash never leaves an empty ``--out`` blocking a retry), LF, UTF-8,
and the written file is roundtrip-verified (byte-identical
readback; the suite's roundtrip test additionally proves the guard
passes on it). Before the write, the exact payload
bytes are certified through the canonical roster loader
(``nodeids.load_rosters`` itself, under the canonical filename in a
temp dir) — a payload the guard would reject never reaches ``--out``.

After regenerating, review the diff against the previous roster (the
TEST-LEVEL delta must be covered by ``node-id-renames.json`` records),
commit the new file WITHOUT touching historical rosters (CI enforces
append-only), and verify the guard passes. Note the ordering: a tag's
roster is generated AFTER the tag exists (regen collects the tagged
commit), so it first appears in the release after — never inside its
own tag.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# The roster rule (loader + filename canonicalizer) lives in src and is
# imported from this tree's own package: regen never imports the tests
# tree (a bare env has no dev-only test imports, and an unrelated tests/
# package on PYTHONPATH must not shadow the loader).
sys.path.insert(0, str(REPO_ROOT / "src"))
from pkcs11_check.core import nodeids  # noqa: E402


def _safe_for_stream(message: str, stream: object) -> str:
    """``message`` escaped to what ``stream`` can encode (never raises)."""
    encoding = getattr(stream, "encoding", None) or "utf-8"
    return message.encode(encoding, errors="backslashreplace").decode(encoding)


def _refuse(message: str) -> int:
    print(_safe_for_stream(f"refusing: {message}", sys.stderr), file=sys.stderr)
    return 1


def _status(message: str) -> None:
    """A status line that never fails the run on encoding.

    A non-ASCII --out under an ASCII stdout must not turn a published
    roster into a UnicodeEncodeError failure: escape what the stream
    cannot encode.
    """
    print(_safe_for_stream(message, sys.stdout))


def _publish_bytes(out: Path, payload: bytes) -> None:
    """Publish complete bytes at ``out`` atomically and exclusively.

    The payload is staged in a pid-suffixed tmp file, then linked to
    ``out`` in one step: the destination either does not exist (the
    link claims it with full content) or already exists (the link
    raises FileExistsError). No crash window ever leaves an empty
    --out blocking a retry — only a stale tmp, overwritten next run.
    """
    tmp = out.parent / f"{out.name}.tmp-{os.getpid()}"
    try:
        tmp.write_bytes(payload)
        os.link(tmp, out)
    finally:
        tmp.unlink(missing_ok=True)


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(REPO_ROOT), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )


def _tag_filename_blocker(tag: str) -> str | None:
    """Why TAG cannot map to a committable roster filename, or None.

    Derived from the canonical roster-stem rule ("." folds to "_"):
    the tag body must be non-empty and carry no path separators
    (either platform's), no "..", and no controls; the folded stem
    must be one plain path segment. "_" and "-" are legal stem
    characters — a "_" tag loads under its own stem, so it accepts.
    """
    body = tag[1:]
    if not body:
        return f"tag {tag!r} cannot map to a roster filename (empty tag body)"
    if ".." in body:
        return f"tag {tag!r} cannot map to a roster filename ('..' escapes the roster dir)"
    if "/" in body or "\\" in body:
        return f"tag {tag!r} cannot map to a roster filename (a separator is not one path segment)"
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in body):
        return f"tag {tag!r} cannot map to a roster filename (control characters)"
    stem = nodeids.canonical_roster_stem(tag)
    if Path(stem).name != stem:
        return (
            f"tag {tag!r} cannot map to a roster filename (stem {stem!r} is not one path segment)"
        )
    return None


_GUARD_NODE = "tests/test_node_id_stability.py::test_no_undeclared_test_removals"


def _parse_pytest_summary(stdout: str) -> dict[str, int] | None:
    """Counts from pytest's trailing summary line, or None when absent.

    The child runs with `--color=no`, so the summary parses plain;
    parses only "<n> <kind>" parts before " in <duration>" ("1 passed",
    "2 errors"); anything else — including "no tests ran" — yields None
    (fail closed at the call site).
    """
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if not lines:
        return None
    head, sep, _rest = lines[-1].partition(" in ")
    if not sep:
        return None
    counts: dict[str, int] = {}
    for part in head.split(","):
        match = re.fullmatch(r"(\d+) ([A-Za-z]+)", part.strip())
        if not match:
            return None
        kind = {"errors": "error", "warnings": "warning"}.get(match.group(2), match.group(2))
        counts[kind] = counts.get(kind, 0) + int(match.group(1))
    return counts


def _worktree_guard_verdict(returncode: int, stdout: str) -> str:
    """passed/skipped/failed for the tag worktree's guard run.

    Publishing requires exactly one passed test with zero
    skipped/failed/error (warnings tolerated): the node names the guard
    outright with addopts cleared, so a skip means verification never
    ran — a skip mark, a deselect, or an ambient plugin swallowed it —
    and there is no legitimate skip path; it refuses like a failure.
    Unknown shapes fail closed (failed).
    """
    counts = _parse_pytest_summary(stdout)
    if returncode == 0 and counts is not None:
        if counts.get("passed") == 1 and set(counts) <= {"passed", "warning"}:
            return "passed"
        if counts.get("skipped", 0):
            return "skipped"
    return "failed"


def _run_worktree_guard(worktree: Path) -> tuple[bool, str, str]:
    """Run the tag tree's own guard test before publishing its roster.

    Returns (ran, verdict, output tail); verdict is passed, skipped, or
    failed (strict: exactly one passed test, warnings tolerated). A tag
    without the guard file (pre-guard tags like v0.3.2) is (False,
    "absent", ""): there is no applicable guard to run. A skipped or
    failed guard refuses the publish at the call site — regen must not
    certify a red (or unverified) tree.
    """
    if not (worktree / "tests" / "test_node_id_stability.py").is_file():
        return (False, "absent", "")
    env = dict(os.environ)
    env.pop("PYTEST_ADDOPTS", None)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            _GUARD_NODE,
            "-q",
            "--color=no",
            "-o",
            "addopts=",
            "-p",
            "no:cacheprovider",
        ],
        cwd=worktree,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )
    verdict = _worktree_guard_verdict(proc.returncode, proc.stdout)
    return (True, verdict, (proc.stdout + proc.stderr)[-2000:])


def _stub_revision_for_worktree(worktree: Path) -> int:
    """Read the target source's literal recipe without importing that source."""
    path = worktree / "src" / "pkcs11_check" / "core" / "nodeids.py"
    try:
        source = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return 1  # pre-guard tag
    try:
        body = ast.parse(source, filename=str(path)).body
    except SyntaxError as exc:
        raise ValueError(f"unreadable tagged stub recipe marker: {exc}") from exc
    values = []
    for statement in body:
        if isinstance(statement, ast.Assign):
            targets = statement.targets
        elif isinstance(statement, ast.AnnAssign):
            targets = [statement.target]
        else:
            continue
        if any(isinstance(t, ast.Name) and t.id == "STUB_RECIPE_VERSION" for t in targets):
            values.append(statement.value)
    if not values:
        return 1  # tree predating the version marker
    value = values[0]
    if len(values) != 1 or not isinstance(value, ast.Constant) or type(value.value) is not int:
        raise ValueError("tagged stub recipe marker must be one literal integer")
    if not 1 <= value.value <= nodeids.STUB_RECIPE_VERSION:
        raise ValueError(f"unsupported tagged stub recipe version: {value.value}")
    return value.value


def _collect_and_write(tag: str, commit: str, worktree: Path, out: Path) -> int:
    testcases = worktree / "src" / "pkcs11_check" / "testcases"
    if not testcases.is_dir():
        return _refuse(f"tag {tag} ({commit}) has no src/pkcs11_check/testcases/")

    # The collection grandchild inherits this env: it must import the TAG's
    # package, not this tree's (see module docstring). The tagged child
    # gets ONLY the tagged src: inherited entries are dropped, so an
    # unrelated regular `tests` package on PYTHONPATH cannot shadow the
    # tagged tree's imports. (This script's own nodeids import above
    # already resolved to this tree.)
    os.environ["PYTHONPATH"] = str(worktree / "src")
    if importlib.util.find_spec("psutil") is None:
        # Versions before 0.5.0 import it, and to list their tests its name is enough.
        (worktree / "src" / "psutil.py").write_text("", encoding="utf-8")

    try:
        stub_revision = _stub_revision_for_worktree(worktree)
    except (OSError, ValueError) as exc:
        return _refuse(str(exc))
    got = nodeids.collect_guard_ids(repo_root=worktree, stub_revision=stub_revision)
    if got.skips:
        return _refuse(f"collection at {tag} has {len(got.skips)} skip(s): {sorted(got.skips)}")
    bare = nodeids.files_without_collected_ids(set(got.ids), testcases)
    if bare:
        return _refuse(
            f"collection at {tag} left {len(bare)} file(s) with zero ids: "
            f"{[p.as_posix() for p in bare][:10]}"
        )
    ids = sorted(got.test_level_ids)
    if not ids:
        return _refuse(f"collection at {tag} produced no ids (broken inputs?)")

    ran, verdict, tail = _run_worktree_guard(worktree)
    if ran and verdict != "passed":
        if verdict == "skipped":
            return _refuse(
                f"tag {tag}'s own guard test was SKIPPED (verification never "
                f"ran — a skipped guard certifies nothing); refusing to publish:\n{tail}"
            )
        return _refuse(
            f"tag {tag}'s own guard test failed; refusing to publish "
            f"a roster for a red tree:\n{tail}"
        )
    if ran:
        _status(f"tag {tag} guard test passed")
    else:
        _status(f"tag {tag} has no guard test (pre-guard tag); skipping verification")

    import pytest

    roster = {
        "tag": tag,
        "inputs": {
            "data_dir": "stub",
            "stub_revision": stub_revision,
            "module": None,
            "include_disabled": True,
            "collector": "pytest --collect-only",
            "pytest": pytest.__version__,
            "source_commit": commit,
        },
        "nodeids": ids,
        "roster_schema": 1,
    }
    payload = (json.dumps(roster, indent=1) + "\n").encode("utf-8")

    # Canonical-loader certification: the exact bytes about to be
    # published must load under their canonical name via the SAME loader
    # the guard enforces (tag/filename agreement, byte-canonical form,
    # inputs shape) — nodeids.load_rosters itself, not a re-read.
    # (main() already refused unmappable tags; the single-segment guard
    # below keeps a direct caller from escaping the staging dir.)
    stem = nodeids.canonical_roster_stem(tag) + ".json"
    if Path(stem).name != stem:
        return _refuse(f"tag {tag!r} cannot map to a roster filename (stem {stem!r})")
    with tempfile.TemporaryDirectory(prefix="roster-verify-") as td:
        (Path(td) / stem).write_bytes(payload)
        try:
            loaded = nodeids.load_rosters(str(Path(td) / "_node_id_roster.v*.json"))
        except ValueError as exc:
            return _refuse(f"canonical loader rejects the {tag} payload ({exc})")
    if loaded != {tag: set(ids)}:
        return _refuse(f"canonical loader content mismatch for the {tag} payload")

    try:
        _publish_bytes(out, payload)
    except FileExistsError:
        return _refuse(f"--out {out} already exists (rosters are append-only; no --force)")
    # Roundtrip-verify: the file on disk must be exactly what the
    # canonical loader certified (byte-identical readback is the whole
    # check — identical bytes re-parse to identical content).
    if out.read_bytes() != payload:
        return _refuse(f"--out {out} roundtrip byte mismatch after atomic write")
    _status(f"wrote {len(ids)} test-level ids for {tag} ({commit[:12]}) to {out}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Regenerate a node-id roster.")
    parser.add_argument("--tag", required=True, help="Release tag, e.g. v0.3.5")
    parser.add_argument("--out", required=True, help="Roster file to write (must not exist)")
    args = parser.parse_args()

    # --out resolves against the caller's cwd (no chdir anywhere below).
    out = Path(args.out)
    if not out.is_absolute():
        out = Path.cwd() / out
    if os.path.lexists(out):
        return _refuse(f"--out {out} already exists (rosters are append-only; no --force)")
    if not out.parent.is_dir():
        return _refuse(f"--out parent {out.parent} is not a directory")
    if not args.tag.startswith("v"):
        return _refuse(f"tag {args.tag!r} is not v-prefixed (the loader rejects it)")
    blocker = _tag_filename_blocker(args.tag)
    if blocker is not None:
        return _refuse(blocker)

    # Literal tag binding, shared with the guard test's skip helper
    # (nodeids.resolve_tag_commit): the ref refs/tags/<tag> must exist
    # exactly. Resolving the bare name would also accept a v-prefixed
    # BRANCH or a revision expression (vX.Y.Z~0), stamping another tree
    # as this tag. An existing-but-unpeelable ref (a tag on a blob)
    # reports that, not a missing ref.
    commit = nodeids.resolve_tag_commit(REPO_ROOT, args.tag)
    if commit is None:
        if nodeids.tag_ref_exists(REPO_ROOT, args.tag):
            return _refuse(f"tag {args.tag!r} resolves to no commit")
        return _refuse(f"tag {args.tag!r} is not a tag (refs/tags/{args.tag} missing?)")

    parent = Path(tempfile.mkdtemp(prefix="roster-worktree-"))
    worktree = parent / "wt"
    added = _git("worktree", "add", "--detach", str(worktree), commit)
    if added.returncode != 0:
        shutil.rmtree(parent, ignore_errors=True)
        return _refuse(f"could not check out {commit} in a temp worktree: {added.stderr.strip()}")
    try:
        return _collect_and_write(args.tag, commit, worktree, out)
    finally:
        removed = _git("worktree", "remove", "--force", str(worktree))
        shutil.rmtree(parent, ignore_errors=True)
        if removed.returncode != 0:
            print(
                f"warning: temp worktree entry may linger ({removed.stderr.strip()}); "
                "run `git worktree prune`",
                file=sys.stderr,
            )


if __name__ == "__main__":
    raise SystemExit(main())
