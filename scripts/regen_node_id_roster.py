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

Two cross-version pins make foreign-tree collection faithful (proven by
the Task-5 probe at v0.3.2: without the first, the collection child
imports the INSTALLED package and dies with ImportPathMismatchError on
the worktree's conftest; with both, the v0.3.2 output is test-level-equal
to the genesis roster): ``PYTHONPATH`` is prepended with the worktree's
``src`` so the collection subprocess imports the tag's own package
end-to-end, and collection needs no cwd pin (byte-identical either way).

Refusals (exit 1 with a message, never silent): an existing ``--out``
(there is no ``--force``; delete the file yourself if you mean it), a
non-v or unresolvable ``--tag``, a tag tree without ``testcases/``, a
collection with skips or bare files, an empty id set. The write is
exclusive (``O_EXCL`` claim) then atomic (tmp file + ``os.replace``,
LF, UTF-8), and the written file is roundtrip-verified (reload +
canonical bytes + inputs + id-set equality; the suite's roundtrip test
additionally proves the guard passes on it).

After regenerating, review the diff against the previous roster (the
TEST-LEVEL delta must be covered by ``node-id-renames.json`` records),
commit the new file WITHOUT touching historical rosters (CI enforces
append-only), and verify the guard passes.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_SHA_RE = re.compile(r"[0-9a-f]{40}")


def _refuse(message: str) -> int:
    print(f"refusing: {message}", file=sys.stderr)
    return 1


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(REPO_ROOT), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )


def _collect_and_write(tag: str, commit: str, worktree: Path, out: Path) -> int:
    testcases = worktree / "src" / "pkcs11_check" / "testcases"
    if not testcases.is_dir():
        return _refuse(f"tag {tag} ({commit}) has no src/pkcs11_check/testcases/")

    sys.path.insert(0, str(REPO_ROOT / "src"))
    from pkcs11_check.core import nodeids

    # The collection grandchild inherits this env: it must import the TAG's
    # package, not the installed one (see module docstring). Prepend keeps
    # the worktree first while preserving any ambient extra entries. Set
    # AFTER our own import: os.environ cannot move already-loaded modules.
    worktree_src = str(worktree / "src")
    inherited = os.environ.get("PYTHONPATH")
    os.environ["PYTHONPATH"] = worktree_src + (os.pathsep + inherited if inherited else "")

    got = nodeids.collect_guard_ids(repo_root=worktree)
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

    import pytest

    roster = {
        "tag": tag,
        "inputs": {
            "data_dir": "stub",
            "stub_revision": nodeids.STUB_RECIPE_VERSION,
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

    try:
        fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        return _refuse(f"--out {out} already exists (rosters are append-only; no --force)")
    os.close(fd)
    tmp = out.parent / f"{out.name}.tmp-{os.getpid()}"
    try:
        tmp.write_bytes(payload)
        os.replace(tmp, out)
    except BaseException:
        tmp.unlink(missing_ok=True)
        out.unlink(missing_ok=True)  # ours: the O_EXCL claim above succeeded
        raise
    # Roundtrip-verify: the file on disk must be exactly what we certified.
    reread = out.read_bytes()
    if reread != payload:
        return _refuse(f"--out {out} roundtrip byte mismatch after atomic write")
    data = json.loads(reread.decode("utf-8"))
    if data["tag"] != tag or data["inputs"]["source_commit"] != commit or data["nodeids"] != ids:
        return _refuse(f"--out {out} roundtrip content mismatch after atomic write")
    print(f"wrote {len(ids)} test-level ids for {tag} ({commit[:12]}) to {out}")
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

    resolved = _git("rev-parse", "--verify", "--quiet", f"{args.tag}^{{commit}}")
    commit = resolved.stdout.strip()
    if resolved.returncode != 0 or not _SHA_RE.fullmatch(commit):
        return _refuse(f"tag {args.tag!r} resolves to no commit")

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
