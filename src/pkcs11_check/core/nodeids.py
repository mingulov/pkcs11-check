r"""Normalize pytest node-ids and guard test identity across releases.

``normalize_nodeid`` folds the path portion (before the first ``::``) to
forward slashes, robust against any Windows pytest emitting OS-native
(``\``) separators; the test and parametrization portion stays
byte-identical. ``testcases_tail`` cuts layout-invariant
``testcases/``-rooted tails; ``test_level`` strips parametrization
(spec R1: path brackets legal, selector brackets cut). This module is
the collect/load/validate authority for the node-id guard:
``collect_guard_ids`` runs the pinned collection (stub recipe v1,
selection scrubbed, plugins explicit, cache disabled), ``ROSTER_*`` +
``canonical_roster_stem`` define the roster shape, ``load_rosters``
validates every committed roster, and ``resolve_tag_commit`` binds
literal tags for regen. Validation here is explicit raises, never
asserts (no pytest rewriting in src, so asserts would compile out
under ``python -O``).
"""

from __future__ import annotations

import glob
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn


def normalize_nodeid(nodeid: str) -> str:
    """Return ``nodeid`` with backslashes in the file-path portion replaced by ``/``.

    No-op where the path is already POSIX-form. Only the substring before the first
    ``::`` is rewritten, so a backslash inside a parametrization id is preserved.
    """
    head, sep, tail = nodeid.partition("::")
    return head.replace("\\", "/") + sep + tail


def testcases_tail(nodeid: str) -> str:
    """Reduce a collected node-id to its ``testcases/``-rooted tail.

    Collection emits paths relative to whatever rootdir pytest inferred
    (repo checkout, installed ``site-packages``, tmp worktree), so the
    same test has different heads in different layouts. The tail from
    the ``testcases/`` path segment is layout-invariant and is what
    adopter baselines and the node-id guard compare (the planned
    disabled-file tail matching in #128 will share this function).
    Separators are normalized first; the test and parametrization
    portion after ``::`` is byte-identical. Node-ids without a
    ``testcases/`` segment pass through unchanged (never crash the
    caller on foreign ids).
    """
    normalized = normalize_nodeid(nodeid)
    head, sep, tail = normalized.partition("::")
    # Segment-boundary match: a substring search would miscut paths like
    # "contestcases/x.py". Anchor on the pkcs11_check/testcases segment
    # pair when present, else cut at the first testcases segment: in a
    # nested checkout (an outer dir literally named testcases) the pair
    # is the real root in both src and site-packages layouts.
    segments = head.split("/")
    if "testcases" in segments:
        cut = segments.index("testcases")
        for i in range(len(segments) - 1):
            if segments[i] == "pkcs11_check" and segments[i + 1] == "testcases":
                cut = i + 1
                break
        head = "/".join(segments[cut:])
    return head + sep + tail


def files_without_collected_ids(collected: set[str], testcases_root: Path) -> list[Path]:
    """Test files under ``testcases_root`` with zero collected ids.

    Mirrors pytest's default ``python_files`` (``test_*.py`` and
    ``*_test.py``; the repo overrides neither). ``collected`` holds
    ``testcases/``-rooted tails (full or test-level: only the file
    portion before ``::`` is read). Sorted for stable output.
    """
    covered_files = {nid.split("::", 1)[0] for nid in collected}
    bare: list[Path] = []
    candidates = {*testcases_root.rglob("test_*.py"), *testcases_root.rglob("*_test.py")}
    for path in sorted(candidates):
        rel = "testcases/" + path.relative_to(testcases_root).as_posix()
        if rel not in covered_files:
            bare.append(path)
    return bare


def item_nodeid(item: Any) -> str:
    """Normalized node-id for a pytest item, with a lost file path restored.

    pytest derives node-ids relative to ``rootdir``, and rootdir is the common ancestor of
    the CWD and the collection args. On Windows two paths on DIFFERENT DRIVES have no common
    ancestor, and pytest then emits a node-id whose path portion is EMPTY -- measured on
    pytest 9.1.1: collecting ``Z:\\test_demo.py`` with the CWD on ``C:`` yields
    ``::test_case``, while the same file on ``C:`` yields ``ctmp/test_demo.py::test_case``.
    (``bestrelpath`` is not at fault; asked directly it returns the absolute path.)

    That is not cosmetic. A node-id of ``::test_name`` carries no file identity, so every
    same-named test in different files collapses onto one id -- breaking per-test
    scheduling, disabled-tests matching and deselect for any user whose provider or
    installed test tree sits on a different drive from where they run. Windows CI hits it
    because its checkout is on ``D:`` while ``%TEMP%`` is on ``C:``.

    So when pytest gives no path, substitute the item's own absolute path. An absolute
    node-id is longer but unambiguous, which is the property everything downstream needs.
    """
    nodeid = normalize_nodeid(str(getattr(item, "nodeid", "")))
    head, sep, tail = nodeid.partition("::")
    if head or not sep:
        return nodeid
    path = getattr(item, "path", None)
    if path is None:
        return nodeid
    return Path(path).as_posix() + sep + tail


def test_level(nodeid: str) -> str:
    """Strip parametrization, preserving brackets in the path portion (spec R1).

    The single implementation: roster loading and live collection both
    funnel through it (the guard test calls it as ``nodeids.test_level``).
    """
    path, sep, selector = nodeid.partition("::")
    if not sep:
        return path
    return f"{path}::{selector.split('[', 1)[0]}"


STUB_RECIPE_VERSION = 1


def build_stub_tree(tmp_path: Path) -> Path:
    """Create the stub recipe v1 skeleton under ``tmp_path`` and return it.

    Recipe v1 is the minimal fileless tree under which every ACVP module
    collects: empty ``acvp/gen-val/json-files/`` subdirs (the loader gate is
    ``ACVP_DIR.exists()``; with no vector files every loader returns ``[]``
    and each module collects its non-vector tests). If a future tree needs
    more skeleton, bump STUB_RECIPE_VERSION and record it in the roster
    inputs -- never silently extend v1.
    """
    (tmp_path / "acvp" / "gen-val" / "json-files").mkdir(parents=True, exist_ok=True)
    return tmp_path


def _guard_collection_args() -> list[str]:
    """Pinned pytest args for guard collection (addopts cleared, plugins explicit)."""
    # Local import: file_runner (transitively) imports this module.
    from pkcs11_check.core.file_runner import _BASE_SUBPROCESS_PLUGINS

    args = ["-o", "addopts="]
    # The in-suite plugin set from _unit_plugin_addopts: the base triple plus
    # both conditional plugins, whose file conditions both fire somewhere in
    # the whole-tree collection (test_fuzz.py, test_benchmark.py). pytest's
    # own cache is disabled: the guard tracks no run state in it.
    for name in (*_BASE_SUBPROCESS_PLUGINS, "hypothesispytest", "benchmark"):
        args.extend(["-p", name])
    args.extend(["-p", "no:cacheprovider"])
    return args


def _guard_collection_env(stub: Path) -> dict[str, str]:
    """Child env for guard collection: pinned inputs, ambient selection gone."""
    env = dict(os.environ)
    for var in (
        "PYTEST_ADDOPTS",
        "PKCS11_CHECK_SELECTION_MANIFEST",
        "PKCS11_CHECK_DESELECT_FILE",
        "PYTEST_PLUGINS",
    ):
        env.pop(var, None)
    # Pinned (not scrubbed): the child must not depend on ambient state.
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["PKCS11_CHECK_DATA_DIR"] = str(stub)
    env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    # No cwd package shadowing: the grandchild must import the pinned
    # tree's package (installed env, or the tag worktree via PYTHONPATH),
    # never whatever pkcs11_check/ the invocation cwd happens to hold.
    env["PYTHONSAFEPATH"] = "1"
    return env


@dataclass(frozen=True)
class GuardCollection:
    """One pinned guard collection: full tails, test-level ids, ACVP census, skips."""

    ids: frozenset[str]
    test_level_ids: frozenset[str]
    files_collected: frozenset[str]
    skips: tuple[str, ...]


ROSTER_KEYS = ["tag", "inputs", "nodeids", "roster_schema"]
# Inputs keys per roster shape. Historical ("empty") rosters carry exactly the
# genesis five; tag-bound ("stub") rosters add the recipe revision and the
# resolved commit. No other keys are admitted in either shape.
ROSTER_EMPTY_INPUTS_KEYS = {"data_dir", "module", "include_disabled", "collector", "pytest"}
ROSTER_STUB_INPUTS_KEYS = ROSTER_EMPTY_INPUTS_KEYS | {"stub_revision", "source_commit"}


def canonical_roster_stem(tag: str) -> str:
    """Roster filename stem for TAG (the guard loader's fold: "." -> "_")."""
    return "_node_id_roster.v" + tag[1:].replace(".", "_")


def _reject_roster(path: str, detail: str) -> NoReturn:
    """Reject a roster file with path context (explicit raise, never assert).

    This module ships in src, outside pytest's assertion rewriting, so an
    ``assert`` here compiles out under ``python -O`` and a bad roster would
    load. Every loader check below raises through here instead.
    """
    raise ValueError(f"{path}: {detail}")


def tag_ref_exists(repo_root: Path, tag: str) -> bool:
    """Whether literal ``refs/tags/<tag>`` exists (exact match, no rev parsing)."""
    verified = subprocess.run(
        ["git", "-C", str(repo_root), "show-ref", "--verify", "--quiet", f"refs/tags/{tag}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    return verified.returncode == 0


def resolve_tag_commit(repo_root: Path, tag: str) -> str | None:
    """Commit sha a literal tag names, or None when TAG is not a tag.

    The single literal-tag binding shared by regen and the guard test's
    skip helper: ``refs/tags/<tag>`` must exist EXACTLY (show-ref
    --verify — no DWIM, no ``~``/``^`` operators, no branch namesakes)
    and peel to a commit sha. Callers decide the outcome: regen refuses,
    the skip helper skips.
    """
    if not tag_ref_exists(repo_root, tag):
        return None
    ref = f"refs/tags/{tag}"
    resolved = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    commit = resolved.stdout.strip()
    if resolved.returncode != 0 or re.fullmatch(r"[0-9a-f]{40}", commit) is None:
        return None
    return commit


def load_rosters(glob_pattern: str) -> dict[str, set[str]]:
    """Map roster tag -> test-level id set (every historical roster).

    Every committed roster must be self-canonical: exact key set, exact
    semantic inputs, tag/filename agreement (which subsumes duplicate-tag
    rejection: one tag admits exactly one filename), sorted unique ids,
    byte-canonical ``json.dumps(indent=1)`` + newline form. Two inputs
    shapes read: historical (``data_dir == "empty"``, genesis five keys)
    and tag-bound (``"stub"`` plus ``stub_revision``/``source_commit``);
    hybrids are rejected. The directory portion matches literally (a
    ``review[2]``-style checkout must not read as glob syntax); only the
    basename keeps its wildcard.
    """
    directory, sep, basename = glob_pattern.rpartition(os.sep)
    if sep:
        glob_pattern = os.path.join(glob.escape(directory), basename)
    rosters: dict[str, set[str]] = {}
    for path in sorted(glob.glob(glob_pattern)):
        raw = Path(path).read_bytes()
        data = json.loads(raw.decode("utf-8"))
        if data["roster_schema"] != 1:
            _reject_roster(path, f"roster_schema must be 1, got {data['roster_schema']!r}")
        if list(data.keys()) != ROSTER_KEYS:
            _reject_roster(path, f"keys must be {ROSTER_KEYS}, got {list(data.keys())}")
        inputs = data["inputs"]
        if inputs["data_dir"] not in ("empty", "stub"):
            _reject_roster(path, f"data_dir must be 'empty' or 'stub', got {inputs['data_dir']!r}")
        if inputs["module"] is not None:
            _reject_roster(path, f"module must be null, got {inputs['module']!r}")
        if inputs["include_disabled"] is not True:
            _reject_roster(path, "include_disabled must be true")
        if inputs["data_dir"] == "stub":
            if set(inputs.keys()) != ROSTER_STUB_INPUTS_KEYS:
                _reject_roster(
                    path,
                    f"stub inputs keys must be {sorted(ROSTER_STUB_INPUTS_KEYS)}, "
                    f"got {sorted(inputs.keys())}",
                )
            # Any positive revision reads (a recipe bump must not invalidate
            # already-pinned stub rosters); only FRESH regen output is pinned
            # to STUB_RECIPE_VERSION, by the roundtrip test.
            revision = inputs["stub_revision"]
            if type(revision) is not int or revision < 1:
                _reject_roster(path, f"stub_revision must be a positive int, got {revision!r}")
            commit = inputs["source_commit"]
            if not isinstance(commit, str) or re.fullmatch(r"[0-9a-f]{40}", commit) is None:
                _reject_roster(path, "source_commit must be a 40-char hex sha")
            # Stub rosters store test-level ids (no selector brackets
            # survive regen); path brackets stay legal per R1. Legacy
            # empty-recipe rosters keep the load-time projection below.
            if not all(n == test_level(n) for n in data["nodeids"]):
                _reject_roster(path, "stub rows must be test-level ids (no selector brackets)")
        elif set(inputs.keys()) != ROSTER_EMPTY_INPUTS_KEYS:
            _reject_roster(
                path,
                f"empty inputs keys must be {sorted(ROSTER_EMPTY_INPUTS_KEYS)}, "
                f"got {sorted(inputs.keys())}",
            )
        tag = data["tag"]
        if not tag.startswith("v"):
            _reject_roster(path, f"tag must be v-prefixed, got {tag!r}")
        expected_stem = canonical_roster_stem(tag)
        if Path(path).stem != expected_stem:
            _reject_roster(path, f"filename stem {Path(path).stem!r} != tag stem {expected_stem!r}")
        if not data["nodeids"]:
            _reject_roster(path, "empty roster un-guards its history slice")
        if data["nodeids"] != sorted(set(data["nodeids"])):
            _reject_roster(path, "nodeids must be sorted unique")
        if raw != (json.dumps(data, indent=1) + "\n").encode("utf-8"):
            _reject_roster(path, "bytes are not canonical json.dumps(indent=1) + newline form")
        rosters[tag] = {test_level(testcases_tail(nid)) for nid in data["nodeids"]}
    if not rosters:
        raise ValueError("no pinned node-id rosters found")
    return rosters


def collect_guard_ids(*, repo_root: Path) -> GuardCollection:
    """Collect the tree's test ids under the pinned guard inputs.

    Wraps the existing structured collector (core/collection.py) with: a
    fresh temp-dir stub data tree (recipe v1), cache disabled, ``-o
    addopts=``, selection env scrubbed, the in-suite plugin set loaded
    explicitly via ``-p`` with autoload off, and nothing excluded
    (``include_disabled=True`` semantics: the collector has no disabled
    handling and the deselection inputs are scrubbed). Ids are
    ``testcases/``-rooted tails, so regen in a temp worktree compares equal.
    The target is relative from the pinned child cwd (``repo_root``): an
    absolute target would make pytest parse brackets in the checkout path
    (``review[2]``-style) as a parametrization selector (exit 4).
    """
    # Local import: collection.py imports this module (item_nodeid).
    from pkcs11_check.core.collection import collect_pytest_items_with_skips

    with tempfile.TemporaryDirectory(prefix="pkcs11-guard-stub-") as td:
        stub = build_stub_tree(Path(td))
        items, skips = collect_pytest_items_with_skips(
            ["src/pkcs11_check/testcases"],
            _guard_collection_args(),
            env=_guard_collection_env(stub),
            cwd=repo_root,
        )
    ids = frozenset(testcases_tail(item.nodeid) for item in items)
    acvp_files = {
        head for nid in ids if (head := nid.split("::", 1)[0]).startswith("testcases/acvp/")
    }
    return GuardCollection(
        ids=ids,
        test_level_ids=frozenset(test_level(nid) for nid in ids),
        files_collected=frozenset(acvp_files),
        skips=tuple(sorted(f"{skip.nodeid}: {skip.reason}" for skip in skips)),
    )
