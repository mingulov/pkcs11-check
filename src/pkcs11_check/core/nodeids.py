r"""Normalize pytest node-ids and guard test identity across releases.

``normalize_nodeid`` folds the path portion (before the first ``::``) to
forward slashes, robust against any Windows pytest emitting OS-native
(``\``) separators; the test and parametrization portion stays
byte-identical. ``testcases_tail`` cuts layout-invariant
``testcases/``-rooted tails; ``test_level`` strips parametrization
(spec R1: path brackets legal, selector brackets cut). This module is
the collect/load/validate authority for the node-id guard:
``collect_guard_ids`` runs the pinned collection (versioned stub recipe,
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
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, NoReturn

from pkcs11_check.core.time_factor import stretched


def get_testcases_root() -> Path:
    """Return the resolved path to the packaged testcases root directory."""
    import pkcs11_check.testcases

    return Path(pkcs11_check.testcases.__file__).resolve().parent


class ResolvedPaths(dict[str | Path, str]):
    """The resolved path of each file, looked up once.

    A look-up asks the system about each part of a path, and the tests of a file all have the
    same one.
    """

    def __missing__(self, path: str | Path) -> str:
        resolved = self[path] = str(Path(path).resolve())
        return resolved


class InheritedMarks(dict[Any, frozenset[str]]):
    """The names of the marks that the tests of a class or file get from it and around it.

    The key is the parent of a test. They are looked up once, and a file can have thousands of
    tests.
    """

    def __missing__(self, parent: Any) -> frozenset[str]:
        names = self[parent] = frozenset(mark.name for mark in parent.iter_markers())
        return names


def normalize_nodeid(nodeid: str) -> str:
    """Return ``nodeid`` with backslashes in the file-path portion replaced by ``/``.

    No-op where the path is already POSIX-form. Only the substring before the first
    ``::`` is rewritten, so a backslash inside a parametrization id is preserved.
    """
    head, sep, tail = nodeid.partition("::")
    return head.replace("\\", "/") + sep + tail


class AmbiguousCollectionError(ValueError):
    """Collected node-ids that cannot be attributed to one proven file.

    Raised instead of silently collapsing two owners onto one id (same
    empty or nonempty head from targets that are not the same file).
    A ValueError subclass so existing collection-failure handling keeps
    working; consumers that must distinguish refusal from failure catch
    this type explicitly.
    """


_ABSOLUTE_NODEID_HEAD = re.compile(r"^(?:[A-Za-z]:/|/)")


def _is_degraded_head(head: str) -> bool:
    """Whether a normalized head carries no usable relative identity.

    Empty heads (cross-drive collection) and absolute heads (the
    structured path's item_nodeid repair, or a natively absolute
    spelling) both need owner-proven repair. ``../`` heads pass:
    they resolve against a known root and are outside the Task-0
    enumeration.
    """
    return not head or _ABSOLUTE_NODEID_HEAD.match(head) is not None


def _repair_pairs(
    pairs: list[tuple[str, str]], targets: list[str], *, require_parseable: bool
) -> list[tuple[str, str]]:
    """Repair degraded heads against proven owners, carrying owners through.

    Single implementation behind both public spellings: the same gates,
    the same order, the same refusals -- with each repaired id still
    paired to its proven file so callers can match on identity before
    projecting to printable ids (S44).
    """
    if not pairs:
        return []
    normalized = [(normalize_nodeid(nodeid), file_path) for nodeid, file_path in pairs]
    if _is_single_file_repair(targets):
        head = normalize_nodeid(targets[0].split("::", 1)[0])
        owner = targets[0].split("::", 1)[0]
        repaired: list[tuple[str, str]] = []
        for nodeid, file_path in normalized:
            repaired_id = _repair_single(nodeid, head)
            _refuse_unparseable_repairs(
                nodeid, repaired_id, owner=owner, require_parseable=require_parseable
            )
            repaired.append((repaired_id, file_path))
        return repaired
    if _needs_fan_out_or_refusal(normalized):
        if _has_dir_target(targets):
            return _fan_out_by_file(normalized, targets, require_parseable=require_parseable)
        _raise_ambiguous(normalized, targets)
    return normalized


def repair_or_refuse_nodeids(
    pairs: list[tuple[str, str]], targets: list[str], *, require_parseable: bool = False
) -> list[str]:
    """Repair degraded heads against proven owners, else refuse loud.

    Each pair is (nodeid, owning file path) from structured collection.
    Healthy unique ids pass byte-identical. A degraded head (empty or
    absolute) with exactly one file target repairs to the target's own
    file spelling (basename repair would lose the owner for same-tail
    pairs -- tier-2 #4); with directory targets the pairs fan out per
    file, repaired relative to the shallowest owning target (matching
    the healthy spelling); anything still colliding -- or any degraded
    or cross-file shape without a directory target to fan out over --
    raises AmbiguousCollectionError naming the owners. Repeats from
    one file pass through untouched. With require_parseable=True
    (selector-emitting callers: listing), a REWRITTEN head pytest's
    selector parser cannot take back (bracket in the file part)
    refuses typed; unchanged heads pass through (they are pytest's
    own spelling); counters leave the flag off (they match by string
    and never re-parse).
    """
    return [
        nodeid
        for nodeid, _file_path in _repair_pairs(pairs, targets, require_parseable=require_parseable)
    ]


def repair_or_refuse_nodeids_with_files(
    pairs: list[tuple[str, str]], targets: list[str], *, require_parseable: bool = False
) -> list[tuple[str, str]]:
    """Repair degraded heads, returning (repaired id, proven file) pairs (S44).

    Same gates, order, and refusals as :func:`repair_or_refuse_nodeids`:
    the listing path filters on identity before projecting to printable
    ids, so it needs the owner each repaired id came from.
    """
    return _repair_pairs(pairs, targets, require_parseable=require_parseable)


def _is_single_file_repair(targets: list[str]) -> bool:
    if len(targets) != 1:
        return False
    sole_file = targets[0].split("::", 1)[0]
    return bool(sole_file) and Path(sole_file).is_file()


def _refuse_unparseable_repairs(
    original: str, repaired_id: str, *, owner: str, require_parseable: bool
) -> None:
    """Refuse a repaired id pytest's selector parser cannot take back.

    The parser partitions ``[`` before ``::``, so a bracket in the file
    part (a target living under a bracketed ancestor) is unparseable --
    parametrized tails (brackets after ``::``) are fine. Only REWRITTEN
    heads are checked (a head we rewrote that pytest's parser cannot
    take back is our responsibility; an unchanged head is pytest's own spelling and
    passes through for literal matching and display), and only when the caller
    emits selectors (listing); counters match by string and never
    re-parse. Fan-out can add a bracket to a healthy head by
    root-prefixing, so degraded-input alone under-checks (tier-2 R4).
    """
    if not require_parseable:
        return
    original_head = normalize_nodeid(original).partition("::")[0]
    repaired_head = repaired_id.partition("::")[0]
    if repaired_head == original_head:
        return
    if "[" in repaired_head:
        raise AmbiguousCollectionError(
            f"repaired node-id {repaired_id!r} names a file under a "
            f"bracketed ancestor, which pytest's selector parser "
            f"rejects (`[` partitions before `::`); refusing to emit "
            f"an unusable id (owner: {owner})"
        )


def _repair_single(nodeid: str, head: str) -> str:
    old, sep, tail = nodeid.partition("::")
    if not sep or not _is_degraded_head(old):
        return nodeid
    return f"{head}::{tail}"


def _owners_by_key(pairs: list[tuple[str, str]], key: str) -> dict[str, set[str]]:
    """Group proven file owners by full nodeid ("id") or head ("head")."""
    owners: dict[str, set[str]] = {}
    for nodeid, file_path in pairs:
        name = nodeid.partition("::")[0] if key == "head" else nodeid
        owners.setdefault(name, set()).add(
            str(Path(file_path).resolve()) if file_path else "<unattributable>"
        )
    return owners


def _needs_fan_out_or_refusal(pairs: list[tuple[str, str]]) -> bool:
    for nodeid, _file_path in pairs:
        if _is_degraded_head(nodeid.partition("::")[0]):
            return True
    # A full-id collision implies a head collision. This gate needs
    # only a boolean; detailed refusal still checks exact owners first.
    # Resolve each row, in order, even after an earlier collision.
    # Head ownership (tier-1 F4): the report owner index keys BY HEAD,
    # so same-head pairs from two files (even with distinct full ids)
    # must refuse here, not crash publication later.
    heads = _owners_by_key(pairs, "head")
    return any(len(files) > 1 for files in heads.values())


def _has_dir_target(targets: list[str]) -> bool:
    return any(
        target.split("::", 1)[0] and Path(target.split("::", 1)[0]).is_dir() for target in targets
    )


def _fan_out_by_file(
    pairs: list[tuple[str, str]], targets: list[str], *, require_parseable: bool = False
) -> list[tuple[str, str]]:
    """Regroup refused pairs per proven file and repair relative to roots.

    Complete by construction: the same item set, only respelled. Each
    file repairs against the shallowest owning target (a dir target
    owns its tree, a file target its parent); files outside every
    target fall back to their own basename. Repaired ids that still
    collide across files refuse naming both owners. Owners ride along
    so identity matching can run before printable projection (S44).
    """
    roots = _repair_roots(targets)
    repaired: list[tuple[str, str]] = []
    for nodeid, file_path in pairs:
        repaired_id = _repair_head(nodeid, file_path, roots)
        _refuse_unparseable_repairs(
            nodeid, repaired_id, owner=file_path, require_parseable=require_parseable
        )
        repaired.append((repaired_id, file_path))
    owners = _owners_by_key(repaired, "id")
    collisions = sorted(nodeid for nodeid, files in owners.items() if len(files) > 1)
    if collisions:
        # Joined (not a list repr): repr would double Windows
        # backslashes, breaking copy-paste of the named owners.
        detail = "; ".join(
            f"{nodeid} owned by {', '.join(sorted(owners[nodeid])[:3])}"
            for nodeid in collisions[:5]
        )
        raise AmbiguousCollectionError(
            f"collected {len(repaired)} row(s) sharing {len(collisions)} node-id(s) "
            f"across distinct files ({detail}); "
            "one id cannot name tests from two files"
        )
    heads = _owners_by_key(repaired, "head")
    head_collisions = sorted(head for head, files in heads.items() if len(files) > 1)
    if head_collisions:
        # Joined (not a list repr): repr would double Windows
        # backslashes, breaking copy-paste of the named owners.
        detail = "; ".join(
            f"{head} owned by {', '.join(sorted(heads[head])[:3])}" for head in head_collisions[:5]
        )
        raise AmbiguousCollectionError(
            f"collected {len(repaired)} row(s) under {len(head_collisions)} shared "
            f"file head(s) across distinct files ({detail}); "
            "one head cannot name tests from two files"
        )
    return repaired


def _repair_roots(targets: list[str]) -> list[str]:
    roots = []
    for target in targets:
        bare = target.split("::", 1)[0]
        if not bare:
            continue
        candidate = Path(bare)
        if candidate.is_dir():
            roots.append(str(candidate.resolve()))
        elif candidate.is_file():
            roots.append(str(candidate.resolve().parent))
    return roots


def _repair_head(nodeid: str, file_path: str, roots: list[str]) -> str:
    _head, sep, tail = nodeid.partition("::")
    if not sep:
        return nodeid
    if not file_path:
        return nodeid
    try:
        resolved = str(Path(file_path).resolve())
    except OSError:
        return f"{Path(file_path).name}::{tail}"
    owners = [root for root in roots if resolved == root or resolved.startswith(root + os.sep)]
    if not owners:
        return f"{Path(resolved).name}::{tail}"
    shallowest = min(owners, key=len)
    relative = os.path.relpath(resolved, shallowest).replace(os.sep, "/")
    return f"{relative}::{tail}"


def _raise_ambiguous(pairs: list[tuple[str, str]], targets: list[str]) -> NoReturn:
    degraded = sorted(
        {nodeid for nodeid, _file_path in pairs if _is_degraded_head(nodeid.partition("::")[0])}
    )
    if degraded:
        # Joined (not a list repr): repr would double Windows
        # backslashes (tier-2 R8-N1); ids are already forward-slash.
        raise AmbiguousCollectionError(
            f"collected {len(degraded)} node-id(s) without a usable file head from "
            f"targets={', '.join(targets)} and no single file target to repair them "
            f"against (ids={degraded[:5]}); rerun with one file target or a "
            "rootdir inside the target tree"
        )
    owners = _owners_by_key(pairs, "id")
    collisions = sorted(nodeid for nodeid, files in owners.items() if len(files) > 1)
    if collisions:
        # Joined (not a list repr): repr would double Windows
        # backslashes, breaking copy-paste of the named owners.
        detail = "; ".join(
            f"{nodeid} owned by {', '.join(sorted(owners[nodeid])[:3])}"
            for nodeid in collisions[:5]
        )
        raise AmbiguousCollectionError(
            f"collected {len(pairs)} row(s) sharing {len(collisions)} node-id(s) "
            f"across distinct files ({detail}); "
            "one id cannot name tests from two files"
        )
    heads = _owners_by_key(pairs, "head")
    head_collisions = sorted(head for head, files in heads.items() if len(files) > 1)
    # Joined (not a list repr): repr would double Windows backslashes.
    detail = "; ".join(
        f"{head} owned by {', '.join(sorted(heads[head])[:3])}" for head in head_collisions[:5]
    )
    raise AmbiguousCollectionError(
        f"collected {len(pairs)} row(s) under {len(head_collisions)} shared "
        f"file head(s) across distinct files ({detail}); "
        "one head cannot name tests from two files"
    )


def literal_pytest_target(target: str) -> str:
    """Return ``target`` spelled so pytest parses it as a literal path.

    A target starting with ``-`` parses as an option and one starting
    with ``@`` expands as a response file (argparse ``fromfile``), so
    either smuggles options through a path position. Every ``@``- or
    ``-``-leading spelling gains a ``./`` prefix, forcing literal path
    interpretation (portable: ``./`` is relative on POSIX and Windows).
    No absolute-rest exception: ``@/x`` can name a relative target
    under a literal ``@`` directory, so stripping would silently
    retarget (tier-2 N2). Everything else passes through
    byte-identical.
    """
    if target.startswith("@") or target.startswith("-"):
        return f"./{target}"
    return target


def drive_of_targets(
    targets: Sequence[str], folder: str, paths: ModuleType = os.path
) -> str | None:
    """The drive of all ``targets`` if ``folder``, the current one, is on another drive."""
    drives: dict[str, str] = {}
    for target in targets:
        drive = paths.splitdrive(paths.join(folder, target.partition("::")[0]))[0]
        drives.setdefault(drive.casefold(), drive)
    if len(drives) != 1 or paths.splitdrive(folder)[0].casefold() in drives:
        return None
    return f"{next(iter(drives.values()))}{paths.sep}"


def pytest_target_args(targets: Sequence[str]) -> list[str]:
    """The arguments of pytest for ``targets``, with a root folder that gives them names.

    Without a common folder with the targets pytest takes the current folder as its root
    and names a test ``::test_one``, see ``item_nodeid``.
    """
    drive = drive_of_targets(targets, os.getcwd())
    root = [f"--rootdir={drive}"] if drive else []
    return [*(literal_pytest_target(target) for target in targets), *root]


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


def name_across_runs(nodeid: str) -> str:
    """The name of a test in every installation: a shipped test begins with ``testcases/``.

    Only a path through ``pkcs11_check/testcases`` is surely a shipped test. Others keep
    their whole name, so the tests of two own ``testcases`` folders stay two tests.
    """
    name = normalize_nodeid(nodeid)
    shipped = "/pkcs11_check/testcases/" in f"/{name.partition('::')[0]}"
    return testcases_tail(name) if shipped else name


def named_by(names: Iterable[str], others: Iterable[str]) -> set[str]:
    """Those of ``names`` that ``others`` has too, perhaps with a shorter path.

    The path of a test can begin at the root folder of pytest, and that depends on the
    current folder. The longest path chooses first, so that each finds its own test.
    """
    candidates: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    for name in names:
        path, _, test = normalize_nodeid(name).partition("::")
        candidates[path.rpartition("/")[2], test].append((f"/{path}", name))
    found: set[str] = set()
    for nodeid in sorted(map(normalize_nodeid, others), key=len, reverse=True):
        path, _, test = nodeid.partition("::")
        for whole, name in candidates.get((path.rpartition("/")[2], test), ()):
            if name not in found and whole.endswith(f"/{path}"):
                found.add(name)
                break
    return found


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


STUB_RECIPE_VERSION = 2

# The only two vector-backed leaves introduced by v2. These exact standard
# empty-message answers exercise the real-byte selector, never a NOTSET row.
_STUB_SHA512_EMPTY = {
    "SHA2-512-224-1.0": "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4",
    "SHA2-512-256-1.0": "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
}


def build_stub_tree(tmp_path: Path, *, stub_revision: int = STUB_RECIPE_VERSION) -> Path:
    """Build a pinned local catalog fixture, not a downloaded runtime corpus.

    Revision 1 stays fileless for historical source trees. Revision 2 adds
    one real, valid paired empty-message case for each of two newly optional
    leaves. Those leaves still collect nothing if their real corpus is absent.
    Future fixture changes must revise the recipe rather than alter old inputs.
    """
    if type(stub_revision) is not int or stub_revision not in (1, 2):
        raise ValueError(f"unsupported stub recipe revision: {stub_revision!r}")
    root = tmp_path / "acvp" / "gen-val" / "json-files"
    root.mkdir(parents=True, exist_ok=True)
    if stub_revision == 1:
        return tmp_path

    for algorithm, answer in _STUB_SHA512_EMPTY.items():
        directory = root / algorithm
        directory.mkdir(exist_ok=True)
        for stem, tests in (
            ("prompt", [{"tcId": 1, "len": 0, "msg": "00"}]),
            ("expectedResults", [{"tcId": 1, "md": answer}]),
        ):
            fixture = {"testGroups": [{"tgId": 1, "testType": "AFT", "tests": tests}]}
            (directory / f"{stem}.json").write_bytes(
                (json.dumps(fixture, separators=(",", ":")) + "\n").encode("utf-8")
            )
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
        timeout=stretched(60),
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
        timeout=stretched(60),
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


def collect_guard_ids(
    *, repo_root: Path, stub_revision: int = STUB_RECIPE_VERSION
) -> GuardCollection:
    """Collect the tree's test ids under the pinned guard inputs.

    Wraps the existing structured collector (core/collection.py) with: a
    fresh temporary fixture tree with the selected stub revision, cache disabled, ``-o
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
        stub = build_stub_tree(Path(td), stub_revision=stub_revision)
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
