"""Execution-artifact parity characterization (0.4.0 sharding groundwork).

Pins the healthy-run outputs of the legacy execution surfaces that planned
(sharded) mode reuses, so later changes to those paths can be judged against
a frozen baseline instead of memory. Every pin compares the NORMALISED
output (see ``_normalize`` for the signed rules) against a committed golden
under ``tests/artifact_parity_goldens/``; a mismatch is a behaviour change
to explain, never a golden to blindly refresh. Set
``PKCS11_CHECK_UPDATE_ARTIFACT_GOLDENS=1`` to regenerate goldens after an
intentional, reviewed change.

Covered surfaces (one named case each):

1. ``list-tests`` stdout on a synthetic three-file tree.
2. ``shard-units --format json`` on the same tree.
3. ``results.json`` of a healthy three-test run per isolation mode:
   3a ``file``, 3b ``none``, 3c ``auto``, 3d ``test`` (same stub tree,
   same dummy module).

Deferred by name (not permitted planned-mode surfaces in this tranche, so
no pin): the ``rich`` console output surface, the ``junit`` output surface,
``--resume`` runs, and ``--stop-on-first-failure`` runs. ``shard-units
--format lines`` is a quoting transform of the pinned JSON plan and shares
its pin.

The healthy runs use plain passing stub tests plus a dummy module file;
only the preflight subprocess is stubbed (an ok manifest via
``save_manifest``), because the meta suite has no real provider. Everything
downstream of preflight -- collection, isolated runners, report records,
results writing -- is the real product code.

Precondition: the meta suite runs from a git checkout, so
``provenance/framework/source`` pins as ``git-describe``; from an sdist or
wheel tree the resolver falls back to ``package`` and these pins do not
apply (the signed drop list covers version/dirty only, not source).

Accepted blind spots: the dummy module is never queried, so module
contract versions and multi-entry ``by_module``/``by_round`` shapes are
pinned only by the synthetic normaliser cases below, not by a golden.
"""

from __future__ import annotations

import copy
import json
import os
import re
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.preflight import CapabilityManifest, save_manifest
from tests._plain_cli_runner import PIPED, PlainCliRunner

runner = PlainCliRunner()

_REPO_ROOT = Path(__file__).resolve().parents[1]
_GOLDEN_DIR = Path(__file__).resolve().parent / "artifact_parity_goldens"
_UPDATE_ENV = "PKCS11_CHECK_UPDATE_ARTIFACT_GOLDENS"

_VOLATILE_KEY_FRAGMENTS = (
    "started_at",
    "wall_seconds",
    "duration_s",
    "finished_at",
    "timestamp",
    "elapsed",
)


#: Exact fixture roots (the per-test tmp_path) registered by the fixture
#: below; collapsed wholesale so goldens never carry the unstable
#: per-session ``test_<name><N>`` suffix the generic rule leaves behind.
_FIXTURE_ROOTS: list[str] = []


def _normalize_text(value: str) -> str:
    """Posix separators, root-relative + temp-root collapse (signed rules)."""
    text = value.replace("\\", "/")
    exact_collapsed = False
    for fixture_root in _FIXTURE_ROOTS:
        if fixture_root in text:
            text = text.replace(fixture_root, "<TMP>")
            exact_collapsed = True
    text = text.replace(str(_REPO_ROOT).replace("\\", "/"), "<ROOT>")
    path_like = (
        text.startswith("/")
        or text.startswith("pytest-of-")
        or re.match(r"[A-Za-z]:/", text) is not None
    )
    # Any temp root (custom TMPDIR, OS temp roots, relative none-mode
    # targets): collapse the whole prefix through the pytest-of-* pair to
    # <TMP>. Path-like strings only; prose keeps its text apart from the
    # /tmp/ segment substitution and the <ROOT> fallback below.
    if path_like:
        match = re.search(r"(?:^|/)pytest-of-[^/\s]+/[^/\s]+", text)
        if match:
            text = "<TMP>" + text[match.end() :]
        else:
            text = re.sub(r"^/tmp/[^/\s]+", "<TMP>", text)
            text = re.sub(
                r"^/(?:private/)?var/folders/[^/\s]+/[^/\s]+/T(?:/[^/\s]+)?",
                "<TMP>",
                text,
            )
            # Windows %TEMP%: collapse through the Temp/<segment> pair.
            text = re.sub(r"^[A-Za-z]:/(?:.*?/)?(?i:temp)/[^/\s]+", "<TMP>", text)
    else:
        # Any /tmp/<segment> in prose is a temp root by construction;
        # other prose (e.g. /custom/pytest-of-...) keeps its text.
        text = re.sub(r"/tmp/pytest-of-[^/\s]+/[^/\s]+", "<TMP>", text)
        text = re.sub(r"/tmp/[^/\s]+", "<TMP>", text)
    # Relative mkdtemp form with no pytest-of-* or /tmp anchor: a leading
    # ``tmpXXXXXXXX/...`` segment (the none-mode target shape over a
    # TemporaryDirectory tree when no anchor is in play).
    text = re.sub(r"^tmp[0-9a-z]{8,}/", "<TMP>/", text)
    # Backstop for generic-collapse leftovers: when the exact fixture
    # root did not match (relative basetemp forms, xdist popen dirs), the
    # collapse above can leave ``<TMP>/(popen-gw<N>/)?test_<name><N>/...``.
    # Strip those basetemp segments -- but only on that path: after an
    # exact-root collapse a leading test_<name><N> segment is a real
    # directory name and must survive.
    if not exact_collapsed:
        text = re.sub(r"^<TMP>/popen-gw\d+/", "<TMP>/", text)
        text = re.sub(r"^<TMP>/test_[^/\s]*?\d+/", "<TMP>/", text)
    # Fallback root-relative policy: strip any prefix up to the LAST
    # src/tests segment. Skipped once temp-collapsed.
    if not text.startswith("<TMP>"):
        idx = max(text.rfind("/src/"), text.rfind("/tests/"))
        if idx > 0 and not text.startswith("<ROOT>/"):
            text = "<ROOT>" + text[idx:]
    return text


def _normalize(value: Any, path: str = "") -> Any:
    """Apply the signed byte-pin normalisation to a parsed JSON value.

    Keys AND values: volatile timestamp/duration fields dropped;
    ``provenance/framework/version`` (git-describe) and ``.../dirty``
    dropped (contract/module versions are still compared);
    ``provenance.platform`` and ``provenance.test_data`` blocks dropped;
    ``pid``/``worker_uuid`` dropped at any depth; module identity tokenised
    under ``provenance/module/file`` (basename -> ``<MODULE>``,
    size/sha dropped); all remaining strings text-normalised.
    """
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        # Module-identity keys tokenise to indexed <MODULE> tokens (sorted
        # raw-key order) so two modules never collide onto one key.
        module_tokens: dict[str, str] = {}
        if path.endswith("/by_module/by_module"):
            for index, raw_key in enumerate(sorted(value), start=1):
                module_tokens[raw_key] = "<MODULE>" if index == 1 else f"<MODULE#{index}>"
        for key, item in value.items():
            lowered = key.lower()
            if path == "/provenance/framework" and key in ("version", "dirty"):
                continue
            if path == "/provenance" and key in ("platform", "test_data"):
                continue
            if key in ("pid", "worker_uuid"):
                continue
            if path == "/run/selection" and (key, item) == ("memory_watch", "writes"):
                continue  # only Linux can watch reads too, and says nothing then
            if any(fragment in lowered for fragment in _VOLATILE_KEY_FRAGMENTS):
                continue
            if path == "/provenance/module/file":
                # Only the two identity fields drop by name; anything else
                # the producer adds is compared, never silently swallowed.
                if key in ("size_bytes", "sha256"):
                    continue
                out[key] = "<MODULE>" if key == "basename" else _normalize(item, path + "/" + key)
                continue
            normalised_key = module_tokens.get(key) or _normalize_text(key)
            if normalised_key in out:
                raise ValueError(f"normalised key collision: {normalised_key!r} under {path!r}")
            out[normalised_key] = _normalize(item, path + "/" + key)
        return out
    if isinstance(value, list):
        return [_normalize(item, path + "[]") for item in value]
    if isinstance(value, str):
        return _normalize_text(value)
    return value


def _normalize_results(results: dict[str, Any]) -> dict[str, Any]:
    """Normalise a results document; by_round run-ids become sorted values."""
    normalised: dict[str, Any] = _normalize(copy.deepcopy(results))
    if "run_ids" in normalised:
        normalised["run_ids"] = ["<RUN>" for _ in normalised["run_ids"]]
    counters = normalised.get("call_counters")
    if isinstance(counters, dict) and isinstance(counters.get("by_round"), dict):
        counters["by_round"] = sorted(counters["by_round"].values(), key=repr)
    return normalised


def _golden_path(name: str) -> Path:
    return _GOLDEN_DIR / name


def _assert_matches_golden(name: str, actual: Any) -> None:
    path = _golden_path(name)
    rendered = json.dumps(actual, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if os.environ.get(_UPDATE_ENV) == "1":
        if os.environ.get("CI"):
            raise AssertionError(f"{_UPDATE_ENV}=1 refused under CI (golden update in a test run)")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered, encoding="utf-8", newline="\n")
        return
    assert path.exists(), f"golden missing: {path} (regenerate with {_UPDATE_ENV}=1)"
    expected = json.loads(path.read_text(encoding="utf-8"))
    assert actual == expected, (
        f"normalised output drifted from golden {name}; if the change is "
        f"intentional and reviewed, regenerate with {_UPDATE_ENV}=1"
    )


_STUB_BODIES = {
    "test_alpha.py": "def test_alpha():\n    assert True\n",
    "test_beta.py": "def test_beta():\n    assert 1 + 1 == 2\n",
    "test_gamma.py": "def test_gamma():\n    assert 'x'.upper() == 'X'\n",
}


def _write_stub_tree(root: Path) -> Path:
    tree = root / "stubs"
    tree.mkdir(parents=True, exist_ok=True)
    for name, body in _STUB_BODIES.items():
        (tree / name).write_text(body, encoding="utf-8")
    return tree


@pytest.fixture(autouse=True)
def _fixture_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Anchor the environment so healthy-run outputs are layout-stable.

    Anchoring jobs: fixed pytest rootdir -- a ``pytest.ini`` in tmp_path
    plus ``tempfile.tempdir`` redirected under tmp_path (the none-mode
    manifest lands there) plus chdir, so node-ids relativise identically
    on every platform/TMPDIR layout instead of depending on the common
    ancestor of checkout and temp roots; register the exact fixture root
    for wholesale ``<TMP>`` collapse. The git-checkout precondition lives
    in ``_ok_preflight`` (only the results pins need it).
    """
    (tmp_path / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    (tmp_path / "tmp").mkdir(exist_ok=True)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))
    monkeypatch.chdir(tmp_path)
    _FIXTURE_ROOTS[:] = [str(tmp_path).replace("\\", "/")]
    yield
    _FIXTURE_ROOTS.clear()


@pytest.fixture
def _ok_preflight(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stub only the preflight subprocess: an ok manifest, really saved.

    Also carries the git precondition: the results goldens pin
    ``framework.source == "git-describe"``, so clear the env override
    that would change it and skip (or fail under the git-guard
    requirement) outside a checkout. Scoped here so the list-tests,
    shard-units and normaliser cases still run without ``.git``.
    """
    monkeypatch.delenv("PKCS11_CHECK_FRAMEWORK_VERSION", raising=False)
    if not (_REPO_ROOT / ".git").exists():
        if os.environ.get("PKCS11_CHECK_REQUIRE_GIT_GUARDS") == "1":
            pytest.fail(
                "artifact-parity results pins require a git checkout "
                "(framework.source pin); see tests/_git_guard.py"
            )
        pytest.skip("artifact-parity results pins require a git checkout")

    def fake_run(
        module: Path,
        *,
        interface: str,
        slot: int,
        timeout: int,
        output_path: Path,
        counters: object = None,
    ) -> CapabilityManifest:
        manifest = CapabilityManifest(
            status="ok",
            module_path=str(module),
            requested_interface=interface,
            interface_version="3.2",
            slot_index=slot,
            slot_count=1,
            mechanisms=[],
        )
        save_manifest(Path(output_path), manifest)
        return manifest

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", fake_run)


def _run_healthy_results(
    tmp_path: Path, tree: Path, dummy_module: Path, mode: str
) -> dict[str, Any]:
    outdir = tmp_path / f"out-{mode}"
    outdir.mkdir(parents=True, exist_ok=True)
    results_path = outdir / "results.json"
    result = runner.invoke(
        app,
        [
            "test",
            str(tree),
            "--module",
            str(dummy_module),
            "--isolation",
            mode,
            "--output",
            "json",
            "--output-file",
            str(results_path),
            "--ignore-disabled-tests",
            "--state-file",
            str(outdir / "isolation-state.json"),
            "--policy-file",
            str(outdir / "isolation-policy.json"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert results_path.exists(), result.output
    return cast("dict[str, Any]", json.loads(results_path.read_text(encoding="utf-8")))


def test_list_tests_output_pin(tmp_path: Path) -> None:
    """Case 1: list-tests stdout on a synthetic three-file tree."""
    tree = _write_stub_tree(tmp_path)
    result = PIPED.invoke(app, ["list-tests", str(tree)])
    assert result.exit_code == 0, result.output
    # Stdout only, unfiltered: node-ids are the whole stdout contract, so
    # any stray line (or ids leaking to stderr) fails the pin.
    lines = [_normalize_text(line) for line in result.stdout.splitlines() if line.strip()]
    _assert_matches_golden("list-tests.json", lines)


def test_shard_units_output_pin(tmp_path: Path) -> None:
    """Case 2: shard-units --format json on the same tree."""
    tree = _write_stub_tree(tmp_path)
    result = PIPED.invoke(
        app,
        [
            "shard-units",
            "--shards",
            "2",
            "--testcases",
            str(tree),
            "--format",
            "json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    _assert_matches_golden("shard-units.json", _normalize(payload))


@pytest.mark.parametrize("mode", ["file", "none", "auto", "test"])
def test_healthy_results_pin(tmp_path: Path, _ok_preflight: None, mode: str) -> None:
    """Cases 3a-3d: healthy results.json per isolation mode, normalised."""
    tree = _write_stub_tree(tmp_path)
    dummy_module = tmp_path / "dummy.so"
    dummy_module.write_text("", encoding="utf-8")
    results = _run_healthy_results(tmp_path, tree, dummy_module, mode)
    assert results["summary"]["passed"] == 3, results["summary"]
    assert results["summary"]["incomplete"] is False
    # The volatile fields are dropped by normalisation, so assert their
    # presence/types here: shard balancing reads unit durations and a
    # producer that stopped writing them must not pass silently.
    for unit in results["units"]:
        assert isinstance(unit.get("duration_s"), (int, float)), unit
    run_block = results.get("run", {})
    assert isinstance(run_block.get("started_at"), str), run_block
    assert isinstance(run_block.get("finished_at"), str), run_block
    assert isinstance(run_block.get("wall_seconds"), (int, float)), run_block
    assert all(isinstance(each, str) and each for each in results["run_ids"]), results["run_ids"]
    _assert_matches_golden(f"results-{mode}.json", _normalize_results(results))


@pytest.mark.parametrize(
    ("raw", "want"),
    [
        ("/tmp/pytest-of-agent/pytest-0/t0/tests/test_a.py", "<TMP>/t0/tests/test_a.py"),
        ("/custom-tmp/pytest-of-agent/pytest-0/x", "<TMP>/x"),
        ("pytest-of-agent/pytest-0/x", "<TMP>/x"),
        (
            "C:/Users/runner/AppData/Local/Temp/pytest-of-runner/pytest-9/test_y",
            "<TMP>/test_y",
        ),
        ("/private/var/folders/ab/T/pytest-of-x/pytest-1/z", "<TMP>/z"),
        ("/tmp/fake-abc/mod.so", "<TMP>/mod.so"),
        (
            "cannot open /custom/pytest-of-a/pytest-0/x: ENOENT",
            "cannot open /custom/pytest-of-a/pytest-0/x: ENOENT",
        ),
        ("tmp0d0p1voc/stubs/test_alpha.py", "<TMP>/stubs/test_alpha.py"),
        ("/tmp/pytest-of-x/pytest-0/popen-gw0/test_y0/stubs/a.py", "<TMP>/stubs/a.py"),
        (
            "C:/Users/runner/AppData/Local/Temp/tmpabc123/file.py",
            "<TMP>/file.py",
        ),
        ("/var/folders/ab/cd/T/tmp123/file.py", "<TMP>/file.py"),
        ("error at /tmp/tmpabc123/file.py failed", "error at <TMP>/file.py failed"),
    ],
)
def test_normalize_text_temp_root_cases(raw: str, want: str) -> None:
    """The signed temp-root rule, asserted directly on the normaliser."""
    assert _normalize_text(raw) == want


def test_normalize_synthetic_shapes() -> None:
    """Multi-module tokenisation, by_round sorting, version comparison.

    The healthy goldens carry an empty by_module and a single by_round
    entry; these synthetic shapes pin the clauses the goldens cannot
    exercise (see the module docstring's accepted blind spots).
    """
    doc: dict[str, Any] = {
        "provenance": {
            "framework": {"version": "9.9", "dirty": True, "source": "git-describe"},
            "module": {
                "contract_version": "3.2",
                "file": {"basename": "real.so", "sha256": "x" * 64, "size_bytes": 42},
            },
        },
        "call_counters": {
            "by_module": {
                "total_calls": 8,
                "by_module": {
                    "/lib/b.so": {"total_calls": 5},
                    "/lib/a.so": {"total_calls": 3},
                },
            },
            "by_round": {"run-b": {"total_calls": 2}, "run-a": {"total_calls": 1}},
        },
    }
    normalised = _normalize_results(doc)
    by_module = normalised["call_counters"]["by_module"]["by_module"]
    assert by_module == {
        "<MODULE>": {"total_calls": 3},
        "<MODULE#2>": {"total_calls": 5},
    }
    assert normalised["call_counters"]["by_round"] == [
        {"total_calls": 1},
        {"total_calls": 2},
    ]
    # Contract/module versions are COMPARED, never dropped.
    assert normalised["provenance"]["module"]["contract_version"] == "3.2"
    assert normalised["provenance"]["framework"] == {"source": "git-describe"}
    assert normalised["provenance"]["module"]["file"] == {"basename": "<MODULE>"}
