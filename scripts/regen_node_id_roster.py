#!/usr/bin/env python3
"""Regenerate a pinned node-id roster for the stability guard.

Run once per release from a clean tree at the tag::

    uv run --frozen --no-sync python scripts/regen_node_id_roster.py \\
        --tag vX.Y.Z --out tests/_node_id_roster.vX_Y_Z.json

The script pins the same inputs the guard uses (empty vector data, no
provider module, disabled nodes included, ambient collection env
scrubbed) and writes ``json.dumps(roster, indent=1) + "\\n"`` with keys
``tag``/``inputs``/``nodeids``/``roster_schema`` and sorted unique
``testcases/``-rooted ids. After regenerating, review the diff against
the previous roster (param-id churn across pytest versions is expected
and unenforced; the test-level delta must be covered by
``node-id-renames.json`` records), commit the new file WITHOUT deleting
historical rosters, and verify the guard passes.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Must match tests/test_node_id_stability.py::_SCRUBBED_COLLECTION_ENV minus
# PKCS11_CHECK_DATA_DIR (set below, not scrubbed). The roundtrip test pins
# script output against the guard's live collection, so drift fails loudly.
_SCRUBBED = (
    "PYTEST_ADDOPTS",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    "PYTEST_PLUGINS",
    "PKCS11_CHECK_SELECTION_MANIFEST",
    "PKCS11_CHECK_DESELECT_FILE",
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Regenerate a node-id roster.")
    parser.add_argument("--tag", required=True, help="Release tag, e.g. v0.3.5")
    parser.add_argument("--out", required=True, help="Roster file to write")
    args = parser.parse_args()

    for var in _SCRUBBED:
        os.environ.pop(var, None)
    # Resolve --out BEFORE the chdir: a relative path belongs to the
    # caller's cwd, not the repo root.
    out_path = Path(args.out).resolve()
    tmpdir = tempfile.TemporaryDirectory(prefix="roster-nodata-")
    os.environ["PKCS11_CHECK_DATA_DIR"] = tmpdir.name
    os.chdir(REPO_ROOT)
    sys.path.insert(0, str(REPO_ROOT / "src"))

    from pkcs11_check.cli.list_tests_cmd import enumerate_nodeids
    from pkcs11_check.core import nodeids

    collected = {
        nodeids.testcases_tail(n)
        for n in enumerate_nodeids(
            [],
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
    }
    # Static supplement for files pytest cannot collect under the pinned
    # inputs (module-level skip on missing vector data). Same rule as the
    # guard; the roundtrip test pins script output against it.
    testcases_root = REPO_ROOT / "src" / "pkcs11_check" / "testcases"
    for path in nodeids.files_without_collected_ids(collected, testcases_root):
        rel = "testcases/" + path.relative_to(testcases_root).as_posix()
        collected.update(nodeids.ast_test_ids(path, rel))
    ids = sorted(collected)
    if not ids:
        print("refusing to write an empty roster (broken collection?)", file=sys.stderr)
        return 1
    import pytest

    roster = {
        "tag": args.tag,
        "inputs": {
            "data_dir": "empty",
            "module": None,
            "include_disabled": True,
            # Must match the genesis roster's string: provenance is
            # informational (the guard asserts only the semantic triple)
            # but byte-reproducibility starts here.
            "collector": "pytest --collect-only",
            "pytest": pytest.__version__,
        },
        "nodeids": ids,
        "roster_schema": 1,
    }
    out_path.write_text(json.dumps(roster, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {len(ids)} ids to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
