"""AEAD decrypt registration cost and disposition guards.

Registration runs in a fresh interpreter over synthetic corpora. The
probe counts prompt ``tcId`` lookups by algorithm: quadrupling the rows
may grow lookups only linearly (index construction plus slack), never
quadratically. Row identities and per-row dispositions must survive
unchanged. No provider and no cryptographic operation is involved.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_ALGORITHMS = ("CCM", "CCM-ECMA", "GCM", "GCM-SIV")
_ROOT = Path(__file__).resolve().parents[1]

_PROBE = """
from collections import Counter
import json
from pkcs11_check.testcases.acvp import acvp_loader as reader

lookups = Counter()
loaded = reader.load_json_cached

def counting_load(path):
    data = loaded(path)
    if path.name != "prompt.json":
        return data
    algorithm = path.parent.name
    class Row(dict):
        def get(self, name, default=None):
            if name == "tcId":
                lookups[algorithm] += 1
            return super().get(name, default)
        def __getitem__(self, name):
            if name == "tcId":
                lookups[algorithm] += 1
            return super().__getitem__(name)
    groups = []
    for group in data["testGroups"]:
        groups.append({**group, "tests": [Row(row) for row in group["tests"]]})
    return {**data, "testGroups": groups}

reader.load_json_cached = counting_load
from pkcs11_check.testcases.acvp.aes import test_ccm as ccm
from pkcs11_check.testcases.acvp.aes import test_gcm as gcm

summary = {}
for name, cases in (
    ("CCM", ccm._CCM_DECRYPT_VECTORS),
    ("CCM-ECMA", ccm._CCM_ECMA_DECRYPT_VECTORS),
    ("GCM", gcm._GCM_DECRYPT_VECTORS),
    ("GCM-SIV", gcm._GCM_SIV_DECRYPT_VECTORS),
):
    summary[name] = {
        "lookups": lookups[f"ACVP-AES-{name}-1.0"],
        "rows": [
            [vec_id, vec["_vector_id"], vec["_source"], vec["test_passed"]]
            for vec_id, vec in cases
        ],
    }
print(json.dumps(summary))
"""


def _run_probe(data_dir: Path, size: int) -> dict[str, Any]:
    for name in _ALGORITHMS:
        folder = data_dir / "acvp" / "gen-val" / "json-files" / f"ACVP-AES-{name}-1.0"
        folder.mkdir(parents=True)
        # Registration fields only. ECMA carries a formatted B0 block.
        iv_hex = ("19" + "00" * 13 + "0001") if name == "CCM-ECMA" else "00" * 13
        common = {
            "key": "00" * 16,
            "iv": iv_hex,
            "ct": "00" * 9,
            "tag": "00" * 8,
            "aad": "",
        }
        prompt_tests = []
        answer_tests = []
        for index in range(size):
            tc_id = 2 * index + 1
            prompt_tests.append({"tcId": tc_id, **common})
            disposition = (
                {"testPassed": False},
                {"pt": "00"},
                {"pt": "00", "testPassed": True},
            )[index % 3]
            answer_tests.append({"tcId": tc_id, **disposition})
        prompt_group = {
            "tgId": 1,
            "direction": "decrypt",
            "tagLen": 64,
            "ivLen": 104,
            "tests": prompt_tests,
        }
        answer_group = {"tgId": 1, "tests": answer_tests}
        for filename, group in (
            ("prompt.json", prompt_group),
            ("expectedResults.json", answer_group),
        ):
            (folder / filename).write_text(json.dumps({"testGroups": [group]}), encoding="utf-8")
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "LANG") if key in os.environ}
    # Windows ignores HOME for home-dir resolution (USERPROFILE, else
    # HOMEDRIVE+HOMEPATH); without USERPROFILE Path.home() raises at
    # import of pkcs11_check.testcases.data. Point both at the hermetic tmp.
    env.update(
        HOME=str(data_dir),
        USERPROFILE=str(data_dir),
        PYTHONPATH=str(_ROOT / "src"),
        PKCS11_CHECK_DATA_DIR=str(data_dir),
    )
    result = subprocess.run(
        [sys.executable, "-B", "-c", _PROBE],
        cwd=_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    summary: dict[str, Any] = json.loads(result.stdout)
    return summary


@pytest.fixture(scope="module")
def observed(tmp_path_factory: pytest.TempPathFactory) -> dict[int, dict[str, Any]]:
    return {size: _run_probe(tmp_path_factory.mktemp(f"rows_{size}"), size) for size in (12, 48)}


@pytest.mark.parametrize("name", _ALGORITHMS)
def test_decrypt_lookup_growth_is_linear(observed: dict[int, dict[str, Any]], name: str) -> None:
    small = observed[12][name]["lookups"]
    large = observed[48][name]["lookups"]
    assert small > 0, "probe no longer observes prompt IDs"
    assert large <= 5 * small, f"{name}: quadratic decrypt registration"


@pytest.mark.parametrize("name", _ALGORITHMS)
def test_decrypt_rows_keep_identity_and_disposition(
    observed: dict[int, dict[str, Any]], name: str
) -> None:
    for size, summary in observed.items():
        expected = [
            [
                f"AES-dec-tc{2 * index + 1}",
                f"tcId={2 * index + 1}",
                f"acvp:ACVP-AES-{name}-1.0",
                index % 3 != 0,
            ]
            for index in range(size)
        ]
        assert summary[name]["rows"] == expected
