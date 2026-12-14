"""One-shot digest selection must not turn an LDT descriptor into a case.

An actual empty AFT message is a real one-shot input. A large-data
descriptor (no direct message) is a different group shape and must not
be collected as another empty-message case in either SHA-3 entry point.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from pkcs11_check.core.collection import collect_pytest_item_metadata

_ACVP_DIR = Path(__file__).resolve().parents[1] / "src" / "pkcs11_check" / "testcases" / "acvp"


def _write_corpus(root: Path, mixed: bool) -> Path:
    folder = root / "acvp" / "gen-val" / "json-files" / "SHA3-256-2.0"
    folder.mkdir(parents=True)
    prompt_groups = [
        {
            "tgId": 1,
            "testType": "AFT",
            "tests": [
                {"tcId": 1, "msg": "", "len": 0},
                {"tcId": 2, "msg": "41", "len": 8},
            ],
        }
    ]
    answer_groups = [
        {
            "tgId": 1,
            "tests": [
                {"tcId": 1, "md": hashlib.sha3_256(b"").hexdigest()},
                {"tcId": 2, "md": hashlib.sha3_256(b"A").hexdigest()},
            ],
        }
    ]
    if mixed:
        prompt_groups.append(
            {
                "tgId": 2,
                "testType": "LDT",
                "tests": [
                    {
                        "tcId": 3,
                        "largeMsg": {
                            "content": "41",
                            "contentLength": 8,
                            "fullLength": 16,
                            "expansionTechnique": "repeating",
                        },
                    }
                ],
            }
        )
        answer_groups.append(
            {
                "tgId": 2,
                "tests": [{"tcId": 3, "md": hashlib.sha3_256(b"AA").hexdigest()}],
            }
        )
    for filename, groups in (
        ("prompt.json", prompt_groups),
        ("expectedResults.json", answer_groups),
    ):
        (folder / filename).write_text(json.dumps({"testGroups": groups}), encoding="utf-8")
    return folder


@pytest.mark.parametrize("lane", ["test_acvp_hash", "test_acvp_sha3"])
@pytest.mark.parametrize("mixed", [False, True], ids=("aft-only", "mixed-ldt"))
def test_only_direct_aft_cases_collected(tmp_path: Path, lane: str, mixed: bool) -> None:
    _write_corpus(tmp_path, mixed)
    env = dict(
        os.environ,
        PKCS11_CHECK_DATA_DIR=str(tmp_path),
        PKCS11_CHECK_NO_COLLECTION_CACHE="1",
    )
    target = f"{_ACVP_DIR / (lane + '.py')}::{lane}"
    items = collect_pytest_item_metadata([target], [], env=env)
    collected = sorted(item.nodeid.split("::")[-1] for item in items)
    assert collected == [
        f"{lane}[SHA3-256-2.0-tc1]",
        f"{lane}[SHA3-256-2.0-tc2]",
    ]
