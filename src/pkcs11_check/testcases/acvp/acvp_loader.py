"""ACVP test vector loader - adapter for NIST ACVP-Server JSON format.

ACVP format: each algorithm has prompt.json (inputs) + expectedResults.json (outputs).
This loader merges them into a unified list of test dicts.

Usage:
    from pkcs11_check.testcases.acvp.acvp_loader import load_acvp_vectors, ACVP_AVAILABLE

    if not ACVP_AVAILABLE:
        pytest.skip("ACVP vectors not cloned")

    vectors = load_acvp_vectors("SLH-DSA-SHA2-128s-sigGen")
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases.data import ACVP_DIR, load_json_cached

ACVP_AVAILABLE = ACVP_DIR.exists()


def has_direct_message(inp: dict[str, Any]) -> bool:
    """True when an ACVP input carries a direct one-shot message.

    One-shot digest needs a direct message. Large-data descriptors carry
    no "msg" and must not degrade into an empty-message case; a true
    empty AFT message can carry msg="" or the zero-bit placeholder "00".
    Check the declared bit count before deciding which bytes to use.
    """
    return "msg" in inp


def require_acvp_vectors() -> None:
    """Skip the calling test module when ACVP vectors are not present.

    Call this at the module scope of a *leaf test module* only. pytest catches a
    ``Skipped(allow_module_level=True)`` raised while it imports a test module
    during collection, marking that module skipped. Do NOT call it from a helper
    that is imported eagerly (a package ``__init__`` re-export, a ``conftest``, or
    a module one of those pulls in): the skip would then fire outside the
    collection path, where pytest does not catch it, and crash ``pytest.main()``
    instead of skipping (regression: tests/test_acvp_collection_no_data.py).
    """
    if not ACVP_AVAILABLE:
        pytest.skip(
            "ACVP vectors not cloned (run: pkcs11-check fetch-data acvp)",
            allow_module_level=True,
        )


def has_acvp_inputs(algorithm: str) -> bool:
    """True when pairable prompt/expectedResults inputs exist for an algorithm.

    Distinguishes an absent corpus (skip quietly) from a present-but-empty
    one (fixture drift, fail loud). A directory with no pairable files
    counts as absent: _pair_files yields nothing for it either. A suffix
    mismatch still raises from load_acvp_vectors before this is consulted
    (tier-2 R1, S75/F3).
    """
    vec_dir = _find_vector_dir(algorithm)
    if vec_dir is None:
        return False
    return bool(_pair_files(vec_dir, algorithm))


def _find_vector_dir(algorithm: str) -> Path | None:
    """Find the vector directory for an algorithm."""
    # ACVP_DIR already points to gen-val/json-files/
    candidate = ACVP_DIR / algorithm
    if candidate.exists():
        return candidate
    return None


def _file_suffix(path: Path, prefix: str) -> str:
    return path.stem.removeprefix(prefix)


def _pair_files(vec_dir: Path, algorithm: str) -> list[tuple[Path, Path]]:
    prompt_files = sorted(vec_dir.glob("prompt*.json"))
    result_files = sorted(vec_dir.glob("expectedResults*.json"))
    if not prompt_files and not result_files:
        return []
    prompts = {_file_suffix(pf, "prompt"): pf for pf in prompt_files}
    results = {_file_suffix(rf, "expectedResults"): rf for rf in result_files}
    if prompts.keys() != results.keys():
        raise ValueError(
            f"ACVP prompt/expectedResults file mismatch for {algorithm}: "
            f"prompt suffixes {sorted(prompts)} do not match "
            f"expectedResults suffixes {sorted(results)}"
        )
    return [
        (prompts[suffix], results[suffix])
        for suffix in sorted(prompts, key=lambda s: prompts[s].name)
    ]


def _require_int_id(entry: dict[str, Any], id_key: str, *, algorithm: str, context: str) -> int:
    entry_id = entry.get(id_key)
    if entry_id is None:
        raise ValueError(
            f"ACVP {id_key} missing in {context} for {algorithm}: prompt/expectedResults "
            "entries must carry a unique identifier to pair by identity"
        )
    if isinstance(entry_id, bool) or not isinstance(entry_id, int):
        raise ValueError(
            f"ACVP {id_key}={entry_id!r} in {context} for {algorithm} must be an int: "
            "bool/float/str identifiers do not pair by identity"
        )
    return entry_id


def _require_entries(
    doc: dict[str, Any], key: str, *, algorithm: str, context: str
) -> list[dict[str, Any]]:
    if key not in doc:
        raise ValueError(
            f"ACVP {key} missing in {context} for {algorithm}: "
            f"{key} must be a present list in each paired file/group"
        )
    value = doc[key]
    if not isinstance(value, list):
        raise ValueError(
            f"ACVP {key} in {context} for {algorithm} must be a list, got {type(value).__name__}"
        )
    for entry in value:
        if not isinstance(entry, dict):
            raise ValueError(
                f"ACVP {key} entries in {context} for {algorithm} must be JSON "
                f"objects, got {entry!r}"
            )
    return value


def _index_by_id(
    entries: list[dict[str, Any]], id_key: str, *, algorithm: str, context: str
) -> dict[int, dict[str, Any]]:
    index: dict[int, dict[str, Any]] = {}
    for entry in entries:
        entry_id = _require_int_id(entry, id_key, algorithm=algorithm, context=context)
        if entry_id in index:
            raise ValueError(f"ACVP duplicate {id_key}={entry_id!r} in {context} for {algorithm}")
        index[entry_id] = entry
    return index


#: The files of this family say ``pqgGen``.
_OTHER_MODE_UPSTREAM = frozenset({"DSA-PQGVer-1.0"})


def _is_valid_header_value(field: str, value: Any) -> bool:
    """True when a paired vector-set header carries a scalar of its kind."""
    if field in ("algorithm", "revision", "mode"):
        return isinstance(value, str)
    if field == "vsId":
        return isinstance(value, int) and not isinstance(value, bool)
    if field == "isSample":
        return isinstance(value, bool)
    return False


def require_explicit_test_passed(algorithm: str, tc_id: int, expected: dict[str, Any]) -> bool:
    """Read a selected validation vector's Boolean expected outcome without guessing."""
    outcome = expected.get("testPassed")
    if not isinstance(outcome, bool):
        raise ValueError(f"ACVP {algorithm} tcId={tc_id} requires a boolean testPassed")
    return outcome


def hex_field(
    algorithm: str, row: Mapping[str, Any], name: str, *, may_be_empty: bool = False
) -> bytes:
    """A field that the test needs. Without it the test would be missing and nobody told."""
    try:
        value = bytes.fromhex(row[name])
    except (KeyError, TypeError, ValueError):
        value = None
    if value is None or not (value or may_be_empty):
        raise ValueError(f"ACVP {algorithm} tcId={row.get('tcId')} has no usable {name}")
    return value


def decryption_must_work(algorithm: str, tc_id: int, expected: dict[str, Any]) -> bool:
    """Whether a decrypted row is right: it has the plaintext, or it says so itself."""
    if "testPassed" in expected or "pt" not in expected:
        return require_explicit_test_passed(algorithm, tc_id, expected)
    return True


def _letters(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _require_own_header(folder: str, header: dict[str, Any], file: Path) -> None:
    """Refuse a file of another algorithm: its right answers would blame a right module."""
    name, mode, revision = (header.get(key) for key in ("algorithm", "mode", "revision"))
    if not isinstance(name, str):
        return
    rest = _letters(folder)
    if revision is None:  # two families upstream do not name it
        rest, revision = _letters(folder.rpartition("-")[0]), ""
    start, end = _letters(name), _letters(str(revision))
    if rest.startswith(start) and rest.endswith(end) and len(rest) >= len(start) + len(end):
        between = rest[len(start) : len(rest) - len(end)]
        # The mode of a DRBG is not in the name of its folder.
        if between in ("", _letters(str(mode))) or folder in _OTHER_MODE_UPSTREAM:
            return
    raise ValueError(f"ACVP {file.name} in {folder} is for {name} {mode or ''} {revision}")


def load_acvp_vectors(algorithm: str) -> list[dict[str, Any]]:
    """Load ACVP vectors for an algorithm.

    Returns list of dicts with:
    - 'input': the prompt test case
    - 'expected': the expected result
    - 'group': the test group metadata
    - 'algorithm': algorithm name

    Prompt and expectedResults files, test groups (tgId) and tests (tcId)
    are paired by identity, preserving prompt order. A mismatched, partial
    or duplicated pair raises ValueError instead of silently presenting a
    wrong reference answer; an absent algorithm directory returns []. Each
    paired file must carry a present testGroups list and each group a present
    tests list; tgId/tcId must be true ints (bool/float/str ids never pair),
    and conflicting vector-set headers (algorithm, revision, vsId, mode,
    isSample) present on both paired files raise; a paired header must also
    be a valid scalar of its kind on each side (strings, a non-bool int
    vsId, a bool isSample) before equality is judged. Case IDs are unique
    across all groups of one vector set (one paired file), not across files.
    """
    vec_dir = _find_vector_dir(algorithm)
    if vec_dir is None:
        return []

    vectors: list[dict[str, Any]] = []
    for pf, rf in _pair_files(vec_dir, algorithm):
        prompt = load_json_cached(pf)
        results = load_json_cached(rf)
        if not isinstance(prompt, dict) or not isinstance(results, dict):
            raise ValueError(
                f"ACVP prompt/expectedResults documents must be JSON objects "
                f"for {algorithm}: {pf.name} / {rf.name}"
            )

        for field in ("algorithm", "revision", "vsId", "mode", "isSample"):
            if field in prompt and field in results:
                # A paired header must be a valid scalar on EACH side before
                # equality is judged: matching lists/dicts/None pair equal
                # today without ever being a real header value.
                valid = _is_valid_header_value(field, prompt[field]) and _is_valid_header_value(
                    field, results[field]
                )
                if (
                    not valid
                    or type(prompt[field]) is not type(results[field])
                    or prompt[field] != results[field]
                ):
                    raise ValueError(
                        f"ACVP vector-set mismatch for {algorithm}: {field} "
                        f"{prompt[field]!r} in prompt {pf.name} != {results[field]!r} "
                        f"in {rf.name}"
                    )
        _require_own_header(algorithm, prompt, pf)
        _require_own_header(algorithm, results, rf)

        p_groups = _require_entries(
            prompt, "testGroups", algorithm=algorithm, context=f"prompt {pf.name}"
        )
        r_groups = _require_entries(
            results, "testGroups", algorithm=algorithm, context=f"expectedResults {rf.name}"
        )
        expected_groups = _index_by_id(
            r_groups, "tgId", algorithm=algorithm, context=f"expectedResults {rf.name}"
        )
        seen_groups: set[int] = set()
        seen_cases: set[int] = set()
        for pg in p_groups:
            tg_id = _require_int_id(pg, "tgId", algorithm=algorithm, context=f"prompt {pf.name}")
            if tg_id in seen_groups:
                raise ValueError(
                    f"ACVP duplicate tgId={tg_id!r} in prompt {pf.name} for {algorithm}"
                )
            seen_groups.add(tg_id)
            rg = expected_groups.get(tg_id)
            if rg is None:
                raise ValueError(
                    f"ACVP tgId={tg_id!r} in prompt {pf.name} has no expectedResults "
                    f"mate in {rf.name} for {algorithm}"
                )
            # Merge metadata from both prompt and results groups
            group_meta = {k: v for k, v in pg.items() if k != "tests"}
            group_meta.update({k: v for k, v in rg.items() if k != "tests" and k not in group_meta})

            p_tests = _require_entries(
                pg,
                "tests",
                algorithm=algorithm,
                context=f"prompt {pf.name} tgId={tg_id!r}",
            )
            r_tests = _require_entries(
                rg,
                "tests",
                algorithm=algorithm,
                context=f"expectedResults {rf.name} tgId={tg_id!r}",
            )
            expected_tests = _index_by_id(
                r_tests,
                "tcId",
                algorithm=algorithm,
                context=f"expectedResults {rf.name} tgId={tg_id!r}",
            )
            for pt in p_tests:
                tc_id = _require_int_id(
                    pt,
                    "tcId",
                    algorithm=algorithm,
                    context=f"prompt {pf.name} tgId={tg_id!r}",
                )
                if tc_id in seen_cases:
                    raise ValueError(
                        f"ACVP duplicate tcId={tc_id!r} in prompt {pf.name} "
                        f"tgId={tg_id!r} for {algorithm}"
                    )
                seen_cases.add(tc_id)
                rt = expected_tests.pop(tc_id, None)
                if rt is None:
                    raise ValueError(
                        f"ACVP tcId={tc_id!r} in prompt {pf.name} tgId={tg_id!r} "
                        f"has no expectedResults mate in {rf.name} for {algorithm}"
                    )
                merged: dict[str, Any] = {
                    "input": pt,
                    "expected": rt,
                    "group": group_meta,
                    "algorithm": algorithm,
                }
                merged["_source"] = f"acvp:{algorithm}"
                merged["_vector_id"] = f"tcId={pt.get('tcId')}"
                vectors.append(merged)
            if expected_tests:
                raise ValueError(
                    f"ACVP tcId values {sorted(expected_tests, key=repr)} in expectedResults "
                    f"{rf.name} tgId={tg_id!r} have no prompt mate for {algorithm}"
                )
        unused_groups = set(expected_groups) - seen_groups
        if unused_groups:
            raise ValueError(
                f"ACVP tgId values {sorted(unused_groups, key=repr)} in expectedResults "
                f"{rf.name} have no prompt mate for {algorithm}"
            )

    return vectors


def list_acvp_algorithms() -> list[str]:
    """List available ACVP algorithm directories."""
    if not ACVP_AVAILABLE:
        return []
    return sorted(d.name for d in ACVP_DIR.iterdir() if d.is_dir())
