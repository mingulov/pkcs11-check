"""Offline loader contract: never present a wrong or partial SHA-256 reference as complete."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases.acvp import acvp_loader

ALGORITHM = "SHA2-256-1.0"


def _documents() -> tuple[dict[str, Any], dict[str, Any]]:
    prompt: dict[str, Any] = {
        "algorithm": "SHA2-256",
        "revision": "1.0",
        "vsId": 3,
        "testGroups": [],
    }
    answer: dict[str, Any] = {**prompt, "testGroups": []}
    for group, ids in ((7, [1, 2]), (9, [3])):
        source: dict[str, Any] = {"tgId": group, "testType": "AFT", "tests": []}
        target: dict[str, Any] = {"tgId": group, "tests": []}
        for n in ids:
            msg = bytes([n])
            source["tests"].append({"tcId": n, "msg": msg.hex(), "len": 8})
            target["tests"].append({"tcId": n, "md": sha256(msg).hexdigest()})
        prompt["testGroups"].append(source)
        answer["testGroups"].append(target)
    return prompt, answer


@pytest.mark.parametrize(
    "case",
    ["ordered", "case-order", "group-order", "case-tail", "group-tail", "duplicate", "file-gap"],
)
def test_acvp_reference_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: str
) -> None:
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    directory = tmp_path / ALGORITHM
    directory.mkdir()
    prompt, answer = _documents()
    groups = answer["testGroups"]
    if case == "case-order":
        groups[0]["tests"].reverse()
    elif case == "group-order":
        groups.reverse()
    elif case == "case-tail":
        groups[0]["tests"].pop()
    elif case == "group-tail":
        groups.pop()
    elif case == "duplicate":
        groups[0]["tests"][1] = groups[0]["tests"][0]
    elif case == "file-gap":
        (directory / "prompt2.json").write_text(json.dumps({**prompt, "vsId": 4}), encoding="utf-8")
    (directory / "prompt.json").write_text(json.dumps(prompt), encoding="utf-8")
    (directory / "expectedResults.json").write_text(json.dumps(answer), encoding="utf-8")

    try:
        rows = acvp_loader.load_acvp_vectors(ALGORITHM)
    except ValueError as exc:
        # Either match by identity or reject a changed pair explicitly at the loader boundary.
        assert case != "ordered"
        assert any(token in str(exc).casefold() for token in ("acvp", "tcid", "tgid", "prompt"))
        return
    if case not in {"ordered", "case-order", "group-order"}:
        pytest.fail("partial or ambiguous fixture was silently accepted")

    refs = [(r["group"]["tgId"], r["input"]["tcId"], r["expected"]["tcId"]) for r in rows]
    assert refs == [(7, 1, 1), (7, 2, 2), (9, 3, 3)], "wrong ACVP reference pairing"
    for row in rows:
        msg = bytes.fromhex(row["input"]["msg"])
        assert sha256(msg).hexdigest() == row["expected"]["md"]


@pytest.mark.parametrize(
    ("folder", "algorithm", "mode", "revision", "right"),
    [
        ("SHA2-512-224-1.0", "SHA2-512/224", None, "1.0", True),
        ("SHA2-512-224-1.0", "SHA2-512", None, "1.0", False),
        ("SHA2-256-1.0", "SHA3-256", None, "2.0", False),
        ("SHA3-256-1.0", "SHA3-256", None, "2.0", False),
        ("RSA-SigVer-FIPS186-5", "RSA", "sigVer", "FIPS186-5", True),
        ("RSA-SigVer-FIPS186-5", "RSA", "sigGen", "FIPS186-5", False),
        ("RSA-SigVer-FIPS186-5", "RSA", "sigVer", "FIPS186-4", False),
        ("ACVP-AES-GCM-SIV-1.0", "ACVP-AES-GCM-SIV", None, None, True),
        ("ACVP-AES-GCM-SIV-1.0", "ACVP-AES-GCM", None, "1.0", False),
        ("ctrDRBG-1.0", "ctrDRBG", "AES-128", "1.0", True),
        ("DSA-PQGVer-1.0", "DSA", "pqgGen", "1.0", True),
    ],
)
def test_the_files_of_another_algorithm_are_refused(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    folder: str,
    algorithm: str,
    mode: str | None,
    revision: str | None,
    right: bool,
) -> None:
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    (tmp_path / folder).mkdir()
    header = {"algorithm": algorithm, "mode": mode, "revision": revision, "testGroups": []}
    text = json.dumps({name: value for name, value in header.items() if value is not None})
    for name in ("prompt.json", "expectedResults.json"):
        (tmp_path / folder / name).write_text(text, encoding="utf-8")
    if right:
        assert acvp_loader.load_acvp_vectors(folder) == []
    else:
        with pytest.raises(ValueError, match=f"{folder} is for {algorithm}"):
            acvp_loader.load_acvp_vectors(folder)


def test_absent_optional_corpus_remains_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    assert acvp_loader.load_acvp_vectors(ALGORITHM) == []


def _load_pair(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    prompt: dict[str, Any],
    answer: dict[str, Any],
) -> list[dict[str, Any]]:
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    directory = tmp_path / ALGORITHM
    directory.mkdir(exist_ok=True)
    (directory / "prompt.json").write_text(json.dumps(prompt), encoding="utf-8")
    (directory / "expectedResults.json").write_text(json.dumps(answer), encoding="utf-8")
    return acvp_loader.load_acvp_vectors(ALGORITHM)


_ABSENT: Any = object()


def _minimal_pair(
    *,
    tg_prompt: Any = 7,
    tg_expected: Any = 7,
    tc_prompt: Any = 2,
    tc_expected: Any = 2,
    vs_prompt: Any = 3,
    vs_expected: Any = 3,
    mode_prompt: Any = _ABSENT,
    mode_expected: Any = _ABSENT,
    is_sample_prompt: Any = _ABSENT,
    is_sample_expected: Any = _ABSENT,
) -> tuple[dict[str, Any], dict[str, Any]]:
    prompt: dict[str, Any] = {
        "algorithm": "SHA2-256",
        "revision": "1.0",
        "vsId": vs_prompt,
        "testGroups": [{"tgId": tg_prompt, "tests": [{"tcId": tc_prompt, "msg": "00"}]}],
    }
    answer: dict[str, Any] = {
        "algorithm": "SHA2-256",
        "revision": "1.0",
        "vsId": vs_expected,
        "testGroups": [{"tgId": tg_expected, "tests": [{"tcId": tc_expected, "md": "00"}]}],
    }
    if mode_prompt is not _ABSENT:
        prompt["mode"] = mode_prompt
    if mode_expected is not _ABSENT:
        answer["mode"] = mode_expected
    if is_sample_prompt is not _ABSENT:
        prompt["isSample"] = is_sample_prompt
    if is_sample_expected is not _ABSENT:
        answer["isSample"] = is_sample_expected
    return prompt, answer


def test_missing_testgroups_both_sides_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    prompt, answer = _minimal_pair()
    del prompt["testGroups"]
    del answer["testGroups"]
    with pytest.raises(ValueError, match="testGroups"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


@pytest.mark.parametrize("side", ["prompt", "expected"])
def test_missing_testgroups_one_side_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, side: str
) -> None:
    prompt, answer = _minimal_pair()
    if side == "prompt":
        del prompt["testGroups"]
    else:
        del answer["testGroups"]
    with pytest.raises(ValueError, match="testGroups|tgId"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


@pytest.mark.parametrize("bad", [None, {}, "groups", 3])
@pytest.mark.parametrize("side", ["prompt", "expected"])
def test_non_list_testgroups_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad: Any, side: str
) -> None:
    prompt, answer = _minimal_pair()
    if side == "prompt":
        prompt["testGroups"] = bad
    else:
        answer["testGroups"] = bad
    with pytest.raises(ValueError, match="testGroups"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


def test_empty_testgroups_list_is_valid(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prompt, answer = _minimal_pair()
    prompt["testGroups"] = []
    answer["testGroups"] = []
    assert _load_pair(monkeypatch, tmp_path, prompt, answer) == []


def test_missing_tests_both_sides_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prompt, answer = _minimal_pair()
    del prompt["testGroups"][0]["tests"]
    del answer["testGroups"][0]["tests"]
    with pytest.raises(ValueError, match="tests"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


@pytest.mark.parametrize("bad", [None, {}, "tests", 3])
@pytest.mark.parametrize("side", ["prompt", "expected"])
def test_non_list_tests_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad: Any, side: str
) -> None:
    prompt, answer = _minimal_pair()
    if side == "prompt":
        prompt["testGroups"][0]["tests"] = bad
    else:
        answer["testGroups"][0]["tests"] = bad
    with pytest.raises(ValueError, match="tests"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


def test_non_dict_group_entry_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prompt, answer = _minimal_pair()
    prompt["testGroups"] = [1]
    with pytest.raises(ValueError, match="testGroups"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


def test_non_dict_test_entry_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prompt, answer = _minimal_pair()
    prompt["testGroups"][0]["tests"] = [1]
    with pytest.raises(ValueError, match="tests"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


@pytest.mark.parametrize(
    "tg_prompt,tg_expected",
    [(True, 1), (1, True), (True, True), (1.0, 1), (1, 1.0), ("1", 1), (1, "1")],
)
def test_tgid_must_be_true_int(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tg_prompt: Any, tg_expected: Any
) -> None:
    prompt, answer = _minimal_pair(tg_prompt=tg_prompt, tg_expected=tg_expected)
    with pytest.raises(ValueError, match="tgId"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


@pytest.mark.parametrize(
    "tc_prompt,tc_expected",
    [(2, 2.0), (2.0, 2), (2.0, 2.0), ("2", 2), (2, "2"), (True, True), (2, True)],
)
def test_tcid_must_be_true_int(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tc_prompt: Any, tc_expected: Any
) -> None:
    prompt, answer = _minimal_pair(tc_prompt=tc_prompt, tc_expected=tc_expected)
    with pytest.raises(ValueError, match="tcId"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


@pytest.mark.parametrize("vs_prompt,vs_expected", [(3, 4), (3, 3.0), (3, "3"), (True, 1)])
def test_conflicting_vsid_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, vs_prompt: Any, vs_expected: Any
) -> None:
    prompt, answer = _minimal_pair(vs_prompt=vs_prompt, vs_expected=vs_expected)
    with pytest.raises(ValueError, match="vsId"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


@pytest.mark.parametrize("side", ["prompt", "expected", "both"])
def test_absent_vsid_does_not_raise(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, side: str
) -> None:
    prompt, answer = _minimal_pair()
    if side in {"prompt", "both"}:
        del prompt["vsId"]
    if side in {"expected", "both"}:
        del answer["vsId"]
    rows = _load_pair(monkeypatch, tmp_path, prompt, answer)
    assert len(rows) == 1


@pytest.mark.parametrize(
    "mode_prompt,mode_expected",
    [
        ("sigGen", "sigVer"),
        ("sigGen", 1),
        (1, "1"),
        (1, 1.0),
        (True, 1),
        (None, "sigGen"),
    ],
)
def test_conflicting_mode_raises(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    mode_prompt: Any,
    mode_expected: Any,
) -> None:
    prompt, answer = _minimal_pair(mode_prompt=mode_prompt, mode_expected=mode_expected)
    with pytest.raises(ValueError, match="mode"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


def test_matching_mode_does_not_raise(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prompt, answer = _minimal_pair(mode_prompt="sigVer", mode_expected="sigVer")
    rows = _load_pair(monkeypatch, tmp_path, prompt, answer)
    assert len(rows) == 1


@pytest.mark.parametrize("side", ["prompt", "expected", "both"])
def test_absent_mode_does_not_raise(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, side: str
) -> None:
    prompt, answer = _minimal_pair(
        mode_prompt=_ABSENT if side == "prompt" else "sigGen",
        mode_expected=_ABSENT if side == "expected" else "sigGen",
    )
    if side == "both":
        prompt, answer = _minimal_pair()
    rows = _load_pair(monkeypatch, tmp_path, prompt, answer)
    assert len(rows) == 1


@pytest.mark.parametrize(
    "sample_prompt,sample_expected",
    [(True, False), (False, True), (1, True), (True, 1), ("true", True)],
)
def test_conflicting_is_sample_raises(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    sample_prompt: Any,
    sample_expected: Any,
) -> None:
    prompt, answer = _minimal_pair(
        is_sample_prompt=sample_prompt, is_sample_expected=sample_expected
    )
    with pytest.raises(ValueError, match="isSample"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


def test_matching_is_sample_does_not_raise(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prompt, answer = _minimal_pair(is_sample_prompt=True, is_sample_expected=True)
    rows = _load_pair(monkeypatch, tmp_path, prompt, answer)
    assert len(rows) == 1


@pytest.mark.parametrize(
    ("field", "prompt_value", "expected_value"),
    [
        ("mode", [True], [1]),
        ("mode", None, None),
        ("algorithm", {}, {}),
        ("algorithm", 1, 1),
        ("revision", {}, {}),
        ("revision", 2.0, 2.0),
        ("vsId", None, None),
        ("vsId", "3", "3"),
        ("vsId", 3.0, 3.0),
        ("vsId", True, True),
        ("isSample", [True], [True]),
        ("isSample", 1, 1),
    ],
    ids=[
        "mode-list",
        "mode-none",
        "algorithm-dict",
        "algorithm-int",
        "revision-dict",
        "revision-float",
        "vsid-none",
        "vsid-string",
        "vsid-float",
        "vsid-bool",
        "issample-list",
        "issample-int",
    ],
)
def test_matching_malformed_header_raises(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    field: str,
    prompt_value: Any,
    expected_value: Any,
) -> None:
    """Equal-but-malformed paired headers never pair (W4 header validity).

    Type equality between the two sides does not establish a valid scalar
    header: algorithm/revision/mode must be strings, vsId a non-bool int,
    and isSample a bool, on EACH paired side, before equality is judged.
    """
    prompt, answer = _minimal_pair()
    prompt[field] = prompt_value
    answer[field] = expected_value
    with pytest.raises(ValueError, match=field):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


def test_unpaired_malformed_header_does_not_raise(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A header present on one side only is not paired, so it cannot conflict."""
    prompt, answer = _minimal_pair()
    prompt["vsId"] = None
    del answer["vsId"]
    rows = _load_pair(monkeypatch, tmp_path, prompt, answer)
    assert len(rows) == 1


@pytest.mark.parametrize("side", ["prompt", "expected", "both"])
def test_absent_is_sample_does_not_raise(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, side: str
) -> None:
    prompt, answer = _minimal_pair(
        is_sample_prompt=_ABSENT if side == "prompt" else True,
        is_sample_expected=_ABSENT if side == "expected" else True,
    )
    if side == "both":
        prompt, answer = _minimal_pair()
    rows = _load_pair(monkeypatch, tmp_path, prompt, answer)
    assert len(rows) == 1


def test_repeated_case_id_in_one_vector_set_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    prompt, answer = _documents()
    # Both SHA-256 cases still have the correct answer for their own input,
    # but two distinct groups in the same vector set now claim case 1.
    prompt["testGroups"][1]["tests"][0]["tcId"] = 1
    answer["testGroups"][1]["tests"][0]["tcId"] = 1
    with pytest.raises(ValueError, match=r"duplicate tcId=1.*tgId=9"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


def test_answer_from_a_different_group_does_not_count_as_matched(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    prompt, answer = _documents()
    first_answer, second_group = answer["testGroups"]
    second_group["tests"].append(first_answer["tests"][0].copy())
    with pytest.raises(ValueError, match=r"tcId values \[1\].*tgId=9.*no prompt mate"):
        _load_pair(monkeypatch, tmp_path, prompt, answer)


def test_case_numbers_can_restart_in_a_new_vector_set(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    prompt, answer = _documents()
    answer["testGroups"][0]["tests"].reverse()
    second_prompt, second_answer = _documents()
    second_prompt["vsId"] = second_answer["vsId"] = 4
    second_prompt["testGroups"][0]["tests"][0]["msg"] = "61"
    second_answer["testGroups"][0]["tests"][0]["md"] = (
        "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
    )
    directory = tmp_path / ALGORITHM
    directory.mkdir()
    (directory / "prompt2.json").write_text(json.dumps(second_prompt), encoding="utf-8")
    (directory / "expectedResults2.json").write_text(json.dumps(second_answer), encoding="utf-8")

    rows = _load_pair(monkeypatch, tmp_path, prompt, answer)
    assert [(row["group"]["tgId"], row["input"]["tcId"]) for row in rows] == [
        (7, 1),
        (7, 2),
        (9, 3),
        (7, 1),
        (7, 2),
        (9, 3),
    ]
    assert [row["input"]["msg"] for row in rows] == ["01", "02", "03", "61", "02", "03"]
    for row in rows:
        digest = sha256(bytes.fromhex(row["input"]["msg"])).hexdigest()
        assert row["expected"]["md"] == digest
        assert row["_source"] == f"acvp:{ALGORITHM}"
        assert row["_vector_id"] == f"tcId={row['input']['tcId']}"
