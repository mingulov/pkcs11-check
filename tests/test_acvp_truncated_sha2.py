"""Meta controls for official SHA-512 truncated families. No provider."""

from __future__ import annotations

import ctypes
import hashlib
import importlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.core.corpus_witness import acvp_dependencies, missing_corpus_witnesses
from pkcs11_check.raw.types_std import (
    CK_MECHANISM,
    CK_ULONG,
    CKM_SHA512_224,
    CKM_SHA512_256,
    CKR_ARGUMENTS_BAD,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases import data
from pkcs11_check.testcases.acvp import _truncated_sha2_runner as runner
from pkcs11_check.testcases.acvp import acvp_loader

ACVP = "acvp"
ACVP_PATH = "pkcs11_check.testcases.acvp"
TESTCASES_ROOT = Path(acvp_loader.__file__).resolve().parents[1]
# Fixed SHA-512/t answers; taking a prefix of plain SHA-512 is incorrect.
ANSWERS = {
    224: {
        1: "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4",
        3: "8c102a58c42dd38d59efdcaacc61edb71733bcbc019694e48a743ce2",
        4: "1442c9bb3746dcdbc7e67b47dcfbb1d52e51e859283e8113eee812f9",
    },
    256: {
        1: "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
        3: "6efd3ee34bcd6b936656d1b9569549e351741267b2716ea396f806a4d6d2b076",
        4: "497149e6efaddbfd2f2ffb801be79d6a3262bc2a60af2122599b2068fd1c6a6d",
    },
}


def _pinned_shape(destination: Path, bits: int) -> tuple[Path, dict[int, bytes]]:
    folder = destination / f"SHA2-512-{bits}-1.0"
    folder.mkdir(parents=True)
    records = {1: b"", 3: b"xyz", 4: b"m" * 243}
    expected = {tc_id: bytes.fromhex(answer) for tc_id, answer in ANSWERS[bits].items()}
    prompts: list[dict[str, Any]] = [
        {"tcId": 2, "len": 1, "msg": "80"},
        *[
            {"tcId": tc_id, "len": len(msg) * 8, "msg": msg.hex() or "00"}
            for tc_id, msg in records.items()
        ],
    ]
    outputs = [{"tcId": 2, "md": "00" * (bits // 8)}]
    outputs += [{"tcId": tc_id, "md": answer.hex()} for tc_id, answer in expected.items()]
    prompt = {"testGroups": [{"tgId": 1, "testType": "AFT", "tests": prompts}]}
    answer = {"testGroups": [{"tgId": 1, "tests": list(reversed(outputs))}]}
    (folder / "prompt.json").write_text(json.dumps(prompt), encoding="utf-8")
    (folder / "expectedResults.json").write_text(json.dumps(answer), encoding="utf-8")
    return folder, expected


def _load_leaf(monkeypatch: pytest.MonkeyPatch, vectors: Path, bits: int) -> Any:
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", vectors)
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    monkeypatch.setattr(data, "_vector_cache_dir", lambda: None)
    name = f"{ACVP_PATH}.test_acvp_sha512_{bits}"
    monkeypatch.delitem(sys.modules, name, raising=False)
    try:
        return importlib.import_module(name)._VECTORS
    finally:
        sys.modules.pop(name, None)


@pytest.mark.parametrize("bits", [224, 256])
def test_truncated_digest_requires_only_its_own_corpus_and_keeps_case_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bits: int
) -> None:
    vectors = tmp_path / ACVP / "gen-val" / "json-files"
    folder, expected = _pinned_shape(vectors, bits)
    leaf = f"test_acvp_sha512_{bits}"
    filename = f"{ACVP}/{leaf}.py"
    other = f"{ACVP}/test_acvp_sha512_{256 if bits == 224 else 224}.py"
    deps = acvp_dependencies((TESTCASES_ROOT / filename).read_text(encoding="utf-8"))
    assert deps.pairs == (folder.name,) and not deps.unresolved and not deps.projections
    assert not missing_corpus_witnesses(
        root=TESTCASES_ROOT, data_dir=tmp_path, selected_files={filename}
    )
    missing = missing_corpus_witnesses(
        root=TESTCASES_ROOT, data_dir=tmp_path, selected_files={other}
    )
    assert len(missing) == 1 and "SHA2-512-" in missing[0] and folder.name not in missing[0]
    cases = _load_leaf(monkeypatch, vectors, bits)
    assert [row["tc_id"] for _, row in cases] == [1, 3, 4]
    for label, row in cases:
        tc_id = row["tc_id"]
        assert row["expected_md"] == expected[tc_id] and len(expected[tc_id]) == bits // 8
        assert row["_source"] == f"acvp:{folder.name}" and row["_vector_id"] == f"tcId={tc_id}"
        assert label == f"{folder.name}-tc{tc_id}"


@pytest.mark.parametrize("bits", [224, 256])
@pytest.mark.parametrize("shape", ["missing", "empty", "bit-only"])
def test_truncated_digest_does_not_collect_a_placeholder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bits: int, shape: str
) -> None:
    vectors = tmp_path / ACVP / "gen-val" / "json-files"
    vectors.mkdir(parents=True)
    family = f"SHA2-512-{bits}-1.0"
    if shape != "missing":
        folder = vectors / family
        folder.mkdir()
        prompt = {"testGroups": []}
        answer = {"testGroups": []}
        if shape == "bit-only":
            prompt["testGroups"].append(
                {"tgId": 1, "testType": "AFT", "tests": [{"tcId": 1, "len": 1, "msg": "80"}]}
            )
            answer["testGroups"].append(
                {"tgId": 1, "tests": [{"tcId": 1, "md": "00" * (bits // 8)}]}
            )
        (folder / "prompt.json").write_text(json.dumps(prompt), encoding="utf-8")
        (folder / "expectedResults.json").write_text(json.dumps(answer), encoding="utf-8")
    if shape == "empty":
        with pytest.raises(ValueError, match=family + ".*no paired cases"):
            _load_leaf(monkeypatch, vectors, bits)
    else:
        reason = "not fetched" if shape == "missing" else "no byte-aligned direct cases"
        with pytest.raises(pytest.skip.Exception, match=family + ".*" + reason):
            _load_leaf(monkeypatch, vectors, bits)


@pytest.mark.parametrize("bits", [224, 256])
@pytest.mark.parametrize(
    ("mode", "refusal", "exception", "report_operation"),
    [
        ("correct", CKR_OK, None, None),
        ("wrong", CKR_OK, pytest.fail.Exception, "C_Digest"),
        ("absent", CKR_OK, pytest.skip.Exception, None),
        ("init", CKR_FUNCTION_NOT_SUPPORTED, pytest.xfail.Exception, "C_DigestInit"),
        ("init", CKR_MECHANISM_INVALID, pytest.xfail.Exception, "C_DigestInit"),
        # A clean refusal is the same as in the tests of the other hashes, at each step.
        ("init", CKR_ARGUMENTS_BAD, pytest.xfail.Exception, "C_DigestInit"),
        ("size", CKR_FUNCTION_NOT_SUPPORTED, pytest.xfail.Exception, "C_Digest"),
        ("size", CKR_DATA_LEN_RANGE, pytest.xfail.Exception, "C_Digest"),
        ("output", CKR_DEVICE_ERROR, pytest.xfail.Exception, "C_Digest"),
        ("output", CKR_DATA_INVALID, pytest.fail.Exception, "C_Digest"),
    ],
)
def test_truncated_digest_keeps_return_and_exact_stage(
    monkeypatch: pytest.MonkeyPatch,
    bits: int,
    mode: str,
    refusal: int,
    exception: type[BaseException] | None,
    report_operation: str | None,
) -> None:
    """Use the real recipe and ctypes buffers, but no external module."""
    mechanism = CKM_SHA512_224 if bits == 224 else CKM_SHA512_256
    name = f"SHA512_{bits}"
    message = b"xyz"
    expected = bytes.fromhex(ANSWERS[bits][3])
    # The fixed answer must differ from a plain SHA-512 prefix; Python does
    # not guarantee native hashlib support for the SHA-512/t variants.
    assert hashlib.sha512(message).digest()[: len(expected)] != expected
    host_hash = hashlib.new

    def without_sha512_t(algorithm: str, *args: Any, **kwargs: Any) -> Any:
        if algorithm in ("sha512_224", "sha512_256"):
            raise ValueError("fixture has no optional SHA-512/t host hash")
        return host_hash(algorithm, *args, **kwargs)

    monkeypatch.setattr(hashlib, "new", without_sha512_t)
    vector = {
        "msg": message,
        "expected_md": expected,
        "_source": f"acvp:SHA2-512-{bits}-1.0",
        "_vector_id": "tcId=3",
    }
    observed: list[str] = []

    def init(sh: int, pointer: Any) -> int:
        assert sh == 19
        assert ctypes.cast(pointer, ctypes.POINTER(CK_MECHANISM)).contents.mechanism == mechanism
        observed.append("init")
        return int(refusal if mode == "init" else CKR_OK)

    def digest(sh: int, value: Any, count: int, output: Any, size: Any) -> int:
        assert sh == 19 and ctypes.string_at(value, count) == message
        stage = "size" if output is None else "output"
        observed.append(stage)
        if stage == mode:
            return int(refusal)
        ctypes.cast(size, ctypes.POINTER(CK_ULONG)).contents.value = len(expected)
        if output is not None:
            answer = bytes(len(expected)) if mode == "wrong" else expected
            ctypes.memmove(output, answer, len(answer))
        return int(CKR_OK)

    session = SimpleNamespace(
        raw=SimpleNamespace(C_DigestInit=init, C_Digest=digest),
        sh=19,
        has_mechanism=lambda n: n == name and mode != "absent",
    )
    classification.clear()
    try:
        if exception is None:
            runner.run_truncated_digest(
                session, "fixture-tc3", vector, mechanism=mechanism, name=name
            )
        else:
            with pytest.raises(exception) as caught:
                runner.run_truncated_digest(
                    session, "fixture-tc3", vector, mechanism=mechanism, name=name
                )
            assert type(caught.value) is exception
        assert observed == {
            "absent": [],
            "init": ["init"],
            "size": ["init", "size"],
        }.get(mode, ["init", "size", "output"])
        reports = classification.get_records()
        if report_operation is None:
            assert not reports
            return
        (record,) = reports
        assert record.operation == report_operation
        assert record.source == vector["_source"] and record.vector_id == vector["_vector_id"]
        if mode == "wrong":
            assert record.reason == "wrong_result" and record.actual_ckr is None
        else:
            from pkcs11_check.raw.rv import ckr_name

            assert record.actual_ckr == ckr_name(refusal)
            assert record.reason == (
                "not_operational" if exception is pytest.xfail.Exception else "oracle"
            )
            if exception is pytest.fail.Exception:
                assert record.outcome == "fail" and record.severity == "HIGH"
    finally:
        classification.clear()
