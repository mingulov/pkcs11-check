"""A complete feedback chain owns one vector ID, including any fallback."""

from __future__ import annotations

import itertools
import runpy
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check._vector_effect import VectorCase
from pkcs11_check.raw import recipes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases import _import_negotiation as negotiation
from pkcs11_check.testcases.acvp import acvp_loader
from pkcs11_check.testcases.acvp.aes import base_loader
from pkcs11_check.testcases.acvp.aes import base_runner_simple as runner

MODES = ("cfb8", "cfb128", "ofb")
KINDS = ("_ENCRYPT_VECTORS", "_DECRYPT_VECTORS", "_MULTIBLOCK_ENCRYPT", "_MULTIBLOCK_DECRYPT")


def declaration(monkeypatch: pytest.MonkeyPatch, mode: str, count: int = 4) -> dict[str, Any]:
    """Use the original loader with four tiny paired rows, no corpus."""
    width = 1 if mode == "cfb8" else 16
    block = dict(key="00" * 16, iv="00" * 16, pt="00" * width, ct="00" * width)
    rows = []
    for i in range(count):
        rows.append(
            {
                "group": {"direction": "decrypt" if i % 2 else "encrypt"},
                "input": {**block, "tcId": i + 1},
                "expected": {"resultsArray": [block] * 3} if i >= 2 else dict(block),
            }
        )
    monkeypatch.setattr(acvp_loader, "require_acvp_vectors", lambda: None)
    monkeypatch.setattr(base_loader, "load_acvp_vectors", lambda _: rows)
    return runpy.run_path(str(Path(base_loader.__file__).with_name(f"test_{mode}.py")))


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("count", (3, 4))
def test_declare_only_complete_feedback_parameter_families(
    monkeypatch: pytest.MonkeyPatch, mode: str, count: int
) -> None:
    loaded = declaration(monkeypatch, mode, count)
    names = {mark.name for mark in loaded["pytestmark"]}
    assert names == ({"kat", "acvp", "independent_vector"} if count == 4 else {"kat", "acvp"})
    assert [v[0] for kind in KINDS for v in loaded[kind]] == [
        "AES-enc-tc1",
        "AES-dec-tc2",
        "AES-enc-tc3",
        "AES-dec-tc4",
    ][:count]
    assert loaded["REQUIRED_MECHANISMS"] == ["AES_" + mode.upper()]


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(negotiation, "_IMPORT_SHAPE_WINNERS", {})
    monkeypatch.setattr(negotiation, "_import_label_counter", itertools.count(1))
    # Do not change the production chain length.
    assert runner._MCT_ITERATIONS == 1000
    monkeypatch.setattr(runner, "_MCT_ITERATIONS", 3)


@pytest.mark.parametrize("direction", ("encrypt", "decrypt"))
@pytest.mark.parametrize(
    ("scenario", "outcome", "stage", "cleanup"),
    [
        ("pass", "pass", "checked", 3),
        ("fallback", "pass", "checked", 3),
        ("no-init", "pass", "checked", 3),
        ("absent", "skip", "unsupported", 0),
        ("no-import", "skip", "unsupported", 0),
        ("untyped", "skip", "idle", 0),
        ("bad-input", "error", "idle", 1),
        ("bad-init", "xfail", "attempted", 1),
        ("wrong-first", "failure", "checked", 1),
        ("wrong-second", "failure", "checked", 2),
        ("interrupt", "error", "attempted", 2),
        ("later-no-import", "skip", "attempted", 1),
        ("cleanup-error", "error", "checked", 3),
    ],
)
def test_feedback_case_observes_one_terminal_decision(
    monkeypatch: pytest.MonkeyPatch,
    direction: str,
    scenario: str,
    outcome: str,
    stage: str,
    cleanup: int,
) -> None:
    loaded = declaration(monkeypatch, "ofb")
    run = loaded["test_acvp_aes_ofb_multiblock_" + direction]
    ((vid, vec),) = loaded["_MULTIBLOCK_" + direction.upper()]
    case = VectorCase()
    imports = []
    releases = []
    phases = []
    checkpoints = []
    prefix = "C_" + direction.title()

    def create(*_: Any) -> int:
        imports.append(len(imports) + 1)
        if scenario == "no-import" or (scenario == "later-no-import" and len(imports) > 1):
            raise CkrAssertionError("fixture", int(CKR_FUNCTION_NOT_SUPPORTED))
        if scenario == "untyped":
            pytest.skip("fixture without typed evidence")
        return len(imports)

    def destroy(_raw: Any, _sh: int, key: int) -> None:
        releases.append(key)
        if scenario == "cleanup-error" and key == 3:
            raise RuntimeError("fixture cleanup")

    def parameter(*_: Any) -> Any:
        if scenario == "bad-input":
            raise RuntimeError("fixture input")
        return SimpleNamespace(byref=lambda: None)

    def init(*_: Any) -> int:
        assert case.stage == "attempted"
        phases.append("init")
        return int(CKR_GENERAL_ERROR if scenario == "bad-init" else CKR_OK)

    def value() -> bytes:
        assert case.stage == "attempted"
        if scenario == "interrupt" and len(imports) == 2:
            raise RuntimeError("fixture operation")
        wrong = (scenario == "wrong-first" and len(imports) == 1) or (
            scenario == "wrong-second" and len(imports) == 2
        )
        return b"x" * 16 if wrong else bytes(16)

    def update(_rs: Any, name: str, _data: bytes) -> bytes | None:
        assert name == prefix + "Update"
        phases.append("update")
        return None if scenario == "fallback" else value()

    def finish(_rs: Any, name: str) -> bool:
        assert name == prefix + "Final"
        phases.append("final")
        return True

    def scalar(*_args: Any, **_kwargs: Any) -> bytes:
        phases.append("scalar")
        return value()

    real_compare = runner.assert_correct

    def compare(**kwargs: Any) -> None:
        try:
            real_compare(**kwargs)
        finally:
            checkpoints.append((kwargs["vector_id"], case.stage))

    raw = SimpleNamespace()
    if scenario != "no-init":
        setattr(raw, prefix + "Init", init)
    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda n: scenario != "absent")
    monkeypatch.setattr(recipes, "create_object", create)
    monkeypatch.setattr(runner, "destroy_quietly", destroy)
    monkeypatch.setattr(runner, "mech_bytes", parameter)
    monkeypatch.setattr(runner, "_mct_update_part", update)
    monkeypatch.setattr(runner, "_mct_finish", finish)
    monkeypatch.setattr(runner, "_cancel_operation", lambda *_: phases.append("cancel"))
    monkeypatch.setattr(runner, direction + "_single", scalar)
    monkeypatch.setattr(runner, "assert_correct", compare)
    if outcome == "pass":
        run(rs, vid, vec, case)
    else:
        errors = {
            "skip": pytest.skip.Exception,
            "error": RuntimeError,
            "xfail": pytest.xfail.Exception,
            "failure": pytest.fail.Exception,
        }
        with pytest.raises(errors[outcome]):
            run(rs, vid, vec, case)
    assert case.stage == stage
    assert releases == list(range(1, cleanup + 1))
    if scenario == "absent":
        assert not imports
        assert case.reason == dict(
            kind="mechanism-not-advertised", name="AES_OFB", id=int(runner.CKM_AES_OFB)
        )
    elif scenario == "no-import":
        assert case.reason == dict(
            kind="function-returned-not-supported",
            name="C_CreateObject",
            rv="CKR_FUNCTION_NOT_SUPPORTED",
        )
    else:
        assert case.reason is None
    if scenario == "fallback":
        assert phases == ["init", "update", "cancel", "scalar", "scalar", "scalar"] * 3
    elif scenario == "no-init":
        assert phases == ["scalar"] * 9
    elif scenario == "pass":
        assert phases == ["init", "update", "update", "update", "final"] * 3
    if outcome == "failure":
        record = classification.get_records()[-1]
        assert record.reason == "wrong_result" and f"block {cleanup - 1}" in record.label
    if outcome == "xfail":
        assert classification.get_records()[-1].reason == "not_operational"
    if stage == "checked":
        assert [x[1] for x in checkpoints] == ["attempted"] * (cleanup - 1) + ["checked"]
    elif scenario in ("interrupt", "later-no-import"):
        assert [x[1] for x in checkpoints] == ["attempted"]
    else:
        assert not checkpoints
    assert all(x[0] == vec["_vector_id"] for x in checkpoints)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("direction", ("encrypt", "decrypt"))
@pytest.mark.parametrize("wrong", (False, True))
def test_simple_siblings_keep_the_same_call_and_comparison(
    monkeypatch: pytest.MonkeyPatch, mode: str, direction: str, wrong: bool
) -> None:
    loaded = declaration(monkeypatch, mode)
    run = loaded[f"test_acvp_aes_{mode}_{direction}"]
    ((vid, vec),) = loaded["_" + direction.upper() + "_VECTORS"]
    case = VectorCase()
    calls = []

    def single(_raw: Any, _sh: int, _key: int, _mech: int, data: bytes, **_: Any) -> bytes:
        assert case.stage == "attempted"
        calls.append(direction)
        return b"mismatch" if wrong else data

    monkeypatch.setattr(recipes, "create_object", lambda *_: 1)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *_: calls.append("cleanup"))
    monkeypatch.setattr(runner, "mech_bytes", lambda *_: None)
    monkeypatch.setattr(runner, direction + "_single", single)
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _: True)
    if wrong:
        with pytest.raises(pytest.fail.Exception):
            run(rs, vid, vec, case)
        assert classification.get_records()[-1].reason == "wrong_result"
    else:
        run(rs, vid, vec, case)
    assert calls == [direction, "cleanup"] and case.stage == "checked"


@pytest.mark.parametrize(("direction", "field"), [("encrypt", "pt"), ("decrypt", "ct")])
def test_unreadable_input_is_not_an_attempt(
    monkeypatch: pytest.MonkeyPatch, direction: str, field: str
) -> None:
    loaded = declaration(monkeypatch, "ofb")
    ((vid, vec),) = loaded["_" + direction.upper() + "_VECTORS"]
    del vec[field]
    case = VectorCase()
    release = []
    monkeypatch.setattr(recipes, "create_object", lambda *_: 1)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *_: release.append(1))
    monkeypatch.setattr(runner, "mech_bytes", lambda *_: None)

    def unexpected(*_args: Any, **_kwargs: Any) -> None:
        pytest.fail("operation cannot start without an input")

    monkeypatch.setattr(runner, direction + "_single", unexpected)
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _: True)
    with pytest.raises(KeyError, match=field):
        loaded[f"test_acvp_aes_ofb_{direction}"](rs, vid, vec, case)
    assert case.stage == "idle" and case.reason is None and release == [1]


def test_first_import_absence_survives_a_cached_variant(monkeypatch: pytest.MonkeyPatch) -> None:
    loaded = declaration(monkeypatch, "cfb8")
    ((vid, vec),) = loaded["_ENCRYPT_VECTORS"]
    calls = []

    def create(*_: Any) -> int:
        calls.append("setup")
        if len(calls) == 1:
            raise CkrAssertionError("try another shape", int(CKR_TEMPLATE_INCOMPLETE))
        if len(calls) == 2:
            return 1
        raise CkrAssertionError("unavailable", int(CKR_FUNCTION_NOT_SUPPORTED))

    monkeypatch.setattr(recipes, "create_object", create)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *_: None)
    monkeypatch.setattr(runner, "mech_bytes", lambda *_: None)
    monkeypatch.setattr(runner, "encrypt_single", lambda *_a, **_k: bytes(1))
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _: True)
    call = loaded["test_acvp_aes_cfb8_encrypt"]
    first, second = VectorCase(), VectorCase()
    call(rs, vid, vec, first)
    with pytest.raises(pytest.skip.Exception):
        call(rs, vid, vec, second)
    assert len(calls) == 3 and first.stage == "checked"
    assert second.reason == dict(
        kind="function-returned-not-supported",
        name="C_CreateObject",
        rv="CKR_FUNCTION_NOT_SUPPORTED",
    )
