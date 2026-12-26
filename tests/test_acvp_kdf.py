"""The adapter for the SP 800-108 vectors: what it can express, what it takes, and in what order."""

from __future__ import annotations

import ctypes
import dataclasses
import hmac
import itertools
from collections import Counter
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.cmac import CMAC

from pkcs11_check.raw.types_std import (
    CK_PRF_DATA_PARAM,
    CK_SP800_108_BYTE_ARRAY,
    CK_SP800_108_COUNTER,
    CK_SP800_108_ITERATION_VARIABLE,
)
from pkcs11_check.testcases.acvp import acvp_loader

_BEFORE, _AFTER, _MIDDLE = "before fixed data", "after fixed data", "middle fixed data"


@pytest.fixture
def tested(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    from pkcs11_check.testcases.acvp import test_acvp_kdf

    return test_acvp_kdf


def _vector(tested: Any, **changes: Any) -> Any:
    values: dict[str, Any] = {
        "vector_id": "tc1",
        "mode": "counter",
        "prf": "HMAC-SHA2-256",
        "place": _BEFORE,
        "width": 8,
        "break_bits": 0,
        "key": b"k" * 32,
        "iv": b"",
        "fixed": b"fixed",
        "output_bits": 320,
        "output": bytes(40),
    }
    return tested.KdfVector(**{**values, **changes})


def prf_of(name: str) -> Callable[[bytes, bytes], bytes]:
    if name.startswith("HMAC-SHA"):
        family, _, size = name.removeprefix("HMAC-").partition("-")
        digest = {"SHA": "sha1", "SHA2": f"sha{size}", "SHA3": f"sha3_{size}"}[family]
        return lambda key, data: hmac.digest(key, data, digest)

    def cmac(key: bytes, data: bytes) -> bytes:
        mac = CMAC(TripleDES(key) if name == "CMAC-TDES" else AES(key))
        mac.update(data)
        return mac.finalize()

    return cmac


def derive(tested: Any, vector: Any) -> bytes:
    """SP 800-108 sections 4.1 to 4.3, over the fields that the module gets."""
    function, parts = prf_of(vector.prf), tested.fields(vector)
    result, last, step = b"", vector.iv, vector.fixed
    for counter in itertools.count(1):
        if vector.mode.startswith("double"):
            step = last = function(vector.key, step)
        data = b""
        for kind, content in parts:
            if isinstance(content, bytes):
                assert kind == CK_SP800_108_BYTE_ARRAY
                data += content
            elif isinstance(content, int):
                assert kind in (CK_SP800_108_COUNTER, CK_SP800_108_ITERATION_VARIABLE)
                data += counter.to_bytes(content // 8, "big")
            else:
                data += last
        block = function(vector.key, data)
        result += block
        last = block if vector.mode == "feedback" else last
        if len(result) >= len(vector.output):
            break
    return result[: len(vector.output)]


def test_vectors_that_pkcs11_cannot_express(tested: Any) -> None:
    def reason(**changes: Any) -> str:
        return str(tested.why_not_expressible(_vector(tested, **changes)))

    assert reason() == "None"
    assert reason(place=_MIDDLE, break_bits=16) == "None"
    assert "whole bytes" in reason(output_bits=321)
    assert "inside of a byte" in reason(place=_MIDDLE, break_bits=17)
    # PKCS#11 v3.2 table 196 does not have the short forms of SHA-512.
    assert "does not list" in reason(prf="HMAC-SHA2-512/224")


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, "I8 fixed"),
        ({"place": _AFTER, "width": 24}, "fixed I24"),
        ({"place": _MIDDLE, "break_bits": 16}, "fi I8 xed"),
        ({"mode": "feedback", "place": "none"}, "I fixed"),
        ({"mode": "feedback", "place": "before iterator"}, "C8 I fixed"),
        ({"mode": "feedback", "place": _BEFORE}, "I C8 fixed"),
        ({"mode": "double pipeline iteration", "place": _AFTER, "width": 16}, "I fixed C16"),
    ],
)
def test_order_of_the_fields(tested: Any, changes: dict[str, Any], expected: str) -> None:
    names = {CK_SP800_108_COUNTER: "C", CK_SP800_108_ITERATION_VARIABLE: "I"}
    vector = _vector(tested, **changes)
    order = " ".join(
        content.decode() if isinstance(content, bytes) else f"{names[kind]}{content or ''}"
        for kind, content in tested.fields(vector)
    )
    assert order == expected
    parameter = tested.kdf_parameter(vector).params
    assert parameter.ulNumberOfDataParams == len(expected.split())
    first = ctypes.cast(parameter.pDataParams, ctypes.POINTER(CK_PRF_DATA_PARAM))[0]
    if first.type == CK_SP800_108_BYTE_ARRAY:
        assert ctypes.string_at(first.pValue, first.ulValueLen) == expected.split()[0].encode()


def test_choice_has_every_layout_and_every_function(tested: Any) -> None:
    layouts = [(_BEFORE, 8), (_BEFORE, 32), (_AFTER, 16), ("none", 0), (_AFTER, 24)]
    pool = [
        _vector(
            tested,
            vector_id=f"tc{number}",
            mode=mode,
            prf=prf,
            place=place,
            width=width,
            iv=iv,
            output=bytes(size),
        )
        for number, (mode, prf, (place, width), iv, size) in enumerate(
            itertools.product(
                ("feedback", "double pipeline iteration"),
                tested.PRF_OF,
                layouts,
                (b"", b"iv"),
                (8, 65),
            )
        )
    ]
    chosen = tested.choose(pool)
    assert Counter(vector.mode for vector in chosen) == {
        "feedback": tested.CASES_FOR_A_MODE,
        "double pipeline iteration": tested.CASES_FOR_A_MODE,
    }
    assert tested.choose(pool) == chosen
    for mode in ("feedback", "double pipeline iteration"):
        mine = [vector for vector in chosen if vector.mode == mode]
        assert {vector.layout for vector in mine} == set(layouts)
        assert {vector.prf for vector in mine} == set(tested.PRF_OF)
        assert len({(vector.layout, vector.prf) for vector in mine}) == len(mine)
        assert {bool(vector.iv) for vector in mine} == {True, False}
        # More than one block, so the counter counts.
        assert {len(vector.output) for vector in mine} == {65}


def test_chosen_vectors_are_what_the_standard_says(tested: Any) -> None:
    vectors = tested.choose(tested.load_kdf_vectors())
    if not vectors:
        pytest.skip("ACVP vectors not cloned")
    for vector in vectors:
        assert derive(tested, vector) == vector.output, vector.vector_id


def test_an_other_layout_gives_an_other_key(tested: Any) -> None:
    vector = _vector(tested)
    values = {
        derive(tested, dataclasses.replace(vector, place=place, width=width))
        for place in (_BEFORE, _AFTER)
        for width in (8, 16, 24, 32)
    }
    assert len(values) == 8
