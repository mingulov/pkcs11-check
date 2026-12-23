"""Cross-verification must use the advertised SHA-3 variant for each item."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.testcases.digest import test_sha3 as suite

_VARIANTS = {
    "SHA3_224": (ck.CKM_SHA3_224, hashlib.sha3_224),
    "SHA3_256": (ck.CKM_SHA3_256, hashlib.sha3_256),
    "SHA3_384": (ck.CKM_SHA3_384, hashlib.sha3_384),
    "SHA3_512": (ck.CKM_SHA3_512, hashlib.sha3_512),
}


def _session(names: set[str]) -> SimpleNamespace:
    return SimpleNamespace(
        raw=object(),
        sh=1,
        has_mechanism=lambda name: name.removeprefix("CKM_") in names,
    )


@pytest.mark.parametrize("profile", ["none", "all", *_VARIANTS])
def test_sha3_dispatch_is_variant_specific(monkeypatch: pytest.MonkeyPatch, profile: str) -> None:
    advertised = set(_VARIANTS) if profile == "all" else {profile} & set(_VARIANTS)
    session = _session(advertised)
    runner = suite.TestSHA3Digest()
    calls: list[tuple[int, int]] = []

    def reference(_raw: Any, _sh: int, mechanism: Any, data: bytes) -> bytes:
        calls.append((int(mechanism), len(data)))
        return by_id[int(mechanism)](data).digest()

    by_id = {int(mech): reference_fn for mech, reference_fn in _VARIANTS.values()}
    monkeypatch.setattr(suite, "digest_single", reference)
    methods = [
        (runner.test_sha3_empty, 0),
        (runner.test_sha3_abc, 3),
        (runner.test_sha3_large, 10240),
    ]
    observed = {}
    wanted = {}
    expected_calls = []
    for case, size in methods:
        for name, (identifier, hash_fn) in _VARIANTS.items():
            wanted[name, size] = "pass" if name in advertised else "skip"
            if name in advertised:
                expected_calls.append((int(identifier), size))
            try:
                case(session, name, identifier, hash_fn, hash_fn().digest_size)
            except pytest.skip.Exception:
                observed[name, size] = "skip"
            else:
                observed[name, size] = "pass"
    assert observed == wanted
    assert sorted(calls) == sorted(expected_calls)


@pytest.mark.parametrize("variant", ["SHA3_256", "SHA3_384"])
@pytest.mark.parametrize("mode", ["wrong-result", "advertised-rejection"])
def test_sha3_supported_variant_does_not_hide_a_finding(
    monkeypatch: pytest.MonkeyPatch, variant: str, mode: str
) -> None:
    identifier, hash_fn = _VARIANTS[variant]
    session = _session({variant})

    def observed(_raw: Any, _sh: int, _mech: Any, data: bytes) -> bytes:
        if mode == "advertised-rejection":
            expect_rv(ck.CKR_FUNCTION_FAILED, ck.CKR_OK, operation="C_Digest")
        valid = hash_fn(data).digest()
        return valid[:-1] + bytes([valid[-1] ^ 1])

    monkeypatch.setattr(suite, "digest_single", observed)
    expected = pytest.fail.Exception if mode == "wrong-result" else pytest.xfail.Exception
    try:
        with pytest.raises(expected):
            suite.TestSHA3Digest().test_sha3_empty(
                session, variant, identifier, hash_fn, hash_fn().digest_size
            )
    except pytest.skip.Exception as exc:
        pytest.fail(f"{variant} was advertised; its finding vanished: {exc}")
