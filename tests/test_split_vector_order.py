"""The packaged ECDSA and DSA tests give each case the same result in every split.

The real test functions, import negotiation and verify recovery run against a
fake provider that lacks curves, rebinds one, wants a label on every object and
answers some vectors wrongly. Each shard starts with the empty process memory of
a new worker. Results compare by case ID: outcome, reason and all records.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterator, Sequence
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.core.vector_dispatch import split_declarations, split_token
from pkcs11_check.core.vector_partition import VECTOR_MARK, partition_cases
from pkcs11_check.raw import recipes
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EC_PARAMS,
    CKA_LABEL,
    CKR_ARGUMENTS_BAD,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases import _import_negotiation
from pkcs11_check.testcases.wycheproof import test_wycheproof_dsa as dsa
from pkcs11_check.testcases.wycheproof import test_wycheproof_ecdsa as ecdsa

SHARDS = (1, 2, 3, 6, 12)
ABSENT = ("brainpoolp224r1", "secp160k1", "secp192r1")
GENERIC_REJECT = ("brainpoolp320r1",)
REBOUND = ("secp256k1", "secp160r2")

Case = tuple[str, dict[str, Any]]
Result = tuple[str, str, str]


def _params(curves: Sequence[str]) -> set[bytes]:
    return {encode_named_curve_parameters(curve) for curve in curves}


class Provider:
    """Answers from the vectors' own expected results, with fixed exceptions."""

    def __init__(self, cases: Sequence[Case], *, leaks: bool = False) -> None:
        self.absent = _params(ABSENT)
        self.generic = _params(GENERIC_REJECT)
        self.rebound = _params(REBOUND)
        self.leaks = leaks
        self.active = False
        self.key_params: dict[int, bytes] = {}
        self.answers: dict[bytes, int] = {}
        for i, (_, vec) in enumerate(cases):
            sig = vec.get("_pkcs11_sig")
            if sig is None and "_curve" in vec:
                try:
                    sig = ecdsa._raw_ecdsa_signature(vec).hex()
                except (ValueError, OverflowError):
                    continue
            if sig is None:
                continue
            answer = CKR_OK if vec["result"] == "valid" else CKR_SIGNATURE_INVALID
            if i % 37 == 5:
                answer = CKR_SIGNATURE_INVALID if answer == CKR_OK else CKR_OK
            elif i % 41 == 7:
                answer = CKR_DEVICE_ERROR
            self.answers.setdefault(bytes.fromhex(sig), int(answer))

    # -- seams used by the real recipes ------------------------------------------
    def create_object(self, _raw: Any, _session: int, attrs: dict[Any, Any]) -> int:
        params = attrs.get(CKA_EC_PARAMS)
        if params is not None:
            if CKA_LABEL not in attrs:
                raise CkrAssertionError("C_CreateObject", int(CKR_ARGUMENTS_BAD))
            if params in self.absent:
                raise CkrAssertionError("C_CreateObject", int(CKR_CURVE_NOT_SUPPORTED))
            if params in self.generic:
                raise CkrAssertionError("C_CreateObject", int(CKR_FUNCTION_FAILED))
        handle = len(self.key_params) + 1
        self.key_params[handle] = params or b""
        return handle

    def read_attributes(self, _raw: Any, _session: int, key: int, _attrs: Any) -> dict[int, Any]:
        params = self.key_params[key]
        if params in self.rebound:
            params = encode_named_curve_parameters("secp256r1")
        return {int(CKA_EC_PARAMS): params}

    def C_VerifyInit(self, _session: int, _mech: Any, _key: int) -> int:  # noqa: N802
        if self.active:
            return int(CKR_OPERATION_ACTIVE)
        self.active = True
        return int(CKR_OK)

    def C_Verify(self, _s: int, _d: Any, _n: int, sig: Any, size: int) -> int:  # noqa: N802
        answer = self.answers[bytes(sig[:size])]
        self.active = self.leaks and answer == CKR_SIGNATURE_INVALID
        return answer

    def C_SessionCancel(self, _session: int, _flags: int) -> int:  # noqa: N802
        return int(CKR_FUNCTION_NOT_SUPPORTED)


@pytest.fixture(autouse=True)
def _quiet(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for module in (dsa, ecdsa):
        monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
        monkeypatch.setattr(module, "get_session_info", lambda *_a: None)
    yield
    _forget()


def _forget() -> None:
    """The state of a new worker process."""
    ecdsa._UNSUPPORTED_CURVES.clear()
    ecdsa._CURVE_BINDING_DEFECTS.clear()
    _import_negotiation.reset_import_negotiation_cache()
    recipes.consume_session_reopen_request()
    classification.clear()


def execute(
    test: Any, cases: Sequence[Case], provider: Provider, monkeypatch: pytest.MonkeyPatch
) -> dict[str, Result]:
    """One worker process: its cases in collection order on one module session."""
    _forget()
    provider.active = False
    monkeypatch.setattr(recipes, "create_object", provider.create_object)
    monkeypatch.setattr(recipes, "read_attributes", provider.read_attributes)
    rs = SimpleNamespace(has_mechanism=lambda _n: True, raw=provider, sh=1, discovery_epoch=1)
    results = {}
    for vec_id, vec in cases:
        # The module session holder reopens before the next case is handed out.
        if recipes.consume_session_reopen_request():
            provider.active = False
        classification.clear()
        try:
            test(rs, vec_id, vec)
            outcome, reason = "passed", ""
        except pytest.skip.Exception as exc:
            outcome, reason = "skipped", str(exc)
        except pytest.xfail.Exception as exc:
            outcome, reason = "xfailed", str(exc)
        except (AssertionError, pytest.fail.Exception) as exc:
            outcome, reason = "failed", str(exc)
        records = repr(classification.serialize(classification.get_records()))
        results[vec_id] = (outcome, reason, records)
    return results


def declared_streams(module: ModuleType, test: Any, cases: Sequence[Case]) -> dict[str, Any]:
    """What the planner would collect from the real module's own markers."""
    marks = [*module.pytestmark, *test.pytestmark]
    names = tuple(m.name for m in (getattr(mark, "mark", mark) for mark in marks))
    forms = []
    for vec_id, vec in cases:
        node = f"{module.__name__}::{test.__name__}[{vec_id}]"
        item = SimpleNamespace(
            callspec=SimpleNamespace(id=vec_id, params={"vec_id": vec_id, "vec": vec}),
            iter_markers=lambda name: [
                m for m in (getattr(mark, "mark", mark) for mark in marks) if m.name == name
            ],
        )
        forms.append((node, "", "", (*names, split_token(item, node))))
    return split_declarations(forms)


def split(
    module: ModuleType, test: Any, cases: Sequence[Case], k: int, *, streams: Any = ...
) -> list[list[Case]]:
    """This plan's shards, each in collection order."""
    if streams is ...:
        streams = declared_streams(module, test, cases)
    prefix = f"{module.__name__}::{test.__name__}["
    groups = {module.__name__: [f"{prefix}{vec_id}]" for vec_id, _ in cases]}
    shards = partition_cases(groups, (), k, split_files=streams)
    owner = {node[len(prefix) : -1]: i for i, nodes in enumerate(shards) for node in nodes}
    return [[case for case in cases if owner[case[0]] == i] for i in range(k)]


def changed(whole: dict[str, Result], parts: Sequence[dict[str, Result]]) -> set[str]:
    merged = {vec_id: result for part in parts for vec_id, result in part.items()}
    assert merged.keys() == whole.keys() and sum(map(len, parts)) == len(whole)
    return {vec_id for vec_id, result in whole.items() if merged[vec_id] != result}


SUITES = [
    pytest.param(ecdsa, ecdsa.test_ecdsa_wycheproof, ecdsa._ALL_ECDSA, id="ecdsa"),
    pytest.param(dsa, dsa.test_dsa, dsa._ALL_DSA_VECTORS, id="dsa"),
]


@pytest.mark.parametrize("module,test,cases", SUITES)
def test_packaged_file_permits_splitting_and_nothing_more(
    module: ModuleType, test: Any, cases: list[Case]
) -> None:
    streams = declared_streams(module, test, cases)[module.__name__]
    assert not any(m.name == VECTOR_MARK for m in module.pytestmark)
    if module is dsa:
        assert streams is None
        return
    # Compact and exact: one entry per vector file, one curve per file.
    assert streams == {vec["_file"]: vec["_curve"] for _, vec in cases}
    assert sorted(set(streams.values())) == sorted({row[1] for row in ecdsa._ECDSA_CONFIGS})
    # Each curve is one unbroken run of cases. A restart after a crash therefore
    # interrupts only the stream that crashed, which one shard owns as a whole.
    runs = [curve for curve, _ in itertools.groupby(vec["_curve"] for _, vec in cases)]
    assert len(runs) == len(set(runs))


@pytest.mark.parametrize("module,test,cases", SUITES)
def test_every_split_gives_each_case_its_unsplit_result(
    module: ModuleType, test: Any, cases: list[Case], monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = Provider(cases)
    whole = execute(test, cases, provider, monkeypatch)
    kinds = {outcome for outcome, _, _ in whole.values()}
    assert kinds == {"passed", "failed", "skipped", "xfailed"}
    for k in SHARDS:
        parts = [
            execute(test, shard, provider, monkeypatch) for shard in split(module, test, cases, k)
        ]
        assert not changed(whole, parts), k


def test_striping_the_curves_does_change_results(monkeypatch: pytest.MonkeyPatch) -> None:
    """Control: each curve's first case differs from its later ones."""
    module, test, cases = ecdsa, ecdsa.test_ecdsa_wycheproof, ecdsa._ALL_ECDSA
    provider = Provider(cases)
    whole = execute(test, cases, provider, monkeypatch)
    for k in SHARDS:
        shards = split(module, test, cases, k, streams={module.__name__: None})
        different = changed(whole, [execute(test, s, provider, monkeypatch) for s in shards])
        assert bool(different) == (k > 1)
        curves = {vec["_curve"] for vec_id, vec in cases if vec_id in different}
        assert curves <= {*ABSENT, *GENERIC_REJECT, *REBOUND}


@pytest.mark.parametrize("module,test,cases", SUITES)
def test_a_provider_that_keeps_a_rejected_verification_active_moves_only_its_collateral(
    module: ModuleType, test: Any, cases: list[Case], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The known limit: the shared session is a link that no stream describes.

    Such a provider makes the next verification in the same process fail with
    CKR_OPERATION_ACTIVE, so another split hits another case. The defect itself
    has its own test. Nothing else may differ.
    """
    provider = Provider(cases, leaks=True)
    whole = execute(test, cases, provider, monkeypatch)
    assert any("CKR_OPERATION_ACTIVE" in reason for _, reason, _ in whole.values())
    for k in SHARDS[1:]:
        parts = [
            execute(test, shard, provider, monkeypatch) for shard in split(module, test, cases, k)
        ]
        merged = {vec_id: result for part in parts for vec_id, result in part.items()}
        assert any("CKR_OPERATION_ACTIVE" in reason for _, reason, _ in merged.values())
        for vec_id in changed(whole, parts):
            assert "CKR_OPERATION_ACTIVE" in whole[vec_id][1] + merged[vec_id][1]
