"""S75 supports: planned-positive drift fails loud, absent corpus skips quiet.

The SigVer loader appends three planned positive nodes (tc111/149/156).
A PRESENT corpus that lost one must raise (fixture drift) — including
when the marker merely vanished (omission must not default to pass for
the planned selection) and when the paired inputs exist but yield zero
rows. An ABSENT corpus (no pairable inputs) must return [] so collection
skips instead of erroring.

The leaf module carries a module-level ACVP skip, so it is imported
through an isolated fixture under stubbed availability: all checks run
without optional data (tier-2 R1).
"""

from __future__ import annotations

import contextlib
import importlib
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

_LEAF = "pkcs11_check.testcases.acvp.test_acvp_ecdsa"
_LEAF_ATTR = "test_acvp_ecdsa"

_ABSENT = object()

_COORD_LEN = {"P-384": 48, "P-521": 66}


@contextlib.contextmanager
def _fresh_ecdsa_leaf() -> Iterator[ModuleType]:
    """Import the SigVer leaf fresh, restoring both import entries after.

    A fresh import writes TWO entries: sys.modules[_LEAF] and the
    submodule attribute on the parent package (which `from`-imports
    consult first). Both are saved incl. prior absence and restored in
    a finally, so the stubbed module never leaks (tier-2 R2).
    """
    from pkcs11_check.testcases.acvp import acvp_loader

    parent = sys.modules["pkcs11_check.testcases.acvp"]
    saved_avail = acvp_loader.ACVP_AVAILABLE
    saved_module = sys.modules.get(_LEAF, _ABSENT)
    saved_attr = getattr(parent, _LEAF_ATTR, _ABSENT)
    acvp_loader.ACVP_AVAILABLE = True
    sys.modules.pop(_LEAF, None)
    if hasattr(parent, _LEAF_ATTR):
        delattr(parent, _LEAF_ATTR)
    try:
        yield importlib.import_module(_LEAF)
    finally:
        acvp_loader.ACVP_AVAILABLE = saved_avail
        if saved_module is _ABSENT:
            sys.modules.pop(_LEAF, None)
        else:
            sys.modules[_LEAF] = saved_module
        if saved_attr is _ABSENT:
            if hasattr(parent, _LEAF_ATTR):
                delattr(parent, _LEAF_ATTR)
        else:
            setattr(parent, _LEAF_ATTR, saved_attr)


@pytest.fixture
def ecdsa_leaf() -> Iterator[ModuleType]:
    """Import the SigVer leaf with availability stubbed present."""
    with _fresh_ecdsa_leaf() as leaf:
        yield leaf


def _vec(
    tc_id: int,
    curve: str = "P-384",
    hash_alg: str = "SHA2-512",
    passed: bool | None = True,
) -> dict[str, Any]:
    n = _COORD_LEN[curve]
    return {
        "group": {"curve": curve, "hashAlg": hash_alg},
        "input": {
            "tcId": tc_id,
            "message": "00" * 128,
            "qx": "11" * n,
            "qy": "22" * n,
            "r": "33" * n,
            "s": "44" * n,
        },
        "expected": {} if passed is None else {"testPassed": passed},
    }


def _healthy() -> list[dict[str, Any]]:
    return [
        _vec(111),
        _vec(149, "P-521", "SHA2-256"),
        _vec(156, "P-521", "SHA2-512"),
    ]


def test_absent_corpus_returns_empty_without_raising(
    ecdsa_leaf: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ecdsa_leaf, "load_acvp_vectors", lambda _name: [])
    monkeypatch.setattr(ecdsa_leaf, "has_acvp_inputs", lambda _name: False)
    assert ecdsa_leaf._load_ecdsa_sigver_vectors() == []


def test_present_corpus_missing_planned_positive_raises(
    ecdsa_leaf: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ecdsa_leaf, "load_acvp_vectors", lambda _name: [_vec(999)])
    with pytest.raises(RuntimeError, match="fixture drift"):
        ecdsa_leaf._load_ecdsa_sigver_vectors()


@pytest.mark.parametrize("answer", [{}, {"testPassed": "false"}])
@pytest.mark.parametrize("extra", [False, True])
def test_a_row_without_a_clear_answer_is_never_taken_as_valid(
    ecdsa_leaf: ModuleType, monkeypatch: pytest.MonkeyPatch, answer: dict[str, Any], extra: bool
) -> None:
    corpus = [*([_vec(1)] if extra else []), *_healthy()]
    corpus[0]["expected"] = answer
    monkeypatch.setattr(ecdsa_leaf, "load_acvp_vectors", lambda _name: corpus)
    with pytest.raises(ValueError, match="boolean testPassed"):
        ecdsa_leaf._load_ecdsa_sigver_vectors()


def test_present_empty_pair_fails_the_fixture_check(
    ecdsa_leaf: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 R1/F3: paired inputs yielding zero rows are drift, not absence."""
    from pkcs11_check.testcases.acvp import acvp_loader

    pair_dir = tmp_path / "acvp" / "gen-val" / "json-files" / "ECDSA-SigVer-FIPS186-5"
    pair_dir.mkdir(parents=True)
    (pair_dir / "prompt.json").write_text('{"testGroups": []}', encoding="utf-8")
    (pair_dir / "expectedResults.json").write_text('{"testGroups": []}', encoding="utf-8")
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path / "acvp" / "gen-val" / "json-files")
    with pytest.raises(RuntimeError, match="fixture drift"):
        ecdsa_leaf._load_ecdsa_sigver_vectors()


def test_has_acvp_inputs_distinguishes_absence_from_presence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases.acvp import acvp_loader

    base = tmp_path / "acvp" / "gen-val" / "json-files"
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", base)
    assert acvp_loader.has_acvp_inputs("ECDSA-SigVer-FIPS186-5") is False
    pair_dir = base / "ECDSA-SigVer-FIPS186-5"
    pair_dir.mkdir(parents=True)
    assert acvp_loader.has_acvp_inputs("ECDSA-SigVer-FIPS186-5") is False
    (pair_dir / "prompt.json").write_text('{"testGroups": []}', encoding="utf-8")
    (pair_dir / "expectedResults.json").write_text('{"testGroups": []}', encoding="utf-8")
    assert acvp_loader.has_acvp_inputs("ECDSA-SigVer-FIPS186-5") is True


def test_present_corpus_with_planned_positive_loads(
    ecdsa_leaf: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ecdsa_leaf, "load_acvp_vectors", lambda _name: _healthy())
    rows = ecdsa_leaf._load_ecdsa_sigver_vectors()
    assert [name for name, _ in rows] == [
        "ECDSA-SigVer-P-384-SHA2-512-tc111",
        "ECDSA-SigVer-P-521-SHA2-256-tc149",
        "ECDSA-SigVer-P-521-SHA2-512-tc156",
    ]


def test_fresh_leaf_restores_absent_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tier-2 R2: no-prior-import teardown removes both fresh entries."""
    import pkcs11_check.testcases.acvp  # noqa: F401  (R3: no order dependence)

    parent = sys.modules["pkcs11_check.testcases.acvp"]
    monkeypatch.delitem(sys.modules, _LEAF, raising=False)
    monkeypatch.delattr(parent, _LEAF_ATTR, raising=False)
    with _fresh_ecdsa_leaf() as leaf:
        assert sys.modules[_LEAF] is leaf
        assert getattr(parent, _LEAF_ATTR) is leaf
    assert _LEAF not in sys.modules
    assert not hasattr(parent, _LEAF_ATTR)


def test_fresh_leaf_restores_present_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tier-2 R2: prior-import teardown restores the original entries."""
    import pkcs11_check.testcases.acvp  # noqa: F401  (R3: no order dependence)

    parent = sys.modules["pkcs11_check.testcases.acvp"]
    sentinel_module = ModuleType("sentinel_module")
    sentinel_attr = ModuleType("sentinel_attr")
    monkeypatch.setitem(sys.modules, _LEAF, sentinel_module)
    monkeypatch.setattr(parent, _LEAF_ATTR, sentinel_attr, raising=False)
    with _fresh_ecdsa_leaf() as leaf:
        assert sys.modules[_LEAF] is leaf
        assert leaf is not sentinel_module
    assert sys.modules[_LEAF] is sentinel_module
    assert getattr(parent, _LEAF_ATTR) is sentinel_attr
