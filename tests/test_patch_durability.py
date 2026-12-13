"""Tests for the family-wide ``patch_durability`` helper (+ twin).

Lifetime: permanent. Consumers: CI (regression net for the M2 helper
contract: patch every family module whose binding ``is`` the original,
builtin shadows into ALL family modules, state globals single-owner,
unknown names raise).

All simulation: fake facade/leaf modules under test-only dotted names,
discovery mocked. This file MUST NOT import ``_counters_durability``
(it would become a 17th alias file and break the R6 inventory pin).
"""

from __future__ import annotations

import sys
import types

import pytest

from tests import _durability_fakes as fakes

_FACADE = "m2test.facade"
_LEAF = "m2test.leaf"


@pytest.fixture
def family(monkeypatch: pytest.MonkeyPatch) -> tuple[types.ModuleType, types.ModuleType]:
    """Two fake family modules (facade + one leaf) with mocked discovery."""
    facade = types.ModuleType(_FACADE)
    leaf = types.ModuleType(_LEAF)
    monkeypatch.setitem(sys.modules, _FACADE, facade)
    monkeypatch.setitem(sys.modules, _LEAF, leaf)
    family = fakes.DurabilityFamily(facade=_FACADE, leaves=(_LEAF,), moved=frozenset())
    monkeypatch.setattr(fakes, "discover_durability_family", lambda path=None: family)
    return facade, leaf


def test_owner_only_patch_misses_sibling_holder(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-D demonstration: patching one holder leaves an is-identical copy."""
    owner = types.ModuleType("m2test.owner")
    sibling = types.ModuleType("m2test.sibling")
    original = object()
    owner.target = original
    sibling.target = original  # from-import copy, is-identical
    monkeypatch.setattr(owner, "target", object())
    assert sibling.target is original  # MISSED: the bug the helper fixes


def test_helper_patches_every_is_holder(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    facade, leaf = family
    original = object()
    new = object()
    facade.target = original
    leaf.target = original
    with monkeypatch.context() as scoped:
        fakes.patch_durability(scoped, "target", new)
        assert facade.target is new
        assert leaf.target is new
    assert facade.target is original
    assert leaf.target is original


def test_helper_divergent_binding_raises(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A leaf binding a DIFFERENT object under the name fails LOUD (no silent skip)."""
    facade, leaf = family
    original = object()
    other = object()
    facade.target = original
    leaf.target = other  # same name, different object: NOT the original
    with pytest.raises(ValueError, match="different object"):
        fakes.patch_durability(monkeypatch, "target", object())
    assert facade.target is original
    assert leaf.target is other


def test_helper_owner_binding_when_facade_lacks_it(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A name bound only on the owner (not re-exported) still patches."""
    _facade, leaf = family
    original = object()
    new = object()
    leaf.only_on_leaf = original
    with monkeypatch.context() as scoped:
        fakes.patch_durability(scoped, "only_on_leaf", new)
        assert leaf.only_on_leaf is new
    assert leaf.only_on_leaf is original


def test_helper_unknown_name_raises(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(AttributeError):
        fakes.patch_durability(monkeypatch, "no_such_name_anywhere", object())


def test_helper_typo_does_not_silently_noop(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A near-miss of a real binding raises (raising=True preserved)."""
    facade, _leaf = family
    facade.real_binding = object()
    with pytest.raises(AttributeError):
        fakes.patch_durability(monkeypatch, "real_biding", object())
    assert not hasattr(facade, "real_biding")


def test_helper_builtin_shadow_injects_every_module(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unbound builtin names (``open``) are injected into ALL family modules."""
    facade, leaf = family
    assert not hasattr(facade, "open")
    assert not hasattr(leaf, "open")
    fake_open = object()
    fakes.patch_durability(monkeypatch, "open", fake_open)
    assert facade.open is fake_open
    assert leaf.open is fake_open


def test_helper_shadow_teardown_removes_injection(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    facade, leaf = family
    with monkeypatch.context() as scoped:
        fakes.patch_durability(scoped, "open", object())
    assert not hasattr(facade, "open")
    assert not hasattr(leaf, "open")


def test_helper_shadow_prefers_real_binding(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A family-bound builtin-named attribute patches holders, not all."""
    facade, leaf = family
    original = object()
    facade.id = original  # 'id' is a builtin, but really bound here
    fakes.patch_durability(monkeypatch, "id", object())
    assert not hasattr(leaf, "id")


def test_helper_leaf_bound_builtin_patches_holders_only(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A leaf really binding `open` wins over family-wide shadow injection.

    The helper patches just the real holder; the facade (which resolves
    the bare name to the builtin) is left alone — injecting there would
    shadow the builtin for unrelated code, and injecting into the leaf
    is already what the owner path does. See the decision comment in
    ``_resolve_patch_targets``.
    """
    facade, leaf = family
    original = object()
    new = object()
    leaf.open = original  # a real module-global named 'open' on the leaf only
    with monkeypatch.context() as scoped:
        fakes.patch_durability(scoped, "open", new)
        assert leaf.open is new
        assert not hasattr(facade, "open")
    assert leaf.open is original
    assert not hasattr(facade, "open")


def test_helper_state_global_patches_single_owner(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    _facade, leaf = family
    leaf._STAGING_SNAPSHOT_SLOT = None
    fakes.patch_durability(monkeypatch, "_STAGING_SNAPSHOT_SLOT", {"staged": True})
    assert leaf._STAGING_SNAPSHOT_SLOT == {"staged": True}


def test_helper_state_global_copy_raises(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A state global bound twice (copy-rebind, k5) fails LOUD, not partial."""
    facade, leaf = family
    facade._STAGING_SNAPSHOT_SLOT = None
    leaf._STAGING_SNAPSHOT_SLOT = None
    with pytest.raises(AssertionError):
        fakes.patch_durability(monkeypatch, "_STAGING_SNAPSHOT_SLOT", object())


def test_twin_patches_and_restores(
    family: tuple[types.ModuleType, types.ModuleType],
) -> None:
    facade, leaf = family
    original = object()
    new = object()
    facade.target = original
    leaf.target = original
    with fakes.patch_durability_object(facade, "target", new) as yielded:
        assert yielded is new
        assert facade.target is new
        assert leaf.target is new
    assert facade.target is original
    assert leaf.target is original


def test_twin_same_object_every_module(
    family: tuple[types.ModuleType, types.ModuleType],
) -> None:
    facade, leaf = family
    facade.target = object()
    leaf.target = facade.target
    new = object()
    with fakes.patch_durability_object(facade, "target", new):
        assert facade.target is new
        assert leaf.target is new


def test_twin_restores_on_exception(
    family: tuple[types.ModuleType, types.ModuleType],
) -> None:
    facade, leaf = family
    original = object()
    facade.target = original
    leaf.target = original
    with pytest.raises(RuntimeError):
        with fakes.patch_durability_object(facade, "target", object()):
            raise RuntimeError("boom")
    assert facade.target is original
    assert leaf.target is original


def test_twin_nesting_restores_outer(
    family: tuple[types.ModuleType, types.ModuleType],
) -> None:
    facade, leaf = family
    original = object()
    outer = object()
    inner = object()
    facade.target = original
    leaf.target = original
    with fakes.patch_durability_object(facade, "target", outer):
        with fakes.patch_durability_object(facade, "target", inner):
            assert facade.target is inner
            assert leaf.target is inner
        assert facade.target is outer
        assert leaf.target is outer
    assert facade.target is original
    assert leaf.target is original


def test_twin_shadow_removed_on_exit(
    family: tuple[types.ModuleType, types.ModuleType],
) -> None:
    facade, leaf = family
    with fakes.patch_durability_object(facade, "open", object()):
        assert hasattr(facade, "open")
        assert hasattr(leaf, "open")
    assert not hasattr(facade, "open")
    assert not hasattr(leaf, "open")


def test_twin_unknown_name_raises(
    family: tuple[types.ModuleType, types.ModuleType],
) -> None:
    facade, _leaf = family
    with pytest.raises(AttributeError):
        with fakes.patch_durability_object(facade, "no_such_name_anywhere", object()):
            pass  # pragma: no cover


def test_twin_rejects_nonfamily_module(
    family: tuple[types.ModuleType, types.ModuleType],
) -> None:
    _facade, _leaf = family
    outsider = types.ModuleType("m2test.outsider")
    with pytest.raises(TypeError):
        with fakes.patch_durability_object(outsider, "target", object()):
            pass  # pragma: no cover


def test_twin_leaf_mod_patches_family_wide(
    family: tuple[types.ModuleType, types.ModuleType],
) -> None:
    """mod is membership-only: a leaf mod still patches every holder."""
    facade, leaf = family
    original = object()
    new = object()
    facade.target = original
    leaf.target = original
    with fakes.patch_durability_object(leaf, "target", new):
        assert facade.target is new
        assert leaf.target is new
    assert facade.target is original
    assert leaf.target is original


class _SetattrFailModule(types.ModuleType):
    """A family module whose setattr of the patched name explodes mid-loop."""

    def __setattr__(self, name: str, value: object) -> None:
        if name == "target":
            raise RuntimeError("mid-loop failure")
        super().__setattr__(name, value)


def test_twin_mid_loop_failure_restores_earlier_targets(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing mid-loop target unwinds the already-patched facade (no leak)."""
    facade, _leaf = family
    failing = _SetattrFailModule(_LEAF)
    monkeypatch.setitem(sys.modules, _LEAF, failing)
    original = object()
    facade.target = original
    types.ModuleType.__setattr__(failing, "target", original)
    with pytest.raises(RuntimeError, match="mid-loop failure"):
        with fakes.patch_durability_object(facade, "target", object()):
            pass  # pragma: no cover
    assert facade.target is original


def test_helper_distinct_owner_bindings_raise(
    family: tuple[types.ModuleType, types.ModuleType], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same name, distinct objects, facade silent: ambiguous, fail LOUD."""

    lone = types.ModuleType("m2test.lone")
    monkeypatch.setitem(sys.modules, "m2test.lone", lone)
    wider = fakes.DurabilityFamily(facade=_FACADE, leaves=(_LEAF, "m2test.lone"), moved=frozenset())
    monkeypatch.setattr(fakes, "discover_durability_family", lambda path=None: wider)
    facade, leaf = family
    assert not hasattr(facade, "clash")
    leaf.clash = object()
    lone.clash = object()
    assert leaf.clash is not lone.clash
    with pytest.raises(ValueError):
        fakes.patch_durability(monkeypatch, "clash", object())
