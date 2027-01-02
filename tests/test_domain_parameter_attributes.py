"""Generated domain parameters are objects with a class, a key type, CKA_LOCAL and CKA_TOKEN."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import _scripted_objects as so
import pytest

from pkcs11_check import classification, plugin
from pkcs11_check.core import time_factor
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.testcases import _usable_sizes, test_mech_attribute
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY
from pkcs11_check.testcases.test_mech_attribute import KeptParameters
from pkcs11_check.testcases.test_mech_attribute import TestKeyAttributes as Attributes

_KEY_TYPES = {
    int(ck.CKM_DSA_PARAMETER_GEN): ck.CKK_DSA,
    int(ck.CKM_DH_PKCS_PARAMETER_GEN): ck.CKK_DH,
    int(ck.CKM_X9_42_DH_PARAMETER_GEN): ck.CKK_X9_42_DH,
}
_TESTS = {
    ck.CKA_CLASS: Attributes().test_class_attribute,
    ck.CKA_KEY_TYPE: Attributes().test_key_type_matches_template,
    ck.CKA_LOCAL: Attributes().test_local_flag_on_generated_key,
    ck.CKA_TOKEN: Attributes().test_token_flag_matches_template,
}
_WRONG = {
    ck.CKA_CLASS: so.ulong(ck.CKO_SECRET_KEY),
    ck.CKA_KEY_TYPE: so.ulong(ck.CKK_RSA),
    ck.CKA_LOCAL: b"\0",
    ck.CKA_TOKEN: b"\1",
}
_MECHANISMS = pytest.mark.parametrize("mechanism", _KEY_TYPES, ids=["DSA", "DH", "X9.42"])
_NAMES = dict(zip(_TESTS, ("CKA_CLASS", "CKA_KEY_TYPE", "CKA_LOCAL", "CKA_TOKEN"), strict=True))
_ATTRIBUTES = pytest.mark.parametrize("attribute", _TESTS, ids=_NAMES.values())


@pytest.fixture(autouse=True)
def _forget() -> Iterator[None]:
    classification.clear()
    _usable_sizes.reset_usable_sizes()
    yield
    classification.clear()
    _usable_sizes.reset_usable_sizes()


class _Module(so.ObjectStore):
    """``shown`` replaces attributes of the new object, and None takes one away."""

    def __init__(self, shown: dict[Any, bytes | None] | None = None, smallest: int = 0) -> None:
        super().__init__()
        self.shown, self.smallest = shown or {}, smallest
        self.sizes: list[int] = []
        self.answer = int(ck.CKR_OK)
        self.session = 1

    def C_GenerateKey(  # noqa: N802
        self, session: int, mechanism: Any, template: Any, count: int, out: Any
    ) -> int:
        if self.answer != ck.CKR_OK:
            return self.answer
        asked = so.parse(template, count)
        kind = int(mechanism._obj.mechanism)
        q = int.from_bytes(asked.get(int(ck.CKA_SUBPRIME_BITS), b""), "little")
        self.sizes.append(bits := int.from_bytes(asked[int(ck.CKA_PRIME_BITS)], "little"))
        # X9.42 needs the length of q, and the two others have no such attribute to give.
        assert q == ({1024: 160, 2048: 256}[bits] if kind == ck.CKM_X9_42_DH_PARAMETER_GEN else 0)
        if bits < self.smallest:
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        made = asked | {
            int(ck.CKA_CLASS): so.ulong(ck.CKO_DOMAIN_PARAMETERS),
            int(ck.CKA_KEY_TYPE): so.ulong(_KEY_TYPES[kind]),
            int(ck.CKA_LOCAL): b"\1",
        }
        shown = {**made, **{int(each): value for each, value in self.shown.items()}}
        return self.add({each: v for each, v in shown.items() if v is not None}, out, "")


def _run(
    attribute: int, module: _Module, mechanism: int, kept: KeptParameters | None = None
) -> None:
    config = MECHANISM_REGISTRY[mechanism]
    name = ckm_name(mechanism).removeprefix("CKM_")
    entry = MechEntry(mechanism, name, ck.CKF_GENERATE, 0, 0, config)
    rs = so.session(module)
    kept = kept or KeptParameters()
    kept.use(rs, lambda: module.session)
    _TESTS[attribute](rs, entry, kept)


@_ATTRIBUTES
@_MECHANISMS
def test_right_parameters_pass(attribute: int, mechanism: int) -> None:
    module = _Module()
    _run(attribute, module, mechanism)
    assert module.sizes
    assert not classification.get_records()


@_ATTRIBUTES
@_MECHANISMS
def test_each_wrong_attribute_fails(attribute: int, mechanism: int) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(attribute, _Module({attribute: _WRONG[attribute]}), mechanism)
    record = classification.get_records()[-1]
    assert (record.outcome, record.kind) == ("fail", "metadata")
    assert _NAMES[attribute] in record.label


@_ATTRIBUTES
def test_the_other_attributes_are_judged_by_their_own_tests(attribute: int) -> None:
    others = {each: value for each, value in _WRONG.items() if each != attribute}
    _run(attribute, _Module(others), int(ck.CKM_DH_PKCS_PARAMETER_GEN))
    assert not classification.get_records()


@_ATTRIBUTES
def test_an_attribute_that_is_not_there_is_a_deviation(attribute: int) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(attribute, _Module({attribute: None}), int(ck.CKM_DSA_PARAMETER_GEN))
    assert classification.get_records()[-1].reason == "not_operational"


@_MECHANISMS
def test_a_token_with_long_parameters_only_is_tested_too(mechanism: int) -> None:
    module = _Module({ck.CKA_LOCAL: b"\0"}, smallest=2048)
    with pytest.raises(pytest.fail.Exception, match="CKA_LOCAL=False"):
        _run(ck.CKA_LOCAL, module, mechanism)
    assert 2048 in module.sizes


@_ATTRIBUTES
@pytest.mark.parametrize(
    ("answer", "outcome"),
    [
        (ck.CKR_KEY_SIZE_RANGE, pytest.skip.Exception),
        (ck.CKR_MECHANISM_INVALID, pytest.skip.Exception),
        (ck.CKR_DEVICE_ERROR, pytest.xfail.Exception),
    ],
)
def test_refused_parameters_say_nothing(attribute: int, answer: int, outcome: Any) -> None:
    """The DSA, DH and X9.42 tests judge the refusal. A fault of the module stays visible."""
    module = _Module()
    module.answer = int(answer)
    with pytest.raises(outcome, match=ckr_name(answer)):
        _run(attribute, module, int(ck.CKM_X9_42_DH_PARAMETER_GEN))


@_ATTRIBUTES
def test_a_generator_with_a_structure_is_left_to_the_dsa_tests(attribute: int) -> None:
    module = _Module()
    with pytest.raises(pytest.skip.Exception, match="test_dsa_complete"):
        _run(attribute, module, int(ck.CKM_DSA_FIPS_G_GEN))
    assert not module.sizes


@_MECHANISMS
def test_one_set_is_enough_for_all_four_tests(mechanism: int) -> None:
    """The search for a prime can take minutes."""
    module, kept = _Module(), KeptParameters()
    for attribute in _TESTS:
        _run(attribute, module, mechanism, kept)
    assert len(module.sizes) == len(module.objects) == 1


def test_a_new_session_gets_a_new_set() -> None:
    """The old one went with its session."""
    module, kept = _Module(), KeptParameters()
    for module.session in (1, 2):
        module.objects.clear()
        _run(ck.CKA_TOKEN, module, int(ck.CKM_DSA_PARAMETER_GEN), kept)
    assert len(module.sizes) == 2


def test_a_refusal_is_not_asked_for_again() -> None:
    module, kept = _Module(smallest=4096), KeptParameters()
    with pytest.raises(pytest.skip.Exception, match="CKR_ATTRIBUTE_VALUE_INVALID"):
        _run(ck.CKA_CLASS, module, int(ck.CKM_DH_PKCS_PARAMETER_GEN), kept)
    asked = len(module.sizes)
    with pytest.raises(pytest.skip.Exception, match="an earlier test of this file"):
        _run(ck.CKA_LOCAL, module, int(ck.CKM_DH_PKCS_PARAMETER_GEN), kept)
    assert len(module.sizes) == asked


@pytest.mark.parametrize(("factor", "seconds"), [("1", 900), ("2", 1800)])
def test_only_the_search_for_a_prime_may_take_as_long_as_in_the_dh_tests(
    monkeypatch: pytest.MonkeyPatch, factor: str, seconds: int
) -> None:
    """Another mechanism that hangs would hold up the run.

    The factor is the one of this process. An import may have been in the process it is a copy of.
    """
    monkeypatch.setenv(time_factor.ENV, factor)
    entries = [
        MechEntry(mechanism, ckm_name(mechanism), ck.CKF_GENERATE, 0, 0, config)
        for mechanism, config in MECHANISM_REGISTRY.items()
        if config.expected_flags & (ck.CKF_GENERATE | ck.CKF_GENERATE_KEY_PAIR)
    ]
    catalog = SimpleNamespace(filter_registered=lambda _flags: entries)
    monkeypatch.setattr(plugin, "_ensure_mechanism_catalog", lambda _config: catalog)
    asked = SimpleNamespace(
        fixturenames=["mech_keygen_entry"],
        config=None,
        definition=SimpleNamespace(path=Path(test_mech_attribute.__file__)),
        parametrize=lambda _name, values, **_more: given.extend(values),
    )
    given: list[Any] = []
    plugin.pytest_generate_tests(asked)  # type: ignore[arg-type]
    limits = {
        each.values[0].mech_id: [mark.args for mark in each.marks]
        for each in given
        if not isinstance(each, MechEntry)
    }
    search = {each for each, config in MECHANISM_REGISTRY.items() if config.is_param_gen}
    search -= {ck.CKM_DSA_FIPS_G_GEN}  # it has the primes already
    assert limits == dict.fromkeys(search, [(seconds,)])
    assert len(given) == len(entries) > len(limits)
    assert "timeout" not in [each.name for each in getattr(Attributes, "pytestmark", [])]
