"""Probe the template the checker would send. No native module or key operation."""

from __future__ import annotations

from ctypes import sizeof
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core import preflight
from pkcs11_check.core._durability_io import CounterPersistenceError
from pkcs11_check.core.loader import RawSlot
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_MODULUS_BITS,
    CKA_VALUE_LEN,
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKF_GENERATE,
    CKF_GENERATE_KEY_PAIR,
    CKM_AES_CBC,
    CKM_AES_ECB,
    CKM_AES_KEY_GEN,
    CKM_AES_XTS_KEY_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKR_OK,
)
from pkcs11_check.testcases import mechanism_helpers, test_mech_encrypt, test_mech_keygen
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog, MechEntry
from pkcs11_check.testcases.mechanism_registry import MechConfig

AES = int(CKM_AES_KEY_GEN)
XTS = int(CKM_AES_XTS_KEY_GEN)
RSA = int(CKM_RSA_PKCS_KEY_PAIR_GEN)
CBC = int(CKM_AES_CBC)
ECB = int(CKM_AES_ECB)


class _TemplateObservedError(Exception):
    """Stop at the boundary once the public length attribute has been copied."""

    def __init__(self, mechanism: int, count: int) -> None:
        super().__init__("template observed")
        self.mechanism = mechanism
        self.count = count


class _Inventory:
    def __init__(self, target: int, low: int, high: int) -> None:
        self.ids = (target, AES) if target in (CBC, ECB) else (target,)
        self.low = low
        self.high = high

    def available_function_names(self) -> set[str]:
        return {"C_GetMechanismList", "C_GetMechanismInfo", "C_GenerateKey", "C_GenerateKeyPair"}

    def C_GetMechanismList(self, slot: int, dst: Any, count: Any) -> int:  # noqa: N802
        assert slot == 4
        if dst is not None:
            assert count._obj.value == len(self.ids)
            for i, mech in enumerate(self.ids):
                dst[i] = mech
        count._obj.value = len(self.ids)
        return int(CKR_OK)

    def C_GetMechanismInfo(self, slot: int, mech: int, info: Any) -> int:  # noqa: N802
        assert slot == 4 and mech in self.ids
        info._obj.ulMinKeySize = self.low
        info._obj.ulMaxKeySize = self.high
        if mech == RSA:
            info._obj.flags = CKF_GENERATE_KEY_PAIR
        elif mech in (ECB, CBC):
            info._obj.flags = CKF_ENCRYPT | CKF_DECRYPT
        else:
            info._obj.flags = CKF_GENERATE
        return int(CKR_OK)

    @staticmethod
    def _value(tmpl: Any, n: int, attr: int) -> int:
        values = [tmpl[i] for i in range(n) if tmpl[i].type == attr]
        assert len(values) == 1 and values[0].ulValueLen == sizeof(CK_ULONG)
        return int(CK_ULONG.from_address(values[0].pValue).value)

    def C_GenerateKey(self, sh: int, mech: Any, tmpl: Any, n: int, out: Any) -> None:  # noqa: N802
        raise _TemplateObservedError(mech._obj.mechanism, self._value(tmpl, n, CKA_VALUE_LEN))

    def C_GenerateKeyPair(self, sh: int, mech: Any, pub: Any, n: int, *rest: Any) -> None:  # noqa: N802
        raise _TemplateObservedError(mech._obj.mechanism, self._value(pub, n, CKA_MODULUS_BITS))


class _SplitInventory(_Inventory):
    """Operation and generator advertise different ranges over the same unit."""

    def __init__(self, op: tuple[int, int], gen: tuple[int, int]) -> None:
        super().__init__(CBC, *op)
        self.gen = gen

    def C_GetMechanismInfo(self, slot: int, mech: int, info: Any) -> int:  # noqa: N802
        result = super().C_GetMechanismInfo(slot, mech, info)
        if mech == AES:
            info._obj.ulMinKeySize, info._obj.ulMaxKeySize = self.gen
        return result


def _manifest(monkeypatch: pytest.MonkeyPatch, raw: Any) -> Any:
    slot = RawSlot(4, raw)
    module = SimpleNamespace(
        interface_version="3.2", raw=raw, get_slots=lambda token_present: [slot]
    )
    monkeypatch.setattr(preflight, "load_module", lambda *_a, **_k: module)
    manifest = preflight.probe_capabilities(Path("inert"), "3.2", 0)
    assert manifest.status == "ok", manifest.error
    return manifest


def test_partial_preflight_keeps_the_known_bound_and_other_mechanisms(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class PartialInventory(_Inventory):
        def C_GetMechanismInfo(self, slot: int, mech: int, info: Any) -> int:  # noqa: N802
            if mech != CBC:
                return super().C_GetMechanismInfo(slot, mech, info)
            info._obj.ulMinKeySize = 24
            info._obj.flags = CKF_ENCRYPT | CKF_DECRYPT
            return int(CKR_OK)

    manifest = _manifest(monkeypatch, PartialInventory(CBC, 16, 32))
    catalog = MechanismCatalog.from_manifest(manifest)
    entry = catalog.get(CBC)
    assert entry is not None and (entry.min_key_size, entry.max_key_size) == (24, None)
    assert entry in catalog.filter_by_flag(int(CKF_ENCRYPT))
    assert mechanism_helpers.pick_key_size(entry, MechConfig(key_sizes=(128, 192, 256))) == 192
    peer = catalog.get(AES)
    assert peer is not None and (peer.min_key_size, peer.max_key_size) == (16, 32)


def _roundtrip_request(monkeypatch: pytest.MonkeyPatch, raw: _Inventory) -> int:
    manifest = _manifest(monkeypatch, raw)
    entry = MechanismCatalog.from_manifest(manifest).get(CBC)
    assert entry is not None
    rs = SimpleNamespace(
        sh=7,
        slot_id=4,
        raw=raw,
        has_mechanism=lambda name: name.removeprefix("CKM_") in manifest.mechanisms,
    )
    with pytest.raises(_TemplateObservedError) as observed:
        test_mech_encrypt.TestMechEncryptRoundtrip().test_roundtrip(rs, entry)
    assert observed.value.mechanism == AES
    return observed.value.count


@pytest.mark.parametrize(
    ("target", "low", "high"),
    [
        pytest.param(AES, 16, 16, id="aes16"),
        pytest.param(AES, 16, 32, id="aes16-32"),
        pytest.param(AES, 24, 24, id="aes24"),
        pytest.param(AES, 32, 32, id="aes32"),
        pytest.param(XTS, 32, 32, id="xts32"),
        pytest.param(XTS, 64, 64, id="xts64"),
        pytest.param(CBC, 16, 16, id="cbc16"),
        pytest.param(CBC, 32, 32, id="cbc32"),
        pytest.param(ECB, 24, 24, id="ecb24"),
        pytest.param(RSA, 2048, 2048, id="rsa2048"),
        pytest.param(RSA, 3072, 3072, id="rsa3072"),
        pytest.param(RSA, 4096, 4096, id="rsa4096"),
    ],
)
def test_preflight_range_reaches_template(
    monkeypatch: pytest.MonkeyPatch, target: int, low: int, high: int
) -> None:
    raw: Any = _Inventory(target, low, high)
    slot = RawSlot(4, raw)
    module = SimpleNamespace(
        interface_version="3.2", raw=raw, get_slots=lambda token_present: [slot]
    )
    monkeypatch.setattr(preflight, "load_module", lambda *_a, **_k: module)
    manifest = preflight.probe_capabilities(Path("inert"), "3.2", 0)
    assert manifest.status == "ok", manifest.error
    entry = MechanismCatalog.from_manifest(manifest).get(target)
    assert entry is not None and (entry.min_key_size, entry.max_key_size) == (low, high)
    rs = SimpleNamespace(
        sh=7,
        slot_id=4,
        raw=raw,
        has_mechanism=lambda name: name.removeprefix("CKM_") in manifest.mechanisms,
    )
    with pytest.raises(_TemplateObservedError) as observed:
        if target in (CBC, ECB):
            test_mech_encrypt.TestMechEncryptRoundtrip().test_roundtrip(rs, entry)
        else:
            test_mech_keygen.TestMechKeygen().test_generate_key(rs, entry)
    assert observed.value.mechanism == (AES if target in (CBC, ECB) else target)
    assert low <= observed.value.count <= high, "generated request outside advertised range"


@pytest.mark.parametrize(
    ("op", "gen", "want"),
    [
        pytest.param((16, 32), (32, 32), 32, id="generator-narrows"),
        pytest.param((32, 32), (16, 32), 32, id="operation-narrows"),
        pytest.param((16, 24), (24, 32), 24, id="single-common-size"),
        pytest.param((24, 32), (16, 24), 24, id="single-common-size-reversed"),
        pytest.param((16, 16), (16, 32), 16, id="first-common-size"),
        pytest.param((16, 32), (16, 32), 16, id="identical-ranges"),
    ],
)
def test_generated_key_stays_within_operation_and_generator_overlap(
    monkeypatch: pytest.MonkeyPatch, op: tuple[int, int], gen: tuple[int, int], want: int
) -> None:
    """A generated setup key must fit both the operation and generator ranges."""
    request = _roundtrip_request(monkeypatch, _SplitInventory(op, gen))
    allowed = {n for n in (16, 24, 32) if op[0] <= n <= op[1] and gen[0] <= n <= gen[1]}
    assert allowed, "test setup needs an overlapping size"
    assert request == want, f"request {request} misses the common sizes {sorted(allowed)}"
    assert request in allowed


@pytest.mark.parametrize(
    ("op", "gen"),
    [
        pytest.param((16, 16), (32, 32), id="low-operation-high-generator"),
        pytest.param((32, 32), (16, 16), id="high-operation-low-generator"),
    ],
)
def test_disjoint_operation_and_generator_withholds_request(
    monkeypatch: pytest.MonkeyPatch, op: tuple[int, int], gen: tuple[int, int]
) -> None:
    """No common size means not exercised, never an out-of-range request."""
    with pytest.raises(pytest.skip.Exception, match="no common key size"):
        _roundtrip_request(monkeypatch, _SplitInventory(op, gen))


def test_unreadable_generator_range_keeps_operation_range(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without a generator record the operation range still selects in units."""
    raw: Any = _Inventory(CBC, 24, 24)
    manifest = _manifest(monkeypatch, raw)
    entry = MechanismCatalog.from_manifest(manifest).get(CBC)
    assert entry is not None
    rs = SimpleNamespace(
        sh=7,
        raw=raw,
        has_mechanism=lambda name: name.removeprefix("CKM_") in manifest.mechanisms,
    )
    with pytest.raises(_TemplateObservedError) as observed:
        test_mech_encrypt.TestMechEncryptRoundtrip().test_roundtrip(rs, entry)
    assert observed.value.mechanism == AES
    assert observed.value.count == 24, "operation range alone must select 24 bytes"


def _picker_setup(monkeypatch: pytest.MonkeyPatch, exc: BaseException) -> tuple[Any, Any, Any]:
    entry = MechEntry(
        mech_id=CBC, mech_name="AES_CBC", flags=0, min_key_size=16, max_key_size=32, config=None
    )
    config = MechConfig(key_sizes=(128, 192, 256))
    rs = SimpleNamespace(slot_id=4, raw=object())

    def fail(*_args: Any) -> Any:
        raise exc

    monkeypatch.setattr(mechanism_helpers, "get_mechanism_info", fail)
    return rs, entry, config


def test_counter_persistence_error_propagates_out_of_picker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A K=1 accounting failure at the info query must never fall back."""
    rs, entry, config = _picker_setup(
        monkeypatch, CounterPersistenceError("disk full at C_GetMechanismInfo entry")
    )
    with pytest.raises(CounterPersistenceError, match="disk full"):
        mechanism_helpers._pick_generated_key_size(rs, entry, config, AES)


def test_ordinary_info_query_failure_keeps_operation_range_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An ordinary query failure still means unknown generator range."""
    rs, entry, config = _picker_setup(monkeypatch, RuntimeError("query failed"))
    assert mechanism_helpers._pick_generated_key_size(rs, entry, config, AES) == 128
