"""A module with an unreliable C_GetMechanismInfo is still tested.

SoftHSM 2.6.1 returns ``CKR_OK`` for some mechanisms and only ORs its flags into the
caller's structure. The answer is wrong and stays reported, but the flags the module set
are known, so the tests that depend on them have to run.
"""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any, cast

import pytest

from pkcs11_check.classification import clear, get_records
from pkcs11_check.core.preflight import (
    CapabilityManifest,
    capability_identity_v1,
    observed_mechanism_flags,
)
from pkcs11_check.raw.mechanism_info_evidence import observe_mechanism_info
from pkcs11_check.raw.types_std import CKF_DECRYPT, CKF_DIGEST, CKF_ENCRYPT
from pkcs11_check.testcases import test_mech_flags as mech_flags
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog, MechEntry
from pkcs11_check.testcases.mechanism_selection import encrypt_roundtrip
from tests._skip_assert import assert_xfails

pytestmark = pytest.mark.timeout(60)

BOTH = int(CKF_ENCRYPT) | int(CKF_DECRYPT)


def _observe(write: Callable[[Any, int], int]) -> Any:
    calls: list[int] = []

    def info(_slot: int, _mechanism: int, pointer: Any) -> int:
        output = pointer._obj
        output.ulMinKeySize, output.ulMaxKeySize = 16, 32
        calls.append(1)
        return write(output, len(calls))

    return observe_mechanism_info(cast(Any, SimpleNamespace(C_GetMechanismInfo=info)), 0, 1)


def _ors(output: Any, _call: int) -> int:
    output.flags |= BOTH
    return 0


def _assigns(output: Any, _call: int) -> int:
    output.flags = BOTH
    return 0


def _writes_nothing(_output: Any, _call: int) -> int:
    return 0


def _refuses(output: Any, _call: int) -> int:
    output.flags = BOTH
    return 6


def test_flags_that_are_only_ored_in_are_recovered_but_not_confirmed() -> None:
    evidence = _observe(_ors)
    assert "flags" not in evidence.fields
    assert evidence.set_flags == BOTH


def test_a_correct_module_confirms_its_flags() -> None:
    evidence = _observe(_assigns)
    assert evidence.fields["flags"] == evidence.set_flags == BOTH


@pytest.mark.parametrize("write", [_writes_nothing, _refuses])
def test_no_flags_are_invented(write: Callable[[Any, int], int]) -> None:
    evidence = _observe(write)
    assert "flags" not in evidence.fields
    assert evidence.set_flags == 0


def _row(**extra: Any) -> dict[str, Any]:
    return {
        "min_key_size": 16,
        "max_key_size": 32,
        "error": "incomplete or changing C_GetMechanismInfo output",
        "ckrs": [0, 0],
        **extra,
    }


def _entry(row: dict[str, Any]) -> MechEntry:
    catalog = MechanismCatalog.from_manifest(SimpleNamespace(mechanism_info={"CKM_AES_CBC": row}))
    (entry,) = catalog.all_entries()
    return entry


def test_set_flags_select_the_tests_and_the_finding_stays() -> None:
    entry = _entry(_row(set_flags=BOTH))
    assert entry.flags == BOTH and entry.info_error is not None
    assert encrypt_roundtrip(entry).selected
    clear()
    assert_xfails(mech_flags.TestMechFlags().test_expected_flags_present, None, entry)
    (record,) = get_records()
    assert record.reason == "honest_deviation"


@pytest.mark.parametrize("row", [_row(), _row(set_flags=0)])
def test_unknown_flags_select_nothing_and_say_why(row: dict[str, Any]) -> None:
    decision = encrypt_roundtrip(_entry(row))
    assert not decision.selected
    assert [reason.code for reason in decision.reasons] == ["info_unconfirmed"]


def test_a_missing_flag_of_an_unreliable_answer_is_unknown_not_absent() -> None:
    decision = encrypt_roundtrip(_entry(_row(set_flags=int(CKF_ENCRYPT))))
    assert [reason.code for reason in decision.reasons] == ["info_unconfirmed"]
    honest = _entry({"flags": int(CKF_ENCRYPT), "min_key_size": 16, "max_key_size": 32})
    assert [reason.code for reason in encrypt_roundtrip(honest).reasons] == ["missing_flags"]


def test_a_skip_does_not_call_an_unknown_flag_not_advertised() -> None:
    with pytest.raises(pytest.skip.Exception, match="unknown"):
        mech_flags._require_flag(_entry(_row(set_flags=BOTH)), int(CKF_DIGEST), "CKF_DIGEST")
    honest = _entry({"flags": BOTH, "min_key_size": 16, "max_key_size": 32})
    with pytest.raises(pytest.skip.Exception, match="not advertised"):
        mech_flags._require_flag(honest, int(CKF_DIGEST), "CKF_DIGEST")
    mech_flags._require_flag(honest, int(CKF_ENCRYPT), "CKF_ENCRYPT")


def _manifest(row: dict[str, Any]) -> CapabilityManifest:
    return CapabilityManifest(
        status="ok",
        module_path="/module.so",
        requested_interface="auto",
        interface_version="3.0",
        slot_index=0,
        slot_count=1,
        mechanisms=["CKM_AES_CBC"],
        mechanism_info={"CKM_AES_CBC": row},
    )


def test_the_plan_identity_covers_the_set_flags() -> None:
    identities = [capability_identity_v1(_manifest(_row(set_flags=f))) for f in (0, BOTH)]
    assert identities[0] != identities[1]
    (entry,) = identities[1].effective_catalog
    assert entry.has_error and entry.flags == BOTH


def test_unconfirmed_flags_never_prove_that_a_flag_is_absent() -> None:
    manifest = _manifest(_row(set_flags=BOTH))
    identity = capability_identity_v1(manifest)
    assert observed_mechanism_flags(identity, manifest.mechanism_info) == ()
