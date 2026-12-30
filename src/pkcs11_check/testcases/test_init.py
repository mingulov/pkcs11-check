"""Cryptoki initialization and library management tests.

Tests C_Initialize / C_Finalize behavior, library info queries,
and basic lifecycle operations per OASIS PKCS#11 specification.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import resolve_slot_id
from pkcs11_check.raw.types_std import CKR_FUNCTION_NOT_SUPPORTED
from pkcs11_check.testcases._interface_version import check_interface_version
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._slot_mechanisms import note_no_mechanism
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = pytest.mark.access


class TestLibraryInit:
    """Test basic library initialization and info queries."""

    def test_library_loads_and_has_info(self, p11_module: Any) -> None:
        """Library loads successfully and exposes raw interface."""
        raw = p11_module.raw
        assert raw is not None
        # Raw interface exposes available function names
        fnames = raw.available_function_names()
        assert len(fnames) > 0

    def test_library_version_available(self, p11_module: Any) -> None:
        """Library reports an interface version."""
        ver = p11_module.interface_version
        check_interface_version(ver)

    def test_library_description_available(self, p11_module: Any, p11_config: Any) -> None:
        """Library has readable token info (label/model) for the selected slot."""
        slots = p11_module.get_slots(token_present=True)
        if not slots:
            pytest.skip("No token-present slots")
        token = resolve_slot_id(slots, p11_config.slot).get_token()
        # Label is space-padded to 32 bytes per spec; strip and check type
        assert isinstance(token.label, str)


class TestSlotDiscovery:
    """Test slot discovery after initialization."""

    def test_get_slots_returns_list(self, p11_module: Any) -> None:
        """C_GetSlotList returns a list."""
        slots = p11_module.get_slots()
        assert isinstance(slots, list)

    def test_get_slots_with_token(self, p11_module: Any) -> None:
        """C_GetSlotList with token_present=True returns subset."""
        all_slots = p11_module.get_slots()
        token_slots = p11_module.get_slots(token_present=True)
        assert len(token_slots) <= len(all_slots)

    def test_slot_mechanisms_queryable(self, p11_module: Any) -> None:
        """Each slot's mechanism list is queryable. It may be empty."""
        slots = p11_module.get_slots(token_present=True)
        for slot in slots:
            mechs = slot.get_mechanisms()
            if not mechs:
                assert CKR_FUNCTION_NOT_SUPPORTED not in slot.inspect_mechanisms().ckrs, (
                    "the module has no C_GetMechanismList, so nobody can know its mechanisms"
                )
                note_no_mechanism(slot.slot_id)


class TestEndOfTheProcess:
    """What the module does by itself when a program ends."""

    @pytest.mark.parametrize("session", [False, True], ids=["initialized", "open-session"])
    def test_a_program_that_ends_without_c_finalize(self, p11_config: Any, session: bool) -> None:
        """A program that stops at an error does so, and must not crash in its end.

        PKCS#11 does not speak about that. So nothing but a crash or a hang is a failure.
        """
        result = run_probe(
            "end_without_finalize",
            {"module_path": str(p11_config.module), "slot_id": p11_config.slot, "session": session},
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "a program that ends without C_Finalize"
        answer = (result.returncode, result.stdout, result.stderr)
        assert_subprocess_completed(
            *answer, context=context, observation=result.observation, crash_kind="lifecycle"
        )
        assert_subprocess_no_crash(*answer, context=context, observation=result.observation)


class TestRepeatedInit:
    """Test that the module handles repeated operations gracefully."""

    def test_multiple_lib_loads(self, p11_module: Any, p11_config: Any) -> None:
        """Loading the library a second time yields an equivalent, working handle.

        The session-scoped module keeps ownership of C_Initialize/C_Finalize: the
        second load only opens a further handle on the shared library (no
        C_Initialize, no C_Finalize), and the first module must still answer.
        """
        second = RawPKCS11.from_lib(str(p11_module.path), interface=p11_config.interface)
        first_names = p11_module.raw.available_function_names()
        second_names = second.available_function_names()
        if second_names != first_names or second.interface_version != p11_module.interface_version:
            first_api = p11_module.raw.function_table_source
            second_api = second.function_table_source
            fail_as(
                "wrong_result",
                label="second library load",
                # Name the API only when both handles obtained their table the same way.
                operation=first_api if first_api == second_api else None,
                expected=f"{p11_module.interface_version} / {len(first_names)} functions",
                actual=f"{second.interface_version} / {len(second_names)} functions",
                detail={"first_table_api": first_api, "second_table_api": second_api},
                summary=(
                    "second load of the library exposed a different function table "
                    f"(interface {second.interface_version!r} vs "
                    f"{p11_module.interface_version!r}; "
                    f"differing entries: {sorted(first_names ^ second_names)})"
                ),
            )
        # The shared initialization must be undisturbed by the second load.
        assert isinstance(p11_module.get_slots(), list)

    def test_repeated_slot_queries(self, p11_module: Any) -> None:
        """Querying slots repeatedly should give consistent results."""
        slots1 = p11_module.get_slots(token_present=True)
        slots2 = p11_module.get_slots(token_present=True)
        assert len(slots1) == len(slots2)

    def test_repeated_mechanism_queries(self, p11_module: Any, p11_config: Any) -> None:
        """Querying mechanisms repeatedly should give consistent results."""
        slot = resolve_slot_id(p11_module.get_slots(token_present=True), p11_config.slot)
        mechs1 = slot.get_mechanisms()
        mechs2 = slot.get_mechanisms()
        assert len(mechs1) == len(mechs2)
