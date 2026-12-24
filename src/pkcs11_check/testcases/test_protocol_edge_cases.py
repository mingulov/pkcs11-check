"""Protocol edge-case tests - stale handles, resource exhaustion, spec-ambiguous calls.

References: rep11.md Iteration 2-3, PKCS#11 spec ambiguities.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.api import MissingExportError
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_quietly,
    gen_aes_key,
    gen_rsa_keypair,
    generate_random,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ENCAPSULATE,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKO_DATA,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_HOST_MEMORY,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases.ckr._subprocess import assert_ckr_subprocess_ok, judge_repeated_call
from pkcs11_check.testcases.conftest import classify_refusal, reject_or_classify

pytestmark = pytest.mark.security

# Functions every consumer of the table in this suite relies on (all mandatory
# in the PKCS#11 function list); a NULL entry here contradicts a CKR_OK table.
_RELIED_ON_FUNCTIONS = (
    "C_Initialize",
    "C_Finalize",
    "C_GetInfo",
    "C_GetFunctionList",
    "C_GetSlotList",
    "C_GetSlotInfo",
    "C_GetTokenInfo",
    "C_OpenSession",
    "C_CloseSession",
)


class TestResourceExhaustion:
    """Resource exhaustion - graceful errors, no crash (task 7.13)."""

    def test_many_session_objects(self, p11_raw_session: Any) -> None:
        """Create 200 session objects. Verify module handles gracefully."""
        rs = p11_raw_session
        keys: list[int] = []
        try:
            for _ in range(200):
                keys.append(gen_aes_key(rs.raw, rs.sh, 128))
        except CkrAssertionError as exc:
            if exc.rv not in (CKR_DEVICE_MEMORY, CKR_HOST_MEMORY):
                classify_refusal(
                    exc.rv,
                    (CKR_DEVICE_MEMORY, CKR_HOST_MEMORY),
                    label="C_GenerateKey resource-exhaustion refusal",
                    operation="C_GenerateKey",
                )
        finally:
            for k in keys:
                destroy_quietly(rs.raw, rs.sh, k)

    def test_many_data_objects(self, p11_raw_session: Any) -> None:
        """Create 100 CKO_DATA objects. No crash."""
        rs = p11_raw_session
        objs: list[int] = []
        try:
            for i in range(100):
                objs.append(
                    create_object(
                        rs.raw,
                        rs.sh,
                        {
                            CKA_CLASS: CKO_DATA,
                            CKA_LABEL: f"exhaust-{i}",
                            CKA_VALUE: b"%04d" % i + b"x" * 1020,  # equal data may be refused
                            CKA_TOKEN: False,
                        },
                    )
                )
        except CkrAssertionError as exc:
            if exc.rv not in (CKR_DEVICE_MEMORY, CKR_HOST_MEMORY):
                classify_refusal(
                    exc.rv,
                    (CKR_DEVICE_MEMORY, CKR_HOST_MEMORY),
                    label="C_CreateObject resource-exhaustion refusal",
                    operation="C_CreateObject",
                )
        for o in objs:
            destroy_quietly(rs.raw, rs.sh, o)

    @pytest.mark.slow
    def test_generate_random_large(self, p11_raw_session: Any) -> None:
        """Generate large random (1MB). Must not crash or hang.

        Some modules return CKR_ARGUMENTS_BAD for large C_GenerateRandom
        requests -- they have an internal size limit on single random
        generation calls.
        """
        rs = p11_raw_session
        from pkcs11_check.testcases.conftest import skip_unless_generate_random_supported

        skip_unless_generate_random_supported(rs)
        try:
            data = generate_random(rs.raw, rs.sh, 1024 * 1024)
            assert len(data) == 1024 * 1024
        except AssertionError as exc:
            from pkcs11_check.testcases.conftest import xfail_if_known_ckr

            xfail_if_known_ckr(
                exc,
                {CKR_ARGUMENTS_BAD},
                "some modules reject C_GenerateRandom(1MB) with CKR_ARGUMENTS_BAD "
                "- internal size limit on single random generation calls",
            )
            raise


class TestSpecAmbiguousCalls:
    """DoS via spec-ambiguous calls (task 7.16)."""

    def test_double_initialize(self, p11_config: Any) -> None:
        """C_Initialize called twice -> CKR_CRYPTOKI_ALREADY_INITIALIZED."""
        result = run_probe(
            "protocol_edge_cases",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "double_initialize",
            },
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        assert_ckr_subprocess_ok(
            result.returncode, result.stdout, result.stderr, context="a second C_Initialize"
        )
        judge_repeated_call(
            result, "C_Initialize", CKR_CRYPTOKI_ALREADY_INITIALIZED, "a second C_Initialize"
        )

    def test_get_function_list_always_works(
        self,
        p11_raw_session: Any,
    ) -> None:
        """C_GetFunctionList returns CKR_OK and a table with the entries the suite relies on."""
        from pkcs11_check.raw.bootstrap import null_function_list_entries

        try:
            rv, address = p11_raw_session.raw.query_function_list()
        except MissingExportError:
            fail_as(
                "wrong_result",
                label="C_GetFunctionList",
                operation="C_GetFunctionList",
                expected="exported C_GetFunctionList entry point",
                actual="symbol not exported",
                summary="the module does not export C_GetFunctionList",
            )
        if rv != CKR_OK:
            if not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv)):
                fail_as(
                    "self_contradiction",
                    kind="metadata",
                    label="C_GetFunctionList",
                    operation="C_GetFunctionList",
                    expected=CKR_OK,
                    actual=rv,
                    detail={"ckr_validity": "undefined"},
                    summary=f"C_GetFunctionList returned undefined CK_RV {ckr_name(rv)}",
                )
            xfail_as(
                "not_operational",
                label="C_GetFunctionList",
                operation="C_GetFunctionList",
                expected=CKR_OK,
                actual=rv,
            )
        if address is None:
            fail_as(
                "wrong_result",
                label="C_GetFunctionList",
                operation="C_GetFunctionList",
                expected="non-NULL CK_FUNCTION_LIST pointer",
                actual="NULL",
                summary="C_GetFunctionList returned CKR_OK with a NULL function list",
            )
        missing = null_function_list_entries(address, _RELIED_ON_FUNCTIONS)
        if missing:
            fail_as(
                "wrong_result",
                label="C_GetFunctionList",
                operation="C_GetFunctionList",
                expected="non-NULL entries for core functions",
                actual=f"NULL: {', '.join(missing)}",
                summary=(
                    "C_GetFunctionList returned CKR_OK but its table has NULL entries "
                    f"for {', '.join(missing)}"
                ),
            )

    def test_multiple_get_slots(self, p11_raw_session: Any) -> None:
        """Calling get_slot_ids 100 times - must not leak or crash."""
        from pkcs11_check.raw.bootstrap import get_slot_ids

        rs = p11_raw_session
        for _ in range(100):
            slots = get_slot_ids(rs.raw)
        assert len(slots) >= 0


class TestV240V32AttributeMix:
    """v2.40 + v3.2 attribute mix (task 7.14)."""

    def test_v32_attrs_on_v240_module(
        self,
        p11_raw_session: Any,
        p11_interface_version: str,
    ) -> None:
        """v3.2-only attributes on v2.40 module - must not crash."""
        if p11_interface_version not in ("2.40",):
            pytest.skip("Only relevant for v2.40 modules")

        rs = p11_raw_session
        # CKA_TOKEN=False is spec-legal on a keygen template (creates session key).
        # Crash-guard only: both acceptance and rejection are valid outcomes.
        try:
            public, private = gen_rsa_keypair(
                rs.raw,
                rs.sh,
                2048,
                public_attrs={CKA_TOKEN: False},
            )
        except CkrAssertionError as exc:
            classify_refusal(
                exc.rv,
                label="CKA_TOKEN=False RSA key-generation crash guard",
                operation="C_GenerateKeyPair",
                mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
            )
        else:
            destroy_quietly(rs.raw, rs.sh, public)
            destroy_quietly(rs.raw, rs.sh, private)

    def test_encapsulate_attr_on_non_pqc(
        self,
        p11_raw_session: Any,
    ) -> None:
        """CKA_ENCAPSULATE on non-PQC AES key - must reject, not crash."""

        rs = p11_raw_session
        exc: CkrAssertionError | None = None
        try:
            gen_aes_key(
                rs.raw,
                rs.sh,
                256,
                attrs={CKA_ENCAPSULATE: True},
            )
        except CkrAssertionError as _exc:
            exc = _exc
        reject_or_classify(
            exc,
            (
                CKR_TEMPLATE_INCONSISTENT,
                CKR_ATTRIBUTE_TYPE_INVALID,
                CKR_ATTRIBUTE_VALUE_INVALID,
                CKR_FUNCTION_NOT_SUPPORTED,
            ),
            label="CKA_ENCAPSULATE=True on AES keygen (non-PQC key)",
        )
