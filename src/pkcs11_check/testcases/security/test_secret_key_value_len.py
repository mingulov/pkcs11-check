"""Crash-safe probes for oversized secret-key ``CKA_VALUE_LEN`` templates.

These tests cover entry points not exercised by the existing key-generation
overflow probes. The target bug class is storing a caller-supplied secret-key
length before validating it, then reusing that stored length during cleanup,
digest, derive, unwrap, copy, or zeroization.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.types_std import (
    _CK_ULONG_MAX,
    CKA_KEY_TYPE,
    CKF_WRAP,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._probes._emit import parse_provider_finding
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._probes.secret_key_value_len import WRAP_REFUSED
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._well_formed import AES_KEY, require_import
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    classify_refusal,
    skip_unless_mechanism_flag,
)
from pkcs11_check.testcases.security.conftest import (
    assert_subprocess_no_crash,
    handle_child_provider_finding,
)

pytestmark = [pytest.mark.security, pytest.mark.subprocess]

_ULONG_MAX = int(_CK_ULONG_MAX)
_HKDF_SHA256_MAX_OUTPUT = 255 * 32
_VALUE_LEN_REJECT_RVS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_INVALID,
    CKR_FUNCTION_FAILED,
)


def _parse_prefixed_int(output: str, prefix: str) -> int:
    for line in output.splitlines():
        if line.startswith(prefix):
            return int(line.removeprefix(prefix), 0)
    raise AssertionError(f"Missing {prefix!r} line in subprocess output: {output[-300:]}")


def _judge_target(
    stdout: str,
    context: str,
    operation: str,
    mechanism: str | None = None,
    *,
    allow_ok: bool = True,
) -> int:
    """The code of the call under test. An error of the module is no refusal of the length."""
    rv = _parse_prefixed_int(stdout, "TARGET_RV:")
    classify_refusal(
        rv,
        _VALUE_LEN_REJECT_RVS,
        label=context,
        allow_ok=allow_ok,
        operation=operation,
        mechanism=mechanism,
    )
    return rv


class TestCreateObjectSecretKeyValueLen:
    """``C_CreateObject`` secret-key templates with oversized ``CKA_VALUE_LEN``."""

    @pytest.mark.parametrize(
        ("key_type_name", "include_value"),
        (
            pytest.param("CKK_GENERIC_SECRET", True, id="generic_secret_with_value"),
            pytest.param("CKK_GENERIC_SECRET", False, id="generic_secret_without_value"),
            pytest.param("CKK_AES", True, id="aes_with_value"),
        ),
    )
    def test_create_secret_key_with_oversized_value_len_does_not_crash(
        self,
        p11_config: Any,
        key_type_name: str,
        include_value: bool,
        request: pytest.FixtureRequest,
    ) -> None:
        """A bad secret-key import template must reject cleanly or tear down cleanly."""
        result = run_probe(
            "secret_key_value_len",
            {
                "module_path": str(p11_config.module),
                "which": "create_object",
                "key_type_name": key_type_name,
                "include_value": include_value,
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = (
            f"C_CreateObject({key_type_name}, "
            f"CKA_VALUE_LEN={_ULONG_MAX:#x}, include_value={include_value})"
        )
        if handle_child_provider_finding(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
            expected_reason="self_contradiction",
            expected_kind="metadata",
            operation="C_GetAttributeValue",
            mechanism=None,
        ):
            return
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
        )
        key_type = CKK_AES if key_type_name == "CKK_AES" else CKK_GENERIC_SECRET
        well_formed = {**AES_KEY, CKA_KEY_TYPE: key_type}
        rv = _judge_target(result.stdout, context, "C_CreateObject")
        require_import(request, rv, well_formed, key_type_name)


class TestExistingSecretKeyValueLen:
    """Existing secret-key paths with oversized ``CKA_VALUE_LEN`` templates."""

    def test_copy_secret_key_with_oversized_value_len_does_not_crash(
        self,
        p11_config: Any,
    ) -> None:
        """``C_CopyObject`` must reject a bad output template or tear down cleanly."""
        result = run_probe(
            "secret_key_value_len",
            {
                "module_path": str(p11_config.module),
                "which": "copy_secret_key",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"C_CopyObject(secret key, CKA_VALUE_LEN={_ULONG_MAX:#x})"
        if handle_child_provider_finding(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
            expected_reason="self_contradiction",
            expected_kind="metadata",
            operation="C_GetAttributeValue",
            mechanism=None,
        ):
            return
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
        )
        _judge_target(result.stdout, context, "C_CopyObject")

    def test_set_secret_key_oversized_value_len_does_not_crash(
        self,
        p11_config: Any,
    ) -> None:
        """``C_SetAttributeValue`` must not persist a toxic secret length."""
        result = run_probe(
            "secret_key_value_len",
            {
                "module_path": str(p11_config.module),
                "which": "set_secret_key_attr",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"C_SetAttributeValue(secret key, CKA_VALUE_LEN={_ULONG_MAX:#x})"
        if handle_child_provider_finding(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
            expected_reason="self_contradiction",
            expected_kind="metadata",
            operation="C_GetAttributeValue",
            mechanism=None,
        ):
            return
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
        )
        _judge_target(result.stdout, context, "C_SetAttributeValue")


class TestDigestKeySecretKeyValueLen:
    """``C_DigestKey`` must not consume a toxic stored secret length."""

    def test_digest_key_after_oversized_value_len_import_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        request: pytest.FixtureRequest,
    ) -> None:
        """Digesting an accepted bad-length secret key must be clean and correct."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")

        result = run_probe(
            "secret_key_value_len",
            {
                "module_path": str(p11_config.module),
                "which": "digest_key",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"C_DigestKey(secret key imported with CKA_VALUE_LEN={_ULONG_MAX:#x})"
        # The probe can report the stored length or a wrong digest.
        finding, _ = parse_provider_finding(result.stdout)
        digest = finding is not None and finding["reason"] == "wrong_result"
        if handle_child_provider_finding(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
            expected_reason="wrong_result" if digest else "self_contradiction",
            expected_kind="crypto" if digest else "metadata",
            operation="C_DigestKey" if digest else "C_GetAttributeValue",
            mechanism="CKM_SHA256",
        ):
            return
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
        )
        if "IMPORT_RV:" in result.stdout:
            # The length was refused where it came in, so no stored length can do harm.
            rv = _parse_prefixed_int(result.stdout, "IMPORT_RV:")
            context = f"C_CreateObject(CKK_GENERIC_SECRET, CKA_VALUE_LEN={_ULONG_MAX:#x})"
            classify_refusal(rv, _VALUE_LEN_REJECT_RVS, label=context, operation="C_CreateObject")
            well_formed = {**AES_KEY, CKA_KEY_TYPE: CKK_GENERIC_SECRET}
            require_import(request, rv, well_formed, "CKK_GENERIC_SECRET")
            return
        _judge_target(result.stdout, context, "C_DigestKey", "CKM_SHA256")


class TestUnwrapSecretKeyValueLen:
    """``C_UnwrapKey`` output templates with oversized ``CKA_VALUE_LEN``."""

    def test_aes_ecb_unwrap_oversized_value_len_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """A valid wrapped key with a toxic output template must not corrupt state."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not supported")
        if not rs.has_mechanism("AES_ECB"):
            pytest.skip("CKM_AES_ECB not supported")

        result = run_probe(
            "secret_key_value_len",
            {
                "module_path": str(p11_config.module),
                "which": "aes_ecb_unwrap",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"C_UnwrapKey(AES_ECB, CKA_VALUE_LEN={_ULONG_MAX:#x})"
        if result.returncode == 0 and WRAP_REFUSED in result.stdout:
            skip_unless_mechanism_flag(rs, "AES_ECB", CKF_WRAP)
        if handle_child_provider_finding(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
            expected_reason="self_contradiction",
            expected_kind="metadata",
            operation="C_GetAttributeValue",
            mechanism="CKM_AES_ECB",
        ):
            return
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
        )
        _judge_target(result.stdout, context, "C_UnwrapKey", "CKM_AES_ECB")


class TestGenerateKeySecretKeyValueLen:
    """``C_GenerateKey`` output templates with oversized ``CKA_VALUE_LEN``."""

    def test_generic_secret_generate_key_oversized_value_len_rejects_cleanly(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Variable-length generic-secret generation must reject impossible sizes."""
        rs = p11_raw_session
        if not rs.has_mechanism("GENERIC_SECRET_KEY_GEN"):
            pytest.skip("CKM_GENERIC_SECRET_KEY_GEN not supported")

        result = run_probe(
            "secret_key_value_len",
            {
                "module_path": str(p11_config.module),
                "which": "generate_generic_secret",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"C_GenerateKey(GENERIC_SECRET, CKA_VALUE_LEN={_ULONG_MAX:#x})"
        if handle_child_provider_finding(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
            expected_reason="self_contradiction",
            expected_kind="metadata",
            operation="C_GetAttributeValue",
            mechanism="CKM_GENERIC_SECRET_KEY_GEN",
        ):
            return
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
        )
        rv = _parse_prefixed_int(result.stdout, "TARGET_RV:")
        classify_negative_rv(
            rv,
            _VALUE_LEN_REJECT_RVS,
            label=f"C_GenerateKey(GENERIC_SECRET, CKA_VALUE_LEN={_ULONG_MAX:#x})",
        )

    def test_pbkdf2_generate_key_oversized_value_len_rejects_cleanly(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """PBKDF2 output length must reject ``CK_ULONG_MAX`` without crashing."""
        rs = p11_raw_session
        if not rs.has_mechanism("PKCS5_PBKD2"):
            pytest.skip("CKM_PKCS5_PBKD2 not supported")

        result = run_probe(
            "secret_key_value_len",
            {
                "module_path": str(p11_config.module),
                "which": "generate_pbkdf2",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"C_GenerateKey(PBKDF2, CKA_VALUE_LEN={_ULONG_MAX:#x})"
        if handle_child_provider_finding(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
            expected_reason="self_contradiction",
            expected_kind="metadata",
            operation="C_GetAttributeValue",
            mechanism="CKM_PKCS5_PBKD2",
        ):
            return
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
        )
        rv = _parse_prefixed_int(result.stdout, "TARGET_RV:")
        classify_negative_rv(
            rv,
            _VALUE_LEN_REJECT_RVS,
            label=f"C_GenerateKey(PBKDF2, CKA_VALUE_LEN={_ULONG_MAX:#x})",
        )


class TestDeriveKeySecretKeyValueLen:
    """``C_DeriveKey`` output templates with oversized ``CKA_VALUE_LEN``."""

    @pytest.mark.parametrize(
        "output_value_len",
        (
            pytest.param(_HKDF_SHA256_MAX_OUTPUT, id="hkdf_sha256_max_output"),
            pytest.param(_ULONG_MAX, id="ulong_max"),
        ),
    )
    def test_hkdf_derive_max_output_value_len_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        output_value_len: int,
    ) -> None:
        """HKDF output lengths must not corrupt object creation or teardown."""
        rs = p11_raw_session
        if not rs.has_mechanism("HKDF_DERIVE"):
            pytest.skip("CKM_HKDF_DERIVE not supported")

        result = run_probe(
            "secret_key_value_len",
            {
                "module_path": str(p11_config.module),
                "which": "hkdf_derive",
                "output_value_len": output_value_len,
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"C_DeriveKey(HKDF_SHA256, CKA_VALUE_LEN={output_value_len:#x})"
        if handle_child_provider_finding(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
            expected_reason="self_contradiction",
            expected_kind="metadata",
            operation="C_GetAttributeValue",
            mechanism="CKM_HKDF_DERIVE",
        ):
            return
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
        )
        # No module can give the impossible length.
        possible = output_value_len != _ULONG_MAX
        rv = _judge_target(
            result.stdout, context, "C_DeriveKey", "CKM_HKDF_DERIVE", allow_ok=possible
        )
        if rv == CKR_OK and "VALUE_LEN_VALUE:" in result.stdout:
            length = _parse_prefixed_int(result.stdout, "VALUE_LEN_VALUE:")
            if length != output_value_len:
                fail_as(
                    "wrong_result",
                    kind="metadata",
                    label=context,
                    operation="C_DeriveKey",
                    mechanism="CKM_HKDF_DERIVE",
                    expected=f"{output_value_len} bytes",
                    actual=f"{length} bytes",
                    summary=f"{context}: CKR_OK, but the new key has {length} bytes",
                )
