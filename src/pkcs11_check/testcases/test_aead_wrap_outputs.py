"""Generated AEAD wrap parameter output tests."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.pack import (
    PackedMechanism,
    mech_ccm_wrap,
    mech_ccm_wrap_generated_nonce,
    mech_gcm_wrap,
    mech_gcm_wrap_generated_iv,
)
from pkcs11_check.raw.recipes import destroy_quietly, get_mechanism_info, read_attributes, wrap_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_WRAP,
    CKF_UNWRAP,
    CKF_WRAP,
    CKG,
    CKG_GENERATE,
    CKG_GENERATE_RANDOM,
    CKK_AES,
    CKM,
    CKM_AES_CCM,
    CKM_AES_GCM,
    CKO_SECRET_KEY,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._error_tuples import MECH_PARAM_UNSUPPORTED_ERRORS
from pkcs11_check.testcases._generated_iv import (
    IV_LEN,
    PATTERN,
    UNWRAP_INTEGRITY_RVS,
    Wrapped,
    check_second_wrap,
    fill_pattern,
    wrong_wrap_iv,
)
from pkcs11_check.testcases._usable_sizes import aes_len, gen_aes_key
from pkcs11_check.testcases._wrap_keys import open_with_ccm_length
from pkcs11_check.testcases.conftest import (
    is_known_error,
    skip_if_mech_param_unsupported,
    unwrap_key_for_mechanism_roundtrip,
)

pytestmark = [pytest.mark.keymgmt, pytest.mark.wrap, pytest.mark.key_is_a_means]


def _require_wrap_flags(rs: Any, mechanism: CKM | int, name: str) -> None:
    info = get_mechanism_info(rs.raw, rs.slot_id, mechanism)
    flags = info["flags"]
    if not (flags & int(CKF_WRAP)) or not (flags & int(CKF_UNWRAP)):
        pytest.skip(f"{name} does not advertise CKF_WRAP and CKF_UNWRAP")


def _read_attribute(
    attrs: Mapping[Any, Any],
    attr: Any,
    *,
    label: str,
    mechanism: str,
) -> Any:
    """Read one provider attribute while retaining unavailable-value evidence."""
    return attr_or_record(
        attrs,
        attr,
        label=f"{label} (producer_mechanism={mechanism})",
        reason="not_operational",
        kind="metadata",
        inherit_mechanism=False,
    )


def _record_attribute_mismatch(
    *,
    label: str,
    expected: Any,
    actual: Any,
    mechanism: str,
    operation: str = "C_GetAttributeValue",
) -> C.Classification:
    """Record a malformed or incorrect CKA_VALUE without raising before cleanup."""
    if actual is MISSING_ATTRIBUTE:
        return C.record_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            summary=f"{label}: provider did not return the requested attribute",
            detail={"attribute": {"name": "CKA_VALUE", "id": int(CKA_VALUE)}},
        )
    if expected is MISSING_ATTRIBUTE:
        return C.record_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            summary=f"{label}: expected value unavailable",
            detail={"attribute": {"name": "CKA_VALUE", "id": int(CKA_VALUE)}},
        )
    return C.record_as(
        "wrong_result",
        kind="crypto",
        label=label,
        operation=operation,
        mechanism=mechanism,
        summary=f"{label}: provider returned {actual!r}; expected {expected!r}",
        detail={
            "attribute": {
                "name": "CKA_VALUE",
                "id": int(CKA_VALUE),
                "expected": repr(expected),
                "actual": repr(actual),
            }
        },
    )


def _record_parameter_mismatch(
    *,
    label: str,
    parameter: str,
    expected: str,
    actual: Any,
    mechanism: str,
) -> C.Classification:
    """Record a wrong C_WrapKey mechanism-parameter output."""
    return C.record_as(
        "wrong_result",
        kind="crypto",
        label=label,
        operation="C_WrapKey",
        mechanism=mechanism,
        summary=f"{label}: provider returned {actual!r}; expected {expected}",
        detail={
            "parameter": {
                "name": parameter,
                "expected": expected,
                "actual": repr(actual),
            }
        },
    )


def _validate_value(
    value: Any,
    *,
    expected: bytes | None,
    expected_len: int,
    label: str,
    mechanism: str,
) -> C.Classification | None:
    """Return a hard finding for a present malformed or mismatched CKA_VALUE."""
    if value is MISSING_ATTRIBUTE:
        return None
    if expected is MISSING_ATTRIBUTE:
        return None
    if not isinstance(value, bytes) or len(value) != expected_len:
        return _record_attribute_mismatch(
            label=label,
            expected=f"{expected_len}-byte bytes",
            actual=value,
            mechanism=mechanism,
        )
    if expected is not None and value != expected:
        return _record_attribute_mismatch(
            label=label,
            expected=expected,
            actual=value,
            mechanism=mechanism,
            operation="C_UnwrapKey",
        )
    return None


def _is_trustworthy_value(value: Any, length: int) -> bool:
    """Return whether a recovered key value is safe to use as an equality oracle."""
    if value is MISSING_ATTRIBUTE:
        return False
    return isinstance(value, bytes) and len(value) == length


def _make_keys(rs: Any, mechanism: str = "CKM_AES_GCM") -> tuple[int, int, Any]:
    """Create keys while retaining handles for caller cleanup and output checks."""
    wrap_h = 0
    target = 0
    try:
        wrap_h = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={
                CKA_WRAP: True,
                CKA_UNWRAP: True,
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
            },
        )
        target = gen_aes_key(
            rs.raw,
            rs.sh,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
        )
        original = _read_attribute(
            read_attributes(rs.raw, rs.sh, target, [CKA_VALUE]),
            CKA_VALUE,
            label=f"{mechanism}:target CKA_VALUE readback",
            mechanism=mechanism,
        )
        _validate_value(
            original,
            expected=None,
            expected_len=aes_len(target),
            label=f"{mechanism}:target CKA_VALUE readback",
            mechanism=mechanism,
        )
        return wrap_h, target, original
    except BaseException:
        if target:
            destroy_quietly(rs.raw, rs.sh, target)
        if wrap_h:
            destroy_quietly(rs.raw, rs.sh, wrap_h)
        raise


@dataclass(frozen=True)
class _WrapCase:
    """One AEAD mechanism whose C_WrapKey parameters have a generator."""

    name: str
    mechanism: CKM
    buffer: str
    parameter: str
    #: Parameters for C_WrapKey with a generator, and for C_UnwrapKey with a given IV. The
    #: second argument is the length of the key to wrap, or for CCM what it wants there.
    generate: Callable[[CKG, int], PackedMechanism]
    given: Callable[[bytes, int], PackedMechanism]


def _unwrap(
    rs: Any, p11_config: Any, case: _WrapCase, wrap_h: int, made: Wrapped, length: int
) -> int:
    def with_length(size: int) -> int:
        return unwrap_key_for_mechanism_roundtrip(
            rs,
            p11_config,
            unwrapping_key=wrap_h,
            wrapped_key=made.output,
            mechanism=case.mechanism,
            attrs={
                CKA_CLASS: CKO_SECRET_KEY,
                CKA_KEY_TYPE: CKK_AES,
                CKA_EXTRACTABLE: True,
                CKA_SENSITIVE: False,
            },
            mech_param=case.given(made.iv, size),
            purpose=f"{case.name} generated-IV wrap roundtrip",
            holds_valid_key=False,  # the caller judges: maybe the reported IV is the wrong one
        )

    if case.mechanism == CKM_AES_CCM:
        return open_with_ccm_length(length, with_length)
    return with_length(length)


def _target_records(
    case: _WrapCase, original: Any, start: int, length: int
) -> list[C.Classification]:
    """What is wrong with the value of the target key; records since ``start`` count too."""
    label = f"{case.name}:target CKA_VALUE readback"
    mine = [record for record in C.get_records()[start:] if record.label == label]
    if original is MISSING_ATTRIBUTE:
        if not any(
            record.reason == "not_operational" and record.operation == "C_GetAttributeValue"
            for record in mine
        ):
            _read_attribute({}, CKA_VALUE, label=label, mechanism=case.name)
        return []
    wrong = [record for record in mine if record.reason == "wrong_result"]
    if not wrong:
        mismatch = _validate_value(
            original, expected=None, expected_len=length, label=label, mechanism=case.name
        )
        wrong = [] if mismatch is None else [mismatch]
    return wrong


def _check_wrap(
    rs: Any,
    p11_config: Any,
    case: _WrapCase,
    generator: CKG,
    wrap_h: int,
    original: Any,
    length: int,
    first: Wrapped,
    again: Callable[[], Wrapped],
) -> list[C.Classification]:
    """Judge a wrapped key and a second one: is the IV new, and is it the reported one?"""

    def not_written(iv: Any) -> C.Classification:
        return _record_parameter_mismatch(
            label=f"{case.name}:{case.parameter} ({generator})",
            parameter=case.parameter,
            expected="a generated IV, and not what the buffer held before",
            actual=iv,
            mechanism=case.name,
        )

    if not isinstance(first.iv, bytes) or first.iv == PATTERN:
        return [not_written(first.iv)]
    second, finding = check_second_wrap(
        case.name, generator, "C_WrapKey", case.parameter, first, again
    )
    results = [] if finding is None else [finding]
    readable = True
    value: Any = MISSING_ATTRIBUTE
    for made in (first, second):
        if made is None:
            break
        if made.iv == PATTERN:
            results.append(not_written(made.iv))
            break
        label = f"{case.name}:unwrapped CKA_VALUE readback"
        unwrapped = 0
        try:
            unwrapped = _unwrap(rs, p11_config, case, wrap_h, made, length)
            if readable:
                value = _read_attribute(
                    read_attributes(rs.raw, rs.sh, unwrapped, [CKA_VALUE]),
                    CKA_VALUE,
                    label=label,
                    mechanism=case.name,
                )
                readable = value is not MISSING_ATTRIBUTE
        except CkrAssertionError as exc:
            if unwrapped or exc.rv not in UNWRAP_INTEGRITY_RVS:
                raise
            results.append(
                wrong_wrap_iv(case.name, generator, "C_WrapKey", case.parameter, made.iv, exc.rv)
            )
            break
        finally:
            if unwrapped:
                destroy_quietly(rs.raw, rs.sh, unwrapped)
        mismatch = _validate_value(
            value,
            expected=original if _is_trustworthy_value(original, length) else None,
            expected_len=length,
            label=label,
            mechanism=case.name,
        )
        if mismatch is not None:
            results.append(mismatch)
            break
    return results


def _check_generators(rs: Any, p11_config: Any, case: _WrapCase) -> None:
    """Check CKG_GENERATE, which every module must have, and CKG_GENERATE_RANDOM."""
    wrap_h = target = 0
    results: list[C.Classification] = []
    refused: dict[CKG, BaseException] = {}
    try:
        start = len(C.get_records())
        wrap_h, target, original = _make_keys(rs, case.name)
        length = aes_len(target)
        results.extend(_target_records(case, original, start, length))
        for generator in (CKG_GENERATE, CKG_GENERATE_RANDOM):

            def wrap(generator: CKG = generator) -> Wrapped:
                params = case.generate(generator, length)
                fill_pattern(params, case.buffer)
                output = wrap_key(rs.raw, rs.sh, wrap_h, target, case.mechanism, mech_param=params)
                return Wrapped(params.buffer_bytes(case.buffer), output, params)

            try:
                first = wrap()
            except CkrAssertionError as exc:
                if not is_known_error(exc, MECH_PARAM_UNSUPPORTED_ERRORS):
                    C.raise_strongest(results)
                    raise
                refused[generator] = exc
                continue
            results.extend(
                _check_wrap(rs, p11_config, case, generator, wrap_h, original, length, first, wrap)
            )
    finally:
        if wrap_h:
            destroy_quietly(rs.raw, rs.sh, wrap_h)
        if target:
            destroy_quietly(rs.raw, rs.sh, target)
    mandatory = refused.get(CKG_GENERATE)
    if mandatory is not None and CKG_GENERATE_RANDOM not in refused:
        results.append(
            C.record_as(
                "not_operational",
                kind="crypto",
                label=f"{case.name}:C_WrapKey with CKG_GENERATE",
                operation="C_WrapKey",
                mechanism=case.name,
                actual=getattr(mandatory, "rv", None),
                summary=(
                    f"{case.name}: C_WrapKey takes CKG_GENERATE_RANDOM but refuses CKG_GENERATE, "
                    "which modules must implement"
                ),
            )
        )
    C.raise_strongest(results)
    if mandatory is not None and CKG_GENERATE_RANDOM in refused:
        skip_if_mech_param_unsupported(mandatory, f"{case.name}: C_WrapKey with a generated IV")


def test_gcm_wrap_generated_iv_roundtrip(
    p11_raw_session: Any, p11_config: Any, p11_interface_version: str
) -> None:
    rs = p11_raw_session
    if p11_interface_version != "3.2":
        pytest.skip("CK_GCM_WRAP_PARAMS generated IV requires v3.2")
    if not rs.has_mechanism("AES_GCM"):
        pytest.skip("CKM_AES_GCM not supported")
    _require_wrap_flags(rs, CKM_AES_GCM, "CKM_AES_GCM")
    aad = b"gcm wrap generated iv"
    _check_generators(
        rs,
        p11_config,
        _WrapCase(
            "CKM_AES_GCM",
            CKM_AES_GCM,
            "iv",
            "pIv",
            lambda generator, _length: mech_gcm_wrap_generated_iv(
                CKM_AES_GCM, iv_len=IV_LEN, iv_generator=generator, aad=aad, tag_bits=128
            ),
            lambda iv, _length: mech_gcm_wrap(CKM_AES_GCM, iv, aad=aad, tag_bits=128),
        ),
    )


def test_ccm_wrap_generated_nonce_roundtrip(
    p11_raw_session: Any, p11_config: Any, p11_interface_version: str
) -> None:
    rs = p11_raw_session
    if p11_interface_version != "3.2":
        pytest.skip("CK_CCM_WRAP_PARAMS generated nonce requires v3.2")
    if not rs.has_mechanism("AES_CCM"):
        pytest.skip("CKM_AES_CCM not supported")
    _require_wrap_flags(rs, CKM_AES_CCM, "CKM_AES_CCM")
    aad = b"ccm wrap generated nonce"
    _check_generators(
        rs,
        p11_config,
        _WrapCase(
            "CKM_AES_CCM",
            CKM_AES_CCM,
            "nonce",
            "pNonce",
            lambda generator, length: mech_ccm_wrap_generated_nonce(
                CKM_AES_CCM,
                data_len=length,
                nonce_len=IV_LEN,
                nonce_generator=generator,
                aad=aad,
                mac_len=16,
            ),
            lambda nonce, length: mech_ccm_wrap(
                CKM_AES_CCM, nonce, data_len=length, aad=aad, mac_len=16
            ),
        ),
    )
