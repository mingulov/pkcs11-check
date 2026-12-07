"""Provider-free tests for the child missing-attribute wire adapter."""

from __future__ import annotations

import inspect
import json
from typing import Any

import pytest

from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.types_std import CKA_EC_PARAMS, CKA_EC_POINT, CKA_MODULUS


def _payload(capsys: pytest.CaptureFixture[str], marker: str) -> dict[str, object]:
    line = capsys.readouterr().out.strip()
    assert line.startswith(f"{marker}:")
    value = json.loads(line.removeprefix(f"{marker}:"))
    assert isinstance(value, dict)
    return value


def test_rsa_missing_fact_has_exact_parent_wire_shape(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from pkcs11_check.testcases._probes._attribute_facts import emit_missing_attribute

    emit_missing_attribute(
        CKA_MODULUS,
        protocol="RSA_ATTRIBUTE",
        context="decrypt:pkcs:random",
    )

    assert _payload(capsys, "RSA_ATTRIBUTE") == {
        "schema": 1,
        "case": "decrypt:pkcs:random",
        "operation": "C_GetAttributeValue",
        "attribute": {"name": ATTR_NAMES[int(CKA_MODULUS)], "id": int(CKA_MODULUS)},
        "state": "missing",
    }


@pytest.mark.parametrize(
    ("attribute", "context", "expected"),
    [
        (
            CKA_EC_POINT,
            "ecdh_aes_wrap_compressed_public_key_buffer_too_small",
            {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)},
        ),
        (
            CKA_EC_PARAMS,
            "ecdh_aes_wrap_compressed_public_key_buffer_too_small",
            {"name": "CKA_EC_PARAMS", "id": int(CKA_EC_PARAMS)},
        ),
    ],
)
def test_ec_missing_fact_has_exact_parent_wire_shape(
    capsys: pytest.CaptureFixture[str],
    attribute: int,
    context: str,
    expected: dict[str, object],
) -> None:
    from pkcs11_check.testcases._probes._attribute_facts import emit_missing_attribute

    emit_missing_attribute(attribute, protocol="EC_SETUP", context=context)

    assert _payload(capsys, "EC_SETUP") == {
        "schema": 1,
        "probe": context,
        "event": "attribute",
        "operation": "C_GetAttributeValue",
        "attribute": expected,
        "state": "missing",
    }


def test_uaf_missing_fact_has_exact_parent_wire_shape(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from pkcs11_check.testcases._probes._attribute_facts import emit_missing_attribute

    emit_missing_attribute(CKA_EC_POINT, protocol="UAF", context="derive")

    assert _payload(capsys, "UAF") == {
        "schema": 1,
        "probe": "derive",
        "event": "SETUP_ATTRIBUTE",
        "attribute": {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)},
        "state": "missing",
        "value_type": None,
        "value_len": None,
    }


@pytest.mark.parametrize(
    ("attribute", "protocol", "context"),
    [
        (True, "EC_SETUP", "ecdh_aes_wrap_compressed_public_key_buffer_too_small"),
        (0x7FFFFFFF, "EC_SETUP", "ecdh_aes_wrap_compressed_public_key_buffer_too_small"),
        (CKA_MODULUS, "EC_SETUP", "ecdh_aes_wrap_compressed_public_key_buffer_too_small"),
        (CKA_EC_POINT, "UAF", "derive-other"),
        (CKA_EC_POINT, "RSA_ATTRIBUTE", "decrypt:pkcs:random"),
        (CKA_MODULUS, "RSA_ATTRIBUTE", "verify:sha256_rsa_pkcs:bitflip"),
        (CKA_MODULUS, "RSA_ATTRIBUTE", "decrypt:bogus:random"),
        (CKA_EC_POINT, "EC_SETUP", "dynamic"),
    ],
)
def test_invalid_adapter_combinations_raise_without_output(
    capsys: pytest.CaptureFixture[str],
    attribute: int,
    protocol: str,
    context: str,
) -> None:
    from pkcs11_check.testcases._probes._attribute_facts import emit_missing_attribute

    with pytest.raises((TypeError, ValueError)):
        emit_missing_attribute(attribute, protocol=protocol, context=context)  # type: ignore[arg-type]
    assert capsys.readouterr().out == ""


def test_helper_does_not_import_classification_or_pytest() -> None:
    from pkcs11_check.testcases._probes import _attribute_facts

    source = inspect.getsource(_attribute_facts)
    assert "import pytest" not in source
    assert "pkcs11_check.classification" not in source


def test_serialization_failures_propagate(monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check.testcases._probes import _attribute_facts

    def fail(*_args: object, **_kwargs: object) -> str:
        raise OSError("broken stdout")

    monkeypatch.setattr(_attribute_facts, "print", fail, raising=False)
    with pytest.raises(OSError, match="broken stdout"):
        _attribute_facts.emit_missing_attribute(
            CKA_EC_POINT,
            protocol="UAF",
            context="derive",
        )


def _scripted_read(mapping: dict[int, object], calls: list[list[int]] | None = None) -> Any:
    def _read(raw: object, sh: int, handle: int, attributes: list[int]) -> dict[int, object]:
        if calls is not None:
            calls.append(list(attributes))
        return mapping

    return _read


def test_read_required_attribute_returns_present_rsa_modulus_without_fact(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases._probes import _attribute_facts

    value = b"modulus"
    calls: list[list[int]] = []
    monkeypatch.setattr(
        _attribute_facts, "read_attributes", _scripted_read({int(CKA_MODULUS): value}, calls)
    )

    result = _attribute_facts.read_required_attribute(
        object(), 7, 9, int(CKA_MODULUS), protocol="RSA_ATTRIBUTE", context="decrypt:pkcs:random"
    )

    assert result is value
    assert calls == [[int(CKA_MODULUS)]]
    assert capsys.readouterr().out == ""


def test_read_required_attribute_emits_missing_fact_for_absent_rsa_modulus(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE
    from pkcs11_check.testcases._probes import _attribute_facts

    monkeypatch.setattr(_attribute_facts, "read_attributes", _scripted_read({}))

    result = _attribute_facts.read_required_attribute(
        object(), 7, 9, int(CKA_MODULUS), protocol="RSA_ATTRIBUTE", context="decrypt:pkcs:random"
    )

    assert result is MISSING_ATTRIBUTE
    assert _payload(capsys, "RSA_ATTRIBUTE") == {
        "schema": 1,
        "case": "decrypt:pkcs:random",
        "operation": "C_GetAttributeValue",
        "attribute": {"name": ATTR_NAMES[int(CKA_MODULUS)], "id": int(CKA_MODULUS)},
        "state": "missing",
    }


def test_read_required_attribute_emits_present_ec_fact_and_preserves_bytes_identity(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases._probes import _attribute_facts

    value = b"point"
    monkeypatch.setattr(
        _attribute_facts, "read_attributes", _scripted_read({int(CKA_EC_POINT): value})
    )

    result = _attribute_facts.read_required_attribute(
        object(),
        7,
        9,
        int(CKA_EC_POINT),
        protocol="EC_SETUP",
        context="ecdh_aes_wrap_compressed_public_key_buffer_too_small",
    )

    assert result is value
    assert _payload(capsys, "EC_SETUP") == {
        "schema": 1,
        "probe": "ecdh_aes_wrap_compressed_public_key_buffer_too_small",
        "event": "attribute",
        "operation": "C_GetAttributeValue",
        "attribute": {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)},
        "state": "present",
        "value_len": len(value),
    }


@pytest.mark.parametrize(
    ("attribute", "value", "expected_type", "expected_len"),
    [
        (CKA_EC_POINT, None, "NoneType", None),
        (CKA_EC_PARAMS, False, "bool", None),
        (CKA_EC_POINT, 0, "int", None),
        (CKA_EC_PARAMS, "curve", "str", None),
        (CKA_EC_POINT, bytearray(b"point"), "bytearray", None),
        (CKA_EC_PARAMS, b"", "bytes", 0),
    ],
)
def test_read_required_attribute_emits_unusable_ec_fact_for_nonusable_values(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    attribute: int,
    value: object,
    expected_type: str,
    expected_len: int | None,
) -> None:
    from pkcs11_check.testcases._probes import _attribute_facts

    monkeypatch.setattr(
        _attribute_facts, "read_attributes", _scripted_read({int(attribute): value})
    )

    result = _attribute_facts.read_required_attribute(
        object(),
        7,
        9,
        int(attribute),
        protocol="EC_SETUP",
        context="ecdh_aes_wrap_compressed_public_key_buffer_too_small",
    )

    assert result is None
    assert _payload(capsys, "EC_SETUP") == {
        "schema": 1,
        "probe": "ecdh_aes_wrap_compressed_public_key_buffer_too_small",
        "event": "attribute",
        "operation": "C_GetAttributeValue",
        "attribute": {
            "name": "CKA_EC_PARAMS" if attribute == CKA_EC_PARAMS else ATTR_NAMES[int(attribute)],
            "id": int(attribute),
        },
        "state": "unusable",
        "value_type": expected_type,
        "value_len": expected_len,
    }


def test_read_required_attribute_emits_missing_ec_fact_for_absent_attribute(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE
    from pkcs11_check.testcases._probes import _attribute_facts

    monkeypatch.setattr(_attribute_facts, "read_attributes", _scripted_read({}))

    result = _attribute_facts.read_required_attribute(
        object(),
        7,
        9,
        int(CKA_EC_POINT),
        protocol="EC_SETUP",
        context="ecdh_aes_wrap_compressed_public_key_buffer_too_small",
    )

    assert result is MISSING_ATTRIBUTE
    assert _payload(capsys, "EC_SETUP")["state"] == "missing"


def test_read_required_attribute_emits_uaf_fact_for_absent_peer_point(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE
    from pkcs11_check.testcases._probes import _attribute_facts

    monkeypatch.setattr(_attribute_facts, "read_attributes", _scripted_read({}))

    result = _attribute_facts.read_required_attribute(
        object(), 7, 9, int(CKA_EC_POINT), protocol="UAF", context="derive"
    )

    assert result is MISSING_ATTRIBUTE
    assert _payload(capsys, "UAF") == {
        "schema": 1,
        "probe": "derive",
        "event": "SETUP_ATTRIBUTE",
        "attribute": {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)},
        "state": "missing",
        "value_type": None,
        "value_len": None,
    }


def test_read_required_attribute_treats_refused_attribute_as_missing(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.raw.recipes import AttrReadResult, AttrRefusal
    from pkcs11_check.raw.types_std import CKR_ATTRIBUTE_SENSITIVE
    from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE
    from pkcs11_check.testcases._probes import _attribute_facts

    refused = AttrReadResult()
    refused.refusals[int(CKA_EC_POINT)] = AttrRefusal(
        ckr=int(CKR_ATTRIBUTE_SENSITIVE), leaked_len=8
    )
    monkeypatch.setattr(_attribute_facts, "read_attributes", _scripted_read(refused))  # type: ignore[arg-type]

    result = _attribute_facts.read_required_attribute(
        object(),
        7,
        9,
        int(CKA_EC_POINT),
        protocol="EC_SETUP",
        context="ecdh_aes_wrap_compressed_public_key_buffer_too_small",
    )

    assert result is MISSING_ATTRIBUTE
    assert _payload(capsys, "EC_SETUP")["state"] == "missing"


@pytest.mark.parametrize("attribute", [True, "CKA_MODULUS", None])
def test_read_required_attribute_rejects_noninteger_attribute_without_read(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    attribute: object,
) -> None:
    from pkcs11_check.testcases._probes import _attribute_facts

    calls: list[list[int]] = []
    monkeypatch.setattr(_attribute_facts, "read_attributes", _scripted_read({}, calls))

    with pytest.raises(TypeError, match="non-boolean integer"):
        _attribute_facts.read_required_attribute(
            object(),
            7,
            9,
            attribute,
            protocol="RSA_ATTRIBUTE",
            context="decrypt:pkcs:random",  # type: ignore[arg-type]
        )

    assert calls == []
    assert capsys.readouterr().out == ""


def test_read_required_attribute_invalid_adapter_combination_raises_without_output(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases._probes import _attribute_facts

    calls: list[list[int]] = []
    monkeypatch.setattr(_attribute_facts, "read_attributes", _scripted_read({}, calls))

    with pytest.raises(ValueError, match="invalid EC_SETUP missing-attribute adapter"):
        _attribute_facts.read_required_attribute(
            object(),
            7,
            9,
            int(CKA_MODULUS),
            protocol="EC_SETUP",
            context="ecdh_aes_wrap_compressed_public_key_buffer_too_small",
        )

    assert calls == [[int(CKA_MODULUS)]]
    assert capsys.readouterr().out == ""


def test_read_required_attribute_returns_present_none_value_without_fact(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE
    from pkcs11_check.testcases._probes import _attribute_facts

    monkeypatch.setattr(
        _attribute_facts, "read_attributes", _scripted_read({int(CKA_MODULUS): None})
    )

    result = _attribute_facts.read_required_attribute(
        object(), 7, 9, int(CKA_MODULUS), protocol="RSA_ATTRIBUTE", context="decrypt:pkcs:random"
    )

    assert result is None
    assert result is not MISSING_ATTRIBUTE
    assert capsys.readouterr().out == ""


def test_read_required_attributes_issues_one_paired_call_with_one_fact_each(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases._probes import _attribute_facts

    point = b"point-bytes"
    params = b"params-bytes"
    calls: list[list[int]] = []
    monkeypatch.setattr(
        _attribute_facts,
        "read_attributes",
        _scripted_read({int(CKA_EC_POINT): point, int(CKA_EC_PARAMS): params}, calls),
    )

    result = _attribute_facts.read_required_attributes(
        object(),
        7,
        9,
        [int(CKA_EC_POINT), int(CKA_EC_PARAMS)],
        protocol="EC_SETUP",
        context="ecdh_aes_wrap_compressed_public_key_buffer_too_small",
    )

    assert result == (point, params)
    assert calls == [[int(CKA_EC_POINT), int(CKA_EC_PARAMS)]]
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0].removeprefix("EC_SETUP:"))
    second = json.loads(lines[1].removeprefix("EC_SETUP:"))
    assert first["attribute"] == {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)}
    assert first["state"] == "present"
    assert first["value_len"] == len(point)
    assert second["attribute"] == {"name": "CKA_EC_PARAMS", "id": int(CKA_EC_PARAMS)}
    assert second["state"] == "present"
    assert second["value_len"] == len(params)


def test_read_required_attributes_rejects_noninteger_element_without_read(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.testcases._probes import _attribute_facts

    calls: list[list[int]] = []
    monkeypatch.setattr(_attribute_facts, "read_attributes", _scripted_read({}, calls))

    with pytest.raises(TypeError, match="non-boolean integer"):
        _attribute_facts.read_required_attributes(
            object(),
            7,
            9,
            [int(CKA_EC_POINT), True],  # type: ignore[list-item]
            protocol="EC_SETUP",
            context="ecdh_aes_wrap_compressed_public_key_buffer_too_small",
        )

    assert calls == []
    assert capsys.readouterr().out == ""


def test_read_required_attributes_passes_present_peer_and_withholds_aggregate_refusal(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Paired reads pass present peers through and read withheld values as missing.

    Characterization pin for the aggregate-refusal contract: an attribute
    the core withheld under an aggregate refusal (aggregate CKR recorded as
    unattributed context, no per-attribute cause) reads missing with one
    missing fact, while a present peer in the same result passes through
    with its present fact.
    """
    from pkcs11_check.raw.recipes import AttrReadResult, AttrRefusal
    from pkcs11_check.raw.types_std import CKR_ATTRIBUTE_TYPE_INVALID
    from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE
    from pkcs11_check.testcases._probes import _attribute_facts

    point = b"point-bytes"
    mixed = AttrReadResult()
    mixed[int(CKA_EC_POINT)] = point
    mixed.refusals[int(CKA_EC_PARAMS)] = AttrRefusal(
        ckr=int(CKR_ATTRIBUTE_TYPE_INVALID), malformed=True, reported_len=8, capacity=8
    )
    monkeypatch.setattr(_attribute_facts, "read_attributes", _scripted_read(mixed))

    result = _attribute_facts.read_required_attributes(
        object(),
        7,
        9,
        [int(CKA_EC_POINT), int(CKA_EC_PARAMS)],
        protocol="EC_SETUP",
        context="ecdh_aes_wrap_compressed_public_key_buffer_too_small",
    )

    assert result == (point, MISSING_ATTRIBUTE)
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0].removeprefix("EC_SETUP:"))
    second = json.loads(lines[1].removeprefix("EC_SETUP:"))
    assert first["attribute"] == {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)}
    assert first["state"] == "present"
    assert second["attribute"] == {"name": "CKA_EC_PARAMS", "id": int(CKA_EC_PARAMS)}
    assert second["state"] == "missing"
