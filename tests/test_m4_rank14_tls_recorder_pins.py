"""TLS relation-mismatch recorders characterization pins (CF 81x2).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared TLS relation-mismatch recorders helper).
Consumer: the TLS relation-mismatch recorders shared helper (the relation-mismatch recorder region
in ``src/pkcs11_check/testcases/test_tls12.py`` /
``src/pkcs11_check/testcases/test_wtls.py``) and the suite.

Characterization record (frozen): ``test_tls12.py:[236:317]`` +
``test_wtls.py:[221:304]``; both IN-PLACE. Each span crosses function
boundaries (recorder tail + whole ``_record_relation_mismatch`` +
``_validate_output`` head); the pins call each covered function directly
and pin every in-span branch's returned classification. Out-of-span seam
guards (wtls MISSING branch, validate clean arm) are marked as such.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKA_KEY_TYPE, CKA_VALUE
from pkcs11_check.testcases import test_tls12 as tls12
from pkcs11_check.testcases import test_wtls as wtls

_MODULES: dict[str, Any] = {"tls12": tls12, "wtls": wtls}


def _missing(module: str) -> Any:
    return getattr(_MODULES[module], "MISSING_ATTRIBUTE")


_RELATION_CASES = ["left_missing", "right_missing", "both_present"]


@pytest.mark.parametrize("module", ["tls12", "wtls"])
@pytest.mark.parametrize("case", _RELATION_CASES)
def test_m4_r14_relation_mismatch(module: str, case: str) -> None:
    """Both relation recorders split absence from relation violation identically."""
    mod = _MODULES[module]
    missing = _missing(module)
    left: Any = b"L" * 16
    right: Any = b"R" * 16
    if case == "left_missing":
        left = missing
    elif case == "right_missing":
        right = missing
    record = mod._record_relation_mismatch(
        label="lbl",
        expected="must_differ",
        left=left,
        left_label="left",
        left_mechanism="CKM_LEFT",
        right=right,
        right_label="right",
        right_mechanism="CKM_RIGHT",
    )
    if case == "left_missing":
        assert record.reason == "not_operational"
        assert record.kind == "metadata"
        assert record.label == "lbl:left"
        assert record.operation == "C_GetAttributeValue"
        assert record.mechanism == "CKM_LEFT"
        assert record.detail == {"attribute": {"name": "CKA_VALUE", "id": int(CKA_VALUE)}}
    elif case == "right_missing":
        assert record.reason == "not_operational"
        assert record.kind == "metadata"
        assert record.label == "lbl:right"
        assert record.operation == "C_GetAttributeValue"
        assert record.mechanism == "CKM_RIGHT"
    else:
        assert record.reason == "wrong_result"
        assert record.kind == "crypto"
        assert record.label == "lbl"
        assert record.operation == "C_DeriveKey"
        assert record.mechanism is None
        relation = record.detail["relation"]
        assert relation["operator"] == "must_differ"
        assert relation["expected"] == "must_differ"
        assert relation["left"]["mechanism"] == "CKM_LEFT"
        assert relation["right"]["mechanism"] == "CKM_RIGHT"
        assert relation["left"]["actual"] == repr(b"L" * 16)
        assert relation["right"]["actual"] == repr(b"R" * 16)


@pytest.mark.parametrize("value", [b"v" * 8, "not-bytes"])
def test_m4_r14_parameter_mismatch(value: Any) -> None:
    """The TLS 1.2 parameter recorder reports wrong_result with parameter detail."""
    record = tls12._record_parameter_mismatch(
        label="lbl",
        parameter="CKA_VALUE",
        expected=b"e" * 8,
        actual=value,
        mechanism="CKM_TLS12",
    )
    assert record.reason == "wrong_result"
    assert record.kind == "crypto"
    assert record.label == "lbl"
    assert record.operation == "C_DeriveKey"
    assert record.mechanism == "CKM_TLS12"
    assert record.detail == {
        "parameter": {
            "name": "CKA_VALUE",
            "expected": repr(b"e" * 8),
            "actual": repr(value),
        }
    }


@pytest.mark.parametrize("attr", [CKA_VALUE, CKA_KEY_TYPE])
def test_m4_r14_wtls_wrong_attribute(attr: Any) -> None:
    """The WTLS wrong-attribute tail reports wrong_result with attribute detail."""
    expected_name = "CKA_KEY_TYPE" if int(attr) == int(CKA_KEY_TYPE) else "CKA_VALUE"
    record = wtls._record_wrong_attribute(
        attr=attr,
        label="lbl",
        expected=b"e",
        actual=b"a",
        kind="crypto",
        mechanism="CKM_WTLS",
        operation="C_DeriveKey",
    )
    assert record.reason == "wrong_result"
    assert record.kind == "crypto"
    assert record.detail == {
        "attribute": {
            "name": expected_name,
            "id": int(attr),
            "expected": repr(b"e"),
            "actual": repr(b"a"),
        }
    }


def test_m4_r14_wtls_missing_seam() -> None:
    """SEAM GUARD (out-of-span head): missing attributes stay not_operational."""
    record = wtls._record_wrong_attribute(
        attr=CKA_VALUE,
        label="lbl",
        expected=b"e",
        actual=_missing("wtls"),
        kind="crypto",
        mechanism="CKM_WTLS",
        operation="C_DeriveKey",
    )
    assert record.reason == "not_operational"
    assert record.kind == "metadata"
    assert record.operation == "C_GetAttributeValue"


@pytest.mark.parametrize("module", ["tls12", "wtls"])
@pytest.mark.parametrize("value", ["MISSING", "non-bytes", "clean"])
def test_m4_r14_validate_output_head(module: str, value: str) -> None:
    """Both validate heads pass MISSING through and flag non-bytes."""
    mod = _MODULES[module]
    if value == "MISSING":
        assert (
            mod._validate_output(_missing(module), label="lbl", mechanism="M", operation="O")
            is None
        )
    elif value == "non-bytes":
        record = mod._validate_output(17, label="lbl", mechanism="M", operation="O")
        assert record is not None
        assert record.reason == "wrong_result"
        assert record.kind == "crypto"
        assert record.label == "lbl"
    else:  # clean arm (control: reaches the out-of-span remainder and returns None)
        assert mod._validate_output(b"v" * 48, label="lbl", mechanism="M", operation="O") is None
