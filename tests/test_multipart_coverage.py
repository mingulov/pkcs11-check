"""Count classic Update/Final comparisons, not size probes or selector matches."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CKM_AES_CBC,
    CKM_AES_ECB,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
)
from pkcs11_check.testcases import _capability_claims as claims
from pkcs11_check.testcases import test_mech_multipart as candidate
from pkcs11_check.testcases import test_multipart as smoke
from pkcs11_check.testcases import test_multipart_streaming as large
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import get_config


@pytest.mark.parametrize("module", [smoke, large, candidate])
def test_legacy_selector_is_a_family_not_a_coverage_claim(module: Any) -> None:
    marks = module.pytestmark
    names = {mark.name for mark in (marks if isinstance(marks, list) else [marks])}
    assert "multipart" in names
    assert ("multipart_control" in names) is (module is not candidate)
    assert ("multipart_candidate" in names) is (module is candidate)


class _Echo:
    """Record primitive calls and copy bytes, without implementing any cipher."""

    def __init__(self, *, mismatch: bool = False, refuse_at: int = 0) -> None:
        self.calls: list[str] = []
        self.mismatch = mismatch
        self.refuse_at = refuse_at
        self.inits = 0

    def C_EncryptInit(self, sh: int, mech: Any, key: int) -> int:  # noqa: N802 - raw API name
        self.calls.append(f"EncryptInit:{mech._obj.ulParameterLen}")
        self.inits += 1
        return int(CKR_MECHANISM_INVALID if self.inits == self.refuse_at else CKR_OK)

    def C_DecryptInit(self, sh: int, mech: Any, key: int) -> int:  # noqa: N802 - raw API name
        self.calls.append(f"DecryptInit:{mech._obj.ulParameterLen}")
        return int(CKR_OK)

    def C_Encrypt(self, sh: int, data: Any, n: int, out: Any, size: Any) -> int:  # noqa: N802 - raw API name
        self.calls.append(f"Encrypt:{'size' if out is None else 'fill'}:{n}")
        size._obj.value = n
        if out is not None:
            out[:n] = data[:n]
        return int(CKR_OK)

    def _update(self, direction: str, data: Any, n: int, out: Any, size: Any) -> int:
        self.calls.append(f"{direction}Update:{n}")
        out[:n] = data[:n]
        size._obj.value = n
        if self.mismatch:
            out[0] ^= 1
        return int(CKR_OK)

    def C_EncryptUpdate(self, sh: int, *args: Any) -> int:  # noqa: N802 - raw API name
        return self._update("Encrypt", *args)

    def C_DecryptUpdate(self, sh: int, *args: Any) -> int:  # noqa: N802 - raw API name
        return self._update("Decrypt", *args)

    def _final(self, direction: str, out: Any, size: Any) -> int:
        self.calls.append(f"{direction}Final:{'size' if out is None else 'fill'}")
        size._obj.value = 0
        return int(CKR_OK)

    def C_EncryptFinal(self, sh: int, *args: Any) -> int:  # noqa: N802 - raw API name
        return self._final("Encrypt", *args)

    def C_DecryptFinal(self, sh: int, *args: Any) -> int:  # noqa: N802 - raw API name
        return self._final("Decrypt", *args)


def _run(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, raw: _Echo, iv: bool
) -> None:
    mech = int(CKM_AES_CBC if iv else CKM_AES_ECB)
    entry = MechEntry(mech, "AES_CBC" if iv else "AES_ECB", 0, 16, 32, get_config(mech))
    monkeypatch.setattr(candidate, "generate_key_for_encrypt", lambda *_: (1, None))
    monkeypatch.setattr(candidate, "destroy_quietly", lambda *_: raw.calls.append("destroy"))
    candidate.TestMultipartEncrypt().test_streaming_equals_single(
        SimpleNamespace(raw=raw, sh=1), entry, request
    )


def _comparisons(request: pytest.FixtureRequest) -> list[Any]:
    return [value for name, value in request.node.user_properties if name == "pkcs11_multipart"]


@pytest.mark.parametrize("iv", [False, True], ids=["ecb", "cbc"])
@pytest.mark.parametrize("mismatch", [False, True])
def test_only_the_compared_direction_is_recorded(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, iv: bool, mismatch: bool
) -> None:
    raw = _Echo(mismatch=mismatch)
    if mismatch:
        with pytest.raises(AssertionError, match="multipart"):
            _run(monkeypatch, request, raw, iv)
    else:
        _run(monkeypatch, request, raw, iv)

    direction = "Decrypt" if iv else "Encrypt"
    init = "16" if iv else "0"
    setup = [f"EncryptInit:{init}", "Encrypt:size:32", "Encrypt:fill:32"]
    assert raw.calls == setup * (2 if iv else 1) + [
        f"{direction}Init:{init}",
        f"{direction}Update:16",
        f"{direction}Update:16",
        f"{direction}Final:size",
        f"{direction}Final:fill",
        "destroy",
    ]
    assert _comparisons(request) == [
        {
            "schema": 1,
            "direction": direction.lower(),
            "comparison": "plaintext-roundtrip" if iv else "ciphertext-equality",
            "matched": not mismatch,
        }
    ]


@pytest.mark.parametrize("refuse_at", [1, 2])
def test_one_shot_refusal_does_not_count_as_a_multipart_comparison(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, refuse_at: int
) -> None:
    raw = _Echo(refuse_at=refuse_at)
    with pytest.raises(pytest.xfail.Exception, match="one-shot-encrypt-setup"):
        _run(monkeypatch, request, raw, True)
    assert raw.calls[-2:] == ["EncryptInit:16", "destroy"]
    assert not any("Update" in call or "Final" in call for call in raw.calls)
    assert _comparisons(request) == []


@pytest.mark.parametrize("refusal", ["C_EncryptInit", "C_DecryptInit"])
def test_sanctioned_refusal_can_pass_without_a_comparison(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, refusal: str
) -> None:
    raw = _Echo()
    notes: list[str] = []
    monkeypatch.setattr(raw, refusal, lambda *_: int(CKR_OPERATION_NOT_VALIDATED))
    monkeypatch.setattr(claims, "_validation_objects_present", lambda _: "False")
    monkeypatch.setattr(claims.compliance, "note", lambda text, *a, **kw: notes.append(text))
    _run(monkeypatch, request, raw, True)
    stage = (
        "one-shot-encrypt-setup-for-multipart-decrypt"
        if refusal == "C_EncryptInit"
        else "multipart-decrypt"
    )
    assert len(notes) == 1 and notes[0].startswith(f"AES_CBC:{stage}: refused")
    assert raw.calls[-1] == "destroy"
    assert _comparisons(request) == []


def test_unavailable_parameter_recipe_is_neither_a_refusal_nor_a_comparison(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    raw = _Echo()
    monkeypatch.setattr(candidate, "make_mech_param", lambda _: "SKIP")
    with pytest.raises(pytest.skip.Exception, match="cannot build mech param"):
        _run(monkeypatch, request, raw, True)
    assert raw.calls == ["destroy"]
    assert _comparisons(request) == []
