"""Names and numeric ids select the same advertised key-size range.

The gate advertises ``str | int`` selectors, so a numeric CKM id must reach
the range check -- not fail the name-only membership test first. Zero is a
valid id (RSA keygen); an alias resolves to its one advertised id; a genuinely
unadvertised id stays absent without querying. No keys or sessions are created.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import fixtures
from pkcs11_check.raw import recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import conftest as gates


def _advertise(patch: pytest.MonkeyPatch, mid: int) -> fixtures.RawSession:
    """A real session advertising exactly one mechanism id."""
    patch.setattr(fixtures, "_MECHANISM_CACHE", None)
    patch.setattr(fixtures, "_MECHANISM_ID_CACHE", None)
    patch.setattr(recipes, "get_mechanism_list", lambda raw, slot: [mid])
    return fixtures.RawSession(raw=object(), sh=1, slot_id=7)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("mid", "request_id", "bits", "in_range"),
    [
        pytest.param(0, 0, 2048, True, id="rsa-zero-id"),
        pytest.param(0, "RSA_PKCS_KEY_PAIR_GEN", 2048, True, id="rsa-short-name"),
        pytest.param(0, "CKM_RSA_PKCS_KEY_PAIR_GEN", 2048, True, id="rsa-full-name"),
        pytest.param(0x1040, ck.CKM_EC_KEY_PAIR_GEN, 521, True, id="ec-id"),
        pytest.param(0x1040, "EC_KEY_PAIR_GEN", 521, True, id="ec-short-name"),
        pytest.param(0x1040, "CKM_ECDSA_KEY_PAIR_GEN", 521, True, id="ec-alias"),
        pytest.param(0x1040, "EC_KEY_PAIR_GEN", 528, False, id="above-max"),
        pytest.param(0x1040, 0, 2048, False, id="unadvertised-id"),
    ],
)
def test_mixed_selector_reaches_advertised_range(
    monkeypatch: pytest.MonkeyPatch,
    mid: int,
    request_id: str | int,
    bits: int,
    in_range: bool,
) -> None:
    session = _advertise(monkeypatch, mid)

    def metadata(raw: Any, slot: int, mech: int) -> dict[str, int]:
        assert slot == 7 and int(mech) == mid
        bounds = (2048, 4096) if mid == 0 else (256, 521)
        return {
            "flags": int(ck.CKF_GENERATE_KEY_PAIR),
            "min_key_size": bounds[0],
            "max_key_size": bounds[1],
        }

    monkeypatch.setattr(recipes, "get_mechanism_info", metadata)
    assert gates.keygen_key_size_supported(session, request_id, bits) is in_range
    if in_range:
        gates.require_keygen_key_size(session, request_id, bits, label="advertised")
    else:
        with pytest.raises(pytest.skip.Exception):
            gates.require_keygen_key_size(session, request_id, bits, label="absent or out of range")


def test_selector_agrees_with_name_visibility(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every generated CKM spelling resolves, in prefixed and short forms."""
    ids = {
        name: int(getattr(ck, name))
        for name in dir(ck)
        if name.startswith("CKM_") and isinstance(getattr(ck, name), int)
    }
    assert ids["CKM_RSA_PKCS_KEY_PAIR_GEN"] == 0
    assert ids["CKM_EC_KEY_PAIR_GEN"] == 0x1040
    assert ids["CKM_HKDF_DERIVE"] != 0
    for name, value in ids.items():
        with monkeypatch.context() as patch:
            session = _advertise(patch, value)
            assert session.has_mechanism(name)
            assert session.has_mechanism(name.removeprefix("CKM_"))
