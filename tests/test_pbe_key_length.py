"""The password-based mechanisms fix the key themselves: no length is asked for.

PKCS#11 v2.40 historical mechanisms, 2.14 and 2.15. The size range that a module reports for
them has no agreed unit, so a length made from it can be wrong, and a correct module then
refuses the request.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.testcases import mechanism_helpers, test_pbe
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY

_PASSWORD_MECHANISMS = [
    pytest.param(mech, id=MECHANISM_NAMES[int(mech)])
    for mech, config in MECHANISM_REGISTRY.items()
    if config.param_recipe is not None
    and config.param_recipe.style == "pbe"
    and int(config.expected_flags) & int(ck.CKF_GENERATE)
]


class _Token:
    """Takes every key generation and keeps the template."""

    def __init__(self) -> None:
        self.asked: dict[int, int] = {}

    def C_GenerateKey(  # noqa: N802
        self, _session: Any, _mech: Any, template: Any, count: int, handle: Any
    ) -> int:
        self.asked = {int(template[i].type): int(template[i].ulValueLen) for i in range(count)}
        handle._obj.value = 7
        return int(ck.CKR_OK)


def test_all_password_mechanisms_are_looked_at() -> None:
    assert len(_PASSWORD_MECHANISMS) == 13


@pytest.mark.parametrize("sizes", [(192, 192), (24, 24), (0, 0), (5, 16)])
@pytest.mark.parametrize("mech", _PASSWORD_MECHANISMS)
def test_no_length_is_asked_for(
    mech: int, sizes: tuple[int, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mechanism_helpers, "_skip_if_keygen_mechanism_absent", lambda *_: None)
    token = _Token()
    rs: Any = SimpleNamespace(raw=token, sh=1)
    config = MECHANISM_REGISTRY[mech]
    entry = MechEntry(
        mech_id=int(mech),
        mech_name=MECHANISM_NAMES[int(mech)],
        flags=int(ck.CKF_GENERATE),
        min_key_size=sizes[0],
        max_key_size=sizes[1],
        config=config,
    )

    assert mechanism_helpers.gen_symmetric_key(rs, entry, config) == 7
    assert int(ck.CKA_TOKEN) in token.asked
    assert int(ck.CKA_VALUE_LEN) not in token.asked


@pytest.mark.parametrize("case", test_pbe._LEGACY_PBE_CASES, ids=lambda case: case.mechanism_name)
def test_a_length_is_given_only_where_the_standard_lets_the_caller_choose(case: Any) -> None:
    longest = {int(ck.CKK_CAST): 8, int(ck.CKK_CAST3): 8, int(ck.CKK_CAST128): 16}
    chosen = case.template_length
    if int(case.key_type) in longest:
        assert 1 <= chosen <= longest[int(case.key_type)]
    else:
        assert chosen is None
