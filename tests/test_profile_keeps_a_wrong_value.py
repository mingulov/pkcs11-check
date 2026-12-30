"""A wrong value stays a wrong value, whatever the module answers afterwards."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.characterization.observation import comparison_of, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import import_secret_key
from pkcs11_check.testcases.acvp.aes.base_cts import _CTS_ORACLE_CASES
from pkcs11_check.testcases.characterization_disposable import (
    probe_cts,
    probe_mac,
    probe_message_mac,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._message_ops import SignatureForm
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

REFUSED = int(ck.CKR_FUNCTION_NOT_SUPPORTED)


class Module:
    """Gives one planned answer to each operation: its output, or the code of the Init."""

    def __init__(self, *answers: bytes | int) -> None:
        self.answers = list(answers)
        self.output = b""

    def available_function_names(self) -> set[str]:
        return {name for name in dir(self) if name.startswith("C_")}

    def C_CreateObject(self, _sh: int, _attrs: Any, _n: int, out: Any) -> int:  # noqa: N802
        out._obj.value = 4
        return int(ck.CKR_OK)

    def C_DestroyObject(self, _sh: int, _key: int) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_GetMechanismInfo(self, _slot: int, _mech: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = ck.CKF_SIGN
        return int(ck.CKR_OK)

    def C_SignInit(self, _sh: int, _mech: Any, _key: int) -> int:  # noqa: N802
        answer = self.answers.pop(0)
        if isinstance(answer, int):
            return answer
        self.output = answer
        return int(ck.CKR_OK)

    C_EncryptInit = C_SignInit

    def C_Sign(self, _sh: int, _data: Any, _n: int, out: Any, length: Any) -> int:  # noqa: N802
        out[: len(self.output)] = self.output
        length._obj.value = len(self.output)
        return int(ck.CKR_OK)

    C_Encrypt = C_Sign


def _observe(probe: Any, module: Module, *args: Any) -> dict[str, Any]:
    guard = SessionObjectGuard(module, session=7, slot=3)
    session = SimpleNamespace(raw=guard, sh=7, slot_id=3, has_mechanism=lambda _name: True)
    objects = OwnedObjects(session)
    rows: list[dict[str, Any]] = []
    try:
        probe(objects, lambda _name, row: rows.append(row), *args)
    finally:
        objects.close()
    (row,) = rows
    assert valid_observation(row)
    return row


def _mac(length: int) -> bytes:
    return probe_mac.hmac.digest(probe_mac._KEY, probe_mac._MESSAGE, "sha384")[:length]


@pytest.mark.parametrize(
    ("answers", "comparison", "behavior", "steps"),
    [
        ((b"\x5a" * 48, REFUSED), "mismatch", "returned", 1),
        ((_mac(48), b"\x5a" * 24, REFUSED), "mismatch", "returned", 2),
        ((_mac(48), REFUSED), "not_applicable", "refused", 1),
        ((REFUSED,), "not_applicable", "refused", 0),
        ((_mac(48), _mac(24), _mac(48)), "match", "returned", 3),
    ],
)
def test_a_wrong_mac_before_a_refusal(
    answers: tuple[bytes | int, ...], comparison: str, behavior: str, steps: int
) -> None:
    row = _observe(
        probe_mac.test_public_mac_known_answer, Module(*answers), "sha384-general-48-24-48"
    )
    assert (comparison_of(row), row["behavior"]) == (comparison, behavior)
    assert row["context"]["completed_steps"] == steps


@pytest.mark.parametrize(
    ("variant", "comparison", "behavior"),
    [(None, "mismatch", "returned"), ("1", "not_applicable", "refused")],
)
def test_a_wrong_ciphertext_before_a_refusal(
    variant: str | None, comparison: str, behavior: str
) -> None:
    _key, cases = _CTS_ORACLE_CASES[128]
    first = b"\x5a" * 32 if variant is None else cases[variant][0]
    row = _observe(probe_cts.test_aes_cts_variant, Module(first, REFUSED), 128)
    assert (comparison_of(row), row["behavior"]) == (comparison, behavior)
    assert row["context"]["completed_steps"] == 1


def test_zeros_are_no_signature_even_if_only_the_width_is_checked() -> None:
    """For a key that the module made, the probe itself knows only the width."""
    vector = probe_message_mac._VECTORS[next(iter(probe_message_mac._VECTORS))]
    form = SignatureForm("sign", "single")

    def probe(objects: OwnedObjects, record: Any) -> None:
        observation = CryptoObservation(
            operation=form.operation,
            mechanism=vector.mechanism,
            parameters={"check_method": "public_invariant", "key_usage": "sign"},
            oracle_id="width-only",
            record_property=record,
        )
        form.sign_checked(
            objects,
            observation,
            lambda: import_secret_key(
                objects.session.raw,
                objects.session.sh,
                ck.CKK_GENERIC_SECRET,
                b"key",
                {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_SIGN: True},
            ),
            mech_simple(vector.mechanism),
            (b"text",),
            32,
            lambda value: len(value) == 32,
        )

    assert comparison_of(_observe(probe, Module(bytes(32)))) == "mismatch"
    assert comparison_of(_observe(probe, Module(b"\x5a" * 32))) == "match"


def test_a_mac_of_zeros_is_a_wrong_one() -> None:
    """Whether the module wrote the zeros or wrote nothing: it said that this is the MAC."""
    vector = next(iter(probe_message_mac._VECTORS))
    row = _observe(
        probe_message_mac.test_mac_call_forms, Module(bytes(32)), vector, "single", "sign"
    )
    assert (comparison_of(row), row["behavior"]) == ("mismatch", "returned")
