"""What copies, derived keys and key pairs say about themselves, and a search by CKA_UNIQUE_ID.

PKCS#11 v3.2 gives each of these attributes one right value: section 4.8 for CKA_LOCAL and
CKA_KEY_GEN_MECHANISM, section 5.7.2 for the history and the place of a copy, sections 4.9 and
4.10 for CKA_PUBLIC_KEY_INFO. Other tests look at them for generated, imported and unwrapped
keys; here are the objects that come from another one. The value is compared with what the first
object shows, so that a fault there is not reported twice.
"""

from __future__ import annotations

import sys
from collections.abc import Iterable
from typing import Any

import pytest

from pkcs11_check.classification import (
    Classification,
    fail_as,
    raise_strongest,
    record_as,
    xfail_as,
)
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.bootstrap import close_session_quietly
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import attr_bytes, template
from pkcs11_check.raw.recipes import copy_object, destroy_quietly, find_objects
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, gives_no_reason, refusal_name
from pkcs11_check.raw.same_object import truth
from pkcs11_check.raw.types_std import (
    CKA_ALWAYS_SENSITIVE,
    CKA_EXTRACTABLE,
    CKA_KEY_GEN_MECHANISM,
    CKA_LABEL,
    CKA_LOCAL,
    CKA_NEVER_EXTRACTABLE,
    CKA_PUBLIC_KEY_INFO,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_UNIQUE_ID,
)
from pkcs11_check.testcases._further_session import open_alongside
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._new_object_calls import opened
from pkcs11_check.testcases._own_objects import named, new_label
from pkcs11_check.testcases._public_key_info import difference, shows_the_key
from pkcs11_check.testcases._side_question import read_or_none
from pkcs11_check.testcases.conftest import (
    gen_aes_key_or_xfail,
    skip_if_token_write_protected,
    skip_refused,
    skip_unless_mechanism,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import gen_keypair_for_mech, needs_domain_params
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY

pytestmark = pytest.mark.keymgmt


def _shown(rs: Any, handle: int, attributes: Iterable[int]) -> dict[int, bytes]:
    """What the module shows of these attributes."""
    read = {int(each): read_or_none(rs.raw, rs.sh, handle, each) for each in attributes}
    return {each: value for each, value in read.items() if value is not None}


def _in_words(attribute: int, value: bytes) -> str:
    if attribute != CKA_KEY_GEN_MECHANISM:
        return {True: "CK_TRUE", False: "CK_FALSE", None: value.hex()}[truth(value)]
    if set(value) == {0xFF}:
        return "CK_UNAVAILABLE_INFORMATION"
    return ckm_name(int.from_bytes(value, sys.byteorder))


def _wrong(
    what: str, function: str, shown: dict[int, bytes], expected: dict[int, bytes | bool]
) -> list[Classification]:
    """A record for each attribute that is shown and is not as the standard says."""
    records = []
    for attribute, right in expected.items():
        value = shown.get(int(attribute))
        if value is None or right in (value, truth(value)):
            continue
        name = ATTR_NAMES[int(attribute)]
        wanted = bytes([right]) if isinstance(right, bool) else right
        told = _in_words(attribute, value), _in_words(attribute, wanted)
        records.append(
            record_as(
                "self_contradiction",
                kind="metadata",
                label=f"{name} of {what}",
                operation=function,
                inherit_mechanism=False,
                expected=told[1],
                actual=told[0],
                summary=f"{name} of {what} is {told[0]}, but the standard sets it to {told[1]}",
            )
        )
    return records


_ORIGIN = (int(CKA_LOCAL), int(CKA_KEY_GEN_MECHANISM))


class TestOrigin:
    """CKA_LOCAL and CKA_KEY_GEN_MECHANISM of a key that was not generated itself."""

    def test_copy_of_a_generated_key(self, p11_raw_session: Any) -> None:
        """CKA_LOCAL is true for "a copy of a key which had its CKA_LOCAL attribute set" too."""
        rs = p11_raw_session
        with opened(rs, "C_CopyObject") as call:
            source = _shown(rs, call.keys[0], _ORIGIN)
            if truth(source.get(int(CKA_LOCAL))) is not True:
                pytest.skip("the generated key does not show a CKA_LOCAL of CK_TRUE")
            self._judge(rs, call, "a copy of a generated key", dict(source))

    @pytest.mark.parametrize(
        ("function", "attributes"),
        [
            pytest.param("C_DeriveKey", _ORIGIN, id="C_DeriveKey"),
            # Other tests look at CKA_LOCAL of these.
            pytest.param("C_UnwrapKey", _ORIGIN[1:], id="C_UnwrapKey"),
            pytest.param("C_EncapsulateKey", _ORIGIN[1:], id="C_EncapsulateKey"),
            pytest.param("C_DecapsulateKey", _ORIGIN[1:], id="C_DecapsulateKey"),
        ],
    )
    def test_key_that_was_not_generated(
        self, p11_raw_session: Any, function: str, attributes: tuple[int, ...]
    ) -> None:
        """CKA_LOCAL is false, and the mechanism is then CK_UNAVAILABLE_INFORMATION."""
        rs = p11_raw_session
        with opened(rs, function) as call:
            size = len(_shown(rs, call.keys[0], _ORIGIN).get(int(CKA_KEY_GEN_MECHANISM), b"1" * 8))
            right: dict[int, bytes | bool] = {_ORIGIN[0]: False, _ORIGIN[1]: b"\xff" * size}
            expected = {each: right[each] for each in attributes}
            self._judge(rs, call, f"a key from {function}", expected)

    @staticmethod
    def _judge(rs: Any, call: Any, what: str, expected: dict[int, bytes | bool]) -> None:
        try:
            made = call.make({})
        except CkrAssertionError as exc:
            skip_refused(
                exc.rv,
                f"the module does not make {what}: {ckr_name(exc.rv)}",
                label=what,
                operation=call.function,
            )
        try:
            shown = _shown(rs, made[0], expected)
        finally:
            for handle in made:
                destroy_quietly(rs.raw, rs.sh, handle)
        if not shown:
            names = " and ".join(ATTR_NAMES[each] for each in expected)
            pytest.skip(f"the module does not show {names} of {what}")
        raise_strongest(_wrong(what, call.function, shown, expected))


_SEAL: dict[int, bool] = {int(CKA_SENSITIVE): True, int(CKA_EXTRACTABLE): False}


def _sealed_copy(rs: Any, source: int) -> tuple[int, dict[int, bool]]:
    """A copy with both protections, or with the one that the module lets a copy get."""
    refusals = []
    for asked in (_SEAL, *({attribute: value} for attribute, value in _SEAL.items())):
        try:
            return copy_object(rs.raw, rs.sh, source, dict(asked)), asked
        except CkrAssertionError as exc:
            refusals.append(exc.rv)
            if gives_no_reason(exc.rv):
                break  # which is no answer to this request
    skip_refused(
        refusals[0],
        f"the module makes no copy with more protection: {ckr_name(refusals[0])}",
        label="a copy with more protection",
        operation="C_CopyObject",
    )


class TestCopies:
    def test_copy_with_more_protection_keeps_the_history(self, p11_raw_session: Any) -> None:
        """An open key is copied as a sensitive one that cannot be extracted.

        Section 5.7.2: CKA_NEVER_EXTRACTABLE of the copy "will have the value CK_FALSE", and
        CKA_ALWAYS_SENSITIVE "the same value" as that of the original key.
        """
        rs = p11_raw_session
        history = int(CKA_ALWAYS_SENSITIVE), int(CKA_NEVER_EXTRACTABLE)
        opened_key = {CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}
        source = gen_aes_key_or_xfail(rs, attrs=opened_key, purpose="an open key to copy")
        copy = 0
        try:
            before = _shown(rs, source, history)
            if truth(before.get(history[0])) is not False:
                pytest.skip("the open key does not show a CKA_ALWAYS_SENSITIVE of CK_FALSE")
            copy, asked = _sealed_copy(rs, source)
            shown = _shown(rs, copy, (*asked, *history))
        finally:
            for handle in (source, copy):
                destroy_quietly(rs.raw, rs.sh, handle)
        what = "a protected copy of an open key"
        raise_strongest(
            _wrong(what, "C_CopyObject", shown, {**asked, **dict.fromkeys(history, False)})
        )

    def test_session_key_copied_to_the_token_stays(self, p11_raw_session: Any) -> None:
        """Section 5.7.2: the template may have CKA_TOKEN "to copy a session object to a token
        object". Such a copy outlives the session, as a key does that was made on the token."""
        rs = p11_raw_session
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        skip_unless_mechanism(rs, "AES_KEY_GEN")
        made_there, copied = new_label(), new_label()
        other = open_alongside(rs)
        try:
            gen_aes_key_or_xfail(
                rs,
                attrs={CKA_TOKEN: True, CKA_LABEL: made_there},
                purpose="key on the token",
                sh=other,
            )
            source = gen_aes_key_or_xfail(
                rs, attrs={CKA_TOKEN: False}, purpose="session key to copy", sh=other
            )
            try:
                copy = copy_object(rs.raw, other, source, {CKA_TOKEN: True, CKA_LABEL: copied})
            except CkrAssertionError as exc:
                skip_refused(
                    exc.rv,
                    f"the module copies no session key to the token: {ckr_name(exc.rv)}",
                    label="copy of a session key on the token",
                    operation="C_CopyObject",
                )
            shown = read_or_none(rs.raw, other, copy, CKA_TOKEN)
            close_session_quietly(rs.raw, other)
            other = 0
            stayed = {label: bool(named(rs.raw, rs.sh, label)) for label in (made_there, copied)}
        finally:
            if other:
                close_session_quietly(rs.raw, other)
            for label in (made_there, copied):
                for handle in named(rs.raw, rs.sh, label):
                    destroy_quietly(rs.raw, rs.sh, handle)
        if not stayed[made_there]:
            pytest.skip("a key that was generated on the token does not outlive the session")
        what = "its CKA_TOKEN is CK_FALSE" if truth(shown) is False else ""
        if not stayed[copied]:
            what = "it went away with the session" + (f", and {what}" if what else "")
        if what:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label="session key copied to the token",
                operation="C_CopyObject",
                inherit_mechanism=False,
                summary="C_CopyObject returned CKR_OK for a copy with CKA_TOKEN = CK_TRUE of a "
                f"session key, but {what}",
            )


#: Each generator of key pairs that needs no domain parameters.
_PAIRS = [
    pytest.param(number, id=ckm_name(number).removeprefix("CKM_"))
    for number, config in sorted(MECHANISM_REGISTRY.items())
    if config.is_keypair and config.keygen_mech == number and not needs_domain_params(config)
]


@pytest.mark.key_is_a_means
@pytest.mark.parametrize("mechanism", _PAIRS)
def test_public_key_info_is_the_public_key(p11_raw_session: Any, mechanism: int) -> None:
    """CKA_PUBLIC_KEY_INFO of both keys has the key that the other attributes of the pair give."""
    rs = p11_raw_session
    name, config = ckm_name(mechanism), MECHANISM_REGISTRY[mechanism]
    skip_unless_mechanism(rs, name.removeprefix("CKM_"))
    key_type = int(config.key_type or 0)
    entry = MechEntry(mechanism, name, 0, None, None, config)
    pair = gen_keypair_for_mech(rs, entry, config, needs=KeyUse.ANY)
    try:
        told = {
            half: read_or_none(rs.raw, rs.sh, key, CKA_PUBLIC_KEY_INFO)
            for half, key in zip(("public", "private"), pair, strict=True)
        }
        given = {half: info for half, info in told.items() if info}
        if not given:
            pytest.skip("neither key has a CKA_PUBLIC_KEY_INFO, which may be empty")

        def read(attribute: int) -> bytes | None:
            return read_or_none(rs.raw, rs.sh, pair[0], attribute)

        if not shows_the_key(key_type, read):
            pytest.skip("the public key does not show itself, so there is nothing to compare")
        faults = {half: difference(info, key_type, read) for half, info in given.items()}
    finally:
        for handle in pair:
            destroy_quietly(rs.raw, rs.sh, handle)
    for half in told.keys() - given.keys():
        note(
            f"{name}: the {half} key has no CKA_PUBLIC_KEY_INFO, which may be empty",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.2, sections 4.9 and 4.10",
        )
    raise_strongest(
        [
            record_as(
                "wrong_result",
                kind="metadata",
                label=f"{name}: CKA_PUBLIC_KEY_INFO of the {half} key",
                operation="C_GetAttributeValue",
                mechanism=name,
                summary=f"{name}: CKA_PUBLIC_KEY_INFO of the {half} key is not its public key: "
                f"{fault}",
            )
            for half, fault in faults.items()
            if fault
        ]
    )


def test_search_by_unique_id(p11_raw_session: Any) -> None:
    """The CKA_UNIQUE_ID of each of two equal requests for a key finds exactly this key.

    Section 5.7.7: with this attribute in the template "either zero or one objects will be
    found", and the object with it is there.
    """
    rs = p11_raw_session
    attrs = {CKA_TOKEN: False, CKA_LABEL: new_label()}
    keys = [gen_aes_key_or_xfail(rs, attrs=attrs, purpose="a key to search for") for _ in range(2)]
    try:
        ids = [read_or_none(rs.raw, rs.sh, key, CKA_UNIQUE_ID) for key in keys]
        if not all(ids) or ids[0] == ids[1]:
            pytest.skip("the module does not show a CKA_UNIQUE_ID of its own for each key")
        for number in ids:
            _search_for(rs, number or b"")
    finally:
        for key in keys:
            destroy_quietly(rs.raw, rs.sh, key)


def _search_for(rs: Any, number: bytes) -> None:
    label = "search by CKA_UNIQUE_ID"
    try:
        found = find_objects(rs.raw, rs.sh, template(attr_bytes(CKA_UNIQUE_ID, number)))
    except CkrAssertionError as exc:
        xfail_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_FindObjectsInit",
            inherit_mechanism=False,
            actual=exc.rv,
            summary=f"{label} was refused with {refusal_name(exc.rv)}, although the key shows "
            "this attribute",
        )
    same = [read_or_none(rs.raw, rs.sh, each, CKA_UNIQUE_ID) == number for each in found]
    if len(found) == 1 and same[0]:
        return  # the handle may be a new one
    what = "nothing" if not found else f"{len(found)} objects, {sum(same)} of them with this ID"
    fail_as(
        "wrong_result",
        kind="metadata",
        label=label,
        operation="C_FindObjects",
        inherit_mechanism=False,
        expected="the one object that shows this ID",
        actual=what,
        summary=f"{label} found {what}, and not the one key that shows this ID",
    )
