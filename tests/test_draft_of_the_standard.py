"""Mechanisms of the PKCS #11 3.3 draft: how they are found, and what the tests say."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.draft33 import (
    CKM_KMAC128,
    CKM_KMAC256,
    CKM_SHAKE_128,
    CKM_SHAKE_256,
    DRAFT_MECHANISMS,
    USES,
    other_use,
)
from pkcs11_check.raw.extensions import clear_extensions, register_extension
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.types_std import (
    CKF_DERIVE,
    CKF_HW,
    CKF_SIGN,
    CKF_VERIFY,
    CKM,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases import (
    test_extended_mechanisms,
    test_ike2_draft,
    test_kmac,
    test_ssh_kdf,
    test_xof_digest,
)
from pkcs11_check.testcases._draft import draft_mechanism_or_skip
from pkcs11_check.testcases._keccak import kmac, sponge
from pkcs11_check.testcases._kmac_examples import EXAMPLES, KEY
from pkcs11_check.testcases._ssh_kdf import HASHES, PURPOSES, mpint, ssh_kdf
from tests._draft_token import SSH_KDF, DraftToken

_XFAIL = pytest.xfail.Exception
_FAIL = pytest.fail.Exception
_SKIP = pytest.skip.Exception


@pytest.fixture(autouse=True)
def _clean() -> Any:
    classification.clear()
    yield
    classification.clear()
    clear_extensions("cli")


# -- software ---------------------------------------------------------------
@pytest.mark.parametrize("size", (0, 1, 135, 136, 137, 167, 168, 169, 500))
def test_the_sponge_is_the_one_of_hashlib(size: int) -> None:
    data = os.urandom(size)
    assert sponge(136, data, 0x06, 32) == hashlib.sha3_256(data).digest()
    assert sponge(168, data, 0x1F, 400) == hashlib.shake_128(data).digest(400)
    assert sponge(136, data, 0x1F, 300) == hashlib.shake_256(data).digest(300)


@pytest.mark.parametrize("example", EXAMPLES, ids=lambda example: str(example.number))
def test_kmac_gives_the_examples_of_nist(example: Any) -> None:
    for xof, text in ((False, example.kmac), (True, example.kmac_xof)):
        expected = bytes.fromhex(text)
        args = (example.strength, KEY, example.data, len(expected), example.custom)
        assert kmac(*args, xof=xof) == expected


# -- how a mechanism is found -------------------------------------------------
def test_the_numbers_of_the_draft_are_free_in_the_standard() -> None:
    """Two numbers of the draft are in the generated table already, with the same names."""
    known = {number: MECHANISM_NAMES.get(number) for number in DRAFT_MECHANISMS}
    assert {name for name in known.values() if name} == {
        "CKM_ML_DSA_EXTERNAL_MU_GEN",
        "CKM_ML_DSA_EXTERNAL_MU",
    }
    assert all(name in (None, DRAFT_MECHANISMS[number]) for number, name in known.items())


def test_a_mechanism_is_found_by_its_number() -> None:
    assert draft_mechanism_or_skip(DraftToken(), CKM_KMAC128, "KMAC_128") == 0x1E


def test_a_missing_one_is_a_skip_that_names_the_number() -> None:
    with pytest.raises(_SKIP, match=r"CKM_KMAC128 not supported \(0x1E in the draft"):
        draft_mechanism_or_skip(DraftToken(offers=()), CKM_KMAC128)


def test_another_use_of_the_number_is_a_skip_without_a_remark() -> None:
    with pytest.raises(_SKIP, match=r"0x2F for another mechanism \(CKF_DERIVE\)"):
        draft_mechanism_or_skip(DraftToken("other_use"), CKM_SHAKE_128)
    assert classification.get_records() == []


@pytest.mark.parametrize(
    ("flags", "wanted"),
    [
        (0, None),
        (CKF_HW | CKF_SIGN | CKF_VERIFY, None),
        (0x80000000, None),
        (CKF_SIGN | CKF_DERIVE, "CKF_DERIVE"),
    ],
)
def test_only_flags_of_a_use_count(flags: int, wanted: str | None) -> None:
    assert other_use(CKM_KMAC256, flags) == wanted
    assert set(USES) >= {CKM_KMAC128, CKM_SHAKE_256}


def test_a_use_that_is_not_announced_is_a_skip() -> None:
    with pytest.raises(_SKIP, match="no CKF_SIGN"):
        draft_mechanism_or_skip(DraftToken("no_sign"), CKM_KMAC128, use=CKF_SIGN)


@pytest.mark.parametrize("name", ("KMAC128", "KMAC_128"))
def test_a_number_of_the_user_comes_first(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    register_extension(namespace="cli", mechanisms={0x80001234: f"CKM_{name}"})
    token = DraftToken()
    assert draft_mechanism_or_skip(token, CKM_KMAC128, "KMAC_128") == 0x80001234
    monkeypatch.setattr(token, "has_mechanism", lambda _name: False)
    with pytest.raises(_SKIP, match=f"CKM_{name} not supported"):
        draft_mechanism_or_skip(token, CKM_KMAC128, "KMAC_128")


# -- a module that follows the draft ------------------------------------------
_SHAKES = [(CKM_SHAKE_128, test_xof_digest._shake_128, 168)]
_SHAKES.append((CKM_SHAKE_256, test_xof_digest._shake_256, 136))
_XOF_TESTS = [name for name in vars(test_xof_digest) if name.startswith("test_")]
_MAC = test_kmac.TestMac()
_EXAMPLE = test_kmac.TestExamplesOfNist()
_LONG = EXAMPLES[4]


_SSH_INPUTS = ("k", "h", "sessionId")


def _parameters(test: Any) -> list[Any]:
    return list(test.pytestmark[0].args[1])


def _no_finding(run: Callable[..., None], *args: Any) -> None:
    run(*args)
    assert classification.get_records() == []


@pytest.mark.parametrize("shake", _SHAKES, ids=("128", "256"))
@pytest.mark.parametrize("name", _XOF_TESTS)
@pytest.mark.parametrize("bug", ("", "indigestible"))
def test_shake_of_a_good_module(name: str, shake: tuple[CKM, Any, int], bug: str) -> None:
    _no_finding(getattr(test_xof_digest, name), DraftToken(bug), *shake)


@pytest.mark.parametrize("strength", (128, 256))
def test_kmac_of_a_good_module(strength: int) -> None:
    for length in (16, 33, 256):
        _no_finding(_MAC.test_every_length, DraftToken(), strength, length)
    for key_type in (test_kmac.CKK_GENERIC_SECRET, test_kmac.CKK_KMAC):
        _no_finding(_MAC.test_both_types_of_key, DraftToken(), strength, key_type, 16)
    for change in ("mac", "data", "custom", "cut", "longer"):
        _no_finding(_MAC.test_changed_mac, DraftToken(), strength, change)
    _no_finding(_MAC.test_text_for_the_purpose, DraftToken(), strength, b"")
    _no_finding(_MAC.test_data_in_parts, DraftToken(), strength)
    _no_finding(_MAC.test_length_zero_is_no_mac, DraftToken(), strength)
    _no_finding(_MAC.test_key_without_the_right_to_sign, DraftToken(), strength)
    _no_finding(test_kmac.test_more_output_than_agreed, DraftToken(), strength)


@pytest.mark.parametrize("example", EXAMPLES, ids=lambda example: str(example.number))
def test_examples_with_a_good_module(example: Any) -> None:
    _no_finding(_EXAMPLE.test_mac, DraftToken(), example)
    for any_length in (True, False):
        _no_finding(_EXAMPLE.test_output_in_parts, DraftToken(), example, any_length)


def test_the_older_tests_with_a_good_module() -> None:
    older = test_extended_mechanisms.TestKMAC()
    _no_finding(older.test_kmac_128_sign_roundtrip, DraftToken())
    _no_finding(older.test_kmac_256_short_output_roundtrip, DraftToken())
    shake = test_extended_mechanisms.TestSHAKEDigest()
    for case in test_extended_mechanisms._SHAKE_XOF_CASES:
        _no_finding(shake.test_single_shot_matches_hashlib, DraftToken(), *case.values)
        _no_finding(shake.test_multipart_matches_hashlib, DraftToken(), *case.values)


_SEVERAL = test_ike2_draft.TestSeveralKeys()
_RESUMED = test_ike2_draft.TestResumedSession()
_ROWS = [row for row in test_ike2_draft.acvp_selection("ike") if row["kind"] == "v2"]


def test_ike2_with_a_good_module() -> None:
    for row in _ROWS:
        _no_finding(_SEVERAL.test_one_key, DraftToken(), row)
    for name in test_ike2_draft.HASHES:
        _no_finding(_RESUMED.test_first_key, DraftToken(), name)
        for count in (1, 2, 3):
            for length in (None, 16):
                _no_finding(_SEVERAL.test_first_key, DraftToken(), count, name, length)
    for length in (16, 33, 255 * 32):
        _no_finding(_SEVERAL.test_many_bytes, DraftToken(), 3, length)
    for length, more in ((33, False), (255 * 32 + 1, True)):
        _no_finding(_SEVERAL.test_too_many_bytes, DraftToken(), length, more)
    for case in ("no-key", "no-length"):
        _no_finding(_SEVERAL.test_missing_part, DraftToken(), case)
    _no_finding(_SEVERAL.test_one_of_the_keys_does_not_exist, DraftToken())
    _no_finding(_RESUMED.test_a_length_is_not_allowed, DraftToken())


_SSH_ROWS = test_ssh_kdf.acvp_selection("ssh_kdf")
_LENGTHS = (1, 32, 33, 257)
_SSH_SECRETS = [
    param.values[0] for param in _parameters(test_ssh_kdf.test_shared_secret_as_a_number)
]


@pytest.mark.parametrize("row", _SSH_ROWS, ids=lambda row: row["id"])
def test_ssh_gives_the_answers_of_nist(row: dict[str, Any]) -> None:
    secret, exchange_hash, session = (bytes.fromhex(row[f"{n}_hex"]) for n in _SSH_INPUTS)
    assert mpint(secret[4:]) == secret
    for letter, name in PURPOSES.items():
        wanted = bytes.fromhex(row[f"{name}_hex"])
        parts = HASHES[row["hash"]][1], secret[4:], exchange_hash, letter, session, len(wanted)
        assert ssh_kdf(*parts) == wanted


@pytest.mark.parametrize("older", (False, True), ids=("draft", "older"))
def test_ssh_with_a_good_module(older: bool) -> None:
    name = "SSHKDF_DERIVE" if older else "SSH_KDF"
    register_extension(namespace="cli", mechanisms={SSH_KDF: f"CKM_{name}"})
    token = DraftToken("older_form") if older else DraftToken()
    for letter in PURPOSES:
        for row in _SSH_ROWS:
            _no_finding(test_ssh_kdf.test_known_answer, token, row, letter)
        if not older:
            _no_finding(test_ssh_kdf.test_rights_of_the_new_key, token, letter)
    for secret in _SSH_SECRETS:
        _no_finding(test_ssh_kdf.test_shared_secret_as_a_number, token, secret)
    for length in _LENGTHS:
        _no_finding(test_ssh_kdf.test_length_of_the_key, token, length)
    _no_finding(test_ssh_kdf.test_later_exchange_of_keys, token)
    _no_finding(test_ssh_kdf.test_history_of_the_new_key, token)
    for case in ("purpose-0", "purpose-7", "no-hash"):
        _no_finding(test_ssh_kdf.test_wrong_parameter, token, case)


def test_ssh_without_a_number_is_a_skip() -> None:
    with pytest.raises(_SKIP, match="SSH_KDF: no code point known"):
        test_ssh_kdf.test_later_exchange_of_keys(DraftToken())


@pytest.mark.parametrize(
    ("bug", "test", "args", "outcome", "text"),
    [
        (
            *("keeps_zeros", test_ssh_kdf.test_shared_secret_as_a_number, (_SSH_SECRETS[0],)),
            *(_FAIL, "known answer"),
        ),
        *(
            ("leaves_the_mpint", test, args, _XFAIL, "hashes the base key as it is")
            for test, args in (
                (test_ssh_kdf.test_known_answer, (_SSH_ROWS[0], "A")),
                (test_ssh_kdf.test_shared_secret_as_a_number, (_SSH_SECRETS[0],)),
                (test_ssh_kdf.test_length_of_the_key, (33,)),
                (test_ssh_kdf.test_later_exchange_of_keys, ()),
            )
        ),
        ("sets_no_rights", test_ssh_kdf.test_rights_of_the_new_key, ("C",), _XFAIL, "CKA_ENCRYPT"),
        ("wrong_history", test_ssh_kdf.test_history_of_the_new_key, (), _XFAIL, "CKA_ALWAYS"),
        (
            *("takes_any_parameter", test_ssh_kdf.test_wrong_parameter, ("purpose-7",)),
            *(_XFAIL, "purpose-7 is accepted"),
        ),
    ],
)
def test_a_difference_in_ssh_is_found(
    bug: str, test: Callable[..., None], args: tuple[Any, ...], outcome: Any, text: str
) -> None:
    register_extension(namespace="cli", mechanisms={SSH_KDF: "CKM_SSH_KDF"})
    with pytest.raises(outcome, match=text):
        test(DraftToken(bug), *args)
    assert classification.get_records()[-1].mechanism == "CKM_SSH_KDF"


# -- a hash that a token need not take ------------------------------------------
_OTHER_HASH = {
    "multi": (_SEVERAL.test_first_key, (1, "SHA2-384", None)),
    "resume": (_RESUMED.test_first_key, ("SHA2-512",)),
    "ssh": (test_ssh_kdf.test_later_exchange_of_keys, ()),
}


@pytest.mark.parametrize(("test", "args"), _OTHER_HASH.values(), ids=_OTHER_HASH)
def test_a_hash_that_the_token_does_not_take_is_a_skip(
    test: Callable[..., None], args: tuple[Any, ...]
) -> None:
    register_extension(namespace="cli", mechanisms={SSH_KDF: "CKM_SSH_KDF"})
    with pytest.raises(_SKIP, match=r"does not take SHA2-\d+ for CKM_"):
        test(DraftToken("only_sha256"), *args)
    assert classification.get_records() == []


def test_each_token_takes_sha_256(monkeypatch: pytest.MonkeyPatch) -> None:
    token = DraftToken()
    refused = lambda *_args: int(CKR_MECHANISM_PARAM_INVALID)  # noqa: E731
    monkeypatch.setattr(token, "C_DeriveKey", refused)
    with pytest.raises(_XFAIL, match="is not operational"):
        _RESUMED.test_first_key(token, "SHA2-256")


# -- a module that does not ----------------------------------------------------
_FIRST = _SHAKES[0]


@pytest.mark.parametrize(
    ("bug", "run", "args", "outcome", "text"),
    [
        # Wrong results are failures, also in a draft.
        ("starts_again", "test_output_in_parts_goes_on_where_it_stopped", _FIRST, _FAIL, "known"),
        ("wrong_key_value", "test_value_of_a_key_as_input", _FIRST, _FAIL, "known answer"),
        ("cut_mac", _MAC.test_changed_mac, (128, "cut"), _FAIL, "accepted a KMAC"),
        ("starts_again", _EXAMPLE.test_output_in_parts, (_LONG, True), _FAIL, "known answer"),
        ("last_key_first", _SEVERAL.test_first_key, (2, "SHA2-256", None), _FAIL, "known answer"),
        (
            *("leaves_out_a_key", _SEVERAL.test_one_of_the_keys_does_not_exist, ()),
            *(_FAIL, "one of the shared keys does not exist"),
        ),
        # An operation that the module says it has ended, and that goes on.
        (
            *("keeps_operation", "test_start_without_a_mechanism_ends_the_operation", _FIRST),
            *(_FAIL, "known answer"),
        ),
        # Any other difference is an expected failure.
        ("never_ends", "test_end_without_more_output", _FIRST, _XFAIL, "is accepted"),
        ("second_start", "test_second_start", _FIRST, _XFAIL, "a second start is accepted"),
        ("late_input_other_code", "test_input_after_output", _FIRST, _XFAIL, "ARGUMENTS_BAD"),
        ("any_digest", "test_digest_of_a_fixed_length", _FIRST, _XFAIL, "is accepted"),
        ("zero_length", _MAC.test_length_zero_is_no_mac, (256,), _XFAIL, "length 0 is accepted"),
        (
            *("no_rights", _MAC.test_key_without_the_right_to_sign, (128,)),
            *(_XFAIL, "without CKA_SIGN in both places is accepted"),
        ),
        ("needs_no_key", _SEVERAL.test_missing_part, ("no-key",), _XFAIL, "is accepted"),
        ("size_other_code", _SEVERAL.test_too_many_bytes, (33, False), _XFAIL, "33 bytes"),
        ("takes_a_length", _RESUMED.test_a_length_is_not_allowed, (), _XFAIL, "is accepted"),
        ("too_much", test_kmac.test_more_output_than_agreed, (128,), _XFAIL, "is accepted"),
    ],
)
def test_a_difference_is_found(
    bug: str, run: str | Callable[..., None], args: tuple[Any, ...], outcome: Any, text: str
) -> None:
    test = getattr(test_xof_digest, run) if isinstance(run, str) else run
    with pytest.raises(outcome, match=text):
        test(DraftToken(bug), *args)
    record = classification.get_records()[-1]
    assert record.mechanism in {str(name) for name in USES} | {"CKM_SHA256"}
