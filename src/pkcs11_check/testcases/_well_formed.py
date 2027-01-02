"""Evidence that the module takes the well-formed form of a request that it refused.

A test may send a bad request and expect a refusal. A module that refuses every request of
that kind, because it has no generator, no key import or not that mechanism, passes such a
test without looking at the bad part. The functions here run after the refusal was judged,
so accepted bad input, a crash or a wrong code keep their verdict. They return if the
module is known to take the well-formed request, and otherwise end the test: a skip if the
token does not have the feature, an expected failure if it refuses a valid request.

What this process has seen already is used first. Only if that says nothing, one control
request is sent, and its answer is kept for the rest of the process.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.core.missing_functions import tag
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.known_state import session_state
from pkcs11_check.raw.recipes import (
    create_object,
    describe_request,
    destroy_quietly,
    gen_ec_keypair,
    gen_rsa_keypair,
    size_asked,
)
from pkcs11_check.raw.rng_evidence import observe_rng_flag
from pkcs11_check.raw.rv import (
    MADE_THE_KEY,
    CkrAssertionError,
    ObjectCall,
    SizeAsked,
    _add,
    _may_be_about_the_parameter,
    ckr_name,
    ever_accepted,
    expect_rv,
    gives_no_reason,
    is_standard_ckr,
    is_vendor_defined_ckr,
    last_call,
    lost_a_key,
    may_contradict,
    refusal_name,
    same_was_accepted,
    worked_in,
)
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_TOKEN,
    CKA_VALUE,
    CKK_AES,
    CKK_EC,
    CKK_RSA,
    CKM_EC_KEY_PAIR_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKO_DATA,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_RANDOM_NO_RNG,
    CKR_RANDOM_SEED_NOT_SUPPORTED,
)
from pkcs11_check.testcases._announced_sizes import skip_if_never_offered
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._import_negotiation import (
    _IMPORT_SHAPE_WINNERS,
    _TAKEN_TYPES,
    _import_shape_key,
    create_object_negotiated,
)
from pkcs11_check.testcases._mechanism_requirements import FLAG_OF_FUNCTION
from pkcs11_check.testcases._usable_sizes import AES, normal_size

_FAULTS = (CKR_DEVICE_ERROR, CKR_DEVICE_REMOVED, *NO_ROOM_RVS)

#: Well-formed objects, to compare a bad template with.
DATA_OBJECT: dict[Any, Any] = {
    CKA_CLASS: CKO_DATA,
    CKA_LABEL: b"control",
    CKA_VALUE: b"value",
    CKA_TOKEN: False,
}
AES_KEY: dict[Any, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_AES,
    CKA_VALUE: bytes(range(16)),
    CKA_TOKEN: False,
}
#: The public point is the generator of P-256.
EC_PUBLIC_KEY: dict[Any, Any] = {
    CKA_CLASS: CKO_PUBLIC_KEY,
    CKA_KEY_TYPE: CKK_EC,
    CKA_EC_PARAMS: encode_named_curve_parameters("secp256r1"),
    CKA_EC_POINT: bytes.fromhex(
        "044104"
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    ),
}
_MODULUS = bytes.fromhex(
    "da864a2ad61585bf94463144d33c273c481c25b6fe200791babda4a0b2ba504e"
    "c81a2934bd1ce058b81f0aceb168f19b85217f88c130f9ac35269bac72ce1c96"
    "a91f8bd1ba72a8cdedd2629f9dda8e4ce981657206e7f40b98bbc3e6c1f132ec"
    "6090aa5b9ce1ee9bc7969730a5ed74c5eb3c33872d4cef031c7b6afa60ba141c"
    "41a01bde86df02efeec28caeb2fbb1fba410a7b2886be83950eeb7379e239c8d"
    "0ecd53b0220feb98ae7dbcfdf60a34ec63dcadbd728674f6af912698b7332625"
    "93bc037d1b9e621a99129d08b89684be8a2ac5b5a8109e240410df4d9ba18f92"
    "59298a1e6863f15405aaafa3d8a78d2b64a442c5a9d15a7471e734efb3b04e85"
)
RSA_PUBLIC_KEY: dict[Any, Any] = {
    CKA_CLASS: CKO_PUBLIC_KEY,
    CKA_KEY_TYPE: CKK_RSA,
    CKA_MODULUS: _MODULUS,
    CKA_PUBLIC_EXPONENT: b"\x01\x00\x01",
}

#: The answer to each control request of this process.
_answers: dict[tuple[object, ...], int] = {}
#: What a refused control request asked for.
_asked: dict[tuple[object, ...], str] = {}
#: CKF_RNG by slot, None if the module did not write it.
_generator_flag: dict[int, bool | None] = {}


def aes_key(rs: Any) -> dict[Any, Any]:
    """``AES_KEY`` in a size that the token has, for a request that is judged by its answer."""
    return {**AES_KEY, CKA_VALUE: bytes(range(normal_size(rs, AES, 128) // 8))}


def reset_well_formed_cache() -> None:
    """Test hook: forget what was learned about the module."""
    _answers.clear()
    _asked.clear()
    _generator_flag.clear()


def _session(where: Any) -> Any:
    """The raw session of a test, opened only now if ``where`` is the pytest request."""
    if isinstance(where, pytest.FixtureRequest):
        return where.getfixturevalue("p11_raw_session")
    return where


def _is_refusal(rv: int) -> bool:
    """Whether ``rv`` can be a refusal. An own fault or an undefined code is something else."""
    known = is_standard_ckr(rv) or is_vendor_defined_ckr(rv)
    return rv != CKR_OK and known and rv not in _FAULTS


def _answer(key: tuple[object, ...], send: Callable[[], int]) -> int:
    """The module's answer to the control request ``key``, which is sent only once."""
    if key not in _answers:
        _answers[key] = int(send())
    return _answers[key]


def judge_valid_request(rv: int, what: str, function: str) -> None:
    """Return if a valid request was accepted with ``rv``, else end the test: it did not run."""
    if rv == CKR_OK:
        return
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip(f"{function} is not supported by the module, so its refusal shows nothing")
    fail_if_code_calls_invalid(rv, function, label=what, inherit_mechanism=False)
    if not _is_refusal(rv) or rv == CKR_GENERAL_ERROR:
        raise CkrAssertionError(f"{what}: unexpected CK_RV {ckr_name(rv)}", rv, function)
    xfail_as(
        "not_operational",
        label=what,
        operation=function,
        inherit_mechanism=False,
        expected=CKR_OK,
        actual=rv,
        summary=f"{what} is refused too, with {ckr_name(rv)}: the refusal of the request "
        "under test shows nothing",
    )


def token_has_no_generator(where: Any) -> bool:
    """Whether the token itself says so: CKF_RNG is provably not set."""
    rs = _session(where)
    if rs.slot_id not in _generator_flag:
        observed = observe_rng_flag(rs.raw, rs.slot_id)
        expect_rv(observed.return_codes[-1], CKR_OK, operation="C_GetTokenInfo")
        _generator_flag[rs.slot_id] = observed.advertised
    return _generator_flag[rs.slot_id] is False


def skip_if_no_generator(where: Any, rv: int) -> None:
    """Skip if ``rv`` says that there is no generator, and the token says the same.

    On a token with CKF_RNG that answer is a deviation, and the caller judges it.
    """
    if rv in (CKR_RANDOM_NO_RNG, CKR_FUNCTION_NOT_SUPPORTED) and token_has_no_generator(where):
        pytest.skip(f"the token has no random generator (CKF_RNG is not set): {ckr_name(rv)}")


def require_generator(where: Any, rv: int, function: str = "C_GenerateRandom") -> None:
    """After ``function`` refused a bad request with ``rv``: it must take 32 bytes."""
    if not _is_refusal(rv) or (function, None) in ever_accepted:
        return
    skip_if_no_generator(where, rv)

    def send() -> int:
        rs = _session(where)
        buffer = (ctypes.c_ubyte * 32)(*range(32))
        return int(getattr(rs.raw, function)(rs.sh, buffer, 32))

    answer = _answer((function,), send)
    skip_if_no_generator(where, answer)
    if answer == CKR_RANDOM_SEED_NOT_SUPPORTED:
        pytest.skip("the generator of the token takes no seed")
    judge_valid_request(answer, f"{function} with 32 bytes", function)


def require_import(
    where: Any, rv: int, template: Mapping[Any, Any], what: str, *, negotiated: bool = False
) -> None:
    """After C_CreateObject refused a bad template with ``rv``: it must take ``template``.

    ``template`` is the same request without the defect, and ``what`` names its object. A
    module that takes such an object only in another form refused the bad one for its form.
    With ``negotiated`` the bad one was tried in every form, and any form will do here too.
    """
    if not _is_refusal(rv):
        return
    request = ("C_CreateObject", describe_request(template))
    if request in ever_accepted or _IMPORT_SHAPE_WINNERS.get(_import_shape_key(template)) == 0:
        return
    if negotiated and (template.get(CKA_CLASS), template.get(CKA_KEY_TYPE)) in _TAKEN_TYPES:
        return

    def send() -> int:
        rs = _session(where)
        try:
            if negotiated:
                handle = create_object_negotiated(rs, template, purpose=what)
            else:
                handle = create_object(rs.raw, rs.sh, dict(template))
        except CkrAssertionError as exc:
            return exc.rv
        destroy_quietly(rs.raw, rs.sh, handle)
        return int(CKR_OK)

    answer = _answer((*request, negotiated), send)
    if (asked := size_asked("C_CreateObject", None, template)) is not None:
        skip_if_never_offered(_session(where), answer, asked)
    judge_valid_request(answer, f"import of a well-formed {what}", "C_CreateObject")


def _require_pair(
    where: Any,
    rv: int,
    what: str,
    key: tuple[object, ...],
    make: Callable[[Any], tuple[int, int]],
    asked: SizeAsked | None,
) -> None:
    """After C_GenerateKeyPair refused a request with ``rv``: it must do what ``make`` asks."""
    if not _is_refusal(rv) or rv == CKR_GENERAL_ERROR:
        return

    def send() -> int:
        rs = _session(where)
        try:
            pair = make(rs)
        except CkrAssertionError as exc:
            _asked[key] = "".join(getattr(exc, "__notes__", ())[:1])
            return exc.rv
        for handle in pair:
            destroy_quietly(rs.raw, rs.sh, handle)
        return int(CKR_OK)

    answer = _answer(key, send)
    if asked is not None:
        skip_if_never_offered(_session(where), answer, asked)
    judge_valid_request(answer, f"{what} ({_asked.get(key)})", "C_GenerateKeyPair")


def require_rsa_pair(where: Any, rv: int, bits: int, private: Mapping[Any, Any]) -> None:
    """After C_GenerateKeyPair refused an RSA key pair with ``rv``: it must make this one.

    ``private`` and ``bits`` are those of the refused request without what is under test.
    A module that refuses this pair as well has not refused what is under test.
    """
    _require_pair(
        where,
        rv,
        f"an ordinary RSA key pair of {bits} bits",
        ("C_GenerateKeyPair", bits, describe_request(private)),
        lambda rs: gen_rsa_keypair(rs.raw, rs.sh, bits, private_attrs=private),
        SizeAsked("C_GenerateKeyPair", CKM_RSA_PKCS_KEY_PAIR_GEN, CKK_RSA, bits),
    )


def require_ec_pair(where: Any, rv: int, curve: str) -> None:
    """The same for an EC key pair on ``curve``."""
    params = encode_named_curve_parameters(curve)
    _require_pair(
        where,
        rv,
        f"an ordinary EC key pair on {curve}",
        ("C_GenerateKeyPair", curve),
        lambda rs: gen_ec_keypair(rs.raw, rs.sh, params),
        size_asked("C_GenerateKeyPair", CKM_EC_KEY_PAIR_GEN, {CKA_EC_PARAMS: params}),
    )


def skip_if_not_offered(rs: Any, rv: int, mechanism: int) -> None:
    """Skip if ``rv`` is about the mechanism as a whole and the token does not list it."""
    name = ckm_name(int(mechanism))
    if rv in (CKR_MECHANISM_INVALID, CKR_FUNCTION_NOT_SUPPORTED) and not rs.has_mechanism(
        name.removeprefix("CKM_")
    ):
        pytest.skip(f"{name} not supported, so its refusal shows nothing")


def is_device_or_general_error(rv: int) -> bool:
    """For `remembered_request` around the import of an object that is always the same.

    Any other answer may be about an equal object that is still there: a module may store it
    only once, and say so with a vendor code or CKR_FUNCTION_FAILED.
    """
    return rv in (CKR_DEVICE_ERROR, CKR_GENERAL_ERROR)


@contextmanager
def remembered_request(
    session: Any,
    *what: object,
    templates: tuple[Mapping[Any, Any] | None, ...] = (),
    is_error: Callable[[int], bool] = gives_no_reason,
) -> Iterator[None]:
    """Remember that the module accepted the request inside, and mark an error of the same one.

    The recipes do this for the whole request. ``what`` and ``templates`` add what the test
    calls the same, for an error that gives no reason. Whoever records it as "not operational"
    then records a contradiction. Nothing is said about a session of which not all is known, or
    an object with a label or ID. ``is_error`` tells which answers count, for a caller that
    knows of a good reason for some of them.
    """
    state = session_state(session) if isinstance(session, int) else None
    named = any(int(attr) in (CKA_LABEL, CKA_ID) for each in templates for attr in each or {})
    kind = ("accepted", *what, describe_request(*templates), state)
    try:
        yield
    except CkrAssertionError as exc:
        if is_error(exc.rv) and state and not named:
            exc.set_contradicts(kind)
        raise
    if state and not named and kind not in ever_accepted:
        _add(kind)


def _same_start_was_accepted(rv: int) -> bool:
    """Whether the last call, which returned ``rv``, asked for what the module accepted before."""
    if last_call.seen is None or last_call.seen[1] != rv:
        return False
    asked = last_call.seen[0]
    # The module may dislike an IV, for example because it was used before.
    of_the_data = asked.has_data and _may_be_about_the_parameter(rv)
    if asked.function.startswith("C_Generate"):  # the call does not show its templates
        return False
    return (
        may_contradict(rv)
        and bool(asked.whole)
        and not of_the_data
        and same_was_accepted(tuple(asked))
    )


def fail_if_start_contradicts(
    rv: int, function: str, mechanism: str, *, label: str, worked: bool = False
) -> None:
    """Fail if the start that just returned ``rv`` contradicts an earlier answer.

    The module accepted the same request before, or it returned the handle of the key that
    it now does not know. ``worked`` says that the caller itself saw the start succeed with
    the same key.
    """
    known = worked and may_contradict(rv)
    if known or _same_start_was_accepted(rv):
        summary = (
            f"{label} was refused with {refusal_name(rv)}; the module accepted the same "
            "request earlier in this run"
        )
    elif rv == CKR_OBJECT_HANDLE_INVALID or lost_a_key(rv, function):
        summary = f"{label} was refused with {ckr_name(rv)}; {MADE_THE_KEY}"
    else:
        return
    fail_as(
        "self_contradiction",
        kind="lifecycle",
        label=label,
        operation=function,
        mechanism=mechanism,
        expected=CKR_OK,
        actual=rv,
        summary=summary,
    )


def fail_if_last_start_contradicts(rv: int, *, label: str) -> None:
    """`fail_if_start_contradicts` for the last call, if that started an operation."""
    if last_call.seen is None or last_call.seen[1] != rv:
        return
    function, mechanism = last_call.seen[0][:2]
    if mechanism is not None and function.endswith("Init"):
        fail_if_start_contradicts(rv, function, ckm_name(mechanism), label=label)


_STARTS_WITH_A_KEY = ("C_EncryptInit", "C_DecryptInit", "C_SignInit", "C_VerifyInit")


def judge_valid_start(
    rs: Any,
    rv: int,
    function: str,
    mechanism: int,
    *,
    templates: tuple[Mapping[Any, Any] | None, ...] = (),
) -> None:
    """Return if ``function`` accepted a valid request, else end the test with a verdict.

    Only a token that does not offer the operation gets a skip. A defined code is an
    expected failure, and a failure if the module accepted the same request before. An
    undefined one is a failure, and so is the statement that the valid key does not exist.

    The generation of a key is the same request only with the same ``templates``. Without
    them it is compared with nothing.
    """
    state = session_state(rs.sh) if templates and isinstance(rs.sh, int) else None
    generation = ("accepted", function, int(mechanism), describe_request(*templates), state)
    if rv == CKR_OK:
        if state:
            _add(generation)
        return
    name = ckm_name(int(mechanism))
    label = f"{function}({name}) with valid input"
    if not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv)):
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation=function,
            mechanism=name,
            expected=CKR_OK,
            actual=rv,
            summary=f"{label} returned the undefined code {ckr_name(rv)}",
        )
    if function in _STARTS_WITH_A_KEY or rv != CKR_OBJECT_HANDLE_INVALID:
        made = state is not None and same_was_accepted(generation)
        fail_if_start_contradicts(rv, function, name, label=label, worked=made)
    if rv not in _FAULTS and rv != CKR_GENERAL_ERROR:
        skip_if_not_offered(rs, rv, mechanism)
        listed = name.removeprefix("CKM_")
        if not (
            rs.has_mechanism(listed) and rs.has_mechanism_flag(listed, FLAG_OF_FUNCTION[function])
        ):
            pytest.skip(f"the token does not offer {function} for {name}")
    xfail_as(
        "not_operational",
        label=label,
        operation=function,
        mechanism=name,
        expected=CKR_OK,
        actual=rv,
        summary=f"{label} was refused with {refusal_name(rv)}, so the test did not run",
    )


def skip_missing_function(function: str) -> None:
    """Skip after ``function`` answered a bad request with CKR_FUNCTION_NOT_SUPPORTED.

    This returns if the function worked before in this process: the module does have it, so the
    code does not name the fault of the request. The end of the run looks at the other files.
    """
    if function not in worked_in:
        pytest.skip(f"{function} is not supported by the module {tag(ObjectCall(function))}")


def require_right_request(
    rs: Any, rv: int, function: str, mechanism: int, send: Callable[[], int]
) -> None:
    """After ``function`` refused a bad request with ``rv``: it must accept ``send``.

    ``send`` is the same request without the fault. Unlike for `require_mechanism`, it is not
    enough that the module accepted another request with ``mechanism``. A refusal gets the
    verdict that it has in the tests of the mechanism, and it is asked again in each test.
    """
    key = ("right request", function, int(mechanism))  # `require_mechanism` keeps another one
    if _answers.get(key) == CKR_OK or not (_is_refusal(rv) or rv in _FAULTS):
        return
    answer = send()
    if answer == CKR_FUNCTION_NOT_SUPPORTED:
        skip_missing_function(function)
    judge_valid_start(rs, answer, function, mechanism)
    _answers[key] = answer


def require_mechanism(
    rs: Any, rv: int, function: str, mechanism: int, send: Callable[[], int]
) -> None:
    """After ``function`` refused a bad request with ``rv``: it must take ``mechanism``.

    ``send`` starts the same operation without the defect and returns its code.
    """
    if not _is_refusal(rv) or (function, int(mechanism)) in ever_accepted:
        return
    name = ckm_name(int(mechanism))
    if not rs.has_mechanism(name.removeprefix("CKM_")):
        pytest.skip(f"{name} not supported, so its refusal shows nothing")
    answer = _answer((function, int(mechanism)), send)
    judge_valid_request(answer, f"{function}({name}) with valid input", function)
