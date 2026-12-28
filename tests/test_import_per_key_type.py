"""What C_CreateObject answers for one type of key says nothing about the other types.

A token without EC keys still has its RSA tests, and one key that is refused must not make a
remote module answer the same request for each of a thousand vectors.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import known_state, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.testcases import _provisioning, test_provisioning_capability
from pkcs11_check.testcases._import_negotiation import reset_import_negotiation_cache
from tests._scripted_objects import Attributes, ObjectStore, session, ulong

P256 = encode_named_curve_parameters("secp256r1")
P384 = encode_named_curve_parameters("secp384r1")
VENDOR = 0x80000005
#: Refusals that the common rule for imports knows, or that are about a limit.
JUDGED = [
    ck.CKR_TEMPLATE_INCONSISTENT,
    ck.CKR_ATTRIBUTE_VALUE_INVALID,
    ck.CKR_CURVE_NOT_SUPPORTED,
    ck.CKR_KEY_SIZE_RANGE,
    ck.CKR_DOMAIN_PARAMS_INVALID,
    ck.CKR_KEY_TYPE_INCONSISTENT,
    ck.CKR_ACTION_PROHIBITED,
    VENDOR,
]
#: Clean refusals that are an expected failure here, because no caller knows them.
OTHERS = [ck.CKR_KEY_UNEXTRACTABLE, ck.CKR_KEY_FUNCTION_NOT_PERMITTED]
POLICY = [ck.CKR_TEMPLATE_INCONSISTENT, ck.CKR_ACTION_PROHIBITED, ck.CKR_USER_TYPE_INVALID]
FAULTS = [ck.CKR_DEVICE_ERROR, ck.CKR_GENERAL_ERROR, ck.CKR_FUNCTION_FAILED, 0x1234]
OFF = SimpleNamespace(key_inject="off")


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    worked = dict(rv.worked_in)
    rv.worked_in.clear()
    monkeypatch.setattr(rv.last_call, "seen", None)
    monkeypatch.setattr(_provisioning, "_PROFILE_CACHE", {})
    known_state.forget_everything()
    known_state.session_opened(1, 0, True)
    known_state.logged_in(1, int(ck.CKU_USER))
    reset_import_negotiation_cache()
    classification.clear()
    clear_notes()
    yield
    rv.worked_in.clear()
    rv.worked_in.update(worked)
    known_state.forget_everything()
    reset_import_negotiation_cache()
    classification.clear()
    clear_notes()


class Module(ObjectStore):
    """Keeps the objects for which ``refuse`` has no code, and lists all that it was sent."""

    def __init__(self, refuse: Callable[[Attributes], int | None]) -> None:
        super().__init__()
        self.refuse = refuse
        self.sent: list[Attributes] = []

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        self.sent.append(attributes)
        code = self.refuse(attributes)
        return super().add(attributes, out, operation) if code is None else int(code)


def _is(key: Attributes, key_type: int) -> bool:
    return key.get(int(ck.CKA_KEY_TYPE)) == ulong(int(key_type))


def _refuses(code: int, *key_types: int) -> Callable[[Attributes], int | None]:
    return lambda key: code if any(_is(key, each) for each in key_types) else None


def _octets(size: int, turn: int = 0) -> bytes:
    """Bytes with nothing special about them."""
    return bytes((0x5B + 37 * i + 11 * turn + (i * i * (turn + 3)) % 97) % 256 for i in range(size))


def _rsa(rs: Any, turn: int = 0, *, e: bytes = b"\1\0\1", cfg: Any = OFF, bits: int = 2048) -> int:
    half = _octets(bits // 16, turn)
    return _provisioning.provision_rsa_private_key(
        rs,
        cfg,
        n=b"\xc1" + _octets(bits // 8 - 1, turn),
        e=e,
        d=_octets(bits // 8, turn),
        p=half,
        q=half,
        dmp1=half,
        dmq1=half,
        iqmp=half,
        attrs={ck.CKA_SIGN: True},
        label="rsa vector",
    )


def _ec(
    rs: Any, turn: int = 0, *, curve: bytes = P256, cfg: Any = OFF, value: bytes | None = None
) -> int:
    return _provisioning.provision_ec_private_key(
        rs,
        cfg,
        ec_params=curve,
        value=_octets(32, turn) if value is None else value,
        key_type=int(ck.CKK_EC),
        attrs={ck.CKA_DERIVE: True},
        label="ec vector",
    )


def _secret(rs: Any, key_type: int, turn: int = 0) -> int:
    return _provisioning.provision_secret_key(
        rs, OFF, key_type, _octets(32, turn), {ck.CKA_SIGN: True}, label="secret vector"
    )


def _aes(rs: Any, turn: int = 0) -> int:
    return _secret(rs, ck.CKK_AES, turn)


def _hmac(rs: Any, turn: int = 0) -> int:
    return _secret(rs, ck.CKK_GENERIC_SECRET, turn)


def _rsa_public(rs: Any, turn: int = 0) -> int:
    return _provisioning.provision_public_key(
        rs,
        OFF,
        key_type=ck.CKK_RSA,
        rsa_n=b"\xc1" + _octets(255, turn),
        rsa_e=b"\1\0\1",
        attrs={ck.CKA_VERIFY: True},
        label="rsa public vector",
    )


def _ec_public(rs: Any, turn: int = 0) -> int:
    return _provisioning.provision_public_key(
        rs,
        OFF,
        key_type=ck.CKK_EC,
        ec_params=P256,
        ec_point=b"\x04\x41\x04" + _octets(64, turn),
        attrs={ck.CKA_VERIFY: True},
        label="ec public vector",
    )


def _end(run: Callable[[], object]) -> tuple[str, str]:
    """How a test ends that runs only this: the kind of the end, and what it says."""
    try:
        run()
    except pytest.skip.Exception as skipped:
        return "skipped", str(skipped)
    except pytest.xfail.Exception as xfailed:
        return "xfailed", str(xfailed)
    except rv.CkrAssertionError as refused:
        return "refused", f"{rv.refusal_name(refused.rv)}: {refused}"
    return "ran", ""


PAIRS = [
    pytest.param(ck.CKK_EC, _ec, _rsa, id="private-ec-rsa"),
    pytest.param(ck.CKK_RSA, _rsa, _ec, id="private-rsa-ec"),
    pytest.param(ck.CKK_EC, _ec_public, _rsa_public, id="public-ec-rsa"),
    pytest.param(ck.CKK_AES, _aes, _hmac, id="secret-aes-hmac"),
    pytest.param(ck.CKK_GENERIC_SECRET, _hmac, _aes, id="secret-hmac-aes"),
]


@pytest.mark.parametrize("code", [*JUDGED, *OTHERS])
@pytest.mark.parametrize(("missing", "refused", "taken"), PAIRS)
def test_a_refused_type_does_not_speak_for_another(
    missing: int, refused: Callable[..., int], taken: Callable[..., int], code: int
) -> None:
    rs = session(Module(_refuses(code, missing)))
    for _ in range(2):
        kind, text = _end(lambda: refused(rs))
        assert kind == ("xfailed" if code in OTHERS else "refused")
        assert rv.refusal_name(int(code)) in text
        assert taken(rs) in rs.raw.objects


def test_a_refused_curve_does_not_speak_for_another() -> None:
    def refuse(key: Attributes) -> int | None:
        return ck.CKR_CURVE_NOT_SUPPORTED if key[int(ck.CKA_EC_PARAMS)] == P384 else None

    rs = session(Module(refuse))
    for turn in range(20):
        kind, text = _end(lambda turn=turn: _ec(rs, turn, curve=P384))
        assert kind == "refused" and "CKR_CURVE_NOT_SUPPORTED" in text
        assert _ec(rs, turn)
    assert sum(key[int(ck.CKA_EC_PARAMS)] == P384 for key in rs.raw.sent) == 1


@pytest.mark.parametrize("make", [_rsa, _ec, _aes, _hmac, _rsa_public, _ec_public])
def test_a_module_that_takes_the_keys_gets_no_other_request(make: Callable[..., int]) -> None:
    rs = session(Module(lambda _key: None))
    handles = [make(rs, turn) for turn in range(3)]
    assert list(rs.raw.objects) == handles and len(rs.raw.sent) == 3


@pytest.mark.parametrize("make", [_rsa, _ec, _aes, _rsa_public])
@pytest.mark.parametrize("code", [*JUDGED, *OTHERS])
def test_a_refused_type_is_not_asked_for_each_vector(make: Callable[..., int], code: int) -> None:
    rs = session(Module(lambda _key: code))
    ends = {_end(lambda turn=turn: make(rs, turn))[0] for turn in range(200)}
    assert "ran" not in ends
    # At most each storage form of the key and of the usual key of one other type.
    assert len(rs.raw.sent) <= 12


@pytest.mark.parametrize("code", POLICY)
def test_a_token_that_takes_no_plain_key_is_a_skip_that_names_what_was_asked(code: int) -> None:
    rs = session(Module(lambda _key: code))
    kind, text = _end(lambda: _rsa(rs))
    name = rv.refusal_name(int(code))
    assert kind == "skipped"
    assert f"{name} for RSA private key (2048 bits)" in text and "create_prohibited" in text
    both = f"{name} for EC private key (secp256r1)" in text
    assert both is ("Keys of several types refused by C_CreateObject" in text)
    assert both is (code != ck.CKR_USER_TYPE_INVALID)  # that is about the user, not the key


def test_a_token_with_one_type_of_keys_says_which() -> None:
    rs = session(Module(lambda _key: ck.CKR_TEMPLATE_INCONSISTENT))
    rs.has_mechanism = lambda name: name.startswith("RSA")
    kind, text = _end(lambda: _rsa(rs))
    assert kind == "skipped" and "RSA private key (2048 bits)" in text
    assert "several types" not in text and "EC private key" not in text


def test_a_vendor_code_is_no_reason_for_a_skip() -> None:
    rs = session(
        Module(lambda key: VENDOR if _is(key, ck.CKK_EC) else ck.CKR_TEMPLATE_INCONSISTENT)
    )
    assert _end(lambda: _ec(rs))[0] == "refused"
    assert _end(lambda: _rsa(rs))[0] == "refused"


@pytest.mark.parametrize("make", [_rsa, _ec, _aes, _rsa_public])
@pytest.mark.parametrize("code", FAULTS)
def test_a_fault_is_raised_each_time(make: Callable[..., int], code: int) -> None:
    rs = session(Module(lambda _key: code))
    for turn in range(3):
        with pytest.raises(rv.CkrAssertionError) as fault:
            make(rs, turn)
        assert fault.value.rv == code
    assert len(rs.raw.sent) == 3


@pytest.mark.parametrize("code", FAULTS)
def test_a_fault_with_one_type_does_not_fail_the_tests_of_another(code: int) -> None:
    rs = session(Module(_refuses(code, ck.CKK_EC)))
    assert _rsa(rs)


@pytest.mark.parametrize("code", FAULTS)
def test_a_fault_with_a_key_that_no_test_needs_is_reported_once(code: int) -> None:
    """The usual EC key is sent only to tell a policy from a missing type of key."""
    policy = ck.CKR_TEMPLATE_INCONSISTENT
    rs = session(Module(lambda key: code if _is(key, ck.CKK_EC) else policy))
    with pytest.raises(rv.CkrAssertionError) as fault:
        _rsa(rs)
    assert fault.value.rv == code
    for turn in range(1, 5):
        kind, text = _end(lambda turn=turn: _rsa(rs, turn))
        assert kind == "refused" and "CKR_TEMPLATE_INCONSISTENT" in text


def test_a_module_without_the_function_is_asked_once() -> None:
    rs = session(Module(lambda _key: ck.CKR_FUNCTION_NOT_SUPPORTED))
    for turn in range(20):
        for make in (_rsa, _ec):
            kind, text = _end(lambda make=make, turn=turn: make(rs, turn))
            assert kind == "skipped"
            assert "Module does not implement C_CreateObject" in text
            assert "CKR_FUNCTION_NOT_SUPPORTED" in text
    assert len(rs.raw.sent) == 1


def test_a_missing_function_that_worked_is_about_the_type() -> None:
    rs = session(Module(_refuses(ck.CKR_FUNCTION_NOT_SUPPORTED, ck.CKK_EC)))
    assert _rsa(rs)
    rv.worked_in["C_CreateObject"] = "an earlier test"
    for _ in range(3):
        kind, text = _end(lambda: _ec(rs))
        assert kind == "skipped" and "EC private key (secp256r1)" in text
        assert "does not implement" not in text
        assert _rsa(rs)


def test_only_the_refused_type_takes_another_route(monkeypatch: pytest.MonkeyPatch) -> None:
    given: list[int] = []

    def external(*_args: Any, key_type: int, **_more: Any) -> int:
        given.append(key_type)
        return 7

    monkeypatch.setattr(_provisioning, "external_provision", external)
    monkeypatch.setattr(_provisioning, "wrap_context_for", lambda *_: None)
    unwrap = SimpleNamespace(key_inject="unwrap")
    rs = session(Module(_refuses(ck.CKR_TEMPLATE_INCONSISTENT, ck.CKK_EC)))
    assert _ec(rs, cfg=unwrap) == 7
    assert _rsa(rs, cfg=unwrap) in rs.raw.objects
    assert given == [ck.CKK_EC]


def test_no_other_route_is_tried_for_a_missing_curve(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_provisioning, "external_provision", lambda *_a, **_k: pytest.fail("asked"))
    monkeypatch.setattr(_provisioning, "wrap_context_for", lambda *_: pytest.fail("asked"))
    rs = session(Module(_refuses(ck.CKR_CURVE_NOT_SUPPORTED, ck.CKK_EC)))
    kind, text = _end(lambda: _ec(rs, cfg=SimpleNamespace(key_inject="unwrap")))
    assert kind == "refused" and "CKR_CURVE_NOT_SUPPORTED" in text


def test_a_refused_special_key_does_not_speak_for_ordinary_ones() -> None:
    def refuse(key: Attributes) -> int | None:
        special = key.get(int(ck.CKA_PUBLIC_EXPONENT)) == b"\3"
        special |= key.get(int(ck.CKA_VALUE), b"")[:1] == b"\0"
        return ck.CKR_ATTRIBUTE_VALUE_INVALID if special else None

    rs = session(Module(refuse))
    assert _end(lambda: _rsa(rs, e=b"\3"))[0] == "refused"
    assert _end(lambda: _ec(rs, value=b"\0" * 31 + b"\1"))[0] == "refused"
    for turn in range(1, 6):
        padded = b"\0" + _octets(31, turn)
        assert _end(lambda padded=padded: _ec(rs, value=padded))[0] == "refused"
        assert _rsa(rs, turn) and _ec(rs, turn)


def test_a_refusal_that_passes_is_noticed() -> None:
    answers = [ck.CKR_ATTRIBUTE_VALUE_INVALID] * 4  # each storage form of the first key

    def refuse(key: Attributes) -> int | None:
        return answers.pop() if answers and _is(key, ck.CKK_EC) else None

    rs = session(Module(refuse))
    assert _rsa(rs)
    ends = [_end(lambda turn=turn: _ec(rs, turn))[0] for turn in range(8)]
    assert ends[0] == "refused" and ends[-1] == "ran"
    assert any("later accepted" in str(note) for note in get_notes())


def test_the_gate_for_a_p256_key_names_the_type() -> None:
    rs = session(Module(_refuses(ck.CKR_KEY_TYPE_INCONSISTENT, ck.CKK_EC)))
    rs.has_mechanism = lambda name: name.startswith("RSA")
    kind, text = _end(lambda: _provisioning.skip_unless_can_create(rs, "private"))
    assert kind == "skipped" and "EC private key (secp256r1)" in text
    assert "lists no mechanism" in text


def test_the_capability_finding_names_the_types_and_codes() -> None:
    rs = session(Module(_refuses(ck.CKR_KEY_TYPE_INCONSISTENT, ck.CKK_EC)))
    test_provisioning_capability.test_create_object_available(rs, "private")
    _provisioning._PROFILE_CACHE.clear()
    rs = session(Module(lambda _key: ck.CKR_ACTION_PROHIBITED))
    kind, text = _end(
        lambda: test_provisioning_capability.test_create_object_available(rs, "public")
    )
    assert kind == "xfailed"
    for name in ("EC public key (secp256r1)", "RSA public key (2048 bits)"):
        assert f"CKR_ACTION_PROHIBITED for {name}" in text


@pytest.mark.parametrize("code", [*JUDGED, *OTHERS])
def test_the_second_type_of_an_hmac_key_is_tried(code: int) -> None:
    """Also if the token has no AES keys, with the same code."""
    rs = session(Module(_refuses(code, ck.CKK_SHA256_HMAC, ck.CKK_AES)))
    for turn in range(3):
        with pytest.raises(rv.CkrAssertionError):
            _provisioning.provision_secret_key(
                rs,
                OFF,
                ck.CKK_SHA256_HMAC,
                _octets(32, turn),
                {ck.CKA_SIGN: True},
                label="hmac",
                caller_judges=True,
            )
        assert _hmac(rs, turn)


def test_a_token_that_takes_only_ordinary_keys_does_not_forbid_all() -> None:
    def refuse(key: Attributes) -> int | None:
        special = key.get(int(ck.CKA_PUBLIC_EXPONENT)) == b"\3"
        return ck.CKR_ATTRIBUTE_VALUE_INVALID if special or not _is(key, ck.CKK_RSA) else None

    rs = session(Module(refuse))
    assert _end(lambda: _rsa(rs, e=b"\3"))[0] == "refused"
    assert _rsa(rs)
