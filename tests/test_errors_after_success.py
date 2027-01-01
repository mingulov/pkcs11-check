"""An operation that worked, and then ends with an error that gives no reason.

`C_Digest`, `C_Sign` and the other calls that carry out an operation are compared with those
before that had no less data. A module may have a limit for more data, and it may refuse data
that are wrong. A vendor code may mean a limit too, so it stays an expected failure.
"""

from __future__ import annotations

import ctypes
import json
import textwrap
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.raw import known_state, metadata_std, operations, recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import conftest as shared
from pkcs11_check.testcases._signature_policy import signature_rejected_or_xfail
from tests._scripted_objects import through_the_call_layer
from tests.test_request_history import CRASH, _load, _run, _verdicts

VENDOR = 0x80000010
_NO_REASON = [int(ck.CKR_DEVICE_ERROR), int(ck.CKR_GENERAL_ERROR), int(ck.CKR_FUNCTION_FAILED)]
_AES = (int(ck.CKO_SECRET_KEY), int(ck.CKK_AES), 32, None)
_BUFFER = (ck.CK_BYTE * 64)()


class Module:
    """Accepts everything until `code` is set: then `fails` returns that code."""

    def __init__(self, fails: str = "", code: int = 0) -> None:
        self.fails, self.code = fails, code
        self.sent: list[str] = []

    def __getattribute__(self, name: str) -> Any:
        if not name.startswith("C_"):
            return super().__getattribute__(name)

        def call(*_args: Any) -> int:
            self.sent.append(name)
            if name == "C_EncapsulateKey":
                _args[6]._obj.value = 8
            return self.code if name == self.fails else 0

        return call

    def __dir__(self) -> list[str]:
        return [*operations.CHANGES]


def _raw(module: Module) -> Any:
    raw = through_the_call_layer(module)
    for key in (5, 6):
        known_state.new_handle(1, key)
        known_state.key_facts[key] = _AES
    return raw


def _ends(raw: Any, send: Any, code: int, listed: tuple[int, ...] | None = None) -> str:
    """The outcome of a test that calls the error of a valid request "not operational"."""
    C.clear()
    try:
        send(raw)
    except CkrAssertionError as exc:
        with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
            shared.xfail_if_known_ckr(exc, listed or (code,), "it")
        return C.get_records()[-1].outcome
    return "pass"


def _digest(size: int, mechanism: int = int(ck.CKM_SHA256)) -> Any:
    return lambda raw: recipes.digest_single(raw, 1, mechanism, bytes(size))


@pytest.mark.parametrize(("now", "outcome"), [(256, "fail"), (20, "xfail")])
def test_a_full_block_of_raw_rsa_says_nothing_about_a_short_one(now: int, outcome: str) -> None:
    """A short block gets zeros before it (section 6.1.12), which the module may have to do."""
    module = Module()
    raw = _raw(module)

    def sign(size: int) -> Any:
        return lambda raw: recipes.sign_single(raw, 1, 5, int(ck.CKM_RSA_X_509), bytes(size))

    assert _ends(raw, sign(256), int(ck.CKR_DEVICE_ERROR)) == "pass"
    module.fails, module.code = "C_Sign", int(ck.CKR_DEVICE_ERROR)
    assert _ends(raw, sign(now), module.code) == outcome


@pytest.mark.parametrize("code", _NO_REASON, ids=hex)
@pytest.mark.parametrize(
    ("worked", "now", "outcome"),
    [
        (100, 100, "fail"),
        (100, 1, "fail"),
        (100, 101, "xfail"),  # perhaps a limit
        (100, 0, "xfail"),  # some modules do not take empty data
        (0, 0, "fail"),
        (0, 1, "xfail"),
    ],
)
def test_no_more_data_than_before(worked: int, now: int, outcome: str, code: int) -> None:
    module = Module()
    raw = _raw(module)
    assert _ends(raw, _digest(worked), code) == "pass"
    module.fails, module.code = "C_Digest", code
    assert _ends(raw, _digest(now), code) == outcome
    if outcome == "fail":
        assert rv.DID_AS_MUCH in C.get_records()[-1].summary


@pytest.mark.parametrize(
    "code",
    [
        VENDOR,
        ck.CKR_DEVICE_MEMORY,
        ck.CKR_HOST_MEMORY,
        ck.CKR_DATA_LEN_RANGE,
        ck.CKR_SESSION_COUNT,
    ],
)
def test_a_code_that_may_mean_a_limit(code: int) -> None:
    module = Module()
    raw = _raw(module)
    assert _ends(raw, _digest(9), int(code)) == "pass"
    module.fails, module.code = "C_Digest", int(code)
    assert _ends(raw, _digest(9), int(code)) == "xfail"


def test_the_first_error_and_another_mechanism_contradict_nothing() -> None:
    module = Module("C_Digest", _NO_REASON[0])
    raw = _raw(module)
    assert _ends(raw, _digest(9), module.code) == "xfail"
    module.fails = ""
    assert _ends(raw, _digest(9), module.code) == "pass"
    module.fails = "C_Digest"
    assert _ends(raw, _digest(9, int(ck.CKM_SHA_1)), module.code) == "xfail"


def _start(raw: Any, name: str, key: int, mechanism: int = int(ck.CKM_AES_ECB)) -> None:
    mech = recipes.mech_simple(mechanism)
    args: tuple[Any, ...] = () if name == "C_DigestInit" else (key,)
    if name == "C_VerifySignatureInit":
        args += ((ck.CK_BYTE * 8)(), 8)
    assert getattr(raw, name)(1, mech.byref(), *args) == ck.CKR_OK


def _args(name: str, size: int) -> tuple[Any, ...]:
    """Arguments with ``size`` bytes of data, and a buffer for each output."""
    does, uses = operations.DOES[name], operations._USES.get(name)
    args: list[Any] = [1, *[None] * 9]
    for place in does.lengths:
        args[place] = size // len(does.lengths)
        args[place - 1] = (ck.CK_BYTE * args[place])()
    if uses is not None and uses.sealed is not None and not uses.makes:
        if args[uses.sealed] is None:
            args[uses.sealed : uses.sealed + 2] = (ck.CK_BYTE * 8)(), 8
    if does.output is not None:
        args[does.output] = _BUFFER
    return tuple(args)


def _work(raw: Any, name: str, size: int, key: int = 5) -> str:
    """Start the operations of ``name`` and send it. The outcome after an error."""
    for start in operations.DOES[name].starts:
        _start(raw, start, key)
    try:
        rv.expect_rv(getattr(raw, name)(*_args(name, size)), ck.CKR_OK, operation=name)
    except CkrAssertionError as exc:
        return "fail" if exc.contradicts else "xfail"
    return "pass"


@pytest.mark.parametrize("name", sorted(operations.DOES.keys() - operations.WHOLE_CALLS.keys()))
def test_every_call_that_does_an_operation(name: str) -> None:
    module = Module()
    raw = _raw(module)
    assert _work(raw, name, 40) == "pass"
    module.fails, module.code = name, _NO_REASON[0]
    uses = operations._USES.get(name)
    checks = uses is not None and not uses.makes
    if name in operations._NOT_JUDGED:  # nobody can tell whether the data are right
        assert _work(raw, name, 40) == "xfail"
        return
    # Of the calls that check data, only the very same one is known to be right.
    assert _work(raw, name, 40 if checks else 20) == "fail"
    if checks:
        assert _work(raw, name, 20) == ("xfail" if operations.DOES[name].lengths else "fail")
    if operations.DOES[name].lengths:
        assert _work(raw, name, 80) == "xfail"


def test_every_function_of_an_operation_is_known() -> None:
    """Those without a comparison are named here, with the reason."""
    parts = ("Digest", "Encrypt", "Decrypt", "Sign", "Verify")
    names = {
        name
        for name in metadata_std.FUNCTION_SIGNATURES
        if any(part in name for part in parts) and not name.endswith("Init")
    }
    of_a_key = {"C_DigestKey", "C_DigestXofKeyValue"}  # its size is not known
    of_any_length = {"C_DigestXofExtract", "C_DigestXofFinal"}  # the caller chooses the output
    in_one_call = {name for name in names if name.endswith("Atomic")}  # of the draft, no start
    assert names - operations.DOES.keys() == of_a_key | of_any_length | in_one_call


_WHOLE = sorted(operations.WHOLE_CALLS)
_AES_KEY = {ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: ck.CKK_AES, ck.CKA_VALUE_LEN: 32}


def _send_whole(
    raw: Any,
    name: str,
    *,
    key: int = 5,
    mechanism: int = int(ck.CKM_ML_KEM),
    data: bytes = b"sealed",
    **changed: Any,
) -> None:
    attrs = _AES_KEY | {getattr(ck, attr): value for attr, value in changed.items()}
    if name == "C_EncapsulateKey":
        recipes.encapsulate_key(raw, 1, key, mechanism, attrs)
    elif name == "C_DecapsulateKey":
        recipes.decapsulate_key(raw, 1, key, mechanism, data, attrs)
    elif name == "C_UnwrapKey":
        recipes.unwrap_key(raw, 1, key, data, mechanism, attrs)
    else:
        given = mech_bytes(mechanism, data)
        recipes.derive_key(raw, 1, key, mechanism, attrs, mech_param=given)


def _whole_module(fails: str = "", code: int = 0) -> tuple[Module, Any]:
    module = Module(fails, code)
    return module, _raw(module)


@pytest.mark.parametrize("code", _NO_REASON, ids=hex)
@pytest.mark.parametrize("name", _WHOLE)
def test_a_whole_operation_that_worked_with_another_label(name: str, code: int) -> None:
    module, raw = _whole_module(name, code)
    assert _ends(raw, lambda r: _send_whole(r, name, CKA_LABEL=b"a"), code) == "xfail", "the first"
    module.fails = ""
    assert _ends(raw, lambda r: _send_whole(r, name, CKA_LABEL=b"b"), code) == "pass"
    module.fails = name
    assert _ends(raw, lambda r: _send_whole(r, name, CKA_LABEL=b"c"), code) == "fail"
    record = C.get_records()[-1]
    assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")


@pytest.mark.parametrize("name", _WHOLE)
@pytest.mark.parametrize(
    "other",
    [
        {"key": 6},
        {"mechanism": int(ck.CKM_AES_ECB)},
        {"CKA_KEY_TYPE": ck.CKK_DES3},
        {"CKA_VALUE_LEN": 64},  # perhaps a limit, which can have a lower end too
        {"CKA_VALUE_LEN": 16},
        {"CKA_SENSITIVE": False},  # perhaps a policy of the token
        {"CKA_EXTRACTABLE": True},
        {"CKA_TOKEN": True},
        {"CKA_PRIVATE": False},
        {"CKA_DECRYPT": True},
    ],
    ids=lambda other: "-".join(map(str, *other.items())),
)
def test_another_whole_operation_contradicts_nothing(name: str, other: dict[str, Any]) -> None:
    module, raw = _whole_module()
    known_state.key_facts[6] = (*_AES[:2], 16, None)
    assert _ends(raw, lambda r: _send_whole(r, name), _NO_REASON[0]) == "pass"
    module.fails, module.code = name, _NO_REASON[0]
    assert _ends(raw, lambda r: _send_whole(r, name, **other), module.code) == "xfail"


@pytest.mark.parametrize("name", _WHOLE)
def test_a_whole_operation_with_a_code_about_the_template(name: str) -> None:
    code = int(ck.CKR_TEMPLATE_INCONSISTENT)
    module, raw = _whole_module()
    assert _ends(raw, lambda r: _send_whole(r, name), code) == "pass"
    module.fails, module.code = name, code
    assert _ends(raw, lambda r: _send_whole(r, name, CKA_TOKEN=True), code) == "xfail"


@pytest.mark.parametrize("name", ["C_DecapsulateKey", "C_UnwrapKey", "C_DeriveKey"])
def test_other_data_may_be_wrong(name: str) -> None:
    """A changed ciphertext, or a point that is not on the curve, has to be refused."""
    module, raw = _whole_module()
    assert _ends(raw, lambda r: _send_whole(r, name), _NO_REASON[0]) == "pass"
    module.fails, module.code = name, _NO_REASON[0]
    assert _ends(raw, lambda r: _send_whole(r, name, data=b"broken one"), module.code) == "xfail"


def test_a_length_of_a_ciphertext_does_not_prove_an_encapsulation() -> None:
    class OnlyLengths(Module):
        def __getattribute__(self, name: str) -> Any:
            if name != "C_EncapsulateKey":
                return super().__getattribute__(name)

            def call(*args: Any) -> int:
                args[6]._obj.value = 8
                return _NO_REASON[0] if args[5] else 0

            return call

    raw = _raw(OnlyLengths())
    for _ in range(2):
        ends = _ends(raw, lambda r: _send_whole(r, "C_EncapsulateKey"), _NO_REASON[0])
        assert ends == "xfail"


@pytest.mark.parametrize("unknown", ["kind", "login", "list"])
@pytest.mark.parametrize("name", _WHOLE)
def test_a_key_that_may_have_to_be_refused(name: str, unknown: str) -> None:
    module, raw = _whole_module()
    if unknown == "kind":
        known_state.key_facts.pop(5)
    else:
        uses = {int(ck.CKA_ALWAYS_AUTHENTICATE)} if unknown == "login" else set()
        listed = frozenset({int(ck.CKM_SHA_1)}) if unknown == "list" else None
        known_state.key_rules[5] = known_state.KeyRules(frozenset(uses), listed, None)
    assert _ends(raw, lambda r: _send_whole(r, name), _NO_REASON[0]) == "pass"
    module.fails, module.code = name, _NO_REASON[0]
    changed = {"CKA_LABEL": b"other"}
    assert _ends(raw, lambda r: _send_whole(r, name, **changed), module.code) == "xfail"


def test_the_parts_of_an_operation_are_added() -> None:
    """A limit for one operation is reached by any part."""
    module = Module()
    raw = _raw(module)
    _start(raw, "C_SignInit", 5)
    for _ in range(3):
        assert raw.C_SignUpdate(1, None, 10) == ck.CKR_OK
    assert raw.C_SignFinal(1, _BUFFER, None) == ck.CKR_OK
    for parts, outcome in ((2, "fail"), (3, "xfail")):  # so many worked, and now one more
        module.fails = ""
        _start(raw, "C_SignInit", 5)
        for _ in range(parts):
            raw.C_SignUpdate(1, None, 10)
        module.fails, module.code = "C_SignUpdate", _NO_REASON[0]
        with pytest.raises(CkrAssertionError) as caught:
            rv.expect_rv(raw.C_SignUpdate(1, None, 10), ck.CKR_OK)
        assert ("fail" if caught.value.contradicts else "xfail") == outcome


def test_a_call_for_the_length_is_no_operation() -> None:
    """It proves nothing about the operation, and does not end it."""
    module = Module()
    raw = _raw(module)
    _start(raw, "C_SignInit", 5)
    assert raw.C_Sign(1, None, 9, None, None) == ck.CKR_OK
    module.fails, module.code = "C_Sign", _NO_REASON[0]
    with pytest.raises(CkrAssertionError) as caught:
        rv.expect_rv(raw.C_Sign(1, None, 9, _BUFFER, None), ck.CKR_OK)
    assert not caught.value.contradicts


@pytest.mark.parametrize("facts", [None, (*_AES[:2], 16, None)])
def test_another_kind_of_key_contradicts_nothing(facts: Any) -> None:
    module = Module()
    raw = _raw(module)
    if facts is None:
        known_state.key_facts.pop(6)
    else:
        known_state.key_facts[6] = facts
    assert _work(raw, "C_Encrypt", 40) == "pass"
    module.fails, module.code = "C_Encrypt", _NO_REASON[0]
    assert _work(raw, "C_Encrypt", 40, key=6) == "xfail"
    assert _work(raw, "C_Encrypt", 40) == "fail"


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("C_CloseSession", (1,)),
        ("C_SessionCancel", (1, ck.CKF_SIGN)),
        ("C_SessionCancel", (1, ck.CKF_SIGN | ck.CKF_DIGEST)),
        ("C_CloseAllSessions", (0,)),
    ],
)
def test_an_operation_that_is_over(name: str, args: tuple[int, ...]) -> None:
    module = Module()
    raw = _raw(module)
    _start(raw, "C_SignInit", 5)
    getattr(raw, name)(*args)
    raw.C_Sign(1, None, 9, _BUFFER, None)
    assert not rv.most_data


@pytest.mark.parametrize(
    ("name", "args"),
    [
        (
            "C_SessionCancel",
            (1, 0),
        ),
        ("C_SessionCancel", (1, ck.CKF_ENCRYPT | ck.CKF_MESSAGE_SIGN)),
        ("C_CloseAllSessions", (8,)),
        ("C_CloseSession", (2,)),
    ],
)
def test_an_operation_that_goes_on(name: str, args: tuple[int, ...]) -> None:
    """Session 1 is on slot 7, and session 2 on slot 8 (v3.2, sections 5.6.3 and 5.6.5).

    "If no flags are set, the session state will not be modified."
    """
    module = Module()
    raw = _raw(module)
    known_state.session_opened(1, 7, True)
    known_state.session_opened(2, 8, True)
    _start(raw, "C_SignInit", 5)
    getattr(raw, name)(*args)
    raw.C_Sign(1, None, 9, _BUFFER, None)
    assert [size for size, _ in rv.most_data.values()] == [9]
    assert known_state.key_facts.get(5) == _AES, "the key of the other slot is still there"


@pytest.mark.parametrize("asks_first", [False, True])
def test_a_question_for_the_length_of_a_signature_is_no_data(asks_first: bool) -> None:
    """The last part of a message has room for the length, and the others have none."""
    module = Module()
    raw = _raw(module)
    length = ctypes.byref(ck.CK_ULONG(64))
    _start(raw, "C_MessageSignInit", 5, int(ck.CKM_SHA256_HMAC))
    raw.C_SignMessageBegin(1, None, 0)
    raw.C_SignMessageNext(1, None, 0, _BUFFER, 3, None, None)
    if asks_first:
        raw.C_SignMessageNext(1, None, 0, _BUFFER, 5, None, length)
    raw.C_SignMessageNext(1, None, 0, _BUFFER, 5, _BUFFER, length)
    assert max(size for size, _ in rv.most_data.values()) == 8


def test_a_code_that_the_test_reads_itself() -> None:
    """No exception is raised, but the record is about the last call."""
    module = Module()
    raw = _raw(module)
    assert _work(raw, "C_Encrypt", 40) == "pass"
    module.fails, module.code = "C_Encrypt", _NO_REASON[0]
    for reason, operation, outcome in (
        ("not_operational", "C_Encrypt", "fail"),
        ("not_operational", "C_Decrypt", "xfail"),
        ("nonspec_reject", "C_Encrypt", "xfail"),  # the request had to be refused
    ):
        _start(raw, "C_EncryptInit", 5)
        code = int(raw.C_Encrypt(*_args("C_Encrypt", 40)))
        C.clear()
        C.record_as(reason, label="it", operation=operation, actual=code)
        assert C.get_records()[-1].outcome == outcome


def test_no_call_is_added() -> None:
    module = Module()
    raw = _raw(module)
    for _ in range(3):
        _digest(9)(raw)
    assert module.sent == ["C_DigestInit", "C_Digest", "C_Digest"] * 3


_HEAD = f"""
import sys
sys.path.insert(0, {str(Path(__file__).parents[1])!r})
import pytest
from pkcs11_check.raw import recipes, types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.conftest import xfail_if_known_ckr
from tests.test_errors_after_success import Module, _raw

def digest(size, code=0):
    module = Module("C_Digest", code)
    try: recipes.digest_single(_raw(module), 1, ck.CKM_SHA256, bytes(size))
    except CkrAssertionError as exc: xfail_if_known_ckr(exc, (code,), "SHA256")
"""
_FILES = {
    "test_a.py": """
        def test_small(): digest(5)
        def test_large(): digest(100)
        def test_last(): digest(7)
        """,
    "test_b.py": """
        def test_same(): digest(100, 0x30)
        def test_more(): digest(101, 0x30)
        def test_vendor(): digest(5, 0x80000010)
        def test_memory(): digest(5, 0x31)
        """,
    "test_c.py": "def test_later(): digest(1000)",
}
_ENDS = {
    "test_a.py::test_small": "passed",
    "test_a.py::test_large": "passed",
    "test_a.py::test_last": "passed",
    "test_b.py::test_same": "failed",
    "test_b.py::test_more": "xfailed",
    "test_b.py::test_vendor": "xfailed",
    "test_b.py::test_memory": "xfailed",
    "test_c.py::test_later": "passed",
}


@pytest.fixture(name="units")
def _units(tmp_path: Path) -> list[str]:
    for name, body in _FILES.items():
        (tmp_path / name).write_text(_HEAD + textwrap.dedent(body), encoding="utf-8")
    return [str(tmp_path / name) for name in _FILES]


def _check(out: Path) -> None:
    results = _load(out / "results.json")
    assert _verdicts(results, out / "report.jsonl") == _ENDS
    assert results["summary"]["failed"] == 1
    text = (out / "report.jsonl").read_text(encoding="utf-8")
    assert f"{rv.DID_AS_MUCH}, in " in text and "test_a.py::test_large" in text


@pytest.mark.parametrize("workers", [0, 2])
def test_another_file_had_as_much(tmp_path: Path, units: list[str], workers: int) -> None:
    out = tmp_path / "out"
    code, shown = _run(out, units, workers)
    assert code == 1 and "test_b.py::test_same" in shown
    _check(out)
    notes = map(json.loads, (out / "report.jsonl").read_text(encoding="utf-8").splitlines())
    lines = [note for note in notes if rv.MOST_DATA in note]
    # The first test that did more than those before, so that the tests of a file have an order.
    first = {(note["nodeid"].rpartition("::")[2], note["size"]) for note in lines}
    assert first == {("test_small", 5), ("test_large", 100), ("test_later", 1000)}
    assert all(note["place"] for note in lines)


def test_another_shard_had_as_much(tmp_path: Path, units: list[str]) -> None:
    outs = [tmp_path / "one", tmp_path / "two"]
    _run(outs[0], units[:1])
    _run(outs[1], units[1:])
    merge_shard_dirs(outs, tmp_path / "merged")
    _check(tmp_path / "merged")


@pytest.mark.parametrize(
    ("declared", "outcome"),
    [
        (None, "xfail"),  # nobody has said it, and the arguments do not show it
        ({"operation": "C_Verify", "expect_success": True}, "fail"),
        ({"operation": "C_Verify"}, "xfail"),
    ],
)
@pytest.mark.parametrize("raises", [True, False])
def test_a_vector_with_wrong_data(raises: bool, declared: Any, outcome: str) -> None:
    """The end of the run must not blame it either, so nothing is noted for it."""
    module = Module()
    raw = _raw(module)
    assert _work(raw, "C_Verify", 40) == "pass"
    module.fails, module.code = "C_Verify", _NO_REASON[0]
    C.clear()
    if declared:
        C.set_mechanism("CKM_X", **declared)
    _start(raw, "C_VerifyInit", 5)
    code = int(raw.C_Verify(*_args("C_Verify", 39)))
    if raises:
        try:
            rv.expect_rv(code, ck.CKR_OK)
        except CkrAssertionError:
            C.record_as("not_operational", label="it")
    else:
        C.record_as("not_operational", label="it", actual=code)
    assert C.get_records()[-1].outcome == outcome


def test_a_changed_signature() -> None:
    module = Module()
    raw = _raw(module)
    assert _work(raw, "C_Verify", 40) == "pass"
    module.fails, module.code = "C_Verify", int(ck.CKR_FUNCTION_FAILED)
    C.clear()
    _start(raw, "C_VerifyInit", 5)
    with pytest.raises(CkrAssertionError) as caught:
        rv.expect_rv(raw.C_Verify(*_args("C_Verify", 40)), ck.CKR_OK, operation="C_Verify")
    with pytest.raises(pytest.xfail.Exception):
        signature_rejected_or_xfail(caught.value, "it")
    assert C.get_records()[-1].outcome == "xfail"


def test_a_key_that_asks_for_a_login_each_time() -> None:
    """Without that login the operation has to be refused."""
    module = Module()
    raw = _raw(module)
    asks = {int(ck.CKA_ALWAYS_AUTHENTICATE): True, int(ck.CKA_SIGN): True}
    for key, more in ((7, {}), (8, asks)):
        template = {ck.CKA_KEY_TYPE: ck.CKK_RSA, ck.CKA_MODULUS_BITS: 2048, **more}
        recipes._note_key("C_GenerateKeyPair", key, template)
    assert _work(raw, "C_Sign", 40, key=7) == "pass"
    module.fails, module.code = "C_Sign", _NO_REASON[0]
    assert _work(raw, "C_Sign", 40, key=8) == "xfail"
    assert _work(raw, "C_Sign", 40, key=7) == "fail"


_ONE_FILE = """
    def test_before(): digest(100)
    def test_middle(): MIDDLE
    def test_after(): digest(100, 0x30)
    def test_more(): digest(101, 0x30)
    """


@pytest.mark.parametrize("how", ["file", "each test", "crash"])
def test_one_file_in_several_processes(tmp_path: Path, how: str) -> None:
    """The verdict is the one of a run that gives the file one process."""
    middle = CRASH if how == "crash" else "pass"
    body = textwrap.dedent(_ONE_FILE).replace("MIDDLE", middle)
    path = tmp_path / "test_one.py"
    path.write_text(_HEAD + body, encoding="utf-8")
    names = ("before", "middle", "after", "more")
    units = [f"{path}::test_{name}" for name in names] if how == "each test" else [str(path)]
    out = tmp_path / "out"
    _run(out, units)
    found = _verdicts(_load(out / "results.json"), out / "report.jsonl")
    assert [found[f"test_one.py::test_{name}"] for name in names] == [
        "passed",
        "crashed" if how == "crash" else "passed",
        "failed",
        "xfailed",
    ]


def test_a_test_with_ever_more_data(monkeypatch: pytest.MonkeyPatch) -> None:
    """It fills no report. What is left out comes at the end of the process, for other files."""
    records: list[dict[str, Any]] = []
    rv.share_requests(records.append)
    raw = _raw(Module())
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "test_a.py::test_loop (call)")
    for size in range(1, 200):
        rv.note_worked(rv.Work(("C_Digest", "a start"), size))
    _digest(5)(raw)
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "test_a.py::test_last (call)")
    lines = [each for each in records if rv.MOST_DATA in each]
    assert [each["size"] for each in lines if each["size"] > 5][-1] < 199
    rv.share_most_data()
    last = [each for each in records if rv.MOST_DATA in each][len(lines) :]
    assert [(each["size"], each["nodeid"], each["place"]) for each in last] == [
        (199, "test_a.py::test_loop", None)
    ]
