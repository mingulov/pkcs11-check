"""What the module accepted is remembered for the whole run, not only for one test file."""

from __future__ import annotations

import ctypes
import datetime
import itertools
import json
import os
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.core import request_history as history
from pkcs11_check.core.provider_workers import WORKER_ENV
from pkcs11_check.raw import known_state, recipes, rv, shared_objects
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.pack import mech_bytes, mech_simple, mech_ulong
from pkcs11_check.raw.pack_mechanisms import mech_oaep, mech_pss
from pkcs11_check.testcases import _import_negotiation as negotiation
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases._well_formed import remembered_request

AES = (int(ck.CKK_AES), None, None, 256, None, True)
RSA = (int(ck.CKK_RSA), None, None, 2048, 65537, True)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


_names = itertools.count()


def _another_process(folder: Path | None, worker: str = "", *, objects: Path | None = None) -> None:
    """Forget everything that a new process does not know, and start its report log.

    Accepted objects are shared if there is a folder ``objects`` for them.
    """
    rv.ever_accepted.clear()
    known_state.forget_everything()
    known_state.session_opened(1, 0, True)
    known_state.logged_in(1, int(ck.CKU_USER))
    rv.last_call.seen = None
    negotiation.reset_import_negotiation_cache()
    shared_objects.forget_told_objects()
    shared_objects.share_objects(objects, worker)
    if folder is None:
        rv.share_requests(None)
        return
    log = folder / f"{next(_names):06}.jsonl"

    def write(record: dict[str, str]) -> None:
        with log.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record) + "\n")

    rv.share_requests(write, worker)


def _changes(folder: Path) -> list[history.Change]:
    """What the end of the run changes, if each process had a file of its own."""
    found = history._compare(
        process
        for number, log in enumerate(sorted(folder.glob("*.jsonl")))
        for process in history._processes(log, number, number)
    )
    return [change for of_log in found.values() for change in of_log.values()]


def _in_the_run(folder: Path, judge: Callable[[], bool]) -> history.Change | bool:
    """What ``judge`` says here, or the change that the end of the run makes to it."""
    name = f"test_x.py::test_{next(_names)}"
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("PYTEST_CURRENT_TEST", f"{name} (call)")
        if judge():
            return True
    changes = _changes(folder)
    return next((each for each in changes if each.nodeid == name and each.fails), False)


def _contradicts(folder: Path, exc: Any) -> history.Change | bool:
    return _in_the_run(folder, lambda: exc.contradicts)


def _accepted_before(folder: Path, exc: Any) -> history.Change | bool:
    return _in_the_run(folder, lambda: exc.accepted_before)


def _raw() -> RawPKCS11:
    raw = RawPKCS11(funclist_ptr=ctypes.addressof(table := ctypes.create_string_buffer(8192)))
    raw._table = table  # type: ignore[attr-defined]
    return raw


def _init(code: int, mechanism: Any, facts: Any = AES, function: str = "C_EncryptInit") -> Any:
    """Ask for an operation; return the error of a refusal."""
    known_state.key_facts[7] = facts
    raw = _raw()
    result = raw._invoke(
        function,
        lambda *_a: int(code),
        (1, mechanism.byref(), 7),
        int(mechanism.ck.mechanism),
        None,
        False,
    )
    try:
        rv.expect_rv(result, ck.CKR_OK)
    except rv.CkrAssertionError as exc:
        return exc
    return None


def _generate(code: int, bits: int = 256, **more: Any) -> Any:
    raw: Any = type("Module", (), {"C_GenerateKey": staticmethod(lambda *_a: int(code))})()
    attrs = {getattr(ck, name): value for name, value in more.items()}
    try:
        recipes.gen_aes_key(raw, 1, bits, attrs)
    except rv.CkrAssertionError as exc:
        return exc
    return None


@pytest.mark.parametrize(
    "code", [*sorted(rv.REFUSAL_RVS), *sorted(rv.NO_REASON_RVS), 0x80000010], ids=hex
)
def test_a_module_that_breaks_between_two_files_is_found(tmp_path: Path, code: int) -> None:
    _another_process(tmp_path)
    assert _init(ck.CKR_OK, mech_simple(ck.CKM_AES_ECB)) is None
    assert _generate(ck.CKR_OK) is None
    _another_process(tmp_path)
    assert _contradicts(tmp_path, _init(code, mech_simple(ck.CKM_AES_ECB)))
    assert _contradicts(tmp_path, _generate(code))


@pytest.mark.parametrize("code", [*sorted(rv.NO_REASON_RVS), 0x80000010], ids=hex)
def test_an_error_without_a_reason_is_compared_with_other_files(tmp_path: Path, code: int) -> None:
    """An operation with other parameters, and an import with a value that may be disliked."""
    modulus = shared_objects.ordinary_value(24)
    key = {ck.CKA_CLASS: ck.CKO_PUBLIC_KEY, ck.CKA_KEY_TYPE: ck.CKK_RSA, ck.CKA_TOKEN: False}

    def create(answer: int) -> Any:
        module = SimpleNamespace(C_CreateObject=lambda *_a: int(answer))
        try:
            recipes.create_object(module, 1, key | {ck.CKA_MODULUS: modulus})  # type: ignore[arg-type]
        except rv.CkrAssertionError as exc:
            return exc
        return None

    _another_process(tmp_path)
    assert _init(ck.CKR_OK, mech_ulong(ck.CKM_AES_MAC_GENERAL, 16)) is None
    assert create(ck.CKR_OK) is None
    _another_process(tmp_path)
    assert _accepted_before(tmp_path, _init(code, mech_ulong(ck.CKM_AES_MAC_GENERAL, 16)))
    assert _accepted_before(tmp_path, create(code))
    assert not _accepted_before(tmp_path, _init(code, mech_simple(ck.CKM_AES_ECB)))


@pytest.mark.parametrize("known", ["first", "second"])
def test_a_request_with_two_names_is_found_by_either(tmp_path: Path, known: str) -> None:
    def ask(name: str, code: int) -> None:
        with remembered_request(1, name):
            rv.expect_rv(code, ck.CKR_OK)

    _another_process(tmp_path)
    ask(known, int(ck.CKR_OK))
    _another_process(tmp_path)
    with pytest.raises(rv.CkrAssertionError) as caught, remembered_request(1, "second"):
        ask("first", int(ck.CKR_DEVICE_ERROR))
    assert _contradicts(tmp_path, caught.value)


def test_nothing_is_shared_without_a_report_log(tmp_path: Path) -> None:
    _another_process(None)
    _init(ck.CKR_OK, mech_simple(ck.CKM_AES_ECB))
    _another_process(None)
    assert not _init(ck.CKR_KEY_SIZE_RANGE, mech_simple(ck.CKM_AES_ECB)).contradicts
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "code", [ck.CKR_DEVICE_MEMORY, ck.CKR_SESSION_COUNT, ck.CKR_KEY_FUNCTION_NOT_PERMITTED]
)
def test_an_answer_about_something_else_is_no_contradiction(tmp_path: Path, code: int) -> None:
    _another_process(tmp_path)
    _init(ck.CKR_OK, mech_simple(ck.CKM_AES_ECB))
    _generate(ck.CKR_OK)
    assert not _contradicts(tmp_path, _init(code, mech_simple(ck.CKM_AES_ECB)))
    assert not _contradicts(tmp_path, _generate(code))


def _oaep(hash_mech: Any, mgf: Any) -> Any:
    return mech_oaep(ck.CKM_RSA_PKCS_OAEP, hash_mech=hash_mech, mgf=mgf)


def _pss(salt_len: int) -> Any:
    return mech_pss(
        ck.CKM_RSA_PKCS_PSS, hash_mech=ck.CKM_SHA256, mgf=ck.CKG_MGF1_SHA256, salt_len=salt_len
    )


ECB = mech_simple(ck.CKM_AES_ECB)


@pytest.mark.parametrize(
    ("accepted", "facts", "refused", "other"),
    [
        (_oaep(ck.CKM_SHA_1, ck.CKG_MGF1_SHA1), RSA, _oaep(ck.CKM_SHA256, ck.CKG_MGF1_SHA256), RSA),
        (_oaep(ck.CKM_SHA_1, ck.CKG_MGF1_SHA1), RSA, _oaep(ck.CKM_SHA_1, ck.CKG_MGF1_SHA256), RSA),
        (_pss(32), RSA, _pss(0), RSA),
        (
            mech_ulong(ck.CKM_AES_MAC_GENERAL, 16),
            AES,
            mech_ulong(ck.CKM_AES_MAC_GENERAL, 4),
            AES,
        ),
        (
            mech_simple(ck.CKM_AES_ECB),
            AES,
            mech_simple(ck.CKM_AES_ECB),
            (*AES[:3], 192, None, True),
        ),
        # A weak key, and an unusual public exponent.
        (ECB, AES, ECB, (*AES[:5], False)),
        (mech_simple(ck.CKM_RSA_PKCS), RSA, mech_simple(ck.CKM_RSA_PKCS), (*RSA[:4], 3, True)),
        # Nothing is known about the key.
        (ECB, None, ECB, None),
    ],
    ids=["oaep-hash", "oaep-mgf", "pss-salt", "mac-length", "size", "weak", "exponent", "unknown"],
)
def test_a_limit_of_the_module_is_no_contradiction(
    tmp_path: Path, accepted: Any, facts: Any, refused: Any, other: Any
) -> None:
    _another_process(tmp_path)
    assert _init(ck.CKR_OK, accepted, facts) is None
    assert not _contradicts(tmp_path, _init(ck.CKR_MECHANISM_PARAM_INVALID, refused, other))
    _another_process(tmp_path)
    assert not _contradicts(tmp_path, _init(ck.CKR_MECHANISM_PARAM_INVALID, refused, other))
    if facts is not None:
        assert _contradicts(tmp_path, _init(ck.CKR_MECHANISM_PARAM_INVALID, accepted, facts))


def test_another_iv_is_the_same_request(tmp_path: Path) -> None:
    _another_process(tmp_path)
    _init(ck.CKR_OK, mech_bytes(ck.CKM_AES_CBC, bytes(range(16))))
    assert _contradicts(
        tmp_path, _init(ck.CKR_ARGUMENTS_BAD, mech_bytes(ck.CKM_AES_CBC, b"i" * 16))
    )


def _derive(code: int, info: bytes, wrapped: bytes | None = None) -> Any:
    """Derive with the parameter data ``info``, or unwrap ``wrapped`` with it."""
    known_state.key_facts[7] = AES
    raw: Any = SimpleNamespace(C_DeriveKey=lambda *_a: int(code), C_UnwrapKey=lambda *_a: int(code))
    mech = mech_bytes(ck.CKM_AES_ECB_ENCRYPT_DATA, info)
    attrs = {ck.CKA_KEY_TYPE: ck.CKK_AES}
    try:
        if wrapped is None:
            recipes.derive_key(raw, 1, 7, mech.ck.mechanism, attrs, mech_param=mech)
        else:
            recipes.unwrap_key(raw, 1, 7, wrapped, mech.ck.mechanism, attrs, mech_param=mech)
    except rv.CkrAssertionError as exc:
        return exc
    return None


def test_derive_and_unwrap_are_compared_with_all_their_data(tmp_path: Path) -> None:
    """A module may dislike one input, such as an unknown label, and take all others."""
    _another_process(tmp_path)
    code = ck.CKR_MECHANISM_PARAM_INVALID
    assert _derive(ck.CKR_OK, b"label one") is None
    assert _derive(ck.CKR_OK, b"label one", bytes(24)) is None
    for _ in range(2):
        assert _contradicts(tmp_path, _derive(code, b"label one"))
        assert _contradicts(tmp_path, _derive(code, b"label one", bytes(24)))
        for exc in (
            _derive(code, b"label two"),
            _derive(code, b"label two", bytes(24)),
            _derive(code, b"label one", bytes(40)),
        ):
            assert not _contradicts(tmp_path, exc)
            assert _accepted_before(tmp_path, exc), (
                "without a test that judges it, it is not excused"
            )
        _another_process(tmp_path)


def test_no_address_is_part_of_a_request() -> None:
    """Otherwise no two requests with a structure would ever be equal."""
    one, two = (_oaep(ck.CKM_SHA256, ck.CKG_MGF1_SHA256) for _ in range(2))
    assert one.ck._numbers == two.ck._numbers != ()


def test_a_name_that_may_be_taken_is_no_contradiction(tmp_path: Path) -> None:
    _another_process(tmp_path)
    for name in ("CKA_LABEL", "CKA_ID"):
        assert _generate(ck.CKR_OK, **{name: b"one"}) is None
        assert not _contradicts(
            tmp_path, _generate(ck.CKR_ATTRIBUTE_VALUE_INVALID, **{name: b"one"})
        )


def test_no_key_value_is_written(tmp_path: Path) -> None:
    _another_process(tmp_path)
    value = bytes(range(16))
    raw: Any = type("Module", (), {"C_CreateObject": staticmethod(lambda *_a: 0)})()
    recipes.create_object(
        raw, 1, {ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: ck.CKK_AES, ck.CKA_VALUE: value}
    )
    (log,) = tmp_path.iterdir()
    notes = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    kinds = [note.get(rv.ACCEPTED) or note.get(rv.OBJECT_TAKEN) for note in notes]
    assert kinds and {len(kind) for kind in kinds} == {24}
    assert value.hex() not in log.read_text(encoding="utf-8")


def test_a_line_that_a_killed_process_left_half_written_is_ignored(tmp_path: Path) -> None:
    _another_process(tmp_path)
    _init(ck.CKR_OK, ECB)
    (log,) = tmp_path.iterdir()
    lines = log.read_bytes().splitlines(keepends=True)
    log.write_bytes(b"".join(lines) + lines[-1][:-10])
    _another_process(tmp_path)
    assert _contradicts(tmp_path, _init(ck.CKR_KEY_SIZE_RANGE, ECB))


def test_no_helper_can_excuse_a_contradiction(tmp_path: Path) -> None:
    """Whichever helper records "advertised but not operational", it says what happened."""
    _another_process(tmp_path)
    _generate(ck.CKR_OK)
    for refused, outcome in ((256, "fail"), (128, "xfail")):
        C.clear()
        try:
            raise _generate(ck.CKR_TEMPLATE_INCONSISTENT, refused)
        except rv.CkrAssertionError as exc:
            record = C.record_as(
                "not_operational", label="AES keygen", operation="C_GenerateKey", actual=exc.rv
            )
        assert record.outcome == outcome
    # Outside the handling of the refusal, and for another code, nothing changes.
    record = C.record_as("not_operational", label="x", operation="C_GenerateKey", actual=1)
    assert record.outcome == "xfail"


@pytest.mark.parametrize("code", [ck.CKR_SESSION_READ_ONLY, ck.CKR_TOKEN_WRITE_PROTECTED])
@pytest.mark.parametrize("learned", [False, True], ids=["first", "learned-token-form"])
def test_no_token_objects_here_keeps_the_refusal_of_the_session_object(
    monkeypatch: pytest.MonkeyPatch, code: int, learned: bool
) -> None:
    """The form as a token object is our idea, so its refusal says nothing to the caller."""
    read_only = [not learned]

    def create(_raw: Any, _sh: int, attrs: dict[Any, Any]) -> int:
        rv.last_call.seen = None
        if not attrs.get(ck.CKA_TOKEN):
            return rv.expect_rv(int(ck.CKR_TEMPLATE_INCONSISTENT), ck.CKR_OK)
        return rv.expect_rv(int(code), ck.CKR_OK) if read_only[0] else 5

    monkeypatch.setattr(recipes, "create_object", create)
    session: Any = type("Session", (), {"raw": object(), "sh": 1, "refused_imports": {}})()
    key = {
        ck.CKA_CLASS: ck.CKO_SECRET_KEY,
        ck.CKA_KEY_TYPE: ck.CKK_AES,
        ck.CKA_VALUE: bytes(range(16)),
    }
    if learned:
        assert negotiation.create_object_negotiated(session, key) == 5
        read_only[0] = True
    with pytest.raises(negotiation.RefusedImportError) as caught:
        negotiation.create_object_negotiated(session, key)
    assert caught.value.rv == ck.CKR_TEMPLATE_INCONSISTENT
    asked_for = {**key, ck.CKA_TOKEN: True}
    with pytest.raises(rv.CkrAssertionError) as caught_other:
        negotiation.create_object_negotiated(session, asked_for)
    assert caught_other.value.rv == code


def test_a_run_with_a_module_writes_to_its_report_log(tmp_path: Path) -> None:
    (tmp_path / "test_nothing.py").write_text(
        "from pkcs11_check.raw import rv\n"
        "def test_x(): rv.note_request(rv.ACCEPTED, ('a kind',))\n",
        encoding="utf-8",
    )
    for extra, shared in ((["--p11-module=none.so"], True), ([], False)):
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "--report-log=log.jsonl", *extra, "."],
            cwd=tmp_path,
            env={**os.environ, WORKER_ENV: "a"},
            capture_output=True,
            encoding="utf-8",
            timeout=240,
        )
        records = map(json.loads, (tmp_path / "log.jsonl").read_text(encoding="utf-8").splitlines())
        notes = [each for each in records if each["$report_type"] == rv.REQUEST_REPORT]
        assert [(each["nodeid"], each["worker"]) for each in notes] == (
            [("test_nothing.py::test_x", "a")] if shared else []
        ), done.stdout + done.stderr


def _wrap(code: int, target: Any) -> Any:
    """Ask for a key to be wrapped; return the error of a refusal."""
    known_state.key_facts.update({7: AES, 8: target})
    kw = mech_simple(ck.CKM_AES_KEY_WRAP)
    args = (1, kw.byref(), 7, 8, (ctypes.c_ubyte * 40)(), None)
    result = _raw()._invoke("C_WrapKey", lambda *_a: int(code), args, int(kw.ck.mechanism), None, 0)
    try:
        rv.expect_rv(result, ck.CKR_OK)
    except rv.CkrAssertionError as exc:
        return exc
    return None


def test_wrapping_that_stops_between_two_files_is_found(tmp_path: Path) -> None:
    aes128 = (*AES[:3], 128, *AES[4:])
    _another_process(tmp_path)
    assert _wrap(ck.CKR_OK, aes128) is None
    _another_process(tmp_path)
    assert _contradicts(tmp_path, _wrap(ck.CKR_TEMPLATE_INCONSISTENT, aes128))
    assert not _contradicts(tmp_path, _wrap(ck.CKR_TEMPLATE_INCONSISTENT, AES))
    assert not _contradicts(tmp_path, _wrap(ck.CKR_TEMPLATE_INCONSISTENT, None))


def test_a_token_of_another_worker_is_named(tmp_path: Path) -> None:
    for here, there in (("token-1", "token-1"), ("token-1", "token-2")):
        folder = tmp_path / there
        folder.mkdir()
        _another_process(folder, there)
        _init(ck.CKR_OK, ECB)
        _another_process(folder, here)
        change = _contradicts(folder, _init(ck.CKR_KEY_SIZE_RANGE, ECB))
        assert isinstance(change, history.Change)
        assert ("on the token of worker token-2" in change.text) is (here != there)


def _derive_from(code: int, base: Any) -> Any:
    mechanism = int(ck.CKM_SHA256_KEY_DERIVATION)
    raw: Any = SimpleNamespace(
        C_DeriveKey=lambda *args: _raw()._invoke(
            "C_DeriveKey", lambda *_a: int(code), args, mechanism, None, False
        )
    )
    known_state.key_facts.pop(7, None)
    if base is not None:
        known_state.key_facts[7] = base
    attrs = {ck.CKA_KEY_TYPE: ck.CKK_AES, ck.CKA_VALUE_LEN: 16}
    try:
        recipes.derive_key(raw, 1, 7, ck.CKM_SHA256_KEY_DERIVATION, attrs)
    except rv.CkrAssertionError as exc:
        return exc
    return None


def test_two_unknown_base_keys_are_not_the_same() -> None:
    _another_process(None)
    assert _derive_from(ck.CKR_OK, None) is None
    assert not _derive_from(ck.CKR_KEY_SIZE_RANGE, None).contradicts
    assert _derive_from(ck.CKR_OK, AES) is None
    assert _derive_from(ck.CKR_KEY_SIZE_RANGE, AES).contradicts


def _unwrap_blob(code: int, blob: bytes, **more: Any) -> Any:
    raw: Any = SimpleNamespace(C_UnwrapKey=lambda *_a: int(code))
    known_state.key_facts[7] = RSA
    attrs = {ck.CKA_KEY_TYPE: ck.CKK_AES, **{getattr(ck, name): v for name, v in more.items()}}
    try:
        recipes.unwrap_key(raw, 1, 7, blob, ck.CKM_RSA_PKCS, attrs)
    except rv.CkrAssertionError as exc:
        return exc
    return None


def test_a_wrapped_key_of_unknown_size_may_be_another_size() -> None:
    _another_process(None)
    assert _unwrap_blob(ck.CKR_OK, b"\x01" * 256) is None
    assert not _unwrap_blob(ck.CKR_KEY_SIZE_RANGE, b"\x02" * 256).contradicts
    assert _unwrap_blob(ck.CKR_KEY_SIZE_RANGE, b"\x01" * 256).contradicts
    assert _unwrap_blob(ck.CKR_OK, b"\x01" * 256, CKA_VALUE_LEN=16) is None
    assert _unwrap_blob(ck.CKR_KEY_SIZE_RANGE, b"\x02" * 256, CKA_VALUE_LEN=16).contradicts


def _call(name: str, *args: Any) -> None:
    _raw()._invoke(name, lambda *_a: int(ck.CKR_OK), args, None, None, False)


@pytest.mark.parametrize("ending", ["C_CloseSession", "C_CloseAllSessions", "C_Finalize"])
def test_a_reused_handle_tells_nothing_about_the_new_key(ending: str) -> None:
    _another_process(None)
    handle = ck.CK_OBJECT_HANDLE(9)
    _call("C_CreateObject", 5, None, 0, ctypes.byref(handle))
    known_state.key_facts[9] = AES
    _call("C_CloseSession", 6)
    assert known_state.key_facts[9] == AES
    _call(ending, {"C_CloseSession": 5}.get(ending))
    assert 9 not in known_state.key_facts
    known_state.key_facts[9] = AES
    _call("C_CreateObject", 5, None, 0, ctypes.byref(handle))
    assert 9 not in known_state.key_facts


def test_the_places_of_new_handles_are_those_of_the_standard() -> None:
    from pkcs11_check.raw import key_arguments, metadata_std

    found = {
        name: tuple(i for i, each in enumerate(args) if each == "CK_OBJECT_HANDLE_PTR")
        for name, args in metadata_std.FUNCTION_SIGNATURES.items()
        if "CK_OBJECT_HANDLE_PTR" in args and not name.startswith("C_FindObjects")
    }
    assert found == key_arguments.NEW_HANDLE_ARGS


def test_threads_write_whole_lines(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    _another_process(tmp_path)
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda number: rv.note_request(rv.ACCEPTED, ("kind", number)), range(400)))
    (log,) = tmp_path.iterdir()
    assert (
        len({json.loads(line)["accepted"] for line in log.read_text(encoding="utf-8").splitlines()})
        == 400
    )


class _Importer:
    """Takes objects until it is broken. ``holds`` tells whether a search finds any."""

    def __init__(self, *, broken: bool = False, most: int = 64, holds: bool = False) -> None:
        self.broken, self.most, self.sent, self.holds = broken, most, 0, holds
        self.left = 0

    def C_CreateObject(self, _sh: int, attrs: Any, count: int, out: Any) -> int:  # noqa: N802
        self.sent += 1
        sizes = [attrs[i].ulValueLen for i in range(count) if attrs[i].type == ck.CKA_VALUE]
        size = max(sizes, default=0)
        if self.broken or size > self.most:
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        out._obj.value = self.sent
        return int(ck.CKR_OK)

    def C_FindObjectsInit(self, _sh: int, _attrs: Any, _count: int) -> int:  # noqa: N802
        self.left = int(self.holds)
        return int(ck.CKR_OK)

    def C_FindObjects(self, _sh: int, handles: Any, _room: int, out: Any) -> int:  # noqa: N802
        handles[0], out._obj.value, self.left = 1, self.left, 0
        return int(ck.CKR_OK)

    def C_FindObjectsFinal(self, _sh: int) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_DestroyObject(self, _sh: int, _handle: int) -> int:  # noqa: N802
        return int(ck.CKR_OK)


def _negotiated(value: bytes, **more: Any) -> dict[Any, Any]:
    return {
        ck.CKA_CLASS: ck.CKO_SECRET_KEY,
        ck.CKA_KEY_TYPE: ck.CKK_AES,
        ck.CKA_TOKEN: False,
        ck.CKA_VALUE: value,
        **{getattr(ck, name): given for name, given in more.items()},
    }


def _import(raw: _Importer, value: bytes, **more: Any) -> int:
    session = SimpleNamespace(raw=raw, sh=1)
    return negotiation.create_object_negotiated(session, _negotiated(value, **more))


def _refused_import(folder: Path, module: _Importer, value: bytes, **more: Any) -> Any:
    """Whether a refused import is a failure, once the whole run is known."""

    def judge() -> bool:
        with pytest.raises(negotiation.RefusedImportError) as caught:
            _import(module, value, **more)
        return not is_clean_refusal(caught.value)

    return _in_the_run(folder, judge)


ORDINARY = bytes(range(16))


class _NotThisOne(_Importer):
    """Takes every key but one."""

    def __init__(self, value: bytes, *, holds: bool = False) -> None:
        super().__init__(holds=holds)
        self.value = value

    def C_CreateObject(self, sh: int, attrs: Any, count: int, out: Any) -> int:  # noqa: N802
        sent = {each.type: each for each in attrs[:count]}[int(ck.CKA_VALUE)]
        if ctypes.string_at(sent.pValue, sent.ulValueLen) == self.value:
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        return super().C_CreateObject(sh, attrs, count, out)


def test_imports_that_stop_between_two_files_are_found(tmp_path: Path) -> None:
    _another_process(tmp_path)
    _import(_Importer(), ORDINARY)
    _another_process(tmp_path)
    broken = _Importer(broken=True)
    other_key = bytes(range(1, 17))
    assert _refused_import(tmp_path, broken, other_key)
    # Every later test is about the same refusal, also when it is not sent any more.
    assert _refused_import(tmp_path, broken, other_key)
    assert not _refused_import(tmp_path, broken, bytes(range(32)))


def test_a_remembered_refusal_rests_on_the_same_facts(tmp_path: Path) -> None:
    _another_process(tmp_path)
    _import(_Importer(), ORDINARY)
    _another_process(tmp_path)
    module = _Importer(broken=True)
    session = SimpleNamespace(raw=module, sh=1, reopen=print, refused_imports={})
    attrs = {ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: ck.CKK_AES, ck.CKA_TOKEN: False}
    sent = []

    def judge() -> bool:
        with pytest.raises(negotiation.RefusedImportError) as caught:
            negotiation.create_object_negotiated(session, {**attrs, ck.CKA_VALUE: ORDINARY})
        sent.append(caught.value.remembered)
        return not is_clean_refusal(caught.value)

    assert all(_in_the_run(tmp_path, judge) for _ in range(4))
    assert True in sent


def test_a_module_that_refuses_only_some_imports_is_not_blamed(tmp_path: Path) -> None:
    _another_process(tmp_path)
    _import(_Importer(most=16), ORDINARY)
    _another_process(tmp_path)
    assert not _refused_import(tmp_path, _Importer(most=16), bytes(range(32)))


def test_a_refused_value_is_no_contradiction(tmp_path: Path) -> None:
    """A weak key may be refused although an ordinary one of its size was taken."""
    _another_process(tmp_path)
    _import(_Importer(), ORDINARY)
    _another_process(tmp_path)
    assert not _refused_import(tmp_path, _NotThisOne(bytes(16)), bytes(16))
    # A new ordinary key is refused as well, so the value is not the reason.
    _another_process(tmp_path)
    assert _refused_import(tmp_path, _Importer(broken=True), bytes(16))
    # The very same key was taken before, so its value is no reason, unless it is in use.
    _another_process(tmp_path)
    _import(_Importer(), bytes(16))
    for holds in (False, True):
        _another_process(tmp_path)
        found = _refused_import(tmp_path, _NotThisOne(bytes(16), holds=holds), bytes(16))
        assert bool(found) is not holds


def test_a_refused_random_key_is_compared_by_its_kind(tmp_path: Path) -> None:
    """Its value is new in every run, so the very same object never comes again."""
    _another_process(tmp_path)
    recipes.import_secret_key(_Importer(), 1, ck.CKK_AES, os.urandom(32))  # type: ignore[arg-type]
    _another_process(tmp_path)

    def judge() -> bool:
        with pytest.raises(rv.CkrAssertionError) as caught:
            module: Any = _Importer(broken=True)
            recipes.import_secret_key(module, 1, ck.CKK_AES, os.urandom(32))
        return not is_clean_refusal(caught.value)

    assert _in_the_run(tmp_path, judge)
    # A weak key may be refused for its value: that stays excused, and the result says that
    # the token took a similar object.
    _another_process(tmp_path)
    recipes.create_object(_Importer(), 1, _negotiated(os.urandom(16)))  # type: ignore[arg-type]
    _another_process(tmp_path)
    assert not _refused_import(tmp_path, _NotThisOne(bytes(16)), bytes(16))
    assert _last_change(tmp_path).text.startswith("the token took a similar object")


def _last_change(folder: Path) -> history.Change:
    return _changes(folder)[-1]


@pytest.mark.parametrize("key_class", [ck.CKO_DATA, ck.CKO_PUBLIC_KEY, ck.CKO_CERTIFICATE])
def test_a_public_object_is_compared_with_its_value(tmp_path: Path, key_class: Any) -> None:
    """The result only mentions a similar object: the module may dislike this one."""
    one, other = b"a" * 9 + bytes(range(40)), b"b" * 9 + bytes(range(40))
    _another_process(tmp_path)
    _import(_Importer(), one, CKA_CLASS=key_class)
    _another_process(tmp_path)
    broken = _Importer(broken=True)
    assert _refused_import(tmp_path, broken, one, CKA_CLASS=key_class)
    assert not _refused_import(tmp_path, broken, other, CKA_CLASS=key_class)
    last = _last_change(tmp_path)
    assert not last.fails and "took a similar object" in last.text
    # Another object of the class may have this value, which is a good reason to refuse it.
    in_use = _Importer(broken=True, holds=True)
    assert not _refused_import(tmp_path, in_use, one, CKA_CLASS=key_class)
    # A token object may exist already, so that its refusal proves nothing.
    _another_process(tmp_path)
    _import(_Importer(), one, CKA_CLASS=key_class, CKA_TOKEN=True)
    _another_process(tmp_path)
    assert not _refused_import(tmp_path, broken, one, CKA_CLASS=key_class, CKA_TOKEN=True)


@pytest.mark.parametrize("name", ["CKA_EC_PARAMS", "CKA_PARAMETER_SET"])
def test_a_key_of_another_curve_is_not_similar(tmp_path: Path, name: str) -> None:
    """That the token knows one curve says nothing about the next one."""
    one, other = (b"\x06\x01\x01", b"\x06\x01\x02") if name == "CKA_EC_PARAMS" else (1, 2)
    key = {"CKA_CLASS": ck.CKO_PUBLIC_KEY, "CKA_KEY_TYPE": ck.CKK_EC}
    _another_process(tmp_path)
    _import(_Importer(), ORDINARY, **key, **{name: one})
    _another_process(tmp_path)
    broken = _Importer(broken=True)
    assert not _refused_import(tmp_path, broken, b"another key", **key, **{name: other})
    assert _changes(tmp_path) == []
    assert not _refused_import(tmp_path, broken, b"another key", **key, **{name: one})
    assert not _last_change(tmp_path).fails


def test_another_login_state_proves_nothing(tmp_path: Path) -> None:
    _another_process(tmp_path)
    _import(_Importer(), ORDINARY)
    direct = {ck.CKA_CLASS: ck.CKO_DATA, ck.CKA_TOKEN: False, ck.CKA_VALUE: b"some data"}
    recipes.create_object(_Importer(), 1, direct)  # type: ignore[arg-type]
    _another_process(tmp_path)
    known_state.logged_in(1, None)
    broken = _Importer(broken=True)
    assert not _refused_import(tmp_path, broken, b"some data", CKA_CLASS=ck.CKO_DATA)


def test_a_direct_import_counts_for_a_negotiated_one(tmp_path: Path) -> None:
    _another_process(tmp_path)
    more: Any = {ck.CKA_TOKEN: False}
    recipes.import_secret_key(_Importer(), 1, ck.CKK_AES, ORDINARY, more)  # type: ignore[arg-type]
    _another_process(tmp_path)
    assert _refused_import(tmp_path, _Importer(broken=True), bytes(range(1, 17)))


def test_an_object_of_an_earlier_file_is_sent_again(tmp_path: Path) -> None:
    """A module that takes no object any more fails, whatever is imported."""
    _another_process(None, objects=tmp_path)
    _import(_Importer(), ORDINARY)
    (shared,) = tmp_path.iterdir()
    assert ORDINARY.hex() not in shared.read_text(encoding="utf-8")
    _another_process(None, objects=tmp_path)
    with pytest.raises(pytest.fail.Exception, match="now also refuses"):
        _import(_Importer(broken=True), bytes(range(32)), CKA_ENCRYPT=True)
    # Another token, another state of the session, and a module that takes the earlier one.
    _another_process(None, "other", objects=tmp_path)
    with pytest.raises(negotiation.RefusedImportError):
        _import(_Importer(broken=True), bytes(range(32)))
    _another_process(None, objects=tmp_path)
    with pytest.raises(negotiation.RefusedImportError):
        _import(_Importer(most=16), bytes(range(32)))
    known_state.logged_in(1, None)
    with pytest.raises(negotiation.RefusedImportError):
        _import(_Importer(broken=True), bytes(range(32)))


def test_an_equal_request_is_compared_whatever_else_works(tmp_path: Path) -> None:
    """The object that is sent again depends on the token, and so may not decide it."""

    objects = tmp_path / "objects"
    objects.mkdir()
    for shared in (objects, None):
        _another_process(tmp_path, objects=shared)
        _import(_Importer(), ORDINARY)
        _another_process(tmp_path, objects=shared)
        assert _refused_import(tmp_path, _NotThisOne(ORDINARY), ORDINARY)


def test_a_direct_import_with_another_value_is_no_contradiction(tmp_path: Path) -> None:
    """A module may check the parity of a DES key, or look at the numbers of an RSA key."""
    good = shared_objects.ordinary_value(24)
    bad = bytes(byte ^ 1 for byte in good)
    rsa = {ck.CKA_CLASS: ck.CKO_PUBLIC_KEY, ck.CKA_KEY_TYPE: ck.CKK_RSA, ck.CKA_TOKEN: False}
    des = {ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: ck.CKK_DES3, ck.CKA_TOKEN: False}
    for one, other, broken in (
        (des | {ck.CKA_VALUE: good}, des | {ck.CKA_VALUE: bad}, False),
        (des | {ck.CKA_VALUE: good}, des | {ck.CKA_VALUE: good[::-1]}, True),
        (rsa | {ck.CKA_MODULUS: good}, rsa | {ck.CKA_MODULUS: good[::-1]}, False),
        (rsa | {ck.CKA_MODULUS: good}, rsa | {ck.CKA_MODULUS: good}, True),
    ):
        folder = tmp_path / str(next(_names))
        folder.mkdir()
        _another_process(folder)
        recipes.create_object(_Importer(), 1, one)  # type: ignore[arg-type]
        _another_process(folder)

        def judge(attrs: Any = other) -> bool:
            with pytest.raises(rv.CkrAssertionError) as caught:
                recipes.create_object(_Importer(broken=True), 1, attrs)  # type: ignore[arg-type]
            return not is_clean_refusal(caught.value)

        assert bool(_in_the_run(folder, judge)) is broken


@pytest.mark.parametrize("negotiated", [False, True])
def test_a_key_refused_in_another_kind_of_session_is_no_contradiction(
    tmp_path: Path, negotiated: bool
) -> None:
    """A module may take keys in read-write sessions only."""

    def judge() -> bool:
        with pytest.raises(rv.CkrAssertionError) as caught:
            if negotiated:
                _import(_Importer(broken=True), ORDINARY)
            else:
                attrs = _negotiated(ORDINARY)
                recipes.create_object(_Importer(broken=True), 1, attrs)  # type: ignore[arg-type]
        return not is_clean_refusal(caught.value)

    for same_process in (True, False):
        _another_process(tmp_path)
        _import(_Importer(), ORDINARY)
        if not same_process:
            _another_process(tmp_path)
        known_state.session_opened(1, 0, False)
        assert not _in_the_run(tmp_path, judge)


def test_a_key_with_wrong_parity_says_nothing_about_a_good_one(tmp_path: Path) -> None:
    _another_process(tmp_path)

    class Parity(_Importer):
        def C_CreateObject(self, session: Any, attrs: Any, count: int, handle: Any) -> int:  # noqa: N802
            sent = {each.type: each for each in attrs[:count]}[int(ck.CKA_VALUE)]
            value = ctypes.string_at(sent.pValue, sent.ulValueLen)
            odd = all(byte.bit_count() % 2 for byte in value)
            return int(ck.CKR_OK if odd else ck.CKR_ATTRIBUTE_VALUE_INVALID)

    good = shared_objects.ordinary_value(24)
    session = SimpleNamespace(raw=Parity(), sh=1, reopen=print, refused_imports={})
    attrs = _negotiated(bytes(byte ^ 1 for byte in good), CKA_KEY_TYPE=ck.CKK_DES3)
    with pytest.raises(negotiation.RefusedImportError):
        negotiation.create_object_negotiated(session, attrs)
    negotiation.create_object_negotiated(session, attrs | {ck.CKA_VALUE: good})


def test_values_that_no_module_may_dislike() -> None:
    def is_one(key_type: Any, value: bytes) -> bool:
        return shared_objects.is_unobjectionable(_negotiated(value, CKA_KEY_TYPE=key_type))

    for size in (8, 16, 24, 32, 64):
        value = shared_objects.ordinary_value(size)
        for key_type in (ck.CKK_DES3, ck.CKK_AES, ck.CKK_AES_XTS):
            assert is_one(key_type, value)
        assert not is_one(ck.CKK_DES3, bytes(byte ^ 1 for byte in value))
        assert not is_one(ck.CKK_AES_XTS, value * 2) and not is_one(ck.CKK_AES, bytes(size))
    assert not shared_objects.is_unobjectionable(_negotiated(value, CKA_CLASS=ck.CKO_DATA))


@pytest.mark.parametrize("key_class", [ck.CKO_DATA, ck.CKO_PUBLIC_KEY])
def test_an_object_that_this_process_has_may_be_a_duplicate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key_class: Any
) -> None:
    """Another process told about it first, and then this one made an equal object."""
    _another_process(None, objects=tmp_path)
    data = {
        ck.CKA_CLASS: key_class,
        ck.CKA_KEY_TYPE: ck.CKK_EC,
        ck.CKA_TOKEN: False,
        ck.CKA_LABEL: "a name",
        ck.CKA_START_DATE: datetime.date(2026, 1, 2),
        ck.CKA_ALLOWED_MECHANISMS: [int(ck.CKM_ECDSA)],
        ck.CKA_VALUE: b"\x00\xffsome data",
    }
    recipes.create_object(_Importer(), 1, data)  # type: ignore[arg-type]
    assert shared_objects.find_object(1, data) is None
    monkeypatch.setattr(os, "getpid", lambda: -1)
    assert shared_objects.find_object(1, data) is None
    _another_process(None, objects=tmp_path)
    found = shared_objects.find_object(1, data)
    assert found == {**data, ck.CKA_START_DATE: "20260102"}, "it is sent again as it was"
    recipes.pack_attrs(found)


def test_a_process_tells_about_a_few_sizes_only(tmp_path: Path) -> None:
    _another_process(None, objects=tmp_path)
    module: Any = _Importer()
    for size in range(16, 64):
        recipes.import_secret_key(module, 1, ck.CKK_GENERIC_SECRET, bytes(range(size)))
    (shared,) = tmp_path.iterdir()
    lines = shared.read_bytes().splitlines(keepends=True)
    assert len(lines) == shared_objects._MOST_SIZES
    # Another process may be writing the last line.
    shared.write_bytes(b"".join(lines) + lines[0][:-9])
    assert len(shared_objects._told_objects()) == len(lines)


def test_a_folder_that_cannot_be_written_is_no_error_of_the_module(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _another_process(None, objects=tmp_path / "missing")
    for size in (16, 32):
        _import(_Importer(), bytes(range(size)))
    assert capsys.readouterr().err.count("not shared") == 1


def test_a_refused_iv_contradicts_nothing() -> None:
    """A module may refuse an IV that it has seen before, but not the key it took."""
    _another_process(None)
    cbc = mech_bytes(ck.CKM_AES_CBC, bytes(16))
    assert _init(ck.CKR_OK, cbc) is None
    assert not _init(ck.CKR_MECHANISM_PARAM_INVALID, cbc).contradicts
    assert _init(ck.CKR_KEY_SIZE_RANGE, cbc).contradicts
    pss = _pss(32)
    assert _init(ck.CKR_OK, pss, function="C_SignInit") is None
    assert _init(ck.CKR_MECHANISM_PARAM_INVALID, pss, function="C_SignInit").contradicts


def test_sessions_may_close_while_other_threads_make_keys() -> None:
    _another_process(None)
    stop = threading.Event()

    def make() -> None:
        for handle in itertools.cycle(range(10, 3000)):
            if stop.is_set():
                return
            known_state.new_handle(2, handle)
            known_state.session_opened(10_000 + handle, 0, True)
            if handle % 2:
                known_state.handle_gone(handle)
                known_state.sessions.pop(10_000 + handle, None)

    makers = [threading.Thread(target=make) for _ in range(4)]
    for maker in makers:
        maker.start()
    try:
        for session in range(5000, 5300):
            known_state.session_opened(session, 0, True)
            known_state.session_closed(session)
    finally:
        stop.set()
        for maker in makers:
            maker.join()


def test_a_similar_object_is_noted_once(tmp_path: Path) -> None:
    _another_process(tmp_path)
    module: Any = _Importer()
    for size in range(16, 64):
        recipes.import_secret_key(module, 1, ck.CKK_GENERIC_SECRET, bytes(range(size)))
    (log,) = tmp_path.iterdir()
    assert log.read_text(encoding="utf-8").count(rv.OBJECT_TAKEN) == 1


def _made(**attrs: Any) -> int:
    """A generated AES key with ``attrs``; returns its handle."""

    def generate(_sh: int, _mech: Any, _attrs: Any, _count: int, out: Any) -> int:
        out._obj.value = 7
        return int(ck.CKR_OK)

    raw: Any = SimpleNamespace(C_GenerateKey=generate)
    return recipes.gen_aes_key(raw, 1, 256, {getattr(ck, name): v for name, v in attrs.items()})


def _use(code: int, mechanism: Any = None, function: str = "C_EncryptInit") -> Any:
    """`_init` with the key that exists already."""
    return _init(code, mechanism or ECB, known_state.key_facts.get(7), function)


def test_a_key_that_forbids_a_mechanism_contradicts_nothing() -> None:
    _another_process(None)
    _made()
    assert _use(ck.CKR_OK) is None
    _made(CKA_ALLOWED_MECHANISMS=[int(ck.CKM_AES_CBC)])
    refused = _use(ck.CKR_MECHANISM_INVALID)
    assert not refused.contradicts and not refused.accepted_before
    _made(CKA_ALLOWED_MECHANISMS=[int(ck.CKM_AES_CBC), int(ck.CKM_AES_ECB)])
    refused = _use(ck.CKR_MECHANISM_INVALID)
    assert not refused.contradicts and refused.accepted_before
    _made()
    assert _use(ck.CKR_MECHANISM_INVALID).contradicts


@pytest.mark.parametrize("function", ["C_EncryptInit", "C_WrapKey", "C_DeriveKey", "C_SignInit"])
def test_a_key_without_the_use_is_another_kind(function: str) -> None:
    needed, other = known_state.NEEDED_USE[function][0], int(ck.CKA_DECRYPT)
    kinds = []
    for uses in ({needed}, {needed, other}, {other}):
        known_state.key_facts[7] = AES
        known_state.key_rules[7] = known_state.KeyRules(frozenset(uses), None, "whole")
        kinds.append(known_state.key_for(function, 7))
    assert kinds[0] == kinds[1] != kinds[2]


@pytest.mark.parametrize(
    "other",
    [
        {"CKA_SENSITIVE": True},
        {"CKA_EXTRACTABLE": False},
        {"CKA_TOKEN": True},
        {"CKA_TRUSTED": True},
        {"CKA_WRAP": True},
        {"CKA_DERIVE_TEMPLATE": "anything"},
        {"CKA_ALWAYS_AUTHENTICATE": True},
    ],
    ids=lambda other: next(iter(other)),
)
def test_a_key_that_differs_in_any_attribute_contradicts_nothing(other: dict[str, Any]) -> None:
    _another_process(None)
    _note(7)
    assert _use(ck.CKR_OK) is None
    _note(7, **other)
    assert not _use(ck.CKR_KEY_TYPE_INCONSISTENT).contradicts
    _note(7)
    assert _use(ck.CKR_KEY_TYPE_INCONSISTENT).contradicts


def _note(handle: int, **attrs: Any) -> None:
    """An AES key exists that was made with ``attrs``."""
    template = {ck.CKA_KEY_TYPE: ck.CKK_AES, ck.CKA_VALUE_LEN: 32, ck.CKA_ENCRYPT: True}
    template.update({getattr(ck, name): value for name, value in attrs.items()})
    recipes._note_key("C_GenerateKey", handle, template)


@pytest.mark.parametrize("change", ["read-only", "logged-out", "security-officer", "other-slot"])
def test_another_session_state_contradicts_nothing(tmp_path: Path, change: str) -> None:
    """A module may refuse to a public or read-only session what it does in another."""

    def enter(state: str) -> None:
        slot = 1 if state == "other-slot" else 0
        known_state.session_opened(1, slot, state != "read-only")
        users = {"logged-out": None, "security-officer": int(ck.CKU_SO)}
        known_state.logged_in(1, users.get(state, int(ck.CKU_USER)))

    def generate(code: int) -> Any:
        raw: Any = SimpleNamespace(
            C_GenerateKey=lambda *args: _raw()._invoke(
                "C_GenerateKey", lambda *_a: int(code), args, int(ck.CKM_AES_KEY_GEN), None, False
            )
        )
        try:
            recipes.gen_aes_key(raw, 1, 256)
        except rv.CkrAssertionError as exc:
            return exc
        return None

    for process in (None, tmp_path):
        _another_process(process)
        assert generate(ck.CKR_OK) is None
        assert _init(ck.CKR_OK, ECB) is None
        if process is not None:
            _another_process(process)
        enter(change)
        assert not _contradicts(tmp_path, generate(ck.CKR_TEMPLATE_INCONSISTENT))
        assert not _contradicts(tmp_path, _init(ck.CKR_KEY_TYPE_INCONSISTENT, ECB))
        enter("as before")
        assert _contradicts(tmp_path, generate(ck.CKR_TEMPLATE_INCONSISTENT))
        assert _contradicts(tmp_path, _init(ck.CKR_KEY_TYPE_INCONSISTENT, ECB))


def test_the_call_layer_follows_sessions_and_logins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(known_state, "tested_slot", None)  # another test may have chosen one
    _another_process(None)
    known_state.forget_everything()
    handle = ck.CK_SESSION_HANDLE(4)
    rw = int(ck.CKF_SERIAL_SESSION | ck.CKF_RW_SESSION)
    _call("C_OpenSession", 3, rw, None, None, ctypes.byref(handle))
    assert known_state.session_state(4) == (3, True, None)
    _call("C_Login", 4, ck.CKU_USER, None, 0)
    _call("C_Login", 4, ck.CKU_CONTEXT_SPECIFIC, None, 0)
    assert known_state.session_state(4) == (3, True, int(ck.CKU_USER))
    _call("C_Logout", 4)
    assert known_state.session_state(4) == (3, True, None)
    _call("C_Login", 4, ck.CKU_USER, None, 0)
    _call("C_CloseSession", 4)
    assert known_state.session_state(4) is None and not known_state.logins


def test_the_answer_to_a_length_query_is_no_accepted_wrap() -> None:
    _another_process(None)
    known_state.key_facts.update({7: AES, 8: AES})
    kw = mech_simple(ck.CKM_AES_KEY_WRAP)
    mechanism = int(kw.ck.mechanism)

    def wrap(code: int, out: Any) -> int:
        args = (1, kw.byref(), 7, 8, out, None)
        return _raw()._invoke("C_WrapKey", lambda *_a: int(code), args, mechanism, None, False)

    wrap(ck.CKR_OK, None)
    with pytest.raises(rv.CkrAssertionError) as caught:
        rv.expect_rv(wrap(ck.CKR_KEY_TYPE_INCONSISTENT, (ctypes.c_ubyte * 8)()), ck.CKR_OK)
    assert not caught.value.accepted_before and not caught.value.contradicts


@pytest.mark.parametrize("code", [ck.CKR_MECHANISM_INVALID, ck.CKR_FUNCTION_NOT_SUPPORTED])
def test_a_mechanism_that_disappears_between_two_files_is_not_excused(
    tmp_path: Path, code: int
) -> None:
    """These codes are about the mechanism, so another key or parameter does not matter."""
    _another_process(tmp_path)
    assert _derive_from(ck.CKR_OK, AES) is None
    _another_process(tmp_path)
    aes128 = (*AES[:3], 128, *AES[4:])
    assert _accepted_before(tmp_path, _derive_from(code, aes128))
    assert not _accepted_before(tmp_path, _derive_from(ck.CKR_KEY_SIZE_RANGE, aes128))


def test_no_secret_is_written_down(tmp_path: Path) -> None:
    _another_process(tmp_path, objects=tmp_path)
    secret = bytes(range(100, 164))
    raw: Any = _Importer()
    recipes.import_secret_key(raw, 1, ck.CKK_AES, secret[:32])
    for key_class, attr in (
        (ck.CKO_PRIVATE_KEY, ck.CKA_PRIVATE_EXPONENT),
        (ck.CKO_OTP_KEY, ck.CKA_VALUE),
        (ck.CKO_PROFILE, ck.CKA_VALUE),
    ):
        attrs = {ck.CKA_CLASS: key_class, ck.CKA_KEY_TYPE: ck.CKK_RSA, ck.CKA_VALUE: b"x"}
        recipes.create_object(raw, 1, {**attrs, attr: secret})
    assert len(shared_objects._told_objects()) == 1
    written = b"".join(path.read_bytes() for path in tmp_path.iterdir())
    assert written and secret[:8].hex().encode() not in written and secret[:8] not in written


def test_changed_attributes_end_what_is_known_about_a_key() -> None:
    _another_process(None)
    _made()
    _call("C_SetAttributeValue", 1, 7, None, 1)
    assert known_state.key_for("C_EncryptInit", 7) is None


def test_a_private_key_is_noted_with_its_own_uses() -> None:
    _another_process(None)

    def generate(*args: Any) -> int:
        args[6]._obj.value, args[7]._obj.value = 7, 8
        return int(ck.CKR_OK)

    raw: Any = SimpleNamespace(C_GenerateKeyPair=generate)
    recipes.gen_rsa_keypair(
        raw,
        1,
        public_attrs={ck.CKA_VERIFY: True, ck.CKA_ENCRYPT: False},
        private_attrs={ck.CKA_SIGN: True, ck.CKA_DECRYPT: False},
    )
    sign, verify = int(ck.CKA_SIGN), int(ck.CKA_VERIFY)
    public, private = known_state.key_rules[7].uses, known_state.key_rules[8].uses
    assert verify in public and sign not in public
    assert sign in private and verify not in private
    assert known_state.key_facts[7][:4] == known_state.key_facts[8][:4]


@pytest.mark.parametrize("name", ["CKA_LABEL", "CKA_ID", "CKA_VALUE"])
def test_a_direct_import_of_something_in_use_is_not_compared(tmp_path: Path, name: str) -> None:
    """Another object of this process has the label, ID or value, which may be allowed once."""
    wanted = _negotiated(ORDINARY, **({} if name == "CKA_VALUE" else {name: b"a"}))
    other = _negotiated(ORDINARY if name == "CKA_VALUE" else bytes(range(1, 17)), CKA_SIGN=True)
    for has_it in (True, False):
        _another_process(tmp_path)
        recipes.create_object(_Importer(), 1, wanted)  # type: ignore[arg-type]
        _another_process(tmp_path)
        if has_it:
            attr = getattr(ck, name)
            recipes.create_object(_Importer(), 1, other | {attr: wanted[attr]})  # type: ignore[arg-type]

        def judge() -> bool:
            with pytest.raises(rv.CkrAssertionError) as caught:
                recipes.create_object(_Importer(broken=True), 1, wanted)  # type: ignore[arg-type]
            return not is_clean_refusal(caught.value)

        assert bool(_in_the_run(tmp_path, judge)) is not has_it
