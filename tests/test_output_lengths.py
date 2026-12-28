"""A module that says CKR_OK with a length above the buffer: every reader has to say so.

Cutting the output to the buffer hides that the module reports a wrong length, and may have
written behind the buffer.
"""

from __future__ import annotations

import ast
import ctypes
import inspect
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import recipes
from pkcs11_check.raw.recipes import OutputLengthOverrunError, fitting, output_bytes
from pkcs11_check.raw.types_std import CKM_AES_CBC_PAD, CKM_AES_GCM, CKM_SHA256, CKR_OK
from pkcs11_check.testcases import _subprocess_result
from pkcs11_check.testcases._probes import _changing_threads, concurrent_sessions, mutex_workload
from pkcs11_check.testcases._probes import session as probe_session
from pkcs11_check.testcases.acvp.aes import base_runner_simple as monte_carlo

_ASKED, _CLAIMED = 16, 5000


class _Module:
    """Accepts everything. Asked for a size it says 16; with a buffer it claims ``claimed``."""

    def __init__(self, claimed: int) -> None:
        self.claimed = claimed
        self.destroyed: list[int] = []

    def __getattr__(self, name: str) -> Callable[..., int]:
        if not name.startswith("C_"):
            raise AttributeError(name)

        def call(*args: Any) -> int:
            if name == "C_DestroyObject":
                self.destroyed.append(int(args[1]))
            at = -2 if name == "C_EncapsulateKey" else -1
            length = getattr(args[at], "_obj", None)
            if isinstance(length, ctypes.c_ulong) and len(args) > 2:
                output = args[at - 1]
                if output is None or isinstance(output, ctypes.Array):
                    length.value = _ASKED if output is None else self.claimed
            return int(CKR_OK)

        return call


_DATA = b"0123456789abcdef"

#: Every recipe that returns bytes which the module wrote, by the function that says how many.
_READERS: dict[str, tuple[str, Callable[[Any], object]]] = {
    "encrypt_single": (
        "C_Encrypt",
        lambda raw: recipes.encrypt_single(raw, 7, 2, CKM_AES_CBC_PAD, _DATA),
    ),
    "decrypt_single": (
        "C_Decrypt",
        lambda raw: recipes.decrypt_single(raw, 7, 2, CKM_AES_CBC_PAD, _DATA),
    ),
    "sign_single": ("C_Sign", lambda raw: recipes.sign_single(raw, 7, 2, 0x251, _DATA)),
    "sign_recover_single": (
        "C_SignRecover",
        lambda raw: recipes.sign_recover_single(raw, 7, 2, 0x1, _DATA),
    ),
    "verify_recover_single": (
        "C_VerifyRecover",
        lambda raw: recipes.verify_recover_single(raw, 7, 2, 0x1, _DATA),
    ),
    "digest_single": ("C_Digest", lambda raw: recipes.digest_single(raw, 7, CKM_SHA256, _DATA)),
    "digest_single_with_key": (
        "C_DigestFinal",
        lambda raw: recipes.digest_single_with_key(raw, 7, CKM_SHA256, 2),
    ),
    "wrap_key": ("C_WrapKey", lambda raw: recipes.wrap_key(raw, 7, 2, 3, 0x2109)),
    "encrypt_multipart": (
        "C_EncryptUpdate",
        lambda raw: recipes.encrypt_multipart(raw, 7, 2, CKM_AES_CBC_PAD, [_DATA]),
    ),
    "decrypt_multipart": (
        "C_DecryptUpdate",
        lambda raw: recipes.decrypt_multipart(raw, 7, 2, CKM_AES_CBC_PAD, [_DATA]),
    ),
    "sign_multipart": (
        "C_SignFinal",
        lambda raw: recipes.sign_multipart(raw, 7, 2, 0x251, [_DATA]),
    ),
    "digest_multipart": (
        "C_DigestFinal",
        lambda raw: recipes.digest_multipart(raw, 7, CKM_SHA256, [_DATA]),
    ),
    "save_operation_state": (
        "C_GetOperationState",
        lambda raw: recipes.save_operation_state(raw, 7),
    ),
    "message_encrypt": (
        "C_EncryptMessage",
        lambda raw: recipes.message_encrypt(raw, 7, 2, CKM_AES_GCM, _DATA),
    ),
    "message_decrypt": (
        "C_DecryptMessage",
        lambda raw: recipes.message_decrypt(raw, 7, 2, CKM_AES_GCM, _DATA),
    ),
    "encapsulate_key": ("C_EncapsulateKey", lambda raw: recipes.encapsulate_key(raw, 7, 2, 0x17)),
    "wrap_key_authenticated": (
        "C_WrapKeyAuthenticated",
        lambda raw: recipes.wrap_key_authenticated(raw, 7, 2, 3, CKM_AES_GCM),
    ),
}
#: These tell the module how many bytes they want, and it has no length to report.
_WITHOUT_A_LENGTH = {"generate_random", "input_random_bytes"}


def _recipes_that_return_bytes() -> set[str]:
    found = set()
    for name, function in vars(recipes).items():
        if not inspect.isfunction(function) or function.__module__ != recipes.__name__:
            continue
        signature = inspect.signature(function)
        if name[0] != "_" and "raw" in signature.parameters:
            if "bytes" in str(signature.return_annotation):
                found.add(name)
    return found


def test_every_recipe_with_an_output_is_in_the_table() -> None:
    assert _recipes_that_return_bytes() == set(_READERS) | _WITHOUT_A_LENGTH


@pytest.mark.parametrize("name", _READERS)
def test_a_recipe_does_not_cut_an_output_that_is_too_long(name: str) -> None:
    function, use = _READERS[name]
    with pytest.raises(OutputLengthOverrunError) as error:
        use(_Module(_CLAIMED))
    assert (error.value.call, error.value.reported) == (function, _CLAIMED)
    assert _ASKED <= error.value.capacity < _CLAIMED


@pytest.mark.parametrize("name", _READERS)
def test_a_recipe_returns_an_output_that_fits(name: str) -> None:
    _READERS[name][1](_Module(_ASKED))


def test_more_handles_than_there_was_room_for_have_the_same_name() -> None:
    def find(_session: int, _room: Any, _places: int, count: Any) -> int:
        count._obj.value = 1000
        return int(CKR_OK)

    def accept(*_args: Any) -> int:
        return int(CKR_OK)

    raw = SimpleNamespace(C_FindObjectsInit=accept, C_FindObjects=find, C_FindObjectsFinal=accept)
    for search in (recipes.find_objects, recipes.find_objects_exhaustive):
        with pytest.raises(OutputLengthOverrunError, match="1000 handles") as error:
            search(raw, 7)  # type: ignore[arg-type]
        assert error.value.call == "C_FindObjects"


@pytest.mark.parametrize("reported", [0, 3, 4])
def test_the_helper_returns_what_fits(reported: int) -> None:
    buffer = (ctypes.c_ubyte * 4)(1, 2, 3, 4)
    assert output_bytes("C_Digest", buffer, reported) == bytes((1, 2, 3, 4))[:reported]
    assert fitting("C_GetSlotList", 4, reported, "slots") == reported


def test_the_helper_can_be_told_a_smaller_room_than_the_buffer() -> None:
    buffer = (ctypes.c_ubyte * 8)()
    assert output_bytes("C_Digest", buffer, 4, room=4) == bytes(4)
    with pytest.raises(OutputLengthOverrunError) as error:
        output_bytes("C_Digest", buffer, 5, room=4)
    assert (error.value.capacity, error.value.reported) == (4, 5)


# -- in a probe process -------------------------------------------------------------------------


def _end_of_a_probe(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], work: Callable[[], object]
) -> str:
    """What a probe prints that runs ``work`` and is ended by its error."""

    class Teardown:
        is_done = False

        def __init__(self, _raw: Any) -> None:
            self.sh = None

        def __call__(self) -> None:
            pass

    params = SimpleNamespace(module_path="none", slot_id=0, extra={})
    monkeypatch.setattr(probe_session.atexit, "register", lambda *_a: None)
    monkeypatch.setattr(probe_session.probe_lines, "listen", lambda: None)
    monkeypatch.setattr(probe_session, "note_own_probe_spawn", lambda: None)
    monkeypatch.setattr(probe_session.write_protection, "tell_parent", lambda: None)
    monkeypatch.setattr(probe_session.ProbeParams, "load", lambda _path: params)
    monkeypatch.setattr(probe_session.RawPKCS11, "from_lib", lambda *_a, **_k: SimpleNamespace())
    monkeypatch.setattr(probe_session, "_note_each_call", lambda _raw: None)
    monkeypatch.setattr(probe_session, "_ProbeTeardown", Teardown)
    monkeypatch.setattr(probe_session.sys, "argv", ["probe", "params"])
    monkeypatch.setattr(probe_session, "rv_trace_enabled", lambda: False)
    with pytest.raises(OutputLengthOverrunError):
        probe_session.probe_main(
            lambda _ctx, _extra: work() and None, level=probe_session.Level.LOAD
        )
    return capsys.readouterr().out


def _too_long() -> bytes:
    return output_bytes("C_Sign", (ctypes.c_ubyte * 4)(), 5)


@pytest.mark.parametrize("attributed", [False, True])
def test_the_parent_of_a_probe_names_the_overrun(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], attributed: bool
) -> None:
    told = "LEN:5\n" + _end_of_a_probe(monkeypatch, capsys, _too_long)
    with pytest.raises(OutputLengthOverrunError) as error:
        _subprocess_result.assert_subprocess_completed(
            1, told, "Traceback", context="a probe", already_attributed=attributed
        )
    assert (error.value.call, error.value.capacity, error.value.reported) == ("C_Sign", 4, 5)


def test_a_line_that_is_not_ours_is_no_overrun() -> None:
    for line in ("OUTPUT_OVERRUN:7", 'OUTPUT_OVERRUN:["C_Sign", 4]', "OUTPUT_OVERRUN:no"):
        assert _subprocess_result.overrun_from(line) is None


class _Digests:
    """SHA-256 whose C_Digest and C_DigestFinal claim more than the room they got."""

    def __getattr__(self, name: str) -> Callable[..., int]:
        def call(*args: Any) -> int:
            if name in ("C_Digest", "C_DigestFinal"):
                args[-1]._obj.value = _CLAIMED
            if name == "C_OpenSession":
                args[-1]._obj.value = 9
            return int(CKR_OK)

        return call


def test_an_overrun_in_a_thread_ends_the_probe() -> None:
    """The threads collect their errors; this one is raised again after they have ended."""

    def job() -> None:
        _too_long()

    seen = _changing_threads.Seen()
    with pytest.raises(OutputLengthOverrunError):
        _changing_threads.together(seen, job, lambda: None)
    assert not seen.internal


def test_an_overrun_in_a_thread_of_the_other_workloads_ends_the_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw: Any = _Digests()
    work = concurrent_sessions.Workload(raw, 1, "digest", 1)
    monkeypatch.setattr(concurrent_sessions, "open_session", lambda *_a: 9)
    with pytest.raises(OutputLengthOverrunError):
        concurrent_sessions.run_threads(raw, 0, 0, 1, work, 1, 1, 5.0)
    monkeypatch.setattr(mutex_workload, "open_session", lambda *_a: 9)
    with pytest.raises(OutputLengthOverrunError):
        mutex_workload._workload(raw, 0, 1, 1.0, length=32)


# -- the test cases -----------------------------------------------------------------------------

_SOURCES = Path(recipes.__file__).parents[1] / "testcases"
#: Files with such a slice, and why it is no silent cut.
_CHECKED_ELSEWHERE = {
    "_probes/interface_requests.py": "prints the count, and the parent compares it",
}


def _slices_up_to_a_told_length(tree: ast.AST) -> list[tuple[ast.Subscript, ast.AST]]:
    """``buffer[: length.value]`` and ``buffer[: attribute.ulValueLen]`` with their function."""
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Subscript) or not isinstance(node.slice, ast.Slice):
            continue
        upper = node.slice.upper
        if upper is None or not any(
            isinstance(part, ast.Attribute) and part.attr in ("value", "ulValueLen")
            for part in ast.walk(upper)
        ):
            continue
        around: ast.AST = node
        while around in parents and not isinstance(around, ast.FunctionDef):
            around = parents[around]
        found.append((node, around))
    return found


def _is_checked(node: ast.Subscript, function: ast.AST) -> bool:
    """Whether the function compares the length with something, or lets ``fitting`` do it."""
    assert isinstance(node.slice, ast.Slice) and node.slice.upper is not None
    if any(isinstance(part, ast.Name) and part.id == "fitting" for part in ast.walk(node.slice)):
        return True
    lengths = {
        ast.unparse(part)
        for part in ast.walk(node.slice.upper)
        if isinstance(part, ast.Attribute) and part.attr in ("value", "ulValueLen")
    }
    orders = (ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.Eq, ast.NotEq)
    return any(
        isinstance(part, ast.Compare)
        and any(isinstance(sign, orders) for sign in part.ops)
        and any(ast.unparse(side) in lengths or _int_of(side) in lengths for side in _sides(part))
        for part in ast.walk(function)
    )


def _sides(compared: ast.Compare) -> list[ast.expr]:
    return [compared.left, *compared.comparators]


def _int_of(side: ast.expr) -> str:
    if isinstance(side, ast.Call) and ast.unparse(side.func) == "int" and side.args:
        return ast.unparse(side.args[0])
    return ""


def test_no_test_case_cuts_an_output_in_silence() -> None:
    unchecked = [
        f"{path.relative_to(_SOURCES).as_posix()}:{node.lineno}"
        for path in sorted(_SOURCES.rglob("*.py"))
        for node, function in _slices_up_to_a_told_length(
            ast.parse(path.read_text(encoding="utf-8"))
        )
        if not _is_checked(node, function)
    ]
    unchecked = [each for each in unchecked if each.split(":")[0] not in _CHECKED_ELSEWHERE]
    assert not unchecked, "use output_bytes() or fitting() of raw.recipes: " + ", ".join(unchecked)


@pytest.mark.parametrize("claimed", [_CLAIMED, 300])
def test_the_monte_carlo_loop_does_not_fall_back_without_a_word(claimed: int) -> None:
    """Another right length may go back to single calls, but one above the buffer may not."""
    rs = SimpleNamespace(raw=_Module(claimed), sh=7)
    with pytest.raises(OutputLengthOverrunError, match=f"C_EncryptUpdate.*{claimed}"):
        monte_carlo._mct_update_part(rs, "C_EncryptUpdate", _DATA)
    with pytest.raises(OutputLengthOverrunError, match=f"C_EncryptFinal.*{claimed}"):
        monte_carlo._mct_finish(rs, "C_EncryptFinal")

    rs.raw.claimed = len(_DATA)
    assert monte_carlo._mct_update_part(rs, "C_EncryptUpdate", _DATA) == bytes(len(_DATA))
    assert monte_carlo._mct_finish(rs, "C_EncryptFinal") == len(_DATA)
    rs.raw.claimed = 0
    assert monte_carlo._mct_update_part(rs, "C_EncryptUpdate", _DATA) == b""
    assert monte_carlo._mct_finish(rs, "C_EncryptFinal") == 0
