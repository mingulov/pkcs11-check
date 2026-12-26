"""The NULL pointer of a NULL-argument test arrives in the module, through its function list.

The C module here exports only C_GetFunctionList, as most modules may do. It refuses the NULL
pointer, or writes to it like a module without a check.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.testcases.ckr import test_ckr_null_params as subject
from tests._native_cc import native_compiler

pytestmark = [
    pytest.mark.skipif(sys.platform == "win32", reason="the C module is built for POSIX"),
    pytest.mark.timeout(300),
]

_ROOT = Path(__file__).resolve().parent.parent
_SOURCE = """
#define C_GetFunctionList list_of_the_fixture
#include "contract_fixture.c"
#undef C_GetFunctionList
#include <stdio.h>

static void note(const char *call, const void *pointer) {
    FILE *out = fopen(getenv("NULL_CALLS"), "a");
    if (out == NULL) return;
    fprintf(out, "%s %s\\n", call, pointer == NULL ? "NULL" : "buffer");
    fclose(out);
}

static CK_RV open_session(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR app, CK_NOTIFY notify,
                          CK_SESSION_HANDLE_PTR session) {
    note("C_OpenSession", session);
    if (session == NULL && mode_is("careful")) return CKR_ARGUMENTS_BAD;
    return C_OpenSession(slot, flags, app, notify, session);
}

static CK_RV generate_random(CK_SESSION_HANDLE session, CK_BYTE_PTR out, CK_ULONG size) {
    (void)session;
    note("C_GenerateRandom", out);
    if (out == NULL && mode_is("careful")) return CKR_ARGUMENTS_BAD;
    for (CK_ULONG i = 0; i < size; i++) ((volatile CK_BYTE *)out)[i] = (CK_BYTE)i;
    return CKR_OK;
}

static CK_FUNCTION_LIST changed;

__attribute__((visibility("default"))) CK_RV C_GetFunctionList(CK_FUNCTION_LIST **out) {
    CK_FUNCTION_LIST *whole;
    list_of_the_fixture(&whole);
    changed = *whole;
    changed.C_OpenSession = open_session;
    changed.C_GenerateRandom = mode_is("no-random") ? NULL : generate_random;
    *out = &changed;
    return CKR_OK;
}
"""


@pytest.fixture(name="config", scope="module")
def _config(tmp_path_factory: pytest.TempPathFactory) -> Any:
    compiler = native_compiler()
    if compiler is None:
        pytest.skip("no C compiler")
    folder = tmp_path_factory.mktemp("null-arguments")
    source, module = folder / "module.c", folder / "module.so"
    source.write_text(_SOURCE, encoding="utf-8")
    headers = _ROOT / "third_party" / "pkcs11-headers" / "3.2"
    folders = [f"-I{headers}", f"-I{_ROOT / 'tests' / 'native'}"]
    command = [compiler, "-shared", "-fPIC", "-fvisibility=hidden", *folders]
    subprocess.run([*command, "-o", str(module), str(source)], check=True, timeout=120)
    return SimpleNamespace(module=module, slot=0, pin=SecretStr("1234"), interface="auto")


def _run(name: str, config: Any, mode: str, monkeypatch: pytest.MonkeyPatch, calls: Path) -> str:
    """The outcome of the test ``name``; ``calls`` gets what arrived in the module."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", mode)
    monkeypatch.setenv("NULL_CALLS", str(calls))
    monkeypatch.setattr(subject, "skip_if_no_generator", lambda *_args: None)
    monkeypatch.setattr(subject, "require_generator", lambda *_args: None)
    C.clear()
    more = (None,) if name == "test_generate_random_null_buffer" else ()
    try:
        getattr(subject.TestNullParameters(), name)(config, *more)
    except pytest.skip.Exception:
        return "skip"
    except pytest.fail.Exception as exc:
        return "xfail" if isinstance(exc, pytest.xfail.Exception) else "fail"
    return "pass"


_TESTS = {
    "test_open_session_null_handle": "C_OpenSession",
    "test_generate_random_null_buffer": "C_GenerateRandom",
}


@pytest.mark.parametrize("name", _TESTS)
@pytest.mark.parametrize(("mode", "outcome"), [("careful", "pass"), ("healthy", "fail")])
def test_the_module_gets_the_null_pointer(
    config: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str, mode: str, outcome: str
) -> None:
    calls = tmp_path / "calls"
    assert _run(name, config, mode, monkeypatch, calls) == outcome
    function = _TESTS[name]
    arrived = calls.read_text(encoding="utf-8").splitlines()
    # The other calls are those of the setup, and those that ask afterwards whether the module
    # still works. They give a buffer.
    assert arrived.count(f"{function} NULL") == 1
    assert all(call.endswith(" buffer") for call in arrived if call != f"{function} NULL")
    found = C.strongest_record(C.get_records())
    if outcome == "pass":
        assert found is None
    else:
        assert found is not None
        assert (found.reason, found.label) == ("crash", f"{function}(NULL)")
        assert function in str(found.summary)


def test_a_module_without_the_function(
    config: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    name = "test_generate_random_null_buffer"
    assert _run(name, config, "no-random", monkeypatch, tmp_path / "calls") == "skip"
