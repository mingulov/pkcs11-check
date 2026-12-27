"""What the tests with openssl and p11-kit say: they use the module, or they are skipped."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.testcases import test_interop_openssl as interop
from tests.test_unnamed_refusals import outcome

CONFIG: Any = SimpleNamespace(module="/m.so", interface="auto")
SESSION: Any = SimpleNamespace(has_mechanism=lambda _name: True)
RIGHT = "SHA2-256(stdin)= " + hashlib.sha256(b"test").hexdigest()
WRONG = "SHA2-256(stdin)= " + hashlib.sha256(b"other").hexdigest()
Answer = tuple[int, str, str]


@pytest.fixture(autouse=True)
def _installed(monkeypatch: pytest.MonkeyPatch) -> None:
    C.clear()
    monkeypatch.setenv("P11TEST_ENABLE_EXTERNAL_TOOL_INTEROP", "1")
    monkeypatch.setattr(interop, "_have_pkcs11_provider", lambda: True)
    monkeypatch.setattr(interop, "_have_p11kit", lambda: True)
    monkeypatch.setattr(interop, "_find_lib", lambda _paths: Path("/proxy.so"))
    monkeypatch.setattr(interop.shutil, "which", lambda name: name)


def _answers(monkeypatch: pytest.MonkeyPatch, *answers: Answer) -> list[tuple[list[str], Any]]:
    """Let the foreign programs answer in this order; return the calls."""
    left, calls = list(answers), []

    def run(command: list[str], env: Any = None, **_options: Any) -> Answer:
        calls.append((command, env))
        return left.pop(0)

    monkeypatch.setattr(interop, "_run", run)
    return calls


OPENSSL = interop.TestOpenSSLPkcs11Provider()


@pytest.mark.parametrize(
    ("answer", "wanted"),
    [((0, RIGHT, ""), "pass"), ((0, WRONG, ""), "fail"), ((0, "", ""), "fail")]
    + [((1, "", "unsupported"), "xfail"), ((-11, "", ""), "fail"), ((-6, "", ""), "fail")],
)
def test_the_digest_comes_from_the_module(
    monkeypatch: pytest.MonkeyPatch, answer: Answer, wanted: str
) -> None:
    calls = _answers(monkeypatch, (0, "Providers:", ""), answer)
    assert outcome(lambda: OPENSSL.test_openssl_dgst_via_pkcs11(CONFIG, SESSION)) == wanted
    command, env = calls[1]
    assert "provider=pkcs11" in command and env == {"PKCS11_PROVIDER_MODULE": "/m.so"}


TESTS: list[Callable[[], None]] = [
    lambda: OPENSSL.test_provider_loads(CONFIG),
    lambda: OPENSSL.test_openssl_dgst_via_pkcs11(CONFIG, SESSION),
    lambda: OPENSSL.test_openssl_genrsa_no_crash(CONFIG),
]


@pytest.mark.parametrize("test", TESTS)
@pytest.mark.parametrize(("code", "wanted"), [(1, "skip"), (-11, "fail"), (-7, "fail")])
def test_without_the_provider_nothing_passes(
    monkeypatch: pytest.MonkeyPatch, test: Callable[[], None], code: int, wanted: str
) -> None:
    calls = _answers(monkeypatch, (code, "", "cannot load"))
    assert outcome(test) == wanted
    assert len(calls) == 1


@pytest.mark.parametrize(
    ("told", "wanted"), [("rc=0", "pass"), ("rc=-11", "fail"), ("rc=1", "fail"), ("", "fail")]
)
def test_a_crash_of_the_program_that_makes_a_key_is_noticed(
    monkeypatch: pytest.MonkeyPatch, told: str, wanted: str
) -> None:
    _answers(monkeypatch, (0, "", ""), (0, told, ""))
    assert outcome(lambda: OPENSSL.test_openssl_genrsa_no_crash(CONFIG)) == wanted


P11KIT = interop.TestP11KitProxy()


@pytest.mark.parametrize(
    ("answer", "wanted"),
    [((0, "path: /m.so", ""), "pass"), ((0, "path: /other.so", ""), "skip")]
    + [((1, "", "couldn't load"), "xfail"), ((-11, "", ""), "fail"), ((-6, "", ""), "fail")],
)
def test_p11_kit_has_to_use_the_module(
    monkeypatch: pytest.MonkeyPatch, answer: Answer, wanted: str
) -> None:
    before = os.environ.get("XDG_CONFIG_HOME")
    seen: list[str] = []

    def run(_command: list[str]) -> Answer:
        config = Path(os.environ["XDG_CONFIG_HOME"]) / "pkcs11"
        seen.append((config / "modules" / "checked.module").read_text(encoding="utf-8"))
        return answer

    monkeypatch.setattr(interop, "_run", run)
    assert outcome(lambda: P11KIT.test_p11kit_list_modules(CONFIG)) == wanted
    assert seen == ["module: /m.so\ncritical: yes\n"]
    assert os.environ.get("XDG_CONFIG_HOME") == before


@pytest.mark.parametrize(
    ("printed", "wanted"),
    [
        ("INITIALIZE:0x00000000\nSLOTS:0x00000000:1", "pass"),
        ("INITIALIZE:0x00000000\nSLOTS:0x00000000:0", "fail"),
        ("INITIALIZE:0x00000000\nSLOTS:0x00000030:0", "xfail"),
        ("INITIALIZE:0x00000005", "xfail"),
        ("ERROR: OSError: no such file", "fail"),
        ("", "fail"),
    ],
)
def test_the_module_has_to_start_through_the_proxy(
    monkeypatch: pytest.MonkeyPatch, printed: str, wanted: str
) -> None:
    _answers(monkeypatch, (0, "path: /m.so", ""))
    result = SimpleNamespace(returncode=0, stdout=printed, stderr="")
    monkeypatch.setattr(interop, "run_probe", lambda *_args, **_options: result)
    assert outcome(lambda: P11KIT.test_load_module_via_p11kit(CONFIG)) == wanted
