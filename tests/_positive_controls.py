"""Both directions of a positive test: it takes the right answer and rejects a wrong one.

A positive test can pass after its last comparison was removed, and it can reject a correct
module. A `Control` calls the body of one test with a module that is modeled here, once with
each answer. The real recipe and the real verdict helper run; no provider and no data file is
needed. `problems` compares the controls with the tests that pytest collects, and runs every
control itself, so a control that is missing, stale, doubled or skipped is an error.

The pilot is `FAMILY`. A new test there needs a control. If it is parametrized, name each case
in ``covers``, or name the test without ``[...]`` to state that all its cases decide the same
way. The rest of the suite is not reviewed in this way.
"""

from __future__ import annotations

import importlib
import importlib.util
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.core.moved_tests import MovedTests, shipped_moved_tests
from pkcs11_check.core.nodeids import test_level as without_parameters
from pkcs11_check.core.test_selection import get_testcases_root
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases._usable_sizes import RSA, sized
from pkcs11_check.testcases.test_gost import GOSTR3411_HMAC_VALUE

_BUFFERS = "testcases/test_buffers.py::TestSignBufferSizes"
_GOST_MAC = "testcases/test_gost.py::TestGOST28147MAC"
_GOST_SIGNATURE = "testcases/test_gost.py::TestGOSTR3410Signature"
_GOST_DIGEST = "testcases/test_gost.py::TestGOSTR3411Digest"
_IMPORT = "testcases/test_object.py::TestKeyImportExport"

#: The classes of the pilot: every test in them has a control or is in `UNREVIEWED`.
FAMILY = (_BUFFERS, _GOST_MAC, _GOST_SIGNATURE, _GOST_DIGEST, _IMPORT)

#: Older tests of these classes that verify no signature. Not shown to reject a wrong answer.
UNREVIEWED = (
    f"{_GOST_SIGNATURE}::test_keypair_gen",
    f"{_GOST_DIGEST}::test_digest",
    f"{_GOST_DIGEST}::test_digest_deterministic",
    f"{_IMPORT}::test_import_aes_key_bytes",
    f"{_IMPORT}::test_import_rsa_public_key",
    f"{_IMPORT}::test_extractable_key_value",
)

MATCH = "match"
REFUSED = "refused"


@dataclass(frozen=True)
class Control:
    """One decision path of the tests in ``covers``, and what each answer has to lead to."""

    name: str
    covers: tuple[str, ...]
    #: The key that the last call has to get, and the keys that are destroyed, in order.
    key: int
    cleaned: tuple[int, ...]
    #: Names in the module of the test that stand for its set-up, with their results.
    doubles: Mapping[str, Any] = field(default_factory=dict)
    signature: bytes = b"a" * 256
    #: The calls whose wrong answer the test has to find.
    decides: tuple[str, ...] = ("C_Verify",)
    #: What a clean refusal of C_VerifyInit is: judged by the test ("xfailed") or left to the
    #: common rule of the plugin ("unjudged"). Never a failure of the module.
    refusal: str = "unjudged"

    @property
    def answers(self) -> tuple[str, ...]:
        return (MATCH, *(f"wrong {call}" for call in self.decides), REFUSED)


_RSA_PAIR = {"_gen_rsa_sign_buffer_keypair": sized(RSA, 2048, (11, 12))}
_GOST_PAIR = {"gost_keypair": (11, 12)}

CONTROLS = (
    Control("rsa-empty", (f"{_BUFFERS}::test_sign_empty",), 11, (11, 12), _RSA_PAIR),
    Control("rsa-byte", (f"{_BUFFERS}::test_sign_single_byte",), 11, (11, 12), _RSA_PAIR),
    Control("rsa-large", (f"{_BUFFERS}::test_sign_100kb",), 11, (11, 12), _RSA_PAIR),
    Control(
        "gost-mac",
        (f"{_GOST_MAC}::test_mac_sign_verify",),
        31,
        (31,),
        {"gost_key": 31},
        refusal="xfailed",
    ),
    Control(
        "gost-mac-vector",
        (f"{_GOST_MAC}::test_mac_rfc7836_tc26_z_vector",),
        33,
        (33,),
        {"_import_gost28147_key": 33},
        signature=bytes.fromhex("be33f052"),
        decides=("C_Verify", "C_Sign"),
        refusal="xfailed",
    ),
    Control(
        "gost-raw",
        (f"{_GOST_SIGNATURE}::test_sign_verify_raw",),
        11,
        (12, 11),
        _GOST_PAIR,
        signature=b"a" * 64,
        refusal="xfailed",
    ),
    Control(
        "gost-hash",
        (f"{_GOST_SIGNATURE}::test_sign_verify_with_hash",),
        11,
        (12, 11),
        _GOST_PAIR,
        signature=b"a" * 64,
        refusal="xfailed",
    ),
    Control(
        "gost-hmac",
        (f"{_GOST_DIGEST}::test_hmac_sign_verify",),
        32,
        (32,),
        {"import_secret_key": 32},
        signature=GOSTR3411_HMAC_VALUE,
        decides=("C_Verify", "C_Sign"),
        refusal="xfailed",
    ),
    Control(
        "imported-rsa",
        (f"{_IMPORT}::test_imported_key_verifies_signature",),
        99,
        (99, 11, 12),
        {
            "gen_rsa_keypair_or_xfail": sized(RSA, 2048, (11, 12)),
            "read_attributes": {CKA_MODULUS: b"\x01\x01", CKA_PUBLIC_EXPONENT: b"\x03"},
            "rsa_public_key_from_attrs_or_xfail": None,
            "create_object": 99,
        },
    ),
)


def family_files(moved: MovedTests | None = None) -> list[str]:
    """The files of `FAMILY` where they are now, relative to the parent of ``testcases``."""
    return sorted({_now(name, moved).partition("::")[0] for name in FAMILY})


def _now(nodeid: str, moved: MovedTests | None) -> str:
    """``nodeid`` after the reviewed moves of whole test files."""
    return (moved or shipped_moved_tests()).new_nodeid(nodeid) or nodeid


def _load(root: Path, file: str) -> ModuleType:
    path = root / file.removeprefix("testcases/")
    if root == get_testcases_root():
        dotted = ".".join(path.relative_to(root).with_suffix("").parts)
        return importlib.import_module(f"pkcs11_check.testcases.{dotted}")
    spec = importlib.util.spec_from_file_location(f"copy_of_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_control(
    control: Control, answer: str, *, root: Path | None = None, moved: MovedTests | None = None
) -> list[str]:
    """Call the tests of ``control`` with ``answer``. Returns what is wrong, nothing if right."""
    root = root or get_testcases_root()
    found = []
    # The cases of one test share its body, so the body is called once.
    for nodeid in dict.fromkeys(without_parameters(_now(each, moved)) for each in control.covers):
        file, family, method = nodeid.split("::")
        body = getattr(getattr(_load(root, file), family)(), method)
        found += [f"{control.name} [{answer}]: {each}" for each in _call(body, control, answer)]
    return found


def _call(body: Any, control: Control, answer: str) -> list[str]:
    started: list[int] = []
    signed: list[bytes] = []
    verified: list[tuple[int, int]] = []
    cleaned: list[int] = []

    class Raw:
        def C_VerifyInit(self, session: int, _mech: Any, key: int) -> int:  # noqa: N802
            started.append(key)
            return int(CKR_MECHANISM_INVALID if answer == REFUSED else CKR_OK)

        def C_Verify(self, session: int, _data: Any, length: int, _sig: Any, width: int) -> int:  # noqa: N802
            verified.append((length, width))
            return int(CKR_SIGNATURE_INVALID if answer == "wrong C_Verify" else CKR_OK)

    def sign(_raw: Any, _session: int, _key: int, _mech: int, data: bytes, **_kw: Any) -> bytes:
        signed.append(data)
        return control.signature if answer != "wrong C_Sign" else bytes(len(control.signature))

    names = body.__func__.__globals__
    session = SimpleNamespace(raw=Raw(), sh=1, has_mechanism=lambda _name: True)
    classification.clear()
    with pytest.MonkeyPatch.context() as patch:
        patch.setitem(names, "sign_single", sign)
        patch.setitem(names, "destroy_quietly", lambda _raw, _session, key: cleaned.append(key))
        for name, result in control.doubles.items():
            assert name in names, f"{control.name}: the module of the test has no {name}"
            patch.setitem(names, name, lambda *_a, _result=result, **_kw: _result)
        outcome = _outcome(body, session)
    records = [(r.reason, r.operation, r.outcome) for r in classification.get_records()]
    classification.clear()

    expected: tuple[str, list[tuple[str, str | None, str]]]
    if answer == MATCH:
        expected = "passed", []
    elif answer == REFUSED:
        judged = [("not_operational", None, "xfail")]
        expected = control.refusal, judged if control.refusal == "xfailed" else []
    else:
        expected = "failed", [("wrong_result", answer.removeprefix("wrong "), "fail")]
    problems = []
    if (outcome, records) != expected:
        problems.append(f"expected {expected}, got {(outcome, records)}")
    calls = [] if answer == REFUSED else [(len(data), len(control.signature)) for data in signed]
    if len(signed) != 1 or started != [control.key] or verified != calls:
        problems.append(
            f"did not reach the call: {len(signed)} signature(s), C_VerifyInit with the keys "
            f"{started}, C_Verify with the lengths {verified}"
        )
    if tuple(cleaned) != control.cleaned:
        problems.append(f"destroyed {cleaned} and not {list(control.cleaned)}")
    return problems


def _outcome(body: Any, session: Any) -> str:
    try:
        body(session)
    except pytest.skip.Exception:
        return "skipped"
    except pytest.xfail.Exception:
        return "xfailed"
    except pytest.fail.Exception:
        return "failed"
    except CkrAssertionError as exc:
        return "unjudged" if exc.rv == CKR_MECHANISM_INVALID else f"error: {exc}"
    except Exception as exc:
        return f"error: {type(exc).__name__}: {exc}"
    return "passed"


def problems(
    collected: Iterable[str],
    *,
    controls: tuple[Control, ...] = CONTROLS,
    unreviewed: tuple[str, ...] = UNREVIEWED,
    root: Path | None = None,
    moved: MovedTests | None = None,
) -> list[str]:
    """Compare the ``testcases/...`` ids of the collected tests with the controls and run these."""
    classes = tuple(f"{_now(name, moved)}::" for name in FAMILY)
    tests = sorted(nodeid for nodeid in set(collected) if nodeid.startswith(classes))
    owners = Counter(_now(each, moved) for control in controls for each in control.covers)
    owners.update(_now(each, moved) for each in unreviewed)
    found = [f"{name[:-2]}: no test collected" for name in classes if not _any(tests, name)]
    for nodeid in tests:
        count = sum(owners[name] for name in {nodeid, without_parameters(nodeid)})
        if count != 1:
            found.append(f"{nodeid}: {'no control' if not count else f'{count} entries, not one'}")
    known = {name for nodeid in tests for name in (nodeid, without_parameters(nodeid))}
    stale = sorted(set(owners) - known)
    found += [f"{name}: has an entry, but is no collected test" for name in stale]
    for control in controls:
        if not control.covers:
            found.append(f"{control.name}: covers no test")
        if any(_now(each, moved) in stale for each in control.covers):
            continue
        for answer in control.answers:
            found += run_control(control, answer, root=root, moved=moved)
    return found


def _any(tests: list[str], prefix: str) -> bool:
    return any(nodeid.startswith(prefix) for nodeid in tests)
