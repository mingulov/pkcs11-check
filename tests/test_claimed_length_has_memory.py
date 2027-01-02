"""A test that claims a length for an attribute has so much memory behind it.

A module may copy a value before it looks at the size. With less memory than claimed, its crash
would be the fault of the test (docs/probe-soundness.md, "The decisive test").
"""

from __future__ import annotations

import ast
import os
import sys
from collections.abc import Callable
from ctypes import c_ubyte, c_void_p, cast
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import pkcs11_check.testcases as testcases
from pkcs11_check import classification
from pkcs11_check.core.quality_audit import classify_skip_reason
from pkcs11_check.raw.types_std import CKM_SHA256, CKR_ATTRIBUTE_VALUE_INVALID, CKR_OK
from pkcs11_check.testcases._probes import digest_length, honeypot, random_length
from pkcs11_check.testcases.security import conftest as security
from pkcs11_check.testcases.security import test_ffi_length_boundary
from pkcs11_check.testcases.security import test_scalar_attr_length_extended as subject
from tests._scripted_objects import ObjectStore, session

pytestmark = [
    pytest.mark.skipif(os.name != "posix", reason="needs mmap and a pipe"),
    pytest.mark.skipif(sys.maxsize < 1 << 32, reason="no process of 32 bits has 4 GiB for it"),
]


def _is_there(address: int) -> bool:
    """Whether the byte at ``address`` can be read. The kernel looks, so nothing crashes."""
    read, write = os.pipe()
    try:
        return os.write(write, (c_ubyte * 1).from_address(address)) == 1
    except OSError:
        return False
    finally:
        os.close(read)
        os.close(write)


class _Module(ObjectStore):
    """Refuses every template, and notes the claimed values that are not all there."""

    def __init__(self) -> None:
        super().__init__()
        self.claimed: list[tuple[int, bool]] = []

    def C_CreateObject(self, _session: int, template: Any, count: int, _out: Any) -> int:  # noqa: N802
        for each in template[:count]:
            start, length = cast(each.pValue, c_void_p).value or 0, int(each.ulValueLen)
            if length > 1 << 20:
                places = (0, 4096, length // 2, length - 1)
                self.claimed.append((length, all(_is_there(start + place) for place in places)))
        return int(CKR_ATTRIBUTE_VALUE_INVALID)


_PUBLIC = subject.TestRsaPublicKeyAttrOverlong().test_rsa_pub_attr_wild_oversized_in_create
_PRIVATE = subject.TestRsaPrivatePartOversize().test_rsa_private_part_wild_oversized_in_create
_SCALAR = subject.TestWildOversizedAttrInCreate()
CASES: dict[str, Callable[[Any], None]] = {
    "public exponent": lambda rs: _PUBLIC(rs, subject.CKA_PUBLIC_EXPONENT, "public_exponent"),
    "modulus": lambda rs: _PUBLIC(rs, subject.CKA_MODULUS, "modulus"),
    "prime 1": lambda rs: _PRIVATE(rs, subject.CKA_PRIME_1, "prime_1"),
    "prime 2": lambda rs: _PRIVATE(rs, subject.CKA_PRIME_2, "prime_2"),
    "exponent 1": lambda rs: _PRIVATE(rs, subject.CKA_EXPONENT_1, "exponent_1"),
    "bool": _SCALAR.test_wild_oversized_bool_attr,
    "number": _SCALAR.test_wild_oversized_ulong_attr,
}


def _run(
    case: Callable[[Any], None], monkeypatch: pytest.MonkeyPatch, free: int | None = None
) -> _Module:
    module = _Module()
    monkeypatch.setattr(subject, "free_memory", lambda: free)
    monkeypatch.setattr(subject, "require_import", lambda *_args: None)
    monkeypatch.setattr(subject, "fail_if_left_over", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(subject, "skip_unless_create_object_supported", lambda _rs: None)
    case(session(module))
    return module


@pytest.mark.parametrize("name", CASES)
def test_all_of_the_claimed_bytes_can_be_read(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    module = _run(CASES[name], monkeypatch)

    assert module.claimed == [(0xFFFFFFFF, True)]


def test_without_so_much_memory_there_is_no_call(monkeypatch: pytest.MonkeyPatch) -> None:
    def none(_length: int) -> Any:
        raise honeypot.HoneypotUnavailable("no room")

    monkeypatch.setattr(subject, "demand_zero_region", none)

    with pytest.raises(pytest.skip.Exception, match="4294967295 bytes of memory.*no room"):
        _run(CASES["modulus"], monkeypatch)


@pytest.mark.parametrize("name", CASES)
def test_a_module_may_copy_the_value_several_times(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Up to 21 GB were measured for one call. Without them the system ends the process."""
    with pytest.raises(pytest.skip.Exception, match="24 GiB of free memory.*23 GiB are free"):
        _run(CASES[name], monkeypatch, free=(24 << 30) - 1)

    assert _run(CASES[name], monkeypatch, free=24 << 30).claimed


def test_the_next_user_of_the_memory_finds_zeros(monkeypatch: pytest.MonkeyPatch) -> None:
    _run(CASES["modulus"], monkeypatch)

    assert bytes(honeypot.demand_zero_region(4096).ptr[:16]) == bytes(16)


@pytest.mark.parametrize(
    "run",
    [
        lambda ctx: digest_length._run_digest(ctx, {"mech_id": int(CKM_SHA256)}),
        lambda ctx: digest_length._run_hmac_sha256(ctx, {}),
        lambda ctx: random_length._run_seed_random(ctx, {"length": (1 << 32) + 8}),
    ],
    ids=["digest", "hmac", "seed"],
)
def test_a_region_smaller_than_the_input_is_not_used(
    run: Callable[[Any], None],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """With a limit for the address space only the small region can be made."""
    asked: list[str] = []

    class Module:
        def __getattr__(self, name: str) -> Any:
            def call(*args: Any) -> int:
                asked.append(name)
                for given in args:
                    if type(given).__name__ == "CArgObject" and hasattr(given._obj, "value"):
                        given._obj.value = given._obj.value or 1
                return int(CKR_OK)

            return call

    monkeypatch.setattr(honeypot, "_HONEYPOT_SIZES", (1 << 30,))
    monkeypatch.setattr(honeypot, "_honeypot_ptr", None)

    run(SimpleNamespace(raw=Module(), sh=1))

    assert not {"C_Digest", "C_Sign", "C_SeedRandom"} & set(asked)
    assert "SETUP_XFAIL:demand-zero honeypot allocation failed" in capsys.readouterr().out


def test_no_test_gives_an_attribute_a_length_of_its_own() -> None:
    """Only a helper that also has the memory may say how long a value is."""
    package = Path(testcases.__file__).parent
    claims = [
        f"{path.relative_to(package)}:{node.lineno}"
        for path in sorted(package.rglob("*.py"))
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Attribute) and node.attr == "explicit_value"
    ]

    assert claims == []


@pytest.mark.parametrize(
    ("said", "outcome"),
    [
        ("demand-zero honeypot allocation failed: [Errno 12] Cannot allocate memory", "skip"),
        ("demand-zero honeypot needs POSIX mmap (unavailable on this platform)", "skip"),
        ("HMAC key import rejected: CKR_GENERAL_ERROR", "xfail"),
    ],
)
@pytest.mark.parametrize("judge", ["probe", "length"])
def test_no_memory_for_a_probe_is_no_result_about_the_module(
    said: str, outcome: str, judge: str
) -> None:
    """Nobody asked the module anything then. A set-up that it refused is a result."""
    stdout = f"SETUP_XFAIL:{said}\n"
    wanted = {"skip": pytest.skip.Exception, "xfail": pytest.xfail.Exception}[outcome]
    with pytest.raises(wanted, match=said[:11]) as caught:
        if judge == "probe":
            security.assert_subprocess_no_crash(0, stdout, "", context="C_X")
        else:
            test_ffi_length_boundary._classify_unhonorable_length_outcome(
                0, stdout, "", reject_rvs=(), label_op="C_X", test_id="x"
            )
    if outcome == "skip":
        assert classify_skip_reason(str(caught.value)) == "framework_constraint"
    classification.clear()
