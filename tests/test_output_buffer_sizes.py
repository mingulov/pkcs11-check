# ruff: noqa: N802 - the functions of a module
"""Output buffers that are too small, and one that is much too large, with faulty modules."""

from __future__ import annotations

import ctypes
import hashlib
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._probes import ckr_raw_buffer, large_output_buffer
from pkcs11_check.testcases._probes.session import ProbeContext
from pkcs11_check.testcases.ckr import test_ckr_raw_buffer as raw_buffer
from pkcs11_check.testcases.security import test_large_output_buffer as large
from pkcs11_check.testcases.security._boundary_values import requires_64bit_ck_ulong
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash
from tests._scripted_objects import ObjectStore, parse, through_the_call_layer
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True

#: Faults: the whole value in a buffer of one byte; the same and no error; only half of it later.
OVERRUN, OVERRUN_OK, FORGETS = "overrun", "overrun-ok", "forgets"


class Module(ObjectStore):
    """It has keys, and data objects unless ``refuses``."""

    def __init__(self, fault: str = "", *, refuses: int = 0) -> None:
        super().__init__(fault)
        self.refuses = refuses
        self.small_was_given = False

    def add(self, attributes: dict[int, bytes], out: Any, operation: str) -> int:
        if operation == "C_CreateObject" and self.refuses:
            return self.refuses
        return super().add(attributes, out, operation)

    def C_GenerateKeyPair(self, _s: int, _m: Any, *rest: Any) -> int:
        template, count, _private, _count, public, private = rest
        made = {
            int(ck.CKA_MODULUS): b"\xc1" + bytes(range(255)),
            int(ck.CKA_EC_POINT): b"\x04\x41\x04" + bytes(64),
        }
        self.add(parse(template, count) | made, public, "C_GenerateKeyPair")
        return self.add({}, private, "C_GenerateKeyPair")

    def C_GetAttributeValue(self, session: int, handle: int, template: Any, count: int) -> int:
        asked = template[0]
        value = self.objects[handle].get(int(asked.type), b"")
        if asked.pValue and asked.ulValueLen < len(value):
            self.small_was_given = True
            if self.fault in (OVERRUN, OVERRUN_OK):
                ctypes.memmove(asked.pValue, value, len(value))
                if self.fault == OVERRUN_OK:
                    asked.ulValueLen = len(value)
                    return 0
        elif asked.pValue and self.fault == FORGETS and self.small_was_given:
            asked.ulValueLen = len(value)
            ctypes.memset(asked.pValue, 0, len(value))
            return 0
        return super().C_GetAttributeValue(session, handle, template, count)


def _context(module: Any) -> ProbeContext:
    raw = through_the_call_layer(module)
    return ProbeContext(raw=raw, sh=1, slot_id=0, cleanup=lambda: None, module_path="")


@pytest.fixture(autouse=True)
def _nothing_before(monkeypatch: pytest.MonkeyPatch) -> None:
    clear_notes()
    for place in (ckr_raw_buffer, large_output_buffer):
        if hasattr(place, "mechanism_advertised"):
            monkeypatch.setattr(place, "mechanism_advertised", lambda *_args: True)


# --- Too small ------------------------------------------------------------------------------

_SMALL = ("get_attribute_value_guard", "get_modulus_guard", "get_ec_point_guard")


def _judge_small(
    module: Module,
    probe: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> str:
    ckr_raw_buffer._PROBES[probe](_context(module))
    output = capsys.readouterr().out
    monkeypatch.setattr(raw_buffer, "_run_probe", lambda _config, name: (0, output, ""))
    check = raw_buffer.TestAttributeBufferTooSmallGuards._check
    return outcome(lambda: check(None, probe))


@pytest.mark.parametrize("probe", _SMALL)
@pytest.mark.parametrize(
    ("fault", "wanted"), [("", "pass"), (OVERRUN, "fail"), (OVERRUN_OK, "fail"), (FORGETS, "fail")]
)
@pytest.mark.parametrize("refuses", [0, int(ck.CKR_ATTRIBUTE_VALUE_INVALID)])
def test_a_buffer_of_one_byte(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    probe: str,
    fault: str,
    wanted: str,
    refuses: int,
) -> None:
    """A module without data objects is tested as well, with the label of a key."""
    module = Module(fault, refuses=refuses)
    assert _judge_small(module, probe, monkeypatch, capsys) == wanted
    assert module.small_was_given
    assert not module.objects  # nothing stays in the token


def test_a_module_with_data_objects_makes_no_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = Module()
    monkeypatch.setattr(module, "C_GenerateKey", None)
    assert _judge_small(module, "get_attribute_value_guard", monkeypatch, capsys) == "pass"


def test_the_refusal_of_everything_is_told(capsys: pytest.CaptureFixture[str]) -> None:
    module = Module()
    refused = int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
    module.add = lambda *_args: refused  # type: ignore[method-assign]
    assert ckr_raw_buffer.labelled_object(_context(module), b"label") is None
    assert capsys.readouterr().out == f"SETUP_REFUSED:C_CreateObject:0x{refused:08x}\n"


# --- Much too large -------------------------------------------------------------------------

CLEARS, WRITES_BEHIND, WRONG_LENGTH, OTHER, LIMIT = "clears", "behind", "length", "other", "limit"
#: The second large call goes wrong; and every call, also with a small buffer.
LATER, ALWAYS = "later", "always"


class Digests(Module):
    """A digest; the faults show only if the buffer is large."""

    limit_code = int(ck.CKR_ARGUMENTS_BAD)
    large_calls = 0

    def C_DigestInit(self, *_args: Any) -> int:
        return 0

    def C_Digest(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:
        result = hashlib.sha256(ctypes.string_at(data, size)).digest()
        declared = length._obj.value
        self.large_calls += declared > 1 << 20
        fault = self.fault if declared > 1 << 20 else ""
        if fault == LIMIT:
            return self.limit_code
        if fault == CLEARS:
            ctypes.memset(out, 0, declared)
        if fault == WRITES_BEHIND:
            ctypes.memset(ctypes.addressof(out.contents) + 5000, 7, 100)
        wrong = fault == OTHER or self.fault == ALWAYS
        wrong = wrong or (fault == LATER and self.large_calls == 2)
        ctypes.memmove(out, bytes(32) if wrong else result, 32)
        length._obj.value = declared if fault == WRONG_LENGTH else 32
        return 0


def _judge_large(
    module: Any,
    which: str,
    capsys: pytest.CaptureFixture[str],
    size: int = large_output_buffer.LARGE,
) -> str:
    large_output_buffer.measure(which, _context(module), size)
    output = capsys.readouterr().out

    def judge() -> None:
        assert_subprocess_no_crash(0, output, "", context="x")
        large._judge(output, function="C_Digest", size=size)

    return outcome(judge)


@pytest.mark.parametrize(
    ("fault", "wanted"),
    [("", "pass"), (CLEARS, "pass"), (WRITES_BEHIND, "pass"), (WRONG_LENGTH, "fail")]
    + [(OTHER, "fail"), (LIMIT, "fail"), (LATER, "fail"), (ALWAYS, "fail")],
)
def test_a_buffer_of_64_mib(capsys: pytest.CaptureFixture[str], fault: str, wanted: str) -> None:
    assert _judge_large(Digests(fault), "digest", capsys) == wanted


_FOUR_GIB = 1 << 32


class CutsTheSize(Digests):
    """It keeps the declared size in a number of 32 bits, with a sign or without one."""

    def __init__(self, *, signed: bool) -> None:
        super().__init__()
        self.number = ctypes.c_int32 if signed else ctypes.c_uint32

    def C_Digest(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:
        if self.number(length._obj.value).value < 32:
            length._obj.value = 32
            return int(ck.CKR_BUFFER_TOO_SMALL)
        return super().C_Digest(_s, data, size, out, length)


@requires_64bit_ck_ulong
@pytest.mark.parametrize(
    ("signed", "size", "wanted"),
    [
        (False, _FOUR_GIB + 8, "fail"),
        (False, _FOUR_GIB + 65536, "pass"),  # what is left is enough by chance
        (True, _FOUR_GIB // 2 + 8, "fail"),
        (True, _FOUR_GIB + 8, "fail"),
    ],
)
def test_a_size_that_does_not_fit_in_32_bits(
    capsys: pytest.CaptureFixture[str], signed: bool, size: int, wanted: str
) -> None:
    assert _judge_large(CutsTheSize(signed=signed), "digest", capsys, size) == wanted
    told = [each.summary for each in C.get_records()]
    assert ["cut to 32 bits" in each for each in told] == ([True] if wanted == "fail" else [])


class ClearsTheRest(Digests):
    """First the result, then zeros in all the memory behind it. That memory is its own to use."""

    def C_Digest(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:
        declared = length._obj.value
        rv = super().C_Digest(_s, data, size, out, length)
        ctypes.memset(ctypes.addressof(out.contents) + 32, 0, declared - 32)
        return rv


@requires_64bit_ck_ulong
def test_a_module_may_clear_all_of_it(capsys: pytest.CaptureFixture[str]) -> None:
    """The same memory stands behind most of the region, and the result must not be lost there."""
    assert _judge_large(ClearsTheRest(), "digest", capsys, _FOUR_GIB + 8) == "pass"


@requires_64bit_ck_ulong
@pytest.mark.parametrize("fault", [WRONG_LENGTH, OTHER])
def test_a_wrong_result_in_more_than_4_gib(capsys: pytest.CaptureFixture[str], fault: str) -> None:
    assert _judge_large(Digests(fault), "digest", capsys, _FOUR_GIB + 8) == "fail"


class Signatures(Module):
    """ECDSA with a new nonce each time. ``fault``: zeros in the large buffer."""

    key = ec.generate_private_key(ec.SECP256R1())

    def C_GenerateKeyPair(self, *args: Any) -> int:
        point = self.key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        rv = super().C_GenerateKeyPair(*args)
        self.objects[args[-2]._obj.value][int(ck.CKA_EC_POINT)] = b"\x04\x41" + point
        return rv

    def C_SignInit(self, *_args: Any) -> int:
        return 0

    def C_Sign(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:
        digest = utils.Prehashed(hashes.SHA256())
        der = self.key.sign(ctypes.string_at(data, size), ec.ECDSA(digest))
        signature = b"".join(n.to_bytes(32) for n in utils.decode_dss_signature(der))
        zeros = self.fault == OTHER and length._obj.value > 1 << 20
        ctypes.memmove(out, bytes(64) if zeros else signature, 64)
        length._obj.value = 64
        return 0


@pytest.mark.parametrize(("fault", "wanted"), [("", "pass"), (OTHER, "fail")])
def test_each_signature_is_verified(
    capsys: pytest.CaptureFixture[str], fault: str, wanted: str
) -> None:
    assert _judge_large(Signatures(fault), "sign_ec", capsys) == wanted


@pytest.mark.parametrize(("slow_from", "calls"), [(-1.0, 1), (1e9, 3)])
def test_a_module_that_is_slow_with_the_large_buffer_gets_one_call(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    slow_from: float,
    calls: int,
) -> None:
    """It may send the whole buffer to another machine."""
    monkeypatch.setattr(large_output_buffer, "_SLOW_CALL_SECONDS", slow_from)
    module = Digests()
    assert _judge_large(module, "digest", capsys) == "pass"
    assert module.large_calls == calls


def test_what_is_changed_behind_the_result_is_told(capsys: pytest.CaptureFixture[str]) -> None:
    _judge_large(Digests(WRITES_BEHIND), "digest", capsys)
    assert any(
        "100 bytes behind the result were changed" in each.description for each in get_notes()
    )


@pytest.mark.parametrize("room", [int(ck.CKR_HOST_MEMORY), int(ck.CKR_DEVICE_MEMORY)])
def test_a_module_without_room(capsys: pytest.CaptureFixture[str], room: int) -> None:
    module = Digests(LIMIT)
    module.limit_code = room
    assert _judge_large(module, "digest", capsys) == "xfail"


@pytest.mark.parametrize("refuses", [0, int(ck.CKR_ATTRIBUTE_VALUE_INVALID)])
def test_a_large_buffer_for_an_attribute(capsys: pytest.CaptureFixture[str], refuses: int) -> None:
    module = Module(refuses=refuses)
    assert _judge_large(module, "attribute", capsys) == "pass"
    assert not module.objects


def test_the_refused_start_is_no_verdict_on_the_buffer(capsys: pytest.CaptureFixture[str]) -> None:
    module = Digests()
    module.C_DigestInit = lambda *_args: int(ck.CKR_MECHANISM_INVALID)  # type: ignore[method-assign]
    assert _judge_large(module, "digest", capsys) == "xfail"


@pytest.mark.parametrize(
    ("line", "words"),
    [
        ("PAGES:2/16384", ""),
        ("PAGES:16384/16384", "touched 16384 of 16384 pages"),
        ("SECONDS:0.000100/0.000200", ""),
        ("SECONDS:0.030000/0.060000", ""),  # a slow device, twice as slow by chance
        ("SECONDS:0.000100/0.090000", "takes much longer"),
    ],
)
def test_the_remarks(line: str, words: str) -> None:
    C.clear()
    lines = f"TARGET_RV:0x00000000\nLENGTH:32/32\nSAME:1\nBEHIND:0\n{line}\n"
    large._judge(lines, function="C_Digest")
    assert [words in each.description for each in get_notes()] == ([True] if words else [])
