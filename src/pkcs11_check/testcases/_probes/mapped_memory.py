"""Probe: the same call with its input and output in ordinary memory and in mapped memory.

The child of ``security/test_mapped_memory.py``. ``params["function"]`` is a key of `OFFERS`, and
``params["mechanisms"]`` has those of its mechanisms that the token can use. One process makes
all calls of a function. Before each request it prints which one comes, so that a crash has a
name, and afterwards the answer:

  TRIES:<json>   -- mechanism, way (`WAYS`) and place (`PLACES`)
  ANSWER:<json>  -- the function that answered last, its code, the output of all calls, and
                    whether the input is another one now

A mechanism that fails in ordinary memory has no answer for that, and is left out. ``NO_PAGES:``
says that the system refused memory of this kind.
"""

from __future__ import annotations

import ctypes
import json
from collections.abc import Sequence
from ctypes import byref
from typing import Any, NamedTuple

from pkcs11_check.raw import types_std
from pkcs11_check.raw.bootstrap import close_session_quietly, open_session
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.recipes import (
    RSAUsage,
    gen_ec_keypair,
    gen_rsa_keypair,
    gen_secret_key,
    output_bytes,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKR_OK,
)
from pkcs11_check.testcases._aes_modes import AES_MODES, AES_MODES_IN_PARTS, AES_WHOLE_BLOCKS
from pkcs11_check.testcases._probes._closed_pages import (
    ODD_ADDRESS,
    PAGE_BEFORE,
    PAGE_BEHIND,
    ClosedPages,
    PagesRefusedError,
)
from pkcs11_check.testcases._probes.session import (
    Level,
    ProbeContext,
    probe_main,
    replace_session,
)
from pkcs11_check.testcases._usable_sizes import gen_aes_key

_SIGNATURES = ("SHA256_HMAC", "SHA256_RSA_PKCS", "ECDSA_SHA256")
#: What each function is tried with: mechanisms of which the bytes go different ways in a module.
OFFERS: dict[str, tuple[str, ...]] = {
    "C_Digest": ("SHA256", "SHA512", "SHA3_256"),
    "C_Sign": _SIGNATURES,
    "C_Verify": _SIGNATURES,
    "C_Encrypt": tuple(AES_MODES),
    "C_Decrypt": tuple(AES_MODES),
}
#: How the key of a mechanism is made, if it is no AES key.
GENERATION = {
    "SHA256_HMAC": "GENERIC_SECRET_KEY_GEN",
    "SHA256_RSA_PKCS": "RSA_PKCS_KEY_PAIR_GEN",
    "ECDSA_SHA256": "EC_KEY_PAIR_GEN",
}
#: The ways of a request: one call, or several of the Update function and a Final.
ONE_CALL, IN_PARTS = WAYS = ("one call", "parts")
#: Where input and output are. Of the last one the standard promises nothing.
ORDINARY, READ_ONLY, TWICE = "ordinary memory", "read-only", "mapped-twice"
#: The odd address comes first: the data in front of a closed page mostly have one as well.
PLACES = (ODD_ADDRESS, PAGE_BEHIND, PAGE_BEFORE, READ_ONLY)

#: The first one fits no block and no word, and its parts do not either.
_ANY_LENGTH = bytes((7 * each + each // 251) % 256 for each in range(1003))
_BLOCKS = bytes((7 * each + each // 251) % 256 for each in range(1040))
#: The same memory twice: more than any input and output of this probe.
_SHARED = 1 << 16


class Memory:
    """Places for the input and the output of one request."""

    def __init__(self, place: str, pages: ClosedPages) -> None:
        self._place, self._pages = place, pages
        self._same: Any = None
        self._inputs: list[tuple[Any, bytes]] = []

    def input(self, data: bytes) -> Any:
        if self._place == TWICE:
            array, self._same = self._pages.twice(_SHARED)
            ctypes.memmove(array, data, len(data))
            return array
        if self._place == ORDINARY:
            array = to_ubyte_buf(data)
        elif self._place == READ_ONLY:
            array = self._pages.place(PAGE_BEHIND, len(data), data, read_only=True)
        else:
            array = self._pages.place(self._place, len(data), data)
        self._inputs.append((array, data))
        return array

    def output(self, size: int) -> Any:
        if self._same is not None:
            array, self._same = self._same, None
            return array
        if self._place in (ORDINARY, READ_ONLY, TWICE):
            return to_ubyte_buf(bytes(size))
        return self._pages.place(self._place, size)

    def changed(self) -> bool:
        """Whether the module has written to an input, which shall only be read."""
        return any(bytes(array)[: len(data)] != data for array, data in self._inputs)


class Answer(NamedTuple):
    function: str
    rv: int
    output: bytes


class Request(NamedTuple):
    """One operation with all its data."""

    function: str
    mechanism: PackedMechanism
    key: int | None
    data: bytes
    #: Where the parts of the data end, in the way `IN_PARTS`.
    cuts: tuple[int, int]
    #: Only for C_Verify.
    signature: bytes = b""


class _Caller:
    """Makes the calls of one request, and adds up their outputs."""

    def __init__(self, ctx: ProbeContext, memory: Memory, rooms: list[int], *, asks: bool) -> None:
        self._ctx, self._memory = ctx, memory
        #: The size of each output buffer: what the module asked for in ordinary memory.
        self._rooms, self._asks = (rooms if asks else list(rooms)), asks
        self.answer = Answer("", int(CKR_OK), b"")

    def call(self, name: str, *given: bytes, has_output: bool) -> bool:
        """Call the function ``name`` with each of ``given``. Returns whether it worked."""
        function = getattr(self._ctx.raw, name)
        args: list[Any] = [self._ctx.sh]
        for data in given:
            args += [self._memory.input(data), len(data)]
        made = b""
        if not has_output:
            rv = int(function(*args))
        else:
            length = CK_ULONG(0)
            if self._asks:
                rv = int(function(*args, None, byref(length)))
                if rv != CKR_OK:
                    self.answer = Answer(name, rv, self.answer.output)
                    return False
                self._rooms.append(length.value)
            room = self._rooms[-1] if self._asks else self._rooms.pop(0)
            out, length = self._memory.output(room), CK_ULONG(room)
            rv = int(function(*args, out, byref(length)))
            if rv == CKR_OK:
                made = output_bytes(name, out, length.value)
        self.answer = Answer(name, rv, self.answer.output + made)
        return rv == CKR_OK


def _make(
    ctx: ProbeContext, request: Request, way: str, memory: Memory, rooms: list[int], *, asks: bool
) -> Answer:
    """The request with its data in ``memory``. With ``asks`` the sizes go into ``rooms``."""
    name, signature = request.function, [request.signature] if request.signature else []
    key = [] if request.key is None else [request.key]
    started = getattr(ctx.raw, f"{name}Init")(ctx.sh, request.mechanism.byref(), *key)
    if started != CKR_OK:
        return Answer(f"{name}Init", int(started), b"")
    caller = _Caller(ctx, memory, rooms, asks=asks)
    returns = name != "C_Verify"
    if way == ONE_CALL:
        caller.call(name, request.data, *signature, has_output=returns)
        return caller.answer
    first, second = request.cuts
    for part in (request.data[:first], request.data[first:second], request.data[second:]):
        if not caller.call(f"{name}Update", part, has_output=name in ("C_Encrypt", "C_Decrypt")):
            return caller.answer
    caller.call(f"{name}Final", *signature, has_output=returns)
    return caller.answer


class _Keys:
    """One key of each kind, for all mechanisms that can use it."""

    def __init__(self, ctx: ProbeContext) -> None:
        self._ctx = ctx
        self._made: dict[str, tuple[int, int]] = {}

    def of(self, mechanism: str) -> tuple[int, int]:
        """The key to encrypt or verify with, and the one to decrypt or sign with."""
        kind = "AES" if mechanism.startswith("AES") else mechanism
        if kind not in self._made:
            self._made[kind] = self._make(kind)
        return self._made[kind]

    def _make(self, kind: str) -> tuple[int, int]:
        raw, sh = self._ctx.raw, self._ctx.sh
        assert sh is not None
        if kind == "SHA256_RSA_PKCS":
            return gen_rsa_keypair(raw, sh, 2048, usage=RSAUsage.SIGN)
        if kind == "ECDSA_SHA256":
            return gen_ec_keypair(raw, sh, encode_named_curve_parameters("secp256r1"))
        if kind == "AES":
            key = gen_aes_key(raw, sh, 256)
        else:
            wanted = {CKA_TOKEN: False, CKA_VALUE_LEN: 32, CKA_SIGN: True, CKA_VERIFY: True}
            key = gen_secret_key(raw, sh, CKM_GENERIC_SECRET_KEY_GEN, wanted)
        return key, key


def _in_ordinary_memory(ctx: ProbeContext, request: Request) -> bytes:
    """The output of a request that only prepares another one."""
    answer = _make(ctx, request, ONE_CALL, Memory(ORDINARY, ClosedPages()), [], asks=True)
    expect_rv(answer.rv, CKR_OK, context=answer.function, operation=answer.function)
    return answer.output


def _request(ctx: ProbeContext, function: str, mechanism: str, keys: _Keys) -> Request:
    if mechanism in AES_MODES:
        data = _BLOCKS if mechanism in AES_WHOLE_BLOCKS else _ANY_LENGTH
        key, _ = keys.of(mechanism)
        made = Request("C_Encrypt", AES_MODES[mechanism], key, data, (512, 528))
        if function == "C_Encrypt":
            return made
        return made._replace(function=function, data=_in_ordinary_memory(ctx, made))
    packed = mech_simple(getattr(types_std, f"CKM_{mechanism}"))
    cuts = (507, 520)
    if function == "C_Digest":
        return Request(function, packed, None, _ANY_LENGTH, cuts)
    public, private = keys.of(mechanism)
    signs = Request("C_Sign", packed, private, _ANY_LENGTH, cuts)
    if function == "C_Sign":
        return signs
    return Request(function, packed, public, _ANY_LENGTH, cuts, _in_ordinary_memory(ctx, signs))


def _told(ctx: ProbeContext, request: Request, answer: Answer, keys: _Keys) -> str:
    """The output as text. Each ECDSA signature is another one: of that, whether it is valid."""
    if answer.rv != CKR_OK or request.function != "C_Sign":
        return answer.output.hex()
    if request.mechanism.ck.mechanism != types_std.CKM_ECDSA_SHA256:
        return answer.output.hex()
    public, _ = keys.of("ECDSA_SHA256")
    checks = request._replace(function="C_Verify", key=public, signature=answer.output)
    checked = _make(ctx, checks, ONE_CALL, Memory(ORDINARY, ClosedPages()), [], asks=True)
    return "valid" if checked.rv == CKR_OK else "not valid"


def _start_again(ctx: ProbeContext) -> _Keys:
    """A new session without the operation that a refused call may have left, and without keys."""
    old = ctx.sh
    assert ctx.slot_id is not None and old is not None
    new = open_session(ctx.raw, ctx.slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION)
    close_session_quietly(ctx.raw, old)  # the last one would end the login
    replace_session(ctx, new)
    return _Keys(ctx)


def _ways(function: str, mechanism: str) -> Sequence[str]:
    single = function in ("C_Encrypt", "C_Decrypt") and mechanism not in AES_MODES_IN_PARTS
    return WAYS[:1] if single else WAYS


def measure(ctx: ProbeContext, function: str, mechanisms: Sequence[str]) -> None:
    """Make the calls and print what they did."""
    pages, keys = ClosedPages(), _Keys(ctx)
    refused: CkrAssertionError | None = None
    measured, worked = False, []

    def made(request: Request, mechanism: str, way: str, place: str, rooms: list[int]) -> bool:
        which: dict[str, Any] = {"mechanism": mechanism, "way": way, "place": place}
        memory = Memory(place, pages)
        print(f"TRIES:{json.dumps(which)}", flush=True)
        answer = _make(ctx, request, way, memory, rooms, asks=place == ORDINARY)
        if place == ORDINARY:
            expect_rv(answer.rv, CKR_OK, context=answer.function, operation=answer.function)
        which |= {"function": answer.function, "rv": answer.rv, "changed": memory.changed()}
        which["output"] = _told(ctx, request, answer, keys)
        print(f"ANSWER:{json.dumps(which)}", flush=True)
        return answer.rv == CKR_OK

    for mechanism in mechanisms:
        for way in _ways(function, mechanism):
            rooms: list[int] = []
            try:
                request = _request(ctx, function, mechanism, keys)
                made(request, mechanism, way, ORDINARY, rooms)
            except CkrAssertionError as exc:
                # The tests of this mechanism judge that.
                refused = refused or exc
                keys = _start_again(ctx)
                continue
            measured = True
            if all(made(request, mechanism, way, place, rooms) for place in PLACES):
                worked.append((mechanism, way, rooms))
            else:
                keys = _start_again(ctx)
    # At the end, because this one may crash and say nothing about the module.
    if function in ("C_Digest", "C_Encrypt", "C_Decrypt"):
        for mechanism, way, rooms in worked:
            request = _request(ctx, function, mechanism, keys)
            if not made(request, mechanism, way, TWICE, rooms):
                keys = _start_again(ctx)
    if not measured and refused is not None:
        raise refused


def _run(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    try:
        measure(ctx, str(extra["function"]), [str(each) for each in extra["mechanisms"]])
    except PagesRefusedError as error:
        print(f"NO_PAGES:{error}", flush=True)


if __name__ == "__main__":
    probe_main(_run, level=Level.LOGIN, bad_arguments=False)
