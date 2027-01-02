"""One valid message for a mechanism and a function of the message API, with all that it needs.

The registry gives the key and the parameter, as for the classic functions. A message to decrypt
or to verify comes from the host, or from `C_Encrypt` or `C_Sign` of the module.
"""

from __future__ import annotations

import ctypes
import os
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import byref
from dataclasses import dataclass
from typing import Any, NamedTuple

import pytest

from pkcs11_check.raw.nonce_units import settle_the_unit
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    output_of,
    sign_single,
    to_ubyte_buf,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_TOKEN,
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKF_END_OF_MESSAGE,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKF_SIGN,
    CKF_VERIFY,
    CKM,
    CKR_OK,
)
from pkcs11_check.testcases import _generated_iv as generated_iv
from pkcs11_check.testcases._mechanism_requirements import skip_otp
from pkcs11_check.testcases._message_operation import end_message, start_message
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases._x931 import data_to_sign
from pkcs11_check.testcases.conftest import AEAD_CHANGED_DATA_RVS
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    gen_symmetric_key,
    generate_key_for_encrypt,
    generate_key_for_sign,
    get_test_plaintext_bytes,
    make_mech_param_or_skip,
)
from pkcs11_check.testcases.test_mech_message import (
    _AEAD_DATA,
    _AEAD_MESSAGES,
    _AEAD_TEXT,
    _is_aead_message,
    _judge_message_start,
    _sealed_message,
)

_TAG_LEN = 16
#: More than any signature and its message here.
_ROOM = 1 << 16


class Direction(NamedTuple):
    """One of the four kinds of messages. ``name`` is the word in the names of its functions."""

    name: str
    flag: int
    #: The flag of the classic functions that do the same.
    classic: int

    @property
    def init(self) -> str:
        return f"C_Message{self.name}Init"

    @property
    def message(self) -> str:
        return f"C_{self.name}Message"

    @property
    def begin(self) -> str:
        return f"C_{self.name}MessageBegin"

    @property
    def next(self) -> str:
        return f"C_{self.name}MessageNext"

    @property
    def final(self) -> str:
        return f"C_Message{self.name}Final"


ENCRYPT = Direction("Encrypt", int(CKF_MESSAGE_ENCRYPT), int(CKF_ENCRYPT))
DECRYPT = Direction("Decrypt", int(CKF_MESSAGE_DECRYPT), int(CKF_DECRYPT))
SIGN = Direction("Sign", int(CKF_MESSAGE_SIGN), int(CKF_SIGN))
VERIFY = Direction("Verify", int(CKF_MESSAGE_VERIFY), int(CKF_VERIFY))
DIRECTIONS = (ENCRYPT, DECRYPT, SIGN, VERIFY)


class Parameter(NamedTuple):
    """What a call gets as its parameter: a pointer and a length."""

    pointer: Any
    length: int


#: The IV or nonce in the structures of the registry, and its length unless it is an array.
_IV_FIELDS = {"cb": "", "iv": "", "pIv": "ulIvLen", "pNonce": "ulNonceBits"}

NOTHING = Parameter(None, 0)


@dataclass
class MessageCase:
    """A key, a parameter and a message that are right for ``direction``."""

    rs: Any
    entry: MechEntry
    direction: Direction
    key: int
    #: The key for the opposite operation.
    partner: int
    packed: PackedMechanism
    #: The input of the call, and for a verification the signature of it.
    data: bytes
    signature: bytes = b""
    #: The right output if everybody has to get the same one.
    expected: bytes | None = None
    is_aead: bool = False

    @property
    def name(self) -> str:
        return f"CKM_{self.entry.mech_name}"

    @property
    def parameter(self) -> Parameter:
        """The parameter of the start, as an argument for the message."""
        return Parameter(self.packed.ck.pParameter, int(self.packed.ck.ulParameterLen))

    @property
    def iv_alone(self) -> Parameter | None:
        """The IV or nonce out of the structure of the start: what a message "typically" takes."""
        params = self.packed.params
        for name, length in _IV_FIELDS.items():
            field = getattr(params, name, None)
            if isinstance(field, ctypes.Array):
                return Parameter(ctypes.cast(field, ctypes.c_void_p), ctypes.sizeof(field))
            if field is not None and length:
                size = int(getattr(params, length))
                return Parameter(field, size // 8 if length.endswith("Bits") else size)
        return None

    def start(self) -> None:
        init = self.direction.init
        rv = start_message(self.rs.raw, self.rs.sh, init, self.packed, self.key)
        _judge_message_start(rv, init, self.name)

    def end(self) -> int:
        return end_message(self.rs.raw, self.rs.sh, self.direction.final)

    def _call(self, function: str, parameter: Parameter, *more: Any) -> tuple[int, bytes]:
        """One call that has the whole message; ``more`` are the last arguments."""
        given: tuple[Any, ...] = (to_ubyte_buf(self.data), len(self.data))
        whole = function == self.direction.message
        if whole and self.direction in (ENCRYPT, DECRYPT):
            given = self._associated() + given
        call = getattr(self.rs.raw, function)
        if self.direction is VERIFY:
            signature = to_ubyte_buf(self.signature), len(self.signature)
            return int(call(self.rs.sh, *parameter, *given, *signature)), b""
        out, length = (ctypes.c_ubyte * _ROOM)(), CK_ULONG(_ROOM)
        rv = int(call(self.rs.sh, *parameter, *given, out, byref(length), *more))
        return rv, output_of(function, rv, out, length.value)

    def _associated(self) -> tuple[Any, int]:
        return (to_ubyte_buf(_AEAD_DATA), len(_AEAD_DATA)) if self.is_aead else (None, 0)

    def one(self, parameter: Parameter) -> tuple[int, bytes]:
        """The message in an operation of its own: the answer to it, and its output."""
        self.start()
        try:
            return self._call(self.direction.message, parameter)
        finally:
            self.end()

    def in_parts(self, parameter: Parameter) -> tuple[str, int]:
        """The same with Begin and one Next: the last function that was called, and its answer."""
        begin, following = self.direction.begin, self.direction.next
        crypts = self.direction in (ENCRYPT, DECRYPT)
        self.start()
        try:
            more = self._associated() if crypts else ()
            rv = int(getattr(self.rs.raw, begin)(self.rs.sh, *parameter, *more))
            if rv != CKR_OK:
                return begin, rv
            last = (int(CKF_END_OF_MESSAGE),) if crypts else ()
            return following, self._call(following, parameter, *last)[0]
        finally:
            self.end()

    def is_right(self, output: bytes) -> bool | None:
        """Whether ``output`` is right for the parameter of the start. None if nobody can tell."""
        rs, mechanism = self.rs, CKM(self.entry.mech_id)
        if self.direction is VERIFY:
            return True
        if self.expected is not None:
            raw = self.entry.config is not None and self.entry.config.input_constraint
            if raw == "raw_block":  # the padding of raw RSA stays there as zeros
                return output.lstrip(b"\0") == self.expected.lstrip(b"\0")
            return output == self.expected
        opposite = DECRYPT if self.direction is ENCRYPT else VERIFY
        if self.is_aead or not self.entry.flags & opposite.classic:
            return None
        try:
            if opposite is VERIFY:
                return verify_single(
                    rs.raw,
                    rs.sh,
                    self.partner,
                    mechanism,
                    self.data,
                    output,
                    mech_param=self.packed,
                )
            back = decrypt_single(
                rs.raw, rs.sh, self.partner, mechanism, output, mech_param=self.packed
            )
        except CkrAssertionError as exc:
            if exc.rv in AEAD_CHANGED_DATA_RVS:
                return False
            if not is_clean_refusal(exc):
                raise
            return None
        if self.entry.config is not None and self.entry.config.input_constraint == "raw_block":
            return back.lstrip(b"\0") == self.data.lstrip(b"\0")
        return back == self.data


def _genuine(case: MessageCase) -> MessageCase:
    """The same with an input that C_Encrypt or C_Sign made, for the opposite direction."""
    rs, mechanism, direction = case.rs, CKM(case.entry.mech_id), case.direction
    if direction in (ENCRYPT, SIGN):
        return case
    opposite = ENCRYPT if direction is DECRYPT else SIGN
    function = f"C_{opposite.name}"
    if not case.entry.flags & opposite.classic:
        pytest.skip(f"{case.name}: no message for {direction.message}, {function} is not offered")
    make = encrypt_single if direction is DECRYPT else sign_single
    try:
        made = make(rs.raw, rs.sh, case.partner, mechanism, case.data, mech_param=case.packed)
    except CkrAssertionError as exc:
        if not is_clean_refusal(exc):
            raise
        pytest.skip(f"{case.name}: no message for {direction.message}, {function} refused it")
    if direction is DECRYPT:
        case.data, case.expected = made, case.data
    else:
        case.signature = made
    return case


def _aead_case(rs: Any, entry: MechEntry, direction: Direction) -> MessageCase:
    config = entry.config
    assert config is not None and config.key_type is not None
    aead = _AEAD_MESSAGES[config.param_recipe.style]
    key, value = generated_iv.key_with_value(
        rs,
        int(config.key_type),
        {CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True},
        f"{entry.mech_name} message key",
        lambda: gen_symmetric_key(rs, entry, config),
    )
    nonce = os.urandom(aead.nonce_len)
    packed = aead.message(CKM(entry.mech_id), nonce)
    case = MessageCase(rs, entry, direction, key, key, packed, _AEAD_TEXT, is_aead=True)
    if direction is DECRYPT:
        try:
            sealed = _sealed_message(rs, entry, aead, key, value, nonce)
            if sealed is None:
                pytest.skip(f"{case.name}: nobody can make a message for C_DecryptMessage")
        except BaseException:
            destroy_quietly(rs.raw, rs.sh, key)
            raise
        storage, _length = packed.buffer_storage(aead.tag_buffer)
        ctypes.memmove(storage, sealed[-_TAG_LEN:], _TAG_LEN)
        case.data, case.expected = sealed[:-_TAG_LEN], _AEAD_TEXT
    return case


@contextmanager
def message_case(rs: Any, entry: MechEntry, direction: Direction) -> Iterator[MessageCase]:
    """A valid message for ``entry``, or a skip that says what is missing."""
    config = entry.config
    assert config is not None
    skip_otp(entry)
    if direction in (ENCRYPT, DECRYPT) and _is_aead_message(entry):
        case = _aead_case(rs, entry, direction)
        try:
            settle_the_unit(case.packed, direction.message, lambda: case.one(case.parameter)[0])
            yield case
        finally:
            destroy_quietly(rs.raw, rs.sh, case.key)
        return
    packed = make_mech_param_or_skip(entry) or mech_simple(CKM(entry.mech_id))
    if direction in (ENCRYPT, DECRYPT):
        first, second = generate_key_for_encrypt(rs, entry, config)
        data = get_test_plaintext_bytes()
    else:
        first, second = generate_key_for_sign(rs, entry, config)
        data = data_to_sign(config, b"one message of an operation")
    keys = (first, first if second is None else second)
    if direction in (DECRYPT, VERIFY):
        keys = keys[::-1]
    try:
        yield _genuine(MessageCase(rs, entry, direction, *keys, packed, data))
    finally:
        for key in dict.fromkeys(keys):
            destroy_quietly(rs.raw, rs.sh, key)
