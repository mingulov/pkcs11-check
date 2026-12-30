"""KMAC128 and KMAC256 (NIST SP 800-185) as a MAC and with an output of any length.

The draft of PKCS#11 3.3 gives them numbers. A module that has KMAC under numbers of its own
is tested with ``--vendor-mechanism KMAC_128=0x...``. More known answers are in
``wycheproof/test_wycheproof_kmac.py``.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from pkcs11_check.raw.draft33 import CKK_KMAC, CKM_KMAC128, CKM_KMAC256
from pkcs11_check.raw.pack import PackedMechanism, mech_kmac
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    get_mechanism_info,
    sign_multipart,
    sign_single,
    to_ubyte_buf,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_ULONG,
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF_SIGN,
    CKF_VERIFY,
    CKK_GENERIC_SECRET,
    CKM,
    CKR_ARGUMENTS_BAD,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases._draft import draft_mechanism_or_skip, require_refused
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._keccak import kmac
from pkcs11_check.testcases._kmac_examples import EXAMPLES, KEY, Example
from pkcs11_check.testcases._signature_policy import require_rejected, vendor_code_xfails
from pkcs11_check.testcases._xof import IN_PARTS, Xof
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    assert_correct,
    import_secret_key_negotiated,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.full, pytest.mark.key_is_a_means]

_DATA = b"pkcs11-check: a text that KMAC protects. " * 7
_CUSTOM = b"pkcs11-check"
_MECHANISMS = {128: (CKM_KMAC128, "KMAC_128"), 256: (CKM_KMAC256, "KMAC_256")}
_each = pytest.mark.parametrize("strength", (128, 256), ids=("KMAC128", "KMAC256"))


def _offered(rs: Any, strength: int, use: Any = None) -> CKM:
    mechanism, own_name = _MECHANISMS[strength]
    return draft_mechanism_or_skip(rs, mechanism, own_name, use=use)


@contextmanager
def _key(
    rs: Any, value: bytes = KEY, key_type: int = CKK_GENERIC_SECRET, **uses: bool
) -> Iterator[int]:
    attrs = {
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_SIGN: uses.get("sign", True),
        CKA_VERIFY: uses.get("verify", True),
    }
    key = import_secret_key_negotiated(
        rs, key_type, value, attrs=attrs, purpose="KMAC key", preserve_policy_attrs=True
    )
    try:
        yield key
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _param(mechanism: CKM, key: int, length: int, custom: bytes = _CUSTOM) -> PackedMechanism:
    return mech_kmac(mechanism, key_handle=key, mac_len=length, customization=custom or None)


def _sign(
    rs: Any, mechanism: CKM, key: int, data: bytes, length: int, custom: bytes = _CUSTOM
) -> bytes:
    param = _param(mechanism, key, length, custom)
    try:
        return sign_single(rs.raw, rs.sh, key, mechanism, data, mech_param=param)
    except CkrAssertionError as exc:
        xfail_if_known_ckr(
            exc,
            CIPHER_OP_RUNTIME_REJECT_RVS,
            f"{mechanism}: a MAC of {length} bytes is not operational",
        )
        raise


def _verify(
    rs: Any,
    mechanism: CKM,
    key: int,
    data: bytes,
    mac: bytes,
    length: int,
    custom: bytes = _CUSTOM,
) -> bool:
    param = _param(mechanism, key, length, custom)
    return verify_single(rs.raw, rs.sh, key, mechanism, data, mac, mech_param=param)


def _right(actual: bytes, expected: bytes, what: str, mechanism: CKM, operation: str) -> None:
    assert_correct(
        actual=actual,
        expected=expected,
        label=f"{mechanism}: {what}",
        operation=operation,
        mechanism=str(mechanism),
    )


@pytest.mark.parametrize("example", EXAMPLES, ids=lambda example: f"example{example.number}")
class TestExamplesOfNist:
    def test_mac(self, p11_raw_session: Any, example: Example) -> None:
        """C_Sign gives the value of the example, and C_Verify takes it."""
        rs = p11_raw_session
        mechanism = _offered(rs, example.strength, CKF_SIGN)
        expected = bytes.fromhex(example.kmac)
        with _key(rs) as key:
            mac = _sign(rs, mechanism, key, example.data, len(expected), example.custom)
            _right(mac, expected, f"example {example.number} of NIST", mechanism, "C_Sign")
            if not rs.has_mechanism_flag(int(mechanism), CKF_VERIFY):
                return
            args = (example.data, expected, len(expected), example.custom)
            require_verified(_verify(rs, mechanism, key, *args), mechanism=mechanism)

    @pytest.mark.parametrize("any_length", (True, False), ids=("any-length", "fixed-length"))
    @pytest.mark.usefixtures("_xof_functions")
    def test_output_in_parts(
        self, p11_raw_session: Any, example: Example, any_length: bool
    ) -> None:
        """C_DigestXof*: with the length 0 it is KMACXOF, with another length it is KMAC."""
        rs = p11_raw_session
        mechanism = _offered(rs, example.strength)
        expected = bytes.fromhex(example.kmac_xof if any_length else example.kmac)
        with _key(rs) as key:
            length = 0 if any_length else len(expected)
            xof = Xof(rs, mechanism, _param(mechanism, key, length, example.custom))
            xof.feed(example.data[:3], example.data[3:])
            output = xof.extract(5) + xof.final(len(expected) - 5)
        what = f"example {example.number} of NIST in parts"
        _right(output, expected, what, mechanism, "C_DigestXofExtract")


@pytest.fixture
def _xof_functions(p11_raw_session: Any) -> None:
    for name in IN_PARTS:
        if name not in p11_raw_session.raw.available_function_names():
            pytest.skip(f"{name} not available in this module")


@_each
class TestMac:
    @pytest.mark.parametrize("length", (16, 32, 33, 64, 200, 256))
    def test_every_length(self, p11_raw_session: Any, strength: int, length: int) -> None:
        """A module has to give between 16 and 256 bytes."""
        rs = p11_raw_session
        mechanism = _offered(rs, strength, CKF_SIGN)
        with _key(rs) as key:
            mac = _sign(rs, mechanism, key, _DATA, length)
        expected = kmac(strength, KEY, _DATA, length, _CUSTOM)
        _right(mac, expected, f"{length} bytes", mechanism, "C_Sign")

    @pytest.mark.parametrize("size", (1, 16, 64, 200))
    @pytest.mark.parametrize(
        "key_type", (CKK_GENERIC_SECRET, CKK_KMAC), ids=("generic-secret", "kmac")
    )
    def test_both_types_of_key(
        self, p11_raw_session: Any, strength: int, key_type: int, size: int
    ) -> None:
        """A key of each announced length, as CKK_GENERIC_SECRET or CKK_KMAC, gives the same MAC."""
        rs = p11_raw_session
        mechanism = _offered(rs, strength, CKF_SIGN)
        sizes = get_mechanism_info(rs.raw, rs.slot_id, int(mechanism))
        if size < sizes["min_key_size"] or 0 < sizes["max_key_size"] < size:
            pytest.skip(f"{mechanism}: a key of {size} bytes is outside the announced sizes")
        value = bytes(range(size))
        with _key(rs, value, key_type) as key:
            mac = _sign(rs, mechanism, key, _DATA, 32)
        expected = kmac(strength, value, _DATA, 32, _CUSTOM)
        _right(mac, expected, f"key of {size} bytes", mechanism, "C_Sign")

    @pytest.mark.parametrize("custom", (b"", b"x" * 300), ids=("none", "long"))
    def test_text_for_the_purpose(self, p11_raw_session: Any, strength: int, custom: bytes) -> None:
        """The customization string can be missing or longer than one block."""
        rs = p11_raw_session
        mechanism = _offered(rs, strength, CKF_SIGN)
        with _key(rs) as key:
            mac = _sign(rs, mechanism, key, _DATA, 32, custom)
        expected = kmac(strength, KEY, _DATA, 32, custom)
        what = f"customization string of {len(custom)} bytes"
        _right(mac, expected, what, mechanism, "C_Sign")

    def test_data_in_parts(self, p11_raw_session: Any, strength: int) -> None:
        rs = p11_raw_session
        mechanism = _offered(rs, strength, CKF_SIGN)
        with _key(rs) as key:
            param = _param(mechanism, key, 32)
            parts = (_DATA[:1], _DATA[1:170], _DATA[170:])
            try:
                mac = sign_multipart(rs.raw, rs.sh, key, mechanism, parts, mech_param=param)
            except CkrAssertionError as exc:
                xfail_if_known_ckr(
                    exc, CIPHER_OP_RUNTIME_REJECT_RVS, f"{mechanism}: no MAC of data in parts"
                )
                raise
        expected = kmac(strength, KEY, _DATA, 32, _CUSTOM)
        _right(mac, expected, "data in parts", mechanism, "C_SignFinal")

    @pytest.mark.parametrize("change", ("mac", "data", "custom", "cut", "longer"))
    def test_changed_mac(self, p11_raw_session: Any, strength: int, change: str) -> None:
        """C_Verify takes no MAC that belongs to other data, another purpose or another length.

        The length is part of the input of KMAC. So the first 16 bytes of a MAC of 32 bytes are
        no MAC of 16 bytes.
        """
        rs = p11_raw_session
        mechanism = _offered(rs, strength, CKF_VERIFY)
        mac = kmac(strength, KEY, _DATA, 32, _CUSTOM)
        data, custom, length = _DATA, _CUSTOM, 32
        with _key(rs) as key:
            require_verified(_verify(rs, mechanism, key, data, mac, 32), mechanism=mechanism)
            if change == "mac":
                mac = mac[:-1] + bytes([mac[-1] ^ 1])
            elif change == "data":
                data += b"!"
            elif change == "custom":
                custom += b"!"
            elif change == "cut":
                mac, length = mac[:16], 16
            else:
                mac += b"\x00"
            what = f"a KMAC that is not right ({change})"
            with vendor_code_xfails(what, mechanism=str(mechanism)):
                taken = _verify(rs, mechanism, key, data, mac, length, custom)
        require_rejected(taken, what=what, mechanism=str(mechanism))

    def test_length_zero_is_no_mac(self, p11_raw_session: Any, strength: int) -> None:
        """The length 0 means an output of any length, which C_Sign does not have."""
        rs = p11_raw_session
        mechanism = _offered(rs, strength, CKF_SIGN)
        with _key(rs) as key:
            rv = rs.raw.C_SignInit(rs.sh, _param(mechanism, key, 0).byref(), key)
            operation = "C_SignInit"
            if rv == CKR_OK:
                out, length = (CK_BYTE * 64)(), CK_ULONG(64)
                data = to_ubyte_buf(_DATA)
                rv = rs.raw.C_Sign(rs.sh, data, len(_DATA), out, length)
                operation = "C_Sign"
        require_refused(
            rv,
            (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD, CKR_SIGNATURE_LEN_RANGE),
            "a MAC of length 0",
            operation=operation,
            mechanism=mechanism,
        )

    def test_key_without_the_right_to_sign(self, p11_raw_session: Any, strength: int) -> None:
        """The key stands in the parameter, too. Neither place gives a right that it has not."""
        rs = p11_raw_session
        mechanism = _offered(rs, strength, CKF_SIGN)
        with _key(rs) as good, _key(rs, bytes(32), sign=False) as bad:
            for argument, where in ((bad, "in both places"), (good, "in the parameter")):
                rv = rs.raw.C_SignInit(rs.sh, _param(mechanism, bad, 32).byref(), argument)
                if rv == CKR_OK and argument == good:
                    out, length = (CK_BYTE * 32)(), CK_ULONG(32)
                    data = to_ubyte_buf(_DATA)
                    rv = rs.raw.C_Sign(rs.sh, data, len(_DATA), out, length)
                    if rv == CKR_OK and bytes(out) == kmac(strength, KEY, _DATA, 32, _CUSTOM):
                        return  # It used the key of the call, which may sign.
                codes = (CKR_KEY_FUNCTION_NOT_PERMITTED, CKR_MECHANISM_PARAM_INVALID)
                require_refused(
                    rv,
                    # Two different keys are already wrong together, and the draft names no code.
                    codes if argument == bad else (),
                    f"a key without CKA_SIGN {where}",
                    operation="C_SignInit",
                    mechanism=mechanism,
                )


@_each
@pytest.mark.usefixtures("_xof_functions")
def test_more_output_than_agreed(p11_raw_session: Any, strength: int) -> None:
    """With a fixed length all parts together have to give exactly this length."""
    rs = p11_raw_session
    mechanism = _offered(rs, strength)
    with _key(rs) as key:
        xof = Xof(rs, mechanism, _param(mechanism, key, 32)).feed(_DATA)
        first = xof.extract(20)
        _right(
            first,
            kmac(strength, KEY, _DATA, 32, _CUSTOM)[:20],
            "first part",
            mechanism,
            "C_DigestXofExtract",
        )
        rv = rs.raw.C_DigestXofExtract(rs.sh, (CK_BYTE * 20)(), 20)
    require_refused(
        rv,
        (),
        "more output than the agreed length",
        operation="C_DigestXofExtract",
        mechanism=mechanism,
    )
