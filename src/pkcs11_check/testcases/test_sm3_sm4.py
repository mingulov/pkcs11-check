"""SM3 and SM4, the hash and the block cipher of the Chinese standards GB/T 32905 and 32907.

PKCS#11 has no numbers for them, so the user names those of the module:
``--vendor-mechanism SM3=0x...``, and the same with ``SM4_KEY_GEN``, ``SM4_ECB``, ``SM4_CBC``,
``SM4_CTR``, ``SM4_GCM``, ``SM4_CCM`` and ``SM3_HMAC``. The parameters are taken to be those of the
AES and SHA-2 mechanisms with the same ending. The number of the key type is read from a key that
the module makes. `wycheproof/test_wycheproof_sm.py` has the last three.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check.classification import classify, set_mechanism
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_ctr
from pkcs11_check.raw.recipes import (
    decrypt_single,
    digest_multipart,
    digest_single,
    encrypt_single,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKF_DECRYPT, CKF_DIGEST, CKF_ENCRYPT, CKM
from pkcs11_check.testcases._sm4_key import own_mechanism_or_skip, sm4_key
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    assert_correct,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.full, pytest.mark.key_is_a_means]

_LONG = bytes(range(251)) * 4
#: The first two are examples of the standard. The others, computed with OpenSSL, end next to the
#: border of a block.
SM3_ANSWERS = [
    (b"abc", "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"),
    (b"abcd" * 16, "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"),
    (b"", "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"),
    (_LONG[:55], "a79cf9dcee3404abf7f769698201647fd9d3ff61d629d0f58bb4b5579a427db8"),
    (_LONG[:56], "62f7363b15f4de76dd925c493b9d6d00d4ba0ef2a1f334c1d0f13b293aeb40d1"),
    (_LONG[:119], "8f3ea392a89a7119982d6634660db1a95f35d68267a2235e3255998a857f4fbf"),
    (_LONG[:1000], "b38fc481302b502c3f2f6608d060c47c5b6bd8fd65e148b7cd3af4988245f48a"),
]

KEY = bytes.fromhex("0123456789abcdeffedcba9876543210")
IV = bytes(range(16))
_DATA = bytes(range(64))
_Packer = Callable[[CKM], PackedMechanism | None]
#: The mode with its parameter, the data and the answer. The first one is the example of the
#: standard, the others are computed with OpenSSL.
SM4_ANSWERS: dict[str, tuple[str, _Packer, bytes, str]] = {
    "ECB, standard": ("SM4_ECB", lambda _: None, KEY, "681edf34d206965e86b3e94f536e4246"),
    "ECB": (
        "SM4_ECB",
        lambda _: None,
        _DATA,
        "06989c613da668ad2a8df782e1a8f96a4b910651754b5553f10cfa0c8a09e9e5"
        "f42952cf94ac83688437c9b671d6c7fad55bfd68e7901219f41fab48427ab58d",
    ),
    "CBC": (
        "SM4_CBC",
        lambda mechanism: mech_bytes(mechanism, IV),
        _DATA,
        "2677f46b09c122cc975533105bd4a22ad9ee98830e69745c9827f934a19621f8"
        "db45a48645909eefda6bae89a72e659ba6394a4e05bd7cfe514852a2ab9a2d80",
    ),
    "CTR": (
        "SM4_CTR",
        lambda mechanism: mech_ctr(mechanism, 128, IV),
        _DATA[:37],
        "06999e6239a36eaa2284fd89eda5f7657f161f5854b6ea16c28809fe9d1db3053cfb70c3ee",
    ),
}


def _works(call: Callable[[], bytes], mechanism: CKM) -> bytes:
    """What the module makes of valid data, or an expected failure if it cleanly refuses."""
    try:
        return call()
    except CkrAssertionError as exc:
        xfail_if_known_ckr(
            exc, CIPHER_OP_RUNTIME_REJECT_RVS, f"{mechanism} is offered and not operational"
        )
        raise


@pytest.mark.parametrize("in_parts", [False, True], ids=["whole", "in parts"])
@pytest.mark.parametrize(
    ("message", "answer"), SM3_ANSWERS, ids=[f"{len(each)} bytes" for each, _ in SM3_ANSWERS]
)
def test_sm3(p11_raw_session: Any, message: bytes, answer: str, in_parts: bool) -> None:
    """The hash of a message with a known answer."""
    rs = p11_raw_session
    mechanism = own_mechanism_or_skip(rs, "SM3", CKF_DIGEST)
    operation = "C_DigestFinal" if in_parts else "C_Digest"
    set_mechanism(str(mechanism), operation=operation, expect_success=True)
    parts = [message[:1], message[1:60], message[60:]] if in_parts else []
    made = _works(
        lambda: (
            digest_multipart(rs.raw, rs.sh, mechanism, [part for part in parts if part])
            if in_parts
            else digest_single(rs.raw, rs.sh, mechanism, message)
        ),
        mechanism,
    )
    assert_correct(
        actual=made,
        expected=bytes.fromhex(answer),
        label=f"{mechanism}: hash of {len(message)} bytes",
        operation=operation,
        mechanism=str(mechanism),
    )


@pytest.mark.parametrize("encrypts", [True, False], ids=["encrypt", "decrypt"])
@pytest.mark.parametrize("name", SM4_ANSWERS)
def test_sm4(p11_raw_session: Any, name: str, encrypts: bool) -> None:
    """A key, data and a ciphertext that belong together, in both directions."""
    rs = p11_raw_session
    mode, parameter, data, answer = SM4_ANSWERS[name]
    mechanism = own_mechanism_or_skip(rs, mode, CKF_ENCRYPT if encrypts else CKF_DECRYPT)
    operation = "C_Encrypt" if encrypts else "C_Decrypt"
    set_mechanism(str(mechanism), operation=operation, expect_success=True)
    ciphertext = bytes.fromhex(answer)
    use, given, wanted = (
        (encrypt_single, data, ciphertext) if encrypts else (decrypt_single, ciphertext, data)
    )
    with sm4_key(rs, KEY) as key:
        packed = parameter(mechanism)
        made = _works(
            lambda: use(rs.raw, rs.sh, key, mechanism, given, mech_param=packed), mechanism
        )
    assert_correct(
        actual=made,
        expected=wanted,
        label=f"{mechanism}: known answer",
        operation=operation,
        mechanism=str(mechanism),
    )


def test_sm4_key_of_the_module(p11_raw_session: Any) -> None:
    """Two keys of the module encrypt, differ, and open what they have encrypted."""
    rs = p11_raw_session
    mechanism = own_mechanism_or_skip(rs, "SM4_ECB", CKF_ENCRYPT)
    set_mechanism(str(mechanism), operation="C_Encrypt", expect_success=True)
    sealed = []
    for _ in range(2):
        with sm4_key(rs) as key:
            sealed.append(
                _works(lambda: encrypt_single(rs.raw, rs.sh, key, mechanism, _DATA), mechanism)
            )
            opened = decrypt_single(rs.raw, rs.sh, key, mechanism, sealed[-1])
        assert_correct(
            actual=opened,
            expected=_DATA,
            label=f"{mechanism}: what the key encrypted",
            operation="C_Decrypt",
            mechanism=str(mechanism),
        )
    if sealed[0] == sealed[1] or _DATA in sealed:
        classify(
            "wrong_result",
            kind="crypto",
            label=f"{mechanism}: two keys",
            summary=f"{mechanism}: two new keys give the same ciphertext, or the data itself",
        )
