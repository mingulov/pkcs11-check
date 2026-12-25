"""sub_param_name renders integer mechanism params as numbers, not colliding constants."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check._plugin_selection import _build_one_stacked_string
from pkcs11_check.raw import pack_mechanisms
from pkcs11_check.raw.api import constant_name, mechanism_flag_name, sub_param_name
from pkcs11_check.raw.types_std import (
    CKD_SHA256_KDF,
    CKF_DERIVE,
    CKM_AES_GCM,
    CKM_PKCS5_PBKD2,
    CKM_SHA256,
    CKP_PKCS5_PBKD2_HMAC_SHA1,
    CKP_PKCS5_PBKD2_HMAC_SHA256,
)
from pkcs11_check.testcases.conftest import skip_unless_mechanism_flag


def test_integer_params_render_as_numbers_not_ckm() -> None:
    # value 16 == CKM_DSA_KEY_PAIR_GEN; an integer param must NOT decode to it
    for key in ("tagBits", "macLen", "nonceLen", "generatedIvBytes", "phFlag", "aes_key_bits"):
        assert sub_param_name(key, 16) == "16", key


def test_mechanism_valued_params_decode_to_ckm() -> None:
    from pkcs11_check.raw.api import ckm_name

    val = 0x00000041  # some real CKM value
    for key in ("hashAlg", "prfHashMechanism", "prfMechanism"):
        assert sub_param_name(key, val) == ckm_name(val), key


def test_prefix_unknown_value_is_hex_not_colliding_ckm() -> None:
    # mgf=16 is not a valid CKG_; must render hex, never CKM_DSA_KEY_PAIR_GEN
    assert constant_name(16, "CKG_") == "0x00000010"
    assert sub_param_name("mgf", 16) == "0x00000010"


@pytest.mark.parametrize(
    ("param", "value", "text"),
    [
        # CKM_RSA_PKCS_KEY_PAIR_GEN is 0, CKM_RSA_PKCS is 1.
        ("prf", CKP_PKCS5_PBKD2_HMAC_SHA1, "CKP_PKCS5_PBKD2_HMAC_SHA1"),
        ("prf", CKP_PKCS5_PBKD2_HMAC_SHA256, "CKP_PKCS5_PBKD2_HMAC_SHA256"),
        ("prf", 0x7777, "0x00007777"),
        ("kdfMechanism", CKD_SHA256_KDF, "CKD_SHA256_KDF"),
        ("DigestMechanism", CKM_SHA256, "CKM_SHA256"),
        ("aeadMechanism", CKM_AES_GCM, "CKM_AES_GCM"),
        ("signing", CKM_SHA256, "CKM_SHA256"),
        ("digest", CKM_SHA256, "CKM_SHA256"),
        ("underlying", CKM_SHA256, "CKM_SHA256"),
        ("hashAlg", CKM_SHA256, "CKM_SHA256"),
        ("macLen", 16, "16"),
    ],
)
def test_an_invoked_parameter_has_the_name_from_its_own_table(
    param: str, value: int, text: str
) -> None:
    assert sub_param_name(param, int(value)) == text
    built = _build_one_stacked_string(int(CKM_PKCS5_PBKD2), {param: int(value)})
    assert built == f"CKM_PKCS5_PBKD2[{param}={text}]"


def test_every_packed_parameter_that_names_a_mechanism_is_shown_as_one() -> None:
    """A new parameter with a mechanism, KDF, MGF or PRF in it needs its table."""
    source = Path(pack_mechanisms.__file__).parent.parent
    files = [Path(pack_mechanisms.__file__), *sorted((source / "testcases").rglob("test_*.py"))]
    names = {
        name
        for path in files
        for part in re.findall(
            r"sub_mechanisms\s*=\s*\{(.*?)\}", path.read_text(encoding="utf-8"), re.S
        )
        for name in re.findall(r'"(\w+)":', part)
    }
    assert {"prf", "hashAlg", "tagLen", "kdfMechanism"} <= names
    sha256 = int(CKM_SHA256)
    for name in names:
        shown = _build_one_stacked_string(sha256, {name: sha256})
        if re.search(r"mechanism|hash|mgf|kdf|prf|^(signing|digest|underlying)$", name, re.I):
            assert not shown.endswith(f"={sha256}]"), name
        else:
            assert shown.endswith(f"={sha256}]"), name


def test_a_missing_mechanism_flag_is_named_in_the_skip() -> None:
    rs = SimpleNamespace(has_mechanism_flag=lambda *_args: False)
    with pytest.raises(pytest.skip.Exception, match="lacks required capability CKF_DERIVE$"):
        skip_unless_mechanism_flag(rs, "CKM_ECDH1_DERIVE", int(CKF_DERIVE))


def test_the_flags_of_a_mechanism_have_names_of_their_own_family() -> None:
    # CKF_RW_SESSION is 2 and CKF_LOGIN_REQUIRED is 4 too.
    assert mechanism_flag_name(0x2) == "CKF_MESSAGE_ENCRYPT"
    assert mechanism_flag_name(0x4) == "CKF_MESSAGE_DECRYPT"
    assert mechanism_flag_name(0x08000000) == "0x08000000"
