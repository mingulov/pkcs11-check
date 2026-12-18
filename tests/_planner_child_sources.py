"""Literal child programs for planner tests with fixture-owned corpora.

The planner tests write these into their isolated temporary package. The
generated programs use the synthetic corpus set by the owning fixture.
"""

ACVP_ECDH_BRIDGE_SOURCE = (
    "from pkcs11_check.testcases.data import WYCHEPROOF_DIR\n"
    "def test_only():\n"
    '    assert (WYCHEPROOF_DIR / "ecdh_secp256r1_test.json").exists()\n'
)


ED25519_VECTOR_SOURCE = (
    "from pkcs11_check.testcases.data import WYCHEPROOF_DIR\n"
    "\n"
    'VECTOR = WYCHEPROOF_DIR / "ed25519_test.json"\n'
    "\n"
    "\n"
    "def test_wp_stub():\n"
    "    assert VECTOR\n"
)


HMAC_VECTOR_SHAPE_SOURCE = (
    "from pkcs11_check.testcases.data import WYCHEPROOF_DIR\n"
    "\n"
    'FILES = ["hmac_sha256_test.json", "hmac_sha512_test.json"]\n'
    "\n"
    "\n"
    "def test_wp_hmac_stub():\n"
    "    assert WYCHEPROOF_DIR and FILES\n"
)


RSA_PSS_GLOB_SOURCE = (
    "from pkcs11_check.testcases.data import WYCHEPROOF_DIR\n"
    "\n"
    'GLOB = list(WYCHEPROOF_DIR.glob("rsa_pss_*"))\n'
    "\n"
    "\n"
    "def test_wp_pss_stub():\n"
    "    assert GLOB is not None\n"
)
