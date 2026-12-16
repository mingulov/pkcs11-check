"""Static evidence for shipped and adapted test sources, without imports or datasets."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.core.corpus_witness import acvp_dependencies

SUITE = Path(__file__).resolve().parents[1] / "src/pkcs11_check/testcases/acvp"


def test_package_direct_loader_shapes_are_resolvable() -> None:
    sources = {
        file.relative_to(SUITE).as_posix(): acvp_dependencies(file.read_text(encoding="utf-8"))
        for file in SUITE.rglob("test_*.py")
    }
    assert not {f: d.unresolved for f, d in sources.items() if d.unresolved}
    assert sources["test_acvp_ecdh.py"].pairs == ()
    assert sources["aes/test_xts.py"].pairs == ("ACVP-AES-XTS-1.0", "ACVP-AES-XTS-2.0")
    assert sources["test_acvp_ecdsa.py"].pairs == tuple(
        sorted(
            (
                "ECDSA-SigVer-FIPS186-5",
                "DetECDSA-SigGen-FIPS186-5",
                "ECDSA-SigGen-FIPS186-5",
                "ECDSA-SigGen-1.0",
                "ECDSA-KeyGen-FIPS186-5",
                "ECDSA-KeyGen-1.0",
            )
        )
    )
    assert sources["test_acvp_hmac.py"].pairs == tuple(
        sorted(
            f"HMAC-{name}-2.0"
            for name in (
                "SHA2-224",
                "SHA2-256",
                "SHA2-384",
                "SHA2-512",
                "SHA2-512-224",
                "SHA2-512-256",
                "SHA3-224",
                "SHA3-256",
                "SHA3-384",
                "SHA3-512",
            )
        )
    )
    assert "SHA-1-1.0" not in sources["test_acvp_hash.py"].pairs
    assert "SHAKE-256-1.0" in sources["test_acvp_hash.py"].pairs
    assert "SHA3-384-2.0" in sources["test_acvp_sha3.py"].pairs


def test_references_require_actual_calls_and_resolve_per_loop() -> None:
    data = acvp_dependencies("""
from example import load_acvp_vectors as read
# load_acvp_vectors("COMMENT-1.0")
A = {"LABEL-1.0": "not a directory"}
B = {"B-1.0": ("CKM",)}
for name, (mechanism,) in B.items():
    read(name)
for name in ["C-1.0", "D-1.0"]:
    read(name)
other.load_acvp_vectors(algorithm="SHA-1-1.0")
_load_internal_vectors("G-1.0")
""")
    assert data.pairs == ("B-1.0", "C-1.0", "D-1.0", "SHA-1-1.0")
    assert data.projections == ("G-1.0",)
    assert not data.unresolved


@pytest.mark.parametrize("expr", ["OTHER", "some_call()", "f'ACVP-UNKNOWN-{kind}'", "**other"])
def test_a_known_call_does_not_certify_an_unresolved_one(expr: str) -> None:
    data = acvp_dependencies(f"load_acvp_vectors('KNOWN')\nload_acvp_vectors({expr})")
    assert data.pairs == ("KNOWN",)
    assert data.unresolved == ("load_acvp_vectors",)
