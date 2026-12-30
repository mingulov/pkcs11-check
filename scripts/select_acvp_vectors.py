#!/usr/bin/env python3
"""Copy a small choice of NIST ACVP vectors for key derivation into the package.

The files of ACVP for these functions have up to 26 MB each, and a test needs a few rows of
them. The choice is by rule, not by hand: the first row that fits, with short inputs.

Usage: python scripts/select_acvp_vectors.py DIRECTORY
where DIRECTORY is .../gen-val/json-files of a checkout of usnistgov/ACVP-Server.
"""

from __future__ import annotations

import json
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

DATA = Path("src/pkcs11_check/testcases/data")
Row = dict[str, Any]


def rows(directory: Path, name: str) -> Iterator[tuple[Row, Row]]:
    """Each test of a set as (group, inputs and outputs)."""
    prompt, answers = (
        json.loads((directory / name / file).read_text(encoding="utf-8"))["testGroups"]
        for file in ("prompt.json", "expectedResults.json")
    )
    expected = {test["tcId"]: test for group in answers for test in group["tests"]}
    for group in prompt:
        for test in group["tests"]:
            yield group, {**expected[test["tcId"]], **test}


def whole_bytes(group: Row) -> bool:
    """Whether each length in the group is one of whole bytes, as PKCS#11 needs it."""
    return all(size % 8 == 0 for name, size in group.items() if name.endswith("Length"))


def ike(directory: Path) -> list[Row]:
    found = {
        1: list(rows(directory, "kdf-components-IKEv1-1.0")),
        2: list(rows(directory, "kdf-components-ikev2-1.0")),
    }
    chosen = []
    for hash_name in ("SHA-1", "SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512"):
        for kind in ("psk", "dsa", "v2"):
            fitting = [
                test
                for group, test in found[2 if kind == "v2" else 1]
                if group["hashAlg"] == hash_name
                and group.get("authenticationMethod", "v2") == kind
                and whole_bytes(group)
                # A module may refuse an HMAC key with less than 112 bits.
                and group.get("preSharedKeyLength", 112) >= 112
            ]
            if not fitting:
                continue  # ACVP has no such row for this hash
            test = min(fitting, key=lambda row: sum(len(str(value)) for value in row.values()))
            chosen.append(
                {"id": f"IKE{'v2' if kind == 'v2' else 'v1'}-tc{test['tcId']}"}
                | {"kind": kind, "hash": hash_name}
                | {f"{name}_hex": test[name].lower() for name in test if name != "tcId"}
            )
    return chosen


def ssh(directory: Path) -> list[Row]:
    """For each hash one shared secret whose first bit is 1, and one whose first bit is 0.

    SSH writes a number with a 0 byte in front if its first bit is 1. The keys for AES-256 are
    longer than the output of the first two hashes.
    """
    chosen = {}
    for group, test in rows(directory, "kdf-components-ssh-1.0"):
        if group["cipher"] == "AES-256":
            high_bit = test["k"][8:10] == "00"
            chosen.setdefault(
                (group["hashAlg"], high_bit),
                {"id": f"SSH-tc{test['tcId']}", "hash": group["hashAlg"], "high_bit": high_bit}
                | {f"{name}_hex": test[name].lower() for name in test if name != "tcId"},
            )
    return [chosen[kind] for kind in sorted(chosen)]


def tls(directory: Path) -> list[Row]:
    chosen = []
    for name in ("kdf-components-tls-1.0", "TLS-v1.2-KDF-RFC7627"):
        seen = set()
        for group, test in rows(directory, name):
            kind = group.get("tlsVersion", "v1.2"), group["hashAlg"]
            if group["keyBlockLength"] != 1024 or kind in seen:
                continue
            seen.add(kind)
            chosen.append(
                {
                    "id": f"{name}-tc{test['tcId']}",
                    "version": kind[0],
                    "hash": kind[1],
                    "extended": "sessionHash" in test,
                }
                | {f"{field}_hex": test[field].lower() for field in test if field != "tcId"}
            )
    return chosen


def ecdh_cofactor(directory: Path) -> list[Row]:
    """Curves with the cofactor 2: only there the result differs from plain ECDH."""
    chosen = []
    for name in ("KAS-ECC-CDH-Component-1.0", "KAS-ECC-CDH-Component-Sp800-56Ar3"):
        # The key of the implementation under test is only in this file.
        path = directory / name / "internalProjection.json"
        for group in json.loads(path.read_text(encoding="utf-8"))["testGroups"]:
            if group["curve"] == "P-192":
                continue
            test = group["tests"][0]
            fields = ("privateIut", "publicServerX", "publicServerY", "z")
            chosen.append(
                {"id": f"{name}-tc{test['tcId']}", "curve": group["curve"]}
                | {f"{field}_hex": test[field].lower() for field in fields}
            )
    return chosen


def ecdsa(directory: Path) -> list[Row]:
    """A right and a wrong signature for each hash that no other vector goes with."""
    chosen, seen = [], set()
    for group, test in rows(directory, "ECDSA-SigVer-1.0"):
        curve, hash_name, valid = group["curve"], group["hashAlg"], test["testPassed"]
        wanted = curve == "P-256" and (
            hash_name in ("SHA-1", "SHA2-224") or hash_name.startswith("SHA3-")
        )
        # A digest that is much shorter than the order of the curve.
        wanted |= (curve, hash_name, valid) == ("P-521", "SHA2-224", True)
        if not wanted or (curve, hash_name, valid) in seen:
            continue
        seen.add((curve, hash_name, valid))
        chosen.append(
            {
                "id": f"ECDSA-SigVer-1.0-tc{test['tcId']}",
                "curve": curve,
                "hash": hash_name,
                "valid": valid,
            }
            | {f"{name}_hex": test[name].lower() for name in ("message", "qx", "qy", "r", "s")}
        )
    return chosen


def rsa_primitives(directory: Path) -> list[Row]:
    """The bare private operation, with a key as an exponent and with one for the CRT."""
    chosen = []
    for name, data, result in (
        ("RSA-SignaturePrimitive-2.0", "message", "signature"),
        ("RSA-DecryptionPrimitive-Sp800-56Br2", "ct", "pt"),
    ):
        path = directory / name / "internalProjection.json"
        for group in json.loads(path.read_text(encoding="utf-8"))["testGroups"]:
            if group["modulo"] != 2048:
                continue
            test = next(test for test in group["tests"] if test["testPassed"])
            chosen.append(
                {
                    "id": f"{name}-tc{test['tcId']}",
                    "operation": "sign" if result == "signature" else "decrypt",
                    "input_hex": test[data].lower(),
                    "expected_hex": test[result].lower(),
                }
                | {f"{field}_hex": test[field].lower() for field in ("n", "e", "d", "p", "q")}
            )
    return chosen


SELECTIONS = {
    "ike": (ike, "kdf-components-IKEv1-1.0 and kdf-components-ikev2-1.0"),
    "ssh_kdf": (ssh, "kdf-components-ssh-1.0"),
    "tls_kdf": (tls, "kdf-components-tls-1.0 and TLS-v1.2-KDF-RFC7627"),
    "ecdh_cofactor": (ecdh_cofactor, "KAS-ECC-CDH-Component"),
    "ecdsa": (ecdsa, "ECDSA-SigVer-1.0"),
    "rsa_primitives": (rsa_primitives, "RSA-SignaturePrimitive and RSA-DecryptionPrimitive"),
}


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    directory = Path(sys.argv[1])
    pinned = tomllib.loads((DATA / "sources.toml").read_text(encoding="utf-8"))["acvp"]
    for name, (select, sets) in SELECTIONS.items():
        content = {
            "source": f"NIST ACVP, {pinned['repo']} at {pinned['commit']}: {sets}",
            "license": pinned["license"],
            "made_by": "scripts/select_acvp_vectors.py",
            "vectors": select(directory),
        }
        path = DATA / "acvp_selection" / f"{name}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
        print(f"{path}: {len(content['vectors'])} vectors, {path.stat().st_size} bytes")


if __name__ == "__main__":
    main()
