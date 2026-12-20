"""Exact public input shapes for the shared comparison and extended digest groups."""

import hashlib
from dataclasses import dataclass
from typing import Literal

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import digest_multipart, digest_single
from pkcs11_check.raw.types_std import CKM
from pkcs11_check.testcases.characterization._digest import observe_digest
from pkcs11_check.testcases.characterization._measure import RecordProperty

type DigestShape = Literal["single", "multipart"]
type Profile = Literal["common", "extended"]


@dataclass(frozen=True)
class DigestFamily:
    mechanism: CKM
    hash_name: str
    absorption_bytes: int


def run_vector(
    s: RawSession,
    record_property: RecordProperty,
    family: DigestFamily,
    *,
    chunks: tuple[bytes, ...],
    shape: DigestShape,
    profile: Profile,
    vector_name: str,
) -> None:
    """Compare provider output to the host stdlib for one exact public byte string."""
    message = b"".join(chunks)
    expected = hashlib.new(family.hash_name, message).digest()

    def run() -> bytes:
        if shape == "single":
            return digest_single(s.raw, s.sh, family.mechanism, message)
        return digest_multipart(s.raw, s.sh, family.mechanism, chunks)

    observe_digest(
        s,
        record_property,
        mechanism=family.mechanism,
        chunks=chunks,
        shape=shape,
        profile=profile,
        oracle_id=f"python-hashlib-{family.hash_name}-{vector_name}",
        check_method="independent_implementation",
        expected=expected,
        run_digest=run,
    )


def compare_abc(
    s: RawSession, record_property: RecordProperty, family: DigestFamily, shape: DigestShape
) -> None:
    """Two call shapes for an identical public message; no duplicates by vector."""
    run_vector(
        s,
        record_property,
        family,
        chunks=(b"abc",) if shape == "single" else (b"a", b"bc"),
        shape=shape,
        profile="common",
        vector_name="abc",
    )


def compare_boundary(
    s: RawSession,
    record_property: RecordProperty,
    family: DigestFamily,
    offset: int,
) -> None:
    """Exact adjacent lengths around the block/rate; fixed nonempty split."""
    length = family.absorption_bytes + offset
    message = bytes(range(length))
    split = family.absorption_bytes // 2
    run_vector(
        s,
        record_property,
        family,
        chunks=(message[:split], message[split:]),
        shape="multipart",
        profile="extended",
        vector_name=f"ascending-{length}",
    )
