"""Offline byte admission for the single reviewed Debian SoftHSM profile.

This verifies archive signatures, package bytes and a static native closure.
Nothing in this module loads those bytes, initializes a token, or grants a
pytest fixture. A separately reviewed embedded framework runtime is needed.
"""

from __future__ import annotations

import hashlib
import io
import lzma
import os
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError

PROFILE = "debian-13.8-amd64-softhsm-2.6.1-3-file"
RELEASE_SHA256 = "bfacad4ca61899ce20d4a0d439f29339f66541561b67506364efb88e27dee870"
INDEX_SHA256 = "be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412"
_KEYRINGS = {
    "debian-archive-trixie-stable.pgp": (
        "abced156a22aa8683b228299ac35c1ea51515eef900cec0e562f56716dfe3915"
    ),
    "debian-archive-trixie-automatic.pgp": (
        "8dbd0029697f8c9b009eeb9a153c6536b62ca031fa0a5b4cec74e8d718fccef6"
    ),
}
_SIGNATURES = {
    "04B54C3CDCA79751B16BC6B5225629DF75B188BD",
    "41587F7DB8C774BCCF131416762F67A0B2C39DE4",
}
_INDEX_NAME = "main/binary-amd64/Packages.xz"
_DEBIAN_LIBDIR = "./usr/lib/x86_64-linux-gnu/"
_LOADER = "ld-linux-x86-64.so.2"
_MODULE = "libsofthsm2.so"
_TOOL = "softhsm2-util"
_ENV = {"LC_ALL": "C"}


@dataclass(frozen=True)
class _Package:
    name: str
    version: str
    directory: str
    file: str
    sha256: str

    @property
    def archive_path(self) -> str:
        return f"pool/main/{self.directory}/{self.file}"


@dataclass(frozen=True)
class _Member:
    package: str
    tar_path: str
    target: str
    sha256: str


@dataclass(frozen=True)
class VerifiedDebianInputs:
    """Read-only byte evidence; explicitly not a runnable capsule."""

    profile: str
    files: tuple[tuple[str, str], ...]
    status: str = "verified-provider-inputs-runtime-held"


_PACKAGES = (
    _Package(
        "libc6",
        "2.41-12+deb13u5",
        "g/glibc",
        "libc6_2.41-12+deb13u5_amd64.deb",
        "b59b0625cd1a791375d40dab23a4d5d3d0641e3d0a773501becdc3725b7f99cf",
    ),
    _Package(
        "libgcc-s1",
        "14.2.0-19",
        "g/gcc-14",
        "libgcc-s1_14.2.0-19_amd64.deb",
        "3c71917b490d1a17aed43196a2787a256ecf060526cdb20216a74bedc061b150",
    ),
    _Package(
        "libsofthsm2",
        "2.6.1-3",
        "s/softhsm2",
        "libsofthsm2_2.6.1-3_amd64.deb",
        "4931f3edf4d41da0938d24db121a9e4be4be1dbc3cd475b45a86a65c6a9f8af3",
    ),
    _Package(
        "libssl3t64",
        "3.5.9-1~deb13u1",
        "o/openssl",
        "libssl3t64_3.5.9-1~deb13u1_amd64.deb",
        "ffefb9af363e0e4592251b2533eb06453c8e470f7772e40263c4b2129251a6d5",
    ),
    _Package(
        "libstdc++6",
        "14.2.0-19",
        "g/gcc-14",
        "libstdc++6_14.2.0-19_amd64.deb",
        "ab1fa05837aa7a92aae748fd07a18a35f7d18bb4a71c4724fe2bbf0e32089de0",
    ),
    _Package(
        "libzstd1",
        "1.5.7+dfsg-1",
        "libz/libzstd",
        "libzstd1_1.5.7+dfsg-1_amd64.deb",
        "2f6a2aeacfc925eba8b00ac9139bc4bfccf8cacb09eb93de067074b26948eef9",
    ),
    _Package(
        "softhsm2",
        "2.6.1-3",
        "s/softhsm2",
        "softhsm2_2.6.1-3_amd64.deb",
        "a70c3f46f4ab7b4ed7857217c8f429f1665e2f133d113c41d3994ab2662c3d6c",
    ),
    _Package(
        "zlib1g",
        "1:1.3.dfsg+really1.3.1-1+deb13u1",
        "z/zlib",
        "zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb",
        "8c27c342230503b73dfde629642c3b352e87b554e06d60cf58772f236a305ceb",
    ),
)

_MEMBERS = (
    _Member(
        "softhsm2",
        "./usr/bin/softhsm2-util",
        "softhsm2-util",
        "fef5ae8856a28ea74ceeffb191b8d3016289ba1076623bc2e90cf4456d29d940",
    ),
    _Member(
        "libsofthsm2",
        _DEBIAN_LIBDIR + "softhsm/libsofthsm2.so",
        "libsofthsm2.so",
        "f2c19104e9b4b52681f224e07ff35b02982cde2ddac5c5afc851e37262f753fd",
    ),
    _Member(
        "libc6",
        _DEBIAN_LIBDIR + "ld-linux-x86-64.so.2",
        "ld-linux-x86-64.so.2",
        "8642358c60bdf4579911381070c69cc7b1a447809b73d483ce799c4421609d21",
    ),
    _Member(
        "libc6",
        _DEBIAN_LIBDIR + "libc.so.6",
        "libc.so.6",
        "cc7377e8816cefadbb4ee083f5387f67a4a883d90bc273160842a6ac075af662",
    ),
    _Member(
        "libssl3t64",
        _DEBIAN_LIBDIR + "libcrypto.so.3",
        "libcrypto.so.3",
        "a4e00ad0bb09d820ba5c41672567e965d4ca03153f7842751ef243355a569805",
    ),
    _Member(
        "libgcc-s1",
        _DEBIAN_LIBDIR + "libgcc_s.so.1",
        "libgcc_s.so.1",
        "30c61ab012a4241bed033725a09b61f5fdd3bb7df95ee852d0b096520524c7af",
    ),
    _Member(
        "libc6",
        _DEBIAN_LIBDIR + "libm.so.6",
        "libm.so.6",
        "6d567d53e895273ca14a1f9dc164fc6c8d39aed2f60aa46a733c2784228915f3",
    ),
    _Member(
        "libstdc++6",
        _DEBIAN_LIBDIR + "libstdc++.so.6.0.33",
        "libstdc++.so.6",
        "972bb2a18b71140dab0240f8a1f68ab3fb1d56bcd4c4f824a91b70888faf5a00",
    ),
    _Member(
        "zlib1g",
        _DEBIAN_LIBDIR + "libz.so.1.3.1",
        "libz.so.1",
        "6c13931760210e8b391b63a337dfe4071346c4ad6e3827694edb7b6989bb16dd",
    ),
    _Member(
        "libzstd1",
        _DEBIAN_LIBDIR + "libzstd.so.1.5.7",
        "libzstd.so.1",
        "27f07c9a49c2c956bcfb64cd4712976586a66facbf15fc7f09bc37413b5f2b21",
    ),
)


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


@contextmanager
def _dir(path: Path) -> Iterator[int]:
    """Walk components without following symlinks, including the final directory."""
    path = path.absolute()
    if path == Path("/") or ".." in path.parts:
        raise CapsuleTransportError("Select a dedicated local Debian input directory.")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for segment in path.parts[1:]:
            child = os.open(segment, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _read(root: int, name: str, bound: int) -> bytes:
    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=root)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= bound:
            raise CapsuleTransportError("A requested input is not a bounded regular file.")
        with open(f"/proc/self/fd/{fd}", "rb") as stream:
            data = stream.read(bound + 1)
            after = os.fstat(stream.fileno())
        if len(data) != before.st_size or (before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise CapsuleTransportError("An exact Debian input changed while being read.")
        return data
    finally:
        os.close(fd)


def _invoke(tool: str, args: list[str], directory: Path, *, seconds: int = 20) -> bytes:
    task = subprocess.run(
        [f"/usr/bin/{tool}", *args],
        cwd=directory,
        env=_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        timeout=seconds,
    )
    if task.returncode != 0:
        raise CapsuleTransportError(f"The fixed Debian verification tool {tool} refused its input.")
    return task.stdout


def _authenticate_release(release: bytes, scratch: Path) -> bytes:
    (scratch / "InRelease").write_bytes(release)
    args = []
    with _dir(Path("/usr/share/keyrings")) as root:
        for name, digest in _KEYRINGS.items():
            key = _read(root, name, 32 * 1024)
            if _sha256(key) != digest:
                raise CapsuleTransportError("Installed Debian signing keyring differs from review.")
            (scratch / name).write_bytes(key)
            args += ["--keyring", name]
    signer_output = _invoke(
        "sqv",
        [
            *args,
            "--signatures",
            "2",
            "--not-before",
            "2026-11-21T00:00:00Z",
            "--not-after",
            "2026-11-22T00:00:00Z",
            "--cleartext",
            "--output",
            "verified",
            "InRelease",
        ],
        scratch,
    )
    if set(signer_output.decode("ascii").split()) != _SIGNATURES:
        raise CapsuleTransportError("The reviewed Debian release signers did not both verify.")
    return (scratch / "verified").read_bytes()


def _index_reference(release: bytes) -> tuple[str, int]:
    text = release.decode("utf-8")
    expected = {"Origin: Debian", "Suite: stable", "Version: 13.8", "Codename: trixie"}
    if not expected.issubset(text.splitlines()):
        raise CapsuleTransportError(
            "The authenticated release is not the reviewed Debian snapshot."
        )
    value = None
    in_sha256 = False
    for line in text.splitlines():
        if not line.startswith(" "):
            in_sha256 = line == "SHA256:"
        elif in_sha256:
            parts = line.split()
            if len(parts) == 3 and parts[-1] == _INDEX_NAME:
                if value is not None or parts[0] != INDEX_SHA256:
                    raise CapsuleTransportError("Ambiguous or incorrect signed index digest.")
                value = (parts[0], int(parts[1]))
    if value is None or not 0 < value[1] <= 16 * 1024**2:
        raise CapsuleTransportError(
            "The signed Debian index reference is missing or out of bounds."
        )
    return value


def _index_packages(index: bytes, packages: tuple[_Package, ...] = _PACKAGES) -> dict[str, int]:
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=256 * 1024**2)
    decoded = decoder.decompress(index, max_length=128 * 1024**2)
    if not decoder.eof or decoder.unused_data:
        raise CapsuleTransportError("Compressed Debian index is incomplete or exceeds bounds.")
    expected = {p.name: p for p in packages}
    sizes: dict[str, int] = {}
    for entry in decoded.split(b"\n\n"):
        values: dict[str, str] = {}
        for line in entry.splitlines():
            if line.startswith((b" ", b"\t")):
                continue
            key, separator, val = line.partition(b": ")
            if separator and key in {
                b"Package",
                b"Architecture",
                b"Version",
                b"Filename",
                b"SHA256",
                b"Size",
            }:
                key_text = key.decode("ascii")
                if key_text in values:
                    raise CapsuleTransportError("Duplicate Debian package index field.")
                values[key_text] = val.decode("ascii")
        package = expected.get(values.get("Package", ""))
        if package is None:
            continue
        size = int(values.get("Size", "0"))
        if (
            package.name in sizes
            or values.get("Architecture") != "amd64"
            or values.get("Version") != package.version
            or values.get("Filename") != package.archive_path
            or values.get("SHA256") != package.sha256
            or not 0 < size <= 16 * 1024**2
        ):
            raise CapsuleTransportError(
                "A named package differs from the reviewed signed index entry."
            )
        sizes[package.name] = size
    if set(sizes) != set(expected):
        raise CapsuleTransportError("A required package is missing from the signed Debian index.")
    return sizes


def _package_members(raw_tar: bytes, members: tuple[_Member, ...]) -> dict[str, bytes]:
    selected = {member.tar_path: member for member in members}
    values: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as archive:
        for info in archive:
            wanted = selected.get(info.name)
            if wanted is None:
                continue
            if wanted.target in values or not info.isfile() or not 0 < info.size <= 16 * 1024**2:
                raise CapsuleTransportError("An exact package member is duplicated or not regular.")
            reader = archive.extractfile(info)
            if reader is None:
                raise CapsuleTransportError("The exact package member cannot be read.")
            with reader:
                data = reader.read()
            if _sha256(data) != wanted.sha256:
                raise CapsuleTransportError("An extracted Debian member differs from review.")
            values[wanted.target] = data
    if len(values) != len(selected):
        raise CapsuleTransportError("An exact package member is missing.")
    return values


def _read_package(root: int, package: _Package, size: int, scratch: Path) -> dict[str, bytes]:
    body = _read(root, package.file, size)
    if len(body) != size or _sha256(body) != package.sha256:
        raise CapsuleTransportError(
            "A selected Debian package is not the reviewed signed byte stream."
        )
    image = scratch / package.file
    image.write_bytes(body)
    tar = _invoke("dpkg-deb", ["--fsys-tarfile", package.file], scratch)
    if len(tar) > 64 * 1024**2:
        raise CapsuleTransportError("The signed package exceeds its unpacked byte bound.")
    image.unlink()
    return _package_members(tar, tuple(m for m in _MEMBERS if m.package == package.name))


def _static_closure(images: dict[str, bytes], scratch: Path) -> None:
    graph = {}
    for name, data in images.items():
        image = scratch / name
        image.write_bytes(data)
        dynamic = _invoke("readelf", ["-Wd", name], scratch).decode("ascii")
        if "(RPATH)" in dynamic or "(RUNPATH)" in dynamic:
            raise CapsuleTransportError("An input introduces an unreviewed ELF search path.")
        graph[name] = set(re.findall(r"\(NEEDED\).*\[([^\]]+)\]", dynamic))
        header = _invoke("readelf", ["-Wl", name], scratch).decode("ascii")
        interpreter = re.findall(r"\[Requesting program interpreter: ([^\]]+)\]", header)
        expected = [f"/lib64/{_LOADER}"] if name in {_TOOL, "libc.so.6"} else []
        if interpreter != expected:
            raise CapsuleTransportError(
                "An exact native input names an unexpected ELF interpreter."
            )
        image.unlink()
    seen: set[str] = set()
    pending = [_MODULE, _TOOL, _LOADER]
    while pending:
        name = pending.pop()
        if name not in seen:
            if name not in graph:
                raise CapsuleTransportError("The exact ELF dependency closure is incomplete.")
            seen.add(name)
            pending.extend(graph[name] - seen)
    if seen != set(images):
        raise CapsuleTransportError("The byte manifest contains unused native inputs.")


def _verified_debian_images(bundle: Path) -> dict[str, bytes]:
    """Read exact signed provider inputs; no execution or fixture admission."""
    if sys.platform != "linux" or platform.machine() != "x86_64" or not hasattr(os, "O_PATH"):
        raise CapsuleTransportError("The Debian capsule preflight requires Linux x86-64.")
    try:
        with (
            _dir(bundle) as root,
            tempfile.TemporaryDirectory(prefix="p11-debian-index-", dir="/tmp") as tmp,
        ):
            scratch = Path(tmp)
            release = _read(root, "InRelease", 256 * 1024)
            if _sha256(release) != RELEASE_SHA256:
                raise CapsuleTransportError("Input is not the exact reviewed Debian release.")
            digest, index_size = _index_reference(_authenticate_release(release, scratch))
            index = _read(root, "Packages.xz", index_size)
            if len(index) != index_size or _sha256(index) != digest:
                raise CapsuleTransportError(
                    "The compressed index does not match the signed release."
                )
            sizes = _index_packages(index)
            images: dict[str, bytes] = {}
            for package in _PACKAGES:
                images.update(_read_package(root, package, sizes[package.name], scratch))
            _static_closure(images, scratch)
    except (
        OSError,
        subprocess.SubprocessError,
        lzma.LZMAError,
        tarfile.TarError,
        UnicodeError,
    ) as exc:
        raise CapsuleTransportError(
            "The fixed Debian input bundle or verification tooling is unavailable."
        ) from exc
    return images


def inspect_debian_inputs(bundle: Path) -> VerifiedDebianInputs:
    """Check the exact provider, utility and ELF closure; never run them."""
    images = _verified_debian_images(bundle)
    return VerifiedDebianInputs(
        PROFILE, tuple(sorted((name, _sha256(data)) for name, data in images.items()))
    )
