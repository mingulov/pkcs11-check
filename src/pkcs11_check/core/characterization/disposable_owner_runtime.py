"""Assemble the one reviewed Debian/Python/wheel root, without provider work."""

from __future__ import annotations

import base64
import hashlib
import importlib.metadata
import io
import json
import re
import stat
import tarfile
import tempfile
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from pkcs11_check.core.characterization import disposable_debian as deb
from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError

_RESOURCE = Path(__file__).parent
_LIB = PurePosixPath("usr/lib/x86_64-linux-gnu")
_PY_DIR = PurePosixPath("usr/lib/python3.13")
_PY = PurePosixPath("usr/bin/python3.13")
_LOADER = _LIB / "ld-linux-x86-64.so.2"


def _write(path: Path, data: bytes, executable: bool = False) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as file:
        file.write(data)
    path.chmod(0o500 if executable else 0o400)


def _python_rows() -> tuple[tuple[deb._Package, int], ...]:
    result = []
    for line in (_RESOURCE / "disposable_python_lock.tsv").read_text(encoding="ascii").splitlines():
        name, version, filename, size, digest = line.split("\t")
        pool = PurePosixPath(filename).relative_to("pool/main")
        result.append((deb._Package(name, version, str(pool.parent), pool.name, digest), int(size)))
    return tuple(result)


def _safe_member(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise CapsuleTransportError("Unsafe path in reviewed runtime archive.")
    return path


def _selected(path: PurePosixPath) -> bool:
    return (
        path == _PY
        or path.is_relative_to(_PY_DIR)
        or (path.parent == _LIB and re.fullmatch(r"[^/]+\.so(?:\.[0-9.]+)?", path.name) is not None)
    )


def _stage_python(bundle: Path, usr_root: Path, scratch: Path, images: dict[str, bytes]) -> None:
    runtime = _python_rows()
    links: dict[PurePosixPath, str] = {}
    with deb._dir(bundle) as fd:
        index = deb._read(fd, "Packages.xz", 16 * 1024**2)
        # _verified_debian_images already checked both signatures of the exact
        # release and the package index. Recheck the same bytes on this pass.
        if deb._sha256(index) != deb.INDEX_SHA256:
            raise CapsuleTransportError("Python inputs do not share the exact signed Debian index.")
        signed = deb._index_packages(index, tuple(package for package, _ in runtime))
        for package, size in runtime:
            body = deb._read(fd, package.file, size)
            if (len(body), deb._sha256(body), signed[package.name]) != (size, package.sha256, size):
                raise CapsuleTransportError("A Debian Python dependency differs from review.")
            local = scratch / package.file
            _write(local, body)
            tar = deb._invoke("dpkg-deb", ["--fsys-tarfile", package.file], scratch)
            if len(tar) > 64 * 1024**2:
                raise CapsuleTransportError("A Debian runtime package exceeds its unpacked bound.")
            local.unlink()
            with tarfile.open(fileobj=io.BytesIO(tar), mode="r:") as archive:
                for entry in archive:
                    if entry.isdir():
                        continue
                    path = _safe_member(entry.name)
                    if not _selected(path) or path.name == "sitecustomize.py":
                        continue
                    if entry.issym():
                        if "/" in entry.linkname or entry.linkname in {".", ".."} or path in links:
                            raise CapsuleTransportError("A runtime alias is not local and unique.")
                        links[path] = entry.linkname
                        continue
                    reader = archive.extractfile(entry) if entry.isfile() else None
                    if reader is None or entry.size > 32 * 1024**2:
                        raise CapsuleTransportError("Unexpected member in the Debian runtime tree.")
                    with reader:
                        _write(usr_root / path, reader.read(), executable=path in {_PY, _LOADER})
    for path, alias in links.items():
        dest = usr_root / path.parent / alias
        if not dest.is_file() or dest.is_symlink():
            raise CapsuleTransportError("The expected local runtime alias target is absent.")
        _write(usr_root / path, dest.read_bytes())
    for name, data in images.items():
        if name in {"libsofthsm2.so", "softhsm2-util"}:
            continue
        dest = usr_root / _LIB / name
        if dest.exists():
            if dest.read_bytes() != data:
                raise CapsuleTransportError(
                    "Provider and Python need different bytes for the same ELF name."
                )
        else:
            _write(dest, data, executable=name == _LOADER.name)


def _stage_wheels(source: Path, dest: Path) -> None:
    wheels = json.loads((_RESOURCE / "disposable_wheel_lock.json").read_text(encoding="ascii"))
    with deb._dir(source) as fd:
        for wheel in wheels:
            name = wheel["filename"]
            if _safe_member(name).name != name or not name.endswith(".whl"):
                raise CapsuleTransportError("Invalid wheel identity in the installed lock.")
            payload = deb._read(fd, name, wheel["size"])
            if len(payload) != wheel["size"] or deb._sha256(payload) != wheel["sha256"]:
                raise CapsuleTransportError("A wheel differs from the exact reviewed runtime lock.")
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                if sum(entry.file_size for entry in archive.infolist()) > 64 * 1024**2:
                    raise CapsuleTransportError("An exact wheel exceeds its unpacked byte bound.")
                for entry in archive.infolist():
                    path = _safe_member(entry.filename)
                    if entry.is_dir():
                        continue
                    if (
                        stat.S_ISLNK(entry.external_attr >> 16)
                        or path.suffix == ".pth"
                        or any(p.endswith(".data") for p in path.parts)
                    ):
                        raise CapsuleTransportError(
                            "A wheel contains a startup hook or unreviewed path."
                        )
                    _write(dest / path, archive.read(entry))


def _stage_installed_framework(dest: Path) -> None:
    # The currently trusted installation supplies its own code, not a wheel
    # or checkout selected by bundle contents. Require a complete wheel RECORD.
    distributions = list(importlib.metadata.distributions(name="pkcs11-check"))
    if len(distributions) != 1:
        raise CapsuleTransportError("Expected exactly one installed framework distribution.")
    (dist,) = distributions
    active = Path(__file__).resolve().parents[2]
    installed = Path(str(dist.locate_file("pkcs11_check"))).resolve()
    if installed != active:
        raise CapsuleTransportError(
            "The wheel RECORD does not describe the currently running framework."
        )
    files = dist.files or ()
    paths = [p for p in files if p.parts[0] == "pkcs11_check" and "__pycache__" not in p.parts]
    if not paths or not any(str(p) == "pkcs11_check/__init__.py" for p in paths):
        raise CapsuleTransportError(
            "Install the intended reviewed pkcs11-check wheel (not editable)."
        )
    installed_count = 0
    for entry in paths:
        path = _safe_member(str(entry))
        digest = entry.hash
        loc = Path(str(dist.locate_file(entry)))
        if (
            digest is None
            or digest.mode != "sha256"
            or not loc.is_file()
            or loc.is_symlink()
            or loc.resolve() != active.parent / path
        ):
            raise CapsuleTransportError("The installed framework wheel RECORD is not complete.")
        data = loc.read_bytes()
        encoded = (
            base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        )
        if encoded != digest.value or len(data) != entry.size:
            raise CapsuleTransportError("The installed framework differs from its wheel RECORD.")
        _write(dest / path, data)
        installed_count += 1
    if not installed_count:
        raise CapsuleTransportError("The reviewed framework has no materialized files.")


def _validate_native_layers(usr_root: Path, site: Path) -> None:
    libs = usr_root / _LIB
    expected = {_PY, _LOADER}
    targets = [usr_root / p for p in expected]
    targets += list((usr_root / _PY_DIR / "lib-dynload").glob("*.so"))
    targets += list(site.rglob("*.so"))
    checked: set[Path] = set()
    while targets:
        member = targets.pop()
        if member in checked:
            continue
        checked.add(member)
        dynamic = deb._invoke("readelf", ["-Wd", str(member)], usr_root).decode("ascii")
        if any(
            keyword in dynamic
            for keyword in (
                "(RPATH)",
                "(RUNPATH)",
                "(AUDIT)",
                "(DEPAUDIT)",
                "(FILTER)",
                "(AUXILIARY)",
            )
        ):
            raise CapsuleTransportError(
                "A loaded Python extension introduces an unexpected ELF path."
            )
        for name in re.findall(r"\(NEEDED\).*\[([^\]]+)\]", dynamic):
            if not re.fullmatch(r"[A-Za-z0-9._+-]+", name) or not (libs / name).is_file():
                raise CapsuleTransportError(f"A native Python dependency is missing: {name}.")
            targets.append(libs / name)


@contextmanager
def prepared_runtime(bundle: Path) -> Iterator[tuple[Path, Path, bytes]]:
    """Stage only authenticated component inputs; yield a fresh private read-only candidate."""
    images = deb._verified_debian_images(bundle)
    try:
        with tempfile.TemporaryDirectory(prefix="p11-owner-runtime-", dir="/tmp") as temp:
            root = Path(temp)
            site = root / "runtime" / "site-packages"
            _stage_python(bundle, root, root, images)
            _stage_wheels(bundle / "wheelhouse", site)
            _stage_installed_framework(site)
            _validate_native_layers(root, site)
            yield root / "usr", site, images["libsofthsm2.so"]
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
        if isinstance(exc, CapsuleTransportError):
            raise
        raise CapsuleTransportError(
            "The reviewed Debian Python/wheel capsule could not be prepared."
        ) from exc
