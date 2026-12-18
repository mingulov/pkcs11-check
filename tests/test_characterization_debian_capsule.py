"""Provider-free checks of the exact, signed Debian input adapter."""

from __future__ import annotations

from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner

from pkcs11_check.cli.app import app


def _plain(text: str) -> str:
    return " ".join(Text.from_ansi(text).plain.replace("│", " ").split())


def test_owner_preflight_rejects_arbitrary_module_before_any_read(tmp_path: Path) -> None:
    path = tmp_path / "does-not-exist"
    run = CliRunner().invoke(
        app,
        [
            "characterize",
            "--disposable",
            "--inspect-softhsm",
            str(path),
            "--module",
            "foreign.so",
        ],
    )
    assert run.exit_code == 2, run.output
    assert "SoftHSM inspection accepts only" in _plain(run.output)
    assert not path.exists()


def test_owner_preflight_rejects_forged_archive_at_first_boundary(tmp_path: Path) -> None:
    (tmp_path / "InRelease").write_bytes(b"Origin: Debian\nVersion: 13.8\nnot a signature")
    run = CliRunner().invoke(
        app, ["characterize", "--disposable", "--inspect-softhsm", str(tmp_path)]
    )
    assert run.exit_code == 2, run.output
    assert "reviewed Debian release" in _plain(run.output)


def test_selected_debian_bundle_never_follows_input_symlinks(tmp_path: Path) -> None:
    actual = tmp_path / "actual"
    actual.mkdir()
    foreign = tmp_path / "foreign"
    foreign.write_bytes(b"not the selected archive")
    (actual / "InRelease").symlink_to(foreign)
    path_link = tmp_path / "pkg-link"
    path_link.symlink_to(actual, target_is_directory=True)
    for candidate in (actual, path_link):
        run = CliRunner().invoke(
            app, ["characterize", "--disposable", "--inspect-softhsm", str(candidate)]
        )
        assert run.exit_code == 2, run.output
        assert "verified-provider-inputs" not in run.output
    assert foreign.read_bytes() == b"not the selected archive"


def test_only_exact_signed_index_section_counts() -> None:
    from pkcs11_check.core.characterization import disposable_debian as debian
    from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError

    start = b"Origin: Debian\nSuite: stable\nVersion: 13.8\nCodename: trixie\n"
    entry = (" " + debian.INDEX_SHA256 + " 9679304 main/binary-amd64/Packages.xz\n").encode()
    assert debian._index_reference(start + b"SHA256:\n" + entry) == (debian.INDEX_SHA256, 9679304)
    with pytest.raises(CapsuleTransportError, match="missing"):
        debian._index_reference(start + b"SHA1:\n" + entry)
    with pytest.raises(CapsuleTransportError, match="Ambiguous"):
        debian._index_reference(start + b"SHA256:\n" + entry + entry)


def test_tar_reader_rejects_link_or_duplicate_for_reviewed_object() -> None:
    import hashlib
    import io
    import tarfile

    from pkcs11_check.core.characterization import disposable_debian as debian
    from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError

    payload = b"synthetic library data only"
    member = debian._Member(
        "standin", "./lib/standin.so", "standin.so", hashlib.sha256(payload).hexdigest()
    )
    for mode in ("valid", "symlink", "duplicate", "tampered"):
        written = io.BytesIO()
        with tarfile.open(fileobj=written, mode="w") as archive:
            info = tarfile.TarInfo(member.tar_path)
            if mode == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = "outside"
                archive.addfile(info)
            else:
                data = b"different" if mode == "tampered" else payload
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
                if mode == "duplicate":
                    archive.addfile(info, io.BytesIO(data))
        if mode == "valid":
            assert debian._package_members(written.getvalue(), (member,)) == {"standin.so": payload}
        else:
            with pytest.raises(CapsuleTransportError):
                debian._package_members(written.getvalue(), (member,))
