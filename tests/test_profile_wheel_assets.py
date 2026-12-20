"""Public Profile inputs must survive packaging, not merely node discovery."""

from pathlib import Path

import pytest

from scripts import check_profile_wheel as wheel


def test_installed_public_vector_data_must_match_source(tmp_path: Path) -> None:
    source, installed = tmp_path / "source", tmp_path / "installed"
    source.mkdir()
    installed.mkdir()
    name = "public_signature.json"
    (source / name).write_bytes(b'{"public":true}\n')
    with pytest.raises(SystemExit, match=name):
        wheel.check_public_vectors(source, installed)
    (installed / name).write_bytes(b"{}\n")
    with pytest.raises(SystemExit, match=name):
        wheel.check_public_vectors(source, installed)
    (installed / name).write_bytes((source / name).read_bytes())
    wheel.check_public_vectors(source, installed)
    (installed / "public_stale.json").write_bytes(b"{}")
    with pytest.raises(SystemExit, match="public_stale"):
        wheel.check_public_vectors(source, installed)


def test_empty_source_is_not_a_passing_package_check(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="No public Profile vectors"):
        wheel.check_public_vectors(tmp_path, tmp_path)
