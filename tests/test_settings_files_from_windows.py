"""PowerShell 5 saves a text as UTF-16, or as UTF-8 with a mark at its beginning."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.config import ConfigurationError, P11TestConfig
from pkcs11_check.core.expected_failures import load_policy
from pkcs11_check.core.toml_settings import read_toml_settings
from pkcs11_check.core.worker_config import WorkerConfigError, read_worker_config

WORKERS = '# Ger\xe4t\n[[worker]]\nid = "first"\nslot = 1\n'
KNOWN = (
    "# Ger\xe4t\nversion = 1\n[[case]]\n"
    'nodeid = "test_x.py::test_y"\nnote = "Ger\xe4t"\nreason = "honest_deviation"\n'
)
SETTINGS = '# Ger\xe4t\nmodule = "m"\nslot = 7\n'


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_a_file_that_names_its_encoding_is_read(
    encoding: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    for name, text in (("w", WORKERS), ("k", KNOWN), ("pkcs11_check.toml", SETTINGS)):
        (tmp_path / name).write_bytes(text.replace("\n", "\r\n").encode(encoding))
    assert [target.id for target in read_worker_config(tmp_path / "w")] == ["first"]
    assert list(load_policy(tmp_path / "k").cases) == ["test_x.py::test_y"]
    assert P11TestConfig().slot == 7
    # The second reader gives the PINs that are hidden in the output.
    assert read_toml_settings()["slot"] == 7


@pytest.mark.parametrize("encoding", ["cp1252", "utf-16-le"])
def test_a_file_in_an_unknown_encoding_is_refused_in_plain_words(
    encoding: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    for name, text in (("w", WORKERS), ("k", KNOWN), ("pkcs11_check.toml", SETTINGS)):
        (tmp_path / name).write_bytes(text.encode(encoding))
    with pytest.raises(WorkerConfigError, match="the worker list is not UTF-8 text"):
        read_worker_config(tmp_path / "w")
    with pytest.raises(ValueError, match="the list is not UTF-8 text"):
        load_policy(tmp_path / "k")
    with pytest.raises(ConfigurationError, match="is not a UTF-8 text file"):
        P11TestConfig()
