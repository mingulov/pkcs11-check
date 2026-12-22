"""Observe only inert local byte files, never load a module or start a subprocess."""

import hashlib

from pkcs11_check.core.client_module import observe_client_module


def test_hash_is_the_exact_local_regular_file_digest(tmp_path):
    path = tmp_path / "not-a-provider"
    frozen = b"an inert byte fixture\n"
    path.write_bytes(frozen)
    result = observe_client_module(path)
    assert result.sha256 == hashlib.sha256(frozen).hexdigest()
    assert result.unavailable_reason is None


def test_path_absent_and_directory_are_distinct(tmp_path):
    assert observe_client_module(tmp_path / "absent").unavailable_reason == "not_available"
    assert observe_client_module(tmp_path).unavailable_reason == "not_regular"


def test_confirmed_byte_mutation_is_not_reported_as_a_known_digest(tmp_path, monkeypatch):
    path = tmp_path / "not-a-provider"
    path.write_bytes(b"first\n")
    real_hash = hashlib.file_digest

    def digest_then_change(handle, algorithm):
        result = real_hash(handle, algorithm)
        path.write_bytes(b"changed length\n")
        return result

    monkeypatch.setattr(hashlib, "file_digest", digest_then_change)
    result = observe_client_module(path)
    assert result.sha256 is None
    assert result.unavailable_reason == "changed_during_read"
    assert str(path) not in str(result.to_dict())
