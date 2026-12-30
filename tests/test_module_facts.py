"""The slot, the token and the crypto library of a module in results.json."""

from __future__ import annotations

import sys
from ctypes import POINTER, cast
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import module_facts
from pkcs11_check.raw.types_std import CK_SLOT_INFO, CK_TOKEN_INFO, CK_UNAVAILABLE_INFORMATION


class _Module:
    """A module with one token. ``changes`` makes each answer another one."""

    def __init__(self, *, rv: int = 0, changes: bool = False) -> None:
        self.rv, self.changes, self.calls = rv, changes, 0

    def C_GetSlotInfo(self, slot: int, out: Any) -> int:  # noqa: N802
        info = cast(out, POINTER(CK_SLOT_INFO)).contents
        info.slotDescription[:] = b"a private name".ljust(64)
        info.manufacturerID[:] = b"Maker".ljust(32)
        info.flags = 1
        info.hardwareVersion.major, info.hardwareVersion.minor = 2, 7
        info.firmwareVersion.major, info.firmwareVersion.minor = 2, 8
        return 0

    def C_GetTokenInfo(self, slot: int, out: Any) -> int:  # noqa: N802
        self.calls += 1
        if self.rv:
            return self.rv
        info = cast(out, POINTER(CK_TOKEN_INFO)).contents
        info.label[:] = b"private label".ljust(32)
        info.serialNumber[:] = b"private number".ljust(16)
        info.manufacturerID[:] = b"Maker".ljust(32)
        info.model[:] = b"Model 1".ljust(16)
        info.flags = 0x40D + (self.calls if self.changes else 0)
        info.ulMaxSessionCount, info.ulMaxRwSessionCount = 0, CK_UNAVAILABLE_INFORMATION
        info.ulMaxPinLen, info.ulMinPinLen = 255, 4
        info.ulTotalPublicMemory, info.ulTotalPrivateMemory = CK_UNAVAILABLE_INFORMATION, 65536
        info.hardwareVersion.major, info.hardwareVersion.minor = 2, 7
        info.firmwareVersion.major, info.firmwareVersion.minor = 2, 7
        return 0


def _facts(module: _Module) -> dict[str, Any]:
    return module_facts.decoded(module_facts.read_slot_and_token(module, 0))


def test_slot_and_token_are_read() -> None:
    assert _facts(_Module()) == {
        "slot": {
            "manufacturer": "Maker",
            "flags": 1,
            "hardware_version": "2.7",
            "firmware_version": "2.8",
        },
        "token": {
            "manufacturer": "Maker",
            "model": "Model 1",
            "flags": 0x40D,
            "max_session_count": 0,
            "max_rw_session_count": None,
            "max_pin_length": 255,
            "min_pin_length": 4,
            "total_public_memory": None,
            "total_private_memory": 65536,
            "hardware_version": "2.7",
            "firmware_version": "2.7",
        },
    }


def test_nothing_names_the_single_device() -> None:
    raw = module_facts.read_slot_and_token(_Module(), 0)
    assert b"private" not in b"".join(
        bytes.fromhex(v) for part in raw.values() for v in part.values()
    )


def test_a_refusal_leaves_only_its_part_out() -> None:
    assert set(_facts(_Module(rv=5))) == {"slot"}


def test_a_value_that_changes_is_left_out() -> None:
    token = _facts(_Module(changes=True))["token"]
    assert "flags" not in token and token["model"] == "Model 1"


@pytest.mark.parametrize(
    "payload",
    [
        {"token": []},
        {"token": {"label": "00"}},
        {"token": {"model": 1}},
        {"token": {"model": "zz"}},
        {"token": {"flags": "00"}},
        {"slot": {"hardwareVersion": "000000"}},
        {"crypto_libraries": {}},
        {"crypto_libraries": [{"name": "OpenSSL"}]},
        {"crypto_libraries": [{"name": "OpenSSL", "file": 3}]},
    ],
)
def test_another_form_is_refused(payload: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        module_facts.decoded(payload)


def _file(folder: Path, name: str, content: bytes) -> str:
    (folder / name).write_bytes(content)
    return str((folder / name).resolve())


OPENSSL = b"\0OpenSSL 3.6.5 14 Oct 2026\0"


def test_the_library_of_the_module(tmp_path: Path) -> None:
    module = _file(tmp_path, "module.so", b"x")
    crypto = _file(tmp_path, "libcrypto.so.3", OPENSSL)
    legacy = _file(tmp_path, "legacy.so", OPENSSL)
    other = _file(tmp_path, "libz.so.1", b"x")
    found = module_facts.crypto_libraries(Path(module), [], [module, crypto, legacy, other])
    assert found == [
        {"name": "OpenSSL", "file": "libcrypto.so.3", "version": "3.6.5"},
        {"name": "OpenSSL legacy provider", "file": "legacy.so"},
    ]


def test_a_library_of_python_counts_only_if_the_module_names_it(tmp_path: Path) -> None:
    crypto = _file(tmp_path, "libcrypto.so.3.2.1", OPENSSL)
    without = _file(tmp_path, "without.so", b"x")
    user = _file(tmp_path, "user.so", b"\0libcrypto.so.3\0")
    helper = _file(tmp_path, "helper.so", b"\0libcrypto.so.3\0")

    def names(module: str, *more: str) -> list[str]:
        found = module_facts.crypto_libraries(Path(module), [crypto], [crypto, module, *more])
        return [one["file"] for one in found]

    assert names(without) == []
    assert names(user) == ["libcrypto.so.3.2.1"]
    assert names(without, helper) == ["libcrypto.so.3.2.1"]


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (OPENSSL, ("OpenSSL", "3.6.5")),
        (b"OpenSSL 1.1.1 (compatible; AWS-LC 1.36.0)", ("AWS-LC", "1.36.0")),
        (b"LibreSSL 4.1.0", ("LibreSSL", "4.1.0")),
        (b"OpenSSL 4.1.0-dev  1 Jan 2027", ("OpenSSL", "4.1.0-dev")),
    ],
)
def test_a_library_inside_of_the_module(
    tmp_path: Path, content: bytes, expected: tuple[str, str]
) -> None:
    module = _file(tmp_path, "module.so", content)
    (one,) = module_facts.crypto_libraries(Path(module), [], [module])
    assert (one["name"], one["version"], one["file"]) == (*expected, "module.so")


def test_a_text_about_openssl_is_no_library(tmp_path: Path) -> None:
    module = _file(tmp_path, "module.so", b"needs OpenSSL 3.0.0 or later")
    assert module_facts.crypto_libraries(Path(module), [], [module]) == []


def test_the_loaded_files_are_read(tmp_path: Path) -> None:
    maps = tmp_path / "maps"
    maps.write_text(
        "7f00-7f01 r--p 00000000 08:01 12   /opt/a b/libx.so\n"
        "7f01-7f02 r-xp 00001000 08:01 12   /opt/a b/libx.so\n"
        "7f02-7f03 r--p 00000000 08:01 13   /opt/liby.so (deleted)\n"
        "7f03-7f04 rw-p 00000000 00:00 0    [heap]\n"
        "7f04-7f05 rw-p 00000000 00:00 0 \n",
        encoding="utf-8",
    )
    assert module_facts.loaded_files(maps) == ["/opt/a b/libx.so", "/opt/liby.so"]
    assert module_facts.loaded_files(tmp_path / "none") == []
    if sys.platform == "linux":
        assert module_facts.loaded_files()
