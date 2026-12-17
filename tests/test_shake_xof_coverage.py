"""Guardrails for SHAKE/XOF KAT-backed product tests."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import plugin
from pkcs11_check.raw import extensions
from pkcs11_check.raw.types_std import CKR_OK
from pkcs11_check.testcases import test_extended_mechanisms as tem


class _FakeXofRaw:
    def __init__(self, output: bytes) -> None:
        self._output = output
        self._offset = 0
        self.calls: list[Any] = []

    def C_DigestXofInit(self, session: int, _mechanism: Any) -> int:  # noqa: N802
        self.calls.append(("init", session))
        self._offset = 0
        return int(CKR_OK)

    def C_DigestXof(  # noqa: N802
        self,
        _session: int,
        data: Any,
        data_len: int,
        output: Any,
        output_len: int,
    ) -> int:
        self.calls.append(("single", bytes(data[:data_len]), output_len))
        self._write(output, self._output[:output_len])
        return int(CKR_OK)

    def C_DigestXofUpdate(self, _session: int, data: Any, data_len: int) -> int:  # noqa: N802
        self.calls.append(("update", bytes(data[:data_len])))
        return int(CKR_OK)

    def C_DigestXofExtract(self, _session: int, output: Any, output_len: int) -> int:  # noqa: N802
        self.calls.append(("extract", output_len))
        chunk = self._output[self._offset : self._offset + output_len]
        self._offset += output_len
        self._write(output, chunk)
        return int(CKR_OK)

    def C_DigestXofFinal(self, _session: int, output: Any, output_len: int) -> int:  # noqa: N802
        self.calls.append(("final", output_len))
        chunk = self._output[self._offset : self._offset + output_len]
        self._offset += output_len
        self._write(output, chunk)
        return int(CKR_OK)

    @staticmethod
    def _write(output: Any, data: bytes) -> None:
        for index, value in enumerate(data):
            output[index] = value


def _session(raw: Any) -> SimpleNamespace:
    return SimpleNamespace(raw=raw, sh=7, has_mechanism=lambda _name: True)


def _register_xof_code_points(monkeypatch: pytest.MonkeyPatch) -> None:
    # The helpers resolve the declared code point; register the placeholder
    # IDs these fakes were written against (restored after the test).
    monkeypatch.setattr(extensions, "_EXTENSIONS", {})
    assert plugin.register_cli_vendor_mechanisms(["SHAKE_128=0x418", "SHAKE_256=0x419"]) == {
        0x418: "CKM_SHAKE_128",
        0x419: "CKM_SHAKE_256",
    }


def _acvp_hash_module() -> Any:
    return pytest.importorskip("pkcs11_check.testcases.acvp.test_acvp_hash")


def test_shake_xof_case_table_has_hashlib_reference_outputs() -> None:
    cases = tem._SHAKE_XOF_CASES

    assert [case.name for case in cases] == ["SHAKE_128", "SHAKE_256"]
    assert cases[0].reference(b"abc", 16) == hashlib.shake_128(b"abc").digest(16)
    assert cases[1].reference(b"abc", 32) == hashlib.shake_256(b"abc").digest(32)


def test_shake_xof_single_shot_helper_detects_wrong_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _register_xof_code_points(monkeypatch)
    case = tem._SHAKE_XOF_CASE_BY_NAME["SHAKE_128"]
    raw = _FakeXofRaw(b"\x00" * 16)

    with pytest.raises(AssertionError, match="CKM_SHAKE_128 XOF single-shot"):
        tem._shake_xof_single_shot_matches_reference(_session(raw), case, b"abc", 16)


def test_shake_xof_multipart_helper_uses_update_extract_and_final(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _register_xof_code_points(monkeypatch)
    case = tem._SHAKE_XOF_CASE_BY_NAME["SHAKE_256"]
    data_parts = (b"abc", b"def")
    expected = case.reference(b"".join(data_parts), 32)
    raw = _FakeXofRaw(expected)

    tem._shake_xof_multipart_matches_reference(
        _session(raw),
        case,
        data_parts,
        extract_len=13,
        final_len=19,
    )

    assert raw.calls == [
        ("init", 7),
        ("update", b"abc"),
        ("update", b"def"),
        ("extract", 13),
        ("final", 19),
    ]


def test_acvp_shake_map_uses_digest_xof_mechanisms() -> None:
    test_acvp_hash = _acvp_hash_module()

    assert test_acvp_hash._SHAKE_ALG_MAP == {
        "SHAKE-128-1.0": (tem._CKM_SHAKE_128, "SHAKE_128"),
        "SHAKE-256-1.0": (tem._CKM_SHAKE_256, "SHAKE_256"),
    }


def test_acvp_shake_helper_uses_single_shot_digest_xof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _register_xof_code_points(monkeypatch)
    test_acvp_hash = _acvp_hash_module()
    expected = hashlib.shake_128(b"abc").digest(16)
    raw = _FakeXofRaw(expected)
    vec = {
        "mech_int": tem._CKM_SHAKE_128,
        "mech_name": "SHAKE_128",
        "msg": b"abc",
        "out_len_bytes": 16,
        "expected_md": expected,
    }

    test_acvp_hash._run_acvp_shake_vector(_session(raw), "SHAKE-128-1.0-tc1", vec)

    assert raw.calls == [
        ("init", 7),
        ("single", b"abc", 16),
    ]


@pytest.mark.parametrize(("bits", "message"), [(0, b""), (8, b"\0")])
def test_acvp_projection_reaches_xof_unchanged(
    monkeypatch: pytest.MonkeyPatch, bits: int, message: bytes
) -> None:
    _register_xof_code_points(monkeypatch)
    leaf = _acvp_hash_module()
    expected = hashlib.shake_128(message).digest(17)
    row = {
        "input": {"tcId": 3, "msg": "00", "len": bits, "outLen": 136},
        "expected": {"tcId": 3, "md": expected.hex()},
        "group": {"testType": "VOT"},
    }
    monkeypatch.setattr(
        leaf, "load_acvp_vectors", lambda alg: [row] if alg == "SHAKE-128-1.0" else []
    )
    (selected,) = leaf._load_shake_vectors()
    raw = _FakeXofRaw(expected)
    leaf.test_acvp_shake(_session(raw), *selected)
    assert raw.calls == [("init", 7), ("single", message, 17)]


def test_acvp_shake_helper_detects_wrong_output(monkeypatch: pytest.MonkeyPatch) -> None:
    _register_xof_code_points(monkeypatch)
    test_acvp_hash = _acvp_hash_module()
    raw = _FakeXofRaw(b"\x00" * 16)
    vec = {
        "mech_int": tem._CKM_SHAKE_128,
        "mech_name": "SHAKE_128",
        "msg": b"abc",
        "out_len_bytes": 16,
        "expected_md": hashlib.shake_128(b"abc").digest(16),
    }

    with pytest.raises(pytest.fail.Exception, match="does not match known answer"):
        test_acvp_hash._run_acvp_shake_vector(_session(raw), "SHAKE-128-1.0-tc1", vec)
