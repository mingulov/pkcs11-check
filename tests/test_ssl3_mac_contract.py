"""Check the legacy SSL3 MAC parameter at the sign boundary without a module."""

from __future__ import annotations

import ctypes
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKM_SSL3_MD5_MAC,
    CKM_SSL3_SHA1_MAC,
    CKR_DEVICE_ERROR,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases import test_ssl3 as ssl3
from tests._skip_assert import assert_xfails


@pytest.fixture
def session(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    create = Mock(side_effect=(10, 11))
    destroy = Mock()
    monkeypatch.setattr(ssl3, "_create_generic_secret", create)
    monkeypatch.setattr(ssl3, "destroy_quietly", destroy)
    return SimpleNamespace(
        raw=object(), sh=1, has_mechanism=lambda _name: True, create=create, destroy=destroy
    )


@pytest.mark.parametrize("algorithm", ["md5", "sha1"])
@pytest.mark.parametrize(
    "scenario", ["sign", "deterministic", "different_data", "key_affects_output"]
)
def test_ssl3_mac_requests_native_byte_count(
    session: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    algorithm: str,
    scenario: str,
) -> None:
    expected = CKM_SSL3_MD5_MAC if algorithm == "md5" else CKM_SSL3_SHA1_MAC
    calls: list[tuple[int, bytes]] = []

    def capture(
        raw: object,
        sh: int,
        key: int,
        mechanism: int,
        data: bytes,
        *,
        mech_param: PackedMechanism,
    ) -> bytes:
        assert raw is session.raw and sh == session.sh
        assert mechanism == mech_param.ck.mechanism == expected
        size = ctypes.sizeof(CK_ULONG)
        assert mech_param.ck.ulParameterLen == size
        assert mech_param.ck.pParameter
        payload = ctypes.string_at(mech_param.ck.pParameter, size)
        assert payload == (8).to_bytes(size, sys.byteorder)
        calls.append((key, data))
        # Stand-in only: distinguish a change of key or input without a crypto library.
        return (calls.index((key, data)) + 1).to_bytes(8, "big")

    monkeypatch.setattr(ssl3, "sign_single", capture)
    case = getattr(ssl3.TestSSL3Mac(), f"test_{algorithm}_mac_{scenario}")
    try:
        case(session)
    except (pytest.skip.Exception, XFailed) as exc:
        pytest.fail(f"positive control did not run: {exc}")
    assert len(calls) == (1 if scenario == "sign" else 2)
    assert len({k for k, _ in calls}) == (2 if scenario == "key_affects_output" else 1)
    assert len({msg for _, msg in calls}) == (2 if scenario == "different_data" else 1)
    handles = [11, 10] if scenario == "key_affects_output" else [10]
    assert session.destroy.call_args_list == [call(session.raw, 1, k) for k in handles]


@pytest.mark.parametrize("lengths", [(0,), (16,), (8, 7), (8, 9)])
def test_ssl3_mac_requires_the_requested_length_on_every_call(
    session: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, lengths: tuple[int, ...]
) -> None:
    sign = Mock(side_effect=[bytes(n) for n in lengths])
    monkeypatch.setattr(ssl3, "sign_single", sign)
    with pytest.raises(Failed, match="8 bytes") as exc:
        ssl3.TestSSL3Mac().test_md5_mac_deterministic(session)
    assert not isinstance(exc.value, XFailed)
    assert sign.call_count == len(lengths)
    session.destroy.assert_called_once_with(session.raw, 1, 10)


@pytest.mark.parametrize("scenario", ["deterministic", "different_data", "key_affects_output"])
def test_ssl3_mac_checks_relationship_after_valid_lengths(
    session: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    first = bytes(8)
    second = bytes(range(8)) if scenario == "deterministic" else first
    monkeypatch.setattr(ssl3, "sign_single", Mock(side_effect=(first, second)))
    case = getattr(ssl3.TestSSL3Mac(), f"test_sha1_mac_{scenario}")
    with pytest.raises(Failed) as exc:
        case(session)
    assert not isinstance(exc.value, XFailed)
    assert session.destroy.call_count == (2 if scenario == "key_affects_output" else 1)


def test_ssl3_mac_releases_first_key_after_setup_error(
    session: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    session.create.side_effect = (10, RuntimeError("second setup"))
    monkeypatch.setattr(ssl3, "sign_single", lambda *_a, **_kw: pytest.fail("unexpected sign"))
    with pytest.raises(RuntimeError, match="second setup"):
        ssl3.TestSSL3Mac().test_sha1_mac_key_affects_output(session)
    session.destroy.assert_called_once_with(session.raw, 1, 10)


@pytest.mark.parametrize("rv", [CKR_MECHANISM_PARAM_INVALID, CKR_DEVICE_ERROR])
def test_ssl3_mac_rejection_keeps_its_verdict(
    session: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, rv: int
) -> None:
    error = CkrAssertionError("sign failed", int(rv), "C_Sign")
    monkeypatch.setattr(ssl3, "sign_single", Mock(side_effect=error))
    case = ssl3.TestSSL3Mac().test_sha1_mac_sign
    if rv == CKR_MECHANISM_PARAM_INVALID:
        assert_xfails(case, session, match="not operational")
    else:
        with pytest.raises(CkrAssertionError) as caught:
            case(session)
        assert caught.value is error
    session.destroy.assert_called_once_with(session.raw, 1, 10)
