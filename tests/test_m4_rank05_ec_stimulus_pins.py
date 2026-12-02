"""EC buffer-classification stimuli characterization pins (W 30x7).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared EC buffer-classification stimuli helper).
Consumer: the EC buffer-classification stimuli shared helper
(the probe-output construction shared by the seven tests in
``tests/test_ckr_raw_buffer_ec_classification.py``) and the suite.

Characterization record (frozen): occurrences at 1023, 1385, 1422, 1616, 1662, 1707,
1881; fp ``92a87f2575f03e47``; all IN-PLACE. Each pin drives the real test
(whose own verdict asserts also run) through a recording ``_check_ec``
wrapper and pins the constructed stimulus string byte-exactly: any
extraction corruption of a ``_setup`` argument, separator, or trailer
literal fails the pin.
"""

from __future__ import annotations

import pytest

from tests import test_ckr_raw_buffer_ec_classification as mod

_GOLDENS: dict[str, str] = {
    "test_usable_point_cannot_finish_as_invalid_point": (
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"state":"present","value_len":65}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_PARAMS","id":384},"state":"present","value_len":10}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"point","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"curve":"secp256r1","state":"usable",'
        '"encoding":"der_compressed","diagnostic":""}\nEC_SETUP:{"schema":1,'
        '"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small","event":"done",'
        '"status":"invalid_point"}\nCKR:0x00000150\nINITIAL_COUNT:16\nRETURNED_COUNT:16\n'
        "GUARD_OVERWRITTEN:0\nOK\n"
    ),
    "test_ready_ec_setup_requires_a_complete_buffer_measurement": (
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"state":"present","value_len":65}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_PARAMS","id":384},"state":"present","value_len":10}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"point","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"curve":"secp256r1","state":"usable",'
        '"encoding":"raw_uncompressed","diagnostic":""}\nEC_SETUP:{"schema":1,'
        '"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small","event":"done",'
        '"status":"ready"}\n'
    ),
    "test_ready_ec_setup_accepts_complete_buffer_measurement": (
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"state":"present","value_len":65}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_PARAMS","id":384},"state":"present","value_len":10}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"point","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"curve":"secp256r1","state":"usable",'
        '"encoding":"der_compressed","diagnostic":""}\nEC_SETUP:{"schema":1,'
        '"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small","event":"done",'
        '"status":"ready"}\nCKR:0x00000150\nINITIAL_COUNT:16\nRETURNED_COUNT:16\n'
        "GUARD_OVERWRITTEN:0\nOK\n"
    ),
    "test_ready_cleanup_then_measurement_is_phase_invalid": (
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"state":"present","value_len":65}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_PARAMS","id":384},"state":"present","value_len":10}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"point","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"curve":"secp256r1","state":"usable",'
        '"encoding":"raw_uncompressed","diagnostic":""}\nEC_SETUP:{"schema":1,'
        '"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small","event":"done",'
        '"status":"ready"}\nEC_CLEANUP:{"schema":1,'
        '"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"object":"target_key","operation":"C_DestroyObject","rv":6}\nCKR:0x00000150\n'
        "INITIAL_COUNT:16\nRETURNED_COUNT:16\nGUARD_OVERWRITTEN:0\nOK\n"
    ),
    "test_ready_cleanup_without_terminal_measurement_is_probe_incomplete": (
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"state":"present","value_len":65}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_PARAMS","id":384},"state":"present","value_len":10}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"point","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"curve":"secp256r1","state":"usable",'
        '"encoding":"raw_uncompressed","diagnostic":""}\nEC_SETUP:{"schema":1,'
        '"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small","event":"done",'
        '"status":"ready"}\nEC_CLEANUP:{"schema":1,'
        '"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"object":"target_key","operation":"C_DestroyObject","rv":6}\n'
    ),
    "test_ready_cleanup_then_setup_refusal_is_phase_invalid": (
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"state":"present","value_len":65}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_PARAMS","id":384},"state":"present","value_len":10}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"point","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"curve":"secp256r1","state":"usable",'
        '"encoding":"raw_uncompressed","diagnostic":""}\nEC_SETUP:{"schema":1,'
        '"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small","event":"done",'
        '"status":"ready"}\nEC_CLEANUP:{"schema":1,'
        '"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"object":"target_key","operation":"C_DestroyObject","rv":6}\n'
        "SETUP_XFAIL:late import refusal\n"
    ),
    "test_usable_point_encoding_is_attached_to_buffer_findings": (
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"state":"present","value_len":35}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"attribute","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_PARAMS","id":384},"state":"present","value_len":10}\n'
        'EC_SETUP:{"schema":1,"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small",'
        '"event":"point","operation":"C_GetAttributeValue",'
        '"attribute":{"name":"CKA_EC_POINT","id":385},"curve":"secp256r1","state":"usable",'
        '"encoding":"der_compressed","diagnostic":""}\nEC_SETUP:{"schema":1,'
        '"probe":"ecdh_aes_wrap_compressed_public_key_buffer_too_small","event":"done",'
        '"status":"ready"}\nCKR:0x00000150\nINITIAL_COUNT:16\nRETURNED_COUNT:16\n'
        "GUARD_OVERWRITTEN:1\nOK\n"
    ),
}


_NAMES = list(_GOLDENS)


@pytest.mark.parametrize("name", _NAMES)
def test_m4_r05_output_strings(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """Each pinned occurrence builds its exact stimulus string."""
    recorded: dict[str, object] = {}
    real_check_ec = getattr(mod, "_check_ec")

    def _recording_check_ec(*args: object, **kwargs: object) -> None:
        recorded["out"] = args[1]
        real_check_ec(*args, **kwargs)

    monkeypatch.setattr(mod, "_check_ec", _recording_check_ec)
    getattr(mod, name)()
    assert recorded["out"] == _GOLDENS[name]
