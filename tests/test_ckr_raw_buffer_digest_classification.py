"""Meta-tests for undersized-output-buffer measurement classification.

Every buffer probe over-allocates the real buffer, declares a smaller size, and
counts bytes written past the declared boundary, so the return code and an
actual OOB write are independent signals. ``classify_buffer_measurement``
(the live path used by every ``TestBufferTooSmall`` case) turns a guard
overwrite into ``self_contradiction``/``policy`` regardless of the return code,
and never lets a clean return-code deviation suppress contradictory size or
retry evidence.
"""

from __future__ import annotations

import contextlib
import inspect
import sys
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.testcases._probes import ckr_raw_buffer as raw_probe
from pkcs11_check.testcases._subprocess_preamble import SUBPROCESS_TIMEOUT_MARKER
from pkcs11_check.testcases.ckr import test_ckr_raw_buffer as raw_buffer
from pkcs11_check.testcases.ckr.test_ckr_raw_buffer import classify_buffer_measurement


def test_count_mismatch_is_metadata_failure_not_crash() -> None:
    """A provider count contradiction is metadata fail, not a child crash."""
    with pytest.raises(pytest.fail.Exception, match="count"):
        classify_buffer_measurement(
            {
                "INITIAL_COUNT": "210",
                "CKR": "0x00000150",
                "RETURNED_COUNT": "1",
                "GUARD_OVERWRITTEN": "0",
                "RETRY_CKR": "0x00000000",
                "RETRY_LENGTH": "210",
                "OUTPUT_CORRECT": "1",
            },
            expected_count=210,
            count_mode="exact",
            context="C_GetMechanismList",
        )


def test_guard_overwrite_fails_even_with_expected_ckr() -> None:
    """A guard overwrite is a hard finding even with CKR_BUFFER_TOO_SMALL."""
    with pytest.raises(pytest.fail.Exception, match="guard"):
        classify_buffer_measurement(
            {
                "INITIAL_COUNT": "210",
                "CKR": "0x00000150",
                "RETURNED_COUNT": "210",
                "GUARD_OVERWRITTEN": "1",
                "RETRY_CKR": "0x00000000",
                "RETRY_LENGTH": "210",
                "OUTPUT_CORRECT": "1",
            },
            expected_count=210,
            count_mode="exact",
            context="C_GetMechanismList",
        )


@pytest.mark.parametrize("returned", [0, 1, 32], ids=["none", "truncated", "all-claimed"])
def test_success_for_a_buffer_that_is_too_small_fails(returned: int) -> None:
    """CKR_OK promises the whole output, which the declared size cannot hold."""
    fields = {"CKR": "0x00000000", "GUARD_OVERWRITTEN": "0", "RETURNED_COUNT": str(returned)}
    with pytest.raises(pytest.fail.Exception, match="does not fit the declared size"):
        classify_buffer_measurement(fields, context="C_Digest")
    (item,) = get_records()
    assert (item.reason, item.kind) == ("self_contradiction", "lifecycle")


def test_another_refusal_of_a_buffer_that_is_too_small_is_a_deviation() -> None:
    fields = {"CKR": "0x00000006", "GUARD_OVERWRITTEN": "0", "RETURNED_COUNT": "1"}
    with pytest.raises(pytest.xfail.Exception, match="instead of expected"):
        classify_buffer_measurement(fields, context="C_Digest")


def test_clean_wrong_ckr_does_not_hide_retry_failure() -> None:
    """A retry failure outranks an initial clean CKR deviation."""
    with pytest.raises(pytest.fail.Exception, match="retry|count"):
        classify_buffer_measurement(
            {
                "INITIAL_COUNT": "210",
                "CKR": "0x00000006",
                "RETURNED_COUNT": "210",
                "GUARD_OVERWRITTEN": "0",
                "RETRY_CKR": "0x00000006",
                "RETRY_LENGTH": "210",
                "OUTPUT_CORRECT": "1",
            },
            expected_count=210,
            count_mode="exact",
            context="C_GetMechanismList",
        )


def test_clean_wrong_ckr_does_not_hide_count_mismatch() -> None:
    """A clean initial CKR deviation cannot suppress contradictory count evidence."""
    with pytest.raises(pytest.fail.Exception, match="count"):
        classify_buffer_measurement(
            {
                "INITIAL_COUNT": "210",
                "CKR": "0x00000000",
                "RETURNED_COUNT": "1",
                "GUARD_OVERWRITTEN": "0",
            },
            expected_count=210,
            count_mode="exact",
            context="C_GetMechanismList",
        )
    assert any(record.kind == "metadata" for record in get_records())


@pytest.mark.parametrize(
    "field",
    [
        "RETRY_OUTPUT_CORRECT",
        "OUTPUT_CORRECT",
        "RETRY_MATCH",
        "MATCH",
        "FINAL_OK",
        "OUTPUT_LENGTH_WITHIN_DECLARED",
        "SIZE_SENTINEL_CORRECT",
    ],
)
def test_zero_effect_field_is_structured_hard_failure(field: str) -> None:
    """Every such field is a failure, and its text says in words what the module did."""
    fields = {
        "CKR": "0x00000150",
        "GUARD_OVERWRITTEN": "0",
        "RETRY_CKR": "0x00000000",
        field: "0",
    }
    with pytest.raises(pytest.fail.Exception, match=r"^C_EncryptFinal: ") as ended:
        classify_buffer_measurement(fields, context="C_EncryptFinal", expected_ckr=None)
    assert field not in str(ended.value)


def test_buffer_measurement_missing_ckr_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    """A child OK marker without its required CKR cannot pass as a measurement."""
    monkeypatch.setattr(raw_buffer, "_run_probe", lambda *_a, **_k: (0, "OK\n", ""))
    config = SimpleNamespace(module="x", slot=0, pin=None)
    with pytest.raises(pytest.fail.Exception, match="missing CKR"):
        raw_buffer.TestBufferTooSmall().test_encrypt_buffer_too_small(config)
    assert get_records()[-1].reason == "probe_incomplete"


def test_buffer_measurement_missing_guard_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    """A CKR/OK pair without guard evidence is incomplete protocol."""
    monkeypatch.setattr(
        raw_buffer,
        "_run_probe",
        lambda *_a, **_k: (0, "CKR:0x00000150\nRETURNED_COUNT:16\nOK\n", ""),
    )
    config = SimpleNamespace(module="x", slot=0, pin=None)
    with pytest.raises(pytest.fail.Exception, match="GUARD_OVERWRITTEN"):
        raw_buffer.TestBufferTooSmall().test_encrypt_buffer_too_small(config)
    assert get_records()[-1].reason == "probe_incomplete"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signal semantics")
def test_setup_marker_is_retained_before_later_crash() -> None:
    """A clean setup refusal printed before a crash remains provider evidence."""
    with pytest.raises(pytest.fail.Exception, match="signal 11"):
        raw_buffer._check_buffer_probe(
            -11,
            "SETUP_XFAIL:key setup rejected\n",
            "segmentation fault",
            context="C_Encrypt undersized buffer",
        )
    records = get_records()
    assert [record.reason for record in records] == ["not_operational", "crash"]


def test_pure_setup_marker_does_not_fabricate_missing_measurements() -> None:
    """A setup terminal is complete on its own and must only record xfail."""
    with pytest.raises(pytest.xfail.Exception, match="key setup rejected"):
        raw_buffer._check_buffer_probe(
            0,
            "SETUP_XFAIL:key setup rejected\n",
            "",
            context="C_Encrypt undersized buffer",
        )
    assert [record.reason for record in get_records()] == ["not_operational"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signal semantics")
def test_crash_without_markers_records_only_crash() -> None:
    """A crashed child with no protocol fields must not fabricate harness fields."""
    with pytest.raises(pytest.fail.Exception, match="signal 11"):
        raw_buffer._check_buffer_probe(
            -11,
            "",
            "segmentation fault",
            context="C_Encrypt undersized buffer",
        )
    assert [record.reason for record in get_records()] == ["crash"]


def test_missing_retry_field_on_normal_exit_is_probe_incomplete() -> None:
    """A normal BUFFER_TOO_SMALL result without retry evidence is incomplete."""
    with pytest.raises(pytest.fail.Exception, match="RETRY_CKR"):
        raw_buffer._check_buffer_probe(
            0,
            "CKR:0x00000150\n"
            "INITIAL_COUNT:16\n"
            "RETURNED_COUNT:16\n"
            "GUARD_OVERWRITTEN:0\n"
            "OK:encrypt-buffer\n",
            "",
            context="C_Encrypt undersized buffer",
            expected_count=16,
            require_retry=True,
        )
    assert [record.reason for record in get_records()] == ["probe_incomplete"]


def test_encrypt_and_sign_protocol_measures_real_guards() -> None:
    """Encrypt/sign must report measured guard bytes, never a fabricated zero."""
    for probe in (raw_probe._encrypt_buffer_too_small, raw_probe._sign_buffer_too_small):
        source = inspect.getsource(probe)
        assert "GUARD_OVERWRITTEN:0" not in source
        assert "sum(1 for byte in probe.guard" in source


def test_cbc_one_shot_decrypt_accepts_ciphertext_upper_bound() -> None:
    """A CBC-PAD one-shot retry may return the padded ciphertext size."""
    assert (
        classify_buffer_measurement(
            {
                "CKR": "0x00000150",
                "INITIAL_COUNT": "14",
                "RETURNED_COUNT": "16",
                "GUARD_OVERWRITTEN": "0",
            },
            expected_count=14,
            count_mode="range",
            count_min=14,
            count_max=16,
            context="C_Decrypt AES-CBC-PAD undersized output buffer guard",
        )
        is None
    )


@pytest.mark.parametrize("context", ["C_DecryptUpdate", "C_DecryptFinal"])
def test_update_and_final_do_not_assume_equal_counts(context: str) -> None:
    """Streaming update/final paths have no generic initial/returned equality."""
    assert (
        classify_buffer_measurement(
            {
                "CKR": "0x00000000",
                "INITIAL_COUNT": "14",
                "RETURNED_COUNT": "16",
                "GUARD_OVERWRITTEN": "0",
            },
            expected_ckr=None,
            context=context,
        )
        is None
    )


@pytest.mark.parametrize("returned_count", [13, 17])
def test_cbc_one_shot_decrypt_rejects_count_outside_range(returned_count: int) -> None:
    """CBC-PAD one-shot counts below plaintext or above ciphertext are invalid."""
    with pytest.raises(pytest.fail.Exception, match="count"):
        classify_buffer_measurement(
            {
                "CKR": "0x00000150",
                "INITIAL_COUNT": "14",
                "RETURNED_COUNT": str(returned_count),
                "GUARD_OVERWRITTEN": "0",
            },
            expected_count=14,
            count_mode="range",
            count_min=14,
            count_max=16,
            context="C_Decrypt AES-CBC-PAD undersized output buffer guard",
        )
    assert get_records()[-1].kind == "metadata"


def test_missing_terminal_incomplete_controls_provider_deviation() -> None:
    """Provider deviation evidence cannot mask a missing terminal OK marker."""
    with pytest.raises(pytest.fail.Exception, match="complete OK measurement"):
        raw_buffer._check_buffer_probe(
            0,
            "CKR:0x00000006\n"
            "INITIAL_COUNT:16\n"
            "RETURNED_COUNT:16\n"
            "GUARD_OVERWRITTEN:0\n"
            "DEVIATION_XFAIL:provider deviation\n",
            "",
            context="C_Encrypt undersized buffer",
            expected_count=16,
        )
    records = get_records()
    assert any(record.reason == "honest_deviation" for record in records)
    assert records[-1].reason == "probe_incomplete"


# ---------------------------------------------------------------------------
# S108 SKIP:no_sha256 adjudication pins (tier-2 Codex R11 / Claude R3):
# the capability skip is adjudicated AFTER process disposition and every
# semantic/measurement finding, and only for the two digest-setup probes.
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def _skip_is_failure() -> Iterator[None]:
    """A capability skip escaping a negative pin is a regression, not a
    silently-green skipped test (tier-2 Codex R12)."""
    try:
        yield
    except pytest.skip.Exception:
        pytest.fail("regression: SKIP:no_sha256 preempted provider evidence")


def test_no_sha256_marker_skips_for_eligible_digest_probe() -> None:
    """Marker-only transcript from an eligible probe skips, records nothing."""
    with pytest.raises(pytest.skip.Exception, match="not advertised"):
        raw_buffer._check_buffer_probe(
            0,
            "SKIP:no_sha256\n",
            "",
            context="C_Digest undersized buffer",
            probe="digest_buffer_too_small",
        )
    assert get_records() == []


def test_a_list_with_one_entry_shows_no_fault_of_the_module() -> None:
    """A buffer for one entry is large enough then, so there is nothing to test."""
    with pytest.raises(pytest.skip.Exception, match="the module has only 1 slot"):
        raw_buffer._check_buffer_probe(
            0,
            "SKIP:too_few:1 slot\n",
            "",
            context="C_GetSlotList undersized list buffer guard",
        )
    assert get_records() == []


def test_a_crash_after_the_list_was_read_is_not_skipped() -> None:
    with _skip_is_failure(), pytest.raises(pytest.fail.Exception):
        raw_buffer._check_buffer_probe(
            -11,
            "SKIP:too_few:1 slot\n",
            "",
            context="C_GetSlotList undersized list buffer guard",
        )


@pytest.mark.parametrize("probe", ["slot", "mechanism", "interface"])
def test_the_probe_says_that_the_list_has_one_entry(
    capsys: pytest.CaptureFixture[str], probe: str
) -> None:
    def one(*args: Any) -> int:
        args[-1]._obj.value = 1
        return 0

    raw = SimpleNamespace(
        C_GetSlotList=one,
        C_GetMechanismList=one,
        C_GetInterfaceList=one,
        available_function_names=lambda: {"C_GetInterfaceList"},
    )
    run = getattr(raw_probe, f"_get_{probe}_list_guard")
    run(SimpleNamespace(raw=raw, slot_id=0))
    assert capsys.readouterr().out.splitlines() == [f"SKIP:too_few:1 {probe}"]


def test_no_sha256_marker_does_not_skip_unrelated_probe() -> None:
    """The marker is probe-scoped: an unrelated buffer probe never skips."""
    with _skip_is_failure(), pytest.raises(pytest.fail.Exception, match="complete OK measurement"):
        raw_buffer._check_buffer_probe(
            0,
            "SKIP:no_sha256\n",
            "",
            context="C_Encrypt undersized buffer",
            probe="encrypt_buffer_too_small",
        )
    assert get_records()[-1].reason == "probe_incomplete"


def test_no_sha256_marker_with_break_fails_not_skips() -> None:
    """A BREAK beside the marker is provider evidence and wins over the skip."""
    with _skip_is_failure(), pytest.raises(pytest.fail.Exception):
        raw_buffer._check_buffer_probe(
            0,
            "SKIP:no_sha256\nBREAK:guard overwritten\n",
            "",
            context="C_Digest undersized buffer",
            probe="digest_buffer_too_small",
        )
    assert any(record.reason == "self_contradiction" for record in get_records())


def test_no_sha256_marker_with_measurements_fails_not_skips() -> None:
    """Measurements beside the marker are incomplete protocol, not a skip."""
    with _skip_is_failure(), pytest.raises(pytest.fail.Exception, match="complete OK measurement"):
        raw_buffer._check_buffer_probe(
            0,
            "SKIP:no_sha256\nCKR:0x00000150\nRETURNED_COUNT:1\nGUARD_OVERWRITTEN:0\n",
            "",
            context="C_Digest undersized buffer",
            probe="digest_buffer_too_small",
            expected_count=32,
            count_mode="exact",
            require_retry=True,
        )


def test_no_sha256_marker_with_abrupt_exit_fails_not_skips() -> None:
    """exit(0) from inside the module (abrupt-exit sentinel, rc 0) is a
    crash finding -- the marker flushed before teardown must not hide it."""
    with _skip_is_failure(), pytest.raises(pytest.fail.Exception):
        raw_buffer._check_buffer_probe(
            0,
            "SKIP:no_sha256\n",
            "_P11CHECK_SUBPROCESS_ABRUPT_EXIT:0\n",
            context="C_Digest undersized buffer",
            probe="digest_buffer_too_small",
        )
    assert get_records()[-1].reason == "crash"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signal semantics")
def test_no_sha256_marker_with_signal_fails_not_skips() -> None:
    with _skip_is_failure(), pytest.raises(pytest.fail.Exception, match="signal 11"):
        raw_buffer._check_buffer_probe(
            -11,
            "SKIP:no_sha256\n",
            "segmentation fault",
            context="C_Digest undersized buffer",
            probe="digest_buffer_too_small",
        )
    assert get_records()[-1].reason == "crash"


def test_no_sha256_marker_with_timeout_fails_not_skips() -> None:
    with _skip_is_failure(), pytest.raises(pytest.fail.Exception):
        raw_buffer._check_buffer_probe(
            0,
            "SKIP:no_sha256\n",
            f"{SUBPROCESS_TIMEOUT_MARKER}\n",
            context="C_Digest undersized buffer",
            probe="digest_buffer_too_small",
        )


def test_no_sha256_marker_with_complete_measurement_passes_not_skips() -> None:
    """A complete conformant measurement beside the marker adjudicates
    normally -- never a skip (tier-2 Codex R12 F4)."""
    with _skip_is_failure():
        raw_buffer._check_buffer_probe(
            0,
            "CKR:0x00000150\nRETURNED_COUNT:32\nGUARD_OVERWRITTEN:0\nOK\nSKIP:no_sha256\n",
            "",
            context="C_Digest undersized buffer",
            probe="digest_buffer_too_small",
        )
