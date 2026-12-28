"""Provider-free acceptance of characterization through the native pytest report hook."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pkcs11_check.core.characterization.fields import FIELD_PROPERTY, valid_fields
from pkcs11_check.testcases.characterization import probe_public_digest

_NATIVE_PROPERTY = "pkcs11_characterization_v2"
_CHILD = r"""
import sys
from pathlib import Path
from types import SimpleNamespace
import pytest
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_ERROR, CKR_FUNCTION_NOT_SUPPORTED, CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases.characterization import probe_public_digest as digest

case, log, config = sys.argv[1:]
file = Path(digest.__file__)
case_node = str(file) + "::test_sha256_abc_single"
if case == "ordinary":
    conventional = Path(config).parent / "testcases" / "test_ordinary.py"
    conventional.parent.mkdir()
    conventional.write_text(
        "from pkcs11_check import classification\n"
        "def test_wrong():\n"
        "    classification.record_as('wrong_result', kind='crypto', label='synthetic mismatch')\n"
    )
    case_node = str(conventional) + "::test_wrong"
from pkcs11_check import plugin

@pytest.fixture
def p11_public_raw_session(monkeypatch):
    def answer(*args):
        if case == "refused":
            raise CkrAssertionError("synthetic refusal", CKR_FUNCTION_NOT_SUPPORTED, "C_Digest")
        if case == "rejected":
            raw.call_log["C_DigestInit"] = 1
            raise CkrAssertionError("synthetic parameter rejection", CKR_MECHANISM_PARAM_INVALID)
        if case == "failed":
            raise CkrAssertionError("synthetic device error", CKR_DEVICE_ERROR, "C_Digest")
        if case == "unmet":
            raise AssertionError("an unadvertised operation must not be called")
        return b"wrong" if case == "mismatch" else digest._ABC_SHA256
    monkeypatch.setattr(digest, "digest_single", answer)
    def empty_list(slot, arr, count_ref):
        # An unadvertised mechanism now needs a strict, complete (empty) list to skip.
        count_ref._obj.value = 0
        return 0

    raw = SimpleNamespace(
        call_log={},
        call_log_ok={},
        available_function_names=set,
        C_GetMechanismList=empty_list,
        C_Finalize=lambda _: 0,
    )
    return SimpleNamespace(raw=raw, sh=3, slot_id=7, has_mechanism=lambda _: case != "unmet")

# Override the one fixture in the actual native plugin before pytest registers it.
plugin.p11_public_raw_session = p11_public_raw_session
raise SystemExit(pytest.main([
    "-q", "-c", config, "--confcutdir", str(file.parent),
    "-p", "no:cacheprovider", "-p", "pytest_timeout",
    "-p", "pkcs11_check.plugin", "-p", "pytest_reportlog.plugin",
    "--p11-module", str(Path(config).parent / "never-created.so"),
    "--report-log", log, case_node,
]))
"""


@pytest.mark.parametrize(
    ("case", "outcome", "comparison", "behavior", "ckr"),
    [
        ("match", "passed", "match", "returned", 0),
        ("mismatch", "passed", "mismatch", "returned", 0),
        ("refused", "passed", "not_applicable", "refused", 0x54),
        ("rejected", "passed", "not_applicable", "rejected", 0x71),
        ("failed", "failed", None, None, None),
        ("ordinary", "failed", None, None, None),
        ("unmet", "skipped", None, None, None),
    ],
)
def test_dedicated_digest_receipt_and_pytest_outcome(
    tmp_path: Path,
    case: str,
    outcome: str,
    comparison: str | None,
    behavior: str | None,
    ckr: int | None,
) -> None:
    log = tmp_path / "report.jsonl"
    config = tmp_path / "pytest.ini"
    config.write_text("[pytest]\n", encoding="utf-8")
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("P11TEST_", "PKCS11_CHECK_", "PYTEST_"))
    }
    child = subprocess.run(
        [sys.executable, "-B", "-c", _CHILD, case, str(log), str(config)],
        env={**env, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTHONIOENCODING": "utf-8"},
        cwd=Path(probe_public_digest.__file__).parent,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        check=False,
    )
    assert child.returncode == (1 if outcome == "failed" else 0), child.stdout + child.stderr
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    calls = [r for r in rows if r.get("$report_type") == "TestReport" and r.get("when") == "call"]
    assert len(calls) == 1
    assert calls[0]["outcome"] == outcome
    props = calls[0]["user_properties"]
    observations = [value for name, value in props if name == _NATIVE_PROPERTY]
    if behavior is None:
        assert not observations
        errors = [value for key, value in props if key == "pkcs11_profile_error_v1"]
        if case == "failed":
            assert errors == [
                {"operation": "C_Digest", "stage": "C_Digest", "mechanism_id": 0x250, "ckr": 0x30}
            ]
        else:
            assert not errors
        return
    assert len(observations) == 1
    receipt = observations[0]
    assert receipt["operation"] == "C_Digest"
    assert receipt["mechanism"] == "CKM_SHA256"
    assert receipt["parameters"]["chunk_lengths"] == [3]
    assert receipt["behavior"] == behavior
    assert receipt["ckr"] == ckr
    expected_stage = "C_DigestInit" if case == "rejected" else "C_Digest"
    assert receipt["context"]["returned_stage"] == expected_stage
    if comparison is None:
        assert receipt["oracle"] is None
    else:
        assert receipt["oracle"]["comparison"] == comparison
    assert "wrong_result" not in repr(props)


def test_product_has_separate_opt_in_digest_groups() -> None:
    group = Path(probe_public_digest.__file__).parent
    assert (group / "probe_sha2.py").is_file()
    assert (group / "probe_sha3.py").is_file()
    assert (group / "probe_public_session.py").is_file()


@pytest.mark.parametrize("match", [True, False])
def test_readonly_session_metadata_keeps_only_public_relationships(match: bool) -> None:
    _assert_readonly_session_metadata(match, device_error=0)


@pytest.mark.parametrize("match", [True, False])
def test_readonly_session_metadata_omits_unwritten_device_error(match: bool) -> None:
    _assert_readonly_session_metadata(match, device_error=None)


def _assert_readonly_session_metadata(match: bool, *, device_error: int | None) -> None:
    from types import SimpleNamespace
    from typing import cast

    from pkcs11_check.fixtures import RawSession
    from pkcs11_check.raw.api import RawPKCS11
    from pkcs11_check.raw.types_std import CKF_RW_SESSION, CKF_SERIAL_SESSION
    from pkcs11_check.testcases.characterization import probe_public_session

    flags = CKF_SERIAL_SESSION if match else CKF_RW_SESSION

    def info(session: int, ptr) -> int:
        assert session == 3
        out = ptr._obj
        out.slotID = 17 if match else 23
        out.flags = flags
        out.state = 0
        if device_error is not None:
            out.ulDeviceError = device_error
        return 0

    receipts = []
    names = {"C_GetSessionInfo"}
    raw = cast(
        RawPKCS11, SimpleNamespace(C_GetSessionInfo=info, available_function_names=lambda: names)
    )
    probe_public_session.test_public_session_info(
        RawSession(raw, 3, 17),
        lambda name, value: receipts.append((name, value)),
    )
    [(field_name, evidence), (name, receipt)] = receipts
    assert field_name == FIELD_PROPERTY and valid_fields(evidence)
    assert evidence["operation"] == "C_GetSessionInfo"
    fields = {"slot_consistent": match, "session_flags": int(flags), "session_state": 0}
    if device_error is not None:
        fields["device_error"] = device_error
    # An unwritten device error prompts a second read and stays absent from both receipts.
    reads = 2 if device_error is None else 1
    assert evidence["samples"] == [{"ckr": 0, "fields": fields}] * reads
    assert name == _NATIVE_PROPERTY
    assert receipt["operation"] == "C_GetSessionInfo"
    assert receipt["mechanism"] is None
    assert receipt["oracle"]["comparison"] == ("match" if match else "mismatch")
    assert receipt["context"]["slot_consistent"] == match
    assert receipt["context"]["observed_serial"] == match
    assert receipt["context"]["observed_rw"] != match
    assert "slot_id" not in repr(receipts)
    if device_error is None:
        assert "device_error" not in repr(receipts)
    else:
        assert receipt["context"]["device_error"] == device_error


def test_native_recipes_preserve_exact_digest_calls_and_parameters() -> None:
    import hashlib
    from typing import cast

    from pkcs11_check.fixtures import RawSession
    from pkcs11_check.raw.api import RawPKCS11
    from pkcs11_check.testcases.characterization import probe_sha2, probe_sha3

    class RawDigest:
        call_log: dict[str, int]

        def __init__(self) -> None:
            self.call_log = {}
            self.calls: list[tuple[str, bytes | int | None]] = []
            self.data = b""
            self.algorithm = ""

        def C_DigestInit(self, session, mechanism) -> int:  # noqa: N802
            assert session == 3
            self.calls.append(("init", mechanism._obj.mechanism))
            self.data = b""
            return 0

        def C_DigestUpdate(self, session, data, length) -> int:  # noqa: N802
            assert session == 3
            value = bytes(data[:length])
            self.calls.append(("update", value))
            self.data += value
            return 0

        def C_Digest(self, session, data, length, output, output_len) -> int:  # noqa: N802
            assert session == 3
            value = bytes(data[:length])
            self.calls.append(("single", value))
            return self._finish(value, output, output_len)

        def C_DigestFinal(self, session, output, output_len) -> int:  # noqa: N802
            assert session == 3
            self.calls.append(("final", None))
            return self._finish(self.data, output, output_len)

        def _finish(self, message, output, output_len) -> int:
            result = hashlib.new(self.algorithm, message).digest()
            if output is not None:
                output[: len(result)] = result
            output_len._obj.value = len(result)
            return 0

    for module, families, commons, extended in (
        (probe_sha2, probe_sha2._SHA2, "test_sha2_common_abc", "test_sha2_block_boundaries"),
        (probe_sha3, probe_sha3._SHA3, "test_sha3_common_abc", "test_sha3_rate_boundaries"),
    ):
        for family in families:
            name = str(family.mechanism)
            raw = RawDigest()
            raw.algorithm = family.hash_name
            session = RawSession(cast(RawPKCS11, raw), 3, 17, _mechanisms=frozenset((name,)))
            receipts = []

            def callback(_: str, value: object) -> None:
                receipts.append(value)

            getattr(module, commons)(session, callback, family, "single")
            assert raw.calls == [
                ("init", int(family.mechanism)),
                ("single", b"abc"),
                ("single", b"abc"),
            ]
            assert receipts.pop()["oracle"]["comparison"] == "match"
            for offset in (-1, 0, 1):
                raw.calls.clear()
                getattr(module, extended)(session, callback, family, offset)
                result = receipts.pop()
                n = family.absorption_bytes
                length = n + offset
                split = n // 2
                assert result["mechanism"] == name
                assert result["oracle"]["comparison"] == "match"
                assert result["parameters"]["chunk_lengths"] == [split, length - split]
                assert raw.calls == [
                    ("init", int(family.mechanism)),
                    ("update", bytes(range(split))),
                    ("update", bytes(range(split, length))),
                    ("final", None),
                    ("final", None),
                ]


def test_opt_in_adds_readonly_metadata_and_random_return_without_objects() -> None:
    group = Path(probe_public_digest.__file__).parent
    assert (group / "probe_mechanism_metadata.py").is_file()
    assert (group / "probe_public_random.py").is_file()


@pytest.mark.parametrize("advertised", [True, False])
def test_random_return_omits_output_and_uses_no_host_fallback(advertised: bool) -> None:
    from types import SimpleNamespace
    from typing import cast

    from pkcs11_check.fixtures import RawSession
    from pkcs11_check.raw.api import RawPKCS11
    from pkcs11_check.raw.types_std import CKF_RNG
    from pkcs11_check.testcases.characterization import probe_public_random

    trace: list[str] = []

    def info(slot: int, ptr) -> int:
        assert slot == 17
        trace.append("token_info")
        ptr._obj.flags = CKF_RNG if advertised else 0
        return 0

    def random(session: int, out, length: int) -> int:
        assert session == 3 and length == 16
        trace.append("random")
        out[:] = b"private-test-rng"
        return 0

    raw = cast(
        RawPKCS11,
        SimpleNamespace(
            C_GetTokenInfo=info,
            C_GenerateRandom=random,
            available_function_names=lambda: {"C_GetTokenInfo", "C_GenerateRandom"},
        ),
    )
    s = RawSession(raw, 3, 17)
    observations = []

    def capture(name: str, value: object) -> None:
        observations.append((name, value))

    if not advertised:
        with pytest.raises(pytest.skip.Exception):
            probe_public_random.test_advertised_random_return(s, capture)
        [(prop, claim)] = observations
        assert prop == "pkcs11_admission_v2" and claim["reason"] == "token_flag_not_advertised"
        assert claim["prerequisite"] == "CKF_RNG" and claim["operation"] == "C_GenerateRandom"
        assert trace == ["token_info", "token_info"]
        return
    probe_public_random.test_advertised_random_return(s, capture)
    [(name, value)] = observations
    assert name == _NATIVE_PROPERTY
    assert trace == ["token_info", "random"]
    assert value["parameters"] == {"requested_bytes": 16}
    assert value["oracle"] is None
    assert value["behavior"] == "returned"
    assert "private-test-rng" not in repr(value)


def test_mechanism_metadata_preserves_raw_key_fields_without_capability_claim(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace
    from typing import cast

    from pkcs11_check.core.loader import P11Module
    from pkcs11_check.raw.api import RawPKCS11
    from pkcs11_check.raw.types_std import CKM_SHA256
    from pkcs11_check.testcases.characterization import probe_mechanism_metadata
    from tests.test_characterization_digest_admission import listing
    from tests.test_profile_inventory import Module

    def info(slot: int, mechanism: int, ptr) -> int:
        assert slot == 17 and mechanism == CKM_SHA256
        ptr._obj.flags = 0x400
        ptr._obj.ulMinKeySize = 128
        ptr._obj.ulMaxKeySize = 256
        return 0

    raw = Module(*listing(CKM_SHA256))
    monkeypatch.setattr(raw, "C_GetMechanismInfo", info)
    module = P11Module(Path("synthetic"), cast(RawPKCS11, raw), bound_slot=(0, 17))
    observations = []
    probe_mechanism_metadata.test_advertised_digest_metadata(
        module, SimpleNamespace(slot=0), lambda k, v: observations.append((k, v)), CKM_SHA256
    )
    [(field_name, evidence), (name, value)] = observations
    assert field_name == FIELD_PROPERTY and valid_fields(evidence)
    assert evidence["operation"] == "C_GetMechanismInfo"
    fields = {"flags": 0x400, "min_key_size": 128, "max_key_size": 256}
    assert evidence["samples"] == [{"ckr": 0, "fields": fields}] * 2
    assert name == _NATIVE_PROPERTY
    assert value["operation"] == "C_GetMechanismInfo"
    assert value["mechanism"] == "CKM_SHA256"
    assert value["oracle"] is None
    assert value["context"]["fixture"] == "public_discovery"
    assert value["context"]["flags"] == 0x400
    assert value["context"]["min_key_size"] == 128
    assert value["context"]["max_key_size"] == 256


def test_the_metadata_of_a_mechanism_need_a_list() -> None:
    """A module without C_GetMechanismList gives no answer; that is no failed measurement."""
    from types import SimpleNamespace
    from typing import cast

    from pkcs11_check.core.loader import P11Module
    from pkcs11_check.raw.api import RawPKCS11
    from pkcs11_check.raw.types_std import CKM_SHA256, CKR_FUNCTION_NOT_SUPPORTED
    from pkcs11_check.testcases.characterization import probe_mechanism_metadata
    from tests.test_characterization_digest_admission import Step
    from tests.test_profile_inventory import Module

    raw = Module(Step(rv=int(CKR_FUNCTION_NOT_SUPPORTED)))
    module = P11Module(Path("synthetic"), cast(RawPKCS11, raw), bound_slot=(0, 17))
    records = []
    with pytest.raises(pytest.skip.Exception):
        probe_mechanism_metadata.test_advertised_digest_metadata(
            module, SimpleNamespace(slot=0), lambda k, v: records.append((k, v)), CKM_SHA256
        )
    [(name, admission)] = records
    assert name == "pkcs11_admission_v2" and admission["reason"] == "mechanism_inventory_unproven"
