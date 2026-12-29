"""Non-attempt explanations and failed collections are separate from receipts."""

from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.native_profile import compare_profiles, profile_report
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_AES_ECB,
    CKM_AES_GCM,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
)
from pkcs11_check.testcases.characterization_disposable._crypto import CryptoObservation
from tests.test_characterization_digest_admission import Scripted, Step, listing, session
from tests.test_characterization_native_profile import capture, phase
from tests.test_characterization_native_profile import session as framing

NODE = "testcases/characterization_disposable/probe_aes.py::test_aes_public_known_answer"
PROP = "pkcs11_admission_v2"
FAILURE = "pkcs11_profile_error_v1"


def _obs(properties):
    return CryptoObservation(
        "C_Encrypt",
        CKM_AES_GCM,
        {"key_bits": 128},
        "external",
        lambda k, v: properties.append([k, v]),
    )


def _report(tmp_path, props, status="skipped", *, setup=(), xfail=False):
    path = capture(
        tmp_path / "report",
        framing(
            phase("setup", node=NODE, user_properties=list(setup)),
            phase(
                "call",
                status,
                node=NODE,
                user_properties=props,
                **({"wasxfail": "reason"} if xfail else {}),
            ),
            phase("teardown", node=NODE, user_properties=props),
        ),
    )
    doc = profile_report(path)
    assert not compare_profiles({"A": doc})
    return doc["attempts"][0]


@pytest.mark.parametrize(
    "reason, prerequisite, source",
    [
        ("mechanism_not_advertised", "CKM_AES_GCM", "mechanism_list"),
        ("prerequisite_not_advertised", "CKM_AES_ECB", "mechanism_list"),
        ("function_entry_point_unavailable", "C_EncryptInit", "function_table"),
        ("mechanism_flag_not_advertised", "CKF_ENCRYPT", "mechanism_info"),
        ("host_oracle_unavailable", None, "host"),
        ("vector_unavailable", None, "package"),
    ],
)
def test_structured_nonattempt_does_not_claim_cryptographic_result(
    tmp_path: Path, reason, prerequisite, source
):
    from pkcs11_check.core.characterization.admission import valid_prerequisite

    values = []
    with pytest.raises(pytest.skip.Exception):
        _obs(values).not_attempted(reason, prerequisite)
    [(tag, claim)] = values
    assert tag == PROP and valid_prerequisite(claim)
    assert claim["source"] == source and claim["reason"] == reason
    assert claim["operation"] == "C_Encrypt" and claim["mechanism_id"] == int(CKM_AES_GCM)
    assert claim["operation_attempted"] is False
    assert claim["prerequisite"] == prerequisite
    assert _report(tmp_path, values)["admission"] == claim
    assert _report(tmp_path, values, "passed")["admission"] is None
    assert _report(tmp_path, values, setup=values)["admission"] is None
    assert _report(tmp_path, values, xfail=True)["admission"] is None
    for extra in (
        {"source": "guess"},
        {"prerequisite": "private text"},
        {"operation_attempted": 1},
        {"mechanism_id": True},
        {"payload": "secret"},
    ):
        assert not valid_prerequisite({**claim, **extra})


def test_missing_mechanism_and_companion_require_proven_absence(tmp_path: Path):
    for missing in (CKM_AES_ECB, CKM_AES_GCM):
        values = []
        raw = Scripted(*listing())
        case = session(raw)
        case._mechanisms = frozenset()
        case._mechanism_ids = frozenset()
        with pytest.raises(pytest.skip.Exception):
            _obs(values).require_mechanism(case, missing)
        claim = _report(tmp_path, values)["admission"]
        assert claim["prerequisite"] == str(missing) and raw.calls == 3
    values = []
    with pytest.raises(pytest.skip.Exception):
        _obs(values).no_operation_if_unadvertised(
            SimpleNamespace(raw=SimpleNamespace(), slot_id=7, has_mechanism=lambda _: False)
        )
    assert not values


def test_without_a_usable_mechanism_list_the_operation_is_attempted():
    """Neither absence nor presence is known, so the answer to the attempt is the measurement."""
    unwritten = Scripted(Step(count=1), Step(count=1), Step(count=1))
    for raw in (unwritten, Scripted(Step(rv=int(CKR_FUNCTION_NOT_SUPPORTED)))):
        values = []
        _obs(values).no_operation_if_unadvertised(
            SimpleNamespace(raw=raw, slot_id=7, has_mechanism=lambda _: False)
        )
        assert not values


@pytest.mark.parametrize(
    ("answer", "stops"),
    [(CKR_FUNCTION_NOT_SUPPORTED, False), (CKR_OK, False), (CKR_DEVICE_ERROR, True)],
    ids=["no function", "flags not written", "error"],
)
def test_without_known_flags_the_operation_is_attempted(answer, stops):
    values = []
    raw = SimpleNamespace(
        available_function_names=lambda: {"C_EncryptInit"},
        C_GetMechanismInfo=lambda *_args: int(answer),
    )
    case = SimpleNamespace(raw=raw, slot_id=7)
    with pytest.raises(CkrAssertionError) if stops else nullcontext():
        _obs(values).require_functions(case, "C_EncryptInit", check_flag=True)
    assert bool(values) is stops


def test_disagreement_and_setup_copies_do_not_become_nonattempts(tmp_path):
    values = []
    for reason in ("host_oracle_unavailable", "vector_unavailable"):
        with pytest.raises(pytest.skip.Exception):
            _obs(values).not_attempted(reason)
    assert _report(tmp_path, values)["admission"] is None
    assert _report(tmp_path, values[:1] * 2)["admission"] == values[0][1]
    assert _report(tmp_path, [["pkcs11_admission_v1", values[0][1]]])["admission"] is None


@pytest.mark.parametrize("rv", [0x30, 0x80000022])
def test_unclassified_ckr_is_a_literal_failed_call_without_ordinary_verdict(tmp_path, rv):
    values = []
    assert not _obs(values).refusal_if_measured(rv, "C_EncryptInit")
    [(tag, diagnostic)] = values
    assert tag == FAILURE and diagnostic["ckr"] == rv
    assert diagnostic["stage"] == "C_EncryptInit" and diagnostic["operation"] == "C_Encrypt"
    assert diagnostic["mechanism_id"] == int(CKM_AES_GCM)
    failed = _report(tmp_path, values, "failed")
    assert failed["collection"] == "failed" and failed["measurement_error"] == diagnostic
    # The common rules skip a test after some answers, such as CKR_TOKEN_WRITE_PROTECTED.
    skipped = _report(tmp_path, values, "skipped")
    assert skipped["collection"] == "failed" and skipped["measurement_error"] == diagnostic
    assert not _report(tmp_path, values, "passed").get("measurement_error")
    assert not _report(tmp_path, values, "failed", setup=values).get("measurement_error")
    for extra in ({"payload": "secret"}, {"ckr": True}, {"stage": "invalid"}, {"ckr": 0}):
        assert not _report(tmp_path, [[tag, {**diagnostic, **extra}]], "failed").get(
            "measurement_error"
        )


@pytest.mark.parametrize(
    "filled, expected", [(False, None), (True, "mechanism_flag_not_advertised")]
)
def test_message_flag_requires_consistent_written_flags(filled, expected):
    from pkcs11_check.testcases.characterization_disposable.probe_aead_message import (
        _require_message_api,
    )

    values = []
    obs = _obs(values)
    obs.operation = "C_EncryptMessage"
    stages = ("C_MessageEncryptInit", "C_EncryptMessage", "C_MessageEncryptFinal")

    def info(slot, mechanism, output):
        if filled:
            output._obj.flags = 0
        return 0

    case = SimpleNamespace(
        raw=SimpleNamespace(available_function_names=lambda: set(stages), C_GetMechanismInfo=info),
        slot_id=4,
    )
    with nullcontext() if expected is None else pytest.raises(pytest.skip.Exception):
        _require_message_api(case, stages, True, obs)  # Unknown flags: the attempt tells.
    if expected is None:
        assert not values
    else:
        assert values[0][1]["reason"] == expected
        assert values[0][1]["prerequisite"] == "CKF_MESSAGE_ENCRYPT"


def test_conflicting_diagnostics_and_errors_without_prior_setup_remain_unbound(tmp_path):
    values = []
    for rv in (0x30, 0x80000022):
        assert not _obs(values).refusal_if_measured(rv, "C_Encrypt")
    assert not _report(tmp_path, values, "failed").get("measurement_error")
    # The common rules turn some errors of a module into an expected failure. The error stays.
    expected = _report(tmp_path, values[:1], "failed", xfail=True)
    assert expected["measurement_error"] == values[0][1] and expected["collection"] == "failed"
    assert _report(tmp_path, values[:1] * 2, "failed")["measurement_error"] == values[0][1]
    path = capture(
        tmp_path / "call", [phase("call", "failed", node=NODE, user_properties=values[:1])]
    )
    assert not profile_report(path)["attempts"][0].get("measurement_error")


def test_offline_text_distinguishes_why_an_operation_is_missing(tmp_path, capsys):
    from pkcs11_check.report.profile import main

    props = []
    with pytest.raises(pytest.skip.Exception):
        _obs(props).not_attempted("function_entry_point_unavailable", "C_EncryptInit")
    _report(tmp_path, props)
    for extra in ([], ["--summary"]):
        assert main(["--report", f"build={tmp_path / 'report'}", *extra]) == 0
        text = capsys.readouterr().out
        assert "function_entry_point_unavailable" in text
        assert "Digest not attempted" not in text
        if not extra:
            assert "C_EncryptInit" in text and "CKM_AES_GCM" in text
    props = []
    assert not _obs(props).refusal_if_measured(0x30, "C_EncryptInit")
    _report(tmp_path, props, "failed")
    for extra in ([], ["--summary"]):
        assert main(["--report", f"build={tmp_path / 'report'}", *extra]) == 0
        text = capsys.readouterr().out
        assert (
            "C_EncryptInit" in text and "CKR_DEVICE_ERROR" in text and "measurement failed" in text
        )


@pytest.mark.parametrize(
    "operation",
    [
        "C_GetInfo",
        "C_GetSessionInfo",
        "C_GetMechanismInfo",
        "C_GetFunctionStatus",
        "C_GenerateRandom",
    ],
)
def test_public_measurement_errors_are_not_accepted_as_refusals(operation: str) -> None:
    from pkcs11_check.core.characterization.fields import FIELD_PROPERTY, valid_fields
    from pkcs11_check.core.loader import P11Module
    from pkcs11_check.raw.rv import CkrAssertionError
    from pkcs11_check.raw.types_std import CKM_SHA256
    from pkcs11_check.testcases.characterization import (
        probe_mechanism_metadata as metadata,
    )
    from pkcs11_check.testcases.characterization import (
        probe_public_platform as platform,
    )
    from pkcs11_check.testcases.characterization import (
        probe_public_random as rng,
    )
    from pkcs11_check.testcases.characterization import (
        probe_public_session as sessions,
    )
    from tests.test_profile_inventory import Module

    def info(slot, out):
        out._obj.flags = 1
        return 0

    values = []

    def record(key: str, value: object) -> None:
        values.append((key, value))

    if operation == "C_GetMechanismInfo":
        raw = Module(*listing(CKM_SHA256))
        raw.failure = int(CKM_SHA256)
    else:
        raw = SimpleNamespace(available_function_names=lambda: {operation}, C_GetTokenInfo=info)
        setattr(raw, operation, lambda *_: 0x30)
    module = P11Module(Path("synthetic"), raw, bound_slot=(2, 7))
    with pytest.raises(CkrAssertionError) as raised:
        if operation == "C_GetMechanismInfo":
            metadata.test_advertised_digest_metadata(
                module, SimpleNamespace(slot=2), record, CKM_SHA256
            )
        elif operation == "C_GetInfo":
            platform.test_library_version(module, record)
        else:
            cases = {
                "C_GetSessionInfo": sessions.test_public_session_info,
                "C_GetFunctionStatus": platform.test_function_status,
                "C_GenerateRandom": rng.test_advertised_random_return,
            }
            cases[operation](SimpleNamespace(raw=raw, slot_id=7, sh=3), record)
    assert raised.value.rv == 0x30
    if operation in {"C_GetInfo", "C_GetSessionInfo", "C_GetMechanismInfo"}:
        [(field_name, evidence), (tag, diagnostic)] = values
        assert field_name == FIELD_PROPERTY and valid_fields(evidence)
        assert evidence["operation"] == operation
        assert evidence["samples"] == [{"ckr": 0x30, "fields": {}}]
    else:
        [(tag, diagnostic)] = values
    assert tag == FAILURE
    assert diagnostic == {
        "operation": operation,
        "stage": operation,
        "ckr": 0x30,
        "mechanism_id": int(CKM_SHA256) if operation == "C_GetMechanismInfo" else None,
    }


def test_summary_does_not_repeat_install_path_in_failed_call(tmp_path, capsys):
    from pkcs11_check.report.profile import main

    node = "private/install/layout/" + NODE
    errors = []
    assert not _obs(errors).refusal_if_measured(0x30, "C_Encrypt")
    log = capture(
        tmp_path / "report",
        framing(
            phase("setup", node=node),
            phase("call", "failed", node=node, user_properties=errors),
            phase("teardown", node=node),
        ),
    )
    assert main(["--summary", "--report", str(log)]) == 0
    text = capsys.readouterr().out
    assert NODE in text and "private/install/layout" not in text
