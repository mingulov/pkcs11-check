"""An error that gives no reason is named wherever a test goes on or stops because of it.

A skip, or a pass without a word, would hide a code whose meaning nobody but the vendor knows.
"""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError, refusal_name
from pkcs11_check.testcases import _provisioning as provisioning
from pkcs11_check.testcases import test_session_state_machine as state_machine
from pkcs11_check.testcases._probes.token_admin import qc9b_witness_digest
from pkcs11_check.testcases.acvp.aes import base_runner_simple as mct

NO_SKIP_OR_XFAIL = True
VENDOR = 0x80000010
#: A vendor code may use all bits of a CK_ULONG, which has 64 of them on most systems.
VENDOR_CODES = [VENDOR] + ([0x180000001] if ck.CK_ULONG(-1).value > 0xFFFFFFFF else [])
UNDEFINED = 0x1234


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    mct.reset_multipart_faults()
    yield
    C.clear()
    mct.reset_multipart_faults()


def outcome(call: Any) -> str:
    """The outcome in the report: what the test raised, or the strongest record of it."""
    C.clear()
    ended = "pass"
    try:
        call()
    except pytest.skip.Exception:
        ended = "skip"
    except pytest.xfail.Exception:
        ended = "xfail"
    except (pytest.fail.Exception, AssertionError):
        ended = "fail"
    recorded = {record.outcome for record in C.get_records()}
    return next((worst for worst in ("fail", "xfail") if worst in {*recorded, ended}), ended)


def named(code: int) -> bool:
    """Whether a record has the code, in words that a reader understands."""
    return any(
        refusal_name(code) in str(record.summary) or refusal_name(code) in str(record.actual_ckr)
        for record in C.get_records()
    )


# --- The key pair that brings a secret key into the token -----------------------------------


def _wrap_context(monkeypatch: pytest.MonkeyPatch, code: int) -> Any:
    """Every RSA key pair is refused with ``code``, and there is no other way."""

    def refuse(*_a: Any, **_k: Any) -> Any:
        raise CkrAssertionError("refused", code, "C_GenerateKeyPair")

    monkeypatch.setattr("pkcs11_check.raw.recipes.gen_rsa_keypair", refuse)
    monkeypatch.setattr(provisioning, "_PROFILE_CACHE", {})
    session = SimpleNamespace(
        raw=object(),
        sh=1,
        slot_id=0,
        has_mechanism=lambda name: "RSA" in name,
        has_mechanism_flag=lambda name, _flag: "RSA" in name,
    )
    config: Any = SimpleNamespace(wrap_oaep_hash="auto", wrap_rsa_bits=2048)
    return lambda: provisioning.build_wrap_context(session, config)


@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        *((code, "xfail") for code in VENDOR_CODES),
        (int(ck.CKR_FUNCTION_FAILED), "xfail"),
        (int(ck.CKR_KEY_SIZE_RANGE), "pass"),
        (UNDEFINED, "fail"),
    ],
)
def test_a_refused_wrapping_key_pair(
    monkeypatch: pytest.MonkeyPatch, code: int, wanted: str
) -> None:
    assert outcome(_wrap_context(monkeypatch, code)) == wanted
    assert named(code) is (wanted == "xfail")
    if wanted == "xfail":
        (record,) = C.get_records()
        assert (record.operation, record.mechanism) == (
            "C_GenerateKeyPair",
            "CKM_RSA_PKCS_KEY_PAIR_GEN",
        )


# --- An error in the middle of a chain of calls ---------------------------------------------


class _Chain:
    """Encrypts a stream until a call of ``function`` returns ``code``."""

    def __init__(self, function: str, code: int, good: int = 3) -> None:
        self.function, self.code, self.good = function, code, good

    def __getattr__(self, name: str) -> Any:
        if name not in ("C_EncryptInit", "C_EncryptUpdate", "C_EncryptFinal", "C_SessionCancel"):
            raise AttributeError(name)

        def call(*args: Any) -> int:
            if name == "C_EncryptUpdate":
                self.good -= 1
                args[-1]._obj.value = args[2]
            elif name == "C_EncryptFinal":
                args[-1]._obj.value = 0
            failed = name == self.function and (self.good < 0 or name != "C_EncryptUpdate")
            return self.code if failed else 0

        return call


@pytest.mark.parametrize("function", ["C_EncryptUpdate", "C_EncryptFinal"])
@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        *((code, "xfail") for code in VENDOR_CODES),
        (int(ck.CKR_FUNCTION_FAILED), "xfail"),
        (int(ck.CKR_DEVICE_ERROR), "xfail"),
        (int(ck.CKR_FUNCTION_NOT_SUPPORTED), "pass"),
        (UNDEFINED, "fail"),
    ],
)
def test_a_chain_that_breaks_after_accepted_calls(function: str, code: int, wanted: str) -> None:
    def chain() -> None:
        session = SimpleNamespace(raw=_Chain(function, code), sh=1)
        output = mct._run_mct_multipart_stream(
            session,
            5,
            ck.CKM_AES_OFB,
            bytes(16),
            bytes(16),
            init_fn="C_EncryptInit",
            update_fn="C_EncryptUpdate",
            final_fn="C_EncryptFinal",
            cancel_flag=int(ck.CKF_ENCRYPT),
            next_input_func=mct._mct_enc_next_input,
        )
        assert output is None, "single calls take over"

    assert outcome(chain) == wanted
    assert named(code) is (wanted == "xfail")
    if wanted == "xfail":
        assert outcome(chain) == "pass", "one report is enough"


# --- One step of a probe with two tokens ----------------------------------------------------


_STEPS = ("target_logout", "target_find", "control_find", "control_use", "target_stale_use")


def _logout_trace(refused: dict[str, int]) -> Any:
    """What the probe reports for a correct module, apart from the ``refused`` steps."""
    codes = {name: 0 for name in _STEPS} | {
        "target_stale_use": int(ck.CKR_OBJECT_HANDLE_INVALID),
        **refused,
    }
    length, digest = qc9b_witness_digest()
    counts = {"target_find": 0, "control_find": 1}
    return SimpleNamespace(
        steps=[SimpleNamespace(name=name, rv=rv) for name, rv in codes.items()],
        inv_objects=[count for name, count in counts.items() if not codes[name]],
        use_checks=[SimpleNamespace(name="control", length=length, sha256=digest)],
    )


def _judge_logout(**refused: int) -> str:
    return outcome(lambda: state_machine._judge_cross_token_trace(_logout_trace(refused)))


def test_a_correct_logout() -> None:
    assert _judge_logout() == "pass"


@pytest.mark.parametrize("code", [*VENDOR_CODES, int(ck.CKR_DEVICE_ERROR), UNDEFINED])
@pytest.mark.parametrize("step", _STEPS)
def test_each_step_of_a_logout_names_its_code(step: str, code: int) -> None:
    if step == "control_use" and code == ck.CKR_DEVICE_ERROR:
        wanted = "fail"  # the logout of another token broke a key that worked
    else:
        wanted = "fail" if code == UNDEFINED else "xfail"
    assert _judge_logout(**{step: code}) == wanted
    assert len(C.get_records()) == 1


@pytest.mark.parametrize(
    ("codes", "wanted"),
    [
        ((int(ck.CKR_OPERATION_ACTIVE), int(ck.CKR_OPERATION_ACTIVE)), "skip"),
        ((int(ck.CKR_OPERATION_ACTIVE), VENDOR), "xfail"),
        ((VENDOR, int(ck.CKR_OPERATION_ACTIVE)), "xfail"),
    ],
)
def test_the_two_searches_after_a_logout(codes: tuple[int, int], wanted: str) -> None:
    target, control = codes
    assert _judge_logout(target_find=target, control_find=control) == wanted
