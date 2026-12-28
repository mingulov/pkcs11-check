"""An error that gives no reason is named wherever a test goes on or stops because of it.

A skip, or a pass without a word, would hide a code whose meaning nobody but the vendor knows.
"""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError, refusal_name
from pkcs11_check.testcases import _provisioning as provisioning
from pkcs11_check.testcases import test_nested_template_enforcement_extended as nested
from pkcs11_check.testcases import test_remaining_gaps as gaps
from pkcs11_check.testcases import test_sensitivity as sensitivity
from pkcs11_check.testcases import test_session_state_machine as state_machine
from pkcs11_check.testcases._probes.token_admin import qc9b_witness_digest
from pkcs11_check.testcases.acvp.aes import base_runner_simple as mct
from pkcs11_check.testcases.ckr import test_ckr_codes, test_ckr_object
from pkcs11_check.testcases.ckr import test_ckr_spec_compliance as spec_compliance
from pkcs11_check.testcases.security import test_api_security as api_security
from pkcs11_check.testcases.security import test_unwrap_reimport as unwrap_reimport
from tests._fake_token import FakeToken

NO_SKIP_OR_XFAIL = True
VENDOR = 0x80000010
#: A vendor code may use all bits of a CK_ULONG, which has 64 of them on most systems.
VENDOR_CODES = [VENDOR] + ([0x180000001] if ctypes.sizeof(ck.CK_ULONG) > 4 else [])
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


class _Buffering:
    """A stream cipher in the shape of a block cipher: ``held`` bytes wait for a later call."""

    def __init__(self, held: int, at_the_end: int) -> None:
        self.held, self.at_the_end = held, at_the_end

    def C_EncryptInit(self, *_args: Any) -> int:  # noqa: N802
        return 0

    def C_SessionCancel(self, *_args: Any) -> int:  # noqa: N802
        return 0

    def C_EncryptUpdate(self, *args: Any) -> int:  # noqa: N802
        args[-1]._obj.value = args[2] - self.held
        self.held = 0
        return 0

    def C_EncryptFinal(self, *args: Any) -> int:  # noqa: N802
        args[-1]._obj.value = self.at_the_end
        return 0


@pytest.mark.parametrize(
    ("held", "at_the_end", "wanted"),
    [
        (0, 0, "pass"),
        (16, 16, "xfail"),  # every byte comes, but later than the table for this mode says
        (1, 1, "xfail"),
        (1, 0, "fail"),  # one byte never comes
        (16, 0, "fail"),
        (0, 16, "fail"),  # more bytes than the data have
    ],
)
def test_a_chain_that_gives_other_lengths(held: int, at_the_end: int, wanted: str) -> None:
    """Single calls can be right while a stream in several parts loses bytes."""

    def chain() -> None:
        session = SimpleNamespace(raw=_Buffering(held, at_the_end), sh=1)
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
        assert (output is None) is (wanted != "pass"), "single calls take over"
        mct._raise_multipart_faults()

    assert outcome(chain) == wanted
    if wanted != "pass":
        record = C.get_records()[-1]
        assert "bytes" in str(record.expected_ckr) and "bytes" in str(record.actual_ckr)
    assert outcome(chain) == "pass" or wanted == "fail"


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


# --- A value that must stay closed ----------------------------------------------------------


class _Sealed(FakeToken):
    """A correct token, but its refusal to read an attribute has the code ``code``."""

    def __init__(self, code: int, *, leaks: bool = False, writes: bool = False) -> None:
        super().__init__()
        self.code, self.leaks, self.writes = code, leaks, writes

    def _store(self, attrs: Any, out: Any) -> int:
        return super()._store({**attrs, **({"leaks": True} if self.leaks else {})}, out)

    def C_GenerateKeyPair(self, *args: Any) -> int:  # noqa: N802
        """An object with a private exponent, which stands for both keys."""
        attrs = {int(ck.CKA_SENSITIVE): b"\x01", int(ck.CKA_EXTRACTABLE): b"\x00"}
        if self.leaks or self.writes:
            attrs[int(ck.CKA_PRIVATE_EXPONENT)] = b"d" * 256
        return self._store(attrs, args[-2]) or self._store(attrs, args[-1])

    def C_GetAttributeValue(self, sh: int, handle: int, tmpl: Any, count: int) -> int:  # noqa: N802
        request = getattr(tmpl, "_obj", None)
        entries = [request] if request is not None else tmpl
        rv = super().C_GetAttributeValue(sh, handle, entries, count)
        first, secret = entries[0], b"\x5a" * 16
        protected = first.type in (ck.CKA_VALUE, ck.CKA_PRIVATE_EXPONENT)
        if not (self.writes and protected):
            return self.code if rv else rv
        first.ulValueLen = len(secret)
        if first.pValue:
            ctypes.memmove(first.pValue, secret, len(secret))
        return self.code


_CLOSED = {
    "codes": test_ckr_codes.TestCKRAttributeErrors().test_ckr_attribute_sensitive,
    "object": test_ckr_object.TestGetAttributeErrors().test_sensitive_value,
    "compliance": (
        spec_compliance.TestCKRAttributeCompliance().test_sensitive_value_returns_attribute_sensitive
    ),
    "api-sensitive": api_security.TestSensitiveExtraction().test_sensitive_key_value_not_readable,
    "api-rsa": api_security.TestSensitiveExtraction().test_private_key_not_extractable,
    "api-extractable": api_security.TestKeyUsageRestrictions().test_non_extractable_enforced,
    "aes": sensitivity.TestSensitiveKeyValue().test_sensitive_aes_value_not_readable,
    "rsa": sensitivity.TestSensitiveKeyValue().test_sensitive_rsa_private_exponent_not_readable,
    "nested": getattr(
        nested.TestUnwrapTemplateRepeatedAttributes(),
        "test_unwrap_template_with_repeated_attributes",
    ),
}
_UNKNOWN_ATTRIBUTE = {
    "derive": gaps.TestTemplateConstraintAttributes().test_derive_template_attribute_readable,
    "wrap": gaps.TestTemplateConstraintAttributes().test_wrap_template_attribute_readable,
    "unwrap": gaps.TestTemplateConstraintAttributes().test_unwrap_template_attribute_readable,
}


@pytest.mark.parametrize("code", [*VENDOR_CODES, int(ck.CKR_DEVICE_ERROR), UNDEFINED])
@pytest.mark.parametrize("name", [*_CLOSED, *_UNKNOWN_ATTRIBUTE])
def test_a_closed_value_with_another_code(name: str, code: int) -> None:
    """The value stays closed, so only the code is in question."""
    test = {**_CLOSED, **_UNKNOWN_ATTRIBUTE}[name]
    assert outcome(lambda: test(_Sealed(code))) == ("xfail" if code in VENDOR_CODES else "fail")
    if code in VENDOR_CODES:
        codes = [record.actual_ckr for record in C.get_records() if record.outcome == "xfail"]
        assert codes == [f"0x{code:08x}"]


@pytest.mark.parametrize("name", _CLOSED)
def test_a_closed_value(name: str) -> None:
    correct = _Sealed(int(ck.CKR_ATTRIBUTE_SENSITIVE))
    assert outcome(lambda: _CLOSED[name](correct)) == "pass"
    leaking = _Sealed(int(ck.CKR_ATTRIBUTE_SENSITIVE), leaks=True)
    assert outcome(lambda: _CLOSED[name](leaking)) == "fail"


@pytest.mark.parametrize("name", _CLOSED)
def test_a_value_that_comes_with_a_vendor_code(name: str) -> None:
    assert outcome(lambda: _CLOSED[name](_Sealed(VENDOR, writes=True))) == "fail"


@pytest.mark.parametrize("code", [*VENDOR_CODES, UNDEFINED])
def test_an_unwrap_template_that_cannot_be_read(code: int) -> None:
    """The template works, and the code that hides it is named."""

    class Token(FakeToken):
        def C_GetAttributeValue(  # noqa: N802
            self, sh: int, handle: int, tmpl: Any, count: int
        ) -> int:
            if tmpl[0].type == ck.CKA_UNWRAP_TEMPLATE:
                return code
            return super().C_GetAttributeValue(sh, handle, tmpl, count)

    binding = unwrap_reimport.TestUnwrapTemplateBinding()
    ended = outcome(lambda: binding.test_unwrap_template_binding_enforced(Token()))
    assert ended == ("xfail" if code in VENDOR_CODES else "fail")
    assert named(code) is (code in VENDOR_CODES)


@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        *((code, "xfail") for code in VENDOR_CODES),
        (int(ck.CKR_FUNCTION_NOT_PARALLEL), "pass"),
        (UNDEFINED, "fail"),
        (0, "fail"),
    ],
)
@pytest.mark.parametrize(
    ("name", "tag"),
    [
        ("test_get_function_status_returns_not_parallel", "GFS"),
        ("test_cancel_function_returns_not_parallel", "CF"),
    ],
)
def test_a_function_that_must_say_that_it_is_a_leftover(
    monkeypatch: pytest.MonkeyPatch, name: str, tag: str, code: int, wanted: str
) -> None:
    monkeypatch.setattr(gaps, "_legacy_probe_output", lambda *_a: f"{tag}:0x{code:08x}\n")
    assert outcome(lambda: getattr(gaps.TestLegacyParallelFunctions(), name)(None)) == wanted
