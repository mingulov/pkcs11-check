"""Runtime classification meta-tests for weak/invalid mechanism-parameter probes."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check import classification
from pkcs11_check.compliance import get_notes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_EC_COMPRESS,
    CKF_EC_UNCOMPRESS,
    CKK_AES_XTS,
    CKM_ECDH1_DERIVE,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases import _well_formed
from pkcs11_check.testcases._ec_export import parse_provider_ec_point
from pkcs11_check.testcases.security import test_parameter_validation as pv
from tests._skip_assert import assert_runs, assert_skips


def _session() -> SimpleNamespace:
    return SimpleNamespace(
        raw=object(),
        sh=1,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda _mechanism, _flag: False,
    )


def _raise(rv: int):  # type: ignore[no-untyped-def]
    def _f(*_a: object, **_k: object) -> int:
        raise CkrAssertionError(f"rv={rv}", int(rv))

    return _f


_EXPECTED = int(CKR_MECHANISM_PARAM_INVALID)
_OTHER = int(CKR_DEVICE_ERROR)
_KEY_REFUSED = int(CKR_DOMAIN_PARAMS_INVALID)


# --- GCM tag size (three categories) -------------------------------------


def _accepting_encrypt(tag_len: int):  # type: ignore[no-untyped-def]
    """Fake encrypt_single that returns ciphertext (= plaintext) + a tag_len-byte tag.

    The probe measures ``len(ct) - len(pt)`` to learn the tag the module actually
    produced, so the mock must model that length relationship (echo the plaintext
    it is handed, then append ``tag_len`` tag bytes).  The plaintext is the 5th
    positional argument to ``encrypt_single``.
    """

    def _f(*args: object, **_kwargs: object) -> bytes:
        pt = args[4]
        assert isinstance(pt, bytes)
        return pt + (b"\x00" * tag_len)

    return _f


def _run_gcm_tag(
    monkeypatch: pytest.MonkeyPatch,
    tag_case: tuple[int, str],
    *,
    accepted: bool,
    rv: int = 0,
    tag_len: int = 16,
) -> None:
    monkeypatch.setattr(pv, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        pv,
        "encrypt_single",
        _accepting_encrypt(tag_len) if accepted else _raise(rv),
    )
    pv.TestGcmTagSize().test_gcm_weak_tag_size(_session(), tag_case)


# --- invalid category (tag_bits=256): accept depends on PRODUCED tag length --
# A bare acceptance does not prove the module emitted a 0-byte (unauthenticated)
# tag — encrypt_single does an adaptive size query, so the probe measures the
# produced tag.  Only a genuinely 0-byte tag is a crypto break (fail); a lenient
# module that ignores the bad request and still emits a real tag is xfail.


def test_gcm_tag_invalid_accept_zero_tag_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """An accepted 256-bit request that yields no tag at all must fail."""
    with pytest.raises(Failed):
        _run_gcm_tag(monkeypatch, (256, "invalid"), accepted=True, tag_len=0)


def test_gcm_tag_invalid_accept_real_tag_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Accepted out-of-range request that still yields a real tag is honest_deviation."""
    with pytest.raises(pytest.xfail.Exception):
        _run_gcm_tag(monkeypatch, (256, "invalid"), accepted=True, tag_len=16)


def test_gcm_tag_invalid_expected_reject_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    """An expected-code rejection of a structurally-invalid tag is a pass."""
    _run_gcm_tag(monkeypatch, (256, "invalid"), accepted=False, rv=_EXPECTED)


def test_gcm_tag_invalid_other_reject_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """A non-spec-code rejection of a structurally-invalid tag is an xfail."""
    with pytest.raises(pytest.xfail.Exception):
        _run_gcm_tag(monkeypatch, (256, "invalid"), accepted=False, rv=_OTHER)


# --- no tag: PKCS#11 allows any length from 0 to 128 bits -------------------


def _category(tag_bits: int) -> str:
    cases = [case.values[0] for case in pv._GCM_TAG_CASES]
    return dict(cases)[tag_bits]  # type: ignore[arg-type]


def test_gcm_without_a_tag_is_allowed_but_named(monkeypatch: pytest.MonkeyPatch) -> None:
    """The standard allows 0 bits, so a module that does it is no failure."""
    with pytest.raises(pytest.xfail.Exception, match="no authentication"):
        _run_gcm_tag(monkeypatch, (0, _category(0)), accepted=True, tag_len=0)


@pytest.mark.parametrize("rv", [_EXPECTED, _OTHER])
def test_gcm_without_a_tag_may_be_refused(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    if rv == _EXPECTED:
        _run_gcm_tag(monkeypatch, (0, _category(0)), accepted=False, rv=rv)
        return
    with pytest.raises(pytest.xfail.Exception):
        _run_gcm_tag(monkeypatch, (0, _category(0)), accepted=False, rv=rv)


# --- the tag has the length that the caller asked for -----------------------


@pytest.mark.parametrize(("tag_bits", "tag_len"), [(8, 0), (64, 4), (96, 16), (128, 0), (128, 12)])
def test_gcm_tag_of_another_length_fails(
    monkeypatch: pytest.MonkeyPatch, tag_bits: int, tag_len: int
) -> None:
    with pytest.raises(Failed, match=f"{tag_len}-byte tag"):
        _run_gcm_tag(monkeypatch, (tag_bits, _category(tag_bits)), accepted=True, tag_len=tag_len)


def test_gcm_full_tag_instead_of_a_weak_one_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception, match="16-byte tag"):
        _run_gcm_tag(monkeypatch, (32, _category(32)), accepted=True, tag_len=16)


# --- weak category (tag_bits=32): accept → xfail, reject → pass/xfail ---


def test_gcm_tag_accept_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Weak-tag acceptance (32 bits) is honest_deviation xfail, not a hard fail."""
    with pytest.raises(pytest.xfail.Exception):
        _run_gcm_tag(monkeypatch, (32, "weak"), accepted=True, tag_len=4)


def test_gcm_tag_expected_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rejection of a weak tag with an expected code is a pass."""
    _run_gcm_tag(monkeypatch, (32, "weak"), accepted=False, rv=_EXPECTED)


def test_gcm_tag_other_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rejection of a weak tag with a non-spec code is an xfail."""
    with pytest.raises(pytest.xfail.Exception):
        _run_gcm_tag(monkeypatch, (32, "weak"), accepted=False, rv=_OTHER)


# --- valid category (tag_bits=128): accept → pass, reject → xfail --------


def test_gcm_tag_valid_accept_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Accepting a valid NIST-permitted tag (128 bits) is a pass."""
    _run_gcm_tag(monkeypatch, (128, "valid"), accepted=True)


def test_gcm_tag_valid_reject_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rejecting a valid NIST-permitted tag (128 bits) is an honest_deviation xfail."""
    with pytest.raises(pytest.xfail.Exception):
        _run_gcm_tag(monkeypatch, (128, "valid"), accepted=False, rv=_EXPECTED)


# --- GCM weak IV ----------------------------------------------------------


def _run_gcm_iv(
    monkeypatch: pytest.MonkeyPatch,
    *,
    iv: bytes = b"\x00" * 4,
    accepted: bool,
    rv: int = 0,
) -> list[str]:
    notes: list[str] = []
    monkeypatch.setattr(pv, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(pv, "encrypt_single", (lambda *_a, **_k: b"x") if accepted else _raise(rv))
    monkeypatch.setattr(pv, "note", lambda description, *_a, **_k: notes.append(description))
    pv.TestGcmIvWeakness().test_gcm_weak_iv(_session(), iv)
    return notes


def test_gcm_empty_iv_accept_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed):
        _run_gcm_iv(monkeypatch, iv=b"", accepted=True)


def test_gcm_nonempty_short_iv_accept_passes_without_advisory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A nonempty IV is representable; acceptance passes with no advisory note."""
    notes = _run_gcm_iv(monkeypatch, accepted=True)
    assert notes == []


def test_gcm_nonempty_short_iv_expected_reject_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_gcm_iv(monkeypatch, accepted=False, rv=_EXPECTED)


def test_gcm_empty_iv_expected_reject_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_gcm_iv(monkeypatch, iv=b"", accepted=False, rv=_EXPECTED)


def test_gcm_iv_other_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_gcm_iv(monkeypatch, accepted=False, rv=_OTHER)


# --- GCM IV reuse ---------------------------------------------------------


def _run_gcm_reuse(
    monkeypatch: pytest.MonkeyPatch, *, second_accepted: bool, rv: int = 0
) -> list[str]:
    notes: list[str] = []
    monkeypatch.setattr(pv, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(pv, "note", lambda description, *_a, **_k: notes.append(description))
    calls = {"n": 0}

    def _enc(*_a: object, **_k: object) -> bytes:
        calls["n"] += 1
        if calls["n"] == 1:
            return b"ct1"
        if second_accepted:
            return b"ct2"
        raise CkrAssertionError(f"rv={rv}", int(rv))

    monkeypatch.setattr(pv, "encrypt_single", _enc)
    monkeypatch.setattr(pv, "_require_plaintext", lambda *_a: None)  # no real ciphertexts
    pv.TestGcmIvReuse().test_gcm_iv_reuse_same_key(_session())
    return notes


def test_gcm_reuse_accept_is_noted_but_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    notes = _run_gcm_reuse(monkeypatch, second_accepted=True)
    assert notes and "caller reused" in notes[0]


def test_gcm_reuse_expected_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_gcm_reuse(monkeypatch, second_accepted=False, rv=_EXPECTED)


def test_gcm_reuse_other_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_gcm_reuse(monkeypatch, second_accepted=False, rv=_OTHER)


# --- PSS zero salt --------------------------------------------------------


def _run_pss(
    monkeypatch: pytest.MonkeyPatch, *, accepted: bool, rv: int = 0, verifies: bool = True
) -> None:
    monkeypatch.setattr(pv, "gen_rsa_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(pv, "sign_single", (lambda *_a, **_k: b"sig") if accepted else _raise(rv))
    monkeypatch.setattr(pv, "verify_single", lambda *_a, **_k: verifies)
    monkeypatch.setattr(pv, "read_rsa_public_key_or_xfail", lambda *_a, **_k: object())
    monkeypatch.setattr(pv, "rsa_pss_local", lambda *_a, **_k: verifies)
    pv.TestPssSaltLength().test_pss_zero_salt_length(_session(), 0)


# sLen=0 is a VALID deterministic PSS variant (RFC 8017 §9.1 / FIPS 186-5):
# accepting it and producing a verifiable signature is CORRECT (pass); declining
# it cleanly is a policy choice (xfail); accepting it but producing a signature
# that does NOT verify is a real break (fail).
def test_pss_sln0_accepted_and_verifies_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_pss(monkeypatch, accepted=True, verifies=True)


def test_pss_sln0_accepted_but_invalid_signature_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed):
        _run_pss(monkeypatch, accepted=True, verifies=False)


def test_pss_sln0_clean_decline_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_pss(monkeypatch, accepted=False, rv=_EXPECTED)


def test_pss_sln0_nonclean_decline_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(CkrAssertionError):
        _run_pss(monkeypatch, accepted=False, rv=_OTHER)


# --- PSS excessive salt --------------------------------------------------


def _run_pss_excessive(monkeypatch: pytest.MonkeyPatch, exception: BaseException | None) -> None:
    monkeypatch.setattr(pv, "gen_rsa_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)

    def _sign(*_a: object, **_k: object) -> bytes:
        if exception is not None:
            raise exception
        return b"sig"

    monkeypatch.setattr(pv, "sign_single", _sign)
    pv.TestPssSaltLength().test_pss_excessive_salt_length(_session())


def test_pss_excessive_salt_acceptance_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed, match="accepted invalid"):
        _run_pss_excessive(monkeypatch, None)


def test_pss_excessive_salt_expected_reject_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_pss_excessive(
        monkeypatch,
        CkrAssertionError("invalid salt", int(CKR_MECHANISM_PARAM_INVALID)),
    )


def test_pss_excessive_salt_other_clean_reject_xfails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_pss_excessive(monkeypatch, CkrAssertionError("clean reject", _OTHER))


@pytest.mark.parametrize(
    "exception",
    [AssertionError("harness assertion"), OSError("exception: access violation")],
)
def test_pss_excessive_salt_non_ckr_fault_propagates(
    monkeypatch: pytest.MonkeyPatch, exception: BaseException
) -> None:
    with pytest.raises(type(exception), match=str(exception)):
        _run_pss_excessive(monkeypatch, exception)


# --- informational hardening probes -------------------------------------


def _run_hardening_probe(
    monkeypatch: pytest.MonkeyPatch, probe: str, exception: BaseException
) -> None:
    monkeypatch.setattr(pv, "gen_rsa_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(pv, "gen_aes_key_or_xfail", lambda *_a, **_k: 1)
    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)

    def _operation(*_a: object, **_k: object) -> bytes:
        raise exception

    if probe == "oaep-sha1":
        monkeypatch.setattr(pv, "encrypt_single", _operation)
        pv.TestRsaOaepSha1Mgf().test_rsa_oaep_sha1_mgf(_session())
    elif probe == "pss-md5":
        monkeypatch.setattr(pv, "sign_single", _operation)
        pv.TestRsaPssMd5Hash().test_rsa_pss_md5_hash(_session())
    else:
        monkeypatch.setattr(pv, "encrypt_single", _operation)
        pv.TestCbcIvAllZeros().test_cbc_iv_all_zeros(_session())


@pytest.mark.parametrize("probe", ["oaep-sha1", "pss-md5", "cbc-zero-iv"])
def test_hardening_probe_expected_reject_passes(
    monkeypatch: pytest.MonkeyPatch, probe: str
) -> None:
    _run_hardening_probe(
        monkeypatch,
        probe,
        CkrAssertionError("invalid parameter", int(CKR_MECHANISM_PARAM_INVALID)),
    )


@pytest.mark.parametrize("probe", ["oaep-sha1", "pss-md5", "cbc-zero-iv"])
def test_hardening_probe_other_clean_reject_xfails(
    monkeypatch: pytest.MonkeyPatch, probe: str
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_hardening_probe(
            monkeypatch,
            probe,
            CkrAssertionError("clean rejection", _OTHER),
        )


@pytest.mark.parametrize("probe", ["oaep-sha1", "pss-md5", "cbc-zero-iv"])
def test_hardening_probe_undefined_ckr_fails(monkeypatch: pytest.MonkeyPatch, probe: str) -> None:
    with pytest.raises(Failed, match="undefined CK_RV"):
        _run_hardening_probe(
            monkeypatch,
            probe,
            CkrAssertionError("undefined result", 0x7FFFFFFF),
        )


@pytest.mark.parametrize("probe", ["oaep-sha1", "pss-md5", "cbc-zero-iv"])
@pytest.mark.parametrize(
    "exception",
    [AssertionError("harness assertion"), OSError("exception: access violation")],
)
def test_hardening_probe_non_ckr_fault_propagates(
    monkeypatch: pytest.MonkeyPatch, probe: str, exception: BaseException
) -> None:
    with pytest.raises(type(exception), match=str(exception)):
        _run_hardening_probe(monkeypatch, probe, exception)


# --- XTS identical halves -------------------------------------------------


class _Xts:
    """A module with AES-XTS that answers per step: ``import_rv`` and ``encrypt_rv`` are for a
    key with identical halves, ``other_rv`` is what it says to a key with different ones.

    It takes keys of ``sizes`` bytes; ``wrong`` changes the ciphertext."""

    def __init__(
        self,
        import_rv: int = 0,
        encrypt_rv: int = 0,
        other_rv: int = 0,
        *,
        sizes: tuple[int, ...] = (32, 64),
        wrong: bool = False,
    ) -> None:
        self.answers = {"C_CreateObject": import_rv, "C_EncryptInit": encrypt_rv}
        self.other_rv = other_rv
        self.sizes, self.wrong = sizes, wrong
        self.keys: list[bytes] = []
        self.tweak_lengths: list[int] = []

    def _answer(self, function: str) -> None:
        half = len(self.keys[-1]) // 2
        same = self.keys[-1][:half] == self.keys[-1][half:]
        rv = self.answers[function] if same else self.other_rv
        if len(self.keys[-1]) not in self.sizes:
            rv = int(CKR_KEY_SIZE_RANGE)
        if rv:
            raise CkrAssertionError(f"rv={rv}", rv, function)

    def import_key(self, _rs: Any, key_type: int, value: bytes, **_k: Any) -> int:
        assert key_type == CKK_AES_XTS, "CKM_AES_XTS takes no other type"
        self.keys.append(value)
        self._answer("C_CreateObject")
        return 1

    def encrypt(self, *args: Any, mech_param: Any) -> bytes:
        self.tweak_lengths.append(mech_param.byref()._obj.ulParameterLen)
        self._answer("C_EncryptInit")
        half = len(self.keys[-1]) // 2
        made = pv._xts_encrypt(self.keys[-1][:half], self.keys[-1][half:], bytes(16), args[-1])
        return bytes(len(made)) if self.wrong else made


def _run_xts(
    monkeypatch: pytest.MonkeyPatch, module: _Xts, *, encrypts: bool | None = True
) -> None:
    """Run the test; ``encrypts`` is the flag for encryption, None if it cannot be read."""

    def has_flag(_mechanism: Any, _flag: int) -> bool:
        if encrypts is None:
            raise CkrAssertionError("no info", _OTHER, "C_GetMechanismInfo")
        return encrypts

    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(pv, "import_secret_key_negotiated", module.import_key)
    monkeypatch.setattr(pv, "encrypt_single", module.encrypt)
    rs = _session()
    rs.has_mechanism_flag = has_flag
    pv.TestXtsKeyValidation().test_xts_identical_keys(rs)


def test_the_expected_xts_ciphertext_is_right() -> None:
    """Vector 1 of IEEE 1619 has two identical halves; other keys are compared with OpenSSL."""
    known = "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e"
    assert pv._xts_encrypt(bytes(16), bytes(16), bytes(16), bytes(32)).hex() == known
    text, unit = bytes(range(96)), bytes(range(16))
    for size in (16, 32):
        one, two = pv._XTS_HALF[:size], pv._XTS_OTHER_HALF[:size]
        cipher = Cipher(algorithms.AES(one + two), modes.XTS(unit)).encryptor()
        assert pv._xts_encrypt(one, two, unit, text) == cipher.update(text)


@pytest.mark.parametrize("sizes", [(32, 64), (32,), (64,)])
def test_xts_identical_halves_accepted_is_a_note(
    monkeypatch: pytest.MonkeyPatch, sizes: tuple[int, ...]
) -> None:
    """PKCS#11 has no rule against such a key, so taking it is no failure of the module."""
    module, before = _Xts(sizes=sizes), len(get_notes())
    assert_runs(_run_xts, monkeypatch, module)
    (told,) = get_notes()[before:]
    assert "two identical halves" in str(told)
    assert classification.get_records() == []
    assert module.tweak_lengths == [16]
    assert len(module.keys) == (1 if 32 in sizes else 3)  # no more calls for a usual module


@pytest.mark.parametrize("refuses_same", [False, True])
def test_a_wrong_xts_ciphertext_fails(monkeypatch: pytest.MonkeyPatch, refuses_same: bool) -> None:
    refusal = int(CKR_ATTRIBUTE_VALUE_INVALID) if refuses_same else 0
    with pytest.raises(Failed):
        _run_xts(monkeypatch, _Xts(import_rv=refusal, wrong=True))
    record = classification.get_records()[-1]
    assert (record.reason, record.kind) == ("wrong_result", "crypto")


@pytest.mark.parametrize("step", ["import_rv", "encrypt_rv"])
@pytest.mark.parametrize("sizes", [(32, 64), (64,)])
@pytest.mark.parametrize(
    "rv", [CKR_ATTRIBUTE_VALUE_INVALID, CKR_KEY_TYPE_INCONSISTENT, CKR_FUNCTION_FAILED]
)
def test_xts_identical_halves_refused_passes(
    monkeypatch: pytest.MonkeyPatch, step: str, rv: int, sizes: tuple[int, ...]
) -> None:
    module = _Xts(**{step: int(rv)}, sizes=sizes)
    assert_runs(_run_xts, monkeypatch, module)
    assert classification.get_records() == []
    assert len(module.keys) == (2 if 32 in sizes else 4)  # one with different halves was taken


@pytest.mark.parametrize("step", ["import_rv", "encrypt_rv"])
def test_xts_refusal_of_every_key_shows_nothing(monkeypatch: pytest.MonkeyPatch, step: str) -> None:
    rv = int(CKR_KEY_TYPE_INCONSISTENT)
    with pytest.raises(pytest.xfail.Exception):
        _run_xts(monkeypatch, _Xts(**{step: rv}, other_rv=rv))
    assert "two different halves" in str(classification.get_records()[-1].summary)


@pytest.mark.parametrize("step", ["import_rv", "encrypt_rv"])
@pytest.mark.parametrize("rv", [CKR_DEVICE_ERROR, CKR_GENERAL_ERROR, 0x1234])
def test_xts_error_of_the_module_is_no_refusal_of_the_key(
    monkeypatch: pytest.MonkeyPatch, step: str, rv: int
) -> None:
    with pytest.raises(Failed):
        _run_xts(monkeypatch, _Xts(**{step: int(rv)}))
    assert classification.get_records()[-1].outcome == "fail"  # an XFailed is a Failed too


def test_xts_without_the_flag_is_a_skip_only_after_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    never = _Xts()
    monkeypatch.setattr(never, "_answer", _refuse_encryption)
    assert_skips(_run_xts, monkeypatch, never, encrypts=False, match="CKF_ENCRYPT")
    assert len(never.keys) == 2
    with pytest.raises(pytest.xfail.Exception):
        _run_xts(monkeypatch, never, encrypts=None)  # not known, so nothing is excused
    with pytest.raises(Failed):
        _run_xts(monkeypatch, _Xts(wrong=True), encrypts=False)
    assert classification.get_records()[-1].reason == "wrong_result"


def _refuse_encryption(function: str) -> None:
    if function == "C_EncryptInit":
        raise CkrAssertionError("refused", int(CKR_MECHANISM_INVALID), function)


# --- RSA weak exponent ----------------------------------------------------


def _run_rsa_exp(monkeypatch: pytest.MonkeyPatch, *, accepted: bool, rv: int = 0) -> None:
    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(pv, "normal_size", lambda *_a: 2048)
    monkeypatch.setattr(pv, "require_rsa_generation", lambda *_a: None)
    if accepted:
        monkeypatch.setattr(pv, "gen_rsa_keypair", lambda *_a, **_k: (1, 2))
    else:
        monkeypatch.setattr(pv, "gen_rsa_keypair", _raise(rv))
    pv.TestRsaExponent().test_rsa_weak_public_exponent(_session(), 0)


def test_rsa_exp_accept_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed):
        _run_rsa_exp(monkeypatch, accepted=True)


def test_rsa_exp_expected_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_rsa_exp(monkeypatch, accepted=False, rv=int(CKR_ATTRIBUTE_VALUE_INVALID))


def test_rsa_exp_other_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_rsa_exp(monkeypatch, accepted=False, rv=_OTHER)


# --- EC point validation (ECDH derive) ------------------------------------


def _run_ecdh(monkeypatch: pytest.MonkeyPatch, *, accepted: bool, rv: int = 0) -> None:
    monkeypatch.setattr(pv, "gen_nist_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)
    key = ec.derive_private_key(7, ec.SECP256R1()).public_key()
    provider = key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    conventional = parse_provider_ec_point(provider, ec.SECP256R1(), label="test peer")
    monkeypatch.setattr(pv, "read_conventional_ec_point_or_xfail", lambda *_a, **_k: conventional)
    monkeypatch.setattr(pv, "select_ecdh_point_form", lambda point, **_k: point.sec1_bytes)
    monkeypatch.setattr(pv, "derive_key", (lambda *_a, **_k: 9) if accepted else _raise(rv))
    pv.TestEcPointValidation().test_ecdh_invalid_point(_session(), "off_curve")


def test_ecdh_accept_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    classification.clear()
    with pytest.raises(Failed):
        _run_ecdh(monkeypatch, accepted=True)
    record = classification.get_records()[-1]
    assert record.reason == "accepted_invalid"
    assert record.kind == "crypto"


def test_ecdh_expected_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_ecdh(monkeypatch, accepted=False, rv=int(CKR_ATTRIBUTE_VALUE_INVALID))


def test_ecdh_other_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    classification.clear()
    with pytest.raises(pytest.xfail.Exception):
        _run_ecdh(monkeypatch, accepted=False, rv=_OTHER)
    record = classification.get_records()[-1]
    assert record.reason == "nonspec_reject"
    assert record.kind == "crypto"


@pytest.mark.parametrize(
    "form",
    [serialization.PublicFormat.CompressedPoint, serialization.PublicFormat.UncompressedPoint],
)
def test_invalid_point_crafting_preserves_form_and_is_locally_invalid(
    form: serialization.PublicFormat,
) -> None:
    key = ec.derive_private_key(1, ec.SECP256R1()).public_key()
    selected = key.public_bytes(serialization.Encoding.X962, form)

    crafted = pv.TestEcPointValidation._craft_invalid_point(selected, "off_curve", ec.SECP256R1())

    assert len(crafted) == len(selected)
    assert crafted[0] == selected[0]
    with pytest.raises(ValueError):
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), crafted)


def test_ecdh_selects_advertised_form_before_crafting_and_passes_exact_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = ec.derive_private_key(7, ec.SECP256R1()).public_key()
    provider = key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    conventional = parse_provider_ec_point(provider, ec.SECP256R1(), label="test peer")
    selected = key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    flags: list[tuple[int, int]] = []
    passed: list[bytes] = []

    def _has_flag(mechanism: Any, flag: Any) -> bool:
        flags.append((int(mechanism), int(flag)))
        return int(flag) == int(CKF_EC_COMPRESS)

    rs = SimpleNamespace(
        raw=object(),
        sh=1,
        has_mechanism=lambda name: True,
        has_mechanism_flag=_has_flag,
    )
    monkeypatch.setattr(pv, "gen_nist_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(pv, "read_conventional_ec_point_or_xfail", lambda *_a, **_k: conventional)
    monkeypatch.setattr(pv, "select_ecdh_point_form", lambda point, **_k: selected)

    def _mech(*_args: Any, **kwargs: Any) -> object:
        passed.append(kwargs["public_data"])
        return object()

    monkeypatch.setattr(pv, "mech_ecdh", _mech)
    monkeypatch.setattr(pv, "derive_key", _raise(_EXPECTED))

    pv.TestEcPointValidation().test_ecdh_invalid_point(rs, "off_curve")

    assert flags == [
        (int(CKM_ECDH1_DERIVE), int(CKF_EC_COMPRESS)),
        (int(CKM_ECDH1_DERIVE), int(CKF_EC_UNCOMPRESS)),
    ]
    assert passed and passed[0] != selected
    assert passed[0][0] == selected[0]
    assert len(passed[0]) == len(selected)


def _run_lying_length(
    monkeypatch: pytest.MonkeyPatch, answer: int, valid: int = int(CKR_OK), size: int = 65
) -> list[bytes]:
    """The module answers ``answer`` to the bad point and ``valid`` to the good one."""
    point = b"\4" + bytes(range(size - 1))
    seen: list[bytes] = []

    def derive(*_args: Any, mech_param: bytes, **_kwargs: Any) -> int:
        seen.append(mech_param)
        rv = valid if mech_param == point else answer
        if rv != int(CKR_OK):
            raise CkrAssertionError("refused", rv, "C_DeriveKey")
        return 9

    monkeypatch.setattr(pv, "gen_nist_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(pv, "nist_curve", lambda *_a: SimpleNamespace(host=ec.SECP256R1()))
    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(pv, "read_conventional_ec_point_or_xfail", lambda *_a, **_k: point)
    monkeypatch.setattr(pv, "select_ecdh_point_form", lambda *_a, **_k: point)
    monkeypatch.setattr(pv, "mech_ecdh", lambda *_a, public_data, **_k: public_data)
    monkeypatch.setattr(pv, "derive_key", derive)
    _well_formed.reset_well_formed_cache()
    monkeypatch.setattr(_well_formed, "ever_accepted", set())
    pv.TestEcPointValidation().test_ecdh_invalid_point(_session(), "der_length")
    return seen


@pytest.mark.parametrize(("size", "header"), [(65, "0442"), (33, "0422"), (133, "048186")])
def test_a_der_length_that_lies_is_one_too_many(
    monkeypatch: pytest.MonkeyPatch, size: int, header: str
) -> None:
    bad, good = _run_lying_length(monkeypatch, _KEY_REFUSED, size=size)
    assert bad == bytes.fromhex(header) + good and len(good) == size


def test_a_der_length_that_lies_is_judged(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed):
        _run_lying_length(monkeypatch, int(CKR_OK))
    with pytest.raises(pytest.xfail.Exception):
        _run_lying_length(monkeypatch, int(CKR_DEVICE_ERROR))
    with pytest.raises(pytest.xfail.Exception):  # refuses every point
        _run_lying_length(monkeypatch, _KEY_REFUSED, valid=_KEY_REFUSED)


@pytest.mark.parametrize("point_type", ["off_curve", "infinity", "truncated"])
def test_ecdh_negative_vectors_reach_mechanism_exactly(
    monkeypatch: pytest.MonkeyPatch,
    point_type: str,
) -> None:
    """Each crafted byte string is passed to CKM_ECDH1_DERIVE unchanged."""
    key = ec.derive_private_key(7, ec.SECP256R1()).public_key()
    selected = key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    conventional = parse_provider_ec_point(
        key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint),
        ec.SECP256R1(),
        label="test peer",
    )
    passed: list[bytes] = []
    flags: list[tuple[int, int]] = []

    def _has_flag(mechanism: Any, flag: Any) -> bool:
        flags.append((int(mechanism), int(flag)))
        return int(flag) == int(CKF_EC_COMPRESS)

    rs = SimpleNamespace(
        raw=object(),
        sh=1,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=_has_flag,
    )
    monkeypatch.setattr(pv, "gen_nist_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(pv, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(pv, "read_conventional_ec_point_or_xfail", lambda *_a, **_k: conventional)
    monkeypatch.setattr(pv, "select_ecdh_point_form", lambda *_a, **_k: selected)

    def _mech(*_args: Any, **kwargs: Any) -> object:
        passed.append(kwargs["public_data"])
        return object()

    monkeypatch.setattr(pv, "mech_ecdh", _mech)
    monkeypatch.setattr(pv, "derive_key", _raise(_EXPECTED))

    pv.TestEcPointValidation().test_ecdh_invalid_point(rs, point_type)

    assert flags == [
        (int(CKM_ECDH1_DERIVE), int(CKF_EC_COMPRESS)),
        (int(CKM_ECDH1_DERIVE), int(CKF_EC_UNCOMPRESS)),
    ]
    assert len(passed) == 1
    expected = (
        pv.TestEcPointValidation._craft_invalid_point(selected, point_type, ec.SECP256R1())
        if point_type == "off_curve"
        else b"\x00"
        if point_type == "infinity"
        else selected[: len(selected) // 2]
    )
    assert passed[0] == expected
