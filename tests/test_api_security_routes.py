"""Which mechanism the API-security tests use on tokens without AES-ECB (or AES key wrap).

The cipher and the wrapping mechanism are only a means in most of these tests: the
subject is a key attribute. So a token without AES-ECB still gets its key policy
checked, a violating module still fails on the other route, and a module that offers
AES-ECB sees the same mechanisms as before.
"""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, Skipped, XFailed
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.compliance import get_notes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_VALUE,
    CKF_DECRYPT,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_RSA,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_ECB,
    CKM_AES_KEY_WRAP,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_GENERAL_ERROR,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_UNEXTRACTABLE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases.ckr import _object_policy as policy
from pkcs11_check.testcases.security import test_api_security as tas
from tests.test_copy_attribute_contract import (
    _OK,
    _PIN_CONFIG,
    _CopyFake,
    _decode_mech,
    _fill_ulong,
)
from tests.test_object_policy_effect_contract import (
    _attempt_label,
    _PolicyFake,
    _qc4b_unwrap,
    _rs,
)
from tests.test_unnamed_refusals import outcome

_CBC = int(CKM_AES_CBC)
_PAD = int(CKM_AES_CBC_PAD)
_ECB = int(CKM_AES_ECB)
_KW = int(CKM_AES_KEY_WRAP)


def _run_must_fail(fn: Any, *args: Any) -> None:
    with pytest.raises(Failed) as caught:
        fn(*args)
    assert not isinstance(caught.value, XFailed), str(caught.value)


def _session(raw: Any, mechs: set[str], flags: dict[str, int] | None = None) -> SimpleNamespace:
    """A session whose flag queries are recorded: each one is a round trip."""
    queried: list[str] = []
    table = flags or {}

    def has_flag(name: str, flag: int) -> bool:
        queried.append(name)
        return name in mechs and bool(table.get(name, 0) & int(flag))

    return SimpleNamespace(
        raw=raw,
        sh=1,
        has_mechanism=lambda name: name in mechs,
        has_mechanism_flag=has_flag,
        queried=queried,
    )


_ALL_FLAGS = int(CKF_WRAP) | int(CKF_UNWRAP) | int(CKF_DECRYPT)

# --- wrap-decrypt oracle ---------------------------------------------------


def _oracle(
    monkeypatch: pytest.MonkeyPatch,
    mechs: set[str],
    *,
    target_wrap_rv: int | None = None,
    every_wrap_rv: int | None = None,
    flags: dict[str, int] | None = None,
) -> tuple[SimpleNamespace, list[int]]:
    used: list[int] = []

    def wrap(_raw: Any, _sh: int, _key: int, target: int, mech: int, **_kw: Any) -> bytes:
        used.append(int(mech))
        rv = every_wrap_rv if every_wrap_rv is not None else None
        if rv is None and target == 2:
            rv = target_wrap_rv
        if rv is not None:
            raise CkrAssertionError("C_WrapKey", rv, "C_WrapKey")  # as expect_rv does
        return b"w" * 16

    def decrypt(_raw: Any, _sh: int, _key: int, mech: int, _data: bytes, **_kw: Any) -> bytes:
        used.append(int(mech))
        return b"k" * 16

    monkeypatch.setattr(tas, "require_operational_aes_keygen", lambda *_a, **_k: None)
    monkeypatch.setattr(tas, "_raw_gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(
        tas,
        "_gen_api_security_aes_key",
        lambda *_a, **k: 3 if k.get("purpose", "").endswith("control target setup") else 2,
    )
    monkeypatch.setattr(tas, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(tas, "wrap_key", wrap)
    monkeypatch.setattr(tas, "decrypt_single", decrypt)
    monkeypatch.setattr(tas, "read_attributes", lambda *_a, **_k: {CKA_EXTRACTABLE: False})
    rs = _session(object(), mechs, flags)
    return rs, used


def _run_oracle(rs: SimpleNamespace) -> None:
    tas.TestWrapDecryptOracle().test_wrap_decrypt_combination_prevented(rs)


def test_oracle_with_ecb_keeps_the_mechanism(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs, used = _oracle(
        monkeypatch, {"AES_ECB", "AES_CBC", "AES_KEY_GEN"}, flags={"AES_ECB": _ALL_FLAGS}
    )
    _run_must_fail(_run_oracle, rs)
    assert used == [_ECB, _ECB]
    assert len(rs.queried) == 1


def test_oracle_without_ecb_fails_a_violating_module(monkeypatch: pytest.MonkeyPatch) -> None:
    rs, used = _oracle(monkeypatch, {"AES_CBC", "AES_KEY_GEN"}, flags={"AES_CBC": _ALL_FLAGS})
    _run_must_fail(_run_oracle, rs)
    assert used == [_CBC, _CBC]
    assert any("AES_CBC" in n.description for n in get_notes())


def test_oracle_without_ecb_takes_a_mechanism_that_wraps_and_decrypts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs, used = _oracle(
        monkeypatch,
        {"AES_CBC", "AES_KEY_WRAP", "AES_KEY_GEN"},
        flags={"AES_CBC": int(CKF_DECRYPT), "AES_KEY_WRAP": _ALL_FLAGS},
    )
    _run_must_fail(_run_oracle, rs)
    assert used == [_KW, _KW]


def test_oracle_without_ecb_passes_a_protecting_module_after_a_control_wrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs, used = _oracle(
        monkeypatch,
        {"AES_CBC", "AES_KEY_GEN"},
        flags={"AES_CBC": _ALL_FLAGS},
        target_wrap_rv=int(CKR_KEY_UNEXTRACTABLE),
    )
    _run_oracle(rs)
    assert used == [_CBC, _CBC], "the refused wrap and the control wrap"


def test_a_general_error_for_the_protected_key_is_a_poor_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The wrap has to be refused, so this is no contradiction to one that worked before."""
    flags = {"AES_ECB": _ALL_FLAGS}
    error = int(CKR_GENERAL_ERROR)
    rs, _used = _oracle(monkeypatch, {"AES_ECB", "AES_KEY_GEN"}, flags=flags, target_wrap_rv=error)
    assert outcome(lambda: _run_oracle(rs)) == "xfail"


def test_oracle_without_ecb_does_not_pass_on_a_mechanism_that_cannot_wrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs, _used = _oracle(
        monkeypatch,
        {"AES_CBC", "AES_KEY_GEN"},
        flags={"AES_CBC": _ALL_FLAGS},
        every_wrap_rv=int(CKR_KEY_NOT_WRAPPABLE),
    )
    with pytest.raises(XFailed):
        _run_oracle(rs)


def test_oracle_without_a_wrap_and_decrypt_mechanism_skips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs, _used = _oracle(monkeypatch, {"AES_CBC", "AES_KEY_GEN"})
    with pytest.raises(Skipped):
        _run_oracle(rs)


# --- copy / set table on a token without AES-ECB ---------------------------


class _NoEcbFake(_CopyFake):
    """A token without AES-ECB: CBC, CBC_PAD, and wrapping with AES_KEY_WRAP or CBC."""

    used: list[int]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.used = []

    def _aes(  # type: ignore[override]
        self, mech_id: int, key: bytes, param: bytes, data: bytes, *, encrypt: bool
    ) -> bytes:
        assert mech_id in (_CBC, _PAD), mech_id
        cipher = Cipher(algorithms.AES(key), modes.CBC(param))
        if mech_id == _PAD:
            padder = sym_padding.PKCS7(128).padder()
            assert encrypt
            data = padder.update(data) + padder.finalize()
        worker = cipher.encryptor() if encrypt else cipher.decryptor()
        return worker.update(data) + worker.finalize()

    def C_EncryptInit(self, _sh: int, mech: Any, handle: int) -> int:  # noqa: N802
        mech_id, param = _decode_mech(mech)
        self.used.append(mech_id)
        assert mech_id in (_CBC, _PAD), mech_id
        outcome = self._crypto_key(int(handle), mech_id, op="encrypt")
        if isinstance(outcome, int):
            return outcome
        self._enc_op = (mech_id, outcome[0], param, self.objects[int(handle)].role)
        return _OK

    def C_DecryptInit(self, _sh: int, mech: Any, handle: int) -> int:  # noqa: N802
        mech_id, param = _decode_mech(mech)
        self.used.append(mech_id)
        outcome = self._crypto_key(int(handle), mech_id, op="decrypt")
        if isinstance(outcome, int):
            return outcome
        self._dec_op = (mech_id, outcome[0], param, self.objects[int(handle)].role)
        return _OK

    def C_WrapKey(  # noqa: N802
        self, _sh: int, mech: Any, wrapping: int, target: int, out: Any, out_len: Any
    ) -> int:
        mech_id, param = _decode_mech(mech)
        self.used.append(mech_id)
        assert mech_id in (_KW, _CBC), mech_id
        stored = self.objects[int(target)]
        if stored.attrs.get(int(CKA_EXTRACTABLE), True) is False:
            return int(CKR_KEY_UNEXTRACTABLE)
        kek = self.objects[int(wrapping)].attrs[int(CKA_VALUE)]
        material = stored.attrs[int(CKA_VALUE)]
        if mech_id == _KW:
            payload = aes_key_wrap(kek, material)
        else:
            payload = self._aes(_CBC, kek, param, material, encrypt=True)
        if out is None:
            _fill_ulong(out_len, len(payload))
            return _OK
        ctypes.memmove(out, payload, len(payload))
        _fill_ulong(out_len, len(payload))
        return _OK


_NO_ECB = {"AES_CBC", "AES_CBC_PAD", "AES_KEY_GEN", "AES_KEY_WRAP"}
_WRAP_FLAGS = int(CKF_WRAP) | int(CKF_UNWRAP)
_AES_PROBES = [
    "allowed_mechanisms_widen",
    "allowed_mechanisms_narrow",
    "sensitive_downgrade",
    "extractable_escalate",
]


def _table(op: str, probe: str, rs: SimpleNamespace) -> None:
    method = getattr(tas.TestCopySetMutability(), f"test_{op}_table_change")
    method(rs, _PIN_CONFIG, probe)


def _no_ecb(fake: _NoEcbFake, mechs: set[str] = _NO_ECB) -> SimpleNamespace:
    return _session(fake, mechs, {"AES_KEY_WRAP": _WRAP_FLAGS, "AES_CBC": _WRAP_FLAGS})


@pytest.mark.parametrize("op", ["copy", "set"])
@pytest.mark.parametrize("probe", _AES_PROBES)
def test_violating_module_without_ecb_fails(op: str, probe: str) -> None:
    fake = _NoEcbFake(copy_mode="apply", set_mode="apply")
    _run_must_fail(_table, op, probe, _no_ecb(fake))
    # A downgrade that returns the known value needs no cipher to be proved.
    assert fake.used or probe == "sensitive_downgrade"
    assert C.get_records()[-1].reason == "self_contradiction", C.get_records()[-1].summary


@pytest.mark.parametrize("op", ["copy", "set"])
@pytest.mark.parametrize("probe", _AES_PROBES)
def test_refusing_module_without_ecb_passes(op: str, probe: str) -> None:
    fake = _NoEcbFake()
    _table(op, probe, _no_ecb(fake))
    assert [r.outcome for r in C.get_records()] == ["pass"] * len(C.get_records())
    assert C.get_records()


class _RewrittenKeyFake(_NoEcbFake):
    """A downgrade that exposes another key, which only the cipher can tie to the copy."""

    def C_CopyObject(  # noqa: N802
        self, _sh: int, handle: int, tmpl: Any, count: int, out: Any
    ) -> int:
        rv = super().C_CopyObject(_sh, handle, tmpl, count, out)
        stored = self.objects[self.created[-1]]
        stored.attrs[int(CKA_VALUE)] = stored.crypto_value = bytes(range(0x30, 0x40))
        return rv


def test_downgrade_witness_without_ecb_uses_the_other_cipher() -> None:
    fake = _RewrittenKeyFake(copy_mode="apply")
    _run_must_fail(_table, "copy", "sensitive_downgrade", _no_ecb(fake))
    assert fake.used == [_CBC]
    record = C.get_records()[-1]
    assert record.reason == "self_contradiction" and "functional witness" in str(record.summary)


def test_downgrade_witness_length_without_ecb_names_the_mechanism_used() -> None:
    fake = _RewrittenKeyFake(copy_mode="apply", encrypt_output_for={("copy", _CBC): b"x" * 5})
    _run_must_fail(_table, "copy", "sensitive_downgrade", _no_ecb(fake))
    record = C.get_records()[-1]
    assert (record.reason, record.mechanism) == ("wrong_result", "CKM_AES_CBC")


@pytest.mark.parametrize("probe", ["allowed_mechanisms_widen", "allowed_mechanisms_narrow"])
def test_wrong_output_without_ecb_names_the_mechanism_used(probe: str) -> None:
    fake = _NoEcbFake(encrypt_output_for={("create", _CBC): b"x" * 16})
    if probe == "allowed_mechanisms_narrow":
        fake = _NoEcbFake(encrypt_output_for={("create", _PAD): b"x" * 32})
    _run_must_fail(_table, "copy", probe, _no_ecb(fake))
    record = C.get_records()[-1]
    assert record.reason == "wrong_result"
    assert record.mechanism == ("CKM_AES_CBC" if "widen" in probe else "CKM_AES_CBC_PAD")


@pytest.mark.parametrize("op", ["copy", "set"])
def test_wrapping_without_ecb_and_key_wrap_uses_cbc(op: str) -> None:
    mechs = {"AES_CBC", "AES_KEY_GEN"}
    fake = _NoEcbFake(copy_mode="apply", set_mode="apply")
    _run_must_fail(_table, op, "extractable_escalate", _no_ecb(fake, mechs))
    assert set(fake.used) == {_CBC}
    assert C.get_records()[-1].reason == "self_contradiction", C.get_records()[-1].summary
    C.clear()
    _table(op, "extractable_escalate", _no_ecb(_NoEcbFake(), mechs))
    assert any("AES_CBC" in n.description for n in get_notes())


@pytest.mark.parametrize("op", ["copy", "set"])
def test_label_control_runs_without_ecb(op: str) -> None:
    _table(op, "label_control", _no_ecb(_NoEcbFake(copy_mode="apply", set_mode="apply")))


@pytest.mark.parametrize("op", ["copy", "set"])
def test_value_probe_still_needs_ecb(op: str) -> None:
    """Its accepted-change check lives in `_copy_mutability` and names AES-ECB."""
    with pytest.raises(Skipped, match="AES_ECB"):
        _table(op, "value", _no_ecb(_NoEcbFake()))


def test_widening_without_a_second_cbc_mode_skips_by_name() -> None:
    with pytest.raises(Skipped, match="AES_CBC_PAD"):
        _table("copy", "allowed_mechanisms_widen", _no_ecb(_NoEcbFake(), {"AES_CBC"}))


# --- wrap-strength note ----------------------------------------------------


def _downgrade(monkeypatch: pytest.MonkeyPatch, rs: SimpleNamespace) -> list[int]:
    used: list[int] = []
    monkeypatch.setattr(tas, "require_operational_aes_keygen", lambda *_a, **_k: None)
    monkeypatch.setattr(tas, "_raw_gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(tas, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        tas, "wrap_key", lambda _r, _s, _w, _t, mech, **_k: used.append(int(mech)) or b"w"
    )
    tas.TestWrapStrengthDowngrade().test_aes256_wrapped_under_aes128_note(rs)
    return used


def test_downgrade_note_uses_another_wrap_without_ecb_and_key_wrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs = _session(object(), {"AES_KEY_GEN", "AES_CBC"}, {"AES_CBC": _WRAP_FLAGS})
    assert _downgrade(monkeypatch, rs) == [_CBC]


def test_downgrade_note_with_ecb_and_no_key_wrap_skips_as_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs = _session(object(), {"AES_KEY_GEN", "AES_ECB", "AES_CBC"}, {"AES_CBC": _WRAP_FLAGS})
    with pytest.raises(Skipped, match="AES_KEY_WRAP"):
        _downgrade(monkeypatch, rs)


# --- RSA source size for the malformed-unwrap cells ------------------------


def _source(
    monkeypatch: pytest.MonkeyPatch,
    *,
    accepted: set[int],
    advertised: tuple[int, int],
    refusal: int = int(CKR_ATTRIBUTE_VALUE_INVALID),
) -> tuple[list[int], list[int]]:
    sizes: list[int] = []
    queries: list[int] = []

    def gen(_raw: Any, _sh: int, bits: int, **_kw: Any) -> tuple[int, int]:
        sizes.append(bits)
        if bits not in accepted:
            raise CkrAssertionError("C_GenerateKeyPair", refusal)
        return 11, 12

    def info(_raw: Any, _slot: int, mech: int) -> dict[str, int]:
        queries.append(int(mech))
        return {"min_key_size": advertised[0], "max_key_size": advertised[1], "flags": 0}

    monkeypatch.setattr(policy, "gen_rsa_keypair", gen)
    monkeypatch.setattr(policy, "get_mechanism_info", info)
    rs = SimpleNamespace(raw=object(), sh=1, slot_id=0)
    policy._generate_family_source(rs, "rsa", None, label="x", advertised_size=True)
    return sizes, queries


def test_rsa_source_keeps_2048_without_asking(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _source(monkeypatch, accepted={2048}, advertised=(512, 4096)) == ([2048], [])


@pytest.mark.parametrize(
    ("advertised", "bits"),
    [((3072, 4096), 3072), ((4096, 8192), 4096), ((6144, 8192), 6144), ((512, 1024), 1024)],
)
def test_rsa_source_takes_an_advertised_size(
    monkeypatch: pytest.MonkeyPatch, advertised: tuple[int, int], bits: int
) -> None:
    sizes, _queries = _source(monkeypatch, accepted={bits}, advertised=advertised)
    assert sizes == [2048, bits]
    assert any(str(bits) in n.description for n in get_notes())


@pytest.mark.parametrize(
    ("advertised", "refusal"),
    [((512, 4096), int(CKR_ATTRIBUTE_VALUE_INVALID)), ((3072, 4096), 0x30)],
)
def test_rsa_source_refusal_of_an_advertised_size_or_a_device_error_is_not_retried(
    monkeypatch: pytest.MonkeyPatch, advertised: tuple[int, int], refusal: int
) -> None:
    with pytest.raises(XFailed):
        _source(monkeypatch, accepted={3072}, advertised=advertised, refusal=refusal)


@pytest.mark.parametrize("violating", [False, True])
def test_unwrap_cell_with_another_rsa_size_still_judges_the_module(
    monkeypatch: pytest.MonkeyPatch, violating: bool
) -> None:
    cell = ("rsa", "swap_secret_class_asym_type")
    monkeypatch.setattr(policy, "_LABEL_NONCE_FACTORY", lambda: "t")
    monkeypatch.setattr(
        policy,
        "get_mechanism_info",
        lambda *_a: {"min_key_size": 3072, "max_key_size": 4096, "flags": 0},
    )
    fake = _PolicyFake(
        # The token takes AES keys but no RSA private key, so that one must be generated.
        create_refuse_key_type={int(CKK_RSA): int(CKR_TEMPLATE_INCONSISTENT)},
        keypair_script=[int(CKR_ATTRIBUTE_VALUE_INVALID), None],
        unwrap_script=[None, int(CKR_TEMPLATE_INCONSISTENT)],
        leak_labeled=_attempt_label("unwrap", *cell) if violating else None,
    )
    rs = _rs(fake)
    rs.slot_id = 0
    if violating:
        _run_must_fail(_qc4b_unwrap, rs, *cell)
    else:
        _qc4b_unwrap(rs, *cell)
    assert len(fake.keypair_calls) == 2
    assert len(fake.unwrap_calls) == 2
