"""Provider-free admission and raw attribution for message signatures."""

import ctypes
from collections import Counter, defaultdict
from collections.abc import Callable
from typing import Any, cast

import pytest

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.metadata_std import FUNCTION_SIGNATURES
from pkcs11_check.raw.pack import attr_bool, mech_simple, template
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_SESSION = 41
_OWNED = 7
_KEYED = ("C_MessageSignInit", "C_MessageVerifyInit", "C_VerifySignatureInit")
_CONTINUATIONS = (
    "C_SignMessage",
    "C_SignMessageBegin",
    "C_SignMessageNext",
    "C_MessageSignFinal",
    "C_VerifyMessage",
    "C_VerifyMessageBegin",
    "C_VerifyMessageNext",
    "C_MessageVerifyFinal",
    "C_VerifySignature",
    "C_VerifySignatureUpdate",
    "C_VerifySignatureFinal",
)
# The complement of the base guard's admission, less this change's fourteen names.
_EXCLUDED = """
C_AsyncComplete C_AsyncGetID C_AsyncJoin C_CancelFunction C_CloseAllSessions C_CloseSession
C_DecryptDigestUpdate C_DecryptMessageBegin C_DecryptMessageNext C_DecryptVerifyUpdate
C_Digest C_DigestEncryptUpdate C_DigestXof C_DigestXofExtract C_DigestXofFinal C_DigestXofInit
C_DigestXofKeyValue C_DigestXofUpdate C_EncryptMessageBegin C_EncryptMessageNext C_Finalize
C_FindObjects C_FindObjectsFinal C_FindObjectsInit C_GenerateRandom C_GetFunctionList
C_GetFunctionStatus C_GetInfo C_GetInterface C_GetInterfaceList C_GetOperationState
C_GetSessionValidationFlags C_GetSlotInfo C_GetSlotList C_GetTokenInfo C_InitPIN C_InitToken
C_Initialize C_Login C_LoginUser C_Logout C_OpenSession C_SeedRandom C_SetOperationState
C_SetPIN C_SignEncryptUpdate C_WaitForSlotEvent
""".split()


class _Inert:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def __getattr__(self, name: str) -> Callable[..., int]:
        def call(*args: Any) -> int:
            self.calls.append((name, args))
            if name == "C_CreateObject":
                ctypes.cast(args[-1], ctypes.POINTER(ck.CK_OBJECT_HANDLE)).contents.value = _OWNED
            return int(ck.CKR_OK)

        return call


@pytest.fixture
def guard_and_native() -> tuple[SessionObjectGuard, _Inert]:
    native = _Inert()
    guard = SessionObjectGuard(cast(RawPKCS11, native), session=_SESSION, slot=3)
    attrs = template(attr_bool(ck.CKA_TOKEN, False), attr_bool(ck.CKA_PRIVATE, False))
    key = ck.CK_OBJECT_HANDLE(0)
    assert guard.C_CreateObject(_SESSION, attrs.ptr, attrs.count, ctypes.byref(key)) == ck.CKR_OK
    assert key.value == _OWNED
    native.calls.clear()
    return guard, native


@pytest.mark.parametrize("name", _KEYED + _CONTINUATIONS)
def test_signature_calls_use_only_the_case_session_and_key(
    guard_and_native: tuple[SessionObjectGuard, _Inert], name: str
) -> None:
    guard, native = guard_and_native
    packed = mech_simple(ck.CKM_SHA256_RSA_PKCS)
    # Keep argument positions and count faithful to the bound ABI. The stand-in
    # never consumes the input or output buffers.
    args: tuple[Any, ...] = (None,) * (len(FUNCTION_SIGNATURES[name]) - 1)
    if name in _KEYED:
        args = (packed.byref(), _OWNED, *args[2:])
    call = getattr(guard, name)
    with pytest.raises(AdmissionError, match="different session"):
        call(_SESSION + 1, *args)
    if name in _KEYED:
        with pytest.raises(AdmissionError, match="not owned"):
            call(_SESSION, args[0], _OWNED + 1, *args[2:])
    assert native.calls == []
    assert call(_SESSION, *args) == ck.CKR_OK
    assert native.calls == [(name, (_SESSION, *args))]


@pytest.mark.parametrize("name", _KEYED)
@pytest.mark.parametrize(
    ("mechanism", "reason"),
    [(None, "typed backing"), (ck.CKM_VENDOR_DEFINED + 1, "vendor mechanism")],
)
def test_signature_init_requires_a_typed_standard_mechanism(
    guard_and_native: tuple[SessionObjectGuard, _Inert],
    name: str,
    mechanism: int | None,
    reason: str,
) -> None:
    guard, native = guard_and_native
    packed = None if mechanism is None else mech_simple(mechanism)
    args = (None,) * (len(FUNCTION_SIGNATURES[name]) - 3)
    with pytest.raises(AdmissionError, match=reason):
        getattr(guard, name)(_SESSION, packed.byref() if packed else None, _OWNED, *args)
    assert native.calls == []


@pytest.mark.parametrize("name", _EXCLUDED)
def test_unadmitted_native_calls_still_raise(
    guard_and_native: tuple[SessionObjectGuard, _Inert], name: str
) -> None:
    guard, native = guard_and_native
    assert name in FUNCTION_SIGNATURES
    with pytest.raises(AdmissionError, match="not allowed"):
        getattr(guard, name)
    assert native.calls == []


def test_verify_signature_init_attributes_a_returned_refusal_to_its_mechanism() -> None:
    mechanism = int(ck.CKM_SHA256_RSA_PKCS)
    rv = int(ck.CKR_MECHANISM_INVALID)
    raw = object.__new__(RawPKCS11)
    raw._funcs = {"C_VerifySignatureInit": lambda *_: rv}
    raw._call_log = defaultdict(int)
    raw._call_log_ok = defaultdict(int)
    raw._used_mechanisms = set()
    raw._mechanism_counts = Counter()
    raw._mechanism_rv_counts = defaultdict(Counter)
    raw._journal = None
    raw.enable_rv_trace()

    packed = mech_simple(mechanism)
    signature = (ck.CK_BYTE * 256)()
    result = raw.C_VerifySignatureInit(_SESSION, packed.byref(), _OWNED, signature, len(signature))
    assert result == rv
    assert raw.mechanism_counts == {mechanism: 1}
    assert raw.mechanism_rv_counts == {mechanism: {rv: 1}}
    assert len(raw.rv_trace) == 1
    assert raw.rv_trace[0]["fn"] == "C_VerifySignatureInit"
    assert raw.rv_trace[0]["mech"] == mechanism
    assert raw.rv_trace[0]["rv"] == rv
