"""The existing raw layer, narrowed to this one profiling session and its objects."""

from __future__ import annotations

import ctypes
from typing import Any

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE_PTR,
    CK_BBOOL,
    CK_MECHANISM,
    CK_OBJECT_HANDLE,
    CK_SP800_108_KDF_PARAMS,
    CKA_EC_POINT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDH1_DERIVE,
    CKM_SHA256_KEY_DERIVATION,
    CKM_SHAKE_128_KEY_DERIVATION,
    CKM_SHAKE_256_KEY_DERIVATION,
    CKM_SP800_108_COUNTER_KDF,
    CKR_OK,
)

# The clauses below are a case safety invariant, not an untrusted provider
# sandbox. The operator still supplies an authorized disposable environment.
_METADATA = {"C_GetMechanismList", "C_GetMechanismInfo"}
_UNKEYED = {
    "C_Encrypt",
    "C_Decrypt",
    "C_EncryptUpdate",
    "C_EncryptFinal",
    "C_DecryptUpdate",
    "C_DecryptFinal",
    "C_EncryptMessage",
    "C_DecryptMessage",
    "C_MessageEncryptFinal",
    "C_MessageDecryptFinal",
    "C_SignRecover",
    "C_VerifyRecover",
    "C_Sign",
    "C_SignUpdate",
    "C_SignFinal",
    "C_Verify",
    "C_VerifyUpdate",
    "C_VerifyFinal",
    "C_GetSessionInfo",
    "C_SessionCancel",
    "C_DigestInit",
    "C_DigestUpdate",
    "C_DigestFinal",
}
_KEYS = {
    "C_EncryptInit": (2,),
    "C_DecryptInit": (2,),
    "C_MessageEncryptInit": (2,),
    "C_MessageDecryptInit": (2,),
    "C_SignRecoverInit": (2,),
    "C_VerifyRecoverInit": (2,),
    "C_SignInit": (2,),
    "C_VerifyInit": (2,),
    "C_WrapKey": (2, 3),
    "C_UnwrapKey": (2,),
    "C_DeriveKey": (2,),
    "C_DestroyObject": (1,),
    "C_DigestKey": (1,),
    "C_GetAttributeValue": (1,),
}
# (template pointer argument, count argument) for each distinct output.
_TEMPLATES = {
    "C_CreateObject": ((1, 2),),
    "C_GenerateKey": ((2, 3),),
    "C_GenerateKeyPair": ((2, 3), (4, 5)),
    "C_UnwrapKey": ((5, 6),),
    "C_DeriveKey": ((3, 4),),
}
_PUBLIC_METADATA = {CKA_KEY_TYPE, CKA_VALUE_LEN, CKA_TOKEN, CKA_SENSITIVE, CKA_EXTRACTABLE}
_DERIVATIONS = {
    CKM_SHA256_KEY_DERIVATION,
    CKM_ECDH1_DERIVE,
    CKM_SP800_108_COUNTER_KDF,
    CKM_SHAKE_128_KEY_DERIVATION,
    CKM_SHAKE_256_KEY_DERIVATION,
}
_HOST_MEMBERS = {
    "available_function_names",
    "selected_function_list_names",
    "missing_function_list_names",
    "call_log",
    "call_log_ok",
    "interface_version",
    "used_mechanisms",
    "mechanism_counts",
    "mechanism_rv_counts",
    "get_rv_trace",
    "rv_trace_dropped",
}


def _int(value: Any) -> int:
    return int(getattr(value, "value", value))


def _attrs(ptr: Any, count: int) -> list[Any]:
    # Inputs here come only from the existing, kept-alive Python recipes.
    if not ptr or not 0 < count <= 64:
        raise AdmissionError("Disposable profile requires a bounded explicit object template.")
    array = ctypes.cast(ptr, CK_ATTRIBUTE_PTR)
    return [array[index] for index in range(count)]


def _session_template(ptr: Any, count: int) -> None:
    attrs = _attrs(ptr, count)
    for kind, label in ((CKA_TOKEN, "CKA_TOKEN"), (CKA_PRIVATE, "CKA_PRIVATE")):
        matching = [a for a in attrs if a.type == kind]
        if len(matching) != 1:
            raise AdmissionError(f"Disposable object template requires explicit {label}=false.")
        entry = matching[0]
        if (
            entry.ulValueLen != ctypes.sizeof(CK_BBOOL)
            or not entry.pValue
            or ctypes.cast(entry.pValue, ctypes.POINTER(CK_BBOOL)).contents.value != 0
        ):
            raise AdmissionError(f"Disposable object template requires explicit {label}=false.")


def _no_additional_derived_keys(mechanism_arg: Any) -> None:
    mechanism = getattr(mechanism_arg, "_obj", None)
    if not isinstance(mechanism, CK_MECHANISM) or mechanism.mechanism not in _DERIVATIONS:
        raise AdmissionError("Unreviewed derivation not allowed in disposable profiling.")
    if mechanism.mechanism == CKM_SP800_108_COUNTER_KDF:
        if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(
            CK_SP800_108_KDF_PARAMS
        ):
            raise AdmissionError("Unexpected SP800-108 parameters in disposable profiling.")
        params = ctypes.cast(mechanism.pParameter, ctypes.POINTER(CK_SP800_108_KDF_PARAMS)).contents
        if params.ulAdditionalDerivedKeys or params.pAdditionalDerivedKeys:
            raise AdmissionError(
                "Additional derived objects are not allowed in disposable profiling."
            )


class SessionObjectGuard:
    """Constrain existing native recipes to only public objects created by this case."""

    def __init__(self, raw: RawPKCS11, *, session: int, slot: int) -> None:
        self._raw = raw
        self._session = session
        self._slot = slot
        self._owned: set[int] = set()
        self._generated_ec_public: set[int] = set()

    def _call(self, name: str, *args: Any) -> Any:
        if name in _METADATA:
            if _int(args[0]) != self._slot:
                raise AdmissionError("Profile operation attempted to use a different slot.")
            return getattr(self._raw, name)(*args)
        if _int(args[0]) != self._session:
            raise AdmissionError("Profile operation attempted to use a different session.")
        if any(_int(args[index]) not in self._owned for index in _KEYS.get(name, ())):
            raise AdmissionError("Disposable profile object is not owned by this case.")
        if name == "C_GetAttributeValue":
            allowed = _PUBLIC_METADATA
            if _int(args[1]) in self._generated_ec_public:
                allowed = allowed | {CKA_EC_POINT}
            if any(attribute.type not in allowed for attribute in _attrs(args[2], _int(args[3]))):
                raise AdmissionError(
                    "Disposable profile may read only reviewed public key metadata."
                )
        templates = _TEMPLATES.get(name, ())
        for index, count in templates:
            _session_template(args[index], _int(args[count]))
        if name == "C_DeriveKey":
            _no_additional_derived_keys(args[1])
        rv = getattr(self._raw, name)(*args)
        if rv == CKR_OK and templates:
            handles = [
                ctypes.cast(arg, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value
                for arg in args[-len(templates) :]
            ]
            if len(set(handles)) != len(handles) or any(
                handle <= 0 or handle in self._owned for handle in handles
            ):
                raise AdmissionError("Provider did not return new distinct session-object handles.")
            self._owned.update(handles)
            mechanism = getattr(args[1], "_obj", None)
            if (
                name == "C_GenerateKeyPair"
                and isinstance(mechanism, CK_MECHANISM)
                and mechanism.mechanism == CKM_EC_KEY_PAIR_GEN
            ):
                # C_GenerateKeyPair returns the public handle first.
                self._generated_ec_public.add(handles[0])
        if rv == CKR_OK and name == "C_DestroyObject":
            self._owned.remove(_int(args[1]))
            self._generated_ec_public.discard(_int(args[1]))
        return rv

    def __getattr__(self, name: str) -> Any:
        if name in _HOST_MEMBERS:
            return getattr(self._raw, name)
        if name in _METADATA or name in _UNKEYED or name in _KEYS or name in _TEMPLATES:

            def invoke(*args: Any) -> Any:
                return self._call(name, *args)

            return invoke
        if name.startswith("C_"):
            raise AdmissionError("This native call is not allowed in disposable profiling.")
        raise AttributeError(name)
