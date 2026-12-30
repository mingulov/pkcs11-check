"""The parameters of each function, as the XML format names them.

The names are those of the PKCS#11 specification without their Hungarian prefix (section 4.1 of
the Profiles). A count that belongs to an array or a buffer has no element of its own, and
reserved parameters have none either (sections 4.2 and 4.3.6).

``name:kind`` stands for one parameter, or for a pointer and its length. Kinds of input:
``handle`` ``slot`` ``bool`` ``flags`` ``CKU`` ``CKM`` ``CKS`` (one value), ``bytes`` ``text``
``pin`` ``label`` ``state`` (a buffer), ``template`` ``mechanism`` ``parameter`` ``initargs``.
Kinds of output: ``out`` (a buffer that can be asked for its length), ``fill`` (a buffer of a
fixed length), ``new`` (a handle), ``result`` (a number), ``list`` ``find`` (arrays), ``read`` (a
template to fill), and a ``CK_`` structure. ``null`` is a reserved pointer,
``callback`` a function that is not given.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache

from pkcs11_check.raw.api import OPTIONAL_ATOMIC_EXPORTS, OPTIONAL_XOF_EXPORTS

_CRYPT = "Session:handle {0}:bytes {1}:out"
_INIT = "Session:handle Mechanism:mechanism Key:handle"
_SESSION = "Session:handle"
_PART = "Session:handle Part:bytes"
_MESSAGE = "Session:handle Parameter:parameter"
_AAD = f"{_MESSAGE} AssociatedData:bytes"

_CALLS = {
    "C_Initialize": "InitArgs:initargs",
    "C_Finalize": "-:null",
    "C_GetInfo": "Info:CK_INFO",
    "C_GetSlotList": "TokenPresent:bool SlotList/SlotID:list",
    "C_GetSlotInfo": "SlotID:slot SlotInfo:CK_SLOT_INFO",
    "C_GetTokenInfo": "SlotID:slot TokenInfo:CK_TOKEN_INFO",
    "C_GetMechanismList": "SlotID:slot MechanismList/Type:list",
    "C_GetMechanismInfo": "SlotID:slot Type:CKM MechanismInfo:CK_MECHANISM_INFO",
    "C_InitToken": "SlotID:slot Pin:pin Label:label",
    "C_InitPIN": "Session:handle Pin:pin",
    "C_SetPIN": "Session:handle OldPin:pin NewPin:pin",
    "C_OpenSession": "SlotID:slot Flags:flags -:null -:callback Session:new",
    "C_CloseSession": _SESSION,
    "C_CloseAllSessions": "SlotID:slot",
    "C_GetSessionInfo": "Session:handle SessionInfo:CK_SESSION_INFO",
    "C_GetOperationState": "Session:handle OperationState:out",
    "C_SetOperationState": (
        "Session:handle OperationState:state EncryptionKey:handle AuthenticationKey:handle"
    ),
    "C_Login": "Session:handle UserType:CKU Pin:pin",
    "C_LoginUser": "Session:handle UserType:CKU Pin:pin Username:text",
    "C_Logout": _SESSION,
    "C_SessionCancel": "Session:handle Flags:flags",
    "C_CreateObject": "Session:handle Template:template Object:new",
    "C_CopyObject": "Session:handle Object:handle Template:template NewObject:new",
    "C_DestroyObject": "Session:handle Object:handle",
    "C_GetObjectSize": "Session:handle Object:handle Size:result",
    "C_GetAttributeValue": "Session:handle Object:handle Template:read",
    "C_SetAttributeValue": "Session:handle Object:handle Template:template",
    "C_FindObjectsInit": "Session:handle Template:template",
    "C_FindObjects": "Session:handle Object/Object:find",
    "C_FindObjectsFinal": _SESSION,
    "C_EncryptInit": _INIT,
    "C_Encrypt": _CRYPT.format("Data", "EncryptedData"),
    "C_EncryptUpdate": _CRYPT.format("Part", "EncryptedPart"),
    "C_EncryptFinal": "Session:handle LastEncryptedPart:out",
    "C_DecryptInit": _INIT,
    "C_Decrypt": _CRYPT.format("EncryptedData", "Data"),
    "C_DecryptUpdate": _CRYPT.format("EncryptedPart", "Part"),
    "C_DecryptFinal": "Session:handle LastPart:out",
    "C_DigestInit": "Session:handle Mechanism:mechanism",
    "C_Digest": _CRYPT.format("Data", "Digest"),
    "C_DigestUpdate": _PART,
    "C_DigestKey": "Session:handle Key:handle",
    "C_DigestFinal": "Session:handle Digest:out",
    "C_SignInit": _INIT,
    "C_Sign": _CRYPT.format("Data", "Signature"),
    "C_SignUpdate": _PART,
    "C_SignFinal": "Session:handle Signature:out",
    "C_SignRecoverInit": _INIT,
    "C_SignRecover": _CRYPT.format("Data", "Signature"),
    "C_VerifyInit": _INIT,
    "C_Verify": "Session:handle Data:bytes Signature:bytes",
    "C_VerifyUpdate": _PART,
    "C_VerifyFinal": "Session:handle Signature:bytes",
    "C_VerifyRecoverInit": _INIT,
    "C_VerifyRecover": _CRYPT.format("Signature", "Data"),
    "C_DigestEncryptUpdate": _CRYPT.format("Part", "EncryptedPart"),
    "C_DecryptDigestUpdate": _CRYPT.format("EncryptedPart", "Part"),
    "C_SignEncryptUpdate": _CRYPT.format("Part", "EncryptedPart"),
    "C_DecryptVerifyUpdate": _CRYPT.format("EncryptedPart", "Part"),
    "C_GenerateKey": "Session:handle Mechanism:mechanism Template:template Key:new",
    "C_GenerateKeyPair": (
        "Session:handle Mechanism:mechanism PublicKeyTemplate:template "
        "PrivateKeyTemplate:template PublicKey:new PrivateKey:new"
    ),
    "C_WrapKey": (
        "Session:handle Mechanism:mechanism WrappingKey:handle Key:handle WrappedKey:out"
    ),
    "C_UnwrapKey": (
        "Session:handle Mechanism:mechanism UnwrappingKey:handle WrappedKey:bytes "
        "Template:template Key:new"
    ),
    "C_WrapKeyAuthenticated": (
        "Session:handle Mechanism:mechanism WrappingKey:handle Key:handle "
        "AssociatedData:bytes WrappedKey:out"
    ),
    "C_UnwrapKeyAuthenticated": (
        "Session:handle Mechanism:mechanism UnwrappingKey:handle WrappedKey:bytes "
        "Template:template AssociatedData:bytes Key:new"
    ),
    "C_DeriveKey": ("Session:handle Mechanism:mechanism BaseKey:handle Template:template Key:new"),
    "C_EncapsulateKey": (
        "Session:handle Mechanism:mechanism PublicKey:handle Template:template "
        "Ciphertext:out Key:new"
    ),
    "C_DecapsulateKey": (
        "Session:handle Mechanism:mechanism PrivateKey:handle Template:template "
        "Ciphertext:bytes Key:new"
    ),
    "C_SeedRandom": "Session:handle Seed:bytes",
    "C_GenerateRandom": "Session:handle RandomData:fill",
    "C_GetFunctionStatus": _SESSION,
    "C_CancelFunction": _SESSION,
    "C_WaitForSlotEvent": "Flags:flags Slot:result -:null",
    "C_MessageEncryptInit": _INIT,
    "C_EncryptMessage": f"{_AAD} Plaintext:bytes Ciphertext:out",
    "C_EncryptMessageBegin": _AAD,
    "C_EncryptMessageNext": f"{_MESSAGE} PlaintextPart:bytes CiphertextPart:out Flags:flags",
    "C_MessageEncryptFinal": _SESSION,
    "C_MessageDecryptInit": _INIT,
    "C_DecryptMessage": f"{_AAD} Ciphertext:bytes Plaintext:out",
    "C_DecryptMessageBegin": _AAD,
    "C_DecryptMessageNext": f"{_MESSAGE} CiphertextPart:bytes PlaintextPart:out Flags:flags",
    "C_MessageDecryptFinal": _SESSION,
    "C_MessageSignInit": _INIT,
    "C_SignMessage": f"{_MESSAGE} Data:bytes Signature:out",
    "C_SignMessageBegin": _MESSAGE,
    "C_SignMessageNext": f"{_MESSAGE} DataPart:bytes Signature:out",
    "C_MessageSignFinal": _SESSION,
    "C_MessageVerifyInit": _INIT,
    "C_VerifyMessage": f"{_MESSAGE} Data:bytes Signature:bytes",
    "C_VerifyMessageBegin": _MESSAGE,
    "C_VerifyMessageNext": f"{_MESSAGE} DataPart:bytes Signature:bytes",
    "C_MessageVerifyFinal": _SESSION,
    "C_VerifySignatureInit": f"{_INIT} Signature:bytes",
    "C_VerifySignature": "Session:handle Data:bytes",
    "C_VerifySignatureUpdate": _PART,
    "C_VerifySignatureFinal": _SESSION,
    "C_GetSessionValidationFlags": "Session:handle Type:CKS Flags:result",
}

#: Functions of the standard that this command cannot call, and why.
NOT_SUPPORTED = {
    **dict.fromkeys(
        ("C_GetFunctionList", "C_GetInterface", "C_GetInterfaceList"),
        "it returns a table of functions, which the format cannot express",
    ),
    **dict.fromkeys(
        ("C_AsyncComplete", "C_AsyncGetID", "C_AsyncJoin"),
        "asynchronous functions are not supported by this version",
    ),
    **dict.fromkeys(
        OPTIONAL_XOF_EXPORTS + OPTIONAL_ATOMIC_EXPORTS,
        "functions of the draft of PKCS #11 3.3 are not supported by this version",
    ),
}

#: They change or erase what is on the token for everybody.
DESTRUCTIVE = frozenset({"C_InitToken", "C_InitPIN", "C_SetPIN"})

#: They change or end an object. Without ``--destructive`` it has to be one of the scenario.
CHANGING_OBJECTS = frozenset({"C_DestroyObject", "C_SetAttributeValue"})

#: They have a PIN, and the token may lock after some wrong ones.
WITH_PIN = frozenset({"C_Login", "C_LoginUser", "C_SetPIN", "C_InitPIN", "C_InitToken"})

#: They make an object, one for each template; their ``new`` outputs are its handles.
CREATING = frozenset(
    {
        "C_CreateObject",
        "C_CopyObject",
        "C_GenerateKey",
        "C_GenerateKeyPair",
        "C_UnwrapKey",
        "C_UnwrapKeyAuthenticated",
        "C_DeriveKey",
        "C_EncapsulateKey",
        "C_DecapsulateKey",
    }
)

#: Their templates can put an object on the token. That may take the place of another one: some
#: modules keep one object for each class and CKA_ID, and some tokens have fixed places for keys.
STORING = CREATING | {"C_SetAttributeValue"}

#: They make an object from a key, and the parameter of that key. A template inside the key, such
#: as CKA_UNWRAP_TEMPLATE, is added to the one of the call.
FROM_KEY = {
    "C_UnwrapKey": "UnwrappingKey",
    "C_UnwrapKeyAuthenticated": "UnwrappingKey",
    "C_DeriveKey": "BaseKey",
    "C_EncapsulateKey": "PublicKey",
    "C_DecapsulateKey": "PrivateKey",
}

_INPUTS = frozenset(
    "handle slot bool flags CKU CKM CKS bytes text pin label state template mechanism".split()
)
#: Without an element for them, NULL and no length are passed, or the output is not asked for.
_OPTIONAL = frozenset("initargs parameter new result null callback".split())


@dataclass(frozen=True)
class Parameter:
    name: str
    kind: str
    #: The name of the elements of an array.
    item: str = ""

    @property
    def is_input_only(self) -> bool:
        return self.kind in _INPUTS or self.kind in ("initargs", "parameter")

    @property
    def is_structure(self) -> bool:
        return self.kind.startswith("CK_")

    @property
    def is_required(self) -> bool:
        return self.kind not in _OPTIONAL and not self.is_structure

    def matches(self, name: str) -> bool:
        # The specification calls the output of every C_Get*Info "pInfo".
        names = {self.name.lower()} | ({"info"} if self.is_structure else set())
        return name.lower() in names


@cache
def parameters(function: str) -> tuple[Parameter, ...] | None:
    """The parameters of a function in the order of the call, or None for an unknown one."""
    text = _CALLS.get(function)
    if text is None:
        return None
    found = []
    for part in text.split():
        name, _, kind = part.partition(":")
        name, _, item = name.partition("/")
        found.append(Parameter(name, kind, item))
    return tuple(found)


def functions() -> tuple[str, ...]:
    return tuple(_CALLS)
