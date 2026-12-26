"""Return codes that the standard keeps for certain functions, seen from another one.

For some codes the chapter about the return values says "This value can only be returned by" and
names the functions. A client that gets such a code from another function cannot know what it
means. The check looks at the counted return values of each test, so it costs no call.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CKR_ACTION_PROHIBITED,
    CKR_CANT_LOCK,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_FUNCTION_NOT_PARALLEL,
    CKR_KEY_CHANGED,
    CKR_KEY_INDIGESTIBLE,
    CKR_KEY_NEEDED,
    CKR_NEED_TO_CREATE_THREADS,
    CKR_NO_EVENT,
    CKR_RANDOM_SEED_NOT_SUPPORTED,
    CKR_SAVED_STATE_INVALID,
    CKR_SEED_RANDOM_REQUIRED,
    CKR_SESSION_COUNT,
    CKR_SESSION_EXISTS,
    CKR_SESSION_PARALLEL_NOT_SUPPORTED,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_UNWRAPPING_KEY_SIZE_RANGE,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
    CKR_USER_PIN_NOT_INITIALIZED,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
    CKR_WRAPPING_KEY_SIZE_RANGE,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)

_INITIALIZE = frozenset({"C_Initialize"})
_RESTORE = frozenset({"C_SetOperationState"})
_LOGIN = frozenset({"C_Login", "C_LoginUser"})
_UNWRAP = frozenset({"C_UnwrapKey", "C_UnwrapKeyAuthenticated", "C_DecapsulateKey"})
_WRAP = frozenset({"C_WrapKey", "C_WrapKeyAuthenticated"})

#: The functions named in the sentence about each code, and those that have it in their own list
#: of return values: some sentences are older than the functions of version 3.
#: CKR_OPERATION_CANCEL_FAILED is not here, because the lists of many functions contradict it.
ONLY_FROM: dict[int, frozenset[str]] = {
    int(CKR_ACTION_PROHIBITED): frozenset(
        {"C_CopyObject", "C_SetAttributeValue", "C_DestroyObject"}
    ),
    int(CKR_CANT_LOCK): _INITIALIZE,
    int(CKR_CRYPTOKI_ALREADY_INITIALIZED): _INITIALIZE,
    int(CKR_NEED_TO_CREATE_THREADS): _INITIALIZE,
    int(CKR_FUNCTION_NOT_PARALLEL): frozenset({"C_GetFunctionStatus", "C_CancelFunction"}),
    int(CKR_KEY_CHANGED): _RESTORE,
    int(CKR_KEY_NEEDED): _RESTORE,
    int(CKR_SAVED_STATE_INVALID): _RESTORE,
    int(CKR_KEY_INDIGESTIBLE): frozenset({"C_DigestKey", "C_DigestXofKeyValue"}),
    int(CKR_NO_EVENT): frozenset({"C_WaitForSlotEvent"}),
    int(CKR_RANDOM_SEED_NOT_SUPPORTED): frozenset({"C_SeedRandom"}),
    int(CKR_SEED_RANDOM_REQUIRED): frozenset({"C_GenerateRandom"}),
    int(CKR_SESSION_COUNT): frozenset({"C_OpenSession"}),
    int(CKR_SESSION_PARALLEL_NOT_SUPPORTED): frozenset({"C_OpenSession"}),
    int(CKR_SESSION_EXISTS): frozenset({"C_InitToken"}),
    int(CKR_USER_ALREADY_LOGGED_IN): _LOGIN,
    int(CKR_USER_ANOTHER_ALREADY_LOGGED_IN): _LOGIN,
    int(CKR_USER_PIN_NOT_INITIALIZED): _LOGIN,
    int(CKR_UNWRAPPING_KEY_HANDLE_INVALID): _UNWRAP,
    int(CKR_UNWRAPPING_KEY_SIZE_RANGE): _UNWRAP,
    int(CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT): _UNWRAP,
    int(CKR_WRAPPED_KEY_INVALID): _UNWRAP,
    int(CKR_WRAPPED_KEY_LEN_RANGE): _UNWRAP,
    int(CKR_WRAPPING_KEY_HANDLE_INVALID): _WRAP,
    int(CKR_WRAPPING_KEY_SIZE_RANGE): _WRAP,
    int(CKR_WRAPPING_KEY_TYPE_INCONSISTENT): _WRAP,
}
#: These return the result of another function.
_FOR_ANOTHER = frozenset({"C_AsyncComplete", "C_AsyncGetID", "C_AsyncJoin"})

#: The pairs that a test of this process has a note about.
_told: set[tuple[str, int]] = set()


def misplaced(entry: dict[str, Any]) -> set[tuple[str, int]]:
    """The functions and codes in the counters of a test that do not belong together."""
    found = set()
    for module in entry.get("by_module", {}).values():
        for bucket in module["buckets"].values():
            for function, counts in bucket["by_fn"].items():
                for code in counts["by_rv"]:
                    allowed = ONLY_FROM.get(int(code))
                    if allowed and function not in allowed | _FOR_ANOTHER:
                        found.add((function, int(code)))
    return found


def note_misplaced(entry: dict[str, Any]) -> None:
    """Add a note to the test for each pair that no test before it has shown.

    It is a note and no failure: the same chapter asks a client for leeway, and the test itself
    judges whether the call had to fail.
    """
    for function, code in sorted(misplaced(entry) - _told):
        _told.add((function, code))
        note(
            f"{function} returned {ckr_name(code)}, which can only be returned by "
            f"{' or '.join(sorted(ONLY_FROM[code]))}",
            ComplianceLevel.EXTENDED,
            reference="PKCS#11 v3.2, function return values",
            test_id=function,
        )
