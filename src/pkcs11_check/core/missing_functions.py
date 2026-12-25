"""Tell the reader of a run once which function the module does not implement.

A module may answer CKR_FUNCTION_NOT_SUPPORTED for a function that many tests need. Each of
them is only a skip then, so the run says it as a whole. The reason of such a skip ends with
`tag`, which names the function and the code. Only that is counted, however the test words the
rest. A function that worked in another test of the run is not missing, and the run says that.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from pkcs11_check.raw.metadata_std import ATTR_NAMES, KEY_TYPE_NAMES, OBJECT_CLASS_NAMES
from pkcs11_check.raw.rv import ObjectCall
from pkcs11_check.raw.types_std import CKO_CERTIFICATE, CKU_SO

_CODE = "CKR_FUNCTION_NOT_SUPPORTED"
_TAG = re.compile(rf"\[(C_\w+)(?: ([^\]:]+))?: {_CODE}\]")
_WORDS = re.compile(r"(C_\w+) is not supported by the module")


def tag(call: ObjectCall) -> str:
    """The end of a skip reason: which function is missing, and for which object and session."""
    words = []
    object_class, object_type = call.object_class, call.object_type
    if isinstance(object_class, int):
        name = OBJECT_CLASS_NAMES.get(object_class, f"class 0x{object_class:x}")
        words.append(f"for {'generated ' if call.generated else ''}{name}")
        if isinstance(object_type, int) and object_class != CKO_CERTIFICATE:
            words.append(KEY_TYPE_NAMES.get(object_type, f"type 0x{object_type:x}"))
        if call.parameters is not None:
            words.append(str(call.parameters))
    # Without CKA_PRIVATE in the template the module chooses, and nothing is said about it.
    asked_for = [] if call.private is None else ["private" if call.private else "public"]
    asked_for += ["token"] if call.token else []
    if asked_for:
        words.append(f"as {' '.join(asked_for)} object")
    if call.attributes:
        names = (ATTR_NAMES.get(attr, f"attribute 0x{attr:x}") for attr in call.attributes)
        words.append(f"with {' and '.join(dict.fromkeys(names))}")
    if call.session is not None:
        _slot, writable, user = call.session
        state = [] if writable else ["read-only"]
        state += ["public"] if user is None else ["SO"] if user == CKU_SO else []
        if state:
            words.append(f"in {' '.join(state)} session")
    return f"[{' '.join([call.function, *words])}: {_CODE}]"


def missing_in(reason: str) -> tuple[str, str] | None:
    """The function for whose absence a test was skipped with ``reason``, and its `tag`."""
    tags = list(_TAG.finditer(reason))
    if tags:
        return tags[-1][1], tags[-1][0]
    words = _WORDS.search(reason)
    return (words[1], tag(ObjectCall(words[1]))) if words else None


def works_elsewhere(function: str, test: str) -> str:
    """What an expected failure says instead of "not supported", if ``function`` works."""
    where = f"in {test}" if test else "earlier in this run"
    return f"the module offers {function}, but not for this request; it worked {where}"


def describe_missing_functions(
    units: Iterable[Mapping[str, Any]], coverage: Mapping[str, Any] | None
) -> str | None:
    """What a run skipped because of a missing function.

    ``coverage`` tells which functions worked in any test, so that a module which only
    sometimes says that it lacks one is not described as a module without it. Not every report
    has it: then nobody knows, and the text says only what the module answered.
    """
    skipped: Counter[str] = Counter()
    objects: dict[str, set[str]] = {}
    for unit in units:
        for reason, count in (unit.get("skip_reasons") or {}).items():
            for function, what in _TAG.findall(reason)[-1:]:
                skipped[function] += count
                objects.setdefault(function, set()).update({what} - {""})
    functions = (coverage or {}).get("function_coverage") or {}
    accepted = functions.get("ok_counts") if functions.get("ok_counts_measured", True) else None
    texts, missing = [], []
    for function, count in skipped.most_common():
        if accepted is None or accepted.get(function):
            kinds = f" ({', '.join(sorted(objects[function]))})" if objects[function] else ""
            tests = "1 test" if count == 1 else f"{count} tests"
            others = "" if accepted is None else ", but worked in others"
            texts.append(f"{function} answered {_CODE} in {tests}{kinds}{others}.")
        else:
            missing.append(f"{function} ({count})")
    if missing:
        texts.insert(
            0,
            "The module does not support these functions; skipped tests that need them: "
            f"{', '.join(missing)}.",
        )
    return " ".join(texts) or None


__all__ = ["describe_missing_functions", "missing_in", "tag", "works_elsewhere"]
