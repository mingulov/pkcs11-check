"""What the Provider Behavior Profile measured for each mechanism, as a small document."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core.characterization.choices import module_choices
from pkcs11_check.core.characterization.codec import ProfileError
from pkcs11_check.core.characterization.coverage import coverage_summary, mechanism_matrix
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.core.characterization.profile_selection import (
    SELECTION_FILE,
    profile_node,
    read_bound_selection,
)
from pkcs11_check.raw.rv import ckr_name

#: An operation, as its flag in CK_MECHANISM_INFO and as a column of the page.
OPERATIONS = {
    "CKF_GENERATE": "new key",
    "CKF_GENERATE_KEY_PAIR": "new key",
    "CKF_ENCRYPT": "encrypt",
    "CKF_DECRYPT": "decrypt",
    "CKF_SIGN": "sign",
    "CKF_SIGN_RECOVER": "sign recover",
    "CKF_VERIFY": "verify",
    "CKF_VERIFY_RECOVER": "verify recover",
    "CKF_DIGEST": "digest",
    "CKF_WRAP": "wrap",
    "CKF_UNWRAP": "unwrap",
    "CKF_DERIVE": "derive",
    "CKF_ENCAPSULATE": "encapsulate",
    "CKF_DECAPSULATE": "decapsulate",
}
# Which call belongs to which operation. The longer names come first.
_CALLS = (
    ("C_GenerateKeyPair", "CKF_GENERATE_KEY_PAIR"),
    ("C_GenerateKey", "CKF_GENERATE"),
    ("C_Encapsulate", "CKF_ENCAPSULATE"),
    ("C_Decapsulate", "CKF_DECAPSULATE"),
    ("C_Encrypt", "CKF_ENCRYPT"),
    ("C_Decrypt", "CKF_DECRYPT"),
    ("C_SignRecover", "CKF_SIGN_RECOVER"),
    ("C_Sign", "CKF_SIGN"),
    ("C_VerifyRecover", "CKF_VERIFY_RECOVER"),
    ("C_Verify", "CKF_VERIFY"),
    ("C_Digest", "CKF_DIGEST"),
    ("C_Wrap", "CKF_WRAP"),
    ("C_Unwrap", "CKF_UNWRAP"),
    ("C_Derive", "CKF_DERIVE"),
)
# The answer that a request with a small buffer has to get.
_SMALL_BUFFER = "CKR_BUFFER_TOO_SMALL"
# This is about the function, and the same for each mechanism.
_NO_FUNCTION = "CKR_FUNCTION_NOT_SUPPORTED"
_INFO_CALLS = ("C_GetInfo", "C_GetSlotInfo", "C_GetTokenInfo")
#: What the page says about a key of a case, the most telling one first.
_PARAMETERS = ("parameter_set", "curve", "key_bits")


def operation_of(function: str | None) -> str | None:
    """The flag of the operation that a function belongs to."""
    return next((flag for call, flag in _CALLS if str(function).startswith(call)), None)


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _name(row: dict[str, Any]) -> str:
    """The first name of a mechanism, or its number in the form of the test run."""
    names = _list(row.get("names"))
    if names:
        return str(names[0])
    try:
        return f"0x{int(str(row.get('hex')), 16):08x}"
    except ValueError:
        return str(row.get("hex"))


def _fields(profile: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The agreed numbers of the library, the slot and the token. None: the module knows none."""
    found: dict[str, dict[str, Any]] = {}
    for attempt in _list(profile.get("attempts")):
        evidence = _dict(_dict(attempt).get("field_evidence"))
        name = evidence.get("operation")
        if name not in _INFO_CALLS or name in found:
            continue
        found[name] = {}
        for key, status in _dict(evidence.get("field_status")).items():
            values, meanings = _list(status.get("values")), _list(status.get("meanings"))
            if not values:
                continue
            one: Any = values[0]
            if meanings and meanings[0] == "unavailable_information":
                one = None
            elif key.endswith("_version") and isinstance(one, list):
                one = ".".join(str(part) for part in one)
            short = {"slot_flags": "flags", "token_flags": "flags"}.get(key, key)
            found[name][short] = one
    return found


def _counts(name: str, matrix: dict[str, Any], refusals: Iterable[Any]) -> dict[str, Any]:
    """For each operation: how many cases were right, wrong or refused, and with which code."""
    codes: dict[str, dict[str, int]] = {}
    for refusal in refusals:
        count = _dict(refusal.get("mechanisms")).get(name)
        flag = operation_of(refusal.get("stage"))
        if count and flag:
            code = ckr_name(int(refusal.get("ckr", 0)))
            codes.setdefault(flag, {})[code] = codes.get(flag, {}).get(code, 0) + int(count)
    out: dict[str, Any] = {}
    for flag, operation in _dict(matrix.get("operations")).items():
        recorded = _dict(_dict(operation).get("recorded"))
        reasons = codes.get(flag, {})
        refused = int(recorded.get("rejected", 0)) + int(recorded.get("refused", 0))
        # Not a refusal of the request: the test wanted this answer, or the function is missing.
        refused -= reasons.pop(_SMALL_BUFFER, 0) + reasons.pop(_NO_FUNCTION, 0)
        out[flag] = {
            "right": int(recorded.get("match", 0)),
            "wrong": int(recorded.get("mismatch", 0)),
            "refused": max(refused, 0),
            "ran": int(recorded.get("returned", 0)),
            "codes": sorted(reasons),
        }
    return out


def _tried(profile: dict[str, Any]) -> dict[str, dict[str, list[str]]]:
    """The parameter sets, curves and key sizes that worked, or never did, with a mechanism."""
    found: dict[str, dict[str, dict[str, bool]]] = {}
    number: dict[tuple[str, str], int] = {}
    for attempt in _list(profile.get("attempts")):
        for observation in _list(_dict(attempt).get("observations")):
            one = _dict(observation)
            parameters, answer = _dict(one.get("parameters")), one.get("ckr")
            kind = next((key for key in _PARAMETERS if parameters.get(key)), None)
            if kind is None or not one.get("mechanism") or type(answer) is not int:
                continue
            if answer != 0 and one.get("behavior") not in ("rejected", "refused"):
                continue
            name, value = str(one["mechanism"]), str(parameters[kind])
            values = found.setdefault(name, {}).setdefault(kind, {})
            values[value] = values.get(value, False) or answer == 0
            number[name, kind] = number.get((name, kind), 0) + 1
    out: dict[str, dict[str, list[str]]] = {}
    for name, kinds in found.items():
        # AES-ECB also checks derived keys, and there the curve is the one of another mechanism.
        kind = max(kinds, key=lambda one: number[name, one])
        values = kinds[kind]
        ones = sorted(values, key=int) if kind == "key_bits" else list(values)
        out[name] = {
            "worked": [one for one in ones if values[one]],
            "refused": [one for one in ones if not values[one]],
            "unit": ["bits"] if kind == "key_bits" else [],
        }
    return out


def _right(profile: dict[str, Any]) -> frozenset[tuple[int, str, str]]:
    """Each measurement with the right result: the mechanism, the operation and its name."""
    found = set()
    for attempt in map(_dict, _list(profile.get("attempts"))):
        for one in map(_dict, _list(attempt.get("observations"))):
            number = _dict(one.get("context")).get("mechanism_id")
            flag = operation_of(one.get("operation"))
            right = _dict(one.get("oracle")).get("comparison") == "match" and one.get("ckr") == 0
            if right and flag and type(number) is int:
                found.add((number, flag, profile_node(str(attempt.get("node")))))
    return frozenset(found)


def document(profile: dict[str, Any]) -> dict[str, Any] | None:
    """The small document from the profile of one run, or None if it has no module in it."""
    inventories = _list(profile.get("inventories"))
    if not inventories:
        return None
    profiles: dict[str, dict[str, Any] | None] = {"module": profile}
    matrix = mechanism_matrix(profiles)
    coverage = _dict(_dict(coverage_summary(profiles, matrix)).get("module"))
    seen = _dict(_dict(inventories[0]).get("snapshot"))
    tried = _tried(profile)
    mechanisms: dict[str, Any] = {}
    for row in matrix:
        mine = _dict(_dict(row.get("profiles")).get("module"))
        listed = [one for one in _list(mine.get("inventories")) if one.get("listed")]
        if not listed:
            continue
        name = _name(row)
        facts = _dict(listed[0].get("metadata"))
        mechanisms[name] = {
            "min_key_size": facts.get("min_key_size"),
            "max_key_size": facts.get("max_key_size"),
            "flags": facts.get("flags"),
            "unit": row.get("size_unit") if row.get("size_unit") in ("bits", "bytes") else "",
            "operations": _counts(name, mine, _list(coverage.get("refusals"))),
            "tried": tried.get(name, {"worked": [], "refused": []}),
        }
    fields = _fields(profile)
    return {
        "interface": seen.get("interface"),
        "table": seen.get("function_table_source"),
        "interfaces": _list(_dict(seen.get("interface_discovery")).get("entries")),
        "functions": _dict(seen.get("functions")),
        "slots": _dict(seen.get("discovery")).get("slot_count"),
        "library": fields.get("C_GetInfo", {}),
        "slot": fields.get("C_GetSlotInfo", {}),
        "token": fields.get("C_GetTokenInfo", {}),
        "choices": module_choices(profile),
        "not_offered": sorted(
            str(one.get("stage"))
            for one in _list(coverage.get("refusals"))
            if ckr_name(int(one.get("ckr", 0))) == _NO_FUNCTION
        ),
        "mechanisms": mechanisms,
        "right": _right(profile),
    }


@dataclass(frozen=True)
class Ending:
    """How the measurements ended. One that got an unexpected answer is a result too."""

    missing: int = 0
    """Planned measurements without a result, because the profile was cut off."""
    failed: int = 0
    crashed: int = 0
    timeout: int = 0
    problem: str = ""
    """Why nobody can say it, in words for the page."""


def _ending(folder: Path, profile: dict[str, Any]) -> Ending:
    died = {
        profile_node(str(one.get("node"))): bool(one.get("timeout"))
        for one in profile["source"]["ended_early"]
    }
    ends: dict[str, str] = {}
    for attempt in profile["attempts"]:
        node, end = profile_node(attempt["node"]), attempt["collection"]
        # After a crash the measurement is tried again on its own.
        if end != "incomplete" or node not in ends:
            ends[node] = end
    done = {node for node, end in ends.items() if end != "incomplete"} | died.keys()
    failed = [node for node, end in ends.items() if end not in ("passed", "skipped", "incomplete")]
    try:
        planned = read_bound_selection(folder / SELECTION_FILE, profile["source"])
    except (ProfileError, ValueError, OSError) as exc:
        return Ending(problem=f"the profile may have gaps, its plan cannot be used ({exc})")
    return Ending(
        missing=len(planned - done),
        failed=len(set(failed) - died.keys()),
        crashed=sum(not hung for hung in died.values()),
        timeout=sum(died.values()),
    )


def read_profile(folder: Path) -> tuple[dict[str, Any] | None, Ending | None]:
    """The measurement in a folder and how it ended. A damaged one is a problem, not an end."""
    log = folder / "report.jsonl"
    if not log.is_file():
        return None, None
    try:
        profile = profile_report(log)
        return document(profile), _ending(folder, profile)
    except (ProfileError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return None, Ending(problem=f"the profile cannot be used ({exc})")
