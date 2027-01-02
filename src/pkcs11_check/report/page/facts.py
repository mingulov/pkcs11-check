"""What is known about a module, its slot and its token, from the run and from the profile."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from pkcs11_check.core.characterization.fields import _FLAG_NAMES
from pkcs11_check.core.characterization.mechanisms import size_unit
from pkcs11_check.provenance import data_commit
from pkcs11_check.raw import types_std
from pkcs11_check.raw.draft33 import DRAFT_MECHANISMS, VENDOR_DEFINED
from pkcs11_check.report.page.run import Run, as_dict, as_list
from pkcs11_check.report.page.text import code, count, joined, memory, names, plain, short

#: Behind a version that only the build of the module told.
BUILD_MARK = "(of the build)"

_FLAGS = {
    part: {int(getattr(types_std, name)): name for name in _FLAG_NAMES[f"{part}_flags"]}
    for part in ("slot", "token")
}
_MECHANISM_FLAGS = {
    int(getattr(types_std, name)): name
    for name in (
        "CKF_HW",
        "CKF_MESSAGE_ENCRYPT",
        "CKF_MESSAGE_DECRYPT",
        "CKF_MESSAGE_SIGN",
        "CKF_MESSAGE_VERIFY",
        "CKF_MULTI_MESSAGE",
        "CKF_FIND_OBJECTS",
        "CKF_ENCRYPT",
        "CKF_DECRYPT",
        "CKF_DIGEST",
        "CKF_SIGN",
        "CKF_SIGN_RECOVER",
        "CKF_VERIFY",
        "CKF_VERIFY_RECOVER",
        "CKF_GENERATE",
        "CKF_GENERATE_KEY_PAIR",
        "CKF_WRAP",
        "CKF_UNWRAP",
        "CKF_DERIVE",
        "CKF_EC_F_P",
        "CKF_EC_F_2M",
        "CKF_EC_ECPARAMETERS",
        "CKF_EC_OID",
        "CKF_EC_UNCOMPRESS",
        "CKF_EC_COMPRESS",
        "CKF_EC_CURVENAME",
        "CKF_ENCAPSULATE",
        "CKF_DECAPSULATE",
        "CKF_EXTENSION",
    )
    if hasattr(types_std, name)
}
#: Sizes from here on that are a power of two are limits that nobody means as a size.
_LARGE = 1 << 20


@dataclass(frozen=True)
class Mechanism:
    """One offered mechanism. ``None``: the run did not record it."""

    name: str
    low: int | None
    high: int | None
    unit: str
    flags: int | None
    operations: dict[str, dict[str, Any]]
    tried: dict[str, list[str]]

    @property
    def flag_names(self) -> list[str]:
        return _names_of(self.flags or 0, _MECHANISM_FLAGS)

    @property
    def sizes(self) -> str:
        low, high = self.low, self.high
        if low is None or high is None or (not low and not high):
            return ""
        text = size_text(low) if low == high else f"{size_text(low)} to {size_text(high)}"
        return f"{text} {self.unit}".strip() + (" ⚠️" if low > high else "")


@dataclass(frozen=True)
class Module:
    """The facts of one run. A part that nobody recorded is empty."""

    library: dict[str, Any]
    slot: dict[str, Any]
    token: dict[str, Any]
    mechanisms: dict[str, Mechanism]
    interface: str
    interfaces: list[dict[str, Any]]
    functions: int
    null_functions: list[str]
    never_worked: list[str]
    crypto: list[str]
    slots: int | None
    file: dict[str, Any]
    system: str
    #: Each set of test vectors with the revision that was downloaded; empty if it is missing.
    data: dict[str, str]


def size_text(value: int) -> str:
    if value >= _LARGE and value & (value - 1) == 0:
        return f"2^{value.bit_length() - 1}"
    return str(value)


def _names_of(value: int, known: dict[int, str]) -> list[str]:
    """The names of the set flags, and the number of each one without a name."""
    bits = (1 << place for place in range(value.bit_length()) if value >> place & 1)
    return [known.get(bit, f"0x{bit:X}") for bit in bits]


def flag_text(flags: list[str]) -> str:
    """Flags in a cell. One that is not in the standard gets a warning and its number."""
    known = " ".join(code(short(one)) for one in flags if not one.startswith("0x"))
    other = " ".join(code(one) for one in flags if one.startswith("0x"))
    return joined(known, f"⚠️ not in the standard: {other}" if other else "")


def number_of(name: str) -> int | None:
    """The number of a mechanism without a name of the standard, else ``None``."""
    return int(name, 16) if name.startswith("0x") else None


def origin(name: str) -> str:
    """Where a mechanism comes from: ``standard``, ``draft``, ``vendor`` or ``unknown``."""
    number = number_of(name)
    if number is None:
        return "standard"
    if number >= VENDOR_DEFINED:
        return "vendor"
    return "draft" if number in DRAFT_MECHANISMS else "unknown"


def _measured_unit(name: str, known: object) -> str:
    if known in ("bits", "bytes"):
        return str(known)
    number = getattr(types_std, name, None)
    unit = size_unit(int(number)) if number is not None else ""
    return unit if unit in ("bits", "bytes") else ""


def _number(value: object) -> int | None:
    return value if type(value) is int else None


def _mechanisms(run: Run) -> dict[str, Mechanism]:
    measured = as_dict((run.profile or {}).get("mechanisms"))
    recorded = as_dict(as_dict(run.provenance.get("module")).get("mechanism_info"))
    coverage = as_dict(as_dict(run.results.get("coverage")).get("mechanism_coverage"))
    seen = [str(one) for one in as_list(coverage.get("available_names"))]
    found: dict[str, Mechanism] = {}
    for name in sorted({*measured, *recorded, *([] if measured or recorded else seen)}):
        one = {**as_dict(measured.get(name)), **as_dict(recorded.get(name))}
        found[name] = Mechanism(
            name,
            _number(one.get("min_key_size")),
            _number(one.get("max_key_size")),
            _measured_unit(name, one.get("unit")),
            _number(one.get("flags")),
            as_dict(one.get("operations")),
            as_dict(one.get("tried")),
        )
    return found


def _never_worked(run: Run, asked: list[str]) -> list[str]:
    """The functions of ``asked`` that never returned CKR_OK, also not in the tests."""
    coverage = as_dict(as_dict(run.results.get("coverage")).get("function_coverage"))
    worked = as_dict(coverage.get("ok_counts"))
    return sorted(name for name in asked if not worked.get(name))


def _crypto(run: Run) -> list[str]:
    """The crypto libraries. What was loaded counts more than what the build said."""
    loaded = as_list(as_dict(run.provenance.get("module")).get("crypto_libraries"))
    if loaded:
        texts = (
            joined_words(as_dict(one).get(key) for key in ("name", "version")) for one in loaded
        )
        return list(dict.fromkeys(texts))
    built = as_dict(run.provenance.get("crypto_backend"))
    text = joined_words(built.get(key) for key in ("name", "version"))
    return [f"{text} {BUILD_MARK}"] if text else []


def library_text(found: str, facts: Mapping[str, Any]) -> str:
    """The crypto library that was found, and what the user said of it, which can say more."""
    told = (facts.get(key) for key in ("crypto_backend", "backend_family"))
    given = ", ".join(str(one) for one in told if one and one != found)
    return f"{found} (given: {given})" if found and given else found or given


def library_names(run: Run) -> frozenset[str]:
    """The crypto libraries without their versions. A provider of OpenSSL is a part of it."""
    loaded = as_list(as_dict(run.provenance.get("module")).get("crypto_libraries"))
    names = [as_dict(one).get("name") for one in loaded]
    built = as_dict(run.provenance.get("crypto_backend")).get("name")
    found = {str(name) for name in names or [built] if name}
    return frozenset(name for name in found if not any(name.startswith(f"{one} ") for one in found))


def selection_of(run: Run) -> dict[str, Any]:
    """What was chosen of the tests. An empty one is the full suite."""
    given = as_dict(as_dict(run.results.get("run")).get("selection"))
    return {key: given[key] for key in ("marker", "keyword", "targets") if given.get(key)}


def selection_text(run: Run) -> str:
    """The same in words, with the options of the command."""
    chosen = selection_of(run)
    parts = [
        f'{option} "{chosen[key]}"'
        for key, option in (("marker", "-m"), ("keyword", "-k"))
        if key in chosen
    ]
    if files := as_list(chosen.get("targets")):
        parts.append(count(len(files), "chosen test file"))
    return ", ".join(parts) or "full suite"


def _data(run: Run) -> dict[str, str]:
    sets = (as_dict(one) for one in as_list(run.provenance.get("test_data")))
    return {
        str(one.get("name")): str(data_commit(one) or one.get("commit") or "unknown")[:10]
        if one.get("present")
        else ""
        for one in sets
    }


def joined_words(parts: Iterator[Any]) -> str:
    return " ".join(str(part) for part in parts if part)


def module_of(run: Run) -> Module:
    """All facts of one run. What the run itself recorded counts more than the profile."""
    told = as_dict(run.provenance.get("module"))
    profile = run.profile or {}
    library = {
        "manufacturer": told.get("manufacturer_id"),
        "description": told.get("library_description"),
        "version": told.get("library_version")
        or as_dict(profile.get("library")).get("library_version"),
    }
    functions = as_dict(profile.get("functions"))
    environment = as_dict(run.provenance.get("environment"))
    platform = as_dict(run.provenance.get("platform"))
    system = as_dict(platform.get("os"))
    return Module(
        library=library,
        slot={**as_dict(profile.get("slot")), **as_dict(told.get("slot"))},
        token={**as_dict(profile.get("token")), **as_dict(told.get("token"))},
        mechanisms=_mechanisms(run),
        interface=str(profile.get("interface") or environment.get("interface") or ""),
        interfaces=[as_dict(one) for one in as_list(profile.get("interfaces"))],
        functions=len(as_list(functions.get("available"))),
        null_functions=[str(one) for one in as_list(functions.get("null"))],
        never_worked=_never_worked(run, [str(one) for one in as_list(profile.get("not_offered"))]),
        crypto=_crypto(run),
        slots=_number(profile.get("slots")) or _number(environment.get("slots")),
        file=as_dict(told.get("file")),
        system=joined(
            joined_words(system.get(key) for key in ("id", "version_id")) or platform.get("system"),
            platform.get("machine"),
        ),
        data=_data(run),
    )


def _limit(value: object) -> str:
    """A number of sessions. Zero is CK_EFFECTIVELY_INFINITE."""
    if type(value) is not int:
        return "not told"
    return "no limit" if value == 0 else str(value)


def _pin(token: dict[str, Any]) -> str:
    low, high = _number(token.get("min_pin_length")), _number(token.get("max_pin_length"))
    if low is None or high is None:
        return ""
    if not low and not high:
        return "0 to 0 bytes: the token takes no PIN, or it does not tell"
    return f"{low} to {high} bytes" + (" ⚠️ the smallest is above the largest" if low > high else "")


def _version(part: dict[str, Any], of: str) -> str:
    found = part.get(f"{of}_version")
    return f"{of} {plain(found)}" if found else ""


def rows(module: Module) -> Iterator[tuple[str, str]]:
    """The lines of the table about the module, its slot and its token. Empty: not recorded."""
    library, slot, token = module.library, module.slot, module.token
    version = library["version"]
    yield (
        "Library",
        joined(
            plain(library["manufacturer"] or ""),
            plain(library["description"] or ""),
            f"version {plain(version)}" if version else "",
        ),
    )
    functions = f"{module.functions} functions" if module.functions else ""
    if module.null_functions:
        functions += f", {len(module.null_functions)} without an address: "
        functions += names(module.null_functions, 8)
    yield "PKCS#11", joined(plain(module.interface), functions)
    yield "Functions not supported", names(module.never_worked, 8)
    yield (
        "Interfaces",
        ", ".join(
            ("PKCS#11 " if one.get("kind") == "standard" else "of the vendor ")
            + plain(".".join(str(part) for part in as_list(one.get("version"))))
            + (" (fork safe)" if one.get("flags") == 1 else "")
            for one in module.interfaces
        ),
    )
    yield "Crypto library", plain(", ".join(module.crypto))
    flags = slot.get("flags")
    yield (
        "Slot",
        joined(
            plain(slot.get("manufacturer") or ""),
            _version(slot, "hardware"),
            _version(slot, "firmware"),
            flag_text(_names_of(flags, _FLAGS["slot"])) if type(flags) is int else "",
        ),
    )
    yield "Slots", str(module.slots) if module.slots and module.slots > 1 else ""
    yield (
        "Token",
        joined(
            plain(token.get("manufacturer") or ""),
            plain(token.get("model") or ""),
            _version(token, "hardware"),
            _version(token, "firmware"),
        ),
    )
    flags = token.get("flags")
    if type(flags) is int:
        yield "Token flags", flag_text(_names_of(flags, _FLAGS["token"])) or "none"
    yield "PIN length", _pin(token)
    if "max_session_count" in token:
        most, writing = (_limit(token.get(f"max_{one}session_count")) for one in ("", "rw_"))
        yield "Sessions", most if most == writing else f"{most}, read-write: {writing}"
    if "total_public_memory" in token or "total_private_memory" in token:
        sizes = [token.get(f"total_{one}_memory") for one in ("public", "private")]
        texts = [memory(one) if type(one) is int else "not told" for one in sizes]
        yield (
            "Memory",
            texts[0] if texts[0] == texts[1] else f"public {texts[0]}, private {texts[1]}",
        )
    yield "Tested on", plain(module.system)
    if module.file.get("sha256"):
        size = _number(module.file.get("size_bytes"))
        yield "File", joined(memory(size) if size else "", f"SHA-256 {code(module.file['sha256'])}")
