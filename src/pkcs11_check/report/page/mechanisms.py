"""The mechanisms by family: what is offered, what was tried, and what came out."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from typing import Any

from pkcs11_check.raw.draft_names import DRAFT_MECHANISMS
from pkcs11_check.report.page.causes import facts_of
from pkcs11_check.report.page.facts import Mechanism, flag_text, number_of, origin
from pkcs11_check.report.page.measured import OPERATIONS
from pkcs11_check.report.page.run import BAD, Run, as_dict, as_list
from pkcs11_check.report.page.text import code, folded, joined, plain, short, table

#: The first family that fits counts, so the special ones stand above the general ones.
_FAMILIES = (
    ("Post-quantum", r"ML_KEM|ML_DSA|SLH_DSA|^HSS|XMSS|COMP_|FRODO"),
    ("AES", r"^AES"),
    ("RSA", r"RSA"),
    ("Elliptic curves", r"ECDSA|EDDSA|ECDH|ECMQV|^EC_|XEDDSA|X3DH|X2RATCHET"),
    ("ChaCha20 and Salsa20", r"CHACHA|SALSA|POLY1305"),
    ("Camellia, ARIA and SEED", r"CAMELLIA|^ARIA|^SEED"),
    ("DES and 3DES", r"^C?DES|^CDMF|_DES\d?_"),
    ("DSA and Diffie-Hellman", r"^DSA|^DH_|X9_42|^KEA"),
    ("GOST", r"GOST|KUZNECHIK|MAGMA"),
    ("Key derivation", r"HKDF|KDF|PBK|PBE|PBA|DERIVE|CONCATENATE|EXTRACT|^XOR|TLS|SSL|WTLS|IKE"),
    ("MACs", r"HMAC|CMAC|KMAC|_MAC"),
    ("Digests", r"^SHA|^MD\d|^RIPEMD|^BLAKE|^SHAKE|^FASTHASH"),
)
_OTHERS = {"vendor": "Of the vendor", "unknown": "Unknown numbers", "standard": "Other"}
MARKS = {
    "right": "✅",
    "partly": "☑️",
    "wrong": "❌",
    "refused": "⛔",
    "ran": "➖",
    "none": "•",
}
LEGEND = (
    "✅ right · ☑️ right, but some requests were refused · ❌ wrong · ⛔ refused · "
    "➖ worked, but the result has no check · • offered, not measured · empty: not offered"
)
#: The column about the tests, which is empty for each mechanism that no test used.
TESTS_LEGEND = "**tests**: how the tests ended that used it"
#: More mechanisms than any real module has. A list above it is cut, and the page says so.
_MOST = 1000


def family_of(name: str) -> str:
    """The family of a mechanism. A number of the draft is in the family of its draft name."""
    number, where = number_of(name), origin(name)
    if where == "draft" and number is not None:
        name = DRAFT_MECHANISMS[number]
    elif where != "standard":
        return _OTHERS[where]
    words = short(name)
    return next((title for title, rule in _FAMILIES if re.search(rule, words)), _OTHERS["standard"])


def by_family(names: Iterable[str]) -> dict[str, list[str]]:
    order = [title for title, _ in _FAMILIES]
    order += [_OTHERS[key] for key in ("standard", "vendor", "unknown")]
    found: dict[str, list[str]] = {title: [] for title in order}
    for name in names:
        found[family_of(name)].append(name)
    return {title: ones for title, ones in found.items() if ones}


def state_of(measured: Mapping[str, Any] | None) -> str:
    """One word for what the profile measured of an operation."""
    if not measured:
        return "none"
    if measured.get("wrong"):
        return "wrong"
    if measured.get("right"):
        return "partly" if measured.get("refused") else "right"
    return "refused" if measured.get("refused") else "ran" if measured.get("ran") else "none"


def title_of(name: str) -> str:
    """The name in a cell. A number that is not in the standard says where it is from."""
    number, where = number_of(name), origin(name)
    if where == "draft" and number is not None:
        return f"{code(f'0x{number:X}')} ⚠️ draft 3.3: {code(short(DRAFT_MECHANISMS[number]))}"
    if where == "unknown" and number is not None:
        return f"{code(f'0x{number:X}')} ⚠️ not in the standard"
    return code(short(name))


def test_results(run: Run) -> dict[str, str]:
    """For each mechanism: its failed and xfailed tests, or whether the tests used it."""
    bad: dict[str, int] = {}
    known: dict[str, int] = {}
    for case in run.cases.values():
        if case.outcome in BAD or case.outcome == "xfailed":
            if name := facts_of(case).mechanism:
                into = bad if case.outcome in BAD else known
                into[name] = into.get(name, 0) + 1
    coverage = as_dict(as_dict(run.results.get("coverage")).get("mechanism_coverage"))
    found = {
        str(name): text
        for key, text in (
            ("rejected_cleanly_names", "refused"),
            ("accepted_names", "worked"),
        )
        for name in as_list(coverage.get(key))
    }
    for name in {*bad, *known}:
        parts = (
            f"❌ {bad[name]} failed" if name in bad else "",
            f"{known[name]} xfailed" if name in known else "",
        )
        found[name] = joined(*parts)
    return found


def _natural(value: str) -> list[tuple[int, str]]:
    """The place of a name in a list: P-256 before P-1024."""
    parts = re.findall(r"\d+|\D+", value)
    return [(int(part), "") if part.isdecimal() else (-1, part) for part in parts]


def _listed(values: list[str]) -> str:
    """Names in their order. What more than two of them start with is there only once."""
    ones = sorted(values, key=_natural)
    start = os.path.commonprefix(ones).rpartition("-")[0]
    if len(ones) > 2 and len(start) > 2:
        return f"{start}: " + ", ".join(one[len(start) + 1 :] for one in ones)
    return ", ".join(ones)


def tried_text(one: Mechanism) -> str:
    """The sizes, curves and parameter sets that the profile used."""
    unit = "".join(f" {one}" for one in as_list(one.tried.get("unit")))
    texts = {
        key: _listed([str(value) for value in as_list(one.tried.get(key))])
        for key in ("worked", "refused")
    }
    worked, refused = texts["worked"], texts["refused"]
    return joined(
        plain(worked + unit) if worked else "",
        plain(f"refused: {refused}{unit}") if refused else "",
    )


def _family_title(family: str, ones: list[Mechanism], tests: Mapping[str, str], new: int) -> str:
    """What is in a family before somebody opens it. It has no text of the module."""
    total: dict[str, int] = {}
    for one in ones:
        for operation in one.operations.values():
            state = state_of(operation)
            total[state] = total.get(state, 0) + 1
    failed = sum(1 for one in ones if "failed" in tests.get(one.name, "").replace("xfailed", ""))
    return joined(
        f"<b>{family}</b>",
        str(len(ones)),
        " ".join(
            f"{MARKS[state]} {total[state]}"
            for state in ("right", "partly", "refused", "wrong")
            if total.get(state)
        ),
        f"{failed} with failed tests" if failed else "",
        f"🆕 {new}" if new else "",
    )


def _family_table(
    ones: list[Mechanism], tests: Mapping[str, str], before: Mapping[str, Mechanism] | None
) -> list[str]:
    offered = {flag for one in ones for flag in one.flag_names}
    columns = list(dict.fromkeys(text for flag, text in OPERATIONS.items() if flag in offered))
    others = {
        one.name: flag_text([flag for flag in one.flag_names if flag not in OPERATIONS])
        for one in ones
    }
    head = ["mechanism", "key size", "tried", *columns, "tests", "other flags"]
    rows = []
    for one in ones:
        cells = []
        for column in columns:
            flag = next((f for f in one.flag_names if OPERATIONS.get(f) == column), None)
            cells.append(MARKS[state_of(one.operations.get(flag))] if flag else "")
        new = " 🆕" if before is not None and one.name not in before else ""
        tried, result = tried_text(one), tests.get(one.name, "")
        rows.append([title_of(one.name) + new, one.sizes, tried, *cells, result, others[one.name]])
    # A column without a word in it only makes the table wide.
    used = [at for at in range(len(head)) if at == 0 or any(row[at] for row in rows)]
    return table([head[at] for at in used], ([row[at] for at in used] for row in rows))


def mechanism_lines(
    mechanisms: Mapping[str, Mechanism],
    tests: Mapping[str, str],
    before: Mapping[str, Mechanism] | None,
) -> list[str]:
    """One folded table for each family, post-quantum first."""
    out: list[str] = []
    shown = list(mechanisms)[:_MOST]
    for family, names in by_family(shown).items():
        ones = [mechanisms[name] for name in names]
        new = sum(1 for name in names if before is not None and name not in before)
        rows = _family_table(ones, tests, before)
        out += folded(_family_title(family, ones, tests, new), rows)
    if len(mechanisms) > len(shown):
        out += ["", f"… and {len(mechanisms) - len(shown)} more mechanisms."]
    return out
