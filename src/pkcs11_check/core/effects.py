"""What selected tests may do to a token, from reviewed statements. Read-only.

``testcases/data/effects.toml`` says for some families of tests which objects they create,
how many sessions they want at once, and what they do to the token as a whole. A person wrote
it after reading the tests and their helpers. Nothing here is derived from a marker, a name or
the source, so every other test is ``unknown``, and never harmless.
"""

from __future__ import annotations

import tomllib
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core.moved_tests import MovedTests, shipped_moved_tests
from pkcs11_check.core.nodeids import test_level

METADATA = Path(__file__).parent.parent / "testcases" / "data" / "effects.toml"
_VERSION = 1

TOKEN_WRITE = "token-write"
SESSION_OBJECT = "session-object"
EXTRA_SESSIONS = "extra-sessions"
TOKEN_WIDE = "token-wide"
NONE_FOUND = "none-found"
UNKNOWN = "unknown"

#: What an entry of the file can name. The number of sessions gives `EXTRA_SESSIONS`.
_NAMED = (TOKEN_WRITE, SESSION_OBJECT, TOKEN_WIDE, UNKNOWN)

#: Every category in the order of the output, with its title.
CATEGORIES = {
    TOKEN_WRITE: "may write to the token",
    SESSION_OBJECT: "create session objects",
    EXTRA_SESSIONS: "want more than one session at once",
    TOKEN_WIDE: "change something for the whole token or application",
    NONE_FOUND: "reviewed, none of these effects found",
    UNKNOWN: "unknown, not reviewed",
}

NOT_REVIEWED = "nobody has reviewed this test for its effects"
NO_ENTRY = "new in a reviewed family, and not reviewed yet"
NOT_SHIPPED = "not one of the shipped tests"


class EffectsError(ValueError):
    """The file with the reviewed effects cannot be used."""


@dataclass(frozen=True)
class Effect:
    """One effect. Without ``when`` it happens whenever the test gets to its work."""

    kind: str
    why: str
    when: str | None = None

    def text(self) -> str:
        return f"if {self.when}: {self.why}" if self.when else self.why

    def as_json(self) -> dict[str, str | None]:
        return {"kind": self.kind, "why": self.why, "when": self.when}


_NOT_REVIEWED = Effect(UNKNOWN, NOT_REVIEWED)


@dataclass(frozen=True)
class Reviewed:
    """What the review found for one test."""

    fixture: str
    effects: tuple[Effect, ...]
    #: The most sessions of the application at once, with that of the fixture, and the fewest
    #: with which the test can do its work.
    sessions: int
    sessions_needed: int


@dataclass(frozen=True)
class EffectsMetadata:
    families: Mapping[str, tuple[str, ...]]
    fixtures: Mapping[str, tuple[Effect, ...]]
    tests: Mapping[str, Reviewed]

    def family_of(self, nodeid: str) -> str | None:
        """The family of a ``testcases/...`` id. A scope is a file or a class."""
        return next(
            (
                name
                for name, scopes in self.families.items()
                if nodeid.startswith(tuple(f"{scope}::" for scope in scopes))
            ),
            None,
        )


@dataclass(frozen=True)
class CaseEffects:
    """One selected test in the preview."""

    nodeid: str
    family: str | None
    effects: tuple[Effect, ...]
    reviewed: Reviewed | None


def _table(value: object, where: str, allowed: set[str], needed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EffectsError(f"{where}: not a table")
    if unknown := sorted(set(value) - allowed):
        raise EffectsError(f"{where}: unknown key {unknown[0]!r}")
    if missing := sorted(needed - set(value)):
        raise EffectsError(f"{where}: {missing[0]!r} is missing")
    return value


def _texts(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
        raise EffectsError(f"{where}: not a list of texts")
    return tuple(value)


def _effects(value: object, where: str) -> tuple[Effect, ...]:
    if not isinstance(value, list):
        raise EffectsError(f"{where}: 'effects' is not a list")
    effects = []
    for each in value:
        item = _table(each, where, {"kind", "why", "when"}, {"kind", "why"})
        if not all(isinstance(text, str) and text for text in item.values()):
            raise EffectsError(f"{where}: an effect has a value that is no text")
        if item["kind"] not in _NAMED:
            raise EffectsError(f"{where}: unknown kind {item['kind']!r}")
        effects.append(Effect(item["kind"], item["why"], item.get("when")))
    return tuple(effects)


def _sessions(value: object, where: str) -> tuple[int, int]:
    item = _table(value, where, {"most", "needed"}, {"most", "needed"})
    most, needed = item["most"], item["needed"]
    if type(most) is not int or type(needed) is not int or not 1 <= needed <= most:
        raise EffectsError(f"{where}: 'sessions' is not 1 <= needed <= most")
    return most, needed


def parse_effects(data: object, moved: MovedTests) -> EffectsMetadata:
    """Read version 1. An id or a scope of a moved file counts for its new place."""

    def now(nodeid: str) -> str:
        return moved.new_nodeid(nodeid) or nodeid

    if not isinstance(data, dict) or type(data.get("version")) is not int:
        raise EffectsError("the reviewed effects have no version")
    if data["version"] != _VERSION:
        raise EffectsError(
            f"the reviewed effects have version {data['version']}, this program reads {_VERSION}"
        )
    keys = {"version", "family", "fixture", "test"}
    top = _table(data, "the reviewed effects", keys, keys)
    if not all(isinstance(top[key], list) for key in ("family", "fixture", "test")):
        raise EffectsError("the reviewed effects: a list of tables is missing")

    families: dict[str, tuple[str, ...]] = {}
    for value in top["family"]:
        item = _table(value, "family", {"name", "scope"}, {"name", "scope"})
        families[str(item["name"])] = tuple(now(each) for each in _texts(item["scope"], "family"))
    fixtures: dict[str, tuple[Effect, ...]] = {}
    for value in top["fixture"]:
        item = _table(value, "fixture", {"name", "effects"}, {"name", "effects"})
        fixtures[str(item["name"])] = _effects(item["effects"], f"fixture {item['name']}")
    tests: dict[str, Reviewed] = {}
    for value in top["test"]:
        keys = {"ids", "fixture", "sessions", "effects"}
        item = _table(value, "test", keys, keys)
        ids = _texts(item["ids"], "test")
        where = ids[0]
        if item["fixture"] not in fixtures:
            raise EffectsError(f"{where}: no fixture {item['fixture']!r}")
        most, needed = _sessions(item["sessions"], where)
        reviewed = Reviewed(item["fixture"], _effects(item["effects"], where), most, needed)
        for nodeid in map(now, ids):
            if nodeid in tests:
                raise EffectsError(f"{nodeid}: two entries")
            tests[nodeid] = reviewed
    metadata = EffectsMetadata(families, fixtures, tests)
    for nodeid in tests:
        if metadata.family_of(nodeid) is None:
            raise EffectsError(f"{nodeid}: in no family")
    return metadata


def shipped_effects() -> EffectsMetadata:
    """The reviewed effects of this version."""
    try:
        data = tomllib.loads(METADATA.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise EffectsError(f"cannot read the reviewed effects: {exc}") from exc
    return parse_effects(data, shipped_moved_tests())


def _case(shown: str, nodeid: str | None, metadata: EffectsMetadata) -> CaseEffects:
    if nodeid is None:
        return CaseEffects(shown, None, (Effect(UNKNOWN, NOT_SHIPPED),), None)
    family = metadata.family_of(nodeid)
    reviewed = metadata.tests.get(test_level(nodeid))
    if reviewed is None:
        effect = _NOT_REVIEWED if family is None else Effect(UNKNOWN, NO_ENTRY)
        return CaseEffects(shown, family, (effect,), None)
    effects = list(reviewed.effects)
    if reviewed.sessions > 1:
        why = f"up to {reviewed.sessions} sessions at once"
        if reviewed.sessions_needed > 1:
            why += f"; not carried out if the token allows fewer than {reviewed.sessions_needed}"
        else:
            why += "; if the token allows only one, the test closes its own first"
        effects.append(Effect(EXTRA_SESSIONS, why))
    if not effects:
        effects.append(Effect(NONE_FOUND, "only what its fixture does, see there"))
    return CaseEffects(shown, family, tuple(effects), reviewed)


def preview_effects(
    pairs: Iterable[tuple[str, str]], metadata: EffectsMetadata, root: Path
) -> list[CaseEffects]:
    """The effects of the collected ``(id, file)`` pairs, in the order of the listing."""
    cases: dict[str, CaseEffects] = {}
    for shown, file in sorted(pairs):
        path = Path(file).resolve()
        nodeid = None
        # The file decides, not the id: a file elsewhere can have the same name.
        if path.is_relative_to(root):
            nodeid = f"testcases/{path.relative_to(root).as_posix()}::{shown.partition('::')[2]}"
        cases[shown] = _case(shown, nodeid, metadata)
    return list(cases.values())


def _totals(cases: list[CaseEffects], *, conditional: bool = False) -> dict[str, int]:
    """Tests in each category, or those that are in it only under a condition."""
    return {
        kind: sum(
            bool(found) and not (conditional and any(each.when is None for each in found))
            for case in cases
            for found in [[each for each in case.effects if each.kind == kind]]
        )
        for kind in CATEGORIES
    }


def _most_sessions(cases: Iterable[CaseEffects]) -> int | None:
    return max((case.reviewed.sessions for case in cases if case.reviewed), default=None)


def _used_fixtures(cases: Iterable[CaseEffects], metadata: EffectsMetadata) -> dict[str, Any]:
    used = {case.reviewed.fixture for case in cases if case.reviewed}
    return {name: effects for name, effects in metadata.fixtures.items() if name in used}


def effects_json(
    cases: list[CaseEffects], metadata: EffectsMetadata, *, module: Path | None
) -> dict[str, Any]:
    """The preview as data. A reader has to refuse a ``version`` that it does not know."""
    return {
        "version": 1,
        "basis": {
            "effects": "reviewed statements, nothing was run",
            "selection": "static" if module is None else "module",
            "module": None if module is None else str(module),
        },
        "selected": len(cases),
        "totals": _totals(cases),
        "conditional": _totals(cases, conditional=True),
        "most_sessions_of_reviewed": _most_sessions(cases),
        "fixtures": {
            name: [each.as_json() for each in effects]
            for name, effects in _used_fixtures(cases, metadata).items()
        },
        "cases": [
            {
                "id": case.nodeid,
                "family": case.family,
                "fixture": case.reviewed.fixture if case.reviewed else None,
                "sessions": (
                    {"most": case.reviewed.sessions, "needed": case.reviewed.sessions_needed}
                    if case.reviewed
                    else None
                ),
                "effects": [each.as_json() for each in case.effects],
            }
            for case in cases
        ],
    }


def effects_lines(
    cases: list[CaseEffects], metadata: EffectsMetadata, *, module: Path | None
) -> list[str]:
    """The preview as text: the totals, then the reasons with their tests."""
    basis = "no module was loaded" if module is None else f"tests collected with {module}"
    lines = [f"Effects of {len(cases)} selected tests, from reviewed statements ({basis})", ""]
    width = max(len(title) for title in CATEGORIES.values())
    totals, conditional = _totals(cases), _totals(cases, conditional=True)
    for kind, title in CATEGORIES.items():
        some = f" ({conditional[kind]} only under a condition)" if conditional[kind] else ""
        lines.append(f"  {title:<{width}}  {totals[kind]}{some}")
    most = _most_sessions(cases)
    if most is not None:
        lines += ["", f"Most sessions at once, unknown tests not counted: {most}"]
    for name, effects in _used_fixtures(cases, metadata).items():
        lines += ["", f"Every reviewed test with the fixture {name}:"]
        lines += [f"  {each.kind}: {each.text()}" for each in effects]
    for kind, title in CATEGORIES.items():
        reasons: dict[str, list[str]] = {}
        files: Counter[str] = Counter()
        for case in cases:
            for effect in case.effects:
                if effect == _NOT_REVIEWED:  # most of the suite, so only the files here
                    files[case.nodeid.partition("::")[0]] += kind == UNKNOWN
                elif effect.kind == kind:
                    reasons.setdefault(effect.text(), []).append(case.nodeid)
        files = +files
        if reasons or files:
            lines += ["", f"{title}:"]
        for reason, nodeids in reasons.items():
            lines.append(f"  {reason}")
            lines += [f"    {each}" for each in dict.fromkeys(nodeids)]
        if files:
            lines.append(f"  {NOT_REVIEWED} (--output json has the ids)")
            lines += [f"    {file}: {count}" for file, count in files.items()]
    return lines
