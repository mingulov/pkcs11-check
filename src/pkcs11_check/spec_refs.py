"""Central PKCS#11 v3.2 spec-reference table. Never fabricate a paragraph: when no precise
section is known, return the stable coarse form (version + function/mechanism)."""

from __future__ import annotations

from pkcs11_check.raw.draft33 import DRAFT_MECHANISMS

_VERSION = "PKCS#11 v3.2"
#: For the mechanisms that v3.2 does not have.
_DRAFT = "draft of PKCS#11 3.3"
_DRAFT_NAMES = frozenset(DRAFT_MECHANISMS.values())

# (function, mechanism) -> precise section. ONLY add entries you can confirm in the text of
# PKCS#11 v3.2. Leaving this small is fine — the coarse fallback covers everything else.
# DO NOT invent section numbers.
_PRECISE: dict[tuple[str | None, str | None], str] = {}


def lookup(function: str | None, mechanism: str | None, expected: object = None) -> str:
    """Return a stable, non-fabricated PKCS#11 v3.2 spec reference string.

    Returns a precise section entry from ``_PRECISE`` when available; otherwise returns
    a coarse ``"PKCS#11 v3.2 · <function> · <mechanism>"`` form that is still truthful
    and stable.  A mechanism of the draft of 3.3 names the draft instead.
    Returns ``""`` when neither ``function`` nor ``mechanism`` is given.
    """
    if (function, mechanism) in _PRECISE:
        return _PRECISE[(function, mechanism)]
    version = _DRAFT if mechanism in _DRAFT_NAMES else _VERSION
    if function and mechanism:
        return f"{version} · {function} · {mechanism}"
    if function:
        return f"{_VERSION} · {function}"
    if mechanism:
        return f"{version} · {mechanism}"
    return ""
