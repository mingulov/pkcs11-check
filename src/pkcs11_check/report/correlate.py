"""Cross-provider correlation and per-group enrichment.

:func:`correlate` finds *universal themes* - the same ``(reason, kind, mechanism)``
signature seen across two or more providers - plus single-provider *outliers*.

:func:`enrich` annotates each group in place with a triage ``category`` and a
``routing`` target, re-tagging known module-issues matches and flagging the
soft-token padding-oracle caveat. It is deliberately simple: substring / keyword
matching against the relevant provider section of the known-issue text.
"""

from __future__ import annotations

import re
from typing import Any

from pkcs11_check.classification import HARNESS_REASONS

ThemeKey = tuple[str, str | None, str | None]

#: Sort-key label for a mechanism-free record. Readback attribution made readback
#: records deliberately mechanism-free (``inherit_mechanism=False``), so this bucket
#: is now common; sorting on ``str(None)`` would render it under the literal,
#: dishonest text "None".
_NO_MECHANISM_LABEL = "(no mechanism)"


def _theme_key(group: dict[str, Any]) -> ThemeKey:
    return (str(group.get("reason", "")), group.get("kind"), group.get("mechanism"))


def _mechanism_sort_label(mechanism: str | None) -> str:
    """Render a theme's mechanism for sorting, honest about the mechanism-free case."""
    return mechanism if mechanism is not None else _NO_MECHANISM_LABEL


def correlate(provider_groups: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Return universal themes (signature shared by >=2 providers) + outliers.

    ``provider_groups`` maps provider name -> its list of group dicts.
    """
    # provider set per theme key
    theme_providers: dict[ThemeKey, set[str]] = {}
    for provider, groups in provider_groups.items():
        for group in groups:
            if group.get("reason") in HARNESS_REASONS:
                continue
            theme_providers.setdefault(_theme_key(group), set()).add(provider)

    universal: list[dict[str, Any]] = []
    outliers: list[dict[str, Any]] = []
    for key, providers in theme_providers.items():
        reason, kind, mechanism = key
        entry = {
            "reason": reason,
            "kind": kind,
            "mechanism": mechanism,
            "providers": len(providers),
            "provider_names": sorted(providers),
        }
        if len(providers) >= 2:
            universal.append(entry)
        else:
            outliers.append(entry)

    # Tiebreakers after the established keys: mechanism presence, then
    # kind presence and kind text. Without them, equal-key themes keep
    # dict insertion order, so reordering --report-log arguments could
    # change which tied theme lands in the top ten. Lexical kind order
    # is a reproducibility choice, not a severity judgment.
    universal.sort(
        key=lambda e: (
            -int(e["providers"]),
            str(e["reason"]),
            _mechanism_sort_label(e["mechanism"]),
            e["mechanism"] is not None,
            e["kind"] is not None,
            str(e["kind"] or ""),
        )
    )
    # Outlier order intentionally untouched (S182 check 6: no reorder of
    # single-label outliers); only the universal top-ten gains tiebreakers.
    outliers.sort(key=lambda e: (str(e["provider_names"]), str(e["reason"])))
    return {"universal_themes": universal, "outliers": outliers}


_VERSION_SUFFIX_RE = re.compile(r"\d+(?:\.\d+)*")


def _heading_names_provider(heading: str, provider: str) -> bool:
    """True if ``heading`` names ``provider`` as a complete token (case-insensitive).

    A hyphen joins a compound variant name (``Demo-dev`` and ``Demo-2FA`` are
    not ``Demo``), while a following plausible version (``Demo 1.2.3``,
    ``Demo-1.2``) still names the provider. The hyphen suffix token counts
    as a version only when it is digits and dots forming a version shape;
    an alphanumeric mix stays part of the provider name.
    """
    text = heading.lower()
    token = provider.lower()
    if not token:
        return False
    start = 0
    while True:
        i = text.find(token, start)
        if i < 0:
            return False
        start = i + 1
        before = text[i - 1] if i > 0 else ""
        if before and (before.isalnum() or before in "_-"):
            continue
        after = text[i + len(token) :]
        if not after or after[0] in " \t":
            return True
        if after[0].isalnum() or after[0] == "_":
            continue
        if after[0] == "-":
            run_match = re.match(r"[\w.-]*", after[1:])
            suffix_run = run_match.group(0) if run_match is not None else ""
            if not suffix_run:
                return True
            if _VERSION_SUFFIX_RE.fullmatch(suffix_run):
                return True
            continue
        return True


def _provider_section(module_issues_text: str, provider: str) -> str:
    """Return the slice of module-issues text for ``provider`` (best effort).

    Sections are ``## <Provider ...>`` headings. We match the first heading that
    names the provider as a complete token (case-insensitive, version suffix
    allowed) and return up to the next heading. A file with no headings is
    global notes and matches whole. When headings exist but none names this
    provider, return "" so another provider's section can never mark this
    provider's findings known.
    """
    lines = module_issues_text.splitlines()
    headings = [i for i, line in enumerate(lines) if line.startswith("## ")]
    if not headings:
        return module_issues_text
    start: int | None = None
    for i in headings:
        if _heading_names_provider(lines[i][3:], provider):
            start = i
            break
    if start is None:
        return ""
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if lines[j].startswith("## "):
            end = j
            break
    return "\n".join(lines[start:end])


def _symbol_token_present(symbol: str, haystack: str) -> bool:
    """True if ``symbol`` occurs as a complete C-symbol token (case-insensitive).

    ``C_Digest`` must not match ``C_DigestInit``; backticks, parens and other
    punctuation still delimit a match.
    """
    return (
        re.search(
            r"(?<![A-Za-z0-9_])" + re.escape(symbol) + r"(?![A-Za-z0-9_])",
            haystack,
            re.IGNORECASE,
        )
        is not None
    )


def _known_issue_match(group: dict[str, Any], section_text: str) -> bool:
    """True if the group's mechanism/operation/kindword appears in the section.

    Requires at least one *discriminating* token (mechanism or operation) to be
    present as a complete symbol so a bare kindword does not over-match.
    """
    if not section_text.strip():
        return False
    haystack = section_text.lower()
    discriminators = [
        str(group.get(field)) for field in ("mechanism", "operation") if group.get(field)
    ]
    if not any(_symbol_token_present(d, haystack) for d in discriminators):
        return False
    # also require the kindword (e.g. "crypto"/"policy") OR a summary keyword to
    # corroborate, keeping it simple but a little less trigger-happy.
    kindword = group.get("kind")
    if kindword and kindword.lower() in haystack:
        return True
    # summary corroboration: any 5+ char word from summary present
    summary = str(group.get("summary", "")).lower()
    for word in summary.split():
        if len(word) >= 5 and word in haystack:
            return True
    # discriminator alone is acceptable corroboration when no kind present
    return kindword is None


# Per-reason routing for xfail deviations. An xfail is a recorded deviation to
# investigate, not a blanket "docs-only"; honest_deviation is a positive-op
# operability failure that may be a real bug.
_XFAIL_ROUTING = {
    "not_operational": "CAPABILITY_AUDIT",
    "nonspec_reject": "SPEC_REVIEW",
    "honest_deviation": "INVESTIGATE",
    "undeclared_capability": "METADATA_REVIEW",
}

# P11C-0198-004: unresolved attribution and raw unclassified failures are loud
# FAILs that block qualification, but they are not provider bug evidence and must
# never route to PROVIDER_BUG/PROVIDER_REPORT. Neither is a harness reason (they
# stay in the provider's fail counts) nor eligible for a known-issue override to
# DOCS_ONLY (there is no identified issue to mark known).
_UNRESOLVED_ROUTING = {
    "probe_incomplete": ("UNRESOLVED_ATTRIBUTION", "EVIDENCE_RERUN"),
    "unclassified": ("CLASSIFICATION_MIGRATION", "MANUAL_REVIEW"),
}


def enrich(groups: list[dict[str, Any]], module_issues_text: str, provider: str) -> None:
    """Annotate each group in place with ``category`` + ``routing`` (and caveats).

    * fails default to ``category=PROVIDER_BUG`` / ``routing=PROVIDER_REPORT``
    * xfails -> ``category="deviation"`` / per-reason audit routing
    * passes -> ``category=OBSERVATION`` / ``routing=NO_ACTION`` (informational
      observations, never bug-routed nor known-issue matched)
    * harness errors -> ``category=HARNESS_OR_UNMIGRATED`` / ``routing=HARNESS_FIX``
    * probe_incomplete -> ``UNRESOLVED_ATTRIBUTION`` / ``EVIDENCE_RERUN``
    * unclassified -> ``CLASSIFICATION_MIGRATION`` / ``MANUAL_REVIEW``
    * a module-issues match re-tags an attributed fail ``category=KNOWN_ISSUE`` /
      ``routing=DOCS_ONLY`` (unresolved/unclassified reasons are not eligible)
    * oracle/crypto (padding-oracle class) get ``soft_token_caveat=True``
    """
    section = _provider_section(module_issues_text, provider)
    for group in groups:
        reason = str(group.get("reason", ""))
        outcome = group.get("outcome")

        if reason in HARNESS_REASONS:
            group["category"] = "HARNESS_OR_UNMIGRATED"
            group["routing"] = "HARNESS_FIX"
        elif reason in _UNRESOLVED_ROUTING:
            group["category"], group["routing"] = _UNRESOLVED_ROUTING[reason]
        elif outcome == "xfail":
            group["category"] = "deviation"
            group["routing"] = _XFAIL_ROUTING.get(reason, "DEVIATION_REVIEW")
        elif outcome == "pass":
            # Informational pass records (e.g. a conformant sanctioned
            # refusal) are observations, not findings: neutral labels, never
            # bug-routed, and never opted into known-issue matching.
            group["category"] = "OBSERVATION"
            group["routing"] = "NO_ACTION"
        else:  # any attributed fail (incl. crash)
            group["category"] = "PROVIDER_BUG"
            group["routing"] = "PROVIDER_REPORT"
            if _known_issue_match(group, section):
                group["category"] = "KNOWN_ISSUE"
                group["routing"] = "DOCS_ONLY"

        # Soft-token caveat: ONLY genuine timing/value-oracle findings (reason
        # "oracle"). Do NOT tag crypto accepted_invalid / crash breaks - those are
        # real on any backend and must not be softened.
        if reason == "oracle":
            group["soft_token_caveat"] = True
