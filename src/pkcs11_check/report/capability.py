# pkcs11_check/report/capability.py
"""Per-provider capability audit: in-range advertised-but-not-operational findings.

The actionable signal is the contradiction candidates -- not_operational records
whose detail.capability_verdict == "IN_RANGE". The operation may be the only
dimension checked; even a recorded size does not establish a named curve.
The coverage meta-check, not this report, accounts for unadvertised mechanisms.
"""

from __future__ import annotations

import re
from typing import Any

from pkcs11_check.core.quality_audit import classify_skip_reason

# Trailing wording on a skip reason ("AES_CCM not supported by module" /
# "... not supported"), stripped to recover the mechanism token for merging.
_SKIP_SUFFIX_RE = re.compile(r"\s+not supported( by module)?\.?$", re.IGNORECASE)


def in_range_counts(group: dict[str, Any]) -> tuple[int, int, int]:
    """Tagged occurrences with/without numeric size, then legacy group weight.

    The third term preserves the old helper for pre-count grouped artifacts.
    It cannot recover exact tag prevalence in an old mixed group.
    """
    if group.get("reason") != "not_operational":
        return 0, 0, 0
    data = group.get("in_range_counts")
    if isinstance(data, dict):
        yes, no = data.get("size_recorded"), data.get("size_unrecorded")
        if (
            isinstance(yes, int)
            and not isinstance(yes, bool)
            and isinstance(no, int)
            and not isinstance(no, bool)
            and min(yes, no) >= 0
            and 0 < yes + no <= int(group.get("count", 0))
        ):
            return yes, no, 0
    detail = group.get("detail")
    if isinstance(detail, dict) and detail.get("capability_verdict") == "IN_RANGE":
        return 0, 0, int(group.get("count", 0))
    return 0, 0, 0


def capability_audit(groups: list[dict[str, Any]]) -> dict[str, int]:
    """Summarise not_operational records and the in-range contradiction subset."""
    total = 0
    claimed = 0
    for g in groups:
        if g.get("reason") != "not_operational":
            continue
        n = int(g.get("count", 0))
        total += n
        claimed += sum(in_range_counts(g))
    return {"not_operational_total": total, "claimed_refused": claimed}


def render_capability_section(audit: dict[str, int]) -> str:
    """Render the capability-audit markdown section for a provider page."""
    total = audit["not_operational_total"]
    claimed = audit["claimed_refused"]
    lines = [
        "## capability audit",
        "",
        f"- advertised-but-not-operational (xfail) records: **{total}**",
        f"- refused although the module lists the mechanism for this operation: **{claimed}** "
        "(records; the key size was not always compared)",
        "",
        "_Mechanisms that the module does not advertise are not counted here._",
    ]
    return "\n".join(lines) + "\n"


# --- capability-gap table (mechanism axis) ----------------------------------
# Replaces the always-zero IN_RANGE "claimed_refused" scalar with a real view of
# which advertised mechanisms do not work, plus what the module does not support
# at all (from quality.json framework_skip_candidates). Curve/key-size axis is
# added later once tests emit a structured `params` attribute.


def advertised_not_operational(mechanism_coverage: dict[str, Any] | None) -> dict[str, list[str]]:
    """Partition advertised mechanisms that do not cleanly work, via set algebra.

    Returns sorted name lists for: ``rejected_cleanly`` (advertised yet a canonical
    op was cleanly refused), ``crashed``, ``timeout``, ``limbo`` (advertised but
    never cleanly accepted nor rejected and did not crash/timeout), and
    ``limbo_explicit_never`` (the limbo members explicitly never invoked --
    the full legacy limbo, empty for the modern set-algebra shape).
    """
    mc = mechanism_coverage or {}
    accepted = set(mc.get("accepted_names", []))
    rejected = set(mc.get("rejected_cleanly_names", []))
    crashed = set(mc.get("crashed_names", []))
    timeout = set(mc.get("timeout_names", []))
    if "advertised_names" not in mc and "available_names" in mc:
        # Legacy shape: no verdict buckets were ever measured, so the
        # set-algebra limbo would invent gaps. Prefer the known
        # not-invoked list intersected with what was available. Every
        # member is explicitly never-invoked, so the renderer must never
        # label one "invoked" (tier-2 R1 F7).
        advertised = set(mc.get("available_names") or [])
        not_invoked = set(mc.get("not_invoked_names") or [])
        limbo = sorted(advertised & not_invoked)
        return {
            "rejected_cleanly": sorted(advertised & rejected - accepted),
            "crashed": sorted(advertised & crashed),
            "timeout": sorted(advertised & timeout),
            "limbo": limbo,
            "limbo_explicit_never": limbo,
        }
    advertised = set(mc.get("advertised_names", []))
    return {
        # rejected AND never accepted: a real "advertised with non-OK return(s),
        # no CKR_OK recorded" gap. A mechanism that also appears in accepted_names
        # worked in some scenario
        # and was merely refused in another - not a gap, and listing it (e.g.
        # CKM_RSA_PKCS) reads alarmingly as "the mechanism is broken".
        "rejected_cleanly": sorted(advertised & rejected - accepted),
        "crashed": sorted(advertised & crashed),
        "timeout": sorted(advertised & timeout),
        "limbo": sorted(advertised - accepted - rejected - crashed - timeout),
        "limbo_explicit_never": [],
    }


def never_invoked_advertised(mechanism_findings: list[dict[str, Any]] | None) -> list[str]:
    """Advertised mechanisms the run never invoked - a coverage gap on OUR side, not a
    module defect. From quality.json ``mechanism_findings`` (names already CKM_ form)."""
    out = set()
    for mf in mechanism_findings or []:
        if not isinstance(mf, dict):
            continue
        # Modern spelling: advertised + not invoked. Legacy spelling:
        # available:true corroborated by an explicit invoked:false
        # (a missing invoked field proves nothing either way).
        modern = bool(mf.get("advertised")) and not mf.get("invoked")
        legacy = bool(mf.get("available")) and mf.get("invoked") is False
        if modern or legacy:
            name = mf.get("mechanism")
            if name:
                out.add(str(name))
    return sorted(out)


def skip_reasons(
    framework_skip_candidates: list[dict[str, Any]] | None, limit: int = 10
) -> list[dict[str, Any]]:
    """Top ``missing_capability`` skip reasons by vector count, merged per mechanism.

    The same mechanism arrives under different phrasings ("AES_CCM not supported by
    module" vs "AES_CCM not supported") and prefixes (``CKM_``) from different skip
    sites; merge by the mechanism token so a mechanism is one row with the summed
    vector count, then take the top ``limit`` (count desc, name asc). A reason with
    another wording stays as it is.
    """
    merged: dict[str, int] = {}
    reasons: dict[str, str] = {}
    for c in framework_skip_candidates or []:
        if c.get("category") != "missing_capability":
            continue
        reason = str(c.get("reason", ""))
        # An older run put reasons of the framework itself into this category.
        if classify_skip_reason(reason) == "framework_constraint":
            continue
        mech = _SKIP_SUFFIX_RE.sub("", reason).strip()
        if mech and mech != reason.strip():
            key = mech.removeprefix("CKM_")
            reasons[key] = f"{key} not supported"
        else:
            # It says something else, such as "Module does not support C_X".
            key = reason
            reasons.setdefault(key, reason)
        merged[key] = merged.get(key, 0) + int(c.get("count", 0) or 0)
    top = sorted(merged.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return [{"reason": reasons[key], "count": count} for key, count in top]


def _capped(names: list[str], cap: int = 12) -> str:
    """Join names, truncating to ``cap`` with a ``(+N)`` overflow marker."""
    if len(names) <= cap:
        return ", ".join(names)
    return ", ".join(names[:cap]) + f" (+{len(names) - cap})"


def render_capability_gaps(
    mechanism_coverage: dict[str, Any] | None,
    framework_skip_candidates: list[dict[str, Any]] | None,
    mechanism_findings: list[dict[str, Any]] | None = None,
    coverage_gap: str = "",
) -> str:
    """Render the capability-gap markdown section from coverage + skip candidates.

    When ``mechanism_findings`` is given, the "no canonical accept/reject" (limbo) row
    is split into the subset the run NEVER invoked (a coverage gap on our side, not a
    module defect) versus those invoked-but-inconclusive, so the report does not
    mis-blame the module for mechanisms pkcs11-check simply never exercised.

    ``coverage_gap`` says why the coverage is incomplete. No mechanism is then called
    never invoked, because the calls of a lost process are not known.
    """
    gaps = advertised_not_operational(mechanism_coverage)
    lines = ["## capability gaps", ""]
    rows = [
        (
            "advertised, but no call returned CKR_OK",
            gaps["rejected_cleanly"],
        ),
        ("advertised, the call crashed", gaps["crashed"]),
        ("advertised, the call did not return in time", gaps["timeout"]),
    ]
    never = set(never_invoked_advertised(mechanism_findings))
    explicit_never = set(gaps["limbo_explicit_never"])
    invoked_claimed = {
        str(mf.get("mechanism"))
        for mf in (mechanism_findings or [])
        if isinstance(mf, dict) and mf.get("invoked") and mf.get("mechanism")
    }
    # Positive invocation evidence also lives in the coverage record
    # itself (a legacy record can list a name as both invoked and
    # not-invoked); that disagreement is uncertain too, with no quality
    # sidecar required (tier-2 R2).
    invoked_claimed |= {
        str(name)
        for name in ((mechanism_coverage or {}).get("invoked_names") or [])
        if isinstance(name, str) and name
    }
    # Explicit non-invocation is preserved, never relabeled "invoked"; where
    # the findings claim invocation anyway the evidence disagrees and the
    # row reads uncertain instead (tier-2 R1 F7).
    conflict = sorted(explicit_never & invoked_claimed)
    never |= explicit_never - invoked_claimed
    if never or conflict:
        # A conflicted name reads uncertain exactly once: the coverage
        # record's own disagreement beats a never-claim from any source,
        # including the quality sidecar (tier-2 R3).
        limbo_never = [m for m in gaps["limbo"] if m in never and m not in conflict]
        limbo_conflict = [m for m in gaps["limbo"] if m in conflict]
        limbo_other = [m for m in gaps["limbo"] if m not in never and m not in conflict]
        label = "advertised, but no test of this run called it (not a fault of the module)"
        if coverage_gap:
            label = f"advertised, not known whether invoked: {coverage_gap}"
        rows.append((label, limbo_never))
        rows.append(
            ("advertised, but the records disagree on whether it was called", limbo_conflict)
        )
        rows.append(
            ("advertised and called, but neither accepted nor cleanly refused", limbo_other)
        )
    else:
        rows.append(("advertised, but neither accepted nor cleanly refused", gaps["limbo"]))
    any_row = False
    for label, names in rows:
        if names:
            any_row = True
            lines.append(f"- {label} ({len(names)}): {_capped(names)}")
    skips = skip_reasons(framework_skip_candidates)
    if skips:
        any_row = True
        lines.append("")
        lines.append("not supported by the module (vectors skipped):")
        for s in skips:
            lines.append(f"- {s.get('reason')} (x{int(s.get('count', 0) or 0)})")
    if not any_row:
        lines.append("- no advertised-capability gaps observed")
    return "\n".join(lines) + "\n"
