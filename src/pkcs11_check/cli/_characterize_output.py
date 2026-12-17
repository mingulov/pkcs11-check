"""Text view of an offline answer. JSON is the full, machine-readable form."""

from __future__ import annotations

from collections import Counter

from pkcs11_check.core.characterization.codec import Document
from pkcs11_check.core.characterization.example import NAMES


def _section(name: str, data: Document, names: list[str]) -> list[str]:
    rows = data["sources"]
    lines = [
        f"{name}: {len(rows)} source(s), {data['eligible_sources']} eligible for this comparison."
    ]
    failed = sum(row["summary"].get("failed", 0) > 0 for row in rows)
    lines.append(f"{failed} source(s) with recorded failures.")
    adverse = (
        "error",
        "crashed",
        "crash_limited",
        "timeout",
        "child_crash",
        "child_timeout",
        "xfailed",
        "xpassed",
    )
    for field in adverse:
        affected = sum(row["summary"].get(field, 0) > 0 for row in rows)
        if affected:
            lines.append(f"{affected} source(s) record {field}.")
    if any("failed" not in row["summary"] for row in rows):
        lines.append("Some failure counts are unknown.")
    if not names:
        sample = data["observed_names"]
        if sample:
            lines.append(
                "Acceptance labels: " + ", ".join(sample[:8]) + (" ..." if len(sample) > 8 else "")
            )
        lines.append("Use --need CKM_... to check specific names together.")
    if names:
        if data["witnesses"]:
            lines.append(f"Eligible summaries with all names: {len(data['witnesses'])}.")
        else:
            lines.append("No eligible summary records acceptance of all requested names.")
        if data["held_matches"]:
            lines.append(f"All names also occur in {len(data['held_matches'])} held source(s).")
        if data["minimal_gaps"]:
            lines.append("Smallest unwitnessed combinations by inclusion:")
            for group in data["minimal_gaps"][:10]:
                lines.append("  " + " + ".join(group))
            if len(data["minimal_gaps"]) > 10:
                lines.append("  Additional combinations in --output json.")
    lines.append("Profile digest: " + data["digest"])
    for row in rows[:10]:
        status = "; ".join(row["holds"]) or "eligible summary"
        lines.append(f"  {row['sha256'][:12]} | {status}")
        summary = row["summary"]
        lines.append(
            "    "
            + ", ".join(
                f"{key}={summary.get(key, '?')}"
                for key in (
                    "passed",
                    "failed",
                    "xfailed",
                    "xpassed",
                    "skipped",
                    "error",
                    "crashed",
                    "crash_limited",
                    "timeout",
                    "child_crash",
                    "child_timeout",
                )
            )
        )
        if row["module_sha256"]:
            lines.append(
                "    module file "
                + row["module_sha256"][:12]
                + f", library {row['library_version'] or '?'}, preflight {row['interface'] or '?'}"
            )
        lines.append(
            "    "
            + ", ".join(
                f"{k}={row['counts'].get(k, '?')}"
                for k in (
                    "advertised",
                    "invoked",
                    "accepted",
                    "rejected_cleanly",
                    "skipped_by_capability",
                    "crashed",
                    "timeout",
                )
            )
        )
        for n in names:
            signals = row["signals"][n]
            lines.append(
                "    " + n + ": " + (", ".join(signals) if signals else "no recorded label")
            )
        if any(row["omitted"].values()):
            lines.append("    Some unrecognized names omitted. See --output json for counts.")
    if len(rows) > 10:
        lines.append(
            f"Only the first ten shown. --output json contains all {len(rows)} source records."
        )
    return lines


def _case_section(name: str, evidence: Document, keys: list[str]) -> list[str]:
    rows = evidence["sources"]
    lines = [f"{name}: {len(rows)} ledger(s), {evidence['eligible_sources']} not held."]
    if not rows:
        lines.append("No ledgers supplied. A summary cannot establish an individual case.")
        return lines
    totals: Counter[str] = Counter()
    for row in rows:
        totals.update(row["observed"])
    lines.append(
        "Recorded phase rows: "
        + (", ".join(f"{k}={v}" for k, v in sorted(totals.items())) or "none")
    )
    if keys:
        lines.append(
            f"Ledgers with one passed triplet per requested case: {len(evidence['witnesses'])}."
        )
        if evidence["held_matches"]:
            lines.append(f"Also present in {len(evidence['held_matches'])} held ledger(s).")
        if evidence["minimal_gaps"]:
            lines.append("Smallest unwitnessed case combinations by inclusion:")
            for group in evidence["minimal_gaps"][:10]:
                lines.append("  " + " + ".join(k[:12] for k in group))
            if len(evidence["minimal_gaps"]) > 10:
                lines.append("  Additional combinations in --output json.")
    else:
        lines.append("Use --case NODEID or --case sha256:DIGEST to inspect exact cases.")
    for row in rows[:10]:
        status = "; ".join(row["holds"]) or "not held"
        lines.append(f"  {row['sha256'][:12]} | {status} | {row['cases']} case(s)")
        calls = ", ".join(f"{k}={v}" for k, v in sorted(row["call_labels"].items())) or "none"
        lines.append("    Call outcomes: " + calls)
        for k in keys:
            value = row["requested"][k]
            records = value["occurrences"]
            if not records:
                text = "no recorded occurrence"
            elif value["one_triplet"]:
                text = "one passed triplet"
                if value["shard_labels"] == "absent":
                    text += " (unattributed)"
            else:
                counts = Counter(r[-1] for r in records)
                text = "not one passed triplet: " + ", ".join(
                    f"{k}={v}" for k, v in sorted(counts.items())
                )
            lines.append(f"    {k[:12]}: {text}")
    if len(rows) > 10:
        lines.append("Only the first ten shown. --output json contains every ledger.")
    lines.append(evidence["basis"])
    return lines


def _application(data: Document) -> list[str]:
    meaning = (
        "accepted name labels"
        if data["basis"] == "accepted_names"
        else "one passed triplet per case"
    )
    lines = [
        f"Application question: {meaning}.",
        "Required items: " + ", ".join(f"{k}={n}" for k, n in data["required"].items()),
    ]
    if data["references"] > data["distinct_items"]:
        lines.append(
            "Some items appear in more than one requirement. They are counted once per requirement."
        )
    now = data["current"]
    lines.append(
        f"Eligible sources witnessing every requirement together: {len(now['witnesses'])}."
    )
    if now["held_matches"]:
        lines.append(f"Also present in {len(now['held_matches'])} held source(s).")
    if not now["evidence"]:
        lines.append("No sources for the requested basis. This is not a negative result.")

    def show(label: str, groups: list[list[str]]) -> None:
        if groups:
            lines.append(label)
            lines.extend("  " + " + ".join(row) for row in groups[:6])
            if len(groups) > 6:
                lines.append("  Additional combinations in --output json.")

    if "change" in data:
        show(
            "Smallest combinations lost since the previous profile:", data["change"]["minimal_lost"]
        )
        show("Smallest combinations gained:", data["change"]["minimal_gained"])
    else:
        show("Smallest unwitnessed combinations:", now["minimal_gaps"])
    if "grouping" in now:
        grouping = now["grouping"]
        if grouping["feasible"]:
            lines.append("Allowed groupings with evidence (minimal changes only):")

            def witnesses(roles: list[str]) -> str:
                ids = [
                    r["sha256"][:12]
                    for r in now["evidence"]
                    if not r["holds"] and set(roles) <= set(r["met"])
                ]
                text = ", ".join(ids[:2])
                return text + (f" and {len(ids) - 2} more" if len(ids) > 2 else "")

            for item in grouping["minimal_moves"][:6]:
                move = ", ".join(item["move"]) or "none"
                left = " + ".join(item["first"])
                right = " + ".join(item["second"])
                lines.append(f"  {left} | {right} (moved: {move})")
                lines.append(
                    "    Witnesses by group: "
                    + witnesses(item["first"])
                    + " | "
                    + witnesses(item["second"])
                )
            if len(grouping["minimal_moves"]) > 6:
                lines.append("  Additional alternatives in --output json.")
            for a, b in grouping["forced_apart"]:
                lines.append(f"  In every allowed solution, {a} and {b} are in different groups.")
            keys = grouping["essential_sources"]
            if keys:
                lines.append("  Every allowed solution needs: " + ", ".join(k[:12] for k in keys))
        else:
            lines.append("No allowed grouping has all its requested observations.")
        lines.append("These are groups of observations, not a deployment recommendation.")
    if item := data.get("source_explanation"):
        blockers = item["blockers"]
        lines.append(
            f"On {item['source'][:12]}: {len(blockers)} distinct blockers among "
            f"{item['distinct_requested']} requested items ({item['unrecorded']} unrecorded, "
            f"{item['observed_without_match']} recorded without the required observation)."
        )
        if item["holds"]:
            lines.append("  This source is held: " + "; ".join(item["holds"]))
        for blocker in blockers[:8]:
            lines.append(
                f"  {blocker['item']} ({', '.join(blocker['requirements'])}): {blocker['state']}"
            )
        if item["matching_with_other_outcomes"]:
            lines.append(
                f"  {len(item['matching_with_other_outcomes'])} matching item(s) "
                "also have contrasting summary signals."
            )
        lines.append("  See --output json for every blocker and its recorded evidence.")
    for row in now["evidence"][:10]:
        met = ", ".join(row["met"]) or "none"
        status = " (held)" if row["holds"] else ""
        lines.append(f"  {row['sha256'][:12]}{status}: {met}")
    if len(now["evidence"]) > 10:
        lines.append("  All matched, other and unrecorded counts in --output json.")
    lines.append(data["meaning"])
    return lines


def _pairs(data: Document) -> list[str]:
    result: list[str] = []
    for key, label in (("gained", "newly together"), ("lost", "no longer together")):
        change = data[key]
        if "reason" in change:
            reason = {
                "incomplete_previous_lists": "incomplete previous acceptance lists",
                "incomplete_current_lists": "incomplete current acceptance lists",
                "no_eligible_summaries": "one side lacks eligible summaries",
                "too_many_common_names": "too many names; narrow with --need",
            }[change["reason"]]
            result.append(f"  {label}: not evaluated ({reason}).")
        elif change["pairs"]:
            result.append(f"  {change['pairs']} {label}.")
            sample = change["examples"][0]
            if sample["represents_pairs"] > 1:
                i, j = sample["class_indices"]
                m, n = len(data["classes"][i]), len(data["classes"][j])
                result.append(f"    {m} x {n} names share the same evidence for these pairs.")
            x, y = sample["names"]
            a, b = sample["separate_sources"]
            result.append(f"    {x} + {y}")
            result.append(
                f"    Joint: {sample['joint_source'][:12]}; separate: {a[:12]}, {b[:12]}."
            )
    if result:
        result.insert(0, "Name pairs in one report, among names recorded on both sides:")
        result.append("This is not evidence of using the mechanisms together.")
    return result


def _changes(data: Document) -> list[str]:
    fields = data["fields"]
    removed = fields["rejected_cleanly"]["removed"]
    new = fields["accepted"]["added"]
    lost = data["removed_rejections"]
    gains = data["added_acceptances"]
    facts = data["context"]
    result = _pairs(data["co_observations"])
    if removed:
        result.append(
            f"{len(removed)} rejection label(s) disappeared; "
            f"{len(lost['acceptance_added'])} gained acceptance, "
            f"{len(lost['acceptance_retained'])} retained it."
        )
        count = len(lost["no_longer_marked_invoked"])
        if count:
            result.append(
                f"  {count} also lost an invocation label. "
                "That does not establish a successful call."
            )
        explicit = len(lost["now_marked_not_invoked"])
        if explicit:
            result.append(f"  {explicit} explicitly marked not invoked.")
    if new:
        result.append(
            f"{len(new)} new acceptance label(s); "
            f"{len(gains['rejected_same_summary'])} also rejected in the same summary."
        )
        count = len(gains["rejected_other_summary_only"])
        if count:
            result.append(f"  {count} also rejected in other summaries only.")
    uncertain = [k for k, d in fields.items() if d["now_unknown"] or d["previously_unknown"]]
    if uncertain:
        result.append("Incomplete list evidence for changes to: " + ", ".join(uncertain))
    if any(field["previous_held_only"] or field["current_held_only"] for field in fields.values()):
        result.append("Some labels occur only in held summaries. See --output json.")
    if facts["different"]:
        result.append("Different reported context: " + ", ".join(facts["different"]))
    if facts["varied"]:
        result.append("Multiple reported values: " + ", ".join(facts["varied"]))
    if result:
        scope = {
            "requested": "requested names",
            "application": "application names",
            "all": "all recorded names",
        }[data["scope"]]
        result.insert(0, "Eligible summaries only (" + scope + "); deployment continuity unknown.")
        result.append("Counts can overlap. See --output json for exact names and labels.")
    return result


def _timeline(data: Document) -> list[str]:
    history = data["timeline"]
    lines = ["Timeline: one source per group, per step, on one track."]
    continuous = history["continuous_tracks"]
    if continuous:
        lines.append("All requested items observed at every step on: " + ", ".join(continuous))
    elif history["every_step_witnessed"]:
        lines.append("Every step has a witness, but not one track covers every step.")
    else:
        lines.append("No continuous witness. At least one step lacks a joint observation.")
    for step in history["step_order"][:8]:
        tracks = history["by_step"][step]
        lines.append(
            f"  {step}: " + (", ".join(tracks[:6]) or "none") + (" ..." if len(tracks) > 6 else "")
        )
    if len(history["step_order"]) > 8:
        lines.append("  More steps in --output json.")
    if any(
        cell["witnesses"] and cell["other_eligible"]
        for track in history["tracks"].values()
        for cell in track["steps"].values()
    ):
        lines.append("At least one matching step also has nonmatching evidence.")
    shown = 0
    shifts = set()
    for label, details in history["tracks"].items():
        for edge in details["changes"]:
            if not edge["comparable"]:
                continue
            if edge["context"] and (edge["lost"] or edge["gained"]):
                shifts.update(edge["context"]["different"])
            for field in ("lost", "gained"):
                for group in edge[field]:
                    if shown < 6:
                        lines.append(
                            f"  {label}, {edge['from']} to {edge['to']}: "
                            + field
                            + " "
                            + " + ".join(group)
                        )
                    shown += 1
    if shifts:
        lines.append("Some shifts coincide with changes in reported " + ", ".join(sorted(shifts)))
    if shown > 6:
        lines.append("  More changes in --output json.")
    if history["pending_sources"] or history["unassigned_sources"]:
        lines.append(
            f"{len(history['pending_sources'])} source(s) pending, "
            f"{len(history['unassigned_sources'])} unassigned."
        )
    recovery = history["recovery"]
    if history["pending_sources"] and recovery["state"] != "not_evaluated":
        total = len(history["pending_sources"])
        count = len(recovery["pivotal_pending"])
        lines.append(
            f"Archive recovery: {count} of {total} pending files could change "
            "whether any one track witnesses the whole question at every step."
        )
        if recovery["state"] == "open":
            lines.append(
                f"Best case: {recovery['min_reads_for_witness']} new file(s) to witness it, "
                f"or {recovery['min_reads_to_rule_out']} to rule it out in this inventory. "
                "Actual outcomes are unknown."
            )
    elif history["pending_sources"]:
        lines.append("Recovery bounds not evaluated: a later ledger may reveal a conflict.")
    if "grouping" in history:
        plan = history["grouping"]
        if plan["feasible"]:
            lines.append("Stable two-group alternatives (minimal changes only):")
            for entry in plan["minimal_moves"][:4]:
                left = " + ".join(entry["first"])
                right = " + ".join(entry["second"])
                lines.append(f"  {left} | {right}")
                a = ", ".join(entry["first_tracks"][:4])
                b = ", ".join(entry["second_tracks"][:4])
                lines.append(f"    Example tracks: {a} | {b}")
            for a, b in plan["forced_apart"]:
                lines.append(f"  {a} and {b} must remain separate in the evidence.")
            if plan["essential_tracks"]:
                lines.append(
                    "  Every allowed solution needs: " + ", ".join(plan["essential_tracks"])
                )
        else:
            lines.append("No allowed two-group solution has a witness at every step.")
    lines.append(
        "Track names do not prove identity. --output json includes gaps, changes and held inputs."
    )
    return lines


def render(result: Document) -> list[str]:
    lines = [
        "Synthetic example. No provider contacted."
        if result["demo"]
        else "Recorded evidence. No provider contacted."
    ]
    if "timeline" in result.get("application", {}):
        lines.extend(_timeline(result["application"]))
        if result["demo"]:
            lines.append("The incomplete example is held. This is not a deployment recommendation.")
            return lines
        data = result["current"]
        lines.append("Raw inventory across all steps (not just the latest):")
        if data["sources"]:
            lines.extend(_section("Inventory", data, []))
        else:
            lines.append("Profile digest: " + data["digest"])
        if data["cases"]["sources"]:
            lines.extend(_case_section("Inventory", data["cases"], []))
        lines.append(result["application"]["meaning"])
        return lines
    if "application" in result:
        lines.extend(_application(result["application"]))
    names = result["required"]
    if result["demo"] and tuple(names) == NAMES:
        current = result["current"]
        previous = result["previous"]
        if previous["witnesses"] and current["minimal_gaps"] == [names]:
            lines.extend(
                [
                    "What changed? No individual accepted name was lost.",
                    "Every pair has acceptance labels. No eligible summary has all three.",
                    "Previous: " + ", ".join(names),
                    "Current, by source:",
                ]
            )
            for row in current["sources"]:
                seen = [n for n in names if "accepted" in row["signals"][n]]
                suffix = " (incomplete, held)" if row["holds"] else ""
                lines.append("  " + " + ".join(seen) + suffix)
            lines.extend(
                [
                    "CKM_ECDSA also has a rejected label. Both observations are preserved.",
                    "These are names in the same report, not a workflow or deployment verdict.",
                    "Try --demo --need CKM_ECDSA --need CKM_ML_DSA, or --output json.",
                ]
            )
            return lines
    if result["demo"]:
        lines.extend(_changes(result["change"]["signals"]))
        if names:
            for label in ("previous", "current"):
                records = result[label]
                lines.append(
                    f"{label.title()}: {len(records['witnesses'])} eligible summary match(es), "
                    f"{len(records['held_matches'])} held."
                )
                for key in names:
                    labels = {
                        m for r in records["sources"] if not r["holds"] for m in r["signals"][key]
                    }
                    lines.append(
                        "  " + key + ": " + (", ".join(sorted(labels)) or "no recorded label")
                    )
        lines.append("These are not capability claims. --output json includes every source.")
        return lines
    if names:
        lines.append("Question: accepted together in the same summary? " + ", ".join(names))
    keys = result["case_ids"]
    if keys:
        order = result["case_request_order"]
        lines.append(
            "Case IDs (SHA-256): " + ", ".join(f"{i}={k[:12]}" for i, k in enumerate(order, 1))
        )
    have_summaries = bool(
        names or result["current"]["sources"] or result.get("previous", {}).get("sources")
    )
    have_ledgers = bool(
        keys
        or result["current"]["cases"]["sources"]
        or result.get("previous", {}).get("cases", {}).get("sources")
    )
    if "change" in result and have_summaries and "application" not in result:
        delta = result["change"]
        lines.append(
            "Previously recorded names no longer witnessed: "
            + (", ".join(delta["lost_names"]) or "none")
        )
        lines.append("Newly witnessed names: " + (", ".join(delta["gained_names"]) or "none"))
        if delta["lost_joint"]:
            lines.append(
                "The previous joint witness is gone. This does not imply a provider regression."
            )
        if delta["gained_joint"]:
            lines.append("There is now a joint witness. This does not imply a provider upgrade.")
    if "signals" in result.get("change", {}):
        lines.extend(_changes(result["change"]["signals"]))
    if matrix := result.get("change", {}).get("case_corpus"):
        if matrix["state"] == "not_comparable":
            lines.append("Case corpus not comparable: at least one profile has no case ledgers.")
        else:
            lost = matrix["lost"]
            lines.append(
                f"Across {matrix['case_ids']} distinct recorded case IDs: "
                f"{matrix['retained']} retained a passed triplet, {matrix['gained']} gained one."
            )
            lines.append(
                "Previously witnessed but now: "
                f"{lost['absent']} absent, {lost['held_only']} held only, "
                f"{lost['eligible_without_triplet']} recorded without an eligible passed triplet."
            )
            lines.append(
                f"{matrix['current_witnessed_with_eligible_failure']} currently have both a passed "
                "triplet and a failed phase on eligible ledgers. See JSON for all transitions."
            )
    if "change" in result and keys:
        delta = result["change"]
        if delta["lost_case_joint"]:
            lines.append(
                "The previous joint case witness is gone. This is not a regression verdict."
            )
        if delta["gained_case_joint"]:
            lines.append("There is now a joint case witness. This is not a compatibility verdict.")
    for label in ("current", "previous"):
        if label not in result:
            continue
        data = result[label]
        if have_summaries:
            lines.extend(_section(label.title(), data, names))
        else:
            lines.append("Profile digest: " + data["digest"])
        if have_ledgers:
            lines.extend(_case_section(label.title(), data["cases"], keys))
    if have_summaries:
        lines.extend(
            [
                "Accepted and rejected can coexist. Unknown (?) does not mean refused.",
                result["meaning"],
            ]
        )
    if have_ledgers and have_summaries:
        lines.append("Ledger cases and summary names are separate. No link is inferred.")
    lines.append("Signals can overlap. Source counts are not independent trials.")
    return lines
