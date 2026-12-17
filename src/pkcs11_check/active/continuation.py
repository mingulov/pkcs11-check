"""Validate an explicit no-repeat request. Separate runs never become one observation."""

import re
import uuid

from .catalog import CASES
from .schema import Continuation, Profile

REASONS = {"previous-attempt-not-repeated", "previous-incomplete-not-retried"}
KNOWN = {c.case_id for c in CASES}
UNCERTAIN = {
    "deadline",
    "interrupted",
    "journal-interrupted",
    "journal-truncated",
    "worker-incomplete",
    "truncated-worker-event",
    "schedule-incomplete",
}


class ResumePolicyError(ValueError):
    """An operator decision or a different stable source is needed."""


def checked(value: object) -> Continuation:
    keys = {"journal_sha256", "reported_run_id", "not_repeated"}
    if type(value) is not dict or not keys <= set(value) <= keys | {
        "uncertain_tail",
        "ancestry_uncertain",
    }:
        raise ValueError("invalid continuation descriptor")
    run = value["reported_run_id"]
    skipped = value["not_repeated"]
    digest = value["journal_sha256"]
    if (
        type(run) is not str
        or str(uuid.UUID(run)) != run
        or type(digest) is not str
        or not re.fullmatch(r"[a-f0-9]{64}", digest)
    ):
        raise ValueError("invalid continuation reference")
    if (
        type(skipped) is not dict
        or not set(skipped) <= KNOWN
        or not all(v in REASONS for v in skipped.values())
    ):
        raise ValueError("invalid prior case dispositions")
    result: Continuation = {
        "journal_sha256": digest,
        "reported_run_id": run,
        "not_repeated": dict(skipped),
    }
    if "uncertain_tail" in value:
        if value["uncertain_tail"] not in UNCERTAIN:
            raise ValueError("invalid uncertain-tail disposition")
        result["uncertain_tail"] = value["uncertain_tail"]
    if "ancestry_uncertain" in value:
        if value["ancestry_uncertain"] is not True:
            raise ValueError("invalid ancestry disposition")
        result["ancestry_uncertain"] = True
    return result


def from_previous(
    profile: Profile, *, slot: int, fixture: str, expected: str, accept_uncertain: bool = False
) -> tuple[str, Continuation]:
    digest = profile.get("module_sha256")
    if (
        not digest
        or profile.get("slot_index") != slot
        or profile.get("fixture") != fixture
        or profile.get("mode") != "bounded-active"
        or (expected and digest != expected)
        or profile.get("catalog") != "pkcs11-check/public-digest-abc/1"
        or profile.get("evidence_origin") != "software-fixture"
    ):
        raise ValueError("prior journal has conflicting identity, configuration, or events")
    stop = profile.get("stop_reason")
    if stop != "worker-finished" and stop not in UNCERTAIN:
        raise ResumePolicyError(
            "This capture stopped adversely or is invalid. Review it offline; continuation is held."
        )
    adverse = any(
        a["status"] in {"mismatch", "refused"}
        or a["oracle"]["matched"] is False
        or any(c["rv"] not in (0, None) for c in a.get("calls", ()))
        for a in profile["attempts"]
    )
    if adverse:
        raise ResumePolicyError(
            "A prior call returned non-OK or mismatched its oracle; continuation is held."
        )
    safe_redo = {
        f"digest/{alg}/abc/{shape}/v1"
        for alg in ("sha256", "sha384", "sha512")
        for shape in ("single", "stream-1-2")
    }
    if accept_uncertain and KNOWN != safe_redo:
        raise ResumePolicyError("The current catalog has no reviewed uncertain-tail policy.")
    if stop in UNCERTAIN and not accept_uncertain:
        raise ResumePolicyError(
            "The journal tail is uncertain. An unrecorded public digest may already have run. "
            "Review the capture; --accept-uncertain-tail explicitly allows that possibility "
            "on a disposable software fixture."
        )
    if accept_uncertain and stop not in UNCERTAIN:
        raise ResumePolicyError(
            "An uncertain-tail approval is only applicable to an uncertain captured tail."
        )
    inherited = profile.get("continuation")
    skip = dict(inherited["not_repeated"]) if inherited else {}
    for a in profile["attempts"]:
        if a["case_id"] in skip:
            raise ValueError("ambiguous prior attempt")
        skip[a["case_id"]] = (
            "previous-attempt-not-repeated"
            if a["complete"] and a["status"] != "inconclusive"
            else "previous-incomplete-not-retried"
        )
    ref = checked(
        {
            "journal_sha256": profile["recovery"]["journal_sha256"],
            "reported_run_id": profile["run_id"],
            "not_repeated": skip,
            **({"uncertain_tail": stop} if stop in UNCERTAIN else {}),
            **(
                {"ancestry_uncertain": True}
                if inherited
                and (inherited.get("uncertain_tail") or inherited.get("ancestry_uncertain"))
                else {}
            ),
        }
    )
    return digest, ref
