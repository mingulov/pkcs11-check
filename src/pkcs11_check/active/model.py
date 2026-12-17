"""Typed observations are scoped to one request; never infer global support."""

from collections.abc import Sequence

from .catalog import Case


def evaluate(
    case: Case, calls: Sequence[Sequence[object]], matched: bool | None, cleanup: int | None
) -> str:
    names = tuple(c[0] for c in calls)
    if (
        not names
        or names != case.workflow[: len(names)]
        or any(type(rv) is not int for _, rv in calls)
    ):
        return "inconclusive"
    if calls[0][1] != 0 or cleanup != 0:
        return "inconclusive"
    if any(rv != 0 for _, rv in calls[1:]):
        return "refused"  # the submitted call returned non-OK; not 'unsupported'
    if names != case.workflow or type(matched) is not bool:
        return "inconclusive"
    return "demonstrated" if matched else "mismatch"
