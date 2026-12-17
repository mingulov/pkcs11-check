"""Default text highlights from one validated capture; nothing here selects a probe."""

from pkcs11_check.raw.metadata_std import MECHANISM_NAMES

from .info import flagged
from .questions import range_note
from .schema import Profile

# Common lookup questions only. Listing an ID here implies no application support.
_PROMPTS = (
    "CKM_AES_GCM",
    "CKM_RSA_PKCS_PSS",
    "CKM_ECDSA",
    "CKM_SHA256",
    "CKM_ML_KEM",
    "CKM_ML_DSA",
)
_NAMED = {name: mid for mid, name in MECHANISM_NAMES.items()}


def name(mid: int) -> str:
    return MECHANISM_NAMES.get(mid, f"0x{mid:X}")


def inventory_sample(d: Profile) -> list[str]:
    advertised = d["advertised"]
    if not advertised:
        return []
    listed = set(advertised)
    priority = [_NAMED[n] for n in _PROMPTS if n in _NAMED and _NAMED[n] in listed]
    # If present, keep a numeric-only ID visible rather than silently presenting
    # every example as a mechanism the reader recognizes.
    unknown = next((n for n in advertised if n not in MECHANISM_NAMES), None)
    order = ([unknown] if unknown is not None else []) + priority + advertised
    sample = list(dict.fromkeys(order))[:6]
    return [
        "Advertised examples (listing only): "
        + ", ".join(name(n) for n in sample)
        + f" ({len(sample)} of {len(listed)} distinct)."
    ]


def named_coverage(d: Profile) -> list[str]:
    targets = d["budget"].get("mechanism_info_ids")
    if targets is None:
        return []
    started = {r["mechanism"] for r in d.get("mechanism_info", ())}
    if d["advertised"] is None:
        return [
            f"Named metadata: {len(targets)} requested; inventory unknown; "
            f"{len(started)} read starts recorded."
        ]
    listed = set(d["advertised"])
    out = [
        f"Named metadata: {len(targets)} requested, {sum(n in listed for n in targets)} listed, "
        f"{len(started)} read starts recorded."
    ]
    for label, group in [
        ("Not submitted (not listed here)", [n for n in targets if n not in listed]),
        (
            "Listed, without a recorded read start",
            [n for n in targets if n in listed and n not in started],
        ),
    ]:
        if group:
            out.append(label + ": " + ", ".join(name(n) for n in group) + ".")
    return out


def metadata_sample(d: Profile) -> list[str]:
    received = d.get("mechanism_info")
    if not received:
        limit = d["budget"].get("mechanism_info_limit", 0)
        if received is not None and limit:
            return [f"Metadata budget: up to {limit}; no read start was recorded."]
        return []
    ok = sum(r["rv"] == 0 for r in received)
    missing = sum(r["rv"] is None for r in received)
    non_ok = len(received) - ok - missing
    out = [
        f"Mechanism-info reads: {ok} returned OK, {non_ok} returned non-OK, "
        f"{missing} missing a return. These are metadata, not operation tests."
    ]
    selected = sorted(received, key=lambda r: r["rv"] == 0)[:3]
    for r in selected:
        mid, rv, fields = r["mechanism"], r["rv"], r["fields"]
        prefix = f"  {name(mid)}: "
        if rv is None:
            out.append(prefix + "return not observed.")
        elif rv != 0:
            out.append(prefix + f"returned non-OK ({rv:#x}).")
        elif fields is not None:
            lo, hi, flags = fields
            labels, other = flagged(flags)
            parts = labels[:4]
            if len(labels) > 4:
                parts.append(f"+{len(labels) - 4} more flags")
            if other:
                parts.append(f"unmapped bits {other:#x}")
            desc = ", ".join(parts) or "no flags set"
            ref = range_note(mid, lo, hi)
            unit = " bytes" if ref is not None else " (raw units)"
            out.append(prefix + desc + f"; reported key-size fields {lo} / {hi}{unit}.")
    if len(received) > len(selected):
        out.append(f"  {len(received) - len(selected)} more information records; see --inventory.")
    return out
