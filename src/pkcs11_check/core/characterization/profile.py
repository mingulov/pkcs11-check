"""Versioned, append-by-union projections of native result documents.

The exchange format contains observations, not the answers to one question.
Two byte-identical inputs are one source. A source digest is not a trial ID
and no assertion about device identity follows from a module-file digest.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import tempfile
from collections.abc import Iterable, Sequence
from pathlib import Path

from pkcs11_check.core.characterization import functions, occurrences
from pkcs11_check.core.characterization.codec import (
    HEX,
    Document,
    ProfileError,
    canonical,
    count,
    decode,
    digest,
    keep,
    mapping,
    read_file,
    require,
)
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS

SCHEMA = "pkcs11-check/characterization/1"
MAX_BYTES = 64 * 1024 * 1024
MAX_SOURCES = 4096
MAX_NAMES = 8192
NAME = re.compile(r"CKM_[A-Z0-9_]{1,90}")
VERSION = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}")
# Framework versions can be release tags, git-describe labels or revision
# prefixes. These are reported strings, never resolved as object identities.
FRAMEWORK = re.compile(
    r"v?[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}(?:-[0-9]{1,8}-g[a-f0-9]{7,40})?"
    r"|[a-f0-9]{7,12}|[a-f0-9]{40}"
)
FIELDS = (
    "advertised",
    "available",
    "selected",
    "selection_rejected",
    "attempted",
    "invoked",
    "not_invoked",
    "accepted",
    "rejected_cleanly",
    "skipped_by_capability",
    "crashed",
    "timeout",
)
COUNTS = (*RESULT_OUTCOME_KEYS, "total", "child_crash", "child_timeout")
SOURCE_FIELDS = {
    "sha256",
    "summary",
    "signals",
    "omitted",
    "measured",
    "partial",
    "merged",
    "mixed",
    "module_sha256",
    "library_version",
    "api_version",
    "interface",
    "framework_version",
    "framework_dirty",
    "isolation",
}


def _validate(source: Document) -> None:
    require(set(source) == SOURCE_FIELDS and keep(source["sha256"], HEX))
    require(source["module_sha256"] is None or keep(source["module_sha256"], HEX))
    require(source["framework_version"] is None or keep(source["framework_version"], FRAMEWORK))
    for k in ("library_version", "api_version", "interface"):
        require(source[k] is None or keep(source[k], VERSION))
    require(source["framework_dirty"] is None or type(source["framework_dirty"]) is bool)
    require(all(type(source[k]) is bool for k in ("partial", "merged", "mixed")))
    require(source["isolation"] in (None, "file", "test", "mixed", "none"))
    summary = mapping(source["summary"])
    for key, value in summary.items():
        require(type(value) is bool if key == "incomplete" else key in COUNTS and count(value))
    measured = source["measured"]
    require(isinstance(measured, list) and measured == [k for k in FIELDS if k in measured])
    unknown = mapping(source["omitted"])
    require(set(unknown) == set(measured) and all(count(n) for n in unknown.values()))
    signals = mapping(source["signals"])
    require(len(signals) <= MAX_NAMES)
    for symbol, marks in signals.items():
        require(keep(symbol, NAME) and isinstance(marks, list) and marks)
        require(marks == [k for k in measured if k in marks])


def project(doc: Document, sha: str) -> Document:
    """Extract allowlisted names and aggregate facts. Never persist free-form diagnostics."""
    require(
        doc.get("tool") == "pkcs11-check" and doc.get("kind") == "test-run",
        "Expected native pkcs11-check test results or a characterization profile.",
    )
    version = doc.get("contract_version", 1)
    require(
        version == "1" or (type(version) is int and version == 1), "Unsupported result contract."
    )
    summary = mapping(doc.get("summary"))
    coverage = mapping(mapping(doc.get("coverage", {})).get("mechanism_coverage", {}))
    signals: dict[str, list[str]] = {}
    omitted: dict[str, int] = {}
    for field in FIELDS:
        key = field + "_names"
        if key not in coverage:
            continue
        labels = coverage[key]
        require(isinstance(labels, list) and len(labels) <= MAX_NAMES)
        require(all(isinstance(name, str) for name in labels) and len(set(labels)) == len(labels))
        omitted[field] = 0
        for symbol in labels:
            if keep(symbol, NAME):
                signals.setdefault(symbol, []).append(field)
            else:
                omitted[field] += 1
    provenance = mapping(doc.get("provenance", {}))
    mixed = provenance.get("status") == "mixed"
    if mixed:
        provenance = {}
    module = mapping(provenance.get("module", {}))
    env = mapping(provenance.get("environment", {}))
    framework = mapping(provenance.get("framework", {}))
    dirty = framework.get("dirty")
    isolation = mapping(doc.get("run", {})).get("isolation")
    result: Document = {
        "sha256": sha,
        "summary": {k: summary[k] for k in (*COUNTS, "incomplete") if k in summary},
        "signals": signals,
        "omitted": omitted,
        "measured": list(omitted),
        "mixed": mixed,
        "merged": "shards" in doc,
        "partial": "partial" in doc,
        "module_sha256": keep(mapping(module.get("file", {})).get("sha256"), HEX),
        "library_version": keep(module.get("library_version"), VERSION),
        "api_version": keep(module.get("cryptoki_version"), VERSION),
        "interface": keep(env.get("interface"), VERSION),
        "framework_version": keep(framework.get("version"), FRAMEWORK),
        "framework_dirty": dirty if type(dirty) is bool else None,
        "isolation": isolation if isolation in ("file", "test", "mixed", "none") else None,
    }
    _validate(result)
    return result


def build_profile(
    sources: Iterable[Document],
    *,
    ledgers: Iterable[Document] = (),
    function_rows: Iterable[tuple[str, Document]] = (),
) -> Document:
    unique: dict[str, Document] = {}
    evidence: dict[str, Document] = {}
    for item in sources:
        _validate(mapping(item))
        ident = item["sha256"]
        require(unique.setdefault(ident, item) == item, "Conflicting projections of one source.")
        require(len(unique) <= MAX_SOURCES, "Too many sources in one profile.")
    for item in ledgers:
        occurrences.validate(mapping(item))
        ident = item["sha256"]
        require(
            ident not in unique and evidence.setdefault(ident, item) == item,
            "Conflicting projections of one source.",
        )
        require(len(evidence) + len(unique) <= MAX_SOURCES, "Too many sources in one profile.")
    require(unique or evidence, "No sources provided.")
    body: Document = {"schema": SCHEMA, "sources": [unique[k] for k in sorted(unique)]}
    if evidence:
        body["ledgers"] = [evidence[k] for k in sorted(evidence)]
    overlays: dict[str, Document] = {}
    for key, row in function_rows:
        require(key in unique, "Function evidence needs its own summary source.")
        functions.validate(mapping(row))
        require(
            overlays.setdefault(key, row) == row, "Conflicting function projections of one source."
        )
    if overlays:
        body["schema"] = functions.SCHEMA
        body["function_evidence"] = {key: overlays[key] for key in sorted(overlays)}
    data = canonical(body)
    require(len(data) + 128 <= MAX_BYTES, "Profile exceeds the size limit.")
    return {**body, "digest": hashlib.sha256(data).hexdigest()}


def checked(obj: Document) -> Document:
    has_layer = "function_evidence" in obj
    base = {"schema", "digest", "sources"} | ({"function_evidence"} if has_layer else set())
    require(
        set(obj) in (base, base | {"ledgers"})
        and obj.get("schema") == (functions.SCHEMA if has_layer else SCHEMA)
    )
    overlays = mapping(obj.get("function_evidence", {}))
    require(not has_layer or 0 < len(overlays) <= MAX_SOURCES)
    require(isinstance(obj["sources"], list) and isinstance(obj.get("ledgers", []), list))
    require(len(obj["sources"]) + len(obj.get("ledgers", [])) <= MAX_SOURCES)
    expected = build_profile(
        obj["sources"], ledgers=obj.get("ledgers", []), function_rows=overlays.items()
    )
    require(expected == obj, "Profile digest or canonical source order does not match.")
    return expected


def load_inputs(
    paths: Iterable[Path],
    *,
    expect: str | None = None,
    ledgers: Iterable[Path] = (),
    capture_functions: bool = False,
) -> Document:
    saved: list[Document] = []
    overlays: dict[str, Document] = {}

    # Single-pass overlap check: a later saved profile may carry a layer for a raw
    # summary already seen. Keep only a small hash, never its original function block.
    raw_checks: dict[str, str] = {}
    may_overlap = not isinstance(paths, Sequence) or len(paths) > 1

    def retain(key: str, row: Document) -> None:
        if key in raw_checks:
            require(
                raw_checks.pop(key) == digest(row),
                "Conflicting function projections of one source.",
            )
        require(
            overlays.setdefault(key, row) == row, "Conflicting function projections of one source."
        )

    def stream() -> Iterable[Document]:
        total = 0
        for i, path in enumerate(paths):
            require(i < MAX_SOURCES, "Too many input paths.")
            raw = read_file(path, MAX_BYTES)
            total += len(raw)
            require(total <= 4 * MAX_BYTES, "Process at most 256 MiB at once.")
            obj = decode(raw)
            if "schema" in obj:
                validated = checked(obj)
                saved.extend(validated.get("ledgers", []))
                for key, row in validated.get("function_evidence", {}).items():
                    retain(key, row)
                yield from validated["sources"]
            else:
                token = hashlib.sha256(raw).hexdigest()
                original = project(obj, token)
                if capture_functions or token in overlays:
                    retain(token, functions.extract(obj))
                elif may_overlap:
                    raw_checks[token] = digest(functions.extract(obj))
                yield original

    def occurrence_stream() -> Iterable[Document]:
        yield from saved
        for i, path in enumerate(ledgers):
            require(i < 16, "Process at most 16 new ledgers at once.")
            yield occurrences.read_ledger(path)

    result = build_profile(stream(), ledgers=occurrence_stream(), function_rows=overlays.items())
    require(expect is None or result["digest"] == expect, "Expected profile digest does not match.")
    return result


def _sync_directory(path: Path) -> None:
    """Persist the named entry on POSIX filesystems which implement directory fsync."""
    if os.name != "posix":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(path, flags)
    try:
        try:
            os.fsync(fd)
        except OSError as exc:
            # Some local filesystems do not support syncing directories. This is
            # distinct from an I/O failure: no power-loss guarantee there.
            if exc.errno not in {errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP}:
                raise
    finally:
        os.close(fd)


def save_profile(path: Path, obj: Document) -> None:
    """Publish a complete file exclusively, never replace a source or a prior snapshot."""
    validated = checked(obj)
    data = canonical(validated) + b"\n"
    linked = False
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=".pkcs11-check-profile-", suffix=".partial", delete=False
        ) as f:
            stage = Path(f.name)
            try:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
                f.close()
                os.link(stage, path)
                linked = True
            finally:
                try:
                    f.close()
                finally:
                    stage.unlink(missing_ok=True)
        _sync_directory(path.parent)
    except OSError:
        if linked:
            raise ProfileError(
                "The complete profile was created, but final storage cleanup or sync failed. "
                f"Reopen the destination with --expect {validated['digest']} before retrying."
            ) from None
        raise ProfileError(
            "Cannot publish the profile. Use a new path on a local disk with hard-link support."
        ) from None
