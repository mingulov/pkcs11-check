"""Assemble a structured provenance record for a test run.

Records what was tested (provider + crypto backend + downloaded data + module
file identity) and by which test client (the framework version + platform), plus
a compact preflight environment summary. All IO (running git, reading the
build-baked file) is funnelled through injectable parameters so the assembler is
unit-testable without a real environment. Every field is optional: an absent
source yields an absent key, never a fabricated value.

L0 PR-A field contract (issue #138; operator-asserted build file; no provider
calls here):

- ``contract_version`` lives TOP-LEVEL on results.json (major-only string,
  currently ``"1"``; absent = legacy). It governs ``run`` too, so it cannot
  live inside ``provenance`` (which vanishes when empty).
- ``provenance.platform`` describes the CLIENT: ``system``, ``machine``
  (aliases normalized, the rest lowercased pass-through), ``os`` (ID +
  version ID), ``python`` (implementation + version), ``libc`` (positive
  detection only: glibc via confstr, musl via ldd, else omitted), and the
  ABI scalars ``byteorder`` / ``pointer_bits`` / ``ck_ulong_bits``.
- ``provenance.module.file`` is ``{basename, size_bytes, sha256}``. The module
  directory is never recorded (paths leak customer names); the digest is
  recorded only after a complete verified read (regular file, byte budget,
  stat-before/after identity), otherwise the block is omitted.
- ``provenance.test_data[]`` keeps the pin fields and adds ``fetched`` receipts
  (``repo``/``commit``/``archive_sha256``/``fetched_at``, plus the recorded
  extraction ``include_sha256`` when the receipt stamps it) from the active
  ``versions.json``. A pin that disagrees with its receipt is a stale cache.
- The build file (``$PKCS11_CHECK_BUILD_PROVENANCE`` or
  ``/etc/pkcs11-check/build-provenance.json``) carries operator-asserted
  ``provider`` / ``crypto_backend`` / ``extra`` blocks. Values are
  type-checked only, never truth-checked; URLs must be credential-free
  (userinfo is rejected loudly and never recorded).

C4 deployment-fact classification (written for 0.4.0; no reserved keys are
emitted by this release): slot/token detail is module-reported,
non-contractual, and strippable. The framework itself never collects
instance identity (serials, labels, slot descriptions, hostnames),
endpoints, or config contents; a consented operator label can ride in
``extra``, and operator-supplied ``extra`` values pass through subject
only to type and credential-free-URL validation.

L0 PR-B field contract (issue #138; module-reported executor facts): the
``provenance.module`` block gains ``manufacturer_id`` / ``library_description``
/ ``library_version`` / ``cryptoki_version`` from a bounded crash-isolated
metadata child (``core.metadata_probe``; this module spawns nothing and makes
no provider calls -- the CLI collects the raw payload and passes it to
:meth:`assemble`). These four are module-reported executor facts: recorded as
observed opaque strings (versions compared by equality, never ordered),
non-contractual, and strippable by a publisher. CK strings are sanitized
(blank+NUL padding stripped, strict UTF-8, blank/invalid/controls omitted,
leading spaces + case kept); ``CK_VERSION`` renders ``"major.minor"`` decimal
with no patch inference. A refused/unreadable field omits its key; a
structurally garbage payload warns loudly and omits all four.

Volatility rules (0.4.0 applies these too): clocks, durations, fetch times,
and other volatile run facts are informational only and never merge-gated.
``fetched_at`` is the one documented exception that lives inside
``provenance``: merges compare fetch identity IGNORING ``fetched_at``, and a
merged receipt claims ``fetched_at`` only on unanimous support.

Missing-value rules: an absent source yields an absent key (never null, never
a guess). Merged claims follow three separate rules: base identity requires
all known blocks to agree (disagreement rejects the merge); ``fetched_at``
requires every voting shard to carry the same value (otherwise dropped);
optional leaves and selection identities follow the unknown rule (absent
merges, a sole-supplied value is claimed, two differing values refuse).
Whole-block unknown reads as the some-missing mixed marker.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import platform
import stat
import struct
import subprocess
import sys
import unicodedata
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pkcs11_check import __version__
from pkcs11_check.core import module_facts
from pkcs11_check.core.call_counters import RUN_ID_ENV
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.testcases.data import has_files, include_selection_hash, read_fetched_versions

GitRunner = Callable[[list[str], Path], "str | None"]

WarningCallback = Callable[[str], None]

#: Major-only results contract stamped top-level on every results.json.
RESULTS_CONTRACT_VERSION = "1"

#: Normalized contract of payloads that predate the stamp (key absent).
LEGACY_CONTRACT_VERSION = "legacy"

#: Env var pointing at the operator-asserted build-provenance file.
BUILD_PROVENANCE_ENV_VAR = "PKCS11_CHECK_BUILD_PROVENANCE"

#: Default build-provenance path (baked into provider images).
DEFAULT_BUILD_PROVENANCE_PATH = "/etc/pkcs11-check/build-provenance.json"

#: Largest module file this collector will hash (providers are a few MB).
MODULE_DIGEST_BUDGET_BYTES = 256 * 1024 * 1024

#: os-release source for the coarse ``os`` fact (Linux only; else omitted).
_OS_RELEASE_PATH = Path("/etc/os-release")

#: machine aliases folded to one spelling; anything else lowercases through.
_MACHINE_ALIASES = {"amd64": "x86_64", "x64": "x86_64", "arm64": "aarch64"}

_RUN_MODES = frozenset({"fresh", "resume"})

#: Receipt keys that must ALL qualify for the entry to count as a receipt.
#: (The recorded extraction selection ``include_sha256`` rides alongside
#: when stamped, but never gates receipt-hood: pre-key receipts stay
#: receipts, EX4.)
_FETCHED_REQUIRED_KEYS = ("repo", "commit", "archive_sha256", "fetched_at")

_PROVIDER_STR_FIELDS = frozenset(
    {"name", "install", "repo", "ref", "commit", "version", "manifest_key"}
)

_CRYPTO_STR_FIELDS = frozenset({"name", "version", "source", "commit"})


def _run_git(args: list[str], cwd: Path) -> str | None:
    """Run a git subcommand in ``cwd``; return stripped stdout or None on any failure."""
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            # Same class as F18: non-UTF-8 names/paths must not crash this
            # helper (UnicodeDecodeError is a ValueError, uncaught below).
            errors="replace",
            timeout=stretched(5),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


def _version_dict(version: str, source: str) -> dict[str, Any]:
    return {"version": version, "dirty": version.endswith("-dirty"), "source": source}


def framework_repo_root() -> Path | None:
    """Checkout root when running from a git working tree, else None."""
    import pkcs11_check

    root = Path(pkcs11_check.__file__).resolve().parent.parent.parent
    return root if (root / ".git").exists() else None


def framework_version(
    *, env: Mapping[str, str], repo_root: Path | None, run_git: GitRunner = _run_git
) -> dict[str, Any]:
    """Resolve the framework version: env override -> git describe -> package version.

    ``env[PKCS11_CHECK_FRAMEWORK_VERSION]`` wins (set host-side for docker runs where the
    framework .git is not in the container). Otherwise ``git describe`` against
    ``repo_root`` (direct runs from a checkout). Otherwise the static ``__version__``.
    """
    pinned = env.get("PKCS11_CHECK_FRAMEWORK_VERSION")
    if pinned:
        return _version_dict(pinned, "env")
    if repo_root is not None and (repo_root / ".git").exists():
        described = run_git(["describe", "--tags", "--always"], repo_root)
        # Not ``describe --dirty``: it locks the index, and if it is ended then, the lock stays.
        status = ["--no-optional-locks", "status", "--porcelain", "--branch", "-uno"]
        if described and (state := run_git(status, repo_root)):
            dirty = "-dirty" if len(state.splitlines()) > 1 else ""  # the first is the branch
            return _version_dict(described + dirty, "git-describe")
    return _version_dict(__version__, "package")


def build_provenance_record(*, env: Mapping[str, str], repo_root: Path | None) -> dict[str, Any]:
    """Build the ProvenanceReport payload stamped into report.jsonl."""
    record: dict[str, Any] = {"framework": framework_version(env=env, repo_root=repo_root)}
    if run_id := env.get(RUN_ID_ENV):
        record["run_ids"] = [run_id]
    return record


def versions_used(framework: object) -> list[dict[str, Any] | None]:
    """The versions that ran the tests, from the ``framework`` block of a report.

    None in the list means that the version of some results is not recorded.
    """
    if not isinstance(framework, Mapping):
        return []
    if "used_versions" not in framework:
        return [dict(framework)] if framework.get("version") else []
    found = framework["used_versions"]
    return [
        dict(each) if isinstance(each, Mapping) and each.get("version") else None
        for each in (found if isinstance(found, list) else ())
    ]


def note_version_used(
    used: Sequence[dict[str, Any] | None] | None,
    framework: dict[str, Any],
    *,
    earlier_results: bool,
) -> list[dict[str, Any] | None]:
    """Add the version of an invocation that runs tests. None as a whole: nothing is known."""
    noted = list(used or ())
    if used is None and earlier_results:
        noted.append(None)
    return noted if framework in noted else [*noted, framework]


def mixed_versions(used: Sequence[Mapping[str, Any] | None] | None) -> list[str]:
    """The versions that ran the tests of one run, if there is more than one."""
    names = list(dict.fromkeys(str(each["version"]) for each in used or () if each))
    return names if len(names) > 1 else []


def with_versions_used(
    provenance: dict[str, Any] | None, used: Sequence[dict[str, Any] | None] | None
) -> dict[str, Any] | None:
    """Make ``framework`` name the version that ran the tests, not the one that writes this."""
    if provenance is None or not isinstance(writer := provenance.get("framework"), Mapping):
        return provenance
    if used is None:
        used = [None]
    if not used or list(used) == [writer]:
        return provenance  # nothing ran, or it was this version
    only = used[0] if len(used) == 1 else None
    framework = dict(only) if only else {"used_versions": list(used)}
    return {**provenance, "framework": framework, "written_by": dict(writer)}


def provenance_report(
    framework: Mapping[str, Any],
    used: Sequence[dict[str, Any] | None] | None,
    run_ids: Sequence[str],
) -> dict[str, Any]:
    """The ``ProvenanceReport`` of a run that ``framework`` writes and the others ran."""
    record = with_versions_used({"framework": dict(framework)}, used) or {}
    if run_ids:
        record["run_ids"] = list(run_ids)
    return {"$report_type": "ProvenanceReport", **record}


def known_run_ids(value: object) -> list[str]:
    """The run IDs in ``value``, each once; nothing if it is no list of them."""
    if not isinstance(value, list):
        return []
    return list(dict.fromkeys(each for each in value if isinstance(each, str) and each))


def same_runs(payload: Mapping[str, Any], log_run_ids: Sequence[str]) -> bool | None:
    """Whether a ``results.json`` or ``quality.json`` belongs to a report log.

    None if nothing proves it: one of the two does not say which runs it is from, or it is a
    merge that had such a pair. A merge can have results of a shard without a report, and names
    the run of such a shard.
    """
    ids = set(known_run_ids(payload.get("run_ids")))
    if not ids or not log_run_ids:
        return None
    if ids - set(known_run_ids(payload.get("run_ids_not_in_report"))) != set(log_run_ids):
        return False
    return None if payload.get("run_pairs_unproven") else True


def _emit_warning(on_warning: WarningCallback | None, message: str) -> None:
    if on_warning is not None:
        on_warning(message)


def normalize_machine(value: str) -> str:
    """Fold machine aliases to one spelling; anything else lowercases through."""
    lowered = value.strip().lower()
    return _MACHINE_ALIASES.get(lowered, lowered)


def parse_os_release(text: str) -> dict[str, str]:
    """Parse os-release content into lowercase-keyed fields (quotes stripped)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, raw = line.partition("=")
        value = raw.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if value:
            out[key.strip().lower()] = value
    return out


def _read_os_release(path: Path) -> Mapping[str, str]:
    try:
        return parse_os_release(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _gnu_libc_version() -> str | None:
    """glibc version via confstr (runtime truth), else None."""
    confstr = getattr(os, "confstr", None)
    if confstr is None:
        return None
    try:
        raw = confstr("CS_GNU_LIBC_VERSION")
    except (OSError, ValueError):
        return None
    if not isinstance(raw, str):
        return None
    parts = raw.split()
    if len(parts) == 2 and parts[0] == "glibc" and parts[1]:
        return parts[1]
    return None


def _run_ldd_version() -> str | None:
    """First chunk of ``ldd --version`` output, else None."""
    try:
        result = subprocess.run(
            ["ldd", "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=stretched(10),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    # The one of musl knows no options: it says who it is on stderr, and ends with 1.
    return (result.stdout or result.stderr or "").strip() or None


def _parse_musl_version(ldd_text: str) -> str | None:
    for line in ldd_text.splitlines():
        words = line.strip().split()
        if len(words) == 2 and words[0].lower() == "version" and words[1]:
            return words[1]
    return None


def detect_libc() -> dict[str, str] | None:
    """Positive libc detection: glibc via confstr, musl via ldd, else None.

    ``platform.libc_ver()`` is deliberately unused: it reports link-time, not
    runtime, and ``('','')`` on musl.
    """
    gnu = _gnu_libc_version()
    if gnu:
        return {"name": "glibc", "version": gnu, "source": "confstr"}
    ldd = _run_ldd_version()
    if ldd and "musl" in ldd.lower():
        libc: dict[str, str] = {"name": "musl", "source": "ldd"}
        version = _parse_musl_version(ldd)
        if version:
            libc = {"name": "musl", "version": version, "source": "ldd"}
        return libc
    return None


def _ck_ulong_bits() -> int | None:
    """Width of CK_ULONG on this client, in bits (LLP64: 32), else None."""
    try:
        import ctypes

        from pkcs11_check.raw.types_std import CK_ULONG

        return ctypes.sizeof(CK_ULONG) * 8
    except (ImportError, OSError, TypeError, AttributeError):
        return None


def collect_platform() -> dict[str, Any]:
    """Collect client platform facts; omit whatever cannot be detected."""
    out: dict[str, Any] = {}
    system = platform.system()
    if system:
        out["system"] = system
    machine = normalize_machine(platform.machine())
    if machine:
        out["machine"] = machine
    os_release = _read_os_release(_OS_RELEASE_PATH)
    os_id = os_release.get("id", "")
    if os_id:
        os_block: dict[str, str] = {"id": os_id}
        version_id = os_release.get("version_id", "")
        if version_id:
            os_block["version_id"] = version_id
        out["os"] = os_block
    implementation = platform.python_implementation()
    version = platform.python_version()
    if implementation or version:
        python_block: dict[str, str] = {}
        if implementation:
            python_block["implementation"] = implementation
        if version:
            python_block["version"] = version
        out["python"] = python_block
    libc = detect_libc()
    if libc:
        out["libc"] = libc
    out["byteorder"] = sys.byteorder
    out["pointer_bits"] = struct.calcsize("P") * 8
    ck_ulong_bits = _ck_ulong_bits()
    if ck_ulong_bits is not None:
        out["ck_ulong_bits"] = ck_ulong_bits
    return out


def sanitize_ck_string(raw: bytes) -> str | None:
    """Sanitize a blank-padded CK string field, or None when it must be omitted.

    Trailing blank+NUL padding is stripped, the rest decodes as strict UTF-8,
    and blank / undecodable / control-carrying values are omitted. Leading
    spaces and case are kept verbatim. Controls are ``unicodedata`` category
    ``Cc`` (this also catches interior NULs, which strict UTF-8 accepts).
    """

    try:
        decoded = raw.rstrip(b" \x00").decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if not decoded:
        return None
    if any(unicodedata.category(char) == "Cc" for char in decoded):
        return None
    return decoded


def format_ck_version(major: int, minor: int) -> str:
    """Format a ``CK_VERSION`` as ``"major.minor"`` decimal, no patch inference.

    Both halves must be ``CK_BYTE`` values (0..255); anything else raises
    ``ValueError`` instead of guessing.
    """
    for value in (major, minor):
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFF:
            raise ValueError(f"CK_VERSION half out of CK_BYTE range: {value!r}")
    return f"{major}.{minor}"


def _version_string(node: Any, name: str) -> str:
    """A child ``{"major", "minor"}`` node as ``"major.minor"``, or ValueError."""
    if not isinstance(node, Mapping):
        raise ValueError(f"module-reported {name} is not an object: {node!r}")
    try:
        major, minor = node["major"], node["minor"]
    except KeyError as exc:
        raise ValueError(f"module-reported {name} lacks {exc}") from exc
    try:
        return format_ck_version(major, minor)
    except ValueError as exc:
        raise ValueError(f"module-reported {name} is not a CK_VERSION: {exc}") from exc


def module_reported_info(payload: Mapping[str, Any]) -> dict[str, str]:
    """Validate + sanitize the metadata child's raw payload into 0-4 keys.

    The JSON structure is ours, so structural garbage (missing keys,
    non-hex strings, malformed versions) raises ``ValueError`` -- fail loud,
    never guess. Field VALUES are the module's: an undecodable or refused
    string omits its own key while the surviving fields still record.
    """
    if not isinstance(payload, Mapping):
        raise ValueError(f"module-reported payload is not an object: {type(payload).__name__}")
    out: dict[str, str] = {}
    for key in ("manufacturer_id", "library_description"):
        try:
            encoded = payload[key]
        except KeyError as exc:
            raise ValueError(f"module-reported payload lacks {exc}") from exc
        if not isinstance(encoded, str):
            raise ValueError(f"module-reported {key} is not a string: {encoded!r}")
        try:
            raw = bytes.fromhex(encoded)
        except ValueError as exc:
            raise ValueError(f"module-reported {key} is not hex: {exc}") from exc
        cleaned = sanitize_ck_string(raw)
        if cleaned is not None:
            out[key] = cleaned
    try:
        cryptoki_node, library_node = payload["cryptoki_version"], payload["library_version"]
    except KeyError as exc:
        raise ValueError(f"module-reported payload lacks {exc}") from exc
    out["cryptoki_version"] = _version_string(cryptoki_node, "cryptoki_version")
    out["library_version"] = _version_string(library_node, "library_version")
    return out


def _stat_identity(path: Path) -> tuple[str, int, int, int] | None:
    """(resolved path, size, mtime_ns, inode) for a path, else None."""
    try:
        resolved = path.resolve()
        st = resolved.stat()
    except (OSError, RuntimeError):
        return None
    return (str(resolved), st.st_size, st.st_mtime_ns, st.st_ino)


def module_file_identity(module_path: str | Path | None) -> dict[str, Any] | None:
    """Identify the module file as ``{basename, size_bytes, sha256}``, else None.

    No provider calls: pure file metadata. The digest is recorded only after a
    complete verified read (the file must be regular, within budget, and
    stat-identical before and after the read); any failure omits the block.
    The budget is enforced during the read too, so a file swapped mid-read
    for over-budget bytes omits instead of hashing unboundedly (CX5).
    The directory is never recorded. A bounded child is deliberately NOT used:
    the resume fingerprint already hashes this same file in-process, so a
    child would add no protection the run does not already risk.
    """
    if not module_path:
        return None
    try:
        resolved = Path(module_path).resolve()
        st = resolved.stat()
    except (OSError, RuntimeError):
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if st.st_size > MODULE_DIGEST_BUDGET_BYTES:
        return None
    before = _stat_identity(resolved)
    if before is None:
        return None
    digest = hashlib.sha256()
    read_bytes = 0
    try:
        with resolved.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                read_bytes += len(chunk)
                if read_bytes > MODULE_DIGEST_BUDGET_BYTES:
                    return None
                digest.update(chunk)
    except OSError:
        return None
    if read_bytes != before[1]:
        # Short (or over-long) stream under unchanged stats: the bytes
        # hashed are not the file's bytes; omit, never stamp (DX3).
        return None
    if _stat_identity(resolved) != before:
        return None
    return {"basename": resolved.name, "size_bytes": before[1], "sha256": digest.hexdigest()}


def resolve_build_file(env: Mapping[str, str]) -> tuple[Path, bool]:
    """Resolve the build-provenance path: (path, explicit).

    ``explicit`` is True only when the operator pointed at a path via
    ``$PKCS11_CHECK_BUILD_PROVENANCE``; an absent default path is the normal
    direct-run case and stays silent, while an absent explicit path warns.
    """
    raw = env.get(BUILD_PROVENANCE_ENV_VAR)
    if raw:
        return Path(raw), True
    return Path(DEFAULT_BUILD_PROVENANCE_PATH), False


def _has_userinfo(value: str) -> bool:
    """True when a string parses as a URL carrying userinfo (login material)."""
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return bool(parsed.netloc) and (parsed.username is not None or parsed.password is not None)


def _redact_url(value: str) -> str:
    """Credential-free rendering of a URL for warnings (never echoes userinfo)."""
    try:
        parsed = urlsplit(value)
        host = parsed.hostname or "?"
        try:
            port = f":{parsed.port}" if parsed.port else ""
        except ValueError:
            port = ""
        scheme = f"{parsed.scheme}://" if parsed.scheme else ""
        return f"{scheme}{host}{port}/..."
    except ValueError:
        return "<redacted>"


def _scrub_userinfo_urls(
    node: Any, *, path: str, where: str, on_warning: WarningCallback | None
) -> None:
    """Drop userinfo-bearing URL strings in place (dicts and lists, recursive)."""
    if isinstance(node, dict):
        for key in list(node):
            value = node[key]
            child = f"{path}.{key}"
            if isinstance(value, str) and _has_userinfo(value):
                _emit_warning(
                    on_warning,
                    f"build-provenance{where}: credential-bearing URL at {child} "
                    f"dropped (redacted: {_redact_url(value)}); "
                    "URLs must be credential-free",
                )
                del node[key]
            else:
                _scrub_userinfo_urls(value, path=child, where=where, on_warning=on_warning)
    elif isinstance(node, list):
        for index in reversed(range(len(node))):
            value = node[index]
            child = f"{path}[{index}]"
            if isinstance(value, str) and _has_userinfo(value):
                _emit_warning(
                    on_warning,
                    f"build-provenance{where}: credential-bearing URL at {child} "
                    f"dropped (redacted: {_redact_url(value)}); "
                    "URLs must be credential-free",
                )
                del node[index]
            else:
                _scrub_userinfo_urls(value, path=child, where=where, on_warning=on_warning)


def validate_build_provenance(
    data: Any, *, path: Path | None = None, on_warning: WarningCallback | None = None
) -> dict[str, Any]:
    """Type-check an operator-asserted build file; never truth-check it.

    Known fields keep their values when well-typed and are dropped with a loud
    warning otherwise; unknown fields pass through verbatim (forward-compat).
    Userinfo-bearing URLs are dropped loudly anywhere in the three blocks:
    credentials-adjacent material is never recorded.
    """
    where = f" {path}" if path is not None else ""
    if not isinstance(data, dict):
        _emit_warning(
            on_warning,
            f"ignoring build-provenance{where}: top-level JSON is not an object",
        )
        return {}
    out: dict[str, Any] = {}
    for block in ("provider", "crypto_backend"):
        raw = data.get(block)
        if raw is None:
            continue
        if not isinstance(raw, dict):
            _emit_warning(
                on_warning,
                f"ignoring build-provenance{where}: {block!r} is not an object; dropping the block",
            )
            continue
        str_fields = _PROVIDER_STR_FIELDS if block == "provider" else _CRYPTO_STR_FIELDS
        cleaned: dict[str, Any] = {}
        for key, value in raw.items():
            if key in str_fields:
                if not isinstance(value, str):
                    _emit_warning(
                        on_warning,
                        f"ignoring build-provenance{where}: {block}.{key} "
                        f"is not a string; dropping the field",
                    )
                    continue
                cleaned[key] = value
            elif block == "provider" and key == "matches_manifest_pin":
                if not isinstance(value, bool):
                    _emit_warning(
                        on_warning,
                        f"ignoring build-provenance{where}: {block}.{key} "
                        "is not a boolean; dropping the field",
                    )
                    continue
                cleaned[key] = value
            else:
                cleaned[key] = value
        out[block] = cleaned
    extra = data.get("extra")
    if extra is not None:
        if not isinstance(extra, dict):
            _emit_warning(
                on_warning,
                f"ignoring build-provenance{where}: 'extra' is not an object; dropping the block",
            )
        else:
            out["extra"] = extra
    for block in ("provider", "crypto_backend", "extra"):
        if block in out:
            _scrub_userinfo_urls(out[block], path=block, where=where, on_warning=on_warning)
    return out


def read_build_provenance(
    path: Path, *, explicit: bool = False, on_warning: WarningCallback | None = None
) -> dict[str, Any]:
    """Load and validate the build-baked provenance JSON, or {} when unusable.

    A missing file at the DEFAULT path is the normal direct-run case (silent);
    anything else unusable (absent explicit path, unreadable bytes, invalid
    JSON, non-object) warns loudly instead of today's silent ``{}``.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        if explicit:
            _emit_warning(
                on_warning,
                f"operator build-provenance file not found: {path}; "
                "report will show build info absent",
            )
        return {}
    except (OSError, ValueError) as exc:
        _emit_warning(
            on_warning,
            f"ignoring build-provenance file {path} "
            f"({exc.__class__.__name__}); report will show build info absent",
        )
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        _emit_warning(
            on_warning,
            f"ignoring build-provenance file {path} (invalid JSON); "
            "report will show build info absent",
        )
        return {}
    if not isinstance(data, dict):
        _emit_warning(
            on_warning,
            f"ignoring build-provenance file {path} (top-level JSON is not an "
            "object); report will show build info absent",
        )
        return {}
    return validate_build_provenance(data, path=path, on_warning=on_warning)


def _fetched_receipt(entry: Any) -> dict[str, str] | None:
    """A versions.json entry as a receipt, or None unless the required keys qualify.

    The extraction selection rides when recorded (EX4): absent on
    pre-key receipts (unknown, merges) but never invented. An empty
    string is a KNOWN value (no selection declared), not unknown.
    """
    if not isinstance(entry, Mapping):
        return None
    values: dict[str, str] = {}
    for key in _FETCHED_REQUIRED_KEYS:
        value = entry.get(key)
        if not isinstance(value, str) or not value.strip():
            return None
        values[key] = value
    selection = entry.get("include_sha256")
    if isinstance(selection, str):
        values["include_sha256"] = selection
    return values


def test_data_provenance(
    manifest: Mapping[str, Any],
    data_dir: Path,
    *,
    fetched_versions: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """One record per data package in the manifest: repo/commit/hash + presence in data_dir.

    Non-package top-level scalars (observed_at, policy strings) are skipped: a data entry
    is a table carrying ``commit`` or ``archive_sha256``. ``present`` is a heuristic - the
    data dir has a folder of that name with something in it. When ``fetched_versions`` (the
    active versions.json) carries a complete receipt for a package, it rides as
    ``fetched`` so a pin that disagrees with its receipt reads as a stale cache.
    ``include_sha256`` is the EXPECTED extraction selection from the manifest
    ("" when no selection is declared); the receipt's recorded value rides
    inside ``fetched`` when present (EX4).
    """
    out: list[dict[str, Any]] = []
    for name, entry in manifest.items():
        if not isinstance(entry, dict):
            continue
        if "archive_sha256" not in entry and "commit" not in entry:
            continue
        record: dict[str, Any] = {
            "name": name,
            "repo": entry.get("repo"),
            "commit": entry.get("commit"),
            "archive_sha256": entry.get("archive_sha256"),
            "include_sha256": include_selection_hash(entry),
            "present": has_files(data_dir / name),
        }
        if fetched_versions is not None:
            receipt = _fetched_receipt(fetched_versions.get(name))
            if receipt is not None:
                record["fetched"] = receipt
            else:
                # An incomplete receipt can still say which commit was fetched.
                got = fetched_versions.get(name)
                commit = got.get("commit") if isinstance(got, Mapping) else None
                if isinstance(commit, str) and commit.strip():
                    record["fetched_commit"] = commit
        out.append(record)
    return out


def data_commit(entry: Mapping[str, Any]) -> str | None:
    """The fetched commit a test_data record names, else None."""
    fetched = entry.get("fetched")
    commit = fetched.get("commit") if isinstance(fetched, Mapping) else None
    commit = commit or entry.get("fetched_commit")
    return commit if isinstance(commit, str) and commit.strip() else None


def _present_data(provenance: Mapping[str, Any] | None) -> list[Mapping[str, Any]] | None:
    """The data sets that were there, or None when the block does not list data."""
    entries = provenance.get("test_data") if provenance is not None else None
    if not isinstance(entries, list):
        return None
    return [
        entry
        for entry in entries
        if isinstance(entry, Mapping) and entry.get("name") and entry.get("present") is not False
    ]


def note_data_used(
    used: Mapping[str, Sequence[str | None]] | None,
    provenance: Mapping[str, Any] | None,
    *,
    earlier_results: bool,
) -> dict[str, list[str | None]] | None:
    """Add the data of an invocation that runs tests to the commits a run has used.

    ``None`` as a commit means "not recorded". ``None`` as the whole record means
    that nothing is known, as in a state file from an earlier release.
    """
    present = _present_data(provenance)
    if present is None or provenance is None:
        return None
    noted = {name: list(commits) for name, commits in (used or {}).items()}
    there = {entry["name"] for entry in present}
    for entry in provenance["test_data"]:
        # An empty list says that the invocation ran without this set.
        if entry.get("name") and entry["name"] not in there:
            commits = noted.setdefault(entry["name"], [])
            if used is None and earlier_results:
                commits.append(None)  # an earlier release did not record it
    for entry in present:
        commits = noted.setdefault(entry["name"], [])
        if used is None and earlier_results and None not in commits:
            commits.append(None)
        if (commit := data_commit(entry)) not in commits:
            commits.append(commit)
    return noted


def mixed_data_sets(used: Mapping[str, Sequence[str | None]] | None) -> list[str]:
    """The data sets that a run used at more than one commit."""
    return [name for name, commits in (used or {}).items() if len({*commits} - {None}) > 1]


def with_data_used(
    provenance: dict[str, Any] | None, used: Mapping[str, Sequence[str | None]] | None
) -> dict[str, Any] | None:
    """Make ``test_data`` name the data the results came from, not the data there now."""
    if provenance is None or _present_data(provenance) is None:
        return provenance
    out = copy.deepcopy(provenance)
    for entry in out["test_data"]:
        name = entry.get("name")
        if used is None:
            if entry.get("present") is False:
                continue
            commits: list[str | None] = [None]
        elif name in used:
            commits = list(used[name])
        else:
            continue  # nothing ran
        if commits == [data_commit(entry)] or (not commits and entry.get("present") is False):
            continue
        # The receipt on disk now does not describe all the results.
        entry.pop("fetched", None)
        entry.pop("fetched_commit", None)
        entry["present"] = True
        if len(commits) == 1 and commits[0] is not None:
            entry["fetched_commit"] = commits[0]
        else:
            entry["used_commits"] = commits
    return out


def utc_now_z() -> str:
    """Current UTC time as RFC 3339 ``Z``, whole seconds."""
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class RunClock:
    """Carry block for one invocation's run timing (finalized by finalize_run_block)."""

    started_at: str
    mono_start: float
    mode: str
    isolation: str
    selection: dict[str, Any]
    prior_started_at: str | None = None
    prior_segments: tuple[dict[str, Any], ...] = ()


def finalize_run_block(clock: RunClock, *, finished_at: str, mono_end: float) -> dict[str, Any]:
    """Build the top-level ``run`` block: volatile facts, never merge-gated.

    ``started_at`` is the FIRST invocation's start on a resume chain;
    ``wall_seconds`` sums every segment's monotonic wall; ``segments`` appears
    only once a resume has happened (more than one invocation). ``mode``
    covers this invocation only.
    """
    if clock.mode not in _RUN_MODES:
        raise ValueError(f"unknown run mode {clock.mode!r}: expected 'fresh' or 'resume'")
    if not isinstance(clock.started_at, str) or not clock.started_at:
        raise ValueError("run started_at must be a non-empty timestamp string")
    if not isinstance(finished_at, str) or not finished_at:
        raise ValueError("run finished_at must be a non-empty timestamp string")
    if mono_end < clock.mono_start:
        raise ValueError("run mono_end precedes mono_start")
    this_wall = round(mono_end - clock.mono_start, 3)
    segments = [dict(segment) for segment in clock.prior_segments] + [
        {"started_at": clock.started_at, "finished_at": finished_at, "wall_seconds": this_wall}
    ]
    wall_total = round(sum(float(segment["wall_seconds"]) for segment in segments), 3)
    out: dict[str, Any] = {
        "started_at": clock.prior_started_at or clock.started_at,
        "finished_at": finished_at,
        "wall_seconds": wall_total,
        "mode": clock.mode,
    }
    if clock.isolation:
        out["isolation"] = clock.isolation
    if clock.selection:
        out["selection"] = dict(clock.selection)
    if len(segments) > 1:
        out["segments"] = segments
    return out


@dataclass(frozen=True)
class CorpusReceiptV1:
    """IN3b corpus identity receipt bound into shard plans (CI3).

    ``state`` is ``present`` (digest computed over the resolved corpus),
    ``absent`` (no corpus directory), or ``error`` (unreadable, broken
    symlink, empty directory, or non-regular content; ``detail`` says
    why). Planned admission requires ``present``: an absent/error receipt
    is an admission failure, never a default-digest pass. The digest
    recipe is root-independent: sorted posix relpaths, one
    ``relpath NUL size NUL sha256(content) LF`` line per file. Symlinked
    directories are followed (collection follows them too) and
    symlinked files are bound by target content, so no
    collection-consumed byte is silently unbound. The planner binds the
    computed digest and refuses pin mismatches at admission (CI3); bound
    execution (CI4) re-verifies the receipt digest against the plan.
    """

    schema: int
    state: str
    sha256: str | None
    file_count: int
    detail: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "state": self.state,
            "sha256": self.sha256,
            "file_count": self.file_count,
            "detail": self.detail,
        }


def corpus_receipt_v1(
    data_dir: Path,
    *,
    file_facts: dict[str, tuple[int, str]] | None = None,
    snapshot_member: Callable[[str], bool] | None = None,
) -> CorpusReceiptV1:
    """Compute the same exact v1 digest, optionally retaining successful file facts.

    Snapshot transfer has a stricter input domain than legacy file identity:
    ordinary, private files and no links or empty directories. The callback
    defines its closed membership without introducing any cost or pin model.
    """
    if file_facts is not None:
        file_facts.clear()
    gathered: dict[str, tuple[int, str]] = {}
    if snapshot_member is not None and (data_dir.is_symlink() or data_dir.is_junction()):
        return CorpusReceiptV1(
            schema=1, state="error", sha256=None, file_count=0, detail="linked snapshot root"
        )
    if not data_dir.is_dir():
        return CorpusReceiptV1(schema=1, state="absent", sha256=None, file_count=0, detail=None)
    hasher = hashlib.sha256()
    count = 0
    entries: list[tuple[str, Path]] = []

    def walk(directory: Path) -> str | None:
        # Error detail or None. Follows symlinked directories like
        # collection does; symlinked files bind by target content.
        try:
            children = sorted(directory.iterdir(), key=lambda p: p.name)
            if snapshot_member is not None and not children:
                return "empty snapshot directory"
        except OSError as exc:
            return str(exc)
        for child in children:
            if snapshot_member is not None and (child.is_symlink() or child.is_junction()):
                return "linked snapshot member"
            if child.is_dir():
                detail = walk(child)
                if detail is not None:
                    return detail
            elif child.is_file():
                rel = child.relative_to(data_dir).as_posix()
                if snapshot_member is not None:
                    try:
                        if child.stat().st_nlink != 1 or not snapshot_member(rel):
                            return "unselected or shared snapshot member"
                    except OSError as exc:
                        return str(exc)
                entries.append((rel, child))
            else:
                return f"non-regular corpus entry: {child}"
        return None

    try:
        detail = walk(data_dir)
    except RecursionError:
        detail = "corpus symlink cycle"
    if detail is not None:
        return CorpusReceiptV1(
            schema=1, state="error", sha256=None, file_count=count, detail=detail
        )

    # Consumer evidence, not mere non-emptiness: a fetched corpus carries
    # a top-level versions.json with at least one complete receipt plus
    # at least one other regular file. A placeholder JSON, a stray
    # .gitignore/disabled-tests.txt, or a nested versions.json alone
    # does not qualify. (Receipt completeness is shape evidence; the
    # digest binds every byte regardless.)
    top_versions = data_dir / "versions.json"
    receipt_packages: set[str] = set()
    parsed = None
    try:
        with top_versions.open("rb") as handle:
            raw_versions = handle.read(2 * 1024 * 1024 + 1)
        if len(raw_versions) <= 2 * 1024 * 1024:
            parsed = json.loads(raw_versions.decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        parsed = None
    if isinstance(parsed, dict):
        receipt_packages = {
            str(name) for name, entry in parsed.items() if _fetched_receipt(entry) is not None
        }

    # Payload must sit under a receipt-named package directory: a stale
    # receipt beside versions.json.lock alone carries no consumable vectors.
    def _is_vector_payload(relpath: str) -> bool:
        name = relpath.rsplit("/", 1)[-1]
        stem, dot, suffix = name.rpartition(".")
        return bool(dot and stem.strip(".")) and suffix.lower() in {"json", "zip"}

    has_payload = any(
        "/" in relpath
        and relpath.split("/", 1)[0] in receipt_packages
        and _is_vector_payload(relpath)
        for relpath, _ in entries
    )
    has_receipt = bool(receipt_packages)
    if not (has_receipt and has_payload):
        return CorpusReceiptV1(
            schema=1,
            state="error",
            sha256=None,
            file_count=0,
            detail="corpus carries no complete versions.json receipt with payload files",
        )
    try:
        for relpath, path in sorted(entries):
            file_hasher = hashlib.sha256()
            size = 0
            with path.open("rb") as handle:
                while chunk := handle.read(1024 * 1024):
                    file_hasher.update(chunk)
                    size += len(chunk)
            sha = file_hasher.hexdigest()
            if file_facts is not None:
                gathered[relpath] = (size, sha)
            line = f"{relpath}\x00{size}\x00{sha}\n"
            hasher.update(line.encode("utf-8"))
            count += 1
    except OSError as exc:
        return CorpusReceiptV1(
            schema=1, state="error", sha256=None, file_count=count, detail=str(exc)
        )
    if file_facts is not None:
        file_facts.update(gathered)
    return CorpusReceiptV1(
        schema=1, state="present", sha256=hasher.hexdigest(), file_count=count, detail=None
    )


def unknown_contract(payload: Mapping[str, Any]) -> str | None:
    """Say which results contract ``payload`` follows if it is not known here, else None.

    A file without ``contract_version`` is from before the stamp and is read as it always was.
    Any other value or type than the known one cannot be interpreted.
    """
    version = payload.get("contract_version", RESULTS_CONTRACT_VERSION)
    if version == RESULTS_CONTRACT_VERSION:
        return None
    return (
        f"contract_version {version!r} is not known; this pkcs11-check reads "
        f"{RESULTS_CONTRACT_VERSION!r} and files without one"
    )


def check_contract_versions(payloads: Sequence[Mapping[str, Any]]) -> str | None:
    """Agree on one contract across payloads: version, or None when all-legacy.

    A missing stamp counts as legacy. A stamp that is not known here refuses the merge, also if
    all payloads have it, and so does disagreement. Merger-made payloads (evidence-less
    synthetic shards and JSONL reconstructions, marked ``synthetic``) carry a
    merger-made stamp rather than a shard claim, so they do not vote: a lost
    shard warns instead of refusing its siblings' merge.
    """
    versions: set[str] = set()
    for payload in payloads:
        if payload.get("synthetic") is True:
            continue
        if (problem := unknown_contract(payload)) is not None:
            raise ValueError(f"a shard cannot be merged: {problem}")
        versions.add(payload.get("contract_version", LEGACY_CONTRACT_VERSION))
    if len(versions) > 1:
        raise ValueError(
            "shard contract_version differs across merged payloads: "
            f"{sorted(versions)}; refusing to merge mismatched result contracts"
        )
    if not versions:
        return None
    agreed = next(iter(versions))
    return None if agreed == LEGACY_CONTRACT_VERSION else agreed


#: Best-effort observation keys: absent means unobserved, never a conflict
#: on its own. Only flaky-collection keys qualify (a subprocess read that
#: can intermittently omit); stable detections keep whole-block equality.
_MERGE_OPTIONAL_KEY_PATHS: tuple[tuple[str, ...], ...] = (
    ("module", "manufacturer_id"),
    ("module", "library_description"),
    ("module", "cryptoki_version"),
    ("module", "library_version"),
    ("platform", "libc"),
)

#: Facts of the module that shards may have in another form, each with its own token: a wrong PIN
#: changes the flags of one. They never stop a merge, and the merged block has the first ones.
_MERGE_FIRST_KEY_PATHS: tuple[tuple[str, ...], ...] = (
    ("module", "slot"),
    ("module", "token"),
    ("module", "crypto_libraries"),
    ("module", "mechanism_info"),
)

_MISSING: Any = object()


def provenance_compare_key(prov: Mapping[str, Any]) -> dict[str, Any]:
    """Provenance with ``fetched_at`` stripped: the merge-equality shape.

    Best-effort observation keys (module-reported strings + ``platform.libc``)
    are stripped too: their absence means "unobserved", not "different", so
    they compare under the unknown-rule (``check_optional_key_agreement``),
    not whole-block equality. ``module.file`` stays compared: it is identity.
    The extraction selection identities (expected + recorded
    ``include_sha256``) are stripped as well: a pre-key receipt is
    unknown, not different, so they compare under their own
    unknown-rule (``check_test_data_include_agreement``) instead (EX4).
    """
    normalized = copy.deepcopy(dict(prov))
    normalized.pop("written_by", None)  # says nothing about the results
    framework = normalized.get("framework")
    if isinstance(framework, dict) and isinstance(framework.get("used_versions"), list):
        framework["used_versions"].sort(key=lambda each: json.dumps(each, sort_keys=True))
    test_data = normalized.get("test_data")
    if isinstance(test_data, list):
        for entry in test_data:
            if isinstance(entry, dict):
                entry.pop("include_sha256", None)
                fetched = entry.get("fetched")
                if isinstance(fetched, dict):
                    fetched.pop("fetched_at", None)
                    fetched.pop("include_sha256", None)
    for path in _MERGE_OPTIONAL_KEY_PATHS + _MERGE_FIRST_KEY_PATHS:
        node: Any = normalized
        for key in path[:-1]:
            if not isinstance(node, dict):
                break
            node = node.get(key)
        if isinstance(node, dict):
            node.pop(path[-1], None)
    return normalized


def _dig_optional(prov: Mapping[str, Any], path: tuple[str, ...]) -> Any:
    """Value at ``path`` in one provenance block, or _MISSING when absent."""
    node: Any = prov
    for key in path:
        if not isinstance(node, dict) or key not in node:
            return _MISSING
        node = node[key]
    return node


def check_optional_key_agreement(known: list[dict[str, Any]]) -> None:
    """Refuse merges where two shards report different optional values (CX7b).

    Call after the compare-key equality passed: absence is unknown (merges),
    but two present values that differ are a genuine input conflict and
    refuse loud.
    """
    for path in _MERGE_OPTIONAL_KEY_PATHS:
        seen: set[str] = set()
        for prov in known:
            value = _dig_optional(prov, path)
            if value is not _MISSING:
                seen.add(json.dumps(value, sort_keys=True, ensure_ascii=False))
        if len(seen) > 1:
            dotted = ".".join(path)
            raise ValueError(
                f"shard provenance differs on optional key {dotted} "
                "(both shards report different values); refusing to merge"
            )


def merge_optional_keys(merged: dict[str, Any], known: list[dict[str, Any]]) -> None:
    """Claim agreed optional keys onto the merged block (in place).

    Call only after the compare-key equality + agreement checks passed, so
    every present value agrees: the merged block carries the known value
    from whichever side observed it.
    """
    for path in _MERGE_OPTIONAL_KEY_PATHS + _MERGE_FIRST_KEY_PATHS:
        value = _MISSING
        for prov in known:
            candidate = _dig_optional(prov, path)
            if candidate is not _MISSING:
                value = candidate
                break
        if value is _MISSING:
            continue
        node = merged
        for key in path[:-1]:
            child = node.get(key)
            if not isinstance(child, dict):
                child = {}
                node[key] = child
            node = child
        node.setdefault(path[-1], copy.deepcopy(value))


def _test_data_item(prov: Mapping[str, Any], index: int) -> dict[str, Any] | None:
    """The index-th test_data record of one provenance block, else None."""
    side = prov.get("test_data")
    item: Any = side[index] if isinstance(side, list) and index < len(side) else None
    return item if isinstance(item, dict) else None


def check_test_data_include_agreement(known: list[dict[str, Any]]) -> None:
    """Refuse merges where two shards report different KNOWN selection identities (EX4).

    Call after the compare-key equality passed, so every side's
    test_data list has the same length and order (the same precondition
    as ``drop_non_unanimous_fetched_at``); anything else fails loud
    there. The unknown rule (as with the module keys): a side that
    does not record the selection (pre-key receipt, or an older shape
    without the expected key) merges with one that does -- but two
    KNOWN values that differ (same archive, different extraction
    selections = genuinely different test inputs) refuse loud. Both
    the expected (manifest) and recorded (receipt) identities are
    checked; "" is a known value (no selection), never unknown.
    """
    first = known[0].get("test_data") if known else None
    if not isinstance(first, list):
        return
    for index in range(len(first)):
        expected: set[str] = set()
        recorded: set[str] = set()
        for prov in known:
            item = _test_data_item(prov, index)
            if item is None:
                continue
            want = item.get("include_sha256")
            if isinstance(want, str):
                expected.add(want)
            fetched = item.get("fetched")
            have = fetched.get("include_sha256") if isinstance(fetched, dict) else None
            if isinstance(have, str):
                recorded.add(have)
        if len(expected) <= 1 and len(recorded) <= 1:
            continue
        item0 = _test_data_item(known[0], index)
        name = item0.get("name") if item0 is not None else None
        label = f"test data {name!r}" if isinstance(name, str) else f"test_data[{index}]"
        if len(expected) > 1:
            raise ValueError(
                f"shard provenance differs on expected extraction selection for {label} "
                "(shards ran different manifests); refusing to merge"
            )
        raise ValueError(
            f"shard provenance differs on recorded extraction selection for {label} "
            "(same archive, different fetched selections); refusing to merge"
        )


def merge_test_data_include(merged: dict[str, Any], known: list[dict[str, Any]]) -> None:
    """Claim agreed selection identities onto the merged block (in place).

    Call only after the compare-key equality + agreement checks passed,
    so every known value agrees: the merged block carries the known
    expected/recorded identity from whichever side observed it (EX4,
    same unknown-rule as ``merge_optional_keys``).
    """
    test_data = merged.get("test_data")
    if not isinstance(test_data, list):
        return
    for index, entry in enumerate(test_data):
        if not isinstance(entry, dict):
            continue
        want: Any = _MISSING
        have: Any = _MISSING
        for prov in known:
            item = _test_data_item(prov, index)
            if item is None:
                continue
            if want is _MISSING and isinstance(item.get("include_sha256"), str):
                want = item["include_sha256"]
            fetched = item.get("fetched")
            if (
                have is _MISSING
                and isinstance(fetched, dict)
                and isinstance(fetched.get("include_sha256"), str)
            ):
                have = fetched["include_sha256"]
        if want is not _MISSING:
            entry.setdefault("include_sha256", want)
        if have is not _MISSING and isinstance(entry.get("fetched"), dict):
            entry["fetched"].setdefault("include_sha256", have)


def drop_non_unanimous_writer(merged: dict[str, Any], known: list[dict[str, Any]]) -> None:
    """Drop the version that wrote the shards again if it was not the same for all (in place)."""
    if any(prov.get("written_by") != merged.get("written_by") for prov in known):
        merged.pop("written_by", None)


def drop_non_unanimous_fetched_at(merged: dict[str, Any], known: list[dict[str, Any]]) -> None:
    """Drop merged ``fetched_at`` claims without unanimous support (in place).

    Call only after the compare-key equality passed, so every side's
    test_data list has the same length and order; anything else fails loud.
    """
    test_data = merged.get("test_data")
    if not isinstance(test_data, list):
        return
    for index, entry in enumerate(test_data):
        if not isinstance(entry, dict):
            continue
        fetched = entry.get("fetched")
        if not isinstance(fetched, dict):
            continue
        stamps: set[str] = set()
        for prov in known:
            side = prov.get("test_data")
            item: Any = side[index] if isinstance(side, list) and index < len(side) else None
            stamp = None
            if isinstance(item, dict) and isinstance(item.get("fetched"), dict):
                stamp = item["fetched"].get("fetched_at")
            stamps.add(repr(stamp))
        if len(stamps) != 1 or "None" in stamps:
            fetched.pop("fetched_at", None)


def shard_difference(blocks: Mapping[str, Mapping[str, Any]]) -> str | None:
    """What differs between the ``provenance`` blocks of the named shards, or None."""
    keys = {name: provenance_compare_key(block) for name, block in blocks.items()}
    fields = sorted({field for key in keys.values() for field in key})
    values = list(keys.values())
    differing = [
        field for field in fields if any(each.get(field) != values[0].get(field) for each in values)
    ]
    if not differing and all(each == values[0] for each in values):
        return None
    text = f"shard provenance differs in {', '.join(differing)}"
    if "framework" not in differing:
        return text
    used = {name: versions_used(block.get("framework")) for name, block in blocks.items()}
    named = {
        name: ", ".join(str(each["version"]) if each else "not recorded" for each in versions)
        or "not recorded"
        for name, versions in used.items()
    }
    if len(set(named.values())) == 1:  # the same version, found in another way
        sources = {
            name: ", ".join(str(each.get("source")) for each in versions if each)
            for name, versions in used.items()
        }
        named = {name: f"{version} (from {sources[name]})" for name, version in named.items()}
    text += ". pkcs11-check versions that ran the tests: "
    text += "; ".join(f"{name}: {versions}" for name, versions in named.items())
    if any(len(versions) > 1 or None in versions for versions in used.values()):
        text += (
            ". A shard that was resumed with another version keeps both. "
            "Run it again without --resume, with the version of the other shards"
        )
    else:
        text += ". Run all shards with one version"
    return text


def direct_shard_blocks(
    payloads: Sequence[Mapping[str, Any]], key: str
) -> Iterator[tuple[int, dict[str, Any]]]:
    """Keep the owner position when selecting sparse direct metadata."""
    for i, payload in enumerate(payloads):
        block = payload.get(key)
        if isinstance(block, dict):
            yield i, block


def collect_shard_runs(payloads: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Per-shard dict-valued ``run`` blocks, verbatim, in merge order."""
    return [run for _, run in direct_shard_blocks(payloads, "run")]


def _mechanism_facts(info: Mapping[str, Mapping[str, Any]]) -> dict[str, dict[str, int]]:
    """Key sizes and flags of each mechanism. A refused answer is an empty entry."""
    names = ("min_key_size", "max_key_size", "flags")
    return {
        mechanism if mechanism.startswith(("0x", "CKM_")) else f"CKM_{mechanism}": {
            name: row[name] for name in names if type(row.get(name)) is int
        }
        for mechanism, row in sorted(info.items())
    }


def assemble(
    *,
    env: Mapping[str, str],
    repo_root: Path | None,
    run_git: GitRunner = _run_git,
    build_file: Path,
    data_manifest: Mapping[str, Any],
    data_dir: Path,
    environment: dict[str, Any] | None,
    module_path: str | Path | None = None,
    build_file_explicit: bool = False,
    on_warning: WarningCallback | None = None,
    fetched_versions: Mapping[str, Any] | None = None,
    module_reported: Mapping[str, Any] | None = None,
    module_identity: dict[str, Any] | None = None,
    mechanism_info: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble the full provenance dict from all sources; omit any absent source.

    ``module_identity`` is a hoisted ``module_file_identity`` result: when the
    caller already hashed the file (e.g. for a usability gate), passing it
    skips the second read. ``None`` with a ``module_path`` hashes as before.
    ``mechanism_info`` is what the check before the run read with C_GetMechanismInfo.
    """
    prov: dict[str, Any] = {
        "framework": framework_version(env=env, repo_root=repo_root, run_git=run_git)
    }
    try:
        platform_block = collect_platform()
    except Exception as exc:  # noqa: BLE001  # one bad block must not nuke the rest
        _emit_warning(
            on_warning,
            f"platform provenance unavailable ({exc.__class__.__name__}); omitting",
        )
        platform_block = {}
    if platform_block:
        prov["platform"] = platform_block
    if module_identity is None and module_path:
        module_identity = module_file_identity(module_path)
    reported: dict[str, str] = {}
    more: dict[str, Any] = {}
    if module_reported is not None:
        try:
            reported = module_reported_info(module_reported)
        except ValueError as exc:
            _emit_warning(
                on_warning,
                f"module-reported info unusable ({exc}); omitting module-reported keys",
            )
        else:
            try:
                more = module_facts.decoded(module_reported)
            except ValueError as exc:
                _emit_warning(on_warning, f"slot and token facts unusable ({exc}); omitting them")
    if mechanism_info:
        more["mechanism_info"] = _mechanism_facts(mechanism_info)
    if module_identity is not None or reported or more:
        module_block: dict[str, Any] = {}
        if module_identity is not None:
            module_block["file"] = module_identity
        module_block.update(reported)
        module_block.update(more)
        prov["module"] = module_block
    build = read_build_provenance(build_file, explicit=build_file_explicit, on_warning=on_warning)
    if isinstance(build.get("provider"), dict):
        prov["provider"] = build["provider"]
    if isinstance(build.get("crypto_backend"), dict):
        prov["crypto_backend"] = build["crypto_backend"]
    live_fetched = read_fetched_versions(data_dir) if fetched_versions is None else fetched_versions
    test_data = test_data_provenance(data_manifest, data_dir, fetched_versions=live_fetched)
    if test_data:
        prov["test_data"] = test_data
    if environment:
        prov["environment"] = environment
    if isinstance(build.get("extra"), dict) and build["extra"]:
        prov["extra"] = build["extra"]
    return prov


def recompute_manifest_pin(results: dict[str, Any], manifest: Mapping[str, Any]) -> bool:
    """Recompute ``provenance.provider.matches_manifest_pin`` from the baked ``commit`` +
    ``manifest_key`` against the live manifest. Mutates ``results`` in place; returns
    True if it set the field.

    The build-baked boolean is a Docker layer-cache snapshot: a release image that was
    not rebuilt keeps whatever it computed when last built, so it can disagree with the
    current manifest (2026-06-29 finding F2). The baked ``commit`` is always the real
    built commit, so re-deriving the boolean at pool/collection time makes the field
    reflect the live manifest - false-positives from stale cache self-correct, and a
    genuine drift (built commit != manifest pin) is reported honestly.
    """
    provider = (results.get("provenance") or {}).get("provider")
    if not isinstance(provider, dict):
        return False
    commit = provider.get("commit")
    key = provider.get("manifest_key")
    if not commit or not key:
        return False
    pin = (manifest.get("sources") or {}).get(key, {}).get("commit")
    if pin is None:
        return False
    provider["matches_manifest_pin"] = pin == commit
    return True
