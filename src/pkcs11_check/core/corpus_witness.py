"""Planner evidence for selected files whose data loaders can return empty rows.

A corpus digest identifies a snapshot, not membership in each data family.
Check the declared inputs a selected source consumes, independent of which
directory the operator supplied as the test root. This is a conservative
adapter for known loader signatures, not a Python evaluator or proof that
every upstream test vector was admitted.
"""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AcvpDependencies:
    pairs: tuple[str, ...]
    projections: tuple[str, ...]
    unresolved: tuple[str, ...]


def _call_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return ""


def _literal(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _assignment(
    scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef, name: str
) -> list[ast.expr]:
    values = []
    for stmt in scope.body:
        if isinstance(stmt, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == name for t in stmt.targets):
                values.append(stmt.value)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            if stmt.target.id == name and stmt.value is not None:
                values.append(stmt.value)
    return values


def _loop_algorithms(call: ast.Call, key: str, parents: dict[ast.AST, ast.AST]) -> set[str] | None:
    """Resolve the shipped map keys and ECDSA list alternatives, not arbitrary calls."""
    node: ast.AST = call
    iterable: ast.expr | None = None
    while node in parents:
        node = parents[node]
        if isinstance(node, ast.For) and iterable is None:
            target = node.target
            source = node.iter
            if (
                isinstance(target, ast.Tuple)
                and target.elts
                and isinstance(source, ast.Call)
                and isinstance(source.func, ast.Attribute)
                and source.func.attr == "items"
            ):
                target = target.elts[0]
                source = source.func.value
            if isinstance(target, ast.Name) and target.id == key:
                iterable = source
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            if iterable is None:
                return None
            if not isinstance(iterable, ast.Name):
                break
            values = _assignment(node, iterable.id)
            if len(values) > 1:
                return None
            if values:
                iterable = values[0]
                break
    if iterable is None:
        return None
    alternatives = (
        [iterable.body, iterable.orelse] if isinstance(iterable, ast.IfExp) else [iterable]
    )
    names: set[str] = set()
    for expr in alternatives:
        elements: Collection[ast.expr | None]
        if isinstance(expr, ast.Dict):
            elements = expr.keys
        elif isinstance(expr, (ast.List, ast.Tuple)):
            elements = expr.elts
        else:
            return None
        for element in elements:
            value = _literal(element)
            if not value:
                return None
            names.add(value)
    return names or None


def acvp_dependencies(text: str) -> AcvpDependencies:
    """Recognize direct, delegated, mapped and versioned ACVP pair requests.

    Unrelated strings and dictionaries, including version-like labels,
    do not name corpus inputs. An unresolvable call cannot be certified
    by a prompt belonging to some other algorithm.
    """
    pairs: set[str] = set()
    projections: set[str] = set()
    unresolved: set[str] = set()
    loaders = {
        "load_acvp_vectors",
        "_load_vectors",
        "_load_simple_vectors",
        "_load_internal_vectors",
    }
    if not any(name in text for name in loaders):
        return AcvpDependencies((), (), ())
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return AcvpDependencies((), (), ("ACVP source",))
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    aliases = {
        alias.asname: alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if alias.asname and alias.name in loaders
    }
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    for call in calls:
        name = _call_name(call)
        name = aliases.get(name, name)
        if name not in loaders:
            continue
        first = (
            call.args[0]
            if call.args
            else next(
                (kw.value for kw in call.keywords if kw.arg in {"algorithm", "vector_name"}), None
            )
        )
        literal = _literal(first)
        if literal:
            (projections if name == "_load_internal_vectors" else pairs).add(literal)
            continue
        if name == "load_acvp_vectors" and isinstance(first, ast.Name):
            mapped = _loop_algorithms(call, first.id, parents)
            if mapped:
                # The hash map lists SHA-1 even though that directory is
                # intentionally not fetched. A direct literal still requires it.
                pairs.update(mapped - {"SHA-1-1.0"})
                continue
        if (
            isinstance(first, ast.JoinedStr)
            and len(first.values) == 2
            and _literal(first.values[0]) == "ACVP-AES-XTS-"
            and isinstance(first.values[1], ast.FormattedValue)
        ):
            versions = [
                _literal(c.args[0]) if c.args else None
                for c in calls
                if _call_name(c) == "_load_xts_vectors"
            ]
            if versions and all(versions):
                pairs.update(f"ACVP-AES-XTS-{v}" for v in versions)
                continue
        unresolved.add(name)
    return AcvpDependencies(
        tuple(sorted(pairs)), tuple(sorted(projections)), tuple(sorted(unresolved))
    )


_MAX_WITNESS_BYTES = 128 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class _Witness:
    """Only the loader predicates needed below, never the parsed vector data."""

    nonempty_list: bool = False
    limbo_cases: bool = False
    grouped_tests: bool = False
    functions: frozenset[str] = frozenset()


def _witness_text(path: Path) -> str:
    # Preserve the inclusive size limit and check one byte beyond it. Do
    # not ask a buffered reader for 128 MiB at once for every tiny input.
    raw = bytearray()
    with path.open("rb") as stream:
        while chunk := stream.read(min(65536, _MAX_WITNESS_BYTES + 1 - len(raw))):
            raw.extend(chunk)
            if len(raw) > _MAX_WITNESS_BYTES:
                raise ValueError("oversize corpus witness")
    return raw.decode("utf-8")


def _read_witness(path: Path) -> _Witness:
    try:
        parsed = json.loads(_witness_text(path))
    except (OSError, ValueError, RecursionError, MemoryError):
        return _Witness()
    if not isinstance(parsed, dict):
        return _Witness(nonempty_list=isinstance(parsed, list) and bool(parsed))

    cases = parsed.get("testcases")
    groups = parsed.get("testGroups")
    grouped = False
    functions: set[str] = set()
    if isinstance(groups, list):
        for group in groups:
            if not isinstance(group, dict):
                continue
            tests = group.get("tests")
            if not isinstance(tests, list) or not tests:
                continue
            grouped = True
            # The two ML-KEM consumers share a file but not a predicate.
            function = group.get("function")
            if isinstance(function, str) and function in ("encapsulation", "decapsulation"):
                functions.add(function)
    return _Witness(
        limbo_cases=isinstance(cases, list) and bool(cases),
        grouped_tests=grouped,
        functions=frozenset(functions),
    )


def missing_corpus_witnesses(
    *, root: Path, data_dir: Path, selected_files: Collection[str]
) -> tuple[str, ...]:
    """Return all named missing or unusable inputs, in stable order."""
    witnesses: dict[Path, _Witness] = {}

    def _witness(path: Path) -> _Witness:
        if path not in witnesses:
            witnesses[path] = _read_witness(path)
        return witnesses[path]

    def _projection_nonempty(path: Path, *, function: str | None = None) -> bool:
        facts = _witness(path)
        return facts.grouped_tests if function is None else function in facts.functions

    def _dir_has_pairs(directory: Path) -> bool:
        # load_acvp_vectors pairs prompt*.json with
        # expectedResults*.json by suffix at the directory top;
        # registration.json alone pairs nothing.
        if not directory.is_dir():
            return False
        prompt_files = sorted(directory.glob("prompt*.json"))
        prompts = {f.name.removeprefix("prompt") for f in prompt_files}
        results = {
            f.name.removeprefix("expectedResults") for f in directory.glob("expectedResults*.json")
        }
        if not prompts or prompts != results:
            return False
        # Paired-but-empty prompt files still yield zero vectors:
        # every prompt file must carry usable testGroups.
        return all(_projection_nonempty(prompt_file) for prompt_file in prompt_files)

    acvp_root = data_dir / "acvp" / "gen-val" / "json-files"
    # Loader-name -> internalProjection.json relpath (exact consumer
    # files of the return-[] ACVP loaders).
    _internal_projection_witnesses = {
        "load_mlkem_keygen_vectors": "ML-KEM-keyGen-FIPS203/internalProjection.json",
        "load_mlkem_encap_vectors": "ML-KEM-encapDecap-FIPS203/internalProjection.json",
        "load_mlkem_decap_vectors": "ML-KEM-encapDecap-FIPS203/internalProjection.json",
        "load_mlkem_rejection_vectors": "ML-KEM-encapDecap-FIPS203-tr1/internalProjection.json",
        "load_mldsa_keygen_vectors": "ML-DSA-keyGen-FIPS204/internalProjection.json",
        "load_eddsa_keygen_vectors": "EDDSA-KeyGen-1.0/internalProjection.json",
        "load_eddsa_siggen_vectors": "EDDSA-SigGen-1.0/internalProjection.json",
    }
    _rsa_siggen_dirs = ("RSA-SigGen-FIPS186-4", "RSA-SigGen-FIPS186-5")
    _rsa_sigver_dirs = (
        "RSA-SigVer-FIPS186-2",
        "RSA-SigVer-FIPS186-4",
        "RSA-SigVer-FIPS186-5",
    )
    missing_witnesses: list[str] = []
    for file_rel in sorted(selected_files):
        try:
            text = (root / file_rel).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            missing_witnesses.append(f"selected source unreadable ({file_rel})")
            continue
        basename = file_rel.rsplit("/", 1)[-1]
        if "load_limbo_testcases" in text or "all_limbo_cases" in text:
            if not _witness(data_dir / "x509-limbo" / "limbo.json").limbo_cases:
                missing_witnesses.append(
                    f"x509-limbo/limbo.json with testcases ({file_rel} consumes limbo)"
                )
        for loader_name, relpath in _internal_projection_witnesses.items():
            if loader_name not in text:
                continue
            expected_function = {
                "load_mlkem_encap_vectors": "encapsulation",
                "load_mlkem_decap_vectors": "decapsulation",
                "load_mlkem_rejection_vectors": "decapsulation",
            }.get(loader_name)
            if not _projection_nonempty(acvp_root / relpath, function=expected_function):
                missing_witnesses.append(f"acvp {relpath} ({file_rel} via {loader_name})")
        # Loaders whose algorithm literals live in helper files the
        # planner does not scan: trigger on the loader name the
        # selected test actually calls.
        # CTS delegating loader: variants are call-site literals
        # ("1"/"2"/"3") forwarded into an f-string algorithm name
        # in a helper the planner does not scan.
        if re.search(r"\bload_cbc_cs_vectors\b", text):
            cs_matches = re.findall(r"\bload_cbc_cs_vectors\(\s*[\"']([^\"']+)[\"']", text)
            cs_versions = set(cs_matches)
            cs_call_count = len(re.findall(r"(?<!def )\bload_cbc_cs_vectors\s*\(", text))
            if not cs_versions or len(cs_matches) < cs_call_count:
                missing_witnesses.append(
                    f"acvp CBC-CS variants unresolvable ({file_rel} calls load_cbc_cs_vectors)"
                )
            for cs_version in sorted(cs_versions):
                algorithm_name = f"ACVP-AES-CBC-CS{cs_version}-1.0"
                if not _dir_has_pairs(acvp_root / algorithm_name):
                    missing_witnesses.append(
                        f"acvp {algorithm_name} prompt/expectedResults pairs ({file_rel})"
                    )
        if "SLH-DSA-sigGen-FIPS205" in text and not _projection_nonempty(
            acvp_root / "SLH-DSA-sigGen-FIPS205" / "internalProjection.json"
        ):
            missing_witnesses.append(
                f"acvp SLH-DSA-sigGen-FIPS205/internalProjection.json "
                f"({file_rel} via SLH-DSA siggen)"
            )
        if "load_mldsa_siggen_vectors" in text and not _projection_nonempty(
            acvp_root / "ML-DSA-sigGen-FIPS204" / "internalProjection.json"
        ):
            missing_witnesses.append(
                f"acvp ML-DSA-sigGen-FIPS204/internalProjection.json ({file_rel} via ML-DSA siggen)"
            )
        if "load_mldsa_sigver_vectors" in text and not _dir_has_pairs(
            acvp_root / "ML-DSA-sigVer-FIPS204"
        ):
            missing_witnesses.append(
                f"acvp ML-DSA-sigVer-FIPS204/*.json ({file_rel} via ML-DSA sigver)"
            )
        if "load_eddsa_keyver_vectors" in text and not _dir_has_pairs(
            acvp_root / "EDDSA-KeyVer-1.0"
        ):
            missing_witnesses.append(f"acvp EDDSA-KeyVer-1.0/*.json ({file_rel} via EdDSA keyver)")
        if "load_eddsa_sigver_vectors" in text and not _dir_has_pairs(
            acvp_root / "EDDSA-SigVer-1.0"
        ):
            missing_witnesses.append(f"acvp EDDSA-SigVer-1.0/*.json ({file_rel} via EdDSA sigver)")
        if re.search(r"\bload_keygen_vectors\b", text):
            for algorithm in ("RSA-KeyGen-FIPS186-4", "RSA-KeyGen-FIPS186-5"):
                relpath = f"{algorithm}/internalProjection.json"
                if not _projection_nonempty(acvp_root / relpath):
                    missing_witnesses.append(f"acvp {relpath} ({file_rel} via RSA keygen)")
        if "load_siggen_pkcs15_vectors" in text or "load_siggen_pss_vectors" in text:
            for algorithm in _rsa_siggen_dirs:
                if not _dir_has_pairs(acvp_root / algorithm):
                    missing_witnesses.append(f"acvp {algorithm}/*.json ({file_rel} via RSA siggen)")
        if "load_sigver_pkcs15_vectors" in text or "load_sigver_pss_vectors" in text:
            for algorithm in _rsa_sigver_dirs:
                if not _dir_has_pairs(acvp_root / algorithm):
                    missing_witnesses.append(f"acvp {algorithm}/*.json ({file_rel} via RSA sigver)")
        dependencies = acvp_dependencies(text)
        for loader in dependencies.unresolved:
            missing_witnesses.append(f"acvp {loader} unresolvable ({file_rel})")
        for algorithm in dependencies.pairs:
            if not _dir_has_pairs(acvp_root / algorithm):
                missing_witnesses.append(
                    f"acvp {algorithm} prompt/expectedResults pairs ({file_rel})"
                )
        for algorithm in dependencies.projections:
            relpath = f"{algorithm}/internalProjection.json"
            if not _projection_nonempty(acvp_root / relpath):
                missing_witnesses.append(f"acvp {relpath} ({file_rel} via internal loader)")
        if basename == "test_cctv_ed25519.py":
            if not _witness(data_dir / "cctv" / "ed25519" / "ed25519vectors.json").nonempty_list:
                missing_witnesses.append(
                    f"cctv/ed25519/ed25519vectors.json ({file_rel} consumes it)"
                )
        if basename == "test_cctv_mldsa.py":
            for param in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
                witness = data_dir / "cctv" / "ML-DSA" / "benchmark" / f"{param}.json"
                if not _witness(witness).nonempty_list:
                    missing_witnesses.append(
                        f"cctv/ML-DSA/benchmark/{param}.json ({file_rel} consumes it)"
                    )
        if basename == "test_cctv_mlkem.py":
            relpaths = [
                f"{kind}/ML-KEM-{bits}.txt{suffix}"
                for kind, suffix in (
                    ("strcmp", ""),
                    ("unluckysample", ""),
                    ("intermediate", ""),
                    ("modulus", ".gz"),
                )
                for bits in (512, 768, 1024)
            ]
            for relpath in relpaths:
                witness = data_dir / "cctv" / "ML-KEM" / relpath
                if not witness.is_file() or not witness.stat().st_size:
                    missing_witnesses.append(f"cctv/ML-KEM/{relpath} ({file_rel} consumes it)")
            # A valid encapsulation key for the modulus check comes from Wycheproof.
            for bits in (512, 768, 1024):
                relpath = f"wycheproof/testvectors_v1/mlkem_{bits}_encaps_test.json"
                if not _projection_nonempty(data_dir / relpath):
                    missing_witnesses.append(f"{relpath} ({file_rel} consumes it)")
        if "WYCHEPROOF_DIR" in text:
            wp_dir = data_dir / "wycheproof" / "testvectors_v1"
            # What follows a placeholder ("mlkem_{bits}_encaps_test.json") or a star is no name.
            literals = sorted(set(re.findall(r"(?<![A-Za-z0-9_}*])[A-Za-z0-9_]+_test\.json", text)))
            if basename == "test_wycheproof_hmac.py":
                # The HMAC loader explicitly skips its sha256 entry
                # (key_type/mechanism None); demanding that file
                # would invent a dependency the loader bypasses.
                literals = [lit for lit in literals if lit != "hmac_sha256_test.json"]
            for literal in literals:
                if not _projection_nonempty(wp_dir / literal):
                    missing_witnesses.append(
                        f"wycheproof/testvectors_v1/{literal} with usable testGroups "
                        f"({file_rel} consumes it)"
                    )
            if "rsa_pss_" in text and not any(
                candidate.name.startswith("rsa_pss_")
                and candidate.name.endswith("_test.json")
                and "shake" not in candidate.name
                and _projection_nonempty(candidate)
                for candidate in wp_dir.glob("rsa_pss_*_test.json")
            ):
                missing_witnesses.append(
                    f"wycheproof/testvectors_v1/rsa_pss_*_test.json ({file_rel} globs it)"
                )
            if not literals and not any(
                candidate.name.rpartition(".")[0].strip(".") for candidate in wp_dir.glob("*.json")
            ):
                missing_witnesses.append(
                    f"wycheproof/testvectors_v1/*.json ({file_rel} consumes WYCHEPROOF_DIR)"
                )
    return tuple(sorted(set(missing_witnesses)))
