"""Pinned whole-tree readback-attribution census.

A change detector, not a structural pin file: any drift in finding counts,
statuses, or digests fails here so a reviewer looks at what moved. Per-site
regression lives in the fake-driven behavior tests.

This file also pins the scan engine's classification-member exemption: the
census digest cannot move if emission is added to an already-exempted
member, so the exempted members' non-emission is pinned directly below.
"""

from __future__ import annotations

import ast
from pathlib import Path
from textwrap import dedent

import pytest

from pkcs11_check import classification as classification_module
from tests._readback_attribution_inventory import (
    _CLASSIFICATION_NON_EMITTERS,
    _EMITTERS,
    STATUS_UNRESOLVED,
    CallerCoordinate,
    EmitterFinding,
    coordinate_census,
    registered_definition_coordinates,
    scan_source,
    scan_tree,
)
from tests._readback_census import CensusDigest, census_tree

_TESTCASES_ROOT = Path(__file__).resolve().parents[1] / "src/pkcs11_check/testcases"

# HMAC setup rejection now explicitly names C_CreateObject (non-readback).
# The auto-negotiation cleanup check adds an unresolved external expect_rv
# call with C_Finalize attribution. Both have fake-driven regression tests;
# neither change suppresses a finding or changes the direct emitter counts.
# Both versions now use the same certificate template refusal diagnostic.
# The digest gate and the C_DigestKey probe call record_admission(operation=...), a recorder
# of a non-verdict property. The scanner cannot resolve that callee, so it counts two
# unresolved sites (file_total +1 for the gate file); direct emitter counts are unchanged.
# The sole later delta is one duplicate unresolved classify site in
# TestV30CertAttributes, not one less operation or refusal check.
# SSL3 MAC: eight rejection sites now share one guard. A length guard
# covers each of the same 14 sign calls; two data comparisons now have
# typed verdicts. Net: four fewer emitters, 22 more explicit call states.
# X2RATCHET: setup is shared by four positive routes and one wrapper
# instead of 31 independent pair calls. Explicit setup and lifecycle
# attribution replaces one call into the generic CKR classifier.
# Omitted CKA_PRIVATE is token-specific. Two anonymous readback
# classifications and one generation classification are now neutral
# metadata; missing and malformed readback guards remain active.
# Generated AES flags: remove the invented default classification.
# Two checks now share the attributed readback assertion; malformed
# EXTRACTABLE has an explicit readback finding of its own.
# Count the nonempty sample oracle on test_object.py. The four callers
# of x509/test_search.py's exhausted miss now identify C_FindObjects and
# prevent stale setup attribution (unresolved -> non-readback).
# HKDF_DATA: move the existing generic oracle and four disposition sites
# into the shared data check. Both readback helpers keep their 4 + 2 safe
# states; the call identities (not their counts or classifications) change.
# Wycheproof PSS: drop two width-cache classifications and replace the
# two import dispositions with one shared, explicit C_CreateObject site.
# Separate stateful RNG: the same-slot C_GetTokenInfo return check adds
# one conservatively unresolved external helper call, with no emitter change.
# Public-only PSS fixture: explicitly assert the stored-C_Verify result.
# Grouped Encrypt retains a template refusal before later independent known answers.
# Grouped Encrypt records a genuine Init deviation and a wrong answer independently.
# Grouped Verify/MAC retain one call deviation and compare later safe answers.
# The census observes four new caller states, with no unsafe-state changes.
# ACVP ML-KEM: retain each paired secret readback and require a proven comparison.
# ML-KEM public/private key import: attribute zero handles to C_CreateObject.
# Strict classifier census after stable SHA-512/t coverage.
# ACVP HMAC: one typed refusal emitter now covers all non-retried stages.
# ACVP ML-KEM: credit a standalone comparison only after checked CKA_VALUE delivery.
# AES-GCM message reporting keeps three typed decryption prerequisites independent.
# Verify status: classify two pre-signature stages as known non-readback.
# Positive Verify verdicts explicitly keep the owning operation and mechanism.
# Verify benchmarks also require each actual verification result to match.
# The disposable Profile adds 34 retained unresolved sites (39 states); no rows are hidden.
# Proved Profile metadata adds ten mechanism-free states; none inherits an operation mechanism.
# Multipart buffer prerequisite: one shared helper adds a fail_as and an xfail_as emitter.
# Multipart buffer prerequisite: one helper adds explicit fail_as and xfail_as emitters.
# Init/discovery cases now observe their named operation: six new typed emitters
# (five fail_as, one xfail_as) each name C_GetTokenInfo or C_GetFunctionList, so
# all six are non-readback; unresolved and unsafe counts do not move.
# Init/discovery cases now observe their named operation: nine new typed emitters
# (seven fail_as, two xfail_as) name C_GetTokenInfo, C_GetFunctionList or, for the
# second-load comparison, the handle's recorded table source. Eight are
# non-readback; the second-load site's operation is computed at run time (named
# only when both handles agree), so the census conservatively keeps it unresolved.
# The re-initialize checks add three typed C_GetSlotList sites (one xfail_as, two fail_as),
# and five return-value or stale-session sites that the census leaves unresolved.
# Provider Behavior Profile: 40 additional unresolved sites (48 states) in
# dedicated tests/guarded recipes; five extra safe mechanism-free states from
# proved public-attribute delivery. The coordinate-free tree diff shows no
# new unsafe states or changed direct conformance emission counts.
# The guarded public-output derivation, exact generated agreement and ordinary
# AEAD transport add six unresolved sites and six states, without changing
# any pre-existing unsafe-state identity or direct emitter count.
# The disposable signature and MAC driver adds two unresolved expect_rv sites
# (three states) for Init and dynamically selected operation steps. Signature
# admission shifts three existing guard coordinates. Direct emitter counts and
# unsafe-state identities are preserved.
# The AEAD message driver adds five unresolved expect_rv sites (one state each)
# for cancellation, Init, Begin, data, and Final. Total findings 2590 -> 2595,
# candidates 2044 -> 2049, unresolved findings 878 -> 883, unresolved states
# 2646 -> 2651. The coordinate-free diff has no removals. Four existing sites in
# the AEAD probe move 15 lines, three in the session guard move four lines, and
# two in the SHAKE derivation probe move one line. Direct emitter counts
# and unsafe-state identities are unchanged.
# The dual-operation probe copies observations to name the ordinary cipher flag
# prerequisite and to retain the literal stage of a companion refusal. The
# scanner retains two unresolved sites and two unresolved states in one new
# candidate file. Totals move from 2595 to 2597, candidates from 2049 to 2051,
# and unresolved states from 2651 to 2653. There are no removals. The guard
# moves three existing sites four lines, and the AEAD nonce cleanup moves five
# sites three lines. Direct emitter counts and unsafe-state identities are unchanged.
# The unproved RNG flag now has one C_GenerateRandom xfail_as with four
# non-readback caller states. Two expect_rv calls now name C_GetTokenInfo
# in conftest.py and test_token_flags.py, adding two unresolved sites and
# making test_token_flags.py a candidate file. For C_GetMechanismInfo,
# _unmeasured_info replaces classify with xfail_as for the same two callers.
# Inverted key-size bounds add one unresolved fail_as. All 22 mixed unsafe
# states retain their identities in the coordinate-free diff.
# Output-written checks add one candidate file with its verdict sites, and the
# key-size case one fail_as and one xfail_as, all naming their operation
# (non-readback). Its search helper's expect_rv names C_FindObjectsFinal
# (one unresolved site). No unsafe state is added.
# A list count and an output length that contradict the query each add one
# fail_as with a named operation; no unsafe state is added.
# The check that a token URI still names the opened token adds one fail_as and one
# unresolved site (three states). Nothing is removed and no unsafe state changes.
# The buffer, copy, repeated-attribute, derive-permission and closed-session checks
# add their own findings. Findings of shared helpers only gain the new callers: no
# earlier state is lost, and the 22 unsafe states keep their identities.
# The thread tests run again and judge what their child process saw: six fail_as and two
# xfail_as in test_threading.py, which had none. They name their operation or a label,
# not a mechanism (unresolved). No unsafe state is added.
# The MAC length and operation cancel tests judge a table of mechanisms, so four sites
# that named one mechanism are now unresolved, and four sites are new: two fail_as and
# two xfail_as with a named operation. No unsafe state is added.
# The thread tests run again and judge what their child process saw: six fail_as and two
# xfail_as in test_threading.py, which had none. They name their operation or a label,
# not a mechanism (unresolved). No unsafe state is added.
# The MAC length and operation cancel tests judge a table of mechanisms, so four sites
# that named one mechanism are now unresolved, and four sites are new: two fail_as and
# two xfail_as with a named operation. No unsafe state is added.
# The secret key template tests: two fail_as with a named operation in create, two in
# the read-back, four xfail_as. No mechanism (unresolved). No unsafe state is added.
# The unwrap padding test adds record sites with a fixed operation and mechanism.
# The operations batch (AEAD without data, label search, trusted keys, KEM output
# attributes, HSS counter) adds its own sites. The 22 unsafe states keep their identities.
# The post-quantum import tests (seed, value, CCTV vectors) add their own sites. The 22
# unsafe states keep their identities.
# The medium provider gaps (derive length, nested templates, EC points, mutex callbacks,
# private objects, second concatenation key) add their own sites, no unsafe state.
# The refused curve of a loaded key, the second IV and the call after C_SignInit add three sites,
# each with its own operation. No unsafe state.
# Two calls through a function pointer go through process_log.call, so they are no sites now.
# The label after C_InitToken adds a record, and the ECDSA test in parts a second raise. No unsafe
# state.
# The unit of the ChaCha20-Poly1305 nonce, a refused counter length of AES-CTR and the other
# findings of the last repairs before 0.5.0 name their operation. No unsafe state.
# The template that a module wants for a key adds five sites with their own operation.
# Known answers and results that are compared now, the table of misused keys and the forms of an
# HKDF base key name their operation. No unsafe state is added or lost.
# A fault in a side question, a session key in a read-only session and the default dates of a key
# add three sites. No unsafe state.
# Dates, attributes of another class, trust objects, signal handlers and data in mapped memory
# name their operation. No unsafe state is added or lost.
# A probe without enough memory is skipped and no longer a deviation, and so is a token with the
# profile for certificates that has none yet: two sites less.
# An EC key of a form that the token does not announce adds its own sites. No unsafe state.
# Key pairs in the negative tests, DSA and DH pairs of known domains, announced key sizes, messages
# with a wrong parameter, and older parameters for a wrap add their own sites. No unsafe state.
# The texts for people say deviation.
# The newer functions of v3.2 in the tables of misused keys, with their handles and buffers.
# tests for the counter of a HOTP key
# tests for optional derivation parameters and broken keys in C_UnwrapKey
# merge of the new starts, dates and additional keys with the newer functions
# Curves and values that a token does not take, with one test that judges the code.
# fix(tests): a refused C_VerifyInit does not count as a refused MAC
# merge of prepare/0.5.2
# a test with a NULL pointer to no data
# fix(verdicts): right answers to giant lengths, absent templates and an unknown curve
# one reader less in the HOTP tests
# no read of the value of a sensitive key
# a key of one byte may be refused
# merge of release/notes-052
# one look at the curve of a key that names no curve
# More refused derivations, wrapped data and HMAC keys: one table instead of the code in four tests.
# The attributes of generated domain parameters: one check for three attributes instead
# of a copy for each kind of object.
# a late refusal is a fault of the start
# wrong keys of derivations, and a signature with each size of key
# trial merge of test/more-negatives
# one fixture for what a test file keeps, and the code for a refused parameter set
# the joined speed branches change the memory probes
# a refused right request is a deviation in the negative tests
# answers of earlier attempts are judged whatever ends the next one
_PINNED = CensusDigest(
    total=3643,
    candidate_total=2961,
    file_total=464,
    statuses=(
        ("explicit_mechanism_grouping", 863),
        ("explicit_mechanism_readback", 56),
        ("non_readback", 682),
        ("safe_mechanism_free_readback", 345),
        ("unresolved", 1697),
        ("unsafe_inherited_readback", 0),
    ),
    state_statuses=(
        ("explicit_mechanism_grouping", 6944),
        ("explicit_mechanism_readback", 391),
        ("non_readback", 2686),
        ("safe_mechanism_free_readback", 4254),
        ("unresolved", 5988),
        ("unsafe_inherited_readback", 25),
    ),
    mixed_unsafe_states=25,
    digest="85ce29aef7d22960f1d020c8b5bab3731a98a04266344c45dc87e5fd26b05e4d",
    candidate_digest="f1a25b01fdfe642ac77fe65d357dd4265a9f958b93cc0f975ef1ece9e970a312",
    direct_emitter_census=(
        ("assert_correct", 397),
        ("classify", 628),
        ("fail_as", 827),
        ("record_as", 589),
        ("xfail_as", 554),
    ),
)


# Whole-tree scan (~17s on Linux, 2-3x on Windows runners):
# keep the repo-default timeout, not CI's 60s fail-fast cliff.
@pytest.mark.timeout(300)
def test_readback_census_matches_pinned_digest() -> None:
    assert census_tree(_TESTCASES_ROOT) == _PINNED


_CLASSIFICATION_SOURCE = Path(__file__).resolve().parents[1] / "src/pkcs11_check/classification.py"


def _classification_exempted_member_calls(module_path: Path) -> set[str]:
    """Callee names reachable from the exempted members' runtime behavior.

    Covers direct calls, delegation through module-level helpers (transitive),
    ``__post_init__``, new methods, and ``default_factory`` targets including
    lambdas. The whole class body is a root — over-approx, fail-closed.
    """
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    assert "set_mechanism" in functions, "set_mechanism renamed or removed"
    assert "Classification" in classes, "Classification renamed or removed"
    roots: list[ast.AST] = [functions["set_mechanism"], classes["Classification"]]
    called: set[str] = set()
    seen: set[int] = set()
    stack = list(roots)
    while stack:
        root = stack.pop()
        if id(root) in seen:
            continue
        seen.add(id(root))
        for node in ast.walk(root):
            if not isinstance(node, ast.Call):
                continue
            for keyword in node.keywords:
                if (
                    keyword.arg == "default_factory"
                    and isinstance(keyword.value, ast.Name)
                    and keyword.value.id in functions
                ):
                    called.add(keyword.value.id)
                    stack.append(functions[keyword.value.id])
            if isinstance(node.func, ast.Name):
                called.add(node.func.id)
                target = functions.get(node.func.id)
                if target is not None:
                    stack.append(target)
            elif isinstance(node.func, ast.Attribute):
                called.add(node.func.attr)
    return called


def test_classification_non_emitter_exemption_matches_live_module() -> None:
    """Pin the exemption: names exist, are not emitters, and cannot emit.

    The analyzer exempts calls bound to the classification module's
    ``set_mechanism``/``Classification`` members. If either is renamed, gains
    emitter behavior (direct calls, delegation, ``__post_init__``, emitting
    factories), or stops being a plain context setter / record, this fails so
    the exemption is re-reviewed instead of silently widening.
    """
    for name in sorted(_CLASSIFICATION_NON_EMITTERS):
        assert callable(getattr(classification_module, name)), f"{name} renamed or removed"
    assert _CLASSIFICATION_NON_EMITTERS.isdisjoint(_EMITTERS)
    assert not (_classification_exempted_member_calls(_CLASSIFICATION_SOURCE) & set(_EMITTERS))
    assert not (set(classification_module.set_mechanism.__code__.co_names) & set(_EMITTERS))

    record_type = classification_module.Classification
    assert isinstance(record_type, type)
    init_code = record_type.__init__.__code__
    assert init_code.co_filename == "<string>", "Classification gained a hand-written __init__"
    assert not (set(init_code.co_names) & set(_EMITTERS))


def test_exempted_member_oracle_catches_post_init_emission(tmp_path: Path) -> None:
    module = tmp_path / "classification.py"
    module.write_text(
        "def set_mechanism() -> None:\n"
        "    pass\n"
        "\n"
        "class Classification:\n"
        "    def __post_init__(self) -> None:\n"
        '        classify("x")\n',
        encoding="utf-8",
    )

    assert _classification_exempted_member_calls(module) == {"classify"}


def test_exempted_member_oracle_catches_delegated_emission(tmp_path: Path) -> None:
    module = tmp_path / "classification.py"
    module.write_text(
        "def _helper() -> None:\n"
        '    record_as("x")\n'
        "\n"
        "def set_mechanism() -> None:\n"
        "    _helper()\n"
        "\n"
        "class Classification:\n"
        "    pass\n",
        encoding="utf-8",
    )

    assert _classification_exempted_member_calls(module) == {"_helper", "record_as"}


def test_exempted_member_oracle_catches_factory_emission(tmp_path: Path) -> None:
    module = tmp_path / "classification.py"
    module.write_text(
        "def _make() -> list:\n"
        '    return [fail_as("x")]\n'
        "\n"
        "def set_mechanism() -> None:\n"
        "    pass\n"
        "\n"
        "class Classification:\n"
        "    items: list = field(default_factory=_make)\n"
        "    other: list = field(default_factory=lambda: [xfail_as('y')])\n",
        encoding="utf-8",
    )

    assert _classification_exempted_member_calls(module) == {
        "field",
        "_make",
        "fail_as",
        "xfail_as",
    }


def _scan(
    source: str,
    *,
    readback_only: bool = False,
) -> tuple[EmitterFinding, ...]:
    return scan_source(dedent(source), path="synthetic.py", readback_only=readback_only)


def _find(
    findings: tuple[EmitterFinding, ...], *, emitter: str, function: str | None = None
) -> EmitterFinding:
    matches = [finding for finding in findings if finding.emitter == emitter]
    if function is not None:
        matches = [finding for finding in matches if finding.function == function]
    assert len(matches) == 1, matches
    return matches[0]


def test_synthetic_unresolved_callable_alias_is_unresolved() -> None:
    """A call through an unresolvable alias stays an unresolved finding."""
    findings = _scan(
        """
        alias = missing_alias

        def run():
            alias()
        """,
        readback_only=True,
    )

    unresolved = _find(findings, emitter="<unknown-call>", function="run")
    assert unresolved.status == STATUS_UNRESOLVED


def test_synthetic_star_arguments_keep_helper_unresolved() -> None:
    """Unexpanded star arguments keep a resolved helper transitively unresolved."""
    findings = _scan(
        """
        from pkcs11_check import classification as C

        def emit(operation="C_GetAttributeValue"):
            C.record_as("wrong_result", operation=operation)

        def forward(*args, **kwargs):
            emit(*args, **kwargs)

        def caller():
            forward("C_GetAttributeValue")
        """,
        readback_only=True,
    )

    finding = _find(findings, emitter="record_as", function="emit")
    assert finding.status == STATUS_UNRESOLVED
    assert any(state.status == STATUS_UNRESOLVED for state in finding.states)


def test_synthetic_unsupported_expression_and_unknown_call_stay_unresolved() -> None:
    """Unsupported expressions and unresolved calls stay in the inventory."""
    findings = _scan(
        """
        from pkcs11_check import classification as C

        def operation_factory():
            return "C_GetAttributeValue"

        def check():
            C.record_as("wrong_result", operation=operation_factory())
            external(operation="C_GetAttributeValue")
        """
    )

    assert any(finding.status == STATUS_UNRESOLVED for finding in findings)
    assert any(finding.emitter == "<unknown-call>" for finding in findings)
    object_operand = _scan(
        """
        from pkcs11_check import classification as C
        def check():
            C.record_as("wrong_result", operation=object())
        """,
        readback_only=True,
    )
    assert len(object_operand) == 1
    assert object_operand[0].status == STATUS_UNRESOLVED


# Whole-tree scan (shares the census cost above): keep the repo-default
# timeout, not CI's 60s fail-fast cliff.
@pytest.mark.timeout(300)
def test_independent_coordinate_census_covers_all_live_definitions_and_emitters() -> None:
    """Live-vs-live completeness: the analyzer misses no definition or emitter.

    The independent oracle walks the tree without consulting the analyzer;
    equality holds with zero absolute pins, so an engine narrowing fails
    here even across a census re-pin. The compound-statement pins below are
    the exact misses from before the registration walk became recursive.
    """
    root = _TESTCASES_ROOT
    census = coordinate_census(root)
    registered = set(registered_definition_coordinates(root))

    # These 22 definitions were the exact compound-statement misses before the
    # registration walk became recursive. The pins are (path, function) pairs --
    # lines excluded -- so shifting code elsewhere cannot trip them.
    compound_definition_misses = {
        (
            "_probes/ckr_raw_buffer.py",
            "_aes_cbc_pad_encrypt_final_buffer_too_small.decrypt_ciphertext",
        ),
        ("acvp/test_acvp_rsa.py", "TestRsaPkcs15.test_rsa_pkcs15_sign_verify._local"),
        ("acvp/test_acvp_rsa.py", "TestRsaPss.test_rsa_pss_sign_verify._local"),
        ("test_gost.py", "TestGOST28147Encryption.test_cbc_roundtrip._do"),
        (
            "test_gost.py",
            "TestGOST28147Encryption.test_ecb_different_keys_produce_different_ciphertext._do",
        ),
        ("test_gost.py", "TestGOST28147Encryption.test_ecb_rfc8891_magma_tc26_z_vector._do"),
        (
            "test_gost.py",
            "TestGOST28147Encryption.test_ecb_rfc8891_magma_tc26_z_vector._setup",
        ),
        ("test_gost.py", "TestGOST28147Encryption.test_ecb_roundtrip._do"),
        ("test_gost.py", "TestGOST28147KeyWrap.test_key_wrap_rfc7836_tc26_z_vector._do"),
        (
            "test_gost.py",
            "TestGOST28147KeyWrap.test_key_wrap_rfc7836_tc26_z_vector._setup",
        ),
        ("test_gost.py", "TestGOST28147MAC.test_mac_rfc7836_tc26_z_vector._do"),
        ("test_gost.py", "TestGOST28147MAC.test_mac_rfc7836_tc26_z_vector._setup"),
        ("test_gost.py", "TestGOST28147MAC.test_mac_sign_verify._do"),
        ("test_gost.py", "TestGOSTR3410Signature.test_sign_verify_raw._do"),
        ("test_gost.py", "TestGOSTR3410Signature.test_sign_verify_with_hash._do"),
        ("test_gost.py", "TestGOSTR3411Digest.test_hmac_sign_verify._do"),
        (
            "test_session_op_race.py",
            "TestSameSessionInitRace.test_digest_init_then_sign_init_other_thread.sign_init_attempt",
        ),
        ("test_session_op_race.py", "TestSameSessionInitRace.test_encrypt_init_race.init_encrypt"),
        (
            "test_session_op_race.py",
            "TestSameSessionInitRace.test_init_during_update_returns_operation_active.reinit_attempt",
        ),
        ("test_session_op_race.py", "_race_inits.racer"),
        (
            "test_x942_dh.py",
            "TestX942DHDerive.test_x942_dh_derive_rfc5114_value_len_truncation.derive_requested_len",
        ),
        ("x509/conftest.py", "verify_attribute_parity.to_der_int"),
    }
    assert len(compound_definition_misses) == 22
    census_definition_identities = {
        (coordinate.path, coordinate.function) for coordinate in census.definition_coordinates
    }
    registered_identities = {(coordinate.path, coordinate.function) for coordinate in registered}
    assert compound_definition_misses <= census_definition_identities
    assert compound_definition_misses <= registered_identities
    # Live-vs-live full-coordinate equality is the real cross-check (both sides
    # shift together, so it never churns); no absolute count pin needed.
    assert set(census.definition_coordinates) == registered

    direct_findings = scan_tree(root)
    actual_emitters = {
        (
            CallerCoordinate(finding.path, finding.line, finding.column, finding.function),
            finding.emitter,
        )
        for finding in direct_findings
        if finding.emitter in {"classify", "record_as", "fail_as", "xfail_as", "assert_correct"}
    }
    assert set(census.emitter_coordinates) == actual_emitters
    compound_emitter_misses = {
        (
            ("test_gost.py", "TestGOST28147Encryption.test_ecb_roundtrip._do"),
            "assert_correct",
        ),
        (
            (
                "test_gost.py",
                "TestGOST28147Encryption.test_ecb_different_keys_produce_different_ciphertext._do",
            ),
            "classify",
        ),
        (
            ("test_gost.py", "TestGOST28147Encryption.test_cbc_roundtrip._do"),
            "assert_correct",
        ),
        (
            ("acvp/test_acvp_rsa.py", "TestRsaPss.test_rsa_pss_sign_verify._local"),
            "xfail_as",
        ),
    }
    # Four triples: the two xfail_as sites in TestRsaPss._local share one
    # (path, function, emitter) identity once lines are excluded. Exact site
    # coverage still holds via the full live-vs-live equality above.
    assert len(compound_emitter_misses) == 4
    census_emitter_identities = {
        ((coordinate.path, coordinate.function), emitter)
        for coordinate, emitter in census.emitter_coordinates
    }
    actual_emitter_identities = {
        ((coordinate.path, coordinate.function), emitter) for coordinate, emitter in actual_emitters
    }
    assert compound_emitter_misses <= census_emitter_identities
    assert compound_emitter_misses <= actual_emitter_identities
