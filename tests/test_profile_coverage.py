"""Mechanism and operation coverage stays scoped to the supplied evidence."""

import json
from pathlib import Path

import pytest

from pkcs11_check.core.characterization.native_profile import compare_profiles, profile_report
from tests.test_characterization_native_profile import CASE, capture, observation, phase, session
from tests.test_profile_inventory import ALIAS, SHA, VENDOR, Module, collect, listing


def _receipt(mid, mechanism, *, operation="C_Digest", kind="match", stage=None):
    refused = kind == "rejected"
    item = observation(
        "not_applicable" if refused else kind,
        mechanism=mechanism,
        behavior="rejected" if refused else "returned",
        ckr=0x71 if refused else 0,
    )
    item["operation"] = operation
    item["context"].update(mechanism_id=mid, returned_stage=stage or operation)
    return item


def _profile(path, ids, *receipts, failed=False):
    log = []
    if ids is not None:
        collect(Module(*listing(*ids)), log)
    for result in receipts:
        log.extend(
            session(
                phase("setup"),
                phase("call", facts=[result]),
                phase("teardown", "failed" if failed else "passed"),
            )
        )
    return profile_report(capture(path, log))


def test_vendor_mechanisms_are_local_even_for_identical_hex_codes(tmp_path: Path):
    from pkcs11_check.core.characterization.coverage import mechanism_matrix

    directive = _receipt(VENDOR, hex(VENDOR))
    profiles = {label: _profile(tmp_path / label, [VENDOR], directive) for label in ("one", "two")}
    exact = [r for r in compare_profiles(profiles) if r["scope"]["mechanism"]]
    assert len(exact) == 2
    assert {r["scope"]["local_to"] for r in exact} == set(profiles)
    rows = mechanism_matrix(profiles)
    assert len(rows) == 2
    assert {r["local_to"] for r in rows} == set(profiles)
    for row in rows:
        local = row["local_to"]
        assert row["id"] == VENDOR and row["vendor_defined"]
        assert row["names"] == [] and row["size_unit"] == "unknown"
        assert row["profiles"][local]["advertisement"] == "listed"
        assert row["profiles"][local]["inventories"][0]["metadata"]["ckrs"] == [0x70]
        assert row["profiles"]["one" if local == "two" else "two"] is None


def test_numeric_aliases_do_not_multiply_capabilities_or_operations(tmp_path: Path):
    from pkcs11_check.core.characterization.coverage import mechanism_matrix

    profiles = {
        "A": _profile(
            tmp_path / "a",
            [ALIAS, ALIAS],
            _receipt(ALIAS, "CKM_EC_KEY_PAIR_GEN", operation="C_GenerateKeyPair"),
        ),
        "B": _profile(
            tmp_path / "b",
            [ALIAS],
            _receipt(ALIAS, "CKM_ECDSA_KEY_PAIR_GEN", operation="C_GenerateKeyPair"),
        ),
    }
    [row] = mechanism_matrix(profiles)
    assert set(row["names"]) == {"CKM_EC_KEY_PAIR_GEN", "CKM_ECDSA_KEY_PAIR_GEN"}
    assert row["id"] == ALIAS and row["local_to"] is None
    assert len(row["profiles"]["A"]["inventories"]) == 1
    assert row["profiles"]["A"]["operations"]["CKF_GENERATE_KEY_PAIR"]["recorded"] == {"match": 1}
    [compared] = [row for row in compare_profiles(profiles) if row["scope"]["mechanism"]]
    assert all(compared["profiles"].values())


def test_unmeasured_flags_legacy_logs_missing_labels_and_refusal(tmp_path: Path):
    from pkcs11_check.core.characterization.coverage import mechanism_matrix

    good = _receipt(SHA, "CKM_SHA256")
    refused = _receipt(SHA, "CKM_SHA256", kind="rejected", stage="C_DigestInit")
    old = observation()
    profiles = {
        "A": _profile(tmp_path / "a", [SHA], good, refused),
        "B": _profile(tmp_path / "b", [], good, failed=True),
        "C": _profile(tmp_path / "c", None, old),
        "D": _profile(
            tmp_path / "d", [SHA], _receipt(SHA, "CKM_SHA256", operation="C_GetMechanismInfo")
        ),
        "E": None,
    }
    [row] = mechanism_matrix(profiles)
    a, b, c, d, e = (row["profiles"][name] for name in profiles)
    assert e is None
    assert a["advertisement"] == "listed"
    meta = a["inventories"][0]["metadata"]
    assert meta["flags"] == 0x40000800 and meta["unknown_flags"] == 0x40000000
    assert meta["flag_names"] == ["CKF_SIGN"]
    assert meta["unmeasured_flags"] == ["CKF_SIGN"]
    digest = a["operations"]["CKF_DIGEST"]
    assert digest["recorded"] == {"match": 1, "rejected": 1}
    assert digest["stages"] == ["C_Digest", "C_DigestInit"]
    assert digest["call_shapes"] == ["single"]
    assert digest["partial"] == 0
    assert b["advertisement"] == "absent" and b["operations"]["CKF_DIGEST"]["partial"] == 1
    assert c["advertisement"] == "unknown" and c["operations"]["CKF_DIGEST"]["recorded"] == {
        "match": 1
    }
    assert d["operations"] == {}
    assert d["inventories"][0]["metadata"]["unmeasured_flags"] == ["CKF_SIGN"]


def test_retries_metadata_conflicts_and_missing_info_are_explicit(tmp_path: Path):
    from pkcs11_check.core.characterization.coverage import mechanism_matrix

    log = []
    collect(Module(*listing(SHA)), log)
    collect(Module(*listing()), log)
    raw = Module(*listing(SHA))
    raw.stop = SHA
    import pytest

    with pytest.raises(TimeoutError):
        collect(raw, log)
    profile = profile_report(capture(tmp_path / "native", log))
    [row] = mechanism_matrix({"A": profile})
    cell = row["profiles"]["A"]
    assert cell["advertisement"] == "conflict"
    assert [s["listed"] for s in cell["inventories"]] == [True, False, True]
    assert cell["inventories"][2]["metadata"] is None
    assert cell["operations"] == {}


def test_size_units_and_summary_do_not_assume_shared_scope(tmp_path: Path):
    from pkcs11_check.core.characterization.coverage import coverage_summary, mechanism_matrix
    from pkcs11_check.raw.types_std import CKM_AES_GCM, CKM_RSA_PKCS

    ids = [int(CKM_RSA_PKCS), int(CKM_AES_GCM), VENDOR, SHA]
    p = _profile(tmp_path / "a", ids, _receipt(SHA, "CKM_SHA256"))
    profiles = {"A": p}
    rows = mechanism_matrix(profiles)
    by_id = {r["id"]: r["size_unit"] for r in rows}
    assert by_id == {1: "bits", int(CKM_AES_GCM): "bytes", VENDOR: "unknown", SHA: "not_applicable"}
    summary = coverage_summary(profiles, rows)["A"]
    assert summary["observed_ids"] == summary["matched_ids"] == 1
    [snapshot] = summary["inventories"]
    assert snapshot["listed_ids"] == 4 and snapshot["vendor_ids"] == 1
    assert snapshot["metadata_returned"] == 3 and snapshot["without_operation"] == 3
    assert snapshot["function_table_entries"] == 3 and snapshot["null_entries"] == 1


def test_cli_summary_and_json_keep_real_parameter_differences(tmp_path: Path, capsys):
    from pkcs11_check.report.profile import main

    profiles = {"A": "match", "B": "mismatch", "C": "rejected"}
    args = []
    for label, kind in profiles.items():
        path = tmp_path / label
        _profile(path, [SHA, VENDOR], _receipt(SHA, "CKM_SHA256", kind=kind))
        args.extend(["--report", f"{label}={path}"])
    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["mechanism_matrix"]) == 4
    assert data["coverage"]["A"]["observed_ids"] == 1
    assert data["comparison"]["different"] == [
        next(i for i, row in enumerate(data["matrix"]) if row["scope"]["operation"] == "C_Digest")
    ]
    assert main([*args, "--summary"]) == 0
    text = capsys.readouterr().out
    assert "CKM_SHA256" in text and "different" in text.lower()
    assert "CKR_MECHANISM_PARAM_INVALID" in text and "C_Digest" in text
    assert "Exact observed parameter tuples" not in text


def test_snapshot_coverage_requires_a_completed_receipt_in_its_own_segment(tmp_path, capsys):
    from pkcs11_check.raw.types_std import CKF_DIGEST
    from pkcs11_check.report.profile import main

    class DigestModule(Module):
        def C_GetMechanismInfo(self, slot, mechanism, ptr):  # noqa: N802
            rv = super().C_GetMechanismInfo(slot, mechanism, ptr)
            ptr._obj.flags = CKF_DIGEST
            return rv

    def collect_with_receipt(entries, receipt, *, final="passed"):
        # Build a real emitted inventory, then keep the adjacent synthetic call
        # in that native segment so the reader, rather than a mock, binds it.
        collect(DigestModule(*listing(SHA)), entries)
        finished = entries.pop()
        entries.extend([phase("setup"), phase("call", facts=[receipt]), phase("teardown", final)])
        entries.append(finished)

    raw = []
    match = _receipt(SHA, "CKM_SHA256")
    refusal = _receipt(SHA, "CKM_SHA256", kind="rejected", stage="C_DigestInit")
    collect(DigestModule(*listing(SHA)), raw)
    collect_with_receipt(raw, refusal)
    collect_with_receipt(raw, match, final="failed")
    collect_with_receipt(raw, match)
    raw.extend(session(phase("setup"), phase("call", facts=[match]), phase("teardown")))
    native = capture(tmp_path / "saved.jsonl", raw)
    args = ["--report", str(native)]

    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    [mechanism] = data["mechanism_matrix"]
    inventories = mechanism["profiles"]["profile"]["inventories"]
    assert [row["metadata"]["unmeasured_flags"] for row in inventories] == [[], [], [], []]
    assert [row["metadata"]["native_segment_unmeasured_flags"] for row in inventories] == [
        ["CKF_DIGEST"],
        [],
        ["CKF_DIGEST"],
        [],
    ]
    summaries = data["coverage"]["profile"]["inventories"]
    assert [row["measured_ids"] for row in summaries] == [1, 1, 1, 1]  # report-wide overlap
    segment_summaries = [row["native_segment_coverage"] for row in summaries]
    assert [item["measured_ids"] for item in segment_summaries] == [0, 1, 0, 1]
    assert [item["matched_ids"] for item in segment_summaries] == [0, 0, 0, 1]
    assert [item["unmeasured_flags"] for item in segment_summaries] == [1, 0, 1, 0]

    assert main([*args, "--summary"]) == 0
    text = capsys.readouterr().out
    assert "report-wide overlap" in text and "same native segment" in text
    assert main([*args, "--json", "--merged"]) == 0
    unbound = json.loads(capsys.readouterr().out)
    assert [
        row["native_segment_coverage"] for row in unbound["coverage"]["profile"]["inventories"]
    ] == [None] * 4
    [mechanism] = unbound["mechanism_matrix"]
    assert [
        row["metadata"]["native_segment_unmeasured_flags"]
        for row in mechanism["profiles"]["profile"]["inventories"]
    ] == [None] * 4


def test_summary_groups_sixty_labels_by_public_values_even_with_equal_ckrs(tmp_path, capsys):
    from pkcs11_check.report.profile import main

    args = []
    for i in range(60):
        fact = observation(None, mechanism=None)
        fact["operation"] = "C_GetInfo"
        fact["context"].update(returned_stage="C_GetInfo", library_major=1 + i % 2)
        path = capture(
            tmp_path / str(i),
            session(phase("setup"), phase("call", facts=[fact], duration=i), phase("teardown")),
        )
        args.extend(["--report", f"build{i}={path}"])
    assert main([*args, "--summary"]) == 0
    text = capsys.readouterr().out
    assert text.count("CKR_OK") == 2
    assert "library_major=1" in text and "library_major=2" in text
    assert "build0, build2" in text and "build1, build3" in text
    assert len(text.splitlines()) < 200


def test_partial_attempt_neither_decides_nor_erases_comparable_results(tmp_path):
    from pkcs11_check.core.characterization.coverage import comparison_index

    good = _receipt(SHA, "CKM_SHA256")
    bad = _receipt(SHA, "CKM_SHA256", kind="mismatch")
    a = _profile(tmp_path / "a", None, good)
    a["attempts"].extend(_profile(tmp_path / "failed", None, bad, failed=True)["attempts"])
    b = _profile(tmp_path / "b", None, bad)
    matrix = compare_profiles({"A": a, "B": b, "C": None})
    comparison = comparison_index(matrix)
    assert comparison["different"] == [0] and comparison["missing"] == [0]
    assert comparison["conflicting_attempts"] == []
    a["attempts"].extend(b["attempts"])
    retry = comparison_index(compare_profiles({"A": a, "B": b}))
    assert retry["conflicting_attempts"] == [0] and retry["different"] == []


def test_followup_ckr_never_counts_as_the_producer_operation(tmp_path, capsys):
    from pkcs11_check.raw.types_std import CKM_AES_GCM, CKM_AES_KEY_WRAP
    from pkcs11_check.report.profile import main

    wrapper, gcm = CKM_AES_KEY_WRAP, CKM_AES_GCM
    legacy = _receipt(int(wrapper), str(wrapper), operation="C_UnwrapKey", stage="C_EncryptInit")
    legacy.update(behavior="refused", ckr=0x54)
    legacy["oracle"]["comparison"] = "not_applicable"
    direct = _receipt(int(wrapper), str(wrapper), operation="C_UnwrapKey", kind="not_applicable")
    same = _receipt(int(gcm), str(gcm), operation="C_Encrypt", stage="C_EncryptInit")
    same.update(behavior="refused", ckr=0x54)
    same["oracle"]["comparison"] = "not_applicable"
    msg = _receipt(int(gcm), str(gcm), operation="C_DecryptMessage", stage="C_MessageDecryptFinal")
    msg["context"]["call_shape"] = "message"
    log = tmp_path / "saved.jsonl"
    _profile(log, None, legacy, direct, same, msg)
    args = ["--report", str(log)]

    assert main([*args, "--json"]) == 0
    profile = json.loads(capsys.readouterr().out)
    rows = {r["id"]: r["profiles"]["profile"] for r in profile["mechanism_matrix"]}
    unwrap = rows[int(wrapper)]
    assert unwrap["operations"]["CKF_UNWRAP"]["recorded"] == {"returned": 1}
    assert unwrap["workflow_follow_ups"] == {"C_UnwrapKey -> C_EncryptInit": 1}
    assert rows[int(gcm)]["operations"]["CKF_ENCRYPT"]["recorded"] == {"refused": 1}
    assert rows[int(gcm)]["operations"]["CKF_MESSAGE_DECRYPT"]["recorded"] == {"match": 1}
    summary = profile["coverage"]["profile"]
    assert summary["operation_pairs"]["refused_or_rejected"] == 1
    assert summary["workflow_follow_up_receipts"] == 1
    assert len(profile["profiles"]["profile"]["attempts"]) == 4
    assert profile["profiles"]["profile"]["attempts"][0]["observations"] == [legacy]

    assert main([*args, "--summary"]) == 0
    assert "1 workflow follow-up receipt(s) excluded from operation-flag counts" in (
        capsys.readouterr().out
    )
    assert main([*args, "--merged", "--json"]) == 0
    merged = json.loads(capsys.readouterr().out)["coverage"]["profile"]
    assert merged["operation_pairs"]["measured"] == 0
    assert merged["operation_pairs"]["partial"] == 3
    assert merged["workflow_follow_up_receipts"] == 1


def _with_a_key_of(maker, kind, *, operation="C_Encrypt", mechanism="CKM_AES_ECB"):
    """A check of the key that ``maker`` produced, as `_key_effect` records it."""
    from pkcs11_check.core.characterization.mechanisms import mechanism_id

    item = _receipt(mechanism_id(mechanism), mechanism, operation=operation, kind=kind)
    item["parameters"].update(input_form=maker, check_method="independent_implementation")
    return item


@pytest.mark.parametrize("ecb", ["right", "wrong", "unknown"])
def test_a_wrong_key_is_charged_to_the_function_that_made_it(tmp_path, capsys, ecb):
    """Kryoptic derived a wrong TLS key, and the profile called its AES-ECB wrong."""
    from pkcs11_check.raw import types_std as ck
    from pkcs11_check.report.profile import main

    ikm, tls, aes = int(ck.CKM_HKDF_DERIVE), int(ck.CKM_TLS_KDF), int(ck.CKM_AES_ECB)
    direct = {"right": ["match"], "wrong": ["mismatch"], "unknown": []}[ecb]
    log = tmp_path / "saved.jsonl"
    _profile(
        log,
        None,
        _receipt(tls, "CKM_TLS_KDF", operation="C_DeriveKey", kind="not_applicable"),
        _with_a_key_of("C_DeriveKey.CKM_TLS_KDF", "mismatch"),
        *(_receipt(aes, "CKM_AES_ECB", operation="C_Encrypt", kind=kind) for kind in direct),
        *([_with_a_key_of("C_DeriveKey.CKM_HKDF_DERIVE", "match")] if ecb == "right" else []),
    )
    assert main(["--report", str(log), "--json"]) == 0
    profile = json.loads(capsys.readouterr().out)
    rows = {r["id"]: r["profiles"]["profile"] for r in profile["mechanism_matrix"]}
    derived = rows[tls]["operations"]["CKF_DERIVE"]
    encrypted = rows[aes]["operations"]["CKF_ENCRYPT"]
    pairs = profile["coverage"]["profile"]["operation_pairs"]
    if ecb == "right":
        assert derived["recorded"] == {"returned": 1, "mismatch": 1}
        assert derived["checked_through"] == {"C_Encrypt": 1}
        assert encrypted["recorded"] == {"match": 2}
        assert rows[aes]["workflow_follow_ups"] == {"C_DeriveKey.CKM_TLS_KDF -> C_Encrypt": 1}
        hkdf = rows[ikm]["operations"]["CKF_DERIVE"]
        assert hkdf["passed_matches_by_method"] == {"independent_implementation": 1}
        assert (pairs["independently_matched"], pairs["mismatched"]) == (2, 1)
    else:  # the key can be right and AES-ECB wrong
        assert derived["recorded"] == {"returned": 1}
        assert encrypted["recorded"] == {"mismatch": 1 + len(direct)}
        assert encrypted["stages"] == ["C_Encrypt"] and pairs["mismatched"] == 1
    assert main(["--report", str(log), "--summary"]) == 0
    text = capsys.readouterr().out
    wrong = {
        "right": "CKM_TLS_KDF CKF_DERIVE: 1 wrong, 0 right, checked through C_Encrypt",
        "wrong": "CKM_AES_ECB CKF_ENCRYPT: 2 wrong, 0 right",
        "unknown": "CKM_AES_ECB CKF_ENCRYPT: 1 wrong, 0 right",
    }
    assert text.splitlines().count("  Wrong results") == 1
    assert [line for line in text.splitlines() if " wrong, " in line] == [f"    {wrong[ecb]}"]
    assert main(["--report", str(log)]) == 0
    said = "CKF_DERIVE mismatch=1,returned=1 | CKF_DERIVE checked through C_Encrypt ×1"
    assert (said in capsys.readouterr().out) == (ecb == "right")


@pytest.mark.parametrize("kind", ["match", "mismatch"])
@pytest.mark.parametrize(
    ("maker", "mechanism", "flag", "stage"),
    [
        ("C_DeriveKey", "CKM_SP800_108_COUNTER_KDF", "CKF_DERIVE", "C_Encrypt"),
        ("C_UnwrapKey", "CKM_AES_KEY_WRAP", "CKF_UNWRAP", "C_Encrypt"),
        ("C_GenerateKey", "CKM_AES_KEY_GEN", "CKF_GENERATE", "C_GetAttributeValue"),
        ("C_GenerateKeyPair", "CKM_RSA_PKCS_KEY_PAIR_GEN", "CKF_GENERATE_KEY_PAIR", "C_Sign"),
    ],
)
def test_a_result_seen_through_another_call_counts_for_its_maker(
    tmp_path, capsys, maker, mechanism, flag, stage, kind
):
    """A key that SP800-108 derived wrongly was in no line of the summary."""
    from pkcs11_check.core.characterization.mechanisms import mechanism_id
    from pkcs11_check.report.profile import main

    item = _receipt(mechanism_id(mechanism), mechanism, operation=maker, kind=kind, stage=stage)
    item["parameters"]["check_method"] = "independent_implementation"
    log = tmp_path / "saved.jsonl"
    _profile(log, None, item)
    assert main(["--report", str(log), "--json"]) == 0
    profile = json.loads(capsys.readouterr().out)
    [row] = profile["mechanism_matrix"]
    made = row["profiles"]["profile"]["operations"][flag]
    assert made["recorded"] == {kind: 1} and made["checked_through"] == {stage: 1}
    assert row["profiles"]["profile"]["workflow_follow_ups"] == {}
    summary = profile["coverage"]["profile"]
    assert [bad["cases"] for bad in summary["wrong_results"]] == [[CASE]] * (kind == "mismatch")
    pairs = summary["operation_pairs"]
    right = int(kind == "match")
    assert (pairs["independently_matched"], pairs["mismatched"]) == (right, 1 - right)
    assert main(["--report", str(log), "--summary"]) == 0
    wrong = f" {flag}: 1 wrong, 0 right, checked through {stage}"
    lines = [line for line in capsys.readouterr().out.splitlines() if line.endswith(wrong)]
    assert [mechanism in line for line in lines] == [True] * (kind == "mismatch")


def _together(path, *cases):
    """Like ``_profile``, with several records for each case."""
    log = []
    for facts in cases:
        log.extend(session(phase("setup"), phase("call", facts=facts), phase("teardown")))
    return profile_report(capture(path, log))


@pytest.mark.parametrize("answer", ["match", "mismatch", "unproved"])
def test_a_round_trip_checks_both_of_its_calls(tmp_path, answer):
    """A module that made a wrong signature was said to verify wrongly."""
    from pkcs11_check.core.characterization.coverage import mechanism_matrix
    from pkcs11_check.raw.types_std import CKM_ML_DSA

    def of(operation, kind, method=None):
        item = _receipt(int(CKM_ML_DSA), "CKM_ML_DSA", operation=operation, kind=kind)
        if method is not None:
            item["parameters"]["check_method"] = method
        return item

    kind = "match" if answer == "match" else "mismatch"
    trip = of("C_Verify", kind, "same_provider_round_trip")
    known = [] if answer == "unproved" else [[of("C_Verify", "match", "known_answer")]]
    # The order must not matter, and a verification alone says nothing about a signature.
    signed = [[of("C_Sign", "not_applicable"), trip], *known]
    [row] = mechanism_matrix({"A": _together(tmp_path / "log", *signed)})
    [alone] = mechanism_matrix({"A": _together(tmp_path / "alone", [trip], *known)})
    sign, verify = (row["profiles"]["A"]["operations"][f] for f in ("CKF_SIGN", "CKF_VERIFY"))
    assert set(alone["profiles"]["A"]["operations"]) == {"CKF_VERIFY"}
    assert sign["recorded"] == {"returned": 1} | ({} if answer == "unproved" else {kind: 1})
    assert (
        verify["recorded"]
        == {
            "match": {"match": 2},
            "mismatch": {"match": 1},
            "unproved": {"mismatch": 1},
        }[answer]
    )
    assert sign.get("checked_through") == (None if answer == "unproved" else {"C_Verify": 1})


def test_a_wrong_answer_without_a_mechanism_is_named(tmp_path, capsys):
    """Seven modules report another state of the session than the one that was opened."""
    from pkcs11_check.report.profile import main

    item = _receipt(None, None, operation="C_GetSessionInfo", kind="mismatch")
    del item["context"]["mechanism_id"]
    log = tmp_path / "saved.jsonl"
    _profile(log, None, item, item)
    assert main(["--report", str(log), "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)["coverage"]["profile"]
    assert summary["wrong_results"] == []
    assert summary["wrong_answers"] == [
        {"function": "C_GetSessionInfo", "mismatch": 2, "cases": [CASE, CASE]}
    ]
    assert main(["--report", str(log), "--summary"]) == 0
    assert "  Wrong results\n    C_GetSessionInfo: 2 wrong\n" in capsys.readouterr().out


def test_a_wrong_signature_is_not_charged_to_the_key_pair_generation(tmp_path):
    """The case makes a key pair, signs and verifies: only the signature was wrong."""
    from pkcs11_check.core.characterization.coverage import mechanism_matrix
    from pkcs11_check.raw import types_std as ck

    rsa, made = int(ck.CKM_SHA256_RSA_PKCS), "C_GenerateKeyPair.CKM_RSA_PKCS_KEY_PAIR_GEN"

    def of(operation, kind, method):
        item = _receipt(rsa, "CKM_SHA256_RSA_PKCS", operation=operation, kind=kind)
        item["parameters"].update(input_form=made, check_method=method)
        return item

    signed = of("C_Sign", "not_applicable", "public_invariant")
    trip = of("C_Verify", "mismatch", "same_provider_round_trip")
    known = _receipt(rsa, "CKM_SHA256_RSA_PKCS", operation="C_Verify")
    known["parameters"]["check_method"] = "known_answer"
    rows = mechanism_matrix({"A": _together(tmp_path / "log", [signed, trip], [known])})
    wrong = {
        (row["id"], flag)
        for row in rows
        for flag, op in row["profiles"]["A"]["operations"].items()
        if "mismatch" in op["recorded"]
    }
    assert wrong == {(rsa, "CKF_SIGN")}


@pytest.mark.parametrize("signs", ["unknown", "right"])
def test_a_wrong_signature_names_its_own_mechanism(tmp_path, signs):
    """The record is about the generation of the key pair, but the signature can be the fault."""
    from pkcs11_check.core.characterization.coverage import mechanism_matrix
    from pkcs11_check.core.characterization.observation import valid_observation
    from pkcs11_check.raw import types_std as ck

    generated = _receipt(
        int(ck.CKM_EC_KEY_PAIR_GEN),
        "CKM_EC_KEY_PAIR_GEN",
        operation="C_GenerateKeyPair",
        kind="mismatch",
        stage="C_Sign",
    )
    generated["context"]["effect_mechanism_id"] = int(ck.CKM_ECDSA)
    assert valid_observation(generated)
    known = _receipt(int(ck.CKM_ECDSA), "CKM_ECDSA", operation="C_Sign")
    known["parameters"]["check_method"] = "independent_implementation"
    cases = [[generated], *([[known]] if signs == "right" else [])]
    rows = mechanism_matrix({"A": _together(tmp_path / "log", *cases)})
    wrong = {
        (row["id"], flag)
        for row in rows
        for flag, op in row["profiles"]["A"]["operations"].items()
        if "mismatch" in op["recorded"]
    }
    assert (
        wrong
        == {
            "unknown": {(int(ck.CKM_ECDSA), "CKF_SIGN")},
            "right": {(int(ck.CKM_EC_KEY_PAIR_GEN), "CKF_GENERATE_KEY_PAIR")},
        }[signs]
    )
    generated["parameters"]["effect_mechanism_id"] = int(ck.CKM_ECDSA)
    assert not valid_observation(generated)


def test_the_summary_groups_refusals_and_has_no_raw_rows(tmp_path, capsys):
    """BouncyHSM had 170 lines of JSON here, for what 12 lines can say."""
    from pkcs11_check.raw import types_std as ck
    from pkcs11_check.report.profile import main

    def refused(name, stage, rv, behavior="refused"):
        item = _receipt(int(getattr(ck, name)), name, operation="C_Verify", kind="not_applicable")
        item.update(behavior=behavior, ckr=int(rv))
        item["context"]["returned_stage"] = stage
        return item

    missing, wrong = ck.CKR_FUNCTION_NOT_SUPPORTED, ck.CKR_MECHANISM_PARAM_INVALID
    log = tmp_path / "saved.jsonl"
    rows = [
        refused("CKM_SHA256_HMAC", "C_VerifyInit", missing),
        refused("CKM_AES_CMAC", "C_VerifyInit", missing),
        refused("CKM_AES_CMAC", "C_VerifyInit", missing),
        refused("CKM_AES_GMAC", "C_VerifyInit", wrong, "rejected"),
        _with_a_key_of("C_DeriveKey.CKM_TLS_KDF", "mismatch"),
    ]
    _profile(log, None, *rows)
    assert main(["--report", f"A={log}", "--json"]) == 0
    coverage = json.loads(capsys.readouterr().out)["coverage"]["A"]
    assert coverage["refusals"] == [
        {
            "stage": "C_VerifyInit",
            "ckr": int(missing),
            "count": 3,
            "mechanisms": {"CKM_AES_CMAC": 2, "CKM_SHA256_HMAC": 1},
        },
        {
            "stage": "C_VerifyInit",
            "ckr": int(wrong),
            "count": 1,
            "mechanisms": {"CKM_AES_GMAC": 1},
        },
    ]
    [bad] = coverage["wrong_results"]
    assert bad["cases"] == [CASE]
    assert main(["--report", f"A={log}", "--summary"]) == 0
    text = capsys.readouterr().out
    assert (
        "  Refused or rejected\n"
        "    C_VerifyInit CKR_FUNCTION_NOT_SUPPORTED: CKM_AES_CMAC ×2, CKM_SHA256_HMAC\n"
        "    C_VerifyInit CKR_MECHANISM_PARAM_INVALID: CKM_AES_GMAC\n"
    ) in text
    assert f"1 wrong, 0 right\n      {CASE}\n" in text
    assert "{" not in text
    # The full view still has every parameter of every call.
    assert main(["--report", f"A={log}"]) == 0
    assert '"mechanism": "CKM_AES_CMAC"' in capsys.readouterr().out


@pytest.mark.parametrize("bytes_wrong", [False, True])
def test_a_wrong_result_says_when_the_module_called_correct_data_invalid(
    tmp_path, capsys, bytes_wrong
):
    """Kryoptic's FIPS build answers so for each RSA decryption; it returned no wrong bytes."""
    from pkcs11_check.raw import types_std as ck
    from pkcs11_check.report.profile import main

    def decrypted(rv):
        item = _receipt(
            int(ck.CKM_RSA_PKCS), "CKM_RSA_PKCS", operation="C_Decrypt", kind="mismatch"
        )
        if rv:
            item.update(behavior="rejected", ckr=int(rv))
            item["oracle"]["comparison"] = "not_applicable"
        return item

    invalid = ck.CKR_ENCRYPTED_DATA_INVALID
    log = tmp_path / "saved.jsonl"
    _profile(log, None, *([decrypted(0)] * bytes_wrong), decrypted(invalid), decrypted(invalid))
    assert main(["--report", f"A={log}", "--json"]) == 0
    [bad] = json.loads(capsys.readouterr().out)["coverage"]["A"]["wrong_results"]
    assert bad["mismatch"] == 2 + bytes_wrong
    assert bad["called_invalid"] == {str(int(invalid)): 2}
    assert main(["--report", f"A={log}", "--summary"]) == 0
    text = capsys.readouterr().out
    assert (
        f"  CKM_RSA_PKCS CKF_DECRYPT: {2 + bytes_wrong} wrong, 0 right, "
        "CKR_ENCRYPTED_DATA_INVALID for correct data ×2\n"
    ) in text


@pytest.mark.parametrize("others", [0, 1])
def test_a_case_without_a_test_key_is_named_once_in_the_summary(tmp_path, capsys, others):
    """The line "Not attempted" has it. With a second report it can be a difference."""
    from pkcs11_check.raw.types_std import CKR_ATTRIBUTE_VALUE_INVALID
    from pkcs11_check.report.profile import main

    refusal = observation(None, mechanism=None, ckr=int(CKR_ATTRIBUTE_VALUE_INVALID))
    refusal.update(
        operation="C_CreateObject",
        behavior="rejected",
        parameters={"parameter_set": "ML-KEM-768", "key_encoding": "raw-public-value"},
    )
    del refusal["context"]["advertised"]
    refusal["context"].update(
        profile="disposable",
        fixture="disposable_serial_session",
        returned_stage="C_CreateObject",
    )
    log = tmp_path / "A"
    node = "testcases/characterization_disposable/probe_pq.py::test_case"
    outcomes = {"setup": "passed", "call": "skipped", "teardown": "passed"}
    skipped = [
        phase(when, outcome, node=node, facts=[refusal] * (when == "call"))
        for when, outcome in outcomes.items()
    ]
    capture(log, session(*skipped))
    args = ["--report", f"A={log}", "--summary"]
    if others:
        _profile(tmp_path / "B", None, _receipt(int(SHA), "CKM_SHA256"))
        args += ["--report", f"B={tmp_path / 'B'}"]
    assert main(args) == 0
    text = capsys.readouterr().out
    assert "  Not attempted  C_CreateObject CKR_ATTRIBUTE_VALUE_INVALID=1\n" in text
    assert "Refused or rejected" not in text
    assert ("{" in text) == bool(others)


def test_the_summary_names_the_cases_that_failed_for_another_reason(tmp_path, capsys):
    """openCryptoki reads a buffer after the call returned: 8 cases, and only a number said so."""
    from pkcs11_check.report.profile import main

    log = []
    for number in range(7):
        node = f"{CASE}[{number}]"
        ends = {"setup": "passed", "call": "failed", "teardown": "passed"}
        prose = {"longrepr": "private words of the report"}
        log.extend(
            phase(w, o, node=node, **(prose if o == "failed" else {})) for w, o in ends.items()
        )
    capture(tmp_path / "log", session(*log))
    for extra, shown in ((["--summary"], 5), ([], 7)):
        assert main(["--report", f"A={tmp_path / 'log'}", *extra]) == 0
        text = capsys.readouterr().out
        first = text.index("  Failed for another reason, which the output of the tests has: 7")
        lines = text[first:].splitlines()
        assert lines[1 : shown + 1] == [f"    {CASE}[{number}]" for number in range(shown)]
        assert (lines[shown + 1] == "    and 2 more") == bool(extra)
        assert "private words" not in text


def test_a_run_ends_with_its_result_in_a_few_lines(tmp_path):
    from pkcs11_check.raw import types_std as ck
    from pkcs11_check.report.profile_coverage import short_result

    log = tmp_path / "saved.jsonl"
    ecb, cbc = int(ck.CKM_AES_ECB), int(ck.CKM_AES_CBC)
    known = _receipt(ecb, "CKM_AES_ECB", operation="C_Encrypt")
    known["parameters"]["check_method"] = "known_answer"
    _profile(
        log,
        None,
        known,
        _with_a_key_of("C_DeriveKey.CKM_TLS_KDF", "mismatch"),
        _receipt(cbc, "CKM_AES_CBC", operation="C_Encrypt", kind="rejected"),
    )
    assert list(short_result(log)) == [
        "Pairs of a mechanism and an operation: 3 measured, 1 right by an independent check, "
        "0 right by a weaker check only, 1 wrong, 1 refused or rejected",
        "Wrong results",
        "  CKM_TLS_KDF CKF_DERIVE: 1 wrong, 0 right, checked through C_Encrypt",
        f"    {CASE}",
    ]
    _profile(log, None, _receipt(int(SHA), "CKM_SHA256", operation="C_GetMechanismInfo"))
    assert list(short_result(log)) == []


def test_an_attribute_can_prove_the_function_that_made_the_object(tmp_path):
    from pkcs11_check.core.characterization.coverage import mechanism_matrix
    from pkcs11_check.raw.types_std import CKM_HKDF_DATA

    item = _with_a_key_of("C_DeriveKey.CKM_HKDF_DATA", "match", operation="C_GetAttributeValue")
    item["mechanism"] = None
    del item["context"]["mechanism_id"]
    [row] = mechanism_matrix({"A": _profile(tmp_path / "log", None, item)})
    assert row["id"] == int(CKM_HKDF_DATA)
    op = row["profiles"]["A"]["operations"]["CKF_DERIVE"]
    assert op["passed"] == {"match": 1} and op["checked_through"] == {"C_GetAttributeValue": 1}


def test_observed_effect_does_not_change_the_planned_recipe(tmp_path, capsys):
    from pkcs11_check.raw.types_std import CKM_SHA256_KEY_DERIVATION
    from pkcs11_check.report.profile import main

    mechanism = CKM_SHA256_KEY_DERIVATION

    def receipt(planned, observed=None):
        value = _receipt(
            int(mechanism), str(mechanism), operation="C_DeriveKey", kind="not_applicable"
        )
        value["parameters"]["effect"] = planned
        if observed is not None:
            value["context"]["effect"] = observed
        return value

    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    _profile(a, None, receipt("aes-ecb-known-answer", "function-unavailable"))
    _profile(b, None, receipt("aes-ecb-known-answer"), receipt("hmac-known-answer"))
    args = ["--report", f"A={a}", "--report", f"B={b}"]
    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["matrix"]) == 2
    [(i, shared)] = [
        (i, row)
        for i, row in enumerate(data["matrix"])
        if row["scope"]["parameters"]["effect"] == "aes-ecb-known-answer"
    ]
    assert data["comparison"]["different"] == [i]
    assert "effect" not in shared["scope"]["context"]
    [a_result] = shared["profiles"]["A"]["outcomes"]
    [b_result] = shared["profiles"]["B"]["outcomes"]
    assert a_result["ckr"] == b_result["ckr"] == 0
    assert a_result["observed_context"]["effect"] == "function-unavailable"
    assert "effect" not in b_result["observed_context"]
    for mode in ([], ["--summary"]):
        assert main([*args, *mode]) == 0
        text = capsys.readouterr().out
        assert "function-unavailable" in text and "1 different" in text


def test_summary_retains_different_inventories_with_equal_counts_and_scoped_vendors(
    tmp_path, capsys
):
    from pkcs11_check.raw.types_std import CKM_SHA512
    from pkcs11_check.report.profile import main

    a, b = tmp_path / "a", tmp_path / "b"
    _profile(a, [SHA, VENDOR])
    _profile(b, [int(CKM_SHA512), VENDOR])
    assert main(["--summary", "--report", f"A={a}", "--report", f"B={b}"]) == 0
    text = capsys.readouterr().out
    assert "CKM_SHA256" in text and "CKM_SHA512" in text
    assert f"{hex(VENDOR)} (local to A)" in text and f"{hex(VENDOR)} (local to B)" in text


def test_summary_shows_single_input_conflicts_and_locates_missing_and_partial_results(
    tmp_path, capsys
):
    from pkcs11_check.report.profile import main

    a, b = tmp_path / "a", tmp_path / "b"
    good = _receipt(SHA, "CKM_SHA256")
    bad = _receipt(SHA, "CKM_SHA256", kind="mismatch")
    _profile(a, None, good, bad)
    assert main(["--summary", "--report", str(a)]) == 0
    text = capsys.readouterr().out
    assert "CKM_SHA256" in text and "conflicting attempts" in text
    assert " match " in text and " mismatch " in text
    _profile(b, [])
    args = ["--summary", "--report", f"A={a}", "--report", f"B={b}"]
    _profile(a, None, good)
    assert main(args) == 0
    text = capsys.readouterr().out
    assert "CKM_SHA256" in text and "B  unknown" in text
    _profile(b, [SHA], good)
    a.write_bytes(
        a.read_bytes()
        + b"".join(
            json.dumps(r).encode() + b"\n"
            for r in session(
                phase("setup"), phase("call", facts=[bad]), phase("teardown", "failed")
            )
        )
    )
    assert main(args) == 0
    text = capsys.readouterr().out
    assert "1 same" in text and " mismatch " in text and "partial=1/1" in text


def test_summary_distinguishes_table_slots_callable_fallbacks_and_unindexed_exports(
    tmp_path, capsys
):
    from pkcs11_check.report.profile import main

    class ExportModule(Module):
        def available_function_names(self):
            return super().available_function_names() | {"C_Sign", "C_DigestXof"}

    raw = []
    collect(ExportModule(*listing()), raw)
    native = capture(tmp_path / "report.jsonl", raw)
    args = ["--report", f"fixture={native}"]
    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    [snapshot] = data["coverage"]["fixture"]["inventories"]
    assert snapshot["function_table_entries"] == 3 and snapshot["null_entries"] == 1
    assert snapshot["callable_with_null_slot"] == ["C_Sign"]
    assert snapshot["callable_outside_selected_table"] == ["C_DigestXof", "C_GetInterface"]
    assert snapshot["callable_unindexed_exports"] == ["C_DigestXof"]
    assert snapshot["available_functions"] == 5
    assert data["coverage"]["fixture"]["observed_ids"] == 0
    for extra in ([], ["--summary"]):
        assert main([*args, *extra]) == 0
        text = capsys.readouterr().out
        assert "callable despite NULL slot: C_Sign" in text
        assert "callable outside selected table: C_DigestXof, C_GetInterface" in text
        assert "unindexed exports: C_DigestXof" in text


def test_the_functions_that_are_null_in_the_table_are_named(tmp_path, capsys):
    """The standard wants an entry that returns CKR_FUNCTION_NOT_SUPPORTED."""
    from pkcs11_check.report.profile import main

    class WithoutGaps(Module):
        def available_function_names(self):
            return super().available_function_names() | {"C_Sign"}

        def missing_function_list_names(self):
            return set()

    for name, module in (("gaps", Module), ("whole", WithoutGaps)):
        raw = []
        collect(module(*listing()), raw)
        args = ["--report", f"{name}={capture(tmp_path / f'{name}.jsonl', raw)}"]
        for extra in ([], ["--summary"]):
            assert main([*args, *extra]) == 0
            text = capsys.readouterr().out
            line = (
                "NULL in the function table, but the standard wants a function that returns "
                "CKR_FUNCTION_NOT_SUPPORTED: C_Sign"
            )
            assert (line in text) is (name == "gaps")
        assert main([*args, "--json"]) == 0
        [snapshot] = json.loads(capsys.readouterr().out)["coverage"][name]["inventories"]
        assert snapshot["null_functions"] == (["C_Sign"] if name == "gaps" else [])


def test_checked_operation_pairs_do_not_promote_round_trips_partial_or_legacy_oracles(
    tmp_path, capsys
):
    from pkcs11_check.report.profile import main

    def receipt(kind="match", method=None):
        value = _receipt(SHA, "CKM_SHA256", operation="C_Digest", kind=kind)
        if method is not None:
            value["parameters"]["check_method"] = method
        return value

    def append(path, value, teardown="passed"):
        with path.open("ab") as stream:
            for event in session(
                phase("setup"), phase("call", facts=[value]), phase("teardown", teardown)
            ):
                stream.write(json.dumps(event).encode() + b"\n")

    path = tmp_path / "synthetic.jsonl"
    _profile(path, [SHA], receipt(method="same_provider_round_trip"))
    append(path, receipt(method="independent_implementation"), "failed")
    append(path, receipt("mismatch", "known_answer"))
    append(path, receipt("rejected", "known_answer"))
    args = ["--report", f"fixture={path}"]

    def counts():
        assert main([*args, "--json"]) == 0
        data = json.loads(capsys.readouterr().out)
        assert data["profiles"]["fixture"]["source"]["invalid_observations"] == 0
        return data["coverage"]["fixture"]["operation_pairs"]

    assert counts() == {
        "measured": 1,
        "matched": 1,
        "independently_matched": 0,
        "round_trip_only": 1,
        "unclassified_match": 0,
        "mismatched": 1,
        "refused_or_rejected": 1,
        "partial": 1,
    }
    # An unlabeled historical match cannot establish independence or round-trip-only status.
    append(path, receipt())
    assert counts()["unclassified_match"] == 1 and counts()["round_trip_only"] == 0
    append(path, receipt(method="independent_implementation"))
    assert counts()["independently_matched"] == 1 and counts()["measured"] == 1
    assert main([*args, "--summary"]) == 0
    assert "1 independently matched, 0 round-trip only" in capsys.readouterr().out


def test_check_method_is_a_closed_recipe_field_not_an_observed_outcome():
    from pkcs11_check.core.characterization.observation import valid_observation

    value = _receipt(SHA, "CKM_SHA256")
    value["parameters"]["check_method"] = "known_answer"
    assert valid_observation(value)
    value["context"]["check_method"] = "known_answer"
    assert not valid_observation(value)
    del value["context"]["check_method"]
    value["parameters"]["check_method"] = "invented_method"
    assert not valid_observation(value)
    value["parameters"]["check_method"] = "public_invariant"
    value["oracle"] = None
    assert not valid_observation(value)
