"""Fresh-measurement profiles from exact native report occurrences."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from pkcs11_check.core.characterization.native_profile import (
    compare_profiles,
    format_profile,
    profile_report,
)

PROPERTY = "pkcs11_characterization_v2"
CASE = "testcases/characterization/probe_public_digest.py::test_sha256_abc_single"
SECOND = "testcases/characterization/probe_public_digest.py::test_sha384_abc_single"
ORDINARY = "testcases/conformance/probe_public_digest.py::test_ordinary"


def observation(comparison="match", *, mechanism="CKM_SHA256", ckr=0, behavior="returned"):
    return {
        "operation": "C_Digest",
        "mechanism": mechanism,
        "parameters": {
            "message_length": 3,
            "chunk_lengths": [],
            "output_buffer": "query_then_allocate",
        },
        "ckr": ckr,
        "behavior": behavior,
        "oracle": {"id": "public_sha_abc", "comparison": comparison} if comparison else None,
        "context": {
            "profile": "common",
            "fixture": "public_serial_session",
            "call_shape": "single",
            "advertised": True,
        },
    }


def phase(when, outcome="passed", *, node=CASE, facts=(), **kw):
    return {
        "$report_type": "TestReport",
        "nodeid": node,
        "when": when,
        "outcome": outcome,
        "user_properties": [[PROPERTY, x] for x in facts],
        **kw,
    }


def special(kind, **kw):
    return {"$report_type": kind, **kw}


def capture(path: Path, records: list[dict]) -> Path:
    path.write_bytes(b"".join(json.dumps(obj).encode() + b"\n" for obj in records))
    return path


def session(*records, closed=True):
    return [
        special("SessionStart"),
        *records,
        *([special("SessionFinish", exitstatus=0)] if closed else []),
    ]


def test_native_mismatch_and_refusal_are_passed_measurements(tmp_path: Path):
    mismatch = observation("mismatch")
    refusal = observation(None, ckr=0x54, behavior="refused")
    records = session(
        phase("setup"),
        phase("call", facts=[mismatch]),
        phase("teardown", facts=[mismatch]),
        phase("setup", node=SECOND),
        phase("call", node=SECOND, facts=[refusal]),
        phase("teardown", node=SECOND, facts=[refusal]),
        phase("call", node=ORDINARY, facts=[mismatch]),
    )
    path = capture(tmp_path / "report.jsonl", records)
    actual = profile_report(path)
    assert actual["source"]["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert actual["source"]["bytes"] == len(path.read_bytes())
    assert actual["source"]["session_complete"]
    assert [row["collection"] for row in actual["attempts"]] == ["passed", "passed"]
    assert [row["observations"] for row in actual["attempts"]] == [[mismatch], [refusal]]
    assert actual["attempts"][0]["phase_lines"]["call"] == 3
    assert "mismatch" in "\n".join(format_profile(actual))
    assert "refused" in "\n".join(format_profile(actual))
    assert "unsupported" not in "\n".join(format_profile(actual))


def test_saved_disposable_paths_match_only_exact_dedicated_names(tmp_path: Path):
    exact = "testcases/characterization_disposable/probe_kat.py::test_a"
    similar = "testcases/characterization_disposable_extra/probe_kat.py::test_a"
    nested = "testcases/conformance/characterization_disposable/probe_kat.py::test_a"
    records = session(
        *[
            r
            for node in (exact, similar, nested)
            for r in (
                phase("setup", node=node),
                phase("call", node=node, facts=[observation()]),
                phase("teardown", node=node),
            )
        ]
    )
    actual = profile_report(capture(tmp_path / "report.jsonl", records))
    assert [r["node"] for r in actual["attempts"]] == [exact]


def test_interrupted_retains_literal_and_does_not_borrow_teardown(tmp_path: Path):
    obj = observation()
    records = [
        special("IsolatedUnitReport", target="unit-a", attempt=0),
        *session(phase("setup"), phase("call", facts=[obj]), closed=False),
        special("TimeoutExpired"),
        special("IsolatedUnitReport", target="unit-b", attempt=0),
        *session(phase("teardown", facts=[obj])),
    ]
    path = capture(tmp_path / "report.jsonl", records)
    actual = profile_report(path)
    assert not actual["source"]["session_complete"]
    assert actual["source"]["lifecycle_records"]["TimeoutExpired"] == 1
    assert [row["collection"] for row in actual["attempts"]] == ["incomplete", "inconclusive"]
    first, second = actual["attempts"]
    assert first["observations"] == [obj]
    assert first["unit"] == {"target": "unit-a", "attempt": 0}
    assert second["observations"] == [] and first["segment"] != second["segment"]
    assert compare_profiles({"A": actual})[0]["profiles"]["A"]["partial"] == 1


def test_retry_skip_and_absent_evidence_stay_distinct(tmp_path: Path):
    data = session(
        phase("setup", "skipped"),
        phase("teardown"),
        phase("setup"),
        phase("call", "failed", facts=[observation()]),
        phase("teardown"),
        phase("setup"),
        phase("call"),
        phase("teardown"),
        phase("setup"),
        phase("call", facts=[observation()]),
        phase("teardown"),
    )
    actual = profile_report(capture(tmp_path / "report.jsonl", data), selected=[CASE, SECOND])
    assert [a["collection"] for a in actual["attempts"]] == [
        "skipped",
        "failed",
        "inconclusive",
        "passed",
    ]
    assert [len(a["observations"]) for a in actual["attempts"]] == [0, 1, 0, 1]
    assert actual["not_seen"] == [SECOND]


def test_wrapped_and_invalid_properties_never_contribute(tmp_path: Path):
    bad = observation()
    bad["context"]["pin"] = "do-not-export"
    contradict = observation("match", ckr=0x54)
    data = session(
        phase("setup"),
        phase("call", facts=[observation()], wasxfail="private-string"),
        phase("teardown"),
        phase("setup"),
        phase("call", facts=[bad, contradict]),
        phase("teardown"),
    )
    actual = profile_report(capture(tmp_path / "report.jsonl", data))
    assert [a["observations"] for a in actual["attempts"]] == [[], []]
    assert not {"private-string", "do-not-export"} & set(json.dumps(actual).split('"'))
    assert actual["source"]["invalid_observations"] == 2


def test_no_case_or_whole_report_cap_and_compact_exact_matrix(tmp_path: Path):
    big = special("CollectReport", value="s" * (1024 * 1024))
    records = session(*[big] * 17)
    quantity = 109
    records = (
        records[:-1]
        + [
            event
            for i in range(quantity)
            for event in (
                phase("setup", node=f"{CASE}[{i}]"),
                phase("call", node=f"{CASE}[{i}]", facts=[observation()]),
                phase("teardown", node=f"{CASE}[{i}]"),
            )
        ]
        + records[-1:]
    )
    sample = profile_report(capture(tmp_path / "large.jsonl", records))
    empty = profile_report(capture(tmp_path / "empty.jsonl", session()))
    assert sample["source"]["bytes"] > 16 * 1024**2
    assert len(sample["attempts"]) == quantity
    (row,) = compare_profiles({"sample": sample, "empty": empty})
    assert row["profiles"]["sample"]["recorded"] == {"match": quantity}
    assert row["profiles"]["empty"] is None


def test_real_pytest_and_native_shard_merge_feeds_saved_cli(tmp_path: Path):
    import os
    import subprocess
    import sys

    from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified
    from pkcs11_check.core.merge import merge_shard_dirs

    checkout = Path(__file__).resolve().parents[1]
    env = {
        **os.environ,
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONPATH": str(checkout / "src"),
    }
    source_dir = tmp_path / "characterization"
    source_dir.mkdir(parents=True)
    shards = []
    for i, receipt in enumerate(
        [
            observation("mismatch"),
            {
                **observation(None, ckr=0x54, behavior="refused"),
                "oracle": {"id": "public_sha_abc", "comparison": "not_applicable"},
            },
        ]
    ):
        source = source_dir / f"probe_synthetic_{i}.py"
        source.write_text(
            "def test_synthetic(record_property):\n"
            f"    record_property({PROPERTY!r}, {receipt!r})\n",
            encoding="utf-8",
        )
        shard = tmp_path / f"shard-{i}"
        shard.mkdir()
        report = shard / "report.jsonl"
        profile_pytest_ini = tmp_path / "isolated-profile.ini"
        profile_pytest_ini.write_text("[pytest]\n", encoding="utf-8")
        pytest_run = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-c",
                str(profile_pytest_ini),
                "--rootdir",
                str(tmp_path),
                "-p",
                "no:cacheprovider",
                "-p",
                "pytest_reportlog.plugin",
                "-p",
                "pytest_timeout",
                "-p",
                "pkcs11_check.plugin",
                "--report-log",
                str(report),
                str(source),
            ],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        assert pytest_run.returncode == 0, (pytest_run.stdout, pytest_run.stderr)
        assert [x["collection"] for x in profile_report(report)["attempts"]] == ["passed"]
        postprocess_jsonl_to_unified(report, shard / "results.json", run={"isolation": "none"})
        shards.append(shard)
    merged = tmp_path / "merged"
    merge_shard_dirs(shards, merged)
    cli = subprocess.run(
        [
            sys.executable,
            "-m",
            "pkcs11_check.report",
            "profile",
            "--report",
            f"fixture={merged / 'report.jsonl'}",
            "--results-json",
            f"fixture={merged / 'results.json'}",
            "--json",
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert cli.returncode == 0, (cli.stdout, cli.stderr)
    data = json.loads(cli.stdout)
    assert data["profiles"]["fixture"]["diagnostic_summary"]["reported_summary"]["passed"] == 2
    assert data["profiles"]["fixture"]["diagnostic_summary"]["binding"] == "unverified"
    (row,) = data["matrix"]
    assert row["profiles"]["fixture"]["recorded"] == {"mismatch": 1, "refused": 1}
    records = data["profiles"]["fixture"]["attempts"]
    assert all(r["collection"] == "inconclusive" for r in records)
    assert all(r["phases"] == {"call": "passed"} for r in records)
    assert all(len(r["observations"]) == 1 for r in records)
    assert data["profiles"]["fixture"]["source"]["phase_binding"] == "call-only"
    assert records[0]["segment"] != records[1]["segment"]


def test_same_bytes_under_two_labels_cannot_be_counted_twice(tmp_path: Path, capsys):
    from pkcs11_check.report.__main__ import main

    first = capture(tmp_path / "a.jsonl", session())
    second = capture(tmp_path / "b.jsonl", session())
    assert main(["profile", "--report", f"a={first}", "--report", f"b={second}", "--json"]) == 2
    assert "same exact report bytes" in capsys.readouterr().err


def test_unbound_merge_never_assembles_phases_from_different_shards(tmp_path: Path):
    # This byte sequence could be a valid session or a prefix from one shard
    # concatenated to a suffix from another. No offsets are preserved.
    path = capture(
        tmp_path / "report.jsonl",
        session(phase("setup"), phase("call", facts=[observation()]), phase("teardown")),
    )
    actual = profile_report(path, merged_unbound=True)
    (row,) = actual["attempts"]
    assert row["phases"] == {"call": "passed"}
    assert row["collection"] == "inconclusive"
    assert row["observations"] == [observation()]


def test_exact_context_values_and_return_codes_are_not_flattened(tmp_path: Path):
    first = {
        **observation(None),
        "operation": "C_GetMechanismInfo",
        "parameters": {},
        "context": {
            "fixture": "public_serial_session",
            "flags": 0x8000000000000000,
            "min_key_size": 0,
            "max_key_size": 0,
        },
    }
    second = {
        **first,
        "context": {**first["context"], "flags": 0},
    }
    paths = [
        capture(
            tmp_path / f"{name}.jsonl",
            session(phase("setup"), phase("call", facts=[fact]), phase("teardown")),
        )
        for name, fact in [("A", first), ("B", second)]
    ]
    (row,) = compare_profiles(
        {name: profile_report(p) for name, p in zip("AB", paths, strict=True)}
    )
    assert row["profiles"]["A"]["outcomes"][0]["observed_context"]["flags"] == 2**63
    assert row["profiles"]["B"]["outcomes"][0]["observed_context"]["flags"] == 0
    assert row["profiles"]["A"]["outcomes"][0]["ckr"] == 0


def test_duplicate_call_property_kept_once_but_other_attempt_is_not_deduplicated(tmp_path: Path):
    obj = observation()
    data = session(
        phase("setup"),
        phase("call", facts=[obj, obj]),
        phase("teardown", "failed", facts=[obj]),
        phase("setup"),
        phase("call", facts=[obj]),
        phase("teardown"),
    )
    actual = profile_report(capture(tmp_path / "report.jsonl", data))
    assert actual["source"]["duplicate_observations"] == 1
    assert [a["observations"] for a in actual["attempts"]] == [[obj], [obj]]
    assert [a["collection"] for a in actual["attempts"]] == ["failed", "passed"]
    (row,) = compare_profiles({"profile": actual})
    assert row["profiles"]["profile"]["recorded"] == {"match": 2}
    assert row["profiles"]["profile"]["partial"] == 1


def test_campaign_reporting_preserves_valid_inputs_when_companions_are_broken(
    tmp_path: Path, capsys
):
    from pkcs11_check.report.__main__ import main

    original = capture(
        tmp_path / "report.jsonl",
        session(phase("setup"), phase("call", facts=[observation("mismatch")]), phase("teardown")),
    )
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    result = main(
        [
            "profile",
            "--report",
            f"present={original}",
            "--results-json",
            f"present={broken}",
            "--report",
            f"absent={tmp_path / 'not-found.jsonl'}",
            "--json",
        ]
    )
    out = capsys.readouterr()
    assert result == 2  # A partial report is useful, not a fully successful command.
    payload = json.loads(out.out)
    assert payload["profiles"]["absent"] is None
    assert payload["profiles"]["present"]["source"]["phase_binding"] == "call-only"
    (row,) = payload["matrix"]
    assert row["profiles"]["absent"] is None
    assert row["profiles"]["present"]["recorded"] == {"mismatch": 1}
    assert [issue["artifact"] for issue in payload["input_errors"]] == [
        "results.json",
        "report.jsonl",
    ]


def test_cleanup_record_is_exact_and_independent_of_observed_call(tmp_path: Path):
    cleanup = {
        "kind": "fixture_cleanup",
        "fixture": "p11_public_raw_session",
        "operation": "close_session",
        "phase": "teardown",
        "parent_nodeid": CASE,
        "rv": 48,
        "outcome": "error",
        "error": "must not expose diagnostic text",
    }
    end = phase("teardown")
    end["user_properties"].append(
        [
            "pkcs11_process_observations",
            [cleanup, {**cleanup, "parent_nodeid": SECOND, "rv": 0, "outcome": "ok"}],
        ]
    )
    path = capture(
        tmp_path / "report.jsonl",
        session(phase("setup"), phase("call", facts=[observation("mismatch")]), end),
    )
    actual = profile_report(path)
    (row,) = actual["attempts"]
    assert row["collection"] == "passed" and row["observations"] == [observation("mismatch")]
    assert row["cleanup"] == [{"operation": "close_session", "ckr": 48, "outcome": "error"}]
    assert "must not expose" not in json.dumps(actual)
    assert "cleanup alert" in "\n".join(format_profile(actual))


def test_public_metadata_counters_are_exact_uint64_and_do_not_partition_scope(tmp_path: Path):
    original = {
        **observation(None),
        "operation": "C_GetTokenInfo",
        "mechanism": None,
        "parameters": {},
        "context": {
            "profile": "common",
            "cryptoki_major": 3,
            "cryptoki_minor": 1,
            "library_major": 1,
            "library_minor": 2,
            "hardware_major": 3,
            "hardware_minor": 4,
            "firmware_major": 5,
            "firmware_minor": 6,
            "slot_flags": 0,
            "token_flags": 2**63,
            "max_session_count": 2**64 - 1,
            "session_count": 0,
            "max_rw_session_count": 2**64 - 1,
            "rw_session_count": 1,
            "device_error": 0,
        },
    }
    changed = {**original, "context": {**original["context"], "token_flags": 42}}
    profiles = {
        name: profile_report(
            capture(
                tmp_path / f"{name}.jsonl",
                session(phase("setup"), phase("call", facts=[fact]), phase("teardown")),
            ),
        )
        for name, fact in [("A", original), ("B", changed)]
    }
    (row,) = compare_profiles(profiles)
    assert row["scope"]["context"] == {"profile": "common"}
    assert row["profiles"]["A"]["outcomes"][0]["observed_context"]["max_session_count"] == 2**64 - 1
    assert row["profiles"]["B"]["outcomes"][0]["observed_context"]["token_flags"] == 42
    for value in (True, -1, 2**64, "0"):
        bad = {**original, "context": {**original["context"], "session_count": value}}
        bad_profile = profile_report(
            capture(
                tmp_path / "invalid.jsonl",
                session(phase("setup"), phase("call", facts=[bad]), phase("teardown")),
            ),
        )
        assert bad_profile["source"]["invalid_observations"] == 1
        assert not bad_profile["attempts"][0]["observations"]


def test_crypto_shape_matrix_separates_inputs_but_not_reported_cts_variant(tmp_path: Path):
    first = {
        **observation("match"),
        "operation": "C_Encrypt",
        "mechanism": "CKM_AES_CTS",
        "parameters": {
            "key_bits": 128,
            "iv_length": 16,
            "cts_lengths": [32, 33],
            "output_buffer": "query_then_allocate",
        },
        "oracle": {"id": "nist-cbc-cts-public", "comparison": "match"},
        "context": {
            "profile": "disposable",
            "fixture": "disposable_serial_session",
            "call_shape": "sequence",
            "cts_variant": "CS2",
            "cts_aligned_mask": 3,
            "cts_unaligned_mask": 6,
            "completed_steps": 2,
        },
    }
    second = {
        **first,
        "context": {**first["context"], "cts_variant": "CS1", "cts_unaligned_mask": 1},
    }
    invalid = {**first, "context": {**first["context"], "cts_aligned_mask": 8}}
    adjacent_input = {**first, "parameters": {**first["parameters"], "key_bits": 192}}
    profile = profile_report(
        capture(
            tmp_path / "report.jsonl",
            session(
                *[
                    event
                    for obs in (first, second, invalid, adjacent_input)
                    for event in (phase("setup"), phase("call", facts=[obs]), phase("teardown"))
                ]
            ),
        )
    )
    assert profile["source"]["invalid_observations"] == 1
    matrix = compare_profiles({"A": profile})
    assert len(matrix) == 2  # Do not pool key widths.
    smaller = next(row for row in matrix if row["scope"]["parameters"]["key_bits"] == 128)
    assert smaller["scope"]["parameters"]["cts_lengths"] == [32, 33]
    assert "cts_variant" not in smaller["scope"]["context"]
    assert {o["observed_context"]["cts_variant"] for o in smaller["profiles"]["A"]["outcomes"]} == {
        "CS1",
        "CS2",
    }


def test_failed_calls_keep_only_receipts_first_recorded_in_exact_call_scope(tmp_path: Path):
    obj = {
        **observation(None),
        "operation": "C_OpenSession",
        "mechanism": None,
        "parameters": {"requested_serial": True},
    }
    records = [
        *session(phase("setup"), phase("call", "failed", facts=[obj]), phase("teardown")),
        # A property already attached to setup is not the call's measurement.
        *session(
            phase("setup", facts=[obj]), phase("call", "failed", facts=[obj]), phase("teardown")
        ),
        # A later unit/session cannot borrow the first worker's setup.
        special("IsolatedUnitReport", target="first", attempt=0),
        *session(phase("setup"), closed=False),
        special("IsolatedUnitReport", target="second", attempt=0),
        *session(phase("call", "failed", facts=[obj]), phase("teardown")),
        # A different measured node in the same unit cannot borrow setup.
        *session(phase("setup"), phase("call", "failed", node=SECOND, facts=[obj])),
        # A strict expected failure still must not contribute.
        *session(phase("setup"), phase("call", "failed", facts=[obj], wasxfail="synthetic")),
        # Worker died before a call record; no receipt can be reconstructed.
        *session(phase("setup"), special("TimeoutExpired"), closed=False),
    ]
    path = capture(tmp_path / "report.jsonl", records)
    actual = profile_report(path)
    assert actual["attempts"][0]["collection"] == "failed"
    assert actual["attempts"][0]["observations"] == [obj]
    assert all(not a["observations"] for a in actual["attempts"][1:])
    assert actual["attempts"][-1]["collection"] == "incomplete"
    (row,) = compare_profiles({"A": actual})
    assert row["profiles"]["A"]["partial"] == 1
    assert not any(r["observations"] for r in profile_report(path, merged_unbound=True)["attempts"])


def test_known_signature_context_shape_is_explicit(tmp_path: Path):
    outside = {
        **observation(None),
        "operation": "C_Verify",
        "mechanism": "CKM_EDDSA",
        "parameters": {
            "key_usage": "verify",
            "context_length": 0,
            "mechanism_parameters": "explicit",
        },
        "oracle": {"id": "public-eddsa-reference", "comparison": "not_applicable"},
        "behavior": "rejected",
        "ckr": 0xC0,
    }
    omitted = {
        **outside,
        "parameters": {**outside["parameters"], "mechanism_parameters": "null"},
    }
    path = capture(
        tmp_path / "report.jsonl",
        session(
            *[
                event
                for obs in (outside, omitted)
                for event in (phase("setup"), phase("call", facts=[obs]), phase("teardown"))
            ]
        ),
    )
    matrix = compare_profiles({"A": profile_report(path)})
    assert len(matrix) == 2  # Explicit empty context and absence not interchangeable.
    assert {row["scope"]["parameters"]["mechanism_parameters"] for row in matrix} == {
        "explicit",
        "null",
    }


def test_key_workflow_target_and_effect_are_exact_planned_scope(tmp_path: Path):
    derived = {
        **observation("match"),
        "operation": "C_DeriveKey",
        "mechanism": "CKM_SP800_108_COUNTER_KDF",
        "parameters": {
            "target_key_bits": 128,
            "key_encoding": "aes",
            "effect": "aes-ecb-known-answer",
        },
        "oracle": {"id": "public-derive-and-use-oracle", "comparison": "match"},
        "context": {"profile": "disposable", "completed_steps": 2},
    }
    metadata_only = {
        **derived,
        "parameters": {**derived["parameters"], "effect": "public-attributes"},
    }
    data = session(
        *[
            event
            for obs in (derived, metadata_only)
            for event in (phase("setup"), phase("call", facts=[obs]), phase("teardown"))
        ]
    )
    saved = profile_report(capture(tmp_path / "report.jsonl", data))
    matrix = compare_profiles({"A": saved})
    assert len(matrix) == 2  # A use oracle and public attribute check are separate.
    for row in matrix:
        assert row["scope"]["parameters"]["target_key_bits"] == 128
        assert "completed_steps" not in row["scope"]["context"]
        assert row["profiles"]["A"]["outcomes"][0]["observed_context"]["completed_steps"] == 2


def test_key_attribute_readback_cannot_be_a_planned_parameter(tmp_path: Path):
    original = {
        **observation("match"),
        "operation": "C_GetAttributeValue",
        "mechanism": None,
        "parameters": {"target_key_bits": 128, "effect": "public-attributes"},
        "context": {
            "profile": "disposable",
            "observed_key_bits": 128,
            "observed_key_type": 0x1F,
            "observed_token": False,
            "observed_sensitive": True,
            "observed_extractable": False,
        },
    }
    different = {**original, "context": {**original["context"], "observed_sensitive": False}}
    misplaced = {**original, "parameters": {**original["parameters"], "observed_key_bits": 128}}
    data = session(
        *[
            event
            for obs in (original, different, misplaced)
            for event in (phase("setup"), phase("call", facts=[obs]), phase("teardown"))
        ]
    )
    view = profile_report(capture(tmp_path / "report.jsonl", data))
    assert view["source"]["invalid_observations"] == 1
    (row,) = compare_profiles({"A": view})
    assert row["scope"]["context"] == {"profile": "disposable"}
    assert {
        o["observed_context"]["observed_sensitive"] for o in row["profiles"]["A"]["outcomes"]
    } == {True, False}
