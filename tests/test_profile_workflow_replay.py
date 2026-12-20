"""Interoperability doubles replayed through the real offline Profile entry point."""

from __future__ import annotations

import json

from pkcs11_check.report.profile import main
from tests.test_characterization_native_profile import capture, phase, session
from tests.test_profile_key_agreement import _exercise as agreement
from tests.test_profile_key_generation import _exercise as generation
from tests.test_profile_object_lifecycle import _exercise as lifecycle
from tests.test_profile_rsa_transport import _exercise as transport

_PREFIX = "src/pkcs11_check/testcases/characterization_disposable/"


def _save(path, monkeypatch, *, contrast):
    _, gen = generation("verify-refusal" if contrast else "ok")
    _, agree = agreement("P-384")
    _, life = lifecycle("wrong-copy-use" if contrast else "ok")
    _, wrap = transport(monkeypatch, "wrap", "pkcs", "refused" if contrast else "normal")
    results = {
        "probe_key_generation.py::test_generated_secret_key_workflow[generic]": gen,
        "probe_key_agreement.py::test_ec_agreement_public_effect[P-384]": agree,
        "probe_object_lifecycle.py::test_owned_session_aes_lifecycle": life,
        "probe_rsa_transport.py::test_rsa_key_transport[wrap-pkcs]": wrap,
    }
    phases = []
    for case, rows in results.items():
        node = _PREFIX + case
        phases.extend((phase("setup", node=node), phase("call", node=node, facts=rows)))
        phases.append(phase("teardown", node=node))
    capture(path, session(*phases))
    return list(results.values())


def test_complete_workflows_survive_offline_replay_with_check_identity(
    tmp_path, monkeypatch, capsys
):
    args = []
    expected = {}
    for label, contrast in (("control", False), ("contrast", True)):
        path = tmp_path / f"{label}.jsonl"
        expected[label] = _save(path, monkeypatch, contrast=contrast)
        args.extend(("--report", f"{label}={path}"))

    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["input_errors"] == []
    for label, rows in expected.items():
        profile = data["profiles"][label]
        assert profile["source"]["invalid_observations"] == 0
        assert [a["observations"] for a in profile["attempts"]] == rows
        assert all(a["collection"] == "passed" for a in profile["attempts"])
    # A refused wrap must compare to the same wrap, not to an absent recipe.
    (wrap,) = [row for row in data["matrix"] if row["scope"]["operation"] == "C_WrapKey"]
    assert wrap["profiles"]["control"]["recorded"] == {"match": 1}
    assert wrap["profiles"]["contrast"]["recorded"] == {"rejected": 1}
    assert data["coverage"]["control"]["operation_pairs"]["independently_matched"] > 0
    assert data["coverage"]["control"]["operation_pairs"]["round_trip_only"] > 0
    for extra in ([], ["--summary"]):
        assert main([*args, *extra]) == 0
        text = capsys.readouterr().out
        assert "C_WrapKey" in text and "CKM_RSA_PKCS" in text
        assert "CKR=0x69" in text  # CKR_KEY_NOT_WRAPPABLE, separate from collection.
