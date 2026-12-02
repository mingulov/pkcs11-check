"""Durability probe theme: orphan adoption, channel,
collection, consumed-marker, flush-commit, eager registration + tops.

Split verbatim from ``test_call_counters_durability.py``: probe lifecycle
tests plus shared-fakes imports only (no probe-exclusive helpers exist —
every helper the moved classes use is referenced from other themes too,
so all of them live in ``tests/_durability_fakes.py``).
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from pkcs11_check.core import call_counters
from pkcs11_check.core import counters_schema as schema
from pkcs11_check.core._jsonl_extract import extract_call_counters_from_jsonl
from tests._counters_fixtures import _session_record
from tests._durability_fakes import (
    _RUN,
    _UUID_A,
    _UUID_B,
    _broken_writer,
    _collect_crashed88,
    _counts_block,
    _coverage_payload,
    _dead_pid_with_birth,
    _fake_popen_factory,
    _lost_key,
    _marker,
    _plant_probe_orphan,
    _plant_probe_tmp,
    _plant_producer,
    _probe_tmp_payload,
    _probeid_identity,
    _read_sidecar,
    _record_calls,
    _test_entry,
    _test_report,
    _write_jsonl,
    patch_durability,
)
from tests._durability_fakes import disengaged as disengaged
from tests._durability_fakes import engaged as engaged

# NOTE: the `X as X` fixture imports above are deliberate
# re-exports — they must be module-level names so pytest injects them
# into the test params below. (isort keeps as-imports split.)


# --------------------------------------------------------------------------
# Probe channel: seqno receipts, sidecar fallback, flush-then-delete
# --------------------------------------------------------------------------


class TestProbeChannel:
    def test_seq_numbers_are_process_unique(self, engaged: Path) -> None:
        first = call_counters.assign_probe_seq()
        second = call_counters.assign_probe_seq()
        assert (first, second) == (0, 1)

    def test_coverage_with_valid_receipt_folds_and_records(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / "probe-0.json"
        sidecar.write_text(json.dumps({"stale": True}), encoding="utf-8")
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 4]],
                    receipt={"worker_uuid": _UUID_A, "probe_seq": seq},
                )
            ),
            encoding="utf-8",
        )
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert call_counters.serialize_current()["total_calls"] == 4
        assert call_counters.current_receipts() == [{"worker_uuid": _UUID_A, "probe_seq": seq}]
        assert not sidecar.exists(), "flush-then-delete: sidecar goes after commit"

    def test_coverage_without_receipt_folds_legacy(self, engaged: Path, tmp_path: Path) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text(json.dumps(_coverage_payload([["C_Login", 0, 3]])), encoding="utf-8")
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=None) == "folded"
        assert call_counters.serialize_current()["total_calls"] == 3
        assert call_counters.current_receipts() == []

    def test_coverage_with_wrong_seq_rejects_counts(self, engaged: Path, tmp_path: Path) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 4]],
                    receipt={"worker_uuid": _UUID_A, "probe_seq": seq + 99},
                )
            ),
            encoding="utf-8",
        )
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=None) == "lost"
        assert call_counters.serialize_current()["total_calls"] == 0
        assert call_counters.current_receipts() == []

    def test_torn_coverage_falls_back_to_probe_sidecar_partial(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        sidecar = tmp_path / "probe-1.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Login", 0, 6]],
                }
            ),
            encoding="utf-8",
        )
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "partial"
        assert call_counters.serialize_current()["total_calls"] == 6
        # Partial evidence never earns a folded receipt: the receipt is
        # suppressed, and the caller flags the loss via note_lost_probe.
        assert call_counters.current_receipts() == []
        assert not sidecar.exists()

    def test_fallback_replays_probe_tmp_return(self, engaged: Path, tmp_path: Path) -> None:
        """#88R3F1: the live fallback replays a complete probe tmp.

        The child is reaped before ingest (quiescent by construction),
        so its orphan tmp replays returns-only onto the sidecar rows;
        both files go only after the parent checkpoint succeeds.
        """
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        sidecar = tmp_path / "probe-1.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", None, 1]],
                }
            ),
            encoding="utf-8",
        )
        tmp = tmp_path / "probe-1.json.tmp-999"
        tmp.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                }
            ),
            encoding="utf-8",
        )
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "partial"
        block = call_counters.serialize_current()
        assert block["total_calls"] == 1
        leaves = [
            bucket["by_fn"]["C_Digest"]
            for bucket in block["by_module"]["m"]["buckets"].values()
            if "C_Digest" in bucket["by_fn"]
        ]
        assert len(leaves) == 1
        assert leaves[0]["by_rv"] == {"0": {"name": "CKR_OK", "count": 1}}, leaves[0]
        assert not sidecar.exists()
        assert not tmp.exists()

    def test_lost_branch_retains_baseless_complete_tmp(self, engaged: Path, tmp_path: Path) -> None:
        """#88R3F1: no baseline keeps a complete tmp for forensics."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        sidecar = tmp_path / "probe-9.json"
        tmp = _plant_probe_tmp(sidecar, _probe_tmp_payload(_UUID_B, seq, [["m", "C_Digest", 0, 1]]))
        with pytest.warns(UserWarning, match="retained"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "lost"
        assert tmp.exists()

    def test_fallback_foreign_parent_is_lost_and_retained(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R7-3: live ingest never absorbs a foreign-parent sidecar."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        sidecar = tmp_path / "probe-11.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                    "parent_uuid": "f" * 32,
                    "run_id": "R-foreign",
                    "unit": "b.py",
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="contradict"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "lost"
        assert call_counters.serialize_current()["total_calls"] == 0
        assert sidecar.exists()

    def test_fallback_foreign_run_is_lost_and_retained(self, engaged: Path, tmp_path: Path) -> None:
        """#88R7-3: live ingest never absorbs a foreign-run sidecar."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        parent = call_counters.get_worker_uuid()
        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        sidecar = tmp_path / "probe-12.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                    "parent_uuid": parent,
                    "run_id": "R-foreign",
                    "unit": "a.py",
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="contradict"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "lost"
        assert call_counters.serialize_current()["total_calls"] == 0
        assert sidecar.exists()

    def test_mark_probe_consumed_rejects_param_content_clash(self, tmp_path: Path) -> None:
        """#88R7-3: a marker never names one parent with another's body."""
        from pkcs11_check.core._counters_durability import CounterPersistenceError

        pid, birth = _dead_pid_with_birth()
        sidecar = _plant_probe_orphan(
            tmp_path,
            parent_uuid=_UUID_A,
            seq=3,
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        with pytest.raises(CounterPersistenceError, match="contradict"):
            durability.mark_probe_consumed(sidecar, parent_uuid="f" * 32)
        assert sidecar.exists()

    def test_commit_foreign_sidecar_retained_on_coverage_path(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R8-3: the folded path never marks a foreign body as consumed."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / "probe-13.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                    "parent_uuid": "f" * 32,
                }
            ),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 4]],
                    receipt={"worker_uuid": _UUID_A, "probe_seq": seq},
                )
            ),
            encoding="utf-8",
        )
        real_unlink = os.unlink

        def _failing_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if str(path).endswith(sidecar.name):
                raise PermissionError("injected unlink EPERM")
            return real_unlink(path, *args, **kwargs)

        monkeypatch.setattr(os, "unlink", _failing_unlink)
        with pytest.warns(UserWarning, match="contradict"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert call_counters.serialize_current()["total_calls"] == 4
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_commit_unreadable_sidecar_retained_on_coverage_path(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R8-3: an unreadable commit body is retained, never renamed blind."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / "probe-14.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                }
            ),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 4]],
                    receipt={"worker_uuid": _UUID_A, "probe_seq": seq},
                )
            ),
            encoding="utf-8",
        )
        real_unlink = os.unlink
        real_open = open

        def _failing_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if str(path).endswith(sidecar.name):
                raise PermissionError("injected unlink EPERM")
            return real_unlink(path, *args, **kwargs)

        def _eperm_sidecar(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) == str(sidecar):
                raise OSError("injected sidecar EPERM")
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr(os, "unlink", _failing_unlink)
        monkeypatch.setattr("builtins.open", _eperm_sidecar)
        with pytest.warns(UserWarning, match="unreadable"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_commit_mismatched_child_retained_on_coverage_path(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R9-3: a sidecar stamped for another child is never marked."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        parent = call_counters.get_worker_uuid()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                    "parent_uuid": parent,
                }
            ),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 4]],
                    receipt={"worker_uuid": _UUID_A, "probe_seq": seq},
                )
            ),
            encoding="utf-8",
        )
        real_unlink = os.unlink

        def _failing_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if str(path).endswith(sidecar.name):
                raise PermissionError("injected unlink EPERM")
            return real_unlink(path, *args, **kwargs)

        monkeypatch.setattr(os, "unlink", _failing_unlink)
        with pytest.warns(UserWarning, match="contradict"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_commit_unstamped_counters_retained_under_receipt(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R9-3: evidence-shaped but unstamped bodies stay for adjudication."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps({"counters": [["m", "C_Digest", 0, 1]]}),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 4]],
                    receipt={"worker_uuid": _UUID_A, "probe_seq": seq},
                )
            ),
            encoding="utf-8",
        )
        real_unlink = os.unlink

        def _failing_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if str(path).endswith(sidecar.name):
                raise PermissionError("injected unlink EPERM")
            return real_unlink(path, *args, **kwargs)

        monkeypatch.setattr(os, "unlink", _failing_unlink)
        with pytest.warns(UserWarning, match="receipt|unstamped|attribut"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_commit_loss_only_body_retained_under_receipt(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R10-3: a loss-only body is evidence, not payload-free."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps({"counters": [], "probes_lost": 1}),
            encoding="utf-8",
        )
        rewrite = sidecar.with_name(f"{sidecar.name}.tmp-4242")
        rewrite.write_text(
            json.dumps({"counters": [["m", "C_Digest", 0, 1]]}),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 4]],
                    receipt={"worker_uuid": _UUID_A, "probe_seq": seq},
                )
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="evidence but no receipt"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert rewrite.exists(), "retiring the body must not co-delete its rewrite"
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_legacy_subsumed_lossless_retires(self, engaged: Path, tmp_path: Path) -> None:
        """#88R10-4a: exit coverage proved to subsume a stamped body retires it."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                }
            ),
            encoding="utf-8",
        )
        rewrite = sidecar.with_name(f"{sidecar.name}.tmp-4242")
        rewrite.write_text(
            json.dumps({"counters": [["m", "C_Digest", 0, 1]]}),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1], ["m", "C_Login", 0, 4]])),
            encoding="utf-8",
        )
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert call_counters.serialize_current()["total_calls"] == 5
        assert not sidecar.exists()
        assert not rewrite.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    @pytest.mark.parametrize("covered", [True, False])
    def test_legacy_subsumed_keyed_retires_and_absorbs(
        self, engaged: Path, tmp_path: Path, covered: bool
    ) -> None:
        """#88R10-4a: subsumed keyed losses absorb with the coverage (union)."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        key = {"parent_uuid": "c" * 32, "probe_seq": 7}
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                    "lost_keys": [key],
                }
            ),
            encoding="utf-8",
        )
        cov_payload = _coverage_payload([["m", "C_Digest", 0, 1]])
        if covered:
            cov_payload["lost_keys"] = [key]
        cov = tmp_path / "cov.json"
        cov.write_text(json.dumps(cov_payload), encoding="utf-8")
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert not sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []
        on_disk = _read_sidecar()
        assert key in on_disk.get("lost_keys", [])

    def test_legacy_scalar_body_retained(self, engaged: Path, tmp_path: Path) -> None:
        """#88R10-4a: a subsumed-shaped body with an unkeyed scalar retains."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                    "probes_lost": 1,
                }
            ),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="may double-count the overlap"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_legacy_nonsubset_retained(self, engaged: Path, tmp_path: Path) -> None:
        """#88R10-4a: a stamped body the exit coverage does not subsume retains."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 5]],
                }
            ),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="may double-count the overlap"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_legacy_seq_mismatch_retained_quietly(self, engaged: Path, tmp_path: Path) -> None:
        """#88R10-4a: a stamped body for another probe retains (no overlap)."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq + 100,
                    "counters": [["m", "C_Digest", 0, 1]],
                }
            ),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning) as record:
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert any("legacy-quiet coverage" in str(w.message) for w in record.list)
        assert not any("double-count" in str(w.message) for w in record.list)
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_legacy_malformed_keys_retained(self, engaged: Path, tmp_path: Path) -> None:
        """#88R10-4a: stated-but-unparseable loss keys fail closed."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                    "lost_keys": "garbage",
                }
            ),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="may double-count the overlap"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_legacy_swap_between_absorb_and_commit_retained(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R10-4a: the commit re-proves subsumption against a fresh read."""
        import pkcs11_check.testcases._probes.runner as runner_mod
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        first = {
            "worker_uuid": _UUID_B,
            "probe_seq": seq,
            "counters": [["m", "C_Digest", 0, 1]],
        }
        swapped = {
            "worker_uuid": "c" * 32,
            "probe_seq": seq,
            "counters": [["m", "C_Digest", 0, 9]],
        }
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(json.dumps(first), encoding="utf-8")
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        real_read = runner_mod._read_probe_json
        state = {"sidecar_reads": 0}

        def _swapping_read(path: Any) -> Any:
            if str(path) == str(sidecar):
                state["sidecar_reads"] += 1
                if state["sidecar_reads"] > 1:
                    return dict(swapped)
            return real_read(path)

        monkeypatch.setattr(runner_mod, "_read_probe_json", _swapping_read)
        with pytest.warns(UserWarning, match="may double-count the overlap"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_legacy_foreign_body_keys_not_absorbed(self, engaged: Path, tmp_path: Path) -> None:
        """#88R10-4a: a clashing body contributes no keys to the ingest."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        parent = call_counters.get_worker_uuid()
        seq = call_counters.assign_probe_seq()
        key = {"parent_uuid": "c" * 32, "probe_seq": 7}
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                    "lost_keys": [key],
                    "parent_uuid": "d" * 32,
                }
            ),
            encoding="utf-8",
        )
        assert parent != "d" * 32
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="contradicts the launcher"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []
        on_disk = _read_sidecar()
        assert key not in on_disk.get("lost_keys", [])

    def test_commit_stated_empty_mismatch_retained_with_tmp(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R11-3: a stated receipt validates even on a payload-free body."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps({"worker_uuid": "c" * 32, "probe_seq": seq, "counters": []}),
            encoding="utf-8",
        )
        rewrite = sidecar.with_name(f"{sidecar.name}.tmp-4242")
        rewrite.write_text(
            json.dumps({"counters": [["m", "C_Digest", 0, 1]]}),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 4]],
                    receipt={"worker_uuid": _UUID_A, "probe_seq": seq},
                )
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="contradicts the absorbed receipt"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert rewrite.exists(), "a foreign rewrite never deletes unvalidated"
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_commit_stated_empty_match_proceeds(self, engaged: Path, tmp_path: Path) -> None:
        """#88R11-3: a matching receipt on debris still retires (R3 subsumed)."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps({"worker_uuid": _UUID_B, "probe_seq": seq, "counters": []}),
            encoding="utf-8",
        )
        rewrite = sidecar.with_name(f"{sidecar.name}.tmp-4242")
        rewrite.write_text(
            json.dumps({"counters": [["m", "C_Digest", 0, 1]]}),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 4]],
                    receipt={"worker_uuid": _UUID_B, "probe_seq": seq},
                )
            ),
            encoding="utf-8",
        )
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert not sidecar.exists()
        assert not rewrite.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_legacy_stated_empty_mismatch_retained(self, engaged: Path, tmp_path: Path) -> None:
        """#88R11-3: legacy-quiet mismatch retains a stated empty body + tmp."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps({"worker_uuid": _UUID_B, "probe_seq": seq + 9, "counters": []}),
            encoding="utf-8",
        )
        rewrite = sidecar.with_name(f"{sidecar.name}.tmp-4242")
        rewrite.write_text(
            json.dumps({"counters": [["m", "C_Digest", 0, 1]]}),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="legacy-quiet coverage"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert rewrite.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_legacy_stated_empty_match_retires(self, engaged: Path, tmp_path: Path) -> None:
        """#88R11-3: a seq-matching empty body retires by vacuous subsumption."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps({"worker_uuid": _UUID_B, "probe_seq": seq, "counters": []}),
            encoding="utf-8",
        )
        rewrite = sidecar.with_name(f"{sidecar.name}.tmp-4242")
        rewrite.write_text(
            json.dumps({"counters": [["m", "C_Digest", 0, 1]]}),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert not sidecar.exists()
        assert not rewrite.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_legacy_keys_growth_between_absorb_and_commit_retained(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R11-4: a key that landed after absorb is never retired."""
        import pkcs11_check.testcases._probes.runner as runner_mod
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        key1 = {"parent_uuid": "c" * 32, "probe_seq": 7}
        key2 = {"parent_uuid": "d" * 32, "probe_seq": 8}
        first = {
            "worker_uuid": _UUID_B,
            "probe_seq": seq,
            "counters": [],
            "lost_keys": [key1],
        }
        swapped = {
            "worker_uuid": _UUID_B,
            "probe_seq": seq,
            "counters": [],
            "lost_keys": [key1, key2],
        }
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(json.dumps(first), encoding="utf-8")
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        real_read = runner_mod._read_probe_json
        state = {"sidecar_reads": 0}

        def _swapping_read(path: Any) -> Any:
            if str(path) == str(sidecar):
                state["sidecar_reads"] += 1
                if state["sidecar_reads"] > 1:
                    return dict(swapped)
            return real_read(path)

        monkeypatch.setattr(runner_mod, "_read_probe_json", _swapping_read)
        with pytest.warns(UserWarning, match="may double-count the overlap"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_legacy_child_swap_between_absorb_and_commit_retained(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R12-2: same rows from another child is another execution."""
        import pkcs11_check.testcases._probes.runner as runner_mod
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        key1 = {"parent_uuid": "c" * 32, "probe_seq": 7}
        rows = [["m", "C_Digest", 0, 1]]
        first = {
            "worker_uuid": _UUID_B,
            "probe_seq": seq,
            "counters": [list(row) for row in rows],
            "lost_keys": [key1],
        }
        swapped = {
            "worker_uuid": "e" * 32,
            "probe_seq": seq,
            "counters": [list(row) for row in rows],
            "lost_keys": [key1],
        }
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(json.dumps(first), encoding="utf-8")
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        real_read = runner_mod._read_probe_json
        state = {"sidecar_reads": 0}

        def _swapping_read(path: Any) -> Any:
            if str(path) == str(sidecar):
                state["sidecar_reads"] += 1
                if state["sidecar_reads"] > 1:
                    return dict(swapped)
            return real_read(path)

        monkeypatch.setattr(runner_mod, "_read_probe_json", _swapping_read)
        with pytest.warns(UserWarning, match="may double-count the overlap"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []
        on_disk = _read_sidecar()
        assert {"worker_uuid": _UUID_B, "probe_seq": seq} in on_disk.get("consumed_probes", [])

    def test_legacy_keys_shrinkage_retires_absorbed_superset(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R11-4: a commit key set within the absorbed set retires."""
        import pkcs11_check.testcases._probes.runner as runner_mod
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        key1 = {"parent_uuid": "c" * 32, "probe_seq": 7}
        key2 = {"parent_uuid": "d" * 32, "probe_seq": 8}
        first = {
            "worker_uuid": _UUID_B,
            "probe_seq": seq,
            "counters": [],
            "lost_keys": [key1, key2],
        }
        swapped = {
            "worker_uuid": _UUID_B,
            "probe_seq": seq,
            "counters": [],
            "lost_keys": [key1],
        }
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(json.dumps(first), encoding="utf-8")
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        real_read = runner_mod._read_probe_json
        state = {"sidecar_reads": 0}

        def _swapping_read(path: Any) -> Any:
            if str(path) == str(sidecar):
                state["sidecar_reads"] += 1
                if state["sidecar_reads"] > 1:
                    return dict(swapped)
            return real_read(path)

        monkeypatch.setattr(runner_mod, "_read_probe_json", _swapping_read)
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert not sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []
        on_disk = _read_sidecar()
        assert key1 in on_disk.get("lost_keys", [])
        assert key2 in on_disk.get("lost_keys", [])

    def test_legacy_proved_absorb_records_consumed_receipt(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R11-4: a proved legacy absorption rides a consumed receipt."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                }
            ),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert not sidecar.exists()
        on_disk = _read_sidecar()
        assert {"worker_uuid": _UUID_B, "probe_seq": seq} in on_disk.get("consumed_probes", [])

    def test_legacy_double_fault_no_double_fold(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R11-4: delete+mark failure still suppresses via consumed receipt."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        writer_pid, _ = _dead_pid_with_birth()
        sidecar = engaged / f"probe-{call_counters.get_worker_uuid()[:8]}-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", 0, 1]],
                    "pid": writer_pid,
                }
            ),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Digest", 0, 1]])),
            encoding="utf-8",
        )
        real_unlink = os.unlink
        real_replace = os.replace

        def _failing_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if str(path).endswith(sidecar.name):
                raise PermissionError("injected unlink EPERM")
            return real_unlink(path, *args, **kwargs)

        def _failing_replace(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
            if str(src).endswith(sidecar.name):
                raise PermissionError("injected replace EPERM")
            return real_replace(src, dst, *args, **kwargs)

        monkeypatch.setattr(os, "unlink", _failing_unlink)
        monkeypatch.setattr(os, "replace", _failing_replace)
        with pytest.raises(durability.CounterPersistenceError):
            ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar)
        assert sidecar.exists()
        monkeypatch.setattr(os, "unlink", real_unlink)
        monkeypatch.setattr(os, "replace", real_replace)
        pid, birth = _dead_pid_with_birth()
        registries = list((engaged / "registrations").glob("*.json"))
        assert len(registries) == 1
        content = json.loads(registries[0].read_text(encoding="utf-8"))
        content["pid"] = pid
        # Birth 0 on unverifiable platforms, like register_worker writes
        # (a null birth_token is not a valid registry).
        content["birth_token"] = birth if birth is not None else 0
        registries[0].write_text(json.dumps(content), encoding="utf-8")
        call_counters.reset_for_tests()
        records = _collect_crashed88(engaged, tmp_path / "child.jsonl")
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 1, "consumed receipt suppresses the copy"
        assert not sidecar.exists()

    def test_covered_orphan_holds_its_keys(self, engaged: Path, tmp_path: Path) -> None:
        """#88R11-4 as amended by #88R43-F10g: covered-but-unpublished rows hold.

        #88R43-F10g justification: the suppressed C_Digest row is published
        nowhere -- the session and the sidecar checkpoint carry C_Login only
        and no staging exists -- so the covered suppression holds loudly (F10
        voice, evidence retained, nothing published) instead of consuming the
        orphan while its advance past the recorded version publishes nowhere.
        Keys no longer union here: the hold heals nothing.
        """
        import warnings

        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, fn="C_Login"),
            receipts=[{"worker_uuid": _UUID_B, "probe_seq": 0}],
        )
        new_key = {"parent_uuid": "c" * 32, "probe_seq": 7}
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_probeid_identity(_UUID_A),
            lost_keys=[new_key],
            pid=pid,
            birth=birth,
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    pid,
                    _counts_block(5, fn="C_Login"),
                    extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        texts = [str(item.message) for item in seen]
        assert any(
            "unpublished by the checkpoint" in text and "C_Digest" in text for text in texts
        ), texts
        assert records == [], "the hold publishes nothing -- no partial"
        assert orphan.exists(), "the held orphan survives"
        assert planted["sidecar"].exists(), "its parent holds with it"
        child_records = [
            json.loads(line) for line in child.read_text(encoding="utf-8").strip().splitlines()
        ]
        assert len(child_records) == 4, "the child gains no claim"
        for record in child_records:
            for module_block in record.get("by_module", {}).values():
                for bucket_block in module_block.get("buckets", {}).values():
                    assert "C_Digest" not in bucket_block.get("by_fn", {}), (
                        "anti-double-fold pin preserved as absence: "
                        "the suppressed row folds nowhere"
                    )

    def test_commit_legacy_silence_still_marks(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R9-3: legacy-quiet coverage still retires its legacy sidecar."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-aaaaaaaa-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps({"counters": [["m", "C_Digest", 0, 1]]}),
            encoding="utf-8",
        )
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(_coverage_payload([["m", "C_Login", 0, 4]])),
            encoding="utf-8",
        )
        real_unlink = os.unlink

        def _failing_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if str(path).endswith(sidecar.name):
                raise PermissionError("injected unlink EPERM")
            return real_unlink(path, *args, **kwargs)

        monkeypatch.setattr(os, "unlink", _failing_unlink)
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "folded"
        assert not sidecar.exists()
        assert len(list(tmp_path.glob("probe-consumed-*.json"))) == 1

    def test_commit_reread_swap_retained(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R9-3: a sidecar swapped between ingest and commit is retained."""
        import pkcs11_check.testcases._probes.runner as runner_mod
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        call_counters.ensure_registered()
        parent = call_counters.get_worker_uuid()
        seq = call_counters.assign_probe_seq()
        sidecar = tmp_path / f"probe-bbbbbbbb-{seq}-feedface.json"
        first = {
            "worker_uuid": _UUID_B,
            "probe_seq": seq,
            "counters": [["m", "C_Digest", 0, 1]],
            "parent_uuid": parent,
        }
        swapped = {
            "worker_uuid": "c" * 32,
            "probe_seq": seq,
            "counters": [["m", "C_Digest", 0, 1]],
            "parent_uuid": parent,
        }
        sidecar.write_text(json.dumps(first), encoding="utf-8")
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        real_read = runner_mod._read_probe_json
        state = {"sidecar_reads": 0}

        def _swapping_read(path: Any) -> Any:
            if str(path) == str(sidecar):
                state["sidecar_reads"] += 1
                if state["sidecar_reads"] > 1:
                    return dict(swapped)
            return real_read(path)

        real_unlink = os.unlink

        def _failing_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if str(path).endswith(sidecar.name):
                raise PermissionError("injected unlink EPERM")
            return real_unlink(path, *args, **kwargs)

        monkeypatch.setattr(runner_mod, "_read_probe_json", _swapping_read)
        monkeypatch.setattr(os, "unlink", _failing_unlink)
        with pytest.warns(UserWarning, match="contradict"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "partial"
        assert call_counters.serialize_current()["total_calls"] == 1
        assert sidecar.exists()
        assert list(tmp_path.glob("probe-consumed-*.json")) == []

    def test_fallback_unreadable_tmp_is_lost_and_retained(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R4-F1a: an unreadable live tmp retains all for file retry."""
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        sidecar = tmp_path / "probe-10.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Digest", None, 1]],
                }
            ),
            encoding="utf-8",
        )
        tmp = _plant_probe_tmp(sidecar, _probe_tmp_payload(_UUID_B, seq, [["m", "C_Digest", 0, 1]]))
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _eperm_tmp(self: Path, *args: Any, **kwargs: Any) -> str:
            if self.name == tmp.name:
                raise PermissionError("injected tmp EPERM")
            return real_read_text(self, *args, **kwargs)

        def _eperm_tmp_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == tmp.name:
                raise PermissionError("injected tmp EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _eperm_tmp)
        monkeypatch.setattr(Path, "read_bytes", _eperm_tmp_bytes)
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "lost"
        assert call_counters.serialize_current()["total_calls"] == 0
        assert sidecar.exists()
        assert tmp.exists()

    def test_probe_sidecar_with_wrong_seq_retained_for_collection(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # #88R11-3 overturns the batch-1 pin (wrong-seq deleted): a
        # stated-but-mismatched body is attributable evidence under
        # its own identity, so the fallback retains it loudly and
        # file collection folds it exactly.
        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, fn="C_Login"),
        )
        sidecar = engaged / f"probe-{_UUID_A[:8]}-{seq}-feedface.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq + 7,
                    "counters": [["m", "C_Login", 0, 6]],
                    "pid": pid,
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="unabsorbed at fallback"):
            assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "lost"
        assert call_counters.serialize_current()["total_calls"] == 0
        assert sidecar.exists()
        records = _collect_crashed88(engaged, tmp_path / "child.jsonl")
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 11, "5 parent + 6 folded orphan"

    def test_torn_bytes_sidecar_is_deleted(self, engaged: Path, tmp_path: Path) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # Batch-1 review minor: unparseable bytes on the sidecar arm
        # are a definitive miss (deleted), unlike unreadable files
        # (retained) -- completing the tri-state matrix.
        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        sidecar = tmp_path / "probe-torn.json"
        sidecar.write_bytes(b"\x00\x01{not json")
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "lost"
        assert call_counters.serialize_current()["total_calls"] == 0
        assert not sidecar.exists()

    def test_unreadable_sidecar_is_retained_for_retry(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # Codex 6.2 F4: a read failure is not a definitive miss -- a
        # transient OSError must retain the sidecar for collection to
        # retry, instead of deleting possibly recoverable evidence.
        # (Parsed-invalid files are still deleted -- see above. A
        # directory would also fail the delete, so the transient fault
        # is injected on open for the sidecar path only; the delete
        # itself runs the real unlink.)
        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        sidecar = tmp_path / "probe-unreadable.json"
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Login", 0, 4]],
                }
            ),
            encoding="utf-8",
        )
        real_open = open

        def _flaky_open(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) == str(sidecar):
                raise OSError("transient read failure")
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr("builtins.open", _flaky_open)
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "lost"
        assert call_counters.serialize_current()["total_calls"] == 0
        assert sidecar.exists(), "unreadable evidence is retained, not deleted"

    def test_retained_unreadable_orphan_adopts_on_retry(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # Codex R2: the retained sidecar is adopted once readable --
        # a single transient read failure costs nothing at ingest
        # level (the run_probe caller would note the live keyed loss);
        # collection folds the evidence exactly once.
        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        engaged.mkdir(parents=True, exist_ok=True)
        sidecar = engaged / "probe-flaky.json"
        flaky_pid, _ = _dead_pid_with_birth()
        sidecar.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Login", 0, 4]],
                    "pid": flaky_pid,
                }
            ),
            encoding="utf-8",
        )
        real_open = open
        attempts: list[str] = []

        def _flaky_once(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) == str(sidecar) and not attempts:
                attempts.append("read")
                raise OSError("transient read failure")
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr("builtins.open", _flaky_once)
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=sidecar) == "lost"
        assert attempts == ["read"]
        assert sidecar.exists()
        call_counters.ensure_registered()
        call_counters.record_call("C_Login", module="m")
        live_uuid = call_counters.get_worker_uuid()
        sidecar.rename(sidecar.with_name(f"probe-{live_uuid[:8]}-{seq}-feedface.json"))
        dead_pid, dead_birth = _dead_pid_with_birth()
        reg_files = list((engaged / "registrations").glob("*.json"))
        assert len(reg_files) == 1
        reg_content = json.loads(reg_files[0].read_text(encoding="utf-8"))
        reg_content["pid"] = dead_pid
        reg_content["birth_token"] = dead_birth if dead_birth is not None else 0
        reg_files[0].write_text(json.dumps(reg_content), encoding="utf-8")
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 5, "own call 1 + adopted orphan 4"
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 5

    def test_grandchild_receipts_propagate_recursively(self, engaged: Path, tmp_path: Path) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 1]],
                    receipt={"worker_uuid": _UUID_A, "probe_seq": seq},
                    receipts=[
                        {"worker_uuid": _UUID_A, "probe_seq": seq},
                        {"worker_uuid": _UUID_B, "probe_seq": 9},
                        {"worker_uuid": "bogus", "probe_seq": 1},
                    ],
                )
            ),
            encoding="utf-8",
        )
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=None) == "folded"
        assert call_counters.current_receipts() == [
            {"worker_uuid": _UUID_A, "probe_seq": seq},
            {"worker_uuid": _UUID_B, "probe_seq": 9},
        ]


# --------------------------------------------------------------------------
# Parent-side collection: gap computation, delete-after-commit, adoption
# --------------------------------------------------------------------------


class TestCollection:
    def test_killed_before_first_delta_yields_partial_plus_lost(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                {
                    "$report_type": "TestReport",
                    "nodeid": "a.py::test_first",
                    "when": "setup",
                    "outcome": "passed",
                },
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        partial, lost = records
        assert schema.is_sidecar_partial(partial) is True
        assert schema.is_lost_record(lost) is True
        assert partial["total_calls"] == 5
        assert lost["end_state"] == "killed"
        assert lost["worker_uuid"] == _UUID_A
        assert lost["scope_index"] == 0, "placeholder: the extractor rebases at assembly"
        # Consumed exactly once: a second collection appends nothing.
        assert (
            durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
            )
            == []
        )
        assert not planted["registry"].exists()
        assert not planted["sidecar"].exists()
        # End to end: the recovered counts fold exactly once, incomplete.
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["complete"] is False
        assert payload["lost_processes"][0]["scope_index"] == 1
        assert payload["lost_processes"][0]["end_state"] == "killed"

    def test_collection_subtracts_jsonl_committed_windows(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        pid, birth = _dead_pid_with_birth()
        journal = [
            {"nodeid": "a.py::t1", "block": _counts_block(3), "receipts": []},
            {
                "nodeid": "a.py::t2",
                "block": _counts_block(4, fn="C_Other"),
                "receipts": [],
            },
        ]
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Tail"),
            journal=journal,
        )
        # t1's entry committed to the child JSONL; t2's report never made it
        # (death between journal publish and reportlog write).
        entry = _test_entry(pid, _counts_block(3), extra={"worker_uuid": _UUID_A, "run_id": _RUN})
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _test_report("a.py::t1", "teardown", entry),
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["total_calls"] == 6, "t2 (4) + tail (2); t1 excluded"
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 9, "entry 3 + gap 6, counted exactly once"
        assert payload["complete"] is False

    def test_collection_skips_live_producer(self, engaged: Path, tmp_path: Path) -> None:
        birth = durability.birth_token_for_pid(os.getpid())
        if birth is None:
            pytest.skip("birth tokens unavailable on this platform")
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=os.getpid(),
            birth=birth,
            in_progress=_counts_block(5),
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        assert (
            durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
            )
            == []
        )
        assert planted["registry"].exists()
        assert planted["sidecar"].exists()

    def test_delete_after_commit_for_lived_producer(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(7),
            journal=[{"nodeid": "a.py::t1", "block": _counts_block(3), "receipts": []}],
        )
        session = _session_record(
            pid, _counts_block(10), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        assert (
            durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
            == []
        )
        assert not planted["registry"].exists()
        assert not planted["sidecar"].exists()
        assert not planted["journal"].exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 10
        assert payload["complete"] is True

    def test_corrupt_sidecar_reads_as_absent_with_lost(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        planted["sidecar"].write_text('{"in_progress": ', encoding="utf-8")
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert [rec["$report_type"] for rec in records] == ["CallCountersLost"]
        assert records[0]["end_state"] == "crashed"
        assert not planted["registry"].exists()
        assert not planted["sidecar"].exists()

    def test_torn_registry_with_sidecar_adopts_sidecar_identity(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        planted["registry"].write_text('{"worker_uuid": "torn', encoding="utf-8")
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged,
            unit="a.py",
            child_jsonl=child,
            status="timeout",
            returncode=124,
            timed_out=True,
        )
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[1]["worker_uuid"] == _UUID_A
        assert records[1]["end_state"] == "timeout"
        assert not planted["registry"].exists()
        assert not planted["sidecar"].exists()

    def test_torn_registry_without_sidecar_is_zero_loss_absent(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        reg_dir = engaged / "registrations"
        reg_dir.mkdir(parents=True, exist_ok=True)
        torn = reg_dir / f"{_UUID_A}.json"
        torn.write_text('{"worker_uuid": "torn', encoding="utf-8")
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        assert (
            durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
            )
            == []
        )
        assert not torn.exists()

    def test_end_state_mapping(self) -> None:
        cases = [
            ({"status": "timeout", "returncode": 124, "timed_out": True}, "timeout"),
            ({"status": "crashed", "returncode": -9, "timed_out": False}, "killed"),
            ({"status": "crashed", "returncode": -11, "timed_out": False}, "crashed"),
            ({"status": "crashed", "returncode": 3, "timed_out": False}, "crashed"),
            ({"status": "failed", "returncode": 1, "timed_out": False}, "unknown"),
            ({"status": "passed", "returncode": 0, "timed_out": False}, "unknown"),
        ]
        for kwargs, expected in cases:
            assert durability.end_state_for_attempt(**kwargs) == expected

    def test_missing_seq_folds_snapshot_only_plus_conflict(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        pid, birth = _dead_pid_with_birth()
        # A non-empty journal with no journal_seq cannot disambiguate
        # journaled-vs-in-progress overlap: fold the snapshot only (the one
        # exact piece), skip every uncommitted journal window, and mark the
        # producer conflict — recovered, never double-counted, never silent.
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2),
            journal=[{"nodeid": "a.py::t1", "block": _counts_block(9), "receipts": []}],
            journal_seq=None,
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["total_calls"] == 2
        assert records[1]["end_state"] == "conflict"

    def test_torn_journal_tail_is_benign(self, engaged: Path, tmp_path: Path) -> None:
        # A torn TAIL is the crash-mid-append shape: the unpublished window's
        # calls are still in in_progress, so dropping the tail loses nothing.
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Tail"),
            journal=[{"nodeid": "a.py::t1", "block": _counts_block(3), "receipts": []}],
        )
        with planted["journal"].open("a", encoding="utf-8") as fh:
            fh.write('{"nodeid": "a.py::t2", "block": ')
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["total_calls"] == 5
        assert records[1]["end_state"] == "crashed"

    def test_garbage_journal_middle_yields_partial_plus_conflict(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # A torn MIDDLE line cannot come from crash-mid-append (append-only):
        # valid pieces still fold, but the corruption reads as conflict, loud.
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Tail"),
            journal=[{"nodeid": "a.py::t1", "block": _counts_block(3), "receipts": []}],
        )
        t2 = {"nodeid": "a.py::t2", "block": _counts_block(4), "receipts": []}
        planted["journal"].write_text(
            planted["journal"].read_text(encoding="utf-8") + "not-json\n" + json.dumps(t2) + "\n",
            encoding="utf-8",
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        # t1 (3) + t2 (4); the stale tail is subsumed by the valid
        # window beyond the mark (single-writer append order), so it folds
        # out while every valid window folds in. The tear still conflicts.
        assert records[0]["total_calls"] == 7
        assert records[1]["end_state"] == "conflict"


# --------------------------------------------------------------------------
# I1 (collector half): probe-*.json orphan adoption in collect/sweep
# --------------------------------------------------------------------------


class TestProbeOrphanAdoption:
    def test_fallback_ingest_persists_consumed_identity(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # Codex RC4-R1-2 (write half): a fallback absorption records its
        # (child, seq) identity into the checkpoint it flushes with.
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        cov = tmp_path / "cov.json"
        cov.write_bytes(b"{oops")
        status = ingest_probe_payload(str(cov), seq=0, sidecar_path=str(orphan))
        assert status == "partial"
        assert not orphan.exists(), "commit deletes after flushing"
        sidecar = _read_sidecar()
        assert sidecar["consumed_probes"] == [{"worker_uuid": _UUID_B, "probe_seq": 0}]

    def test_publish_window_carries_consumed_proof(self, engaged: Path, tmp_path: Path) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # Codex RC4-R2 (writer pin): the journal window carries the
        # consumed proof alongside the counts it journals.
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        cov = tmp_path / "cov.json"
        cov.write_bytes(b"{oops")
        assert ingest_probe_payload(str(cov), seq=0, sidecar_path=str(orphan)) == "partial"
        call_counters.publish_test_window("a.py::t1", None)
        info = call_counters.registration_info()
        assert info is not None
        lines = Path(info["journal_path"]).read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        window = json.loads(lines[0])
        assert window["block"]["total_calls"] == 4
        assert window["consumed_probes"] == [{"worker_uuid": _UUID_B, "probe_seq": 0}]

    def test_k100_failed_commit_journal_window_still_suppresses(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # Codex RC4-R2 (live interrupt): K=100 keeps the fallback
        # memory-only; the explicit commit fails (orphan retained,
        # sidecar stays at its pre-ingest stale mark); teardown
        # publishes the window to the journal and the boundary sidecar
        # replacement fails too -- the process "dies" with
        # journal-first counts. Collection must fold the window once,
        # exclude the subsumed stale snapshot, and suppress the
        # orphan (6, never 10).
        monkeypatch.setenv(durability.COUNTERS_FLUSH_K_ENV, "100")
        _record_calls(2)
        assert call_counters.flush_counters() is True
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        cov = tmp_path / "cov.json"
        cov.write_bytes(b"{oops")
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            ingest_probe_payload(str(cov), seq=0, sidecar_path=str(orphan))
        assert orphan.exists(), "failed commit retains the orphan"
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.publish_test_window("a.py::t1", None)
        info = call_counters.registration_info()
        assert info is not None
        stale = json.loads(Path(info["sidecar_path"]).read_text(encoding="utf-8"))
        assert stale["journal_seq"] == 0
        assert stale["in_progress"]["total_calls"] == 2
        # Post-death surgery: the live test process registered
        # itself, but collection only reaps dead producers. The
        # orphan is also re-prefixed to the live producer (a real
        # child slots under its own parent; the plant used _UUID_A).
        live_uuid = call_counters.get_worker_uuid()
        orphan.rename(orphan.with_name(f"probe-{live_uuid[:8]}-0-feedface.json"))
        dead_pid, dead_birth = _dead_pid_with_birth()
        reg_files = list((engaged / "registrations").glob("*.json"))
        assert len(reg_files) == 1
        reg_content = json.loads(reg_files[0].read_text(encoding="utf-8"))
        reg_content["pid"] = dead_pid
        reg_content["birth_token"] = dead_birth if dead_birth is not None else 0
        reg_files[0].write_text(json.dumps(reg_content), encoding="utf-8")
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["total_calls"] == 6
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 6

    def test_first_checkpoint_already_carries_consumed_identity(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # Codex RC4-R1-2 (atomicity pin): the consumed identity rides
        # inside the ingest transaction, so even the FIRST checkpoint
        # the fallback writes already carries it -- a parent death
        # between the ingest auto-flush and the commit can never
        # strand counts ahead of their anti-double-fold proof.
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        cov = tmp_path / "cov.json"
        cov.write_bytes(b"{oops")
        call_counters.ensure_registered()
        snapshots: list[dict[str, Any]] = []
        real_flush = call_counters._flush_locked

        def _spy() -> None:
            real_flush()
            info = call_counters.registration_info()
            assert info is not None
            snapshots.append(json.loads(Path(info["sidecar_path"]).read_text(encoding="utf-8")))

        monkeypatch.setattr(call_counters, "_flush_locked", _spy)
        assert ingest_probe_payload(str(cov), seq=0, sidecar_path=str(orphan)) == "partial"
        assert snapshots, "fallback must checkpoint at least once"
        first = snapshots[0]
        assert first["in_progress"]["total_calls"] == 4
        assert first["consumed_probes"] == [{"worker_uuid": _UUID_B, "probe_seq": 0}]

    def test_fallback_absorbs_child_unkeyed_scalar(self, engaged: Path, tmp_path: Path) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # B2: the sidecar's unkeyed-loss scalar crosses the fallback
        # with the counts (scalar-anchored remainder rule), so a
        # finalized heal later cannot drop a loss that exists nowhere.
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, probes_lost=2)
        cov = tmp_path / "cov.json"
        cov.write_bytes(b"{oops")
        assert ingest_probe_payload(str(cov), seq=0, sidecar_path=str(orphan)) == "partial"
        assert call_counters.probes_lost() == 2
        assert call_counters.serialize_current()["total_calls"] == 4

    def test_adopted_orphan_scalar_reaches_partial_and_report(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # B2: an orphan folded at collection carries its unkeyed scalar
        # remainder into the partial and the extracted report (never
        # silently dropped, never double-counted against a live absorb
        # -- folded implies uncovered implies unabsorbed, outside the
        # disclosed triple-fault window where the proof never lands).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, probes_lost=2)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 9
        assert partials[0]["probes_lost"] == 2
        assert schema.is_sidecar_partial(partials[0]) is True
        assert not orphan.exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 9
        assert payload["probes_lost"] == 2
        assert payload["complete"] is False

    def test_adopted_keyed_scalar_counts_once_not_twice(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Batch-2 Important: the sidecar scalar is the child's TOTAL
        # (keyed + unkeyed) while nested keys union separately, so
        # adoption must forward the remainder -- a 1-key/1-scalar
        # orphan reports exactly 1, never 1 keyed + 1 phantom-unkeyed.
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            probes_lost=1,
            lost_keys=[{"parent_uuid": _UUID_B, "probe_seq": 7}],
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0].get("probes_lost", 0) == 0, "remainder 1-1, not total 1"
        assert not orphan.exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 9
        assert payload["probes_lost"] == 1

    def test_fallback_scalar_applies_remainder_over_keys(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # Batch-2 review: the absorbed scalar is the child's TOTAL, so
        # the live leg applies the remainder over the absorbed keys
        # (3 total, 1 keyed -> 2 unkeyed + 1 keyed = 3, never 4).
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            probes_lost=3,
            lost_keys=[{"parent_uuid": _UUID_B, "probe_seq": 7}],
        )
        cov = tmp_path / "cov.json"
        cov.write_bytes(b"{oops")
        assert ingest_probe_payload(str(cov), seq=0, sidecar_path=str(orphan)) == "partial"
        assert call_counters.probes_lost() == 3
        assert call_counters.lost_probe_keys() == [{"parent_uuid": _UUID_B, "probe_seq": 7}]

    def test_fallback_garbage_scalar_folds_counts_without_loss(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # Batch-2 review: a malformed scalar never breaks the absorb
        # nor invents a loss -- counts still fold, scalar reads 0.
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, probes_lost="many")
        cov = tmp_path / "cov.json"
        cov.write_bytes(b"{oops")
        assert ingest_probe_payload(str(cov), seq=0, sidecar_path=str(orphan)) == "partial"
        assert call_counters.serialize_current()["total_calls"] == 4
        assert call_counters.probes_lost() == 0

    def test_absorbed_scalar_not_doubled_when_orphan_retained(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # Batch-2 review: live-absorbed scalar + retained duplicate
        # orphan (died after persisting, before the delete) -- the
        # orphan suppresses via the checkpoint proof, so the scalar
        # counts once (2), never sidecar 2 + orphan 2.
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, probes_lost=2)
        cov = tmp_path / "cov.json"
        cov.write_bytes(b"{oops")
        assert ingest_probe_payload(str(cov), seq=0, sidecar_path=str(orphan)) == "partial"
        assert not orphan.exists()
        live_uuid = call_counters.get_worker_uuid()
        retained = _plant_probe_orphan(engaged, parent_uuid=live_uuid, seq=0, probes_lost=2)
        dead_pid, dead_birth = _dead_pid_with_birth()
        reg_files = list((engaged / "registrations").glob("*.json"))
        assert len(reg_files) == 1
        reg_content = json.loads(reg_files[0].read_text(encoding="utf-8"))
        reg_content["pid"] = dead_pid
        reg_content["birth_token"] = dead_birth if dead_birth is not None else 0
        reg_files[0].write_text(json.dumps(reg_content), encoding="utf-8")
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 4
        assert partials[0]["probes_lost"] == 2
        assert not retained.exists(), "covered orphan consumes without folding"
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["probes_lost"] == 2

    def test_run_probe_notes_loss_when_commit_fails(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from pkcs11_check.testcases._probes.runner import run_probe

        # Codex 6.2 F1: a commit failure must not skip the keyed loss
        # note the success path records -- note, then re-raise, so the
        # killed probe's unflushed tail can never read complete.
        seen_seq: list[int] = []

        def _killed(*args: Any, **kwargs: Any) -> None:
            env = kwargs["env"]
            Path(env["_P11CHECK_SUBPROCESS_COVERAGE"]).write_bytes(b"{torn")
            seq = int(env[durability.PROBE_SEQ_ENV])
            seen_seq.append(seq)
            Path(env[durability.PROBE_SIDECAR_ENV]).write_text(
                json.dumps(
                    {
                        "worker_uuid": _UUID_B,
                        "probe_seq": seq,
                        "counters": [["m", "C_Login", 0, 4]],
                    }
                ),
                encoding="utf-8",
            )

        def _fail_commit_only(path: Any, payload: Any) -> None:
            total = (payload.get("in_progress") or {}).get("total_calls", 0)
            if total > 0:
                raise durability.CounterPersistenceError("disk full")
            durability.write_sidecar_atomic(path, payload)

        monkeypatch.setattr(
            subprocess, "Popen", _fake_popen_factory(on_spawn=_killed, returncode=-9)
        )
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _fail_commit_only)
        with pytest.raises(durability.CounterPersistenceError):
            run_probe("_echo", {"module_path": "/x.so"})
        assert seen_seq != []
        parent = call_counters.get_worker_uuid()
        assert call_counters.probes_lost() == 1
        assert call_counters.lost_probe_keys() == [
            {"parent_uuid": parent, "probe_seq": seen_seq[0]}
        ]
        assert call_counters.serialize_current()["total_calls"] == 4

    def test_empty_fallback_still_persists_consumed_identity(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        # Variant of the R1-2 window: an empty snapshot absorbs zero
        # counts, so ONLY the consumed identity dirties the producer --
        # the commit must still persist the anti-double-fold proof.
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, counters=[])
        cov = tmp_path / "cov.json"
        cov.write_bytes(b"{oops")
        assert ingest_probe_payload(str(cov), seq=0, sidecar_path=str(orphan)) == "partial"
        assert not orphan.exists()
        sidecar = _read_sidecar()
        assert sidecar["in_progress"]["total_calls"] == 0
        assert sidecar["consumed_probes"] == [{"worker_uuid": _UUID_B, "probe_seq": 0}]

    def test_garbage_consumed_probe_ignored(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        # Garbage tolerance: a malformed consumed identity never
        # breaks the ingest it rides with, and persists nothing.
        for garbage in (
            "not-a-pair",
            ("not-a-uuid", 0),
            (_UUID_B, -1),
            (_UUID_B, 0, "extra"),
            {"worker_uuid": _UUID_B, "probe_seq": 0},
        ):
            call_counters.ingest_child_evidence(
                [["m", "C_Login", 0, 1]], 0, (), consumed_probe=garbage
            )
        sidecar = _read_sidecar()
        assert sidecar["consumed_probes"] == []
        assert sidecar["in_progress"]["total_calls"] == 5

    def test_consumed_orphan_suppresses_instead_of_doubling(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex RC4-R1-2 (read half): parent persisted the fallback
        # prefix, then died before deleting the sidecar. Collection
        # folds the checkpoint gap once and suppresses the retained
        # orphan (3, never 6).
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(3)
        )
        sidecar_path = Path(planted["sidecar"])
        content = json.loads(sidecar_path.read_text(encoding="utf-8"))
        content["consumed_probes"] = [{"worker_uuid": _UUID_B, "probe_seq": 0}]
        sidecar_path.write_text(json.dumps(content), encoding="utf-8")
        _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, counters=[["m", "C_Login", 0, 3]])
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 3

    def test_empty_orphan_still_heals_and_unions_keys(self, engaged: Path) -> None:
        # Robustness M1: a zero-counters orphan carries no counts but its
        # identity still heals the parent's live claim and its nested keys
        # still union -- healing must not gate on having counts to fold.
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[],
            lost_keys=[{"parent_uuid": _UUID_B, "probe_seq": 1}],
        )
        sidecar = durability.read_json_file(planted["sidecar"])
        merged, claimed, consumed, recovered, orphan_keys, adopted, _skipped, _froze = (
            durability._adopt_probe_orphans(
                engaged,
                worker_uuid=_UUID_A,
                sidecar=sidecar,
                journal_lines=[],
                claims={},
                census=durability._OwnerCensus(frozenset({_UUID_A}), {}, False),
                producer_run=_RUN,
                producer_unit="a.py",
                fence_live=True,
            )
        )
        assert merged is None
        assert claimed == []
        assert recovered == [(_UUID_A, 0)]
        assert orphan_keys == {(_UUID_B, 1)}

    def test_dead_worker_orphan_folds_exactly_once(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                {
                    "$report_type": "TestReport",
                    "nodeid": "a.py::test_first",
                    "when": "setup",
                    "outcome": "passed",
                },
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        partial = records[0]
        assert schema.is_sidecar_partial(partial) is True
        assert partial["worker_uuid"] == _UUID_A, "orphan folds under the parent uuid"
        assert partial["total_calls"] == 9, "gap 5 + orphan 4, counted once"
        buckets = partial["by_module"]["m"]["buckets"]
        assert buckets["setup_teardown"]["calls"] == 5
        assert buckets["test"]["calls"] == 4, "recovery attribution for orphan traffic"
        assert partial["receipts"] == [{"worker_uuid": _UUID_B, "probe_seq": 0}]
        assert not orphan.exists(), "folded orphans are consumed"
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 9
        assert payload["complete"] is False
        assert payload["probes_lost"] == 0, "no lost-probe inflation"
        assert payload["probes_detail"] == [
            {"worker_uuid": _UUID_B, "probe_seq": 0, "status": "folded"}
        ]
        assert [entry["worker_uuid"] for entry in payload["lost_processes"]] == [_UUID_A]

    def test_receipt_covered_orphan_is_suppressed(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        # The parent flushed AFTER ingesting the probe (died between the
        # flush and the delete): the gap holds the counts and the receipt.
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(9),
            receipts=[{"worker_uuid": _UUID_B, "probe_seq": 0}],
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                {
                    "$report_type": "TestReport",
                    "nodeid": "a.py::test_first",
                    "when": "setup",
                    "outcome": "passed",
                },
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        assert records[0]["total_calls"] == 9, "covered orphan adds nothing"
        assert records[0]["receipts"] == [{"worker_uuid": _UUID_B, "probe_seq": 0}]
        assert not orphan.exists(), "covered orphans are consumed silently"
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 9
        assert payload["probes_lost"] == 0
        assert payload["probes_detail"] == [
            {"worker_uuid": _UUID_B, "probe_seq": 0, "status": "folded"}
        ]

    def test_entry_covered_orphan_is_suppressed_not_doubled(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        pid, birth = _dead_pid_with_birth()
        # Journal publish failed (the warn path): the sidecar is pre-window
        # and the journal empty, but the entry committed with the probe's
        # counts and receipt. Folding the orphan as well would double-count.
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Tail"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        entry = _test_entry(
            pid,
            _counts_block(4),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "receipts": [{"worker_uuid": _UUID_B, "probe_seq": 0}],
            },
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _test_report("a.py::t1", "teardown", entry),
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert records[0]["total_calls"] == 2, "tail only; the entry holds the probe"
        assert not orphan.exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 6, "entry 4 + tail 2, counted exactly once"
        assert payload["probes_lost"] == 0
        assert payload["probes_detail"] == [
            {"worker_uuid": _UUID_B, "probe_seq": 0, "status": "folded"}
        ]

    def test_entry_consumed_proof_suppresses_orphan_without_rows(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        pid, birth = _dead_pid_with_birth()
        # Codex RC4-R3: journal publish failed (the warn path) after a
        # fallback absorb, but the teardown entry committed with the
        # probe's counts and its consumed proof. The entry claim must
        # suppress the retained orphan (4, never 8) while earning no
        # folded detail row for the consumed pair.
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Tail"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        entry = _test_entry(
            pid,
            _counts_block(4),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "consumed_probes": [{"worker_uuid": _UUID_B, "probe_seq": 0}],
            },
        )
        assert schema.is_test_entry(entry) is True
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _test_report("a.py::t1", "teardown", entry),
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert records[0]["total_calls"] == 2, "tail only; the entry holds the probe"
        assert not orphan.exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 6, "entry 4 + tail 2, counted exactly once"
        assert payload["probes_lost"] == 0
        assert payload.get("probes_detail", []) == []

    def test_committed_unabsorbed_orphan_never_heals(self, engaged: Path, tmp_path: Path) -> None:
        # Codex R2-F1: a session never absorbed this orphan (transient
        # live miss + retained sidecar), so the committed path must not
        # heal the parent's loss claim -- the partial's counts die to
        # session-supersede while heals pierce it, and healing would
        # report complete with real calls silently missing. The loss
        # stands (fail-visible); exact recovery awaits the heal-linkage
        # design (total 5 pins the honest-degraded contract, not 9).
        # R44-G1G2 (b): amended -- no partial publishes at all now; the
        # session claim alone carries the loss (still 5/1/False).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, probes_lost=2)
        session = _session_record(
            pid,
            _counts_block(5, bucket="setup_teardown"),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "lost_keys": [_lost_key(_UUID_A, 0)],
            },
        )
        assert schema.is_session_record(session) is True
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        # R44-G1G2 (b): the unabsorbed orphan holds the committed route
        # outright -- no honest-degraded partial publishes; the loss
        # stands via the session claim and the orphan survives loudly.
        # R44-F7: the remainder hold voices it (the version gate never
        # sees a remainder-held orphan).
        import warnings

        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == [], "the hold publishes nothing -- no partial"
        texts = [str(item.message) for item in seen]
        # R44-F7: the positive unkeyed remainder pre-empts the version
        # gate (nothing folds, so no version verdict is owed) -- the
        # remainder voice names the actionable defect instead.
        assert any(
            "unkeyed" in text and "no validated keys to publish" in text for text in texts
        ), texts
        assert not any("unproved probe version" in text for text in texts), texts
        assert orphan.exists(), "the held orphan survives"
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["probes_lost"] == 1
        assert payload["complete"] is False
        # No folded row for the superseded orphan: folded means counts
        # included (codex R2-F2), and the session dropped this block.
        assert payload["probes_detail"] == [
            {"worker_uuid": _UUID_A, "probe_seq": 0, "status": "lost"},
        ]

    def test_committed_empty_orphan_still_heals(self, engaged: Path, tmp_path: Path) -> None:
        # Codex R2-F1 exception: vacuous evidence (zero counts, zero
        # scalar) heals soundly on the committed path -- the session
        # trivially contains nothing, so the claim resolves complete.
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, counters=[])
        session = _session_record(
            pid,
            _counts_block(5, bucket="setup_teardown"),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "lost_keys": [_lost_key(_UUID_A, 0)],
            },
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
        )
        assert [rec["$report_type"] for rec in records] == ["CallCountersPartial"]
        assert not orphan.exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["probes_lost"] == 0
        assert payload["complete"] is True

    def test_mistyped_session_never_heals_nor_supersedes_silently(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex R2-F1b: collect rejects this session (strict schema)
        # while extraction stages it (lenient isolation default), so
        # the gap path runs but must not heal -- otherwise the partial
        # dies to supersede while the heal pierces it (silent 5/True).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        session = _session_record(
            pid,
            _counts_block(5, bucket="setup_teardown"),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "isolation": 123,
                "lost_keys": [_lost_key(_UUID_A, 0)],
            },
        )
        assert schema.is_session_record(session) is False
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        pre_collect = [json.loads(line) for line in child.read_text(encoding="utf-8").splitlines()]
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 9, "gap folds tail 5 + orphan 4"
        assert partials[0].get("recovered_keys", []) == [], "but never heals it"
        assert orphan.exists(), "gap hold retains the adopted orphan with its family"
        # The merged stream (pre-collect child + collected records) keeps the
        # held orphan's loss visible to extraction (#88R41-FIX F1).
        merged = _write_jsonl(tmp_path / "merged.jsonl", pre_collect + records)
        payload = extract_call_counters_from_jsonl(merged)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["probes_lost"] == 1
        assert payload["complete"] is False

    def test_read_jsonl_lines_missing_file_reads_none(self, tmp_path: Path) -> None:
        # The tri-state's failure leg is a real I/O miss, not a mock
        # artifact: a missing file reads None (absent path handled by
        # callers), a present file reads its raw lines.
        assert durability._read_jsonl_lines(tmp_path / "nope.jsonl") is None
        child = tmp_path / "child.jsonl"
        child.write_bytes(b'{"a": 1}\n{"b": 2}\n')
        assert durability._read_jsonl_lines(child) == [b'{"a": 1}', b'{"b": 2}', b""]

    def test_unreadable_registry_retained_for_later_pass(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Codex R3: reaping must target provably-torn content, never an
        # unreadable file -- a transient registry read fault with no
        # parent checkpoint yet must retain the registry (deleting it
        # would orphan the retained probe sidecar from every later
        # pass). A healed re-collection then adopts it exactly once.
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(engaged, uuid=_UUID_A, pid=pid, birth=birth)
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        failing: list[bool] = [True]
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _flaky_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
            if failing[0] and self == Path(planted["registry"]):
                raise OSError("transient read failure")
            return real_read_text(self, *args, **kwargs)

        def _flaky_read_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if failing[0] and self == Path(planted["registry"]):
                raise OSError("transient read failure")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _flaky_read_text)
        monkeypatch.setattr(Path, "read_bytes", _flaky_read_bytes)
        assert (
            durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
            )
            == []
        )
        assert Path(planted["registry"]).exists()
        assert orphan.exists()
        failing[0] = False
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 4
        assert not orphan.exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 4

    def test_oneshot_registry_failure_retains_valid_registry(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Codex R5: when the collect-loop read fails transiently but the
        # reaper's own read succeeds on valid content, the registry must
        # be retained (it is provably healthy, not torn) -- reaping it
        # would strand the retained orphan from every later pass.
        # (R20: the fault targets the loop read directly; the census
        # retries internally, so byte-level fault counting no longer
        # routes here.)
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(engaged, uuid=_UUID_A, pid=pid, birth=birth)
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        real_digested = durability._read_registry_file_digested
        calls = {"n": 0}

        def _flaky_once(path: Path) -> tuple[dict[str, Any] | None, str | None]:
            calls["n"] += 1
            if calls["n"] == 1:
                return None, None
            return real_digested(path)

        patch_durability(monkeypatch, "_read_registry_file_digested", _flaky_once)
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        assert calls["n"] >= 1, "fault was exercised"
        assert Path(planted["registry"]).exists()
        assert orphan.exists()
        assert records == []

    def test_sweep_retains_registry_on_transient_read_failure(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Codex R6: the sweep must use the same validity triage as
        # collection -- a transient registry read failure with no
        # parent checkpoint must retain (deleting would strand the
        # retained probe sidecar from every later pass).
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(engaged, uuid=_UUID_A, pid=pid, birth=birth)
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        real_read_text = Path.read_text

        def _flaky_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
            if self == Path(planted["registry"]):
                raise OSError("transient read failure")
            return real_read_text(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _flaky_read_text)
        result = durability.sweep_orphans(engaged, current_run=_RUN)
        assert Path(planted["registry"]).exists()
        assert orphan.exists()
        assert result["removed"] == 0

    def test_undecodable_registry_reaps_when_nothing_adopts_it(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex R5: undecodable bytes are provably torn (the project
        # writes strict UTF-8), so reaping still applies when no
        # sidecar could adopt -- only I/O failure retains.
        engaged.mkdir(parents=True, exist_ok=True)
        reg = engaged / "registrations" / f"{_UUID_A}.json"
        reg.parent.mkdir(parents=True, exist_ok=True)
        reg.write_bytes(b'{"worker_uuid": "\xff"}')
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        assert records == []
        assert not reg.exists()

    def test_cross_round_session_never_consumes_foreign_gap(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex R5: session authority is (run, uuid), never uuid alone
        # -- an R2 session for this producer's uuid must not divert
        # the R1 checkpoint into the committed path (which would drop
        # its gap while deleting its files). The gap folds; both runs
        # keep their own evidence.
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="R1",
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        session = _session_record(
            pid,
            _counts_block(7),
            extra={"worker_uuid": _UUID_A, "run_id": "R2"},
        )
        assert schema.is_session_record(session) is True
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 9, "R1 gap 5 + adopted orphan 4"
        assert partials[0]["recovered_keys"] == [{"parent_uuid": _UUID_A, "probe_seq": 0}], (
            "gap heals still fire (evidence folds here)"
        )
        assert not orphan.exists()
        assert Path(planted["sidecar"]).exists() is False
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 16, "R1 gap 9 + R2 session 7"
        assert payload["complete"] is False

    def test_unreadable_child_degrades_to_retain_all_plus_conflict(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Codex R2-F1a: an unreadable child JSONL blinds sessions,
        # entries, and claims together -- collection must fold nothing
        # (any fold risks doubling what extraction later sees), retain
        # every file for a later pass, and name the conflict loudly.
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        failing: list[bool] = [True]
        real_read_lines = durability._read_jsonl_lines

        def _flaky_read_lines(path: Path) -> Any:
            if failing[0] and path == child:
                return None
            return real_read_lines(path)

        patch_durability(monkeypatch, "_read_jsonl_lines", _flaky_read_lines)
        with pytest.warns(UserWarning, match="cannot read"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
            )
        assert [rec["$report_type"] for rec in records] == ["CallCountersLost"]
        assert records[0]["end_state"] == "conflict"
        assert Path(planted["sidecar"]).exists()
        assert Path(planted["registry"]).exists()
        assert orphan.exists()
        failing[0] = False
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 0
        assert payload["complete"] is False

    def test_committed_malformed_scalar_never_heals(self, engaged: Path, tmp_path: Path) -> None:
        # Codex R2-F3: a corrupt scalar is not evidence of zero -- an
        # empty-counters orphan with a malformed scalar must not heal
        # on the committed path (its losses are unknown, not absent).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(
            engaged, parent_uuid=_UUID_A, seq=0, counters=[], probes_lost="many"
        )
        session = _session_record(
            pid,
            _counts_block(5, bucket="setup_teardown"),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "lost_keys": [_lost_key(_UUID_A, 0)],
            },
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        import warnings

        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        # No heal, no counts, no keys: nothing to emit. The session's
        # own loss claim stands (see below). R44-F7: the unproved
        # remainder retains its source loudly instead of consuming it
        # (unknown losses keep their audit trail).
        assert records == []
        assert orphan.exists(), "the unproved source retains"
        texts = [str(item.message) for item in seen]
        assert any(
            "present-but-unusable loss scalar" in text and "no validated keys to publish" in text
            for text in texts
        ), texts
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["probes_lost"] == 1
        assert payload["complete"] is False

    def test_committed_garbage_rows_never_heals(self, engaged: Path, tmp_path: Path) -> None:
        # Codex R3-F3: vacuous needs a genuinely empty wire list -- rows
        # present-but-unparseable prove nothing about zero calls, so the
        # claim stands even though no block folds.
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Login", 0, "4"]],
        )
        session = _session_record(
            pid,
            _counts_block(5, bucket="setup_teardown"),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "lost_keys": [_lost_key(_UUID_A, 0)],
            },
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
        )
        assert records == []
        assert not orphan.exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["probes_lost"] == 1
        assert payload["complete"] is False

    def test_u2028_in_session_string_does_not_split_collect_read(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex R3-F1: framing must match the extractor (binary LF
        # split), not str.splitlines (which splits U+2028): a session
        # carrying a literal U+2028 must be visible to collection's
        # lenient set, or the gap heal pierces the supersede the
        # extractor applies (silent 5/True).
        # R44-G1G2 (b): the orphan now holds instead of consuming; the
        # hold voice proves the lenient-set landing (payload 5/1/False).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        session = _session_record(
            pid,
            _counts_block(5, bucket="setup_teardown"),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "isolation": "a\u2028b",
                "lost_keys": [_lost_key(_UUID_A, 0)],
            },
        )
        lines = [
            json.dumps({"$report_type": "SessionStart"}),
            json.dumps(_marker("a.py", 0)),
            json.dumps(session, ensure_ascii=False),
            json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
        ]
        child = tmp_path / "child.jsonl"
        child.write_text("\n".join(lines) + "\n", encoding="utf-8")
        assert "\u2028" in child.read_text(encoding="utf-8"), "literal U+2028 on disk"
        # R44-G1G2 (b): the orphan holds (unproved advance) instead of
        # consuming -- the hold voice itself proves the session landed
        # in the lenient set (a hold needs a superseder).
        import warnings

        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == [], "the hold publishes nothing"
        assert all(rec.get("recovered_keys", []) == [] for rec in records)
        texts = [str(item.message) for item in seen]
        assert any(
            "unproved probe version" in text and "winning publication" in text for text in texts
        ), texts
        assert orphan.exists(), "the held orphan survives"
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["probes_lost"] == 1
        assert payload["complete"] is False

    def test_nbsp_prefixed_session_visible_to_collection(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex R4: collection must strip lines before parsing exactly
        # like extraction -- an NBSP-prefixed session line must land in
        # the lenient set, or the gap heal pierces the supersede the
        # extractor applies (silent 5/True).
        # R44-G1G2 (b): the orphan now holds instead of consuming; the
        # hold voice proves the lenient-set landing (payload 5/1/False).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        session = _session_record(
            pid,
            _counts_block(5, bucket="setup_teardown"),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "lost_keys": [_lost_key(_UUID_A, 0)],
            },
        )
        lines = [
            json.dumps({"$report_type": "SessionStart"}).encode(),
            json.dumps(_marker("a.py", 0)).encode(),
            "\u00a0".encode() + json.dumps(session).encode(),
            json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}).encode(),
        ]
        child = tmp_path / "child.jsonl"
        child.write_bytes(b"\n".join(lines) + b"\n")
        # R44-G1G2 (b): the orphan holds (unproved advance) instead of
        # consuming -- the hold voice itself proves the session landed
        # in the lenient set (a hold needs a superseder).
        import warnings

        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == [], "the hold publishes nothing"
        assert all(rec.get("recovered_keys", []) == [] for rec in records)
        texts = [str(item.message) for item in seen]
        assert any(
            "unproved probe version" in text and "winning publication" in text for text in texts
        ), texts
        assert orphan.exists(), "the held orphan survives"
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["probes_lost"] == 1
        assert payload["complete"] is False

    def test_bad_byte_line_skipped_identically_both_sides(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex R3-F1: an undecodable line is skipped by collection
        # exactly like extraction (strict per-line decode), so both
        # sides agree the session is absent and the gap path folds
        # tail + orphan coherently (9, complete) instead of diverging
        # (collect-sees/supersede-drops vs extract-blind).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        session = _session_record(
            pid,
            _counts_block(5, bucket="setup_teardown"),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "isolation": "ISOMARK",
                "lost_keys": [_lost_key(_UUID_A, 0)],
            },
        )
        lines = [
            json.dumps({"$report_type": "SessionStart"}).encode(),
            json.dumps(_marker("a.py", 0)).encode(),
            json.dumps(session).encode().replace(b"ISOMARK", b"a\xffb"),
            json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}).encode(),
        ]
        child = tmp_path / "child.jsonl"
        child.write_bytes(b"\n".join(lines) + b"\n")
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 9
        assert not orphan.exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 9
        assert payload["complete"] is False, "crash record still dispositions"

    def test_committed_malformed_keys_never_heal(self, engaged: Path, tmp_path: Path) -> None:
        # Codex R5-F3: corrupt loss metadata is not evidence of zero --
        # malformed nested keys degrade to unkeyed losses (visible) and
        # block the vacuous heal (their losses are unknown, not absent).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[],
            lost_keys=[{"parent_uuid": _UUID_B, "probe_seq": "7"}],
        )
        session = _session_record(
            pid,
            _counts_block(5, bucket="setup_teardown"),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "lost_keys": [_lost_key(_UUID_A, 0)],
            },
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        import warnings

        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert all(rec.get("recovered_keys", []) == [] for rec in records)
        # R44-F7: the malformed items degrade to an unkeyed remainder
        # (zero valid keys), which holds its source loudly instead of
        # dying to supersede -- the claim stands (no heal) and the
        # audit trail survives.
        assert orphan.exists(), "the remainder-bearing source retains"
        texts = [str(item.message) for item in seen]
        assert any(
            "unkeyed" in text and "no validated keys to publish" in text for text in texts
        ), texts
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 5
        # Standing claim only: the adopted remainder holds with its
        # source instead of dying to supersede (session authoritative);
        # what matters here is the claim stands (no heal).
        assert payload["probes_lost"] == 1
        assert payload["complete"] is False

    def test_committed_zero_scalar_malformed_keys_never_heal(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex R6: an explicit-zero scalar does not make corrupt keys
        # vacuous -- the corruption blocks the heal (the total floors
        # loud to 1 here, R7-F3), and the committed path never heals
        # non-vacuous orphans (their counts die to supersede).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[],
            probes_lost=0,
            lost_keys=[{"parent_uuid": _UUID_B, "probe_seq": "7"}],
        )
        session = _session_record(
            pid,
            _counts_block(5, bucket="setup_teardown"),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "lost_keys": [_lost_key(_UUID_A, 0)],
            },
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        import warnings

        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert all(rec.get("recovered_keys", []) == [] for rec in records)
        # R44-F7: the corruption floors loud to an unkeyed remainder
        # (zero valid keys), which holds its source instead of dying
        # to supersede -- the claim stands (no heal).
        assert orphan.exists(), "the remainder-bearing source retains"
        texts = [str(item.message) for item in seen]
        assert any(
            "unkeyed" in text and "no validated keys to publish" in text for text in texts
        ), texts
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["probes_lost"] == 1
        assert payload["complete"] is False

    def test_gap_malformed_keys_surface_as_unkeyed(self, engaged: Path, tmp_path: Path) -> None:
        # Codex R5: on the gap path (no supersede) the degraded bump
        # surfaces numerically -- one malformed nested key reads as
        # one unkeyed loss in the partial and the report.
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            lost_keys=[{"parent_uuid": _UUID_B, "probe_seq": "7"}],
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 9
        assert partials[0]["probes_lost"] == 1
        assert not orphan.exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 9
        assert payload["probes_lost"] == 1
        assert payload["complete"] is False

    def test_gap_malformed_keys_not_double_counted_in_scalar(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex R6: a valid scalar already includes every loss the
        # child counted -- including ones whose keys later corrupted
        # -- so malformed items must not bump it again (1 total + 1
        # malformed key reads 1 unkeyed, never 2).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            probes_lost=1,
            lost_keys=[{"parent_uuid": _UUID_B, "probe_seq": "7"}],
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 9
        assert partials[0]["probes_lost"] == 1
        assert not orphan.exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["probes_lost"] == 1

    def test_gap_absent_scalar_mixed_keys_keep_malformed_loss(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex R7-F3: without a usable total the malformed bump is a
        # floor, not a total -- valid keys were never inside it, so the
        # remainder must not subtract them (1 valid + 1 malformed reads
        # 1 keyed + 1 unkeyed, never 1 keyed + 0).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            lost_keys=[
                {"parent_uuid": _UUID_B, "probe_seq": 7},
                {"parent_uuid": _UUID_B, "probe_seq": "7"},
            ],
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 9
        assert partials[0]["probes_lost"] == 1
        assert not orphan.exists()
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["probes_lost"] == 2

    def test_torn_unknown_run_never_collides_with_named_round(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex R7-F1/R8-F1: a null run stamps the "unknown"
        # sentinel, never str(None) and never implicit -- a null-run
        # checkpoint plus a literal-"None" session are disjoint
        # evidence (5 + 7), not one round. The unknown round reads
        # truncated (dead producer, no session); pre-R7 True was
        # supersede laundering the death into the live round.
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        planted["registry"].unlink()
        sidecar_data = json.loads(planted["sidecar"].read_text(encoding="utf-8"))
        sidecar_data["run_id"] = None
        planted["sidecar"].write_text(json.dumps(sidecar_data), encoding="utf-8")
        session = _session_record(
            pid,
            _counts_block(7),
            extra={"worker_uuid": _UUID_A, "run_id": "None"},
        )
        assert schema.is_session_record(session) is True
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["run_id"] == "unknown"
        assert partials[0]["total_calls"] == 5
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 12
        assert payload["complete"] is False

    def test_torn_null_run_never_merges_into_implicit_session(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Codex R8-F1: explicit-null and absent are different rounds --
        # a null-run checkpoint plus a runless session for the same
        # uuid are disjoint evidence (5 + 7); merging them into the
        # implicit round would let the session supersede the
        # checkpoint silently (7, complete).
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        planted["registry"].unlink()
        sidecar_data = json.loads(planted["sidecar"].read_text(encoding="utf-8"))
        sidecar_data["run_id"] = None
        planted["sidecar"].write_text(json.dumps(sidecar_data), encoding="utf-8")
        session = _session_record(pid, _counts_block(7), extra={"worker_uuid": _UUID_A})
        assert schema.is_session_record(session) is True
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["run_id"] == "unknown"
        assert partials[0]["total_calls"] == 5
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 12
        assert payload["complete"] is False

    def test_torn_absent_run_merges_into_implicit_session(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Companion: a legacy runless checkpoint plus a runless
        # session ARE one implicit round -- the session supersedes
        # the gap (7, complete), never doubling to 12. This is why
        # absent reads implicit while explicit-null reads "unknown".
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5, bucket="setup_teardown"),
        )
        planted["registry"].unlink()
        sidecar_data = json.loads(planted["sidecar"].read_text(encoding="utf-8"))
        del sidecar_data["run_id"]
        planted["sidecar"].write_text(json.dumps(sidecar_data), encoding="utf-8")
        session = _session_record(pid, _counts_block(7), extra={"worker_uuid": _UUID_A})
        assert schema.is_session_record(session) is True
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert "run_id" not in partials[0]
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 7
        assert payload["complete"] is True

    def test_collect_retains_registry_on_sticky_read_failure(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Codex R7-F2: the torn-twin cleanup funnels through the same
        # validity triage as the sweep -- a registry that fails every
        # read is retained (a fault must never destroy the producer
        # record). #88R2 refines: unreadable is never torn, so the
        # sidecar is retained unadopted too -- a live producer's
        # evidence waits a later pass instead of folding as an orphan
        # (which also named false in-flight losses).
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _sticky_fault(self: Path, *args: Any, **kwargs: Any) -> str:
            if self == Path(planted["registry"]):
                raise OSError("sticky read failure")
            return real_read_text(self, *args, **kwargs)

        def _sticky_fault_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self == Path(planted["registry"]):
                raise OSError("sticky read failure")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _sticky_fault)
        monkeypatch.setattr(Path, "read_bytes", _sticky_fault_bytes)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        with pytest.warns(UserWarning, match="unreadable registry"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
            )
        assert records == []
        assert Path(planted["registry"]).exists()
        assert Path(planted["sidecar"]).exists()

    def test_barrier_never_credits_junk_run_to_sweep(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Codex R8-F2: sweep authority needs a genuine stamp -- a
        # null-run checkpoint adopted by the barrier must not credit
        # "None" to collected_runs, or the sweep deletes a "None"-
        # stamped checkpoint it never staged (unreadable during the
        # barrier scan, readable again before the sweep).
        pid_a, birth_a = _dead_pid_with_birth()
        planted_a = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid_a, birth=birth_a, in_progress=_counts_block(5)
        )
        planted_a["registry"].unlink()
        sidecar_a = json.loads(planted_a["sidecar"].read_text(encoding="utf-8"))
        sidecar_a["run_id"] = None
        planted_a["sidecar"].write_text(json.dumps(sidecar_a), encoding="utf-8")
        pid_b, birth_b = _dead_pid_with_birth()
        planted_b = _plant_producer(
            engaged, uuid=_UUID_B, pid=pid_b, birth=birth_b, in_progress=_counts_block(5)
        )
        planted_b["registry"].unlink()
        sidecar_b = json.loads(planted_b["sidecar"].read_text(encoding="utf-8"))
        sidecar_b["run_id"] = "None"
        planted_b["sidecar"].write_text(json.dumps(sidecar_b), encoding="utf-8")
        fault_on = True
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _gated_fault(self: Path, *args: Any, **kwargs: Any) -> str:
            if fault_on and self == Path(planted_b["sidecar"]):
                raise OSError("transient barrier-phase fault")
            return real_read_text(self, *args, **kwargs)

        def _gated_fault_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if fault_on and self == Path(planted_b["sidecar"]):
                raise OSError("transient barrier-phase fault")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _gated_fault)
        monkeypatch.setattr(Path, "read_bytes", _gated_fault_bytes)
        # The faulted sidecar refuses admission (#88R30-5); the junk-run
        # pin below still holds (a refusal credits nothing).
        with pytest.warns(UserWarning, match="unit unidentifiable; refusing"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is False
        assert "None" not in plan["collected_runs"]
        fault_on = False
        durability.sweep_orphans(
            engaged,
            current_run=_RUN,
            collected_runs=frozenset(plan["collected_runs"]),
        )
        assert Path(planted_b["sidecar"]).exists()

    def test_reject_reserved_run_id_contract(self) -> None:
        # Codex R9-F2: the "unknown" round sentinel is reserved --
        # only that exact value raises; unset, empty, and named runs
        # all pass.
        with pytest.raises(call_counters.CounterPersistenceError, match="reserved run_id"):
            durability.reject_reserved_run_id("unknown")
        durability.reject_reserved_run_id(None)
        durability.reject_reserved_run_id("")
        durability.reject_reserved_run_id("R1")

    def test_registration_rejects_reserved_unknown_run_id(self, engaged: Path) -> None:
        # Codex R9-F2: no live producer may run under the sentinel --
        # its session would silently supersede corrupt checkpoints
        # sharing its uuid. Loud at registration, before any provider
        # work, with no registry left behind.
        with pytest.raises(call_counters.CounterPersistenceError, match="reserved run_id"):
            durability.register_worker(
                engaged,
                run_id="unknown",
                unit="a.py",
                attempt=0,
                role="unit",
                isolation="file",
                worker_uuid=_UUID_A,
                pid=os.getpid(),
            )
        assert list((engaged / "registrations").glob("*.json")) == []

    def test_session_record_rejects_reserved_unknown_run_id(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Codex R9-F2: direct-pytest sessions stamp the ambient run id
        # without registering, so the session record guards the
        # reservation itself -- no "unknown" session can ever be
        # emitted to authorize a silent merge.
        from pkcs11_check import _plugin_counters as plugin_counters
        from pkcs11_check.core.call_counters import RUN_ID_ENV

        monkeypatch.setenv(RUN_ID_ENV, "unknown")
        with pytest.raises(call_counters.CounterPersistenceError, match="reserved run_id"):
            plugin_counters.build_session_record()

    def test_sweep_empty_collected_runs_sweeps_no_run_match(self, engaged: Path) -> None:
        # Codex R9-F1 blast radius: fresh runs sweep with empty
        # collected_runs, so the run-match branches are dead code
        # there -- a prior-run checkpoint retains unconditionally
        # (the run-granular residual needs a resume barrier's plan).
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="R0",
            in_progress=_counts_block(5),
        )
        planted["registry"].unlink()
        result = durability.sweep_orphans(engaged, current_run=_RUN)
        assert Path(planted["sidecar"]).exists()
        assert result["removed"] == 0

    def test_committed_producer_orphan_suppressed_when_session_claims(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # R44-F2r2: session-plus-checkpoint coverage no longer releases
        # by itself -- the covered version still needs winning-publication
        # proof (staged/witness/attestation), so the duplicate holds
        # loudly (deferred, retained) instead of converging silently.
        import warnings

        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(9),
            receipts=[{"worker_uuid": _UUID_B, "probe_seq": 0}],
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        session = _session_record(
            pid,
            _counts_block(9),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "receipts": [{"worker_uuid": _UUID_B, "probe_seq": 0}],
            },
        )
        assert schema.is_session_record(session) is True
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            assert (
                durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
                == []
            ), "the hold publishes nothing"
        assert orphan.exists(), "the unproved duplicate survives"
        assert planted["registry"].exists(), "its registration holds with it"
        assert planted["sidecar"].exists(), "its parent holds with it"
        texts = [str(item.message) for item in seen]
        assert any("unproved probe version" in text for text in texts), texts
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 9
        assert payload["complete"] is True
        assert "lost_processes" not in payload
        assert payload["probes_detail"] == [
            {"worker_uuid": _UUID_B, "probe_seq": 0, "status": "folded"}
        ], "the session's own claim still reads folded"

    def test_committed_producer_orphan_claims_receipt_when_session_lacks_it(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(9)
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        # The session holds the counts (ingest succeeded in memory) but not
        # the receipt (partial-path suppression + failed flush): the orphan
        # fold claims it, and the partial is superseded, so counts stay
        # exact. The claim earns no folded ROW: folded means counts
        # included, and this block was dropped (codex R2-F2) -- the
        # absorbed-unflushed attribution gap is documented, not silent.
        # (No loss claim rides this plant; real retained orphans always
        # come with a parent note -- see the never-heals pin -- which
        # would stand here and read incomplete.)
        # R44-G1G2 (b): amended -- the claim holds unpublished now; the
        # gap is retained loudly (orphan + parent survive), not via a
        # superseded partial.
        session = _session_record(
            pid, _counts_block(13), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        assert schema.is_session_record(session) is True
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        # R44-G1G2 (b): the receipt claim holds instead of publishing
        # -- the orphan's advance is unproved, so no claim partial
        # stages; the session alone carries the counts (still exact).
        import warnings

        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == [], "the hold publishes nothing -- no claim partial"
        texts = [str(item.message) for item in seen]
        assert any(
            "unproved probe version" in text and "winning publication" in text for text in texts
        ), texts
        assert orphan.exists(), "the held orphan survives"
        assert planted["registry"].exists(), "its parent holds with it"
        payload = extract_call_counters_from_jsonl(child)
        assert payload is not None
        assert payload["total_calls"] == 13, "session supersedes the claim partial"
        assert payload["complete"] is True
        assert payload.get("probes_detail", []) == []

    def test_sweep_reaps_torn_probe_files_and_retains_valid(self, engaged: Path) -> None:
        durability.ensure_layout(engaged)
        torn = engaged / "probe-aaaaaaaa-0-deadbeef.json"
        torn.write_text("{torn json", encoding="utf-8")
        retained_invalid = engaged / "probe-aaaaaaaa-1-deadbeef.json"
        retained_invalid.write_text(json.dumps({"stale": True}), encoding="utf-8")
        valid = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=2)
        result = durability.sweep_orphans(engaged, current_run="OTHER")
        assert result == {"removed": 1, "retained": 2}
        assert not torn.exists()
        assert retained_invalid.exists(), "dict-shaped files are retained, never destroyed"
        assert valid.exists(), "valid orphans wait for collection"

    def test_adoption_retains_unattributable_orphans(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        _plant_producer(engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5))
        # Dict-shaped but schema-invalid: retained like an invalid sidecar.
        invalid = engaged / f"probe-{_UUID_A[:8]}-0-badshape.json"
        invalid.write_text(json.dumps({"stale": True}), encoding="utf-8")
        # No producer carries this prefix: parentless, evidence preserved.
        parentless = _plant_probe_orphan(engaged, parent_uuid="c" * 32, seq=0, nonce="beefcafe")
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                {
                    "$report_type": "TestReport",
                    "nodeid": "a.py::test_first",
                    "when": "setup",
                    "outcome": "passed",
                },
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        assert records[0]["total_calls"] == 5, "gap only; no orphan folded"
        assert invalid.exists()
        assert parentless.exists()

    def test_ambiguous_prefix_orphan_is_retained(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        first = "a" * 31 + "0"
        second = "a" * 31 + "1"
        _plant_producer(engaged, uuid=first, pid=pid, birth=birth, in_progress=_counts_block(5))
        _plant_producer(engaged, uuid=second, pid=pid, birth=birth, in_progress=_counts_block(7))
        orphan = _plant_probe_orphan(engaged, parent_uuid=first, seq=0)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                {
                    "$report_type": "TestReport",
                    "nodeid": "a.py::test_first",
                    "when": "setup",
                    "outcome": "passed",
                },
            ],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        assert sorted(rec["total_calls"] for rec in records if "total_calls" in rec) == [5, 7]
        assert orphan.exists(), "a colliding prefix must not misattribute evidence"


# --------------------------------------------------------------------------
# N-I1: failed probe-sidecar delete leaves a suppression marker
# --------------------------------------------------------------------------


class TestProbeConsumedMarker:
    """N-I1: a failed probe-sidecar delete leaves a suppression marker."""

    def test_failed_delete_marks_consumed_and_suppresses_double_fold(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        parent_uuid = call_counters.get_worker_uuid()
        call_counters.record_direct_call("C_Parent", 0)
        probe_sidecar = _plant_probe_orphan(engaged, parent_uuid=parent_uuid, seq=seq)
        real_unlink = os.unlink

        def _fail_probe_delete(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) == str(probe_sidecar):
                raise OSError("EACCES")
            return real_unlink(path, *args, **kwargs)

        monkeypatch.setattr(os, "unlink", _fail_probe_delete)
        assert (
            ingest_probe_payload(tmp_path / "missing-cov.json", seq=seq, sidecar_path=probe_sidecar)
            == "partial"
        )
        markers = list(engaged.glob("probe-consumed-*.json"))
        assert len(markers) == 1
        assert not probe_sidecar.exists()
        info = call_counters.registration_info()
        assert info is not None
        parent_sidecar = json.loads(Path(info["sidecar_path"]).read_text(encoding="utf-8"))
        assert parent_sidecar["in_progress"]["total_calls"] == 5, "1 parent + 4 probe"
        merged, claimed, consumed, recovered, orphan_keys, adopted, _skipped, _froze = (
            durability._adopt_probe_orphans(
                engaged,
                worker_uuid=parent_uuid,
                sidecar=parent_sidecar,
                journal_lines=[],
                claims={},
                census=durability._OwnerCensus(frozenset({parent_uuid}), {}, False),
                fence_live=True,
            )
        )
        assert merged is None, "parent checkpoint already holds the probe counts"
        assert claimed == []
        assert markers[0] in consumed
        assert recovered == [(parent_uuid, seq)], "marker evidence heals the live claim"
        assert orphan_keys == set()

    def test_failed_rename_is_loud(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        parent_uuid = call_counters.get_worker_uuid()
        call_counters.record_direct_call("C_Parent", 0)
        probe_sidecar = _plant_probe_orphan(engaged, parent_uuid=parent_uuid, seq=seq)
        real_replace = os.replace

        def _fail_probe_replace(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
            if str(src) == str(probe_sidecar):
                raise OSError("EROFS")
            return real_replace(src, dst, *args, **kwargs)

        def _fail_unlink(path: Any, *args: Any, **kwargs: Any) -> Any:
            raise OSError("EACCES")

        monkeypatch.setattr(os, "unlink", _fail_unlink)
        monkeypatch.setattr(os, "replace", _fail_probe_replace)
        with pytest.raises(durability.CounterPersistenceError, match="consumed"):
            ingest_probe_payload(tmp_path / "missing-cov.json", seq=seq, sidecar_path=probe_sidecar)
        assert probe_sidecar.exists(), "unprotected evidence is retained, not dropped"

    def test_torn_consumed_marker_is_debris(self, engaged: Path) -> None:
        engaged.mkdir(parents=True, exist_ok=True)
        marker = engaged / f"probe-consumed-{_UUID_A[:8]}-3-feedface.json"
        marker.write_text("{torn", encoding="utf-8")
        merged, claimed, consumed, recovered, orphan_keys, adopted, _skipped, _froze = (
            durability._adopt_probe_orphans(
                engaged,
                worker_uuid=_UUID_A,
                sidecar=None,
                journal_lines=[],
                claims={},
                census=durability._OwnerCensus(frozenset({_UUID_A}), {}, False),
                fence_live=True,
            )
        )
        assert merged is None
        assert claimed == []
        assert marker in consumed
        assert recovered == []
        assert orphan_keys == set()

    def test_missing_sidecar_counts_as_deleted(self, engaged: Path, tmp_path: Path) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        parent_uuid = call_counters.get_worker_uuid()
        call_counters.record_direct_call("C_Parent", 0)
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 3]],
                    receipt={"worker_uuid": _UUID_B, "probe_seq": seq},
                )
            ),
            encoding="utf-8",
        )
        # The writer suppresses I/O failures: valid coverage may arrive
        # with no sidecar at all. That is success, not a rename target.
        missing = engaged / f"probe-{parent_uuid[:8]}-{seq}-feedface.json"
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=missing) == "folded"
        assert list(engaged.glob("probe-consumed-*.json")) == []

    def test_foreign_sidecar_name_is_loud_on_delete_failure(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        call_counters.get_worker_uuid()
        call_counters.record_direct_call("C_Parent", 0)
        weird = engaged / "weird-sidecar.json"
        weird.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": seq,
                    "counters": [["m", "C_Login", 0, 4]],
                }
            ),
            encoding="utf-8",
        )

        def _fail_unlink(path: Any, *args: Any, **kwargs: Any) -> Any:
            raise OSError("EACCES")

        monkeypatch.setattr(os, "unlink", _fail_unlink)
        with pytest.raises(durability.CounterPersistenceError, match="consumed"):
            ingest_probe_payload(tmp_path / "missing-cov.json", seq=seq, sidecar_path=weird)
        assert weird.exists()


# --------------------------------------------------------------------------
# I1 (live half): probe ingest flushes the parent before deleting the sidecar
# --------------------------------------------------------------------------


class TestProbeFlushCommit:
    def test_probe_fold_commits_parent_checkpoint(self, engaged: Path, tmp_path: Path) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        parent_uuid = call_counters.get_worker_uuid()
        call_counters.record_direct_call("C_Parent", 0)
        info = call_counters.registration_info()
        assert info is not None
        sidecar = Path(info["sidecar_path"])
        # K=1: the parent call already flushed; the probe fold still commits
        # (flush-then-delete) with the folded counts.
        assert json.loads(sidecar.read_text(encoding="utf-8"))["in_progress"]["total_calls"] == 1
        probe_sidecar = _plant_probe_orphan(engaged, parent_uuid=parent_uuid, seq=seq)
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 3]],
                    receipt={"worker_uuid": _UUID_B, "probe_seq": seq},
                )
            ),
            encoding="utf-8",
        )
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=probe_sidecar) == "folded"
        assert not probe_sidecar.exists(), "flush-then-delete: sidecar goes after commit"
        assert sidecar.exists(), "below-K fold must flush the parent checkpoint"
        on_disk = json.loads(sidecar.read_text(encoding="utf-8"))
        assert on_disk["in_progress"]["total_calls"] == 4, "1 parent + 3 probe"
        assert {"worker_uuid": _UUID_B, "probe_seq": seq} in on_disk["receipts"]

    def test_partial_path_flushes_before_delete(self, engaged: Path, tmp_path: Path) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        seq = call_counters.assign_probe_seq()
        parent_uuid = call_counters.get_worker_uuid()
        info_before = call_counters.registration_info()
        assert info_before is None, "no provider call yet: unregistered"
        cov = tmp_path / "cov.json"
        cov.write_text('{"call_log": ', encoding="utf-8")
        probe_sidecar = _plant_probe_orphan(
            engaged,
            parent_uuid=parent_uuid,
            seq=seq,
            counters=[["m", "C_Login", 0, 6]],
        )
        assert ingest_probe_payload(cov, seq=seq, sidecar_path=probe_sidecar) == "partial"
        assert not probe_sidecar.exists()
        info = call_counters.registration_info()
        assert info is not None
        on_disk = json.loads(Path(info["sidecar_path"]).read_text(encoding="utf-8"))
        assert on_disk["in_progress"]["total_calls"] == 6
        assert on_disk["receipts"] == [], "partial evidence never earns a receipt"

    def test_probe_sidecar_retained_when_parent_flush_fails(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.testcases._probes.runner import ingest_probe_payload

        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.ensure_registered()
        seq = call_counters.assign_probe_seq()
        parent_uuid = call_counters.get_worker_uuid()
        probe_sidecar = _plant_probe_orphan(engaged, parent_uuid=parent_uuid, seq=seq)
        cov = tmp_path / "cov.json"
        cov.write_text(
            json.dumps(
                _coverage_payload(
                    [["m", "C_Login", 0, 4]],
                    receipt={"worker_uuid": _UUID_B, "probe_seq": seq},
                )
            ),
            encoding="utf-8",
        )
        original = call_counters.write_sidecar_atomic
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            ingest_probe_payload(cov, seq=seq, sidecar_path=probe_sidecar)
        assert probe_sidecar.exists(), "retain the probe sidecar on flush failure"
        assert call_counters.serialize_current()["total_calls"] == 4
        # The retained evidence flushes on demand once the writer recovers.
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", original)
        assert call_counters.flush_counters() is True
        info = call_counters.registration_info()
        assert info is not None
        on_disk = json.loads(Path(info["sidecar_path"]).read_text(encoding="utf-8"))
        assert on_disk["in_progress"]["total_calls"] == 4
        assert {"worker_uuid": _UUID_B, "probe_seq": seq} in on_disk["receipts"]


# --------------------------------------------------------------------------
# Area B (rc3): eager registration at probe-sidecar assignment
# --------------------------------------------------------------------------


class TestEagerProbeRegistration:
    def test_run_probe_registers_before_spawn(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.testcases._probes.runner import run_probe

        def _boom(*args: Any, **kwargs: Any) -> None:
            raise OSError("no spawn")

        monkeypatch.setattr(subprocess, "Popen", _fake_popen_factory(on_spawn=_boom))
        with pytest.raises(OSError, match="no spawn"):
            run_probe("_echo", {"module_path": "/x.so"})
        # The parent registered before the (failed) spawn: a child that
        # dies instantly still leaves attributable evidence.
        assert list((engaged / "registrations").glob("*.json")) != []

    def test_run_probe_sealed_fails_before_spawn(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from pkcs11_check.testcases._probes.runner import run_probe

        durability.seal(engaged, reason="test")
        calls: list[Any] = []

        def _spy(*args: Any, **kwargs: Any) -> None:
            calls.append(1)

        monkeypatch.setattr(subprocess, "Popen", _fake_popen_factory(on_spawn=_spy))
        with pytest.raises(durability.CounterPersistenceError):
            run_probe("_echo", {"module_path": "/x.so"})
        assert calls == [], "sealed probes never spawn (fail fast, no phantom traffic)"

    def test_run_probe_strips_ambient_probe_context_when_disengaged(
        self, disengaged: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from pkcs11_check.testcases._probes.runner import run_probe

        f2_keys = (
            durability.PROBE_PARENT_ENV,
            durability.PROBE_RUN_ENV,
            durability.PROBE_UNIT_ENV,
            durability.PROBE_ATTEMPT_ENV,
            durability.PROBE_ROLE_ENV,
            durability.PROBE_ISOLATION_ENV,
        )
        for key in f2_keys:
            monkeypatch.setenv(key, "ambient-leak")
        seen: dict[str, str] = {}

        def _capture(*args: Any, **kwargs: Any) -> None:
            seen.update(kwargs.get("env", {}))

        monkeypatch.setattr(subprocess, "Popen", _fake_popen_factory(on_spawn=_capture))
        result = run_probe("_echo", {"module_path": "/x.so"})
        assert result.returncode == 0
        for key in f2_keys:
            assert key not in seen, "ambient probe context never leaks (H gap pin)"

    def test_run_probe_child_inherits_flush_k(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from pkcs11_check.testcases._probes.runner import run_probe

        # Cadence policy inherits: the child batches (or not) exactly
        # like its parent run (default 1 when unset anywhere).
        monkeypatch.setenv(durability.COUNTERS_FLUSH_K_ENV, "9")
        seen: dict[str, str] = {}

        def _capture(*args: Any, **kwargs: Any) -> None:
            seen.update(kwargs.get("env", {}))

        monkeypatch.setattr(subprocess, "Popen", _fake_popen_factory(on_spawn=_capture))
        run_probe("_echo", {"module_path": "/x.so"})
        assert seen[durability.COUNTERS_FLUSH_K_ENV] == "9"

    def test_run_probe_exports_parent_context(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from pkcs11_check.testcases._probes.runner import run_probe

        monkeypatch.setenv(call_counters.ISOLATION_ENV, "file")
        seen: dict[str, str] = {}

        def _capture(*args: Any, **kwargs: Any) -> None:
            seen.update(kwargs.get("env", {}))

        monkeypatch.setattr(subprocess, "Popen", _fake_popen_factory(on_spawn=_capture))
        result = run_probe("_echo", {"module_path": "/x.so"})
        assert result.returncode == 0
        parent = call_counters.get_worker_uuid()
        assert seen[durability.PROBE_PARENT_ENV] == parent
        assert seen[durability.PROBE_RUN_ENV] == _RUN
        assert seen[durability.PROBE_UNIT_ENV] == "a.py"
        assert seen[durability.PROBE_ATTEMPT_ENV] == "0"
        assert seen[durability.PROBE_ROLE_ENV] == "unit"
        assert seen[durability.PROBE_ISOLATION_ENV] == "file"


# --------------------------------------------------------------------------
# Probe tops: consumed-marker routing + writer-incarnation stamping
# --------------------------------------------------------------------------


def test_mark_probe_consumed_uses_full_uuid(tmp_path: Path) -> None:
    """#88R5-4: new markers carry the full parent uuid for routing."""
    pid, birth = _dead_pid_with_birth()
    stamped = _plant_probe_orphan(
        tmp_path,
        parent_uuid=_UUID_A,
        seq=3,
        identity=_probeid_identity(_UUID_A),
        pid=pid,
        birth=None,
    )
    marked = durability.mark_probe_consumed(stamped)
    assert marked.name == f"probe-consumed-{_UUID_A}-3-feedface.json"
    assert durability._parse_consumed_probe_filename(marked.name) == (_UUID_A, 3)
    legacy = _plant_probe_orphan(tmp_path, parent_uuid=_UUID_A, seq=4, nonce="bead1234")
    marked_legacy = durability.mark_probe_consumed(legacy)
    assert marked_legacy.name == f"probe-consumed-{_UUID_A[:8]}-4-bead1234.json"
    assert durability._parse_consumed_probe_filename(marked_legacy.name) == (
        _UUID_A[:8],
        4,
    )


def test_mark_probe_consumed_prefers_parent_param(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#88R6-2c: the caller's uuid survives a stamp-read fault."""
    pid, birth = _dead_pid_with_birth()
    sidecar = _plant_probe_orphan(
        tmp_path,
        parent_uuid=_UUID_A,
        seq=3,
        identity=_probeid_identity(_UUID_A),
        pid=pid,
        birth=None,
    )
    real_read_text = Path.read_text

    def _eperm_sidecar(self: Path, *args: Any, **kwargs: Any) -> str:
        if self.name == sidecar.name:
            raise PermissionError("injected sidecar EPERM")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _eperm_sidecar)
    marked = durability.mark_probe_consumed(sidecar, parent_uuid=_UUID_A)
    assert marked.name == f"probe-consumed-{_UUID_A}-3-feedface.json"


def test_mark_probe_consumed_legacy_without_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#88R6-2c: no param and no readable stamp keeps the legacy name."""
    sidecar = _plant_probe_orphan(tmp_path, parent_uuid=_UUID_A, seq=4, nonce="bead1234")
    real_read_text = Path.read_text

    def _eperm_sidecar(self: Path, *args: Any, **kwargs: Any) -> str:
        if self.name == sidecar.name:
            raise PermissionError("injected sidecar EPERM")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _eperm_sidecar)
    marked = durability.mark_probe_consumed(sidecar)
    assert marked.name == f"probe-consumed-{_UUID_A[:8]}-4-bead1234.json"


def test_probe_sidecar_stamps_writer_incarnation(tmp_path: Path) -> None:
    """#88R3F4: probe writes bind the slot to the writer's incarnation."""
    path = tmp_path / "probe-abcdef12-0-feedface.json"
    durability.write_probe_sidecar(
        path,
        worker_uuid=_UUID_B,
        probe_seq=0,
        counters=[["m", "C_Login", 0, 1]],
        pid=4242,
        birth=9876543210,
    )
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["pid"] == 4242
    assert payload["birth_token"] == 9876543210
    legacy = tmp_path / "probe-abcdef12-1-feedface.json"
    durability.write_probe_sidecar(legacy, worker_uuid=_UUID_B, probe_seq=1, counters=[])
    assert "pid" not in json.loads(legacy.read_text(encoding="utf-8"))
