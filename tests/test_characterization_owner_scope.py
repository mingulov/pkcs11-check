"""No-provider contracts for scoped owner-only token setup and case admission."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.core.characterization import disposable_owner_worker as owner
from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError


def test_fresh_fixture_claim_refuses_written_token_and_wrong_module_before_loading(
    tmp_path: Path,
) -> None:
    tokens = tmp_path / "tokens"
    tokens.mkdir(mode=0o700)
    fake = tmp_path / "module.so"
    fake.write_bytes(b"synthetic substitute bytes, never execute")
    previous = tokens / "old"
    previous.write_bytes(b"existing object")
    with pytest.raises(CapsuleTransportError, match="not empty"):
        owner._check_fresh_inputs(tokens, fake, owner._MODULE_SHA256)
    assert previous.read_bytes() == b"existing object"
    previous.unlink()
    with pytest.raises(CapsuleTransportError, match="module bytes"):
        owner._check_fresh_inputs(tokens, fake, owner._MODULE_SHA256)
    assert not list(tokens.iterdir())


def test_scope_absent_in_direct_pytest() -> None:
    assert owner.current_admission() is None


def test_owner_scope_does_not_allow_case_with_other_module_digest(tmp_path: Path) -> None:
    with pytest.raises(CapsuleTransportError):
        owner._check_fresh_inputs(tmp_path, tmp_path / "other", owner._MODULE_SHA256)


def test_export_strips_captured_output_and_rejects_non_receipt_bytes() -> None:
    from pkcs11_check.core.characterization import disposable_owner_export as export

    row = {
        "$report_type": "TestReport",
        "nodeid": (
            "/runtime/site-packages/pkcs11_check/testcases/characterization_disposable/"
            "probe_aes.py::test_aes_public_known_answer[encrypt-aes_ecb_128_2blocks]"
        ),
        "when": "call",
        "outcome": "failed",
        "longrepr": "generated PIN canary",
        "sections": [["captured stdout", "private token state canary"]],
        "user_properties": [["unknown", "secret property canary"]],
    }
    projected = export._project(row)
    assert projected is not None
    assert set(projected) == {"$report_type", "nodeid", "when", "outcome", "user_properties"}
    assert projected["nodeid"].startswith("characterization_disposable/probe_aes.py::")
    assert projected["user_properties"] == []
    assert "canary" not in repr(projected)
    import json

    with pytest.raises(CapsuleTransportError, match="unreviewed content"):
        export.verify_export(json.dumps(row).encode() + b"\n")
    assert export._project(dict(row, nodeid="tmp/probe_attack.py::test_a")) is None


def test_host_and_forged_scope_refuse_before_raw_loader(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    from types import SimpleNamespace

    from pkcs11_check.raw.api import RawPKCS11

    def would_load(*args: object, **kwargs: object) -> None:
        pytest.fail("found native load before trusted capsule admission")

    monkeypatch.setattr(RawPKCS11, "from_lib", would_load)
    with pytest.raises(CapsuleTransportError):
        owner._run_reviewed_inner()
    with monkeypatch.context() as scoped:
        scoped.setattr(sys, "flags", SimpleNamespace(isolated=1, no_site=1))
        for key in list(owner.os.environ):
            scoped.delenv(key)
        for key, value in owner._ENV.items():
            scoped.setenv(key, value)
        scoped.chdir("/")
        with pytest.raises(CapsuleTransportError, match="Unexpected host filesystem"):
            owner._run_reviewed_inner()


def test_post_admission_store_substitution_refuses_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    from typing import cast

    from pkcs11_check.raw.api import RawPKCS11

    tokens = tmp_path / "tokens"
    tokens.mkdir(mode=0o700)
    module = tmp_path / "module"
    module.write_bytes(b"inert bytes")
    monkeypatch.setattr(owner, "_TOKENS", tokens)
    monkeypatch.setattr(owner, "_MODULE", module)
    fd = os.open(tokens, os.O_RDONLY | os.O_DIRECTORY)
    try:
        st = module.stat()
        scope = owner._Admission(
            cast(RawPKCS11, object()),
            fd,
            owner.transport._identity(fd),
            (st.st_dev, st.st_ino),
            0,
            bytearray(b"inert"),
        )
        token = owner._CURRENT.set(scope)
        try:
            assert owner.current_admission() is scope
            tokens.rename(tmp_path / "old")
            tokens.mkdir(mode=0o700)
            with pytest.raises(CapsuleTransportError, match="not the admitted instance"):
                owner.current_admission()
        finally:
            owner._CURRENT.reset(token)
        assert owner.current_admission() is None
    finally:
        os.close(fd)


def test_fresh_token_mock_rejects_preinitialized_slot_then_bootstraps_exact_new_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from typing import cast

    from pkcs11_check.raw.api import RawPKCS11
    from pkcs11_check.raw.types_std import CKF_TOKEN_INITIALIZED, CKF_USER_PIN_INITIALIZED, CKR_OK

    calls: list[tuple[str, int]] = []

    class StandIn:
        def C_InitToken(self, slot: int, *args: object) -> int:  # noqa: N802
            calls.append(("init-token", slot))
            return CKR_OK

        def C_InitPIN(self, session: int, *args: object) -> int:  # noqa: N802
            calls.append(("init-pin", session))
            return CKR_OK

        def C_CloseSession(self, session: int) -> int:  # noqa: N802
            calls.append(("close", session))
            return CKR_OK

    raw = cast(RawPKCS11, StandIn())
    label = b"fixture fixed public label".ljust(32)
    monkeypatch.setattr(
        owner, "_slot_rows", lambda raw: [(7, b"outside", int(CKF_TOKEN_INITIALIZED))]
    )
    with pytest.raises(CapsuleTransportError, match="one fresh slot"):
        owner._fresh_token(raw, bytearray(b"inert1"), bytearray(b"inert2"), label)
    assert calls == []

    slots = iter(
        [
            [(7, b"placeholder", 0)],
            [(137, label, int(CKF_TOKEN_INITIALIZED)), (100, b"placeholder", 0)],
            [
                (137, label, int(CKF_TOKEN_INITIALIZED | CKF_USER_PIN_INITIALIZED)),
                (100, b"placeholder", 0),
            ],
        ]
    )
    monkeypatch.setattr(owner, "_slot_rows", lambda raw: next(slots))
    monkeypatch.setattr(
        "pkcs11_check.raw.bootstrap.open_session",
        lambda raw, slot, flags: calls.append(("open", slot)) or 11,
    )
    monkeypatch.setattr(
        "pkcs11_check.raw.bootstrap.login_user",
        lambda raw, session, role, pin: calls.append(("login", session)),
    )
    monkeypatch.setattr(
        "pkcs11_check.raw.bootstrap.logout", lambda raw, session: calls.append(("logout", session))
    )
    assert owner._fresh_token(raw, bytearray(b"inert1"), bytearray(b"inert2"), label) == 137
    assert calls == [
        ("init-token", 7),
        ("open", 137),
        ("login", 11),
        ("init-pin", 11),
        ("logout", 11),
        ("close", 11),
    ]


def test_launcher_does_not_export_untyped_child_stdout_or_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from contextlib import contextmanager
    from subprocess import CompletedProcess

    from pkcs11_check.core.characterization import disposable_owner_launch as launch

    @contextmanager
    def prepared(bundle: Path):
        yield bundle, bundle, b"inert module not real"

    def child(usr: Path, site: Path, module: bytes | None) -> CompletedProcess[bytes]:
        sample = (
            b'{"generated_PIN":"canary"}\n'
            if module
            else b"reviewed runtime inert fixture confirmed\n"
        )
        return CompletedProcess([], 0, sample, b"token stderr canary")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(launch, "prepared_runtime", prepared)
    monkeypatch.setattr(launch, "_run_in_root", child)
    with pytest.raises(CapsuleTransportError, match="unreviewed content"):
        launch.run_reviewed_owner(tmp_path)
    assert not list(tmp_path.iterdir())


def test_export_rejects_duplicate_json_keys_before_any_bytes_leave() -> None:
    from pkcs11_check.core.characterization.disposable_owner_export import verify_export

    forged = (
        b'{"$report_type":"private PIN canary","$report_type":"SessionStart"}\n'
        b'{"$report_type":"SessionFinish","exitstatus":0}\n'
    )
    with pytest.raises(CapsuleTransportError, match="canonical"):
        verify_export(forged)


def test_worker_rejects_unexpected_open_descriptors() -> None:
    import os

    read, write = os.pipe()
    try:
        with pytest.raises(CapsuleTransportError, match="Unexpected inherited descriptor"):
            owner._standard_fds_only()
    finally:
        os.close(read)
        os.close(write)


def test_native_reporter_reads_projected_skip_and_no_oracle(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import json

    from pkcs11_check.core.characterization.disposable_owner_export import safe_report
    from pkcs11_check.report.__main__ import main as report

    prefix = "/runtime/site-packages/pkcs11_check/testcases/characterization_disposable/"
    observed_case = (
        prefix + "probe_aes.py::test_aes_public_known_answer[encrypt-aes_ecb_128_2blocks]"
    )
    skipped_case = (
        prefix + "probe_aes.py::test_aes_public_known_answer[decrypt-aes_ecb_128_2blocks]"
    )
    observation = {
        "operation": "C_Encrypt",
        "mechanism": "CKM_AES_ECB",
        "parameters": {"key_bits": 128},
        "ckr": 84,
        "behavior": "refused",
        "oracle": None,
        "context": {"profile": "disposable", "fixture": "disposable_serial_session"},
    }
    rows = [{"$report_type": "SessionStart"}]
    for node, stages in (
        (observed_case, ["setup", "call", "teardown"]),
        (skipped_case, ["setup", "teardown"]),
    ):
        for stage in stages:
            rows.append(
                {
                    "$report_type": "TestReport",
                    "nodeid": node,
                    "when": stage,
                    "outcome": "skipped" if node == skipped_case and stage == "setup" else "passed",
                    "user_properties": [["pkcs11_characterization_v2", observation]]
                    if stage == "call"
                    else [],
                    "longrepr": "PIN canary must not leave",
                    "sections": [["captured", "untyped canary"]],
                }
            )
    rows.append({"$report_type": "SessionFinish", "exitstatus": 0})
    original = tmp_path / "report.jsonl"
    original.write_bytes(safe_report(rows))
    assert b"canary" not in original.read_bytes()
    assert report(["characterize", "--report", str(original), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["input_errors"] == []
    profile = payload["profiles"]["profile"]
    assert profile["source"]["session_complete"]
    attempts = profile["attempts"]
    assert len(attempts) == 2
    assert attempts[0]["node"].startswith("characterization_disposable/probe_aes.py::")
    assert attempts[0]["observations"] == [observation]
    assert attempts[1]["collection"] == "skipped" and attempts[1]["observations"] == []
    assert "diagnostic_summary" not in profile


def test_framework_record_must_belong_to_the_running_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.core.characterization import disposable_owner_runtime as runtime

    class WrongInstallation:
        def locate_file(self, name: str) -> Path:
            return tmp_path / "unrelated-wheel" / name

        @property
        def files(self) -> list[str]:
            pytest.fail("read manifests from a different installation")

    monkeypatch.setattr(
        runtime.importlib.metadata, "distributions", lambda **kw: [WrongInstallation()]
    )
    with pytest.raises(CapsuleTransportError, match="currently running framework"):
        runtime._stage_installed_framework(tmp_path / "output")
    assert not list(tmp_path.iterdir())


def test_framework_owner_scope_refuses_duplicate_distribution_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.core.characterization import disposable_owner_runtime as runtime

    class MetadataMustStayUnread:
        def locate_file(self, name: str) -> Path:
            pytest.fail("must reject duplicate framework metadata before selecting a candidate")

    copies = [MetadataMustStayUnread(), MetadataMustStayUnread()]
    monkeypatch.setattr(runtime.importlib.metadata, "distributions", lambda **kw: copies)
    with pytest.raises(CapsuleTransportError, match="exactly one installed framework distribution"):
        runtime._stage_installed_framework(tmp_path / "output")


def test_direct_conftest_import_does_not_require_linux_resource_module() -> None:
    import os
    import subprocess
    import sys

    source = str(Path(owner.__file__).parent.parents[2])
    child = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            (
                "import sys; import pytest; sys.modules['resource'] = None; "
                "from pkcs11_check.testcases.characterization_disposable import conftest; "
                "assert conftest.current_admission() is None"
            ),
        ],
        env={**os.environ, "PYTHONPATH": source},
        capture_output=True,
        check=False,
        timeout=15,
    )
    assert child.returncode == 0, child.stderr.decode(errors="replace")
