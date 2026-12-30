"""Contract tests for the post-publish (TestPyPI + PyPI) validation gate workflow."""

from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = REPO_ROOT / ".github/workflows/pypi-gate.yml"

# Pinned action majors: checkout/upload-artifact track the sibling workflows;
# setup-python is gate-only (siblings provision Python via astral-sh/setup-uv).
_CHECKOUT_ACTION = "actions/checkout@v6"
_SETUP_PYTHON_ACTION = "actions/setup-python@v5"
_UPLOAD_ARTIFACT_ACTION = "actions/upload-artifact@v7"

# GitHub expressions are substituted before bash runs; stub them so `bash -n`
# sees only the shell the runner will execute.
_EXPRESSION = re.compile(r"\$\{\{.*?\}\}")


def _workflow() -> dict[str, Any]:
    loaded = yaml.load(WORKFLOW_PATH.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert isinstance(loaded, dict)
    return loaded


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    steps = job["steps"]
    assert isinstance(steps, list) and steps
    return steps


def _step_index(steps: list[dict[str, Any]], needle: str) -> int:
    for index, step in enumerate(steps):
        if needle in str(step.get("name", "")) or needle in str(step.get("uses", "")):
            return index
    names = [str(step.get("name", step.get("uses", "<unnamed>"))) for step in steps]
    raise AssertionError(f"gate stage {needle!r} is missing; steps are: {names}")


def _run_of(steps: list[dict[str, Any]], needle: str) -> str:
    """The `run:` body of the step matching `needle`.

    Assertion strings must be scoped to their own step: a file-wide match
    would still pass if the assertion drifted into an `always()` step.
    """
    for step in steps:
        if needle in str(step.get("name", "")):
            assert "run" in step, f"gate stage {needle!r} has no run: block"
            return str(step["run"])
    raise AssertionError(f"gate stage {needle!r} is missing")


def test_gate_triggers_after_each_publish_and_manually() -> None:
    """Losing an automatic leg or a manual leg must break this guard."""
    workflow = _workflow()

    assert set(workflow["on"]) == {"workflow_run", "workflow_dispatch", "workflow_call"}
    run = workflow["on"]["workflow_run"]
    assert run["workflows"] == ["TestPyPI", "Release"]
    assert run["types"] == ["completed"]
    # Each trigger name must match its actual publish workflow: an upstream
    # rename would silently stop that gate leg from ever firing while staying
    # green.
    for filename, trigger in (
        ("publish-testpypi.yml", "TestPyPI"),
        ("publish.yml", "Release"),
    ):
        publish = yaml.load(
            (REPO_ROOT / ".github/workflows" / filename).read_text(encoding="utf-8"),
            Loader=yaml.BaseLoader,
        )
        assert publish["name"] == trigger
    for trigger in ("workflow_dispatch", "workflow_call"):
        version_input = workflow["on"][trigger]["inputs"]["version"]
        assert version_input["required"] == "false"
        assert version_input["type"] == "string"
        assert "latest on that index" in version_input["description"]
    dispatch_index = workflow["on"]["workflow_dispatch"]["inputs"]["index"]
    assert dispatch_index["required"] == "false"
    assert dispatch_index["type"] == "choice"
    assert dispatch_index["options"] == ["test", "prod"]
    assert dispatch_index["default"] == "test"
    call_index = workflow["on"]["workflow_call"]["inputs"]["index"]
    assert call_index["required"] == "false"
    assert call_index["type"] == "string"


def test_gate_matrix_covers_every_os_and_artifact() -> None:
    """Dropping an OS or an artifact kind must break this guard."""
    workflow = _workflow()

    assert set(workflow["jobs"]) == {"prepare", "validate"}
    job = workflow["jobs"]["validate"]
    # Every leg validates the one version prepare pinned: resolving "latest"
    # per leg diverged within a single run (CDN-cached index reads).
    assert job["needs"] == ["prepare"]
    assert job["runs-on"] == "${{ matrix.os }}"
    assert job["strategy"]["fail-fast"] == "false"
    assert job["strategy"]["matrix"]["os"] == ["ubuntu-latest", "windows-latest", "macos-latest"]
    assert job["strategy"]["matrix"]["artifact"] == ["wheel", "sdist"]
    # No silent leg-dropping: exclude/include could shrink the matrix unseen.
    assert "exclude" not in job["strategy"]["matrix"]
    assert "include" not in job["strategy"]["matrix"]


def test_gate_is_read_only_and_can_never_publish() -> None:
    """Any publish/tag/release capability in the gate must break this guard."""
    workflow = _workflow()

    # actions:read exists only to download the gate-binding record from the
    # triggering publish run (R5-1); the gate still writes nothing anywhere.
    assert workflow["permissions"] == {"contents": "read", "actions": "read"}
    source = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "contents: write" not in source
    assert "id-token" not in source
    assert "git tag" not in source
    assert "gh release" not in source
    assert "pypi-publish" not in source
    assert "upload.pypi.org" not in source

    # The automatic leg only validates successful publish runs; manual legs run.
    # Pinned exactly: a substring check would pass inverted `!= success` logic.
    job = workflow["jobs"]["validate"]
    assert job["if"] == (
        "${{ github.event_name != 'workflow_run'"
        " || github.event.workflow_run.conclusion == 'success' }}"
    )

    uses = [step.get("uses", "") for step in _steps(job)]
    assert _CHECKOUT_ACTION in uses
    assert _SETUP_PYTHON_ACTION in uses
    assert _UPLOAD_ARTIFACT_ACTION in uses


def test_gate_runs_install_version_doctor_fetch_smoke_report_in_order() -> None:
    """Reordering or dropping a gate stage must break this guard."""
    job = _workflow()["jobs"]["validate"]
    steps = _steps(job)

    order = [
        _step_index(steps, needle)
        for needle in (
            "Install ${{ matrix.artifact }} from the pinned index",
            "Version check",
            "Entry-point check",
            "Published-artifact meta-tests",
            "Install SoftHSM2",
            "doctor (pre-fetch)",
            "Fetch vectors",
            "doctor (post-fetch)",
            "Smoke (installed package)",
            "Vector slice (fetch-then-test proof)",
            "Behavior profile",
            "Report",
            "Summarize",
            _UPLOAD_ARTIFACT_ACTION,
        )
    ]
    assert order == sorted(order), [steps[i].get("name", steps[i].get("uses")) for i in order]

    commands = "\n".join(step["run"] for step in steps if "run" in step)
    # Each leg installs its exact file by URL retained from the await loop
    # (R2-3/R3-2): pip consults every index without preferring --index-url,
    # so index-based installs could mix bytes across indexes; install reads
    # no index itself, so there is no second failure point. The legs differ
    # by file, never by pip flags; deps come from PyPI only.
    assert "--only-binary" not in commands
    assert "--no-binary" not in commands
    assert "test.pypi.org" not in commands
    install_run = _run_of(steps, "Install ${{ matrix.artifact }} from the pinned index")
    assert '"$ARTIFACT_URL"' in install_run
    assert "--index-url https://pypi.org/simple/" in install_run
    assert "urlopen" not in install_run
    assert "findall" not in install_run
    # R4-2: pip gets an empty config file (per-OS null device), so no
    # pip.conf extra index can join the explicit prod index. R6: emitted
    # without a newline -- print() on Windows yields "NUL\r", which pip
    # would not recognize as the null device.
    assert "PIP_CONFIG_FILE=" in install_run
    assert "sys.stdout.write(os.devnull)" in install_run
    assert "print(os.devnull)" not in install_run
    install_step = next(s for s in steps if "from the pinned index" in str(s.get("name", "")))
    assert install_step["env"]["ARTIFACT_URL"] == "${{ steps.await.outputs.artifact_url }}"
    # R3-3: pip merges an inherited PIP_EXTRA_INDEX_URL alongside the
    # explicit index; the step empties it so deps resolve from prod only.
    assert install_step["env"]["PIP_EXTRA_INDEX_URL"] == ""
    # Fresh 3.12 (the oldest supported interpreter) on every OS.
    setup = next(step for step in steps if step.get("uses") == _SETUP_PYTHON_ACTION)
    assert setup["with"] == {"python-version": "3.12"}
    # One SoftHSM provisioning per OS, each writing the same P11_* contract.
    providers = [step for step in steps if "Install SoftHSM2" in str(step.get("name", ""))]
    assert sorted(step["if"] for step in providers) == [
        "runner.os == 'Linux'",
        "runner.os == 'Windows'",
        "runner.os == 'macOS'",
    ]
    doctor_pre = _step_index(steps, "doctor (pre-fetch)")
    for step in providers:
        for var in ("P11_MODULE=", "P11_SLOT=", "P11_PIN=1234", "SOFTHSM2_CONF="):
            assert var in step["run"], f"{step.get('name')}: missing {var}"
        assert steps.index(step) < doctor_pre, f"{step.get('name')}: must precede doctor"
    # The smoke and vector summaries must prove execution, not empty green —
    # scoped to their own steps so drifting into an always() step still fails.
    for needle in ("Smoke (installed package)", "Vector slice (fetch-then-test proof)"):
        run_body = _run_of(steps, needle)
        assert 'summary["passed"] > 0' in run_body, needle
        assert 'summary["failed"] == 0' in run_body, needle


@pytest.mark.parametrize(
    ("change", "accepted"),
    [
        ({}, True),
        ({"failed": 3}, True),  # a finding about the module
        ({"total": 999}, False),
        ({"incomplete": True}, False),
        ({"passed": 0}, False),
    ],
)
def test_the_profile_of_the_gate_needs_a_result_for_each_planned_case(
    tmp_path: Path, change: dict[str, Any], accepted: bool
) -> None:
    body = _run_of(_steps(_workflow()["jobs"]["validate"]), "Behavior profile")
    assert "profile --disposable" in body and 'test "$code" -le 1' in body
    script = body.partition("<<'PY'\n")[2].rpartition("PY")[0]
    summary = {"passed": 391, "failed": 0, "skipped": 612, "total": 1003, "incomplete": False}
    (tmp_path / "results.json").write_text(
        json.dumps({"summary": summary | change}), encoding="utf-8"
    )
    (tmp_path / "profile-selection.json").write_text('{"selected": 1003}', encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    assert (done.returncode == 0) is accepted, done.stderr
    assert "profile OK" in done.stdout or not accepted


def test_gate_linux_softhsm_install_retries_transient_mirror_failures() -> None:
    """Run 46240482843: bare apt died on mirror 503s; the step retries bounded."""
    job = _workflow()["jobs"]["validate"]
    steps = _steps(job)
    body = _run_of(steps, "Install SoftHSM2 (Linux)")
    assert "until sudo apt-get update && sudo apt-get install -y softhsm2" in body
    assert "attempt=0" in body
    assert 'if [ "$attempt" -ge 5 ]; then exit 1; fi' in body
    assert "sleep 30" in body


def test_ci_smoke_softhsm_install_has_same_retry_guard() -> None:
    """Main CI shares the gate's apt retry (same flake, run 46240482843)."""
    ci = yaml.safe_load((REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = _steps(ci["jobs"]["smoke-softhsm2"])
    bodies = [
        str(step.get("run", ""))
        for step in steps
        if "apt-get install -y softhsm2" in str(step.get("run", ""))
    ]
    assert len(bodies) == 1, f"expected one CI apt install step, found {len(bodies)}"
    (body,) = bodies
    assert "until sudo apt-get update && sudo apt-get install -y softhsm2" in body
    assert 'if [ "$attempt" -ge 5 ]; then exit 1; fi' in body


def test_gate_pins_one_settled_version_for_every_leg() -> None:
    """The prepare job must settle "latest", await the release files, and pin
    one version for the whole matrix. Per-leg resolution diverged within one
    run (stale CDN reads), and installing straight after upload raced index
    propagation (metadata visible before files)."""
    workflow = _workflow()
    prepare = workflow["jobs"]["prepare"]

    assert prepare["runs-on"] == "ubuntu-latest"
    assert prepare["outputs"] == {
        "version": "${{ steps.candidate.outputs.version }}",
        "index": "${{ steps.candidate.outputs.index }}",
        "simple_url": "${{ steps.candidate.outputs.simple_url }}",
    }
    # Same leg gate as validate: a failed publish must skip prepare too.
    validate = workflow["jobs"]["validate"]
    assert prepare["if"] == validate["if"]

    steps = _steps(prepare)
    resolve = next(step for step in steps if "await candidate version" in str(step.get("name", "")))
    assert resolve["name"] == "Resolve and await candidate version"
    assert resolve["id"] == "candidate"
    assert resolve["env"] == {
        "REQUESTED": "${{ inputs.version }}",
        "REQUESTED_INDEX": "${{ inputs.index }}",
        "EVENT_NAME": "${{ github.event_name }}",
        "TRIGGERING_WORKFLOW": "${{ github.event.workflow_run.name }}",
        "TRIGGERING_RUN_ID": "${{ github.event.workflow_run.id }}",
        "GITHUB_TOKEN": "${{ github.token }}",
        "GITHUB_API_URL": "${{ github.api_url }}",
    }
    run_body = str(resolve["run"])
    # An explicitly requested version skips the settle; "latest" must prove
    # stability across consecutive identical reads, not one possibly stale read.
    assert 'os.environ.get("REQUESTED"' in run_body
    assert "SETTLE_READS" in run_body
    assert "len(set(" in run_body
    # The wait polls the same simple index pip will read, for BOTH release
    # files; pinning on metadata alone reintroduces the propagation race.
    # Both index hosts derive from the attested index in this one step.
    assert '"pypi.org" if index == "prod" else "test.pypi.org"' in run_body
    assert 'f"https://{host}/pypi/pkcs11-check/json"' in run_body
    assert 'f"https://{host}/simple/pkcs11-check/"' in run_body
    assert "INDEX_URL" not in run_body
    assert ".tar.gz" in run_body and "-{version}-" in run_body
    assert "WAIT_DEADLINE" in run_body
    # Bounded network I/O throughout: a hung index must fail loudly instead
    # of stalling up to the job timeout.
    assert "timeout=" in run_body
    assert "GITHUB_OUTPUT" in run_body

    # Every validate leg consumes the pinned version; no leg may resolve or
    # pin its own (that was the divergence).
    validate_source = "\n".join(
        f"{step.get('name', '')}\n{step.get('env', '')}\n{step.get('run', '')}"
        for step in _steps(validate)
    )
    assert "steps.candidate" not in validate_source
    assert "test.pypi.org/pypi/pkcs11-check/json" not in validate_source
    assert "pypi/pkcs11-check/json" not in validate_source
    for needle in ("Version check", "Summarize"):
        step = next(s for s in _steps(validate) if needle in str(s.get("name", "")))
        assert step["env"]["VERSION"] == "${{ needs.prepare.outputs.version }}", needle
    # Install consumes the retained artifact URL, not the version (R3-2);
    # its env contract is pinned in the stage-order test above.
    # The legs read the index only through prepare's outputs, never a
    # hardcoded host: the per-leg await and the install share one source.
    assert "needs.prepare.outputs.simple_url" in validate_source
    assert "test.pypi.org/simple" not in validate_source


def test_gate_waits_for_version_on_each_runner_before_install() -> None:
    """Each validate leg must await the pinned version on ITS OWN index view
    before installing. Prepare's single-vantage wait cannot cover other
    runners' CDN edges: run 44460105408 attempt 1 passed prepare, then the
    ubuntu wheel leg's pip saw an index without 0.3.0rc5 (other legs saw
    it) and failed with 'No matching distribution'."""
    job = _workflow()["jobs"]["validate"]
    steps = _steps(job)

    await_idx = _step_index(steps, "Await version on this runner's index")
    install_idx = _step_index(steps, "Install ${{ matrix.artifact }} from the pinned index")
    setup_idx = _step_index(steps, _SETUP_PYTHON_ACTION)
    assert setup_idx < await_idx < install_idx

    step = steps[await_idx]
    assert "if" not in step, "the wait must run on every leg, unconditionally"
    assert step["id"] == "await"
    assert step["env"]["VERSION"] == "${{ needs.prepare.outputs.version }}"
    assert step["env"]["SIMPLE_URL"] == "${{ needs.prepare.outputs.simple_url }}"
    assert step["env"]["ARTIFACT"] == "${{ matrix.artifact }}"
    run_body = _run_of(steps, "Await version on this runner's index")
    # One read, one parser (R3-2): the loop resolves both files' hrefs with
    # a quote-tolerant expression and retains this leg's URL as a step
    # output; both files required (either/or would pass a half-published
    # release). The index arrives via prepare's output, never hardcoded.
    assert 'SIMPLE_URL = os.environ["SIMPLE_URL"]' in run_body
    assert "test.pypi.org" not in run_body
    assert "pypi.org" not in run_body
    assert 'f"pkcs11_check-{version}-py3-none-any.whl"' in run_body
    assert 'f"pkcs11_check-{version}.tar.gz"' in run_body
    assert "href\\s*=\\s*([\"'])([^\"']+)\\1" in run_body
    assert "def page_hrefs(" in run_body
    assert "wheel_name in hrefs and sdist_name in hrefs" in run_body
    assert "artifact_url={hrefs[wanted]}" in run_body
    assert "unknown gate artifact" in run_body
    # R4-3: a resolved URL counts only with an https scheme and an exact
    # filename -- a whitespace-href decoy must not pass the wait.
    assert 'parts.scheme != "https"' in run_body
    assert 'parts.path.rsplit("/", 1)[-1] != name' in run_body
    # Bounded wait (~5 minutes), enforced (not just declared), loud
    # failure, polite polling, bounded network I/O.
    assert "WAIT_DEADLINE = 300" in run_body
    assert "+ WAIT_DEADLINE" in run_body
    assert "time.monotonic() >= deadline" in run_body
    assert "time.sleep(WAIT_INTERVAL)" in run_body
    assert "raise SystemExit" in run_body
    assert "timeout=" in run_body
    # Still the one pinned version: no per-leg resolution or JSON latest.
    assert "steps.candidate" not in run_body
    assert "test.pypi.org/pypi/pkcs11-check/json" not in run_body


def test_gate_index_is_attested_never_guessed() -> None:
    """Prepare must derive the index from an explicit input or the publisher.

    Garbage fails first on every event; an explicit input then wins
    everywhere (a reviewed caller passing one is attested by review, so a
    reusable call from a workflow_run-triggered caller keeps its explicit
    index instead of being overridden); only an omitted input falls through
    to trigger attestation (Release -> prod, TestPyPI -> test) or the test
    default. An unknown trigger fails loudly -- the gate never guesses.
    """
    prepare = _workflow()["jobs"]["prepare"]
    run_body = _run_of(_steps(prepare), "Resolve and await candidate version")
    assert 'os.environ.get("EVENT_NAME"' in run_body
    assert 'os.environ.get("TRIGGERING_WORKFLOW"' in run_body
    assert 'os.environ.get("REQUESTED_INDEX"' in run_body
    garbage_at = run_body.index('raise SystemExit(f"index must be')
    explicit_at = run_body.index('if requested_index in ("test", "prod")')
    attest_at = run_body.index('elif event == "workflow_run"')
    # Order is the contract: garbage rejects before anything is honored,
    # and an explicit input wins before attestation is consulted (R1-F8).
    assert garbage_at < explicit_at < attest_at
    assert 'if triggering == "Release"' in run_body
    assert 'elif triggering == "TestPyPI"' in run_body
    assert 'raise SystemExit(f"unexpected triggering workflow' in run_body
    # The resolved index reaches the legs as an output, and the evidence
    # artifact name carries it so prod/test runs never mix silently.
    validate_source = "\n".join(
        f"{step.get('name', '')}\n{step.get('env', '')}\n{step.get('run', '')}\n"
        f"{step.get('with', '')}"
        for step in _steps(_workflow()["jobs"]["validate"])
    )
    assert "needs.prepare.outputs.index" in validate_source


def test_gate_runs_bind_version_to_triggering_record() -> None:
    """R5-1: automatic runs bind to the publisher's gate-binding record.

    Both publishers upload {version, dry_run}: a publish validates its own
    exact version, a rehearsal validates latest -- no tag inference, no
    settle-agreement on the wrong release. Anything missing or malformed
    stops the run with re-dispatch guidance instead of guessing. Binding
    applies only when the selected index is the trigger's own (a test-index
    call in a Release context settles on TestPyPI, loudly, instead of
    inheriting the production version).
    """
    prepare = _workflow()["jobs"]["prepare"]
    run_body = _run_of(_steps(prepare), "Resolve and await candidate version")
    assert "def triggering_binding()" in run_body
    assert "/actions/runs/" in run_body and "/artifacts?per_page=100" in run_body
    assert '"gate-binding"' in run_body
    assert "_NoAuthRedirect" in run_body
    assert 'remove_header("Authorization")' in run_body
    assert "archive_download_url" in run_body
    assert "cannot bind gate version" in run_body
    assert "re-dispatch with an explicit version" in run_body
    assert "bound to triggering publish" in run_body
    assert "triggering run was a rehearsal" in run_body
    assert "ls-remote" not in run_body
    assert "HEAD_SHA" not in run_body
    assert "use_binding" in run_body
    assert "index != trigger_index" in run_body


def _embedded_script(job: str, needle: str) -> str:
    """A workflow step's embedded Python, without the heredoc wrapper."""
    run_body = _run_of(_steps(_workflow()["jobs"][job]), needle)
    prefix = "python - <<'PY'\n"
    assert run_body.startswith(prefix)
    script = run_body.removeprefix(prefix).rstrip()
    assert script.endswith("\nPY")
    return script[: -len("\nPY")]


def _prepare_script() -> str:
    """The prepare step's embedded Python, without the heredoc wrapper."""
    return _embedded_script("prepare", "Resolve and await candidate version")


def _await_script() -> str:
    """The per-leg await step's embedded Python, without the heredoc wrapper."""
    return _embedded_script("validate", "Await version on this runner's index")


class _PrepareResult(SimpleNamespace):
    """Outcome of one prepare execution: `raised`, `output`, `outputs`."""


def _binding_zip(binding: dict[str, object] | bytes) -> bytes:
    """A gate-binding artifact blob (real zip): JSON dict or raw bytes."""
    payload = binding if isinstance(binding, bytes) else json.dumps(binding).encode()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("gate-binding.json", payload)
    return buffer.getvalue()


def _exec_prepare(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    env: dict[str, str],
    artifacts: list[dict[str, object]] | Exception | None = None,
    download: bytes | Exception | None = None,
    latest: str = "9.9.9",
    page_version: str | None = "9.9.9",
) -> _PrepareResult:
    """Execute the SHIPPED prepare script with mocked API and index I/O.

    urllib resolves to an in-memory fake (via sys.modules, so the script's
    own import picks it up) routing the artifacts listing, the archive
    download, the JSON latest read, and the simple page; sleeps are instant.
    `artifacts=None` serves an empty listing; `download=None` serves a zip
    of {"version": "9.9.9", "dry_run": False}. Hermetic: no network.
    """
    output_path = tmp_path / "github_output.txt"
    output_path.write_text("", encoding="utf-8")
    api_calls: list[str] = []

    class _FakeResponse:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        def read(self) -> bytes:
            return self._payload

        def __enter__(self) -> _FakeResponse:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def _fake_urlopen(url: object, timeout: object = None) -> _FakeResponse:
        del timeout
        target = getattr(url, "full_url", url)
        assert isinstance(target, str)
        if "/actions/runs/" in target:
            api_calls.append(target)
            if isinstance(artifacts, Exception):
                raise artifacts
            items = artifacts if artifacts is not None else []
            return _FakeResponse(json.dumps({"artifacts": items}).encode())
        if target.startswith("https://dl.example/"):
            api_calls.append(target)
            if isinstance(download, Exception):
                raise download
            if download is not None:
                return _FakeResponse(download)
            return _FakeResponse(_binding_zip({"version": "9.9.9", "dry_run": False}))
        if target.endswith("/json"):
            return _FakeResponse(json.dumps({"info": {"version": latest}}).encode())
        page = ""
        if page_version is not None:
            page = (
                f'<a href="../../packages/x/pkcs11_check-{page_version}-py3-none-any.whl">'
                f"pkcs11_check-{page_version}-py3-none-any.whl</a>\n"
                f'<a href="../../packages/x/pkcs11_check-{page_version}.tar.gz">'
                f"pkcs11_check-{page_version}.tar.gz</a>\n"
            )
        return _FakeResponse(page.encode())

    class _FakeRequest:
        def __init__(self, url: str, headers: dict[str, str] | None = None) -> None:
            self.full_url = url
            self.headers = headers or {}

    class _FakeOpener:
        def open(self, url: object, timeout: object = None) -> _FakeResponse:
            return _fake_urlopen(url, timeout)

    import urllib.request as _real_request

    fake_urllib_request = SimpleNamespace(
        urlopen=_fake_urlopen,
        Request=_FakeRequest,
        build_opener=lambda *handlers: _FakeOpener(),
        HTTPRedirectHandler=_real_request.HTTPRedirectHandler,
    )
    fake_urllib = SimpleNamespace(request=fake_urllib_request)
    monkeypatch.setitem(sys.modules, "urllib", fake_urllib)
    monkeypatch.setitem(sys.modules, "urllib.request", fake_urllib_request)
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_path))
    for key in (
        "REQUESTED",
        "REQUESTED_INDEX",
        "EVENT_NAME",
        "TRIGGERING_WORKFLOW",
        "TRIGGERING_RUN_ID",
        "GITHUB_TOKEN",
        "GITHUB_API_URL",
        "GITHUB_REPOSITORY",
    ):
        monkeypatch.setenv(key, env.get(key, ""))
    buffer = io.StringIO()
    raised: str | None = None
    namespace: dict[str, object] = {}
    try:
        with contextlib.redirect_stdout(buffer):
            exec(compile(_prepare_script(), "<gate-prepare>", "exec"), namespace)  # noqa: S102
    except SystemExit as exc:
        raised = str(exc.code)
    outputs = dict(
        line.split("=", 1)
        for line in output_path.read_text(encoding="utf-8").splitlines()
        if "=" in line
    )
    return _PrepareResult(raised=raised, output=buffer.getvalue(), outputs=outputs, ns=namespace)


_RELEASE_BASE = {
    "EVENT_NAME": "workflow_run",
    "TRIGGERING_WORKFLOW": "Release",
    "TRIGGERING_RUN_ID": "123",
    "GITHUB_TOKEN": "t",
    "GITHUB_API_URL": "https://api.example",
    "GITHUB_REPOSITORY": "o/r",
}

_TEST_BASE = {
    "EVENT_NAME": "workflow_run",
    "TRIGGERING_WORKFLOW": "TestPyPI",
    "TRIGGERING_RUN_ID": "456",
    "GITHUB_TOKEN": "t",
    "GITHUB_API_URL": "https://api.example",
    "GITHUB_REPOSITORY": "o/r",
}


def _live_binding_artifact(download_url: str = "https://dl.example/b.zip") -> dict[str, object]:
    return {"name": "gate-binding", "expired": False, "archive_download_url": download_url}


def test_prepare_binds_production_publish(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """R5-1: a Release trigger validates the recorded version, never latest."""
    result = _exec_prepare(
        monkeypatch,
        tmp_path,
        env=_RELEASE_BASE,
        artifacts=[_live_binding_artifact()],
        download=_binding_zip({"version": "9.9.9", "dry_run": False}),
    )
    assert result.raised is None, result.output
    assert result.outputs["version"] == "9.9.9"
    assert result.outputs["index"] == "prod"
    assert "bound to triggering publish: 9.9.9" in result.output


def test_prepare_binds_test_publish(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """R5-1: a TestPyPI trigger binds its own record on the test index."""
    result = _exec_prepare(
        monkeypatch,
        tmp_path,
        env=_TEST_BASE,
        artifacts=[_live_binding_artifact()],
        download=_binding_zip({"version": "8.8.8rc1", "dry_run": False}),
        page_version="8.8.8rc1",
    )
    assert result.raised is None, result.output
    assert result.outputs["version"] == "8.8.8rc1"
    assert result.outputs["index"] == "test"
    assert result.outputs["simple_url"] == "https://test.pypi.org/simple/pkcs11-check/"


def test_prepare_rehearsal_binding_validates_latest(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R5-1: a dry_run binding settles latest with an explicit notice."""
    result = _exec_prepare(
        monkeypatch,
        tmp_path,
        env=_RELEASE_BASE,
        artifacts=[_live_binding_artifact()],
        download=_binding_zip({"version": "9.9.9", "dry_run": True}),
        latest="8.8.8",
        page_version="8.8.8",
    )
    assert result.raised is None, result.output
    assert "triggering run was a rehearsal" in result.output
    assert result.outputs["version"] == "8.8.8"


def test_prepare_missing_binding_stops_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """R5-1: no record (pre-binding run, expired) stops with guidance."""
    result = _exec_prepare(
        monkeypatch,
        tmp_path,
        env=_RELEASE_BASE,
        artifacts=[{"name": "distributions", "expired": False, "archive_download_url": "x"}],
    )
    assert result.raised is not None and "no live gate-binding artifact" in result.raised
    assert "re-dispatch with an explicit version" in result.raised
    assert result.outputs == {}


def test_prepare_expired_binding_stops_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """R5-1: an expired record is not a record."""
    expired = _live_binding_artifact()
    expired["expired"] = True
    result = _exec_prepare(monkeypatch, tmp_path, env=_RELEASE_BASE, artifacts=[expired])
    assert result.raised is not None and "no live gate-binding artifact" in result.raised
    assert result.outputs == {}


def test_prepare_malformed_binding_stops_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R5-1: garbage bytes and version-less records stop loudly."""
    for download in (b"not a zip", _binding_zip({"dry_run": False})):
        result = _exec_prepare(
            monkeypatch,
            tmp_path,
            env=_RELEASE_BASE,
            artifacts=[_live_binding_artifact()],
            download=download,
        )
        assert result.raised is not None and "cannot bind gate version" in result.raised, download
        assert result.outputs == {}


def test_prepare_api_failure_stops_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """R5-1: an unreachable artifacts API stops, never settles a guess."""
    result = _exec_prepare(monkeypatch, tmp_path, env=_RELEASE_BASE, artifacts=OSError("down"))
    assert result.raised is not None and "artifact API failed" in result.raised
    assert result.outputs == {}


def test_prepare_missing_token_stops_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """R5-1: no token means no binding, no guessing."""
    env = {key: value for key, value in _RELEASE_BASE.items() if key != "GITHUB_TOKEN"}
    result = _exec_prepare(monkeypatch, tmp_path, env=env)
    assert result.raised is not None and "missing repository, run id, or token" in result.raised
    assert result.outputs == {}


def test_prepare_index_mismatch_settles_selected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R5-1 (R2-2): index=test in a Release context settles on TestPyPI.

    The binding carries 9.9.9 and live artifacts exist for it; settling
    8.8.8 proves the production version is not inherited.
    """
    result = _exec_prepare(
        monkeypatch,
        tmp_path,
        env={**_RELEASE_BASE, "REQUESTED_INDEX": "test"},
        artifacts=[_live_binding_artifact()],
        download=_binding_zip({"version": "9.9.9", "dry_run": False}),
        latest="8.8.8",
        page_version="8.8.8",
    )
    assert result.raised is None, result.output
    assert result.outputs["index"] == "test"
    assert result.outputs["version"] == "8.8.8"
    assert "settling on the selected index instead of binding" in result.output
    assert "bound to triggering publish" not in result.output


def test_prepare_explicit_version_skips_binding(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R5-1: a requested version wins outright; no binding is consulted."""
    result = _exec_prepare(
        monkeypatch,
        tmp_path,
        env={**_RELEASE_BASE, "REQUESTED": "1.2.3"},
        artifacts=OSError("must not be consulted"),
        latest="9.9.9",
        page_version="1.2.3",
    )
    assert result.raised is None, result.output
    assert result.outputs["version"] == "1.2.3"
    assert "requested version: 1.2.3" in result.output
    assert "bound to triggering publish" not in result.output


def test_prepare_rejects_non_boolean_rehearsal_bit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R6: a synthetic string dry_run must not read as a rehearsal."""
    result = _exec_prepare(
        monkeypatch,
        tmp_path,
        env=_RELEASE_BASE,
        artifacts=[_live_binding_artifact()],
        download=_binding_zip({"version": "9.9.9", "dry_run": "false"}),
    )
    assert result.raised is not None and "not a boolean" in result.raised
    assert result.outputs == {}


def test_prepare_rejects_missing_rehearsal_bit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R7: an absent dry_run must not default to a publish binding."""
    result = _exec_prepare(
        monkeypatch,
        tmp_path,
        env=_RELEASE_BASE,
        artifacts=[_live_binding_artifact()],
        download=_binding_zip({"version": "9.9.9"}),
    )
    assert result.raised is not None and "not a boolean" in result.raised
    assert result.outputs == {}


def test_prepare_redirect_handler_strips_bearer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R6: the shipped redirect handler keeps the bearer off blob hosts."""
    import threading
    import urllib.request as real_request
    from http.server import BaseHTTPRequestHandler, HTTPServer

    seen: dict[str, str | None] = {}

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/land")
                self.end_headers()
            else:
                seen["auth"] = self.headers.get("Authorization")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

        def log_message(self, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Run the shipped script once (explicit version: no binding I/O) to
        # capture its namespace, then drive its redirect handler for real.
        result = _exec_prepare(
            monkeypatch,
            tmp_path,
            env={"REQUESTED": "1.2.3"},
            latest="9.9.9",
            page_version="1.2.3",
        )
        assert result.raised is None, result.output
        handler_cls = result.ns["_NoAuthRedirect"]

        opener = real_request.build_opener(handler_cls())
        request = real_request.Request(
            f"http://127.0.0.1:{server.server_port}/start",
            headers={"Authorization": "Bearer SECRET"},
        )
        assert opener.open(request, timeout=10).read() == b"ok"
        assert seen.get("auth") is None
    finally:
        server.shutdown()
        thread.join(timeout=10)


def _exec_await(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    page: str,
    artifact: str = "wheel",
    version: str = "9.9.9",
) -> _PrepareResult:
    """Execute the SHIPPED await script against one canned index page."""
    output_path = tmp_path / "github_output.txt"
    output_path.write_text("", encoding="utf-8")

    class _FakeResponse:
        def read(self) -> bytes:
            return page.encode()

        def __enter__(self) -> _FakeResponse:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def _fake_urlopen(url: str, timeout: object = None) -> _FakeResponse:
        del url, timeout
        return _FakeResponse()

    ticks = iter([1000.0, 1400.0])
    last = 1400.0

    def _fake_monotonic() -> float:
        nonlocal last
        try:
            last = next(ticks)
        except StopIteration:
            pass
        return last

    import urllib.parse as _real_parse

    fake_urllib_request = SimpleNamespace(urlopen=_fake_urlopen)
    monkeypatch.setitem(
        sys.modules, "urllib", SimpleNamespace(request=fake_urllib_request, parse=_real_parse)
    )
    monkeypatch.setitem(sys.modules, "urllib.request", fake_urllib_request)
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(time, "monotonic", _fake_monotonic)
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_path))
    monkeypatch.setenv("VERSION", version)
    monkeypatch.setenv("SIMPLE_URL", "https://idx.example/simple/pkcs11-check/")
    monkeypatch.setenv("ARTIFACT", artifact)
    buffer = io.StringIO()
    raised: str | None = None
    try:
        with contextlib.redirect_stdout(buffer):
            exec(compile(_await_script(), "<gate-await>", "exec"), {})  # noqa: S102
    except SystemExit as exc:
        raised = str(exc.code)
    outputs = dict(
        line.split("=", 1)
        for line in output_path.read_text(encoding="utf-8").splitlines()
        if "=" in line
    )
    return _PrepareResult(raised=raised, output=buffer.getvalue(), outputs=outputs)


def _await_page(*links: tuple[str, str, str]) -> str:
    """A minimal simple page from (quote, href, text) triples."""
    return "".join(f"<a href={q}{h}{q}>{t}</a>\n" for q, h, t in links)


_WHEEL_999 = "pkcs11_check-9.9.9-py3-none-any.whl"
_SDIST_999 = "pkcs11_check-9.9.9.tar.gz"


def test_await_resolves_single_quoted_links(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R4-3: single-quoted hrefs are valid links, not a timeout."""
    page = _await_page(
        ("'", f"https://f.example/{_WHEEL_999}", _WHEEL_999),
        ("'", f"https://f.example/{_SDIST_999}", _SDIST_999),
    )
    result = _exec_await(monkeypatch, tmp_path, page=page)
    assert result.raised is None, result.output
    assert result.outputs["artifact_url"] == f"https://f.example/{_WHEEL_999}"


def test_await_tolerates_whitespace_around_equals(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R4-3: `href = \"...\"` is valid HTML and must resolve."""
    wheel_href = f"https://f.example/{_WHEEL_999}"
    sdist_href = f"https://f.example/{_SDIST_999}"
    page = f'<a href = "{wheel_href}">{_WHEEL_999}</a>\n<a href= "{sdist_href}" >{_SDIST_999}</a>\n'
    result = _exec_await(monkeypatch, tmp_path, page=page, artifact="sdist")
    assert result.raised is None, result.output
    assert result.outputs["artifact_url"] == sdist_href


def test_await_rejects_whitespace_href_decoy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R4-3: right link text with an empty href must not pass the wait."""
    page = _await_page(
        ('"', "   ", _WHEEL_999),
        ('"', f"https://f.example/{_SDIST_999}", _SDIST_999),
    )
    result = _exec_await(monkeypatch, tmp_path, page=page)
    assert result.raised is not None and "not visible" in result.raised
    assert result.outputs == {}


def test_await_rejects_filename_mismatch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """R4-3: a URL whose filename differs from the link text never counts."""
    page = _await_page(
        ('"', "https://f.example/trojan.whl", _WHEEL_999),
        ('"', f"https://f.example/{_SDIST_999}", _SDIST_999),
    )
    result = _exec_await(monkeypatch, tmp_path, page=page)
    assert result.raised is not None and "not visible" in result.raised
    assert result.outputs == {}


def test_await_rejects_non_https_links(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """R4-3: only https artifact URLs are retained."""
    page = _await_page(
        ('"', f"http://f.example/{_WHEEL_999}", _WHEEL_999),
        ('"', f"https://f.example/{_SDIST_999}", _SDIST_999),
    )
    result = _exec_await(monkeypatch, tmp_path, page=page)
    assert result.raised is not None and "not visible" in result.raised
    assert result.outputs == {}


def _find_gnu_bash() -> str | None:
    """First `bash` that is really GNU bash, not the WSL launcher stub.

    On Windows `shutil.which("bash")` can resolve to the System32 WSL stub,
    which exits 1 with its complaint on stdout. Probe every candidate with
    `bash --version` and require the GNU banner, trying the Git for Windows
    paths when PATH resolution fails the probe.
    """
    candidates = [
        shutil.which("bash"),
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
    ]
    for candidate in candidates:
        if candidate is None:
            continue
        try:
            probed = subprocess.run(
                [candidate, "--version"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
                check=False,
            )
        except OSError:
            continue
        if probed.returncode == 0 and "GNU bash" in probed.stdout:
            return candidate
    return None


@pytest.mark.skipif(shutil.which("bash") is None, reason="gate scripts are bash")
def test_gate_inline_bash_scripts_parse(tmp_path: Path) -> None:
    """Every bash `run:` block must be syntactically valid shell."""
    jobs = _workflow()["jobs"]
    job = jobs["validate"]
    default_shell = job["defaults"]["run"]["shell"]
    assert default_shell == "bash"
    scripts = [
        (str(step.get("name", "<unnamed>")), step["run"])
        for step in _steps(job)
        if "run" in step and step.get("shell", default_shell) == "bash"
    ]
    # The prepare job's scripts get the same syntax gate (ubuntu default
    # shell is bash; prepare pins no other shell).
    prepare = jobs["prepare"]
    prepare_scripts = [
        (f"prepare: {step.get('name', '<unnamed>')}", step["run"])
        for step in _steps(prepare)
        if "run" in step
    ]
    assert prepare_scripts, "prepare job lost its scripts"
    assert all("shell" not in step for step in _steps(prepare))
    scripts.extend(prepare_scripts)
    assert len(scripts) >= 10
    # Every run: block must use a syntax-checked shell; a third shell would
    # otherwise slip through with zero validation.
    shells = {str(step.get("shell", default_shell)) for step in _steps(job) if "run" in step}
    assert shells <= {"bash", "pwsh"}, shells
    bash = _find_gnu_bash()
    if bash is None:
        pytest.skip("no GNU bash available")
    for name, script in scripts:
        stubbed = _EXPRESSION.sub("__GATE_EXPR__", script)
        probe = tmp_path / "probe.sh"
        probe.write_text(stubbed, encoding="utf-8", newline="\n")
        checked = subprocess.run(
            [bash, "-n", str(probe)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert checked.returncode == 0, f"{name}: {checked.stdout}{checked.stderr}"


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh not installed")
def test_gate_inline_pwsh_scripts_parse(tmp_path: Path) -> None:
    """Every pwsh `run:` block must be syntactically valid PowerShell."""
    job = _workflow()["jobs"]["validate"]
    default_shell = job["defaults"]["run"]["shell"]
    scripts = [
        (str(step.get("name", "<unnamed>")), step["run"])
        for step in _steps(job)
        if "run" in step and step.get("shell", default_shell) == "pwsh"
    ]
    assert len(scripts) >= 1
    # The probe path travels as a `-File` argument: pwsh joins every token
    # after `-Command` into the command text, so `$args` would be empty there
    # and ParseFile would fail with "path is not valid" on every script.
    parser = tmp_path / "parser.ps1"
    parser.write_text(
        "$errs = $null; [void][System.Management.Automation.Language.Parser]::"
        "ParseFile($args[0], [ref]$null, [ref]$errs); "
        "if ($errs.Count -gt 0) { $errs | ForEach-Object { $_.Message }; exit 1 }\n",
        encoding="utf-8",
    )
    for name, script in scripts:
        stubbed = _EXPRESSION.sub("__GATE_EXPR__", script)
        probe = tmp_path / "probe.ps1"
        probe.write_text(stubbed, encoding="utf-8")
        checked = subprocess.run(
            [
                "pwsh",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(parser),
                str(probe),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert checked.returncode == 0, f"{name}: {checked.stdout}{checked.stderr}"


def test_gate_windows_softhsm_pin_matches_ci() -> None:
    """The gate reuses CI's Windows SoftHSM2 pin; drift must break this guard."""
    ci_source = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    urls = [
        line.strip()
        for line in ci_source.splitlines()
        if line.strip().startswith("$url =") and "SoftHSM2-for-Windows" in line
    ]
    assert len(urls) == 1, f"expected one CI SoftHSM2 pin, found: {urls}"
    shas = [line.strip() for line in ci_source.splitlines() if line.strip().startswith("$sha =")]
    assert len(shas) == 1, f"expected one CI SoftHSM2 sha, found: {shas}"
    # Scoped to the Windows provisioning step, exactly once: a file-wide match
    # would pass with the pin kept in a comment while downloading another URL.
    job = _workflow()["jobs"]["validate"]
    windows_run = _run_of(_steps(job), "Install SoftHSM2 (Windows)")
    assert windows_run.count(urls[0]) == 1, f"gate SoftHSM2 URL drifted: {urls[0]}"
    assert windows_run.count(shas[0]) == 1, f"gate SoftHSM2 sha drifted: {shas[0]}"


def test_gate_runs_the_committed_published_artifact_tests() -> None:
    """The workflow and the meta-test file must reference each other."""
    job = _workflow()["jobs"]["validate"]
    steps = _steps(job)
    meta_run = _run_of(steps, "Published-artifact meta-tests")
    assert "tests/test_published_artifact.py" in meta_run
    assert (REPO_ROOT / "tests/test_published_artifact.py").is_file()
    # The installed package, never the checkout (asserted in Version check).
    assert "site-packages" in _run_of(steps, "Version check")
    # The meta-tests must actually gate the run: no swallowed failures, and the
    # out-of-checkout cd must precede the pytest invocation it justifies.
    assert "|| true" not in meta_run
    assert "continue-on-error" not in WORKFLOW_PATH.read_text(encoding="utf-8")
    assert meta_run.index('cd "$RUNNER_TEMP"') < meta_run.index("python -m pytest")


@pytest.mark.skipif(sys.platform == "win32", reason="simulates the WSL stub with a POSIX script")
def test_find_gnu_bash_rejects_non_gnu_stub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stub `bash` (WSL-launcher-shaped) on PATH must not be accepted."""
    stub = tmp_path / "bash"
    stub.write_text('#!/bin/sh\necho "no usable bash here"\nexit 1\n', encoding="utf-8")
    stub.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert shutil.which("bash") == str(stub)  # the trap: naive lookup takes it
    assert _find_gnu_bash() is None
