"""The jobs for other processors run what they claim, and cannot pass when short of it."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

_ROOT = Path(__file__).resolve().parents[1]


def _job(name: str) -> dict[str, Any]:
    import yaml

    text = (_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    job: dict[str, Any] = yaml.safe_load(text)["jobs"][name]
    return job


@pytest.mark.parametrize("name", ["linux-32bit", "windows-arm64", "linux-s390x", "linux-musl"])
def test_one_job_that_may_not_fail_silently(name: str) -> None:
    job = _job(name)
    assert "strategy" not in job and not job.get("continue-on-error")
    # A condition may only make a job run where it would be left out: test_ci_job_limit.
    assert "if" not in job or isinstance(job["needs"], str)
    assert job["timeout-minutes"] <= 25
    assert not any(s.get("continue-on-error") or "if" in s for s in job["steps"])


def test_windows_arm64_checks_the_cpu_the_findings_and_the_counts() -> None:
    runs = "\n".join(step.get("run", "") for step in _job("windows-arm64")["steps"])
    for required in (
        "check_native_arch.py windows-arm64 $env:P11_MODULE",
        "check_smoke_results.py smoke\\results.json",
        "check_run_floor.py smoke\\results.json",
        "tests._platform_files platform",
        "check_run_floor.py meta.xml",
    ):
        assert required in runs


def _run_text(job: str, needle: str) -> str:
    (step,) = [s for s in _job(job)["steps"] if needle in s.get("run", "")]
    return str(step["run"])


def test_both_arm64_smoke_lanes_deselect_the_same_tests() -> None:
    lists = (
        ".github/nss-smoke/arm64-deselected.txt",
        ".github/nss-smoke/eddsa-deselected.txt",
        ".github/nss-smoke/seed-deselected.txt",  # not for the NSS of Fedora, which has no SEED
    )
    linux = _run_text("smoke-nss-arm64", "arm64-deselected.txt")
    windows = _run_text("windows-arm64", "pkcs11-check test")
    assert f"cp {lists[0]} " in linux and f"cat {lists[1]} >> " in linux and lists[2] not in linux
    assert f"Get-Content {', '.join(lists)}" in windows
    for listing in lists:
        for line in (_ROOT / listing).read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                file, _, node = line.partition("::")
                assert node and (_ROOT / file).is_file(), line


def _selection(command: str) -> list[str]:
    return [
        re.search(rf'{option} ("[^"]*"|\S+)', command)[1]  # type: ignore[index]
        for option in ("--timeout", "--isolation", "--marker", "--match")
    ]


def test_the_new_smoke_runs_select_what_the_existing_ones_select() -> None:
    script = (_ROOT / "scripts/ci_linux32.sh").read_text(encoding="utf-8")
    assert _selection(script[script.index("-m pkcs11_check test") :]) == _selection(
        _run_text("smoke-softhsm2", "pkcs11-check test")
    )
    assert _selection(_run_text("windows-arm64", "pkcs11-check test")) == _selection(
        _run_text("smoke-nss-arm64", "arm64-deselected.txt")
    )


def test_nss_on_linux_is_a_pinned_download_and_the_distribution_package() -> None:
    fetch = (_ROOT / ".github/nss/fetch.sh").read_text(encoding="utf-8")
    assert "sha256sum --check --strict" in fetch
    # Four packages with a checksum for each CPU type that runs or can run the job.
    assert len(re.findall(r"\b[0-9a-f]{64}\b", fetch)) == 8
    assert 'bash .github/nss/fetch.sh "$HOME/nss"' in _run_text("smoke-nss-arm64", "fetch.sh")
    for needle in ("arm64-deselected.txt", "--slot 0"):
        assert 'LD_LIBRARY_PATH="$HOME/nss/usr/lib64"' in _run_text("smoke-nss-arm64", needle)
    # The older version of the distribution runs the same tests in the same job.
    old = _run_text("smoke-nss-arm64", "nss-3.120-deselected.txt")
    assert "dpkg -L libnss3" in old and "LD_LIBRARY_PATH" not in old
    assert "check_smoke_results.py" in old and "seed-deselected.txt" in old
    assert _selection(old) == _selection(_run_text("smoke-nss-arm64", "arm64-deselected.txt"))
    listing = (_ROOT / ".github/nss-smoke/nss-3.120-deselected.txt").read_text(encoding="utf-8")
    for line in listing.splitlines():
        if line and not line.startswith("#"):
            file, _, node = line.partition("::")
            assert node and (_ROOT / file).is_file(), line


def test_nss_slot_0_runs_existing_files_and_counts_what_passed() -> None:
    command = _run_text("smoke-nss-arm64", "--slot 0")
    assert "check_smoke_results.py" in command and "check_run_floor.py" in command
    folder = _ROOT / "src/pkcs11_check/testcases"
    files = [
        head + name + ".py"
        for head, names in re.findall(r'"\$tests"/([\w/]*)\{([\w,]+)\}\.py', command)
        for name in names.split(",")
    ] + ["security/test_operation_state_uaf.py"]
    assert len(files) == 11 and all((folder / file).is_file() for file in files)
    # The left-out tests are the EdDSA ones, like those that the other slot leaves out, four
    # with a wrong answer to a question for the length, and the dual functions without output.
    listing = (_ROOT / ".github/nss-smoke/slot0-deselected.txt").read_text(encoding="utf-8")
    nodes = [line for line in listing.splitlines() if not line.startswith("#")]
    wrong_lengths = [
        "TestMechEncryptLengthQuery::test_query_names_enough[AES_GCM]",
        "TestMechEncryptLengthQuery::test_query_names_enough[CHACHA20_POLY1305]",
        "TestMechSignRoundtrip::test_roundtrip[TLS_MAC]",
        "TestMechSignRoundtrip::test_tampered_data_fails_verify[TLS_MAC]",
    ]
    dual = [node for node in nodes if "test_a_call_without_output_passes_nothing_on" in node]
    others = [node for node in nodes if not node.endswith("[EDDSA]") and node not in dual]
    assert (len(nodes), len(dual)) == (15, 8)
    assert [node.partition("::")[2] for node in others] == wrong_lengths


def test_linux_32bit_checks_the_word_size_the_findings_and_the_counts() -> None:
    assert "--platform linux/386" in _run_text("linux-32bit", "ci_linux32.sh")
    script = (_ROOT / "scripts/ci_linux32.sh").read_text(encoding="utf-8")
    assert script.startswith("#!/usr/bin/env bash\n") and "set -euo pipefail" in script
    for required in (
        "check_native_arch.py i386",
        "tests._platform_files layout",
        'check_run_floor.py "$meta"',
        'check_smoke_results.py "$smoke"',
        'check_run_floor.py "$smoke"',
    ):
        assert required in script


def test_linux_s390x_checks_the_byte_order_the_findings_and_the_counts() -> None:
    command = _run_text("linux-s390x", "ci_linux_s390x.sh")
    assert "--platform linux/s390x" in command and '"$IMAGE"' in command
    assert 'docker run --privileged --rm "$BINFMT" --install s390x' in _run_text(
        "linux-s390x", "BINFMT"
    )
    # Both images are pinned: one of them runs with all rights on the machine of the job.
    for image in _job("linux-s390x")["env"].values():
        assert re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", image)
    script = (_ROOT / "scripts/ci_linux_s390x.sh").read_text(encoding="utf-8")
    assert script.startswith("#!/usr/bin/env bash\n") and "set -euo pipefail" in script
    for required in (
        "check_native_arch.py s390x",
        'sys.byteorder == "big"',
        "--require-hashes --no-build",
        "-p no:hypothesispytest",
        'check_run_floor.py "$meta"',
        'check_smoke_results.py "$smoke"',
        'check_run_floor.py "$smoke"',
    ):
        assert required in script


def test_linux_musl_checks_the_c_library_the_findings_and_the_counts() -> None:
    assert '"$IMAGE"' in _run_text("linux-musl", "ci_linux_musl.sh")
    (image,) = _job("linux-musl")["env"].values()
    assert re.fullmatch(r"alpine:[\d.]+@sha256:[0-9a-f]{64}", image)
    script = (_ROOT / "scripts/ci_linux_musl.sh").read_text(encoding="utf-8")
    assert script.startswith("#!/usr/bin/env bash\n") and "set -euo pipefail" in script
    for required in (
        '.get("name") == "musl"',
        "uv sync --quiet --frozen",
        "tests._platform_files platform",
        'check_run_floor.py "$meta"',
        'check_smoke_results.py "$smoke"',
        'check_run_floor.py "$smoke"',
    ):
        assert required in script


@pytest.mark.parametrize("system", ["s390x", "musl"])
def test_the_container_jobs_name_files_that_exist(system: str) -> None:
    script = (_ROOT / f"scripts/ci_linux_{system}.sh").read_text(encoding="utf-8")
    # Each argument is one path, with one group of names in braces or without.
    command = re.sub(r"(?m)^#.*$", "", script).replace("$tests", "src/pkcs11_check/testcases")
    paths = re.findall(r"(?<=\s)([\w/]+/test_\w*)(?:\{([\w,]+)\})?\.py(?=\s)", command)
    files = [_ROOT / f"{head}{name}.py" for head, names in paths for name in names.split(",")]
    assert len(files) > 30 and [file for file in files if not file.is_file()] == []
    # A name that no longer exists would leave nothing out, without a word.
    for file, test in re.findall(r"--deselect (\S+)::(\w+)", script):
        assert f"def {test}(" in (_ROOT / file).read_text(encoding="utf-8")
    listed = script.partition("<< LEFT_OUT\n")[2].partition("LEFT_OUT\n")[0].splitlines()
    assert len(listed) == {"s390x": 1, "musl": 2}[system]
    for line in listed:
        file, _, test = line.split("::")
        text = (_ROOT / file.replace("$tests", "src/pkcs11_check/testcases")).read_text(
            encoding="utf-8"
        )
        assert f"def {test.partition('[')[0]}(" in text
