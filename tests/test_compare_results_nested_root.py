"""A checkout directory named testcases must not change the CI comparison key."""

import json
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner


def _result(
    tmp_path: Path, baseline: str, current: str, *, status: str = "passed"
) -> tuple[int, dict[str, object]]:
    files = []
    for name, target, verdict in (("b", baseline, "passed"), ("c", current, status)):
        path = tmp_path / f"{name}.json"
        data = {
            "units": [{"target": target, "status": verdict}],
            "summary": {"total": 1, verdict: 1},
        }
        path.write_text(json.dumps(data), encoding="utf-8")
        files.append(str(path))
    result = PlainCliRunner().invoke(app, ["compare-results", *files, "--output", "json"])
    assert result.stderr == ""
    return result.exit_code, json.loads(result.stdout)


@pytest.mark.parametrize(
    ("baseline", "current"),
    [
        ("/lab/testcases/r1/src/pkcs11_check/testcases/a.py", "/r2/pkcs11_check/testcases/a.py"),
        ("/r1/pkcs11_check/testcases/a.py", r"C:\testcases\r2\pkcs11_check\testcases\a.py"),
        ("/lab/r1/src/pkcs11_check/testcases/a.py", "/r2/pkcs11_check/testcases/a.py"),
    ],
    ids=["outer-root", "windows-root", "ordinary-layout"],
)
def test_same_target_across_checkouts(tmp_path: Path, baseline: str, current: str) -> None:
    code, report = _result(tmp_path, baseline, current)
    assert (code, report["verdict"]) == (0, "no-regressions")
    assert report["lost"] == report["added"] == []
    assert report["transitions"] == {}


def test_crossing_keeps_subdirectory_and_parameter(tmp_path: Path) -> None:
    key = r"kat/a.py::test_variant[x\y]"
    code, report = _result(
        tmp_path,
        f"/tmp/testcases/r1/src/pkcs11_check/testcases/{key}",
        f"/r2/pkcs11_check/testcases/{key}",
        status="failed",
    )
    assert (code, report["verdict"]) == (1, "regressions")
    assert report["new_failures"] == [key]
    assert report["lost"] == report["added"] == []


def test_distinct_owners_still_lose_coverage(tmp_path: Path) -> None:
    code, report = _result(
        tmp_path, "/r1/pkcs11_check/testcases/a/t.py", "/r2/pkcs11_check/testcases/b/t.py"
    )
    assert (code, report["verdict"]) == (1, "regressions")
    assert report["lost"] == ["a/t.py"]
    assert report["added"] == ["b/t.py"]
