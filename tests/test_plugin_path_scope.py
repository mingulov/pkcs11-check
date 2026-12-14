"""Non-provider projects must keep ordinary arithmetic tests under pytest11 activation."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree

import pytest

from tests._hermetic_env import hermetic_subprocess_env

_CASES = {
    "plain": "tests/test_arithmetic.py",
    "testcases_keyword": "tests/test_name.py",
    "filename": "tests/test_testcases.py",
    "prefix": "testcases_old/test_previous.py",
    "suffix": "contestcases/test_registry.py",
    "middle": "project-testcases-v2/unit/test_math.py",
    "exact": "testcases/test_real.py",
    "deep": "package/testcases/nested/test_example.py",
}
_RESERVED = frozenset({"exact", "deep"})
_SKIP = "No --p11-module specified"


def _probe(
    root: Path,
    env: dict[str, str],
    options: tuple[str, ...],
) -> dict[str, str]:
    root.mkdir(exist_ok=True, parents=True)
    (root / "pytest.ini").write_text("[pytest]\n", encoding="ascii")
    for label, relative in _CASES.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "from pathlib import Path\n\n"
            f"def test_{label}():\n"
            "    assert 2 + 2 == 4\n"
            f"    Path('{label}.ran').write_text('yes', encoding='ascii')\n",
            encoding="ascii",
        )
    xml = root / "out.xml"
    assert not xml.exists() and not list(root.glob("*.ran"))
    p = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            *options,
            "--junitxml",
            str(xml),
            "-q",
            "--tb=short",
            ".",
        ],
        cwd=root,
        env=env,
        timeout=45,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    assert p.returncode == 0, p.stdout + p.stderr
    states: dict[str, str] = {}
    for row in ElementTree.parse(xml).findall(".//testcase"):
        name = row.attrib["name"].removeprefix("test_")
        assert name not in states
        assert row.find("error") is None and row.find("failure") is None
        skipped = row.find("skipped")
        states[name] = skipped.attrib["message"] if skipped is not None else "ran"
    assert set(states) == set(_CASES)
    assert {p.stem for p in root.glob("*.ran")} == {k for k, v in states.items() if v == "ran"}
    return states


@pytest.fixture(scope="module")
def observations(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    root = tmp_path_factory.mktemp("scope")
    env = hermetic_subprocess_env(
        root,
        {
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        },
    )
    return _probe(root, env, ("-p", "pytest_timeout", "-p", "pkcs11_check.plugin"))


@pytest.mark.parametrize("case", sorted(_CASES))
def test_no_module_does_not_skip_unrelated_items(observations: dict[str, str], case: str) -> None:
    expected = _SKIP if case in _RESERVED else "ran"
    assert observations[case] == expected, "unexpected plugin scope for " + case
