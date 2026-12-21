"""Guard the branch and activity scopes of ordinary CI and installed Profile smoke."""

from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]

_WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


@pytest.mark.parametrize("name", ["ci.yml", "provider-profile-smoke.yml"])
def test_ci_runs_only_for_main_dev_pushes_and_new_pull_requests(name: str) -> None:
    # BaseLoader keeps `on` a string instead of the YAML 1.1 boolean True.
    workflow = yaml.load((_WORKFLOWS / name).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    triggers = workflow["on"]
    assert triggers == {
        "push": {"branches": ["main", "dev"]},
        "pull_request": {"branches": ["main", "dev"], "types": ["opened"]},
    }

    for branch in ("main", "dev", "topic/example"):
        allowed_branch = branch in ("main", "dev")
        assert (branch in triggers["push"]["branches"]) is allowed_branch
        for activity in ("opened", "synchronize", "reopened", "closed"):
            enabled = (
                branch in triggers["pull_request"]["branches"]
                and activity in triggers["pull_request"]["types"]
            )
            assert enabled is (allowed_branch and activity == "opened"), (branch, activity)
