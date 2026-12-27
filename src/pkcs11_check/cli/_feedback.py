"""Read the feedback guide shipped with this installation."""

import tomllib
from importlib.resources import files
from pathlib import Path

_URL = "https://github.com/mingulov/pkcs11-check/blob/main/FEEDBACK.md"


def guide() -> str:
    """Use the package resource or its source checkout, never the caller's directory."""
    try:
        package = files("pkcs11_check")
        document = package.joinpath("FEEDBACK.md")
        if document.is_file():
            return document.read_text(encoding="utf-8")

        # An editable install imports src/pkcs11_check. A different project can
        # also install a wheel into its src directory, so check the project name.
        if isinstance(package, Path) and package.parent.name == "src":
            root = package.resolve().parents[1]
            with (root / "pyproject.toml").open("rb") as stream:
                project = tomllib.load(stream).get("project")
            if isinstance(project, dict) and project.get("name") == "pkcs11-check":
                return (root / "FEEDBACK.md").read_text(encoding="utf-8")
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        return _URL + "\n"
    return _URL + "\n"
