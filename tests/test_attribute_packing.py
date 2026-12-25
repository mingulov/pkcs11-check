"""Tests must send attributes with the size that PKCS#11 gives them.

A CK_BBOOL sent as a CK_ULONG makes a correct module refuse the template, and the test
then blames the module or never reaches what it is about.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from pkcs11_check.raw import types_std
from pkcs11_check.raw.attr_metadata import ATTR_VALUE_TYPES
from pkcs11_check.raw.types_std import CKR_OK, CKR_TEMPLATE_INCONSISTENT
from pkcs11_check.testcases._probes import error_path_kwp as probe

_TESTCASES = Path(__file__).parents[1] / "src" / "pkcs11_check" / "testcases"
_PACKS = {"attr_bool": "bool", "attr_ulong": "ulong"}


def _wrong_sizes(source: str) -> list[tuple[int, str]]:
    found = []
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.args):
            continue
        packs = _PACKS.get(node.func.id)
        names = [n.id for n in ast.walk(node.args[0]) if isinstance(n, ast.Name)]
        for name in names:
            wanted = ATTR_VALUE_TYPES.get(getattr(types_std, name, None))
            if packs and name.startswith("CKA_") and wanted in ("bool", "ulong"):
                if wanted != packs:
                    found.append((node.lineno, f"{node.func.id}({name})"))
    return found


def test_the_scan_sees_a_wrong_size() -> None:
    assert _wrong_sizes("attr_ulong(CKA_TOKEN, 0)") == [(1, "attr_ulong(CKA_TOKEN)")]
    assert _wrong_sizes("attr_bool(int(CKA_VALUE_LEN), 1)") == [(1, "attr_bool(CKA_VALUE_LEN)")]
    assert not _wrong_sizes("attr_bool(CKA_TOKEN, False); attr_ulong(CKA_VALUE_LEN, 16)")


def test_no_test_packs_an_attribute_with_the_wrong_size() -> None:
    wrong = [
        f"{path.relative_to(_TESTCASES)}:{line} {what}"
        for path in sorted(_TESTCASES.rglob("*.py"))
        for line, what in _wrong_sizes(path.read_text(encoding="utf-8"))
    ]
    assert not wrong, wrong


def test_a_bit_flip_always_changes_one_byte() -> None:
    """A token with another key size gives a shorter blob, and it must be changed as well."""
    for size, offset, changed in ((40, 32, 32), (24, 16, 16), (24, 24, 0), (24, 32, 8)):
        flipped = probe._apply_bit_flip(bytes(size), offset)
        assert [at for at, byte in enumerate(flipped) if byte] == [changed]
        assert len(flipped) == size


class _Module:
    """Unwraps with *answers*, one for each call, and keeps the template sizes."""

    def __init__(self, *answers: int) -> None:
        self.answers = list(answers)
        self.sizes: list[int] = []
        self.blobs: list[bytes] = []

    def C_UnwrapKey(self, _sh, _mech, _key, blob, size, tmpl, count, _out) -> int:  # noqa: N802
        self.sizes = [tmpl[i].ulValueLen for i in range(count)]
        self.blobs.append(bytes(blob[:size]))
        return self.answers.pop(0)

    def C_DestroyObject(self, *_args: object) -> int:  # noqa: N802
        return int(CKR_OK)


@pytest.mark.parametrize(
    ("answers", "refused_control"),
    [
        ((int(CKR_TEMPLATE_INCONSISTENT), int(CKR_TEMPLATE_INCONSISTENT)), True),
        ((int(types_std.CKR_WRAPPED_KEY_INVALID), int(CKR_OK)), False),
        ((int(CKR_OK),), False),  # accepted: nothing excuses that, so no control
    ],
)
def test_a_refusal_counts_only_when_the_unchanged_blob_is_accepted(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answers: tuple[int, ...],
    refused_control: bool,
) -> None:
    from types import SimpleNamespace

    good = bytes(range(40))
    module = _Module(*answers)
    monkeypatch.setattr(probe, "gen_aes_key", lambda *a, **k: 1)
    monkeypatch.setattr(probe, "wrap_key_recipe", lambda *a, **k: good)
    monkeypatch.setattr(probe, "destroy_quietly", lambda *a, **k: None)
    probe._run_bit_flip_unwrap(
        SimpleNamespace(raw=module, sh=1), {"ckm_name": "CKM_AES_KEY_WRAP", "offset": 32}
    )
    out = capsys.readouterr().out
    assert f"unwrap_rv={answers[0]}" in out
    assert ("CONTROL_REFUSED" in out) is refused_control
    assert module.blobs[0] != good and module.blobs[1:] in ([], [good])
    assert module.sizes[2:] == [1, 1, 1]
