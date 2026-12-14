"""Metadata-only KW capability contracts: no provider, vectors, or cryptographic operations."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKF_UNWRAP,
    CKF_WRAP,
    CKM_AES_KEY_WRAP,
    CKM_AES_KEY_WRAP_KWP,
)

NAMES = {
    "KW": ("AES_KEY_WRAP", int(CKM_AES_KEY_WRAP)),
    "KWP": ("AES_KEY_WRAP_KWP", int(CKM_AES_KEY_WRAP_KWP)),
}
FLAGS = tuple(map(int, (CKF_ENCRYPT, CKF_DECRYPT, CKF_WRAP, CKF_UNWRAP)))
TARGETS = {
    "KW": {"acvp_wrap": 0, "acvp_unwrap": 1, "wycheproof": 3},
    "KWP": {"acvp_wrap": 0, "acvp_unwrap": 1, "wycheproof": 1},
}
CASES = [(alg, name) for alg in TARGETS for name in TARGETS[alg]]
MASKS = ["".join(str((n >> i) & 1) for i in range(4)) for n in range(16)]


class ReachedPreparationError(Exception):
    pass


class MetadataUnavailableError(Exception):
    pass


class MetadataOnly:
    def __init__(self, alg: str, mask: str) -> None:
        self.name, self.ident = NAMES[alg]
        self.mask = mask
        self.flags = sum(f for f, b in zip(FLAGS, mask) if b == "1")

    def has_mechanism(self, name: str) -> bool:
        assert name.removeprefix("CKM_") == self.name
        return self.mask != "absent"

    def has_mechanism_flag(self, mechanism: str | int, flag: int) -> bool:
        assert mechanism in (self.name, "CKM_" + self.name, self.ident)
        if self.mask == "unknown":
            raise MetadataUnavailableError()
        return bool(self.flags & int(flag))


class BeforeData(dict[str, Any]):
    """Permit reading a positive disposition; stop before vector preparation."""

    def __getitem__(self, field: str) -> Any:
        if field == "key":
            raise ReachedPreparationError()
        return super().__getitem__(field)


def _matrix() -> dict[str, Any]:
    from pkcs11_check import classification, compliance
    from pkcs11_check.testcases import test_mech_flags
    from pkcs11_check.testcases.acvp.aes import test_wrap as ac
    from pkcs11_check.testcases.mechanism_catalog import MechEntry
    from pkcs11_check.testcases.mechanism_registry import get_config
    from pkcs11_check.testcases.wycheproof import test_wycheproof_aes as wy

    result: dict[str, Any] = {}
    for alg, (name, ident) in NAMES.items():
        targets = {
            "acvp_wrap": getattr(ac, f"test_acvp_aes_{alg.lower()}_wrap"),
            "acvp_unwrap": getattr(ac, f"test_acvp_aes_{alg.lower()}_unwrap"),
            "wycheproof": wy.test_aes_key_wrap if alg == "KW" else wy.test_aes_kwp,
        }
        result[alg] = {}
        for mask in [*MASKS, "absent", "unknown"]:
            s = MetadataOnly(alg, mask)
            row: dict[str, str] = {}
            result[alg][mask] = row
            for key, fn in targets.items():
                try:
                    fn(s, "metadata", BeforeData(test_passed=True, result="valid"))
                except ReachedPreparationError:
                    row[key] = "admitted"
                except pytest.skip.Exception:
                    row[key] = "skipped"
                except MetadataUnavailableError:
                    row[key] = "unknown"
                else:
                    raise AssertionError("Unexpected return before preparation")
                finally:
                    classification.clear()
                    compliance.clear_notes()
            if mask in MASKS:
                entry = MechEntry(ident, name, s.flags, 16, 32, get_config(ident))
                try:
                    test_mech_flags.TestMechFlags().test_expected_flags_present(None, entry)
                    row["metadata"] = "pass"
                except pytest.xfail.Exception as exc:
                    assert "missing expected mechanism capability" in str(exc)
                    row["metadata"] = "xfail"
                finally:
                    classification.clear()
                    compliance.clear_notes()
    return result


def observe() -> dict[str, Any]:
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "acvp/gen-val/json-files").mkdir(parents=True)
        env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "LANG") if k in os.environ}
        # Windows ignores HOME for home-dir resolution (USERPROFILE, else
        # HOMEDRIVE+HOMEPATH); without USERPROFILE Path.home() raises at
        # import of pkcs11_check.testcases.data. Point both at the hermetic tmp.
        env.update(
            HOME=tmp,
            USERPROFILE=tmp,
            PYTHONPATH=str(root / "src"),
            PKCS11_CHECK_DATA_DIR=tmp,
        )
        try:
            output = subprocess.run(
                [sys.executable, "-B", "-m", "tests.test_kw_claim_gate"],
                cwd=root,
                env=env,
                capture_output=True,
                check=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
        except subprocess.CalledProcessError as exc:
            # Surface the child's streams: a bare exit status hides the
            # traceback on platforms the author cannot run locally.
            raise AssertionError(
                "kw claim-gate matrix child failed "
                f"(exit {exc.returncode});\n"
                f"--- stdout ---\n{exc.stdout}\n--- stderr ---\n{exc.stderr}"
            ) from exc
        return json.loads(output.stdout)


@pytest.fixture(scope="module")
def observed() -> dict[str, Any]:
    return observe()


@pytest.mark.parametrize(("alg", "target"), CASES)
def test_no_admission_without_direction(observed: dict[str, Any], alg: str, target: str) -> None:
    index = TARGETS[alg][target]
    unexpected = [m for m in MASKS if m[index] == "0" and observed[alg][m][target] != "skipped"]
    assert not unexpected, "name alone admitted unclaimed direction"


@pytest.mark.parametrize(("alg", "target"), CASES)
def test_claimed_direction_is_still_eligible(
    observed: dict[str, Any], alg: str, target: str
) -> None:
    index = TARGETS[alg][target]
    for m in MASKS:
        if m[index] == "1":
            assert observed[alg][m][target] == "admitted"
    assert observed[alg]["absent"][target] == "skipped"


@pytest.mark.parametrize("alg", tuple(NAMES))
def test_direction_gap_keeps_one_metadata_signal(observed: dict[str, Any], alg: str) -> None:
    assert observed[alg]["1111"]["metadata"] == "pass"
    missed = [m for m in MASKS if m != "1111" and observed[alg][m]["metadata"] != "xfail"]
    assert not missed, "direction gap not visible in capability summary"


def test_unknown_capability_is_not_absence(observed: dict[str, Any]) -> None:
    assert observed["KWP"]["unknown"]["wycheproof"] == "unknown"


if __name__ == "__main__":
    print(json.dumps(_matrix()))
