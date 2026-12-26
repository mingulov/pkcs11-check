"""``C_CreateObject`` of ML-KEM and ML-DSA private keys with a bad ``CKA_SEED``.

PKCS#11 v3.2 (ML-DSA and ML-KEM private key objects) takes ``CKA_SEED``, ``CKA_VALUE`` or
both, and a token may require both. A seed of the wrong length, or a seed that does not
derive the given value, is an invalid template (section 4.1.1:
``CKR_ATTRIBUTE_VALUE_INVALID`` / ``CKR_TEMPLATE_INCONSISTENT``). The import runs in a child
process, because a length bug can crash the module.

If the module accepts such a template, the object is read back and used:

* a seed-only template with a wrong length has no valid key material: fail;
* a read-back ``CKA_SEED`` that cannot derive the key of the object (wrong length, or the
  seed of another key than ``CKA_VALUE`` or the behaviour of the key): fail;
* a key that works like neither of the two keys it was made from: fail;
* otherwise the module dropped or repaired the bad part: xfail.

The keys are the ACVP key generation vectors, so seed and value are known to belong
together.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from pkcs11_check.classification import classify, set_params
from pkcs11_check.raw.rv import ckr_name, refusal_name
from pkcs11_check.raw.types_std import (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._pqc_import_policy import (
    fail_if_output_is_wrong,
    skip_if_import_refused,
)
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.acvp._mldsa_helpers import load_mldsa_keygen_vectors
from pkcs11_check.testcases.acvp._mlkem_helpers import load_mlkem_keygen_vectors
from pkcs11_check.testcases.conftest import classify_negative_rv
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = [pytest.mark.security, pytest.mark.subprocess, pytest.mark.pqc]

_REJECT_RVS = (CKR_ATTRIBUTE_VALUE_INVALID, CKR_TEMPLATE_INCONSISTENT)
_SEED_BYTES = {"ML-KEM": 64, "ML-DSA": 32}
_WRONG_LENGTHS = ("1", "short", "long")
_PROBES = (
    *(f"pair-length-{length}" for length in _WRONG_LENGTHS),
    "pair-mismatch",
    *(f"seed-length-{length}" for length in _WRONG_LENGTHS),
)


def _load_key_pairs() -> dict[str, tuple[int, dict[str, str], dict[str, str]]]:
    """Return ``parameter set -> (CKP value, key A, key B)`` with hex seed, value, public."""
    keys: dict[str, list[tuple[int, dict[str, str]]]] = {}
    for loader in (load_mlkem_keygen_vectors, load_mldsa_keygen_vectors):
        for _, vec in loader():
            if "dk" in vec:
                parts = (vec["d"] + vec["z"], vec["dk"], vec["ek"])
            else:
                parts = (vec["seed"], vec["sk"], vec["pk"])
            named = dict(zip(("seed", "value", "public"), (p.hex() for p in parts), strict=True))
            keys.setdefault(vec["param_set"], []).append((vec["parameter_set"], named))
    return {name: (rows[0][0], rows[0][1], rows[1][1]) for name, rows in keys.items()}


_KEY_PAIRS = _load_key_pairs()


def _template(probe: str, a: dict[str, str], b: dict[str, str]) -> dict[str, str | None]:
    """Build the ``CKA_SEED`` / ``CKA_VALUE`` of one probe (value None: seed only)."""
    if probe == "pair-mismatch":
        return {"seed": b["seed"], "value": a["value"]}
    shape, length = probe.split("-length-")
    seed = {"1": a["seed"][:2], "short": a["seed"][:-2], "long": a["seed"] + "00"}[length]
    return {"seed": seed, "value": a["value"] if shape == "pair" else None}


def _facts(stdout: str) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    for line in stdout.splitlines():
        if line.startswith("FACT:"):
            facts.update(json.loads(line.removeprefix("FACT:")))
    return facts


@pytest.mark.parametrize("probe", _PROBES)
@pytest.mark.parametrize("param_set", list(_KEY_PAIRS))
def test_pqc_bad_seed_import(
    p11_raw_session: Any, p11_config: Any, param_set: str, probe: str
) -> None:
    """A wrong-length or inconsistent seed is refused, or the object stays consistent."""
    family = param_set.rsplit("-", 1)[0]
    rs = p11_raw_session
    if not rs.has_mechanism(family.replace("-", "_")):
        pytest.skip(f"CKM_{family.replace('-', '_')} not advertised")
    ckp, a, b = _KEY_PAIRS[param_set]
    template = _template(probe, a, b)
    set_params({"parameter_set": param_set, "probe": probe})

    result = run_probe(
        "pqc_import",
        {
            "module_path": str(p11_config.module),
            "slot_id": p11_config.slot,
            "probe": "seed_import",
            "family": family,
            "parameter_set": ckp,
            "a": a,
            "b": b,
            "template": template,
        },
        pin=pin_from_config(p11_config),
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    label = f"C_CreateObject({param_set}, {probe})"
    assert_subprocess_no_crash(
        result.returncode,
        result.stdout,
        result.stderr,
        context=label,
        observation=result.observation,
    )
    _judge(_facts(result.stdout), label, param_set, template)


def _judge(
    facts: dict[str, Any], label: str, param_set: str, template: dict[str, str | None]
) -> None:
    family = param_set.rsplit("-", 1)[0]
    mechanism = f"CKM_{family.replace('-', '_')}"
    where: dict[str, Any] = {
        "label": label,
        "operation": "C_CreateObject",
        "mechanism": mechanism,
    }
    seed_only = template["value"] is None

    control_rv = facts.get("control_rv")
    if control_rv is None:
        classify("probe_incomplete", summary=f"{label}: the probe reported nothing", **where)
        return
    if control_rv != CKR_OK:
        skip_if_import_refused(
            control_rv, parameter_set=param_set, only="CKA_SEED" if seed_only else None
        )
        classify(
            "not_operational",
            summary=f"{label}: the import of a consistent key is refused",
            expected=CKR_OK,
            actual=control_rv,
            **where,
        )
    fail_if_output_is_wrong(facts, label=label, mechanism=mechanism)
    if "control_use_rv" in facts:
        # The key itself was accepted, so this is no answer of C_CreateObject.
        default = "C_DecapsulateKey" if family == "ML-KEM" else "C_Verify"
        function = facts.get("control_use_function") or default
        classify(
            "not_operational",
            summary=(
                f"{label}: the import of a consistent key worked, but {function} with it returned "
                f"{refusal_name(facts['control_use_rv'])}"
            ),
            actual=facts["control_use_rv"],
            **{**where, "operation": function},
        )
    if "control_use" not in facts:
        classify("probe_incomplete", summary=f"{label}: no control result", **where)
        return
    if facts["control_use"] != "A":
        classify(
            "wrong_result",
            kind="crypto",
            summary=f"{label}: the imported consistent key behaves as {facts['control_use']}",
            **where,
        )

    import_rv = facts.get("import_rv")
    if import_rv is None:
        classify("probe_incomplete", summary=f"{label}: no import result", **where)
        return
    if import_rv != CKR_OK:
        classify_negative_rv(import_rv, _REJECT_RVS, **where)
        return

    seed_length = len(template["seed"] or "") // 2
    if seed_only and seed_length != _SEED_BYTES[family]:
        classify(
            "accepted_invalid",
            kind="crypto",
            summary=f"{label}: accepted a {seed_length}-byte seed as the only key material",
            expected=_REJECT_RVS,
            actual="CKR_OK",
            **where,
        )
    seed, value, use = facts.get("seed"), facts.get("value"), facts.get("use")
    if use == "neither":
        classify(
            "wrong_result",
            kind="crypto",
            summary=f"{label}: accepted, and the key matches neither public key",
            **where,
        )
    behaviour = use or (f"unusable ({ckr_name(facts['use_rv'])})" if "use_rv" in facts else None)
    # A read-back seed must derive the key of this object, and a read-back value must be it.
    other_keys = {name for name in (value, use) if name in ("A", "B") and name != seed}
    wrong_seed = seed not in (None, "empty") and (seed not in ("A", "B") or bool(other_keys))
    wrong_value = value in ("A", "B") and use in ("A", "B") and value != use
    if wrong_seed or wrong_value:
        classify(
            "self_contradiction",
            kind="metadata",
            summary=(
                f"{label}: accepted; CKA_SEED reads back as {seed} "
                f"({facts.get('seed_bytes')} bytes), CKA_VALUE as {value}, "
                f"the key behaves as {behaviour or 'not known'}"
            ),
            **where,
        )
    if value == "other":
        classify(
            "self_contradiction",
            kind="metadata",
            summary=f"{label}: accepted; CKA_VALUE reads back altered",
            **where,
        )
    if behaviour is None:
        classify("probe_incomplete", summary=f"{label}: no result of the use", **where)
        return
    classify(
        "honest_deviation",
        kind="metadata",
        summary=(
            f"{label}: accepted an invalid template and stayed consistent (CKA_SEED {seed}, "
            f"CKA_VALUE {value}, behaves as {behaviour})"
        ),
        expected=_REJECT_RVS,
        actual="CKR_OK",
        **where,
    )
