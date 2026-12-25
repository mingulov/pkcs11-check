"""``C_CreateObject`` of post-quantum keys with a wrong ``CKA_VALUE`` length.

FIPS 203, 204 and 205 fix the length of each public and private key by the parameter set,
and PKCS#11 v3.2 defines ``CKA_VALUE`` as that key. A value one byte short or long, or the
value of one parameter set under the name of another, is an invalid template (section
4.1.1). The import runs in a child process, because a length bug can crash the module.

If the module accepts such a template, the key is read back and used:

* it signs, verifies, encapsulates or decapsulates: fail;
* ``CKA_VALUE`` or ``CKA_PARAMETER_SET`` reads back other than given: fail;
* otherwise (the key is inert): xfail.

The SLH-DSA sets are chosen so that no two have the same length: the "s" and "f" sets of
one size cannot be told apart by length.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from pkcs11_check.classification import classify, set_params
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CKP_SLH_DSA_SHA2_128F,
    CKP_SLH_DSA_SHA2_192F,
    CKP_SLH_DSA_SHAKE_256F,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_OK,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._pqc_import_policy import (
    fail_if_output_is_wrong,
    skip_if_import_refused,
)
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.acvp._mldsa_helpers import load_mldsa_keygen_vectors
from pkcs11_check.testcases.acvp._mlkem_helpers import load_mlkem_keygen_vectors
from pkcs11_check.testcases.acvp.acvp_loader import load_acvp_vectors
from pkcs11_check.testcases.conftest import classify_negative_rv
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = [pytest.mark.security, pytest.mark.subprocess, pytest.mark.pqc]

_REJECT_RVS = (CKR_ATTRIBUTE_VALUE_INVALID, CKR_TEMPLATE_INCONSISTENT)
_SLH_DSA_SETS = {
    "SLH-DSA-SHA2-128f": int(CKP_SLH_DSA_SHA2_128F),
    "SLH-DSA-SHA2-192f": int(CKP_SLH_DSA_SHA2_192F),
    "SLH-DSA-SHAKE-256f": int(CKP_SLH_DSA_SHAKE_256F),
}
_CLASSES = ("public", "private")
_PROBES = ("short", "long", "other-set")


def _load_keys() -> dict[str, tuple[int, dict[str, str]]]:
    """Return ``parameter set -> (CKP value, {value, public})``, one ACVP key pair each."""
    keys: dict[str, tuple[int, dict[str, str]]] = {}
    for loader in (load_mlkem_keygen_vectors, load_mldsa_keygen_vectors):
        for _, vec in loader():
            private, public = (vec["dk"], vec["ek"]) if "dk" in vec else (vec["sk"], vec["pk"])
            pair = {"value": private.hex(), "public": public.hex()}
            keys.setdefault(vec["param_set"], (vec["parameter_set"], pair))
    for vec in load_acvp_vectors("SLH-DSA-keyGen-FIPS205"):
        name = vec["group"].get("parameterSet", "")
        expected = vec["expected"]
        if name in _SLH_DSA_SETS and expected.get("sk") and expected.get("pk"):
            pair = {"value": expected["sk"].lower(), "public": expected["pk"].lower()}
            keys.setdefault(name, (_SLH_DSA_SETS[name], pair))
    return keys


_KEYS = _load_keys()


def _family(param_set: str) -> str:
    return next(f for f in ("ML-KEM", "ML-DSA", "SLH-DSA") if param_set.startswith(f"{f}-"))


def _other_set(param_set: str) -> str:
    """Return the next loaded set of the same family (the last one gets the first)."""
    family = [name for name in _KEYS if _family(name) == _family(param_set)]
    return family[(family.index(param_set) + 1) % len(family)]


def _facts(stdout: str) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    for line in stdout.splitlines():
        if line.startswith("FACT:"):
            facts.update(json.loads(line.removeprefix("FACT:")))
    return facts


@pytest.mark.parametrize("probe", _PROBES)
@pytest.mark.parametrize("object_class", _CLASSES)
@pytest.mark.parametrize("param_set", list(_KEYS))
def test_pqc_bad_value_import(
    p11_raw_session: Any, p11_config: Any, param_set: str, object_class: str, probe: str
) -> None:
    """A key whose length does not fit its parameter set is refused, or does nothing."""
    family = _family(param_set)
    mechanism = family.replace("-", "_")
    rs = p11_raw_session
    if not rs.has_mechanism(mechanism):
        pytest.skip(f"CKM_{mechanism} not advertised")
    ckp, key = _KEYS[param_set]
    good = key["public" if object_class == "public" else "value"]
    labelled, labelled_key = ckp, None
    if probe == "other-set":
        labelled, labelled_key = _KEYS[_other_set(param_set)]
    bad = {"short": good[:-2], "long": good + "00", "other-set": good}[probe]
    set_params({"parameter_set": param_set, "object_class": object_class, "probe": probe})

    result = run_probe(
        "pqc_import",
        {
            "module_path": str(p11_config.module),
            "slot_id": p11_config.slot,
            "probe": "value_import",
            "family": family,
            "parameter_set": ckp,
            "object_class": object_class,
            "key": key,
            "labelled": labelled,
            "labelled_key": labelled_key,
            "bad_value": bad,
        },
        pin=pin_from_config(p11_config),
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    label = f"C_CreateObject({param_set} {object_class} key, {probe})"
    assert_subprocess_no_crash(
        result.returncode,
        result.stdout,
        result.stderr,
        context=label,
        observation=result.observation,
    )
    _judge(_facts(result.stdout), label, param_set, object_class, labelled, probe)


def _judge(
    facts: dict[str, Any],
    label: str,
    param_set: str,
    object_class: str,
    labelled: int,
    probe: str,
) -> None:
    family = _family(param_set)
    mechanism = f"CKM_{family.replace('-', '_')}"
    where: dict[str, Any] = {
        "label": label,
        "operation": "C_CreateObject",
        "mechanism": mechanism,
    }
    fail_if_output_is_wrong(facts, label=label, mechanism=mechanism)
    failed_rv = facts.get("control_failed_rv")
    if failed_rv is not None:
        if "control_rv" not in facts:
            # The private key is imported first. SLH-DSA has no CKA_SEED to require.
            value_only = "private_rv" not in facts and family != "SLH-DSA"
            skip_if_import_refused(
                failed_rv, parameter_set=param_set, only="CKA_VALUE" if value_only else None
            )
        if "control_rv" in facts:
            fail_if_code_calls_invalid(
                failed_rv,
                "C_DecapsulateKey" if family == "ML-KEM" else "C_Verify",
                label=f"{label}: use of the right key pair",
                holds_valid_key=True,
                mechanism=mechanism,
            )
        step = "used" if "control_rv" in facts else "imported"
        classify(
            "not_operational",
            summary=f"{label}: the right key pair cannot be {step}",
            expected=CKR_OK,
            actual=failed_rv,
            **where,
        )
    if "control_use" not in facts:
        classify("probe_incomplete", summary=f"{label}: no control result", **where)
        return
    if facts["control_use"] is not True:
        classify(
            "wrong_result",
            kind="crypto",
            summary=f"{label}: the right key pair does not work after import",
            **where,
        )

    import_rv = facts.get("import_rv")
    if import_rv is None:
        classify("probe_incomplete", summary=f"{label}: no import result", **where)
        return
    if import_rv != CKR_OK:
        rejects: tuple[int, ...] = _REJECT_RVS
        if probe == "other-set":
            rejects = (*_REJECT_RVS, CKR_PARAMETER_SET_NOT_SUPPORTED)
        classify_negative_rv(import_rv, rejects, **where)
        return

    if facts.get("used") is True:
        classify(
            "accepted_invalid",
            kind="crypto",
            summary=f"{label}: accepted, and the key works",
            expected=_REJECT_RVS,
            actual="CKR_OK",
            **where,
        )
    if "used" not in facts and "use_rv" not in facts:
        classify("probe_incomplete", summary=f"{label}: no result of the use", **where)
        return
    value, param = facts.get("value"), facts.get("param")
    if value == "altered" or param not in (None, labelled):
        classify(
            "self_contradiction",
            kind="metadata",
            summary=f"{label}: accepted; CKA_VALUE reads back {value}, CKA_PARAMETER_SET {param}",
            **where,
        )
    refusal = ckr_name(facts["use_rv"]) if "use_rv" in facts else "an invalid signature"
    classify(
        "honest_deviation",
        kind="metadata",
        summary=f"{label}: accepted at import, the key is inert ({refusal})",
        expected=_REJECT_RVS,
        actual="CKR_OK",
        **where,
    )
