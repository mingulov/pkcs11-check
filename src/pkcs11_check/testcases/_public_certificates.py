"""Judge what a session without a login shows of a certificate and of its key.

The facts come from the probe ``public_view``. The module advertises the Public Certificates
Token profile, and it accepted CKA_PRIVATE = CK_FALSE for the certificate and the public key. So
an object that is there and that only a login shows contradicts both. A token that takes no such
object, or whose session is not public, leaves the question open, and the skip says so.

A token that takes no key pair may have one with a certificate already. The probe knows it by
the public key. A wrong CKA_ID there is a deviation and no failure: who stored it chose it.
"""

from __future__ import annotations

from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import classify, fail_as, record_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.probe_lines import take
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, gives_no_reason
from pkcs11_check.raw.types_std import (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKS_RO_PUBLIC_SESSION,
    CKS_RW_PUBLIC_SESSION,
)
from pkcs11_check.testcases._object_labels import new_tag
from pkcs11_check.testcases._own_objects import named
from pkcs11_check.testcases._probes import public_view as child
from pkcs11_check.testcases._probes.runner import default_probe_timeout, run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.conftest import (
    is_refusal_without_a_reason,
    skip_refused,
)
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

_LABEL = "Public Certificates Token profile"
_REFERENCE = "PKCS#11 Profiles v3.2, section 5.5, condition 8"
_IDS = "CKA_ID of a certificate and its private key"
_KEY = "key by CKA_ID without a login"
_UNKNOWN = "it is not known whether the CKA_ID of a certificate finds its key without a login"
_STANDARD = ComplianceLevel.STANDARD
_PUBLIC_STATES = (int(CKS_RO_PUBLIC_SESSION), int(CKS_RW_PUBLIC_SESSION))
_MARKS = {
    "not_made": child.NOT_MADE,
    "ids": child.IDS,
    "theirs": child.THEIRS,
    "public": child.PUBLIC,
    "user": child.USER,
    "no_step": child.NO_STEP,
    "left": child.LEFT,
}


def facts_in(stdout: str) -> dict[str, Any]:
    """What the probe told. A line that is missing is None."""
    facts = {}
    for name, mark in _MARKS.items():
        told = take(mark, stdout)[0]
        facts[name] = told[-1] if told else None
    return facts


def public_view(rs: Any, p11_config: Any, *, pair: bool) -> dict[str, Any]:
    """Run the probe, and remove what its process left on the token.

    The limit is given, because `run_probe` may start a probe without one a second time. With
    the same tag that one could read the certificate of the first.
    """
    tag = new_tag().rstrip("-")
    result = run_probe(
        "public_view",
        {"module_path": str(p11_config.module), "slot_id": p11_config.slot, "tag": tag}
        | {"pair": pair},
        pin=pin_from_config(p11_config),
        timeout=default_probe_timeout(),
        interface=getattr(p11_config, "interface", "auto"),
    )
    facts = facts_in(result.stdout)
    if facts["left"] != 0:
        _remove(rs, tag, facts["left"] or 0)
    assert_subprocess_no_crash(
        result.returncode,
        result.stdout,
        result.stderr,
        context=f"{_LABEL}: view without a login",
        observation=result.observation,
    )
    return facts


def _remove(rs: Any, tag: str, told: int) -> None:
    """Remove the objects with our labels. The probe ``told`` how many it could not remove."""
    gone, left = 0, False
    try:
        for label in child.labels_of(tag).values():
            for handle in named(rs.raw, rs.sh, label):
                gone += destroy_quietly(rs.raw, rs.sh, handle) == CKR_OK
            left = left or bool(named(rs.raw, rs.sh, label))
    except CkrAssertionError:  # audit-ok: a cleanup; the end of the probe is judged next
        left = True
    if left or gone < told:
        note(
            f"token objects may be left: their labels begin with {tag}, or are not shown",
            _STANDARD,
        )


def _refused_step(facts: dict[str, Any], function: str, open_question: str) -> dict[str, Any]:
    """The record of a refused logout or login: an error of the module itself is a failure."""
    rv = facts["no_step"]["rv"]
    return {
        "reason": "probe_incomplete" if is_refusal_without_a_reason(rv) else "not_operational",
        "label": f"{_LABEL}: {function} of the test",
        "operation": function,
        "inherit_mechanism": False,
        "expected": CKR_OK,
        "actual": rv,
        "summary": f"{open_question}: {function} returned {ckr_name(rv)}",
    }


def _is_refused(facts: dict[str, Any], function: str) -> bool:
    return facts["no_step"] is not None and facts["no_step"]["function"] == function


def _record_refused_login(facts: dict[str, Any]) -> None:
    """The second login has a verdict of its own. What was seen before it is judged as well."""
    if _is_refused(facts, "C_Login"):
        record_as(**_refused_step(facts, "C_Login", "it is not known what the login shows"))


def _contradiction(what: str, summary: str, **more: Any) -> NoReturn:
    fail_as(
        "self_contradiction",
        kind="metadata",
        label=f"{_LABEL}: {what}",
        inherit_mechanism=False,
        spec_ref=_REFERENCE,
        summary=summary,
        **more,
    )


def _require_a_public_view(facts: dict[str, Any]) -> dict[str, Any]:
    """The view of a session that said that nobody is logged in, with a complete search."""
    view = facts["public"]
    if view is None and _is_refused(facts, "C_Logout"):
        open_question = "it is not known what is readable without a login"
        if facts["no_step"]["rv"] == CKR_FUNCTION_NOT_SUPPORTED:
            pytest.skip(f"{open_question}: C_Logout returned CKR_FUNCTION_NOT_SUPPORTED")
        classify(**_refused_step(facts, "C_Logout", open_question))
    if view is None:
        fail_as(
            "probe_incomplete",
            label=f"{_LABEL}: view without a login",
            summary="the probe ended without saying what a session without a login shows",
        )
    if view["state"] not in _PUBLIC_STATES:
        pytest.skip(
            "it is not known what is readable without a login: after the logout "
            f"C_GetSessionInfo gave the session state {view['state']} (code {view['state_rv']:#x})"
        )
    if refused := view.get("refused"):
        xfail_as(
            "not_operational",
            kind="metadata",
            label=f"{_LABEL}: search without a login",
            operation=refused["function"],
            inherit_mechanism=False,
            actual=refused["rv"],
            spec_ref=_REFERENCE,
            summary=f"{refused['function']} is refused in a session without a login, so the "
            "certificates cannot be found",
        )
    return dict(view)


def _skip_not_made(facts: dict[str, Any], unknown: str) -> None:
    refused = facts["not_made"]
    if refused is None:
        return
    reason = f"{unknown}: the test got no {refused['what']} on the token"
    if refused["rv"] is None:
        pytest.skip(reason)
    skip_refused(
        refused["rv"],
        f"{reason} ({refused['function']}: {ckr_name(refused['rv'])})",
        label=f"{_LABEL}: {refused['what']}",
        operation=refused["function"],
    )


def _with_login(facts: dict[str, Any], shown: bool) -> str:
    """What the second look, with the login, says about an object that the first did not find."""
    if _is_refused(facts, "C_Login"):
        return "and the second login was refused"
    if facts["user"] is None:
        return "in the same session, in which nobody was logged in at any time"
    if "refused" in facts["user"]:
        return "and the search with the login was refused"
    return "but with the login" if shown else "and also not with the login, although it was made"


def judge_certificate(facts: dict[str, Any]) -> None:
    """The certificate of the test is found and read without a login."""
    _record_refused_login(facts)
    view = _require_a_public_view(facts)
    user = facts["user"] or {}
    if (more := user.get("certificates", 0) - view["certificates"]) > 0 and view.get("own"):
        note(
            f"{more} more token certificates are seen with the login only. They are not of this "
            "test, so they are not judged; the profile wants all to be public",
            _STANDARD,
            reference=_REFERENCE,
        )
    if facts["not_made"] is not None:
        with_login = user.get("certificates", "an unknown number")
        read = sum(each == "same" for each in view["sample"])
        note(
            f"without a login {view['certificates']} token certificates were found and {read} of "
            f"{len(view['sample'])} asked for were read; with it {with_login} "
            "were found",
            _STANDARD,
            reference=_REFERENCE,
        )
    _skip_not_made(facts, "it is not known whether the token shows every certificate to everybody")
    own = view["own"]
    if own is None:
        _contradiction(
            "certificate without a login",
            "the module accepted a token certificate with CKA_PRIVATE = CK_FALSE; a search "
            f"without a login does not find it, {_with_login(facts, bool(user.get('own')))}",
            operation="C_FindObjects",
        )
    if own["value"] == "same":
        return
    label = "value of a certificate without a login"
    detail = {"delivery": own["value"], "length": own["length"]}
    if own["value"] in ("different", "empty", "refused with data"):
        _contradiction(
            label,
            f"without a login the value of a public certificate is {own['value']}",
            operation="C_GetAttributeValue",
            actual=own["rv"],
            detail=detail,
        )
    xfail_as(
        "not_operational",
        kind="metadata",
        label=f"{_LABEL}: {label}",
        operation="C_GetAttributeValue",
        inherit_mechanism=False,
        actual=own["rv"],
        spec_ref=_REFERENCE,
        summary=f"without a login a public certificate is found, but its value is {own['value']}",
        detail=detail,
    )


def _wrong_ids(ids: dict[str, Any] | None) -> str | None:
    if ids is None or not (ids["equal"] is False or 0 in ids["lengths"]):
        return None
    return f"{'none' if ids['equal'] else 'two different ones'} (lengths {ids['lengths']})"


def _missing_key(facts: dict[str, Any], hidden: str) -> tuple[str, dict[str, Any]] | None:
    """What to say if the CKA_ID finds no key without a login. None if it finds one."""
    keys = _require_a_public_view(facts)["keys"]
    if "found" in keys.values():
        return None
    if "unsure" in keys.values():
        pytest.skip(f"{_UNKNOWN}: a key was found, but it does not show its {hidden}")
    with_login = (facts["user"] or {}).get("keys") or {}
    summary = (
        "a search for the CKA_ID of a certificate finds neither the private nor the public key "
        f"without a login, {_with_login(facts, 'found' in with_login.values())}"
    )
    return summary, {"without_login": keys, "with_login": with_login}


def judge_pair(facts: dict[str, Any]) -> None:
    """The certificate has the CKA_ID of its private key, and that finds a key without a login."""
    _record_refused_login(facts)
    if facts["theirs"] is not None and _judge_their_pair(facts, facts["theirs"]):
        return
    _skip_not_made(facts, _UNKNOWN)
    ids = facts["ids"]
    if wrong := _wrong_ids(ids):
        _contradiction(
            _IDS,
            "the module accepted one CKA_ID for a certificate and for its private key, and shows "
            f"{wrong}",
            operation="C_GetAttributeValue",
            detail=ids,
        )
    missing = _missing_key(facts, "label")
    if ids is None or ids["equal"] is None:
        pytest.skip(f"{_UNKNOWN}: the module does not show the CKA_ID of both")
    if missing is not None:
        _contradiction(
            _KEY,
            f"{missing[0]}; the public key was made with CKA_PRIVATE = CK_FALSE",
            operation="C_FindObjects",
            detail=missing[1],
        )


def _judge_their_pair(facts: dict[str, Any], theirs: dict[str, Any]) -> bool:
    """Judge a pair that the token had before the test. False if that leaves the question open.

    Who stored the objects chose the CKA_ID and who may see them, so nothing here is a failure.
    """
    if refused := theirs.get("refused"):
        rv = refused["rv"]
        record_as(
            "probe_incomplete" if is_refusal_without_a_reason(rv) else "not_operational",
            label=f"{_LABEL}: search for a certificate and its private key",
            operation=refused["function"],
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=rv,
            summary="it is not known whether the token has a certificate and its private key: "
            f"{refused['function']} returned {ckr_name(rv)}",
        )
    made = facts["not_made"]["rv"]
    if made is not None and (is_refusal_without_a_reason(made) or gives_no_reason(made)):
        return False  # The refusal has a verdict of its own.
    ids = theirs.get("ids")
    if wrong := _wrong_ids(ids):
        xfail_as(
            "honest_deviation",
            kind="metadata",
            label=f"{_LABEL}: {_IDS}",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            spec_ref=_REFERENCE,
            summary="a certificate that the token had already and the private key with its public "
            f"key have not one CKA_ID, but {wrong}",
            detail=ids,
        )
    if ids is None or ids["equal"] is None:
        return False
    missing = _missing_key(facts, "public key")
    if missing is not None:
        xfail_as(
            "honest_deviation",
            kind="metadata",
            label=f"{_LABEL}: {_KEY}",
            operation="C_FindObjects",
            inherit_mechanism=False,
            spec_ref=_REFERENCE,
            summary=f"for a certificate that the token had already: {missing[0]}",
            detail=missing[1],
        )
    note(
        "the token took no key pair of the test. One certificate that it had already was checked, "
        "with the private key that has its public key; the others were not",
        _STANDARD,
        reference=_REFERENCE,
    )
    return True


def still_unknown(facts: dict[str, Any], *, pair: bool) -> list[str]:
    """The parts of the condition that this run says nothing about, for the report."""
    public, user = facts["public"] or {}, facts["user"] or {}
    is_public = public.get("state") in _PUBLIC_STATES
    if pair:
        ids = facts["ids"] or (facts["theirs"] or {}).get("ids") or {}
        unknown = ["the CKA_ID of every other certificate on the token"]
        if ids.get("equal") is None:
            unknown.append("whether a certificate has the CKA_ID of its private key")
        if not is_public or not {"found", "none"} & set((public.get("keys") or {}).values()):
            unknown.append("whether a key is found by CKA_ID without a login")
        return unknown
    unknown = ["certificates that this user cannot see either"]
    if not is_public or "certificates" not in public:
        unknown.append("which certificates are found without a login")
    if "certificates" not in user:
        unknown.append("whether a login shows more certificates")
    if not public.get("own"):
        unknown.append("whether a new public certificate is readable without a login")
    return unknown
