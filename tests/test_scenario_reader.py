"""The scenario file: what is read, and what is refused before a module is loaded."""

from __future__ import annotations

import pytest

from pkcs11_check.raw import types_std as std
from pkcs11_check.raw.metadata_std import FUNCTION_SIGNATURES
from pkcs11_check.scenario import reader
from pkcs11_check.scenario.calls import NOT_SUPPORTED, functions, parameters
from pkcs11_check.scenario.plan import _STRUCTURES, Mechanism, Structure, field_kinds, make_plan
from pkcs11_check.scenario.reader import ScenarioError, read_steps


def document(*steps: str, attributes: str = "") -> bytes:
    return f"<PKCS11{attributes}>{''.join(steps)}</PKCS11>".encode()


def pair(name: str, request: str = "", response: str = "", rv: str = "OK") -> str:
    return f'<{name}>{request}</{name}><{name} rv="{rv}">{response}</{name}>'


SESSION = '<Session value="${Session}"/>'
OPEN = pair(
    "C_OpenSession",
    '<SlotID value="7"/><Flags value="SERIAL_SESSION"/>',
    SESSION,
)


def refused(data: bytes) -> str:
    with pytest.raises(ScenarioError) as caught:
        make_plan(data)
    return str(caught.value)


@pytest.mark.parametrize("attributes", ["", ' xmlns="urn:oasis:tc:pkcs11:xmlns"'])
def test_pairs_are_read_with_their_lines_and_text_is_a_comment(attributes: str) -> None:
    data = document("\n# a note\n", pair("C_Initialize"), "\n", OPEN, attributes=attributes)
    steps = read_steps(data)
    assert [(s.request.name, s.request.line) for s in steps] == [
        ("C_Initialize", 3),
        ("C_OpenSession", 4),
    ]


@pytest.mark.parametrize(
    ("data", "text"),
    [
        (b"", "not well-formed"),
        (b"<PKCS11>", "not well-formed"),
        (b"<Other/>", "root element"),
        (b"<PKCS11/>", "no calls"),
        (b'<PKCS11 xmlns="urn:other"/>', "another XML namespace"),
        (b'<!DOCTYPE PKCS11 [<!ENTITY a "b">]><PKCS11>&a;</PKCS11>', "document type"),
        (b'<!DOCTYPE PKCS11 SYSTEM "http://127.0.0.1/x"><PKCS11/>', "document type"),
        (b'<?xml version="1.0" encoding="no-such"?><PKCS11/>', "encoding"),
        (document("<C_Finalize/>"), "no response"),
        (document('<C_Finalize rv="OK"/>'), "without a request"),
        (document("<C_Finalize/>", "<C_Finalize/>"), "not followed by its response"),
        (document("<C_Finalize/>", '<C_Logout rv="OK"/>'), "not followed by its response"),
    ],
)
def test_a_file_that_is_no_scenario_is_refused(data: bytes, text: str) -> None:
    assert text in refused(data)


def test_size_depth_and_number_of_elements_have_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    deep = b"<a>" * 40 + b"</a>" * 40
    assert "deeper" in refused(b"<PKCS11>" + deep + b"</PKCS11>")
    monkeypatch.setattr(reader, "MAX_ELEMENTS", 5)
    assert "more than 5 elements" in refused(document(*[pair("C_Finalize")] * 3))
    monkeypatch.setattr(reader, "MAX_FILE", 10)
    assert "larger than 10 bytes" in refused(document(pair("C_Finalize")))


def test_every_function_of_the_standard_is_known_with_all_its_parameters() -> None:
    wide = {"bytes", "text", "pin", "template", "read", "out", "fill", "list", "parameter"}
    for name in functions():
        count = sum(
            3 if p.kind == "find" else 2 if p.kind in wide else 1 for p in parameters(name) or ()
        )
        assert count == len(FUNCTION_SIGNATURES[name]), name
    missing = FUNCTION_SIGNATURES.keys() - set(functions()) - NOT_SUPPORTED.keys()
    assert all(name.startswith("C_DigestXof") for name in missing)


@pytest.mark.parametrize(
    ("steps", "text"),
    [
        (pair("C_Sing"), "no such function"),
        (pair("C_GetInterface"), "table of functions"),
        (pair("C_Logout"), "has no Session"),
        (OPEN + pair("C_Logout", SESSION * 2), "twice"),
        (OPEN + pair("C_Logout", SESSION + "<Slot/>"), "has no Slot here"),
        (OPEN + pair("C_Logout", '<Session value="${Session}" size="4"/>'), "XML attribute"),
        (pair("C_Logout", SESSION), "no earlier call returns ${Session}"),
        (OPEN + pair("C_Logout", '<Session value="${Session"/>'), "a reference has the form"),
        (OPEN + pair("C_Logout", '<Session value="x"/>'), "not a number"),
        (OPEN + pair("C_Logout", SESSION, rv="NO_SUCH"), "NO_SUCH is not the name"),
        (OPEN + pair("C_GenerateRandom", SESSION + "<RandomData/>"), "needs a length"),
        (
            OPEN + pair("C_GenerateRandom", SESSION + '<RandomData length="99999999"/>'),
            "larger than this command allows",
        ),
        (
            OPEN
            + pair(
                "C_FindObjectsInit",
                SESSION + '<Template><Attribute type="TOKEN" value="yes"/></Template>',
            ),
            "not a boolean",
        ),
        (
            OPEN
            + pair(
                "C_DigestInit",
                SESSION + '<Mechanism><Type value="SHA256"/>'
                '<Parameter><X value="1"/></Parameter></Mechanism>',
            ),
            "Parameter can have a hexadecimal value",
        ),
    ],
)
def test_a_mistake_is_reported_with_its_line(steps: str, text: str) -> None:
    message = refused(document(steps))
    assert message.startswith("line 1: ")
    assert text in message


def test_a_pin_in_the_file_is_refused_and_not_repeated() -> None:
    login = pair("C_Login", SESSION + '<UserType value="USER"/><Pin value="hunter2"/>')
    message = refused(document(OPEN, login))
    assert "${Pin}" in message
    assert "hunter2" not in message
    assert "hunter2!" not in refused(
        document(OPEN, pair("C_Logout", '<Session value="hunter2!"/>'))
    )


def test_the_options_that_a_scenario_needs_are_known_before_the_run() -> None:
    def login(user: str) -> str:
        return pair("C_Login", f'{SESSION}<UserType value="{user}"/><Pin value="${{Pin}}"/>')

    plan = make_plan(document(OPEN, login("USER")))
    assert (plan.needs_pin, plan.needs_so_pin, plan.destructive) == (True, False, ())
    plan = make_plan(document(OPEN, login("SO")))
    assert (plan.needs_pin, plan.needs_so_pin) == (False, True)
    init = '<SlotID value="7"/><Pin value="${Pin}"/><Label value="x"/>'
    plan = make_plan(document(pair("C_InitToken", init)))
    assert (plan.needs_so_pin, plan.destructive) == (True, ("C_InitToken",))


@pytest.mark.parametrize("text", ["true", "TRUE"])
def test_both_spellings_of_a_boolean(text: str) -> None:
    data = document(
        pair(
            "C_GetSlotList",
            f'<TokenPresent value="{text}"/><SlotList/>',
            '<SlotList length="${SlotList.length}"/>',
        )
    )
    assert make_plan(data).steps[0].arguments["TokenPresent"] == 1


@pytest.mark.parametrize(
    "text", ["SERIAL_SESSION RW_SESSION", "SERIAL_SESSION | RW_SESSION", "0x6"]
)
def test_the_spellings_of_flags(text: str) -> None:
    data = document(pair("C_OpenSession", f'<SlotID value="7"/><Flags value="{text}"/>', SESSION))
    assert make_plan(data).steps[0].arguments["Flags"] == 6


def test_a_mechanism_parameter_can_be_given_by_its_fields() -> None:
    text = (
        '<Mechanism><Type value="SHA256_RSA_PKCS_PSS"/><Parameter><HashAlg value="SHA256"/>'
        '<Mgf value="MGF1_SHA256"/><SLen value="32"/></Parameter></Mechanism><Key value="1"/>'
    )
    mechanism = (
        make_plan(document(OPEN, pair("C_SignInit", SESSION + text)))
        .steps[1]
        .arguments["Mechanism"]
    )
    assert mechanism == Mechanism(
        std.CKM_SHA256_RSA_PKCS_PSS,
        Structure(
            "CK_RSA_PKCS_PSS_PARAMS",
            {"hashAlg": std.CKM_SHA256, "mgf": std.CKG_MGF1_SHA256, "sLen": 32},
        ),
    )


def test_every_parameter_structure_has_fields_to_give() -> None:
    for _, name in _STRUCTURES:
        assert field_kinds(name), name
