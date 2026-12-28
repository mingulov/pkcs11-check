"""The scenario file: what is read, and what is refused before a module is loaded."""

from __future__ import annotations

import re

import pytest

from pkcs11_check.raw import types_std as std
from pkcs11_check.raw.metadata_std import FUNCTION_SIGNATURES
from pkcs11_check.scenario import reader
from pkcs11_check.scenario.calls import NOT_SUPPORTED, functions, parameters
from pkcs11_check.scenario.interpreter import Interpreter, Settings, _Known
from pkcs11_check.scenario.plan import (
    _STRUCTURES,
    Argument,
    Attribute,
    Buffer,
    Mechanism,
    Pin,
    Plan,
    Step,
    Structure,
    _returned,
    field_kinds,
    make_plan,
)
from pkcs11_check.scenario.reader import ScenarioError, read_steps
from pkcs11_check.scenario.values import Reference
from tests._scenario_module import SLOTS, ScenarioModule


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
    wide = {"bytes", "text", "pin", "template", "read", "out", "fill", "list", "parameter", "state"}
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
                "C_FindObjectsInit",
                SESSION + '<Template><Attribute type="ALLOWED_MECHANISMS">'
                '<Bogus value="SHA256"/></Attribute></Template>',
            ),
            "has only Type elements",
        ),
        (
            OPEN
            + pair(
                "C_DigestInit",
                SESSION + '<Mechanism><Type value="SHA256"/>'
                '<Parameter><X value="1"/></Parameter></Mechanism>',
            ),
            "are not known to this version",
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


def test_the_mechanisms_of_an_attribute_are_written_like_those_of_a_list() -> None:
    entries = '<Type value="SHA256"/><Type value="AES_ECB"/>'
    text = f'<Template><Attribute type="ALLOWED_MECHANISMS">{entries}</Attribute></Template>'
    plan = make_plan(document(OPEN, pair("C_FindObjectsInit", SESSION + text)))
    (attribute,) = plan.steps[1].arguments["Template"]  # type: ignore[misc]
    assert attribute.items == (std.CKM_SHA256, std.CKM_AES_ECB)  # type: ignore[union-attr]


MECHANISM = '<Mechanism><Type value="AES_KEY_GEN"/></Mechanism>'
NO_KEY = '<{} value="0"/>'
KEYS = "<PublicKeyTemplate>{}</PublicKeyTemplate><PrivateKeyTemplate>{}</PrivateKeyTemplate>"


@pytest.mark.parametrize(
    ("function", "before", "after"),
    [
        ("C_CreateObject", "", ""),
        ("C_CopyObject", NO_KEY.format("Object"), ""),
        ("C_GenerateKey", MECHANISM, ""),
        ("C_UnwrapKey", MECHANISM + NO_KEY.format("UnwrappingKey") + "<WrappedKey/>", ""),
        (
            "C_UnwrapKeyAuthenticated",
            MECHANISM + NO_KEY.format("UnwrappingKey") + "<WrappedKey/>",
            "<AssociatedData/>",
        ),
        ("C_DeriveKey", MECHANISM + NO_KEY.format("BaseKey"), ""),
        ("C_EncapsulateKey", MECHANISM + NO_KEY.format("PublicKey"), "<Ciphertext/>"),
        ("C_DecapsulateKey", MECHANISM + NO_KEY.format("PrivateKey"), "<Ciphertext/>"),
        ("C_SetAttributeValue", NO_KEY.format("Object"), ""),
    ],
)
def test_a_call_that_stores_an_object_is_known_before_the_run(
    function: str, before: str, after: str
) -> None:
    def plan(attributes: str) -> tuple[str, ...]:
        text = f"{SESSION}{before}<Template>{attributes}</Template>{after}"
        return make_plan(document(OPEN, pair(function, text))).destructive

    token = '<Attribute type="{}" value="{}"/>'
    assert plan("") == plan(token.format("TOKEN", "false")) == ()
    assert plan(token.format("TOKEN", "true")) == plan(token.format("0x1", "TRUE")) == (function,)
    assert plan('<Attribute type="TOKEN"/>') == (function,)
    # Nobody knows which of two a module takes.
    assert plan(token.format("TOKEN", "true") + token.format("TOKEN", "false")) == (function,)


def test_one_key_of_a_pair_on_the_token_is_enough() -> None:
    token = '<Attribute type="TOKEN" value="true"/>'
    for keys in ((token, ""), ("", token)):
        text = SESSION + MECHANISM + KEYS.format(*keys)
        plan = make_plan(document(OPEN, pair("C_GenerateKeyPair", text)))
        assert plan.destructive == ("C_GenerateKeyPair",)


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
        '<Mgf value="MGF1_SHA256"/><SLen value="32"/></Parameter></Mechanism><Key value="0"/>'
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


def init(mechanism: str, parameter: str) -> bytes:
    text = f'<Mechanism><Type value="{mechanism}"/>{parameter}</Mechanism><Key value="0"/>'
    return document(OPEN, pair("C_EncryptInit", SESSION + text))


RAW = f'<Parameter value="{"41" * 16}"/>'


@pytest.mark.parametrize(
    "mechanism",
    ["AES_GCM", "0x1087", "4231", "AES_CCM", "ECDH1_DERIVE", "RSA_PKCS_OAEP", "HKDF_DERIVE",
     "CHACHA20_POLY1305", "ML_DSA", "TLS12_MASTER_KEY_DERIVE", "SP800_108_COUNTER_KDF",
     "AES_CBC_ENCRYPT_DATA", "SHA256"],
)  # fmt: skip
def test_raw_bytes_that_could_be_an_address_are_refused(mechanism: str) -> None:
    message = refused(init(mechanism, RAW))
    assert message.startswith("line 1: ")
    assert "41" * 4 not in message


def test_the_message_for_raw_bytes_names_the_fields() -> None:
    message = refused(init("AES_GCM", RAW))
    assert "Iv" in message
    assert "AAD" in message
    assert "TagBits" in message


@pytest.mark.parametrize("mechanism", ["0x80000001", "VENDOR_DEFINED", "${MechanismList.Type[0]}"])
def test_raw_bytes_for_an_unknown_mechanism_are_refused(mechanism: str) -> None:
    listed = pair("C_GetMechanismList", '<SlotID value="7"/><MechanismList length="9"/>')
    text = f'<Mechanism><Type value="{mechanism}"/>{RAW}</Mechanism><Key value="0"/>'
    message = refused(document(listed, OPEN, pair("C_EncryptInit", SESSION + text)))
    assert "not known" in message


@pytest.mark.parametrize(
    "mechanism",
    ["AES_CBC", "AES_CBC_PAD", "0x1082", "DES3_CBC", "AES_OFB", "AES_CFB128", "AES_CTS",
     "AES_KEY_WRAP", "AES_CTR", "CAMELLIA_CBC"],
)  # fmt: skip
def test_raw_bytes_without_an_address_are_accepted(mechanism: str) -> None:
    plan = make_plan(init(mechanism, RAW))
    given = plan.steps[1].arguments["Mechanism"]
    assert isinstance(given, Mechanism)
    assert given.parameter == b"\x41" * 16


def test_a_number_as_the_parameter_is_still_accepted() -> None:
    given = make_plan(init("AES_MAC_GENERAL", '<Parameter value="8"/>')).steps[1]
    mechanism = given.arguments["Mechanism"]
    assert isinstance(mechanism, Mechanism)
    assert mechanism.parameter == bytes(std.CK_ULONG(8))


def test_the_fields_can_be_given_for_the_number_of_a_mechanism() -> None:
    fields = '<Parameter><Iv value="000102"/><TagBits value="128"/></Parameter>'
    given = make_plan(init("0x1087", fields)).steps[1].arguments["Mechanism"]
    assert isinstance(given, Mechanism)
    assert isinstance(given.parameter, Structure)


def test_a_message_parameter_can_only_be_null() -> None:
    text = "{}<Data value='00'/><Signature length='64'/>"
    message = refused(document(OPEN, pair("C_SignMessage", SESSION + text.format(RAW))))
    assert "Parameter" in message
    make_plan(document(OPEN, pair("C_SignMessage", SESSION + text.format("<Parameter/>"))))


def test_raw_bytes_as_an_unknown_array_of_attributes_are_refused() -> None:
    template = '<Template><Attribute type="{}" value="4141"/></Template>'
    for kind in ("0x40000299", "0xC0000001"):
        text = SESSION + template.format(kind)
        assert "elements inside" in refused(document(OPEN, pair("C_FindObjectsInit", text)))


@pytest.mark.parametrize("value", ["4141", "${RandomData}"])
def test_bytes_for_an_attribute_that_nobody_knows_here_are_refused(value: str) -> None:
    random = pair("C_GenerateRandom", SESSION + '<RandomData length="8"/>')
    for kind in ("0x80000001", "0x7001", "0x80000000", "VENDOR_DEFINED"):
        template = f'<Template><Attribute type="{kind}" {{}}/></Template>'
        sent = template.format(f'value="{value}"')
        assert "not known" in refused(
            document(OPEN, random, pair("C_FindObjectsInit", SESSION + sent))
        )
        # To read one and to compare it gives the module no bytes.
        make_plan(
            document(
                OPEN,
                pair(
                    "C_GetAttributeValue",
                    f'{SESSION}<Object value="0"/>{template.format("length='8'")}',
                    template.format('value="4141"'),
                ),
            )
        )


# ---- values that only the module can make ------------------------------------------------

STATE = pair("C_GetOperationState", SESSION + '<OperationState length="512"/>')
RANDOM = pair(
    "C_GenerateRandom", SESSION + '<RandomData length="16"/>', '<RandomData value="${X}"/>'
)


def set_state(value: str) -> str:
    keys = '<EncryptionKey value="0"/><AuthenticationKey value="0"/>'
    return pair("C_SetOperationState", f'{SESSION}<OperationState value="{value}"/>{keys}')


def test_an_operation_state_comes_only_from_the_module() -> None:
    asked = SESSION + '<OperationState length="512"/>'
    named = pair("C_GetOperationState", asked, '<OperationState value="${X}"/>')
    make_plan(document(OPEN, STATE, set_state("${OperationState}")))
    make_plan(document(OPEN, named, set_state("${X}")))
    # The last one: ${X} has the random bytes if the first call returned no state.
    for steps in ((set_state("41" * 324),), (RANDOM, set_state("${X}")),
                  (named, RANDOM, set_state("${X}"))):  # fmt: skip
        message = refused(document(OPEN, *steps))
        assert message.startswith("line 1: ")
        assert "address" in message
        assert "41" * 4 not in message


CREATE = pair("C_CreateObject", SESSION + "<Template/>", '<Object value="${H}"/>')
SIZE = pair("C_GetObjectSize", SESSION + '<Object value="${H}"/>', '<Size value="${N}"/>')


@pytest.mark.parametrize("value", ["0x41414141", "1", "${N}", "${Size}"])
def test_a_handle_comes_only_from_the_module(value: str) -> None:
    def uses(handle: str) -> tuple[str, ...]:
        derive = (
            '<Mechanism><Type value="{}"/><Parameter{}</Mechanism><BaseKey value="${{H}}"/>'
            "<Template/>"
        )
        return (
            pair("C_Logout", f'<Session value="{handle}"/>'),
            pair("C_DigestKey", f'{SESSION}<Key value="{handle}"/>'),
            pair(
                "C_DeriveKey",
                SESSION + derive.format("CONCATENATE_BASE_AND_KEY", f' value="{handle}"/>'),
            ),
            pair(
                "C_DeriveKey",
                SESSION + derive.format("HKDF_DERIVE", f'><SaltKey value="{handle}"/></Parameter>'),
            ),
        )

    for step in uses(value):
        assert "address" in refused(document(OPEN, CREATE, SIZE, step))
    for good in ("${H}", "0"):
        for step in uses(good):
            make_plan(document(OPEN, CREATE, SIZE, step))


@pytest.mark.parametrize(
    ("name", "between"),
    [
        (
            "Template.Attribute[0].length",
            pair(
                "C_GetAttributeValue",
                f'{SESSION}<Object value="${{H}}"/>'
                '<Template><Attribute type="LABEL" length="4096"/></Template>',
            ),
        ),
        ("Info.CryptokiVersion.major", pair("C_GetInfo")),
        ("Info.LibraryVersion.minor", pair("C_GetInfo")),
    ],
)
def test_a_name_that_a_later_call_writes_is_no_handle(name: str, between: str) -> None:
    bound = CREATE.replace("${H}", f"${{{name}}}")
    use = pair("C_DigestKey", f'{SESSION}<Key value="${{{name}}}"/>')
    make_plan(document(OPEN, CREATE, bound, use))
    assert "address" in refused(document(OPEN, CREATE, bound, between, use))


def _read_attributes(asked: list[str], answered: list[str]) -> Step:
    request = "".join(f'<Attribute type="{each}" length="8"/>' for each in asked)
    response = "".join(f'<Attribute type="{each}" length="1"/>' for each in answered)
    step = pair(
        "C_GetAttributeValue",
        f'{SESSION}<Object value="${{H}}"/><Template>{request}</Template>',
        f"<Template>{response}</Template>",
    )
    return make_plan(document(OPEN, CREATE, step)).steps[-1]


def test_an_answer_belongs_to_the_attribute_of_its_type_in_the_request() -> None:
    step = _read_attributes(["LABEL", "ID", "LABEL"], ["ID", "LABEL", "LABEL"])
    assert [(each.item, each.name) for each in step.expected] == [
        ("Template.Attribute[1]", "ID"),
        ("Template.Attribute[0]", "LABEL"),
        ("Template.Attribute[2]", "LABEL"),
    ]
    with pytest.raises(ScenarioError, match="does not ask for"):
        _read_attributes(["LABEL"], ["LABEL", "LABEL"])


#: One argument for each kind of parameter. Every output gets a buffer, so that it has a value.
ARGUMENTS: dict[str, Argument] = {
    **dict.fromkeys(("out", "fill", "list", "find"), Buffer(2, 1)),
    **dict.fromkeys(("handle", "bool", "flags", "CKM", "CKS"), 0),
    **dict.fromkeys(("bytes", "text", "label", "state"), b""),
    "CKU": int(std.CKU_USER),
    "slot": SLOTS[0],
    "pin": Pin(),
    "mechanism": Mechanism(1, None),
    "template": (),
    "read": (Attribute(int(std.CKA_LABEL), "LABEL", "text", 1, length=8),),
}


@pytest.mark.parametrize("function", functions())
def test_every_name_that_a_call_writes_is_known_with_its_kind(function: str) -> None:
    known = parameters(function) or ()
    given = {each.name: ARGUMENTS.get(each.kind) for each in known}
    step = Step(1, 1, function, known, given, 0, (), {})
    settings = Settings(SLOTS[0], b"1", b"1", destructive=True)
    interpreter = Interpreter(ScenarioModule(), Plan(), settings, lambda *_: None)
    observed = {}
    for read in interpreter._prepare(step).readers:
        observed |= read(0)
    interpreter._assign(step, observed, rv=0)
    written = {
        (re.sub(r"\[\d+\]", "", name), value.kind) for name, value in interpreter._names.items()
    }
    assert written == set(_returned(step))


def test_the_kind_is_looked_at_again_before_the_call() -> None:
    interpreter = Interpreter(ScenarioModule(), Plan(), Settings(SLOTS[0]), lambda *_: None)
    interpreter._names = {
        "N": _Known(0x4141, ("C_GetObjectSize", "Size")),
        "H": _Known(5, ("C_CreateObject", "Object"), "handle"),
    }
    assert interpreter._resolve(Reference("H", 1, "handle")) == 5
    assert interpreter._resolve(Reference("N", 1)) == 0x4141
    with pytest.raises(ScenarioError, match="address"):
        interpreter._resolve(Reference("N", 1, "handle"))


# ---- calls that this command cannot make -------------------------------------------------


@pytest.mark.parametrize("flags", ["0", "${SessionInfo.Flags}"])
def test_a_wait_without_an_end_is_refused(flags: str) -> None:
    info = pair("C_GetSessionInfo", SESSION)
    wait = pair("C_WaitForSlotEvent", f'<Flags value="{flags}"/>')
    assert "DONT_BLOCK" in refused(document(OPEN, info, wait))
    make_plan(document(pair("C_WaitForSlotEvent", '<Flags value="DONT_BLOCK"/>')))


@pytest.mark.parametrize("flags", ["SERIAL_SESSION ASYNC_SESSION", "0xE", "${SessionInfo.Flags}"])
def test_an_asynchronous_session_is_refused(flags: str) -> None:
    info = pair("C_GetSessionInfo", SESSION)
    text = f'<SlotID value="7"/><Flags value="{flags}"/>'
    assert "ASYNC_SESSION" in refused(document(OPEN, info, pair("C_OpenSession", text)))


@pytest.mark.parametrize("user", ["${Session}", "7", "0x80000001"])
def test_the_user_type_has_to_say_which_pin_is_used(user: str) -> None:
    text = f'{SESSION}<UserType value="{user}"/><Pin value="${{Pin}}"/>'
    for name, more in (("C_Login", ""), ("C_LoginUser", '<Username value="x"/>')):
        assert "UserType" in refused(document(OPEN, pair(name, text + more)))
