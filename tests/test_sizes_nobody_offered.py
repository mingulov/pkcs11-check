"""A refused key size is no broken promise if the token announces other sizes only."""

from __future__ import annotations

import ast
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import _plugin_report_attach as attach
from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.testcases import _well_formed as well_formed
from pkcs11_check.testcases import conftest as shared
from pkcs11_check.testcases import mechanism_vectors, test_mech_encrypt, test_mech_sign
from pkcs11_check.testcases import test_provisioning_capability as capability
from pkcs11_check.testcases import test_secret_key_templates as secret_keys
from pkcs11_check.testcases._import_negotiation import create_object_negotiated
from pkcs11_check.testcases._probes import _ffi_length_length_params
from pkcs11_check.testcases._provisioning import profile_for
from pkcs11_check.testcases._unjudged_refusal import refused_call_from, refused_call_line
from pkcs11_check.testcases._usable_sizes import AES, normal_size, reset_usable_sizes
from pkcs11_check.testcases.ckr import test_ckr_verify
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MechConfig, ParamRecipe
from pkcs11_check.testcases.wycheproof import (
    test_wycheproof_rsa,
    test_wycheproof_rsa_decrypt,
    test_wycheproof_rsa_oaep,
)
from tests._scripted_objects import through_the_call_layer

OK, RANGE = int(ck.CKR_OK), int(ck.CKR_KEY_SIZE_RANGE)
ARGUMENTS = int(ck.CKR_ARGUMENTS_BAD)
ECB, CBC, AES_GEN = int(ck.CKM_AES_ECB), int(ck.CKM_AES_CBC), int(ck.CKM_AES_KEY_GEN)
RSA_SIGN, RSA_PSS = int(ck.CKM_SHA256_RSA_PKCS), int(ck.CKM_RSA_PKCS_PSS)
RSA_GEN, EC_GEN = int(ck.CKM_RSA_PKCS_KEY_PAIR_GEN), int(ck.CKM_EC_KEY_PAIR_GEN)
SHA256, OAEP = int(ck.CKM_SHA256), int(ck.CKM_RSA_PKCS_OAEP)


class _Module:
    """Takes only keys that ``takes`` likes, and announces ``sizes`` for each mechanism."""

    def __init__(self, sizes: dict[int, tuple[int, int]], code: int = RANGE) -> None:
        self.sizes, self.code, self.info_code = sizes, code, OK
        self.refuses_objects = self.refuses_keygen = self.refuses_start = False
        self.handle, self.imports = 10, 0

    def _new(self, refuses: bool, *out: Any) -> int:
        if refuses:
            return self.code
        for each in out:
            self.handle += 1
            each._obj.value = self.handle
        return OK

    def C_CreateObject(self, _sh: int, _tmpl: Any, _count: int, out: Any) -> int:  # noqa: N802
        self.imports += 1
        return self._new(self.refuses_objects, out)

    def C_GenerateKey(self, _sh: int, _m: Any, _t: Any, _n: int, out: Any) -> int:  # noqa: N802
        return self._new(self.refuses_keygen, out)

    def C_GenerateKeyPair(self, *args: Any) -> int:  # noqa: N802
        return self._new(self.refuses_keygen, *args[-2:])

    def C_EncryptInit(self, *_args: Any) -> int:  # noqa: N802
        return self.code if self.refuses_start else OK

    C_SignInit = C_EncryptInit

    def C_DestroyObject(self, *_args: Any) -> int:  # noqa: N802
        return OK

    def C_FindObjectsInit(self, *_args: Any) -> int:  # noqa: N802
        return OK

    C_FindObjectsFinal = C_FindObjectsInit

    def C_FindObjects(self, _sh: int, _out: Any, _most: int, count: Any) -> int:  # noqa: N802
        count._obj.value = 0
        return OK

    def C_GetMechanismInfo(self, _slot: int, mechanism: int, out: Any) -> int:  # noqa: N802
        info = out._obj
        info.ulMinKeySize, info.ulMaxKeySize = self.sizes[int(mechanism)]
        return self.info_code


class _Session:
    def __init__(self, module: _Module) -> None:
        self.raw, self.sh, self.slot_id = through_the_call_layer(module), 1, 0
        self.listed = set(module.sizes)

    def advertised_mechanism_id(self, mechanism: int) -> int | None:
        return mechanism if mechanism in self.listed else None

    def has_mechanism(self, _name: str) -> bool:
        return True

    def has_mechanism_flag(self, _mechanism: int, _flag: int) -> bool:
        return True


def _run(test: Callable[[Any], None], rs: Any) -> tuple[str, str]:
    """Run ``test`` and what the plugin makes of its end: the outcome and its text."""
    ended: BaseException | None = None
    try:
        test(rs)
    except (AssertionError, pytest.fail.Exception) as exc:  # XFailed is a Failed
        ended = exc
    report = SimpleNamespace(when="call", outcome="passed", longrepr=None, user_properties=[])
    if isinstance(ended, pytest.xfail.Exception):
        report.outcome, report.wasxfail = "skipped", str(ended)
    elif ended is not None:
        report.outcome = "failed"
    call: Any = SimpleNamespace(excinfo=None if ended is None else SimpleNamespace(value=ended))
    item: Any = SimpleNamespace(funcargs={"p11_raw_session": rs})
    attach._judge_unjudged_refusal(item, report, call)
    attach._skip_size_never_offered(item, report, call)
    attach._apply_recorded_outcome(report, C.get_records())
    if hasattr(report, "wasxfail"):
        return "xfail", report.wasxfail
    longrepr: Any = report.longrepr
    return report.outcome, longrepr[2] if isinstance(longrepr, tuple) else str(longrepr)


def _generate_aes(rs: Any) -> None:
    recipes.gen_aes_key(rs.raw, rs.sh, 256)


def _generate_rsa(rs: Any) -> None:
    recipes.gen_rsa_keypair(rs.raw, rs.sh, 3072)


def _generate_ec(rs: Any) -> None:
    recipes.gen_ec_keypair(rs.raw, rs.sh, encode_named_curve_parameters("secp384r1"))


def _rsa_public(bits: int) -> dict[Any, Any]:
    return {
        ck.CKA_CLASS: int(ck.CKO_PUBLIC_KEY),
        ck.CKA_KEY_TYPE: int(ck.CKK_RSA),
        ck.CKA_MODULUS: b"\xc1" + bytes([0x35]) * (bits // 8 - 1),
        ck.CKA_PUBLIC_EXPONENT: b"\x01\x00\x01",
        ck.CKA_VERIFY: True,
    }


def _import_rsa(rs: Any) -> None:
    create_object_negotiated(rs, _rsa_public(3072), purpose="RSA public key")


def _use_aes(rs: Any) -> None:
    key = recipes.import_secret_key(rs.raw, rs.sh, ck.CKK_AES, bytes(range(1, 25)))
    packed = mech_simple(ck.CKM_AES_ECB)
    rv.expect_rv(rs.raw.C_EncryptInit(rs.sh, packed.byref(), key), ck.CKR_OK)


def _judged(request: Callable[[Any], None]) -> Callable[[Any], None]:
    def test(rs: Any) -> None:
        try:
            request(rs)
        except rv.CkrAssertionError as exc:
            shared.xfail_if_known_ckr(exc, (exc.rv,), "advertised but not operational")
            raise

    return test


_CASES: list[tuple[Callable[[Any], None], str, dict[int, tuple[int, int]], str]] = [
    (_generate_aes, "refuses_keygen", {AES_GEN: (16, 16)}, "AES_KEY_GEN"),
    (_generate_rsa, "refuses_keygen", {RSA_GEN: (2048, 2048)}, "RSA_PKCS_KEY_PAIR_GEN"),
    (_generate_ec, "refuses_keygen", {EC_GEN: (256, 256)}, "EC_KEY_PAIR_GEN"),
    (_import_rsa, "refuses_objects", {RSA_SIGN: (2048, 2048), SHA256: (0, 0)}, "SHA256_RSA_PKCS"),
    (_use_aes, "refuses_start", {ECB: (16, 16), CBC: (16, 32)}, "AES_ECB"),
]


def _each(cases: list[Any]) -> Any:
    return pytest.mark.parametrize(
        ("request_", "refuses", "sizes", "named"),
        [(*case,) for case in cases] + [(_judged(case[0]), *case[1:]) for case in cases],
        ids=[f"{case[0].__name__}{how}" for how in ("", "-judged") for case in cases],
    )


_ALL = _each(_CASES)
#: A refused curve is a skip also if its size is announced, see `test_refused_curves`.
_NO_CURVE = _each([case for case in _CASES if case[0] is not _generate_ec])


def _module(refuses: str, sizes: dict[int, tuple[int, int]], code: int = RANGE) -> _Module:
    module = _Module(sizes, code)
    setattr(module, refuses, True)
    return module


@_ALL
def test_a_size_outside_the_announced_ones_is_a_skip(
    request_: Any, refuses: str, sizes: dict[int, tuple[int, int]], named: str
) -> None:
    outcome, text = _run(request_, _Session(_module(refuses, sizes)))
    assert outcome == "skipped", text
    assert named in text and "announces" in text
    assert not C.get_records()


@_NO_CURVE
def test_an_announced_size_stays_an_expected_failure(
    request_: Any, refuses: str, sizes: dict[int, tuple[int, int]], named: str
) -> None:
    offered = {each: (16, 32) if low < 100 else (256, 4096) for each, (low, _) in sizes.items()}
    assert _run(request_, _Session(_module(refuses, offered)))[0] == "xfail"


@_NO_CURVE
@pytest.mark.parametrize("told", [(0, 0), (4096, 1)])
def test_sizes_without_a_meaning_excuse_nothing(
    request_: Any, refuses: str, sizes: dict[int, tuple[int, int]], named: str, told: Any
) -> None:
    assert _run(request_, _Session(_module(refuses, dict.fromkeys(sizes, told))))[0] == "xfail"


@_NO_CURVE
@pytest.mark.parametrize(
    ("code", "outcome"),
    [(ck.CKR_MECHANISM_INVALID, "xfail"), (ck.CKR_DEVICE_ERROR, "failed"), (0x1234, "failed")],
)
def test_unknown_sizes_excuse_nothing(
    request_: Any,
    refuses: str,
    sizes: dict[int, tuple[int, int]],
    named: str,
    code: int,
    outcome: str,
) -> None:
    """A fault of the module in the answer about the sizes is a finding of its own."""
    module = _module(refuses, sizes)
    module.info_code = int(code)
    assert _run(request_, _Session(module))[0] == outcome


@_ALL
def test_a_refusal_for_another_reason_stays(
    request_: Any, refuses: str, sizes: dict[int, tuple[int, int]], named: str
) -> None:
    module = _module(refuses, sizes, int(ck.CKR_KEY_TYPE_INCONSISTENT))
    assert _run(request_, _Session(module))[0] == "xfail"


@pytest.mark.parametrize(
    "code",
    [ck.CKR_ATTRIBUTE_VALUE_INVALID, ck.CKR_TEMPLATE_INCONSISTENT],
)
@pytest.mark.parametrize("case", _CASES[:4], ids=lambda case: case[0].__name__)
def test_a_new_key_may_be_refused_for_the_size_in_its_template(case: Any, code: int) -> None:
    request_, refuses, sizes, _named = case
    assert _run(request_, _Session(_module(refuses, sizes, int(code))))[0] == "skipped"


def test_a_size_that_the_token_took_before_was_offered() -> None:
    module = _Module({AES_GEN: (16, 16)})
    rs = _Session(module)
    _generate_aes(rs)
    module.refuses_keygen = True
    assert _run(_generate_aes, rs)[0] == "failed"
    C.clear()
    assert _run(_judged(_generate_aes), rs)[0] in ("failed", "xfail")


def test_an_import_is_measured_by_every_mechanism_for_such_a_key() -> None:
    rs = _Session(_module("refuses_objects", {RSA_SIGN: (2048, 2048), RSA_PSS: (2048, 4096)}))
    assert _run(_import_rsa, rs)[0] == "xfail"


def test_an_import_for_one_mechanism_is_measured_by_that_one() -> None:
    def test(rs: Any) -> None:
        try:
            _import_rsa(rs)
        except rv.CkrAssertionError:
            C.xfail_as("not_operational", label="import", mechanism="CKM_SHA256_RSA_PKCS")

    sizes = {RSA_SIGN: (2048, 2048), RSA_PSS: (2048, 4096)}
    assert _run(test, _Session(_module("refuses_objects", sizes)))[0] == "skipped"
    C.clear()
    sizes = {RSA_SIGN: (2048, 4096), RSA_PSS: (2048, 2048)}
    assert _run(test, _Session(_module("refuses_objects", sizes)))[0] == "xfail"


@pytest.mark.parametrize(("expected", "outcome"), [((), "skipped"), ((ARGUMENTS,), "xfail")])
def test_only_a_valid_request_is_measured_by_the_sizes(expected: Any, outcome: str) -> None:
    """A test that wants a refusal knows which code fits it, whatever the size is."""

    def test(rs: Any) -> None:
        try:
            _import_rsa(rs)
        except rv.CkrAssertionError as exc:
            shared.reject_or_classify(exc, expected, label="key import", kind="lifecycle")

    rs = _Session(_module("refuses_objects", {RSA_SIGN: (2048, 2048)}))
    assert _run(test, rs)[0] == outcome


@pytest.mark.parametrize(
    ("largest", "outcome", "says"),
    [(16, pytest.skip.Exception, "no key of 256 bits"), (32, pytest.xfail.Exception, "refused")],
)
def test_a_template_is_not_to_blame_for_a_size(largest: int, outcome: Any, says: str) -> None:
    rs = _Session(_module("refuses_objects", {ECB: (16, largest)}))
    with pytest.raises(outcome, match=says):
        secret_keys.test_create_without_value_len(rs, "aes")


def test_a_probe_takes_a_base_key_that_the_token_has(capsys: pytest.CaptureFixture[str]) -> None:
    """The probe is about the parameter. A token with AES-128 only can answer it too."""

    class _Small(_Module):
        derived = 0

        def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
            sizes = [each.ulValueLen for each in tmpl[:count] if each.type == ck.CKA_VALUE]
            return self._new(sizes != [16], out)

        def C_DeriveKey(self, *_args: Any) -> int:  # noqa: N802
            self.derived += 1
            return ARGUMENTS

    fake = _Small({AES_GEN: (16, 16)})
    fake.refuses_keygen = True
    context: Any = SimpleNamespace(sh=1, raw=through_the_call_layer(fake))
    extra = {"case_label": "null", "null_data": True, "data_len": 16}
    _ffi_length_length_params._run_aes_cbc_encrypt_data_malformed(context, extra)
    assert fake.derived == 1, capsys.readouterr().out


def _verify(rs: Any, vector: dict[str, Any]) -> None:
    test_wycheproof_rsa.test_rsa_wycheproof(rs, "tc1", vector)


def _decrypt(rs: Any, vector: dict[str, Any]) -> None:
    test_wycheproof_rsa_decrypt.test_rsa_pkcs1_decrypt(rs, None, "tc1", vector)


def _decrypt_oaep(rs: Any, vector: dict[str, Any]) -> None:
    test_wycheproof_rsa_oaep.test_rsa_oaep(rs, None, "tc1", vector)


@pytest.mark.parametrize("test", [_verify, _decrypt, _decrypt_oaep])
@pytest.mark.parametrize(("largest", "outcome"), [(2048, "skipped"), (4096, "xfail")])
def test_a_remembered_refusal_has_the_verdict_of_the_first(
    monkeypatch: pytest.MonkeyPatch, test: Any, largest: int, outcome: str
) -> None:
    """Many vectors share a key. The module is asked once, and its answer counts for all."""

    def provision(rs: Any, *_args: Any, **_kwargs: Any) -> None:
        _import_rsa(rs)

    for module in (test_wycheproof_rsa_decrypt, test_wycheproof_rsa_oaep):
        monkeypatch.setattr(module, "provision_rsa_private_key", provision)
    numbers = {"modulus": "c1" + "35" * 383, "publicExponent": "010001", "privateExponent": "03"}
    vector = {
        "msg": "",
        "sig": "00",
        "ct": "00",
        "result": "valid",
        "_mechanism": RSA_SIGN,
        "_sha": "SHA-256",
        "_mgfSha": "SHA-256",
        "_group": {"publicKey": numbers, "privateKey": numbers},
    }
    sizes = dict.fromkeys((RSA_SIGN, int(ck.CKM_RSA_PKCS), OAEP), (2048, largest))
    fake = _module("refuses_objects", sizes)
    rs = _Session(fake)

    ends, asked = [], []
    for _ in range(3):
        ends.append(_run(lambda session: test(session, vector), rs))
        asked.append(fake.imports)
        C.clear()

    assert [each for each, _text in ends] == [outcome] * 3, ends
    assert asked[0] == asked[2]


@pytest.mark.parametrize("told", [(128, 128), (16, 16)])
def test_sizes_in_bits_and_in_bytes_are_both_understood(told: tuple[int, int]) -> None:
    assert _run(_generate_aes, _Session(_module("refuses_keygen", {AES_GEN: told})))[0] == "skipped"
    C.clear()
    in_bits = _Session(_module("refuses_keygen", {AES_GEN: (128, 256)}))
    assert _run(_generate_aes, in_bits)[0] == "xfail"


def test_another_finding_of_the_test_stays() -> None:
    def test(rs: Any) -> None:
        C.record_as("wrong_result", kind="crypto", label="wrong ciphertext")
        _judged(_generate_aes)(rs)

    assert _run(test, _Session(_module("refuses_keygen", {AES_GEN: (16, 16)})))[0] == "failed"


def test_an_answer_that_another_check_expected_stays() -> None:
    """A test that asks for a size too small wants one certain code. That is its subject."""

    def test(rs: Any) -> None:
        try:
            _generate_aes(rs)
        except rv.CkrAssertionError as exc:
            C.xfail_as("honest_deviation", label="other code", actual=exc.rv)

    assert _run(test, _Session(_module("refuses_keygen", {AES_GEN: (16, 16)})))[0] == "xfail"


def test_a_probe_process_tells_the_size() -> None:
    rs = _Session(_module("refuses_keygen", {AES_GEN: (16, 16)}))
    with pytest.raises(rv.CkrAssertionError) as refused:
        _generate_aes(rs)
    line = refused_call_line(refused.value, True)
    rv.ever_accepted.clear()

    def test(_rs: Any) -> None:
        told = refused_call_from(line)
        assert told is not None
        raise told

    assert _run(test, rs)[0] == "skipped"


# --- Tests over several vectors go on with the next one -----------------------------------


def _entry(name: str, mechanism: int) -> MechEntry:
    return MechEntry(
        mech_id=mechanism,
        mech_name=name,
        flags=int(ck.CKF_SIGN),
        min_key_size=16,
        max_key_size=16,
        config=MechConfig(
            key_type=int(ck.CKK_AES), vector_file="v.json", param_recipe=ParamRecipe("none")
        ),
    )


def _vectors_with(
    monkeypatch: pytest.MonkeyPatch,
    module: Any,
    call: str,
    start: str,
    refused_at: str,
    right: bool,
) -> None:
    answer = b"\x22" * 16

    def refuse(function: str, mechanism: int | None, key: int) -> None:
        exc = rv.CkrAssertionError("refused", RANGE, function)
        exc.called, exc.mechanism, exc.wanted_ok = function, mechanism, True
        exc.key_size = rv.SizeAsked(function, mechanism, int(ck.CKK_AES), key * 8)
        raise exc

    def take(_rs: Any, _type: int, value: bytes, **_more: Any) -> int:
        if refused_at == "import" and len(value) != 16:
            refuse("C_CreateObject", None, len(value))
        return len(value)

    def use(_raw: Any, _sh: int, key: int, mechanism: int, *_args: Any, **_more: Any) -> bytes:
        if key != 16:
            refuse(start, int(mechanism), key)
        return answer if right else bytes(16)

    rows = [
        {
            "id": f"k{size * 8}",
            "key_hex": "01" * size,
            **dict.fromkeys(("plaintext_hex", "input_hex"), "11" * 16),
            **dict.fromkeys(("ciphertext_hex", "mac_hex"), answer.hex()),
        }
        for size in (24, 16, 32)
    ]
    monkeypatch.setattr(mechanism_vectors, "load_positive_vectors", lambda _file: rows)
    monkeypatch.setattr(module, "build_params_from_vector", lambda *_args: None)
    monkeypatch.setattr(module, "import_secret_key_negotiated", take)
    monkeypatch.setattr(module, call, use)
    monkeypatch.setattr(module, "destroy_quietly", lambda *_args: None)


_LOOPS = pytest.mark.parametrize("refused_at", ["import", "start"])


@_LOOPS
@pytest.mark.parametrize("right", [True, False])
@pytest.mark.parametrize("family", ["encrypt", "mac"])
def test_a_loop_checks_the_sizes_that_the_token_announces(
    monkeypatch: pytest.MonkeyPatch, family: str, right: bool, refused_at: str
) -> None:
    if family == "encrypt":
        _vectors_with(
            monkeypatch, test_mech_encrypt, "encrypt_single", "C_EncryptInit", refused_at, right
        )
        entry = _entry("AES_ECB", ECB)
    else:
        _vectors_with(monkeypatch, test_mech_sign, "sign_single", "C_SignInit", refused_at, right)
        entry = _entry("AES_CMAC", int(ck.CKM_AES_CMAC))

    def test(rs: Any) -> None:
        if family == "encrypt":
            test_mech_encrypt.TestMechEncryptKAT().test_kat_vector(rs, entry)
        else:
            test_mech_sign.TestMechSignKAT().test_kat_vector(rs, entry, None)

    rs = _Session(_Module({int(entry.mech_id): (16, 16)}))
    if not right:
        assert _run(test, rs)[0] == "failed"
        return
    with pytest.raises(pytest.skip.Exception, match="checked: k128") as skipped:
        test(rs)
    assert "not announced by the token: k192, k256" in str(skipped.value)
    assert not C.get_records()
    offered = _Session(_Module({int(entry.mech_id): (16, 32)}))
    assert _run(test, offered)[0] == "xfail"


@pytest.fixture(autouse=True)
def _forget_answers() -> None:
    reset_usable_sizes()
    well_formed.reset_well_formed_cache()


@pytest.mark.parametrize(("smallest", "text"), [(32, "of 128 bits"), (16, "is refused too")])
def test_a_refused_control_key_of_another_size_is_a_skip(smallest: int, text: str) -> None:
    """The ordinary key beside a refused bad one has a fixed value."""
    rs = _Session(_module("refuses_objects", {ECB: (smallest, 32)}))
    end = pytest.skip.Exception if smallest > 16 else pytest.xfail.Exception
    with pytest.raises(end, match=text):
        well_formed.require_import(rs, RANGE, well_formed.AES_KEY, "AES key")


@pytest.mark.parametrize(("smallest", "text"), [(3072, "of 2048 bits"), (1024, "is refused too")])
def test_a_refused_control_key_pair_of_another_size_is_one_too(smallest: int, text: str) -> None:
    rs = _Session(_module("refuses_keygen", {RSA_GEN: (smallest, 4096)}))
    end = pytest.skip.Exception if smallest > 2048 else pytest.xfail.Exception
    with pytest.raises(end, match=text):
        well_formed.require_rsa_pair(rs, int(ck.CKR_TEMPLATE_INCONSISTENT), 2048, {})


@pytest.mark.parametrize(("smallest", "text"), [(32, "of 128 bits"), (16, "was refused with")])
def test_the_fixed_key_of_a_mac(smallest: int, text: str) -> None:
    module = _module("refuses_objects", {int(ck.CKM_AES_CMAC): (smallest, 32), AES_GEN: (32, 32)})
    module.refuses_keygen = True
    mac = next(each for each in test_ckr_verify._MACS if each.name == "AES_CMAC")
    end = pytest.skip.Exception if smallest > 16 else pytest.xfail.Exception
    with pytest.raises(end, match=text):
        test_ckr_verify._import_mac_key(_Session(module), mac)


@pytest.mark.parametrize("smallest", [4096, 1024])
def test_a_token_without_the_usual_sizes_may_still_take_other_objects(smallest: int) -> None:
    sizes = {RSA_SIGN: (smallest, 4096), int(ck.CKM_ECDSA): (384 if smallest > 2048 else 256, 521)}
    rs = _Session(_module("refuses_objects", sizes))
    assert profile_for(rs).create_verdict("public") == "create_prohibited"
    end = pytest.skip.Exception if smallest > 2048 else pytest.xfail.Exception
    with pytest.raises(end, match="public"):
        capability.test_create_object_available(rs, "public")


def test_no_probe_wants_one_size_of_aes_keys() -> None:
    """The generator of the recipes asks for one size only, and a token may have others."""
    probes = Path(_ffi_length_length_params.__file__).parent
    fixed = [
        path.name
        for path in sorted(probes.glob("*.py"))
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("raw.recipes")
        if any(each.name == "gen_aes_key" for each in node.names)
    ]
    assert fixed == []


def test_a_module_that_does_not_tell_its_sizes_gets_the_usual_one() -> None:
    """C_GetMechanismInfo may be missing in its function list."""
    missing = SimpleNamespace(raw=SimpleNamespace(), slot_id=0)
    assert normal_size(missing, AES, 128) == 128


PRIME = b"\xc1" + bytes(range(255))
X942 = int(ck.CKM_X9_42_DH_DERIVE)
PRIVATE, PUBLIC = int(ck.CKO_PRIVATE_KEY), int(ck.CKO_PUBLIC_KEY)


@pytest.mark.parametrize(
    ("object_class", "key_type", "attrs", "bits"),
    [
        # The prime counts, and not the private exponent (v3.2, sections 6.2.11 and 6.4.14).
        (PRIVATE, ck.CKK_DSA, {ck.CKA_PRIME: PRIME, ck.CKA_VALUE: bytes(32)}, 2048),
        (PRIVATE, ck.CKK_DH, {ck.CKA_PRIME: PRIME, ck.CKA_VALUE: bytes(32)}, 2048),
        (PRIVATE, ck.CKK_X9_42_DH, {ck.CKA_PRIME: PRIME, ck.CKA_VALUE: bytes(32)}, 2048),
        (PUBLIC, ck.CKK_DH, {ck.CKA_PRIME: PRIME, ck.CKA_VALUE: bytes(255)}, 2048),
        # A zero byte in front does not make a modulus longer.
        (PUBLIC, ck.CKK_RSA, {ck.CKA_MODULUS: PRIME}, 2048),
        (PUBLIC, ck.CKK_RSA, {ck.CKA_MODULUS: b"\x00" + PRIME}, 2048),
        # The public key counts, also for a private key (sections 6.67.5, 6.68.5 and 6.69.5).
        (
            PRIVATE,
            ck.CKK_ML_DSA,
            {ck.CKA_PARAMETER_SET: ck.CKP_ML_DSA_65, ck.CKA_VALUE: bytes(4032)},
            1952 * 8,
        ),
        (
            PRIVATE,
            ck.CKK_ML_KEM,
            {ck.CKA_PARAMETER_SET: ck.CKP_ML_KEM_512, ck.CKA_VALUE: bytes(1632)},
            800 * 8,
        ),
        (
            PRIVATE,
            ck.CKK_SLH_DSA,
            {ck.CKA_PARAMETER_SET: ck.CKP_SLH_DSA_SHA2_256S, ck.CKA_VALUE: bytes(128)},
            64 * 8,
        ),
        (PRIVATE, ck.CKK_ML_DSA, {ck.CKA_SEED: bytes(32), ck.CKA_VALUE: bytes(4032)}, None),
        (PRIVATE, ck.CKK_ML_DSA, {ck.CKA_PARAMETER_SET: 99, ck.CKA_VALUE: bytes(4032)}, None),
        (PUBLIC, ck.CKK_ML_DSA, {ck.CKA_VALUE: bytes(1952)}, 1952 * 8),
        (int(ck.CKO_SECRET_KEY), ck.CKK_AES, {ck.CKA_VALUE: bytes(24)}, 192),
    ],
)
def test_a_key_has_the_size_that_the_token_announces(
    object_class: int, key_type: int, attrs: dict[Any, Any], bits: int | None
) -> None:
    template = {ck.CKA_CLASS: object_class, ck.CKA_KEY_TYPE: key_type, **attrs}
    asked = recipes.size_asked("C_CreateObject", None, template)
    assert (asked and asked.bits) == bits


@pytest.mark.parametrize(("largest", "outcome"), [(2048, "xfail"), (1024, "skipped")])
def test_a_refused_exponent_is_not_a_small_key(largest: int, outcome: str) -> None:
    """A private key for Diffie-Hellman has a value of 32 bytes and a prime of 2048 bits."""
    module = _module(
        "refuses_objects", {X942: (1024, largest)}, int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
    )
    template = {
        ck.CKA_CLASS: PRIVATE,
        ck.CKA_KEY_TYPE: ck.CKK_X9_42_DH,
        ck.CKA_PRIME: PRIME,
        ck.CKA_VALUE: bytes(32),
    }

    def test(rs: Any) -> None:
        recipes.create_object(rs.raw, rs.sh, template)

    assert _run(_judged(test), _Session(module))[0] == outcome


def test_an_error_of_the_module_is_no_size(monkeypatch: pytest.MonkeyPatch) -> None:
    """The first key is refused with a code for the size, and the second one breaks the token."""
    rs = _Session(_module("refuses_objects", {ECB: (16, 16)}, int(ck.CKR_ATTRIBUTE_VALUE_INVALID)))
    monkeypatch.setattr(secret_keys, "_answer", lambda *_args: int(ck.CKR_DEVICE_ERROR))
    with pytest.raises(pytest.xfail.Exception, match="CKR_DEVICE_ERROR"):
        secret_keys.test_create_without_value_len(rs, "aes")


def _import_key(key_type: Any, **more: Any) -> Callable[[Any], None]:
    """An import of a valid key of ``key_type``, through the negotiation."""
    attrs = {ck.CKA_CLASS: int(ck.CKO_PUBLIC_KEY), ck.CKA_KEY_TYPE: int(key_type)}
    attrs.update({getattr(ck, name): value for name, value in more.items()})

    def request(rs: Any) -> None:
        create_object_negotiated(rs, attrs, purpose="known key")

    request.__name__ = f"import_{key_type!r}"
    return request


def _import_aes(rs: Any) -> None:
    recipes.import_secret_key(rs.raw, rs.sh, ck.CKK_AES, bytes(range(16)))


_PRIME = b"\xc3" * 256
_X25519 = encode_named_curve_parameters("x25519")
_TYPES: list[tuple[str, Callable[[Any], None], int, int]] = [
    # What is imported, a mechanism for such keys, and a similar one that is for others.
    ("CKK_AES", _import_aes, CBC, SHA256),
    ("CKK_DSA", _import_key(ck.CKK_DSA, CKA_PRIME=_PRIME), int(ck.CKM_DSA_SHA1), EC_GEN),
    ("CKK_DH", _import_key(ck.CKK_DH, CKA_PRIME=_PRIME), int(ck.CKM_DH_PKCS_DERIVE), EC_GEN),
    (
        "CKK_EC_MONTGOMERY",
        _import_key(ck.CKK_EC_MONTGOMERY, CKA_EC_PARAMS=_X25519),
        int(ck.CKM_EC_MONTGOMERY_KEY_PAIR_GEN),
        int(ck.CKM_ECDH1_DERIVE),
    ),
]
_KEY_TYPES = pytest.mark.parametrize(
    ("name", "request_", "its_own", "similar"),
    [(*each,) for each in _TYPES] + [(each[0], _judged(each[1]), *each[2:]) for each in _TYPES],
    ids=[f"{each[0]}{how}" for how in ("", "-judged") for each in _TYPES],
)
_WIDE = (1, 100_000)
REFUSALS = [
    int(ck.CKR_ATTRIBUTE_VALUE_INVALID),
    int(ck.CKR_TEMPLATE_INCONSISTENT),
    int(ck.CKR_TEMPLATE_INCOMPLETE),
    int(ck.CKR_KEY_TYPE_INCONSISTENT),
    ARGUMENTS,
]


@_KEY_TYPES
@pytest.mark.parametrize("code", REFUSALS)
def test_a_type_of_key_that_no_mechanism_uses_is_a_skip(
    name: str, request_: Any, its_own: int, similar: int, code: int
) -> None:
    """The token lists nothing that such a key is for, so it does not have to take one."""
    outcome, text = _run(request_, _Session(_module("refuses_objects", {similar: _WIDE}, code)))
    assert outcome == "skipped", text
    assert text.endswith(f"the token lists no mechanism for {name}")
    assert not C.get_records()


@_KEY_TYPES
@pytest.mark.parametrize("code", REFUSALS)
def test_a_type_of_key_with_a_mechanism_stays_an_expected_failure(
    name: str, request_: Any, its_own: int, similar: int, code: int
) -> None:
    sizes = {similar: _WIDE, its_own: _WIDE}
    assert _run(request_, _Session(_module("refuses_objects", sizes, code)))[0] == "xfail"


@_KEY_TYPES
@pytest.mark.parametrize("code", [ck.CKR_GENERAL_ERROR, ck.CKR_DEVICE_ERROR])
def test_a_fault_is_not_excused_by_the_type_of_key(
    name: str, request_: Any, its_own: int, similar: int, code: Any
) -> None:
    module = _module("refuses_objects", {similar: _WIDE}, int(code))
    assert _run(request_, _Session(module))[0] != "skipped"


@_KEY_TYPES
def test_an_accepted_key_of_an_unlisted_type_is_still_tested(
    name: str, request_: Any, its_own: int, similar: int
) -> None:
    module = _Module({similar: _WIDE})
    assert _run(request_, _Session(module))[0] == "passed"
    assert module.imports == 1


def test_a_missing_function_is_named_and_not_the_type_of_key() -> None:
    code = int(ck.CKR_FUNCTION_NOT_SUPPORTED)
    text = _run(_import_aes, _Session(_module("refuses_objects", {SHA256: _WIDE}, code)))[1]
    assert "CKK_AES" not in text


def test_the_mechanism_with_the_number_0_counts() -> None:
    module = _module("refuses_objects", {RSA_GEN: _WIDE}, int(ck.CKR_TEMPLATE_INCONSISTENT))
    assert _run(_import_rsa, _Session(module))[0] == "xfail"


def test_a_key_that_wraps_with_aes_counts_as_a_use_of_aes() -> None:
    """Such a token has AES, although this mechanism is for RSA keys."""
    sizes = {int(ck.CKM_RSA_AES_KEY_WRAP): _WIDE}
    module = _module("refuses_objects", sizes, int(ck.CKR_TEMPLATE_INCONSISTENT))
    assert _run(_import_aes, _Session(module))[0] == "xfail"


@pytest.mark.parametrize("key_type", [ck.CKK_GENERIC_SECRET, ck.CKK_DES2])
def test_a_type_of_key_for_mechanisms_of_other_types_excuses_nothing(key_type: Any) -> None:
    def request(rs: Any) -> None:
        recipes.import_secret_key(rs.raw, rs.sh, key_type, bytes(range(16)))

    module = _module("refuses_objects", {SHA256: _WIDE}, int(ck.CKR_TEMPLATE_INCONSISTENT))
    assert _run(request, _Session(module))[0] == "xfail"


def _use_hmac(size: int) -> Callable[[Any], None]:
    def use(rs: Any) -> None:
        key = recipes.import_secret_key(
            rs.raw,
            rs.sh,
            ck.CKK_GENERIC_SECRET,
            bytes(size),
            attrs={ck.CKA_SIGN: True},
        )
        recipes.sign_single(rs.raw, rs.sh, key, ck.CKM_SHA256_HMAC, b"data")

    return use


@pytest.mark.parametrize(
    ("size", "code", "expected"),
    [
        (16, RANGE, "skipped"),
        (32, RANGE, "xfail"),
        (513, RANGE, "skipped"),
        (16, int(ck.CKR_GENERAL_ERROR), "failed"),
    ],
)
def test_the_range_of_an_hmac_counts_bytes(size: int, code: int, expected: str) -> None:
    """16 bytes are 128 bits. That is between 20 and 512 only if an HMAC counts bits."""
    module = _module("refuses_start", {int(ck.CKM_SHA256_HMAC): (20, 512)}, code)
    outcome, text = _run(_use_hmac(size), _Session(module))
    assert outcome == expected, text
    if expected == "skipped":
        assert "CKM_SHA256_HMAC: 20 to 512 bytes" in text
