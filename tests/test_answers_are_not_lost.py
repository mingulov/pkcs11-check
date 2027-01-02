"""A test that makes several requests judges each answer, whatever ends the next request.

Each module here gives an answer that is a failure or a deviation. Another request then ends the
test in a milder way, before or after it. The worst one has to be the result of the test.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import (
    conftest,
    test_conflicting_attributes,
    test_ec_curves,
    test_ike,
    test_keymgmt,
    test_lost_connection,
    test_mech_key_sizes,
    test_message_encrypt_aead,
    test_oaep_parameter_fidelity,
    test_object_handles,
    test_operation_termination,
    test_otp_counter,
    test_output_fields_written,
    test_pqc_sign,
    test_private_object_access,
    test_provisioned_sign_coherence,
    test_refused_requests,
    test_remaining_gaps,
    test_signature_families,
    test_subprocess_safety,
    test_token_objects,
    test_trust_objects,
    test_two_slots,
)
from pkcs11_check.testcases._copy_mutability import GuessUseOutcome
from pkcs11_check.testcases._two_tokens import RefusedError
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases._well_formed import reset_well_formed_cache
from pkcs11_check.testcases.ckr import test_ckr_verify
from pkcs11_check.testcases.security import (
    test_nonce_quality,
    test_padding_oracle,
    test_parameter_validation,
    test_template_count_edges,
)
from tests._replaced_read import replace_read

_OK, _UNDEFINED = int(ck.CKR_OK), 0x1FF
#: An error of the module, which does not name a reason: a deviation.
_POOR = int(ck.CKR_DEVICE_ERROR)
_SIZE = int(ck.CKR_KEY_SIZE_RANGE)
_NO_KEY = "no such key here"


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    for reset in (classification.clear, reset_well_formed_cache):
        reset()
    yield
    for reset in (classification.clear, reset_well_formed_cache):
        reset()


def _result(run: Callable[[], object]) -> str:
    """The result of a test as the report gives it: a recorded failure or deviation counts."""
    end = "pass"
    try:
        run()
    except pytest.skip.Exception:
        end = "skip"
    except pytest.xfail.Exception:
        end = "xfail"
    except CkrAssertionError as exc:
        end = "xfail" if is_clean_refusal(exc) else "fail"
    except (pytest.fail.Exception, AssertionError):
        end = "fail"
    recorded = {record.outcome for record in classification.get_records()}
    return next((each for each in ("fail", "xfail") if each in recorded | {end}), end)


def _raiser(exc: BaseException) -> Callable[..., Any]:
    def call(*_args: Any, **_kwargs: Any) -> Any:
        raise exc

    return call


def _in_turn(*answers: Any) -> Callable[..., Any]:
    """Each call gives the next answer, and the last one again and again."""
    left = list(answers)

    def call(*_args: Any, **_kwargs: Any) -> Any:
        answer = left.pop(0) if len(left) > 1 else left[0]
        if isinstance(answer, BaseException):
            raise answer
        return answer

    return call


def _set(monkeypatch: pytest.MonkeyPatch, module: ModuleType, **functions: Any) -> None:
    for name, function in functions.items():
        monkeypatch.setattr(module, name, function)


def _method(module: ModuleType, name: str) -> Callable[..., Any]:
    """A test that is a method, by its name alone."""
    owner = next(each for each in vars(module).values() if hasattr(each, name))
    return getattr(owner(), name)  # type: ignore[no-any-return]


def _skip() -> BaseException:
    return pytest.skip.Exception(_NO_KEY)


def _refusal(rv: int, operation: str) -> CkrAssertionError:
    exc = CkrAssertionError(f"{operation} refused", rv, operation)
    exc.wanted_ok = True
    return exc


def _session(**functions: Any) -> Any:
    return SimpleNamespace(
        raw=SimpleNamespace(**functions),
        sh=1,
        slot_id=0,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda *_: True,
    )


def test_a_cut_signature_that_was_taken(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(
        monkeypatch,
        test_ckr_verify,
        gen_ec_keypair_or_xfail=lambda *_a, **_k: (1, 2),
        _genuine_signature=lambda *_a, **_k: bytes(range(64)),
        skip_unless_mechanism_flag=lambda *_a, **_k: None,
        destroy_quietly=lambda *_a: None,
        judge_valid_start=_in_turn(None, _skip()),
    )
    rs = _session(C_VerifyInit=lambda *_: _OK, C_Verify=lambda *_: _OK)
    test = test_ckr_verify.TestVerifyErrors().test_ecdsa_signature_wrong_length
    assert _result(lambda: test(rs, False)) == "fail"


def test_a_start_that_is_refused_after_another_tag(monkeypatch: pytest.MonkeyPatch) -> None:
    """The answer to one wrong tag is a deviation. The same start worked before: a failure."""
    _set(
        monkeypatch,
        test_ckr_verify,
        _import_mac_key=lambda *_a: (1, b"key"),
        _verify_mac=_in_turn(("C_Verify", _OK), ("C_Verify", _POOR), ("C_VerifyInit", _POOR)),
        skip_unless_mechanism_flag=lambda *_a, **_k: None,
        destroy_quietly=lambda *_a: None,
    )
    test = test_ckr_verify.TestVerifyErrors().test_mac_with_another_length
    mac: Any = SimpleNamespace(name="X", mechanism=1, tag=lambda *_a: bytes(range(1, 17)))
    assert _result(lambda: test(_session(), False, mac, multipart=False)) == "fail"


@pytest.mark.parametrize("codes", [(_POOR, 0xDEAD), (0xDEAD, _POOR)])
def test_an_undefined_code_for_the_second_wrong_target(
    monkeypatch: pytest.MonkeyPatch, codes: tuple[int, int]
) -> None:
    _set(
        monkeypatch,
        test_remaining_gaps,
        gen_aes_key_or_xfail=lambda *_a, **_k: 5,
        wrap_key_rv=_in_turn(*codes),
        destroy_quietly=lambda *_a: None,
    )
    replace_read(monkeypatch, test_remaining_gaps, lambda *_a, **_k: {})
    accepts = lambda *_args: _OK  # noqa: E731
    rs = _session(C_GenerateKey=accepts, C_CreateObject=accepts, C_WrapKey=accepts)
    name = "test_wrap_template_enforces_target_attributes"
    assert _result(lambda: _method(test_remaining_gaps, name)(rs)) == "fail"


@pytest.mark.parametrize("end", [_skip(), _refusal(_SIZE, "C_GenerateKey")])
def test_an_object_that_contradicts_itself(
    monkeypatch: pytest.MonkeyPatch, end: BaseException
) -> None:
    class Conflict(test_conflicting_attributes._Conflict):
        maker = property(  # type: ignore[assignment]
            lambda _self: SimpleNamespace(function="C_GenerateKey", make=make)
        )

        def _class(self, *_args: Any) -> str:
            return "a search finds it with another class"

        def _destroy(self, made: list[int]) -> None:
            pass

    make = _in_turn((_OK, [5]), end)
    conflict: Any = object.__new__(Conflict)
    conflict.rs, conflict.pin = _session(), None
    conflict.function = conflict.label = "C_GenerateKey"
    conflict.attribute, conflict.values = int(ck.CKA_CLASS), (4, 3)
    assert _result(conflict.judge) == "fail"


@pytest.mark.parametrize(
    ("codes", "label", "result"),
    [((_POOR, _UNDEFINED), "", "fail"), ((_POOR, _POOR), None, "xfail")],
    ids=["a worse code after it", "no search"],
)
def test_a_bad_request_that_is_refused_badly(
    monkeypatch: pytest.MonkeyPatch, codes: tuple[int, ...], label: str | None, result: str
) -> None:
    _set(
        monkeypatch,
        test_refused_requests,
        _send=_in_turn(*codes),
        made_with_label=lambda *_: label,
    )
    requests: Any = {"one": lambda _label: 0, "two": lambda _label: 0}
    run = test_refused_requests._must_leave_nothing
    assert _result(lambda: run(_session(), "C_CreateObject", requests)) == result


def test_a_corrupted_ciphertext_that_gives_the_plaintext(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(
        monkeypatch,
        test_padding_oracle,
        require_operational_aes_keygen=lambda _rs: None,
        gen_aes_key_or_xfail=_in_turn(1, _skip()),
        input_random_bytes=lambda *_a, **_k: (bytes(16), False),
        encrypt_single=lambda *_a, **_k: bytes(48),
        destroy_quietly=lambda *_a: None,
        _decrypt_result_or_error=lambda *_a, **_k: (b"vaudenay POODLE all 16 positions", None),
    )
    test = test_padding_oracle.TestAESPaddingOracle().test_cbc_pad_all_last_block_positions
    assert _result(lambda: test(_session())) == "fail"


@pytest.mark.parametrize("created", [False, True])
@pytest.mark.parametrize("ends", ["second guess", "repeated guess", "third value"])
def test_a_guess_that_changed_a_sealed_key_or_made_an_object(
    monkeypatch: pytest.MonkeyPatch, created: bool, ends: str
) -> None:
    """One guess proves it. The same copy is refused or cannot be looked at later."""
    refused = CkrAssertionError("refused", int(ck.CKR_ATTRIBUTE_READ_ONLY), "C_CopyObject")
    first = refused if created else 50
    copies = {
        "second guess": (first, _skip()),
        "repeated guess": (first, 51 if created else refused, _skip()),
        "third value": (first, first, _skip()),
    }[ends]
    before = {9}
    looks = ((before, None), (before | {77}, None)) if created else ((before, None),)
    _set(
        monkeypatch,
        test_keymgmt,
        block_cipher_or_skip=lambda _rs: None,
        _import_copy_mutability_source=lambda *_a, **_k: 100,
        _sealed_value_unreadable_or_skip=lambda *_a, **_k: None,
        _encrypt_baseline_or_xfail=lambda *_a, **_k: b"baseline",
        _copy_unchanged_control_or_skip=lambda *_a, **_k: None,
        copy_object=_in_turn(*copies),
        _inventory_object_set=_in_turn(*(looks * 9)),
        read_source_expectations=lambda *_a, **_k: {"token": False},
        _adopt_copy_or_skip=lambda *_a, **_k: None,
        _delta_created_handles=lambda *_a, **_k: {77},
        _copy_preserves_aes_material=lambda *_a: GuessUseOutcome(
            False, None, "C_Encrypt", "CKM_AES_ECB"
        ),
        destroy_quietly=lambda *_a: None,
    )
    name = "test_copy_sealed_value_guess_confirm_identical"
    test = _method(test_keymgmt, name)
    assert _result(lambda: test(_session())) == "fail"


@pytest.mark.parametrize(
    ("codes", "result"),
    [((_POOR, _UNDEFINED), "fail"), ((_POOR, "no start"), "xfail")],
    ids=["a worse code after it", "no further start"],
)
@pytest.mark.parametrize("function", ["C_Verify", "C_VerifyFinal", "C_Digest"])
def test_the_code_of_an_operation_that_ended(
    function: str, codes: tuple[Any, ...], result: str
) -> None:
    gone = codes[1] == "no start"
    absent = int(ck.CKR_FUNCTION_NOT_SUPPORTED)
    answer = _in_turn(codes[0], codes[0], codes[0] if gone else codes[1])
    # The start of the first request, the look whether it ended, and the start of the next one.
    start = _in_turn(_OK, _OK, absent if gone else _OK)
    names = (function, "C_VerifyUpdate", "C_SessionCancel")
    rs = _session(
        C_VerifyInit=start,
        C_DigestInit=start,
        **{name: answer if name == function else lambda *_: _OK for name in names},
    )
    tests, mechanism = test_operation_termination, int(ck.CKM_SHA256_RSA_PKCS)
    good, wrong = bytes(range(64)), bytes(64)
    runs = {
        "C_Verify": lambda: tests._assert_verify_terminates(
            rs, 1, mechanism, b"data", good, wrong, "RSA"
        ),
        "C_VerifyFinal": lambda: tests._assert_verify_final_terminates(
            rs, 1, mechanism, [b"data"], good, wrong, "RSA"
        ),
        "C_Digest": lambda: tests._assert_digest_terminates(rs, int(ck.CKM_SHA256), "SHA256"),
    }
    _result(runs[function])
    told = [r for r in classification.get_records() if r.operation == function]
    assert told and told[0].actual_ckr == "CKR_DEVICE_ERROR"
    assert ("fail" in {r.outcome for r in told}) == (result == "fail")


def test_a_key_of_the_token_that_signs_wrongly(monkeypatch: pytest.MonkeyPatch) -> None:
    """The key before it ends in an error that is no verdict yet."""
    attrs = {int(ck.CKA_SIGN): True, int(ck.CKA_KEY_TYPE): int(ck.CKK_RSA)}
    tests, wrong = test_provisioned_sign_coherence, pytest.fail.Exception("a wrong signature")
    _set(
        monkeypatch,
        tests,
        find_objects=lambda *_a: [101, 102],
        read_attributes=lambda *_a: attrs,
        attr_or_record=lambda given, attribute, **_k: given[int(attribute)],
        _match_public=lambda *_a: 201,
        sign_single=_in_turn(_refusal(_SIZE, "C_SignInit"), b"wrong"),
        read_rsa_public_key_or_xfail=lambda *_a, **_k: None,
        verify_roundtrip=_raiser(wrong),
    )
    run = tests.test_provisioned_signing_keys_are_coherent
    assert _result(lambda: run(_session())) == "fail"


def test_a_refused_curve_with_an_undefined_code(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(
        monkeypatch,
        test_ec_curves,
        _make_a_pair=lambda _rs, curve: _refuse(curve, _POOR, "C_GenerateKeyPair"),
        _import_a_private_key=lambda _rs, curve: _refuse(curve, _UNDEFINED, "C_CreateObject"),
        _import_a_public_key=lambda _rs, _curve: [],
        outside=lambda *_a: None,
        destroy_quietly=lambda *_a: None,
    )
    run = test_ec_curves.test_code_for_a_refused_curve
    assert _result(lambda: run(_session(), "brainpoolp256r1")) == "fail"


def _refuse(curve: str, rv: int, function: str) -> list[int]:
    if curve != "secp256r1":
        raise _refusal(rv, function)
    return []


def test_a_scheme_without_a_key_does_not_hide_the_deviation_of_another() -> None:
    deviation = pytest.xfail.Exception("the key pair generation does not work")
    signer: Any = SimpleNamespace(
        rs=_session(), unsupported=set(), key=_in_turn(_skip(), deviation)
    )
    schemes: Any = [SimpleNamespace(name="A"), SimpleNamespace(name="B")]
    run = test_signature_families._start
    assert _result(lambda: run(signer, "C_MessageSignInit", schemes)) == "xfail"


def test_the_worst_read_of_a_derived_key(monkeypatch: pytest.MonkeyPatch) -> None:
    clean = _refusal(_SIZE, "C_DeriveKey")
    worse = CkrAssertionError("gone", int(ck.CKR_OBJECT_HANDLE_INVALID), "C_GetAttributeValue")
    _set(
        monkeypatch,
        test_ike,
        _get_value=_in_turn(clean, worse),
        _assert_values_differ=lambda *_a, **_k: None,
        destroy_quietly=lambda *_a: None,
    )
    labels = {"first_label": "1", "second_label": "2", "relation_label": "both"}
    with pytest.raises(CkrAssertionError) as caught:
        test_ike._run_pair_oracle(
            _session(),
            lambda: 1,
            lambda: 2,
            mechanism="CKM_IKE_PRF_DERIVE",
            must_differ=True,
            **labels,
        )
    assert caught.value is worse


@pytest.mark.parametrize("run", ["_offered_sizes_work", "_other_sizes_are_refused"])
def test_a_size_of_key_that_is_refused(monkeypatch: pytest.MonkeyPatch, run: str) -> None:
    sizes = SimpleNamespace(usual=256, offered=(128, 192, 256), outside=(64, 72), impossible=())
    case = SimpleNamespace(name="CKM_X", function="C_EncryptInit", entry=None)

    class Case:
        def __init__(self, *_args: Any) -> None:
            pass

        def __enter__(self) -> Any:
            return case

        def __exit__(self, *_args: Any) -> None:
            pass

    _set(
        monkeypatch,
        test_mech_key_sizes,
        _sizes=lambda _entry: sizes,
        Case=Case,
        _usual_key_works=lambda *_a: None,
        _words=lambda _case, bits: f"{bits} bits",
        _try=lambda *_a: ("C_EncryptInit", _POOR),
    )
    entry = SimpleNamespace(mech_name="X", min_key_size=16, max_key_size=32)
    keys: Any = SimpleNamespace(of=_in_turn(1, _skip()))
    test = getattr(test_mech_key_sizes, run)
    assert _result(lambda: test(_session(), entry, keys, "C_EncryptInit")) == "xfail"


def test_no_size_is_tried_if_the_usual_key_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    sizes = SimpleNamespace(usual=256, offered=(256,), outside=(64, 72), impossible=())
    tried = []

    @contextmanager
    def case(*_args: Any) -> Iterator[Any]:
        yield SimpleNamespace(name="CKM_X", function="C_EncryptInit", entry=None)

    def usual(*_args: Any) -> None:
        tried.append("usual")
        pytest.xfail("it does not work")

    _set(
        monkeypatch,
        test_mech_key_sizes,
        _sizes=lambda _entry: sizes,
        Case=case,
        _usual_key_works=usual,
        _try=lambda *_a: tried.append("another"),
    )
    entry: Any = SimpleNamespace(mech_name="X", min_key_size=16, max_key_size=32)
    keys: Any = SimpleNamespace(of=lambda *_a: 1)
    run = test_mech_key_sizes._other_sizes_are_refused
    assert _result(lambda: run(_session(), entry, keys, "C_EncryptInit")) == "xfail"
    assert tried == ["usual"]


def test_a_trust_object_that_is_refused_with_an_undefined_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Made:
        def __init__(self, *_args: Any) -> None:
            pass

        def __enter__(self) -> int:
            return 1

        def __exit__(self, *_args: Any) -> None:
            pass

    refusals = [_refusal(rv, "C_CreateObject") for rv in (_POOR, _UNDEFINED)]
    _set(monkeypatch, test_trust_objects, _trust_object=Made, create_object=_in_turn(*refusals))
    name = "test_distrust_needs_no_hash"
    test = _method(test_trust_objects, name)
    assert _result(lambda: test(_session())) == "fail"


_NONCES = {
    "reuse": test_nonce_quality.TestECDSANonceReuse().test_nonce_reuse_p256,
    "messages": test_nonce_quality.TestECDSANonceReuse().test_different_messages_different_r,
    "determinism": test_nonce_quality.TestECDSADeterminism().test_deterministic_check,
    "distribution": test_nonce_quality.TestECDSAPublicRDistribution().test_public_r_distribution,
}


@pytest.mark.parametrize("name", _NONCES)
def test_a_wrong_signature_before_one_that_is_refused(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    _set(
        monkeypatch,
        test_nonce_quality,
        nist_curve=lambda _of: SimpleNamespace(size=32, order=1 << 256, host=None),
        gen_nist_keypair_or_xfail=lambda *_a, **_k: (1, 2),
        destroy_quietly=lambda *_a: None,
        sign_single=_in_turn(bytes(range(1, 65)), _skip()),
        read_ec_public_key_or_xfail=lambda *_a, **_k: None,
        ecdsa_local_prehashed=lambda *_a: False,
    )
    assert _result(lambda: _NONCES[name](_session())) == "fail"


def test_a_wrong_ml_dsa_signature_before_one_that_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(
        monkeypatch,
        test_pqc_sign,
        _skip_if_no=lambda *_a: None,
        _generate_ml_dsa_keypair=lambda _rs: (1, 2),
        _sign_or_xfail=_in_turn(b"wrong", _skip()),
        verify_single=lambda *_a: False,
        destroy_quietly=lambda *_a: None,
    )
    name = "test_two_signatures_differ"
    test = _method(test_pqc_sign, name)
    assert _result(lambda: test(_session())) == "fail"


def test_a_closed_private_object_with_an_undefined_code(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(
        monkeypatch,
        test_private_object_access,
        find_objects_if_offered=lambda *_a: [],
        _read=lambda *_a: (_POOR, b""),
        _use=lambda *_a: (_UNDEFINED, b""),
    )
    cipher: Any = None
    attempt = (_session(), 1, "secret_key", "label", None, 5, b"output", cipher)
    assert _result(lambda: test_private_object_access._attempts(*attempt)) == "fail"


def test_an_undefined_code_after_a_lost_connection() -> None:
    """CKR_HOST_MEMORY says nothing about the connection, so it is a deviation."""
    lines = [
        f"AFTER:C_Digest:{int(ck.CKR_HOST_MEMORY):x}:1",
        f"AFTER:C_Sign:{_UNDEFINED:x}:1",
        "DONE",
    ]
    result: Any = SimpleNamespace(
        stdout="\n".join(lines), stderr="", returncode=0, observation=None
    )
    assert _result(lambda: test_lost_connection._judge(result)) == "fail"


def test_an_undefined_code_for_an_old_handle() -> None:
    used = test_object_handles._OldHandles(_session(), None, [], [], "C_DestroyObject")
    used.refusals = [("C_Sign", _POOR), ("C_Digest", _UNDEFINED)]
    assert _result(used.judge) == "fail"


def test_an_undefined_code_for_an_attribute_in_another_process() -> None:
    here = {int(ck.CKA_LABEL): "6c", int(ck.CKA_ID): "01"}
    refused = int(ck.CKR_FUNCTION_FAILED)
    there = {str(int(ck.CKA_LABEL)): [refused, ""], str(int(ck.CKA_ID)): [_UNDEFINED, ""]}
    compare = next(
        each._compare for each in vars(test_token_objects).values() if hasattr(each, "_compare")
    )
    assert _result(lambda: compare("key", here, there)) == "fail"


def test_an_undefined_code_at_the_end_of_a_search() -> None:
    rs = _session(
        C_FindObjectsInit=lambda *_: _OK,
        C_FindObjects=lambda *_: _POOR,
        C_FindObjectsFinal=lambda *_: _UNDEFINED,
    )
    assert _result(lambda: test_template_count_edges._found_object(rs)) == "fail"


def test_an_undefined_code_of_a_later_step() -> None:
    steps = f"STEP:C_Initialize:{int(ck.CKR_FUNCTION_FAILED):x}\nSTEP:C_Finalize:{_UNDEFINED:x}"
    assert _result(lambda: test_subprocess_safety._judge_steps(steps)) == "fail"


def test_a_refusal_in_a_thread_that_no_limit_explains() -> None:
    refused = [("A", "C_Digest", int(ck.CKR_DEVICE_MEMORY)), ("B", "C_Digest", _POOR)]
    result = {"setup": [], "crashed": [], "internal": [], "wrong": 0, "refused": refused}
    run = test_two_slots._judge_threads
    assert _result(lambda: run(result, "digest", "two threads")) == "fail"


@pytest.mark.parametrize("name", ["AES_GCM", "AES_CCM"])
def test_weak_parameters_that_were_taken(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """The next right request is refused, which alone would only be a skip."""
    tests = next(
        each
        for each in vars(test_parameter_validation).values()
        if hasattr(each, "test_refused_and_the_next_one_works")
    )
    _set(
        monkeypatch,
        test_parameter_validation,
        gen_aes_key_or_xfail=lambda *_a, **_k: 1,
        destroy_quietly=lambda *_a: None,
    )
    answers = _in_turn((_OK, b"sealed"), (_OK, b"weak"), _skip())
    monkeypatch.setattr(tests, "_run", staticmethod(answers))
    lengths = {"tag bits": 8}
    run = tests().test_refused_and_the_next_one_works
    assert _result(lambda: run(_session(), name, lengths)) == "fail"


def test_an_undefined_code_at_the_end_of_an_encryption(monkeypatch: pytest.MonkeyPatch) -> None:
    def check(*_args: Any, finish: Callable[[], None], **_kwargs: Any) -> None:
        finish()
        raise _skip()

    _set(
        monkeypatch,
        test_output_fields_written,
        _cipher=lambda *_a: SimpleNamespace(byref=lambda: None),
        gen_aes_key_or_xfail=lambda *_a, **_k: 1,
        _check_lengths=check,
        destroy_quietly=lambda *_a: None,
    )
    name = "test_encrypt_update_partial_block_length"
    test = _method(test_output_fields_written, name)
    rs = _session(C_EncryptFinal=lambda *_: _UNDEFINED)
    assert _result(lambda: test(rs)) == "fail"


def test_a_message_that_was_sealed_wrongly(monkeypatch: pytest.MonkeyPatch) -> None:
    """The judge of the earlier message has no verdict yet, and a skip ends the later one."""
    tests: Any = test_message_encrypt_aead
    _set(monkeypatch, tests, end_message=lambda *_a: _OK)
    operation = tests.Operation(_session(), None, tests.ENCRYPT, 1, None)
    operation.start = lambda: None
    operation._judge_by_decryption = _raiser(
        CkrAssertionError("gone", int(ck.CKR_OBJECT_HANDLE_INVALID), "C_DecryptMessage")
    )
    operation._unjudged.append((None, None, "a message"))

    def run() -> None:
        with operation.started():
            raise _skip()

    assert _result(run) == "fail"


@pytest.mark.parametrize("fault", ["taken", "logs out the other token"])
def test_a_wrong_pin_that_does_harm(monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    """The right PIN is refused after it."""

    class Side(SimpleNamespace):
        pin, sh, login_required = b"1234", 2, True

        def ask(self, *_args: Any) -> int:
            return _OK if fault == "taken" else int(ck.CKR_PIN_INCORRECT)

        def is_logged_in(self) -> bool:
            return fault == "taken"

        def log_out(self) -> None:
            pass

        def log_in(self) -> None:
            raise RefusedError(self, "C_Login", int(ck.CKR_FUNCTION_NOT_SUPPORTED))  # type: ignore[arg-type]

    _set(monkeypatch, test_two_slots, guard_user_lockout=lambda *_a, **_k: None)
    name = "test_a_wrong_pin_on_the_second_token_leaves_the_login_on_the_tested_one"
    test = _method(test_two_slots, name)
    second = Side(name="second")
    two = SimpleNamespace(both=lambda: (Side(name="tested"), second), second=second)
    opened = SimpleNamespace(session=SimpleNamespace(as_only_token=lambda _config: (None, None)))
    assert _result(lambda: test(two, opened, None)) == "fail"


def test_a_ciphertext_that_another_label_opens(monkeypatch: pytest.MonkeyPatch) -> None:
    """The attempt before it is a deviation, which must not keep this one from being tried."""
    tests = test_oaep_parameter_fidelity
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _set(
        monkeypatch,
        tests,
        _import_known_keypair=lambda *_a: (key, 1, 2),
        skip_unless_mechanism_flag=lambda *_a: None,
        destroy_quietly=lambda *_a: None,
        decrypt_single=_in_turn(tests._PLAINTEXT, _refusal(_POOR, "C_Decrypt"), tests._PLAINTEXT),
    )
    test = tests.TestOaepParameterFidelity().test_oaep_label_on_decryption
    assert _result(lambda: test(_session(), None)) == "fail"


def test_an_object_that_another_token_destroyed_with_an_undefined_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whether the object is gone stays unknown, as the search for it is refused."""

    class Side(SimpleNamespace):
        name, sh = "tested", 1

        def object_named(self, *_args: Any, **_kwargs: Any) -> int:
            return 5

        def ask(self, *_args: Any) -> int:
            return _UNDEFINED

        def find(self, _label: bytes) -> list[int]:
            absent = int(ck.CKR_FUNCTION_NOT_SUPPORTED)
            raise RefusedError(self, "C_FindObjectsInit", absent)  # type: ignore[arg-type]

        def destroy(self, _handle: int) -> None:
            pass

    def judge(_two: Any, _handle: int, function: str, rv: int, **_kwargs: Any) -> None:
        conftest.classify_refusal(rv, label=function, operation=function)

    _set(monkeypatch, test_two_slots, _judge_foreign_handle=judge)
    tests = next(
        each
        for each in vars(test_two_slots).values()
        if hasattr(each, "test_destroy") and hasattr(each, "_only_its_own")
    )
    monkeypatch.setattr(tests, "_only_its_own", staticmethod(lambda *_a, **_k: False))
    two = SimpleNamespace(both=lambda: (Side(), Side()))
    assert _result(lambda: tests().test_destroy(two, False)) == "fail"


def test_an_undefined_code_in_the_second_of_two_processes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The first one was refused with a code that a token may give."""
    limit = int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED)
    done = [{"found": 1, "values": [], "refused": ("C_Sign", rv)} for rv in (limit, _UNDEFINED)]
    _set(
        monkeypatch,
        test_otp_counter,
        skip_if_token_write_protected=lambda *_a: None,
        _key_that_counts=lambda *_a: SimpleNamespace(handle=1),
        _next=lambda *_a: b"1",
        _counters=lambda *_a: [1],
        run_probe=lambda *_a, **_k: None,
        pin_from_config=lambda _config: None,
        result_of=_in_turn(*done),
        destroy_quietly=lambda *_a: None,
    )
    test = test_otp_counter.TestCounterOfTheKey().test_two_processes_have_one_counter
    config = SimpleNamespace(module="module", slot=0)
    assert _result(lambda: test(_session(), config, tmp_path)) == "fail"
