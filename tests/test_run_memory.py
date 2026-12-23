"""What the module accepted is remembered for the whole run, not only for one test file."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.pack import mech_bytes, mech_simple, mech_ulong
from pkcs11_check.raw.pack_mechanisms import mech_oaep, mech_pss
from pkcs11_check.testcases import _import_negotiation as negotiation

AES = (int(ck.CKK_AES), None, None, 256, None, True)
RSA = (int(ck.CKK_RSA), None, None, 2048, 65537, True)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _another_process(folder: Path | None) -> None:
    """Forget everything that a new process does not know, and use the folder of the run."""
    rv.ever_accepted.clear()
    rv.key_facts.clear()
    rv.last_call.seen = None
    negotiation.reset_import_negotiation_cache()
    rv.share_accepted(folder)


def _raw() -> RawPKCS11:
    raw = RawPKCS11(funclist_ptr=ctypes.addressof(table := ctypes.create_string_buffer(8192)))
    raw._table = table  # type: ignore[attr-defined]
    return raw


def _init(code: int, mechanism: Any, facts: Any = AES, function: str = "C_EncryptInit") -> Any:
    """Ask for an operation; return the error of a refusal."""
    rv.key_facts[7] = facts
    raw = _raw()
    result = raw._invoke(
        function,
        lambda *_a: int(code),
        (1, mechanism.byref(), 7),
        int(mechanism.ck.mechanism),
        None,
        False,
    )
    try:
        rv.expect_rv(result, ck.CKR_OK)
    except rv.CkrAssertionError as exc:
        return exc
    return None


def _generate(code: int, bits: int = 256, **more: Any) -> Any:
    raw: Any = type("Module", (), {"C_GenerateKey": staticmethod(lambda *_a: int(code))})()
    attrs = {getattr(ck, name): value for name, value in more.items()}
    try:
        recipes.gen_aes_key(raw, 1, bits, attrs)
    except rv.CkrAssertionError as exc:
        return exc
    return None


@pytest.mark.parametrize("code", sorted(rv.REFUSAL_RVS))
def test_a_module_that_breaks_between_two_files_is_found(tmp_path: Path, code: int) -> None:
    _another_process(tmp_path)
    assert _init(ck.CKR_OK, mech_simple(ck.CKM_AES_ECB)) is None
    assert _generate(ck.CKR_OK) is None
    _another_process(tmp_path)
    assert _init(code, mech_simple(ck.CKM_AES_ECB)).contradicts
    assert _generate(code).contradicts


def test_nothing_is_shared_without_a_run_folder(tmp_path: Path) -> None:
    _another_process(None)
    _init(ck.CKR_OK, mech_simple(ck.CKM_AES_ECB))
    _another_process(None)
    assert not _init(ck.CKR_KEY_SIZE_RANGE, mech_simple(ck.CKM_AES_ECB)).contradicts
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "code", [ck.CKR_DEVICE_MEMORY, ck.CKR_SESSION_COUNT, ck.CKR_KEY_FUNCTION_NOT_PERMITTED]
)
def test_an_answer_about_something_else_is_no_contradiction(tmp_path: Path, code: int) -> None:
    _another_process(tmp_path)
    _init(ck.CKR_OK, mech_simple(ck.CKM_AES_ECB))
    _generate(ck.CKR_OK)
    assert not _init(code, mech_simple(ck.CKM_AES_ECB)).contradicts
    assert not _generate(code).contradicts


def _oaep(hash_mech: Any, mgf: Any) -> Any:
    return mech_oaep(ck.CKM_RSA_PKCS_OAEP, hash_mech=hash_mech, mgf=mgf)


def _pss(salt_len: int) -> Any:
    return mech_pss(
        ck.CKM_RSA_PKCS_PSS, hash_mech=ck.CKM_SHA256, mgf=ck.CKG_MGF1_SHA256, salt_len=salt_len
    )


ECB = mech_simple(ck.CKM_AES_ECB)


@pytest.mark.parametrize(
    ("accepted", "facts", "refused", "other"),
    [
        (_oaep(ck.CKM_SHA_1, ck.CKG_MGF1_SHA1), RSA, _oaep(ck.CKM_SHA256, ck.CKG_MGF1_SHA256), RSA),
        (_oaep(ck.CKM_SHA_1, ck.CKG_MGF1_SHA1), RSA, _oaep(ck.CKM_SHA_1, ck.CKG_MGF1_SHA256), RSA),
        (_pss(32), RSA, _pss(0), RSA),
        (
            mech_ulong(ck.CKM_AES_MAC_GENERAL, 16),
            AES,
            mech_ulong(ck.CKM_AES_MAC_GENERAL, 4),
            AES,
        ),
        (
            mech_simple(ck.CKM_AES_ECB),
            AES,
            mech_simple(ck.CKM_AES_ECB),
            (*AES[:3], 192, None, True),
        ),
        # A weak key, and an unusual public exponent.
        (ECB, AES, ECB, (*AES[:5], False)),
        (mech_simple(ck.CKM_RSA_PKCS), RSA, mech_simple(ck.CKM_RSA_PKCS), (*RSA[:4], 3, True)),
        # Nothing is known about the key.
        (ECB, None, ECB, None),
    ],
    ids=["oaep-hash", "oaep-mgf", "pss-salt", "mac-length", "size", "weak", "exponent", "unknown"],
)
def test_a_limit_of_the_module_is_no_contradiction(
    tmp_path: Path, accepted: Any, facts: Any, refused: Any, other: Any
) -> None:
    _another_process(tmp_path)
    assert _init(ck.CKR_OK, accepted, facts) is None
    assert not _init(ck.CKR_MECHANISM_PARAM_INVALID, refused, other).contradicts
    _another_process(tmp_path)
    assert not _init(ck.CKR_MECHANISM_PARAM_INVALID, refused, other).contradicts
    if facts is not None:
        assert _init(ck.CKR_MECHANISM_PARAM_INVALID, accepted, facts).contradicts


def test_another_iv_is_the_same_request(tmp_path: Path) -> None:
    _another_process(tmp_path)
    _init(ck.CKR_OK, mech_bytes(ck.CKM_AES_CBC, bytes(range(16))))
    assert _init(ck.CKR_ARGUMENTS_BAD, mech_bytes(ck.CKM_AES_CBC, b"i" * 16)).contradicts


def _derive(code: int, info: bytes, wrapped: bytes | None = None) -> Any:
    """Derive with the parameter data ``info``, or unwrap ``wrapped`` with it."""
    rv.key_facts[7] = AES
    raw: Any = SimpleNamespace(C_DeriveKey=lambda *_a: int(code), C_UnwrapKey=lambda *_a: int(code))
    mech = mech_bytes(ck.CKM_AES_ECB_ENCRYPT_DATA, info)
    attrs = {ck.CKA_KEY_TYPE: ck.CKK_AES}
    try:
        if wrapped is None:
            recipes.derive_key(raw, 1, 7, mech.ck.mechanism, attrs, mech_param=mech)
        else:
            recipes.unwrap_key(raw, 1, 7, wrapped, mech.ck.mechanism, attrs, mech_param=mech)
    except rv.CkrAssertionError as exc:
        return exc
    return None


def test_derive_and_unwrap_are_compared_with_all_their_data(tmp_path: Path) -> None:
    """A module may dislike one input, such as an unknown label, and take all others."""
    _another_process(tmp_path)
    code = ck.CKR_MECHANISM_PARAM_INVALID
    assert _derive(ck.CKR_OK, b"label one") is None
    assert _derive(ck.CKR_OK, b"label one", bytes(24)) is None
    for _ in range(2):
        assert _derive(code, b"label one").contradicts
        assert _derive(code, b"label one", bytes(24)).contradicts
        for exc in (
            _derive(code, b"label two"),
            _derive(code, b"label two", bytes(24)),
            _derive(code, b"label one", bytes(40)),
        ):
            assert not exc.contradicts
            assert exc.accepted_before, "without a test that judges it, it is not excused"
        _another_process(tmp_path)


def test_no_address_is_part_of_a_request() -> None:
    """Otherwise no two requests with a structure would ever be equal."""
    one, two = (_oaep(ck.CKM_SHA256, ck.CKG_MGF1_SHA256) for _ in range(2))
    assert one.ck._numbers == two.ck._numbers != ()


def test_a_name_that_may_be_taken_is_no_contradiction(tmp_path: Path) -> None:
    _another_process(tmp_path)
    for name in ("CKA_LABEL", "CKA_ID"):
        assert _generate(ck.CKR_OK, **{name: b"one"}) is None
        assert not _generate(ck.CKR_ATTRIBUTE_VALUE_INVALID, **{name: b"one"}).contradicts


def test_no_key_value_is_written(tmp_path: Path) -> None:
    _another_process(tmp_path)
    value = bytes(range(16))
    raw: Any = type("Module", (), {"C_CreateObject": staticmethod(lambda *_a: 0)})()
    recipes.create_object(
        raw, 1, {ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: ck.CKK_AES, ck.CKA_VALUE: value}
    )
    (file,) = tmp_path.iterdir()
    lines = file.read_bytes().split()
    assert len(lines) == 1 and len(lines[0]) == 24
    assert value.hex().encode() not in file.read_bytes()


def test_a_half_written_line_of_another_process_is_read_later(tmp_path: Path) -> None:
    writer, reader = rv._RunMemory(tmp_path / "a"), rv._RunMemory(tmp_path / "a")
    line = writer._line(("kind",)).encode()
    (tmp_path / "a").write_bytes(line[:10])
    assert not reader.has(("kind",))
    with open(tmp_path / "a", "ab") as file:
        file.write(line[10:] + b"\n")
    assert reader.has(("kind",))


def test_no_helper_can_excuse_a_contradiction(tmp_path: Path) -> None:
    """Whichever helper records "advertised but not operational", it says what happened."""
    _another_process(tmp_path)
    _generate(ck.CKR_OK)
    for refused, outcome in ((256, "fail"), (128, "xfail")):
        C.clear()
        try:
            raise _generate(ck.CKR_TEMPLATE_INCONSISTENT, refused)
        except rv.CkrAssertionError as exc:
            record = C.record_as(
                "not_operational", label="AES keygen", operation="C_GenerateKey", actual=exc.rv
            )
        assert record.outcome == outcome
    # Outside the handling of the refusal, and for another code, nothing changes.
    record = C.record_as("not_operational", label="x", operation="C_GenerateKey", actual=1)
    assert record.outcome == "xfail"


@pytest.mark.parametrize("code", [ck.CKR_SESSION_READ_ONLY, ck.CKR_TOKEN_WRITE_PROTECTED])
@pytest.mark.parametrize("learned", [False, True], ids=["first", "learned-token-form"])
def test_no_token_objects_here_keeps_the_refusal_of_the_session_object(
    monkeypatch: pytest.MonkeyPatch, code: int, learned: bool
) -> None:
    """The form as a token object is our idea, so its refusal says nothing to the caller."""
    read_only = [not learned]

    def create(_raw: Any, _sh: int, attrs: dict[Any, Any]) -> int:
        rv.last_call.seen = None
        if not attrs.get(ck.CKA_TOKEN):
            return rv.expect_rv(int(ck.CKR_TEMPLATE_INCONSISTENT), ck.CKR_OK)
        return rv.expect_rv(int(code), ck.CKR_OK) if read_only[0] else 5

    monkeypatch.setattr(recipes, "create_object", create)
    session: Any = type("Session", (), {"raw": object(), "sh": 1, "refused_imports": {}})()
    key = {
        ck.CKA_CLASS: ck.CKO_SECRET_KEY,
        ck.CKA_KEY_TYPE: ck.CKK_AES,
        ck.CKA_VALUE: bytes(range(16)),
    }
    if learned:
        assert negotiation.create_object_negotiated(session, key) == 5
        read_only[0] = True
    with pytest.raises(negotiation.RefusedImportError) as caught:
        negotiation.create_object_negotiated(session, key)
    assert caught.value.rv == ck.CKR_TEMPLATE_INCONSISTENT
    asked_for = {**key, ck.CKA_TOKEN: True}
    with pytest.raises(rv.CkrAssertionError) as caught_other:
        negotiation.create_object_negotiated(session, asked_for)
    assert caught_other.value.rv == code


def test_a_run_with_a_module_uses_the_folder_of_the_run(tmp_path: Path) -> None:
    from pkcs11_check.core._durability_io import COUNTERS_DIR_ENV

    (tmp_path / "conftest.py").write_text(
        "import pytest\n"
        "def pytest_collection_finish(session):\n"
        "    from pkcs11_check.raw import rv\n"
        "    print('SHARED', rv._run_memory is not None)\n",
        encoding="utf-8",
    )
    (tmp_path / "test_nothing.py").write_text("def test_x(): pass\n", encoding="utf-8")
    for extra, shared in ((["--p11-module=none.so"], "True"), ([], "False")):
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-s", "-q", "--collect-only", *extra, "."],
            cwd=tmp_path,
            env={**os.environ, COUNTERS_DIR_ENV: str(tmp_path / "run")},
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert f"SHARED {shared}" in done.stdout, done.stdout + done.stderr
