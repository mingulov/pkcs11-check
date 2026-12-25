"""Contracts for key-pair templates, including #72/#117 and #167.

ML-KEM helpers must not request CKA_SENSITIVE (the token chooses;
KEM legs never read the private value), while the RSA-OAEP helper
keeps its readable template and voids honestly when a module refuses
to make non-sensitive private keys. #117 extends the omission to the
CKR malformed-length templates (KEM + ML-DSA), the usage-policy KEM
helper, and the overflow-probe KEM pair.
"""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.recipes import RSAUsage
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_BBOOL,
    CK_MECHANISM_PTR,
    CK_OBJECT_HANDLE,
    CK_OBJECT_HANDLE_PTR,
    CK_ULONG,
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKM_XMSS_KEY_PAIR_GEN,
    CKM_XMSSMT_KEY_PAIR_GEN,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)


@pytest.fixture(autouse=True)
def _isolated() -> Any:
    classification.clear()
    yield
    classification.clear()


def test_kem_helper_omits_sensitive_keeps_restrictive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """test_kem helper: no SENSITIVE request; EXTRACTABLE/DECAPSULATE kept."""
    from pkcs11_check.testcases import test_kem as kem_mod

    seen: dict[str, Any] = {}

    def _capture(*args: Any, **kwargs: Any) -> tuple[int, int]:
        seen.update(kwargs)
        return (101, 102)

    monkeypatch.setattr(kem_mod, "gen_keypair", _capture)
    rs = SimpleNamespace(raw=object(), sh=1)
    assert kem_mod._generate_ml_kem_keypair(rs) == (101, 102)
    priv_attrs = seen["private_attrs"]
    assert CKA_SENSITIVE not in priv_attrs
    assert priv_attrs[CKA_EXTRACTABLE] is False
    assert priv_attrs[CKA_DECAPSULATE] is True


def test_ckr_kem_helper_omits_sensitive_keeps_restrictive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ckr KEM helper: no SENSITIVE attr; EXTRACTABLE/DECAPSULATE kept."""
    from pkcs11_check.testcases.ckr import test_ckr_kem as ckr_mod

    packed_seen: list[Any] = []

    def _capture(*packed: Any) -> Any:
        packed_seen.extend(packed)
        return SimpleNamespace(ptr=None, count=len(packed))

    class _Raw:
        def C_GenerateKeyPair(  # noqa: N802
            self,
            _sh: int,
            _mech: Any,
            _pub_tmpl: Any,
            _pub_count: int,
            _priv_tmpl: Any,
            _priv_count: int,
            pub_ptr: Any,
            priv_ptr: Any,
        ) -> int:
            ctypes.cast(pub_ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = 201
            ctypes.cast(priv_ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = 202
            return int(CKR_OK)

    monkeypatch.setattr(ckr_mod, "template", _capture)
    assert ckr_mod._generate_ml_kem_keypair(_Raw(), 1) == (201, 202)
    types = [int(item.attribute.type) for item in packed_seen]
    assert int(CKA_SENSITIVE) not in types
    assert int(CKA_EXTRACTABLE) in types
    assert int(CKA_DECAPSULATE) in types


class _GenStub:
    """Raw stub with a scripted C_GenerateKeyPair RV and stored flag readback."""

    def __init__(
        self,
        rv: int,
        *,
        stored: tuple[bool, bool] = (False, True),
        read_rv: int | None = None,
    ) -> None:
        self._rv = rv
        self._stored = stored
        self._read_rv = read_rv
        self.read_handles: list[int] = []
        self.destroyed: list[int] = []

    def C_GenerateKeyPair(  # noqa: N802
        self,
        _sh: int,
        _mech: Any,
        _pub_tmpl: Any,
        _pub_count: int,
        _priv_tmpl: Any,
        _priv_count: int,
        pub_ptr: Any,
        priv_ptr: Any,
    ) -> int:
        ctypes.cast(pub_ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = 301
        ctypes.cast(priv_ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = 302
        return self._rv

    def C_GetAttributeValue(self, _sh: int, handle: int, tmpl: Any, count: int) -> int:  # noqa: N802
        self.read_handles.append(int(handle))
        if self._read_rv is not None:
            return self._read_rv
        for i in range(int(count)):
            attr = int(tmpl[i].type)
            flag = self._stored[0] if attr == int(CKA_SENSITIVE) else self._stored[1]
            value = b"\x01" if flag else b"\x00"
            if tmpl[i].pValue is None:
                tmpl[i].ulValueLen = len(value)
            else:
                ctypes.memmove(tmpl[i].pValue, value, len(value))
                tmpl[i].ulValueLen = len(value)
        return int(CKR_OK)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        self.destroyed.append(int(handle))
        return int(CKR_OK)


def _gen_readable(rs_raw: Any, **kw: Any) -> Any:
    from pkcs11_check.testcases import test_crossverify_extended as xv_mod

    return xv_mod._gen_readable_rsa_or_xfail(
        SimpleNamespace(raw=rs_raw, sh=1), 2048, label="L", **kw
    )


def test_readable_rsa_ok_returns_handles() -> None:
    assert _gen_readable(_GenStub(int(CKR_OK))) == (301, 302)


def test_readable_rsa_template_inconsistent_xfails_named() -> None:
    from _pytest.outcomes import XFailed

    with pytest.raises(XFailed):
        _gen_readable(_GenStub(int(CKR_TEMPLATE_INCONSISTENT)))
    (record,) = classification.get_records()
    assert record.reason == "not_operational"
    assert "decrypt-purpose readable private-key template" in (record.summary or "")
    assert "CKR_TEMPLATE_INCONSISTENT" in (record.summary or "")
    assert "does not make" not in (record.summary or "")


def test_readable_rsa_read_only_xfails_named() -> None:
    from _pytest.outcomes import XFailed

    with pytest.raises(XFailed):
        _gen_readable(_GenStub(int(CKR_ATTRIBUTE_READ_ONLY)))
    (record,) = classification.get_records()
    assert record.reason == "not_operational"
    assert "decrypt-purpose readable private-key template" in (record.summary or "")
    assert "CKR_ATTRIBUTE_READ_ONLY" in (record.summary or "")
    assert "does not make" not in (record.summary or "")


def test_readable_rsa_other_refusal_reraises() -> None:
    with pytest.raises(CkrAssertionError):
        _gen_readable(_GenStub(int(CKR_FUNCTION_FAILED)))


def test_readable_rsa_keeps_readable_template(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The helper still asks SENSITIVE False + EXTRACTABLE True (needed to read)."""
    from pkcs11_check.raw.recipes import AttrReadResult
    from pkcs11_check.testcases import test_crossverify_extended as xv_mod

    seen: dict[str, Any] = {}

    def _capture(*args: Any, **kwargs: Any) -> tuple[int, int]:
        seen.update(kwargs)
        return (301, 302)

    def _flags(*args: Any) -> Any:
        result = AttrReadResult()
        result[int(CKA_SENSITIVE)] = False
        result[int(CKA_EXTRACTABLE)] = True
        return result

    monkeypatch.setattr(xv_mod, "gen_rsa_keypair", _capture)
    monkeypatch.setattr(xv_mod, "read_attributes", _flags)
    rs = SimpleNamespace(raw=object(), sh=1)
    assert xv_mod._gen_readable_rsa_or_xfail(rs, 2048, label="L") == (301, 302)
    assert seen["private_attrs"] == {CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}
    assert seen["usage"] == RSAUsage.DECRYPT


def test_readable_rsa_normalized_flags_void() -> None:
    """C5: stored flags differing from the readable request void the leg."""
    from _pytest.outcomes import XFailed

    stub = _GenStub(int(CKR_OK), stored=(True, False))
    with pytest.raises(XFailed):
        _gen_readable(stub)
    (record,) = classification.get_records()
    assert record.reason == "not_operational"
    assert "differ from the readable request" in (record.summary or "")
    # R2C3: flags read back from the PRIVATE half; both halves destroyed.
    assert stub.read_handles and all(h == 302 for h in stub.read_handles), stub.read_handles
    assert stub.destroyed == [301, 302], stub.destroyed
    assert (record.detail or {}) == {"sensitive": True, "extractable": False}, record.detail


def test_readable_rsa_unreadable_flags_void() -> None:
    """C5: unreadable stored flags void the leg with the RV named."""
    from _pytest.outcomes import XFailed

    stub = _GenStub(int(CKR_OK), read_rv=int(CKR_DEVICE_ERROR))
    with pytest.raises(XFailed):
        _gen_readable(stub)
    (record,) = classification.get_records()
    assert record.reason == "not_operational"
    assert "CKR_DEVICE_ERROR" in (record.summary or "")
    assert stub.destroyed == [301, 302], stub.destroyed


def test_readable_rsa_ok_reads_private_destroys_nothing() -> None:
    """R2C3: the vetted pair returns with the private half read, nothing destroyed."""
    stub = _GenStub(int(CKR_OK))
    assert _gen_readable(stub) == (301, 302)
    assert stub.read_handles and all(h == 302 for h in stub.read_handles), stub.read_handles
    assert stub.destroyed == [], stub.destroyed


def test_usage_policy_kem_helper_omits_sensitive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """fw#117: usage-policy KEM helper omits SENSITIVE; keeps the rest."""
    from pkcs11_check.testcases import test_key_usage_policy as kup_mod

    seen: dict[str, Any] = {}

    def _capture(*args: Any, **kwargs: Any) -> tuple[int, int]:
        seen.update(kwargs)
        return (111, 112)

    monkeypatch.setattr(kup_mod, "gen_keypair", _capture)
    rs = SimpleNamespace(raw=object(), sh=1)
    assert kup_mod._gen_ml_kem_keypair(rs) == (111, 112)
    priv_attrs = seen["private_attrs"]
    assert CKA_SENSITIVE not in priv_attrs
    assert priv_attrs[CKA_EXTRACTABLE] is False
    assert priv_attrs[CKA_DECAPSULATE] is True


def test_overflow_probe_kem_template_omits_sensitive() -> None:
    """fw#117: overflow-probe KEM pair omits SENSITIVE from the priv template."""
    from pkcs11_check.testcases._probes import arithmetic_overflow as ov_mod

    seen: dict[str, Any] = {}

    class _Raw:
        def C_GenerateKeyPair(  # noqa: N802
            self,
            _sh: int,
            _mech: Any,
            _pub_tmpl: Any,
            _pub_count: int,
            priv_tmpl: Any,
            priv_count: int,
            pub_ptr: Any,
            priv_ptr: Any,
        ) -> int:
            seen["types"] = [int(priv_tmpl[i].type) for i in range(int(priv_count))]
            ctypes.cast(pub_ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = 121
            ctypes.cast(priv_ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = 122
            return int(CKR_OK)

    ctx = SimpleNamespace(raw=_Raw(), sh=1)
    assert ov_mod._create_ml_kem_keypair(ctx) == (121, 122)
    assert len(seen["types"]) == 3
    assert int(CKA_SENSITIVE) not in seen["types"]
    # v3.2 table 288, footnote 4: not in the private template of a key generation.
    assert int(CKA_PARAMETER_SET) not in seen["types"]
    assert int(CKA_EXTRACTABLE) in seen["types"]
    assert int(CKA_DECAPSULATE) in seen["types"]


def test_unwrap_control_template_omits_sensitive() -> None:
    """fw#117: unwrap control omits SENSITIVE (vetted + destroyed, never read)."""
    from pkcs11_check.testcases.ckr import _object_policy as op_mod

    tmpl = op_mod._unwrap_control_template(0, "L")
    assert CKA_SENSITIVE not in tmpl
    assert tmpl[CKA_EXTRACTABLE] is True


def test_inline_templates_omit_sensitive() -> None:
    """fw#117: inline keygen templates never name CKA_SENSITIVE (AST scan).

    These templates are inline in the test methods (no helper seam like
    #72), so the omission is pinned structurally: no CKA_SENSITIVE Name
    node may appear in any listed method, while CKA_EXTRACTABLE must stay.
    """
    import ast
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    targets = {
        "src/pkcs11_check/testcases/ckr/test_ckr_keygen.py": {
            "test_ml_kem_parameter_set_ulong_malformed_length",
            "test_ml_dsa_parameter_set_ulong_malformed_length",
        },
        "src/pkcs11_check/testcases/acvp/test_acvp_mlkem.py": {
            "test_mlkem_keygen",
        },
    }
    for rel, wanted in targets.items():
        tree = ast.parse((root / rel).read_text(encoding="utf-8"))
        found: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in wanted:
                found.add(node.name)
                names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
                attrs = {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)}
                consts = {
                    n.value
                    for n in ast.walk(node)
                    if isinstance(n, ast.Constant) and isinstance(n.value, str)
                }
                assert "CKA_SENSITIVE" not in names | attrs | consts, f"{rel}::{node.name}"
                assert "CKA_EXTRACTABLE" in names, f"{rel}::{node.name}"
        assert found == wanted, rel


def test_flag_detail_serializes() -> None:
    """R2C3: flag detail carries only bools, presence, and shape."""
    import json

    from pkcs11_check.testcases import test_crossverify_extended as xv_mod
    from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE

    assert xv_mod._flag_detail(MISSING_ATTRIBUTE) == "missing"
    assert xv_mod._flag_detail(True) is True
    assert xv_mod._flag_detail(b"\x01\x02") == "bytes:2"
    assert xv_mod._flag_detail(7) == "int"
    json.dumps({"sensitive": xv_mod._flag_detail(MISSING_ATTRIBUTE), "extractable": True})


@pytest.mark.parametrize(
    ("generate", "mechanism"),
    [
        ("_generate_xmss_keypair", CKM_XMSS_KEY_PAIR_GEN),
        ("_generate_xmssmt_keypair", CKM_XMSSMT_KEY_PAIR_GEN),
    ],
)
def test_xmss_generation_parameter_set_is_public_only(generate: str, mechanism: int) -> None:
    """PKCS #11 v3.2 Tables 273-276: generation is not C_CreateObject."""
    from pkcs11_check.testcases import test_stateful_sigs

    def attributes(items: Any, count: int) -> list[tuple[int, bytes]]:
        assert count == len(items)
        result = []
        for i in range(count):
            attr = items[i]
            size = ctypes.sizeof(CK_ULONG if attr.type == CKA_PARAMETER_SET else CK_BBOOL)
            assert attr.ulValueLen == size and attr.pValue
            result.append((int(attr.type), ctypes.string_at(attr.pValue, size)))
        return sorted(result)

    def capture(
        sh: int,
        packed: Any,
        public: Any,
        public_count: int,
        private: Any,
        private_count: int,
        pub_out: Any,
        priv_out: Any,
    ) -> int:
        assert sh == 7
        assert ctypes.cast(packed, CK_MECHANISM_PTR).contents.mechanism == mechanism
        # RFC 8391, section 8: both selected sets have ID 1
        # within their respective XMSS and XMSSMT parameter namespaces.
        assert attributes(public, public_count) == sorted(
            [
                (CKA_VERIFY, bytes(CK_BBOOL(1))),
                (CKA_TOKEN, bytes(CK_BBOOL(0))),
                (CKA_PARAMETER_SET, bytes(CK_ULONG(1))),
            ]
        )
        assert attributes(private, private_count) == sorted(
            [
                (CKA_SIGN, bytes(CK_BBOOL(1))),
                (CKA_TOKEN, bytes(CK_BBOOL(0))),
                (CKA_SENSITIVE, bytes(CK_BBOOL(1))),
                (CKA_EXTRACTABLE, bytes(CK_BBOOL(0))),
            ]
        )
        ctypes.cast(pub_out, CK_OBJECT_HANDLE_PTR).contents.value = 41
        ctypes.cast(priv_out, CK_OBJECT_HANDLE_PTR).contents.value = 42
        return int(CKR_OK)

    session = SimpleNamespace(raw=SimpleNamespace(C_GenerateKeyPair=capture), sh=7)
    assert getattr(test_stateful_sigs, generate)(session) == (41, 42)


def test_kem_return_code_tests_send_complete_requests() -> None:
    """v3.2 section 6.68.5: the caller names what the key type of the secret needs."""
    from pkcs11_check.testcases.ckr import _object_policy as policy
    from pkcs11_check.testcases.ckr import test_ckr_kem as kem

    sent = kem._secret_key_template()
    types = {int(sent.ptr[index].type) for index in range(sent.count)}
    assert {int(CKA_CLASS), int(CKA_KEY_TYPE), int(CKA_VALUE_LEN)} <= types
    assert set(policy.KEM_SECRET_KEY) < set(policy._kem_secret_template("label"))

    private: list[int] = []

    def generate(*args: Any) -> int:
        private.extend(int(args[4][index].type) for index in range(int(args[5])))
        return int(CKR_OK)

    kem._generate_ml_kem_keypair(SimpleNamespace(C_GenerateKeyPair=generate), 1)
    assert int(CKA_PARAMETER_SET) not in private
    assert int(CKA_DECAPSULATE) in private


def test_unwrap_requests_name_the_class_and_the_type_of_the_key() -> None:
    """The wrapped bytes say neither, so a module may refuse a template without them."""
    import ast
    from pathlib import Path

    from pkcs11_check import testcases

    calls = {"unwrap_key", "unwrap_key_authenticated", "encapsulate_key", "decapsulate_key"}
    root = Path(testcases.__file__).parent
    seen = 0
    incomplete: list[str] = []
    for path in sorted(root.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if not any(name in text for name in calls):
            continue
        for node in ast.walk(ast.parse(text)):
            if not isinstance(node, ast.Call) or getattr(node.func, "id", "") not in calls:
                continue
            for sent in [*node.args, *(keyword.value for keyword in node.keywords)]:
                if not isinstance(sent, ast.Dict) or None in sent.keys:
                    continue
                seen += 1
                names = {ast.unparse(key) for key in sent.keys if key is not None}
                if not {"CKA_CLASS", "CKA_KEY_TYPE"} <= names:
                    incomplete.append(f"{path.relative_to(root).as_posix()}:{node.lineno}")
    assert seen > 10
    assert incomplete == []
