"""Focused regressions for EdDSA parameter modes by key profile and scheme.

Normative mode table (brief task-6):

- RFC8032 ``edwards25519`` / Ed25519      -> NULL
- RFC8032 ``edwards25519`` / Ed25519ctx   -> structure, phFlag=false, ctx 0-255
- RFC8032 ``edwards25519`` / Ed25519ph    -> structure, phFlag=true,  ctx 0-255
- RFC8032 ``edwards448``   / Ed448        -> structure, phFlag=false, ctx 0-255
- RFC8032 ``edwards448``   / Ed448ph      -> structure, phFlag=true,  ctx 0-255
- RFC8410 ``id-Ed25519``   / pure Ed25519 -> NULL
- RFC8410 ``id-Ed448``     / pure Ed448   -> NULL
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
TEST_MECH_NEGATIVE = REPO / "src" / "pkcs11_check" / "testcases" / "test_mech_negative.py"
TEST_EDDSA = REPO / "src" / "pkcs11_check" / "testcases" / "test_eddsa.py"


def test_resolve_mech_eddsa_omitted_params_produce_null() -> None:
    """Omitted CKM_EDDSA parameters must resolve to NULL/zero fields."""
    from pkcs11_check.raw.recipes import _resolve_mech
    from pkcs11_check.raw.types_std import CKM_EDDSA

    mech = _resolve_mech(CKM_EDDSA, None)

    assert mech.ck.mechanism == CKM_EDDSA
    assert mech.ck.pParameter is None
    assert mech.ck.ulParameterLen == 0


def test_resolve_mech_eddsa_explicit_packed_mechanism_unchanged() -> None:
    """Explicit packed CKM_EDDSA mechanisms must pass through untouched."""
    from pkcs11_check.raw.pack import mech_eddsa
    from pkcs11_check.raw.recipes import _resolve_mech
    from pkcs11_check.raw.types_std import CKM_EDDSA

    explicit = mech_eddsa(CKM_EDDSA, context_data=b"ctx", prehash=True)

    assert _resolve_mech(CKM_EDDSA, explicit) is explicit


def test_registry_eddsa_default_profile_is_rfc8410_pure() -> None:
    """The default registry profile is RFC8410 pure Ed25519: optional/none."""
    from pkcs11_check.raw.types_std import CKM_EDDSA
    from pkcs11_check.testcases.mechanism_registry import get_config

    config = get_config(int(CKM_EDDSA))

    assert config is not None
    assert config.param_required is False
    assert config.param_recipe.style == "none"


def test_registry_eddsa_kat_builder_returns_no_parameter() -> None:
    """The registry KAT must actually send NULL, not an eddsa recipe."""
    from pkcs11_check.raw.types_std import CKM_EDDSA
    from pkcs11_check.testcases.mechanism_helpers import (
        build_params_from_vector,
        build_test_params,
    )
    from pkcs11_check.testcases.mechanism_registry import get_config

    config = get_config(int(CKM_EDDSA))
    assert config is not None

    assert build_test_params(int(CKM_EDDSA), config.param_recipe) is None
    assert build_params_from_vector(int(CKM_EDDSA), config.param_recipe, {"params": {}}) is None


def test_edwards_curve_name_der_encoding_edwards25519() -> None:
    from pkcs11_check.raw.ec import encode_edwards_curve_name_parameters

    assert encode_edwards_curve_name_parameters("edwards25519") == bytes.fromhex(
        "130c656477617264733235353139"
    )


def test_edwards_curve_name_der_encoding_edwards448() -> None:
    from pkcs11_check.raw.ec import encode_edwards_curve_name_parameters

    assert encode_edwards_curve_name_parameters("edwards448") == bytes.fromhex(
        "130a65647761726473343438"
    )


def test_edwards_curve_name_encoding_rejects_unknown_name() -> None:
    from pkcs11_check.raw.ec import encode_edwards_curve_name_parameters

    with pytest.raises(ValueError, match="Unknown Edwards curveName"):
        encode_edwards_curve_name_parameters("secp256r1")


def test_rfc8410_oid_encodings_unchanged() -> None:
    """RFC8410 OID encodings must stay byte-identical."""
    from pkcs11_check.raw.ec import encode_named_curve_parameters

    assert encode_named_curve_parameters("ed25519") == bytes([0x06, 0x03, 0x2B, 0x65, 0x70])
    assert encode_named_curve_parameters("ed448") == bytes([0x06, 0x03, 0x2B, 0x65, 0x71])


def test_adaptive_explicit_profile_sends_complete_structure() -> None:
    """The explicit compatibility profile must call mech_eddsa directly (not None)."""

    from pkcs11_check.raw.types_std import CK_EDDSA_PARAMS
    from pkcs11_check.testcases import _eddsa_public_key as eddsa_keys

    captured: list[Any] = []

    def fake_verify_single(*args: Any, **kwargs: Any) -> bool:
        captured.append(kwargs["mech_param"])
        return True

    raw = object()
    eddsa_keys.clear_eddsa_public_key_encoding_cache()
    eddsa_keys.remember_eddsa_public_key_profile(raw, b"params", "raw", "explicit")
    try:
        import unittest.mock as mock

        with mock.patch.object(eddsa_keys, "verify_single", fake_verify_single):
            verified = eddsa_keys.verify_eddsa_signature_with_supported_params(
                raw,
                1,
                public_key_handle=7,
                ec_params=b"params",
                message=b"message",
                signature=b"S" * 64,
            )
    finally:
        eddsa_keys.clear_eddsa_public_key_encoding_cache()

    assert verified is True
    assert len(captured) == 1
    assert captured[0] is not None
    assert isinstance(captured[0].params, CK_EDDSA_PARAMS)


def test_adaptive_null_profile_constructs_mech_simple() -> None:
    """The NULL profile must keep constructing mech_simple (NULL/zero)."""

    from pkcs11_check.testcases import _eddsa_public_key as eddsa_keys

    captured: list[Any] = []

    def fake_verify_single(*args: Any, **kwargs: Any) -> bool:
        captured.append(kwargs["mech_param"])
        return True

    raw = object()
    eddsa_keys.clear_eddsa_public_key_encoding_cache()
    eddsa_keys.remember_eddsa_public_key_profile(raw, b"params", "raw", "null")
    try:
        import unittest.mock as mock

        with mock.patch.object(eddsa_keys, "verify_single", fake_verify_single):
            eddsa_keys.verify_eddsa_signature_with_supported_params(
                raw,
                1,
                public_key_handle=7,
                ec_params=b"params",
                message=b"message",
                signature=b"S" * 64,
            )
    finally:
        eddsa_keys.clear_eddsa_public_key_encoding_cache()

    assert len(captured) == 1
    assert captured[0] is not None
    assert captured[0].ck.pParameter is None
    assert captured[0].ck.ulParameterLen == 0


# ---------------------------------------------------------------------------
# Node retention / mapping: every prior EdDSA missing/malformed sign/verify
# product node is retained or explicitly mapped. The generic registry tests
# below keep their IDs (EDDSA now skips them as optional-param); the explicit
# EdDSA tests carry the retained coverage with applicable RFC8032 setup.
# ---------------------------------------------------------------------------

_PRIOR_GENERIC_NODES = (
    "test_registry_sign_missing_required_param",
    "test_registry_sign_malformed_required_param",
    "test_registry_verify_missing_required_param",
    "test_registry_verify_malformed_required_param",
)

_NEW_EDDSA_NEGATIVE_NODES = (
    # param_required=True would have given EDDSA these generic nodes; the
    # RFC8410 pure default makes them inapplicable, so coverage moves here:
    "test_eddsa_edwards448_sign_missing_required_param",  # was [EDDSA] sign missing
    "test_eddsa_edwards448_sign_malformed_required_param",  # was [EDDSA] sign malformed
    "test_eddsa_edwards448_verify_missing_required_param",  # was [EDDSA] verify missing
    "test_eddsa_edwards448_verify_malformed_required_param",  # was [EDDSA] verify malformed
)

_NEW_EDDSA_POSITIVE_NODES = (
    "test_edwards25519_curve_name_pure_null_roundtrip",
    "test_edwards25519_ctx_roundtrip",
    "test_edwards25519_ph_roundtrip",
    "test_edwards448_ctx_roundtrip",
    "test_edwards448_ph_roundtrip",
    "test_eddsa_context_mismatch_does_not_verify",
    "test_eddsa_pure_and_ctx_modes_do_not_cross_verify",
    "test_edwards25519_ctx_null_pointer_roundtrip",
    "test_edwards25519_ctx_empty_bytes_roundtrip",
    "test_edwards25519_ctx_single_byte_roundtrip",
    "test_edwards25519_ctx_max_length_roundtrip",
    "test_eddsa_ph_mode_does_not_cross_verify",
)


def test_prior_generic_missing_malformed_nodes_retained() -> None:
    source = TEST_MECH_NEGATIVE.read_text(encoding="utf-8")
    for node in _PRIOR_GENERIC_NODES:
        assert node in source


def test_new_eddsa_negative_nodes_present() -> None:
    source = TEST_MECH_NEGATIVE.read_text(encoding="utf-8")
    for node in _NEW_EDDSA_NEGATIVE_NODES:
        assert node in source


def test_new_eddsa_positive_nodes_present() -> None:
    source = TEST_EDDSA.read_text(encoding="utf-8")
    for node in _NEW_EDDSA_POSITIVE_NODES:
        assert node in source


# ---------------------------------------------------------------------------
# Context-shape wire pins: NULL-pointer vs empty-bytes vs short vs maximal
# contexts must reach sign and verify with the exact packed representation.
# ---------------------------------------------------------------------------


def _decode_eddsa_wire(mech_param: Any) -> tuple[bool, bool, int, bytes | None]:
    """Decode a captured EdDSA mech_param to
    (is_struct, context_pointer_non_null, context_len, context_bytes)."""
    import ctypes

    assert mech_param is not None
    params = mech_param.params
    if params is None:
        return (False, False, 0, None)
    ptr = params.pContextData
    length = int(params.ulContextDataLen)
    context = bytes(ctypes.string_at(ptr, length)) if ptr else None
    return (True, ptr is not None, length, context)


def _drive_mode_node(node: str) -> list[Any]:
    """Drive one product roundtrip node with an honest separating stub.

    Signatures are tagged by the mode they were signed under (NULL vs
    structure) and verify accepts only same-mode pairs, so separation
    assertions pass while every captured mech_param stays observable.
    Returns the captured mech_params in call order.
    """
    import unittest.mock as mock
    from types import SimpleNamespace

    from pkcs11_check.testcases import test_eddsa as eddsa

    captured: list[Any] = []

    def _sign(*args: Any, **kwargs: Any) -> bytes:
        mech_param = kwargs["mech_param"]
        captured.append(mech_param)
        return (b"P" if mech_param.params is None else b"S") * 64

    def _verify(*args: Any, **kwargs: Any) -> bool:
        mech_param = kwargs["mech_param"]
        captured.append(mech_param)
        signature: bytes = args[5]
        return (signature[:1] == b"S") == (mech_param.params is not None)

    rs = SimpleNamespace(raw=object(), sh=1)
    node_fn = getattr(eddsa.TestEdDSAParametrizedModes(), node)
    with (
        mock.patch.object(eddsa, "sign_single", _sign),
        mock.patch.object(eddsa, "verify_single", _verify),
    ):
        node_fn(rs, (7, 8))

    return captured


def _run_mode_roundtrip(node: str) -> tuple[tuple[bool, bool, int, bytes | None], ...]:
    """Drive one product roundtrip node; return every decoded wire shape."""
    return tuple(_decode_eddsa_wire(mech) for mech in _drive_mode_node(node))


def test_ctx_null_pointer_sends_null_pcontext_with_zero_len() -> None:
    """context_data=None packs a structure with NULL pContextData, len 0."""
    shapes = _run_mode_roundtrip("test_edwards25519_ctx_null_pointer_roundtrip")
    assert len(shapes) == 6  # two sign+verify pairs, 2 cross verifies
    assert shapes[0] == (True, False, 0, None)
    assert shapes[1] == (True, False, 0, None)


def test_ctx_empty_bytes_sends_non_null_pcontext_with_zero_len() -> None:
    """context_data=b"" packs a structure with a non-NULL pointer, len 0 --
    the ABI-distinct empty representation."""
    shapes = _run_mode_roundtrip("test_edwards25519_ctx_empty_bytes_roundtrip")
    assert len(shapes) == 6  # two sign+verify pairs, 2 cross verifies
    assert shapes[0] == (True, True, 0, b"")
    assert shapes[1] == (True, True, 0, b"")


def test_ctx_single_byte_roundtrip_carries_exact_byte() -> None:
    """A one-byte context reaches sign and verify byte-identical."""
    sign_shape, verify_shape = _run_mode_roundtrip("test_edwards25519_ctx_single_byte_roundtrip")
    assert sign_shape == (True, True, 1, b"\x42")
    assert verify_shape == (True, True, 1, b"\x42")


def test_ctx_max_length_roundtrip_carries_255_bytes() -> None:
    """A 255-byte context reaches sign and verify byte-identical."""
    expected = bytes(range(255))
    sign_shape, verify_shape = _run_mode_roundtrip("test_edwards25519_ctx_max_length_roundtrip")
    assert sign_shape == (True, True, 255, expected)
    assert verify_shape == (True, True, 255, expected)


def test_ctx_structures_carry_sizeof_eddsa_params() -> None:
    """Structured rows send ulParameterLen == sizeof(CK_EDDSA_PARAMS)."""
    import ctypes

    from pkcs11_check.raw.types_std import CK_EDDSA_PARAMS

    captured = _drive_mode_node("test_edwards25519_ctx_empty_bytes_roundtrip")

    assert len(captured) == 6  # two sign+verify pairs, 2 cross verifies
    for mech in captured:
        if mech.params is None:
            assert mech.ck.ulParameterLen == 0
        else:
            assert mech.ck.ulParameterLen == ctypes.sizeof(CK_EDDSA_PARAMS)


def test_empty_nodes_separate_both_directions_with_honest_provider() -> None:
    """With an honest provider both empty nodes pass and each exercises both
    cross directions: a pure-signed signature under the empty structure and
    an empty-structure signature under NULL."""
    for node, empty_shape in (
        ("test_edwards25519_ctx_null_pointer_roundtrip", (True, False, 0, None)),
        ("test_edwards25519_ctx_empty_bytes_roundtrip", (True, True, 0, b"")),
    ):
        shapes = _run_mode_roundtrip(node)
        # sign(struct), verify(struct), sign(NULL), verify(NULL), verify(struct), verify(NULL)
        assert len(shapes) == 6
        assert shapes[0] == empty_shape
        assert shapes[1] == empty_shape
        assert shapes[2] == (False, False, 0, None)  # pure sign
        assert shapes[3] == (False, False, 0, None)  # pure sig verifies
        assert shapes[4] == empty_shape  # pure sig under empty structure
        assert shapes[5] == (False, False, 0, None)  # empty sig under NULL


# ---------------------------------------------------------------------------
# Empty-context separation: RFC8032 domain-separates Ed25519ctx-with-empty-
# context from pure Ed25519, so both empty representations (NULL-pointer and
# empty-bytes) must refuse to cross-verify with pure NULL in both directions.
# ---------------------------------------------------------------------------


def _run_empty_node_with_collapse(node: str) -> None:
    """Drive one empty-context product node against a collapse-fake provider.

    The fake treats the empty structure as pure: every verify accepts. A
    separating node must refute this via pytest.fail; a same-params-only
    roundtrip returns normally (no separation asserted).
    """
    import unittest.mock as mock
    from types import SimpleNamespace

    from pkcs11_check.testcases import test_eddsa as eddsa

    def _sign(*args: Any, **kwargs: Any) -> bytes:
        return b"S" * 64

    def _verify(*args: Any, **kwargs: Any) -> bool:
        return True

    rs = SimpleNamespace(raw=object(), sh=1)
    node_fn = getattr(eddsa.TestEdDSAParametrizedModes(), node)
    with (
        mock.patch.object(eddsa, "sign_single", _sign),
        mock.patch.object(eddsa, "verify_single", _verify),
    ):
        node_fn(rs, (7, 8))


def test_empty_null_pointer_node_refutes_pure_collapse() -> None:
    """The NULL-pointer empty node must fail against a collapsing provider."""
    with pytest.raises(pytest.fail.Exception, match="ignores CK_EDDSA_PARAMS"):
        _run_empty_node_with_collapse("test_edwards25519_ctx_null_pointer_roundtrip")


def test_empty_bytes_node_refutes_pure_collapse() -> None:
    """The empty-bytes node must fail against a collapsing provider."""
    with pytest.raises(pytest.fail.Exception, match="ignores CK_EDDSA_PARAMS"):
        _run_empty_node_with_collapse("test_edwards25519_ctx_empty_bytes_roundtrip")


def test_ph_mode_exercises_all_separation_directions() -> None:
    """The ph separation node must sign ph + NULL + ctx and verify each
    signature under its own mode and under a different one."""
    import unittest.mock as mock
    from types import SimpleNamespace

    from pkcs11_check.testcases import test_eddsa as eddsa

    captured: list[tuple[str, Any]] = []

    def _mode(mech: Any) -> bytes:
        return (b"P" if mech.params is None else b"H" if mech.params.phFlag else b"C") * 64

    def _sign(*args: Any, **kwargs: Any) -> bytes:
        captured.append(("sign", kwargs["mech_param"]))
        return _mode(kwargs["mech_param"])

    def _verify(*args: Any, **kwargs: Any) -> bool:
        captured.append(("verify", kwargs["mech_param"]))
        return bool(args[5] == _mode(kwargs["mech_param"]))

    rs = SimpleNamespace(raw=object(), sh=1)
    with (
        mock.patch.object(eddsa, "sign_single", _sign),
        mock.patch.object(eddsa, "verify_single", _verify),
    ):
        eddsa.TestEdDSAParametrizedModes().test_eddsa_ph_mode_does_not_cross_verify(rs, (7, 8))

    kinds = [op for op, _ in captured]
    assert kinds.count("sign") == 3
    assert kinds.count("verify") == 7

    ph_flags: list[bool | None] = []
    for _op, mech in captured:
        params = mech.params
        ph_flags.append(None if params is None else bool(params.phFlag))
    assert True in ph_flags  # ph structures exercised
    assert False in ph_flags  # ctx structures exercised
    assert None in ph_flags  # NULL pure exercised


_NEGATIVE_NODES = [
    ("TestEdDSASignVerify", "test_wrong_data_fails"),
    ("TestEd448", "test_wrong_data_fails"),
    ("TestEdDSAParametrizedModes", "test_eddsa_context_mismatch_does_not_verify"),
    ("TestEdDSAParametrizedModes", "test_eddsa_pure_and_ctx_modes_do_not_cross_verify"),
    ("TestEdDSAParametrizedModes", "test_eddsa_ph_mode_does_not_cross_verify"),
    ("TestEdDSAParametrizedModes", "test_edwards25519_ctx_null_pointer_roundtrip"),
    ("TestEdDSAParametrizedModes", "test_edwards25519_ctx_empty_bytes_roundtrip"),
]


@pytest.mark.parametrize("fault", ["", "garbage", "garbage-pure"])
@pytest.mark.parametrize(("group", "node"), _NEGATIVE_NODES)
def test_a_rejection_counts_only_after_the_signature_verified(
    monkeypatch: pytest.MonkeyPatch, group: str, node: str, fault: str
) -> None:
    """A module whose signatures are all garbage rejects them too, for the wrong reason."""
    from types import SimpleNamespace

    from pkcs11_check import classification
    from pkcs11_check.testcases import test_eddsa as eddsa

    def _make(data: bytes, mech: Any) -> bytes:
        params = mech.params
        mode = _decode_eddsa_wire(mech), None if params is None else bool(params.phFlag)
        return repr((data, mode)).encode()

    def _sign(*args: Any, mech_param: Any) -> bytes:
        broken = fault == "garbage" or (fault == "garbage-pure" and mech_param.params is None)
        return b"garbage" if broken else _make(args[4], mech_param)

    def _verify(*args: Any, mech_param: Any) -> bool:
        return bool(args[5] == _make(args[4], mech_param))

    monkeypatch.setattr(eddsa, "sign_single", _sign)
    monkeypatch.setattr(eddsa, "verify_single", _verify)
    # The length of the signatures is what the round trips check first.
    monkeypatch.setattr(eddsa, "len", lambda _value: 64, raising=False)
    test = getattr(getattr(eddsa, group)(), node)
    signs_pure = node != "test_eddsa_context_mismatch_does_not_verify"
    classification.clear()
    try:
        if fault == "" or (fault == "garbage-pure" and not signs_pure):
            test(SimpleNamespace(raw=object(), sh=1), (7, 8))
        else:
            with pytest.raises((pytest.fail.Exception, AssertionError)):
                test(SimpleNamespace(raw=object(), sh=1), (7, 8))
    finally:
        classification.clear()


@pytest.mark.parametrize("honest", [True, False])
@pytest.mark.parametrize(
    ("node", "size"),
    [
        ("test_edwards25519_ctx_roundtrip", 64),
        ("test_edwards25519_ph_roundtrip", 64),
        ("test_edwards448_ctx_roundtrip", 114),
        ("test_edwards448_ph_roundtrip", 114),
    ],
)
def test_a_module_that_ignores_the_context_is_found(
    monkeypatch: pytest.MonkeyPatch, node: str, size: int, honest: bool
) -> None:
    """Its signature verifies with the same context, so a round trip alone cannot see it."""
    from types import SimpleNamespace

    from pkcs11_check import classification
    from pkcs11_check.testcases import test_eddsa as eddsa

    def _make(data: bytes, mech: Any) -> bytes:
        context = _decode_eddsa_wire(mech)[3] if honest else None
        return repr((data[:9], bool(mech.params.phFlag), context)).encode().ljust(size, b".")

    monkeypatch.setattr(eddsa, "sign_single", lambda *a, mech_param: _make(a[4], mech_param))
    monkeypatch.setattr(
        eddsa, "verify_single", lambda *a, mech_param: a[5] == _make(a[4], mech_param)
    )
    monkeypatch.setattr(eddsa, "len", lambda _value: size, raising=False)
    test = getattr(eddsa.TestEdDSAParametrizedModes(), node)
    classification.clear()
    try:
        if honest:
            test(SimpleNamespace(raw=object(), sh=1), (7, 8))
        else:
            with pytest.raises(pytest.fail.Exception, match="ignores the context"):
                test(SimpleNamespace(raw=object(), sh=1), (7, 8))
    finally:
        classification.clear()
