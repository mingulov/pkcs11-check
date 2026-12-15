"""Wycheproof KAT tails prove liveness without provider RNG (Task 6).

Post-vector liveness checks must not require C_GenerateRandom: on
RNG-less tokens the check is "the ORIGINAL handle still answers
C_GetSessionInfo" (same session object, dead handle still rejected).
Hand-built vectors (no vector-data dependency) + distinct session/key
handles throughout.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_VERIFY,
    CKM_DSA_SHA224,
    CKR_OK,
    CKR_RANDOM_NO_RNG,
    CKR_SESSION_HANDLE_INVALID,
)
from pkcs11_check.testcases.wycheproof import test_wycheproof_dsa as dsa

SESSION_HANDLE = 7
KEY_HANDLE = 9


def _hand_vec() -> tuple[str, dict[str, Any]]:
    return (
        "hand:tc1-valid",
        {
            "_mechanism": int(CKM_DSA_SHA224),
            "_group": {
                "publicKey": {
                    "p": "00" + "ab" * 256,
                    "q": "00" + "cd" * 28,
                    "g": "7f" + "ef" * 255,
                    "y": "12" * 256,
                },
                "sha": "SHA-224",
            },
            "msg": "34" * 28,
            "sig": "56" * 56,
            "_pkcs11_sig": "56" * 56,
            "result": "valid",
        },
    )


class _TailFakeRaw:
    """Fake raw binding: RNG-absent, session health parameterized."""

    def __init__(self, *, session_ok: bool, order: list[str]) -> None:
        self.calls: list[tuple[str, int]] = []
        self._session_ok = session_ok
        self._order = order

    def C_GenerateRandom(self, session: int, buf: object, length: int) -> int:  # noqa: N802
        del buf, length
        self.calls.append(("C_GenerateRandom", session))
        return int(CKR_RANDOM_NO_RNG)

    def C_GetSessionInfo(self, session: int, info: object) -> int:  # noqa: N802
        del info
        self.calls.append(("C_GetSessionInfo", session))
        self._order.append("info")
        if self._session_ok:
            return int(CKR_OK)
        return int(CKR_SESSION_HANDLE_INVALID)


class _TailFakeSession:
    def __init__(self, raw: _TailFakeRaw) -> None:
        self.raw = raw
        self.sh = SESSION_HANDLE

    @staticmethod
    def has_mechanism(_name: str) -> bool:
        return True


def _stub_dsa_phases(monkeypatch: pytest.MonkeyPatch, order: list[str]) -> None:
    def fake_import(raw: object, session: int, **kwargs: object) -> int:
        assert session == SESSION_HANDLE
        assert kwargs["attrs"] == {CKA_VERIFY: True}
        order.append("import")
        return KEY_HANDLE

    def fake_verify(
        raw: object, session: int, key: int, mechanism: int, msg: bytes, sig: bytes
    ) -> bool:
        del raw, mechanism, msg, sig
        assert session == SESSION_HANDLE
        assert key == KEY_HANDLE
        order.append("verify")
        return True

    def fake_destroy(raw: object, session: int, key: int) -> None:
        del raw
        assert session == SESSION_HANDLE
        assert key == KEY_HANDLE
        order.append("destroy")

    monkeypatch.setattr(dsa, "import_dsa_public_key", fake_import)
    monkeypatch.setattr(dsa, "verify_single", fake_verify)
    monkeypatch.setattr(dsa, "destroy_quietly", fake_destroy)


_EXPECTED_TAILS = {
    ("test_wycheproof", "test_aes_gcm"),
    ("test_wycheproof", "test_ecdsa_p256_sha256_verify"),
    ("test_wycheproof", "test_aes_cbc_pkcs5"),
    ("test_wycheproof", "test_ecdsa_p384_sha384_verify"),
    ("test_wycheproof", "test_rsa_sig_2048_sha256"),
    ("test_wycheproof_aes", "test_aes_cmac"),
    ("test_wycheproof_dsa", "test_dsa"),
    ("test_wycheproof_ecdsa", "test_ecdsa_wycheproof"),
    ("test_wycheproof_rsa", "test_rsa_wycheproof"),
    # The RSA-PSS tail lives at the end of the shared verify leg, which
    # both test_rsa_pss and test_rsa_pss_raw invoke as their last act
    # (0.3.16 raw-PSS leg). The scan in the test below enforces the
    # tail's shape inside the leg and asserts both callers invoke it
    # last (tier-2 R14/R6 nit).
    ("test_wycheproof_rsa_pss", "_run_pss_verify_leg"),
}


def _is_session_info_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and getattr(node.func, "id", "") == "get_session_info"


def test_liveness_tails_pass_original_session_post_cleanup() -> None:
    """Meta-test: every KAT tail probes (rs.raw, rs.sh) as its last act.

    Closes the inventory (no `generate_random(` tails remain) and the
    call-site contract per replacement: same raw binding + original
    session, positioned post-cleanup (last statement, after a destroy).
    Argument-ignoring meta-test fakes cannot catch a swapped handle or
    an early move, so the shape is enforced structurally instead of
    per-tail runtime pairs (the shared helper's runtime behavior is
    proven once, above). The expected (module, function) identity set
    pins WHICH tails exist, not just how many; nested or assigned
    calls fail loudly rather than evading the scan.
    """
    root = Path(dsa.__file__).resolve().parent
    modules = sorted(root.glob("test_wycheproof*.py"))
    for path in modules:
        assert "generate_random(" not in path.read_text(encoding="utf-8")
    tails: set[tuple[str, str]] = set()
    for path in modules:
        module_name = path.stem
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            nested = [call for call in ast.walk(node) if _is_session_info_call(call)]
            top = [
                (index, stmt)
                for index, stmt in enumerate(node.body)
                if isinstance(stmt, ast.Expr) and _is_session_info_call(stmt.value)
            ]
            assert len(nested) == len(top)
            for index, stmt in top:
                call = stmt.value
                assert isinstance(call, ast.Call)
                assert [ast.dump(arg) for arg in call.args] == [
                    "Attribute(value=Name(id='rs', ctx=Load()), attr='raw', ctx=Load())",
                    "Attribute(value=Name(id='rs', ctx=Load()), attr='sh', ctx=Load())",
                ]
                assert index == len(node.body) - 1
                prior = "\n".join(ast.dump(s) for s in node.body[:index])
                assert "destroy_quietly" in prior
                tails.add((module_name, node.name))
    assert tails == _EXPECTED_TAILS
    # The shared PSS leg's tail only counts as each test's last act if
    # both callers invoke the leg as their final statement (tier-2
    # R14/R6 nit); pin that placement directly.
    pss_tree = ast.parse((root / "test_wycheproof_rsa_pss.py").read_text(encoding="utf-8"))
    for fn_name in ("test_rsa_pss", "test_rsa_pss_raw"):
        fn = next(
            node
            for node in ast.walk(pss_tree)
            if isinstance(node, ast.FunctionDef) and node.name == fn_name
        )
        last = fn.body[-1]
        assert isinstance(last, ast.Expr) and isinstance(last.value, ast.Call), fn_name
        assert getattr(last.value.func, "id", "") == "_run_pss_verify_leg", fn_name


def test_fake_refuses_rng_with_absence_rv() -> None:
    """Premise pin: the fake's RNG leg refuses with CKR_RANDOM_NO_RNG."""
    from pkcs11_check.raw.recipes import _RNG_ABSENCE_RVS

    raw = _TailFakeRaw(session_ok=True, order=[])
    assert raw.C_GenerateRandom(SESSION_HANDLE, None, 64) == int(CKR_RANDOM_NO_RNG)
    assert int(CKR_RANDOM_NO_RNG) in _RNG_ABSENCE_RVS


def test_healthy_session_tail_passes_without_rng(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RNG-absent healthy session: liveness via GetSessionInfo, no RNG call."""
    order: list[str] = []
    raw = _TailFakeRaw(session_ok=True, order=order)
    _stub_dsa_phases(monkeypatch, order)
    vec_id, vec = _hand_vec()
    dsa.test_dsa(_TailFakeSession(raw), vec_id, vec)
    assert order == ["import", "verify", "destroy", "info"]
    assert raw.calls == [("C_GetSessionInfo", SESSION_HANDLE)]


def test_dead_session_tail_rejects_with_handle_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dead session: the tail fails on GetSessionInfo, not on RNG refusal."""
    order: list[str] = []
    raw = _TailFakeRaw(session_ok=False, order=order)
    _stub_dsa_phases(monkeypatch, order)
    vec_id, vec = _hand_vec()
    with pytest.raises(CkrAssertionError) as exc_info:
        dsa.test_dsa(_TailFakeSession(raw), vec_id, vec)
    assert exc_info.value.rv == int(CKR_SESSION_HANDLE_INVALID)
    assert order == ["import", "verify", "destroy", "info"]
    assert raw.calls == [("C_GetSessionInfo", SESSION_HANDLE)]
