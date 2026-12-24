"""Regression test for catalog §F Timing tests: ECDSA timing-variance heuristic must be
informational (xfail), not a hard fail.

Timing-leak detection over 100 ECDSA P-256 signatures is environment-sensitive:
OS scheduling jitter alone moves mean and standard deviation far apart on shared
CI runners or under load, so the check looks at the middle half of the times.
Real Minerva-class attacks (CVE-2019-13627, CVE-2023-6135) need thousands of
signatures plus a bimodal-distribution statistical analysis -- a wide spread over
100 ops is a *flag for further investigation*, not proof of a leak.

Per the project classification model + the catalog F entry, this is
PKCS11-CHECK: make non-gating / informational. The test should record
the high-variance event (so it is not hidden) and ``xfail``, leaving a
real leak to surface either via the dedicated multi-signature Minerva
suites or via a manual rerun.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.testcases.security import test_cve_regression as tcr


class _ScriptedPerfCounter:
    """time.perf_counter() stub producing a scripted (start,stop) pair stream.

    Given an iterable of *elapsed* durations, returns 0, d0, d0, d0+d1, ... so
    a ``stop - start`` call sees exactly the next scripted elapsed value.
    """

    def __init__(self, elapsed: list[float]) -> None:
        self._stream = iter(_pair_stream(elapsed))

    def __call__(self) -> float:
        return next(self._stream)


def _pair_stream(elapsed: list[float]) -> list[float]:
    out: list[float] = []
    t = 0.0
    for d in elapsed:
        out.append(t)
        t += d
        out.append(t)
        # leave t at the stop value so the next start picks up from here
    return out


def _stub_session(monkeypatch: Any) -> SimpleNamespace:
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    monkeypatch.setattr(tcr, "gen_ec_keypair", lambda *_a, **_kw: (10, 11))
    monkeypatch.setattr(tcr, "sign_single", lambda *_a, **_kw: b"sig")
    monkeypatch.setattr(tcr, "destroy_quietly", lambda *_a, **_kw: None)
    return rs


def _runs(monkeypatch: Any, elapsed: list[float]) -> None:
    rs = _stub_session(monkeypatch)
    monkeypatch.setattr("time.perf_counter", _ScriptedPerfCounter(elapsed))
    tcr.TestECDSATimingBasic().test_ecdsa_timing_variance(rs)


@pytest.mark.parametrize(
    "elapsed",
    [
        [1e-4] * 100,
        [1e-4] * 50 + [1.0] + [1e-4] * 49,
        # A correct module on a busy machine: it lost the processor in every fifth call.
        [1e-4, 2e-4, 1.5e-4, 1.3e-4, 5e-3] * 20,
    ],
    ids=["constant", "one pause of 1 s", "busy machine"],
)
def test_ecdsa_timing_of_a_correct_module_passes(monkeypatch: Any, elapsed: list[float]) -> None:
    try:
        _runs(monkeypatch, elapsed)
    except pytest.xfail.Exception as exc:
        pytest.fail(f"blamed the module: {exc}")


@pytest.mark.parametrize("slow", [1e-3, 1e-1])
def test_ecdsa_timing_that_varies_is_xfail_not_fail(monkeypatch: Any, slow: float) -> None:
    """Two very different times must be classified as xfail (informational), not a hard fail."""
    with pytest.raises(pytest.xfail.Exception):
        _runs(monkeypatch, [1e-6, 1e-6, slow, 1e-6, slow] * 20)
