"""Meta-test configuration for pkcs11-check's own test suite."""

from __future__ import annotations

import argparse
import functools
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from _pytest.skipping import xfailed_key

from pkcs11_check.core.test_selection import get_testcases_root
from pkcs11_check.testcases.acvp import acvp_loader
from pkcs11_check.testcases.data import ACVP_DIR, WYCHEPROOF_DIR
from tests._ci_parts import (  # noqa: F401 -- pytest finds these hooks by name
    pytest_addoption_ci_part,
    pytest_collection_modifyitems_ci_part,
    pytest_configure_ci_part,
    pytest_report_header_ci_part,
    pytest_terminal_summary_ci_part,
    pytest_testnodedown_ci_part,
)
from tests._fake_keys import give_fake_keys_a_size
from tests._lost_worker_guard import (  # noqa: F401 -- pytest finds these hooks by name
    pytest_configure_node_lost_worker,
    pytest_sessionfinish_lost_worker,
    pytest_sessionfinish_worker_error,
    pytest_terminal_summary_lost_worker,
    pytest_testnodedown_lost_worker,
    pytest_testnodeready_lost_worker,
    pytest_unconfigure_worker_error,
)
from tests._stack_dump import (  # noqa: F401 -- pytest finds these hooks by name
    pytest_configure_stack_dump,
    pytest_runtest_protocol_stack_dump,
    pytest_unconfigure_stack_dump,
)
from tests._worker_temp import use_own_temp_root

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from _pytest.terminal import TerminalReporter

_CHECKOUT = Path(__file__).resolve().parents[1]

use_own_temp_root()

# Sentinel-value simulation: inert unless PKCS11_CHECK_SIM_LLP64=1. Applied at
# conftest load, before any test module is collected, so import-time skipif
# conditions see the collapsed sentinel. Value-level only (Python ints), never
# an LLP64 ABI proof -- see tests/_llp64_sim_plugin.py.
_SIM_LLP64 = os.environ.get("PKCS11_CHECK_SIM_LLP64") == "1"
if _SIM_LLP64:
    from tests._llp64_sim_plugin import apply_sim_patch as _apply_sim_patch
    from tests._llp64_sim_plugin import (
        patch_collected_modules as _patch_collected_modules,
    )

    _apply_sim_patch()

if not ACVP_DIR.exists():
    # The ACVP test files skip themselves as a whole then, and with them every file here that
    # imports one. Without that they load no vectors, and most tests here bring their own.
    acvp_loader.ACVP_AVAILABLE = True


@pytest.hookimpl(wrapper=True)
def pytest_make_collect_report(collector: pytest.Collector) -> Any:
    """In CI a file that skips itself as a whole is an error: none of its tests has run."""
    report = yield
    if report.skipped and isinstance(collector, pytest.Module) and "GITHUB_ACTIONS" in os.environ:
        report.outcome = "failed"
        report.longrepr = f"{collector.nodeid} skipped itself as a whole: {report.longrepr}"
    return report


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--empty-data-meta-child", action="store_true", help=argparse.SUPPRESS)


@pytest.hookimpl(tryfirst=True, specname="pytest_configure")
def pytest_configure_empty_data_child(config: pytest.Config) -> None:
    """Only the fixed empty-data child ignores these three outer selectors."""
    if not config.getoption("--empty-data-meta-child"):
        return
    if config.getoption("collectonly"):
        raise pytest.UsageError("empty-data gate requires execution, not collection")
    for option in ("keyword", "markexpr", "deselect"):
        if not hasattr(config.option, option):
            raise pytest.UsageError(f"empty-data gate needs pytest option {option!r}")
    config.option.keyword = ""
    config.option.markexpr = ""
    config.option.deselect = []


@pytest.fixture
def isolated_collection_args(tmp_path: Path) -> list[str]:
    """Bound synthetic discovery without passing cwd, which would disable caching."""
    # Do not let a shared parent change the root or introduce unrelated
    # temporary entries. Preserve the opposite-drive absolute ID exercise.
    cwd = Path.cwd()
    root = tmp_path if cwd.drive.lower() == tmp_path.drive.lower() else cwd
    return ["--rootdir", str(root), "--confcutdir", str(tmp_path)]


@pytest.fixture
def classification_report_plugin_enabled() -> None:
    """Opt a meta-test into exercising the live classification report hook."""


@pytest.fixture(autouse=True)
def _pin_counters_flush_exact(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin counter snapshots to K=1 unless a test says otherwise.

    The product default cadence is batched (K=20); behavior tests
    pin exact snapshots so crash/kill/count assertions stay
    deterministic. Tests that exercise the knob (or the default
    itself) set or delete the variable explicitly, which wins
    over this setdefault pin. Resets the cached cadence so the
    pin takes effect even after a test that resolved another K.
    """
    from pkcs11_check.core import _counters_durability as durability
    from pkcs11_check.core import call_counters

    if durability.COUNTERS_FLUSH_K_ENV not in os.environ:
        monkeypatch.setenv(durability.COUNTERS_FLUSH_K_ENV, "1")
    call_counters.reset_for_tests()


#: What the vector files remember of the module: a curve or a kind of key that it does not take.
#: The next own test would be skipped, with "not supported (cached)".
_VECTOR_MEMORIES = (
    "_CURVE_BINDING_DEFECTS",
    "_IMPORTED_CURVE_OIDS",
    "_ONE_ATTRIBUTE_CONTROL",
    "_RAW_EK_IMPORT_OK",
    "_RAW_EK_REFUSAL",
    "_REFUSED_RSA_KEYS",
    "_UNSUPPORTED_CURVES",
    "_UNSUPPORTED_CURVE_OIDS",
    "_UNSUPPORTED_HMAC_KEYS",
)


@pytest.fixture(autouse=True)
def _every_fake_module_is_new() -> None:
    """What one test's fake module accepted says nothing about the next one."""
    from pkcs11_check.raw import (
        key_login,
        known_state,
        nonce_units,
        operations,
        recipes,
        rv,
        shared_objects,
        without_login,
        write_protection,
    )
    from pkcs11_check.testcases._announced_sizes import reset_announced_curves
    from pkcs11_check.testcases._block_cipher import reset_block_cipher_choice
    from pkcs11_check.testcases._import_negotiation import reset_import_negotiation_cache
    from pkcs11_check.testcases._key_pairs import reset_key_pair_cache
    from pkcs11_check.testcases._usable_sizes import reset_usable_sizes
    from pkcs11_check.testcases._well_formed import reset_well_formed_cache

    known_state.forget_everything()
    write_protection.forget_everything()
    without_login.forget_everything()
    key_login.forget_everything()
    nonce_units.forget_the_unit()
    recipes.consume_session_reopen_request()
    rv.ever_accepted.clear()
    rv.refused_mechanisms.clear()
    rv.unsupported_functions.clear()
    rv.general_errors.clear()
    rv.calls_of_test.clear()
    rv.mechanisms_of_test.clear()
    rv.worked_in.clear()
    rv.most_data.clear()
    rv.last_call.may_be_wrong = False
    rv.last_call.seen = rv.last_call.work = None
    operations.forget_operations()
    rv.share_requests(None)
    shared_objects.share_objects(None)
    shared_objects.forget_told_objects()  # a value that was given counts as in use
    reset_announced_curves()
    reset_import_negotiation_cache()
    reset_key_pair_cache()
    reset_block_cipher_choice()
    reset_usable_sizes()
    reset_well_formed_cache()
    v30 = sys.modules.get("pkcs11_check.testcases.test_v30_session")
    if v30 is not None:
        v30._EMPTY_NAME_REFUSED = None
    chains = sys.modules.get("pkcs11_check.testcases.acvp.aes.base_runner_simple")
    if chains is not None:
        chains.reset_multipart_faults()
    for name, module in list(sys.modules.items()):
        if name.startswith("pkcs11_check.testcases.wycheproof.test_"):
            for memory in _VECTOR_MEMORIES:
                getattr(module, memory, set()).clear()


@pytest.fixture
def monkeypatch(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """The one of pytest, but the keys of a fake generator have a size: see `_fake_keys`."""
    give_fake_keys_a_size(monkeypatch)
    return monkeypatch


@pytest.fixture
def usual_sizes(_every_fake_module_is_new: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """The token has keys of the usual sizes, and a refusal is never about the size."""
    from pkcs11_check.testcases import _usable_sizes as sizes

    for kind, size in (
        (sizes.AES, 128),
        (sizes.AES, 256),
        (sizes.RSA, 2048),
        (sizes.EC, "secp256r1"),
    ):
        sizes.remember_size(kind, size, 0, "an earlier test")
    monkeypatch.setattr(sizes, "_order", lambda _request, usual: [usual])


@pytest.fixture(autouse=True)
def _keep_run_state_out_of_the_checkout(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """Fail a test that runs ``pkcs11-check test`` on the checkout's own state files.

    The default state and result paths are relative. Two tests that use them from the
    checkout at the same time contend for one run guard, and the second is refused, as it
    must be. ``monkeypatch.chdir(tmp_path)`` gives a test its own.

    The refusal is repeated at the end: a CLI runner turns the first one into an exit code,
    and a test may ignore that. A test that expects the refusal takes it from the list.
    """
    from pkcs11_check.core import _run_guard

    guard_path_for = _run_guard.guard_path_for
    refused: list[str] = []

    def checked(target: Path) -> Path:
        guard = guard_path_for(target)
        if guard.parent == _CHECKOUT:
            refused.append(
                f"{target} is run state in the checkout; use monkeypatch.chdir(tmp_path)"
            )
            raise AssertionError(refused[-1])
        return guard

    monkeypatch.setattr(_run_guard, "guard_path_for", checked)
    yield refused
    assert not refused, refused[0]


@pytest.fixture(autouse=True)
def _isolate_meta_test_classifications(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[None]:
    """Keep helper-unit classifications from rewriting their outer meta-test result.

    Most tests in this directory call product helpers directly and assert the
    terminating exception and recorded classification.  Those records describe the
    simulated provider action, not the surrounding meta-test.  Integration tests opt
    into the live hook with ``classification_report_plugin_enabled``.
    """
    import pkcs11_check.plugin as plugin_mod
    from pkcs11_check import classification

    classification.clear()
    if "classification_report_plugin_enabled" not in request.fixturenames:
        monkeypatch.setattr(
            plugin_mod,
            "_attach_classification_to_report",
            lambda *args, **kwargs: None,
        )
    yield
    classification.clear()


# Meta-tests that load downloaded Wycheproof/ACVP/CCTV vectors. When fetch-data
# has not populated the vendor data dir (e.g. CI), these have no vectors to read
# and would raise FileNotFoundError/StopIteration/IndexError or assert on empty
# data. Skip them instead -- missing optional test data is an acceptable skip
# (unlike a module crash or a wrong return code, which must always surface).
#
# A missing directory skips the module, except in mixed suites: there only
# cases marked ``mixed_module_vectors`` load vendor vectors, while the other
# cases exercise the classifier against local doubles and must still run.
# Completeness is enforced by tests/test_no_data_skip_guard.py, which
# reproduces the no-data condition so a newly added vector-dependent file
# that forgets to register here is caught locally rather than only in CI.
_MIXED_VECTOR_MODULES: dict[str, tuple[Path, ...]] = {
    # Batch 3b's RFC 6979 inputs are embedded, not read from CCTV_DIR.
    "test_import_skip_xfail_batch3a.py": (WYCHEPROOF_DIR,),
    "test_import_skip_xfail_batch3b.py": (WYCHEPROOF_DIR,),
    # Raw-PSS leg: digest/wiring pins run without vendor data; the
    # corpus-shape pins carry the mixed_module_vectors marker.
    "test_rsa_pss_raw_leg.py": (WYCHEPROOF_DIR,),
    "test_acvp_eddsa_keyver_classification.py": (ACVP_DIR,),
    "test_acvp_gcm_siv_decrypt_guards.py": (ACVP_DIR,),
    "test_acvp_keygen_duplicate_guards.py": (ACVP_DIR,),
    "test_acvp_mldsa_mechanism_resolution.py": (ACVP_DIR,),
    "test_acvp_xts_loader.py": (ACVP_DIR,),
    "test_mldsa_signatures_are_verified.py": (ACVP_DIR,),
}
_VECTOR_DEPENDENT_MODULES: dict[str, tuple[Path, ...]] = {
    "test_acvp_ecdh_loader.py": (WYCHEPROOF_DIR,),
    "test_acvp_rsa_pss_loader.py": (ACVP_DIR,),
    "test_split_vector_order.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_dsa_loader.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_ecdh_guards.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_ed25519_loader.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_generic_guards.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_aes_mac_guards.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_chacha_guards.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_rsa_loader.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_rsa_oaep_import_classification.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_rsa_siggen_runtime_classification.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_signature_duplicate_guards.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_xdh_guards.py": (WYCHEPROOF_DIR,),
    # Registered 2026-06-17: these load vendor vectors but were not listed, so
    # they failed in CI (no fetch-data) instead of skipping. See the guard test.
    **_MIXED_VECTOR_MODULES,
    "test_wycheproof_kryoptic_classification.py": (WYCHEPROOF_DIR,),
    "test_wycheproof_provenance.py": (WYCHEPROOF_DIR,),
}

#: Fixed reason shape for missing-data skips, shared by the marker producer
#: below and the terminal-summary reader (which re-recognizes it).
_VECTOR_REASON_PREFIX = "vector data not fetched: "
_VECTOR_REASON_SUFFIX = " (run fetch-data)"
_TESTS_DIR = Path(__file__).resolve().parent
_TESTCASES = get_testcases_root().resolve()


@functools.cache
def _name_in_tests(path: str) -> str:
    """The path of a test file below ``tests/``: the key of the tables above."""
    resolved = Path(path).resolve()
    return resolved.relative_to(_TESTS_DIR).as_posix() if _TESTS_DIR in resolved.parents else path


@pytest.hookimpl(specname="pytest_configure")
def pytest_configure_mixed_module_vectors(config: pytest.Config) -> None:
    """Register the mixed-module marker for cases that load vendor vectors."""
    config.addinivalue_line(
        "markers",
        "mixed_module_vectors: this case loads vendor vectors in a mixed module",
    )


def _find_mock_module() -> str | None:
    """Return the path to pkcs11-mock.so if discoverable, otherwise None.

    Search order:
    1. P11TEST_MOCK_MODULE env override (CI / developer explicit path).
    2. Standard cache location built by the test-setup makefile.
    3. Additional well-known locations (distro packages, Docker builds).
    """
    candidates = [
        os.environ.get("P11TEST_MOCK_MODULE"),
        str(Path.home() / ".cache" / "pkcs11-check-test" / "pkcs11-mock.so"),
        "/tmp/pkcs11-mock-build/pkcs11-mock.so",  # noqa: S108 -- test temp path only
        "/usr/lib/pkcs11/pkcs11-mock.so",
        "/usr/lib64/libpkcs11-mock.so",
        "/opt/pkcs11_mock/libpkcs11_mock.so",
    ]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


@pytest.fixture(scope="session")
def mock_module_path() -> str:
    """Pytest fixture: absolute path to pkcs11-mock.so.

    Skips the test (not fails) when the mock shared library is not installed.
    Build from upstream (https://github.com/Pkcs11Interop/pkcs11-mock) and set
    P11TEST_MOCK_MODULE=/path/to/pkcs11-mock.so to make it discoverable.
    """
    path = _find_mock_module()
    if path is None:
        pytest.skip(
            "pkcs11-mock.so not found; build from upstream"
            " (https://github.com/Pkcs11Interop/pkcs11-mock)"
            " and set P11TEST_MOCK_MODULE=/path/to/pkcs11-mock.so"
        )
    return path


def pytest_collection_modifyitems(config: pytest.Config, items: Iterable[pytest.Item]) -> None:
    """Skip vector-dependent meta-tests when any required data dir is not fetched."""
    if _SIM_LLP64:
        _patch_collected_modules(list(items))
    for item in items:
        module_name = _name_in_tests(str(item.fspath))
        required = _VECTOR_DEPENDENT_MODULES.get(module_name)
        if required is None:
            continue
        if (
            module_name in _MIXED_VECTOR_MODULES
            and item.get_closest_marker("mixed_module_vectors") is None
        ):
            # Mixed suite: only marked cases load vendor vectors; the rest
            # exercise the classifier against local doubles and must run.
            continue
        missing = [d for d in required if not d.exists()]
        if missing:
            reason = ", ".join(str(d) for d in missing)
            item.add_marker(
                pytest.mark.skip(reason=f"{_VECTOR_REASON_PREFIX}{reason}{_VECTOR_REASON_SUFFIX}")
            )


def pytest_terminal_summary(
    terminalreporter: TerminalReporter,
    exitstatus: int,
    config: pytest.Config,
) -> None:
    """Warn about executed missing-data skips, not about collection marks.

    Collection marks predate deselection (a ``-k`` filter or ``--collect-only``
    still leaves them behind) and never cross the xdist worker boundary, so a
    mark count is the wrong signal. Instead this scans the session's final
    skipped setup reports for the missing-data reason shape and counts skip
    occurrences and distinct modules. The warning stays advisory: selection,
    exit status, and provider behavior are untouched. See docs/releasing.md
    for the release-gate requirement this backs.
    """
    modules: set[str] = set()
    skips = 0
    for report in terminalreporter.getreports("skipped"):
        if getattr(report, "when", None) != "setup" or hasattr(report, "wasxfail"):
            continue
        detail = report.longrepr
        # A skip renders as a tuple locally, but may arrive as a list after
        # worker transport; either way it is a 3-part (file, line, reason).
        if not isinstance(detail, (tuple, list)) or len(detail) != 3:
            continue
        message = detail[2]
        if not isinstance(message, str) or not message.endswith(_VECTOR_REASON_SUFFIX):
            continue
        if not message.removeprefix("Skipped: ").startswith(_VECTOR_REASON_PREFIX):
            continue
        path = report.nodeid.partition("::")[0]
        if _name_in_tests(str(config.rootpath / path)) not in _VECTOR_DEPENDENT_MODULES:
            continue
        skips += 1
        modules.add(path)
    if not skips:
        return
    terminalreporter.write_sep("=", "vector data coverage", yellow=True)
    terminalreporter.write_line(
        f"{skips} meta-test skip{'s' if skips != 1 else ''} in "
        f"{len(modules)} module{'s' if len(modules) != 1 else ''}: "
        "vector data not fetched. This run is NOT release-grade. "
        "Run `pkcs11-check fetch-data` and re-run before treating results as "
        "release evidence; see docs/releasing.md.",
        yellow=True,
    )


def _is_about_vectors(reason: str) -> bool:
    return reason.removeprefix("Skipped: ").startswith(_VECTOR_REASON_PREFIX)


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]) -> Any:
    """Fail a meta-test that ended early by mistake: it has checked nothing.

    That is an "xfailed" without an xfail marker, or a skip that comes from the code under test.
    Without the downloaded vectors that code may skip.
    """
    report = yield
    marked = item.stash.get(xfailed_key, None)  # only a marker whose condition holds
    called = call.excinfo is not None and call.excinfo.errisinstance(pytest.xfail.Exception)
    expected = marked is not None and not (called and marked.raises)
    if report.skipped and hasattr(report, "wasxfail") and not expected:
        report.outcome = "failed"
        report.longrepr = f"unexpected xfail, catch and compare it: {report.wasxfail}"
        del report.wasxfail
    elif report.skipped and report.when == "call" and isinstance(report.longrepr, tuple):
        path, _line, reason = report.longrepr
        if Path(path).is_relative_to(_TESTCASES) and not _is_about_vectors(reason):
            report.outcome = "failed"
            report.longrepr = f"unexpected skip in {Path(path).name}, check it or repair: {reason}"
    return report


# Taken here, because some tests replace pytest.skip.
_SKIP_OR_XFAIL = (pytest.skip.Exception, pytest.xfail.Exception)


@pytest.hookimpl(wrapper=True)
def pytest_pyfunc_call(pyfuncitem: pytest.Function) -> Any:
    """Fail a test of a file with ``NO_SKIP_OR_XFAIL = True`` that skips or xfails.

    Such a test runs a provider test with a scripted module. When that one starts to skip or
    xfail by mistake, the exception would end the outer test too, and the run would be green.
    """
    try:
        return (yield)
    except _SKIP_OR_XFAIL as outcome:
        if getattr(pyfuncitem.module, "NO_SKIP_OR_XFAIL", False):
            raise AssertionError(f"unexpected {type(outcome).__name__}: {outcome}") from outcome
        raise
