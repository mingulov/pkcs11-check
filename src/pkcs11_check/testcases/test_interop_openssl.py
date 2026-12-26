"""OpenSSL pkcs11-provider and p11-kit interop tests.

Tests that real OpenSSL operations work through the pkcs11 provider,
catching bugs such as segfault-on-decrypt and exit-crash issues found in some modules.
Also tests the module through the p11-kit proxy.

Requires: pkcs11-provider package, p11-kit
Runs in subprocess to avoid crash contamination.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import CKR_OK
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.conftest import assert_correct

pytestmark = [pytest.mark.interop, pytest.mark.stress]


_PKCS11_PROVIDER_PATHS = [
    "/usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so",  # Debian x86_64
    "/usr/lib64/ossl-modules/pkcs11.so",  # Fedora/RHEL x86_64
    "/usr/lib/ossl-modules/pkcs11.so",  # Fedora multilib
]

_P11KIT_PROXY_PATHS = [
    "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so",  # Debian x86_64
    "/usr/lib64/p11-kit-proxy.so",  # Fedora/RHEL x86_64
    "/usr/lib/p11-kit-proxy.so",  # Fedora multilib
]


def _find_lib(candidates: list[str]) -> Path | None:
    """Find the first existing library path from candidates."""
    for c in candidates:
        p = Path(c)
        if p.exists():
            return p
    return None


def _have_pkcs11_provider() -> bool:
    """Check if OpenSSL pkcs11-provider is installed."""
    return _find_lib(_PKCS11_PROVIDER_PATHS) is not None


def _have_p11kit() -> bool:
    """Check if p11-kit proxy is installed."""
    return _find_lib(_P11KIT_PROXY_PATHS) is not None


def _require_openssl() -> str:
    """Return the OpenSSL executable path or skip when it is unavailable."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl binary not on PATH")
    return openssl


_EXTERNAL_TOOL_INTEROP_ENV = "P11TEST_ENABLE_EXTERNAL_TOOL_INTEROP"


def _external_tool_interop_enabled() -> bool:
    """Whether foreign-binary interop tests may spawn external tools.

    External tools (`p11-kit`, `openssl`) make provider calls no
    framework channel can see, so their tests run only under explicit
    operator opt-in; default runs exclude this source of out-of-scope
    traffic. Only the exact value ``"1"`` enables; anything else
    (including garbage) reads disabled.
    """
    return os.environ.get(_EXTERNAL_TOOL_INTEROP_ENV) == "1"


def _require_opt_in(what: str) -> None:
    if not _external_tool_interop_enabled():
        pytest.skip(
            f"external-tool interop disabled (set {_EXTERNAL_TOOL_INTEROP_ENV}=1 to {what})"
        )


def _run(
    cmd: list[str],
    env: dict[str, str] | None = None,
    timeout: int | None = None,
    input_text: str | None = None,
) -> tuple[int, str, str]:
    """Run a command with argv isolation, return (exitcode, stdout, stderr)."""
    _require_opt_in("run foreign binaries")
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    r = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        # Same class as F18: tool output may carry non-UTF-8 provider bytes.
        errors="replace",
        timeout=timeout,
        env=full_env,
        input=input_text,
    )
    return r.returncode, r.stdout, r.stderr


def _fail_if_crashed(rc: int, err: str, what: str) -> None:
    """Fail if a signal ended a foreign program."""
    if rc < 0:
        fail_as(
            "crash",
            label=what,
            summary=f"{what} was ended by signal {-rc}: {err[-300:]}",
        )


def _use_provider(openssl: str, module: str) -> dict[str, str]:
    """The environment for the pkcs11-provider. Skip if openssl cannot load it."""
    if not _have_pkcs11_provider():
        pytest.skip("pkcs11-provider not installed")
    env = {"PKCS11_PROVIDER_MODULE": module}
    rc, _out, err = _run([openssl, "list", "-providers", "-provider", "pkcs11"], env=env)
    _fail_if_crashed(rc, err, "openssl list with the pkcs11-provider")
    if rc != 0:
        pytest.skip(f"openssl cannot load the pkcs11-provider: {err[-300:]}")
    return env


@contextlib.contextmanager
def _only_this_module(module: str) -> Iterator[None]:
    """Let p11-kit, in every process that starts in the block, know only ``module``."""
    with tempfile.TemporaryDirectory(prefix="pkcs11_check_p11kit_") as folder:
        config = Path(folder) / "pkcs11"
        (config / "modules").mkdir(parents=True)
        (config / "pkcs11.conf").write_text("user-config: only\n", encoding="utf-8")
        (config / "modules" / "checked.module").write_text(
            f"module: {module}\ncritical: yes\n", encoding="utf-8"
        )
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": folder}):
            yield


def _list_through_p11kit(module: str) -> None:
    """Skip if p11-kit does not use ``module``, and judge it if it cannot start it."""
    _require_opt_in("run foreign binaries")
    if shutil.which("p11-kit") is None:
        pytest.skip("p11-kit binary not on PATH")
    rc, out, err = _run(["p11-kit", "list-modules"])
    _fail_if_crashed(rc, err, "p11-kit list-modules")
    if rc != 0:
        xfail_as(
            "not_operational",
            label="p11-kit list-modules",
            summary=f"p11-kit cannot start the module (exit code {rc}): {err[-300:]}",
        )
    if module not in out:
        pytest.skip("p11-kit does not use the configuration of the test, so not the module either")


class TestOpenSSLPkcs11Provider:
    """OpenSSL pkcs11-provider interop (task 7.17)."""

    def test_provider_loads(self, p11_config: Any) -> None:
        """OpenSSL lists the pkcs11-provider with the module, without a crash."""
        _use_provider(_require_openssl(), str(p11_config.module))

    def test_openssl_dgst_via_pkcs11(self, p11_config: Any, p11_raw_session: Any) -> None:
        """OpenSSL gets the right SHA-256 digest from the module, through the pkcs11-provider."""
        openssl = _require_openssl()
        env = _use_provider(openssl, str(p11_config.module))
        if not p11_raw_session.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        rc, out, err = _run(
            [openssl, "dgst", "-sha256", "-provider", "pkcs11", "-provider", "default"]
            + ["-propquery", "provider=pkcs11"],
            env=env,
            input_text="test",
        )
        _fail_if_crashed(rc, err, "openssl dgst with the pkcs11-provider")
        if rc != 0:
            xfail_as(
                "not_operational",
                label="SHA-256 through the pkcs11-provider",
                mechanism="CKM_SHA256",
                summary=f"openssl got no SHA-256 from the module: {err[-300:]}",
            )
        assert_correct(
            actual=(out.split() or [""])[-1].lower(),
            expected=hashlib.sha256(b"test").hexdigest(),
            label="SHA-256 through the pkcs11-provider",
            operation="C_Digest",
            mechanism="CKM_SHA256",
        )

    def test_openssl_genrsa_no_crash(self, p11_config: Any) -> None:
        """OpenSSL makes an RSA key while the pkcs11-provider for the module is loaded.

        A provider that crashes on the way, or when the program ends, is the finding. The key
        is one of OpenSSL: a key of the token could stay there.
        """
        openssl = _require_openssl()
        env = _use_provider(openssl, str(p11_config.module))
        rc, out, err = _run(
            [sys.executable, "-m", "pkcs11_check.testcases._probes.openssl_genpkey"],
            env={**env, "P11CHECK_OPENSSL_BIN": openssl},
        )
        assert_subprocess_completed(rc, out, err, context="OpenSSL genpkey subprocess wrapper")
        told = [line.removeprefix("rc=") for line in out.splitlines() if line.startswith("rc=")]
        assert told, f"no return code of openssl genpkey: {out!r}"
        _fail_if_crashed(int(told[-1]), err, "openssl genpkey with the pkcs11-provider")
        assert told[-1] == "0", f"openssl genpkey ended with {told[-1]}"


class TestP11KitProxy:
    """p11-kit proxy interop (task 7.18)."""

    def test_p11kit_proxy_exists(self) -> None:
        """p11-kit-proxy.so exists on the system."""
        if not _have_p11kit():
            pytest.skip("p11-kit not installed")

    def test_p11kit_list_modules(self, p11_config: Any) -> None:
        """p11-kit lists the module and its tokens."""
        if not _have_p11kit():
            pytest.skip("p11-kit not installed")
        module = str(p11_config.module)
        with _only_this_module(module):
            _list_through_p11kit(module)

    def test_load_module_via_p11kit(self, p11_config: Any) -> None:
        """The module starts through p11-kit-proxy and shows a token there."""
        proxy_path = _find_lib(_P11KIT_PROXY_PATHS)
        if proxy_path is None:
            pytest.skip("p11-kit not installed")
        _require_opt_in("load foreign modules")
        module = str(p11_config.module)
        with _only_this_module(module):
            _list_through_p11kit(module)
            # A process of its own: a crash there does not end this one.
            result = run_probe(
                "p11kit_proxy_load",
                {"module_path": str(proxy_path)},
                coverage="session",
                interface=getattr(p11_config, "interface", "auto"),
            )
        assert result.returncode == 0, (
            f"p11-kit proxy crashed (rc={result.returncode}): {result.stderr}"
        )
        told = dict(line.split(":", 1) for line in result.stdout.splitlines() if ":" in line)
        assert "ERROR" not in told, f"p11-kit proxy: {told['ERROR'].strip()}"
        for name, function in (("INITIALIZE", "C_Initialize"), ("SLOTS", "C_GetSlotList")):
            assert name in told, f"p11-kit proxy: no answer of {function}: {result.stdout!r}"
            rv = int(told[name].split(":")[0], 16)
            if rv != CKR_OK:
                xfail_as(
                    "not_operational",
                    label=f"{function} through the p11-kit proxy",
                    operation=function,
                    expected=(CKR_OK,),
                    actual=rv,
                    summary=f"{function} returned {ckr_name(rv)} through the p11-kit proxy",
                )
        assert int(told["SLOTS"].split(":")[1]) > 0, "p11-kit proxy: the module shows no token"
