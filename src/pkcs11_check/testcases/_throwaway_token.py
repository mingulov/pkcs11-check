"""Sacrificial-token capability, minting, reset, and child sessions (QC11).

Destructive administration (InitToken/InitPIN/SetPIN, lockout-counter burning,
PIN mutation) runs ONLY on sacrificial tokens behind the explicit three-variable
capability below, plus the ``destructive`` marker on the test. A missing
capability skips with an explicit reason; there is never a live-token fallback.

Invariant I3: nothing here reads, embeds, or forwards the configured/live PIN.
Children receive only PIN-free params; hardcoded test PINs live in the child
probe module (``_probes/token_admin.py``).
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager
from typing import Any, NamedTuple

import pytest

from pkcs11_check.core.operator_command import without_secrets
from pkcs11_check.core.target_binding import without_target_binding
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._probes.shown_tokens import read_answer
from pkcs11_check.testcases._shellcmd import shell_invocation

THROWAWAY_MODULE_ENV = "PKCS11_CHECK_THROWAWAY_MODULE"
TOKEN_MINT_CMD_ENV = "PKCS11_CHECK_TOKEN_MINT_CMD"
TOKEN_CONF_ENV_NAME = "PKCS11_CHECK_TOKEN_CONF_ENV"

ChildOutput = tuple[int, str, str]


class ThrowawayCapability(NamedTuple):
    module_path: str
    mint_cmd_template: str
    conf_env_var: str


class MintedToken(NamedTuple):
    module_path: str
    conf_path: str
    token_dir: str
    prefix: str


class ThrowawayMintError(Exception):
    """The mint command failed or produced no token config artifact."""


class ThrowawayResetError(Exception):
    """Sacrificial-token reset was refused or failed; always loud."""


def throwaway_capability() -> ThrowawayCapability | None:
    """Return the sacrificial-token capability, or None when any part is missing."""
    module_path = os.environ.get(THROWAWAY_MODULE_ENV)
    mint_cmd_template = os.environ.get(TOKEN_MINT_CMD_ENV)
    conf_env_var = os.environ.get(TOKEN_CONF_ENV_NAME)
    if not module_path or not mint_cmd_template or not conf_env_var:
        return None
    return ThrowawayCapability(
        module_path=module_path,
        mint_cmd_template=mint_cmd_template,
        conf_env_var=conf_env_var,
    )


def require_throwaway_capability() -> ThrowawayCapability:
    """Return the capability, skipping with an explicit reason when missing."""
    cap = throwaway_capability()
    if cap is None:
        pytest.skip(
            "sacrificial-token capability not configured "
            "(set PKCS11_CHECK_THROWAWAY_MODULE, PKCS11_CHECK_TOKEN_MINT_CMD "
            "and PKCS11_CHECK_TOKEN_CONF_ENV); refusing destructive admin"
        )
    return cap


def mint_throwaway_token(
    cap: ThrowawayCapability, *, prefix: str, timeout: int | None = None
) -> MintedToken:
    """Provision a disposable token; raise ThrowawayMintError on any failure.

    The operator-owned template runs under a 120s timeout (S9) so a hung
    mint command cannot hang the suite; the paths are interpolated raw
    because operator templates quote them themselves (see the
    `echo ... > "{conf_path}"` test template) -- adding `shlex.quote`
    here would double-quote and break them.
    """
    limit = stretched(120) if timeout is None else timeout
    token_dir = tempfile.mkdtemp(prefix=prefix)
    conf_path = os.path.join(token_dir, "module.conf")
    mint_cmd = cap.mint_cmd_template.format(token_dir=token_dir, conf_path=conf_path)
    # Popen + communicate + kill + wait (never subprocess.run with a
    # timeout): run() re-drains the pipes unbounded after kill() on
    # Windows, where a surviving grandchild holding them stalls the reap
    # forever. wait() cannot hang on grandchildren-held pipes (POSIX
    # run() already reaps this way; this matches it on both platforms).
    mint_proc = subprocess.Popen(
        shell_invocation(mint_cmd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=without_secrets(os.environ),
    )
    try:
        _mint_stdout, mint_stderr = mint_proc.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        mint_proc.kill()
        mint_proc.wait()
        shutil.rmtree(token_dir, ignore_errors=True)
        raise ThrowawayMintError(f"mint command timed out after {limit}s") from None
    except BaseException:
        # run() parity: Ctrl-C and any error kill the direct child instead of
        # orphaning it; the token dir is ours, so remove it before propagating.
        mint_proc.kill()
        mint_proc.wait()
        shutil.rmtree(token_dir, ignore_errors=True)
        raise
    if mint_proc.returncode != 0:
        shutil.rmtree(token_dir, ignore_errors=True)
        tail = mint_stderr.decode("utf-8", errors="replace")[-300:]
        raise ThrowawayMintError(f"mint command failed with exit {mint_proc.returncode}: {tail}")
    if not os.path.isfile(conf_path):
        shutil.rmtree(token_dir, ignore_errors=True)
        raise ThrowawayMintError(
            f"mint command succeeded but produced no conf artifact at {conf_path}"
        )
    return MintedToken(
        module_path=cap.module_path,
        conf_path=conf_path,
        token_dir=token_dir,
        prefix=prefix,
    )


def reset_throwaway_token(minted: MintedToken) -> None:
    """Destroy a minted token's directory; refuse anything outside containment."""
    real_dir = os.path.realpath(minted.token_dir)
    real_tmp = os.path.realpath(tempfile.gettempdir())
    if real_dir == real_tmp or not real_dir.startswith(real_tmp + os.sep):
        raise ThrowawayResetError(
            f"containment: refusing to reset outside the temp dir: {minted.token_dir!r}"
        )
    if os.path.basename(real_dir)[: len(minted.prefix)] != minted.prefix:
        raise ThrowawayResetError(
            f"prefix: refusing to reset {minted.token_dir!r} (expected prefix {minted.prefix!r})"
        )
    real_conf = os.path.realpath(minted.conf_path)
    if real_conf != real_dir and not real_conf.startswith(real_dir + os.sep):
        raise ThrowawayResetError(
            f"containment: conf {minted.conf_path!r} escapes {minted.token_dir!r}"
        )
    if not os.path.isdir(real_dir):
        raise ThrowawayResetError(f"token dir already gone or missing: {minted.token_dir!r}")
    try:
        shutil.rmtree(real_dir)
    except OSError as exc:
        raise ThrowawayResetError(f"reset failed for {minted.token_dir!r}: {exc}") from exc
    if os.path.exists(real_dir):
        raise ThrowawayResetError(f"reset failed for {minted.token_dir!r}: still exists")


@contextlib.contextmanager
def throwaway_token(cap: ThrowawayCapability, *, prefix: str) -> Iterator[MintedToken]:
    """Mint a sacrificial token, yield it, and reset it loudly on exit."""
    try:
        minted = mint_throwaway_token(cap, prefix=prefix)
    except ThrowawayMintError as exc:
        pytest.skip(f"sacrificial-token mint failed ({exc}); destructive legs untestable")
    try:
        yield minted
    finally:
        reset_throwaway_token(minted)


def shown_tokens(module_path: str, p11_config: Any) -> list[str] | None:
    """The tokens that the module shows now, see ``_probes.shown_tokens``."""
    result = run_probe(
        "shown_tokens",
        {"module_path": module_path},
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    return read_answer(result.returncode, result.stdout)


def _skip_if_token_of_the_user(usual: list[str] | None, now: list[str] | None) -> None:
    """``usual`` are the tokens that the module shows with the configuration of the user."""
    if usual is None or now is None:
        why = "the module does not say which tokens it shows"
    elif set(filter(None, usual)) & set(now) or (now and usual == now):
        why = "the module shows a token that it also shows without the throwaway configuration"
    else:
        return
    pytest.skip(
        f"{why}, so this may be your own token, and nothing was sent to it. Check the name in "
        f"{TOKEN_CONF_ENV_NAME} and what {TOKEN_MINT_CMD_ENV} writes"
    )


@contextlib.contextmanager
def throwaway_conf_env(
    cap: ThrowawayCapability, conf_path: str, *, p11_config: Any
) -> Iterator[None]:
    """Point the module's config env var at ``conf_path`` (config path only, never a PIN).

    Skips if the module may still show a token of the user: the name of the variable can have a
    typing error, and the tests in here initialize the first token and lock its PINs.
    """
    var = cap.conf_env_var
    had_prev = var in os.environ
    prev = os.environ.get(var)
    try:
        with without_target_binding():  # This is deliberately another token.
            usual = shown_tokens(cap.module_path, p11_config)
            os.environ[var] = conf_path
            _skip_if_token_of_the_user(usual, shown_tokens(cap.module_path, p11_config))
            yield
    finally:
        if had_prev and prev is not None:
            os.environ[var] = prev
        else:
            os.environ.pop(var, None)


SessionFactory = Callable[..., AbstractContextManager["MintedToken"]]
LaunchProbe = Callable[..., ChildOutput]


@contextlib.contextmanager
def admin_session(
    cap: ThrowawayCapability, *, prefix: str, p11_config: Any
) -> Iterator[MintedToken]:
    """Yield one freshly minted sacrificial token with its config env var pointed at it."""
    with throwaway_token(cap, prefix=prefix) as minted:
        with throwaway_conf_env(cap, minted.conf_path, p11_config=p11_config):
            yield minted


def launch_admin_probe(
    minted: MintedToken,
    probe: str,
    params: Mapping[str, Any],
    *,
    p11_config: Any,
    timeout: int | None = None,
) -> ChildOutput:
    """Run one child probe against a minted token (fake-first seam for orchestration)."""
    merged = {"module_path": minted.module_path, "probe": probe, **params}
    result = run_probe(
        "token_admin",
        merged,
        timeout=timeout,
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    return result.returncode, result.stdout.strip(), result.stderr.strip()
