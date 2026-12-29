"""Per-key configuration layer truth for the ``test`` command (H-10).

``docs/configuration.md`` used to promise CLI > env > TOML > defaults for
every key, but for most keys the lower layers can never take effect: ``test``
always emits ``--slot``/``--interface`` (so env/TOML never apply), ``--module``
is required (so TOML ``module`` is dead), several keys have no readers at all.
The v0.2.1 fix is docs-true, not code-true: this table is the single source of
truth for which layers actually apply per key, and it drives both the
"setting ignored" warnings and ``test --show-config``. The docs table mirrors
it; full CLI-default-aware merging is deferred to v0.3+.

Scope note: this describes the ``test`` command. The direct-pytest path (no
``test`` wrapper) falls through to env/TOML for ``slot``/``interface`` when the
matching ``--p11-*`` options are omitted, because the fixtures only forward
explicit values.
"""

from __future__ import annotations

import difflib
import re
import tomllib
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from pkcs11_check.config import (
    TOML_FILENAME,
    ConfigurationError,
    Environment,
    P11TestConfig,
)

_PREFIX = "P11TEST_"


@dataclass(frozen=True)
class ConfigKeyTruth:
    """Which layers actually apply for one setting under ``test``."""

    key: str
    cli_flag: str | None
    live: tuple[str, ...] = ()
    cli_default: Any = None
    dead_note: str = ""
    default_display: str | None = None
    secret: bool = False

    @property
    def env_var(self) -> str:
        return _PREFIX + self.key.upper()


TEST_LAYER_TRUTH: tuple[ConfigKeyTruth, ...] = (
    ConfigKeyTruth("module", "--module", ("cli",), None, "only --module applies (required flag)"),
    ConfigKeyTruth("slot", "--slot", ("cli",), 0, "only --slot applies"),
    ConfigKeyTruth("pin", "--pin", ("cli", "env", "toml"), None, secret=True),
    ConfigKeyTruth("so_pin", "--so-pin", ("cli", "env", "toml"), None, secret=True),
    ConfigKeyTruth("other_slot", "--other-slot", ("cli", "env", "toml"), None),
    ConfigKeyTruth("other_pin", None, ("env", "toml"), None, secret=True),
    ConfigKeyTruth("other_so_pin", None, ("env", "toml"), None, secret=True),
    ConfigKeyTruth("interface", "--interface", ("cli",), "auto", "only --interface applies"),
    ConfigKeyTruth(
        "timeout_operation",
        None,
        (),
        None,
        "there is no reader (per-operation timeouts are unimplemented)",
    ),
    ConfigKeyTruth("timeout_test", None, (), None, "there is no reader (live knob: --timeout)"),
    ConfigKeyTruth("time_factor", "--time-factor", ("cli", "env", "toml"), 1.0),
    ConfigKeyTruth("destructive", "--destructive", ("cli",), False, "only --destructive applies"),
    ConfigKeyTruth("watch_memory", None, ("env", "toml"), True),
    ConfigKeyTruth("unload_module", None, ("env", "toml"), True),
    ConfigKeyTruth("stress_seconds", None, ("env", "toml"), 0),
    ConfigKeyTruth("idle_seconds", None, ("env", "toml"), 0),
    ConfigKeyTruth("lost_connection_cmd", None, ("env", "toml"), None),
    ConfigKeyTruth("restore_connection_cmd", None, ("env", "toml"), None),
    ConfigKeyTruth("max_sessions", None, (), None, "there is no reader"),
    ConfigKeyTruth("skip_unsupported", None, (), None, "it is locked on and cannot be disabled"),
    ConfigKeyTruth(
        "log_level", "--log-level", ("cli",), "INFO", "only the global --log-level applies"
    ),
    ConfigKeyTruth("output", "--output", ("cli",), "rich", "only --output applies"),
    ConfigKeyTruth(
        "disabled_tests_file",
        None,
        ("env", "toml"),
        None,
        "",
        default_display="auto-discover",
    ),
    ConfigKeyTruth("isolation", "--isolation", ("cli", "env", "toml"), "auto"),
    ConfigKeyTruth("resume", "--resume", ("cli", "env", "toml"), False),
    ConfigKeyTruth("stop_on_failure", "--stop-on-failure", ("cli", "env", "toml"), False),
    ConfigKeyTruth(
        "state_file", "--state-file", ("cli", "env", "toml"), ".pkcs11-check-isolation-state.json"
    ),
    ConfigKeyTruth(
        "policy_file",
        "--policy-file",
        ("cli", "env", "toml"),
        ".pkcs11-check-isolation-policy.json",
    ),
    ConfigKeyTruth("max_crashes_per_file", "--max-crashes-per-file", ("cli", "env", "toml"), 10),
    ConfigKeyTruth("rv_trace", "--rv-trace", ("cli", "env", "toml"), False),
    ConfigKeyTruth("rv_trace_compact", "--rv-trace-compact", ("cli", "env", "toml"), None),
    ConfigKeyTruth("key_inject", "--key-inject", ("cli", "env", "toml"), "off"),
    ConfigKeyTruth("wrap_key_source", "--wrap-key-source", ("cli", "env", "toml"), "bootstrap"),
    ConfigKeyTruth("wrap_key_label", "--wrap-key-label", ("cli", "env", "toml"), None),
    ConfigKeyTruth("wrap_key_handle", "--wrap-key-handle", ("cli", "env", "toml"), None),
    ConfigKeyTruth("wrap_key_value", "--wrap-key-value", ("cli", "env", "toml"), None, secret=True),
    ConfigKeyTruth("wrap_mech", "--wrap-mech", ("cli", "env", "toml"), None),
    ConfigKeyTruth("wrap_rsa_bits", "--wrap-rsa-bits", ("cli", "env", "toml"), 2048),
    ConfigKeyTruth("wrap_oaep_hash", "--wrap-oaep-hash", ("cli", "env", "toml"), "auto"),
    ConfigKeyTruth(
        "allow_external_provision", "--allow-external-provision", ("cli", "env", "toml"), False
    ),
    ConfigKeyTruth(
        "external_provision_cmd", "--external-provision-cmd", ("cli", "env", "toml"), None
    ),
)


#: Variables with the prefix that are no settings of `P11TestConfig`.
OTHER_VARIABLES = frozenset(
    {
        "P11TEST_RECOVER_CMD",  # --recover-cmd reads it
        "P11TEST_ENABLE_EXTERNAL_TOOL_INTEROP",  # test_interop_openssl.py
        "P11TEST_FAULT_PROXY_SO",  # the fault-injection tests
    }
)

#: What `find_ignored_settings` also warns about, so that nobody waits for an effect.
_KNOWN_VARIABLES = frozenset(truth.env_var for truth in TEST_LAYER_TRUTH) | OTHER_VARIABLES


def load_config(module: Path | str, **given: Any) -> P11TestConfig:
    """Merge the settings: ``given`` on the command line, the environment, the TOML file.

    Every mistake is a `ConfigurationError` that names the setting and where it was set. Only the
    command line can allow destructive tests, see `TEST_LAYER_TRUTH`.
    """
    try:
        settings = P11TestConfig(module=Path(module), **given)
        return settings.model_copy(update={"destructive": bool(given.get("destructive"))})
    except ValidationError as exc:
        errors = exc.errors(include_url=False, include_context=False, include_input=False)
        text = "; ".join(_explain(error["loc"], error["msg"], given) for error in errors)
    raise ConfigurationError(text)


def load_selection_config() -> P11TestConfig:
    """The settings of a command that only selects tests, with the same check as for a run."""
    return load_config("no module")


def _unknown(key: str) -> str:
    """Say which key of the file is no setting, by its name only if that is a misspelt one.

    With the two sides of a line exchanged, the key is the PIN.
    """
    if guess := _closest(key, (each.key for each in TEST_LAYER_TRUTH)):
        return f"{TOML_FILENAME}: there is no setting `{key}`{guess}"
    try:
        text = Path(TOML_FILENAME).read_text(encoding="utf-8")
    except (OSError, ValueError):
        text = ""
    quoted = re.escape(key)
    at = re.search(rf"^[ \t]*\[*[ \t]*[\"']?{quoted}[\"']?[ \t]*[=.\]]", text, re.MULTILINE)
    where = f"line {text.count(chr(10), 0, at.start()) + 1}" if at else "one of its keys"
    return (
        f"{TOML_FILENAME}: {where} is not a setting; each line is `name = value`, without a "
        "[section], and the names are in docs/configuration.md"
    )


def _explain(location: tuple[int | str, ...], message: str, given: Mapping[str, Any]) -> str:
    message = message.removeprefix("Value error, ")
    if not location:
        return message  # about several settings, which it names
    key = str(location[0])
    truth = next((each for each in TEST_LAYER_TRUTH if each.key == key), None)
    if truth is None:
        return _unknown(key)
    message = message[:1].lower() + message[1:]
    if key in given:
        return f"{truth.cli_flag or key}: {message}"
    if key in Environment(P11TestConfig)():
        return f"{truth.env_var}: {message}"
    hint = "; put it in quotes" if message.endswith("a valid string") else ""
    return f"{TOML_FILENAME}: {key}: {message}{hint}"


def _closest(name: str, known: Iterable[str]) -> str:
    close = difflib.get_close_matches(name, sorted(known), n=1, cutoff=0.8)
    return f" (did you mean {close[0]}?)" if close else ""


def find_unknown_variables(env: Mapping[str, str], also_known: Iterable[str] = ()) -> list[str]:
    """Warning bodies for ``P11TEST_`` variables that nothing reads. Only their names."""
    known = _KNOWN_VARIABLES | {name.upper() for name in also_known}
    return [
        f"{name} is set, but there is no such setting; it is ignored{_closest(upper, known)}."
        for name in sorted(env)
        if (upper := name.upper()).startswith(_PREFIX) and upper not in known
    ]


#: Effective-value marker for dead config keys (U13: hidden from --show-config
#: output; the keys stay documented in docs/configuration.md instead).
NO_EFFECT = "(no effect)"


def is_dead_config_key(key: str) -> bool:
    """Whether ``key`` has no live layer (N3: exact deadness, not value match)."""
    return any(not truth.live and truth.key == key for truth in TEST_LAYER_TRUTH)


@dataclass(frozen=True)
class ConfigRow:
    """One ``--show-config`` row: effective value + winning source."""

    key: str
    effective: str
    source: str


def read_toml_settings(path: Path | None = None) -> dict[str, Any]:
    """Best-effort read of top-level TOML settings (``{}`` when absent/broken).

    A broken file is not reported here: `load_config` came first and did that.
    """
    target = path if path is not None else Path(TOML_FILENAME)
    try:
        with open(target, "rb") as fh:
            data = tomllib.load(fh)
    except (OSError, ValueError):
        return {}
    return dict(data) if isinstance(data, dict) else {}


def find_ignored_settings(
    *,
    env: Mapping[str, str],
    toml: Mapping[str, Any],
    toml_name: str = TOML_FILENAME,
) -> list[str]:
    """Warning bodies for provided-but-dead settings, in table order.

    Only env/TOML layers can be "provided but dead": the CLI layer always wins
    where it is live, and dead keys have no live layer at all.
    """
    env = _by_setting_name(env)
    warnings: list[str] = []
    for truth in TEST_LAYER_TRUTH:
        if "env" not in truth.live and truth.env_var in env:
            warnings.append(
                f"{truth.env_var} is set, but {truth.dead_note}; the env value is ignored."
            )
        if "toml" not in truth.live and truth.key in toml:
            warnings.append(
                f"`{toml_name}` sets `{truth.key}`, but {truth.dead_note}; "
                "the TOML value is ignored."
            )
    return warnings


def _display(value: Any) -> str:
    if value is None:
        return "(unset)"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


#: Secrets for which an empty value is one.
_KEPT_WHEN_EMPTY = ("so_pin", "wrap_key_value")


def _secret(truth: ConfigKeyTruth, value: Any) -> str:
    """An empty PIN counts as none. An empty SO PIN is one: it is used as it is."""
    return "set" if value or truth.key in _KEPT_WHEN_EMPTY else "unset"


def _by_setting_name(env: Mapping[str, str]) -> dict[str, str]:
    """The variables under the names of the table: their case does not matter to `load_config`."""
    return {name.upper(): value for name, value in env.items()}


def _resolve_row(
    truth: ConfigKeyTruth,
    cli_values: Mapping[str, Any],
    env: Mapping[str, str],
    toml: Mapping[str, Any],
    explicit: Collection[str],
) -> ConfigRow:
    if not truth.live:
        if truth.env_var in env:
            return ConfigRow(truth.key, NO_EFFECT, f"env (ignored: {truth.dead_note})")
        if truth.key in toml:
            return ConfigRow(truth.key, NO_EFFECT, f"toml (ignored: {truth.dead_note})")
        return ConfigRow(truth.key, NO_EFFECT, f"default (ignored: {truth.dead_note})")
    cli_value = cli_values.get(truth.key, truth.cli_default)
    ignored_note = ""
    if truth.live == ("cli",):
        # S12: CLI-only keys never read env/TOML -- but when provided,
        # show them as ignored instead of hiding them. (Secret keys all
        # have live env/TOML layers, so this branch never sees a secret.)
        ignored: list[str] = []
        if truth.env_var in env:
            ignored.append(f"env {truth.env_var}={env[truth.env_var]}")
        if truth.key in toml:
            ignored.append(f"toml {truth.key}={toml[truth.key]}")
        if ignored:
            ignored_note = f" (ignored: {', '.join(ignored)})"
    if (
        "cli" in truth.live
        and truth.cli_flag is not None
        and truth.key in cli_values
        and (cli_value != truth.cli_default or truth.key in explicit)
    ):
        effective = _secret(truth, cli_value) if truth.secret else _display(cli_value)
        return ConfigRow(truth.key, effective, f"cli{ignored_note}")
    if "env" in truth.live and truth.env_var in env:
        effective = _secret(truth, env[truth.env_var]) if truth.secret else env[truth.env_var]
        return ConfigRow(truth.key, effective, "env")
    if "toml" in truth.live and truth.key in toml:
        value = toml[truth.key]
        effective = _secret(truth, value) if truth.secret else _display(value)
        return ConfigRow(truth.key, effective, "toml")
    if truth.secret:
        return ConfigRow(truth.key, "unset", "default")
    if truth.live == ("cli",):
        return ConfigRow(truth.key, _display(cli_value), f"cli (default){ignored_note}")
    if truth.default_display is not None:
        return ConfigRow(truth.key, truth.default_display, "default")
    return ConfigRow(truth.key, _display(truth.cli_default), "default")


def resolve_config_rows(
    *,
    cli_values: Mapping[str, Any],
    env: Mapping[str, str],
    toml: Mapping[str, Any],
    explicit: Collection[str] = (),
) -> list[ConfigRow]:
    """Resolve effective value + source per key, in table order.

    ``cli_values`` maps setting names to the ``test`` command's parsed values
    (only keys with a CLI flag; ``log_level`` is the global flag's effective
    value, read back from the root logger by the caller). ``explicit`` are the
    options that were given: such a one wins even with its default value.
    """
    env = _by_setting_name(env)
    return [_resolve_row(truth, cli_values, env, toml, explicit) for truth in TEST_LAYER_TRUTH]
