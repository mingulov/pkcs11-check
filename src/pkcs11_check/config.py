"""pkcs11-check configuration - four-layer merge: CLI > env > TOML > defaults."""

from __future__ import annotations

import re
import shlex
import tomllib
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import (
    BaseSettings,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)

from pkcs11_check.core._settings_text import settings_text
from pkcs11_check.core.configuration_error import ConfigurationError as ConfigurationError
from pkcs11_check.core.second_token import canonical_selector
from pkcs11_check.core.time_factor import MOST as MOST_TIME_FACTOR
from pkcs11_check.core.toml_settings import TOML_FILENAME as TOML_FILENAME

NOT_PIN_TEXT = "the PIN is not UTF-8 text, which PKCS#11 requires"


def is_pin_text(pin: str) -> bool:
    """Whether ``pin`` is UTF-8 text. The environment gives any other byte as a lone surrogate."""
    try:
        pin.encode("utf-8", "surrogateescape").decode("utf-8")
    except UnicodeError:
        return False
    return True


#: Settings that name a file. An empty value is "not set", as CI files often have it.
_FILES = frozenset({"disabled_tests_file", "policy_file", "state_file"})


def _without_empty_files(values: dict[str, Any]) -> dict[str, Any]:
    return {name: value for name, value in values.items() if value != "" or name not in _FILES}


class Environment(EnvSettingsSource):
    def __call__(self) -> dict[str, Any]:
        return _without_empty_files(super().__call__())


class _TomlFile(TomlConfigSettingsSource):
    """``pkcs11_check.toml``. The errors of the TOML reader quote parts of the file."""

    def __call__(self) -> dict[str, Any]:
        return _without_empty_files(super().__call__())

    def _read_file(self, file_path: Any) -> dict[str, Any]:
        try:
            data = file_path.read_bytes()
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise ConfigurationError(f"{TOML_FILENAME} cannot be read: {reason}") from None
        try:
            return tomllib.loads(settings_text(data))
        except UnicodeDecodeError:
            raise ConfigurationError(f"{TOML_FILENAME} is not a UTF-8 text file") from None
        except RecursionError:
            raise ConfigurationError(f"{TOML_FILENAME} is nested too deeply") from None
        except tomllib.TOMLDecodeError as exc:
            where = re.search(r"at (line \d+, column \d+|end of document)\)?$", str(exc))
            at = f" at {where[1]}" if where else ""
            raise ConfigurationError(
                f"{TOML_FILENAME} is not valid TOML{at}; each line is `key = value`, "
                "with a text value in quotes"
            ) from None


class P11TestConfig(BaseSettings):
    """Configuration for pkcs11-check.

    Precedence: CLI flags > environment variables > TOML file > defaults.
    """

    model_config = SettingsConfigDict(
        env_prefix="P11TEST_",
        toml_file=TOML_FILENAME,
        # Secrets (PINs, KEK) must never echo in tracebacks: pydantic renders
        # raw input_value in error strings even for SecretStr fields.
        hide_input_in_errors=True,
    )

    module: Path
    slot: int = 0
    pin: SecretStr | None = None
    # SO (Security Officer) PIN for CKU_SO tests (e.g. CKA_TRUSTED certificate
    # import). When unset, they skip: the user PIN is never tried as SO PIN.
    so_pin: SecretStr | None = None
    # A second token of the module for the tests that use two slots at once: a position like
    # ``slot``, or a PKCS#11 URI. Its PINs are its own: those above are never tried on it.
    other_slot: str | None = None
    other_pin: SecretStr | None = None
    other_so_pin: SecretStr | None = None
    interface: str = "auto"
    timeout_operation: int = 30
    # Per-test timeout (pytest-timeout, signal method). Sized as a freeze/runaway
    # safety net, not a cap on legitimately-slow work: the slowest real tests are
    # the ACVP AES MCT cases (~100k chained ops, ~110s on transport-bound modules),
    # so 180s lets them always complete with margin while still
    # catching genuine hangs.
    timeout_test: int = 180
    # Every time limit and waiting time times this, for a slow module such as a simulator.
    time_factor: float = Field(default=1.0, ge=1, le=MOST_TIME_FACTOR)
    destructive: bool = False
    max_sessions: int = 1
    skip_unsupported: bool = True
    log_level: str = "INFO"
    output: Literal["rich", "json", "junit"] = "rich"
    disabled_tests_file: Path | None = None
    # Per-test CK_RV trace (off by default). rv_trace_compact = ring-buffer
    # window size N (last-N entries); None = full capture. See docs/rv-trace-design.md.
    rv_trace: bool = False
    rv_trace_compact: int | None = Field(default=None, ge=1)

    # The buffers of each call stand next to pages that nobody may touch, where the system can tell
    # whether somebody did, and outputs have a pattern in them before the call. See "Reads beside a
    # buffer" in docs/probe-soundness.md.
    watch_memory: bool = True
    # False: only writes there are findings. Another process with enough rights can read all the
    # memory of a test, which looks like a read by the module.
    watch_reads: bool = True

    # Each test process takes the module out of memory after its last test and C_Finalize, as
    # programs with plug-ins do. See "The module leaves the memory" in docs/file-isolation.md.
    unload_module: bool = True

    # Tests with several threads or processes repeat their work for so long; 0: a few rounds.
    stress_seconds: int = Field(default=0, ge=0)
    # One test makes no call for so long and then looks whether anything is lost; 0: skipped.
    idle_seconds: int = Field(default=0, ge=0)
    # One test runs this command, which stops the other side of a module that passes its calls
    # on, and looks what the application gets then. The second one starts the other side again.
    lost_connection_cmd: str | None = None
    restore_connection_cmd: str | None = None

    # How `test` isolates and repeats; see docs/file-isolation.md.
    isolation: Literal["auto", "file", "test", "none"] = "auto"
    resume: bool = False
    stop_on_failure: bool = False
    state_file: Path = Path(".pkcs11-check-isolation-state.json")
    policy_file: Path = Path(".pkcs11-check-isolation-policy.json")
    max_crashes_per_file: int = Field(default=10, ge=0)

    # Key-provisioning injection (see docs/.../key-provisioning-injection-design.md).
    # off: create->skip. unwrap: create->unwrap->skip. force-unwrap: unwrap->skip (no create).
    # H-12: Literal, not str -- provisioning treats any other value as unwrap,
    # so a typo must fail validation here, never silently enable injection.
    key_inject: Literal["off", "unwrap", "force-unwrap"] = "off"
    wrap_key_source: Literal["bootstrap", "configured"] = "bootstrap"
    wrap_key_label: str | None = None
    wrap_key_handle: int | None = Field(default=None, ge=1)  # 0 is CK_INVALID_HANDLE
    wrap_key_value: SecretStr | None = None  # hex; only for a symmetric configured KEK
    # The only unwrap mechanism to try. Without it all three are tried in this order.
    wrap_mech: (
        Literal["CKM_RSA_AES_KEY_WRAP", "CKM_RSA_PKCS_OAEP", "CKM_AES_KEY_WRAP_KWP"] | None
    ) = None
    # An OAEP block of less than 1024 bits has no room for a 256-bit key.
    wrap_rsa_bits: int = Field(default=2048, ge=1024, le=16384)
    wrap_oaep_hash: Literal["auto", "sha1", "sha256"] = "auto"  # auto: probe

    # External-tool provisioning tier (Phase 6).
    # allow_external_provision: strict opt-in acknowledgement flag.
    # external_provision_cmd: operator command template; placeholders: {keyfile} {label}
    #   {key_type} {key_class}.
    allow_external_provision: bool = False
    external_provision_cmd: str | None = None

    @model_validator(mode="after")
    def _configured_key_is_named(self) -> Self:
        """Nothing could find the wrapping key otherwise, and every import would skip."""
        named = bool(self.wrap_key_label) or self.wrap_key_handle is not None
        if self.key_inject != "off" and self.wrap_key_source == "configured" and not named:
            raise ValueError("wrap_key_source = configured needs wrap_key_label or wrap_key_handle")
        return self

    @field_validator("module")
    @classmethod
    def _absolute_module(cls, v: Path) -> Path:
        """Probes load the module again, after it may have changed the working directory."""
        return v.absolute()

    @field_validator("state_file", "policy_file")
    @classmethod
    def _names_a_file(cls, v: Path) -> Path:
        if not v.name:
            raise ValueError("this is not the name of a file")
        if v.is_dir():
            raise ValueError("this is a folder, not a file")
        return v

    @field_validator("other_slot", mode="before")
    @classmethod
    def _second_slot(cls, v: object) -> str | None:
        return None if v is None or v == "" else canonical_selector(v)

    @field_validator("pin", "other_pin", "other_so_pin", mode="before")
    @classmethod
    def _empty_pin_is_absent(cls, v: object) -> object:
        """An explicitly empty user PIN is absent (B7): fixtures, CLI drops,
        and readers all agree that only a non-empty PIN logs in. Normalizing
        at the model boundary keeps every layer (CLI/env/TOML) consistent,
        and explicit empty still wins over env (as absent, never inheriting).
        ``so_pin`` needs no such step: its readers take an empty one as not given.
        """
        if v is None:
            return None
        if isinstance(v, SecretStr):
            return None if not v.get_secret_value() else v
        if isinstance(v, str):
            return None if v == "" else v
        return v

    @field_validator("pin", "so_pin", "other_pin", "other_so_pin")
    @classmethod
    def _pin_is_text(cls, v: SecretStr | None) -> SecretStr | None:
        """A PIN is a CK_UTF8CHAR array: say so once, not with an error in every test."""
        if v is None:
            return None
        if not is_pin_text(v.get_secret_value()):
            raise ValueError(NOT_PIN_TEXT)
        # In the C locale also a good PIN may have lone surrogates: put its letters together.
        return SecretStr(v.get_secret_value().encode("utf-8", "surrogateescape").decode("utf-8"))

    @field_validator("lost_connection_cmd", "restore_connection_cmd")
    @classmethod
    def _is_a_command(cls, v: str | None) -> str | None:
        try:
            return v if v and shlex.split(v) else None
        except ValueError:
            raise ValueError("the quotes of this command are not closed") from None

    @field_validator("wrap_key_value")
    @classmethod
    def _validate_wrap_key_value(cls, v: SecretStr | None) -> SecretStr | None:
        """Fail fast on a malformed configured-KEK hex value (never degrade to a skip)."""
        if v is None:
            return v
        try:
            raw = bytes.fromhex(v.get_secret_value())
        except ValueError as exc:
            raise ValueError("wrap_key_value must be a hex string") from exc
        if len(raw) not in (16, 24, 32):
            raise ValueError("wrap_key_value must decode to 16, 24, or 32 bytes")
        return v

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            init_settings,
            Environment(settings_cls),
            _TomlFile(settings_cls),
        )
