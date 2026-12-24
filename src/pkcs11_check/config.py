"""pkcs11-check configuration - four-layer merge: CLI > env > TOML > defaults."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import SecretStr, field_validator
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)


class SelectionConfig(BaseSettings):
    """Test-selection settings for commands that do not need a module (e.g. list-tests).

    P11TestConfig requires ``module``, so a collection-only command cannot build it just to
    read which tests are disabled. Same env prefix and TOML file, so a single
    ``P11TEST_DISABLED_TESTS_FILE`` or ``disabled_tests_file`` key drives both (GH #6).
    """

    model_config = SettingsConfigDict(
        env_prefix="P11TEST_",
        toml_file="pkcs11_check.toml",
        extra="ignore",
    )

    disabled_tests_file: Path | None = None

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Same source order as P11TestConfig, so the TOML key is honoured here too.
        return (
            init_settings,
            env_settings,
            TomlConfigSettingsSource(settings_cls),
        )


class P11TestConfig(BaseSettings):
    """Configuration for pkcs11-check.

    Precedence: CLI flags > environment variables > TOML file > defaults.
    """

    model_config = SettingsConfigDict(
        env_prefix="P11TEST_",
        toml_file="pkcs11_check.toml",
        # Secrets (PINs, KEK) must never echo in tracebacks: pydantic renders
        # raw input_value in error strings even for SecretStr fields.
        hide_input_in_errors=True,
    )

    module: Path
    slot: int = 0
    pin: SecretStr | None = None
    # SO (Security Officer) PIN for CKU_SO tests (e.g. CKA_TRUSTED certificate
    # import). When unset, SO tests fall back to guessing the user PIN.
    so_pin: SecretStr | None = None
    interface: str = "auto"
    timeout_operation: int = 30
    # Per-test timeout (pytest-timeout, signal method). Sized as a freeze/runaway
    # safety net, not a cap on legitimately-slow work: the slowest real tests are
    # the ACVP AES MCT cases (~100k chained ops, ~110s on transport-bound modules),
    # so 180s lets them always complete with margin while still
    # catching genuine hangs.
    timeout_test: int = 180
    destructive: bool = False
    max_sessions: int = 1
    skip_unsupported: bool = True
    log_level: str = "INFO"
    output: str = "rich"
    disabled_tests_file: Path | None = None
    # Per-test CK_RV trace (off by default). rv_trace_compact = ring-buffer
    # window size N (last-N entries); None = full capture. See docs/rv-trace-design.md.
    rv_trace: bool = False
    rv_trace_compact: int | None = None

    # Key-provisioning injection (see docs/.../key-provisioning-injection-design.md).
    # off: create->skip. unwrap: create->unwrap->skip. force-unwrap: unwrap->skip (no create).
    # H-12: Literal, not str -- provisioning treats any other value as unwrap,
    # so a typo must fail validation here, never silently enable injection.
    key_inject: Literal["off", "unwrap", "force-unwrap"] = "off"
    wrap_key_source: Literal["bootstrap", "configured"] = "bootstrap"
    wrap_key_label: str | None = None
    wrap_key_handle: int | None = None
    wrap_key_value: SecretStr | None = None  # hex; only for a symmetric configured KEK
    # override auto-selected unwrap mechanism (e.g. "CKM_RSA_AES_KEY_WRAP")
    wrap_mech: str | None = None
    wrap_rsa_bits: int = 2048
    wrap_oaep_hash: str = "auto"  # OAEP hash for wrapping: "auto" (probe), "sha1", or "sha256"

    # External-tool provisioning tier (Phase 6).
    # allow_external_provision: strict opt-in acknowledgement flag.
    # external_provision_cmd: operator command template; placeholders: {keyfile} {label}
    #   {key_type} {key_class}.
    allow_external_provision: bool = False
    external_provision_cmd: str | None = None

    @field_validator("module")
    @classmethod
    def _absolute_module(cls, v: Path) -> Path:
        """Probes load the module again, after it may have changed the working directory."""
        return v.absolute()

    @field_validator("pin", mode="before")
    @classmethod
    def _empty_pin_is_absent(cls, v: object) -> object:
        """An explicitly empty user PIN is absent (B7): fixtures, CLI drops,
        and readers all agree that only a non-empty PIN logs in. Normalizing
        at the model boundary keeps every layer (CLI/env/TOML) consistent,
        and explicit empty still wins over env (as absent, never inheriting).

        R1-F6: so_pin is deliberately excluded: its documented fallback
        (unset SO PIN guesses the user PIN) keys off None, so folding ""
        would redirect an explicit empty SO credential at the user PIN
        and spend an SO retry on the wrong credential.
        """
        if v is None:
            return None
        if isinstance(v, SecretStr):
            return None if not v.get_secret_value() else v
        if isinstance(v, str):
            return None if v == "" else v
        return v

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
            env_settings,
            TomlConfigSettingsSource(settings_cls),
        )
