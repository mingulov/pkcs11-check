"""Private TOML and secret reference isolation. No child is launched."""

import os

import pytest

from pkcs11_check.core.worker_config import (
    WorkerConfigError,
    bind_worker_environments,
    parse_worker_config,
    read_worker_config,
)

_CONFIG = """
[[worker]]
id="one"
slot=0
env={SOFTHSM2_CONF="/lab/one.conf"}
pin_env="LAB_A_PIN"

[[worker]]
id="two"
uri="pkcs11:token=Testing"
env={SOFTHSM2_CONF="/lab/two.conf"}
pin_env="LAB_B_PIN"
so_pin_env="LAB_B_SO_PIN"
"""


def test_configured_secrets_are_isolated_and_empty_is_explicit(tmp_path):
    p = tmp_path / "local.toml"
    p.write_text(_CONFIG, encoding="utf-8")
    p.chmod(0o600)
    a, b = read_worker_config(p)
    assert a.selector.slot == 0 and b.selector.uri.token == "Testing"
    source = {
        "LAB_A_PIN": "only-A",
        "LAB_B_PIN": "",
        "LAB_B_SO_PIN": "only-B",
        "OTHER_PIN": "irrelevant",
    }
    baseline = {"PATH": "/bin", "P11TEST_PIN": "ambient", "UNRELATED": "drop", "LAB_B_PIN": "drop"}
    x, y = bind_worker_environments((a, b), baseline=baseline, source_env=source)
    assert x.environment() == {"PATH": "/bin", "SOFTHSM2_CONF": "/lab/one.conf"}
    assert x.environment(include_credentials=True) == {
        "PATH": "/bin",
        "SOFTHSM2_CONF": "/lab/one.conf",
        "P11TEST_PIN": "only-A",
    }
    assert y.environment(include_credentials=True) == {
        "PATH": "/bin",
        "SOFTHSM2_CONF": "/lab/two.conf",
        "P11TEST_PIN": "",
        "P11TEST_SO_PIN": "only-B",
    }
    assert "only-A" not in repr(x) and "only-B" not in repr(y)
    assert "/lab/one.conf" not in repr(a) and baseline["P11TEST_PIN"] == "ambient"
    with pytest.raises(WorkerConfigError, match="secret reference") as err:
        bind_worker_environments((a, b), baseline={}, source_env={"LAB_A_PIN": "private"})
    assert "LAB_B_PIN" not in str(err.value) and "private" not in str(err.value)


@pytest.mark.parametrize(
    "extra",
    [
        "module='PRIVATE_TEST'",
        "pin='PRIVATE_TEST'",
        "slot=true",
        "slot=-1",
        "slot=0\nuri='pkcs11:token=QA'",
        "env={P11TEST_MODULE='PRIVATE_TEST'}",
        "env={LD_PRELOAD='PRIVATE_TEST'}",
        "env={PIN='PRIVATE_TEST'}",
        "env={PKCS11_MODULE_PATH='PRIVATE_TEST'}",
        "env={PYTEST_PLUGINS='PRIVATE_TEST'}",
        "env={Foo='1', FOO='2'}",
        "uri='pkcs11:token=QA?pin-value=PRIVATE_TEST'",
        "env={EMP=5}",
        "pin_env='PATH'",
    ],
)
def test_config_refuses_invalid_or_hidden_override_without_echo(extra):
    initial = "[[worker]]\nid='one'\n"
    if not extra.startswith(("slot", "uri")):
        initial += "slot=0\n"
    with pytest.raises(WorkerConfigError) as err:
        parse_worker_config(initial + extra)
    assert "PRIVATE_TEST" not in str(err.value)


def test_private_file_and_explicit_duplicate_bindings(tmp_path):
    p = tmp_path / "local.toml"
    p.write_text(_CONFIG, encoding="utf-8")
    p.chmod(0o600)
    with pytest.raises(WorkerConfigError):
        read_worker_config(tmp_path)
    if os.name == "posix":
        alias = tmp_path / "alias.toml"
        alias.symlink_to(p)
        with pytest.raises(WorkerConfigError):
            read_worker_config(alias)
        p.chmod(0o644)
        with pytest.raises(WorkerConfigError, match="private"):
            read_worker_config(p)
    with pytest.raises(WorkerConfigError, match="repeats"):
        parse_worker_config("[[worker]]\nid='a'\nslot=0\n[[worker]]\nid='b'\nslot=0\n")
