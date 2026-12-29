"""The worker list is read strictly, and its messages never repeat a private value."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.core.worker_config import WorkerConfigError, WorkerTarget, read_worker_config

_SECRET = "s3cr3t-value"


def _read(tmp_path: Path, text: str) -> tuple[WorkerTarget, ...]:
    path = tmp_path / "workers.toml"
    path.write_text(text, encoding="utf-8")
    return read_worker_config(path)


def test_every_setting_is_read_in_the_order_of_the_list(tmp_path: Path) -> None:
    first, second = _read(
        tmp_path,
        """
        [[worker]]
        id = "b"
        uri = "pkcs11:serial=01;token=Lab%20A"
        env = { SOFTHSM2_CONF = "/lab/one.conf", EMPTY = "" }
        pin_env = "LAB_A_PIN"
        so_pin_env = "LAB_A_SO_PIN"
        [[worker]]
        id = "a"
        slot = 0
        independent = true
        """,
    )
    assert first == WorkerTarget(
        id="b",
        uri="pkcs11:token=Lab%20A;serial=01",
        env={"SOFTHSM2_CONF": "/lab/one.conf", "EMPTY": ""},
        pin_env="LAB_A_PIN",
        so_pin_env="LAB_A_SO_PIN",
    )
    assert second == WorkerTarget(id="a", slot=0, independent=True)


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("", "at least one"),
        ("worker = []", "at least one"),
        ("worker = 3", "at least one"),
        ("worker = [3]", r"must be a \[\[worker\]\] table"),
        ("[[worker]]\nslot = 0", "id must be"),
        ('[[worker]]\nid = ""\nslot = 0', "id must be"),
        ('[[worker]]\nid = "a b"\nslot = 0', "id must be"),
        ('[[worker]]\nid = "a"', "exactly one of slot and uri"),
        ('[[worker]]\nid = "a"\nslot = 0\nuri = "pkcs11:token=A"', "exactly one of"),
        ('[[worker]]\nid = "a"\nslot = -1', "slot must be"),
        ('[[worker]]\nid = "a"\nslot = true', "slot must be"),
        ('[[worker]]\nid = "a"\nslot = "0"', "slot must be"),
        ('[[worker]]\nid = "a"\nuri = 1', "uri must be"),
        ('[[worker]]\nid = "a"\nslot = 0\nmodule = "/x.so"', "unknown setting 'module'"),
        ('[[worker]]\nid = "a"\nslot = 0\nindependent = 1', "independent must be"),
        ('[[worker]]\nid = "a"\nslot = 0\npin_env = "1 2"', "pin_env must be the name"),
        ('[[worker]]\nid = "a"\nslot = 0\nenv = []', "env must be a table"),
        ('[[worker]]\nid = "a"\nslot = 0\nenv = { "A=B" = "" }', "name of an environment"),
        ('[[worker]]\nid = "a"\nslot = 0\nenv = { A = 1 }', "value of A must be"),
        ('[[worker]]\nid = "a"\nslot = 0\nenv = { Ab = "1", aB = "2" }', "twice"),
        (
            '[[worker]]\nid = "a"\nslot = 0\nenv = { Ab = "1" }\n'
            '[[worker]]\nid = "b"\nslot = 1\nenv = { aB = "2" }',
            "worker b: aB is written Ab in worker a",
        ),
        (
            '[[worker]]\nid = "a"\nslot = 0\npin_env = "Pin"\n'
            '[[worker]]\nid = "b"\nslot = 1\nenv = { PIN = "2" }',
            "worker b: PIN is written Pin in worker a",
        ),
        ('retries = 3\n[[worker]]\nid = "a"\nslot = 0', "unknown setting 'retries'"),
        ('[[worker]]\nid = "a"\nslot = 0\n[[worker]]\nid = "A"\nslot = 1', "more than once"),
    ],
)
def test_an_unusable_list_is_refused_with_its_reason(
    tmp_path: Path, text: str, reason: str
) -> None:
    with pytest.raises(WorkerConfigError, match=reason):
        _read(tmp_path, text)


@pytest.mark.parametrize(
    "name",
    [
        "P11TEST_MODULE",
        "P11TEST_PIN",
        "PKCS11_CHECK_ISOLATION",
        "pkcs11_check_isolation",
        "PYTEST_ADDOPTS",
        "PYTHONPATH",
    ],
)
def test_a_worker_cannot_configure_the_test_tool(tmp_path: Path, name: str) -> None:
    with pytest.raises(WorkerConfigError, match=f"must not set {name}"):
        _read(tmp_path, f'[[worker]]\nid = "a"\nslot = 0\nenv = {{ {name} = "{_SECRET}" }}')


@pytest.mark.parametrize(
    "text",
    [
        f'[[worker]]\nid = "a"\nuri = "pkcs11:token={_SECRET};pin-value={_SECRET}"',
        f'[[worker]]\nid = "a"\nuri = "{_SECRET}"',
        f'[[worker]]\nid = "a"\nslot = "{_SECRET}"',
        f'[[worker]]\nid = "a"\nslot = 0\npin_env = "{_SECRET}"',
        f'[[worker]]\nid = "a"\nslot = 0\nenv = {{ A = ["{_SECRET}"] }}',
        f'[[worker]]\nid = "a"\nuri = "{_SECRET}',
        f"[[worker]]\nid = {_SECRET}",
    ],
)
def test_no_message_repeats_a_value(tmp_path: Path, text: str) -> None:
    with pytest.raises(WorkerConfigError) as caught:
        _read(tmp_path, text)
    assert _SECRET not in str(caught.value) and str(tmp_path) not in str(caught.value)
    assert caught.value.__context__ is None or caught.value.__suppress_context__


def test_the_values_are_not_part_of_the_representation(tmp_path: Path) -> None:
    text = f'[[worker]]\nid = "a"\nuri = "pkcs11:token={_SECRET}"\nenv = {{ A = "{_SECRET}" }}'
    assert _SECRET not in repr(_read(tmp_path, text))


def test_an_unreadable_list_is_refused(tmp_path: Path) -> None:
    with pytest.raises(WorkerConfigError, match="cannot read the worker list"):
        read_worker_config(tmp_path / "missing.toml")
    (tmp_path / "latin.toml").write_bytes(b'[[worker]]\nid = "\xe4"\nslot = 0')
    with pytest.raises(WorkerConfigError, match="not UTF-8"):
        read_worker_config(tmp_path / "latin.toml")
