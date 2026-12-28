"""Known-positive CTS decryption remains independent of provider encryption."""

import ctypes
import json
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.admission import PREREQUISITE_PROPERTY, valid_prerequisite
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.acvp.aes.base_cts import (
    _CTS_ORACLE_CASES,
    _CTS_ORACLE_PLAINTEXT_ALIGNED,
    _CTS_ORACLE_PLAINTEXT_UNALIGNED,
    cts_decrypt,
)
from pkcs11_check.testcases.characterization_disposable import probe_cts
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from tests.test_characterization_native_profile import capture, phase, session

_PLANS = (
    ("aligned-cs1-cs2", 0, "1"),
    ("aligned-cs3", 0, "3"),
    ("unaligned-cs1", 1, "1"),
    ("unaligned-cs2-cs3", 1, "2"),
)
_NODE = "testcases/characterization_disposable/probe_cts.py::test_aes_cts_decrypt_known_answer"


class _Cipher:
    def __init__(self, bits, index, variant, *, rv=ck.CKR_OK, wrong=False, missing=False):
        self.key, cases = _CTS_ORACLE_CASES[bits]
        self.cipher = cases[variant][index]
        self.plain = bytes(range(32 + index))
        self.rv, self.wrong, self.missing = rv, wrong, missing
        self.calls = []

    def available_function_names(self):
        names = {"C_CreateObject", "C_DestroyObject", "C_DecryptInit", "C_Decrypt"}
        return names - {"C_Decrypt"} if self.missing else names

    def C_CreateObject(self, sh, attrs, count, output):  # noqa: N802
        assert sh == 7
        public = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
        assert public[ck.CKA_VALUE] == self.key
        assert public[ck.CKA_TOKEN] == public[ck.CKA_EXTRACTABLE] == b"\x00"
        assert public[ck.CKA_DECRYPT] == public[ck.CKA_SENSITIVE] == b"\x01"
        assert ck.CKA_ENCRYPT not in public
        self.calls.append("create")
        output._obj.value = 52
        return ck.CKR_OK

    def C_DecryptInit(self, sh, mechanism, key):  # noqa: N802
        assert sh == 7 and key == 52
        mech = mechanism._obj
        assert mech.mechanism == ck.CKM_AES_CTS
        assert mech.ulParameterLen == 16 and ctypes.string_at(mech.pParameter, 16) == bytes(16)
        self.calls.append("init")
        return ck.CKR_OK

    def C_Decrypt(self, sh, data, n, output, length):  # noqa: N802
        assert sh == 7 and bytes(data[:n]) == self.cipher
        assert output is not None and length._obj.value == len(self.plain)
        self.calls.append("decrypt")
        if self.rv == ck.CKR_OK:
            output[:] = bytes(len(self.plain)) if self.wrong else self.plain
        return self.rv

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert sh == 7 and key == 52
        self.calls.append("destroy")
        return ck.CKR_OK


def _run(module, bits, layout, properties):
    guard = SessionObjectGuard(module, session=7, slot=3)
    objects = OwnedObjects(
        SimpleNamespace(raw=guard, sh=7, slot_id=3, has_mechanism=lambda n: n == "CKM_AES_CTS")
    )
    try:
        probe_cts.test_aes_cts_decrypt_known_answer(
            objects, lambda name, value: properties.append((name, value)), bits, layout
        )
    finally:
        objects.close()


@pytest.mark.parametrize("bits", (128, 192, 256))
@pytest.mark.parametrize(("layout", "index", "variant"), _PLANS)
def test_guarded_known_answer(bits, layout, index, variant):
    module = _Cipher(bits, index, variant)
    properties = []
    _run(module, bits, layout, properties)
    assert module.calls == ["create", "init", "decrypt", "destroy"]
    [(key, row)] = properties
    assert key == OBSERVATION_PROPERTY and valid_observation(row)
    assert row["operation"] == "C_Decrypt" and row["context"]["returned_stage"] == "C_Decrypt"
    assert row["parameters"]["key_bits"] == bits and row["parameters"]["mode"] == layout
    assert row["parameters"]["check_method"] == "known_answer"
    assert row["oracle"]["comparison"] == "match"
    assert all(v.hex() not in json.dumps(row) for v in (module.key, module.cipher, module.plain))


@pytest.mark.parametrize("bits", (128, 192, 256))
@pytest.mark.parametrize("variant", ("1", "2", "3"))
def test_the_host_decrypts_the_published_answers_of_each_variant(bits, variant):
    key, oracle = _CTS_ORACLE_CASES[bits]
    plaintexts = (_CTS_ORACLE_PLAINTEXT_ALIGNED, _CTS_ORACLE_PLAINTEXT_UNALIGNED)
    for index, plaintext in enumerate(plaintexts):
        assert cts_decrypt(key, variant, oracle[variant][index]) == plaintext


@pytest.mark.parametrize("bits", (128, 192, 256))
@pytest.mark.parametrize(("layout", "index", "variant"), _PLANS)
@pytest.mark.parametrize("own", ("1", "2", "3"))
def test_a_module_with_another_variant_is_not_wrong(bits, layout, index, variant, own):
    """The standard leaves CS1, CS2 and CS3 open, so a module may have any one of them."""
    module = _Cipher(bits, index, variant)
    module.plain = cts_decrypt(module.key, own, module.cipher)
    properties = []
    _run(module, bits, layout, properties)
    [(_, row)] = properties
    assert valid_observation(row)
    if module.plain == bytes(range(32 + index)):
        assert row["oracle"]["comparison"] == "match"
        assert "cts_variant" not in row["context"]
    else:
        assert row["oracle"]["comparison"] == "not_applicable"
        assert row["context"]["cts_variant"] in (f"CS{own}", "unknown")


def test_offline_outcome_keeps_recipe_identity_for_refused_and_wrong_output(tmp_path):
    log = []
    properties = []
    shapes = ({}, {"wrong": True}, {"rv": ck.CKR_ENCRYPTED_DATA_INVALID})
    for opts in shapes:
        _run(_Cipher(256, 1, "2", **opts), 256, "unaligned-cs2-cs3", properties)
        [(key, row)] = properties
        assert key == OBSERVATION_PROPERTY and valid_observation(row)
        log.extend(
            session(
                phase("setup", node=_NODE),
                phase("call", node=_NODE, facts=[row]),
                phase("teardown", node=_NODE),
            )
        )
        properties.clear()
    report = profile_report(capture(tmp_path / "cts.jsonl", log))
    rows = [a["observations"][0] for a in report["attempts"]]
    assert all(a["collection"] == "passed" for a in report["attempts"])
    assert rows[0]["parameters"] == rows[1]["parameters"] == rows[2]["parameters"]
    assert [r["oracle"]["comparison"] for r in rows] == ["match", "mismatch", "not_applicable"]
    assert rows[-1]["ckr"] == ck.CKR_ENCRYPTED_DATA_INVALID
    assert rows[0]["context"]["returned_length"] == 33
    assert "returned_length" not in rows[-1]["context"]


def test_missing_decrypt_entry_never_imports_a_key():
    module = _Cipher(128, 0, "3", missing=True)
    properties = []
    with pytest.raises(pytest.skip.Exception):
        _run(module, 128, "aligned-cs3", properties)
    [(key, row)] = properties
    assert key == PREREQUISITE_PROPERTY and valid_prerequisite(row)
    assert row["prerequisite"] == "C_Decrypt" and not module.calls
