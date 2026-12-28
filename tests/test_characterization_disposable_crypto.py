"""Provider-free regression tests for separately admitted crypto characterization."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pkcs11_check.core._unit_discovery import discover_pytest_units
from pkcs11_check.core.test_selection import get_testcases_root
from pkcs11_check.testcases.characterization import probe_files


def test_disposable_crypto_sources_are_excluded_from_all_generic_discovery() -> None:
    root = get_testcases_root()
    owner = root / "characterization_disposable"
    cases = [
        owner / name for name in ("probe_aes.py", "probe_cts.py", "probe_mac.py", "probe_verify.py")
    ]
    assert all(p.is_file() for p in cases)
    assert set(probe_files(root)).isdisjoint(cases)
    assert set(discover_pytest_units([str(root)], root)).isdisjoint(map(str, cases))
    assert {Path(p) for p in discover_pytest_units(list(map(str, cases)), root)} == set(cases)


def test_external_signature_fixtures_verify_with_host_public_keys() -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa, utils

    from pkcs11_check.testcases.characterization_disposable import probe_verify

    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    hash_type = {
        "sha224": hashes.SHA224,
        "sha256": hashes.SHA256,
        "sha384": hashes.SHA384,
        "sha512": hashes.SHA512,
        "sha3_256": hashes.SHA3_256,
    }
    for vector_id in (
        *probe_verify._PSS_IDS,
        *probe_verify._ECDSA_IDS,
        "ed25519",
        "ed448",
        *probe_verify._MLDSA_IDS,
    ):
        row = probe_verify.public_vector(vector_id)
        signature = bytes.fromhex(row["signature_hex"])
        message = bytes.fromhex(row["message_hex"])
        family = row["family"]
        allowed = {"family", "signature_hex", "message_hex"}
        if family == "rsa_pss":
            allowed.update(("n_hex", "e_hex", "key_bits", "digest_name", "mgf_hash", "salt_length"))
            key = rsa.RSAPublicNumbers(int(row["e_hex"], 16), int(row["n_hex"], 16)).public_key()
            oracle = padding.PSS(padding.MGF1(hash_type[row["mgf_hash"]]()), row["salt_length"])
            assert key.key_size == row["key_bits"]
            key.verify(signature, message, oracle, hash_type[row["digest_name"]]())
        elif family == "ecdsa":
            allowed.update(("curve", "public_hex", "digest_name"))
            curve = ec.SECP256R1() if row["curve"] == "P-256" else ec.SECP384R1()
            key = ec.EllipticCurvePublicKey.from_encoded_point(
                curve, bytes.fromhex(row["public_hex"])
            )
            width = (curve.key_size + 7) // 8
            assert len(signature) == 2 * width
            der = utils.encode_dss_signature(
                int.from_bytes(signature[:width], "big"), int.from_bytes(signature[width:], "big")
            )
            key.verify(der, message, ec.ECDSA(hash_type[row["digest_name"]]()))
        elif family == "eddsa":
            allowed.update(("curve", "public_hex"))
            cls = ed25519.Ed25519PublicKey if row["curve"] == "Ed25519" else ed448.Ed448PublicKey
            cls.from_public_bytes(bytes.fromhex(row["public_hex"])).verify(signature, message)
        else:
            assert family == "mldsa"
            allowed.update(("parameter_set", "public_hex", "context_hex"))
            cls = {
                "ML-DSA-44": mldsa.MLDSA44PublicKey,
                "ML-DSA-65": mldsa.MLDSA65PublicKey,
                "ML-DSA-87": mldsa.MLDSA87PublicKey,
            }[row["parameter_set"]]
            cls.from_public_bytes(bytes.fromhex(row["public_hex"])).verify(
                signature, message, context=bytes.fromhex(row["context_hex"])
            )
        assert set(row) == allowed  # No private values in the packaged fixture.


def test_full_bundled_aes_and_cts_expected_bytes_are_independent() -> None:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from pkcs11_check.testcases.characterization_disposable import probe_aes, probe_cts

    def cbc(key: bytes, iv: bytes, data: bytes) -> bytes:
        ctx = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return ctx.update(data) + ctx.finalize()

    for mode, vector_id in probe_aes._VECTOR_IDS:
        vector = probe_aes.aes_vector(mode, vector_id)
        params = vector["params"]
        key = bytes.fromhex(vector["key_hex"])
        data = bytes.fromhex(vector["plaintext_hex"])
        expected = bytes.fromhex(vector["ciphertext_hex"])
        if mode == "ecb":
            # One public block from the published ECB known-answer fixture.
            ctx = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # nosec B305
            actual = ctx.update(data) + ctx.finalize()
        elif mode == "cbc":
            actual = cbc(key, bytes.fromhex(params["iv_hex"]), data)
        else:
            expected += bytes.fromhex(vector["tag_hex"])
            actual = AESGCM(key).encrypt(
                bytes.fromhex(params["iv_hex"]), data, bytes.fromhex(params["aad_hex"])
            )
        assert actual == expected
    for key, answers in probe_cts._CTS_ORACLE_CASES.values():
        aligned, unaligned = probe_cts._STEPS
        iv = probe_cts._CTS_ORACLE_IV
        a1, a2 = (cbc(key, iv, aligned)[i : i + 16] for i in (0, 16))
        padded = cbc(key, iv, unaligned + bytes(15))
        u1, u2, u3 = (padded[i : i + 16] for i in (0, 16, 32))
        assert answers == {
            "1": (a1 + a2, u1 + u2[:1] + u3),
            "2": (a1 + a2, u1 + u3 + u2[:1]),
            "3": (a2 + a1, u1 + u3 + u2[:1]),
        }


_CHILD = r"""
import ctypes
import hmac
import sys
from pathlib import Path
from types import SimpleNamespace
import pytest
from pkcs11_check import plugin
from pkcs11_check.raw.types_std import (
    CKA_PRIVATE, CKA_TOKEN, CK_BBOOL, CKR_DEVICE_ERROR, CKR_MECHANISM_PARAM_INVALID, CKR_OK,
    CKR_SIGNATURE_INVALID, CKR_TEMPLATE_INCONSISTENT, CK_ULONG,
)
from pkcs11_check.testcases.characterization_disposable import probe_aes, probe_cts, probe_mac

case, log, config = sys.argv[1:]
temp = Path(config).parent
path = temp / "testcases" / "probe_synthetic_crypto.py"
path.parent.mkdir()
# This harness imports the exact product test body into an inert temporary directory;
# it does not bypass the separately shipped disposable runner's admission controls.
if case.startswith("aes"):
    source = "probe_aes"
    node = "test_aes_public_known_answer[encrypt-aes_ecb_128_2blocks]"
elif case.startswith("cts"):
    source = "probe_cts"
    node = "test_aes_cts_variant[128]"
elif case.startswith("verify"):
    source = "probe_verify"
    node = "test_ecdsa_verify_public_signature[host_digest-p256-sha3_256]"
else:
    source = "probe_mac"
    node = "test_public_mac_known_answer[sha384-general-48-24-48]"
path.write_text(
    f"from pkcs11_check.testcases.characterization_disposable.{source} "
    f"import disposable_objects, {node.split('[')[0]}\n"
)
class SyntheticRaw:
    call_log = {}
    call_log_ok = {}
    operations = 0

    def available_function_names(self):
        if case.startswith("verify"):
            return {"C_CreateObject", "C_DestroyObject", "C_VerifyInit", "C_Verify"}
        return set()

    def C_CreateObject(self, session, attrs, count, output):
        assert session == 3
        flags = {
            int(attrs[i].type): ctypes.cast(
                attrs[i].pValue, ctypes.POINTER(CK_BBOOL)
            ).contents.value
            for i in range(count) if attrs[i].type in (CKA_PRIVATE, CKA_TOKEN)
        }
        assert flags == {CKA_PRIVATE: 0, CKA_TOKEN: 0}
        if case == "aes-import-reject":
            return CKR_TEMPLATE_INCONSISTENT
        output._obj.value = 7
        return CKR_OK

    def C_DestroyObject(self, session, handle):
        assert (session, handle) == (3, 7)
        return CKR_DEVICE_ERROR if case == "aes-cleanup-failed" else CKR_OK

    def C_EncryptInit(self, session, mechanism, handle):
        assert (session, handle) == (3, 7)
        assert case != "aes-import-reject"
        return CKR_OK

    def C_VerifyInit(self, session, mechanism, handle):
        assert (session, handle) == (3, 7)
        return CKR_OK

    def C_Verify(self, session, data, n, signature, sn):
        assert session == 3 and n == 32 and sn == 64
        return CKR_SIGNATURE_INVALID if case == "verify-rejected" else CKR_OK

    def C_Encrypt(self, session, data, n, output, output_len):
        assert session == 3
        self.operations += 1
        if case.startswith("aes"):
            assert n == 32
            oracle = probe_aes.aes_vector("ecb", "aes_ecb_128_2blocks")
            answer = bytes.fromhex(oracle["ciphertext_hex"])
            if case == "aes-mismatch":
                answer = bytes(len(answer))
        else:
            assert n in (32, 33)
            if case == "cts-partial" and n == 33:
                return CKR_MECHANISM_PARAM_INVALID
            variant = case[-1] if case[-1] in "123" else "1"
            if case == "cts-conflict":
                variant = "3" if n == 32 else "1"
            answer = probe_cts._CTS_ORACLE_CASES[128][1][variant][n - 32]
        output[:len(answer)] = answer
        output_len._obj.value = len(answer)
        return CKR_OK

    def C_SignInit(self, session, mechanism, handle):
        assert (session, handle) == (3, 7)
        p = mechanism._obj.pParameter
        self.requested = ctypes.cast(p, ctypes.POINTER(CK_ULONG)).contents.value
        return CKR_OK

    def C_Sign(self, session, data, n, output, output_len):
        assert session == 3
        assert bytes(data[:n]) == probe_mac._MESSAGE
        expected = (48, 24, 48)[self.operations]
        assert expected == self.requested
        self.operations += 1
        if case == "mac-refused-midpoint" and self.operations == 2:
            return CKR_MECHANISM_PARAM_INVALID
        answer = hmac.digest(probe_mac._KEY, bytes(data[:n]), "sha384")[:expected]
        output[:len(answer)] = answer
        output_len._obj.value = len(answer)
        return CKR_OK

    def C_Finalize(self, _):
        return CKR_OK

@pytest.fixture
def p11_characterization_disposable_session():
    return SimpleNamespace(raw=SyntheticRaw(), sh=3, has_mechanism=lambda _: True)

plugin.p11_characterization_disposable_session = p11_characterization_disposable_session
raise SystemExit(pytest.main([
    "-q", "-c", config, "--confcutdir", str(temp), "-p", "no:cacheprovider",
    "-p", "pytest_timeout", "-p", "pkcs11_check.plugin", "-p", "pytest_reportlog.plugin",
    "--p11-module", str(temp / "never-created.so"), "--report-log", log,
    str(path) + "::" + node,
]))
"""


@pytest.mark.parametrize(
    ("case", "operation", "stage", "behavior", "comparison", "facts"),
    [
        ("aes-match", "C_Encrypt", "C_Encrypt", "returned", "match", {}),
        ("aes-mismatch", "C_Encrypt", "C_Encrypt", "returned", "mismatch", {}),
        ("aes-import-reject", "C_CreateObject", "C_CreateObject", "rejected", None, {}),
        ("aes-cleanup-failed", "C_Encrypt", "C_Encrypt", "returned", "match", {}),
        (
            "cts-1",
            "C_Encrypt",
            "C_Encrypt",
            "returned",
            "match",
            {"cts_variant": "CS1", "cts_aligned_mask": 3, "cts_unaligned_mask": 1},
        ),
        (
            "cts-2",
            "C_Encrypt",
            "C_Encrypt",
            "returned",
            "match",
            {"cts_variant": "CS2", "cts_aligned_mask": 3, "cts_unaligned_mask": 6},
        ),
        (
            "cts-3",
            "C_Encrypt",
            "C_Encrypt",
            "returned",
            "match",
            {"cts_variant": "CS3", "cts_aligned_mask": 4, "cts_unaligned_mask": 6},
        ),
        (
            "cts-partial",
            "C_Encrypt",
            "C_Encrypt",
            "rejected",
            "not_applicable",
            {"cts_variant": "unknown", "cts_aligned_mask": 3, "completed_steps": 1},
        ),
        (
            "cts-conflict",
            "C_Encrypt",
            "C_Encrypt",
            "returned",
            "mismatch",
            {"cts_variant": "unknown", "cts_aligned_mask": 4, "cts_unaligned_mask": 1},
        ),
        ("verify-match", "C_Verify", "C_Verify", "returned", "match", {}),
        ("verify-rejected", "C_Verify", "C_Verify", "rejected", "not_applicable", {}),
        (
            "mac-match",
            "C_Sign",
            "C_Sign",
            "returned",
            "match",
            {"completed_steps": 3, "mac_match_mask": 7},
        ),
        (
            "mac-refused-midpoint",
            "C_Sign",
            "C_Sign",
            "rejected",
            "not_applicable",
            {"completed_steps": 1, "mac_match_mask": 1},
        ),
    ],
)
def test_native_crypto_receipt_carries_literal_return_and_precise_stage(
    tmp_path: Path,
    case: str,
    operation: str,
    stage: str,
    behavior: str,
    comparison: str | None,
    facts: dict[str, object],
) -> None:
    log = tmp_path / "report.jsonl"
    config = tmp_path / "pytest.ini"
    config.write_text("[pytest]\n", encoding="utf-8")
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("P11TEST_", "PKCS11_CHECK_", "PYTEST_"))
    }
    child = subprocess.run(
        [sys.executable, "-B", "-c", _CHILD, case, str(log), str(config)],
        env={**env, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTHONIOENCODING": "utf-8"},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        check=False,
    )
    failed_cleanup = case == "aes-cleanup-failed"
    assert child.returncode == int(failed_cleanup), child.stdout + child.stderr
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    calls = [r for r in rows if r.get("$report_type") == "TestReport" and r.get("when") == "call"]
    [call] = calls
    assert call["outcome"] == ("skipped" if case == "aes-import-reject" else "passed")
    [value] = [v for k, v in call["user_properties"] if k == "pkcs11_characterization_v2"]
    assert value["operation"] == operation and value["behavior"] == behavior
    assert value["context"]["returned_stage"] == stage
    for key, expected in facts.items():
        assert value["context"][key] == expected
    oracle_comparison = None if value["oracle"] is None else value["oracle"]["comparison"]
    assert oracle_comparison == comparison
    if value["oracle"] is not None:
        expected_method = "independent_implementation" if case.startswith("mac") else "known_answer"
        assert value["parameters"]["check_method"] == expected_method
    if case == "aes-import-reject":
        assert value["mechanism"] is None and value["ckr"] == 0xD1
        assert value["parameters"] == {
            "key_bits": 128,
            "key_usage": "encrypt",
            "key_encoding": "aes",
        }
    if case == "verify-rejected":
        assert value["ckr"] == 0xC0
    if failed_cleanup:
        [teardown] = [
            r for r in rows if r.get("$report_type") == "TestReport" and r.get("when") == "teardown"
        ]
        assert teardown["outcome"] == "failed"


_DIGEST_KEY_CHILD = r"""
import json
import sys
from pathlib import Path
import pytest

from pkcs11_check import plugin
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.types_std import CKM_AES_ECB, CKM_SHA256, CKR_DEVICE_ERROR

case, log, config, counts_path = sys.argv[1:]
temp = Path(config).parent
path = temp / "probe_synthetic_digest_key.py"
path.write_text(
    "from pkcs11_check.testcases.characterization_disposable.probe_digest_key "
    "import disposable_objects, test_sha256_digest_session_key_public_known_answer\n"
)
counts = {"create_object": 0, "digest_init": 0, "digest_key": 0}


class SyntheticRaw:
    call_log = {}
    call_log_ok = {}
    list_calls = 0

    def available_function_names(self):
        return {"C_DigestKey"} if case.startswith("available-") else set()

    def C_GetMechanismList(self, slot, arr, count_ref):
        self.list_calls += 1
        if case == "entry-missing-refused" and self.list_calls > 2:
            return int(CKR_DEVICE_ERROR)  # the strict read, after the cached inventory
        mechs = [int(CKM_AES_ECB)] if case == "absent" else [int(CKM_AES_ECB), int(CKM_SHA256)]
        if case.startswith("available-"):
            mechs = [int(CKM_AES_ECB)]  # the cached inventory lacks SHA-256
        if case.endswith("complementary") and self.list_calls > 2:
            # Strict read of four announced entries. Fill one leaves the last unwritten and
            # cross-writes the other sentinel at index 2; fill two does the mirror image.
            # Both reads then hold the same multiset including SHA-256, so only the
            # sentinel rejection stops a false proof.
            if self.list_calls == 3:
                count_ref._obj.value = 4
            else:
                arr[0] = 0xFFFFFFF1
                arr[1] = int(CKM_SHA256)
                arr[2] = 0x7FFFFFF2 if self.list_calls == 4 else 0x7FFFFFF1
                count_ref._obj.value = 4
            return 0
        if case in ("shrink-present", "available-shrink-present") and self.list_calls <= 2:
            mechs = [int(CKM_AES_ECB)]  # the cached inventory lacks SHA-256
        elif case in ("shrink-present", "available-shrink-present"):
            # The strict read: two announced, one written and reported, and it is SHA-256.
            if arr is None:
                count_ref._obj.value = 2
                return 0
            arr[0] = int(CKM_SHA256)
            count_ref._obj.value = 1
            return 0
        if case == "entry-missing-shortfill":
            if arr is None:
                count_ref._obj.value = 2
                return 0
            arr[0] = int(CKM_SHA256)  # the second entry is never written
            count_ref._obj.value = 2
            return 0
        if case == "entry-missing-shrinks":
            if arr is None:
                count_ref._obj.value = 2
                return 0
            arr[0] = int(CKM_SHA256)
            count_ref._obj.value = 1
            return 0
        if arr is None:
            count_ref._obj.value = len(mechs)
            return 0
        for i, mech in enumerate(mechs):
            arr[i] = mech
        count_ref._obj.value = len(mechs)
        return 0

    def C_CreateObject(self, *args):
        counts["create_object"] += 1
        return 0

    def C_DigestInit(self, *args):
        counts["digest_init"] += 1
        return 0

    def C_DigestKey(self, *args):
        counts["digest_key"] += 1
        return 0

    def C_Finalize(self, _):
        return 0


@pytest.fixture
def p11_characterization_disposable_session():
    return RawSession(SyntheticRaw(), 3, 7)  # the real, cached inventory


plugin.p11_characterization_disposable_session = p11_characterization_disposable_session
status = pytest.main([
    "-q", "-c", config, "--confcutdir", str(temp), "-p", "no:cacheprovider",
    "-p", "pytest_timeout", "-p", "pkcs11_check.plugin", "-p", "pytest_reportlog.plugin",
    "--p11-module", str(temp / "never-created.so"), "--report-log", log,
    str(path) + "::test_sha256_digest_session_key_public_known_answer",
])
Path(counts_path).write_text(json.dumps(counts), encoding="utf-8")
raise SystemExit(0 if status in (0, 1) else status)
"""


@pytest.mark.parametrize(
    ("case", "advertisement", "reason"),
    [
        ("absent", "not_advertised", "mechanism_not_advertised"),
        ("entry-missing", "advertised", "function_entry_point_unavailable"),
    ],
)
def test_digest_key_gate_records_why_the_operation_was_not_attempted(
    tmp_path: Path, case: str, advertisement: str, reason: str
) -> None:
    log, config, counts = tmp_path / "report.jsonl", tmp_path / "pytest.ini", tmp_path / "c.json"
    config.write_text("[pytest]\n", encoding="utf-8")
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("P11TEST_", "PKCS11_CHECK_", "PYTEST_"))
    }
    child = subprocess.run(
        [sys.executable, "-B", "-c", _DIGEST_KEY_CHILD, case, str(log), str(config), str(counts)],
        env={**env, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTHONIOENCODING": "utf-8"},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert child.returncode == 0, child.stdout + child.stderr
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    calls = [r for r in rows if r.get("$report_type") == "TestReport" and r.get("when") == "call"]
    assert [c["outcome"] for c in calls] == ["skipped", "skipped"]
    for call in calls:
        props = {k: v for k, v in call["user_properties"] if k.startswith("pkcs11_")}
        assert set(props) == {"pkcs11_admission_v1"}
        assert props["pkcs11_admission_v1"] == {
            "operation": "C_DigestKey",
            "mechanism": "CKM_SHA256",
            "inventory_check": "completed",
            "advertisement": advertisement,
            "operation_attempted": False,
            "reason": reason,
        }
    assert json.loads(counts.read_text(encoding="utf-8")) == {
        "create_object": 0,
        "digest_init": 0,
        "digest_key": 0,
    }


@pytest.mark.parametrize(
    ("case", "outcome", "message"),
    [
        ("entry-missing-shrinks", "skipped", "C_DigestKey is unavailable"),
        ("entry-missing-shortfill", "skipped", "C_DigestKey is unavailable"),
        ("shrink-present", "skipped", "C_DigestKey is unavailable"),
        ("available-complementary", "failed", "a new session-object handle"),
        ("available-shrink-present", "failed", "a new session-object handle"),
        ("entry-missing-complementary", "skipped", "C_DigestKey is unavailable"),
        ("entry-missing-refused", "failed", "CKR_DEVICE_ERROR"),
    ],
)
def test_digest_key_entry_point_record_needs_a_proven_inventory(
    tmp_path: Path, case: str, outcome: str, message: str
) -> None:
    log, config, counts = tmp_path / "report.jsonl", tmp_path / "pytest.ini", tmp_path / "c.json"
    config.write_text("[pytest]\n", encoding="utf-8")
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("P11TEST_", "PKCS11_CHECK_", "PYTEST_"))
    }
    child = subprocess.run(
        [sys.executable, "-B", "-c", _DIGEST_KEY_CHILD, case, str(log), str(config), str(counts)],
        env={**env, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTHONIOENCODING": "utf-8"},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert child.returncode == 0, child.stdout + child.stderr
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    calls = [r for r in rows if r.get("$report_type") == "TestReport" and r.get("when") == "call"]
    assert [c["outcome"] for c in calls] == [outcome, outcome]
    # Two reads that agree are a list, also if both are shorter than announced.
    listed = case in ("entry-missing-shrinks", "shrink-present")
    for call in calls:
        claims = [k for k, _ in call["user_properties"] if k == "pkcs11_admission_v1"]
        assert len(claims) == listed
        assert message in json.dumps(call["longrepr"])
    if outcome == "skipped":
        assert json.loads(counts.read_text(encoding="utf-8")) == {
            "create_object": 0,
            "digest_init": 0,
            "digest_key": 0,
        }
