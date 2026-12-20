"""Public digest recipes use fixed input, stage-specific returns and separate oracles."""

import hashlib
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from tests.test_characterization_digest_admission import Scripted, listing, session

_ALGORITHMS = {
    "md5": ck.CKM_MD5,
    "sha1": ck.CKM_SHA_1,
    "ripemd160": ck.CKM_RIPEMD160,
    "sha512_224": ck.CKM_SHA512_224,
    "sha512_256": ck.CKM_SHA512_256,
    "blake2b_160": ck.CKM_BLAKE2B_160,
    "blake2b_256": ck.CKM_BLAKE2B_256,
    "blake2b_384": ck.CKM_BLAKE2B_384,
    "blake2b_512": ck.CKM_BLAKE2B_512,
}


def _reference(name):
    if name.startswith("blake2b"):
        return hashlib.blake2b(b"abc", digest_size=int(name.split("_")[-1]) // 8).digest()
    if name not in hashlib.algorithms_available:
        # Some Windows builds only expose the hashlib guaranteed algorithms.
        return bytes.fromhex(
            {
                "ripemd160": "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
                "sha512_224": "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
                "sha512_256": "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
            }[name]
        )
    return hashlib.new(name, b"abc", usedforsecurity=False).digest()


@pytest.mark.parametrize("algorithm", _ALGORITHMS)
@pytest.mark.parametrize("shape", ("single", "multipart"))
def test_public_digest_binds_mechanism_and_exact_oracle(monkeypatch, algorithm, shape):
    from pkcs11_check.testcases.characterization import probe_digest_families as family

    answer = _reference(algorithm)
    raw = SimpleNamespace(call_log={})
    module = SimpleNamespace(
        sh=7, raw=raw, has_mechanism=lambda n: n == str(_ALGORITHMS[algorithm])
    )
    for mode in ("good", "bad", "refused", "device"):
        calls = []

        def run(actual, sh, mechanism, chunks):
            assert actual is raw and sh == 7 and mechanism == _ALGORITHMS[algorithm]
            assert chunks == (b"abc" if shape == "single" else (b"a", b"bc"))
            calls.append(chunks)
            if mode in ("refused", "device"):
                raise CkrAssertionError(
                    "synthetic",
                    ck.CKR_FUNCTION_NOT_SUPPORTED if mode == "refused" else ck.CKR_DEVICE_ERROR,
                    "C_DigestInit",
                )
            return answer if mode == "good" else bytes(len(answer))

        monkeypatch.setattr(
            family, "digest_single" if shape == "single" else "digest_multipart", run
        )
        props = []

        def measure():
            family.test_digest_public_abc(
                module, lambda k, v: props.append((k, v)), algorithm, shape
            )

        if mode == "device":
            with pytest.raises(CkrAssertionError):
                measure()
            assert props[0][0] == "pkcs11_profile_error_v1" and props[0][1]["ckr"] == 0x30
            continue
        measure()
        [(tag, obs)] = props
        assert len(calls) == 1 and tag == "pkcs11_characterization_v2" and valid_observation(obs)
        assert obs["parameters"]["check_method"] == "known_answer"
        assert obs["parameters"]["chunk_lengths"] == ([3] if shape == "single" else [1, 2])
        assert obs["operation"] == ("C_Digest" if shape == "single" else "C_DigestFinal")
        assert obs["context"]["mechanism_id"] == int(_ALGORITHMS[algorithm])
        assert (
            obs["oracle"]["comparison"]
            == {"good": "match", "bad": "mismatch", "refused": "not_applicable"}[mode]
        )
        if mode == "refused":
            assert obs["context"]["returned_stage"] == "C_DigestInit" and obs["ckr"] == 0x54


def test_missing_public_digest_does_not_dispatch_or_claim_a_result():
    from pkcs11_check.testcases.characterization import probe_digest_families as family

    raw = Scripted(*listing())
    s = session(raw)
    s._mechanisms = frozenset()
    s._mechanism_ids = frozenset()
    props = []
    with pytest.raises(pytest.skip.Exception):
        family.test_digest_public_abc(s, lambda k, v: props.append((k, v)), "ripemd160", "single")
    assert raw.calls == 3 and props[0][0] == "pkcs11_admission_v1"
    assert props[0][1]["mechanism"] == "CKM_RIPEMD160"
