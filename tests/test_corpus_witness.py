"""Static evidence for shipped and adapted test sources, without imports or datasets."""

from __future__ import annotations

import gc
import io
import json
import weakref
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import corpus_witness
from pkcs11_check.core.corpus_witness import acvp_dependencies

SUITE = Path(__file__).resolve().parents[1] / "src/pkcs11_check/testcases/acvp"


def test_package_direct_loader_shapes_are_resolvable() -> None:
    sources = {
        file.relative_to(SUITE).as_posix(): acvp_dependencies(file.read_text(encoding="utf-8"))
        for file in SUITE.rglob("test_*.py")
    }
    assert not {f: d.unresolved for f, d in sources.items() if d.unresolved}
    assert sources["test_acvp_ecdh.py"].pairs == ()
    assert sources["aes/test_xts.py"].pairs == ("ACVP-AES-XTS-1.0", "ACVP-AES-XTS-2.0")
    assert sources["test_acvp_ecdsa.py"].pairs == tuple(
        sorted(
            (
                "ECDSA-SigVer-FIPS186-5",
                "DetECDSA-SigGen-FIPS186-5",
                "ECDSA-SigGen-FIPS186-5",
                "ECDSA-SigGen-1.0",
                "ECDSA-KeyGen-FIPS186-5",
                "ECDSA-KeyGen-1.0",
            )
        )
    )
    assert sources["test_acvp_hmac.py"].pairs == tuple(
        sorted(
            f"HMAC-{name}-2.0"
            for name in (
                "SHA2-224",
                "SHA2-256",
                "SHA2-384",
                "SHA2-512",
                "SHA2-512-224",
                "SHA2-512-256",
                "SHA3-224",
                "SHA3-256",
                "SHA3-384",
                "SHA3-512",
            )
        )
    )
    assert "SHA-1-1.0" not in sources["test_acvp_hash.py"].pairs
    assert "SHAKE-256-1.0" in sources["test_acvp_hash.py"].pairs
    assert "SHA3-384-2.0" in sources["test_acvp_sha3.py"].pairs


def test_references_require_actual_calls_and_resolve_per_loop() -> None:
    data = acvp_dependencies("""
from example import load_acvp_vectors as read
# load_acvp_vectors("COMMENT-1.0")
A = {"LABEL-1.0": "not a directory"}
B = {"B-1.0": ("CKM",)}
for name, (mechanism,) in B.items():
    read(name)
for name in ["C-1.0", "D-1.0"]:
    read(name)
other.load_acvp_vectors(algorithm="SHA-1-1.0")
_load_internal_vectors("G-1.0")
""")
    assert data.pairs == ("B-1.0", "C-1.0", "D-1.0", "SHA-1-1.0")
    assert data.projections == ("G-1.0",)
    assert not data.unresolved


@pytest.mark.parametrize("expr", ["OTHER", "some_call()", "f'ACVP-UNKNOWN-{kind}'", "**other"])
def test_a_known_call_does_not_certify_an_unresolved_one(expr: str) -> None:
    data = acvp_dependencies(f"load_acvp_vectors('KNOWN')\nload_acvp_vectors({expr})")
    assert data.pairs == ("KNOWN",)
    assert data.unresolved == ("load_acvp_vectors",)


def test_consumer_witnesses_parse_each_input_once_without_retaining_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "source"
    root.mkdir()
    data = tmp_path / "data"
    acvp = data / "acvp" / "gen-val" / "json-files"
    files = ("a.py", "b.py")
    for name in files:
        (root / name).write_text(
            "load_acvp_vectors('A')\nload_acvp_vectors('B')\n"
            "load_mlkem_encap_vectors()\nload_mlkem_decap_vectors()\n",
            encoding="utf-8",
        )
    for name in ("A", "B"):
        directory = acvp / name
        directory.mkdir(parents=True)
        (directory / "prompt.json").write_text(
            '{"testGroups":[{"tests":[{"id":1}]}]}', encoding="utf-8"
        )
        (directory / "expectedResults.json").write_text("{}", encoding="utf-8")
    projection = "ML-KEM-encapDecap-FIPS203/internalProjection.json"
    (acvp / projection).parent.mkdir()
    (acvp / projection).write_text(
        '{"testGroups":[{"function":"decapsulation","tests":[]},'
        '{"function":"encapsulation","tests":[{"id":1}]}]}',
        encoding="utf-8",
    )

    class Document(dict[str, Any]):
        pass

    previous: list[weakref.ReferenceType[Document]] = []
    retained: list[int] = []
    loads = json.loads

    def counted(text: str) -> Document:
        gc.collect()
        retained.append(sum(ref() is not None for ref in previous))
        doc = Document(loads(text))
        previous.append(weakref.ref(doc))
        return doc

    with monkeypatch.context() as patch:
        patch.setattr(corpus_witness.json, "loads", counted)
        missing = corpus_witness.missing_corpus_witnesses(
            root=root, data_dir=data, selected_files=files
        )
    assert missing == tuple(
        f"acvp {projection} ({name} via load_mlkem_decap_vectors)" for name in files
    )
    assert retained == [0, 0, 0]


@pytest.mark.parametrize("extra", [0, 1, 200])
def test_witness_reads_are_bounded_and_keep_the_exact_inclusive_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: int
) -> None:
    selected = "test_limbo_fixture.py"
    (tmp_path / selected).write_text("load_limbo_testcases()", encoding="utf-8")
    witness = tmp_path / "x509-limbo" / "limbo.json"
    raw = json.dumps({"testcases": [{"id": "x" * 100_000}]}).encode()
    calls: list[tuple[int, int]] = []

    class Reader(io.BytesIO):
        def read(self, size: int = -1) -> bytes:
            # Exercise short reads as well as a non-final EOF boundary.
            result = super().read(min(size, 8191))
            calls.append((size, len(result)))
            return result

    real_open = Path.open

    def opened(path: Path, *args: Any, **kwargs: Any) -> Any:
        if path == witness:
            return Reader(raw + b" " * extra)
        return real_open(path, *args, **kwargs)

    assert getattr(corpus_witness, "_MAX_WITNESS_BYTES", 128 << 20) == 128 << 20
    monkeypatch.setattr(corpus_witness, "_MAX_WITNESS_BYTES", len(raw), raising=False)
    monkeypatch.setattr(Path, "open", opened)
    missing = corpus_witness.missing_corpus_witnesses(
        root=tmp_path, data_dir=tmp_path, selected_files=[selected]
    )
    failure = f"x509-limbo/limbo.json with testcases ({selected} consumes limbo)"
    assert missing == ((failure,) if extra else ())
    assert calls and all(0 < n <= 1 << 20 for n, _ in calls)
    assert sum(received for _, received in calls) == len(raw) + int(bool(extra))


@pytest.mark.parametrize("payload", [b"{}", b"[]", b"\xef\xbb\xbf[1]", b"\xff", b"{"])
def test_witness_unusable_cctv_input_does_not_count(tmp_path: Path, payload: bytes) -> None:
    selected = "test_cctv_ed25519.py"
    (tmp_path / selected).write_text("", encoding="utf-8")
    witness = tmp_path / "cctv" / "ed25519" / "ed25519vectors.json"
    witness.parent.mkdir(parents=True)
    witness.write_bytes(payload)
    missing = corpus_witness.missing_corpus_witnesses(
        root=tmp_path, data_dir=tmp_path, selected_files=[selected]
    )
    assert missing == (f"cctv/ed25519/ed25519vectors.json ({selected} consumes it)",)


def test_a_name_with_a_placeholder_is_no_file_name(tmp_path: Path) -> None:
    """A message such as f"mlkem_{bits}_encaps_test.json" must not ask for "_encaps_test.json"."""
    root = tmp_path / "source"
    root.mkdir()
    (root / "a.py").write_text(
        'FILES = [WYCHEPROOF_DIR / "aes_gcm_test.json"]\n'
        'TEXT = f"no key in mlkem_{bits}_encaps_test.json"\n'
        'MORE = WYCHEPROOF_DIR.glob("ecdsa_*_sha256_test.json")\n',
        encoding="utf-8",
    )
    missing = corpus_witness.missing_corpus_witnesses(
        root=root, data_dir=tmp_path / "data", selected_files=("a.py",)
    )
    assert [line.split()[0] for line in missing] == ["wycheproof/testvectors_v1/aes_gcm_test.json"]


def test_the_suite_asks_only_for_whole_wycheproof_names(tmp_path: Path) -> None:
    """Each name that the planner takes out of a test file has the algorithm in front."""
    root = SUITE.parent
    files = sorted(p.relative_to(root).as_posix() for p in root.rglob("test_*.py"))
    missing = corpus_witness.missing_corpus_witnesses(
        root=root, data_dir=tmp_path, selected_files=files
    )
    names = {
        line.split()[0].rpartition("/")[2]
        for line in missing
        if line.startswith("wycheproof/testvectors_v1/") and "globs it" not in line
    }
    assert len(names) > 100
    assert [name for name in sorted(names) if not name[0].isalpha()] == []
