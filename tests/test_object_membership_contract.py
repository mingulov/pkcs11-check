"""Provider-free membership controls across FindObjects page boundaries."""

from __future__ import annotations

import ctypes
import itertools
from collections import deque
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import recipes
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_ISSUER,
    CKA_LABEL,
    CKA_SERIAL_NUMBER,
    CKA_SUBJECT,
    CKA_VALUE,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases import _search_match
from pkcs11_check.testcases import test_data_objects as data
from pkcs11_check.testcases import test_duplicate_labels as duplicate
from pkcs11_check.testcases import test_object as objects
from pkcs11_check.testcases import test_object_search_patterns as patterns
from pkcs11_check.testcases import test_search as search
from pkcs11_check.testcases.x509 import test_search as certificates


@pytest.fixture(autouse=True)
def _records() -> Iterator[None]:
    C.clear()
    try:
        yield
    finally:
        C.clear()


class _Cursor:
    """Script short positive pages explicitly; a read past the script fails."""

    def __init__(self, *pages: list[int]) -> None:
        self.pages = deque(pages)
        self.calls = 0
        self.final = 0
        self.active = False
        self.destroyed: list[int] = []
        self.session = SimpleNamespace(
            sh=7,
            raw=SimpleNamespace(
                C_FindObjectsInit=self.start,
                C_FindObjects=self.advance,
                C_FindObjectsFinal=self.finish,
                C_DestroyObject=self.destroy,
                C_GetAttributeValue=lambda *_args: int(CKR_OBJECT_HANDLE_INVALID),
            ),
        )

    def start(self, sh: int, _attrs: Any, _n: int) -> int:
        assert sh == 7 and not self.active
        self.active = True
        return int(CKR_OK)

    def advance(self, sh: int, out: Any, capacity: int, count: Any) -> int:
        assert sh == 7 and self.active
        self.calls += 1
        page = self.pages.popleft()
        assert len(page) <= capacity
        for i, handle in enumerate(page):
            out[i] = handle
        ctypes.cast(count, ctypes.POINTER(CK_ULONG)).contents.value = len(page)
        return int(CKR_OK)

    def finish(self, sh: int) -> int:
        assert sh == 7 and self.active
        self.final += 1
        self.active = False
        return int(CKR_OK)

    def destroy(self, sh: int, handle: int) -> int:
        assert sh == 7 and not self.active
        self.destroyed.append(handle)
        return int(CKR_OK)


@pytest.mark.parametrize("others", [0, 206, 207, 520])
def test_bulk_labels_require_membership_not_a_page(
    monkeypatch: pytest.MonkeyPatch, others: int
) -> None:
    created = list(range(1001, 1051))
    ids = list(range(1, others + 1)) + created
    cursor = _Cursor(*(ids[i : i + 256] for i in range(0, len(ids), 256)))
    generated = iter(created)
    reads: list[int] = []

    def read(_raw: Any, _sh: int, handle: int, attrs: list[int]) -> dict[int, str]:
        assert not cursor.active and attrs == [CKA_LABEL]
        reads.append(handle)
        return {CKA_LABEL: f"bulk-{handle - 1001:03d}" if handle in created else "unrelated"}

    names = map("bulk-{:03d}".format, itertools.count())
    monkeypatch.setattr(search, "new_object_label", lambda: next(names))
    monkeypatch.setattr(search, "gen_aes_key_or_xfail", lambda *_a, **_kw: next(generated))
    monkeypatch.setattr(search, "read_attributes", read)
    search.TestObjectSearch().test_find_many_objects(cursor.session)
    assert cursor.final == 1 and not cursor.pages
    assert cursor.destroyed == reads == created
    assert not C.get_records()


@pytest.mark.parametrize("case", ["later", "short", "missing", "omitted", "alias"])
def test_data_class_membership(monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    pages = {
        "later": [list(range(1, 257)), [300]],
        "short": [[1], [2], [300]],
        "missing": [[1], [2], []],
        "omitted": [[300]],
        "alias": [[1], [400], []],
    }[case]
    cursor = _Cursor(*pages)
    reads: list[int] = []

    def read(_raw: Any, _sh: int, handle: int, attrs: list[int]) -> dict[int, str]:
        assert not cursor.active and attrs == [CKA_LABEL]
        reads.append(handle)
        if case == "omitted":
            return {}
        return {CKA_LABEL: "wanted" if handle in {300, 400} else "other"}

    monkeypatch.setattr(data, "new_object_label", lambda: "wanted")
    monkeypatch.setattr(data, "create_object", lambda *_a: 300)
    monkeypatch.setattr(data, "read_attributes", read)
    check = data.TestDataObjectSearch().test_search_by_class_only
    if case == "missing":
        with pytest.raises(AssertionError):
            check(cursor.session)
    else:
        check(cursor.session)
    assert cursor.final == 1 and cursor.calls == len(pages)
    assert cursor.destroyed == [300]
    if case in {"short", "later", "omitted"}:
        assert reads == [300]
    assert [r.reason for r in C.get_records()] == (["not_operational"] if case == "omitted" else [])


@pytest.mark.parametrize("route", ["two", "data", "mixed", "pair", "multi"])
def test_two_distinct_results_across_short_pages(
    monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    cursor = _Cursor([21], [21], [22])
    created = iter((21, 22))

    def create(*_a: Any, **_kw: Any) -> int:
        return next(created)

    def read(_raw: Any, _sh: int, handle: int, attrs: list[int]) -> dict[int, bytes]:
        assert not cursor.active and attrs == [CKA_VALUE]
        return {CKA_VALUE: b"first" if handle == 21 else b"second"}

    monkeypatch.setattr(duplicate, "skip_if_data_objects_unsupported", lambda *_a: None)
    monkeypatch.setattr(duplicate, "gen_aes_key_or_xfail", create)
    monkeypatch.setattr(duplicate, "create_object", create)
    monkeypatch.setattr(duplicate, "read_attributes", read)
    monkeypatch.setattr(patterns, "gen_aes_key_or_xfail", create)
    monkeypatch.setattr(patterns, "gen_rsa_keypair_or_xfail", lambda *_a, **_kw: (21, 22))
    checks = {
        "two": duplicate.TestDuplicateLabels().test_two_keys_same_label,
        "data": duplicate.TestDuplicateLabels().test_data_objects_same_label,
        "mixed": duplicate.TestDuplicateLabels().test_different_types_same_label,
        "pair": patterns.TestKeypairIDLinkage().test_find_all_by_id,
        "multi": patterns.TestMultiAttributeSearch().test_search_by_label_and_type,
    }
    checks[route](cursor.session)
    assert cursor.calls == 3 and cursor.final == 1
    assert cursor.destroyed == [21, 22]
    assert not C.get_records()


def test_a_search_ends_with_an_empty_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fewer objects than asked for may be a part of the answer."""
    cursor = _Cursor([7], [])
    monkeypatch.setattr(search, "gen_aes_key_or_xfail", lambda *_a, **_kw: 7)
    search.TestObjectSearch().test_find_by_label(cursor.session)
    assert (cursor.calls, cursor.final) == (2, 1)
    assert cursor.destroyed == [7]


def test_incomplete_bulk_setup_releases_every_created_object(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cursor = _Cursor()
    handles = iter([1, 2, 3])

    def create(*_a: Any, **_kw: Any) -> int:
        handle = next(handles, None)
        if handle is None:
            raise RuntimeError("interrupted setup")
        return handle

    monkeypatch.setattr(search, "gen_aes_key_or_xfail", create)
    with pytest.raises(RuntimeError, match="interrupted setup"):
        search.TestObjectSearch().test_find_many_objects(cursor.session)
    assert cursor.destroyed == [1, 2, 3]
    assert not cursor.calls and not cursor.active


def test_partial_search_is_not_absence_or_sufficient_evidence() -> None:
    cursor = _Cursor([21], [21], [22])
    with pytest.raises(AssertionError, match="search is incomplete"):
        recipes.find_object_witnesses(cursor.session.raw, 7, None, minimum=2, max_pages=2)
    assert cursor.calls == 2 and cursor.final == 1 and not cursor.active


def test_invalid_handle_is_not_positive_evidence() -> None:
    cursor = _Cursor([21, 0])
    with pytest.raises(AssertionError, match="zero handle"):
        recipes.find_object_witnesses(cursor.session.raw, 7, None, minimum=2)
    assert cursor.calls == cursor.final == 1 and not cursor.active


@pytest.mark.parametrize(
    ("minimum", "targets"),
    [(None, ()), (0, ()), (None, (0,)), (None, (21, 21)), (2, (21,))],
)
def test_witness_predicate_checked_before_search(
    minimum: int | None, targets: tuple[int, ...]
) -> None:
    cursor = _Cursor()
    with pytest.raises(ValueError):
        recipes.find_object_witnesses(
            cursor.session.raw, 7, None, minimum=minimum, target_handles=targets
        )
    assert cursor.calls == cursor.final == 0 and not cursor.active


def test_minimum_shortfall_after_exhaustion_preserves_distinct_candidates() -> None:
    cursor = _Cursor([21], [21], [])
    assert recipes.find_object_witnesses(cursor.session.raw, 7, None, minimum=2) == [21]
    assert cursor.calls == 3 and cursor.final == 1 and not cursor.active


@pytest.mark.parametrize("route", ["two", "data", "mixed", "multi"])
def test_interrupted_second_creation_releases_first_object(
    monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    cursor = _Cursor()
    created = iter([21])

    def create(*_a: Any, **_kw: Any) -> int:
        handle = next(created, None)
        if handle is None:
            raise RuntimeError("interrupted setup")
        return handle

    monkeypatch.setattr(duplicate, "skip_if_data_objects_unsupported", lambda *_a: None)
    monkeypatch.setattr(duplicate, "gen_aes_key_or_xfail", create)
    monkeypatch.setattr(duplicate, "create_object", create)
    monkeypatch.setattr(patterns, "gen_aes_key_or_xfail", create)
    checks = {
        "two": duplicate.TestDuplicateLabels().test_two_keys_same_label,
        "data": duplicate.TestDuplicateLabels().test_data_objects_same_label,
        "mixed": duplicate.TestDuplicateLabels().test_different_types_same_label,
        "multi": patterns.TestMultiAttributeSearch().test_search_by_label_and_type,
    }
    with pytest.raises(RuntimeError, match="interrupted setup"):
        checks[route](cursor.session)
    assert cursor.destroyed == [21]
    assert not cursor.calls and not cursor.active


@pytest.mark.parametrize("case", ["later", "alias", "missing", "interrupted"])
def test_session_pair_needs_both_labels(monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    pages = {
        "later": [[1], [21], [22]],
        "alias": [[41], [42], []],
        "missing": [[21], []],
        "interrupted": [],
    }[case]
    cursor = _Cursor(*pages)
    created = iter([21] if case == "interrupted" else [21, 22])
    reads: list[int] = []

    def create(*_a: Any, **_kw: Any) -> int:
        handle = next(created, None)
        if handle is None:
            raise RuntimeError("interrupted setup")
        return handle

    def read(_raw: Any, _sh: int, handle: int, attrs: list[int]) -> dict[int, str]:
        assert not cursor.active and attrs == [CKA_LABEL]
        reads.append(handle)
        return {
            CKA_LABEL: {21: "multi-1", 22: "multi-2", 41: "multi-1", 42: "multi-2"}.get(
                handle, "other"
            )
        }

    names = iter(["multi-1", "multi-2"])
    monkeypatch.setattr(objects, "new_object_label", lambda: next(names))
    monkeypatch.setattr(objects, "gen_aes_key_or_xfail", create)
    monkeypatch.setattr(objects, "read_attributes", read)
    check = objects.TestSessionObjects().test_multiple_keys_same_type
    if case == "interrupted":
        with pytest.raises(RuntimeError, match="interrupted setup"):
            check(cursor.session)
        assert cursor.final == 0 and cursor.destroyed == [21]
        return
    if case == "missing":
        with pytest.raises(AssertionError):
            check(cursor.session)
    else:
        check(cursor.session)
    assert reads == {"later": [21, 22], "alias": [41, 42], "missing": [21]}[case]
    assert cursor.calls == len(pages) and cursor.final == 1
    assert cursor.destroyed == [21, 22]


def test_empty_sample_after_successful_creation_is_not_a_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cursor = _Cursor([])
    monkeypatch.setattr(objects, "gen_aes_key_or_xfail", lambda *_a, **_kw: 21)
    C.set_mechanism("CKM_STALE", operation="C_GenerateKey")
    with pytest.raises(pytest.fail.Exception):
        objects.TestSessionObjects().test_find_by_object_class(cursor.session)
    assert cursor.calls == cursor.final == 1 and cursor.destroyed == [21]
    (record,) = C.get_records()
    assert (record.reason, record.kind, record.mechanism, record.operation) == (
        "wrong_result",
        "metadata",
        None,
        "C_FindObjects",
    )


@pytest.mark.parametrize("case", ["four-later", "true-miss"])
def test_certificate_handle_search_needs_a_witness_or_exhaustion(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    pages = [[1], [2], []] if case == "true-miss" else [[1], [21], []] * 4
    cursor = _Cursor(*pages)
    fields = {CKA_SUBJECT: b"subject", CKA_ISSUER: b"issuer", CKA_SERIAL_NUMBER: b"serial"}
    monkeypatch.setattr(certificates, "skip_unless_cert_storage", lambda *_: None)
    monkeypatch.setattr(certificates, "pem_to_der", lambda *_: b"fixture")
    made = iter((21, 22))
    monkeypatch.setattr(certificates, "import_cert_object", lambda *_a, **_k: next(made))
    monkeypatch.setattr(_search_match, "told_attribute", lambda *_a: fields[CKA_SUBJECT])
    monkeypatch.setattr(
        certificates, "read_attributes", lambda _raw, _sh, _h, attrs: {attrs[0]: fields[attrs[0]]}
    )

    def check() -> None:
        certificates.TestCertificateSearchExtended().test_search_by_attributes_extracted(
            {"id": "fixture", "peer_certificate": "fixture"}, cursor.session, object(), "v3.0"
        )

    C.set_mechanism("CKM_STALE", operation="C_GenerateKey")
    if case == "true-miss":
        with pytest.raises(pytest.fail.Exception):
            check()
        (record,) = C.get_records()
        assert (record.reason, record.mechanism, record.operation) == (
            "wrong_result",
            None,
            "C_FindObjects",
        )
    else:
        check()
        assert not C.get_records()
    assert cursor.final == (1 if case == "true-miss" else 4)
    assert cursor.destroyed == [21, 22] and cursor.calls == len(pages)
