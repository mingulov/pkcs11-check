"""Production-method contracts for QC7c CKA_UNIQUE_ID (#59.4).

Scope split (Task 18 brief ruling 6): this file covers QC7c only.
QC7a/QC7b/QC7d contracts live in ``test_attribute_encoding_contract.py``.

Every production leg is driven through its real testcase method in
``pkcs11_check.testcases.test_object_identity`` against a scriptable
fake token at the raw ``C_*`` layer. Fakes only; no provider is loaded.
Records must never carry unique-id bytes -- lengths only.
"""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Iterator
from functools import partial
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CK_INFO,
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_UNIQUE_ID,
    CKO_PRIVATE_KEY,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_GENERAL_ERROR,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import test_object_identity as identity_case
from tests._skip_assert import assert_skips, assert_xfails

pytestmark = pytest.mark.usefixtures("usual_sizes")

_OK = int(CKR_OK)
_TYPE_INVALID = int(CKR_ATTRIBUTE_TYPE_INVALID)
_READ_ONLY = int(CKR_ATTRIBUTE_READ_ONLY)
_GENERAL = int(CKR_GENERAL_ERROR)
_UNAVAILABLE = int(CK_UNAVAILABLE_INFORMATION)
_UID = int(CKA_UNIQUE_ID)
_CALLER_UID = b"caller-supplied-id"


def _decode_template(tmpl: Any, count: int) -> dict[int, bytes]:
    if tmpl is None:
        assert count == 0
        return {}
    decoded: dict[int, bytes] = {}
    for i in range(count):
        attr = tmpl[i]
        alen = int(attr.ulValueLen)
        addr = attr.pValue
        decoded[int(attr.type)] = ctypes.string_at(addr, alen) if addr and alen > 0 else b""
    return decoded


def _write_handle(ptr: Any, handle: int) -> None:
    ctypes.cast(ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = handle


class _IdentityRaw:
    """Scriptable fake token for the QC7c production methods."""

    def __init__(self) -> None:
        self.objects: dict[int, dict[int, bytes]] = {}
        self.destroyed: list[int] = []
        self.staged: list[int] = []
        self.create_calls: list[dict[int, bytes]] = []
        self.genkey_calls: list[dict[int, bytes]] = []
        self.copy_calls: list[dict[int, bytes]] = []
        self.attr_reads: list[int] = []
        self._next_handle = 200
        self._uid_counter = 0
        self._search: list[int] = []
        # Knobs.
        self.version: tuple[int, int] = (3, 2)
        self.getinfo_rv = _OK
        self.uid_mode = "fresh"  # fresh | missing | empty | duplicate | nonutf8
        self.copy_uid_mode = "fresh"  # fresh | same
        self.override_mode = "read_only"  # read_only | general | type_invalid | honor | ignore
        # O1 knobs: value written into the output handle on an override
        # refusal (None leaves the prefilled sentinel untouched), and a
        # per-operation object leaked before returning the refusal.
        self.override_handle_write: int | None = None
        # R3F13 knob: explicit refusal RV for caller-UID templates.
        self.override_refusal_rv: int | None = None
        self.override_leak_by_op: dict[str, str] = {}  # op -> labeled | unlabeled
        self.override_leak_write_created: bool = False
        # R2 knob: on an accepting override leg, return CKR_OK with this
        # pre-existing handle and allocate nothing.
        self.override_ok_existing_handle: int | None = None
        # R1 knob: plant an unrelated token object during the refused op.
        self.override_foreign_delta_by_op: dict[str, bool] = {}
        # C3 knobs: per-call derive/unwrap RV scripts (None = success).
        self.derive_script: list[int | None] = []
        self.unwrap_script: list[int | None] = []
        self.derived_handles: list[int] = []
        self.unwrapped_handles: list[int] = []
        self.foreign_delta_handle: int | None = None
        # R3F2 knobs: per-op successful-output handle overrides (sticky;
        # the op returns CKR_OK with this handle and allocates nothing),
        # keypair-half overrides, and baseline Find refusals.
        self.ok_handle_by_op: dict[str, int] = {}
        self.ok_keypair_handles: tuple[int, int] | None = None
        self.find_script: list[int | None] = []

    def _fresh_uid(self) -> bytes:
        self._uid_counter += 1
        if self.uid_mode == "duplicate":
            return b"same-id-for-all"
        if self.uid_mode == "nonutf8":
            return b"\xff\xfe" + str(self._uid_counter).encode()
        return f"uid-{self._uid_counter}".encode()

    def _alloc(self, attrs: dict[int, bytes], *, uid: bytes | None = None) -> int:
        self._next_handle += 1
        handle = self._next_handle
        stored = dict(attrs)
        if uid is not None:
            stored[_UID] = uid
        elif self.uid_mode == "missing":
            stored.pop(_UID, None)
        elif self.uid_mode == "empty":
            stored[_UID] = b""
        else:
            stored[_UID] = self._fresh_uid()
        self.objects[handle] = stored
        self.staged.append(handle)
        return handle

    def _override_outcome(self, attrs: dict[int, bytes]) -> int | None:
        """Return a refusal RV for a caller-UID template, or None to create."""
        if _UID not in attrs:
            return None
        if self.override_refusal_rv is not None:
            return self.override_refusal_rv
        if self.override_mode == "read_only":
            return _READ_ONLY
        if self.override_mode == "general":
            return _GENERAL
        if self.override_mode == "type_invalid":
            return _TYPE_INVALID
        return None  # honor / ignore: create

    def _apply_override_refusal(
        self, op: str, attrs: dict[int, bytes], handle_ptr: Any
    ) -> int | None:
        """Refuse a caller-UID template, applying the O1 leak/handle knobs."""
        refusal = self._override_outcome(attrs)
        if refusal is None:
            return None
        leak = self.override_leak_by_op.get(op, "none")
        if leak != "none":
            leak_attrs = dict(attrs)
            if leak == "unlabeled":
                leak_attrs.pop(int(CKA_LABEL), None)
            leaked = self._alloc(leak_attrs)
            if self.override_leak_write_created:
                _write_handle(handle_ptr, leaked)
        if self.override_foreign_delta_by_op.get(op):
            foreign_attrs = {
                int(CKA_LABEL): b"foreign-delta",
                int(CKA_TOKEN): b"\x01",
                int(CKA_CLASS): int(CKO_PRIVATE_KEY).to_bytes(
                    ctypes.sizeof(CK_ULONG), sys.byteorder
                ),
            }
            self.foreign_delta_handle = self._alloc(foreign_attrs, uid=b"foreign-id")
        if self.override_handle_write is not None:
            _write_handle(handle_ptr, self.override_handle_write)
        return refusal

    def _apply_override_ok_existing(self, attrs: dict[int, bytes], handle_ptr: Any) -> bool:
        if _UID not in attrs or self.override_ok_existing_handle is None:
            return False
        _write_handle(handle_ptr, self.override_ok_existing_handle)
        return True

    def _alloc_with_override(self, attrs: dict[int, bytes]) -> int:
        if _UID in attrs and self.override_mode == "honor":
            return self._alloc(attrs, uid=attrs[_UID])
        return self._alloc(attrs)

    # -- info / reads -------------------------------------------------------
    def C_GetInfo(self, info_ptr: Any) -> int:  # noqa: N802
        if self.getinfo_rv != _OK:
            return self.getinfo_rv
        info = ctypes.cast(info_ptr, ctypes.POINTER(CK_INFO)).contents
        info.cryptokiVersion.major = self.version[0]
        info.cryptokiVersion.minor = self.version[1]
        return _OK

    def C_GetAttributeValue(self, _sh: int, handle: int, tmpl: Any, count: int) -> int:  # noqa: N802
        self.attr_reads.append(int(handle))
        stored = self.objects.get(int(handle))
        if stored is None:
            # R4-F1: a real provider answers HANDLE_INVALID for unknown
            # handles; asserting here would hide unproved-ownership paths.
            return int(CKR_OBJECT_HANDLE_INVALID)
        row_rvs: list[int] = []
        for i in range(count):
            attr = int(tmpl[i].type)
            cap = int(tmpl[i].ulValueLen)
            addr = tmpl[i].pValue
            blob = stored.get(attr)
            if blob is None:
                tmpl[i].ulValueLen = _UNAVAILABLE
                row_rvs.append(_TYPE_INVALID)
                continue
            if addr:
                ctypes.memmove(addr, blob, min(len(blob), cap))
            tmpl[i].ulValueLen = len(blob)
            row_rvs.append(_OK)
        return _TYPE_INVALID if _TYPE_INVALID in row_rvs else _OK

    # -- creators -------------------------------------------------------------
    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, handle_ptr: Any) -> int:  # noqa: N802
        if count == 0:
            return int(CKR_TEMPLATE_INCOMPLETE)
        attrs = _decode_template(tmpl, int(count))
        self.create_calls.append(attrs)
        refusal = self._apply_override_refusal("create", attrs, handle_ptr)
        if refusal is not None:
            return refusal
        if self._apply_override_ok_existing(attrs, handle_ptr):
            return _OK
        if "create" in self.ok_handle_by_op:
            _write_handle(handle_ptr, self.ok_handle_by_op["create"])
            return _OK
        _write_handle(handle_ptr, self._alloc_with_override(attrs))
        return _OK

    def C_GenerateKey(  # noqa: N802
        self, _sh: int, _mech: Any, tmpl: Any, count: int, handle_ptr: Any
    ) -> int:
        attrs = _decode_template(tmpl, int(count))
        # Generated secret keys always expose their class on readback.
        attrs.setdefault(
            int(CKA_CLASS), int(CKO_SECRET_KEY).to_bytes(ctypes.sizeof(CK_ULONG), sys.byteorder)
        )
        self.genkey_calls.append(attrs)
        refusal = self._apply_override_refusal("generate", attrs, handle_ptr)
        if refusal is not None:
            return refusal
        if self._apply_override_ok_existing(attrs, handle_ptr):
            return _OK
        if "generate" in self.ok_handle_by_op:
            _write_handle(handle_ptr, self.ok_handle_by_op["generate"])
            return _OK
        _write_handle(handle_ptr, self._alloc_with_override(attrs))
        return _OK

    def C_GenerateKeyPair(  # noqa: N802
        self,
        _sh: int,
        _mech: Any,
        pub_tmpl: Any,
        pub_count: int,
        priv_tmpl: Any,
        priv_count: int,
        pub_ptr: Any,
        priv_ptr: Any,
    ) -> int:
        if self.ok_keypair_handles is not None:
            _write_handle(pub_ptr, self.ok_keypair_handles[0])
            _write_handle(priv_ptr, self.ok_keypair_handles[1])
            return _OK
        halves = _decode_template(pub_tmpl, pub_count), _decode_template(priv_tmpl, priv_count)
        for attrs, out in zip(halves, (pub_ptr, priv_ptr), strict=True):
            refusal = self._apply_override_refusal("pair", attrs, out)
            if refusal is not None:
                return refusal
        pub, priv = (self._alloc_with_override(attrs) for attrs in halves)
        _write_handle(pub_ptr, pub)
        _write_handle(priv_ptr, priv)
        return _OK

    def C_SetAttributeValue(self, _sh: int, handle: int, tmpl: Any, count: int) -> int:  # noqa: N802
        attrs = _decode_template(tmpl, count)
        refusal = self._override_outcome(attrs)
        if refusal is None and self.override_mode == "honor":
            self.objects[handle].update(attrs)
        return _OK if refusal is None else refusal

    def C_CopyObject(  # noqa: N802
        self, _sh: int, handle: int, tmpl: Any, count: int, handle_ptr: Any
    ) -> int:
        attrs = _decode_template(tmpl, int(count)) if tmpl is not None else {}
        self.copy_calls.append(attrs)
        refusal = self._apply_override_refusal("copy", attrs, handle_ptr)
        if refusal is not None:
            return refusal
        if self._apply_override_ok_existing(attrs, handle_ptr):
            return _OK
        if "copy" in self.ok_handle_by_op:
            _write_handle(handle_ptr, self.ok_handle_by_op["copy"])
            return _OK
        source = dict(self.objects.get(int(handle), {}))
        source.update(attrs)
        if _UID in attrs and self.override_mode == "honor":
            copied = self._alloc(source, uid=attrs[_UID])
        elif self.copy_uid_mode == "same":
            copied = self._alloc(source, uid=source.get(_UID, b""))
        else:
            copied = self._alloc(source)
        _write_handle(handle_ptr, copied)
        return _OK

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, _mech: Any, base: int, tmpl: Any, count: int, handle_ptr: Any
    ) -> int:
        assert int(base) in self.objects, f"derive from unknown handle {base}"
        if self.derive_script:
            scripted = self.derive_script.pop(0)
            if scripted is not None:
                return scripted
        if "derive" in self.ok_handle_by_op:
            _write_handle(handle_ptr, self.ok_handle_by_op["derive"])
            return _OK
        attrs = _decode_template(tmpl, int(count))
        handle = self._alloc(attrs)
        self.derived_handles.append(handle)
        _write_handle(handle_ptr, handle)
        return _OK

    def C_WrapKey(  # noqa: N802
        self, _sh: int, _mech: Any, wrapping: int, target: int, out: Any, out_len: Any
    ) -> int:
        assert int(wrapping) in self.objects and int(target) in self.objects
        blob = b"W" * 24
        out_len_ref = ctypes.cast(out_len, ctypes.POINTER(CK_ULONG)).contents
        if out is None:
            out_len_ref.value = len(blob)
            return int(CKR_BUFFER_TOO_SMALL)
        ctypes.memmove(out, blob, len(blob))
        out_len_ref.value = len(blob)
        return _OK

    def C_UnwrapKey(  # noqa: N802
        self,
        _sh: int,
        _mech: Any,
        unwrapping: int,
        _blob: Any,
        _blob_len: int,
        tmpl: Any,
        count: int,
        handle_ptr: Any,
    ) -> int:
        assert int(unwrapping) in self.objects, f"unwrap with unknown handle {unwrapping}"
        if self.unwrap_script:
            scripted = self.unwrap_script.pop(0)
            if scripted is not None:
                return scripted
        if "unwrap" in self.ok_handle_by_op:
            _write_handle(handle_ptr, self.ok_handle_by_op["unwrap"])
            return _OK
        attrs = _decode_template(tmpl, int(count))
        handle = self._alloc(attrs)
        self.unwrapped_handles.append(handle)
        _write_handle(handle_ptr, handle)
        return _OK

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        self.destroyed.append(int(handle))
        self.objects.pop(int(handle), None)
        return _OK

    # -- search -----------------------------------------------------------------
    def C_FindObjectsInit(self, _sh: int, tmpl: Any, count: int) -> int:  # noqa: N802
        if self.find_script:
            scripted = self.find_script.pop(0)
            if scripted is not None:
                return scripted
        wanted = _decode_template(tmpl, int(count))
        label = wanted.get(int(CKA_LABEL))
        self._search = [
            handle
            for handle, attrs in self.objects.items()
            if label is None or attrs.get(int(CKA_LABEL)) == label
        ]
        return _OK

    def C_FindObjects(self, _sh: int, handles: Any, max_count: int, found_ptr: Any) -> int:  # noqa: N802
        take = self._search[: int(max_count)]
        for i, handle in enumerate(take):
            handles[i] = handle
        ctypes.cast(found_ptr, ctypes.POINTER(CK_ULONG)).contents.value = len(take)
        self._search = self._search[len(take) :]
        return _OK

    def C_FindObjectsFinal(self, _sh: int) -> int:  # noqa: N802
        return _OK

    # -- KEM ----------------------------------------------------------------------
    def C_EncapsulateKey(  # noqa: N802
        self,
        _sh: int,
        _mech: Any,
        _pub: int,
        tmpl: Any,
        count: int,
        ct_buf: Any,
        ct_len_ptr: Any,
        handle_ptr: Any,
    ) -> int:
        ct_len = ctypes.cast(ct_len_ptr, ctypes.POINTER(CK_ULONG)).contents
        if ct_buf is None:
            ct_len.value = 8
            return int(CKR_BUFFER_TOO_SMALL)
        ctypes.memmove(ct_buf, b"\x33" * 8, 8)
        ct_len.value = 8
        attrs = _decode_template(tmpl, int(count)) if tmpl is not None else {}
        _write_handle(handle_ptr, self._alloc(attrs))
        return _OK

    def C_DecapsulateKey(  # noqa: N802
        self,
        _sh: int,
        _mech: Any,
        _priv: int,
        tmpl: Any,
        count: int,
        _ct: Any,
        _ct_len: int,
        handle_ptr: Any,
    ) -> int:
        attrs = _decode_template(tmpl, int(count)) if tmpl is not None else {}
        _write_handle(handle_ptr, self._alloc(attrs))
        return _OK


@pytest.fixture(autouse=True)
def _clear_classifications() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _rs(fake: _IdentityRaw, *, mechs: set[str] | None = None) -> SimpleNamespace:
    def _has_mechanism(*args: object) -> bool:
        if mechs is None:
            return True
        return bool(args) and args[0] in mechs

    return SimpleNamespace(
        raw=fake,
        sh=7,
        slot_id=0,
        has_mechanism=_has_mechanism,
        has_mechanism_flag=lambda *_a: True,
    )


def _assert_cleanup(fake: _IdentityRaw) -> None:
    assert sorted(fake.destroyed) == sorted(fake.staged), (fake.destroyed, fake.staged)


def _assert_no_uid_bytes_in_records() -> None:
    for rec in C.get_records():
        blob = repr(rec.detail) + rec.summary
        assert "same-id-for-all" not in blob
        assert "uid-" not in blob
        assert _CALLER_UID.decode() not in blob


# --- healthy controls ----------------------------------------------------------


def test_created_objects_distinct_pass() -> None:
    fake = _IdentityRaw()
    identity_case.TestUniqueIdGeneration().test_created_objects_have_distinct_unique_ids(_rs(fake))
    _assert_cleanup(fake)


def test_generated_objects_distinct_pass() -> None:
    fake = _IdentityRaw()
    identity_case.TestUniqueIdGeneration().test_generated_objects_have_distinct_unique_ids(
        _rs(fake)
    )
    _assert_cleanup(fake)


def test_copy_gets_own_unique_id_pass() -> None:
    fake = _IdentityRaw()
    identity_case.TestUniqueIdGeneration().test_copy_gets_own_unique_id(_rs(fake))
    _assert_cleanup(fake)


def test_cross_creator_distinct_pass() -> None:
    fake = _IdentityRaw()
    identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    _assert_cleanup(fake)


def test_cross_creator_stays_live_without_derive_unwrap() -> None:
    """The shared check runs on when derive/unwrap mechs are unavailable."""
    fake = _IdentityRaw()
    identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(
        _rs(fake, mechs={"AES_KEY_GEN", "RSA_PKCS_KEY_PAIR_GEN"})
    )
    _assert_cleanup(fake)
    # The shared check really ran: every staged object's ID was read.
    assert len(fake.attr_reads) >= 8, fake.attr_reads


def test_cross_creator_partial_derive_stays_live() -> None:
    """C3: a refused 2nd derive keeps the 1st output live for the shared check."""
    fake = _IdentityRaw()
    fake.derive_script = [None, int(CKR_TEMPLATE_INCONSISTENT)]
    identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    _assert_cleanup(fake)
    assert len(fake.derived_handles) == 1, fake.derived_handles
    assert fake.derived_handles[0] in fake.attr_reads, fake.attr_reads


def test_cross_creator_partial_unwrap_stays_live() -> None:
    """C3: a refused 2nd unwrap keeps the 1st output live for the shared check."""
    fake = _IdentityRaw()
    fake.unwrap_script = [None, int(CKR_TEMPLATE_INCONSISTENT)]
    identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    _assert_cleanup(fake)
    assert len(fake.unwrapped_handles) == 1, fake.unwrapped_handles
    assert fake.unwrapped_handles[0] in fake.attr_reads, fake.attr_reads


def test_cross_creator_undefined_staging_rv_fails() -> None:
    """C3: an undefined staging RV fails loud instead of voiding silently."""
    from _pytest.outcomes import Failed

    fake = _IdentityRaw()
    fake.derive_script = [0xDEAD]
    with pytest.raises(Failed):
        identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))


def test_cross_creator_undefined_second_derive_checks_then_fails() -> None:
    """R2C2: an undefined 2nd derive still checks + cleans the 1st output."""
    from _pytest.outcomes import Failed

    fake = _IdentityRaw()
    fake.derive_script = [None, 0xDEAD]
    with pytest.raises(Failed):
        identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    assert len(fake.derived_handles) == 1, fake.derived_handles
    assert fake.derived_handles[0] in fake.attr_reads, fake.attr_reads
    _assert_cleanup(fake)


def test_cross_creator_undefined_second_unwrap_checks_then_fails() -> None:
    """R2C2: an undefined 2nd unwrap still checks + cleans the 1st output."""
    from _pytest.outcomes import Failed

    fake = _IdentityRaw()
    fake.unwrap_script = [None, 0xDEAD]
    with pytest.raises(Failed):
        identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    assert len(fake.unwrapped_handles) == 1, fake.unwrapped_handles
    assert fake.unwrapped_handles[0] in fake.attr_reads, fake.attr_reads
    _assert_cleanup(fake)


def test_cross_creator_vendor_derive_refusal_xfails_visible() -> None:
    """R2C2: a vendor staging refusal surfaces as xfail, never green."""
    fake = _IdentityRaw()
    fake.derive_script = [None, 0x80000001]
    assert_xfails(
        identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators,
        _rs(fake),
    )
    assert any(rec.reason == "nonspec_reject" for rec in C.get_records()), [
        (rec.reason, rec.outcome) for rec in C.get_records()
    ]
    assert len(fake.derived_handles) == 1, fake.derived_handles
    assert fake.derived_handles[0] in fake.attr_reads, fake.attr_reads
    _assert_cleanup(fake)


def test_kem_outputs_have_unique_ids_pass() -> None:
    fake = _IdentityRaw()
    identity_case.TestUniqueIdGeneration().test_kem_outputs_have_unique_ids(_rs(fake))
    _assert_cleanup(fake)


def test_unique_id_override_read_only_passes() -> None:
    fake = _IdentityRaw()
    identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create(_rs(fake))
    assert fake.staged == []
    identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_generate_and_copy(
        _rs(fake)
    )
    # The copy source was staged and must be cleaned up; no override object leaked.
    _assert_cleanup(fake)


# --- defect seeds (#18-#25) ------------------------------------------------------


def test_unique_id_missing_records_deviation() -> None:
    fake = _IdentityRaw()
    fake.uid_mode = "missing"
    assert_xfails(
        identity_case.TestUniqueIdGeneration().test_created_objects_have_distinct_unique_ids,
        _rs(fake),
    )
    assert any(rec.reason == "honest_deviation" for rec in C.get_records())
    _assert_cleanup(fake)


def test_unique_id_empty_fails() -> None:
    fake = _IdentityRaw()
    fake.uid_mode = "empty"
    with pytest.raises(Failed):
        identity_case.TestUniqueIdGeneration().test_created_objects_have_distinct_unique_ids(
            _rs(fake)
        )
    _assert_cleanup(fake)


def test_unique_id_duplicate_across_live_objects_fails() -> None:
    fake = _IdentityRaw()
    fake.uid_mode = "duplicate"
    with pytest.raises(Failed):
        identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    _assert_no_uid_bytes_in_records()
    _assert_cleanup(fake)


def test_copy_retaining_source_unique_id_fails() -> None:
    fake = _IdentityRaw()
    fake.copy_uid_mode = "same"
    with pytest.raises(Failed):
        identity_case.TestUniqueIdGeneration().test_copy_gets_own_unique_id(_rs(fake))
    _assert_cleanup(fake)


def test_unique_id_override_honored_fails() -> None:
    fake = _IdentityRaw()
    fake.override_mode = "honor"
    with pytest.raises(Failed):
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create(_rs(fake))
    _assert_no_uid_bytes_in_records()
    _assert_cleanup(fake)


def test_unique_id_override_ignored_xfails() -> None:
    fake = _IdentityRaw()
    fake.override_mode = "ignore"
    assert_xfails(
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create,
        _rs(fake),
    )
    _assert_cleanup(fake)


def test_unique_id_override_unreadable_stored_id_xfails_unproved() -> None:
    """Pre-review 4: an unreadable stored ID voids ignore, never claims differ."""
    fake = _IdentityRaw()
    fake.override_mode = "ignore"
    fake.uid_mode = "missing"
    assert_xfails(
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create,
        _rs(fake),
    )
    matches = [
        rec
        for rec in C.get_records()
        if rec.outcome == "xfail" and "ignore unproved" in (rec.summary or "")
    ]
    assert len(matches) == 1, [(rec.reason, rec.summary) for rec in C.get_records()]
    assert matches[0].detail is not None and matches[0].detail.get("outcome") == "unproved"
    _assert_cleanup(fake)


_OVERRIDE = identity_case.TestUniqueIdOverride()
_MORE_WAYS = {
    "public": partial(_OVERRIDE.test_unique_id_override_rejected_on_generate_pair, half="public"),
    "private": partial(_OVERRIDE.test_unique_id_override_rejected_on_generate_pair, half="private"),
    "set": _OVERRIDE.test_unique_id_cannot_be_set,
}


@pytest.mark.parametrize("way", _MORE_WAYS.values(), ids=_MORE_WAYS)
@pytest.mark.parametrize(
    ("mode", "outcome"),
    [("read_only", None), ("general", "xfail"), ("ignore", "xfail"), ("honor", "fail")],
)
def test_unique_id_in_a_pair_and_in_a_change(way: Any, mode: str, outcome: str | None) -> None:
    fake = _IdentityRaw()
    fake.override_mode = mode
    if outcome is None:
        way(_rs(fake))
        assert C.get_records() == []
    else:
        with pytest.raises(getattr(pytest, outcome).Exception) as caught:
            way(_rs(fake))
        assert isinstance(caught.value, pytest.xfail.Exception) == (outcome == "xfail")
    assert fake.objects == {}
    _assert_no_uid_bytes_in_records()


def test_unique_id_override_other_clean_refusal_xfails() -> None:
    fake = _IdentityRaw()
    fake.override_mode = "general"
    assert_xfails(
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create,
        _rs(fake),
    )
    assert any(rec.actual_ckr == "CKR_GENERAL_ERROR" for rec in C.get_records())
    assert fake.staged == []


def test_unique_id_override_on_generate_honored_fails() -> None:
    fake = _IdentityRaw()
    fake.override_mode = "honor"
    with pytest.raises(Failed):
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_generate_and_copy(
            _rs(fake)
        )
    _assert_cleanup(fake)


def test_unique_id_below_version_floor_skips_visibly() -> None:
    fake = _IdentityRaw()
    fake.version = (2, 40)
    assert_skips(
        identity_case.TestUniqueIdGeneration().test_created_objects_have_distinct_unique_ids,
        _rs(fake),
        match="UNIQUE_ID",
    )
    assert fake.staged == []


def test_unique_id_getinfo_refusal_is_classified() -> None:
    fake = _IdentityRaw()
    fake.getinfo_rv = _GENERAL
    assert_xfails(
        identity_case.TestUniqueIdGeneration().test_created_objects_have_distinct_unique_ids,
        _rs(fake),
    )
    assert any(rec.actual_ckr == "CKR_GENERAL_ERROR" for rec in C.get_records())
    assert fake.staged == []


def test_unique_id_non_utf8_bytes_bucket() -> None:
    # Pinned bucket: a non-UTF8 id is an opaque byte-string id. Uniqueness
    # and nonemptiness are judged on the raw bytes; encoding alone passes.
    fake = _IdentityRaw()
    fake.uid_mode = "nonutf8"
    identity_case.TestUniqueIdGeneration().test_created_objects_have_distinct_unique_ids(_rs(fake))
    _assert_cleanup(fake)


# --- O1 refusal oracle (Task 18 Docker adjudication) --------------------------
#
# On a refused creator the spec defines no output-handle state: verdicts
# judge objects (label inventory + before/after inventory delta), never a
# bare handle write. Zero (CK_INVALID_HANDLE) and the untouched sentinel
# are the normalized writes; a dead nonzero write is an honest deviation.

_DEAD_HANDLE = 987_654


def _record(reason: str, label_part: str = "") -> Any:
    matches = [rec for rec in C.get_records() if rec.reason == reason and label_part in rec.label]
    assert len(matches) == 1, [(rec.reason, rec.label) for rec in C.get_records()]
    return matches[0]


def test_unique_id_override_zero_write_read_only_passes() -> None:
    fake = _IdentityRaw()
    fake.override_handle_write = 0
    identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create(_rs(fake))
    assert fake.staged == []
    assert fake.destroyed == []


def test_unique_id_override_zero_write_clean_refusal_xfails_nonspec() -> None:
    fake = _IdentityRaw()
    fake.override_mode = "general"
    fake.override_handle_write = 0
    assert_xfails(
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create,
        _rs(fake),
    )
    detail = _record("nonspec_reject", "C_CreateObject").detail
    assert detail["handle_after"] == 0
    assert detail["handle_class"] == "zero"
    assert detail["found_by_label"] == []
    assert detail["new_handles"] == []
    assert fake.staged == []
    assert fake.destroyed == []


def test_unique_id_override_zero_write_generate_and_copy_read_only_passes() -> None:
    fake = _IdentityRaw()
    fake.override_handle_write = 0
    identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_generate_and_copy(
        _rs(fake)
    )
    _assert_cleanup(fake)
    assert 0 not in fake.destroyed


def test_unique_id_override_dead_nonzero_handle_xfails_honest_deviation() -> None:
    fake = _IdentityRaw()
    fake.override_handle_write = _DEAD_HANDLE
    assert_xfails(
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create,
        _rs(fake),
    )
    record = _record("honest_deviation", "C_CreateObject")
    detail = record.detail
    assert detail["handle_after"] == _DEAD_HANDLE
    assert detail["handle_class"] == "dead-nonzero"
    assert detail["found_by_label"] == []
    assert detail["new_handles"] == []
    # R4-F7: the summary reports the observed delta, never a bare
    # "no object created" conclusion over a suspicious handle write.
    assert "post-attempt delta" in (record.summary or ""), record.summary
    assert "no object created" not in (record.summary or ""), record.summary
    assert fake.staged == []
    assert _DEAD_HANDLE not in fake.destroyed


def test_override_undefined_rv_journaled_before_follow_ups() -> None:
    """R4-F7: an undefined producer RV is journaled before follow-up inventories run."""
    from pkcs11_check.raw.rv import CkrAssertionError

    fake = _IdentityRaw()
    fake.find_script = [int(CKR_DEVICE_ERROR)]
    rs = _rs(fake)
    with pytest.raises(CkrAssertionError):
        identity_case._judge_override(
            rs,
            rv=0x7FFFFFFF,
            handle_value=0,
            label="L",
            producer_operation="C_CreateObject",
            label_text=None,
            leaked=[],
            inventory_before=[],
        )
    records = [
        rec
        for rec in C.get_records()
        if rec.outcome == "fail" and "undefined" in (rec.summary or "")
    ]
    assert len(records) == 1, [(rec.reason, rec.summary) for rec in C.get_records()]
    assert records[0].actual_ckr == "0x7fffffff", records[0].summary


def test_unique_id_override_undefined_rv_with_dead_handle_fails() -> None:
    """R3F13: an undefined refusal with a dead handle fails (never honest-xfails)."""
    fake = _IdentityRaw()
    fake.override_refusal_rv = 0x7FFFFFFF
    fake.override_handle_write = _DEAD_HANDLE
    with pytest.raises(Failed):
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create(_rs(fake))
    rec = _record("self_contradiction", "C_CreateObject")
    assert rec.kind == "metadata", rec.summary
    assert "undefined" in (rec.summary or ""), rec.summary
    assert _DEAD_HANDLE not in fake.destroyed


def test_unique_id_override_undefined_rv_with_unproved_delta_fails() -> None:
    """R3F13: an undefined refusal with an unproved delta fails (never honest-xfails)."""
    fake = _IdentityRaw()
    fake.override_refusal_rv = 0x7FFFFFFF
    fake.override_handle_write = _DEAD_HANDLE
    fake.override_foreign_delta_by_op["create"] = True
    with pytest.raises(Failed):
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create(_rs(fake))
    rec = _record("self_contradiction", "C_CreateObject")
    assert rec.kind == "metadata", rec.summary
    assert "undefined" in (rec.summary or ""), rec.summary


def test_unique_id_override_accepted_without_target_names_missing_target() -> None:
    """R3F13: an accepted override with no proved target names it (not unreadable)."""
    fake = _IdentityRaw()
    fake.override_mode = "ignore"
    fake.ok_handle_by_op["create"] = 0
    assert_xfails(
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create,
        _rs(fake),
    )
    matches = [
        rec
        for rec in C.get_records()
        if rec.outcome == "xfail" and "ignore unproved" in (rec.summary or "")
    ]
    assert len(matches) == 1, [(rec.reason, rec.summary) for rec in C.get_records()]
    assert "no readback target was proved" in (matches[0].summary or ""), matches[0].summary


def test_unique_id_override_refusal_labeled_leak_fails() -> None:
    fake = _IdentityRaw()
    fake.override_mode = "general"
    fake.override_leak_by_op = {"create": "labeled"}
    with pytest.raises(Failed):
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create(_rs(fake))
    detail = _record("self_contradiction", "C_CreateObject").detail
    assert detail["handle_class"] == "sentinel"
    assert detail["found_by_label"] == fake.staged
    assert detail["new_handles"] == fake.staged
    _assert_cleanup(fake)


def test_unique_id_override_refusal_unlabeled_new_object_fails() -> None:
    fake = _IdentityRaw()
    fake.override_mode = "general"
    fake.override_leak_by_op = {"create": "unlabeled"}
    with pytest.raises(Failed):
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create(_rs(fake))
    detail = _record("self_contradiction", "C_CreateObject").detail
    assert detail["handle_class"] == "sentinel"
    assert detail["found_by_label"] == []
    assert detail["new_handles"] == fake.staged
    _assert_cleanup(fake)


def test_unique_id_override_ok_preexisting_handle_fails_without_touching_it_r2() -> None:
    """R2: CKR_OK naming a pre-existing object proves no creation."""
    fake = _IdentityRaw()
    planted = fake._alloc({int(CKA_LABEL): b"foreign-pre-existing"}, uid=_CALLER_UID)
    fake.override_mode = "honor"
    fake.override_ok_existing_handle = planted
    with pytest.raises(Failed):
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create(_rs(fake))
    detail = _record("self_contradiction", "C_CreateObject").detail
    assert detail["handle_after"] == planted
    assert detail["handle_class"] == "pre-existing"
    assert detail["found_by_label"] == []
    assert detail["new_handles"] == []
    assert planted in fake.objects
    assert fake.destroyed == []
    assert planted not in fake.attr_reads


def test_unique_id_override_refusal_foreign_delta_xfails_unproved_alive_r1() -> None:
    """R1: an uncorrelated delta object is never judged or destroyed."""
    fake = _IdentityRaw()
    fake.override_mode = "read_only"
    fake.override_foreign_delta_by_op = {"create": True}
    assert_xfails(
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create,
        _rs(fake),
    )
    foreign = fake.foreign_delta_handle
    assert foreign is not None
    records = [record for record in C.get_records() if record.outcome == "xfail"]
    assert len(records) == 1
    assert records[0].reason == "honest_deviation"
    detail = records[0].detail or {}
    assert detail["proved_new_handles"] == []
    assert detail["unproved_new_handles"] == [foreign]
    assert foreign in fake.objects
    assert fake.destroyed == []


def test_unique_id_override_refusal_unlabeled_leak_beyond_first_page_r4() -> None:
    """R4: exhaustive inventory catches a proved leak past handle 256."""
    fake = _IdentityRaw()
    fake.override_mode = "read_only"
    fake.override_leak_by_op = {"create": "unlabeled"}
    litter = [
        fake._alloc({int(CKA_LABEL): f"litter-{i}".encode()}, uid=f"litter-{i}".encode())
        for i in range(300)
    ]
    with pytest.raises(Failed):
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_create(_rs(fake))
    detail = _record("self_contradiction", "C_CreateObject").detail
    proved = detail["proved_new_handles"]
    assert len(proved) == 1, detail
    assert fake.destroyed == proved
    assert all(handle in fake.objects for handle in litter)
    assert not any(handle in fake.destroyed for handle in litter)


def test_unique_id_override_generate_unlabeled_leak_written_fails_r1() -> None:
    """R1/R7: an unlabeled AES leak written to the error output is proved
    by the known Generate identity and destroyed."""
    fake = _IdentityRaw()
    fake.override_mode = "read_only"
    fake.override_leak_by_op = {"generate": "unlabeled"}
    fake.override_leak_write_created = True
    with pytest.raises(Failed):
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_generate_and_copy(
            _rs(fake)
        )
    detail = _record("self_contradiction", "C_GenerateKey").detail
    assert detail["proved_new_handles"], detail
    _assert_cleanup(fake)


def test_unique_id_override_generate_leak_copy_zero_write_node() -> None:
    # SoftHSM shape from the adjudication: Generate refuses with
    # CKR_ATTRIBUTE_TYPE_INVALID yet leaks the labeled key (FAIL); Copy
    # refuses cleanly writing only CK_INVALID_HANDLE (nonspec xfail
    # record). The node FAILs via Generate alone.
    fake = _IdentityRaw()
    fake.override_mode = "type_invalid"
    fake.override_handle_write = 0
    fake.override_leak_by_op = {"generate": "labeled"}
    with pytest.raises(Failed):
        identity_case.TestUniqueIdOverride().test_unique_id_override_rejected_on_generate_and_copy(
            _rs(fake)
        )
    generate = _record("self_contradiction", "C_GenerateKey")
    assert generate.detail["found_by_label"] != []
    copy = _record("nonspec_reject", "C_CopyObject")
    assert copy.detail["handle_after"] == 0
    assert copy.detail["handle_class"] == "zero"
    assert copy.detail["found_by_label"] == []
    assert copy.detail["new_handles"] == []
    assert not [
        rec
        for rec in C.get_records()
        if rec.reason == "self_contradiction" and "C_CopyObject" in rec.label
    ]
    _assert_cleanup(fake)


def test_derive_staging_data_is_block_aligned() -> None:
    """Staging derive inputs are 16-byte distinct blocks (raw ECB refuses misaligned)."""
    assert len(identity_case._QC7C_DERIVE_DATA) == 2
    assert all(len(block) == 16 for block in identity_case._QC7C_DERIVE_DATA)
    assert len(set(identity_case._QC7C_DERIVE_DATA)) == 2


def test_created_staging_null_output_fails_without_destroy() -> None:
    """R3F2: a null create output fails adoption; nothing is staged or destroyed."""
    fake = _IdentityRaw()
    fake.ok_handle_by_op["create"] = 0
    with pytest.raises(Failed, match="null handle"):
        identity_case.TestUniqueIdGeneration().test_created_objects_have_distinct_unique_ids(
            _rs(fake)
        )
    assert fake.destroyed == [], fake.destroyed


def test_created_staging_preexisting_output_fails_without_destroy() -> None:
    """R3F2: a create output predating the baseline fails; the foreign object survives."""
    fake = _IdentityRaw()
    foreign = fake._alloc({int(CKA_LABEL): b"foreign"})
    fake.ok_handle_by_op["create"] = foreign
    with pytest.raises(Failed, match="pre-existing"):
        identity_case.TestUniqueIdGeneration().test_created_objects_have_distinct_unique_ids(
            _rs(fake)
        )
    assert foreign not in fake.destroyed, fake.destroyed
    assert foreign in fake.objects, sorted(fake.objects)


def test_generated_keypair_aliased_halves_fail() -> None:
    """R4-F1: keypair halves sharing one handle fail; the unproved handle is untouched."""
    fake = _IdentityRaw()
    fake.ok_keypair_handles = (203, 203)
    with pytest.raises(Failed, match="alias"):
        identity_case.TestUniqueIdGeneration().test_generated_objects_have_distinct_unique_ids(
            _rs(fake)
        )
    assert fake.destroyed == [201, 202], fake.destroyed


def test_cross_creator_copy_alias_fails_without_second_destroy() -> None:
    """R3F2: a copy returning a staged handle fails; the staged object is cleaned once."""
    fake = _IdentityRaw()
    fake.ok_handle_by_op["copy"] = 201  # staged[0], the created data object
    with pytest.raises(Failed, match="alias"):
        identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    assert fake.destroyed.count(201) == 1, fake.destroyed


def test_copy_own_id_alias_fails_with_source_cleaned_once() -> None:
    """R3F2: a copy returning its source fails; the source cleanup runs exactly once."""
    fake = _IdentityRaw()
    fake.ok_handle_by_op["copy"] = 201  # the gen-AES source itself
    with pytest.raises(Failed, match="alias"):
        identity_case.TestUniqueIdGeneration().test_copy_gets_own_unique_id(_rs(fake))
    assert fake.destroyed == [201], fake.destroyed


def test_cross_creator_derived_alias_fails_without_second_destroy() -> None:
    """R3F2: a derive returning a staged handle fails; staged cleanup stays single."""
    fake = _IdentityRaw()
    fake.ok_handle_by_op["derive"] = 201
    with pytest.raises(Failed, match="alias"):
        identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    assert fake.destroyed.count(201) == 1, fake.destroyed


def test_cross_creator_unwrapped_alias_fails_without_second_destroy() -> None:
    """R3F2: an unwrap returning a staged handle fails; staged cleanup stays single."""
    fake = _IdentityRaw()
    fake.ok_handle_by_op["unwrap"] = 201
    with pytest.raises(Failed, match="alias"):
        identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    assert fake.destroyed.count(201) == 1, fake.destroyed


def test_kem_keypair_aliased_halves_fail() -> None:
    """R4-F1: ML-KEM halves sharing one handle fail; the unproved handle is untouched."""
    fake = _IdentityRaw()
    fake.ok_keypair_handles = (201, 201)
    with pytest.raises(Failed, match="alias"):
        identity_case.TestUniqueIdGeneration().test_kem_outputs_have_unique_ids(_rs(fake))
    assert fake.destroyed == [], fake.destroyed


def test_staging_refused_baseline_xfails_unproved() -> None:
    """R3F2: a refused adoption baseline voids staging visibly; nothing is created."""
    from _pytest.outcomes import XFailed

    fake = _IdentityRaw()
    fake.find_script = [int(CKR_DEVICE_ERROR)]
    with pytest.raises(XFailed, match="unproved"):
        identity_case.TestUniqueIdGeneration().test_created_objects_have_distinct_unique_ids(
            _rs(fake)
        )
    assert fake.create_calls == [], fake.create_calls


def test_staging_undefined_baseline_rv_fails() -> None:
    """R3F2: an undefined baseline RV fails loud, never voids quietly."""
    fake = _IdentityRaw()
    fake.find_script = [0x7FFFFFFF]
    with pytest.raises(Failed, match="undefined") as exc_info:
        identity_case.TestUniqueIdGeneration().test_created_objects_have_distinct_unique_ids(
            _rs(fake)
        )
    assert type(exc_info.value) is Failed, exc_info.value


class _AdoptRaw:
    """Identity reads over a scripted handle->attrs map (R4-F1)."""

    def __init__(self, objects: dict[int, dict[int, bytes]]) -> None:
        self.objects = objects

    def C_GetAttributeValue(self, _sh: int, handle: int, tmpl: Any, count: int) -> int:  # noqa: N802
        obj = self.objects.get(int(handle))
        if obj is None:
            return int(CKR_OBJECT_HANDLE_INVALID)
        for i in range(int(count)):
            blob = obj.get(int(tmpl[i].type))
            if blob is None:
                tmpl[i].ulValueLen = _UNAVAILABLE
                return int(CKR_ATTRIBUTE_TYPE_INVALID)
            if tmpl[i].pValue is None:
                tmpl[i].ulValueLen = len(blob)
            else:
                ctypes.memmove(tmpl[i].pValue, blob, len(blob))
                tmpl[i].ulValueLen = len(blob)
        return _OK


def _adopt_rs(objects: dict[int, dict[int, bytes]]) -> Any:
    return SimpleNamespace(raw=_AdoptRaw(objects), sh=1)


def test_adopt_staged_match_returns() -> None:
    """R4-F1: a novel handle with the attempt identity adopts."""
    rs = _adopt_rs({9: {int(CKA_LABEL): b"L", int(CKA_TOKEN): b"\x00"}})
    assert (
        identity_case._adopt_staged(
            rs,
            9,
            label="L",
            producer_operation="op",
            before=set(),
            siblings=(),
            expect_label="L",
            expect_token=False,
        )
        == 9
    )


def test_adopt_staged_mismatch_fails() -> None:
    """R4-F1: a novel handle with foreign identity fails without staging."""
    from _pytest.outcomes import Failed

    rs = _adopt_rs({9: {int(CKA_LABEL): b"foreign", int(CKA_TOKEN): b"\x01"}})
    with pytest.raises(Failed, match="not the attempt"):
        identity_case._adopt_staged(
            rs,
            9,
            label="L",
            producer_operation="op",
            before=set(),
            siblings=(),
            expect_label="L",
            expect_token=False,
        )


def test_adopt_staged_unproved_xfails() -> None:
    """R4-F1: a novel handle with unreadable identity xfails unproved-effect."""
    from _pytest.outcomes import XFailed

    rs = _adopt_rs({})
    with pytest.raises(XFailed, match="ownership unproved"):
        identity_case._adopt_staged(
            rs,
            9,
            label="L",
            producer_operation="op",
            before=set(),
            siblings=(),
            expect_label="L",
            expect_token=False,
        )
    (record,) = [rec for rec in C.get_records() if rec.outcome == "xfail"]
    assert record.reason == "honest_deviation", record.summary
    assert (record.detail or {}).get("disposition") == "unproved-effect", record.detail


def test_created_staging_unproved_output_xfails_untouched() -> None:
    """R4-F1: an unreadable create output xfails; nothing staged or destroyed."""
    from _pytest.outcomes import XFailed

    fake = _IdentityRaw()
    fake.ok_handle_by_op["create"] = 299
    with pytest.raises(XFailed, match="ownership unproved"):
        identity_case.TestUniqueIdGeneration().test_created_objects_have_distinct_unique_ids(
            _rs(fake)
        )
    assert 299 not in fake.destroyed, fake.destroyed


def test_generated_staging_unproved_output_xfails_untouched() -> None:
    """R4-F1: an unreadable generate output xfails; earlier staged keys still clean."""
    from _pytest.outcomes import XFailed

    fake = _IdentityRaw()
    fake.ok_handle_by_op["generate"] = 299
    with pytest.raises(XFailed, match="ownership unproved"):
        identity_case.TestUniqueIdGeneration().test_generated_objects_have_distinct_unique_ids(
            _rs(fake)
        )
    assert 299 not in fake.destroyed, fake.destroyed


def test_keypair_staging_unproved_halves_xfail_untouched() -> None:
    """R4-F1: unreadable keypair halves xfail; earlier staged keys still clean."""
    from _pytest.outcomes import XFailed

    fake = _IdentityRaw()
    fake.ok_keypair_handles = (299, 300)
    with pytest.raises(XFailed, match="ownership unproved"):
        identity_case.TestUniqueIdGeneration().test_generated_objects_have_distinct_unique_ids(
            _rs(fake)
        )
    assert 299 not in fake.destroyed and 300 not in fake.destroyed, fake.destroyed


def test_copy_staging_unproved_output_xfails_untouched() -> None:
    """R4-F1: an unreadable copy output xfails; staged objects still clean."""
    from _pytest.outcomes import XFailed

    fake = _IdentityRaw()
    fake.ok_handle_by_op["copy"] = 299
    with pytest.raises(XFailed, match="ownership unproved"):
        identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    assert 299 not in fake.destroyed, fake.destroyed


def test_derive_staging_unproved_output_xfails_untouched() -> None:
    """R4-F1: an unreadable derive output xfails; staged objects still clean."""
    from _pytest.outcomes import XFailed

    fake = _IdentityRaw()
    fake.ok_handle_by_op["derive"] = 299
    with pytest.raises(XFailed, match="ownership unproved"):
        identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    assert 299 not in fake.destroyed, fake.destroyed


def test_unwrap_staging_unproved_output_xfails_untouched() -> None:
    """R4-F1: an unreadable unwrap output xfails; staged objects still clean."""
    from _pytest.outcomes import XFailed

    fake = _IdentityRaw()
    fake.ok_handle_by_op["unwrap"] = 299
    with pytest.raises(XFailed, match="ownership unproved"):
        identity_case.TestUniqueIdGeneration().test_unique_ids_distinct_across_creators(_rs(fake))
    assert 299 not in fake.destroyed, fake.destroyed


def test_kem_staging_unproved_halves_xfail_untouched() -> None:
    """R4-F1: unreadable KEM halves xfail; nothing staged or destroyed."""
    from _pytest.outcomes import XFailed

    fake = _IdentityRaw()
    fake.ok_keypair_handles = (299, 300)
    with pytest.raises(XFailed, match="ownership unproved"):
        identity_case.TestUniqueIdGeneration().test_kem_outputs_have_unique_ids(_rs(fake))
    assert 299 not in fake.destroyed and 300 not in fake.destroyed, fake.destroyed
