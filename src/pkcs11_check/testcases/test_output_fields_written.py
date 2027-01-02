"""Every output reported with CKR_OK must really have been written by the module.

CKR_OK says the information, handle, length or bytes were delivered. An output
the module leaves alone, or only ORs into, gives a different answer for
different caller memory, so it contradicts that claim. Each call therefore
starts from a non-zero prefill and is repeated with a complementary one; see
``raw/struct_evidence.py``. Only named members are compared, never padding.

A member that changes between calls (session counts, free memory, clock, state)
is fine as long as it was written. PKCS #11 v3.2, CK_TOKEN_INFO: ``utcTime``
"only makes sense for tokens equipped with a clock" and ``label`` is assigned
during token initialization, so those two are not judged without
CKF_CLOCK_ON_TOKEN respectively CKF_TOKEN_INITIALIZED.

A refused call says nothing about its output and keeps the usual skip/xfail
rules. Whether a delivered value is correct is judged elsewhere.
"""

from __future__ import annotations

import ctypes
import os
import sys
from collections.abc import Callable, Collection, Iterator, Sequence
from contextlib import contextmanager
from ctypes import addressof, byref, c_ubyte, memmove, sizeof, string_at
from dataclasses import replace
from functools import partial
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.core.characterization.fields import FIELDS
from pkcs11_check.raw.bootstrap import close_session_quietly, usual_flags
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.mechanism_evidence import observe_mechanism_list
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.pack import attr_bool, attr_bytes, attr_ulong, mech_bytes, mech_simple
from pkcs11_check.raw.pack import template as make_template
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.struct_evidence import (
    OutputEvidence,
    observe_outputs,
    observe_written_members,
)
from pkcs11_check.raw.types_std import (
    CK_INFO,
    CK_INTERFACE,
    CK_MECHANISM_INFO,
    CK_MECHANISM_TYPE,
    CK_NOTIFY,
    CK_OBJECT_HANDLE,
    CK_SESSION_HANDLE,
    CK_SESSION_INFO,
    CK_SLOT_ID,
    CK_SLOT_INFO,
    CK_TOKEN_INFO,
    CK_ULONG,
    CKA_CLASS,
    CKA_EC_PARAMS,
    CKA_LABEL,
    CKA_MODULUS_BITS,
    CKA_PUBLIC_EXPONENT,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKF_CLOCK_ON_TOKEN,
    CKF_ENCRYPT,
    CKF_GENERATE_KEY_PAIR,
    CKF_TOKEN_INITIALIZED,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_CFB8,
    CKM_AES_CFB64,
    CKM_AES_CFB128,
    CKM_AES_CMAC,
    CKM_AES_ECB,
    CKM_AES_KEY_GEN,
    CKM_AES_OFB,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDSA,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA_1,
    CKO_DATA,
    CKR_DATA_LEN_RANGE,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_SESSION_COUNT,
)
from pkcs11_check.testcases._attempts import Attempts
from pkcs11_check.testcases._further_session import check_session_count_refusal
from pkcs11_check.testcases._key_pairs import gen_rsa_keypair
from pkcs11_check.testcases._usable_sizes import AES, EC, RSA, normal_size
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.conftest import (
    KEYPAIR_RUNTIME_REJECT_RVS,
    classify_refusal,
    gen_aes_key_or_xfail,
    gen_nist_keypair_or_xfail,
    skip_if_use_not_offered,
    skip_unless_generate_random_supported,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.surface_audit

_ULONG = sizeof(CK_ULONG)
_MAX_LIST = 100_000
_MAX_OPERATION_STATE = 65_536
# Real calls get a buffer of _BUFFER bytes and declare one of these capacities.
# Both exceed every digest, block and signature produced here, so a module that
# delivers a length never reports the capacity itself twice.
_BUFFER = 1024
_CAPACITIES = (512, 768)


def _detail(evidence: OutputEvidence, names: Collection[str]) -> dict[str, Any]:
    return {
        "samples": len(evidence.samples),
        "ckrs": list(evidence.ckrs),
        "bytes_left_as_prefilled": {
            name: sum(
                all(
                    sample[name][i] == fill[name][i]
                    for sample, fill in zip(evidence.samples, evidence.prefills, strict=True)
                )
                for i in range(len(evidence.samples[0][name]))
            )
            for name in names
        },
    }


def _fail_unwritten(
    operation: str,
    outputs: str,
    *,
    kind: str = "metadata",
    mechanism: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    fail_as(
        "self_contradiction",
        kind=kind,
        label=f"{operation}:output-not-written",
        operation=operation,
        mechanism=mechanism,
        actual=CKR_OK,
        summary=f"{operation} returned CKR_OK without writing: {outputs}",
        detail=detail,
    )


def _refused(operation: str, rv: int, *, optional: bool = False) -> None:
    """A refused call proves nothing about output."""
    if optional and rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip(f"{operation} not supported by module")
    xfail_as(
        "not_operational",
        kind="metadata",
        label=f"{operation}:refused",
        operation=operation,
        expected=CKR_OK,
        actual=rv,
        summary=f"{operation} refused with {ckr_name(rv)}; its output could not be checked",
    )


def _judge(
    operation: str,
    evidence: OutputEvidence,
    *,
    kind: str = "metadata",
    exempt: Collection[str] = (),
    optional: bool = False,
) -> None:
    unwritten = [name for name in evidence.unwritten if name not in exempt]
    follows = [name for name in evidence.follows_prefill if name not in exempt]
    ored = [
        name
        for name in evidence.keeps_prefill
        if name not in exempt and name not in unwritten and name not in follows
    ]
    if unwritten or follows or ored:
        named = unwritten + [f"{name} (value follows the caller's bytes)" for name in follows]
        named += [f"{name} (only adds bits to the caller's bytes)" for name in ored]
        _fail_unwritten(
            operation,
            ", ".join(named),
            kind=kind,
            detail=_detail(evidence, unwritten),
        )
    if len(evidence.samples) < 2:
        _refused(operation, evidence.ckrs[-1], optional=optional)


def _judge_structure(
    operation: str,
    struct: type[ctypes.Structure],
    invoke: Callable[[Any], int],
) -> None:
    specs = FIELDS[operation].values()
    _judge(
        operation,
        observe_written_members(
            struct,
            invoke,
            [spec.member for spec in specs],
            transient=[spec.member for spec in specs if spec.transient],
        ),
    )


class TestStructureOutputsWritten:
    def test_library_info(self, p11_raw_session: Any) -> None:
        """Every CK_INFO member is written by C_GetInfo."""
        rs = p11_raw_session
        _judge_structure("C_GetInfo", CK_INFO, rs.raw.C_GetInfo)

    def test_slot_info(self, p11_raw_session: Any) -> None:
        """Every CK_SLOT_INFO member is written, text over its whole width."""
        rs = p11_raw_session
        _judge_structure(
            "C_GetSlotInfo", CK_SLOT_INFO, lambda p: rs.raw.C_GetSlotInfo(rs.slot_id, p)
        )

    def test_token_info(self, p11_raw_session: Any) -> None:
        """Every meaningful CK_TOKEN_INFO member is written, text over its whole width."""
        rs = p11_raw_session
        specs = FIELDS["C_GetTokenInfo"].values()
        evidence = observe_written_members(
            CK_TOKEN_INFO,
            lambda p: rs.raw.C_GetTokenInfo(rs.slot_id, p),
            [spec.member for spec in specs],
            transient=[spec.member for spec in specs if spec.transient],
        )
        # Without a delivered flags word neither condition can be established.
        exempt = {"utcTime", "label"}
        if evidence.samples and "flags" not in evidence.unwritten:
            flags = int.from_bytes(evidence.samples[-1]["flags"], sys.byteorder)
            if flags & CKF_CLOCK_ON_TOKEN:
                exempt.discard("utcTime")
            if flags & CKF_TOKEN_INITIALIZED:
                exempt.discard("label")
        _judge("C_GetTokenInfo", evidence, exempt=exempt)

    def test_session_info(self, p11_raw_session: Any) -> None:
        """Every CK_SESSION_INFO member is written by C_GetSessionInfo."""
        rs = p11_raw_session
        _judge_structure(
            "C_GetSessionInfo", CK_SESSION_INFO, lambda p: rs.raw.C_GetSessionInfo(rs.sh, p)
        )

    def test_mechanism_info(self, p11_raw_session: Any) -> None:
        """Every CK_MECHANISM_INFO member is written for every advertised mechanism."""
        rs = p11_raw_session
        listed = observe_mechanism_list(rs.raw, rs.slot_id)
        mechanisms = sorted({m for m in listed.entries if m is not None})
        if not mechanisms:
            if listed.ckrs[-1] != CKR_OK:
                _refused("C_GetMechanismList", listed.ckrs[-1])
            if listed.status == "returned":
                pytest.skip("module advertises no mechanisms")
            xfail_as(
                "honest_deviation",
                kind="metadata",
                label="C_GetMechanismList:no-confirmed-entry",
                operation="C_GetMechanismList",
                summary=f"no confirmed mechanism to query ({listed.status})",
            )
        specs = FIELDS["C_GetMechanismInfo"].values()
        offenders: dict[str, list[str]] = {}
        refused: dict[str, str] = {}
        for mech in mechanisms:
            name = MECHANISM_NAMES.get(mech, f"0x{mech:08x}")
            evidence = observe_written_members(
                CK_MECHANISM_INFO,
                partial(rs.raw.C_GetMechanismInfo, rs.slot_id, mech),
                [spec.member for spec in specs],
            )
            bad = [*evidence.unwritten, *evidence.follows_prefill]
            if bad:
                offenders[name] = bad
            elif len(evidence.samples) < 2:
                refused[name] = ckr_name(evidence.ckrs[-1])
        if offenders:
            _fail_unwritten(
                "C_GetMechanismInfo",
                "; ".join(f"{name}: {', '.join(bad)}" for name, bad in offenders.items())
                + f" ({len(offenders)} of {len(mechanisms)} mechanisms)",
                detail={"offenders": offenders, "refused": refused},
            )
        if refused:
            xfail_as(
                "not_operational",
                kind="metadata",
                label="C_GetMechanismInfo:refused",
                operation="C_GetMechanismInfo",
                summary="C_GetMechanismInfo refused, output not checked: "
                + ", ".join(f"{name}: {rv}" for name, rv in refused.items()),
                detail={"refused": refused},
            )


def _check_list(
    operation: str,
    invoke: Callable[[Any, Any], int],
    element: type[Any],
    members: Sequence[str] = (),
) -> None:
    """Check a count-then-fill list: the count, the filled count and every entry.

    ``invoke(array_or_none, count_pointer)`` makes the call. ``members`` names
    the fields of a structure element; a scalar element has none.
    """

    def query(fill: dict[str, bytes]) -> tuple[int, dict[str, bytes]]:
        count = CK_ULONG.from_buffer_copy(fill["count"])
        rv = invoke(None, byref(count))
        return rv, {"count": bytes(count)}

    queried = observe_outputs(query, {"count": _ULONG})
    _judge(operation, queried)
    announced = int.from_bytes(queried.samples[-1]["count"], sys.byteorder)
    if announced > _MAX_LIST:
        _fail_unwritten(operation, f"a plausible count (the query reported {announced})")

    if members:
        parts = [
            (name, getattr(element, name).offset, getattr(element, name).size) for name in members
        ]
    else:
        parts = [("", 0, sizeof(element))]
    stride = sizeof(element)

    def key(index: int, name: str) -> str:
        return f"entry[{index}].{name}" if name else f"entry[{index}]"

    sizes = {key(i, name): size for i in range(announced) for name, _, size in parts}
    counts: list[tuple[int, int]] = []

    def fill_list(fill: dict[str, bytes]) -> tuple[int, dict[str, bytes]]:
        # Spare elements keep the declared capacity honest and, with a capacity
        # that differs per call, show whether the returned count was set.
        capacity = announced + 1 + len(counts)
        array = (element * capacity)()
        base = addressof(array)
        ctypes.memset(base, 0xA5, sizeof(array))
        for i in range(announced):
            for name, offset, _ in parts:
                value = fill[key(i, name)]
                memmove(base + i * stride + offset, value, len(value))
        count = CK_ULONG(capacity)
        rv = invoke(array, byref(count))
        if rv:
            return rv, {}
        counts.append((capacity, int(count.value)))
        return rv, {
            key(i, name): string_at(base + i * stride + offset, size)
            for i in range(announced)
            for name, offset, size in parts
        }

    filled = observe_outputs(fill_list, sizes)
    if len(counts) >= 2 and all(capacity == returned for capacity, returned in counts):
        _fail_unwritten(operation, "the returned count of the filled call")
    reported = [returned for _, returned in counts]
    # PKCS #11: both forms set the count to the number of entries. A list that
    # changed meanwhile (a hot-plugged slot) is told apart by asking again.
    again = CK_ULONG(announced + 1)
    if (
        len(reported) >= 2
        and any(returned != announced for returned in reported)
        and invoke(None, byref(again)) == CKR_OK
        and again.value == announced
    ):
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=f"{operation}:count-mismatch",
            operation=operation,
            actual=CKR_OK,
            summary=(
                f"{operation} announced {announced} entries, but the filled calls "
                f"reported {', '.join(map(str, reported))}"
            ),
            detail={"capacity_and_returned": counts},
        )
    # A list may come back in another order, which no entry can show by itself.
    contents = {
        tuple(
            sorted(b"".join(sample[key(i, name)] for name, _, _ in parts) for i in range(announced))
        )
        for sample in filled.samples
    }
    if len(contents) == 1:
        filled = replace(filled, follows_prefill=())
    delivered = min((returned for _, returned in counts), default=0)
    beyond = {key(i, name) for i in range(delivered, announced) for name, _, _ in parts}
    _judge(operation, filled, exempt=beyond)


def _data_template(label: bytes, *, value: bytes | None = None) -> Any:
    attrs = [attr_ulong(CKA_CLASS, CKO_DATA), attr_bytes(CKA_LABEL, label)]
    if value is not None:
        attrs += [attr_bool(CKA_TOKEN, False), attr_bytes(CKA_VALUE, value)]
    return make_template(*attrs)


def _unique_label() -> bytes:
    return f"pkcs11-check-output-{os.urandom(8).hex()}".encode()


@contextmanager
def _data_object(rs: Any, label: bytes) -> Iterator[int]:
    tmpl = _data_template(label, value=b"output check")
    handle = CK_OBJECT_HANDLE(0)
    rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
    if rv != CKR_OK:
        _refused("C_CreateObject", rv)
    try:
        yield handle.value
    finally:
        destroy_quietly(rs.raw, rs.sh, handle.value)


def _find(rs: Any, label: bytes, fill: dict[str, bytes]) -> tuple[int, dict[str, bytes]]:
    """One complete search with prefilled count and first handle."""
    tmpl = _data_template(label)
    rv = rs.raw.C_FindObjectsInit(rs.sh, tmpl.ptr, tmpl.count)
    if rv != CKR_OK:
        _refused("C_FindObjectsInit", rv)
    handles = (CK_OBJECT_HANDLE * 4)()
    if "handle" in fill:
        handles[0] = CK_OBJECT_HANDLE.from_buffer_copy(fill["handle"]).value
    count = CK_ULONG.from_buffer_copy(fill["count"])
    rv = rs.raw.C_FindObjects(rs.sh, handles, 4, byref(count))
    final_rv = rs.raw.C_FindObjectsFinal(rs.sh)
    if rv != CKR_OK:
        return rv, {}
    expect_rv(final_rv, CKR_OK, operation="C_FindObjectsFinal")
    out = {"count": bytes(count)}
    if "handle" in fill:
        out["handle"] = string_at(addressof(handles), sizeof(CK_OBJECT_HANDLE))
    return rv, out


def _handle_call(
    operation: str, names: Sequence[str], invoke: Callable[[list[Any]], int], release: Any
) -> None:
    """Judge the handle outputs of a creating call and release what it returned."""

    def call(fill: dict[str, bytes]) -> tuple[int, dict[str, bytes]]:
        handles = [CK_OBJECT_HANDLE.from_buffer_copy(fill[name]) for name in names]
        rv = invoke([byref(handle) for handle in handles])
        if rv:
            return rv, {}
        values = {name: bytes(handle) for name, handle in zip(names, handles, strict=True)}
        for handle in handles:
            release(handle.value)
        return rv, values

    # A freed handle may be issued again, so handles are not stable values.
    evidence = observe_outputs(call, dict.fromkeys(names, _ULONG), transient=names)
    _judge(operation, evidence, kind="lifecycle")


class TestCountAndHandleOutputsWritten:
    def test_slot_list(self, p11_raw_session: Any) -> None:
        """C_GetSlotList writes both counts and every slot ID."""
        rs = p11_raw_session
        _check_list("C_GetSlotList", lambda a, n: rs.raw.C_GetSlotList(0, a, n), element=CK_SLOT_ID)

    def test_mechanism_list(self, p11_raw_session: Any) -> None:
        """C_GetMechanismList writes both counts and every mechanism type."""
        rs = p11_raw_session
        _check_list(
            "C_GetMechanismList",
            lambda a, n: rs.raw.C_GetMechanismList(rs.slot_id, a, n),
            element=CK_MECHANISM_TYPE,
        )

    def test_interface_list(self, p11_raw_session: Any) -> None:
        """C_GetInterfaceList writes both counts and every CK_INTERFACE member."""
        rs = p11_raw_session
        if "C_GetInterfaceList" not in rs.raw.available_function_names():
            pytest.skip("C_GetInterfaceList not in function list")
        _check_list(
            "C_GetInterfaceList",
            rs.raw.C_GetInterfaceList,
            element=CK_INTERFACE,
            members=[name for name, *_ in CK_INTERFACE._fields_],
        )

    def test_open_session_handle(self, p11_raw_session: Any) -> None:
        """C_OpenSession writes the whole session handle."""
        rs = p11_raw_session
        flags = usual_flags(rs.slot_id)

        def call(fill: dict[str, bytes]) -> tuple[int, dict[str, bytes]]:
            handle = CK_SESSION_HANDLE.from_buffer_copy(fill["phSession"])
            rv = rs.raw.C_OpenSession(
                rs.slot_id,
                flags,
                None,
                CK_NOTIFY(),
                byref(handle),
            )
            if rv == CKR_SESSION_COUNT:
                check_session_count_refusal(rs.raw, rs.slot_id, flags=flags)
                pytest.skip("no additional session available")
            if rv:
                return rv, {}
            value = bytes(handle)
            if value != fill["phSession"]:
                close_session_quietly(rs.raw, handle.value)
            return rv, {"phSession": value}

        evidence = observe_outputs(call, {"phSession": _ULONG}, transient=("phSession",))
        _judge("C_OpenSession", evidence, kind="lifecycle")

    def test_find_objects_empty_result(self, p11_raw_session: Any) -> None:
        """C_FindObjects sets the count to zero when nothing matches."""
        rs = p11_raw_session
        label = _unique_label()
        _judge(
            "C_FindObjects",
            observe_outputs(lambda fill: _find(rs, label, fill), {"count": _ULONG}),
            kind="lifecycle",
        )

    def test_find_objects_match(self, p11_raw_session: Any) -> None:
        """C_FindObjects writes the count and the handle of a matching object."""
        rs = p11_raw_session
        label = _unique_label()
        with _data_object(rs, label):
            evidence = observe_outputs(
                lambda fill: _find(rs, label, fill),
                {"count": _ULONG, "handle": _ULONG},
                transient=("handle",),
            )
        counts = [int.from_bytes(sample["count"], sys.byteorder) for sample in evidence.samples]
        # A search that delivers nothing claims no handle.
        exempt = () if counts and all(1 <= n <= 4 for n in counts) else ("handle",)
        _judge("C_FindObjects", evidence, kind="lifecycle", exempt=exempt)

    def test_create_object_handle(self, p11_raw_session: Any) -> None:
        """C_CreateObject writes the whole object handle."""
        rs = p11_raw_session
        tmpl = _data_template(_unique_label(), value=b"output check")
        _handle_call(
            "C_CreateObject",
            ("phObject",),
            lambda out: rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, *out),
            lambda h: destroy_quietly(rs.raw, rs.sh, h),
        )

    def test_generate_key_handle(self, p11_raw_session: Any) -> None:
        """C_GenerateKey writes the whole key handle."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("AES_KEY_GEN not supported")
        mech = mech_simple(CKM_AES_KEY_GEN)
        tmpl = make_template(
            attr_bool(CKA_TOKEN, False), attr_ulong(CKA_VALUE_LEN, normal_size(rs, AES, 128) // 8)
        )
        _handle_call(
            "C_GenerateKey",
            ("phKey",),
            lambda out: rs.raw.C_GenerateKey(rs.sh, mech.byref(), tmpl.ptr, tmpl.count, *out),
            lambda h: destroy_quietly(rs.raw, rs.sh, h),
        )

    def test_generate_key_pair_handles(self, p11_raw_session: Any) -> None:
        """C_GenerateKeyPair writes both key handles."""
        rs = p11_raw_session
        public = [attr_bool(CKA_TOKEN, False), attr_bool(CKA_VERIFY, True)]
        if rs.has_mechanism("EC_KEY_PAIR_GEN"):
            mech = mech_simple(CKM_EC_KEY_PAIR_GEN)
            public.append(
                attr_bytes(CKA_EC_PARAMS, encode_named_curve_parameters(normal_size(rs, EC)))
            )
        elif rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            mech = mech_simple(CKM_RSA_PKCS_KEY_PAIR_GEN)
            public += [
                attr_ulong(CKA_MODULUS_BITS, normal_size(rs, RSA)),
                attr_bytes(CKA_PUBLIC_EXPONENT, b"\x01\x00\x01"),
            ]
        else:
            pytest.skip("neither EC nor RSA key pair generation supported")
        pub = make_template(*public)
        priv = make_template(attr_bool(CKA_TOKEN, False), attr_bool(CKA_SIGN, True))
        _handle_call(
            "C_GenerateKeyPair",
            ("phPublicKey", "phPrivateKey"),
            lambda out: rs.raw.C_GenerateKeyPair(
                rs.sh, mech.byref(), pub.ptr, pub.count, priv.ptr, priv.count, *out
            ),
            lambda h: destroy_quietly(rs.raw, rs.sh, h),
        )


def _check_lengths(
    operation: str,
    init: Callable[[], None],
    run: Callable[[Any, Any], int],
    *,
    capacities: tuple[int, int] = _CAPACITIES,
    finish: Callable[[], None] = lambda: None,
    empty_output: bool = False,
    optional: bool = False,
    fixed_length: bool = True,
) -> None:
    """Check the length from the NULL-buffer query and from the real call.

    ``run(buffer_or_none, length_pointer)`` makes the call. With
    ``empty_output`` the call produces nothing, so a written length is 0.
    Without ``fixed_length`` identical calls may produce different lengths.
    """
    real: list[tuple[int, int]] = []
    queries: list[int] = []

    def call(fill: dict[str, bytes]) -> tuple[int, dict[str, bytes]]:
        init()
        length = CK_ULONG.from_buffer_copy(fill["size query length"])
        rv = run(None, byref(length))
        if rv:
            return rv, {}
        queried = bytes(length)
        announced = int(length.value)
        capacity = capacities[len(real) % len(capacities)]
        buffer = (c_ubyte * max(_BUFFER, capacity))()
        ctypes.memset(buffer, 0x5A, len(buffer))
        length = CK_ULONG(capacity)
        rv = run(buffer, byref(length))
        if rv:
            return rv, {}
        real.append((capacity, int(length.value)))
        queries.append(announced)
        finish()
        return rv, {"size query length": queried}

    evidence = observe_outputs(call, {"size query length": _ULONG})

    unwritten = list(evidence.unwritten)
    if len(real) >= 2 and all(capacity == returned for capacity, returned in real):
        unwritten.append("output length (still the supplied buffer size)")
    if unwritten:
        _fail_unwritten(
            operation,
            ", ".join(unwritten),
            kind="lifecycle",
            detail={"capacity_and_returned": real, "ckrs": list(evidence.ckrs)},
        )
    if len(evidence.samples) < 2:
        _refused(operation, evidence.ckrs[-1], optional=optional)
    # The query answers with an upper bound, the real call with the length.
    above = [returned for (_, returned), most in zip(real, queries) if returned > most]
    differ = fixed_length and len({returned for _, returned in real}) > 1
    if above or differ:
        what = "above the queried length" if above else "that differs between identical calls"
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=f"{operation}:output-length",
            operation=operation,
            actual=CKR_OK,
            summary=f"{operation} reported an output length {what}",
            detail={"capacity_and_returned": real, "queried": queries},
        )

    wrong = [returned for capacity, returned in real if returned not in (0, capacity)]
    if empty_output and wrong:
        fail_as(
            "wrong_result",
            kind="metadata",
            label=f"{operation}:partial-block-length",
            operation=operation,
            summary=f"{operation} reported {wrong[0]} output bytes for less than one block",
            detail={"capacity_and_returned": real},
        )


def _require_ok(operation: str, rv: int) -> None:
    if rv != CKR_OK:
        _refused(operation, rv)


def _first_supported(rs: Any, candidates: Sequence[tuple[str, int]]) -> tuple[str, int]:
    for name, mech in candidates:
        if rs.has_mechanism(name):
            return name, mech
    pytest.skip(f"none of {', '.join(name for name, _ in candidates)} is advertised")


def _cipher(rs: Any, candidates: Sequence[tuple[str, int]]) -> Any:
    """The first advertised AES cipher, with a zero IV where it takes one."""
    _, mech = _first_supported(rs, candidates)
    return mech_simple(mech) if mech == CKM_AES_ECB else mech_bytes(mech, bytes(16))


_CIPHERS = (("AES_ECB", CKM_AES_ECB), ("AES_CBC", CKM_AES_CBC), ("AES_CBC_PAD", CKM_AES_CBC_PAD))

_STREAM_MODES = {
    "AES_OFB": CKM_AES_OFB,
    "AES_CFB8": CKM_AES_CFB8,
    "AES_CFB64": CKM_AES_CFB64,
    "AES_CFB128": CKM_AES_CFB128,
}


@contextmanager
def _signing_key(rs: Any) -> Iterator[tuple[int, int, bool]]:
    """Yield (mechanism, key handle, fixed length) for one common signature."""
    name, mech = _first_supported(
        rs,
        (
            ("AES_CMAC", CKM_AES_CMAC),
            ("SHA256_RSA_PKCS", CKM_SHA256_RSA_PKCS),
            ("ECDSA", CKM_ECDSA),
        ),
    )
    handles: list[int] = []
    try:
        if name == "AES_CMAC":
            # CKA_SIGN has a token-specific default, so ask for it.
            handles = [gen_aes_key_or_xfail(rs, 128, {CKA_SIGN: True, CKA_VERIFY: True})]
        else:
            try:
                if name == "ECDSA":
                    pair = [*gen_nist_keypair_or_xfail(rs)]
                else:
                    pair = list(gen_rsa_keypair(rs.raw, rs.sh, 2048))
            except CkrAssertionError as exc:
                skip_if_use_not_offered(rs, exc, CKM_RSA_PKCS_KEY_PAIR_GEN, CKF_GENERATE_KEY_PAIR)
                xfail_if_known_ckr(
                    exc, KEYPAIR_RUNTIME_REJECT_RVS, f"{name}: key pair setup is not operational"
                )
            handles = [pair[1], pair[0]]
        # PKCS #11 lets the two halves of an ECDSA signature be shorter than the
        # order, so its length may vary.
        yield mech, handles[0], name != "ECDSA"
    finally:
        for handle in handles:
            destroy_quietly(rs.raw, rs.sh, handle)


@pytest.mark.key_is_a_means
class TestLengthOutputsWritten:
    def test_digest_lengths(self, p11_raw_session: Any) -> None:
        """C_Digest sets the output length for a size query and a real call."""
        rs = p11_raw_session
        _, mech_id = _first_supported(
            rs,
            (
                ("SHA256", CKM_SHA256),
                ("SHA_1", CKM_SHA_1),
                ("SHA384", CKM_SHA384),
                ("SHA512", CKM_SHA512),
            ),
        )
        mech = mech_simple(mech_id)
        data = (c_ubyte * 16)()
        _check_lengths(
            "C_Digest",
            lambda: _require_ok("C_DigestInit", rs.raw.C_DigestInit(rs.sh, mech.byref())),
            lambda out, n: rs.raw.C_Digest(rs.sh, data, len(data), out, n),
        )

    def test_encrypt_lengths(self, p11_raw_session: Any) -> None:
        """C_Encrypt sets the output length for a size query and a real call."""
        rs = p11_raw_session
        mech = _cipher(rs, _CIPHERS)
        key = gen_aes_key_or_xfail(rs, 128)
        try:
            data = (c_ubyte * 16)()
            _check_lengths(
                "C_Encrypt",
                lambda: _require_ok(
                    "C_EncryptInit", rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
                ),
                lambda out, n: rs.raw.C_Encrypt(rs.sh, data, len(data), out, n),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize("name", list(_STREAM_MODES))
    def test_encrypt_lengths_of_a_stream_mode(self, p11_raw_session: Any, name: str) -> None:
        """OFB and CFB take data of any length and return as much, also for a part of a block."""
        rs = p11_raw_session
        mechanism = _STREAM_MODES[name]
        skip_unless_mechanism_flag(rs, mechanism, int(CKF_ENCRYPT))
        mech = mech_bytes(mechanism, bytes(16))
        key = gen_aes_key_or_xfail(rs, 128)
        data = (c_ubyte * 20)()
        written: list[int] = []

        def encrypt(out: Any, length: Any) -> int:
            rv = int(rs.raw.C_Encrypt(rs.sh, data, len(data), out, length))
            if rv == CKR_OK and out is not None:
                written.append(int(length._obj.value))
            return rv

        try:
            _check_lengths(
                "C_Encrypt",
                lambda: judge_valid_start(
                    rs,
                    rs.raw.C_EncryptInit(rs.sh, mech.byref(), key),
                    "C_EncryptInit",
                    mechanism,
                ),
                encrypt,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        if set(written) != {len(data)}:
            fail_as(
                "wrong_result",
                kind="crypto",
                label=f"C_Encrypt(CKM_{name}): length of the output",
                operation="C_Encrypt",
                mechanism=f"CKM_{name}",
                summary=f"CKM_{name} made {written} bytes from {len(data)}, not as many",
            )

    def test_sign_lengths(self, p11_raw_session: Any) -> None:
        """C_Sign sets the output length for a size query and a real call."""
        rs = p11_raw_session
        with _signing_key(rs) as (mech_id, key, fixed_length):
            mech = mech_simple(mech_id)
            data = (c_ubyte * 32)()
            _check_lengths(
                "C_Sign",
                lambda: _require_ok("C_SignInit", rs.raw.C_SignInit(rs.sh, mech.byref(), key)),
                lambda out, n: rs.raw.C_Sign(rs.sh, data, len(data), out, n),
                fixed_length=fixed_length,
            )

    def test_encrypt_update_partial_block_length(self, p11_raw_session: Any) -> None:
        """C_EncryptUpdate sets the length, to 0, for input shorter than one block."""
        rs = p11_raw_session
        # CBC_PAD first: its C_EncryptFinal ends the operation cleanly.
        mech = _cipher(rs, tuple(reversed(_CIPHERS)))
        key = gen_aes_key_or_xfail(rs, 128)
        try:
            data = (c_ubyte * 5)()
            ends = Attempts()

            def finish() -> None:
                # Ends the operation; an unpadded mode refuses the 5 buffered bytes.
                tail = (c_ubyte * _BUFFER)()
                rv = int(rs.raw.C_EncryptFinal(rs.sh, tail, byref(CK_ULONG(_BUFFER))))
                with ends.one():
                    classify_refusal(
                        rv,
                        (CKR_DATA_LEN_RANGE,),
                        label="C_EncryptFinal after 5 bytes",
                        allow_ok=True,
                        operation="C_EncryptFinal",
                    )

            with ends:
                _check_lengths(
                    "C_EncryptUpdate",
                    lambda: _require_ok(
                        "C_EncryptInit", rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
                    ),
                    lambda out, n: rs.raw.C_EncryptUpdate(rs.sh, data, len(data), out, n),
                    finish=finish,
                    empty_output=True,
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_object_size(self, p11_raw_session: Any) -> None:
        """C_GetObjectSize writes the whole size."""
        rs = p11_raw_session
        with _data_object(rs, _unique_label()) as handle:

            def call(fill: dict[str, bytes]) -> tuple[int, dict[str, bytes]]:
                size = CK_ULONG.from_buffer_copy(fill["pulSize"])
                rv = rs.raw.C_GetObjectSize(rs.sh, handle, byref(size))
                return rv, {"pulSize": bytes(size)}

            _judge("C_GetObjectSize", observe_outputs(call, {"pulSize": _ULONG}), optional=True)

    def test_operation_state_length(self, p11_raw_session: Any) -> None:
        """C_GetOperationState sets the state length for a query and a real call."""
        rs = p11_raw_session
        if "C_GetOperationState" not in rs.raw.available_function_names():
            pytest.skip("C_GetOperationState not in function list")
        _, mech_id = _first_supported(
            rs, (("SHA256", CKM_SHA256), ("SHA_1", CKM_SHA_1), ("SHA512", CKM_SHA512))
        )
        mech = mech_simple(mech_id)
        data = (c_ubyte * 16)()
        _require_ok("C_DigestInit", rs.raw.C_DigestInit(rs.sh, mech.byref()))
        _require_ok("C_DigestUpdate", rs.raw.C_DigestUpdate(rs.sh, data, len(data)))
        probe = CK_ULONG(0)
        rv = rs.raw.C_GetOperationState(rs.sh, None, byref(probe))
        if rv != CKR_OK:
            _refused("C_GetOperationState", rv, optional=True)
        # An unwritten or implausible probe leaves only the fixed bound.
        size = probe.value if 0 < probe.value <= _MAX_OPERATION_STATE else _MAX_OPERATION_STATE
        _check_lengths(
            "C_GetOperationState",
            lambda: None,
            lambda out, n: rs.raw.C_GetOperationState(rs.sh, out, n),
            capacities=(size + 16, size + 32),
            optional=True,
            fixed_length=False,
        )


def test_generate_random_fills_buffer(p11_raw_session: Any) -> None:
    """C_GenerateRandom writes every byte of the requested buffer."""
    rs = p11_raw_session
    length = 64
    skip_unless_generate_random_supported(rs, length=length)

    def call(fill: dict[str, bytes]) -> tuple[int, dict[str, bytes]]:
        buffer = (c_ubyte * length).from_buffer_copy(fill["random bytes"])
        rv = rs.raw.C_GenerateRandom(rs.sh, buffer, length)
        return rv, {"random bytes": bytes(buffer)}

    # A written random byte matches its prefill in one sample with probability
    # 1/256, so it stays unproven through the two complementary reads with 2^-16
    # and, after the further reads taken only then, with 2^-32: below 2e-8 for
    # any of the 64 bytes. A module writing a short prefix is caught regardless.
    evidence = observe_outputs(
        call, {"random bytes": length}, transient={"random bytes"}, max_samples=4
    )
    if any(evidence.ckrs):
        _refused("C_GenerateRandom", evidence.ckrs[-1])
    _judge("C_GenerateRandom", evidence, kind="crypto")
