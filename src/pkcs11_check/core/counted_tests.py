"""What the saved call counters prove about one attempt of a test.

Every test that calls the module saves how often it called each function, and with which return
codes (``pkcs11_call_counters``). `CounterReader` follows a report log and assigns that to the
attempts. It answers:

- Did a passed test that claims a successful operation (``pkcs11_claimed_op``) get a result?
- Which destroys were refused, and which functions were pending?

A counter does not say what a call was for. A call that only asks for the length of the output
returns CKR_OK like the one that writes it, so such a success never proves a result. The other
way round, "no result" is said only if every place where one could be counted is empty and the
process lost no counters. Everything else is unknown. Nothing here judges a module.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from pkcs11_check.core.counters_schema import (
    SESSION_REPORT_TYPE,
    TEST_ENTRY_PROPERTY,
    is_session_record,
    is_test_entry,
)
from pkcs11_check.core.report_log import first_claimed_op, user_property_values
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_MEMORY,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_PENDING,
)
from pkcs11_check.refused_cleanups import refused_in

#: What the counters say about the claim of a passed test: a call that gives a result succeeded;
#: one succeeded that may have asked for a length only; none succeeded; or nothing for sure.
#: Where a record for the quality report has it.
CLAIM_STATE = "claim_state"
ClaimState = Literal["result", "result_or_length", "no_result", "unknown"]

#: These have no output whose length a client can ask for.
_NEVER_A_LENGTH = frozenset(
    {"C_Verify", "C_VerifyFinal", "C_VerifySignature", "C_VerifySignatureFinal"}
    | {"C_GenerateKey", "C_GenerateKeyPair", "C_DeriveKey", "C_UnwrapKey"}
    | {"C_UnwrapKeyAuthenticated", "C_DecapsulateKey", "C_CreateObject", "C_CopyObject"}
)
#: For these, an Update already gives a part of the result.
_CIPHERS = {
    "C_Encrypt": ("C_DigestEncryptUpdate", "C_SignEncryptUpdate"),
    "C_Decrypt": (),
}
#: The codes that matter here go by their number: a saved name can be damaged.
_CODES = {
    str(int(code)): name
    for name, code in {
        "CKR_OK": CKR_OK,
        "CKR_PENDING": CKR_PENDING,
        "CKR_DEVICE_MEMORY": CKR_DEVICE_MEMORY,
        "CKR_OBJECT_HANDLE_INVALID": CKR_OBJECT_HANDLE_INVALID,
    }.items()
}
_TEST = "test"
_NOT_RETURNED = ""

#: Function, bucket and name of the return code, with the number of calls.
_Calls = Counter[tuple[str, str, str]]


def _can_give_a_result(function: str, operation: str) -> bool:
    """Whether a success of ``function`` can be the result that a claim is about, in any way."""
    if function in (operation, f"{operation}Final"):
        return True
    if function in _CIPHERS.get(operation, ()):
        return True
    if not function.startswith(operation) or function.endswith(("Init", "Begin")):
        return False
    # An Update of a digest, a signature or a verification only takes data.
    return operation in _CIPHERS or not function.endswith("Update")


@dataclass
class Counted:
    """One attempt of a test, as far as counters and claims go."""

    nodeid: str
    claim: str | None = None
    claim_state: ClaimState = "unknown"
    #: Whether the attempt has readable counters.
    has_counters: bool = False
    #: Return codes of C_DestroyObject other than CKR_OK. An invalid handle is not among them:
    #: that object was mostly destroyed before.
    refused_destroys: dict[str, int] = field(default_factory=dict)
    #: How many of these were clean-ups, as far as the test recorded it.
    refused_cleanups: int = 0
    pending: dict[str, int] = field(default_factory=dict)
    #: Functions that returned CKR_DEVICE_MEMORY.
    no_memory: dict[str, int] = field(default_factory=dict)
    #: Refused destroys of earlier tests in the same process, and the first of these tests. Only
    #: with ``no_memory``.
    refused_before: int = 0
    first_refused: str | None = None
    ended: bool = field(default=False, repr=False)


@dataclass
class _Process:
    """What one process counted, to find out whether anything is missing in its tests."""

    of_tests: Counter[str] = field(default_factory=Counter)
    #: The totals of the process, or None without a complete record.
    total: Counter[str] | None = None
    records: int = 0


class CounterReader:
    """Follow a report log, record by record. Call `settle` after the last one."""

    def __init__(self) -> None:
        self._current: Counted | None = None
        self._processes: defaultdict[str, _Process] = defaultdict(_Process)
        #: Claims that would have no result if the counters are complete, with their process.
        self._open: list[tuple[Counted, str]] = []
        #: Claims without any counters in the current session, and its processes.
        self._without: list[Counted] = []
        self._here: set[str] = set()
        self._refused, self._first_refused = 0, ""

    def read(self, record: Mapping[str, Any]) -> Counted | None:
        """The attempt that this phase report belongs to, or None for any other record."""
        kind = record.get("$report_type", "TestReport")
        if kind in ("SessionStart", "IsolatedUnitReport"):
            self._end_of_session()
        elif kind == SESSION_REPORT_TYPE:
            self._session_record(record)
        nodeid, phase = record.get("nodeid"), record.get("when")
        if kind != "TestReport" or not isinstance(nodeid, str):
            return None
        last = self._current
        if last is None or last.nodeid != nodeid or (last.ended and phase != "teardown"):
            last = self._current = Counted(nodeid)
        elif phase == "setup":
            last = self._current = Counted(nodeid)
        if not last.ended:
            last.refused_cleanups += sum(
                entry["count"] for entry in refused_in(record.get("user_properties"))
            )
        if phase == "call" and record.get("outcome") == "passed":
            last.claim = first_claimed_op(record)
        if phase == "teardown" and not last.ended:
            last.ended = True
            self._end_of_test(last, user_property_values(dict(record), TEST_ENTRY_PROPERTY))
        return last

    def settle(self) -> None:
        """The log ended: decide about the claims that need the totals of their process."""
        self._end_of_session()
        for test, worker in self._open:
            process = self._processes[worker]
            if process.total is not None and process.records == 1:
                test.claim_state = "no_result"
        self._open.clear()

    def _end_of_session(self) -> None:
        # A test without a single call has no counters. That is proved if the process saved its
        # totals and its other tests account for every success that could have been this one.
        if len(self._here) == 1:
            (worker,) = self._here
            process = self._processes[worker]
            for test in self._without:
                assert test.claim is not None
                if process.total is not None and _count(process.total, test.claim) == _count(
                    process.of_tests, test.claim
                ):
                    self._open.append((test, worker))
        self._current = None
        self._without, self._here = [], set()
        self._refused, self._first_refused = 0, ""

    def _session_record(self, record: Mapping[str, Any]) -> None:
        worker = record.get("worker_uuid")
        if not isinstance(worker, str):
            return
        self._here.add(worker)
        process = self._processes[worker]
        process.records += 1
        lost = record.get("probes_lost") != 0 or record.get("lost_keys")
        if is_session_record(record) and not lost and "persistence_pending" not in record:
            process.total = _not_refused(_calls(record))

    def _end_of_test(self, test: Counted, entries: list[Any]) -> None:
        if not entries:
            if test.claim is not None:
                self._without.append(test)
            return
        entry = entries[0]
        worker = entry.get("worker_uuid") if isinstance(entry, dict) else None
        if isinstance(worker, str):
            self._here.add(worker)
        if len(entries) != 1 or not is_test_entry(entry):
            return
        calls = _calls(entry)
        test.has_counters = True
        for (function, _bucket, code), count in calls.items():
            if code == "CKR_PENDING":
                test.pending[function] = test.pending.get(function, 0) + count
            elif code == "CKR_DEVICE_MEMORY":
                test.no_memory[function] = test.no_memory.get(function, 0) + count
            if function == "C_DestroyObject" and code not in (
                "CKR_OK",
                "CKR_OBJECT_HANDLE_INVALID",
                _NOT_RETURNED,
            ):
                test.refused_destroys[code] = test.refused_destroys.get(code, 0) + count
        if test.no_memory and self._refused:
            test.refused_before, test.first_refused = self._refused, self._first_refused
        if test.refused_destroys:
            self._first_refused = self._first_refused or test.nodeid
            self._refused += sum(test.refused_destroys.values())
        if isinstance(worker, str):
            self._processes[worker].of_tests += _not_refused(calls)
        if test.claim is not None:
            self._judge(test, test.claim, calls, worker)

    def _judge(self, test: Counted, claim: str, calls: _Calls, worker: object) -> None:
        if not claim.startswith("C_"):
            return
        if not _count(_not_refused(calls), claim):
            if isinstance(worker, str):
                self._open.append((test, worker))
            return
        results = [
            function
            for function in (claim, f"{claim}Final")
            if calls[function, _TEST, "CKR_OK"]  # one in a fixture is not the result of the test
        ]
        if any(function in _NEVER_A_LENGTH for function in results):
            test.claim_state = "result"
        elif results:
            test.claim_state = "result_or_length"


def _count(calls: Counter[str], claim: str) -> int:
    return sum(count for name, count in calls.items() if _can_give_a_result(name, claim))


def _not_refused(calls: _Calls) -> Counter[str]:
    """Calls that succeeded, are pending or did not return: each could have a result."""
    found: Counter[str] = Counter()
    for (function, _bucket, code), count in calls.items():
        if code in ("CKR_OK", "CKR_PENDING", _NOT_RETURNED):
            found[function] += count
    return found


def _calls(block: Mapping[str, Any]) -> _Calls:
    """The numbers of a valid counter block, over all modules."""
    calls: _Calls = Counter()
    for bucket, functions in _buckets(block):
        for function, counted in functions.items():
            left = counted["calls"]
            for number, each in counted["by_rv"].items():
                calls[function, bucket, _CODES.get(number, each["name"])] += each["count"]
                left -= each["count"]
            if left:
                calls[function, bucket, _NOT_RETURNED] += left
    return calls


def _buckets(block: Mapping[str, Any]) -> Iterator[tuple[str, Mapping[str, Any]]]:
    modules = block["by_module"].values() if "by_module" in block else (block,)
    for module in modules:
        for bucket, counted in module["buckets"].items():
            yield bucket, counted["by_fn"]
