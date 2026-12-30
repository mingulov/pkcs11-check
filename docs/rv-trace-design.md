# Per-test CK_RV trace in reports - reference

Shipped feature reference. The rv-trace captures the exact `CK_RV` returned by
every `C_*` call at the raw ctypes choke point (`pkcs11_check.raw`) and attaches
it per test, via pytest `record_property`, so it rides in `report.jsonl`'s
`user_properties` and survives the pooled shard merge verbatim. Gated off by
default; secret-safe by construction.

## Context

The suite already funnels every `C_*` call through a single choke point:
`RawPKCS11._call(name, *args)` (`raw/api.py`). It increments
`self._call_log[name]`, extracts the mechanism id for mechanism-bearing
functions (`args[1]._obj.mechanism`), and the **raw integer RV is right there**
at `int(func(*args))` - *before* `_to_ckr()`, which is naming only, not
interpretation. So the value the module actually returned is observable at one
place, before any test-level "accept any of these codes" logic.

The report pipeline preserves arbitrary `user_properties` for free:
pytest `_report_to_json` copies the field untouched (`_pytest/reports.py:597`),
reportlog `json.dumps` it (`pytest_reportlog/plugin.py:71-77`), and the pooled
shard merge is a byte-for-byte `shutil.copyfileobj` (`core/merge.py`, in
`_concat_jsonl`). A native list-of-dicts of primitives serializes to clean
nested JSON; a non-serializable value would be `str()`-ed rather than crash,
but every field here is `int`/`str`/`null`, so it is safe. `user_properties`
already carries counter windows and session records
(`call-counters-design.md`), so the trace is one more entry type sharing the
field rather than its sole occupant.

The per-test bookkeeping seam also already exists: `call_log`,
`used_mechanisms`, and `mechanism_counts` are instance attributes on the
session-scoped `RawPKCS11`, reset per test in the three session fixtures
(at the `reset_call_log()` sites in `fixtures.py` - *after* bootstrap
and `C_Login`) and drained at `pytest_runtest_teardown` (`plugin.py`).
The RV trace is a fourth sibling of that family.

## Goals

1. Record, per test, the ordered list of every `C_*` call's exact raw `CK_RV`,
   keyed to function name and (where applicable) mechanism type, in
   `report.jsonl`'s `user_properties`.
2. Off by default. When off, `report.jsonl` is byte-identical to today.
3. Enable by CLI option or env var.
4. Never record secret material (PINs, key bytes, plaintext, `CKA_VALUE`).
   Add a meta-test that asserts no leak.
5. Best-effort output **byte-length** per output-producing call (length only,
   never the bytes).

## Non-goals

- **No diffing / regression-comparison tooling.** The consumer of this data
  performs the diff. We only produce the trace and prove (in a meta-test) that a
  single RV change is localized to the exact `(i, fn, mech)` entry.
- **No transparent-shim acceptance.** That criterion belonged to the consumer
  target, not this feature.
- **No change to any test's outcome.** The trace is observational. It never
  influences pass/xfail/fail/skip, and the classification model is untouched.
- **No new secret surface.** We capture only function names, mechanism ids, and
  RVs (plus output byte-lengths) - nothing that can carry
  key/plaintext material.

## The contract (both sides agree)

- Property name: `pkcs11_rv_trace`.
- Value: a JSON list of entries. Required keys always present; the rest are
  optional and appear only when applicable:
  ```json
  {"i": <abs int>, "fn": "C_Decrypt", "mech": <u32|null>,
   "rv": <int>, "rv_name": "CKR_...",
   "mech_params": {"hashAlg": <id>, "mgf": <id>},  // optional: stacked params
   "in_len": <int>,                                // optional: byte length
   "out_form": "query"|"buffer",                   // optional: what the caller offered
   "out_cap": <int|null>,                          // optional: size of that buffer
   "out_len": <int>,                               // optional: byte length
   "list": {"form": "query"|"fill", "room": <int|null>, "count": <int>,
            "entries": [<label|null>, ...]}}       // optional: slot and mechanism lists
  ```
  - `i` - **absolute** call index within the test (0-based). Absolute, not
    list-position, so that compact mode (below) can elide a prefix and the
    consumer still knows where each tail entry sits in the full sequence.
  - `fn` - the `C_*` function name (string, from the choke-point closure).
  - `mech` - mechanism type as an unsigned int for mechanism-bearing functions,
    else `null`. (`CK_MECHANISM_TYPE` is `CK_ULONG`, u32 in practice; the
    contract's `<u64|null>` is a superset and remains valid.)
  - `rv` - the raw integer `CK_RV` the module returned, before `_to_ckr` and
    before any test-level interpretation.
  - `rv_name` - `str(_to_ckr(rv))`: `"CKR_OK"`, `"CKR_MECHANISM_INVALID"`, or
    `"0x........"` for unknown codes.
  - `mech_params` *(optional)* - stacked sub-mechanism params (`{name: id}`,
    ids only) for mechanisms that carry them (RSA-OAEP, GCM, …). Deterministic.
  - `in_len` *(optional)* - input byte-length (ulDataLen) for single-shot ops.
  - `out_form` *(optional)* - what the caller offered for the output, read before the call:
    `"query"` for a NULL buffer (the call asks for the length), `"buffer"` for any other. For the
    same functions as `out_len`, but not for those that take the length by value, and with every
    return code.
  - `out_cap` *(optional)* - the size in bytes that the caller declared for the buffer, before the
    module changed it. `0` is a buffer without room, `null` a NULL length pointer. It is absent for
    a query, where the length has no meaning, and when it cannot be read safely.
  - `out_len` *(optional)* - output byte-length. Present only on `CKR_OK` and
    `CKR_BUFFER_TOO_SMALL` (there it is the length the module asks for), for:
    `C_GetOperationState`, `C_Encrypt`, `C_EncryptUpdate`, `C_EncryptFinal`, `C_Decrypt`, `C_DecryptUpdate`, `C_DecryptFinal`, `C_Digest`, `C_DigestFinal`, `C_Sign`, `C_SignFinal`, `C_SignRecover`, `C_VerifyRecover`, `C_DigestEncryptUpdate`, `C_DecryptDigestUpdate`, `C_SignEncryptUpdate`, `C_DecryptVerifyUpdate`, `C_WrapKey`, `C_EncryptMessage`, `C_EncryptMessageNext`, `C_DecryptMessage`, `C_DecryptMessageNext`, `C_SignMessage`, `C_SignMessageNext`, `C_EncapsulateKey`, `C_WrapKeyAuthenticated`; and, with the length passed by value, `C_DigestXof`,
    `C_DigestXofExtract` and `C_DigestXofFinal`. `0` is an empty output. The field
    is absent for every other return code, for a NULL length pointer and for every
    other function: list counts, object sizes, handles and asynchronous
    identifiers are not output lengths. Traces written before a function was
    listed lack the field. **All optional fields are length/id only, never
    key/plaintext bytes.**
  - `list` *(optional)* - what a `C_GetSlotList` or `C_GetMechanismList` call asked for and gave.
    Both return `CKR_OK` for a whole list, a short one and one in another order, so without it the
    trace cannot explain what a reader of the list decided. All numbers are entries, not bytes.
    - `form`: `"query"` for a NULL list, `"fill"` for any other.
    - `room`: the number of entries that the caller declared, with `"fill"`. `null`: no such number.
    - `count`: the number that the module returned. Only on `CKR_OK` and `CKR_BUFFER_TOO_SMALL`.
    - `entries`: only on `CKR_OK` with `"fill"`. At most `room` of them. A label is a number that
      stands for one value of that function in this trace: the same label is the same value, also
      in another row. The value itself is not recorded. `null` is an entry that has the value from
      before the call, so the module did not write it, or wrote the same. `get_slot_ids` and
      `observe_mechanism_list` fill the buffer in another way for the second call, so an entry with
      a label in both was written.
    - `not_shown`: how many entries are missing after the first 1024.

    A field that is absent is unknown. A row of these two functions without `list` is from an older
    version, or its arguments could not be read. The crash journal does not have the field.
- Sidecar (compact mode only): property `pkcs11_rv_trace_dropped` = integer
  count of elided leading entries, so truncation is never silent.

## Design

Small seams, each following an existing pattern. §1/§3/§4 are v1; §2 (out_len)
followed them.

### 1. Capture - `raw/api.py`

Add to `RawPKCS11.__init__` a `_rv_trace: deque | None = None` (the gate) and a
`_rv_trace_total: int = 0` counter. Add methods mirroring the
`reset_call_log` family:

- `enable_rv_trace(self, *, maxlen: int | None = None) -> None` - sets
  `self._rv_trace = deque(maxlen=maxlen)` (unbounded list semantics when
  `maxlen is None`, ring buffer when set) and zeroes the counter.
- `reset_rv_trace(self) -> None` - clears the deque and counter (per test),
  preserving the configured `maxlen`. No-op when tracing is disabled.
- `disable_rv_trace(self) -> None` - drops the buffer and zeroes the counter.
- `rv_trace` property → `list(self._rv_trace)` (a copy), or `[]` when disabled.
- `rv_trace_dropped` property → `max(0, self._rv_trace_total - len(self._rv_trace))`.

In `_call`, hoist `mech_id: int | None = None` above the existing mechanism
block (assign it inside that block instead of a bare local). Compute the
return CKR **once** and reuse it (no double `func(*args)`, no double lookup):

```python
result = int(func(*args))
ckr = _to_ckr(result)
if self._rv_trace is not None:
    self._rv_trace.append(
        {"i": self._rv_trace_total, "fn": name, "mech": mech_id,
         "rv": result, "rv_name": str(ckr)}
    )
    self._rv_trace_total += 1
return ckr
```

When tracing is off, `self._rv_trace is None` → no entry, no allocation,
`user_properties` untouched. (The single new local `ckr` and the `is None`
branch do not change any observable output.) The output length is read by one
`_read_out_len(...)` call behind the tracing guard.

### 2. Output length - `raw/api.py`

`_OUTPUT_LEN_POINTER_ARG` maps each function to the position of its
`CK_ULONG_PTR` output byte length, which is not always the last argument
(`C_EncapsulateKey` has a key handle after it, `C_EncryptMessageNext` flags).
`_OUTPUT_LEN_VALUE_ARG` holds the functions that take the length by value. Gating
by name is essential: a `CK_ULONG` behind a pointer can also be a list count, an
object size or an asynchronous identifier, and `C_DeriveKey` ends in a handle.
The buffer stands directly before its length pointer in each of these signatures, so
`_read_offer` uses the same table for `out_form` and `out_cap`. It runs before the call, because
the module writes the length. The journal has both on the `call` line, so they are also known
for a call that never came back.

`_read_out_len` returns the value only on `CKR_OK` and `CKR_BUFFER_TOO_SMALL`;
other codes leave the `CK_ULONG` stale. It reads the caller's own variable and
never calls the module or touches the buffers. A meta-test takes every signature
with a `CK_ULONG_PTR` and requires it to be in the table, at the declared
position, or to be a named exception with a reason.

### 3. Lifecycle / gating - `fixtures.py`, `plugin.py`, `cli/test_cmd.py`

- **Option + env (dual):**
  - `pytest_addoption`: `--p11-rv-trace` (store_true) and
    `--p11-rv-trace-compact` (`type=int, default=None` - an explicit window size
    `N`; **no** `nargs="?"`, which would let argparse swallow a following test
    path as the int and crash). Enabling compact implies tracing.
  - `test_cmd.py` typer flag `--rv-trace` (and `--rv-trace-compact N`) passes
    the pytest option only (always `--p11-rv-trace-compact=N` with the `=`
    form) via `pytest_args`, reaching in-process and isolated runs alike. The
    `PKCS11_CHECK_RV_TRACE[_COMPACT]` env vars are caller-provided input the
    fixture accepts separately; the CLI exports none.
  - `p11_config` fixture resolves `rv_trace_compact: int | None` and
    `rv_trace: bool` from *either* the options or the env vars, and **compact
    implies enabled**: `rv_trace = opt_rv_trace or (rv_trace_compact is not
    None) or env_rv_trace`. Stores both on `P11TestConfig` (pydantic
    `BaseSettings`; two new fields `rv_trace: bool = False`,
    `rv_trace_compact: int | None = None`).
- **Per-test reset:** when `p11_config.rv_trace` is on, `raw.enable_rv_trace()`
  is called before bootstrap so setup failures can carry the failing CK_RV.
  Successful fixture setup resets the trace again at each `reset_call_log()`
  site before yielding to the test (enable doubles as reset - fresh `deque`,
  zeroed counter). That keeps bootstrap/login out of ordinary successful
  test-body traces while preserving setup-failure evidence.
- **A test's own trace:** a test may call `raw.enable_rv_trace()` for its own checks when the
  user asked for no trace. The same reset sites and the teardown of the session fixtures
  switch it off again, so it never reaches the report of another test.
- **Drain:** an **independent block at the top of `pytest_runtest_teardown`**
  (after the `_is_testcase_item` check), *not* nested under the coverage
  early-return (`plugin.py:531-534` returns on a missing `_CUMULATIVE_FUNCTIONS`
  stash; rv-trace must not be coupled to that). It scans `item.funcargs` for the
  first of `("p11_raw_session", "p11_session", "p11_module_session")` that has a
  `.raw`, and when `raw._rv_trace is not None`:
  ```python
  item.user_properties.append(("pkcs11_rv_trace", raw.rv_trace))
  if raw.rv_trace_dropped:
      item.user_properties.append(("pkcs11_rv_trace_dropped", raw.rv_trace_dropped))
  ```
  Passing tests still carry the trace on the **teardown** `TestReport` record.
  A `pytest_runtest_makereport` hookwrapper also copies the same trace onto the
  outcome-bearing report when the report is `failed` or has `wasxfail` (pytest's
  xfail/xpass marker). This is necessary because pytest writes the call report
  before teardown hooks run; without the hookwrapper, failed/xfail call reports
  have no trace even though the later teardown record does.

The raw layer never reads env/config - its gate is purely `_rv_trace is not
None`, set by the fixture. The choke point stays clean.

### 4. Compact mode (own phase, after core lands)

`enable_rv_trace(maxlen=N)` already gives the ring buffer; absolute `i` is the
counter, not the list position. So compact mode is a `deque(maxlen=N)` swap
behind the same drain seam plus the `pkcs11_rv_trace_dropped` sidecar - no
choke-point change. Default N when compact requested: 512. Full mode (unbounded)
remains the default when tracing is merely on.

Rationale (per design dialogue): the tail of the trace - the calls right before
the test ends or crashes - is the high-value part, and a ring buffer bounds size
without losing it. Total/dropped counts make truncation explicit.

## Testing (meta-tests, `tests/`)

All in-process. Tests exercise the **real** `RawPKCS11._call` with stub
`_funcs`. Because `__init__` requires a real module, build the instance via a
small test helper: `raw = object.__new__(RawPKCS11)` then set the exact attrs
`_call` touches - `_funcs` (`{"C_Sign": lambda *a: 0, …}`), `_call_log`
(`defaultdict(int)`), `_used_mechanisms` (`set()`), `_mechanism_counts`
(`Counter()`), `_lib = None`, `_rv_trace`, `_rv_trace_total`. (House style
already uses lambda stubs / `_FakeRaw`; this drives the genuine choke point.)

**v1 core:**

1. **Zero-distortion at the choke point.** Drive a fixed call sequence with
   tracing on; assert `rv_trace` equals the exact expected
   `[{i, fn, mech, rv, rv_name}, …]`, including `mech` (pass a real
   `CK_MECHANISM`/`PackedMechanism.byref()` as `args[1]`) for a mechanism-bearing
   call and `null` otherwise, and `i` increasing 0,1,2,….
2. **Off ⇒ byte-identical.** With tracing off, after a call sequence,
   `rv_trace == []` and a simulated teardown adds nothing to `user_properties`.
3. **No-leak (secret-safety).** Run a sequence including `C_Login` with a
   sentinel PIN and a key/plaintext sentinel through stubbed funcs; `json.dumps`
   the trace; assert no sentinel byte pattern appears and every entry's keys are
   a subset of the **core whitelist** `{i, fn, mech, rv, rv_name}`.
4. **Pinpoint a deliberate RV change.** Capture two traces differing by one
   call's RV; assert the differing entry is uniquely identified by
   `(i, fn, mech)`. (No diff tool shipped; this only proves the data supports the
   consumer's pinpointing.)

**Compact phase:** with `maxlen=N` and `>N` calls, assert the trace holds the
last N with absolute `i`, and `rv_trace_dropped == total − N`.

**Output length:** synthetic calls through the recording path for every function
in the table (value, empty output, NULL pointer, error,
`CKR_BUFFER_TOO_SMALL`), no length for the named exceptions, and the signature
meta-test above (`tests/test_rv_trace_output_length.py`). A second drift guard
requires every `_two_call_output` caller to be in the table.

## Phasing

1. **Core** - ✅ shipped. Capture (`_call` + trace methods on `RawPKCS11`),
   gating (option + env + config), reset/drain (fixtures + teardown), tests 1-4.
2. **Compact** - ✅ shipped *with* core (the `deque(maxlen=N)` made it free):
   `enable_rv_trace(maxlen=N)`, `--p11-rv-trace-compact=N` /
   `PKCS11_CHECK_RV_TRACE_COMPACT`, `pkcs11_rv_trace_dropped` sidecar + test.
3. **out_len + in_len** - ✅ shipped. `_OUTPUT_LEN_POINTER_ARG`
   (every declared output length, gated on `CKR_OK`/`CKR_BUFFER_TOO_SMALL`) +
   `_INPUT_LEN_ARG` (single-shot ulDataLen,
   `in_len`); both best-effort, length-only, present only when readable.
   Meta-tests keep the table honest. Verified on a software module
   (`AES_CBC_PAD`: `in_len 32 → out_len 48`).
3b. **Sub-mechanism params** - ✅ shipped. `PackedMechanism` stashes its
   stacked sub-params on the `CK_MECHANISM` struct (`_rv_trace_sub`); `_call`
   reads them from `args[1]._obj` (gated on tracing-on) into an optional
   `mech_params` (`{name: id}`, deterministic, diff-safe, ids only). Verified on
   a software module (RSA-OAEP → `{hashAlg, mgf}`).
4. **Crash-survivable trace** *(optional, separate mechanism)* - see below.

**Verified end-to-end on a software module** (the `smoke` slice): flag-on ⇒ the trace
rides the **teardown** record for passing tests and the outcome-bearing
failed/xfail/xpass report when a test does not simply pass, with the exact
`{i, fn, mech, rv, rv_name}` schema. Bootstrap/`C_Login` are excluded from
successful test-body traces; setup failures may include bootstrap calls so the
failing CK_RV is visible. The login PIN never appears in any trace value;
flag-off ⇒ every record's `user_properties == []`; both the CLI option and the
`PKCS11_CHECK_RV_TRACE=1` env gate enable it.

## Write behavior & outcomes (verified)

- **Append-streamed, written once during a run.** `report.jsonl` is opened once and written
  line-by-line (`pytest_reportlog/plugin.py:71-77`, `write + flush` per event);
  the trace adds **no** lines - it enriches the report records that are emitted
  anyway. Shard merge may rewrite the merged `report.jsonl` to promote
  teardown-only traces from older artifacts onto failed/xfail reports.
- **Outcome-bearing failures carry their own trace.** pytest snapshots
  `user_properties` *by value* per phase (`reports.py:362`, built in
  `runner.call_and_report`). Teardown-only draining is too late for failed call
  reports, so the makereport hook attaches the trace directly to `failed` and
  `wasxfail` reports. Passing tests retain one copy on the teardown record.
- **Outcome-agnostic trace data.** The trace records what the *module* did;
  pytest's `outcome`/`wasxfail` fields on the same record say how the *test*
  classified it. `failed`, `xfailed`, and `xpassed` reports carry the trace
  alongside their outcome. The only case that cannot
  use this path is a hard crash (next).
- **Subprocess child traces.** Crash-safe child scripts that use
  `subprocess_session_preamble()` or `_raw_subprocess.run_raw_script()` enable
  RV tracing when `PKCS11_CHECK_RV_TRACE*` is inherited and print a compact
  `P11_RV_TRACE_JSON:<json>` marker at process exit. The parent failure helper
  preserves that marker even when stdout/stderr are otherwise truncated, and
  the makereport hook parses it back into `pkcs11_rv_trace` on the
  outcome-bearing report.

## Phase 4 - crash-survivable trace - ✅ shipped

`record_property`-at-teardown cannot survive a segfault/abort: the process dies
before teardown, and crash tests run in **subprocesses** whose in-memory trace
dies with the child. Captured instead via a **write-ahead journal**:

- `PKCS11_CHECK_RV_TRACE_JOURNAL=<path>` (a `{pid}` placeholder is expanded per
  process) makes `RawPKCS11.__init__` open an append journal. `_call` writes a
  `call` record *before* invoking the module and a `ret` record *after*, each
  flushed. A process death between the two leaves an unmatched `call` on disk =
  the exact crashing call. Robust because it never tries to handle the signal
  (unsafe in a corrupted interpreter) - the data is already flushed to the kernel.
- `read_crash_journal(path) -> (completed, last_incomplete)` recovers it;
  `last_incomplete` is the crash payload. A torn final line is skipped, not raised.
- **Works for the existing crash harness with no wiring:** `_raw_subprocess`
  uses `env = {**os.environ, …}`, so a child inherits the journal env var
  automatically. Set it, re-run a crashing test in its subprocess, and the
  journal holds the last call.
- Per-instance gate (a class-default `_journal = None`); zero overhead and
  byte-identical output when the env var is unset.
- Verified by a committed test that triggers a **real `SIGABRT`** mid-call in a
  subprocess and recovers the crashing `C_Sign` from the journal.

*Remaining refinement (optional):* auto-attach the recovered `last_incomplete`
to the parent crash-test's `report.jsonl` record (today it's a manual
investigation artifact). Left out to avoid reworking shared crash-test infra.

## Acceptance (v1 core)

- Flag on ⇒ each passing test's teardown `report.jsonl` record carries
  `["pkcs11_rv_trace", [...]]` with the core schema `{i, fn, mech, rv, rv_name}`;
  failed and xfail/xpass reports carry the trace on the outcome-bearing report.
- Flag off ⇒ `report.jsonl` byte-identical to today (`user_properties == []`).
- No-leak meta-test green; entry keys are core-whitelist-only.
- A single RV change is localized to the exact `(i, fn, mech)` entry.
- Pooled shard merge preserves the trace and promotes old teardown-only traces
  onto failed/xfail reports when needed.

## File-change map (verified against current code)

| File | Change | Phase |
|---|---|---|
| `raw/api.py` | `__init__`: add `_rv_trace=None`, `_rv_trace_total=0`; `import deque`. Add `enable_rv_trace`/`reset_rv_trace`/`rv_trace`/`rv_trace_dropped`. In `_call`: hoist `mech_id`, capture `ckr` once, append entry when enabled. | Core |
| `config.py` | `P11TestConfig`: `rv_trace: bool = False`, `rv_trace_compact: int \| None = None`. | Core |
| `fixtures.py` | `p11_config`: read `--p11-rv-trace`/`--p11-rv-trace-compact` + env, compact-implies-enabled. Three reset sites (`:99,238,392`): `enable_rv_trace(maxlen=…)` when on. | Core |
| `plugin.py` | `pytest_addoption`: two options. `pytest_runtest_teardown`: independent top-of-hook drain (own funcarg scan, not under the coverage stash guard) appending `pkcs11_rv_trace` (+`_dropped`) to `item.user_properties`; `pytest_runtest_makereport`: copy the same trace onto failed/xfail/xpass reports before report-log writes them. | Core/Compact |
| `testcases/_subprocess_preamble.py` | Child preamble enables inherited RV tracing before initialize and emits `P11_RV_TRACE_JSON:<json>` at exit for parent-side report attachment. | Subprocess |
| `testcases/_raw_subprocess.py` | Raw subprocess runner appends the same inherited-trace emitter after caller boilerplate so raw ctypes child tests can surface traces. | Subprocess |
| `testcases/_subprocess_result.py` | Failure text keeps any `P11_RV_TRACE_JSON:` marker even when normal stdout/stderr excerpts are truncated. | Subprocess |
| `cli/test_cmd.py` | typer `--rv-trace`/`--rv-trace-compact`; `_build_pytest_args` append; `os.environ` export with `try/finally` cleanup. | Core |
| `tests/test_rv_trace.py` (new) | stub-`_call` meta-tests 1-4. | Core |
| `raw/api.py` + `tests/` | `_OUTPUT_LEN_POINTER_ARG`, `_read_out_len`, one-line insert; drift-guard + length tests. | out_len |

## Enabling (flags & env) - quick reference

| Mechanism | How |
|---|---|
| pytest (in-process) | `--p11-rv-trace` or `--p11-rv-trace-compact=N`; or env `PKCS11_CHECK_RV_TRACE=1` / `PKCS11_CHECK_RV_TRACE_COMPACT=N` |
| CLI (`pkcs11-check test`) | `--rv-trace` or `--rv-trace-compact N` (flows to in-process + isolated subprocess runs) |
| Pool / batch runner | Can enable compact mode by injecting `PKCS11_CHECK_RV_TRACE_COMPACT=512` per shard. Compact 512 = full trace for every test under 512 C_* calls (all of them bar the ~dozen MCT cases), MCT bounded to its last 512. |
| Crash journal (single process) | `PKCS11_CHECK_RV_TRACE_JOURNAL=<path>` (`{pid}` expanded); inherited by the subprocess crash harness automatically |
| Crash journal (isolated runner) | **opt-in, off by default** (per-call flush cost): `PKCS11_CHECK_RV_TRACE_JOURNAL_DIR=<dir>` makes `file_runner` give each unit a journal `<dir>/<unit-slug>-{pid}.jsonl`. In the pool, set `PKCS11_CHECK_CRASH_JOURNAL=1` → journals land under each shard's `crash-journals/`. Then `pkcs11-check crash-calls <dir>` prints, for each journal that ends in a call without a return, that call + its journal file. The journal does not tell a crash from a hang. A missing folder, a folder without journals or an unreadable journal gives exit 2. |

Off by default everywhere except the pool; compact implies enabled.

## Deferred / "think later"

- **Further size streamlining beyond last-N.** Levers, none touching the choke
  point: drop redundant `rv_name` (derivable from `rv` + lookup), elide
  `CKR_OK` runs, RLE repeated `(fn, mech, rv)`. Isolate serialization so a future
  `PKCS11_CHECK_RV_TRACE_COMPACT`-style knob can swap schemas without re-touching
  `_call`. Decide once we see real trace sizes.
- **out_len for `C_GetAttributeValue` / template-shaped outputs.** Skipped in v1
  (template extraction is non-trivial and risks touching attribute values).
