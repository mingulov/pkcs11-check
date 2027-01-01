# Isolated Modes

`pkcs11-check test` now defaults to resumable isolated execution for crash-prone modules:

```bash
uv run pkcs11-check test \
  --module /path/to/module.so \
  --isolation auto
```

or:

```bash
uv run pkcs11-check test \
  --module /path/to/module.so \
  --isolation file
```

or:

```bash
uv run pkcs11-check test \
  --module /path/to/module.so \
  --isolation test
```

## What it does

- Expands the requested pytest targets into an ordered list of files or individual pytest nodeids.
- Collects pytest item metadata in a short-lived helper subprocess so `auto` can use
  real marker names instead of source-text scans.
- When disabled-test selection needs metadata, already-collected items are forwarded to
  explicit `file`/`test` runs; an empty or ignored baseline does not trigger an additional
  metadata collection. This fixes dropped metadata when available; explicit file runs
  without metadata retain the runner's unknown-count fallback, with no second collection.
- Probes PKCS#11 capabilities in a short-lived helper subprocess and passes the
  resulting manifest into pytest instead of loading the module during collection.
- Runs each unit in a fresh `python -m pytest` subprocess.
- Writes progress to `.pkcs11-check-isolation-state.json` by default.
- Learns crash-prone files in `.pkcs11-check-isolation-policy.json` by default and
  promotes them to per-test isolation in later `--isolation auto` runs.
- Continues past a crashing unit because the unit process, not the main runner, dies.
- Creates parent directories for `--state-file` automatically.

Mode summary:

- `--isolation auto`: CLI default and safe default, using per-file isolation unless a file is marked
  `subprocess_per_test` or was previously promoted by the adaptive policy file
- `--isolation file`: one subprocess per file, without a retry. A crash or timeout ends the file:
  its other tests do not run, and the run is incomplete (see
  [below](#tests-without-a-final-result)). Use `auto` to run them.
- `--isolation test`: one subprocess per collected pytest test nodeid
- `--isolation none`: fastest path, all tests run in one process. It is not crash-safe: a crash or
  an exit of the module ends the run. The command waits for that process, so the crash is still
  reported, the run is incomplete, and the exit code is not `0`. It does not stop a module that
  hangs: on Linux and macOS the per-test `--timeout` cannot interrupt a call that stays inside it,
  and no limit applies while the module is closed or unloaded, so the run may not end. A second
  Ctrl+C ends it. Set your own time limit around the command, or use another isolation mode.
  If the reports cannot be written after the tests, for example on a full disk, the command names
  the file with the records of the tests and leaves it there; `pkcs11-check-report` reads it.

An explicit `path::node` target remains that exact node unit in `auto`, even if collection finds
the module-level `subprocess` marker. After a crash or timeout in a class or function target with
several tests, `auto` runs its other tests, as it does for a file. A bare file target remains
file-isolated; a `subprocess_per_test` file is still expanded to one unit per collected node.

`test` mode is slower, but it gives much better crash attribution and lets the
runner preserve each attempted test independently on resume.
`auto` is the best default recovery mode when you want safety without paying full
per-test cost across the entire target set.
If a file crashes or times out during an `auto` run, the runner now escalates that
same file to per-test isolation immediately for the rest of the current run.

With `--isolation auto` a test that was active when its file crashed or hung runs once more alone.
What the file did is always reported for that test, as `crashed` or `timeout`. When the test does
something else alone, `isolation_outcome` in the JSON report says what, for example
`passed-in-isolation`. Such a test counts once, as `crashed` or `timeout`, so the total is the number
of tests. A crash alone counts before a hang in the file. The results that do not count, such as
`passed` alone or a call that passed before its teardown crashed, are in `other_results` of the
same entry. A resumed run reports the same results as the first one.
Once an escalated file reaches the configured per-file crash budget, the runner
marks the remaining test units from that file as `crash_limited` and moves on.
The budget is for tests that also die when they run alone. A file that reaches it with fewer such
tests has a module that dies because of what the process did before (for example on its n-th
call), so the runner runs the remaining tests one process each instead of leaving them out. The
crashes stay in the report.

## Resume The Saved Plan

Use `--resume` to run only planned targets that have never been attempted in the saved state:

```bash
uv run pkcs11-check test \
  --module /path/to/module.so \
  --isolation file \
  --resume
```

Resume is continuation, not revalidation: it keeps the saved unit plan and skips every planned
target that already appears in saved results, regardless of status or `completion_verified`.
Only targets missing from saved results run. Failed, crashed, timed-out, unverified,
`escalated`, and `crash_limited` targets are not retried by `--resume`; use a fresh run without
`--resume` when those targets must be revalidated. An escalated parent remains in the saved
results while any missing expanded child still runs.

A target that Ctrl-C cut off has no saved result, so `--resume` runs it again from its first test.
The results that its tests already had stay in the reports: a test that failed before the
interruption and passes now still counts as failed.

Without test files on the command line, `--resume` continues the saved run, whatever files that
run had. With other test files, another `--isolation` or another choice of tests (`--match`,
`--category`, `--marker`, `--skip-slow`, `--only-slow`) than the saved run, the command ends with
exit code 2 before the module is loaded and says what differs. The saved run stays as it is:
repeat its command, or start again without `--resume`. This includes files that you only want to
add; run them on their own with another `--state-file` and `--output-file`.

> **Warning -- back up reports before resuming.** If a resumed run fails its
> startup checks, the failure is merged into the prior results (a resume
> refused as a different module's run reports separately instead); only a
> resume without a state file still overwrites same-path outputs. Keep a
> copy of any report you need.

Fresh non-resume runs reset the state and remove the state-specific report-record shards, known
`report.jsonl`, configured output, `quality.json` and `processes.jsonl` beside the output, and
`coverage.json`/`provisioning.json` beside `report.jsonl` before starting, so prior-generation evidence cannot
appear current.

When an isolated attempt writes a report log, normal collected pytest exits `0`, `1`, and `5`
must have one valid `SessionStart`/`SessionFinish` pair whose integer `exitstatus` matches the
subprocess return code. Missing, malformed, duplicated, or mismatched session completion is
recorded additively as incomplete and makes the run non-green, while retaining the detail that
was collected. Its attempted target is preserved on `--resume`; it is not automatically blamed or
retried as a crash/timeout, escalated, or added to adaptive crash policy for that reason alone.
Older state files remain
compatible: an omitted `completion_verified` field is treated as verified.

An `escalated` result is retained in state so resume does not discard the file-level crash or
timeout trigger. Grouped JSON and JUnit derive that trigger's effective `crashed`/`timeout`
status from its return code even if all expanded child units pass. Such a run remains non-green.

When daemon recovery re-runs units that completed while the provider was dying, the retry replaces
their current aggregate verdict but does not erase the superseded attempt. The original result,
report records, output, and process observations remain in `attempt_history`; each confirmed daemon
death remains in `recovery_events` and counts as a separate crash in JSON/JUnit. The append-only
`<state-file>.recovery.jsonl` sidecar closes the window before the next state save and is
validated/replayed on resume. A malformed nonblank sidecar fails closed.

The state file records a fingerprint of the run configuration, so `--resume` refuses to reuse
results when the fingerprint changes. By default the fingerprint covers pkcs11-check's own
environment (the `P11TEST_` and `PKCS11_` namespaces) plus the module path and test-data
provenance; it does not include a provider's own configuration environment (for example a
token-directory or config-file variable), because those names are provider-specific and
pkcs11-check stays provider-neutral. The state also stores a module snapshot (resolved path,
size, mtime, sha256), so a run that dies before collection, where the full fingerprint cannot
be rebuilt, still refuses to merge results saved under a different module; the current failure
then reports separately and the prior artifacts stay untouched. States saved before this field
existed cannot be verified and merge as before. If you change such a variable between runs and want the
change to invalidate a `--resume` (rather than silently reuse results from the old
configuration), name it via `PKCS11_CHECK_FINGERPRINT_ENV_KEYS` (comma-separated, exact keys)
or `PKCS11_CHECK_FINGERPRINT_ENV_PREFIXES`:

```bash
PKCS11_CHECK_FINGERPRINT_ENV_KEYS=MYHSM_CONFIG,MYHSM_TOKENDIR \
  uv run pkcs11-check test --module /path/to/module.so --isolation file --resume
```

If you want the run to stop immediately when it hits a bad unit, use:

```bash
uv run pkcs11-check test \
  --module /path/to/module.so \
  --isolation file \
  --stop-on-failure
```

The stop boundary is an **isolation unit**, which need not be one test.
In file mode the tests after the failure in the same file still run; in
test mode the next item need not run. With `--isolation none` the run
stops after the first failing test. A unit holding only passes and
XFAILs reports status `passed`, so keep those XFAILs in review.

For the complete finding list, leave early stopping off. After a fresh
run with a fixed plan stopped, read the matching local state before
starting another run:

```bash
pkcs11-check state .pkcs11-check-isolation-state.json
```

Compare **Units** (the plan) against **Results** (recorded targets):
scheduling counts, not test-body counts. Recheck target identities when
the plan was adjusted. `summary.incomplete: false` in the JSON report
does not prove every selected case ran. Keep the original selection and
use the matching `report.jsonl` for phase-level evidence. Report a
planned case with no attempt as its own thing, apart from SKIP, PASS,
XFAIL, and FAIL. State files may hold local paths and captured output;
inspect them locally instead of publishing them verbatim.

Start a fresh run without `--resume` after fixing a problem when the affected targets need
revalidation.

## State File

The default state file is:

```text
.pkcs11-check-isolation-state.json
```

You can override it:

```bash
uv run pkcs11-check test \
  --module /path/to/module.so \
  --isolation file \
  --state-file /tmp/pkcs11-check-bouncyhsm.json
```

Starting a fresh run without `--resume` clears prior isolated state/report artifacts and overwrites
the old state file immediately.

## Adaptive Policy File

The default adaptive policy file is:

```text
.pkcs11-check-isolation-policy.json
```

`--isolation auto` uses it to remember files that previously crashed for the same
backend fingerprint. Those files are promoted to per-test isolation on later runs
while the rest of the target set stays at file granularity. Fresh crashes in the
current run are also escalated immediately without waiting for a second invocation.
A timeout can be escalated in its own run, but it is not remembered: the next run
starts that file at file granularity again.

Use `--max-crashes-per-file` to cap how many crashing per-test units the runner
will attribute before skipping the rest of that file:

```bash
uv run pkcs11-check test \
  --module /path/to/module.so \
  --isolation auto \
  --max-crashes-per-file 2
```

`0` disables the cap and keeps running every collected nodeid from an escalated file.

Test processes that something else killed (SIGKILL or SIGTERM, for example because memory ran out)
do not count as crashes. They have a limit of the same size of their own.

A confirmed timeout counts like a crash. Class, function and test targets of one file share its
limit, also after `--resume`. The report names every test that the limit leaves out as
`crash_limited`.

A test that two targets name, as in `test_a.py test_a.py::TestOne`, runs once, with the larger target.

You can override it:

```bash
uv run pkcs11-check test \
  --module /path/to/module.so \
  --isolation auto \
  --policy-file /tmp/pkcs11-check-policy.json
```

## Reports And State Inspection

Isolated modes can now emit aggregated machine-readable reports too:

```bash
uv run pkcs11-check test \
  --module /path/to/module.so \
  --isolation auto \
  --output json
```

```bash
uv run pkcs11-check test \
  --module /path/to/module.so \
  --isolation file \
  --output junit \
  --output-file /tmp/pkcs11-check.xml
```

For isolated runs:

- `--output json` writes an aggregated `pkcs11-check-results.json`
- `--output junit` writes an aggregated `pkcs11-check-results.xml`
- `--output rich` keeps console-only output

In JSON, an unverified unit carries `"completion_verified": false` and `"incomplete": true`,
and the aggregate carries `summary.incomplete: true`; the latter is also true for timeout or
crash-limited runs. In JUnit, the same unit is an `<error type="incomplete">` with message
`report log completion could not be verified` and counts as an error, not a failure or skip.
Recovered runs may also include top-level `attempt_history` and `recovery_events`; those are
evidence, not alternate current unit verdicts.

You can inspect saved state or adaptive policy files directly:

```bash
uv run pkcs11-check state .pkcs11-check-isolation-state.json
uv run pkcs11-check state .pkcs11-check-isolation-policy.json
uv run pkcs11-check state --output json .pkcs11-check-isolation-state.json
```

### Tests without a final result

A test process that ends early can leave tests that never started. With `--isolation file`,
`--isolation none` or `--stop-on-failure` these are the tests after a crash or timeout. A module
that ends the process with an exit code, in a call or while it is unloaded, counts as a crash with
that code. A test can also have run in a process whose report log was lost. The run says how many tests have no final
result, and:

- `unfinished_tests` in the JSON report has their names, and `unfinished_units` counts them;
- `summary.incomplete` is `true`;
- the JUnit report has an `<error type="incomplete">` with the names.

Without isolation the last line of the run gives the reason and this number.

If the tests of the file cannot be collected, their number is unknown. The file then counts as
one unfinished unit. The exit code stays that of the crash or timeout. A resumed run does not run
these tests and reports them again.

Units that never started, because the run stopped at a failure or was cut off, have a console line
of their own with the reason. A resumed run does run them.

## Scope And Limits

- `--sessions` is ignored in isolated modes.
- The times below are those of a usual module. [`--time-factor`](configuration.md#a-slow-module) multiplies all of them.
- The normal `--timeout` value is still passed through to pytest as per-test timeout.
  The first look at the module, which asks about every mechanism before the tests, has the same limit.
- The file runner also has an outer subprocess timeout so a dead file runner does not hang forever.
  A test with a time limit of its own (`pytest.mark.timeout`), such as the search for a DH prime,
  gets that time and 60 seconds more in every isolated mode, whatever `--timeout` says.
  Once no test is left, a test process has twice `--timeout`, at least 60 seconds, to close the
  module and end. After that it is ended and the file is a timeout.
- A test that runs the module in a process of its own (a probe) gives that process 60 seconds,
  less when `--timeout` is shorter; a few probes of large operations take longer. A call that does
  not return is a finding of the module, and so is a process that does not end after its calls
  returned. A setup that does not finish is `probe_incomplete`. After a call did not return, the
  other probes of that test file get 15 seconds, and their findings say so; one that is stopped
  outside its calls is run again with the full limit. This is remembered inside one test process,
  so not with `--isolation test`. `--max-crashes-per-file` does not
  count these: the test process itself goes on.
- PKCS#11 sets no time limit for a call. When a probe gave a call gigabytes of memory that is really
  there (data, a buffer for the output, or a list with billions of entries), and that call has not
  returned at the limit, the result is unknown: the finding is `probe_incomplete`, not a hang. Any
  other call of the same probe that does not return is still a hang. The finding names the call and
  how long it ran, and on Linux what the process did in about the second half of its time: the CPU
  time, the change of its memory, and whether it used new memory pages. None of this is a proof: an
  endless loop can use the CPU, and it can also take memory and give it back.
- The probes with billions of attributes in a template watch the memory of the probe process (what is
  in RAM and in swap; not that of a server behind the module). It is ended after 15 seconds if that is
  more than 1 GiB by then, or as soon as it is later.
- `--max-crashes-per-file` defaults to `10` in `test` and `auto` isolation; `0` disables it.
- Resume safety checks include the requested units, pytest arguments, relevant environment,
  and file/module metadata. A changed test file or changed module binary invalidates the old state.
- Adaptive policy keys off backend-relevant inputs only: module/interface/slot/manifest/env, not the
  current target list. That lets different target selections reuse the same crash knowledge.

Use `file` when:

- the provider is crash-prone but you still want decent speed
- failures cluster by file or fixture setup

Use `auto` when:

- you want the run to recover from token/module crashes
- you are using the default `pkcs11-check test` path
- you want the runner to keep file-level speed for most tests
- you want existing `subprocess` files kept on the file-isolated path
- you want existing `subprocess_per_test` files promoted automatically
- you want files that crashed earlier on the same backend to be promoted automatically

Use `test` when:

- you need precise crash attribution
- you want resume to preserve attempted tests and run only missing nodes
- a single file contains both crashing and useful tests

Use `none` when:

- you explicitly want the old fastest path
- you trust the backend not to crash the pytest process
- you are debugging runner overhead rather than backend stability

## The module leaves the memory

A program with plug-ins loads a module, uses it and takes it out of memory again. A module can crash
there although all its functions work: a thread of the module still runs, or data that the module left
in a thread has a clean-up function that is no longer there. So each test process does the same. After
its last test it calls `C_Finalize`, writes all results, and then closes the module as often as it
opened it. If the process still has a thread then that Python did not start, it waits until that
thread has ended, but not longer than 0.3 seconds, times the time factor. So a thread of the module
that wakes up in this time crashes the process, and one that sleeps longer is not noticed.

If the process dies there, the results of its tests stay. The report gets one crash for the file, with
the text "while the module was unloaded" or "after the module was unloaded", and the run fails. The
other test processes of the run then do not unload the module, so the same fault is not reported for
every file. Processes that run at the same moment do not know that yet, so a run with several workers
can report it more than once, and each planned shard reports it once. A run that goes on with `--resume`
can report it once more.

All other processes that load the module end it in the same way: `C_Finalize` once, after the answer
is saved and only if their own `C_Initialize` worked, and then the unload. These are the looks at the
module before the tests, and the commands `info`, `doctor`, `compliance-report`, `cleanup` and
`slot-events`. If the module answers everything there and then crashes, hangs or gives an error at
its end, its answers count:

- Each of the two steps has 30 seconds, times the time factor. After that the process ends itself.
- Before a test run, a note names the step, and the tests run. Only if `C_Finalize` does not return
  after the check of the PIN, the run ends before the first test, because each test process would wait
  there until its time limit.
- `doctor` shows such an end as a failed check, with exit code 1.
- `info`, `compliance-report`, `cleanup` and `slot-events` show their whole answer and then the fault,
  with exit code 3.

There are cases in which the module stays loaded:

- A module may keep itself in memory, and the musl C library (Alpine Linux) never takes one out. Then
  this step does nothing.
- With `--isolation none`, or when you start pytest yourself, the module stays loaded.
- If `C_Finalize` failed, the module stays loaded too. That failure has a finding of its own.
- `P11TEST_UNLOAD_MODULE=false`, or `unload_module = false` in `pkcs11_check.toml`, switches the
  unload off in all these processes, in planned shards too.

`test_finalize_live_threads.py` has two tests of the same step in every mode: one loads the module
again and uses it, the other one ends a thread that had used the module after the unload. They are
skipped if the module stays in memory.

## Environment Variables For Isolation Mode

The isolation mode and related options are ordinary settings: an option wins over the
environment variable, which wins over the key in `pkcs11_check.toml` (see
[configuration.md](configuration.md)). Variables are useful when an external wrapper sets
them before it starts `pkcs11-check test`:

```bash
P11TEST_ISOLATION=auto \
pkcs11-check test --module /path/to/module.so src/pkcs11_check/testcases/test_aead.py
```

```bash
P11TEST_ISOLATION=file \
pkcs11-check test --module /path/to/module.so src/pkcs11_check/testcases/ckr/test_ckr_codes.py
```

```bash
P11TEST_ISOLATION=test \
pkcs11-check test --module /path/to/module.so src/pkcs11_check/testcases/test_aead.py
```

Useful companion variables:

```bash
P11TEST_ISOLATION=file
P11TEST_RESUME=1
P11TEST_STOP_ON_FAILURE=1
P11TEST_STATE_FILE=/tmp/pkcs11-check-state.json
P11TEST_POLICY_FILE=/tmp/pkcs11-check-policy.json
P11TEST_MAX_CRASHES_PER_FILE=2
```

## Provider Example

Once you have a provider library built and a token set up, point `--module` at the shared
library and choose an isolation mode:

```bash
pkcs11-check test \
  --module /path/to/module.so \
  --pin 1234 \
  --isolation file \
  src/pkcs11_check/testcases/ckr
```

For network-backed providers that require connection environment variables, set them
before invoking the CLI:

```bash
PROVIDER_CFG='...' \
pkcs11-check test \
  --module /path/to/module.so \
  --pin 1234 \
  --isolation file \
  src/pkcs11_check/testcases/ckr
```
