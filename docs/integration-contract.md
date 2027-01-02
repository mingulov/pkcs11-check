# Integration Contract (for tools building on pkcs11-check)

pkcs11-check is designed to be driven by other tooling (CI, dashboards, custom
runners). This document is the **stable surface** those tools may depend on from
**v0.1.3 onward**: the CLI exit codes, the machine-readable artifacts, and the
reusable Python building blocks. Changes here are additive within a minor
series; anything not listed is internal and may change without notice.

## CLI exit codes (`pkcs11-check test` / `doctor`)

| Code | Meaning |
|---|---|
| `0` | Ran successfully; every durable isolated result is verified `passed`/`empty` (xfail/skip are not failures). |
| `1` | Completed but had test failures, crashes, timeouts, escalation/crash-limit residue, or incomplete results (other than harness-only pytest exits `2`, `3`, or `4`), a report that could not be written, or a `doctor` check failed. |
| `2` | Usage / configuration error (bad flag, unsupported isolation mode, preflight config error, a report folder that cannot be written), or a pytest harness/incomplete exit (`2`, `3`, or `4`) with no provider finding. |
| `3` | Module not found or not loadable. |

Drive a gate on `0` vs non-zero; distinguish "findings" (`1`) from "couldn't run"
(`2`/`3`) when you need to.

Dropped-execution evidence never exits `0`: when any reported unit carries
`"incomplete": true` for restored execution evidence, the public exit is `1`
in both isolated and non-isolated modes and for every output format. Like other
incompleteness it is max-preserving -- it flips `0` to `1` but never downgrades
harness codes (`2`/`3`/`4`).

Static mechanism skips keep exit `0` with truthful counts: a known collection
counts its ids, and a proved-zero collection (deselect-all or an empty file)
skips nothing. When the skip count itself is unprovable -- collection refused
or failed before any id could be proven -- the unit records a counted harness
error (`failed`, returncode `1`, completion verified) instead of an invented
skip, and the run exits `1`. The refusal carries no test outcomes: JSON/XML
totals count the single harness error, and the `unprovable-` marker preserves
the evidence through resume and merge, which exit `1` the same way.

## Machine-readable artifacts (`--output json`)

`pkcs11-check test --output json --output-file results.json` writes, next to
`results.json`:

### `results.json`
```jsonc
{
  "tool": "pkcs11-check",
  "kind": "test-run",
  "summary": {                 // integer counts plus the run-health boolean
    "passed": 0, "failed": 0, "skipped": 0, "xfailed": 0,
    "xpassed": 0, "error": 0, "crashed": 0, "timeout": 0, "total": 0,
    "incomplete": false
  },
  "units": [                   // one per isolated unit (file or test)
    {"target": "src/.../test_x.py", "status": "passed",
     "returncode": 0, "duration_s": 0.0,
     "selection_batch_id": "..."} // optional, present for batched case runs
  ],
  "selection": { ... },        // optional canonical CaseSelection (schema 1)
  "attempt_history": [ ... ],  // optional superseded daemon-recovery attempts
  "recovery_events": [ ... ],  // optional confirmed daemon deaths
  "coverage": { ... },         // optional, == coverage.json
  "run": { ... },              // optional invocation clock; not synthesized by merge
  "unfinished_units": 2,       // optional, only when units or tests have no result (see below)
  "unfinished_tests": [ ... ], // optional, node-ids of tests without a final result
  "shards": { ... }            // present only for merged (pooled) runs
}
```
- `unfinished_units` counts the units of the run that have no final result because the run was
  interrupted, ended with an error, stopped at a failure (`--stop-on-failure`) or refused to
  rerun a unit on `--resume`. `summary.incomplete` is then `true` and JUnit output has an extra
  `<run>` case with an `incomplete` error. A unit that never ran is not listed in `units`; one
  that was cut off while it was retried after a crash is listed with what is known, and stays
  incomplete after `--resume`. A merge adds the numbers up. The key is absent when every unit
  has a final result.
- `unfinished_tests` names the tests without a final result because their test process crashed,
  timed out or ended early and was not started again. This is what happens with `--isolation file`,
  `--isolation none` and `--stop-on-failure`. `auto` starts a new process for the other tests of the
  file, also when the module ends the process with an exit code.
  Nearly always these tests did not run. Each of them counts in `unfinished_units` and none of them in
  `summary.total`. A unit whose tests cannot be collected counts once and has no names. In a
  planned shard the list has the same tests as `unaccounted_nodeids` of the receipt when a file
  ends early. The test that was running when the process ended is not in the list: `summary`
  counts it as crashed or timed out. A merge joins the lists.
- When a test process ends early, the runner adds a `ProcessCutOff` record to `report.jsonl`:
  `nodeid` is the test that was running, if one was, and `module_loaded` says whether the process
  had begun to load the module. A process that ends itself with an exit code is a `crash` finding
  when a test phase was recorded or the module was loaded, and a `HarnessError` otherwise. For the
  codes `2`, `3` and `4`, which pytest uses itself, it is a `crash` only if there is such a record
  with `module_loaded`: pytest leaves none when it ends the process on its own.
- `status` ∈ `passed | failed | crashed | timeout | empty | escalated | crash_limited`.
  `escalated` means a file-level crash was expanded to per-test isolation;
  `crash_limited` means remaining tests were abandoned after the configured crash budget.
  The durable `escalated` trigger remains a resume-control marker, but its crash/timeout
  return code is reflected as `crashed`/`timeout` (with a corresponding count) in grouped JSON
  and JUnit output, even when its per-test children passed.
  A unit whose subprocess died on a signal is `crashed`; on POSIX its
  `returncode` is then the signal number as a positive value (`11` for SIGSEGV),
  so the sign does not tell a signal from an exit code. Read `status`.
  This includes a process that something else ended with SIGKILL or SIGTERM. It is no crash of the
  module: its entry in `executions` has the termination kind `external-kill` instead of `signal`,
  and the finding has the reason `probe_incomplete`.
- For runs executed under `--selection-manifest`, `results.json` emits top-level `selection`
  repeating the validated canonical manifest (`schema`, `plan_id`, `batch_id`, `source`,
  `source_collection_count`, `source_collection_sha256`, `nodeids`), and annotates the selected
  unit with `selection_batch_id`. The CLI materializes canonical `selection.json` beside JSON
  artifacts before execution. The runner aggregate file allowance (`_unit_timeout_seconds`)
  is computed from the selected batch count rather than the full-file count, while the 180s
  per-test watchdog is unchanged. State fingerprinting binds `selection_batch_id` and
  `selection_digest`, so `--resume` rejects modified selections and accepts identical selections.
- The top-level `selection` block is the run's own **proof** that the batch was enforced: it is
  emitted only when `--selection-manifest` was honored (including the preflight- and
  collection-failure paths, which still write it). `merge-shards` therefore treats an intact
  `results.json` that omits `selection` while a `selection.json` sidecar sits beside it as a
  selection-integrity error and aborts the merge: such a run executed the full source file, not
  the assigned slice, and must never be stamped with the batch identity. Sidecar recovery is
  **salvage-only**: it applies when `results.json` is corrupt, missing, or an externally salvaged
  `partial` payload, and it carries no exact-selection proof, so every recovered shard is warned
  (`selection membership recovered ... unproven`) and its payload stays `"incomplete": true`.
- **Salvage contract for external tools.** A tool that rebuilds `results.json` outside the
  framework (as `docker/optee-pkcs11/salvage-artifacts.py` does from `state.json` when a guest
  dies before final report generation) MUST emit a top-level `partial` object to declare itself a
  salvage; that object is what grants it sidecar recovery. Without it, a rebuilt payload is
  indistinguishable from a normal run whose `--selection-manifest` was dropped, and `merge-shards`
  rejects it whenever a `selection.json` sidecar is present. `partial` carries
  `{"reason": str, "completed_units": int, "planned_units": int}`; merge warns with those counts
  and forces `"incomplete": true` on the shard. A salvaged payload must not fabricate a
  `selection` block it cannot prove: leave it out and let the sidecar recovery record the
  membership as unproven.
- For an isolated attempt with a report log, normal collected pytest exits `0`, `1`, and `5`
  are accepted only when the stream has one valid `SessionStart`/`SessionFinish` pair and the
  finish's integer `exitstatus` exactly matches the subprocess return code. If the finish is
  missing, malformed, duplicated, or mismatched, the unit keeps its collected detail but carries
  `"completion_verified": false` and `"incomplete": true`; the aggregate carries
  `"summary": {"incomplete": true}`. These fields are additive, and an omitted
  `completion_verified` in an older state is read as verified for compatibility except for raw
  pytest exits `2`, `3`, and `4`, which are always treated as unverified.
- Isolated child exits `2`, `3`, and `4` are retained as the unit `returncode` and incomplete
  harness evidence, with the public CLI exit normalized to `2` when no provider finding is
  present. If the same report also contains provider failed/crashed/timeout evidence, that
  finding is retained and takes precedence with public exit `1`. Crashes, Windows crash codes,
  and timeouts remain findings with public exit `1`.
- A user interrupt (`SIGINT`/`KeyboardInterrupt`) at any run phase -- preflight, login probe,
  collection, or a unit wait -- exits `2` when the run is incomplete, or `1` when provider
  failed/crashed/timeout evidence is already present. On the isolated path the evidence
  consulted is completed units only (current-run or durable resume state); the killed
  child's OS kill status never determines the command's exit code and never creates a
  provider finding. Residual (isolated path only): the in-flight unit's partial report
  is discarded with its temp JSONL, so a failure in the interrupted unit itself does not
  upgrade the exit; startup-check and collection failures preserve their evidence, but
  interrupted units are not covered yet. The non-isolated path consults its captured
  (possibly partial) report instead, so an interrupted report that already contains a
  provider failure still exits `1`. A planned shard (`--shard-plan`) that is interrupted always
  exits `2`, also with such evidence: its receipt then says that the shard did not finish, its own
  output and `results.json` keep the findings, and `merge-shards` names the shard and never exits
  `0`. Translation covers every blocking wait (preflight,
  probes, unit runs, `pytest.main`); a signal landing in a non-blocking setup/assembly
  micro-window outside those waits surfaces the runtime default instead.
- Non-isolated output applies the same completion rule to its one captured report-log stream:
  only raw exits `0`, `1`, and `5` with exactly one balanced session and a matching finish are
  verified. A missing or mismatched finish adds one typed `HarnessError` with the raw return code
  and makes the public exit `1`; raw `2`/`3`/`4` add the same evidence and return public `2` unless
  provider evidence makes it `1`. A complete raw `5` session is an empty pytest run and returns
  public `2` because the overall pkcs11-check run executed no tests.
- With `--isolation none` the command waits for one process that runs all tests. If the module
  crashes or ends that process, the finding is on the test that was running, the run is
  `incomplete`, and the exit code is `1`, whatever code the module chose. If the process changes its
  exit code after pytest has ended, for example in an exit handler, the run gets a `HarnessError`
  and is `incomplete`, as with isolation. While the tests run,
  `results.json` is an `incomplete` report without units, and the reports of an earlier run are
  renamed to `pkcs11-check-previous-*` in the same directory. They get their names back only if
  the run came to its end and the new reports cannot be written, and are deleted otherwise. If
  the run was cut off and the reports cannot be written, `results.json` stays `incomplete`. A caller that runs the command
  inside its own Python process has no waiting process and ends with the module.
- A pytest collection/configuration failure that prevents a unit or run from starting is a
  harness error: it is represented by a failed `CollectReport`, counted under `error`, and marks
  the affected unit and run `incomplete`; it is not a provider fail, xfail, or crash finding. A
  standalone/global collection result also exposes `"completion_verified": false` on its unit.
  The attempt is retained in an atomic state-adjacent collection sidecar so interruption and
  `--resume` cannot erase it; JSON output retains the raw evidence as `report.jsonl`, and JUnit
  renders it as `<error type="collection">` with labeled stderr/stdout diagnostics. Fresh runs
  clear the sidecar and report artifacts. `CollectReport` records with outcome `skipped` remain
  no-tests/skip behavior and are not converted into harness errors.
- `--resume` is continuation-only: every planned target already present in saved results is
  skipped, regardless of status or `completion_verified`; only missing targets run. This means
  failed, crashed, timed-out, unverified, escalated, and crash-limited results are preserved, not
  retried or revalidated. A fresh run without `--resume` is the reset/revalidation boundary and
  clears the state-specific report-record shards, known `report.jsonl`, configured output,
  `quality.json` and `processes.jsonl` beside the output, and `coverage.json`/`provisioning.json`
  beside `report.jsonl` before execution. Existing higher infrastructure codes are preserved only when no durable
  provider finding exists; on `--resume`, cached or inline provider evidence takes precedence
  and returns public code `1`.
- `--isolation none --resume` is a usage error: the combination exits `2` naming
  both flags before any run side effect (no counters allocation, no preflight,
  no state consult, no `mode="resume"` stamp). Resume is isolated-only.
- A resumed (isolated) run returns `0` only when every durable result is verified and has status `passed` or
  `empty`; preserved provider findings or incomplete results return `1`, while raw pytest harness
  exits `2`/`3`/`4` without a provider finding return public code `2`. A provider finding retained
  alongside one of those harness exits still returns `1`.
- Resumed (isolated) runs that fail their startup checks merge the failure into the prior results instead
  of overwriting them. Residual risk: resuming without a state file still overwrites
  same-path outputs, so keep a copy of any report you need before resuming. A resume refused
  as cross-provider (state file belongs to a different module run) never touches the prior
  summary -- its separate crash/timeout or collection failure report lands beside the
  requested path as `<stem>.refused<suffix>`. Refused plain errors and downstream fingerprint
  refusals (which can also be a same-module argument change, not a provider swap) write no
  summary at all.
- Daemon recovery can replace a dying provider's result only as the current aggregate verdict.
  The superseded attempt (including report records, output, and process observations) remains in
  `attempt_history`; every confirmed daemon death remains in `recovery_events` and contributes a
  separate synthetic crashed unit. Pending `RecoveryAttempt` sidecar records are validated and
  replayed on resume, so interruption before the next state save cannot erase them.
- The summary classification model (`pass`/`xfail`/`fail`/`skip`) is documented
  in `docs/classification-model-design.md`: a crash or a wrong-accept is `fail`;
  an honest single deviation is `xfail`.
- If a test process crashed, was ended at the time limit or was ended by the module, and this
  was inside a call of the module, its row in `executions` has that call in `running`, as in
  [`processes.jsonl`](#processesjsonl). The text of the failure names it too: `This call of the
  module had not returned: C_Sign (CKM_RSA_PKCS)`.
- Units may carry an `executions` array of process-execution evidence rows
  (`target`, `role`, `attempt`, `termination`, `parent_nodeid`, ...). Nested
  rows drained by the pytest plugin additionally carry `phase`
  (`setup`/`call`/`teardown`), `item_seq` (per-item monotonic), `obs_seq`
  (per-process record-time monotonic, not a cross-process identity),
  `active_item` (item executing at record time, when any), and `attempt_id`
  (when the execution driver arms `PKCS11_CHECK_ATTEMPT_ID`). Rows recorded
  outside the draining item are orphans: `orphaned: true` with
  `orphaned_from` naming the recorded owner (or null); they keep that owner,
  consume no `item_seq`, never associate for child-crash/timeout metrics
  (association considers only `phase == "call"` or legacy no-phase rows),
  and leftovers at session end are emitted as an `OrphanedObservations`
  report record when report logging is active. Ownerless orphans
  (`parent_nodeid` null) are outer rows: they remain visible in
  `report.jsonl` executions but are not routed into any unit in
  `results.json`. Fixture-cleanup rows (`kind: "fixture_cleanup"`,
  IN6a: `operation` logout/close_session, `fixture`, exact `rv`,
  `outcome`) ride the same array for visibility but are not process
  executions: they are never attempt-renumbered and never associate
  for crash/timeout metrics. They are in-memory only until drained
  (IN6b durable journal deferred), so process death before the drain
  loses undrained rows. Every
  nested row (non-null `parent_nodeid`) from a current writer also carries
  `occurrence_id`: `{parent_nodeid}#{n}`, the nth occurrence of that parent in
  report order, or the explicit string `"unknown"` when the row bypassed the
  ordered report stream and its occurrence is unproven. Readers must treat
  `"unknown"` as metric-ineligible (visible but never associated); rows without
  the key are legacy (pre-D7) and read under the historical latest-wins rule.
  Outer rows (null parent) never carry the key and reconcile by full content
  minus the volatile attempt number.
- Executions whose owner has no test result are restored explicitly instead of
  dropped: a qualified owner without a result gains a zero-count unit under its
  key (same unit schema, no testcase outcome), while collection-bound
  ownerless rows land in the `<collection>` unit. Executions with blank,
  null, or non-string parents stay discarded in nested grouping, as do
  probe-role and malformed outer rows -- that residual discard is
  intentional. Such units carry `"incomplete": true` exactly when an
  execution is unexplained, evaluated per row: ownerless rows are always
  evaluated, headed rows only when their owner file has no result, and a row is
  explained when its parent names any genuine report in the run, whatever its
  outcome -- a passing carrier explains its rows even though passing tests
  never reach the published test list (there is no termination qualifier --
  even a clean row flags when its test left no record at all). No-result
  ownership is decided by file identity (resolved spellings, not raw text),
  so rootdir-relative child rows match absolute unit targets; group keys no
  proven file backs fold into `<collection>` instead of emitting phantom
  units. Outer rows (null parent) flag when their target owner has no result.
  Child crash/timeout counts bind on row/entry agreement; on a mismatch
  the rule abstains and the counted report's diagnostic decides instead.
  Agreement clears the check but does not prove linkage (a failed entry
  without observations stays invisible); unproven rows stay visible but
  uncounted.
  Merges exclude these evidence-only units (nonempty `executions`, no `tests`,
  absent or all-zero `counts`) from coverage claims, so they never double-count
  against a real unit for the same file.

- `workers` (additive; only in a run with several provider workers):
  `count`, and `targets` with one entry per target: its `id`, how it was
  selected, and `units`, the test files or tests it ran in order. Readers can
  ignore it: every result has the same form and order as without workers. A
  target that disappeared during the run also has `lost`: the `reason`, and
  `unconfirmed_units`, whose results can be wrong because the target was not
  confirmed after them; such a run never exits with 0. The top-level
  `lost_targets` repeats these entries with the `id`; merges keep it, add the
  `shard` when they know it, and
  `summary.incomplete` is true. If a target crashed or
  did not answer before the tests started and results are written,
  `failed_worker` in the run selection names its `id`.

### `coverage.json`
Merged function- and mechanism-coverage:
`{"function_coverage": {"available", "called", "called_names", "called_counts",
"bootstrap_counts", "uncalled_names"}, "mechanism_coverage": {"available",
"available_names", "invoked", "invoked_names", "invoked_counts", "not_invoked",
"not_invoked_names", "invoked_detail", "invoked_detail_counts"}}`.

Mechanism coverage may also include additive state buckets:
`advertised_names`, `selected_names`, `selection_rejected_names`,
`attempted_names`, `accepted_names`, `rejected_cleanly_names`,
`skipped_by_capability_names`, `crashed_names`, and `timeout_names`. These are
the preferred fields for distinguishing registry-only visibility, selected but
unreached mechanisms, clean operational refusals, capability skips, and
crash/timeout outcomes; older `invoked*` fields remain for compatibility.
`crashed_names` and `timeout_names` have the mechanisms that a crashed or timed-out test file
needs, so the crash can be in a call without them. `rejected_cleanly_names` has each mechanism with
at least one return other than `CKR_OK`, a device error or a buffer that is too small included.

Mechanism `available` and `invoked` count **names**, not distinct IDs or
operations. A single `0x1040` can surface as both `CKM_EC_KEY_PAIR_GEN`
and `CKM_ECDSA_KEY_PAIR_GEN`: one recorded attempt may add both names
while `invoked_counts` gains a single counter. Compare standard profile
entries by ID within one registry version. Keep the original labels and
flag unresolved entries on their own: an unknown or ambiguous identifier
may be missing from `advertised_names` even when it was listed. An
invocation is evidence of an attempt, not of success on its own.

A process saves its coverage when it ends. When one crashed, hung or was ended
early, its calls are missing here, and the file has two more keys: `incomplete`
(`true`) and `lost_processes`, a list of `{target, test, processes}` with the test
file, the test that was running (or null) and the number of processes that were
lost there. All lists and counts are then lower bounds: a name in
`not_invoked_names` or `uncalled_names` has no **recorded** call, and can have been
called. `quality.json` then gives such a mechanism the status `unknown` instead of
`not_invoked`, and has a warning. `compare-coverage --output json` has a key
`incomplete` that maps `baseline` or `candidate` to the reason; it does not change
`has_loss` or the exit code. Without a lost process none of these keys exist.

### `processes.jsonl`
One line for each process that called the module, for debugging and for comparison with a
program that watches the module from outside. It covers every process that this program
starts: test processes, probes and the processes that a probe starts, the checks before the
tests, and the checks of a worker's token. Only JSON output has it. No verdict uses it, and it
has no PIN, label, serial number, handle or data. Of a key it has only what the caller asked for
in its template, such as the size. All fields can grow.

Each process keeps its numbers in a file that is part of its memory, so the line is also there
after a crash or a kill.

| Field | Meaning |
|---|---|
| `pid`, `parent_pid` | process numbers; a system can give a number again later in the run. In a virtual environment on Windows, a small launcher stands between the two; it is `parent_pid` only if `end` is null |
| `program` | the Python module that the process runs, for example `pytest` |
| `unit`, `worker`, `run_id` | the test target or part of the run, the worker with `--workers`, and the run; or `null` |
| `test` | for a probe and its processes: the test that started them |
| `modules` | paths of the modules it loaded |
| `first_call`, `last_call` | when the first call began and the last one returned, in UTC |
| `first_call_monotonic_ns`, `last_call_monotonic_ns` | the same by the clock of `time.perf_counter_ns()`, on Linux `CLOCK_MONOTONIC` |
| `end` | `{"exit_code": N}` or `{"signal": N, "name": "SIGSEGV"}`; `null` if the process still ran or nobody waited for it |
| `finished` | whether Python reached its end; `false` after a crash, a kill or an exit inside the module |
| `running` | calls that had not returned: `function`, `mechanism` (or `null`) and `since_monotonic_ns`. After a crash this is the call that crashed |
| `calls` | number of calls |
| `threads` | `count`, and the `calls` of each of the first 64 |
| `sessions` | `opened`, `closed`, `ended_by_finalize`, `most_open` at a time, `open_at_the_end` |
| `logins` | how often each `function`, `user_type` and return value `rv` occurred |
| `slots` | calls for each slot ID, directly or through a session |
| `functions` | for each function: `calls`, `returned`, `total_us`, `longest_us`, `length_queries` (calls without a buffer), `buffer_too_small`, and `histogram_us` |
| `keys` | one entry for each kind of key, see below |
| `output_lengths` | for each `function` and `mechanism`: `lengths`, how often an output had this number of bytes. Only calls that worked and had a buffer count |
| `not_listed` | how many notes about keys and lengths found no room; normally 0 |
| `copied_in` | the last function in which the module copied the process and that returned in the copy as well, or `null`. Such a copy is ended at once, and the end of the run says so |

`histogram_us` counts calls by time: the key `"8"` is for 4 to less than 8 microseconds. The times
are those of the module and of the call from Python. The numbers of sessions, slots and logins
are for calls that the program made; a session handle that the module gives twice counts as
one open session.

An entry of `keys` says which keys the process made and what it did with them:

| Field | Meaning |
|---|---|
| `made_by`, `mechanism` | the function that made these keys, and its mechanism or `null` |
| `class`, `key_type` | `secret`, `public` or `private`, and `CKA_KEY_TYPE`; from the template, or from the mechanism if that makes only one type; or `null` |
| `bytes`, `bits`, `parameter_set`, `curve` | the size as in the template, for example `"bits": 2048`; missing if the template does not say it |
| `made` | how many |
| `used` | for each function: `keys`, how many of them it used, `calls`, how many calls worked, and `most_for_one_key` |

`C_WrapKey` uses two keys, so it counts for both. Keys that the process did not make, such as keys
on the token, are in one entry with `made_by: null`.

A call into the module takes 2 to 3 microseconds longer because of this. If the file of a
process cannot be made, the run goes on without its line, with a warning. After a kill of the
whole run the lines of the last test file are missing. `--resume` adds lines. `merge-shards`
does not read the file: each shard keeps its own.

This lists the calls in which a process ended:

```bash
jq -c 'select(.running != []) | {pid, test, end, running}' processes.jsonl
```

### `quality.json`
A conservative quality audit (summary counts, per-finding details, warnings)
derived purely from `results.json` + `coverage.json` + the report log. Treat its
top-level `summary` and `findings` as stable; nested detail may grow.
Mechanism findings include a primary `status` plus additive
`telemetry_states`/boolean fields when the richer mechanism buckets are present.
`schema_version` stays `"1"`.
`claim_results` (additive) says what the call counters show about each passed test that claims a
successful operation (`pkcs11_claimed_op`). `result`, `result_or_length` and `unknown` are numbers:
a call that gives the result succeeded; one succeeded that can also be a question for the length of
the output; or nothing is known, for example without counters, after lost ones, or if the result can
have come from another function. `without_result` lists the `nodeid` and `operation` of tests for
which every possible place is counted and shows no success. Only these give a line `CLAIM WITHOUT A
RESULT` in `data_quality_warnings`. It is a question about the test, not a verdict about the module,
and `result` does not say that the result was right. Each attempt of a test counts.
`refused_cleanups` (additive) lists each entry of `pkcs11_cleanup` in the report log with its
`nodeid` and `when`. A refusal for an object that the test program knows, an undefined code and an
error of the device also give a `REFUSED CLEAN-UP` line in `data_quality_warnings`, and the last
lines of `test` give their number.

#### `classification_observability` (additive)
A separately-versioned top-level block reporting raw evidence about serialized
`pkcs11_classification` occurrences whose `reason` is the reserved runtime-gate value
`unclassified` (see `report.jsonl` below). This is observability, not a cleanliness
gate: a nonzero `unclassified` count must never be treated as a pass/fail signal by any
consumer, and `summary` deliberately does NOT gain a matching `unclassified` key --
`summary`'s counts are mutually exclusive logical outcomes, while this block's counts are
an overlapping serialized-occurrence measure.

```json
"classification_observability": {
  "contract_version": "1",
  "source_artifact": "report.jsonl",
  "status": "complete" | "partial" | "unavailable",
  "status_reasons": ["…"],
  "expected_sources": 1,
  "readable_sources": 1,
  "missing_sources": 0,
  "malformed_records": 0,
  "malformed_markers": 0,
  "malformed_properties": 0,
  "malformed_entries": 0,
  "count_semantics": "serialized_classification_occurrences",
  "unclassified": {
    "occurrences": 0,
    "lower_bound": false,
    "unique_testcases": 0,
    "exact_duplicate_occurrences": 0,
    "phase_counts": {"setup": 0, "call": 0, "teardown": 0},
    "target_counts": {"<isolation target>": 0},
    "attempt_counts": {"<attempt, as a string>": 0},
    "unattributed_occurrences": 0,
    "per_file_counts": {"<test file>": 0},
    "samples": ["<bounded list of raw occurrence dicts>"]
  } | null
}
```

Status vocabulary (exact): `"complete"` -- every declared raw source was read with no
missing/malformed evidence, so every count is exact. `"partial"` -- readable evidence
survives but a missing source and/or malformed record/marker/property/entry was seen, so
**every** count under `unclassified` is a LOWER BOUND. `"unavailable"` -- no declared raw
source could be inspected at all; `unclassified` is `null`, never a zero-valued block. A
consumer that renders this data must distinguish these three: an exact `0`, a lower-bound
`>=N`, and `--`/unknown are not interchangeable, and a fabricated zero is the one failure
mode to avoid above all others -- it silently claims a run is clean when it is merely
unobserved. `attempt_counts` keys are strings (JSON has no integer keys) even though the
producing code tracks them as ints. `count_semantics` is always
`"serialized_classification_occurrences"`: every matching dict is counted, never
deduplicated (an `exact_duplicate_occurrences` count is reported alongside, not netted
out). A pooled/merged run's block is regenerated by re-reading each shard's own raw
`report.jsonl` directly -- never by summing per-shard `quality.json` files (each shard's
`quality.json` is itself already a derived summary, and its counts may themselves be
lower bounds; re-deriving from the raw declared sources is what lets the merged block
tell an exact merged count from a merged lower bound instead of compounding one) -- so a
shard whose raw file is missing is a `missing_sources` entry, not a silently-absent
contribution. Older `quality.json` artifacts predating this
block simply lack the `classification_observability` key; treat its absence the same as
an unrecognized/future `contract_version` -- both mean "no observability data available
from this artifact," never a zero.

### `report.jsonl`
The raw pytest-reportlog stream (one JSON record per line: TestReport,
CoverageReport, SelectionReport, …). Large; stream it line-by-line. Per-test
CK_RV traces ride in `user_properties` when `--rv-trace` is on. A fresh non-resume run clears the
known path before execution; resumed runs preserve saved per-unit shards and merge them.
`pkcs11_cleanup` in `user_properties` lists the clean-ups of that phase that the module refused:
`{"v": 1, "refused": [{"operation": "C_DestroyObject", "rv": 27, "name": "CKR_ACTION_PROHIBITED",
"known": true, "count": 1}]}`. It is optional, and present only if a clean-up was refused. Since
0.5.2 a wrong refusal (the one that gives a `REFUSED CLEAN-UP` line) also makes a passed test a
deviation, `xfailed` in the files. It never hides a failure. Absent means that none was recorded; after the death of a process that is
unknown, and a probe process does not pass its records on. `rv` and `name` are null if the call
gave no return code. `known` says that the test program made the object and nothing had ended it
since. `asked_for: true` is there if the test itself had asked for an object that cannot be
destroyed. The totals of `C_DestroyObject` are in `pkcs11_call_counters`.
Collection/configuration failures add a failed `CollectReport` with `stderr:` and `stdout:`
diagnostics. An unverified pytest attempt adds a separate `HarnessError` record carrying its raw
return code and `completion_verified: false`; it is not encoded as a `CollectReport`. The
state-adjacent collection-attempt sidecar is an internal durable source used to replay this
evidence while resuming; consumers should use `report.jsonl` as the documented raw artifact and
must not reinterpret either harness record as provider findings.
Collision rule: `--output-file` must not name the `report.jsonl` path itself (same file). Under
such a collision the summary owns the file (still valid JSON) and the counter evidence is
not retained to it: early-failure summaries fold counters from the accumulated preflight
evidence file (which also holds earlier rounds' scopes) instead of the JSONL; completed
isolated runs keep the counters the runner extracted before the skipped splice (the
non-isolated path splices into a temp log before extracting, so it never collides).
Daemon-recovery evidence uses `RecoveryAttempt` and `RecoveryEvent` records. Consumers that do not
understand custom record types may ignore them, but must not reinterpret them as `TestReport`.
Case status, classified findings, and grouped display are different
populations: a logical summary can count an XFAIL that carries no
classification (for example a plain pytest xfail marker), and a
classification can exist for a case whose logical status was decided
by another phase. Keep the logical summary, raw per-phase
observations, and grouped findings side by side; do not combine or
substitute their totals, infer a call from setup, or drop an XFAIL
because the same case also failed.
Call-phase `TestReport` records may carry serialized `pkcs11_classification` entries. Their
`reason`/`outcome`/`severity` fields are the source evidence used by the per-provider report;
reserved runtime-gate `unclassified` entries are fail-closed provider evidence, rendered and
included in provider fail/severity totals, while also contributing to a separately labeled
migration-backlog count. An entry of 0.5.1 or later also has `call`: the `function`, its `answer` and the `mechanism` of
the module call that the finding is about, or `null` if that is not certain. Without one certain
mechanism, `mechanisms` names the last ones that the test had used.
Only `harness_error` entries are excluded from provider totals. Consumers
that do not understand `HarnessError` may ignore it safely, but must not reinterpret it as a
provider or collection result.

### Publication commit boundary
A failed publication write rolls back instead of leaving a mixed shard:
when a covered summary, stream, coverage, or provisioning write fails,
the shard rolls back to its exact pre-run bytes and the run exits
non-zero through the usual routing (see CLI exit codes above), provided
the write-back itself succeeds -- a failed write-back warns and still
exits non-zero, but bytes may then differ (see below). Publish order
differs by mode:
- Non-isolated (`--isolation none`): coverage/provisioning publish
  first, then the summary; the raw stream replaces the prior
  `report.jsonl` only after the summary is durable. A summary write or
  stream replace that fails with an I/O error restores the
  summary/coverage/provisioning snapshot and keeps the prior stream;
  the pre-summary sibling writes sit outside the boundary.
- Isolated (`file`/`test`/`auto`, fresh and resume runs, plus the
  collection-failure reports): the stream publishes first, then
  coverage/provisioning, then the summary; a fault at any of those
  steps restores the whole set. The collection-failure arm publishes
  no coverage/provisioning, so it restores stream + summary.
- Early-failure reports (both modes): a failed summary write restores
  the pre-retention stream and the summary. A retention write that
  fails with an I/O error only warns while the run continues; it never
  triggers this rollback.
Runner-side rollback engages only for JSON output: with
`--output junit`, a runner summary fault keeps today's raw behavior
(no rollback). The collection-failure arm rolls back in every output
mode; the early-failure arm rolls back JSON runs (it publishes
nothing otherwise).
`quality.json` and JUnit render after the summary commits, so their
failures never un-commit it. On isolated JSON runs where the runner
returns with a JSONL path, the CLI then splices preflight counter
evidence into `report.jsonl` and refreshes the summary's
`call_counters`; a write or update failure there warns, keeps the
run's exit code, and may leave a partial append or a partially
rewritten summary (outside the boundary). Evidence that cannot be
read is skipped silently with the exit code unchanged. The
collection-failure arm never reaches that step, and isolated JUnit
runs carry no JSONL path, so neither splices anything.
Execution state (`state.json`, per-unit
report caches) is outside the boundary: a failed publication still
persists completed units, and the next resume republishes from that
state without re-executing them. When `report.jsonl` is also the
`--output-file` target, the summary wins the file (see the collision
rule above); a rollback never inverts that order. Fresh isolated runs
start from post-reset absence -- no predecessors exist to restore.
A rollback whose own restoration fails stays loud (warning plus the
original non-zero exit) but the shard may then differ from its
pre-run bytes. Interrupts (`KeyboardInterrupt`/`SystemExit`) skip
rollback by design: the boundary covers failed writes, not an
interrupted process.

### JUnit output

With `--output junit`, an unverified isolated unit is emitted as a testcase `<error>` with
`type="incomplete"` and message `report log completion could not be verified`; it increments
the suite's `errors` count rather than `failures` or `skipped`. This is distinct from the
`crashed` and `timeout` error types. A refused static-skip count renders the same harness
`<error>` (the count was never verified), with the refusal diagnostic as its text and the
unit's completion still verified; a proved-zero skip renders a childless passing testcase. Harness evidence is additive: when provider
failed/crashed/timeout evidence coexists with an incomplete or persisted harness error, the
provider testcase remains and a separate `type="incomplete"` testcase is emitted; a provider
finding wins the public exit (`1`) over a same-unit harness-only exit (`2`). Collection evidence
is likewise additive, with a separate `type="collection"` testcase; collection and harness
evidence without provider evidence still produce two independently typed testcases. Suite counts
match the emitted testcases. Each confirmed daemon-recovery event is also emitted as its own
crashed error testcase.

Differential validation accepts complete isolated logs containing multiple balanced
`SessionStart`/`SessionFinish` pairs and global custom records. A failed `CollectReport`, an
unbalanced session, or a `TestReport` outside an active session is rejected as incomplete.

Evidence-only (dropped-execution) units hold no test outcomes, so they contribute
no `<testcase>` elements: a run whose only incompleteness is restored execution
evidence renders a green suite (`failures="0"`, `errors="0"`) while exiting `1`.
Gate on the exit status and `results.json`, not on XML alone, when that evidence
matters. The console carries no execution detail either. For every incomplete run,
with any `--output`, it has at least one line that starts with `INCOMPLETE` and gives
the reason (the text is for people and can change; `results.json` has the detail).

### Sharded runs
`pkcs11-check shard-units` assigns whole files. With selectors, it projects
the listing onto file owners and balances by selected ID count. Repeat
those selectors on each worker: file paths alone do not constrain IDs.
Run every nonempty batch (`PKCS11_CHECK_TARGETS`), then supply every batch
to `pkcs11-check merge-shards`.
Legacy merge only knows about the supplied paths. Pass `--expect N` to
mark fewer than N directories incomplete; this checks a count, not shard
membership. Use a plan below for roster validation. All selection
validation (per-shard proof, plan-ID agreement, duplicate batch IDs, overlapping
node IDs) runs before any output file is written or concatenated, so a rejected
merge leaves a previous merged artifact set untouched. Merge warnings (lost or
salvaged shards, and unproven sidecar-recovered batch membership) are printed
to stderr and retained in `shards.warnings` of the merged `results.json`.

Planned sharding is the strict form for CI fleets:
`pkcs11-check plan-shards` writes a plan bundle; per-shard workers run
`pkcs11-check test --shard-plan …` and upload attempt directories
unconditionally; `pkcs11-check merge-shards --plan plan.json …`
validates receipts against the plan roster, recomputes ledgers, and
publishes by staged swap (refusals publish nothing and preserve any
previous bundle). Exit precedence,
salvage/diagnostic arms, and counters guarantees are specified in
[ci-sharding.md](ci-sharding.md); copy-paste pipelines live in
`examples/ci/`.

#### Invocation clocks and input ownership

A direct `results.json` may carry `run`: UTC `started_at` and `finished_at`,
monotonic `wall_seconds`, latest `mode` (`fresh` or `resume`), and when
available `isolation` and `selection`. `selection.memory_watch` is there only if not all of the
memory of a call was watched: `writes` (this system cannot see reads, or `watch_reads` is off) or
`off` (`watch_memory` is off).
With prior recorded segments,
`started_at` is the first start, `finished_at` the latest finish and
`wall_seconds` sums the rounded durations in `segments`, **not** gaps
between invocations. These are invocation facts, not unit timings, queue
delay, or evidence that a test ran or passed.

Directory merges do not invent a fleet clock. They retain direct
object-valued `run` blocks verbatim in `shards.runs`. In these merges:

- `shards.run_sources[i]` identifies the input for `shards.runs[i]`.
- `shards.provenance_sources` lists inputs with object-valued
  `provenance`, in merge order. This records presence, not a vote on
  every field. In a mixed result, the first such input supplied
  `known_provenance`; it is **not** a consensus identity.
- Both use `{"dir_index": 0}` (zero-based position in `shards.dirs`,
  not a unique basename). Legacy merges retain supplied directory
  positions, including gaps. Planned merges use **included** directories
  in shard-ID order and add `"shard_id": N` to join to the matching
  `shards.plan.shards[]` disposition and its `receipt_sha256`. Do not
  index that array by ID: missing workers need not have a row.
- Absent and non-object blocks contribute no source; an empty source
  list is omitted. Older bundles can have runs without source lists.
  Never infer ownership by matching values or zipping sparse lists
  against directory names. Nested merges describe direct inputs only:
  merge the original directories together to retain individual clocks.

### Coverage comparison
`pkcs11-check compare-coverage BASELINE CANDIDATE` compares mechanism coverage
state buckets from artifact directories or coverage/results JSON files. Add
`--fail-on-loss` for CI-style gates that should exit 1 when the candidate loses
a baseline state for the same provider. A state that is there but is no list of
names is an input error (exit 2); a state that an older file does not have is left out.

### Results comparison

To gate **individual positive vector IDs** across compatible planned runs
with different layouts, use the optional [vector reference](ci-sharding.md#preserve-positive-vector-ids-across-layouts)
at strict merge. The target comparison below has a different denominator.

`pkcs11-check compare-results BASELINE CURRENT` compares two `results.json`
files (per-target status crossings, summary-count deltas, and tests that no longer
pass). Add `--output json` for the machine-readable verdict consumed by CI integrations.
The default `text` is for people and can change. For an incomplete run the text
has an `INCOMPLETE` line that counts the tests without a final result, and
the result is followed by `(incomplete run)`. The exit code does not change.
`--verbose` affects text only; the JSON shape is fixed.

Both files are checked for `contract_version` before anything is compared. A file
without the key (written before the stamp) and a file with `"1"` can be compared, in
any combination. Any other value or type (`"2"`, `1`, `""`, `null`) is an input error,
also when both files have the same one: exit 2, with `--no-fail` too, no verdict, and a
message that names what each file has (with `--output json` in the
`{"status": "error", "errors": [...]}` envelope). Earlier versions ignored the key.
`differential` has the same rule for the `results.json` beside each report log, also with
`--allow-unverified-provenance`, `merge-shards` for each shard, and
`pkcs11-check-report` for each `--results-json`.

JSON report (stdout; exit 0 when clean, 1 on regressions unless `--no-fail`):
- `verdict`: `regressions` iff the full comparator policy fires (code
  new-failures -- including skip->fail and newly-appearing failures -- lost
  previously-passing coverage, failure-count increase, crash/timeout-count
  increase, more crashes and timeouts of tests and probes together, unknown statuses, new failing
  tests, failing tests that crash now, tests no longer passing), else
  `no-regressions`. `no-regressions` does not mean that every test of the baseline still
  has a result: see `missing_tests` and `lost`. A test that crashed itself and now crashes in
  its probe is no regression; `counts.child_crash` has the number for the probes alone.
- `new_failing_tests`: present only when not empty. Tests that fail or crash now
  and did not in the baseline, in a file that both runs have, also when the file's
  status and counts did not change. A file whose baseline has a failure without a
  test name is left out.
- `newly_crashing_tests`: present only when not empty. Tests that failed in the baseline without
  a crash and crash or hang now, themselves or in a probe, in a file that both runs have, also
  when the number of crashes did not change. A file whose baseline has a crash without a test
  name is left out; its crashes are compared by number.
- `no_longer_passing`: present only when not empty. `[{target, number, baseline, current}]`:
  tests that passed in the baseline and are `xfailed` or `skipped` now, in a file that both
  runs have. `target` is a test only if its earlier result is known; `number` is then 1.
  Otherwise `target` is a file (`all files` when only the totals could be compared), `number`
  says how many tests at least, and `current` is `xfailed or skipped`. From the numbers alone,
  a passed test that was replaced by a new skipped one looks the same. A test that fails now
  is in `new_failing_tests`.
- `no_longer_failing`: present only when not empty. `[{target, number, baseline, current}]`:
  tests that failed, crashed or were `xfailed` in the baseline and have a better result or are
  `skipped` now. A test that passes now is in it only if the report log of the current run is
  usable. It does not change the verdict.
- `newly_xfailed`: present only when not empty. `[{target, number, baseline}]`: tests that are
  `xfailed` now and were `skipped` or absent in the baseline, also those of a file that only the
  current run has; `baseline` is `skipped` or null. A moved file whose cases could not be
  compared is left out.
  It does not change the verdict.
- `missing_tests`: present only when not empty. `[{target, number, baseline}]`: tests without
  a result now, in a file that both runs have: renamed, removed or not run. They do not fire
  the verdict. `baseline` is the earlier outcome, or null when `target` is a file. The key
  `perhaps_counted_twice` is there only when the report log of the baseline is not usable and
  its crashes may explain so many of the `number`: a crash in a teardown is counted in addition
  to the result of its test. Lost cases of a moved file are in `moved_files` instead.
- `earlier_result_unknown`: present only when not empty. `[{target, current}]`: tests that are
  `xfailed` or `skipped` now and whose earlier result the baseline does not tell. They do not
  fire the verdict by themselves.
- `passed_names_unknown`: `{baseline, current}` with the reason for each side whose passed
  tests have no names, and absent otherwise. `results.json` only counts them; the names come
  from the `report.jsonl` next to it, if it agrees with the results.
- `new_failures`: targets that passed in the baseline and fail now (`failed` |
  `crashed` | `timeout`). EXCLUDES skip->fail and newly-appearing failures --
  both still fire the verdict. Consumers MUST branch on `verdict` (+ exit
  code), NEVER on list emptiness: a `regressions` verdict CAN coexist with an
  empty `new_failures` (skip->fail, unknown-only, and count-only regressions).
- `fixed`: targets that failed in the baseline and pass now.
- `lost`: EVERY baseline-present/current-absent target, whatever its status was
  (a vanished unknown ALSO appears in `unknown_statuses` -- presence fact vs
  status fact).
- `added`: EVERY baseline-absent/current-present target, whatever its status.
- `counts`: `{metric: {baseline, current, delta}}` for `total | passed | failed
  | crash | skipped | xfailed | xpassed | child_crash` (failures fold `failed+error+crashed+timeout`; `crash` is
  `crashed+timeout`; `child_crash` is the number of failed tests with a child process that
  crashed or hung, a part of `failed`, counted by the same rule for both files; a missing `total` falls back to the target count).
- `incomplete`: whether EITHER side was incomplete (timeout, crash limit,
  unverified completion, summary flags), re-derived per side via the same
  helper the writers use; `incomplete_by_side` carries the per-side booleans.
  This flag does not change `verdict`, and the comparison exit code only with
  `--require-complete`.
  A release sign-off should require `incomplete: false`, a clean verdict and
  accepted original execution and merge outcomes.
- `tool_version`: `{baseline, current}` from `provenance.framework.version` per
  side, null when unrecorded (legacy payloads, runs that were resumed with another
  version of pkcs11-check, and mixed-provenance merges
  which carry no single version by design).
- `unknown_statuses`: `[{target, status}]`; fail-closed: any unknown forces a
  `regressions` verdict, is listed (never silent), and never crashes.
  EXCEPTION: the current-only literal `"absent"` status is a pre-existing
  comparator quirk (equality short-circuit) and is NOT listed here; it surfaces
  ONLY in `added` + `transitions` (no dedicated marker field).
- `transitions`: `{target: {baseline, current}}` for every target whose
  presence or status differs, with null marking the absent side -- presence is
  structurally distinct from the status STRING `"absent"`.

- `moved_files` and `raw`: present only when a whole test file moved between the
  two versions and the package records that move. `moved_files` is
  `[{old, new, cases, lost, added, changed, problems}]`. `cases` is `same`,
  `different` or `unknown`. The lists `lost`, `added` and `changed` name
  `case (phase)`: only in the baseline, only in the current run, or in both with
  another attempt, outcome or number of occurrences. A `lost` case fires the
  verdict; `added` and `changed` do not. When `cases` is `same` or `different`,
  the fields above use the new name of the file.
  `unknown` means that the test cases could not be compared. It fires the
  verdict, the three lists are null, and the fields above keep the old name in
  `lost` and the new name in `added`. `problems` then says what to fix: the
  `report.jsonl` next to a `results.json` is missing, damaged, or names another
  number of cases than the results count, or the results have no counts. A file
  that was skipped before it started has no names, only a number of tests: it is
  the `same` when that number is equal on both sides, and `unknown` otherwise.
  `raw` is `{verdict, transitions}` without any mapping.
- `evidence`: present only with `--require-complete`: `{complete, gaps, compared_by_number}`.
  It does not change `verdict` or any other key. `gaps` is
  `[{side, reason, detail, targets}]`; `side` is `baseline` or `current`, `detail` is text for
  people, `targets` can be empty. `reason` is `incomplete_run`, `no_tests` (the baseline has no
  test), `missing_files` or `missing_tests` (in the baseline, without a result now),
  `tests_without_file` (the summary counts more tests than the entries of `units`) or
  `names_unknown` (tests in a file of both runs have no known name, so a replaced one would not
  be noticed), `other_run` (the run IDs show that `report.jsonl` is not of the run of
  `results.json`) or `run_not_proven` (names come from a `report.jsonl`, but one of the two files
  has no run ID, as in earlier releases). `complete` is true when `gaps` is empty. `compared_by_number` names the files
  that one run skipped before they started; they have only a number of tests, and fewer than
  before are `missing_tests`.

Exit codes: 1 on regressions (unless `--no-fail`), 0 when clean; 2 on usage
errors (missing or unreadable input file, malformed JSON, a file that is no
`results.json`, invalid `--output` value, `--require-complete` with `--no-fail`). Only with
`--require-complete`, 4 means that there is no regression but `evidence.complete` is false.
The order is 2, 1, 4, 0: a regression keeps exit 1 also when evidence is missing. Code 3 is not
used here, because it means a module that cannot be loaded or read in other commands. Up
to 0.3 a JSON file of another shape ended with 1 or 0. Report and errors go to stdout in
both modes. In JSON mode every error is the adopted error envelope `{"status": "error",
"errors": [...]}` on stdout with the exit preserved; an invalid `--output` value always
reports human text (the mode is unknown, so json cannot be honored). Lifecycle-ID
tolerance is out of scope here (owned by the 0.3.11 lifecycle item); unknown statuses of
any shape follow the never-crash-never-silent rule above.

Compatibility: additive-only per the Stability commitment below -- new keys may
be added but existing keys keep their meaning.

### Which run a file is from
`results.json`, `quality.json` and the `ProvenanceReport` record of `report.jsonl` have
`run_ids`: the IDs of the calls of `pkcs11-check test` that ran the tests. An ordinary run has
one. A `--resume` adds its own with its first result, and none if it only wrote the
reports again. A merge has those of all shards. Files with different lists are from different
runs and must not be read together, even if the framework and the module were the same.

The key is absent if no ID is known, for example in files of an earlier release. A state file
of an earlier release does not name its run, so after a `--resume` from it the list has only
the later runs. A log without the record, from a run that ended before its first test or
from an earlier release, still has the `run_id` of its `CallCountersReport` records.

If a shard has no `report.jsonl`, or one without an ID, the merged results name its runs also in
`run_ids_not_in_report`. The merged log then has all the other IDs of `run_ids`.

`merge-shards` refuses a shard whose `results.json` and `report.jsonl` name different runs
(exit 2, nothing is written), and `differential` refuses such a pair too, also with
`--allow-unverified-provenance`. If one of the two files does not name its run, both commands
go on and say so. The merged files then have `"run_pairs_unproven": true`: although they
belong together, nothing proves it for the files of at least one shard. The key is absent
otherwise, and a merge of merged files keeps it. No output may be a link to an input, or another
name of it: `merge-shards`, `evidence-export` and the artifact audit then exit 2 and write nothing.

### Provenance
For ordinary (non-planned) runs the CLI records what was tested
(provider module file identity, crypto
backend, downloaded vector data) and by which test client (framework version,
platform, preflight environment). The record has two parts: a top-level
`contract_version` string on `results.json`, and a `provenance` block with the
facts below. Each piece has one producer: the assembler builds the
`provenance` block from collected inputs; the CLI collects the module metadata
payload (bounded crash-isolated child) and the preflight environment and
passes both in; `fetch-data` writes the `versions.json` receipts the assembler
reads; the operator asserts the build-file blocks; the report writers emit
`contract_version` top-level (omitting `provenance` when empty); merge agrees
and stamps or omits the version and applies the merge rules below.

A planned worker stamps an invocation clock on its ordinary completion
path but does not run this separate provenance collector. Use the plan
and its per-attempt receipts for planned identity. The merge reports
the same expected pool as `inspect-plan` in `shards.plan.expected_pool`
and keeps each receipt's observed module and recollection fields on
its [disposition](ci-sharding.md#merge-exit-codes-precedence). An absent
`provenance` block is not evidence of a matching platform or build.

`contract_version` is a major-only string, currently `"1"`; payloads that
predate the stamp carry no key and read as legacy. It lives top-level because
it governs the whole run while `provenance` vanishes when empty. Producers
never emit the string `"legacy"` -- it is a merge-internal normalization
spelling only (see the version-stamp gate below).

- `platform` describes the client: `system`, `machine` (known aliases folded
  to one spelling, anything else lowercased pass-through), `os` (distribution
  ID + version ID), `python` (implementation + version), `libc` (positive
  detection only -- glibc via confstr, musl via ldd, else omitted), and the
  ABI scalars `byteorder` / `pointer_bits` / `ck_ulong_bits`.
- `module.file` is `{basename, size_bytes, sha256}`. The module directory is
  never recorded (paths leak customer names); the digest is recorded only
  after a complete verified read (regular file, byte budget, stat-before/after
  identity), otherwise the file block is omitted (the `module` block itself
  can persist via the reported keys below).
- `module` also carries four module-reported executor facts --
  `manufacturer_id`, `library_description`, `library_version`,
  `cryptoki_version` -- collected by a bounded crash-isolated metadata child.
  They are recorded as observed opaque strings (versions compare by equality,
  never ordered), are non-contractual, and may be stripped by a publisher. A
  refused/unreadable field omits its key; CK strings arrive sanitized
  (blank/NUL padding stripped, strict UTF-8, blank/invalid/controls omitted,
  leading spaces + case kept) and `CK_VERSION` renders `"major.minor"` decimal
  with no patch inference.
- `module.slot` and `module.token` say what the selected slot and token told:
  `manufacturer`, `flags`, `hardware_version`, `firmware_version`, and for the
  token also `model`, `min_pin_length`, `max_pin_length`, `max_session_count`,
  `max_rw_session_count` (`0`: no limit), `total_public_memory` and
  `total_private_memory`. `null` means that the module says that it does not
  know the number. A value that two calls did not agree about is left out.
- `module.mechanism_info` has `min_key_size`, `max_key_size` and `flags` for each
  mechanism that the slot offers. A refused `C_GetMechanismInfo` is an empty entry.
- `module.crypto_libraries` names the crypto libraries that came with the module:
  `name`, `file` (without its folder) and `version` if the file tells it. This is
  what was loaded, while `crypto_backend` is what the build file says. It works on
  Linux; on other systems only a library inside of the module file is found.
- These four never stop a merge, because each shard can have its own token. The
  merged block has the first ones.
- `test_data[]` keeps the manifest pin fields and adds `fetched` receipts
  (`repo` / `commit` / `archive_sha256` / `fetched_at`, plus the recorded
  extraction `include_sha256` when the receipt stamps it) from the active
  `versions.json`; the receipt object is published only when all four pin
  fields are non-blank strings. `present` tells whether the extracted
  directory exists (a directory check, so a squatting file reads absent).
  The extraction selection rides in two slots: the expected
  `test_data[].include_sha256`, always emitted (`""` means no selection was
  declared, and that empty string is a known value, never unknown), and the
  recorded `test_data[].fetched.include_sha256`, present only when the
  receipt stamps it. The Markdown report names `fetched.commit`, the data the
  run used, and says `commit not recorded` when there is no receipt; it never
  prints the pinned `commit` in its place. An incomplete receipt leaves only
  `fetched_commit`. A resumed isolated run describes the data its results came
  from, not the data there at resume time: the run state records the commits of
  each invocation that has a result (`data_used`). Where they differ from the
  receipt on disk, `fetched` is left out and `fetched_commit` names the one
  commit, or `used_commits` lists them all (`null`: not recorded, as for results
  of a state file from an earlier release). An empty `used_commits` means the
  run did not use the set, which was fetched afterwards. `test --resume` warns
  when a run used two commits. `differential` refuses results with
  `used_commits`, also when the data never changed, as for any resume from an
  earlier release's state file: run that provider again without `--resume`.
  `--allow-unverified-provenance` also gets past the refusal, but it skips every
  provenance check, so it can hide a real difference in test data. `test` warns once when a fetched
  commit differs from the pinned one. `framework` is `{version, dirty, source}` with `source`
  one of `env` (explicit `$PKCS11_CHECK_FRAMEWORK_VERSION` pin, which is not checked),
  `git-describe`, or `package`. It names the version that ran the tests: the run
  state records that of each invocation that has a result (`versions_used`). If a
  `--resume` with another version only wrote the reports again, `written_by` names
  that one in the same form. If several versions ran tests, or the version of
  some results is not recorded (`null`, as after a resume from a state file of an
  earlier release), `framework` has no `version` and only `used_versions`, a list
  of all of them. `test --resume` warns when there are two, `compare-results`
  gives `null` as the `tool_version`, and `differential` refuses the results. The
  `ProvenanceReport` record of `report.jsonl` says the same. A merge ignores
  `written_by`, and keeps it only if it is the same in all shards; `environment` carries preflight facts only
  (`interface` from capability discovery, `slots` and `mechanisms` as
  counts) -- the assembler only places or omits the block.
- The build file (`$PKCS11_CHECK_BUILD_PROVENANCE` first, else
  `/etc/pkcs11-check/build-provenance.json`) carries operator-asserted
  `provider` / `crypto_backend` / `extra` blocks, landed at
  `provenance.provider` / `provenance.crypto_backend` / `provenance.extra`
  (`extra` only when a non-empty object). Values are type-checked only,
  never truth-checked; URLs must be credential-free (userinfo is rejected
  loudly and never recorded).
- The slot and token facts are module-reported, non-contractual, and
  strippable. The framework itself never collects instance identity (serials, labels, slot descriptions,
  hostnames), endpoints, or config contents; a consented operator label
  can ride in `provenance.extra`, and operator-supplied `extra` values
  pass through subject only to type and credential-free-URL validation
  (an endpoint URL or config blob the operator writes there IS
  recorded -- the omission guarantee covers framework-collected facts,
  not operator assertions).

Missing-value rules start from the source: an absent source yields an
absent key -- never null, never a guess. A present-but-incomplete source is
different: a recognized data package whose manifest entry lacks `repo` /
`commit` / `archive_sha256` still emits those keys as JSON `null`. So three
wire shapes stay distinct: an omitted block (no source at all), a `null` pin
field (recognized package, missing pin), and an absent optional receipt field
(such as a receipt that never stamped `include_sha256`). Merged claims follow
three separate rules: base identity requires all known blocks to agree
(disagreement rejects the merge outright instead of merging); `fetched_at`
requires every voting shard to carry the same value (otherwise dropped);
optional leaves and selection identities follow the unknown rule (absent
merges, a sole-supplied value is claimed, two differing values refuse).
Whole-block unknown reads as the some-missing marker below.

Fetch freshness and provenance agreement are separate checks. A
repository-only disagreement is visible in provenance **and** makes a
recorded source stale, even when its commit and digests agree. Run
`fetch-data --status --output json` and inspect `sources.NAME.mismatches`
for [the quick metadata decision](commands.md). A repeated source name
or field does not provide a unique receipt. Extraction selection has
its own merge rule: an empty digest is a known "no selection" value,
not an unknown. Fetching compares it directly with the pin; an empty
recorded digest against a nonempty pinned digest is stale.

Merge rules (merge-time behavior, distinct from assembly-time rules above):

- Version-stamp gate: an absent key on a real shard counts as a legacy vote.
  Any value other than `"1"` rejects the merge, also when all shards have the
  same one (exit 2, nothing is written). Shards with `"1"` and shards without
  the key do not merge with each other.
  The two synthetic shapes abstain before the stamp is read (the
  evidence-less missing-shard payload and JSONL salvage reconstructions --
  an exhaustive list); the final merge omits the stamp when no non-legacy
  version is agreed.
- Agreement is all-or-nothing on known blocks: when every shard carrying
  provenance agrees (compared by the comparison key -- the normalized
  identity with `fetched_at`, selection digests, and optional leaves
  stripped), merge emits the merged block below. When known blocks disagree
  -- base identity (including `present`), optional leaves, or selection
  values (version-vote disagreement rejects at the prior stamp gate) --
  merge raises and the merge is rejected; disagreement never silently picks
  a winner. The message names the fields that differ and, for `framework`, the
  versions of each shard. A shard that was started with one version and resumed
  with another has the results of both, so it merges only with shards that have
  the same `used_versions`, and not with a shard that ran with the later version
  alone. Run it again without `--resume`, with the version of the other shards.
- The `status: mixed` marker covers only the some-missing case: the shards
  carrying provenance agree, but at least one merged payload carries no
  provenance at all (neither synthetic shape carries one). The
  merged block is then `{status: mixed, reason, shards_with_provenance,
  shards_without_provenance, known_provenance}`, with `known_provenance` the
  first known block verbatim in shard payload order, including any timestamp
  unanimity would have dropped. Readers must treat `status: mixed` as
  unattributed diagnosis, never as identity. When no shard carries
  provenance, the merged block is omitted.
- `fetched_at` merges only on unanimity: merge compares fetch identity
  ignoring `fetched_at` (stripped from the comparison key), and a merged
  receipt carries it only when every voting shard carries the same value,
  otherwise it is dropped. Clocks, durations, fetch times, and other volatile
  run facts are informational only and never merge-gated; `fetched_at` is the
  one volatile fact that lives inside provenance.
- A first-known-block copy plus enrichment produces the merged block:
  enrichment fills absent keys only, so an explicit `null` in the first known
  block (first in shard payload order) is preserved in the output. Whether
  that null voted during agreement depends on the slot: on the two
  `include_sha256` slots a null casts no vote (see below), while on the
  optional module/libc leaves every present value including `null` votes, so
  a first-`null` leaf against a valued leaf raises instead of merging.
- Optional keys compare under an enclosing-object rule: leaves are stripped
  but parents retained, so an absent `module` block disagrees with a module
  block holding only an optional observation (which compares as
  `"module": {}`). Two different present values raise and the merge is
  rejected.
- The `include_sha256` selection identity is checked in two steps. First the
  base comparison retains the presence of the whole `fetched` object: a shard
  lacking it does not merge with one carrying it, regardless of digest value.
  Then, only after base equality, the selection check collects one vote per
  shard in separate expected and recorded sets: each shard contributes its
  value only when it is a string, so a present `null` or non-string supplies
  no known identity, while two differing known strings raise and the merge is
  rejected. That null-casts-no-vote rule covers the two `include_sha256`
  slots only; the optional module/libc leaf gate counts every present value
  including `null`.
- `present` and `fetched` are produced independently: a missing directory can
  coexist with a retained receipt, and a present directory can lack a receipt
  whose four fields all qualify. In particular a legacy artifact (squatting
  file reading `present: true` under the old existence predicate) refuses to
  merge with a current producer reading `present: false` under the directory
  predicate -- the predicate changed, and merge treats that as a real
  identity difference (the merge raises). A source can also be current
  (directory + commit + matching digests) while its published `fetched`
  object is absent, because emission requires all four receipt fields to be
  non-blank strings.

## Reusable Python building blocks

- **`pkcs11_check.raw`** - a pure-ctypes PKCS#11 binding (no C build) with
  v2.40/v3.0/v3.1/v3.2 interface negotiation and PQC mechanisms. Usable
  standalone to call any module.
- **`pkcs11_check.core.quality_audit`** - pure artifact analysis helpers,
  including `build_quality_audit()` and
  `compare_mechanism_coverage_states()` for provider-local baseline/candidate
  mechanism-state loss checks.
- **The pytest plugin** (`pkcs11_check.plugin`, entry point `pkcs11-check`) -
  registers the markers, fixtures (`p11_module`, `p11_module_session`,
  `p11_raw_session`, `p11_config`), and `--p11-module/--p11-pin/--p11-slot/...`
  options, so the product test cases can run inside an external pytest session.
  Note: `--p11-module/--p11-pin/--p11-slot` are the pytest-plugin option names
  (used when invoking `pytest` directly); the `pkcs11-check test` CLI uses the
  shorter `--module/--pin/--slot` names.
- **`pkcs11_check.core.preflight`** - crash-safe capability probing
  (`run_preflight_subprocess` → `CapabilityManifest`).

## Stability commitment

Within the `0.1.x` series these are additive-only: new exit codes are not
introduced for existing conditions, new JSON keys may be added but existing keys
keep their meaning, and the marker/fixture/option names above are kept. The
default profile of a bare `pkcs11-check test` and any change to it is called out
in the CHANGELOG.
