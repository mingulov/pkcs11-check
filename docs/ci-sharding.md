# Planned sharding in CI

`pkcs11-check` can split one test run across independent CI jobs and
merge the results strictly: every shard directory carries an
execution-bound receipt, and the merge validates receipts against the
plan before publishing anything. This page is the operator contract;
[The examples](../examples/ci/README.md) include GitHub Actions and
GitLab CI pipelines, and a local launcher with an explicit version pin for explicitly
prepared independent SoftHSM2 test instances.

## Shape

1. **Plan once** (any job): fetch the corpus first
   (`pkcs11-check fetch-data all` -- planning refuses without a corpus
   receipt), then `pkcs11-check plan-shards --module … --shards N
   --out PLAN_DIR --runtime-equivalence-sha256 …` (the runtime-equivalence flag is
   required) writes a plan directory (`plan.json` plus receipt).
   Publish both the plan and the exact prepared corpus. Workers
   restore this snapshot; do not fetch the inputs independently.
2. **Execute shards** (one disposable worker per shard):
   `pkcs11-check test --module … --shard-plan PLAN_DIR --shard-index N
   --shard-attempt-id ID --shard-resource-id RESOURCE
   --runtime-equivalence-sha256 HEX --isolation file --output json
   --output-file ATTEMPT_DIR/results.json`.
   With a custom JSON basename, the worker keeps that file and also
   publishes the same bytes as `results.json` before the terminal receipt.
   Merge reads only the receipt-bound `results.json`. Use the default
   name to avoid the extra copy.
   Each worker writes a self-contained attempt directory (receipt,
   results, report, outcomes, diagnostics, counters). If your token
   syncs every write, keep each worker's disposable token files in its
   own in-memory directory ([ram-disk-token-files.md](ram-disk-token-files.md#parallel-workers));
   the attempt directory stays on normal storage. **Upload the
   attempt directory unconditionally** (`if: always()` /
   `when: always`) -- partial evidence is the point; a worker that
   dies mid-shard still leaves a started receipt. A worker killed
   before its started receipt leaves only guard lock files: the
   upload keeps that directory for troubleshooting, but merge
   consumes receipt-bearing directories only, so the shard counts
   as missing (salvage).
   One shard can itself use several tokens of its machine: add
   `--worker-config FILE --workers N`
   ([commands.md](commands.md#using-several-tokens-at-once)). Select them
   with `slot`; `uri` is refused in planned shards. The plan does not
   change, and merge treats such a shard like any other. The merged result
   does not say which token ran a file; the `workers` field in the shard's
   own `results.json` does.
3. **Merge** (one job, runs even when workers failed):
   `pkcs11-check merge-shards --plan PLAN_DIR SHARD_DIR…
   --output MERGED_DIR` (`--plan` takes the bundle directory or the
   `plan.json` inside it; a lone copied `plan.json` without its
   bundle refuses). Publication is staged and failure-preserving: a
   refused merge leaves any previous merged bundle byte-identical
   (the final swap has a brief absent instant).

   If a shard directory is missing, the merge still publishes what it
   has and exits 1. A real run with two planned shards and only shard 0
   supplied printed:

   ```text
   Merged planned 1 shard(s) (missing=[1]) -> merged  total=2 passed=2 failed=0
   crashed=0 timeout=0 xfailed=0 xpassed=0 skipped=0 error=0 crash_limited=0
   incomplete=True
   ```

   `summary.incomplete` is `true` in `merged/results.json`, and
   `shards.plan.missing_shard_ids` and `missing_nodeids` name the work
   that is absent.

Attempt IDs and resource IDs are operator-chosen per execution: an
attempt ID names one execution of one shard; a resource ID names the
runner/token resource that executed it (unique across supplied
shards). The planner hashes the module file it was given
(`module_sha256` in the receipt). Runtime equivalence is separate:
`--runtime-equivalence-sha256` is a caller-supplied digest of the
runtime evidence (module plus dependency, token, and daemon
configuration); every worker must present the plan's digest, and
the tool verifies digest equality only -- asserting that the
evidence actually covers equivalence is the caller's job. Decimal
`slot` selectors are not equivalence evidence.

A planned run has fixed limits: a worker refuses a `--timeout` other than 180, a `--time-factor` and a
`--max-crashes-per-file` other than 10, because all shards must judge alike. The first look at the module,
which the planner and each worker take, has 180 seconds too. A module that needs more time, such as a
simulator, cannot be tested in planned shards. Give its [file jobs](#legacy-file-jobs) a
[`--time-factor`](configuration.md#a-slow-module) or a longer `--timeout` instead.

## What speed to expect

More shards help until the slowest file that cannot be split decides the
total time. One measured example, FreeHSM with 107,447 known-answer
cases, all shards on one machine, each with its own token in memory:

| Shards | Longest worker | Speedup |
|---|---|---|
| 1 | 655 s | 1 |
| 6 | 232 s | 2.8 |
| 12 | 199 s | 3.3 |

Every case had the same outcome in all three runs. These runs kept the
Wycheproof DSA and ECDSA files whole. With 12 shards, the DSA file with
its 1,956 slow cases took 155 of the 199 seconds. The planner now
[splits both files](#files-that-may-be-split-without-vector-evidence);
the table was not measured again. Times on your module will differ.

Planning also takes time, here more than two minutes. For a short run,
one job can be the faster choice.

Slow token storage can cost more than sharding gains. With the token
files on disk, the same run took 2,592 s with one shard and 703 s with
12, because this module waits for the disk after every change.

## Splitting an independent vector file

The planner needs **no calibration run**. If the admitted roster contains
a file declared independent, it writes a schema-2 plan (schema 3 when it
also splits [files without vector evidence](#files-that-may-be-split-without-vector-evidence)).
The vector unit is one complete pytest case. It keeps its portable file,
function and parameter ID; the same file may appear on several shards,
never the same case. The HMAC and SLH-DSA ACVP declarations use this contract, as do
AES-CFB8, AES-CFB128 and AES-OFB when all four parameter families
are populated. A file with an empty family keeps whole-file scheduling:
pytest's empty parameter placeholder is not a vector. The planner does
not split a test's internal loop, a Monte Carlo sequence, a dependent
operation, or an ordinary undeclared file.

One AES feedback case owns its complete ordered block array. Each
1,000-step chain, multipart attempt, scalar fallback and cleanup stays
inside that node. Only the last match or a terminal mismatch counts as
a checked case. An interruption following an earlier successful block
is not a complete comparison. The first import may establish explicit
non-support; a later skipped import cannot undo earlier work. Use
separate disposable stores: a unique worker ID does not isolate a
shared token. For a focused chain run, select the multiblock tests.
One short case and one chain are both one case, not equal durations.

For a first run with the prepared data and compatible disposable workers:

```sh
pkcs11-check plan-shards --module "$MODULE" --shards 3 \
  --runtime-equivalence-sha256 "$RUNTIME" --match test_acvp_hmac --out plan
pkcs11-check inspect-plan plan
# Run the three planned workers from step 2 above, indices 0, 1, 2, each with
# the same --match test_acvp_hmac.
pkcs11-check merge-shards --plan plan attempt-0 attempt-1 attempt-2 \
  --require-vectors applicable --output merged
```

Plan and inspect first. The requested number of nonempty shards may be
impossible, or a filter may not admit any of the intended cases.
A plan without admitted declarations uses the whole-file contract;
`--require-vectors` refuses it rather than treating an empty vector
denominator as a success. Files with no collected cases and rows a
loader did not admit are **not** certified by this proof. Compare the
eligible, selected, excluded and admitted rosters to the intended input.

The planner asks selected **consumers** for input witnesses. A local
arithmetic test under `acvp/` does not need ACVP prompts; a known
Wycheproof-only loader there still needs its named Wycheproof files.
The adapter recognizes the shipped direct, delegated, mapped and
versioned ACVP calls, independent of the selected root. A recognized
call whose inputs it cannot resolve fails closed. It does not interpret
arbitrary Python helpers or certify all rows in a fetched archive.

### Choosing a layout

With multiple declared files the default is `wide`. One declared file
keeps the existing `stripe` plan identity and the same interleave as
`wide`. Ordinary files remain atomic. In a vector plan,
`estimated_cost` is a **case count**, not seconds. A file-duration
history is not a case model and cannot change vector assignment.

* `--vector-layout wide`: interleave **every declared file** in lexical
  portable ID order. Any contiguous run of m admitted cases from a file
  places at most ceil(m/K) cases on a worker, with K requested shards.
  Adding a larger file cannot spoil this bound. This protects a small
  expensive group even when other files are unsupported. It does not
  balance arbitrary costs or imply that adjacent IDs share a cost.
* `--vector-layout stripe`: the compact layout. Split only files larger
  than an equal share of admitted vector cases, unless more splits are
  needed to fill nonempty slots. Place the other files, largest count
  first, reversing direction on alternate rows. This can save fixture
  and parsing work, but adding files can collapse a previous split.
  For example, at K=6, 12 and 48 independent cases both split. Add
  three 72-case files and all 12 small-file cases now share one worker.
  Wide still gives each worker two, at the cost of 30 file openings
  across the run instead of 25 (under file isolation).
* `--vector-layout pair`: exactly two declared files and no other work.
  Limit the worst relative peak under the model of one unknown setup
  cost and one uniform unknown case cost per file. Use disjoint slots
  when possible at the best bound; some odd counts need a shared slot.
  The bound does not apply to arbitrary cost variation within a file,
  queueing, contention, session limits or startup.
* `--vector-layout digital`: an alternative for periodic costs, below.
* `--whole-files`: request legacy whole-file LPT, without vector splitting,
  a vector ledger, a per-vector acceptance policy or the cold redistribution
  below. This does not change unplanned execution or the default file-only
  behavior of `shard-units`.

Every assigned file can pay setup, parsing and teardown separately.
Enough workers to cover every case is not necessarily efficient. Start
small when calls are cheap, support is unknown or resources are scarce.
Do not pool different providers, builds or configurations to fill a plan.
Workers need the same package and data snapshot. No broker or shared
live session is needed. A worker recollects the file and verifies the
parent scope before narrowing it to its exact assignment.

### Whole files: read the counts, not a predicted duration

The planner prints each shard's admitted ID and file counts. With
`weights=basename-hints`, a tagged file has weight 660 and an ordinary
file 1. These are **not measured seconds**. In the absence of an accepted
history, the default planner first places whole files by longest processing
time first (LPT) using these hints. If two or more ordinary files would
**all** go to a single worker while others receive only tagged files,
`layout=spread-single-owner` redistributes just the ordinary files.
Every tag keeps its original worker. Order ordinary files by descending
admitted ID count, breaking ties by portable name; deal them round-robin
to their old owner first, then workers with fewer tagged IDs first (worker
index breaks ties). No file is split. No case is dropped because it was
previously unsupported. Plans record exact assignments and the sum of the
original hint weights, not predicted elapsed time.

Five tagged files plus 264 ordinary ones give peak file counts of 54, 45
and 88 on 5, 6 and 8 workers. Only the six-worker layout changes versus
`--whole-files`: that puts all 264 ordinary files on one worker. If the
five tags cost nothing and each ordinary file costs one, spreading lowers
the peak from 264 to 44. If the tags really cost 660 each it **raises**
the peak from 660 to 704. Both are additive examples, not benchmarks.
Use `--whole-files` if preserving the old isolation is more important.

Other whole-file assignments, including those with a matching history,
use `layout=lpt`. For cold plans the planner still reports concentration
before publication if the peak exceeds `ceil(files / shards)`. The
advisory changes neither the assignment nor the exit status. Review
`inspect-plan` before dispatch.

Most users need **no** duration history. Optional `--duration-history`
takes a separate JSON document, **not** a previous `results.json`:

```json
{
  "schema": 1,
  "selection_identity_sha256": "<prior matching whole-file plan's printed digest>",
  "files": {"test_one.py": 3.2, "sub/test_two.py": 0.9}
}
```

Record the prior digest with its measurements. Use every admitted path
exactly once and only comparable, finite, nonnegative file seconds.
Missing evidence is not zero. Do not copy a fresh digest onto old data,
mix providers or reuse times from failed, incomplete or inapplicable
work. The digest covers the product and collection trees, module, corpus,
runtime evidence, effective capabilities, selection and admitted roster.
Operator-supplied runtime evidence must distinguish material changes in
provider build, token, platform and configuration. An accepted history
checks the binding and file set, not the truth of supplied numbers.
An ignored history leaves a reason in `plan.json` and falls back to hints
for whole files. An absent path supplied explicitly is an error.
Vector plans use case counts, not a file-duration history.

### Interpreting evidence

The strict merge writes `vector-coverage.jsonl` and binds its digest and
denominator in `results.json` under `shards.plan.vector_coverage`. Each
admitted vector has one row with its full node ID, owner, accepted
attempt (if present), verdict, effect, reason and phase observations.
The case ID alone is not globally unique.

If the module refused in one shard an equal request that it had accepted in
another, for a test that comes earlier in the normal order of the files and
of the tests in them, the test fails, and its row here has the corrected
state: `failed`, or `error` if a fixture was refused. It is not a positive
check. The record of the shard itself keeps what was measured there. A crash,
a timeout or a missing result is never replaced. If `results.json` of a shard
has no unit for such a test, the merge says so and is incomplete.

An ACVP or Wycheproof duplicate-input skip names an input representative,
not its outcome. It may be filtered, disabled, assigned to another batch
or itself skipped. Look for its own comparison evidence before counting it.

* `attempted` counts cases that reached the operation under test.
  The `checked` boolean and total count **completed comparison decisions**
  (match or mismatch), not individual calls, subchecks or successful cases.
  An operation interrupted without a decision is attempted but not checked.
  A wrong answer that fails comparison is checked and **failed**, not a
  positive result. `positive_checks` counts only cases with state `checked`
  and all three phases passed. A skipped teardown prevents complete
  accounting even after a comparison.
* These observations refer to the case's own assertion, not necessarily
  the operation named by its source dataset. The SLH-DSA keyGen case
  checks consistency of an imported pair, not generation from a seed.
  Its sigGen sibling uses verification, not byte equality with a reference
  signature. A successful intermediate check alone is not a decision.
* `unsupported` needs a typed reason: unadvertised mechanism, an observed
  missing operation flag, or an explicit unsupported prerequisite return.
  An unavailable observation is not the same as an observed zero flag.
  An unexpected return is not support evidence. A plain skip or missing
  input gives incomplete coverage; a skip after beginning work cannot
  stand in for the result.
* Failed, errored and expected-deviation outcomes remain distinct.
  `missing` means no shard input; `unfinished` is not accepted as a
  completed observation. Raw partial work remains diagnostic, not credit.
  Submit **one** accepted attempt per shard. Do not mix retries.
* Without a requirement, all explicitly unsupported cases can be
  completely accounted for with status `no_applicable` and ordinary
  exit 0. This does **not** mean any answer was checked.
  `--require-vectors all` requires full positive coverage.
  `--require-vectors applicable` also accepts explicit partial support
  only with at least one positive check in **every** declared file.
  A failed requirement retains evidence and returns 1 unless a stronger
  error applies. Neither option rewrites the observations.

For a new declaration, first prove that fixture lifetimes and case-local
state permit independent execution. Every eligible sibling in the file
must carry `pytest.mark.independent_vector` with an explicit stable
`vec_id` equal to its complete pytest parameter ID. The `p11_vector`
fixture records typed prerequisite evidence, optional preparation,
`begin()` immediately before the tested operation, and `checked()` only
after a terminal comparison and before reporting a mismatch. Do not add
a marker just to obtain more shards. Keep stateful sequences and cleanup
obligations inside their original semantic unit.

### Files that may be split without vector evidence

Some large files can be split safely but do not record the evidence that
an independent vector file needs. The Wycheproof DSA and ECDSA files are
two of them. The planner splits them by default and writes a schema-3
plan, which an older pkcs11-check refuses to read. Their results, reasons
and reports are the ordinary ones: there is no vector ledger for them,
and `--require-vectors` and `--record-vector-checks` look only at
independent vector files. With `--require-vectors`, the merge prints how
many split-only cases the requirement does not cover.

Some cases must stay together. When an ECDSA test finds that the module
does not support a curve, or does not keep the curve it was given, it
reports that once and skips the other vectors of the curve. All vectors
of one curve therefore form a **stream**: one shard runs the whole
stream, in the usual order. For DSA, each vector file is one stream. The
largest stream is placed first, on the shard with the fewest cases so
far. `plan.json` records the stream of every vector file, and the reader
recomputes the placement, so a plan that moves a stream or divides it is
refused.

As in every vector plan, `estimated_cost` is a case count and a duration
history does not change the placement. `plan-shards` prints the reason
when it does not use a history you gave it.

The marker `pytest.mark.split_vectors(stream="key")` keeps together all
cases with the same `vec[key]`. The whole file must carry it, with
the same `vec_id` rule as above. A case without a usable stream makes
the plan fail; it is never guessed. `--whole-files` turns all splitting
off.

Three things can differ from an unsplit run, and only when the module has
a defect:

* A module that crashes loses less. The crash is reported for the same
  case, but only the cases of that shard are affected, and the limit of
  crashes per file counts for each shard. Cases that an unsplit run
  never reached can run, so a split run may report more crashes. A
  module that crashes when it is unloaded gets one crash for each shard;
  set `P11TEST_UNLOAD_MODULE=false` for all shards to do without
  [this step](file-isolation.md#the-module-leaves-the-memory).
* A module that leaves a verification active after it rejects a
  signature blocks the next operation with `CKR_OPERATION_ACTIVE`. When
  the module also cannot cancel the operation, the blocked case fails
  with a finding that names the operation left active, and then runs
  again on a new session. Its own result is recorded as well and does
  not depend on the split. A split changes only which case is next and
  so carries the report of the leak. The defect also has its own tests.
  An operation that the standard itself keeps active, after
  `CKR_BUFFER_TOO_SMALL` or after a size query, is no such defect: the
  next case only runs again on a new session, without a finding.
* A defect that builds up in one process, such as a leak of handles or
  memory, can stop showing, because each shard process runs fewer cases.
  It can also show at another case. Use `--whole-files` to look for such
  defects or to compare such a module by case ID with an unsplit run.

When you mark your own file, keep the cases of a stream next to each
other. After a crash the rest of the file continues in a new process,
which has forgotten the earlier results of every stream.

### Preserve positive vector IDs across layouts

The same checked count can hide an exchange of IDs. To require that every
previously positive vector remains positive, first choose a trusted,
complete planned run. This optional gate does not train a schedule or
exclude any cases from future runs.

```sh
pkcs11-check merge-shards --plan old-plan --record-vector-checks \
  --output baseline old-worker
pkcs11-check merge-shards --plan new-plan \
  --preserve-vector-checks baseline/vector-checks.json \
  --record-vector-checks --output current new-worker-0 new-worker-1
```

The first command requires at least one positive vector. Both require
clean, completed workers, accepted vector accounting and any other
requested policies to pass. A positive is an individual checked vector
with passed setup, call **and** teardown. A typed absence is not a
positive. Use `--require-vectors applicable` as well for a per-file floor,
or `all` to require every vector. A partial but clean first run sets
obligations only for its positives, not for the whole corpus.

The second plan may change the assignment, number of workers or vector
layout, **not** the declared inputs. Scope binds the other plan fields,
including module, runtime equivalence, capability and observed flags,
product tree and version, exact corpus receipt, selectors and rosters.
An absent or ignored file-timing receipt does not change this scope:
vector plans never use file timings, although their transport still
records receipt provenance. Do not compare providers, upgrades,
different datasets or different selections with this gate. Keep both
plans to diagnose a scope difference. Use a separate output directory;
a reference inside the destination is refused.

* `results.json` → `shards.plan.vector_checks` reports `status`,
  `satisfied`, `scope_sha256` and the input/output file digests
  (`reference_sha256`, `recorded_sha256`, null if not used or not saved).
  A compatible reference adds `reference_positive` to each row of
  `vector-coverage.jsonl`. Compare by full `nodeid`, not row position.
* Only a compatible clean comparison measures `retained`, `lost` and
  `gained`; otherwise they are null. `lost` fails even when gains
  offset the count. `incompatible` means the declared scope changed;
  `unaccepted` means the current evidence or another gate did not
  qualify. A seed with no positives gets `no-positive`. These return
  1 unless a stronger error applies; malformed references return 2.
  They never rewrite a worker verdict.
* `recorded` and `preserved` satisfy the gate. Only successful recording
  writes `vector-checks.json`. With both options it includes gains,
  so adopting the new reference also protects them. Keep the prior
  reference immutable until you explicitly choose a successor.

The schema-1 reference binds source plan, transport and coverage digests.
Its lower-case hex mask uses bit `i % 8` of byte `i // 8` for the ith ID
of the sorted **admitted** roster (zero-based, ordinary and padding
bits clear). The self-digest covers canonical JSON without the
`sha256` field. It detects corruption, not substitution by an untrusted
issuer. Preserve the verified source artifacts separately; the bitmap
is a policy, not a replacement for evidence.

### JUnit for one planned run

```sh
pkcs11-check merge-shards --plan PLAN_DIR --case-junit \
  --output merged worker-0 worker-1
```

Use `merged/junit.xml` for test-report UIs. This option needs a plan
and runs **no tests**. Do not pass `test --junit-file` to a planned
worker. The merger publishes XML alongside the JSON in the same staged
bundle. An invalid merge or write failure leaves the previous generation
intact; a later successful merge without this option removes the old XML.

* `pkcs11-check.cases` has one case for every admitted pytest ID,
  in plan order. It uses the verified outcome ledger, **not** numbered
  successes inferred from a summary. XML-invalid characters are escaped;
  identities colliding after escaping receive a distinguishing suffix.
* Failures, errors and skips use the direct sidecar conventions, including
  deviation (`xfailed`) as skipped and non-strict xpass as passed. A typed vector absence
  or missing input names its reason. An absent worker is `missing`; an
  unfinished worker can supply a finding, never a verified pass. Other
  cases from it show `unfinished`. A skipped vector teardown cannot give
  clean credit for a passing call.
* One additional `pkcs11-check.plan` error appears for an incomplete
  merge, worker diagnostic, failed vector requirement, unsatisfied
  vector checks or failure counts beyond the case ledger. It also records an unverified
  reviewed list or an observed improvement rejected by `--fail-on-now-passing`.
  These conditions never change an individual case's outcome.
  The XML case count is therefore the admitted count plus zero or one,
  **not** necessarily the retained JSON outcome count.

Gate on the merge exit, JSON and applicable coverage requirement. Neither
a green XML display nor the verdict of `compare-results`
proves that the same vector IDs were checked. A file can still pass after
its selection shrinks or all its cases report explicit non-support.

## Inspect assignment size before dispatch

```sh
pkcs11-check inspect-plan PLAN_DIR > shape.json
pkcs11-check inspect-plan PLAN_DIR --review-above 500 \
  --review review.json --warn-above-ms 120000
```

This command verifies the existing bundle locally. It does not collect
tests, contact a module, or change the plan. The JSON includes plan and
transport IDs, the compatible pool description, job indices and roster
digests, global counts, and per-file ownership. Dispatch **only** the
indices in the verified plan to an operator-approved compatible pool.
Keep the original bundle: the projection is not a plan, receipt or grant
of permission. A separate target needs its own plan and full coverage.

`eligible_nodes`, `selected_nodes`, `excluded_nodes` and `nodes` mean
eligible, selected, explicitly excluded within selection, and admitted
IDs, respectively. A filtered or wholly excluded file owns no jobs.
`assigned_slots` counts file/worker openings in the assignment.
`largest_bundle` counts the largest share of one file in a single
job. A planned node counts once unless reported as a loop below.
Neither a planning weight nor a count is a wall-time prediction.
Applicability remains unknown until received evidence is validated.

Review input is optional, UTF-8 JSON, at most 1 MiB. For example:

```json
{
  "schema": 1,
  "plan_id": "<use the exact ID from shape.json>",
  "atomic": {"test_sequence.py": "Cases depend on prior state."},
  "independent_cases": {"test_values.py::test_rows": 8000},
  "elapsed_ms": {"test_sequence.py": 130000}
}
```

The last three tables are optional. Use admitted files and exact
admitted node IDs. Do not mix a file-level exemption and loop counts
or override a declared independent vector file. A loop count replaces
one node **only in this size diagnostic**. It does not certify that the
loop can be split or add vector-level evidence. A review reason, not a
duration, explains why a feedback chain must stay together. Treat
review files and their reasons as operator inputs, not public logs.

Without a threshold this is informational. A bundle strictly greater
than `--review-above` requests review unless explicitly justified as
atomic. Review the dependency or revise the assignment; do not enforce
arbitrary source-file length or automatically divide unknown tests.
`--warn-above-ms` flags supplied durations strictly above that number
without changing status, placement or exit. Use comparable measurements
only. Exit 0: no review requested; 1: review requested; 2: invalid input.
These are not worker or merge exit codes.

## Transfer the prepared inputs

On clean jobs, two successful fetches of the same pins can write
different fetch times into `versions.json`. The planned corpus v1
digest includes every regular file by relative path, length and
bytes, not just the pins. Independent worker fetches can therefore
fail with `drift` even when the vectors are identical.

In the examples, `PKCS11_CHECK_DATA_DIR` points to a dedicated
`ci-public-corpus/` under each job's working directory. Start with
clean workspaces. Only let the planner populate that directory,
using the packaged public pins. Preserve the full tree, including
the original receipt and any lock files. Do not mix in provider
state, credentials, reports, or a home cache. Review dataset
licenses and artifact access before sharing even public inputs.
Keep the worker's drift check enabled. It checks equality with
the plan, not an independent proof of dataset completeness.

GitHub workers download the named corpus artifact; merge downloads
only the plan and separate attempts. GitLab carries the inputs
beside the plan, so merge also restores them. Check retention,
storage and compressed artifact limits, especially on reruns.
A verified immutable snapshot from a trusted cache or object store
also works: restore exactly the bytes used by this plan, not the
latest pack matching a pin prefix. If the snapshot has expired,
prepare a new plan rather than mixing attempts.

### Data-only lookup and verification

```sh
# Both commands are read-only. The first prints the key alone on one line, the second JSON.
pkcs11-check fetch-data --snapshot-key
pkcs11-check fetch-data --verify-snapshot --data-dir "$RESTORED" \
  --expect-receipt "$TRUSTED_EXACT_SHA256"
```

Both take a choice of sources too, such as `fetch-data --snapshot-key
"cctv wycheproof"`. The key is another one then, and a folder with more or
fewer sources is a miss.

1. **Look up** the dedicated snapshot by this key, which is made from
   the bundled public pins. It binds extraction schema, source names,
   repositories, commits and dates, archive digests and include-selection
   digests. It is not proof of contents. No prior timing or private provider
   configuration is needed.
2. **Restore** to an isolated, quiescent directory. Compare against
   `corpus_receipt_sha256` obtained independently from the trusted
   prepare step. Verification checks the closed source list, original
   versions file and lock, normalized selected paths and per-file payload
   hashes. It refuses missing or extra content, links, legacy unstamped
   sources and mismatches. Do not repair or merge a questionable restore.
   Metadata-only `fetch-data --status` cannot perform this check.
3. **On a real miss before planning**, prepare once with
   `pkcs11-check fetch-data all --data-dir "$EMPTY_NEW_DIR"` in a fresh
   dedicated location. Check the command status, then use
   `pkcs11-check fetch-data --verify-snapshot --data-dir "$EMPTY_NEW_DIR"`
   to read the digest after a trusted fetch. Save the original exact tree
   under an immutable name, and the expected digest in the parent record,
   independently of a cache read. Never include local baselines, reports,
   provider state or credentials. If offline and unavailable, stop.
4. **Plan against that same unchanging directory.** Verify that its
   trusted exact digest matches `pool.corpus_receipt_sha256` from
   `inspect-plan` before dispatch. Later workers restore the same bytes,
   never a new fetch. Keep all existing worker checks. A missed worker
   transfer must retrieve the exact object or remain incomplete. A new
   snapshot needs a new plan, not a combination of receipts.

Success is exit 0. A missing, corrupt or incompatible restored directory
is a miss (1). Invalid combinations or unpinned sources are errors (2).
Without `--expect-receipt`, verification means `local-consistency`
only: content and its own stamp can agree without establishing origin.
With it, `expected-receipt` means equality, not proof the parent was
trustworthy. Keep the directory immutable during reading and use.

`payload_set_sha256` identifies the selected, stamped payloads and
source metadata apart from validated fetch times and manifest encoding.
It can compare two prepares but **cannot replace** the original v1
receipt. Do not normalize line endings or rewrite the clock in transit.
Raw payloads have no OS field. Use OS-specific transport or index keys
where the representation requires them; a nonportable tree is a miss.
Only share packaged public sources under suitable licenses and access
controls. No cache service is necessary.

### Bind a distributed run to issued attempts

Planned merges validate an internal snapshot of each report and ledger so
all readers see the same received bytes. Allow temporary disk space for
these streams next to the merged destination, in addition to the merged
output itself. The snapshots are not part of the published result.

Typically the original strict merge is enough. An executor with an
independent record of the issued tickets and received artifacts can add
`--expect-receipts FILE` to `merge-shards --plan …`. The external controller
must freeze that index from its own trusted records, **not** by enumerating
whatever directories happened to be downloaded at merge time.

JSON schema 1 (UTF-8, max 1 MiB) has exactly `schema`, `plan_id`,
`transport_id` and `shards`. Include each planned index exactly once.
For example, the following array illustrates three states. Replace
placeholder digests with lowercase hexadecimal SHA-256 values:

```json
[
  {"shard_id":0,"attempt_id":"a-1","resource_id":"r-1","receipt_sha256":"<hex>"},
  {"shard_id":1,"attempt_id":"a-2","resource_id":"r-2","receipt_sha256":null},
  {"shard_id":2,"attempt_id":null,"resource_id":null,"receipt_sha256":null}
]
```

* First: the controller recorded the exact `shard-receipt.json` bytes.
  Hash the original file, not reserialized JSON. The checker validates
  these bytes and all normal evidence rules. A started-only receipt
  still cannot count as completed.
* Second: an attempt was issued but the controller has no committed
  receipt. Third: nothing was issued. These are **missing work**,
  never exemptions.
* A supplied shard without a matching recorded attempt, resource and
  digest refuses publication (2). If the controller recorded a receipt
  but the input was lost, merge retains incomplete salvage (1, unless
  a higher-priority error applies). Keep labels opaque, non-secret and
  unique across issued attempts, even if a directory is missing.
* In `results.json`, `shards.plan.receipt_set` reports index digest,
  counts and `not_issued`, `no_receipt`, `not_supplied` IDs. Without
  the index, issued/sealed counts are unknown, not zero. Each supplied
  disposition records the digest of the original receipt bytes.
  An index or a receipt hash alone is not proof of authenticity, cleanup
  or full execution.

This option is neutral to host, queue and CI system. It never schedules
or chooses a retry. A controller can safely withdraw an undispatched
reservation only when it can prevent a later handoff. A timeout after
handoff is not proof that no work ran. Preserve ambiguous evidence for
review, quarantine an uncertain resource and do not silently select the
latest passing attempt. Never rename a shared resource to suggest two
independent resources. Keep all normal attempt directories for audit.

## Merge exit codes (precedence)

| Situation | Exit | Bundle |
| --- | --- | --- |
| Foreign, overlapping, tampered, or ambiguous input (bad receipt, hash mismatch, duplicate shard/resource, completed receipt contradicting its evidence) | 2 | **nothing published** |
| A worker receipt records public exit 2/3 (harness/config) | 2 | diagnostic bundle: other shards' findings retained; a contradictory worker-2 shard is excluded and named |
| Missing shard, started-only shard, or incomplete shard (evidence excluded or truncated) | 1 | salvage bundle naming missing shard IDs, their nodeids, and every incomplete shard's unaccounted nodeids |
| Complete with policy failures (failed/error/crashed/timeout tests) | 1 | complete bundle |
| Healthy | 0 | complete bundle |

A completed receipt whose artifact hashes are unbound (absent) is
invalid (first row above): strict receipt load requires completion
evidence, so the merge refuses. An incomplete or worker-2/3 receipt
with unbound artifacts is disposition-only instead: the shard is
excluded and named in the disposition below, and the bundle
publishes from the remaining shards (salvage exit 1, or the
diagnostic exit 2).

In planned mode, `results.json` and every row of `outcomes.jsonl`
and `diagnostics.jsonl` must use unique object keys and finite numbers,
including nested fields. A matching receipt hash binds bytes, not a
choice between conflicting values. Invalid completed evidence refuses
publication. With invalid partial evidence the merger names and excludes
that shard and retains the other findings under the exits above.

For completed attempts, nonblank records in `report.jsonl` must also
be unambiguous JSON objects. An interrupted attempt may end mid-line:
the ordinary report reader retains parseable records and marks the
bundle incomplete. The bundle is also incomplete if `report.jsonl` or
`outcomes.jsonl` of such an attempt has a failure that its `results.json`
does not count. This does not turn partial data into completed vector
proof. Vector evidence still requires its original exact framing.

The per-shard disposition (state, terminal reason, public exit
class, worker exit code, included/excluded with reason) is recorded
in `shards.plan` in the merged `results.json`. Supplied directories
without a receipt are foreign (exit 2), never silently dropped.

`shards.plan.expected_pool` reproduces `inspect-plan`'s `pool`, even
with zero receipts. These are **requirements**, not runtime attestations.
Each supplied ordinary or vector attempt has its own disposition with
`shard_id`, `attempt_id`, `resource_id`, `receipt_sha256` and the receipt's
`observed_module_sha256`, `observed_count` and `observed_digest`. The
last two describe recollection, not executed cases. Null means unknown.
Use opaque, non-sensitive operator labels, not token serials or secrets.

Before pooling an incomplete prefix, merge still verifies every bound
artifact hash. A missing or different observed module excludes the
prefix (`module-unobserved` or `module-different`). A conflicting
recorded recollection count or digest excludes it (`roster-different`).
An interrupted worker may have no durable recollection fields; its
hash-bound ledger still has to reconcile against the exact assignment.
Inspect the excluded attempt's own artifacts for diagnostics. These
exclusions do not erase other workers' findings or relax the completed
receipt rules.

To attribute reported clocks, use `shards.run_sources` and join by
`shard_id`, not by directory name, CLI order or elapsed time. A worker
without a recorded clock contributes no timing, not a zero. See
[invocation clocks and input ownership](integration-contract.md#invocation-clocks-and-input-ownership).

### Legacy file jobs

With no selectors or module, `shard-units` still discovers file paths
without importing the suite. To assign only files owning selected items:

```sh
pkcs11-check shard-units -n 2 --marker smoke --skip-slow --format json
```

`--marker`, `--match`, `--category`, `--skip-slow`, `--only-slow` or
`--module` opts into collection. Use the same settings as `list-tests`:
`--match` takes precedence over `--category`; use `--module` with the
appropriate `--interface` and `--slot` for mechanism-driven variants.
This may query the module during collection. Without it, provider-specific
names may not be visible. Collection applies the disabled baseline and
puts each selected file on one worker. It refuses unprovable membership
(including a skipped collector), duplicate IDs and an empty selection.

**Repeat the selectors on every worker.** The output is file paths, not
an executable filter. Even a selected file can contain unselected cases.
Keep the suite, relative layout, data, baseline and module settings
consistent. JSON adds `selected_nodeids_per_shard` in collection mode:
these are listing counts, not predictions of time, support or execution.
An item marked to skip still has an ID. Do not mix this count policy with
`--prior-results`. JSON preserves idle slots; do not launch workers for
empty lists. Line output refuses a blank row instead of risking an
unfiltered run. For strict validation use `plan-shards`, not this projection.

Legacy `merge-shards` without `--plan` keeps working for legacy
shard directories and refuses receipt-bearing planned directories
with exit 2 -- planned evidence must go through the strict path.
Such a merge also warns, marks the run incomplete and exits 1 when a shard's `report.jsonl` lacks
results that its `results.json` counts, or has more failures than it counts. Two shards that ran
the same shipped test are refused with exit 2, also when they ran in different folders. For tests of
your own from two folders the merge cannot know that they are the same.
The merge replaces all its files in the output folder or none, and exits 2 while another run or
merge writes there.

In legacy jobs, pass `--expect N` to detect a directory omitted from the
argument list. For example, `merge-shards --expect 2 -o merged job-a`
preserves the available evidence but exits 1 as incomplete. The bundle
records `shards.expected_count` beside the number of directories supplied
(`shards.count`), with a warning on stderr and in `shards.warnings`.
Explicitly named missing paths already make the merge incomplete.
A failed test in a shard gives exit 1 as well. Up to 0.3.5 a merge gave 0 there, and for an empty or
missing folder only a warning.
No usable inputs, a nonpositive count, too many or repeated paths, or
combining `--expect` with `--plan` exits 2 without publishing.

Count the direct, distinct input directories the controller expects to
receive, not idle slots, tests or leaves of a nested merge. A matching count does
not identify workers, prove their common origin, or reveal a substituted
directory. Use `--plan` to check the assigned roster.

## Counters

Call counters are exact at the default flush interval (K=1) in
planned mode, including the counted preflight folded into merged
evidence. `PKCS11_CHECK_COUNTERS_FLUSH_K` trades crash-tail
exactness for speed only: on clean exits the aggregated counter
totals (per bucket/function/return-value, plus completeness and
lost-probe counts) are identical at any K -- verified by the
installed-journey K=1/K=N equivalence control in
`tests/test_published_artifact.py` -- while a crash can lose up to
K−1 unflushed tail units at K>1 (the shard is then marked
incomplete). Per-round run ids differ between runs by
construction. The knob governs snapshot producers (the preflight
child); WAL-role unit producers journal each evidence unit
regardless of K, so crash-tail loss at K>1 applies to the snapshot
tail only.

## Security notes

- Shard receipts contain no credentials: PIN material is excluded
  from receipt serialization and effective options. PINs reach
  workers via the `P11TEST_PIN` / `P11TEST_SO_PIN` environment
  variables (CI secrets) or the `--pin` / `--so-pin` flags. Other
  artifacts (results, diagnostics) can retain provider/test output,
  so treat uploaded attempt directories as sensitive if a provider
  might log secrets. They get the access rights that the umask gives, so
  on a host with other users choose a folder that only you can read.
- The plan binds the module SHA-256, corpus receipt, product tree,
  and the full node roster; a merge against a different plan than
  the workers executed refuses.
- Merge output aliasing a shard dir or the plan dir is refused. A merge
  with `--plan` replaces the whole output folder, so it takes only a new or
  empty folder, or one that holds nothing but an earlier planned merge.

## Examples

- `examples/ci/github-actions.yml` -- plan job, matrix workers with
  unconditional artifact upload, merge job that always runs.
- `examples/ci/gitlab-ci.yml` -- the same shape with stages and
  `parallel:matrix`.

## Optional measured vector-cost projection

No history is needed to plan or execute a vector run. To ask how a
*previously observed* set of calls would be distributed over another
strict plan for the same workload:

```sh
pkcs11-check merge-shards --plan previous-plan previous-attempt-* \
  --project-vector-costs proposed-plan --output replay
```

This is the normal strict merge with one optional advisory projection.
Prepare the proposed plan independently. Supply exactly one selected
attempt for each shard of the **previous** plan. Use a fresh output
directory outside both plans and every attempt. No provider is needed
for the merge. The proposal is never executed or edited; projection
changes neither admission nor assignment, and never selects a retry.

Read `shards.plan.vector_cost_projection` in the resulting
`results.json`:

- `status: projected`: one complete compatible prior observation.
  Source and target plan/transport IDs and the source coverage digest
  identify the exact inputs. The shard count and placement can differ;
  the declared families, product tree, package, module, runtime,
  capabilities, selected and admitted rosters, exclusions and policy
  must match. As with positive-check preservation, absent or ignored
  file-duration history is not part of this workload; its receipt still
  contributes to the plan's exact transport identity. Include provider
  build, platform and meaningful configuration in runtime-equivalence
  evidence. Never combine one provider's execution history with another's
  coverage.
- Each proposed shard reports past checked-call and unsupported-call
  counts and known microseconds **separately**. A refusal measures
  classification time, not operation throughput or future support.
  Zero at microsecond resolution is unresolved. A null value never
  stands for a free call. Ordinary cases have no vector timing.
- The reported peak is a sum of past vector call envelopes on a
  proposed shard, not a forecast of elapsed wall time. Prior setup and
  teardown are reported separately: their ownership and frequency can
  change. Startup, queue, fixture, I/O and contention are not imputed.
  A subsequent run must still account for every selected case.
- `status: ignored`: no usable comparison. Invalid, stale or
  incompatible timing inputs, non-applicable contracts or a non-clean
  source do not change the ordinary merge verdict. Overlapping inputs
  and output are an error, as are invalid source receipts. A failure,
  interrupted run or unrecognized skip cannot become timing credit.

## Alternative deterministic interleave for periodic cases

For files already safe to partition, `plan-shards --vector-layout digital`
uses a different deterministic order. Both `stripe` and `wide` use
rank modulo the requested slot count K on the files they split. This
can concentrate all slow cases at a fixed residue. The alternative
sums the base-K rank digits modulo K. A common relabeling puts the
final partial row on the least loaded slots. K=1 has only one choice.
The digital policy
keeps the compact `stripe` file boundaries and per-slot counts; it
can split fewer files than `wide`. Neither changes eligibility.

For example, K=3 and ranks 0…8 give owner labels 012 120 201 rather
than 012 012 012. In each aligned K-block every owner occurs once.
The digital version also balances each column of that grid, and the same
holds at strides K², K³, etc. Rank is **lexical portable ID order**,
not a promise about source row order, numeric suffixes or runtime.
Other correlations can still defeat the layout, and it can lose on
ordinary data. Keep the simpler default absent evidence of aliasing.

Explicit layouts require admitted vector files and conflict with
`--whole-files`. The chosen algorithm is part of the schema-2 plan,
not a worker flag. Readers reject unknown algorithms and recompute
all assignments. Changing even an equivalent one-slot layout produces
a new plan identity: do not reuse attempts across plans. A projection
may compare the two layouts only when the rest of the workload matches.
