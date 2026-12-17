# Case evidence and workload blockers

Start with an already saved file: no provider is contacted. The strength of a statement depends on the artifact you kept. [Choose a starting point](characterization.md).

<a id="case-ledgers"></a>

### Was that an unambiguous case observation?

A summary does not say which case passed. For a second, independent question,
use the existing `evidence-export` command on a saved report log. Choose a
**new** output path. If you already have a v1 ledger, skip the export.

```bash
pkcs11-check evidence-export run/report.jsonl run/ledger.jsonl
pkcs11-check characterize run/results.json --ledger run/ledger.jsonl --save pinned.json
pkcs11-check characterize pinned.json --case "$EXACT_NODE_ID" --output json
```

Set `EXACT_NODE_ID` to an exact `node_id` from the ledger, including any
parameters. For sensitive IDs use `--case sha256:DIGEST` instead of putting
the text on the command line. The digest is lowercase SHA-256 of the UTF-8
node ID after converting backslashes to slashes **only in the path** before
the first `::`. Repeat `--case` up to 12 times. Case numbers in the text
and `case_request_order` in JSON follow argument order.

For example, consider two case IDs, A and B:

| Ledger | A | B | One passed triplet for both? |
|---|---|---|---|
| first | failed call, then passed on retry | passed | no |
| second | passed | not recorded | no |
| unfinished | passed | passed | held |

A last-result view would erase the first failure. A union across ledgers
would give a positive answer even without it. Neither is used here. Inspect
`current.cases.sources[].requested` for every matching occurrence, including
earlier attempts. A later complete ledger can add a witness without erasing
the history. Compare it with the original snapshot:

```bash
pkcs11-check characterize pinned.json --ledger later/ledger.jsonl \
  --against pinned.json --case "$EXACT_NODE_ID" --save joined.json
```

- A case witness means that a **single ledger** records exactly one setup,
  call and teardown for each requested case, all passed at attempt 1 of 1.
  The three labels for a given case must have the same shard label or no
  labels. Unattributed rows do not prove a common owner. A ledger can span
  multiple shards. The same ID can have different semantics across revisions.
- Incomplete ledgers, malformed-record counts, inconsistent attempt or outcome
  totals and conflicting projected observations for the same reported raw
  stream digest are held. Held records and failures stay visible. A clean
  triplet does not prove that the expected operation, oracle or cleanup ran.
- A case and a name in the same profile are **not linked**. The answers are
  separate even when both `--case` and `--need` are set. Header labels and
  identical bytes are not receipts for a deployment. This does not replace
  evidence admission, coverage comparison or review of the original report.

<a id="case-corpus"></a>

### Did the recorded case corpus change?

Run `pkcs11-check characterize current-profile.json --against baseline-profile.json`
without a case or requirement filter. When both profiles have native v1 case
ledgers, this compares **every distinct case ID in either collection**. No
provider, test discovery, or advance list of case IDs is needed. A profile
without any ledgers is reported as *not comparable*, not as a loss of every test.

One case may have a passed setup/call/teardown triplet on one eligible ledger
and a failed phase on another. Both survive. If a previously witnessed ID is
no longer witnessed, distinguish three answers: no record at all, records on
held ledgers only, or an eligible recording without a clean triplet. None is
a provider regression by itself. A skipped case, a failed phase and a
successful retry are not interchangeable. The individual occurrences remain
available in the source profiles.

`change.case_corpus.transitions` in JSON partitions case IDs by their exact
combination of flags on each side. Each cell has a distinct-ID count, at most
eight example IDs, and a membership digest: SHA-256 of concatenated raw
32-byte IDs in ascending order. The empty flag list means absent. Flags
distinguish eligible from held evidence; `other_layout` means not one clean
passed triplet; `failed_phase` means a literal `failed` outcome in any
phase. Other outcome labels remain distinct in the ledgers. An unchanged transition cell does not
establish that all recorded phases, retries or outcomes were identical. Use
`--case sha256:DIGEST` with the same two profiles to see the full occurrences
for an example. Results describe the **recorded corpus**, not every test the
tool could run or the capabilities of an authenticated implementation.

<a id="workload-blockers"></a>

### A workload is one case short. Which case, and why?

Start with a saved profile and your [application requirements](characterization.md#keep-the-question-when-the-evidence-changes).
Copy a current source digest from the answer. Re-open the **same** profile
without running a test:

```bash
pkcs11-check characterize saved.json --requirements app.json \
  --explain-source SOURCE_DIGEST --output json
```

Use the full digest or a unique lowercase prefix of at least 12 characters
from the current side and the selected evidence basis. `source_explanation`
under `application` identifies every distinct blocker on that source: an
unrecorded item is different from a recorded item without the required
observation. Each blocker lists **all** the named requirements it affects.
An ID shared by three groups is still one distinct blocker.

For a case, `layout` indexes this explanation's own `layouts` array. The
array retains every recorded phase, attempt, total attempts, hashed shard
label (or null) and outcome for each distinct nonmatching layout. A failed
first call followed by a passed retry is visible as both; it is not one clean
passed triplet. Case IDs are digests, not original free-form node IDs.
For a mechanism name, `signals` preserves all of that summary's recorded
labels. A missing acceptance field is distinguished from a reported field
without that name. A matching name also marked rejected, skipped, crashed or not invoked
is shown separately; those labels need not describe the same call.

A source can match items and still be **held**. The explanation always
reports its hold reasons and does not issue a capability verdict or suggest
dropping requirements. Terminal output previews up to eight blockers; JSON
includes all of them. A timeline already covers several steps: use the
underlying saved profile when drilling into one of its source digests.

<a id="quality-only"></a>

### What if `quality.json` survived but the original case stream did not?

Ask an explicitly narrower question: which workload cases are named in a
native v1 quality report's `never_passed_nodeids` list?

```bash
pkcs11-check characterize --requirements cases.json \
  --quality-report archive/quality.json --output json
```

Use ungrouped `case_triplets` requirements to identify the cases, but this
mode **does not claim to evaluate a triplet** from a quality report. Its
basis is literal list membership. If five of eleven requested IDs are on a
list, the other six are **not listed**, not six passes. Native reports use
observed outcomes when building this list, treating passed and xpassed as
passing outcomes; a passing setup or teardown alone is not a passed case.

Repeat `--quality-report` for several archives. Each distinct input retains
its byte digest, declared test-record count, number of list entries and exact
requested case digests listed. Inputs with duplicate normalized IDs or missing
or inconsistent counts stay visible with holds. Unreadable inputs are reported
by one-based index. Exit 1 means partial or held input; exit 2 means invalid
options or workload. No quality artifact is used to modify a v1 saved profile.

Optionally supply a saved profile or `--ledger`. The output then shows which
quality-listed IDs also have eligible clean triplets, passing or xpassed calls
without a clean triplet, failed phases, or held clean triplets **somewhere in
the supplied ledgers**. A failed call followed by a passed retry is not one
clean triplet; the case need not appear on a never-passed list. A case listed
by one report and passing in a separate ledger is worth checking, but matching
IDs, outcomes or counts do not verify that those artifacts came from one
execution, test version or device. This is not a verified cross-file binding.

## Which shard archives should I look for?

If you have the original native plan directory but no results yet, look up a saved case workload:

```console
pkcs11-check characterize --plan archived-plan/ --requirements app-cases.json
```

This reads the native plan, checks its semantic and transport identities and validates its roster partition. It does not collect tests or load a provider. The listed shard numbers are the exact owners of the workload cases the plan assigned. If all requested IDs share one shard, that is the only shard archive you need to look for. If the plan split them across shards, no single planned shard owns the entire workload. A merged report could still contain every case.

Use `--output json` to see per-requirement placement and each requested case digest: assigned, selected but not admitted, eligible but not selected, or outside this plan's eligible roster. The last three are not failed tests. These are placement statements, not evidence that an archive exists, a provider ran, or a case passed. The plan is not automatically associated with other files. Use `--ledger` separately to inspect what was actually recorded.

### When the count is right but an attempt is missing

A complete occurrence group needs attempt numbers `1` through `N` for each case and phase, not just `N` recorded rows. For example, call attempts `1` and `3` with a reported total of `2` leave attempt `2` unaccounted for. The profile keeps the observed rows and marks that ledger `attempt ordinal gap`. Even a clean triplet elsewhere in the same ledger stays visible as a held match, not a confirmed witness. A later complete artifact can contribute independently; the tool never invents or reruns the missing attempt.
