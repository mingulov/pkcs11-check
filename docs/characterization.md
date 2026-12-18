# Characterize an implementation from existing evidence

For a new module with no saved reports, see [the dedicated native characterization guide](characterization-native.md).

Use what you already have. Nothing here opens a provider, asks for a PIN or runs a test.

| What survived? | Start here | What you can establish |
|---|---|---|
| No files yet | `pkcs11-check characterize --demo` | See a synthetic migration question, not a result about your provider. |
| Native `results.json` | `pkcs11-check characterize run/results.json --need CKM_AES_GCM` | Inspect recorded mechanism labels, including contrary signals and held sources. |
| Native function counters in `results.json` | [Read literal function evidence](characterization-functions.md) | Distinguish reported calls, OK counts, bootstrap activity, explicit uncalled names and absent counters. |
| A case ledger or original `report.jsonl` | [Read case observations](characterization-cases.md#case-ledgers) | Inspect exact phases and attempts. Export an existing stream offline if needed. |
| Only `quality.json` | [Review the negative list](characterization-cases.md#quality-only) | See explicitly listed workload IDs; an unlisted ID is not a pass. |
| Only the native shard plan | [Locate the workload’s owner shards](characterization-cases.md#which-shard-archives-should-i-look-for) | Find which shard archives to seek, without assuming that any shard ran. |
| An old matrix with aggregate counts only | [Review preserved rows](characterization-audit.md#can-i-reuse-a-historical-matrix-if-the-original-case-records-are-gone) | Spot reused reference text or repeated counts without inventing case evidence or double counting. |
| A saved profile | [Update or compare](#updating-and-checking-a-profile) · [Verify originals](characterization-audit.md#source-audit) | Reopen without rerunning; check the underlying bytes when you have them. |

For a workload that is nearly covered, [find the exact blockers](characterization-cases.md#workload-blockers).
For a migration across multiple named steps, [use a timeline](characterization-timelines.md).
Filenames and matching outcomes do not establish that artifacts came from one execution.

## Try a migration question

**A migration question:** our application uses three mechanisms. The candidate
reports still show every name. Did we lose the observation that all three were
accepted in one report?

```bash
pkcs11-check characterize --demo
```

The synthetic example starts with one prior observation. In the new set,
each row below is a separate summary. A check means its `accepted_names` list
contains the exact spelling. A blank is not a negative result.

| Eligible summary | CKM_AES_GCM | CKM_ECDSA | CKM_ML_DSA |
|---|---|---|---|
| A | yes | yes | |
| B | yes | | yes |
| C | | yes | yes |
| D (incomplete, held) | yes | yes | yes |

Every name and every pair remains visible in eligible summaries. The full
combination does not. An incomplete fourth summary shows all three names,
but the command keeps it separate. ECDSA has both acceptance and rejection
labels, possibly from different calls. Neither cancels the other.

Narrow the question. Now the pair does have a witness:

```bash
pkcs11-check characterize --demo --need CKM_ECDSA --need CKM_ML_DSA
```

No provider, token, credentials, data download or prior report is necessary for
the example. Its synthetic inputs cannot be mixed into a real profile.

### Did a disappearing rejection turn into an acceptance?

[Trace a changed rejection without inventing acceptance](characterization-comparisons.md#rejections).

### Which pairs changed even though each name is still present?

[Explore which pairs changed and how the evidence is represented](characterization-comparisons.md#pairs).

## Keep the question when the evidence changes

What if two independent parts of the application can be evaluated
separately? Save this as `migration.json`, or use the
[example in the source tree](../examples/characterization/migration.json).

```json
{
  "schema": "pkcs11-check/requirements/1",
  "basis": "accepted_names",
  "require": {
    "storage": ["CKM_AES_GCM"],
    "archive": ["CKM_ECDSA"],
    "new": ["CKM_ML_DSA"]
  },
  "grouping": {
    "first": ["storage", "archive"],
    "second": ["new"],
    "may_move": ["storage", "archive"]
  }
}
```

```bash
pkcs11-check characterize --demo --requirements migration.json
```

The lost combination is `archive + new + storage`. But here one summary still
records the two names needed by the first group; another records the name
needed by the second. **No regrouping is necessary for that weaker question.**
This is different from the three names being observed in one report.

The names on the left are your labels, **not inferred operations**. The
example says nothing about encryption, verification, key policy or hybrid
signatures. Do not separate steps that must work together. Omit `grouping`
to ask only for a single source. If present, both groups must be nonempty,
each requirement must occur exactly once and only `may_move` members can
switch groups. An empty `may_move` freezes both groups.

Use the same file with `--against` on your own profiles. The command reports
the smallest combinations **by inclusion** that disappeared or appeared.
A single lost item can explain many larger missing combinations. If movement
is explicitly allowed, the command also computes:

- Every allowed change for which no strict subset suffices. These are not
  ranked. Even a larger, nonminimal change is considered when deciding
  whether a previously co-located pair must now be separated.
- **Essential sources:** remove any one of these from the eligible set, and
  no permitted grouping has witnesses. Two alternatives may rely on the same
  source. The same source can witness both groups. Nothing here demonstrates
  an independent fallback or recommends a deployment.

A question uses **one** basis. A requirement under `accepted_names` needs
every listed name in one eligible summary. Under `case_triplets` it needs a
passed triplet for every listed case in one eligible ledger (see below).
Cases are exact node IDs or `sha256:DIGEST` references. A requirement with
99 of 100 matching cases stays unmet. Multiple requirements may cite the
same item. That reuse is reported, not counted as independent evidence.
Use `--requirements` instead of `--need` and `--case`, not alongside them.

In JSON, `application.current.evidence` reports counts per requirement and
source. `matched` satisfies the stated label predicate, even if the source is
held. `other` is recorded but does not match it. `unrecorded` is absent from
the projection, **not** known to be unsupported. Check the original outcomes
in `current.sources` or `current.cases.sources`. `application.request_digest`
commits to the normalized, order-independent question. `--save` stores the
evidence profile, **not** the question. Keep both to reproduce an answer.

Use 1 to 12 labels, each starting with an ASCII letter and containing up to
48 letters, digits, underscores, periods or hyphens. The question is limited
to 24 MiB and 262,144 item references in total. Each label needs a nonempty
list without duplicates. Labels appear in output. Do not use secrets.

## Follow more than two versions

When one step has a witness on blue and the next has a witness on green,
neither track necessarily covers both. [Compare named configurations across
an explicit timeline](characterization-timelines.md) without pooling your
old and new observations.

## Use your own results

Use the native `results.json` files from existing runs. Supply each file
directly. The command does not walk directories, load modules or start tests.

```bash
pkcs11-check characterize old/results.json --save before.json
pkcs11-check characterize new/one/results.json new/two/results.json \
  --against before.json --save after.json \
  --need CKM_AES_GCM --need CKM_ECDSA --need CKM_ML_DSA
pkcs11-check characterize after.json --against before.json --requirements migration.json --output json
```

- With no `--need`, inspect recorded spellings and per-source counts. Add up
  to 12 distinct uppercase `CKM_` names to check together. Spellings are exact;
  aliases may have one numeric value. Do not count spellings as distinct
  capabilities.
- One **witness** is a single eligible summary with every required name in
  `coverage.mechanism_coverage.accepted_names`. Partial, merged and
  mixed-provenance documents, missing or inconsistent outcome counts,
  non-final or unknown completeness and absent acceptance lists are held.
  A summary can have known failures and still contain an acceptance label.
  Inspect these independently. An exit code of zero means the query ran.
- A **minimal gap** is a nonempty set of requested names not witnessed
  together, even though each smaller nonempty subset was witnessed. A gap
  of size one simply means no eligible witness was found. All gaps are in
  `--output json`. This is not a recommendation to change a cryptographic
  policy, omit a test or run a provider.
- `--against` compares the current set with a previous result or profile.
  A lost witness is a change in evidence, **not** proof of a regression.
  Check the selection, checker, reported interface, library, configuration
  and independent device identity before interpreting a change. Different
  contexts are not pooled to satisfy a joint question.
- `--save` includes **all** current sources and measured names even if a
  filter was supplied. It excludes the separate comparison input. The output
  must be a new path on a local filesystem supporting hard links. Prior
  profiles and source files are never replaced.

### Was that an unambiguous case observation?

[Inspect one case, including retries, missing phases and holds](characterization-cases.md#case-ledgers).

### Updating and checking a profile

```bash
pkcs11-check characterize after.json late/results.json --save updated.json
pkcs11-check characterize updated.json --need CKM_ECDSA --output json
```

A repeated byte-identical input is counted once. Distinct file digests are
not proof of independent trials. Arrival order does not change the stored
profile. Publication uses a same-directory temporary file, synchronizes its
contents, and links it at a new path without overwriting an existing file.
On supporting POSIX filesystems the containing directory is synchronized as
well. This is not a guarantee against power loss on every disk or platform.
If a final storage error says the profile **was created**, reopen that exact
destination with the supplied `--expect` digest before retrying. Do not treat
an orphaned `.pkcs11-check-profile-*.partial` file as a published snapshot.
If an update is interrupted, start with the previous snapshot and
add the new inputs again. A complete later report does not erase the earlier
partial source. Validate a copy with `--expect` and the independently
obtained full profile digest before relying on it. It commits to the
normalized sources, not their authors or their truth. A conflicting
projection of the same source is rejected.

The saved format is `pkcs11-check/characterization/1`. Each source retains
its file SHA-256, selected identity fields if reported, summary counts,
measured mechanism lists, and omitted-name counts. The command distinguishes
an empty list from an unreported one. A reported module-file hash identifies
file bytes, not a device, firmware, policy, selected interface or execution.
The profile drops free text, local paths and raw diagnostics. **Review it
before sharing:** names, versions, digests and counts can still identify a
system. Keep the originals for case-level investigation.

Each optional ledger entry stores SHA-256 digests of the ledger and
normalized header, reported raw-stream identity when available, declared
counts and a digest-indexed case table. Repeated phase layouts share storage.
Each occurrence is represented as `[phase, attempt, attempts_total,
shard_digest_or_null, outcome]`. Durations, diagnostics and other facets
remain in the source ledger. Hashed node or shard IDs **can be guessed** from
a known set. Do not treat the profile as anonymous.

Summary and profile inputs are bounded to 64 MiB per file, 256 MiB per load, 4,096 distinct
sources and 8,192 distinct names per source. A serialized snapshot must fit
the same single-file limit. Large input sets can be processed in batches by
passing the prior snapshot into the next invocation. Invalid JSON, unsupported
schemas, inconsistent projections, digest mismatches and write errors fail
the command (exit 2); do not rely on partial output.

Use at most 16 new `--ledger` files per invocation. Each is limited to 512
MiB, 1 MiB per physical line, one million rows, 262,144 case IDs and 1,024
rows per case. Use separate snapshots if the combined profile would exceed
64 MiB. Truncation in the middle of a JSON record is an input error. Preserve
the source; a valid ledger marked incomplete remains queryable.

## What this question cannot establish

An advertisement, attempted invocation, accepted call, clean rejection and
skipped opportunity are separate observations. A name marked accepted does
not establish which operation, parameters, message, key origin or verification
oracle applied. Co-occurrence in one summary does not prove one attempt,
session, workflow or deployment. Absence and incomplete evidence are not
refusals. This view does not certify implementations or replace case-level
evidence admission, comparison or recovery.

### Did the recorded case corpus change?

[Compare the whole recorded ledger corpus](characterization-cases.md#case-corpus).

### Can I check a saved profile against the originals?

[Check exact original bytes separately from the saved profile checksum](characterization-audit.md#source-audit).

### Were the verified case ledgers measuring the same declared collection?

[Compare the context actually reported by verified case ledgers](characterization-audit.md#ledger-context).

### A workload is one case short. Which case, and why?

[Trace every distinct blocker on a chosen source](characterization-cases.md#workload-blockers).

### What if `quality.json` survived but the original case stream did not?

[Review explicit negative-list entries without inventing positive results](characterization-cases.md#quality-only).
