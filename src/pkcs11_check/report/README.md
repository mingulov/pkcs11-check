# pkcs11_check.report - per-provider classification reports

Rolls the **at-source classifications** emitted by the test suite (see
[`pkcs11_check.classification`](../classification.py) and
[docs/architecture.md](../../../docs/architecture.md) "At-source test-outcome classification") up into
human-readable, severity-first conformance reports - one per provider, plus cross-provider
correlation when several providers are passed.

## Pipeline

```
report.jsonl + results.json
        │  extract.py   group findings on a readable key
        ▼
   groups[]
        │  correlate.py (enrich)  add category/routing + caveats from known-issue text
        │  correlate.py (correlate)  find universal themes across providers
        ▼
   render.py   compact severity-first markdown
        │  __main__.py   CLI: read inputs, write the output files
        ▼
<provider>.md / .fail.md / .xfail.md / .jsonl  (+ _index.md / _universal.md)
```

- **extract** (`extract.py`) - reads the pytest report log, pulls each call-phase report's
  `pkcs11_classification` finding list out of `user_properties`, folds in runner-side crash
  findings, and groups them on a *readable* tuple key (no hashes):
  `(test_file, reason, kind, mechanism, operation, expected_ckr, actual_ckr)`. Each group keeps a
  `count`, sample `nodeids`, sorted unique `vector_ids` (capped with a `+N` overflow marker),
  `sources`, every different text of its findings (`texts`, see "Texts of a group") and
  first-member metadata. Group counts are classification
  occurrences, not unique cases: case status comes from the logical
  reducer over raw phase records, so the two totals legitimately differ
  (a deviation from a pytest marker has no classification; a teardown deviation classifies
  after a passing call).
- **render** (`render.py`) - emits the compact provider markdown: a line with the numbers of
  tests as in `results.json`, a line with the numbers of records (a test can have several; every
  other number in the report counts records), crash and fail
  sections with the different texts of each group, ordered by severity (`🔴 CRITICAL` → `🟠 HIGH` → `🟡 MEDIUM` → `⚪ LOW`) grouped within
  each by finding `kind` keyword (crypto/policy/lifecycle/metadata), a `🟡 deviations`
  section (for each reason of a deviation the 15 most frequent functions, mechanisms and return codes with
  one test each; all of them are in `<provider>.xfail.md`), and `⚪`
  one-liners for sanctioned-refusal compliance and the number of records without a reason code;
  the details of those records are in the fail sections.
- **correlate** (`correlate.py`) - `enrich()` annotates each group in place with a triage
  `category` / `routing` (provider fails map to `PROVIDER_BUG`/`PROVIDER_REPORT`; a failure
  without a reason code maps to `CLASSIFICATION_MIGRATION`/`MANUAL_REVIEW` and an incomplete probe
  to `UNRESOLVED_ATTRIBUTION`/`EVIDENCE_RERUN`, both still count as failures; deviations map to routes for their reason; passes map to
  `OBSERVATION`/`NO_ACTION`; harness errors map to
  `HARNESS_OR_UNMIGRATED`/`HARNESS_FIX`; a known-issue match maps to `KNOWN_ISSUE`)
  and flags the soft-token padding-oracle caveat. `correlate()` finds *universal themes* - the same
  `(reason, kind, mechanism)` signature seen across two or more providers - plus single-provider
  *outliers*.
- **CLI** (`__main__.py`) - `pkcs11-check-report` (also `python -m pkcs11_check.report`); flags and
  usage in [docs/commands.md](../../../docs/commands.md) "Per-provider classification report".

## Texts of a group

A group can hold different faults: tests that record no function or mechanism share one group.
So a group lists every different text of its findings, the most frequent first.

Two texts are the same if they differ only in values: a number that stands alone (a size, a
handle, a position), bytes, a hex string of 16 digits or more, or the number of a test case
(`tc12`). The first text is shown as the example, with the number of findings, and with the words
"and other numbers" if another one had other values. A number that belongs to a name keeps texts
apart (`AES-128` and `AES-256`, `SHA3_256`, the name of a vector file), and so does a hex number
of eight digits, because a return code without a name is written like that. The text is the
`summary` of the finding; for a failed test without a reason code it is the first line of its
message, for a crash the message with the function that was called.

`<provider>.md` shows the 5 most frequent texts of a group, each with one test and the number of
other tests, then how many texts are left out. A group with 6 texts is shown in full.
`<provider>.fail.md` has all texts. There an entry names one test of each test function, with
the number of its cases, so that each of them can be repeated.

In `<provider>.jsonl` the list is `texts`: `text`, `count`, `tests` (`nodeid`, `cases`), and
`other_numbers` (`true`) if `text` stands for others with other values. The groups and their
other fields do not depend on it: the comparison of several modules uses `reason`, `kind` and
`mechanism`.

An arrow (`->`) in the report says what to do with a record. It stands for the field `routing`.

## Record schema

Each finding is one serialized `pkcs11_check.classification.Classification` (`schema: 1`):

| field | meaning |
|---|---|
| `reason` | one of the 10 reasons (`wrong_result`, `accepted_invalid`, `self_contradiction`, `oracle`, `crash`, `not_operational`, `nonspec_reject`, `honest_deviation`, `undeclared_capability`, `sanctioned_refusal`), or a failure that is not a verdict about the module: `probe_incomplete` (the measurement is missing), `harness_error` (a fault of pkcs11-check, not counted for the provider) and `unclassified` (no reason code; it counts as a failure and also separately) |
| `outcome` | `pass` / `xfail` / `fail`, derived from `reason` |
| `severity` | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `INFO`, derived from `(reason, kind)` |
| `kind` | `crypto`=A / `policy`=B / `lifecycle`=C / `metadata`=D (or `null`) |
| `label`, `summary` | human-readable identifier and one-line description |
| `operation`, `mechanism` | PKCS#11 function and mechanism, when known |
| `expected_ckr`, `actual_ckr` | CKR names (resolved from codes) for negative ops |
| `spec_ref` | OASIS PKCS#11 v3.2 reference from `pkcs11_check.spec_refs.lookup` (never fabricated) |
| `source`, `vector_id` | test-vector provenance (e.g. Wycheproof/ACVP id) |
| `detail` | optional structured extras (e.g. crash signal/returncode) |

Crash findings are not emitted in-test (the process is dead); they are built runner/report-side by
`pkcs11_check.core.file_runner.crash_classification` from `results.json` and have the same shape.

## Output files

- `<provider>.md` - compact, severity-first markdown (the report).
- `<provider>.fail.md` - every different text of the failures and crashes, with a count and tests.
- `<provider>.xfail.md` - every deviation by reason, function, mechanism and return code,
  with a count and one test.
- `<provider>.jsonl` - one enriched group per line (machine-readable backing data).
- `_index.md` - counts of tests per provider (of records without `--results-json`) + top universal themes + links (multi-provider only).
- `_universal.md` - full cross-provider correlation (universal themes + outliers) (multi-provider
  only).
