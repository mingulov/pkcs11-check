# Verify original artifacts and understand their reported scope

Use this when you need to check where a saved projection could have come from. To build or update a profile, see the [main guide](characterization.md).

<a id="source-audit"></a>

### Can I check a saved profile against the originals?

A profile digest checks the saved projection against itself or a trusted digest
you already know. It cannot prove the projection is what an original report
actually contained. To perform that separate check, supply the saved profile
and original artifacts explicitly:

```bash
pkcs11-check characterize saved.json \
  --verify-report run/results.json --verify-ledger run/ledger.jsonl --output json
```

Auditing reads each supplied file as its declared type. It hashes the original
bytes, independently recomputes the allowed projection, and checks both
against the profile. It does not interpret paths embedded in input, run a
provider, import extra files, rewrite the profile, or make a held observation
eligible. For a ledger, the original here is the **exported v1 ledger**; this
mode does not replay the earlier pytest event stream or verify that the export
was faithful to it. To pin the snapshot itself, add `--expect SAVED_DIGEST`.

- Exit **0**: every expected source matched exactly and every supplied input
  matched. Duplicate copies of a verified artifact are not additional witnesses.
- Exit **1**: the audit ran but evidence was missing, mismatched, unreadable,
  or extra. JSON retains successful and unsuccessful comparisons. Each input
  has a type and one-based index within that type; paths are not emitted.
  `unmatched_expected` lists expected sources not recognized among admitted
  inputs. `all_expected_matched` can be true even with an unrelated extra
  file; the stricter `all_verified` is then false.
- Exit **2**: the snapshot, digest pin, or command was invalid.

An original may have the expected byte digest yet yield different retained
facts. `different_fields` lists the differing fields, not private values.
One narrow case is consistent with the older rule that retained only dotted
numeric checker versions; it is **not** labeled an exact match and does not
prove which projector ran. Other projection differences are not attributed
to tampering, an upgrade, or a provider. Neither a hash nor an exact
reproduction here is a signature. Keep the originals and prior snapshots.

<a id="ledger-context"></a>

### Were the verified case ledgers measuring the same declared collection?

A retained case ID does not guarantee unchanged test code. For example, two
ledgers may show the same passed case triplet and report the same planned
collection hash, yet report **different checker revisions**. On a saved
profile containing both, supply both exports with `--verify-ledger`. The
`verified_ledger_context` result compares only distinct **exactly reproduced**
ledgers. The profile format and digest are unchanged.

For each of the reported checker revision, test corpus, disabled set, and
planned collection identifiers, the audit groups the **ledger digests** by
equality of the reported value. Raw revision values, lane names and free text
are not emitted. A checker revision must be full lowercase hex (40 or 64
digits); the other three fingerprints must be 64 lowercase hex digits. Blank,
all-zero, short or unrecognized values remain unknown. `different` requires
two distinct usable values; `same_reported_value` requires two or more
verified ledgers, all with the same usable value. With only one verified
ledger or some missing values, the report says so.

Check `verified_ledgers` against `expected_ledgers` before generalizing.
A common reported identifier is not an authenticated revision or proof of
equivalent test semantics. Positive planned counts are displayed separately;
zero is ambiguous with unspecified, negative is invalid. No count is divided
by another to invent test coverage or membership in a plan.

## Do these raw event streams match the archived ledger claims?

```console
pkcs11-check characterize saved.json --verify-ledger lane-a.jsonl --verify-ledger lane-b.jsonl \
    --verify-stream archive-x/report.jsonl --verify-stream archive-y/report.jsonl --output json
```

You do not need to guess which file goes with which ledger. Each supplied file's SHA-256 and exact byte count are compared with the claims in **all exactly reproduced** ledger headers. A shared stream can be claimed by multiple exports; identical phase outcomes or case IDs do not identify a match. Missing originals, extra files, byte-count conflicts and absent claims remain visible. Exit status is nonzero for partial or inconsistent evidence. You may supply at most 16 regular files up to 512 MiB each.

This is a byte-identity check, **not an event replay or a signature**. A ledger can make a false claim or contain facts not derived from those bytes. For a standard unannotated export, a stronger local check is to run `evidence-export` on the original stream **to a new destination**, then audit that reconstructed ledger against the saved profile using `--verify-ledger`. Differing export settings or revisions can change the ledger bytes; do not silently substitute one or change a stored profile.

## Why does the raw report show a failure but the policy shows none remaining?

A native results file may contain an optional `expected_failures` block. Supply the original with `--verify-report`. An exactly reproduced summary reports the raw failed and xfailed counts, review status, counts by decision, and the separate remaining totals. A reviewed arithmetic match means only that subtracting the listed expected failures yields those remaining totals. It does not show that the underlying policy or classifications were correct. An unverified reviewer supplies no usable reduction; missing counts are not zeroes. The original failures and the saved profile are unchanged. The audit’s exit status is about the requested artifact checks, not a pass/fail decision on policy correctness; inspect `counts_reconcile` separately.

When you also supply `--verify-ledger` and `--verify-stream`, the audit can show whether the optional review's reported raw digest identifies the same supplied bytes claimed by a verified ledger with the matching byte count. That is a link between **claims about bytes**, not proof of policy correctness, common deployment or independent executions. The audit never imports policy notes or emits case names from the review. Older reports without this block simply have no such pointer.

## Can I read the files while a run is still in progress?

An unfinished run and an actively changing file are different. A stable report or ledger can still contain useful incomplete observations and stays marked as such. When capturing an original or snapshot, the reader uses one regular-file descriptor and rejects a detectable change in its size or timestamps during that read. It does not lock or interrupt the writer. Retry from a stable copy; no provider rerun is necessary. A digest covers the bytes read and is not a filesystem-wide atomic snapshot or proof of a quiet writer.

## Can I reuse a historical matrix if the original case records are gone?

Yes, as evidence of **reported counts**, not of which cases ran. If the file contains a `generated_at` date and a `records` list with target labels and outcome summaries, ask about it directly. No reference in the file is opened.

```console
pkcs11-check characterize --matrix older.json --matrix newer.json
pkcs11-check characterize --matrix older.json --matrix newer.json --matrix-target example-target --output json
```

Each original file is identified by its exact byte digest; each row keeps its one-based ordinal. Exact duplicate input bytes count once, but two distinct rows with the same label and counts are *not* merged. A reference can be reused with different counts, and the same counts can appear under different references. JSON shows both kinds of groups with their row addresses. Each shared-reference group distinguishes counters with genuinely different reported numbers from fields missing on some rows; an absent field is not a recorded zero. Target labels and artifact-reference strings are represented by SHA-256 digests, not authenticated provider identities or hashes of the referenced file. Guessable labels are not anonymous.

For example, one aggregate can report two failures and estimate zero failures after a fix. The view keeps **two reported failures** and the **estimate of zero** in separate fields. Missing outcomes are not zero, and nested `child_crash` / `child_timeout` diagnostics are not added a second time when checking the total. If the reported outcome counts add up, that checks arithmetic only. Generation date need not be the reported sweep date. A slot number or scope label comes from that row, not from the machine reading the archive.

A missing or invalid document and an unrecognized or inconsistent row remain listed; valid neighbors are still shown. The filter narrows the rows on display, not which input errors affect the exit status. Exit 1 signals partial input. Use at most 16 regular files of 4 MiB each and 1,024 records per file. This mode does not produce a native profile, infer a per-case outcome, sum counts into a pass rate or claim how many independent runs took place.

The row’s optional `shards`, `units`, and `file_skipped_units` counts describe recorded work, not individual case outcomes. A matrix can report zero entirely skipped files and still list many skipped cases; another can report several skipped files without giving a total unit count. Neither row supplies a percentage of the corpus tested. A recorded `ckr_operation_active_failures` count remains a separate diagnostic and is never added to or subtracted from the ordinary failure count.
