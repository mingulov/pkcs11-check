# Planned sharding in CI

`pkcs11-check` can split one test run across independent CI jobs and
merge the results strictly: every shard directory carries an
execution-bound receipt, and the merge validates receipts against the
plan before publishing anything. This page is the operator contract;
`examples/ci/` holds copy-paste pipelines for GitHub Actions and
GitLab CI.

## Shape

1. **Plan once** (any job): fetch the corpus first
   (`pkcs11-check fetch-data all` -- planning refuses without a corpus
   receipt), then `pkcs11-check plan-shards --module … 
   --runtime-equivalence-sha256 …` (the runtime-equivalence flag is
   required) writes a plan directory (`plan.json` plus receipt).
   Publish both the plan and the exact prepared corpus. Workers
   restore this snapshot; do not fetch the inputs independently.
2. **Execute shards** (one disposable worker per shard):
   `pkcs11-check test --module … --shard-plan PLAN_DIR --shard-index N
   --shard-attempt-id ID --shard-resource-id RESOURCE
   --runtime-equivalence-sha256 HEX --isolation file --output json
   --output-file ATTEMPT_DIR/results.json`.
   Each worker writes a self-contained attempt directory (receipt,
   results, report, outcomes, diagnostics, counters). **Upload the
   attempt directory unconditionally** (`if: always()` /
   `when: always`) -- partial evidence is the point; a worker that
   dies mid-shard still leaves a started receipt. A worker killed
   before its started receipt leaves only guard lock files: the
   upload keeps that directory for troubleshooting, but merge
   consumes receipt-bearing directories only, so the shard counts
   as missing (salvage).
3. **Merge** (one job, runs even when workers failed):
   `pkcs11-check merge-shards --plan PLAN_DIR SHARD_DIR…
   --output MERGED_DIR` (`--plan` takes the bundle directory or the
   `plan.json` inside it; a lone copied `plan.json` without its
   bundle refuses). Publication is staged and failure-preserving: a
   refused merge leaves any previous merged bundle byte-identical
   (the final swap has a brief absent instant).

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

The per-shard disposition (state, terminal reason, public exit
class, worker exit code, included/excluded with reason) is recorded
in `shards.plan` in the merged `results.json`. Supplied directories
without a receipt are foreign (exit 2), never silently dropped.

Legacy `merge-shards` without `--plan` keeps working for legacy
shard directories and refuses receipt-bearing planned directories
with exit 2 -- planned evidence must go through the strict path.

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
  might log secrets.
- The plan binds the module SHA-256, corpus receipt, product tree,
  and the full node roster; a merge against a different plan than
  the workers executed refuses.
- Merge output aliasing a shard dir or the plan dir is refused, as
  is publishing over a populated non-bundle directory.

## Examples

- `examples/ci/github-actions.yml` -- plan job, matrix workers with
  unconditional artifact upload, merge job that always runs.
- `examples/ci/gitlab-ci.yml` -- the same shape with stages and
  `parallel:matrix`.
