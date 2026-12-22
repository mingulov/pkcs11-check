# Experimental local workers

`pkcs11-check test --workers N` and `pkcs11-check profile --workers N` limit the number of existing isolated test units that can run at once. The limit is not a PKCS#11 session count, a new shard, or a request to change a provider. The default is `1`. This is a separate experimental topic, not part of the 0.4.0 release candidate.

## When a worker can overlap

On Linux, this experiment overlaps only the bundled, audited public digest cases in `probe_public_digest.py`, `probe_sha2.py` and `probe_digest_families.py`. Give an ordinary run exact node IDs; passing a whole ordinary file does not create an authoritative child roster. A planned public Profile can reuse the raw node identities admitted by its existing plan. One parent issues and closes each wave and writes results in the original order. There is no nested plan, shared session handle, work stealing, extra provider preflight, or change to a stock shard receipt. A completed overlap does not establish that a provider supports arbitrary parallel workloads.

Use a dedicated software fixture already authorized for independent local operation. Confirm capacity for the **same** selected fixture and account for work already running and any required reserve. These values are explicit allocations, not discovery or a way to increase a known lower limit:

| Parent environment input | Meaning |
| --- | --- |
| `PKCS11_CHECK_LOCAL_WORKER_CPU_SLOTS` | CPU slots allocated to this run; a smaller observed affinity or readable CPU quota wins. |
| `PKCS11_CHECK_LOCAL_WORKER_MEMORY_SLOTS` | Number of units the operator has budgeted for memory; this is not a byte limit. |
| `PKCS11_CHECK_LOCAL_WORKER_SESSION_HEADROOM` | Spare sessions the operator can attest after reserves for this target. It is not a native capacity measurement. |

Unknown limits, an unknown selected raw slot or unavailable exact child scope keep execution serial. Public present-token index `0` and raw slot ID `0` are both valid; the existing fixture checks the selected raw identity before opening. Credentials, object writes, unreviewed cases and configurations, budgets, resume, stop-on-failure and recovery are not admitted to this worker path. Do not rely on an environment or config override to make an otherwise unidentified or shared provider suitable.

## Try exactly two public known-answer cases

The shell example assumes one confirmed, already configured module and at least two allocated worker slots under each bound. Choose a new output directory. An explicitly empty PIN ensures the public path does not inherit USER credentials.

```sh
export PKCS11_CHECK_LOCAL_WORKER_CPU_SLOTS=2
export PKCS11_CHECK_LOCAL_WORKER_MEMORY_SLOTS=2
export PKCS11_CHECK_LOCAL_WORKER_SESSION_HEADROOM=2

pkcs11-check profile --module "$MODULE" --slot 0 --interface 2.40 --pin '' \
  --isolation file --workers 2 --timeout 45 --run-dir "$OUT" \
  --target testcases/characterization/probe_public_digest.py::test_sha256_abc_single \
  --target testcases/characterization/probe_public_digest.py::test_sha256_abc_stream_1_2
pkcs11-check-report profile --report "$OUT/report.jsonl" \
  --results-json "$OUT/results.json" --selection "$OUT/profile-selection.json" --json
```

Read the reported requested and effective limit. The limit is an upper bound; a singleton or exclusive barrier still runs alone. For an existing [planned run](../../docs/ci-sharding.md), add `--workers 2` to an admitted public shard's existing `test` command only after verifying that resource's bounds. Keep its assigned plan index, runtime identity, attempt and receipt. Different servers still need separate compatible authorized fixtures and one strict merge over their original receipts.

## Interruption and rollback

A main-thread interrupt stops new overlap, lets the parent drain the owned units and preserves independently sealed earlier results. An unverified child scope, `SessionFinish`, or teardown does not enter the canonical report as a pass. Inspect the retained private unit artifact alongside the scoped incomplete disposition; keep the original attempt and do not rerun it to replace a result. This is not a general recovery mechanism or a guarantee about external shutdown signals or unsupported process trees.

To return to serial, omit `--workers` or set `--workers 1`, unset the three allocation variables, and give any independent new attempt fresh output. No change to a plan, token or provider configuration is required. Do not treat a successful receipt as general same-token compatibility.
