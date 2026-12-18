# Characterize a trusted PKCS#11 module

## Run the dedicated measurements

```sh
pkcs11-check characterize --list
pkcs11-check characterize --module /path/to/your/provider.so --slot 0 --run-dir first-run
```

The first command lists dedicated cases without loading a provider. Run the second
only with a trusted, authorized disposable software token, its normal configuration
(such as `SOFTHSM2_CONF` for SoftHSM), and a present-token slot **index**. Do not
initialize an existing token to try this. Native process isolation helps contain
worker crashes, but does not sandbox a module. `--isolation auto|file|test` selects
the existing runner's isolation mode; `--timeout` is a per-test timeout in seconds,
not a whole-run budget. Platform support follows the native loader and runner.
This does not qualify hardware tokens or every supported platform.

The suite measures selected public one-shot and multipart digest vectors,
mechanism metadata, public session metadata, and a bounded random-byte request
where advertised. The dedicated tests request serial read-only sessions without
logging in or creating, enumerating, or changing token objects. A missing
prerequisite can skip a case; that says the operation was **not measured**, not
that it is unsupported. Module initialization and native metadata collection
still occur. No historical inputs, separate scheduler, or external provisioning
or recovery commands are used.

## Preview the separate disposable suite

```sh
pkcs11-check characterize --disposable --list
```

This is a provider-free preview of separately scoped cases, not an execution
command. The default `--list` does not include them. A checkout without packaged
disposable probes reports that the preview is empty. The runner does not admit
a disposable run or create session objects; direct pytest selection also skips
this suite before fixture setup. This command does not install providers,
provision tokens, or manage a provider runtime.

## Open the profile without loading the module

```sh
pkcs11-check-report characterize --report first-run/report.jsonl --results-json first-run/results.json
pkcs11-check-report characterize --report first-run/report.jsonl \
  --results-json first-run/results.json --json > first-run-profile.json
```

Use the separate reporter on the original raw log. The native run command does
not generate the comparison matrix. The reporter consumes the current run's
`pkcs11_characterization_v2` properties recorded in call-phase records and reports
collection status, exact input tuples, observed behavior, and recorded oracle
comparisons separately. A cleanly measured mismatch or explicit refusal can be
`passed` in pytest and still appear as `mismatch` or `refused` in the profile.
Crashes, timeouts, and missing evidence never imply unsupported behavior.
The reporter may still show a call that was written before an interruption or
cleanup failure.

The runner creates a new directory and refuses to overwrite an existing one.
Keep its `case-nodeids.txt`, raw `report.jsonl`, and native `results.json` where
present, along with `state.json` and `policy.json` if written. Keep these files
private if they identify a provider or deployment. The machine-readable profile
above is emitted to stdout and saved only by the explicit shell redirection.

The optional `--results-json` companion adds an independent breakdown of recorded
C-function entries and returns by native bucket and module. Omit it if the summary
was not written. Native `results.json` contains native outcomes and counters, not
the external v2 profile. Counts can include initialization, setup, cleanup and
retries; an entry may have no recorded return. They are not observation counts
or proof of support. For example, a measured multipart digest can make several
native calls while contributing one comparison to the external report. Keep
results and derived profiles private if the operation mix is sensitive.

A nonzero native exit does not erase raw observations that were already
written. Inspect the raw log when it exists even if the native command did not
finish successfully. A zero reporter exit means the report was generated,
not that the provider conformed or that the native run completed. For multiple
inputs, exact comparison rules, and merged logs, see the
[reporter guide](characterization-reporter.md).

## Extending the suite

Put dedicated pytest test functions in `pkcs11_check/testcases/characterization/probe_*.py`.
They reuse native fixtures, operation recipes, isolation, and reporting. The
frontend selects **only the dedicated files**; the normal package test sweep
does not discover these probes. Do not import or alias ordinary conformance
test functions. Emit the versioned property at the point where behavior is
reliably observed, without recording secrets. Add execution evidence before
describing a new case as validated against a provider.
