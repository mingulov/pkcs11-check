# Developer Guide for PKCS#11 providers

Use this guide when you are implementing a module, bringing up a new
backend or deciding whether a change is ready for users. You will build a
small capability table, save a repeatable test run and compare two builds.

For a fresh software token, start with the [SoftHSM2 walkthrough](getting-started-softhsm2.md).
For work on the test framework itself, see [Writing new tests](architecture.md#writing-new-tests).

## 1. Define the behavior you promise

Start with a workflow your application needs. A signing token might need
to sign with an existing key and have a separate application verify the
signature. It may have no use for key import. Record the target interface,
mechanism, parameters, key origin, permissions and expected result before
you test. Check the requirements of any standard profile you claim.

Here is an example of a release note for a small module. The entries are
illustrative. Each row makes a claim you can check separately.

| Question | Evidence | What you can say |
| --- | --- | --- |
| Does the slot list SHA-256? | Inventory lists `CKM_SHA256` | Advertised on this slot |
| Does one-shot digest work? | Digest of `abc` matches the SHA-256 reference | Verified for that input and path |
| Does streaming work? | Setup failed before the first update | Unmeasured, with the setup error retained |
| Can our application use it? | No application run was made | Integration still needs a check |

Add a row for each workflow you rely on. Document optional features outside
your scope separately from failures of features you promise. Keep unsupported,
refused, untested and incorrect results distinct.

## 2. Identify the module and token

Use a dedicated disposable test instance with test keys. Ordinary tests may
create persistent objects even without `--destructive`. Cleanup can fail.
Read the [shared HSM guidance](commands.md#shared-or-network-hsms) before
using a network service. Record which backend a proxy reaches.

The shell examples use commands from this source revision. Check the installed
version and help first. From a source checkout, run `uv sync` and prefix both
executables with `uv run`. Keep the same shell for the commands below.

```sh
pkcs11-check --version
pkcs11-check --help
pkcs11-check compare-results --help
pkcs11-check-report --help
```

Step 5 uses the JSON output of `compare-results`. If its help does not
list `--output`, switch to a checkout that supports it before recording
either run. Use the same checker for both builds.

```sh
MODULE=/absolute/path/to/your/test-module.so
pkcs11-check info --module "$MODULE"
```

Choose the zero-based **index** in the list of slots with a token present.
The provider's slot ID can differ. The examples use index zero. Check it
again after replacing a module or reconnecting a token.

```sh
SLOT=0
(unset P11TEST_PIN; pkcs11-check doctor --module "$MODULE" --slot "$SLOT")
```

This diagnostic leaves login unchecked. If your test needs login, confirm
the target first and supply its test USER PIN through your environment's
secret manager as `P11TEST_PIN`. A PIN supplied to `doctor` triggers a login
attempt. Avoid guessing PINs. Review [configuration precedence](configuration.md)
and do not include credentials in a report or issue.

## 3. Measure a first public sample

Preview the selected measurements without loading a provider. Then run
them with an explicit empty PIN and a new output directory. Skip this step
if your installed version does not offer `profile`.

```sh
pkcs11-check profile --quick --list
pkcs11-check profile --quick --module "$MODULE" --slot "$SLOT" --pin '' \
    --run-dir first-profile
```

Check the command's exit status. Read the saved files offline and keep the
whole directory together, including `case-nodeids.txt`.

```sh
pkcs11-check-report profile --report first-profile/report.jsonl \
    --results-json first-profile/results.json \
    --selection first-profile/profile-selection.json
```

Use the two SHA-256 cases to fill in the example table. Look for
`test_sha256_abc_single` (one call with `abc`) and
`test_sha256_abc_stream_1_2` (updates with `a` and `bc`). Check whether
each result was actually compared with the reference. If your token
only signs, a skipped digest case tells you nothing about signing.

A bounded sample can leave most of your API unmeasured. An inventory may
survive a failed start. If the summary is missing, follow the
[Profile guide](profile.md) to inspect partial evidence. Do not count
discovery records as passed tests.

## 4. Save an ordinary test run

Choose an operation your module offers. This example continues with SHA-256
and checks the digest of an empty message against an independent reference.
It uses a read/write session even without login. If your module refuses that
with `CKR_TOKEN_WRITE_PROTECTED`, the run uses read-only sessions and skips the
tests that need to write to the token. See
[A write-protected token](interpreting-results.md#a-write-protected-token).

The broader `--marker smoke` selection covers more operations. On a small module,
tests for missing mechanisms are skipped. See [Interpreting results](interpreting-results.md).

Use a fresh directory for each build. Preview with the actual module and
check that the list contains the intended case. Stop if collection fails
or the selection is empty.

```sh
RUN=baseline
MATCH=test_sha256_empty_data
mkdir "$RUN" && (
    pkcs11-check list-tests --module "$MODULE" --slot "$SLOT" --match "$MATCH" \
        > "$RUN/preview.tmp" || exit 1
    test -s "$RUN/preview.tmp" || exit 1
    mv "$RUN/preview.tmp" "$RUN/selected.txt" && cat "$RUN/selected.txt"
)
```

The explicit empty USER PIN overrides an inherited `P11TEST_PIN` for this
run. For a test that requires login, confirm the token, set its test USER
PIN through your secret manager and omit `--pin ''` from the test command.
Keep the exit status even if a report can still be generated.

```sh
test -s "$RUN/selected.txt" && test ! -e "$RUN/test.exit" && (
    status=0
    pkcs11-check test --module "$MODULE" --slot "$SLOT" --pin '' --match "$MATCH" \
        --state-file "$RUN/state.json" --policy-file "$RUN/policy.json" \
        --output json --output-file "$RUN/results.json" || status=$?
    printf '%s\n' "$status" > "$RUN/test.exit"
    exit "$status"
)
```

If both files exist from this run, group the observations for review.
Never reuse an earlier report after a failed start.

```sh
pkcs11-check-report --report-log "$RUN/report.jsonl" \
    --results-json "$RUN/results.json" --provider "$RUN" --out "$RUN/findings"
```

Start with `baseline/findings/baseline.md`. Trace a group back to the
individual setup, call and teardown records in `report.jsonl`. Use
`results.json` for the summary, `quality.json` for run warnings and
`coverage.json` for mechanism coverage when available.

### Decide what to investigate

| You see | Check next |
| --- | --- |
| Many deviations for one curve | Group by mechanism, curve, operation and return code. Check the module's documented limits and the requested parameters. |
| A passing case with a policy refusal | Check which assertion passed. A correct refusal does not establish that the requested operation produced output. |
| A successful key import followed by an untested operation | Record setup separately. Find the first missing phase and retain its reason. |
| Correct output with a cleanup failure | Keep both observations. Inspect the disposable environment before reusing it. |
| A wrong value or a crash | Preserve the exact build, test ID, phase, parameters safe to share and original status. Review the expectation and the implementation. |

See [Interpreting results](interpreting-results.md) for classifications
and incomplete coverage. Expand coverage with [marker selection](commands.md#test-profiles-marker-selection)
and relevant known-answer tests. Check `pkcs11-check fetch-data --status`
before comparing runs that depend on downloaded data. A skipped placeholder
cannot verify a vector.

## 5. Review a release or migration

Use the candidate build with an equivalent fresh token. Repeat inventory,
selection and the previous run and report commands with `RUN=candidate`
instead of `RUN=baseline`. Keep the checker version, interface, policy,
test data, selection and platform fixed where possible. Record any differences,
including a changed backend behind the same client library.

```sh
diff -u baseline/selected.txt candidate/selected.txt
pkcs11-check compare-results baseline/results.json candidate/results.json --output json
```

Read both original exit statuses and both reports. Look for
`verdict` equal to `no-regressions` **and** `incomplete` equal to `false`.
An incomplete comparison can exit successfully. `compare-results` lists
tests that disappeared (`missing_tests` in JSON) without failing for them,
and needs the `report.jsonl` of both runs to name them. With `--require-complete`
it ends with exit code 4 in these cases. Check
the preview in `selected.txt` against the call records in `report.jsonl`
for each build. A listed case may never reach the operation. For vector
tests, compare the input IDs and the outputs actually checked.

When both runs produced coverage files, check lost mechanism coverage too.

```sh
pkcs11-check compare-coverage baseline/coverage.json candidate/coverage.json --fail-on-loss
```

In CI, keep the artifacts even on failure. Compare against a reviewed
baseline and document any change to the expected behavior. See the
[automation contract](integration-contract.md) and [CI guide](ci-sharding.md).

## 6. Publish a useful support statement

For each promised workflow, give the tested module build, backend, interface,
parameters, reference used, result and remaining limits. Include the date,
checker version, corpus revision and a short explanation of missing evidence.
Keep private identifiers and raw logs out of public notes.

For comparisons across implementations, report the common cases and each
provider's additional coverage separately. Count builds, backends and distinct
implementations separately. A wrapper can expose the same underlying module
twice. Repeat the workflow with the actual application before claiming
application compatibility. A passing test run alone cannot certify a module.
