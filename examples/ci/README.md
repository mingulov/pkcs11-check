# Planned runs with pkcs11-check

Use the [sharding contract](../../docs/ci-sharding.md) for runner setup,
capability matching, corpus transfer, and merge exit codes. The [GitHub
Actions](github-actions.yml) and [GitLab CI](gitlab-ci.yml) files are
pipeline examples, not active workflows in this repository.

## Choose one version

Set `P11CHECK_VERSION` to an exact version that supports planned sharding
in GitHub repository variables or GitLab CI/CD variables. Use the same
build for planning, execution and merging. The pipeline examples install
from PyPI. Use `0.5.0` once published. The 0.4.x builds are unavailable there.

For a local rehearsal, install the candidate separately, set `CHECKER`
to its absolute executable path and set `P11CHECK_VERSION` to its exact
version (for example, `0.5.0rc1`). The launcher checks both the executable
and the plan against this value.

## Two or three independent test instances on one Linux host

`run-local-shards.py` is a standard-library example for the built-in
ACVP HMAC known-answer selection on file-backed SoftHSM2. Run it with
Python 3.12 or newer and the selected `pkcs11-check` entry point in a
clean virtual environment.
The script creates no token or provider configuration and downloads
nothing. Its checks exercise the installed CLI with provider-free
fixtures. Native admission remains the stock CLI’s decision.

Before running it:

- Prepare two or three **disposable, independently owned** test
  instances with equivalent builds, dependencies, effective capabilities
  and fixture state. Give each a separate, ready file-backed SoftHSM2
  configuration containing only `directories.tokendir` (a plain absolute
  POSIX path) and `objectstore.backend = file`. Use separate lines for
  comments, not inline comments or quoted paths. Keep
  the configurations and stores private and owned by the caller. Confirm
  that no other process or runner is using the backing stores. Different
  names, processes, slot numbers or PINs do not establish independence.
  The script's directory leases cover only cooperating invocations on the
  same host. The caller must attest the remaining resource facts.
- Prepare the complete pinned public corpus once using the documented
  prepare step. Give the script that existing, unchanged `--data-dir`
  and the trusted exact snapshot digest as `--expect-receipt`. A fresh
  fetch on each worker is not the same input. Keep the requested output
  in an existing private parent directory outside the corpus and stores.
  The output directory must not exist yet. Do not edit the configurations
  or stores during the run.
- Record the runtime equivalence of the approved instances separately.
  Supply the SHA-256 of that record as `--runtime-equivalence-sha256`, not
  the module's file hash. Set any USER PINs outside the command, in
  the named environment variables; use `-` for a resource with no PIN.
  Do not put credentials in the config, output names or shell command.

```sh
python3 examples/ci/run-local-shards.py \
  --checker "$CHECKER" --checker-version "$P11CHECK_VERSION" --module "$MODULE" \
  --data-dir "$CORPUS" --expect-receipt "$SNAPSHOT_SHA256" \
  --runtime-equivalence-sha256 "$RUNTIME_SHA256" \
  --match test_acvp_hmac --max-admitted "$CASE_LIMIT" \
  --resource left "$LEFT_SOFTHSM2_CONF" LEFT_PIN \
  --resource right "$RIGHT_SOFTHSM2_CONF" RIGHT_PIN \
  --confirm-independent-disposable --max-active 2 --timeout 900 \
  --out "$FRESH_OUTPUT"
```

The two processes each select token-present ordinal **0** of their own
instance, not two slots or sessions on one token. `--max-active` caps
simultaneous shard processes. Leaving it at one runs the same assignments
consecutively, which is useful when comparing launch overhead. For a third
instance, add one resource and set the cap to no more than three. Use a
budget that fits host memory and CPU; the example does not select a width
or retry after a refusal.

The output keeps the verified plan, issued attempt records, available
worker artifacts and exits, a receipt expectation index, and the strict
merge bundle with case JUnit. For PIN-enabled workers, the example does
not record their extra console stream. An early refusal can therefore
leave a status but no provider diagnostic. Keep all retained artifacts
private: provider output can be sensitive even when the receipt itself
contains only hashes.
The merge accepts vector checks only from a run without any deviation. If
the module refuses some HMAC keys (often the short ones), the workers end
with 0 and the launcher with 1. `reduction/stdout` in the output directory
then says `vector-checks: unaccepted`, and the merged summary lists the
expected failures. This is a finding about the module, not a failed setup.
Check the launcher exit **and** the merged summary. An incomplete result
lists missing work rather than treating it as a pass. A stop with
unconfirmed cleanup means the instance should not be used again until
its operator confirms that the original work is no longer active. Do
not replace failed attempts or edit receipts to obtain a clean merge.

## One resource, or separate hosts

With one approved test resource, including a one-slot provider, do not
use this launcher. Select that resource configuration in the ordinary
environment and use the existing serial command. If the test resource
needs a USER PIN, use the usual `P11TEST_PIN` environment variable rather
than the launcher’s per-resource variable names.

```sh
PKCS11_CHECK_DATA_DIR="$CORPUS" SOFTHSM2_CONF="$SOFTHSM2_CONF" \
  "$CHECKER" test --module "$MODULE" --slot 0 --isolation file \
    --match test_acvp_hmac --output json --output-file "$SERIAL_RESULTS"
```

For one equivalent resource on each of two hosts, use the same sharding
commands as the CI examples: prepare and verify inputs, create one plan,
assign one index per host, and strictly merge once using the original
bundle and controller-owned receipt expectations. This example does not
route work to remote hosts, add a second level of workers or change how
PKCS#11 sessions are opened.
