# Changelog

Each entry covers the changes since the previous release on PyPI. Dates are
publication dates. Follow the links for compatibility notes and technical details.

## [0.5.2] - 2027-01-02

One command for CI, a faster run on Linux, and far fewer false alarms.

- **CI:** `pkcs11-check ci` tests a module, compares it with an older report and gives one exit code. The GitHub action [p11lab/check](https://github.com/p11lab/check) uses it.
- **Several builds side by side:** `pkcs11-check-report compare`.
- **Faster:** a full run on Linux needs about a quarter less time.
- **Deviation:** texts now use this word for what was an "expected failure". It is a finding to look at.
- **Fewer false alarms:** curves, sizes and values that a module does not announce no longer count against it.
- **Many more tests:** wrong key pairs, messages, sessions, dates, mapped memory, `fork`.
- **PINs** are hidden in more encodings.

**Upgrading:** some verdicts changed, so look at your list of known failures.

[Release notes](docs/releases/0.5.2.md)

## [0.5.1] - 2026-12-30

See a whole run on one page, and test the draft of PKCS #11 3.3.

- **Report page:** `pkcs11-check-report page` shows the problems by cause, the module and its mechanisms. With `--before` it shows what changed since an older run.
- **PKCS #11 3.3 draft:** tests for KMAC, SHAKE, FrodoKEM, composite ML-KEM and ML-DSA, and more. They find by themselves what a module has.
- **More modules:** keys are now asked for in the form that a module makes.
- **Faster profile:** `profile --login once` helps where a login is slow.
- **Profile in any folder:** the pytest settings of your project no longer disturb it.
- **Fewer false alarms,** and more real faults found: wrong searches, broken return codes, missing IVs.
- **Better evidence:** each finding has the exact call that failed.

**Upgrading:** some verdicts changed, so look at your list of known failures.

[Release notes](docs/releases/0.5.1.md)

## [0.5.0] - 2026-12-29

See what your PKCS#11 module really does, and catch its memory errors.

- **Behavior profile:** `pkcs11-check profile` tries the mechanisms of your module and shows what is right, wrong or refused. Compare two versions and see only the differences.
- **Memory guards:** tests now notice when a module writes outside a buffer or changes your data. On Linux they also notice reads outside a buffer.
- **Many more tests:** post-quantum mechanisms, wrapped and copied keys, data in many parts, several processes.
- **Fewer false alarms:** many fixes, so that correct modules are not blamed.
- **Clearer reports:** a failure names the function, the key and the request. PINs are hidden.
- **Faster runs:** `--workers` uses several tokens at once.
- **Known failures:** list them with `--expected-failures`, and new ones stand out.

**Upgrading:** tests are stricter, so the same module can show new failures. Use `--destructive` only with throwaway tokens.

[Release notes](docs/releases/0.5.0.md)

## [0.3.5] - 2026-12-05

- Fixed a crash when reading nested attribute templates.
- Discovery now works with modules that expose only a function list.
- A rename map tracks changes to test names, including the split of the session cancellation test.

[Release notes](docs/releases/0.3.5.md)

## [0.3.2] - 2026-11-29

- Reports show which mechanisms the module refused and the return codes it gave.
- Resuming a run preserves earlier results if startup checks fail.
- Ctrl-C during an isolated run now returns 2, or 1 if completed tests found problems. Previously it returned 130.

[Release notes](docs/releases/0.3.2.md)

## [0.3.1] - 2026-11-24

- Fixed missing and duplicate calls in provider statistics.
- Tests now flag attribute values that the module wrote only in part.
- A wrong PIN stops the run with exit code 2.

[Release notes](docs/releases/0.3.1.md)

## [0.3.0] - 2026-11-19

- Reports count provider calls by function and return code, including calls made during setup.
- Added conformance and compatibility checks, including checks for 64-bit Windows.
- Cleanup now checks which objects belong to the test before removing them.

[Release notes](docs/releases/0.3.0.md)

## [0.2.3] - 2026-10-05

- Fixed test inputs for asynchronous calls, one-time passwords and message-mode encryption.
- Negative initialization tests now start with a fresh session so earlier calls cannot affect the result.

[Release notes](docs/releases/0.2.3.md)

## [0.2.2] - 2026-10-03

- Tests report refused setup separately so a setup error cannot look like a successful check.
- Child processes now use the requested PKCS#11 interface and report how they terminated.

[Release notes](docs/releases/0.2.2.md)

## [0.2.1] - 2026-09-25

- Use `--show-config` to see which settings took effect and `--vendor-mechanism` to register a mechanism.
- Fixed message-mode encryption setup and preserved more results when a provider exits unexpectedly.

[Release notes](docs/releases/0.2.1.md)

## [0.2.0] - 2026-09-17

- Use `--selection-manifest` to repeat an exact set of tests across batches.
- Reports flag partial runs and retain crashes that occur after the last test in a file.
- Tests skip missing functions more consistently. Expect changes in pass and failure counts.

[Release notes](docs/releases/0.2.0.md)

## [0.1.9] - 2026-08-28

- `list-tests` now reads configuration and excludes disabled tests by default. Use `--include-disabled` to see them.
- Reports distinguish errors in the test suite from module crashes. Timeouts also apply during native calls.

[Release notes](docs/releases/0.1.9.md)

## [0.1.8] - 2026-07-30

- Added macOS and FreeBSD support.
- Use `list-tests` to preview a selection and `differential` to compare results across providers.
- Reports warn when a run exercises very few operations.

[Release notes](docs/releases/0.1.8.md)

## [0.1.7] - 2026-07-16

- Added Windows support and `compare-results` for regression checks.
- Reports identify the builds and test data used and flag incomplete runs.

[Release notes](docs/releases/0.1.7.md)

## [0.1.6] - 2026-06-25

Fixed a startup error that could prevent a full test run after installation with pip or uv.

[Release notes](docs/releases/0.1.6.md)

## [0.1.5] - 2026-06-25

Tests can use provisioned keys on modules that cannot generate them.
Key provisioning is opt-in and disabled by default.

[Release notes](docs/releases/0.1.5.md)

## [0.1.4] - 2026-06-17

- Added Python 3.12 support.
- Tests can check signatures from signing-only modules and detect changes to operation parameters.

[Release notes](docs/releases/0.1.4.md)

## [0.1.3] - 2026-06-06

- Use `doctor` to diagnose module, slot and login problems.
- Select long tests with `--only-slow` or leave them out with `--skip-slow`.
- Vector tests run faster on providers with slow logins. Processing large reports uses less memory.

[Release notes](docs/releases/0.1.3.md)

## [0.1.1] - 2026-05-27

Made verdicts more consistent across providers and corrected several Wycheproof test inputs.

[Release notes](docs/releases/0.1.1.md)

## [0.1.0] - 2026-05-15

First public release. Run PKCS#11 tests from the command line or use the pytest plugin.
Each test file runs in a separate process so testing can continue after a module crash.

[Release notes](docs/releases/0.1.0.md)
