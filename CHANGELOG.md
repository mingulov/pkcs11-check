# Changelog

Each entry covers the changes since the previous release on PyPI. Dates are
publication dates. Follow the links for compatibility notes and technical details.

## [0.5.0] - 2026-12-29

- **Use disposable tokens for `--destructive`, also as the second token.** Such a run can change PINs, use up PIN attempts and erase a token.
- **Start a new run and review it before you replace a baseline.** Many tests are new or stricter, so the same module can give other totals and verdicts. Some exit codes changed too.
- A list of known failures (`--expected-failures`) separates them from new ones. The exit code stays 1 while a listed test fails. `compare-results` shows what changed between two runs, also tests without a result.
- `--workers` shares a run across several tokens, and planned shards share it across CI jobs.
- `profile` measures what a module does with each mechanism and lists the wrong results. `scenario` replays sequences of calls.
- New tests find wrong results in several parts, in the same buffer, in wrapped and copied keys, and between processes. Reports name the function, the key and the request.
- A module that crashes in `C_Finalize` or while it is unloaded is tested, and the report names that step.
- PINs are hidden in reports and in the output of the module.
- `psutil` is no longer needed.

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
