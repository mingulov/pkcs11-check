# Changelog

Each entry covers the changes since the previous release on PyPI. Dates are
publication dates. Follow the links for compatibility notes and technical details.

## [0.5.0] - 2026-12-29

pkcs11-check calls a PKCS#11 module as an application does and shows what works, what is wrong and what is missing. This version adds two big things, **behavior profiles** and **memory guards**, many new tests, and more than 220 merged pull requests with fixes since 0.3.5.

### Behavior profile: see what a module really does

A module lists its mechanisms. The new command `profile` tries them, for each use, and compares the results with independent answers. In one to three minutes for most software modules you see what is right, what is wrong, and what is refused with which return code:

```text
$ pkcs11-check profile --disposable --module ./my-module.so --slot 0 --run-dir my-module

Pairs of a mechanism and an operation: 206 measured, 180 right by an independent check, 1 right by a weaker check only, 1 wrong, 26 refused or rejected
Wrong results
  CKM_AES_CBC CKF_WRAP: 1 wrong, 0 right
```

- Compare two versions of a module, or two modules, and see only the differences.
- See which way a module goes where the standard permits more than one, for example the padding of `CKM_AES_KEY_WRAP_PAD`.
- Compare the profile with the operations that your application needs.

### Memory guards: find memory errors in every test

Calls now run with guards around their buffers, without a special build of the module. A test fails and names the call if the module

- writes beside an output buffer,
- changes data that it may only read,
- reports output that it did not write,
- on Linux, reads beside its input or still uses the data after the call has returned.

```text
wrote behind argument 4 (CK_BYTE_PTR), which has 32 bytes: byte 1 behind it
```

### Many more tests

- 337 of 482 mechanism names now have a known answer from another source, 58 more than before. New are ML-KEM, HashML-DSA, HSS and XMSS checks, TLS and password-based keys, and many MACs and ciphers.
- New kinds of tests: input and output in the same buffer, data in many parts, wrapped and copied keys opened by another implementation, calls in the wrong order, several processes, and what is left after a refused call.
- Faults that were fixed in other PKCS#11 modules during December 2026 are now tests for every module.
- `scenario` runs call sequences from XML files in the format of the OASIS PKCS#11 Profiles.

### Fewer false alarms

- A correct module is blamed less often. Tests now accept limits and choices that the standard allows, and tokens that need no login.
- If a module makes keys only with a label, or only on the token, the tests of its mechanisms ask for them that way and say so.
- A failure names the function, the key and the request. After a crash the report names the last call and what the module printed, also for a crash in `C_Finalize` or while the module is unloaded.

### Faster runs and easier CI

- `--workers` shares a run across several tokens. `plan-shards` and `merge-shards` share it across CI jobs.
- `--expected-failures` takes a list of known failures, so that a new one stands out. `compare-results` shows what became better or worse between two runs.
- `cleanup` lists objects that earlier runs left on a token, and removes them with `--remove`.
- PINs from your settings are hidden in the reports, also where the module prints them. `psutil` is no longer needed.
- pkcs11-check itself is now also tested on 32-bit Linux, Alpine Linux (musl), big-endian s390x and Windows on ARM64.

### Before you upgrade

- **Use `--destructive` only with throwaway tokens.** It can change PINs, use up PIN attempts and erase a token.
- The same module can get more failures than with 0.3.5, because many tests are new or stricter. Look at the first run before you compare it with older ones.
- Some exit codes and settings changed. The release notes list them.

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
