# pkcs11-check

**Build reliable, interoperable and secure PKCS#11 implementations.**

pkcs11-check tests PKCS#11 modules for **software tokens, HSMs, smart cards
and cloud KMS**. PKCS#11 gives applications a common API to manage
cryptographic keys, sign data and encrypt messages.

Developers and maintainers use this independent, vendor-neutral tool to
verify the operations their modules support, document limitations and
catch regressions before release.

An embedded token may support only a few mechanisms. A cloud KMS module may
offer signing with keys that applications cannot import. In both cases the
important questions are the same. What does the module advertise? Which calls
work with the parameters your users need? Did the result match an independent
reference? What changed since the last release?

[Developer Guide](https://github.com/mingulov/pkcs11-check/blob/main/docs/developer-guide.md)
| [Try it with SoftHSM2](https://github.com/mingulov/pkcs11-check/blob/main/docs/getting-started-softhsm2.md)
| [Read a report](https://github.com/mingulov/pkcs11-check/blob/main/docs/interpreting-results.md)
| [Feedback & bug reports](https://github.com/mingulov/pkcs11-check/blob/main/FEEDBACK.md)

## Who it's for

| Your goal | Start here | What you can produce |
| --- | --- | --- |
| Bring up a new module | `info` and `profile --quick` | A first comparison of advertised capabilities and observed behavior |
| Prepare a release | `test` and `pkcs11-check-report page` | One page with the problems by cause, a grouped list of API deviations, failed operations and checks that need follow-up |
| Test each change in CI | `ci`, or the GitHub action [p11lab/check](https://github.com/p11lab/check) | One page and one exit code: what fails, and what became worse since an earlier version |
| Change a provider, backend or version | `compare-results` and `compare-coverage` | A regression review for the operations your application uses |
| Study several implementations | Repeat the same selection and record each configuration | A reproducible comparison with explicit gaps and limits |

## What this is

pkcs11-check calls your module through the public PKCS#11 interface. It
tests selected requirements from PKCS#11 v2.40 through v3.2, including
post-quantum mechanisms. Parts of the
[v3.3 draft](https://github.com/mingulov/pkcs11-check/blob/main/docs/interpreting-results.md#draft-of-pkcs-11-33) are tested where a module offers
them. The suite includes more than 100,000 checks.
It combines hand-written API tests with public test data from Wycheproof,
NIST ACVP, C2SP CCTV and x509-limbo.
The selection, available data and module capabilities determine how many
checks actually run.

For example, a module can list a digest mechanism and return the expected
number of bytes. A known-answer check also compares those bytes with an
expected value. The [Provider Behavior Profile](https://github.com/mingulov/pkcs11-check/blob/main/docs/profile.md)
helps you separate what the module reports from what you observed.

## What it is not

Keep your unit tests and run your actual applications. They cover internal
details and integration paths that an external test client cannot see.
A run does not certify FIPS or Common Criteria compliance or establish that a
module is secure. A failure or a deviation records a difference to investigate. The files and pytest call a deviation `xfailed`.
One unsupported curve can affect many vectors. Review the operation, inputs
and returned status before counting defects or making a security claim.

## Quick start

Use Python 3.12 or later. For a first look with an installed release, check
the available commands. This README describes the current source tree.

```bash
pip install pkcs11-check
pkcs11-check --version
pkcs11-check --help
```

With [uv](https://docs.astral.sh/uv/) there is nothing to install: write `uvx pkcs11-check`
in the place of `pkcs11-check`, and `uvx --from pkcs11-check pkcs11-check-report` in the place
of `pkcs11-check-report`.

If the module has its own OpenSSL, install with `uv tool install --managed-python pkcs11-check`, or
the OpenSSL of Python can [take its place](https://github.com/mingulov/pkcs11-check/blob/main/docs/ci.md#a-module-with-its-own-openssl).

To use this checkout's commands from source, prefix them with `uv run` after
installing the project.

```bash
git clone https://github.com/mingulov/pkcs11-check
cd pkcs11-check
uv sync
uv run pkcs11-check --version
```

**Use a dedicated disposable test token or partition.** Ordinary tests can
create persistent objects even without `--destructive`. See the
[shared and network HSM guidance](https://github.com/mingulov/pkcs11-check/blob/main/docs/commands.md#shared-or-network-hsms)
before testing a service. For a first public, read-only sample on an existing
test module, see [Profile a configured test module](https://github.com/mingulov/pkcs11-check/blob/main/README.md#profile-a-configured-test-module).

### First run in 60 seconds (from PyPI)

Install SoftHSM2 separately. Adjust the module path for your system and run
these commands in the same shell. The demo store stays in `$DEMO` for review.

```bash
pip install pkcs11-check

# 1. Use a fresh demo store. These PINs are for this throwaway token only.
DEMO=$(mktemp -d) || exit 1
export SOFTHSM2_CONF="$DEMO/softhsm2.conf"
mkdir "$DEMO/tokens" || exit 1
printf 'directories.tokendir = %s/tokens\n' "$DEMO" > "$SOFTHSM2_CONF" || exit 1
softhsm2-util --init-token --free --label demo --pin 1234 --so-pin 5678 || exit 1

# 2. Diagnose the setup (module loads? slot / PIN / token OK?)
pkcs11-check doctor --module /usr/lib/softhsm/libsofthsm2.so --slot 0 --pin 1234

# 3. Keep the demo state and isolation policy in the demo directory.
pkcs11-check test --module /usr/lib/softhsm/libsofthsm2.so --pin 1234 --slot 0 \
    --marker smoke --state-file "$DEMO/smoke-state.json" --policy-file "$DEMO/smoke-policy.json"
```

For a wider run, keep the same shell and demo token.

```bash
pkcs11-check fetch-data all
pkcs11-check test --module /usr/lib/softhsm/libsofthsm2.so --pin 1234 --slot 0 \
    --state-file "$DEMO/full-state.json" --policy-file "$DEMO/full-policy.json"
```

Two non-obvious rules:

- **`--slot` is a 0-based index** into the token-present slots, **not** the
  provider's slot ID. Run `pkcs11-check info --module <lib>` (or
  `pkcs11-check doctor`) to list them. (NSS, for example, uses index 1.)
- **`fetch-data` is optional.** The package already includes some known-answer
  vectors. Downloaded suites such as Wycheproof and ACVP need their own data;
  without it, those cases are skipped and the bundled checks still run.

Use **`pkcs11-check doctor`** to diagnose the setup. It checks login only when
a PIN is supplied. Verify the configuration before repeating a failed login.
It also says whether the token is write-protected; tests that need to write to
the token are then skipped. Without a PIN it says whether the token requires
a login; tests that need one are then skipped.

For large runs against software tokens that sync every write to disk (not
SoftHSM2), a RAM disk can help; see [docs/ram-disk-token-files.md](https://github.com/mingulov/pkcs11-check/blob/main/docs/ram-disk-token-files.md).

**New to this?** [docs/getting-started-softhsm2.md](https://github.com/mingulov/pkcs11-check/blob/main/docs/getting-started-softhsm2.md)
is a complete copy-pasteable walkthrough - install, create a SoftHSM2 config and
token from scratch, run the suite, and read the results.

### Saving a report

By default `pkcs11-check test` prints a human-readable summary and keeps **no**
report file. Every run with `--isolation auto` or `file` ends with the same lines,
whatever report it writes:

- **Failed and crashed tests**: their names, at most 50. A process that something
  outside ended is `KILLED`, not `CRASHED`.
- **Report counters**: the same outcome counts as in the report, including any
  harness or recovery diagnostics. `crash_limited` are tests that did not run
  because their file had crashed too often.
- **Look at ... deviations from the standard**: how many tests are no clean pass, from
  how many causes, and of which kinds. Each is to look at, also if nothing failed.
- **Pre-execution**: a subset of those skips, not extra cases. A proved-empty unit
  adds no skips; missing or incomplete evidence is not a zero.
- **INCOMPLETE**: only if tests have no result, with the reason.
- **Scheduler units**: files or individual targets completed by the runner. A unit
  can finish successfully even if all its cases were skipped.
- **Reports**: the files that were written.

With `--isolation none`, pytest prints the totals and the failures itself.

To save a machine-readable report, add `--output json` and `--output-file`. The
files are written next to the path you give:

```bash
pkcs11-check test --module /usr/lib/softhsm/libsofthsm2.so --pin 1234 --slot 0 \
    --output json --output-file ./reports/results.json
```

That writes into `./reports/`:

- **`report.jsonl`** - raw pytest events: test phases plus framework records, so its line count is not the test count
- **`results.json`** - the consolidated run summary (counts, crashes, environment)
- **`results.refused.json`** - instead of `results.json`, when a resumed run fails at its
  start and the state is of another provider (the prior summary is kept). A run that is only
  refused for that reason writes no summary
- **`quality.json`** - derived run-quality findings and warnings, not a per-test log
- **`processes.jsonl`** - one line for each process that called the module: how it
  ended, its calls with their times, threads, sessions and logins
- **`coverage.json`** - mechanism coverage, only when the run collected
  coverage data (absent otherwise, not an empty file)

Use `--output junit --output-file ./reports/results.xml` for JUnit XML instead
(for CI). The output directory is taken from the `--output-file` path, so point it
wherever you want the files created.

### In CI

`pkcs11-check ci` runs the tests, compares them with an older report, and says with one exit code
whether the job may pass. The PIN comes from the environment:

```bash
export P11TEST_PIN=1234
pkcs11-check ci --module ./libmodule.so --output-dir report --baseline main-report
```

On GitHub the action [p11lab/check](https://github.com/p11lab/check) does this for you. More is in
[Checks in CI](https://github.com/mingulov/pkcs11-check/blob/main/docs/ci.md).

### One page about a module

`pkcs11-check-report page` makes one Markdown page from the folder of a run: the result, the
problems by cause, the module and its token, and each mechanism, post-quantum first. With an
older run it also shows what became worse, better, new or is gone.

```bash
pkcs11-check-report page reports/new --before reports/old --before-name v1.2.0 --output page.md
```

`--short` gives about ten lines for release notes. More is in the
[commands](https://github.com/mingulov/pkcs11-check/blob/main/docs/commands.md#one-page-about-a-run-pkcs11-check-report-page).

### Profile a configured test module

A profile shows what a module does with each mechanism: which results are right,
wrong or refused. `pkcs11-check-report` reads it later without the module. The
[profile guide](https://github.com/mingulov/pkcs11-check/blob/main/docs/profile.md)
starts with four commands.

A first look at a test token, with no PIN and a small fixed sample:

```bash
pkcs11-check profile --quick --module /usr/lib/softhsm/libsofthsm2.so \
    --slot 0 --pin '' --run-dir my-profile
pkcs11-check-report profile --summary --report my-profile
```

The full profile of a test token creates session objects and takes one to
three minutes with most software modules. It takes the PIN from `P11TEST_PIN`:

```bash
pkcs11-check profile --disposable --module /usr/lib/softhsm/libsofthsm2.so \
    --slot 0 --run-dir my-full-profile
```

With a profile of two versions of a module, `pkcs11-check-report profile
--differences --report old=OLD_RUN --report new=NEW_RUN` shows only what changed.

### Split a run across CI jobs

`pkcs11-check plan-shards` writes a plan, each CI job runs one shard with
`pkcs11-check test --shard-plan ... --shard-index N`, and
`pkcs11-check merge-shards` joins the results and refuses a missing or foreign
shard. See [docs/ci-sharding.md](https://github.com/mingulov/pkcs11-check/blob/main/docs/ci-sharding.md)
and the copy-paste pipelines in `examples/ci/`.

### Files a run creates

A default `pkcs11-check test` run writes these entries in the current
directory:

- **`.pkcs11-check-isolation-state.json`** - run state for resume
  (`--resume` continues from it; `--state-file` moves it elsewhere)
- **`..pkcs11-check-isolation-state.json.report-records/`** - per-unit
  report cache feeding resume and the final report (yes, two leading
  dots - historical name, kept so old run dirs still resume)
- **`.pkcs11-check-isolation-state.json.counters.<id>`** - call-counter
  evidence dir (`<id>` differs per run; the previous one is removed)
- **`.pkcs11-check-isolation-state.json.lock`**,
  **`.pkcs11-check-isolation-state.json.counters.<id>.lock`** - lock files; they
  stay after the run, the second kind one per run, and can be deleted then
- **`.pkcs11-check-isolation-state.json.preflight-counters.jsonl`** -
  preflight counter evidence
- **`.pkcs11-check-isolation-policy.json`** - files that crashed and run test by
  test next time, only after a crash (`--policy-file` moves it elsewhere)
- **`.benchmarks/`**, **`.hypothesis/`** - pytest-plugin caches, only when
  suites using those plugins ran

With `--output json` the machine-readable `results.json`, `report.jsonl`,
`processes.jsonl` and `quality.json` land next to `--output-file` instead of the system temp
dir (default file name `pkcs11-check-results.json` in the current
directory), plus `coverage.json` and `provisioning.json` (how keys got into the
token) only when the run collected this data.
Each of these reports leaves a small `<name>.lock` next to it.
Suggested `.gitignore` for run dirs:

```gitignore
.pkcs11-check-*
..pkcs11-check-*
pkcs11-check-results.*
report.jsonl
coverage.json
quality.json
provisioning.json
processes.jsonl
*.json.lock
*.jsonl.lock
.benchmarks/
.hypothesis/
```

## Test suite

Examples of what the suite checks

| Category | Description |
|----------|-------------|
| Core crypto | AES, RSA, ECDSA, EdDSA, HMAC, digest |
| Wycheproof | Edge-case vectors from C2SP |
| PQC (v3.2) | ML-KEM, ML-DSA, SLH-DSA |
| Return codes | Compare selected CKR results with the applicable PKCS #11 requirements |
| CVE regression | Regression checks for documented vulnerabilities and known issues |
| Security | Attribute fuzz, Tookan, handle reuse |
| Stress | Threading, resource exhaustion |
| Fuzz and property tests | Behavior across generated inputs |

## Implementations exercised

pkcs11-check is regularly exercised against a broad set of open-source
implementations - software HSMs, a TPM stack,
cloud KMS bridges, smart-card simulators, and a TEE - listed with upstream links
in [docs/providers.md](https://github.com/mingulov/pkcs11-check/blob/main/docs/providers.md). Several C/C++ implementations are
additionally run under a separate AddressSanitizer + UBSan build. Exact versions
move over time and are intentionally not pinned here.

## Known limitations

SO login and destructive `CKA_TRUSTED` import coverage require the distinct
SO PIN through `P11TEST_SO_PIN`; these token-mutating tests still require `--destructive`.

- Provider-generated in-band IV profiles, proxy/loader mutable-parameter
  preservation checks, and broader mutable-output simulator targets are tracked
  as future interop work.

Planned and considered work is listed in [docs/roadmap.md](https://github.com/mingulov/pkcs11-check/blob/main/docs/roadmap.md).

## Architecture

```
src/pkcs11_check/
  raw/          - pure ctypes PKCS#11 binding (v2.40-v3.2, PQC)
  cli/          - typer CLI (test, doctor, info, version, ... commands)
  core/         - module loader, isolation runner, preflight
  testcases/    - test files (the product)
    ckr/        - CKR return code compliance tests
  plugin.py     - pytest plugin (markers, fixtures, collection)
  fixtures.py   - p11_session, p11_module, p11_config
  config.py     - four-layer config (CLI > env > TOML > defaults; some keys CLI-only, a few dead - see docs/configuration.md)
```

## Key features

- **`pkcs11_check.raw`** - pure Python ctypes binding with v2.40/v3.0/v3.1/v3.2 interface negotiation, PQC mechanisms (ML-KEM, ML-DSA, SLH-DSA), all 68 functions of v2.40 and the functions added in v3.x
- **Crash-safe by default** - `--isolation auto` runs each test unit in its own subprocess, so a provider crash is recorded as that unit's result instead of killing the suite. `disabled-tests` files are for hangs/crashes you deliberately exclude up front, not a crash workaround
- **CKR return codes** - for checks driven by the CKR table policy, `pkcs11-check test --ckr-strict ...` turns a recognized but nonpreferred rejection from a deviation into a failure. Review both outcomes; the flag enables no extra checks and certifies nothing. See [interpreting results](https://github.com/mingulov/pkcs11-check/blob/main/docs/interpreting-results.md).
- **Wycheproof + ACVP vectors** - cross-verification against C2SP and NIST test vectors

## Documentation

- [Developer Guide](https://github.com/mingulov/pkcs11-check/blob/main/docs/developer-guide.md) - from a first module to a release comparison
- `docs/interpreting-results.md` - what the numbers of passes, deviations, failures and skips mean (read this first)
- `docs/configuration.md` - every setting, its env var and TOML key, and the merge order
- `docs/architecture.md` - codebase structure and test writing guide
- `docs/commands.md` - build, test, and Docker commands
- `docs/scenarios.md` - run call scenarios in the XML format of the OASIS PKCS#11 Profiles
- `docs/test-universe.md` - collected product-test counts by group (point-in-time snapshot, May 2026 -- illustrative, not current)
- `docs/mechanism-output-parameters.md` - generated IV/nonce/tag output-parameter coverage
- `docs/file-isolation.md` - isolation runner design
- `docs/running-under-tracer.md` - running under an external tracer/profiler/observer
- `docs/providers.md` - PKCS#11 implementations pkcs11-check is exercised against
- `docs/platform-support.md` - OS support matrix (Linux / Windows / macOS / FreeBSD)
- `docs/roadmap.md` - planned and considered work

## Standards

The Provider Behavior Profile records what a particular module did in a
given configuration. A token can also advertise standard profiles through
`CKO_PROFILE`. The suite checks selected requirements of those profiles.
A test report does not certify the module or establish full profile conformance.

OASIS Open approved
[PKCS #11 Specification Version 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html) and
[PKCS #11 Profiles Version 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/pkcs11-profiles-v3.2-os.html)
on 3 June 2026.

The [OASIS trademark policy](https://www.oasis-open.org/policies-guidelines/trademark/)
identifies “OASIS” and the names of its specifications as trademarks of OASIS Open.
The cited standards are © 2026 OASIS Open. All rights reserved.
This project is independent of OASIS Open.

## Contributing

Push all your commits before you open a pull request: CI runs once, for the
commit that the request has when it is opened. A later push does not start it,
closing and reopening does not either, and "Re-run" repeats the old commit. Ask
the maintainer to check later commits.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](https://github.com/mingulov/pkcs11-check/blob/main/LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](https://github.com/mingulov/pkcs11-check/blob/main/LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

### Third-party attributions

pkcs11-check ships ctypes bindings generated from the public-domain PKCS#11
v3.2 header from `latchset/pkcs11-headers` (the header itself is a dev-time
codegen input kept in the source repository, not shipped in the package), and
its `fetch-data` command downloads test vectors from C2SP and NIST. See
[`THIRD_PARTY_LICENSES.md`](https://github.com/mingulov/pkcs11-check/blob/main/THIRD_PARTY_LICENSES.md) for the full list and
per-source license terms.
