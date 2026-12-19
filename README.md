# pkcs11-check

See how any PKCS#11 module really behaves - a broad, vendor-neutral test client
for providers, HSMs, tokens, and cloud KMS.

## What this is

pkcs11-check is a broad, vendor-neutral test client for any PKCS#11 module -
software tokens, HSMs, smart cards, cloud-KMS bridges, and internal or
proprietary providers. It drives the module through >100k behavioral checks - a
large hand-written suite of spec-conformance, CKR/API-negative, security, and
fuzz tests, plus the major public crypto vector corpora (Wycheproof, NIST ACVP,
CCTV, x509-limbo) - all with crash-survival, and shows what it supports, where it
diverges from the spec or its peers, and where it breaks.

It maximizes coverage instead of stopping at the first incompatibility, and
records every difference as evidence to investigate and compare - not a verdict.
Large xfail/fail counts are normal: PKCS#11 cannot express many constraints (for
example, there is no per-curve capability flag), so one capability gap
multiplies across thousands of vectors. Both xfail and fail are recorded
findings - how the module differed from the checked expectation - not defects in
pkcs11-check. See [docs/interpreting-results.md](https://github.com/mingulov/pkcs11-check/blob/main/docs/interpreting-results.md).

## What it is not

It does not replace your module's own tests - keep those; they are faster and
know your internals. Think of pkcs11-check as an extra, exceptionally wide
external client that exercises your module the way the real world will. It is not
a compliance certification (no FIPS/CC), and its findings are hardening
observations under a software-token threat model - not CVE claims against any
project.

## Who it's for

- *Building a PKCS#11 module?* Point pkcs11-check at it during development for a
  broad, independent second opinion on how it behaves (it complements your own
  unit tests, it does not replace them).
- *Adopting or migrating?* Validate a module before you deploy, and confirm
  parity when you switch providers, versions, or loaders
  (`pkcs11-check compare-results` / `pkcs11-check compare-coverage`).
- *Maintaining or comparing providers?* Produce reproducible behavioral
  evidence to compare and discuss.

## Quick start

```bash
# Install from PyPI
pip install pkcs11-check

# Or from source, pinned to this release (prefix the commands below with `uv run`)
git clone --branch v0.4.0 https://github.com/mingulov/pkcs11-check
cd pkcs11-check
uv sync

# Run against any PKCS#11 module you provide (needs an initialized token
# with PIN 1234 - see "First run" below for a from-scratch SoftHSM2 setup)
pkcs11-check test --module /path/to/module.so --pin 1234
```

(See "First run in 60 seconds" below for a complete SoftHSM2 example. For
container-based walkthroughs see [docs/docker-examples.md](https://github.com/mingulov/pkcs11-check/blob/main/docs/docker-examples.md).)

### First run in 60 seconds (from PyPI)

```bash
pip install pkcs11-check

# 1. Make a token (one-time; SoftHSM2 is the easiest provider)
export SOFTHSM2_CONF="$HOME/softhsm2.conf"
mkdir -p "$HOME/softhsm2-tokens"
echo "directories.tokendir = $HOME/softhsm2-tokens" > "$SOFTHSM2_CONF"
softhsm2-util --init-token --free --label demo --pin 1234 --so-pin 5678

# 2. Diagnose the setup (module loads? slot / PIN / token OK?)
pkcs11-check doctor --module /usr/lib/softhsm/libsofthsm2.so --slot 0 --pin 1234

# 3. Fast first run
pkcs11-check test --module /usr/lib/softhsm/libsofthsm2.so --pin 1234 --slot 0 --marker smoke

# 4. Optional: full coverage (downloads ~800 MB of vectors, then runs the suite)
pkcs11-check fetch-data all
pkcs11-check test --module /usr/lib/softhsm/libsofthsm2.so --pin 1234 --slot 0
```

Two non-obvious rules:

- **`--slot` is a 0-based index** into the token-present slots, **not** the
  provider's slot ID. Run `pkcs11-check info --module <lib>` (or
  `pkcs11-check doctor`) to list them. (NSS, for example, uses index 1.)
- **`fetch-data` is optional** - only the KAT / Wycheproof / ACVP suites need
  it; without it those are skipped and the rest still runs.

If anything fails, run **`pkcs11-check doctor`** first - it checks the module,
slot, PIN, token, and data, and prints the exact next step for each problem.

> **Tip (software tokens):** Many software tokens `fsync` every write, which makes
> large runs disk-bound. Keep disposable test token files (such as SoftHSM2's
> `directories.tokendir` or Kryoptic's SQLite path) on a RAM disk (`/dev/shm` or
> `tmpfs` on Linux, a RAM disk on macOS/Windows, or `--tmpfs` in Docker) while
> keeping `--output-file` reports on normal storage. Use this only for disposable
> test tokens (contents are lost on unmount or restart, do not apply to hardware
> tokens/network HSMs, and skip this when testing power-loss or full-disk
> behavior). See [docs/getting-started-softhsm2.md](https://github.com/mingulov/pkcs11-check/blob/main/docs/getting-started-softhsm2.md)
> and [docs/docker-examples.md](https://github.com/mingulov/pkcs11-check/blob/main/docs/docker-examples.md).

**New to this?** [docs/getting-started-softhsm2.md](https://github.com/mingulov/pkcs11-check/blob/main/docs/getting-started-softhsm2.md)
is a complete copy-pasteable walkthrough - install, create a SoftHSM2 config and
token from scratch, run the suite, and read the results.

### Saving a report

By default `pkcs11-check test` prints a human-readable summary and keeps **no**
report file. In isolated runs, **Scheduler units** count files or individual
targets completed by the runner. A unit can finish successfully even if all
its cases were skipped. **Report counters** use the same outcome counts as
the report, including any harness or recovery diagnostics. **Pre-execution**
explains a subset of those skips, not extra cases. A proved-empty unit adds no
skips; missing or incomplete evidence is not a zero.

To save a machine-readable report, add `--output json` and `--output-file`. The
files are written next to the path you give:

```bash
pkcs11-check test --module /usr/lib/softhsm/libsofthsm2.so --pin 1234 --slot 0 \
    --output json --output-file ./reports/results.json
```

That writes into `./reports/`:

- **`report.jsonl`** - raw pytest events: test phases plus framework records, so its line count is not the test count
- **`results.json`** - the consolidated run summary (counts, crashes, environment)
- **`results.refused.json`** - instead of `results.json`, when a resumed
  run is refused as another provider's state (the prior summary is kept)
- **`quality.json`** - derived run-quality findings and warnings, not a per-test log
- **`coverage.json`** - mechanism coverage, only when the run collected
  coverage data (absent otherwise, not an empty file)

Use `--output junit --output-file ./reports/results.xml` for JUnit XML instead
(for CI). The output directory is taken from the `--output-file` path, so point it
wherever you want the files created.

### Profile a configured test module

`pkcs11-check profile --list` previews dedicated measurements without a provider.
On an authorized, already configured test module, `pkcs11-check profile` writes
native run evidence. `pkcs11-check-report profile --report report.jsonl` reads
that evidence offline as a Provider Behavior Profile. See the [Profile
guide](https://github.com/mingulov/pkcs11-check/blob/main/docs/profile.md)
for run options and interpretation limits.

A first run on a test token, with no PIN and a small fixed sample:

```bash
pkcs11-check profile --quick --module /usr/lib/softhsm/libsofthsm2.so \
    --slot 0 --pin '' --run-dir my-profile
pkcs11-check-report profile --report my-profile/report.jsonl \
    --results-json my-profile/results.json \
    --selection my-profile/profile-selection.json
```

### Split a run across CI jobs

`pkcs11-check plan-shards` writes a plan, each CI job runs one shard with
`pkcs11-check test --shard-plan ... --shard-index N`, and
`pkcs11-check merge-shards` joins the results and refuses a missing or foreign
shard. See [docs/ci-sharding.md](https://github.com/mingulov/pkcs11-check/blob/main/docs/ci-sharding.md)
and the copy-paste pipelines in `examples/ci/`.

### Files a run creates

A default `pkcs11-check test` run writes these entries in the current
directory (fresh-dir `ls -a`, nothing else):

- **`.pkcs11-check-isolation-state.json`** - run state for resume
  (`--resume` continues from it; `--state-file` moves it elsewhere)
- **`..pkcs11-check-isolation-state.json.report-records/`** - per-unit
  report cache feeding resume and the final report (yes, two leading
  dots - historical name, kept so old run dirs still resume)
- **`.pkcs11-check-isolation-state.json.counters.<id>`** - call-counter
  evidence dir (`<id>` differs per run; the previous one is removed)
- **`.pkcs11-check-isolation-state.json.lock`** - run guard marker
- **`.pkcs11-check-isolation-state.json.preflight-counters.jsonl`** -
  preflight counter evidence
- **`.benchmarks/`**, **`.hypothesis/`** - pytest-plugin caches, only when
  suites using those plugins ran

With `--output json` the machine-readable `results.json`, `report.jsonl`,
and `quality.json` land next to `--output-file` instead of the system temp
dir (default file name `pkcs11-check-results.json` in the current
directory), plus `coverage.json` only when the run collected coverage
data. Suggested `.gitignore` for run dirs:

```gitignore
.pkcs11-check-*
..pkcs11-check-*
pkcs11-check-results.*
report.jsonl
coverage.json
quality.json
.benchmarks/
.hypothesis/
```

## Test suite

Test categories:

| Category | Description |
|----------|-------------|
| Core crypto | AES, RSA, ECDSA, EdDSA, HMAC, digest |
| Wycheproof | Edge-case vectors from C2SP |
| PQC (v3.2) | ML-KEM, ML-DSA, SLH-DSA |
| CKR compliance | Return code verification per OASIS spec |
| CVE regression | Known vulnerability tests |
| Security | Attribute fuzz, Tookan, handle reuse |
| Stress | Threading, resource exhaustion |

## Implementations exercised

pkcs11-check runs against **any** PKCS#11 module. It is regularly exercised
against a broad set of open-source implementations - software HSMs, a TPM stack,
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

- **`pkcs11_check.raw`** - pure Python ctypes binding with v2.40/v3.0/v3.1/v3.2 interface negotiation, PQC mechanisms (ML-KEM, ML-DSA, SLH-DSA), all 68 standard functions
- **Crash-safe by default** - `--isolation auto` runs each test unit in its own subprocess, so a provider crash is recorded as that unit's result instead of killing the suite. `disabled-tests` files are for hangs/crashes you deliberately exclude up front, not a crash workaround
- **CKR return codes** - for checks driven by the CKR table policy, `pkcs11-check test --ckr-strict ...` turns a recognized but nonpreferred rejection from XFAIL into FAIL. Review both outcomes; the flag enables no extra checks and certifies nothing. See [interpreting results](https://github.com/mingulov/pkcs11-check/blob/main/docs/interpreting-results.md).
- **Wycheproof + ACVP vectors** - cross-verification against C2SP and NIST test vectors

## Documentation

- `docs/interpreting-results.md` - what the pass/xfail/fail/skip counts mean (read this first)
- `docs/configuration.md` - every setting, its env var and TOML key, and the merge order
- `docs/architecture.md` - codebase structure and test writing guide
- `docs/commands.md` - build, test, and Docker commands
- `docs/test-universe.md` - collected product-test counts by group (point-in-time snapshot, May 2026 -- illustrative, not current)
- `docs/mechanism-output-parameters.md` - generated IV/nonce/tag output-parameter coverage
- `docs/file-isolation.md` - isolation runner design
- `docs/running-under-tracer.md` - running under an external tracer/profiler/observer
- `docs/providers.md` - PKCS#11 implementations pkcs11-check is exercised against
- `docs/platform-support.md` - OS support matrix (Linux / Windows / macOS / FreeBSD)
- `docs/roadmap.md` - planned and considered work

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
