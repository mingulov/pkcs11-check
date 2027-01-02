# pkcs11-check

**Test your PKCS#11 module: what works, what is wrong, and what changed since the last version.**

PKCS#11 is the common API for cryptographic keys in HSMs, smart cards, software tokens and cloud
KMS. Every module implements it a little differently. pkcs11-check loads your module as an
application does, calls it in more than 100,000 tests, and compares the answers with the standard
and with independent results.

- **Finds real faults:** wrong results, accepted bad input, wrong error codes, crashes, hangs, and
  writes outside a buffer.
- **Survives your module:** the tests run in separate processes, so a crash is one result and not
  the end of the run.
- **One page as the result:** problems grouped by cause, each with the command to repeat it.
- **Made for CI:** one exit code, and a comparison with an older version.
- **Current:** PKCS#11 v2.40 to v3.2 with ML-KEM, ML-DSA and SLH-DSA, and parts of the
  [v3.3 draft](https://github.com/mingulov/pkcs11-check/blob/main/docs/interpreting-results.md#draft-of-pkcs-11-33).

It is independent of all vendors and runs on Linux, macOS and Windows.

## Try it

You need Python 3.12 or later. This example uses [SoftHSM2](https://github.com/softhsm/SoftHSMv2),
a software token. On Debian and Ubuntu you get both with
`sudo apt-get install python3-venv softhsm2`.

```bash
mkdir pkcs11-demo && cd pkcs11-demo
python3 -m venv venv && . venv/bin/activate
pip install pkcs11-check

# A new token. The PINs are for this example only.
mkdir tokens
echo "directories.tokendir = $PWD/tokens" > softhsm2.conf
export SOFTHSM2_CONF=$PWD/softhsm2.conf
softhsm2-util --init-token --free --label demo --pin 1234 --so-pin 5678

export MODULE=/usr/lib/softhsm/libsofthsm2.so  # may be another path on your system
export P11TEST_PIN=1234
pkcs11-check doctor --module $MODULE               # is everything ready?
pkcs11-check test --module $MODULE --marker smoke  # a few quick tests
```

Now all tests, with a report. This takes some minutes:

```bash
pkcs11-check test --module $MODULE --output json --output-file report/results.json
pkcs11-check-report page report --output page.md
```

`page.md` begins like this (an invented module, shortened):

```text
libexample.so

41,200 passed · 12 failed · 85 deviations · 60,400 skipped

Problems: 7 causes for 12 tests

- high · C_CreateObject · 1 test
  secret key without CKA_KEY_TYPE: accepted invalid (CKR_OK) -- must reject
  pkcs11-check test --module MODULE 'ckr/test_ckr_object.py::TestCreateObjectErrors::test_missing_key_type'
```

The [SoftHSM2 guide](https://github.com/mingulov/pkcs11-check/blob/main/docs/getting-started-softhsm2.md) explains each step.

## Test your own module

**Use a token that is only for tests.** The tests create and delete objects, and some send a wrong
PIN. For a shared or network HSM, read [this](https://github.com/mingulov/pkcs11-check/blob/main/docs/commands.md#shared-or-network-hsms) first.

1. `pkcs11-check info --module ./libmodule.so` shows the slots and mechanisms.
2. `pkcs11-check doctor --module ./libmodule.so` checks the set-up and names the next step if
   something is missing.
3. `pkcs11-check test --module ./libmodule.so` runs the tests.

Good to know:

- Give the PIN in `P11TEST_PIN`. Without a PIN, the tests that need a login are skipped.
- `--slot` counts the slots that have a token, from 0. It is not the slot ID of the module.
- `pkcs11-check fetch-data all` downloads more test data, such as Wycheproof and NIST ACVP. Without
  it those tests are skipped.
- If your module uses OpenSSL, the one of Python can take its place.
  [How to prevent that](https://github.com/mingulov/pkcs11-check/blob/main/docs/ci.md#a-module-with-its-own-openssl).
- With [uv](https://docs.astral.sh/uv/) you can run `uvx pkcs11-check` without an installation.

## What the results mean

| Result | Meaning |
| --- | --- |
| passed | The module did what the test expects |
| failed | The module did something wrong, for example a wrong result or an accepted bad request |
| deviation | The module differs from the standard in a way that needs a look, for example another error code. The files call it `xfailed` |
| skipped | The test did not apply, for example because the module does not offer the mechanism |
| crashed, timeout | The module ended the test process, or gave no answer in time |

One fault can show in many tests, so look at the causes and not at the number of tests. A module may
support only a few mechanisms: that gives skipped tests, not failures. More is in
[Read a report](https://github.com/mingulov/pkcs11-check/blob/main/docs/interpreting-results.md).

A run is no certificate. It does not show that a module is secure, and it does not replace FIPS or
Common Criteria, your own unit tests, or tests with your real application.

## In CI

`pkcs11-check ci` runs the tests, compares them with an older report, and says with one exit code
whether the job may pass:

```bash
pkcs11-check ci --module ./libmodule.so --output-dir report --baseline old-report
```

On GitHub, the action [p11lab/check](https://github.com/p11lab/check) does this for you. See
[Checks in CI](https://github.com/mingulov/pkcs11-check/blob/main/docs/ci.md) for what blocks a job, and for lists of known failures.

## More that it can do

| You want to | Use |
| --- | --- |
| See what changed between two versions | [`pkcs11-check-report page --before`](https://github.com/mingulov/pkcs11-check/blob/main/docs/commands.md#one-page-about-a-run-pkcs11-check-report-page) |
| Compare several builds on one page | [`pkcs11-check-report compare`](https://github.com/mingulov/pkcs11-check/blob/main/docs/ci.md) |
| See what a module really does with each mechanism | [`pkcs11-check profile`](https://github.com/mingulov/pkcs11-check/blob/main/docs/profile.md) |
| Use several tokens at the same time | [`--workers`](https://github.com/mingulov/pkcs11-check/blob/main/docs/commands.md#using-several-tokens-at-once) |
| Split a run over several CI jobs | [`plan-shards`, `merge-shards`](https://github.com/mingulov/pkcs11-check/blob/main/docs/ci-sharding.md) |
| Replay a sequence of calls | [`scenario`](https://github.com/mingulov/pkcs11-check/blob/main/docs/scenarios.md) |

## Documentation

- [Developer Guide](https://github.com/mingulov/pkcs11-check/blob/main/docs/developer-guide.md): from a new module to a release
- [Read a report](https://github.com/mingulov/pkcs11-check/blob/main/docs/interpreting-results.md): what each result means
- [Commands](https://github.com/mingulov/pkcs11-check/blob/main/docs/commands.md) and [all settings](https://github.com/mingulov/pkcs11-check/blob/main/docs/configuration.md)
- [What a run prints and writes](https://github.com/mingulov/pkcs11-check/blob/main/docs/commands.md#what-a-run-prints-and-writes)
- [Modules that are tested regularly](https://github.com/mingulov/pkcs11-check/blob/main/docs/providers.md)
- [Operating systems](https://github.com/mingulov/pkcs11-check/blob/main/docs/platform-support.md)
- [RAM disk for tokens that write much](https://github.com/mingulov/pkcs11-check/blob/main/docs/ram-disk-token-files.md)
- [How it works inside](https://github.com/mingulov/pkcs11-check/blob/main/docs/architecture.md), and [separate processes](https://github.com/mingulov/pkcs11-check/blob/main/docs/file-isolation.md)
- [Changelog](https://github.com/mingulov/pkcs11-check/blob/main/CHANGELOG.md) and [plans](https://github.com/mingulov/pkcs11-check/blob/main/docs/roadmap.md)

## Help and contributions

Did a test judge your module wrongly? Please tell us: [feedback and bug reports](https://github.com/mingulov/pkcs11-check/blob/main/FEEDBACK.md).

To work on pkcs11-check itself:

```bash
git clone https://github.com/mingulov/pkcs11-check
cd pkcs11-check
uv sync
uv run pkcs11-check --version
```

Push all commits before you open a pull request: CI runs only once, when the request is opened. For
later commits, ask the maintainer to start it.

## License

[Apache License 2.0](https://github.com/mingulov/pkcs11-check/blob/main/LICENSE-APACHE) or [MIT](https://github.com/mingulov/pkcs11-check/blob/main/LICENSE-MIT), as you like. Test data and headers of
other projects are listed in [THIRD_PARTY_LICENSES.md](https://github.com/mingulov/pkcs11-check/blob/main/THIRD_PARTY_LICENSES.md).

OASIS Open approved the
[PKCS #11 Specification 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html) and the
[PKCS #11 Profiles 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/pkcs11-profiles-v3.2-os.html)
on 3 June 2026. “OASIS” and the names of its specifications are
[trademarks](https://www.oasis-open.org/policies-guidelines/trademark/) of OASIS Open. The cited
standards are © 2026 OASIS Open. All rights reserved. This project is independent of OASIS Open.
