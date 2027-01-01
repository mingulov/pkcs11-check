# Getting started with SoftHSM2

A complete, copy-pasteable walkthrough: install `pkcs11-check`, create a SoftHSM2
config and token from scratch, run the suite, and read the results. SoftHSM2 is a
pure-software PKCS#11 provider, so it needs no hardware and is the easiest way to
try the tool.

The token store, configuration and saved reports go under `./pk-demo`.
Use a fresh directory and demo credentials. For your own provider,
follow the [Developer Guide](developer-guide.md).

## 1. Install

```bash
# Option A: isolated tool install (recommended)
uv tool install pkcs11-check          # or: pipx install pkcs11-check

# Option B: a throwaway venv
python -m venv venv && . venv/bin/activate
pip install pkcs11-check
```

Install SoftHSM2 from your distro if you don't have it:

```bash
sudo apt-get install -y softhsm2        # Debian/Ubuntu
# the module is then at /usr/lib/softhsm/libsofthsm2.so  (or /usr/lib/<arch>/...)
```

## 2. Create a SoftHSM2 config and token

SoftHSM2 is told where to keep its tokens by the `SOFTHSM2_CONF` environment
variable, which points at a config file. Keep both inside the demo directory:

```bash
mkdir ./pk-demo && mkdir ./pk-demo/tokens || exit 1
cat > ./pk-demo/softhsm2.conf <<'EOF'
directories.tokendir = ./pk-demo/tokens
objectstore.backend = file
log.level = ERROR
EOF

# point SoftHSM2 at it (use an ABSOLUTE path so it works from any directory)
export SOFTHSM2_CONF="$PWD/pk-demo/softhsm2.conf"
# tokendir must also be absolute for SoftHSM2 - rewrite it now that we know $PWD:
sed -i "s#= ./pk-demo/tokens#= $PWD/pk-demo/tokens#" ./pk-demo/softhsm2.conf

# initialise one token (label + user PIN 1234 + SO/admin PIN 5678)
softhsm2-util --init-token --free --label demo --pin 1234 --so-pin 5678
```

`SOFTHSM2_CONF` must be exported in **every** shell where you run `pkcs11-check`
- if it isn't set, SoftHSM2 falls back to its system config and won't see your
token.

SoftHSM2 itself does not benefit from keeping its token files on a RAM disk. For
software tokens that sync every write, see
[ram-disk-token-files.md](ram-disk-token-files.md).

## 3. Check the setup

`doctor` verifies the module loads and the slot/PIN/token are usable, and tells
you the exact next step for anything that fails:

```bash
pkcs11-check doctor --module /usr/lib/softhsm/libsofthsm2.so --slot 0 --pin 1234
```

Note: `--slot` is a **0-based index** into the token-present slots, *not* the
provider's internal slot ID. The example uses index `0` in the fresh store.
Run `pkcs11-check info --module <lib>` to list them.

`doctor` reports bundled KAT data separately from the presence of downloaded
Wycheproof and ACVP directories. Run `pkcs11-check fetch-data --status` to
check the downloaded sources.

## 4. Run and see results

Start small. This run takes some minutes and prints a summary to the console. A
failed test, and so exit code 1, is normal here: the suite also finds faults of
SoftHSM2. [Interpreting results](interpreting-results.md) explains the numbers.

```bash
pkcs11-check test --module /usr/lib/softhsm/libsofthsm2.so --pin 1234 --slot 0 \
    --match "test_encrypt or test_sign or test_digest" \
    --state-file ./pk-demo/first-state.json --policy-file ./pk-demo/first-policy.json
```

To **save** a machine-readable report, add `--output json --output-file`; the
files land in the directory of the path you give:

```bash
mkdir ./pk-demo/reports && \
pkcs11-check test --module /usr/lib/softhsm/libsofthsm2.so --pin 1234 --slot 0 \
    --match "test_encrypt or test_sign or test_digest" \
    --state-file ./pk-demo/reports/state.json --policy-file ./pk-demo/reports/policy.json \
    --output json --output-file ./pk-demo/reports/results.json

# read the results
cat ./pk-demo/reports/results.json            # consolidated summary (counts, env)
head ./pk-demo/reports/report.jsonl           # raw phase and framework records
```

`./pk-demo/reports/` then contains `results.json` (summary), `report.jsonl`
(setup, call and teardown phases plus framework events), `quality.json`
(run quality findings and warnings) and
[`processes.jsonl`](integration-contract.md#processesjsonl) (each process that
called the module, with its calls and the place where it ended). Two more
files are there only when the run collected their data:
`coverage.json` (mechanism coverage) and `provisioning.json` (how keys got
into the token).

## 5. Run the full suite

Keep the first report. Use a separate output directory for the wider run
on the demo token. The optional download supplies external test vectors.
Without them the corresponding cases are skipped. Bundled vectors still
work, and any tests that require separate permission keep that requirement.

```bash
pkcs11-check fetch-data all
mkdir ./pk-demo/full && \
pkcs11-check test --module /usr/lib/softhsm/libsofthsm2.so --pin 1234 --slot 0 \
    --state-file ./pk-demo/full/state.json --policy-file ./pk-demo/full/policy.json \
    --output json --output-file ./pk-demo/full/results.json
```

## 6. Run it in Docker (optional)

Prefer a container? [docker-examples.md](docker-examples.md) has a self-contained
SoftHSM2 image you can build and run in one shot, plus an example that compares two
SoftHSM2 versions (2.7.0 and the main branch) with `pkcs11-check compare-results` and
`compare-coverage`.

## Troubleshooting

- **`CKR_TOKEN_NOT_RECOGNIZED` / no slots** - `SOFTHSM2_CONF` is not exported, or
  points at the wrong file, or the token was never initialised. Re-check step 2
  and confirm with `pkcs11-check info --module <lib>`.
- **`subprocess_per_test file was not expanded to per-test units`** on a *full*
  run - a test file could not be split into single tests. With `--resume` from an
  older state file, start again without `--resume`. Otherwise use `--isolation file`:
  ```bash
  pkcs11-check test --module /usr/lib/softhsm/libsofthsm2.so --pin 1234 --slot 0 \
      --isolation file --output json --output-file ./pk-demo/reports/results.json
  ```
- **Anything else** - run `pkcs11-check doctor` first; it diagnoses the module,
  slot, PIN, token, and vector data and prints the next step.
