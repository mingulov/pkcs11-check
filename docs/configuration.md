# Configuration

Settings merge from up to three layers, but **not every key reads every
layer** -- the `Layers` column on each table below is the contract. When a lower
layer is dead for a key, providing it there has no effect; `test` prints a
`Warning` naming the ignored setting instead of silently mis-scoping the run.

Layer shorthands: **CLI** (the `test` flag, or the global flag for `log_level`),
**env** (`P11TEST_<NAME>`), **TOML** (a key in `pkcs11_check.toml`),
**default** (built-in). Precedence among the live layers is CLI > env > TOML >
default. Keys are `snake_case` in TOML and in environment variables; the
matching CLI flags are `kebab-case` (`key_inject` becomes `--key-inject`).
Some keys have no CLI flag at all (`disabled_tests_file`, the dead keys).

To see what one invocation will actually use, run it with `--show-config`:

```console
$ pkcs11-check test --module /usr/lib/softhsm/libsofthsm2.so --show-config
```

It prints every key with its effective value and the winning source, then exits
without touching the module. Secrets render as `set`/`unset`, never values.

All settings are read and checked before the module is loaded. A mistake (an
impossible value, an unknown key, a file that is not valid TOML) is one line and exit
code 2. The line names the option, variable or key, never its value.

The TOML file is read from `pkcs11_check.toml` **in the current working directory**. There is no `--config` flag and no search of parent directories or home: if the file is not in the directory you run from, it is not read. That is the single most common reason a TOML setting appears to be ignored. (The next most common: the key's layers are CLI-only -- see below.)

A minimal file (only live TOML keys -- `module` and `slot` in TOML would be
ignored, with a warning):

```toml
disabled_tests_file = "disabled-tests.txt"
key_inject = "unwrap"
```

## Connecting to the module

| Setting | Env | Default | Layers | Meaning |
|---|---|---|---|---|
| `module` | `P11TEST_MODULE` | *(required)* | CLI only | Path to the PKCS#11 shared library. Required `--module` flag; env/TOML are never read. |
| `slot` | `P11TEST_SLOT` | `0` | CLI only | Slot **index** into the present-token slot list, not a raw slot ID. NSS uses slot 1. Only `--slot` applies; provided env/TOML values warn (in `test` and `scenario` runs and `--show-config`) and are ignored. |
| `pin` | `P11TEST_PIN` | none | CLI > env > TOML | User PIN. It is tried once before the run, and a wrong one ends the run there. When unset, no test logs in as the user. `--pin` bridges into the child environment. |
| `so_pin` | `P11TEST_SO_PIN` | none | CLI > env > TOML | Security Officer PIN, for the tests that need a genuine `CKU_SO` session. Without it those tests skip; the user PIN is never tried as SO PIN. A run with destructive tests that can use it checks it once before the first test, see [commands.md](commands.md#wrong-pins-that-a-run-sends). |
| `other_slot` | `P11TEST_OTHER_SLOT` | none | CLI > env > TOML | A second token of the module, for the tests that use two at once: a slot index or a PKCS#11 URI. Without it those tests skip; no other slot is ever chosen for you. See [commands.md](commands.md#a-second-token-for-the-tests-that-use-two). |
| `other_pin` | `P11TEST_OTHER_PIN` | none | env > TOML | User PIN of the second token. It is tried once before the run. `pin` is never tried on that token. |
| `other_so_pin` | `P11TEST_OTHER_SO_PIN` | none | env > TOML | SO PIN of the second token, for the destructive test that initializes it. |
| `interface` | `P11TEST_INTERFACE` | `auto` | CLI only | Interface version to request: `auto`, `2.40`, `3.0`, `3.1`, `3.2`. Only `--interface` applies. |

PINs that you configure are never logged or printed. Those from the environment or a settings file never get onto a command line; they travel to test subprocesses through the environment only. What you give with `--pin` or `--so-pin` is on the command line of `pkcs11-check` itself, and other users of the machine can read that as long as the run lasts, for example with `ps`. On a shared machine, set `P11TEST_PIN` and `P11TEST_SO_PIN` instead. If the module itself prints the user PIN, the SO PIN, one of the second token or `wrap_key_value`, the console output and the reports have `<redacted>` in its place. This covers plain text, text with escapes such as `\n` or `\xC3`, and hexadecimal bytes, also a dump of several lines. One with less than four characters stays, because it is a part of nearly every text. A PIN that is a word or a short number, such as `secret` or `1234`, is only replaced where it stands alone: not inside a longer word or number, and not in the name of a file or a test. The one PIN that a run can print is one that a destructive test made and could not take back, see [commands.md](commands.md#what---destructive-changes-on-a-token).

## Selecting what runs

| Setting | Env | Default | Layers | Meaning |
|---|---|---|---|---|
| `disabled_tests_file` | `P11TEST_DISABLED_TESTS_FILE` | auto-discovered | env > TOML | File of node-ids to exclude, one per line. There is no CLI flag; `--ignore-disabled-tests` skips the baseline for one run. When unset, a `disabled-tests.txt` in the resolved data directory is picked up automatically and the run says so. |
| `destructive` | `P11TEST_DESTRUCTIVE` | `false` | CLI only | Allow tests that can modify or destroy token state. Only `--destructive` applies; provided env/TOML values warn and are ignored. `--p11-destructive` in `PYTEST_ADDOPTS` counts as `--destructive`, with a warning. |
| `skip_unsupported` | `P11TEST_SKIP_UNSUPPORTED` | `true` | none (locked on) | Skip tests whose mechanism the module does not advertise. Always on; it cannot be disabled from any layer. |

The disabled-tests file is UTF-8, one pytest node-id per line. Lines starting with `#` are comments. Node-ids always use forward slashes, on every platform, so a file written on Linux matches on Windows. Build one with `list-tests`:

```console
$ pkcs11-check list-tests --match "rsa_signature" > proposed-disabled.txt
```

Review the output before replacing an active baseline. Redirecting into the baseline itself truncates it before the command can read it.

`list-tests` reads this same setting and, by default, **excludes** node-ids the baseline already disables, so its output matches what `test` would actually run. Pass `--include-disabled` to list them anyway, which is how you audit an existing baseline.

Matching is exact-first with two fallbacks: a `testcases/`-rooted tail comparison lets one baseline file work in both source and installed layouts, and a physical-identity comparison matches any head spelling that resolves to the same file. An entry that exactly names one collected test never falls back onto a namesake elsewhere. `list-tests` applies the same decision as the isolated `test` planners, so its output is what `test` would run.

The same decision applies in every mode, including `--isolation none`: a source-layout baseline entry also excludes its installed-layout twin in a non-isolated run (the banner reports the actual removals, never the input size).

A configured path that does not exist is an error (exit 2), never a silent full run.

## Vendor-range mechanisms (KMAC, SSH, SM3, SM4)

PKCS #11 v3.2 has no number for KMAC (NIST SP 800-185). The [draft of v3.3](https://github.com/oasis-tcs/pkcs11/blob/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6/working/headers/pkcs11t.h#L1275-L1277) has: `CKM_KMAC128` is `0x1E` and `CKM_KMAC256` is `0x22`. A module that offers these numbers is tested without any option, see [Draft of PKCS #11 3.3](interpreting-results.md#draft-of-pkcs-11-33).

A module can also have KMAC under numbers of its own, at or above `CKM_VENDOR_DEFINED` (`0x80000000`). Name them, and the same tests run:

```console
$ pkcs11-check test --vendor-mechanism KMAC_128=0x80001234 --vendor-mechanism KMAC_256=0x80001235 ...
```

The keys of an SSH connection (RFC 4253) are another case, because the draft has no number for them yet. There are two forms:

- `SSH_KDF` for the one of the draft,
- `SSHKDF_DERIVE` for the older one of Kryoptic: `--vendor-mechanism SSHKDF_DERIVE=0x8007678C`.

SM3 and SM4, the hash and the cipher of the Chinese standards, have no numbers in PKCS #11 at all. The names are `SM3`, `SM3_HMAC`, `SM3_HMAC_GENERAL`, `SM4_KEY_GEN`, `SM4_ECB`, `SM4_CBC`, `SM4_CTR`, `SM4_GCM` and `SM4_CCM`. Give those that the module has. The parameters are those of the SHA-2 and AES mechanisms with the same ending. The tests of SM4 need `SM4_KEY_GEN`, because a new key tells them the number of the key type.

The option works for each mechanism that has no number in the standard. It can be repeated. With `pytest` its name is `--p11-vendor-mechanism`.

A skip says why a test did not run:

- `no code point known to pkcs11-check`: nobody knows a number, so give one with the option.
- `not supported`: the number is known, and the module does not offer it.

## Isolation and resuming

See [file-isolation.md](file-isolation.md) for what they do.

| Setting | Env | Default | Layers | Meaning |
|---|---|---|---|---|
| `isolation` | `P11TEST_ISOLATION` | `auto` | CLI > env > TOML | `auto`, `file`, `test`, or `none`. |
| `resume` | `P11TEST_RESUME` | `false` | CLI > env > TOML | Continue the run in the state file. The flag can only switch it on. |
| `stop_on_failure` | `P11TEST_STOP_ON_FAILURE` | `false` | CLI > env > TOML | Stop after the first failed unit; with `isolation = "none"` after the first failed test. The flag can only switch it on. |
| `state_file` | `P11TEST_STATE_FILE` | `.pkcs11-check-isolation-state.json` | CLI > env > TOML | Where a run keeps what `--resume` needs. |
| `policy_file` | `P11TEST_POLICY_FILE` | `.pkcs11-check-isolation-policy.json` | CLI > env > TOML | Where `auto` keeps which files crashed. |
| `max_crashes_per_file` | `P11TEST_MAX_CRASHES_PER_FILE` | `10` | CLI > env > TOML | With `auto` or `test`: skip the rest of a file after this many crashes; `0` is no limit. |

`profile` always runs all of its cases: it refuses `resume` and `stop_on_failure` from the environment or the file, and does not use `max_crashes_per_file`.

## Timeouts

| Setting | Env | Default | Layers | Meaning |
|---|---|---|---|---|
| `timeout_operation` | `P11TEST_TIMEOUT_OPERATION` | `30` | none (no reader) | Dead key: nothing reads it; per-operation timeouts are unimplemented. |
| `time_factor` | `P11TEST_TIME_FACTOR` | `1` | CLI > env > TOML | Multiplies every time limit and every waiting time, `--timeout` included. From 1 to 100. See [A slow module](#a-slow-module). |
| `timeout_test` | `P11TEST_TIMEOUT_TEST` | `180` | none (no reader) | Dead key: nothing reads it. The live knob is the `--timeout` flag (default 180), which coincidentally equals this default. |

The per-test `--timeout` (default 180s) is a freeze/runaway safety net, not a cap on slow work: the slowest legitimate tests (ACVP AES MCT, ~100k chained operations) take around 110s on transport-bound modules. It is at least 1; there is no value for "no limit".

### A slow module

A simulator can need many times as long as other modules. OP-TEE in an ARM machine that QEMU emulates is one example, a device behind a slow line another. The usual limits would call such a module a hang. Raise all of them together:

```bash
pkcs11-check test --module /usr/lib/libckteec.so --time-factor 10
```

or in the settings, which `doctor`, `cleanup` and `scenario` read too:

```toml
# pkcs11_check.toml
time_factor = 10
```

- It multiplies `--timeout`, the limits of the processes that a test starts, the first look at the module, the login check, the limits inside single tests and the time that threads get to do their work. With 10, the default `--timeout` of 180 becomes 1800 seconds.
- `--timeout` alone raises only the limit of each test. A probe, which is a process of its own inside a test, still gets 60 seconds then, with few exceptions.
- A healthy test ends as soon as it is done, so a large factor costs time mainly where the module really hangs. Tests that deliberately wait or work for a certain time take longer too.
- Not multiplied are `stress_seconds` and `idle_seconds`, which you choose yourself, short pauses between two looks at something, and downloads.
- `info` and `slot-events` take it from the variable `P11TEST_TIME_FACTOR` only.
- `plan-shards` and `test --shard-plan` refuse a factor. Test a slow module with [file jobs](ci-sharding.md#legacy-file-jobs) instead.
- If you start `pytest` yourself, the factor from the variable or the file applies too, but not to the `--timeout` of pytest: give that one in full.

A run in which a test or a probe reached a limit says so at its end and names this option. If the same test still reaches the limit with a much larger factor, the module hangs.

## Tests that need more time

| Setting | Env | Default | Layers | Meaning |
|---|---|---|---|---|
| `stress_seconds` | `P11TEST_STRESS_SECONDS` | `0` | env > TOML | Each test with several threads or processes repeats its work for so many seconds. `0` does a few rounds. |
| `idle_seconds` | `P11TEST_IDLE_SECONDS` | `0` | env > TOML | One test makes no call for so many seconds, and then the session, the login, a session object and an operation must still be there. `0` skips it. |
| `lost_connection_cmd` | `P11TEST_LOST_CONNECTION_CMD` | none | env > TOML | One test runs this command, which stops the other side of the module, and then each call must return an error. Without it the test is skipped. |
| `restore_connection_cmd` | `P11TEST_RESTORE_CONNECTION_CMD` | none | env > TOML | Starts the other side again after that test. |

Faults that need two calls at the same moment can need thousands of rounds. The default finds the frequent ones and costs little; for the rare ones set `P11TEST_STRESS_SECONDS=60` and select the tests with `--marker stress`. A test uses at most half of `--timeout` for it, so raise that too for a longer run.

A module that passes its calls on to a service can lose an application that is quiet for too long. Many such limits are 30 or 60 seconds, so `P11TEST_IDLE_SECONDS=90` finds most of them. The test needs a `--timeout` that is at least 30 seconds longer.

### When the other side of a module goes away

For a module that passes its calls on to a service or over a network, `test_lost_connection.py` checks what the application gets when that service is gone. It must get an error code. It must not be ended by `SIGPIPE`, and no call may wait without an end.

```toml
# pkcs11_check.toml
lost_connection_cmd = "systemctl --user stop my-hsm-service"
restore_connection_cmd = "systemctl --user start my-hsm-service"
```

What the commands must do:

* `lost_connection_cmd` ends the other side, or the connection to it, before it returns. Nothing may start the service again at once: if all calls still work, the test is skipped and says so. If the service has a process for each connection, end that one too.
* `restore_connection_cmd` starts it again and returns; the service goes on in the background. It must also work if the service still runs. Then the test waits up to 20 seconds until a session opens. Leave it out if something else starts the service again, or if you run only this test. Without the service, the later tests of the run fail.
* Exit code 0 means that it worked. Any other code is reported as a mistake in the settings, not as a finding about the module.

Each command is split into words and run without a shell, so `|`, `>`, `*` and `$NAME` have no effect; put such things into a script. On Windows write paths with `/`, or in single quotes. A command has 30 seconds, or more with [`--time-factor`](#a-slow-module). After that it is ended with everything that it started. It gets no PIN and no key from the environment, and what it prints is not shown.

The calls are made in a process of their own. With the default `--timeout` of 180, a call that does not return for about a minute counts as a hang, so a module with a longer time limit of its own needs a higher `--timeout`, and one that is slow in general a [`--time-factor`](#a-slow-module). The setting is refused with `--isolation none`, with several workers and in planned shards, because other tests would lose their connection too.

## Memory next to the buffers of a call

| Setting | Env | Default | Layers | Meaning |
|---|---|---|---|---|
| `watch_memory` | `P11TEST_WATCH_MEMORY` | `true` | env > TOML | On Linux the data of each call stands next to pages that nobody may touch, so a module that reads or writes beside one, or uses one after the call, is found. On macOS and Windows none of that is looked for, and the end of the run says so. If another process reads the memory of the tests, as on runners of GitHub, the end of the run says that too: use only PINs and keys made for tests there. On every system an output buffer has a pattern in it before the call, so output that is reported and was not written is found. See [Reads beside a buffer](probe-soundness.md#reads-beside-a-buffer-pages-that-nobody-may-touch). |
| `watch_reads` | `P11TEST_WATCH_READS` | `true` | env > TOML | `false`: a *read* beside the data of a call, or after it, is no finding. Writes are still found. For a machine on which another program reads the memory of the tests, and the findings make no sense. |

## Unloading the module

| Setting | Env | Default | Layers | Meaning |
|---|---|---|---|---|
| `unload_module` | `P11TEST_UNLOAD_MODULE` | `true` | env > TOML | Each test process, and each other process that loads the module, takes it out of memory at its end, after `C_Finalize`, as a program with plug-ins does. See [The module leaves the memory](file-isolation.md#the-module-leaves-the-memory). |

## Output and diagnostics

| Setting | Env | Default | Layers | Meaning |
|---|---|---|---|---|
| `output` | `P11TEST_OUTPUT` | `rich` | CLI only | `rich`, `json`, or `junit`. Only `--output` applies. `--output-file` needs `json` or `junit`. |
| `log_level` | `P11TEST_LOG_LEVEL` | `INFO` | CLI only | Standard Python level name. Only the global `--log-level` flag applies. |
| `rv_trace` | `P11TEST_RV_TRACE` | `false` | CLI > env > TOML | Record every `CK_RV` per test. See [rv-trace-design.md](rv-trace-design.md). The `PKCS11_CHECK_RV_TRACE` switch (below) also enables it. |
| `rv_trace_compact` | `P11TEST_RV_TRACE_COMPACT` | none | CLI > env > TOML | Keep only the last N trace entries instead of all; at least 1. |

## Key provisioning

Only relevant when importing key material rather than generating it on-token. These options help the tests that need one certain key and ask for it in this way: known answers for RSA, ECDSA, EdDSA and ECDH, AES key wrap, and the Wycheproof cases for AES-GCM, AES-CBC and HMAC-SHA-256. Every other test imports its keys with `C_CreateObject`, and records it as an expected failure if the module refuses that. `provisioning.json` counts how the keys came into the token.

| Setting | Env | Default | Layers | Meaning |
|---|---|---|---|---|
| `key_inject` | `P11TEST_KEY_INJECT` | `off` | CLI > env > TOML | `off`, `unwrap`, or `force-unwrap`. Anything else fails validation. |
| `wrap_key_source` | `P11TEST_WRAP_KEY_SOURCE` | `bootstrap` | CLI > env > TOML | `bootstrap` generates a KEK; `configured` uses one you supply, and needs `wrap_key_label` or `wrap_key_handle`. |
| `wrap_key_label` | `P11TEST_WRAP_KEY_LABEL` | none | CLI > env > TOML | Find the configured KEK by `CKA_LABEL`. Only one private or secret key on the token may have this label. |
| `wrap_key_handle` | `P11TEST_WRAP_KEY_HANDLE` | none | CLI > env > TOML | Find the configured KEK by object handle. Many modules give each process other handles; use `wrap_key_label` then. |
| `wrap_key_value` | `P11TEST_WRAP_KEY_VALUE` | none | CLI > env > TOML | Symmetric KEK as hex; must decode to 16, 24 or 32 bytes, validated when the config is built. |
| `wrap_mech` | `P11TEST_WRAP_MECH` | auto | CLI > env > TOML | Try only this unwrap mechanism: `CKM_RSA_AES_KEY_WRAP`, `CKM_RSA_PKCS_OAEP` or `CKM_AES_KEY_WRAP_KWP`. By default they are tried in this order. |
| `wrap_rsa_bits` | `P11TEST_WRAP_RSA_BITS` | `2048` | CLI > env > TOML | RSA KEK size, 1024 to 16384. |
| `wrap_oaep_hash` | `P11TEST_WRAP_OAEP_HASH` | `auto` | CLI > env > TOML | `auto`, `sha1`, or `sha256`. |
| `allow_external_provision` | `P11TEST_ALLOW_EXTERNAL_PROVISION` | `false` | CLI > env > TOML | Opt-in acknowledgement for external-tool provisioning. |
| `external_provision_cmd` | `P11TEST_EXTERNAL_PROVISION_CMD` | none | CLI > env > TOML | Command template; see [the external command](#the-external-command). |

### The external command

A module may refuse to import a key that a test needs. With `allow_external_provision` the tool then calls
your command, which loads the key in another way. It runs without a shell and has 120 seconds. These
placeholders get a value for each object:

| Placeholder | Value |
|---|---|
| `{keyfile}` | Path of a file with the object, for your user only. It is deleted when the command ends. |
| `{label}` | One new word for each object. The command must give the object exactly this label. |
| `{key_class}` | `secret`, `private` or `public`. |
| `{key_type}` | Name of the key type, such as `CKK_AES` or `CKK_EC`. |

The file has the bytes of a secret key, and a private key as PKCS#8 in DER. A public RSA or EC key is a
SubjectPublicKeyInfo in DER, and another public key is the value of `CKA_EC_POINT`. A later version may
also ask for `cert` and `data`. Let your command fail for a class that it does not know.

Your command has to log in, so it finds the user PIN of the run in the environment variable `P11TEST_PIN`.
The SO PIN, the PINs of a second token and the wrap key are not there.

The tool does not tell your command what the key is for, so give it every use that its type can have:
encrypt, decrypt, sign, verify, wrap, unwrap and derive. An EC private key without derive, for example, lets
all ECDH tests fail with `CKR_KEY_FUNCTION_NOT_PERMITTED`.

If the command fails, the skip text of the test says why, without the command itself, and so does the end of
the run.

## Recovery for daemon-backed providers

CLI flags only (`--recover-mode`, `--recover-cmd`); off by default, and a default run behaves exactly as if the feature did not exist.

| Flag | Default | Meaning |
|---|---|---|
| `--recover-mode` | `off` | `off`, `wait` (pause for an external supervisor to restart the daemon), or `cmd` (run `--recover-cmd`). |
| `--recover-cmd` | none | Command to restart the provider. Run as an argument list, never through a shell. Supplying it implies `--recover-mode cmd`. Also reads `P11TEST_RECOVER_CMD`, which `--recover-mode off` switches off; the two flags together are refused. |

Detection is a liveness probe between test units, never a list of error codes: modules return `CKR_DEVICE_ERROR` and similar during normal operation, so an error-code trigger would fire constantly on healthy modules. Configured hint RVs only decide *when* to probe, never that the daemon is dead. Units that failed while the daemon was going down are re-run against the restarted daemon and their false failures dropped; a unit that repeatedly kills the daemon is quarantined instead of retried forever. The daemon death itself is always recorded as a finding.

A daemon that is reachable but degraded -- answering, only ever more slowly -- is **not** detected. That needs a different signal than reachability.

## Empty PIN semantics

Two states: a user PIN is either configured (non-empty) or absent. An
empty string (`--pin ""`, `P11TEST_PIN=`, TOML `pin = ""`) normalizes to
absent at the configuration boundary, so every layer agrees:

- **Absent** (no PIN, or an empty one anywhere): nothing logs in; tests
  that need a PIN skip with an explicit reason, and so do tests that the
  module refuses for want of a login, see
  [interpreting-results.md](interpreting-results.md#a-token-that-needs-a-login-and-no-pin).
- **Non-empty**: sessions log in; PIN-needing tests run.

Explicit empty still wins over the environment (as absent): `--pin ""`
with a set `P11TEST_PIN` does not inherit the env value. There is no way
to log in with a literally empty user PIN; genuine empty-PIN tokens are
not supported (no test path ever logged in with one). An empty SO PIN
means "not configured" too: the SO tests skip and nothing is sent.

An empty `state_file`, `policy_file` or `disabled_tests_file`, in a variable
or in the file, means "not set": the next layer or the default applies.

A PIN must be UTF-8 text, as PKCS#11 requires. Any other bytes in a variable are an error
(exit code 2), and nothing is sent.

## Environment variables that are not settings

These have no TOML or CLI equivalent. The operator knobs first, then the
full inventory (most of it internal parent/child plumbing -- do not export
those by hand).

| Variable | Meaning |
|---|---|
| `PKCS11_CHECK_NO_COLLECTION_CACHE=1` | Bypass the collection cache. First thing to try if test collection behaves oddly. |
| `PKCS11_CHECK_FORK=0` | Start every test and helper process as a new program. By default, on Linux, they begin as copies of a process that has done its imports, which takes less time. |
| `PKCS11_CHECK_LOOP=0` | Let pytest's own loop run the tests. By default a shorter one does it if it knows this version of pytest and all plugins that are loaded. The results are the same. |
| `PKCS11_CHECK_RV_TRACE` | Switch the probe subprocesses read for the CK_RV trace. Distinct from `P11TEST_RV_TRACE`, which is the `rv_trace` setting above. |
| `PKCS11_CHECK_RV_TRACE_COMPACT` | Ring-buffer window size the probe subprocesses read. |
| `PKCS11_CHECK_DATA_DIR` | Override the vector-data directory (default: repo `data/` in dev checkouts, else `~/.local/share/pkcs11-check/data/`). |
| `PKCS11_CHECK_COUNTERS_FLUSH_K=N` | Counter sidecar snapshots every N evidence units, for SnapshotSink roles (preflight) only. Worker roles journal every unit regardless of K; probe children pin to 1. The default (`1`) is exact. A crash can lose the unflushed tail (up to N-1 units), always flagged incomplete. Garbage warns and falls back to `1`. |
| `PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES` | Cap, in plain integer bytes, for one module-reported output allocation (default 1 GiB). Missing/empty quietly means the default; garbage or non-positive warns and falls back to 1 GiB. |

Test vectors and the list of tests are kept in a form that loads faster, in `~/.cache/pkcs11-check`
(`$XDG_CACHE_HOME/pkcs11-check` if that is set, `%LOCALAPPDATA%\pkcs11-check\cache` on Windows). A run with all
vectors needs about 300 MB there. A file that no run used for 30 days is removed. You can delete the folder at any
time; the next run makes it again.

Full inventory (operator knobs above plus internal bridges like
`PKCS11_CHECK_RUN_ID`, `PKCS11_CHECK_ISOLATION`, or
`PKCS11_CHECK_COUNTERS_DIR`, which the CLI/runner sets for its children
itself): `PKCS11_CHECK_BUILD_PROVENANCE`,
`PKCS11_CHECK_COUNTERS_ATTEMPT`, `PKCS11_CHECK_COUNTERS_DIR`,
`PKCS11_CHECK_COUNTERS_FLUSH_K`, `PKCS11_CHECK_COUNTERS_ROLE`,
`PKCS11_CHECK_COUNTERS_UNIT`, `PKCS11_CHECK_DATA_DIR`,
`PKCS11_CHECK_DESELECT_FILE`, `PKCS11_CHECK_DISABLE_COLLECTION_PROBES`,
`PKCS11_CHECK_FINGERPRINT_ENV_KEYS`, `PKCS11_CHECK_FINGERPRINT_ENV_PREFIXES`,
`PKCS11_CHECK_FORK`,
`PKCS11_CHECK_FRAMEWORK_VERSION`, `PKCS11_CHECK_ISOLATION`,
`PKCS11_CHECK_KEEP_PROBE_PARAMS`, `PKCS11_CHECK_LOOP`,
`PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES`,
`PKCS11_CHECK_MODULE_ISSUES`, `PKCS11_CHECK_NO_COLLECTION_CACHE`,
`PKCS11_CHECK_PIN_FOLDER`,
`PKCS11_CHECK_PREFLIGHT_EVIDENCE`, `PKCS11_CHECK_RUN_ID`,
`PKCS11_CHECK_RV_TRACE`, `PKCS11_CHECK_RV_TRACE_COMPACT`,
`PKCS11_CHECK_RV_TRACE_JOURNAL`, `PKCS11_CHECK_RV_TRACE_JOURNAL_DIR`,
`PKCS11_CHECK_SELECTION_MANIFEST`, `PKCS11_CHECK_STATE_INLINE_RECORDS`,
`PKCS11_CHECK_THROWAWAY_MODULE`, `PKCS11_CHECK_TOKEN_CONF_ENV`,
`PKCS11_CHECK_TOKEN_MINT_CMD`, `PKCS11_CHECK_UNIT_CHILD`. The list can be
incomplete; this command gives the current one:
`grep -rho 'PKCS11_CHECK_[A-Z0-9_]*' src/ --include='*.py' | sort -u`.

## When a setting seems to be ignored

1. Check the `Layers` column above -- or run with `--show-config`. A CLI-only key (`slot`, `interface`, `module`, `output`, `log_level`) never reads env/TOML, and a dead key (`timeout_operation`, `timeout_test`, `max_sessions`, `skip_unsupported`) is read from nowhere; `test` warns when it sees one provided, naming the live knob to use instead.
2. Check precedence among the *live* layers -- a CLI flag beats the env var, which beats the TOML file. An old `P11TEST_*` exported in your shell silently wins over the file you are editing.
3. Check the working directory -- `pkcs11_check.toml` is read from the directory you run in, and nowhere else.
4. Check the spelling -- an unknown key in the file is an error (exit code 2). It is named if it is close to a real one, otherwise only its line is given: with the two sides of a line exchanged, the key is the PIN. A `P11TEST_*` variable that no setting has is a warning, because it may belong to another program; its value is not shown. `test`, `list-tests` and `plan-shards` check all settings of the file and of the variables in the same way.
5. For anything collection-related, re-run with `PKCS11_CHECK_NO_COLLECTION_CACHE=1`.

Note: `max_sessions` has no table row because it has no live layer and no live knob -- nothing reads it, and the `--sessions` flag is likewise ignored. It is kept only so old TOML files still parse.
