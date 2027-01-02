# Commands Reference

If you develop a module, start with the [Developer Guide](developer-guide.md).
For dedicated measurements, see [Provider Behavior Profile](profile.md).

## Standard commands (always use `uv run` prefix)

```bash
uv run pkcs11-check version              # check CLI works
uv run pkcs11-check feedback             # how to report a problem; works offline and sends nothing
uv run python -m pytest tests/test_python_source_syntax.py tests/test_security_subprocess_regressions.py tests/test_subprocess_result_policy.py  # fast syntax/generated-subprocess gate
uv run python -m pytest tests/           # run meta-tests
PKCS11_CHECK_SIM_LLP64=1 uv run pytest $(cat tests/_llp64_sim_files.txt)  # sentinel-value sim: contract tests with CK_UNAVAILABLE_INFORMATION collapsed to its 32-bit spelling (value-level only, not an LLP64 ABI proof)
uv run ruff check src/ tests/            # lint
uv run ruff format src/ tests/           # format
uv run mypy src/                         # type check
```

> **Never** run bare `ruff`, `mypy`, or `pytest` - they are inside the uv venv.

The fast syntax/generated-subprocess gate covers ordinary Python syntax under
`src/` and `tests/`, plus representative dynamically generated child scripts
used by crash-survival tests. It does not replace provider runs; it prevents
broken local test code from being counted as provider evidence.

## Running the suite against a module

```bash
uv run pkcs11-check test --module /path/to/module.so --pin 1234
```

### Selecting a token

A run targets one token. `--slot N` is its position, counted from 0, in the ordered list of slots that hold a token; it is not the module's slot ID. `--uri` is the alternative: a [PKCS#11 URI](https://www.rfc-editor.org/rfc/rfc7512.html) that names the token by its own fields. `test`, `profile` and `doctor` accept it.

```bash
uv run pkcs11-check info --module /path/to/module.so --show-uri
uv run pkcs11-check test --module /path/to/module.so --uri 'pkcs11:token=Lab%20A;serial=000731' --pin 1234
```

`info --show-uri` prints, for every token, a URI that matches only that token in the same inventory. It uses as few token fields as it can, so a serial number appears only when it is needed to tell tokens apart; `info` without the option prints no serial numbers. A URI marked as transient relies on the slot ID, which a module may assign differently next time. When no URI can be given, `info` says why, for example because the token information changed between two reads.

`info --compare-interfaces` answers another question: a module can list several interfaces, also two with the same name and version, so which of them works? The option uses each listed standard interface once (`PKCS 11` with version 2.40, 3.0, 3.1 or 3.2), one after the other and each in a process of its own. The function list of `C_GetFunctionList` is the first row and never replaces another one. Every step has a result of its own: look-up, initialization, whether the same token is there, a SHA-256 (or SHA-1) digest of a short public text if the token offers it, and clean-up. There is no login, and nothing is made on the token. If the token wants a login for the digest, has no free session, or its policy does not allow the digest, that step is `unknown`. Without the option nothing of this happens.

An entry is asked for with its own name, version and flags. A module may give an interface with more flags than asked for, and with flags 0 any one of that name and version. So the entry is used only if name, version, flags and function list of the answer are those of the entry in the list. `ambiguous` means that no request names this entry without doubt: two entries are the same, its flags are not known, the list is incomplete, or the module gives another entry. An interface with another name or version is `not tried`, because the layout of its functions is not known. No function of such an entry is called. These two results and `unknown` do not change the exit code; a `failed` step gives 3.

`info` ends with exit code 0 when the module answered every question. It ends with 3 when the module cannot be loaded or crashes, and also when only a part could be read, for example when a call fails or `C_GetMechanismInfo` returns `CKR_OK` but does not set a key size. The text then names each missing part. If the module fails only at the end, in `C_Finalize` or when it leaves the memory, `info` shows the whole answer, says what happened, and ends with 3. Mechanism flags that the module does not set are only a warning, because `info` does not show flags. Wrong options give 2.

| Attribute | Matches |
|---|---|
| `token`, `serial`, `manufacturer`, `model` | The token's label, serial number, manufacturer and model |
| `slot-description`, `slot-manufacturer` | The description and manufacturer of the slot that holds the token |
| `slot-id` | The module's numeric `CK_SLOT_ID`, in decimal; not a position |

Every attribute given must match exactly. Values keep their case and their leading zeros, only the standard blank padding is ignored, `+` is a literal plus sign, and reserved or non-ASCII characters are percent-encoded. Other attributes and every query part (`pin-value`, `pin-source`, `module-path` and the rest) are refused: pass the module with `--module` and the PIN as usual. Error messages never repeat the URI.

A URI cannot be combined with a slot given in any other way: `--slot` (including `--slot 0`), `P11TEST_SLOT`, or `slot` in `pkcs11_check.toml`. The run stops before the module is loaded.

The URI must match exactly one token whose fields the module reports consistently; no match, several matches or an unreadable field stop the run. The URI is resolved once, and each process that later uses the token first confirms that it is still the same token in the same position. If it cannot, for example because the token was swapped or `C_GetTokenInfo` now fails, the affected tests fail or end as errors; they are not skipped or expected to fail, and no other token is used. A test that re-initializes the selected token changes what identifies it, so later tests then fail in the same way. `--resume` needs the same selection as the run it continues.

With `--uri` the confirmation makes additional `C_GetTokenInfo` calls (and `C_GetSlotInfo` calls for the slot attributes). They are counted as session provisioning, not as calls made by a test. Planned shard runs, disposable profile runs and session-object profiling do not accept `--uri`; use `--slot` there.

### A second token for the tests that use two

Some tests need two tokens of one module at the same time, for example to show that a login on one of them is no login on the other, or that a key handle of one never works in a session of the other. They run only if you name the second token, because every other slot may hold somebody's real token. Without it they are skipped, and the text says how to name one.

```bash
export P11TEST_PIN=1234 P11TEST_OTHER_PIN=5678
uv run pkcs11-check test --module /path/to/module.so --slot 0 --other-slot 1
```

`--other-slot` takes a position, as `--slot` does, or a PKCS#11 URI, as `--uri` does. `P11TEST_OTHER_SLOT` and `other_slot` in `pkcs11_check.toml` do the same. In a list for `--worker-config`, each `[[worker]]` has its own `other_slot`.

| Setting | Meaning |
|---|---|
| `P11TEST_OTHER_PIN` | The user PIN of the second token. Without it nobody logs in there, and the tests that need a login on it are skipped |
| `P11TEST_OTHER_SO_PIN` | The SO PIN of the second token, only for tests with `--destructive` that initialize it again |

The PINs of the second token are its own: no PIN of the tested token is ever tried on it. They have no option on the command line, so that no other process can read them. Before the first test the run opens the second token once and tries its PIN once; the SO PIN only with `--destructive`. The run stops if the token is missing, refuses its PIN, is the tested token itself, or cannot be told apart from it by label, serial number, manufacturer and model. The head of the output and `second_token` under `run.selection` in `results.json` give its position.

The tests create objects on the second token and remove them again, all with a label of their own. **With `--destructive` a test changes its user PIN and takes the change back, and with its SO PIN another one initializes it, which destroys everything on it.** Planned shard runs and profile runs do not accept a second token.

### Using several tokens at once

A run normally uses one token. If you have several independent tokens of the same module, `--worker-config` lists them and `--workers N` shares the test files among up to N separate worker processes. Without `--worker-config`, `test --workers N` still uses one token and warns when N is greater than one. Workers share the files of one run, shards share a selection across jobs, and a matrix repeats the selection for each build or provider.

You can load the same module in each worker and use `env` to select an independent store. Both workers may have `slot = 0` when the module sees a separate token in each store. See the [Haskoki setup example](../.github/haskoki/with-tokens.sh) for the disposable-store pattern.

```toml
# workers.toml
[[worker]]
id = "a"
uri = "pkcs11:token=Lab%20A"        # or: slot = 0
env = { SOFTHSM2_CONF = "/lab/a.conf" }
pin_env = "LAB_A_PIN"               # name of the variable that holds the PIN

[[worker]]
id = "b"
uri = "pkcs11:token=Lab%20B"
env = { SOFTHSM2_CONF = "/lab/b.conf" }
pin_env = "LAB_B_PIN"
```

```bash
uv run pkcs11-check test --module /path/to/module.so --worker-config workers.toml --workers 2
```

**A module with only one token.** Many modules have one token for each configuration. Then give each worker its own configuration. Every worker sees one token, at the same slot, and they share nothing:

```toml
[[worker]]
id = "first"
slot = 0
env = { MY_MODULE_CONF = "/lab/first/module.conf" }   # its own store too

[[worker]]
id = "second"
slot = 0
env = { MY_MODULE_CONF = "/lab/second/module.conf" }
```

This works because each worker starts processes of its own, which load the module with these variables. Initialize the tokens before the run, with different labels. Without `--worker-config` the option `--workers` changes nothing: one token is used, and a warning says so.

| Setting | Meaning |
|---|---|
| `id` | Name of the target in messages and results |
| `slot` or `uri` | The token, selected as described above; give exactly one |
| `env` | Variables that configure the provider for this target. Names that configure the test tool, pytest or Python are refused |
| `pin_env`, `so_pin_env` | Names of the variables that hold the user PIN and the SO PIN. The PIN itself never goes into the file |
| `other_slot` | A [second token](#a-second-token-for-the-tests-that-use-two) of this target: a position or a URI |
| `other_pin_env`, `other_so_pin_env` | Names of the variables that hold the PINs of the second token |
| `independent` | `true` states that this target is separate although the tool cannot tell it from another one |

**What stays the same.** A test file runs on one token from start to end, in its normal order, and no two test processes ever use one token at the same time. Results are reported in the normal order. Crashes, timeouts, retries and `--max-crashes-per-file` are handled as in a run with one token. There is no list of tests that are allowed to run this way: every selected test runs.

**Which file starts first.** The longest, so that no long file is left alone at the end. How long a file takes depends on the module, so the times come from an earlier report: the one at `--output-file`, which this run replaces, or the one that `--prior-results` names. Without a report, files that need over 4 GiB of memory and three files with few but long tests start first, then those with the most tests. This changes only how long the run takes.

**Requests that the module accepted in another file.** A module that refuses a request which it accepted earlier in the run contradicts itself, and the test fails. Within a file this is known at once. Between files, equal requests are compared when all files are done, in the normal order of the files and of the tests in them, whichever token they used: the end of the output lists each result that changed and names both tests, and says if they ran on different tokens. For the same reason `--stop-on-failure` does not stop at a contradiction that is found this way. A test that was skipped because the module said that it has no such function becomes a deviation if the function worked for another request in any file. Requests are equal if what a module may look at is equal, also the state of the session. Of a label or an ID only the length counts, in steps of 20, 32 and 64 bytes. A device or general error for a request that was accepted before counts like a refusal. For an operation such as a digest or a signature the amount of data counts instead: such an error is a failure if the same kind of operation worked with as much data before. For the import of a secret key the size and the attributes are enough, but only if no correct module may dislike its value: a DES key with wrong parity or an AES-XTS key with two equal halves is compared with the very same key only. A refusal is no contradiction if another object may have the label, the ID or the value.

**A module that stops taking objects.** After a refused import, an object like one that the same token accepted earlier in the run is sent, and the test fails if it is refused now. It gets a new label and ID, and a secret key a new value, because a module may allow each of them only once. That finding belongs to the token where it happened. **With several workers a module that stops taking objects at some point can pass**, because each token then sees fewer objects: if no such object was accepted on that token before, there is nothing to compare with. Test such a module with one worker. With `--isolation none` it can fail more tests, because one process also remembers the private keys, which are never written down for another one. A module that answers the same request in the same way every time gets the same results with any number of tokens.

**What must be true of the tokens.** They must be separate, with the same mechanisms and capabilities. Before any test starts, each token is opened and compared with the first one, and each PIN is tried once. The run stops if a token is missing, refuses its PIN, answers the login differently from the others, differs in its capabilities, is listed twice, or cannot be told apart from another. Either every token has a PIN or none has; the same goes for the SO PIN. A target without `pin_env` uses the PIN of the run. A second token belongs to one worker alone: it must be neither a target nor the second token of another worker, and either every worker has one or none has. Test processes also run side by side, so a daemon or a device behind the tokens must accept that. If the provider limits sessions or slows down under load, that limit applies to all the tokens together and can change results; compare with a run on one token before you rely on it.

`--workers` is 1 by default; then only the first target is used. The list replaces `--slot`, `--uri`, `--other-slot`, `P11TEST_SLOT`, `P11TEST_OTHER_SLOT`, and `slot` and `other_slot` in `pkcs11_check.toml`, and cannot be combined with them. With several workers, profile runs, `--isolation none`, `--resume`, `--stop-on-failure`, the recovery options and `--wrap-key-handle` are refused. `results.json` names the target of every test file under `workers`. If a target crashes or does not answer before the tests start, `failed_worker` names it.

**If a token is lost during the run.** After a file that did not pass, and once more at the end, a worker confirms that its token is still there. A lost token gets no more files; the other workers run them. The last worker goes on, as a run on one token does. The run then fails and is marked incomplete, and `lost_targets` in `results.json` gives the reason and the files that ran since the token was last confirmed: findings in them can come from the missing token and not from the module. A merge keeps this, and the report shows it first. A file that gives its token a new label or serial number looks like a lost token too; use `--workers 1` for such tests.

### Several slots on one server

Some modules are a client of a server that has many slots. One server is enough for several workers: make one slot for each worker, give every token its own label, and name the tokens by label. A slot number can change when the server starts again, a label does not.

```toml
[[worker]]
id = "slot1"
uri = "pkcs11:token=pkcs11-check-1"

[[worker]]
id = "slot2"
uri = "pkcs11:token=pkcs11-check-2"
```

All workers then use the same server at the same time. Before you rely on the results, know this:

- **Compare once with one worker.** A test that passes alone and fails with four workers has met a limit of the server, or a value that all slots share.
- **A server that dies takes all slots with it.** Stop the run then: the failures after that point say nothing about the module.
- **A request that never ends keeps costing time.** The test ends at its `--timeout`, but the server can go on computing and slow down the other slots. A timeout in another file can come from this. Repeat that file on a fresh server before you call it a finding.
- **Some tests use new random keys in each run.** A test that differs once can depend on such a value and not on the number of slots. Repeat it with one worker too.
- **Keep the store in memory** if the server can do that. The tests make and delete many objects.

The repository has two scripts for local runs and for its own CI. They make the tokens in memory, write the worker list, run the command and delete everything afterwards. Both need Linux.

```bash
# BouncyHSM: one server, four slots. Needs the ASP.NET Core 10 runtime (dotnet).
export VERSION=2.4.0 SHA256=24317bae53ed3963b0479afb2af1f5f98c58be844232bd07f6a11cffbfca6310
bash .github/bouncyhsm/fetch.sh ~/bouncyhsm
P11TEST_SO_PIN=12345678 bash .github/bouncyhsm/with-tokens.sh ~/bouncyhsm 4 \
  uv run pkcs11-check test --module ~/bouncyhsm/native/Linux-x64/BouncyHsm.Pkcs11Lib.so --pin 1234

# Haskoki: four tokens, each with a store of its own.
export VERSION=0.10.0.0 SHA256=4f7e2646bf4e043cda9c2497d0424cbd3c16c47c2b18418c4bf9cc0eb3e7cc41
bash .github/haskoki/fetch.sh ~/haskoki
P11TEST_SO_PIN=12345678 bash .github/haskoki/with-tokens.sh ~/haskoki 4 \
  uv run pkcs11-check test --module ~/haskoki/lib/libhaskoki.so --pin 1234
```

`BOUNCYHSM_LOG=FILE` keeps the log of the server. If the server ends before the tests, the script stops them, prints that log and returns 3.

### Shared or network HSMs

Run against a **dedicated, disposable test token or partition**. Use one
independent store per concurrent worker and coordinate access to the
server with its operator. A distinct worker ID, a different directory, or
serializing commands does not isolate objects on a shared token.

* A run of all tests makes many calls: about 480,000 with SoftHSM2, and
  about 4,400 of them are logins. If each call takes 100 ms, that is
  13 hours, and some services bill each operation. Begin with
  `--marker smoke`. With JSON output, `processes.jsonl` then has the
  number of calls of each function.
* `hardware` and `hardware_only` are registered pytest marker names, not
  a shared-use allowlist or a guarantee of a nonempty selection. Inspect
  the selected cases before scheduling work.
* CLI `--destructive` (pytest `--p11-destructive`) enables tests marked
  `destructive`: they change PINs or spend PIN attempts, try to
  initialize a token, work as the security officer, or test stored
  objects. See [What `--destructive` changes on a token](#what---destructive-changes-on-a-token).
  It switches the tests of this package. A test of your own with this marker runs without the
  option too, so select it with `--marker` yourself.
  Leaving it off **does not make other tests read-only**.
  For example, the access-level visibility matrix creates both session
  and persistent objects. The token-copy test requests a persistent
  source and expects a persistent copy. Neither example needs that marker.
  `list-tests --preview-effects` shows this for the tests that were
  [reviewed for it](#preview-what-the-selected-tests-may-do-to-a-token).
* The labels of the objects that tests store on the token begin with
  `p11chk-`, followed by a group for the run and a part of its own for
  each object: `p11chk-<group>-<suffix>`. So a test does not find the
  objects of another run by their label. A few tests with several processes
  use a group of their own. Direct pytest without a run ID uses a local
  group. A few tests need an exact label or none, and tests that count all
  objects still see those of other runs.
* Tests remove their objects, nearly always also after a failure. That is
  best effort: a refused operation, a crash, a time limit or a failed re-open
  can leave objects behind. See [What a run left on a token](#what-a-run-left-on-a-token).
* Most tests keep only a few small objects on the token at a time, but
  there is no fixed limit.

### What a run left on a token

`cleanup` lists the token objects whose label begins with `p11chk-`. With `--remove` it destroys them:

```bash
P11TEST_PIN=... uv run pkcs11-check cleanup --module /path/to/module.so --slot 0
P11TEST_PIN=... uv run pkcs11-check cleanup --module /path/to/module.so --slot 0 --remove
```

```text
  removed: secret key p11chk-heeiy2vksy-7wgv3lyb25fxwl
  removed: data object p11chk-heeiy2vksy-lvomrdbxuyvlcy
Objects with a label that begins with p11chk-: 2
Removed: 2
Left alone: 2 with another label
Left alone: 1 that show no label
```

* **Do not use `--remove` while a run uses the token**: its objects have such labels too. To take only those of one run, give its group: `--label-prefix p11chk-heeiy2vksy-`. A prefix that does not begin with `p11chk-` is refused.
* The label is read from each object itself, and once more directly before the object is destroyed. An object that shows no label or another one is never touched. An object of your own whose label begins with `p11chk-` counts as one of ours.
* The PIN is sent once. If the token refuses it, the command ends. Without a PIN it sees only public objects.
* Exit codes: 0 if it listed the objects or removed all of them, 1 if some could not be removed, 2 for a mistake in the options or a refused PIN, 3 if the module failed. If the module fails to read some labels, the other objects are still listed, and the exit code is 3: objects of ours may be missing in the list.

### SO PIN (CKU_SO tests)

```bash
# SO PIN for the CKU_SO tests (CKA_TRUSTED import and others). Without it they skip:
# the user PIN is never tried as SO PIN. Prefer the env var over the flag:
P11TEST_SO_PIN=... uv run pkcs11-check test --module /path/to/module.so --pin 1234 --destructive
```

### Wrong PINs that a run sends

**A configured user PIN that is wrong** is tried once in a run: one login checks it before the
first test. If it is wrong, locked, expired or was never set, or if the token has no user to log
in (`CKR_USER_TYPE_INVALID`), the run ends there with one message and exit code 2. With several workers or shards, this is once for each token and each
shard. A resumed run whose earlier part has findings keeps exit code 1.

**A configured SO PIN** is checked by a login of its own, after that of the user, if the run has
`--destructive` (for a planned shard: if the plan selects destructive tests) and one of its test
files can use the SO PIN. The run looks at the files, not at `--match` or `--marker`; a resumed
run looks at the files that are left. A wrong, locked or expired SO PIN ends the run in the same
way. Without `--destructive` the SO PIN is not checked, and a locked one does not stop the run.

The check sends nothing to a token that is write-protected, has a PIN reader
(`CKF_PROTECTED_AUTHENTICATION_PATH`), says that one try is left (`CKF_SO_PIN_FINAL_TRY`) or does
not say it because `C_GetTokenInfo` fails, nor after a refused user PIN. Destructive tests can then still send the SO PIN, except on a token
with a PIN reader, where they skip. If the token answers with something that is not about the
PIN, such as `CKR_USER_TYPE_INVALID`, the run goes on and the tests judge it.

A test that sends a wrong or missing user PIN, or the SO PIN, to the token of the run first reads
the token flags with `C_GetTokenInfo`. If that fails, the tries left are not known: the test ends
without sending a PIN, and the failure is recorded.

The numbers below are the most that one `pkcs11-check test` run of one token sends on purpose.
They assume that the configured PINs are right.

**Default run.** A default run sends one wrong user PIN (`test_wrong_pin`, only with a
configured PIN) and no wrong SO PIN. That test does not run when the token shows
`CKF_USER_PIN_COUNT_LOW`, `_FINAL_TRY` or `_LOCKED` after a good login.

Three tests without the `destructive` mark send the configured SO PIN in a state in which the
token must refuse the login, whatever the PIN is: `test_user_cannot_login_as_so` and
`test_so_login_while_user_logged_in` while the user is logged in, and
`test_so_login_requires_rw_session` while a read-only session is open. If the configured SO PIN
is wrong, a module that looks at the PIN first can count these as wrong tries.

A correct module counts nothing else. A module that also counts the following as wrong tries
can see one more, so two in the worst case: `C_LoginUser` with the right PIN and an empty user
name. After one refusal no other test in the same process sends it, and none does while a
`CKF_USER_PIN_*` counter flag is set. Two of the three tests that send it do so while the user is
logged in. If a module counts it there too, the worst case is four with `--isolation test`, which
runs each test in a process of its own.

**Destructive run** (`--destructive`). Up to 68 wrong user tries: the wrong-PIN test above (1),
the same through `C_LoginUser` (1), the old PIN after a change by another process (1),
the PIN timing test (50), seven PIN content tests (7), five unknown user names (5), and the
empty user name, the NULL PIN login and a `C_SetPIN` with a NULL old PIN (3, only on a module
that counts them). With `--isolation test` the empty user name goes out five times instead of
once, so up to 72. A good login follows each try, so a token that resets its
counter does not lock. A token that does not reset it can be locked: use a disposable token.

With a configured SO PIN, up to 3 wrong SO tries: the wrong SO PIN test (1, followed by a
good SO login) and two crash probes with a NULL PIN, one for the login and one for
`C_InitToken` (2, only on a module that counts them; a good SO login follows each one).
Without a configured SO PIN: none.

The retry-countdown and `CKR_*` tests that lock a token on purpose use their own throwaway
token and are not counted here.

**Second token.** A default run sends no wrong PIN to a [second token](#a-second-token-for-the-tests-that-use-two). With `--destructive` and its user PIN, one test sends it one wrong user PIN, followed by a good login.

**A good PIN that is refused later.** If the token accepted the PIN and then answers
`CKR_PIN_INCORRECT` or `CKR_PIN_LOCKED` to the login before a test, no other test logs in, with any
`--isolation` and on any worker: each login would be one more wrong try. The run ends with exit code
2 and says which test met it, as [after a changed PIN](#what---destructive-changes-on-a-token). The
tests that send a wrong PIN on purpose do not count for this.

**PIN reader.** Some tokens take the PIN only at their own reader. They set
`CKF_PROTECTED_AUTHENTICATION_PATH` and refuse a PIN in the call. `pkcs11-check` cannot log in
there: a login without a PIN would make the token wait for a person, so it is never tried.

* With `--pin`, the run ends before the first test with one message and exit code 2, if the
  token refuses the PIN with `CKR_ARGUMENTS_BAD`.
* Without a PIN, the run tests what needs no login. Its last message says that the token wants
  the PIN at its reader and that the tests with a login did not run.
* A module that sets the flag and still accepts the PIN of the call is tested as usual. Only the
  wrong-PIN tests and the tests that send the configured SO PIN skip, because such a module may
  ignore the PIN.

**Crash or hang.** A crash or hang during one of these calls repeats it once, because the
runner runs that test again alone to confirm it. The setup of that rerun logs the user in, but
nothing resets the count of a wrong SO PIN in between. After a crash probe with a NULL argument
that ended in the call, another process sends the good logins. An
interrupted run that is started again can send it again.

### What `--destructive` changes on a token

Three tests change the user PIN for a moment: `test_set_pin_changes_pin` and
`test_a_new_pin_stays_when_another_process_writes` (`C_SetPIN`) and, with a configured SO PIN,
`test_so_can_init_pin` (`C_InitPIN`). The other PIN is random. It has the
length and the kinds of characters of the configured one, so digits stay digits, and it is
neither a sequence nor a repetition. The length is adapted only if it is outside of
`ulMinPinLen` and `ulMaxPinLen`. The test logs in with it only after the module accepted it.

In the second test, other processes do all this. The old PIN is tried once in between, unless the
token shows `CKF_USER_PIN_COUNT_LOW`, `_FINAL_TRY` or `_LOCKED`. The test with several
processes does not change the PIN then. If a module undoes the change, the new PIN is the one
wrong try.

The test then sets the configured PIN back and checks it with a login. A token that keeps a PIN
history can refuse its former PIN. With a configured SO PIN, the security officer then sets it
once with `C_InitPIN`.

**If the PIN stays another one, the run stops.** This also holds when a test process ends between
the change and the way back: a crash, a time limit or Ctrl+C. No other test logs in, on any
worker, because each login would be a wrong try. The run ends with exit code 2, the results are
incomplete if tests are left, and the last message on stderr says which PIN the token has now:

```text
INCOMPLETE The user PIN in slot 0 is 8024 now. A destructive test changed the PIN, and the token does not take the configured one back: C_SetPIN returned CKR_PIN_INVALID; no SO PIN is configured for C_InitPIN. ...
```

This is the only place where `pkcs11-check` prints a PIN: one that it made itself. It never
prints a PIN that you gave. A planned shard gets the receipt state `incomplete` with the reason
`pin_changed`. If the command itself is killed, it cannot print the text. It is then in a file
in the folder `pkcs11-check-pins-*` in the directory for temporary files; only your user can read it.

Five tests call `C_InitPIN`, `C_SetPIN` or `C_InitToken` with a NULL argument on your token. A
correct module refuses them. A module that accepts one can change a PIN or erase the token. The
probes of `C_InitPIN` and `C_InitToken` send the configured SO PIN, so that such a module really
gets to the NULL argument. If it accepts that, the security officer sets the configured user PIN
again; objects that were erased are lost. A login with the configured PINs follows each call, and
the run stops in the same way if the token refuses them; nobody knows the new PIN then.

Tests that initialize a token or lock a PIN on purpose need a throwaway token of their own, with
these three variables. If one is missing, they skip.

| Variable | Value |
|---|---|
| `PKCS11_CHECK_THROWAWAY_MODULE` | Path of the module for these tests, usually the one that you test |
| `PKCS11_CHECK_TOKEN_CONF_ENV` | Name of the variable in which this module looks for its configuration file |
| `PKCS11_CHECK_TOKEN_MINT_CMD` | Command that makes one new token; it runs in a shell for each test and has 120 seconds |

Before each of these tests the module is asked which tokens it shows, once with your usual
configuration and once with the one of the command. If a token is there both times, it may be your
own, for example because of a typing error in the name of the variable. The test then sends nothing
and skips with that reason. Tokens count as the same if label, serial number, manufacturer and model
are equal.

In the command, `{token_dir}` is a new empty folder and `{conf_path}` the path of the
configuration file, which the command must write. The token must be the first one that the module
shows, and it must be initialized with the SO PIN `87654321` and the user PIN `1234`. The folder is
removed after the test. The command gets none of the PINs that you configured. If it fails, the skip
text says why. An example for SoftHSM2:

```sh
export PKCS11_CHECK_THROWAWAY_MODULE=/usr/lib/softhsm/libsofthsm2.so
export PKCS11_CHECK_TOKEN_CONF_ENV=SOFTHSM2_CONF
export PKCS11_CHECK_TOKEN_MINT_CMD='mkdir "{token_dir}/tokens" &&
  echo "directories.tokendir = {token_dir}/tokens" > "{conf_path}" &&
  SOFTHSM2_CONF="{conf_path}" softhsm2-util --init-token --free --label throwaway \
    --so-pin 87654321 --pin 1234'
```

### Test profiles (marker selection)

Use `--marker` for a pytest marker expression (`-m`). Both `--match` and
`--category` use pytest keyword matching (`-k`). A nonempty `--match` takes
precedence over `--category`. For example, a keyword in the name of a file or
of its folder (`security`, `x509`) can match even when a test has no marker
with that name. Preview the selection
with `list-tests` using the same module, slot and filters. A preview shows
what can be collected. Check the report for what actually ran.

```bash
uv run pkcs11-check test --module <so> --marker smoke                            # smoke subset
uv run pkcs11-check test --module <so> --marker "not (wycheproof or acvp or cctv or stress or fuzz or slow)"  # main suite
uv run pkcs11-check test --module <so> --marker "wycheproof or acvp or cctv"     # vector-related suites
uv run pkcs11-check test --module <so>                                           # full collection
```

Collection size depends on fetched data and the selected release corpus.
A marker selects items, never a vector source. The `acvp` marker, for
instance, covers generated-key ECDH exercises, while its ECDH
known-answer cases come from Wycheproof (`pkcs11-check fetch-data
wycheproof`), not from the NIST ACVP files. With those vectors missing,
pytest may collect an empty-parameter skip placeholder instead. Count
neither generated exercises, placeholders, nor a dry listing as executed
known-answer comparisons; check the vector IDs and the outcomes.

A selection can be empty. `list-tests` then prints no node-id, exits 0 and warns on stderr that
the selection is empty. `test` with the same selection runs nothing and ends with
`0 tests matched the selection (nothing to run)` and exit code 2. A test that was selected and
skipped is different: the report has it, with the reason.

#### Checks about validations (`fips`)

`--marker fips` selects the checks of what a module tells about its validations. PKCS#11 v3.2
has two places for that, and these are all the checks with this marker:

| Test file | What it checks | When it is skipped |
|---|---|---|
| `test_validation_objects.py` | `CKO_VALIDATION` objects can be searched for; their type, authority type, level and module ID can be read; they cannot be changed | All but the search: the token shows no `CKO_VALIDATION` object |
| `test_session_validation_flags.py` | `C_GetSessionValidationFlags` writes the flags of the last operation, and each set bit is the `CKA_VALIDATION_FLAG` of a validation object | The module does not have the function, or it returns `CKR_FUNCTION_NOT_SUPPORTED` |
| `test_session_validation_flags.py`, order of operations | The flags belong to the last operation that completed in this session: not to an earlier one, to another session, or to a digest that was refused, cancelled or not finished | As above, or the module gives all digests the same flags, so that its answers cannot be told apart |

Which mechanism gets a flag is the policy of the module, so no test expects a certain flag. A
flag that depends on an earlier operation or on another session is a failure, because the
module then says two things about one operation. A digest that did not complete and still
changes the flags is a deviation.

Modules without these v3.2 features skip most of them, which is no fault. The marker selects
tests. It says nothing about an approval, a FIPS mode or a validation of the module: a run does
not certify FIPS or Common Criteria compliance, whatever its result. `TestFIPSMode` in
`test_vendor_extensions.py` is not in the selection. It keeps its name for saved node-ids, but
it is a smoke test that reads the token flags, and none of these tells a FIPS mode.

`--marker fips186_4_legacy` is independent of that. It selects the RSA vectors that NIST ACVP
made for FIPS 186-2 and FIPS 186-4, in `acvp/test_acvp_rsa.py` and
`acvp/test_acvp_rsa_keygen.py`; those for FIPS 186-5 have no such marker. Without the ACVP files
(`pkcs11-check fetch-data acvp`) the selection is empty. Old vectors are test data and no
statement about an approval either.

`--match` and `--category` do not see these two markers on the tests of the suite, nor
`key_is_a_means`, so saved name patterns select the same tests as before they existed. Use
`--marker` for them. Your own test files can use these markers; there `--match` sees them like
any other marker.

### Fast vs full: long-running test cases (`slow`)

A small set of individually long-running cases (RSA-4096 ops/keygen, DSA/DH
parameter generation, AES large-multiblock, leak/churn/fuzz loops) carry
`@pytest.mark.slow`. They are *not* the high-count vector files (wycheproof/acvp
are thousands of fast cases and stay in the basic run). The `pkcs11-check test`
command has convenience flags:

```bash
uv run pkcs11-check test --module <so> --skip-slow   # basic/fast: -m "not slow"
uv run pkcs11-check test --module <so> --only-slow   # only the long-running cases
uv run pkcs11-check test --module <so>               # full: everything (default)
```

`--skip-slow`/`--only-slow` compose with `--marker` (e.g. `--marker acvp
--skip-slow` → `-m "(acvp) and (not slow)"`). The full profile still runs every
case subject to opt-in and capability checks - `slow` is a *selection*
profile, never a way to hide a finding.

### External-tool interop (opt-in)

Interop tests that shell out to foreign binaries (`p11-kit`,
`openssl`) or load a foreign module in-process (the `p11-kit-proxy`
load test) are skipped by default: those paths make provider calls
no framework channel can see -- including native backend dispatch
inside a loaded proxy -- so running them would silently break
whole-tree counter reconciliation. Opt in explicitly:

```bash
P11TEST_ENABLE_EXTERNAL_TOOL_INTEROP=1 uv run pkcs11-check test --module <so> --marker interop
```

The tools use the module of the run: p11-kit gets a temporary configuration with this module only,
and `openssl` loads it through the pkcs11-provider. Without that provider these tests are skipped.

## What a run prints and writes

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
- **Pre-execution**: how many of the skipped tests were decided before they started.
  They are part of the skips above, not more of them.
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

### Files in the current directory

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

## Running a call scenario

```bash
uv run pkcs11-check scenario case.xml --module /path/to/module.so --output-file report.json
uv run pkcs11-check scenario --report report.json
```

Runs the calls of an XML file in the format of the OASIS PKCS#11 Profiles and compares the answers, see [Call scenarios](scenarios.md). A file that can change or replace something on the token, also by storing a new object, needs `--destructive`.

## Test vector data

```bash
uv run pkcs11-check fetch-data --status      # show what's present/missing
uv run pkcs11-check fetch-data all           # fetch all sources (~800 MB)
uv run pkcs11-check fetch-data wycheproof    # fetch individual source
uv run pkcs11-check fetch-disabled           # fetch disabled-tests baseline
uv run pkcs11-check fetch-data pkcs11-profiles  # examples for `scenario`; not part of `all`
```

Fetching skips a source that is already current: the quick check compares
directory presence, repository, commit, archive digest and extraction
selection. New pinned fetches also record an extracted-payload stamp;
the quick check verifies its format and the commit date, **not** payload
bytes. Pass `--force` to re-fetch. An older receipt without the selection
key still reads current when the manifest has no selection (both read
empty); an omitted `include` and an explicit empty list both extract
unfiltered, but the old keyless receipt is current only for the omitted
shape. The fast path reads the receipt twice around the directory check
without a lock; the locked path checks once.

Use `fetch-data --status --output json` for a read-only metadata check.
Each source reports `pinned`, `fetched` (recorded commit or null), `state`
and `mismatches`. A stale record names **all** differing fields, even
when the commits agree. For example, `["include_sha256"]` means the
extraction selection changed or its required stamp is absent. A
`payload_sha256_v1` mismatch here means a malformed stamp, not a hash
of extracted files. The list is empty for other states.

A missing directory wins over any receipt. A present directory without
a usable commit is `unrecorded`. Repeated source names or repeated
fields in that source's receipt are ambiguous even if the values agree:
that source is not current, does not supply fetched provenance and will
not be skipped on a normal fetch. Unrelated unambiguous receipts remain
usable. A strict restore or planned run still requires an unambiguous
manifest as a whole. Neither the text nor JSON status verifies bytes.

For a **dedicated** public-data directory, see [read-only snapshot
verification](ci-sharding.md#data-only-lookup-and-verification).
`fetch-data --snapshot-key` prints a portable lookup key from bundled
pins, alone on one line. If it cannot, it exits with 2 and the output is
empty. Both commands take the names of several sources, such as
`"cctv wycheproof"`. `fetch-data --verify-snapshot --data-dir DIR` rechecks extracted
bytes without a download. For a restore add `--expect-receipt HEX`
from a trusted parent. An older unstamped directory can still be current
for fetch yet not qualify for transfer. On a miss prepare into a new empty
directory before planning. Never re-fetch on a worker of an existing plan.

## Other `test` options

| Option | Meaning |
|---|---|
| `--ckr-strict` | Makes only the return-code checks described in [What `--ckr-strict` changes](interpreting-results.md#what---ckr-strict-changes) fail instead of being a deviation |
| `--thread-safe` | Also run the tests in which two threads use one session at the same time. The standard leaves that undefined, so only a crash, a hang and a wrong result fail. Not possible with `--shard-plan` |
| `--time-factor N` | Multiply every time limit and every waiting time by N, for a slow module such as a simulator. See [A slow module](configuration.md#a-slow-module) |
| `--junit-file PATH` | Also write JUnit XML, with a case for each test; needs `--output json`. With `--output junit`, an isolated run has one case for each file or test that had a process of its own |
| `--no-collection-cache` | Collect the tests again instead of using the cached collection |

`pkcs11-check fetch-data --checksums` downloads the sources and prints their SHA-256. Every option of a command is listed by its `--help`.

## Disabled-tests file

A disabled-tests file deselects specific test node-ids from a run - use it to skip
node-ids that crash or hang a particular provider so the rest of the suite still runs.
It is a plain text file, one pytest node-id per line; blank lines and lines starting
with `#` are ignored. Node-ids always use forward slashes, on every platform (Linux,
Windows, macOS, FreeBSD):

```text
# provider X crashes on these; re-check after the vendor fix
src/pkcs11_check/testcases/security/test_ffi_length_boundary.py::test_encrypt_len_boundary[aes-cbc]
src/pkcs11_check/testcases/test_dual_function.py::TestDualFunction::test_digest_encrypt
```

Point a run at the file by env var or config:

```bash
# Environment variable (highest-precedence besides CLI):
P11TEST_DISABLED_TESTS_FILE=/path/to/disabled-tests.txt \
  uv run pkcs11-check test --module /path/to/module.so --pin 1234

# ... or in pkcs11_check.toml:
#   disabled_tests_file = "disabled-tests.txt"
```

A baseline named `disabled-tests.txt` in the resolved data directory is auto-discovered
if no path is given; pass `--ignore-disabled-tests` to run everything regardless.

To find the exact node-ids to list (including every parametrized variant) without running a
crashing suite, use `list-tests`:

```bash
# statically-parametrized tests (vectors) enumerate with no module:
uv run pkcs11-check list-tests --match "tc249-invalid and rsa_signature" > proposed-static.txt

# add --module to also enumerate mechanism-driven variants (matches a real run):
uv run pkcs11-check list-tests --marker "not slow" --module ./module.so > proposed-live.txt
```

`list-tests` writes one node-id per line (forward slashes on every platform). Pipes and
redirected files use UTF-8 so the disabled-file reader sees the same IDs regardless of
locale. The match count goes to stderr. Write to a new file, not the active baseline:
the shell truncates a redirected file before starting the command. `list-tests`
accepts the same `--match`/`--marker`/`--category`/`--skip-slow`/`--only-slow` selection as
`test`. An optional positional path scopes collection to a subset (e.g. one test file or
directory). Read the list as selected IDs: it proves no test ran and no capability is
supported, and the collection itself shifts with corpus, module, and configuration.

`--match` and `--category` are pytest keyword expressions, not structured capability
selectors. A nonempty `--match` wins over `--category`, while `--marker` filters
separately. A bare keyword such as `256` can catch a vector number from another curve,
and one curve can be spelled both `P-256` and `secp256r1`. Read the actual IDs before
scoping a run, and keep exclusions apart from skips, deviations and failures.

### Preview what the selected tests may do to a token

```bash
pkcs11-check list-tests --preview-effects test_digest.py digest \
  test_access_control.py::TestCopyObject test_access_levels.py
pkcs11-check list-tests --preview-effects --match "digest or copy" --output json > plan.json
```

`--preview-effects` shows, instead of node-ids, what a selection may do to the token. Use it before you book a test partition. It takes the same options as the listing and selects the same tests. It runs no test, needs no PIN and loads no module unless you give `--module`.

```text
Effects of 71 selected tests, from reviewed statements (no module was loaded)

  may write to the token                               15 (9 only under a condition)
  create session objects                               14
  want more than one session at once                   9
  change something for the whole token or application  7
  reviewed, none of these effects found                29
  unknown, not reviewed                                24

Most sessions at once, unknown tests not counted: 3
```

The reasons and the tests behind each number follow. A test can be in several categories. A reason that begins with `if` applies only in that case, for example if the token refuses a session object. What the session fixture of a test does, such as the login, is named once for all tests with it. For tests that want more sessions the text says how many they need at least: with fewer they are not carried out.

- **Unknown does not mean harmless.** A person has reviewed the tests of four families: digest, token copy, access visibility and asynchronous sessions. Every other test is `unknown`, also if it has no `destructive` marker. The text gives only the files and the number of these tests, JSON gives every ID.
- **The preview is no permission and no promise.** It says what the tests ask for. A crash, a refused clean-up or a faulty module can leave more behind. The run itself also opens a session and tries the PIN before the first test. Keep using a [disposable token or partition](#shared-or-network-hsms).
- **`--module` changes the selection only.** Then the module is loaded to collect the tests that depend on it, and the first line and `basis` in JSON name it. The statements about the effects stay the same: no limit of the token is looked up.

JSON has a `version`, now 1. Each entry of `cases` has `id`, `family`, `fixture`, `sessions` (`most` and `needed`) and `effects` with `kind`, `why` and `when`. `when` is `null` if there is no condition. The kinds are `token-write`, `session-object`, `extra-sessions`, `token-wide`, `none-found` and `unknown`. `totals` counts the tests of each kind, and `conditional` those of them that are there only under a condition.

### Name one test file

`test` and `list-tests` take paths and node-ids of tests. A name that does not
exist as a path is looked for in the installed test cases, with or without
`testcases/`, so these work in any folder:

```bash
uv run pkcs11-check list-tests test_digest.py
uv run pkcs11-check test --module ./module.so testcases/test_slot.py wycheproof
```

The tests of this package never use the pytest settings of a project around them, such as
`addopts` in its `pyproject.toml`. If you also name a test file of your own, the settings of
your project apply to the whole run.

If your current folder has a file or folder with that name, it is used. A node-id
from `results.json` or a report, which has no slash at the start, works too.

### When a test file moves to another directory

A release can move a whole test file. The move is recorded in the package, and
old paths keep working in these places:

- A disabled-tests entry with the old path still excludes its test, in `test`,
  `list-tests` and `plan-shards`. If the moved file has no such test in the
  selection, a warning names the entry before anything runs. Entries for other
  files behave as before. If a file of your own also has a test at the old
  `testcases/...` path, the entry excludes both.
- An old path or node-id given to `test` or `list-tests` selects the test at its
  new place, and one line says so.
- `compare-results` and `evidence-compare` compare the file under its new name
  and also show the difference without that mapping. `compare-results` needs the
  `report.jsonl` of both runs for this. Without it the file stays lost, the exit
  code is 1, and the output names the file that is missing or not usable.
  `evidence-compare` says why when it does not use a recorded move.

Only a move of a whole file is followed, also when the file moves again or back.
A renamed, split or removed test needs an updated entry. A saved plan or `--resume` state from before the move is
refused: make a new plan or start a new run. An `--expected-failures` file is not
translated: an old ID there is reported as `not_observed` until you update it.

#### Check saved policies before the next run

```bash
pkcs11-check list-tests --check-moves --expected-failures gaps.toml
```

`--check-moves` lists, instead of node-ids, the saved policies that need a look:
the entries of the `--expected-failures` file, the isolation promotions of
`--policy-file` (default: `.pkcs11-check-isolation-policy.json` in the current
folder) and the entries of the configured disabled-tests file. It collects tests
only and changes no file. It imports the shipped tests only: an entry for
another file is `unresolved` and that file is not looked at, unless you name it
as a target. For example:

```text
change: reviewed list (gaps.toml): testcases/test_sha3.py::TestSHA3Digest::test_sha3_abc[SHA3_256]
  current: testcases/digest/test_sha3.py::TestSHA3Digest::test_sha3_abc[SHA3_256]
  not observed any more: a run reports not_observed until the entry has the current ID
```

- `change`: the entry stops working. `current` is the one new ID or path; edit
  the file yourself. Parameters stay as written.
- `handled`: a disabled entry that still excludes its test.
- `unresolved`: no current ID can be given. The reasons include a split, renamed
  or removed case, a file that is still at the old path, both IDs in one file,
  a file that only has the same name, and a promotion of another installation.
- `not selected`: the ID is current, but the selection given to this command
  (targets, `--match`, `--marker` and so on) does not have it.

Entries that need nothing are not listed. The exit code is 0 whatever is listed,
and 2 if a policy cannot be read or the tests cannot be collected. Give
`--module` to include the cases that depend on a module. A promotion applies
only to the module and settings that saved it, which the short code after
`isolation promotion` identifies; the command does not check which module that
is.

A direct `pytest` command does not know about moves. A missing path is an error,
but an old `--deselect` is ignored without a message, so the test runs. Change
both by hand. For a move from `testcases/test_example.py` to
`testcases/digest/test_example.py`:

```bash
# path: before and after
uv run pytest src/pkcs11_check/testcases/test_example.py --p11-module ./module.so
uv run pytest src/pkcs11_check/testcases/digest/test_example.py --p11-module ./module.so

# --deselect: before and after
uv run pytest src/pkcs11_check/testcases --p11-module ./module.so \
  --deselect "src/pkcs11_check/testcases/test_example.py::TestExample::test_one[a]"
uv run pytest src/pkcs11_check/testcases --p11-module ./module.so \
  --deselect "src/pkcs11_check/testcases/digest/test_example.py::TestExample::test_one[a]"
```

## Review known findings without deselecting tests

Use `--expected-failures gaps.toml` to check a short reviewed list against a
run's own JSON report. It does **not** select tests or turn them into deviations.
Keep separate lists for different providers/configurations and review the
run provenance. Use the full node ID including parameters and the stable
classification fields from the failing call. Example for an arithmetic
fixture:

```toml
version = 1

[[case]]
nodeid = 'testcases/test_sum.py::test_sum[v2]'
note = "Operation not implemented yet; see issue #123"
reason = "not_operational"
operation = "Sum"
```

```bash
uv run pkcs11-check test --module /path/to/module.so --output json \
  --output-file out/results.json --expected-failures gaps.toml
# For planned execution, apply it once at strict merge, not on workers:
uv run pkcs11-check merge-shards --plan plan shard-0 shard-1 -o combined \
  --expected-failures gaps.toml --fail-on-now-passing
```

Version 1 is TOML (at most 1 MiB), in UTF-8 or as PowerShell 5 saves it. Each case needs a unique `nodeid`,
a nonempty public `note` and exactly one of these reasons: `not_operational`,
`nonspec_reject`, `honest_deviation`, `undeclared_capability`, `wrong_result`,
`accepted_invalid`, `self_contradiction`, `crash`. Include all non-null signature
fields: `kind`, `mechanism`, `operation`, `actual_ckr`, `source`, `vector_id`
(strings), `params` (string table), `expected_ckr` (ordered string array).
Omitting a field matches absence or null, not any value. There are no globs.
A test of a race, such as one with several processes, can fail in another way
from run to run. Add one `[[case.or]]` table for each further way, right after
its case, with the reason and all signature fields of that failure. It takes
nothing from the case above it, and only these ways count as expected.
If a test has several findings, add one `[[case.and]]` table for each further one, also below
a `[[case.or]]` as `[[case.or.and]]`. The test must have all of them and no other. A permitted
refusal (`sanctioned_refusal`) is no finding. If an entry is `changed`, the last lines of the run
name what was found instead, and which fields are not as listed.
`crash` is the crash of a probe process that the test saw. If the test process itself crashed,
no entry matches.
Path prefixes before the suite's `testcases/` root are layout-dependent;
parameter spelling remains exact. A value of 8 bytes or more in `actual_ckr` or `expected_ckr`,
such as a wrong plaintext, is compared by its length, because a new key gives another one in each
run. With a `source` or `vector_id` it is a known answer and is compared exactly.
A field that the report shows as `<redacted>` matches
each value that fits, so do not use a PIN that is also a usual key size or length, such as
`2048`. Never include secrets. Policy entries,
including notes, go into the JSON result.

Read `results.json.expected_failures` separately from `summary`:

- `expected`: one complete occurrence with clean setup and teardown and
  exactly the reviewed typed call failure. Only this reduces the separate
  `remaining.failed` or `remaining.xfailed` count.
- `now_passing`: plain pytest pass, not a proof of provider support or a
  root-cause fix. Inspect before removing the entry. `--fail-on-now-passing`
  makes this warning nonzero.
- `not_observed`: check spelling, selection, disabled cases and renames.
  `changed`, `skipped` and `ambiguous` (including retries) do not count as
  matches. A typed refusal or an XPASS is not a plain pass. A test whose process
  crashed is `ambiguous`; the entries of the other tests are still checked.
- `unverified`: e.g. incomplete run or missing session evidence. No reduced
  counts are published. A missing or unverified requested review is not a
  successful review.

The block identifies the exact policy and analyzed report bytes by SHA-256.
Raw failures, deviations, quality metrics, worker receipts and existing nonzero
exit codes stay visible. The remaining counts are **not** an overall CI
verdict: do not ignore diagnostics, incomplete evidence or nonzero exits.
Without these options the review is absent.

## Watching a card leave its reader and come back

`slot-events` shows what a client sees when a token is taken out and put back. Use a test card in a reader that nobody else uses:

```bash
uv run pkcs11-check slot-events --module /path/to/module.so --slot 0 --seconds 60
```

It asks `C_WaitForSlotEvent` without blocking, twice a second, for at most `--seconds`. Take the card out when it says so, wait for the message, and put the card back. After each event it reads the slots again, because only a visible change confirms an event. It follows the card by its label, serial number, manufacturer and model, not by its position, so it never takes another card for yours. It uses no PIN and opens no session. The report names the tokens `token 1`, `token 2` and has no serial number. `--output json` gives it as JSON, with a `version`.

| Result | Meaning |
|---|---|
| `target event confirmed` | An event came for the slot of the card, and the slots show the change. The report also says whether the card was found again, and at which `--slot`. |
| `inventory changed without an event` | A slot changed, and the module gave no event for it. |
| `event without a visible change` | The slot of the card had an event, but the card is there as before. Several changes can share one event, so this proves nothing: repeat it more slowly. |
| `unrelated event` | Only other slots had events. |
| `no event seen` | None within the time. This is normal for a software token. |
| `unsupported`, `refused` | `C_WaitForSlotEvent` is missing or returned an error. |
| `ambiguous identity` | The card shows no serial number, or two tokens look the same. The command stops then. |

The exit code is 0 only for the first result, 1 for the others, 2 for a mistake in the options and 3 if the module failed. An event that the module has before the watch begins is named and does not count. This was tested with a scripted module with two slots, and with OpenSC and a virtual card reader (vsmartcard): a card that leaves and comes back, a very short move, another card, and no move. It was not yet tested with a physical reader.

## Recovering a crashing daemon

A provider backed by a co-located daemon can crash the daemon mid-suite. Per-test isolation does not help: the test process does not crash, it just gets a persistent connectivity error, so every later test false-fails (a `CKR_DEVICE_REMOVED` cascade). Opt-in recovery detects the death between units and resumes once the daemon is back, without hiding the crash finding.

```bash
# Primary: pause for an external supervisor (systemd Restart=on-failure, docker restart policy)
uv run pkcs11-check test -m /path/to/module.so --recover-mode wait

# Convenience: for a daemon nothing else restarts, run a no-shell command each recovery cycle
uv run pkcs11-check test -m /path/to/module.so --recover-cmd "systemctl restart mydaemond"
```

- **`wait` (recommended)** executes nothing: it waits (`~60s` by default) and re-probes for the supervisor to bring the daemon back. Use `wait` whenever anything else restarts the daemon; a framework-invoked restart is not idempotent and would race the supervisor.
- **`cmd`** runs `--recover-cmd` (given alone, it implies `--recover-mode cmd`). The command is an **argv list, never a shell** (`shell=False`, tokenized with `shlex`), so provider output can never inject; no provider-derived data is interpolated. It gets no PIN and no key from the environment. Only use `cmd` when nothing else restarts the daemon.
- Recovery is **liveness-gated, not a CK_RV allowlist**: it fires only when a fresh-subprocess liveness probe confirms the provider is actually unreachable, so a normal rejection (e.g. kryoptic's `CKR_DEVICE_ERROR`/`CKR_GENERAL_ERROR`) never triggers it and no finding is masked. Default is `off` (inert; runs are byte-identical).
- Limitations: the probe is **reachability-only** (a daemon whose RPC front-end answers but whose crypto backend died is not detected: its real per-op results are recorded verbatim). A supervisor that restarts the daemon *before* the between-unit probe makes the brief outage invisible (the few units in that window keep their real observed failures). An unrecoverable daemon (recovery attempts or the global budget exhausted) aborts that provider's run honestly with a non-zero exit.

## Run a CI check and compare saved reports

`pkcs11-check ci` tests a module, compares it with an older report, and decides with one exit
code. `pkcs11-check-report compare` makes the same report from saved files. See
[Checks in CI](ci.md).

## Profile a configured test module

```bash
uv run pkcs11-check profile --list
uv run pkcs11-check profile --module /path/to/authorized-test-module.so --slot 0 --run-dir first-run
uv run pkcs11-check-report profile --report first-run/report.jsonl --results-json first-run/results.json
```

Profile uses the existing native test runner with a dedicated selection. The
read-only reporter does not load a provider. See [Provider Behavior Profile](profile.md)
for scope, authorization, exact selectors, and how to interpret the results.

## Artifact comparison

```bash
uv run pkcs11-check compare-coverage old/module-pooled new/module-pooled --fail-on-loss
uv run pkcs11-check compare-coverage old/coverage.json new/coverage.json --output json
```

Pass the baseline first and the candidate second. `compare-coverage` compares
provider-local mechanism coverage state buckets
(`accepted`, `attempted`, `rejected_cleanly`, crash/timeout, and compatibility
`invoked`) and exits 1 with `--fail-on-loss` if the candidate lost a baseline
state. Use it before trusting a speed change that rearranges sharding, skips, or
fast paths.

Compare two full result sets (per-target status crossings + summary-count deltas):

```bash
uv run pkcs11-check compare-results baseline/results.json current/results.json
uv run pkcs11-check compare-results base.json curr.json -v        # per-target detail
uv run pkcs11-check compare-results base.json curr.json --no-fail # report without failing
uv run pkcs11-check compare-results base.json curr.json --output json # machine-readable verdict
uv run pkcs11-check compare-results base.json curr.json --require-complete # for CI: also exit 4 on a gap
```

`compare-results` exits 1 when the candidate regresses (new failures, a test that begins to fail or crash in a file that was already red, lost coverage of a
previously-exercised target (a file with only skipped tests is none), an increase in the failure or crash/timeout count, an
unrecognized unit status, or a test that passed and is a deviation or skipped now). A file that is
no `results.json` ends with exit 2.

A test that has no result now, in a file that both runs have, is listed under a heading of its
own, and so is a failing or crashed file that is gone. Test sets change between versions, so
this alone keeps exit 0, but the last line then says how many results are missing instead of
`NO REGRESSIONS`. A test that gets better is no regression. It is listed too, by name. A test
that failed and is a deviation now has a heading of its own: the module still deviates from the
standard. So has a test that is skipped now, because it says nothing any more. Also listed is a test that is a deviation now and was skipped or absent before, for example because a new
version of the module has a new mechanism but refuses to use it.

`results.json` has no names for tests that passed. They come from the `report.jsonl` in the
same directory, so keep both files together. A log of another run is not used. Without a log that fits, the output has a `NOTE`,
missing tests and tests that no longer pass are given as a number. A test that another one
replaced is then not noticed, or counts as no longer passing if the new one does not pass.

Use `--require-complete` in CI and for a release sign-off. It asks in addition whether every
test of the baseline still has a result, and says so after the result of the comparison:

| Exit code | Meaning with `--require-complete` |
|---|---|
| 0 | Nothing got worse, and every test of the baseline is accounted for |
| 1 | A regression. It counts first; the gaps are still listed |
| 2 | Wrong options or an unusable input file |
| 4 | Nothing got worse as far as the files tell, but the evidence has a gap |

A gap is an incomplete run on one of the two sides (also a missing shard), a baseline without
any test, a file or test of the baseline without a result now, tests whose names are not
known, for example because a `report.jsonl` is missing, or a `report.jsonl` that is of another
run than the `results.json` next to it. The run IDs in both files show the last one. Files of
0.4.0 and earlier have no run ID, so it is not proven that they belong together, and that is a
gap too: make the baseline again with a version that writes run IDs. Equal numbers are not enough then: a
test may have replaced another one. New tests are no gap, and a file that moved is followed as
described below. The only exception is a file that was skipped before it started: nothing ran
in it and it has only a number of tests, so that number is compared and a `NOTE` says it.
`--no-fail` together with this option is refused. The option checks the continuity of the
results in the two files. It does not check that both runs used the same test data or the same
module, and does not say why a result changed.

Without the option, check in JSON that `verdict` is `no-regressions`, that
`incomplete` is `false`, and that there is no `missing_tests`: an incomplete input can still
yield exit 0. The text output has an
`INCOMPLETE` line for such an input, with the number of tests without a final result. Check the original
test or merge exit statuses as well. Use strict merge's vector reference to compare
individual positive vectors; the result comparator does not check which vectors ran.
For a test file that moved between the two versions it compares every phase of the test
cases, also from the `report.jsonl` next to each `results.json`. There a lost case is a regression.
Keep each `report.jsonl` in the directory of its own `results.json`: when one is missing,
damaged, or does not name as many cases as the results count, the cases are `unknown`, the
moved file stays lost and the exit code is 1.
`--output json` reports the same verdict as machine-readable JSON on stdout (schema, exit
codes, and error envelope: [integration-contract.md](integration-contract.md), "Results
comparison"); `--verbose` affects text only. Each side's verdict, tool version and
incompleteness come from one read of the corresponding file. Publish finished artifacts
before comparing: reading two paths is not a transaction.

For a worked end-to-end example - build two SoftHSM2 versions in Docker and diff them with
`compare-results` and `compare-coverage` - see [docker-examples.md](docker-examples.md).

## Compliance report

```bash
uv run pkcs11-check compliance-report --module /path/to/module.so --results results.json
```

The report lists the standard mechanisms and functions, and says which of them the module supports and the run called. Its list of mechanisms is a selection: `other_mechanisms` names the mechanisms of the token that are not in it. JSON is the default, `--output summary` prints tables.

`calls` is the number of calls that the run made to a function. A normal run does not record which test made a call. Such a function has the status `CALLED`, and the numbers of its tests and `aggregate.functions_tested` are `null` (`?` in the table). Run the tests with `--rv-trace` to see how many tests of each function passed or failed:

```bash
uv run pkcs11-check test --module /path/to/module.so --rv-trace --output json --output-file results.json
```

`UNKNOWN` is a function without a recorded call in a run that lost some of its records. If the run lost all of them, for example after a crash with `--isolation none`, every function is `UNKNOWN`: the report does not guess from the names of the test files. Without `--results` nothing is known about the functions.

When the module cannot be asked for its mechanisms, the report is still printed, but `mechanisms_error` gives the reason, `aggregate.mechanisms_supported` is `null` and every mechanism has the status `ERROR`. If it did not load or crashed, `interface_version` is `unknown`. Errors go to stderr, so stdout is only the report. The exit code is then 2 if the selected slot does not exist, and 3 if the module refused the question, did not load or crashed. `coverage_gap` is `null`, or says why the number of called functions is a lower bound, for example because a test process crashed.

## Deterministic-test verdict comparison

```bash
baseline/
├── report.jsonl
└── results.json
candidate/
├── report.jsonl
└── results.json

uv run pkcs11-check differential softhsm2=baseline/report.jsonl kryoptic=candidate/report.jsonl
```

Each provider input is a separate artifact directory containing `report.jsonl` and its sibling
`results.json`. `differential` compares provider verdicts on the same deterministic known-answer
vectors and names the odd-one-out per node-id. By default its scope is Wycheproof, ACVP, and
direct CCTV KAT modules; X.509 is excluded. Pass `--all` to compare every node-id and
`--min-providers N` to require N runs.

Validation is strict: duplicate provider names or report paths, incomplete or malformed logs,
invalid minima, zero comparable nodes, and a disconnected provider graph are errors. The
artifact provenance in `results.json` must match across providers. `--allow-unverified-provenance`
is a visible, unsafe escape hatch that warns while skipping only provenance verification.
It permits a missing sibling but not an unreadable or incomplete one. A present sibling's
summary and unit completion evidence are checked even under this override. Keep the report
and its sibling together in a finished, immutable artifact directory.
Exit 1 means a disagreement; exit 2 means invalid evidence. Even when the recorded calls
agree, failed or skipped teardown, failed finalization, and interrupted sessions are invalid
evidence, not a verdict on either provider. A session must finish with pytest status 0 or 1,
or status 5 (no tests collected) without test reports in that session. An empty session can
accompany other isolated units but cannot supply a vote.

## Per-provider classification report

Roll at-source classifications (and runner-side crash findings) up into per-provider
conformance reports. Run after a test run that produced a `report.jsonl` (the `test_cmd`
JSON path passes `--report-log` so the report plugin writes one).

```bash
# Single provider (bare paths; --provider names it; --results-json adds the totals and
# the crashes that ended a test process):
pkcs11-check-report --report-log /path/report.jsonl \
    --results-json /path/results.json --provider <name> --out <dir>

# Multi-provider (repeat NAME=path; writes _index.md + _universal.md too):
pkcs11-check-report \
    --report-log module-a=/p/a.jsonl --report-log module-b=/p/b.jsonl --out <dir>
```

Flags: `--report-log` (path, or `NAME=path`, repeatable), `--results-json` (optional, same
forms, for the totals and for crash and timeout findings; without it the report says
"passed unknown"), `--provider` (names the provider for the single bare-path
form; a plain name, because the files get it), `--out` (output directory), `--module-issues PATH` (known-issue enrichment; overrides
`PKCS11_CHECK_MODULE_ISSUES` env; a named file that cannot be read is an error, exit 2).

Writes for each provider `<provider>.md`, the report; `<provider>.fail.md`, every different text
of the failures and crashes with a test of each test function (the report shortens long groups);
`<provider>.xfail.md`, all deviations by function, mechanism and return code (the report
shows the most frequent ones); and
`<provider>.jsonl`, the findings for a program. It also writes
`_index.md` + `_universal.md` when more than one provider is given; with only one, older ones
stay as they are and a warning says so. Two providers whose names
lead to the same file (`demo` and `demo.fail`, or `_index` beside another one), or a name that
would overwrite an input, are an error: exit 2, and no file changes. Links in the output folder
count as the file they lead to. The same holds for a `results.json` with a `contract_version`
that this version does not know (a file without one is from an earlier release and is read), and if
`results.json`, or the `quality.json` next to it, is from another run than the report log: give
the files of one run directory. Files of an earlier release do not name their run. They are
still combined, with a warning and a line `NOT PROVEN` in the report, also after
`merge-shards`. If the log lacks failures or deviations that `results.json` has, for example because
the copy ends early, there is a warning and a line `INCOMPLETE` in the report. The two lists then
name the missing tests, and `<provider>.jsonl` lacks them. The exit code stays 0. The report names one
version of pkcs11-check only if it ran all the tests. Otherwise it says `mixed`, with the
versions if the results name them, or `not recorded`. See
[../src/pkcs11_check/report/README.md](../src/pkcs11_check/report/README.md).

### One page about a run (`pkcs11-check-report page`)

Makes one Markdown page from the folder of a run. It loads no module, so it works on any
computer and in any CI, also for runs of version 0.5.0.

```bash
pkcs11-check-report page NEW_RUN
pkcs11-check-report page NEW_RUN --before OLD_RUN --before-name v1.2.0 --name "My module" \
    --output page.md
```

The folder has `results.json` and `report.jsonl`. A
[Provider Behavior Profile](profile.md) in its folder `profile` adds what the module does with
each mechanism. The page also works without the profile, without the log, or for a folder that
has only a profile. A part that nobody recorded is not on the page.

| Part | What it says |
| --- | --- |
| First line | The number of tests for each outcome, and whether the run is complete. |
| Since the older run | What is worse, better, new or gone. A change that the tests and the profile both show is one line. A warning says when also the crypto library, the system, the interface, the chosen tests or the version of pkcs11-check is different. |
| Problems | The failures by cause: many tests can fail for one reason. Each cause has the function, the answer, the number of tests, one example and the command to run it again. A crash also has its place in the module and the last words of the process. |
| Module and token | Versions, crypto library, flags, PIN length, sessions, memory. A value that cannot be right has a warning. The label and the serial number of the token are not shown. |
| Mechanisms | One table for each family, post-quantum first: key sizes, what was tried, the results, and the failures and deviations. |
| Deviations from the standard | The tests that `results.json` calls `xfailed`, by kind and cause, each to look at. |
| Not tested | The skipped tests by reason, and the functions that no test called. |

Flags and mechanisms that are not in the published standard keep their number: from the draft of
3.3, of the vendor (from `0x80000000`), or unknown. A module can use a number of the draft for
something else, so the name of the draft is only a hint.

With another version of pkcs11-check in the older run, other cases ran. Then only another kind of
result counts as a change, for example "refused" instead of "right".

`--short` gives about ten lines without parts to open, for a README or release notes. The exit
code is 0 when the page was made, also for a run with failures, and 2 when the folder has no run.
A page never replaces a file of the run. It stays below the 1 MiB that GitHub allows for a job
summary: long lists end with the number of the entries that are left out.

### What the tests checked (`pkcs11-check-report checks`)

A test passes when its own check passes, and that check can be strong or weak: the right
bytes, the right length, or only that there was output. This command shows which one it was.
It reads a saved `report.jsonl` and loads no provider.

```bash
pkcs11-check-report checks --report-log new/report.jsonl
pkcs11-check-report checks --report-log new/report.jsonl --before old/report.jsonl
```

With `--before`, every test that passed before is looked up in the new report. It is listed,
and the exit code is 1, when it checks less than before, no longer passes or is not there. So
use reports of the same selection and the same module. The folders in which the package was
installed may differ, and a test file that moved in a newer version is found again. A comparison with another input or
another reference does not replace a lost one. A comparison with a reference replaces a check
of the length or of two equal outputs, but these two do not replace each other. `--json` prints every name and every check.

A test that ran more than once has the outcome that the other reports show: a later pass does
not erase a failure or a crash. When a process dies during a test, the checks of that attempt
are lost and the test is listed as started without a saved result. A test that has a record in
only one of the two reports cannot be compared; it is listed and does not change the exit code.

All this looks at the attempts of a test together. If one attempt checked input A and the next
one input B, every input has a result, but no attempt did the whole job. Such a test is listed
under `Every planned input has a result, but only over several attempts`. With `--before` it is
also listed if one attempt made all the earlier checks alone and now none does, with the same
inputs, references and kinds of check. These lists do not change the exit code. An attempt
without a readable record is unknown, for example when its process died during the test. If it
could have been the whole one, the test is listed as not known instead.

In the JSON, `only_combined` of a case is true, false or null for not known. `attempts` has one
entry for each attempt: `number` (from the runner, or null), `phases`, `finished` (null when
the log has no setup of it), `outcome`, `planned`, `checks`, `inputs` (how many have a result)
and `complete`: whether this attempt reached its end and has a result for as many inputs as the
largest plan of the test. A refusal is a result; a check that was not made is none. The names of
inputs without a result are not known. `summary` and `changes` have the lists `only_combined`
and `attempts_unknown`.

So far only the digest tests of `test_mech_digest.py` record their checks. All other tests,
and older reports, count as unknown. Unknown does not mean that nothing was checked.

The command also reads the call counters of each attempt. They show what was called, not whether
the module is right, and they change neither an outcome nor the exit code:

- **Passed, but no call that could give the claimed result succeeded.** The test says that an
  operation works, and the counters prove that none of its calls could have shown it. If the only
  success can also be a question for the length of the output, if counters were lost, or if the log
  has none, it is unknown and not listed.
- **Destroys that the module refused**, with the return codes. A counter does not say whether that
  was a clean-up or the subject of the test; the number of recorded clean-ups is added if there is
  one. `CKR_OBJECT_HANDLE_INVALID` is left out: such an object was mostly destroyed before.
- **Functions that were pending** (`CKR_PENDING`) in tests of asynchronous sessions.
- **No memory, after refused destroys in the same process.** Names the first test whose destroy was
  refused. It is a hint and not a cause: nobody knows whether those objects were still there.

`--json` has all of it in `counters`: `attempts_without_counters` (no call at all, or unknown),
`claims` (the number of attempts in each state: `result`, `result_or_length`, `no_result`,
`unknown`), and the lists `claims_without_result`, `refused_destroys`, `pending` and
`no_memory_after_refused_destroys`.

## Exact case batching (`--selection-manifest`)

For oversized KAT suites on slow execution profiles (e.g. OP-TEE), exact case batching executes a deterministic slice of test cases from a single test file in one file subprocess without weakening the per-test watchdog or changing test node IDs.

```bash
uv run pkcs11-check test \
  --module /path/to/module.so \
  --selection-manifest /path/to/batch-manifest.json \
  --format json \
  --isolation file \
  test_kat.py
```

### Strict invocation requirements
- `--selection-manifest` requires `--format json` (or `--output json`).
- `--selection-manifest` requires `--isolation file`.
- Requires exactly one bare file target matching the manifest `source` attribute (e.g. `test_kat.py`). Any other combination exits `2` before execution.

### Manifest schema and verification
A schema-1 manifest defines:
- `schema`: Integer `1`.
- `plan_id`: 64-character lowercase hex SHA-256 over the complete batch inventory.
- `batch_id`: 64-character lowercase hex SHA-256 over canonical JSON of `(source, source_collection_count, source_collection_sha256, nodeids)`.
- `source`: Testcase-root relative file path (e.g. `test_kat.py`). Path traversals, absolute paths, and symlink escapes are rejected.
- `source_collection_count`: Total effective collected items in the source file after marker/path filtering and disabled baseline subtraction.
- `source_collection_sha256`: SHA-256 over the sorted, unique portable node IDs of the effective collection.
- `nodeids`: Non-empty list of exact, unique portable test node IDs (`source::test_name[...]`).

The framework validates the manifest before execution. Any count mismatch, digest mismatch, missing node, duplicate node, path escape, or intersection with the disabled baseline raises an immediate error (exit `2`).

### Execution and timeout behavior
- The batch executes in a single file-isolated subprocess.
- Unselected cases in the file are reported to `pytest_deselected` (never marked skipped).
- **Timeout separation**: The manifest's selected count authoritatively overrides the full-file count for computing the subprocess aggregate file allowance (`_unit_timeout_seconds`), preventing premature aggregate timeouts while keeping the per-test watchdog (`180s`) strictly unchanged.
- Canonical `selection.json` is materialized beside the output JSON artifacts.
- `--resume` contract remains continuation-only: state fingerprinting binds `selection_batch_id` and `selection_digest` so changing a selection invalidates resume state, while an identical selection resumes cleanly.

### Incomplete slot or session information

The `--slot` option is a position in the ordered list of slots with a token, not a numeric slot ID. If this position changes between local preflight and session setup, select the intended token again; the harness does not fall back to another slot. A partial reply does not turn an unwritten array entry into slot zero.

On a successful open, the harness checks that the module wrote the session handle. A handle that is zero, not written, or written only in part is not used: the harness does not repeat the open, log in or close it. With 32-bit handles a write of two bytes is not told apart from a full one.
