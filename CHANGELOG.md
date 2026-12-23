# Changelog

## [0.4.0] - 2026-12-19

Provider Behavior Profile release. This release adds a way to measure
selected provider behavior without running the whole suite, makes planned
sharding work without a calibration run, and tightens several verdicts so
that a case no longer passes without doing the work it names. Some
verdicts you may be used to seeing change; see "Changed".

### Added

- Provider Behavior Profile: `pkcs11-check profile` measures selected
  behavior of a configured test module, and `pkcs11-check-report profile`
  reads the saved evidence offline into a profile that separates what was
  measured from what was only advertised or not measured. By default the
  measurements are read-only. `--disposable` adds many that create session
  objects, on a target you may change. `--quick` takes a fixed sample. See
  `docs/profile.md`.
- The profile now explains a digest that was not attempted. When the
  slot's mechanism list was read successfully and does not contain the
  mechanism, the report says it is not advertised, the inventory check
  completed, the digest was not attempted and runtime support is
  unknown. A failed or inconsistent mechanism list is still an error.
- New conformance checks for output buffers, key policy and object
  lifetime. A provider that passed before can now get new failures or
  expected failures from them:
  - HMAC `C_Sign` and `C_SignFinal` with an output buffer that is too
    small.
  - `C_CopyObject` keeps the usage flags, `CKA_ALLOWED_MECHANISMS`,
    `CKA_WRAP_TEMPLATE` and `CKA_UNWRAP_TEMPLATE` of the source key,
    checked by reading them back and by using the copy.
  - One attribute given twice with different values, in `C_CreateObject`
    and in `C_UnwrapKey` with a key that has `CKA_UNWRAP_TEMPLATE`.
  - `C_DeriveKey` with an HKDF base key, a second key to concatenate, or
    an HKDF salt key that has `CKA_DERIVE` set to false. Using such a
    salt key is only an expected failure, because the standard does not
    name it.
  - The handle of a session key, used from another session after the
    session that created the key was closed.
- Vector-case sharding no longer needs a calibration run:
  `plan-shards` splits files that declare independent vector cases (HMAC
  and SLH-DSA ACVP, and the AES CFB8, CFB128 and OFB cases) across
  workers using case counts, with `--vector-layout` to choose the
  placement.
- `merge-shards --case-junit` writes a case-level JUnit file for a
  planned merge.
- Reviewing known classified cases: `--expected-failures` checks a short
  reviewed list against a run or planned merge without changing any raw
  outcome, and `--fail-on-now-passing` fails when a listed case now
  passes. See `docs/commands.md`.
- `merge-shards --record-vector-checks` and `--preserve-vector-checks`
  keep the exact vector cases that were checked, so a later plan with a
  different worker count or layout must still check each of them.
- `pkcs11-check-report checks` shows what the digest tests really checked:
  the right bytes, the length, or only that there was output. With
  `--before` it lists tests that still pass but check less than before.
- `test`, `profile` and `doctor` select the token with a PKCS#11 URI:
  `--uri 'pkcs11:token=Lab%20A;serial=000731'`. Every process confirms that
  it still has the same token before it uses it. `info --show-uri` prints a
  URI for each token. See "Selecting a token" in `docs/commands.md`.
- Profile files can be planned into shards (`plan-shards
  --profile-target`). These shards are whole-file, read-only and use no
  credentials.

- New checks that every output reported with `CKR_OK` was really written:
  the members of the library, slot, token, session and mechanism information
  structures (every advertised mechanism), slot, mechanism and interface
  lists, session and object handles, search counts including the empty
  result, output lengths of size queries and real calls, object size,
  operation state length and `C_GenerateRandom`.
- `test --worker-config FILE --workers N` shares the test files among
  several independent tokens of one module. A file stays whole and in
  order on one token, and results, retries and crash limits are those of a
  run on one token. `results.json` then has a `workers` block, and
  `lost_targets` and `failed_worker` when a token was lost. See "Using
  several tokens at once" in `docs/commands.md`.
- Old test paths keep working after a whole test file moves to another
  directory: in a disabled-tests list, as an argument of `test` and
  `list-tests`, and in `compare-results` and `evidence-compare`, which
  compare the file under its new name and also show the difference without
  that mapping. `compare-results` needs the `report.jsonl` of both runs for
  this. A saved shard plan or `--resume` state from before the move is
  refused. See "When a test file moves to another directory" in
  `docs/commands.md`.
- `plan-shards` also splits the Wycheproof DSA and ECDSA files. All vectors
  of one ECDSA curve, and each DSA vector file, stay together and in order.
  Such a plan uses schema 3, which older versions refuse to read.
  `--whole-files` turns all splitting off. See `docs/ci-sharding.md`.
- `plan-shards` prints why it does not use a `--duration-history` file, and
  `merge-shards --require-vectors` prints how many split cases the
  requirement does not cover.
- More conformance checks. A provider that passed before can get new
  failures or expected failures from them:
  - Digests: MD2, MD5, RIPEMD-128, RIPEMD-160 and GOST R 34.11-94 are
    compared with reference values, not only checked for output.
  - MACs: a part of a correct MAC, also a single byte or nothing, and a MAC
    with one more byte must be rejected (AES-CMAC, Poly1305, HMAC with
    SHA-1, SHA-2 and SHA-3).
  - A cancelled encrypt, decrypt, sign or verify operation must leave
    nothing behind, and a rejected DSA verification must end the operation.
  - AES-GCM and ChaCha20-Poly1305 on an empty message without an Update
    call.
  - Threads that work at the same time, each with its own session, must get
    the results of a single thread; and application mutex callbacks must be
    used correctly under threads.
  - Secret keys created without `CKA_VALUE_LEN`, as the standard asks, with
    the true length and with a false one.
  - `C_UnwrapKey` with `CKM_RSA_PKCS` must not tell how the padding of a
    wrapped key is bad.
  - ML-KEM keys from their seed, and CCTV ML-KEM vectors. ML-KEM, ML-DSA
    and SLH-DSA keys with a bad `CKA_SEED` or a `CKA_VALUE` of the wrong
    length.
  - The attributes of keys from `C_EncapsulateKey` and `C_DecapsulateKey`.
  - HSS private keys: every signature uses a new leaf, the number of
    remaining keys goes down, and the key cannot be copied.
  - Malformed `CKA_EC_POINT` on P-256 and P-521, a huge `CKA_VALUE_LEN` in
    `C_DeriveKey`, and attribute templates nested up to 80 levels.
  - Private data, secret keys and private keys must stay closed to public
    and SO sessions. A normal user must not get a key with
    `CKA_TRUSTED=CK_TRUE`.
  - A label search must return exactly the objects with this label.
  - `CKM_CONCATENATE_BASE_AND_KEY` must refuse a private key as the second
    key.

### Changed

These can move verdicts in an existing report.

- Wrong results that passed before now fail: wrong output of
  `C_EncryptUpdate` in modes other than ECB, and a `C_FindObjects` that
  reports more objects than asked for.
- Login tests now ask the module. Tests of a second login, a login after a
  logout and a wrong PIN returned early, were skipped or accepted
  `CKR_USER_ALREADY_LOGGED_IN` without the module judging the request. A
  token without `CKF_LOGIN_REQUIRED` gets a skip. Five duplicate tests are
  removed.
- A mechanism key-size range that contains no AES key size, such as sizes
  in bits, no longer switches off the cipher tests. They run.
- Generated IVs and nonces: any first value is accepted, also zero, as
  PKCS#11 v3.2 allows a counter. An IV that is used twice now fails, and so
  do fixed bits that the module changes. This is checked for GCM and CCM
  messages with all four generators, and for `C_WrapKey` and
  `C_WrapKeyAuthenticated`. An IV that returns only in a second session, or
  that cannot be checked, gets a note.
- Tests that derive a generic secret now send `CKA_VALUE_LEN`, so a module
  that needs it no longer fails them. New tests check the missing length on
  its own.
- ChaCha20-Poly1305 and Salsa20-Poly1305 tests give the nonce length in
  bits, as PKCS#11 asks. Before, they gave it in bytes.
- Re-initialize checks fail when `C_Finalize` returns success and the
  library stays initialized.
- A mechanism flag or key-size bound that could not be confirmed, and an
  unknown `CKF_RNG` flag, are now expected failures that say so.
- Calls that start an operation twice at the same time on one session, both
  accepted, are now an expected failure.
- `CKR_FUNCTION_FAILED` as the answer to a wrong PIN or a destroyed key is
  an expected failure, not a failure. A token that reports a locked PIN and
  still accepts the right one fails.
- A corrupted wrapped key counts as refused only if the good one unwraps.
- Tests no longer send requests that are not valid, such as a mechanism
  without its required parameter or a `CK_BBOOL` of the wrong size. RSA
  encryption that is not advertised is not judged, and a `CBC_PAD` length
  query may be one block too high.
- On a token without a random number generator, the tests of
  `C_GenerateRandom` and `C_SeedRandom` are skipped. A closed session handle
  is tried with `C_GetSessionInfo` and with `C_GenerateRandom`.
- Tests with several threads run with as many threads as the token has
  sessions for, and say so.
- An output the module leaves alone, or only ORs into, after `CKR_OK` now
  fails. SoftHSM 2.6.1 does this to `CK_MECHANISM_INFO.flags` for six
  mechanisms.
- A list count or output length that contradicts the count or length query,
  or a fixed output length that differs between identical calls, now fails.
- Session and slot information, and mechanism key sizes that a verdict rests
  on, are read from non-zero buffers, so a member the module never wrote no
  longer reads as 0. The mechanism key-size case now checks every advertised
  mechanism instead of only the first.
- An operation whose capability flag the module does not advertise is now
  skipped instead of reported as an expected failure. On SoftHSM2, 3600
  ACVP AES key-wrap cases (1800 wrap and 1800 unwrap) moved from expected
  failure to skip, because SoftHSM2 advertises neither the encrypt nor the
  decrypt flag for that mechanism.
- On SoftHSM2, the AES key-wrap flag check moved from pass to expected
  failure for the same reason.
- A `CKM_HKDF_DATA` case that gives the salt as a key is now skipped
  instead of reported as an expected failure when the module answers
  `CKR_MECHANISM_PARAM_INVALID`: it does not support that form of salt.
- An interface entry outside the selected function table is skipped
  instead of passing. On SoftHSM2, 36 such entries moved from pass to
  skip.
- In the digest and signature output-buffer checks, a refused multipart
  update used to let the case pass, and a refused digest or sign start
  used to be a skip. Both are now an expected failure that names the
  refused call and its return code.
- Three init and discovery cases (a second library load, token
  information, and the function list) now perform and check the
  operation they name instead of passing without observing anything.
- 19 existing checks now run without `--destructive`: initialization
  arguments, re-initialization, mutex callbacks, interface negotiation,
  and whether a session object disappears with its session. Three new
  checks for finalizing while application threads are alive also run by
  default. These checks do not leave objects on the token.
  `--destructive` is still needed for tests that change PINs, initialize
  a token or log in as the security officer, and for some that store
  objects. Other tests can store objects too, and try to remove them.
- ACVP and known-answer cases need stricter evidence: a case passes only
  with an explicit verdict or an actual comparison against the expected
  result. Cases that only ran the operation, or had no vectors to check,
  are skipped or reported as not checked. Known-answer signing cases moved
  from pass to skip on every provider tried: ECDSA, which has no vectors
  in this check, and, where the module offers them, ECDSA with a hash and
  EdDSA, which sign their inputs but have no reference comparison.
- `testcases/test_sha3.py` is now `testcases/digest/test_sha3.py`. Its old
  path keeps working, except in a direct `pytest` command.
- A known-answer case that is blocked because the module left an earlier
  operation active, and cannot cancel it, now fails with a finding that
  names that operation. The case then runs again on a new session, and its
  own result is recorded too.
- A valid ML-KEM key or ciphertext that is refused is now an expected
  failure. A bad ciphertext is expected to get a code that the standard
  lists for `C_DecapsulateKey`.
- The SO access-level test fails when the SO sees a private object.
- A module that cleanly refuses a step which a test only needs on the way
  no longer fails that test. A mechanism the token does not list is a skip,
  and one it lists but refuses is an expected failure that names the
  function, the mechanism and the code. A device error, a wrong result, a
  key that may not be used for what it was made for, and a refusal of a
  request that the module accepted earlier in the run still fail. For this,
  a run keeps short notes about accepted requests in its own folder, without
  any secret; each worker has its own.
- A module that refuses every form of a key import gets an expected failure
  in each test that needs the key, and the end of the run says how many
  imports were refused. In the vector tests the same refused import is not
  sent again for every vector, which matters for a remote module.
- Tests that need any cipher use AES-CBC on a token without AES-ECB, and
  say so in the report. They used to be skipped.
- Tests that need just some key generate one if the module refuses to import
  it, and say so in the report. Setup key pairs are asked for again with one
  use if the module allows only one use per key. A generated key of another
  size than asked for is a failure.
- A test that expects a broken request to be refused now sends the valid
  request first. On a module that refuses both it used to pass; now the
  result is "not tested".
- A device or general error, or an undefined code, as the answer to a wrong
  PIN or to a destroyed key is a failure. The wrong PIN has a length that the
  token accepts, and is not sent when the token says it is the last try.
- `CKR_SESSION_COUNT` is compared with the limits that the token declares. A
  token that declares no practical limit and refuses a second session fails
  one new test. Other refusals that the limits do not explain get a note,
  because other applications can hold sessions too. On a token with one or
  few sessions, tests use the ones it has where the call does the same there.
- Three tests that only need random numbers for one of several activities,
  or that check the generator in a particular session, no longer fail or
  disappear on a token without a random number generator.

### Fixed

- A crash or early exit of the module is now reported once, as a crash, in
  every isolation mode. The conformance report counted too few crashes, a
  death during test setup could be a harness error, and one exit could be
  counted twice.
- With `--isolation none`, a module that crashed or called `exit` left the
  old `results.json` in place, or ended with exit code 0. The run now exits
  1, records the crash and is incomplete. For this the command now uses two
  processes, so a debugger or tracer must follow child processes.
- A correct module whose session handles have all bits set in the upper
  half lost every test that needs a session.
- The report named the vector data commit of the installed release, also
  when the run used older data. It now names the commit recorded at run
  time, or says that it was not recorded. A resumed run with data from two
  commits reports `mixed`, and `test` warns about data of another commit
  than the pinned one.
- `differential` now refuses results that were resumed from a state file of
  an earlier release, because their data commit is unknown. Run again
  without `--resume`.
- `test --resume` with a broken or empty state file now exits 2 and leaves
  the file in place.
- `pkcs11-check-report` ignored an unreadable `--module-issues` file and
  exited 0. It now exits 2 and names the file.
- Skip messages now name `pkcs11-check fetch-data` instead of a script that
  the package does not contain.
- `info` keeps the rows it has received when a later query of the module
  crashes or hangs.
- Under `pytest -n`, a finding that held a named PKCS#11 constant could end
  the whole run with an internal error.
- A run that was interrupted, ended with an error, stopped at a failure
  or left out a file on `--resume` could still report
  `"incomplete": false`. It is now incomplete in every report format,
  and `unfinished_units` in `results.json` says how many files or tests
  have no final result. Such a run can now exit 1 where it exited 0.
- The check that the suite recovers from a lost initialization stopped
  with a Python error on a module that answers success with no slots
  after `C_Finalize`, as NSS does. It is now an expected failure that
  names the answer; the standard asks for
  `CKR_CRYPTOKI_NOT_INITIALIZED`.
- The re-initialize and session-object checks ignored a failed
  `C_Finalize` or `C_CloseSession`, and accepted a session opened before
  `C_Finalize` as still valid. Each is now reported.
- With `--slot` above 0, tests that run in a child process used the first
  token: they logged in there with the selected token's PIN and spent its
  PIN attempts. They now use the selected token, so results for these tests
  can change.
- Tests could delete, change or copy objects of the user when the module's
  search ignores its template: they trusted every object the search
  returned. They now touch a found object only if it shows the label of the
  test, or proves in another way that the test created it. The same holds
  for an object loaded by an external provisioning command.
- A session handle that contains the byte `0xFF`, such as 255, is accepted.
  The suite used to stop the test with "`C_OpenSession` returned CKR_OK
  without a confirmed handle", so a correct module that counts its
  sessions up lost the test that opened its 255th session. A handle that
  the module did not write, or wrote only in part, is still refused.
- The mutex callback checks no longer report a module for ignoring a
  failure it was never told about: one that never calls the callback is
  skipped, and success after a Python exception in our own callback
  counts as correct. A wrong answer from `C_Finalize` with a reserved
  pointer is no longer attributed to `C_Initialize`.
- With `--destructive`, the check that finalizes while threads are alive
  could run on a separately provisioned token instead of the module under
  test. It now always uses the module under test.
- `pkcs11-check-report` did not say so when a run broke off after some
  tests had finished. It now prints a warning and marks the report as
  incomplete when the log has a harness error or a test session that
  did not finish or did not end normally. A `results.json` from an
  isolated run that recovered from a provider crash still counts as
  complete.
- A module whose `C_GetMechanismInfo` does not write its flags correctly
  no longer loses tests. SoftHSM 2.6.1 only adds its flags to what was in
  the caller's structure for six AES and DES3 mechanisms. The suite could not
  confirm these flags and silently left out 70 tests of the encrypt,
  multipart, parameter and termination checks. It now uses the flags the module certainly
  set, runs the tests, and still reports the unreliable answer.
- `plan-shards` refused such a module with "mechanism sampler error". It now
  prints a warning that names the mechanisms and makes the plan.
- A flag check that is skipped because the flags are unknown says so,
  instead of "not advertised".
- A crash while no test was running, for example in the final
  `C_Finalize` of a test file, was lost when the other tests passed, and
  the run could exit 0. It is now counted as a crash of that file, and a
  hang there as a timeout.
- `--isolation none` reported every clean run as incomplete and exited 1,
  with one invented harness error in JSON output. The records of the
  capability probe that runs first were counted as extra test sessions.
- `pkcs11-check-report` could present a run as finished although its own
  test session was missing. A recorded harness error now counts: the
  report is refused when it holds no test evidence, and `profile` marks
  its source as incomplete.
- The disposable Profile treated a refused read of the generated EC
  public point as a successful key generation. It now records the
  refusal and the module's return code.
- Planned merges now refuse results, outcome and diagnostic files that
  repeat a key or hold a non-finite number. A partial merge names and
  leaves out a shard whose worker used a different module or whose
  recorded test list conflicts with the plan, and keeps the findings of
  the other shards.
- Planned merges credit a vector case only when its setup, call and
  teardown come from the same session and run; otherwise the merge is
  refused.
- `fetch-data` can reopen its downloaded archive on Windows, where the
  temporary file could not be reopened before.
- `fetch-data --status --output json` lists every metadata field that
  differs from the pinned data, and a cache receipt that repeats a source
  or field is no longer trusted as current.
- Planning no longer keeps large parsed vector files in memory just to
  decide which cases a worker can run.
- A cold whole-file plan that would give one worker every ordinary file,
  while the others get only the heavy files, now spreads the ordinary
  files across workers. `plan-shards` prints the layout it used.
- Multipart tests now record whether they compared encryption or
  decryption, and the X.509 attribute test records which fields came from
  the certificate template, so reports no longer imply a comparison that
  was not made.
- Inventory smoke tests now state which local rule they applied, and the
  digest smoke test records which hashes it tried and which returned
  output.
- With `--isolation auto`, a crash or timeout in a class or function given
  as a target hid the tests after it. They now run, as for a whole file,
  and tests left out by the crash limit are named. Class, function and test
  targets of one file share that limit.
- The crash limit no longer replaces a result that a test already has. A
  crash after a timeout in the same file is counted, and the remaining
  tests run.
- Crash counts and the crash limit stay the same after `--resume`. A run
  that reached the limit with a disabled-tests list can be resumed.
- With `--isolation file` or `--stop-on-failure`, tests that did not run
  after a crash or timeout were not mentioned. They are now named in
  `unfinished_tests` and counted in `unfinished_units`, and the run is
  marked incomplete.
- With `--isolation auto`, a test that hung again when it ran alone was
  reported as `failed`, and could be counted twice. A test that crashes or
  hangs in the process of its file is now always `crashed` or `timeout`, with
  its name, and `isolation_outcome` says what it did alone.
- A resumed run lost the names of crashed and hung tests, and could count one
  crash twice. It now reports the same ones as the first run. A run that is
  resumed after a crash exits 1, also when the crash does not happen again.
- A refused resume names the test files that have moved, and the console says
  how many targets never started and why.
- A module that ends the test process with an exit code of its own left the
  remaining tests of the file unmentioned. They are now named in
  `unfinished_tests`.
- `compare-results` compared an incomplete run without saying so. It now
  prints an `INCOMPLETE` line, and also counts the tests of shards that were
  left out of a merge. The exit code is the same.
- On Windows, `run-shard` now names the cases left out by the crash limit.
- With `--isolation auto` or `file`, a class or function target, such as
  `test_digest.py::TestDigest`, and a test file outside the package could
  run their disabled tests. They are now left out.
- An invalid signature that a module accepts was reported only as a
  low-severity expected failure when an operation the module had left
  active blocked the first attempt at that case.
- An invalid ChaCha20-Poly1305 vector that could not be judged now keeps
  the module's own return code in its record.
- On Windows, a run no longer ends or loses its `run` block because another
  program has a result file open for a moment.
- The lowest accepted versions of three dependencies did not work: every
  command failed with `typer` below 0.19, and `test` failed with
  `pydantic-settings` below 2.2 and `pytest` below 8.2.1. The installer now
  asks for working versions.
- `test_so_can_set_trusted` failed on a module that makes keys private by
  default, although an SO session cannot create a private key. The test now
  asks for a public one.
- Tests that search for objects compared handle numbers, and blamed a module
  that gives a found object a new handle, which the standard allows. They now
  recognize the object by its attributes. This also finds an object returned
  for a wrong search value when it has a new handle.
- The application mutex checks reported a very slow module as hung. The
  length of their messages now follows the speed of the module.
- The private object access tests are skipped, with the reason, on a token
  that allows one session or no write access, and the test that opens many
  sessions one after another on a token that allows no second one.
- Three assertions could print the labels of all objects on the token.
- A token without an SO user gives an expected failure in tests that log in
  as SO, not an error in the test.
- An ML-KEM encapsulation that a module claims and then refuses with
  `CKR_MECHANISM_INVALID` was skipped in the Wycheproof modulus tests. It is
  now an expected failure.
- Findings for KEM and `C_VerifySignature` functions name the right section
  of PKCS#11 v3.2.
- Object searches read until the module has nothing more to return. A module
  may answer with fewer objects per call than asked for, and such a module
  used to fail. One that repeats the same handles for ever is noted.
- The test that a public session sees no private keys now logs out first and
  looks only for private objects.
- The control case of the concatenation key mechanisms gives a key type, as
  PKCS#11 v3.2 requires.
- RSA-PSS vectors judge `CKR_KEY_HANDLE_INVALID` and
  `CKR_KEY_FUNCTION_NOT_PERMITTED` like the other signature vectors: an
  expected failure with the code of the module.

- `pkcs11-check`, `--help` and `--version` start faster.

### Migration

- Versions 0.3.6 to 0.3.17 were never published on PyPI. If you upgrade
  from a published release, you come from 0.3.5, so read the entries
  for those versions as part of this upgrade.
- Totals rise. File-level skips are now counted once per case, so a
  run reports more skipped cases than before for the same module.

### Known limitations

- The profile budget caps dispatch and waiting for workers. It does not
  cap startup, preflight, cleanup or reporting, so a run can exceed it.
- Profile shards are whole-file, read-only and credential-free. They do
  not split a file and do not log in.
- A digest explanation is a claim recorded by the test run, not signed
  evidence. A report without it keeps its original reason.
- With many workers on a cold plan, the placement can be uneven.
- A crash and its confirmation attempt are counted separately, so the
  merged total can exceed the number of tests.
- Full runs were compared with 0.3.5 on SoftHSM2 2.7.0, Kryoptic, NSS
  3.129, openCryptoki 3.27 and FreeHSM: every case 0.3.5 recorded is
  still recorded. Other modules, and real hardware, were not tried.

## [0.3.17] - 2026-12-16

Sharding release. A test run can now be split across independent CI
jobs and merged back strictly: one plan step, one disposable worker
per shard, and a merge that validates every shard receipt against
the plan before publishing anything. Crash and cleanup evidence is
kept against exact process identities instead of being dropped, and
a test whose module faults while closing now reports as a teardown
error rather than a crash.

### Added

- Planned sharding: `pkcs11-check plan-shards` writes a plan
  directory from a fetched vector corpus, `pkcs11-check test
  --shard-plan ... --shard-index N` executes one admitted shard in
  a disposable worker, and `pkcs11-check merge-shards --plan ...`
  merges the attempt directories with receipt validation and
  staged atomic publication -- a refused merge leaves any previous
  merged bundle byte-identical. `docs/ci-sharding.md` is the
  operator contract, and `examples/ci/` holds copy-paste pipelines
  for GitHub Actions and GitLab CI.
- Crash and cleanup evidence is now retained against exact
  identities: recovery observations carry the exact identity of
  the crashed process, fixture-cleanup evidence is written to a
  durable sidecar the parent reconciles, and orphaned processes
  are detected and reported instead of being silently dropped.

### Fixed

- A test whose module faults while closing now reports as an error
  (a teardown failure, like other setup and teardown faults)
  instead of a crash verdict.

### Known limitations

- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.

## [0.3.16] - 2026-12-15

Hardening release. Reports with damaged records degrade honestly
instead of aborting or silently losing evidence, several probes now
skip cleanly when the module does not advertise the mechanism they
need, and run merging no longer credits traces across boundaries
they do not belong to.

### Fixed

- A malformed or undecodable record in a test report can no longer
  abort reporting: the affected evidence is marked incomplete and
  attributed to its file, while every well-formed record keeps its
  exact previous verdict. This covers damaged sections, explanation
  text, and serialized traceback fragments.
- When a module's own key-operation traces are copied onto failed
  reports during a merge, a trace is now only credited within the
  same run segment: traces no longer cross shard, session, attempt,
  or damaged-record boundaries. Merges of well-formed reports are
  unchanged.
- A module that refuses to describe its mechanisms is now reported
  visibly as that refusal, kept distinct from measured results,
  instead of being treated as supporting everything or nothing.
- Differential comparisons now keep mixed attempt evidence instead
  of silently folding it into a single verdict: attempts that
  disagree stay visibly in disagreement.
- Probes that need SHA-256 now skip cleanly when the module does
  not advertise it, instead of failing or passing vacuously. A
  module that advertises SHA-256 but refuses to use it still
  produces a visible finding.
- The Wycheproof RSA-PSS suite gains coverage for the raw
  (pre-hashed) PSS verification leg, with its own operability check.

### Known limitations

- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.

## [0.3.15] - 2026-12-14

Hardening release. Three small fixes: crash-culprit identification no
longer aborts on malformed report records, the whole-tree encoding
scan carries the same timeout ceiling as the other slow guards, and
the probe subprocess environments share one helper instead of five
copies.

### Fixed

- A corrupt report log can no longer abort crash-culprit
  identification: records with a missing or malformed test identity
  are skipped, unrecognized phases keep the test's log position
  without recording a false signal, and empty phases record nothing
  at all. Culprit and completion results are unchanged for every log
  the previous version could read.
- The whole-tree implicit-encoding scan now runs under the 300-second
  ceiling the other slow repository guards already carry, instead of
  risking the 60-second CI cutoff on slower runners.

### Known limitations

- Correction to the 0.3.13 notes: the ECDH mechanism-fixtures item
  listed there as unassigned was resolved as a duplicate of an
  earlier compatibility note; nothing is outstanding.
- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.

## [0.3.14] - 2026-12-14

Evidence-honesty release, final tranche. Nine review findings land: the
ECDSA known-answer sample gains three verified positive pairs and fails
loud when the pinned corpus drifts, and the remaining eight are internal
hardening -- shared report classifiers, removed dead plugin imports, one
path decoder for test-tree inventory, and stronger test guards -- with
no behavior change beyond the vectors.

### Fixed

- The ECDSA signature-verification sample now covers three more
  curve/hash pairs with verified positive cases (P-384 with SHA-512,
  P-521 with SHA-256 and SHA-512), doubling the positive pairs from
  three to six; if a pinned vector, marker, or planned positive
  disappears from a present corpus, loading raises instead of silently
  narrowing the sample, while a missing corpus still skips quietly.
- Report outcome classification is shared instead of duplicated: marker
  and lifecycle values reduce to one classifier, proven equivalent on
  every branch, so future verdict changes have a single owner.
- Test infrastructure is stricter and less duplicated: one path decoder
  serves the test-tree inventory readers with a product-root gate, a
  stricter durability-facade move check pins the compatibility surface,
  and child-coverage folding is extracted behind drain-order regression
  tests. One hundred forty-eight unused private plugin import aliases
  are removed; the public plugin entry point is unchanged.

### Known limitations

- The child-coverage accumulator unification is deferred: no defect was
  claimed for the current independent-reader design, so only the
  regression tests and the fold extraction land in this release.
- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.

## [0.3.13] - 2026-12-14

Evidence-honesty release, second tranche. Sixty-seven review findings land
as fixes across reporting, recovery, classification, known-answer tests,
and documentation: each one corrects a case where a report, a count, a
label, or a vector verdict was decided from evidence that did not belong
to it -- a skipped case counted twice, a return code judged against the
wrong mode, a comparison rendered through markup, or a recovery retried
blind after an unobserved restart.

### Fixed

- Reports keep distinct observations distinct: the release summary and
  adoption gates retain surviving failures and known failures instead of
  dropping them, standardized source and case IDs stay attached to
  failures and known failures, grouped reports sample complete
  source/case-ID pairs, the mechanism return aggregate describes only
  what was actually observed, and tied report themes break by a
  deterministic cutoff. Merging runs warns before original run metadata
  would be lost, and a skipped case seen in both the results file and
  the raw log counts once in the advisory skip bucket.
- Return-code judgments follow the request as written: the compat and
  strict modes each judge a preferred return code against its own
  expectation, the requested judgment mode is reported separately from
  the observations it produced, the release warning counts observed
  vector skips rather than scheduled modules, verdict guards run even
  when no vectors were downloaded, and digest aliases normalize
  without merging test evidence.
- Recovery is honest about what it observed: preflight cleanup is
  bounded separately from confirmed process ownership, a restart is
  confirmed through a detailed liveness probe, and a restart whose
  recovery was never observed stops the run with a diagnostic instead
  of retrying blind -- one daemon death publishes exactly one crash
  finding. The recovery evidence and strict-warning scope are
  documented separately from provider findings.
- Known-answer coverage grows and sharpens: ECDH loaders carry source
  and case identity end to end, three new generated CFB64 fixtures are
  checked against two references, stream vectors pin nonce and counter
  transfer before attaching, one-direction MAC tests survive when
  verify is unavailable, repeated ID scans no longer re-read selected
  CCM/GCM vectors, and ML-DSA, HKDF, and SHA-3 exercise scopes are
  reported separately from external known answers.
- Counts and comparisons stay literal: call counters record an
  operation attempt separately from function entry (a call into a
  function the module does not provide is no longer attributed as an
  entered call), comparison output renders vector IDs, labels, and
  verdicts literally instead of through markup, and large comparison
  inputs are projected one at a time.
- Documentation now describes the actual scope of the strict return-code
  flag, the compatibility boundary for reporting two formats in one
  run, the curve-selection wording, the numeric mechanism identity
  used by count and name consumers, how to tell an early stop from a
  genuinely shorter test plan, and a versioned report and
  compatibility decision matrix for adopters.

### Verdict changes

Compared to 0.3.12, seven previously expected failures now pass (ECDH
case identity, the compat return-code arm, and stream nonce/counter
transfer), and one new expected-failure arm appears (the scoped CKR
receipt pilot). A recovery whose restart was never observed now stops
the run with a diagnostic instead of continuing; runs whose
recoveries were all confirmed report as before. The advisory skip
bucket may show lower counts where it previously double-counted, and
call-counter detail for unprovided functions moves from entered-call
attribution to attempt records.

### Known limitations

- The DigestDouble advisory optimization trial is deferred with
  landing conditions; the architecture trial found no bug, and its
  prerequisites are absent.
- One row (ECDH mechanism fixtures) is unassigned pending a scoping
  ruling and is unchanged in this release.
- Skip-ownership evidence is collected at publication but the
  producer threading is held until readback can reconstruct it; the
  no-alias fallback counts conservatively by design.
- The scoped CKR receipt pilot arm awaits a run-attribution ruling
  for which leg proves the designation.
- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.

## [0.3.12] - 2026-12-13

Evidence-honesty release. Thirty-five review findings land as fixes:
each one corrects a case where a report, a count, a coverage figure
or a vector verdict was decided from evidence that did not belong to
it -- another run's files, another operation's direction, a missing
measurement read as zero, or a key size converted in the wrong unit.

### Fixed

- Compliance reports now count only what was actually observed: CKR
  coverage counts testable conditions only and never credits a whole
  family to a single executed case (family reach is kept as its own
  number); saved run totals sit beside the per-function rows, with
  expected failures kept visible next to failures; the projected
  function surface is the full standard set, so observed calls such
  as session-validation no longer fall out of the report; path
  spellings and parent directories no longer change which family a
  result belongs to; a refused, never-collected run no longer borrows
  a previous run's coverage or traces; and an explicitly requested
  results file is validated before probing -- a missing or unreadable
  one is a usage error, never a silent inventory-only report, and
  the report names where its probe and saved results differ.
- The evidence report keeps distinct observations distinct: passing
  tests can no longer be relabelled as known issues, sanctioned
  refusals are grouped by the return code actually observed,
  known-issue files match providers and symbols as whole tokens, a
  node seen in several phases keeps each distinct outcome, the
  never-passed audit ignores fixture-only phases, hollow coverage is
  flagged only when a measured call domain exists (unmeasured is no
  longer read as zero), a single return-code name is no longer
  shredded into characters, byte and type mismatches report their
  own kind, and in-range evidence is counted exactly instead of by
  one representative member.
- Capability claims follow the operation under test: validation
  presence is refreshed when discovery restarts, AES key-wrap
  vectors run only in the wrap/unwrap direction the module actually
  advertises (the gap stays one metadata signal), `info` keeps a
  partial mechanism inventory with the refused rows named and exits
  distinctly, XOF tests pack the declared mechanism ID instead of a
  placeholder, and public metadata that cannot be delivered in the
  state it claims is reported instead of passed over.
- Mechanism setup follows declared contracts: XEdDSA uses
  Montgomery keys with an explicit hash selector, byte-unit key
  mechanisms convert their advertised ranges correctly and a
  generated key size must lie in both the operation and generator
  ranges, fallback key generation respects the declared generator
  length unit, ACVP vectors pair prompts to expected results by
  their test-group and test-case identities (a reordered or partial
  corpus now fails loudly instead of mis-scoring), the 22 positive
  empty-message HMAC vectors are restored, AES-GCM-SIV uses the
  registered vendor selector, and key templates put an explicit
  length only where the operation creates length (generation and
  expansion) and not where it imports a value.
- Selection and collection honour the request as written: the
  selection cache keys the ordered selector list, edits reached
  through response files or pytest configuration refresh the plan
  instead of replaying a stale one, shard rosters round-trip
  through the lines format and spread zero-load units, disabled
  tests keep one identity across listing, execution and the
  deselection banner (which now reports actual removals), a failure
  to persist call counters during capability probing is a harness
  error rather than a successful probe, and snapshot retention
  survives a warnings-as-errors policy.
- The test harness itself: the no-data guard can no longer be
  satisfied by filtering the failing sibling out of its own check,
  durability tests scope their patches so fixture state (such
  as the exact-flush counter pin) is no longer stripped mid-test,
  every text-I/O site under `scripts/` now names UTF-8 explicitly,
  and the implicit-encoding guard now scans `scripts/` too.

### Verdict changes

Compared to 0.3.11, verdicts change only where the previous verdict
rested on borrowed, missing, or mis-converted evidence: reports
that credited unexecuted families, merged distinct outcomes, read
unmeasured counters as zero, admitted unadvertised wrap directions,
requested out-of-range key sizes, or scored vectors against the
wrong expected results. Runs decided on sound evidence report as
before, except that the compliance function total now counts the
full standard surface (104 functions).

### Known limitations

- Two runs whose summaries and coverage files are byte-identical
  can still have their traced findings swapped between functions;
  binding a trace stream to its producer run is deferred to a
  follow-up release.
- The CKR "tested" count is a conservative proxy capped by executed
  cases per family; exact per-condition counting from recorded
  catalog keys is deferred.
- A disabled-tests entry written in another install layout does not
  exclude its twin in non-isolated mode; listing and the banner now
  report this truthfully, and the exclusion itself is deferred.
- Byte-unit key-size conversion covers the mechanisms whose size
  units have been verified against the specification; sibling modes
  keep the previous size selection until their units are verified.
- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.

## [0.3.11] - 2026-12-13

Verdict-honesty release. Twenty-seven review findings land as fixes
across reporting, session handling, selection, mechanism coverage,
compliance tables, comparison, collection, provider profiles, and
known-answer tests: each one corrects a case where the checker could
report a pass, a failure, a skip, or a known failure for the wrong reason.
This release also adds a new check that finalizes the module while
application threads are still alive.

### Added

- A finalize-with-live-threads check: each worker closes its session
  first, then the module is finalized while the workers are alive
  but idle, and the outcome is judged from the threads' observed
  state. Crashes in the worker are
  recorded as findings with flushed evidence, never as suite errors,
  and cleanup failures on the harness side stay harness errors. See
  `docs/running-under-tracer.md` for how to run the suite under an
  external observer and for the AddressSanitizer acceptance setup
  this check was proven against.

### Fixed

- Reporting and merging no longer vouch for evidence they never saw:
  the report command rejects duplicate, unpaired, missing, or
  malformed inputs instead of printing an identical clean report for
  all of them; merging keeps valid raw failures and known-failure
  observations visible when a companion summary is incomplete or
  missing; and a merge into a reused directory no longer inherits a
  stale coverage file as a no-loss verdict -- a run with no coverage
  now reports coverage as unavailable.
- Session handling now checks the operation under test: closes that
  are the point of a lifecycle case have their return code checked,
  liveness is witnessed from session state instead of host
  randomness, and session validation uses the standard v3.2 selector
  for last-operation flags. Capability evidence (mechanism names,
  operation flags, curve admission) is refreshed at its context
  boundary, so a reconnected or reinitialized module is judged on
  fresh data. Measurements that need random generation now skip
  cleanly on tokens without a generator instead of failing.
- Test selection keeps host suites and shipped suites apart: the
  installed plugin only treats a directory actually named
  `testcases` as a testcase tree, so unrelated host tests are no
  longer silently skipped, and a recovered extension test that
  unexpectedly passes is no longer rewritten into a provider
  failure. Disabled-test entries bind to exactly one owner before
  the plan splits, so one listing line can no longer remove both a
  local and a packaged probe at once.
- Mechanism coverage is judged by confirmed roles: category checks
  recognize witnesses from registry roles instead of display-name
  substrings, SHA-3 cross-checks select by the variant each case
  actually invokes, and wrap-family advertisement is compared
  against the matching unwrap role.
- Conformance tables only credit evidence that was classified first:
  runs with zero provider tests no longer show passes, retained
  reports check report-log sidecar records against the selected
  summary only when it is a test-run record with recorded units
  (records from other files, and a sole call record whose combined
  sidecar outcome contradicts the recorded outcome for that exact
  node in a unit whose rows fully account for its counts are
  refused; a node matched only by suffix keeps the historical
  matching and is membership-only for outcomes), and
  when such a summary is complete and carries an embedded call
  inventory, traced functions absent from that inventory are
  refused as well; incomplete summaries keep the function check
  from discarding their associated traced-function evidence,
  enforced summaries without an embedded inventory keep the
  membership and outcome checks without the function check, and
  summaries that are not test-run records with recorded units
  (including non-test-run summaries that carry units) keep the
  historical matching, traced teardown no longer promotes skips
  to passes, and the JSON inventory reports EC aliases by numeric
  ID and rejects negative slot ordinals.
- Round comparison is stable across equivalent inputs: checkouts
  under a directory literally named `testcases` compare cleanly, a
  passing collection event no longer rejects an otherwise comparable
  pair, and reversing valid merged shard order no longer invents a
  fix in one direction and a failure in the other.
- Vector collection binds parsed data to the corpus snapshot it came
  from: a refreshed corpus can no longer report green without
  running the new cases, and collection outcomes are distinguished
  from real test errors.
- Provider profiles recognize the standardized v3.2 identifiers
  (Baseline plus Complete, Baseline plus HKDF TLS) instead of
  failing them as unknown, and inventory reads enumerate objects
  exhaustively instead of stopping after the first page.
- Known-answer tests no longer pass silently empty: sign/verify runs
  that select no vectors skip explicitly instead of reporting
  success (a selected row whose parameters cannot be built still
  returns normally with zero signing calls), the EC signing checks
  that only assert a non-empty signature are labelled as smoke
  coverage rather than counted as reference checks (all 30
  operations still run), and equivalent positive setup refusals
  carry the same typed evidence instead of jumping severity between
  paths.

### Verdict changes

Compared to 0.3.10, verdicts change only where the checker
previously decided on the wrong basis: false passes (empty
selections, unexecuted evidence, stale coverage, garbage
signatures), false failures (unknown standard profiles, missing
generators, misread roles), false skips (stale caches, single-page
inventories, wrong-variant selection, host tests pulled into
scope), and mislabelled known failures. Runs that were already
decided on sound evidence report exactly as before.

### Known limitations

- Child crash/timeout counts can read lower than 0.3.7 when one failed
  test ran several probes: rows whose occurrence the rule cannot bind
  stay visible but out of the counts until outcome linkage lands
  (deliberate; guessing was worse).
- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.
- A same-provider resume interrupted before completion can stamp
  replayed earlier-batch results with the incoming batch's label
  (loud exit; follow-up recorded).
- Early preflight failures can overwrite the prior run's raw event
  stream before any summary lands (the loader reports findings LOST;
  follow-up recorded).
- A refused, never-dispatched run can still borrow a prior retained
  summary's verdict content; its association rule is re-derived in a
  follow-up now that retained reports are bound to their own
  sidecars.
- Three findings wait on maintainer policy rulings before code
  changes: how retried attempts read in peer comparison, whether
  unmeasured mechanism metadata stays distinct from a measured
  zero, and whether an idle-cancellation check may require an
  unadvertised digest follow-up.

## [0.3.10] - 2026-12-12

Readback-correctness release. Attribute reads that need several
attempts now prove the module actually delivered the bytes before
the value is used: reads that agree report exactly as before, while
values no read proves delivered are flagged as unproved instead of
being silently trusted. Reads a provider leaves unavailable without
an answer are now told apart from plainly missing attributes, and
the nested-template read policy is settled and documented.

### Fixed

- Multi-attempt attribute reads now prove delivery: each read is
  checked against what the module demonstrably wrote, and reads that
  agree across attempts report normally, exactly like single reads.
  Only values no read shows were written are reported as unproved
  instead of as trusted bytes, so checks decide on proven values and
  flag the rest rather than judging bytes the module may never have
  delivered.
- An attribute read the provider leaves unavailable without an
  answer is now told apart from a plainly missing attribute: the
  unavailable read carries an explicit marker in its evidence detail,
  while genuinely absent attributes keep their plain shape.
  Summaries and outcomes are unchanged; only the detail distinguishes
  the two.
- Checks no longer end early on an unreadable or unproved value,
  or on a control run that cannot calibrate: the remaining evidence
  (other attributes, keys, sources, or the second run) is still
  judged, and the strongest finding is reported. A proven finding
  in the remaining evidence is therefore reported even when the
  first value or run could not carry the check.
- Leak judgments now require identifying proof: a handle the tool
  cannot identify stays alive as an unproved survival instead of
  failing as a proven leak, so failures name only leaks the
  evidence identifies.
- A refusal that still wrote bytes is now reported as the
  self-contradiction it is: the failure names the module answering
  "no" while writing data, instead of reporting a supposed
  omission.

### Changed

- The nested-template read policy is settled and documented
  (`docs/nested-template-readback-policy.md`): discovery passes leave
  inner pointers empty, and valid caller-owned pointers appear only
  in value passes. Documentation only; no behavior change.

### Verdict changes

Compared to 0.3.9, verdicts change in several places by design
(fixes, not regressions). Reads no attempt proves delivered now
surface as unproved instead of being silently trusted, so the
affected checks report the gap instead of deciding on unproved
bytes; reads that agree across attempts report exactly as before.
Checks no longer stop at an unreadable or unproved value, or at a
control run that cannot calibrate: where the remaining evidence
(other attributes, keys, sources, or the second run) proves a
finding, results that used to stop early now report the finding (a
skip or a deferred result becomes a failure), and where it proves
only a deviation, a skip becomes a deferred result instead. Leak
judgments now need identifying proof, so failures that rested on
unidentified handles become deferred results and the handles stay
alive for inspection. A refusal that still wrote bytes is now
reported as the self-contradiction it is: where the refusal
previously showed only as an unavailable attribute, the check now
fails naming the self-contradiction, and where it already failed,
it keeps its failure but for the honest reason instead of a
supposed omission.

### Known limitations

- Child crash/timeout counts can read lower than 0.3.7 when one failed
  test ran several probes: rows whose occurrence the rule cannot bind
  stay visible but out of the counts until outcome linkage lands
  (deliberate; guessing was worse).
- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.
- A same-provider resume interrupted before completion can stamp
  replayed earlier-batch results with the incoming batch's label
  (loud exit; follow-up recorded).
- Early preflight failures can overwrite the prior run's raw event
  stream before any summary lands (the loader reports findings LOST;
  follow-up recorded).

## [0.3.9] - 2026-12-09

Rollback release. A failed report publication no longer leaves a mix
of old and new results: interrupted restores keep their size and
links, a failed report publication on an isolated JSON run or a
collection-failure report, or a failed summary write on an
early-failure report, rolls the shard back to its pre-run bytes
(unless the write-back itself fails: that failure warns and exits
non-zero, but bytes may then differ), and round comparison gains a
machine-readable JSON report.

### Fixed

- Interrupted restores keep their size and links: when the tool restores
  a previous summary through a symlink or hardlink, the write-back no
  longer truncates the target first, so a failure before the first byte
  leaves the file untouched, a partial write keeps the file's size, and
  the link entry survives. Bytes already written at the moment of
  failure can still mix old and new content, and every such failure
  stays loud (warning plus non-zero exit). Restoring onto a vanished
  target recreates the file with the recorded permissions; a target
  whose location cannot be proven safe is refused with a warning
  instead of being created.
- Failed report publication rolls back instead of mixing: when
  publishing the summary, raw event stream, coverage, or provisioning
  fails on an isolated JSON run (fresh or resumed) or a
  collection-failure report, the whole shard is restored to its exact
  pre-run bytes and the run exits non-zero through the usual routing
  (unless the write-back itself fails: that failure warns and exits
  non-zero, but bytes may then differ). Best-effort counter updates
  applied after the summary is published only warn and keep the run's
  exit code: a write or update failure warns, while evidence that
  cannot be read is skipped silently with the exit code unchanged.
  On an early-failure report, a failed summary write
  restores the prior stream and summary, subject to the same write-back
  caveat. JUnit output keeps the previous behavior on runner faults.
- `compare-results` gains `--output json` for machine-readable round
  comparison (the default text rendering is unchanged): the JSON report
  carries the overall verdict plus new failures, fixed, lost, and added
  targets, per-metric count deltas, per-side incompleteness and tool
  versions, and every target whose presence or status differs. Unknown
  statuses fail closed -- listed, verdict set, never crashing.

### Known limitations

- Child crash/timeout counts can read lower than 0.3.7 when one failed
  test ran several probes: rows whose occurrence the rule cannot bind
  stay visible but out of the counts until outcome linkage lands
  (deliberate; guessing was worse).
- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.
- A same-provider resume interrupted before completion can stamp
  replayed earlier-batch results with the incoming batch's label
  (loud exit; follow-up recorded).
- Early preflight failures can overwrite the prior run's raw event
  stream before any summary lands (the loader reports findings LOST;
  follow-up recorded).

## [0.3.8] - 2026-12-09

Correctness-patch release. Test and file identities stay truthful
through collection, listing, disabling, and sharded merges; evidence
that used to vanish from reports is restored with honest incomplete
flags and exit statuses; downloads use atomic receipt writes; and the
unified strongest-finding-first selection now covers the
sensitive-attribute, restricted-attribute, and unwrap-and-reimport
checks. Run provenance (what was tested, by which client) is now a
documented consumer contract.

### Fixed

- Collection and listing identities are truthful: pytest targets are
  scrubbed at every boundary so options can no longer smuggle into
  collection, ambiguous cross-file listings refuse naming both owners
  instead of silently collapsing to one id, single-file and directory
  targets repair to their proven spellings, and disabled baselines
  match proven file-plus-test identity in every mode (including runs
  without process isolation).
- Evidence for executions that left no test result is restored instead
  of dropped: ownerless-but-bound rows land in the `<collection>` unit
  and result-less owners gain zero-count units, each flagged incomplete
  exactly when its execution is unexplained. Any incomplete unit exits
  `1` in both modes and every output format -- incompleteness flips `0`
  to `1` but never downgrades harness codes -- and merged runs carry the
  same flags. JUnit output carries test outcomes only.
- Collection the tool cannot prove is reported loudly instead of
  guessed: an unprovable static-skip count records a counted harness
  error and exits `1` (fresh, rebuilt, resumed, merged, and salvaged
  alike), while a proved-zero collection stays a silent pass.
- Vector downloads write receipts atomically (no torn reads, except on
  filesystems that refuse renames -- in practice Windows lock contention
  from a concurrent reader -- where a warned direct write can tear under
  concurrency), refuse to sever user-arranged links before any
  destructive step, and fall back to a direct write with a loud warning
  on such filesystems. A source whose extracted path is
  a squatting file (not a directory) now reads absent, so old and new
  artifacts from one such setup refuse to merge rather than silently
  agreeing.
- `--isolation none --resume` is refused immediately as a usage error
  (exit `2` naming both flags) instead of running a fresh session
  stamped as a resume. Resume stays isolated-only.
- Vector tests no longer fail their final session check on tokens
  without a random-number generator: that check now asks only whether
  the original session handle still answers.
- JUnit bytes are corrected on dirty input only; clean runs emit
  byte-identical output.
- Unexpected provider return codes stay loud failures under
  investigation and now count toward provider totals instead of being
  excluded as test-tool bugs; their exact codes, summaries, and
  headlines are unchanged.
- The unified strongest-finding-first selection now also orders the
  sensitive-attribute, restricted-attribute, and unwrap-and-reimport
  checks; only headline records move, never outcomes. Low-level
  return-code checks and the key-wrap confusion check keep their own
  ordering, as documented at each site.

### Verdict changes

Compared to 0.3.7, verdicts change in two places by design (fixes, not
regressions): token sessions without a random-number generator no longer
fail their final liveness check (it now probes the original handle
only), and unexpected-return-code reports count toward provider totals
(they used to be excluded as test-tool bugs) while staying loud
failures with identical codes and headlines. A few multi-finding checks
also select a different headline record with the same overall outcome.

### Known limitations

- Child crash/timeout counts can read lower than 0.3.7 when one failed
  test ran several probes: rows whose occurrence the rule cannot bind
  stay visible but out of the counts until outcome linkage lands
  (deliberate; guessing was worse).
- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.
- A same-provider resume interrupted before completion can stamp
  replayed earlier-batch results with the incoming batch's label
  (loud exit; follow-up recorded).
- Early preflight failures can overwrite the prior run's raw event
  stream before any summary lands (the loader reports findings LOST;
  follow-up recorded).

## [0.3.7] - 2026-12-07

Correctness and resource-use release. Checks that raise several
findings at once now report the most serious one first,
evidence files are read incrementally so large rounds use far less
memory, and two evidence-compare options that never changed results
are removed (see below). Unexpected-return-code reports from the
updated checks now name the operation involved.

### Fixed

- When one check produces several findings, the strongest is now
  reported first by the unified finding selection: a real failure
  can no longer hide behind a deferred one, and ties break by
  severity and finding kind instead of list position. A few checks
  still use their own ordering for now (sensitive-attribute,
  restricted-attribute, low-level return-code, key-wrap confusion,
  and unwrap-and-reimport checks). The key-encapsulation verdict
  fix is described below.
- Failure reports for unexpected return codes now name the
  operation involved at the six checks this release updated, so
  multi-operation failures are easier to attribute; their reference
  line names the operation instead of staying blank. Mechanism
  naming there is unchanged.
- Evidence ledgers and reports are now read incrementally instead
  of loaded whole: comparing large rounds uses far less peak
  memory. Error behavior keeps the same exit statuses, with more
  detailed messages: corrupt-file reports now give byte positions
  relative to the line instead of the file offset (the line number
  is not reported), and read failures distinguish a file that
  cannot be opened from one that fails mid-read. Failed exports
  also no longer truncate the destination while reading input
  (previously it was truncated up front).
- The evidence-admit summary now reports honest totals when the
  row list is capped (displayed plus capped plus producer-omitted)
  instead of understating how many rows are implicated.
- A paired attribute read the provider refuses without saying
  which attribute it refused now re-reads each attribute on its
  own: values the single read proves genuine are reported
  (including genuine zeros; template attributes such as key-wrap
  templates are reported when the module demonstrably wrote
  bytes, marked as less firmly established than other values),
  and only values no read shows were written stay reported as
  refused instead of as zero bytes -- so the harness neither
  mistakes empty memory for provider data nor hides genuine
  values. Bytes the refused paired call provably wrote anyway are
  reported as conflicting provider behavior when the single
  re-read cannot confirm the value.

### Removed

- The evidence-compare command's `--quorum-min-repeats` and
  `--quorum-frac` options are removed. They never changed any
  result on the default path; passing them now fails with an
  unknown-option error. Disagreements between runs still fail the
  comparison (fail-closed), as before.

### Verdict changes

Compared to 0.3.6, verdicts change in two places by design (fixes,
not regressions): the key-encapsulation missing-permission-flag test
reports a failure instead of a deferred result (provider rejects the
full call, permission-flag readback is garbage), and probes hitting
an unattributed aggregate refusal now end without a measurement
(refused) instead of measuring fabricated zero bytes, or report
conflicting provider behavior when the paired call provably wrote.
Genuinely written values still report as measured. A few
multi-finding checks also select a stronger headline record with
the same overall outcome.

### Known limitations

- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.
- Runs without process isolation still match disabled baselines
  exactly only (the cross-layout matching needs the isolated path).
- The first fetch after upgrade re-downloads vector sets once
  (receipts gain a selection record).
- A same-provider resume interrupted before completion can stamp
  replayed earlier-batch results with the incoming batch's label
  (loud exit; follow-up recorded).
- Early preflight failures can overwrite the prior run's raw event
  stream before any summary lands (the loader reports findings LOST;
  follow-up recorded).

## [0.3.6] - 2026-12-05

Correctness and usability release. Downloading test data is now
faster and more transparent (fresh sets are skipped, forced refreshes
and machine-readable status are available), reports gain provenance
and safer writes, tokens without a random-number generator work via a
recorded host fallback, and stale or mismatched installs are reported
instead of silently accepted.

### Added

- Fetching test data now skips sets that are already fresh, retries
  transient download failures, supports `--force` for a clean
  re-download, and offers a JSON status report.
- Reports can now be written as a JUnit sidecar via `--junit-file`.
- Tokens without a random-number generator are supported through a
  host-bytes fallback that is recorded in the results; generator
  tests themselves are unchanged.
- Results now record provenance: platform, run identity, fetch
  identity, and module identity, with reads that survive concurrent
  interruption.
- Disabled-baseline matching now works across install layouts, with
  loud warnings when matching is uncertain.
- The KMAC limitation is documented: no standard code point exists
  through v3.2, so vendor opt-in is required.

### Fixed

- The vector cache never skips a download it should not: directory,
  receipt, checksum, and selection checks all run, and replacement
  is crash-safe.
- Evidence files can no longer be clobbered by mis-aimed outputs:
  entry collision guards refuse overlapping targets.
- Reports write atomically and keep their permissions.
- Interrupted runs roll back instead of leaving mixed evidence.
- Stale installs are detected rather than silently accepted.

### Known limitations

- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.
- Runs without process isolation still match disabled baselines
  exactly only (the cross-layout matching needs the isolated path).
- The first fetch after upgrade re-downloads vector sets once
  (receipts gain a selection record).
- A same-provider resume interrupted before completion can stamp
  replayed earlier-batch results with the incoming batch's label
  (loud exit; follow-up recorded).
- Early preflight failures can overwrite the prior run's raw event
  stream before any summary lands (the loader reports findings LOST;
  follow-up recorded).

## [0.3.5] - 2026-12-03

Crash-fix and correctness release. Test modules that used to crash
the tool or misreport results now behave: nested attribute reads no
longer segfault, discovery-only providers work, and several oracles
that disagreed with providers (or each other) are settled. Test case
names are now a stability contract (see below).

### Fixed

- Attribute reads of nested templates no longer hand providers wild
  inner pointers (a SIGSEGV on some modules): pattern-fill and delivery
  proofs now skip template-like reads.
- Providers exposing only a function list (no `C_*` exports) now run
  the discovery probes instead of failing to resolve them.
- The message-path BLAKE2b-HMAC oracle now agrees with the classic
  oracle (HMAC construction, shared reference).
- Reports without results no longer claim 100% CKR coverage, and
  per-function fallback counts no longer double-count files.
- The byte-recovery oracle measures child keys in a way that works
  on default-sensitive tokens instead of failing on unreadable values.
- Key-pair templates that strict modules refuse are no longer
  requested where the value is never read (ML-KEM/ML-DSA and
  related paths), so those tests run instead of voiding setup.
- Four scalar attribute tests that always skipped now execute.
- Setting CKA_TRUSTED as a user accepts the read-only refusal both
  related tests agree on.
- The session-cancel test is split into a real-cancel leg and a
  flags-0 no-op leg, matching the specification; each refuses or
  passes for the right reason.

### Verdict changes

Compared to 0.3.2, these verdicts change by design (all are fixes,
not regressions): the TRUSTED data-object test passes on a
read-only refusal instead of an unexpected-code finding; strict-mode
key-pair paths run instead of voiding; result-less reports show 0%
CKR coverage; one session-cancel test becomes two (see the
node-id-renames record shipped with this release).

### Changed

- Test case names are now a stability contract at the
  test level (file/class/test, before parametrization): renames and
  removals must be declared in the shipped `node-id-renames.json`,
  enforced by a guard test that fails CI on undeclared changes.
  The guard collects the suite with fixed inputs (a minimal
  stand-in for the vector-data tree, no provider module, disabled
  tests included), so collection needs no downloaded data; any
  module that refuses to collect under those inputs fails the guard
  by name instead of going quiet. Only the test level is enforced:
  parametrization ids still churn with vector data and pytest
  version. The 0.3.4 renames touched the project's own checks, not
  test case names, so the only record needed is the session-cancel
  split above.

### Known limitations

- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.

## [0.3.4] - 2026-12-03

Internal renaming release (not published): the project's own checks
(meta-suite) were renamed for clarity with intended identical
verdicts. Superseded by 0.3.5 before publication; the rename record
for the one test split since 0.3.2 ships in 0.3.5.

## [0.3.3] - 2026-12-02

Internal restructuring release (not published): the test framework was
reorganized for maintainability with intended no behavior change.
Every pre-existing test of the project's own suite keeps its 0.3.2
verdict; no complete provider round was run (see Known limitations).
Bug fixes
and new checks land in the release that follows on top of this one.

### Changed

- Counter-evidence internals are split into focused modules (file and
  registry handling, process tracking, barrier state, journal handling)
  behind one stable import surface, so future work touches smaller
  files.
- Duplicated test helpers are unified into shared helpers with
  regression coverage locking the unified behavior; dead helpers and
  stale working notes were removed.
- The durability test suite is organized by theme (one file per theme)
  with a documented map of where each family lives.
- Reworked a test-only path comparison into native form for the
  exact command-line pins (Windows confirmation pending CI).

### Known limitations

- This release is internal-only and is not published to package
  indexes; it exists so the follow-up fixes release builds on a
  clean, reviewed tree.
- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.

## [0.3.2] - 2026-11-29

Crash-recovery release: every call is recorded as it
happens, counter recovery covers more crash shapes, resumed runs
keep prior results when startup checks fail, call statistics break
down by mechanism, and call-dense runs finish much faster. Not yet
validated by a full provider round (see Known limitations).

### Added

- Per-mechanism call statistics: counter reports now break down
  mechanism calls (initializations, key generation, wrapping, key
  derivation, and encapsulation) by mechanism, including which return
  code each mechanism call ended with, so refused mechanisms show up
  with their reasons.
- `--ckr-strict` now works from the `test` command (previously only
  available to direct pytest runs).

### Changed

- Counter persistence stays per call, but each call is now appended
  to a write-ahead log instead of rewriting a full snapshot, so
  call-dense runs finish much faster without batching (a measured
  leg runs about twice as fast with identical totals). Totals stay
  exact for runs that finish; a run that crashes can lose at most
  the results of the calls still in progress (one per calling
  thread), always flagged incomplete. The
  `PKCS11_CHECK_COUNTERS_FLUSH_K` knob now affects only the
  startup checks, where higher values batch snapshots at the cost
  of a larger crash tail (up to K-1 unflushed updates).

### Fixed

- Crash recovery for counters is more robust: orphaned counter files
  are adopted and replayed across more crash shapes, and return codes
  now survive crashes in the middle of a counter write. Recovered
  counts no longer count a test twice when saving its counts was
  interrupted and retried; the duplicate is dropped and the counts
  are flagged.
- Resumed runs that fail their startup checks now preserve prior results
  and append the failure to them instead of overwriting; a resume
  pointed at a different module's state reports the failure separately
  rather than mixing providers.
- Interrupted runs (Ctrl-C) now exit 2 (or 1 when completed units
  already carry findings) instead of 130 on isolated runs.
- Wrong-PIN setup failures are now reported as harness errors
  (blaming the tool or its configuration) instead of inconclusive
  module results. Bad-slot setup failures stay inconclusive: a
  yanked token or a renumbering module explains them as well as a
  harness bug, so the tool does not blame itself.
- Empty PIN handling is now consistent: an empty user PIN means no PIN
  everywhere, and an explicit `--pin ""` overrides a set `P11TEST_PIN`
  instead of inheriting it. The same explicit-overrides-environment
  rule now applies to `--so-pin ""`, while the empty-means-absent rule
  itself still exempts the security officer (SO) PIN.

### Known limitations

- Call counters: a run that crashes and is fully recovered reports
  exact totals; in rare multiple-fault situations (for example a crash
  while results are being collected, or during a resumed run) the
  report may say the counts are incomplete instead of recovering them
  exactly. Apart from the in-progress calls under Changed above
  (at most one result per calling thread, plus up to K-1
  startup-check updates when the knob is raised, always flagged
  incomplete), recovery is more robust than in 0.3.1 but still has
  narrow silent-drop cases: a resumed run whose prior report is
  present but unreadable; counter files unreadable through a disk or
  permission fault; counter files deleted as leftovers of an
  already-collected run after being unreadable during collection;
  and counter files held for a later pass because the process slot
  they name looks still occupied. In these cases the totals can
  still report complete. Apart from that exception, counts are never
  silently wrong as "complete", and they never change any test
  result. For exact totals, use a fresh run.
- Resumed runs: startup-check failures now preserve prior results (see
  above), except resuming without a state file still overwrites
  same-path outputs. States saved by 0.3.1 carry no module snapshot,
  so resumes of a 0.3.1 state, until one completes a unit, cannot
  tell a different module's state apart and merge as before. Keep a
  copy of any report you need before resuming.
- Call counters count calls made by pkcs11-check itself. Calls made by
  helper programs it launches (such as OpenSSL interoperability tests)
  are not included, and a whole-machine crash (not just a program
  crash) can still lose the last moments of counts.
- Running the tests directly with pytest keeps counts in memory only.
- The round-evidence commands (`evidence-export`, `evidence-admit`,
  `evidence-compare`) are included for an upcoming CI workflow that is
  not yet active; receipt checks verify file shape and linkage, not
  the recorded digests themselves.
- Startup-check counter evidence can fail warn-only under disk I/O
  pathology (loud warning, no loss record).
- Sign-permission checks: on modules where generic-secret keys are
  unavailable, a refusal on the signing-disabled key earns a pass only
  when the signing-enabled comparison key initializes signing. If the
  comparison key gives a normal refusal instead, the result is
  inconclusive; if a key reports signing disabled yet successfully
  initializes signing, that contradiction is reported as a failure.
- Key-derivation policy checks read the second key's allowed-mechanism
  list strictly: a two-key derivation the list excludes is reported as
  a failure even when the module performs it. This reading is intentional
  and will be revisited if a conforming module disputes it.
- Object-copy checks treat inconsistent copy answers as failures: one
  guess accepted while the other is refused, or two different standard
  refusals for the same question, is reported as a failure. This
  consistency rule is intentional and will be revisited if a conforming
  module disputes it.
- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.

## [0.3.1] - 2026-11-23

Counting-exactness and honesty release: provider call counts now reconcile
exactly against external tracers, partially delivered reads are flagged
instead of silently trusted, and the command line fails fast with clear
messages where it used to run on with tracebacks. Not yet validated by a
full provider round (see Known limitations).

### Added

- Run totals at the end of every text-mode isolated run, so a finished
  run states its own outcome without opening a report file
  (`--isolation none` keeps showing pytest's own summary).
- `--version` flag printing the same string as the `version` subcommand.
- A per-slot initialized marker in `info`, naming how many token slots
  are actually initialized.
- A `docs/round-evidence.md` page stating honestly what the round-evidence
  commands and receipt checks do and do not verify.
- A documented inventory of every `PKCS11_CHECK_*` environment variable
  in `docs/configuration.md`, plus an "Empty PIN semantics" section
  pinning the exact three-way behavior.
- A "Files a run creates" section in the README listing exactly what a
  default run writes, with `.gitignore` guidance.
- SHA256SUMS asset attached to every GitHub release.

### Fixed

- Call counting gaps found by cross-checking against an external tracer:
  lost probe processes, early startup sequences, and helper-program
  boundaries are now counted or explicitly named, never silently missed.
- Crash recovery for counters: a run that crashes and is fully recovered
  reports exact totals; anything less is reported incomplete rather
  than quietly wrong, except for the narrow recovery cases
  listed under Known limitations.
- Attribute reads the provider did not fully deliver are now flagged as
  unproved instead of silently accepted; reads claiming more bytes than
  their buffer fail loudly with both lengths.
- Seal and absence checks no longer grant credit when a retry contradicts
  the first read.
- RSA and EC private-value comparisons ignore leading-zero padding, so
  providers returning short forms no longer fail against padded expected
  values.
- Wrong PIN in `test` now fails fast with one message and exit code 2
  instead of per-test login failures.
- The `--pin` login probe's own calls now join the session totals
  instead of vanishing; a crashed or timed-out probe retains its
  counter evidence alongside its verdict.
- A `--pin` login probe that crashes or hangs now refuses the suite
  with exit code 1 instead of running on silently; an inconclusive
  probe warns loudly, and resumed runs keep the saved outcome's exit
  code through these gates.
- Empty `--match` selections exit before running any unit instead of
  running the whole suite vacuously.
- Empty selections now report collection-skip reasons (such as missing
  vector data) instead of a bare "0 matched", and a selection whose
  every matched test is excluded by the disabled baseline fails fast
  instead of running the remaining files vacuously.
- Default output no longer shows internal per-process report-log paths
  (still visible with `--verbose`).
- `--show-config` now emits the same dead-setting warnings as a real run
  and shows provided-but-ignored values instead of hiding them.
- Garbage `PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES` values warn loudly
  instead of silently falling back.
- The secret-guard for probe parameters now catches credential key
  respellings (`userPin`, `password`, `token_pin`, …), not just exact
  `pin`/`PIN`.
- Token-mint helper commands run under a 120-second timeout so a hung
  mint cannot hang the suite.
- IV-sensitivity tests use fixed distinct IVs, so a ciphertext match
  always proves provider behavior, never a provider random-number
  collision.
- Dead settings (`timeout_operation`, `timeout_test`, `max_sessions`,
  `skip_unsupported`, `--sessions`) hidden from help and `--show-config`
  output; they remain documented in `docs/configuration.md`.
- Stale documentation claims removed or corrected throughout (timing
  figures, test counts, old version references, Windows coverage notes).

### Known limitations

- Call counters: a run that crashes and is fully recovered reports
  exact totals; in rare multiple-fault situations (for example a crash
  while results are being collected, or during a resumed run) the
  report may say the counts are incomplete instead of recovering them
  exactly. Exception: counts can still be dropped silently when
  counter-evidence files cannot be used at collection time: a resumed
  run whose prior report is present but unreadable; counter files
  unreadable through a disk or permission fault; counter files discarded
  during cleanup because their matching files are missing or their run
  was already treated as collected; and counter files held for a later
  pass because the process slot they name looks still occupied. In these
  cases the totals can still report complete. Apart from that exception,
  counts are never
  silently wrong as "complete", and they never change any test result.
  For exact totals, use a fresh run.
- Resumed runs: if a resumed run fails its startup checks, it can
  overwrite the previous report files. Keep a copy of any report you
  need before resuming.
- Call counters count calls made by pkcs11-check itself. Calls made by
  helper programs it launches (such as OpenSSL interoperability tests)
  are not included, and a whole-machine crash (not just a program
  crash) can still lose the last moments of counts.
- Running the tests directly with pytest keeps counts in memory only.
- The round-evidence commands (`evidence-export`, `evidence-admit`,
  `evidence-compare`) are included for an upcoming CI workflow that is
  not yet active; receipt checks verify file shape and linkage, not
  the recorded digests themselves.
- Startup-check counter evidence can fail warn-only under disk I/O
  pathology (loud warning, no loss record).
- Sign-permission checks: on modules where generic-secret keys are
  unavailable, a refusal on the signing-disabled key earns a pass only
  when the signing-enabled comparison key initializes signing. If the
  comparison key gives a normal refusal instead, the result is
  inconclusive; if a key reports signing disabled yet successfully
  initializes signing, that contradiction is reported as a failure.
- Key-derivation policy checks read the second key's allowed-mechanism
  list strictly: a two-key derivation the list excludes is reported as
  a failure even when the module performs it. This reading is intentional
  and will be revisited if a conforming module disputes it.
- Object-copy checks treat inconsistent copy answers as failures: one
  guess accepted while the other is refused, or two different standard
  refusals for the same question, is reported as a failure. This
  consistency rule is intentional and will be revisited if a conforming
  module disputes it.
- No complete provider round has been run for this release; results
  against your module may differ from the SoftHSM2-based testing.

## [0.3.0] - 2026-11-17

Coverage and verdict-accuracy release: six new conformance areas,
provider-compatibility probes, always-on provider call counters,
64-bit Windows platform guards, and a round-gating evidence toolkit;
oracle
precedence, refusal handling, and ownership proofs corrected. Not yet
validated by a full provider round (see Known limitations).

### Added

- **Always-on provider call counters by function, return code and
  module, including startup checks and recoverable crash evidence;
  unrecoverable gaps surface through incomplete results or warnings.**
- **New conformance areas: allowed-mechanism policy effects,
  malformed object-template detection, key-staging and refused-unwrap
  ownership, Diffie-Hellman peer-key coverage, Security Officer
  private-object creation, and PIN retry/lockout plus token
  provisioning journeys.**
- **Ownership-before-destroy inventory proofs: refused creations are
  only cleaned up after proof.**
- **Round-gating evidence toolkit: result-ledger export, admission
  checks, ledger comparison, and receipt verification.**
- **64-bit Windows platform guards: integer-width simulation and
  literal census.**
- **Post-quantum crypto: prehashed-parameter supply and conditional
  wrong-length verification.**
- **Crash-exact call counters: at the default cadence every
  instrumented provider call is recorded before it runs, so kills and
  crashes reconcile to
  exact numbers or stay visibly incomplete; executed-but-counterless
  work lists as unattributed segments instead of an empty round.
  Speed-sensitive runs may batch snapshots with
  `PKCS11_CHECK_COUNTERS_FLUSH_K=N` (a crash can then lose up to the
  last N-1 unflushed units, always flagged incomplete).**
- **Key-staging and session-open traffic attributes to its own
  provisioning bucket; merged reports carry unattributed segments
  with shard tags.**
- **Report compatibility: 0.3.0 adds the `unattributed_segments` list
  and the provisioning bucket split; readers that ignore unknown keys
  keep working, and the empty round block no longer renders.**
- **Lost probe processes now recover the calls they recorded before
  dying (batched cadences keep the unflushed tail as the parent's
  keyed loss), and every test process appears in per-process rows --
  including zero-call runs, with per-process loss counts.**
- **Forked probe grandchildren report their calls instead of counting
  only an unkeyed loss.**

### Fixed

- **Provider-compatibility probes: async operation selectors,
  NULL-callback spelling, library init/finalize, date-attribute
  encoding.**
- **Structured PKCS#1 v1.5 oracle tests correlated evidence before
  set equality.**
- **Proved mutations from object copy fail even when a follow-up
  decrypt refuses.**
- **Ownership proofs require label agreement.**
- **Restart counter-escalation reports no longer mask hard findings.**
- **Absent peer allow-lists report instead of passing silently.**
- **Attribute setup refusals report a dedicated setup-refused
  verdict; undefined setup return codes fail as metadata.**
- **New and corrected verdicts for copy behavior, signatures, key
  derivation, key sensitivity, sessions, and object search.**
- **In-process runs produce their JSON results instead of an empty
  report.**
- **Windows counter collection fixed: no more startup crashes, and
  process-lifecycle handling made portable.**
- **Refreshed pinned third-party test-vector snapshots to their latest upstream revisions.**
- **Crashed probe sidecars reunite with their parent by full identity
  instead of a filename hint; stale evidence from other runs or units
  stays visible instead of misfolding.**
- **The run name `unknown` is reserved for recovered crash evidence;
  runs requesting it fail fast with guidance instead of risking
  misattributed results.**

### Known limitations

- PKCS#11 calls made inside external tools such as `p11-kit` and
  `openssl` are outside the scope of call totals and lost-probe
  reporting. A report marked complete can therefore show fewer calls
  than a trace of the whole process tree.
- No full provider-matrix round has validated this release; the
  verdict changes above are proved against scripted fakes and
  SoftHSM only.
- Unreadable or provider-mangled labels degrade ownership proofs to
  unproved (safe direction: never destroyed, never falsely accused).
- Key-derivation exactness and attribute-table readings await
  maintainer spec confirmation; complementary key-pair matching
  keeps its pre-existing rule pending a full round.
- Resumed runs have known counter-evidence gaps (an unresolved loss
  can go unnamed; a failed startup check on resume can overwrite the
  prior report); fixes are tracked as follow-up work. Fresh runs avoid
  these resume-specific defects; fully recovered executions reconcile
  exactly, while rare persistence failures remain documented in the
  counter design.
- Startup-check counter evidence can fail warn-only under disk I/O
  pathology (loud warning, no loss record).
- Crash-exactness needs the CLI runner (or an exported counters
  directory): bare-pytest runs count in memory only, so a crash can
  lose unflushed calls, and their rows read isolation unknown.

## [0.2.3] - 2026-10-05

Nine reported issues addressed across async, OTP, message-mode crypto, and
RSA oracles; refused setup, readback attribution, and inventory pins
carried through to zero unsafe findings.

### Fixed

- **Valid C_AsyncGetID selector for the no-op case; empty selector
  split (#35).**
- **Async slots attributed to PKCS#11 v3.2; GetID documented as the
  persistence identifier (#36).**
- **OTP registry entries claim NULL params (#40).**
- **RECOVER RSA usage declared for recover-leg keygen (#42).**
- **Message-mode CBC legs carry explicit IVs with flag gates and Next
  routing (#41, #34).**
- **Init-based negatives run on function-scoped sessions (#38).**
- **v1.5 garbage-decrypt distinguisher for implicit-rejection
  oracles (#37).**
- **X9.31 digest||trailer transformer with raw-RSA oracle and registry
  constraint (#43).**
- **Digest/encrypt/sign/state setup chains migrated to
  SETUP_REFUSED (#28).**
- **recover_length setup RVs adjudicated for login-gated tokens.**
- **Unsafe inherited readbacks cleared to zero with keymgmt producer
  attribution.**
- **CVE roundtrip mismatch migrated onto emit_provider_finding (channel
  slice 2).**
- **Readback-inventory characterization repinned to corrected counts.**

## [0.2.2] - 2026-10-01

A correction release: the suite stops manufacturing evidence against
providers and proves the premises it asserts. Details per fix live
with the commits.

### Fixed

- **Vendored PKCS#11 header restored byte-identical; MU pair moved to
  a project-authored overlay.**
- **Exact PKCS#11 interface selection honored from loader to child
  probe.**
- **Message-mode tests gate on advertised flags and keep refusal
  evidence.**
- **Hostile length probes carry honest backing or say they are hostile.**
- **Field-size oracles rebuilt on symbolic CKRs and correct calls.**
- **Zero-data final and session tests require observable effects.**
- **CCM and GCM vector contracts aligned.**

- **EdDSA parameters resolved by key profile and scheme.**
- **Context-specific login premises proven before signing.**
- **Hash-ML-DSA mechanism resolution unified in one table.**
- **Deterministic-DSS and nonce claims reframed to recorded evidence.**
- **Padding oracle calibrated to a measured floor.**
- **Unwrap type-confusion proof carries type length and usability.**
- **Buffer retries bounded by provider-reported need.**

- **Alignment controls separated from hostile pointers.**
- **Fork robustness separated from session semantics.**
- **Timeouts and unresolved attribution preserved in reports.**
- **OTP registry entries carry their key types.**
- **SLH-DSA sigver vectors carry their context into verification.**
- **X9.42 fixtures replaced with verified RFC 5114 section 2.3 values.**
- **Readback-inventory characterization repinned to corrected counts.**

- **Authoritative child termination governs the subprocess classifier.**
- **SLH-DSA keys prove their SPKI/DER encoding before import.**
- **SLH-DSA loaders restricted to external-pure; full KAT corpus runs.**
- **Session matrix proves handles, freshness, and callback identity.**
- **HKDF DATA matrix runs against an RFC 5869 oracle.**
- **XTS tweaks separated into valid controls and negatives.**
- **Registry contradictions resolved (CAMELLIA_CTR, POLY1305, GMAC).**
- **WTLS, BLAKE2b, and X9.42 inputs corrected.**

- **EdDSA empty-context modes separated from pure Ed25519.**
- **C_Initialize mutex semantics, registry-driven permission setup,
  vendor CK_RVs as defined refusals, AES-KW IV negative control.**
- **Multi-prime provisioning skips name the material limit (#27).**
- **Refused valid setup recorded as structured `SETUP_REFUSED` (#28).**
- **Out-of-range CCM nonces replay as non-strict (#20).**
- **Collection cache bound to the child's effective environment.**
- **Recover guard overwrites and default readbacks carry structured
  attribution.**

## [0.2.1] - 2026-09-24

A correctness follow-up: message-mode AEAD init packs the right params,
generated keys must honestly report `CKA_LOCAL`, empty inputs fail instead
of passing green, and merge/report plumbing keeps evidence intact end to
end. Vector datasets are repinned to current upstream.

### Added

- **Message-mode init for CCM, ChaCha20-Poly1305, and Salsa20-Poly1305**
  (caller- and generated-nonce), with nonce-length bytes-vs-bits semantics
  verified against the spec and pinned by characterization tests.

- **Harness provenance in every report.** `pytest_sessionfinish` stamps one
  `ProvenanceReport` (parent resolves the framework version once;
  first-wins over legacy shards); backfilled when missing, corrupt bytes
  survived, version pin out of run fingerprints.

- **CTS KAT failures attributed by call stage** (Init vs size query vs
  output call); the HKDF info probe and OFB/CFB8/CFB128/ChaCha20 oracles
  carry the `allocation_amplifying` marker (pin test grows 5 → 14 probes).

- **Vector datasets repinned** (wycheproof, cctv, acvp, x509-limbo) with
  zero finding-flips; `fetch-data` stamps a `versions.json` per data dir.

- **Configuration layer truth and `--show-config`.** TOML/CLI/env
  resolution is documented and inspectable; CLI enumerations use typed
  choices.

### Fixed

- **KMAC kept with honest labels; vendor code points user-suppliable.**
  Vendor-range labels with a repo guard (`has_mechanism("LITERAL")`
  resolves or documented); `--vendor-mechanism NAME=0xID` registers ids
  so the tests run, and the skip names the missing code point.

- **Hostile module length reports contained at collection** -- an absurd
  `_alloc_module_output` length fails the file visibly in isolation
  instead of INTERNALERRORing collection.

- **Teardown quirks fail the file honestly, pinned.** Lone
  `C_Finalize(NULL)` rejections, backend finalize hangs, and slotless
  providers get regression tests / contained skips instead of an
  INTERNALERROR.

- **Skip-assert migration**: raw `pytest.raises(pytest.skip.Exception)`
  blocks use `_skip_assert` helpers, closing the silent-xfail escape.

- **Readback-attribution ratchet**: blind spots 802 → 592 with
  HEAD-vs-worktree deltas; coordinate-free digests and (path, function,
  emitter) sentinels keep line moves green, only real drift re-pins.
  Rule, decided once: no borrowed mechanism on readback records; eight
  regressed call sites restored to mechanism-free with goldens.

- **Attribute-guard precision**: three scanner gaps closed
  (positive-`in` fallthrough, double negation, unchecked optionals);
  probes confirm no live in-tree instances. Git subprocess text calls
  name UTF-8, fixing locale-dependent collection.

- **Missing child output ruled `probe_incomplete`, not `harness_error`.**
  Rule, decided once: a child that never emitted a marker is unresolved
  attribution, so it stays a loud provider-side fail. Only malformed,
  duplicated, or self-contradictory emissions (plus explicit markers and
  parent-side defects) keep `harness_error`. Thirteen files relabeled.

- **A module `exit(0)` is an abrupt exit, not a pass.** Probe,
  observation, and file-runner gates now use `rc >= 0`, catching C
  `exit(0)` from inside PKCS#11 calls exactly like `exit(n)`.

- **Abrupt-exit marker counted once; teardown attributed to lifecycle.**
  Special-entry dedupe keys on (nodeid, outcome) for rebuilt twins, and
  the synthetic `C_Finalize` record routes to `<lifecycle>` instead of a
  phantom per-file unit.

- **Generated `CKA_LOCAL=False` fails; preconditions established
  explicitly.** Rule, decided once: a generated key reporting `CKA_LOCAL=False`
  is a self-contradiction, so the probes fail instead of xfail. The same
  pass establishes destruction/liveness, logged-out and observed-public
  state, and pre-read-only authentication; malformed metadata fails,
  compat/sanctioned refusals xfail with records, flag probes retry with
  valid keys, and overruns surface typed.

- **Evidence safety across merge, secrets, attribution, isolation, and
  collection.** Aliased units rejected, coverage overlap gated, argv
  redacted with env-only KEK, teardown completion rule-checked, run
  artifacts guarded with bounded capture, manifests strict, and empty
  JSONL refused.

- **Audit hardening, sessions through harness.** Mechanism-free
  readbacks, source-enforced `generate_random`, advertisement-aware flag
  checks, contained preflight, capped timeouts, lossless pipe decoding,
  atomic run state, refused merge double-counts, no invented CKRs --
  and comparison keyed on testcases-relative targets.

- **False-green batch 1: empty inputs fail, oracles tightened.** Empty
  encrypt/decrypt inputs fail, CKR oracle empty-input entries removed;
  accept paths fixed, slot indices validated, encapsulations capped and
  routed, plus record-as-xfail and `ckr_mode` pins.

- **Probe and loader fidelity.** Durable cross-operation child CKRs,
  escaped malformed token bytes, isolated `info` collection without the
  large-answer deadlock, correct ChaCha20 counter bytes, a harness
  subtotal in the header, and crash-culprit recovery from durable
  records.

- **Merge coverage fallback, and fast.** Manifest-less batches merge via
  executed coverage, and the linear overlap gate with cached sidecars
  takes a 72-batch merge from past-480 s timeout to seconds with
  identical verdicts.

## [0.2.0] - 2026-09-16

A reporting-integrity release: a finding is never hidden, never silently downgraded,
and never invented. Validated by a per-node-id differential across six providers -
154 findings gained or sharpened against 71 released, each justified, none gone silent.

### Added

- **Attribution ratchet for mechanism-inheriting reads**, plus a test pinning the
  per-file backlog so it can only shrink.

- **Exact case batching** (`--selection-manifest`): deterministic, digest-pinned case
  slices with fail-closed validation at execution and merge time.

- **`--format` alias** for `pkcs11-check test`, alongside `--output`/`-o`.

- **Selection schema in `results.json`**, binding resume state to the validated manifest.

- **Classification observability in the quality audit**: `unclassified` counts straight
  from the raw report stream - never a fabricated zero - with a `report` section and
  an end-to-end release-gate test.

- **HKDF data-object and DES CBC encrypt-data coverage**, previously advertised but
  never invoked, now with independent oracles.

- **Installed-artifact audit** (`python -m pkcs11_check.artifact_audit`) that trusts
  neither derived files nor the source tree.

### Fixed

- **Capability absence is a skip, never a pass or deviation.**
  `CKR_FUNCTION_NOT_SUPPORTED` no longer widens expected sets: named functions and
  raw probes skip; 63 invented findings and 21 unrecorded passes gone.

- **Unexplained probe exits are provider findings** (`probe_incomplete`, `fail`/HIGH),
  and self-terminating modules report as `crash` via a finalization sentinel.

- **Publication survives strong findings**: crash-limited coverage publishes as
  `partial` with lower-bound counts; only genuine integrity loss fails closed.

- **Readbacks carry no borrowed mechanism (F6).** All 376 `attr_or_record` sites pass
  `inherit_mechanism=False`; an inventory pins the remaining backlog (91 unsafe, 30
  mixed) so it can only shrink; `kind` is asserted on every readback record.

- **Missing attributes route through presence checks (F7)**: structured
  `<unavailable>` observations instead of `KeyError` aborts or masked findings,
  enforced by a zero-violation AST gate; `CKA_CHECK_VALUE` absence is spec-optional.

- **Collection, session, and recovery failures stay visible** (GH #16):
  unfinished sessions mark completion unverified, residue never reads green,
  malformed records cost a line rather than the run.

- **Crashes keep their evidence**: Windows violations, daemon deaths, and child-probe
  observations (via `PROVIDER_FINDING:`) survive teardown; file-level self-termination
  with test records present is a provider crash.

- **Corpus and oracle honesty**: valid vectors compare real bytes, truncated HMAC uses
  `HMAC_GENERAL`, negative-test oracles separate behavior from error-code variance,
  and unexpected provider exceptions propagate instead of passing.

- **Refusals at their exact boundary**: capability refusals stay visible, conformant
  rejections pass, accepted-invalid stays hard; RSA implicit rejection is honest.

- **Setup problems can't masquerade** as skips or green runs: positive-operation
  findings, lifecycle failures, and stale evidence from empty runs stay visible.

- **Audit findings F1-F5**: honeypot overflow, p11-kit skip, NULL function entries,
  digest KAT routing, host-hash handling.

- **Oracle corrections**: numeric KEM compares, DER-wrapped Edwards/Montgomery points,
  `pulLen` field parsing, SSL3 MAC sizes, out-of-range RSA-X.509 vectors.

- **Authoritative CTS detection** on independent fixed-key KATs per the NIST CTS
  addendum, not provider CBC output.

- **Static skips and cross-check details**: marker provenance persists for
  resume/merge; DSA siblings validate first; omission labels name their key.

- **CTS variant detection no longer dies on surprising provider answers.** When a
  provider refused the detector's key import or probe encrypt with an unexpected return
  code (wolf answered `C_CreateObject` with `CKR_USER_NOT_LOGGED_IN`), the detector blew
  up during collection and pytest threw away all 7,500 collected tests with an
  INTERNALERROR. Now the detector tries every key size and reports a structured
  `setup_error`: the variant tests skip with the offending code named, while one
  sentinel test re-raises it at runtime so the provider finding is still recorded.

- **Crashes that kill the host process now show up in reports.** When a module
  terminated its own process, the crash record stored its classification in the wrong
  shape, so the report extractor quietly skipped it (counting a malformed property
  instead) and it never appeared under Crash sections. The record is now built through
  the same `Classification`/`serialize` path as everything else.

- **RSA keygen that silently drops key attributes fails hard again.** A module could
  report `CKR_OK` while omitting `CKA_MODULUS_BITS`, `CKA_MODULUS`, or
  `CKA_PUBLIC_EXPONENT` and get away with a mere xfail. A generated key's own
  attributes have nowhere else to come from, so their absence is a contradiction --
  the `wrong_result` failure is restored.

- **EC keypair generation checks what's advertised before probing.** The helper used to
  attempt generation without checking for `EC_KEY_PAIR_GEN`/`ECDSA_KEY_PAIR_GEN`, so a
  `CKR_MECHANISM_INVALID` answer -- which itself says "not advertised" -- was
  misreported as "advertised but not operational" (7 false xfails on pkcs11-mock). It
  now uses the same advertisement gate as everywhere else.

- **Probe evidence survives abrupt child exits.** Probe children now run unbuffered
  (`python -u`), so output printed before an abrupt `os._exit` is no longer swallowed
  by stdio buffering -- pinned by a dedicated `_abrupt_exit` probe -- and the
  operation-state suites flush their evidence before terminating.

- **Security findings respect what the provider actually promises.** Sensitive-key
  extraction, CVE-regression, and unwrap-reimport checks now read a key's protective
  attributes first: a readable private exponent only contradicts a key that claims
  `CKA_SENSITIVE`/`CKA_EXTRACTABLE` protection, while unreadable policy attributes
  become an honest metadata observation instead of an automatic failure or a silent
  pass.

- **Test-granularity isolation works from any directory.** Unit discovery anchors test
  IDs to the collected file's real path, so `--isolation test` resolves the same units
  no matter where you invoke it from, and disabled-baseline filtering travels with the
  collected items.

## [0.1.9] - 2026-08-28

A diagnosis release. Every fix here is about the suite telling the truth about itself: a
harness bug is no longer published as a provider crash, a native-code hang is no longer a
silent hour-long stall, a mute collection failure now says what it tried, and `list-tests`
now obeys the config layer it had been ignoring. Two defects in this set had already caused
false findings against conformant modules; one was reported from outside.

### Added

- **Configuration reference (GH #3).** Every setting with its `P11TEST_*` variable and TOML
  key, the four-layer merge order, and the two traps a user cannot guess: `pkcs11_check.toml`
  is read from the current working directory only (no `--config` flag, no parent search), and
  an exported `P11TEST_*` silently outranks the file being edited. Ends with a "when a setting
  seems to be ignored" checklist. Verified against `config.py` rather than assumed.
- **`--include-disabled` for `list-tests`.** Restores disabled node-ids for auditing an
  existing baseline.

### Improved

- **Third-party test vectors re-pinned to current upstream tips.** wycheproof, ACVP-Server and
  x509-limbo advanced; CCTV was already current. Each carries its refreshed `archive_sha256`,
  so a fetch stays reproducible and verifiable. Collection after the bump is 110,572 node-ids,
  confirming the vector trees grew rather than shrank.

### Fixed

- **A harness failure could be published as a crash finding against the module (GH #9, #11).**
  A probe child exiting non-zero was always classified `crash`, with no way to distinguish
  "the module faulted" from "our own Python raised". An explicit `HARNESS_ERROR` child-to-parent
  marker and a `harness_error` reason (fail/HIGH, so it stays loud) now keep these out of
  provider-finding counts, route them to `HARNESS_FIX` in machine-readable reports, and render
  them under their own disowning heading. Only harness-side failures emit the marker, so a
  genuine module fault - notably a Windows SEH fault, which arrives as a catchable `OSError`
  with a positive exit code rather than a signal - can never be hidden by it. A signal is always
  the module's.
- **Crash findings dropped the actual exception.** `_format_subprocess_stream` kept the first
  500 characters, and a traceback carries its exception on the LAST line, so every crash
  finding reported the traceback header and discarded the error itself. This is why GH #9 could
  not be diagnosed from harness output and the reporter had to reproduce it independently.
  Now head- and tail-biased.
- **The output_length oracle never produced a usable measurement (GH #11, #9).** Its original
  `ctypes.cast` calls reached the module but retained an exported mmap pointer, so teardown
  raised `BufferError` after the verdict. The first attempted fix replaced them with
  `ctypes.byref(array)`, but the real typed `CK_BYTE_PTR` boundary rejects pointer-to-array with
  `ctypes.ArgumentError` before dispatching the module at all. Passing each ctypes array
  directly performs the correct pointer conversion and releases cleanly. The regression now
  crosses a generated typed `CK_C_Encrypt` callback and asserts that the call is actually
  reached; a future typed-dispatch error is explicitly marked as a harness failure.
- **The per-test timeout could not interrupt a hang in native code.** pytest-timeout's default
  `signal` method cannot reach a thread blocked in an FFI call: SIGALRM is delivered, the C
  trampoline consumes it, and the Python-level handler never runs. A 5s per-test timeout did not
  stop a purpose-built native spin at all. That is what let a `C_GenerateKeyPair` deadlock burn
  ~90 minutes of a shard before the file-level watchdog killed it. The framework now owns the
  timer via a `pytest_timeout_set_timer` firstresult hookspec, exiting 124 - which the status
  classifier already maps to `timeout`, preserving the unit's partial records. It arms only in
  isolated child units, so in-process runs fall through to pytest-timeout unchanged.
  `--timeout-method thread` was tried and rejected: it exits via `os._exit(1)`, pytest's
  ordinary "tests failed" code, which would record a provider deadlock as ordinary assertion
  failures and, under `--isolation none`, skip results assembly entirely.
- **Crashing-daemon recovery was computed but never wired up (GH #5).** The controller already
  produced `requeue_units`, quarantine state and a synthetic crash record, and the meta-suite
  asserted all three - but the runner read none of them. The unit that killed the daemon was
  never re-run, the quarantine was a label with no effect, the crash finding never reached
  `report.jsonl`, and `unit_hint_rvs` was a hardcoded empty set that made the configurable
  `hint_rvs` dead code. The green meta-suite was the trap: it covered the calculation, not the
  wiring. Results recorded while a daemon was going down are replaced for the aggregate verdict
  and their units re-queued - those were never the module's current verdict, only the shape of
  talking to a corpse. Their original result, classifications, output, and process evidence stay
  archived as superseded attempt history, while each confirmed daemon death remains a separately
  counted crash event.
  Still open, unchanged: a daemon that is reachable but degraded is not detected.
- **A failed collection could not say why (GH #3).** A Windows user got "found no collectors"
  and nothing else: no exit code, no pytest args, nothing about whether the target existed, was
  readable or held any test files - and only one of the two streams, because the message was
  `stderr.strip() or stdout.strip()`, so pytest writing its collection error to stdout meant a
  non-empty stderr hid it. Both collectors carried their own copy of that blind message; they
  now share `collection_errors.collection_failure_message`, which reports both streams, the exit
  code, every target with exists/readable/test-file count, the pytest args, the interpreter and
  cwd. This does not fix that user's underlying cause, which remains unknown; it makes the next
  occurrence diagnosable instead of mute.
- **`list-tests` ignored the entire config layer (GH #6).** `list_tests_cmd` never built a
  config object, so the four-layer config - TOML and every `P11TEST_*` variable - applied to
  `test` and not to `list-tests`. The reporter saw identical counts with and without
  `P11TEST_DISABLED_TESTS_FILE`. Disabled node-ids are now excluded by default, since the
  command exists to build disabled-tests files; baseline resolution moved to
  `core/disabled_baseline.py` and both commands use it, so they cannot disagree again; and a
  configured-but-missing baseline exits 2 as it does from `test`, rather than silently listing
  everything.
- **`CK_ULONG` attributes were decoded with a hardcoded byte order.** `CKA_HW_FEATURE_TYPE`
  and `CKA_PROFILE_ID` are `CK_ULONG`; a module writes them as a C `unsigned long`, so their
  byte order is the platform's. Six sites assumed little-endian - correct on x86, silently wrong
  on a big-endian host. Latent today, but a blocker for an s390x lane, and s390x is the only
  architecture that would catch the NSS-822365 class of bug. `testcases/acvp/aes/test_xts.py` is
  deliberately exempt: IEEE 1619 defines the XTS tweak as little-endian by specification, so the
  new guard test carries an exemption list requiring a citation per entry.

## [0.1.8] - 2026-07-30

A portability and oracles release. pkcs11-check now runs on Windows, macOS and FreeBSD as
well as Linux, and gains three new ways to catch a provider problem that a per-test verdict
misses: cross-provider disagreement, tests that pass without exercising what they claim, and
a daemon that dies mid-run. The rest is internals and a set of measurement fixes that stop
the suite accusing conformant providers.

### Added

- **Cross-platform support: Linux, Windows, macOS, FreeBSD (roadmap #1).** Shared
  Windows-aware crash classification and node-id normalization seams, NTSTATUS crash
  recognition in preflight and doctor, utf-8 pinned on all JSON/IPC file I/O so a cp1252
  default cannot corrupt a report, a per-user cache under `%LOCALAPPDATA%` with its ACL
  boundary documented, portable external provisioning and token-mint hooks, and a bounded
  post-exit drain for the Windows grandchild-pipe hang. CI gains a macOS lane against a real
  Homebrew SoftHSM2 dylib plus a Windows meta-test suite.
- **`list-tests` command (roadmap #3, GH #6).** Collect-only node-id enumeration matching
  `--match`/`--mark`, for building disabled-tests files without a live run.
- **`differential` N-way cross-provider oracle (roadmap #6).** Diffs deterministic-KAT
  verdicts across N providers and names the odd-one-out. Agreement between independent
  implementations is the oracle, so no recorded crypto output is needed.
- **Hollow-pass execution-coverage oracle (roadmap #5).** Flags passing tests that claim an
  operation their run barely invoked productively - the lesson of a green run in which
  `C_Sign` executed once across 110k tests. Surfaced as a never-silent run-quality warning.
- **Crashing-daemon recovery (roadmap #2, GH #5).** Detects a dead daemon between units with
  a fresh-subprocess reachability probe (never a CK_RV allowlist, so a provider's generic
  error fallbacks cannot trigger it), then pauses for an external supervisor or runs an
  opt-in no-shell command, resuming or aborting without hiding the crash finding. Opt-in via
  `--recover-mode`; the default is byte-identical to before. The trigger is reachability-only
  by design: a daemon that is reachable and responsive but degraded is not detected.
- **SO-login support (roadmap #11).** A configured SO PIN (`P11TEST_SO_PIN`, `--so-pin`,
  `--p11-so-pin`) with a two-tier lockout gate, so a wrong-PIN probe can no longer walk a
  token toward `CKR_PIN_LOCKED`, plus a genuine `CKU_SO` session and the `CKA_TRUSTED`
  certificate-import test that requires one.
- **Configured wrap-key source (roadmap #9).** KEK resolution by handle or label with
  class+key-type dispatch, hex validated at construction so a bad value fails fast instead of
  silently skipping, and `wrap_key_source` narrowed so an unknown source cannot escape.

### Improved

- **God-module splits (roadmap #12).** `_ckr_spec.py` 8394 -> 259 logic + 106 base + 8111
  tables, `ffi_length.py` 3151 -> 238, `file_runner.py` 4018 -> 1743, `plugin.py` 1395 -> 863,
  plus conftest import-negotiation extraction. Behaviour-preserving throughout, verified by
  AST source comparison of every moved definition; all nine plugin hooks byte-identical.
- **Third-party test vectors** re-pinned to current upstream tips, each with its
  `archive_sha256` so a fetch is reproducible and verifiable.

### Fixed

- **`CKM_RSA_PKCS` cipher operations were gated on mechanism presence, not the operation flag
  (GH #7).** PKCS#1 v1.5 signature is FIPS-approved while v1.5 encryption is not, so a
  FIPS-strict module advertises the mechanism for signing only; driving encrypt/decrypt
  against it recorded a false finding. Gating is now on `CKF_ENCRYPT`/`CKF_DECRYPT`, and a
  module that does advertise the flag and then refuses is recorded as a `not_operational`
  xfail. The whole defect class was swept.
- **Two false-CRITICAL sources in the padding-oracle suite.** The timing probes measured
  harness session recovery rather than the module (~130us of teardown against ~8us of
  decrypt on one provider, a fabricated 12x "oracle" against a module whose real ratio is
  1.5x); only `C_Decrypt` is timed now, with an absolute floor so microsecond jitter cannot
  manufacture a ratio. The CBC-PAD corruption sweep failed on "more than one distinct
  outcome", which is a ~1/256-per-probe coin flip and, worse, is what every conforming
  CBC-PAD implementation produces - the inherent Vaudenay channel now records its compliance
  note without being a finding, while a module that validates no padding at all still fails.
- **Stress tests asserted absolute wall-clock budgets**, which fail a slow or loaded host
  rather than a misbehaving module. `--timeout` already covers the real failure mode.
- **Invented SHAKE digest placeholder IDs retired (roadmap #7).** SHAKE-128/256 digest
  mechanisms are unnumbered in every OASIS header, so the IDs in use had been made up.
  XOF digests are now detected by name.

## [0.1.7] - 2026-07-07

A large hardening and internals release. The headline user-visible items are Windows/Win64
support, machine-readable run provenance, a `compare-results` command, and an overhauled
per-provider report. The bulk of the work is internal: the whole subprocess-probe suite was
rebuilt for safety, and a slot-resolution bug that was silently skipping security tests on
some modules was fixed.

### Added

- **Windows / Win64 support (issue #3).** The `ctypes` binding now packs `CK_*` structures
  for the Microsoft ABI (`_pack_=1`), handles the 32-bit `CK_ULONG` of the Win64 LLP64 model
  (mechanism parameters and length probes are ABI-general, and hard-coded `>2^32` length
  probes are gated so they cannot false-accuse a conformant 32-bit-`CK_ULONG` module), maps
  NTSTATUS load failures, and adds the DLL search directory via `os.add_dll_directory`.
- **Run provenance.** Reports and results now carry build/runtime provenance (framework
  `git describe`, provider commit, test-data SHA-256, and a preflight check) so a result set
  is traceable to exactly what produced it.
- **`compare-results` command.** Compare two `results.json` files and report regressions;
  unknown statuses are never silently treated as a pass.
- **Honest run-quality reporting.** New `crash_limited` / `timeout` / `incomplete` metrics,
  child-process crash accounting, an INCOMPLETE banner, and `--max-crashes` raised 3 -> 10.

### Improved

- **Per-provider report overhaul.** Health-first ordering, a params/curve+hash capability
  axis, more accurate capability-gap reporting, and de-duplicated findings. The classification
  report ships as `pkcs11-check-report`.
- **Advertised-capability honesty.** A clean `CKR_OPERATION_NOT_VALIDATED` refusal is treated
  as conformant (pass + compliance note), and a rejection that never actually evaluated the
  input is an xfail rather than a spurious pass.
- **Vendor-neutral throughout.** Provider names, fingerprint env, conformance gating, the
  token harness, and report strings are vendor-neutral; findings are justified by the public
  PKCS#11 spec, not by vendor attribution.

### Fixed

- **Security probes silently skipped some modules (slot resolution).** `--slot` is a slot
  *index*; the probe harness was passing it to `C_OpenSession` as a raw slot *id*, so every
  session-opening security/boundary probe crashed at setup with `CKR_SLOT_ID_INVALID` on
  modules with dynamic slot ids (SoftHSM2 / kryoptic / tpm2 / wolfPKCS11), silently not
  testing them and hiding real crashes. Slot resolution is now shared by the fixtures and the
  probe harness, so a probe can never again receive the raw index.
- **ACVP collection crash.** A module-level skip in an eagerly-imported base loader could
  abort collection; ACVP vector availability is now a per-test guard.
- **Module-reported garbage lengths are classified, not thrown.** A module that returns an
  implausible output length now yields a legible finding instead of an uncaught
  `MemoryError` / `OverflowError` / `IndexError` that would mask it.
- Cross-platform tee reader (thread-based, not `select`-on-pipe); negotiated import-rejects
  routed to `not_operational`; several classification and provisioning refinements.

### Internal

- **Subprocess-probe extraction.** ~133 f-string `python -c` child scripts across the
  security / ckr / testcases suites were replaced with real importable `_probes/` modules
  launched via `python -m ... run_probe` (no shell, no source interpolation). This closes PIN
  leak vectors, makes the children testable, and is guarded by AST anti-regression tests. No
  change to what the tests assert.
- **Architecture cleanup.** Single-sourced the report-log JSONL reader, the outcome-key and
  slot-resolution helpers, and the Windows DLL-directory logic; moved the RV-trace
  wire-protocol parser into `core`; removed dead pre-migration code. Behavior-preserving,
  validated by a full multi-provider pool round.

### Requirements

- Python 3.12+
- Linux (primary), macOS and Windows where ctypes works

## [0.1.6] - 2026-06-25

A bug-fix and documentation release - no CLI or API changes.

- **Fix: full runs from an installed package.** The default full run
  (`pkcs11-check test`, `--isolation auto`) could abort at startup with
  `subprocess_per_test file was not expanded to per-test units` when run from a
  pip/uv-installed package that has no pytest config file above it. pytest's
  `rootdir` was being dragged to `/` by the absolute run-manifest path on its
  command line, so collected nodeids came out slash-less and no longer matched
  their files. Per-test isolation units are now pinned to the resolved absolute
  file path, making the expansion robust to pytest's `rootdir`. (Source-checkout
  and CI runs were unaffected, which is why it only surfaced for installed users.)
  Workaround on 0.1.4 / 0.1.5: `--isolation file`.
- **Fix: spurious pytest cache warning.** The same `rootdir = /` condition made
  pytest's cache provider warn `could not create cache path /.pytest_cache:
  Permission denied`. pkcs11-check tracks its own run state, so pytest's cache is
  now disabled (`-p no:cacheprovider`) and the warning is gone.
- **Docs.** New `docs/getting-started-softhsm2.md` - a complete SoftHSM2
  walkthrough (config, token, run, reading reports, troubleshooting) - and a
  README section on saving machine-readable reports
  (`--output json --output-file`).

### Requirements

- Python 3.12+
- Linux (primary), macOS and Windows where ctypes works

## [0.1.5] - 2026-06-25

Key provisioning and hardening conformance. This release adds an opt-in
key-provisioning layer so capability-limited modules can be exercised on
operations they would otherwise skip, and a cross-provider hardening-conformance
suite (G1-G8) that checks input-validation boundaries and policy invariants by
*verifying the effect* rather than trusting a return code. The validation matrix
grows to **30 provider builds**. No breaking CLI or API changes - new flags and
checks are additive and default to the prior behavior (`--key-inject=off`).

- **Opt-in key provisioning.** When a module cannot itself generate a key a test
  needs, the suite can now provision one through an escalating, provider-general
  chain - `create` → `unwrap` → external tool → `skip` - across secret, private,
  public, certificate, and data objects. It is **off by default**
  (`--key-inject=off`, a clean skip); opt in with `--key-inject=unwrap`. The
  unwrap path bootstraps a wrapping key, auto-negotiates the OAEP hash (probes the
  module, prefers SHA-256, falls back to SHA-1), and selects a wrap strategy
  (RSA-AES-KEY-WRAP / RSA-OAEP / AES-KWP) by key size. An optional external-tool
  tier (`--allow-external-provision` / `--external-provision-cmd`) provisions via a
  user-supplied command and find-by-label. A provisioning report (JSONL sidecar
  plus a dedicated per-class `C_CreateObject`-availability conformance test)
  records what was created, unwrapped, or skipped. This lets import-only and
  signing-only modules be checked on operations that previously mass-skipped,
  without inventing capability they do not have.

- **Cross-provider hardening-conformance checks (G1-G8).** A new family (~25
  checks) probes input-validation boundaries and policy invariants that the spec
  requires but providers often leave unguarded: 64→32-bit length-field handling
  (`C_GenerateRandom`, `AES-KEY-WRAP-PAD`, find-count, KDF parameter lengths) via a
  demand-zero output-length oracle, declared-length mismatches on scalar and
  boolean-overlong attributes, nested-template enforcement, public-session private
  object creation, SO empty-PIN fail-open on an unprovisioned token,
  use-after-free when a key is destroyed mid-operation, required parameter sets
  (ML-DSA `CKA_PARAMETER_SET`, EC `CKA_EC_PARAMS`), and `C_SetAttributeValue`
  attribute-weakening. Every check **verifies the effect** (read-back, derive,
  output-equivalence) instead of trusting the return code - which both surfaces
  real silent-truncation findings and prevents false-accusing compliant modules
  (a DH generator of 0 and a spec-legal RSA-512 keygen are confirmed *not*
  findings, not failed).

- **Sound FFI length probing.** The 64→32-bit truncation probes either back the
  full claimed length with a demand-zero `mmap` or use un-honorable magnitudes
  (2^63, behind a honeypot mapping and a 30-second timeout), so a module that
  correctly honors a 64-bit length is never false-accused by harness undefined
  behavior. Silent truncation fails; an honored large length is a recorded note.

- **Finding integrity.** The finding-leak lint now also catches multi-line
  `assert`, tuple-form `except: pass`, and comment-then-pass evasions; raw
  `pytest.xfail()` / `pytest.fail()` stays blocked in product tests in favor of
  at-source classification, so a real break cannot be quietly downgraded.

- **Honest teardown.** `C_Finalize` now runs on normal per-file teardown to
  release module resources, and a hung isolation subprocess is classified as a
  crash finding instead of leaking a `TimeoutExpired`.

- **Dependencies.** The `cryptography` floor is raised to **≥49.0.0** (ML-KEM /
  ML-DSA primitives); all locked dependencies were refreshed.

### Supported modules

SoftHSM2 2.7.0 / main · Kryoptic v1.5.1 / main / FIPS · NSS (Fedora softoken,
slots 0 and 1, PQC tip) / main · OpenCryptoki v3.27.0 / master · wolfPKCS11
v2.0.0-stable / master / wolfTPM-fwTPM backend · corePKCS11 v3.6.4 / main ·
tpm2-pkcs11 1.10.0 · BouncyHSM v2.1.1 · pkcs11-mock v2.0.0 · Craton HSM · Nitrokey
NetHSM · FreeHSM-C · jCardSim (IsoApplet) · CrypTech · google-kmsp11 · Cosmian KMS
· pico-hsm (sc-hsm emulation) · OP-TEE (heavy target)

New since 0.1.4: **wolfPKCS11 on a wolfTPM firmware-TPM backend** and **pico-hsm**
(sc-hsm emulation via vpcd + OpenSC).

### Test Results

Full provider matrix (baseline dated 2026-06-21), one row per distinct build, from
a pooled multi-target sweep (30 targets / 67 sharded items, zero timeouts). The 23 long-standing targets were reconciled per-test-file against the
prior full pool (2026-06-15): no coverage was lost, no crash regressions, and
every good→bad file crossing traces to an intentional post-0.1.4 framework change,
not a provider regression. Failures, errors, crashes, and skips are kept as
provider findings - a crash is a finding, not a hidden result.

| Build | Passed | Failed | Errored | Skipped | Xfailed | Crashed | Total |
|-------|-------:|-------:|--------:|--------:|--------:|--------:|------:|
| SoftHSM2 2.7.0 | 45,034 | 101 | 0 | 60,936 | 6,215 | 3 | 112,289 |
| SoftHSM2 2.7.0 (generated-IV) | 45,039 | 98 | 0 | 60,934 | 6,215 | 3 | 112,289 |
| SoftHSM2 main | 47,276 | 230 | 0 | 59,148 | 5,716 | 3 | 112,373 |
| Kryoptic v1.5.1 | 58,794 | 203 | 0 | 30,520 | 24,595 | 3 | 114,115 |
| Kryoptic main | 58,796 | 202 | 0 | 30,520 | 24,594 | 3 | 114,115 |
| Kryoptic FIPS/PQC | 44,102 | 231 | 0 | 38,462 | 23,706 | 17 | 106,518 |
| NSS (Fedora, slot 1) | 38,188 | 220 | 0 | 71,630 | 2,483 | 9 | 112,530 |
| NSS PQC (slot 1) | 36,730 | 209 | 0 | 73,252 | 2,405 | 9 | 112,605 |
| NSS main (slot 1) | 36,730 | 209 | 0 | 73,252 | 2,405 | 9 | 112,605 |
| NSS (Fedora, slot 0) | 1,565 | 130 | 0 | 908 | 341 | 9 | 2,953 |
| NSS PQC (slot 0) | 1,610 | 130 | 0 | 923 | 358 | 9 | 3,030 |
| NSS main (slot 0) | 1,610 | 130 | 0 | 923 | 358 | 9 | 3,030 |
| OpenCryptoki v3.27.0 | 64,488 | 244 | 0 | 46,544 | 3,021 | 3 | 114,300 |
| OpenCryptoki master | 64,488 | 245 | 0 | 46,544 | 3,020 | 3 | 114,300 |
| wolfPKCS11 v2.0.0-stable | 46,634 | 680 | 0 | 48,023 | 16,314 | 17 | 111,668 |
| wolfPKCS11 master | 48,663 | 494 | 0 | 48,415 | 14,211 | 4 | 111,787 |
| wolfPKCS11 (wolfTPM fwTPM) | 25,820 | 983 | 0 | 63,020 | 20,108 | 6 | 109,937 |
| corePKCS11 v3.6.4 | 9,353 | 441 | 0 | 90,725 | 10,151 | 0 | 110,670 |
| corePKCS11 main | 9,353 | 441 | 0 | 90,725 | 10,151 | 0 | 110,670 |
| tpm2-pkcs11 1.10.0 | 18,145 | 71 | 0 | 67,442 | 25,638 | 2 | 111,298 |
| pkcs11-mock v2.0.0 | 746 | 278 | 0 | 109,603 | 82 | 0 | 110,709 |
| BouncyHSM v2.1.1 | 54,350 | 2,097 | 0 | 42,135 | 16,565 | 8 | 115,155 |
| Craton HSM | 19,945 | 3,213 | 0 | 60,067 | 27,979 | 0 | 111,204 |
| Nitrokey NetHSM | 11,688 | 529 | 16 | 78,946 | 19,895 | 3 | 111,077 |
| FreeHSM-C | 11,940 | 655 | 8 | 96,512 | 2,525 | 6 | 111,646 |
| jCardSim (IsoApplet) | 1,227 | 1,888 | 30 | 103,789 | 4,003 | 0 | 110,937 |
| CrypTech | 10,541 | 250 | 16 | 82,509 | 17,608 | 0 | 110,924 |
| google-kmsp11 | 11,069 | 165 | 0 | 98,774 | 1,019 | 0 | 111,027 |
| Cosmian KMS | 10,473 | 15,136 | 15 | 80,197 | 4,870 | 3 | 110,694 |
| pico-hsm (sc-hsm) | 12,426 | 1,552 | 16 | 58,136 | 1,654 | 11 | 73,795 |

~3.0M test executions across the full 30-build matrix. The large `xfailed` counts
on capability-limited modules (Craton HSM, NetHSM, CrypTech, tpm2, wolfTPM) are the
capability-boundary-honesty model recording advertised-but-not-operational surface
rather than failing it. The large Cosmian KMS failure count is a KMS
key-capability-metadata snapshot still being triaged. Real SIGSEGV crash findings
remain on several tested providers; the Kryoptic
FIPS/PQC "crashes" are debug-build `abort()`s on internal assertions, not release
segfaults.

### Requirements

- Python 3.12+
- Linux (primary), macOS and Windows where ctypes works

## [0.1.4] - 2026-06-17

Broader reach and more honest results. The Python floor drops to **3.12**, the
validation matrix grows to **28 provider builds** (adding software, HSM, and KMS
targets), and a capability-boundary-honesty model makes results across limited and
signing-only modules truthful instead of noisy. No breaking CLI or API changes
(new flags/commands are additive; the default `pkcs11-check test` still runs the
full suite).

- **Runs on Python 3.12.** The minimum supported Python drops from 3.13 to
  **3.12** (`requires-python = ">=3.12"`; ruff/mypy targets and trove classifiers
  updated). This widens the set of distributions and CI images the tool installs
  on out of the box; no 3.13-only language features are used.
- **Capability-boundary honesty.** A module is no longer failed for *not* doing
  something it never advertised. The suite probes real capability - verify
  operability, certificate/object storage (`CKF_VERIFY`, cert-storage probe),
  per-operation mechanism gating - and routes an advertised-but-not-operational
  surface to a recorded `xfail`/`skip` with an explicit reason instead of a false
  `fail`. A local cross-verify oracle lets sign-only modules be checked even when
  the module cannot verify its own signatures. Capability-based gating replaces
  version-number skipping, so a mechanism that *is* supported is no longer
  silently skipped on a version heuristic.
- **Parameter fidelity.** New probes recover the *actual* parameter a module used
  (RSA-PSS salt length / MGF, OAEP hash / MGF / label, GCM tag length) and report
  it, catching silent parameter substitution that a plain pass/fail check misses.
- **Much broader coverage.** Hundreds of new vectors and negative cases: legacy
  block ciphers (RC2/RC4/RC5, IDEA, CAST, Blowfish, Twofish, CDMF, Skipjack,
  GOST 28147, Salsa20), protocol KDFs (TLS 1.0/1.2, SSL3, WTLS, IKE/IKEv2,
  SP800-108, X9.42 DH, X3DH, X2Ratchet, CT-KIP), BLAKE2b, KMAC, SHAKE XOF,
  MAC-general and CBC-PAD vectors, ML-DSA/ML-KEM parameter and semantic hardening,
  and registry-driven negatives (malformed/missing parameters, wrong-key,
  permission). At-source verdict emission (a reason × kind taxonomy) now records
  *why* each outcome was reached and is enforced over raw `pytest.xfail/fail`.
- **More targets checked.** The validation matrix grew to 28 provider builds,
  adding software, HSM, and KMS modules - Craton HSM, Nitrokey NetHSM, FreeHSM-C,
  jCardSim (IsoApplet smartcard sim), CrypTech, google-kmsp11, and Cosmian KMS -
  alongside wolfPKCS11 and corePKCS11 (added since 0.1.3) and pooled OP-TEE
  heavy-target support. Existing pins were refreshed (Kryoptic v1.5.1,
  BouncyHSM v2.1.1).
- **Faster, leaner pooled runs.** Report postprocessing now streams the
  per-unit / retry / resume / final report logs instead of buffering them, the
  pooled runner's concurrency and hot-file sharding were tuned, shared-session
  health checks were reduced for vector files, and vector JSON is loaded through a
  cache.
- **Finding integrity.** Several finding-hiding tests (self-contradiction classes
  that had been softened to `xfail`/note) were corrected to surface as `fail`, and
  raw `pytest.xfail()` / `pytest.fail()` in product tests is now blocked in favor
  of at-source classification, so a real break cannot be quietly downgraded.

### Supported modules

SoftHSM2 2.7.0 / main · Kryoptic v1.5.1 / main / FIPS · NSS (Fedora softoken,
slots 0 and 1) / main · OpenCryptoki v3.27.0 / master · wolfPKCS11 v2.0.0-stable /
master · corePKCS11 v3.6.4 · tpm2-pkcs11 1.10.0 · BouncyHSM v2.1.1 ·
pkcs11-mock v2.0.0 · Craton HSM · Nitrokey NetHSM · FreeHSM-C · jCardSim
(IsoApplet) · CrypTech · google-kmsp11 · Cosmian KMS · OP-TEE (heavy target)

### Test Results

Latest full provider matrix (baseline dated 2026-06-17), one row per distinct
build, from the pooled multi-target runner. The run was reconciled
test-id-by-test-id against the prior baseline: no findings disappeared and no test
stopped running. Failures, crashes, and skips are kept as provider findings - a
crash is a finding, not a hidden result.

| Build | Passed | Failed | Skipped | Xfailed | Crashed | Total |
|-------|-------:|-------:|--------:|--------:|--------:|------:|
| SoftHSM2 2.7.0 | 44,972 | 69 | 60,858 | 6,197 | 0 | 112,096 |
| SoftHSM2 main | 47,212 | 199 | 59,071 | 5,698 | 0 | 112,180 |
| Kryoptic v1.5.1 | 58,700 | 160 | 30,483 | 24,579 | 0 | 113,922 |
| Kryoptic main | 58,700 | 160 | 30,483 | 24,579 | 0 | 113,922 |
| Kryoptic FIPS/PQC | 44,006 | 189 | 38,425 | 23,691 | 14 | 106,325 |
| NSS (Fedora, slot 1) | 38,400 | 142 | 71,588 | 2,196 | 9 | 112,335 |
| NSS (Fedora, slot 0) | 1,545 | 79 | 878 | 316 | 9 | 2,827 |
| NSS main (slot 1) | 36,944 | 130 | 73,209 | 2,118 | 9 | 112,410 |
| OpenCryptoki v3.27.0 | 64,574 | 216 | 46,467 | 2,860 | 0 | 114,117 |
| wolfPKCS11 v2.0.0-stable | 46,645 | 609 | 47,958 | 16,241 | 18 | 111,471 |
| wolfPKCS11 master | 48,772 | 434 | 48,351 | 14,031 | 4 | 111,592 |
| corePKCS11 v3.6.4 | 9,500 | 643 | 90,573 | 9,759 | 0 | 110,475 |
| tpm2-pkcs11 1.10.0 | 18,145 | 47 | 67,342 | 25,569 | 0 | 111,103 |
| BouncyHSM v2.1.1 | 54,348 | 2,043 | 42,065 | 16,511 | 5 | 114,972 |
| pkcs11-mock v2.0.0 | 758 | 267 | 109,408 | 81 | 0 | 110,514 |
| Craton HSM | 20,230 | 3,174 | 59,951 | 27,654 | 0 | 111,009 |
| Nitrokey NetHSM | 11,668 | 514 | 78,808 | 19,872 | 0 | 110,883 |
| FreeHSM-C | 11,916 | 617 | 96,439 | 2,466 | 5 | 111,451 |
| jCardSim (IsoApplet) | 1,212 | 1,865 | 103,636 | 3,999 | 0 | 110,742 |
| CrypTech | 10,516 | 253 | 82,357 | 17,587 | 0 | 110,729 |
| google-kmsp11 | 11,066 | 173 | 98,641 | 952 | 0 | 110,832 |
| Cosmian KMS 5.23.0 | 10,465 | 15,142 | 80,035 | 4,844 | 0 | 110,501 |

~2.8M total test executions across the full 28-target matrix (including the
`*-main` / `*-master` / FIPS / slot variants not all shown above). The large
`xfailed` counts on capability-limited modules (Craton HSM, NetHSM, CrypTech,
tpm2) are the capability-boundary-honesty model recording advertised-but-not-
operational surface rather than failing it; Cosmian KMS is a first-sweep snapshot
whose failures are largely key-capability metadata gaps still to be triaged. Real
SIGSEGV crash findings remain on several tested providers; the 14
Kryoptic FIPS/PQC "crashes" are debug-build `abort()`s on internal assertions, not
release segfaults.

### Requirements

- Python 3.12+
- Linux (primary), macOS and Windows where ctypes works

## [0.1.3] - 2026-06-04

Faster, more diagnosable, and a documented contract for tools building on it.
No breaking CLI or API changes (new commands/flags are additive; the default
`pkcs11-check test` still runs the full suite).

- **Faster.** Postprocessing of the per-run report no longer loads the whole
  ~200 MB log into memory (peak ~1.4 GB → ~380 MB), which lets the pooled runner
  pack more containers per host; isolated subprocesses skip unused pytest
  plugins; parsed test vectors and collection metadata are cached; the pooled
  shard balancer isolates the recurring long-pole files; the NSS slot-0 passes
  run only the digest/cipher/KDF files unique to slot 0 instead of the whole
  suite (coverage-neutral); and BouncyHSM starts on a readiness poll instead of
  a fixed sleep.
- **`pkcs11-check doctor`.** A new command that diagnoses the common setup
  problems - wrong slot index (vs the provider's slot ID), wrong/locked PIN,
  uninitialized or unrecognized token, an unloadable library, a crashing module,
  and missing vector data - and prints the exact next step for each.
- **Faster *opt-in* runs.** `--skip-slow` / `--only-slow` select a fast profile
  that omits a small set of individually long-running cases (large-RSA, DSA/DH
  parameter generation, AES multi-block, leak/fuzz loops); the full run is
  unchanged by default.
- **More correct.** tpm2's `C_GenerateKey` returning `CKR_FUNCTION_NOT_SUPPORTED`
  (no symmetric keygen surface) now classifies as `xfail`, not a hard fail;
  session-capacity (`CKR_SESSION_COUNT`) handling and subprocess cleanup were
  standardized so one provider hiccup no longer cascades.
- **For tool builders.** `docs/integration-contract.md` documents the stable
  surface to depend on (exit codes, the results/coverage/quality JSON schemas,
  the shard split→merge round-trip, the reusable raw binding / pytest plugin).
  `test --help` is grouped into Common / Isolation / CK_RV-tracing / Advanced
  panels, and the README has a "first run in 60 seconds" quickstart.

### Supported modules

SoftHSM2 2.7.0 / main · Kryoptic v1.5.0 / main / FIPS · NSS (Fedora softoken,
slots 0 and 1) / main · OpenCryptoki v3.27.0 / master · tpm2-pkcs11 1.10.0 ·
BouncyHSM v2.1.0 · pkcs11-mock v2.0.0

### Test Results

Latest full provider matrix (baseline dated 2026-06-04), one row per distinct
build. Validated by **two independent full
sweeps** that agree; failures held or decreased on every provider vs the v0.1.2
baseline (PC-6 keygen reclassification + gap-triage), crashes stable.

| Build | Passed | Failed | Skipped | Xfailed | Crashed | Total |
|-------|-------:|-------:|--------:|--------:|--------:|------:|
| SoftHSM2 2.7.0 | 42,050 | 136 | 31,753 | 5,025 | 0 | 78,964 |
| SoftHSM2 main | 42,992 | 135 | 31,506 | 5,110 | 0 | 79,743 |
| Kryoptic v1.5.0 | 48,192 | 171 | 44,687 | 12,419 | 0 | 105,469 |
| Kryoptic main | 48,207 | 162 | 44,686 | 12,414 | 0 | 105,469 |
| Kryoptic FIPS/PQC | 34,524 | 128 | 44,489 | 10,235 | 12 | 89,388 |
| NSS (Fedora, slot 1) | 35,739 | 168 | 53,117 | 815 | 3 | 89,842 |
| NSS (Fedora, slot 0) | 1,425 | 29 | 671 | 173 | 3 | 2,301 |
| NSS main (slot 1) | 34,870 | 145 | 53,396 | 734 | 4 | 89,149 |
| OpenCryptoki v3.27.0 | 59,732 | 357 | 32,877 | 1,256 | 0 | 94,222 |
| OpenCryptoki master | 59,732 | 357 | 32,877 | 1,256 | 0 | 94,222 |
| tpm2-pkcs11 1.10.0 | 6,596 | 182 | 67,058 | 4,375 | 0 | 78,211 |
| BouncyHSM v2.1.0 | 52,626 | 8,143 | 36,204 | 8,006 | 3 | 104,982 |
| pkcs11-mock v2.0.0 | 230 | 104 | 29,135 | 58 | 0 | 29,527 |

~1.04M total test executions across these 13 builds (~1.21M across the full
17-target matrix, including variants). The **NSS slot-0 row drops to ~2.3k**:
the `*-slot0` passes are now scoped to the slot-0-unique digest/cipher/KDF files
instead of re-running the whole slot-1 suite (coverage-neutral). Real SIGSEGV
crash findings remain on several tested providers (3-4 including a
`C_FindObjectsInit(ULONG_MAX)` overflow); the 12 Kryoptic FIPS/PQC "crashes" are
debug-build `abort()`s on internal assertions, not release segfaults.

## [0.1.2] - 2026-05-31

Maintenance release. The headline is **much faster test runs** and **refreshed
provider results**, plus a handful of reliability improvements and minor fixes.
No breaking CLI or API changes.

- **Faster runs.** Tests that just verify vectors now log in once per file
  instead of once per test, so providers with slow logins speed up dramatically
  - the ECDSA Wycheproof file went from ~42 min to under a minute on OpenCryptoki
  and from ~56 min to ~2 min on BouncyHSM. SoftHSM2, NSS, and Kryoptic (fast
  logins) are unchanged.
- **Steadier under stress.** The harness now recovers from provider/proxy
  restarts and from providers that leave an operation dangling, so one hiccup
  no longer cascades over the rest of a run. A new opt-in call trace + crash
  journal make it easier to pin down the exact call behind a crash.
- **Minor fixes.** Test-result classification cleanups, security-probe hygiene
  (PINs are never written into subprocess scripts), and CI tweaks.

### Supported modules

SoftHSM2 2.7.0 / main · Kryoptic v1.5.0 / main / FIPS · NSS (Fedora softoken,
slots 0 and 1) / main · OpenCryptoki v3.27.0 / master · tpm2-pkcs11 1.10.0 ·
BouncyHSM v2.1.0 · pkcs11-mock v2.0.0

### Test Results

Latest full provider matrix (`artifacts/20260530_3/`, 2026-05-30/31), one row per
distinct build. Failures, crashes, and skips are kept as provider findings - a
crash is a finding, not a hidden result.

| Build | Passed | Failed | Skipped | Xfailed | Crashed | Total |
|-------|-------:|-------:|--------:|--------:|--------:|------:|
| SoftHSM2 2.7.0 | 42,051 | 135 | 31,753 | 5,025 | 0 | 78,964 |
| SoftHSM2 main | 42,994 | 136 | 31,504 | 5,110 | 0 | 79,744 |
| Kryoptic v1.5.0 | 48,195 | 172 | 44,685 | 12,418 | 0 | 105,470 |
| Kryoptic main | 48,209 | 164 | 44,684 | 12,413 | 0 | 105,470 |
| Kryoptic FIPS/PQC | 34,526 | 130 | 44,487 | 10,234 | 12 | 89,389 |
| NSS (Fedora, slot 1) | 35,741 | 183 | 53,115 | 801 | 3 | 89,843 |
| NSS (Fedora, slot 0) | 36,315 | 197 | 52,990 | 822 | 3 | 90,327 |
| NSS main (slot 1) | 34,870 | 164 | 53,394 | 718 | 4 | 89,150 |
| OpenCryptoki v3.27.0 | 59,735 | 357 | 32,875 | 1,256 | 0 | 94,223 |
| OpenCryptoki master | 59,735 | 357 | 32,875 | 1,256 | 0 | 94,223 |
| tpm2-pkcs11 1.10.0 | 6,597 | 188 | 67,056 | 4,371 | 0 | 78,212 |
| BouncyHSM v2.1.0 | 52,628 | 8,144 | 36,202 | 8,006 | 3 | 104,983 |
| pkcs11-mock v2.0.0 | 230 | 117 | 29,123 | 58 | 0 | 29,528 |

~1.13M total test executions across the 13 builds. Real SIGSEGV crash findings
remain on several tested providers. The 12 "crashes" on the Kryoptic FIPS/PQC
row are **not** release crashes: that build is compiled in debug mode, so its
internal debug assertions `abort()` the process on a check failure rather than
returning an error - they are debug-assertion aborts, not segfaults in a release
build.

## [0.1.1] - 2026-05-27

Maintenance and coverage release on top of 0.1.0. Focuses on a consistent
test-outcome classification model, broader cryptographic test vectors, and
raw-binding cleanups. No CLI or public API changes.

### Changed

- **Test-outcome classification** - applied a consistent model across the suite
  that separates provider deviations (`xfail`) from genuine failures (`fail`):
  crypto breaks, self-contradictions, and crashes. Setup and runtime rejects are
  classified against specific CKR codes instead of broad catches.
- **Provider-neutral findings** - failure and skip messages no longer hard-code
  provider names; capability probes drive xfail/skip decisions.
- **Raw binding** - refactored `pkcs11_check.raw` helpers and deduplicated test
  error-set definitions and byte-copy paths.

### Added

- Expanded Wycheproof, ACVP, and negative-vector coverage with structured CKR
  matching and tightened acceptance boundaries.
- SoftHSM2 EdDSA EC-point encoding investigation notes and reproduction files
  under `docs/`.

### Fixed

- Corrected Wycheproof signature and point adaptation: DSA DER signatures, ECDH
  SPKI point extraction, P-521 SHAKE256 digest length, and RSA integer imports.

## [0.1.0] - 2026-05-04

First public release.

This release packages the internal beta work into a public CLI-first PKCS#11 test
suite. It includes the command line app, pytest plugin, pure-ctypes raw binding,
provider isolation, security regression coverage, Docker/local provider tooling,
and release-readiness hardening needed for use across multiple projects.

### Features

- **PKCS#11 interface negotiation** - automatic v2.40/v3.0/v3.1/v3.2 detection
  with `--interface` forcing.
- **Crash survival** - per-file subprocess isolation keeps the runner alive when
  loaded modules segfault or abort.
- **Pure ctypes binding** (`pkcs11_check.raw`) - v2.40, v3.0 message-based, and
  v3.2 KEM surfaces without C compilation.
- **Large product test suite** - mechanism, compliance, security, CVE, Wycheproof,
  ACVP, CCTV, X.509, and PQC coverage.
- **pytest plugin** - run project-specific tests with `pytest --p11-module=...`.
- **CLI** - `pkcs11-check test`, `info`, `state`, `compliance-report`,
  `fetch-data`, and related helper commands.
- **Provider tooling** - local and Docker flows for SoftHSM2, Kryoptic, NSS,
  OpenCryptoki, TPM2, BouncyHSM, pkcs11-mock, and related targets.

### Security and Compliance Coverage

- Added regression coverage for known PKCS#11 vulnerability classes, including
  Tookan-style attribute escalation, sensitive/extractable downgrade checks,
  Bleichenbacher/Manger RSA oracle families, CBC padding-oracle patterns, KWP
  error-path behavior, arithmetic/boundary validation, and API state misuse.
- Added hard-fail gates for access-control and attribute-enforcement issues such
  as `CKA_TRUSTED`, `CKA_COPYABLE`, `CKA_DESTROYABLE`,
  `CKA_WRAP_WITH_TRUSTED`, and non-extractable key handling.
- Added authenticated wrap, ECDH AES key wrap, v3.0 message API, multipart state,
  and cross-process isolation checks.
- Added module quirk registry support so provider-specific behavior is explicit,
  documented, and does not silently hide real failures.
- Expanded CVE / known-issue regression coverage with findings and
  coverage notes discovered during internal provider validation.

### Release Hardening

- Hardened `fetch-data` by requiring HTTPS downloads and rejecting unsafe archive
  members that could escape the extraction directory.
- Removed shell invocation from OpenSSL interop tests.
- Replaced silent broad `except Exception: pass` patterns with specific handling
  or direct failure paths.
- Annotated intentional legacy PKCS#11 crypto references, including SHA-1 and
  AES-ECB compatibility checks, so scanner output separates deliberate mechanism
  coverage from unsafe application crypto.
- Added release hygiene tests for broad exception swallowing, `shell=True`,
  non-security SHA-1 context, legacy crypto annotations, public-doc path leaks,
  and packaging hygiene.
- Verified the package with linting, formatting, strict mypy, meta-tests,
  product-test collection, SoftHSM2 smoke, dependency audit, Bandit medium/high
  scan, credential-focused secret scan, wheel/sdist build, artifact scrub, and
  isolated wheel install smoke.

### Supported modules

- SoftHSM2 2.7.0
- Kryoptic 1.5.0+PQC (v3.2)
- NSS 3.120.1 / 3.121.0 PQC
- OpenCryptoki 3.26
- tpm2-pkcs11 1.9.0
- BouncyHSM 2.0.1
- pkcs11-mock 2.0.0

### Test Results (2026-04-09)

Internal baseline results before the public release candidate. These numbers are
kept as release evidence from the deliberate provider validation run and should
only be refreshed after another full provider validation pass.

Tested 6 modules, ~510K total test executions across 237 test files:

| Module | Passed | Failed | Skipped | Xfailed | Total |
|--------|-------:|-------:|--------:|--------:|------:|
| OpenCryptoki (master) | 75,265 | 2,405 | 8,512 | 54 | 86,242 |
| BouncyHSM (v2.0.1) | 66,307 | 22,282 | 8,694 | 59 | 97,345 |
| Kryoptic (main) | 65,674 | 2,831 | 32,218 | 68 | 100,791 |
| SoftHSM2 (main) | 60,820 | 2,697 | 16,943 | 41 | 80,501 |
| NSS (main) | 46,185 | 2,018 | 34,454 | 105 | 82,763 |
| tpm2-pkcs11 (1.9.1) | 8,202 | 5,028 | 47,977 | 2 | 62,242 |

Findings are classified under a hardware-token threat model and are not CVE-grade
vulnerability claims against upstream projects. The two CRITICAL rows are
upstream-known properties of NSS softokn (software-only token) rather than
defects; HIGH-severity issues span 4 modules; real SIGSEGV crashes across all
tested modules. See the v0.1.0 release notes for the severity-model note and full
breakdown.

### Requirements

- Python 3.13+
- Linux (primary), macOS and Windows where ctypes works
