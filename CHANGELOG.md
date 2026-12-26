# Changelog

## [0.4.1] - 2026-12-26

Not published on PyPI; it is part of the upgrade to the next published version.

### Behaviour changes

- `compare-results` exits 2 without a verdict for a `contract_version` that it
  does not know, also with `--no-fail` (#499).
- `list-tests --include-disabled` refuses invalid settings with exit code 2, as
  `list-tests` and `test` do (#491).
- `merge-shards`, `differential` and `pkcs11-check-report` exit 2 for a
  `contract_version` that they do not know. An empty or `null` value is unknown too;
  before, `merge-shards` took it for an old file (#499).
- The same three commands refuse `results.json` (and the report also `quality.json`) of
  another run than the report log, with exit code 2. If a file does not name its run,
  they say so: `NOT PROVEN` in the report, `run_pairs_unproven` in merged files (#483).
- A resumed run names the version of pkcs11-check that ran its tests, not the one that
  wrote the report. With several versions, or an unknown one, `provenance.framework` has
  `used_versions` and no `version`, `differential` refuses the results, and the Markdown
  report says `mixed` or `not recorded` (#500).
- A standard mechanism alias (`CKM_EC_KEY_PAIR_GEN` and 15 others) can no longer
  be registered as a vendor name. It resolves to its standard ID in the catalog
  and in packing (#486).
- `--destructive` now changes the user PIN in three tests and sends up to 68
  wrong user PINs (67 before).

### Added

- `compare-results --require-complete` for CI also asks whether every test of the baseline
  still has a result. An incomplete run, a missing file or test, a baseline without tests,
  tests without known names, or a `report.jsonl` of another run end with exit code 4, and
  so does a comparison with files of 0.4.0 and earlier, which have no run ID. The text and
  the JSON (`evidence`) give each reason. A regression keeps exit code 1 (#468).
- `results.json`, `quality.json` and the `ProvenanceReport` record name their runs in
  `run_ids` (#483).
- `pkcs11-check-report checks` shows when the planned inputs of a test have results only
  over several attempts, and, with `--before`, when one attempt did all of it earlier and
  now none does. `--json` lists every attempt with its checks (#475).
- `--marker fips` selects the seven checks of validation objects and session validation
  flags; before, it selected nothing. `--marker fips186_4_legacy` selects the ACVP RSA
  vectors made for FIPS 186-2 and 186-4. A marker selects tests and says nothing about an
  approval. `--match` does not see these two markers (#496).
- Every call is checked for four more faults of the module: it writes beside a buffer (beside
  its data on Linux only), it reads beside its data (Linux only), it reports output that it
  did not write, or it uses the data of a call after that call has returned (Linux only).
  Data that only goes to the module must be the same after the call, except where the
  standard lets a module change it. The test that made the call fails. Before, such a module
  passed, or a later test crashed, so a module can have new failures without a change of its
  own (#408).
  - A call with an unusual shape, for example with data and output in the same memory, goes
    to the module as the test made it and is not checked.
  - `watch_memory = false` (`P11TEST_WATCH_MEMORY`) turns these checks off, except for writes
    beside an output and changed data.
  - Most calls take 10 to 50 microseconds longer, a template or a message up to 100.
- `pkcs11-check-report checks` reads the call counters of each attempt. It names passed tests
  that claim a successful operation although no call that could give the result succeeded,
  refused destroys, functions that were pending, and refused destroys before a
  `CKR_DEVICE_MEMORY` in the same process. `--json` has it in `counters`. The exit code does
  not change (#474).
- `quality.json` has `claim_results` and names such tests in a warning. Without counters, or if
  the only success can also be a question for the length of the output, the answer is
  "unknown" and there is no warning (#474).
- The call trace has the output length for every function that returns one, including the
  update, dual-function, recovery, message-signing and encapsulation calls (#497).
- Asynchronous sessions: two that work at the same time must each get the result of their
  own data, and a cancel in one must not end the work of the other. After `C_SessionCancel`
  returned `CKR_OK` for a pending operation, no result may come any more, also not after
  `C_AsyncGetID`. A right result that comes at once is an expected failure, because the
  work may have ended before the cancel (#465, #466).
- A module that advertises the Public Certificates Token profile is checked for what the
  profile promises before the login, in a process of its own (first part of #492). A
  module that advertises a profile of the standard is asked for the attributes that the
  Baseline Provider profile lists, with a result for each (first part of #493).
- A compatibility note if the token iterator of p11-kit would not get to the selected
  token, with the call at which it stops (#502).
- `report.jsonl` has the optional property `pkcs11_cleanup` for a test whose clean-up the
  module refused. `quality.json` lists these refusals in `refused_cleanups`, with a warning
  if the module had no reason for it, and the last lines of `test` give their number. No
  verdict changes (#473).
- One object of each origin (created, generated, generated as a pair, derived, unwrapped,
  copied) is asked for `CKA_DESTROYABLE` and destroyed. Before, only a generated AES key
  was tested.
- New tests with several processes: an object that one process destroyed,
  relabelled or made stays so when another process writes, and running processes
  see it. A destroyed key that still works in a running process is a failure.
  With `--destructive`, the same is checked for the user PIN.
- `info` lists each interface with a number and its flags ("unknown" if not
  confirmed). It also shows the requested interface and the function that returned
  the table in use (first part of #478).
- Output buffers: a small result into a buffer of 64 MiB (digest, signature,
  encryption, attribute), and guard bytes behind attribute buffers for keys as well
  (#419).
- `C_GetInterface` and `C_GetInterfaceList` with unusual requests (#412).
- Handles in a mechanism parameter that do not count (HKDF, IKE, SSL, TLS, WTLS) get a
  number that is no object. The result has to stay the same, and a refused SSL, TLS or
  WTLS key derivation must leave no key behind (#406).
- A saved digest state with one changed byte is restored, and the process has to survive
  it. Notes name the positions that a slow module left untried and addresses in a saved
  state (#417).
- Templates inside attributes are read back step by step, also with too little room, and
  for `CKA_ENCAPSULATE_TEMPLATE` and `CKA_DECAPSULATE_TEMPLATE` too. `CKR_OK` for an array
  that is too short is a failure (#418).
- Notes for return codes that the standard keeps for other functions (for example
  `CKR_CANT_LOCK` from `C_Sign`), for a module with an interface older than 3.1 that names
  more than the exact length with `CKR_BUFFER_TOO_SMALL`, and for a decryption that is
  refused for a wrong tag but leaves the plaintext in the buffer of the caller.

### Changed verdicts

- These are failures now: the handle of a destroyed object that still answers with
  an empty label; a live object that loses its label; a module that opens the whole
  RSA PKCS#1 v1.5 ciphertext although only half of it was given; a library that
  hangs while it loads in a further process (was "too slow").
- Also failures now:
  - a key that works with a mechanism outside its own `CKA_ALLOWED_MECHANISMS`;
  - a right result from a destroyed key;
  - a key exchange, unwrap or derivation that fails after the same request, with the same
    template, worked before;
  - an AES key of 0 or 13 bytes that the module makes and uses;
  - an attribute with two different values in two reads in a row (only values that are
    read twice anyway are compared);
  - `CKR_OK` for a NULL output pointer in `C_GetInfo`, `C_GetSlotList`, `C_OpenSession`
    and `C_GenerateRandom` (was a note);
  - a forbidden change, copy or creation that is refused with a code that does not fit, but
    has an effect all the same, in more tests: protected attributes, trusted keys and
    certificates, objects made or destroyed in a read-only session, private objects made in
    a public session, keys against `CKA_UNWRAP_TEMPLATE` or `CKA_DERIVE_TEMPLATE`, copies of
    destroyed objects. The same if nobody can tell. After a right code only four tests look;
  - a reported output length above the size of the buffer, in every test that reads an
    output. Before, multipart encryption and many single tests cut the output to the buffer
    and then said "wrong bytes" or nothing (#477);
  - an object that cannot be destroyed although its `CKA_DESTROYABLE` reads true (a module
    without `C_DestroyObject` gets an expected failure);
  - `CKR_SIGNATURE_INVALID` for the right HMAC when the key is destroyed during `C_Verify`.
- Expected failures now (they were failures): a bad or forbidden request that is refused
  with `CKR_GENERAL_ERROR` or another code that does not fit, in every order of the tests,
  if the test showed that nothing happened; and `CKR_OK` for a protected value without a
  value. A forbidden request that was done all the same stays a failure, and so do device
  errors and a general error for a valid request.
- `TestFIPSMode::test_token_flags_readable` fails when the module returns `CKR_OK` without
  writing the token flags. It says now that it is a smoke test (#496).
- `C_AsyncGetID` that returns `CKR_FUNCTION_NOT_SUPPORTED` is a skip with that reason, not
  an expected failure.
- A login to the second token that is refused once and works when it is repeated at
  once no longer skips the rest of the two-token tests. The refusal is on record.
- The HOTP tests also work with a token that does not let the caller set the counter
  attributes, and the test of a short RSA signature with a token that makes only
  larger keys.
- A module that shows labels with blanks behind them, or not at all, no longer gets "it could
  not be checked" after a forbidden copy, change or deletion that it refused with a code that
  does not fit and did not do. The same goes for a module that stores the blanks.
- A forbidden deletion or change that really happened is a failure too if the old handle still
  shows the old label: a search that found the object before does not find it any more.
- A forbidden copy or new object is found also if the module does not show its label.
- The test that every object can be destroyed also tries other curves and RSA for the key
  pair, and an AES key where the token has no data objects. A note names the other object.
- A handle number that does not count in a mechanism parameter (HKDF, IKE) and is refused is
  an expected failure again, not "accepted the same request before". A request is now told
  apart by the numbers in its parameter at the time of the call. A module error
  (`CKR_DEVICE_ERROR`, `CKR_GENERAL_ERROR`, `CKR_FUNCTION_FAILED`) is a failure there, now
  also for the output handle fields.
- `test_xts_identical_keys` imports the key as `CKK_AES_XTS`, not `CKK_AES`. A refusal passes,
  but `CKR_DEVICE_ERROR` and `CKR_GENERAL_ERROR` are failures if a key with two different
  halves works. An accepted key passes with a note if the ciphertext is right, because
  PKCS#11 has no rule about the halves (before: a failure). A wrong ciphertext is a failure.
  Modules that take only keys of 64 bytes are tested with those.
- Tests that encrypt or decrypt with `CKM_RSA_PKCS` or `CKM_RSA_PKCS_OAEP`, or sign with a
  `CKA_ALWAYS_AUTHENTICATE` key, skip and name the missing flag if the token refuses that use
  and its flags do not offer it (before: an expected failure or a failure). The call is always
  made: what a module does without the flag is judged as before. The decryption tests with a
  `CKA_ALWAYS_AUTHENTICATE` key no longer need `CKM_SHA256_RSA_PKCS`.
- A device error while a test prepares a genuine value is on record.
- A CKA_VALIDATION_FLAG that the module reported but did not write no longer explains
  a bit of the session validation flags. The result says when the mapping is
  incomplete (#495).

### Changed

- `list-tests` warns on stderr when the selection is empty. The exit code stays 0 (#496).
- `compare-results` does not take the names of passed tests from a `report.jsonl` of
  another run than `results.json`; only the numbers are compared then, and the output says
  so (#468).
- `merge-shards` names the versions of shards that do not merge, and what to do with a
  shard that was resumed with another version (#500).

### Fixed

- The tests with two tokens never destroy an object by an old handle without reading
  its label.
- Half-made objects that killed workers leave on the token are reported.
- `info` no longer drops both entries and exits 3 when a module returns its
  interface list in another order on the second read (#488).
- `info` and the token label filter keep leading blanks and other whitespace of
  token labels, manufacturer, model and interface names. Only the blank padding at
  the end of a field is removed (#489).
- `state` takes its totals, status counts and unit list from one checkpoint, and
  shows units without verified completion outside the status table (first part of
  #501).
- `merge-shards` no longer loses a contradiction between shards when a report log was
  written again with other JSON spacing (#472).
- `merge-shards`, `evidence-export`, the artifact audit and `pkcs11-check-report` no longer
  overwrite an input or another output, also not through a link, a second name of the
  file, or two provider names that give the same file name. They exit 2 and write nothing.
- `pkcs11-check-report checks --before` no longer takes a length check as a replacement for
  a check that two outputs are equal.
- `state` no longer changes any file of a saved run, and a resumed shard refuses a results
  file in its attempt folder that the run did not write.
- A new run no longer warns about plain files that are only named like its counters folder.
- The tests of `CKM_DH_PKCS_PARAMETER_GEN` have a time limit of their own. The search for a
  safe prime takes a random time, and a run could end with a timeout of a correct module.
- A test with a time limit of its own gets that time in every isolation mode, also when it
  runs again alone after a crash. Before, `--isolation test` ended it 60 seconds after
  `--timeout`. Its time is not taken from the other tests of its file.
- Findings about the memory of a call are no longer lost in tests with several processes.
- A probe or another process that a test started is ended after any error. Before, a test
  could wait for it without a limit.
- The note about asynchronous sessions names the functions that were pending and those that
  answered at once. A pending `C_DigestInit` alone no longer looks like an asynchronous
  digest (#467).
- A clean-up makes no call for a key that was never made (handle 0).
- The pytest plugin no longer overrides `mech_*` fixtures or parametrizations of
  other projects, also in their own `testcases/` folders (#498).
- A `--p11-vendor-mechanism` registration ends with its pytest run (#487).
- `CK_LONG` and `CK_PARAM_TYPE` are declared in `raw.types_std`. The parity check
  that should have caught this compared empty sets (#485).
- Digest known-answer inputs whose name looks like a generated suffix are counted
  separately (#494).
- RSA tests about the padding use random or changed numbers below the modulus. A number
  above it has tests of its own (#409).
- The time limit of a test also ends a call that keeps the interpreter lock of Python for
  ever. The report and the log name that test.
- A refused `test --shard-plan` no longer leaves a `.lock` file for the refused
  `--output-file`. The corrected command was refused too, with "foreign entries".

### Internal

- The project's own CI runs in about half the time.

## [0.4.0] - 2026-12-26

Provider Behavior Profile release. It adds a way to measure selected
behavior of a module, several ways to split a run, and many new and
stricter checks. Results, exit codes and settings differ from 0.3.5: read the
next three sections before you upgrade. Versions 0.3.6 to 0.4.0 were not published on PyPI,
so their entries are part of the upgrade to the next published version.

### Behaviour changes

Settings and the start of a run:

- All settings are checked once, before the module is loaded. An impossible
  value, an unknown key or a broken `pkcs11_check.toml` is one line and exit
  code 2, also in `list-tests` and `plan-shards`. A setup that ran with a wrong
  value now stops.
- `P11TEST_ISOLATION`, `P11TEST_RESUME`, `P11TEST_STOP_ON_FAILURE`,
  `P11TEST_STATE_FILE`, `P11TEST_POLICY_FILE` and
  `P11TEST_MAX_CRASHES_PER_FILE`, and their keys in the file, now work. Before,
  nothing read them: check your environment.
- An unknown `P11TEST_` variable gets a warning, also in `list-tests` and
  `plan-shards`.
- `test` and `list-tests` find a test file by its short name, for example
  `test_slot.py`, and by a node-id copied from a report.
- `--output` takes only `rich`, `json` and `junit`. Before, a misspelt value ran
  everything, wrote no report and could exit 0. `--output-file` without `json`
  or `junit` is refused for the same reason, and so is a folder as report file.
- `--recover-cmd` with `--recover-mode off` is refused.
  With key injection, `--wrap-key-source configured` needs a label or a handle.
- The user PIN (option, variable or file) is tried once before the run. A
  wrong, locked, expired or never set PIN, or a token that is not initialized,
  ends the run with exit code 2.
- With `--destructive`, the SO PIN is tried once too, if you give one and a
  selected file uses it. A wrong or locked SO PIN then ends the run with exit
  code 2, not with skipped tests. Without `--destructive`, three tests still
  send it in a state in which the token must refuse the login.
- With `--destructive`, the tests of `C_InitPIN` and `C_InitToken` with a NULL
  argument use your SO PIN. A module that accepts the NULL label erases the
  token: use a disposable one.
- With `--destructive`, the two tests that change the user PIN use one of the
  same length and kind, set yours back and check it. If the token does not take
  it back, or a test process ends in between, the run stops with exit code 2 and
  names the PIN that the token has now. Before, every later test sent the old
  PIN, which can lock a token.
- A token that takes the PIN only at its own reader: with `--pin`, the run ends
  before the first test with one message and exit code 2. Without a PIN, the run
  tests what needs no login and says so at the end.
- `--module` with a bare file name loads that file in every process.

Runs without a user PIN, on a token that requires a login:

- `test` and `doctor` say so once. A test that ends with
  `CKR_USER_NOT_LOGGED_IN` is skipped, not failed, unless the module did the
  same without a login at any other time in the run. Tests about the login state keep
  their verdicts. Set the PIN to run the rest.

Exit codes:

- `compare-results` exits 1 when a test that passed is now an xfail or
  skipped, and names it. A first comparison with a 0.3.x baseline will usually
  exit 1. It takes the names from the `report.jsonl` beside each
  `results.json`: keep them together. It exits 2 for a file that is no
  `results.json`.
- `compare-results` also reports a failure or crash that moves to another test
  of the same file, and prints `INCOMPLETE` for an incomplete input.
- A run that was cut short is `incomplete` and can now exit 1 where it
  exited 0.
- A report that cannot be written ends the run with exit code 1.
- With `--isolation none`, a crash or `exit` gives exit code 1, and no matching
  test exits 2 (0.3.5: 1).
- `doctor` fails when the module describes none of its mechanisms.
- `info` exits 3 when it could read only a part, for example when a call fails
  or the module does not set a key size. Mechanism flags that it does not set
  are a warning with exit code 0.
- `compliance-report` no longer says "0 supported" when it could not ask: the
  count is `null`, and it exits 2 for a missing slot, 3 for a refusal.
- Damaged input files end with one line and exit 2, not with a traceback. So
  do `test --resume` with a broken state file, `crash-calls` on a folder
  without journals (a `report.jsonl` is none),
  `list -c` with an unknown category and an unreadable `--module-issues` file.
- `merge-shards` without `--plan` exits 1 if `report.jsonl` lacks results that
  `results.json` counts.
- `--resume` with other files, another `--isolation` or another choice of tests
  than the saved run exits 2 and names the difference. Before, it ran the old
  choice.
- A module that ends the test process with an exit code is a crash with that
  code in the text, in every isolation mode.

### Changed verdicts

Many tests of 0.3.x skipped, passed or xfailed after any error code. Now they
read the code:

- A code that is neither standard nor vendor-defined is always a failure.
- A vendor-defined code is a refusal of unknown meaning: an xfail that names
  the code, or a failure where the module accepted the same request before. It
  is never a skip, and no proof that an attack failed. The report counts these
  codes.
- A test skips only after a code that means "not offered" or "not allowed".
- A function that a token flag promises, but that is missing, is an xfail.
- Where a request must be refused, `CKR_GENERAL_ERROR`, `CKR_DEVICE_ERROR`
  and similar codes are an xfail.

Now a failure:

- `CKR_FUNCTION_FAILED`, `CKR_DEVICE_ERROR`, `CKR_GENERAL_ERROR` or a
  vendor-defined code for a request that the module accepted earlier in the
  run.
- `CKR_OBJECT_HANDLE_INVALID` for a key just made, and
  `CKR_BUFFER_TOO_SMALL` for a buffer of the length the module reported.
- A wrong result or an unreported refusal that security, `ckr`, certificate
  or CCTV tests used to skip, pass or ignore.
- `CKR_OK` for a NULL buffer that has a length, where the standard gives the
  call no other meaning.
- A search that returns the wrong object or misses one. A generated key or a
  signature of the wrong size.
- A public token object that is gone after `C_Logout`.
- A wrong signature from `C_Sign`, or a valid one that `C_Verify` rejects, in
  ML-DSA tests. An ECDSA signature that differs from RFC 6979 and does not
  verify.
- A wrong digest after `C_SessionCancel`.
- A public key `CKA_VALUE` that holds private data or another public key.
- A 32-byte AES key where `C_DecapsulateKey` accepted 16 or 24 bytes.
- An output that the module leaves alone, or only ORs into, after `CKR_OK`.
- A list count or output length that contradicts the size query.
- A session handle that `C_OpenSession` did not write, or wrote only in part.
- Wrong output of `C_EncryptUpdate` in any mode. More found objects than
  `C_FindObjects` was asked for.
- A wrong derived key (AES encrypt-data, HKDF, SHA-3, SHAKE, SP 800-108).
- `CKR_OK` for an output buffer that is too small for the output.
- An accepted wrong signature, MAC or changed data. RSA-OAEP decryption with
  the wrong key that returns `CKR_OK`.
- An accepted Ed25519 edge case that satisfies no verification equation.
- Changed data refused with an undefined code.
- A device or general error for the import of a certificate.
- An IV used twice under one key, or changed fixed IV bits.
- A wrong PIN that logs in. A login state that does not match the answer of
  the login call.
- A device or general error, or an undefined code, for a wrong PIN or a
  destroyed key.
- A token that reports a locked PIN and still accepts the right one.
- A right PIN with an extra character that logs in (with `--destructive`).
- `C_SetPIN` or `C_InitPIN` that denies the login that has just worked, for
  example with `CKR_PIN_INCORRECT` or `CKR_USER_NOT_LOGGED_IN`.
- A vendor-defined code where a program needs one exact answer to go on:
  `CKR_BUFFER_TOO_SMALL`, `CKR_NO_EVENT` or `CKR_USER_ALREADY_LOGGED_IN`.
- `C_Finalize` returns success and the library stays initialized.
- The security officer finds a private object of the user.
- A token that declares no session limit and refuses a second session.
- A module that accepted a request and later refuses the same one.
- `CKR_FUNCTION_FAILED`, `CKR_DEVICE_ERROR` or `CKR_GENERAL_ERROR` from an
  operation that worked earlier in the run with as much data. An error for data
  that are wrong on purpose does not count.
- An error that appears only with several threads, unless it is a limit on
  memory or sessions, or a vendor-defined code.
- Valid data or a genuine signature that the module calls invalid, in
  decryption, unwrapping, decapsulation, HMAC and verification. This is a
  critical finding, also if the module refuses all signatures with one hash,
  key size or salt length.
- An error for a genuine published signature, after the module verified as much
  with the same mechanism. Wrong signatures are judged as before.
- A generated secret key with constant bytes. This is a critical finding too.
- A signature buffer of the size that the module asked for, and then refuses
  with `CKR_ARGUMENTS_BAD`, `CKR_BUFFER_TOO_SMALL` or a code that names no
  reason, while the same request works with a buffer of the real length. This
  includes `C_SignFinal`.
- A key that says it wants a login for each use, and signs without it.
- A wrong KEM secret on a token that never shows the value of a key. It was an
  expected failure.
- An AES-GCM tag that is shorter than requested.
- An output of more than 4 GiB that is missing or wrong at its end. A digest or
  HMAC of more than 512 MiB from a module that keeps the length in 32 bits.
- A crash or a wrong answer to a NULL pointer, wrong mechanism or bad size that
  an earlier check of the module hid. These tests now send one fault at a time,
  with a real key and a complete template.
- A derived key of another length or type than requested, also for the
  concatenation and XOR mechanisms.
- An attribute that cannot be read any more after a write.
- A generated key with `CKA_LOCAL` false, or an imported one with it true.
- A one-time password that is not in a `CK_OTP_SIGNATURE_INFO`.
- More output than the buffer can hold, reported by a KEM or message function.
- An asynchronous call that reports success without a result.
- A vector case blocked by an operation that the module left active and
  cannot cancel. The case then runs again on a new session.
- A bad argument that ends the process behind a module, such as a daemon. It
  counted as a refusal. Each probe with bad arguments makes two more calls for
  this.
- A module that reads past the end of a short signature, MAC, tag, ciphertext or
  wrapped key. The genuine value now lies behind the short length, so this is
  found in every run and not only by chance.

Now an expected failure (xfail):

- A missing `C_GenerateKey` or `C_GenerateKeyPair`.
- `CKR_FUNCTION_NOT_SUPPORTED` from a function that worked for other requests in
  the run, for example for another curve, or only for imported keys. The text
  names a test in which it worked.
- A counter IV generator that starts again in a new operation. A repeat inside
  one operation still fails.
- A public key `CKA_VALUE` that holds only public data.
- `CKR_OPERATION_ACTIVE` from `C_SessionCancel` with nothing to cancel.
- A length query more than 1024 bytes above the size.
- Room for fewer than two keys, where a test needs many.
- A module lists a mechanism but cleanly refuses a step that a test only
  needs on the way. A device error or a wrong result still fails.
- `CKR_KEY_FUNCTION_NOT_PERMITTED` for a key that the module generated, if it
  never accepted that use. It stays a failure for other keys.
- A refused key import. The run prints how many imports were refused.
- A certificate refused for its size or for lack of memory, whether the test
  wants it accepted or not.
- A refused multi-part update or start in the output-buffer checks.
- A valid ML-KEM key or ciphertext that is refused.
- A mechanism flag, key size or `CKF_RNG` flag that could not be confirmed.
- Two operation starts that overlap on one session and are both accepted.
- `CKR_FUNCTION_FAILED` for a wrong PIN or a destroyed key.
- `CKR_PIN_LOCKED` for a wrong PIN when the right PIN still works.
- A device, memory or general error as the refusal of changed data.
- A key asked for with the OID of X25519 or X448 that shows the curve name
  `curve25519` or `curve448`. It was a failure.

No longer a failure:

- A missing function about objects: a test that only needs it is skipped or
  takes another way. It is a failure if the module carried out the same
  request at any time in the run: same object class and type, token and private
  setting, unusual attributes and session state.
- A token that stores equal keys only once and refuses the second import.
- A public session that sees a private key with `CKA_PRIVATE` false.
- A token with few mechanisms or key sizes: no mechanism, count or size is
  required. Contradictions in the sizes still fail.
- A length query above the exact size (up to 1024 bytes).
- A write-protected token. It is tested in read-only sessions.
- ML-KEM to an AES key of 16 or 24 bytes that is refused. DES
  `ECB_ENCRYPT_DATA` tests now give enough data.
- A right AES-GCM-SIV output.
- One pause of the machine or network in a timing check, or a few varying
  answers in a padding oracle check. These checks now ask again.
- A slow call in a probe: the limit is 60 seconds, less with a short
  `--timeout`.
- A busy but working mutex in the thread test.
- A generated IV whose first value is zero.
- A module that needs `CKA_VALUE_LEN` for a derived generic secret.
- A module that needs `CKA_SUBJECT` for an X.509 import.
- A module that keeps the data of `C_EncryptUpdate` in a short buffer.
- `CKR_AEAD_DECRYPT_FAILED` for changed or short AEAD data.
- A module that answers the length query of a forbidden `C_WrapKey` with
  `CKR_OK` and refuses the real call.
- A found object with a new handle, or a search that returns fewer objects
  per call than asked for.
- Small, slow or strict tokens: few sessions, one use per key, no random
  generator, no AES-ECB, fixed PIN lengths, little room for keys.
- Tokens that make every IV themselves, never show the value of a key, or want a
  login for each use of a private key. The tests then use what the token allows.
  The login takes the PIN that has just worked, and stops for good after one
  refusal.
- A length above the exact one with `CKR_BUFFER_TOO_SMALL`, up to 1024 bytes. A
  shorter one is still a failure.
- A second `C_AsyncComplete` that gives the same result again.
- Requests of the tests that were not valid, such as a missing mechanism
  parameter or a wrong `CK_BBOOL` size.
- Requests that were incomplete or wrong in tests of unwrapped, derived and
  encapsulated keys, CRLs, IKEv2, CAST and one-time passwords.
- A module that looks at the key before the fault that a test is about.
- `CKR_ATTRIBUTE_VALUE_INVALID` from `C_CreateObject` or `C_UnwrapKey` for a
  class that does not fit the key type.
- A key import, a copy or a change that a token refuses for a size limit or a
  policy, also with `CKR_OPERATION_NOT_VALIDATED` or `CKR_ACTION_PROHIBITED`.
- `CKR_TOKEN_RESOURCE_EXCEEDED` from a token without room for more objects.
- AES-GCM with a tag of 0 bits, which PKCS#11 allows. The text says that the
  output has no authentication.
- A token that limits the length of one request, or that is slow.
- `CKM_ML_DSA_EXTERNAL_MU` in the general sign tests, which now send the 64
  bytes that it needs.
- A module that asks for an OAEP decryption buffer of the size of the modulus,
  and an imported ML-DSA key without a seed that shows an empty `CKA_SEED`.
- A module that requires t for `CKM_SHA512_T_KEY_DERIVATION`. The generic
  derive tests leave it to the tests of SHA-512/t.
- An RSA key pair that is refused with several threads, and also for one thread
  alone.

Now skipped, or no longer skipped:

- Skipped: tests that need a missing `C_CreateObject`, `C_CopyObject`,
  `C_DestroyObject`, `C_FindObjectsInit`, `C_SetAttributeValue` or another
  optional function. Reports name each missing function once.
- Skipped: `CKR_KEY_SIZE_RANGE` only for a size that the module does not
  offer. Otherwise it is an xfail.
- No longer an xfail: password-based key tests no longer ask for a key length
  that the mechanism fixes, so many now check the key.
- Skipped on a write-protected token: tests that need token objects, a
  read/write session, a PIN change or `C_InitToken`. `doctor` and the reports
  say so.
- Skipped: tests that need `C_DigestKey`, `C_SignRecover` or `C_VerifyRecover`
  on a module without it.
- ML-DSA vectors with only `mu` use `CKM_ML_DSA_EXTERNAL_MU`, or are skipped
  if it is not offered. Before, an empty message was signed.
- No longer skipped: 135 NIST ML-DSA rows with only `mu`.
- ML-DSA and RSA key generation signatures are verified on the host. If the
  host cannot, a note says so.
- Skipped: an operation whose capability flag is not advertised. This moves
  many cases from xfail to skip, for example AES key wrap vectors.
- Skipped: interface entries outside the selected function table.
- Skipped: cases that compared nothing. This includes known-answer signing
  for ECDSA and EdDSA.
- Skipped: wrong-PIN tests on a token with a PIN reader
  (`CKF_PROTECTED_AUTHENTICATION_PATH`), and login tests that need
  `CKF_LOGIN_REQUIRED` on a token without it.
- Skipped: tests of a random generator that the token does not have.
- Skipped: X25519 and X448 vectors, if the key import is refused and no
  mechanism of the token is for these curves.
- No longer skipped: tests of the other key types on a token that lacks one,
  such as EC. A refused import counts only for the type and the curve or size of
  that key.
- No longer skipped: mechanisms that offer only wrapping or only unwrapping. Key
  wrap and Ed25519 edge cases on tokens that take only some types of keys.
- No longer skipped: `C_OpenSession` and `C_GenerateRandom` with a NULL
  pointer, for a module that exports only its function list. A crash that was
  always there can now show up.
- Skipped: missing and malformed parameter tests of SHA-3 and SHAKE key
  derivation, which take no parameter.
- No longer skipped: cipher tests with AES-CBC on a token without AES-ECB, or
  with a key-size range that no AES key fits; tests whose key import is
  refused, which now generate a key; login tests that stopped early; ECDSA
  key generation without `CKM_ECDSA_SHA256`.
- No longer skipped or an xfail: many tests that need a key only as a means.
  They no longer insist on AES-256, RSA-2048, P-256, ML-DSA-65 or ML-KEM-768.
  If the token refuses that size, they use another one that it has, and the
  report says so. This includes the KEM, buffer and output-length tests.
  RSA-OAEP tests use SHA-256 where SHA-1 is refused. A refusal counts only for
  the same request: a token that wants AES-256 for wrapping keys is still tested
  with AES-128 elsewhere.

Which tests run:

- 19 lifecycle checks and three finalize-with-threads checks now run without
  `--destructive`.
- Some login tests now need `--destructive`: unknown or unusual user names,
  a NULL PIN, and two empty user name tests.
- The tests never guess the SO PIN from the user PIN. Without `--so-pin` or
  `P11TEST_SO_PIN`, or with an empty one, SO tests skip and the run says so.
- A default run sends one wrong user PIN. See "Wrong PINs that a run sends"
  in `docs/commands.md`.
- Totals rise: a skipped file is now counted once per case.
- With `--isolation auto` or `file`, a run ends with the same lines for every
  `--output`: the failed and crashed tests (at most 50), the totals, why the run
  is incomplete, and where the reports are. Before, a run with `--output json`
  showed none of it. In a log, names are no longer cut at 80 columns.
- Ten tests of the `ENCRYPT_DATA` derivations that could not fail are gone.
  The new comparisons replace them.
- 72 tests that only looked whether the module lists a mechanism are removed.
  They could only pass or skip. Another test calls each of these mechanisms,
  except `CKM_RSA_PKCS_NULL`, `CKM_PKCS12_PBE_EXPORT` and
  `CKM_PKCS12_PBE_IMPORT`.

### Changed reports and exit codes

- In every isolation mode, a crash or an early exit of the module is one crash.
  The run is incomplete only if tests are left without a result.
- A test that crashed or hung and was then repeated alone counts once in every
  report.
- If the reports cannot be written, a run with `--isolation none` keeps the
  records of the tests and names the file.
- `compliance-report` says `UNKNOWN` for the functions of a run that lost its
  calls, and no longer guesses.
- A PIN that the token accepted and later refuses is not sent again.
- The wait for a lost device stays within `--timeout`.
- With `--isolation none`, a crash or `exit` now gives exit code 1 and a new
  `results.json`. The command uses two processes; debuggers must follow them.
- With `--isolation file` or `--stop-on-failure`, tests that did not run
  after a crash are named in `unfinished_tests`.
- With `--isolation auto`, a test that crashes or hangs in its file is always
  `crashed` or `timeout`. `isolation_outcome` says what it did alone.
- A resumed run keeps the names and counts of crashes. It exits 1 after a
  crash, also when the crash does not happen again.
- A crash or hang outside every test is counted.
- A process killed from outside (`SIGKILL`, `SIGTERM`, often for lack of
  memory) is `probe_incomplete`, not a crash of the module. It is still a
  failure.
- A module that exits while it is loaded or unloaded is `crashed`, with a
  `results.json`.
- A hang after the last test ends after twice `--timeout`, at least 60
  seconds.
- A test process that cannot finish a probe says where it stopped: a call that
  did not return, a process that did not end, or a setup (`probe_incomplete`).
- A module still busy with gigabytes of data at the time limit is
  `probe_incomplete`, not hung. It is still a failure.
- A crash that needs earlier calls in the same process is now found in the
  HKDF vectors. A file at its crash limit runs the rest test by test when the
  crashes do not repeat alone.
- A module that refuses in one file what it accepted in another fails. This is
  settled when all files are done, so it is the same with any number of
  workers and in merged shards. `--stop-on-failure` does not stop for it.
- Accepted wrong-key and forbidden starts now have a classification, so
  `--expected-failures` can list them.
- A module that silently changes a requested attribute is blamed for the
  function that made the object, not for the one that used it.
- Refused key imports are counted in `provisioning.json`. Vector tests do not
  send the same refused import for every vector.
- Reports say which comparison a multi-part, X.509, inventory or digest smoke
  test made.
- When a key request is refused, the message names its attributes. If one of
  them is unusual, a second request without it shows whether it was the reason.
- An RSA-PSS signature made with another MGF1 hash than requested is reported
  with the name of that hash.
- When two long values differ, the report shows where. A skip for a missing
  mechanism flag names the flag, for example `CKF_DERIVE`.
- The wrap tests do not call five mechanisms whose parameter they cannot build,
  such as `CKM_KIP_WRAP`, and say so. Before, they called them without it.
- A refused signature or MAC of the module itself has the function and the
  reason in the report. Before, it was an unclassified failure.
- When a device stops answering, the run waits for it once and not for every
  test, and says since when it was gone. For a daemon that takes long to start
  again, use `--recover-mode`.
- Merged shards are complete when every test has a result, also after a crash.
- The conformance report uses plain words for internal terms. A program should
  read `<provider>.jsonl`, whose existing fields are unchanged.
- The output of one test is limited to 1 MiB in the reports. The lines that tell
  about a crash are kept.
- A refused resume names the moved test files. The console says how many
  files or tests never started.
- Reports name the data commit that a run really used. `test` warns about
  data of another commit than the pinned one.
- `differential` refuses results resumed from an older state file. Run again
  without `--resume`.
- A note gives the median and the slowest of 100 `C_GetSessionInfo` calls.
- After a run of the whole suite, `test` names the mechanisms that the token
  lists and no test called: at most 20 by name. With `--output json`,
  `coverage.json` has all of them.

### Added

Commands and options:

- `pkcs11-check profile` measures selected behavior of a module.
  `pkcs11-check-report profile` reads the saved evidence offline. See
  `docs/profile.md`.
- The profile report says when a digest was not attempted because the
  mechanism is not listed.
- `pkcs11-check-report checks` shows what the digest tests really checked.
  `--before` lists tests that check less than before.
- `--uri` selects the token with a PKCS#11 URI in `test`, `profile` and
  `doctor`. `info --show-uri` prints the URI of each token.
- `test --worker-config FILE --workers N` shares the test files among several
  independent tokens of one module. `results.json` names the token of each
  file, and `lost_targets` when a token was lost.
- `test --other-slot INDEX|URI` (also `P11TEST_OTHER_SLOT`, or `other_slot` in
  a `--worker-config`) names a second token. New tests then check that
  sessions, logins, objects, handles, operations and threads of the two stay
  apart. Without it they are skipped. Its PINs are `P11TEST_OTHER_PIN` and
  `P11TEST_OTHER_SO_PIN`. With `--destructive`, a test changes its user PIN
  and sets it back, and with its SO PIN another one initializes it, which
  erases it. `doctor` says when there is a slot for this.
- `docs/commands.md` explains how to use several slots of one server as
  workers.
- The settings `stress_seconds` and `idle_seconds` repeat the tests with
  threads and processes for longer, and let one test wait without calls.
- `--expected-failures` compares a reviewed list with a run, without changing
  outcomes. `--fail-on-now-passing` fails when a listed case passes.
- `pkcs11-check-report` writes `<provider>.fail.md` with every different text of
  the failures and crashes. `<provider>.jsonl` has them in the new field
  `texts`.

Planned sharding:

- Vector files are split by case count, without a calibration run. This
  includes Wycheproof DSA and ECDSA. `--whole-files` turns splitting off.
- A plan that splits DSA or ECDSA uses schema 3. Older versions refuse it.
- `merge-shards --case-junit` writes a case-level JUnit file.
- `merge-shards --record-vector-checks` and `--preserve-vector-checks` keep
  the checked vector cases across different plans.
- `plan-shards --profile-target` plans read-only profile files.
- `plan-shards` says why it does not use a `--duration-history` file, and
  `merge-shards --require-vectors` says how many split cases it does not
  cover.

Compatibility:

- Old paths of a moved test file still work in disabled-tests lists, `test`,
  `list-tests`, `compare-results` and `evidence-compare`. A shard plan or
  `--resume` state from before a move is refused.
- `testcases/test_sha3.py` is now `testcases/digest/test_sha3.py`.

New checks. A module that passed before can fail or xfail them:

- Every output reported with `CKR_OK` is really written.
- Short output buffers, also for HMAC signing and multi-part AES.
- `C_CopyObject` keeps the usage restrictions of the source key.
- One attribute given twice with different values, now also `CKA_TOKEN`,
  `CKA_PRIVATE` and `CKA_CLASS`. Accepting it is a deviation; an object that
  then contradicts itself is a failure.
- `CKA_DERIVE=FALSE` on the keys used in a derivation.
- Old handles of objects that ended with a destroy, a logout, a closed session
  or another process, also inside a mechanism parameter or a saved operation.
  None may reach a newer object.
- Reference values for MD2, MD5, RIPEMD and GOST digests.
- MACs that are too short or too long.
- Nothing remains active after a cancel or a rejected DSA verification.
- Empty AES-GCM and ChaCha20-Poly1305 messages.
- Threads with their own sessions, and application mutex callbacks.
- Threads that destroy objects and close sessions while other threads work.
- Up to ten processes that use one token at the same time, with logins, token
  objects and a killed process. A slow module gets fewer of them, or a skip that
  names the `--timeout` it needs.
- Secret keys created with no or a false `CKA_VALUE_LEN`.
- RSA padding errors that `C_UnwrapKey` reveals.
- ML-KEM seeds and vectors; bad post-quantum key imports.
- Attributes of KEM keys. HSS leaf use.
- Bad EC points, huge derive lengths, deeply nested templates.
- Access to private objects, trusted keys, exact label search.
- Changed ciphertext, tag or AAD in `C_DecryptMessage`.
- The user PIN that `C_InitPIN` has just set works.
- Generated IVs and nonces, also for message and wrap functions.
- SP 800-108 additional derived keys and the segment-sum length.
- AES key wrap zero padding of secret and private keys.
- `C_SignEncryptUpdate` and `C_DecryptVerifyUpdate`.
- Reused XMSS keys, the requested RSA public exponent, the random generator
  after `C_SeedRandom`, `C_SetOperationState`, and X3DH and X2RATCHET cases.
- Calls that OpenSSL and NSS make: the last multi-part call with room for one
  block, the key length in TLS 1.2 key derivation, and AEAD message init
  without a parameter. Notes that start with "Client compatibility" say which
  client cannot go on.
- Search by each attribute with a second, similar object. Key and signature
  sizes of generated AES and post-quantum keys.
- Imported and unwrapped keys with `CKA_ENCRYPT` or `CKA_DECRYPT` false, and
  the public key data of certificates.
- Two live objects with the same handle, also after others were destroyed.
- Asynchronous sessions of PKCS#11 v3.2: results, short buffers, closing a
  session with a pending operation, `C_AsyncGetID` and `C_AsyncJoin`.
- Message signatures and `C_VerifySignature` with every signature family, also
  with keys that do not allow it.
- Message encryption over several messages, in parts, with small buffers and
  after its end.
- Authenticated key wrapping, ML-KEM and HashML-DSA, compared with another
  implementation. KEMs with ECDH and RSA keys.
- Subject, issuer and serial number of certificates. A token certificate
  outlives its session.
- Known answers for HSS, XMSS and XMSS^MT signatures. Wrong signatures must be
  refused.
- The one-time passwords of RFC 4226 for HOTP, and the pointers in the result
  of HOTP, SecurID and ACTI.
- `CKM_SHA512_T`, its HMAC and its key derivation, compared with FIPS 180-4.
  All three must refuse t = 0, 384 and 512, and the derivation a call without
  t.
- Keys derived with the `ECB_ENCRYPT_DATA` and `CBC_ENCRYPT_DATA` mechanisms
  of DES, DES3, ARIA, Camellia and SEED, compared with published ciphertext.
- The results of `CKM_TLS_MASTER_KEY_DERIVE_DH`, `CKM_MD2_KEY_DERIVATION`,
  `CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS` and `CKM_ML_DSA_EXTERNAL_MU_GEN`.
- A new session must not continue an operation of a closed one. After a logout
  only a wrong result fails.

### Fixed

- The PIN could appear in a traceback in the terminal and the reports.
- A stopped or killed run could leave a test process that held the token.
  SIGTERM and SIGHUP now stop a run like Ctrl-C.
- A path or message that is not UTF-8 lost all reports.
- A closed or full standard output stopped the remaining tests.
- A process that the module leaves behind turned finished work into a timeout.
- A module that changes the working directory, or `-m` with a bare file name,
  loaded or wrote the wrong file.
- A write-protected token gave a setup error in almost every test.
- A return-code trace that a test switched on now ends with that test.
- `pkcs11-check-report checks --before`, `differential` and `evidence-compare`
  called every test lost or found none to compare when the two runs used
  installations in different folders.
- `compliance-report` said "0 functions tested" for a run without `--rv-trace`.
  It now counts the functions that the run called. What it cannot know is
  `null` or `UNKNOWN`: read `calls` and `functions_called` where you read
  `tests` and `functions_tested` before. New is `other_mechanisms`: what the
  token has beyond the mechanisms that the report lists.
- Mechanisms of a crashed or hung process were called "never invoked". They
  are now `unknown`, and `coverage.json` names the lost processes.
- The text of `compare-results` counted a crash under "Failed" too, and named
  two files with the same name alike. The JSON output is unchanged.
- `pkcs11-check-report profile` names the tests that a crash or timeout ended.
- `doctor` and `info` name the call or the field that is wrong.
- HKDF vectors run in one process and are much faster.
- Runs with many expected failures are faster. Two files with about 1000 of
  them needed 13 and 25 seconds of CPU instead of 90 and 177.
- The AES-XTS probe with equal key halves gave no data unit number, so a
  module could refuse it before it looked at the keys.
- With `--slot` above 0, child processes used the first token and could spend
  its PIN attempts.
- The destructive tests with a NULL PIN sent a fixed PIN as the old one. They
  send yours, and a login with the right PIN follows each of them.
- Tests that lock a PIN on purpose could use the first token of the module when
  `PKCS11_CHECK_TOKEN_CONF_ENV` was not set. They now skip.
- Tests could delete or change objects of the user if the module's search
  ignored the template, or if a key of the user got the handle of a destroyed
  one.
- A module that reports mechanism flags unreliably silently lost tests.
- A wrong key size in the mechanism information switched off cipher tests.
- ChaCha20 and Salsa20 AEAD tests gave the nonce length in bytes. PKCS#11
  asks for bits. Their results can change.
- Under `pytest -n`, a finding with a named constant could end the run.
- With `--isolation auto`, tests after a crash in a class target did not run.
- With `--isolation auto` or `file`, disabled tests of class targets ran.
- `--isolation none` reported every clean run as incomplete.
- `pkcs11-check-report` could present a broken-off run as complete.
- The first line of the conformance report counts tests, as `results.json` does.
  Before, "passed" counted tests, and "fail", "crash" and "xfail" beside it
  counted records, of which one test can have several. Numbers of records are
  now called so.
- The conformance report counts the expected failures by function, mechanism
  and return code, with one test each. Before, it had one example for each kind.
  The new file `<provider>.xfail.md` has all of them.
- A failure that no test classified stands in the conformance report with the
  message of the error. Before, it was only a file and a line.
- `pkcs11-check-report` without `--results-json` said "passed 0/0" and too few
  crashes. It now says "passed unknown". An output folder that it cannot write
  to, or a provider name that is a path, is an error with exit code 2.
- A full disk could leave a truncated report file. The old file is now kept.
- `info` keeps the rows it has received when a later query crashes or hangs.
- The package no longer lets `cryptography` load the OpenSSL legacy provider
  into a library that the module may share. It sets
  `CRYPTOGRAPHY_OPENSSL_NO_LEGACY=1` unless you set it.
- Several lifecycle and mutex checks blamed a module for answers it may give,
  or ignored a failed `C_Finalize` or `C_CloseSession`.
- The conformance report showed only the first text of a group of failures and
  hid the others. It also listed tests skipped for a reason of their own as
  mechanisms that the module does not support.
- The check for weak RSA keys (ROCA) compared with a wrong table.
- A module that took gigabytes of memory in the first seconds of a probe could
  end the run without a result. On Linux, the probe is now ended with a message.
- The tests with outputs of more than 4 GiB needed as much memory themselves.
  They now need about 240 MiB, if the module itself needs little.
- `--stop-on-failure` did nothing with `--isolation none`, and Ctrl-C did not
  end a call that hung there. Press it twice.
- `--isolation file` with `--match` or another choice started a process for
  every file, also for those without a chosen test.
- Tests sent a trial import to each token, and a refused import again for each
  test vector.
- A module with no slots after `C_Finalize` stopped a check with a Python
  error. It is now an xfail.
- `fetch-data` works on Windows when it reopens its download.
  `fetch-data --status --output json` lists every differing field.
- On Windows, a test keeps its file in the reports when the package is on
  another drive than the current folder. Before, the name was only
  `::TestDigest::test_empty`, and tests of the same name in different files
  could not be told apart. A baseline made in such a run has to be made again.
- On Windows, a result file held open by another program no longer ends a
  run.
- Skip messages name `pkcs11-check fetch-data`, not a missing script.
- Planned merges refuse damaged or mixed shard evidence. Shard planning uses
  less memory and spreads small files better.
- `typer>=0.19`, `pydantic-settings>=2.2` and `pytest>=8.2.1` are now
  required. Lower versions did not work.
- `pkcs11-check`, `--help` and `--version` start faster.

### Platforms

- Pull requests now also check a 32-bit Linux process and native Windows on
  ARM64, with a subset of the tests.
- Pull requests also run selected tests on the released Haskoki and BouncyHSM
  modules, on four tokens each, and on slot 0 of NSS. They reach about 100
  mechanisms that no job tested before.
- Pull requests test FreeHSM 2.11.0, a newer TesseraHSM, and NSS 3.135 beside
  the 3.120 of Ubuntu. `scripts/check_module_versions.py` shows how old the
  pinned modules are.

### Migration

- Totals rise. File-level skips are counted once per case.
- Five duplicate login tests were removed. Remove their IDs from your lists.
- Make new shard plans and start new runs after the upgrade.
- Compared with 0.3.x, many verdicts move because tests now read return
  codes. Check "Changed verdicts" before you call a move a regression.
- Correct wrong settings, and check for the six isolation variables above.
- If your CI runs `compare-results`, review the first comparison and then take
  a new baseline.
- To run all login tests, add `--destructive` on a disposable token, and set
  the SO PIN.

### Known limitations

- The profile budget does not cap startup, preflight, cleanup or reporting.
- Profile shards are whole-file, read-only and use no credentials.
- A digest explanation in a profile report is recorded by the run, not signed.
- With many workers on a cold plan, the placement can be uneven.
- A crash and its confirmation run are counted separately.
- On a token with one session, tests that need two at once are skipped.
- An early 0.4.0 build was compared with 0.3.5 by full runs on a few software
  modules: no test case was lost, except one that crashed the module in both.
  Later changes were not compared this way, and real hardware was not tried.
- Without a PIN, a few tests that run in a process of their own report an
  xfail, not a skip.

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
