# Interpreting results - why deviation and skip counts are large

A **deviation** is a result that is not what the standard asks for, but is no proven failure. It is
still a finding to look at, and no pass. The files and pytest call it `xfailed`, and the verdict in
a record is `xfail`.

A run collects ~110k+ items per module. Most are **skipped** (mechanism not advertised) and most **deviations** are `not_operational`. A high number of them is **not** a pile of crypto deviations.

## Why fail counts can also be large

The same systemic amplification that inflates the deviations also inflates `fail`: one provider trait can turn into thousands of failed vectors. A single capability gap - for example, a module that mishandles an out-of-range EC curve or key size across an entire vector file - multiplies into thousands of `fail` entries.

Both deviations and failures are recorded findings - a difference from the checked expectation - not defects in pkcs11-check. This is current behavior and may change.

## Which X.509 fields came from the template?

The Limbo attribute-parity test supplies subject, issuer and serial
number. Matching readback is useful storage evidence, not proof that
the module extracted those fields from the certificate. A newer interface
selects an initial template policy that may also supply
`CKA_PUBLIC_KEY_INFO` (SPKI); an attribute-value refusal can lead to a
compatibility retry. The successful template establishes origin, not the
version, the retry alone or an assumption about what caused a refusal.

Read `pkcs11_x509_parity` properties from the call TestReport, one per
reached case. Schema 1 records requested and negotiated interfaces, ordered template attempts
(attribute names and return codes only), status and per-field origin,
value state and comparison. A match when omitted is observed population,
not a claim about the internal implementation. An empty default and
unavailable readback are different; neither is a positive comparison.
A mismatch on a supplied value remains a finding. “Compared” does not
mean all fields matched or that the whole test passed.

The historical `TestV30CertAttributes` IDs remain for compatibility.
SPKI and both public-key hashes already appear in
[2.40 errata 01, Tables 18-19](https://docs.oasis-open.org/pkcs11/pkcs11-base/v2.40/errata01/os/pkcs11-base-v2.40-errata01-os-complete.html)
and [3.2 OS, Tables 21-22](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html).
For the inline certificate here, supply the subject at creation.
Issuer and serial number default to empty when omitted. Field definitions
alone do not require a nonempty value or acceptance of every template.

## What the multipart selector means

`-m multipart` keeps its existing IDs and selection. Use
`-m multipart_control` for the one-shot smoke and size controls
(`test_multipart.py` and `test_multipart_streaming.py`). They include
independent comparisons. A size query and output fill are still one-shot;
large inputs do not establish Update/Final coverage.
`-m multipart_candidate` selects the catalog-driven comparisons in
`test_mech_multipart.py`, not a count of executed operations.

For the historical `TestMultipartEncrypt.test_streaming_equals_single`
ID, read `pkcs11_multipart` in the **call** TestReport's
`user_properties` once (teardown may repeat it). Schema 1 records:

- `direction: encrypt`, `comparison: ciphertext-equality` compares
  multipart encryption to one-shot encryption for a deterministic
  mechanism without parameters.
- `direction: decrypt`, `comparison: plaintext-roundtrip` checks
  multipart decryption of one-shot ciphertext, including an IV-based
  recipe such as AES-CBC. Neither route checks the other direction.

`matched` distinguishes a completed match from a completed mismatch.
No property means no documented comparison, not unsupported. In
particular, a missing recipe, a one-shot setup refusal and a refusal
during a multipart operation have different diagnostics. A sanctioned
policy refusal can pass without a comparison. Keep the final case
verdict, including fixture failures, separate from this observation.

## What a digest test checked

`pkcs11_check_evidence` in the **call** TestReport's `user_properties` lists the checks of
one test, so far only for `test_mech_digest.py`. `planned` is the number of inputs that the
test was going to check. Each entry of `checks` names the operation, the input, the kind of
check (`reference_bytes`, `length`, `same_output` or `presence`) and its `status`: `match`,
`mismatch`, `not_checked` with a reason, or `refused` with the return code. It never changes
the outcome. No property means unknown, not unchecked. `pkcs11-check-report checks` reads it;
see [commands.md](commands.md).

## A claim without a result

`claim_results` in `quality.json` looks at single tests, where `hollow_coverage` compares totals: a
passed test that claims a successful operation although no call that could give it succeeded is
named. The [contract](integration-contract.md) lists the states.

## What a profile test has not looked at

A module can advertise a profile of the PKCS#11 Profiles document. The tests of a profile look at
a part of its conditions, and no passed test means that the whole profile is right. Two properties
in the report log (`user_properties`) say which part that was:

- `pkcs11_baseline_attributes_v1` has a result for each of the nine attributes of the Baseline
  Provider on one data object that the test makes. `other_requirements` lists the attributes that
  this object cannot show, with the classes of objects and the condition that they need.
  `no usable context` says nothing about the module.
- `pkcs11_public_certificates_v1` tells what a session without a login shows of a certificate and
  of its key. `unknown` lists what the run cannot say, for example whether other certificates have
  the `CKA_ID` of their private key. A token that takes no new key pair may have a certificate and
  its private key already. The test then uses the first such pair among eight certificates. It
  knows the pair by the public key and not by `CKA_ID` or a label. A wrong `CKA_ID` there is an
  deviation, because whoever stored the objects chose it.

## Inventory smoke is information, not a profile verdict

PKCS#11 requires no particular mechanism and no number of them. Five inventory tests
note what the token lists. Their `extended` notes use a `pkcs11-check:inventory/`
reference:

- `surface-count-v2` and `vendor-count-v2` count the entries below and above
  `CKM_VENDOR_DEFINED`, including mechanism ID zero. They fail only for an empty list, and
  the first one for 1000 or more standard-range entries.
- `aes-name-v2` and `rsa-name-v2` search known mechanism names. The same
  `RSA_AES_KEY_WRAP` entry matches both. `aes-subset-v2` instead looks for
  AES key generation, ECB or CBC. No match is a skip.

These are deliberately different smoke checks, not a claim about whether
a token conforms to a profile or can encrypt, sign or generate keys.

The legacy `test_digest_all_hash_mechanisms` ID covers only SHA-1, SHA-256,
SHA-384, SHA-512 and SHA-224. No advertised member means a skip, not
a passing digest and not proof that all digests are unsupported.
`pkcs11-check:operations/digest-smoke-v1` lists recipe attempts and
nonempty outputs separately, including the prefix reached on a failure.
An attempt is not proof of a particular underlying call. A nonempty
output is not a known-answer check. The original final verdict still
governs a refusal or a later failure.

## Framework release gate

A pkcs11-check release is gated on reporting integrity and safe continuation, not on making providers appear clean. Provider `fail`/`xfail` results and real crashes are expected evidence and do not by themselves block a framework release. Release validation must show that pkcs11-check:

- classifies observations accurately and preserves serialized findings across setup, call, teardown, retries, and derived reports;
- distinguishes provider behavior from harness defects and does not invent crash attribution;
- continues independent tests safely, recovering damaged shared state before reuse; and
- leaves no unresolved harness defects, lost classifications, or false crash reports in the
  validated release scope.

`unclassified` results are a separate matter and are **not** claimed to be absent. A test whose
provider finding is reported by a bare `AssertionError` arrives as `unclassified` at `fail`/`HIGH`
with its assertion text intact: the observation is retained, counted, and explained by its own
message -- it simply has not yet been migrated to a structured reason and kind. Migration of the
remainder is tracked as follow-up work; `unclassified` is reserved for the runtime gate and is
never itself a release gate.

Strict conformance tests retain provider deviations as independent results. Operational tests may continue through capability gaps or non-standard representations only when that behavior is explicitly validated and the separate conformance evidence is not erased.

The v0.2.0 preservation guarantee covers findings already serialized to authoritative artifacts. Observations held only in memory when a worker terminates abruptly cannot be recovered without a separate durable journal and are outside this release guarantee; the worker crash itself remains evidence.

### The per-node-id differential (how release validation is actually done)

Total numbers of passes, failures and deviations cannot answer the only question that matters at release time: *did this release keep finding what the last one found?* Two releases can report near-identical totals while a hundred findings were silently traded for a hundred others. The evidence that answers it is a **per-(provider, node-id) differential** against a real baseline round.

Index each round's `results/<provider>-shard-N/report.jsonl` into `(provider, node-id) -> {outcome, classification reasons}` (`core/report_log.iter_classification_occurrences` is the shared parser for the classification side), then diff two indexes and read three things:

1. **Findings released** -- every `fail`/`xfail` that became `pass` or `skip`. Each one needs an explicit justification, checked against what the module *actually returned* in the baseline round. The baseline's own `pkcs11_rv_trace` records are the adjudicator: if a baseline finding contradicts the baseline trace, the old record was harness-invented and releasing it is correct. If it agrees with the trace, a real deviation is being hidden.
2. **Findings gained** -- new `fail`/`xfail`. These need the same scrutiny in the other direction: inventing findings against conformant providers is as much a quality loss as hiding them.
3. **Node-id coverage** -- node-ids present in the baseline and absent now. A test that stopped running reports nothing, and reports it as silence rather than as a gap.

This is not a substitute for the meta-test suite, the analyzer gate, or code review -- it is the only check that operates on what the tool actually did to real modules. In v0.2.0 it caught a reporting-integrity defect that six code reviews, nine slice reviews, an all-source analyzer gate and a dedicated strictness audit all missed.

### Never widen an expected-RV set to silence a mis-verdict

The defect above is worth stating as a rule, because the mistake is natural and the failure is silent.

A site was correctly identified as classifying `CKR_FUNCTION_NOT_SUPPORTED` as a provider deviation, which is wrong -- FNS is capability absence at the **function** level, orthogonal to mechanism advertisement. The fix applied was to add `CKR_FUNCTION_NOT_SUPPORTED` to each function's expected-RV set. That removes the deviation, but it does so by making the test **pass** -- and a pass carries no classification record, no reason, and nothing at all in the report. "The module does not implement this function" became indistinguishable from "the module answered this negative op correctly", while the provider's PASS count went up.

**A `pass` asserts that the module did the right thing. If the module did not answer at all, the verdict is a `skip` carrying the reason -- never a `pass`, and never a widened expected-RV set.** The skip keeps the declining function named and visible in skip accounting; the expected-RV set stays reserved for return codes that genuinely answer the question the test asked.

### Which codes are right for a wrong request

A wrong request has to be refused, and the code has to say why. Often more than one code does: "If more than one error code applies to the result of a Cryptoki call, any of the applicable error codes may be returned" (v3.2, section 5.1.7). One rule decides that for all tests, `fits` in `testcases/_error_tuples.py`, with `names_the_handle` for the handles of keys:

- `CKR_ARGUMENTS_BAD` is right for a missing or wrong parameter of a mechanism, for data of a wrong length, and for a key handle 0. The standard calls it "a rather generic error code which indicates that the arguments supplied to the Cryptoki function were in some way not appropriate" (5.1.6). It stays a deviation for a wrong signature or ciphertext, also for one of a wrong length: this answer has to say that the module looked at it.
- The codes `..._INVALID` and `..._LEN_RANGE` for the same data, ciphertext or wrapped key are both right, as a client should "treat these return values equivalently" (5.1.8).
- If the description of a mechanism names one code ("shall return", or the like), only that one is right.

`CKR_GENERAL_ERROR`, `CKR_FUNCTION_FAILED` and `CKR_DEVICE_ERROR` stay deviations: they say nothing about the request.

## Counts and retained observations

For ordinary pytest `TestReport` records, `counts` describes logical testcases, not report-log lines. One testcase contributes one conservative outcome across its setup, call, teardown, and retained retry records, in this priority order: `timeout`, `crashed`, `error`, `failed`, `xpassed`, `xfailed`, `passed`, `skipped`. A later pass therefore does not erase an earlier finding, and a cleanup error does not erase the original call-phase evidence. The `tests` list retains each nonpassing observation for inspection, so it can contain more entries than the sum of ordinary testcase counts. Raw `report.jsonl` records remain unchanged and authoritative.

Collection, harness, process, finalization, recovery, and other file-level diagnostics are not ordinary testcase outcomes. Any counts they contribute remain separately additive. Grouped at-source classification reports are also occurrence reports: their `count` is the number of serialized classification occurrences, not a distinct-testcase count.

`--output junit` remains unit-oriented: one isolated unit is one `<testcase>`. `--junit-file` has one for each test, a skipped one with its reason. A test that has a second record, such as a failed teardown after its deviation, is one `<testcase>` with the worst outcome and the other record in its `<system-out>`. A deviation is retained as public finding evidence in that testcase's `<system-out>` with its count and, when available, nodeid, outcome, and reason; it does not become a JUnit failure or change the existing exit/CI coloring policy. A genuinely all-skipped unit uses `<skipped type="skip">`; a mixed pass/skip unit is not marked wholly skipped.

`IsolatedUnitReport` records delimit retained source chunks and identify their scheduled owner. Their zero-based `attempt` is an ingestion-order marker; on a legacy seeded shard it is only a seed-local boundary, not a recovered historical attempt ID. Physical-file grouping uses collected owner aliases to reconcile equivalent nodeid spellings. Resume remains continuation-only, and daemon-recovery attempts superseded from the active aggregate remain archived in `attempt_history` and `recovery_events` rather than being folded back into the active testcase summary.

## What a token does not offer is a skip

A test of something that the token does not offer is a skip, and its reason names what is missing. The call is always made: only a refusal is compared with what the token announces.

- A use without its flag. If a token has `CKM_RSA_PKCS` without `CKF_SIGN` and refuses `C_SignInit` with `CKR_MECHANISM_INVALID`, the skip names the flag.
- A key size outside the range of `C_GetMechanismInfo`. If a token announces `CKM_SHA256_RSA_PKCS` for 2048 to 2048 bits and refuses a key of 3072 bits, the skip names the range. An import names no mechanism: then it is the one that the test names, or no mechanism for such keys may announce the size. A refused size within the range stays a deviation (`not_operational`).
- An elliptic curve. The range counts the bits of its field, and a curve over a binary field needs `CKF_EC_F_2M`. No flag can announce a single curve, so a refused curve within the range is a skip too. The code for it has to be right: `test_code_for_a_refused_curve` asks for each curve once and passes if the curve is refused with `CKR_CURVE_NOT_SUPPORTED`. It is a skip for a curve that the token takes. Another code is one deviation for each curve, and not one for each vector. It stays a deviation if the token makes keys on this curve, if it took the key and refuses to use it, or if it answers `CKR_GENERAL_ERROR` or `CKR_DEVICE_ERROR`.
- A parameter set of ML-DSA, ML-KEM or SLH-DSA. A token may have some of them only, and no call lists them. `test_code_for_a_refused_parameter_set` asks for each set once. It passes if the set is refused with `CKR_PARAMETER_SET_NOT_SUPPORTED`, or with `CKR_OPERATION_NOT_VALIDATED` for a validation policy, and is a skip for a set that the token has. Another code is one deviation for each set, unless the announced range of key sizes explains it or no set of the mechanism works.

The same goes for two more things that a token does not offer:

- A type of key. If a token lists no mechanism for DSA keys and cleanly refuses to import one, the test is a skip that names the type.
- A value of a mechanism parameter. The standard says: "Which parameter values are supported by a given mechanism can vary from token to token" (v3.2, section 5.1.6). Examples are RSA-PSS with a mask function of another hash or an unusual salt, RSA-OAEP with a hash other than SHA-1 and SHA-256, a key derivation function other than `CKD_NULL`, another function or very many iterations for PBKDF2, and a nonce of ChaCha20 that has not the usual 96 bits. The skip names the value and the code, which has to be `CKR_MECHANISM_PARAM_INVALID` or `CKR_ARGUMENTS_BAD`. Any other code stays a deviation, and so does a refusal of a value that worked before in the run. A value that the token announces has to work: a token with `CKM_SHA256_RSA_PKCS_PSS` takes SHA-256 with MGF1-SHA256 and a salt of 32 bytes.

**Read the reasoned buckets, not the raw number of deviations:** `honest_deviation`, `nonspec_reject`, in-range `not_operational`, and the `fail` list (`accepted_invalid`, `self_contradiction`, `wrong_result`, `crash`). Those are the findings.

## What the standard leaves open gets a note

Some answers are unwise, but no sentence of the standard forbids them. Such a test passes and leaves a compliance note: a GCM tag of 0 to 64 bits that was asked for (6.13.7: "any value between 0 and 128"), a parameter for a mechanism that has none, a mutex callback whose error is ignored, a search that finds a key by its sensitive value, a ChaCha20 stream behind the last value of its counter, and implicit rejection, where bad PKCS #1 v1.5 padding gives `CKR_OK` and bytes that depend on the ciphertext. A wrong result behind such an answer is a failure, and so is an RSA ciphertext of a wrong length that is taken: implicit rejection hides the padding, and the length is no secret.

## A right end result after a wrong step

Some tests need several steps. If the module answers one of them against the standard, the test
tries another way and still checks the end result. Such a test is a deviation (`xfailed` in the
files), also when the end result is right: a program that follows the standard would stop at that
step. The report names the step, and all tests with the same step are one cause. Examples:

- The nonce of ChaCha20-Poly1305 in bytes. `ulNonceLen` is the "length of nonce in bits". Many
  modules count bytes and refuse 96. The tests then send 12, and check the ciphertext as usual. A
  module that takes 96 as bytes and reads them all fails in `test_length_of_the_nonce_counts_bits`.
- A module that says it follows v3.2, but refuses `CK_GCM_WRAP_PARAMS` or `CK_CCM_WRAP_PARAMS` and
  wants the older structure.
- A refused clean-up: the module does not destroy an object that it made for the test.
- A refused request for genuine data, such as a tag to cut short, that the token offers.

If the standard allows the answer or leaves it open, the test passes and has a note.

## Draft of PKCS #11 3.3

The next version of the standard is not published yet, but some modules have parts of it. These parts are found and tested like all others, without an option:

- KMAC, and SHAKE with an output of any length (`C_DigestXofInit` and the functions after it),
- FrodoKEM and eFrodoKEM, all 12 parameter sets,
- composite keys: ML-KEM or ML-DSA together with RSA or an elliptic curve,
- two more key derivations for IKEv2,
- functions that do start and operation in one call, such as `C_EncryptAtomic` and `C_FindObjectsAtomic`,
- the flags and the list of parameter sets that a mechanism object has.

For the keys of SSH the draft has no number yet, so [you name it](configuration.md#vendor-range-mechanisms-kmac-ssh-sm3-sm4). `C_VerifyRecoverAtomic` has no test yet, because the draft gives it no place for the recovered data.

What these results mean:

- A wrong result, a crash or an undefined code is a failure.
- Any other difference from the draft is a deviation, because the draft can still change.
- What an algorithm itself asks for is no question of the draft: a FrodoKEM or composite key has to agree with the published algorithm.
- A module that follows v3.2 gets no remark for a rule of the draft.
- A module can use a number of the draft for something else. Then its flags do not fit, and the tests are skipped with `the module uses its number ... for another mechanism`.

The numbers are from [the OASIS repository, state of 18 November 2026](https://github.com/oasis-tcs/pkcs11/tree/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6). The new functions are found by their exported names, because the draft does not agree with itself about their place in the function list.

## Keys that a module makes only with a label or on the token

The tests ask for a session key without a name. Some modules refuse that, but take the same template with `CKA_LABEL`, or with `CKA_TOKEN=TRUE` as well. The tests that need a key only as a means then use such a key, and a note says so. Tests about sessions, logins, templates or access rights try the label at most. A key on the token is destroyed after the test. If a run is aborted, `pkcs11-check cleanup` finds it.

Some modules allow one use for each key pair and refuse a pair that signs and decrypts. A test that only signs then asks for a pair that only signs. A test that reads attributes or searches for a pair takes one with any use. A note names the use.

Both attributes have a default in the standard: no label, and a session object. So a module that insists on them deviates. `test_template_forms.py` says so once for each way to a key, with the template that the module takes:

```text
C_GenerateKey with CKM_AES_KEY_GEN: a session key without a label is refused with CKR_ARGUMENTS_BAD, but taken with CKA_LABEL
```

The end of the run lists the other templates that its tests used, and `provisioning.json` has them under `other_form`. [`profile`](profile.md) names them among the permitted choices.

## CKR_GENERAL_ERROR for a refusal

PKCS#11 keeps `CKR_GENERAL_ERROR` for an error that nobody can recover from, so a client may give up the token. A wrong length, parameter or key has a code of its own. So a test that wants a refusal and gets this code is a deviation (`nonspec_reject`), also where the test itself does not look at the code. If the test has another result already, or if a probe process made the call, there is a `not_recommended` note instead: many probes break the rules for a caller on purpose, and the standard says nothing about the answer then.

## Notes that name a client

A compliance note or a deviation that starts with "Client compatibility" names a client, such as OpenSSL with pkcs11-provider or NSS, that cannot go on after an answer of the module. Where no known client uses the mechanism, it describes the kind of client instead. A note alone is no violation: the standard allows the answer and the test passes. Read it as "this client will not work with this module" and decide whether that client matters to you. Wrong output or a lost operation in the same test is a failure for every client.

## HKDF inventories and input-specific checks

Listing `CKM_HKDF_DATA` is not a derivation. The generic RFC 5869
extract-and-expand check in `test_hkdf_data_kat.py` uses its own info value.
The five `TestHKDFDataKAT::test_hkdf_info` cases instead hold the public
32-byte input, SHA-256 expand-only operation, no salt, 12-byte output
and session templates fixed. There is no token-storage fallback.

* `oasis-iv` and `oasis-quic-iv` use the 9- and 14-byte literals from
  [PKCS #11 Profiles v3.2 OS §5.6 item 7](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/pkcs11-profiles-v3.2-os.html#_Toc234413186).
  These cases require an observed HKDF TLS Token claim. The rule concerns
  rejection **because of** the info value. A refusal by itself does not
  establish that cause.
* `ietf-tls13-iv`, `ietf-quic-v1-iv` and `ietf-quic-v2-iv` use the 12-,
  17- and 19-byte encodings in [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8448.html#section-3),
  [QUIC v1](https://www.rfc-editor.org/rfc/rfc9001.html#appendix-A.1) and
  [QUIC v2](https://www.rfc-editor.org/rfc/rfc9369.html#appendix-A.1).
  These are independent interoperability observations, not required
  profile literals or end-to-end protocol tests. The expected results
  are for this fixture, not the RFCs' original secrets.

In `report.jsonl`, use each **call** record's
`pkcs11_hkdf_info_v1` user property. It names the case, role, public
info bytes and advertised profile state. An unreadable ID without a
positive claim is `unknown`, not evidence of absence. A missing row
(including preflight deselection) does not establish support or refusal.
`stage` identifies the last phase entered; `derive_rv` is null without
a confirmed return. Even a zero return does not establish comparison.
`matched` is null before comparison, false for an actual byte mismatch
and true for a match. Always retain the test verdict and cleanup
diagnostics alongside this raw evidence.

## What `--ckr-strict` changes

`pkcs11-check test --ckr-strict ...` (or pytest with `--ckr-strict`) only
changes the judgment of checks that hand the flag to the CKR table
assertion. It turns no other deviation into a failure, selects no extra tests,
and certifies no provider.

Concretely, a table row can judge `CKR_FUNCTION_FAILED` where the spec
prefers `CKR_MECHANISM_INVALID` as a deviation by default (`nonspec_reject`)
and FAIL in strict mode (`self_contradiction`): one observed return code,
two judgments, both worth reviewing. Other checks judge for themselves,
and a table entry may allow success or record leniency in both modes.

Record the checker version and whether strict mode was on, not a command
line holding credentials. A classification's `detail.ckr_mode`, when
present, describes that occurrence only; its absence does not prove the
default mode. Keep each run's raw log beside its summary in a fresh
directory.

## `crash_limited` and incomplete coverage

When a module crashes repeatedly in one file, the runner abandons that file's remaining tests after `--max-crashes-per-file` (default 10) and records them as `crash_limited` (a skipped-class outcome counted in `total`). `summary.incomplete` is then true and the report shows an INCOMPLETE COVERAGE banner. These tests' true outcome is unknown - re-run to probe them.

**Resume caveat:** resume is continuation-only: it skips every target already attempted in the
saved state, including `crash_limited`, crashed, timed-out, failed, and incomplete targets. Start
a fresh run without `--resume` to clear the prior generation and re-probe any of them.

## A process that was killed from outside

A fault of a module never ends a process with SIGKILL (9) or SIGTERM (15): something else sent the
signal. For SIGKILL that is nearly always the system, because memory ran out. For SIGTERM it is an
operator, a CI system or a guard against low memory. The runner cannot see who sent it, so the text
gives this only as the usual cause.

Such a process is no crash of the module, but the run is not good either. The finding is a `fail`
with the reason `probe_incomplete` and names the test, or the call that a probe made. The status in
`results.json` stays `crashed`, with the return code of the signal, and the exit code is `1`. If the
test that was running has no result when it runs alone either, `summary.incomplete` is true.

Look at the call before you look at the machine: a test with a huge length can make a module ask
for that much memory. If the finding does not come back in a fresh run, memory was short for another
reason. Kills do not use up `--max-crashes-per-file`; they have a limit of the same size of their
own. All other signals, such as SIGSEGV and SIGABRT, are crashes as before.

## A write-protected token

A token that refuses a read/write session with `CKR_TOKEN_WRITE_PROTECTED` is tested in read-only
sessions. These usually allow session objects, so most tests run as usual. Tests that need token
objects, a read/write session, a PIN change or `C_InitToken` are skipped; the reason starts with
"the token is write-protected" and names the refused call. `doctor` says so
before a run. The end of a run, the JUnit file and `pkcs11-check-report` give the number of skipped
tests. Use a writable token to test the rest. The standard also allows a token to be protected against
any new object. If it refuses session objects with `CKR_TOKEN_WRITE_PROTECTED` from the start, most tests
that need one are skipped as well. `profile --disposable` and `test_finalize_live_threads.py` still
report this refusal as a failure.

Only that code has this effect. Any other refusal of a read/write session is a finding, as on every
token. These stay findings on a write-protected token as well: a write that is accepted in a
read-only session, a session object that is refused with another code or after the token made one, and
a write that is answered with a device error or an undefined code. If `CKF_WRITE_PROTECTED` is not set in the token info, the skip reason says that.

## A token that needs a login, and no PIN

Without a user PIN nothing logs in. If the token sets `CKF_LOGIN_REQUIRED`, `test` says so once
before the run, and `doctor` too. Everything that works without a login is tested and counts. A test
that ends because the module answered `CKR_USER_NOT_LOGGED_IN` is skipped; the reason starts with
"no user PIN is configured" and names the refused call. Set `P11TEST_PIN` to run the rest.

A module must not do something without a login at one time and want a login for the same request at
another. Such a test fails, also if the other answer came in another file, worker or shard, and
whichever came first. The same request means: the same function and mechanism, keys of the same type,
size and use, the same templates, and the same login flags of the token. Not compared are templates
that a test builds by hand in memory, copies and changes of objects that the call layer did not see
being made, and what comes later in a plain `pytest` run.

`CKR_USER_NOT_LOGGED_IN` stays a finding when any of these is true: a PIN is configured, the token
does not set `CKF_LOGIN_REQUIRED`, the module did the same without a login at another time,
somebody was logged in during the test, the standard does not
list this code for the function (`C_FindObjectsInit`, for example), or the test is about the login
state itself (marker `login_state`).

## A token that needs no login

PKCS#11 v3.2 describes `CKF_LOGIN_REQUIRED` as "True if there are some cryptographic functions that a
user MUST be logged in to perform". A token that does not set it says that nobody has to log in, and
some software tokens work like that on purpose. The standard also says of `CKA_PRIVATE` that a user
may not access such an object "until the user has been authenticated to the token". A token without
the flag has no such moment: everybody counts as authenticated.

So a test of what a session without a login must not see or do is skipped if a token without the
flag allows it. The reason starts with "the token needs no login (CKF_LOGIN_REQUIRED not set)". If
the token refuses it all the same, the test passes. With the flag, the same behavior is a failure.

Two things are still reported for a token without the flag. A user PIN that is set
(`CKF_USER_PIN_INITIALIZED`) has to be checked: a wrong one that is accepted is a failure. And if
such a token shows private objects to a session without a login, one test gives a deviation
that says so, because the PIN protects nothing then.

A refused `C_Logout` leaves the user logged in. A test about a session without a login ends there
with that refusal, and says nothing about the session. If `C_Logout` returns `CKR_OK` and
`C_GetSessionInfo` still shows a login, on a token that sets the flag, `C_Logout` gets the failure.

## `hollow_coverage` - green that did not actually run the operation

`quality.json` carries a `hollow_coverage` list flagging operations whose passing tests did not productively invoke them. For each operation a test declared (via `set_mechanism`), the oracle compares the number of passing tests claiming it against the number of productive (`CKR_OK`) invocations of that operation's function family; a large claimed-pass population with a near-zero ratio means most of those green passes never actually ran the operation. This catches the class of bug where, e.g., `C_Sign` executed only once across thousands of green "sign" tests - the green was hollow. It is a run-quality signal for triage (a `HOLLOW COVERAGE` line in `data_quality_warnings`), not a per-test verdict or a provider-bug accusation; the counts name the operation so a human can adjudicate.
