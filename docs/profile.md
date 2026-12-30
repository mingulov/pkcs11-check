# Provider Behavior Profile

A profile shows what a PKCS#11 module does with each mechanism: which results
are right, wrong or refused, and with which return code. It measures. `pkcs11-check
test` judges. A profile sends no forged signatures and no changed ciphertexts:
only `pkcs11-check test` checks that the module rejects them.

## Start here

**1. A first look.** It takes seconds, needs no PIN and creates nothing:

```sh
pkcs11-check profile --quick --module /path/to/module.so --slot 0 --pin '' \
  --run-dir first-look
```

**2. The full profile.** Use a test token. `--disposable` lets the profile create
session objects, which most mechanisms need. It writes no token objects and never
uses the SO PIN. Set the user PIN in `P11TEST_PIN`:

```sh
pkcs11-check profile --disposable --module /path/to/module.so --slot 0 \
  --run-dir my-module
```

Most software modules need one to three minutes. The run ends with its result, for
example:

```text
Pairs of a mechanism and an operation: 206 measured, 180 right by an independent check, 1 right by a weaker check only, 1 wrong, 26 refused or rejected
Wrong results
  CKM_AES_CBC CKF_WRAP: 1 wrong, 0 right
    testcases/characterization_disposable/probe_key_transport.py::test_classic_aes_transport[wrap-cbc]
```

An independent check compares with a published answer or a calculation outside the
module. A weaker one uses the module itself, for example to decrypt what it
encrypted, or looks only at properties of the result. One pair can be
in several groups, because several cases measure it.

**3. Read all of it**, without the module:

```sh
pkcs11-check-report profile --summary --report my-module
```

**4. Compare** two versions, two modules or two configurations:

```sh
pkcs11-check-report profile --differences --report old=old-run --report new=new-run
```

A wrong result and a refusal are measurements, so they do not change the exit code.
Exit 1 means that at least one case did not finish its measurement: an
unexpected error, a crash or a timeout. The other cases are still in the report.

The [reader's guide](characterization-reporter.md) explains each part of the text and
of the JSON output, and how to
[check only the operations that your application needs](characterization-reporter.md#check-the-operations-that-your-application-needs).
The rest of this page has the details of a run.

## Choose what to measure

Use `pkcs11-check info` for the module's reported inventory,
`pkcs11-check profile` to measure selected behavior, and `pkcs11-check test`
for conformance and regression tests. These are separate commands. Profile uses the
existing native runner; it does not change ordinary `test` selection or its
verdict. `--quick` is a fixed sample, not a different kind of evidence.

The Provider Behavior Profile is a descriptive report for one run.
[PKCS #11 Profiles Version 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/pkcs11-profiles-v3.2-os.html)
defines requirements for providers and consumers. A token advertises a
profile through `CKO_PROFILE` and `CKA_PROFILE_ID`. Record that claim
separately from observed behavior and from checks of individual requirements.

Preview public, read-only measurements without loading a provider:

```sh
pkcs11-check profile --list
pkcs11-check profile --quick --list
pkcs11-check profile --full --list
pkcs11-check profile --list \
  --target testcases/characterization/probe_public_digest.py \
  --ignore testcases/characterization/probe_public_digest.py::test_sha256_abc_stream_1_2
```

`--full` explicitly spells the default for the chosen scope. Without
`--disposable`, that is the full eligible read-only roster. An implicit
selection puts one case per file first, alternating
read-only and optional disposable files if both are selected. It puts a
representative of each selected recipe before additional variants of a
recipe. `--list` shows that precedence. The same native worker isolation and
budget apply; early dispatch is not a guarantee of how many cases fit.

`--target` accepts exact dedicated files or node IDs, including those printed
by `--list`. Repeat it to select several. `--ignore` subtracts an exact file or
node; `--match` intersects with the native pytest keyword expression. None
adds unrelated cases. If the selection covers an entire file, one test process
runs all its cases, each with a session of its own. A case that is not in
`case-nodeids.txt` does not run, even if the file has changed in the meantime.
If a case crashes or hangs, the other cases of its file still run, and that case
runs once more alone. With `--isolation file` they do not.
Use `--isolation test` for a process of its own for each case; that takes much
longer. A budget and a part of a file also give each case its own process.
`--login once` lets the cases of a process share one login. That saves much time
where a login is slow. One more session stays open and keeps the login. Each case
still has a session of its own, and it goes without a login only if the module
says that this session is logged in; else it logs in as usual.
`--isolation none` runs all cases in one process. Use it where Python needs a long
time to start, for example in an emulated machine. If a case crashes there, the cases
after it have no result, and `--timeout` cannot end a call that hangs. This mode needs `--run-dir` and works without `--budget`.

`pkcs11-check profile --disposable --list` adds session-object candidates to
the listing. It does not admit them or measure anything. `--quick` selects a
representative subset of the chosen scope, rather than a different objective.
With disposable selection it adds a case each for AES-GCM encrypt/decrypt,
CTS recognition, public HMAC, signature creation and verification, session
key generation, derive, wrap and unwrap. These samples do not imply broader
mechanism support.

To take a small first measurement on an authorized, already configured module,
select the intended token index. Explicit empty `--pin ''` keeps this example
public even if a USER PIN is configured elsewhere:

```sh
pkcs11-check profile --quick --module /path/to/authorized-test-module.so \
  --slot 0 --pin '' --run-dir new-profile-run
pkcs11-check-report profile --report new-profile-run/report.jsonl \
  --results-json new-profile-run/results.json \
  --selection new-profile-run/profile-selection.json
```

If the capability census cannot establish the selected token, Profile may retain
explicitly selected public metadata in a separate, credential-free process.
After a confirmed USER refusal it may inspect only that same selected slot.
It does not retry the PIN, open a session or run a test case on that path.
This fallback does not run after a crash, timeout or unknown process failure.
The offline report labels these records as discovery, not passed cases; the
original failure and exit status remain authoritative.

If no results summary exists, read the retained stream and its selection:

```sh
pkcs11-check-report profile --report new-profile-run/report.jsonl \
  --selection new-profile-run/profile-selection.json
```


Omit `--quick` to select the full eligible read-only roster. Keep the report
and summary from the same run; the reporter displays a supplied summary as
an independent diagnostic, not as proof that it is bound to the raw log.
`--selection` is optional and needs the sibling `case-nodeids.txt`; it adds
case-level coverage only if the plan binds the exact raw report bytes.

Only on an already configured, authorized **disposable** target, the operator
can add the session-object cases to the read-only roster:

```sh
pkcs11-check profile --module /path/to/authorized-disposable-module.so --slot 0 \
  --interface 2.40 --disposable --run-dir new-disposable-profile
```

Select the verified present-token slot **index**; the directory must not
exist. A run selecting session-object cases requires explicit `--slot`.
The opt-in is the operator's assertion of authorization
and disposable configuration, not a tool verification of the device, token,
provider dependencies, configuration or sandbox. A private transient receipt
pins module path and bytes, slot index, requested interface and session-object
scope; the list of planned cases separately restricts the run. Receipt removal is
best effort; do not reuse a receipt left by an interrupted run. The added
cases create and use only case-owned public session objects, and can record
refusal as measured behavior. If a module answers `CKR_SESSION_READ_ONLY` for
such a session object, the case continues in an additional read/write session,
and its measurements say `observed_rw`. If a module refuses the template of such an object
with `CKR_ARGUMENTS_BAD` or `CKR_TEMPLATE_INCOMPLETE`, it gets the same one with a label. If it takes that,
its measurements have the first answer as `unlabelled_ckr`. No case makes an object on the
token. If a module makes no session object at all, the choices say for each call "Session objects
from C_GenerateKeyPair: refused with ...". If a module has no usable mechanism list or no
`C_GetMechanismInfo`, a case tries its operation, and the answer of the module is the
measurement. Profiling never provisions a module or token
or runs external provisioning/recovery.

If no USER PIN is configured, Profile requests a public read-only serial session
and does not log in. The session-state probe measures the state the provider
actually returns; other public probes do not independently verify it. When a
USER PIN is configured, Profile uses the usual precedence:
`--pin` over `P11TEST_PIN` over `pin` in `pkcs11_check.toml`. Prefer existing
configuration to putting a PIN on your shell command line. The selected
cases then use fresh read-only serial USER sessions; a verified USER state
is identified in their observations. SO PIN is never used. A refused login
preflight starts no cases. A failed or unverified setup in an authenticated
native worker stops later units without assigning them a behavior result, and
the later cases of the same worker do not try the login again. If the module refuses
a call before `C_Login`, such as `C_OpenSession`, only that case fails. The error names
the function and its answer, and the other cases go on.
On a disposable target, a module that worked before and now cannot open a session is
initialized again before the login of the next case.
With `--disposable`, a module that reports the session wrongly (as read/write, as
logged in or not logged in, with a slot that does not exist, or without
`C_GetSessionInfo`) is measured all the same; only another slot of the module than the
selected one stops the profile. The session-state probe
records what the module reported.
Login may be token-wide; use an authorized test token without unrelated
concurrent sessions. Planned read-only shards remain public-only.

The normal runner and configured isolation handle tests; file isolation is
not a security sandbox. `--timeout` is a **per-test** timeout. An optional
`--budget 300` caps dispatch and supervised native worker wait against one
monotonic allowance, starting before profile selection. With no budget the
full selected roster has no aggregate limit. Existing native preflight,
authoritative collection, process cleanup and reporting can overrun the
allowance; it is not a hard wall-clock limit or a five-minute coverage claim.
A budget-limited active worker can leave native timeout/partial evidence,
which does not diagnose the provider or record a separate cause if the last
worker timed out. If planned native units could not start, the run exits
nonzero and the native summary marks incomplete with an `execution_limit`
count. Unstarted measurements have no provider outcome.

The new run directory records a *planned* selection (`case-nodeids.txt`,
`profile-selection.json`), and the unchanged artifacts the native runner
managed to write (`report.jsonl`, `results.json`, and state/policy if present).
A plan is not evidence that a case ran. The CLI warns when exact planned identities
have no matching native phase record; that is not evidence of non-support.
Preserve raw evidence privately even on a nonzero native exit. The separate
`pkcs11-check-report` command reads saved
reports without a provider; see the [reporter guide](characterization-reporter.md).
To ask a report only about the operations that your application needs, see
[requirements](characterization-reporter.md#check-the-operations-that-your-application-needs).
A measured mismatch or refusal is distinct from whether the test collected
its evidence successfully. Missing or partial evidence is unknown.

## Public discovery and field evidence

The library, slot, token and mechanism inventory cases do not open a
session or log in. Slot and token reads use only a confirmed position in
the ordered **present-token** list. The numeric provider ID is never
interchangeable with `--slot`. If that position cannot be established or
has changed, the dependent reads do not retarget another token. The
session-info case still needs a verified session and records slot
consistency rather than the numeric slot ID. An extra-session close
requires a distinct, established handle.

Add `--all-slots` to an inventory run to include a separate list of all
slot positions and the positions that could be matched to the observed
present-token list. The default examines only the present-token scope.
Extra positions are read-only aliases (bounded in the report); they never
cause a token selection, login, mechanism call, or object access on another
token. The two lists are sampled separately, not atomically.

Saved field receipts distinguish an unwritten value from an observed
zero, a value that varies, an unexpected fixed-field difference, and a
refused read. There are at most two read-only requests per metadata case.
The second request cannot retry authentication or an operation that changes
state. Two agreeing reads qualify a field for the stable legacy projection.
A refusal on the second request does not erase the first sample. Session
maximum zero (effectively infinite), an active count of zero, and an
unavailable count are separate observations. Clock data is reported only
as a format result where the clock flag is known, never as the token time.
Counts and free memory are readable but are not changes in behavior by
themselves.

```sh
pkcs11-check-report profile --report new-profile-run/report.jsonl --summary
pkcs11-check-report profile --report new-profile-run/report.jsonl --metadata-details
pkcs11-check-report profile --report new-profile-run/report.jsonl --json
```

To see what changed between two versions of a module, use
[`--differences`](characterization-reporter.md#compare-two-versions-of-a-module)
with one profile of each.

Per-field evidence is under `profiles[LABEL].attempts[*].field_evidence`.
Each valid sample has an exact CKR and an allowlisted set of proven or
cross-confirmed values. Availability and compatibility summaries are not
provider certification or operation support. Earlier artifacts cannot
establish field-level write provenance and are displayed without this
section. Standalone call receipts in an unbound merge cannot establish an
attempt or correlated cleanup.

Portable field receipts omit manufacturer and model strings, token labels,
serials, pointer and handle values, raw slot IDs, provider paths, and
credentials. The module file digest in the inventory identifies code, not
a token. Share the offline projection after reviewing it, not the native
working directory as a redaction guarantee.

## What the selected slot advertises

Both the default and quick selections include
`characterization/probe_inventory.py::test_selected_slot_inventory`.
For a narrower run, pass that target explicitly alongside the operation
targets. To avoid a full walk of a remote token's metadata, use
`--ignore characterization/probe_inventory.py`.

The inventory probe checks the numeric list twice after the count query.
A stable list includes every reported ID, even duplicates, aliases and
unknown vendor mechanisms. The probe calls `C_GetMechanismInfo` up to twice
per distinct ID and retains the CKRs, stable flags and unconverted key size
fields. Changing or unwritten fields are separate from stable facts; a bounded sample may still be useful. The probe never invokes
a vendor operation based on its ID. It records the selected slot index,
requested and negotiated interface, inspected function table entries, NULL
slots, available functions and a file digest and size where available. The report
names the NULL slots as a deviation from the standard.
A callable entry can still return a refusal.

In the offline JSON, `profiles[LABEL].inventories` preserves each snapshot
with its source line, native segment, case and collection state. The file
digest identifies the configured module file at read time. Slot indices
are local to that invocation. Neither identifies a physical device.
The native log saves a checkpoint after the list and around each metadata
request. An interrupted run can preserve a prefix under `binding=checkpoint`.
A pending ID identifies the next scheduled read. It proves neither entry
into provider code nor a returned CKR.
A merged log without trusted boundaries can supply a self-contained
`call-only` snapshot, with no phase or checkpoint join. Earlier logs
can lack snapshots entirely. A missing list leaves advertisement unknown.

Cross-report mechanism IDs use the [published PKCS #11 v3.2 registry](https://github.com/oasis-tcs/pkcs11/blob/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6/published/3-02/pkcs11t.h).
The raw bindings also recognize the mechanism IDs of the draft in the
[TC working materials for v3.3](https://github.com/oasis-tcs/pkcs11/blob/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6/working/identifier_db/raw_ids.db).
They retain their numeric IDs and display the documented draft names in a
separate `namespace` field, local to each report label. Neither spelling nor
numeric equality pairs these cases across reports. This label does not prove
that the provider implements the draft ABI or that an operation was attempted.

## What the module reports about validations

A successful call does not say whether the module counts the service as part of
a validation, such as one for FIPS 140-3. PKCS #11 v3.2 has two places for
that: flags of the last completed operation in a session, and flags of an
object. `CKO_VALIDATION` objects say which validation a flag bit means.

```sh
pkcs11-check profile --module /path/to/authorized-disposable-module.so --slot 0 \
  --disposable --target characterization/probe_validation.py \
  --target characterization_disposable/probe_validation_indicators.py \
  --run-dir new-validation-run
pkcs11-check-report profile --report new-validation-run/report.jsonl --summary
```

`probe_validation.py` is read-only and also part of the full read-only roster.
It lists the validation objects and asks for the indicator right after a known
SHA-256 digest, in one call and in parts. The other file does the same for key
generation, import, derivation, wrap and unwrap with its own session keys. AES
key wrap and DES3-ECB wrap use the same target key, so their indicators can be
compared where the module offers both. The `generated-` cases are for modules
that refuse the import of a plain key.

The indicator is asked only after a completed call. After a refused call the
answer would belong to an earlier operation. A failed question leaves the
result of the operation as it was.

Some NSS builds have an own way, the interface `Vendor NSS FIPS Interface`. If
the interface list of a module has an entry with this name and major version 1,
it is asked too. This works also without the standard function. Both answers are
kept, because they do not mean the same: the standard flags name validations by
bits, the NSS status is one yes or no.

These are observations, and no test fails because of them:

```text
Validation indicators, as the module reports them. They are no certificate and do not change the result of an operation.
  validation 1: flag 0x1, type software, authority NIST CMVP, level 1, version 3.0, module id "Example module, unvalidated", certificate identifier "", ...
  C_GenerateKey CKM_AES_KEY_GEN: CKR_OK; last operation: flags 0x0, validation 1 not indicated; new object: flags 0x1, validation 1 indicated
  C_WrapKey CKM_AES_KEY_WRAP: CKR_OK; last operation: flags 0x0, validation 1 not indicated
```

A set flag means that the module indicates this validation. It does not show
that the module, the token or a connection is validated. The example names an
authority but has no certificate. Read the certificate identifier and ask the
authority. `pkcs11-check test --marker fips` checks what the standard requires
of these flags, see [commands](commands.md#checks-about-validations-fips).

## Digest, cipher and MAC coverage

In the full read-only roster, `probe_digest_families.py` measures MD5, SHA-1,
RIPEMD-160, SHA-512/224, SHA-512/256 and the 160-, 256-, 384- and 512-bit
BLAKE2b digests. Each case checks a fixed answer for `abc`, sent in one
call or split into `a` and `bc`. The BLAKE2b sizes select different hash
parameters. The quick roster stays fixed.

With `--disposable`, `probe_symmetric.py` checks each direction separately.

| Measurements | Public inputs and checks |
| --- | --- |
| AES OFB, CFB1/8/64/128, XTS, Camellia, ARIA, DES and triple DES | Known plaintext and ciphertext for each selected mode. XTS reports the whole key width. |
| ChaCha20 | The 96-bit nonce and counter 1 give the ciphertext portion of a public ChaCha20-Poly1305 vector. |
| MAC, CMAC and GENERAL forms | The caller supplies the requested truncation in GENERAL cases. Verify receives the external answer, even when the provider cannot sign. |
| AES-GMAC and Poly1305 | Host references, with distinct GMAC cases for a GCM parameter structure and IV bytes. |

For CBC-PAD encryption, separate cases offer the exact expected length
and a whole block more. Each compares only the bytes returned by its own
data call. A short-buffer response retains its requested size, with a
separate bounded completion call to release the operation.

These measurements describe interoperability on the supplied inputs. Legacy
algorithms are included to describe existing modules. A listing, an import
refusal and a checked output answer three different questions.

## RSA interoperability

With `--disposable`, select `--target characterization_disposable/probe_rsa.py`
for RSA-2048 measurements. Most cases import the required half of a fresh
host-generated test key into a session object. Three legacy verification
cases instead import a bundled public key and use its fixed positive
signatures; no private key is in the bundle. Signing checks the actual
signature against the host public key. Verification receives either a
host-generated or a fixed signature. Separate
cases cover combined hashing, caller-supplied DigestInfo, full-width encoded
blocks, PSS parameters and legacy signatures. Recovery calls require both
the corresponding capability flag and the negotiated entry points.

PKCS v1.5 and OAEP encryption results are decrypted on the host. Decryption
uses independently produced ciphertext. OAEP cases record the hash, MGF
hash, label length and pointer presence. Raw X.509 cases compare entire
modulus-width blocks, including leading zero bytes. The raw and legacy forms
are interoperability fixtures only.

## Select a key workflow

All files below are under `characterization_disposable/`. Use the same
`--target` option as for RSA. To see the exact recipes in your installed
wheel before loading any module, for example:

```sh
pkcs11-check profile --disposable --full --list \
  --target characterization_disposable/probe_key_agreement.py
```

| File | What to compare in the saved observations |
| --- | --- |
| `probe_object_lifecycle.py` | Compare the original with its copy after changing only the copy's label, then check a public AES result with each object. Raw labels, handles and key bytes are not reported. |
| `probe_key_generation.py` | Distinguish the return from generation, delivered public metadata and subsequent use. An encrypt/decrypt or sign/verify check with a fresh generated key is a same-provider round trip. The HOTP case checks generation and public metadata only, not issuance or validation of a code. |
| `probe_domain_parameter_generation.py` | Compare the owned domain object's class, type and requested bit widths after generation. These public metadata observations do not test the generated parameters' cryptographic quality. |
| `probe_derivation_workflows.py`, `probe_key_agreement.py` | On a successful derivation, a separate AES operation uses the returned nonextractable key. Its output is compared with a reference calculated by the host. A refusal of AES does not change the earlier derivation CKR. For HKDF, more cases try a shorter and a longer base key and one of type `CKK_HKDF` and `CKK_AES`; the choices of the summary say which of them the module takes. |
| `probe_generated_x942.py` | Check generated finite-field DH pairs with the fixed RFC 5114 X9.42 and RFC 3526 PKCS DH groups. Generation, confirmed public integer, derive and AES effect are separate; the case-owned private half remains opaque. The host implementation is needed for the final effect check. |
| `probe_montgomery_generation.py` | Generate an X25519 or X448 session pair. A host uses the confirmed public half and a published peer fixture to check the derived key's AES effect; the private half and the derived key are not read. |
| `probe_ike_derivations.py` | Compare bounded IKEv1/v2 PRF forms with fixed public inputs via the derived key's AES effect. These calls do not negotiate a connection. |
| `probe_tls_master_dh.py`, `probe_tls_master_version.py` | Start from fixed public pre-master input. A master derivation, a public version output where applicable, the exporter return and the AES check have distinct meanings. This does not establish a DH exchange or open a TLS connection. |
| `probe_public_derived_output.py` | With fixed public HKDF data or a published Ed25519 test fixture, distinguish the derive return, delivered public object identity, and a known-answer output. Only a fresh, confirmed public data object or public point is compared. The private input and any unproved output are not read or exported. |
| `probe_encrypt_data_derivations.py` | On a fixed public ECB or CBC input, check the derived key through a separate AES operation. Keep the primary derive return if the follow-up cannot run. |
| `probe_ordinary_aead_transport.py` | On a confirmed PKCS #11 3.2 interface, measure ordinary AES-GCM/CCM `C_WrapKey` and `C_UnwrapKey` with the published appended-tag layout. A module that refuses the parameter structure of 3.2 (`CK_GCM_WRAP_PARAMS`, `CK_CCM_WRAP_PARAMS`) with `CKR_MECHANISM_PARAM_INVALID` or `CKR_ARGUMENTS_BAD` is asked once more with the one for encryption, which was used before. `wrap_parameters` names the structure of the result, and `other_parameters_ckr` is the answer to the other one. An unproved wrap buffer is not a mismatch. A successful unwrap return and the separate AES check on its opaque output are not the same observation. |
| `probe_authenticated_transport.py` | Select the actual PKCS #11 3.2 interface to exercise the separate GCM/CCM authenticated wrap and unwrap entries. Compare the returned ciphertext **and separate tag** on wrap; use an independently prepared ciphertext/tag and check the new opaque key on unwrap. These are not ordinary wrap/unwrap results. |
| `probe_key_transport.py` | Compare wrap with an independently produced result. Unwrap starts from an external positive input and checks whether the new key works. Where offered, encrypt and decrypt are separate calls, not substitutes for wrap and unwrap. `CKM_AES_KEY_WRAP_PAD` may use the padding of RFC 5649 (PKCS #11 2.40) or of PKCS #7 (3.0, to 8 or 16 bytes): each matches, and `wrap_padding` or the mode of the unwrap names the one that the module uses. If the module answers one of these forms with something else than a clean refusal, such as `CKR_GENERAL_ERROR`, the report keeps that answer as well, with the mode of the form. |
| `probe_rsa_transport.py` | Wrap a known session key and check the returned ciphertext against an independent host reference. Unwrap an externally generated positive input and check the returned key with AES. These cases are separate from RSA message encryption. |
| `probe_classical_signatures.py` | DSA, ECDSA and EdDSA: separate signature creation from verification on the exact curve, digest and input form. The EdDSA cases that check a published signature import the raw public key. If the module then calls the signature invalid, they try the DER encoded key, and `point_encoding` names the form that was used. `probe_verify.py` measures both forms separately. A host library that cannot perform the reference control leaves that case unmeasured. |
| `probe_classical_roundtrip.py` | Generated EdDSA and XEdDSA check the actual one-shot signature with the matching owned public key. An accepted signature is a same-provider result; separate fixed public vectors supply independent Verify controls. |
| `probe_cts.py` | The encryption classifier and fixed-ciphertext decryption checks report separate operations. Test distinct aligned and unaligned variant layouts for each key width; neither direction implies wrapping support. PKCS #11 allows CS1, CS2 and CS3, so the correct result of another variant than the one of a decryption case is `not_applicable`, and `cts_variant` names it. |
| `probe_pq.py`, `probe_pq_vectors.py` | Compare a generated-key round trip with an independent host check where available. Fixed public NIST vectors cover verification on every standardized SLH-DSA parameter set and representative prehash inputs. The named prehash receives the message; the generic form receives its digest. |

The PBKDF2 generation recipe uses the documented Params2 structure only on a
positively selected 3.0, 3.1 or 3.2 interface. Profile conservatively leaves
other selections unmeasured rather than guessing an ABI. This does not imply
that an older module lacks PBKDF2 or cannot implement Params2.

The JSON field `parameters.check_method` names the check planned for a
specific call. Only a completed comparison can establish a match. Output
length alone tests a public invariant, not the contents; a same-provider
round trip is not an independent verification. Older observations may
not name a method. See the [reporter guide](characterization-reporter.md)
for how refusal, partial evidence and missing cases appear in comparisons.

## AES-GCM buffers and HMAC inputs

For a focused run on an authorized disposable token, select the two families
together. Add the inventory target if you want advertisement in the same report.

```sh
pkcs11-check profile --module /path/to/authorized-disposable-module.so --slot 0 \
  --disposable --target characterization/probe_inventory.py \
  --target characterization_disposable/probe_gcm.py \
  --target characterization_disposable/probe_mac.py \
  --target characterization_disposable/probe_hmac.py --run-dir new-buffer-run
pkcs11-check-report profile --report new-buffer-run/report.jsonl \
  --selection new-buffer-run/profile-selection.json --json
```

The dedicated one-shot GCM cases use a public 32-byte message, 16 bytes of AAD
and a 128-bit tag appended to the ciphertext. Decryption receives 48 bytes.
Separate cases offer 31, 32 or 48 bytes of output space. The query case first
passes a null output pointer, then uses a fixed 48-byte allocation on success.
A reported query length of 48 followed by a verified 32-byte plaintext is
distinguishable from a refusal at capacity 32. The original fixed answers,
multipart checks and message API cases remain separate.

After `CKR_BUFFER_TOO_SMALL`, the case makes one bounded 64-byte completion
call to finish the operation. Its output is discarded. If that still leaves
an active operation and the selected interface offers cancellation, the
case cancels only the corresponding encrypt or decrypt operation. If
termination is unconfirmed, it leaves that one owned key to the enclosing
session's close rather than claiming the key was destroyed. The original
refusal, cleanup CKR, any separate cancel CKR and known lengths remain
distinct in the report.

Encryption uses 12 bytes of owned writable IV storage. Each input form records
its initial length and bit count.

| Form | Initial bytes | `ulIvLen` | `ulIvBits` |
| --- | --- | ---: | ---: |
| `caller` | Vector IV | 12 | 96 |
| `strict` | Zero-filled | 0 | 96 |
| `zeroed` | Zero-filled | 12 | 0 |
| `zeroed-bits` | Zero-filled | 12 | 96 |

Read `parameters` for the supplied capacity, tag layout and pointer presence.
The observed context preserves init, query and data facts for the stages reached.
Lengths describe the fields after the call, including on a measured refusal.
An unchanged value cannot tell whether the module wrote the same value.
`iv_changed_at_init`, `iv_changed_at_query` and `iv_changed_after_data` compare
the buffer to its initial contents. `iv_changed_on_data` compares the last two
samples. A change alone says nothing about how an IV was generated. The host
checks the actual ciphertext and tag using the observed IV in the original
buffer. A replaced pointer is never followed. An unresolved IV leaves the
check `not_applicable`. Reports omit the IV and all other payload bytes.

The original RFC 4231 case 1 input uses a 20-byte key and an 8-byte message.
Separate HMAC sign and verify cases use a digest-width key, a full or truncated
tag, and for SHA-224/256/384/512 the 131-byte key and 54-byte message of case 6.
Signing compares the returned tag to a host reference. Verification submits
the independently computed tag. A missing host digest leaves the operation
unmeasured.

## Why a digest was not attempted

A digest case is skipped, not failed, when the selected slot's mechanism list
does not contain its mechanism. Before that skip the case now records a small,
separate fact, and the report explains it:

```text
CKM_SHA256 (C_Digest): Not advertised by the selected slot. Inventory check completed. Digest not attempted. Runtime support unknown.
  2 explained non-attempt(s) (mechanism_not_advertised=2) by case; 0 recorded digest result(s); 0 match(es); 1 distinct mechanism inventory finding(s).
```

The same section appears under `--json` as an `admission` object on each
attempt. A module that advertises the mechanism but has no `C_DigestKey` entry
point is reported as advertised and not attempted, with its own reason.

Limits that keep this honest:

- It is recorded only when the mechanism list is proven. The list is read twice
  into differently prefilled buffers; both reads must report the announced
  count and hold the same entries, and the mechanism must not be among them (an
  empty list counts).
  - A refused read is an error with its original return code. So is a reply
    that cannot be a list: an absurd or inflated count, a write outside the
    declared capacity, or no slot identity. Neither produces an explanation.
  - A list that is not proven (a changed count, entries the module did not
    write, reads that disagree) skips the case with a message that claims
    neither absence nor presence, and writes no record.
  - If a proven list holds the mechanism, the case simply runs.
  - Unwritten entries are detected with two marker values below the vendor
    range that no mechanism table assigns, so a conformant list cannot contain
    them.
- It says the operation was not attempted and the mechanism was absent from
  that list. It does not say the provider cannot perform the operation, and
  it is never counted as a measurement, a match, a refusal or a pass.
- A record is accepted only from the skipped call of the exact attempt, never
  from setup, teardown, a passed or failed call, or an expected failure, and
  never next to a digest measurement or when a mechanism inventory recorded in
  the same session scope of the report contradicts it. An inventory from another
  shard or session is ignored. Rejected records are counted as invalid
  observation property values.
- A report without the record (an older report, another kind of skip, a
  filtered, unscheduled or budget-limited case) keeps its original reason and
  stays unknown; skip text is never interpreted.
- In a planned-coverage view the case stays "not measured" and names the reason.
- Other measurement skips (for example missing vectors or host prerequisites)
  are not explained by this record.

## Read-only profile files in an existing native shard plan

On equivalent **separate authorized** resources, an explicit whole-file plan
can select packaged read-only profile files rather than ordinary conformance
files. This is the existing verified native sharding path; use its corpus,
equivalence and worker-admission requirements. Do not invent the equivalence
digest. Session-object admission is not part of this planner opt-in.

```sh
# Planning refuses without a fetched corpus receipt, even for these files.
pkcs11-check fetch-data all
pkcs11-check plan-shards --module "$MODULE" --slot 0 \
  --runtime-equivalence-sha256 "$RUNTIME_SHA256" --shards 2 --whole-files \
  --profile-target testcases/characterization/probe_public_digest.py \
  --profile-target testcases/characterization/probe_public_platform.py --out plan

# Run each worker on its own equivalent resource. Set INDEX, ATTEMPT and
# RESOURCE_ID for that worker, and use a separate output directory.
pkcs11-check test --module "$MODULE" --slot 0 --pin '' --so-pin '' \
  --runtime-equivalence-sha256 "$RUNTIME_SHA256" --shard-plan plan \
  --shard-index "$INDEX" --shard-attempt-id "$ATTEMPT" \
  --shard-resource-id "$RESOURCE_ID" --isolation file --recover-mode off \
  --output json --output-file "shard-${INDEX}/results.json"

pkcs11-check merge-shards --plan plan --output merged shard-0 shard-1
```

Normal disabled-baseline and sharding checks still apply; `--match` can narrow
case membership. Profile plans reject mixed or disposable rosters and explicit
nonempty worker PINs. The dedicated planner and worker suppress inherited
PIN/SO settings and pass explicit empty values to pytest so they do not borrow
credentials from configuration. With zero `--profile-target` flags the
planner retains its ordinary discovery. Keep the plan and original shard directories as well as
the separate merge. A missing shard is incomplete even if the native merge
can produce partial artifacts; foreign or duplicate inputs are refused.

### Sample: one of two planned shards is missing

This output is from a real run on SoftHSM2 with two planned shards, run
as above with only shard 0 executed. The planner put the two
digest cases on shard 0 and the five platform cases on shard 1. Shard
1's directory was not supplied to the merge. Paths are shortened.

```text
$ pkcs11-check merge-shards --plan plan shard-0 --output merged
Merged planned 1 shard(s) (missing=[1]) -> merged  total=2 passed=2 failed=0
crashed=0 timeout=0 xfailed=0 xpassed=0 skipped=0 error=0 crash_limited=0
incomplete=True
$ echo $?
1
```

The merge exits 1 and still publishes `merged/`. In
`merged/results.json`, `summary.incomplete` is `true`, and
`shards.plan` names the missing work. The five cases of shard 1 are
absent, not passed:

```json
"missing_shard_ids": [1],
"missing_nodeids": [
  "characterization/probe_public_platform.py::test_function_status",
  "characterization/probe_public_platform.py::test_library_version",
  "characterization/probe_public_platform.py::test_second_public_session",
  "characterization/probe_public_platform.py::test_slot_metadata",
  "characterization/probe_public_platform.py::test_token_metadata"
]
```

Read the partial result with `--merged`, which treats the reports as merged
without verified shard offsets, so it shows recorded calls and does not join
attempt phases:

```text
$ pkcs11-check-report profile --report merged/report.jsonl \
    --results-json merged/results.json --merged
Provider Behavior Profile
Saved native evidence only. Collection status is not a behavior result.
Selection coverage, including held, excluded and unscheduled cases: unknown without a run-bound plan.

profile:
Native report SHA-256 <digest>: 2 call receipt(s), attempts unbound
2 recorded call row(s); attempt phases not joined.
Observed call receipts: match=2
Shard boundaries unbound: showing recorded calls without joining their phases.
Native results summary reports incomplete (binding unverified).
```

The profile does not list the five missing cases; only `results.json`
says they are missing. Treat a missing shard as incomplete evidence, never as
a pass.
