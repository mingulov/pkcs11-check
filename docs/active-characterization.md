# Characterize a local software module

Start with a trusted software provider on a disposable Linux test machine:

```sh
pkcs11-check characterize --module /path/to/provider.so
```

This first command is **passive with respect to token operations**. The module is loaded in a constrained child, which may call initialization, inventory and finalization. It does not open a session, log in, enumerate objects or call a cryptographic operation. A shared library is executable code: do not use an untrusted library, production device, remote HSM or private token store. The prototype backend targets compatible x86-64 glibc Linux with bubblewrap, libseccomp and system Python 3.12 or later. Unsupported confinement fails closed; no unsandboxed fallback.

Default text names up to six advertised examples and shows up to three recorded mechanism-info queries, including non-OK or missing returns first. The exact counts include undisplayed rows; `--inventory` shows the full data. An advertised ID, a reported flag and a demonstrated operation are separate claims.

The first useful question is not “is this a conformant token?” It is “what did this particular configuration advertise, and which of my workflows actually finished with the expected output?” `--output json` preserves inventory and each operation separately. A list can be **unknown** (initialization or inventory failed), **known empty**, or nonempty. None of these proves an application operation succeeds. No score or certification is produced.

To try the same interface **without a provider**, from a checkout:

```sh
pkcs11-check characterize --recover-journal examples/active/synthetic.journal.jsonl \
  --mechanism CKM_SHA256 --mechanism CKM_AES_CTS
```

This bundled journal is explicitly synthetic. It illustrates the difference between
an advertised flag, an observed single-part digest, an untested stream, and an
unmeasured ciphertext-stealing variant. It is not a measurement of any product.

## Find the evidence behind one capability

```sh
pkcs11-check characterize --recover-journal first.jsonl --mechanism CKM_SHA256
pkcs11-check characterize --recover-journal first.jsonl --mechanism CKM_AES_CTS
pkcs11-check characterize --recover-journal first.jsonl --inventory --output json
```

These are **display filters**, not probe selectors: reviewing an existing journal never
loads a module. Inventory preserves each raw numeric ID and its standard name if
known; vendor IDs can be queried by hexadecimal number. The human summary states
how many distinct advertised mechanisms had no operation attempted. Exact digest
workflows link to their run-local attempts or explain why they were not started.
For filtered JSON, `receipt` remains intact and `view` contains the derived display.
Without filters `--output json` is the unwrapped receipt.

The view can also display the **current reader's test recipe**, clearly separate
from the module's claims and the operation receipts. For example, an AES-GCM
recipe may suggest a 12-byte IV and 128-bit tag. Those settings are not facts
about the provider, nor are they all allowed settings. The projection digest
identifies the exact displayed defaults; changing reader versions does not
rewrite the old receipt. No tests are collected by looking up this data.

Key-size units are not uniform. For the explicitly reviewed AES-CBC and
AES-CBC-PAD mechanisms, the [PKCS #11 specification](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html)
gives the mechanism-info size fields in bytes. A reported 16–32-byte interval
contains three [standard AES key lengths](https://csrc.nist.gov/pubs/fips/197/final):
16, 24 and 32 bytes. That does **not** show even one was successfully used.
Other mechanisms retain the raw fields unless a specific unit rule was reviewed.

An advertised `CKM_AES_CTS` does not identify a [CBC ciphertext-stealing
variant](https://csrc.nist.gov/pubs/sp/800/38/a/sup/final). Its entry therefore
names CBC-CS1, CBC-CS2 and CBC-CS3 but marks the variant **not measured** for
this digest-only catalog. It does not claim that any of the three were usable.
The separate product ACVP detector uses fixed-key 32- and 33-byte comparisons
at specific key sizes; a vector name, round trip or skip alone is not such evidence.

The selected interface table, when recorded, distinguishes an inspected null
entry from an uninspected function. Neither a version string nor a non-null
entry is a demonstrated operation. Earlier journals do not contain this optional
observation; replay does not add it.

## Try bounded operations

```sh
pkcs11-check characterize --module /path/to/provider.so --active \
  --budget 30 --case-limit 6 --journal first.jsonl
pkcs11-check characterize --recover-journal first.jsonl --output json
```

Each catalog case opens a public read-only session, hashes the public bytes `abc`, compares the result to the [RFC 6234](https://www.rfc-editor.org/rfc/rfc6234) known answer, and records the close result. SHA-256, SHA-384 and SHA-512 each have separate cases for a one-shot digest and updates of exactly one then two bytes. A match for one form is not a match for the other. The CLI reports progress on stderr in summary mode; JSON output is one machine-readable document. A case ceiling limits coverage and an absolute wall budget caps the worker. After an adverse operation the remaining cases are not run. No private inputs, outputs, labels, serials, PINs, object values or host paths are stored in the receipt.

`--probe-order breadth` asks one question for each algorithm first. `--probe-order static` finishes both call shapes for each algorithm first. At a three-case ceiling these answer different questions: three algorithms once versus two algorithms with both forms for one. Neither is universally stronger. No evidence is synthesized for unselected cases.

### Read reported flags, not a support verdict

Add `--mechanism-info-limit 4 --inventory` to a **module** invocation to ask for
`C_GetMechanismInfo` on at most the first four distinct advertised IDs, in reported
order. It defaults to zero and is capped at 16; the wall budget still applies.
No extra session is opened for metadata. If active digest checks are enabled,
they run first. A non-OK operation or metadata return stops the schedule, apart
from necessary finalization. A missing return stays unknown; non-OK output fields
are never read. Flags and raw minimum/maximum key-size fields are provider reports,
not demonstrated operations or proved size ranges. Units depend on the mechanism.
Unknown flag bits remain visible. Explicitly requested metadata is reacquired in a
new run rather than silently attributed to a different token.

### Which metadata requests still need evidence?

```sh
pkcs11-check characterize --recover-journal first.jsonl --plan-info \
  --mechanism CKM_SHA256 --mechanism CKM_AES_GCM
```

This command **never loads a module**. For each requested ID it separates recorded fields,
a non-OK return, a read without a recorded return, no recorded read start, and an absent
or unknown listing. `--output json` retains raw successful fields, return values and the
source journal digest. Partial and legacy captures keep their observations without issuing
a new-read estimate.

For a finished capture, the estimate applies the current 16-read prefix limit to that
capture's **distinct** listing order. It counts previous results the prefix would repeat,
unasked IDs it would read, and named targets beyond the cap. It never pads an answered
request with unrelated work. These are counts of possible metadata reads, not elapsed
times, validated operation support or a promise about another token or run.

### Read only the named IDs on a disposable software fixture

```sh
pkcs11-check characterize --module "$MODULE" --read-info CKM_SHA256 \
  --read-info CKM_AES_GCM --budget 5 --journal named.jsonl
```

This optional **passive** mode requests one to twelve distinct standard names or
exact hexadecimal IDs. It calls `C_GetMechanismInfo` only for requested IDs actually
listed by the selected present slot, in request order. No filler, fallback to another
slot, sessions, key objects or crypto operations. Duplicate IDs (including name/number
aliases), `--active`, and an explicit prefix limit are rejected. A non-OK return
stops further metadata reads; missing returns remain unknown. A named ID absent from
this listing is not submitted and is **not** labeled unsupported. A later listing
can differ. The same isolated fixture prerequisites still apply.

This new schedule uses `active-journal/2` and `active-receipts/2` only when explicitly
requested. The header records the ordered IDs independently from attempts and outcomes.
Existing prefix captures continue to use v1, unchanged. Older journal readers may
reject v2 with a generic unsupported/unreadable message; do not strip the version
or convert named events into prefix evidence. Try the [synthetic journal](../examples/active/named-metadata.journal.jsonl)
with `--recover-journal` without any native provider.

## Provider configuration matters

A software module may legitimately need a configuration that the empty, read-only fixture does not contain. The default does **not** import the host's provider configurations or token databases. In that case, keep the partial profile; an initialization refusal is not an unsupported mechanism.

- With an explicitly trusted NSS softoken, `--fixture nss-nodb --module-sha256 HEX` selects fixed, documented no-database parameters; the binary name and digest are required. No custom configuration strings are accepted. This does not guarantee success. See the [NSS module parameters](https://nss-crypto.org/reference/security/nss/legacy/pkcs11/module_specs/index.html).
- For a **newly provisioned disposable SoftHSM test fixture only**, use the explicit read-only route below. Never point it at a real token store. Set `STORE` to an owner-only RAM directory just prepared for this check, named `p11-active-empty-*` directly under `/tmp` or `/dev/shm`. The loader requires one empty-object token layout, pins the individual allowed files, refuses links, key-object files or other entries, and does not change the supplied files. It does not create, reset or unlock a token.

```sh
pkcs11-check characterize --module "$MODULE" --module-sha256 "$SHA256" \
  --fixture softhsm-readonly --fixture-store "$STORE" --active \
  --budget 5 --journal softhsm.jsonl --output json
```

The example names job parameters, not secrets. `SHA256` must be the full digest of the installed binary you intend to use. It identifies bytes, not a token, configuration, operator or deployment. This release candidate is not a general HSM integration or an independent validation of all mechanisms.

## Recovery, without retesting

On supported Linux filesystems journals are created exclusively, mode 0600. When a journal is requested, the header and its new directory entry must sync before the worker starts. Short writes are completed before syncing; an I/O failure leaves the available prefix intact without adding a misleading final record. An exhausted preflight budget does not start a child. Host filesystem stalls or cleanup may delay return beyond the worker budget. Read a stable copy: a detectable append or same-size rewrite during capture is rejected; an unfinished file that is not changing can still be recovered. Duplicate JSON fields are never resolved by taking the last value. A completed or interrupted journal can be replayed offline. Recovery reports the digest and validated prefix length of the original journal; a truncated last event or a conflicting event does not overwrite the valid prefix. A recorded request with no return does not establish that the call entered the provider or succeeded. A matched digest with failed cleanup remains inconclusive.

```sh
pkcs11-check characterize --recover-journal first.jsonl --output json
pkcs11-check characterize --module "$MODULE" --active \
  --resume-journal first.jsonl --journal next.jsonl
```

The summary and inventory view can identify a remaining public workflow, for example streaming when only a one-shot digest was observed. This is a question about the current listing, not evidence that the new operation will succeed. Adverse or ambiguous captures do not generate an automatic next-check recommendation.

The latter starts a **new** run using the prior module digest, slot index and fixture policy. Supply the same explicit fixture options as the first run. Previously **recorded** case starts, including interrupted requests, are skipped rather than retried. There is no atomic commit between provider execution and a host journal write: an abrupt stop can hide an unrecorded call. Review a damaged or unfinished capture before choosing another run; exact-once execution is not promised. A clean, recorded stop can continue normally. An uncertain tail is held unless, after review, the operator explicitly adds `--accept-uncertain-tail` for the six bounded, public digest workflows on a disposable software fixture. A crash, invalid journal or adverse operation is held even with that option. No stateful operation is covered. Fresh inventory is collected. Old results are not counted as new observations, and a matching binary does not guarantee that the current token or configuration is the same. Keep both journals for historical comparison.

## What the receipt says

See the [fully synthetic receipt](../examples/active/receipt.example.json). The default `pkcs11-check/active-receipts/1` and opt-in named-metadata v2 are separate from historical native reports. Stable catalog IDs identify public workflows. A reported run UUID and run-local ordinal identify an attempt, not an authenticated deployment. Call order, nullable return values, known-answer provenance, and cleanup remain explicit. A case can be demonstrated, refused at a submitted operation, mismatched against its oracle, or inconclusive. An unattempted case has a reason and is never represented as a refusal. A finished six-case schedule does not mean every observed mechanism was tested.

Offline CI can use the synthetic model, receipt, continuation and ELF tests by exact path. Real provider checks and fixture setup require separately reviewed lab authorization; do not broaden existing conformance selectors as a substitute.
