# Read a Provider Behavior Profile

The read-only reporter consumes the `report.jsonl` written by ordinary pytest
and the PKCS#11 runner in its independent profile mode. It does not import a
provider, load an archived characterization profile, infer a capability from a
missing test, or assess compliance. There is no separate runtime or report
transport.

```sh
pkcs11-check-report profile --report first=first/report.jsonl
pkcs11-check-report profile \
  --report first=first/report.jsonl --report second=second/report.jsonl \
  --results-json first=first/results.json --json > comparison.json
```

A single report can omit the label. With multiple reports provide distinct
labels. Labels are display names, not an authenticated provider, token or
deployment identity. The same exact raw report bytes cannot supply two profiles.
Supply one original artifact per label, not a combination of an original and an
aggregate that already includes it.

`--report`, `--results-json`, and `--selection` accept absolute paths that
contain `=`. If a relative path contains `=` before its first directory
separator, prefix it with `./` (`.\` on Windows) or give it an explicit label.
For example, use `--report ./archive=math/report.jsonl` or
`--report profile=archive=math/report.jsonl`.

For a native merged report, supply the matching native results summary, or use
`--merged` when you only have the merged raw log. Today's native merge does not
persist independently verifiable shard boundaries in the raw log. Therefore the
reporter retains the actual passed call properties in a merged artifact without
combining separate phases to claim a completed attempt. It counts call rows
and retained receipts separately in this mode. In JSON, `phase_binding: call-only`
means that rows under the existing `attempts` key do not establish distinct
attempts. For complete per-attempt observations, retain and inspect original shard logs. A supplied summary is
reported with its own exact byte SHA-256 and `binding: unverified`; its
counters cannot change the call evidence of the associated label. A summary
of another run is not used, and the exit code is 2.

The separate `inventories` array keeps [numeric slot snapshots](profile.md#what-the-selected-slot-advertises).
A self-contained inventory property can survive even a failed call in an
unbound merge. Its collection remains failed. The reporter never combines
separate checkpoint rows across unbound shards or promotes a failed
unbound call to an operation observation.

- The profile keeps native phase outcomes, exact source SHA-256 and phase line
  numbers. It retains a written passed-call observation when teardown is absent
  or failed. Exact native cleanup receipts that the teardown attributes to the
  same case are shown separately. Each recorded attempt to destroy an owned
  disposable session object has its own entry, alongside logout and session
  close. Missing or non-OK receipts leave cleanup unconfirmed. A process
  can die before the fixture flushes its buffered events at teardown.
  An unwrapped failed call can retain a valid property first present in that
  call, when its setup and call share an exact recorded scope. That is a
  partial literal observation, not a passed collection or an explanation for
  the failure. There is nothing to recover if no call record was written.
  A skipped call can retain an exact prerequisite import refusal from a
  passed setup in the same recorded segment. That is a `C_CreateObject`
  result only; the planned crypto case remains skipped/unmeasured. An
  unbound merge cannot establish that scope and does not promote the receipt.
  It does not reuse matching node IDs across session/unit boundaries.
- Record properties copied to pytest teardown are not counted again. Duplicate
  property payloads inside the same call are reported separately and counted
  once; distinct attempts and conflicting observations are retained. The counts
  describe occurrences, not independent samples.
- The matrix compares only the recorded operation, mechanism, exact input
  tuple, context, and planned public oracle ID. A null cell means not observed,
  never unsupported. Conflicting observed CKRs or exact output classifications
  survive as distinct values. Advertisements and results stay separate.
- Raw parsing streams without a whole-report or case-count cap. A single
  oversized/malformed record is marked invalid, and adjacent fragments are not
  joined across it. Optional `results.json` diagnostics are parsed as JSON,
  retained only as whitelisted counters. Keep the original artifacts privately.
- The text names the tests whose process ended early, by a crash, a kill or a
  timeout. In JSON they are in `source.ended_early`: each entry has the `node`
  (null if no test was running) and `timeout`, true if the log records a timeout.
  The log does not tell a crash from a kill by the runner; the counts of crashes
  and timeouts come from `--results-json`.
- A file without a single record of a report log, such as a `results.json`, is an
  input error with exit 2.
- A zero reporter exit means reporting completed. It says nothing about whether
  the native run finished, whether the provider behaved correctly, or whether
  observation collection succeeded. If one requested input cannot be read,
  valid observations from other inputs and explicit per-input errors still
  appear, with exit 2. A broken companion summary never drops valid raw call
  observations, but the reporter does not join that input's phases.

## Choices of a module

The standard sometimes permits more than one behavior. Such an answer is not
wrong, but an application must know it. With `--summary`, the reporter lists the
ones that the profile measured:

```text
  Choices where the standard permits more than one
    CKM_AES_CTS: CS1
    CKM_AES_GCM parameters for wrapping: CK_GCM_PARAMS as before version 3.2
    CKM_AES_KEY_WRAP_PAD: pads as RFC 5649
    Ed25519 with a parameter but no context: signs as Ed25519ctx
    Ed25519 given by its name: generates key pairs, refuses to import public keys
    Edwards public keys: DER, raw
    ML-DSA private key from its seed alone: refused with CKR_TEMPLATE_INCOMPLETE
    Session objects: only in a read/write session
```

The same names and answers are in `choices` of the JSON output. A line is missing
if the profile did not measure it, for example because the module does not list
the mechanism. The list also says how the module reports a read-only session,
which is no free choice: the standard expects "read-only".

## Compare two versions of a module

Make one full profile of each version with the same version of pkcs11-check,
then ask only for the differences:

```sh
pkcs11-check-report profile --differences \
  --report release=release-run --report main=main-run
```

A run folder stands for the `report.jsonl` in it. The text starts with the
library, firmware and Cryptoki version, the number of mechanisms and the start
of the file digest of each module. Then it shows the [choices](#choices-of-a-module)
that differ and, in this order:

1. wrong results in at least one report, also a correct signature, ciphertext or
   wrapped key that the module calls invalid
2. measurements that an error of the module stopped
3. refused or rejected requests, including a refused test key
4. different public information, and the same result with different details
5. operations that one report did not attempt, with the reason; where no report attempted them,
   only their number (the reasons are in the JSON output)
6. mechanisms that only one module lists, or with other key sizes or flags; a report without a
   list is named and left out here

```text
Behavior differences
release  library 2.7, Cryptoki 3.2, firmware 2.7, 79 mechanisms, module SHA-256 3eee3808a844
main  library 2.7, Cryptoki 3.2, firmware 2.7, 113 mechanisms, module SHA-256 a11c3f4d5d05
999 cases in all reports: 669 same, 330 different.
Checked and right in release, but not in every report: 0
Checked and right in main, but not in every report: 190

Wrong result in at least one report (1)
  CKM_AES_CBC C_WrapKey, 1 case
    release  mismatch  C_WrapKey
    main  match  C_WrapKey
      probe_key_transport.py::test_classic_aes_transport[wrap-cbc]
```

Cases with the same operation and the same answers share one entry. `--json` has
every case under `differences`. Values that change by themselves, such as the
number of sessions or free memory, are not compared. Two profiles of the same
module should show no difference. If they do, the module does not always answer
the same. A report that is not complete is named, because a test process ended early
or the file is cut off: what is missing there cannot show a difference.

This view compares case by case, so an error in one version and a result in the
other are a difference. The comparison of exact parameter tuples in `--summary`
needs a completed measurement in both reports and counts such a case as
insufficient.

A difference is a fact, no verdict. A module may refuse what another one allows.

## Compare advertised mechanisms and measured operations

For a compact comparison, run the reporter with `--summary`. Use a separate
label for each original report. Add each run's bound selection to count
planned cases with no operation measurement.

```sh
pkcs11-check-report profile --summary \
  --report A=first/report.jsonl --selection A=first/profile-selection.json \
  --report B=second/report.jsonl --selection B=second/profile-selection.json
```

The summary counts numeric IDs with operation receipts, including measured
refusals. A separate count requires at least one match. A match for one
operation says nothing about other parameters or directions. "Wrong results"
names the cases that show each wrong result, so that you can run them again with
`--target`. "Refused or rejected" lists each function and return code with its
mechanisms. With several reports, the compact text also shows the calls that
differ, with their stages, CKRs and observed facts. Omit `--summary` for the
detailed inventory and every parameter tuple. Use `--json` for all evidence and
comparison indexes.

With `--results-json LABEL=PATH`, the compact view also discloses a companion
that reports incomplete execution, even if the surviving raw log has a complete
session trailer. The companion is not bound to the exact raw log.
Missing shards and unstarted cases are not provider refusals.

- `profiles[LABEL].inventories` contains independent snapshots. Each preserves
  raw `mechanism_ids`, per-ID metadata and its `ckrs` in call order. A stable
  list can contain a mechanism whose information request failed. Two reads
  can establish some fields and leave others unproven.
- `mechanism_matrix` lists each standard ID once, including all standard
  aliases. Each unassigned or vendor ID stays local to one label. A number
  shared by two vendor extensions cannot establish equivalent behavior.
  `size_unit` describes the standard mechanism's unit where mapped. Bounds
  are unchanged. `unknown` leaves the raw numbers uninterpreted.
- The per-snapshot function counts describe what the loader inspected, not
  which functions ran. `null_functions` names the entries that are NULL. That is a
  deviation from the standard: it wants a function there that returns
  `CKR_FUNCTION_NOT_SUPPORTED`. The profile goes on.
  `callable_with_null_slot` lists callable names whose
  inspected slot was NULL. `callable_outside_selected_table` lists available
  names without an inspected slot; its `callable_unindexed_exports` subset
  has no slot index in the binding at all. These overlapping lists must not
  be added to the total. The version label alone does not determine the table
  length: a legacy `C_GetFunctionList` fallback reads only its legacy prefix.
  `optional_xof_exports` records whether each of the six `C_DigestXof*`
  entry points was resolved in that snapshot. A resolved symbol establishes
  availability only. A digest measurement requires a confirmed mechanism
  selector and a compatible calling convention. The SHAKE derivation receipts
  describe the separate `C_DeriveKey` and AES effect workflow.
- Each cell preserves all snapshots by index, marks contradictory list
  membership as `conflict`, and shows unknown flag bits. `operations`
  summarizes receipts by operation flag, call shape and returned stage.
  `recorded` includes partial receipts. `passed` requires a completed
  collection. A call rejected at initialization can measure that refusal
  while leaving the effect unchecked.
- Signature message receipts keep the terminal data return and comparison in
  `data_stage`, `data_ckr`, and `data_comparison`. The separate Final return
  is recorded in `final_stage` and `final_ckr`. The mechanism reader lists
  these data results under `message_data`. Only the primary result of a
  completed collection contributes to measured and matched operation counts.
  A Final refusal can therefore retain a data match and still count as a
  refusal for the operation.
  For this format, a completed comparison requires successful data and Final
  returns and agreement with the data comparison. When Final succeeds after a
  signature rejection, the primary result remains that rejection.
- If signature cancellation is unavailable, the attempt can enter definitive
  coverage only with a single case-bound `C_CloseSession` receipt carrying
  `CKR_OK` and outcome `ok`. A returned cancellation failure or interruption
  leaves the operation partial, even when session close releases its key.
  The rule also applies to older signature driver receipts that record the
  equivalent cancellation and deferral facts. The primary operation result
  and cancellation facts remain visible. Explicit signature cancellation
  statuses are reserved for signature operations.
- `coverage[LABEL]` juxtaposes the IDs and flags in each snapshot with the
  completed operation measurements in the same supplied report. This is
  report-wide overlap, a navigation aid across isolated sessions, not proof
  that any particular snapshot's worker or slot ran an operation. The
  separate `native_segment_coverage` counts completed operations recorded
  in the same native log segment as a complete, bound snapshot. Per-ID
  `native_segment_operations` and `native_segment_unmeasured_flags` follow
  that boundary. In a call-only merge or incomplete inventory those scoped
  fields are unknown (`null`), not zero. Even a matching segment does not
  identify a physical token. Missing metadata leaves flags unknown.
  Legacy names and native counters never supply numeric inventory.
- A key that a module derives, unwraps or generates is checked with another call,
  for example `C_Encrypt` with `CKM_AES_ECB`. The result counts for the call that
  made the key, and `checked_through` of that pair names the other call. A wrong
  result does not count for the other call as long as the same report shows it to be
  right elsewhere and never wrong. Otherwise it counts for the other call only,
  because the key can be right then. A record of the call that made the key can name
  the mechanism of the other call in `effect_mechanism_id`. If the record names only the call that made
  the key and not the mechanism of the other call, the result always counts for
  the call that made it.
- A round trip checks two calls: the module signs and then verifies its own
  signature, for example. If it is right, it counts for both. If it is wrong, it
  counts for the signature only when the report shows by an independent check that
  the module verifies correctly. Otherwise it counts for the verification.
- `coverage[LABEL].wrong_results` lists each pair with a completed mismatch: the
  mechanism, the operation flag, how many results were wrong and right,
  `checked_through`, and the `cases` that show it. `called_invalid` counts the
  results in which the module returned no wrong data but called a correct
  signature, ciphertext or wrapped key invalid, by return code. The mode of a
  token, such as FIPS, can be the reason. Where the module may expect another
  form of the input, this answer counts as a refusal instead: a raw or DER
  encoded point with `CKM_EDDSA`, and the padding of `CKM_AES_KEY_WRAP_PAD`.
- `coverage[LABEL].wrong_answers` lists the wrong results of functions without a
  mechanism, for example a session that is not reported as read-only although it
  was opened so: the `function`, how many, and the `cases`.
- `coverage[LABEL].refusals` lists what the module refused: the function
  (`stage`), the return code, how often, and the mechanisms. A case that was
  skipped because the module refused its test key is not part of it.
- `coverage[LABEL].operation_pairs` counts distinct (numeric mechanism ID,
  operation flag) pairs represented in the supplied report, including operations
  outside the earlier advertised flags. It is not a count of retries or
  supported mechanisms. A same-family initialization refusal remains a
  measured refusal. A record whose returned stage is in another operation
  family counts for the producer flag only with a completed match or mismatch.
  Without one it stays in the detailed comparison, and in the
  separate `workflow_follow_up_receipts` count; its CKR cannot count for the
  producer flag or establish the consuming operation's mechanism. An entry
  with no ordinary operation flag, such as
  `C_WrapKeyAuthenticated`, stays in the detailed observation matrix. It does
  not fill an ordinary `CKF_WRAP` cell. A completed match is "independently matched" only
  if its recipe explicitly reports `check_method=known_answer` or
  `independent_implementation`. `round_trip_only` means every completed match
  for that pair was explicitly `same_provider_round_trip`; `public_invariant`
  is a different check. No method is inferred from old oracle names. A
  historical tuple with no method therefore cannot establish an exact match
  with a newly classified recipe on its name alone. A
  refusal, mismatch or partial receipt may coexist with a match on another
  attempt. Partial attempts cannot supply a completed match.
- `comparison` contains zero-based indices into `matrix`. `same` and
  `different` compare complete results among at least two labels.
  `conflicting_attempts` identifies multiple complete outcomes within an
  input. `insufficient` covers the remaining tuples. The overlapping
  `missing` index identifies tuples lacking complete results for at least
  one input. Partial outcomes stay visible with their own counts.

## Read behavior without overstating completeness

A profile is a measurement objective. A smoke selection can make the input
smaller; it does not change the meaning of the evidence or make the output a
compliance verdict. The text view keeps these separate:

- **Collection** describes the recorded pytest phases. A recorded attempt
  without an observation does not say whether the intended operation ran.
  A passed call can carry a measured mismatch or an explicit refusal.
- **Behavior** is the exact recorded comparison, return code, stage where
  known, and observed facts for one input tuple. A match refers to the recorded
  oracle, not the whole mechanism. If no observation exists for the tuple
  under a supplied label, behavior is unknown.
- **Advertisement** is reported separately from behavior. An inventory entry
  or a call count is not evidence that a specific input or workflow works.
- **Selection coverage** is unknown without a report-bound plan. A timeout does
  not erase observations already written or complete an attempt without the
  remaining phases.

## Compare planned cases as well as observed input tuples

```sh
pkcs11-check-report profile \
  --report first=first/report.jsonl --selection first=first/profile-selection.json \
  --report second=second/report.jsonl --selection second=second/profile-selection.json
```

Keep each standalone run's `case-nodeids.txt` beside its selection JSON. The
Profile command adds the raw report's byte length and SHA-256 to that JSON
after the native runner returns, including on an incomplete run with retained
report bytes. The reporter verifies both byte fingerprints and the exact
planned node IDs before showing `selection_coverage`. This associates saved
files, not a provider identity, results summary, or proof that the run ended.
Old selection files and plans left unbound after interruption are not accepted
for this view. The optional flag does not attach a plan to a merged log.

The case view includes cases planned in either supplied selection, even if
neither report retained an observation. A recorded match, mismatch, or refusal
can be a measurement. A failed/incomplete attempt with a retained literal
observation stays partial; a skipped case with only a prerequisite refusal is
not a primary measurement. `not-measured` does not say why, or whether the
provider was called. Distinct recorded paths with an ambiguous case tail are
not attributed to that planned case; the row identifies the ambiguity without
assigning an outcome. `not-selected` refers only to the supplied plan; labels
without a validated plan show unknown selection.

`selection_coverage.plan_summary` and the compact text count each input's own
selected cases, never the union of all inputs' plans. Within those cases, the
coverage view distinguishes a retained attempt from no retained matching
attempt or ambiguous recorded source paths. An attempt can have no observation;
no retained attempt does not prove that the case never ran.

The observed-parameter matrix and native counters do not use plans as measurement
evidence. An invalid optional selection exits 2 and leaves the existing native
evidence available.

## Check the operations that your application needs

Name the operations once, then ask each saved report for the evidence. No module
is loaded. Start with an example made from a Profile selection:

```sh
pkcs11-check profile --list --quick --export-requirements app.json
pkcs11-check-report profile --requirements app.json \
  --report A=first/report.jsonl --selection A=first/profile-selection.json \
  --report B=second/report.jsonl --selection B=second/profile-selection.json
```

The export knows two cases, SHA-256 of `abc` in one call and in two updates. It
writes a new file only. The example is for a session without a login. A run with a
PIN measures the same call after a login, which is another input. If your runs have a
PIN, set `"fixture": "user_ro_serial_session"` and `"user_authenticated": true` in each
`context`. Each entry of `requirements` has these seven fields:

| Field | Meaning |
| --- | --- |
| `id` | Your name for the requirement. |
| `operation`, `mechanism` | The C function and a standard `CKM_` name. Vendor mechanisms are refused: the same number can mean something else in another module. |
| `parameters`, `context` | The exact input and session, as a report records them. Leave out results such as `advertised`, and `check_method`. |
| `oracle` | The ID of the public check. It also stands for the message, which a report does not contain. |
| `check_methods` | The checks that you accept: `known_answer`, `independent_implementation`, `public_invariant` or `same_provider_round_trip`. |

To add another operation, copy these values from an observation in the `--json`
output of an ordinary `pkcs11-check-report profile`. The file is JSON, has no
expressions, and an unknown `schema` or field is an error.

```text
sha256-abc-multipart: C_DigestFinal CKM_SHA256, rfc6234-sha256-abc
  accepted checks: independent_implementation, known_answer
  A: satisfied
    "testcases/characterization/probe_public_digest.py::test_sha256_abc_stream_1_2" (line 12): match, checked by known answer, CKR_OK, stage C_DigestFinal, collection passed
  B: insufficient evidence
    the case was not selected in this run
    case that measures this: --target testcases/characterization/probe_public_digest.py::test_sha256_abc_stream_1_2
```

| Result | When |
| --- | --- |
| satisfied | A completed attempt recorded a match with a check that you accept, and nothing contradicts it. |
| observed mismatch, observed refusal | The report has this answer. It stays visible if the attempt was not completed. |
| conflicting observations | Attempts disagree, or one matched and another failed, also after its own match, or ended early. |
| insufficient evidence | Everything else, with the reason: not selected, skipped, not completed, a merged report without attempt boundaries, an unknown or not accepted check, or another input. For another input the differences are listed. |

- An advertised mechanism, a passed test and a missing row prove nothing here.
- Runs are judged one by one. Evidence of two reports is never added up.
- The suggested case is only a hint for a requirement that is not satisfied. The
  reporter does not start it, and it does not ask for a PIN.
- `--json` prints the same decisions with schema
  `pkcs11-check/profile-requirements-result/1`; `input_errors` is separate.
- The exit code says whether the inputs could be read (0 or 2), not whether the
  requirements are satisfied. Read `state` for that.

## Read an optional execution-limit diagnostic

A native `results.json` can report an incomplete summary and an
`execution_limit` with a reason and an `unstarted_units` count. The saved
profile displays `profile_budget` and `profile_authentication` as separate
diagnostics. Only the reason and count are projected under
`diagnostic_summary.execution_limit`; the companion binding stays unverified.

The count is in native execution units, not cases or provider calls. No
provider outcome is assigned to those units. Authentication does not establish
provider support or reveal the PIN or exception details. A native timeout or
incomplete framing does not, by itself, establish why a run stopped. The
budget diagnostic does not assert a hard wall-clock limit, and neither
diagnostic establishes a complete roster. Complete session framing in the
retained log can coexist with an incomplete native summary; neither status
changes the other.

When the field is absent, the reporter does not infer a reason. A malformed
or inconsistent diagnostic is omitted with exit 2, without erasing independently
valid call receipts or counters.

## Read validation indicators

An attempt can have `validation`, a list with one record per completed or
refused call, taken from the property `pkcs11_validation_v1`. It is separate
from `observations`, so a match with a missing indicator is still a match.

| Field | Meaning |
| --- | --- |
| `operation`, `mechanism_id`, `operation_ckr` | The call and its own return code. All are null in a record that only lists validation objects. |
| `indicators[*].source` | `session_flags` and `object_flags` are the standard ways, `nss_session_status` and `nss_object_status` the NSS interface. |
| `indicators[*].ckr`, `written`, `value` | The raw answer. `ckr` is null if the module does not offer this way. `written` is false if the module returned `CKR_OK` and wrote nothing, which is different from the value 0. |
| `indicators[*].state` | `reported` for flags; `indicated` or `not-indicated` for the NSS status; `unsupported`, `query-error` or `unknown`. |
| `indicators[*].validations` | For flags, one status per entry of `validations.objects`: `indicated`, `not-indicated`, `ambiguous` if a bit belongs to several validations or only a part of the bits is set, `unknown` if the object does not tell its flag. |
| `indicators[*].unmapped_bits`, `mapping_complete` | Set bits that no validation object names, and whether all objects told their flag. |
| `path_comparison` | `same` or `different`, if the standard and the NSS way both answered. |

The texts of a validation object come from the module and can identify it. Older
reports have no such records and are read as before.

## Read the native call counters

With `--results-json`, the text view adds a separate C-function section. In
`--json` it is under each profile's `diagnostic_summary.call_counters`. Each
reported function shows recorded entries, recorded returns by exact numeric CKR
(`0` is `CKR_OK`), and the difference as **no recorded return**. That difference
does not say why a return was not recorded. Calls can come from the test,
setup/teardown, session provisioning, module initialization, or preflight.
A function missing from a bucket does not mean it is unsupported.

- `complete` means the supplied summary reports complete counter collection.
  It does not certify that the native run finished or that each entry has a
  recorded return.
- `incomplete` preserves the recorded counts without treating them as the full
  count. `unknown` means completeness was not reported and cannot be established.
  Neither state turns a recorded zero into proof that nothing ran.
- `absent` means the companion contains no counter block; it does not mean zero.
  `malformed` means the counter aggregate could not be used. The reporter exits
  with code 2 and keeps any separately valid raw observations.

The reporter displays the supplied aggregate, not a reconstruction from rounds
or processes. It does not sum or compare counters across inputs, identify
overlapping runs, or use counters as evidence in the observation matrix.
The totals are native diagnostics: they do not prove which call belonged to a
given observation, which parameters were used, or which output was correct.

Module numbers are local to one summary; they are not identities. The reporter
does not copy module names, return-code labels from the input, unlisted function
names, process/round identities, or per-mechanism fields from the counter block.
Raw artifacts can still contain identifying details, and the derived output
still reveals operation usage, counts, and source fingerprints. Review it
before sharing.

## At-source observation property

Call `record_property("pkcs11_characterization_v2", receipt)` inside an opt-in
characterization case after a reliably recorded result. All seven fields are
required. `operation` is the C function naming the intended question (e.g.
`C_DigestFinal` for a multipart digest); a factual error stage may be recorded
separately. `mechanism` is a standard name, literal lower-case hex mechanism ID,
or null. `parameters` and `context` contain only allowlisted public test shape
fields. `ckr` is the native unsigned integer value, not a guessed mapping.
`behavior` is `returned`, `refused`, or `rejected`. `oracle` is null for
questions without an oracle; otherwise record the fixed public vector/invariant
ID and `match`, `mismatch` or `not_applicable`. For an early refusal preserve the
planned oracle ID with `not_applicable` so it can be compared to the same question.

Report no raw keys, PINs, output bytes, pointers or deployment data. Keep
measurement success distinct from provider behavior: a clean mismatch or
explicit refusal passes pytest and remains visible as such in the profile.
Skip unmet prerequisites; preserve actual infrastructure failures, crashes,
and timeouts. An oracle comparison is the test's recorded comparison, not
an independent recomputation by the reporter. CKR and observed flags are exact
JSON integers; readers that use binary64 must parse them with a lossless adapter.

## At-source admission property

A dedicated digest case that is skipped because the slot's completed mechanism
list lacks its mechanism (or, for `C_DigestKey`, because the module has no such
function) calls `record_property("pkcs11_admission_v1", record)` immediately before
the native skip, only when the mechanism list is proven (two reads agree on count and entries). The record has exactly six keys: `operation`
(`C_Digest`, `C_DigestFinal` or `C_DigestKey`), `mechanism` (a standard `CKM_`
name), `inventory_check` (`completed`), `advertisement` (`not_advertised` or
`advertised`), `operation_attempted` (`false`) and `reason`
(`mechanism_not_advertised` or `function_entry_point_unavailable`, matching the
advertisement). It carries no slot, device, path, provider or free text, and it
is not an observation: it never enters the comparison matrix or any match,
refusal or pass count. A failed mechanism list is never recorded as absence. The reader
binds a record to the skipped call of one attempt and counts anything else
(malformed, duplicated with a different content, copied from setup, on an
executed call, beside a digest observation, or contradicted by an inventory recorded in the
same session scope) as an invalid property value. Reports without the record stay unknown.

### Other prerequisites and failed calls

A dedicated recipe can attach `pkcs11_admission_v2` to a skipped call. Its
`admission` identifies the planned operation, mechanism and numeric ID where known,
call shape, reason, source and specific prerequisite. The operation has
`operation_attempted=false`. Missing primary and companion mechanisms use a
confirmed slot list. A missing function, an absent operation flag, an absent
token RNG flag, a missing packaged vector and an unavailable host oracle have
separate reasons. An incomplete list or unwritten flag cannot establish absence.
No admission contributes to a comparison or a measured operation count.

A refused object import has a different meaning. Its only measurement is
`C_CreateObject`. The crypto operation that needed the object remains unmeasured.

An unexpected return can attach `pkcs11_profile_error_v1`. The reader retains
a single `measurement_error` on a failed call with a matching passed setup in
the same scope. It records the operation, literal nonzero CKR, stage if known
and numeric mechanism ID if applicable. Setup echoes, xfails, conflicting
diagnostics and unbound failed calls cannot supply it. The failure stays visible
in both text views and JSON. Signature errors can include a typed context with
call shape, initialization CKR, completed steps, defined length, and separate
data, Final and cancellation facts when available. Coverage counts these as
partial errors. A data comparison in the context applies to the earlier data
return. A crash or timeout may leave no return code at all.
