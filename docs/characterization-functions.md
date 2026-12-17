# What did the function counters actually record?

Start with an original `results.json` or a previously saved function profile. This view never loads a provider. Ask about an **exact `C_` function**, not a `CKM_` mechanism:

```console
pkcs11-check characterize run/results.json --function C_Encrypt --function C_OpenSession \
  --function C_Sign --save with-functions.json
pkcs11-check characterize with-functions.json --function C_GetInterface --output json
```

As a synthetic example, suppose a summary lists `C_Encrypt` as called, supplies a call count of 3 and an OK count of 2. That is what this view returns. It does **not** link those counts to a particular mechanism, parameter, case, or application outcome. A separate bootstrap count of 4 for `C_OpenSession` is never added to its call or OK counts. An explicitly uncalled `C_Sign` differs from a function missing from both lists. A positive counter can appear even when neither list names the function; both facts remain visible.

The JSON output keeps the aggregate OK-measurement flag, membership in the per-function OK-measurement domain, all three numeric fields, and membership in the called and uncalled lists separately. An absent numeric entry stays `null`, even when a native analysis might derive a conditional zero from a particular measurement contract. A numeric zero with the measurement flag explicitly false is a reported literal, not a measured refusal. Malformed fields and unusable entries are counted, not turned into negatives. Known noncanonical names, duplicate list entries and invalid counts are excluded from the bounded projection and accounted for under `omitted`. The grammar accepts standard-style function spellings; it does not certify registry membership.

**Compare without pooling.** Give the same question to both profiles. The previous and current source rows stay separate, with their own raw outcome totals, completion and measurement information. Neither changing membership nor comparing counts from different runs identifies a change in a provider.

```console
pkcs11-check characterize new/results.json --function C_Encrypt --against with-functions.json
```

The JSON comparison groups equal tuples of per-source facts and compares those sets, not averages. For example, two earlier summaries might record (attempts, OK) as (2,1) and (3,2), while two later summaries record (2,2) and (3,1). Both sides still have five attempts and three OK counts; every individual field still has the same observed values. Only the combinations changed. The evidence records identify which summaries support each tuple. Partial summaries are retained as observations, not qualified runs. Missing, malformed, or partially omitted function blocks remain visible in the source rows and are excluded from this exact comparison.

**Compatibility and recovery.** Asking for functions while reading an original explicitly captures the bounded function fields, not just the requested names. Saving to a new path produces a version **2** profile (`pkcs11-check/characterization/2`); the older reader does not accept that format. New captures without this option still write version 1; unions with an existing v2 layer preserve it. Existing v1 profiles keep their original content and digest. A v1 source whose original was not supplied appears under `unretained_sources`, distinct from an examined original with no function-coverage block. Supply the original with the v1 snapshot to add the layer without retesting:

```console
pkcs11-check characterize previous-v1.json run/results.json --function C_Encrypt --save enriched-v2.json
pkcs11-check characterize enriched-v2.json --verify-report run/results.json
```

The optional layer belongs to the exact byte digest of the summary supplying it. An original supplied for verification must reproduce the retained function fields as well as the v1 facts. A different file cannot fill an old source’s missing layer. Profile union rejects two different projections of the same original in either input order, including ordinary updates that did not ask a function question. Each file is read once per supplied path; a supplied duplicate is counted only once. The existing v1 `--requirements` document is unchanged. No ledger, application-level result or active probe is imputed.

[Choose another saved artifact](characterization.md).

### Before sharing a profile

Hashes of public test identifiers are not anonymization. A particular combination of versions, function counters and original-file digests can still identify an environment. Use the synthetic demo for public examples; keep real provider profiles and originals private unless cleared for disclosure.
