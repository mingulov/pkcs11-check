# Mechanism evidence across two saved profiles

Compare a current profile with a baseline using `--against`. For the basic question of one matching report, start with the [main guide](characterization.md).

<a id="rejections"></a>

### Did a disappearing rejection turn into an acceptance?

```bash
pkcs11-check characterize --demo --need CKM_HASH_ML_DSA_SHA256
```

The previous synthetic summary reported an invocation and a rejection.
The later summaries no longer show either marker. Neither set records
acceptance. This is a reason to check what was measured, **not** to claim a
fix. The general ML-DSA spelling is a different question.

With `--against`, inspect `change.signals` in JSON:

- A marker counts as added or removed only when every eligible summary
  on the side without that marker reported the list without omissions.
  A side with no eligible summary cannot establish absence. The
  `previously_unknown` and `now_unknown` lists make the difference visible.
- `previous_held_only` and `current_held_only` keep names recorded only in
  held summaries separate. They are never promoted to gains or losses.
- A missing invocation marker is different from an explicit
  `not_invoked` label. A newly recorded acceptance can coexist with a
  rejection, in the same summary or only in another. Categories overlap.
- `context` shows reported differences, unknowns and multiple values. A
  version tag or Git revision prefix is a label, not a resolved object.
  Even identical labels do not establish deployment continuity.

The comparison uses literal `--need` names or the specified application
names. Without either filter it considers all recorded names. Case-only
application requirements have no mechanism-change interpretation. A null
`compatibility_verdict` means no verdict was issued.

<a id="pairs"></a>

### Which pairs changed even though each name is still present?

Use `--against` without `--need` to discover changes, not just confirm a
suspected pair. Consider these synthetic acceptance lists:

| Summary | Accepted names |
|---|---|
| Earlier A | CKM_AES_GCM, CKM_ECDSA |
| Earlier B | CKM_CHACHA20_POLY1305, CKM_ML_DSA |
| Later C | All four |

The individual lists, combined across summaries, are identical. But four
pairs now have a joint witness. All four share **one** observation pattern:
two names from A paired with two from B, all in C. These are not four
independent trials. With your own files, try:

```bash
pkcs11-check characterize earlier/a/results.json earlier/b/results.json --save prior.json
pkcs11-check characterize later/c/results.json --against prior.json
pkcs11-check characterize later/c/results.json --against prior.json \
  --need CKM_CHACHA20_POLY1305 --need CKM_ML_DSA
```

The last question is a control. In the example B already records that pair,
so it does **not** count as new. Only names recorded individually on both sides
participate. A gain requires complete acceptance lists in all eligible earlier
summaries. A loss requires the same on the later side. A missing side or more
than 8,192 common names leaves this comparison unevaluated, not zero.
Narrow a large question with `--need` or `--requirements`.

For independent review, `change.signals.co_observations` groups names with
identical membership in eligible acceptance lists across **both** profiles.
Each of `gained` and `lost` contains either a `reason` or an exact `pairs` count,
up to six example blocks with witness digests, and the complete `class_rows`.
Bit *j* of hexadecimal row *i* links classes *i* and *j* (zero-based, *i < j*).
Every cross-class pair on a link changed. For example, decode an answer
saved with `--output json > answer.json`:

```python
import json
from pathlib import Path

view = json.loads(Path("answer.json").read_bytes())["change"]["signals"]["co_observations"]
groups = view.get("classes", [])
for direction in ("gained", "lost"):
    diff = view[direction]
    if "reason" in diff:
        print(direction, diff["reason"])
        continue
    for i, mask in enumerate(diff["class_rows"]):
        bits = int(mask, 16)
        while bits:
            j = (bits & -bits).bit_length() - 1
            print(direction, groups[i], groups[j])
            bits &= bits - 1
```

A pair in one report need not describe the same call, operation or session.
Check the full application too: the opening demo loses a triple without
losing a single pair.
