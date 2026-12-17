# Can one implementation profile cover this question over time?

A folder can contain a perfect match from last year. It does not answer
whether **the same named configuration** has a matching observation in every
version you need to support.

Try this from a checkout. It uses only the built-in synthetic observations
and two short, editable JSON files:

```bash
pkcs11-check characterize --demo \
  --requirements examples/characterization/migration.json \
  --timeline examples/characterization/timeline.json
```

The [question](../examples/characterization/migration.json) names three
independent requirements. The [timeline](../examples/characterization/timeline.json)
assigns the five synthetic summaries to two tracks. The names below abbreviate
literal acceptance labels, **not** operations.

| Track | Before | After |
|---|---|---|
| blue | archive, storage, new | storage, new |
| green | archive, new | archive, storage |

A fifth, incomplete summary on blue shows all three after the change. It is
visible but held. If all three names must be seen together, neither track has
a witness at every step. Looking only at the whole folder would miss that.

Now ask the weaker two-group question in the example. Keeping archive and
storage together cannot work across the timeline. The only allowed change
with evidence puts **archive** on green and **storage + new** on blue.
This describes two groups of observations. It does not establish a safe
application split, interoperability, or continuity of an actual device.

**Try a counterexample.** Make a copy of the question. Remove the entire
`grouping` member and remove `new` from `require`. Run again with this copy.
Now one observation satisfies the whole question at each step, but the
witness switches from blue to green. There is still no single track with
evidence at both steps.

## Use old and new results

1. Build a [local profile](characterization.md) from your existing summaries
   or v1 ledgers. Keep its input digests. Profiles can include both kinds,
   but the question chooses just one.
2. Name the configurations and steps **yourself**. A track can mean a device
   and policy you wish to follow, and a step can mean a release, date or
   configuration change. Use non-sensitive labels. Nothing authenticates
   those labels or chooses a chronology for you.
3. Put the **full lowercase SHA-256 of each original input file** in its
   cell. Use `current.sources[].sha256` for `accepted_names`, or
   `current.cases.sources[].sha256` for `case_triplets`. Do not use the digest
   of the entire profile or the underlying raw report of a ledger.

For example, to map two existing results to one track without copying
digest strings by hand:

```bash
pkcs11-check characterize old/results.json new/results.json --save collection.json
python - <<'PY'
import hashlib
import json

def sha(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

timeline = {
    "schema": "pkcs11-check/timeline/1",
    "steps": ["old", "new"],
    "tracks": {"policy-a": {
        "old": [sha("old/results.json")],
        "new": [sha("new/results.json")],
    }},
}
with open("versions.json", "x", encoding="utf-8") as target:
    json.dump(timeline, target, indent=2)
PY
pkcs11-check characterize collection.json --timeline versions.json \
  --requirements examples/characterization/migration.json --output json
```

One source can appear in at most one cell. Two byte-identical copies are
not independent evidence. A step can have many sources. Each group must
still have **one** eligible source satisfying every item in that cell.
Do not join a case from one ledger to a case from another.

## Read the result and update it

`application.evidence` lists the observations and holds.
`application.timeline` contains:

- `by_step`: tracks with at least one full witness per step;
  `continuous_tracks`: tracks with a witness at **all** steps. A witness is
  existential. A `mixed` cell has both matching and nonmatching eligible
  sources. Inspect `other_eligible`, `held` and the original source counts.
  The command does not erase a conflicting result.
- `pending_sources`: expected digests not yet supplied. `unassigned_sources`
  are supplied sources of this basis that are not in the map. Neither can
  supply a witness. Pending sources do not invalidate an existing observation,
  but they prevent a comparison of changes across that step.
- `tracks`: exact per-cell identities, observed gaps and the smallest
  combinations lost or gained on adjacent comparable steps. A step with
  only held, missing or unmapped evidence does not establish a loss. If
  recorded summary context changed, check it before interpreting a change.
  There is no deployment identity inference from an occurrence ledger.
- Optional `grouping`: any candidate track for one group must cover that
  group at every step. A track may witness both groups. The result names
  tracks whose removal would eliminate all allowed solutions, considering
  even solutions with nonminimal changes. That is not independent redundancy.

Use a new snapshot when a missing file arrives. You need not recreate
the earlier evidence:

```bash
pkcs11-check characterize collection.json later/results.json --save next.json \
  --timeline versions.json --requirements examples/characterization/migration.json
```

To fill a pending slot, the file must match its expected digest. A new
observation with a different digest stays unassigned until you explicitly
update your map. Keep that map, the question and the profile. The profile
does **not** embed the question, the timeline, or file locations. Review
all three before sharing; hashes and labels can identify a system.

## Which archives are worth retrieving first?

For **summary acceptance labels**, the JSON field `application.timeline.recovery`
answers one question: could any named track supply a single joint witness for
the entire unsplit requirement at every declared step? It never recommends
running a provider. The timeline map must list every file you intend to
consider, including the digests of files not yet available.

Suppose blue already matches at v1 and awaits file A at v2. Green has a v1
gap with no expected file left, and awaits B at v2. Both A and B are pending,
but only A can settle this particular question. If A arrives and matches, blue
witnesses continuity; if it is valid but held or nonmatching, the declared
archive will not establish continuity. Simply **not finding A** cannot establish
that conclusion. B still matters for checking green, for other questions and
for the full evidence inventory.

- `pivotal_pending`: file digests that could change the answer in some
  completion of the unknown observations; `other_pending` is the rest.
  Neither list predicts what the files contain.
- `min_reads_for_witness`: smallest possible number of missing files that
  could establish a witness. In a shortest viable track obtain one matching
  summary per missing step. Look up its exact candidate digests in
  `tracks[track].steps[step].pending`.
- `min_reads_to_rule_out`: smallest possible number that could rule out a
  continuous witness **in this inventory**. For each viable track, exhaust
  every file in one of its listed cheapest open steps without finding a
  match. These counts are alternatives under favorable outcomes, not a
  guaranteed schedule, provider verdict, or upper bound on retrieval cost.
- A zero means the corresponding question is already settled by the supplied
  summaries. A JSON null means that result cannot be established by any
  valid completion of this map. The original gaps, contradictory observations
  and unmapped sources remain visible even after this question is settled.
- No such bounds are issued for case ledgers: a newly arrived ledger might
  expose a conflicting export of the same raw stream and put existing
  observations on hold. The assessment also does not apply to a two-group
  workaround, adding new source IDs, changed hashes, or replacing evidence.

## Format and limits

Use `--timeline` with `--requirements`, not `--against`. Timeline JSON is
limited to 2 MiB, 512 tracks, 4,096 track/step cells and 4,096 source
references. Step names are unique in their declared order. Step and track
labels start with an ASCII letter or digit and use at most 48 ASCII letters,
digits, hyphens, underscores or periods. A missing track/step entry is an
unmapped cell. The `scope_digest` covers the normalized map.

For large boundaries the first 16 combinations are shown. When there are
more, the corresponding `minimal_gaps_exact`, `lost_exact` or `gained_exact`
object retains the **entire** set, including the preview. It gives the count
and a hexadecimal bitset. Number the names from zero in `role_order`. For
a subset, sum `1 << index` over its members to obtain its mask. Bit number
`mask` in the bitset means that exact subset belongs to the boundary.
This needs at most 4,096 bits even for twelve requirements.
