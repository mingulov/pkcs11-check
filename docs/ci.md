# Checks in CI

`pkcs11-check ci` tests a module, compares it with an older report, and says with one exit code
whether the job may pass. It works in each CI service and at home in the same way. For GitHub
there is the action [p11lab/check](https://github.com/p11lab/check), which calls this command.

```bash
export P11TEST_PIN=1234
pkcs11-check ci --module ./libmodule.so --output-dir report --baseline main-report
```

Build the module and make a token for tests before. The PIN comes only from the environment.
`pkcs11-check ci --help` has all options.

## The phases

`ci` checks its options, gets the test vectors of `--fetch-data`, runs the tests, and with
`--profile full` measures the first token. Then it compares and decides, whatever became of the
phases. It runs in the folder where it is called, and `pkcs11_check.toml` counts as with `test`.

- `--workers N` needs a `--worker-config` with at least N tokens.
- `--fetch-data "wycheproof cctv"` takes several names, or `all`. The download gets no PIN.
- `--profile full` needs complete tests, and the same token as the tests.
- `--known-failures-starter` writes the failed tests into `known-failures.toml`, as a first list
  for `--known-failures`.
- Each process confirms the token before it logs in. A token whose label and serial number are no
  valid text is refused; `test` takes it.
- After Ctrl-C or SIGTERM the results so far are written, and the run is incomplete. A second
  signal ends the phase at once. On Windows only Ctrl-C works like that.

## Results

| Result | Exit code | Meaning |
|---|---|---|
| `pass` | 0 | Nothing blocks. `REVIEW` in the heading: look at it all the same |
| `fail` | 1 | The tests ran, and something blocks |
| `error` | 2 | No test has a result: a wrong option or PIN, no token, no test vectors, or no test was selected |

Each of them has a `ci.json`. Only after an unknown option, or if the output folder cannot be used,
there is none, and the exit code is 2.

A run is `incomplete` if a phase or the profile was cut off, a token was lost, or a test has no
result. It never passes, and it should not be the baseline of a later run. The results that it
has are shown all the same.

## What blocks

`--fail-on-findings` chooses the column.

| Situation | `auto` | `true` | `false` |
|---|---|---|---|
| A test passed before, and fails, is skipped or is xfailed now | fail | fail | shown |
| A mechanism is gone | fail | fail | shown |
| A new failure, or an old one | review | fail | shown |
| A failure that the list of known failures does not have | fail | fail | shown |
| A known failure is not as listed any more | fail | fail | shown |
| The list cannot be applied, for example because the log is not whole | fail | fail | shown |
| A crash, no answer in time, or an error around a test | fail | fail | fail |
| The run is incomplete, or the profile that was asked for | fail | fail | fail |
| Tests of the baseline are gone | review | review | shown |
| Every test was skipped | review | review | review |
| The baseline cannot be compared | review | review | review |
| The same with `--require-baseline` | fail | fail | fail |
| A measurement of the profile got an unexpected answer | shown | shown | shown |
| The report of `--since` cannot be compared | shown | shown | shown |

A crash blocks also if the baseline has it too. With `--known-failures` a failure of the baseline
that is not in the list is for review, and a new one blocks. A test that saw a crash in a helper
process is a failed test, so it can be in the list.

## The older report

`--baseline` is the report that the run must not be worse than. `--since` adds a list of changes,
for example since the last release, and never blocks. Both take the folder of a saved report.
`--baseline-name` says what to call it, `--baseline-sha` of which revision it has to be, and
`--baseline-missing` why there is none. `--since` has the same three.

Only reports with the same conditions are compared: the same `--id`, file name of the module,
crypto library, version of pkcs11-check, tests, `--interface`, and a PIN in both or in none.
Otherwise the page says `NOT COMPARED` and why. Another version of the same crypto library is
compared and named. To compare builds with different libraries, give both the same
`--backend-family`.

A report of `pkcs11-check test` or of the old action can be a baseline too. It does not have all
of these facts, and the page says which are unknown. `--require-baseline` needs them all, and a
result for each test of the baseline.

## Files

| File in `--output-dir` | For |
|---|---|
| `summary.md` | The result, the first findings and the next step; the rest is folded. Under 50 KB |
| `page.md` | The same and all details, open |
| `ci.json` | Programs: result, reasons, phases, findings and changes |
| `outputs.txt` | The next step of a CI job: one `key=value` in each line |
| `results.json`, `report.jsonl` | The tests. Keep both: with them this report is a baseline |
| `profile/` | The measurements of `--profile full` |
| `log.txt` | The output of each phase |

`outputs.txt` has `result`, `incomplete`, `regressions`, `passed`, `failed`, `crashed`,
`timeout`, `skipped`, `xfailed`, `error`, `total`, `baseline-status`, `since-status`,
`usable-as-baseline` and `headline`. A number that nobody knows is empty. The two statuses are
`none`, `compared` or `not-compared`.

## Saved reports

`pkcs11-check-report compare` makes the same report again from saved files, without the module:

```bash
pkcs11-check-report compare new-report --baseline main-report --output-dir compared
pkcs11-check-report compare openssl botan aws-lc --output-dir compared
```

With one report it takes the same options about older reports and about what blocks.

## Several builds side by side

Several reports are builds side by side: providers, or one module with several crypto libraries.
None of them is the older one, and their order does not matter. Each build has its own result
under `--fail-on-findings` and `--known-failures`, and one that fails blocks. A difference
between builds is for review and never blocks.

The page has for these builds:

- the mechanisms that all of them advertise, and those that worked in all of them: at least one
  test or measurement had the right result in each build. It says with which keys or curves;
- the tests that all of them have, and how many ended in the same way. Another CKR or another
  reason is a difference; other numbers or bytes in the same message are none;
- each difference, by mechanism and function. Up to five builds are columns; with more builds, or
  with long names, each answer names its builds;
- mechanisms, key sizes, flags and limits that are not the same;
- how many tests only some builds have. Their names are in `ci.json`.

The profiles are compared for the builds that have a whole one, and the others are named. Tests
and profiles are compared only if all builds have the same version of pkcs11-check and the same
choice of tests.

`--expected '["openssl", "botan"]'` names all builds that have to be there, and `--jobs-result`
is the result of the jobs that made them. The name of a build is its `--id`, or else its folder.
The comparison is `incomplete` and fails if

- a build is missing, is there twice, or nobody expected it;
- the jobs did not end with `success`;
- a report is damaged, has no `report.jsonl`, or is of an incomplete run.

What is there is compared all the same. With one of these two options, builds that cannot be
compared fail too.

In `ci.json`, `builds` has the result of each build, and `comparison` has `tests`, `mechanisms`,
`profiles`, `differences`, `only_some`, `offered_by` and `facts`. What nobody knows is `null`. The
numbers in `outputs.txt` are the sums of all builds.

## Changes from pkcs11-check-action v1

| Situation | v1 | Now |
|---|---|---|
| A crash, no answer in time, an error around a test, or an incomplete run, with `false` | pass | fail |
| One of these, and the baseline has it too or is missing | pass | fail |
| An error around a test, without a baseline | pass | fail |
| A new test fails, with `auto` | fail | review |
| A failure that the baseline has too, with `true` | pass | fail |
| A mechanism is gone, but no test that passed | pass | fail |
| Tests that passed are gone | fail | review |
| A known failure passes now, with `--fail-on-now-passing` | fail | shown |
| A profile that was asked for and was cut off | pass | fail |
| The baseline is of another version of pkcs11-check | compared, never blocks | not compared |
| The baseline has another crypto library or other tests | compared | not compared |
| The baseline is a damaged file | fail | review |

A run that is not compared is judged like one without a baseline.
