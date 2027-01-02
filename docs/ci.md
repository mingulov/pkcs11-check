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

- `--workers N` needs a `--worker-config` with at least N tokens. If there is an older report, the
  test files that took longest in it start first.
- `--fetch-data "wycheproof cctv"` takes several names, or `all`. The download gets no PIN.
- `--profile full` needs complete tests, and the same token as the tests.
- `--known-failures-starter` writes the failed tests into `known-failures.toml`, as a first list
  for `--known-failures`. Deviations are not in it, see [below](#failures-and-deviations).
- Each process confirms the token before it logs in. A token whose label and serial number are no
  valid text is refused; `test` takes it.
- After Ctrl-C or SIGTERM the results so far are written, and the run is incomplete. A second
  signal ends the phase at once. On Windows only Ctrl-C works like that.
- A short decision is there at any time: `fail` and `incomplete`, with the numbers of the tests as
  soon as they are known. It is for a run that is killed: GitHub gives a cancelled step 10 seconds,
  and the whole report of a large run can take longer. `finished=false` in `outputs.txt` means that
  `pkcs11-check-report compare` still has to make the page.

## Results

| Result | Exit code | Meaning |
|---|---|---|
| `pass` | 0 | Nothing blocks. `REVIEW` in the heading: look at it all the same |
| `fail` | 1 | The tests ran, and something blocks |
| `error` | 2 | No test has a result: a wrong option or PIN, no token, no test vectors, or no test was selected |

Each of them has a `ci.json`. Only after an unknown option, or if the output folder cannot be used,
there is none, and the exit code is 2.

A run is `incomplete` if a phase or the profile was cut off, a token was lost, a test has no
result, the profile is of another module or another version of it than the tests, or the module
did not get its own library (see below). It never passes, and it should not be the baseline of a
later run. The results that it has are shown all the same.

The heading has the number of failures and deviations, and of their causes: many tests can show one
fault. The heading of a run with nothing to look at has the tests that were chosen, and their numbers. The
page says which `--fail-on-findings` was used, and when there was no baseline.

## Failures and deviations

| Result of a test | Meaning | What to do |
|---|---|---|
| passed | The module did what the standard says | |
| failed | The module did something wrong, or contradicts itself | Repair it |
| deviation | The module differs from the standard in a milder way | Look at it: nobody expects it |
| skipped | Not tested: the module does not offer it, or the test had no data | See the reason |

The files for programs call a deviation `xfailed`. The page has four kinds of it:

- **offered, but does not work**: the module has the mechanism in its list, and then refuses a valid
  request with a clean error, for example because it does not know the curve;
- **wrong error code**: a bad request is refused, but not with the code that the standard gives;
- **differs from the standard**: another difference, for example a missing attribute;
- **works, but is not announced**: the module does more than it says.

Tests with one cause are one line: the same function with the same code or, for a mechanism that
does not work, also the same family of mechanisms; otherwise the same text without its numbers. The
curves and key sizes are beside it, and "other texts" says that more than one request got the code.

A deviation that somebody has looked at and accepts can be in the list of `--known-failures`, with
the same fields as a failed test: then it is no news. The first list does not have the deviations,
because it is for what blocks, and a module can have more of them than such a list can hold (1 MiB).
To add one, take `reason`, `kind`, `operation`, `mechanism`, `actual_ckr` and the other fields from
its record in `report.jsonl`, see
[the format](commands.md#review-known-findings-without-deselecting-tests).

## A module with its own OpenSSL

Python loads OpenSSL too. If that is a shared library, as in the Python of most Linux systems, the
loader gives the module this one, because the name `libcrypto.so.3` is the same. The `RPATH` of the
module does not count then, and the tests are about a wrong library. `test` and `doctor` warn about
it with both paths, and `ci` fails. Use a Python that has its OpenSSL inside:

```bash
uv tool install --managed-python pkcs11-check
```

On macOS this Python has its OpenSSL inside as well. On Windows it does not: there a module can get
the `libcrypto-3-x64.dll` of Python if its own one has the same name, and nothing warns. Link OpenSSL
into the module there, or give its file another name. Only Linux is checked, and only the
libraries that the system loads together with the module.

## What blocks

`--fail-on-findings` chooses the column.

| Situation | `auto` | `true` | `false` |
|---|---|---|---|
| A test passed before, and fails, is skipped or is a deviation now | fail | fail | shown |
| A mechanism is gone | fail | fail | shown |
| A new failure, or an old one | review | fail | shown |
| A new deviation, or an old one | review | review | shown |
| A failure that neither the list of known failures nor the baseline has | fail | fail | shown |
| A known failure is not as listed any more | fail | fail | shown |
| The list cannot be applied, for example because the log is not whole | fail | fail | shown |
| A crash, no answer in time, or an error around a test | fail | fail | fail |
| The run is incomplete, or the profile that was asked for | fail | fail | fail |
| Only a part could be compared with the baseline | review | review | shown |
| Every test was skipped | review | review | review |
| The baseline cannot be compared | review | review | review |
| The same with `--require-baseline` | fail | fail | fail |
| A measurement of the profile got an unexpected answer | on the page | on the page | on the page |
| The report of `--since` cannot be compared | on the page | on the page | on the page |
| One of several builds had failed when its report was made | fail | fail | fail |

`review` and `shown` do not block. In both cases the heading says `REVIEW`, and `outputs.txt` has
`review=true`. What is only "on the page" changes neither.

A test that was skipped, was not there or failed before, and is a deviation now, is a new deviation.
The page names it as such. It is not called repaired if it failed before.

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

The heading says `compared in part`, and never "no regression", if

- tests of the baseline are gone, or the baseline is a run that did not end or is damaged;
- one of both has no `report.jsonl`, so most passed tests have no name;
- one of both has no list of mechanisms, so nobody knows whether one is gone;
- nobody knows the file name of the module or the version of pkcs11-check of one of both, or only
  one of them names its crypto library.

A report of `pkcs11-check test` or of the old action can be a baseline too. It does not have all
other facts, such as the PIN, and the page says which are unknown. `--require-baseline` needs them
all, and a whole comparison.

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

`outputs.txt` has `result`, `incomplete`, `finished`, `review`, `regressions`, `passed`, `failed`,
`crashed`, `timeout`, `skipped`, `xfailed`, `error`, `total`, `baseline-status`, `since-status`,
`usable-as-baseline` and `headline`. `xfailed` is the number of deviations. `review` is `true` if
the result is `pass` and there is something to look at. A number that nobody knows is empty. The two
statuses are `none`, `compared` or `not-compared`.

## Saved reports

`pkcs11-check-report compare` makes the same report again from saved files, without the module:

```bash
pkcs11-check-report compare new-report --baseline main-report --output-dir compared
pkcs11-check-report compare openssl botan aws-lc --output-dir compared
```

With one report it takes the same options about older reports and about what blocks.

A report of `ci` has to have its `ci.json`. If that is damaged, has another format, is from another
run, or is missing beside `log.txt`, the run is incomplete. A report of `pkcs11-check test` has none
and needs none. If `report.jsonl` is missing, a single report is judged by its numbers, and the page
says so. The result that the report had when it was made is shown if it was not `pass`.

## Several builds side by side

Several reports are builds side by side: providers, or one module with several crypto libraries.
None of them is the older one, and their order does not matter. Each build has its own result
under `--fail-on-findings` and `--known-failures`, and one that fails blocks. So does one that had
failed when its report was made, for example against its own baseline. A difference between builds
is for review and never blocks.

The page begins with what blocks: a crash, also one in a helper process of a test, then a
regression that made a build red. It has for these builds:

- the mechanisms that all of them advertise, and those that worked in all of them: at least one
  test or measurement had the right result in each build. It says with which keys or curves;
- the tests that all of them have, and how many ended in the same way. Another CKR or another
  reason is a difference; other numbers or bytes in the same message are none;
- each difference, by mechanism and function, first those of tests that each build ran. Tests
  with the same pattern of answers are one row, with their number and up to three reasons. Up to
  five builds are columns; with more builds, or with long names, each answer names its builds;
- mechanisms, key sizes, flags and limits that are not the same;
- how many tests only some builds have. Their names are in `ci.json`.

The list of builds has the failures and the deviations of each build as numbers.

What `--build`, `--crypto-backend` and `--backend-family` say of a build is in the list of builds.

The profiles are compared for the builds that have a whole one, and the others are named. Tests
and profiles are compared only if all builds have the same version of pkcs11-check and the same
choice of tests.

`--expected '["openssl", "botan"]'` names all builds that have to be there, and `--jobs-result`
is the result of the jobs that made them. The name of a build is its `--id`, or else its folder.
Without `--expected` the page says that only the given reports were looked at. The comparison is
`incomplete` and fails if

- a build is missing, is there twice, or nobody expected it;
- the jobs did not end with `success`, and no report here explains it. If all reports are there and
  whole, and one of them is red itself, then the failed job is that one: the comparison fails, but
  it is complete;
- a report is damaged, has no `report.jsonl`, or is of an incomplete run.

What is there is compared all the same. With one of these two options, builds that cannot be
compared fail too.

In `ci.json`, `builds` has the result of each build, and `comparison` has `tests`,
`not_run_by_each`, `mechanisms`, `profiles`, `differences`, `only_some`, `offered_by` and `facts`.
`not_run_by_each` is how many of the different tests are only different because some build does not
support or skipped them. The heading counts the others. What nobody knows is `null`. The
numbers in `outputs.txt` are the sums of all builds.

## Changes from pkcs11-check-action v1

| Situation | v1 | Now |
|---|---|---|
| A crash, no answer in time, an error around a test, or an incomplete run, with `false` | pass | fail |
| One of these, and the baseline has it too or is missing | pass | fail |
| An error around a test, without a baseline | pass | fail |
| A new test fails, or one that was skipped before, with `auto` | fail | review |
| A failure that the baseline has too, with `true` | pass | fail |
| A mechanism is gone, but no test that passed | pass | fail |
| Tests that passed are gone | fail | review |
| A known failure passes now, with `--fail-on-now-passing` | fail | shown |
| A profile that was asked for and was cut off | pass | fail |
| The baseline is of another version of pkcs11-check | compared, never blocks | not compared |
| The baseline has another crypto library or other tests | compared | not compared |
| The file of the module has another name | compared | not compared |
| Another `--interface` or `--id`, or a PIN in only one of both | compared | not compared |
| The baseline is a damaged file | fail | review |

A run that is not compared is judged like one without a baseline.
