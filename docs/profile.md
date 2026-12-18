# Provider Behavior Profile

`pkcs11-check profile` runs the dedicated measurement cases through the existing
native `test` command. It does not replace the ordinary conformance suite or
provide a new provider runner. A **quick** strategy selects a fixed small sample;
a **profile** is the measurement objective and its resulting evidence.

Preview public, read-only measurements without loading a provider:

```sh
pkcs11-check profile --list
pkcs11-check profile --quick --list
pkcs11-check profile --full --list
pkcs11-check profile --target testcases/characterization/probe_public_digest.py --list
```

With no explicit targets, the default is the full eligible read-only roster.
`--target` accepts exact dedicated files or node IDs, including those printed
by `--list`. Repeat it to select several. `--ignore` subtracts an exact file or
node; `--match` intersects with the native pytest keyword expression. None
adds unrelated cases. Every selected case is sent as an exact node ID, even
when the selection covers an entire file.

`pkcs11-check profile --disposable --list` adds session-object candidates to
the listing. It does not admit them or measure anything. `--quick` selects a
representative subset of the chosen scope, rather than a different objective.

Only on an already configured, authorized local test module selected by the
operator:

```sh
pkcs11-check profile --module /path/to/authorized-test-module.so --slot 0 --run-dir new-profile-run
```

Only on an already configured, authorized **disposable** target, the operator
can add the session-object cases to the read-only roster:

```sh
pkcs11-check profile --module /path/to/authorized-disposable-module.so --slot 0 \
  --interface 2.40 --disposable --run-dir new-disposable-profile
```

Select the verified present-token slot **index**; the directory must not
exist. A run selecting session-object cases requires explicit `--slot` and
file/test isolation. The opt-in is the operator's assertion of authorization
and disposable configuration, not a tool verification of the device, token,
provider dependencies, configuration or sandbox. A private transient receipt
pins module path and bytes, slot index, requested interface and session-object
scope; exact node targets separately restrict the run. The added cases only
use their own session objects in read-only public serial sessions without
login, and can record refusal as measured behavior. Profiling never provisions
a module or token, borrows a PIN or runs external provisioning/recovery. The
normal runner and configured isolation handle tests; file isolation is not a
security sandbox. `--timeout` is a
**per-test** timeout, not a whole-profile time budget. A useful profile within
five minutes is a target, not a measured runtime guarantee.

The new run directory records a *planned* selection (`case-nodeids.txt`,
`profile-selection.json`), and the unchanged artifacts the native runner
managed to write (`report.jsonl`, `results.json`, and state/policy if present).
A plan is not evidence that a case ran. The CLI warns when exact planned identities
have no matching native phase record; that is not evidence of non-support. Preserve raw evidence even on a
nonzero native exit. The separate `pkcs11-check-report` command reads saved
reports without a provider; see the [reporter guide](characterization-reporter.md).
A measured mismatch or refusal is distinct from whether the test collected
its evidence successfully. Missing or partial evidence is unknown.
