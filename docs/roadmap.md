# Roadmap

A non-binding view of where pkcs11-check is heading, so users can see what is
planned or under consideration. Nothing here is a dated commitment; current
behavior is documented in the README and the rest of `docs/`.

## Planned / under consideration

- *Easier scoping-out of unsupported curves and mechanisms.* PKCS#11 has no
  per-curve capability flag, so the suite finds an unsupported EC curve within
  the announced range of sizes only by trying it; a clean rejection is recorded as a
  `not_operational` deviation, and across a whole vector file one capability gap
  becomes thousands of `not_operational` xfails (see
  [interpreting-results.md](interpreting-results.md)). Today
  `--expected-failures` compares such results with a reviewed list (see
  [commands.md](commands.md)), but the cases still run. A simpler way to
  tell a run which curves / key sizes / mechanisms a module implements would
  skip those families up front. This is run scoping (what to exercise), supplied
  per run by the user - not a shipped per-provider allowlist - so result
  classification stays provider-neutral.

- *Exact coverage of return-code conditions.* The compliance report estimates
  how many conditions of the return-code tables a run checked. Recording each
  condition where a test evaluates it would replace the estimate with a count.

- *More call statistics.* The call counters count calls, return values and
  mechanisms, and `processes.jsonl` has processes, times, threads and sessions.
  Under consideration: key types and sizes, how often a key is used, and
  lengths for each mechanism (issue #87). No secrets, handles or labels would
  be recorded.

- *The token in `results.json`.* The file names the module, its version and the
  test data. The model and the firmware version of the token are still missing.

- *Rate-limit-aware results.* Tell a documented throttle signal apart from a
  generic error: `CKR_DEVICE_ERROR` by itself does not prove rate limiting.
  [Bootstrap recovery](architecture.md#key-design-decisions) is not a
  test-body retry, and `--ckr-strict` governs selected return-value
  comparisons, not retries inside an SDK. Before any opt-in retry is
  considered, name the provider-specific signal, what the client already
  retries, and which operations are safe to repeat. Keep the first
  observation and every FAIL or XFAIL separate from any later success.
  Leave the default verdict and coverage untouched, and infer no
  service-request counts from test or session counts.

- *PKCS#11 v3.3.* The suite follows the published v3.2. Identifiers from
  drafts are not built in, except for the two ML-DSA mechanisms with an external
  mu. For others, `--vendor-mechanism` accepts the number that a module uses (see
  [configuration.md](configuration.md)). Support for v3.3 is considered once the
  standard is published.

- *A full provider round on Windows.* The Windows ABI is supported and CI runs
  smoke and contract tests there (see
  [platform-support.md](platform-support.md)). Running the full suite against
  more modules on real Windows remains future work.

- *Removable tokens.* Slot events are covered with stand-ins; a trial with a
  physical reader is still open (issue #471).

- *Wider interop simulators.* Provider-generated in-band IV profiles,
  proxy/loader mutable-parameter preservation checks, and broader
  mutable-output simulator targets.

- *Fuzzing / external fuzzer hooks.* Exposing the input-boundary probes to
  external fuzzers is under consideration.
