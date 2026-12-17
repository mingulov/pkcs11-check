# Characterize a trusted PKCS#11 module

Start with `pkcs11-check characterize --list` to see the dedicated cases. This lists tests; it does not open a module or run the ordinary conformance suite. Then, on an authorized software test token:

```console
pkcs11-check characterize --module /path/to/your/provider.so --slot 0 --run-dir first-run
```

Use the library you already use with `pkcs11-check test`, its normal configuration (for example `SOFTHSM2_CONF` for SoftHSM), and a present-token slot **index**. Do not initialize a working token to try this. The module is trusted native code; process isolation and read-only sessions do not sandbox it. Platform support follows the existing provider loader and runner. This slice has not been validated on every supported platform or on hardware.

The initial two questions are precise: does the selected slot produce the RFC 6234 SHA-256 digest of `abc` in one shot, and when split into the updates `a` and `bc`? The dedicated tests request serial read-only sessions without logging in, generating keys or enumerating token objects. A missing advertisement skips that case; it is **not** a negative statement about every possible configuration. Existing metadata collection and module initialization still occur in a live run. External provisioning/recovery commands are not part of this public suite. There is no separate token database, sandbox program or historical result required by this command.

The initial slice uses the regular native test command and retains its pytest
phase labels. The table answers two independent questions:

- **Collection**: `passed` means a trustworthy observation was captured, not
  that the implementation met the known answer. `failed` means no trustworthy
  result (for example a timeout, missing observation, or unconfirmed cleanup).
  `skipped` means no measurement was made because a precondition was not met.
- **Feature**: `demonstrated`, `unsupported` (an explicit function refusal),
  `rejected` (the provider rejected the mechanism or parameters), or `mismatch`
  (returned bytes differed from the oracle). Missing evidence is
  `inconclusive`, never an unsupported-feature claim. Mechanism advertisement
  is shown separately. Native XFAIL/XPASS is expected-failure context, not
  evidence of support or incompatibility.

For example, `Collection: passed; feature: mismatch` records a successful
measurement of wrong output. A clean run can exit zero with that result; use
the feature column, not the command status, to judge the operation you asked
about. A partial ledger can still display recorded phases. Do not infer
universal streaming support or algorithm strength from one public vector.

Each invocation creates a new run directory. Keep its ordinary `results.json`, `report.jsonl`, exported `evidence.jsonl` and native state together for subsequent evidence review. Missing artifacts are reported and failures remain nonzero. An existing output directory is refused instead of overwritten. Treat provider-identifying run artifacts as private by default. To review them without reloading the module, pass `results.json` to the [saved-evidence workflow](characterization.md). The optional native ledger is an independent source; its location alone does not establish a shared run identity.

## Extending the suite

Put dedicated pytest test functions in `pkcs11_check/testcases/characterization/probe_*.py`. They reuse the installed pytest plugin, shared fixtures, standard operation recipes and native result hooks. The frontend selects **only those dedicated files**; the normal package test sweep does not discover `probe_*.py` files. Don't import or alias ordinary conformance test functions. Add execution evidence before describing a new case as validated against a provider. Additional external plugin discovery isn't required.
