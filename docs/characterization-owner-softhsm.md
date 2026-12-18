# Owner-run reviewed Debian SoftHSM characterization

Use only an installed wheel built from the intended reviewed checkout, not
an editable installation. Use an isolated installation with exactly one
framework distribution. This opt-in route is for a fresh software token.
It never accepts a provider path, existing data directory, PIN, slot, URL,
recovery command, or ambient target configuration.

1. On Linux x86-64 with working unprivileged user namespaces, install the
   pinned `pkcs11-check` wheel in a trusted environment. The host must have
   Debian's reviewed trixie keyrings, `sqv`, `dpkg-deb`, `readelf`, `unshare`,
   and bubblewrap with descriptor mounts and seccomp support.
2. Present one local offline bundle. The Debian inputs in
   [preflight](characterization-disposable-debian-preflight.md), the Python
   package list in `disposable_python_lock.tsv`, and the 31 Linux CPython
   3.13 wheels in `disposable_wheel_lock.json` are required. Put the Debian
   metadata and named `.deb`s in its root, and the wheels in `wheelhouse/`.
   The package locks are distributed with the framework wheel.
3. Optional check, with no execution:

       pkcs11-check characterize --disposable --inspect-softhsm-runtime /absolute/offline-bundle

   Expect `Verified exact Debian and wheel inputs; no execution.` A rejected
   input or unsupported host is not a provider verdict.
4. To **actually run** the separately scoped owner-only software fixture:

       pkcs11-check characterize --disposable --run-reviewed-softhsm /absolute/offline-bundle

   This first runs the provider-free synthetic fixture qualification inside
   the staged Debian runtime, with no provider module in its filesystem.
   A separate isolated subprocess verifies its own admission before any
   native load. It will initialize one new token in an initially empty
   private tmpfs, use only ephemeral generated PINs, run the packaged
   disposable cases, and destroy the writable state on exit. It will never
   open a host token or fall back to ambient libraries, configuration,
   credentials, network, or the generic `--disposable --module` route. It
   rejects unexpected inherited descriptors before loading the provider.

Success or test failures may produce a native report path for the existing
reporter. For example:

    pkcs11-check-report characterize --report /path/to/the-owner-report.jsonl

Only bounded, canonical, versioned observation rows and pytest phase statuses
leave the capsule; arbitrary worker stdout/stderr, tracebacks, PINs, and
token state do not. PINs are generated for the ephemeral fixture and are
not exported; this is not a memory-zeroization guarantee. The owner-only
route does not write native `results.json` or export native C-function call
counters; those are available with the ordinary runner's native results.
Missing counters are not zeros. A missing report means outcomes are unknown,
not unsupported. Test coverage reflects the exact packaged case roster and
fixture. Direct pytest and generic execution of these cases remain held
outside an admitted process.

A source and runtime candidate can be verified offline with inert stand-ins.
That is not a claim of a measured SoftHSM result. Owner execution is a
separate, explicit step with effects confined to its temporary fixture.


The host-specific bare-root qualification is not part of hosted synthetic CI.
On a host with the required namespaces, compiler and static linker, run it
explicitly with only an inert test executable:

    pytest -q tests/native/characterization_inert_capsule_manual.py

Unsupported host prerequisites fail this explicit qualification; they are
not silently skipped or interpreted as a passing launcher.
