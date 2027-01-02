# pkcs11-check

CLI-first PKCS#11 test suite with segfault survival, interface forcing, and pytest plugin.

## Quick Reference

- **Language:** Python 3.12+ (floor is 3.12: PEP 695 generics + `type` statements; no 3.13-only features)
- **Package manager:** uv
- **Build backend:** hatchling (src/ layout)
- **CLI framework:** typer + rich
- **Config:** pydantic-settings (TOML + CLI + env)
- **Testing:** pytest (meta-tests in `tests/`, product test cases in `src/pkcs11_check/testcases/`)
- **Linting:** ruff
- **Type checking:** mypy --strict
- **PKCS#11 binding:** pkcs11_check.raw (pure ctypes, no C compilation)

See [docs/commands.md](docs/commands.md) for all build/test/docker commands.
See [docs/architecture.md](docs/architecture.md) for codebase structure, modules, and test writing guide.
See [docs/interpreting-results.md](docs/interpreting-results.md) for guidance on why xfail and fail counts in results can be large and for the evidence-integrity release gate.

## Git workflow - CRITICAL

- Work on a task's feature branch and open or update its PR against `main`. A task may contain multiple independently tested commits; follow the user's requested PR scope.
- Commit each finished bounded change with a conventional message after its relevant tests/lint and independent review pass. Push the feature branch and open or update the PR when it is green.
- Agents never merge branches, push to `main`, tag, amend, rebase, or otherwise rewrite history without an explicit user request in the current session. Merge and release decisions remain with the user.
- Worktrees: use `.worktrees/` directory (gitignored)
- Preserve unrelated changes, stashes and worktrees.

## Coding Rules

> Prose in this file uses long, unwrapped lines (one logical line per bullet/paragraph) so more fits in a line-limited read; do not hand-wrap at ~80-100 cols. The `Line length: 100` convention below is for Python code only.

### Release notes and versions
- Write for a user upgrading from the previous PyPI release. Follow [docs/releasing.md](docs/releasing.md). Keep `CHANGELOG.md` for public releases only. Its top entry becomes the GitHub Release during publication.
- Keep working versions out of the changelog. Use `X.Y.Z.devN` for new development cycles. Accumulate significant changes by topic in `docs/releases/X.Y.Z.md` under `# pkcs11-check X.Y.Z (draft)`. Small fixes can wait for the public summary.
- During release preparation, finalize the page and link it from a short English summary. Put migration steps, changed verdicts, CI behavior and risks to tokens first. Aim for under 200 words. Omit internal build history, review counts and changes superseded before publication.
- Run `python3 scripts/release_check.py` during development. For release preparation also run it with `--version X.Y.Z` to verify the stable base. Keep candidate numbers in the TestPyPI workflow input.

### Documentation updates - DO NOT update statistics after every change
- `docs/` holds durable user/design documentation only; release-train working material (inventories, maps, scaffolding) lives in the umbrella repo, never here, and any framework-side scaffolding is deleted on consumption, never merged to `main`.
- Do NOT update docs with exact test counts, pass/fail numbers, or Docker results after each code change
- Statistics are for OFFICIAL RELEASES only
- Exception: adding NEW sections or features to docs is fine
- Exception: updating Docker results table after a deliberate full Docker validation run is fine

### Test coverage philosophy - CRITICAL
- **NEVER skip, disable, or suppress real failures or crashes.** pkcs11-check exists to find and report module bugs. A segfault IS the finding.
- If a module crashes on valid parameters, that is a module bug to be reported, not a test to be skipped.
- Tests may only be skipped for **missing capabilities** (mechanism not advertised, v3.x function absent from the module) - never to hide broken behavior.
- **Name only what the test is about.** What a test merely needs on the way (some cipher, random input, a key) must not decide whether it runs: take it from a helper that finds another route and says so in the report (`block_cipher_or_skip`, `input_random_bytes`, the `_or_xfail` key helpers). See [docs/architecture.md](docs/architecture.md) "What a test is about and what it only needs".
- Do not add `pytest.skip()` or `pytest.xfail()` for crashes, segfaults, or unexpected errors.
- Acceptable skips: `rs.has_mechanism()` returns False, `@pytest.mark.needs_function("C_X")` when the module lacks that v3.x function, optional test data not present.
- Unacceptable skips: module segfaults, module returns wrong error code, module hangs.

#### Probe soundness - a crash IS a finding (do not relabel real reproducers "unsound")

A probe that passes a length/count larger than the buffer it provides, and the module crashes, is a **finding by default** - the security suite simulates an **untrusted caller**, and a module that feeds an unvalidated caller length into a memory op has a real vulnerability (CWE-20/120/131/190/789). Calling such a reproducer "unsound / harness-induced UB" requires a **specific** argument that the module did something *correct*; the default is: it is a finding.

The one genuine false-positive is a module that **correctly honors a large-but-valid length** by reading a buffer *we* under-provisioned. To separate that from a real bug, **do not delete the probe - make the buffer honest**: back the claimed length with a demand-zero mmap (`_HONEYPOT_MMAP_CODE` / `_HONEYPOT_PTR`) and re-run - still crashes → unconditionally real (internal / alloc-wrap / write-side overflow); crash disappears → it was contingent (a hardening note, not corruption). For un-mappable magnitudes (2^63 / 2^64 / ULONG_MAX) the verdict follows the marker: hostile-marked arms (the child executed the target call with an explicitly unbacked `honest=0` huge length) route crash/hang/return to a non-normative EXTENDED robustness note via `_observe_hostile_caller_robustness`, never a finding; no-marker arms (e.g. the message probes) stay strict - crash/hang is a finding via `assert_subprocess_completed`, with ASAN read-vs-write attribution pending. Scalar overflows (`ulTagBits`, `sLen`, `CKA_VALUE_LEN` value) are always sound. Full rule: [docs/probe-soundness.md](docs/probe-soundness.md).

### Test-outcome classification model - ONE RULE

Every test classifies `pass`/`xfail`/`fail`/`skip` by one provider-general rule. Classify by **what the module did versus what is correct** - the pivot is *direction*: the right thing done imperfectly is `xfail`; the wrong thing done (or a crash) is `fail`.

| Verdict | Positive op (valid input, advertised mechanism) | Negative op (must reject invalid input / policy) |
|---|---|---|
| **pass** | `CKR_OK` + correct output/value | rejects with the **expected** spec CKR |
| **xfail** | clean error - advertised but not operational | rejects with **some other** (clean) code |
| **fail** | a code that calls valid data invalid | - |
| **fail** | `CKR_OK` but **wrong** output/value | `CKR_OK`/accepted **and** it is a crypto-correctness break or a self-contradiction |
| **fail** | crash / hang | crash / hang |
| **skip** | capability genuinely absent | capability genuinely absent |

The files and pytest call a deviation `xfailed` (verdict `xfail`); texts for people say **deviation**.

**Core principle:** Self-contradiction = `fail`. A single honest deviation = `xfail`. **Verify the *effect*, not the return code.** `xfail` is the universal provider-general "noted deviation, investigate later" bucket - it is recorded, not hidden, and is **never gated on provider identity**. No per-provider config, baselines, or allowlists.

- The four self-contradiction classes (the `kind` field) that `fail` on acceptance: **crypto** (wrong/forgeable result), **policy** (attribute/permission - claimed a protection then violated it), **lifecycle** (claimed success then didn't honor it), **metadata** (derived-attribute invariant - two linked attributes that cannot both be true).
- Helpers (in `testcases/conftest.py`): `classify_negative_rv(rv, expected_rvs, *, label, allow_ok=False)` and `reject_or_classify(exc, expected_rvs, *, label)` for negative ops outside the table; `classify_policy_enforcement(*, claimed, violated, label)` for the policy kind; `classify_lifecycle_effect(*, claimed_success, effect_observed, label)` for the lifecycle kind. Table-driven negative sites use `assert_ckr()` (3-way) over `CkrExpectation` in `testcases/ckr/_ckr_spec.py`.
- **This supersedes** the "use `pytest.xfail()` for known module bugs" guidance below for the crypto-correctness and self-contradiction (policy/lifecycle/metadata) classes: those `fail`, they are not `xfail`ed.
- Full model + kind rules: [docs/classification-model-design.md](docs/classification-model-design.md).

Two spec-grounded refinements (advertised-capability-honesty model):
- **Sanctioned policy refusal = pass:** in the `test_mech_*` claim layer, a clean refusal with `CKR_OPERATION_NOT_VALIDATED` (PKCS#11 v3.2 validation-policy code) is conformant → **pass** + `compliance.note`. Any other clean refusal of an advertised (mechanism, operation) stays xfail.
- **Vacuous reject = xfail:** where a canonical operability probe says NOT_OPERATIONAL, a negative-op "rejection" never evaluated the input → **xfail**, not pass (INCONCLUSIVE never triggers this; WRONG_OUTPUT also leaves the pass untouched).
- **A wrong step on the way = xfail:** if a test works around a wrong answer (another unit, another parameter, other data), or its clean-up is wrongly refused, the test is **xfail** also when its end result is right. Record it with `classification.record_wrong_step()`, never with a note only. A note is for what the standard allows or leaves open. A failure still counts more.
- At claim-layer xfail sites the first refinement **supersedes** the "every CKR check must list SPECIFIC acceptable return codes" rule below; that rule remains in force for negative-op assertions.

#### At-source emission (how tests record verdicts)

Tests MUST record their verdict at the decision point via `classification.classify()` / `fail_as()` / `xfail_as()` / `assert_correct()` (or the existing `classify_*` / `assert_ckr` helpers, which now route through it) - NOT raw `pytest.xfail()` / `pytest.fail()` in `testcases/` (enforced by `tests/test_no_raw_xfail_fail.py`). The emitted record carries reason/kind/label/operation/mechanism/expected/actual and rides to `report.jsonl`; severity is derived centrally. The reason `unclassified` is **reserved** for the plugin's runtime gate (it auto-injects it for any un-migrated fail/xfail) and must NEVER be emitted by a test.
- reason ∈ {wrong_result, accepted_invalid, self_contradiction, oracle, crash (fail); not_operational, nonspec_reject, honest_deviation, undeclared_capability (xfail); sanctioned_refusal (pass)}; kind ∈ {crypto, policy, lifecycle, metadata}. See [docs/architecture.md](docs/architecture.md) "At-source test-outcome classification".
- Three further reasons exist that a **test must never emit**: `unclassified` (the plugin's runtime gate, above), and the two process-disposition reasons -- `harness_error` and `probe_incomplete` -- recorded by `assert_subprocess_completed`, which remains their only *disposition* emitter. An exception (D5): a parent-side protocol parser may record `probe_incomplete` itself for an UNEXPECTED provider CKR that leaves the required measurement incomplete, when recorded BEFORE the parent selects or raises the terminal disposition verdict (the exact-CKR occurrence lands first; an exit-path companion may follow). Expected CKRs keep their specific reasons regardless of timing. (Other parent-side `probe_incomplete` emissions exist for missing protocol structure -- missing terminal markers, result fields, or RV markers -- so D5 is an exception, not the one exception.)

#### `harness_error` is an exclusion filter, not a label - never infer it

`harness_error` is the only reason in `classification.HARNESS_REASONS`, and membership is a **positive claim that pkcs11-check itself is at fault**. It is costly: such a record is removed from the provider's fail total and every severity section (`report/render.py`), from the fail buckets (`report/health.py`), and from cross-provider correlation (`report/correlate.py`), then re-rendered under "harness errors - NOT provider findings ... excluded from every provider count above" and routed `HARNESS_FIX`.

So emit it ONLY when the harness announced its own defect -- an explicit `HARNESS_ERROR:` marker from a child, or a failure in our own code you have positively identified. **Never infer it from a child exit code you do not recognise.** A probe that detects a provider defect and raises a bare `AssertionError` exits 1 with a traceback, byte-identical in shape to a real harness bug; blaming the harness there published a module writing past a caller-declared output length as a defect in this tool, subtracted from that provider's counts.

Unresolved attribution belongs in **`probe_incomplete`** (fail/HIGH, deliberately NOT a harness reason): it states only that the measurement is missing, keeps the record in the provider's counts, and points the reader at the captured streams. The project's probe-soundness doctrine sets the default -- it is a finding until something shows otherwise. The verdict-selection reading governs the D5 exception above: pre-parse process evaluation computes readiness, not disposition, so only selecting or raising the terminal verdict closes the recording window.

A module that terminates the calling process (a C `exit()` from inside a PKCS#11 call, detected via the finalization sentinel `probe_main` writes) is `crash`, not either of these: it never returned a CK_RV.

### Error handling - CRITICAL
- **NEVER use a bare `except Exception: pass` or catch-all CKR check** - this hides real bugs. Every CKR check must list SPECIFIC acceptable return codes.
- Use predefined CKR tuples for common patterns:
  ```python
  from pkcs11_check.raw.types_std import (
      CKR_TEMPLATE_INCOMPLETE, CKR_TEMPLATE_INCONSISTENT,
      CKR_ATTRIBUTE_VALUE_INVALID, CKR_MECHANISM_INVALID,
      CKR_KEY_SIZE_RANGE, CKR_ARGUMENTS_BAD,
  )
  _TEMPLATE_ERRORS = (CKR_TEMPLATE_INCOMPLETE, CKR_TEMPLATE_INCONSISTENT,
                      CKR_ATTRIBUTE_VALUE_INVALID, CKR_ARGUMENTS_BAD)
  ```
- If a module returns an unexpected CKR, the test should FAIL - exposing the module bug.
- Login error handling: check specifically for `CKR_USER_ALREADY_LOGGED_IN` and `CKR_USER_TYPE_INVALID` (NSS quirk).

### PIN handling
- PIN values are never logged, printed, or included in error messages
- When `p11_config.pin` is `None`, don't call `C_Login`
- Never use `str(pin)` when pin might be `None`

### Execution model - segfault survival via isolation (CRITICAL mental model)
- **Purpose:** pkcs11-check is a general PKCS#11 conformance + bug-finding suite run against MANY modules **directly** (softhsm2/kryoptic/NSS/tpm2/bouncyhsm/opencryptoki/mock/…). A proxy/daemon in front is just ONE deployment, not the model. **"A segfault IS the finding."**
- `pkcs11-check test` defaults to `--isolation auto`: each test FILE (or each test, for `subprocess_per_test`) runs in its **own subprocess** (`core/file_runner.py`). A module crash kills only that unit's subprocess; the runner records it as a crash finding (`returncode < 0`, see `_status_from_returncode` / `_identify_crash_culprit`) and continues, bounded by `--max-crashes-per-file`.
- **So write ordinary tests in-process** (like `testcases/test_reinitialize.py`); the isolated runner provides crash survival. Do NOT wrap a normal test in `subprocess.run` just so a possible crash is survived - isolation already does that.
- `run_raw_subprocess` (`testcases/_raw_subprocess.py`) is ONLY for tests that need their OWN child to run a controlled crash-expecting sub-script, or to assert on a specific crash's `returncode` - not for general survival.

### Fixture usage (performance vs isolation)
- **`p11_module_session`**: Use for high-count vector-replay or read-only object import tests (e.g. Wycheproof, ACVP, CCTV, X.509 vectors). This fixture reuses one session/login per test file for massive speedup.
- **`p11_raw_session`**: Use for everything else: security/FFI tests (where a crash must not kill a shared session), lifecycle/login tests, state-machine tests, destructive tests, or small files (< 15 tests) where the ROI is low.
- **Audit Rule (2026-06-13)**: The migration of existing tests to shared sessions is complete (covering >95% of suite execution). Do not migrate the remaining 170+ files (security, lifecycle, low-count) to shared sessions; they must remain isolated on `p11_raw_session`.

### Module-specific behavior
- Document module quirks in comments or via `compliance.note()`, not as silent `pass` in code
- Use `compliance.note()` for spec deviations that aren't bugs
- Use `pytest.xfail()` for known module bugs with an explanatory message - but see the Test-outcome classification model above: crypto-correctness and self-contradiction (policy/lifecycle/metadata) classes `fail`, they are NOT `xfail`ed
- NSS uses slot 1 (Certificate DB), not slot 0. Pass `--slot=1`

### Naming - no internal planning/review codes in identifiers
- Test filenames, class names, function names, and module constants use domain terms (mechanism, operation, attribute, verdict) plus stable public references (the `QC#` families in [docs/quality-checks.md](docs/quality-checks.md), public issue keys like `P11C-0198-013`). Internal planning/review codes - round numbers (`r44`), finding batches (`m4`, `f7`, `f11`), fix-round letters (`f1`, `g2`), batch/task numbers, one-off reviewer tags - are forbidden there; new names must resolve in-repo (a reader greps the name and lands on its definition or its public reference, never on a dead plan). Historical codes already embedded in comments, docstrings, and finding-key tags stay untouched. Deliberate keeps, each documented at its site and in the finding-key glossary in [docs/quality-checks.md](docs/quality-checks.md): finding-key namespaces (`fixroundN`, `importaudit`, `rereview1`, `task22fix3`, `v022fix`, `junegap`, `reporting_v3`, `p11c0198_NNN`), stable content-family keys (`R44` pin files, `QC#`), audit-structural keys (`batchN` stems and the `D2` file matching the import-skip audit, plus conftest keys), durability-loop row codes retained by the R2 strip (`d`/`e`/`o`/`c` rows, `_gNN_`/`_f3r2`/`_f6r2` helpers), and non-test helper codes pending per-site adjudication (mechanical strip prechecked: 1 stump + 13 collision groups, enumerated in `tests/test_naming_conventions.py`). Enforced by `tests/test_naming_conventions.py`.
### Conventions
- Type annotations on all public functions (mypy strict)
- `ruff` for formatting and linting - no other formatters
- Imports sorted by ruff (isort-compatible)
- Line length: 100
- Test files prefixed with `test_`
- Use `rich.console` for all CLI output (no bare print)
- Config values: snake_case in TOML/Python, kebab-case for CLI flags
- CVE regression tests reference the CVE/issue number in docstring
- ALWAYS use `uv run` prefix - tools are NOT on PATH
