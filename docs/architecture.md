# Architecture

## Two test directories

- `src/pkcs11_check/testcases/` - the PRODUCT: PKCS#11 tests run against hardware/software modules
- `tests/` - META-TESTS: tests for pkcs11-check's own code (config parsing, markers, CLI)

### Durability test family (`tests/`)

The call-counter durability meta-tests are grouped by theme, one file per theme, with shared fakes in `tests/_durability_fakes.py`:

- `test_call_counters_durability.py` - sweep/fence/barrier themes plus the sweep-only helpers the split files import
- `test_call_counters_durability_probe.py` - probe lifecycle: orphan adoption, channel, collection, consumed-marker, flush-commit, eager registration
- `test_call_counters_durability_core.py` - unit-level mechanics: registration, flush, journal, loss ledger, mark rule, extraction, K-cadence, platform/process
- `test_call_counters_durability_sweep_verdicts.py` - `TestSweepAndFence` sweep/fence verdicts on debris and evidence
- `test_call_counters_durability_sweep_identity.py` - `TestSweepAndFence` spawn records, identity, incarnation
- `test_call_counters_durability_sweep_faults.py` - `TestSweepAndFence` fault tolerance + malformed-input refusal
- `test_call_counters_durability_sweep_holds.py` - `TestSweepAndFence` marker holds + loss binders + cross routes
- `tests/_durability_fakes.py` - shared fakes, builders, fixtures, and constants for the family, plus the `patch_durability` pair (monkeypatch form + context-manager twin `patch_durability_object`; the only sanctioned ways to patch durability in tests) and the shared facade/leaf discovery

### Shared test helpers

Helpers used from more than one test file live in private modules next to their consumers; helpers used by one file stay in that file:

- `testcases/ckr/_check_protocol.py::check_protocol` - the v3.0/v3.2 raw CKR check engine shared by `test_ckr_v30_raw` and `test_ckr_v32_raw` (each file keeps its own expectation table)
- `testcases/_tls_recorders.py` - TLS derive-leg recorders: the relation recorder shared by `test_tls12` and `test_wtls`, and the classification shim shared by `test_ssl3` and `test_tls12` (attribute readers stay per-file)
- `tests/_durability_fakes.py::_plant_consumed_marker_setup` - consumed-marker setup shared by the sweep tests
- `tests/_provision_fakes.py::install_force_unwrap_fakes` - force-unwrap fakes shared by the EC/RSA provision tests

## Test vector data (`data/`)

- `src/pkcs11_check/testcases/data/sources.toml` - tracked manifest: pinned commits, SHA-256 checksums, include filters (ships in wheel)
- `data/.gitignore` - tracked, ignores extracted directories
- `data/wycheproof/`, `data/cctv/`, `data/acvp/`, `data/x509-limbo/` - gitignored, fetched by `pkcs11-check fetch-data`
- `data/pkcs11-profiles/` - gitignored, the archive of the OASIS PKCS#11 Profiles for the `scenario` command. It is pinned in `scenario/source.py` and not in `sources.toml`, because that set is part of shard plans, data snapshots and `fetch-data all`
- Own test data (mechanism_vectors, KAT JSONs) stays in `src/pkcs11_check/testcases/data/` (tracked)
- Override data location with `PKCS11_CHECK_DATA_DIR` env var

## Core modules

- `core/loader.py` - PKCS#11 module loading with v2.40/v3.0/v3.1/v3.2 interface negotiation
- `core/interface_comparison.py` - `info --compare-interfaces`: select each listed standard interface without doubt and use it once in a process of its own
- `core/file_runner.py` - main isolated runner for `auto|file|test`, with resume, adaptive promotion, and aggregated reports
- `core/preflight.py` - collection-safe capability probe written through a helper subprocess manifest
- `core/collection.py` - pytest item metadata collection for marker-aware isolation planning
- `core/report_log.py` - shared pytest-reportlog JSONL reader (record iterator, outcome mapper, user_property helpers)
- `core/_counters_durability.py` - durable counter evidence (registry, sidecars, collection, sweep, fence): the facade and public import surface. Re-exports the four leaves below via relative from-imports and directly owns the remaining registration, probe-channel, gap-collection, sweep, and barrier logic. External importers use the facade, never the leaves.
- `core/_durability_io.py` - durability IO leaf: counters-dir resolution, registry files, sidecar/supplement/recovery writes, crash-consistency helpers. Imports only stdlib, `counters_schema`, and `report_log`. Sole owner of its state globals (`_dir_cache`, `_replace_fallback_warned`, never re-exported).
- `core/_durability_proc.py` - durability process leaf: birth tokens, pid liveness and death proofs, incarnation-verified termination, spawn-filename validation. Imports the IO leaf plus schema; never the facade.
- `core/_durability_staging.py` - durability barrier leaf: seal/unseal, barrier locks, staging snapshots, attestations, heal ledgers. Imports the IO and process leaves plus the shared schema, report-log, and file-lock helpers; never the facade. Sole owner of its barrier/snapshot globals (never re-exported).
- `core/_durability_wal.py` - durability journal leaf: WAL segment read/merge/fold, checkpoint recording, sidecar census. Imports the IO and barrier leaves plus schema; never the facade.
- Durability patching in tests goes only through the `patch_durability` pair (`tests/_durability_fakes.py`: monkeypatch form and `mock.patch.object`-twin sharing the facade/leaf discovery), enforced by `tests/test_durability_facade_guard.py`. Lifetime decides the form: plain `patch_durability(monkeypatch, …)` when the patch lives until teardown, twin `patch_durability_object(mod, …)` for scoped (fault-then-clean-retry), callback, and fixture-less tests; the twin's `mod` is a family-membership assertion only and never narrows targets.
- `config.py` - four-layer config: CLI > env > TOML > defaults (some keys CLI-only, a few dead - see `configuration.md`)
- `plugin.py` - pytest11 entry point, registers markers, fixtures, collection hooks
- `fixtures.py` - p11_raw_session / p11_session (function-scoped, fresh session per test), p11_module_session (module-scoped, self-healing for fast verification tests), p11_module, p11_config, p11_interface_version
- `testcases/conftest.py` - shared fixture and provider-operation helpers, including `get_pin_bytes()`
- `testcases/ckr/` - return-code checks. The `ckr_strict` fixture hands `--ckr-strict` to the tests that pass it into `assert_ckr`; other checks keep their own policy. See [interpreting results](interpreting-results.md).

## Call scenarios (`pkcs11_check.scenario`)

Used only by `pkcs11-check scenario`, see [Call scenarios](scenarios.md). The file goes through these modules in order, and no module knows a file name, a case or a profile:

- `reader.py` - XML to elements with line numbers; no document type, limits for size, depth and number of elements
- `calls.py` - one table with the parameters of every function. A new function of the standard is one line here
- `plan.py` and `values.py` - check every name, value and reference before the module is loaded, and make the steps
- `interpreter.py` - makes the calls, keeps the values that they return, compares
- `worker.py` and `runner.py` - one child process for each scenario; a line before each call tells which step was running if the process ends
- `report.py` - the JSON report with its version, and the text made from it

Tests use `tests/_scenario_module.py`, a module made of Python functions.

## Raw PKCS#11 access (`pkcs11_check.raw`)

Pure Python ctypes binding - no C compilation. All 68 v2.40 functions + v3.0 message-based + v3.2 KEM functions. Returns raw CK_RV integers.

```python
from pkcs11_check.raw.api import RawPKCS11
raw = RawPKCS11.from_lib("/path/to/module.so")
rv = raw.C_GetTokenInfo(slot_id, byref(token_info))
```

Use in subprocess for NULL/segfault tests (`subprocess.run([sys.executable, "-c", script])`).

## Test categories

Core: interface, slot, object, mechanism, encrypt, sign, digest, errors
Cross-verification: AES-ECB/GCM, RSA PKCS/PSS/OAEP, ECDSA, EdDSA, HMAC, digest
NIST KAT: SHA family, AES-ECB from SP 800-38A
Wycheproof: ECDSA, RSA, ECDH, DSA, AES, HMAC, EdDSA, ChaCha20, X25519/X448, HKDF
PQC (v3.2): ML-KEM, ML-DSA, SLH-DSA
Key management: import, export, copy, wrap/unwrap, derive, KEM
Security: attribute fuzz, Tookan vectors, handle reuse, padding oracle, ECDSA nonce, RNG stats
CVE regression: regression tests for publicly-documented CVEs and known issues
Two tokens at once: sessions, logins, objects, object handles, operations and threads of one token stay apart from those of another (`test_two_slots.py`, only with [a second token](commands.md#a-second-token-for-the-tests-that-use-two))
CKR spec compliance: exact return code verification per PKCS#11 standard
Interop: OpenSSL pkcs11-provider, p11-kit proxy
Stress: 1000-cycle ops, threading, resource exhaustion, DB concurrent writes
Fuzz: Hypothesis property tests, attribute template fuzzer

See [test-universe.md](test-universe.md) for the current collected product-test
counts by group and the AES-CTS single-provider maximum.
See [interpreting-results.md](interpreting-results.md) for guidance on why the numbers of deviations and failures can be large. The files and pytest call a deviation `xfailed`.

## Key design decisions

- `pkcs11_check.raw` is the sole PKCS#11 access layer: pure ctypes, v2.40-v3.2 interface negotiation, PQC mechanisms, generated type/metadata from vendored PKCS#11 headers
- `pkcs11-check test` defaults to `--isolation auto`; explicit `--isolation none` is the unsafe fast path: one process runs all tests, and the command only waits for it (`cli/_supervise.py`)
- **Provider/proxy-restart recovery (bounded wait-and-reconnect):** when a *proxied* provider crashes and the proxy (for example [pkcs11-proxy-ng](https://github.com/mingulov/pkcs11-proxy-ng)) restarts it, the surviving client module returns a connection-lost CK_RV for the whole restart window (`CKR_CRYPTOKI_NOT_INITIALIZED`, a stale `CKR_SESSION_HANDLE_INVALID` / `CKR_SESSION_CLOSED`, or a transport `CKR_DEVICE_ERROR` / `CKR_DEVICE_REMOVED`) - or a transport `OSError`. A restart is **not instantaneous**, so the session fixtures (`fixtures._open_or_reinit`, used by `p11_session`/`p11_raw_session` bootstrap and the `p11_module_session` health-check reopen) bridge it with a **bounded wait-and-reconnect loop**: reconnect (`C_Finalize` + `C_Initialize`), re-open + re-login, capped exponential backoff between attempts, until the provider returns or a time **and** attempt budget is exhausted (`_RECONNECT_*` constants in `fixtures.py` - no CLI/env knob by design). It is applied **only at the fixture open/login layer**, never inside a test-body assertion path, because those same codes are legitimate negative-test outcomes (e.g. some providers return `CKR_DEVICE_ERROR` for a rejected signature). The crash-triggering test still records its own real result; recovery only un-cascades *subsequent* tests, and the fixture warns after each successful recovery. Warning filters apply, so promoting that warning to an error can fail the fixture before the test body runs. When present, `TeardownFinalize.reinit_count` in `report.jsonl` counts accepted reinitializations of that module instance - not affected tests, restarts, or service requests; missing or null is not zero. The retry budget is checked between attempts, never as a timeout on an in-flight call. The loop is bounded so a genuinely dead provider fails as a finding, never hangs. If the whole wait was in vain, the later tests of the run try once and do not wait, also in the next test processes, until a session opens; then the next loss gets the whole wait again (`core/device_gone.py`). The end of the run says since when the device was gone and how many tests that affected. For a directly-loaded module a provider crash is a real SIGSEGV handled by `--isolation auto` instead (see AGENTS.md execution model). Regression: `tests/test_reinit_recovery.py` and `tests/test_device_gone.py` (fakes) + `testcases/test_reinitialize.py::test_harness_recovers_lost_init_at_bootstrap` (real module).
- **Normal-teardown `C_Finalize` (release per-process resources):** the plugin's `pytest_sessionfinish` (in `plugin.py`) calls `C_Finalize` once per test process on the way out - after every test outcome **and** the coverage report are already recorded - so stateful shared backends (e.g. a wolfTPM fwTPM that leaks one SRK transient per file) release per-process resources instead of relying on OS exit. A non-OK rv, raised exception, or translated Windows access violation does not rewrite a completed test's call verdict, but it does make the pytest process non-green and emits one additive `TeardownFinalize` lifecycle record. The isolated runner converts that record to one synthetic `C_Finalize::teardown` error/crash/timeout, so teardown defects cannot disappear behind otherwise passing tests. The call has no time limit of its own, so a slow module keeps its answer; a call that never returns is ended by the parent, with the time limit of the file. No double-finalize: recovery always re-inits, so the library is live at teardown, and an idempotency flag makes a repeated `sessionfinish` a no-op. Regression: `tests/test_teardown_finalize.py`, `tests/test_report_log.py`, and `tests/test_report_extract.py`. In a process that the runner started, `pytest_unconfigure` then unloads the module (`_plugin_finalize.unload_at_exit`), after everything is written. The process tells each of these last steps through its progress file (`child_progress.note_closing`), so the parent can name the step in the finding when the process dies. One such death switches the unload off for the later processes of the run. Regression: `tests/test_unload_at_exit.py`.
- `p11_session` fixture does explicit `login()` / `logout()` per test to avoid `UserAlreadyLoggedIn` cascading
- Tests auto-skip on absent capability: `@pytest.mark.needs_function("C_X")` skips when the module lacks a v3.x function (`C_EncapsulateKey`, `C_*Message*`, `C_LoginUser`, `C_SessionCancel`, ...); in-test `rs.has_mechanism(...)` skips when a mechanism is absent. Interface version is reporting-only.
- Mechanism availability checked at runtime via `rs.has_mechanism(name)` on `RawSession`
- PQC tests always provide `CKA_PARAMETER_SET` (ML-KEM-768, ML-DSA-65, SLH-DSA-SHA2-128s defaults)
- Wrong PINs cost retry attempts. A default run sends one wrong user PIN and no wrong SO PIN; the tests that send more are marked `destructive`; a good login follows every wrong try of a login test. The exact numbers, with the worst case, are in [commands.md](commands.md#wrong-pins-that-a-run-sends) and are pinned by `tests/test_wrong_try_counts.py`.

## Writing new tests

### Template

```python
"""CKM_EXAMPLE tests - short description."""
from __future__ import annotations
from typing import Any
import pytest
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import gen_aes_key, encrypt_single, destroy_quietly
from pkcs11_check.raw.types_std import CKM_AES_CTR, CKR_OK

pytestmark = [pytest.mark.encrypt]

class TestExample:
    def test_roundtrip(self, p11_raw_session: RawSession) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CTR"):
            pytest.skip("CKM_AES_CTR not supported")
        key = gen_aes_key(rs.raw, rs.sh, 256)
        try:
            ct = encrypt_single(rs.raw, rs.sh, key, CKM_AES_CTR, b"test data here!")
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
```

> When the AES key is a **fixture** (not the test's subject), prefer
> `gen_aes_key_or_xfail(rs, 256)` over the raw recipe - see "Classification & setup helpers" below.

### DER-handling checklist

DER flows in two directions (see `docs/der-handling.md` for the policy).
Tests that touch DER-encoded material must state which direction they serve:

- **Validating provider output** (oracle input): parse strictly, fail the
  row on malformed bytes (`wrong_result` / `metadata` / `C_GetAttributeValue`,
  mechanism-free), xfail oracle-unavailable only when the readback is
  missing, refused, or empty. Pin a valid control alongside every new
  rejection so strictness can never quietly reject legal encodings.
- **Crafting inputs toward the provider** (negative tests): build the
  malformed bytes explicitly with a named defect, prove the exact bytes
  reach the PKCS#11 call (no silent repair on the way), and classify by
  expected code and observed effect: expected rejection passes, other
  *defined* clean rejections xfail, undefined CK_RVs fail; acceptance
  fails on self-contradiction (silent rebinding) or an incoherent
  created object, and xfails `honest_deviation` only on faithful
  storage -- see `security/test_curve_oid_confusion.py` and the shared
  negative classifier in `testcases/conftest.py`. Never route crafted
  input through a strict output parser.

### Key fixtures

- `p11_raw_session` - function-scoped: fresh C_OpenSession + C_Login per test. Fields: `rs.raw`, `rs.sh`, `rs.slot_id`, `rs.has_mechanism(name)`, `rs.mechanisms`. Use for tests that test session lifecycle, login/logout/PIN behavior, or otherwise need a fresh session per invocation.
- `p11_module_session` - module-scoped session reused across all tests in the file, with self-healing health check (C_GetSessionInfo) before each test that triggers a transparent reopen if a prior test closed the session or logged out. Per-test call_log / used_mechanisms are reset for accurate coverage. **Use this for read-only verification tests (Wycheproof, ACVP vectors, ...).** On modules with expensive C_Login (PBKDF2-based PIN derivation, or an RPC-backed transport) this saves on the order of tens of milliseconds per test; across a large vector file (tens of thousands of tests) that turns tens of minutes of pure login overhead into seconds.
- `p11_session` - legacy alias, also yields `RawSession` (function-scoped)
- `p11_module` - loaded PKCS#11 module (session-scoped)
- `p11_config` - merged config (session-scoped)
- `p11_interface_version` - negotiated version string

When in doubt, prefer `p11_module_session` for new verification tests and only fall back to `p11_raw_session` when the test depends on session lifecycle.

### Patterns

Always check mechanism availability:
```python
if not rs.has_mechanism("MECHANISM_NAME"):
    pytest.skip("CKM_MECHANISM_NAME not supported")
```

The same check, and the one for an operation flag, are in `testcases/_mechanism_requirements.py`: `skip_unless_mechanism`, `skip_unless_mechanism_flag` and the decorator `needs_mechanism`. Import them from there in new tests; the older import from `testcases/conftest.py` still works.

Always destroy objects in `finally`:
```python
key = gen_aes_key(rs.raw, rs.sh, 256)
try:
    # test logic
finally:
    destroy_quietly(rs.raw, rs.sh, key)
```

Compliance notes for above-spec behavior:
```python
from pkcs11_check.compliance import ComplianceLevel, note
note("Module does X above spec Y", ComplianceLevel.VENDOR)
```

### Classification & advertised-but-not-operational helpers

The classification model (AGENTS.md "Test-outcome classification model"; full rules in
[classification-model-design.md](classification-model-design.md)) is enforced through shared
helpers - **use these instead of hand-rolling per-CKR allowlists or bare `pytest.skip`/`xfail`**:

- **Setup keys via the `_or_xfail` helpers, not the raw recipes** (`testcases/conftest.py`):
  `gen_aes_key_or_xfail(rs, bits, *, attrs=None, sh=None)`,
  `gen_rsa_keypair_or_xfail`, `gen_ec_keypair_or_xfail`, `hmac_sign_or_xfail`. Each prechecks
  `has_mechanism` (→ `skip` when the mechanism is genuinely absent) and, when the mechanism is
  advertised but `C_GenerateKey`/the op cleanly refuses, `xfail`s "advertised but not operational"
  instead of hard-failing. Raw `gen_aes_key`/`gen_rsa_keypair` (from `raw.recipes`) are only for
  sites whose subject *is* keygen (e.g. `test_mech_keygen`, key-size-range tests).
- **Claim layer for `test_mech_*` op refusals:** `claim_refusal_passes(exc, rs, *, probe_key)`
  (`testcases/_capability_claims.py`) - a clean op refusal classifies as pass+note for the
  spec-sanctioned `CKR_OPERATION_NOT_VALIDATED`, else `xfail` via `not_operational_reason`; non-CKR
  propagates. No per-CKR allowlists.
- **Operability probes** (`testcases/_operability.py`): `probe_operability(key, fn)` caches a
  canonical KAT verdict per (mechanism, direction) - `OPERATIONAL` / `NOT_OPERATIONAL` /
  `INCONCLUSIVE` (staging failed) / `WRONG_OUTPUT`. `classify_kat_clean_error(...)` and
  `xfail_vacuous_reject(result, *, label)` (a negative-vector "rejection" on a NOT_OPERATIONAL
  mechanism never evaluated its input → xfail, not pass) consume it. `not_operational_reason`
  gives the shared wording so KAT-vector xfails group with the per-(mech,op) claim signal.
- **Negative-op classification** (`testcases/conftest.py` / `ckr/_ckr_spec.py`):
  `reject_or_classify(exc, expected_rvs, *, label)` / `classify_negative_rv(...)` (rejection with
  the expected spec CKR = pass, some other clean code = xfail, accepted-invalid = fail);
  `assert_ckr()` (3-way) for table-driven sites; `classify_policy_enforcement` (policy) /
  `classify_lifecycle_effect` (lifecycle) for self-contradiction checks.

**Import-skip rule:** a *negotiated* import that fails for all storage shapes on a module that
*advertises* the mechanism is "advertised but not operational" → `xfail`, never `skip`. Use the
`import_*_negotiated` helpers (`testcases/conftest.py`); skip is only for genuinely-absent
capability.

### State what a test does to the token

`testcases/data/effects.toml` says for the tests of some families which objects they create, how many sessions they want and what they do to the whole token. `list-tests --preview-effects` shows it (`core/effects.py`). A new test in one of these families needs an entry, and `tests/test_effects.py` names it otherwise. Until then it is shown as unknown.

Read the test, its fixtures and all its helpers for this, also the ways that are taken only after a refusal: `create_object_negotiated`, for example, can end with a token object. Give such an effect a `when`. Change the entry when a test or a helper changes; no check can find that. To review another family, add a `[[family]]` and entries for all its tests.

### Show that a positive test decides in both directions

A positive test can pass after its last comparison was removed, or blame a correct module. A control in `tests/_positive_controls.py` calls the body of the test with modeled answers and no provider: the right answer has to pass without a record, each wrong answer has to give `wrong_result` for the right function, and a permitted refusal must not become a failure of the module. Each time the test has to reach the call with the right key and clean up.

This is a pilot for the test classes in `FAMILY`, which verify signatures and MACs. A new test in one of them needs a control:

1. Add a `Control` to `CONTROLS` with the ID of the test, the set-up functions to replace (`doubles`), the key that `C_VerifyInit` must get, and the keys that must be destroyed.
2. Name the test without `[...]` if all its parameters decide in the same way. Otherwise name each case.
3. Run `uv run pytest tests/test_positive_verify_outcomes.py`. It takes a few seconds and names every test without a control, every entry without a test, and every control that skipped.

A recorded move of the file needs no change. `UNREVIEWED` lists older tests of these classes that have no control; do not add new tests there. Nothing is known in this way about the tests outside `FAMILY`.

## What a test is about and what it only needs

Modules differ. A correct module may have no AES-ECB, no random generator, or no
plaintext key import. That should cost only the tests of those features. For
everything a test uses, ask whether it is the subject of the test or only a means to
get there.

| | The module does not offer it | It offers it, then refuses |
|---|---|---|
| Subject | skip, naming the feature | the test's own verdict |
| Means | use another route and note it; skip only if there is none | deviation, `not_operational` |

Helpers for a means:

| Need | Helper |
|---|---|
| Any cipher | `block_cipher_or_skip(rs)`, and `probe_block_cipher(ctx)` in a probe process (`testcases/_block_cipher.py`) |
| Random input | `input_random_bytes(raw, session, length, context=rs)` (`raw/recipes.py`) |
| An imported secret key | `import_secret_key_negotiated` (`testcases/_import_negotiation.py`) |
| Any key, if the import is refused or missing | `secret_key_or_generate`, `generated_instead` (`testcases/_generated_key.py`) |
| A generated key | the `_or_xfail` helpers above; `needs=KeyUse.SIGN` for a pair that only signs, `KeyUse.ANY` for a pair that the test does not use |
| A key wherever the module keeps it | the mark `key_is_a_means` on the test, class or file |
| A label for an object on the token | `new_object_label()` (`testcases/_object_labels.py`), or `new_label()` as bytes; never a fixed text, see `tests/test_token_object_labels.py` |
| A search for a cleanup or a side check | `find_objects_if_offered` (`raw/recipes.py`) |
| A skip for `CKR_FUNCTION_NOT_SUPPORTED` that came as a plain code or is remembered | `missing_call` when it comes, then `skip_missing` (`testcases/_unjudged_refusal.py`) |
| A destroyed object, for a check of what follows | `destroy_object` (`raw/recipes.py`); `destroy_quietly` is for cleanups |

A test of the cipher, the generator, the template or the refusal itself names it
directly and does not use these.

A test with much data in one call sends it with `large_request` or `random_data`
(`testcases/_size_limit.py`). The standard names no length that every module must take, so a
refusal for the length is a deviation if the same request with little data works. A test
with hundreds of calls counts its rounds with `timed_rounds` (`testcases/_timed_rounds.py`), so
that a slow token does not run into the time limit.

A refusal of a bad request shows something only if the module takes the same request
without the defect. After such a refusal, call `require_import`, `require_generator` or
`require_mechanism` (`testcases/_well_formed.py`). They use what the module has already
accepted, and otherwise make one control request per process. If that is refused too, the
test ends as a skip (feature not offered) or a deviation, not as a pass. If only the very
same request without the defect can show it, use `require_right_request`.

A test that makes several requests, for example with each of several keys or lengths, puts each one
in `with attempts.one():` of `Attempts` (`testcases/_attempts.py`) and judges it in there. Then the
worst verdict is the result, whatever ends another request. Do not collect answers in a list and
judge them after the loop: a skip or an error in between loses them.

If a test still ends at a clean refusal that it did not judge, one rule does
(`testcases/_unjudged_refusal.py`): a skip if the module answers
`CKR_MECHANISM_INVALID` for a mechanism that the token does not list or that has no flag for
this use (see below), or `CKR_FUNCTION_NOT_SUPPORTED` for a function such as `C_CreateObject`,
otherwise a deviation with the function, the mechanism and the code. It never
excuses a device error, an undefined code, a wrong result, or a refusal of something
that the module accepted earlier in the run. A code that calls valid data invalid is a
wrong result (`testcases/_genuine_data.py`). Do not add codes to that rule to
make a test quiet, and do not rely on it for the subject of a test.

A token may have a mechanism for some functions only, such as `CKM_RSA_PKCS` for signatures but
not for encryption. `C_GetMechanismInfo` says so with a flag for each use (`FLAG_OF_FUNCTION`,
`testcases/_mechanism_requirements.py`). Call the function first: what a module does without the
flag is judged by its result. If it answers `CKR_MECHANISM_INVALID` and the flag is not set, the
test is a skip that names the flag. This also holds if the test itself gives a deviation
for that code, also for a call in a probe process, so a test needs no code for it. If the test made
several calls that were refused in this way, the flag must be missing for each of them. The refusal
stays what it was if a flag is set or cannot be read, if the module accepted the mechanism for this
function earlier in the run, or if the test recorded anything else. A test that notes the refusal
of one of several mechanisms and goes on keeps that note.

The same goes for the size of a key (`testcases/_announced_sizes.py`). If a module refuses a key with
a code that can be about its size, and `C_GetMechanismInfo` announces only other sizes for the
mechanism, the test is a skip that names the range, also if the test itself gives a
`not_operational` for it. The range alone skips nothing: it is wrong in some modules, so the call
comes first. A test over several sizes calls `outside` and goes on with the next one.

A module may lack a function as a whole, or only for some objects or sessions. A call that
creates, copies, changes, destroys or searches objects is therefore known as an `ObjectCall`
(`raw/rv.py`):

- the function, and the state of the session;
- the class of the object, its key or certificate type, and its `CKA_TOKEN` and
  `CKA_PRIVATE`. Without `CKA_TOKEN` in the template it is a session object, as PKCS#11 says.
  Without `CKA_PRIVATE` the choice of the module is not known, and that is a case of its own.
  A copy has what it does not ask for from its source, and the source is part of the call. For a
  search it is the class in the template;
- the curve (`CKA_EC_PARAMS`) or parameter set (`CKA_PARAMETER_SET`) of the key by name, from the
  template or from what is known of the object. One that is missing or not known, such as a
  malformed one, is compared with those of any name;
- for a call about an object that exists: whether the module generated it;
- the types of the attributes in the template that are not in `ORDINARY_ATTRIBUTES`
  (`raw/known_state.py`), such as `CKA_TRUSTED`. For `C_SetAttributeValue`: of all of them.

If the module answers `CKR_FUNCTION_NOT_SUPPORTED` to a call and accepted an equal one
in any test of the run, the test fails with `self_contradiction`. If the function worked in the
run, but only for calls that differ in any of these or that are not known, the test is an expected
failure (`not_operational`): the module offers the function, but not for this request. The text
names a test in which it worked. If the function never worked, the test is a skip that names the
call. The same goes for every skip with the words "C_... is not supported by the module", and for
a test that reads the code itself and calls it a deviation, also if it sent a bad request
and expected another refusal: a module without the function did not look at the request.
No request is sent to a working module to find out more. A call in a probe process is known only
if the probe or its test says what it was. Of its successes only the names of the functions are
noted.

The end of the run compares the call with all files and tests, also with later ones: a function
that is not there cannot appear. That changes only the test in which the refusal came, and not
the later ones that remember it (`missing_call`): these are deviations. A single process
knows only what came before, so without that comparison, for example if pytest runs the files
directly, a function that works only later counts as missing. `merge-shards` compares in the same
way, and names both shards.

If somebody enables a function during the run, for example an administrator who allows the import
of keys, the tests before that fail with `self_contradiction`: the answers look the same as those
of a faulty module. Run all tests again with the final settings then, and do not merge shards
from before and after the change.

`function_is_missing` is for a step that a test can leave out. It needs the call too, and says in
its note if nobody can compare it.

`skip_unless_create_object_supported` makes a trial import with an empty template. It is only
for a test that sends something doubtful, such as an invalid template: that test cannot tell a
missing function from an answer to its request. A test with a valid import does not use it.
An empty template is no request that any test had accepted, so a skip by the trial never becomes
a failure, only a deviation if the function works elsewhere.

If tests were skipped because a function is missing, the end of the run, the report and the
JUnit file name the function once, with the number of these tests (`core/missing_functions.py`).
They say that the module does not support it only if the run counted the calls and none
succeeded. Tests that became deviations are not counted. A run with isolation and without a
JSON report does not have these counts, and says only how often the module answered
`CKR_FUNCTION_NOT_SUPPORTED`.

Four answers say nothing about the reason: `CKR_FUNCTION_FAILED`, `CKR_GENERAL_ERROR`,
`CKR_DEVICE_ERROR` and every vendor-defined code (`gives_no_reason` in `raw/rv.py`). After the
module accepted the same request in this run, also in another file, each of the four is a
failure. The data in a mechanism parameter, such as an IV, are not compared, so a vendor-defined
code for such a request stays a deviation: it may mean an IV that was used before.
An import may be refused because an equal object, or one with the same label or ID, is still
there. For an object that is always the same, only `CKR_DEVICE_ERROR` and `CKR_GENERAL_ERROR`
count (`is_device_or_general_error` in `testcases/_well_formed.py`).
Before the module accepted the request, a standard code of these is a failure too if no test
judges it, because it may be a fault of the module. A vendor-defined code is a deviation
then, which names the code (`is_refusal`), if the function makes a key, starts an operation or
imports an object. From a function that only goes on, such as `C_Encrypt`, `C_Sign` or `C_Digest`,
it is a failure. A test with its own list of codes decides by itself.
`skip_refused` never skips for one of the four.

The calls that carry out an operation, such as `C_Digest`, `C_SignUpdate` or `C_EncryptMessage`, do
not name the mechanism or the key. `raw/operations.py` remembers the start of each operation, and
for each function and start the most data that worked. A standard code of the four for no more data
than that is a failure if the test calls it `not_operational`, also if its own list has the code.
What is compared: the function, the mechanism, the kind of key and the numbers of the parameter as
for the start, and all data of the operation so far. More data may be beyond a limit of the module,
and no data at all is a case of its own. A vendor-defined code stays a deviation, because
the data are not compared: it may mean that a key was used too often, or that somebody has to touch
the token. Nothing is compared for a request that has to be refused or for data that are wrong on
purpose: a vector for which `set_mechanism` does not say `expect_success`, a changed signature
(`signature_rejected_or_xfail`), and a key with `CKA_ALWAYS_AUTHENTICATE`. For a call that opens
or checks data, such as `C_Verify` or `C_Decrypt`, no test has to remember this: a refusal counts
only if the module made these very data itself with the key that belongs to this one, if it took
them before in the same test, or if `set_mechanism` says `expect_success`. The end of the run
compares the tests of all processes in the order of the files: a test that does more than those
before it writes a line at once (`most_data`), with its place in the file. Operations in probe
processes are not compared.

A module that answers the query for the length of a signature and then refuses a buffer of just
that length with `CKR_ARGUMENTS_BAD` contradicts itself too, but the code does not say what is
wrong. So `sign_single` repeats the request with a buffer of the real length, where the curve alone
decides it (ECDSA, EdDSA). Only if that works is it a failure, whose text names both lengths.

A vendor-defined code is a refusal whose meaning the framework does not know. The test takes
the same other route as after a standard refusal, such as a generated key after a refused
import, or ends as a deviation that names the code. It is no reason for a skip, and the
appendix of the report counts these codes for each function. Where the standard asks for one
certain code, a vendor-defined one is a deviation as well: it neither excuses a wrong
result nor proves one. Call
`classify_rv_validity_or_none` (`testcases/_copy_mutability.py`) before such an assertion, and
wrap the check of a wrong signature or MAC in `vendor_code_xfails` (`testcases/_signature_policy.py`).
This does not hold for `CKR_BUFFER_TOO_SMALL`, `CKR_NO_EVENT` and `CKR_USER_ALREADY_LOGGED_IN`:
they are no refusals but answers of a protocol, and a client needs exactly that code to go on.
Call `fail_for_a_vendor_code` (`testcases/conftest.py`) before the test judges the other codes.

`classify_refusal` (`testcases/conftest.py`) records a vendor-defined code as a deviation
and lets the test go on, because the code does not show that the module saw the wrong key, the
missing permission or the bad padding. `CKR_FUNCTION_FAILED` still counts as a refusal of a bad
request there, although it gives no reason either: it is a standard code that every function may
return, and correct modules use it when a lower layer only says "failed". Only where every refusal is right, such as for a weak key,
pass `any_reason=True`: the test passes with a note that names the code. Read a value that must
stay closed with `read_closed` (`testcases/_closed_value.py`): a vendor-defined code is an expected
failure there, and a value that comes back stays the finding of the test.

A test that compares the refusal of a valid request with a list of codes, also in the middle of
an operation, treats a vendor-defined code like `CKR_FUNCTION_FAILED`: it is an expected
failure where that code is one, and a failure where that code is one, for example after the
module proved that it can do this. The one exception is a skip, which becomes an expected
failure. `xfail_if_known_ckr` and `is_known_refusal` (`testcases/conftest.py`) follow this rule
if `CKR_FUNCTION_FAILED` is in their list. `is_known_error` compares exactly; use it before a
skip and where the module has to refuse.

Never skip for every code that is not `CKR_OK`. `judge_valid_start` (`testcases/_well_formed.py`)
judges the refused start of a valid operation, and `skip_refused` (`testcases/conftest.py`) skips
only for a standard refusal of the request. A refused call that only checks whether an attack has
worked does not show that it failed: compute the check in software, or end as a deviation
"not verified".

`xfail_if_known_ckr` and the other helpers for a valid request also fail for a code that calls
the data invalid. Pass `genuine=False` if the test changed the data. For an unwrap, only the test
knows whether the bytes inside are a valid key of the type in the template: if so, pass
`holds_valid_key=True`, and `CKR_WRAPPED_KEY_INVALID` fails too.

A refused import is remembered for the shared session of a vector file, because the
module may be a remote one and every request costs a round trip. The number of refused
imports is printed at the end of the run and stored in `provisioning.json`. So is each other
form of a template that a module took after it refused the usual one (`_key_forms.py`,
`_import_negotiation.py`). A new test that only needs a key gets it from a helper that uses these.

With the mark `key_is_a_means` a generated key may also be an object of the token, for a module
that has no session objects. Do not set it on a test that closes a session, logs out, asks what a
session may do, or compares the attributes of the key with the template. A file with the mark
takes its key makers from `_key_forms.py`, `_key_pairs.py`, `_usable_sizes.py` or `conftest.py`,
not from `raw/recipes.py`; `tests/test_keys_as_a_means.py` checks both.

The `provision_*` functions (`testcases/_provisioning.py`) try no other key first: the import
that the test needs shows what the module takes. A refusal counts for the class and type of the
key and for its curve or size, never for another type, and so do the reason of a skip and the way
around `C_CreateObject` (unwrap, or an external command). Only if the code may be a policy of the
token does the first such test also send usual keys, of at most two types. If the module refuses
them too, tests that have no other way to their key are skipped, and `test_provisioning_capability`
reports it once.

### Write-protected tokens

Open sessions with `open_session` (`raw/bootstrap.py`), in tests and in probe processes. If the
token refuses a read/write session with `CKR_TOKEN_WRITE_PROTECTED`, it returns a read-only one and
asks only once per process. A test about the read/write session itself passes `exact=True`. A test
that calls `C_OpenSession` directly, but not because of the flags, takes them from `usual_flags`.

Do not check for the write protection in a test. `raw/write_protection.py` watches the calls on
such a token: a test that ends at a properly refused write is skipped, and an accepted write is a
finding. A refused session object counts as such a write only if the code is
`CKR_TOKEN_WRITE_PROTECTED` and the token made no session object before. Tokens that open read/write sessions get no additional call.

The same holds for a token that needs a login while no user PIN is configured, see
`raw/without_login.py`: do not check for a PIN only because the module may answer
`CKR_USER_NOT_LOGGED_IN`. A test about what works before, at or after a login has the marker
`login_state` and is never skipped for that reason. With a PIN there is no additional call.

## At-source test-outcome classification

Tests emit a structured *classification* at the decision point - the moment a test decides what the
module did - instead of flattening the verdict into a free-text `pytest.fail`/`pytest.xfail` string.
### Emission API (`pkcs11_check.classification`)

```python
from pkcs11_check import classification as C
C.classify(reason, *, kind=…, label, operation, mechanism, expected, actual,
           spec_ref, source, vector_id, params, summary, detail)
C.set_params({"curve": "secp256r1"})   # per-test discriminating params (see below)
```

`classify()` builds the `Classification` record, stores it in the per-test collector, and **then
raises the implied pytest outcome** (`pytest.fail` for a fail reason, `pytest.xfail` for an xfail
reason; a pass reason returns normally). Thin typed wrappers `fail_as(reason, **kw)` and
`xfail_as(reason, **kw)` (both `-> NoReturn`) guard that the reason matches the intended outcome.
KAT output equality is checked with `assert_correct(*, actual, expected, label, …)`
(`testcases/conftest.py`): equal values pass; a mismatch emits a `wrong_result`/`crypto` record and
fails. The existing `classify_*` / `assert_ckr` helpers now route through this same machinery.

An undefined return code is never a deviation. A record with an xfail reason whose
`actual` is one becomes `self_contradiction` / `metadata`, a failure, whichever helper emits
it. Without `actual` the code of the refusal being handled counts.

A number in `actual` or `expected` is therefore always a return code. Give a length, a size, a
handle, a state or flags as text: `actual=f"{len(signature)} bytes"`. As a number, a length of
1 would appear in the report as `CKR_CANCEL`. `tests/test_record_values.py` checks the source.

### Discriminating params (`set_params`)

Vector-replay and mechanism tests attach the *discriminating cryptographic parameter* of each case so the report can roll findings up by it (the per-curve / per-key-size / per-hash axis that Step 1 of the report deliberately could not show). Call `C.set_params({...})` once per test - it is inherited by every `classify()` in that test and cleared at teardown - or pass `params={...}` to a single `classify()`. Use these **canonical keys** (do not invent synonyms; a new key silently starts a separate, un-mergeable bucket):

| key | value form | example |
|---|---|---|
| `curve` | canonical curve name | `secp256r1`, `ed25519`, `brainpoolp256r1` |
| `rsa_bits` | modulus bits, decimal string | `2048`, `3072` |
| `aes_bits` | key bits, decimal string | `128`, `256` |
| `dsa_bits` | modulus bits, decimal string | `2048` |
| `hash` | digest name, dash form | `sha-256`, `sha3-512`, `sha-512/256` |
| `mlkem` / `mldsa` | parameter-set level | `768`, `65` |
| `cipher` | stream-cipher name | `chacha20` |

Values are canonicalized centrally by `classification.normalize_param` (curve aliases like `P-256`->`secp256r1`, hash spellings like `SHA512_HMAC`->`sha-512`), applied **both at emission and defensively in the report extractor**, so equivalent forms from different vector families share one bucket. To support a new spelling, add an alias there - never normalize at the call site. A guard test (`tests/test_classification_params.py`) pins the canonical forms.

### The model

- **outcome** ∈ {`pass`, `xfail`, `fail`}
- **reason** ∈ {`wrong_result`, `accepted_invalid`, `self_contradiction`, `oracle`, `crash` (→ fail);
  `not_operational`, `nonspec_reject`, `honest_deviation`, `undeclared_capability` (→ xfail);
  `sanctioned_refusal` (→ pass)}
- **kind** ∈ {`crypto`, `policy`, `lifecycle`, `metadata`} - the canonical machine field for the
  self-contradiction class
- **severity** is *derived* from `(reason, kind)` in `classification.derive_verdict` - the single
  source of truth for the outcome/severity table (no per-site severity literals)

### Transport to `report.jsonl`

Each emission rides to `report.jsonl` on the pytest `user_properties` key `pkcs11_classification`
(the same mechanism used by compliance notes and rv-trace). `plugin.py`
(`_attach_classification_to_report`) attaches the serialized records to the call-phase report and
clears the collector on teardown. **Crashes** are converted runner-side via
`core/file_runner.crash_classification` because the crashed process is dead and cannot self-emit.
Spec references come from the central `pkcs11_check.spec_refs.lookup` table (OASIS PKCS#11 v3.2;
precise sections only when confirmed against the local mirror, otherwise a truthful coarse form -
never fabricated).

### Gates

- **Static gate** ([../tests/test_no_raw_xfail_fail.py](../tests/test_no_raw_xfail_fail.py)) forbids
  raw `pytest.xfail(`/`pytest.fail(` under `testcases/` (outside the sanctioned `conftest.py` /
  `_ckr_spec.py`), forbids any test emitting the reserved `unclassified` reason, and asserts the
  migration allowlist is now empty - so the gate is fully hard.
- **Runtime gate** (plugin): any testcase that ends as fail/xfail without an emitted record gets a
  synthetic `reason="unclassified"` record auto-injected, so coverage is always 100% and the
  remaining bare-assert tail shows up as a visible backlog rather than silently uncovered.

### Report generator (`pkcs11_check.report` / `pkcs11-check-report`)

Rolls the records up into per-provider reports: `<provider>.md` (compact, severity-first, grouped by
`kind`), `<provider>.fail.md` (every different text of a failure or crash), `<provider>.xfail.md`
(all deviations) and `<provider>.jsonl` (one enriched group per line); `unclassified` runtime-gate records are
fail-closed provider evidence rendered in the relevant severity section and retained as a separately
labeled count; with more than one
provider it also writes `_index.md` (counts table + top themes) and `_universal.md` (cross-provider
correlation). See [../src/pkcs11_check/report/README.md](../src/pkcs11_check/report/README.md) and
[commands.md](commands.md) for invocation.

`pkcs11_check.report.page` makes the page of one run (`pkcs11-check-report page`). `run.py` reads the
folder, `measured.py` the profile, `facts.py` the module and token, `causes.py` puts the tests that
did not pass into causes, `changes.py` compares two runs, `mechanisms.py` makes the tables and
`compose.py` the page. Every test that did not pass is in exactly one cause, and the numbers are
those of `results.json`. The GitHub Action only shows this page.
