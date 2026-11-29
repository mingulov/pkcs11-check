# v0.3.3 durability state-owner map (M2-P0, delivered by M0)

Scope: `src/pkcs11_check/core/_counters_durability.py` at baseline commit
`3d75c264` (31,275 lines, 429 top-level defs including methods, 56 `__all__`
exports, 23 importing files). This map inventories every piece of mutable
module state, assigns each global exactly one future owner submodule, lists
every test patch site per name, and derives the M2 split clusters from the
measured call graph. The M2 move PRs consume this map; the facade rules at
the end are binding on those PRs.

## 1. Mutable module state (6 globals)

| Global | Defined | Writers | Readers | Future owner |
|---|---|---|---|---|
| `_dir_cache` | :317 | `durability_dir` :336 (`global` :329) | `durability_dir` :331 | (a) layout/seal/barrier |
| `_BARRIER_LOCKS` | :433 | `try_acquire_barrier_lock` :492 (store), `release_barrier_lock` :508 (pop) | :508 pop default | (a) layout/seal/barrier |
| `_BARRIER_THREAD_META` | :443 | in place via `with` at :476, :514 (never rebound) | :476, :514 | (a) layout/seal/barrier |
| `_BARRIER_THREAD_GATES` | :444 | :477 `setdefault` inside the :476 meta-lock region | :477 | (a) layout/seal/barrier |
| `_replace_fallback_warned` | :1016 | `_warn_replace_fallback_once` :1024 (`global` :1021) | :1022 | (c) file/evidence IO |
| `_STAGING_SNAPSHOT_SLOT` | :24822 | `_stash_staging_snapshot` :24837-24838, `_peek_staging_snapshot` :24864/:24870 (self-clear) | `_peek_staging_snapshot` | (a) layout/seal/barrier |

The plan's known lines check out: `_dir_cache` is assigned at :317 with its
`global` at :329, `_replace_fallback_warned` is assigned at :1016 with its
`global` at :1021.

## 2. Audited but immutable (no owner move needed)

- `_COVERED_ORPHAN_TAILS` (:5633): a `dict` that is only ever read
  (`_COVERED_ORPHAN_TAILS.get` at :6065); an effective constant table. Moves
  with the orphan-cover reader, no state discipline needed.
- `_INVALID_SCOPE` (:2051): singleton of `_InvalidMarkerScope`, whose
  `__slots__ = ()` makes it immutable; only read at :2240.
- `_WAL_ABSENT` (:8799) and `_HEAL_LEDGER_NULL` (:25886): bare `object()`
  identity sentinels, immutable by construction.
- Negative results (all verified by grep): no `functools` caches, no
  class-attribute writes, no `globals()` / `sys.modules[__name__]` tricks,
  no function-attribute state, no other `global` statements (the only two
  are :329 and :1021).

## 3. Test patch surface per name

The plan's count is verified exactly: `grep -c "setattr(durability"` gives
188 + 3 + 1 = 192 across exactly 3 files:

- `tests/test_call_counters_durability.py`: 188, split into 175 function
  fault-injection patches, 8 `setattr(durability.sys, "platform", ...)` (the
  `sys` module reached through this module's namespace, :22080-22157 area),
  and 5 `_replace_fallback_warned` resets at :25438, :25455, :25565, :25587,
  :25614 (confirms the plan's "25438+" note).
- `tests/test_call_counters_child.py`: 3 (`_terminate_verified` x2 at
  :2166/:2242, `birth_token_for_pid` x1 at :2243).
- `tests/test_call_counters_preflight.py`: 1 (`seal` at :1550, spelled
  `durability_mod`; the plan's grep matches it as a substring).

Beyond the plan's grep, two more patch forms exist in the durability test
file only: 163 `mock.patch.object(durability, ...)` sites (all function
fault-injection; top names `_list_evidence_files` 51, `_path_state` 22,
`_probe_ambiguity_prefixes` 20) and 4 direct `durability.X = ...` lines
(save/restore pairs for `_path_state` / `_sha256_file_hex` at :16018-16030).
No `del durability.*`, no string-form `patch("...durability...")`.

Totals: 359 patch sites, of which exactly 5 touch mutable module state (all
`_replace_fallback_warned`). No test file references `_dir_cache`,
`_BARRIER_LOCKS`, `_BARRIER_THREAD_GATES`, `_BARRIER_THREAD_META`, or
`_STAGING_SNAPSHOT_SLOT` (zero hits). Other importers
(`tests/conftest.py`, `test_call_counters_by_mechanism.py`,
`test_call_counters_flush_k.py`, and the WAL/forensics/plugin/session/CLI
suites) use only the `*_ENV` name constants and entry-point calls.

M2 consequence: the 5 warn-flag resets and every function-patch site must
move to the owning submodule's namespace in the PR that moves its target.
A facade that re-exports the functions but copy-rebinds the flag turns
those 5 resets into silent no-ops (the failure the plan predicts).

## 4. Call-graph-derived clusters (this map rules)

Method: AST call graph over the 429 defs (bare-name and `Class.method`
call edges); `__all__` roots as consumer anchors; domain cohesion measured
as private-to-private edges inside vs across keyword domains.

Measured structure:

- Three orchestrator roots dominate: 199 privates are reached only via
  `collect_unit` + `prepare_resume`, 71 only via `prepare_resume`, 61 via
  `collect_unit` + `prepare_resume` + `sweep_orphans`. The rest of the 56
  exports are leaves, thin wrappers, or narrow consumers (each anchoring
  groups of 9 or fewer privates).
- 19 privates have no in-module root caller; every one is anchored outside:
  called from `call_counters.py` / `_probes/_emit.py` / `preflight.py`, or
  directly by the child/WAL/durability suites. No dead code found.
- Domain cohesion (private-to-private edges, inside/outside): io-primitives
  39/35, pid/birth 24/38, WAL 13/18, staging/barrier 18/45,
  registry/sidecar 8/50, probe-orphan 30/121, journal/heal 104/168,
  collection-core ("other": gap/receipt/rows/partial/lost/collect helpers)
  26/56. The heaviest cross pairs are journal/heal into collection-core 73,
  probe-orphan into io-primitives 34 and into journal/heal 34,
  registry/sidecar into io-primitives 34, journal/heal into staging/barrier
  33. io-primitives is the most-called domain (152 incoming edges across
  the top pairs, from six other domains) and calls back into the core
  exactly once (`_bind_accounted_tmp_digests` to `_receipt_keys`); seven
  apparent back-edges are replay/receipt/refusal core functions the
  keyword heuristic misfiled (they move with the core, not with IO).

Derived extraction units (deviations from the plan's (a)-(g) guess are
explicit):

- (a) layout/seal/barrier: 29 staging/barrier defs; owns `_dir_cache`, the
  three barrier-lock globals, and `_STAGING_SNAPSHOT_SLOT`.
- (b) pid/birth/fence: 25 defs (birth tokens, incarnation checks,
  verified termination, fence/defer paths).
- (c) registry/sidecar + file/evidence IO: 28 + 63 defs; the IO leaves
  extract first (every domain already funnels through them), then registry
  and sidecar IO follow; owns `_replace_fallback_warned`.
- (f) WAL replay: 19 defs in lines 4283-9041, the most localized unit.
- (core) collection core: journal/heal + collection/gap + probe-orphan +
  extract helpers (the plan's (d), (e), (g) combined). The graph does NOT
  support splitting this core: 147 measured internal cross-edges bind it
  (73/34/17/13/10 on the top internal pairs), plus 90 more to the IO
  leaves, 57 across the barrier boundary, and 37 to the pid/birth unit;
  `collect_unit` / `prepare_resume`
  each span all three sub-themes. M2 extracts it as ONE unit; a later
  theme split would have to carry documented cross-imports.

Budget note: this map yields 5 extraction units, not the guessed 7; if the
core stays whole, M2 needs fewer than the budgeted cluster PRs.

M2 facade rules (binding): each global keeps exactly one owner submodule
(table above); the facade re-exports functions with is-identity but NEVER
copy-rebinds state; an AST guard fails any test patching a facade-moved
name; every fault-injection site (section 3) must be shown still firing
through the production entry point in its move PR.

## 5. Path-derivation audit (`__file__`, subprocess, PYTHONPATH)

- The durability module itself contains zero `__file__` references, zero
  `PYTHONPATH` references, and no `subprocess` import (fencing uses OS
  primitives only). Its imports are stdlib plus three in-repo leaves:
  `_run_guard`, `counters_schema`, `report_log`. Note for M2: the module
  docstring still claims only two in-repo imports and omits `_run_guard`;
  fix that sentence in the first move PR.
- No production `PYTHONPATH` use exists anywhere under `src/`.
- Four test sites derive the `src/` root from module depth and break if a
  package conversion changes parent depth: `durability.__file__`
  `parents[2]` at `tests/test_call_counters_durability.py` :31384, :31477,
  :56100 (subprocess PYTHONPATH for the issue-88 / K3 victim scripts), and
  `call_counters.__file__` `parent.parent` at
  `tests/test_call_counters_child.py` :2037. M2 must update all four (or
  switch them to importlib-based root resolution) in the PR that changes
  the module's depth.
