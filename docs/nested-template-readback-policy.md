# Nested-template readback policy

Status: SETTLED (0.3.10, ruling R-10b: policy-doc-only). No behavior
change; this file records the contract, the rationale, and the
controls that pin it. Line anchors below are live at `af7ac54a`.

Template-vtype attributes (`CKA_WRAP/UNWRAP/DERIVE/ENCAPSULATE/
DECAPSULATE_TEMPLATE`, `raw/attr_metadata.py:269-273`) read back as
nested `CK_ATTRIBUTE` storage: the flat read buffer IS the inner
attribute array. That layout fact drives every rule below.

## 1. Settled contract

- Discovery-pass inner `pValue`s stay NULL. A discovery read (size
  query with `pValue = NULL`, then a data call against the nested
  array) passes the inner array zeroed: no pattern fill, no delivery
  retry, no changed-byte comparison. Filling the buffer would hand
  the module wild inner pointers (SIGSEGV, fw#113) or misread them
  as false provider findings.
- Valid caller-owned pointers exist ONLY in an admitted value pass.
  Per-pass scoping: each pass binds its own storage, and a pass that
  did not allocate nested storage never presents non-NULL inners.
  The only value-pass shape in the tree is
  `_read_unwrap_template_claim`
  (`testcases/security/test_unwrap_reimport.py:190-234`), which
  pre-builds caller-owned nested storage and then asserts
  pointer identity (`:219-220`, `:230-231`) plus the nested value
  (`:232-233`). That function is the reference shape for any future
  value pass.
- Presence/shape callers keep working. `_read_claimed_template`
  (`testcases/test_nested_template_enforcement_extended.py:164`)
  consumes presence plus shape only: exact `bytes` type, at least
  one `CK_ATTRIBUTE`, length divisible by `sizeof(CK_ATTRIBUTE)`
  (`:216-220` -- NOT `% 24`, which omits the minimum and hard-codes
  an ABI). Its three call sites (`:326`, `:536`, `:725`) consume
  only the returned bool (via `_defer_policy_result`, `:243`, into
  `classify_policy_enforcement(claimed=...)`), never nested bytes.
- B2 arms plus zero-fill/skipped-proof discipline stay as-is. A
  template-like re-read success with nonzero bytes decodes WITH the
  unproved mark (`raw/recipes.py:1519-1532`); an all-zero one
  withholds with the mark (`:1561-1565`). The partial-write tail
  inside nested storage decodes unflagged beyond the whole-attribute
  mark -- the documented `:1473-1478` gap, accepted, not fixed here.

## 2. Why doc-only (R-10b rationale)

R-10b's sole selection rule is ordered: two-level when its
criterion holds, otherwise validation when its criterion holds,
otherwise doc-only. Task 0 returned verdicts against both
criteria; both failed (frozen Task-0 record, workspace-side
`task-0-report.md`, "SIGNED R-10b disposition", re-verified
below -- every cite re-anchored live, none trusted from the
plan).

Two-level criterion (an in-scope caller needs nested contents AND
lengths-then-values is viable): FAILS on need. The complete
in-scope caller inventory, re-verified live:

- `_read_claimed_template` consumes a presence/shape bool only
  (def `:164`; shape `:216-220`; bool-only consumption `:443`,
  `:647`, `:787`).
- `_read_unwrap_template_claim` already obtains nested
  type/len/value via pre-built caller-owned storage (`:190-234`,
  the #113 reference shape) -- a satisfied need, and a satisfied
  need cannot mandate a new mechanism.
- `TestTemplateConstraintAttributes`
  (`testcases/test_remaining_gaps.py:417`) asserts presence-only
  at `:451-453`, `:488-490`, `:524-526` (`MISSING` guard, then
  `assert x is not None or x == b""`); shape-bool `claimed = isinstance(...) and len(...) >= sizeof(...)` at `:602-605`, `:745-748`.
- `test_cve_regression` template uses are setup-side (unwrap
  output templates under attacker control); its four
  `read_attributes` calls read flat attrs only
  (`testcases/security/test_cve_regression.py:370`,
  `:480`, `:553`, `:894`: `CKA_EXTRACTABLE`/`CKA_SENSITIVE`/`CKA_VALUE`/`CKA_MODULUS`).

No caller has an UNMET need for nested contents. Lengths-viability
on the stub is therefore MOOT and was unevaluated (the conjunction
already fails); repo-wide, no lengths-then-values second level
exists (Task-0 EX-V item 2: nested `CK_ATTRIBUTE`-array
allocations in `src/` are outbound template building in
`raw/pack.py`, the flat read template itself in `raw/recipes.py`,
and fault descriptors in `raw/faults.py`).

Validation criterion (a structural-validation gap is demonstrated
with existing storage sufficient): FAILS. The demonstrated B2 tail
(Task-0 probe `probe-B2-tail.py`: 48 decoded bytes, 5 nonzero,
tail 16 all zero, whole-attribute mark only) is COHERENT ZEROS --
a DELIVERY gap, not a structural gap. No inner-coherence rule is
both sound and violated-today: outer tiling is already
caller-enforced (`:216-220` above); inner `ulValueLen` is
unbounded by the outer buffer (inner values live in module
memory); inner `pValue` is module-side and uncheckable;
type-plausibility is unsound for vendor attrs; NULL inners are
expected on discovery. Existing storage suffices to SHOW this
(the B2 probe runs on it), but no structural gap exists for
validation to close.

Ordered rule: not-two-level, not-validation -> POLICY-DOC-ONLY.
No behavior change, no differential rows, no new callers
(ratchet/census untouched).

## 3. Safety-control inventory (the gate)

Each control pins section 1. All file:line anchors re-verified
live at `af7ac54a`.

| # | Control | Live anchor | What it pins |
|---|---|---|---|
| C1 | Template-like predicate | `src/pkcs11_check/raw/recipes.py:1328-1341` | `_is_template_like`: vtype `template`, else array-bit fallback; flat arrays resolve through the table, never here |
| C2 | Discovery NULL inners | `src/pkcs11_check/raw/recipes.py:1774` (`pValue = None` on query) + `:1798` (address bind, no fill for template-like) | Discovery pass presents NULL inners; per-pass scoping starts here |
| C3 | Fill gate | `src/pkcs11_check/raw/recipes.py:1811` (`filled = size > 0 and not _is_template_like(at)`) | Template-like buffers are never pattern-filled; fill bytes can never pose as inner pointers |
| C4 | Recorded fill decision | `src/pkcs11_check/raw/recipes.py:1785-1790`, `:1872-1880` (`changed_all` gated on `filled_flags[i]`) | Comparisons agree with what actually happened; template-like reads claim no proven changes |
| C5 | Single-read proof skip | `src/pkcs11_check/raw/recipes.py:2026-2036` (R14-3 gate) | Template-like single reads skip delivery proofs entirely (fw#113); no retry fires |
| C6 | B2 nonzero arm | `src/pkcs11_check/raw/recipes.py:1519-1532` | Nonzero template-like re-read decodes WITH the unproved mark; paired proof never attaches on a decode |
| C7 | B2 all-zero arm | `src/pkcs11_check/raw/recipes.py:1561-1565` | All-zero template-like success withholds with the mark; nothing proven either way |
| C8 | B2 gap disclosure | `src/pkcs11_check/raw/recipes.py:1473-1478` | "No nested-structure validation exists" is stated in the merge contract, not silently assumed |
| C9 | Proven-flat return | `src/pkcs11_check/raw/recipes.py:1516-1518` | Proven FLAT re-reads decode clean; template-like never takes this arm |
| C10 | Presence/shape asserts | `src/pkcs11_check/testcases/test_nested_template_enforcement_extended.py:216-220` | Exact `bytes` + minimum one `CK_ATTRIBUTE` + `% sizeof` (NOT `% 24`); malformed-but-present stays unclaimed |
| C11 | Value-pass reference | `src/pkcs11_check/testcases/security/test_unwrap_reimport.py:190-234` | Caller-owned nested storage + pointer-identity checks (`:219-220`, `:230-231`) + value check (`:232-233`); re-verified post-0.3.8 (Task-0 Step 0a: exact) |
| C12 | Inner-NULL RED suite | `tests/test_read_attributes_template_fill.py:104-131` (commit `c00a4b49`, fw#113) | 5 template vtypes x verify on/off: entry buffer zeros, inner `pValue NULL`, `ulValueLen 0`; lengths-only CKR_OK decodes mark-free; exactly 2 calls (no retry) |
| C13 | Cross-ABI discrimination | `tests/test_read_attributes_template_fill.py:45-48` (`_NESTED = 8`) | 8 entries keeps the byte-91 pattern coincidence in-buffer on 32- and 64-bit layouts; reduced-entry variants are NOT equivalent |
| C14 | Flat-attr pattern controls | `tests/test_read_attributes_template_fill.py:153-175` (`byte 0 == 0xA5` x3) | Unlisted-plain, flat ulong-array, and flat-bytes attrs keep the pattern fill -- no over-correction |
| C15 | Refusal/fallback/overrun | `tests/test_read_attributes_template_fill.py:133-150`, `:178-183` | Refusal with finite length carries no `leaked_len`; unlisted array-bit attrs take the fallback; overrun still raises |
| C16 | Multi-read template peers | `tests/test_read_attributes_template_fill.py:186-258` | Template peer keeps zero-fill beside pattern-filled flat peers; an unwritten template peer never resolves (flat peer resolves marked; template decodes zeros, no mark, no refusal) |
| C17 | R4-3 release-before-reread | `src/pkcs11_check/raw/recipes.py:2128` (`del buf, buffers, tmpl`) + `:2137`/`:2150-2151` merge calls | Paired buffers release before any re-read allocates; merges carry bounded ints only, never buffer refs |

## 4. Task 1-10 interplay

Task 1-10's D fill path inherits the #113 exclusion in every new
arm (the R-10a lock: "template-like attributes inherit the #113
exclusion in ANY new fill path"):

- Allocation: template-like multi peers keep zero-fill via the
  same `:1811` gate -- multi-attribute peers fill exactly like
  single reads for FLAT attrs, never for template-like.
- Success-context resolve: the D gate
  (`:1992-1999`, comment `:2000-2012`) requires `filled_flags[i]`,
  so "template-like and size-0 peers never reach here"; the
  success-context merge (`_merge_success_reread`, `:1568`) only
  ever sees flat peers. Docstring lock: "template-like peers keep
  zero-fill and never resolve" (`:1762-1763`).
- Producer: `_nonzero_byte_count` (`:1402-1414`) is fill-aware per
  the RECORDED decision (`filled=` at the `:1984-1986` call site):
  fill-difference counts for filled buffers, nonzero counts for
  zero-filled template-like buffers -- the zero-fill reading holds
  there unchanged.
- Recorded-`filled`-flag discipline: `filled_flags` is appended
  once per attribute at allocation (`:1785-1812`) and every
  downstream comparison consumes it (C4, C5, D gate) instead of
  re-deriving template-likeness. C16 pins the multi-read end of
  this discipline end to end.

## 5. Residual statement

Template inner tails are unprovable-by-construction: they cannot
be pattern-filled (the #113 safety invariant -- NON-REGRESSABLE)
and zeros cannot be validated apart from genuine content (section
2). Callers MUST treat nested bytes beyond the whole-attribute
mark as unproven. Two-level readback stays future work IFF a
caller need arises -- i.e. only if some in-scope caller asserts
nested CONTENTS (not presence/shape, not pre-built storage);
that need re-opens R-10b's two-level criterion, nothing else does.

## Pointers

- `src/pkcs11_check/raw/recipes.py` -- `_is_template_like`
  (`:1328`), `_merge_single_reread` (`:1427`), `read_attributes`
  (`:1674`).
- `src/pkcs11_check/raw/attr_metadata.py:269-273` -- the five
  template vtypes.
- `src/pkcs11_check/testcases/test_nested_template_enforcement_extended.py`
  -- presence/shape consumption (`:164`, `:216-220`).
- `src/pkcs11_check/testcases/security/test_unwrap_reimport.py:190-234`
  -- the value-pass reference shape.
- `tests/test_read_attributes_template_fill.py` -- the fw#113
  control suite (commit `c00a4b49`).
- Frozen Task-0 record (workspace-side `task-0-report.md`) --
  Step 0a "Template readers" table, B2 probe (`probe-B2-tail.py`),
  EX-V items 1-3, "SIGNED R-10b disposition".
