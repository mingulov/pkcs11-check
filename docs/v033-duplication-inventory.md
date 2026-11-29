# v0.3.3 duplication inventory (M0 baseline)

Baseline commit `3d75c264`, measured 2026-11-29. Top-20 duplication clusters
across `src/` and `tests/`, each with a named owning area. This inventory is
the closed input list for the M4 dedup pass: M4 may only dedup clusters
listed here.

## Method (reproducible)

Two complementary scans, merged into one ranking by total duplicated lines
(span times occurrences):

1. Cross-file scan (primary): pinned pylint duplicate-code check over both
   trees in one run, minimum 10 similar lines:
   `uvx pylint==4.1.5 --disable=all --enable=duplicate-code
   --min-similarity-lines=10 src/ tests/ > /tmp/dup.txt`
   (230 blocks at the baseline commit; pylint exits 8 when blocks are
   found). Rank the blocks with the committed parser:
   `python3 scripts/v033_parse_dup.py /tmp/dup.txt`
   (total = span times file count, descending). Line counts below marked
   CF are raw pylint spans.
2. Within-file scan (supplement; pylint reports cross-file pairs only):
   the committed `scripts/v033_within_dup.py` (stdlib only), run per file
   with a 20-line window over every `*.py` under `src/` and `tests/`
   except the parity fixtures:
   `for f in $(find src tests -name '*.py' | grep -v
   'tests/data/.*_reference\.py' | sort); do python3
   scripts/v033_within_dup.py "$f" 20; done`
   (1,219 files at the baseline commit). Significant lines are found with
   the stdlib tokenizer (comment-only and blank lines dropped; docstrings
   are kept and normalized like other code); string literals become STR,
   integer literals NUM, whitespace collapsed; windows of 20 lines are
   hashed and groups occurring at least twice are extended greedily to
   maximal runs. Groups whose occurrences form one contiguous run (median
   gap at most the group length) are data tables, not logic, and are
   excluded (see below). Line counts marked W are significant lines.

Merge: drop the intentional exclusions and the contiguous-run groups,
then rank. Ranking rule: total lines descending, then span descending,
then method (CF before W), then path ascending, then occurrence order
within one file. Rank 21 (first reserve) is recorded because it ties
rank 20 on total and span.

## Top 20

| # | Total | Shape | Files |
|---|-------|-------|-------|
| 1 | 330 (W) | 33 x10 | `src/pkcs11_check/testcases/security/test_ffi_length_boundary.py` at 1263, 1740, 2838, ... |
| 2 | 300 (CF) | 150 x2 | `src/pkcs11_check/testcases/ckr/test_ckr_v30_raw.py:115-265`, `.../test_ckr_v32_raw.py:133-283` |
| 3 | 276 (W) | 46 x6 | `src/pkcs11_check/testcases/test_x942_dh.py` at 2466, 2661, 2772, ... |
| 4 | 242 (CF) | 121 x2 | `src/pkcs11_check/testcases/ckr/test_ckr_v30_raw.py:279-400`, `.../test_ckr_v32_raw.py:298-419` |
| 5 | 210 (W) | 30 x7 | `tests/test_ckr_raw_buffer_ec_classification.py` at 1023, 1385, 1422, ... |
| 6 | 208 (W) | 104 x2 | `src/pkcs11_check/testcases/security/test_public_session_private_creation.py` at 2487, 2882 |
| 7 | 203 (W) | 29 x7 | `tests/test_call_counters_durability.py` at 71607, 73447, 73529, ... |
| 8 | 184 (W) | 23 x8 | `tests/test_call_counters_durability.py` at 73442, 73524, 73933, ... |
| 9 | 184 (W) | 23 x8 | `tests/test_cli.py` at 2154, 2411, 2957, ... |
| 10 | 180 (W) | 20 x9 | `tests/test_call_counters_durability.py` at 12160, 12408, 12513, ... |
| 11 | 168 (W) | 28 x6 | `src/pkcs11_check/testcases/test_x942_dh.py` at 2409, 2599, 2710, ... |
| 12 | 164 (W) | 41 x4 | `src/pkcs11_check/testcases/security/test_output_length_truncation.py` at 220, 335, 439, 545 |
| 13 | 164 (W) | 41 x4 | `src/pkcs11_check/testcases/security/test_output_length_truncation.py` at 275, 380, 485, 590 |
| 14 | 162 (CF) | 81 x2 | `src/pkcs11_check/testcases/test_tls12.py:236-317`, `.../test_wtls.py:221-304` |
| 15 | 156 (W) | 78 x2 | `tests/test_file_runner.py` at 4449, 4908 |
| 16 | 156 (W) | 52 x3 | `tests/test_x942_dh_runtime_classification.py` at 1040, 1484, 1586 |
| 17 | 152 (W) | 76 x2 | `src/pkcs11_check/testcases/test_so_pin.py` at 347, 641 |
| 18 | 150 (W) | 75 x2 | `tests/test_call_counters_durability.py` at 72197, 72513 |
| 19 | 148 (CF) | 74 x2 | `src/pkcs11_check/testcases/test_ssl3.py:128-202`, `.../test_tls12.py:126-201` |
| 20 | 148 (CF) | 74 x2 | `tests/test_provision_ec_private_key.py:158-232`, `tests/test_provision_rsa_private_key.py:194-270` |

First reserve (rank 21, ties rank 20 on total and span; loses the
method tie-break): 148 (W), 74 x2, `tests/test_file_runner.py` at 3293, 4179.

## Cluster notes and owners

1. Boundary test preambles (fixture unpack, mechanism skip, key setup).
   Owner: FFI-length security tests.
2, 4. RESULT/SETUP_XFAIL/SKIP protocol parser (`_check_protocol`) shared
   between the v3.0 and v3.2 raw CKR tables. Owner: CKR raw-table tests.
3, 11. X9.42 DH derive test bodies. Owner: X9.42 product tests.
5. EC buffer-classification test bodies. Owner: CKR buffer meta-tests.
6. Session-creation test pair. Owner: session-creation security tests.
7, 8, 10, 18. Durability setup preambles (tmp counters dir, dead pid,
   plant producer / probe orphan, symlink fence, file trap). Owner:
   durability meta-tests (consumed by the M1 test split).
9. Preflight-stub preamble (fake capability manifest). Owner: CLI meta-tests.
12, 13. Output-length truncation test bodies, two interleaved groups.
   Owner: output-length security tests.
14. Relation-mismatch recorder shared by the TLS 1.2 and WTLS suites.
   Owner: TLS-family product tests.
15. Resume-harness preamble (fake runner, state/results/report paths).
   Owner: file-runner meta-tests.
16. X9.42 runtime-classification bodies. Owner: X9.42 meta-tests.
17. C_Login classification block pair. Owner: SO/PIN product tests.
19. Classification shim (`_KIND_PRIORITY`, `_SEVERITY_PRIORITY`,
   `_ClassificationFailureError`) shared by the SSL3 and TLS 1.2 suites;
   the same shim recurs in the WTLS, authenticated-wrap, and KEM suites
   below the top 20. Owner: TLS-family product tests.
20. Provision-path test bodies (create-available path, force-unwrap path).
   Owner: provisioning meta-tests.

## Intentional exclusions (verified, not M4 candidates)

- Parity snapshots: `tests/data/types_std_reference.py` against
  `src/pkcs11_check/raw/types_std.py` (6 pylint blocks, largest 278 lines)
  exist so header-parity tests can diff generated output; dedup would
  defeat their purpose.
- Generated code: `src/pkcs11_check/raw/types_std.py`
  (`STANDARD_GENERATED = True`) repeats generated ctypes shapes; the
  generator owns that text, not M4.
- Spec data tables: `src/pkcs11_check/testcases/ckr/_ckr_spec_tables.py`
  (module docstring: spec DATA TABLES) repeats `CkrExpectation` rows by
  construction; likewise string-list tables in `compliance_report.py`,
  `counters_schema.py`, `raw/pack.py`, and the `__all__` export lists.
- The within-file scan excludes `tests/data/*_reference.py` outright
  (parity fixtures, see above).
