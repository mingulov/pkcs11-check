# v0.3.3 M1 theme map (working doc)

M1a deliverable (item 7): the authoritative theme assignment for the
`test_call_counters_durability.py` split. M1b-M1d consume this map.
Branch: `feat/v033-m1a-probe`, base `3adfb73d` (M0 head).
Line numbers below are BASE (`3adfb73d`) lines of
`tests/test_call_counters_durability.py` (76,417 lines).

Method: AST partition + per-consumer call graph over the base file
(`Name` loads plus fixture-arg names; docstrings/strings excluded).
Counts: **58 classes** (52 `Test*` + 6 helpers), **909** top-level
`test_*` functions, **183** non-test module-level defs (181 helpers +
2 fixtures). Verified by script: every helper is single-theme or in
`_durability_fakes.py`; no top references core-homed names
(`ERRORS: 0`, see the M1a report for the verification procedure).

## Themes

Three themes, four M1 PRs (this one + three proposed):

- **probe** - probe lifecycle mechanics: orphan adoption, channel
  (seqno receipts, sidecar fallback, flush-then-delete), collection
  (gap computation, delete-after-commit, adoption), consumed markers,
  flush-commit, eager probe registration. End state:
  `tests/test_call_counters_durability_probe.py`.
- **sweep** - sweep/fence/barrier/collect/commit convergence:
  `TestSweepAndFence` + barrier/staging/committed classes + fault
  scans of sweep paths + ALL round-review (`r39`-`r44`) and
  scenario top-level tests. End state: the current big file keeps
  its name and hosts the sweep theme (guard included).
- **core** - unit-level durability mechanics: registration, flush,
  journal, loss ledgers, mark rule, extraction, K-cadence,
  retain/rollback, transient retry, isolation stamps, platform and
  process helpers. End state:
  `tests/test_call_counters_durability_core.py` (new file, M1b).

## PR plan (proposed)

- **M1a (this PR)** - probe split + shared fakes: 3 probe classes
  move to the probe file; 22 shared defs + 6 consts move to
  `tests/_durability_fakes.py`; guard scans all 3 files.
- **M1b (core extract)** - move the 37 core classes + 10
  core-homed helpers (+ `_CountingLock`, `_FakeKernel32`) to the
  core file; big file keeps sweep. Guard roots += core file.
- **M1c (probe complete)** - move the 3 remaining probe classes +
  4 probe tops into the probe file. No guard change (same files).
- **M1d (sweep sub-split)** - split `TestSweepAndFence` into 5
  same-named classes across 5 files (§Sweep sub-split). Guard
  roots += 4 files. Identity holds because it strips the module
  path but keeps `Class::name`: the class name MUST NOT change.

Mechanics each PR repeats: move-only (bodies byte-identical),
`from tests._durability_fakes import …` updates, fixture
re-export aliases (`X as X`, isort keeps as-imports split),
collect-only stripped-multiset identity proof vs the M0 oracle,
retag matrix cites for moved tests
(`docs/call-counters-coverage-matrix.md` legend).

## Class assignment (58/58)

Columns: class, base span, tests/methods, theme.

| class | span | tests | theme | subject |
|---|---|---|---|---|
| `TestRegistration` | L208-289 | 7/7 | core |  |
| `TestFlusher` | L297-474 | 8/8 | core |  |
| `_CountingLock` | L482-502 | 0/5 | core | RLock wrapper counting acquisitions (RLock methods are read-only). |
| `TestIngestTransaction` | L505-549 | 3/3 | core |  |
| `TestProbeChannel` | L818-2218 | 41/41 | probe |  |
| `TestExtractorDurability` | L2226-2430 | 9/9 | core |  |
| `TestCollection` | L2705-3032 | 11/11 | probe |  |
| `TestSweepAndFence` | L3040-19715 | 371/376 | sweep |  |
| `TestRunnerWiring` | L19723-19887 | 5/5 | core |  |
| `TestHealthyPath` | L19895-20008 | 4/4 | core |  |
| `TestCliBarrierPlan` | L20011-20185 | 5/5 | sweep | C1/C2: the CLI runs the resume barrier early and threads the plan down. |
| `TestBarrierFailure` | L20345-20398 | 2/2 | sweep | N-C2: a failed seal stops the resume instead of proceeding blind. |
| `TestProbeConsumedMarker` | L20401-20543 | 5/5 | probe | N-I1: a failed probe-sidecar delete leaves a suppression marker. |
| `TestRunSpecificCountersDir` | L20546-20692 | 6/6 | core | N-C3: each fresh series gets its own counters dir; no cross-run leaks. |
| `TestBarrierStaging` | L20695-21542 | 27/28 | sweep | N-C1: the barrier plan stages durably before sources are consumed. |
| `TestLateRegistrationRace` | L21587-21610 | 2/2 | core | C3: publish-then-recheck closes the seal race in register_worker. |
| `TestCommittedAuthority` | L21613-21801 | 4/4 | sweep | C4: JSONL authority must equal extractor acceptance. |
| `TestPidfdTerminate` | L21804-21968 | 11/11 | core | C6: pidfd re-verification + narrowed signal excepts. |
| `_FakeKernel32` | L21971-22036 | 0/8 | core | Scriptable kernel32 double behind the _kernel32 seam. |
| `TestWindowsKernel32` | L22039-22266 | 21/21 | core | I4: one kernel32 declaration site; access-denied never reads dead. |
| `TestKBoundaryRollback` | L22284-22415 | 3/3 | core |  |
| `TestProbeFlushCommit` | L22423-22511 | 3/3 | probe |  |
| `TestProbeOrphanAdoption` | L22519-24511 | 53/53 | probe |  |
| `TestLostReconciliation` | L24519-24637 | 4/4 | core |  |
| `TestK1Cadence` | L24662-24774 | 9/9 | core | Exact-cadence behavior (the conftest pin holds K=1 here). |
| `TestRetainNotRollback` | L24782-24931 | 7/7 | core |  |
| `TestPendingMarkerEmission` | L24939-25030 | 4/4 | core |  |
| `TestMarkRule` | L25058-25182 | 5/5 | core |  |
| `TestLossScalarPipeline` | L25190-25308 | 5/5 | core |  |
| `TestTransientWriteRetry` | L25316-25701 | 20/20 | core |  |
| `TestRegistryIsolationStamp` | L25709-25730 | 2/2 | core |  |
| `TestPartialLostAttribution` | L25733-25882 | 5/5 | core |  |
| `TestLostAttributionOutput` | L25885-25946 | 3/3 | core |  |
| `TestLiveLossLedger` | L25958-25997 | 6/6 | core |  |
| `TestIngestLedger` | L26005-26101 | 8/8 | core |  |
| `TestLossEmission` | L26109-26138 | 3/3 | core |  |
| `TestExtractorLedger` | L26159-26302 | 7/7 | core |  |
| `TestOrphanRecovery` | L26310-26503 | 5/5 | core |  |
| `TestProbesDetailLost` | L26511-26546 | 2/2 | core |  |
| `TestZeroRows` | L26554-26732 | 8/8 | core |  |
| `TestConflictExtractAsIs` | L26740-26750 | 1/1 | core |  |
| `TestEagerProbeRegistration` | L26758-26857 | 5/5 | probe |  |
| `TestContentExactReunion` | L26865-26954 | 4/4 | core |  |
| `TestStaleProducerSidecarFilter` | L26957-27007 | 2/2 | core |  |
| `TestBarrierAdoptionE2E` | L27010-27046 | 1/1 | sweep |  |
| `TestTornSidecarRoleRecovery` | L27049-27083 | 2/2 | core |  |
| `TestLossNoteSelfRegistration` | L27086-27119 | 4/4 | core |  |
| `TestCommittedRecoveryOnlyClaim` | L27122-27409 | 5/6 | sweep |  |
| `TestStatFaultTolerance` | L31618-32450 | 31/31 | sweep | #88R24-1: stat faults fail closed, identically on every interpreter. |
| `TestFinalAccountingAuthorization` | L32453-33521 | 27/32 | sweep | #88R34-1: producer-tmp deletion needs final-accounting authority. |
| `_R41D2UnlinkBlocker` | L37472-37485 | 0/1 | sweep | Block Path.unlink for chosen names (pass-1 staging hold). |
| `_R41FixUnlinkBlocker` | L39388-39401 | 0/1 | sweep | Block Path.unlink for chosen names until released. |
| `_R426UnlinkBlocker` | L40435-40448 | 0/1 | sweep | Block ``Path.unlink`` for chosen names (the stage-then-retry shape). |
| `_R44FlakyCloseFile` | L43563-43588 | 0/7 | sweep | A file wrapper whose close flushes then fails (close-after-flush fault). |
| `TestEvidenceContainment` | L56147-56212 | 4/4 | core | M8: planted evidence paths never delete outside the counters root. |
| `TestFlushMicroOpts` | L76093-76159 | 5/5 | core | D micro-opts: flush-path savings that must not change behavior. |
| `TestJournalSeqCollapse` | L76206-76399 | 9/9 | core | Duplicate window seqs (failed append + heal) keep the last only. |
| `TestDurabilityDirCache` | L76402-76417 | 2/2 | core | The parsed counters dir tracks the env value, never stale. |

Rationale notes:

- `TestEagerProbeRegistration` → probe: it tests `run_probe`
  (the probe runner) registration behavior.
- `TestStatFaultTolerance` → sweep: its subject is fault behavior
  of sweep/collect scans; it shares `_fault_read/scandir_always`
  with `TestSweepAndFence`.
- `TestFinalAccountingAuthorization`, `TestBarrierStaging`,
  `TestBarrierFailure`, `TestBarrierAdoptionE2E`,
  `TestCommittedAuthority`, `TestCommittedRecoveryOnlyClaim`,
  `TestCliBarrierPlan` → sweep: barrier/collect/commit routing.
- `TestOrphanRecovery` → core: loss-ledger orphan accounting
  (gap keys vs adopted orphans), not probe lifecycle.
- `TestProbesDetailLost` → core: extraction output rows.
- `TestContentExactReunion`, `TestStaleProducerSidecarFilter`,
  `TestTornSidecarRoleRecovery`, `TestRunnerWiring`,
  `TestEvidenceContainment` → core: unit-level adopt/filter/
  wiring/containment mechanics.
- Zero-nodeid classes: `_CountingLock` (core, used only by
  `TestIngestTransaction`), `_FakeKernel32` (core, used only by
  `TestWindowsKernel32`), `_R41D2UnlinkBlocker`,
  `_R41FixUnlinkBlocker`, `_R426UnlinkBlocker`,
  `_R44FlakyCloseFile` (sweep: used only by sweep tops and
  sweep-homed `_r*` helpers).

## Helper disposition (183/183 + 12 consts)

`_durability_fakes.py` (22 defs + 6 consts) holds every def whose
consumers span more than one theme: multi-class helpers (30 names
with >1 class user, minus the 8 that are single-theme - see below)
plus the fixture pair. The 8 multi-class but single-theme helpers
STAY with their theme: `_collect_dead`, `_extract_report`,
`_sidecar_by_fn`, `_rv_total` (core-only classes);
`_require_dead_producer`, `_fn_leaf` (sweep-only classes+tops);
`_fault_read_always`, `_fault_scandir_always` (StatFault+Sweep).
Every other staying helper has consumers in exactly one theme
(verified). Consts `_UUID_A`/`_UUID_B`/`_RUN` move to fakes
(35/20/27 class users); `_AUTO_WRITER`/`_AUTO_DEAD_PID`/
`_auto_dead_pid_verified` move with `_plant_probe_orphan`, their
only consumer. Staying consts: `needs_posix*` (sweep),
`_ISSUE88_VICTIM`, `_ISSUE88_DIED_INSIDE_VICTIM`,
`_K3_STALE_WINDOW_VICTIM`, `_R41_1_UUID_C` (single sweep tops).

## fakes (22)
- `_broken_writer`
- `_collect_crashed88`
- `_counts_block`
- `_coverage_payload`
- `_dead_pid_with_birth`
- `_f2_identity`
- `_fake_popen_factory`
- `_lost_key`
- `_lost_record`
- `_marker`
- `_partial_record`
- `_plant_probe_orphan`
- `_plant_probe_tmp`
- `_plant_producer`
- `_probe_tmp_payload`
- `_read_sidecar`
- `_record_calls`
- `_test_entry`
- `_test_report`
- `_write_jsonl`
- `disengaged`
- `engaged`

## core-stay (10)
- `_block_fn_count`
- `_collect_dead`
- `_collect_dead_records`
- `_delta_block`
- `_extract_report`
- `_race_seal_between_check_and_create`
- `_register_self`
- `_rv_total`
- `_sidecar_by_fn`
- `_window`

## sweep-stay (151)
- `_add_baseline_arm`
- `_apply_resume_plan`
- `_committed_child`
- `_entry_only_block`
- `_f3r2_fail_once_append_open`
- `_f6r2_omitted_entry`
- `_f6r2_omitted_reason`
- `_fail_quarantine_link`
- `_fault_read_always`
- `_fault_scandir_always`
- `_fault_stat_always`
- `_fault_stat_once`
- `_fn_leaf`
- `_h5b_collect_texts`
- `_h5b_spawn_file`
- `_h5b_tail_holds`
- `_live_sleeper`
- `_lost_returns`
- `_plant_covered_collision`
- `_plant_probe_divergence`
- `_plant_probe_orphan_on_new_tick`
- `_plant_tmp`
- `_quarantine_planted`
- `_r39_f3_orphan_only_staged`
- `_r40_3b_plant_lenient_gap`
- `_r40_3c_plant_lenient_orphan`
- `_r40_4_add_loss_tmp`
- `_r40_4_key_carriers`
- `_r40_4_merged`
- `_r40_4_stage_gap`
- `_r40_5_cached_twos`
- `_r40_5_prior`
- `_r40_5_stage_retry`
- `_r40_7_apply`
- `_r40_7_delta_recovered`
- `_r40_7_extract`
- `_r40_7_prior_empty`
- `_r40_7_replant_baseline`
- `_r40_7_stage_skip_held`
- `_r40_b7_2_strip_snapshots`
- `_r40_duplicate_loss_log`
- `_r40_duplicate_scope_log`
- `_r40_f1_merged`
- `_r40_f1_partials`
- `_r40_f1_plant_lenient_gap`
- `_r40_plant_loss_duplicate`
- `_r41_1_cached_totals`
- `_r41_1_plant_spawn`
- `_r41_2_rv9_block`
- `_r41_2_staged_partial`
- `_r41_3_rewrite_staged_partial_keys`
- `_r41_3_session`
- `_r41_3_skip_held`
- `_r41_3_stage_retry`
- `_r41_4_checkpoint_dup_report`
- `_r41_4_d4_block5`
- `_r41_4_receipt_winner_and_dup`
- `_r41_5_duplicate`
- `_r41_5_empty_staged`
- `_r41_5_loss_only_tmp_report`
- `_r41_5_target`
- `_r41_5_winner`
- `_r41_6_buckets_block`
- `_r41_6_prior`
- `_r41_6_stage_retry`
- `_r41fix_bind_delta`
- `_r41fix_covering_prior`
- `_r41fix_loss_tmp_report`
- `_r41fix_staging_targets`
- `_r41fix_veto_inputs`
- `_r41fix_void_orphan`
- `_r41fix_void_prior`
- `_r42_1_recordless_pass1`
- `_r42_2_patch_sidecar`
- `_r42_2_read_staging`
- `_r42_2_stage_retry`
- `_r42_2_staged`
- `_r42_3_lenient_winner`
- `_r42_3_winner_log`
- `_r42_4_legacy_volumes`
- `_r42_4_legacy_winner`
- `_r42_4_patch_sidecar`
- `_r42_5_e5_pass1`
- `_r42_5_inject_recovery`
- `_r42_5_names_key`
- `_r42_6_emitted_identities`
- `_r42_6_malformed_key`
- `_r42_6_stage_first_pass`
- `_r42_6_triple`
- `_r42_7_all_recovered`
- `_r42_7_late_marker`
- `_r42_7_prior`
- `_r42_7_stage_gap`
- `_r42_7_triple`
- `_r42_h5_evidence_bytes`
- `_r42_h5_refused_pass2`
- `_r43_blb4_session_prior`
- `_r43_blb4_stage_admission`
- `_r43_f10_adjudicated`
- `_r43_f2_rewrite_live_unit`
- `_r43_f4_forget_collection`
- `_r43_f4_stage_witnessed_winner`
- `_r43_f4_winner_prior`
- `_r43_f4r1_advance_orphan`
- `_r43_f4r1_claim_prior`
- `_r43_f4r1_stage_held_baseline`
- `_r43_f5_pair`
- `_r43_f6a_hold_passes`
- `_r43_f6a_plant_pair`
- `_r43_f6b_earn_verified_digest`
- `_r43_f6b_heal_prior`
- `_r43_f7_ledger_spends`
- `_r43_f7_rewrite_session_block`
- `_r43_f7_stage_veto`
- `_r43_f7_two_rv_block`
- `_r43_f7b_child`
- `_r43_f7b_disputed_marker`
- `_r43_f7b_triple`
- `_r43_f7b_two_fn_block`
- `_r43_fresh_records`
- `_r43_g4b_plant`
- `_r43_plant_null_scalar`
- `_r43_single_partial`
- `_r43_warn_texts`
- `_r44_ar16_collision_pair`
- `_r44_ar17_renamed_sidecar_pair`
- `_r44_ar7_colliders`
- `_r44_ar7_lost_for`
- `_r44_ar7_registry_only_content`
- `_r44_c2_plant_consumable`
- `_r44_c2_staging_v2`
- `_r44_f3r7_landed_batch`
- `_r44_f4b_expected`
- `_r44_f4b_staging_v1`
- `_r44_f7_strip_orphan_keys`
- `_r44_flaky_close_open`
- `_r44_g10_plant_undecided_slot`
- `_r44_g10_run_texts`
- `_r44_g10_vacuous_marker`
- `_r44_g3_collect_plant`
- `_r44_g3_gate_inputs`
- `_r44_g3_stage_witnessed`
- `_r44_g4_plant`
- `_r44_g4_records`
- `_r44_g6b_earn_sidecar_digest`
- `_r44_g8_applied`
- `_r44_g8a_plant`
- `_require_dead_producer`
- `_run_torn_gate_hold_case`
- `_sweep_retained`
- `_tmp_payload`

## Top-level test assignment (909/909)

## probe tops (4)
- `test_mark_probe_consumed_legacy_without_identity`
- `test_mark_probe_consumed_prefers_parent_param`
- `test_mark_probe_consumed_uses_full_uuid`
- `test_probe_sidecar_stamps_writer_incarnation`

## sweep tops (905)
- `test_barrier_skip_excluded_from_sweep_then_converges`
- `test_commit_marks_full_uuid_despite_transient_fault`
- `test_committed_covered_live_writer_skipped`
- `test_committed_durable_covered_live_writer_defers`
- `test_committed_path_never_fences_live_probe`
- `test_committed_uncovered_live_writer_defers`
- `test_committed_unreadable_probe_defers_barrier`
- `test_committed_unreadable_probe_defers_collect_unit`
- `test_committed_unstamped_advance_skips_and_retains`
- `test_complete_returns_omit_in_flight`
- `test_consume_retains_baseless_complete_tmp`
- `test_covered_advanced_baseline_defers`
- `test_covered_ambiguous_foreign_run_retained`
- `test_covered_ambiguous_live_writer_defers`
- `test_covered_ambiguous_new_rewrite_defers`
- `test_covered_divergent_defers`
- `test_covered_larger_loss_scalar_defers`
- `test_covered_legacy_orphan_holds_despite_ambiguity`
- `test_covered_new_loss_key_defers`
- `test_covered_owned_new_rewrite_defers`
- `test_covered_stale_baseline_holds`
- `test_cross_birth_quarantine_does_not_veto`
- `test_cross_pid_quarantine_does_not_veto`
- `test_cross_run_marker_skipped_loudly`
- `test_cross_run_quarantine_does_not_veto`
- `test_dead_producer_missing_returns_named`
- `test_dead_producer_unknown_module_named`
- `test_dead_writer_without_birth_proceeds`
- `test_deferred_evidence_message_not_live`
- `test_deferred_live_writer_message`
- `test_deferred_probe_collects_after_child_exit`
- `test_deferred_unit_joins_skipped_units`
- `test_dual_form_consumed_marker_holds_receipt`
- `test_dual_form_probe_orphan_holds`
- `test_dual_form_producer_sidecar_defers_committed_route`
- `test_dual_form_producer_sidecar_defers_dead_route`
- `test_dual_form_producer_sidecar_defers_orphan_route`
- `test_dual_form_producer_sidecar_holds_barrier`
- `test_dual_form_sidecar_refusal_unit`
- `test_fence_race_replacement_defers`
- `test_foreign_child_quarantine_does_not_veto`
- `test_foreign_probe_never_defers_unrelated_producer`
- `test_foreign_probe_never_fenced`
- `test_foreign_stamped_marker_not_consumed`
- `test_full_quarantine_retry_keeps_conflict`
- `test_gone_baseline_with_tmp_warns_and_proceeds`
- `test_healed_registry_skips_orphan_adoption`
- `test_healed_tmp_replays_after_defer`
- `test_in_flight_rows_empty_when_complete`
- `test_in_flight_rows_name_missing_returns`
- `test_legacy_marker_foreign_run_skipped`
- `test_legacy_marker_foreign_unit_skipped`
- `test_legacy_orphan_foreign_run_skipped`
- `test_legacy_orphan_foreign_unit_skipped`
- `test_live_probe_orphan_fenced_and_folded`
- `test_live_writer_without_birth_defers`
- `test_liveness_recycled_pid_reads_dead`
- `test_liveness_zombie_reads_dead`
- `test_loss_only_deep_extension_no_recursion`
- `test_loss_only_tmp_adopts_metadata`
- `test_loss_only_tmp_keeps_coverage_guard`
- `test_loss_only_tmp_union_across_candidates`
- `test_mid_route_probe_plants_force_new_tick`
- `test_nan_snapshot_compares_stable`
- `test_orphan_tmp_bool_attempt_ignored`
- `test_orphan_tmp_divergent_conflicts`
- `test_orphan_tmp_divergent_quarantined`
- `test_orphan_tmp_excess_returns_capped`
- `test_orphan_tmp_ingest_checkpoint_skipped`
- `test_orphan_tmp_lost_keys_dont_block_replay`
- `test_orphan_tmp_missing_committed_retained`
- `test_orphan_tmp_missing_seq_ignored`
- `test_orphan_tmp_newest_wins`
- `test_orphan_tmp_older_window_ignored`
- `test_orphan_tmp_phantom_entry_not_adopted`
- `test_orphan_tmp_preserves_committed_returns`
- `test_orphan_tmp_replays_returns_only`
- `test_orphan_tmp_scalar_maxes_across_candidates`
- `test_orphan_tmp_stale_ignored`
- `test_orphan_tmp_superset_adopted`
- `test_orphan_tmp_torn_ignored`
- `test_orphan_tmp_unkeyed_ingest_skipped`
- `test_orphan_tmp_wrong_pid_ignored`
- `test_orphan_tmp_wrong_run_ignored`
- `test_orphan_tmp_wrong_unit_ignored`
- `test_orphan_tmp_wrong_uuid_ignored`
- `test_parentless_flags_mistyped_counters_malformed`
- `test_partial_probe_quarantine_retry_holds`
- `test_partial_quarantine_retry_holds_conflict`
- `test_postmortem_advance_between_rereads_defers`
- `test_probe_orphan_missing_returns_named`
- `test_probe_replay_refuses_dual_form_tmp`
- `test_probe_tmp_bool_seq_ignored`
- `test_probe_tmp_divergent_warns_and_keeps_orphan`
- `test_probe_tmp_foreign_parent_legacy_orphan_ignored`
- `test_probe_tmp_pid_mismatch_ignored`
- `test_probe_tmp_population_mismatch_skipped`
- `test_probe_tmp_replays_return`
- `test_probe_tmp_torn_ignored`
- `test_probe_tmp_wrong_run_ignored`
- `test_probe_tmp_wrong_seq_ignored`
- `test_probe_tmp_wrong_unit_ignored`
- `test_producer_replay_refuses_dual_form_tmp`
- `test_prune_holds_dual_form_returnless_tmp`
- `test_prune_holds_malformed_block_returnless_tmp`
- `test_r39_a1_committed_delta_holds_entries_novelty`
- `test_r39_a1_fresh_block_entries_verdict`
- `test_r39_a1_reunion_delta_holds_entries_novelty`
- `test_r39_a1_session_cover_carries_entries`
- `test_r39_a1_staged_cover_carries_entries`
- `test_r39_f1_journal_appears_mid_sweep_holds_family`
- `test_r39_f1_sidecar_appears_mid_sweep_holds_family`
- `test_r39_f2_collected_run_swapped_sidecar_holds_registry`
- `test_r39_f3_orphan_covered_tmp_binds_committed`
- `test_r39_f3_staged_orphan_keys_cover_despite_session`
- `test_r40_3b_lenient_without_strict_gap_loss_survives`
- `test_r40_3b_lenient_without_strict_loss_counted_once`
- `test_r40_3b_no_session_republish_keeps_gap_in_lost_keys`
- `test_r40_3c_lenient_honored_carry_counted_once`
- `test_r40_3c_no_session_orphan_republish_keeps_old_shape`
- `test_r40_3c_orphan_inline_lenient_gap_loss_survives`
- `test_r40_3c_torn_registry_lenient_gap_loss_survives`
- `test_r40_4_delta_loss_counted_once`
- `test_r40_4_delta_loss_key_survives_honored`
- `test_r40_4_delta_retry_idempotent`
- `test_r40_4_proposed_keys_never_bind`
- `test_r40_4_scope_blocked_delta_withholds_key`
- `test_r40_5_agreeing_retry_converges_registered`
- `test_r40_5_agreeing_retry_converges_registryless`
- `test_r40_5_coverage_holds_same_scope`
- `test_r40_5_scope_disagree_holds_registered`
- `test_r40_5_scope_disagree_holds_registryless`
- `test_r40_6_uncovered_adoption_heal_withheld`
- `test_r40_7_same_receipt_advance_beyond_proved_version_held`
- `test_r40_7_same_version_retry_converges`
- `test_r40_7_same_volume_different_receipt_held`
- `test_r40_7_snapshot_parse_rejects_malformed`
- `test_r40_7_snapshot_wire_round_trip`
- `test_r40_7_staged_snapshots_first_wins_and_scope`
- `test_r40_7_verdict_covers_versions`
- `test_r40_b4_1_bool_attempt_withholds`
- `test_r40_b7_2_c1_different_probe_consumes_loudly`
- `test_r40_b7_2_legacy_staged_redelivery_converges`
- `test_r40_b7_2_mixed_staging_per_probe_rule`
- `test_r40_dual_null_tmp_holds_on_sweep`
- `test_r40_duplicate_loss_first_wins_barrier_route`
- `test_r40_duplicate_loss_first_wins_unit_route`
- `test_r40_duplicate_scope_first_authorizes`
- `test_r40_duplicate_scope_second_ignored`
- `test_r40_f1_barrier_dead_registry_gap_loss_survives`
- `test_r40_f1_barrier_fenced_gap_loss_survives`
- `test_r40_f1_barrier_orphan_gap_loss_survives`
- `test_r40_f1_o2_lenient_winner_barrier_heal_withheld`
- `test_r40_first_rejected_second_wins`
- `test_r40_honest_empty_shapes_still_converge`
- `test_r40_invalid_marker_barrier_holds`
- `test_r40_invalid_marker_collect_orphan_route_holds`
- `test_r40_invalid_marker_collect_registry_route_holds`
- `test_r40_null_shapes_hold_on_parentless_scan`
- `test_r40_single_null_tmp_holds_on_sweep`
- `test_r40_strict_failing_winner_grants_no_authority`
- `test_r40_sweep_failed_primary_unlink_stops_family`
- `test_r40_sweep_stable_family_converges`
- `test_r40_sweep_torn_registry_replacement_survives`
- `test_r40_sweep_unreadable_primary_stops_family`
- `test_r41_1_census_vetoed_prefix_stays_ambiguous`
- `test_r41_1_d1a_wrong_scope_holds_family`
- `test_r41_1_d1b_second_identical_resume_holds`
- `test_r41_1_parentless_holdout_veto_holds`
- `test_r41_1_sweep_spawn_honors_retain`
- `test_r41_1_three_pass_holds_twice_then_converges`
- `test_r41_1_veto_views_coincide_without_void_runs`
- `test_r41_2_checkpoint_proofs_void_lenient_runs`
- `test_r41_2_d2a_redelivery_under_strict_failing_winner_holds`
- `test_r41_2_d2b_fresh_novel_rv9_holds`
- `test_r41_2_effective_view_voids_lenient_runs`
- `test_r41_2_later_strict_duplicate_cannot_clear_hold`
- `test_r41_2_refused_tmp_exemption_voided_for_voided_owner`
- `test_r41_2_skipped_partial_collect_authorizes_nothing`
- `test_r41_2_skipped_partial_mints_no_cleanup_proof`
- `test_r41_2_staged_cover_voids_lenient_runs`
- `test_r41_2_staged_loss_cover_voids_lenient_runs_keeps_orphans`
- `test_r41_2_staged_snapshots_void_lenient_winner`
- `test_r41_2_strict_winner_covered_redelivery_converges`
- `test_r41_2_winner_cover_reads_first_accepted_not_later_strict`
- `test_r41_3_cross_run_volume_holds_registered`
- `test_r41_3_cross_run_volume_holds_registryless`
- `test_r41_3_duplicate_keys_deduped_in_remainder`
- `test_r41_3_malformed_keys_leave_remainder_intact`
- `test_r41_3_same_session_full_cover_converges_registered`
- `test_r41_3_same_session_full_cover_converges_registryless`
- `test_r41_3_unkeyed_loss_holds_registered`
- `test_r41_3_unkeyed_loss_holds_registryless`
- `test_r41_3_unkeyed_remainder_pins_extractor_formula`
- `test_r41_3_zero_loss_remainder_converges`
- `test_r41_4_byte_identical_legacy_redelivery_converges_via_digest`
- `test_r41_4_checkpoint_for_voided_publication_authorizes_nothing`
- `test_r41_4_duplicate_only_receipt_binds_nothing`
- `test_r41_4_fresh_empty_staging_holds_different_receipt`
- `test_r41_4_omitted_vs_empty_vs_malformed_snapshot_pins`
- `test_r41_4_same_receipt_advance_vs_genuine_legacy_holds`
- `test_r41_4_staged_receipts_scope_to_first_winner`
- `test_r41_4_writer_always_persists_snapshots`
- `test_r41_5_emitted_orphan_alone_binds_loss_tmp`
- `test_r41_5_emitted_recovery_alone_holds_loss_tmp`
- `test_r41_5_historical_duplicate_lost_keys_never_silently_delete`
- `test_r41_5_lost_record_cannot_take_winner_slot`
- `test_r41_5_outgrown_gap_reemits_uncovered_key`
- `test_r41_5_session_runs_contribute_no_lost_cover`
- `test_r41_5_skipped_duplicate_lost_keys_uncovered`
- `test_r41_5_strict_validator_cannot_promote_skipped_partial`
- `test_r41_5_voided_runs_contribute_no_lost_cover`
- `test_r41_6_buckets_first_covering_session_converges_registered`
- `test_r41_6_buckets_first_covering_session_converges_registryless`
- `test_r41_6_ledger_parity_buckets_vs_module_first`
- `test_r41fix_f1_countless_gap_orphan_holds`
- `test_r41fix_f1_gap_hold_retains_orphans_warning_truthful`
- `test_r41fix_f1_orphan_beyond_void_cover_holds_barrier`
- `test_r41fix_f1_orphan_beyond_void_cover_holds_collect`
- `test_r41fix_f1_orphan_route_beyond_void_cover_holds`
- `test_r41fix_f2_attemptless_lost_converges_under_covering_session`
- `test_r41fix_f2_parentless_probe_converges_under_covering_session`
- `test_r41fix_f2_wrong_scope_partial_still_holds`
- `test_r41fix_f41_no_proofs_read_unproved`
- `test_r41fix_f42_receipt_harvests_agree_on_forged_first`
- `test_r41fix_f43_snapshot_and_loss_views_agree_across_units`
- `test_r41fix_f44_preflight_partial_carries_snapshots`
- `test_r41fix_f51_authorized_tmp_keeps_the_shortcut`
- `test_r41fix_f51_first_sight_split_holds_despite_live_claim`
- `test_r41fix_f51_live_claimant_binds_on_retry`
- `test_r41fix_f51_live_claimant_retry_converges`
- `test_r41fix_f51_sole_bearer_holds_on_retry`
- `test_r41fix_f51_sole_bearer_retry_holds_loudly`
- `test_r41fix_veto_view_unified_forged_first`
- `test_r42_1_case_a_unchanged_publication_converges`
- `test_r42_1_case_b_strict_replacement_lower_cover_holds`
- `test_r42_1_case_b_strict_replacement_scope_holds`
- `test_r42_1_case_c_legacy_unprovable_holds_with_exit`
- `test_r42_1_durable_authority_reestablished_from_report`
- `test_r42_1_e1_void_winner_holds_probe`
- `test_r42_2_authority_failing_winner_blocks_later_duplicate`
- `test_r42_2_covered_redelivery_converges`
- `test_r42_2_effective_aggregate_cover_selection`
- `test_r42_2_sibling_run_excess_grants_no_cover`
- `test_r42_2_skipped_duplicate_grants_no_aggregate_cover`
- `test_r42_2_skipped_duplicate_remainder_excess_holds`
- `test_r42_3_adopted_orphan_remainder_holds_covered_gap`
- `test_r42_3_covered_remainder_converges`
- `test_r42_3_gap_key_surplus_cannot_absorb_adopted_remainder`
- `test_r42_3_invalid_scalar_remainder_unproved_holds`
- `test_r42_3_keyed_adopted_orphan_remainder_holds`
- `test_r42_3_merged_remainder_two_term_arithmetic`
- `test_r42_3_sessionless_retry_remainder_advance_holds`
- `test_r42_3_unkeyed_remainder_holds_fresh_gap`
- `test_r42_3_version_verdict_holds_despite_covered_remainder`
- `test_r42_3_voided_cover_holds_despite_covered_remainder`
- `test_r42_4_checkpoint_proof_voided_publication_holds_duplicate`
- `test_r42_4_e4_suppressed_digest_holds_redelivery`
- `test_r42_4_folded_witness_converges_redelivery`
- `test_r42_4_genuine_old_format_holds_with_documented_exit`
- `test_r42_4_replayed_contributor_mismatch_holds`
- `test_r42_4_skipped_and_superseded_witnesses_authorize_nothing`
- `test_r42_4_witness_verdict_split_at_unit_level`
- `test_r42_5_cross_run_recovery_does_not_cancel`
- `test_r42_5_e5a_false_recovery_holds_tmp`
- `test_r42_5_e5b_reemit_cancelled_source_survives`
- `test_r42_5_proved_heal_converges`
- `test_r42_5_repeated_application_stable`
- `test_r42_5_staging_removal_without_report_correction_still_holds`
- `test_r42_6_malformed_absorbed_under_positive_scalar`
- `test_r42_6_malformed_raw_tmp_retained_valid_publishes`
- `test_r42_6_malformed_staged_cover_holds_tmp_loss`
- `test_r42_6_recovered_self_owner_matches_extraction`
- `test_r42_6_recovery_keyset_honors_self_owner_only`
- `test_r42_6_valid_tmp_converges`
- `test_r42_6_wire_parser_matches_extractor_validator`
- `test_r42_7_disputed_and_proved_heals_split`
- `test_r42_7_disputed_heal_repeat_withholds`
- `test_r42_7_e7_marker_heal_withheld_under_veto`
- `test_r42_7_proved_adoption_heal_publishes_without_veto`
- `test_r42_7_undisputed_marker_heal_converges`
- `test_r42_8_failed_seal_acquisition_refuses`
- `test_r42_8_malformed_staged_entry_skipped`
- `test_r42_8_mixed_valid_and_null_sibling`
- `test_r42_8_post_seal_exception_releases_seal`
- `test_r42_h5_hold_bytes_stable_across_passes`
- `test_r42_h5_named_exit_clears_without_double_count`
- `test_r42_h5_refused_hold_names_missing_proof`
- `test_r42_h5_refused_hold_text_non_list_input_graceful`
- `test_r42_h5_uncovered_hold_names_missing_proof`
- `test_r42_h5_unproved_hold_names_missing_proof`
- `test_r42_q1_partial_quarantine_holds_both_sides`
- `test_r42_q1_quarantine_failure_retains_originals`
- `test_r42_q1_quarantine_never_overwrites_archive`
- `test_r42_q2_archive_outside_holds`
- `test_r42_q2_covered_conflict_retries_identically`
- `test_r42_q2_sibling_converges_while_conflict_held`
- `test_r43_blb1_accepted_rival_same_leaf_withholds`
- `test_r43_blb1_ledger_reserve_dedups_carried_spend`
- `test_r43_blb1_ledger_reserves_accepted_volumes`
- `test_r43_blb1_ledger_unusable_accepted_skips`
- `test_r43_blb2_barrier_claim_retry_byte_gate_pins`
- `test_r43_blb2_barrier_firstsight_session_claimed_advance_holds`
- `test_r43_blb2_collect_session_claimed_advance_holds`
- `test_r43_blb2_covered_session_claimed_suppression_holds`
- `test_r43_blb2_session_claim_attribution_pins`
- `test_r43_blb3_collect_uncovered_absorb_lag_holds`
- `test_r43_blb3_covered_duplicate_fold_converges`
- `test_r43_blb4_agreeing_strict_session_converges`
- `test_r43_blb4_claimed_undercount_contradiction_holds`
- `test_r43_blb4_late_strict_session_contradiction_holds`
- `test_r43_blb5_legacy_shortcut_holds_like_entry_present_twin`
- `test_r43_f10_effective_publication_converges_once`
- `test_r43_f10_marker_only_edit_holds_unpublished_rows`
- `test_r43_f10g_session_covered_suppression_converges`
- `test_r43_f10g_staged_covered_suppression_converges`
- `test_r43_f1_attempt_scope_replacement_holds`
- `test_r43_f1_durable_authority_shape_and_receipt_tamper`
- `test_r43_f1_legacy_targeted_matching_scope_holds`
- `test_r43_f1_omitted_report_disposition_warns_and_converges`
- `test_r43_f1_receipt_superset_replacement_holds`
- `test_r43_f1_receipt_swap_replacement_holds`
- `test_r43_f1_unchanged_publication_with_parents_converges`
- `test_r43_f1_winnerless_report_holds_cleanup`
- `test_r43_f1a_missing_report_holds_cleanup`
- `test_r43_f1b_receipt_dropping_replacement_holds`
- `test_r43_f1c_legacy_unit_move_holds`
- `test_r43_f2_cross_unit_retry_holds`
- `test_r43_f2_same_scope_retry_converges`
- `test_r43_f2_scope_gate_reads_winner_first`
- `test_r43_f2_skipped_duplicate_never_promoted`
- `test_r43_f2_unusable_winner_framing_grants_no_cover`
- `test_r43_f2_unusable_winner_framing_holds`
- `test_r43_f3a_replay_masking_preserved`
- `test_r43_f3a_replay_scalar_cover_vs_doubt`
- `test_r43_f3a_same_identity_both_fields_wire_exact`
- `test_r43_f3a_scalarless_key_plus_keyless_orphan`
- `test_r43_f3a_writer_scalar_exact_arithmetic`
- `test_r43_f3b_absence_converges`
- `test_r43_f3b_merged_remainder_null_unproved`
- `test_r43_f3b_null_orphan_sessionless_holds`
- `test_r43_f3b_null_orphan_under_winner_stays_loud`
- `test_r43_f3b_null_sidecar_barrier_holds`
- `test_r43_f3b_null_sidecar_collect_holds`
- `test_r43_f3b_null_sidecar_finished_prior_holds`
- `test_r43_f3b_null_sidecar_resume_holds`
- `test_r43_f3b_null_sidecar_under_winner_holds`
- `test_r43_f3b_orphan_tmp_null_holds`
- `test_r43_f3b_parentless_null_tmp_holds`
- `test_r43_f3b_prune_null_scalar_holds`
- `test_r43_f3b_sidecar_tmp_null_holds`
- `test_r43_f4_claim_covered_advance_holds`
- `test_r43_f4_fresh_orphan_under_winner_holds`
- `test_r43_f4_fresh_publication_wins_without_superseder`
- `test_r43_f4_same_receipt_unwitnessed_bytes_hold`
- `test_r43_f4_snapshot_covered_redelivery_converges`
- `test_r43_f4_staged_witness_mismatch_holds`
- `test_r43_f4_version_gate_unit_pins`
- `test_r43_f4_witnessed_redelivery_converges`
- `test_r43_f4r1_retry_suppressed_advance_holds`
- `test_r43_f4r1_retry_suppressed_exact_redelivery_converges`
- `test_r43_f4r2_checkpoint_covered_advance_holds`
- `test_r43_f4r2_checkpoint_covered_exact_suppression_converges`
- `test_r43_f5_ambiguous_witness_binding_drops_loudly`
- `test_r43_f5_cross_fold_witness_assembly_holds`
- `test_r43_f5_occurrence_without_witness_holds_with_documented_exit`
- `test_r43_f5_publication_occurrence_identity_pins`
- `test_r43_f5_records_and_proofs_share_one_staging_read`
- `test_r43_f5_skipped_duplicate_witness_holds_redelivery`
- `test_r43_f5_stripped_twin_of_same_occurrence_converges`
- `test_r43_f6a_cross_run_recovery_converges`
- `test_r43_f6a_hold_clears_after_correction`
- `test_r43_f6a_honored_selection_is_run_wide`
- `test_r43_f6a_newly_canceled_nested_key_holds_next_pass`
- `test_r43_f6a_prior_recovery_holds_nested_tmp`
- `test_r43_f6a_route_order_identical`
- `test_r43_f6b_adoption_converges_without_recovery`
- `test_r43_f6b_cleanup_honored_loader_pins`
- `test_r43_f6b_hold_clears_after_correction`
- `test_r43_f6b_proven_retry_converges_without_recovery`
- `test_r43_f6b_recheck_shortcut_cover_unit_pins`
- `test_r43_f6b_staged_adoption_holds_newly_cancelled_probe`
- `test_r43_f6b_verified_retry_converges_without_recovery`
- `test_r43_f6b_verified_retry_holds_newly_cancelled_key`
- `test_r43_f7_distinct_volumes_both_publish`
- `test_r43_f7_double_spend_withholds_both`
- `test_r43_f7_first_arrival_publishes_late_withholds`
- `test_r43_f7_ledger_adjudication_rules`
- `test_r43_f7_proved_adoption_heal_spends_staged_pool`
- `test_r43_f7_same_recovery_twice_spends_once`
- `test_r43_f7_staggered_applied_retry_keeps_budget`
- `test_r43_f7b_collect_dedups_barrier_accepted_heal`
- `test_r43_f7b_collect_ledger_dispute_withholds_both`
- `test_r43_f7b_collect_orphan_disputed_marker_heal_withholds`
- `test_r43_f7b_collect_registry_disputed_marker_heal_withholds`
- `test_r43_f7b_collect_undisputed_marker_heal_converges`
- `test_r43_f8_absorption_helper_dual_condition`
- `test_r43_f8_committed_binder_dual_condition`
- `test_r43_f8_exact_fit_converges`
- `test_r43_f8_exact_fit_superseded_retains`
- `test_r43_f8_malformed_over_remainder_retains_source`
- `test_r43_f8_one_short_remainder_retains`
- `test_r43_f8_replay_binder_durable_leg_decisive`
- `test_r43_f9_collision_policy_success_at_new_archive_path`
- `test_r43_f9_crash_between_link_and_unlink_completes`
- `test_r43_f9_link_unavailable_holds_source`
- `test_r43_f9_midflight_arrival_never_replaces`
- `test_r43_f9_one_source_concurrent_finishes_or_holds`
- `test_r43_f9_two_sources_one_destination_falls_back`
- `test_r43_f9_unlink_failure_retains_both`
- `test_r43_g4b_winner_path_dominating_rewrite_converges`
- `test_r43_g4b_winner_path_identical_redeliveries_converge`
- `test_r43_g4b_winner_path_marks_competing_candidates`
- `test_r43_g4b_winner_path_nested_overlap_holds`
- `test_r43_g4b_winner_path_preserves_remainders`
- `test_r43_h5b_committed_conflict_names_exit`
- `test_r43_h5b_covered_aliased_names_forensics`
- `test_r43_h5b_covered_contradictory_names_forensics`
- `test_r43_h5b_covered_malformed_evidence_names_forensics`
- `test_r43_h5b_covered_malformed_markers_names_forensics`
- `test_r43_h5b_covered_undecided_names_launch_proof`
- `test_r43_h5b_direct_rewrite_names_prerequisite`
- `test_r43_h5b_family_veto_names_exit`
- `test_r43_h5b_finalize_group_rewrite_names_prerequisite`
- `test_r43_h5b_group_rewrite_names_prerequisite`
- `test_r43_h5b_honored_conflict_names_exit`
- `test_r43_h5b_keyless_shortcut_names_exit`
- `test_r43_h5b_no_root_slot_requires_correction`
- `test_r43_h5b_outstanding_hold_names_prerequisite`
- `test_r43_h5b_receipt_group_undecided_names_launch_proof`
- `test_r43_h5b_reconcile_undecided_names_launch_proof`
- `test_r43_h5b_staged_marker_rewrite_names_prerequisite`
- `test_r43_h5b_staged_spawn_malformed_requires_adjudication`
- `test_r43_h5b_undecided_marker_names_launch_proof`
- `test_r44_ar15_torn_registry_only_hold_under_collision`
- `test_r44_ar15_torn_sidecar_only_hold_under_collision`
- `test_r44_ar15_torn_sidecar_without_collision_reaps`
- `test_r44_ar15_torn_without_collision_reaps`
- `test_r44_ar16_healthy_prefix_collects_despite_torn_elsewhere`
- `test_r44_ar16_healthy_prefix_sweep_proceeds`
- `test_r44_ar16_legacy_marker_counts_for_torn_hold`
- `test_r44_ar16_sweep_builds_one_ambiguity_snapshot`
- `test_r44_ar16_torn_hold_survives_hidden_rival`
- `test_r44_ar16_torn_hold_survives_probe_fault`
- `test_r44_ar17_post_consume_twin_holds_under_leftover_probe`
- `test_r44_ar17_readable_contradicted_sidecar_withholds`
- `test_r44_ar17_renamed_unreadable_sidecar_withholds`
- `test_r44_ar18_basename_collision_preserves_sidecar_fault`
- `test_r44_ar18_midpass_probe_arrival_invalidates_memo`
- `test_r44_ar18_renamed_sidecar_stays_global_despite_journal`
- `test_r44_ar18_torn_sidecar_scopes_distant_producer`
- `test_r44_ar18_unbound_sidecar_holds_last_identity`
- `test_r44_ar19_blind_except_tracks_presence_not_names`
- `test_r44_ar19_contradicted_body_never_authorizes_deletion`
- `test_r44_ar19_delete_recreate_race_invalidates_memo`
- `test_r44_ar19_failed_memo_never_rescans_bodies`
- `test_r44_ar19_journal_proves_nothing_for_opaque_sidecar`
- `test_r44_ar19_mutual_torn_debris_converges_under_probe`
- `test_r44_ar19_rename_onto_journal_stem_stays_global`
- `test_r44_ar19_renamed_registry_holds_and_names_itself`
- `test_r44_ar19_same_name_replacement_invalidates_memo`
- `test_r44_ar19_torn_collision_with_junk_converges`
- `test_r44_ar19_torn_junk_sidecar_never_stalls`
- `test_r44_ar20_healed_registry_counts_and_trusts`
- `test_r44_ar20_in_place_flip_holds_last_identity`
- `test_r44_ar20_raced_scan_retries_once_then_holds`
- `test_r44_ar20_recheck_mismatch_holds`
- `test_r44_ar20_renamed_registry_plus_fault_stays_global`
- `test_r44_ar20_sole_identity_archive_keeps_twin_hold`
- `test_r44_ar20_stray_name_mismatch_holds`
- `test_r44_ar20_sweep_departures_never_rescan_bodies`
- `test_r44_ar21_authority_removal_verifies_generations`
- `test_r44_ar21_dangling_probe_link_names_itself`
- `test_r44_ar21_generation_gate_uses_prefix_index`
- `test_r44_ar21_mismatch_shield_still_voices`
- `test_r44_ar21_replaced_trust_basis_withholds_twin`
- `test_r44_ar21_truly_sole_archival_folds_loudly`
- `test_r44_ar22_claimless_sidecar_attests_rival`
- `test_r44_ar22_faulted_basis_reread_holds_stale_target`
- `test_r44_ar22_gate_holds_before_tmp_loop`
- `test_r44_ar22_gate_readjudicates_after_arrival`
- `test_r44_ar22_raced_scan_voices_rerun_per_file`
- `test_r44_ar22_refresh_brackets_relistings`
- `test_r44_ar22_stat_lstat_eacces_names_the_file`
- `test_r44_ar22_subtract_reuses_collision_map_on_surviving_prefix`
- `test_r44_ar22_target_rereads_stay_linear`
- `test_r44_ar22_torn_blindness_voices_collision_or_rerun`
- `test_r44_ar23_committed_sole_torn_reaps`
- `test_r44_ar23_committed_torn_arrival_reholds`
- `test_r44_ar23_ownerless_sidecar_voices_unbound_exit`
- `test_r44_ar23_quiet_debris_names_blocker_and_archival`
- `test_r44_ar23_torn_gate_case_forces_new_tick_under_coarse_dir_clock`
- `test_r44_ar23_uncommitted_torn_arrival_reholds`
- `test_r44_ar23_uncommitted_torn_gate_holds_before_prune`
- `test_r44_ar23_uncounted_target_reads_no_bases`
- `test_r44_ar24_ownerless_rename_holds_archive_clears`
- `test_r44_ar24_prune_binds_unlink_to_classified_bytes`
- `test_r44_ar25_prune_absence_at_recheck_skips_silently`
- `test_r44_ar25_prune_fifo_replacement_holds_without_hang`
- `test_r44_ar25_prune_swap_during_path_check_holds`
- `test_r44_ar26_own_torn_registry_converges_in_two_passes`
- `test_r44_ar26_own_torn_sidecar_converges_with_family`
- `test_r44_ar26_prune_recreated_tmp_reholds_baseline`
- `test_r44_ar26_regular_read_retries_transient_faults`
- `test_r44_ar27_digest_makes_single_attempt`
- `test_r44_ar27_own_torn_probe_preserves_binding`
- `test_r44_ar27_prune_classify_absence_recreate_holds`
- `test_r44_ar27_prune_new_name_arrival_holds_baseline`
- `test_r44_ar27_prune_repruned_tmp_reholds_baseline`
- `test_r44_ar28_prune_bracket_catches_split_listing`
- `test_r44_ar28_prune_empty_initial_still_revalidates`
- `test_r44_ar28_prune_forensics_swap_holds_baseline`
- `test_r44_ar28_prune_relist_fault_names_failure`
- `test_r44_ar29_healthy_sole_probe_preserves_binding`
- `test_r44_ar29_healthy_sole_probe_run_credit_preserves_binding`
- `test_r44_ar29_prune_arrival_during_forensics_hashing_holds`
- `test_r44_ar29_prune_empty_inventory_fifo_baseline_returns`
- `test_r44_ar29_prune_fifo_baseline_reads_unusable_without_hang`
- `test_r44_ar30_own_torn_probe_waits_for_member_archival`
- `test_r44_ar30_uncounted_target_with_counted_sharer_holds`
- `test_r44_ar30_usability_fifo_swap_after_first_read_returns`
- `test_r44_ar30_usability_parses_single_generation`
- `test_r44_ar31_healed_member_collects_in_place`
- `test_r44_ar31_sole_hold_names_every_floating_probe`
- `test_r44_ar32_sole_hold_names_attributed_dependents`
- `test_r44_ar33_sole_hold_names_probe_rewrites`
- `test_r44_ar33_sole_hold_unverifiable_rewrites_keep_in_place`
- `test_r44_ar34_sole_hold_brackets_rewrite_enumeration`
- `test_r44_ar34_sole_hold_names_quarantine_companions`
- `test_r44_ar34_sole_hold_quarantine_fault_keeps_in_place`
- `test_r44_ar35_sole_hold_reverifies_stale_classifications`
- `test_r44_ar36_debris_symlink_does_not_suppress_archival`
- `test_r44_ar36_membership_stable_flip_keeps_archival`
- `test_r44_ar37_archival_names_are_diagnostic_only`
- `test_r44_ar38_archival_inventory_is_family_scoped`
- `test_r44_ar39_own_torn_exit_names_rewrite_companions`
- `test_r44_ar39_own_torn_member_fault_keeps_in_place`
- `test_r44_ar39_run_credit_hold_converges_via_barrier`
- `test_r44_ar39_uncapped_names_beyond_three`
- `test_r44_ar3_ambiguous_covered_divergent_tmps_hold_before_quarantine`
- `test_r44_ar3_owned_divergent_tmps_voice_checkpoint_cover`
- `test_r44_ar3_owned_divergent_tmps_voice_marker_cover`
- `test_r44_ar3_owned_replayed_rewrite_voices_checkpoint_cover`
- `test_r44_ar40_body_linked_sidecar_is_named`
- `test_r44_ar40_journal_glob_fault_keeps_in_place`
- `test_r44_ar40_member_reread_never_blocks_on_fifo`
- `test_r44_ar40_orphan_journal_is_named`
- `test_r44_ar40_rescan_churn_preserves_listing_fault`
- `test_r44_ar40_schema_invalid_registry_archives`
- `test_r44_ar41_directory_member_archives_by_name`
- `test_r44_ar41_raced_rescan_fault_stays_fault`
- `test_r44_ar41_registry_field_without_uuid_faults`
- `test_r44_ar42_absolute_outside_link_keeps_in_place`
- `test_r44_ar42_contradictory_registry_links_nothing`
- `test_r44_ar42_dotdot_link_keeps_in_place`
- `test_r44_ar42_relative_root_absolute_link_is_named`
- `test_r44_ar43_foreign_sidecar_link_keeps_in_place`
- `test_r44_ar43_inward_symlink_parent_keeps_in_place`
- `test_r44_ar43_symlink_loop_dependent_keeps_in_place`
- `test_r44_ar44_alias_lists_target_companions`
- `test_r44_ar44_claimless_attested_sidecar_offers`
- `test_r44_ar44_companion_symlink_outside_faults`
- `test_r44_ar44_dot_sidecar_field_faults`
- `test_r44_ar44_dotdot_sibling_prefix_link_withholds`
- `test_r44_ar44_fault_voice_names_unreadable_members`
- `test_r44_ar44_hardlinked_journal_withholds`
- `test_r44_ar44_healed_member_reruns_without_archive`
- `test_r44_ar44_linked_journal_symlink_to_rival_withholds`
- `test_r44_ar44_nested_parent_swap_reruns`
- `test_r44_ar44_null_field_link_faults`
- `test_r44_ar44_other_run_tmp_listed_by_uuid_prefix`
- `test_r44_ar44_parentless_tmp_beside_linked_sidecar_named`
- `test_r44_ar44_producer_files_skips_unusable_field`
- `test_r44_ar44_registry_linking_rival_journal_withholds`
- `test_r44_ar44_registry_unlinked_midpass_reruns`
- `test_r44_ar44_slash_sidecar_field_faults`
- `test_r44_ar44_symlinked_parent_link_withholds`
- `test_r44_ar45_derived_journal_symlink_to_rival_withholds`
- `test_r44_ar45_direct_journal_hardlink_withholds`
- `test_r44_ar45_direct_journal_symlink_to_rival_withholds`
- `test_r44_ar45_linked_dependent_withholds`
- `test_r44_ar45_null_field_retains_registry`
- `test_r44_ar45_owned_alias_sidecar_offers`
- `test_r44_ar45_pre_bracket_link_swap_reruns`
- `test_r44_ar45_prefix_listing_staleness_reruns`
- `test_r44_ar45_rewrite_beside_resolved_target_reruns`
- `test_r44_ar45_rewrite_companion_pointing_elsewhere_faults`
- `test_r44_ar45_unusable_field_retains_registry`
- `test_r44_ar46_adopted_leg_dangling_reruns`
- `test_r44_ar46_adopted_leg_multilinked_reruns`
- `test_r44_ar46_attestation_transfer_withholds`
- `test_r44_ar46_derived_subdir_journal_retarget_reruns`
- `test_r44_ar46_direct_alias_intermediate_swap_reruns`
- `test_r44_ar46_directory_dependent_withholds`
- `test_r44_ar46_own_torn_sample_fault_keeps_fault_exit`
- `test_r44_ar46_persistent_sample_fault_keeps_fault_exit`
- `test_r44_ar46_prefix_rewrite_hardlink_withholds`
- `test_r44_ar46_prefix_rewrite_symlink_to_rival_withholds`
- `test_r44_ar46_subdir_leg_multilinked_reruns`
- `test_r44_ar46_subdir_link_swap_reruns`
- `test_r44_ar46_subdir_prefix_staleness_reruns`
- `test_r44_ar47_derivation_uses_adopted_sidecar`
- `test_r44_ar47_derived_absence_appearance_reruns`
- `test_r44_ar47_direct_render_swap_renders_verified`
- `test_r44_ar47_member_retarget_reruns`
- `test_r44_ar47_registry_render_swap_renders_verified`
- `test_r44_ar47_registry_retarget_reruns`
- `test_r44_ar47_reverify_stat_fault_reruns`
- `test_r44_ar48_appearing_registry_skips_links`
- `test_r44_ar48_conflicting_adoptions_rerun`
- `test_r44_ar48_derived_appearance_overwrite_reruns`
- `test_r44_ar48_link_target_appearance_reruns`
- `test_r44_ar48_member_samedir_retarget_reruns`
- `test_r44_ar48_registry_replacement_reads_recorded`
- `test_r44_ar49_absent_leg_redirect_withholds`
- `test_r44_ar49_conflict_outranks_cofault`
- `test_r44_ar49_derived_vanish_recreate_reruns`
- `test_r44_ar49_link_target_vanish_recreate_reruns`
- `test_r44_ar49_member_bytes_bound_to_record`
- `test_r44_ar49_member_use_eloop_faults`
- `test_r44_ar49_registry_bytes_bound_at_assembly`
- `test_r44_ar49_relative_spelling_conflicts`
- `test_r44_ar4_ambiguity_survives_collider_retry`
- `test_r44_ar50_basis_hidden_by_redirect_reruns`
- `test_r44_ar50_direct_hidden_by_redirect_reruns`
- `test_r44_ar50_dotdot_field_no_false_conflict`
- `test_r44_ar50_failed_adoption_renders_nothing`
- `test_r44_ar50_identity_key_dotdot_across_link`
- `test_r44_ar50_identity_key_relative_matches_absolute`
- `test_r44_ar50_member_fallback_inspects_recorded`
- `test_r44_ar50_registry_read_window_content_reruns`
- `test_r44_ar50_registry_reresolve_eio_faults`
- `test_r44_ar51_absent_leg_lists_adopted_companions`
- `test_r44_ar51_identity_key_dangling_hop_keeps_apart`
- `test_r44_ar51_identity_key_dead_cwd_returns_raw`
- `test_r44_ar51_identity_key_nul_survives_opaque`
- `test_r44_ar51_member_misplaced_converges`
- `test_r44_ar51_member_nonutf8_journal_excluded`
- `test_r44_ar51_normdot_collapses_dots_not_dotdot`
- `test_r44_ar51_read_window_diff_beats_eio`
- `test_r44_ar51_read_window_second_eio_faults`
- `test_r44_ar51_read_window_vanish_drifts`
- `test_r44_ar51_registry_stable_transient_rereads`
- `test_r44_ar51_render_matches_exact_spelling`
- `test_r44_ar52_absent_leg_transient_parent_proves_map`
- `test_r44_ar52_agreeing_journal_leg_redirect_withholds_unadopted`
- `test_r44_ar52_misplaced_member_transient_target_reruns`
- `test_r44_ar52_normdot_altsep_splits_before_dots`
- `test_r44_ar53_agreeing_leg_missing_base_renders_adopted`
- `test_r44_ar53_prefix_hit_redirect_never_names_substitute`
- `test_r44_ar54_mapped_member_missing_adopted_skips`
- `test_r44_ar54_prefix_hit_records_skip_identity_scan`
- `test_r44_ar55_journal_hit_overlap_conflicts`
- `test_r44_ar55_mapped_base_single_directory_listing`
- `test_r44_ar55_mapped_member_missing_adopted_no_partial_offer`
- `test_r44_ar55_prefix_hit_quarantined_redirect_never_names_substitute`
- `test_r44_ar56_linked_companion_outside_directory_faults`
- `test_r44_ar56_mapped_dependent_missing_adopted_reruns`
- `test_r44_ar56_presence_check_unstatable_faults`
- `test_r44_ar56_shared_component_redirect_withholds`
- `test_r44_ar56_shared_component_same_name_withholds`
- `test_r44_ar56_snapshot_listing_cached_per_directory`
- `test_r44_ar57_absent_nested_redirect_reruns`
- `test_r44_ar57_case_variant_presence_renders`
- `test_r44_ar57_folded_presence_renders_aliased_file`
- `test_r44_ar57_nested_redirect_shared_listing_reruns`
- `test_r44_ar58_absent_empty_relist_diverges_reruns`
- `test_r44_ar58_absent_listing_fault_missing_reruns`
- `test_r44_ar58_absent_missing_parent_skips_listing`
- `test_r44_ar58_folded_cousins_stay_unmatched`
- `test_r44_ar59_absent_listing_fault_nonmissing_faults`
- `test_r44_ar59_absent_mismatch_outranks_cofault`
- `test_r44_ar59_absent_relist_fault_split`
- `test_r44_ar59_fold_veto_entry_does_not_block_witness`
- `test_r44_ar59_path_state_missing_errno_parity`
- `test_r44_ar59_quarantine_link_renders_alongside_target`
- `test_r44_ar59_rewound_member_clock_still_reruns`
- `test_r44_ar5_pinned_retry_emits_no_phantom_loss`
- `test_r44_ar5_sweep_honors_ambiguity_pins`
- `test_r44_ar5_unpinned_registry_only_still_reports_loss`
- `test_r44_ar60_absent_empty_unreadable_faults`
- `test_r44_ar60_absent_vanish_marks_over_presence`
- `test_r44_ar60_fold_mixed_volume_proves_each_pair`
- `test_r44_ar60_fold_scan_cached_per_directory`
- `test_r44_ar61_absent_relist_agree_haze_faults`
- `test_r44_ar61_absent_relist_agree_vanish_reruns`
- `test_r44_ar61_companion_reresolve_catches_retarget`
- `test_r44_ar61_fold_dangling_companion_faults`
- `test_r44_ar61_fold_length_changing_case_faults`
- `test_r44_ar62_companion_lstat_fault_fails_loud`
- `test_r44_ar62_fold_proof_oserror_faults`
- `test_r44_ar65_member_capture_failure_reread_torn_reruns`
- `test_r44_ar66_conflicted_nested_journal_withholds_from_render`
- `test_r44_ar66_lexical_anchor_collapses_doubleslash`
- `test_r44_ar66_member_capture_indeterminate_faults_loudly`
- `test_r44_ar67_fold_entry_width_change_faults`
- `test_r44_ar67_guard_depth_retries_resolved_root`
- `test_r44_ar67_quarantine_identity_regular_files_only`
- `test_r44_ar69_quarantine_identity_symlink_reads_none`
- `test_r44_ar6_pinned_published_claim_suppresses_honestly`
- `test_r44_ar6_pinned_published_producer_suppresses_honestly`
- `test_r44_ar6_pinned_unpublished_producer_preserves_without_claim`
- `test_r44_ar6_standalone_sweep_committed_without_probe_removes`
- `test_r44_ar6_standalone_sweep_retains_prefix_collision`
- `test_r44_ar7_bare_collection_membership_proves_nothing`
- `test_r44_ar7_foreign_run_records_prove_nothing`
- `test_r44_ar7_receipt_claims_alone_prove_nothing`
- `test_r44_ar7_staged_records_prove_collection`
- `test_r44_ar7_sweep_attributed_probe_clears_hold`
- `test_r44_ar7_sweep_defers_when_probes_unlistable`
- `test_r44_ar7_sweep_guards_sidecar_only_removal`
- `test_r44_ar7_sweep_sees_sidecar_only_colliders`
- `test_r44_ar7_sweep_torn_probe_skips_census`
- `test_r44_ar7_sweep_unreadable_probe_preserves`
- `test_r44_ar8_sweep_run_credit_guards_sidecar_only_collider`
- `test_r44_c10r10_reset_helper_initial_resolve_fault_refuses`
- `test_r44_c2_created_during_routing_refuses`
- `test_r44_c2_rewrite_during_loads_refuses`
- `test_r44_c2_rewrite_during_routing_refuses`
- `test_r44_c6r6_reset_lock_fault_refuses_with_named_exit`
- `test_r44_c6r6_reset_two_aliases_of_one_root_proceeds`
- `test_r44_c7r7_reset_resolve_fault_refuses_with_exit`
- `test_r44_c8r8_reset_symlink_loop_refuses_with_exit`
- `test_r44_c9r9_reset_internal_resolve_fault_releases_gate`
- `test_r44_f1a_live_writer_late_swap_retained`
- `test_r44_f1b_outside_root_quarantine_refused`
- `test_r44_f1b_replay_outside_root_quarantine_refused`
- `test_r44_f1r2_disengaged_slot_refuses_parent_quarantine`
- `test_r44_f1r2_replay_uses_spawn_resolved_writer`
- `test_r44_f1r2_symlink_destination_retains_source`
- `test_r44_f1r2_symlink_source_retained`
- `test_r44_f1r3_voice_unknown_writer_names_quiescence_exit`
- `test_r44_f2_sessions_void_staged_proof`
- `test_r44_f2r2_covered_suppression_needs_publication_proof`
- `test_r44_f2r2_healing_marker_withholds_while_duplicate_holds`
- `test_r44_f3_buried_torn_line_reads_clean`
- `test_r44_f3_partial_append_holds_other_producers`
- `test_r44_f3_torn_tail_holds_loudly`
- `test_r44_f3r2_hold_all_skips_in_loop_reaping`
- `test_r44_f3r2_hold_all_skips_later_appends`
- `test_r44_f3r2_hold_all_skips_replay_quarantine`
- `test_r44_f3r2_terminated_malformed_tail_reads_clean`
- `test_r44_f3r2_torn_tail_blocks_successful_open`
- `test_r44_f3r2_torn_tail_with_landed_records_consumes`
- `test_r44_f3r2_undecodable_line_does_not_blind_reconcile`
- `test_r44_f3r2_unterminated_complete_tail_holds`
- `test_r44_f3r3_clean_tail_all_present_consumes_without_write`
- `test_r44_f3r3_clean_tail_partial_present_holds`
- `test_r44_f3r3_hold_all_retry_never_duplicates`
- `test_r44_f3r3_voice_hold_all_names_quarantined_originals`
- `test_r44_f3r4_evolved_batch_holds_on_published_version`
- `test_r44_f3r4_voice_hold_all_names_fallback_pair`
- `test_r44_f3r4_voice_hold_all_names_sidecar_tmp_pairs`
- `test_r44_f3r5_extractor_ignored_records_never_conflict`
- `test_r44_f3r5_implicit_run_scopes_conflict`
- `test_r44_f3r5_shadowed_exact_retry_holds`
- `test_r44_f3r6_exact_presence_reconciles_stable_report`
- `test_r44_f3r6_exact_presence_withholds_when_report_changes`
- `test_r44_f3r6_exact_presence_withholds_when_report_vanishes`
- `test_r44_f3r6_reconcile_without_framing_generation_withholds`
- `test_r44_f3r7_preappend_gate_holds_landed_batch`
- `test_r44_f3r7_preappend_gate_holds_torn_tail`
- `test_r44_f3r8_preappend_gate_names_terminate_exit_for_valid_tail`
- `test_r44_f4_ambiguous_covered_probe_holds`
- `test_r44_f4a_staged_run_revokes_adopted_probe`
- `test_r44_f4a_unstamped_probe_revokes_attributed_run`
- `test_r44_f4b_alongside_loaders_share_staging_snapshot`
- `test_r44_f4r2_ambiguous_covered_rows_hold_on_ownership`
- `test_r44_f4r2_staged_history_revokes_adopted_probe`
- `test_r44_f4r3_legacy_unstamped_target_holds_without_run`
- `test_r44_f5_deduped_reingest_skips_admission`
- `test_r44_f5ar2_dedup_changed_sidecar_retained`
- `test_r44_f5ar2_dedup_identical_sidecar_consumes`
- `test_r44_f5ar2_dedup_without_admission_retains`
- `test_r44_f5ar2_receiptless_dedup_skips_admission`
- `test_r44_f5ar3_receiptless_dedup_changed_retains`
- `test_r44_f5r4_dedup_match_retains_baseline_beside_rewrite`
- `test_r44_f5r4_dedup_match_retains_baseline_beside_rewrite_stamped`
- `test_r44_f5r4_fallback_honors_dedup_rejection`
- `test_r44_f5r4_retire_rechecks_admitted_digest`
- `test_r44_f6a_dropped_receipts_hold_replacement`
- `test_r44_f6e_vetoed_baseline_retains_listed_tmps`
- `test_r44_f6r2_attestation_empty_contradicts_full`
- `test_r44_f6r2_omitted_report_unbound_marker_holds`
- `test_r44_f6r2_omitted_report_unbound_rewrite_holds`
- `test_r44_f6r2_omitted_report_vacuous_and_bound_release`
- `test_r44_f6r2_unvetoed_usable_baseline_prunes_listed_torn_tmp`
- `test_r44_f6r2_vetoed_usable_baseline_retains_listed_torn_tmp`
- `test_r44_f6r3_attestation_alone_never_releases`
- `test_r44_f6r3_omitted_report_foreign_marker_releases`
- `test_r44_f6r3_omitted_report_legacy_filename_marker_holds`
- `test_r44_f6r4_omitted_cover_links_hint_owner`
- `test_r44_f6r4_omitted_cover_routes_body_owner`
- `test_r44_f6r5_legacy_parent_targets_hold`
- `test_r44_f7_keyless_positive_remainder_holds`
- `test_r44_f7_keyless_suppression_remainder_holds`
- `test_r44_f7_null_keyless_holds`
- `test_r44_f7_version_hold_strips_selectively`
- `test_r44_f7_version_rejection_flows_keys_without_authority`
- `test_r44_f7r2_first_sight_hold_flows_nested_keys`
- `test_r44_f7r2_version_hold_strips_all_bound_tmps`
- `test_r44_f7r2_version_hold_strips_spawn_with_orphan`
- `test_r44_f7r3_first_sight_hold_withdraws_replay_binding`
- `test_r44_f8r2_null_ledger_holds_across_retry`
- `test_r44_f8r2_restored_spend_disputes_same_pool_claimant`
- `test_r44_f8r3_collect_vacuous_marker_holds_unreadable_ledger`
- `test_r44_f8r4_collect_vacuous_marker_holds_torn_ledger`
- `test_r44_f8r5_barrier_holds_torn_ledger_until_adjudicated`
- `test_r44_f8r5_collect_non_object_staging_holds_loudly`
- `test_r44_f8r5_torn_staged_only_copy_refuses_without_prefix_recovery`
- `test_r44_f8r6_barrier_refuses_malformed_records_shape`
- `test_r44_f8r6_collect_malformed_consumed_holds_loudly`
- `test_r44_f8r6_collect_malformed_records_list_holds_loudly`
- `test_r44_f8r6_collect_wellformed_absent_ledger_still_heals`
- `test_r44_f9a_stranded_fallback_recognized_without_primary`
- `test_r44_g10_collect_count_bearing_never_voices_ledger`
- `test_r44_g10_ledger_reasons_name_exits`
- `test_r44_g10_live_slot_voices_keep_retry_promise`
- `test_r44_g10_poisoned_barrier_resolves_intended_heal`
- `test_r44_g10_poisoned_loader_keeps_valid_spends`
- `test_r44_g10_undecided_slot_voices_name_hold_reason`
- `test_r44_g1g2_entries_only_uncovered_holds`
- `test_r44_g1g2_first_sight_suppression_wins`
- `test_r44_g1g2_g1_superseded_checkpoint_holds`
- `test_r44_g1g2_g2_unwitnessed_claim_or_fold_holds`
- `test_r44_g1g2_lenient_retires_without_authority`
- `test_r44_g1g2_split_cover_holds`
- `test_r44_g1g2_witnessed_claim_holds_when_superseded`
- `test_r44_g3_late_marker_self_witness_withholds`
- `test_r44_g3_marker_read_is_not_proof`
- `test_r44_g3_ordinary_committed_resume_holds_loudly`
- `test_r44_g3_production_session_is_legacy_and_holds`
- `test_r44_g3_witnessed_marker_publishes_both_orders`
- `test_r44_g3r2_collect_vacuous_marker_heals_clean_ledger`
- `test_r44_g3r2_collect_vacuous_marker_hits_poisoned_ledger`
- `test_r44_g4_dominating_rewrite_converges`
- `test_r44_g4_identical_redeliveries_converge`
- `test_r44_g4_multiside_replay_preserves_remainders`
- `test_r44_g4_overlap_retains_family_in_place`
- `test_r44_g4_replay_marks_competing_candidates`
- `test_r44_g4_three_siblings_count_baseline_once`
- `test_r44_g5_collect_route_replacement_retained`
- `test_r44_g5_normal_path_single_archive`
- `test_r44_g5_resume_route_replacement_retained`
- `test_r44_g5_sweep_won_race_holds_loudly`
- `test_r44_g5a_replaced_archive_aborts_unlink`
- `test_r44_g5a_replacement_after_link_preserved`
- `test_r44_g5b_fallback_retry_recognizes_dot_one`
- `test_r44_g5b_interrupted_fallback_with_gap_recognized`
- `test_r44_g6a_sidecar_carried_recovery_holds`
- `test_r44_g6b_append_clean_miss_retains_quietly`
- `test_r44_g6b_append_close_after_flush_reconciles`
- `test_r44_g6b_append_partial_holds_loudly`
- `test_r44_g6b_append_unreadable_report_holds`
- `test_r44_g6b_carried_recovery_holds`
- `test_r44_g6b_collect_close_after_flush_consumes_once`
- `test_r44_g6b_probe_hold_converges_next_pass`
- `test_r44_g6b_sidecar_hold_converges_after_correction`
- `test_r44_g6b_sidecar_shortcut_converges_without_recovery`
- `test_r44_g6b_sidecar_shortcut_holds_newly_cancelled_key`
- `test_r44_g7_absent_digest_skips_silently`
- `test_r44_g7_attestation_loader_roundtrip`
- `test_r44_g7_attestation_loader_tolerant`
- `test_r44_g7_coverage_carries_sidecar_digest`
- `test_r44_g7_coverage_omits_digest_without_sidecar`
- `test_r44_g7_entry_binds_adopted_probes`
- `test_r44_g7_evolved_target_holds`
- `test_r44_g7_folded_digests_reset_for_tests`
- `test_r44_g7_folded_probe_digest_admitted`
- `test_r44_g7_hold_retains_baseline_tmps`
- `test_r44_g7_malformed_digest_skipped_silently`
- `test_r44_g7_omitted_legacy_staging_holds`
- `test_r44_g7_partial_proof_holds_whole_uuid`
- `test_r44_g7_two_producers_split_on_proof`
- `test_r44_g7_unchanged_continuation_converges`
- `test_r44_g7_witnessed_replacement_withholds`
- `test_r44_g8_claimed_null_same_preservation_no_heal`
- `test_r44_g8_count_free_orphan_scalar_gate_without_volumes`
- `test_r44_g8_nested_keys_flow_without_receipt_heal_cleanup`
- `test_r44_g8_route_parity_collect_resume`
- `test_r44_g8a_unclaimed_null_keys_flow_remainder_held`
- `test_r44_g8b_scalar_two_extra_loss_retained_not_published`
- `test_recycled_probe_pid_proceeds`
- `test_resume_torn_gap_names_in_flight`
- `test_sigkill_after_entry_names_unknown_module_row`
- `test_sigkill_stale_window_yields_partial_and_incomplete`
- `test_sigsegv_in_rewrite_replays_return`
- `test_snapshot_compare_is_type_strict`
- `test_stale_window_quarantine_does_not_veto`
- `test_sweep_vetoes_malformed_returnless_tmp`
- `test_tmp_enumeration_fault_defers_producer`
- `test_torn_sidecar_live_pid_skips`
- `test_torn_tmp_names_in_flight_row`
- `test_transient_baseline_fault_folds_call`
- `test_transient_marker_fault_keeps_coverage`
- `test_unfenceable_probe_defers_whole_producer`
- `test_unreadable_foreign_marker_skipped`
- `test_unreadable_journal_defers`
- `test_unreadable_owned_marker_defers`
- `test_unreadable_probe_baseline_defers_producer`
- `test_unreadable_producer_sidecar_defers`
- `test_unreadable_quarantine_defers`
- `test_unreadable_registry_reserves_uuid`
- `test_unreadable_registry_uuid_taxonomy`
- `test_unreadable_tmp_defers_producer`

Why only 4 probe tops: probe-*named* tops overwhelmingly test
sweep/barrier/collect *decisions in the presence of probes* (fence,
fold, defer, replay) and consume sweep-homed helpers
(`_fn_leaf`, `_live_sleeper`, `_plant_tmp`, `_r*` builders), so
they are sweep theme. The 4 probe tops test probe mechanics
(`mark_probe_consumed`, writer-incarnation stamping) and reference
fakes-homed names only; M1c moves them to the probe file.

## Sweep sub-split (TestSweepAndFence, 376/376 methods)

`TestSweepAndFence` (base L3040-19715, 371 tests + 5 planters)
splits into 5 same-named classes (class name UNCHANGED - identity
keeps `Class::name`). Families by subject; methods are
chronological in file order, so each family is a method-by-method
move list, not contiguous ranges. Spans are base lines.


### SF-A sweep-verdicts (61 methods)
- `test_sweep_is_idempotent_and_keeps_unattributed_evidence` L3041-3078 :: 
- `test_sweep_defers_same_prefix_family_under_debris` L3080-3126 :: 
- `test_sweep_collects_runs_after_resume_collection` L3128-3143 :: 
- `test_sweep_skips_retained_uuids` L3145-3164 :: #88R3F5: barrier-retained uuids survive a collected-run sweep.
- `test_sweep_registry_committed_retains_unreadable_sidecar` L3166-3196 :: #88R38-5: a committed sweep never deletes a body it cannot read.
- `test_sweep_registry_run_credit_retains_unreadable_sidecar` L3198-3233 :: #88R38-5: run credit never deletes a body it cannot read.
- `test_sweep_orphan_committed_retains_unreadable_sidecar` L3235-3265 :: #88R38-5: the orphan committed arm withholds unreadable bodies.
- `test_sweep_orphan_run_credit_retains_unreadable_sidecar` L3267-3302 :: #88R38-5: the orphan run-credit arm keeps its unreadable verdict.
- `test_sweep_spawn_retains_unreadable_body` L3304-3332 :: #88R38-5: the spawn arm keeps its unreadable verdict.
- `test_sweep_spawn_filename_body_mismatch_retained` L3334-3347 :: #88R38-5: a spawn file contradicting its filename is forensics.
- `test_resume_sweep_keeps_unreadable_evidence` L3395-3453 :: #88R3F5 as amended by #88R31-4: a refused barrier strands nothing for the sweep.
- `test_sweep_skips_healed_retained_uuid` L3455-3496 :: #88R3F5: retention sticks even after the fault heals.
- `test_sweep_torn_registry_shields_collected_sidecar` L3498-3514 :: #88R3F5: a present (even torn) registry shields its sidecar.
- `test_sweep_unreadable_probe_baseline_retained` L3532-3559 :: #88R3F5: probe I/O failure retains the baseline and its tmp.
- `test_sweep_collected_sidecar_co_deletes_tmps` L3929-3959 :: #88R3F5 as amended by #88R34-2: a complete rewrite vetoes the sweep.
- `test_sweep_torn_probe_prunes_tmps` L3961-3977 :: #88R3F5: a torn probe baseline dies; complete tmps stay loudly.
- `test_sweep_registry_backed_co_deletes_tmps` L4015-4044 :: #88R4-F5b as amended by #88R34-2: a complete rewrite vetoes the sweep.
- `test_sweep_committed_co_deletes_tmps` L4046-4067 :: #88R4-F5b as amended by #88R34-2: a complete rewrite vetoes the sweep.
- `test_sweep_failed_tmp_unlink_holds_baseline` L4069-4111 :: #88R5-6 as amended by #88R34-2: a failed debris unlink holds for retry.
- `test_sweep_failed_probe_tmp_unlink_holds_baseline` L4113-4138 :: #88R5-6: a failed probe-tmp unlink keeps the torn baseline.
- `test_sweep_failed_tmp_counts_all_survivors` L4140-4181 :: #88R6-3: a mid-list unlink failure still accounts every survivor.
- `test_sweep_unreadable_tmp_holds_torn_baseline` L4183-4212 :: #88R6-3: an unclassified tmp keeps its baseline for retry.
- `test_sweep_tmp_enumeration_fault_holds_baseline` L4233-4258 :: #88R7-4: a tmp listing fault holds the baseline for retry.
- `test_consume_honors_prune_hold` L4260-4294 :: #88R8-4: consumption keeps a baseline its tmps hold.
- `test_sweep_finishes_held_cleanup` L4296-4337 :: #88R8-4 as amended by #88R34-2: a healed sweep finishes debris cleanup.
- `test_consumed_counts_newly_staged_only` L4487-4522 :: #88R10-4b: held retries never inflate the consumed count.
- `test_sweep_journal_shield_survives_lookup_fault` L5116-5158 :: #88R26-3: a faulted sidecar shield lookup retains the journal.
- `test_consume_fifo_target_held_without_blocking` L6111-6130 :: #88R29-4: final verification never blocks on a swapped-in FIFO.
- `test_sweep_run_credit_requires_proved_death` L7765-7807 :: #88R33-3: run credit removes only proven-dead producers, directly swept.
- `test_sweep_run_credit_removes_dead_but_spares_live_sidecars` L7809-7847 :: #88R33-3: incarnation-gated sweep credit (dead converges, live retains).
- `test_fence_pidless_probe_fences_spawn_writer` L7870-7906 :: #88R33-4: a spawn record establishes quiescence for a pid-less probe.
- `test_fence_pidless_probe_without_spawn_record_defers` L7987-8004 :: #88R33-4: quiescence-unprovable orphans defer instead of folding blind.
- `test_stable_probe_family_converges_without_fault` L9232-9261 :: #88R39-3: a stable observed tmp still converges (no over-deferral).
- `test_consume_skips_unlink_when_reverify_observes_absence` L10065-10097 :: #88R32-1: a baseline resolving mid-cleanup is never unlinked into a ghost.
- `test_consume_preserves_returns_tmp_when_baseline_blinked` L10099-10141 :: #88R33-1: a baseline resolving mid-cleanup never authorizes deleting its returns.
- `test_consume_verifies_journal_before_parents` L10245-10294 :: #88R31-2: a journal mutating mid-cleanup holds its whole family.
- `test_consume_time_evolution_holds_slot` L10774-10838 :: #88R13-2: a tmp evolved after verification holds its baseline.
- `test_sweep_reaps_settled_parentless_spawn` L15587-15613 :: #88R24-3: a settled parentless spawn file is sweepable debris.
- `test_sweep_retains_live_parentless_spawn` L15615-15640 :: #88R24-3: a live parentless spawn file retains loudly, counted.
- `test_sweep_counts_owned_spawn_file` L15642-15667 :: #88R24-3: an owned spawn file is visible to the sweep, kept.
- `test_sweep_spawn_unrepresentable_pid_retained` L15790-15821 :: #88R25-5: parentless spawn with an unrepresentable pid never reaches kill.
- `test_sweep_mutual_debris_converges` L16710-16732 :: #88R3F5: torn registry + torn sidecar clear in two passes.
- `test_fence_terminates_a_live_writer` L16779-16804 :: 
- `test_fenced_delta_holds_replay_returns` L18301-18385 :: #88R39-8c: fenced deltas hold gap-riding replay growth too.
- `test_sweep_withholds_unreadable_sidecar_body` L19025-19064 :: #88R36-5: an unreadable body withholds instead of deleting blind.
- `test_sweep_late_tmp_invalidates_removal` L19143-19180 :: #88R35-3: a tmp landing after the veto holds the family.
- `test_sweep_replaced_tmp_bytes_invalidate_removal` L19182-19217 :: #88R35-3: same-path replacement between veto and removal holds.
- `test_sweep_committed_uuid_withholds_on_complete_tmp` L19219-19243 :: #88R35-3: the committedUuids orphan arm vetoes unadjudicated rewrites.
- `test_sweep_mid_loop_replacement_holds_rest` L19245-19284 :: #88R36-3: each tmp re-verifies at its own unlink boundary.
- `test_sweep_new_sibling_holds_primaries` L19286-19323 :: #88R36-3: a sibling landing mid-removal holds the primaries.
- `test_sweep_reappearing_name_holds_primaries` L19325-19357 :: #88R36-3: a deleted name reappearing holds the primaries.
- `test_sweep_first_encounter_spares_complete_rewrite` L19359-19385 :: #88R34-2: a sweep-first family keeps its unadjudicated rewrite.
- `test_restored_baseline_sweep_spares_held_family` L19387-19440 :: #88R34-2: a tmp-only hold shields the family across restore+sweep.
- `test_sweep_swapped_registry_holds_family` L19442-19470 :: #88R39-4: a registry swapped during tmp unlink holds its family.
- `test_sweep_swapped_registry_sidecar_holds_registry` L19472-19500 :: #88R39-4: a swapped sidecar stops the family; the registry holds.
- `test_sweep_registry_swap_during_removal_stops_at_boundary` L19502-19532 :: #88R39-4: a registry swapped mid-removal stops at its boundary.
- `test_sweep_swapped_orphan_sidecar_holds_family` L19534-19568 :: #88R39-4: an orphan sidecar swapped during tmp unlink holds.
- `test_sweep_swapped_spawn_file_holds` L19570-19602 :: #88R39-4: a spawn file swapped during tmp unlink holds.
- `test_sweep_swapped_torn_probe_holds_baseline` L19604-19629 :: #88R39-4: a torn probe healed mid-prune holds for re-adjudication.
- `test_sweep_swapped_torn_sidecar_holds_baseline` L19631-19656 :: #88R39-4: a torn sidecar healed mid-prune holds for re-adjudication.
- `test_sweep_stable_families_converge_in_one_pass` L19658-19715 :: #88R39-4: stable families still converge in one pass (no over-hold).

### SF-B barrier-collect-stage (108 methods)
- `test_barrier_torn_registry_with_sidecar_reserves_uuid` L3516-3530 :: #88R3F5: every deferred producer rides the sweep skip set.
- `test_barrier_orphan_cross_run_session_holds_family` L3561-3604 :: #88R39-7: a session for (R1, A) never authorizes other-run evidence.
- `test_barrier_orphan_cross_scope_session_holds_family` L3606-3644 :: #88R39-7: same run but (b.py, 2) evidence vs (a.py, 0) session holds.
- `test_barrier_orphan_unknown_session_scope_holds` L3646-3677 :: #88R39-7: a markerless session authorizes no committed orphan.
- `test_barrier_registry_scope_mismatch_holds_family` L3679-3716 :: #88R39-7: the registry committed route gates on scope agreement too.
- `test_collect_committed_scope_mismatch_holds` L3718-3747 :: #88R39-7: collect's committed registry route gates on scope agreement.
- `test_collect_orphan_scope_mismatch_holds` L3749-3779 :: #88R39-7: collect's committed orphan route gates on scope agreement.
- `test_barrier_orphan_scope_agreement_publishes` L3781-3813 :: #88R39-7: same-run/same-scope orphan evidence still converges.
- `test_collect_committed_markerless_session_defaults_to_arg_scope` L3815-3854 :: #88R39-7b: a markerless session frames as the collecting (unit, 0).
- `test_collect_orphan_markerless_session_defaults_to_arg_scope` L3856-3890 :: #88R39-7b: the orphan route frames markerless sessions the same way.
- `test_collect_markerless_session_foreign_evidence_holds` L3892-3927 :: #88R39-7b: the (unit, 0) default still refuses foreign evidence.
- `test_barrier_cycles_converge_mutual_debris` L3979-4013 :: #88R4-F5a: mutual debris converges through real barrier cycles.
- `test_barrier_retry_finishes_held_cleanup_without_reemit` L4339-4388 :: #88R9-4 as amended by #88R34-1: the retry re-emits nothing.
- `test_barrier_retry_retires_held_registry_without_reemit` L4390-4421 :: #88R9-4: a held registry retires on retry without new records.
- `test_committed_session_authorizes_suppression_without_records` L4565-4605 :: #88R10-4b: a session-backed claim gates without staged records.
- `test_post_application_retry_no_double_and_converges` L4824-4875 :: #88R10-4c: held cleanup keeps its staging across application.
- `test_deferred_producer_keeps_staging_across_application` L4877-4940 :: #88R29-1: an unresolved producer's staging survives application.
- `test_staged_probe_with_live_writer_not_adopted` L4986-5018 :: #88R10-4c: adoption never deletes under a live writer.
- `test_legacy_prefix_probe_adopted_when_unique` L5047-5084 :: #88R10-4c/#88R11-6: a listed legacy probe adopts under a unique prefix.
- `test_legacy_prefix_probe_ambiguous_retained` L5086-5114 :: #88R10-4c: a prefix shared by two staged parents never adopts.
- `test_collect_orphan_unrepresentable_pid_defers` L5165-5190 :: #88R26-4: a stamped out-of-range orphan pid defers, never crashes.
- `test_staged_target_fifo_carries_without_open` L5193-5239 :: #88R26-6: carry-forward never opens non-regular staged targets.
- `test_staged_target_carries_fifo_branch` L5242-5247 :: #88R26-6: non-regular staged targets carry blind, unopened.
- `test_cleanup_only_pass_stages_retry_and_converges` L5311-5389 :: #88R26-7: a recordless pass still stages its held cleanup durably.
- `test_cleanup_hint_never_suppresses_producer_collection` L5391-5448 :: #88R27-1: cleanup-target validation must not suppress collection.
- `test_held_parent_cleanup_stages_and_retries` L5450-5538 :: #88R27-3: held parent files stage as targets and retry to done.
- `test_retry_proof_survives_replacement_before_unlink` L5907-5932 :: #88R28-3: proved digests seed consume (swaps hold, never delete).
- `test_retry_holds_ghost_at_proved_absent_path` L5934-5992 :: #88R28-3: paths proved absent hold ghosts instead of deleting.
- `test_skip_held_committed_retry_defers_without_session` L6132-6198 :: #88R29-2: skip-held committed evidence waits, never fences blind.
- `test_barrier_held_files_survive_sweep` L6200-6233 :: #88R29-3: barrier holds carry into sweep as family exclusions.
- `test_deferred_unit_lookup_trusts_only_parsing_registries` L6480-6508 :: #88R30-5: the deferral-unit lookup needs a parsing registry with a unit.
- `test_committed_routing_survives_stale_target_rewrites` L6576-6642 :: #88R30-2: unresolved routing persists independently of cleanup targets.
- `test_committed_routing_survives_reunion_deferral_rewrites` L6645-6745 :: #88R31-3: committed routing survives reunion deferrals, not just session waits.
- `test_first_deferral_with_session_persists_committed_routing` L6748-6809 :: #88R32-2: a first-encounter deferral with session authority stages committed.
- `test_deferral_only_pass_stages_fresh_committed_wait` L6812-6863 :: #88R33-2: a fresh committed wait triggers a staging write by itself.
- `test_held_journal_pins_family_until_resolved` L7052-7110 :: #88R30-3: a held journal keeps its parents; retries re-hold, never orphan.
- `test_observed_tmp_disappearance_defers` L8602-8641 :: #88R38-4: an adjudicated tmp vanishing before validation defers.
- `test_quarantine_move_does_not_defer` L8644-8670 :: #88R38-4: this pass's own quarantine is accounted, never a divergence.
- `test_observed_tmp_removed_between_hash_and_listing_defers` L8812-8861 :: #88R39-3: a tmp vanishing between hash and final listing defers.
- `test_observed_tmp_replaced_between_hash_and_listing_defers` L8863-8915 :: #88R39-3: a tmp swapped between hash and final listing defers.
- `test_observed_tmp_removed_between_hash_and_listing_defers_collect` L8917-8985 :: #88R39-3: unit collection catches a tmp vanishing before the final listing.
- `test_observed_tmp_removed_between_hash_and_listing_fault_defers_collect` L8987-9071 :: #88R44-G9: fault sibling of ..._removed_between_hash_and_listing_defers_collect.
- `test_observed_tmp_replaced_between_hash_and_listing_defers_collect` L9073-9142 :: #88R39-3: unit collection catches a tmp swapped before the final listing.
- `test_observed_tmp_replaced_between_hash_and_listing_fault_defers_collect` L9144-9230 :: #88R44-G9: fault sibling of ..._replaced_between_hash_and_listing_defers_collect.
- `test_committed_pidless_probe_with_live_spawn_defers` L9465-9510 :: #88R33-4: committed reunion waits out a spawn-proven live writer.
- `test_committed_wait_clears_when_session_appears` L9544-9598 :: #88R31-M3d: a late-appearing session releases the committed wait.
- `test_registered_producer_eio_stays_on_fence_path` L9738-9771 :: #88R32-4: EIO never diverts a birth-verified live producer to the dead path.
- `test_registered_producer_eio_without_birth_stays_unknown` L9773-9819 :: #88R32-4: EIO plus unreadable birth reads unknown, never dead.
- `test_collect_birthless_probe_eio_retains_instead_of_publishing` L9858-9889 :: #88R32-4: collection honors the same proven-death gate as the barrier.
- `test_staged_held_tmp_survives_retry_without_reunion` L10143-10196 :: #88R33-1 as amended by #88R34-1: a no-reunion retry preserves.
- `test_fresh_reunion_supersedes_staged_tmp_hold` L10198-10243 :: #88R34-1: a reunion that accounts a staged-held tmp retires it.
- `test_quarantined_probe_never_adopted` L10397-10414 :: #88R10-4c: quarantined forensics survive staged adoption.
- `test_stage_time_ghost_never_listed` L10718-10772 :: #88R13-2: staging binds adjudicated bytes, never fresh reads.
- `test_skip_hold_survives_in_staging` L10840-10944 :: #88R14-1: a skip-held parent reunites instead of skip-adopting.
- `test_gated_retry_publishes_new_recovery_key` L10946-11057 :: #88R15-1: a heal proved after staging still publishes its key.
- `test_skip_without_records_stages_hold` L11265-11358 :: #88R16-2: a record-less skip still persists its hold.
- `test_committed_orphan_never_fences_live_writer` L11360-11417 :: #88R16-2: committed sessions skip live writers on every route.
- `test_collect_unit_orphan_committed_skips_live_writer` L11524-11622 :: #88R17-2: unit cleanup never fences a committed live writer.
- `test_collect_unit_orphan_committed_defers_live_uncovered` L11624-11660 :: #88R17-2: uncovered live writers defer on the orphan route too.
- `test_committed_marker_with_live_writer_skips` L11708-11800 :: #88R17-4: a live marker writer withholds recovery on committed paths.
- `test_committed_pidless_marker_with_live_spawn_defers` L11841-11941 :: #88R34-7: a pid-less marker waits out its spawn-proven writer.
- `test_committed_pidless_nonfinal_marker_with_live_spawn_defers` L11943-12002 :: #88R34-7: a nonfinalized pid-less snapshot waits out its live writer.
- `test_committed_duplicate_marker_undecided_sibling_withholds` L12044-12148 :: #88R34-7: one undecided copy withholds its coherent receipt group.
- `test_barrier_holds_dead_parents_for_unresolved_marker` L12915-12947 :: #88R19-6: the resume barrier retains dead parents behind a skip.
- `test_barrier_holds_fenced_parents_for_unresolved_marker` L12949-12993 :: #88R19-6: freshly fenced parents keep their hold the same way.
- `test_held_co_slot_blocks_clean_copy` L13182-13308 :: #88R20-2: every slot in the receipt group must resolve first.
- `test_clean_copy_heal_withdrawn_by_later_hold` L13310-13356 :: #88R20-2: a later hold withdraws the early group heal.
- `test_barrier_dead_defers_while_child_unflushed` L13544-13567 :: #88R22-4: barrier reunion waits for unflushed children.
- `test_barrier_dead_retry_holds_past_unpublished_rows` L13603-13660 :: #88R20-4 as amended by #88R43-F10: the retry holds past unpublished rows.
- `test_barrier_fenced_retry_defers_without_session` L13662-13755 :: #88R20-4 as amended by #88R30-1: a sessionless committed retry
- `test_reconcile_binds_proof_to_receipt` L13816-13891 :: #88R21-1/#88R22-1: aliased slots freeze instead of healing by turns.
- `test_clean_aliased_markers_freeze_at_finalize` L13893-13937 :: #88R22-1: aliased slots freeze even with no rewrite in sight.
- `test_staged_spawn_cleanup_retries_on_next_barrier` L15533-15585 :: #88R24-3: a held spawn file is adopted, not dropped, on retry.
- `test_staged_probe_live_writer_retains` L15669-15710 :: #88R24-3: a retained probe adoption rides cleanup_held too.
- `test_staged_spawn_malformed_parent_uuid_retained` L15713-15758 :: #88R25-5: unhashable spawn parent_uuid routes by filename, never raises.
- `test_staged_spawn_foreign_malformed_parent_skipped` L15760-15788 :: #88R25-5: malformed spawn identities outside staged parents skip silently.
- `test_staged_spawn_unrepresentable_pid_retained` L15823-15875 :: #88R25-5: staged adoption checks pid representability before liveness.
- `test_collect_spawn_unrepresentable_pid_no_crash` L15877-15903 :: #88R25-5: first-pass reunion never feeds an unrepresentable pid to kill.
- `test_staging_write_refusal_releases_seal` L15921-15957 :: #88R25-6: a staging write refusal still releases the barrier seal.
- `test_staged_target_carry_branches` L16006-16030 :: #88R25-4: carry-forward verdicts per target state.
- `test_staged_retry_survives_unreadable_pass` L16033-16100 :: #88R25-4: held targets keep their authority across blind passes.
- `test_staged_spawn_live_writer_retains` L16102-16157 :: #88R24-3: staged adoption re-proves quiescence (recycle-safe).
- `test_barrier_fenced_defers_while_child_unflushed` L16159-16187 :: #88R22-4: fenced reunion still waits for unflushed children.
- `test_barrier_proceeds_once_child_settles` L16214-16249 :: #88R22-4: the outstanding wait converges on death or flush.
- `test_barrier_shortcut_holds_on_outstanding` L16251-16320 :: #88R22-4 as amended by #88R43-F10: the shortcut holds; outstanding still defers.
- `test_duplicate_markers_resolve_receipt_together` L16322-16427 :: #88R18-3: one live copy withholds every marker of its receipt.
- `test_prepare_resume_seals_collects_and_skips_unresolved` L16899-16957 :: 
- `test_prepare_resume_releases_seal_for_reruns` L16959-16972 :: 
- `test_fresh_committed_deferral_overwrites_carried_gap` L16974-17085 :: #88R34-3: a fresh session-authorized deferral beats a carried gap (wait-only).
- `test_registered_malformed_body_never_publishes` L17294-17316 :: #88R35-7: the registered path validates the sidecar body too.
- `test_committed_claim_carries_parentless_loss` L17348-17371 :: #88R36-6: committed claims publish parentless tmp loss via orphan_keys.
- `test_committed_count_bearing_tmp_stays_gated` L17373-17398 :: #88R36-6: committed claims never authorize count-bearing tmps.
- `test_committed_scalar_only_tmp_retained` L17400-17417 :: #88R36-6: scalar-only loss has no durable form, so it retains.
- `test_committed_mixed_loss_publishes_keys_retains_remainder` L17419-17442 :: #88R36-6: mixed loss publishes keys but retains on the remainder.
- `test_receipt_bearing_replay_candidate_holds_silent` L17648-17677 :: #88R38-6: a refused candidate holds its tmp and publishes nothing.
- `test_uncovered_baseline_keys_hold_family` L17811-17834 :: #88R39-5: keys no durable cover names pin their whole family.
- `test_uncovered_receipt_holds_duplicate` L17836-17856 :: #88R39-5: a receipt no durable cover names pins its tmp.
- `test_superseded_staged_loss_never_covers` L17858-17915 :: #88R39-5: staged loss a session supersedes authorizes nothing.
- `test_session_agreement_still_converges` L17917-17953 :: #88R39-5: session-covered loss still converges (no over-hold).
- `test_covered_receipt_still_converges` L17955-17991 :: #88R39-5: session-covered receipts still converge (no over-hold).
- `test_committed_delta_holds_novel_returns` L18174-18231 :: #88R39-8: committed deltas hold uncovered counts too.
- `test_fresh_block_cover_verdict` L18520-18536 :: #88R39-8: the cover verdict spots novel returns precisely.
- `test_first_sight_admits_uncommitted_entries` L18611-18652 :: #88R39-2: K=1 admission still converges on first collection.
- `test_retry_converges_loss_only_tmp` L18654-18708 :: #88R39-2: a tmp with no return-bearing leaves converges on retry.
- `test_deferred_producer_stages_no_bindings` L18710-18790 :: #88R39-1: a deferred producer grants no cleanup authority.
- `test_deferred_producer_revalidation_fault_stages_no_bindings` L18792-18876 :: #88R44-G9: fault sibling of test_deferred_producer_stages_no_bindings.
- `test_post_adoption_fault_stages_no_bindings` L18878-18930 :: #88R39-1: bindings commit only after the route succeeds.
- `test_committed_collection_validates_sidecar_body` L18932-18956 :: #88R36-5: committed collection never trusts a foreign body.

### SF-C spawn-identity-registry (72 methods)
- `test_terminate_verified_rejects_unrepresentable_pid` L5160-5163 :: #88R26-4: fencing never feeds an unrepresentable pid to a backend.
- `test_identity_scan_ignores_non_registry_names` L5598-5631 :: #88R28-5: entries that cannot validate never poison completeness.
- `test_identity_scan_torn_registry_stays_incomplete` L5633-5648 :: #88R28-5: a name-valid but unreadable registry still poisons.
- `test_scan_cannot_overwrite_retry_proof` L6082-6108 :: #88R28-3: informational scans never overwrite proved digests.
- `test_registryless_live_producer_defers_and_survives_sweep` L7674-7734 :: #88R33-3: a live registryless producer defers, skips, and keeps its files.
- `test_registryless_live_sidecar_defers_with_its_unit` L7736-7762 :: #88R33-3: quiescence defers (never silently pends) a live orphan.
- `test_resolve_deferred_unit_prefers_registry_narrows_conflicts` L7849-7868 :: #88R33-3: carried units fill registry gaps; conflicts refuse.
- `test_spawn_record_foreign_directory_never_fences` L7908-7950 :: #88R34-6: a launch naming another directory's slot resolves nothing.
- `test_spawn_record_stale_birth_never_overrides_snapshot` L7952-7985 :: #88R34-6: a disagreeing launch stamp resolves nothing.
- `test_probe_spawn_identity_resolution_rules` L8006-8033 :: #88R33-4: spawn-record matching is unique-or-nothing, slot-verified.
- `test_spawn_slot_identity_table` L8035-8063 :: #88R34-6: slot spellings resolve by full-path identity, never basename.
- `test_stamped_dead_slot_with_live_launch_withholds` L8065-8098 :: #88R35-6: a live launch vetoes a dead-stamped snapshot.
- `test_stamped_dead_marker_with_live_launch_withholds` L8146-8195 :: #88R35-6: a live launch vetoes a dead-stamped marker too.
- `test_live_launch_never_rides_consumed_slot` L8197-8262 :: #88R35-6: launch cleanup checks writer liveness before riding.
- `test_relative_layout_never_fences_foreign_slot` L8264-8308 :: #88R36-1: a cross-directory suffix match never fences.
- `test_exact_parent_relative_resolves_for_hold` L8310-8320 :: #88R36-1: an exact-parent relative spelling resolves (hold-class).
- `test_relative_match_defers_fence` L8322-8362 :: #88R36-1: an exact relative match holds but never fences.
- `test_resolution_carries_fence_certainty` L8399-8430 :: #88R38-1: resolution reports whether every merged record is anchored.
- `test_spawn_slot_identity_relative_root` L9436-9452 :: #88R35-5: a cwd-relative root still anchors absolute slots; traversals die.
- `test_spawn_births_agree_table` L9454-9463 :: #88R34-6: both-valid births must match; malformed constrains nothing.
- `test_registryless_pidless_orphan_refuses` L9512-9542 :: #88R32-3: a pid-less orphan without a registry is undecidable; refuse.
- `test_incarnation_dead_pid_unreadable_birth_reads_dead` L9600-9608 :: #88R31-WIN1: without pidfd, a dead pid proves death (birth unreadable).
- `test_incarnation_dead_pid_matching_birth_reads_dead` L9610-9617 :: #88R31-WIN1: existence short-circuits before the birth compare.
- `test_terminate_verified_dead_pid_without_pinning_backend` L9619-9626 :: #88R31-MAC1: a dead pid needs no signal on any platform.
- `test_terminate_verified_io_fault_fences_via_backend` L9628-9654 :: #88R31-5: EIO on kill() never proves death; the backend decides.
- `test_incarnation_io_fault_stays_alive` L9656-9680 :: #88R31-5: EIO on kill() reads alive, never dead.
- `test_terminate_verified_invalid_pid_needs_no_signal` L9682-9703 :: #88R31-5: an EINVAL pid value proves death (nothing to signal).
- `test_birthless_probe_eio_defers_instead_of_consuming` L9705-9736 :: #88R32-4: an EIO liveness fault never authorizes birthless-probe adoption.
- `test_registryless_sidecar_eio_retains_instead_of_adopting` L9821-9856 :: #88R32-4: an EIO liveness fault never authorizes orphan-sidecar adoption.
- `test_identity_scan_reports_completeness` L10296-10316 :: #88R26-2: the producer scan reports whether discovery completed.
- `test_listed_marker_with_unresolved_slot_retained` L10451-10502 :: #88R11-2: adoption re-checks the marker's slot before deleting.
- `test_new_slot_after_barrier_never_adopts` L10561-10589 :: #88R11-6: parent-level authority cannot delete an unlisted slot.
- `test_unlisted_rewrite_holds_its_slot` L10628-10668 :: #88R12-4: a rewrite appended after staging is never deleted unread.
- `test_registry_retry_ghost_rewrite_preserved` L10670-10716 :: #88R13-2: a post-stage ghost is never replayed-and-discarded.
- `test_registryless_skip_held_reunites` L11059-11153 :: #88R15-2: skip-holds bind the orphan-sidecar path too.
- `test_registryless_retry_publishes_recovery` L11155-11263 :: #88R16-1: the orphan-committed route heals like the registry one.
- `test_slot_scan_never_authorizes_rejected_returns` L11662-11706 :: #88R17-3: a foreign complete tmp stays unauthored even when scanned.
- `test_spawn_same_pid_foreign_decoy_defers` L12004-12042 :: #88R34-6: contradictory same-writer launches never prove quiescence.
- `test_live_marker_holds_its_slot` L12236-12300 :: #88R18-2: a live marker's hold covers its baseline and tmps.
- `test_live_marker_hold_covers_torn_baseline` L12302-12404 :: #88R19-2: a torn baseline at a held slot waits with its marker.
- `test_live_slot_blocks_receipt_reconcile` L12622-12705 :: #88R19-5: a receipt-level hold survives the reconcile.
- `test_registryless_postmortem_holds_sidecar_for_unresolved_marker` L13396-13447 :: #88R20-5: the orphan-sidecar dead route keeps its retry route too.
- `test_unit_dead_defers_while_child_unflushed` L13462-13500 :: #88R22-4: postmortem waits for unflushed children (unit route).
- `test_registryless_dead_defers_while_child_unflushed` L13502-13542 :: #88R22-4: orphan postmortem waits too (unit route).
- `test_registryless_barrier_holds_sidecar_for_unresolved_marker` L13569-13601 :: #88R20-5: the resume orphan route retains behind a skip.
- `test_registryless_barrier_retry_holds_past_unpublished_rows` L13757-13814 :: #88R20-4 as amended by #88R43-F10: the orphan dead route holds too.
- `test_probe_spawn_recorded_and_forgotten` L14680-14709 :: #88R22-4: launches record durable spawn evidence, absorbs prune it.
- `test_attach_failure_reaps_without_draining` L14711-14747 :: #88R23-6: a failed spawn record kills and reaps, never drains pipes.
- `test_birthless_zombie_resolves_via_incarnation` L14749-14794 :: #88R23-7: an exited-but-unreaped child reads dead, never live.
- `test_spawn_file_defers_while_child_unflushed` L15246-15283 :: #88R23-1: a child-side spawn record waits out a live child.
- `test_spawn_file_consumed_on_reunion` L15285-15342 :: #88R23-1: a flushed child's spawn file rides the reunion cleanup.
- `test_spawn_file_absorbed_when_child_dies_unflushed` L15344-15375 :: #88R23-1: a dead unflushed child's spawn file absorbs away.
- `test_spawn_file_live_defers_despite_absorbed_sidecar` L15377-15425 :: #88R23-1: the spawn union is fail-closed OR, never sidecar-wins.
- `test_spawn_file_malformed_defers` L15428-15459 :: #88R23-1: an unreadable spawn file fails closed, never skips.
- `test_spawn_file_foreign_ignored` L15461-15485 :: #88R23-1: another producer's spawn file never blocks this one.
- `test_spawn_file_foreign_named_torn_ignored` L15487-15505 :: #88R24-2: torn bytes route by filename hint, never block everyone.
- `test_spawn_file_mistyped_parent_scoped_by_filename` L15507-15531 :: #88R24-2: a parent-mute file defers only its filename owner.
- `test_pid_representability_contracts` L15905-15919 :: #88R25-5: representability bounds + OverflowError-neutral liveness.
- `test_path_is_dir_follows_symlinks` L15959-15985 :: #88R25-7: the tri-state dir check follows links (0.3.0 parity).
- `test_symlinked_registrations_dir_collected` L15987-16004 :: #88R25-7: a symlinked registrations dir still collects its producers.
- `test_registryless_barrier_defers_while_child_unflushed` L16189-16212 :: #88R22-4: orphan barrier reunion waits too.
- `test_listed_prune_reads_once` L16528-16575 :: #88R13-2c: listed prune verifies and classifies one read.
- `test_marker_slot_debris_listed_for_cleanup` L16577-16626 :: #88R14-4: a marker's slot tmps stage with the marker.
- `test_targets_absent_disables_adoption_silently` L16667-16708 :: #88R11-6: pre-targets staging adopts nothing (no legacy warn).
- `test_reuse_before_acquire_never_signals_a_recycled_pid` L16806-16841 :: 
- `test_unverifiable_producer_is_unresolved_without_signaling` L16843-16877 :: 
- `test_dead_producer_fences_without_signaling` L16879-16897 :: 
- `test_incarnation_alive_treats_malformed_birth_as_missing` L17157-17172 :: #88R34-4: malformed births prove nothing; exit proof still kills.
- `test_incarnation_running_proven_needs_pinned_life` L17174-17222 :: #88R35-8: only a pinned running observation proves life.
- `test_registry_committed_delta_holds_novel_returns` L18233-18299 :: #88R39-8b: registry committed deltas hold uncovered counts too.
- `test_registry_committed_sweep_validates_sidecar_body` L18958-18978 :: #88R36-5: registry committed sweep withholds on a foreign body.
- `test_registry_credit_sweep_withholds_missing_body_uuid` L18980-19001 :: #88R36-5: registry run credit withholds on a missing body uuid.

### SF-D fault-malformed (63 methods)
- `test_unreadable_registry_shields_before_body_verdict` L3349-3393 :: #88R38-5: the registry shield precedes any body verdict.
- `test_list_tmp_paths_surfaces_faults` L4214-4231 :: #88R7-4: tmp enumeration distinguishes empty, missing, and faulty.
- `test_inconsistent_staging_claim_recollects_fresh` L4423-4447 :: #88R10-4b: a uuid claimed with no staged evidence re-emits loudly.
- `test_falsy_malformed_collected_uuids_warns` L4450-4462 :: #88R10-4b: every present-but-malformed uuid list warns (falsy too).
- `test_absent_collected_uuids_reads_clean` L4464-4485 :: #88R10-4b: pre-key staging (no uuid list) applies without uuid warns.
- `test_count_mismatch_keeps_per_uuid_suppression` L4524-4563 :: #88R10-4b: a lying count warns but staged evidence still suppresses.
- `test_bare_dict_staged_record_authorizes_nothing` L4607-4633 :: #88R11-5: suppression needs schema-shaped records, not bare dicts.
- `test_list_valued_worker_uuid_never_crashes` L4635-4670 :: #88R11-5: a malformed uuid field degrades, never raises.
- `test_tag_only_staged_record_authorizes_nothing` L4672-4705 :: #88R12-3: a tag without the schema proves no evidence.
- `test_list_valued_report_type_never_crashes` L4707-4735 :: #88R12-3: a malformed discriminator degrades, never raises.
- `test_value_garbage_partial_authorizes_nothing` L4737-4773 :: #88R13-1: right keys with extractor-rejected values prove nothing.
- `test_corrupt_consumed_count_self_heals` L4775-4822 :: #88R11-5: the staged count recomputes from the validated union.
- `test_unstamped_staged_probe_retained_loud` L5020-5045 :: #88R10-4c: adoption needs a verifiable writer stamp.
- `test_regular_file_hash_contracts` L5249-5281 :: #88R27-4: fd-verified hashing binds regular files only.
- `test_carry_ignores_raced_stat` L5284-5309 :: #88R27-4: carry never trusts a stat (a swap cannot plant a block).
- `test_incomplete_discovery_defers_legacy_producer` L5540-5596 :: #88R27-2: a withheld legacy orphan defers its producer (no stranding).
- `test_evolved_cleanup_retry_defers_without_session` L5650-5746 :: #88R28-2: evolved cleanup evidence waits for its session authority.
- `test_unreadable_committed_sidecar_defers` L5748-5812 :: #88R28-2 as amended by #88R33-2: the wait stages, then converges on heal.
- `test_stripped_records_never_suppress_collection` L5814-5860 :: #88R28-1/#88R29-1: recordless legacy staging defers, never suppresses.
- `test_proved_absent_paths_skip_prune_and_unlink` L5994-6080 :: #88R30-4: proved-absent paths never prune or unlink (late ghosts survive).
- `test_unreadable_orphan_sidecar_defers_and_reserves` L6235-6331 :: #88R29-6 as amended by #88R30-5: an unreadable registryless sidecar
- `test_strict_retry_holds_replaced_journal` L6333-6397 :: #88R30-4: strict retries verify per-path (swaps hold, never delete).
- `test_unreadable_orphan_sidecar_refuses_barrier` L6399-6429 :: #88R30-5: an undecidable orphan refuses admission (live unit never eligible).
- `test_unreadable_sidecar_defers_unit_from_registry` L6431-6478 :: #88R30-5: a mid-pass registry names the deferred unit (rerun skipped).
- `test_healed_unit_leaves_skipped_while_history_reports` L6510-6574 :: #88R30-6: skips derive from this pass; staged losses still report.
- `test_validated_committed_retry_defers_without_session` L6865-6957 :: #88R30-1: staged publication authority never authorizes a sessionless fence.
- `test_validated_committed_orphan_retry_defers_without_session` L6959-7050 :: #88R30-1: the registryless retry waits for its session too.
- `test_strict_retry_holds_replaced_registry` L7112-7161 :: #88R30-4/I1: an evolved registry holds on strict retry (never silently consumed).
- `test_strict_retry_holds_replaced_sidecar_registryless` L7163-7213 :: #88R30-4/I1: an evolved sidecar holds on the registryless strict retry.
- `test_strict_retry_holds_never_staged_ghost` L7215-7277 :: #88R30-4/I2: a ghost under digested staging holds (never legacy-consumed).
- `test_unreadable_registry_defers_live_unit_from_sidecar` L7279-7310 :: #88R31-I3: an unreadable registry defers its live unit via the sidecar.
- `test_unreadable_registry_and_sidecar_refuses` L7312-7344 :: #88R31-I3: no trusted unit anywhere refuses admission.
- `test_torn_registry_defers_live_unit_from_sidecar` L7346-7371 :: #88R31-I3: a torn registry shielding a live sidecar defers its unit.
- `test_unreadable_registry_dead_producer_refuses` L7373-7401 :: #88R31-4: death behind an unreadable registry is unverifiable; refuse.
- `test_transient_registry_fault_heals_and_processes` L7404-7442 :: #88R31-4: a transient registry fault retries; the producer is never silently skipped.
- `test_unreadable_registry_ignores_foreign_and_stale_sidecars` L7444-7496 :: #88R31-4: impersonating sidecars never supply the deferred unit; refuse.
- `test_torn_registry_with_only_foreign_sidecar_refuses` L7498-7532 :: #88R31-4: a torn registry with no attributable sidecar refuses.
- `test_unreadable_registry_vetoes_split_live_evidence` L7534-7588 :: #88R32-3: an unreadable sidecar vetoes a live unit from elsewhere; refuse.
- `test_unreadable_registry_vetoes_unitless_live_evidence` L7590-7639 :: #88R32-3: a unit-less live sidecar vetoes a unit from elsewhere; refuse.
- `test_torn_registry_with_pidless_sidecar_refuses` L7641-7671 :: #88R32-3: a pid-less sidecar is undecidable; never published as dead.
- `test_bare_basename_launch_never_fences` L8364-8397 :: #88R36-1: a bare-basename launch is hold-only evidence for fences.
- `test_regular_file_hash_matches_read_bytes_with_crlf` L9891-9900 :: #88R31-WIN3: fd-verified hashing reads binary (no CRLF translation).
- `test_strict_retry_never_stages_ghost_exhibits` L9902-9975 :: #88R31-1: ghost exhibits never stage, and pin their family.
- `test_proved_absent_ghost_pins_family_and_never_stages` L9977-10063 :: #88R32-1: a ghost landing after the absence proof holds its family unstaged.
- `test_incomplete_discovery_withholds_legacy_attribution` L10318-10395 :: #88R26-2/#88R27-2: a faulted scan defers instead of misattributing.
- `test_evolved_listed_slot_retained` L10591-10626 :: #88R11-6: a listed slot that changed since staging never adopts.
- `test_torn_marker_hold_blocks_same_seq_heal` L13358-13394 :: #88R20-2: an undecidable marker's hold blocks its seq conservatively.
- `test_garbage_rows_break_coherence` L13995-14040 :: #88R21-6: malformed rows never read as an empty snapshot.
- `test_garbage_baseline_blocks_suppression_heal` L14255-14294 :: #88R22-6: corrupt baselines wait instead of proving recovery.
- `test_garbage_tmp_rewrite_is_refused` L14296-14342 :: #88R22-6: malformed rewrites never replay into proof.
- `test_malformed_scalar_breaks_coherence` L14344-14392 :: #88R22-6: loss-scalar validity joins the coherence fingerprint.
- `test_direct_heal_rechecks_evidence_validity` L14796-14840 :: #88R23-5: replay-discovered garbage stops a direct heal too.
- `test_rewrite_tmp_mistyped_scalar_refuses_replay` L14842-14899 :: #88R23-5: a tmp with a corrupt loss scalar replays nothing.
- `test_producer_tmp_mistyped_scalar_flags_conflict` L14901-14934 :: #88R23-5: a producer tmp with a corrupt scalar replays nothing.
- `test_malformed_skip_held_degrades_loudly` L16429-16466 :: #88R14-1: corrupt skip-holds are not trusted (loud empty).
- `test_malformed_cleanup_targets_disable_adoption` L16628-16665 :: #88R11-6: malformed targets fail closed with a loud warning.
- `test_deep_json_reads_as_torn` L16734-16742 :: #88R4-REG2: decoder-limit nesting never escapes evidence reads.
- `test_deep_json_tmp_pruned_as_torn` L16744-16759 :: #88R4-REG2: decoder-limit nesting never escapes tmp pruning.
- `test_deep_json_journal_line_skipped` L16761-16777 :: #88R4-REG2: a decoder-limit journal window reads as torn.
- `test_malformed_birth_defers_live_producer` L17088-17121 :: #88R34-4: a malformed birth stamp proves neither life nor death.
- `test_malformed_birth_sweep_retains_live_producer` L17124-17155 :: #88R34-4: sweep run-credit never removes a live malformed-birth writer.
- `test_malformed_body_uuid_refuses_without_trusted_unit` L17267-17292 :: #88R35-7: a malformed body uuid is unresolved evidence, never skipped.
- `test_torn_body_keeps_debris_behavior` L19066-19080 :: #88R35-7: torn (non-dict) bodies keep converging, never refusing.

### SF-E hold-loss-cross (67 methods)
- `test_parentless_probe_adopted_after_parents_gone` L4942-4984 :: #88R10-4c: a held probe converges on retry once its parents went.
- `test_two_claimant_ambiguity_with_live_writer_withholds` L8100-8144 :: #88R35-6: ambiguity hides no live claimant from the veto.
- `test_vanished_relative_never_fences_orphan` L8432-8468 :: #88R38-1: a record gone since resolution never upgrades to a fence.
- `test_vanished_relative_never_fences_marker` L8470-8512 :: #88R38-1: the marker gate reads the resolution's certainty too.
- `test_replayed_tmp_replacement_defers` L8514-8556 :: #88R38-4: a replayed tmp swapped under its name defers publication.
- `test_rejected_tmp_replacement_defers` L8558-8600 :: #88R38-4: a rejected tmp swapped under its name defers publication.
- `test_replayed_tmp_replacement_defers_collect` L8672-8732 :: #88R38-4: unit collection re-hashes replayed tmps too.
- `test_replayed_tmp_replacement_fault_defers_collect` L8734-8810 :: #88R44-G9: fault sibling of test_replayed_tmp_replacement_defers_collect.
- `test_late_live_launch_defers_collect` L9263-9316 :: #88R36-4: a launch landing after adjudication defers publication.
- `test_late_live_launch_defers_barrier` L9318-9369 :: #88R36-4: barrier publication revalidates launches too.
- `test_replaced_slot_bytes_defer_collect` L9371-9393 :: #88R36-4: post-adjudication byte moves defer, even with dead writers.
- `test_unanchored_basename_launch_vetoes` L9395-9434 :: #88R36-4: a writer-cwd spelling vetoes without fence authority.
- `test_withheld_marker_survives_retry` L10416-10449 :: #88R11-2: a withheld marker is not adoption authority.
- `test_resolved_marker_adopts_its_debris_tmps` L10504-10559 :: #88R11-2: a resolved slot converges marker and debris together.
- `test_rejected_replay_read_stages_nothing` L11419-11451 :: #88R16-3: a gate-rejected tmp never inherits authorization.
- `test_orphan_committed_never_heals_uncovered` L11453-11522 :: #88R17-1: registryless committed routes never heal uncovered orphans.
- `test_postmortem_marker_with_live_writer_fences` L11802-11839 :: #88R17-4: postmortem fences a live marker writer before healing.
- `test_withheld_marker_reconciles_after_replay` L12150-12234 :: #88R18-1: a replay-proved slot releases its marker in one pass.
- `test_withheld_marker_ignores_torn_baseline` L12406-12441 :: #88R19-1: a debris-consumed baseline proves no receipt.
- `test_withheld_marker_ignores_foreign_receipt_baseline` L12443-12508 :: #88R19-1: a baseline proving another receipt releases nothing.
- `test_withheld_marker_waits_for_refused_rewrite` L12510-12551 :: #88R19-1: an unadjudicated rewrite blocks the reconcile.
- `test_changed_marker_rolls_back_receipt_heal` L12553-12620 :: #88R19-3: a copy that withholds withdraws its receipt's heal.
- `test_foreign_markers_cannot_hold_owned_receipt` L12707-12831 :: #88R19-4: only valid, owned markers feed receipt-level holds.
- `test_postmortem_holds_parents_for_unresolved_marker` L12833-12913 :: #88R19-6: an unreconciled marker keeps its retry route on the dead path.
- `test_contradictory_markers_block_reconcile` L12995-13059 :: #88R20-1: a receipt whose copies disagree never reconciles.
- `test_contradictory_markers_withdraw_direct_heal` L13061-13105 :: #88R20-1: a contradictory copy withdraws the early heal.
- `test_identical_duplicate_markers_heal_together` L13107-13180 :: #88R20-1 control: coherent duplicates resolve normally.
- `test_contradictory_live_marker_registers_slot_hold` L13939-13993 :: #88R21-5: a live slot stays held even when its counts are contested.
- `test_identical_garbage_never_heals` L14042-14071 :: #88R21-6: agreed corruption still proves nothing.
- `test_finalize_catches_late_torn_hold` L14073-14124 :: #88R21-2: a hold recorded anywhere blocks every affected heal.
- `test_finalize_withholds_late_admitted_rewrite` L14126-14173 :: #88R21-2: a rewrite landing after its turn withholds at finalize.
- `test_contradiction_preserves_live_writer_postmortem` L14175-14253 :: #88R22-5: contested groups keep their writers and evidence.
- `test_identical_malformed_scalars_never_heal` L14394-14427 :: #88R22-6: agreed-invalid scalars still prove nothing.
- `test_finalize_sees_post_replay_rewrite` L14429-14505 :: #88R22-2: group truth finalizes after orphan reads and replay.
- `test_vanished_rewrite_keeps_its_hold` L14507-14572 :: #88R22-3: observed return evidence needs a proved disposition.
- `test_early_vanish_withholds_at_withhold_check` L14574-14621 :: #88R22-3: a rewrite vanishing mid-turn holds instead of clearing.
- `test_unflushed_live_spawns_table` L14638-14678 :: #88R22-4: only live unflushed spawns defer postmortem.
- `test_aliased_torn_marker_retained_for_forensics` L14936-14977 :: #88R23-3: an undecidable copy of a contested slot is not debris.
- `test_contested_pair_never_heals_sequentially` L14979-15045 :: #88R23-3: withheld conflicts cannot reconcile-heal one by one.
- `test_alias_freeze_flags_conflict_durably` L15047-15111 :: #88R23-3: a frozen contest reads conflict, never clean-complete.
- `test_alias_freeze_flags_conflict_on_resume` L15113-15165 :: #88R23-3: the resume barrier flags a frozen contest too.
- `test_alias_freeze_flags_conflict_orphan_sidecar` L15167-15217 :: #88R23-3: the orphan-sidecar route flags a frozen contest too.
- `test_rejected_read_never_overwrites_digest` L16468-16526 :: #88R14-2: first adjudicated read wins the staged digest.
- `test_contradictory_body_refuses_without_trusted_unit` L17224-17265 :: #88R34-5: a filename/body contradiction refuses admission (R30-5).
- `test_loss_scan_fault_defers_collect_unit` L17444-17482 :: #88R38-7: a read fault in a scan-only tmp defers, never escapes.
- `test_loss_scan_fault_defers_barrier` L17484-17520 :: #88R38-7: the barrier guards its loss scan the same way.
- `test_loss_scan_heals_on_retry` L17522-17566 :: #88R38-7: a healed scan-only tmp converges on the next pass.
- `test_foreign_session_loss_never_publishes_collect` L17568-17604 :: #88R38-6: a stale-session tmp publishes nothing on collection.
- `test_foreign_session_loss_never_publishes_barrier` L17606-17646 :: #88R38-6: a stale-session tmp publishes nothing on resume either.
- `test_hidden_rows_hold_parentless_tmp` L17679-17708 :: #88R38-6: return rows count even behind a zero total.
- `test_present_baseline_defers_to_replay` L17710-17735 :: #88R38-6: the parentless scan never re-adjudicates a replayed rewrite.
- `test_loss_binder_binds_clean_loss_only` L17751-17757 :: #88R38-6: clean loss-only tmps still bind.
- `test_loss_binder_holds_receipt_bearing` L17759-17765 :: #88R38-6: unaccounted receipts pin their tmp.
- `test_loss_binder_holds_malformed` L17767-17773 :: #88R38-6: malformed content pins its tmp.
- `test_parentless_scan_audits_rows_not_totals` L17775-17809 :: #88R38-6: the scan counts rows, so counters-form returns bind nothing.
- `test_loss_binder_holds_uncovered_raw_keys` L17993-17997 :: #88R39-5: raw keys outside durable cover never bind.
- `test_loss_binder_binds_covered_raw_keys` L17999-18005 :: #88R39-5: durable-covered raw keys still bind.
- `test_dual_form_counters_returns_hold_parentless_tmp` L18007-18043 :: #88R39-6: empty block + CKR_CANCEL counters rows hold, never consume.
- `test_counters_only_tmp_detected_without_in_progress` L18045-18070 :: #88R39-6: counters-only return-bearing tmps stay detected (union pin).
- `test_dual_form_body_holds_as_malformed` L18072-18108 :: #88R39-6: dual-form bodies hold as ambiguous even without returns.
- `test_delta_holds_novel_returns` L18110-18172 :: #88R39-8: a delta never consumes counts it cannot prove covered.
- `test_gap_delta_holds_replay_returns` L18387-18452 :: #88R39-8d: orphan-sidecar gap deltas hold replay growth too.
- `test_reunion_delta_holds_replay_returns` L18454-18518 :: #88R39-8e: the reunion guard covers gap-riding replay growth.
- `test_reunion_delta_holds_refused_tmp_returns` L18538-18609 :: #88R39-2: a retry never consumes returns the replay refused.
- `test_orphan_committed_sweep_validates_sidecar_body` L19003-19023 :: #88R36-5: orphan committed sweep withholds on a foreign body.
- `test_contradictory_body_sweep_withholds_run_credit` L19082-19102 :: #88R34-5: sweep never credits a run from a contradictory body.
- `test_tmp_only_hold_reports_without_baseline_or_records` L19104-19141 :: #88R34-2: a tmp-only preservation hold reports even unstaged.

### SHARED planters (5 methods)
- `_plant_held_cleanup_pass` L5862-5905 :: Pass 1 of the R28-3 dances: committed silence + held parents.
- `_plant_unflushed_spawn` L13449-13460 :: Add a live unflushed spawn record to a planted sidecar (#88R22-4).
- `_plant_spawn_file` L15219-15244 :: Plant a child-side spawn record ``spawn-<parent8>-<seq>-<nonce>.json``.
- `_plant_parentless_loss_tmp` L17318-17346 :: A parentless rewrite tmp carrying loss, with or without entries.
- `_loss_bind_info` L17737-17749 :: 

Planter note: the 5 non-test methods are used across families
(`_plant_spawn_file` 24 users, `_plant_parentless_loss_tmp` 11,
`_plant_unflushed_spawn` 6, `_loss_bind_info` 5,
`_plant_held_cleanup_pass` 2). M1d either duplicates these small
planters per file that needs them or hoists them to
`_durability_fakes.py` (they are multi-family = multi-file then).

## Guard-root growth checklist

`test_mid_route_probe_plants_force_new_tick` scans an explicit
file list. M1b appends the core file; M1d appends the 4 new sweep
files; M1c changes nothing. `test_self_scan_guard_covers_split_files`
plants into the probe file; M1d extends it to plant into one sweep
sub-file (or parametrize over all split files).
