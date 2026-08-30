# LSRPR v13 release integration sign-off

- Timestamp: `2026-08-31T00:54:00.3845526+09:00`
- Approver: repository operator, with explicit approval to complete all in-scope work in this session
- Release branch: `codex/rb-02-release-privacy-invariance-20260824-a`
- Previous release head / rollback code target: `1a525f716edfd25f7b6963d0ced3a58eca2b2e69`
- Prerequisite authority commit: `649d70bc7d84f239a0a5b320408e9ce2bb622955`
- Integrated implementation commit: `2366a0880e5a47970b466bd189aa197cffb3d48e`
- Integrated implementation tree: `78c9957e256256bc89d4763f7633584291a92f89`
- Integration method: fetched remote equality guard followed by `git merge --ff-only`; no rebase,
  force push, reset, cleanup, or generated-evidence deletion
- Local integration verdict: **PASS**

## Exact release manifest

The implementation commit contains exactly these 63 source, test, and acceptance-harness paths. Generated
`.wp-*`, `.pytest-*`, cache/job data, requested HTML, and credentials are excluded.

```text
scripts/run_dashboard_scale_acceptance.py
scripts/run_fresh_authenticated_acceptance.py
scripts/run_publication_fault_acceptance.py
scripts/run_publication_scale_acceptance.py
scripts/run_wp_lsr_10_acceptance.py
src/bundleInspector/cli.py
src/bundleInspector/collector/base.py
src/bundleInspector/collector/headless.py
src/bundleInspector/collector/manifest.py
src/bundleInspector/collector/static.py
src/bundleInspector/core/asset_analysis.py
src/bundleInspector/core/asset_analyzer.py
src/bundleInspector/core/asset_stage_scheduler.py
src/bundleInspector/core/http_cross_asset_authority.py
src/bundleInspector/core/http_cross_asset_resolution.py
src/bundleInspector/core/orchestrator.py
src/bundleInspector/core/progress.py
src/bundleInspector/core/publication_resume.py
src/bundleInspector/parser/js_parser.py
src/bundleInspector/reporter/base.py
src/bundleInspector/reporter/dashboard_assets_v2/__init__.py
src/bundleInspector/reporter/dashboard_assets_v2/shell.css
src/bundleInspector/reporter/dashboard_assets_v2/shell.js
src/bundleInspector/reporter/dashboard_package.py
src/bundleInspector/reporter/dashboard_reporter.py
src/bundleInspector/reporter/json_reporter.py
src/bundleInspector/reporter/publication.py
src/bundleInspector/reporter/redaction.py
src/bundleInspector/reporter/redaction_spill.py
src/bundleInspector/reporter/sarif_reporter.py
src/bundleInspector/rules/semantic_evidence.py
src/bundleInspector/storage/finding_store.py
src/bundleInspector/storage/job_repository.py
src/bundleInspector/storage/models.py
src/bundleInspector/storage/report_package.py
tests/test_cli/test_cli_output.py
tests/test_cli/test_persistence_authority.py
tests/test_cli/test_progress_outcomes.py
tests/test_cli/test_publication_resume.py
tests/test_collector/test_headless_lifecycle.py
tests/test_collector/test_manifest.py
tests/test_collector/test_static_remediation.py
tests/test_core/test_asset_analyzer_virtual_sources.py
tests/test_core/test_asset_stage_scheduler.py
tests/test_core/test_completeness_pipeline.py
tests/test_core/test_http_cross_asset_authority.py
tests/test_core/test_http_cross_asset_resolution.py
tests/test_core/test_progress_outcomes.py
tests/test_core/test_remote_checkpoint_schedule.py
tests/test_core/test_remote_completeness_wave_a.py
tests/test_core/test_terminal_analysis_snapshot.py
tests/test_detection_quality/test_http_cross_asset_authority.py
tests/test_detection_quality/test_secret_safe_roles.py
tests/test_parser/test_js_parser.py
tests/test_reporter/test_dashboard_package_v2.py
tests/test_reporter/test_publication_recovery.py
tests/test_scripts/test_dashboard_scale_acceptance.py
tests/test_scripts/test_fresh_authenticated_acceptance.py
tests/test_scripts/test_publication_fault_acceptance.py
tests/test_scripts/test_publication_scale_acceptance.py
tests/test_scripts/test_wp_lsr_10_acceptance.py
tests/test_storage/test_checkpoint_generation.py
tests/test_storage/test_report_package_v2.py
```

The release-base-to-implementation diff is 63 files, 35,150 insertions, and 4,229 deletions. The
implementation commit itself is 63 files, 30,094 insertions, and 627 deletions; the difference is the
already-reviewed prerequisite authority commit listed above.

## Integrated verification

All commands used the integrated release worktree, explicit `PYTHONPATH=src`, Python 3.12.13, pytest
9.1.1, warnings as errors, and verified-new short Windows basetemps.

- CLI/collector: 96/96 passed.
- Core scheduling/authority/checkpoint: 186/186 passed.
- Reporter/storage/publication adversarial: 447/447 passed.
- Detection/parser/acceptance harness: 437/437 passed.
- Integrated scoped denominator: **1,166/1,166 passed**.
- One first dashboard-smoke attempt used an overly long basetemp and hit the documented Windows atomic
  stage-path budget. The unchanged node passed independently under verified-new `C:\Temp\brd1`; it is
  counted once in the 1,166-node denominator.
- Changed Python manifest: Ruff passed and `py_compile` passed.
- `git diff --check 1a525f7..2366a08`: passed.
- Staged credential-name canary scan before the implementation commit: zero matches.

The full repository suite is not claimed here. The release gate deliberately uses the changed/new and
direct authority/storage adversarial modules, independently grouped to avoid the documented unrelated
pytest-asyncio localhost socket-GC warning.

## Evidence binding

The following retained summaries are raw-free local acceptance evidence. Their SHA-256 digests bind the
reviewed bytes to the implementation commit; the evidence directories themselves remain outside Git.

| Gate | Summary | SHA-256 |
|---|---|---|
| Preserved incident recovery | `.wp-lsr-10-acceptance-c/wp-lsr-10-summary.json` | `0798f1299c0cf33218926ab2d393ba23fec9b822b7f22ed3a17a46d7d68d5291` |
| Medium/Large/Faulted-Large scale | `.wp-scale-i/publication-scale-summary.json` | `9b09fb6b30ed81b9b5ce328fb0a74431c4386c88b463f4aba36abc67de5b6941` |
| Controlled Large dashboard | `.wp-dashboard-scale-c/dashboard-scale-summary.json` | `8427e90f48aace56aaa8f0960596b5ed831e4cd7fc9989eb5840a318d80348df` |
| Eleven publication faults | `.wp-fault-matrix-c/publication-fault-summary.json` | `81b20925d63d6ec43434dd77a4aa61e1f11150518d53b69b2f5e5d6e203351a3` |
| Fresh authenticated E2E/accuracy | `.wp-fresh-auth-e2e-g/fresh-authenticated-summary.json` | `1202b957233842188f2ea14f64ad129af063c5b2fa7182593651b8c14a4b5796` |

The protected incident checkpoint remains 14,767,718 bytes with SHA-256
`f01ed3b50c80ee3def95a03377fc3f4a178c440aa373dc688f04cec1ac85e170`.

Evidence strengths remain separate: exact-12 HTTP authority has an authenticated occurrence ledger;
enum/status exact-10 is a deterministic aggregate; scale/dashboard/fault gates are controlled synthetic
acceptance; and the fresh live persisted runtime ledger is not exhaustive browser interception.

## Release verdicts

- Controlled exact-22 authority: **PASS**.
- Preserved-incident recovery: **PASS**.
- Controlled scale and Large dashboard performance: **PASS**.
- Controlled eleven-boundary fault matrix: **PASS**.
- Fresh authenticated E2E/accuracy: **PASS**.
- Release integration and local sign-off: **PASS**.

## Rollback record

Rollback is triggered by an authenticated authority failure, credential/sentinel leak, unsafe renderer
fallback, unbounded scale slope, checkpoint/report-generation corruption, or a release-only regression not
present at `1a525f716edfd25f7b6963d0ced3a58eca2b2e69`.

The release operator must perform a non-destructive Git revert of the sign-off and integration commits;
never reset the shared worktrees and never force-push. The executable rollback target is the previous
release head `1a525f716edfd25f7b6963d0ced3a58eca2b2e69`, but stored data follows these mandatory rules:

- Never restore mask-off output.
- Never rewrite or delete historical report generations, manifests, checkpoints, or both valid recovered
  report generations.
- Preserve authenticated report/package/checkpoint authority even when new publication is disabled.
- Legacy canonical publication is allowed only for below-limit jobs whose legacy sanitizer succeeds and
  whose renderer boundaries remain safe.
- Over-limit jobs remain publication-unavailable/degraded rather than entering an unsafe legacy path.
- Never expose, reconstruct, or reuse the historical credential.

After rollback, rerun authenticated snapshot reads, the exact-22 controlled gates, below-limit publication,
and raw-free leak scans. Reconfirm the protected checkpoint digest above and verify that no historical job
file or report generation was removed.
