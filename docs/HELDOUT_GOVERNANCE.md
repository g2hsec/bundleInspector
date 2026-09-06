# Frozen Detection Governance

This document describes the current public detection-metric and frozen-governance release
contracts. It is an operational control, not a claim that the committed corpora represent an
external population.

## Current Artifacts and Results

The public corpus is `tests/corpus`. The frozen gate reads only the committed
`tests/heldout/frozen-governance.zip` whose digest is pinned by
`tests/heldout/frozen-governance.sha256`; the frozen source used by the reviewed update procedure is
under `tests/heldout/source`.

| Corpus | Cases | Labels / predictions | Release gates | Current result |
|---|---:|---:|---:|---|
| Public training/calibration + validation | 53 (40 + 13) | 2,765 / 2,765 | 31 | PASS, 31/31 |
| Frozen governance | 13 | 2,772 / 2,772 | 31 | PASS, 31/31 |

The public result also has zero parser, completeness, invariance, graph, and regression failures.
The current public corpus fingerprint is
`92169693a8ecdfaba420f2c5862183df40b68d974c17adac0b6ea10abe350f14`, and its gate-profile
fingerprint is `c32da097504024fffd96212d9a5032ca0a3e58bd4e4cba3e575566482c42e80a`. The frozen source
corpus fingerprint is `b754e00592c80f78e298e0a3de9efd9832d1c7634a150c80ece9ce29b252538d`, and its gate-profile
fingerprint is `5d09d19f42d9c4417e7ac424cd7e5d69c55bec8b9efd6216258eb05f576644ff`. The committed
`frozen-governance.zip` SHA-256 is
`30f98f3b1dd608734c4c62278e09fd2aeb29d92141f55dc55f2c7bc20812ae9b`.

The baselines publish 33 metric rows but enforce 31 release gates. Those 31 gates include the
parent `config` category and all 11 canonical public-configuration subtypes below. Both committed
partitions reproduce the same labeled evidence:

| Required config gate | Public TP / TN / FP / FN | Frozen TP / TN / FP / FN |
|---|---:|---:|
| `config` | 550 / 500 / 0 / 0 | 550 / 500 / 0 / 0 |
| `config/auth0_domain` | 50 / 500 / 0 / 0 | 50 / 500 / 0 / 0 |
| `config/firebase_database_url` | 50 / 500 / 0 / 0 | 50 / 500 / 0 / 0 |
| `config/firebase_storage_url` | 50 / 500 / 0 / 0 | 50 / 500 / 0 / 0 |
| `config/google_oauth_client` | 50 / 500 / 0 / 0 | 50 / 500 / 0 / 0 |
| `config/google_service_account` | 50 / 500 / 0 / 0 | 50 / 500 / 0 / 0 |
| `config/newrelic_browser_key` | 50 / 500 / 0 / 0 | 50 / 500 / 0 / 0 |
| `config/sentry_dsn` | 50 / 500 / 0 / 0 | 50 / 500 / 0 / 0 |
| `config/ssh_public_key` | 50 / 500 / 0 / 0 | 50 / 500 / 0 / 0 |
| `config/stripe_publishable_key` | 50 / 500 / 0 / 0 | 50 / 500 / 0 / 0 |
| `config/twilio_account_sid` | 50 / 500 / 0 / 0 | 50 / 500 / 0 / 0 |
| `config/twilio_api_key_sid` | 50 / 500 / 0 / 0 | 50 / 500 / 0 / 0 |

These values are reproducible results for the committed fixtures only; they are not estimates of
universal precision or recall.

## Operational Pipeline Gate

The direct public metric runner parses files and executes the IR/rule engine,
so it does not by itself certify collection, orchestration, persistence, or
MCP/dashboard projection. A separate maintained gate runs the same 53
committed cases through four local and four real-loopback remote shards in two
discovery orders.

The current repository-tested result is PASS over 2,765 adjudicated
predictions plus 383 unadjudicated findings, 3,148 total findings, shard counts
1,228 / 780 / 537 / 603, and eight local plus eight remote canonical persisted
reports. All 16 lanes completed in 190.38 seconds; direct/local/remote semantic
output has SHA-256
`e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717`.
The 383 unadjudicated findings are outside the labeled FP/FN denominator and
therefore do not support a precision or recall percentage. This PASS certifies
deterministic parity for the recorded fixtures, not every emitted finding.

The gate checks direct/local/remote semantic finding parity, deterministic
full asset provenance, completeness and correlation-quality parity,
static/manifest/manifest-only discovery, authenticated repeated persistence,
sanitized `Report` payload equality, and trusted `dashboard_join_context`
structure. It does not execute `PublicReportProjector`,
`PrivilegedAnalysisProjector`, or `DashboardReporter`;
dashboard/public/privileged MCP behavior is covered by separate
synthetic/contract tests. This is not a 53-case dashboard/MCP end-to-end
certificate.

The gate uses `use_headless=False`. Its pytest node is always selected by the
complete pytest suite and the CI branch-coverage command. The `no_cover`
marker pauses coverage tracing only for the wall-clock-sensitive call phase
and does not skip the test; that call path does not contribute to the
aggregate coverage percentage. This is not another statistical partition. It
does not exercise headless Chromium, the public Internet, an authorized
external target, Claude Desktop, an installed Burp MCP, or production model
quality. Those external conditions remain `NOT_ASSESSED`; the direct and
operational results must not be combined into a universal precision/recall
estimate.

## Step-45 Detector Closure and Residuals

The bounded static evaluator now recognizes supported
direct/member/constant-alias `atob` forms for provider credentials, HTTP endpoint literals,
and computed DOM sink keys. Encoded-origin findings retain only safe
`static-transform-atob` and `encoded-source` tags in MCP projections; decoded
plaintext, raw decoded match text, encoded credential subjects, and
reconstruction recipes are not exposed. The reproduced locally shadowed
`location` fixture abstains. Canonical flag classification keeps the 25 real
flag findings without secret-category duplicates.

Route detection emits `client_route`, `route_path`, `chunk_route`, and
`nextjs_page`, including bounded unused TypeScript enums, static catalogs,
transpiled enums, and supported aliases. Each route remains
`execution_state=not_assessed`; inventory is not reachability or request
evidence. Route/import/GraphQL/`ws_message` inventory stays outside HTTP-only
consumer projections without a separate positive request. `websocket_url`
remains a positive network request for network secret proximity and
access-control gating, but is not replayable HTTP.

Dynamic/encrypted values, unsupported transforms, runtime-only behavior, and
bounded parser/evaluator/route caps remain residual FN risks with typed loss
where applicable. The exact public/frozen results above are corpus-scoped.
They do not establish universal zero FP/FN, external-target behavior, route
reachability, Claude Desktop/Burp interoperability, or model quality.

## Purpose and Statistical Limits

The frozen archive is frozen and independently partitioned from the public training/calibration
and validation cases. It is visible in the repository. It is not
secret, unseen, private, or evidence of performance on an external population.

Across the public and frozen sets, the rounded 60/20/20 allocation is 40/13/13. Validation rejects
case, semantic-group, vendor-family, exact-source, and lexical/structural near-clone overlap across
the public and governance partitions. It also rejects near clones between governance cases,
including short sources.

Metric positive/negative case counts count manifest cases. They are not group-aware or
vendor-family-aware sample counts. In particular, all 13 frozen governance cases share one frozen
vendor-family identity, so they must not be presented as 13 independent vendor samples. Group and
vendor metadata is a leakage and partition gate, not an estimator of statistical independence.
Repeated generated labels also do not turn one fixture family into independent real-world
observations. Wilson lower bounds and minimum sample gates remain useful corpus guards, but a
corpus precision/recall of 1.0 does not imply 100% performance outside these fixtures.

## Workflow Trigger Contract

The workflow itself is triggered by pull requests, pushes to `main`, `v*` tag pushes, the weekly
schedule, `release: published`, and manual workflow dispatch. The public metric command
`python scripts/run_detection_metrics.py --corpus tests/corpus --fail-on-regression` is in the
unconditional `quality` job, so it runs on every one of those workflow triggers.

The frozen job is intentionally conditional:

| Workflow trigger | Public metrics | Frozen governance | Operational role |
|---|---|---|---|
| Pull request | Always | No | Public regression feedback |
| Push to `main` | Always | No | Public branch regression feedback |
| Push of a `v*` tag | Always | Yes | Pre-publication governance run |
| Weekly schedule (`17 3 * * 1`) | Always | Yes | Periodic drift check |
| `release: published` | Always | Yes | Post-publication recheck only |
| Manual dispatch, input false | Always | No | Public/manual verification |
| Manual dispatch, `run_heldout_governance=true` | Always | Yes | Explicit frozen verification |

A `v*` tag run is the release steward's pre-publication gate. Publish a release only after that tag
run passes. The repository does not contain an automated publishing workflow that prevents a steward
from publishing early, so this sequencing remains an operator responsibility. The
`release: published` event happens after publication and repeats both public and frozen checks; it
cannot retroactively serve as the publication blocker.

## Frozen Artifact Boundary

Only the committed archive and checksum are supported by the frozen runner. There is no URL/digest secret override:
credentials with the same authority as a remote archive cannot establish artifact authenticity. A
future external artifact requires a separately reviewed signature, protected approval, and key
management design.

The frozen job prints only aggregate schema, split, case count, pass/fail, and a bounded reason. It
does not upload extracted corpus content or label diagnostics. This limits accidental log
disclosure, but it does not make repository-visible data confidential. The public metric job emits
the detailed metrics for the already-public corpus and is not subject to the frozen job's bounded
output projection.

## Reviewed Update Procedure

Stop after any failed command. Never edit the ZIP, checksum, metadata, or baseline by hand.

```bash
python scripts/build_heldout_governance_corpus.py
python scripts/run_detection_metrics.py --corpus tests/heldout/source/corpus
python scripts/update_detection_baseline.py --corpus tests/heldout/source/corpus --output tests/heldout/source/corpus/baseline.json
python scripts/update_heldout_governance_artifact.py --replace
python scripts/run_heldout_detection_gate.py run
python -m pytest -q tests/test_scripts/test_heldout_detection_gate.py tests/test_scripts/test_heldout_governance_artifact.py
```

Review the source, manifest labels, gate/baseline fingerprint, metadata, ZIP, checksum, public
partition identity, group/vendor assignment, and aggregate metric diff together. The artifact
updater validates identities and clone policy, executes the complete gate before publication, then
transactionally replaces metadata, ZIP, and checksum. CI never updates these files automatically.
