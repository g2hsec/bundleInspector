# Config Reference

This document describes the shipped `Config` model in
`src/bundleInspector/config.py` and the CLI behavior in
`src/bundleInspector/cli.py`. Configuration files are UTF-8/UTF-8-SIG JSON,
YAML, or YML. PyYAML is the normal YAML backend; the bounded built-in parser
only covers the shipped subset when PyYAML cannot be imported and for
PyYAML's specific unknown-escape compatibility case.

Every config model rejects unknown fields and validates assignments. A typo
therefore fails closed instead of being silently ignored.

## Top Level

| Field | Default | Meaning and validation |
|---|---|---|
| `scope` | `ScopeConfig()` | First/third-party and SSRF scope policy |
| `auth` | `AuthConfig()` | Credentials used by remote collectors |
| `crawler` | `CrawlerConfig()` | Remote collection limits and behavior |
| `parser` | `ParserConfig()` | Normalization, parsing, and IR extraction |
| `rules` | `RuleConfig()` | Built-in and custom detection behavior |
| `output` | `OutputConfig()` | CLI report rendering and destination |
| `log_level` | `info` | `debug`, `info`, `warning`, or `error` |
| `verbose` | `false` | Verbose CLI output |
| `quiet` | `false` | Minimal CLI output |
| `cache_dir` | `~/.bundleInspector/cache` | Persistent jobs, checkpoints, reports, ownership, and MCP projection metadata |
| `temp_dir` | `null` | Optional native-parser handoff directory, including process workers |
| `job_id` | `null` | Optional portable persistent job identifier |
| `resume` | `false` | Reuse compatible report/checkpoint state |

A filesystem-backed `job_id` is 1-128 lowercase characters matching
`[a-z0-9][a-z0-9._-]{0,127}`. It must not end in a dot, contain a path or
alias spelling, or have a Windows device stem such as `con`, `nul`, `com1`,
or `lpt1`.

`Config.ensure_dirs()` falls back to `.bundleInspector/cache` under the
current workspace only when creating the configured cache directory raises
`PermissionError`. Use the resulting effective path, not an assumed default,
when attaching MCP to that run.

## Scope

| Field | Default | Meaning and validation |
|---|---|---|
| `allowed_domains` | `[]` | Allowed domain patterns |
| `denied_domains` | `[]` | Denied domain patterns |
| `include_subdomains` | `true` | Add `*.domain` when a seed domain is registered |
| `allowed_paths` | `[]` | Allowed path patterns |
| `denied_paths` | `[]` | Denied path patterns |
| `third_party_policy` | `tag_only` | `analyze`, `skip`, or `tag_only` |
| `allow_private_ips` | `false` | Permit RFC1918/CGNAT/ULA destinations for authorized internal testing |
| `cdn_patterns` | 16 built-ins | Known CDN patterns used by first/third-party classification |

Each of `allowed_domains`, `denied_domains`, and `cdn_patterns` accepts at
most 100 entries. Every entry must be a non-empty string of at most 256
characters and may contain at most two `*` characters.

`allow_private_ips` is a narrow SSRF opt-in. Loopback, cloud metadata
(`169.254.169.254`), multicast/reserved ranges, and blocked hostnames such as
`localhost` remain blocked. The CLI equivalent is `--allow-private-ips`.

## Auth

| Field | Default | Meaning and validation |
|---|---|---|
| `cookies` | `{}` | Cookie `{name: value}` map; names must be non-empty |
| `headers` | `{}` | Additional request headers |
| `bearer_token` | `null` | Emits `Authorization: Bearer ...` |
| `basic_auth` | `null` | `(user, password)` tuple used for HTTP Basic auth |

Cookie and header names must be non-empty. Cookie/header names and values,
bearer tokens, and both basic-auth components reject CR, LF, and NUL. `Host`,
`Content-Length`, and `Transfer-Encoding` are transport-controlled and cannot
be configured as headers.

CLI cookie/header flags and imported credentials merge into this section.
Serialized reports contain only the configured auth kinds, not live auth
values. Construction and whole-field assignment validate immediately; the
shared transport-preparation path revalidates mutable cookie/header maps for
control-character injection. Origin-bound transport filtering separately
removes `Host`, `Content-Length`, and `Transfer-Encoding` if an unsafe object or
in-place mutation bypasses the normal assignment boundary.

## Crawler

| Field | Default | Meaning and validation |
|---|---|---|
| `max_depth` | `3` | Recursive crawl depth, integer >= 0 |
| `max_pages` | `100` | Recursive page cap, integer >= 0 |
| `max_js_files` | `1000` | Downloaded-JS cap, integer >= 0 |
| `rate_limit` | `1.0` | Seconds between requests, finite and >= 0 |
| `max_concurrent` | `10` | Concurrent request cap, integer >= 1 |
| `request_timeout` | `30.0` | HTTP timeout seconds, finite and >= 0 |
| `page_timeout` | `60.0` | Browser navigation timeout seconds, finite and >= 0 |
| `max_redirects` | `10` | Redirect cap, integer >= 0 |
| `follow_redirects` | `true` | Follow redirects within the policy limits |
| `use_headless` | `true` | Enable the Playwright collector |
| `headless_wait_time` | `2.0` | Post-load wait seconds, finite and >= 0 |
| `explore_routes` | `true` | Explore route links to discover lazy assets |
| `max_route_exploration` | `20` | Route/click exploration cap, integer >= 0 |
| `interactive_clicking` | `false` | Click button/tab/role elements; highest-risk UI driving and off by default |
| `block_state_changing_requests` | `true` | Once route/click exploration begins, record induced `POST`/`PUT`/`PATCH`/`DELETE` as blocked-attempt safety telemetry and block them for the remaining page lifetime unless a low-level confirmation handler approves |
| `max_retries` | `3` | Retry count for retryable collection failures, integer >= 0 |
| `retry_delay` | `1.0` | Retry delay seconds, finite and >= 0 |
| `user_agent` | Chrome-compatible UA | Remote-scan User-Agent |
| `max_file_size` | `10485760` | Maximum remote/local JavaScript body bytes; integer satisfying `0 <= max_file_size <= 67,108,864` (64 MiB) |

The state-change guard is not a guarantee that a target cannot mutate.
Initial page-load traffic is intentionally untouched, a configured low-level
handler may approve a request, the guard can be disabled, and a target may
attach state changes to an idempotent-looking method. Service workers are
always blocked in the headless browser context because Playwright routing
cannot inspect requests intercepted by them, even when the method-based
mutation guard is disabled. The public high-level `BundleInspector`
constructor and CLI do not expose the low-level confirmation handler. An
attempted-and-blocked request is not dispatched and is never counted as a
response-observed runtime endpoint.

## Parser

| Field | Default | Meaning and validation |
|---|---|---|
| `tolerant` | `true` | Permit tolerant/recovery parsing |
| `partial_on_error` | `true` | Return an explicitly incomplete recovery result when possible |
| `extract_strings` | `true` | Populate IR string literals |
| `extract_calls` | `true` | Populate IR call sites |
| `extract_imports` | `true` | Populate IR imports/dynamic imports |
| `build_call_graph` | `true` | Build call edges used by detection and correlation |
| `beautify` | `true` | Attempt safe JS beautification before parsing |
| `resolve_sourcemaps` | `true` | Resolve available inline/external source maps |
| `beautify_max_bytes` | `1000000` | For a positive value, use identity normalization above this byte count; `0` disables the size cap; integer >= 0 |
| `analysis_worker_timeout` | `30.0` | Per-asset process-worker deadline; finite and in `[0.1, 600]` |

All four IR extraction flags are active. Disabling one removes that data from
the IR and can reduce detector/correlator coverage.

Normalization is conditional, not a promise that every asset is rewritten.
It retains the raw content-hash artifact and uses identity normalization when beautifying
is disabled, the size cap is exceeded, TypeScript/JSX markers make
`jsbeautifier` unsafe, beautification fails, or normalized output does not
preserve the raw static-literal multiset. Accepted beautification carries a
line mapping back to raw evidence. Source-map resolution enriches original
locations separately and can itself be incomplete.

An explicit JavaScript/JSX/TypeScript/TSX `language_hint` selects the matching
required Tree-sitter grammar first. Optional Node.js/Acorn is an opt-in ESTree
path for unhinted input; Esprima and lexical parsing are legacy/recovery
paths. Parser backend, completeness, capability gaps, and truncation reasons
are recorded instead of presenting recovery as a complete structural parse.

## Rules

| Field | Default | Meaning and validation |
|---|---|---|
| `enabled_categories` | all 8 categories | `endpoint`, `secret`, `config`, `domain`, `flag`, `debug`, `sink`, `upload`; normalized, deduplicated, unknown values rejected |
| `custom_rules_file` | `null` | JSON/YAML file, rule directory, or ruleset `meta.yml` path |
| `min_confidence` | `low` | `low`, `medium`, or `high`; normalized and validated |
| `mask_secrets` | `true` | Sanitize report outputs; `false` intentionally retains raw secret values and is only for trusted local artifacts |
| `secret_visible_chars` | `4` | Requested visible characters per side, integer in `[0, 1024]`; actual masking also caps each side to 25% of value length, and `0` masks the full value |
| `entropy_threshold` | `3.5` | Generic-secret entropy threshold, finite and >= 0 |
| `extract_headers` | `true` | Extract request headers in endpoint detection |
| `extract_parameters` | `true` | Extract request parameters in endpoint detection |
| `client_side_gating_enabled` | `true` | Detect client-side access-control gating on positive HTTP and `websocket_url` network requests; route/import/GraphQL/`ws_message` inventory alone does not qualify |
| `client_side_gating_severity` | `medium` | Severity floor for gated positive network requests; `info`, `low`, `medium`, `high`, or `critical`, normalized and validated. High-confidence role/permission/entitlement guards are promoted to at least `high` |
| `dormant_endpoint_detection_enabled` | `true` | Only a complete response-observed runtime baseline may mark unobserved static endpoints dormant. A partial baseline may annotate observed positives but never dormant negatives; without collection the dashboard reports `not_measured` |
| `runtime_endpoint_surfacing_enabled` | `true` | Surface first-party HTTP/WebSocket calls with observed responses that static analysis missed; scan-only. Attempted, blocked, or merely dispatched requests do not qualify |

`mask_secrets` is honored by JSON, HTML, and SARIF CLI reporters, and all three
receive the same configured `secret_visible_chars` value for canonical
redaction. A normal engine-produced secret finding already carries the
configured `masked_value`; reporters additionally sanitize snippets and
metadata. Cache contents remain a private trust boundary and must not be
treated as a public redacted export.

The separate `config` category represents intentionally public client
identifiers such as publishable keys, OAuth client IDs, provider hosts/DSNs,
and public keys. They have no credential capability, are not secret-masked,
and do not receive rotate-by-default guidance.

**Verified Step-45 detector closure and residuals.** The bounded static evaluator recognizes
supported direct/member/constant-alias `atob` forms plus exact propagation through async/Promise
continuations, consumed generators and async generators, source-ordered function reassignment,
and direct `bind`/`call`/`apply` invocation. These flows recover provider credentials, HTTP
endpoint literals, and computed DOM sink keys. Unrelated raw literals remain findings; dynamic,
encrypted, ambiguous, and unsupported flows abstain and stay outside this typed closure.
Encoded-origin findings carry `static-transform-atob` and
`encoded-source`, while decoded plaintext, raw decoded match text, encoded credential subjects, and
reconstruction recipes remain absent from public and privileged MCP projections. The reproduced
locally shadowed `location` case now abstains. Canonical flag-key classification retains the 25
genuine flag findings without secret-category duplicates.

Route detection emits `client_route`, `route_path`, `chunk_route`, and `nextjs_page` inventory,
including bounded unused TypeScript enums, static catalogs, transpiled enums, and supported aliases.
It preserves route `?/#` identity and reports `execution_state=not_assessed`; inventory is not
reachability or request evidence. Route/import/GraphQL/`ws_message` findings stay out of HTTP replay,
API-map, download, static/runtime, and taint projections absent a separate positive request.
`websocket_url` remains a positive network request for network secret proximity and access-control
gating, but is not replayable HTTP. Dynamic/encrypted/unsupported transforms, runtime-only values,
and typed parser/evaluator/route cap losses remain residuals. These bounded results are not a
universal zero-FP/FN claim.

Privileged analysis-v7 represents each route with a closed `RouteInventorySummary` containing only
`path`, `kind`, and `execution_state`. `kind` is exactly one of `framework_declaration`,
`static_catalog`, `static_enum`, `next_file`, `route_pattern`, or `chunk_inference`; the only
execution state is `not_assessed`. Route loss uses one of eight typed reason codes with its exact
bounded counters: `route_ast_node_budget_exhausted`, `route_catalog_depth_exhausted`,
`route_catalog_item_budget_exhausted`, `route_collection_depth_exhausted`,
`route_finding_budget_exhausted`, `route_static_resolution_budget_exhausted`,
`route_static_resolution_depth_exhausted`, or `route_static_value_length_exhausted`.

For HTML, the setting applies to both embedded JSON islands. Mask-on mode is covered by a whole-file
secret canary; mask-off mode still deep-copies the report but deliberately does not redact it.

See [Custom Rules](CUSTOM_RULES.md) for the supported DSL, loader failure
semantics, and regex resource limits.

## Output

| Field | Default | Meaning and validation |
|---|---|---|
| `format` | `html` | `json`, `html` (the self-contained dashboard; the default), or `sarif` |
| `locale` | `en` | HTML dashboard presentation locale: `en`, `ko`, or `auto`; matching language tags normalize to their primary locale (`en-US` → `en`, `ko-KR` → `ko`). For `scan`/`analyze`, an explicit `--locale` overrides config; for `convert`, it overrides the embedded report setting. `auto` uses the browser language with English fallback. JSON/SARIF machine data is not translated. |
| `output_file` | `null` | Configured output path |
| `output_dir` | `null` | Default directory when no explicit output file is selected |
| `include_raw_content` | `false` | Include report asset byte payloads in JSON output only; an eligible asset may contain its accepted normalized derivative |
| `include_ast` | `false` | Preserve finding `evidence.ast_node_type` and `metadata.ast_path` in the rendered copy |
| `include_snippets` | `true` | Preserve evidence snippets in the rendered copy |
| `snippet_context_lines` | `3` | Lines around evidence, integer in `[0, 50]` |
| `min_severity` | `info` | `info`, `low`, `medium`, `high`, or `critical`; normalized and validated |
| `min_risk_tier` | `P3` | `P0`, `P1`, `P2`, or `P3`; normalized and validated |

These content and threshold settings are applied by the CLI to a deep report
copy immediately before JSON/HTML/SARIF rendering. Thresholds use canonical
effective severity/risk values while raw values remain in finding metadata.
A finding must meet both thresholds; a finding with no effective `risk_tier`
bypasses only the tier test.
`include_snippets: false` also removes snippet-derived metadata. Changing
`snippet_context_lines` crops normalized and available original snippets.
`include_ast` does not serialize a full AST.

Output filtering does not mutate the analyzed or persisted report. Console
triage and `--fail-on` use effective severity. Wordlists independently admit eligible
replayable-HTTP and client-route path inventory; API maps admit replayable HTTP only. HTML and SARIF use their fixed schemas;
asset analysis-input bytes, which may be an accepted normalized derivative,
are available only through JSON with `include_raw_content: true`.

An explicit CLI `-o/--output` path wins over `output_file`; `output_dir` is
used for the generated default name when neither explicit path is present.

## Persistent Storage and MCP Contract

- Current `scan` and `analyze` jobs are registered to the fixed local MCP
  principal through a per-job `.owner` record. MCP lists only jobs owned by
  that principal.
- Recognized ownerless legacy caches remain usable only through the private
  compatibility path. They are never adopted automatically and are not
  enumerable through MCP. Re-run the analysis into a fresh current-format job
  rather than manufacturing an ownership file.
- The project exposes the `bundleInspector-mcp` entry point; the optional
  `[mcp]` extra supplies its runtime dependency. From a source checkout install
  it with `python -m pip install -e ".[mcp]"`. Only `--transport stdio` is accepted. There is no
  HTTP/SSE listener, remote authentication layer, or scan/write/cancel tool.
- Omit `--cache-dir` to use the same `~/.bundleInspector/cache` default as the
  analyzer, or pass the exact same configured cache path. Pointing the server
  at a different directory yields a different job view.
- The public surface contains `list_jobs`, `get_job_status`, and
  `get_report_page`, plus the `application/json`
  `bundleinspector://jobs/{job_id}` resource template. It exposes bounded,
  allowlisted, redacted DTOs and opaque public identifiers, not raw cache IDs,
  local paths, ASTs, source payloads, credentials, or private diagnostics.
- The current worktree selects an unreleased public-v4 payload contract while
  keeping that three-tool/one-resource surface unchanged. Every direct DTO uses
  numeric `schema_version: 4`. Finding DTOs expose effective `severity`,
  `risk_tier`, and `risk_score` for operations, plus `raw_severity`,
  `raw_risk_tier`, `raw_risk_score`, and exact `is_noise`, `confirmed`, and
  `likely_false_positive` booleans for audit. They also expose exact
  `tags_total`/`tags_truncated`; report headers carry closed runtime-observation
  state/reason/HTTP(S)-only request count and raw-free correlation-quality counters. Runtime count
  is `null` only when observation is unavailable, zero when it was not collected, and otherwise a
  strict nonnegative integer. Correlation counters are all `null` only when unavailable; other
  states require every counter and the closed arithmetic invariants. Runtime/correlation/tag
  count and cardinality fields used by public-v4/analysis-v7 are strict nonnegative I-JSON
  integers capped at `9,007,199,254,740,991`; boolean/coercible/oversized/non-finite inputs fail
  rather than lose precision. Public completeness retains stable
  allowlisted issue/reason codes plus closed event/failure,
  discovered/retained/dropped, resumable-frontier, HTTP-status, and
  exact/lower-bound/unknown graph-loss telemetry.
- Public-v4 is a separately versioned breaking migration, not byte or semantic
  compatibility with v3. There is no older-version selector, negotiation, fallback, or
  dual serve; pre-v4 cursors must restart pagination. FastMCP continues to
  advertise a generic object `outputSchema` with `additionalProperties: true`,
  so consumers discriminate the direct payload by `schema_version`.
- New signed job/report cursor payloads carry numeric `schema_version: 4` and
  `kind: "jobs"` or `kind: "report"`. Limits are strict nominal integers
  from 1 through 100; booleans, coercible numerics, and out-of-range integers
  are invalid. Request-known-invalid schema/kind/page-kind/limit/cursor context
  fails before opaque-ID resolution, repository I/O, cache lookup, or build.
- `get_report_page` accepts only `findings`, `assets`, `correlations`, or
  `clusters` as its page kind. Call `list_jobs` first and use the returned
  opaque job identifier; a raw filesystem job id is deliberately rejected.
- Constructing the MCP service loads or creates `cache_dir/.public-view-key`
  and may create its shared lock shard. The tools are semantically read-only,
  but first startup is therefore not a zero-filesystem-write operation. The
  key signs cursors and derives opaque IDs plus principal-scoped report/job
  revisions; keep it private and stable. Offline key replacement invalidates
  existing cursors, revisions, and public IDs.
- Public URI paths are non-linkable fixed tokens: local resources become
  `[local-resource]`, and non-root HTTP paths become `/[resource]`. Privileged
  free-text local paths also become `[local-resource]`; opaque object refs,
  not path-derived fingerprints, provide supported joins.
- Public cursors are signed and bound to the page kind, limit, report/job
  context, and current content revision. Report and job-list revisions are
  keyed, principal-scoped, lowercase 64-hex values. Stale, malformed, or
  context-mismatched cursors are rejected.
- Backing `list_job_ids` failures are normalized to stable
  `resource unavailable` without repository exception or path detail.
  Queue `get_job()` `OSError`/`ValueError` failures use the same fixed error
  without retained exception chaining.
  Request-known cursor/page-kind/limit validation remains specific and occurs
  before this repository boundary.
- Repository-backed public pages use a prepared-snapshot weighted LRU capped at
  32 entries, 100,000 prepared rows, and 64 MiB of logical prepared data. A
  complete report snapshot is admitted atomically; even a one-row report
  request returns `resource unavailable` if it exceeds a ceiling. The service
  authenticates the report HEAD before and after preparation. A cold process
  may rebuild a cursor-compatible report snapshot once when the authenticated
  semantic revision is unchanged; a changed revision makes the cursor stale.
  Genuine sidecar-free legacy compatibility reads remain bounded and uncached.
- An admitted in-process job-list drain is immutable. Its cache entry contains
  public encoded rows, principal-AAD AES-GCM-sealed IDs, and fixed-size keyed
  HMAC marker commitments, not plaintext raw IDs or generation tokens.
  Continuations immediately reauthorize and exact-marker-check only returned
  rows in `O(page size)`; change, revocation, unseal failure, or tampering
  fails closed. An unrelated off-page change does not immediately stale the
  drain. A cursor-free first page/restart full-probes the descriptor and exposes
  that change under a new revision; eviction ends the in-process guarantee.
- A genuine HEAD-less legacy row sends `list_jobs` through an uncached path.
  Authorized enumeration above `max_items` fails before status work. Logical
  bytes reserve principal/zero-revision context, then charge each UTF-8 raw job
  ID before status and each canonical public row before digest/page work.
  Equality is admitted; the first crossing fails stable unavailable without
  later status reads or cache mutation. This is not a Python heap/RSS bound.
  Cold first-page/restart/continuation work may enumerate every authorized job
  and authorize/parse each latest legacy report again. HEAD-less report pages
  likewise re-prepare on every request.
- Candidate construction early-aborts deterministic encoded-material and
  secret-pattern work that cannot fit the logical budgets. This is not a
  64 MiB process RSS guarantee and excludes an already-loaded Pydantic
  `Report`, repository job-ID list, Python/container overhead, and the combined
  cache + candidate + concurrent in-flight footprint.
- Public secret-matcher construction independently caps deduplicated retained
  semantic patterns at 4,096 and combined pattern + normalized selected-mask
  UTF-8 logical work at 16 KiB. Retained forms include raw/lower/casefold,
  NFC/NFD/NFKC/NFKD, reversible IDNA, and compressed/exploded IP spellings; every
  variant consumes the same shared budgets. Injected snapshot-cache limits can
  only lower them:
  `min(max_items, 4,096)` patterns and `min(max_bytes, 16 KiB)` work bytes.
  This deterministic accounting is not matcher/container heap or process RSS.
- Public projection accepts only canonical or raw-compatible `masked_value`
  forms. Arbitrary, incompatible, partial/near-raw, or oversized masks become
  fixed `***redacted***`; the rejected mask is also removed from public text.
  Known-secret replacement runs before URI sanitization and is the final
  operation after URI clipping. Text receives the same final closure after
  sanitization/truncation, so NUL removal, URL canonicalization, or `...` cannot
  reconstruct a known secret. Nonsecret IDNs retain ordinary IDNA projection.
- Repository-backed public ID resolution has a separate process-local,
  positive-only LRU capped at 32 entries and 64 KiB logical key+ciphertext.
  Injected `max_entries`, `max_items`, and `max_bytes` only reduce it. An HMAC
  key binds principal + selector kind + public job + optional public report.
  Its value AES-GCM-seals the raw selector kind and raw job/report IDs under
  matching AAD. An exact report selector is one combined job+report entry;
  job-only selectors serve status/latest lookup. Hits constant-time rederive
  public IDs and recheck current ownership. Invalid tag/type/context,
  transplant, or revocation evicts the entry and returns stable
  `resource unavailable`. Exact report generation/storage authentication
  remains downstream authority. Sealing RNG, size/budget, or admission failure
  serves uncached.
- Identical cold exact-report selectors use weak-lock singleflight when the
  resulting entry remains admitted; different selectors do not share that lock
  or head-of-line block. The cache is positive-only and not persistent. Unknown, evicted, or
  post-restart selectors perform full authorized scans. If an injected capacity
  is smaller than the active selector working set, distinct selectors may evict
  an entry before every waiter rechecks and cause bounded per-call rebuilding.
  The 64 KiB logical cap excludes enumeration lists, in-flight work, Python
  overhead, heap, and RSS.
- A cursor-free first page/restart of `list_jobs` still materializes every
  visible status and may authorize and parse each latest report once. Only
  continuation of an admitted job snapshot is `O(returned page)`.
- `cache_dir` and every ancestor are a local service-account trust boundary.
  Do not allow untrusted principals to replace or write those directories.

### Storage Key Domains, Encryption, and Redaction

Five stored top-level key domains protect different state and are not interchangeable:

| Key domain | Location and protected state | Loss, replacement, and migration effect |
|---|---|---|
| Checkpoint | Per job, `<cache_dir>/<job>/.checkpoint-key`; AES-GCM authenticates and encrypts the `BICP1` `checkpoint.json` envelope | Back up the key with that job. A missing, wrong, malformed, or replaced key makes the sealed checkpoint unusable. Legacy plaintext checkpoints are rejected unchanged and do not cause key creation; resume must start from fresh analysis state, whose next checkpoint write creates a new sealed envelope. |
| Artifact | Per artifact root, `.artifact-key`; AES-GCM with path-name AAD authenticates and encrypts `BIC1` JS/AST/source-map payloads only. Metadata is not `BIC1`-encrypted or authenticated | Back up the complete artifact root and key together. On writable store initialization, legacy plaintext entries in the three encrypted namespaces are first bounded and validated against their content/path contract, then atomically sealed in place before reuse. A wrong or lost key prevents existing sealed payloads from being opened; do not replace it without an offline migration. |
| Report commit | Per job, `<cache_dir>/<job>/.report-head-key`; HMAC authenticates exact-report and latest-report HEAD sidecars that bind report ID, sequence, commit nonce, byte length, and SHA-256 | Back up the key with the job. A current write commits payload, exact HEAD, then latest HEAD under one report transaction lock. Reads authenticate HEADs, enforce a 64 MiB pre-parse payload bound, and verify size/digest/identity. If either HEAD remains, a missing, wrong, or replaced key fails hard; restore the exact key. Never manufacture a replacement or delete an orphaned HEAD to force legacy fallback. Genuine sidecar-free legacy reports remain a bounded compatibility format but have no authenticated generation. |
| Public projection | Cache root, `<cache_dir>/.public-view-key`; derives public opaque IDs and keyed principal-scoped revisions, and signs public MCP cursors | This key does not encrypt reports. Offline replacement changes opaque job/report/finding IDs and lowercase 64-hex report/job-list revisions, and invalidates every existing public cursor. Back it up with the cache whenever stable joins or in-flight pagination must survive a move. |
| Privileged startup | Separately supplied `--config-key` file, outside the cache by default; authenticates the startup envelope and derives the projector, source-anchor, disclosure-ledger, audit-journal, and collaboration keys | The privileged server never substitutes another cache key. Replacement changes privileged opaque IDs and makes existing sealed privileged sidecars unreadable. Preserve the old key and state until an explicit offline migration has completed; deleting and recreating it is not rotation. |

Artifact metadata is `redact_tree`-sanitized plaintext JSON, so it has neither encryption
confidentiality nor authenticated integrity. Writable payload and metadata access shares the
per-root `.artifact-key` generation lease for namespace serialization. Metadata reads use an 8 MiB
(8,388,608-byte) bound plus model validation, and writes use the same symmetric read/write
admission; metadata is excluded from encrypted-entry migration/preflight, including missing-key
preflight. The exact limit is accepted; `+1` raises `ValueError` before any target write.
Keep the entire artifact root inside the private local trust boundary.

**Artifact recovery and lease boundary.** JS/canonical-AST/source-map plaintext writes and reads are
symmetric at 67,108,864 bytes; sealed readers allow that exact size plus the 32-byte `BIC1` envelope
overhead. The exact limit is accepted, while `+1` raises `ValueError` with no target. A missing key
beside an empty cache or fully valid legacy plaintext may be created after bounded validation and
then migrate those entries. An unverified sealed, invalid, oversized, or unsafe candidate raises
`ArtifactKeyUnavailableError` with no key or payload mutation. When a key exists, invalid existing
entries stay isolated and unchanged while unrelated cache work remains writable. Known-plaintext
recapture repairs only the requested same-SHA path. Portable casefold aliases raise
`ArtifactPathAliasError` at startup or late access; deep JSON `RecursionError` is normalized to
`ValueError`. Each writable live operation reads the exact 32-byte disk key and uses
`compare_digest` against the in-memory generation.

One single `.artifact-key` generation lease serializes writable stores, cleanup, and writable
`ArtifactStore` reads. A real subprocess proves contention, release, commit, and readback. A pre-set
cancellation raises `AtomicRepairCancelledError` before lease entry. A token set after that check
cannot interrupt a thread already blocked in the OS file-lock call. `ExistingArtifactReader` remains
mutation-free and outside the lease on its direct bounded path.

The post-fix scanner replay passes a 3,227,780-byte TypeScript source through the real local
pipeline, producing a 68,141,120-byte canonical AST. First run and resume both return retryable
`ast_persistence_failed` (`retryable=true`), retain checkpoint `normalize`/partial with
`parse_complete_assets=0` and `ast_hash=null`, create no AST target, and produce no
`AtomicReadLimitError` or hard crash. AST and metadata admission follows full serialization; it
guarantees stored readability but does not bound parser/redaction/serialization peak allocation.
Multi-SHA throughput may be lower under the single lease, and there is no throughput or p95
benchmark. OS-lock wait, full-directory portable-alias scan, and cleanup duration have no fixed
work/time bound. Hostile namespace replacement is outside the cooperative threat model.

Remote and local stages publish full-state checkpoints after completed work-attempt counts
`1, 2, 4, ...` and one ordinary terminal residual snapshot when newer progress remains. A schedule
exists only with a real writer. It is acknowledged only after the awaited durable write succeeds;
an exact serialization/storage failure remains unacknowledged and preserves the prior snapshot and
sealed checkpoint. Ordinary item failures reach a fresh terminal snapshot, while hard process death
does not force a checkpoint flush and the non-durable suffix is replayed. This is only an
`O(N log N)` serialization-work upper bound, not a speedup, an `O(N)` guarantee, or an
unlimited-scale claim.

Current checkpoint schema v2 stores captured/inline bodies in the authenticated content-addressed
artifact store and serializes only a closed `JSReferenceBodyRef v1` `body_ref` descriptor.
Checkpoint schema v1 remains readable with raw `captured_content` or `inline_content`; v1 rejects a
descriptor and v2 rejects either raw-body field. The body plaintext limit, complete authenticated
checkpoint envelope limit, and complete serialized persisted report limit are three independent
64 MiB (67,108,864-byte) admissions.

Body externalization closes only body-driven checkpoint overflow. Findings, provenance, line maps,
source maps, stage state, completeness, and the whole report remain materialized. Non-body
checkpoint/report overflow fails closed with the exact size/storage error; there is no sharding,
silent truncation, or arbitrary-scale guarantee. The 4,096-finding admission is solely for
source-disclosure authority construction and is not a finding/report/dashboard/MCP cap. A
4,097-finding report is valid if its serialized envelope fits, but source-disclosure authority is
unavailable.

Final report serialization/storage failure produces a partial presentation-only output with
retryable `report_persistence_failed`, no dashboard/MCP join references, and no new canonical/exact
report. The prior authenticated report payload, exact/latest HEADs, report key state, membership,
and latest selection remain unchanged.

`BICP1` protects checkpoints and `BIC1` protects JS/AST/source-map payloads at rest. Encryption
does not sanitize output. Artifact metadata is the separately bounded, redacted plaintext contract
described above. Report HEAD authentication does not encrypt report content. Persisted report JSON
remains a separate, sanitized-but-plaintext
contract, and JSON/HTML/SARIF plus public/privileged
MCP still apply their own allowlists, masking, and redaction. Conversely,
redaction does not make checkpoint/artifact-payload encryption optional. Stop every
BundleInspector and MCP process before moving or rotating any domain, and
restore each key only with the exact state it protects; never copy one domain's
key into another domain's filename.

For a canonical generation-aware report containing `SECRET` findings, the
report commit path stores raw-free `SourceRedactionAuthorityV2` under the
excluded internal `source_redaction_authority` field and authenticates it with
the exact `.report-head-key` commit context. V2 contains no credential and no
SHA-256 of the raw credential. It carries bounded non-secret subject/asset
identity and ordered, multiplicity-preserving recipes whose
`utf8_identity_v1`, `js_string_escape_v1`, and `js_template_escape_v1`
segments map complete decoded-value coverage to normalized-UTF-8 artifact
bytes. Domain-separated keyed pattern, recipe, subject, asset, and outer
authentication values bind the report/job, exact content hash and size,
decode profile, recipe order, and segment modes.

An authenticated report read validates that internal field. Recovery reopens
the exact content family, replays and authenticates every recipe, and produces
only request-local replacements plus canonical merged protected intervals
keyed by normalized content hash. It never writes a recovered raw value to a
report, audit log, disclosure/collaboration journal, public MCP result, or
privileged DTO. A missing family, malformed/tampered/ambiguous recipe,
unsupported mode, budget overflow, content mismatch, or unrecoverable
artifact makes privileged source unavailable before provider/ledger effects
while the ordinary sanitized report remains readable. Sidecar-free legacy
reports cannot claim v2 authority.

Security remediation status is **REMEDIATED in the current repository
implementation and repository-tested within the named matrices**. The former
`VAL-039` **percent-encoded partial-slice** and
**form-urlencoded plus full-slice** paths are covered by bounded
transform-aware decoding with original-byte provenance, protected-interval
masking, exact/+1 work limits, and final fixed-point output closure. There is
no setting that disables or weakens this closure.

Generationless direct/custom compatibility has no authenticated recipe plane.
It denies source before anchor resolution, provider read, reservation, or
commit for actual RuleEngine `static_composed=true`, a present ill-typed
`static_composed` value, or an exact/subclass v2 authority that cannot be
recovered there. Missing/`false` remains compatible only for legacy contiguous
raw secrets and verified single cooked literals. Custom integrations must
fail closed for composed or ambiguous provenance.

Canonical persisted assets retain deterministic full discovery provenance for
static, manifest, and manifest-only attribution. Public MCP emits a sanitized
summary; privileged analysis-v7 emits only a closed bounded redacted
projection with explicit availability/truncation. The internal source
authority and raw stored paths, headers, and credentials are not MCP fields.
Dashboard copies use finding-aware decoded provenance to sanitize cooked
JavaScript, static concatenation, template, repeated/reversed, and
noncontiguous composition evidence. The dashboard remains one self-contained
`file://` artifact; 32 MiB is telemetry only and never starts a server.

The maintained operational pipeline gate is repository-tested PASS for the same
53 committed cases: 2,765 adjudicated predictions plus 383 unadjudicated
findings, 3,148 total findings, shard counts 1,228 / 780 / 537 / 603, four
shards x two discovery orders, and eight local plus eight real-loopback remote
persisted reports. All 16 lanes completed in 190.38 seconds with direct/local/remote semantic
SHA-256 `e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717`.
The 383 are outside the labeled FP/FN denominator and do not support a precision/recall percentage.
The PASS checks finding/provenance/completeness/correlation-quality
parity, discovery, authenticated repeated persistence, sanitized `Report`
payload equality, and trusted `dashboard_join_context` structure. It does not
execute `PublicReportProjector`, `PrivilegedAnalysisProjector`, or
`DashboardReporter`; dashboard/public/privileged MCP behavior is covered by
separate synthetic/contract tests. This is not a 53-case dashboard/MCP
end-to-end certificate, and it does not certify all emitted findings as
zero-FP. It uses `use_headless=False`; its pytest node is always selected by the
complete pytest suite and CI branch-coverage command. The `no_cover` marker
pauses coverage tracing only for the wall-clock-sensitive call phase and does
not skip the test, so that call path does not contribute to the aggregate
coverage percentage. The gate does not certify headless Chromium, the public
Internet, an external target, Claude Desktop, Burp, production model quality,
or universal precision.

### Privileged MCP Startup Configuration

The public `bundleInspector-mcp` contract above remains exactly three tools
and one job resource template. Privileged evidence access is a separate,
default-off local stdio entry point:

```text
bundleInspector-mcp-privileged --config <signed-config.json> \
  --config-key <dedicated-32-byte-key> --transport stdio
```

Both paths are mandatory. They may instead be supplied through
`BUNDLEINSPECTOR_PRIVILEGED_CONFIG` and
`BUNDLEINSPECTOR_PRIVILEGED_CONFIG_KEY`. Omitting either value refuses
startup. The dedicated key is not `cache_dir/.public-view-key` and must not be
shared with the public MCP projection.

Create the key and sign a closed payload with the installed helper:

```text
bundleInspector-mcp-config init-key --key <dedicated-32-byte-key>
bundleInspector-mcp-config sign --key <dedicated-32-byte-key> \
  --input <payload.json> --output <signed-config.json>
```

The signing command validates and materializes the payload before signing it.
For every exact `report_id`, it loads the owner-authorized authenticated report
HEAD snapshot and derives, then overwrites, `dashboard_analysis_ref` and
`expected_analysis_revision`; the collaboration binding receives the identical
commitments. The signed envelope and key must be private, regular, non-link files. On POSIX their mode
must be owner-only. Replacing the key invalidates privileged opaque IDs and
prevents existing sealed sidecars from being opened; key rotation therefore
requires an explicit migration rather than deletion and recreation.
The envelope is authenticated but not encrypted. Do not place credentials,
bearer values, secret query values, or other confidential material in the
startup payload; protect the config path with the same OS access boundary as
the key.

The payload is separate from the normal `Config` model and has this closed
top-level shape:

| Field | Required | Contract |
|---|---:|---|
| `schema_version` | yes | Exact literal `bundleinspector.privileged-startup/v2`. Schema v1 is rejected with `startup payload schema v1 is unsupported; re-sign the profile using v2` |
| `cache_dir` | yes | Absolute path to the same persistent cache as the selected analyses |
| `passive` | yes | Passive grant plus its exact ordered analysis bindings |
| `collaboration` | no | Separate collaboration grant and a subset of the passive bindings |

Both `passive` and optional `collaboration` contain `grant` and `analyses`.
A grant has these fields:

| Field | Contract |
|---|---|
| `principal_id` | Protected bounded principal token; both tiers must use the same value |
| `tier` | `passive-privileged` or, only in the collaboration block, `collaboration-privileged` |
| `analysis_ids` | Non-empty ordered list exactly equal to the block's `analyses[*].raw_key` sequence |
| `permitted_tools` | Non-empty unique subset of that tier's tool allowlist |
| `expiry_epoch_seconds` | Future non-negative exact safe integer; collaboration cannot outlive passive |
| `nonce` | Protected bounded nonce token |
| `policy_revision` | Protected bounded policy-revision token |

A passive analysis binding contains:

| Field | Contract |
|---|---|
| `raw_key` | Portable cache job identifier; never exposed to the model |
| `report_id` | Optional portable exact report identifier. A value pins every load to that identity. `null` carries no snapshot commitments and is a nonselectable compatibility row, not a moving latest-report deep-access selector |
| `dashboard_analysis_ref` | Schema-v2 derived commitment. For an exact report, the signer overwrites caller input with the owner-authorized persisted report reference; `null` when `report_id` is `null` |
| `expected_analysis_revision` | Schema-v2 derived commitment. For an exact report, the signer overwrites caller input with the authenticated semantic revision; `null` when `report_id` is `null` |
| `analysis_kind` | Required `remote` or `local`; never inferred from a URL |

Exact `report_id` binding is required for selectable deep access. Missing,
substituted, ownerless, HEAD-less legacy, or commitment-mismatched reports are
unavailable rather than falling forward. A same-ID semantic overwrite changes
the authenticated revision and remains unavailable until the profile is
re-signed. Collaboration must copy the passive report/ref/revision commitments
exactly; the caller cannot authorize them by supplying different values.
Every collaboration analysis must exactly match an existing passive
`raw_key + report_id + analysis_kind` tuple and adds:

| Field | Contract |
|---|---|
| `scope_claim_ref` | Protected non-authorizing scope reference |
| `scope_claim_revision` | Protected scope revision |
| `allowed_producer_modes` | Unique canonical list containing `passive_observation`, `a1_manual`, or both; default is passive only |
| `local_target_mappings` | Local-only protected mapping intents; remote analyses must leave this empty |

Each local target mapping contains `selector`, `target_url`,
`canonical_target_ref`, `observation_mode`, `issued_at`, and `expires_at`.
`selector` must contain exactly one of `raw_asset_id` or a lowercase 64-hex
`content_hash`. A content hash must resolve to exactly one current report
asset. `target_url` must be a canonical `http` or `https` URL with lowercase
ASCII authority, normalized path/query names, and no userinfo or fragment.
`observation_mode` is `passive_observation` or `a1_manual`, must be allowed by
the analysis, and the active time window cannot outlive the collaboration
grant.

The mapping is authenticated intent, not a trusted result. It cannot contain
or choose mapping, analysis, asset, entity, source, transform, material,
verification, or authority revisions. The service derives those values from
the exact current report and the protected runtime key. A local selector that
is missing, ambiguous, stale, or inconsistent fails closed.

The privileged server registers 13 base tool definitions: `get_capabilities`
plus twelve passive tools. The passive grant controls the usable passive
subset:

`list_authorized_analyses`, `get_analysis_manifest`, `query_findings`,
`get_finding_context`, `get_completeness`, `plan_source_disclosure`,
`get_source_slice`, `cancel_source_disclosure_plan`, `get_provenance`,
`get_correlation_neighborhood`, `get_request_contract`, and `get_flow_path`.

`query_findings` filters `is_noise`, `confirmed`, and
`likely_false_positive` as exact booleans. Severity/risk filters and sorting
use effective operational values while summaries retain raw values. The
service has its own prepared, redacted immutable-byte weighted LRU with the
same 32-entry, 100,000-row, and 64 MiB logical ceilings as the public cache.
Authenticated HEAD checks bracket preparation; admission is atomic, semantic
revision changes stale cursors, cold restart can rebuild an unchanged snapshot
once, and the genuine HEAD-less legacy compatibility path is uncached.

Privileged replacement-index construction reuses the public semantic variants
and compatible-mask rule under fixed 4,096-pattern/16-KiB logical work hard
ceilings. A crossing fails with the fixed non-reflective privileged projection
error instead of dropping a matcher pattern. Known-secret replacement receives
each scalar field's forward output ceiling. Source-slice replacement receives
the candidate `max_utf8_bytes` ceiling before the final UTF-8 clip, whose `...`
marker remains inside the ceiling. These are deterministic work/output bounds,
not matcher/container heap or process-RSS guarantees.

Analysis manifests derive runtime-observation availability from
`runtime-observation-marker-v2` and evidence version 2 as `available`,
`truncated`, `not_collected`, or `unavailable`, not from `analysis_kind`.
Malformed/unsupported/integrity-invalid telemetry reports
`collector_telemetry_invalid`; request/WebSocket retention overflow reports
`headless_runtime_observation_limit` and remains partial. `request_blocked`
means attempted but not dispatched. HTTP evidence distinguishes
`response_absent`, authentication outcomes, redirects, client/server errors,
and success; WebSocket evidence distinguishes request sent, handshake
confirmed, frames, and socket error. The observed request count is
response-observed HTTP(S)-only; the privileged manifest exposes neither count
nor URL. `get_completeness`
preserves stable typed reason codes and the same closed loss telemetry
described for the public projection.
Availability registries are exact and closed: `available` rows have no reason,
while every reduced state carries a stable non-empty reason. Collaboration
disabled uses `collaboration_tier_not_enabled`; enabled with no journal
evidence uses `collaboration_evidence_not_collected` and remains navigable
through `get_collaboration_manifest` / `query_validation_evidence`.
Unprovisioned source disclosure uses `source_disclosure_not_provisioned`;
provisioned but unresolvable source uses `source_artifact_unavailable`.
The schema vocabulary is closed across `ReasonCode`, `AnalysisStage`,
`CompletenessIssueCode`, `CappedPassName`, `NeighborhoodEdgeType`, and
`ProvenanceKind`. Neighborhood edges are exactly `same_file`, `import`,
`call_chain`, `config`, `env`, `runtime`, or `taint`; kind-specific provenance
attributes and missing-reason values are closed as well. Unknown,
cross-component, duplicate, or noncanonical substitutions fail closed.

| `NeighborhoodEdgeType` | Exact `reasoning` |
|---|---|
| `same_file` | `findings located in the same asset` |
| `import` | `connected by an import relationship` |
| `call_chain` | `connected by a call chain` |
| `config` | `share a configuration reference` |
| `env` | `share an environment branch` |
| `runtime` | `loaded in the same runtime context` |
| `taint` | `connected by a taint data-flow` |

The public tools use the direct public-v4 DTO response shape described above. Privileged tool calls
instead return canonical-equivalent JSON text and `structuredContent` under a
closed, tool-specific `mcp-ai-1` success or `mcp-ai-error-1` error envelope;
the static capabilities resource remains a direct document. The capability
document advertises `mcp-ai-analysis-7` (analysis-v7), `passive-privileged.v7`, and
collaboration-v2 data-contract families. Analysis-v7 projects persisted parser backends, closed
correlation-quality telemetry, truthful aggregate provenance availability, and
tag cardinality/loss while filtering the complete canonical tag set. Its runtime feature exposes a
closed state/reason pair but not public-v4's `observed_request_count`; absence is not a count.
Request-contract structural header/query/body names use name-aware sanitization: ordinary names
retain their typed slot, but detected secrets embedded in names are masked before projection. Every
material analysis claim has a typed `EvidenceRef`
bound to the exact analysis/projection revisions and a scoped evidence digest,
with optional finding, asset, coordinate-space, and span subjects. It is a
non-authorizing inline citation, not a separate resolver or access handle.
Every nested output string value and mapping key must be a credential- and
local-path-redaction fixed point before that envelope is emitted. Only the
approved `get_source_slice.text` path may retain a deliberately disclosed
local path, and it remains subject to credential redaction. The path classifier
preserves complete HTTP(S) and protocol-relative URLs atomically. Replayable-HTTP
canonicalization may remove query/fragment components, while client-route inventory preserves
`?/#` route identity. Ambiguous generic-scheme `abcD:/...` forms and case-insensitive macOS
`/users/...` aliases that collide with valid routes are explicit precision residuals.
Canonical tool data is preflighted at 128 KiB before host result construction.
The complete host-visible `CallToolResult`, including canonical text plus
`structuredContent`, has a 256 KiB hard limit and fails closed rather than
truncating. Capability negotiation exposes
`PRIVILEGED_EFFECTIVE_LIMITS.combined_read_payload_bytes` with both default
and hard maximum equal to `262144`.
The capability document contract is closed `mcp-ai-capabilities-2` only, with
no v1 selector, fallback, or dual serve. Its public/future profile sets
`source_artifact_plaintext_bytes_max`,
`source_authority_aggregate_scan_bytes_max`, and
`normalized_source_lines_max` to `null`, while the normative disclosure
profile exposes candidates 20/20, a never-full 10%/64 KiB default and
20%/256 KiB hard budget, outstanding plans 1/4, and TTL 30/60 seconds. The
budget objects explicitly set `percentage_rounding` to `floor` and
`combination` to `minimum`. The
privileged profile exposes the enforced 67,108,864-byte per-artifact limit,
67,108,864-byte aggregate authority-scan limit, 1,000,000-line limit,
candidates 20/20, never-full 10%/64 KiB default=hard budget, one plan, and
30-second default=hard TTL.

`PERF-003: NOT_MET` remains a formal `G2`/`G8` release blocker. The current
whole-envelope AES-GCM reader and full line index do not satisfy the 100 MiB
artifact, bounded-range 16 KiB read, and <=32 MiB additional-RSS oracle.
Raising the 64 MiB constant is not a substitute for authenticated chunk/range
storage, an authenticated index, a range provider, and measured read/RSS gates.
Authorized analyses, findings, completeness, provenance, graph,
request-contract union, flow, handoff history, validation evidence, and
feedback expose exact totals with signed cursors bound to selector/filter,
principal/policy, revisions, and the relevant limit/budget. A truncated source
slice is deliberately non-pageable. Request-contract source/policy loss is
also not pageable: `names_truncated`, `body.fields_truncated`, and
`notes_truncated` leave the page cursor unchanged. At most the first 100 raw
notes are inspected and retained. A count-limited truncated page must exactly
fill its requested capacity, including continuations. The byte-aware
`query_findings`, `get_completeness`, `get_provenance`,
`get_correlation_neighborhood`, `get_request_contract`,
`get_collaboration_manifest`, `query_validation_evidence`, and
`get_feedback_overlay` producers instead select the deterministic largest final
DTO prefix at or below 96 KiB. When byte limiting leaves undisclosed rows and
underfills the requested count, that truncated prefix is valid only with an
advancing signed cursor and canonical data from 64 through 96 KiB. Terminal and
count-filled pages may be smaller. Graph cursors advance by the actual node-first
then edge prefix. Initial page truncation must agree with the exact total, and a
nonempty initial flow page starts at order zero.
Request field selectors contain at most 200 unique bounded names and match the
exact redacted projected name before the 200 combined header/query-name and 50
body-field source caps. Unfiltered cap loss, detector-provided upstream loss,
and first-100-note loss are independent; upstream `notes_truncated=true` is
preserved even if the currently visible notes do not exceed the local cap.
Malformed non-list `notes` are not traversed; they canonicalize to one empty/
invalid fact for both projection and revision material, so their hidden
contents cannot create unbounded work or revision churn.
They independently report
`REQUEST_CONTRACT_NAME_LIMIT`, `REQUEST_CONTRACT_SOURCE_LIMIT`, and
`REQUEST_CONTRACT_NOTE_LIMIT`; any source-loss fact makes the outer total unknown with
`REQUEST_CONTRACT_SOURCE_EXTENT_NOT_COMPUTED`.

The non-pageable analysis manifest bounds each rule identity to 1-100
characters and returns at most 1,000 sorted unique identities. It reports the
exact `rule_identities_total` and consistent `rule_identities_truncated` flag;
the returned prefix may be shorter than 1,000 to keep the final manifest within
the 96 KiB producer target.

Source access is anchor-mediated and non-pageable. Finding context mints a
v4 `BISA4` fresh-nonce AES-GCM token whose encrypted payload binds the passive
principal/policy, raw job scope, authority-bound analysis/projection revisions,
normalized-hash content family, authenticated asset byte size, keyed source
revision, finding, line, and the optional opaque asset reference issued by
finding context. The raw job, artifact hash, size, and payload are never
readable from the token.
Only `BISA4` is accepted; legacy AEAD `BISA3`, the former transparent
JSON-plus-HMAC anchor format, wrong-key anchors, and anchors from another
principal/policy/revision fail closed. Keeping the same privileged startup key
preserves anchor authentication across process restart; rotating that key
intentionally invalidates every outstanding anchor.

On a production generation-aware loader, any report with a `SECRET` finding
must have a valid authenticated source authority. Reports with no secret
finding use the explicit `not_required` revision state. Unavailable, tampered,
incomplete, or ambiguous authority prevents anchor issuance and rejects stale
anchors/plans before ledger reservation or commit. Authority state is part of
the analysis revision, so removal or authentication drift also changes the
projection and invalidates the bound source revision.

The finding must resolve to exactly one report asset using the exact
`(evidence.file_url, evidence.file_hash)` =
`(asset.url, asset.content_hash)` pair. Source then uses that asset's
`normalized_hash` when present, otherwise `content_hash`, and its authenticated
byte size. Zero or duplicate asset matches fail closed.

The production artifact gateway reads only one existing exact-job
`artifacts/js/<normalized-hash>.js` entry. It does not initialize or migrate
the artifact store, follow plaintext metadata, or search another authorized
job. The reader accepts only the exact `BIC1` magic + nonce + AEAD-tag +
expected-plaintext-size envelope within the 64 MiB source limit, authenticates
AES-GCM using the file identity, verifies decrypted length, and checks SHA-256.
Missing keys/files, unsafe directories, size drift, envelope/tag tamper, wrong
hash, metadata redirect, and cross-job aliasing all become the same
non-reflective source-unavailable result.

In `plan_source_disclosure` and `get_source_slice`, the last artifact-provider
await is followed immediately by a fresh authorization and report snapshot
check before the synchronous ledger reservation or commit. The service
rechecks grant expiry, requires canonical finalization, compares the exact
storage generation when supported, and recomputes the full authority-bound
`AnalysisRef`; any change leaves plan reservation or slice commit state
untouched. The current Phase-B matrix covers this boundary in 39 cases.

Authority and source slicing share one strict, 1,000,000-line
`normalized_utf8` byte-coordinate implementation. CRLF counts as one line
terminator; lone CR, LF, U+2028, and U+2029 each advance one line. Invalid
UTF-8, an out-of-range line, or a byte cap ending inside a two-, three-, or
four-byte scalar fails before ledger mutation.

`plan_source_disclosure` accepts 1-20 unique anchors and optional bounded
safe-token purpose codes. Admission is all-or-nothing per anchor, overlap is
charged once, and exact idempotency binds anchors, clamped line context,
per-anchor byte cap, purpose, and TTL. Plan IDs are CSPRNG-backed opaque
identities. Across a plan response, distinct accepted plus rejected anchors
remain within 1-20 and output item count cannot exceed distinct accepted
anchors; an accepted anchor may repeat only as a reference across legitimate
overlap-partition items. The raw reserved interval and the serialized redacted text are
each independently capped at 16,384 UTF-8 bytes. Post-redaction clipping sets
the slice truncation flag while coordinates and durable accounting continue
to describe the raw interval. The returned scoped digest is a
domain-separated keyed token, not a public source hash.
The returned slice `EvidenceRef` repeats the exact digest, finding, optional
asset, coordinate space, and raw byte span. Exact replay and same-key restart
preserve this subject; tampering and asset/finding tuple drift fail before
disclosure. Direct engine use without an asset retains `asset_ref=null`.
Each candidate's `max_utf8_bytes` caps both its raw interval and its
post-redaction UTF-8 result; a merged item uses the minimum cap of every
contributing candidate. JSON Schema independently limits `text` to 16,384
characters, while the served runtime limits its UTF-8 encoding to 16,384
bytes. Rejected anchors use exactly `INVALID_SPAN`, `PER_CALL_LIMIT`, or
`BUDGET_EXCEEDED`.

For immutable asset size `N`, the exact shipped default family budget is
`max(0, min(64 KiB, N//10, N-1))`. The DTO contract additionally recognizes
the separately gated hard profile `max(0, min(256 KiB, N//5, N-1))`; the
shipped server emits only the default profile. A nonempty asset's budget is
therefore always smaller than its complete byte size.

Plan `reserved_bytes` is the unique union of that plan's currently
uncommitted item intervals. It can overlap global committed bytes or another
live plan, so it is not an additive or marginal global charge.
`remaining_bytes` is the authoritative global remainder after all committed
and live-reserved intervals for the principal/content family are unioned.
Cancellation accounting is plan-local as well:
`released_uncommitted_bytes` is not necessarily a global charge decrease, and
`retained_committed_bytes` is not the family's global committed total.

Transient active/cancel replay identities are bounded and retained only
through the original plan expiry (maximum 60 seconds). Expiry and cancellation
release uncommitted reservations; committed unique-byte budget state remains
in the sealed disclosure sidecar and survives restart. No source continuation
cursor or caller-selected byte offset is available.
Cancel replay is bound to the original plan and exact idempotency key by a
dedicated keyed digest; changing the key fails closed. The disclosure ledger
holds one nonblocking process-lifetime exclusive sibling `.lease`. Windows
uses `msvcrt.locking`; POSIX uses `flock`. Same-process and subprocess
contention, fork-child reuse, unsupported Windows remote/unknown storage, and
WSL `9p`/`drvfs` shared paths fail closed. Native local Windows and native
POSIX/WSL filesystems are supported; explicit close or process exit releases
the OS-held lease. Missing, ambiguous, or oversized WSL mount metadata also
fails closed.

When the optional collaboration block is present, it adds six separately
grant-gated definitions:

`create_validation_handoff`, `get_collaboration_manifest`,
`append_validation_evidence`, `query_validation_evidence`,
`append_feedback_assessment`, and `get_feedback_overlay`.
The fully registered privileged process therefore has 19 definitions:
13 base tools including negotiation plus these six collaboration tools.

The installed-wheel privileged smoke verifies default-off fail-closed startup,
exactly 19 nonduplicate registration and capability names, and the representative
read-only chain `get_capabilities` -> `list_authorized_analyses` ->
`get_analysis_manifest` -> `get_collaboration_manifest`, including
text/structured parity and protected-data absence. Exhaustive behavior for all
19 handlers is owned by a separate source-level contract matrix; this installed
smoke deliberately does not call every definition.

The dedicated config key derives five non-interchangeable runtime keys:
projector, source-anchor, disclosure-ledger, audit-journal, and collaboration.
Projector/source keys bind the principal and passive policy; collaboration
binds the principal and collaboration policy; disclosure/audit keys bind the
principal so their security state survives policy revisions.
The source-anchor key is internally domain-separated again for AEAD anchor
encryption, keyed source revisions, and scoped slice digests. These derived
values are not interchangeable, and neither the anchor ciphertext nor the
scoped digest is a backup for the startup key.

The served runtime keeps three protected, atomic, AES-GCM-sealed sidecar
families below `cache_dir/privileged/`:

- the privileged read/write audit hash chain;
- the committed unique-byte source-disclosure budget;
- optional append-only collaboration handoffs, observations, and feedback.

Corrupt, modified, wrong-key, or structurally inconsistent sidecars fail
closed. They survive normal restart and atomic-write interruption. They do
not have an independent monotonic checkpoint outside the ciphertext:
replacing a sidecar with an older, otherwise valid sealed ciphertext is not
detectable against a filesystem-level rollback attacker. Such resistance
requires an external trusted anchor and is not implemented.

Dashboard `ai_analysis_ref` and `ai_finding_ref` values are persisted,
CSPRNG-generated identity-only joins provisioned only after an owned canonical
final report commit succeeds. Persistence failures and ownerless outputs remain
presentation-only and have no joins. They are absent for legacy, stale,
foreign, or presentation-only reports, and no raw-ID-derived fallback exists.
They contain no path, credential, grant, or bearer authority. Reissue changes
the keyed analysis/projection revision and invalidates earlier cursors. They
can narrow an already authorized privileged listing/query, but cannot reveal
an ungranted analysis, mint a grant, approve a target, or raise evidence
  assurance. The two JSON islands in each self-contained HTML are a canonical
  sanitized-report island and a derived view-model island with identical unkeyed
  SHA-256 content binding. The browser recomputes it before rendering and detects
  a missing binding, a mixed pair, or one-sided corruption. This is consistency
  detection, not a signature, authenticity proof, or tamper-proof boundary; a
  coordinated rewrite of both islands and their binding is not detected. Remote
  `scan` and local `analyze` render the same finalized
report used for persistence. Presentation-only `convert` clears any supplied
report/finding join context and never provisions a new one. Dashboard
search/facet state is browser-local, is not sent to MCP, and report size never
auto-starts either stdio server.

### Privileged Burp Collaboration Boundary

BundleInspector does not call Burp MCP or the application target. It creates a
vendor-neutral, non-authorizing handoff; a multi-MCP host may call an
independently registered Burp MCP and then submit bounded observations back
to BundleInspector. The collaboration service itself performs no network or
process I/O and never mutates canonical scanner findings.

Handoff, evidence-append, and feedback-append writes preflight their exact
typed result inside the locked journal update. A result above the 96 KiB
producer target returns `BUDGET_EXCEEDED` before journal mutation; callers must
reduce the subject or observation batch. Collaboration read pages use the same
64-through-96-KiB byte-aware continuation contract as passive pages.

The audit write intent precedes a collaboration mutation, but the post-commit
audit-success append is a separate sealed-sidecar transaction. If that append
fails, the idempotent journal mutation may already be durable while the tool
reports an error. Full journal/audit success atomicity requires a durable
outbox or shared transaction and is not claimed by the current implementation.

Both passive-history observations and user-confirmed A1 manual observations
are stored as `caller_asserted_unverified` with
`comparison_unavailable`. A caller cannot promote either value to attested
evidence or a same-source comparison. Compatibility with the user's exact
registered Burp MCP, execution against an authorized real target, and the A2
coordinator/executor attestation path are not implied by repository mocks.
The deterministic BundleInspector contracts and mock host-mediated local/remote
round trips are implemented and repository-tested. The A2 active tier is
disabled and unimplemented. A real installed Burp MCP, its live tool schemas,
Claude Desktop behavior, and an authorized live target remain `NOT_ASSESSED`
until the external certification gate runs.

Filesystem-backed job, report, and finding identifiers use the same portable
component rule. Final symlink/reparse, nonregular, and multi-link entries are
rejected, but the runtime does not claim to defeat an attacker who can
concurrently replace a writable ancestor.

Atomic persistent-file operations map names onto exactly 64 sibling
`.bundleinspector-lock-00` through `.bundleinspector-lock-3f` shards. Never
delete lock files while a process may be running. Legacy per-payload lock files
are not removed automatically.

Before an offline cache upgrade, stop every BundleInspector/MCP process, back
up the cache, and inventory immediate job names plus report/finding stems by
`casefold()`. Resolve case-only collisions before renaming entries to portable
lowercase form. Only after confirming no old process remains may reviewed
legacy lock cleanup occur; the runtime never guesses which colliding entry
should win.
