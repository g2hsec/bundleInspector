# BundleInspector Current Implementation Checklist

This is a current-state checklist for version `0.1.0`, not a historical changelog. No
methodologically comparable controlled pre-change baseline exists from which to claim an exact
before/after improvement. A checked item means that the capability exists in the current
implementation and is covered by an executable contract; it does not mean that static analysis is
complete for every JavaScript program.

## Runtime and Entry Points

- [x] Package metadata supports CPython 3.10 through 3.13 (`>=3.10,<3.14`).
- [x] `bundleInspector scan` performs scoped remote collection and analysis.
- [x] `bundleInspector analyze` performs local file/directory/glob analysis without target-network
  traffic.
- [x] `bundleInspector convert` converts BundleInspector JSON/HTML reports, and `version` reports the
  package version.
- [x] JSON, self-contained HTML, and SARIF reports are supported; wordlist, attack-chain, and API-map
  views are available from the CLI.
- [x] Playwright is a runtime dependency, while the Chromium binary and host libraries are separate
  prerequisites for headless collection.
- [x] PyYAML and the JavaScript/TypeScript Tree-sitter grammars are direct runtime dependencies.
  Node.js/Acorn remains an optional parser path.

## Analysis Pipeline

| Area | Current implemented contract | Status |
|---|---|---|
| Collection | Static HTML, optional headless rendering, build-manifest probing, multipage discovery, bounded fixed-point asset expansion, source maps, and virtual/inline sources; attempted, blocked, dispatched, and response-observed request states remain distinct | Implemented |
| Network boundary | Seed, redirect, manifest, asset, and source-map requests are scope/SSRF checked; redirects and response sizes are bounded; credentials are origin-bound | Implemented |
| Evidence | The raw content-hash artifact is retained; eligible plain JS may use a literal-preserving beautified derivative as the parse/analyze input, while TS/JSX-shaped or literal-losing candidates stay raw-equivalent; findings preserve normalized and available original source locations | Implemented |
| Parser | Language hints route JS/JSX/TS/TSX to the matching structural backend; incomplete parsing is retried or explicitly reported as partial/degraded | Implemented |
| Completeness | Terminal collection loss and deterministic caps become typed `AnalysisCompleteness` issues with exact discovered/retained/dropped and resumable-frontier telemetry; resume/source loss and exact or lower-bound/unknown graph truncation cannot become a clean zero | Implemented |
| Detectors | Provenance-aware endpoints/request contracts, credential secrets, separate public configuration with 11 provider subtypes, host-shaped domains, flags, precise debug surfaces, four-kind client-route inventory including bounded unused enum/catalog recovery, typed modern DOM/code sinks, evidence-backed uploads, verified GraphQL/WebSocket, and observation-safe runtime/dormant surface | Implemented |
| Flow | Reachability-, binding/member/alias-, receiver-, and context-aware taint tracks DOM/current-target, URL parameter, FileReader, fetch/XHR/axios sources, supported decode transforms, exact Map keys, and exact sanitizer provenance; source-ordered Axios/XHR lifecycle and single evaluation of side-effectful receivers/computed keys are enforced, while supported Axios/XHR/typed-receiver shadows, invalid order, killed provenance, and unknown receivers abstain | Implemented with disclosed semantic limits |
| Runtime evidence | `runtime-observation-marker-v2` / evidence v2 distinguishes invalid telemetry from bounded truncation, blocked from dispatched/response-observed HTTP requests, HTTP outcome classes, and WebSocket request/handshake/frame/error states; remote and local outcomes persist in the canonical report | Implemented |
| Correlation | Canonical exact import/re-export/dynamic/runtime identities, directional edges, deterministic clustering, partition-fair work caps, and exact/lower-bound/unknown cap telemetry | Implemented |
| Risk and triage | Raw evidence-sensitive risk is preserved; canonical effective severity/risk handles confirmed precedence, third-party/likely-FP noise, and bounded low-confidence demotion consistently across console, reports, SARIF, and MCP | Implemented |
| Resume | Remote and local stages publish full-state checkpoints at completed work counts `1, 2, 4, ...` plus one ordinary terminal residual snapshot. Real-writer-only state is acknowledged after awaited durable success; exact write/oversize failure preserves the prior generation with no acknowledgement, ordinary item failure reaches the terminal snapshot, and hard process death flushes nothing so the suffix replays. This is only an `O(N log N)` serialization-work upper bound, not a speedup, `O(N)`, or unlimited-scale claim. A content/config signature invalidates stale state; missing ASTs reparse from retained source, and missing AST+source records `resume_parse_source_missing` as partial | Implemented |
| Checkpoint/report aggregate | Checkpoint schema v2 stores authenticated bodies externally and keeps only a closed `JSReferenceBodyRef v1` `body_ref`; checkpoint schema v1 remains readable with raw `captured_content`/`inline_content`, while v1 rejects descriptors and v2 rejects raw bodies. Body plaintext, complete authenticated checkpoint envelope, and complete serialized persisted report limits are independent 64 MiB (67,108,864-byte) admissions. Non-body findings/provenance/line maps/source maps/stage state/report data remain materialized with no sharding or silent truncation. A 4,097-finding envelope can remain valid because 4,096 limits source-disclosure authority construction only, not finding/report/dashboard/MCP count | Implemented with explicit fail-closed scale boundary |
| Custom rules | Strict YAML/JSON regex, AST-pattern, and semantic matchers with bounded regex execution, captures, scopes, inheritance, and shipped pack support | Implemented |

`CONFIRMED` is a scanner evidence class, not exploit proof. Decode propagation and bounded
direct/member/constant-alias `atob` recovery are tracked for provider credentials, HTTP endpoint
literals, and computed sink keys. Encoded-origin findings retain only safe transform/source tags
through MCP, not decoded plaintext or reconstruction material. The reproduced locally shadowed
`location` case now abstains. Dynamic/encrypted/unsupported transforms, runtime-only behavior, and
bounded analysis caps remain explicit residuals.

## Security, Persistence, and Output

- [x] State-changing requests induced by headless exploration are blocked unless an explicit
  confirmation handler approves them; the guard remains armed for the page lifetime, and a blocked
  attempt is safety telemetry rather than dispatched or response-observed endpoint evidence.
- [x] Authentication inputs reject control-character injection at construction, assignment, and
  transport preparation after mutable-map changes; persisted configuration, checkpoints, reports,
  logs, and public projections use credential-aware redaction.
- [x] Secret masking is applied across JSON, HTML, SARIF, snippets, and metadata. A visible-character
  count of zero produces no secret suffix.
- [x] Job/report/finding identities use portable path components. Storage rejects linked, reparse,
  non-regular, and multi-link payloads where the platform exposes those properties.
- [x] Persistent writes use atomic publication, bounded 64-shard sibling locks, ownership records,
  and terminal unsafe-path/commit errors rather than silently continuing.
- [x] Current report writes publish payload, authenticated exact-report HEAD, then authenticated
  latest-report HEAD under one transaction lock. Reads authenticate HEADs, enforce a 64 MiB
  pre-parse bound, and verify length/digest/identity. Orphaned HEADs without the exact per-job
  `.report-head-key` fail hard; genuine sidecar-free legacy reports remain bounded compatibility
  reads with no authenticated generation.
- [x] Checkpoint oversize/storage failure propagates exactly without durable acknowledgement and
  preserves the prior checkpoint generation. Report serialization/storage failure returns a partial
  presentation-only artifact with retryable `report_persistence_failed`, no dashboard/MCP join
  references or new canonical/exact report, and unchanged prior payload, exact/latest HEADs,
  report-key state, membership, and latest selection.
- [x] The five stored top-level key domains are per-job `.checkpoint-key`, per-artifact-root
  `.artifact-key`, per-job `.report-head-key`, cache-root `.public-view-key`, and the separately
  supplied privileged `--config-key`. The five runtime keys derived from the startup key are internal
  subkeys, not additional stored domains.
- [x] `BIC1` AES-GCM with path-name AAD protects JS/AST/source-map payloads only. Asset metadata is
  not `BIC1`-encrypted or authenticated; it is `redact_tree`-sanitized plaintext JSON. Writable
  payload and metadata access shares the per-root `.artifact-key` generation lease. Metadata reads
  have an 8 MiB (8,388,608-byte) bound plus model validation and writes use the same symmetric
  read/write admission; metadata is excluded from encrypted-entry migration/preflight. The exact
  limit is accepted and `+1` raises `ValueError` before any target write. The artifact root remains
  a private local trust boundary.
- [x] **Artifact recovery and lease boundary.** JS/canonical-AST/source-map plaintext writes and
  reads are symmetric at the 67,108,864-byte limit; sealed readers allow the exact size plus the
  32-byte `BIC1` envelope overhead. The exact limit is accepted; `+1` raises `ValueError` with no
  target. Missing-key empty/fully valid legacy plaintext state may create a key after bounded
  validation and migrate, whereas an unverified sealed, invalid, oversized, or unsafe candidate
  raises `ArtifactKeyUnavailableError` with no key or payload mutation. Under an existing key,
  invalid existing entries stay isolated and unchanged; known-plaintext recapture repairs only its
  requested same-SHA path. Portable aliases raise `ArtifactPathAliasError`, deep JSON
  `RecursionError` becomes `ValueError`, and live writable access rereads the exact 32-byte key and
  applies `compare_digest`. The single `.artifact-key` generation lease serializes writable stores,
  cleanup, and writable reads; a real subprocess proves contention/release/commit/readback. Pre-set
  cancellation raises `AtomicRepairCancelledError` before lease entry, but post-check cancellation
  cannot interrupt an already-blocked OS file-lock call. `ExistingArtifactReader` is mutation-free
  and outside the lease. The 3,227,780-byte TypeScript replay produces a 68,141,120-byte canonical
  AST and returns retryable `ast_persistence_failed` (`retryable=true`) on first run and resume,
  retaining checkpoint `normalize`/partial, `parse_complete_assets=0`, `ast_hash=null`, and no AST
  target with no `AtomicReadLimitError` or hard crash. Post-serialization admission does not bound
  parser/redaction/serialization peak allocation. Multi-SHA throughput may be lower; there is no
  throughput or p95 benchmark. OS-lock wait, full-directory portable-alias scan, and cleanup
  duration have no fixed work/time bound; hostile namespace replacement is outside the cooperative
  threat model.
- [x] Reporter input models are treated as immutable projections; one-shot user outputs use atomic
  replacement.
- [x] The self-contained dashboard embeds canonical-report and derived-view-model JSON islands with
  identical unkeyed SHA-256 content binding and detects a missing binding, mixed pair, or one-sided
  corruption before rendering. This is not a signature/authenticity/tamper-proof boundary and cannot
  detect a coordinated rewrite of both islands and the binding. Remote/local
  references are provisioned only after successful owned persistence; failures and ownerless output
  remain presentation-only and carry no references. Report size never starts a server.
- [x] Strict configuration rejects unknown fields and propagates parser, rule, output, timeout,
  scope, and storage settings through the actual pipeline. Remote-scan asset parallelism is a
  separate opt-in `BUNDLEINSPECTOR_PARALLEL` environment control; local `analyze` remains serial.

## MCP Public Projection

The project exposes the `bundleInspector-mcp` entry point, and the optional `[mcp]` extra supplies
its runtime dependency. The standalone server is intentionally limited to local stdio and the
`local` repository principal.

| MCP surface | Current contract |
|---|---|
| Transport | `stdio` only; no HTTP/SSE listener and no protocol authentication |
| Tools | `list_jobs`, `get_job_status`, `get_report_page` |
| Resource template | `bundleinspector://jobs/{job_id}` with `application/json` MIME |
| Report page kinds | `findings`, `assets`, `correlations`, `clusters` |
| Payload version | Current worktree/unreleased public-v4: numeric `schema_version: 4` on list, each job row, status/resource, and report DTOs. New signed cursor bodies also bind `schema_version: 4` plus `kind: "jobs"` or `kind: "report"`. No older-version selector, negotiation, fallback, or dual serve; pre-v4 pagination restarts. Finding rows declare exact `tags_total`/`tags_truncated`. Report headers expose closed runtime state/reason/count, correlation quality, and route-inventory summary: route paths/kinds have `execution_state=not_assessed` and typed cap reasons. Runtime count is `null` only when unavailable, zero when not collected, and otherwise strict nonnegative; correlation counters are all `null` only when unavailable and otherwise satisfy closed arithmetic invariants. v4/v7 counts are strict nonnegative I-JSON integers <=`9,007,199,254,740,991`; boolean/coercible/oversized/non-finite inputs fail. This is an intentional breaking migration, not v3 byte/semantic compatibility |
| FastMCP schema | Generic object `outputSchema` with `additionalProperties: true` remains; consumers discriminate the direct payload by `schema_version` |
| Pagination | Default 50, strict nominal integer 1-100; boolean/coercible/out-of-range limits are invalid. Signed cursors bind request context, principal, and content revision. Request-known-invalid schema/kind/page-kind/limit/cursor context fails before ID/repository/cache/build I/O. Report/job-list revisions are keyed principal-scoped lowercase 64-hex |
| Error boundary | Missing/malformed/unauthorized IDs, backing `list_job_ids` failures, and queue `get_job()` `OSError`/`ValueError` expose stable `resource unavailable` without repository exception/path detail or retained exception chaining. Invalid cursor/page-kind/limit validation remains specific and precedes repository I/O |
| Identifiers | Repository-keyed opaque public IDs; raw filesystem IDs are rejected |
| Data boundary | Explicit immutable DTO allowlist with bounded values and secret/URI redaction. Finding rows use effective `severity`/`risk_tier`/`risk_score` and retain `raw_severity`/`raw_risk_tier`/`raw_risk_score` plus exact noise/confirmation booleans; completeness uses stable typed codes and closed loss telemetry |
| Prepared cache | Per-service weighted LRU capped at 32 entries, 100,000 prepared rows, and 64 MiB logical data. Report reads admit a complete snapshot atomically, so even a one-row report page is `resource unavailable` if it exceeds a ceiling; authenticated HEAD pre/post checks, cold rebuild for an unchanged revision, and uncached genuine HEAD-less legacy reads remain. An admitted in-process job-list drain is immutable and stores public rows plus principal-AAD AES-GCM-sealed IDs and fixed-size keyed HMAC marker commitments, never plaintext raw IDs/generation tokens. Continuations reauthorize/exact-marker-check only returned rows in `O(page size)`; off-page change waits for a cursor-free first page/restart and new descriptor/revision, while changed/revoked/tampered returned rows fail closed |
| HEAD-less legacy list | Generation-less compatibility listing remains uncached. It rejects an authorized count above `max_items` before status work, then charges principal/zero-revision context + each UTF-8 raw ID before status + each canonical row before digest/page against `max_bytes`; equality is accepted and the first crossing fails without later work/cache mutation. Logical item/byte admission is not heap/RSS, and cold first-page/restart/continuation may enumerate all authorized jobs and parse each latest legacy report again |
| Build-bound scope | Candidate construction early-aborts deterministic encoded material and secret-pattern work outside its logical budget. Public secret matching independently admits at most 4,096 deduplicated retained semantic patterns and 16 KiB combined pattern + normalized selected-mask UTF-8 logical work. Raw/lower/casefold, NFC/NFD/NFKC/NFKD, reversible IDNA, and compressed/exploded IP variants share, rather than multiply, those budgets; injected limits reduce them to `min(max_items, 4,096)` and `min(max_bytes, 16 KiB)`. This deterministic logical accounting is not matcher/container heap or process RSS, and the 64 MiB cache ceiling does not cover an already-loaded Pydantic `Report`, repository list, Python/container overhead, or combined cache + candidate + concurrent in-flight memory |
| Redaction closure | Only canonical/raw-compatible `masked_value` forms survive; arbitrary, incompatible, partial/near-raw, or oversized masks become fixed `***redacted***` and are themselves scrubbed. URI matching occurs pre-sanitize and finally post-clip; text matching finally follows sanitize/truncate, closing normalization/NUL/URL/ellipsis reconstruction while preserving nonsecret IDNA hosts |
| Resolution cache | Repository-backed only, process-local positive-only LRU; default maximum 32 entries/64 KiB logical HMAC-key+ciphertext, reduced by injected `max_entries`/`max_items`/`max_bytes`. The HMAC key binds principal/selector-kind/public job/optional public report; its value AES-GCM-seals raw selector kind and raw job/report IDs under matching AAD. Exact report is one combined job+report entry; job-only serves status/latest. A hit constant-time rederives public IDs and reauthorizes current owner. Invalid tag/type/context/transplant/revocation evicts and returns stable unavailable; report generation/storage remains downstream authority. Optional sealing RNG/budget/admission failure serves uncached |
| Resolution cost boundary | Identical cold exact-report selectors use selector-scoped weak-lock singleflight only while an admissible entry survives; different selectors do not head-of-line block. Positive-only unknown/evicted/restart misses perform a full authorized job/report scan. Capacity below the active selector working set may thrash and cause bounded per-call rebuild, so there is no universal one-build claim. The 64 KiB logical limit is not an enumeration/in-flight/Python heap/RSS bound. Cursor-free first-page/restart `list_jobs` materializes every visible status and may authorize/parse each latest report once; only admitted-snapshot continuation is `O(returned page)` |
| Mutation boundary | No scan start/control, cache write tool, raw artifact retrieval, arbitrary local path, or internal exception/queue exposure |

- [x] Current jobs written with an ownership record for `local` are visible through the matching
  cache directory; ownerless legacy and foreign-principal jobs remain private.
- [x] Missing, malformed, and unauthorized public IDs collapse to the same public error.
- [x] Source contract tests verify tool/resource enumeration, public-v4 schema/revision shape,
  redaction, raw-ID rejection, revision-bound pagination, and no job/report mutation during reads.
- [ ] Before release, a freshly built public-v4 wheel must repeat the Windows/Linux real-stdio checks;
  a prior artifact's installed PASS is not evidence for this unreleased worktree.
- [x] The earlier schema-v3 wheel passed local Windows installed stdio with exactly three public
  tools and 19 fully enabled privileged tools. This is historical pre-Step-45 evidence and does not
  certify the current public-v4 source state. Fresh post-change Windows/Linux installed-wheel stdio
  and an external GitHub Actions run remain release gates.
- [x] First startup may create the cache directory, `.public-view-key`, and a lock shard. The tools
  are read-only, but provisioning is not a zero-write operation. Deleting or rotating the key
  changes opaque IDs and invalidates cursors.

The cache and all writable ancestors are an operating-system trust boundary. Do not expose the
stdio server through a network bridge without a separate authentication, authorization, quota,
approval, cancellation, and audit design.

## MCP Privileged Passive and Collaboration Projection

The public **surface containment** above remains unchanged; its direct payload is the explicit
public-v4 migration described above. A separate `bundleInspector-mcp-privileged` entry point
provides a default-off, grant-gated local stdio surface for AI-assisted analysis of both remote-scan
and local-analysis reports. It starts only after authenticating a signed closed-schema payload and
its dedicated 32-byte key through `--config` plus `--config-key`, or the
`BUNDLEINSPECTOR_PRIVILEGED_CONFIG` plus `BUNDLEINSPECTOR_PRIVILEGED_CONFIG_KEY` environment
variables. See [Privileged MCP Startup Configuration](CONFIG_REFERENCE.md#privileged-mcp-startup-configuration)
for the exact payload and operational requirements.

| Privileged surface | Current contract |
|---|---|
| Negotiation and total | `get_capabilities` tool and `bundleinspector://capabilities` JSON resource; 13 base definitions including negotiation, 19 definitions when the six collaboration tools are registered |
| Capability schema and source limits | Closed `mcp-ai-capabilities-2` only; no v1 fallback. Public/future physical source limits are `null` with normative disclosure default/hard profiles. Privileged limits are exact artifact 64 MiB, aggregate authority scan 64 MiB, 1,000,000 lines, candidates 20/20, never-full 10%/64 KiB default=hard budget, one plan, and 30-second default=hard TTL. Budget profiles explicitly encode `percentage_rounding="floor"` and `combination="minimum"` |
| Installed smoke scope | Fresh-wheel helper verifies default-off failure, exactly 19 nonduplicate registered/capability names, and representative `get_capabilities` -> `list_authorized_analyses` -> `get_analysis_manifest` -> `get_collaboration_manifest` calls with text/structured parity and no protected data. Exhaustive all-19 handler behavior remains a separate source-level contract matrix |
| Passive tools | 12 grant-gated tools: `list_authorized_analyses`, `get_analysis_manifest`, `query_findings`, `get_finding_context`, `get_completeness`, `plan_source_disclosure`, `get_source_slice`, `cancel_source_disclosure_plan`, `get_provenance`, `get_correlation_neighborhood`, `get_request_contract`, `get_flow_path` |
| Collaboration tools | Optional six-tool grant: `create_validation_handoff`, `get_collaboration_manifest`, `append_validation_evidence`, `query_validation_evidence`, `append_feedback_assessment`, `get_feedback_overlay` |
| Report binding | Startup schema v2 signs an owner-authorized authenticated exact HEAD snapshot. The signer derives/overwrites `dashboard_analysis_ref` and `expected_analysis_revision`, and collaboration copies them exactly. `report_id: null` carries neither commitment and is nonselectable; same-ID semantic replacement is unavailable until re-signing. Schema v1 is rejected with fixed re-sign-v2 guidance |
| Local/live mapping | Local reports may carry signed, expiring asset-to-target intent; selector is exactly one of raw asset ID or SHA-256 content hash. Remote reports cannot carry this mapping |
| Derived keys | Five purpose-separated keys cover opaque projection, source anchors, disclosure ledger, audit journal, and collaboration state; derivation binds the least required principal/policy context |
| Durable state | Individually atomic AES-GCM-sealed audit, disclosure-ledger, and optional collaboration sidecars under `cache_dir/privileged/`; malformed, modified, or wrong-key state fails closed. Collaboration write intent precedes mutation, but post-commit audit success is a separate transaction, so full journal/audit success atomicity still requires a durable outbox/shared transaction |
| Dashboard references | Persisted CSPRNG identity-only lookup aids provisioned only after successful owned report persistence, absent for failure/ownerless/legacy/stale/presentation-only reports, and revision-bound; they do not grant access, select a report, or raise evidence assurance |
| Finding query and cache | Exact `is_noise`, `confirmed`, and `likely_false_positive` filters; effective severity/risk filters and sorting; raw values retained for audit. Its independent prepared immutable-byte weighted LRU has the same 32-entry/100,000-row/64 MiB ceilings and authenticated HEAD/cold-restart/stale-cursor/legacy-uncached rules as the public cache |
| Privileged matcher ceilings | Reuses the public semantic variants and compatible-mask rule under fixed 4,096-pattern/16-KiB logical pattern+mask hard caps; crossing returns a non-reflective privileged projection error rather than dropping patterns. Scalar replacement receives its field output ceiling and source-slice replacement receives candidate `max_utf8_bytes` before final UTF-8 clipping. These are forward-output/logical-work limits, not heap/RSS guarantees |
| Runtime and completeness | Runtime marker/evidence v2 distinguishes `available`, `truncated`, `not_collected`, and invalid `unavailable`; `collector_telemetry_invalid` differs from bounded `headless_runtime_observation_limit`. Blocked/dispatched/response-observed HTTP states, response outcomes, and WebSocket request/handshake/frame/error states remain distinct. Public-v4 exposes the HTTP(S)-only count under closed nullability; privileged analysis-v7 intentionally exposes only runtime feature state/reason and no observed-request count. Raw URLs are not exposed and typed closed loss telemetry is preserved |
| Wire contract | Public tools retain direct public-v4 DTO output and generic FastMCP object `outputSchema`. Every privileged tool call returns canonical-equivalent text plus `structuredContent` in a closed tool-specific `mcp-ai-1` success or `mcp-ai-error-1` error envelope; capability negotiation advertises `mcp-ai-analysis-7` (analysis-v7), `passive-privileged.v7`, and collaboration v2. Analysis-v7 uses persisted parser backends, closed correlation-quality and route-inventory telemetry, truthful aggregate/per-finding provenance state including the all-unresolved branch, full canonical tag filtering, and exact cardinality/loss. Request structural header/query/body names use name-aware sanitization: benign names retain typed slots while any detected secret embedded in a name is masked. Material analysis claims carry typed, revision-bound, non-authorizing `EvidenceRef` citations; no standalone EvidenceRef resolver tool exists |
| Wire privacy | **REMEDIATED and repository-tested within the named matrices.** Every nested privileged string value and mapping key must be a credential/local-path redaction fixed point. The former `VAL-039` percent-encoded partial-slice and form-urlencoded plus full-slice disclosures are closed by bounded original-byte transform provenance, interval-first masking, exact/+1 work limits, and final output closure through the actual RuleEngine -> service -> FastMCP path. This is a bounded tested result, not a universal encoding claim |
| Wire output budget | Eight byte-aware page producers select the deterministic largest final DTO prefix at or below 96 KiB; only a byte-truncated page with undisclosed rows and an underfilled count requires an advancing signed cursor and 64-96 KiB canonical data. Terminal/count-filled pages may be smaller. Canonical tool data remains hard-preflighted at 128 KiB and the complete host-visible `CallToolResult` still fails closed above 256 KiB. `PRIVILEGED_EFFECTIVE_LIMITS.combined_read_payload_bytes` truthfully advertises default=hard maximum=`262144` |
| Closed schemas | `ReasonCode`, `AnalysisStage`, `CompletenessIssueCode`, `CappedPassName`, `NeighborhoodEdgeType`, and `ProvenanceKind` plus kind-specific attributes are closed; unknown or component-inconsistent values fail closed |
| Continuation | Authorized analyses, findings, completeness, provenance, graph, request-contract union, flow, handoff history, evidence, and feedback use exact totals plus signed context/revision-bound cursors. Count-limited truncated pages fill capacity while terminal pages may be smaller; when `query_findings`, `get_completeness`, `get_provenance`, `get_correlation_neighborhood`, `get_request_contract`, `get_collaboration_manifest`, `query_validation_evidence`, or `get_feedback_overlay` leaves undisclosed rows because of bytes, it may underfill only at the 64-96 KiB boundary and advances by actual returned rows/nodes/edges. A truncated source slice is deliberately non-pageable |
| Request projection | Selectors contain at most 200 unique names and match exact redacted projected names before the 200 header/query-name and 50 body-field source caps. Upstream/unfiltered/first-100-note loss stays independent and preserves `notes_truncated=true`; malformed non-list notes are not traversed and canonicalize to one empty/invalid projection+revision fact. `REQUEST_CONTRACT_NAME_LIMIT` / `REQUEST_CONTRACT_SOURCE_LIMIT` / `REQUEST_CONTRACT_NOTE_LIMIT` produce an unknown source extent |
| Source disclosure | Current v4 AEAD-opaque anchors bind constructor-provisioned principal/policy, encrypted raw-job scope, authority-bound analysis/projection revisions, normalized-hash family, authenticated asset size, keyed source revision, finding/line, and opaque asset ref; source-slice `EvidenceRef` repeats the exact finding/asset/coordinate/digest subject across exact replay and same-key restart, while tamper/tuple drift fails. Candidates are atomically accepted or rejected; distinct accepted+rejected anchors stay within 1-20 and item count cannot exceed accepted anchors; exact idempotency includes bounded purpose/context; plan IDs are CSPRNG opaque and publish no family state on allocation or later validation failure; each candidate caps raw and post-redaction UTF-8 output and merged items use the minimum; rejection reasons are `INVALID_SPAN`, `PER_CALL_LIMIT`, or `BUDGET_EXCEEDED`; plan-local reservations are distinct from authoritative global remaining budget; scoped digests are keyed rather than public source hashes |
| Persisted source authority | Production generation-aware reports with any `SECRET` finding require valid raw-free `SourceRedactionAuthorityV2` authenticated by the exact report commit key; zero-secret reports use `not_required`. V2 stores no raw credential and no SHA-256(raw). Domain-separated authentication binds ordered/multiplicity-preserving decoded-to-normalized-UTF-8 identity/string/template recipe segments, exact content family, subject, and report. Recovery yields request-local replacements plus canonical protected intervals per normalized content family; overlap masks before transforms. Missing family, malformed/tampered/ambiguous/unsupported/over-budget recipe, or artifact mismatch prevents anchor issuance and rejects stale anchors/plans before provider/ledger effects |
| Generationless source compatibility | Direct/custom generationless service construction has no authenticated recipe plane. Actual RuleEngine `static_composed=true`, any present ill-typed `static_composed`, and exact/subclass v2 authority are denied before anchor/provider/reservation/commit. Missing/`false` remains compatible only for legacy contiguous raw secrets and verified single cooked literals; custom composed or ambiguous provenance must fail closed |
| Source asset identity and read | A finding must match exactly one report asset by exact URL plus original SHA-256. Production uses its normalized-hash family and authenticated byte size in an existing-only, non-creating, non-migrating exact-job read. The reader allows no plaintext-metadata redirect or cross-job fallback and verifies bounded `BIC1` envelope size, AES-GCM, decrypted length, and SHA-256 |
| Source race and coordinate gate | In `plan_source_disclosure` and `get_source_slice`, after the last artifact-provider await and immediately before synchronous reserve/commit, fresh grant, canonical finalization, exact storage generation when supported, and the complete authority-bound `AnalysisRef` are rechecked. Authority and source slicing share strict normalized UTF-8 coordinates for CRLF/lone CR/LF/U+2028/U+2029 with a 1,000,000-line limit; a cap inside a 2/3/4-byte scalar fails before ledger mutation |
| Manifest rule registry | Non-pageable `rule_identities` is a sorted unique prefix of at most 1,000 bounded strings and at most the 96 KiB producer target; `rule_identities_total` and `rule_identities_truncated` expose exact loss |
| Collaboration output admission | Handoff, evidence-append, and feedback-append results above 96 KiB return `BUDGET_EXCEEDED` inside the locked journal update before mutation; callers split valid batches. Collaboration reads are losslessly byte-pageable |
| Source budget and lease | Shipped default is `max(0, min(64 KiB, N//10, N-1))`; the DTO-only hard profile is `max(0, min(256 KiB, N//5, N-1))`. Capability budget objects encode floor percentage rounding, minimum combination, and never-full behavior. Cancel replay is plan+exact-key bound. One nonblocking process-lifetime sibling lease supports native local Windows and native POSIX/WSL, while remote/unknown Windows storage, WSL `9p`/`drvfs`, contention, and fork-child reuse fail closed |
| Dashboard conversion | Successful owned persistence is join authority; presentation-only `convert` clears supplied report/finding context and never mints joins. Dual-island unkeyed SHA-256 binding detects missing/mixed/one-sided corruption before render but is not a signature or authenticity boundary and cannot detect coordinated replacement. Finding-aware decoded provenance sanitizes cooked JavaScript, static concatenation/template, repeated/reversed, and noncontiguous evidence. Browser filter state is not MCP state; output remains one self-contained `file://` file, 32 MiB is telemetry only, and report size never auto-starts a server |
| External boundary | BundleInspector emits handoffs and accepts bounded caller assertions. The host AI client invokes its independently registered Burp MCP; BundleInspector performs no Burp, target-network, or child-process I/O |
| Assurance | Passive observation and A1 manual input remain `caller_asserted_unverified`; absent trustworthy comparison material is `comparison_unavailable` |

- [x] Startup rejects unsigned, expired, unknown-field, v1, or cross-tier-inconsistent configuration.
  The schema-v2 signer materializes exact owner-authorized snapshot commitments and requires
  collaboration to match the passive `raw_key`/`report_id`/`analysis_kind` plus ref/revision tuple.
  Missing, substituted, HEAD-less legacy, same-ID semantically replaced, or commitment-mismatched
  reports are unavailable instead of falling forward.
- [x] Signed grants constrain the principal, tier, analysis allowlist, tool allowlist, expiry,
  nonce, and policy revision; model-controlled MCP arguments cannot construct or widen a grant.
- [x] Source disclosure uses plan/reserve/fetch/cancel semantics, nonce-randomized stateless AES-GCM
  anchors bound to the engine's protected grant, candidate-atomic unique-byte accounting, exact
  purpose/context idempotency, allocation-atomic random plan IDs, keyed scoped digests, and an audit
  record rather than unrestricted source or local-path access. Raw intervals and serialized redacted
  text are independently capped at 16 KiB; plan-local reserved bytes are not treated as a global
  marginal charge, clipping is explicit, and no continuation exists. Cancel/terminal replay expires
  within 60 seconds while committed budget survives expiry and restart. Exact default/hard budget
  formulas, merged minimum candidate caps, exact-key cancel replay, and process-lifetime lease
  contention/filesystem/fork boundaries are regression-locked.
- [x] Collaboration evidence and feedback are append-only overlays. They do not rewrite scanner
  findings, completeness, report content, or the current analysis revision.
- [x] Source contract tests cover startup authentication, exact report pinning, capability/tool
  enumeration, AEAD opacity/tamper/wrong-context/restart behavior, keyed-digest dictionary-oracle
  resistance, atomic overlap budgets, purpose replay conflicts, UTF-8 coordinate/output bounds,
  terminal TTL/resource limits, sealed restart state, mutation boundaries, and
  passive/collaboration error behavior.
- [x] Persisted-source tests cover valid/missing/tampered/ambiguous v1/v2 authority,
  authority-bound revision drift, raw-free recipe authentication, no SHA-256(raw), ordered/repeated
  cooked/static-composition spans, every-byte interval cuts, exact URL+original-hash uniqueness,
  exact-job existing-only sealed reads, metadata/cross-job rejection, size/tag/SHA integrity,
  fresh-grant/finalization/exact-generation/full-`AnalysisRef` changes across the last provider
  await, shared ECMAScript line terminators, partial UTF-8 scalar denial, transform closure, and
  generationless pre-provider denial with unchanged ledger state.

| Integration assurance item | Current status |
|---|---|
| Signed local privileged runtime and repository contracts | Implemented and repository-tested |
| Deterministic remote/local mock host-mediated chaining | Implemented and repository-tested |
| Compatibility with the user's exact registered Burp MCP and live tool schemas | `NOT_ASSESSED`; requires external certification |
| Claude Desktop host behavior | `NOT_ASSESSED`; requires external certification |
| Execution against an explicitly authorized real target | `NOT_ASSESSED`; requires external certification |
| A2 coordinator/executor attestation and trusted comparison path | Disabled and unimplemented |
| Detection of rollback to older valid sealed ciphertext | Not implemented; requires an independent trusted monotonic anchor |
| `PERF-003` 100 MiB bounded-range source slice and <=32 MiB additional RSS | `NOT_MET`; formal `G2`/`G8` release blocker. Current whole-envelope AES-GCM and full line index stop at 64 MiB and require future chunk/range architecture plus a measured gate |

PERF-003: `NOT_MET` is an active release blocker, not a deferred optimization or a PASS inferred from the
64 MiB fail-closed source limit.

## Detection Quality Evidence

| Gate | Current committed fixture | Current result | Scope limit |
|---|---|---|---|
| Public metrics | 53 cases, 2,765 labels/predictions, 31 release keys | 31/31 PASS; no labeled FP/FN within these committed artifacts, and no parser, completeness, invariance, graph, or regression failure | Repository-visible synthetic/manual corpus; 40 training/calibration + 13 validation |
| Frozen governance | 13 cases, 2,772 labels/predictions, 31 release keys | 31/31 PASS | Visible; all 13 share one frozen vendor family |
| Operational pipeline parity | Same 53 cases; 2,765 adjudicated + 383 unadjudicated findings; 3,148 total; shard counts 1,228 / 780 / 537 / 603; 4 shards x 2 orders; 8 local + 8 real-loopback remote persisted reports | 16/16 PASS in 190.38 seconds; direct/local/remote finding, provenance, completeness, correlation-quality, discovery, authenticated repeated persistence, sanitized `Report` payload equality, and trusted `dashboard_join_context` structure; semantic SHA-256 `e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717` | `use_headless=False`; no public Internet, external target, Claude Desktop, Burp, or model-quality certification |
| Branch coverage | Full source line+branch instrumentation | CI requires at least 80%; no fresh post-Step-45 task-wide percentage is published yet | Coverage is not proof of detector completeness |
| Full regression | Ubuntu Python 3.10/3.11/3.12/3.13 and Windows Python 3.13 | Required by CI | Platform-specific skips remain capability checks, not silent passes |

The operational gate does not execute `PublicReportProjector`, `PrivilegedAnalysisProjector`, or
`DashboardReporter`. Dashboard/public/privileged MCP behavior is covered by separate
synthetic/contract tests; this is not a 53-case dashboard/MCP end-to-end certificate.
It uses `use_headless=False`; its pytest node is always selected by the complete suite and CI
branch-coverage command. The `no_cover` marker pauses coverage tracing only for the timed call
phase and does not skip the test.

The 383 unadjudicated findings are outside the labeled FP/FN denominator, so operational parity
does not establish precision/recall or certify all emitted findings as true. It is deterministic
parity evidence for the recorded fixtures, not a universal accuracy claim.

The current source snapshot has the operational 16-lane result above. A final post-Step-45
full-suite/coverage run, fresh public-v4 wheel build/install/real-stdio run, fresh Linux
installed-wheel run, and external GitHub Actions run remain release gates; no prior schema-v3
snapshot closes them.

The 31 release gates include the parent `config` gate and 11 provider subtypes:
`config/auth0_domain`, `config/firebase_database_url`, `config/firebase_storage_url`,
`config/google_oauth_client`, `config/google_service_account`, `config/newrelic_browser_key`,
`config/sentry_dsn`, `config/ssh_public_key`, `config/stripe_publishable_key`,
`config/twilio_account_sid`, and `config/twilio_api_key_sid`. The public/frozen exact metrics are
53 cases / 2,765 labels and 13 cases / 2,772 labels respectively, with zero labeled FP/FN only for
those committed artifacts.

The public metric job runs on every configured workflow trigger. The frozen gate runs only for
`v*` tags, the weekly schedule, `release: published`, or an explicitly enabled manual dispatch; see
[Frozen Detection Governance](HELDOUT_GOVERNANCE.md). Corpus precision/recall of 1.0 is evidence for
these labels only and must not be presented as universal accuracy.

## Exact Synthetic Performance Gates

The first committed reference was measured on WSL2 Linux x86-64, CPython 3.13.7, and an AMD Ryzen 9
9950X with exact pinned dependencies. Every release scenario uses two warm-ups and 30 measured
runs, preserves one semantic signature, recomputes sample statistics/bootstrap intervals, and
requires timing CV no greater than 0.25.

### Correlator Reference

Each fixture uses import fanout 3 and four load contexts.

| Modules / findings | p50 ms | p95 ms | p95 bootstrap 95% CI ms | CV | Observed process peak RSS | Semantic output | Absolute p95 gate |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 80 / 160 | 503.812 | 555.457 | 544.152-570.135 | 0.051375 | 181,248,000 B | 1,130 edges / 1 cluster | 1,000 ms |
| 200 / 400 | 1,358.582 | 1,443.690 | 1,399.741-1,465.805 | 0.034267 | 203,223,040 B | 1,250 edges / 1 cluster | 2,500 ms |
| 500 / 1,000 | 3,619.876 | 3,831.504 | 3,711.081-3,872.170 | 0.028095 | 248,573,952 B | 1,550 edges / 1 cluster | 8,000 ms |

Only the 500-module scenario has a fixed 1 GiB absolute RSS ceiling; all three also participate in
the relative RSS gate.

### Detection Resource Reference

| Scenario / fixed input | p50 ms | p95 ms | p95 bootstrap 95% CI ms | CV | Observed suite-process peak RSS | Absolute gate |
|---|---:|---:|---:|---:|---:|---|
| Structural TypeScript parse / 1,048,576 B | 813.575 | 871.949 | 851.626-916.838 | 0.071648 | 403,648,512 B | p95 <=2,000 ms; RSS <=1 GiB |
| Bounded custom regex / 20,029 B | 53.844 | 53.905 | 53.873-58.864 | 0.016673 | 403,648,512 B | maximum wall time <=750 ms |
| Lexical candidate recovery / 150,123 B | 18.848 | 20.421 | 19.546-20.679 | 0.050429 | 403,648,512 B | p95 <=2,000 ms; RSS <=1 GiB |
| Deterministic detector scaling / 134,076 B | 494.395 | 534.477 | 520.760-572.153 | 0.045770 | 403,648,512 B | p95 <=2,000 ms; RSS <=1 GiB |

The structural fixture must remain complete on the TypeScript Tree-sitter backend and preserve its
known endpoint. All 30 custom-regex runs must disclose the configured 50 ms timeout while preserving
the result found before timeout. All 30 lexical runs must retain the expected 10,002 candidates,
preserve single/template quote sentinels, and disclose cap truncation. Detector scaling uses
160/320/640/1,280 bindings, emits exactly `N` taint and `N` sink findings at size `N`, preserves output
digest `66936ed4362517162c3bc69f3654eb5347a97675519c7d16611ce8e682d72a79`, records taint work
`1,281/2,561/5,121/10,241` (`8N+1`), and requires zero incomplete runs.

Same-CPU comparisons fail when point p95 regresses by more than 20% or process peak RSS by more than
25%. On a different CPU, the current p95 bootstrap lower bound is compared with the committed upper
bound times 1.20; RSS +25% still applies and the result is marked
`applied_cross_hardware_attribution_unavailable`.

These are the first current-reference baselines recorded after remediation. No comparable
pre-change baseline exists, so they do not establish a speedup percentage. They are synthetic stage
gates, not end-to-end `scan`/`analyze`, crawler, browser, network, or parallel-throughput SLAs.
Peak RSS is a process-lifetime high-water observation: later correlator rows and the equal detection
values are cumulative suite observations, not isolated per-scenario or incremental allocations.
Correlator timings also run with `tracemalloc` instrumentation active.

## Build and Release Verification

- [x] CI runs the complete test suite on supported Ubuntu Python minors and a Windows filesystem/full
  regression job.
- [x] Ruff, production mypy, branch coverage, public metrics, and exact synthetic performance gates
  fail closed.
- [x] Wheel and sdist paths are checked against `packaging/distribution-manifest.json`; archive
  structure, traversal/collision/link/device/bomb constraints, metadata, Twine, and wheel contents
  are checked before release.
- [x] Clean installed artifacts are smoke-tested for CLI entry points, packaged resources, TSX
  structural parsing, MCP stdio projection, and a headless Chromium launch with page rendering
  (`set_content` + `title` readback).
- [x] Baselines and frozen governance artifacts change only through explicit reviewed updater
  commands; CI never rewrites them.
- [x] A `v*` frozen-governance run is the documented pre-publication gate. The repository has no
  automated publisher, and `release: published` is necessarily a post-publication recheck.

## Remaining Limits

| Area | Explicit current limit |
|---|---|
| Static analysis | Dynamic code generation, opaque runtime state, server-side enforcement, and future syntax cannot be fully inferred. Partial/recovery modes report reduced completeness instead of claiming full coverage. |
| Step-45 detector closure and residuals | Supported direct/member/constant-alias `atob` recovers provider credentials, HTTP endpoint literals, and computed DOM sink keys; safe `static-transform-atob`/`encoded-source` tags remain while decoded plaintext and reconstruction material are excluded from MCP. The reproduced local `location` shadow case abstains and 25 real flag findings remain without secret-category duplicates. The four route value types, `client_route`, `route_path`, `chunk_route`, and `nextjs_page`, include bounded unused enum/catalog recovery and preserve `?/#`, but remain `execution_state=not_assessed`. Route/import/GraphQL/`ws_message` inventory does not enter HTTP-only consumers without positive request evidence; `websocket_url` remains a positive network request for secret proximity/access gating but not HTTP replay. Dynamic/encrypted/unsupported/runtime-only values and bounded caps remain residuals; arbitrary external code and universal zero FP/FN are not certified. |
| Statistical evidence | Public and frozen corpora are visible and template-related; the frozen cases share one vendor family. Current corpus scores do not estimate an independent external population. |
| Performance | Results are hardware- and fixture-specific synthetic stage gates. Cross-hardware failures cannot distinguish code from runner effects, and process high-water RSS is not per-operation allocation. |
| Headless memory | A response with false/missing `Content-Length` may be materialized by Playwright before the post-read byte cap; declared-size and concurrency caps limit other fan-out. |
| Browser setup | Clean Linux hosts need Chromium system libraries, normally installed with `playwright install --with-deps chromium`. |
| Filesystem | Sudden-power-loss durability for Windows namespace deletion is not guaranteed; some NFS implementations reject the required exclusive sidecar lock and therefore fail closed. Privileged sidecars detect corruption and tampering but cannot detect replacement with older valid ciphertext without an independent trusted monotonic anchor. |
| Cache trust | An attacker able to replace a writable cache ancestor is outside the supported service-account trust boundary. Legacy per-payload-lock writers require an offline upgrade. |
| MCP | The public MCP remains a three-tool read-only local stdio projection, with the current worktree's unreleased direct public-v4 payload and no older-version negotiation/fallback. The separate default-off privileged local stdio server registers 13 base / 19 fully enabled tools under `mcp-ai-analysis-7` / `passive-privileged.v7` for bounded passive reads and optional append-only, unverified collaboration sidecar writes. Neither server provides remote transport, protocol authentication, live standalone queue progress, scan control, or direct Burp/target egress. Real Burp/Claude Desktop/authorized-target interoperability remains `NOT_ASSESSED`; A2 is disabled and unimplemented. Journal mutation and post-commit audit success remain separate transactions. Generic URI grammar still wins for ambiguous `abcD:/...`; replayable HTTP may drop query/fragment while client-route inventory preserves `?/#` identity. |
| Release automation | Local workflow-contract verification does not substitute for an actual remote GitHub Actions run, and no workflow prevents a human from publishing before the tag gate finishes. |

The validation above is bounded by its explicit contracts and is not a claim of mathematical
perfection, zero future defects, or complete analysis of every JavaScript program.
