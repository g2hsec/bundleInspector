<div align="center">

<img src="images/main_banner.png" alt="BundleInspector" width="100%">

# 🔎 BundleInspector

### Surface the attack surface hiding in JavaScript.

A static **+** dynamic security scanner that pulls hidden API endpoints, hardcoded secrets,
internal domains, and client-side bypass surface out of JavaScript bundles —
for pentesters, bug-bounty hunters, and AppSec teams.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10-3.13](https://img.shields.io/badge/Python-3.10--3.13-blue.svg)](https://www.python.org/)
[![Version](https://img.shields.io/badge/version-0.1.0-brightgreen.svg)](#)
[![Headless: Playwright](https://img.shields.io/badge/headless-Playwright-2ea44f.svg)](https://playwright.dev/)
[![Output: SARIF](https://img.shields.io/badge/output-JSON%20%C2%B7%20HTML%20%C2%B7%20SARIF-orange.svg)](#-what-it-finds)

**English** · [한국어](README.ko.md) · [📖 User Guide](docs/USER_GUIDE.md)

</div>

---

## ✨ Highlights

- **Two modes** — `scan` a live site (crawl → render → download → analyze) or `analyze` local bundles with **zero network traffic**.
- **Deep static extraction** — hidden REST / GraphQL / WebSocket endpoints (incl. server-side `.do`/`.jsp`/`.php`/`.aspx` paths), ~100 secret types, client-visible provider configuration classified separately from credentials, internal & staging domains, feature flags, debug endpoints, modern **DOM-XSS / code-injection sinks**, reachability-aware **confirmed/probable dataflow**, and evidence-backed **file-upload surfaces** — resolved through template literals, string concatenation, branches, constants, aliases, typed receivers, and practical call flows.
- **Offensive recon built in** — seven enhancements: client-side access-control gating, **dormant/hidden endpoints**, replayable curl/fetch PoCs, IDOR + HTTP method-flip hints, reconstructed SPA route maps, GraphQL/WebSocket surface, and **runtime-observed endpoints** whose responses were seen during the crawl but were missed statically.
- **Safe by default** — state-changing requests caused while route/click exploration is active are intercepted, recorded as blocked attempts, and blocked by default; blocked attempts are not treated as response-observed runtime evidence. Per-domain rate limiting, adaptive backoff, SSRF/scope guards, and secret masking also apply.
- **Bounded and regression-gated** — required Tree-sitter JS/TS/TSX backends, optional Acorn,
  content-hash dedup, resumable checkpoints, and opt-in remote-scan asset multiprocessing. The
  default and local `analyze` paths are serial. Terminal collection loss, deterministic caps,
  unrecoverable resume artifacts, and correlation truncation become explicit completeness issues
  rather than clean zero-finding results.
- **Reports that fit your workflow** — a self-contained, offline HTML **dashboard** (the default;
  global search, first-party focus, facets, drawer, correlation/dependency graphs, print and fuzz
  exports), plus JSON and **SARIF** for GitHub Code Scanning. The file opens directly through
  `file://`; the dashboard's automated browser contract is Chromium.

## 🚀 Install

Requires **Python 3.10-3.13**. Headless scanning needs the Playwright Chromium binary.

```bash
git clone https://github.com/g2hsec/bundleInspector.git
cd bundleInspector
python -m venv .venv
```

Activate the virtualenv, then install:

| Shell | Activate |
|---|---|
| **macOS / Linux (bash/zsh)** | `source .venv/bin/activate` |
| **Windows PowerShell** | `.venv\Scripts\Activate.ps1` |
| **Windows cmd** | `.venv\Scripts\activate.bat` |

```bash
python -m pip install -e .
python -m playwright install chromium
```

On a clean Linux host or container, install the Chromium OS dependencies too:

```bash
python -m playwright install --with-deps chromium
```

> **Windows PowerShell 5.1** has no `&&`, and `source` is a Unix-shell command. Run each line separately. If `Activate.ps1` is blocked ("running scripts is disabled"), run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` once in the session first.

## ⚡ Quick Start

```bash
# Scan a live target — always stay in scope
bundleInspector scan https://target.example.com --scope "*.example.com"

# Analyze a local bundle — no network traffic at all
bundleInspector analyze ./dist

# Write a self-contained HTML dashboard (this is the default output format)
bundleInspector scan https://target.example.com -f html -o report.html

# Emit SARIF for CI / GitHub Code Scanning
bundleInspector scan https://target.example.com -f sarif -o findings.sarif

# Resume a long scan by job id
bundleInspector scan https://target.example.com --job-id acme --resume
```

## MCP Server

Install the optional MCP dependencies from the source checkout. First create a persisted report,
then configure your MCP client to launch the stdio server:

```bash
python -m pip install -e ".[mcp]"
bundleInspector analyze ./dist --job-id mcp-example
bundleInspector-mcp
```

Omit `--cache-dir` to share the CLI default, `~/.bundleInspector/cache`. If a scan uses a custom
or fallback cache, pass that **exact same cache root** to the server. A mismatched directory produces
an empty job list rather than discovering jobs elsewhere.

A generic MCP-client configuration registers that entry point so the host can read your scan/analyze
results over MCP. Use the absolute executable and cache paths for your OS, and drop `args` when using
the default cache:

```json
{
  "mcpServers": {
    "bundleInspector": {
      "command": "/absolute/path/to/.venv/bin/bundleInspector-mcp",
      "args": ["--cache-dir", "/absolute/path/to/.bundleInspector/cache"]
    }
  }
}
```

The local, stdio-only server exposes three read-only tools: `list_jobs`, `get_job_status`, and
`get_report_page`. Report pages are `findings`, `assets`, `correlations`, or `clusters`.
It also exposes the `bundleinspector://jobs/{job_id}` status resource template with
`application/json` MIME. Only opaque IDs returned by the server are accepted. The server cannot
scan, cancel, write reports, control the network, or return raw artifacts/config/snippets. Its
standalone status is derived from persisted reports, not a live in-process scan queue.

Only jobs owned by the built-in local principal are visible; ownerless legacy cache entries are not
adopted automatically. Read-only describes the MCP capabilities, not zero filesystem writes: first
initialization may create the cache, `.public-view-key`, and a lock shard.

This transport has no protocol authentication and is intended for a client-launched local process,
not a network bridge. The current worktree selects an **unreleased public-v4 payload contract** while
keeping the public surface at exactly three tools and one resource template. Every direct public DTO
uses numeric `schema_version: 4`; report finding rows use effective `severity`, `risk_tier`, and
`risk_score` for operational triage while retaining `raw_severity`, `raw_risk_tier`,
`raw_risk_score`, `is_noise`, `confirmed`, and `likely_false_positive`. Each row declares
`tags_total` and `tags_truncated`; report headers expose closed runtime-observation
state/reason/HTTP(S)-only request-count and raw-free correlation-quality counters. Runtime count is
`null` only when runtime observation is unavailable, is zero when it was not collected, and is
otherwise a strict nonnegative integer. Correlation counters are all `null` only in the closed
unavailable state; complete/truncated states require every counter and their arithmetic invariants.
Every public-v4 and analysis-v7 count/cardinality is a strict nonnegative I-JSON integer no greater
than `9,007,199,254,740,991`; booleans, coercion, larger Python integers, and non-finite values are
rejected rather than rounded on the wire.
This is an intentional
versioned break from public-v3, not byte or semantic compatibility. There is no older-version
selector, negotiation, fallback, or dual-serving mode, so a client with a pre-v4 cursor must restart
pagination. FastMCP still advertises its generic object `outputSchema` with
`additionalProperties: true`; clients must discriminate the direct payload by `schema_version`.
New job-list and report-page cursors are signed payloads that bind numeric `schema_version: 4` and
`kind: "jobs"` or `kind: "report"` as well as the principal, request, revision, limit, and offset.
Limits are strict nominal integers from 1 through 100: booleans, coercible numerics, and values
outside that range are invalid. Request-known-invalid schema/kind/page-kind/limit/cursor context is rejected
before opaque-ID resolution, repository access, snapshot lookup, or snapshot construction.
Backing `list_job_ids` job-enumeration failures normalize to the same stable `resource unavailable` boundary
without repository exception or path detail. Queue `get_job()` `OSError`/`ValueError` failures use that
same fixed boundary without exception chaining. This does not replace the existing specific validation
errors for an invalid cursor, page kind, or limit.
Public pages otherwise retain the explicit allowlist, revision-bound pagination, and secret/URI
redaction.
Completeness keeps typed reason codes and bounded closed loss telemetry. Dashboard search, facets,
and first-party focus are browser-local view state over every finding embedded in that rendered
artifact. Configured output thresholds may omit rows from the rendered copy but do not mutate the
canonical persisted report; MCP never receives browser filter state and reads that canonical report
with its own explicit arguments. Public tool results use direct public-v4 DTO objects and do not use the privileged
`mcp-ai-1` / `mcp-ai-error-1` envelopes. The cache remains a private OS-level trust boundary. See the
[MCP operations guide](docs/USER_GUIDE.md#mcp-server) and
[storage contract](docs/CONFIG_REFERENCE.md#persistent-storage-and-mcp-contract).
Each public service and privileged `query_findings` service owns an independent prepared-snapshot
weighted LRU capped at 32 entries, 100,000 prepared rows, and 64 MiB of logical prepared data. A real
report read must admit the **entire** prepared report snapshot atomically; even a one-row request
returns `resource unavailable` when that snapshot exceeds a ceiling. Reads authenticate the report
HEAD both before and after preparation. A cold process can rebuild a cursor-compatible report entry
once from the same authenticated semantic revision; a changed revision makes the cursor stale.
Genuine sidecar-free legacy reports remain bounded compatibility reads and are never cached.

An admitted in-process job-list drain is an immutable snapshot. Its cache entry contains public row
bytes, principal-AAD AES-GCM-sealed job IDs, and fixed-size keyed HMAC marker commitments, never
plaintext raw job IDs or report-generation tokens. Each continuation immediately reauthorizes and
recomputes the exact marker only for rows about to be returned, so work is `O(page size)`; a changed,
revoked, unsealable, or tampered returned row fails closed. An unrelated off-page change does not
immediately stale that admitted drain. A cursor-free first page or pagination restart performs a new
full descriptor probe and observes the change under a new revision; an evicted entry likewise cannot
promise continuation across a changed descriptor. Public report and job-list revisions remain keyed,
principal-scoped lowercase 64-hex values rather than public content hashes.

When a genuine HEAD-less legacy row prevents generation-backed job-list admission, `list_jobs` uses
an uncached path. It rejects an authorized enumeration above `max_items` before status work. Its
deterministic logical-byte admission reserves principal/revision context, charges each raw job ID
before reading status, and charges each canonical public row before digest/page work; equality is
accepted and the first crossing returns stable `resource unavailable` without cache mutation. These
item/byte ceilings are not Python heap or RSS limits. A cold first page, restart, or continuation may
therefore enumerate the authorized set and parse each latest legacy report again.

Snapshot construction also aborts deterministic encoded-material and secret-pattern work as soon as
one candidate cannot fit its configured logical limits. These are construction/admission bounds, not
a 64 MiB total-process RSS guarantee: they do not include an already-loaded Pydantic `Report`, the
repository's job-ID list, Python/container overhead, or the combined cache + candidate + concurrent
in-flight footprint. Independently, public secret-matcher construction admits at most 4,096
deduplicated patterns and 16 KiB of combined raw-pattern + normalized selected-mask UTF-8 logical
work. Injected cache limits can only reduce those caps:
`min(max_items, 4,096)` patterns and `min(max_bytes, 16 KiB)` work bytes. This deterministic
logical accounting is not a bound on matcher/container heap allocation or RSS.

The public matcher derives deduplicated raw/lower/casefold, NFC/NFD/NFKC/NFKD, reversible IDNA, and
compressed/exploded IP spellings before URI/text projection. Every retained semantic variant plus
its normalized selected mask consumes the same 4,096-pattern/16-KiB logical budgets; the limits are
not extra allowances per normalization family. Only canonical or raw-compatible `masked_value`
forms are trusted. An arbitrary, incompatible, near-raw, or oversized mask falls back to fixed
`***redacted***`, and the rejected mask itself is also removed wherever it appears in public text.
Known-secret replacement runs before URI sanitization and again as the final operation after URI
clipping; public text likewise receives a final pass after sanitization and truncation, closing forms
reconstructed by NUL removal, URL normalization, or the `...` marker. Nonsecret internationalized
hostnames keep their ordinary IDNA public form.

Public job/report selector resolution uses a separate process-local, positive-only LRU. An HMAC key
binds the principal, selector kind, public job ID, and optional public report ID. Its value
AES-GCM-seals the raw selector kind and raw job/report IDs under matching AAD. The default hard
ceilings are 32 entries and 64 KiB of logical key+ciphertext; injected `max_entries`, `max_items`, and
`max_bytes` limits can only reduce them. An exact report selector occupies one combined job+report
entry, while a job-only entry serves status/latest lookup. A hit constant-time rederives the public
IDs and reauthorizes the current job owner. Invalid tag, type, context, transplant, or revocation
evicts the entry and returns stable `resource unavailable`; exact report generation and storage
remain downstream authority. Identical cold exact-report selectors use selector-scoped weak-lock
singleflight when the result remains admitted, while different selectors do not head-of-line block.
Optional sealing RNG, budget, or admission failure serves the valid request uncached.

This positive-only cache is not persistent. An unknown or evicted selector, or any selector after a
process restart, misses into the full authorized job/report scan. Capacity below the active selector
set can thrash and cause bounded per-call rebuilds, so there is no universal one-build guarantee.
The 64 KiB logical cap excludes enumeration lists, in-flight work, Python heap/overhead, and RSS.
Separately, a cursor-free first page/restart of `list_jobs` still materializes every visible status
and may authorize and parse each latest report once. Only continuation of an admitted job-list
snapshot has the `O(returned page)` reauthorization/marker-check cost described above.
Public URI paths collapse to fixed `[local-resource]` or `/[resource]` tokens; privileged free text
uses the same fixed local-resource token, so path equality is available only through opaque object
references rather than candidate-verifiable fingerprints. Before a privileged envelope is emitted,
every nested string value and mapping key must already be a credential- and local-path-redaction
fixed point. Only the explicitly approved `get_source_slice` `text` field may retain a local path
that was deliberately disclosed inside the bounded slice; it never bypasses credential redaction.
The path classifier preserves a complete HTTP(S) or protocol-relative URL atomically. Canonical
replayable-HTTP request normalization may remove its query or fragment, while client-route
inventory preserves route identity, including hash routes and query/fragment-bearing forms such as
`#/admin`, `/admin#settings`, and `/search?tab=admin`. Ambiguous generic-scheme forms such as
`abcD:/...` and case-insensitive macOS `/users/...` aliases that collide with valid routes remain
documented precision limits.

### Privileged AI and Burp collaboration (opt-in)

For deeper AI analysis, a separate, default-off `bundleInspector-mcp-privileged` stdio server
registers 13 base tools: `get_capabilities` plus twelve grant-gated passive evidence tools over
persisted remote and local results. An optional, separately granted collaboration tier adds six
tools for a non-authorizing target handoff, append-only external observations, revision-pinned
re-query, and a feedback overlay. The fully enabled privileged process therefore exposes 19 tools;
the signed startup profile still controls which grant-gated tools are usable.

The installed-artifact privileged smoke verifies fail-closed default-off startup, exactly 19
nonduplicate registered and advertised names, and the representative read-only chain
`get_capabilities` -> `list_authorized_analyses` -> `get_analysis_manifest` ->
`get_collaboration_manifest`, including text/structured parity and protected-data absence. Exhaustive
handler coverage for all 19 definitions remains the separate source-level contract matrix; the
installed smoke is not a claim that it calls every handler.

`query_findings` filters exact `is_noise`, `confirmed`, and `likely_false_positive` states and uses
effective severity/risk for filtering and sorting while returning the raw values alongside them.
The privileged projector reuses the same semantic secret candidates and mask-compatibility rule,
with fixed hard ceilings of 4,096 retained patterns and 16 KiB logical pattern+mask work. Crossing
either ceiling fails through the non-reflective privileged projection error. Known-secret expansion
is forward-bounded by each scalar field's declared output ceiling; source-slice replacement receives
the candidate's UTF-8 output ceiling before the final byte clip, including its truncation marker.
These are deterministic transformation bounds, not matcher/container heap or process-RSS guarantees.
Every privileged tool call returns canonical-equivalent JSON text and `structuredContent` as a
top-level `mcp-ai-1` success or `mcp-ai-error-1` error envelope; errors set MCP `isError=true`. The
static `bundleinspector://capabilities` resource is the deliberate exception and remains a direct
capability document. Capability negotiation advertises `mcp-ai-analysis-7` (analysis-v7) and
collaboration-v2 data contracts. The passive projector revision is `passive-privileged.v7`.
Analysis-v7 reports persisted parser backends rather than inferring
them from language hints, exposes closed correlation-quality telemetry, distinguishes aggregate
provenance as available/truncated/unavailable, and declares projected tag loss while filtering
against the full canonical tag set. Its runtime feature availability intentionally exposes the
closed state/reason pair but not the public-v4 `observed_request_count`; clients must not infer a
count from that omission. Request-contract structural header/query/body names use name-aware
sanitization: ordinary names retain their typed slot, while any detected secret embedded in a name
is masked and cannot enter the wire. Every material analysis claim carries a typed `EvidenceRef` bound
to the analysis/projection revisions and a scoped evidence digest, with finding, asset, and
coordinate subjects where applicable. The reference is a non-authorizing citation returned beside
the claim, not a standalone resolver handle; the host should preserve the exact returned reference
when reasoning or citing evidence. It is distinct from collaboration `cited_evidence_refs`, whose
values are previously appended validation-event IDs. Reason codes, analysis stages, completeness issue/capped-pass
identities, neighborhood edge types, and provenance kinds/attributes are closed schema
vocabularies; unknown or component-inconsistent substitutions fail closed.

All recoverably bounded list/completeness/graph/request/flow/handoff/evidence views expose exact
totals and signed continuations. Count-limited truncated pages still fill their requested capacity.
Eight byte-aware page producers (`query_findings`, `get_completeness`, `get_provenance`,
`get_correlation_neighborhood`, `get_request_contract`, `get_collaboration_manifest`,
`query_validation_evidence`, and `get_feedback_overlay`) instead choose the deterministic largest
final-DTO prefix at or below 96 KiB. If byte limiting leaves undisclosed rows and underfills the
requested count, the wire accepts that truncated page only with an advancing signed cursor and a
canonical payload from 64 through 96 KiB; terminal and count-filled pages may be smaller. Graph
continuation advances by the actual node-first/then-edge
prefix. A truncated source slice deliberately has no continuation.
The privileged wire separately preflights canonical tool data at 128 KiB and fail-closes if the
complete host-visible `CallToolResult` would exceed 256 KiB. Capability negotiation advertises
`PRIVILEGED_EFFECTIVE_LIMITS.combined_read_payload_bytes` with both default and hard maximum set to
`262144`.

The closed capability document is now `mcp-ai-capabilities-2`; this unreleased contract has no v1
selector, negotiation, fallback, or dual serve. Its public/future profile reports
`source_artifact_plaintext_bytes_max`, `source_authority_aggregate_scan_bytes_max`, and
`normalized_source_lines_max` as `null`, while retaining the normative disclosure profiles:
20 candidates, 10%/64 KiB default versus 20%/256 KiB hard never-full budget, 1/4 outstanding plans,
and 30/60-second TTL. Each budget profile explicitly declares
`percentage_rounding="floor"` and `combination="minimum"`. The served privileged profile reports the actual runtime limits: 64 MiB per
exact source artifact, 64 MiB aggregate authority scan, 1,000,000 normalized lines, 20 candidates,
10% capped at 64 KiB with `never_full=true`, one outstanding plan, and 30-second TTL; its default
and hard values are identical.

`PERF-003: NOT_MET` remains a formal `G2`/`G8` release blocker. The current single-envelope
AES-GCM reader and complete line index do not provide the required 16 KiB bounded-range read from a
100 MiB artifact with at most 32 MiB additional RSS; the 64 MiB source ceiling is enforced before
provider access. A chunk-authenticated range store, authenticated index, range-provider API, and
measured RSS/read-byte gate are still required.

The non-pageable analysis manifest reports the exact `rule_identities_total`, an explicitly
consistent `rule_identities_truncated` flag, and a sorted unique returned prefix of at most 1,000
identities that also stays within the 96 KiB producer target.

Request-contract field selectors contain at most 200 unique bounded names and match the exact
redacted projected name before the 200 combined header/query-name and 50 body-field source caps, so
an explicitly selected late field is not lost behind an unrelated global prefix. Unfiltered caps,
detector-provided upstream loss, and the first-100-note policy remain independent source-loss facts.
They use `REQUEST_CONTRACT_NAME_LIMIT`, `REQUEST_CONTRACT_SOURCE_LIMIT`, and
`REQUEST_CONTRACT_NOTE_LIMIT`; an upstream `notes_truncated=true` remains true even when no currently
visible note exceeds the local cap. Any source-loss fact makes the outer total unknown with
`REQUEST_CONTRACT_SOURCE_EXTENT_NOT_COMPUTED`, independently of page continuation.

Source disclosure accepts only unique server-issued anchors. In a production generation-aware
report, the presence of any `SECRET` finding makes a valid raw-free, report-authenticated source
redaction authority mandatory. Reports without a secret finding record the authority as not
required. Missing legacy authority, failed authentication, tampering, or ambiguous source evidence
makes source unavailable: no anchor is issued, and a surviving anchor or plan fails before any
reservation or commit. The finding must also resolve to exactly one authenticated report asset by
the exact `(file_url, original file_hash)` to `(asset.url, asset.content_hash)` pair; zero or multiple
matches fail closed.

Current v4 (`BISA4`) anchors are nonce-randomized, AES-GCM-authenticated opaque tokens. Their
encrypted payload binds the passive principal and policy, raw job scope, normalized-hash content
family, authenticated asset byte size, finding line, optional opaque asset reference, and the
authority-bound analysis, projection, and keyed source revisions. None of the raw job, artifact
hash, size, or payload is readable from the token. Legacy `BISA3` anchors are rejected. A returned
source slice repeats the same finding/asset subject and byte coordinates in its `EvidenceRef`. Exact
replay and same-key restart preserve that subject; tampering or tuple drift fails before disclosure,
while an explicit direct-engine compatibility path without an asset retains `asset_ref=null`.

Production source reads are existing-only, non-creating, non-migrating, and scoped to the exact raw
job. They do not follow plaintext artifact metadata or fall back to another authorized job. The
reader admits only the expected bounded sealed-envelope size, authenticates `BIC1` with AES-GCM,
checks decrypted byte size, and verifies the normalized SHA-256. In `plan_source_disclosure` and
`get_source_slice`, after the last artifact-provider await and immediately before reservation or
commit, the service reauthorizes the grant, requires canonical finalization, compares the exact
storage generation when the loader supports it, and recomputes the full authority-bound
`AnalysisRef`. The 39-case Phase-B matrix locks this boundary and unchanged ledger state on denial.
Authority
recovery and disclosure share one strict normalized-UTF-8 coordinate contract: CRLF, lone CR, LF,
U+2028, and U+2029 advance lines consistently, and byte caps never publish a partial UTF-8 scalar.
Recovered raw values remain request-local; canonical reports, audit logs, disclosure/collaboration
journals, and public MCP output retain no raw secret from this flow.

Security remediation status: **REMEDIATED in the current repository implementation and
repository-tested within the stated matrices**. The previously reproducible `VAL-039`
**percent-encoded partial-slice** and **form-urlencoded plus full-slice** paths now pass through a
bounded transform-aware matcher with original-byte provenance, protected-interval masking, and a
final fixed-point output check. Upper/lower/mixed/deeper percent encodings, UTF-8 encoded values,
form `+`, exact-limit and over-limit work, partial cuts, and the actual RuleEngine -> service ->
FastMCP path are covered. This is a bounded implementation result, not a claim that arbitrary
applications can never contain an undiscovered encoding or credential pattern.

Canonical generation-aware reports use `SourceRedactionAuthorityV2` for JavaScript cooked-string
and static-composition evidence. The authority is raw-free: it persists no credential and no
SHA-256 of the raw credential. Instead, domain-separated keyed authentication covers ordered,
multiplicity-preserving recipes that map decoded-value coverage to normalized-UTF-8 identity,
string-escape, or template-escape spans. Recovery re-reads the exact authenticated artifact,
replays the recipe, and yields request-local replacements plus protected intervals keyed by the
normalized content family. Every slice overlap with those intervals is masked before transform
matching; a missing family, malformed recipe, authentication failure, unsupported cooking mode, or
unrecoverable artifact makes source disclosure unavailable without ledger mutation.

The generationless direct/custom compatibility path has a narrower contract because it has no
authenticated persisted recipe plane. Source access is denied before anchor resolution, provider
read, reservation, or commit when an actual RuleEngine secret is marked
`static_composed=true`, when a present `static_composed` marker is not an exact boolean, or when an
exact or subclassed v2 authority cannot be recovered in that path. Missing/`false` markers remain
compatible for legacy contiguous raw secrets and verified single cooked literals. A custom caller
must not use that compatibility allowance for a composed secret or treat it as equivalent to the
generation-aware persisted path; ambiguous custom provenance must fail closed.

Canonical stored reports retain the deterministic full asset discovery provenance needed to
reconcile static, manifest, and manifest-only attribution. Public MCP deliberately returns a
sanitized summary rather than that internal provenance. Privileged analysis-v7 returns only its
closed, bounded, redacted provenance projection and explicit availability/truncation state; neither
MCP surface exposes the internal source authority or raw stored paths, headers, or credentials.
The HTML dashboard uses finding-aware decoded provenance to sanitize cooked JavaScript literals,
static concatenations, templates, repeated/reversed spans, and noncontiguous composition evidence.
It remains one self-contained offline `file://` artifact; the 32 MiB embedded-data threshold is
telemetry only and report size never starts a server.

The maintained operational certificate uses the same 53 committed cases through the direct engine
and through four local plus four real-loopback remote shards, repeats them in reverse discovery
order, and checks semantic parity, completeness/correlation quality, static/manifest/manifest-only
discovery, authenticated repeated persistence, sanitized `Report` payload equality, and trusted
`dashboard_join_context` structure. It does not execute `PublicReportProjector`,
`PrivilegedAnalysisProjector`, or `DashboardReporter`; dashboard/public/privileged MCP behavior is
covered by separate synthetic/contract tests. This is not a 53-case dashboard/MCP end-to-end
certificate. **The current full operational gate is repository-tested PASS** in 190.38 seconds over
53 cases, 2,765 adjudicated predictions and 383 unadjudicated findings (3,148 total), four shards
containing 1,228 / 780 / 537 / 603 findings, two discovery orders, and eight local plus eight
real-loopback remote persisted reports. All 16 lanes share direct/local/remote semantic SHA-256
`e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717`. The 383
unadjudicated findings are outside the labeled FP/FN denominator and are not promoted to zero-FP
evidence. This gate therefore proves parity for the committed fixtures, not universal precision,
recall, or exploitability.
This loopback gate uses `use_headless=False`. Its pytest node is always selected by the complete
pytest suite and the CI branch-coverage command. The `no_cover` marker pauses coverage tracing only
for this wall-clock-sensitive call phase and does not skip the test; that call path therefore does
not contribute to the aggregate coverage percentage. The gate does not exercise headless Chromium,
the public Internet, an external target, Claude Desktop, Burp, or production model quality.

Plans accept or reject each anchor atomically, bind the optional safe-token `purpose_code` into
idempotency and audit identity, and return cryptographically random opaque plan IDs.
Candidate `max_utf8_bytes` limits both the raw interval and the post-redaction UTF-8 output; merged
items use the smallest contributing candidate cap. JSON Schema separately caps `text` at 16,384
characters, while runtime validation caps its UTF-8 encoding at 16,384 bytes. Post-redaction clipping
sets `truncated=true`; raw byte coordinates remain the coordinates charged to the durable cumulative
unique-byte budget, and the keyed `scoped_digest` is not a public source-content hash. Rejected
anchors use only `INVALID_SPAN`, `PER_CALL_LIMIT`, or `BUDGET_EXCEEDED`.

For an immutable asset of `N` bytes, the shipped runtime uses the exact default family budget
`max(0, min(64 KiB, N//10, N-1))`; the contract also recognizes the separately gated hard profile
`max(0, min(256 KiB, N//5, N-1))`, but this server does not emit it. Thus a non-empty asset budget
never reaches the full asset size. Cancellation replay is bound to the original plan and exact
idempotency key through a dedicated keyed digest; changed-key replay fails closed. Replay state is
retained only until the original plan expiry (at most 60 seconds), while committed charges never
expire.
Plan `reserved_bytes` is only the unique union of that plan's uncommitted intervals and can overlap
global committed or concurrent reservations; it is not an additive global charge.
`remaining_bytes` is the authoritative global remainder after all live and committed intervals.
The sealed disclosure ledger also holds a nonblocking, process-lifetime exclusive sibling lease.
Contention, fork-child reuse, unsupported Windows remote storage, and WSL `9p`/`drvfs` shared paths
fail closed; native local Windows and native POSIX/WSL filesystems use their OS lock lifetime, so
explicit close or process exit releases the lease.

Runtime evidence uses `runtime-observation-marker-v2` and evidence version 2. `collected`, `partial`,
and `not_collected` are distinct; malformed/unsupported/integrity-invalid telemetry reports
`collector_telemetry_invalid`, while bounded retention overflow reports
`headless_runtime_observation_limit` and remains partial. `request_blocked` is an attempted but
undispatched request, not a response observation. HTTP evidence distinguishes absent responses,
authentication outcomes, redirects, client/server errors, and success; WebSocket evidence separately
distinguishes request sent, handshake confirmed, frames, and socket errors. The canonical
`observed_request_count` counts response-observed HTTP(S) requests only, and the privileged manifest
exposes only availability state/reason, not that count or any observed URL.
When collaboration is disabled, external validation reports
`collaboration_tier_not_enabled`. When the tier is enabled but its journal has no evidence for the
analysis, it reports `collaboration_evidence_not_collected`; the host can then navigate
`get_collaboration_manifest` and `query_validation_evidence` instead of treating validation as
available.
Collaboration handoff, evidence-append, and feedback-append writes preflight the exact typed result
inside the locked journal update. A result above the 96 KiB producer target returns
`BUDGET_EXCEEDED` before journal mutation; reduce the subject or observation batch and retry. The
journal write and its prior audit intent are durable, but the post-commit audit-success record is a
separate sidecar transaction. An audit failure after journal commit can therefore surface an error
after the idempotent journal mutation; a durable outbox/shared transaction remains a follow-up.

**What chaining a Burp MCP unlocks — active chain-tracing.** Once BundleInspector's report is exposed
over MCP *and* an independently registered **Burp MCP** is connected in the same host (e.g. Claude
Desktop), the AI can chain the two into an iterative, host-mediated **active chain-tracing** loop: it
pivots from a static BundleInspector finding to a live, in-scope observation performed by Burp against
the authorized target, appends that observation back as immutable, append-only evidence, and re-queries
the combined static-plus-runtime chain to drive the next step. A one-shot report becomes an active
investigation across static evidence and real target behavior. The "active" work — the live target
traffic — is always performed by Burp under the host's control; BundleInspector itself performs zero
Burp/target I/O and only serves and records bounded evidence (see the boundary below).
This is the intended conditional workflow. Repository mocks do not certify interoperability with a
particular Claude Desktop build, installed Burp MCP, or live target.

The server is disabled until it receives both an authenticated startup profile and its dedicated
key. Create/sign them with `bundleInspector-mcp-config`, then launch the privileged entry point:

```bash
bundleInspector-mcp-config init-key --key /private/bundleinspector-mcp.key
bundleInspector-mcp-config sign --key /private/bundleinspector-mcp.key \
  --input /private/privileged-payload.json --output /private/privileged.json
bundleInspector-mcp-privileged --config /private/privileged.json \
  --config-key /private/bundleinspector-mcp.key
```

Only startup schema `bundleinspector.privileged-startup/v2` is accepted. Before signing, the helper
loads each exact `report_id` through the owner-authorized authenticated report snapshot and derives,
then overwrites, `dashboard_analysis_ref` and `expected_analysis_revision`; collaboration receives
the same commitments. `report_id: null` carries neither commitment and is not selectable for deep
access. Schema v1 fails with the fixed guidance `startup payload schema v1 is unsupported; re-sign
the profile using v2`. Replacing a report's semantics under the same ID makes that signed binding
unavailable until the profile is re-signed.

There are five independent stored top-level key domains: per-job `.checkpoint-key`, per-artifact-root
`.artifact-key`, per-job `.report-head-key`, cache-root `.public-view-key`, and the separately supplied
privileged `--config-key`. The startup key's five derived runtime subkeys are not additional stored
domains. A current report write commits payload -> authenticated exact-report HEAD -> authenticated
latest-report HEAD; reads authenticate the HEAD and enforce a 64 MiB pre-parse bound. Losing or
replacing `.report-head-key` while either HEAD remains fails hard, so restore the exact key and never
manufacture or delete it as a migration shortcut. `BICP1` checkpoint encryption, `BIC1` artifact
payload encryption, report-HEAD authentication, and report/MCP redaction are separate controls.
`BIC1` AES-GCM with path-name AAD covers JS/AST/source-map payloads only. Asset metadata is not
`BIC1`-encrypted or authenticated: it is `redact_tree`-sanitized plaintext JSON. Writable payload
and metadata access shares the per-root `.artifact-key` generation lease. Metadata has symmetric
read/write admission at 8 MiB (8,388,608 bytes), reads receive model validation, and metadata is
excluded from encrypted-entry migration/preflight. The exact limit is accepted; `+1` raises
`ValueError` before any target write. Treat the artifact root as a private local trust boundary.

**Artifact recovery and lease boundary.** JS/canonical-AST/source-map plaintext writes and reads are
symmetric at the 67,108,864-byte limit; sealed readers allow the exact plaintext size plus the
32-byte `BIC1` envelope overhead. The exact limit is accepted and `+1` raises `ValueError` with no
target. With a missing key, an empty cache or fully valid legacy plaintext can create the key and
migrate under a bound. An unverified sealed, invalid, oversized, or unsafe candidate instead raises
`ArtifactKeyUnavailableError` with no key or payload mutation. With an existing key, invalid
existing entries remain isolated and unchanged while unrelated cache work stays writable. A
known-plaintext recapture repairs only its requested same-SHA path. Portable casefold aliases fail
at startup and live access with `ArtifactPathAliasError`; a deep JSON `RecursionError` is normalized
to `ValueError`. Every live writable access reads the exact 32-byte disk key and uses
`compare_digest` against its in-memory generation before access or mutation.

A single `.artifact-key` generation lease serializes writable stores, cleanup, and writable
`ArtifactStore` reads. A real subprocess proves contention, release, commit, and readback. Pre-set
cancellation raises `AtomicRepairCancelledError` before lease entry; after that precheck, a token
cannot interrupt a thread already blocked in the OS file-lock call. `ExistingArtifactReader`
remains mutation-free and outside the lease on its direct bounded path.

The post-fix scanner replay uses a 3,227,780-byte TypeScript source and produces a
68,141,120-byte canonical AST. Both first run and resume return retryable `ast_persistence_failed`
(`retryable=true`), retain checkpoint `normalize`/partial with `parse_complete_assets=0` and
`ast_hash=null`, create no AST target, and have no `AtomicReadLimitError` or hard crash. AST and
metadata limits are checked after their full serialization, so they guarantee stored readability,
not parser/redaction/serialization peak allocation. The single lease means multi-SHA throughput may
be lower; there is no throughput or p95 benchmark. OS-lock wait, full-directory portable-alias scan,
and cleanup duration have no fixed work/time bound, and hostile namespace replacement is outside
the cooperative threat model. Follow the
[storage key contract](docs/CONFIG_REFERENCE.md#storage-key-domains-encryption-and-redaction).

**Checkpoint durability and aggregate limits.** Remote `scan` and local `analyze` publish
full-state checkpoints after completed work-attempt counts `1, 2, 4, ...`, plus one ordinary
terminal residual snapshot when newer progress remains. The schedule exists only when a real
checkpoint writer exists, and a boundary is acknowledged only after the awaited durable write
succeeds. A writer or checkpoint-oversize failure propagates the exact error, remains
unacknowledged, and preserves the prior in-memory and on-disk checkpoint. An ordinary item failure
is captured by the terminal snapshot, but hard process death does not force a checkpoint flush, so
restart replays the non-durable suffix. This is only an `O(N log N)` serialization-work upper bound;
it is not a speedup, an `O(N)` guarantee, or an unlimited-scale claim.

Current checkpoint schema v2 moves each captured or inline JavaScript body into the authenticated
content-addressed artifact store and records only a closed `JSReferenceBodyRef v1` `body_ref`
descriptor. Legacy checkpoint schema v1 remains readable with raw `captured_content` or
`inline_content`: v1 rejects `body_ref`, while v2 rejects either raw-body field. The body plaintext
limit, complete authenticated checkpoint envelope limit, and complete serialized persisted report
limit are independent 64 MiB (67,108,864-byte) boundaries.

Body externalization fixes body-driven checkpoint overflow only. Findings, provenance, line maps,
source maps, stage state, and the complete report remain materialized; a non-body aggregate that
crosses its checkpoint envelope or persisted report boundary fails closed. There is no sharding or
silent truncation and no arbitrary-scale guarantee. The separate 4,096-finding threshold admits
source-disclosure authority only; it is not a finding/report/dashboard/MCP cap. A 4,097-finding
report is valid when its serialized envelope fits, but source-disclosure authority is unavailable.

If final report persistence fails, the returned artifact is partial and presentation-only with
`report_persistence_failed`; it has no dashboard/MCP join references and no new canonical/exact
report. The prior authenticated report payload, exact/latest HEADs, and report-key state remain
unchanged.

**Connect both MCPs in one host.** Register the privileged server *next to* your already-configured
Burp MCP so the host owns both sessions — BundleInspector never discovers or launches Burp:

```json
{
  "mcpServers": {
    "bundleInspectorPrivileged": {
      "command": "/absolute/path/to/bundleInspector-mcp-privileged",
      "args": [
        "--config", "/private/privileged.json",
        "--config-key", "/private/bundleinspector-mcp.key"
      ]
    },
    "burp": {
      "command": "<existing Burp MCP command>",
      "args": ["<existing Burp MCP arguments>"]
    }
  }
}
```

The dashboard embeds a canonical sanitized-report JSON island and a derived view-model JSON island
with the same unkeyed SHA-256 content binding. Browser code recomputes it before rendering, detecting
a missing binding, a mixed pair, or a one-sided corruption. This is a consistency check, not a
signature, authenticity proof, or tamper-proof boundary; a coordinated rewrite of both islands and
their binding is not detected. Non-authorizing AI analysis/finding references are provisioned only after an
owned canonical final report is successfully persisted. Persistence failures and ownerless outputs
remain presentation-only and carry no references. Current search/facet selection is browser-local,
not persisted or sent to MCP. References are revision-bound and absent for legacy, stale, or
presentation-only conversions. `convert` discards any supplied join context and never mints one;
references are never derived from raw report/job/finding IDs. The host
model resolves those references and drives the chain-tracing loop: (1) pin `analysis_revision`; (2) query bounded
context/source/request/flow/provenance evidence with explicit arguments; (3)
`create_validation_handoff` — it returns only target and subject bindings, no credential, execution
permission, or Burp server/tool name; (4) the host calls its independently authorized Burp MCP; (5)
copy only the bounded result into `append_validation_evidence`; (6) re-query the new evidence
revision and, optionally, append/read a cited `supports | refutes | inconclusive` feedback overlay.
The dashboard remains a self-contained `file://` artifact; report size never auto-starts either
stdio server, so the host must launch the configured process explicitly.

**Boundary — read before you rely on it.** BundleInspector never calls Burp or the target itself; the
host model/client supplies the AI reasoning, chooses and sequences both MCP sessions, and owns any
user approval. Neither BundleInspector MCP server embeds an LLM, starts a scan or re-scan, or selects
the next tool. Stock-host imports remain `caller_asserted_unverified` with
`comparison_unavailable`; they do not rewrite detector findings or scores, do not certify the Burp
producer, do not prove response equality, and do not enable coordinator-attested **A2 active
execution** (a separate disabled and unimplemented tier). The deterministic BundleInspector
contracts and mock host-mediated remote/local chaining are implemented and repository-tested, but a
real installed Burp MCP, its live tool schemas, Claude Desktop behavior, and an authorized live
target remain `NOT_ASSESSED` until the external certification gate is run. Do not treat the mock
round trip as that certification. See the
[privileged collaboration workflow](docs/USER_GUIDE.md#privileged-ai-and-burp-collaboration).

## Verified Current State

| Contract | Current evidence |
|---|---|
| Runtime | Source compatibility is Python 3.10-3.13. A final post-Step-45 wheel build/install/real-stdio run, fresh Linux installed-wheel run, and external GitHub Actions run remain release gates and are not implied by the source-level results below |
| Detection | Public corpus: 53 cases / 2,765 labels; visible frozen governance: 13 cases / 2,744 labels; both pass all 31 release gates with no labeled FP/FN inside those committed denominators |
| Operational parity (2026-07-29) | 16/16 local and real-loopback lanes PASS in 190.38 seconds over 3,148 findings; shard counts 1,228 / 780 / 537 / 603 and semantic SHA-256 `e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717` |
| Coverage | CI enforces combined line + branch coverage of at least 80%; no new task-wide coverage percentage is published for the post-Step-45 source state |
| MCP | Source and contract tests pin exactly three public tools on public-v4 and the privileged `mcp-ai-analysis-7` / `passive-privileged.v7` projection. Final post-change installed-wheel stdio remains a release gate. Signed passive/collaboration contracts and host-mediated **mock** round trips are repository-tested; real Claude Desktop, a real installed Burp MCP, live tool schemas, and a live authorized target remain `NOT_ASSESSED` |
| Performance | Deterministic 30-run p95/RSS/semantic regression gates are committed for parser, regex, lexical recovery, detector scaling, and correlator scenarios |

The frozen governance set is repository-visible and shares a vendor family; it is not an unseen,
external, statistically independent benchmark. The performance snapshots are the first comparable
current-reference baselines, so they establish reproducibility and future regression limits, **not
a before/after speedup percentage**. See [Performance](docs/USER_GUIDE.md#performance) and
[Frozen Detection Governance](docs/HELDOUT_GOVERNANCE.md).

Source-ordered Axios/XHR analysis tracks callable, created-client, saved, bound, and destructured
aliases plus `open`/`send`/listener lifecycle and provenance-kill events. Side-effectful receivers and
computed keys are evaluated once; shadowed, unknown, misordered, removed, or late-listener flows
abstain. Public configuration is gated as the parent `config` category plus 11 provider subtypes:
Auth0 domain, Firebase database/storage URL, Google OAuth client, Google service-account marker,
New Relic browser key, Sentry DSN, SSH public key, Stripe publishable key, Twilio account SID, and
Twilio API-key SID. The exact 53/2,765 and 13/2,744 results above apply only to the committed labeled
artifacts, not arbitrary external JavaScript.

`CONFIRMED` is a scanner evidence class used for reporting and triage, not exploit proof or a
guarantee that the target is vulnerable.

**Verified Step-45 detection closure and residuals.** The bounded static evaluator recognizes
supported direct/member/constant-alias `atob` forms plus exact decoded-value propagation through
async/Promise continuations, consumed generators and async generators, source-ordered function
reassignment, and direct `bind`/`call`/`apply` invocation. These flows recover provider
credentials, HTTP endpoint literals, and computed DOM sink keys. Unrelated raw literals remain
findings; dynamic, encrypted, ambiguous, and unsupported flows abstain and stay outside this typed
closure. Encoded-origin findings carry the safe
`static-transform-atob` and `encoded-source` tags, while decoded plaintext, raw decoded match text,
the encoded credential subject, and reconstruction recipes remain absent from public and privileged
MCP projections. Lexical browser-global ownership now abstains for the reproduced locally shadowed
`location` case. Canonical flag-key classification retains the 25 real flag findings without
duplicating them as secret-category findings.

Route detection now emits `client_route`, `route_path`, `chunk_route`, and `nextjs_page` inventory,
including bounded unused TypeScript enums, static catalogs, transpiled enums, and supported aliases.
These findings remain useful in route catalogs and fuzzable path wordlists, but route execution is
`not_assessed`: inventory alone does not prove reachability or an HTTP request. Route/import/
GraphQL/`ws_message` inventory does not enter HTTP replay, API-map, download, static/runtime, or
taint projections without a separate positive request finding. A `websocket_url` remains a positive
network request for network secret proximity and client-side access-control gating, but it is not
treated as replayable HTTP.

The closure is not universal. Dynamically assembled, encrypted, unsupported transform, and
runtime-only values can still require runtime evidence, and bounded parser/evaluator/route caps can
truncate recovery with typed completeness reasons. Arbitrary external JavaScript, route
reachability, live-target behavior, and production-model analysis quality remain `NOT_ASSESSED`.
A `complete` report means no recorded bounded-stage loss; it does not guarantee zero false positives
or false negatives outside the committed labeled corpus.

## 🛡️ Safety First

BundleInspector is a recon tool, not a DoS tool — and the defaults reflect that:

- **Interactive clicking is OFF by default.** The crawler won't click buttons/tabs that could submit forms or trigger deletes.
- **Exploration-induced state changes are blocked by default.** While route/click exploration is active, `POST`/`PUT`/`PATCH`/`DELETE` requests are intercepted, recorded as **blocked attempts**, and **not sent** unless an explicitly configured low-level collector callback approves them. A blocked attempt is not a dispatched or response-observed runtime request.
- **Throttled & scoped.** Per-domain rate limiting (default `1 req/s`) with `429`/`5xx` backoff, SSRF protection, and strict scope patterns.

Initial page-load requests are not covered by the exploration guard, and method-based interception
does not recognize a semantically mutating `GET`. The guard can also be disabled or explicitly
approved through a low-level collector callback. Keep interactive clicking off and use a profile
with headless collection disabled when the target requires the narrowest traffic surface.

> **New to a target?** Start with the **`ultra-safe`** or **`conservative`** profile.
> Full details in the [Traffic & Safety guide »](docs/USER_GUIDE.md#-traffic--safety)

## 🎚️ Scan Profiles

Presets in [`examples/scan-profiles/`](examples/scan-profiles/) trade coverage for traffic:

| Profile | Crawl | Headless | Traffic | Use it for |
|---|---|---|---|---|
| `ultra-safe` | 1 page | off | lowest | unknown rules, first contact |
| `conservative` | shallow | off | low | bug-bounty / prod triage |
| `standard` | medium | on | medium | authorized diagnosis |
| `deep` | broad | on + routes | high | SPA-heavy targets |
| `fast` | shallow | off | low | reduced local normalization/source-map work |

```bash
bundleInspector scan https://target.example.com --config examples/scan-profiles/conservative.yml
```

## 🧭 Commands

| Command | What it does |
|---|---|
| `scan <urls…>` | Crawl + analyze one or more **live** targets |
| `analyze <paths…>` | Analyze local files / dirs / globs — **no network** |
| `convert <report>` | Convert a report between JSON ⇄ HTML |
| `version` | Print the version |

Most-used flags: `--config`, `--rules-file`, `-s/--scope`, `-c/--cookie`, `-H/--header`, `-o/--output`, `-f/--format {json,html,sarif}`, `-w/--wordlist`, `--api-map`, `--no-headless`, `--job-id` / `--resume`, `--fail-on {severity}`, `--allow-private-ips`, `--chains`, and `--first-party-only`.
Full reference → [CLI section of the User Guide »](docs/USER_GUIDE.md#-cli-reference)

## 🔬 What It Finds

| Category | Examples |
|---|---|
| **Endpoints** | Provenance-aware `fetch`/`Request`/`axios`/XHR calls, REST · `/graphql` · WebSocket URLs, resolved from templates, URL objects, and constants |
| **Secrets** | ~100 credential types (AWS, GCP, GitHub, Slack, JWT, private keys) + entropy analysis |
| **Public config** | OAuth client IDs, publishable provider keys/SIDs, Firebase/Auth0 hosts, Sentry DSNs, and browser monitoring identifiers — INFO, not authenticators |
| **Domains** | internal/staging hosts, `.internal`/`.local`, private IPs, S3/GCS/Azure buckets |
| **Feature flags** | LaunchDarkly/Optimizely/Split keywords, `isFeatureEnabled`, admin/debug toggles |
| **Debug** | `/debug` `/actuator` `/console`, boundary-matched sensitive `console.*` data, `debugger`, dev-only branches |
| **Sinks & flow** | Typed modern DOM/React/code/navigation sinks plus confirmed/probable source-to-sink paths |
| **Uploads** | File/blob-backed FormData or multipart, verified file inputs, client-only extension/MIME validation |
| **Routes & runtime** | Reconstructed client routes, named chunks, response-observed runtime-only endpoints, and dormancy only from a complete runtime baseline |

Findings are risk-tiered **P0 → P3** (critical → informational) with impact/likelihood scoring.
Detector severity/risk is preserved as raw evidence; console gates, report filters, dashboard, SARIF,
and MCP use a canonical effective priority that demotes noise and bounded low-confidence evidence
without dropping findings.
Reports also carry `complete`, `partial`, `failed`, or `cancelled` analysis completeness and
machine-readable coverage-loss issues with typed terminal/cap/resume/graph reasons and exact or
explicit lower-bound/unknown loss counters. See the
[Detection Coverage guide »](docs/USER_GUIDE.md#-detection-coverage).

## 📚 Documentation

- **[User Guide](docs/USER_GUIDE.md)** — full CLI, configuration, detections, safety deep-dive, performance
- **[Config Reference](docs/CONFIG_REFERENCE.md)** — every configuration field
- **[Custom Rules](docs/CUSTOM_RULES.md)** — write your own regex / AST / semantic rules
- **[Frozen Detection Governance](docs/HELDOUT_GOVERNANCE.md)** — release gate procedure and statistical limits
- **[Implementation Status](docs/IMPLEMENTATION_CHECKLIST.md)** — current shipped capabilities, validation, and explicit limitations

## ⚖️ License & Disclaimer

Released under the **MIT License** — see [LICENSE](LICENSE).

> Only scan systems you **own** or are **explicitly authorized** to test. You are responsible for staying within a target's rules, rate limits, and automation policy. Test fixtures in this repo intentionally contain **fake** secret-like strings so detection and masking can be verified — they are not live credentials.
