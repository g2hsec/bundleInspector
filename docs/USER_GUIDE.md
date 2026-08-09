# 📖 BundleInspector — User Guide

Complete reference for installing, configuring, and running BundleInspector.
For a quick overview, see the [README](../README.md).

---

## Contents

- [Overview](#overview)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [MCP Server](#mcp-server)
- [🧭 CLI Reference](#-cli-reference)
- [Configuration](#configuration)
- [Scan Profiles](#scan-profiles)
- [🛡️ Traffic & Safety](#-traffic--safety)
- [🔬 Detection Coverage](#-detection-coverage)
- [Output & Reports](#output--reports)
- [Performance](#performance)
- [Authentication & Sessions](#authentication--sessions)
- [Custom Rules](#custom-rules)
- [Python API](#python-api)
- [How It Works](#how-it-works)
- [Notes & Limitations](#notes--limitations)
- [Troubleshooting](#troubleshooting)

---

## Overview

BundleInspector is a Python security/recon scanner for JavaScript bundles. It works two ways:

- **`scan`** — crawls a live site (static HTML collector + optional headless Playwright render + build-manifest probing), downloads the discovered JavaScript, and analyzes it.
- **`analyze`** — runs the same analysis engine over local files, directories, or globs with **no network traffic**.

Downloaded bytes are retained under their content hash. Eligible plain JavaScript may use a
whitespace-reflowed derivative after a raw-literal preservation check; TS/JSX-shaped input and any
candidate that loses a literal stay byte-equivalent to the decoded source. The selected analysis
content is parsed into an AST and passed through rules for **endpoints, secrets, public
configuration identifiers, domains, flags, debug surface, sinks/dataflow, and uploads**, then
enriched with seven recon enhancements and risk-tiered `P0–P3`. Source-map originals are analyzed
as bounded virtual sources when available.

> **Version:** `0.1.0` · **Python:** `3.10-3.13` (`>=3.10,<3.14`) · **License:** MIT

---

## Installation

```bash
git clone https://github.com/g2hsec/bundleInspector.git
cd bundleInspector
python -m venv .venv
```

Activate the virtualenv (pick your shell), then install:

| Shell | Activate |
|---|---|
| macOS / Linux (bash/zsh) | `source .venv/bin/activate` |
| Windows PowerShell | `.venv\Scripts\Activate.ps1` |
| Windows cmd | `.venv\Scripts\activate.bat` |

```bash
python -m pip install -e .
python -m playwright install chromium          # required for headless scanning
```

On a clean Linux host or container, install Chromium and its OS libraries together:

```bash
python -m playwright install --with-deps chromium
```

> **Windows PowerShell 5.1** does not support `&&`, and `source` is a Unix-shell command. Run each command on its own line. If activation fails with *"running scripts is disabled on this system"*, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` once in the session, then re-run `.venv\Scripts\Activate.ps1`.

Development install (tests, linting):

```bash
pip install -e ".[dev]"              # pytest, pytest-asyncio, pytest-cov, ruff, mypy, pre-commit
```

**Parser selection.** The required Tree-sitter backends handle structurally hinted JavaScript,
JSX, TypeScript, and TSX first. The caller's `language_hint` selects the matching grammar, so modern
syntax is not routed through a legacy parser first. Unhinted plain JavaScript uses a complete legacy
ESTree result when available; an incomplete legacy result is retried with Tree-sitter. An optional
[Acorn](https://github.com/acornjs/acorn) ESTree fast path can be enabled before the legacy Esprima
path; it needs Node.js on `PATH` and a resolvable `acorn` package:

```bash
npm install acorn                     # anywhere Node can resolve it (or on NODE_PATH)
export BUNDLEINSPECTOR_NATIVE_PARSER=1
```

If Node/Acorn is unavailable, parsing continues through Esprima and the structural recovery path.
Every parse result reports the selected backend, completeness, capability gaps, and truncation
reasons; partial or lexical recovery is never presented as a complete structural parse.

**Runtime dependencies** (installed automatically): `httpx`, `httpcore`, `playwright`,
`beautifulsoup4`, `lxml`, `esprima`, `jsbeautifier`, `pydantic`, `click`, `rich`, `structlog`,
`jinja2`, `aiofiles`, `regex`, `cryptography`, `PyYAML`, `tree-sitter`,
`tree-sitter-javascript`, and `tree-sitter-typescript`. Node.js/Acorn remains optional.

---

## Quick Start

```bash
# Remote scan, scoped to a domain and its subdomains
bundleInspector scan https://target.example.com --scope "*.example.com"

# Local, offline analysis of a build directory
bundleInspector analyze ./dist

# HTML dashboard (the default output format)
bundleInspector scan https://target.example.com -f html -o report.html

# SARIF for GitHub Code Scanning / CI
bundleInspector analyze ./dist -f sarif -o findings.sarif

# Generate fuzzing wordlists + an API map alongside the report
bundleInspector scan https://target.example.com -w all --api-map

# Long scan you can stop and resume
bundleInspector scan https://target.example.com --job-id acme --resume
```

---

## MCP Server

The shipped MCP adapter is usable as a **local stdio, read-only public-report projection**. Install
the extra from this source checkout, create a persisted CLI report, and configure the MCP client to
launch the entry point:

```bash
python -m pip install -e ".[mcp]"
bundleInspector analyze ./dist --job-id mcp-example
bundleInspector-mcp
```

The default CLI and server both use `~/.bundleInspector/cache`, so omit `--cache-dir` to share it.
For a configured or workspace-fallback cache, pass the exact same root:

```bash
bundleInspector-mcp --cache-dir /absolute/path/to/.bundleInspector/cache
```

A generic client configuration looks like this. Use the absolute executable and cache paths for
the client's OS; remove `args` when using the default cache.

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

| Capability | Contract |
|---|---|
| `list_jobs(limit=50, cursor=null)` | Lists accessible persisted jobs using opaque IDs |
| `get_job_status(job_id)` | Returns persisted-report-derived `completed`, `partial`, or `unknown` state and the latest opaque report ID |
| `get_report_page(...)` | Reads `findings`, `assets`, `correlations`, or `clusters`; default 50, maximum 100 items |
| `bundleinspector://jobs/{job_id}` | Status resource template, `application/json` MIME |

Successful public tools return direct DTO objects. They are not wrapped in `mcp-ai-1` or
`mcp-ai-error-1`; those envelopes belong only to the separate privileged server. The current
worktree makes an intentional, unreleased **public-v4** payload migration without adding a tool or
resource: `list_jobs`, every job row, `get_job_status`, the status resource, and `get_report_page`
carry numeric `schema_version: 4`. Finding rows expose effective `severity`, `risk_tier`, and
`risk_score`, plus `raw_severity`, `raw_risk_tier`, `raw_risk_score`, and exact `is_noise`,
`confirmed`, and `likely_false_positive` booleans, plus `tags_total` and `tags_truncated`.
Report headers expose closed runtime-observation state/reason/HTTP(S)-only request-count and raw-free
correlation-quality counters. Runtime count is `null` only for unavailable observation, zero for
not-collected observation, and otherwise a strict nonnegative integer. Correlation counters are all
`null` only in the unavailable state; complete/truncated states require every counter and the
closed arithmetic invariants.
The runtime, correlation, route-inventory, and tag count/cardinality fields used by
public-v4/analysis-v7 are
strict nonnegative I-JSON integers capped at `9,007,199,254,740,991`. Boolean/coercible/oversized
and non-finite inputs fail validation instead of losing precision on the wire. Public-v4 is not
byte or semantic compatible with v3. There is no
older-version selector, negotiation, fallback, or dual serve; restart pagination rather
than replaying a pre-v4 cursor. The public FastMCP tools retain a generic object `outputSchema` with
`additionalProperties: true`, so use the direct DTO's `schema_version` as the payload discriminator.
New signed cursor bodies also carry numeric `schema_version: 4` and `kind: "jobs"` or
`kind: "report"`. A limit is a strict nominal integer from 1 through 100; booleans, coercible
numeric values, and out-of-range integers are invalid. The service rejects request-known-invalid
schema, kind, page kind, limit, and cursor context before opaque-ID resolution, repository I/O,
snapshot-cache lookup, or snapshot construction.

Follow `next_cursor` without changing the page kind or limit. Cursors are signed and bound to the
principal, request, and content revision; restart pagination after report/key changes. Raw job or
report IDs are rejected, and missing/malformed/unauthorized identifiers intentionally collapse to
`resource unavailable`. Backing `list_job_ids` failures likewise become that stable public error
without repository exception or path detail. Queue `get_job()` `OSError`/`ValueError` failures use the
same fixed error without a retained cause/context. Request validation remains separate: an invalid
cursor, page kind, or limit retains its specific validation error before repository I/O.

Repository-backed public pages and privileged `query_findings` use separate prepared-snapshot
weighted LRUs; each is capped at 32 entries, 100,000 prepared rows, and 64 MiB of logical prepared
data. A real report read admits the complete prepared report snapshot atomically, not just the
requested page. Consequently, a one-row report request still returns `resource unavailable` when
that snapshot exceeds any ceiling. The service authenticates the report HEAD before and after
preparation. A cold process can rebuild a cursor-compatible report entry once when the authenticated
semantic revision is unchanged; otherwise the cursor is stale. Genuine HEAD-less legacy
compatibility reads are bounded and deliberately uncached.

An admitted in-process job-list drain is immutable. The cached drain retains public encoded rows,
principal-AAD AES-GCM-sealed job IDs, and fixed-size HMAC marker commitments, not plaintext raw job
IDs or report-generation tokens. For each continuation, only the rows about to be returned are
immediately reauthorized and checked against their exact keyed markers, making the check `O(page
size)`. A revoked, changed, unsealable, or tampered returned row fails closed. An unrelated off-page
change does not immediately stale the admitted drain. A cursor-free first page or pagination restart
runs a fresh full descriptor probe and observes that change under a new revision. Eviction removes
the in-process continuation guarantee. Report and job-list revisions remain keyed, principal-scoped,
lowercase 64-hex values.

If a genuine HEAD-less legacy row prevents generation-backed job-snapshot admission, `list_jobs`
uses its uncached compatibility path. It rejects an authorized enumeration above the injected
`max_items` before any status read. Logical-byte admission then reserves the canonical principal/
zero-revision context, charges each UTF-8 raw job ID before its status read, and charges each
canonical public row before digest/page work. Exact equality is accepted; the first raw-ID or row
crossing returns stable `resource unavailable`, performs no later status work, and leaves every cache
empty. This deterministic logical accounting is not Python allocation, heap, or RSS. Because the
path is uncached, a cold first page, restart, and each continuation may re-enumerate all authorized
jobs and authorize/parse each latest legacy report. HEAD-less report pages likewise re-prepare on
each request rather than gaining generation-backed continuation reuse.

The construction path additionally stops deterministic encoded-material and secret-pattern work as
soon as one candidate cannot fit the configured logical budgets. This is not a 64 MiB process RSS
guarantee. An already-loaded Pydantic `Report`, the repository's materialized job-ID list,
Python/container overhead, and the combined cache + candidate + concurrent in-flight footprint are
outside that guarantee. Public secret-matcher construction has two independent hard caps: at most
4,096 deduplicated retained patterns, and 16 KiB total UTF-8 logical work across each raw pattern plus
its normalized selected mask. Injected cache limits can only lower them to
`min(max_items, 4,096)` patterns and `min(max_bytes, 16 KiB)` work bytes. The measured value is
deterministic logical matcher input, not allocated matcher/container heap or RSS.

The retained pattern set includes deduplicated raw/lower/casefold, NFC/NFD/NFKC/NFKD, reversible IDNA,
and compressed/exploded IP spellings. Each semantic variant plus its normalized selected mask is
charged to the same 4,096-count and 16-KiB work limits; normalization families do not receive fresh
budgets. The projector accepts only a canonical marker or a mask structurally compatible with the
raw secret. An arbitrary, partial/near-raw, incompatible, or oversized `masked_value` becomes fixed
`***redacted***`, and the rejected mask is itself treated as sensitive public text. URI replacement
runs both before sanitization and as the final operation after clipping. Text replacement likewise
runs after every sanitizer and truncation marker, preventing normalization, NUL removal, URL
lowercasing, or `...` from reconstructing a known secret. A nonsecret internationalized hostname
still projects through ordinary IDNA canonicalization. Direct and bounded projection share this
logic.

Opaque job/report lookup has a separate process-local, positive-only resolution LRU. HMAC selector
keys bind the opaque principal, selector kind, public job ID, and optional public report ID. Values
AES-GCM-seal the raw selector kind and raw job/report IDs under matching AAD and use hidden repr.
Defaults are at most 32 entries and 64 KiB logical key+ciphertext. Injected snapshot `max_entries`,
`max_items`, and `max_bytes` can only reduce that capacity. An explicit report selector is one
combined job+report entry, not a redundant job entry plus report entry; a job-only entry serves
status/latest lookup. Every hit constant-time rederives the public IDs and rechecks current job
ownership. Invalid tag, type, context, transplant, or revocation evicts the entry and returns stable
`resource unavailable`; exact report generation and authenticated storage remain downstream
authority. Concurrent identical cold explicit-report selectors use selector-scoped weak-lock
singleflight when the resulting binding remains admitted. Different selectors do not head-of-line
block. An oversized binding, cache-budget pressure, local sealing RNG failure, or admission failure
serves the otherwise valid request uncached.

The resolution LRU is positive-only and process-local. An unknown or evicted selector, or any
selector after restart, performs the full authorized job/report scan; no negative cache claim is
made. Capacity below the active selector set may thrash and cause bounded per-call rebuilds, so no
universal one-build claim applies. Its 64 KiB logical cap excludes enumeration lists, in-flight work,
Python heap/overhead, and RSS. This also does not change `list_jobs` first-page cost: every cursor-free
first page/restart materializes every visible status and may authorize and parse each latest report
once. Only continuation of an admitted job snapshot performs the `O(returned page)` row
reauthorization and exact-marker work.

For a report collection, `page_total` is the exact canonical count and `page_count` is only the
current slice. `page_truncated` plus `next_cursor` pages through the remaining collection. The shared
header is a different bounded projection: seed targets and completeness issues are each limited to
100 entries while exact `target_count` / `issue_count` and `targets_truncated` /
`issues_truncated` remain visible. A collection cursor does not page the omitted completeness issues.

Operational boundaries:

- The standalone server is not attached to an in-process `JobQueue`; it reports persisted state,
  not live scan progress. A stored report is required for report pages.
- Only current jobs with repository ownership for the built-in `local` principal are visible.
  Ownerless legacy jobs are not auto-adopted and have no supported adoption command; re-run the
  analysis into a fresh current-format job.
- Public DTOs omit raw artifacts, config, snippets, and arbitrary metadata. Finding pages preserve
  raw and effective severity/risk plus `is_noise`, `confirmed`, and `likely_false_positive`.
  Completeness pages preserve stable issue/reason codes and a closed set of collection, resume,
  runtime, and graph-loss counters while retaining field allowlists, bounded pagination, opaque
  IDs, and secret/URI redaction.
- Public report and job-list revisions are keyed and principal-scoped. Public local paths collapse
  to `[local-resource]` and HTTP paths to `/[resource]`; these fixed tokens intentionally preserve
  no path equality.
- Read-only describes the MCP capabilities, not zero filesystem writes. First initialization may
  create the cache, `.public-view-key`, and a lock shard. Deleting/rotating the key changes opaque
  IDs and invalidates cursors.
- Transport is `stdio` only and has no protocol authentication. Keep it client-launched and local;
  do not expose it through a network bridge without separate authentication and isolation.
- Chromium is unnecessary for serving existing reports. It is needed only when producing a report
  through a headless scan.

### Privileged AI and Burp collaboration

`bundleInspector-mcp-privileged` is a separate, default-off stdio process for an explicitly granted
AI evidence workflow. It reloads the same canonical owned persisted report from which the dashboard
artifact was generated, but it does not receive or reproduce the dashboard's current search, facet,
or first-party-focus state. It also does not inherit the public server's implicit `local` view:
every principal, tool, job, exact report, mode, expiry, and policy revision comes from a protected
signed startup profile.
The process registers 13 base tools (`get_capabilities` plus twelve passive tools). A separately
granted collaboration tier registers six more, for 19 tools when fully enabled; the startup
profile still determines which grant-gated definitions are usable.

The installed-wheel privileged smoke checks fail-closed default-off startup, exactly 19 nonduplicate
registered and capability-advertised names, and a representative read-only chain:
`get_capabilities`, `list_authorized_analyses`, `get_analysis_manifest`, then
`get_collaboration_manifest`. It also checks canonical text/structured parity and protected-data
absence on those calls. The exhaustive all-19 handler matrix is source-level coverage and remains a
separate gate; the installed smoke does not claim to invoke every definition.

The dashboard's **AI analysis reference** and **AI finding reference** are persisted,
CSPRNG-generated, non-authorizing join labels. They are provisioned only after an owned canonical
final report has committed successfully; persistence failures and ownerless outputs remain
presentation-only and expose no labels. Legacy, stale, foreign, or presentation-only reports expose
no fallback label.
Presentation-only `convert` discards any supplied join context and never mints one. Give available
labels to the AI; it first resolves them through `list_authorized_analyses` and `query_findings`,
then pins the
returned `analysis_revision`. A dashboard reference is never derived from a raw ID, does not grant
access or carry browser filters, and changes the keyed projection revision when it is reissued.
Only explicit `query_findings` arguments narrow the privileged finding set.

Every privileged tool returns canonical-equivalent JSON text and `structuredContent` in one closed
top-level envelope. Success is `schema_version: "mcp-ai-1"`; an expected or unexpected execution
failure is `schema_version: "mcp-ai-error-1"` with MCP `isError=true`. The static
`bundleinspector://capabilities` resource deliberately remains a direct canonical
`CapabilityDocument`; only the `get_capabilities` tool wraps that document as success data.
Capability negotiation advertises the `mcp-ai-analysis-7` (analysis-v7),
`passive-privileged.v7`, and collaboration-v2 data-contract families while the outer success/error
envelope versions remain unchanged. Analysis-v7 reports the persisted parser backend, closed
correlation quality, aggregate provenance
availability, and tag projection loss while tag filters inspect the complete canonical set. Its
runtime feature exposes only a closed state/reason pair; it does not expose public-v4's
`observed_request_count`, and a host must not infer a count from that omission.
Request-contract structural header/query/body names are sanitized with a name-aware path:
ordinary names retain their typed slot, but a detected secret embedded in any name is masked before
projection. Every material analysis claim carries a typed `EvidenceRef` that binds the exact
analysis and projection
revisions to a scoped evidence digest and, where applicable, a finding, asset, coordinate space, and
non-empty span. It is a non-authorizing citation returned with the claim, not a separate resolver
tool or a substitute for the surrounding finding/asset identity. Preserve the exact returned
reference when grounding a host answer or conclusion. It is distinct from collaboration
`cited_evidence_refs`, which contains previously appended validation-event IDs.
Before emission, every nested string value and mapping key must already be a fixed point of both
credential redaction and local-path sanitization. The only local-path exception is the explicitly
approved `get_source_slice.text` field; it still must be a credential-redaction fixed point.
Complete HTTP(S) and protocol-relative URLs are preserved atomically by the path classifier.
Canonical replayable-HTTP normalization may remove their query or fragment. Client-route inventory
instead preserves route identity, including `#/admin`, `/admin#settings`, and
`/search?tab=admin`. Ambiguous generic-scheme `abcD:/...` forms and case-insensitive macOS
`/users/...` aliases that collide with routes are documented precision limits.

`query_findings` supports exact `is_noise`, `confirmed`, and `likely_false_positive` boolean
filters. Severity/risk filtering and sorting use the effective operational values while each
summary retains the raw values for audit. Privileged replacement-index construction reuses the
semantic candidate and compatible-mask rules above, but applies fixed 4,096-pattern and 16-KiB
logical pattern+mask hard ceilings. A crossing fails with fixed, non-reflective privileged projection
error text rather than dropping a secret pattern. Every privileged scalar forwards its field output
ceiling to known-secret replacement before ordinary scalar sanitization/truncation. Source-slice
redaction forwards the candidate's `max_utf8_bytes` as a conservative replacement-output ceiling,
then clips the completely redacted result by UTF-8 bytes with the `...` marker inside that ceiling.
These controls bound forward expansion and deterministic matcher work, not matcher/container heap or
process RSS.

Runtime observation comes from
`runtime-observation-marker-v2` and evidence version 2. It projects as `available`, `truncated`,
`not_collected`, or `unavailable`; malformed, unsupported, or integrity-invalid telemetry reports
`collector_telemetry_invalid`, while request/WebSocket retention overflow reports
`headless_runtime_observation_limit` and stays partial. `request_blocked` records an attempted but
undispatched request. HTTP evidence distinguishes `response_absent`, authentication outcomes,
redirects, client/server errors, and success. WebSocket evidence separately distinguishes request
sent, handshake confirmed, frames, and socket error. An analysis kind alone does not imply runtime
evidence, and a collected marker with zero observations is distinct from `not_collected`.
`observed_request_count` covers response-observed HTTP(S) requests only; the privileged manifest
exposes only runtime availability and safe reason, not counts or HTTP/WebSocket URLs.
Every manifest/context availability row is explicit: `available` has no reason, while every reduced
state has a stable non-empty reason. Disabled collaboration uses
`collaboration_tier_not_enabled`; enabled collaboration with no journal evidence uses
`collaboration_evidence_not_collected`. In the latter state, continue with
`get_collaboration_manifest` and `query_validation_evidence`; do not infer that external validation
is available. An unprovisioned source-disclosure service reports `source_disclosure_not_provisioned`,
while a provisioned service that cannot resolve the artifact reports `source_artifact_unavailable`.

Authorized-analysis listings, finding queries, completeness issues, provenance, correlation
neighborhoods, request-contract fields/notes, flow steps, collaboration handoff history,
validation evidence, and feedback pages carry exact totals and revision/context-bound signed
cursors. Follow `next_cursor` without changing the selector, filter, limit, or graph/flow budget;
tampered, stale, cross-tool, or cross-context reuse fails closed. A truncated source slice is the
deliberate anti-stitching exception: it has no continuation cursor and its undisclosed source extent
uses a tagged unknown total.
Count-limited truncated pages return exactly their requested capacity. The byte-aware
`query_findings`, `get_completeness`, `get_provenance`, `get_correlation_neighborhood`,
`get_request_contract`, `get_collaboration_manifest`, `query_validation_evidence`, and
`get_feedback_overlay` pages instead return the deterministic largest final-DTO prefix at or below
96 KiB. If byte limiting leaves undisclosed rows and underfills the requested count, that truncated
page is valid only when the signed cursor advances by the actual returned prefix and canonical data
is between 64 and 96 KiB. Terminal and count-filled pages may be smaller. Graph offsets advance by
the actual node-first and then edge prefix, so draining unchanged cursors
is lossless. Reason codes, analysis stages, completeness issue and capped-pass identities,
neighborhood edge types, and provenance kinds/attributes remain closed vocabularies. Unknown or
component-inconsistent vocabulary fails closed.
The wire also preflights canonical tool data at 128 KiB and rejects any complete host-visible
`CallToolResult` above 256 KiB. `PRIVILEGED_EFFECTIVE_LIMITS.combined_read_payload_bytes`
advertises `262144` as both its default and hard maximum.

Capability negotiation uses only the closed `mcp-ai-capabilities-2` document; there is no v1
fallback. The public/future profile leaves the unserved artifact, authority-aggregate, and
normalized-line physical limits `null`, but publishes the normative disclosure defaults/hard
maxima (20 candidates, 10%/64 KiB versus 20%/256 KiB never-full budget, 1/4 plans, 30/60-second
TTL). Every profile declares `percentage_rounding="floor"` and
`combination="minimum"`. The privileged profile publishes its enforced values: 64 MiB per exact artifact, 64 MiB
aggregate authority scan, 1,000,000 lines, 20 candidates, 10% capped at 64 KiB and never full, one
plan, and 30-second TTL, with default equal to hard maximum.

`PERF-003: NOT_MET` is a formal `G2`/`G8` blocker. A 16 KiB slice from a 100 MiB artifact with
bounded range reads and no more than 32 MiB additional RSS is not implemented by the current
whole-envelope AES-GCM reader and full line index. The enforced 64 MiB pre-provider cap is truthful
availability behavior, not evidence that the future chunk/range performance gate passes.

`get_analysis_manifest` is not pageable, so its rule registry reports `rule_identities_total` and
`rule_identities_truncated` explicitly. The returned sorted unique prefix contains at most 1,000
identities and is shortened further when needed to keep the final manifest at or below the 96 KiB
producer target.

The source workflow is `get_finding_context` -> `plan_source_disclosure` -> `get_source_slice` ->
`cancel_source_disclosure_plan`. A production generation-aware report that contains any `SECRET`
finding must carry a valid raw-free source redaction authority authenticated by the exact report
commit key. A report with no secret finding records authority as not required. Missing legacy
authority, malformed or tampered authentication, incomplete recovery, and ambiguous proof evidence
all make source unavailable. `get_finding_context` then issues no anchor, and
`plan_source_disclosure` / `get_source_slice` reject any surviving stale anchor or plan before
ledger reservation or commit.

Production finding-to-asset selection is exact and unique. The finding's
`(evidence.file_url, evidence.file_hash)` must match precisely one report asset's
`(asset.url, asset.content_hash)`; zero or duplicate matches are unavailable. The artifact family
used for source access is that authenticated asset's `normalized_hash` when present, otherwise its
original `content_hash`, together with the authenticated byte size.

`get_finding_context` returns a v4 (`BISA4`) opaque, nonce-randomized AES-GCM anchor. Its encrypted
payload binds the protected principal/policy, raw job scope, authority-bound analysis and projection
revisions, normalized-hash source family, authenticated asset byte size, keyed source revision,
finding, line, and the opaque asset reference issued by finding context. The token contains no
readable JSON, raw job, artifact hash, size, path, or line value. Bit changes, a different
key/context, and the former transparent signed-token format all fail closed. The earlier AEAD
`BISA3` format is also rejected. Reissuing the same semantic anchor produces an unlinkable token,
while a new engine with the same protected key can authenticate it after restart.

The production reader opens only the named raw job's existing sealed JS entry. It does not create or
migrate directories or keys, consult mutable plaintext metadata for redirection, or search another
authorized job. Before returning bytes it enforces the authenticated expected size against the
bounded `BIC1` envelope, authenticates AES-GCM with the exact file identity, verifies decrypted
length, and verifies normalized SHA-256. Authority recovery is request-local and reads each required
source family once.

In `plan_source_disclosure` and `get_source_slice`, the last artifact-provider await is an
authorization boundary, not an authorization snapshot. Immediately after that await and before
the synchronous reserve/commit, the service checks the grant with a fresh clock, requires canonical
finalization, compares the exact storage generation when supported, and recomputes the complete
authority-bound `AnalysisRef`; any expiry, overwrite, finalization removal, generation drift,
authority removal, or revision drift leaves the ledger unchanged. The current Phase-B contract is
locked by 39 cases. Authority
construction/recovery and source slicing use the same strict bounded
`normalized_utf8` byte-coordinate owner. CRLF is one terminator; lone CR, LF, U+2028, and U+2029
also advance one line. A candidate cap ending inside a two-, three-, or four-byte UTF-8 scalar is
rejected before ledger mutation instead of emitting replacement text.

The persisted authority contains only bounded non-secret identities, spans, sizes, hashes, and
domain-separated authentication values. Recovered secret values never enter canonical report
fields, audit logs, disclosure/collaboration journals, or public MCP output; they exist only in the
bounded request-local replacement index used to redact the approved slice.

Security remediation status: **REMEDIATED in the current repository implementation and
repository-tested within the named matrices**. The former `VAL-039`
**percent-encoded partial-slice** and **form-urlencoded plus full-slice** disclosures are covered by
bounded transform-aware decoding with original-byte provenance, interval-first masking, exact/+1
work limits, and final output closure. The actual RuleEngine -> passive service -> FastMCP route is
included. This result is bounded to the tested encodings and contracts and is not a universal claim
that every future credential representation is known.

A generation-aware persisted report uses `SourceRedactionAuthorityV2` for cooked JavaScript and
static-composition secrets. It stores no raw credential and no SHA-256 of the raw credential.
Domain-separated keyed authentication binds ordered, multiplicity-preserving recipes from decoded
coverage to normalized-UTF-8 identity, string-escape, and template-escape spans. Exact artifact
recovery replays each recipe into request-local replacements and protected intervals keyed by
normalized content family. Interval overlap is masked before transform matching. Missing,
malformed, tampered, ambiguous, unsupported, over-budget, or unrecoverable authority makes source
unavailable before provider/ledger effects while ordinary sanitized report intelligence remains
readable.

Generationless direct/custom callers have no authenticated recipe plane. The service therefore
denies source before anchor resolution, provider read, reservation, or commit for an actual
RuleEngine `static_composed=true` secret, a present but non-boolean `static_composed` marker, or an
exact/subclass v2 authority that cannot be recovered in that path. Missing/`false` remains a
compatibility allowance for legacy contiguous raw secrets and verified single cooked literals.
Custom integrations must fail closed for composed or ambiguous provenance instead of using that
allowance as a claim of persisted-authority equivalence.

Canonical storage retains deterministic full asset discovery provenance for static, manifest, and
manifest-only attribution. Public MCP exposes a sanitized summary, while privileged analysis-v7
exposes a closed, bounded, redacted projection with explicit availability/truncation; neither
exposes the internal authority or raw stored paths, headers, or credentials. Dashboard rendering
uses finding-aware decoded provenance for cooked literals, static concatenation, templates,
repeated/reversed spans, and noncontiguous composition evidence. The result remains one offline
self-contained `file://` file. The 32 MiB threshold is telemetry only and never triggers a server.

The maintained operational pipeline gate passes the same 53 committed cases through the
direct engine, four local shards, and four real-loopback remote shards in two discovery orders. The
2026-07-29 certificate checks 2,765 adjudicated predictions plus 383 unadjudicated findings, 3,148
total findings, shard totals 1,228 / 780 / 537 / 603, and eight local plus eight remote persisted
reports in 190.38 seconds. Direct/local/remote semantic output has SHA-256
`e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717`. The gate checks
semantic/provenance/completeness/correlation-quality parity,
static/manifest/manifest-only discovery, authenticated repeated persistence, sanitized `Report`
payload equality, and trusted `dashboard_join_context` structure. It does not execute
`PublicReportProjector`, `PrivilegedAnalysisProjector`, or `DashboardReporter`;
dashboard/public/privileged MCP behavior is covered by separate synthetic/contract tests. This is
not a 53-case dashboard/MCP end-to-end certificate.

The 383 unadjudicated findings are outside the labeled FP/FN denominator and therefore do not
support a precision or recall percentage. This operational PASS certifies deterministic parity for
the recorded fixtures; it does not certify every emitted finding as true, arbitrary external
JavaScript, route reachability, live-target behavior, or production-model analysis quality.

The gate runs with `use_headless=False`. Its pytest node is always selected by the complete pytest
suite and the CI branch-coverage command. The `no_cover` marker pauses coverage tracing only for the
wall-clock-sensitive call phase and does not skip the test; that call path does not contribute to
the aggregate coverage percentage. Headless Chromium, public-Internet behavior, an external target,
Claude Desktop, Burp, and production model quality remain outside this result.

A plan accepts 1-20 unique anchors. `before`/`after` are clamped to 50 lines,
`max_utf8_bytes` is 1-16,384, and optional `purpose_code` is a 1-160 character safe token. Candidate
admission is atomic: an anchor is either represented completely by accepted plan items or appears
once in `rejected`, never both. Overlap is charged once, including overlap with previously committed
bytes. The same idempotency key succeeds only for the exact normalized anchors, context, byte caps,
purpose, and TTL; changing any of them fails closed. Plan IDs are random opaque identifiers and the
audit record binds a one-way digest of the canonical candidate facts rather than recording source
text.

Each plan item describes a non-empty raw `normalized_utf8` interval of at most 16,384 bytes. Fetch
commits that interval before disclosure, masks credentials over the complete interval, then applies
a second 16,384-byte UTF-8 output ceiling including the `...` marker. `byte_start`, `byte_end`,
`byte_length`, line coordinates, and durable budget charge continue to describe the raw interval;
`truncated=true` reports either raw-window capping or post-redaction output clipping. The 32-hex
`scoped_digest` is a domain-separated keyed equality token bound to the principal, analysis/source,
plan, item, anchors, raw coordinates, and returned text. It is not a content hash and cannot be used
to test offline source or password candidates.
The slice `EvidenceRef` repeats that digest plus the exact finding, optional asset, coordinate space,
and raw byte span. Exact replay and same-key restart preserve that subject; tampering or
asset/finding tuple drift fails before disclosure. An explicit direct-engine call without an asset
keeps `asset_ref=null`.
The candidate's `max_utf8_bytes` caps both its raw interval and its post-redaction UTF-8 output;
merged items use the minimum cap of all contributing candidates. The schema additionally limits
`text` to 16,384 characters, while runtime validation separately limits its encoding to 16,384
UTF-8 bytes. Rejection reasons are closed to `INVALID_SPAN`, `PER_CALL_LIMIT`, and
`BUDGET_EXCEEDED`.

For an immutable source asset of `N` bytes, the shipped runtime's exact default family budget is
`max(0, min(64 KiB, N//10, N-1))`. The DTO contract also recognizes the separately gated hard
profile `max(0, min(256 KiB, N//5, N-1))`, but the shipped server does not emit that profile.

`reserved_bytes` is plan-local: it is the unique union of that plan's currently uncommitted item
intervals. It may overlap an earlier durable commit or another live plan, so it is not the marginal
global charge and must not be added to `committed_bytes` to derive the remainder. `remaining_bytes`
is the authoritative global value after the ledger unions every committed and live-reserved
interval for the principal/content family.
Cancellation fields are also plan-local: `released_uncommitted_bytes` is the reservation union
removed from that plan, not necessarily a decrease in global charge, and
`retained_committed_bytes` is that plan's committed-item union rather than the family's total.

Cancel and exact terminal replay remain available only until the original plan expiry, never longer
than 60 seconds. Expiry and cancellation release uncommitted reservations and bounded replay state,
but durable committed unique-byte charges and their immutable asset sizes survive cancellation,
expiry, and restart. There is no cursor or caller-selected offset that can reconstruct the remaining
source.
Cancel replay is bound to the original plan and exact idempotency key by a dedicated keyed digest;
a changed key fails closed. The sealed ledger owns a nonblocking process-lifetime exclusive sibling
lease. Contention, fork-child reuse, unsupported Windows remote storage, and WSL `9p`/`drvfs`
shared paths fail closed. Native local Windows and native POSIX/WSL filesystems use OS lock
lifetime, so explicit close or process exit releases the lease.

Request-contract `names_truncated`, `body.fields_truncated`, and `notes_truncated` are independent
unrecoverable source/policy-loss flags rather than page omission: the current page may have no
cursor while the outer envelope remains partial/truncated. At most the first 100 raw notes are
inspected and retained. Name loss contributes `REQUEST_CONTRACT_NAME_LIMIT`, body-shape loss
contributes `REQUEST_CONTRACT_SOURCE_LIMIT`, and note loss contributes
`REQUEST_CONTRACT_NOTE_LIMIT`; any of them makes the outer total unknown with
`REQUEST_CONTRACT_SOURCE_EXTENT_NOT_COMPUTED`.
Field selectors contain at most 200 unique bounded names and match exact redacted projected names
before the 200 combined header/query-name and 50 body-field source caps. Detector-provided upstream
loss is independent of those local caps, and upstream `notes_truncated=true` remains true even when
the currently visible notes do not exceed the first-100 local policy.

Create a private key and sign a closed startup payload:

```bash
bundleInspector-mcp-config init-key --key /private/bundleinspector-mcp.key
bundleInspector-mcp-config sign --key /private/bundleinspector-mcp.key \
  --input /private/privileged-payload.json --output /private/privileged.json
bundleInspector-mcp-privileged --config /private/privileged.json \
  --config-key /private/bundleinspector-mcp.key
```

There are five independent stored top-level key domains: per-job `.checkpoint-key`, per-artifact-root
`.artifact-key`, per-job `.report-head-key`, cache-root `.public-view-key`, and the separately supplied
privileged `--config-key`. The startup key's five derived runtime subkeys are not additional stored
domains. Current report writes commit payload -> authenticated exact-report HEAD -> authenticated
latest-report HEAD. Reads authenticate the HEAD and enforce a 64 MiB pre-parse limit. If either HEAD
remains, a missing, wrong, or replaced `.report-head-key` fails hard; restore the exact key rather
than manufacturing a replacement or deleting HEADs. `BIC1` AES-GCM with path-name AAD covers
JS/AST/source-map payloads only. Asset metadata is not `BIC1`-encrypted or authenticated: it is
`redact_tree`-sanitized plaintext JSON. Writable payload and metadata access shares the per-root
`.artifact-key` generation lease. Metadata has symmetric read/write admission at 8 MiB (8,388,608
bytes), reads receive model validation, and metadata is excluded from encrypted-entry
migration/preflight. The exact limit is accepted; `+1` raises `ValueError` before any target write.
Keep the artifact root inside the private local trust boundary.

**Artifact recovery and lease boundary.** JS/canonical-AST/source-map plaintext writes and reads are
symmetric at the 67,108,864-byte limit; sealed readers allow the exact plaintext size plus the
32-byte `BIC1` envelope overhead. The exact limit is accepted; `+1` raises `ValueError` with no
target. A missing key beside an empty cache or fully valid legacy plaintext may be created after
bounded validation and then migrate those entries. Any unverified sealed, invalid, oversized, or
unsafe candidate instead raises `ArtifactKeyUnavailableError` with no key or payload mutation.
Under an existing key, invalid existing entries remain unchanged and isolated while unrelated work
stays writable; known-plaintext recapture repairs only its requested same-SHA path. Portable
casefold aliases raise `ArtifactPathAliasError` at startup or late access. Deep JSON
`RecursionError` becomes `ValueError`, and every writable live access reads the 32-byte disk key and
uses `compare_digest` against the in-memory generation.

The single `.artifact-key` generation lease serializes writable stores, cleanup, and writable
`ArtifactStore` reads. A real subprocess verifies contention, release, commit, and readback. Pre-set
cancellation raises `AtomicRepairCancelledError` before lease entry; a token set after that check
cannot interrupt a thread already blocked in the OS file-lock call. `ExistingArtifactReader` is
mutation-free and outside the lease on its direct bounded path.

In the post-fix operational replay, a 3,227,780-byte TypeScript source produced a 68,141,120-byte
canonical AST. First run and resume both returned retryable `ast_persistence_failed`
(`retryable=true`), retained checkpoint `normalize`/partial with `parse_complete_assets=0` and
`ast_hash=null`, created no AST target, and had no `AtomicReadLimitError` or hard crash. AST and
metadata admission runs after complete serialization, so it protects stored readability rather
than parser/redaction/serialization peak allocation. Multi-SHA throughput may be lower under the
single lease, and there is no throughput or p95 benchmark. OS-lock wait, full-directory
portable-alias scan, and cleanup duration have no fixed work/time bound. Hostile namespace
replacement is outside the cooperative threat model. See
[Storage key domains, encryption, and redaction](CONFIG_REFERENCE.md#storage-key-domains-encryption-and-redaction)
before backup, migration, or rotation.

This example grants one exact remote report and one exact local report. Replace every identifier,
hash, target, scope label, and expiry with reviewed values from your cache and authorization policy.
The order of `grant.analysis_ids` must exactly match the analysis order.

```json
{
  "schema_version": "bundleinspector.privileged-startup/v2",
  "cache_dir": "/absolute/path/to/.bundleInspector/cache",
  "passive": {
    "grant": {
      "principal_id": "local",
      "tier": "passive-privileged",
      "analysis_ids": ["remote-job", "local-job"],
      "permitted_tools": [
        "list_authorized_analyses",
        "get_analysis_manifest",
        "query_findings",
        "get_finding_context",
        "get_completeness",
        "plan_source_disclosure",
        "get_source_slice",
        "cancel_source_disclosure_plan",
        "get_provenance",
        "get_correlation_neighborhood",
        "get_request_contract",
        "get_flow_path"
      ],
      "expiry_epoch_seconds": 2000000000,
      "nonce": "passive-profile-001",
      "policy_revision": "passive-policy-v1"
    },
    "analyses": [
      {"raw_key": "remote-job", "report_id": "remote-report-id", "analysis_kind": "remote"},
      {"raw_key": "local-job", "report_id": "local-report-id", "analysis_kind": "local"}
    ]
  },
  "collaboration": {
    "grant": {
      "principal_id": "local",
      "tier": "collaboration-privileged",
      "analysis_ids": ["remote-job", "local-job"],
      "permitted_tools": [
        "create_validation_handoff",
        "get_collaboration_manifest",
        "append_validation_evidence",
        "query_validation_evidence",
        "append_feedback_assessment",
        "get_feedback_overlay"
      ],
      "expiry_epoch_seconds": 2000000000,
      "nonce": "collaboration-profile-001",
      "policy_revision": "collaboration-policy-v1"
    },
    "analyses": [
      {
        "raw_key": "remote-job",
        "report_id": "remote-report-id",
        "analysis_kind": "remote",
        "scope_claim_ref": "reviewed-remote-scope",
        "scope_claim_revision": "remote-scope-v1",
        "allowed_producer_modes": ["passive_observation", "a1_manual"],
        "local_target_mappings": []
      },
      {
        "raw_key": "local-job",
        "report_id": "local-report-id",
        "analysis_kind": "local",
        "scope_claim_ref": "reviewed-local-scope",
        "scope_claim_revision": "local-scope-v1",
        "allowed_producer_modes": ["passive_observation"],
        "local_target_mappings": [
          {
            "selector": {"content_hash": "0000000000000000000000000000000000000000000000000000000000000000"},
            "target_url": "https://staging.example/static/app.js",
            "canonical_target_ref": "reviewed-staging-app-js",
            "observation_mode": "passive_observation",
            "issued_at": 1700000000,
            "expires_at": 1999999999
          }
        ]
      }
    ]
  }
}
```

The input example intentionally omits `dashboard_analysis_ref` and `expected_analysis_revision`.
Before signing schema v2, the helper authenticates the owner-authorized exact report HEAD snapshot,
derives those two commitments, and overwrites any caller-supplied values; the collaboration binding
receives the identical pair. `report_id: null` carries neither commitment and is a nonselectable
compatibility row, not a moving "latest" deep-access selector. Schema v1 is rejected with
`startup payload schema v1 is unsupported; re-sign the profile using v2`. If report semantics are
replaced under the same ID, the exact signed binding becomes unavailable until it is re-signed.
Exact HEAD-less legacy reports cannot be newly signed. Pin returned revisions/cursors on every query.
A local analysis cannot infer a live target: it needs exactly one authenticated mapping selected by
`raw_asset_id` or `content_hash`. Missing, ambiguous, stale, or expired mappings fail closed.

Register this server next to the Burp MCP that is already configured in the host. The Burp command is
installation-specific; BundleInspector does not discover or launch it.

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

No LLM runs inside either BundleInspector MCP process. The host model/client performs the AI
analysis, chooses each BundleInspector or Burp tool, obtains any required user approval, and owns the
sequence. Neither server starts `scan`/`analyze`, performs a re-scan, or chooses a next step.

The intended host sequence is:

1. Resolve the dashboard references, read the manifest, and pin `analysis_revision`.
2. Query findings and bounded context/source/request/flow/provenance evidence.
3. Call `create_validation_handoff`; it returns structured target and subject bindings but no
   credential, execution permission, Burp server name, or tool name.
4. Let the host call its independently authorized Burp MCP. Prefer existing history
   (`passive_observation`). Use `a1_manual` only when the external tool performs its own per-call user
   confirmation and scope enforcement.
5. Copy only the bounded metadata into `append_validation_evidence`, using the exact handoff subject
   and current evidence parent revision.
6. Re-query the returned evidence revision, then optionally append and read a cited
   `supports | refutes | inconclusive` feedback overlay.

`create_validation_handoff`, `append_validation_evidence`, and `append_feedback_assessment`
preflight their exact typed result inside the locked journal update. If it would exceed 96 KiB, the
call returns `BUDGET_EXCEEDED` before mutating the journal; reduce the subject or observation batch
and retry with a valid idempotency key. Collaboration read pages use the same signed, byte-aware
continuation rules described above.

Current collaboration evidence is deliberately conservative:

- BundleInspector performs zero Burp/target/process I/O. The multi-MCP host does the sequencing.
- The BundleInspector servers contain no LLM and no autonomous tool loop. A model in the host reads
  the bounded DTOs and decides whether and how to continue.
- Imported observations are `caller_asserted_unverified`; comparison is always
  `comparison_unavailable`. They never rewrite detector findings, scores, or the dashboard report.
- The collaboration sidecar and privileged audit are sealed and restart-durable, but this runtime has
  no independent monotonic/OS-keystore anchor to detect rollback to an older valid ciphertext.
- A write intent is audited before collaboration mutation, but the post-commit audit-success record
  is not in the journal transaction. If that final audit append fails, an idempotent journal mutation
  can already be durable while the call reports an error. A durable outbox/shared transaction is
  still required to close that recovery boundary.
- The deterministic BundleInspector contracts and mock host-mediated local/remote chaining are
  repository-tested. The A2 active tier is disabled and unimplemented. A real installed Burp MCP,
  its live tool schemas, Claude Desktop behavior, and an authorized live target remain
  `NOT_ASSESSED` until the external certification gate runs; do not describe the mock round trip as
  that certification.
- The dashboard remains a self-contained `file://` artifact. Its size never auto-starts either MCP
  server; the host must explicitly launch the configured stdio processes.
- A successfully persisted, owned current-format report in the exact configured cache is required.
  If persistence failed, the cache is ownerless/legacy, or the wrong cache/profile is used, the
  dashboard HTML can still open while privileged MCP selection remains unavailable.

---

## 🧭 CLI Reference

Invoke as the console command **`bundleInspector`** (or `python -m bundleInspector.cli`). Global options: `--version`, `--help`.

```
bundleInspector [scan | analyze | convert | version]
```

### `scan <urls…>` — remote

Crawl and analyze one or more live target URLs (at least one URL required).

| Flag | Default | Description |
|---|---|---|
| `--config PATH` | — | Load a YAML/JSON config file (merged; CLI flags win) |
| `-s, --scope PATTERN` | seed domains | Allowed domain pattern, e.g. `*.example.com` (repeatable) |
| `-c, --cookie name=value` | — | Session cookie (repeatable) |
| `-H, --header name:value` | — | HTTP header (repeatable) |
| `-d, --depth INT` | `3` | Crawl depth |
| `-r, --rate-limit FLOAT` | `1.0` | Seconds between requests (per domain) |
| `--no-headless` | headless on | Disable the headless browser collector |
| `-o, --output PATH` | `bundleInspector_report.<ext>` | Report output path |
| `-f, --format {json,html,sarif}` | `html` | Report format; `html` renders the self-contained dashboard |
| `-w, --wordlist {all,endpoints,paths,params,domains,dirs}` | — | Also emit fuzzing wordlists |
| `--api-map` | off | Also emit `api_map.json` + `api_map.txt` |
| `--headers-file PATH` | — | Load headers from a `Name: Value` text or JSON file |
| `--bearer-token TOKEN` | — | Sets `Authorization: Bearer <token>` |
| `--basic-auth user:password` | — | HTTP Basic auth (must contain `:`) |
| `--user-agent STRING` | Chrome UA | Custom User-Agent |
| `--cookies-file PATH` | — | Import cookies (JSON / Netscape / header string) |
| `--cookies-from {chrome,firefox,edge,chromium}` | — | Import cookies from a local browser (mutually exclusive with `--cookies-file`) |
| `--rules-file PATH` | — | Load custom regex/AST/semantic rules |
| `--job-id ID` | auto-uuid | Persistent job id for cache/resume |
| `--resume` | off | Reuse the latest stored report/checkpoint for the job id |
| `--fail-on {info,low,medium,high,critical}` | — | Exit code **2** if any finding is at or above this severity (CI gate) |
| `--allow-private-ips` | off | Allow a target that resolves to a **private/internal** IP (RFC1918/CGNAT/ULA) for **authorized** internal/dev-server testing. Loopback, cloud-metadata (`169.254.169.254`), multicast & reserved ranges stay blocked. |
| `--chains` | off | After the findings, print unified **ATTACK CHAINS** — the sink indicator + the CONFIRMED dataflow (`taint_flow`) + the upload↔sink correlation grouped per sink, so the reported `source → flow → sink` path (plus linked upload surface and same-file endpoints for replay) reads as one chain. Confirmed vs name-heuristic **candidate** chains are labelled; CONFIRMED is a scanner classification, not exploit proof. |
| `--first-party-only` | off | **Noise reduction (non-destructive).** Vendor-file findings (`[3p:<lib>]`) **and** likely-false-positives (see [Noise reduction & triage](#noise-reduction--triage)) are always **labelled** and **sorted to the bottom**; this flag additionally **hides** them from the *console* for cleaner triage. Nothing is dropped from the saved report, and detection is unchanged. |
| `-v, --verbose` / `--debug` / `-q, --quiet` / `--no-banner` | — | Output verbosity controls |

### `analyze <paths…>` — local, no network

Analyze local files, directories, or glob patterns (at least one path required).

| Flag | Default | Description |
|---|---|---|
| `--config PATH` | — | Load a YAML/JSON config file |
| `-r, --recursive / --no-recursive` | recursive | Recurse into directories |
| `--include-json` | off | Also analyze `.json` files |
| `-o, --output PATH` | `bundleInspector_local_report.<ext>` | Report output path |
| `-f, --format {json,html,sarif}` | `html` | Report format; `html` renders the self-contained dashboard |
| `-w, --wordlist {…}` / `--api-map` | — | Same as `scan` |
| `--rules-file PATH` | — | Custom rules |
| `--job-id ID` / `--resume` | — | Cache / resume |
| `--fail-on {info,low,medium,high,critical}` | — | Exit code **2** if any finding is at or above this severity (CI gate) |
| `--chains` / `--first-party-only` | off | Same as `scan` (attack-chain view / vendor + likely-FP hiding) |
| `-v, --verbose` / `--debug` / `-q, --quiet` / `--no-banner` | — | Verbosity |

> ⚠️ **`-r` differs per command:** in `scan` it is `--rate-limit`; in `analyze` it is `--recursive`.

### `convert <report>`

Convert an existing report between formats. Input is a BundleInspector JSON report, or a BundleInspector-generated HTML report (which embeds its JSON).

| Flag | Default | Description |
|---|---|---|
| `-f, --format {json,html}` | `html` | Target format (no SARIF here) |
| `-o, --output PATH` | `report.<format>` | Output path |

### `version`

Prints `BundleInspector version 0.1.0`.

---

## Configuration

Configuration comes from two sources that **merge** — CLI flags override values from a config file:

1. **A YAML or JSON file** via `--config` (on both `scan` and `analyze`). `.yaml`/`.yml` use the
   direct PyYAML dependency. A tested subset parser is used only if PyYAML cannot be imported (and
   for PyYAML's specific unknown-escape compatibility case); anything else is parsed as JSON.
2. **Direct CLI flags** (see above).

A config file mirrors the `Config` model. Example:

```yaml
scope:
  include_subdomains: true
  third_party_policy: tag_only        # analyze | skip | tag_only
crawler:
  max_depth: 2
  rate_limit: 1.25
  use_headless: true
  interactive_clicking: false          # OFF by default (see Safety)
  block_state_changing_requests: true  # ON by default (see Safety)
rules:
  min_confidence: low
  client_side_gating_enabled: true
  dormant_endpoint_detection_enabled: true
output:
  format: html
```

### Config reference

**`scope`** — first- vs third-party scoping

| Field | Default | Purpose |
|---|---|---|
| `allowed_domains` / `denied_domains` | `[]` | Allow / block domain patterns |
| `include_subdomains` | `true` | Seed domains also allow `*.domain` |
| `allowed_paths` / `denied_paths` | `[]` | Allow / deny path prefixes |
| `third_party_policy` | `tag_only` | `analyze` \| `skip` \| `tag_only` |
| `cdn_patterns` | 16 built-ins | Known CDNs for first/third-party heuristics |
| `allow_private_ips` | `false` | Permit authorized RFC1918/CGNAT/ULA targets; loopback/metadata/reserved remain blocked |

**`auth`** — credentials (cookie/header/bearer/basic names and values reject CR/LF/NUL;
transport-controlled headers are rejected)

| Field | Default | Purpose |
|---|---|---|
| `cookies` | `{}` | `{name: value}` map |
| `headers` | `{}` | Arbitrary HTTP headers |
| `bearer_token` | `null` | `Authorization: Bearer <token>` |
| `basic_auth` | `null` | `(user, password)` → Basic auth |

**`crawler`** — remote crawl/download behavior

| Field | Default | Purpose |
|---|---|---|
| `max_depth` | `3` | Recursive crawl depth |
| `max_pages` | `100` | Max pages for recursive collectors |
| `max_js_files` | `1000` | Cap on downloaded JS assets |
| `rate_limit` | `1.0` | Seconds between requests (per domain) |
| `max_concurrent` | `10` | Concurrent request cap |
| `request_timeout` / `page_timeout` | `30.0` / `60.0` | HTTP / browser-nav timeouts (s) |
| `max_redirects` / `follow_redirects` | `10` / `true` | Redirect handling |
| `use_headless` | `true` | Headless browser collector |
| `headless_wait_time` | `2.0` | Wait after page load (s) |
| `explore_routes` | `true` | Route-link exploration |
| `max_route_exploration` | `20` | Route/click exploration cap |
| **`interactive_clicking`** | **`false`** | Click buttons/tabs to trigger lazy JS — **off by default** (see Safety) |
| **`block_state_changing_requests`** | **`true`** | Block state-changing requests the UI driving induces — **on by default** |
| `max_retries` / `retry_delay` | `3` / `1.0` | Retry count / base delay |
| `max_file_size` | `10 MB` | Max remote/local JS body size; `0..67,108,864` bytes (64 MiB) |
| `user_agent` | Chrome UA | Remote-scan User-Agent |

**`parser`**

| Field | Default | Purpose |
|---|---|---|
| `extract_strings` / `extract_calls` / `extract_imports` | `true` | Enable the corresponding IR features |
| `beautify` | `true` | Reflow eligible plain JS before parse; TS/JSX and literal-loss candidates remain raw-equivalent |
| `resolve_sourcemaps` | `true` | Resolve inline + external source maps |
| `beautify_max_bytes` | `1_000_000` | Skip beautify above this size |
| `tolerant` / `partial_on_error` | `true` / `true` | Tolerant / partial parsing |
| `build_call_graph` | `true` | Build call edges used by analysis/correlation; `false` skips them |
| `analysis_worker_timeout` | `30.0` | Per-asset process-worker deadline in seconds (`0.1` through `600`) |

**`rules`**

| Field | Default | Purpose |
|---|---|---|
| `enabled_categories` | `[endpoint, secret, config, domain, flag, debug, sink, upload]` | Active rule categories |
| `min_confidence` | `low` | `low` \| `medium` \| `high` |
| `mask_secrets` | `true` | Mask secret values in output |
| `secret_visible_chars` | `4` | Unmasked chars kept per side, capped to one quarter; `0` masks the full value |
| `entropy_threshold` | `3.5` | Generic-secret entropy threshold |
| `custom_rules_file` | `null` | Custom rules path |
| `extract_headers` / `extract_parameters` | `true` | Endpoint request-contract extraction |
| **`client_side_gating_enabled`** | **`true`** | enh1 — client-side access-control gating |
| **`client_side_gating_severity`** | **`medium`** | enh1 — severity floor; high-confidence role/permission/entitlement guards rise to at least `high` |
| **`dormant_endpoint_detection_enabled`** | **`true`** | enh2 — dormant/hidden endpoints, only from a complete response-observed runtime baseline |
| **`runtime_endpoint_surfacing_enabled`** | **`true`** | enh7 — first-party response-observed runtime-only HTTP/WS endpoints |

**`output`**

| Field | Default | Purpose |
|---|---|---|
| `format` | `html` | `json` \| `html` \| `sarif`; HTML is the self-contained dashboard default |
| `output_file` / `output_dir` | `null` | Explicit file / default dir |
| `min_severity` | `info` | Minimum severity in the rendered report copy |
| `min_risk_tier` | `P3` | Minimum risk tier in the rendered report copy |
| `include_snippets` / `snippet_context_lines` | `true` / `3` | Keep/crop finding evidence snippets |
| `include_raw_content` | `false` | Include asset analysis-input byte payloads in JSON only; an eligible asset may hold its accepted normalized derivative |
| `include_ast` | `false` | Preserve finding `ast_node_type` and `metadata.ast_path`; not a full report AST |

Output filtering never mutates the persisted internal report. Report thresholds, console triage,
and `--fail-on` use effective severity/risk while raw values remain in finding metadata;
wordlists continue to see eligible replayable-HTTP and client-route path inventory independent of
those output thresholds, while API maps admit replayable HTTP findings only.

**Top-level:** `log_level` (`info`), `verbose`, `quiet`, `cache_dir`
(`~/.bundleInspector/cache`, falls back to a workspace-local dir if unwritable), `temp_dir`
(native-parser handoff files, including worker processes), `job_id`, `resume`. A filesystem-backed
`job_id` is 1-128 characters, lowercase, and limited to `[a-z0-9._-]` with an alphanumeric first
character. Paths, trailing dots, aliases, and Windows device names such as `con` or `com1` are
rejected.

All config models reject unknown fields. Numeric resource limits reject negative/non-finite values;
`max_concurrent >= 1`, `analysis_worker_timeout` is `0.1..600`,
`secret_visible_chars` is `0..1024`, and `snippet_context_lines` is `0..50`.

See also [`docs/CONFIG_REFERENCE.md`](CONFIG_REFERENCE.md).

---

## Scan Profiles

Ready-made YAML presets live in [`examples/scan-profiles/`](../examples/scan-profiles/). These are practical traffic *expectations*, not hard guarantees — real volume depends on the target's frontend and how many assets/API calls rendering triggers.

| Profile | Depth | Pages | Headless | Routes | Concurrency | Rate limit | Traffic | Best for |
|---|---|---|---|---|---|---|---|---|
| `ultra-safe` | 0 | 1 | off | off | 1 | `5.0s` | lowest | unknown rules, strict programs, first contact |
| `conservative` | 1 | 10 | off | off | 2 | `2.5s` | low | first-pass triage, bug bounty |
| `standard` | 2 | 30 | on | off | 4 | `1.25s` | medium | authorized diagnosis |
| `deep` | 3 | 80 | on | **on** | 8 | `0.75s` | high | SPA-heavy targets |
| `fast` | 1 | 15 | off | off | 3 | `1.5s` | low | speed over fidelity — **beautify + source maps off** |

```bash
bundleInspector scan https://target.example.com \
  --config examples/scan-profiles/conservative.yml \
  --scope "*.example.com" \
  --job-id target-conservative --resume
```

**Guidance.** `ultra-safe` / `conservative` are the right first choices for bug-bounty or production triage. They keep the main detector set enabled, but deliberately reduce collection and source-map coverage along with traffic. `standard` is fine for authorized diagnosis. `deep` has the highest coverage and the highest chance of noticeable operational impact on small or brittle services. `fast` additionally trades normalization fidelity for turnaround; use it only when that tradeoff is acceptable.

---

## 🛡️ Traffic & Safety

A remote `scan` is **not** a single-page fetch. It can request HTML pages, probe build manifests, download JS assets, and — with headless enabled — render pages in a real browser. That traffic is visible to logs, WAFs, and monitoring.

### State-change guard (default ON)

The guard reduces mutation risk from the scanner's own route/click exploration:

- **`interactive_clicking = false`** — button/tab/role-element clicks are off by default. Route-link
  exploration remains enabled in the standard config.
- **`block_state_changing_requests = true`** — once exploration starts, induced
  `POST`/`PUT`/`PATCH`/`DELETE` requests are intercepted and recorded as blocked-attempt safety
  telemetry, then aborted unless the low-level collector's `on_state_change_attempt` callback
  explicitly approves. A blocked attempt is not a dispatched or response-observed endpoint.
- The guard remains armed for the rest of that page lifetime, including delayed requests. Service
  workers are always blocked in the headless context because Playwright routing cannot inspect
  requests they intercept, including when the method-based guard is disabled.
- Initial page-load requests occur before the guard is armed. A semantically mutating `GET` is
  outside the method list, and operators can disable the guard or attach an approving callback.

This is a bounded traffic safeguard, not an absolute non-mutation proof. Keep interactive clicking
off and prefer a profile with headless collection disabled when a target requires the narrowest
traffic surface.

### Throttling, scope & SSRF

- **Per-domain adaptive rate limiting** — `rate_limit` seconds between requests (default `1.0`), automatic backoff on `429`/`5xx` (×2, capped at 60s), recovery on success; concurrency capped by `max_concurrent`.
- **SSRF / scope guards** — every seed and every download is validated: localhost & cloud-metadata hosts, private/loopback/link-local/CGNAT IP ranges (incl. `169.254.169.254`), DNS-rebinding checks, and non-`http(s)` schemes are blocked; `ScopePolicy` enforces allow/deny domains.
  - **Authorized internal scanning** — pass `--allow-private-ips` (or `scope.allow_private_ips: true`) to permit targets that resolve to **private** ranges (RFC1918/CGNAT/ULA) for a dev/staging server on an internal network. This is a deliberate opt-in (default **off**); loopback, cloud-metadata (`169.254.169.254`), multicast and reserved ranges — and the blocked-hostname list (`localhost`, …) — stay blocked either way.
- **Secret masking** — secret findings are masked (`secret_visible_chars=4`); request-contract extraction redacts credential-shaped values to `<REDACTED_*>` before anything reaches disk.
- **Other hardening** — 10 MB download cap, 10-redirect cap, CR/LF/NUL validation on auth inputs, path-traversal protection for local analysis.

**How much load is this?** The download limiter targets about one request/second per domain by
default, while collector/navigation requests and target-generated browser traffic add workload that
cannot be reduced to a universal “one user” equivalent. Moving `rate_limit` toward `0` with high
`max_concurrent` can burst; keep the defaults or a conservative profile.

> **BundleInspector is not a DoS tool**, but a misconfigured aggressive scan can still be too noisy for some programs. Always follow the target's rules and rate limits.

### Common blocks & recommended options

When the scanner blocks or skips something for a fixable reason it prints a `hint=` right next to
the warning (and, when **0 JS files** were analyzed, a prominent remedy list at the summary):

| Situation (log event) | Why | Recommended option |
|---|---|---|
| `seed_url_blocked` / `ssrf_blocked` — *"Resolved IP is blocked"* | The target resolves to a **private/internal** IP | If it's an **authorized** internal/dev target: `--allow-private-ips` (or `scope.allow_private_ips: true`) |
| `seed_url_blocked` — *"Blocked host"* | `localhost` / cloud-metadata hostname | **Blocked by design** — cannot be scanned (not bypassable) |
| `seed_url_blocked` — *"Blocked/Unsupported scheme"* | non-`http(s)` URL (`javascript:`/`data:`/`file:`) | Use an `http://` or `https://` URL |
| `file_too_large` | JS asset exceeds `crawler.max_file_size` (10 MB default) | Raise it in `--config`, up to 67,108,864 bytes (64 MiB) |
| `headless_error` | Playwright/Chromium missing or a TLS-intercepting proxy | `playwright install chromium`, or re-run with `--no-headless` (conservative profiles) |
| **0 JS files analyzed** | seed blocked / out of scope / JS injected at runtime | See the printed remedy list: `--allow-private-ips`, widen `--scope`, or use a headless profile |

---

## 🔬 Detection Coverage

### Core categories

| Category | Base severity | What it finds |
|---|---|---|
| **Endpoint** | INFO | Provenance-aware global `fetch`/`Request` clone-and-override calls, exact axios imports/`require`/instances/defaults, allocated `XMLHttpRequest` open/header/send sequences, `URL`/`URLSearchParams` mutation, and API/server-path literals. Lexical shadowing or reassignment kills a client provenance claim. Unresolved dynamic segments remain explicit `${dynamic}` LOW-confidence findings with resolver notes and bounded-resolution telemetry. |
| **Route inventory** | INFO | `client_route`, `route_path`, `chunk_route`, and `nextjs_page` findings from recognized framework declarations plus bounded unused TypeScript enums, static catalogs, transpiled enums, and supported aliases. They preserve query/hash identity and remain `execution_state=not_assessed`; inventory is not proof of reachability or an HTTP request. |
| **Secret** | HIGH | Credential-capable AWS/Azure/GCP/OpenAI/Anthropic/GitHub/GitLab/Stripe/Slack/Twilio tokens, DB connection strings, JWT/private-key material, generic secret assignments, and entropy-backed random blobs. Obvious placeholders are excluded; demo/mock provider-shaped credentials are retained with context-suppressed evidence. Intentionally public provider identifiers are reported separately as **Config**. |
| **Config** | INFO | Intentionally public client configuration: Google OAuth client IDs, Stripe publishable keys, Twilio account/API-key SIDs, Firebase database/storage hosts, Auth0 domains, Sentry DSNs, browser monitoring keys, SSH public keys, and a Google service-account document marker. These findings are not authenticators, are not secret-masked, and do not recommend rotation by default; review origin, referrer, bundle, and provider restrictions instead. |
| **Domain** | MEDIUM | Host-shaped or network-provenance internal/staging targets (`dev`/`staging`/`qa`, anchored `.internal`/`.local`/`.corp` suffixes), Kubernetes/Docker/AWS-internal hosts, private/loopback IPs, cloud buckets, and cloud-metadata targets. Environment namespaces such as `test.user.profile` are not treated as hosts merely because they contain an environment word. |
| **Flag** | LOW | Feature-flag keywords, SDKs (LaunchDarkly, Optimizely, Split, ConfigCat, Unleash, …), flag-config endpoints, flag-check functions, and admin/debug identifiers. |
| **Debug** | per-path | Graded debug surfaces (`/shell`,`/eval` → CRITICAL; `/debug` → HIGH; `/actuator`,`/test` → MEDIUM; `/health`,`/swagger` → LOW), sensitive-boundary `console.*` logging, `debugger`, dev-only branches, and source-map disclosure. Ordinary `/admin`/`/internal` routes and `alert()` are not debug findings without stronger debug evidence. |
| **Sink** | per-sink | Typed DOM/code/navigation sinks with dynamic values, including `innerHTML`/`outerHTML`/`srcdoc`, `setHTMLUnsafe`, `Range.createContextualFragment`, `document.write`, dangerous attributes, jQuery HTML APIs, React/JSX `dangerouslySetInnerHTML`, `Reflect.set`/`Object.assign` on typed DOM receivers, `eval`/`Function`/`execScript`, string timers, and dynamic navigation. Supported source-to-sink patterns may receive the CONFIRMED scanner evidence class; this is not exploit proof. Decode propagation, exact Map keys, and bounded `atob` decoding are tracked across direct/member/constant aliases, exact async/Promise continuations, consumed generators, source-ordered reassignment, and direct `bind`/`call`/`apply` flows into credentials, HTTP endpoint literals, and computed sink keys. Unrelated raw literals remain findings. Shadowed or unknown Axios/XHR clients and typed receivers abstain, and the reproduced locally shadowed `location` case now abstains. Dynamic/encrypted/unsupported transforms and runtime-only values remain outside the static closure. |
| **Upload** | per-signal | Evidence-backed file-upload surfaces: file/blob-backed `FormData.append`/`set`, real file inputs, multipart file evidence, and client-side file extension/MIME allowlists in upload context. A bare or text-only `FormData` object and generic `allowedTypes` configuration are not uploads. |

Axios/XHR semantics are source ordered. Callable/default/created clients plus saved, bound, and
destructured method aliases are tracked; XHR requires a valid `open` -> `send` and listener lifecycle.
Assignment, delete, compound, and logical-assignment paths evaluate side-effectful receivers and
computed keys once. Shadowed/unknown clients, invalid order, provenance kills, removed listeners, and
late listeners abstain. The `config` release profile contains the parent gate plus exactly 11 provider
subtypes: Auth0 domain; Firebase database and storage URLs; Google OAuth client and service-account
marker; New Relic browser key; Sentry DSN; SSH public key; Stripe publishable key; and Twilio account
and API-key SIDs.

The **Chunk Analyzer** additionally surfaces Webpack/Vite code-split infrastructure and lazy/hidden routes.

> The **Sink** and **Upload** detectors report client-side *indicators*, not proven vulnerabilities: a static bundle scan cannot see the server-side control (authorization, server file re-validation) or prove the source is attacker-controlled. They point you at the exact sinks/surfaces to confirm manually or with DAST — e.g. a `.html()`/`innerHTML=` fed a stored value is the client half of a **stored XSS**, and a client-side `allowedExt` check is the client half of an **unrestricted file upload**.

### The seven enhancements

| ID | Name | What it does |
|---|---|---|
| **enh1** | Client-side access-control gating | Flags positive HTTP or `websocket_url` network requests guarded by real role/permission/entitlement/`canX` authorization evidence and raises severity. Route/import/GraphQL/`ws_message` inventory is excluded without a separate positive request finding. Generic browser Permissions APIs, `accessKey`, or upload `allowedTypes` configuration do not imply authz. |
| **enh2** | Dormant / hidden endpoints | Compares static endpoints only with a **complete response-observed** runtime baseline. A partial baseline can annotate observed positives but never proves dormant negatives; `not_collected` performs no dormancy claim. |
| **enh3** | Replayable request contract + PoC | Reconstructs method, URL, headers, auth, query, and body shape across request clones/overrides, exact clients, aliases, source-ordered XHR lifecycles, and URL mutations. Unresolved dynamic segments and resolver caps remain explicit notes; credential-shaped values are redacted. |
| **enh4** | IDOR + HTTP method-flip | Tags every dynamic path segment neutrally as `path_parameter`; only entity/object-selector evidence adds `idor_candidate`. Calendar, version, search, and socket numbers remain neutral. Unseen standard methods remain advisory fuzz hints. |
| **enh5** | Client route inventory | Emits `client_route`, `route_path`, `chunk_route`, and `nextjs_page` from recognized framework provenance and bounded unused TypeScript enum/static-catalog/transpiled-enum/alias recovery. Every route remains `not_assessed`; hidden/dormant/reachable claims require separate runtime or request evidence. |
| **enh6** | GraphQL + WebSocket surface | Extracts `gql` tagged operations and plain query-object properties only through verified GraphQL HTTP/client transport. WebSocket `.send()`/`.emit()` messages require a verified WS/Socket.IO client, so unrelated application methods abstain. |
| **enh7** | Runtime-observed endpoints | Surfaces first-party HTTP/WebSocket endpoints seen in responses but absent statically. The report records `collected`, `partial`, or `not_collected` plus observed count/reason; attempted, blocked, or merely dispatched requests are not runtime-observed. |

### Download surfaces

File-serving replayable-HTTP endpoints (serve/stream a file to the client) are a high-value surface — path
traversal, file IDOR, SSRF, and forced browsing. A dedicated classifier tags discovered endpoints
that are **file** downloads and names the **specific parameter** and **risk** to test. Route/import/
GraphQL/`ws_message` inventory and `websocket_url` findings do not enter this HTTP-only projection.

**Graded by how a file is *served*, not by the endpoint's name.** The question is "does it serve a
**file**", never "is it a coupon" — a coupon/report/gift *download* commonly serves a barcode
**PDF/image** (a real arbitrary-file-download / traversal / IDOR surface), so it is **not**
blanket-excluded. Two tiers:

- **CONFIRMED** — a file-download keyword (`fileDown`/`getFile`/`atchFileDown`/`excelDown`/
  `download.php`…), a strong file parameter, an office/archive extension, **or a file-response
  mechanism** near the call (`responseType:'blob'`, `createObjectURL`, `download` attribute,
  `saveAs`, `content-disposition`, `application/pdf`) — this catches a coupon endpoint that streams a
  PDF *regardless of its name*.
- **POSSIBLE (verify)** — a download/export keyword with no strong signal; surfaced at low confidence
  with a "verify the response is a file" note (data/action endpoints like `…Count`/`…Agree` opt out).

Keyword matching is word-boundary anchored (so `uploadFile`/`profileView`/`targetImage` are *not*
misread), upload endpoints are excluded, and a high-severity claim needs a strong keyword **and** a
strong parameter.

**Korean enterprise conventions (deep).** eGovFrame / Nexacro / XE·Rhymix / gnuboard parameter names:

| Parameter | Meaning | Risk |
|---|---|---|
| `atchFileId`, `fileSn`, `fileMngId`, `nttFileId`, `bsnsFileSn`, `file_srl` | attachment id / seq | **file-IDOR** |
| `fileNm`, `orgnlFileNm`, `streFileNm` (`Nm`=名) | file name | **path-traversal** |
| `fileStreCours` (`Cours`=경로), `filePath`, `savePath` | store path | **path-traversal** |
| `imageUrl`, `fileUrl`, `remoteUrl` | remote fetch | **SSRF** |
| `objectKey`, `s3Key` | cloud storage key | file-IDOR |

Shown as a **`▾ download: <risk>`** tag on the endpoint plus a dedicated **Download Surfaces** table
(console) / a **`DOWNLOAD: <risk>` badge and a Download-surface panel** in the dashboard drawer, with the
exact parameter and what to test (`../../etc/passwd`, id enumeration, `169.254.169.254`, …).
Non-destructive: tag only, detection unchanged.

### Risk tiers

Every finding is scored and tiered:

| Tier | Meaning |
|---|---|
| **P0** | Critical — act immediately |
| **P1** | High |
| **P2** | Medium — investigate |
| **P3** | Low / informational |

---

## Noise reduction & triage

Static scanners over-report on third-party libraries and pattern-only matches. BundleInspector
reduces matched noise **non-destructively**: findings that satisfy the narrow rules below are
**labelled and demoted, never dropped**, so the detector output remains unchanged (the
detection-invariance gate stays byte-identical).

A presentation-layer pass tags a finding `likely_fp` (with a reason) when:

| Rule | What it demotes | Why it's a false positive | Safety |
|---|---|---|---|
| **A** | A "secret" inside a **third-party library file** (`jquery`/`swiper`/`jsencrypt`/…) | Library regex/CSS/base64-alphabet strings, not an app credential | Only `category == secret` in a vendor file |
| **C** | A `-----BEGIN … PRIVATE KEY-----` **marker with no base64 key body** nearby | PEM parsing/label code, not a leaked key | A real key is never demoted — a base64 body **or** PEM structure (`-----END`/`Proc-Type:`/`DEK-Info:`) in the snippet keeps it |

A finding with the **CONFIRMED** scanner evidence class is **never** demoted by triage. That
precedence is not exploit proof or confirmation that the target is vulnerable.

The canonical operational triage is additive and preserves the raw severity, risk tier, and risk
score:

1. `confirmed: true` overrides noise and low-confidence demotion.
2. Otherwise, `likely_fp: true` or a nonblank `third_party_file` makes the effective result
   `INFO` / `P3` / `0.0`.
3. Otherwise, an unconfirmed LOW-confidence finding moves severity down one step; raw `P0`/`P1`
   becomes effective `P2`, and the effective risk score is capped at `4.99`.
4. All other findings retain their raw values.

Console ordering and `--fail-on`, report thresholds, the HTML dashboard, SARIF, and both MCP
projections use the effective operational values. The raw values and triage reasons remain
available for audit; this changes prioritization, not the underlying finding set.

**Where you see it**
- **Console** — likely-FP / vendor findings sort to the bottom, are tagged (`[3p:…]` / `[likely FP: …]`), and a count line points to `--first-party-only` to hide them.
- **HTML dashboard** — vendor / likely-FP findings are **demoted**: flagged, sorted last, and filterable via the **Status** facet. Triage never removes them from the canonical scanner/persisted finding set; separately configured output thresholds can still omit rows from the rendered HTML/JSON/SARIF copy. A note in the Findings view states how many embedded rows are demoted and that **not all listed findings are confirmed vulnerabilities** (honest framing — never "likely-real"). Opening a finding's drawer shows a **Dangerous value** naming the exact value that reaches the sink, with the code snippet highlighted on that value (even when it sits deep inside a multi-line HTML template).

---

## Output & Reports

| Format | Flag | Notes |
|---|---|---|
| **HTML dashboard** | `-f html` (default) | Self-contained, offline single-file dashboard — facets, drill-down drawer, correlation & file-dependency graphs, source→sink flow, an Access-Scoped projection preview; embeds its own JSON (round-trippable with `convert`) |
| **JSON** | `-f json` | Full structured report fields with redaction; asset analysis-input bytes require `include_raw_content` and may be an accepted normalized derivative; prefers source-map original positions and includes enhancement metadata |
| **SARIF 2.1.0** | `-f sarif` | GitHub Code Scanning / Azure DevOps; rules `JSFINDER001–009` (secret/endpoint/domain/flag/debug/sink/upload/config plus `ClientRouteInventory`), CWE taxonomy, code flows for normalized vs. original positions; public config and route inventory use distinct note-level rules |

Open the HTML file directly with `file://`; viewing needs no BundleInspector process or network
listener. First-party focus is enabled initially (confirmed vendor taint remains visible), and global
search, facets, keyboard navigation, print expansion, wordlist/fuzz exports, and graph edge filters are
available in the artifact. The dashboard embeds every finding in its rendered report copy; configured
`min_severity` / `min_risk_tier` thresholds may omit rows from that copy but never mutate the complete
canonical persisted report that MCP reloads. Its 32 MiB embedded-JSON threshold is telemetry only,
not truncation or an automatic server fallback; very large real reports should be assessed against
local browser capacity. The enforced UI regression lane is Chromium; Firefox/WebKit are not
continuously tested.

Every dashboard contains two JSON islands: the canonical sanitized report plus additive
`dashboard_binding`, and the derived view model carrying the identical binding. The browser
recomputes the unkeyed SHA-256 material before rendering and detects a missing binding, a mixed pair,
or one-sided corruption across report/job/revision/projection/finding-count/join-context fields. This
is a consistency check, not a signature, authenticity proof, or tamper-proof boundary; coordinated
replacement of both islands and their binding is outside what it detects. Remote `scan` and local
`analyze` render from the same finalized report
used for persistence. Only successful owned persistence is publication authority for MCP references;
generic persistence failure and ownerless output remain presentation-only, include no references,
and still open as self-contained HTML.

Dashboard search/facet/status choices filter only the current browser projection. They do not mutate
either embedded JSON island, write back to the persisted report, or become implicit public/privileged
MCP filters. Dashboard AI references remain stable join labels; an MCP host must reload the canonical
persisted report and pass every desired query filter explicitly.

The default `rules.mask_secrets: true` sanitizes both embedded JSON islands. Setting it to `false`
intentionally writes raw values into the HTML/JSON/SARIF output and is appropriate only for a trusted
local artifact that will not cross a trust boundary.

Extra artifacts (written next to the main report):

- **Fuzzing wordlists** — `-w {all,endpoints,paths,params,domains,dirs}` → `wordlist_endpoints.txt`, `wordlist_paths.txt`, `wordlist_params.txt`, `wordlist_domains.txt`, `wordlist_dirs.txt` (`${…}` replaced with `FUZZ`; ffuf/dirsearch/feroxbuster-compatible). Endpoint/path inventories include replayable HTTP plus client routes and retain route `?/#` identity; route enum/catalog declaration/member keys do not become parameters, while literal route query names do.
- **API map** — `--api-map` → `api_map.json` + `api_map.txt` (an ASCII tree of domains → routes → params) from replayable HTTP findings only. Route/import/GraphQL/WebSocket inventory is not reinterpreted as HTTP.

Default report names: `bundleInspector_report.<ext>` (scan), `bundleInspector_local_report.<ext>` (analyze), `report.<ext>` (convert).

### Checkpoint durability and aggregate limits

For each active remote `scan` or local `analyze` stage, completed work attempts publish full-state
checkpoints at counts `1, 2, 4, ...`, followed by one ordinary terminal residual snapshot if newer
progress remains. No writer means no schedule state or synthetic acknowledgement. A boundary is
acknowledged only after the awaited durable write succeeds. If checkpoint serialization or storage
fails, the exact exception propagates, no acknowledgement occurs, and the previous in-memory
snapshot and authenticated checkpoint bytes remain authoritative. An ordinary item failure is
recorded in the fresh terminal snapshot; hard process death does not force a checkpoint flush, so
the next authenticated resume replays the non-durable suffix. This is only an `O(N log N)`
serialization-work upper bound. It is not a speedup, an `O(N)` guarantee, or an unlimited-scale
claim.

Current checkpoint schema v2 removes raw JavaScript bodies from checkpoint JSON. Each captured or
inline body is stored under its content hash in the authenticated artifact store, and the checkpoint
contains only a closed `JSReferenceBodyRef v1` `body_ref` descriptor with version, authority, kind,
SHA-256, and plaintext size. Legacy checkpoint schema v1 remains readable with raw
`captured_content` or `inline_content`; schema v1 rejects `body_ref`, and schema v2 rejects either
raw-body field. These are three independent 64 MiB (67,108,864-byte) admissions: the artifact body
plaintext limit, the complete authenticated checkpoint envelope limit, and the complete serialized
persisted report limit.

Externalizing bodies fixes body-driven checkpoint overflow only. Findings, provenance, line maps,
source maps, stage state, completeness evidence, and the complete report still materialize in
memory and in their respective serialized candidate. A non-body aggregate above the checkpoint
envelope or persisted report boundary fails closed without sharding or silent truncation. There is
no arbitrary-scale guarantee. The 4,096-finding admission is exclusively a source-disclosure
authority construction limit, not a finding/report/dashboard/MCP cap. A 4,097-finding report remains
valid when its serialized envelope fits; its ordinary report, dashboard, and MCP projections remain
available, but source-disclosure authority is unavailable.

When final report serialization or persistence fails, the returned output is partial and
presentation-only with the retryable `report_persistence_failed` issue. It carries no dashboard/MCP
join references and exposes no new canonical/exact report. The prior authenticated report payload,
exact and latest HEADs, report key state, membership, and latest selection remain unchanged.

### Analysis completeness

Every report carries `Report.completeness.status`: `complete`, `partial`, `failed`, or
`cancelled`. Issues include a stable code/stage, retryability, affected count, and internal
diagnostic details. Parser recovery, collection failures, source-map/virtual-source loss, caps,
custom-rule failures, and worker timeouts therefore cannot silently turn into a clean zero-finding
result. Terminal collector loss and deterministic discovery caps produce `partial`, with exact
`discovered`/`retained`/`dropped` counts and a resumable-frontier marker where applicable. Resume
reparses a missing AST from retained source; if neither AST nor source exists it records
`resume_parse_source_missing`, remains partial, and never claims analysis completion. Runtime
observation separately records `collected`, `partial`, or `not_collected`, observed-response count,
and a stable reason code. Correlation caps report exact candidates when known and explicit
lower-bound/unknown counts otherwise under `correlation_graph_truncated`.

HTML renders incomplete banners/issues, SARIF writes completeness properties and notifications,
and JSON retains the structured model subject to configured redaction/raw-content policy. Public
and privileged MCP retain allowlisted typed issue/reason codes and closed event/failure,
discovered/retained/dropped, resumable, HTTP-status, and graph-truncation telemetry without
projecting private diagnostics. The runtime observed-response count is HTTP(S)-only; WebSocket
evidence is separate. Public report pages repeat at most 100 completeness issues in their shared
header while retaining the exact issue count. Privileged `get_completeness` pages every sanitized
issue with an exact total and signed continuation rather than treating the 100-item page limit as
permanent loss.

---

## Performance

- **Remote-scan parallel analysis** — `BUNDLEINSPECTOR_PARALLEL` is read by the remote `scan`
  orchestrator: unset/`0`/`1` = serial; `auto` = one worker per CPU; integer `N` = `N`
  workers. Parse and analyze are fused inside each worker so large ASTs do not cross the process
  boundary. Local `analyze` is currently serial and does not read this variable.

  ```bash
  BUNDLEINSPECTOR_PARALLEL=auto bundleInspector scan https://target.example.com
  ```

- **Parser backends** — language-hinted JS/JSX/TS/TSX uses the required Tree-sitter grammar first.
  `BUNDLEINSPECTOR_NATIVE_PARSER=1` optionally tries Node.js/Acorn before the legacy Esprima path;
  incomplete legacy parsing is retried structurally.
- **Resume / checkpoints** — `--job-id <id> --resume` reuses the latest stored report or authenticated full-state checkpoint. Remote and local stages use the durable geometric/terminal schedule documented above. A **resume signature** invalidates stale state if the profile, parser, rules, auth, scope, depth, or headless setting changed under the same job id.
- **Resume correctness** — local input content, config, report schema, parser identity, and engine
  identity participate in the resume contract. Retryable/incomplete collection work remains a retry
  barrier rather than a false-complete checkpoint. A missing checkpoint AST is rebuilt from
  retained source; absence of both records `resume_parse_source_missing` and keeps the report
  partial.
- **Under the hood** — content-hash dedup, linear beautify line mapping, per-pass dependency/runtime
  caches, call-target/AST memoization, and a sound required-literal secret prefilter bound repeated
  work. Custom regex execution, candidate recovery, and correlation passes have explicit
  time/count/work caps; every graph cap publishes exact or lower-bound/unknown loss telemetry.
- **Release benchmark gate** — committed baselines are Linux x86-64 CPython 3.13 measurements with
  exact dependency, origin, and CPU provenance. Same-CPU runs enforce point p95 +20% and RSS +25%.
  Cross-CPU runs still gate: the current p95 bootstrap lower bound is compared with the baseline
  upper bound +20%, and RSS +25% remains active. Cross-hardware results cannot attribute the cause
  to code versus hardware and report `applied_cross_hardware_attribution_unavailable`. Absolute,
  semantic, completeness, sample, bootstrap, and CV gates always remain active; baselines are never
  updated automatically.

### Current reference measurements

The committed reference was measured on WSL2 Linux x86-64, CPython 3.13.7, AMD Ryzen 9 9950X, with
2 warmups and 30 measured runs per scenario.

| Correlator fixture | p50 ms | p95 ms | p95 95% bootstrap CI | observed peak RSS | Edges |
|---:|---:|---:|---:|---:|---:|
| 80 modules / 160 findings | 503.812 | 555.457 | 544.152-570.135 | 181,248,000 B | 1,130 |
| 200 modules / 400 findings | 1,358.582 | 1,443.690 | 1,399.741-1,465.805 | 203,223,040 B | 1,250 |
| 500 modules / 1,000 findings | 3,619.876 | 3,831.504 | 3,711.081-3,872.170 | 248,573,952 B | 1,550 |

| Detection/resource scenario | Fixture size | p50 ms | p95 ms | p95 95% bootstrap CI | observed suite peak RSS |
|---|---:|---:|---:|---:|---:|
| Complete Tree-sitter TypeScript parse | 1,048,576 B | 813.575 | 871.949 | 851.626-916.838 | 403,648,512 B |
| Bounded custom regex timeout | 20,029 B | 53.844 | 53.905 | 53.873-58.864 | 403,648,512 B |
| Lexical candidate flood/recovery | 150,123 B | 18.848 | 20.421 | 19.546-20.679 | 403,648,512 B |
| Deterministic detector scaling | 134,076 B | 494.395 | 534.477 | 520.760-572.153 | 403,648,512 B |

The fourth fixed detection contract uses 160/320/640/1280 independent bindings. It times taint and
sink detectors separately while locking exactly `N` findings per detector at size `N`, one stable
output digest, deterministic taint work `8N+1`, and zero incomplete runs.

These are the first current-reference baselines recorded after remediation. No methodologically
comparable pre-change baseline exists, so they do **not** establish a speedup percentage. They are
synthetic stage gates, not end-to-end `scan`/`analyze`, crawler/browser/network throughput, or an
SLA. Peak RSS is a process-lifetime high-water observation; later rows and the identical detection
values are not isolated per-scenario allocations. Results on this high-end WSL host do not predict
other hardware.

### Validation snapshot and limits

- Current Step-45 source evidence includes the operational 16/16 local and real-loopback lanes
  described above. A final post-change wheel build/install/real-stdio run, a fresh Linux
  installed-wheel run, and an external GitHub Actions run remain release gates; earlier installed
  artifact/full-suite snapshots do not certify the current public-v4 source state.
- The public labeled corpus currently passes all 31 release gates over 53 cases and 2,765
  labels/predictions, with labeled FP/FN, parser, completeness, invariance, graph, and regression
  failure lists empty.
- The repository-visible frozen governance artifact passes the same 31-key profile over 13 cases
  and 2,744 labels/predictions.
- Those perfect in-corpus observations are not a general 100% accuracy claim. The frozen cases are
  visible, share one vendor-family identity, and are not unseen external independent samples.
- Exact import-edge precision, original source-map column accuracy, injected-cap attribution, and
  diagnostic recall do not each have an independent external labeled estimate.

---

## Authentication & Sessions

Provide credentials for authenticated scans several ways (CLI values override file values):

```bash
# Inline
bundleInspector scan https://app.example.com -c "session=abc123" -H "X-Env: staging"
bundleInspector scan https://app.example.com --bearer-token "$TOKEN"
bundleInspector scan https://app.example.com --basic-auth "user:pass"

# From files
bundleInspector scan https://app.example.com --headers-file headers.txt      # "Name: Value" lines or JSON
bundleInspector scan https://app.example.com --cookies-file cookies.json      # JSON / Netscape / header string

# From a local browser profile
bundleInspector scan https://app.example.com --cookies-from chrome
```

`--cookies-file` and `--cookies-from` are mutually exclusive. Cookie/header names and values,
bearer tokens, and both basic-auth components reject CR/LF/NUL injection.

### Reusing a full `Cookie:` header

The easiest way to reuse a big browser session is `--cookies-file`: copy the whole `Cookie: …` header from DevTools into a text file and point at it. `--cookies-file` accepts any of:

- a raw **cookie header string** — `Cookie: a=1; b=2; …` (the `Cookie:` prefix is optional),
- a **Netscape/curl** cookie file,
- a **JSON array** (browser-extension export) or **EditThisCookie** JSON.

```bash
# cookies.txt contains one line:  Cookie: WMONID=…; sso_key=…; JSESSIONID=…
bundleInspector scan https://app.example.com --cookies-file cookies.txt --scope "*.example.com"
```

This is preferred over `-c name=value` for long sessions: it needs no shell escaping (values may contain `$`, `%`, `:`, `=`, empty values) and injects real cookies into the headless browser's cookie jar. Treat the file as a secret — it holds a live session; don't commit it.

---

## Custom Rules

Bring your own detections with `--rules-file` (a single JSON/YAML file, a directory, or a ruleset `meta.yml` with a sibling `rules/` dir). Three matcher families are supported: **regex**, **ast_pattern**, and **semantic**. See [`docs/CUSTOM_RULES.md`](CUSTOM_RULES.md) for the full DSL and worked examples.

```bash
bundleInspector analyze ./dist --rules-file my-rules.yml
```

---

## Python API

BundleInspector can be driven programmatically:

```python
import asyncio
from bundleInspector import BundleInspector, Config

async def main():
    report = await BundleInspector(Config()).scan(["https://target.example.com"])
    for f in report.findings:
        print(f.risk_tier, f.category, f.extracted_value)

asyncio.run(main())
```

Public exports: `BundleInspector`, `Config`, `ScopeConfig`, `AuthConfig`, `JSAsset`, `Finding`, `Evidence`, `Correlation`, `Cluster`, `Report`, `Severity`, `Confidence`, `Category`, `RiskTier`.

---

## How It Works

The `scan` pipeline runs eight stages (the `analyze` command runs an equivalent local pipeline):

1. **Crawl** — discover JS (static HTML collector — external `<script src>` **and inline `<script>` bodies** — optional headless render, build-manifest probing); SSRF-checked seeds; only response-observed headless HTTP/WS traffic feeds runtime analysis, while attempted/blocked/dispatched request telemetry remains separate.
2. **Download** — fetch JS with per-domain rate limiting, a concurrency semaphore, SSRF revalidation, size caps, and content-hash dedup.
3. **Normalize** — retain the raw content-hash artifact; optionally beautify eligible plain JS
   after a raw-literal monotonicity check, build generated/original line mappings, and resolve
   bounded inline + external source maps. TS/JSX-shaped or literal-losing candidates stay
   raw-equivalent.
4. **Parse** — build the AST with the language-hinted Tree-sitter grammar first for
   JS/JSX/TypeScript/TSX, or the optional Acorn and legacy/recovery sequence for unhinted input.
5. **Analyze** — run provenance-aware built-in/custom rules, typed dataflow, context filtering, enh1 gating, and position mapping. Source-map `sourcesContent` is scanned as bounded virtual source evidence; every configured loss remains explicit.
6. **Correlate** — apply observation-safe enh2 annotation, then build deterministic directional edges and clusters from canonical exact import/re-export/dynamic/runtime identities. Partition-fair work caps emit exact or lower-bound/unknown drop telemetry instead of silently shortening the graph.
7. **Classify** — assign raw risk/severity, then add canonical effective triage without overwriting raw evidence.
8. **Report** — assemble, summarize, and persist findings/report/checkpoints; console, dashboard, SARIF, and MCP consume the same effective operational projection while preserving raw audit values.

---

## Notes & Limitations

- **No built-in proxy support.** There is no `--proxy` flag; traffic is not routed through an upstream proxy such as Burp or ZAP. Intercept at the OS/network layer if you need to.
- **Exit codes.** `0` = success (even **with** findings), `1` = error or interrupt, `2` = the `--fail-on` effective-severity gate tripped. Without `--fail-on` there is no severity-based gate, so a clean-exit-with-findings stays `0` — either use `--fail-on`, or decide pass/fail from the report/SARIF. (A malformed CLI invocation also exits `2` at parse time, per Click — but *before* the scan runs and with no report written, so it is distinguishable from a gate trip.)
- **Config-only settings.** Examples include `interactive_clicking`,
  `block_state_changing_requests`, `min_severity`, and `min_risk_tier`; set them in a
  `--config` YAML/JSON file.
- **The `on_state_change_attempt` confirmation callback** is a low-level
  `HeadlessCollector` integration point, not a CLI option or a wired high-level
  `BundleInspector` API. Without a callback, guarded state-changing requests are blocked.
- **Duplicate cookie names** in a header string resolve last-wins.
- **Headless response memory bound.** A trustworthy `Content-Length` is rejected before capture,
  but Playwright's `response.body()` must materialize one response whose length is absent or false
  before the post-read `max_file_size` check. The capture semaphore bounds concurrency, not that
  single response's allocation.
- **Static-analysis boundary.** Dynamic code, unresolved cross-file/runtime values, server-side
  authorization/validation, and intentionally bounded caps can still produce false positives or
  false negatives. Check `Report.completeness` before interpreting a zero-finding result.
- **Verified Step-45 closure and residuals.** Supported direct/member/constant-alias `atob` forms
  and exact propagation through async/Promise continuations, consumed generators and async
  generators, source-ordered function reassignment, and direct `bind`/`call`/`apply` invocation
  recover provider credentials, HTTP endpoint literals, and computed DOM sink keys. Unrelated raw
  literals remain findings; dynamic, encrypted, ambiguous, and unsupported flows abstain. Encoded
  findings carry `static-transform-atob` and `encoded-source`; decoded plaintext, raw decoded match
  text, encoded credential subjects, and reconstruction recipes are not exposed through public or
  privileged MCP. The reproduced locally shadowed `location` case abstains, and 25 genuine flag
  findings remain without secret-category duplicates. Route inventory includes unused enum/catalog
  entries but remains `not_assessed`, not a reachability claim. Dynamic or encrypted values,
  unsupported transforms, runtime-only behavior, and bounded evaluator/parser/route caps remain
  residual FN risks with typed completeness loss where applicable. The 53-case corpus result is not
  a universal zero-FP/FN claim; arbitrary external JavaScript, route reachability, live targets,
  Claude Desktop/Burp interoperability, and production-model quality remain `NOT_ASSESSED`.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `playwright` / browser errors on `scan` (e.g. `headless_browser_not_installed`, `Executable doesn't exist`) | Run `playwright install chromium`, or add `--no-headless` (or use a profile with headless collection disabled). The scan still runs its static/manifest collectors, but an SPA may need the headless browser to yield JS. |
| `playwright install` fails with `SELF_SIGNED_CERT_IN_CHAIN` | A TLS-intercepting proxy (corporate MITM) is breaking Node's download. **Secure fix:** point Node at your proxy's root CA — `setx NODE_EXTRA_CA_CERTS C:\path\to\corp-root-ca.pem` then reopen the shell and re-run. **Quick (insecure) fix:** `$env:NODE_TLS_REJECT_UNAUTHORIZED=0; playwright install chromium` (one session only). If a proxy is required, also set `$env:HTTPS_PROXY`. |
| Scan feels too aggressive / noisy | Use `--config examples/scan-profiles/conservative.yml`, raise `--rate-limit`, lower `max_concurrent` |
| Acorn path not used | Acorn is optional. Ensure Node.js is on `PATH`, `acorn` is resolvable, and `BUNDLEINSPECTOR_NATIVE_PARSER=1`; language-hinted modern input intentionally uses Tree-sitter first. |
| Resume re-runs from scratch | The config changed under the same `--job-id` (profile/rules/scope/etc.), which invalidates stale state by design |
| Secrets appear masked | Expected — set `rules.mask_secrets: false` in a config file only for local, trusted analysis |
| Large local bundles are slow | Local `analyze` is serial. Use a config that disables beautify/source maps when that fidelity tradeoff is acceptable, or split independent input sets. |
| MCP starts but shows no jobs | Use the exact same `cache_dir` as `scan`/`analyze`; ownerless legacy jobs are intentionally invisible |
| Running `bundleInspector-mcp` appears to hang | Expected for stdio: configure the MCP client to launch it and exchange protocol messages over stdin/stdout |
| `bundleInspector-mcp-privileged` refuses to start | Provide both the signed `--config` and its dedicated `--config-key` (or both documented environment variables). Re-sign after changing the closed payload; do not reuse `.public-view-key`. |
| A dashboard AI reference resolves to no privileged analysis/finding | Confirm that the signed profile uses the dashboard's exact persisted `report_id`, the same cache and owner principal, and the matching remote/local analysis kind. The reference is only a lookup aid and cannot widen the grant. |
| A local-analysis handoff has no live target | Add one unambiguous, unexpired signed `local_target_mappings` entry selected by that asset's raw ID or SHA-256 content hash. BundleInspector never infers a deployment target from a local file path. |
| Non-ASCII (Korean, etc.) console output looks garbled on Windows | Handled automatically — the CLI forces UTF-8 on stdout/stderr, so no `PYTHONIOENCODING` is needed; just use a UTF-8-capable terminal (e.g. Windows Terminal) |
| `--cookies-from` returns no cookies | The DB (incl. `-wal`) is copied, so the browser may stay open. The required `cryptography` dependency decrypts supported Chrome/Edge/Chromium values on Windows. Still empty means the profile may use app-bound encryption (Chrome 127+); export via a cookie extension to JSON and use `--cookies-file`. |

---

Built for authorized security testing. Use responsibly. See the [README](../README.md) for the short version.
