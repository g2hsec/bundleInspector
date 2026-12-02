# 📖 BundleInspector — User Guide

> Updated 2026-12-01: cross-module DOM data flows, per-work-item analysis deadlines that return completed results, the checkpoint-failure and report-size contracts, partial-parse fragment replay, the hinted-parse fallback, browser-equivalent text decoding, the confidence-threshold note, the scan-browser traffic policy, refined taint/sink rules and the `graphql_document` clue for GraphQL documents no in-file transport sends. Earlier (2026-11-30): endpoint evidence lanes, runtime-reference collection, source-map headers and probing, route-driven headless exploration, semantic risk tiers, the coverage signal, `--fail-on-tier`, and the legacy-masking warning. Outputs preserve original values; public MCP uses schema 6 and privileged MCP uses analysis 9 / policy v9.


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

- **`scan`** — crawls a live site (static HTML collector + optional headless Playwright render with link and client-route exploration + build-manifest probing), downloads the discovered JavaScript together with the scripts it references at run time (webpack chunk maps, workers, service-worker registrations, `importScripts`, Vite preload lists, the Next.js build manifest), and analyzes it.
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

A language-hinted JavaScript or JSX file whose Tree-sitter parse reports a syntax error is parsed
again through the unhinted chain (optional Acorn, the complete Esprima parse, the unhinted
structural parse), which is the path a remote `scan` takes for the same bytes. Tree-sitter's
JavaScript grammar rejects some valid code, for example a reserved word as a module export name
(`export { x as new }`) or a `class=`/`for=` JSX attribute. A complete fallback result is analyzed
and recorded as the analysis note `hinted_syntax_fallback`; otherwise the hinted partial parse
stays, and `hinted_syntax_fallback_cut` (coverage loss) is recorded when a work deadline cut the
attempt. TypeScript and TSX hints have no such fallback. When a parse stays partial, the flag,
route and taint detectors still analyze the statements that did parse; see
[Analysis completeness](#analysis-completeness).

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

Expose a **persisted** scan/analyze report to an MCP host (e.g. Claude Desktop) as a **local,
stdio-only, read-only** projection. The server only serves what a prior CLI run persisted — it never
scans, writes reports, or touches the network.

**Setup**

```bash
python -m pip install -e ".[mcp]"
bundleInspector analyze ./dist --job-id mcp-example
bundleInspector-mcp
```

Register it in your MCP client. Drop `args` for the default `~/.bundleInspector/cache`; otherwise pass
the **exact same root** a scan used — there is **no supported adoption command** to point the server at
a different cache, and a mismatch just yields an empty job list:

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

**Tools & resource** — read-only, and only opaque IDs the server itself returned are accepted:

| Tool | Returns |
|---|---|
| `list_jobs(limit=50, cursor=null)` | Accessible persisted jobs as opaque IDs |
| `get_job_status(job_id)` | `completed` / `partial` / `unknown` state + latest opaque report ID |
| `get_report_page(job_id, kind, ...)` | One page of `findings`, `assets`, `correlations`, or `clusters` (≤100 items) |

It also serves the `bundleinspector://jobs/{job_id}` status resource (`application/json`). Only jobs
owned by the **built-in `local` principal** are visible. **Transport is `stdio` only** — a
client-launched local process, not a network bridge — and the cache stays a private OS-level trust
boundary. First initialization may create the cache, `.public-view-key`, and a lock shard, so
"read-only" describes the MCP capabilities, not zero filesystem writes. The exhaustive public wire
contract (schema versions, signed pagination cursors, cache limits) lives in the
[storage & MCP contract](CONFIG_REFERENCE.md#persistent-storage-and-mcp-contract).

### Privileged AI and Burp collaboration

For deeper AI analysis, a **separate, default-off** `bundleInspector-mcp-privileged` server exposes
grant-gated **evidence tools** over the same persisted reports, plus an optional **Burp collaboration**
tier. It refuses to start without a signed startup profile and its key, is imported by no default
runtime, and is **not** a shipped, usable-by-default feature.

**What it adds**

- **12 passive evidence tools** — `list_authorized_analyses`, `get_analysis_manifest`,
  `query_findings`, `get_finding_context`, `get_completeness`, `plan_source_disclosure`,
  `get_source_slice`, `cancel_source_disclosure_plan`, `get_provenance`,
  `get_correlation_neighborhood`, `get_request_contract`, and `get_flow_path` — every result is
  bounded and revision-pinned; available original values, including credentials, are retained.
- **6 collaboration tools** — `create_validation_handoff`, `get_collaboration_manifest`,
  `append_validation_evidence`, `query_validation_evidence`, `append_feedback_assessment`, and
  `get_feedback_overlay` — for a host-mediated Burp round trip.

**Start it** — create a key, sign a closed profile, then launch:

```bash
bundleInspector-mcp-config init-key --key /private/bundleinspector-mcp.key
bundleInspector-mcp-config sign --key /private/bundleinspector-mcp.key \
  --input /private/privileged-payload.json --output /private/privileged.json
bundleInspector-mcp-privileged --config /private/privileged.json \
  --config-key /private/bundleinspector-mcp.key
```

**Burp workflow (host-mediated).** Register the privileged server next to your existing Burp MCP so the
host owns both sessions, then let it drive the loop: resolve the dashboard's analysis/finding
references → query bounded evidence → `create_validation_handoff` (returns only target/subject
bindings — no credential or Burp name) → the host calls its own authorized Burp MCP → copy the bounded
result into `append_validation_evidence` → re-query, and optionally append/read a cited feedback
overlay.

**Boundary.** BundleInspector never calls Burp or the target itself; the host sequences both sessions.
Stock-host imports stay `caller_asserted_unverified`. A real installed Burp MCP, a live authorized
target, and A2 attested active execution are **`NOT_ASSESSED`** by repository-local tests. The full
evidence contract — envelope formats, byte budgets, disclosure profiles, and storage key domains — is
in the [storage & MCP contract](CONFIG_REFERENCE.md#persistent-storage-and-mcp-contract).

## 🧭 CLI Reference

Invoke as the console command **`bundleInspector`** (or `python -m bundleInspector.cli`). Global options: `--version`, `--help`.

```
bundleInspector [scan | analyze | render | publish | bounded | convert | version]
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
| `--locale {en,ko,auto}` | `en` | Dashboard locale; `auto` resolves the browser language |
| `-w, --wordlist {all,endpoints,paths,params,domains,dirs}` | — | Also emit fuzzing wordlists |
| `--api-map` | off | Also emit `api_map.json` + `api_map.txt`, plus `api_map_unverified.json` for request-site candidates |
| `--headers-file PATH` | — | Load headers from a `Name: Value` text or JSON file |
| `--bearer-token TOKEN` | — | Sets `Authorization: Bearer <token>` |
| `--basic-auth user:password` | — | HTTP Basic auth (must contain `:`) |
| `--user-agent STRING` | Chrome UA | Custom User-Agent |
| `--cookies-file PATH` | — | Import cookies (JSON / Netscape / header string) |
| `--cookies-from {chrome,firefox,edge,chromium}` | — | Import cookies from a local browser (mutually exclusive with `--cookies-file`) |
| `--rules-file PATH` | — | Load custom regex/AST/semantic rules |
| `--job-id ID` | auto-uuid | Persistent job id for cache/resume |
| `--resume` | off | Reuse the latest stored report/checkpoint for the job id |
| `--fail-on {info,low,medium,high,critical}` | — | Exit code **2** if any finding's effective severity is at or above this level (CI gate; effective severity, not the P0–P3 tier) |
| `--fail-on-tier {P0,P1,P2}` | — | Exit code **2** if any finding's effective risk tier is at or above this tier (CI gate); combinable with `--fail-on` |
| `--allow-private-ips` | off | Allow a target that resolves to a **private/internal** IP (RFC1918/CGNAT/ULA) for **authorized** internal/dev-server testing. Loopback, link-local, multicast & reserved ranges and the cloud-metadata addresses listed under [Throttling, scope & SSRF](#throttling-scope--ssrf) stay blocked. |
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
| `--locale {en,ko,auto}` | `en` | Dashboard locale; `auto` resolves the browser language |
| `-w, --wordlist {…}` / `--api-map` | — | Same as `scan` |
| `--rules-file PATH` | — | Custom rules |
| `--job-id ID` / `--resume` | — | Cache / resume |
| `--fail-on {info,low,medium,high,critical}` | — | Exit code **2** if any finding's effective severity is at or above this level (CI gate) |
| `--fail-on-tier {P0,P1,P2}` | — | Exit code **2** if any finding's effective risk tier is at or above this tier (CI gate) |
| `--chains` / `--first-party-only` | off | Same as `scan` (attack-chain view / vendor + likely-FP hiding) |
| `-v, --verbose` / `--debug` / `-q, --quiet` / `--no-banner` | — | Verbosity |

> ⚠️ **`-r` differs per command:** in `scan` it is `--rate-limit`; in `analyze` it is `--recursive`.

For `scan` and `analyze`, dashboard-locale precedence is explicit CLI > `output.locale` > `en`.

### `render` — saved report output

Render an authenticated stored report without collecting or analyzing again:

```bash
bundleInspector render --job-id my-job -f html -o recovered.html
```

`--report-id` pins an exact commit; omission selects the latest commit. `--cache-dir` must
identify the original store. Formats are `json`, `html`, and `sarif`; `--locale` defaults to
the stored report locale or `en`. Output must be outside the cache. Partial reports stay partial;
missing or corrupt storage fails instead of starting a scan.

### `publish` — checkpoint publication recovery

Publish existing terminal analysis after its original report save failed:

```bash
bundleInspector publish --job-id my-job --attempt-id recovery-one -f html -o recovered.html
bundleInspector publish --job-id my-job --attempt-id recovery-one --resume-attempt -f html -o retried.html
```

The command uses `--from-checkpoint latest-terminal-analysis` by default and requires existing
owner/checkpoint/artifact keys. It does not rerun collectors or detectors. Incomplete analysis
requires `--allow-partial-analysis`. An explicit `--report-package-quota-mib` enables large-report
packages; repeat the same quota and publication options when resuming an attempt. See the
[publication contract](CONFIG_REFERENCE.md#report-publication-and-output-recovery) for limits.

### `bounded` — command-tree memory boundary

```text
bundleInspector bounded --memory-limit-mib 2048 --job-id example --status status.json -- analyze ./dist
```

The wrapper accepts only `scan` or `analyze`; the explicit job ID belongs to the wrapper.
The status file must be new, outside the cache, with an existing parent directory. The default
boundary covers the child interpreter, controller, browser and workers; the supervisor and
bootstrap remain outside it. Linux additionally requires `--cgroup-parent` with delegated
cgroup-v2 support. Strict host coverage requires a pre-existing verified systemd service or
the [Windows native host](../native/windows_host/README.md). Missing OS support fails closed.
This opt-in command does not change ordinary execution defaults or create a whole-host memory cap.

### `convert <report>`

Convert an existing report between formats. Input is a BundleInspector JSON report, or a BundleInspector-generated HTML report (which embeds its JSON).

| Flag | Default | Description |
|---|---|---|
| `-f, --format {json,html}` | `html` | Target format (no SARIF here) |
| `-o, --output PATH` | `report.<format>` | Output path |
| `--locale {en,ko,auto}` | embedded report locale, else `en` | Dashboard locale; precedence is explicit CLI > embedded report locale > `en` |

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
  locale: en                         # en | ko | auto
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
| `explore_routes` | `true` | Route exploration: same-origin links, then client routes declared by the captured bundles |
| `max_route_exploration` | `20` | Route/click exploration actions per page |
| `route_param_placeholder` | `null` | One path segment substituted for every route parameter (`/reports/:id` → `/reports/1`); `null` skips parameterized routes |
| `probe_chunk_directories` | `true` | Blind chunk-directory listing probes in the manifest phase |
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
| `probe_sourcemaps` | `true` | Request `<script>.map` once for a first-party script that declares no map (needs `resolve_sourcemaps`) |
| `beautify_max_bytes` | `1_000_000` | Skip beautify above this size |
| `tolerant` / `partial_on_error` | `true` / `true` | Tolerant / partial parsing |
| `build_call_graph` | `true` | Build call edges used by analysis/correlation; `false` skips them |
| `analysis_worker_timeout` | `30.0` | Base per-asset process-worker deadline in seconds (`0.1` through `600`) |
| `analysis_worker_timeout_per_mib` | `90.0` | Seconds added per MiB of asset input (`0` through `600`; `0` = flat). Effective deadline: `max(base, min(600, base + per_mib x MiB, 4 x base))` |

In isolated execution and the process pool an asset that does not finish in its deadline is
returned with what completed instead of being stopped: rules that did not run are listed as
`rule_analysis_incomplete` issues with reason `analysis_deadline` (one per rule, counted per
asset, coverage loss) and the asset line in the console reads
`analysis deadline reached (<seconds>s): rule analysis incomplete`. Raise
`analysis_worker_timeout` or `analysis_worker_timeout_per_mib` to analyze such assets completely.
Each original source of an asset's source map (up to 20 MiB per map) is analyzed as a work item
of its own with a window sized for that source, and the window starts when the worker begins the
item, not while a fresh worker pool starts up. A checkpoint that cannot be stored (larger than 64 MiB, or a storage
error) does not stop the scan: it is reported as the analysis note `checkpoint_persistence_failed`
and a later `--resume` repeats the work since the last stored checkpoint (if it is the final
checkpoint, the report is written but not published to the store: `report_persistence_failed`).
A report too large for the report projection budget keeps file-level metadata once per file
(`report_file_metadata_elided`) and, only if still too large, leaves out its lowest-value
findings (`report_findings_dropped`). A single finding over the 8 MiB analysis record limit (a
very dense file, for example with a raised `crawler.max_file_size`) is kept the same way, without
its file's file-level metadata (`report_file_metadata_elided` when another finding of the file
keeps it, otherwise the coverage loss `analysis_file_metadata_dropped`), and only if still too
large left out (`report_findings_dropped`); the scan still ends with a report. A report whose
header alone exceeds the budget (for example tens of thousands of analyzed files) also loses
entries of its clusters, correlations and assets (`report_entries_dropped`). The finding journal's
quotas (32 GiB, 131,136 directory entries, 131,072 pages per finding set) never end a run either:
findings it cannot store are left out and counted exactly (`report_findings_dropped`,
`details.reason` `journal_byte_quota` / `journal_entry_quota` / `journal_block_quota`). An HTML or
SARIF output whose native index exceeds its limit is written by the ordinary renderer and discloses
`report_output_index_limit` (also for `publish` and `render`).

**`rules`**

| Field | Default | Purpose |
|---|---|---|
| `enabled_categories` | `[endpoint, secret, config, domain, flag, debug, sink, upload]` | Active rule categories |
| `min_confidence` | `low` | `low` \| `medium` \| `high`; removed findings are counted in one informational note per file (`confidence_threshold_filtered`, see [Analysis completeness](#analysis-completeness)) |
| `mask_secrets` | `false` | Legacy option; ignored. Original values are always retained; `true` triggers the legacy-masking warning |
| `secret_visible_chars` | `4` | Legacy option; no effect on output; a value other than `4` triggers the legacy-masking warning |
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
| `locale` | `en` | `en` \| `ko` \| `auto`; `auto` resolves `navigator.languages` to en/ko, otherwise en |
| `output_file` / `output_dir` | `null` | Explicit file / default dir |
| `min_severity` | `info` | Minimum severity in the rendered report copy |
| `min_risk_tier` | `P3` | Minimum risk tier in the rendered report copy |
| `include_snippets` / `snippet_context_lines` | `true` / `3` | Keep/crop finding evidence snippets |
| `include_raw_content` | `false` | Include asset analysis-input byte payloads in JSON only; an eligible asset may hold its accepted normalized derivative |
| `include_ast` | `false` | Preserve finding `ast_node_type` and `metadata.ast_path`; not a full report AST |

Output filtering never mutates the persisted internal report. Report thresholds, console triage,
`--fail-on` (effective severity) and `--fail-on-tier` (effective risk tier) use effective values
while raw values remain in finding metadata;
wordlists continue to see eligible replayable-HTTP and client-route path inventory independent of
those output thresholds, while the `api_map.json` tree admits replayable HTTP findings only
(request-site candidates go to the separate `api_map_unverified.json`).
`route_param_placeholder`, `probe_chunk_directories` and `probe_sourcemaps` have no CLI flag;
set them in a config file.

**Top-level:** `log_level` (`info`), `verbose`, `quiet`, `cache_dir`
(`~/.bundleInspector/cache`, falls back to a workspace-local dir if unwritable), `temp_dir`
(native-parser handoff files, including worker processes), `job_id`, `resume`. Report rendering
spools (command, dashboard-fragment, SARIF and HTML index files) of `scan`, `analyze`, `publish`
and `render` are kept in `<temp_dir or cache_dir>/.report-spools/`, not in the OS temporary
directory; each of these commands removes the spools a killed command left there when it starts,
and its own when it ends (`convert` renders an external report file and keeps the OS temporary
directory). A filesystem-backed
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

`ultra-safe` and `conservative` also set `probe_chunk_directories: false` and `probe_sourcemaps: false`, so they send no blind chunk-directory requests; with `resolve_sourcemaps: false` they request no source maps at all. `standard` and `deep` keep both probes on, so a scan with them requests one `<script>.map` per first-party script that declares no map (at most 8 misses per directory). Every profile follows the runtime references of collected scripts (webpack chunk maps, workers, Vite preload lists, the Next.js build manifest). Route-driven exploration needs headless collection and `explore_routes`; among the shipped profiles only `deep` enables both.

---

## 🛡️ Traffic & Safety

A remote `scan` is **not** a single-page fetch. It can request HTML pages, probe build manifests, download JS assets and the chunks, workers and manifests those assets reference, request source maps (including one `<script>.map` probe per first-party script that declares no map, unless disabled), and — with headless enabled — render pages in a real browser and open their links and declared client routes. That traffic is visible to logs, WAFs, and monitoring.

### State-change guard (default ON)

The guard reduces mutation risk from the scanner's own route/click exploration:

- **`interactive_clicking = false`** — button/tab/role-element clicks are off by default. Route
  exploration (links and the client routes declared by captured bundles) remains enabled in the
  default config and is covered by this guard.
- **`block_state_changing_requests = true`** — once exploration starts, every induced request
  whose method is not `GET` or `HEAD` (a browser-generated CORS preflight passes) is intercepted
  and recorded as blocked-attempt safety telemetry, then aborted unless the low-level collector's
  `on_state_change_attempt` callback explicitly approves. A blocked attempt is not a dispatched or
  response-observed endpoint.
- The guard remains armed for the rest of that page lifetime, including delayed requests. Service
  workers are always blocked in the headless context because Playwright routing cannot inspect
  requests they intercept, including when the method-based guard is disabled.
- Initial page-load requests occur before the guard is armed. A semantically mutating `GET` is
  outside the method list, and operators can disable the guard or attach an approving callback.
- **Session-ending targets are never opened** — logout / sign-off / de-authentication, an ended,
  invalidated or cleared session or token, or a deleted account / profile / user. The filter
  covers links, declared routes, crawl pages and interactive elements, every redirect hop of a
  crawl request or headless navigation, and, while the guard is armed, every navigation,
  `fetch`/XHR and beacon the exploration induces, whatever its method.
- **Scan-browser traffic policy** (independent of the guard) — traffic Playwright routing never
  sees is closed: no `SharedWorker`, `WebSocketStream`, `fetchLater`, shared storage, ad auctions
  or FedCM; no `RTCPeerConnection`, `AudioWorklet` or service-worker registration in any frame;
  no keepalive request from an unloading document; WebRTC limited to proxied transports and no
  name resolution by Chromium itself (the validating proxy resolves every destination). A page's
  WebSocket gets the SSRF and scope decisions of an HTTP request but stays **outside** the
  state-change guard; the proxy also refuses hosts outside the scope's domain rules.

This is a bounded traffic safeguard, not an absolute non-mutation proof. Keep interactive clicking
off and prefer a profile with headless collection disabled when a target requires the narrowest
traffic surface.

### Throttling, scope & SSRF

- **Per-domain adaptive rate limiting** — `rate_limit` seconds between requests (default `1.0`), automatic backoff on `429`/`5xx` (×2, capped at 60s), recovery on success; concurrency capped by `max_concurrent`.
- **SSRF / scope guards** — every seed and every download is validated: localhost & cloud-metadata hosts, private/loopback/link-local/CGNAT IP ranges (incl. `169.254.169.254`), DNS-rebinding checks, and non-`http(s)` schemes are blocked; `ScopePolicy` enforces allow/deny domains.
  - **Authorized internal scanning** — pass `--allow-private-ips` (or `scope.allow_private_ips: true`) to permit targets that resolve to **private** ranges (RFC1918/CGNAT/ULA) for a dev/staging server on an internal network. This is a deliberate opt-in (default **off**); loopback, link-local, multicast and reserved ranges — and the blocked-hostname list (`localhost`, …) — stay blocked either way.
  - **Cloud metadata stays blocked regardless** — also where it lies inside an admitted range or in public space: `169.254.169.254` (AWS, Azure, GCP, OCI, DigitalOcean, … instance metadata), `169.254.170.2` (AWS ECS task metadata/credentials), `169.254.170.23` and `fd00:ec2::23` (AWS EKS Pod Identity Agent), `fd00:ec2::254` (AWS IMDS over IPv6), `fd20:ce::254` (Google Cloud metadata over IPv6), `100.100.100.200` (Alibaba Cloud), `169.254.0.23` (Tencent Cloud), `192.0.0.192` (Oracle Cloud legacy metadata) and `168.63.129.16` (Azure WireServer). IPv6 forms embedding one of the IPv4 addresses (NAT64, 6to4, Teredo, ISATAP, IPv4-mapped/-compatible) and names resolving to any of them are refused the same way.
- **Original values** — findings, request contracts, stored reports, and all output formats preserve credentials, query/header values, and available body literals. Legacy mask options have no effect.
- **Other hardening** — 10 MB download cap, 10-redirect cap, CR/LF/NUL validation on auth inputs, path-traversal protection for local analysis.

**How much load is this?** The download limiter targets about one request/second per domain by
default, while collector/navigation requests and target-generated browser traffic add workload that
cannot be reduced to a universal “one user” equivalent. Moving `rate_limit` toward `0` with high
`max_concurrent` can burst; keep the defaults or a conservative profile.

> **BundleInspector is not a DoS tool**, but a misconfigured aggressive scan can still be too noisy for some programs. Always follow the target's rules and rate limits.

### Collection requests and route exploration

- **Runtime references.** Collected scripts are evaluated statically for the scripts they load
  at run time: webpack 5 chunk-filename functions (`X.u` with public path `X.p`) and webpack 4
  `jsonpScriptSrc`, worker and shared-worker scripts (including `new URL(x, import.meta.url)`),
  `navigator.serviceWorker.register`, `importScripts`, Vite `__vite__mapDeps` preload lists, and
  the Next.js build manifest. The Next.js `_buildManifest.js` URL is derived from the page's
  `buildId`; the earlier fixed probes `/_buildManifest.js`, `/_ssgManifest.js` and
  `/_next/static/chunks/webpack.js` are no longer sent. These URLs use the same scope, SSRF,
  rate-limit and `max_js_files` limits as every download. When a bundle does not state a chunk
  URL's base, at most three URLs of that set are requested until one is collected; only a script
  body counts, not an HTML page the server returns for every path. One script resolves at most
  20,000 chunk file names across its chunk rules, and a costly runtime is resolved against fewer
  base URLs (never fewer than 8); a cut is reported as `dependency_frontier_truncated`. Chunk tables
  that list files no longer deployed produce 404s, reported as ordinary download issues.
- **Source maps.** A `sourceMappingURL` directive wins; otherwise a `SourceMap` or `X-SourceMap`
  response header links the map; otherwise, with `parser.probe_sourcemaps: true` (default), the
  sibling `<script>.map` is requested once for first-party scripts fetched over HTTP. A directory
  with 8 misses and no hit is not probed again for the rest of the job, including later collection
  rounds and `--resume`. A miss is not a completeness issue. Map requests follow
  `crawler.follow_redirects` and `max_redirects` (at most 5 hops); a refused redirect is recorded as
  the source-map failure `redirect_not_followed`.
- **Chunk-directory probes.** The manifest phase also requests conventional chunk directories
  (`/static/js/`, `/assets/`, ...) hoping for a directory listing. Turn this off with
  `crawler.probe_chunk_directories: false`.
- **Route-driven exploration.** With headless collection and `explore_routes`, each page
  contributes up to 50 candidates: its same-origin links, then the client routes its captured
  bundles declare (router records, Next.js manifest keys). The root route, session-ending routes
  (`logout`, `signout`, `logoff`) and out-of-scope or cross-origin routes are never opened;
  parameterized routes are skipped unless `crawler.route_param_placeholder` supplies a segment.
  A route is opened by a link click, an in-app route change (`window.next.router.push` or
  `history.pushState` + `popstate`), or a document load when the page does not react.
  `max_route_exploration` (default `20`) bounds the actions per page, and the state-change guard
  above applies unchanged. A single-page application without links can therefore receive up to 20
  route actions per page; `explore_routes: false` avoids them.
- **Repeated downloads.** A script whose response the server allowed to be stored is replayed by
  the collector instead of being downloaded again (at most 64 MiB per collector; `xhr`/`fetch`
  responses are never replayed), a crawled page is loaded once, and a route is opened once per
  crawl.
- **Text decoding.** Pages and scripts are decoded as a browser decodes them (WHATWG Encoding
  Standard). A page uses its byte-order mark, else the HTTP `charset`, else a `<meta charset>` in
  its first 1,024 bytes, else UTF-8. A classic script uses its byte-order mark, else its HTTP
  `charset`, else the referring `<script charset>` or the page's encoding; module scripts are always
  UTF-8. Labels map as in browsers (`latin1` and `ascii` mean windows-1252; an unknown label means
  UTF-8). Local files keep byte-order-mark detection and otherwise UTF-8.

On the local acceptance site of the 2026-11-29 upgrade (9 scripts, one header-linked source map;
manual end-to-end runs before and after the change), a default static scan collected 9 of 9 scripts instead of 5 and analyzed the map;
it sent 33 requests instead of 24 (20 of them 404: 13 manifest/directory and 7 `.map` probes),
and 19 requests with both probes disabled. A default headless scan of the same site sent 42
requests instead of 69, downloading each main/runtime/vendor script once instead of 7 times.
These are single-fixture observations, not traffic guarantees for other sites.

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
| **Endpoint** | INFO | Provenance-aware global `fetch`/`Request` clone-and-override calls, exact axios imports/`require`/instances/defaults, allocated `XMLHttpRequest` open/header/send sequences, `EventSource`, `WebSocket`, `URL`/`URLSearchParams` mutation, and API/server-path literals, in three [evidence lanes](#endpoint-evidence-lanes): request rows (`api_endpoint`, `websocket_url`), request-site candidates (`request_site_candidate`) for request syntax whose implementation is unverified — Angular `this.http`, Vue `this.$http`/`this.$axios`, AngularJS `$http`, ky, superagent, jQuery `$.get`/`$.post`/`$.getJSON`/`$.ajax`, RTK Query, SWR, Nuxt `useFetch`/`$fetch`, socket.io, axios reached through webpack interop, HTTP verbs called on another module's export reached through webpack interop or a Rollup/Vite renamed import (`r.Z.get(url)`, `o().post(url)`, `(0, r.Z)({url, method})`, `h.delete(url)`), jQuery calls on a renamed `$` bound to the jQuery global (`!function(e){e.post(url)}(jQuery)`, `jQuery(function(e){...})`) — and literal clues. Requests inside webpack/JSONP chunk wrappers, AMD factories and callbacks are reported. Lexical shadowing or an explicit in-file replacement kills a client provenance claim. Concatenated and templated URLs keep their static parts around an unresolved slot (`/api/v3/projects/${...}/members` in a request row, `${dynamic}` in a candidate); an unresolved segment carries resolver notes and bounded-resolution telemetry. |
| **Route inventory** | INFO | `client_route`, `route_path`, `chunk_route`, and `nextjs_page` findings from recognized framework declarations plus bounded unused TypeScript enums, static catalogs, transpiled enums, and supported aliases. Next.js `__BUILD_MANIFEST` page keys and `sortedPages` give `client_route` kinds `next_build_manifest` / `next_ssg_manifest` (`[id]` → `:id`, catch-all → `*`); hashed chunk file names never become routes, and `/_app`, `/_document`, `/_error`, `/_not-found` are neither routes nor `hidden_endpoint` findings. A `__rewrites` destination on another host is a `full_url` clue (`kind: next_rewrite`). A `path:` value of a socket.io/engine.io option object, a cookie attribute object, a `fetch` init object or SVG path data is not a `route_path`, and a `route_path` that a `client_route` or an endpoint row already reports at the same site is not repeated. They preserve query/hash identity and remain `execution_state=not_assessed`; inventory is not proof of reachability or an HTTP request. |
| **Secret** | HIGH | Credential-capable AWS/Azure/GCP/OpenAI/Anthropic/GitHub/GitLab/Stripe/Slack/Twilio tokens, DB connection strings, JWT/private-key material, generic secret assignments, and entropy-backed random blobs. Obvious placeholders are excluded; demo/mock provider-shaped credentials are retained with context-suppressed evidence. Published AWS documentation example credentials (`AKIAIOSFODNN7EXAMPLE` and its siblings) are kept but demoted to LOW with the tag `documentation_example` and treated as noise. A self-identifying provider format in a data-type slot such as `accessKeyId` is not demoted by the slot name. A 40-character AWS secret access key in an AWS slot is typed `aws_secret_key` (CRITICAL when an AWS key ID sits in the same object literal or the same declaration, or the object's access-key-ID slot references a variable declared with one; HIGH otherwise); 40-character hex digests and long ascending or descending character runs are not typed. A generic `key: "value"` match needs one string literal; label values (`password: "password"`) and placeholders (`your_...`, `****`, `{{...}}`) are not reported; an exact default password (`changeme`, `change_me`) is reported LOW with the tag `default_credential` and stays actionable, and one database URL gives one finding. A provider-shaped value whose generated part is a placeholder fill (`AKIAXXXXXXXXXXXXXXXX`, `sk_live_000...`) is kept but demoted to LOW with the tag `placeholder_credential` and treated as noise. Context-less identifier, file-path, CSS (including BEM class names), selector, URL-scheme, colon-namespaced hook-name, comma-separated identifier-list and generated module-id shapes are not emitted as entropy noise. A credential slot is also read through a substitution-free template literal, a `"Bearer "+"..."` concatenation, a template or `+` concatenation that substitutes a constant (`` `Bearer ${token}` ``, also when the composed header is first held in a variable) and each literal alternative of `||` / `??` / `?:` (`apiKey: window.KEY || "..."`), with the same classification as the plain string. When the credential is a string literal of its own (the substituted constant or the concatenated part), the one finding for it is reported at that literal and keeps the literal's source context; a literal already typed by its own name (`const apiKey = "..."`) keeps that type. A test or mock location (`/test/`, `/spec/`, `/fixtures/`, `__tests__`, `.test.` / `.spec.` file names) is judged on the path only, never on the host, scheme or query; there a provider secret keeps its confidence and is lowered one severity step, other secrets get LOW confidence, and both carry the tag `test-context` with a `test_context_reason`. Content collected at several locations is analyzed once; test context then applies only when every location is a test path, and the findings name the strongest location (`metadata.strongest_content_location`, a non-test copy when one exists, shown by the console and the reports) with `content_alias_count` and up to 8 sorted `content_alias_urls`. Intentionally public provider identifiers, including Sentry DSNs on Sentry SaaS hosts, are reported separately as **Config**. |
| **Config** | INFO | Intentionally public client configuration: Google OAuth client IDs, Stripe publishable keys, Twilio account/API-key SIDs, Firebase database/storage hosts, Auth0 domains, Sentry DSNs, browser monitoring keys, SSH public keys, and a Google service-account document marker. These findings are not authenticators, are not secret-masked, and do not recommend rotation by default; review origin, referrer, bundle, and provider restrictions instead. |
| **Domain** | MEDIUM | Host-shaped or network-provenance internal/staging targets (`dev`/`staging`/`qa`, anchored `.internal`/`.local`/`.corp` suffixes), Kubernetes/Docker/AWS-internal hosts, private/loopback IPs, cloud buckets, and cloud-metadata targets. A `corp`/`intranet`/`internal`/`int`/`lan`/`priv`/`private` label followed by a registrable domain (`jenkins.corp.umbrella-internal.net`) or an `internal` hyphen token in a non-TLD label (`api.shopcorp-internal.io`, `internal-gw.hooli.xyz`) is an `internal_domain` (`metadata.internal_naming`); `who.int`, `corp.com`, `international` and `acme-corp` stay silent. Hosts passed through a local constant array (`hosts: entries`) are found at the element literal unless in-file code mutates or leaks the array (`host_provenance=indirect_host_array`). Regex replacement fragments such as `$1.internal` are not hosts. Environment namespaces such as `test.user.profile` are not treated as hosts merely because they contain an environment word. |
| **Flag** | LOW | Feature-flag keywords, SDKs (LaunchDarkly, Optimizely, Split, ConfigCat, Unleash, …), flag-config endpoints, flag-check functions, and admin/debug identifiers. LaunchDarkly `variation`/`variationDetail`/typed variations on a tracked client (also a bundler-renamed client created by `initialize("<24-hex client-side ID>", {key: ...})` and hooks / `initialize` imported under an alias from an LD package), `useFlags()`/`allFlags()` reads, and `featureFlags`/`featureToggles`/`flags`/`features`/`toggles`/`experiments` property reads used as conditions are reported (`flag_sdk`, `feature_flag`). The LaunchDarkly client-side ID of such an `initialize` call or of a `clientSideID` option is reported as `launchdarkly_client_side_id` (public by design, not a secret). A client-side role check — a role or permission field compared with a privileged value (`"admin" === user.role`), a privileged boolean used as a condition (`user.isSuperuser`), `hasRole(...)`, `roles.includes("admin")` — is a `client_role_check` finding: MEDIUM when it gates code, LOW otherwise; the server must enforce the same rule. |
| **Debug** | per-path | Graded debug surfaces (`/shell`,`/eval` → CRITICAL; `/debug` → HIGH; `/actuator`,`/test` → MEDIUM; `/health`,`/swagger` → LOW), sensitive-boundary `console.*` logging, `debugger`, dev-only branches, and source-map disclosure. Ordinary `/admin`/`/internal` routes and `alert()` are not debug findings without stronger debug evidence. |
| **Sink** | per-sink | Typed DOM/code/navigation sinks with dynamic values, including `innerHTML`/`outerHTML`/`srcdoc`, `setHTMLUnsafe`, `Range.createContextualFragment`, `document.write`, dangerous attributes, jQuery HTML APIs, React/JSX `dangerouslySetInnerHTML`, `Reflect.set`/`Object.assign` on typed DOM receivers, `eval`/`Function`/`execScript`, string timers (a string-producing first argument of `setTimeout`/`setInterval`; a function, a member reference or a call of an unknown function is not a sink), and dynamic navigation; a tainted body that `new Function(...)`, `Function(...)` or `eval(...)` turns into a function that is then called (`new Function(x)()`) is a flow. Compiled bundles are covered: React `jsx`/`jsxs`/`createElement` calls on a bundler module value (`(0,r.jsx)(...)`, interop wrappers) with a dynamic `dangerouslySetInnerHTML.__html`, the Vue 3 `v-html` compiler output and vnode helpers imported from `vue`/`@vue/runtime-*` under any local name (an `h` imported next to a Vue-only runtime helper from a hashed runtime chunk counts at the shape tier), Vue 2 render data `domProps.innerHTML`, and a factory-named call (`jsx`, `jsxs`, `createElement`, `h`, ...) with a dynamic `dangerouslySetInnerHTML.__html` on an ES import from any module other than React's own entry points or Vue's runtime (shape tier). URL and markup sinks include `script.src`, `iframe.src`, `a.href`/`area.href`, `form.action`, `formAction`, `embed.src`, `object.data`, `base.href`, `link.href`, jQuery `$(html)` (the `Location` object in `$(location)` is not markup), `$.globalEval`, and `setAttribute`/`.attr()` with an inline `on*` handler; media elements are not sinks. The current document URL as read (`location`, `location.href`, `document.URL`) written to a URL sink is INFO with `security_impact=not_established`; a value whose scheme and origin the page fixes (a literal prefix such as `"/items/" + id`, the page's own fragment or query) is not a flow, while a value whose start an attacker controls (`location.hash.slice(1)`, `"https://" + x`) stays HIGH. Sources include `window.name`, `document.cookie`, `document.referrer`, `history.state` (labelled Window name, Cookie, Referrer URL and History state in explanations and the dashboard), `document.baseURI` and React Router `useLocation()`/`useSearchParams()`. A function exported or attached to the global object that the module body itself never calls sees the module's completed top-level state: a `const` source gives a `confirmed` flow, a writable binding a `probable` one with `provenance_assumptions: ["module_state_unchanged_until_call"]`. A flow after an unresolved `eval` in the same file is kept as `probable` with `provenance_assumptions: ["eval_preserves_bindings"]`; a `message` handler that checks the event's own `origin` exactly (a payload field named `origin` is not a check) keeps its flow at LOW confidence with `origin_checked: true`. DOMPurify reached through a bundler binding (`r.Z.sanitize`, `o().sanitize`, a renamed import) is a sanitizer when its module is identified as DOMPurify by its name or signatures (a flow it still reaches carries `provenance_assumptions: ["dompurify_identity_by_module_evidence"]`); an unidentified bundler `.sanitize()` keeps the flow at LOW confidence with tag `sanitizer_possible` and `provenance_assumptions: ["sanitize_method_identity_unknown"]`. Supported source-to-sink patterns may receive the CONFIRMED scanner evidence class; this is not exploit proof. Decode propagation, exact Map keys, and bounded `atob` decoding are tracked across direct/member/constant aliases, exact async/Promise continuations, consumed generators, source-ordered reassignment, and direct `bind`/`call`/`apply` flows into credentials, HTTP endpoint literals, and computed sink keys. Unrelated raw literals remain findings. Shadowed or unknown Axios/XHR clients and typed receivers abstain, and the reproduced locally shadowed `location` case now abstains. Dynamic/encrypted/unsupported transforms and runtime-only values remain outside the static closure. |
| **Upload** | per-signal | Evidence-backed file-upload surfaces: file/blob-backed `FormData.append`/`set`, real file inputs, multipart file evidence, and client-side file extension/MIME allowlists in upload context. A bare or text-only `FormData` object and generic `allowedTypes` configuration are not uploads. |

Axios/XHR semantics are source ordered. Callable/default/created clients plus saved, bound, and
destructured method aliases are tracked; XHR requires a valid `open` -> `send` and listener lifecycle.
Assignment, delete, compound, and logical-assignment paths evaluate side-effectful receivers and
computed keys once. Shadowed/unknown clients, invalid order, provenance kills, removed listeners, and
late listeners abstain. The `config` release profile contains the parent gate plus exactly 11 provider
subtypes: Auth0 domain; Firebase database and storage URLs; Google OAuth client and service-account
marker; New Relic browser key; Sentry DSN; SSH public key; Stripe publishable key; and Twilio account
and API-key SIDs.

The **Chunk Analyzer** additionally surfaces Webpack/Vite code-split infrastructure and lazy/hidden routes. It reports every chunk script that a production webpack runtime chunk map names (webpack 5 `X.u`, webpack 4 `jsonpScriptSrc`) as a `webpack_chunk` finding: INFO, meaning `module_reference`, with the requested path (`X.p` + chunk file name), `chunk_id`, `public_path_kind` and, only when webpack's `[name]` code generation makes it certain, `chunk_name`. Lookup tables without a webpack runtime owner, i18n tables, CSS maps and asset URLs are not reported; analyze mode never invents an absolute URL.

**Cross-module data flows.** A source value that one ES module exports by name
(`export const selected = location.hash`) and that a module importing it through a relative
specifier (`import { selected } from "./origin.js"`) writes to a sink is reported as one
`taint_flow` of the importing file. Its evidence is the sink; `metadata.source_location` names the
source file, line and column, `metadata.flow_locations` holds both positions (SARIF writes two
artifact locations and the dashboard shows both files), and the finding carries the tag
`cross_module`. The verdict is the one the same code would get inside one file; a direct import
cycle makes the flow `probable` with `provenance_assumptions: ["module_evaluation_order"]`. A
specifier is linked only to the one analyzed file it names (same origin and exact path, then an
extension substitution such as `./a.js` for `a.ts`, then a directory index). Package specifiers,
default and namespace imports, dynamic `import()`, re-exports and chains over more than two modules
are not followed; a sink that depends on a re-export or on a specifier that several analyzed files
answer is disclosed (`re_export_not_followed`, `import_target_ambiguous`) instead of guessed. The
link runs in `scan` and `analyze` with every executor, also after `--resume`, and does not depend
on the order of the files.

> The **Sink** and **Upload** detectors report client-side *indicators*, not proven vulnerabilities: a static bundle scan cannot see the server-side control (authorization, server file re-validation) or prove the source is attacker-controlled. They point you at the exact sinks/surfaces to confirm manually or with DAST — e.g. a `.html()`/`innerHTML=` fed a stored value is the client half of a **stored XSS**, and a client-side `allowedExt` check is the client half of an **unrestricted file upload**.

### Endpoint evidence lanes

Each request-shaped site is reported in exactly one lane.

| Lane | Value type | What it states | Where it goes |
|---|---|---|---|
| A | `api_endpoint`, `websocket_url` | A request that the provenance walk proved, or one whose only doubt is code outside the file (tag `provenance-assumed`, `metadata.provenance_assumptions: ["external_code_preserves_network_globals"]`, confidence at most MEDIUM) | Request contracts, PoCs, `api_map.json`, MCP request contracts |
| B | `request_site_candidate` | Request syntax whose implementation is unverified, with `request_family`, `expected_method`, a `request_shape` (method, URL, field names) and the `projection_assumptions` it relied on; LOW confidence | Reports, dashboard, wordlists, `api_map_unverified.json`; never replayed |
| C | `api_path`, `full_url`, `route_path`, ...; `graphql_document` | A URL- or path-shaped literal; `graphql_document`: an executable GraphQL document that no reported operation covers (LOW) | Reports and path wordlists (`graphql_document`: reports only) |

- **Proven negatives stay negative.** A shadowed or explicitly replaced network global and
  syntactically dead code publish nothing.
- **In-file doubt is Lane B.** A computed write that may replace the callee, direct `eval`,
  `with`, and clients recognized only by naming convention produce candidates.
- **External doubt only is assumed Lane A.** `fetch`, `XMLHttpRequest`, `WebSocket` and
  `EventSource` calls inside webpack/JSONP chunk wrappers, AMD factories, `then` callbacks or
  functions called from unknown code are published as requests under the stated assumption that
  external code keeps those globals as network primitives. `navigator.sendBeacon` stays Lane B.
  Such rows reach the API map and PoC output like proven rows; filter on `provenance-assumed` when
  you need proof of the network primitive. A call of a bundler-renamed axios export (`r.Z.get(url)`,
  `o().post(url)`) is published the same way when the file also bundles that module and its code
  carries axios's own names (`bundled_module_identity_by_signatures`); otherwise it is a candidate.
- **Never erase.** Analysis uncertainty or a budget moves a site to a weaker lane; it does not
  remove it from all lanes. The provenance walk is bounded by a deterministic work budget
  (1,600,000 units, independent of wall-clock time); past it, the remaining sites are assumed or
  candidate rows and the walk's finer negatives (a call behind `x = 0; if (x)`) are no longer
  proven. The event `provenance_work_budget_exhausted` is an analysis note as long as the
  request-site inventory itself is complete; otherwise it is coverage loss.
- **One finding per site and lane.** A literal reported as a request's or candidate's target is
  not repeated as a clue.
- **Large bundles are analyzed.** A file above the 100,000-node source-binding proof budget is no
  longer emptied: when the parser's source seal matches, the endpoint, secret, flag, sink and taint
  detectors run in a degraded binding mode that is recorded as an analysis note.

Example: `fetch("/api/chunk/ping", {method: "POST"})` inside a
webpack chunk wrapper is `api_endpoint POST /api/chunk/ping`, MEDIUM, `provenance-assumed`;
`o().create({baseURL: "https://api.example.com/v1"}).get("/orders/" + id)` in the same wrapper is
the candidate `axios GET https://api.example.com/v1/orders/${dynamic}`.

### The seven enhancements

| ID | Name | What it does |
|---|---|---|
| **enh1** | Client-side access-control gating | Flags positive HTTP or `websocket_url` network requests guarded by real role/permission/entitlement/`canX` authorization evidence and raises severity. Route/import/GraphQL/`ws_message` inventory is excluded without a separate positive request finding. Generic browser Permissions APIs, `accessKey`, or upload `allowedTypes` configuration do not imply authz. |
| **enh2** | Dormant / hidden endpoints | Compares static endpoints only with a **complete response-observed** runtime baseline. A partial baseline can annotate observed positives but never proves dormant negatives; `not_collected` performs no dormancy claim. |
| **enh3** | Replayable request contract + PoC | Reconstructs method, URL, headers, auth, query, and body shape across request clones/overrides, exact clients, aliases, source-ordered XHR lifecycles, and URL mutations. Unresolved dynamic segments and resolver caps remain explicit notes; available credential values and body literals are retained. |
| **enh4** | IDOR + HTTP method-flip | Tags every dynamic path segment neutrally as `path_parameter`; only entity/object-selector evidence adds `idor_candidate`. Calendar, version, search, and socket numbers remain neutral. Unseen standard methods remain advisory fuzz hints. |
| **enh5** | Client route inventory | Emits `client_route`, `route_path`, `chunk_route`, and `nextjs_page` from recognized framework provenance and bounded unused TypeScript enum/static-catalog/transpiled-enum/alias recovery. Every route remains `not_assessed`; hidden/dormant/reachable claims require separate runtime or request evidence. |
| **enh6** | GraphQL + WebSocket surface | Extracts `gql` tagged operations and plain query-object properties only through verified GraphQL HTTP/client transport. Renamed tags (compiled or source-level) whose text parses as an executable GraphQL document that is neither CSS-declaration-like (anonymous `{ ... }` shorthand whose top-level selections are all aliased leaf fields, as CSS-in-JS ``a.ZP`{ color: red }` `` parses) nor an ICU MessageFormat message (a shorthand operation opening with `{Arg, select|plural|selectordinal,` with literal commas, or any shorthand under Angular's `$localize`; a document with an operation keyword always qualifies), outside code the provenance walk proved unreachable, in a file that sends GraphQL (also to a client known only by its `/graphql` endpoint, which applies to `gql`-named tags too), and static documents sent as a request body's `query` are reported at medium confidence with `tag_basis: shape`; a compiled document object (`{kind: "Document", ...}`) passed to a verified GraphQL client call is an operation of that call. An executable document that no rule reports as an operation (a compiled or renamed tag, a tagged template, a compiled document object) is a LOW Lane-C `graphql_document` clue, one per operation, tagged `transport-not-in-file` when the file has no GraphQL transport (a code-split chunk) or `transport-unattributed` when it has one that no rule attributes the document to; it is never a `graphql_operation`. Fragment-only documents, schema definitions, look-alike text, CSS-declaration-like shorthand, ICU messages, a renamed tag's template in proven-unreachable code, the `{ ... }` shorthand under a tag not named `gql`/`graphql` in a file without a GraphQL transport (a clue under such a tag needs an operation keyword: text alone cannot tell such shorthand from CSS-in-JS, ICU messages, placeholder-only messages or GROQ projections) and runtime-built document objects give nothing. WebSocket `.send()`/`.emit()` messages require a verified WS/Socket.IO client, so unrelated application methods abstain. |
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

The raw tier is the more severe of two decisions:

1. **Evidence tier** (unchanged): score = impact × likelihood × confidence × 10. P0 for a
   critical, high-confidence secret or a score ≥ 7; P1 for a score ≥ 5 or any CRITICAL finding;
   P2 for a score ≥ 3; otherwise P3. Likelihood does not depend on correlated neighbours.
2. **Semantic tier rule** (`classifier/risk_model.py`): a fixed table for evidence whose priority
   the multiplicative score cannot express. A rule only raises a tier and applies only to
   confirmed evidence or confidence of at least MEDIUM.

| Rule | Applies to | Tier |
|---|---|---|
| `confirmed_high_taint_flow` | confirmed HIGH/CRITICAL `taint_flow` without `origin_checked` | P1 |
| `origin_checked_taint_flow` | the same flow from an exactly origin-checked `message` handler | P2 |
| `probable_high_taint_flow` | unconfirmed HIGH/CRITICAL `taint_flow` | P2 |
| `confirmed_medium_taint_flow` | confirmed MEDIUM `taint_flow` | P2 |
| `unchecked_message_or_response_html_flow` | HTML/code-sink flow from an unchecked `postMessage` or a server response | P2 |
| `state_changing_request` | `api_endpoint` / `request_site_candidate` with POST, PUT, PATCH or DELETE | P2 |
| `privileged_path_request` | `api_endpoint` / `request_site_candidate` / `websocket_url` whose path has an `admin`, `administration`, `administrator`, `internal`, `debug`, `actuator`, `superadmin`, `sysadmin` or `backoffice` segment token | P2 |
| `debug_endpoint` | debug endpoint reference, MEDIUM or higher | P2 |
| `internal_infrastructure_reference` | internal/staging host, private IP, metadata host or cloud bucket, MEDIUM or higher | P2 |
| `upload_validation_surface` | client-side upload validation, MEDIUM or higher | P2 |

Secrets, flags, config, sink indicators and inventory clues (`api_path`, `full_url`, routes,
chunks, imports) have no rule and keep their evidence tier. Request-site candidates are LOW
confidence, so the request rules do not apply to them and they stay P3. When a rule raises a tier,
`risk_score` is placed in that tier's band (P0 7–10, P1 5–6.99, P2 3–4.99, P3 0–2.99) and
`RiskScore.reasoning` names the rule. Critical secrets assigned P0/P1 by the categorical rule are
also placed inside their band, so their numeric score can differ from earlier versions while the
tier does not. The effective triage below is applied afterwards. Console ordering is noise last,
then effective tier, then effective score.

**CI gates.** `--fail-on <severity>` compares *effective severity* (after noise and
low-confidence demotion), not the tier; its behavior is unchanged. `--fail-on-tier {P0,P1,P2}`
compares the effective risk tier shown in the console and dashboard. Both exit with code 2; when
both are given, either can fail the run, and each prints its own message.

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
| **D** | A LOW-confidence entropy-only `potential_secret` with no credential context (`entropy-no-context`) or an unverified credential role | A high-entropy string is not evidence of a credential by itself | Never applied to transformed or decoded values, encoded sources, or confirmed findings; the row stays in the raw inventory |
| **E** | A published vendor documentation example credential (e.g. `AKIAIOSFODNN7EXAMPLE`; tag `documentation_example`, reason code `documentation_example`) | Non-functional by publication | Only the secret detector's exact AWS documentation-example grammars set the tag; the finding keeps `pre_demotion_severity` |
| **F** | A provider-shaped placeholder fill (e.g. `AKIAXXXXXXXXXXXXXXXX`; tag `placeholder_credential`, reason code `placeholder_credential`) | The generated part is a fill, not key material: non-functional by construction | Only the secret detector's fill test (at most 2 distinct characters, or one character filling at least half of the generated part; connection URLs, PEM, webhooks and JWTs exempt) sets the tag; real-looking values stay CRITICAL; an exact default password (`default_credential`) is **not** demoted |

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
| **JSON** | `-f json` | Full structured report fields with original values; asset analysis-input bytes require `include_raw_content` and may be an accepted normalized derivative; prefers source-map original positions and includes enhancement metadata |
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

The top-bar selector switches English, Korean, or Auto entirely offline. Its choice is persisted in
localStorage under a report-ID-specific key, so reports do not share a preference. `auto` resolves
`navigator.languages` to en/ko and otherwise falls back to en. If storage is denied, the dashboard
keeps working and the current-page choice still applies, but the next open falls back to the locale
embedded in that artifact. Application UI, built-in finding/issue explanations, and ARIA text are
translated; raw machine values, rule IDs, evidence, code, URLs, JSON, and SARIF semantics are not.

A finding row represents an occurrence, not a vulnerability count. Secret unique-value groups use
report-local opaque ordinal IDs for exact equality within that report; they are not raw-value hashes,
cannot be compared across reports, and do not change the canonical report. Config-shaped paths are
now classified as Endpoint rather than Flag. Saved reports and static HTML are not migrated, and
`convert` only re-renders them; run a fresh `scan` or `analyze` for the current detection/category
semantics.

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

Masking is removed. Both embedded JSON islands, JSON/SARIF, stored reports, CLI display, and MCP
retain original values. Legacy `rules.mask_secrets` and `secret_visible_chars` options are accepted
but ignored. HTML escaping, authorization, source binding, and resource limits remain in place.
Older reports whose original values were overwritten require reanalysis.

When `rules.mask_secrets: true`, a non-default `rules.secret_visible_chars`, or a custom-rule
`extract.fields.<name>.mask` is in effect, the console prints (also under `--quiet`) and the
report stores one warning: *Legacy masking options are no longer supported and were ignored
(...): reports contain original values; do not upload SARIF/JSON/HTML to shared systems without
review.* It appears in JSON `warnings`, SARIF `toolExecutionNotifications`, the dashboard
warnings table and persisted reports.

> **Review a report before sharing it.** With or without that warning, JSON, SARIF and HTML
> reports contain original credential, header, query and body values, and SARIF repeats a value
> in several result fields. Uploading SARIF to GitHub Code Scanning, or attaching a report to a
> ticket, chat or shared drive, discloses those values to everyone with access there.

Extra artifacts (written next to the main report):

- **Fuzzing wordlists** — `-w {all,endpoints,paths,params,domains,dirs}` → `wordlist_endpoints.txt`, `wordlist_paths.txt`, `wordlist_params.txt`, `wordlist_domains.txt`, `wordlist_dirs.txt` (`${…}` replaced with `FUZZ`; ffuf/dirsearch/feroxbuster-compatible). Endpoint/path inventories include replayable HTTP plus client routes and retain route `?/#` identity; route enum/catalog declaration/member keys do not become parameters, while literal route query names do.
- **API map** — `--api-map` → `api_map.json` + `api_map.txt` (an ASCII tree of domains → routes → params) from replayable HTTP findings only, including Lane-A rows tagged `provenance-assumed`. Route/import/GraphQL/WebSocket inventory is not reinterpreted as HTTP. Request-site candidates are written to a separate `api_map_unverified.json` and to a separately headed `UNVERIFIED REQUEST SITES` section at the end of `api_map.txt` (method, URL shape, request family, source:line); they are never merged into the replayable tree, and the `api_map.json` schema is unchanged.

Default report names: `bundleInspector_report.<ext>` (scan), `bundleInspector_local_report.<ext>` (analyze), `report.<ext>` (convert).

### Checkpoint durability and aggregate limits

For each active remote `scan` or local `analyze` stage, completed work attempts publish full-state
checkpoints at counts `1, 2, 4, ...`, followed by one ordinary terminal residual snapshot if newer
progress remains. No writer means no schedule state or synthetic acknowledgement. A boundary is
acknowledged only after the awaited durable write succeeds. If checkpoint serialization or storage
fails, nothing is acknowledged, the durable generation does not advance and the stored
authenticated checkpoint stays the resume point; the run continues on its in-memory state and
records the analysis note `checkpoint_persistence_failed` (see [Config reference](#config-reference)).
Only the store's integrity failures (an atomic-commit or unsafe-path error) and cancellation end
the run. An ordinary item failure is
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
envelope is not stored (`checkpoint_persistence_failed`; the run continues and reports), and a report
above the persisted report boundary is returned presentation-only (`report_persistence_failed`,
below); neither is sharded or silently truncated. A report above the report projection budget is
fitted before that (file-level metadata kept once per file, then the lowest-value findings left out
and disclosed). There is no arbitrary-scale guarantee. The 4,096-finding admission is exclusively a source-disclosure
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
and JSON retains the structured model subject to configured raw-asset inclusion and field limits. Public
and privileged MCP retain allowlisted typed issue/reason codes and closed event/failure,
discovered/retained/dropped, resumable, HTTP-status, and graph-truncation telemetry without
projecting private diagnostics. The runtime observed-response count is HTTP(S)-only; WebSocket
evidence is separate. Public report pages repeat at most 100 completeness issues in their shared
header while retaining the exact issue count. Privileged `get_completeness` pages every sanitized
issue with an exact total and signed continuation rather than treating the 100-item page limit as
permanent loss.

**Coverage signal.** `Report.completeness.status` keeps its meaning: any recorded issue except
the informational confidence-threshold note below makes a report `partial`. A separate, additive signal says whether findings may be missing. Each issue is
classified as an **analysis note** — uncertainty recorded while every affected site is still
reported, marked by the producing detector with `coverage_preserved: true` (for example a
provenance event whose sites became assumed or candidate rows), or one of three allowlisted
enrichment issues — or as **coverage loss**: caps that drop items, parse failures, collection,
download, resume and source-map failures, and any unknown code. The console Scan Summary shows a
`Coverage` row (`complete`, `complete · N analysis notes`, or `coverage loss · N issues: <codes>`);
the dashboard shows the same in its completeness banner and adds a "Coverage effect" column to the
issue table. A report can therefore be `partial` in JSON while the signal reads `complete` with
analysis notes. JSON gains no new status field; the flag stays in each issue's `details`, and the
public and privileged MCP projections do not carry it. When issues are merged, one occurrence
without the flag makes the merged issue coverage loss. Same-file correlation clique truncation is
no longer reported as `correlation_graph_truncated`, and the dashboard's correlation-truncated
banner no longer appears for it.

**Confidence-threshold note.** Findings below `rules.min_confidence` are removed, but each file
whose findings the threshold removes records one note (`rule_analysis_incomplete`, component
`rule_engine`, reason `confidence_threshold_filtered`) with the removed count per rule, category and
lane (`lane_a` requests, `lane_b` request-site candidates, `lane_c` literal clues, `other`). JSON
completeness issues, the console `Threshold` row and the dashboard banner show it. The note is
informational: no status or verdict counts it (report status, SARIF `executionSuccessful`, MCP
completeness), so a run whose only issue is the note is `complete`; the privileged MCP completeness
view lists reduced-coverage issues only and leaves it out. Set `min_confidence: low` to report those
findings.

**Partial parses.** A syntax error, an undecodable literal or a conversion cap makes a parse
partial, and the flag, client-route and taint detectors, which need a complete program, abstain on
such a file. Each maximal run of top-level statements that did parse is then analyzed again by those
three detectors as a program of its own, with the file's original line and column numbers. These
findings carry the tag `partial-parse`, `metadata.analysis_assumptions: ["partial_parse"]` and
`metadata.partial_parse_fragment` (start and end line), with at most MEDIUM confidence. A data flow
is reported only from a run that uses nothing defined outside it and whose globals no code outside
it redefines, as `probable` and one confidence level lower. At most 32 runs per file are replayed and
none after the asset's work deadline; the event `partial_parse_fragment_replay` (coverage loss)
records what was added and what was skipped. A replayed finding that the confidence threshold
removes is counted in the threshold note.

A `partial`, `failed`, or `cancelled` run cannot establish the absence of findings or false negatives.
After detector or classification upgrades, only a fresh `scan` or `analyze` evaluates the current
code and rules; reopening or converting a saved artifact does not.

---

## Performance

- **Remote-scan parallel analysis** — `BUNDLEINSPECTOR_PARALLEL` is read by the remote `scan`
  orchestrator: unset/`0`/`1` = serial; `auto` = one worker per CPU; integer `N` = `N`
  workers. Parse and analyze are fused inside each worker so large ASTs do not cross the process
  boundary. Local `analyze` is currently serial and does not read this variable.

  ```bash
  BUNDLEINSPECTOR_PARALLEL=auto bundleInspector scan https://target.example.com
  ```

- **Isolated worker execution** — the opt-in `performance.execution: isolated` setting runs
  `scan` and `analyze` assets in bounded worker processes. `performance.workers` accepts 1–64 or
  `auto` (at most four); the effective count is further limited by CPU availability and the
  configured memory reservations, and the startup summary prints the requested and effective
  counts. This is the multi-worker option for local `analyze`; the default `legacy` execution keeps
  local analysis in one process. See
  [Performance execution](CONFIG_REFERENCE.md#performance-execution).

  ```yaml
  performance:
    execution: isolated
    workers: auto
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

### Measured changes of the 2026-11-29 upgrade

These timings come from the work-package reports of the 2026-11-29 production-bundle upgrade.
They were taken on one shared Windows development machine (16 cores / 32 threads, CPython 3.12)
while other work packages ran, with before and after runs of the same command interleaved. Each
row was measured on its own intermediate source state. They are not committed release gates, do
not combine into an end-to-end figure, and do not predict other hardware or load.

| Measurement | Before | After | Method |
|---|---:|---:|---|
| Parse + IR of `trace_defaultSettingsView.js` (628 KB production Vite bundle) | 16.70 s | 6.90 s (2.42×) | `bench/prof.py`, medians of 2 interleaved runs per side, equal bytecode caches; under heavier load 20.45 s → 9.50 s (2.15×); separate fresh-process harness, medians of 3: 2.10–2.11× |
| Parser output equivalence for that change | — | 175,788 / 175,788 cases identical | 14,649 inputs × 12 parser entry points, canonical digests of AST and IR |
| CLI `analyze` of 5 real bundles (1.5 MB), default single worker | 293.9 s | 222.2 s (−24%) | one run per side, identical findings and completeness; taken before bytecode caches were equalized, so the after value is conservative |
| `DomainDetector` on the 628 KB bundle | 14.242 s | 0.247 s | minimum of 3 runs, fresh analysis context each |
| `EndpointDetector` on the 628 KB bundle | 15.8 s, 0 results | 13.4 s, 13 results | `bench/prof.py`, otherwise idle machine |
| `EndpointDetector` on the same bundle once its source binding stays valid | > 37 min, stopped | 29.1 s | the provenance walk now has a deterministic work bound |
| Default `scan` of 5 real production bundles from a local web server (`--no-headless -r 0 -d 0`) | 9 findings; 3 of 5 assets stopped by the worker deadline | 34 findings, no asset stopped; the local `analyze` result of the same files | one run each, default configuration, before and after the per-work-item deadline change |
| Correlation stage of `analyze` on two large bundles (92 findings, about 100 MB of journal records) | not finished after 25 min | 24.8 s | replay of the captured findings through a fresh journal; identical correlation digest |
| `EndpointDetector` on a fixture with a 5,000-case `switch` | 92.0 s | 16.7 s | medians of 3 fresh-process runs per side; identical work units and results |

Large bundles cost more where detectors used to skip them. Before the large-bundle fixes, the
DOM-sink and taint detectors returned nothing for the 628 KB bundle after a failed binding check;
analyzing it moved them from 5.2 s to 8.6 s and from 5.0 s to 15.7 s in concurrent `prof.py`
runs, with fixed step, environment and node budgets bounding both. Endpoint provenance walks that
reach their work bound without adding a finding keep their cost: a 12 KB promisify helper and a
fixture with 300 member chains take about 33 s and 23 s (medians of 3 runs on a loaded machine).
These walks are bounded and disclosed, and these times are kept for this release; an
output-identical copy-on-write speed-up for such shapes is a scheduled follow-up.

### Validation snapshot and limits

- The operational gate's 16/16 local and real-loopback lane result is current again after the
  reviewed 2026-12-01 re-freeze described below. A final
  post-change wheel build/install/real-stdio run, a fresh Linux installed-wheel run, and an
  external GitHub Actions run remain release gates; earlier installed-artifact/full-suite
  snapshots do not certify the current public-v6 source state.
- The public labeled corpus recorded baseline passes all 31 release gates over 53 cases and 2,815
  labels/predictions, with labeled FP/FN, parser, completeness, invariance, graph, and regression
  failure lists empty.
- The repository-visible frozen governance artifact passes the same 31-key profile over 13 cases
  and 2,772 labels/predictions.
- Those perfect in-corpus observations are not a general 100% accuracy claim. The frozen cases are
  visible, share one vendor-family identity, and are not unseen external independent samples.
- The gates' Wilson lower bounds treat every label as an independent observation, but many labels
  are templated repeats inside one case. The 550 public `config` labels come from 2 cases, the 908
  `sink/dom_html_sink` labels from 12, and 22 of the 31 public gates (18 of 31 frozen) draw all
  their positive labels from 2 cases. The effective sample size is closer to the number of
  distinct cases, so a bound such as 0.993 for `config` overstates certainty; the same formula
  with one observation per case gives 0.342 for 2 cases.
- The operational pipeline gate (`scripts/run_pipeline_detection_metrics.py`) passes after the
  reviewed 2026-12-01 re-freeze of its frozen profile: all 16 local and real-loopback remote lanes
  over the 53 public cases (2,815 adjudicated predictions plus 437 unadjudicated findings) agree on
  one semantic digest. Every moved value was attributed to an intended change (the 2026-11-20
  original-value relabel, the 2026-11-29 detector and collection changes, and the
  `graphql_document` labels); the location-derived `test_context_reason` text is excluded from the
  cross-lane comparison like other location-derived metadata (canonicalizer 3).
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

Reporters constructed directly (`JSONReporter`, `SARIFReporter`, `DashboardReporter`) accept the
legacy `mask_secrets` and `secret_visible_chars` arguments and ignore them. A truthy `mask_secrets`
or a `secret_visible_chars` other than `4` emits one `LegacyMaskingOptionWarning` (a `UserWarning`
subclass in `bundleInspector.core.report_finalizer`) with the text of the report warning; the output
is unchanged.

---

## How It Works

The `scan` pipeline runs eight stages (the `analyze` command runs an equivalent local pipeline):

1. **Crawl** — discover JS (static HTML collector — external `<script src>` **and inline `<script>` bodies** — optional headless render with link and declared-route exploration, build-manifest probing, and a dependency frontier that follows imports plus runtime references: webpack chunk maps, workers, service-worker registrations, `importScripts`, Vite preload lists and the Next.js build manifest); SSRF-checked seeds; only response-observed headless HTTP/WS traffic feeds runtime analysis, while attempted/blocked/dispatched request telemetry remains separate.
2. **Download** — fetch JS with per-domain rate limiting, a concurrency semaphore, SSRF revalidation, size caps, and content-hash dedup; decode pages and classic scripts with the browser's encoding rules (module scripts are UTF-8).
3. **Normalize** — retain the raw content-hash artifact; optionally beautify eligible plain JS
   after a raw-literal monotonicity check, build generated/original line mappings, and resolve
   bounded inline + external source maps (a `sourceMappingURL` directive, else a
   `SourceMap`/`X-SourceMap` response header, else one optional `<script>.map` probe).
   TS/JSX-shaped or literal-losing candidates stay raw-equivalent.
4. **Parse** — build the AST with the language-hinted Tree-sitter grammar first for
   JS/JSX/TypeScript/TSX, or the optional Acorn and legacy/recovery sequence for unhinted input; a
   hinted JS/JSX syntax error falls back to the unhinted sequence.
5. **Analyze** — run provenance-aware built-in/custom rules, typed dataflow, context filtering, enh1 gating, and position mapping. Source-map `sourcesContent` is scanned as bounded virtual source evidence, each original source as a work item of its own; a partially parsed file replays the flag, route and taint detectors on the statement runs that did parse; every configured loss remains explicit.
6. **Correlate** — link cross-module taint flows between relatively imported ES modules, apply observation-safe enh2 annotation, then build deterministic directional edges and clusters from canonical exact import/re-export/dynamic/runtime identities. Partition-fair work caps emit exact or lower-bound/unknown drop telemetry instead of silently shortening the graph.
7. **Classify** — assign raw risk/severity, then add canonical effective triage without overwriting raw evidence.
8. **Report** — assemble, summarize, and persist findings/report/checkpoints; console, dashboard, SARIF, and MCP consume the same effective operational projection while preserving raw audit values.

---

## Notes & Limitations

- **No built-in proxy support.** There is no `--proxy` flag; traffic is not routed through an upstream proxy such as Burp or ZAP. Intercept at the OS/network layer if you need to.
- **Exit codes.** `0` = success (even **with** findings), `1` = error or interrupt, `2` = the `--fail-on` effective-severity gate or the `--fail-on-tier` effective-tier gate tripped. Without either flag there is no finding-based gate, so a clean-exit-with-findings stays `0` — either use a gate flag, or decide pass/fail from the report/SARIF. (A malformed CLI invocation also exits `2` at parse time, per Click — but *before* the scan runs and with no report written, so it is distinguishable from a gate trip.)
- **Config-only settings.** Examples include `interactive_clicking`,
  `block_state_changing_requests`, `route_param_placeholder`, `probe_chunk_directories`,
  `probe_sourcemaps`, `min_severity`, and `min_risk_tier`; set them in a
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
  Findings tagged `provenance-assumed` rely on their stated assumption about code outside the
  analyzed file; shape-recognized sinks (compiled factory calls on a bundler module value) can
  fire on a non-React or non-Vue module that uses the same names. Cross-module data flows link only
  relative named imports between two analyzed files and only values a complete module body leaves
  in an exported binding; exported objects, functions that return a source, and functions that
  neither the module body runs nor an export or a global property makes callable are not followed.
- **Hostile input is contained where it occurs.** A target-controlled value no longer silences a
  whole file, page or report: oversized numeric literals and `Infinity`, lone surrogates, NUL bytes,
  regular-expression-like strings that Python cannot compile, `charset` labels outside the
  browser's list, a `<base href>` that a browser rejects, and links or redirects that no HTTP request
  can carry are handled at that value. An unrequestable URL is skipped as `download_policy_skip`,
  and a failure of the static or manifest collection phase of one page is recorded as
  `static_crawl_failed` / `manifest_crawl_failed` (retryable only for operating-system errors) while
  the crawl continues.
- **Verified Step-45 closure and residuals.** Supported direct/member/constant-alias `atob` forms
  and exact propagation through async/Promise continuations, consumed generators and async
  generators, source-ordered function reassignment, and direct `bind`/`call`/`apply` invocation
  recover provider credentials, HTTP endpoint literals, and computed DOM sink keys. Unrelated raw
  literals remain findings; dynamic, encrypted, ambiguous, and unsupported flows abstain. Encoded
  findings carry `static-transform-atob` and `encoded-source`. Public and privileged MCP preserve
  selected original values, including encoded credential subjects and decoded plaintext used as
  request URLs. Internal evidence witnesses and reconstruction recipes are outside the typed projections. The reproduced locally shadowed `location` case abstains, and 25 genuine flag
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
| Older reports still contain masks | Masking is removed for new analysis; reanalyze the original source to recover values that were overwritten in older reports |
| Large local bundles are slow | Local `analyze` is serial by default. Opt into `performance.execution: isolated` with `performance.workers` to use several workers, use a config that disables beautify/source maps when that fidelity tradeoff is acceptable, or split independent input sets. Bundles above 100,000 AST nodes are now analyzed instead of skipped, so they take longer than before. |
| The console shows `analysis deadline reached (<seconds>s): rule analysis incomplete` | The asset's work deadline (isolated execution or the remote process pool) ended before every rule ran; the rules named in `rule_analysis_incomplete` issues (reason `analysis_deadline`) did not complete and the findings of the others are kept. Raise `parser.analysis_worker_timeout` or `parser.analysis_worker_timeout_per_mib`. |
| A scan sends `.map` or chunk-directory requests that return 404 | Expected with the defaults: one `<script>.map` probe per first-party script without a declared map (at most 8 misses per directory) and blind chunk-directory listing probes. Set `parser.probe_sourcemaps: false` and `crawler.probe_chunk_directories: false`, or use `ultra-safe`/`conservative`. |
| MCP starts but shows no jobs | Use the exact same `cache_dir` as `scan`/`analyze`; ownerless legacy jobs are intentionally invisible |
| Running `bundleInspector-mcp` appears to hang | Expected for stdio: configure the MCP client to launch it and exchange protocol messages over stdin/stdout |
| `bundleInspector-mcp-privileged` refuses to start | Provide both the signed `--config` and its dedicated `--config-key` (or both documented environment variables). Re-sign after changing the closed payload; do not reuse `.public-view-key`. |
| A dashboard AI reference resolves to no privileged analysis/finding | Confirm that the signed profile uses the dashboard's exact persisted `report_id`, the same cache and owner principal, and the matching remote/local analysis kind. The reference is only a lookup aid and cannot widen the grant. |
| A local-analysis handoff has no live target | Add one unambiguous, unexpired signed `local_target_mappings` entry selected by that asset's raw ID or SHA-256 content hash. BundleInspector never infers a deployment target from a local file path. |
| Non-ASCII (Korean, etc.) console output looks garbled on Windows | Handled automatically — the CLI forces UTF-8 on stdout/stderr, so no `PYTHONIOENCODING` is needed; just use a UTF-8-capable terminal (e.g. Windows Terminal) |
| `--cookies-from` returns no cookies | The DB (incl. `-wal`) is copied, so the browser may stay open. The required `cryptography` dependency decrypts supported Chrome/Edge/Chromium values on Windows. Still empty means the profile may use app-bound encryption (Chrome 127+); export via a cookie extension to JSON and use `--cookies-file`. |

---

Built for authorized security testing. Use responsibly. See the [README](../README.md) for the short version.

<!-- evidence-meaning-governance-snapshot -->
The public and frozen corpus checks of the current verification passed within their labeled scope.
These results do not establish whole-application coverage or universal precision/recall.
