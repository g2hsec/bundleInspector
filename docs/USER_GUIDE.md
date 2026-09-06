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
  bounded, redacted, and revision-pinned; credentials never cross the boundary.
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
| `--locale {en,ko,auto}` | `en` | Dashboard locale; `auto` resolves the browser language |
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
| `--locale {en,ko,auto}` | `en` | Dashboard locale; `auto` resolves the browser language |
| `-w, --wordlist {…}` / `--api-map` | — | Same as `scan` |
| `--rules-file PATH` | — | Custom rules |
| `--job-id ID` / `--resume` | — | Cache / resume |
| `--fail-on {info,low,medium,high,critical}` | — | Exit code **2** if any finding is at or above this severity (CI gate) |
| `--chains` / `--first-party-only` | off | Same as `scan` (attack-chain view / vendor + likely-FP hiding) |
| `-v, --verbose` / `--debug` / `-q, --quiet` / `--no-banner` | — | Verbosity |

> ⚠️ **`-r` differs per command:** in `scan` it is `--rate-limit`; in `analyze` it is `--recursive`.

For `scan` and `analyze`, dashboard-locale precedence is explicit CLI > `output.locale` > `en`.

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
| `locale` | `en` | `en` \| `ko` \| `auto`; `auto` resolves `navigator.languages` to en/ko, otherwise en |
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
  and 2,772 labels/predictions.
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
