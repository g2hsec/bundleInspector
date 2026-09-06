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
- **Precision before presentation** — context/role-aware secret checks, evidence-backed flags, and endpoint-owned config paths suppress structural and public-literal noise at detection time. A finding is one observed **occurrence**, not a vulnerability count; raw detector severity remains auditable while effective severity drives triage.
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
  `file://`; its English/Korean/Auto selector works without a server or external request, and the
  dashboard's automated browser contract is Chromium.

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

BundleInspector can serve a **persisted** scan/analyze report to an MCP host (e.g. Claude Desktop) as
a **local, stdio-only, read-only** projection, so an AI can browse your findings as structured
evidence. It never scans, writes reports, or touches the network.

**Set it up** — install the extra, create a report, then run the server:

```bash
python -m pip install -e ".[mcp]"
bundleInspector analyze ./dist --job-id mcp-example
bundleInspector-mcp
```

Register it in your MCP client. Drop `args` to use the default `~/.bundleInspector/cache`; otherwise
pass the **exact same cache root** a scan used (a mismatched directory just returns an empty job list):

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

**What it exposes** — three read-only tools: `list_jobs`, `get_job_status`, and `get_report_page`
(report pages `findings`, `assets`, `correlations`, `clusters`), plus the
`bundleinspector://jobs/{job_id}` status resource (`application/json` MIME). Only opaque IDs returned
by the server are accepted, and it never returns raw artifacts, config, or snippets.

**Deeper AI / Burp workflows (opt-in)** — a separate, **default-off** privileged server
(`bundleInspector-mcp-privileged`) adds grant-gated evidence tools and an optional host-mediated Burp
collaboration workflow. Its setup, full tool contract, wire limits, and security boundary are
documented in the [MCP operations guide](docs/USER_GUIDE.md#mcp-server) and the
[storage & MCP contract](docs/CONFIG_REFERENCE.md#persistent-storage-and-mcp-contract).

## Verified Current State

An honest snapshot of what is tested in this repo today — and what is not.

| Area | Status |
|---|---|
| **Runtime** | Python 3.10–3.13 (source). A final wheel / installed-stdio run and external CI remain separate release gates. |
| **Detection** | Public corpus: 53 cases / 2,765 labels; visible frozen governance: 13 cases / 2,772 labels; both pass all 31 release gates with no labeled FP/FN — within the committed labeled corpus only, not arbitrary external JavaScript. |
| **MCP** | The public three-tool surface and the default-off privileged projection are contract-tested. Real Claude Desktop, an installed Burp MCP, and a live target are **not assessed**. |
| **Performance** | Deterministic p95 / RSS / semantic regression gates are committed as reproducibility baselines — **not** a before/after speedup claim. |

Findings are scanner **evidence**, not exploit proof: `CONFIRMED` does not guarantee the target is
vulnerable, and route/inventory findings stay `not_assessed` for reachability until a real request
confirms them. Methodology, exact limits, and the corpus numbers live in the
[Detection Coverage guide »](docs/USER_GUIDE.md#-detection-coverage) and
[Frozen Detection Governance](docs/HELDOUT_GOVERNANCE.md).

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

Most-used flags: `--config`, `--rules-file`, `-s/--scope`, `-c/--cookie`, `-H/--header`, `-o/--output`, `-f/--format {json,html,sarif}`, `--locale {en,ko,auto}`, `-w/--wordlist`, `--api-map`, `--no-headless`, `--job-id` / `--resume`, `--fail-on {severity}`, `--allow-private-ips`, `--chains`, and `--first-party-only`.
Dashboard locale defaults to `en`. For `scan`/`analyze`, precedence is explicit CLI > `output.locale` > `en`; for `convert`, it is explicit CLI > embedded report locale > `en`. The offline selector can switch language after the HTML opens.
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
