<div align="center">

<img src="images/main_banner.png" alt="BundleInspector" width="100%">

# 🔎 BundleInspector

### Surface the attack surface hiding in JavaScript.

A static **+** dynamic security scanner that pulls hidden API endpoints, hardcoded secrets,
internal domains, and client-side bypass surface out of JavaScript bundles —
for pentesters, bug-bounty hunters, and AppSec teams.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10-3.14](https://img.shields.io/badge/Python-3.10--3.14-blue.svg)](https://www.python.org/)
[![Version](https://img.shields.io/badge/version-0.1.0-brightgreen.svg)](#)
[![Headless: Playwright](https://img.shields.io/badge/headless-Playwright-2ea44f.svg)](https://playwright.dev/)
[![Output: SARIF](https://img.shields.io/badge/output-JSON%20%C2%B7%20HTML%20%C2%B7%20SARIF-orange.svg)](#-what-it-finds)

**English** · [한국어](README.ko.md) · [📖 User Guide](docs/USER_GUIDE.md)

</div>

---

## ✨ Highlights

- **Two modes** — `scan` one or more live sites (crawl → render → download → analyze; several targets are scanned separately and merged into one report) or `analyze` local bundles with **zero network traffic**.
- **Deep static extraction** — hidden REST / GraphQL / WebSocket endpoints (incl. server-side `.do`/`.jsp`/`.php`/`.aspx` paths), ~100 secret types, client-visible provider configuration classified separately from credentials, internal & staging domains, feature flags, debug endpoints, modern **DOM-XSS / code-injection sinks**, reachability-aware **confirmed/probable dataflow** (also between relatively imported ES modules), and evidence-backed **file-upload surfaces** — resolved through template literals, string concatenation, branches, constants, aliases, typed receivers, module exports shared between chunks, the page `location`, and practical call flows; base64-encoded text in any string literal is decoded and analyzed again.
- **Servers behind the site** — CDN, WAF, web server, language, framework, CMS and connected services per host, estimated from the responses the scan receives anyway, with a level and the evidence for each. No extra request by default; `--server-probes` adds a small, bounded number for systems you may test.
- **Production bundle shapes** — requests inside webpack/JSONP chunk wrappers and AMD factories; Angular, Vue, AngularJS, jQuery, ky, ofetch/Nuxt `$fetch` (also through `require`, namespace imports, aliases and `.raw`), RTK Query, socket.io and `EventSource` clients; axios through webpack interop; compiled React/Vue HTML sinks; Next.js build-manifest routes and webpack runtime chunk URLs. Every request site lands in one evidence lane: a proven request, a request published under an explicit assumption about code outside the file or about the identity of an established client such as Nuxt's `$fetch` or an imported ky (`provenance-assumed`), an unverified request-site candidate with its method, or a literal clue. Analysis uncertainty moves a site to a weaker lane instead of removing it; the caps that can still drop sites are reported as coverage loss.
- **Collection that follows the bundle** — `scan` also requests the chunks, workers and manifests that collected scripts load at run time, honors `SourceMap` response headers, probes `<script>.map` once per first-party script that declares no map (off in `ultra-safe`/`conservative`), and with headless enabled opens the client routes the bundles declare, under the same state-change guard.
- **Precision before presentation** — context/role-aware secret checks, evidence-backed flags, and endpoint-owned config paths suppress structural and public-literal noise at detection time. A finding is one observed **occurrence**, not a vulnerability count; raw detector severity remains auditable while effective severity drives triage.
- **Offensive recon built in** — seven enhancements: client-side access-control gating, **dormant/hidden endpoints**, reconstructed requests with named placeholders for unresolved values, copyable as HTTP/curl/fetch/PowerShell, IDOR + HTTP method-flip hints, reconstructed SPA route maps, GraphQL/WebSocket surface, and **runtime-observed endpoints** whose responses were seen during the crawl but were missed statically.
- **Safe by default** — state-changing requests caused while route/click exploration is active are intercepted, recorded as blocked attempts, and blocked by default; blocked attempts are not treated as response-observed runtime evidence. Per-domain rate limiting for third-party and out-of-scope hosts, adaptive backoff, and scope guards also apply; the target's own first-party requests are bounded by concurrency instead (`--bounded-first-party` spaces them too). Reports retain original finding and credential values — review a report before uploading SARIF/JSON/HTML to a shared system.
- **Bounded and regression-gated** — required Tree-sitter JS/TS/TSX backends, optional Acorn,
  content-hash dedup and resumable checkpoints. Several scripts are analyzed on up to four CPUs, within
  a memory budget taken from the machine. Terminal collection loss, deterministic caps,
  unrecoverable resume artifacts, and correlation truncation become explicit completeness issues
  rather than clean zero-finding results, and an additive coverage signal separates real coverage
  loss from analysis notes. A worker asset that reaches its analysis deadline returns the rules it
  completed and names the others; a checkpoint that cannot be stored is disclosed and the scan
  continues.
- **Reports that fit your workflow** — a self-contained, offline HTML **dashboard** (the default;
  global search, first-party focus, facets, drawer, correlation/dependency graphs, print and fuzz
  exports), plus JSON and **SARIF** for GitHub Code Scanning. The file opens directly through
  `file://`; its English/Korean/Auto selector works without a server or external request, and the
  dashboard's automated browser contract is Chromium.

## 🚀 Install

Requires **Python 3.10-3.14**. On 3.14, prefer 3.14.5 or later: 3.14.0-3.14.4 shipped an
incremental garbage collector that CPython reverted in 3.14.5 after reports of high memory use.
Headless scanning needs the Playwright Chromium binary.

**Recommended: [uv](https://docs.astral.sh/uv/)** — it downloads a supported CPython when none is
installed and installs into a virtualenv, so a default system whose Python is outside 3.10-3.14
(3.15, for example), or whose `pip` is blocked by PEP 668, needs no extra step:

```bash
git clone https://github.com/g2hsec/bundleInspector.git
cd bundleInspector
uv venv --python 3.13 .venv
```

Activate the virtualenv, then install:

| Shell | Activate |
|---|---|
| **macOS / Linux (bash/zsh)** | `source .venv/bin/activate` |
| **Windows PowerShell** | `.venv\Scripts\Activate.ps1` |
| **Windows cmd** | `.venv\Scripts\activate.bat` |

```bash
uv pip install -e .
python -m playwright install chromium
```

Get uv with `curl -LsSf https://astral.sh/uv/install.sh | sh` (macOS / Linux) or
`powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"` (Windows).
Keep `--python` on a version from 3.10-3.14 (3.13 above): `uv pip` does not refuse an unsupported
Python the way `pip` does.

**With pip** — when Python 3.10-3.14 is already installed, create the virtualenv with it
(`python3.13 -m venv .venv`; on Windows `py -3.13 -m venv .venv`), activate it as above, then run
`python -m pip install -e .` and `python -m playwright install chromium`.

**As a command, with no virtualenv to activate** — from the clone, run
`uv tool install --python 3.13 --with-executables-from playwright .` and then
`playwright install chromium` (pipx: `pipx install --python python3.13 --include-deps .`).

On a clean Linux host or container, install the Chromium OS dependencies too:

```bash
python -m playwright install --with-deps chromium
```

> **Windows PowerShell 5.1** has no `&&`, and `source` is a Unix-shell command. Run each line separately. If `Activate.ps1` is blocked ("running scripts is disabled"), run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` once in the session first.

**Install errors** — the usual ones on a default system. The
[installation troubleshooting](docs/USER_GUIDE.md#installation-troubleshooting) table covers more.

| Message | Fix |
|---|---|
| `ERROR: Package 'bundleinspector' requires a different Python: 3.15.x not in '<3.15,>=3.10'` | The virtualenv's Python is outside 3.10-3.14. Delete `.venv` and recreate it with `uv venv --python 3.13 .venv` (or `py -3.13 -m venv .venv` / `python3.13 -m venv .venv`). If the message says `'<3.14,>=3.10'` for a 3.14 virtualenv, the checkout predates 3.14 support: `git pull`, then install again. |
| `error: externally-managed-environment` (PEP 668) | `pip` ran on the system or uv-managed Python, not on the virtualenv. Activate `.venv` first, or use `uv pip install -e .`. Do not use `--break-system-packages` or `sudo pip`. |
| `ensurepip is not available` (Debian / Ubuntu / Kali) | `sudo apt install python3-venv`, or create the virtualenv with `uv venv`. |
| `No module named pip` | A `uv venv` has no pip: use `uv pip install -e .`, or recreate it with `uv venv --seed --python 3.13 .venv`. |
| `bundleInspector: command not found` | Activate `.venv` in this shell. After `uv tool install`, run `uv tool update-shell` and open a new shell. |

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
python -m pip install -e ".[mcp]"          # in a uv venv: uv pip install -e ".[mcp]"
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

This table summarizes the scope of the current test-suite, static-check and gate verification without repeating its counts.

| Area | Status |
|---|---|
| **Runtime** | Python 3.10–3.14 (source). The latest complete test-suite run, Ruff and mypy results, the wheel/sdist build and distribution checks, and what is not covered are listed with their date and method in the verification record. A wheel built from this source was installed and run in fresh Windows environments: `scan` and `analyze` on Python 3.12, `analyze` on 3.10. A fresh Linux install has not been checked. |
| **Detection** | Public corpus: 53 cases / 2,920 labels; visible frozen governance: 13 cases / 2,772 labels; recorded baselines pass all 31 release gates with no labeled FP/FN — within the committed labeled corpus only, not arbitrary external JavaScript. |
| **MCP** | Public schema **6**, privileged **`mcp-ai-analysis-9` / `passive-privileged.v9`**. The public three-tool surface and the default-off privileged projection are contract-tested. Real Claude Desktop, an installed Burp MCP, and a live target are **not assessed**. |
| **Performance** | Deterministic p95 / RSS / semantic regression gates are committed as reproducibility baselines — **not** a before/after speedup claim. |

Findings are scanner **evidence**, not exploit proof: `CONFIRMED` does not guarantee the target is
vulnerable, and route/inventory findings stay `not_assessed` for reachability until a real request
confirms them. Methodology, exact limits, and the corpus numbers live in the
[Detection Coverage guide »](docs/USER_GUIDE.md#-detection-coverage).

## 🛡️ Safety First

BundleInspector is a recon tool, not a DoS tool — and the defaults reflect that:

- **Interactive clicking is OFF by default.** The crawler won't click buttons/tabs that could submit forms or trigger deletes.
- **Exploration-induced state changes are blocked by default.** While route/click exploration is active, every request whose method is not `GET` or `HEAD` (a browser CORS preflight passes) is intercepted, recorded as a **blocked attempt**, and **not sent** unless an explicitly configured low-level collector callback approves it. A blocked attempt is not a dispatched or response-observed runtime request. Session-ending targets (logout, session or account deletion) are never opened.
- **Throttled & scoped.** Per-domain rate limiting (default `1 req/s`) with `429`/`5xx` backoff and strict scope patterns. The spacing applies to third-party and out-of-scope hosts: the target's own first-party, in-scope pages, scripts and source maps are collected without request spacing, redirect-count or size limits, bounded by `max_concurrent` (default `10`); `--bounded-first-party` applies every limit to them too. Destinations are not filtered by IP address: loopback, internal-network and cloud-metadata hosts are requested whenever the scope admits them, so narrow the scope when scanning from a machine with internal network access.
- **Server probes are OFF by default.** `--server-probes` sends extra requests to identify server software; some are malformed on purpose, `waf` can trigger alerts or a temporary block, and `dns` tells the scanned names to a public DNS service. They carry no cookie or credential, go only to in-scope hosts the scan already contacted, and stop when a host refuses. Use them only on systems you are authorized to test.

Initial page-load requests are not covered by the exploration guard, and method-based interception
does not recognize a semantically mutating `GET`. The guard can also be disabled or explicitly
approved through a low-level collector callback. Keep interactive clicking off and use a profile
with headless collection disabled when the target requires the narrowest traffic surface.

> **New to a target?** Start with the **`ultra-safe`** or **`conservative`** profile. Both keep their request spacing, redirect cap and size limit for the target's own pages and scripts too (`first_party_unbounded: false`); with any other profile, add `--bounded-first-party` for the same effect.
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

`ultra-safe` and `conservative` also turn off the blind chunk-directory and `<script>.map` probes, and keep their request spacing, redirect cap and size limit for the target's own first-party requests.

```bash
bundleInspector scan https://target.example.com --config examples/scan-profiles/conservative.yml
```

## 🧭 Commands

| Command | What it does |
|---|---|
| `scan <urls…>` | Crawl + analyze one or more **live** targets, also from a `--targets-file`; several targets are merged into one report |
| `analyze <paths…>` | Analyze local files / dirs / globs — **no network** |
| `render` | Render an authenticated stored report as JSON / HTML / SARIF |
| `publish` | Recover report publication from an authenticated analysis checkpoint |
| `replay` | Generate bulk replay material from a stored report — one file per target, no credential written, nothing sent |
| `bounded` | Run `scan` / `analyze` under an explicit OS command-tree memory boundary |
| `convert <report>` | Convert a report between JSON ⇄ HTML |
| `version` | Print the version |

Most-used flags: `--config`, `--rules-file`, `-s/--scope`, `-c/--cookie`, `-H/--header`, `-o/--output`, `-f/--format {json,html,sarif}`, `--locale {en,ko,auto}`, `-w/--wordlist`, `--api-map`, `--no-headless`, `--max-pages` / `--max-js-files` / `--max-routes`, `--no-collection-limits`, `--targets-file`, `--bounded-first-party`, `--server-probes`, `--base-url` (`analyze`), `--job-id` / `--resume`, `--fail-on {severity}`, `--fail-on-tier {P0,P1,P2}`, `--chains`, and `--first-party-only`. Examples by task are in [Command Recipes](#-command-recipes).

Scanning several authenticated sites in one run keeps their sessions apart: each target origin is sent only the cookies the jar recorded for that host. So use `--cookies-file` or `--cookies-from` there — those carry a host per cookie. `-c/--cookie`, `-H/--header`, `--bearer-token` and `--basic-auth` carry none, and sending them to every target would hand each site the others' session, so a multi-target run that supplies them is refused rather than broadcast; pass `--share-credentials-across-targets` if they genuinely span the targets (a single SSO cookie), give each target its own `auth` block in a `--targets-file`, or bind them per origin under `auth.per_origin` in a config file.
Dashboard locale defaults to `en`. For `scan`/`analyze`, precedence is explicit CLI > `output.locale` > `en`; for `convert`, it is explicit CLI > embedded report locale > `en`. The offline selector can switch language after the HTML opens.
Full reference → [CLI section of the User Guide »](docs/USER_GUIDE.md#-cli-reference)

## 🧰 Command Recipes

Representative invocations, grouped by task. Every flag is listed in the
[CLI Reference »](docs/USER_GUIDE.md#-cli-reference).

**Configuration and profiles** — `--config` loads a YAML or JSON file first; flags given on the
command line win over it.

```bash
bundleInspector scan https://target.example.com --config examples/scan-profiles/conservative.yml
bundleInspector scan https://target.example.com --config my-scan.yml --depth 2 --rate-limit 2
bundleInspector analyze ./dist --config my-scan.yml --rules-file my-rules.yml
```

**Output file, format and language** — `-o` names the report file, `-f` picks `html` (the
default), `json` or `sarif`, and `--locale` sets the dashboard language (`en`, `ko`, `auto`).

```bash
bundleInspector scan https://target.example.com -o report.html
bundleInspector scan https://target.example.com -f json -o findings.json
bundleInspector analyze ./dist -f sarif -o findings.sarif
bundleInspector analyze ./dist -o report.html --locale ko
bundleInspector analyze ./dist -o report.html -w all --api-map
```

**Authenticated scans** — `-c` takes `name=value` (repeat it, or put several in one value separated
by `;`) and `-H` takes `Name: value`. A whole `Cookie:` header copied from DevTools or Burp works
with `-H` or `--cookies-file`, and `-c` wins for a name given both ways. Every lane (page crawl,
headless browser, asset downloads) sends the credentials to the target's own origin only.

```bash
bundleInspector scan https://app.example.com -c "session=abc123" -c "csrftoken=xyz"
bundleInspector scan https://app.example.com -H "Cookie: session=abc123; csrftoken=xyz" -H "X-Api-Key: k"
bundleInspector scan https://app.example.com -c "session=$SESSION" --bearer-token "$TOKEN"
bundleInspector scan https://app.example.com --cookies-file cookies.txt --headers-file headers.txt
bundleInspector scan https://app.example.com --cookies-from chrome
bundleInspector scan https://app.example.com https://admin.example.com -c "sso=$SSO" --share-credentials-across-targets
bundleInspector scan --targets-file targets.yml
```

`cookies.txt` may hold a `Cookie:` header line, a Netscape `cookies.txt` export or a JSON cookie
export. In a run over several sites, plain `-c`/`-H` values are refused unless
`--share-credentials-across-targets` says they span every site; give each site its own session in
a targets file (`auth.cookies` or `auth.cookies_file` per target) or a browser export. To replay
the reconstructed requests with your session, export `BI_REPLAY_COOKIE` (and `BI_REPLAY_TOKEN`)
before running the material `replay` writes; it sends the cookie as `curl -b "$BI_REPLAY_COOKIE"`.
[Cookie recipes »](docs/USER_GUIDE.md#cookie-recipes)

**Several targets in one run** — each target is scanned on its own and the results are merged
into one report.

```bash
bundleInspector scan https://app.example.com https://admin.example.net --job-id estate
bundleInspector scan --targets-file targets.yml --target-concurrency 2 --job-id estate -o estate.html
```

**Collection size and traffic** — the counts default to 100 pages, 1,000 scripts and 20 route
actions per page.

```bash
bundleInspector scan https://target.example.com --no-headless --max-pages 20 --max-js-files 200
bundleInspector scan https://target.example.com --max-routes 0 --bounded-first-party
bundleInspector scan https://target.example.com --no-collection-limits --max-asset-size 32
```

**Local bundles** — `--base-url` names the page the files run on, so relative and
`location`-based URLs resolve.

```bash
bundleInspector analyze ./dist --base-url https://app.example.com/
bundleInspector analyze ./build --no-recursive --include-json
```

**CI gates** — exit code `2` when a finding reaches the effective severity or risk tier.

```bash
bundleInspector analyze ./dist -f sarif -o findings.sarif --fail-on high
bundleInspector scan https://staging.example.com --fail-on-tier P1 -q
```

**Console triage** — hide vendor and likely-false-positive findings from the console and print
attack chains; the saved report keeps everything.

```bash
bundleInspector analyze ./dist --first-party-only --chains
```

**Resume, re-render, replay and convert** — a job id keeps the scan's stored state.

```bash
bundleInspector scan https://target.example.com --job-id acme --resume
bundleInspector render --job-id acme -f sarif -o acme.sarif
bundleInspector replay --job-id acme -o ./replay
bundleInspector convert report.json -f html -o report.html --locale ko
```

**Server information** — every scan names the servers, frameworks and services it can recognize. The
second and third command send extra requests; use them only on systems you are authorized to test, and
read [what they send](docs/USER_GUIDE.md#server-probes-default-off) first.

```bash
bundleInspector scan https://target.example.com -o report.html
bundleInspector scan https://target.example.com --server-probes basic
bundleInspector scan https://target.example.com --server-probes all --server-probe-budget 24
```

**Memory boundary and performance receipt** — `bounded` runs the command under an OS memory
limit (Linux also needs `--cgroup-parent`); a receipt is a separate source-free JSON file.

```bash
bundleInspector bounded --memory-limit-mib 4096 --job-id big --status status.json -- analyze ./dist
bundleInspector analyze ./dist --performance-receipt perf.json
```

## 🔬 What It Finds

| Category | Examples |
|---|---|
| **Endpoints** | Provenance-aware `fetch`/`Request`/`axios`/XHR/`EventSource` calls, including inside webpack chunk wrappers; ofetch (Nuxt `$fetch`, imported `ofetch`/`useFetch`, `require("ofetch")`, namespace imports, aliases, `.raw`) and imported ky calls (`require("ky").default` too), and calls of instances created from them with their defaults merged, under a named assumption; Angular/Vue/AngularJS/jQuery/RTK Query/socket.io and name-only ky/ofetch request sites as unverified candidates with method; REST · `/graphql` · WebSocket URLs, resolved from templates, concatenation, URL objects, constants, and the page `location` (`base_url` definitions, Ext.Direct providers); every request reconstructed with its method, URL, headers and body; executable GraphQL documents that no reported operation covers (for example in a code-split chunk) as LOW `graphql_document` clues |
| **Secrets** | ~100 credential types (AWS, GCP, GitHub, Slack, JWT, private keys) + entropy analysis; AWS documentation examples demoted to noise, AWS secret access keys typed and paired, provider tokens inside `atob`/`Buffer` base64 literals, and credentials found in any base64-encoded string literal |
| **Public config** | OAuth client IDs, publishable provider keys/SIDs, Firebase/Auth0 hosts, Sentry DSNs, and browser monitoring identifiers — INFO, not authenticators |
| **Domains** | internal/staging hosts, `.internal`/`.local`, `corp` and `-internal` host labels, hosts passed through constant arrays, private IPs, S3/GCS/Azure buckets |
| **Feature flags** | LaunchDarkly/Optimizely/Split keywords and LaunchDarkly `variation()` reads, `featureFlags.*` conditions, `isFeatureEnabled`, admin/debug toggles, client-side role checks |
| **Debug** | `/debug` `/actuator` `/console`, boundary-matched sensitive `console.*` data, `debugger`, dev-only branches |
| **Sinks & flow** | Typed modern DOM/React/Vue/code/navigation sinks, including compiled React/Vue output, plus confirmed/probable source-to-sink paths, also from a source in one ES module to a sink in a module that imports it |
| **Uploads** | File/blob-backed FormData or multipart, verified file inputs, client-only extension/MIME validation |
| **Routes & runtime** | Reconstructed client routes (including Next.js build-manifest keys), named chunks, webpack runtime chunk URLs, response-observed runtime-only endpoints, and dormancy only from a complete runtime baseline |
| **Servers & infrastructure** | CDN/WAF, load balancer, web or application server, language, framework, CMS, connected services and declared versions per host — estimates with a level and their evidence, not findings |

Findings are risk-tiered **P0 → P3** (critical → informational) with impact/likelihood scoring.
Fixed semantic rules raise evidence the score underrates: confirmed high-severity DOM-XSS flows
are P1; state-changing or admin/internal request sites, internal hosts and debug endpoints are P2.
`--fail-on` gates on effective severity and `--fail-on-tier` on the effective tier.
Detector severity/risk is preserved as raw evidence; console gates, report filters, dashboard, SARIF,
and MCP use a canonical effective priority that demotes noise and bounded low-confidence evidence
without dropping findings.
All outputs and new stored reports retain original selected values, including credentials, headers,
query parameters and resolved body fields. Legacy `mask_secrets`, `secret_visible_chars` and custom
field-mask options are accepted but have no masking effect; setting one adds a warning to the
console and the report. Existing overwritten values need reanalysis to recover. HTML displays
values as text; access grants and output-size limits remain.

Reports also carry `complete`, `partial`, `failed`, or `cancelled` analysis completeness and
machine-readable coverage-loss issues with typed terminal/cap/resume/graph reasons and exact or
explicit lower-bound/unknown loss counters. The console and dashboard add a coverage signal that
separates issues that may have dropped findings from analysis notes. See the
[Detection Coverage guide »](docs/USER_GUIDE.md#-detection-coverage).

## 📚 Documentation

- **[User Guide](docs/USER_GUIDE.md)** — full CLI, configuration, detections, safety deep-dive, performance
- **[Config Reference](docs/CONFIG_REFERENCE.md)** — every configuration field
- **[Custom Rules](docs/CUSTOM_RULES.md)** — write your own regex / AST / semantic rules

## ⚖️ License & Disclaimer

Released under the **MIT License** — see [LICENSE](LICENSE).

> Only scan systems you **own** or are **explicitly authorized** to test. You are responsible for staying within a target's rules, rate limits, and automation policy. Test fixtures in this repo intentionally contain **fake** secret-like strings so detection and original-value preservation can be verified — they are not live credentials.

<!-- evidence-meaning-governance-snapshot -->
The public and frozen corpus checks of the current verification passed within their labeled scope.
These results do not establish whole-application coverage or universal precision/recall.
