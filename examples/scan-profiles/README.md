# Remote Scan Profiles

> Reviewed 2026-12-28 (server information); 2026-12-14 (first-party collection limits); 2026-12-01 (the confidence-threshold note; `graphql_document` clues). All profiles retain original report values; legacy mask settings cannot enable masking and now produce a warning. `ultra-safe` and `conservative` set `probe_chunk_directories: false` and `probe_sourcemaps: false`. First-party, in-scope requests are collected without request spacing, redirect-count or size limits by default; `ultra-safe` and `conservative` set `crawler.first_party_unbounded: false` so their limits still cover the target's own requests, and the other profiles keep the default. [Current configuration reference](../../docs/CONFIG_REFERENCE.md).


These are ready-to-use runtime config files for real website diagnosis.
They use the current shipped `Config` model and can be passed directly to:

```bash
bundleInspector scan https://target.example.com --config examples/scan-profiles/ultra-safe.yml --job-id target
bundleInspector scan https://target.example.com --config examples/scan-profiles/conservative.yml --job-id target
bundleInspector scan https://target.example.com --config examples/scan-profiles/standard.yml --job-id target
bundleInspector scan https://target.example.com --config examples/scan-profiles/deep.yml --job-id target
bundleInspector scan https://target.example.com --config examples/scan-profiles/fast.yml --job-id target
```

Recommended usage:

- `ultra-safe.yml`
  - use when automation rules are unclear or unusually strict
  - no headless browser
  - no route exploration
  - no blind chunk-directory probes and no `<script>.map` probes (`probe_chunk_directories: false`, `probe_sourcemaps: false`)
  - single-page, lowest practical traffic

- `conservative.yml`
  - use for first-pass triage
  - no headless browser
  - no route exploration
  - no blind chunk-directory probes and no `<script>.map` probes
  - lowest traffic
  - keeps beautify enabled so low-traffic mode does not silently reduce normalization fidelity

- `standard.yml`
  - use for most production website diagnosis
  - headless initial render enabled
  - no route walking or click exploration
  - source maps resolved, including one `<script>.map` probe per first-party script that declares no map (at most 8 misses per directory)
  - balanced coverage vs traffic

- `deep.yml`
  - use for SPA-heavy targets when lazy-loaded chunks matter
  - headless route exploration enabled: page links, then the client routes the captured bundles declare (at most 50 candidates per page, `max_route_exploration` actions); parameterized routes are skipped unless `crawler.route_param_placeholder` is set
  - source maps resolved with `<script>.map` probing, like `standard`
  - highest coverage and highest traffic among the traffic-tier profiles

- `fast.yml`
  - use when local normalization time on very large bundles is the main bottleneck
  - no headless browser
  - no route exploration
  - explicitly trades beautify/source-map fidelity for faster turnaround

## Server information (`server_info`)

Every profile names the servers, frameworks and services behind the responses the scan receives anyway.
No profile sends extra requests for it: `ultra-safe.yml` and `conservative.yml` state `server_info.probes: []`,
and the others keep the same default. Add `--server-probes basic` (or `extended`, `all`, or group names) on
the command line for a system you are authorized to test; what each group sends is listed in the
[user guide](../../docs/USER_GUIDE.md#server-probes-default-off).

## Confidence threshold (`rules.min_confidence`)

`ultra-safe.yml`, `conservative.yml` and `fast.yml` set `rules.min_confidence: medium`; `standard.yml` and
`deep.yml` keep `low`. The threshold is authoritative: findings below it are not reported. Unverified
request-site candidates (Lane B, `request_site_candidate`) are LOW, so a `medium` profile hides every
request whose client is known only by convention (renamed bundler exports, `this.http`, renamed jQuery);
a hidden candidate's path literal keeps its own `api_path` clue. LOW `graphql_document` clues (GraphQL documents
that no reported operation covers) are hidden the same way and counted in `lane_c`.

Nothing the threshold removes vanishes silently. Each file records one analysis note (issue
`rule_analysis_incomplete` with component `rule_engine` and reason `confidence_threshold_filtered`; an
analysis note, not coverage loss) that counts the removed findings per rule, category and lane (`lane_a`
requests, `lane_b` candidates, `lane_c` literal clues, `other`). The JSON report lists it under
`completeness.issues`, the CLI summary prints a `Threshold` row, and the dashboard's coverage section shows
a banner with the totals. The note is informational: it never makes a report partial (status, `is_complete`,
MCP completeness, SARIF and `--resume` ignore it), and findings that the partial-parse replay recovers are
counted in it like any other. Set `rules.min_confidence: low` to report those findings.

## Profile Comparison

These are practical traffic expectations, not hard guarantees. Actual request
volume depends on the target's frontend behavior, number of discovered assets,
and whether rendering triggers additional API calls.

`fast` is intentionally omitted from this table because it is a speed/precision
tradeoff profile, not a traffic-tier profile.

| Profile | Key settings | Typical use | Realistic traffic expectation | Operational risk |
|---|---|---|---|---|
| `ultra-safe` | depth `0`, pages `1`, headless `off`, routes `off`, chunk-directory and `.map` probes `off`, concurrency `1`, rate limit `5.0s`, first-party limits kept | unknown rules, strict programs, first contact | usually one entry page plus discovered JS, the chunks and workers those scripts reference, and manifest requests; often tens of requests on a typical site | lowest |
| `conservative` | depth `1`, pages `10`, headless `off`, routes `off`, chunk-directory and `.map` probes `off`, concurrency `2`, rate limit `2.5s`, first-party limits kept | first-pass triage | usually tens to low hundreds of requests on a typical site | low |
| `standard` | depth `2`, pages `30`, headless `on`, routes `off`, probes `on`, concurrency `4`, rate limit `1.25s` | normal authorized diagnosis | often low hundreds of requests and may trigger extra frontend/API traffic during render; one `.map` probe per first-party script without a declared map | medium |
| `deep` | depth `3`, pages `80`, headless `on`, routes `on` (links and declared client routes), probes `on`, concurrency `8`, rate limit `0.75s` | SPA-heavy authorized testing | often hundreds of requests and can rise further if the app lazily loads many chunks or API calls, or declares many client routes | high |

Typical invocation:

```bash
bundleInspector scan https://target.example.com \
  --config examples/scan-profiles/ultra-safe.yml \
  --scope "target.example.com" \
  --job-id example-ultra-safe \
  --resume
```

Typical standard invocation:

```bash
bundleInspector scan https://target.example.com \
  --config examples/scan-profiles/standard.yml \
  --scope "*.example.com" \
  --job-id example-prod \
  --resume \
  -o report.html
```

If authentication is required, combine the profile with one of:

- `--cookies-file cookies.json`
- `--cookies-from chrome`
- `--headers-file headers.txt`
- `--bearer-token ...`
- `--basic-auth user:password`

Notes:

- `resume: true` is set in these profiles, but you still need `--job-id` if you
  want stable per-target persistence across runs.
- Resume is config-aware. If you reuse the same `--job-id` with a different profile or analysis-affecting settings, BundleInspector will ignore stale reports/checkpoints and run the deeper profile instead of silently reusing old results.
- CLI flags override config values when supplied explicitly.
- `output.output_dir` is pre-filled so repeated runs have a predictable default
  report location unless `-o/--output` overrides it.
- These profiles still create real remote traffic. They are not equivalent to a single harmless page fetch.
- `ultra-safe` is the lowest-impact profile and the safest choice when you are not sure what a program allows.
- `conservative` is the safest profile here. `standard` is clearly visible in logs. `deep` can be operationally unsafe on small services, brittle legacy apps, or heavy SPA targets.
- The default `bundleInspector scan ...` behavior is more aggressive than `conservative`, so do not rely on defaults for production systems or bug bounty targets.
- `ultra-safe` and `conservative` keep **beautify** enabled — they are low-traffic profiles, not low-parse-precision profiles — though they leave source-map resolution off.
- `fast` is the only shipped profile that disables **beautify** (`beautify: false`). **Source-map resolution** (`resolve_sourcemaps: false`) is off in three profiles — `ultra-safe`, `conservative`, and `fast` — so original (pre-minified) positions are not reconstructed there; `standard` and `deep` enable both. Use `fast` only when the beautify tradeoff is acceptable.
- Where source maps are resolved (`standard`, `deep`), a `SourceMap`/`X-SourceMap` response header also links a map, and a first-party script that declares none gets one `<script>.map` request (`parser.probe_sourcemaps`, default `true`). Add `probe_sourcemaps: false` under `parser:` to avoid those speculative requests.
- Every profile follows the runtime references of collected scripts (webpack chunk maps, workers, service-worker registrations, `importScripts`, Vite preload lists, the Next.js build manifest) within `max_js_files` and the scope. `standard`, `deep` and `fast` also send the blind chunk-directory probes (`crawler.probe_chunk_directories`, default `true`).
- Always follow program-specific traffic limits, automation policy, and safe-harbor rules. If you do not have explicit permission for heavier testing, start with `ultra-safe` or `conservative`.

