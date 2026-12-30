# Config Reference

> Reviewed against current source on 2026-12-10 (first-party collection without limits: `crawler.first_party_unbounded`, `parser.first_party_analysis_timeout_ceiling`, the first-party redirect, size, pacing and `Retry-After` behaviour and chunked JavaScript artifacts; the base64 rescan of every analyzed script; the `auth` block of a targets file); on 2026-12-01 (per-work-item deadlines and source-map source items, unstorable checkpoints and the analysis record limit, frontier resolution bounds, the source-map redirect policy, the scan-browser traffic policy, text decoding, the hinted-parse fallback and the confidence-threshold note; on 2026-11-30: collection options `crawler.route_param_placeholder`, `crawler.probe_chunk_directories`, `parser.probe_sourcemaps`; the legacy-masking warning; `--fail-on-tier`). In this document, legacy names such as `sanitize` and `redaction revision` refer to structural projection and compatibility identifiers, not value masking.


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
| `scope` | `ScopeConfig()` | First/third-party scope policy |
| `auth` | `AuthConfig()` | Credentials used by remote collectors |
| `crawler` | `CrawlerConfig()` | Remote collection limits and behavior |
| `parser` | `ParserConfig()` | Normalization, parsing, and IR extraction |
| `rules` | `RuleConfig()` | Built-in and custom detection behavior |
| `output` | `OutputConfig()` | CLI report rendering and destination |
| `performance` | `PerformanceConfig()` | Opt-in isolated execution and resource reservations |
| `server_info` | `ServerInfoConfig()` | Identification of servers, frameworks and services; a saved configuration leaves the section out while all its fields have the default |
| `log_level` | `info` | `debug`, `info`, `warning`, or `error` |
| `verbose` | `false` | Verbose CLI output |
| `quiet` | `false` | Minimal CLI output |
| `cache_dir` | `~/.bundleInspector/cache` | Persistent jobs, checkpoints, reports, ownership, and MCP projection metadata |
| `temp_dir` | `null` | Optional native-parser handoff directory, including process workers; also the private area of report spools (default: `cache_dir`) |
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

## Report publication and output recovery

`render` writes an already committed report to a new output file. It authenticates
the local owner and one exact/latest native report commit, preserves its identities
and completeness, and does not collect, analyze, refresh annotations, or store the
report again. Existing read locks and keys are required; missing or legacy
unauthenticated state is not adopted or repaired by this command.

```text
bundleInspector render --job-id my-job --report-id my-report --format html --output recovered.html
```

Omit `--report-id` to select the latest commit at read time. The selected commit
is pinned for rendering. `--cache-dir`, `--locale`, and `--quiet` are also accepted.
Output preserves available original values with full asset bytes disabled and does not inherit
finding filters or secret visibility options from persisted configuration.

For an authenticated report package, `render --format json` reads ordered pages
and recomputes summary counters without reconstructing all result arrays.
`render --format sarif` also streams package records. A disposable SQLite index
preserves duplicate finding-ID fingerprints, ambiguous asset versions and
first-seen custom rules. Its database is limited to 256 MiB with a 2 MiB page
cache target; quota or disk failure aborts output. The index closes on completion,
interruption or writer failure. Header, page and largest-record memory remain.
`render --format html` builds its groups, facets, catalogs, search, API map and
graphs in a disposable SQLite workspace. Nested result lists replay rows rather
than accumulating whole Report or dashboard arrays. It preserves stored evidence,
record order, duplicate-ID rules and the complete-or-unavailable private join
labels. The database has a 256 MiB ceiling, a 2 MiB page-cache target and an 8 MiB
encoded-value ceiling; the header, current records and SQLite working state remain.
The database quota does not cap auxiliary SQLite sorting files, total temporary
storage or process memory. Sorting compares rows in read-only queries and stores
integer ranks; failed derived sections do not depend on database rollback.
The temporary index contains already sanitized presentation fields, grants no
source access and closes when output finishes, fails or is explicitly closed.
Page changes or missing data fail the atomic output attempt and preserve an
existing output file. Other consumers that require a full `Report` retain the
64 MiB materialization ceiling. They do not select an older V1 report when a
package is too large or corrupt. These package readers do not expand
MCP/source disclosure grants or sanitizer admission limits.

`publish` can create the first stored report from a terminal analysis checkpoint
when the original publication failed. Local and remote producers capture final
findings, correlations, clusters, report configuration, timing, completeness, and
ordered body-free asset descriptors after finalization and before report storage.
Duplicate-content assets retain their distinct IDs, URLs and provenance. These
inputs are authenticated by the existing encrypted schema-v2 checkpoint; ordinary
stage checkpoints remain compatible. A failed terminal checkpoint write stops
publication and retains the prior checkpoint. Cancellation settles its writer.

```text
bundleInspector publish --job-id my-job --from-checkpoint latest-terminal-analysis --attempt-id recovery-one --format html --output recovered.html
bundleInspector publish --job-id my-job --attempt-id recovery-one --resume-attempt --format html --output retried.html
```

The command uses existing job ownership, checkpoint and artifact keys. It does
not require original input paths, website credentials or network access, and does
not run collectors, parsers, rules, correlation, classification, or finalization.
Authenticated artifact references are checked against exact body hashes and sizes;
missing, changed, corrupt, or replaced-key sources abort publication. A source
reader retains at most one body and revalidates sources before the report commit.
The existing 64 MiB checkpoint limit still applies. Default publication also
retains the V1/64 MiB report path. Initial checkpoint reconstruction and raw
report preparation remain whole-report operations.

For JSON/HTML/SARIF, `--report-package-quota-mib` explicitly enables the existing
large-report package writer. It accepts 1–1,048,576 MiB as the retained per-job
package quota, including older exact generations and orphan pages. It does not
force a small report into a package, increase checkpoint limits, or set a memory
limit. Package page/record limits and precommit cleanup rules remain unchanged.

```text
bundleInspector publish --job-id my-job --attempt-id large-one --format json --report-package-quota-mib 8192 --output recovered.json
bundleInspector publish --job-id my-job --attempt-id large-one --resume-attempt --format json --report-package-quota-mib 8192 --output retried.json
```

The package policy revision and exact quota join the authenticated attempt
binding. Repeat the same option on retry; adding, removing or changing it fails
before checkpoint reconstruction or another report write. With the option off,
legacy binding bytes, report-ID derivation and journal payloads are unchanged.
HTML uses the same package policy and exact-attempt retry rules.

After a package commit, publication reauthenticates its exact report ID and all
HEAD fields, then issues the same package capability used by stored JSON/HTML/SARIF
rendering. Output and committed retries consume pages without materializing a
whole Report or repeating sanitization. Ownership authorization and native reads
run off the attempt-lock thread. The Python API exposes this through optional
`report_package_max_bytes` (1 byte–1 TiB); a result contains exactly one of
`report` or `package`. The default API continues to return `report`. The API's
explicit principal is retained during package admission; the CLI uses `local`.

Each attempt has a separate deterministic report ID. An authenticated bounded
journal in `<job>/publication-attempts/` retains the original report ID, analysis
revision, owner reference, checkpoint generation, completeness digest, redaction
revision, format/locale, partial-acceptance option and any explicit package policy.
It contains no source bodies,
URLs, output paths or exception messages. A new attempt uses a new report identity
and commit nonce; `--resume-attempt` requires the original explicit attempt ID.
One attempt lease spans preparation and commit, including cancellation settlement.
Before native report mutation, the journal records the prior visible HEAD and
prospective exact commit. A retry recovers an authenticated matching commit even
if stable output projections or the final journal acknowledgement failed.

Committed retries do not require the checkpoint or original source files to remain
available and do not sanitize or store raw analysis again. Their existing owner,
checkpoint key and authenticated report must still be available. An uncommitted
retry requires the original checkpoint generation and unchanged publication
options/revisions. A captured generation remains selected if a producer later
writes another checkpoint with the same key; publication does not promise to use
the latest generation at commit time. A conflicting or missing commit fails
closed instead of creating a second commit for that attempt.

Incomplete terminal analysis requires `--allow-partial-analysis`. That option also
allows older nonterminal checkpoints with authenticated local asset descriptors,
or empty asset inventories, to produce an explicitly incomplete report. Existing
loss counts and failed/cancelled states are preserved; missing correlation and
classification results are not recomputed. Hash-only remote legacy checkpoints
cannot use unauthenticated metadata to reconstruct assets and are rejected.

Both commands require `--output` outside the cache directory, checked again before
atomic replacement. They support JSON, HTML and SARIF. A file-output failure keeps
canonical storage intact; the journal records output status independently. Retry
with the same attempt and options, or use `render` for another stored-report
presentation. These recovery commands do not change `scan/analyze --resume`,
which can still re-enter analysis when its stored state is incompatible.

## Bounded command execution

`bounded` explicitly runs one `scan` or `analyze` command under a Windows
Job Object or Linux cgroup-v2 memory limit. The ordinary commands and performance configuration
defaults are unchanged. For example:

```powershell
python -m bundleInspector bounded --memory-limit-mib 2048 --job-id local-run-1 --status run-status.json -- analyze ./dist --format json --output report.json
```

The memory limit (1–65,536 MiB), stable job ID and new status-file path are required.
The wrapper
injects the job ID into the child command; a second child `--job-id` is rejected.
Existing child configuration, analysis options and `--resume` retain their normal
meaning. The status parent must already exist, and the path must be outside the
effective, default and fallback caches at preflight. The configuration preflight
accepts at most 1 MiB. Configuration can change after preflight; exclusive
initial creation and conditional owned updates protect an existing file from
being overwritten by the supervisor.

CLI metadata and configuration load inside the capped child. The supervisor
validates only wrapper arguments before launching it. Two private inherited
anonymous pipes carry a maximum 32 KiB preflight frame and a one-byte
acknowledgement. The child makes the endpoints non-inheritable before loading
CLI/configuration, reports the three cache roots, and waits. The supervisor
validates those roots, creates the diagnostic record, rechecks the owned process
boundary and acknowledges; only then does the same child run analysis.
The startup exchange has a 30-second deadline. Invalid frames, failed status
creation, cancellation or a boundary failure stop the owned child without
authorizing analysis. Import/configuration failures before valid roots arrive
leave the status file absent; fixed failure codes are returned on stderr.

On Windows, the child joins the job as part of process creation, before its initial thread
runs. Its interpreter bootstrap, controller, ordinary browser descendants and
worker descendants share the aggregate committed-memory cap. The supervising
process and its minimal wrapper bootstrap remain outside the cap; this is not an RSS limit
or an untrusted-code sandbox. This mode requires the Windows JobList process
creation API and fails without starting an unrestricted child when unavailable.
macOS command envelopes remain unsupported.
[Windows process-creation job assignment](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)

The existing per-worker limits can still apply inside the outer job. The outer
monitor checks its own aggregate committed-memory peak, with an early stop above
90% of the requested limit. A nested worker's memory notification alone does not
stop the command. The operating system enforces the full committed-memory cap;
an allocation can fail before the monitor observes an early-stop threshold.
After exit or interruption, the supervisor terminates remaining owned descendants
and confirms empty membership and direct-process exit before reporting cleanup.
It never terminates a process by an unverified PID. Existing console streams are
preserved, and a launch without a console does not open a new window.
[Windows nested limits, accounting and notifications](https://learn.microsoft.com/en-us/windows/win32/procthread/nested-jobs)

Linux additionally requires an explicit, already delegated cgroup-v2 parent:

```bash
python -m bundleInspector bounded --memory-limit-mib 2048 --cgroup-parent /sys/fs/cgroup/delegated --job-id local-run-1 --status run-status.json -- analyze ./dist --format json --output report.json
```

The Linux backend creates a fresh leaf, joins and verifies it before executing
the analysis interpreter, and keeps the controller, browser and worker descendants
in that leaf. The supervisor, guardian and short fork-to-join bootstrap remain
outside this limit. This is cgroup memory accounting, not RSS or Windows committed
memory. Startup requires one actual OS thread, the default SIGCHLD handler and
the existing cgroup/pidfd/guardian prerequisites. Missing prerequisites fail closed.
Nested bounded commands and `performance.worker_memory_limit_mib` are rejected
under this leaf; the inherited runtime guard also catches a configuration changed
after preflight. Ordinary worker processes inherit the command leaf. Existing
Windows nested worker limits remain supported. Local WSL2 Ubuntu 24.04 native
observations exist; broader Linux platform
acceptance remains pending.
[Linux cgroup accounting and inheritance](https://docs.kernel.org/admin-guide/cgroup-v2.html)
and [Python fork constraints](https://docs.python.org/3.12/library/os.html#os.fork)
describe the underlying platform boundaries.

Linux can additionally verify a service boundary that already covered the
supervisor from its initial service exec. Pass `--host-systemd-unit NAME.service`
and, for a user service, `--host-systemd-user`. This does not create or join an
outer group. The service must directly launch the Python command with `Type=exec`,
`Delegate=memory`, `DelegateSubgroup=supervisor`, `MemoryMax=N`,
`StartupMemoryMax=N`, `MemorySwapMax=0`, `StartupMemorySwapMax=0`,
`OOMPolicy=kill`, `KillMode=control-group`, `SendSIGKILL=yes` and
`NotifyAccess=none`. Both memory maxima must equal the requested MiB limit in
bytes. The explicit `--cgroup-parent` must be the service's delegated cgroup or
one of its descendants with the memory controller enabled.
[systemd resource controls](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
and [service execution](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)
define these host prerequisites; `DelegateSubgroup` requires systemd 254 or newer.

The verifier checks the service's actual main PID and invocation, pins the
outer/supervisor/delegated directories and validates kernel limits before its
bounded service-manager query. Monitoring rechecks membership, limits and outer
memory counters. The outer cgroup covers the supervisor, guardian and inner
fork-to-join startup as well as analysis descendants. Its memory metric remains
cgroup accounting, not RSS. The OS service manager owns outer-group termination;
the wrapper only closes its query handles. An outer OOM kill can prevent a final
status write. A scope or current membership alone is insufficient creation
evidence. macOS strict host verification is unavailable and fails closed.
This strict mode has local WSL2 Ubuntu 24.04 native observations, including host
and controller death and kernel OOM. That evidence does not establish support
across the full Linux platform matrix.

Windows strict host source is provided in
[`native/windows_host`](../native/windows_host/README.md). A separate native
provider creates the outer Job before creating the Python supervisor with
`JOB_LIST` and retains its sole Job handle. The adapter requires all of
`--host-windows-provider`, `--host-windows-sha256` and
`--host-windows-channel`: an independently provisioned trusted path/digest and
the provider's private inherited channel. The provider forwards the operator's
pins; it cannot declare its own executable trusted. Verification binds the
pipe's server, pinned executable, process creation times, supervisor identity,
current membership, limits and lifetime observations. An arbitrary PID, status
record or current Job membership does not establish creation-time containment.

The native provider remains outside the limit, as the external service manager
does on Linux. Its trusted installation and configuration are prerequisites.
The supplied C source has not been built or tested on Windows; no executable or
approved digest is distributed. Python protocol and integration tests are
offline. Ordinary bounded Windows mode keeps its existing boundary when these
options are absent. This strict mode reports committed memory, not RSS. The
provider retains ownership after the observer channel closes so that the
supervisor can publish status, then settles residual descendants after the
supervisor exits. The native launcher's final exit status is also required to
assess outer cleanup.

`CommandStatus/v1` is a separate diagnostic record. It contains an attempt ID,
job ID, command kind, configured limit, fixed state/reason codes, numeric child
PID/exit code, observed committed-memory peak and cleanup confirmation. It
contains no command arguments, source, paths or exception text. `process_exited`
describes the child process only; it does not assert complete analysis or a
successful publication. A supervisor killed before its final write can leave a
`starting` or `running` record whose terminal outcome is unknown.
Linux uses `CommandStatus/v2` with `backend=linux-cgroup-v2`,
`memory_metric=cgroup_memory_bytes` and `peak_memory_bytes`; its
`peak_committed_bytes` remains null. These quantities must not be compared as
the same metric. The Windows v1 record is unchanged.
Verified host mode uses `CommandStatus/v3`, adding only
`host_boundary_backend`, `host_memory_metric`, `host_memory_limit_bytes` and
`host_peak_memory_bytes`. The Linux pair is `linux-systemd-service` /
`cgroup_memory_bytes`; the Windows pair is `windows-native-host` /
`committed_bytes`. The ordinary child peak and outer host peak remain separate.
Provider paths/digests, channel handles, service names, invocation IDs and
cgroup paths are not written to status.

The supervisor does not rewrite a checkpoint, mint a partial report or alter an
existing canonical report after a kill. Resume the same job through the existing
analysis/checkpoint recovery commands. A status write failure stops the child;
an uncertain cleanup remains explicit and retains native ownership. The status
record itself supplies no checkpoint or publication authority.

## Performance execution

`performance.execution` is `auto` (default), `isolated` or `legacy`. `isolated` analyzes in
bounded worker processes with resource reservations and streaming report output, `legacy` in the
command's own process. `auto` chooses for each command:

| Command | `auto` runs |
|---|---|
| `scan` | `isolated`; `legacy` while the environment variable `BUNDLEINSPECTOR_PARALLEL` is set |
| `analyze` | `isolated` when at least 64 KiB of code can run beside the largest input file and more than one CPU is available, or when the largest file may need more memory than one worker is allowed; else `legacy`, which saves the start of a worker process |
| either, with a number for `worker_memory_limit_mib`, or with `admission_profile`, `checkpoint_interval_s`, `report_package_enabled` or a cache | `isolated`, the only execution that honors them |

The startup summary and the report's configuration show the choice. A program that embeds the
engine runs it in its own process unless it asks for `isolated`.

A run keeps its idle workers from one stage to the next. A worker that read a file above 256 KiB,
failed, or has a memory limit set as a number ends with its stage.

| Setting | Default | Meaning |
|---|---|---|
| `workers` | `auto` | 1–64 worker processes; `auto` = one, and one more for every 64 KiB of code the run analyzes, at most four |
| `job_memory_mib` | `auto` | Memory the running analyses may be estimated to need together. `auto` = three quarters of the machine's memory while at least 4 GiB stay free (half of it on a machine with less than 8 GiB), and no more than 90 % of what is available when the run starts. A container's memory limit counts as the machine's memory |
| `input_memory_multiplier` | `auto` | Estimated memory per byte of input, 1–4,096. `auto` = 1,536, or 32 beside a configured `job_memory_mib` |
| `worker_memory_limit_mib` | `auto` | Memory one worker may take. `auto` = three quarters of the machine's memory while at least 4 GiB stay free (half of it on a machine with less than 8 GiB), at most 64 GiB; a number is an exact limit of the operating system; `null` = no limit. See [below](#memory-limit-of-a-worker) |
| `worker_start_timeout_s`, `result_timeout_s`, `commit_timeout_s` | `60`, `60`, `120` | Stop a worker that hangs while it starts, returns or stores a result |

These amounts are estimates for scheduling, not whole-application RSS limits. An input estimated
above the automatic budget is analyzed alone; one above a configured `job_memory_mib` is refused
(`asset_memory_admission_limit`), except first-party code collected without limits, which runs
alone too. Values taken from the machine are never written to the configuration, so a job can be
resumed on another machine. Targets scanned at the same time (`--target-concurrency`) divide the
automatic workers and budget between them.

Isolated execution resolves the worker ceiling from the requested count, effective
CPU availability, and memory reservations. Effective CPU availability includes process affinity and visible Linux
cgroup CPU quotas, including ancestor quotas; fractional quotas round up. This
selects concurrency and does not enforce a CPU usage limit. The startup summary
shows requested and effective workers, the applicable per-asset timeout and worker
memory limit, and eligibility for the parse, IR and static caches. Cache eligibility
does not prove a cache hit. Legacy local analysis remains single-process; legacy
remote `BUNDLEINSPECTOR_PARALLEL=auto` uses the same effective CPU count.

Native remote isolated analysis consumes completed worker results immediately,
stores each originating asset's findings in encrypted journal pages, and releases
the slot after its callback and lease cleanup. A slow earlier asset therefore does
not prevent a completed later slot from accepting another input. Checkpoints and
the final analysis sequence assemble these groups in original input order, including
findings from virtual sources. Custom storage callbacks retain ordered delivery.
Input admission, result sizes, outcome metadata and the complete Report remain
separate memory costs; this is not a whole-process byte or RSS limit.

Native isolated local and remote analysis writes completed findings into encrypted
job-owned pages. Progress checkpoints store authenticated page references instead
of copying the accumulated findings. Resume verifies those pages before reusing
completed assets; legacy checkpoints remain readable. Original finding values and declared source provenance survive this storage boundary. Individual
records are limited to 8 MiB and retained journal pages, including older and orphan
pages, share a 32 GiB quota. Pages are not automatically deleted. Native correlation
reads lightweight journal views and releases temporary builder state after use;
the graph's indexes, edges and clusters remain in memory. Terminal checkpoints and
native output retain journal references, including presentation-only output after
a recoverable save failure. Custom storage hooks keep their native-list contract.

Remote isolated retry also retains successful sibling groups after a partial
report. Reuse requires the authenticated job/configuration/engine signature, exact
asset order, and matching original source, normalized source, asset metadata and
source-map inputs after recovery. Original group page references survive report
transformation and are authenticated before reuse. Failed groups are replaced;
changed, missing or older unbound inputs are reanalyzed conservatively. Retained
raw pages share the existing journal quota.

<a id="memory-limit-of-a-worker"></a>

`performance.worker_memory_limit_mib` limits each isolated worker. A script whose analysis
reaches the limit does not stop the run and is not lost: a new worker reads it **as text**. That
takes little memory and reports the secrets, URLs and paths in its string literals (up to 80,000
of them), but no requests and no data flows, and the report names the file with the issue
`asset_analyzed_as_text`. The same happens to a script that exceeds its work deadline without an
answer or whose worker process ends twice. A script that certainly needs more than the limit is
read as text at once.

With the default `auto` the command itself reads the worker's memory 20 times a second (once a
second on macOS and the BSDs, through `ps`) and stops the worker above the limit. This needs no
privileges and works on every system, but it is not exact: a worker can pass the limit between two
readings, and helper processes that it starts are not counted. The limit is computed for each run
from the machine's memory, or from the limit of its container or Windows job; the startup summary
shows it.

An integer from 1 to 65,536 (MiB) requests an exact native limit for each worker process tree
instead. Both work only with isolated execution, which a number makes `auto` select: `legacy`
execution ignores a configured limit and the CLI says so. To limit a `legacy` run, start the whole command with
`bundleInspector bounded --memory-limit-mib N --job-id ID --status FILE -- scan ...`. The number of workers is at
most `(job_memory_mib - controller_reserve_mib) / worker_memory_limit_mib`: with
`job_memory_mib: 8192` and the default reserve of 512, a limit above 7,680 leaves no
worker; the CLI refuses such settings and names the value to raise. Windows uses Job
Object committed-memory accounting. The Linux implementation requires an
existing cgroup-v2 parent explicitly delegated to the current user, selected by
`performance.worker_cgroup_parent` (default `null`). That value must be an
absolute POSIX path without root-only, symlink, dot-component, or alias spelling.
Config validation checks the spelling; backend setup verifies the actual path,
filesystem, delegation and required kernel controls. For example:

```yaml
performance:
  execution: isolated
  worker_memory_limit_mib: 512
  worker_cgroup_parent: /sys/fs/cgroup/my-delegated-scan
```

The Linux backend creates one exclusive leaf per slot, sets `memory.max`,
disables swap in that leaf, enables group OOM handling, and prevents nested
cgroups. It does not configure ancestors or move the controller. A separate
guardian is armed before worker admission and monitors the controller through a
pidfd. The worker joins before the user initializer; the parent then binds its
exact owned process. A limit event, lifetime peak above the 90% early-stop
threshold, changed controls, missing monitor, or remaining descendants prevents
successful publication. Timestamped heartbeats and a fresh guardian reply at
binding and quiescence checks prevent a queued old pulse from proving current
health. Lifecycle exchanges run outside the event loop and settle before cleanup
after cancellation. Cleanup requires kill, confirmed empty membership, leaf
removal and direct-process/guardian reaping. Uncertain cleanup blocks admission
and retains owned spill, including when cancellation overlaps setup or shutdown.

Local WSL2 Ubuntu 24.04 native tests observed delegation, OOM, descendants and
cleanup. Broader Linux acceptance remains pending; offline contract tests alone
do not establish kernel enforcement or support on another host. Missing delegation or
capabilities returns `asset_os_memory_limit_unavailable`; macOS remains
unsupported. The cgroup path is ignored when no cap is requested and is omitted
from uncapped resume identity; changing it for a capped isolated run invalidates
that identity. Windows does not use the path. Bootstrap allocations, controller,
guardian and browser memory remain outside the worker cap. Linux cgroup charges
are not RSS, and a kernel memory maximum can temporarily overshoot.
See the [kernel cgroup-v2 accounting contract](https://docs.kernel.org/admin-guide/cgroup-v2.html)
and [pidfd lifetime semantics](https://man7.org/linux/man-pages/man2/pidfd_open.2.html).

For native JSON, HTML, and SARIF CLI output without raw asset content, isolated
execution keeps successfully stored source bodies out of the final report model.
A command-scoped reader supplies one authenticated source at a time when an
explicitly requested source operation needs it. An unchanged report can reuse the privately
prepared sanitized storage snapshot. After successful storage, filtered native
output can retain up to four policy-specific generations per stored generation.
Each is first sanitized against its selected findings and then reused only for
the same policy and unchanged source, journal binding and redaction revision.
Mutation, expiry, eviction and session exit retire them; active leases delay
cleanup. Failed-save output uses disposable generations. If a required source disappears during
that preparation, output publication fails and preserves the prior output file.
The reader context is cleared when the command ends. Raw-content output, custom
reporters/stores, and the default programmatic API retain their existing source
body behavior. The caller's complete Report and source-reader state still remain.

Native raw-asset-off `scan`/`analyze` output in isolated execution applies the
severity/tier thresholds and snippet/AST options before sanitization. It captures
one private raw snapshot and writes completed sanitized records into an encrypted
temporary spool, then releases that snapshot before producing JSON, SARIF or
HTML. It does not create the separate filtered deep copy or complete sanitized
Report used by the compatibility path. HTML keeps the stable opaque secret
group identifiers and uses the same disposable indexes as stored-package output.
Both preparation spools share the existing 32 GiB encrypted-byte ceiling and
8 MiB record ceiling; these are not process-memory limits. The header, largest
record, source reader and renderer working state remain.
Unsupported graphs, custom copy/renderer hooks and preparation limits close
temporary files before using the existing output path. Source loss, integrity,
cleanup and output failures prevent atomic publication. Raw-asset output and
programmatic consumers retain their existing copy behavior. No stored-package
or source-disclosure authority is issued by this transient presentation source.

Outside that CLI spool path, native raw-asset-off JSON/SARIF/HTML renderers can share a
completed sanitization for the same report and exact filtering/recordwise policy.
Filtered reports prepare their own generation. Full input fingerprints, source
reader identity and failure state, and sanitizer revisions invalidate reuse.
The command retains at most four sanitized generations; this is a count limit,
not a byte limit on those copies. Public preparation APIs and renderer paths
that need a mutable model receive a separate copy.
Storage preparation keeps its existing commit and fixed-policy requirements.

Native raw-asset-off JSON output can project an admitted sanitized generation
without copying all of its assets, findings, correlations and clusters again.
It copies the header separately for summary and completeness normalization;
each record produces an independent JSON dictionary. This fixed path binds
native serializers before iteration and preserves the public copy-returning
APIs. Customized reporters, model hooks and serializers retain the existing
copying path. A computed record property changed during active iteration fails
before the custom getter receives a shared record, preserving atomic output
publication. Sanitized records, the header, the largest projected record and
active iterators still consume memory; this is not a process-memory bound.

With native streaming storage, preparation can use its own newly captured
snapshot for sanitization without cloning that whole graph again. Admission is
private and single-use. Temporary metadata, evidence and body changes are
restored before authority preparation and render-cache capture continue. The
caller report is never used as scratch. Custom store/snapshot/sanitizer hooks
and values outside the existing fingerprint contract keep the copying path;
this includes some decoded timestamp types. This removes one intermediate
copy for eligible inputs, but still retains the storage snapshot and sanitized
Report and does not establish a process-memory bound.

`performance.report_package_enabled` defaults to `false`. With isolated native
storage, enabling it allows a report exceeding the existing 64 MiB V1 envelope
to use an additive authenticated record package. Smaller reports retain their
exact V1 bytes. Existing HEAD authentication, sequence and key rules also remain
unchanged: the HEAD authenticates a small manifest whose ordered descriptors
bind each page's kind, ordinal range, size, digest, schema and commit nonce.
Pages become durable before HEAD activation. This storage format is separate
from the version of source-redaction authority contained in the report.

`performance.report_package_quota_mib` defaults to `8192` and accepts integer
values from `1` to `1048576`. It bounds retained package files per job, including
older generations and orphan pages; it is separate from worker spill accounting
and does not cap the job's other files. Generations are not automatically removed.
Each package has at most 4,096 pages and a 1 MiB manifest. Pages target 4 MiB and
are limited to 8 MiB / 8,192 records. The metadata header is one bounded record;
a header or individual record that does not fit fails explicitly. Unknown or
unsafe retained files prevent new package publication instead of being ignored.

With this option enabled, eligible native preparation stores provisional
sanitized records in an encrypted temporary spool instead of retaining all
sanitized result arrays. Preparation retains the existing raw snapshot, inert structural checks,
traversal budgets and record order. It does not build a secret-replacement plan. Complete traversal and header validation
precede finding handoffs, the all-or-none join decision and proof completion.
The closed inert codec invokes no model serializer while collecting provisional
records. Repeated reads authenticate kind and ordinal and yield fresh records;
only native final wire projection invokes the ordinary serializers.

After structural preparation, completed records move into a separate
encrypted spool. The captured raw Report and provisional preparation state are released, and the provisional spool closes before payload
staging, signing-key reselection and commit. Consumed snapshot holders and the
awaiting storage frame also relinquish their extra raw references. Authenticated
final replay reconstructs only the existing process-local finding proofs.

Both spools share a total ciphertext ceiling of
`min(report_package_quota_mib, 32768)` MiB, with an 8 MiB encoded-record ceiling.
The final spool receives the remaining quota while the sealed provisional spool
is still live, so preparation can reach this limit earlier than with one spool.
Keys remain in memory and owned temporary files close after success or failure.
Unsupported codec values, unsupported snapshot fingerprints and spool limits use the existing
aggregate preparation path; integrity, ownership and disk errors fail the attempt.
These compatibility fallbacks preserve valid small V1 reports and do not establish
a universal preparation-memory bound. The spool does not create source authority.
New profile-3 reports do not generate masking authority or require the old
4,096-finding masking-authority admission for source access. Legacy authority
structures remain readable under their historical format limits. Current record,
source, integrity and disclosure budgets are independent of that compatibility reader. A semantic rejection
still drains assets followed by findings so a late spool/count/integrity failure
cannot be hidden by an earlier ineligible record. The spool path does not retain
a full sanitized graph for prepared renderer-cache reuse.

The package writer reuses completed preparation after the V1 size check; it does
not repeat analysis or sanitization. Before activation, a rejected attempt removes
only its own unchanged files. An ambiguous activation failure preserves pages
needed for exact-HEAD recovery. The caller's original Report, source-reader inline
bodies, header and largest record can remain
resident. Compatibility fallbacks still retain full Report graphs. Package persistence
and stored JSON/HTML/SARIF iteration therefore do not establish bounded memory for the
entire pipeline.
Publication-only recovery can explicitly enable this writer for JSON/HTML/SARIF with
`publish --report-package-quota-mib`. The terminal checkpoint and initial raw
reconstruction remain on their existing 64 MiB path; only the committed package
result and its output/retry avoid whole-report reconstruction.

Completed native output is also reusable within that command. Format, locale,
output options, and projection revisions select separate entries. Only a fully
consumed successful stream is retained; interruption, source mutation, or a
changed policy prevents publication. The encoded cache charges retained Python
strings and fragment pointers against a shared 8 MiB ceiling, with at most four
entries and 4,096 fragments. In-progress miss collectors share this budget;
oversized output continues uncached. An active consumer of a cache hit can keep
an evicted tuple alive until it finishes, as with other consumer-owned output.
Custom reporters/projections, raw output, and ownership-canary output retain
their compatibility paths. Both caches are cleared at command exit, including
closed contexts copied to workers. No persisted report authority is created,
and these limits do not bound the complete Report or dashboard working memory.

Native HTML under isolated execution writes completed finding fragments
to an encrypted temporary spool instead of retaining their complete dictionary.
Its ordinal index also stays on disk; each lookup decodes a fresh fragment for
the existing revision, size and JSON passes. The default total quota is 256 MiB
including framing and index bytes, with an 8 MiB encoded limit per fragment.
Keys exist only in memory. Completion, explicit iterator closure and writer
failure close the spool and remove only its unchanged owned files.
Unsupported fragment shapes or exhausted quotas select the existing aggregate
builder before output begins, after successful cleanup. Disk, authentication
and cleanup errors fail output instead. Public/custom builders, default legacy
rendering, raw output and canary rendering keep their existing behavior.
The raw/prepared Report, groups, facets, catalogs (including retained endpoint
PoCs), graphs, join context, largest fragment and consumer-owned output remain
resident. This is not a bounded package-to-HTML reader or a whole-process memory
limit, and fallback may retain the full fragment dictionary.

Native JSON/SARIF output and the HTML dashboard's embedded JSON use incremental
string escaping and record projection. Dashboard revision and encoded-size
checks consume the same fragments before atomic publication. String-returning
APIs still collect the final output. Native streaming report persistence stages
the sanitized candidate in a private temporary file and replays bounded chunks
through the existing authenticated commit protocol. The worker owns that file
until commit exits, including after its awaiting caller is cancelled. Custom
storage hooks retain the bytes interface. Normal active-report recovery also
authenticates and copies the previous payload in chunks of at most 64 KiB.
Historical-format repair candidates use private disk staging after validation;
their schema validation still loads one bounded full report at a time. Legacy
manifest checks and exceptional unlink readback retain their existing bounded
reads. The complete Report, individual records and derived indexes remain in
memory; these changes do not impose a process-memory limit.

Isolated execution also runs JS decoding, beautification, and line mapping in
the bounded worker pool. The parent validates result identity and persists the
normalized source before marking it complete. Worker failures retain the raw
source and a retryable partial result; a successful replay invalidates only that
asset's earlier fallback analysis before saving new normalization progress.
Local `beautify: false` keeps the original bytes. Remote normalization retains
its existing UTF-8 identity-output behavior. Native local source-map discovery,
inline decoding and parsing also run in bounded workers when an artifact store
is available. Results bind the current asset and authenticated map artifact;
custom resolvers/stores retain their existing path. Native remote preparation
uses workers for discovery, inline decoding, parsing, provenance-map selection,
supplemental-source merging and snapshot encoding. External acquisition stays
in the parent with the same scope, auth, rate, redirect and retry policies;
acquired maps are stored as encrypted artifacts and admitted lazily by reference.

The parent accepts a parsed snapshot receipt only for its exact current asset
and descriptor, and still authenticates and hashes the current stored bytes at
every metadata commit. Restored snapshots obtain a fresh worker validation
receipt. Custom or unsupported paths retain full validation. Bounded fetched
text, raw artifact encryption, normalized-body metadata hydration and snapshot
verification bytes remain in the parent; up to the existing provenance-candidate
limit can remain as encrypted artifacts. Historical full-map checkpoints and
ordinary storage-failure fallback may still parse in the parent. Final Report
aggregation, the controller and browser remain outside this worker boundary.

`performance.checkpoint_interval_s` defaults to `null`. With isolated execution,
a finite positive value up to 3,600 seconds adds an elapsed-time checkpoint
boundary to the existing power-of-two progress schedule. For example:

```yaml
performance:
  execution: isolated
  checkpoint_interval_s: 30.0
```

The next completed work item can publish when the interval has elapsed; this is
not a background timer or a deadline on unfinished work. A successful durable
write resets the interval. Failed or cancelled writes do not advance the
acknowledged frontier. Legacy execution ignores this option, and changing it
invalidates the isolated resume configuration signature.

`performance.parse_cache_enabled` defaults to `false`. When enabled with
isolated execution, authorized job workers may reuse authenticated parse results
from that job's encrypted artifact store. Keys bind the exact source bytes,
language, parser implementation/options, engine revision, and work budgets.
Missing, incompatible, or invalid entries fall back to normal parsing. The
cache does not reuse findings or grant access to another job's source.

| Cache field | Default | Accepted range |
|---|---|---|
| `parse_cache_entry_mib` | `16` | Integer 1–64 |
| `parse_cache_quota_mib` | `256` | Integer 1–8,192 |
| `parse_cache_max_entries` | `512` | Integer 1–65,536 |

These are cache admission limits, not process-memory limits. Legacy execution
ignores these settings. Changing any of them changes isolated resume identity.

`performance.ir_cache_enabled` also defaults to `false` and is independent of
`parse_cache_enabled`. In isolated workers it enables protected reuse of complete
source-neutral IR extraction facts. Current asset URL/hash and AST references
are rebound when reading an entry; rules, source maps, contextual static
analysis authority, findings, and publication still run for the current asset.
IR and parse entries share the existing entry, quota, and entry-count limits.
Custom builders, non-integer extraction caps, partial IR, unsupported graph shapes, or a changed source,
parser/builder identity, extraction option, or budget bypass reuse. The switch
participates in isolated resume identity and is ignored by legacy execution.

`performance.static_cache_enabled` defaults to `false` and independently enables
protected reuse of complete native static-string extraction facts. Every use
first checks the current source/AST binding and full analysis authority. Keys
bind exact source bytes, ordered AST structure and aliases, parser and producer
implementation, and work budgets. The cache stores source-neutral producer
facts; current source hashes are rebound, and public matching, rules, grants,
source maps and finding construction still run for the current input. Partial
or diagnostic-bearing analysis, custom storage/producers and unsupported
identities bypass reuse. Cached data cannot supply analysis authority.

Parse, IR and static facts share the existing encrypted cache quota. Concurrent
same-key builds use an OS-held lease and repeat the authenticated lookup after
acquiring it; completed cached results can then serve waiting workers. The
lease uses 64 fixed shards, so hash collisions can also serialize unrelated
builds. It does not hold the artifact-generation lock while building or waiting.
Process exit releases the lease. All three reuse switches remain off by default.

`performance.admission_profile` defaults to `null`, retaining the existing input
multiplier. An explicit profile contains `evidence_sha256`,
`fixed_worker_overhead_bytes`, and up to 64 ordered `buckets`. Each bucket declares
`input_max_bytes`, `observed_peak_bytes`, `samples`, and optional `ast_nodes_max`
and `virtual_sources_max`. Matching measurements use
`ceil(observed_peak_bytes * 1.25) + fixed_worker_overhead_bytes`; unknown required
dimensions use the multiplier fallback. The evidence digest identifies externally
supplied calibration; this run does not produce or attest that calibration.
An observed child RSS exceedance raises the later estimate for that bucket and
preserves the completed result. Entry/exit samples do not establish a peak bound.
RSS feedback and the serialized native task body are independent of optional
performance observation. An observation reference travels separately in the
control envelope, so enabling a receipt does not change the task's input-size
bucket or add another serialization pass.

Available AST counts are unique native AST dictionaries with a string `type`
field, observed during the parser's existing bounded structural-seal walk.
Remote analysis accepts that count only with matching source, persisted AST,
parser backend, language hint, options and native environment. Fresh local
pre-parse work and cache hits without that observation keep the AST count
unknown. A complete, flat source map can supply the number of nonblank virtual
source candidates before expansion budgets; indexed, supplemental, ambiguous,
oversized or unbound metadata remains unknown. This observation inspects at
most 4,096 entries and a 1,024-character content prefix per entry. Unknown
dimensions use the existing fallback instead of an assumed zero.

Both `scan` and `analyze` accept `--performance-receipt`. Remote receipts bind the
collected workload, preserve separate analysis/publication/output outcomes, and
advance checkpoint generation only after durable storage succeeds.
Performance receipts distinguish `resource_reservations` from observed live worker
and queue counts, retained inline IPC bytes and sampled sealed spill bytes.
These boundary observations exclude transport framing, temporary copies and
filesystem allocation; whole-tree memory sampling remains separate. Executor
spans are parent-observed boundaries, not child CPU or wire-only transfer time.
Unobserved measurements remain unavailable.
An ordinary receipt starts the native process-tree sampler unless an external
observer is already installed. Sampler import, startup or sampling failures
leave measurements incomplete and preserve the command's result or exception.
Sampled RSS is not an OS-enforced bound or a complete lifetime peak. Fresh
execution records `cache_mode: non-resume`; it does not claim that pre-existing
caches or the operating-system cache were cold.
Local observation setup and terminal cleanup also preserve the native return
value or original exception when observation-only allocation or context hooks
fail. Native analysis runs once; an observation failure does not retry it.
The receipt is marked `incomplete_instrumentation` where recording is still
possible, and the enclosing observation context is restored where possible.
This protection also covers failures while constructing the optional collection
iterator, publication wrapper, or their observation bookkeeping.
Failed or cancelled transport cleanup retains its reservation and wakes blocked
candidates to reject further admission. A cleanup failure takes precedence over
overlapping cancellation. Only successful cleanup releases the reservation;
successful whole-run cleanup can discharge reservations retained by earlier
errors after the executor has settled every worker. The blocked-run observation
remains recorded even when that final cleanup succeeds.

`transport_observations` separately counts successfully packed input and
authenticated, successfully decoded output payloads. It records serialized
payload bytes, inline payload bytes, encrypted chunk bytes and chunk counts.
Encrypted file bytes include nonce/tag overhead; they exclude temporary copies,
filesystem allocation and process-pool IPC framing. Failed or incomplete
transfers are outside these subtotals, and these counts do not fill RSS or
concurrent resource peaks.

Cache receipts keep `protected_parse_cache.cache`, `protected_ir_cache.cache`
and `protected_static_cache.cache` as separate observed subtotals. Each records hits,
misses, bypasses, accepted reuses and evictions; unknown whole-pipeline cache
coverage is not inferred from those counts. Observed workers return validated
numeric subtotals from completed calls. Configured native isolated slots also
return validated observations when a task raises and its failure reply reaches
the parent; the task remains failed and its slot is retired. The private
observation contains no exception text, traceback, payload or result and is
consumed before the user result callback. Initializer and output-packing failures
preserve observations that reach the parent. Bounded attempt rows distinguish
references, stages, retries and terminal states; lost replies remain unknown.
Generic ProcessPool exception behavior is unchanged. Uncaptured child threads
do not contribute fabricated zeroes.

In-process analysis receipts join detector spans and pass counts/bytes to an
analyzed source through a per-run HMAC identity. The identity does not expose raw
asset IDs, URLs or content hashes and cannot be joined across runs. Retention is
bounded to 4,096 source identities and 4,096 source/component pairs; overflow
marks the observation incomplete. Child-process detail and resume-skipped assets
are not inferred from these in-process rows.

`cache.entries` is the maximum sampled retained inventory in any one
instrumented cache scope, not the sum of all caches or a simultaneous global
total. Native static contexts and protected-cache quota enumeration provide
these observations without a second inventory walk. `budget.checks` and
`budget.rejections` count executed hard-cap comparisons and refusals at the
isolated slot, worker-memory and spill/transport boundaries. Waiting for
capacity and checks that never ran are excluded. Scope-specific counts remain
available; a missing producer leaves coverage incomplete instead of supplying
a zero.

Observed calls also return a fixed-size execution summary for `pass` and
`virtual_source` counts and source-byte totals. The parent merges those rows
without repeating its asset accounting. A producer's completed scope is required
before absent terminal rows can become zero; missing, malformed or unfinished
child observations preserve known subtotals and leave coverage incomplete.
`worker_execution_observations.phases` stores child phase wall and current-thread
CPU sums separately from the parent's spans and elapsed-wall attribution. Nested
phase totals may overlap, and these are not whole-process CPU measurements.
Child capture retains no event/component detail or source labels. Instrumentation
faults discard the affected execution summary while preserving the native result
or exception. Successful and returned-failure calls use the same observation
contract; initializer, crash, timeout and transport-loss gaps remain unobserved.

`transport_write_observations` separately retains observed preparation sizes and
successfully published encrypted chunk bytes, including observations available
before failure or cancellation. Failed and uncertain publications are separate
counts. A lost worker observation remains unavailable or a known subtotal with
`complete: false`; it is not filled from reservation estimates. These cumulative
counts exclude filesystem allocation, temporary copies and process-pool framing.

### External comparison witness verification

`scripts/compare_tools.py` can validate signed execution and independent label
review statements in addition to replaying the frozen adapters and statistics:

```text
python scripts/compare_tools.py --manifest <manifest.json> --evidence <attempts.json> --artifacts <artifact-directory> --trust-policy <operator-trust.json> --attestations <signed-statements.json>
```

Both optional trust arguments are required together. The operator supplies a
`comparison-trust-policy-v1` document independently of the evidence pack. It pins
the exact manifest digest and distinct Ed25519 public keys, principal IDs and
roles. No key supplied only by an artifact is trusted. `--artifact-schemas`
prints the closed trust and statement schemas. External witnesses sign the bytes
returned by `comparison_statement_signing_bytes()`; these include a fixed domain
prefix and canonical JSON, binding the manifest, complete attempt ledger, trust
policy and label review. Lowercase hexadecimal keys and signatures are required.

Exactly one trusted execution observer attests actual execution of the complete
frozen schedule, exact tool/input/environment/flags/profile bindings, actual
staged inputs, preserved outputs and observer records, and measurement
calibration. Every reviewer named by the independent label review separately
attests the adjudicated labels and complete author/contributor role inventory.
The observer, reviewers, authors and tool/adapter contributors must satisfy the
checked role separation. These factual statements are the witnesses'
responsibility: signature verification authenticates them; it does not itself
observe the original runtime or independently establish their honesty.

Only a trusted pack with no remaining adapter, support, completeness, synthetic,
measurement or statistical blockers can use its statistical result as the final
scoped comparison status. Missing trust retains the previous descriptive result;
invalid or mismatched supplied trust is rejected. Receipts record the trust-policy
and attestation hashes and this trust boundary. Test signatures exercise this
validation path only. The command never executes a vendor tool, authorizes a new
execution, or approves a release.

The frozen resource budget applies to warmup and measured attempts. A completed
attempt above its wall-time budget or a known process-tree memory peak above its
budget blocks a claim, including when that peak was sampled incompletely.
Warmups remain excluded from statistical estimators. Missing warmup memory alone
does not add a completeness requirement; measured attempts retain their existing
sampling requirements.

### Local real-corpus diagnostics

`scripts/profile_real_corpus.py` runs one Windows diagnostic against an existing
local corpus manifest and JSON configuration. It freezes input, source,
configuration and environment hashes, creates private cache/temp directories,
and uses the owned Job boundary for the child and its descendants.

```text
python -m scripts.profile_real_corpus --corpus-manifest <manifest.json> --config <config.json> --output-dir <new-private-directory> --deadline 120 --memory-limit-mib 4096 --no-profile
```

The output directory must be new. `--deadline` accepts 1–600 seconds; its default
is 120. `--no-profile` disables cProfile while retaining diagnostic telemetry and
isolated memory sampling. A single Python sampler captures private frame
metadata at `min(90, deadline * 0.75)` seconds, bounded to 32 threads, 100 frames
per thread and 128 KiB. It does not include source lines or local variables.

Retain failed, timed-out and crashed attempts. `process_exited` and confirmed
cleanup do not establish analysis completion; inspect `analysis_complete` and
the native observation. Job committed-memory peaks are not RSS. Function timing,
output counts and matching input hashes do not establish full Report parity or
reference performance acceptance. The diagnostic does not acquire target files.

### Release evidence and fixture rollback

`scripts/validate_release.py` observes artifact identity and assembles release
evidence without changing execution defaults. It verifies wheel `RECORD` hashes
and binds packaged files to their exact `src/bundleInspector` bytes when
`--source-root` is supplied. Keep the separate distribution-manifest checks.

Use an authentic candidate wheel and a distinct authentic prior wheel with known
provenance; the current checkout does not establish a historical artifact's
identity. Prepare a private workspace directory, offline compatible dependency
wheels, and existing parent directories for new output paths. Existing evidence
is never overwritten. Replace the path and SHA256 placeholders below.

```text
<installed-python> -I -B <repo>/scripts/validate_release.py identity --wheel <candidate.whl> --source-root <repo> --output <private>/identity.json
python scripts/validate_release.py fixture-probe --output <private>/probe.py
python scripts/validate_release.py rollback --candidate-wheel <candidate.whl> --candidate-sha256 <sha256> --prior-wheel <prior.whl> --prior-sha256 <sha256> --probe-script <private>/probe.py --probe-sha256 <printed-probe-sha256> --workspace <private> --wheelhouse <offline-wheelhouse> --output <private>/rollback.json
python scripts/validate_release.py receipt --wheel <candidate.whl> --source-root <repo> --plan <private>/plan.json --identity <private>/identity.json --rollback <private>/rollback.json --output <private>/release.json
```

Run `identity` from outside the checkout in a fresh installed interpreter after
installing with `pip install --no-compile`. The observer rejects preloaded package
modules, editable/source imports, extra installed package files, and bytecode;
`-I -B` keeps the observation isolated and prevents bytecode writes. The identity
records the Python/platform, wheel/package hashes, installed `RECORD`, and import
origin. It does not establish the complete supported Python/OS matrix.

`fixture-probe` exports the native synthetic report writer/reader and prints its
SHA256. `rollback` creates separate private virtual environments and a new
synthetic cache, runs prior seed/read, candidate append/read, and prior read again,
and compares report-field digests and cache inventories. It retains separate
baseline/candidate copies and failed attempts; it never accepts a user cache.
`--timeout` is a per-process limit of 1–60 seconds, default 60. Installation uses
offline wheels and Python audit guards; this is not an OS sandbox. Readability
of candidate-created reports by prior code remains explicitly `NOT_RUN`.

`plan.json` is a closed `ReleasePlan/v2` object with `schema`, `candidate_sha256`,
`package_sha256`, `configurations`, `gates`, `performance_metrics`,
`migration_procedure`, and `rollback_procedure`. Version 1 plans are rejected
because their global configuration digest and feature labels were unbound.
Historical version 1 receipts remain historical evidence; they are not rewritten.

Each configuration has a unique `id`, `resolved_config` and `runtime_receipt`
path/hash references, `semantic_config_sha256`, `configured_features`, and
`activated_features`. Supply the complete `Config.to_dict()` snapshot actually
used by the run, including defaults. Sparse input configuration and the stored
report configuration are not substitutes. The validator compares canonical
resolved JSON with the declared digest and the runtime receipt's
`metadata.config_fingerprint`. It also validates the complete snapshot with the
native Config schema and rejects coercion or inserted defaults. The schema's
project module bytes must match the candidate wheel; configured paths are not
opened or created. Canonical serialized Path strings from either Windows or POSIX
are preserved across hosts. Runtime receipt hashes must be distinct across
configurations. Configuration values are not copied into the assembled receipt.

`metadata.engine_revision` must match the native analysis-engine fingerprint
computed from the candidate wheel's verified Python payload, including when the
runtime receipt is incomplete. This digest is distinct from the wheel hash and
the installed-distribution inventory fingerprint. Only `receipt` loads the
matching local native schema; `identity` and `rollback` retain their standalone
observer behavior. These checks establish consistency of supplied evidence,
not proof that the stated execution occurred.

Configured features are derived from the snapshot. Observed activation is
separate: a complete runtime receipt can establish isolated execution through
worker and executor observations, and protected parse/IR/static cache use through
positive native hit/miss/reuse subtotals. Incomplete telemetry leaves activation
`UNKNOWN`. A package, worker limit, checkpoint interval or admission-profile flag
alone cannot prove that feature ran; these have no accepted activation producer.
Requested `activated_features` must match the observed active set exactly.

Use the candidate identity's wheel and package hashes. Each gate has `gate`,
`status`, and `evidence` entries containing relative `path`, `sha256`, and required
`configuration_id`; `null` explicitly marks configuration-independent evidence.
Evidence paths resolve beneath the plan directory. Metrics contain `metric`,
numeric `value`, `unit`, `evidence_sha256`, and `configuration_id`, bound to the
same hash/configuration pair in the final gate evidence after any `--identity`
or `--rollback` replacement. Evidence removed by replacement cannot support a
metric unless another final gate retains it. Supplied observations use `null`
configuration bindings. Their candidate version, wheel/RECORD/package hashes,
and package file count must match the verified wheel. Installed identity also
requires source binding `PASS`; rollback's own `PASS` or `NOT_RUN` source binding
is independent of the source check performed during receipt assembly.
Procedure entries remain path/hash
references or `null`. Configuration binding is a consistency check over supplied
runtime evidence, not authentication of execution provenance. The module's
`REQUIRED_GATES` names and API docstrings define the accepted contract.

`--identity` and `--rollback` are optional for `receipt`; absent gates remain
`NOT_RUN`. Supplied successful observations and external PASS declarations remain
`UNAPPROVED` pending review, and unmet criteria are retained. A successfully written
release receipt therefore returns exit 1 with `UNAPPROVED`; an observed identity
or rollback PASS returns 0. Fixture success does not approve quality, performance,
Linux-native acceptance, release publication, or a default transition.

## Scope

| Field | Default | Meaning and validation |
|---|---|---|
| `allowed_domains` | `[]` | Allowed domain patterns |
| `denied_domains` | `[]` | Denied domain patterns |
| `include_subdomains` | `true` | Add `*.domain` when a seed domain is registered |
| `allowed_paths` | `[]` | Allowed path patterns |
| `denied_paths` | `[]` | Denied path patterns |
| `third_party_policy` | `tag_only` | `analyze`, `skip`, or `tag_only` |
| `cdn_patterns` | 16 built-ins | Known CDN patterns used by first/third-party classification |

Each of `allowed_domains`, `denied_domains`, and `cdn_patterns` accepts at
most 100 entries. Every entry must be a non-empty string of at most 256
characters and may contain at most two `*` characters.

The scope is the only destination limit. No destination is refused for its IP
address or host name: loopback, private (RFC1918/CGNAT/ULA), link-local and
cloud-metadata hosts are requested whenever the scope admits them, and only
`http`/`https` URLs with a host are requested. `tag_only` and `analyze` admit
every host a page references; use `allowed_domains` with `skip`, or
`denied_domains`, to keep a scan away from internal hosts it can reach.

## Auth

| Field | Default | Meaning and validation |
|---|---|---|
| `cookies` | `{}` | Cookie `{name: value}` map; names must be non-empty |
| `headers` | `{}` | Additional request headers |
| `bearer_token` | `null` | Emits `Authorization: Bearer ...` |
| `basic_auth` | `null` | `(user, password)` tuple used for HTTP Basic auth |
| `per_origin` | `{}` | Credentials bound to one origin each, keyed by `scheme://host[:port]`; at most 256 entries |
| `share_across_targets` | `false` | Send the fields above to every target of a multi-target run |

Cookie and header names must be non-empty. Cookie/header names and values,
bearer tokens, and both basic-auth components reject CR, LF, and NUL. `Host`,
`Content-Length`, and `Transfer-Encoding` are transport-controlled and cannot
be configured as headers.

A cookie name or value cannot contain `;`, which separates cookies: a
`cookies` entry such as `session: "a; csrftoken=b"` is rejected, so give each
cookie its own entry. A `Cookie` entry in `headers` is read as cookies: its
`name=value` pairs join `cookies` (an explicit `cookies` entry wins for the
same name), and the one `Cookie` header each request carries is built from
the result rather than copied verbatim. The same holds for a `per_origin`
entry and a targets-file `auth` block.

### Credentials for several targets

The fields above describe one site. A run that collects several authenticated
sites keeps their credentials apart, because one session is normally valid for
one site and sending it elsewhere hands each target the others' session.

`per_origin` binds a credential set to one exact origin. The key is normalized,
so `HTTPS://App.Example.test:443` and `https://app.example.test` are the same
entry and a duplicate is rejected. A request is sent the entry for its own
origin and nothing else: an entry is never merged with the fields above,
because merging is how one site's header reaches another. A redirect to a
different host, scheme or port is a different origin and receives no
credentials.

```yaml
auth:
  per_origin:
    https://app.example.test:
      cookies: {session: ...}
    https://admin.other.test:
      bearer_token: ...
```

A targets file (`scan --targets-file`) can give each target its own `auth`
block (`headers`, `cookies`, `cookies_file`, `bearer_token`, `basic_auth`). In
that target's sub-job the block becomes the `per_origin` entry of each of the
target's entry origins and replaces a configured entry for the same origin. A
`cookies_file` (relative to the targets file) contributes the cookies recorded
for that origin's host, and every cookie of a file that records no host (a
`Cookie:` header string); explicit `cookies` win over them. No other
target receives the block.

The fields above are used for a target origin only when the run has a single
distinct seed origin, where they are unambiguous. `--cookies-file` and
`--cookies-from` keep each cookie's recorded host, so a jar covering several
sites is attributed automatically and each target is sent only its own cookies
-- including when two sites use the same cookie name. Credentials given
directly on the command line (`--cookie`, `--header`, `--bearer-token`,
`--basic-auth`) carry no host; with several targets they cannot be attributed
and the run is refused rather than broadcast. `share_across_targets`
(`--share-credentials-across-targets`) is the explicit way to state that they
do span every target, such as a single SSO cookie, and the run's resolved
configuration records that it was used.

### Validation and storage

CLI cookie/header flags and imported credentials merge into this section.

**A serialized report contains live credential values.** The `config` section of
a JSON, SARIF or HTML report holds the cookies, bearer token, basic-auth pair
and every `per_origin` entry exactly as configured, so a report is as sensitive
as the session it was collected with; review one before sharing or uploading it.
Construction and whole-field assignment validate immediately; the
shared transport-preparation path revalidates mutable cookie/header maps for
control-character injection. Origin-bound transport filtering separately
removes `Host`, `Content-Length`, and `Transfer-Encoding` if an unsafe object or
in-place mutation bypasses the normal assignment boundary.

## Crawler

Manual HTTP redirects stop on a repeated destination or after 20 redirects. A lower configured limit still applies, except that a hop between two first-party, in-scope URLs is not counted toward it while `first_party_unbounded` is `true`. When a download stops, `download_policy_skip` records the reason and a URL with user information, query and fragment removed. On HTTP 429 or 503, static, manifest, script and source-map requests use the server's `Retry-After` delay up to 60 seconds. An absent or invalid value uses exponential backoff starting at one second. A request still throttled after `max_retries` retries is reported with `details.reason` `server_throttled` (coverage loss).

| Field | Default | Meaning and validation |
|---|---|---|
| `max_depth` | `3` | Recursive crawl depth, integer >= 0 |
| `max_pages` | `100` | Recursive page cap, integer >= 0, or `null` for no cap |
| `max_js_files` | `1000` | Downloaded-JS cap, integer >= 0, or `null` for no cap |
| `rate_limit` | `1.0` | Seconds between requests, finite and >= 0. Not applied to first-party, in-scope URLs while `first_party_unbounded` is `true` |
| `max_concurrent` | `10` | Concurrent request cap, integer >= 1 |
| `request_timeout` | `30.0` | HTTP timeout seconds, finite and >= 0 |
| `page_timeout` | `60.0` | Browser navigation timeout seconds, finite and >= 0 |
| `navigation_attempt_timeout` | `null` | Optional shared timeout seconds for each initial headless navigation attempt; finite number > 0 |
| `cleanup_timeout_s` | `null` | Optional shared asynchronous cleanup budget; finite number > 0 and <= 10 seconds |
| `max_redirects` | `10` | Redirect cap, integer >= 0. A hop between two first-party, in-scope URLs is not counted while `first_party_unbounded` is `true`; a loop or more than 20 hops still stops |
| `follow_redirects` | `true` | Follow redirects within the policy limits |
| `use_headless` | `true` | Enable the Playwright collector |
| `headless_wait_time` | `2.0` | Post-load wait seconds, finite and >= 0 |
| `explore_routes` | `true` | Explore the page's same-origin links and the client routes declared by its captured bundles to discover lazy assets |
| `max_route_exploration` | `20` | Cap on route/click exploration actions per page (link clicks, in-app route changes, route document loads), integer >= 0, or `null` for no cap. `0` disables exploration; it does not mean "no cap" |
| `route_param_placeholder` | `null` | Route exploration skips parameterized client routes (`/reports/:id`, `/users/[id]`); set one path segment (1-64 characters of `[A-Za-z0-9._~-]`, not `.` or `..`) to substitute for every parameter |
| `probe_chunk_directories` | `true` | Manifest phase also requests the conventional chunk directories (`/static/js/`, `/static/chunks/`, `/_next/static/chunks/`, `/assets/`, `/js/`, `/dist/`, `/build/static/js/`) hoping for a directory listing; `false` sends only the fixed build-manifest paths |
| `excluded_page_hosts` | `[]` | Internal: set only by a multi-target scan, for each target's sub-job, to the other targets' page hosts (`host[:port]`, the port only when it is not the scheme's default). Static and headless link following does not enter them; script loading is unaffected. A configuration file that sets it is rejected, and it is serialized into `Config.to_dict()` only when non-empty, so a single-target run's configuration and resume signature are unchanged |
| `interactive_clicking` | `false` | Click button/tab/role elements; highest-risk UI driving and off by default |
| `block_state_changing_requests` | `true` | Once route/click exploration begins, record every induced request whose method is not `GET` or `HEAD` (a browser-generated CORS preflight passes) as blocked-attempt safety telemetry and block it for the remaining page lifetime unless a low-level confirmation handler approves; WebSockets are outside this guard |
| `max_retries` | `3` | Retry count for retryable collection failures, integer >= 0 |
| `retry_delay` | `1.0` | Retry delay seconds, finite and >= 0 |
| `user_agent` | Chrome-compatible UA | Remote-scan User-Agent |
| `max_file_size` | `10485760` | Maximum JavaScript body bytes of a third-party or out-of-scope URL, and of every URL and local input file while `first_party_unbounded` is `false`; integer satisfying `0 <= max_file_size <= 67,108,864` (64 MiB). CLI `--max-asset-size` sets it in MiB. Not liftable: such a body is read into memory whole, so this bound is raised explicitly rather than removed |
| `first_party_unbounded` | `true` | Collect first-party, in-scope URLs (`ScopePolicy` allows the URL and it matches the allowed-domain patterns, which include each seed host and its subdomains) and local `analyze` input without the redirect-count, body-size and request-spacing limits; see below. `false` is CLI `--bounded-first-party` and applies every limit to every URL |

**First-party collection without limits.** While `first_party_unbounded` is
`true`, a first-party, in-scope URL is not spaced by `rate_limit`, a redirect
hop between two such URLs is not counted toward `max_redirects` or the
source-map hop limit, and its body is bounded by a 1 GiB (1,073,741,824-byte)
storage ceiling instead of `max_file_size`; a first-party source map may be
64 MiB instead of 10 MiB. A download body over 16 MiB is spooled to disk while
it is received, at most two such downloads run at a time, and a JavaScript body
over 67,108,864 bytes is stored as a chunked artifact (see the artifact
boundary below). Redirect-loop detection, the 20-hop ceiling,
`request_timeout`, `max_concurrent`, `max_js_files` (which keeps first-party
references before third-party ones), the scope, the state-change guard and the
`Retry-After` handling above still apply. An asset collected this way also
gets larger analysis budgets: 4,096 source-map sources and 256 MiB instead of
512 and 20 MiB (application sources first), the deadline ceiling
`parser.first_party_analysis_timeout_ceiling`, and four times the
`rules.base64_rescan` candidate and decoded-byte caps. A body above the storage
ceiling is not collected and is reported as `first_party_asset_storage_ceiling`
(coverage loss). What the policy let through is summarized in the
informational note `first_party_limits_bypassed` (`assets_over_default_size`,
`largest_bytes`, `redirect_hops_uncounted`, `unpaced_requests`,
`server_throttle_retries`, up to 32 sorted `unbounded_hosts` and
`unbounded_hosts_total`), which never makes a report partial. The option is
serialized into `Config.to_dict()` only when it is `false`, and a run resumed
with a different value starts a fresh analysis. Third-party and out-of-scope
URLs keep every limit. The shipped `ultra-safe.yml` and `conservative.yml`
profiles set `first_party_unbounded: false`, so their `rate_limit`, redirect and
size limits cover the target's own requests too; `standard.yml`, `fast.yml` and
`deep.yml` keep the default, so their `rate_limit` spaces only third-party and
out-of-scope requests unless `--bounded-first-party` is given.

With `navigation_attempt_timeout: null`, each navigation wait strategy retains
its own `page_timeout`; `page_timeout: 0` retains Playwright's unlimited timeout.
A configured attempt timeout gives `networkidle` and its `domcontentloaded`
fallback one shared monotonic budget. Each call also respects a positive
`page_timeout`, and each configured retry starts a fresh attempt budget after
the existing retry delay. A timed-out `networkidle` wait can reuse the same
document only after its request, response, and main-frame commit are observed;
the fallback then waits for that document instead of navigating again. The
budget excludes post-load waits and route exploration. JavaScript responses
already accepted during an unsuccessful attempt remain available for analysis.

`cleanup_timeout_s: null` preserves the existing derived cleanup wait. An explicit
budget is shared by final body/progress/route cleanup and context/browser/proxy/
driver closes; interrupted or unsettled cleanup carries its remaining budget
into teardown. Successful settled page cleanup resets it for subsequent pages.
Normal in-collection body waits remain unchanged. Completed body evidence and
unfinished-task tracking are retained. This bounds asynchronous waits, not OS
process termination or memory usage.

Driver startup is owned before awaiting Playwright initialization. If setup is
cancelled or fails, cleanup waits within the same budget while retaining one
disposal task. A pending start is allowed to settle before stopping the driver;
expiring the caller's wait does not cancel or repeat that stop. Incomplete or
failed disposal prevents reuse, while a fresh setup after confirmed disposal
starts a new cleanup budget. A permanently hung startup or failed stop remains
owned and incomplete; this does not guarantee process termination at event-loop
shutdown.

**Runtime references followed by the collection frontier.** Besides static
`import`/`export`/dynamic `import()` specifiers, a collected script's runtime
references are requested: webpack 5 chunk-filename functions (`X.u`, with the
public path `X.p`) and webpack 4 `jsonpScriptSrc` / inline `script.src`
assignments, evaluated statically for the chunk-table keys plus the ids of
`X.e(<id>)` calls; `new Worker`/`new SharedWorker` (string or
`new URL(x, import.meta.url)`), `navigator.serviceWorker.register`,
`importScripts(...)`; Vite `__vite__mapDeps` / `__vite__fileDeps` /
`__vitePreload`; and the Next.js build manifest. The Next.js
`_buildManifest.js` URL is derived from the document
(`__NEXT_DATA__.buildId` or a sibling `_ssgManifest.js`, with `assetPrefix`);
the earlier fixed probes `/_buildManifest.js`, `/_ssgManifest.js` and
`/_next/static/chunks/webpack.js` were removed. Every such URL passes the same
scope, request-URL, redirect, size and rate-limit path as any download and counts
against `max_js_files`. A chunk URL whose base the bundle does not state is an
inference: at most three URLs of such a set are requested until one of them is
actually collected, which means served at one URL identity with a script body
(not empty and not an HTML document, so a fallback page that a server returns
for every path confirms nothing). Bounds (20,000 chunk ids, 16 chunk rules,
5,000 references per asset, 20,000 chunk-filename evaluations per script shared
by all of its chunk rules, resolution bases limited by work - bases times the
per-base work at most 8 x 20,000, never fewer than 8 bases, every base for a
script whose resolution costs nothing - and `max_js_files`) record
`dependency_frontier_truncated` when hit; candidates beyond `max_js_files` are
counted, not materialized, and the URL-ordered selection is unchanged; a
failure to evaluate an asset's runtime references records
`dependency_frontier_ir_failed` and its imports are still followed. A chunk
table that lists files no longer deployed produces ordinary 404 download
issues.

**Text decoding.** Collected pages and scripts are decoded with the WHATWG
Encoding Standard. An HTML page uses its byte-order mark, then the transport
`charset`, then a prescan of its first 1,024 bytes for `<meta charset>` or an
`http-equiv` content charset, then UTF-8. A classic script uses its byte-order
mark, then its HTTP `charset`, then the referring element's `charset` attribute
or the document's encoding; module scripts, `import()` targets and module
preloads are UTF-8. Labels resolve through the standard's label table
(`latin1`, `iso-8859-1` and `ascii` are windows-1252, `shift_jis` and `euc-kr`
use the standard's decoders, an unknown label is UTF-8), and invalid bytes are
replaced instead of failing the asset. `JSAsset.script_encoding` records a
non-UTF-8 script encoding and is omitted for UTF-8. Local files have no
transport or document; they keep byte-order-mark detection and otherwise UTF-8.

**Route-driven exploration.** With `use_headless` and `explore_routes`, each
loaded page contributes at most 50 candidates: its same-origin links first,
then the client routes its captured bundles declare (router records, Next.js
manifest keys), shallowest first. The root route, targets that would end the
scan's session or account and anything outside the page origin or the scope are
never candidates; a parameterized route is skipped unless
`route_param_placeholder` is set. A target ends the session when, read as words
across path segments, query names and values and the fragment (percent-decoded
and NFKC-normalized), it names a logout / sign-off / de-authentication
(`logout`, `log-out`, `logoff`, `signout`, `sign-off`, `endsession`, `revoke`,
`deauth`, `deauthenticate`, `deauthorize`), a session, authentication or token
that is ended, destroyed, terminated, killed, deleted, invalidated, cleared,
expired, closed or removed (`session/end`, `clear-session`, `auth/invalidate`,
`tokens/7/invalidate`), or an account, profile or user that is deleted,
destroyed, removed, closed, deactivated or terminated (`account/delete`,
`profile/delete`, `users/me/delete`); a target longer than 16,384 characters
counts as session-ending. The same filter refuses every redirect hop of a static
crawl request and of a headless navigation, and, while the guard below is armed,
every navigation, `fetch`/XHR and beacon the exploration induces, whatever its
method (scripts and other subresources are not judged). A candidate is opened by a link
click when the page still has a usable link, otherwise in-app
(`window.next.router.push`, or `history.pushState` plus `popstate`), and by a
document load only when the page shows no reaction. Each route action waits up
to 5 seconds for the scripts it requests. `max_route_exploration` bounds the
actions taken; `headless_route_exploration_limit` counts known routes that were
not opened and `headless_route_discovery_limit` reports candidates beyond the
50-candidate list or a truncated route scan. The state-change guard below is
armed for this exploration exactly as for link exploration. A headless scan of a
single-page application can therefore perform up to `max_route_exploration`
route actions per page even when the page has no links; `explore_routes: false`
restores link-free behavior.

**Repeated script downloads.** Playwright disables the browser HTTP cache while
request interception is active, so the collector replays, after every scope,
request-URL, redirect and state-change check, a plain script `GET` whose earlier
response the server allowed to be stored (no `no-store`, `no-cache`,
`max-age=0`, cookies or uncovered `Vary`; a freshness lifetime or validator
present). The replay key is the URL plus the `Origin` request header, the cache
holds at most 64 MiB per collector and is cleared at teardown, and `xhr`/`fetch`
responses are never replayed, so runtime evidence is unchanged. A crawled page
is loaded once, and a route already opened in the crawl is not opened again.
Replay follows HTTP cache semantics only: a server that varies a script by
cookie without `Vary`/`no-store` is replayed as a browser cache would. Opened
route keys and the replay cache are process-local, so a resumed crawl may open a
route or download a script again.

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

**Scan-browser traffic policy.** Every request policy of a headless scan (request-URL
check, scope, redirect policy, session filter, state-change guard) lives in the
context route, and Playwright continues any request it cannot attribute to a page
frame without consulting it. Browser traffic that would bypass the route is
therefore closed, independently of the mutation guard:
- Chromium runs without `SharedWorker`, `WebSocketStream`, `fetchLater`, shared
  storage, ad auctions (`runAdAuction`) and FedCM (`IdentityCredential`);
- an init script that runs before any page script - also in a frame or popup
  that page script creates synchronously - removes `RTCPeerConnection`,
  `AudioWorklet` and service-worker registration (Playwright's own block only
  replaces an instance property), and refuses `sendBeacon` / keepalive `fetch`
  started while a document or a same-origin document embedding it unloads;
- WebRTC may use proxied transports only (no STUN, no TURN over UDP, no host
  candidates: no datagram leaves for a page-chosen address), and Chromium
  resolves no name itself: the scan's SOCKS proxy resolves every destination,
  including ICE server names, and no DNS prefetch happens;
- Playwright never hands a redirect hop to the route; every redirect hop of a
  document navigation (main frame, same-process frames, popups) gets the route's
  decision - `follow_redirects` / `max_redirects`, request-URL check, scope, session
  filter - from a second request interceptor before it is sent, and a refused hop
  fails the navigation (recorded as a blocked `document` request);
- a page's WebSocket gets the request-URL and scope decisions of an HTTP request and is
  closed when refused (recorded as a blocked `websocket` request). WebSockets stay
  outside the state-change guard: an admitted socket is observed, and what the
  application sends over it is not held;
- the SOCKS proxy itself refuses, before any DNS lookup, a host outside the scope's
  domain rules (denied domains, allowed domains with `third_party_policy: skip`)
  and every connection while no context is accepting requests. Paths
  (`denied_paths`, `allowed_paths`) of a WebSocket opened by a worker, or by a page
  that drives Playwright's in-page WebSocket hook itself, and of a redirect hop of a
  subresource request (script, `fetch`, image), are outside what a proxy can see;
  such traffic still gets the host scope there.

Dedicated-worker `fetch` and `importScripts`, paint worklets, CSP reports,
prefetch / prerender, iframes, `EventSource`, XHR and dynamic `import()` reach
the route; WebTransport, PaymentRequest and DNS-prefetch / preconnect hints send
nothing through a scan browser.

## Parser

| Field | Default | Meaning and validation |
|---|---|---|
| `tolerant` | `true` | Permit tolerant/recovery parsing |
| `local_base_url` | `null` | Document URL for resolving relative references in local `analyze` results. Accepts an absolute HTTP(S) URL without user information. The CLI option `--base-url` overrides this value. Resolution runs offline. |
| `partial_on_error` | `true` | Return an explicitly incomplete recovery result when possible |
| `extract_strings` | `true` | Populate IR string literals |
| `extract_calls` | `true` | Populate IR call sites |
| `extract_imports` | `true` | Populate IR imports/dynamic imports |
| `build_call_graph` | `true` | Build call edges used by detection and correlation |
| `beautify` | `true` | Attempt safe JS beautification before parsing |
| `resolve_sourcemaps` | `true` | Resolve available inline/external source maps |
| `probe_sourcemaps` | `true` | For a first-party script without a `sourceMappingURL` directive or `SourceMap`/`X-SourceMap` response header, request `<script>.map` once; only effective while `resolve_sourcemaps` is `true` |
| `beautify_max_bytes` | `1000000` | For a positive value, use identity normalization above this byte count; `0` disables the size cap; integer >= 0 |
| `analysis_worker_timeout` | `150.0` | Base per-asset process-worker deadline in seconds; finite and in `[0.1, 600]` |
| `analysis_worker_timeout_per_mib` | `600.0` | Size allowance in seconds per MiB of asset input added to the base deadline; finite and in `[0, 600]`; `0` keeps a flat deadline. Omitted from the resolved configuration at its default |
| `first_party_analysis_timeout_ceiling` | `1800.0` | Upper bound in seconds of the deadline of a first-party asset collected under `crawler.first_party_unbounded`; finite and in `[30, 7200]`. Omitted from the resolved configuration at its default |

**Per-asset work deadline.** Isolated execution and the legacy process pool analyze one asset
inside a window: the effective deadline is
`max(base, min(600, base + per_mib x size_in_MiB, 4 x base))` (base = `analysis_worker_timeout`,
per_mib = `analysis_worker_timeout_per_mib`); it never exceeds 600 s or four times the base. It
stops work that hangs: minified code takes 75 to 100 s per MiB on a fast desktop CPU. The
size counts the script. Each original source of its source map that analysis covers as a virtual
source (its nonblank `sourcesContent`, within the 512-source / 20 MiB limit per asset, or 4,096 sources /
256 MiB with application sources first for a first-party asset collected under
`crawler.first_party_unbounded`) is a work item
of its own, with the same rule applied to that source's size, run before the scripts on any
worker; the script's item merges their results in the same order, so its findings do not change.
At most 4096 sources (256 MiB) per analyze stage become their own items; the script's item
analyzes any others itself and its size counts them. The window starts
when the worker begins the asset: the start-up of a fresh legacy pool (spawn, import, worker
initializer) is not charged to it, and an asset whose worker has not started yet waits at most
`performance.worker_start_timeout_s` beyond its window. A source whose own window ends is reported
like a source the script's deadline left unanalyzed (one `virtual_source` / `analysis_deadline`
event with `skipped_sources`); the results of the others are checkpointed as they arrive, so a
resumed job does not analyze a finished source again. The analysis sees the same window. No rule starts after 75 % of it (the remaining 25 %, at least 3 s
and at most 60 s, is kept for the rules already running, annotation and the result transfer); the
endpoint provenance walk stops 15 % earlier through its work-bound path; file-level metadata
annotation stops at 95 %. The worker then returns everything that completed: each rule that did
not complete is named in a non-retryable `rule_analysis_incomplete` issue (reason
`analysis_deadline`, coverage loss) and the asset counts as analyzed, so a resumed job does not
repeat it. Only a worker that has not returned by the effective deadline is stopped
(`asset_analysis_timeout`, retryable, nothing returned). To analyze such an asset completely,
raise `analysis_worker_timeout` or `analysis_worker_timeout_per_mib` (a different configuration
starts a fresh analysis). For a first-party asset collected under `crawler.first_party_unbounded`
the 600 s and `4 x base` terms do not apply: its deadline is
`max(effective deadline, min(first_party_analysis_timeout_ceiling, base + per_mib x size_in_MiB))`. Local `analyze` without isolated execution has no deadline.

All four IR extraction flags are active. Disabling one removes that data from
the IR and can reduce detector/correlator coverage.

Normalization is conditional, not a promise that every asset is rewritten.
It retains the raw content-hash artifact and uses identity normalization when beautifying
is disabled, the size cap is exceeded, TypeScript/JSX markers make
`jsbeautifier` unsafe, beautification fails, or normalized output does not
preserve the raw static-literal multiset. Accepted beautification carries a
line mapping back to raw evidence. Source-map resolution enriches original
locations separately and can itself be incomplete.

**Source-map discovery order.** A `sourceMappingURL` directive in the script
body wins. Without one, a `SourceMap` response header (or its deprecated
`X-SourceMap` spelling) of a downloaded or browser-captured script links the
map; only a bounded, whitespace-free relative or `http(s)` reference is
accepted, and the header is kept with the asset so it also survives resume.
Without either, and only when both `resolve_sourcemaps` and `probe_sourcemaps`
are `true`, the conventional sibling `<script path>.map` is requested once. The
probe applies only to first-party `.js`/`.mjs`/`.cjs` scripts that this job
fetched over HTTP with status 200, never to inline scripts, and a directory with
8 probe misses and no hit is not probed again for the rest of the job (every
dependency-frontier round shares that budget, and `--resume` continues it). A
probe miss is recorded as a `not_found` source-map diagnostic, never as a
completeness issue.
Probes and header-linked maps use the same scope, request-URL, redirect, size and
rate-limit path as other downloads, and the map feeds the same bounded
virtual-source analysis in legacy and isolated execution. Every map request
(directive, header or probe) follows `crawler.follow_redirects` and
`max_redirects`, never more than 5 counted hops (a hop between two first-party, in-scope URLs is
not counted while `crawler.first_party_unbounded` is `true`), and checks every hop for scope and
request-URL validity; a redirect that is not followed or exceeds the limit is the source-map
failure `redirect_not_followed` or `redirect_limit`. Map JSON is first
decoded strictly; only if that fails, a leading BOM or the `)]}'` guard line
that the source-map specification tells consumers to skip is removed and raw
control characters inside strings are accepted (`json.loads(strict=False)`).
Anything else remains `malformed_sourcemap`.

`route_param_placeholder`, `probe_chunk_directories` and `probe_sourcemaps` (and likewise
`crawler.first_party_unbounded` and `parser.first_party_analysis_timeout_ceiling`) are
serialized into `Config.to_dict()` only when they differ from their defaults, so
the default configuration document, resume and performance fingerprints and the
parse-cache identity are unchanged by their introduction. Release-evidence
plans admit the three keys as optional resolved settings; an explicitly supplied
default value is still rejected there because the native serializer omits it.
The shipped `ultra-safe.yml` and `conservative.yml` profiles set
`probe_chunk_directories: false` and `probe_sourcemaps: false`; `standard.yml`,
`deep.yml` and `fast.yml` keep the defaults (`fast.yml` and the two
conservative profiles already disable `resolve_sourcemaps`, so they send no
`.map` probes).

An explicit JavaScript/JSX/TypeScript/TSX `language_hint` selects the matching
required Tree-sitter grammar first. Optional Node.js/Acorn is an opt-in ESTree
path for unhinted input; Esprima and lexical parsing are legacy/recovery
paths. Parser backend, completeness, capability gaps, and truncation reasons
are recorded instead of presenting recovery as a complete structural parse. A
`javascript` or `jsx` hint whose Tree-sitter tree has a syntax error falls back
to the unhinted chain and uses its result only when it is complete (analysis
note `hinted_syntax_fallback`; under a work deadline the attempt may use half of
the time left before the soft instant, and a cut keeps the hinted partial with
`hinted_syntax_fallback_cut`). A partial parse is still
analyzed, and the flag, route and taint detectors replay on the runs of
statements that did parse (tag `partial-parse`).

## Rules

`rules.base64_rescan` controls static inspection of base64 text carriers in the string literals of every analyzed script — remote or local, first- or third-party — after the script's own rules ran. A carrier that decodes to strict UTF-8 text is analyzed again by the same rules, custom rules included: a payload that parses as a JavaScript program as code, JSON and plain text as data. A literal that the code itself decodes with `atob`/`Buffer.from` is left to that static decoding, unless the decoded text reaches `eval`. The child finding's evidence coordinates identify the parent literal, and `metadata.decoded_payload` records the decoding. Child credential diagnostics contain an occurrence identifier and the decoded content digest. A cap or failure is a `rule_analysis_incomplete` issue of component `base64_rescan` (reasons `base64_rescan_candidate_cap`, `base64_rescan_decoded_bytes_cap`, `base64_rescan_literal_too_large`, `base64_rescan_code_payload_cap`, `base64_rescan_depth_limit`, `base64_rescan_deadline`, `base64_rescan_parse_failed`, `base64_rescan_failed`; coverage loss).

| Option | Default | Meaning |
|---|---:|---|
| `enabled` | `true` | Inspect encoded text literals |
| `min_length` | 16 | Minimum candidate length in characters |
| `max_depth` | 2 | Number of decode layers, from 0 to 3 |
| `include_embedded_runs` | `true` | Inspect encoded segments within longer strings |
| `include_svg_data_uri` | `false` | Admit SVG text data URIs |
| `max_candidates_per_asset` | 20,000 | Candidate budget, multiplied by four for a first-party asset while `crawler.first_party_unbounded` is `true` |
| `max_decoded_bytes_per_asset` | 33,554,432 | Total byte budget, multiplied by four for a first-party asset while `crawler.first_party_unbounded` is `true` |
| `max_code_payloads_per_asset` | 64 | Maximum decoded programs analyzed per asset |
| `max_literal_bytes` | 8,388,608 | Maximum size of an encoded input |

| Field | Default | Meaning and validation |
|---|---|---|
| `base64_rescan` | Defaults above | Settings for static inspection of encoded text in every analyzed script |
| `enabled_categories` | all 8 categories | `endpoint`, `secret`, `config`, `domain`, `flag`, `debug`, `sink`, `upload`; normalized, deduplicated, unknown values rejected |
| `custom_rules_file` | `null` | JSON/YAML file, rule directory, or ruleset `meta.yml` path |
| `min_confidence` | `low` | `low`, `medium`, or `high`; normalized and validated. Findings below it are not reported, but never silently: each file whose findings it removes records one analysis note (issue `rule_analysis_incomplete`, component `rule_engine`, reason `confidence_threshold_filtered`, not coverage loss) with `filtered_count` and the counts per rule, category and lane (`lane_a` requests, `lane_b` request-site candidates, `lane_c` literal clues including `graphql_document`, `other`). JSON completeness issues, the CLI summary (`Threshold` row) and the dashboard coverage section show it. The note is informational: no status counts it (`completeness.status`, `is_complete`, the public and privileged MCP completeness, SARIF `executionSuccessful`, per-asset statuses, `--resume` reuse of a stored report), so a run whose only issue is the note is `complete`. A finding the partial-parse replay recovers and the threshold removes is counted in the same note. Lane-B candidates are LOW, so `medium` and `high` hide them; a hidden candidate's path literal keeps its own `api_path` clue. `graphql_document` clues are LOW as well and are counted in `lane_c` when hidden |
| `mask_secrets` | `false` | Legacy compatibility option; ignored. All outputs preserve original values, even when this is `true`; `true` produces the legacy-masking warning below |
| `secret_visible_chars` | `4` | Legacy compatibility option, integer in `[0, 1024]`; no effect on output; a value other than `4` produces the legacy-masking warning below |
| `entropy_threshold` | `3.5` | Generic-secret entropy threshold, finite and >= 0 |
| `extract_headers` | `true` | Extract request headers in endpoint detection |
| `extract_parameters` | `true` | Extract request parameters in endpoint detection |
| `client_side_gating_enabled` | `true` | Detect client-side access-control gating on positive HTTP and `websocket_url` network requests; route/import/GraphQL/`ws_message` inventory alone does not qualify |
| `client_side_gating_severity` | `medium` | Severity floor for gated positive network requests; `info`, `low`, `medium`, `high`, or `critical`, normalized and validated. High-confidence role/permission/entitlement guards are promoted to at least `high` |
| `dormant_endpoint_detection_enabled` | `true` | Only a complete response-observed runtime baseline may mark unobserved static endpoints dormant. A partial baseline may annotate observed positives but never dormant negatives; without collection the dashboard reports `not_measured` |
| `runtime_endpoint_surfacing_enabled` | `true` | Surface first-party HTTP/WebSocket calls with observed responses that static analysis missed; scan-only. Attempted, blocked, or merely dispatched requests do not qualify |

Masking has been removed from analysis, custom-rule fields, report/checkpoint storage, artifact
metadata, JSON/HTML/SARIF, CLI display, generated request examples, and public/privileged MCP.
Credentials, headers, query values, available body literals, and local paths remain unchanged within
the existing field and output limits. `mask_secrets` and `secret_visible_chars` remain accepted for
configuration compatibility and do not change output. `masked_value` is a legacy alias; new clients
should read `extracted_value`. Already overwritten values in older masked reports cannot be recovered
by changing an option: reanalysis of the original source is required.

**Legacy-masking warning.** When `rules.mask_secrets: true`, a non-default
`rules.secret_visible_chars`, or a custom-rule `extract.fields.<name>.mask`
setting (evidenced on the findings it produced) is present, the report carries
one warning and the console prints it, also under `--quiet`:
`Legacy masking options are no longer supported and were ignored (<options>):
reports contain original values; do not upload SARIF/JSON/HTML to shared systems
without review`. The warning appears in JSON `warnings`, in SARIF
`toolExecutionNotifications`, in the dashboard warnings table, in stored reports
and in renders of them, including persisted isolated (journal) reports. It is
idempotent: a re-render replaces it instead of adding a second entry. The
options still have no masking effect. A `JSONReporter`, `SARIFReporter` or
`DashboardReporter` constructed directly with a truthy `mask_secrets` or a
`secret_visible_chars` other than `4` emits one Python warning
`LegacyMaskingOptionWarning` (a `UserWarning` subclass in
`bundleInspector.core.report_finalizer`) with the same text; its output is
unchanged, and the CLI does not print it a second time.

**Original values in every output.** Without any of these options the same
holds: JSON, SARIF, HTML, stored reports and MCP projections contain original
credential, header, query and body values. Review a report before uploading it
to a shared system (GitHub Code Scanning, ticketing, chat or a shared drive);
SARIF repeats a credential value in several result fields.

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
`encoded-source`. Public and privileged MCP preserve selected original values, including
encoded credential subjects and decoded plaintext used as request URLs. Internal evidence
witnesses and reconstruction recipes remain outside the typed projections. The reproduced
locally shadowed `location` case now abstains. Canonical flag-key classification retains the 25
genuine flag findings without secret-category duplicates.

Route definitions use `client_route`, including bounded unused TypeScript enums, static catalogs,
transpiled enums, framework manifests and supported aliases. `route_path` and legacy `chunk_route`
remain location clues; `nextjs_page` is a module reference. They do not receive route-definition
summaries.
It preserves route `?/#` identity and reports `execution_state=not_assessed`; inventory is not
reachability or request evidence. Route/import/GraphQL/`ws_message` findings stay out of HTTP replay,
API-map, download, static/runtime, and taint projections absent a separate positive request.
`websocket_url` remains a positive network request for network secret proximity and access-control
gating, but is not replayable HTTP. Dynamic/encrypted/unsupported transforms, runtime-only values,
and typed parser/evaluator/route cap losses remain residuals. These bounded results are not a
universal zero-FP/FN claim.

Privileged analysis-v9 represents each route with a closed `RouteInventorySummary` containing only
`path`, `kind`, and `execution_state`. `kind` is exactly one of `framework_declaration`,
`static_catalog`, `static_enum`, `next_file`, `route_pattern`, or `chunk_inference`; the last two
are reserved legacy vocabulary, not emitted for generic path clues. The only
execution state is `not_assessed`. Route loss uses one of eight typed reason codes with its exact
bounded counters: `route_ast_node_budget_exhausted`, `route_catalog_depth_exhausted`,
`route_catalog_item_budget_exhausted`, `route_collection_depth_exhausted`,
`route_finding_budget_exhausted`, `route_static_resolution_budget_exhausted`,
`route_static_resolution_depth_exhausted`, or `route_static_value_length_exhausted`.

Both HTML JSON islands preserve original values. Rendering uses an isolated report copy and
HTML/JSON escaping; legacy mask options do not alter either island.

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
triage and `--fail-on` use effective severity; `--fail-on-tier {P0,P1,P2}` gates
on the effective risk tier instead (exit code 2), and either gate can fail a run
when both are given. Wordlists independently admit eligible
replayable-HTTP and client-route path inventory; the `api_map.json` route tree admits replayable HTTP only, and `--api-map` writes `request_site_candidate` rows to a separate `api_map_unverified.json` and a separately headed `UNVERIFIED REQUEST SITES` section of `api_map.txt`. HTML and SARIF use their fixed schemas;
asset analysis-input bytes, which may be an accepted normalized derivative,
are available only through JSON with `include_raw_content: true`.

An explicit CLI `-o/--output` path wins over `output_file`; `output_dir` is
used for the generated default name when neither explicit path is present.

## Server Information

A remote scan reads the responses it receives anyway and names the CDN, web server, language,
framework, CMS and services behind them. This adds no request. The result is `server_info` in the
report, one line in the console summary, and `run.properties.bundleInspector.serverInfo` in SARIF.
It never creates or changes a finding, a severity or the exit code.

| Field | Default | Meaning and validation |
|---|---|---|
| `enabled` | `true` | Collect server information (`--server-info` / `--no-server-info`) |
| `probes` | `[]` | Groups of extra requests, in this order: `icon`, `notfound`, `range`, `tls`, `methods`, `rawhttp`, `h2`, `tls_anomaly`, `confirm`, `graphql`, `waf`, `dns`, `origin`. Empty means none; the order and duplicates in the file do not matter. Name groups only for systems you are authorized to test |
| `max_requests_per_origin` | `40` | Most requests all groups together may send to one origin, integer in `[1, 64]` |
| `max_origins` | `10` | Most origins that are probed in one scan, integer in `[1, 64]` |
| `probe_interval_s` | `1.0` | Pause between two probe requests to one origin, in `[0.5, 60]` seconds |
| `probe_timeout_s` | `10.0` | Limit of one probe request, greater than `0` and at most `60` seconds |
| `probe_deadline_s` | `300.0` | Limit of all probes of a scan, greater than `0` and at most `3600` seconds |
| `doh_resolver` | `cloudflare` | DNS-over-HTTPS service of the `dns` group: `cloudflare` or `google`. It learns the scanned names |
| `min_level` | `low` | `low`, `medium` or `high`; a weaker product is left out of the report, its evidence stays |

On the command line `--server-probes` accepts the group names separated by commas, or one of
`none`, `basic` (`icon` to `tls`), `extended` (`icon` to `confirm`) and `all`.
`--server-probe-budget` sets `max_requests_per_origin`. The options win over a configuration file.
`analyze` reads local files only, so it has no server information and ignores this section.

Each product has a level. `confirmed` (shown as "strong evidence") needs two independent kinds of
evidence that agree, one of them behaviour or an outside source, and no serious competitor. `high`
needs two kinds. A name that only the server itself states stays at `medium` at most, and at `low`
when its behaviour contradicts the name. `score_per_mille` orders the products; it is not a
probability. A version is an interval with a `basis`: `declared` is what a banner says, and a
distribution may have patched that version without changing it.

Values are kept as observed only where a signature needs the text, such as `Server`. Cookies,
identifiers and unknown headers are recorded by name or by the shape of the value. Internal addresses
are replaced by `<internal-ip>`. If something could not be collected or kept, `state` is `partial` and
the note `server_info_incomplete` names the reason; analysis coverage does not change.

## Persistent Storage and MCP Contract

The optional AST cache accepts serialized trees up to its 64 MiB plaintext limit. A larger tree produces the informational note `ast_persistence_skipped_large`. Analysis can still use the parsed tree in memory. A resume that needs the tree rebuilds it from the source.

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
  allowlisted DTOs with original values and opaque public identifiers, not raw cache IDs, complete ASTs, unrestricted source payloads, or private diagnostics.
  Credentials and paths present in selected fields are retained.
- The current worktree selects an unreleased public-v6 payload contract while
  keeping that three-tool/one-resource surface unchanged. Every direct DTO uses
  numeric `schema_version: 6`. Finding DTOs expose effective `severity`,
  `risk_tier`, and `risk_score` for operations, plus `raw_severity`,
  `raw_risk_tier`, `raw_risk_score`, and exact `is_noise`, `confirmed`, and
  `likely_false_positive` booleans for audit. They also expose exact
  `meaning` with evidence kind, basis, execution state, unverified impact, limitations and
  bounded credential-use roles. Legacy `confirmed` describes static flow only. They expose
  `tags_total`/`tags_truncated`; report headers carry closed runtime-observation
  state/reason/HTTP(S)-only request count and raw-free correlation-quality counters. Runtime count
  is `null` only when observation is unavailable, zero when it was not collected, and otherwise a
  strict nonnegative integer. Correlation counters are all `null` only when unavailable; other
  states require every counter and the closed arithmetic invariants. Runtime/correlation/tag
  count and cardinality fields used by public-v6/analysis-v9 are strict nonnegative I-JSON
  integers capped at `9,007,199,254,740,991`; boolean/coercible/oversized/non-finite inputs fail
  rather than lose precision. Public completeness retains stable
  allowlisted issue/reason codes plus closed event/failure,
  discovered/retained/dropped, resumable-frontier, HTTP-status, and
  exact/lower-bound/unknown graph-loss telemetry.
- Public-v6 is a separately versioned breaking migration, not byte or semantic
  compatibility with earlier versions. There is no older-version selector, negotiation, fallback, or
  dual serve; pre-v6 cursors must restart pagination. FastMCP continues to
  advertise a generic object `outputSchema` with `additionalProperties: true`,
  so consumers discriminate the direct payload by `schema_version`.
- New signed job/report cursor payloads carry numeric `schema_version: 6` and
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
- Public and privileged selected URI/text fields preserve original path spellings,
  userinfo, query values, and fragments. Opaque object references continue to provide joins.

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
- Candidate construction early-aborts deterministic encoded-material work that cannot fit the logical budgets. This is not a
  64 MiB process RSS guarantee and excludes an already-loaded Pydantic
  `Report`, repository job-ID list, Python/container overhead, and the combined
  cache + candidate + concurrent in-flight footprint.
- Public projection no longer builds a secret matcher or honors old display masks.
  It exposes the original value through `extracted_value` and the legacy `masked_value` alias.
  Values remain bounded to 300 characters with `value_truncated`; URLs retain userinfo, paths,
  query values, and fragments under their existing length limits.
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

Five stored top-level key domains protect different state and are not interchangeable;
never copy one domain's key into another.

| Key domain | Location and protected state | Loss, replacement, and migration effect |
|---|---|---|
| Checkpoint | Per job, `<cache_dir>/<job>/.checkpoint-key`; AES-GCM authenticates and encrypts the `BICP1` `checkpoint.json` envelope | Back up the key with that job. A missing, wrong, malformed, or replaced key makes the sealed checkpoint unusable. Legacy plaintext checkpoints are rejected unchanged and do not cause key creation; resume must start from fresh analysis state, whose next checkpoint write creates a new sealed envelope. |
| Artifact | Per artifact root, `.artifact-key`; AES-GCM with path-name AAD authenticates and encrypts `BIC1` JS/AST/source-map payloads only. Metadata is not `BIC1`-encrypted or authenticated | Back up the complete artifact root and key together. On writable store initialization, legacy plaintext entries in the three encrypted namespaces are first bounded and validated against their content/path contract, then atomically sealed in place before reuse. A wrong or lost key prevents existing sealed payloads from being opened; do not replace it without an offline migration. |
| Report commit | Per job, `<cache_dir>/<job>/.report-head-key`; HMAC authenticates exact-report and latest-report HEAD sidecars that bind report ID, sequence, commit nonce, byte length, and SHA-256 | Back up the key with the job. A current write commits payload, exact HEAD, then latest HEAD under one report transaction lock. Reads authenticate HEADs, enforce a 64 MiB pre-parse payload bound, and verify size/digest/identity. If either HEAD remains, a missing, wrong, or replaced key fails hard; restore the exact key. Never manufacture a replacement or delete an orphaned HEAD to force legacy fallback. Genuine sidecar-free legacy reports remain a bounded compatibility format but have no authenticated generation. |
| Public projection | Cache root, `<cache_dir>/.public-view-key`; derives public opaque IDs and keyed principal-scoped revisions, and signs public MCP cursors | This key does not encrypt reports. Offline replacement changes opaque job/report/finding IDs and lowercase 64-hex report/job-list revisions, and invalidates every existing public cursor. Back it up with the cache whenever stable joins or in-flight pagination must survive a move. |
| Privileged startup | Separately supplied `--config-key` file, outside the cache by default; authenticates the startup envelope and derives the projector, source-anchor, disclosure-ledger, audit-journal, and collaboration keys | The privileged server never substitutes another cache key. Replacement changes privileged opaque IDs and makes existing sealed privileged sidecars unreadable. Preserve the old key and state until an explicit offline migration has completed; deleting and recreating it is not rotation. |

Artifact metadata passes the inert `redact_tree` compatibility projection and is
structurally validated plaintext JSON with original values, so it has neither encryption
confidentiality nor authenticated integrity. Writable payload and metadata access shares the
per-root `.artifact-key` generation lease for namespace serialization. Metadata reads use an 8 MiB
(8,388,608-byte) bound plus model validation, and writes use the same symmetric read/write
admission; metadata is excluded from encrypted-entry migration/preflight, including missing-key
preflight. The exact limit is accepted; `+1` raises `ValueError` before any target write.
Keep the entire artifact root inside the private local trust boundary.

**Artifact recovery and lease boundary.** JS/canonical-AST/source-map plaintext writes and reads are
symmetric at 67,108,864 bytes; sealed readers allow that exact size plus the 32-byte `BIC1` envelope
overhead. The exact limit is accepted, while `+1` raises `ValueError` with no target. A
first-party JavaScript body collected under `crawler.first_party_unbounded` that exceeds this
limit is stored instead as a chunked artifact of independently authenticated 8 MiB chunks, up to
the 1,073,741,824-byte storage ceiling; its manifest binds every chunk to its index and the
artifact name, so no chunk can be moved, dropped or reused. A missing key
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
a serialization/storage failure remains unacknowledged, keeps the sealed checkpoint and the durable
generation (the next write reuses its number), and becomes the non-retryable analysis note
`checkpoint_persistence_failed` (one per stage, `details.reason` `size_limit` or `store_error`,
`details.error_type`) while the run continues on its in-memory state and reports every finding.
`AtomicCommitError` and `UnsafePathError` from the store and cancellation still end the run. If the
terminal checkpoint cannot be stored, the report is returned presentation-only and unpublished
(`report_persistence_failed`), because publication never passes an unstored terminal checkpoint.
Ordinary item failures reach a fresh terminal snapshot, while hard process death
does not force a checkpoint flush and the non-durable suffix is replayed. This is only an
`O(N log N)` serialization-work upper bound, not a speedup, an `O(N)` guarantee, or an
unlimited-scale claim.

Current checkpoint schema v2 stores captured/inline bodies in the authenticated content-addressed
artifact store and serializes only a closed `JSReferenceBodyRef v1` `body_ref` descriptor.
Checkpoint schema v1 remains readable with raw `captured_content` or `inline_content`; v1 rejects a
descriptor and v2 rejects either raw-body field. The body plaintext limit, complete authenticated
checkpoint envelope limit, and complete serialized persisted report limit are three independent
64 MiB (67,108,864-byte) admissions. A first-party body collected under
`crawler.first_party_unbounded` above the body plaintext limit is stored as a chunked artifact
(see the artifact recovery boundary) and its `body_ref` records that size; the other two
admissions are unchanged.

Body externalization closes only body-driven checkpoint overflow. Findings, provenance, line maps,
stage state, completeness, and the whole report remain materialized; parsed source maps are stored
once each as encrypted, digest-bound artifacts and referenced from legacy and isolated checkpoints
(a map that cannot be stored as an artifact stays inline), and resume verifies each referenced map
before normalization or replays that asset's normalization.
A non-body checkpoint over the envelope limit is not stored (`checkpoint_persistence_failed`, reason
`size_limit`; the run continues), and a report over the persisted-report limit is presentation-only
(`report_persistence_failed`); there is no sharding, silent truncation, or arbitrary-scale guarantee. The former 4,096-finding masking-authority
admission no longer controls source access; disclosure remains constrained by its grants and budgets.
A 4,097-finding report remains valid when its complete serialized envelope fits.

Final report serialization/storage failure produces a partial presentation-only output with
retryable `report_persistence_failed`, no dashboard/MCP join references, and no new canonical/exact
report. The prior authenticated report payload, exact/latest HEADs, report key state, membership,
and latest selection remain unchanged.

`BICP1` protects checkpoints and `BIC1` protects JS/AST/source-map payloads at rest.
Report HEAD authentication does not encrypt report content. Encryption does not sanitize output. Artifact metadata and report JSON
retain original values in plaintext; output projections retain their field/page limits.
Encryption, authenticated report membership, grant checks, source binding, disclosure accounting,
and HTML escaping remain active.

New report commits use `_redaction_profile_version: 3` (the stored key name is retained for
compatibility) and do not generate `source_redaction_authority`. Profile-2 reports/packages remain
readable as stored; removed values are not reconstructed. Legacy `SourceRedactionAuthorityV2`
structures can still be decoded, but masking recovery is no longer a source-access prerequisite,
including generationless compatibility sources. An authorized source slice
returns the selected original bytes as UTF-8 text under its byte budget. Source availability, exact
content/generation matching, principal grants, and disclosure reservations are still required.

Canonical assets preserve discovery provenance. Public MCP and privileged analysis-v9 expose bounded
original scalar values with explicit availability/truncation. Their specialized DTOs retain their
existing field selection; this does not imply arbitrary cache or source access. The dashboard remains
one self-contained `file://` artifact; 32 MiB is telemetry only and never starts a server.

The maintained operational pipeline gate is repository-tested PASS for the same
53 committed cases after the reviewed 2026-12-28 re-freeze of its frozen profile:
2,920 adjudicated predictions
plus 437 unadjudicated findings, 3,357 total findings, shard counts 842 / 1,224 / 370 / 921,
four shards x two discovery orders, and eight local plus eight real-loopback remote
persisted reports. All 16 lanes completed in 237.97 seconds with direct/local/remote semantic
SHA-256 `9db0bf26e25626c4b81330c70fe5049e76456bb6a1b3f870c952aac3a21b89e2` (canonicalizer 5).
The re-freeze follows URLs composed from global values, numbers and known values written into
request URLs, and 40 examples of both added to a route case. A remote lane serves each shard as the
scripts of one page, so some cases also carry the `member_path_budget_exhausted` note that a
page's member-path summary adds for a global path written more than 8 times; the frozen
profile lists these page-only notes separately. The 2026-12-14 re-freeze recorded 2,870
adjudicated predictions, 3,307 total findings, shard counts 712 / 1,148 / 549 / 898, 562.54 seconds and
SHA-256 `73e86bac80796ab46253bb7081829cffc9ddce1dea87d71e5a0dcc8309a48bca`; the 2026-12-01
re-freeze recorded 2,815 adjudicated predictions, 3,252 total findings and shard counts
991 / 917 / 588 / 756.
The historical run recorded 2,765 adjudicated predictions plus 383 unadjudicated findings,
3,148 total findings, shard counts 1,228 / 780 / 537 / 603, and 16 lanes in 190.38 seconds with
SHA-256 `e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717`.
Unadjudicated findings are outside the labeled FP/FN denominator and do not support a
precision/recall percentage.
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
service has its own prepared immutable-byte weighted LRU with the
same 32-entry, 100,000-row, and 64 MiB logical ceilings as the public cache.
Authenticated HEAD checks bracket preparation; admission is atomic, semantic
revision changes stale cursors, cold restart can rebuild an unchanged snapshot
once, and the genuine HEAD-less legacy compatibility path is uncached.

Privileged selected fields preserve original values. Scalar and UTF-8 output ceilings
remain enforced, and truncation markers remain inside those ceilings. `get_source_slice.text`
contains the selected original UTF-8 text with `redacted=false`; source grants, exact content
binding, and disclosure reservations still apply. No secret-pattern matcher is constructed.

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

The public tools use the direct public-v6 DTO response shape described above. Privileged tool calls
instead return canonical-equivalent JSON text and `structuredContent` under a
closed, tool-specific `mcp-ai-1` success or `mcp-ai-error-1` error envelope;
the static capabilities resource remains a direct document. The capability
document advertises `mcp-ai-analysis-9` (analysis-v9), `passive-privileged.v9`, and
collaboration-v2 data-contract families. Analysis-v9 projects persisted parser backends, closed
correlation-quality telemetry, truthful aggregate provenance availability, and
tag cardinality/loss while filtering the complete canonical tag set. Its runtime feature exposes a
closed state/reason pair but not public-v6's `observed_request_count`; absence is not a count.
Request-contract structural header/query/body names and available literal values are retained, including
credential values. Typed `credential_slot` describes the field role without removing its value.
`RequestContractBody.raw_preview` exposes an available resolved body, bounded to 2,048 characters
with `raw_preview_truncated`. Finding summaries expose `extracted_value` and `value_truncated`.
Every material analysis claim has a typed `EvidenceRef` bound to exact analysis/projection revisions
and a scoped evidence digest, with optional finding, asset, coordinate-space, and span subjects.
It is a non-authorizing inline citation, not an access handle. Local paths and credential-like text
are preserved; wire validation still enforces structure, Unicode validity, and output limits.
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
exact projected name before the 200 combined header/query-name and 50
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
overlap-partition items. The raw reserved interval and the serialized original text are
each independently capped at 16,384 UTF-8 bytes. UTF-8 clipping sets
the slice truncation flag while coordinates and durable accounting continue
to describe the raw interval. The returned scoped digest is a
domain-separated keyed token, not a public source hash.
The returned slice `EvidenceRef` repeats the exact digest, finding, optional
asset, coordinate space, and raw byte span. Exact replay and same-key restart
preserve this subject; tampering and asset/finding tuple drift fail before
disclosure. Direct engine use without an asset retains `asset_ref=null`.
Each candidate's `max_utf8_bytes` caps both its raw interval and its
projected UTF-8 result; a merged item uses the minimum cap of every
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
