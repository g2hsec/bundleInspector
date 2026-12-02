# Windows creation-time host provider source

> Source documentation reviewed 2026-11-20. The build/test observations below retain their original environment scope and do not extend to other hosts.


`launcher.c` is a separate native Windows launcher for the optional outer
`windows-native-host` boundary. It creates an unnamed Job with
`JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`0x2200`), then
creates the Python bounded supervisor with `PROC_THREAD_ATTRIBUTE_JOB_LIST`.
Membership and the exact process creation time are checked before resuming its
initial thread. Python bootstrap, the supervisor, and its descendants therefore
enter that Job at creation. The small external native provider stays outside it.

This source was built and exercised locally on Windows 11 x64 (build 26200),
with Zig 0.17.0 and CPython 3.12.13. The tests use an independently pinned local
binary. This directory supplies neither a binary nor a production trusted
digest; installation and acceptance on other supported systems remain deployment
responsibilities.

## Build and deployment contract

The source targets 64-bit Windows 10 / Windows Server 2016 or later and the
corresponding Windows SDK. It uses Kernel32, Advapi32, and BCrypt. The following
Zig C cross-toolchain command was validated on the local Windows x64 host:

```powershell
& 'C:\Toolchains\zig\zig.exe' cc -target x86_64-windows-gnu -std=c11 -O2 -Wall -Wextra -Werror -municode -DUNICODE -D_UNICODE launcher.c -o bundleInspector-windows-host.exe -ladvapi32 -lbcrypt
```

An equivalent MSVC developer command is shown below; MSVC was not available in
that acceptance environment:

```powershell
cl /nologo /W4 /std:c11 /O2 /DUNICODE /D_UNICODE launcher.c /Fe:bundleInspector-windows-host.exe /link /SUBSYSTEM:CONSOLE
```

Deploy the built executable in a trusted local location. An administrator or
equivalently trusted deployment process must independently configure its
absolute path and lowercase SHA-256 in the caller's policy. The launcher forwards those
pins unchanged to the verifier; it does not calculate its own digest and declare
it trusted. Do not replace a trusted provider while a command is running.
The Python interpreter, package, configuration, local user processes, and
deployment path are trusted. This protocol does not attest mapped code or
protect against same-user process injection, arbitrary handle duplication,
administrators, or a compromised host.

Example invocation after those deployment gates have been completed:

```powershell
& 'C:\Trusted\bundleInspector-windows-host.exe' --memory-limit-mib 2048 --provider-path 'C:\Trusted\bundleInspector-windows-host.exe' --provider-sha256 '<independently provisioned 64-character SHA-256>' --python 'C:\Trusted\Python\python.exe' -- --job-id example --status 'C:\Results\example-status.json' -- analyze 'C:\Input\bundle.js'
```

`--python` must identify the actual interpreter process. Windows virtual
environment redirectors can start a second interpreter, which breaks the exact
child identity and inherited-channel contract and is rejected. Use a directly
installed interpreter with the package installed in its environment, or explicitly
configure that interpreter's trusted package search path. Do not weaken the
provider identity checks to accommodate a redirector.

Native options occur before the first `--`. The remaining arguments are the
bounded supervisor options and command. The launcher supplies its own memory
and Windows host options; duplicate memory options and all `--host-*` arguments
in the tail are rejected. Native path options require an absolute local drive
path. Limits are 1–65536 MiB, at most 256 input arguments, and a Windows command
line of at most 32766 characters. Arguments are individually quoted using
Windows C-runtime rules, and `CreateProcessW` receives an explicit application
path. No shell is invoked.

## Channel and lifecycle

The native process creates a random, single-instance, local named pipe with
`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and a protected
DACL restricted to its current logon SID. It opens the client endpoint itself
and checks that both endpoint process IDs refer to itself before launching.
Only that client endpoint and three explicit standard-stream duplicates are
in the inherited handle list. Stream duplication rejects stale slots that alias
owned handles and accepts only verified disk, character-device, or pipe handles.
The provider closes its client copy immediately
after creation, before resuming Python. The verifier must immediately remove
inheritability from its client handle. The Job handle is never inherited or
published and the provider remains its sole intentional owner.

The byte pipe is synchronous and explicitly `PIPE_NOWAIT` at both endpoints.
The single protocol owner handles partial reads/writes using fixed buffers and
an absolute two-second deadline per partial request or response. An empty pipe
between requests is normal; the exact child process and current Job state are
still monitored. No operation resets its deadline when bytes arrive. There is
no overlapped I/O, background reader, pipe flush, or unbounded completion wait.
The provider uses direct nonblocking reads rather than `PeekNamedPipe`.

The verifier authenticates the pipe's real server process, pins that process
and its creation time, checks the independently trusted executable path/digest,
and checks the response against its own PID, creation time, and parent PID.
The connection's original client PID is the launcher, not the inheriting child.
Nonce/sequence echoes bind a reply to one request; they do not independently
authenticate an arbitrary pipe or JSON receipt.

Closing the protocol channel does not end the Job lifetime: the provider
continues monitoring the supervisor until that exact process exits, allowing
final status publication after the verifier closes. Malformed frames, partial
request timeouts, failed writes, unexpected sequence numbers, control signals,
or failed process/Job queries fail closed. A clean endpoint closure merely
ends protocol service. Every response is preceded by a fresh current-limit and
exact-child membership query. Limits must remain exactly `0x2200` and the
original byte value; the observed Job peak must not decrease.

On supervisor exit or failure the launcher terminates residual members of its
exact Job, waits up to five seconds for the exact process to signal and active
Job membership to reach zero, and closes owned handles. Failure to confirm
cleanup returns `125`; cancellation returns `130`; a normal command returns the
supervisor's exit code. Closing the last retained Job handle also triggers
kill-on-close. The provider never selects processes by executable name or by
an unpinned PID and never closes handles belonging to the user's terminal.
Console inheritance and hidden-window behavior match the Python command
backend: share an existing console in a new process group, otherwise request
`CREATE_NO_WINDOW`.

## Fixed binary protocol

All integers are unsigned little-endian. The source encodes fields explicitly,
so C structure alignment cannot change the wire layout. One request is 24 bytes
(`Python struct: <8sQQ`):

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | `BIWHQ1\0\0` |
| 8 | 8 | Sequence, starting at 1 and increasing by 1 |
| 16 | 8 | Request nonce |

One response is 72 bytes (`Python struct: <8sQQIIQQQQII`):

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | `BIWHR1\0\0` |
| 8 | 8 | Exact request sequence |
| 16 | 8 | Exact request nonce |
| 24 | 4 | Native provider PID |
| 28 | 4 | Supervisor PID |
| 32 | 8 | Provider creation `FILETIME` |
| 40 | 8 | Supervisor creation `FILETIME` |
| 48 | 8 | Configured and freshly verified Job memory bytes |
| 56 | 8 | Freshly observed `PeakJobMemoryUsed` bytes |
| 64 | 4 | Freshly verified limit flags, exactly `0x2200` |
| 68 | 4 | Freshly verified exact-supervisor membership, exactly 1 |

No command text, output, paths, secrets, or input content enter this channel.

## Native acceptance

The opt-in native test module is
`tests/test_core/test_command_windows_native_provider.py`. Set both
`BI_WINDOWS_NATIVE_PROVIDER` (absolute executable path) and
`BI_WINDOWS_NATIVE_SHA256` (independently obtained SHA-256), then run that module
with pytest. Without both pins the native cases are skipped. No download,
installation, or binary trust decision is performed by the tests.

The local x64 run passed thirteen native cases: first Python entry observes Job
membership, authenticated protocol queries, committed-memory denial and peak
growth, residual-grandchild termination, provider-death kill-on-close, hidden
console control cancellation, stable handle counts, malformed/partial/replayed
requests, wrong provider hash, inherited outer Job membership, redirector
rejection, and the actual bounded CLI through report and status publication.
Arguments include spaces, quotes, a trailing backslash, and an empty argument;
closing the channel before process exit preserves final publication. Eight
additional adapter cases cover allowed local-only pipe flags and rejected
server/message/unknown bits. These results establish local test acceptance;
they do not provision a trusted production executable.

Compile/link this source with the intended toolchain and test the installed
provider with the Python adapter on each supported Windows architecture and
release. Acceptance must cover creation-time assignment including Python
startup, nested Jobs and inherited external Jobs, cap enforcement and peak
accounting, inherited-client server-PID queries, independently pinned provider
identity, malformed/partial/replayed messages, channel closure before status
finalization, control signals, provider termination, residual descendants,
cleanup deadlines, redirected/console/missing/stale standard handles, quoting, and
handle-leak behavior. Mocked Python tests cannot supply this evidence.

The source intentionally has no post-creation assignment fallback. Unsupported
`JOB_LIST`, failed membership verification, unavailable logon SID, and incompatible
inherited Job policies reject the launch rather than run an unverified mode.

Relevant Windows contracts:

- [Process creation attributes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [Named-pipe read and wait modes](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-type-read-and-wait-modes)
- [Pipe server PID query](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeserverprocessid)
- [Job Objects and kill-on-close](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
