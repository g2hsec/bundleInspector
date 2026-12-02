/*
 * bundleInspector Windows creation-time host provider.
 *
 * Source only: see README.md for the deployment trust model and native
 * acceptance gates. This external provider is not itself in the capped Job.
 */
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <bcrypt.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#if !defined(_WIN64)
#error This provider requires a 64-bit Windows target.
#endif

#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#endif

#define COMMAND_CHARS 32767u
#define TOKEN_BYTES (64u * 1024u)
#define ATTRIBUTE_BYTES (64u * 1024u)
#define FRAME_TIMEOUT_MS 2000u
#define CLEANUP_TIMEOUT_MS 5000u
#define POLL_MS 20u
#define REQUIRED_LIMIT_FLAGS (JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
#define REQUEST_BYTES 24u
#define RESPONSE_BYTES 72u

static const unsigned char REQUEST_MAGIC[8] = {'B', 'I', 'W', 'H', 'Q', '1', 0, 0};
static const unsigned char RESPONSE_MAGIC[8] = {'B', 'I', 'W', 'H', 'R', '1', 0, 0};
static volatile LONG interrupted = 0;

typedef struct {
    const wchar_t *limit_text;
    const wchar_t *provider_path;
    const wchar_t *provider_sha256;
    const wchar_t *python_path;
    uint64_t limit_bytes;
    int tail;
} Options;

typedef struct {
    HANDLE job;
    HANDLE server;
    HANDLE client;
    HANDLE process;
    HANDLE thread;
    HANDLE streams[3];
    HANDLE inherited[4];
    LPPROC_THREAD_ATTRIBUTE_LIST attributes;
    BOOL attributes_initialized;
    DWORD provider_pid;
    DWORD child_pid;
    DWORD child_exit_code;
    uint64_t provider_created;
    uint64_t child_created;
    uint64_t limit_bytes;
    uint64_t peak_bytes;
    BOOL child_exited;
} Host;

enum {
    TRANSFER_FAILED = -1,
    TRANSFER_CLOSED = 0,
    TRANSFER_COMPLETE = 1,
    TRANSFER_EXITED = 2
};

static BOOL WINAPI console_control(DWORD event)
{
    switch (event) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        InterlockedExchange(&interrupted, 1);
        return TRUE;
    default:
        return FALSE;
    }
}

static BOOL close_owned(HANDLE *handle)
{
    if (*handle == NULL || *handle == INVALID_HANDLE_VALUE) {
        *handle = NULL;
        return TRUE;
    }
    if (!CloseHandle(*handle)) {
        return FALSE;
    }
    *handle = NULL;
    return TRUE;
}

static size_t bounded_length(const wchar_t *text)
{
    size_t length = 0;
    while (length < COMMAND_CHARS && text[length] != L'\0') {
        ++length;
    }
    return length;
}

static BOOL absolute_local_path(const wchar_t *path)
{
    size_t length = bounded_length(path);
    return length >= 3 && length < COMMAND_CHARS &&
        ((path[0] >= L'A' && path[0] <= L'Z') ||
         (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && (path[2] == L'\\' || path[2] == L'/');
}

static BOOL valid_sha256(const wchar_t *text)
{
    size_t index;
    if (bounded_length(text) != 64) {
        return FALSE;
    }
    for (index = 0; index < 64; ++index) {
        wchar_t ch = text[index];
        if (!((ch >= L'0' && ch <= L'9') ||
              (ch >= L'a' && ch <= L'f'))) {
            return FALSE;
        }
    }
    return TRUE;
}

static BOOL parse_limit(const wchar_t *text, uint64_t *bytes)
{
    uint64_t mib = 0;
    size_t index, length = bounded_length(text);
    if (length == 0 || length > 10) {
        return FALSE;
    }
    for (index = 0; index < length; ++index) {
        if (text[index] < L'0' || text[index] > L'9') {
            return FALSE;
        }
        mib = mib * 10 + (uint64_t)(text[index] - L'0');
        if (mib > 65536) {
            return FALSE;
        }
    }
    if (mib == 0) {
        return FALSE;
    }
    *bytes = mib * UINT64_C(1048576);
    return TRUE;
}

static BOOL parse_options(int argc, wchar_t **argv, Options *options)
{
    unsigned int seen = 0;
    int index;
    ZeroMemory(options, sizeof(*options));
    if (argc < 11 || argc > 256) {
        return FALSE;
    }
    for (index = 1; index < argc; index += 2) {
        unsigned int bit;
        const wchar_t **destination;
        if (wcscmp(argv[index], L"--") == 0) {
            options->tail = index + 1;
            break;
        }
        if (index + 1 >= argc) {
            return FALSE;
        }
        if (wcscmp(argv[index], L"--memory-limit-mib") == 0) {
            bit = 1;
            destination = &options->limit_text;
        } else if (wcscmp(argv[index], L"--provider-path") == 0) {
            bit = 2;
            destination = &options->provider_path;
        } else if (wcscmp(argv[index], L"--provider-sha256") == 0) {
            bit = 4;
            destination = &options->provider_sha256;
        } else if (wcscmp(argv[index], L"--python") == 0) {
            bit = 8;
            destination = &options->python_path;
        } else {
            return FALSE;
        }
        if ((seen & bit) != 0) {
            return FALSE;
        }
        seen |= bit;
        *destination = argv[index + 1];
    }
    if (seen != 15 || options->tail == 0 || options->tail >= argc ||
        !parse_limit(options->limit_text, &options->limit_bytes) ||
        !absolute_local_path(options->provider_path) ||
        !absolute_local_path(options->python_path) ||
        !valid_sha256(options->provider_sha256)) {
        return FALSE;
    }
    for (index = options->tail; index < argc; ++index) {
        const wchar_t *argument = argv[index];
        if (bounded_length(argument) >= COMMAND_CHARS ||
            wcscmp(argument, L"--memory-limit-mib") == 0 ||
            wcsncmp(argument, L"--memory-limit-mib=", 19) == 0 ||
            wcsncmp(argument, L"--host-", 7) == 0) {
            return FALSE;
        }
    }
    return TRUE;
}

static BOOL append_char(wchar_t *command, size_t *length, wchar_t ch)
{
    if (*length >= COMMAND_CHARS - 1) {
        return FALSE;
    }
    command[(*length)++] = ch;
    command[*length] = L'\0';
    return TRUE;
}

/* Quote each argument using the Windows C-runtime backslash/quote rules. */
static BOOL append_argument(wchar_t *command, size_t *length, const wchar_t *argument)
{
    size_t index = 0;
    if ((*length != 0 && !append_char(command, length, L' ')) ||
        !append_char(command, length, L'"')) {
        return FALSE;
    }
    for (;;) {
        size_t slashes = 0, count;
        while (argument[index] == L'\\') {
            ++slashes;
            ++index;
        }
        count = (argument[index] == L'"' || argument[index] == L'\0')
            ? slashes * 2 : slashes;
        while (count-- != 0) {
            if (!append_char(command, length, L'\\')) {
                return FALSE;
            }
        }
        if (argument[index] == L'\0') {
            return append_char(command, length, L'"');
        }
        if (argument[index] == L'"' && !append_char(command, length, L'\\')) {
            return FALSE;
        }
        if (!append_char(command, length, argument[index++])) {
            return FALSE;
        }
    }
}

static BOOL make_command(const Options *options, int argc, wchar_t **argv,
                         HANDLE client, wchar_t *command)
{
    wchar_t channel[32];
    const wchar_t *fixed[13];
    size_t length = 0, index;
    int tail;
    if (swprintf_s(channel, 32, L"%llu", (unsigned long long)(uintptr_t)client) < 0) {
        return FALSE;
    }
    fixed[0] = options->python_path;
    fixed[1] = L"-m";
    fixed[2] = L"bundleInspector";
    fixed[3] = L"bounded";
    fixed[4] = L"--memory-limit-mib";
    fixed[5] = options->limit_text;
    fixed[6] = L"--host-windows-provider";
    fixed[7] = options->provider_path;
    fixed[8] = L"--host-windows-sha256";
    fixed[9] = options->provider_sha256;
    fixed[10] = L"--host-windows-channel";
    fixed[11] = channel;
    fixed[12] = NULL;
    command[0] = L'\0';
    for (index = 0; fixed[index] != NULL; ++index) {
        if (!append_argument(command, &length, fixed[index])) {
            return FALSE;
        }
    }
    for (tail = options->tail; tail < argc; ++tail) {
        if (!append_argument(command, &length, argv[tail])) {
            return FALSE;
        }
    }
    return TRUE;
}

static uint64_t filetime_value(FILETIME value)
{
    return ((uint64_t)value.dwHighDateTime << 32) | value.dwLowDateTime;
}

static BOOL creation_time(HANDLE process, uint64_t *created)
{
    FILETIME creation, exit, kernel, user;
    if (!GetProcessTimes(process, &creation, &exit, &kernel, &user)) {
        return FALSE;
    }
    *created = filetime_value(creation);
    return *created != 0;
}

/* Only the current logon session gets pipe access, even for the same user. */
static BOOL pipe_security(PSECURITY_DESCRIPTOR *descriptor)
{
    HANDLE token = NULL;
    TOKEN_GROUPS *groups = NULL;
    DWORD required = 0, index;
    LPWSTR sid_text = NULL;
    wchar_t sddl[512];
    BOOL ok = FALSE;
    *descriptor = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        goto done;
    }
    if (GetTokenInformation(token, TokenGroups, NULL, 0, &required) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
        required < sizeof(TOKEN_GROUPS) || required > TOKEN_BYTES) {
        goto done;
    }
    groups = (TOKEN_GROUPS *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, required);
    if (groups == NULL || !GetTokenInformation(token, TokenGroups, groups, required, &required)) {
        goto done;
    }
    for (index = 0; index < groups->GroupCount; ++index) {
        if ((groups->Groups[index].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID) {
            if (sid_text != NULL || !ConvertSidToStringSidW(groups->Groups[index].Sid, &sid_text)) {
                goto done;
            }
        }
    }
    if (sid_text == NULL || swprintf_s(sddl, 512, L"D:P(A;;GA;;;%ls)", sid_text) < 0 ||
        !ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, descriptor, NULL)) {
        goto done;
    }
    ok = TRUE;
done:
    if (sid_text != NULL) {
        LocalFree(sid_text);
    }
    if (groups != NULL) {
        HeapFree(GetProcessHeap(), 0, groups);
    }
    if (!close_owned(&token)) {
        ok = FALSE;
    }
    if (!ok && *descriptor != NULL) {
        LocalFree(*descriptor);
        *descriptor = NULL;
    }
    return ok;
}

static BOOL create_channel(Host *host)
{
    unsigned char random_bytes[16];
    static const wchar_t hex[] = L"0123456789abcdef";
    wchar_t random_text[33], name[96];
    PSECURITY_DESCRIPTOR descriptor = NULL;
    SECURITY_ATTRIBUTES security;
    DWORD mode = PIPE_READMODE_BYTE | PIPE_NOWAIT, server_pid = 0, client_pid = 0;
    size_t index;
    BOOL ok = FALSE;
    if (BCryptGenRandom(NULL, random_bytes, sizeof(random_bytes),
                       BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 || !pipe_security(&descriptor)) {
        return FALSE;
    }
    for (index = 0; index < sizeof(random_bytes); ++index) {
        random_text[index * 2] = hex[random_bytes[index] >> 4];
        random_text[index * 2 + 1] = hex[random_bytes[index] & 15];
    }
    random_text[32] = L'\0';
    if (swprintf_s(name, 96, L"\\\\.\\pipe\\bundleInspector-host-%ls", random_text) < 0) {
        goto done;
    }
    ZeroMemory(&security, sizeof(security));
    security.nLength = sizeof(security);
    security.lpSecurityDescriptor = descriptor;
    security.bInheritHandle = FALSE;
    host->server = CreateNamedPipeW(
        name, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, 1024, 1024, 0, &security);
    if (host->server == INVALID_HANDLE_VALUE) {
        host->server = NULL;
        goto done;
    }
    host->client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                              OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    if (host->client == INVALID_HANDLE_VALUE) {
        host->client = NULL;
        goto done;
    }
    if (!ConnectNamedPipe(host->server, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
        goto done;
    }
    if (!SetNamedPipeHandleState(host->client, &mode, NULL, NULL) ||
        !GetNamedPipeServerProcessId(host->client, &server_pid) ||
        !GetNamedPipeClientProcessId(host->server, &client_pid) ||
        server_pid != host->provider_pid || client_pid != host->provider_pid ||
        !SetHandleInformation(host->client, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
        goto done;
    }
    ok = TRUE;
done:
    LocalFree(descriptor);
    return ok;
}

static BOOL is_owned_handle(const Host *host, HANDLE handle)
{
    int index;
    if (handle == host->job || handle == host->server || handle == host->client ||
        handle == host->process || handle == host->thread) {
        return TRUE;
    }
    for (index = 0; index < 3; ++index) {
        if (handle == host->streams[index]) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOL is_stream_handle(HANDLE handle)
{
    DWORD type = GetFileType(handle);
    return type == FILE_TYPE_CHAR || type == FILE_TYPE_DISK || type == FILE_TYPE_PIPE;
}

static BOOL duplicate_stream(Host *host, DWORD standard, DWORD access, HANDLE *duplicate)
{
    HANDLE source = GetStdHandle(standard), fallback = NULL;
    BOOL ok;
    if (source == NULL || source == INVALID_HANDLE_VALUE) {
        fallback = CreateFileW(L"NUL", access, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, 0, NULL);
        if (fallback == INVALID_HANDLE_VALUE) {
            return FALSE;
        }
        source = fallback;
    }
    /* Standard-handle slots can contain stale numeric values. They must never
     * turn a newly allocated Job or private endpoint into an inherited stream. */
    if (is_owned_handle(host, source) || !is_stream_handle(source)) {
        close_owned(&fallback);
        return FALSE;
    }
    ok = DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(),
                         duplicate, 0, TRUE, DUPLICATE_SAME_ACCESS);
    if (ok && !is_stream_handle(*duplicate)) {
        ok = FALSE;
    }
    if (!close_owned(&fallback)) {
        ok = FALSE;
    }
    return ok;
}

static BOOL launch_supervisor(Host *host, const Options *options, int argc, wchar_t **argv)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    STARTUPINFOEXW startup;
    PROCESS_INFORMATION process;
    SIZE_T attribute_size = 0;
    wchar_t command[COMMAND_CHARS];
    DWORD presentation;
    BOOL member = FALSE, created;
    int index;
    ZeroMemory(&limits, sizeof(limits));
    limits.BasicLimitInformation.LimitFlags = REQUIRED_LIMIT_FLAGS;
    limits.JobMemoryLimit = (SIZE_T)host->limit_bytes;
    host->job = CreateJobObjectW(NULL, NULL);
    if (host->job == NULL ||
        !SetInformationJobObject(host->job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
        !QueryInformationJobObject(host->job, JobObjectExtendedLimitInformation, &limits, sizeof(limits), NULL) ||
        limits.BasicLimitInformation.LimitFlags != REQUIRED_LIMIT_FLAGS ||
        (uint64_t)limits.JobMemoryLimit != host->limit_bytes || !create_channel(host) ||
        !make_command(options, argc, argv, host->client, command) ||
        !duplicate_stream(host, STD_INPUT_HANDLE, GENERIC_READ, &host->streams[0]) ||
        !duplicate_stream(host, STD_OUTPUT_HANDLE, GENERIC_WRITE, &host->streams[1]) ||
        !duplicate_stream(host, STD_ERROR_HANDLE, GENERIC_WRITE, &host->streams[2])) {
        return FALSE;
    }
    InitializeProcThreadAttributeList(NULL, 2, 0, &attribute_size);
    if (attribute_size == 0 || attribute_size > ATTRIBUTE_BYTES) {
        return FALSE;
    }
    host->attributes = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, attribute_size);
    if (host->attributes == NULL ||
        !InitializeProcThreadAttributeList(host->attributes, 2, 0, &attribute_size)) {
        return FALSE;
    }
    host->attributes_initialized = TRUE;
    for (index = 0; index < 3; ++index) {
        host->inherited[index] = host->streams[index];
    }
    host->inherited[3] = host->client;
    if (!UpdateProcThreadAttribute(host->attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                   &host->job, sizeof(host->job), NULL, NULL) ||
        !UpdateProcThreadAttribute(host->attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   host->inherited, sizeof(host->inherited), NULL, NULL)) {
        return FALSE;
    }
    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.StartupInfo.wShowWindow = SW_HIDE;
    startup.StartupInfo.hStdInput = host->streams[0];
    startup.StartupInfo.hStdOutput = host->streams[1];
    startup.StartupInfo.hStdError = host->streams[2];
    startup.lpAttributeList = host->attributes;
    presentation = GetConsoleCP() ? CREATE_NEW_PROCESS_GROUP : CREATE_NO_WINDOW;
    created = CreateProcessW(options->python_path, command, NULL, NULL, TRUE,
                             EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | presentation,
                             NULL, NULL, &startup.StartupInfo, &process);
    host->process = process.hProcess;
    host->thread = process.hThread;
    host->child_pid = process.dwProcessId;
    if (!created || host->process == NULL || host->thread == NULL || host->child_pid == 0) {
        return FALSE;
    }
    /* No startup instruction runs before JOB_LIST has assigned the Job. */
    if (!IsProcessInJob(host->process, host->job, &member) || !member ||
        !creation_time(host->process, &host->child_created) || !close_owned(&host->client)) {
        return FALSE;
    }
    for (index = 0; index < 3; ++index) {
        if (!close_owned(&host->streams[index])) {
            return FALSE;
        }
    }
    if (ResumeThread(host->thread) != 1 || !close_owned(&host->thread)) {
        return FALSE;
    }
    DeleteProcThreadAttributeList(host->attributes);
    host->attributes_initialized = FALSE;
    if (!HeapFree(GetProcessHeap(), 0, host->attributes)) {
        return FALSE;
    }
    host->attributes = NULL;
    return TRUE;
}

/* Return 0 for a live validated child, 1 for exact-child exit, -1 on failure. */
static int inspect_child(Host *host)
{
    DWORD wait;
    BOOL member = FALSE;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    if (InterlockedCompareExchange(&interrupted, 0, 0) != 0) {
        return -1;
    }
    wait = WaitForSingleObject(host->process, 0);
    if (wait == WAIT_OBJECT_0) {
        if (!GetExitCodeProcess(host->process, &host->child_exit_code)) {
            return -1;
        }
        host->child_exited = TRUE;
        return 1;
    }
    if (wait != WAIT_TIMEOUT) {
        return -1;
    }
    ZeroMemory(&limits, sizeof(limits));
    if (!QueryInformationJobObject(host->job, JobObjectExtendedLimitInformation, &limits, sizeof(limits), NULL) ||
        limits.BasicLimitInformation.LimitFlags != REQUIRED_LIMIT_FLAGS ||
        (uint64_t)limits.JobMemoryLimit != host->limit_bytes ||
        (uint64_t)limits.PeakJobMemoryUsed < host->peak_bytes ||
        !IsProcessInJob(host->process, host->job, &member) || !member) {
        return -1;
    }
    host->peak_bytes = (uint64_t)limits.PeakJobMemoryUsed;
    return 0;
}

/*
 * Synchronous PIPE_NOWAIT byte I/O. Each partial frame has one absolute
 * deadline; waiting between complete requests is normal and remains monitored.
 * There are no pending OVERLAPPED operations or FlushFileBuffers calls.
 */
static int transfer_frame(Host *host, unsigned char *frame, DWORD size, BOOL writing)
{
    DWORD offset = 0;
    ULONGLONG started_at = GetTickCount64();
    BOOL started = writing;
    for (;;) {
        DWORD transferred = 0, error;
        BOOL ok;
        int state = inspect_child(host);
        if (state != 0) {
            return state > 0 ? TRANSFER_EXITED : TRANSFER_FAILED;
        }
        if (started && GetTickCount64() - started_at >= FRAME_TIMEOUT_MS) {
            return TRANSFER_FAILED;
        }
        if (writing) {
            ok = WriteFile(host->server, frame + offset, size - offset, &transferred, NULL);
        } else {
            ok = ReadFile(host->server, frame + offset, size - offset, &transferred, NULL);
        }
        if (!ok) {
            error = GetLastError();
            if (error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED ||
                (writing && error == ERROR_NO_DATA)) {
                return writing || offset == 0 ? TRANSFER_CLOSED : TRANSFER_FAILED;
            }
            if (writing || error != ERROR_NO_DATA) {
                return TRANSFER_FAILED;
            }
        } else {
            if (transferred > size - offset) {
                return TRANSFER_FAILED;
            }
            if (transferred != 0 && !started) {
                started = TRUE;
                started_at = GetTickCount64();
            }
            offset += transferred;
            if (offset == size) {
                return GetTickCount64() - started_at < FRAME_TIMEOUT_MS
                    ? TRANSFER_COMPLETE : TRANSFER_FAILED;
            }
        }
        Sleep(POLL_MS);
    }
}

static uint64_t read_u64(const unsigned char *bytes)
{
    uint64_t value = 0;
    unsigned int index;
    for (index = 0; index < 8; ++index) {
        value |= (uint64_t)bytes[index] << (8 * index);
    }
    return value;
}

static void write_u64(unsigned char *bytes, uint64_t value)
{
    unsigned int index;
    for (index = 0; index < 8; ++index) {
        bytes[index] = (unsigned char)(value >> (8 * index));
    }
}

static void write_u32(unsigned char *bytes, DWORD value)
{
    unsigned int index;
    for (index = 0; index < 4; ++index) {
        bytes[index] = (unsigned char)(value >> (8 * index));
    }
}

static BOOL serve_supervisor(Host *host)
{
    unsigned char request[REQUEST_BYTES], response[RESPONSE_BYTES];
    uint64_t expected_sequence = 1;
    BOOL channel_open = TRUE;
    for (;;) {
        int state = inspect_child(host), transfer;
        if (state != 0) {
            return state > 0;
        }
        if (!channel_open) {
            Sleep(POLL_MS);
            continue;
        }
        transfer = transfer_frame(host, request, sizeof(request), FALSE);
        if (transfer == TRANSFER_EXITED) {
            return TRUE;
        }
        if (transfer == TRANSFER_FAILED) {
            return FALSE;
        }
        if (transfer == TRANSFER_CLOSED) {
            if (!close_owned(&host->server)) {
                return FALSE;
            }
            channel_open = FALSE;
            continue;
        }
        if (memcmp(request, REQUEST_MAGIC, sizeof(REQUEST_MAGIC)) != 0 ||
            read_u64(request + 8) != expected_sequence || expected_sequence == UINT64_MAX) {
            return FALSE;
        }
        state = inspect_child(host);
        if (state != 0) {
            return state > 0;
        }
        ZeroMemory(response, sizeof(response));
        memcpy(response, RESPONSE_MAGIC, sizeof(RESPONSE_MAGIC));
        memcpy(response + 8, request + 8, 16); /* Exact sequence and nonce echo. */
        write_u32(response + 24, host->provider_pid);
        write_u32(response + 28, host->child_pid);
        write_u64(response + 32, host->provider_created);
        write_u64(response + 40, host->child_created);
        write_u64(response + 48, host->limit_bytes);
        write_u64(response + 56, host->peak_bytes);
        write_u32(response + 64, REQUIRED_LIMIT_FLAGS);
        write_u32(response + 68, 1);
        transfer = transfer_frame(host, response, sizeof(response), TRUE);
        if (transfer == TRANSFER_EXITED) {
            return TRUE;
        }
        if (transfer == TRANSFER_FAILED) {
            return FALSE;
        }
        if (transfer == TRANSFER_CLOSED) {
            if (!close_owned(&host->server)) {
                return FALSE;
            }
            channel_open = FALSE;
        }
        ++expected_sequence;
    }
}

static BOOL cleanup(Host *host)
{
    BOOL ok = TRUE, empty = FALSE;
    ULONGLONG started_at = GetTickCount64();
    int index;
    if (host->job != NULL) {
        if (!TerminateJobObject(host->job, 1)) {
            ok = FALSE;
        }
        /* A failed membership check must not leave an exact owned suspended
         * process behind, even if it unexpectedly never entered this Job. */
        if (host->process != NULL) {
            DWORD wait = WaitForSingleObject(host->process, 0);
            if (wait == WAIT_TIMEOUT) {
                /* TerminateJobObject is asynchronous. An already-terminating
                 * process can reject this redundant request with ACCESS_DENIED
                 * before its handle signals. The bounded wait below must still
                 * prove exact-process exit and zero remaining Job members. */
                if (!TerminateProcess(host->process, 1) &&
                    GetLastError() != ERROR_ACCESS_DENIED &&
                    WaitForSingleObject(host->process, 0) != WAIT_OBJECT_0) {
                    ok = FALSE;
                }
            } else if (wait != WAIT_OBJECT_0) {
                ok = FALSE;
            }
        }
        do {
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting;
            DWORD wait = host->process == NULL ? WAIT_OBJECT_0 : WaitForSingleObject(host->process, 0);
            ZeroMemory(&accounting, sizeof(accounting));
            if (wait != WAIT_OBJECT_0 && wait != WAIT_TIMEOUT) {
                ok = FALSE;
                break;
            }
            if (!QueryInformationJobObject(host->job, JobObjectBasicAccountingInformation,
                                           &accounting, sizeof(accounting), NULL)) {
                ok = FALSE;
                break;
            }
            if (accounting.ActiveProcesses == 0 && wait == WAIT_OBJECT_0) {
                empty = TRUE;
                break;
            }
            if (GetTickCount64() - started_at >= CLEANUP_TIMEOUT_MS) {
                break;
            }
            Sleep(POLL_MS);
        } while (TRUE);
        if (!empty) {
            ok = FALSE;
        }
    } else if (host->process != NULL) {
        /* No successful launch is permitted without a retained Job owner. */
        ok = FALSE;
    }
    if (host->attributes_initialized) {
        DeleteProcThreadAttributeList(host->attributes);
        host->attributes_initialized = FALSE;
    }
    if (host->attributes != NULL) {
        if (!HeapFree(GetProcessHeap(), 0, host->attributes)) {
            ok = FALSE;
        } else {
            host->attributes = NULL;
        }
    }
    for (index = 0; index < 3; ++index) {
        if (!close_owned(&host->streams[index])) {
            ok = FALSE;
        }
    }
    if (!close_owned(&host->client)) {
        ok = FALSE;
    }
    if (!close_owned(&host->server)) {
        ok = FALSE;
    }
    if (!close_owned(&host->thread)) {
        ok = FALSE;
    }
    if (!close_owned(&host->process)) {
        ok = FALSE;
    }
    /* Sole owner: a final close also kills any unconfirmed residual tree. */
    if (!close_owned(&host->job)) {
        ok = FALSE;
    }
    return ok;
}

int wmain(int argc, wchar_t **argv)
{
    Options options;
    Host host;
    DWORD exit_code = 1;
    const char *failure = NULL;
    ZeroMemory(&host, sizeof(host));
    if (argc == 2 && wcscmp(argv[1], L"--help") == 0) {
        fputws(L"Usage: bundleInspector-windows-host --memory-limit-mib N "
               L"--provider-path ABS --provider-sha256 HEX --python ABS -- "
               L"--job-id TOKEN --status PATH -- scan|analyze ...\n", stdout);
        return 0;
    }
    if (!parse_options(argc, argv, &options)) {
        fputs("command_windows_host_arguments_invalid\n", stderr);
        return 2;
    }
    host.limit_bytes = options.limit_bytes;
    host.provider_pid = GetCurrentProcessId();
    if (!SetConsoleCtrlHandler(console_control, TRUE) ||
        !creation_time(GetCurrentProcess(), &host.provider_created) ||
        !launch_supervisor(&host, &options, argc, argv)) {
        failure = "command_windows_host_start_failed";
    } else if (!serve_supervisor(&host)) {
        failure = "command_windows_host_monitor_failed";
    } else if (host.child_exited) {
        exit_code = host.child_exit_code;
    } else {
        failure = "command_windows_host_monitor_failed";
    }
    if (!cleanup(&host)) {
        failure = "command_windows_host_cleanup_failed";
        exit_code = 125;
    } else if (InterlockedCompareExchange(&interrupted, 0, 0) != 0) {
        failure = "command_windows_host_cancelled";
        exit_code = 130;
    } else if (failure != NULL) {
        exit_code = 1;
    }
    if (failure != NULL) {
        fputs(failure, stderr);
        fputc('\n', stderr);
    }
    return (int)exit_code;
}
