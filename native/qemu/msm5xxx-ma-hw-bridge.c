/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "msm5xxx-ma-hw-bridge.h"
#include "msm5xxx-ma-hw-protocol.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
#endif

/* A slow child cannot allocate indefinitely or hold a guest MMIO call. */
#define PCM_CAPACITY 65536u
#define REQUEST_TIMEOUT_MS 500u
#define START_TIMEOUT_MS 5000u

struct MSM5xxxMAHwBridge {
    char *helper, *dll, *wine;
    unsigned rate, generation;
    uint64_t origin_ns, horizon_ns, generated, consumed;
    uint32_t sequence;
    uint8_t events[MHW_MAX_EVENTS][MHW_EVENT_BYTES];
    unsigned event_count, pcm_head, pcm_count;
    int16_t pcm[PCM_CAPACITY][2];
    bool stop, ready, failed, thread_started;
    char error[128];
#ifdef _WIN32
    CRITICAL_SECTION lock;
    CONDITION_VARIABLE changed;
    HANDLE thread, process, pipe;
#else
    pthread_mutex_t lock;
    pthread_cond_t changed;
    pthread_t thread;
    pid_t pid;
    int input, output;
#endif
};

static void lock(MSM5xxxMAHwBridge *b)
{
#ifdef _WIN32
    EnterCriticalSection(&b->lock);
#else
    pthread_mutex_lock(&b->lock);
#endif
}

static void unlock(MSM5xxxMAHwBridge *b)
{
#ifdef _WIN32
    LeaveCriticalSection(&b->lock);
#else
    pthread_mutex_unlock(&b->lock);
#endif
}

static void wake(MSM5xxxMAHwBridge *b)
{
#ifdef _WIN32
    WakeConditionVariable(&b->changed);
#else
    pthread_cond_signal(&b->changed);
#endif
}

static void fail_locked(MSM5xxxMAHwBridge *b, const char *message)
{
    if (!b->failed) {
        snprintf(b->error, sizeof(b->error), "%s", message);
    }
    b->failed = true;
    b->ready = false;
    b->pcm_count = 0;
    wake(b);
}

static bool stopped(MSM5xxxMAHwBridge *b)
{
    bool stop;
    lock(b);
    stop = b->stop || b->failed;
    unlock(b);
    return stop;
}

static uint64_t milliseconds(void)
{
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
#endif
}

#ifdef _WIN32
/* Quote a single argument according to the Windows C runtime argv rules. */
static char *quote_windows(const char *s)
{
    char *quoted = malloc(strlen(s) * 2 + 3), *p = quoted;
    if (!p) {
        return NULL;
    }
    *p++ = '"';
    while (*s) {
        unsigned slashes = 0;
        while (*s == '\\') {
            slashes++;
            s++;
        }
        if (*s == '"' || !*s) {
            slashes *= 2;
        }
        while (slashes--) {
            *p++ = '\\';
        }
        if (*s == '"') {
            *p++ = '\\';
        }
        if (*s) {
            *p++ = *s++;
        }
    }
    *p++ = '"';
    *p = 0;
    return quoted;
}

static bool start_child(MSM5xxxMAHwBridge *b)
{
    static LONG serial;
    char name[128], *helper = quote_windows(b->helper);
    char *dll = quote_windows(b->dll), *command = NULL;
    wchar_t *wide_helper = NULL, *wide_command = NULL;
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    HANDLE child = INVALID_HANDLE_VALUE;
    HANDLE child_error = INVALID_HANDLE_VALUE, inherited[2];
    SIZE_T attribute_bytes = 0;
    bool attributes_initialized = false;
    bool ok = false;
    if (!helper || !dll) {
        goto done;
    }
    command = malloc(strlen(helper) + strlen(dll) + 8);
    if (!command) {
        goto done;
    }
    sprintf(command, "%s --dll %s", helper, dll);
    {
        int hn = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                    b->helper, -1, NULL, 0);
        int cn = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                    command, -1, NULL, 0);
        if (!hn || !cn || !(wide_helper = malloc(hn * sizeof(wchar_t))) ||
            !(wide_command = malloc(cn * sizeof(wchar_t)))) {
            goto done;
        }
        MultiByteToWideChar(CP_UTF8, 0, b->helper, -1, wide_helper, hn);
        MultiByteToWideChar(CP_UTF8, 0, command, -1, wide_command, cn);
    }
    snprintf(name, sizeof(name), "\\\\.\\pipe\\msm5xxx-ma-%lu-%ld",
             GetCurrentProcessId(), InterlockedIncrement(&serial));
    b->pipe = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1,
        MHW_MAX_MESSAGE, MHW_MAX_MESSAGE, 0, NULL);
    if (b->pipe == INVALID_HANDLE_VALUE) {
        goto done;
    }
    child = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                       OPEN_EXISTING, 0, NULL);
    if (child == INVALID_HANDLE_VALUE ||
        !SetHandleInformation(child, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
        goto done;
    }
    /* The child end connected synchronously before this call. */
    if (!ConnectNamedPipe(b->pipe, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
        goto done;
    }
    if (!DuplicateHandle(GetCurrentProcess(), GetStdHandle(STD_ERROR_HANDLE),
                         GetCurrentProcess(), &child_error, 0, TRUE,
                         DUPLICATE_SAME_ACCESS)) {
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
        child_error = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_READ |
            FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    }
    if (child_error == INVALID_HANDLE_VALUE) {
        goto done;
    }
    InitializeProcThreadAttributeList(NULL, 1, 0, &attribute_bytes);
    si.lpAttributeList = malloc(attribute_bytes);
    if (!si.lpAttributeList ||
        !InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0,
                                           &attribute_bytes)) {
        goto done;
    }
    attributes_initialized = true;
    inherited[0] = child;
    inherited[1] = child_error;
    if (!UpdateProcThreadAttribute(si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited),
            NULL, NULL)) {
        goto done;
    }
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = child;
    si.StartupInfo.hStdOutput = child;
    si.StartupInfo.hStdError = child_error;
    ok = CreateProcessW(wide_helper, wide_command, NULL, NULL, TRUE,
                        CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                        NULL, NULL, &si.StartupInfo, &pi) != 0;
    if (ok) {
        b->process = pi.hProcess;
        CloseHandle(pi.hThread);
    }
done:
    if (child != INVALID_HANDLE_VALUE) {
        CloseHandle(child);
    }
    if (child_error != INVALID_HANDLE_VALUE) {
        CloseHandle(child_error);
    }
    if (attributes_initialized) {
        DeleteProcThreadAttributeList(si.lpAttributeList);
    }
    free(si.lpAttributeList);
    free(helper);
    free(dll);
    free(command);
    free(wide_helper);
    free(wide_command);
    return ok;
}

static bool transfer(MSM5xxxMAHwBridge *b, void *data, size_t size,
                     bool writing, uint64_t deadline)
{
    uint8_t *p = data;
    while (size && !stopped(b) && milliseconds() < deadline) {
        OVERLAPPED ov = {0};
        DWORD n = 0;
        BOOL ok;
        ov.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) {
            return false;
        }
        ok = writing ? WriteFile(b->pipe, p, (DWORD)size, &n, &ov) :
                       ReadFile(b->pipe, p, (DWORD)size, &n, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            while (!stopped(b) && milliseconds() < deadline &&
                   WaitForSingleObject(ov.hEvent, 20) == WAIT_TIMEOUT) {
            }
            ok = GetOverlappedResult(b->pipe, &ov, &n, FALSE);
            if (!ok) {
                CancelIoEx(b->pipe, &ov);
                /* Cancellation completes before OVERLAPPED leaves scope. */
                GetOverlappedResult(b->pipe, &ov, &n, TRUE);
            }
        }
        CloseHandle(ov.hEvent);
        if (!ok || !n) {
            return false;
        }
        p += n;
        size -= n;
    }
    return size == 0;
}

static void stop_child(MSM5xxxMAHwBridge *b)
{
    if (b->pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(b->pipe);
        b->pipe = INVALID_HANDLE_VALUE;
    }
    if (b->process) {
        TerminateProcess(b->process, 0);
        WaitForSingleObject(b->process, 1000);
        CloseHandle(b->process);
        b->process = NULL;
    }
}
#else
static bool start_child(MSM5xxxMAHwBridge *b)
{
    int to_child[2] = {-1, -1}, from_child[2] = {-1, -1};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    char *native[] = { b->helper, "--dll", b->dll, NULL };
    char *wine[] = { b->wine, b->helper, "--dll", b->dll, NULL };
    char **argv = *b->wine ? wine : native;
    int rc;
    if (pipe(to_child) || pipe(from_child)) {
        goto fail;
    }
    for (unsigned i = 0; i < 2; i++) {
        fcntl(to_child[i], F_SETFD, FD_CLOEXEC);
        fcntl(from_child[i], F_SETFD, FD_CLOEXEC);
    }
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, to_child[0], STDIN_FILENO);
    posix_spawn_file_actions_adddup2(&actions, from_child[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, to_child[1]);
    posix_spawn_file_actions_addclose(&actions, from_child[0]);
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&attr, 0);
    rc = posix_spawnp(&b->pid, argv[0], &actions, &attr, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    if (rc) {
        b->pid = 0;
        goto fail;
    }
    close(to_child[0]);
    close(from_child[1]);
    b->input = to_child[1];
    b->output = from_child[0];
    fcntl(b->input, F_SETFL, fcntl(b->input, F_GETFL) | O_NONBLOCK);
    fcntl(b->output, F_SETFL, fcntl(b->output, F_GETFL) | O_NONBLOCK);
    return true;
fail:
    for (unsigned i = 0; i < 2; i++) {
        if (to_child[i] >= 0) {
            close(to_child[i]);
        }
        if (from_child[i] >= 0) {
            close(from_child[i]);
        }
    }
    return false;
}

static bool transfer(MSM5xxxMAHwBridge *b, void *data, size_t size,
                     bool writing, uint64_t deadline)
{
    uint8_t *p = data;
    struct pollfd fd = {
        writing ? b->input : b->output, writing ? POLLOUT : POLLIN, 0
    };
    while (size && !stopped(b) && milliseconds() < deadline) {
        ssize_t n;
        int result = poll(&fd, 1, 20);
        if (result < 0 && errno == EINTR) {
            continue;
        }
        if (result < 0) {
            return false;
        }
        if (!result) {
            continue;
        }
        n = writing ? write(fd.fd, p, size) : read(fd.fd, p, size);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        p += n;
        size -= (size_t)n;
    }
    return size == 0;
}

static void stop_child(MSM5xxxMAHwBridge *b)
{
    if (b->input >= 0) {
        close(b->input);
        b->input = -1;
    }
    if (b->output >= 0) {
        close(b->output);
        b->output = -1;
    }
    if (b->pid > 0) {
        kill(-b->pid, SIGKILL);
        while (waitpid(b->pid, NULL, 0) < 0 && errno == EINTR) {
        }
        b->pid = 0;
    }
}
#endif

static bool request(MSM5xxxMAHwBridge *b, uint32_t op,
                    const uint8_t *payload, unsigned length,
                    uint8_t *reply, unsigned capacity, unsigned *reply_length)
{
    uint8_t header[12];
    uint64_t deadline = milliseconds() +
        (op == MHW_INIT ? START_TIMEOUT_MS : REQUEST_TIMEOUT_MS);
    unsigned size;
    mhw_put_u32(header, length + 8);
    mhw_put_u32(header + 4, op);
    mhw_put_u32(header + 8, ++b->sequence);
    if (!transfer(b, header, sizeof(header), true, deadline) ||
        !transfer(b, (void *)payload, length, true, deadline) ||
        !transfer(b, header, 4, false, deadline)) {
        char message[96];
        snprintf(message, sizeof(message),
                 "helper did not answer opcode %u (timeout or EOF)", op);
        lock(b);
        if (!b->stop) {
            fail_locked(b, message);
        }
        unlock(b);
        return false;
    }
    size = mhw_get_u32(header);
    if (size < 12 || size > capacity || size > MHW_MAX_MESSAGE ||
        !transfer(b, reply, size, false, deadline) ||
        mhw_get_u32(reply) != (op | MHW_RESPONSE) ||
        mhw_get_u32(reply + 4) != b->sequence) {
        return false;
    }
    if (mhw_get_u32(reply + 8) != MHW_OK) {
        char message[128];
        snprintf(message, sizeof(message), "helper rejected opcode %u (status %u)",
                 op, mhw_get_u32(reply + 8));
        lock(b);
        fail_locked(b, message);
        unlock(b);
        return false;
    }
    *reply_length = size - 12;
    memmove(reply, reply + 12, size - 12);
    return true;
}

static void run_io_thread(MSM5xxxMAHwBridge *b)
{
    uint8_t queued[MHW_MAX_EVENTS][MHW_EVENT_BYTES];
    uint8_t payload[4 + MHW_MAX_BATCH * MHW_EVENT_BYTES];
    uint8_t reply[24 + MHW_MAX_FRAMES * 4];
    unsigned length;
#ifndef _WIN32
    /* A broken child pipe must fail this backend, not terminate QEMU. */
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &mask, NULL);
#endif
    if (!start_child(b)) {
        lock(b);
        fail_locked(b, "cannot start MA hardware audio helper");
        unlock(b);
        stop_child(b);
        return;
    }
    mhw_put_u32(payload, b->rate);
    mhw_put_u32(payload + 4, b->generation);
    mhw_put_u64(payload + 8, b->origin_ns);
    if (!request(b, MHW_INIT, payload, 16, reply, sizeof(reply), &length) ||
        length != 8) {
        goto failure;
    }
    lock(b);
    b->ready = !b->failed && !b->stop;
    unlock(b);
    while (!stopped(b)) {
        uint64_t horizon, target;
        unsigned count;
        lock(b);
        while (!b->stop && !b->failed && !b->event_count &&
               b->horizon_ns == b->origin_ns) {
#ifdef _WIN32
            SleepConditionVariableCS(&b->changed, &b->lock, INFINITE);
#else
            pthread_cond_wait(&b->changed, &b->lock);
#endif
        }
        horizon = b->horizon_ns;
        count = b->event_count;
        memcpy(queued, b->events, count * MHW_EVENT_BYTES);
        b->event_count = 0;
        unlock(b);
        if (stopped(b)) {
            break;
        }
        if (horizon < b->origin_ns ||
            !mhw_ns_frame(horizon - b->origin_ns, b->rate, &target) ||
            target < b->generated) {
            lock(b);
            fail_locked(b, "helper fell behind the guest audio timeline");
            unlock(b);
            break;
        }
        for (unsigned i = 0; i < count; ) {
            unsigned n = count - i > MHW_MAX_BATCH ? MHW_MAX_BATCH : count - i;
            mhw_put_u32(payload, n);
            memcpy(payload + 4, queued[i], n * MHW_EVENT_BYTES);
            if (!request(b, MHW_BATCH, payload, 4 + n * MHW_EVENT_BYTES,
                         reply, sizeof(reply), &length) || length) {
                goto failure;
            }
            i += n;
        }
        /* Generate(0) applies same-frame writes without inventing chip time. */
        do {
            uint64_t left = target - b->generated;
            unsigned frames = left > MHW_MAX_FRAMES ? MHW_MAX_FRAMES : (unsigned)left;
            mhw_put_u32(payload, frames);
            if (!request(b, MHW_GENERATE, payload, 4, reply, sizeof(reply), &length) ||
                length != 12 + frames * 4 || mhw_get_u32(reply) != frames) {
                goto failure;
            }
            lock(b);
            /* Chip time must keep advancing while nothing is played (silent
             * boot, gated output); keep only the newest queued frames. */
            if (frames > PCM_CAPACITY - b->pcm_count) {
                unsigned drop = frames - (PCM_CAPACITY - b->pcm_count);
                b->pcm_head = (b->pcm_head + drop) % PCM_CAPACITY;
                b->pcm_count -= drop;
            }
            for (unsigned i = 0; i < frames; i++) {
                unsigned slot = (b->pcm_head + b->pcm_count + i) % PCM_CAPACITY;
                uint32_t sample = mhw_get_u32(reply + 12 + i * 4);
                b->pcm[slot][0] = (int16_t)sample;
                b->pcm[slot][1] = (int16_t)(sample >> 16);
            }
            b->pcm_count += frames;
            b->generated += frames;
            unlock(b);
        } while (b->generated < target && !stopped(b));
        lock(b);
        /* Wait for a new horizon/event; no busy loop while the guest is paused. */
        while (!b->stop && !b->failed && !b->event_count &&
               b->horizon_ns == horizon) {
#ifdef _WIN32
            SleepConditionVariableCS(&b->changed, &b->lock, INFINITE);
#else
            pthread_cond_wait(&b->changed, &b->lock);
#endif
        }
        unlock(b);
    }
    stop_child(b);
    return;
failure:
    lock(b);
    if (!b->stop) {
        fail_locked(b, "MA helper timeout, EOF, or invalid response; using built-in renderer");
    }
    unlock(b);
    stop_child(b);
}

#ifdef _WIN32
static DWORD WINAPI io_thread(void *opaque)
{
    run_io_thread(opaque);
    return 0;
}
#else
static void *io_thread(void *opaque)
{
    run_io_thread(opaque);
    return NULL;
}
#endif

MSM5xxxMAHwBridge *msm5xxx_ma_hw_new(const char *helper, const char *dll,
                                   const char *wine, unsigned rate,
                                   unsigned generation, uint64_t origin_ns)
{
    MSM5xxxMAHwBridge *b;
    if (!helper || !*helper || !dll || !*dll || !rate ||
        (generation != 2 && generation != 3 && generation != 5)) {
        return NULL;
    }
    b = calloc(1, sizeof(*b));
    if (!b) {
        return NULL;
    }
    b->helper = strdup(helper);
    b->dll = strdup(dll);
    b->wine = strdup(wine ? wine : "");
    if (!b->helper || !b->dll || !b->wine) {
        free(b->helper);
        free(b->dll);
        free(b->wine);
        free(b);
        return NULL;
    }
    b->rate = rate;
    b->generation = generation;
    b->origin_ns = b->horizon_ns = origin_ns;
#ifdef _WIN32
    InitializeCriticalSection(&b->lock);
    InitializeConditionVariable(&b->changed);
    b->pipe = INVALID_HANDLE_VALUE;
    b->thread = CreateThread(NULL, 0, io_thread, b, 0, NULL);
    if (!b->thread) {
#else
    pthread_mutex_init(&b->lock, NULL);
    pthread_cond_init(&b->changed, NULL);
    b->input = b->output = -1;
    if (pthread_create(&b->thread, NULL, io_thread, b)) {
#endif
        fail_locked(b, "cannot create MA helper I/O thread");
    } else {
        b->thread_started = true;
    }
    return b;
}

void msm5xxx_ma_hw_free(MSM5xxxMAHwBridge *b)
{
    if (!b) {
        return;
    }
    lock(b);
    b->stop = true;
    wake(b);
    unlock(b);
#ifdef _WIN32
    if (b->thread_started) {
        WaitForSingleObject(b->thread, INFINITE);
        CloseHandle(b->thread);
    }
    DeleteCriticalSection(&b->lock);
#else
    if (b->thread_started) {
        pthread_join(b->thread, NULL);
    }
    pthread_cond_destroy(&b->changed);
    pthread_mutex_destroy(&b->lock);
#endif
    free(b->helper);
    free(b->dll);
    free(b->wine);
    free(b);
}

void msm5xxx_ma_hw_bus(MSM5xxxMAHwBridge *b, uint64_t time_ns,
                       unsigned offset, unsigned size, unsigned value,
                       bool write)
{
    uint8_t *event;
    if (!b) {
        return;
    }
    lock(b);
    if (b->failed || b->stop) {
        unlock(b);
        return;
    }
    if (time_ns < b->horizon_ns || b->event_count == MHW_MAX_EVENTS ||
        size != 1 || value > 255 || (offset != 0 && offset != 2 && offset != 128)) {
        fail_locked(b, "invalid, late, or overflowing MA bus mirror event");
        unlock(b);
        return;
    }
    event = b->events[b->event_count++];
    mhw_put_u64(event, time_ns);
    /* The board may wire the data-address pin at +2 or +0x80. The helper
     * protocol uses the canonical MA5 +0x80 port after device routing. */
    mhw_put_u32(event + 8, b->generation == 5 && offset ? 128 : offset);
    mhw_put_u32(event + 12, value);
    event[16] = size;
    event[17] = write ? 'W' : 'R';
    event[18] = event[19] = 0;
    b->horizon_ns = time_ns;
    wake(b);
    unlock(b);
}

void msm5xxx_ma_hw_advance(MSM5xxxMAHwBridge *b, uint64_t time_ns)
{
    if (!b) {
        return;
    }
    lock(b);
    if (time_ns < b->horizon_ns) {
        fail_locked(b, "MA hardware audio clock moved backwards");
    } else {
        b->horizon_ns = time_ns;
        wake(b);
    }
    unlock(b);
}

void msm5xxx_ma_hw_disable(MSM5xxxMAHwBridge *b, const char *reason)
{
    if (b) {
        lock(b);
        fail_locked(b, reason ? reason : "MA hardware audio disabled");
        unlock(b);
    }
}

bool msm5xxx_ma_hw_ready(MSM5xxxMAHwBridge *b)
{
    bool ready = false;
    if (b) {
        lock(b);
        ready = b->ready && !b->failed && !b->stop;
        unlock(b);
    }
    return ready;
}

size_t msm5xxx_ma_hw_available(MSM5xxxMAHwBridge *b)
{
    size_t n = 0;
    if (b) {
        lock(b);
        n = b->pcm_count;
        unlock(b);
    }
    return n;
}

size_t msm5xxx_ma_hw_read(MSM5xxxMAHwBridge *b, int16_t *stereo,
                         size_t frames, uint64_t *first_frame)
{
    size_t n = 0;
    if (b && stereo) {
        lock(b);
        if (b->ready && !b->failed && !b->stop) {
            /* An output deadline cannot move the chip clock forward. Once
             * playback began, abandon an underrunning helper instead of
             * replaying its stale PCM after an inserted silence gap. */
            if (frames > b->pcm_count) {
                if (b->consumed) {
                    fail_locked(b, "MA helper PCM underrun; using built-in renderer");
                }
                unlock(b);
                return 0;
            }
            n = frames;
            if (first_frame) {
                *first_frame = b->consumed;
            }
            for (size_t i = 0; i < n; i++) {
                stereo[i * 2] = b->pcm[b->pcm_head][0];
                stereo[i * 2 + 1] = b->pcm[b->pcm_head][1];
                b->pcm_head = (b->pcm_head + 1) % PCM_CAPACITY;
            }
            b->pcm_count -= n;
            b->consumed += n;
        }
        unlock(b);
    }
    return n;
}

void msm5xxx_ma_hw_error(MSM5xxxMAHwBridge *b, char *out, size_t capacity)
{
    if (!capacity) {
        return;
    }
    *out = 0;
    if (b) {
        lock(b);
        snprintf(out, capacity, "%s", b->error);
        unlock(b);
    }
}
