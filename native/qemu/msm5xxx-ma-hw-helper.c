/* Build on Windows with i686-w64-mingw32-gcc -std=c11 -O2 -municode.
 * MSM5XXX_MAHW_TEST_RUNTIME enables a POSIX fake-library test harness only.
 * The production helper accepts a user-supplied PE32 DLL; it ships no DLL.
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdatomic.h>
#include "msm5xxx-ma-hw-protocol.h"
#ifdef _WIN32
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#define HW_CDECL __cdecl
typedef HMODULE Module;
#elif defined(MSM5XXX_MAHW_TEST_RUNTIME)
#include <dlfcn.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#define HW_CDECL
typedef void *Module;
#else
#error Build this helper for i686 Windows; run it through Wine on other systems.
#endif

static const char *const exports[] = {
    "Hw_Initialize", "Hw_Terminate", "Hw_Generate", "Hw_GetInfo",
    "Hw_WriteStatusFlagReg", "Hw_ReadStatusFlagReg", "Hw_WriteDataReg",
    "Hw_ReadDataReg", "Hw_WaitValidData", "Hw_WaitDelayedFifoEmpty",
    "Hw_WaitImmediateFifoEmpty"
};
typedef void (HW_CDECL *Callback)(void);
typedef struct {
    int (HW_CDECL *init)(int, unsigned char, Callback);
    void (HW_CDECL *term)(void);
    void (HW_CDECL *generate)(int16_t *, int16_t *, unsigned);
    int (HW_CDECL *info)(int);
    void (HW_CDECL *status_write)(unsigned char);
    unsigned char (HW_CDECL *status_read)(void);
    void (HW_CDECL *data_write)(unsigned char);
    unsigned char (HW_CDECL *data_read)(void);
} Hardware;
typedef struct {
    uint64_t time_ns, frame;
    uint32_t offset, value;
    unsigned char size, operation;
} Event;
static Hardware hw;
static Event events[MHW_MAX_EVENTS];
static unsigned event_head, event_count, rate, generation, selector;
static uint64_t origin_ns, current_frame, last_event_ns;
static unsigned callbacks;
static int initialized, dll_info;
static Module module;
static atomic_uint watchdog_since;
static atomic_int watchdog_active;

static void hard_exit(unsigned code)
{
#ifdef _WIN32
    TerminateProcess(GetCurrentProcess(), code);
#endif
    _Exit((int)code);
}

static uint32_t milliseconds(void)
{
#ifdef _WIN32
    return GetTickCount();
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint32_t)((uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000);
#endif
}

static void arm_watchdog(int enabled)
{
    atomic_store(&watchdog_since, milliseconds());
    atomic_store(&watchdog_active, enabled);
}

#ifdef _WIN32
static DWORD WINAPI watchdog(void *unused)
#else
static void *watchdog(void *unused)
#endif
{
    (void)unused;
    for (;;) {
        if (atomic_load(&watchdog_active) &&
            (uint32_t)(milliseconds() - atomic_load(&watchdog_since)) >
            MHW_WATCHDOG_MS) {
            hard_exit(124);
        }
#ifdef _WIN32
        Sleep(20);
#else
        struct timespec delay = {0, 20000000};
        nanosleep(&delay, NULL);
#endif
    }
    return 0;
}

static int start_watchdog(void)
{
#ifdef _WIN32
    HANDLE thread = CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    if (!thread) return 0;
    CloseHandle(thread);
#else
    pthread_t thread;
    if (pthread_create(&thread, NULL, watchdog, NULL)) return 0;
    pthread_detach(thread);
#endif
    return 1;
}

#ifdef _WIN32
static wchar_t *wide_path(const char *path)
{
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1,
                                  NULL, 0);
    wchar_t *result = count ? malloc((size_t)count * sizeof(*result)) : NULL;
    if (result && !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1,
                                     result, count)) {
        free(result);
        return NULL;
    }
    if (result && path[0] == '/') {
        wchar_t *(HW_CDECL *unix_to_dos)(const char *) = NULL;
        FARPROC symbol = GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                                       "wine_get_dos_file_name");
        memcpy(&unix_to_dos, &symbol, sizeof(unix_to_dos));
        if (unix_to_dos) {
            /* Wine's own winepath uses CP_UNIXCP=65010 and this heap API. */
            int n = WideCharToMultiByte(65010, 0, result, -1, NULL, 0, NULL, NULL);
            char *unix_name = n ? malloc((size_t)n) : NULL;
            wchar_t *converted = NULL, *copy = NULL;
            if (unix_name && WideCharToMultiByte(65010, 0, result, -1,
                                                unix_name, n, NULL, NULL)) {
                converted = unix_to_dos(unix_name);
            }
            if (converted) {
                size_t bytes = ((size_t)lstrlenW(converted) + 1) * sizeof(*copy);
                copy = malloc(bytes);
                if (copy) memcpy(copy, converted, bytes);
                HeapFree(GetProcessHeap(), 0, converted);
            }
            free(unix_name); free(result);
            result = copy;
        }
    }
    return result;
}
#endif

static FILE *open_file(const char *path, const char *mode)
{
#ifdef _WIN32
    wchar_t *wide = wide_path(path);
    FILE *file = wide ? _wfopen(wide, !strcmp(mode, "rb") ? L"rb" : L"wb") : NULL;
    free(wide);
    return file;
#else
    return fopen(path, mode);
#endif
}

static unsigned get_u16(const uint8_t *p)
{
    return (unsigned)p[0] | (unsigned)p[1] << 8;
}

static int span(size_t size, uint64_t start, uint64_t length)
{
    return start <= size && length <= size - start;
}

/* Resolve only bytes backed by the file, never zero-filled virtual padding. */
static const uint8_t *pe_rva(const uint8_t *data, size_t size, size_t sections,
                             unsigned count, uint32_t rva, size_t bytes)
{
    unsigned i;
    for (i = 0; i < count; i++) {
        const uint8_t *s = data + sections + i * 40u;
        uint32_t base = mhw_get_u32(s + 12), raw_size = mhw_get_u32(s + 16);
        uint32_t raw = mhw_get_u32(s + 20);
        uint64_t relative = (uint64_t)rva - base;
        if (rva >= base && relative <= raw_size &&
            bytes <= raw_size - relative && span(size, raw + relative, bytes)) {
            return data + raw + relative;
        }
    }
    return NULL;
}

/* Validate before LoadLibrary: missing exports must never execute DllMain. */
static int valid_pe(const char *path)
{
    FILE *file = open_file(path, "rb");
    uint8_t *data = NULL;
    const uint8_t *dir, *names, *ordinals, *functions;
    size_t size, pe, opt, sections;
    unsigned count, opt_size, found = 0, i, j;
    uint32_t er, es, nn, nf;
    long length;
    int good = 0;
    if (!file) return 0;
    if (fseek(file, 0, SEEK_END) || (length = ftell(file)) < 64 ||
        length > 64 * 1024 * 1024 || fseek(file, 0, SEEK_SET)) goto done;
    size = (size_t)length;
    data = malloc(size);
    if (!data || fread(data, 1, size, file) != size ||
        memcmp(data, "MZ", 2)) goto done;
    pe = mhw_get_u32(data + 60);
    if (!span(size, pe, 24) || memcmp(data + pe, "PE\0\0", 4) ||
        get_u16(data + pe + 4) != 0x14c ||
        !(get_u16(data + pe + 22) & 0x2000)) goto done;
    count = get_u16(data + pe + 6);
    opt_size = get_u16(data + pe + 20);
    opt = pe + 24;
    sections = opt + opt_size;
    if (!count || count > 96 || opt_size < 104 ||
        !span(size, opt, opt_size) || get_u16(data + opt) != 0x10b ||
        mhw_get_u32(data + opt + 92) < 1 ||
        !span(size, sections, count * 40u)) goto done;
    er = mhw_get_u32(data + opt + 96);
    es = mhw_get_u32(data + opt + 100);
    dir = pe_rva(data, size, sections, count, er, 40);
    if (!er || es < 40 || !dir) goto done;
    nf = mhw_get_u32(dir + 20); nn = mhw_get_u32(dir + 24);
    if (!nf || nf > 65536 || !nn || nn > 65536) goto done;
    functions = pe_rva(data, size, sections, count, mhw_get_u32(dir + 28), nf * 4u);
    names = pe_rva(data, size, sections, count, mhw_get_u32(dir + 32), nn * 4u);
    ordinals = pe_rva(data, size, sections, count, mhw_get_u32(dir + 36), nn * 2u);
    if (!functions || !names || !ordinals) goto done;
    for (i = 0; i < nn; i++) {
        uint32_t rva = mhw_get_u32(names + i * 4u);
        unsigned ordinal = get_u16(ordinals + i * 2u);
        uint32_t address;
        if (ordinal >= nf) goto done;
        address = mhw_get_u32(functions + ordinal * 4u);
        for (j = 0; j < sizeof(exports) / sizeof(*exports); j++) {
            size_t bytes = strlen(exports[j]) + 1;
            const uint8_t *name = pe_rva(data, size, sections, count, rva, bytes);
            if (name && !memcmp(name, exports[j], bytes)) {
                if (!address || (address >= er && (uint64_t)address < (uint64_t)er + es) ||
                    !pe_rva(data, size, sections, count, address, 1)) goto done;
                found |= 1u << j;
            }
        }
    }
    good = found == (1u << (sizeof(exports) / sizeof(*exports))) - 1u;
done:
    free(data);
    fclose(file);
    return good;
}

static int load_hardware(const char *path)
{
    void *symbol[11];
    unsigned i;
#ifdef _WIN32
    wchar_t *wide, *absolute;
    DWORD count;
    if (!valid_pe(path) || sizeof(void *) != 4) return 0;
    wide = wide_path(path);
    if (!wide) return 0;
    count = GetFullPathNameW(wide, 0, NULL, NULL);
    absolute = count ? malloc((size_t)count * sizeof(*absolute)) : NULL;
    if (absolute && GetFullPathNameW(wide, count, absolute, NULL)) {
        module = LoadLibraryExW(absolute, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    }
    free(absolute);
    free(wide);
#else
    module = dlopen(path, RTLD_NOW | RTLD_LOCAL);
#endif
    if (!module) return 0;
    for (i = 0; i < 11; i++) {
#ifdef _WIN32
        symbol[i] = (void *)(uintptr_t)GetProcAddress(module, exports[i]);
#else
        symbol[i] = dlsym(module, exports[i]);
#endif
        if (!symbol[i]) return 0;
    }
    /* This helper targets platforms with same-sized code and data pointers. */
    memcpy(&hw.init, &symbol[0], sizeof(hw.init));
    memcpy(&hw.term, &symbol[1], sizeof(hw.term));
    memcpy(&hw.generate, &symbol[2], sizeof(hw.generate));
    memcpy(&hw.info, &symbol[3], sizeof(hw.info));
    memcpy(&hw.status_write, &symbol[4], sizeof(hw.status_write));
    memcpy(&hw.status_read, &symbol[5], sizeof(hw.status_read));
    memcpy(&hw.data_write, &symbol[6], sizeof(hw.data_write));
    memcpy(&hw.data_read, &symbol[7], sizeof(hw.data_read));
    return 1;
}

static void HW_CDECL irq_callback(void)
{
    callbacks++;
}

static unsigned initialize(unsigned new_rate, unsigned new_generation,
                           uint64_t new_origin, const char *path)
{
    if (initialized || (new_rate != 22050 && new_rate != 32000 &&
        new_rate != 44100 && new_rate != 48000)) return MHW_ERR_ARGUMENT;
    /* These exports implement MA-5. MA-2/3 raw buses are not compatible. */
    if (new_generation != 5) return MHW_ERR_UNSUPPORTED;
    if (!module && !load_hardware(path)) return MHW_ERR_DLL;
    dll_info = hw.init((int)new_rate, 0, irq_callback);
    if ((dll_info != 68 && dll_info != 69) || hw.info(0) != dll_info) {
        return MHW_ERR_DLL;
    }
    rate = new_rate; generation = new_generation; origin_ns = new_origin;
    current_frame = 0; last_event_ns = new_origin;
    event_head = 0; event_count = 0; selector = 0; callbacks = 0;
    initialized = 1;
    return MHW_OK;
}

static unsigned enqueue(const uint8_t *data, size_t length)
{
    unsigned count, i;
    uint64_t last = last_event_ns;
    if (!initialized || length < 4) return MHW_ERR_ARGUMENT;
    count = mhw_get_u32(data);
    if (count > MHW_MAX_BATCH || length != 4u + count * MHW_EVENT_BYTES) {
        return MHW_ERR_ARGUMENT;
    }
    if (count > MHW_MAX_EVENTS - event_count) return MHW_ERR_QUEUE;
    /* Validate the complete batch before mutating the queue. */
    for (i = 0; i < count; i++) {
        const uint8_t *p = data + 4 + i * MHW_EVENT_BYTES;
        uint64_t timestamp = mhw_get_u64(p), frame;
        uint32_t offset = mhw_get_u32(p + 8);
        if (timestamp < origin_ns || timestamp < last ||
            !mhw_ns_frame(timestamp - origin_ns, rate, &frame) ||
            frame < current_frame) return MHW_ERR_TIME;
        if ((offset != 0 && offset != 0x80) ||
            p[16] != 1 ||
            (p[17] != 'W' && p[17] != 'R') || p[18] || p[19]) {
            return MHW_ERR_ARGUMENT;
        }
        last = timestamp;
    }
    for (i = 0; i < count; i++) {
        const uint8_t *p = data + 4 + i * MHW_EVENT_BYTES;
        Event *e = &events[(event_head + event_count++) % MHW_MAX_EVENTS];
        e->time_ns = mhw_get_u64(p);
        mhw_ns_frame(e->time_ns - origin_ns, rate, &e->frame);
        e->offset = mhw_get_u32(p + 8); e->value = mhw_get_u32(p + 12);
        e->size = p[16]; e->operation = p[17];
    }
    last_event_ns = last;
    return MHW_OK;
}

static unsigned apply_event(const Event *e)
{
    if (e->operation == 'R') {
        if (e->offset) hw.data_read();
        else hw.status_read();
    } else if (!e->offset) {
        hw.status_write((unsigned char)e->value);
        selector = e->value & 0x3f;
    } else {
        /* The DLL silently drops a byte when its delayed FIFO is full. The
         * guest only wrote because our model had room, so let the DLL drain
         * up to 50 ms of discarded chip time; measured drift is a few ms. */
        if (selector == 1) {
            unsigned k;
            for (k = 0; k < 50 && (hw.status_read() & 0x08); k++) {
                int16_t l[48], r[48];
                hw.generate(l, r, (rate + 999) / 1000);
            }
            if (hw.status_read() & 0x08) return MHW_ERR_FIFO;
        }
        hw.data_write((unsigned char)e->value);
    }
    return MHW_OK;
}

static void emit(unsigned count, uint8_t *pcm)
{
    int16_t left[64], right[64];
    while (count) {
        unsigned limit = (rate + 999) / 1000;
        unsigned n = count > limit ? limit : count, i;
        hw.generate(left, right, n);
        for (i = 0; i < n; i++) {
            unsigned l = (uint16_t)left[i], r = (uint16_t)right[i];
            pcm[4*i] = l; pcm[4*i+1] = l >> 8;
            pcm[4*i+2] = r; pcm[4*i+3] = r >> 8;
        }
        current_frame += n; count -= n; pcm += n * 4;
    }
}

static unsigned generate(unsigned count, uint8_t *pcm)
{
    uint64_t end;
    unsigned used = 0;
    if (!initialized || count > MHW_MAX_FRAMES ||
        UINT64_MAX - current_frame < count) return MHW_ERR_ARGUMENT;
    end = current_frame + count;
    while (event_count && events[event_head].frame <= end) {
        Event *e = &events[event_head];
        unsigned n = (unsigned)(e->frame - current_frame), status;
        emit(n, pcm + used * 4u); used += n;
        status = apply_event(e);
        if (status) return status;
        event_head = (event_head + 1) % MHW_MAX_EVENTS; event_count--;
    }
    emit(count - used, pcm + used * 4u);
    /* Do not call Hw_Generate(0): it pumps chip state without advancing time. */
    return MHW_OK;
}

static int response(unsigned op, unsigned seq, unsigned status,
                    const uint8_t *data, unsigned length)
{
    uint8_t header[16];
    mhw_put_u32(header, 12u + length);
    mhw_put_u32(header + 4, op | MHW_RESPONSE);
    mhw_put_u32(header + 8, seq); mhw_put_u32(header + 12, status);
    return fwrite(header, 1, sizeof(header), stdout) == sizeof(header) &&
           (!length || fwrite(data, 1, length, stdout) == length) && !fflush(stdout);
}

static int helper_main(int argc, char **argv)
{
    uint8_t request[MHW_MAX_MESSAGE], reply[12 + MHW_MAX_FRAMES * 4];
    unsigned expected_seq = 1;
    const char *path;
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY); _setmode(_fileno(stdout), _O_BINARY);
#endif
    if (argc == 3 && !strcmp(argv[1], "--check-pe")) {
        return valid_pe(argv[2]) ? 0 : 1;
    }
    if (argc != 3 || strcmp(argv[1], "--dll")) {
        fputs("Usage: ma-hw-helper --dll <M5_EmuHw.dll>\n", stderr);
        return 2;
    }
    path = argv[2];
    if (!start_watchdog()) return 2;
    for (;;) {
        uint8_t size_bytes[4];
        unsigned length, op, seq, status = MHW_OK, out_length = 0;
        int first = fgetc(stdin);
        if (first == EOF) hard_exit(0);
        arm_watchdog(1);
        size_bytes[0] = (uint8_t)first;
        if (fread(size_bytes + 1, 1, 3, stdin) != 3) hard_exit(2);
        length = mhw_get_u32(size_bytes);
        if (length < 8 || length > sizeof(request)) hard_exit(2);
        if (fread(request, 1, length, stdin) != length) hard_exit(2);
        op = mhw_get_u32(request); seq = mhw_get_u32(request + 4);
        if (seq != expected_seq++ || !seq) status = MHW_ERR_PROTOCOL;
        else if (op == MHW_INIT && length == 24) {
            status = initialize(mhw_get_u32(request + 8),
                                mhw_get_u32(request + 12),
                                mhw_get_u64(request + 16), path);
            if (!status) {
                mhw_put_u32(reply, (unsigned)dll_info);
                mhw_put_u32(reply + 4, hw.status_read()); out_length = 8;
            }
        } else if (op == MHW_BATCH) {
            status = enqueue(request + 8, length - 8);
        } else if (op == MHW_GENERATE && length == 12) {
            unsigned count = mhw_get_u32(request + 8);
            status = generate(count, reply + 12);
            if (!status) {
                mhw_put_u32(reply, count); mhw_put_u32(reply + 4, hw.status_read());
                mhw_put_u32(reply + 8, callbacks); out_length = 12 + count * 4;
            }
        } else if (op == MHW_RESET && length == 16 && initialized) {
            unsigned saved_rate = rate, saved_generation = generation;
            hw.term(); initialized = 0;
            status = initialize(saved_rate, saved_generation,
                                mhw_get_u64(request + 8), path);
            if (!status) {
                mhw_put_u32(reply, (unsigned)dll_info);
                mhw_put_u32(reply + 4, hw.status_read()); out_length = 8;
            }
        } else if (op == MHW_QUIT && length == 8) {
            if (!response(op, seq, MHW_OK, NULL, 0)) hard_exit(2);
            hard_exit(0);
        } else status = MHW_ERR_PROTOCOL;
        if (!response(op, seq, status, reply, status ? 0 : out_length)) hard_exit(2);
        if (status) hard_exit(status);
        arm_watchdog(0);
    }
}

#ifndef MHW_MAIN_FUNCTION
#define MHW_MAIN_FUNCTION helper_main
#endif
#ifdef _WIN32
int wmain(int argc, wchar_t **wide_argv)
{
    char **argv = calloc((size_t)argc + 1, sizeof(*argv));
    int i, code;
    if (!argv) hard_exit(2);
    for (i = 0; i < argc; i++) {
        int n = WideCharToMultiByte(CP_UTF8, 0, wide_argv[i], -1, NULL, 0, NULL, NULL);
        argv[i] = n ? malloc((size_t)n) : NULL;
        if (!argv[i] || !WideCharToMultiByte(CP_UTF8, 0, wide_argv[i], -1,
                                            argv[i], n, NULL, NULL)) hard_exit(2);
    }
    code = MHW_MAIN_FUNCTION(argc, argv);
    hard_exit((unsigned)code);
    return code;
}
#else
int main(int argc, char **argv)
{
    int code = MHW_MAIN_FUNCTION(argc, argv);
    hard_exit((unsigned)code);
    return code;
}
#endif
