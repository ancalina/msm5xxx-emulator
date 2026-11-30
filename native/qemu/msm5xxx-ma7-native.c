/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "msm5xxx-ma7-native.h"
#if defined(__ANDROID__) || defined(MSM5XXX_MA7_NATIVE)
#include <dlfcn.h>
#include <elf.h>
#ifndef ELF64_ST_VISIBILITY
#define ELF64_ST_VISIBILITY(o) ((o) & 0x3)
#endif
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <android/dlext.h>
#endif

#define MAX_LIBRARY (64u * 1024u * 1024u)
#define BLOCK 480u
#ifndef MSM5XXX_MA7_TEST_MACHINE
#define MSM5XXX_MA7_TEST_MACHINE EM_AARCH64
#endif
static const char *const exports[] = {
    "Hw_Initialize", "Hw_Terminate", "Hw_Generate", "Hw_GenerateEx",
    "Hw_WriteReg", "Hw_ReadReg", "Hw_GetInfo", "Hw_SetInfo", "DllMain"
};
static pthread_mutex_t owner = PTHREAD_MUTEX_INITIALIZER;
struct MSM5xxxMA7Native {
    void *handle;
    int fd;
    int32_t (*initialize)(uint32_t, uint8_t, void (*)(void));
    void (*terminate)(void);
    void (*generate)(int16_t *, int16_t *, uint32_t);
    void (*write)(uint8_t, uint8_t);
    uint32_t (*info)(uint32_t, uint32_t);
    int64_t (*attach)(int64_t, int32_t);
};
static bool message(char *error, size_t capacity, const char *text)
{
    if (error && capacity) snprintf(error, capacity, "%s", text);
    return false;
}
static bool region(size_t size, uint64_t offset, uint64_t count)
{
    return offset <= size && count <= size - offset;
}
static bool validate_bytes(const uint8_t *p, size_t size, char *error, size_t cap)
{
    Elf64_Ehdr h;
    unsigned found = 0;
    if (size < sizeof(h)) return message(error, cap, "truncated MA-7 ELF header");
    memcpy(&h, p, sizeof(h));
    if (memcmp(h.e_ident, ELFMAG, SELFMAG) || h.e_ident[EI_CLASS] != ELFCLASS64 ||
        h.e_ident[EI_DATA] != ELFDATA2LSB || h.e_ident[EI_VERSION] != EV_CURRENT ||
        h.e_type != ET_DYN || h.e_machine != MSM5XXX_MA7_TEST_MACHINE ||
        h.e_version != EV_CURRENT || h.e_ehsize != sizeof(h))
        return message(error, cap, "MA-7 library must be ELF64 little-endian aarch64 ET_DYN");
    if (!h.e_phnum || h.e_phnum > 4096 || h.e_phentsize != sizeof(Elf64_Phdr) ||
        !region(size, h.e_phoff, (uint64_t)h.e_phnum * h.e_phentsize) ||
        !h.e_shnum || h.e_shentsize != sizeof(Elf64_Shdr) ||
        !region(size, h.e_shoff, (uint64_t)h.e_shnum * h.e_shentsize))
        return message(error, cap, "invalid MA-7 ELF program/section headers");
    for (unsigned i = 0; i < h.e_phnum; i++) {
        Elf64_Phdr ph;
        memcpy(&ph, p + h.e_phoff + i * sizeof(ph), sizeof(ph));
        if (!region(size, ph.p_offset, ph.p_filesz) || ph.p_filesz > ph.p_memsz ||
            (ph.p_type == PT_LOAD && (ph.p_flags & (PF_W | PF_X)) == (PF_W | PF_X)))
            return message(error, cap, "invalid or writable-executable MA-7 ELF segment");
        if (ph.p_type == PT_DYNAMIC) {
            if (ph.p_filesz % sizeof(Elf64_Dyn))
                return message(error, cap, "invalid MA-7 dynamic table");
            for (uint64_t off = 0; off < ph.p_filesz; off += sizeof(Elf64_Dyn)) {
                Elf64_Dyn d;
                memcpy(&d, p + ph.p_offset + off, sizeof(d));
                if (d.d_tag == DT_NULL) break;
                if (d.d_tag == DT_TEXTREL || (d.d_tag == DT_FLAGS && (d.d_un.d_val & DF_TEXTREL)))
                    return message(error, cap, "MA-7 text relocations are not supported");
            }
        }
    }
    for (unsigned i = 0; i < h.e_shnum; i++) {
        Elf64_Shdr s, strings;
        memcpy(&s, p + h.e_shoff + i * sizeof(s), sizeof(s));
        if (s.sh_type != SHT_DYNSYM) continue;
        if (s.sh_entsize != sizeof(Elf64_Sym) || s.sh_size % sizeof(Elf64_Sym) ||
            !region(size, s.sh_offset, s.sh_size) || s.sh_link >= h.e_shnum)
            return message(error, cap, "invalid MA-7 dynamic symbol table");
        memcpy(&strings, p + h.e_shoff + s.sh_link * sizeof(strings), sizeof(strings));
        if (strings.sh_type != SHT_STRTAB || !region(size, strings.sh_offset, strings.sh_size))
            return message(error, cap, "invalid MA-7 dynamic strings");
        for (uint64_t j = 0; j < s.sh_size; j += sizeof(Elf64_Sym)) {
            Elf64_Sym sym;
            memcpy(&sym, p + s.sh_offset + j, sizeof(sym));
            if (sym.st_name >= strings.sh_size)
                return message(error, cap, "invalid MA-7 symbol name");
            const char *name = (const char *)p + strings.sh_offset + sym.st_name;
            uint64_t name_room = strings.sh_size - sym.st_name;
            if (name_room > 4096) name_room = 4096;
            if (!memchr(name, 0, (size_t)name_room))
                return message(error, cap, "unterminated MA-7 symbol name");
            if (sym.st_shndx == SHN_UNDEF || ELF64_ST_TYPE(sym.st_info) != STT_FUNC ||
                (ELF64_ST_BIND(sym.st_info) != STB_GLOBAL && ELF64_ST_BIND(sym.st_info) != STB_WEAK) ||
                (ELF64_ST_VISIBILITY(sym.st_other) != STV_DEFAULT && ELF64_ST_VISIBILITY(sym.st_other) != STV_PROTECTED))
                continue;
            for (unsigned n = 0; n < sizeof(exports) / sizeof(exports[0]); n++) {
                if (strcmp(name, exports[n])) continue;
                bool executable = false;
                for (unsigned k = 0; k < h.e_phnum; k++) {
                    Elf64_Phdr ph;
                    memcpy(&ph, p + h.e_phoff + k * sizeof(ph), sizeof(ph));
                    if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X) &&
                        sym.st_value >= ph.p_vaddr && sym.st_value - ph.p_vaddr < ph.p_filesz)
                        executable = true;
                }
                if (!executable) return message(error, cap, "MA-7 export is not backed by executable bytes");
                found |= 1u << n;
            }
        }
    }
    if (found != (1u << (sizeof(exports) / sizeof(exports[0]))) - 1)
        return message(error, cap, "MA-7 library lacks required Hw_* exports");
    return true;
}
static int open_validated(const char *path, char *error, size_t cap)
{
    struct stat st;
    int fd;
    if (!path || (fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) < 0) {
        message(error, cap, "cannot open MA-7 library");
        return -1;
    }
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 64 || st.st_size > MAX_LIBRARY) {
        close(fd);
        message(error, cap, "MA-7 library must be a regular file of at most 64 MiB");
        return -1;
    }
    void *data = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (data == MAP_FAILED) {
        close(fd);
        message(error, cap, "cannot read MA-7 library");
        return -1;
    }
    bool valid = validate_bytes(data, (size_t)st.st_size, error, cap);
    munmap(data, (size_t)st.st_size);
    if (!valid) { close(fd); return -1; }
    return fd;
}
bool msm5xxx_ma7_native_validate(const char *path, char *error, size_t cap)
{
    if (error && cap) *error = 0;
    int fd = open_validated(path, error, cap);
    if (fd < 0) return false;
    close(fd);
    return true;
}
static void irq_sink(void) { /* The guest model owns IRQs. */ }
MSM5xxxMA7Native *msm5xxx_ma7_native_open(const char *path, unsigned rate, char *error, size_t cap)
{
    if (error && cap) *error = 0;
    if (pthread_mutex_trylock(&owner)) {
        message(error, cap, "another MA-7 native renderer is already active");
        return NULL;
    }
    int fd = open_validated(path, error, cap);
    MSM5xxxMA7Native *n = NULL;
    if (fd < 0) goto failure;
    n = calloc(1, sizeof(*n));
    if (!n) { message(error, cap, "MA-7 renderer allocation failed"); goto failure; }
#ifdef __ANDROID__
    android_dlextinfo ext = {0};
    ext.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
    ext.library_fd = fd;
    n->handle = android_dlopen_ext(path, RTLD_NOW | RTLD_LOCAL, &ext);
#else
    char descriptor[64];
    snprintf(descriptor, sizeof(descriptor), "/proc/self/fd/%d", fd);
    n->handle = dlopen(descriptor, RTLD_NOW | RTLD_LOCAL);
#endif
    if (!n->handle) { message(error, cap, dlerror()); goto failure; }
#define LOAD(field, name) do { void *symbol = dlsym(n->handle, name); \
    if (!symbol) { message(error, cap, "MA-7 required export resolution failed"); goto failure; } \
    memcpy(&n->field, &symbol, sizeof(symbol)); } while (0)
    LOAD(initialize, "Hw_Initialize"); LOAD(terminate, "Hw_Terminate");
    LOAD(generate, "Hw_Generate"); LOAD(write, "Hw_WriteReg"); LOAD(info, "Hw_GetInfo");
    LOAD(attach, "DllMain");
    /* The library allocates its output buses in DllMain(process attach);
     * the Android loader never calls it, so the host must. */
    n->attach(0, 1);
#undef LOAD
    if (n->initialize(rate, 0, irq_sink) != 0) {
        n->terminate();
        n->attach(0, 0);
        message(error, cap, "MA-7 Hw_Initialize failed");
        goto failure;
    }
    /* Pin the validated inode for the complete loader lifetime. The portable
     * Linux host uses one owner; Android uses the original name plus this FD. */
    n->fd = fd;
    return n;
failure:
    if (fd >= 0) close(fd);
    if (n) { if (n->handle) dlclose(n->handle); free(n); }
    pthread_mutex_unlock(&owner);
    return NULL;
}
void msm5xxx_ma7_native_close(MSM5xxxMA7Native *n)
{
    if (!n) return;
    n->terminate();
    n->attach(0, 0);
    dlclose(n->handle);
    close(n->fd);
    free(n);
    pthread_mutex_unlock(&owner);
}
bool msm5xxx_ma7_native_write(MSM5xxxMA7Native *n, unsigned port, unsigned value)
{
    if (!n || port > 14 || value > 255) return false;
    n->write((uint8_t)port, (uint8_t)value);
    return true;
}
bool msm5xxx_ma7_native_generate(MSM5xxxMA7Native *n, int16_t *stereo, unsigned frames)
{
    if (!n || (!stereo && frames)) return false;
    int16_t left[BLOCK], right[BLOCK];
    while (frames) {
        unsigned count = frames > BLOCK ? BLOCK : frames;
        n->generate(left, right, count);
        for (unsigned i = 0; i < count; i++) {
            *stereo++ = left[i]; *stereo++ = right[i];
        }
        frames -= count;
    }
    return true;
}
uint32_t msm5xxx_ma7_native_info(MSM5xxxMA7Native *n, uint32_t selector, uint32_t argument)
{
    return n ? n->info(selector, argument) : UINT32_MAX;
}
#endif
