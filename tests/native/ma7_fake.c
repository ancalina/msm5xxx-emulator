/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Test double only. This is not a synthesizer and contains no vendor data. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t frames, calls, writes, init_count, terminate_count;
static uint8_t registers[16];
static int initialized;
static void log_event(const char *event, uint64_t a, uint64_t b)
{
    const char *name = getenv("MA7_FAKE_LOG");
    if (!name) return;
    FILE *f = fopen(name, "a");
    if (f) { fprintf(f, "%s %llu %llu\n", event, (unsigned long long)a, (unsigned long long)b); fclose(f); }
}
__attribute__((constructor)) static void constructor_marker(void)
{
    const char *name = getenv("MA7_FAKE_CONSTRUCTOR_FILE");
    if (name) { FILE *f = fopen(name, "w"); if (f) { fputs("loaded\n", f); fclose(f); } }
}
int32_t Hw_Initialize(uint32_t rate, uint8_t mode, void (*irq)(void))
{
    if (mode || !irq || (rate != 11025 && rate != 16000 && rate != 22050 && rate != 24000 &&
        rate != 32000 && rate != 44100 && rate != 48000)) return -2;
    if (initialized) return -1;
    if (getenv("MA7_FAKE_INIT_FAIL")) return -1;
    initialized = 1; frames = calls = writes = 0;
    memset(registers, 0, sizeof(registers)); init_count++;
    log_event("init", rate, mode);
    return 0;
}
void Hw_Terminate(void) { initialized = 0; terminate_count++; log_event("terminate", frames, writes); }
void Hw_WriteReg(uint8_t reg, uint8_t value)
{
    if (initialized && reg < 16) { registers[reg] = value; writes++; log_event("write", reg, value); }
}
uint8_t Hw_ReadReg(uint8_t reg) { return reg < 16 ? registers[reg] : 255; }
uint32_t Hw_GetInfo(uint32_t selector, uint32_t argument)
{
    (void)argument;
    return selector == 0 ? 0x00070001 : 0;
}
int64_t DllMain(int64_t instance, int32_t reason)
{
    (void)instance; (void)reason;
    return 1;
}
#ifndef FAKE_OMIT_SETINFO
int32_t Hw_SetInfo(uint32_t selector, uint32_t argument, const void *data)
{
    (void)argument; (void)data;
    return selector == 0 ? 0 : -1;
}
#endif
void Hw_Generate(int16_t *left, int16_t *right, uint32_t count)
{
    if (!initialized || !left || !right) return;
    for (uint32_t i = 0; i < count; i++) {
        int16_t v = (int16_t)((int)((frames + i) % 1000) - 500 + registers[2] * 64);
        left[i] = v; right[i] = (int16_t)-v;
    }
    log_event("generate", frames, count); frames += count; calls++;
}
void Hw_GenerateEx(int32_t **planes, uint32_t count, uint32_t multi)
{
    if (!initialized || !planes || !planes[0] || !planes[1]) return;
    for (uint32_t i = 0; i < count; i++) {
        int32_t v = (int32_t)((int)((frames + i) % 1000) - 500 + registers[2] * 64);
        planes[0][i] = v; planes[1][i] = -v;
        if (multi) for (unsigned p = 2; p < 8; p++) if (planes[p]) planes[p][i] = 0;
    }
    frames += count; calls++;
}
uint64_t Fake_GetGenerateCalls(void) { return calls; }
uint64_t Fake_GetFrames(void) { return frames; }
uint64_t Fake_GetWrites(void) { return writes; }
uint64_t Fake_GetInitCount(void) { return init_count; }
uint64_t Fake_GetTerminateCount(void) { return terminate_count; }
void Fake_Reset(void) { frames = calls = writes = init_count = terminate_count = 0; initialized = 0; }
