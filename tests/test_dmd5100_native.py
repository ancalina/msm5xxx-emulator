"""Compile and exercise the native DMD register protocols without QEMU."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

class DMDPortNativeTests(unittest.TestCase):
    def test_program_stream_readback_and_virtual_completion(self):
        source = (
            Path(__file__).resolve().parents[1]
            / "native/qemu/msm5xxx-poc-display.c"
        ).read_text()
        header = (
            Path(__file__).resolve().parents[1]
            / "native/qemu/msm5xxx-poc-internal.h"
        ).read_text()

        def function(name):
            matches = list(re.finditer(
                r"(?m)^(?:static\s+)?(?:MemTxResult|uint64_t|hwaddr|void)\s+"
                + re.escape(name) + r"\(",
                source,
            ))
            self.assertTrue(matches, name)
            start = matches[-1].start()
            brace = source.index("{", matches[-1].end())
            depth, end = 1, brace + 1
            while depth:
                depth += (source[end] == "{") - (source[end] == "}")
                end += 1
            return source[start:end]

        ports = re.search(
            r"static const hwaddr dmd_program_ports\[\] = \{[^}]+\};",
            source,
        )
        self.assertIsNotNone(ports)
        names = (
            "msm5xxx_poc_dmd_program_port_address",
            "msm5xxx_poc_dmd_program_regions",
            "msm5xxx_poc_dmd_program_reset",
            "msm5xxx_poc_dmd_program_forward",
            "msm5xxx_poc_dmd_program_write",
            "msm5xxx_poc_dmd_program_read",
            "msm5xxx_poc_dmd_5500_start_write",
            "msm5xxx_poc_dmd_5500_completion_read",
            "msm5xxx_poc_dmd_5500_completion_write",
            "msm5xxx_poc_dmd_5500_status_read",
            "msm5xxx_poc_dmd_5500_complete",
        )
        functions = "\n".join(function(name) for name in names)
        latency = re.search(r"#define DMD5500_COMPLETION_NS [^\n]+", header)
        self.assertIsNotNone(latency)
        max_words = re.search(
            r"#define MSM5XXX_POC_DMD_PROGRAM_MAX_WORDS [^\n]+", header
        )
        phases = re.search(r"enum \{\s*DMD_PROGRAM_IDLE,[\s\S]*?\n\};", header)
        self.assertIsNotNone(max_words)
        self.assertIsNotNone(phases)
        harness = r'''
#include <assert.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define MEMTX_OK 0
#define MEMTX_ERROR 1
#define DEVICE_LITTLE_ENDIAN 0
#define QEMU_CLOCK_VIRTUAL 0
''' + max_words.group(0) + "\n" + phases.group(0) + r'''
typedef uint64_t hwaddr;
typedef int MemTxResult;
typedef struct { unsigned marker; } MemTxAttrs;
typedef struct { bool enabled; } MemoryRegion;
typedef struct QEMUTimer { unsigned marker; } QEMUTimer;
typedef struct MSM5xxxPOCMachineState MSM5xxxPOCMachineState;
typedef struct {
    MSM5xxxPOCMachineState *machine;
    unsigned index;
    MemoryRegion *target;
    hwaddr target_offset;
} MSM5xxxPOCDMDProgramPort;
typedef unsigned MemOp;
#define MO_LE 0
typedef struct { MemoryRegion *mr; hwaddr offset_within_region; uint64_t size; } MemoryRegionSection;
typedef struct {
    MSM5xxxPOCMachineState *machine;
    bool moved;
    bool completion;
} MSM5xxxPOCDMD5500Port;
struct MSM5xxxPOCMachineState {
    bool dmd_programming_mapped, dmd_program_readback_760;
    uint16_t *dmd_program_words;
    unsigned dmd_program_word_count, dmd_program_phase;
    unsigned dmd_program_even_reads, dmd_program_odd_reads;
    unsigned dmd_program_data_port;
    bool dmd_program_status_pending;
    MemoryRegion dmd_program_region[5];
    bool dmd_5500_pending, dmd_5500_complete, dmd_5500_moved;
    QEMUTimer *dmd_5500_timer;
    uint64_t dmd_5500_starts, dmd_5500_responses, dmd_5500_rejections;
};
static MSM5xxxPOCMachineState *active;
static int address_space_memory;
static uint8_t backing[0x10000];
static int64_t virtual_now = 700;
static int64_t timer_deadline = -1;
static void memory_region_set_enabled(MemoryRegion *region, bool enabled) {
    region->enabled = enabled;
}
static void msm5xxx_poc_backing_write(uint8_t *bytes, hwaddr offset,
                                      uint64_t value, unsigned size) {
    for (unsigned n = 0; n < size; n++) bytes[offset + n] = value >> (8 * n);
}
static uint64_t msm5xxx_poc_backing_read(const uint8_t *bytes, hwaddr offset,
                                         unsigned size) {
    uint64_t value = 0;
    for (unsigned n = 0; n < size; n++) value |= (uint64_t)bytes[offset + n] << (8 * n);
    return value;
}
static MemTxResult address_space_write(void *space, hwaddr address,
                                       MemTxAttrs attrs, const uint8_t *bytes,
                                       unsigned size) {
    (void)space; (void)attrs;
    for (unsigned n = 0; n < ARRAY_SIZE(active->dmd_program_region); n++)
        assert(!active->dmd_program_region[n].enabled);
    assert(address >= 0x03000000 && address + size <= 0x03010000);
    memcpy(backing + address - 0x03000000, bytes, size);
    return MEMTX_OK;
}
static MemTxResult address_space_read(void *space, hwaddr address,
                                      MemTxAttrs attrs, uint8_t *bytes,
                                      unsigned size) {
    (void)space; (void)attrs;
    for (unsigned n = 0; n < ARRAY_SIZE(active->dmd_program_region); n++)
        assert(!active->dmd_program_region[n].enabled);
    assert(address >= 0x03000000 && address + size <= 0x03010000);
    memcpy(bytes, backing + address - 0x03000000, size);
    return MEMTX_OK;
}
/* The first page is device registers, the rest is RAM. */
static MemoryRegion below[2];
static unsigned finds, dispatches;
static int get_system_memory(void) { return 0; }
static uint64_t int128_get64(uint64_t value) { return value; }
static MemOp size_memop(unsigned size) { return size; }
static void memory_region_unref(MemoryRegion *region) { (void)region; }
static MemoryRegionSection memory_region_find(int space, hwaddr address, uint64_t size) {
    (void)space; finds++;
    for (unsigned n = 0; n < ARRAY_SIZE(active->dmd_program_region); n++)
        assert(!active->dmd_program_region[n].enabled);
    return (MemoryRegionSection){&below[address >= 0x03000400], address - 0x03000000, size};
}
static bool memory_region_is_ram(MemoryRegion *region) { return region == &below[1]; }
static uint8_t *memory_region_get_ram_ptr(MemoryRegion *region) { (void)region; return backing; }
static void memory_region_set_dirty(MemoryRegion *region, hwaddr offset, unsigned size) {
    (void)region; (void)offset; (void)size;
}
static void stn_le_p(uint8_t *bytes, unsigned size, uint64_t value) {
    msm5xxx_poc_backing_write(bytes, 0, value, size);
}
static uint64_t ldn_le_p(const uint8_t *bytes, unsigned size) {
    return msm5xxx_poc_backing_read(bytes, 0, size);
}
static MemTxResult memory_region_dispatch_write(MemoryRegion *region, hwaddr offset, uint64_t value,
                                                MemOp op, MemTxAttrs attrs) {
    (void)attrs; assert(region == &below[0]); dispatches++;
    msm5xxx_poc_backing_write(backing, offset, value, op);
    return MEMTX_OK;
}
static MemTxResult memory_region_dispatch_read(MemoryRegion *region, hwaddr offset, uint64_t *value,
                                               MemOp op, MemTxAttrs attrs) {
    (void)attrs; assert(region == &below[0]); dispatches++;
    *value = msm5xxx_poc_backing_read(backing, offset, op);
    return MEMTX_OK;
}
static int64_t qemu_clock_get_ns(int clock) {
    assert(clock == QEMU_CLOCK_VIRTUAL);
    return virtual_now;
}
static void timer_mod_ns(QEMUTimer *timer, int64_t deadline) {
    assert(timer);
    timer_deadline = deadline;
}
''' + ports.group(0) + "\n" + latency.group(0) + "\n" + functions + r'''
static void check_upload(unsigned reset_width) {
    MSM5xxxPOCMachineState state = {0};
    uint16_t words[MSM5XXX_POC_DMD_PROGRAM_MAX_WORDS] = {0};
    MSM5xxxPOCDMDProgramPort port[5];
    state.dmd_programming_mapped = true;
    state.dmd_program_words = words;
    active = &state;
    for (unsigned n = 0; n < 5; n++) port[n] = (MSM5xxxPOCDMDProgramPort){&state, n, NULL, 0};
    msm5xxx_poc_dmd_program_reset(&state);
    assert(msm5xxx_poc_dmd_program_port_address(&state, 0) == 0x0300004c);
    assert(msm5xxx_poc_dmd_program_port_address(&state, 3) == 0x030007e8);
    assert(msm5xxx_poc_dmd_program_write(&port[2], 0, 0, 1,
                                          (MemTxAttrs){0}) == MEMTX_OK);
    assert(state.dmd_program_phase == DMD_PROGRAM_HOLD);
    assert(msm5xxx_poc_dmd_program_write(&port[0], 0, 0, 2,
                                          (MemTxAttrs){0}) == MEMTX_OK);
    assert(state.dmd_program_phase == DMD_PROGRAM_STREAM);
    for (unsigned n = 0; n < 4; n++)
        assert(msm5xxx_poc_dmd_program_write(&port[1], 0, 0x1100 + n, 2,
                                              (MemTxAttrs){0}) == MEMTX_OK);
    assert(state.dmd_program_word_count == 4);
    assert(msm5xxx_poc_dmd_program_write(&port[3], 0, 0x0e, 1,
                                          (MemTxAttrs){0}) == MEMTX_OK);
    assert(msm5xxx_poc_dmd_program_write(&port[4], 0, 0, 1,
                                          (MemTxAttrs){0}) == MEMTX_OK);
    uint64_t value = 9;
    assert(msm5xxx_poc_dmd_program_read(&port[3], 0, &value, 1,
                                         (MemTxAttrs){0}) == MEMTX_OK);
    assert(value == 0);
    for (unsigned n = 0; n < 2; n++) {
        assert(msm5xxx_poc_dmd_program_read(&port[3], 0, &value, 2,
                                             (MemTxAttrs){0}) == MEMTX_OK);
        assert(value == 0x1101 + 2 * n);
    }
    assert(msm5xxx_poc_dmd_program_write(&port[4], 0, 0, reset_width,
                                          (MemTxAttrs){0}) == MEMTX_OK);
    for (unsigned n = 0; n < 2; n++) {
        assert(msm5xxx_poc_dmd_program_read(&port[4], 0, &value, 2,
                                             (MemTxAttrs){0}) == MEMTX_OK);
        assert(value == 0x1100 + 2 * n);
    }
    assert(state.dmd_program_phase == DMD_PROGRAM_DONE);
    /* Each port looks below itself once; later accesses reach the same bytes. */
    finds = dispatches = 0;
    for (unsigned n = 0; n < 5; n++) {
        hwaddr address = msm5xxx_poc_dmd_program_port_address(&state, n);
        port[n] = (MSM5xxxPOCDMDProgramPort){&state, n, NULL, 0};
        for (unsigned round = 1; round <= 3; round++) {
            value = 0x1230 + round;
            assert(msm5xxx_poc_dmd_program_forward(&port[n], 0, &value, 2,
                                                    (MemTxAttrs){0}, true) == MEMTX_OK);
            assert(msm5xxx_poc_backing_read(backing, address - 0x03000000, 2) == value);
            value = 0;
            assert(msm5xxx_poc_dmd_program_forward(&port[n], 0, &value, 2,
                                                    (MemTxAttrs){0}, false) == MEMTX_OK);
            assert(value == 0x1230 + round);
        }
        assert(finds == n + 1);
    }
    assert(dispatches && dispatches < 25);
}

int main(void) {
    check_upload(1);
    check_upload(2);
    MSM5xxxPOCMachineState state = {0};
    active = &state;
    QEMUTimer timer = {0};
    state.dmd_5500_timer = &timer;
    MSM5xxxPOCDMD5500Port start = {&state, true, false};
    MSM5xxxPOCDMD5500Port completion = {&state, true, true};
    assert(msm5xxx_poc_dmd_5500_status_read(&state, 0, 2) == 0x6c);
    msm5xxx_poc_dmd_5500_start_write(&start, 0, 0, 2);
    assert(state.dmd_5500_pending && state.dmd_5500_starts == 1);
    assert(timer_deadline == virtual_now + DMD5500_COMPLETION_NS);
    assert(msm5xxx_poc_dmd_5500_completion_read(&completion, 0, 2) == 0);
    msm5xxx_poc_dmd_5500_complete(&state);
    assert(!state.dmd_5500_pending && state.dmd_5500_responses == 1);
    assert(msm5xxx_poc_dmd_5500_completion_read(&completion, 0, 2) == UINT16_MAX);
    msm5xxx_poc_dmd_5500_completion_write(&completion, 0, 0, 2);
    assert(!state.dmd_5500_complete);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "check.c").write_text(harness)
            compiled = subprocess.run([
                "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-parameter", str(path / "check.c"),
                "-o", str(path / "check"),
            ], capture_output=True, timeout=10)
            self.assertEqual(compiled.returncode, 0, compiled.stderr.decode())
            subprocess.run([str(path / "check")], check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
