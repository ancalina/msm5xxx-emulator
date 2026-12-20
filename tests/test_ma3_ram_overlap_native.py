"""Exercise MA3 index/data ports and RAM fallback in the overlapping window."""
from native_source import read_native_source
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


class MA3RAMOverlapNativeTests(unittest.TestCase):
    def test_ports_follow_aperture_layout_and_other_bytes_remain_ram(self):
        native = Path(__file__).resolve().parents[1] / "native/qemu"
        source = read_native_source(native / "msm5xxx-poc.c") + \
            (native / "msm5xxx-poc-audio.c").read_text()

        def function(name):
            match = re.search(r"^(?:static )?[A-Za-z_]\w*\s+" + name +
                              r"\([^;]*?\)\n\{", source, re.MULTILINE)
            self.assertIsNotNone(match, name)
            opening = source.index("{", match.start())
            depth, end = 1, opening + 1
            while depth:
                depth += (source[end] == "{") - (source[end] == "}")
                end += 1
            return source[match.start():end]

        helpers = "\n".join((
            function("msm5xxx_poc_backing_read"),
            function("msm5xxx_poc_backing_write"),
            function("msm5xxx_poc_audio_ram_overlap_read"),
            function("msm5xxx_poc_audio_ram_overlap_write"),
            function("msm5xxx_poc_ma3_ram_overlap_profile_valid"),
        ))
        harness = r'''#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef uint64_t hwaddr;
typedef int MemTxAttrs;
typedef enum { MEMTX_OK, MEMTX_ERROR } MemTxResult;
typedef struct MemoryRegion { uint8_t *data; } MemoryRegion;
typedef struct MachineState { uint64_t ram_size; MemoryRegion *ram; } MachineState;
typedef struct {
    MachineState machine;
    MemoryRegion *ram;
    uint32_t ram_base, audio_base, ram_reserved_size;
    uint8_t audio_data_offset;
    bool audio_ma3, memory_profile_enabled;
} MSM5xxxPOCMachineState;
#define MACHINE(s) (&(s)->machine)
static uint8_t *memory_region_get_ram_ptr(MemoryRegion *r) { return r->data; }
static bool qemu_in_vcpu_thread(void) { return true; }
static unsigned dirty_count;
static uint64_t dirty_offset, dirty_size;
static void memory_region_set_dirty(MemoryRegion *r, hwaddr at, hwaddr size) {
    assert(r && size); dirty_count++; dirty_offset = at; dirty_size = size;
}
static unsigned port_reads, port_writes;
static MemTxResult msm5xxx_poc_audio_opaque_read(void *opaque, hwaddr offset,
        uint64_t *value, unsigned size, MemTxAttrs attrs) {
    (void)opaque; (void)attrs;
    assert(size == 1 && (offset == 0 || offset == 2));
    port_reads++; *value = 0xa0 + offset; return MEMTX_OK;
}
static MemTxResult msm5xxx_poc_audio_opaque_write(void *opaque, hwaddr offset,
        uint64_t value, unsigned size, MemTxAttrs attrs) {
    (void)opaque; (void)attrs;
    assert(size == 1 && (offset == 0 || offset == 2) && value == 0x5a);
    port_writes++; return MEMTX_OK;
}
''' + helpers + r'''
int main(void) {
    static uint8_t bytes[0x00800000];
    MemoryRegion ram = {.data = bytes};
    MSM5xxxPOCMachineState s = {0};
    uint64_t value = 0;
    s.machine.ram_size = sizeof(bytes); s.machine.ram = &ram; s.ram = &ram;
    s.ram_base = 0x01000000; s.audio_base = 0x01400000;
    s.audio_data_offset = 2; s.audio_ma3 = true; s.memory_profile_enabled = true;
    assert(msm5xxx_poc_ma3_ram_overlap_profile_valid(&s, sizeof(bytes)));
    assert(!msm5xxx_poc_ma3_ram_overlap_profile_valid(&s, sizeof(bytes) - 1));

    /* The two byte ports are owned by register layout, regardless of guest PC. */
    assert(msm5xxx_poc_audio_ram_overlap_read(&s, 3, &value, 1, 0) == MEMTX_OK);
    assert(value == 0xa0 && port_reads == 1);
    assert(msm5xxx_poc_audio_ram_overlap_read(&s, 5, &value, 1, 0) == MEMTX_OK);
    assert(value == 0xa2 && port_reads == 2);
    assert(msm5xxx_poc_audio_ram_overlap_write(&s, 3, 0x5a, 1, 0) == MEMTX_OK);
    assert(msm5xxx_poc_audio_ram_overlap_write(&s, 5, 0x5a, 1, 0) == MEMTX_OK);
    assert(port_writes == 2 && dirty_count == 0);

    /* Adjacent bytes and unaligned wide accesses retain the RAM path. */
    bytes[0x00400001] = 0x31;
    assert(msm5xxx_poc_audio_ram_overlap_read(&s, 4, &value, 1, 0) == MEMTX_OK);
    assert(value == 0x31 && port_reads == 2);
    assert(msm5xxx_poc_audio_ram_overlap_write(&s, 4, 0x77, 1, 0) == MEMTX_OK);
    assert(bytes[0x00400001] == 0x77 && dirty_count == 1);
    assert(dirty_offset == 0x00400001 && dirty_size == 1);
    assert(msm5xxx_poc_audio_ram_overlap_write(&s, 2, 0x44332211, 4, 0) == MEMTX_OK);
    assert(port_writes == 2 && dirty_count == 2 && dirty_size == 4);
    value = 0;
    assert(msm5xxx_poc_audio_ram_overlap_read(&s, 2, &value, 4, 0) == MEMTX_OK);
    assert(value == 0x44332211 && port_reads == 2);
    assert(msm5xxx_poc_audio_ram_overlap_read(&s, 0, NULL, 1, 0) == MEMTX_ERROR);
    assert(msm5xxx_poc_audio_ram_overlap_read(&s, 0, &value, 5, 0) == MEMTX_ERROR);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as temporary:
            c = Path(temporary) / "ma3-overlap.c"
            binary = Path(temporary) / "ma3-overlap"
            c.write_text(harness, encoding="utf-8")
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-pedantic", "-o", str(binary), str(c)],
                           check=True, capture_output=True, text=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
