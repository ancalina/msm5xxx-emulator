"""Compile the production source-gated shared LCD/audio dispatch helpers."""
from __future__ import annotations
from native_source import read_native_source

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


class SharedAudioLCDNativeTests(unittest.TestCase):
    def test_ma2_shared_dispatch_and_lcd_fallbacks(self) -> None:
        native = Path(__file__).resolve().parents[1] / "native/qemu"
        source = read_native_source(native / "msm5xxx-poc.c", encoding="utf-8")

        def function(name: str) -> str:
            match = re.search(r"^(?:static )?[^;\n]*\b" + name + r"\([^;]*?\)\n\{", source, re.M)
            self.assertIsNotNone(match, name)
            start = source.index("{", match.start())
            depth, cursor = 1, start + 1
            while depth:
                depth += (source[cursor] == "{") - (source[cursor] == "}")
                cursor += 1
            return source[match.start():cursor]

        helpers = "\n".join(function(name) for name in (
            "msm5xxx_poc_ma5_shared_lcd_port",
            "msm5xxx_poc_ma5_shared_lcd_route",
            "msm5xxx_poc_ma5_shared_lcd_read",
            "msm5xxx_poc_ma5_shared_lcd_write",
        ))
        harness = r'''#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef uint64_t hwaddr;
typedef int MemTxAttrs;
typedef enum { MEMTX_OK, MEMTX_ERROR } MemTxResult;
typedef struct { int unused; } MemoryRegion;
typedef struct CPUState { bool running; } CPUState;
typedef struct {
    bool audio_enabled, audio_ma2, audio_ma3, audio_ma5, audio_shared_lcd;
    bool ma5_byte_ns;
    uint32_t audio_base, audio_data_offset;
    uint8_t backing[16];
} MSM5xxxPOCMachineState;
typedef struct { MSM5xxxPOCMachineState *machine; unsigned index; } MSM5xxxPOCLCDPort;
typedef struct { int placeholder; } MemoryRegionOps;
static const uint64_t msm5xxx_poc_lcd_bases[] = {0x02000000, 0x02800000, 0x02c00000};
#define MSM5XXX_POC_LCD_PORTS 3
#define MSM5XXX_POC_LCD_SIZE 0x1000
#define CPU(p) (p)
static bool in_vcpu = true;
static unsigned lcd_reads, lcd_writes, audio_reads, audio_writes, opaque_reads, opaque_writes;
static uint64_t lcd_read_value = 0xA55A;
static bool audio_read_supported = true, audio_write_supported = true;
static uint64_t msm5xxx_poc_lcd_read(void *opaque, hwaddr offset, unsigned size) {
    MSM5xxxPOCLCDPort *port = opaque; (void)offset; (void)size; lcd_reads++;
    return lcd_read_value + port->index;
}
static void msm5xxx_poc_lcd_write(void *opaque, hwaddr offset, uint64_t value, unsigned size) {
    MSM5xxxPOCLCDPort *port = opaque; (void)offset; (void)value; (void)size; (void)port; lcd_writes++;
}
static bool msm5xxx_poc_audio_read_owned(MSM5xxxPOCMachineState *s, hwaddr offset,
                                         unsigned size, uint64_t *value) {
    audio_reads++;
    if (!s->audio_ma2 || offset != s->audio_data_offset || size != 1 ||
        !audio_read_supported || !in_vcpu) return false;
    *value = 0xB000 + offset; return true;
}
static bool msm5xxx_poc_audio_write_owned(MSM5xxxPOCMachineState *s, hwaddr offset,
                                          uint64_t value, unsigned size) {
    (void)value; audio_writes++;
    return s->audio_ma2 && size == 1 &&
           (offset == 0 || offset == s->audio_data_offset) &&
           audio_write_supported && in_vcpu;
}
static MemTxResult msm5xxx_poc_audio_opaque_read(MSM5xxxPOCMachineState *s,
        hwaddr offset, uint64_t *value, unsigned size, MemTxAttrs attrs) {
    (void)s; (void)size; (void)attrs; opaque_reads++; *value = 0xC000 + offset; return MEMTX_OK;
}
static MemTxResult msm5xxx_poc_audio_opaque_write(MSM5xxxPOCMachineState *s,
        hwaddr offset, uint64_t value, unsigned size, MemTxAttrs attrs) {
    (void)s; (void)offset; (void)value; (void)size; (void)attrs; opaque_writes++; return MEMTX_OK;
}
''' + helpers + r'''
int main(void) {
    MSM5xxxPOCMachineState s = {0};
    s.audio_enabled = s.audio_ma2 = s.audio_shared_lcd = true;
    s.audio_base = 0x02000000; s.audio_data_offset = 2;
    MSM5xxxPOCLCDPort port = {.machine = &s, .index = 0};
    uint64_t value = 0;
    assert(msm5xxx_poc_ma5_shared_lcd_port(&s) == 0);

    /* The index and data addresses select the MA2 register protocol. */
    assert(msm5xxx_poc_ma5_shared_lcd_read(&port, 0, &value, 1, 0) == MEMTX_OK);
    assert(value == lcd_read_value && audio_reads == 1 && lcd_reads == 1);
    assert(msm5xxx_poc_ma5_shared_lcd_write(&port, 2, 0x55, 1, 0) == MEMTX_OK);
    assert(audio_writes == 1 && lcd_writes == 0);
    assert(msm5xxx_poc_ma5_shared_lcd_read(&port, 2, &value, 1, 0) == MEMTX_OK);
    assert(value == 0xB002 && audio_reads == 2 && lcd_reads == 1);

    /* Unsupported device reads and writes retain the original LCD behavior. */
    audio_read_supported = false; value = 0;
    assert(msm5xxx_poc_ma5_shared_lcd_read(&port, 2, &value, 1, 0) == MEMTX_OK);
    assert(value == lcd_read_value && lcd_reads == 2);
    audio_write_supported = false;
    assert(msm5xxx_poc_ma5_shared_lcd_write(&port, 2, 0x66, 1, 0) == MEMTX_OK);
    assert(lcd_writes == 1);

    /* Unmapped addresses and non-vCPU accesses stay on the LCD path. */
    audio_read_supported = true; audio_write_supported = true;
    value = 0;
    assert(msm5xxx_poc_ma5_shared_lcd_read(&port, 1, &value, 1, 0) == MEMTX_OK);
    assert(value == lcd_read_value && lcd_reads == 3);
    in_vcpu = false; value = 0;
    assert(msm5xxx_poc_ma5_shared_lcd_read(&port, 2, &value, 1, 0) == MEMTX_OK);
    assert(value == lcd_read_value && lcd_reads == 4); in_vcpu = true;

    /* MA3 and MA5 use the same address-selected index/data port layout. */
    s.audio_ma2 = false; s.audio_ma3 = true; value = 0;
    assert(msm5xxx_poc_ma5_shared_lcd_read(&port, 2, &value, 1, 0) == MEMTX_OK);
    assert(value == 0xC002 && opaque_reads == 1);
    assert(msm5xxx_poc_ma5_shared_lcd_write(&port, 2, 1, 1, 0) == MEMTX_OK && opaque_writes == 1);
    s.audio_ma3 = false; s.audio_ma5 = true;
    assert(msm5xxx_poc_ma5_shared_lcd_read(&port, 0, &value, 1, 0) == MEMTX_OK);
    assert(opaque_reads == 2);

    s.audio_ma5 = false; s.audio_ma2 = true;
    assert(msm5xxx_poc_ma5_shared_lcd_read(&port, 2, &value, 1, 0) == MEMTX_OK);
    assert(audio_reads == 5);
    s.audio_base = 0x02000FFF;
    assert(msm5xxx_poc_ma5_shared_lcd_port(&s) == -1);
    return 0;
}
'''
        temporary_root = Path(os.environ.get("TMPDIR", Path(__file__).resolve().parents[2] / "tmp"))
        temporary_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temporary_root) as temporary:
            c_file = Path(temporary) / "shared-audio.c"
            binary = Path(temporary) / "shared-audio"
            c_file.write_text(harness, encoding="utf-8")
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                            "-o", str(binary), str(c_file)], check=True, capture_output=True, text=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
