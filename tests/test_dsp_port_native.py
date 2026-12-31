"""Compile the DSP port block against synthetic apertures."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from native_source import read_native_source


def function(source, name):
    match = re.search(r"^(?:static\s+)?[\w\s*]+\b" + re.escape(name) + r"\(",
                      source, re.M)
    assert match, name
    opening = source.index("{", match.start())
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


class DspPortNativeTests(unittest.TestCase):
    def test_download_ready_mailbox_response_and_interrupt(self):
        native = Path(__file__).resolve().parents[1] / "native/qemu"
        source = read_native_source(native / "msm5xxx-poc.c")
        names = ("msm5xxx_poc_dsp_port_read", "msm5xxx_poc_dsp_port_write",
                 "msm5xxx_poc_dsp_port_ack",
                 "msm5xxx_poc_dsp_port_host_read",
                 "msm5xxx_poc_dsp_port_host_write",
                 "msm5xxx_poc_dsp_port_host_demod_read",
                 "msm5xxx_poc_dsp_port_host_demod_write",
                 "msm5xxx_poc_dsp_port_host_readback_read",
                 "msm5xxx_poc_dsp_port_host_readback_write",
                 "msm5xxx_poc_dsp_port_host_status_read",
                 "msm5xxx_poc_dsp_port_host_status_write")
        code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint64_t hwaddr;
typedef struct MSM5xxxPOCMachineState MSM5xxxPOCMachineState;
typedef struct { MSM5xxxPOCMachineState *machine; unsigned index; } PortContext;
typedef struct {
    uint32_t mailbox, response, irq_mask, pending;
    bool held, uploaded;
    uint8_t backing[4][0x4000];
    PortContext context[4];
    uint16_t host_audio_address, host_audio_words[0x1000];
    uint16_t host_demod_address, host_demod_words[0x1000];
    uint16_t host_readback_address;
    uint8_t host_demod_status, host_readback_mode, host_status_value;
} DspPort;
typedef DspPort MSM5xxxPOCDspPort;
struct MSM5xxxPOCMachineState { DspPort dsp_port; };
static const hwaddr dsp_port_bases[] = {
    0x50000000, 0x50200000, 0x50400000, 0x50c00000
};
static const unsigned dsp_port_sizes[] = { 0x4000, 0x4000, 0x1000, 0x1000 };
static unsigned irq_calls;
static uint64_t msm5xxx_poc_backing_read(const uint8_t *bytes, hwaddr offset,
                                         unsigned size) {
    uint64_t value = 0;
    for (unsigned i = 0; i < size; i++) value |= (uint64_t)bytes[offset + i] << (8 * i);
    return value;
}
static void msm5xxx_poc_backing_write(uint8_t *bytes, hwaddr offset,
                                      uint64_t value, unsigned size) {
    for (unsigned i = 0; i < size; i++) bytes[offset + i] = value >> (8 * i);
}
static void msm5xxx_poc_boot_events_irq(MSM5xxxPOCMachineState *s) {
    (void)s; irq_calls++;
}
''' + "\n".join(function(source, name) for name in names) + r'''
int main(void) {
    MSM5xxxPOCMachineState s = {0};
    s.dsp_port.mailbox = 0x502015ee;
    s.dsp_port.response = 0x50400638;
    s.dsp_port.irq_mask = 0x08000000;
    for (unsigned i = 0; i < 4; i++) {
        s.dsp_port.context[i].machine = &s;
        s.dsp_port.context[i].index = i;
    }
    PortContext *program = &s.dsp_port.context[0];
    PortContext *data = &s.dsp_port.context[1];
    PortContext *modules = &s.dsp_port.context[2];
    PortContext *control = &s.dsp_port.context[3];

    msm5xxx_poc_dsp_port_write(control, 0, 1, 4);
    assert(s.dsp_port.held && !s.dsp_port.uploaded);
    assert(msm5xxx_poc_dsp_port_read(data, 0x1514, 2) == 0);
    msm5xxx_poc_dsp_port_write(program, 0x200, 0x1234, 4);
    assert(s.dsp_port.uploaded);
    msm5xxx_poc_dsp_port_write(control, 0x10, 0x1b, 4);
    assert(msm5xxx_poc_dsp_port_read(data, 0x1514, 2) == 0);
    msm5xxx_poc_dsp_port_write(control, 0x10, 0x3b, 4);
    msm5xxx_poc_dsp_port_write(control, 0, 0, 4);
    assert(msm5xxx_poc_dsp_port_read(data, 0x1514, 2) == 1);
    unsigned reset_irq_calls = irq_calls;

    msm5xxx_poc_dsp_port_write(data, 0x15ee, 7, 2);
    msm5xxx_poc_dsp_port_write(control, 8, 0x80000000, 4);
    assert(msm5xxx_poc_dsp_port_read(data, 0x15ee, 2) == 7);
    assert(irq_calls == reset_irq_calls && s.dsp_port.pending == 0);

    for (uint16_t command = 4; command <= 5; command++) {
        msm5xxx_poc_dsp_port_write(data, 0x15ee, command, 2);
        msm5xxx_poc_dsp_port_write(control, 8, 0x80000000, 4);
        assert(msm5xxx_poc_dsp_port_read(data, 0x15ee, 2) == 0);
        assert(irq_calls == reset_irq_calls && s.dsp_port.pending == 0);
    }

    msm5xxx_poc_backing_write(s.dsp_port.backing[2], 0x63c, 0xfeed1234, 4);
    msm5xxx_poc_dsp_port_write(data, 0x15ee, 1, 2);
    msm5xxx_poc_dsp_port_write(control, 8, 0x80000000, 4);
    assert(msm5xxx_poc_dsp_port_read(modules, 0x638, 4) == 0xfeed1234);
    assert(msm5xxx_poc_dsp_port_read(data, 0x15ee, 2) == 0);
    assert(s.dsp_port.pending == s.dsp_port.irq_mask &&
           irq_calls == reset_irq_calls + 1);
    msm5xxx_poc_dsp_port_ack(&s, 0x08000000);
    assert(s.dsp_port.pending == 0);

    assert(msm5xxx_poc_dsp_port_read(data, 0x4000, 1) == 0);
    msm5xxx_poc_dsp_port_write(data, 0x4000, 1, 1);
    assert(s.dsp_port.pending == 0 && irq_calls == reset_irq_calls + 1);

    msm5xxx_poc_dsp_port_host_write(&s, 8, 0, 2);
    msm5xxx_poc_dsp_port_host_write(&s, 12, 0x1234, 2);
    msm5xxx_poc_dsp_port_host_write(&s, 12, 0xffff, 2);
    assert(s.dsp_port.host_audio_words[0] == 0x1234 &&
           s.dsp_port.host_audio_words[1] == 0xffff &&
           s.dsp_port.host_audio_address == 2);
    msm5xxx_poc_dsp_port_host_write(&s, 8, 0x0fff, 2);
    msm5xxx_poc_dsp_port_host_write(&s, 12, 0xabcd, 2);
    assert(s.dsp_port.host_audio_words[0x0fff] == 0xabcd &&
           s.dsp_port.host_audio_address == 0);
    msm5xxx_poc_dsp_port_host_write(&s, 8, 0, 2);
    assert(msm5xxx_poc_dsp_port_host_read(&s, 12, 2) == 0x1234 &&
           s.dsp_port.host_audio_address == 1);
    assert(msm5xxx_poc_dsp_port_host_read(&s, 8, 2) == 1);

    msm5xxx_poc_dsp_port_host_demod_write(&s, 12, 0, 2);
    msm5xxx_poc_dsp_port_host_demod_write(&s, 16, 0x2357, 2);
    msm5xxx_poc_dsp_port_host_demod_write(&s, 16, 0x9ace, 2);
    assert(s.dsp_port.host_demod_words[0] == 0x2357 &&
           s.dsp_port.host_demod_words[1] == 0x9ace &&
           s.dsp_port.host_demod_address == 2);
    msm5xxx_poc_dsp_port_host_demod_write(&s, 0x1c, 1, 1);
    assert(msm5xxx_poc_dsp_port_host_demod_read(&s, 0x1c, 1) == 1);
    msm5xxx_poc_dsp_port_host_readback_write(&s, 8, 0x0e, 1);
    msm5xxx_poc_dsp_port_host_readback_write(&s, 12, 0, 1);
    assert(msm5xxx_poc_dsp_port_host_readback_read(&s, 8, 2) == 0x2357);
    assert(msm5xxx_poc_dsp_port_host_readback_read(&s, 8, 2) == 0x9ace);
    s.dsp_port.host_status_value = 0x60;
    assert(msm5xxx_poc_dsp_port_host_status_read(&s, 0, 1) == 0x60);
    msm5xxx_poc_dsp_port_host_status_write(&s, 0, 0, 1);
    assert(msm5xxx_poc_dsp_port_host_status_read(&s, 0, 1) == 0x60);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            source_path = Path(directory) / "dsp-port.c"
            binary_path = Path(directory) / "dsp-port"
            source_path.write_text(code)
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Werror", str(source_path),
                            "-o", str(binary_path)], check=True)
            subprocess.run([str(binary_path)], check=True)

    def test_block_init_maps_linked_host_ports(self):
        native = Path(__file__).resolve().parents[1] / "native/qemu"
        source = read_native_source(native / "msm5xxx-poc.c")
        init = (function(source, "msm5xxx_poc_mdsp_init") + "\n" +
                function(source, "msm5xxx_poc_dsp_port_block_init"))
        code = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
typedef uint64_t hwaddr;
typedef struct Object Object;
typedef struct MachineState { int unused; } MachineState;
typedef struct MemoryRegionOps { unsigned kind; } MemoryRegionOps;
typedef struct MemoryRegion {
    const MemoryRegionOps *ops;
    hwaddr base, size;
    unsigned priority;
} MemoryRegion;
typedef struct MSM5xxxPOCMachineState MSM5xxxPOCMachineState;
typedef struct { MSM5xxxPOCMachineState *machine; unsigned index; } PortContext;
typedef struct {
    uint32_t mailbox, host_audio_base, host_demod_base;
    uint32_t host_readback_base, host_status_address;
    MemoryRegion regions[4], host_audio_region, host_demod_region;
    MemoryRegion host_readback_region, host_status_region;
    PortContext context[4];
} DspPort;
struct MSM5xxxPOCMachineState { int cpu; void *boot_nand_word; DspPort dsp_port; };
static const hwaddr dsp_port_bases[] = {
    0x50000000, 0x50200000, 0x50400000, 0x50c00000
};
static const unsigned dsp_port_sizes[] = { 0x4000, 0x4000, 0x1000, 0x1000 };
static const MemoryRegionOps msm5xxx_poc_dsp_port_ops = { 0 };
static const MemoryRegionOps msm5xxx_poc_dsp_port_host_ops = { 1 };
static const MemoryRegionOps msm5xxx_poc_dsp_port_host_demod_ops = { 2 };
static const MemoryRegionOps msm5xxx_poc_dsp_port_host_readback_ops = { 3 };
static const MemoryRegionOps msm5xxx_poc_dsp_port_host_status_ops = { 4 };
static MemoryRegion system_memory;
static unsigned init_count, map_count;
static void error_report(const char *message) { (void)message; }
#define MACHINE(s) ((MachineState *)(s))
#define OBJECT(o) ((Object *)(o))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
static MemoryRegion *get_system_memory(void);
static void memory_region_init_io(MemoryRegion *region, Object *owner,
                                  const MemoryRegionOps *ops, void *opaque,
                                  const char *name, hwaddr size) {
    (void)owner; (void)opaque; (void)name;
    region->ops = ops; region->size = size; init_count++;
}
static MemoryRegion *get_system_memory(void) { return &system_memory; }
static void memory_region_add_subregion_overlap(MemoryRegion *parent,
                                                 hwaddr base,
                                                 MemoryRegion *region,
                                                 int priority) {
    assert(parent == &system_memory);
    region->base = base; region->priority = priority; map_count++;
}
''' + init + r'''
int main(void) {
    MSM5xxxPOCMachineState s = {0};
    s.dsp_port.mailbox = 0x50201500;
    s.boot_nand_word = &s;
    s.dsp_port.host_audio_base = 0x03412000;
    s.dsp_port.host_demod_base = 0x03302000;
    s.dsp_port.host_readback_base = 0x03750010;
    s.dsp_port.host_status_address = 0x0375000c;
    msm5xxx_poc_dsp_port_block_init(&s);
    assert(init_count == 8 && map_count == 8);
    assert(s.dsp_port.regions[0].base == 0x50000000 &&
           s.dsp_port.regions[0].size == 0x4000 &&
           s.dsp_port.regions[0].priority == 3);
    assert(s.dsp_port.regions[1].base == 0x50200000 &&
           s.dsp_port.regions[1].size == 0x4000 &&
           s.dsp_port.regions[1].priority == 3);
    assert(s.dsp_port.regions[2].base == 0x50400000 &&
           s.dsp_port.regions[2].size == 0x1000 &&
           s.dsp_port.regions[2].priority == 3);
    assert(s.dsp_port.regions[3].base == 0x50c00000 &&
           s.dsp_port.regions[3].size == 0x1000 &&
           s.dsp_port.regions[3].priority == 3);
    assert(s.dsp_port.host_audio_region.base == 0x03412000 &&
           s.dsp_port.host_audio_region.size == 0x20 &&
           s.dsp_port.host_audio_region.ops->kind == 1 &&
           s.dsp_port.host_audio_region.priority == 3);
    assert(s.dsp_port.host_demod_region.base == 0x03302000 &&
           s.dsp_port.host_demod_region.size == 0x20 &&
           s.dsp_port.host_demod_region.ops->kind == 2 &&
           s.dsp_port.host_demod_region.priority == 3);
    assert(s.dsp_port.host_readback_region.base == 0x03750010 &&
           s.dsp_port.host_readback_region.size == 0x20 &&
           s.dsp_port.host_readback_region.ops->kind == 3 &&
           s.dsp_port.host_readback_region.priority == 3);
    assert(s.dsp_port.host_status_region.base == 0x0375000c &&
           s.dsp_port.host_status_region.size == 1 &&
           s.dsp_port.host_status_region.ops->kind == 4 &&
           s.dsp_port.host_status_region.priority == 3);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            source_path = Path(directory) / "dsp-port-map.c"
            binary_path = Path(directory) / "dsp-port-map"
            source_path.write_text(code)
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Werror", str(source_path),
                            "-o", str(binary_path)], check=True)
            subprocess.run([str(binary_path)], check=True)
