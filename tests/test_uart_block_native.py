"""Exercise chip-layout UART wiring and MMIO callbacks with synthetic state."""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


class UARTBlockNativeTest(unittest.TestCase):
    def test_chip_layout_wiring_and_register_behavior(self):
        root = Path(__file__).resolve().parents[1] / 'native/qemu'
        source = (root / 'msm5xxx-poc-uart.c').read_text()
        start = source.index('typedef struct POCUARTBlock {')
        end = source.index('static void poc_uart_update_irq', start)
        definitions = source[start:end]

        def function(name):
            match = re.search(r'^static [^\n]*\b' + name + r'\(', source, re.M)
            self.assertIsNotNone(match, name)
            brace = source.index('{', match.end())
            depth, pos = 1, brace + 1
            while depth:
                depth += (source[pos] == '{') - (source[pos] == '}')
                pos += 1
            return source[match.start():pos]

        self.assertNotIn('object_class_property_add_str(oc, "uart-block"', source)
        harness = r'''
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "msm5xxx-uart.h"
typedef uint64_t hwaddr;
typedef struct { int unused; } MemoryRegion;
typedef struct { uint64_t deadline; bool armed; } QEMUTimer;
typedef struct {
    bool present;
    char variant[32];
    bool has_base;
    uint32_t base;
} MSM5xxxPOCBlockLayout;
typedef struct { MSM5xxxPOCBlockLayout uart; } MSM5xxxPOCChipLayout;
typedef struct {
    bool rex_irq_enabled;
    uint32_t rex_irq_status_address;
    uint16_t rex_irq_pending[3];
    MSM5xxxPOCChipLayout *chip_layout;
} MSM5xxxPOCMachineState;
typedef struct { int unused; } MemoryRegionOps;
#define QEMU_CLOCK_VIRTUAL 0
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define OBJECT(p) (p)
static uint64_t now;
static MemoryRegion system_memory;
static MemoryRegion *mapped_region;
static QEMUTimer timer;
static hwaddr mapped_base;
static unsigned map_count;
static const MemoryRegionOps poc_uart_ops;
static uint64_t qemu_clock_get_ns(int c) { (void)c; return now; }
static void timer_mod_ns(QEMUTimer *t, uint64_t v) { t->armed = true; t->deadline = v; }
static void timer_del(QEMUTimer *t) { t->armed = false; }
static QEMUTimer *timer_new_ns(int c, void (*fn)(void *), void *opaque)
{ (void)c; (void)fn; (void)opaque; return &timer; }
static void *get_system_memory(void) { return &system_memory; }
static void memory_region_init_io(MemoryRegion *region, void *owner,
                                  const void *ops, void *opaque,
                                  const char *name, uint64_t size)
{
    (void)owner; (void)ops; (void)opaque; (void)name;
    assert(size == 0x38);
    mapped_region = region;
}
static void memory_region_add_subregion_overlap(MemoryRegion *system,
                                                hwaddr base,
                                                MemoryRegion *region,
                                                int priority)
{
    assert(system == &system_memory && region == mapped_region && priority == 4);
    mapped_base = base;
    map_count++;
}
static void msm5xxx_poc_rex_irq_update(MSM5xxxPOCMachineState *s) { (void)s; }
'''
        harness += definitions
        harness += r'''
static void poc_uart_timer(void *opaque) { (void)opaque; }
'''
        harness += '\n'.join(function(name) for name in (
            'poc_uart_update_irq', 'poc_uart_tick', 'poc_uart_read',
            'poc_uart_write', 'poc_uart_block_init'))
        harness += r'''
static void select_layout(const char *variant, uint32_t base, bool has_base,
                          bool supported)
{
    static MSM5xxxPOCMachineState machine;
    static MSM5xxxPOCChipLayout layout;
    memset(&machine, 0, sizeof(machine));
    memset(&layout, 0, sizeof(layout));
    if (variant) {
        layout.uart.present = true;
        layout.uart.has_base = has_base;
        snprintf(layout.uart.variant, sizeof(layout.uart.variant), "%s", variant);
        layout.uart.base = base;
        machine.chip_layout = &layout;
    }
    map_count = 0;
    poc_uart_block_init(&machine);
    if (supported) {
        assert(map_count == 1 && mapped_base == base);
        assert(poc_uart_instance.enabled && poc_uart_instance.base == base);
    } else {
        assert(map_count == 0 && !poc_uart_instance.enabled);
    }
}

int main(void)
{
    select_layout("7ac", 0x030007ac, true, true);
    select_layout("f0c", 0x03000f0c, true, true);
    select_layout("b0c", 0x03000b0c, true, true);
    select_layout("800-f0c", 0x80000f0c, true, true);
    select_layout("f0c", 0x030007ac, true, false); /* variant/base mismatch */
    select_layout("f0c", 0x03000f0c, false, false); /* no base */
    select_layout("unknown", 0x030007ac, true, false);
    select_layout(NULL, 0, false, false);

    const char *variants[] = { "7ac", "f0c", "b0c", "800-f0c" };
    const uint32_t bases[] = { 0x030007ac, 0x03000f0c, 0x03000b0c, 0x80000f0c };
    for (unsigned i = 0; i < ARRAY_SIZE(variants); i++) {
        MSM5xxxPOCMachineState machine = {
            .rex_irq_enabled = true,
            .rex_irq_status_address = 0x03000620,
        };
        MSM5xxxPOCChipLayout layout = {0};
        layout.uart.present = true;
        layout.uart.has_base = true;
        strcpy(layout.uart.variant, variants[i]);
        layout.uart.base = bases[i];
        machine.chip_layout = &layout;
        poc_uart_block_init(&machine);
        POCUARTBlock *uart = &poc_uart_instance;
        msm5xxx_uart_reset(&uart->registers);
        uart->irq = false;
        uart->accepted = 0;
        uart->last_byte = 0;
        uart->last_ns = 0;
        timer.armed = false;
        now = 0;

        poc_uart_write(uart, 8, 0xffff, 4); /* CSR is independent from SR. */
        assert(poc_uart_read(uart, 8, 1) == 8);
        poc_uart_write(uart, 16, 4, 1);
        poc_uart_write(uart, 20, 1, 1);
        assert(uart->irq);
        assert((machine.rex_irq_pending[0] & 0x400) == (i == 0 ? 0x400 : 0));
        poc_uart_write(uart, 12, 0x55, 1);
        assert(uart->accepted == 1 && uart->last_byte == 0x55);
        assert(!(poc_uart_read(uart, 8, 1) & 8) && uart->irq && timer.armed);
        for (unsigned n = 0; n < 100; n++) assert(!(poc_uart_read(uart, 8, 1) & 8));
        now = 86805; poc_uart_tick(uart); assert(!(poc_uart_read(uart, 8, 1) & 8));
        now++; poc_uart_tick(uart); assert(poc_uart_read(uart, 8, 1) == 12 && uart->irq);
        poc_uart_write(uart, 12, 0x42, 1); poc_uart_write(uart, 16, 0x20, 1);
        assert(uart->accepted == 2 && uart->last_byte == 0x42);
        assert(poc_uart_read(uart, 8, 1) == 12 && !timer.armed);
    }
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'test.c').write_text(harness)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-I', str(root), str(path / 'test.c'),
                            str(root / 'msm5xxx-uart.c'), '-o', str(path / 'test')],
                           check=True, capture_output=True)
            subprocess.run([str(path / 'test')], check=True)


if __name__ == '__main__':
    unittest.main()
