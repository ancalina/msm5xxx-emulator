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
        self.assertRegex(source, r'(?m)^MSM5XXX_POC_BLOCK\(poc_uart_block\)$')
        start = source.index('/* shortcut: current chip-layout UART variants only;')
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
#include "msm5xxx-uim.h"
typedef uint64_t hwaddr;
typedef struct { int unused; } MemoryRegion;
typedef struct { uint64_t deadline; bool armed; } QEMUTimer;
typedef struct {
    bool present;
    char variant[32];
    bool has_base;
    uint32_t base;
} MSM5xxxPOCBlockLayout;
typedef struct MSM5xxxPOCMachineState MSM5xxxPOCMachineState;
typedef struct {
    MemoryRegion region;
    QEMUTimer *timer;
    MSM5xxxPOCMachineState *machine;
    MSM5xxxUART registers;
    MSM5xxxUIMSlot *uim;
    hwaddr base;
    uint64_t last_ns, accepted;
    uint8_t last_byte;
    bool enabled, irq;
} MSM5xxxPOCUARTBlock;
typedef struct { MSM5xxxPOCBlockLayout uart, uart_secondary; } MSM5xxxPOCChipLayout;
struct MSM5xxxPOCMachineState {
    bool rex_irq_enabled, uim_present;
    uint32_t rex_irq_status_address;
    uint16_t rex_irq_pending[3];
    MSM5xxxPOCChipLayout *chip_layout;
    MSM5xxxPOCUARTBlock uart_blocks[2];
    uint8_t gpio[8];
};
typedef struct { int unused; } MemoryRegionOps;
#define QEMU_CLOCK_VIRTUAL 0
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define OBJECT(p) (p)
static uint64_t now;
static MemoryRegion system_memory;
static MemoryRegion *mapped_regions[2];
static QEMUTimer timers[2];
static hwaddr mapped_bases[2];
static unsigned map_count, timer_count;
static const MemoryRegionOps poc_uart_ops;
static uint64_t qemu_clock_get_ns(int c) { (void)c; return now; }
static void timer_mod_ns(QEMUTimer *t, uint64_t v) { t->armed = true; t->deadline = v; }
static void timer_del(QEMUTimer *t) { t->armed = false; }
static QEMUTimer *timer_new_ns(int c, void (*fn)(void *), void *opaque)
{ (void)c; (void)fn; (void)opaque; assert(timer_count < 2); return &timers[timer_count++]; }
static void *get_system_memory(void) { return &system_memory; }
static void memory_region_init_io(MemoryRegion *region, void *owner,
                                  const void *ops, void *opaque,
                                  const char *name, uint64_t size)
{
    (void)owner; (void)ops; (void)opaque; (void)name;
    assert(size == 0x38);
    assert(map_count < 2);
    mapped_regions[map_count] = region;
}
static void memory_region_add_subregion_overlap(MemoryRegion *system,
                                                hwaddr base,
                                                MemoryRegion *region,
                                                int priority)
{
    assert(map_count < 2 && system == &system_memory &&
           region == mapped_regions[map_count] && priority == 4);
    mapped_bases[map_count++] = base;
}
static uint64_t msm5xxx_poc_bank_ram_read(MSM5xxxPOCMachineState *s, unsigned address, unsigned size)
{
    assert(address >= 0x720 && address + size <= 0x728 && size == 1);
    return s->gpio[address - 0x720];
}
static void msm5xxx_poc_bank_ram_write(MSM5xxxPOCMachineState *s, unsigned address,
                                        uint64_t value, unsigned size)
{
    assert(address >= 0x720 && address + size <= 0x728);
    for (unsigned i = 0; i < size; ++i) s->gpio[address - 0x720 + i] = value >> (i * 8);
}
static bool card_irq;
static void msm5xxx_poc_chip_irq_set_level(unsigned bank, uint16_t mask, bool level) {
    assert(bank == 1 && mask == 0x200);
    card_irq = level;
}
static void poc_uim_attach(MSM5xxxPOCMachineState *s) { (void)s; assert(false); }
static void msm5xxx_poc_rex_irq_update(MSM5xxxPOCMachineState *s) { (void)s; }
'''
        harness += definitions
        harness += r'''
static void poc_uart_timer(void *opaque) { (void)opaque; }
'''
        harness += '\n'.join(function(name) for name in (
            'poc_uart_update_irq', 'poc_uart_tick', 'poc_uart_read',
            'poc_uart_write', 'poc_uart_block_init', 'poc_uim_gpio',
            'poc_uim_reset_write', 'poc_uim_power_write'))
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
    timer_count = 0;
    poc_uart_block_init(&machine);
    if (supported) {
        assert(map_count == 1 && mapped_bases[0] == base);
        assert(machine.uart_blocks[0].enabled && machine.uart_blocks[0].base == base);
    } else {
        assert(map_count == 0 && !machine.uart_blocks[0].enabled);
    }
}

int main(void)
{
    select_layout("3ac", 0x030003ac, true, true);
    select_layout("7ac", 0x030007ac, true, true);
    select_layout("f0c", 0x03000f0c, true, true);
    select_layout("b0c", 0x03000b0c, true, true);
    select_layout("800-f0c", 0x80000f0c, true, true);
    select_layout("f0c", 0x030007ac, true, false); /* variant/base mismatch */
    select_layout("f0c", 0x03000f0c, false, false); /* no base */
    select_layout("unknown", 0x030007ac, true, false);
    select_layout(NULL, 0, false, false);
    {
        MSM5xxxPOCMachineState machine = {0};
        MSM5xxxPOCChipLayout layout = {0};
        layout.uart.present = layout.uart.has_base = true;
        strcpy(layout.uart.variant, "f0c"); layout.uart.base = 0x03000f0c;
        layout.uart_secondary.present = layout.uart_secondary.has_base = true;
        strcpy(layout.uart_secondary.variant, "e8c");
        layout.uart_secondary.base = 0x03000e8c;
        machine.chip_layout = &layout;
        map_count = timer_count = 0;
        poc_uart_block_init(&machine);
        assert(map_count == 2 && mapped_bases[0] == 0x03000f0c &&
               mapped_bases[1] == 0x03000e8c);
        assert(machine.uart_blocks[0].enabled && machine.uart_blocks[1].enabled);
        MSM5xxxUIMSlot slot = {0};
        MSM5xxxPOCUARTBlock *port = &machine.uart_blocks[1];
        port->uim = &slot;
        poc_uart_write(port, 16, 5, 1);
        poc_uart_write(port, 20, 0x1c, 1);
        poc_uart_write(port, 24, 0x22, 1);
        poc_uart_write(port, 32, 3, 1);
        poc_uim_power_write(port, 0, 0x5540, 2);
        poc_uim_reset_write(port, 0, 0, 1);
        poc_uim_power_write(port, 0, 0x5500, 2);
        assert(!slot.active && machine.gpio[5] == 0x55);
        poc_uim_reset_write(port, 0, 2, 1);
        assert(slot.active && timers[1].armed);
        now = timers[1].deadline;
        poc_uart_tick(port);
        assert(!card_irq && port->registers.rx_count == 1);
        now += 3 * msm5xxx_uart_character_ns(&port->registers);
        poc_uart_tick(port);
        assert(card_irq && poc_uart_read(port, 12, 1) == 0x3b);
        assert(poc_uart_read(port, 12, 1) == 0 && !card_irq);
        poc_uart_write(port, 32, 0, 1);
        poc_uart_write(port, 12, 0xa0, 1);
        assert(!card_irq);
        now = timers[1].deadline;
        poc_uart_tick(port);
        assert(card_irq && poc_uart_read(port, 12, 1) == 0xa0 && !card_irq);
        poc_uim_power_write(port, 0, 0x40, 1);
        assert(!slot.active && machine.gpio[5] == 0x55);
        now = 0;
    }

    const char *variants[] = { "3ac", "7ac", "b8c", "f0c", "b0c", "800-f0c" };
    const uint32_t bases[] = { 0x030003ac, 0x030007ac, 0x03000b8c, 0x03000f0c, 0x03000b0c, 0x80000f0c };
    for (unsigned i = 0; i < ARRAY_SIZE(variants); i++) {
        map_count = timer_count = 0;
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
        MSM5xxxPOCUARTBlock *uart = &machine.uart_blocks[0];
        msm5xxx_uart_reset(&uart->registers);
        uart->irq = false;
        uart->accepted = 0;
        uart->last_byte = 0;
        uart->last_ns = 0;
        memset(timers, 0, sizeof(timers));
        timer_count = 0;
        now = 0;

        poc_uart_write(uart, 8, 0xffff, 4); /* CSR is independent from SR. */
        assert(poc_uart_read(uart, 8, 1) == 8);
        poc_uart_write(uart, 16, 4, 1);
        poc_uart_write(uart, 20, 1, 1);
        assert(uart->irq);
        assert((machine.rex_irq_pending[0] & 0x400) == (bases[i] == 0x030007ac ? 0x400 : 0));
        poc_uart_write(uart, 12, 0x55, 1);
        assert(uart->accepted == 1 && uart->last_byte == 0x55);
        assert(!(poc_uart_read(uart, 8, 1) & 8) && uart->irq && timers[0].armed);
        for (unsigned n = 0; n < 100; n++) assert(!(poc_uart_read(uart, 8, 1) & 8));
        now = 86805; poc_uart_tick(uart); assert(!(poc_uart_read(uart, 8, 1) & 8));
        now++; poc_uart_tick(uart); assert(poc_uart_read(uart, 8, 1) == 12 && uart->irq);
        poc_uart_write(uart, 12, 0x42, 1); poc_uart_write(uart, 16, 0x20, 1);
        assert(uart->accepted == 2 && uart->last_byte == 0x42);
        assert(poc_uart_read(uart, 8, 1) == 12 && !timers[0].armed);
    }
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'test.c').write_text(harness)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-I', str(root), str(path / 'test.c'),
                            str(root / 'msm5xxx-uart.c'), str(root / 'msm5xxx-uim.c'), '-o', str(path / 'test')],
                           check=True, capture_output=True)
            subprocess.run([str(path / 'test')], check=True)


if __name__ == '__main__':
    unittest.main()
