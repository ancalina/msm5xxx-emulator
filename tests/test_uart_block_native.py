"""Exercise the UART block MMIO callbacks with a synthetic virtual clock."""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


class UARTBlockNativeTest(unittest.TestCase):
    def test_clock_width_irq_and_independent_instances(self):
        root = Path(__file__).resolve().parents[1] / 'native/qemu'
        source = (root / 'msm5xxx-poc-uart.c').read_text()
        start = source.index('typedef struct POCUARTBlock {')
        end = source.index('static const hwaddr poc_uart_bases', start)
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

        harness = r'''
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include "msm5xxx-uart.h"
typedef uint64_t hwaddr;
typedef struct { int unused; } MemoryRegion;
typedef struct { uint64_t deadline; bool armed; } QEMUTimer;
typedef struct { bool rex_irq_enabled; uint32_t rex_irq_status_address; uint16_t rex_irq_pending[3]; } MSM5xxxPOCMachineState;
#define QEMU_CLOCK_VIRTUAL 0
static uint64_t now;
static uint64_t qemu_clock_get_ns(int c) { (void)c; return now; }
static void timer_mod_ns(QEMUTimer *t, uint64_t v) { t->armed = true; t->deadline = v; }
static void timer_del(QEMUTimer *t) { t->armed = false; }
static void msm5xxx_poc_rex_irq_update(MSM5xxxPOCMachineState *s) { (void)s; }
'''
        harness += definitions
        harness += '\n'.join(function(name) for name in (
            'poc_uart_update_irq', 'poc_uart_tick', 'poc_uart_read', 'poc_uart_write'))
        harness += r'''
int main(void) {
    MSM5xxxPOCMachineState machine = { .rex_irq_enabled = true, .rex_irq_status_address = 0x03000620 };
    QEMUTimer timers[2] = {0};
    for (unsigned i = 0; i < 2; i++) {
        poc_uart_blocks[i].machine = &machine;
        poc_uart_blocks[i].timer = &timers[i];
        msm5xxx_uart_reset(&poc_uart_blocks[i].registers);
    }
    POCUARTBlock *a = &poc_uart_blocks[0], *b = &poc_uart_blocks[1];
    poc_uart_write(a, 8, 0xffff, 4); /* CSR is independent from SR. */
    assert(poc_uart_read(a, 8, 1) == 8);
    poc_uart_write(a, 16, 4, 1);
    poc_uart_write(a, 20, 1, 1);
    assert(a->irq && (machine.rex_irq_pending[0] & 0x400));
    poc_uart_write(a, 12, 0x55, 1);
    assert(a->accepted == 1 && a->last_byte == 0x55);
    assert(!(poc_uart_read(a, 8, 1) & 8) && a->irq && timers[0].armed);
    for (unsigned i = 0; i < 100; i++) assert(!(poc_uart_read(a, 8, 1) & 8));
    assert(poc_uart_read(b, 8, 1) == 8 && !b->irq);
    now = 86805; poc_uart_tick(a); assert(!(poc_uart_read(a, 8, 1) & 8));
    now++; poc_uart_tick(a); assert(poc_uart_read(a, 8, 1) == 12 && a->irq);
    poc_uart_write(a, 12, 0x42, 1); poc_uart_write(a, 16, 0x20, 1);
    assert(a->accepted == 2 && a->last_byte == 0x42);
    assert(poc_uart_read(a, 8, 1) == 12 && !timers[0].armed);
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
