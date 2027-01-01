"""Compile the real boot-stage counter and external RAM page helpers."""
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path


class BootMilestonesNativeTests(unittest.TestCase):
    def test_stage_counters_and_external_ram_bulk_threshold(self):
        repo = Path(__file__).resolve().parents[1]
        source = (repo / 'native/qemu/msm5xxx-poc-milestones.c').read_text()

        def function(name):
            match = re.search(r'^static [^\n]*\b' + name + r'\(', source, re.M)
            self.assertIsNotNone(match, name)
            brace = source.index('{', match.end())
            depth = 1
            end = brace + 1
            while depth:
                depth += (source[end] == '{') - (source[end] == '}')
                end += 1
            return source[match.start():end]

        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <glib.h>
#define BOOT_STAGE_COUNT 8
#define BOOT_STAGE_RESET_VECTOR_BYTES 32
#define BOOT_STAGE_BULK_PAGES 4
#define BOOT_STAGE_LCD_WINDOW_SHIFT 12
#define BOOT_STAGE_LCD_WINDOW_LIMIT 4096
#define BOOT_STAGE_LCD_PORT_LIMIT 4096
#define BOOT_STAGE_LCD_FIRST_WRITES 4
#define BOOT_STAGE_LCD_FIRST_BYTES 16
#define QEMU_CLOCK_VIRTUAL 0
typedef uint64_t hwaddr;
typedef struct {
    uint32_t address;
    uint64_t value;
    uint8_t size;
} MSM5xxxBootStageLCDWrite;
typedef struct {
    uint32_t address;
    uint64_t writes;
    uint64_t first_time_ns;
    uint32_t first_pc;
    uint8_t first_write_count;
    uint8_t first_byte_count;
    uint8_t first_bytes[BOOT_STAGE_LCD_FIRST_BYTES];
    MSM5xxxBootStageLCDWrite first_writes[BOOT_STAGE_LCD_FIRST_WRITES];
} MSM5xxxBootStageLCDPort;
typedef struct {
    uint32_t base;
    uint64_t writes;
    GHashTable *ports;
} MSM5xxxBootStageLCDWindow;
typedef struct CPUState CPUState;
typedef struct {
    uint32_t (*get_pc)(CPUState *cpu);
} CPUClass;
typedef struct {
    CPUState *cpu;
} MSM5xxxPOCMachineState;
#define CPU_GET_CLASS(cpu) ((CPUClass *)0)
#define CPU(cpu) ((CPUState *)(cpu))
typedef struct {
    uint64_t counts[BOOT_STAGE_COUNT];
    uint64_t times_ns[BOOT_STAGE_COUNT];
    uint32_t pcs[BOOT_STAGE_COUNT];
    uint32_t addresses[BOOT_STAGE_COUNT];
    GByteArray *ram_pages[1];
    uint64_t external_ram_dirty_pages;
    GHashTable *lcd_windows;
    uint64_t lcd_window_overflow_writes;
    uint64_t lcd_port_overflow_writes;
    uint32_t lcd_port_count;
} MSM5xxxBootStageState;
static uint64_t fake_time;
static uint64_t qemu_clock_get_ns(int clock) { (void)clock; return fake_time; }
''' + function('boot_stage_record') + '\n' + function(
            'boot_stage_left_reset_vector') + '\n' + function(
            'boot_stage_mark_external_ram_page') + '\n' + function(
            'boot_stage_lcd_window_free') + '\n' + function('boot_stage_lcd_write') + r'''
int main(void) {
    assert(!boot_stage_left_reset_vector(0x1000, 0x101c));
    assert(boot_stage_left_reset_vector(0x1000, 0x1020));
    assert(boot_stage_left_reset_vector(0x1000, 0x0ffc));
    assert(!boot_stage_left_reset_vector(0xfffffff8, 0xffffffff));
    assert(boot_stage_left_reset_vector(0xfffffff8, 0));
    MSM5xxxBootStageState state = {0};
    for (unsigned stage = 1; stage <= BOOT_STAGE_COUNT; stage++) {
        fake_time = 100 + stage;
        boot_stage_record(&state, stage, 0x100 + stage, 0x200 + stage);
        fake_time += 100;
        boot_stage_record(&state, stage, 0x300 + stage, 0x400 + stage);
        assert(state.counts[stage - 1] == 2);
        assert(state.times_ns[stage - 1] == 100 + stage);
        assert(state.pcs[stage - 1] == 0x100 + stage);
        assert(state.addresses[stage - 1] == 0x200 + stage);
    }
    boot_stage_record(&state, 0, 1, 1);
    boot_stage_record(&state, BOOT_STAGE_COUNT + 1, 1, 1);
    assert(state.counts[0] == 2 && state.counts[BOOT_STAGE_COUNT - 1] == 2);
    state.counts[0] = UINT64_MAX;
    boot_stage_record(&state, 1, 0x100, 0x200);
    assert(state.counts[0] == UINT64_MAX);

    state.ram_pages[0] = g_byte_array_sized_new(8);
    g_byte_array_set_size(state.ram_pages[0], 8);
    memset(state.ram_pages[0]->data, 0, state.ram_pages[0]->len);
    assert(!boot_stage_mark_external_ram_page(&state, 0));
    assert(!boot_stage_mark_external_ram_page(&state, 0));
    assert(!boot_stage_mark_external_ram_page(&state, 1));
    assert(!boot_stage_mark_external_ram_page(&state, 2));
    assert(boot_stage_mark_external_ram_page(&state, 3));
    assert(state.external_ram_dirty_pages == BOOT_STAGE_BULK_PAGES);
    assert(!boot_stage_mark_external_ram_page(&state, 8));
    assert(state.external_ram_dirty_pages == BOOT_STAGE_BULK_PAGES);

    state.external_ram_dirty_pages = UINT64_MAX;
    assert(boot_stage_mark_external_ram_page(&state, 4));
    assert(state.external_ram_dirty_pages == UINT64_MAX);

    MSM5xxxPOCMachineState machine = {0};
    state.lcd_windows = g_hash_table_new_full(g_int_hash, g_int_equal,
                                               g_free, boot_stage_lcd_window_free);
    for (unsigned write = 0; write < 5; write++) {
        fake_time = 900 + write;
        boot_stage_lcd_write(&machine, &state, 0x02000000,
                             0x0102030405060708ULL + write, 8);
    }
    uint32_t first_window_key = 0x02000000;
    MSM5xxxBootStageLCDWindow *first_window =
        g_hash_table_lookup(state.lcd_windows, &first_window_key);
    uint32_t first_port_key = 0x02000000;
    MSM5xxxBootStageLCDPort *first_port =
        g_hash_table_lookup(first_window->ports, &first_port_key);
    assert(first_window->writes == 5 && first_port->writes == 5);
    assert(state.lcd_port_count == 1);
    assert(first_port->first_time_ns == 900 && first_port->first_pc == 0);
    assert(first_port->first_write_count == BOOT_STAGE_LCD_FIRST_WRITES);
    assert(first_port->first_byte_count == BOOT_STAGE_LCD_FIRST_BYTES);
    assert(first_port->first_bytes[0] == 0x08 && first_port->first_bytes[1] == 0x07);
    assert(first_port->first_writes[3].value == 0x010203040506070bULL);
    assert(first_port->first_writes[3].size == 8);

    boot_stage_lcd_write(&machine, &state, 0x02000002, 0xaa, 1);
    boot_stage_lcd_write(&machine, &state, 0x02001000, 0xbb, 1);
    assert(state.lcd_port_count == 3);
    assert(g_hash_table_size(state.lcd_windows) == 2);
    for (uint32_t window = 0; window < 4093; window++) {
        hwaddr address = 0x10000000ULL + ((uint64_t)window << BOOT_STAGE_LCD_WINDOW_SHIFT);
        boot_stage_lcd_write(&machine, &state, address, window, 1);
    }
    assert(g_hash_table_size(state.lcd_windows) == BOOT_STAGE_LCD_WINDOW_LIMIT - 1);
    assert(state.lcd_port_count == BOOT_STAGE_LCD_PORT_LIMIT);
    boot_stage_lcd_write(&machine, &state, 0x20000000, 0xcc, 1);
    boot_stage_lcd_write(&machine, &state, 0x30000000, 0xdd, 1);
    boot_stage_lcd_write(&machine, &state, 0x100000000ULL, 0xee, 1);
    boot_stage_lcd_write(&machine, &state, 0x02000001, 0xff, 1);
    assert(state.lcd_port_count == BOOT_STAGE_LCD_PORT_LIMIT);
    assert(state.lcd_window_overflow_writes == 2);
    assert(state.lcd_port_overflow_writes == 2);
    assert(first_window->writes == 7 && first_port->writes == 5);

    g_hash_table_unref(state.lcd_windows);
    g_byte_array_unref(state.ram_pages[0]);
    return 0;
}
'''
        flags = shlex.split(subprocess.check_output(
            ['pkg-config', '--cflags', '--libs', 'glib-2.0'], text=True, timeout=10))
        with tempfile.TemporaryDirectory(prefix='.boot-stage-native-') as directory:
            path = Path(directory)
            (path / 'check.c').write_text(harness)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-fsanitize=undefined', '-fno-sanitize-recover=undefined',
                            str(path / 'check.c'), '-o', str(path / 'check'), *flags],
                           check=True, timeout=30)
            subprocess.run([str(path / 'check')], check=True, timeout=10)


if __name__ == '__main__':
    unittest.main()
