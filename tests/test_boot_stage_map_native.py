"""Compile the real boot-stage counter and external RAM page helpers."""
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path


class BootStageMapNativeTests(unittest.TestCase):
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
#define QEMU_CLOCK_VIRTUAL 0
typedef struct {
    uint64_t counts[BOOT_STAGE_COUNT];
    uint64_t times_ns[BOOT_STAGE_COUNT];
    uint32_t pcs[BOOT_STAGE_COUNT];
    uint32_t addresses[BOOT_STAGE_COUNT];
    GByteArray *ram_pages[1];
    uint64_t external_ram_dirty_pages;
} MSM5xxxBootStageState;
static uint64_t fake_time;
static uint64_t qemu_clock_get_ns(int clock) { (void)clock; return fake_time; }
''' + function('boot_stage_record') + '\n' + function(
            'boot_stage_left_reset_vector') + '\n' + function(
            'boot_stage_mark_external_ram_page') + r'''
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
