"""Synthetic companion chip-select accessors and the actual native open-bus C."""
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

from types import SimpleNamespace

from msm5xxx_emulator.detection.registry import block_machine_properties, device_domain

companion = device_domain('external_bus.companion')


def arm_orr(base):
    """ORR r0, r0, #base with an 8-bit value and even rotation."""
    for rotate in range(16):
        imm = (base << (2 * rotate) | base >> (32 - 2 * rotate)) & 0xFFFFFFFF
        if imm < 0x100:
            return 0xE3800000 | rotate << 8 | imm
    raise AssertionError(hex(base))


def fixture(read=0x02E40000, write=0x02A40000, gate=0x02840000, shift=0):
    data = bytearray(0x400 + shift)
    # ORR; LDRH r0, [r0]; BX lr  and  ORR; STRH r1, [r0]; BX lr
    struct.pack_into('<3I', data, 0x40 + shift, arm_orr(read), 0xE1D000B0, 0xE12FFF1E)
    struct.pack_into('<3I', data, 0x80 + shift, arm_orr(write), 0xE1C010B0, 0xE12FFF1E)
    if gate is not None:
        # MOVS r2, #imm8; LSLS r2, r2, #shift; STRH r1, [r2]
        top = gate >> 18
        struct.pack_into('<3H', data, 0x100 + shift, 0x2200 | top, 0x0012 | 18 << 6, 0x8011)
    return bytes(data)


class CompanionDetectorTests(unittest.TestCase):
    def test_three_lanes_close_and_relocate(self):
        for shift in (0, 0x24):
            self.assertEqual(companion.companion_property(fixture(shift=shift)),
                             'companion-open-bus=2840000:40000;2a40000:40000;2e40000:40000')

    def test_block_adds_machine_option_within_flash(self):
        image = fixture()
        config = SimpleNamespace(flash_size=len(image), detection_notes=[])
        self.assertIn('companion-open-bus=2840000:40000;2a40000:40000;2e40000:40000', block_machine_properties(image, config))
        self.assertTrue(any(note.startswith('companion chip') for note in config.detection_notes))
        # Code past the NOR image is RAM, not firmware.
        self.assertEqual(block_machine_properties(image, SimpleNamespace(flash_size=0x80, detection_notes=[])), [])

    def test_incomplete_or_mismatched_lanes_reject(self):
        for image in (fixture(gate=None), fixture(gate=0x02800000), fixture(write=0x02E40000), fixture(read=0x03E40000),
                      fixture(write=0x02A80000), fixture()[:0x80]):
            self.assertIsNone(companion.find_companion_windows(image))
        doubled = bytearray(fixture())
        struct.pack_into('<3I', doubled, 0x200, arm_orr(0x02C40000), 0xE1D000B0, 0xE12FFF1E)
        self.assertIsNone(companion.find_companion_windows(bytes(doubled)))


class CompanionNativeTests(unittest.TestCase):
    def test_parser_and_floating_bus(self):
        repo = Path(__file__).resolve().parents[1]
        source = (repo / 'native/qemu/msm5xxx-poc-companion.c').read_text()

        def function(name):
            match = re.search(r'^static [^\n]*\b' + name + r'\(', source, re.M)
            self.assertIsNotNone(match, name)
            brace = source.index('{', match.end())
            cursor, depth = brace + 1, 1
            while depth:
                depth += (source[cursor] == '{') - (source[cursor] == '}')
                cursor += 1
            return source[match.start():cursor]

        state = source[source.index('typedef struct MSM5xxxPOCCompanionBus {'):source.index('static uint64_t msm5xxx_poc_companion_bus_read')]
        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>
typedef uint64_t hwaddr;
typedef struct { int unused; } Object;
typedef struct { int unused; } Error;
typedef struct { int unused; } MemoryRegion;
typedef struct {
    void *cpu;
} MSM5xxxPOCMachineState;
#define MSM5XXX_POC_MACHINE(obj) ((MSM5xxxPOCMachineState *)(obj))
#define g_ascii_isxdigit(c) isxdigit((unsigned char)(c))
static Error error_value;
static void error_setg(Error **errp, const char *message) { (void)message; *errp = &error_value; }
static int qemu_strtoul(const char *text, const char **end, int base, unsigned long *value) {
    char *stop; *value = strtoul(text, &stop, base); *end = stop; return 0;
}
''' + state + '\n'.join(function(name) for name in ('msm5xxx_poc_companion_bus_read', 'msm5xxx_poc_set_companion_bus')) + r'''
static MSM5xxxPOCMachineState machine;
static MSM5xxxPOCCompanionBus *const c = &msm5xxx_poc_companion_bus;
static bool parse(const char *text) {
    Error *err = NULL;
    memset(c, 0, sizeof(*c));
    msm5xxx_poc_set_companion_bus((Object *)&machine, text, &err);
    assert(err ? !c->count : c->count != 0);
    return !err;
}
int main(void) {
    Error *err = NULL;
    assert(parse("2840000:40000;2a40000:40000;2e40000:40000"));
    assert(c->count == 3 && c->window[2][0] == 0x2e40000);
    /* A second setting and a setting after machine creation are refused. */
    msm5xxx_poc_set_companion_bus((Object *)&machine, "2800000:1000", &err);
    assert(err && c->count == 3);
    machine.cpu = &machine;
    assert(!parse("2800000:1000"));
    machine.cpu = NULL;
    assert(parse("2800000:1000"));
    const char *bad[] = {"", "2840000", "2840000:0", "2840001:1000", "1ff0000:1000", "2ff0000:20000",
        "3000000:1000", "2840000:40000;2860000:40000", "2840000:1000;", "x:1000",
        "2000000:1000;2100000:1000;2200000:1000;2300000:1000;2400000:1000"};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        assert(!parse(bad[i]));
    }
    assert(msm5xxx_poc_companion_bus_read(NULL, 0, 1) == 0xff);
    assert(msm5xxx_poc_companion_bus_read(NULL, 2, 2) == 0xffff);
    assert(msm5xxx_poc_companion_bus_read(NULL, 4, 4) == 0xffffffffu);
    puts("companion open bus PASS");
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / 'check.c').write_text(harness)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-fsanitize=undefined', '-fno-sanitize-recover=undefined',
                            str(path / 'check.c'), '-o', str(path / 'check')], check=True, timeout=30)
            result = subprocess.run([str(path / 'check')], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('PASS', result.stdout)


if __name__ == '__main__':
    unittest.main()
