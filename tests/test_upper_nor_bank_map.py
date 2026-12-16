"""Synthetic EFS bank-map board file that places the upper x16 NOR, and its native base parser."""
from native_source import read_native_source
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

from msm5xxx_emulator.detection.registry import device_domain

upper_nor = device_domain('storage.upper_nor')
projection = device_domain('storage.native_projection')

TABLE = 0x01F89BA4
SITES = dict(init=0x100, translate=0x200, material=0x300, lookup=0x600, setup=0x700, count=0x780, create=0x790,
             register=0x7A0, mapper=0x7C0, call=0x900)


def bl(data, at, target):
    offset = (target - (at + 4)) >> 1
    struct.pack_into('<2H', data, at, 0xF000 | (offset >> 11) & 0x7FF, 0xF800 | offset & 0x7FF)


def literal(data, at, value, pool):
    data[at] = (pool - ((at + 4) & ~3)) // 4
    struct.pack_into('<I', data, pool, value)


def place(data, at, mask):
    mask = mask.replace(' ', '')
    for index in range(0, len(mask), 2):
        token = mask[index:index + 2]
        data[at + index // 2] = 0 if token == '??' else int(token, 16)


def fixture(shift=0, count=2, banks=("0121 8903 0120 8003", "0121 c905 8800"), table=TABLE, init_link=True):
    """Internal bank 0x4000+0x4000 in the image, external bank 0x2000000+0x800000."""
    data = bytearray(0x10000 + shift)
    o = {name: at + shift for name, at in SITES.items()}
    for name in ("init", "translate", "material", "lookup"):
        place(data, o[name], upper_nor._MAPPED_UPPER_X16[name][0])
    bl(data, o['material'] + 0x54, o['translate'])
    place(data, o['setup'], upper_nor._BANK_SETUP)
    for offset, target in ((4, 'count'), (0xC, 'create'), (0x14, 'register'), (0x1A, 'mapper')):
        bl(data, o['setup'] + offset, o[target])
    data[o['setup'] + 0x11], data[o['setup'] + 0x13] = 0x49, 0x48  # LDR r1 / LDR r0 (literal)
    literal(data, o['setup'] + 0x10, (o['init'] if init_link else o['lookup']) | 1, o['setup'] + 0x30)
    literal(data, o['setup'] + 0x12, o['create'] | 1, o['setup'] + 0x34)
    data[o['count']:o['count'] + 4] = bytes((count, 0x20, 0x70, 0x47))
    data[o['register'] + 2:o['register'] + 6] = bytes.fromhex("03c27047")
    data[o['register'] + 1] = 0x4A
    literal(data, o['register'], TABLE, o['register'] + 8)
    place(data, o['mapper'], upper_nor._BANK_MAP_HEAD)
    literal(data, o['mapper'] + 2, table, o['mapper'] + 0x60)
    bl(data, o['mapper'] + 8, o['call'])
    at = o['mapper'] + 0xC
    for bank in banks:
        code = bytes.fromhex(bank.replace(' ', ''))
        data[at:at + len(code)] = code
        at += len(code)
        data[at:at + 2] = bytes.fromhex("7a68")
        bl(data, at + 2, o['call'] + 0x10)
        at += 6
    data[at:at + 8] = upper_nor._BANK_MAP_TAIL
    return bytes(data)


class BankMapUpperNorTests(unittest.TestCase):
    def test_external_bank_closes_and_relocates(self):
        for shift in (0, 0x40):
            self.assertEqual(upper_nor.find_upper_amd_x16_nor(fixture(shift)), (0x02000000, 0x800000, 0x10000))

    def test_projection_names_a_moved_base_only(self):
        self.assertEqual(projection.upper_fragment(16, 0x02000000), ',upper-x16-nor=on,upper-nor-base=2000000')
        self.assertEqual(projection.upper_fragment(16, 0x02800000), ',upper-x16-nor=on')
        self.assertEqual(projection.upper_fragment(8), ',upper-x8-nor=on')

    def test_unclosed_maps_reject(self):
        unlinked = bytearray(fixture())
        bl(unlinked, SITES['material'] + 0x54, SITES['lookup'])
        for image in (
                fixture(count=3),
                fixture(banks=("0121 8903 0120 8003", "0121 8905 8800")),  # 4 MiB external part
                fixture(banks=("0121 c905 8800", "0121 c905 0920 4005")),  # two external parts
                fixture(banks=("0121 8903 0120 8003", "0121 8903 0220 8003")),  # no external part
                fixture(banks=("0121 8903 0120 8003", "0121 c905 0420 8005")),  # misaligned base
                fixture(banks=("0121 8903 0120 8003", "0121 c905 8800 0a20")),  # unknown instruction
                fixture(table=TABLE + 4), fixture(init_link=False), bytes(unlinked), fixture()[:0x7D0]):
            self.assertIsNone(upper_nor.find_upper_amd_x16_nor(image))


class UpperNorBaseNativeTests(unittest.TestCase):
    def test_base_parser(self):
        repo = Path(__file__).resolve().parents[1]
        source = read_native_source(repo / 'native/qemu/msm5xxx-poc.c')
        match = re.search(r'^static void msm5xxx_poc_set_upper_nor_base\(', source, re.M)
        self.assertIsNotNone(match)
        brace = source.index('{', match.end())
        cursor, depth = brace + 1, 1
        while depth:
            depth += (source[cursor] == '{') - (source[cursor] == '}')
            cursor += 1
        harness = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
typedef struct { int unused; } Object;
typedef struct { int unused; } Error;
typedef struct { uint32_t upper_nor_base; } MSM5xxxPOCMachineState;
#define MiB (1024 * 1024)
#define MSM5XXX_POC_UPPER_NOR_SIZE (8 * MiB)
#define MSM5XXX_POC_MACHINE(obj) ((MSM5xxxPOCMachineState *)(obj))
static Error error_value;
static void error_setg(Error **errp, const char *message) { (void)message; *errp = &error_value; }
static int qemu_strtoul(const char *text, const char **end, int base, unsigned long *value) {
    char *stop; *value = strtoul(text, &stop, base); *end = stop; return stop == text ? -1 : 0;
}
''' + source[match.start():cursor] + r'''
static uint32_t parse(const char *text) {
    MSM5xxxPOCMachineState s = {0};
    Error *err = NULL;
    msm5xxx_poc_set_upper_nor_base((Object *)&s, text, &err);
    assert(err ? !s.upper_nor_base : s.upper_nor_base != 0);
    return s.upper_nor_base;
}
int main(void) {
    assert(parse("2000000") == 0x2000000 && parse("2800000") == 0x2800000);
    const char *bad[] = {"", "x", "1800000", "2400000", "3000000", "2000000z"};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        assert(!parse(bad[i]));
    }
    puts("upper nor base PASS");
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
