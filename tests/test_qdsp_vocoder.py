"""Synthetic QDSP vocoder mailbox code and the actual native mailbox C."""
from native_source import read_native_source
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

from types import SimpleNamespace

from msm5xxx_emulator.detection.registry import block_machine_properties, device_domain

qdsp = device_domain('audio.qdsp')

TABLE = 0x01A1F50C
STATE, BUFFER = 0x2D2, 0x329


def bl(data, at, target):
    offset = (target - (at + 4)) >> 1
    struct.pack_into('<2H', data, at, 0xF000 | (offset >> 11) & 0x7FF, 0xF800 | offset & 0x7FF)


def literal(data, at, value, pool):
    """Point the LDR (literal) at ``at`` to ``pool`` and store ``value`` there."""
    data[at] = (pool - ((at + 4) & ~3)) // 4
    struct.pack_into('<I', data, pool, value)


def place(data, at, mask):
    mask = mask.replace(' ', '')
    for index in range(0, len(mask), 2):
        token = mask[index:index + 2]
        data[at + index // 2] = 0 if token == '??' else int(token, 16)


def fixture(shift=0, config_state=1, mode_code=5, control=(0x03020000, 0x58000), table=TABLE, idle_code=2):
    data = bytearray(0x800 + shift)
    o = {name: at + shift for name, at in dict(irq=0x100, read=0x140, write=0x180, state=0x1C0, reset=0x200, send=0x240,
                                              config=0x300, mode=0x380, idle=0x3C0, poll_reset=0x420, poll_config=0x460,
                                              poll_mode=0x4A0).items()}
    for name, mask in (('irq', qdsp._IRQ), ('read', qdsp._READ), ('write', qdsp._WRITE), ('state', qdsp._STATE), ('reset', qdsp._RESET),
                       ('send', qdsp._SEND), ('config', qdsp._CONFIG), ('mode', qdsp._MODE), ('idle', qdsp._IDLE),
                       ('poll_reset', qdsp._POLL_RESET), ('poll_config', qdsp._POLL_CONFIG), ('poll_mode', qdsp._POLL_MODE)):
        place(data, o[name], mask)
    descriptor = 0x600 + shift
    base, regs = control
    struct.pack_into('<8I', data, descriptor, 0, base, 0x40000, 0x50000, regs, 0x03080000, 0, table)
    words = 0x680 + shift
    struct.pack_into('<2H', data, words, 2, idle_code)
    literal(data, o['irq'], descriptor, o['irq'] + 0x10)
    literal(data, o['read'], TABLE, o['read'] + 0x1C)
    literal(data, o['read'] + 0xE, 0xFFFFF, o['read'] + 0x20)
    literal(data, o['write'], TABLE, o['write'] + 0x1C)
    literal(data, o['write'] + 0xE, 0xFFFFF, o['write'] + 0x20)
    literal(data, o['state'] + 2, STATE, o['state'] + 0x10)
    for offset in (4, 0x34, 0x5A):
        literal(data, o['send'] + offset, BUFFER, o['send'] + 0x74)
    for offset, target in ((8, 'reset'), (0xE, 'reset'), (0x2A, 'reset'), (0x38, 'read'), (0x5E, 'write'), (0x62, 'irq')):
        bl(data, o['send'] + offset, o[target])
    literal(data, o['config'] + 0xC, 0x332, o['config'] + 0x44)
    literal(data, o['config'] + 0x18, 0x332, o['config'] + 0x44)
    data[o['config'] + 0x1A] = 0x31
    bl(data, o['config'] + 0xE, o['write'])
    bl(data, o['config'] + 0x38, o['send'])
    data[o['mode'] + 8] = mode_code
    bl(data, o['mode'] + 0x10, o['send'])
    literal(data, o['idle'], words, o['idle'] + 0x30)
    literal(data, o['idle'] + 6, 0x018380C8, o['idle'] + 0x34)
    bl(data, o['idle'] + 0x22, o['send'])
    bl(data, o['state'] + 4, o['read'])
    for name in ('poll_reset', 'poll_config', 'poll_mode'):
        bl(data, o[name] + 2, o['state'])
    data[o['poll_config'] + 0xC] = config_state
    data[o['poll_mode'] + 0xE] = 3
    return bytes(data)


def later_fixture(stop_code=7, mode_state=3, start_target=0x4E0, leave_target=0x5A0):
    """The later vocstate: its own polls, codec start and codec stop."""
    data = bytearray(fixture())
    data[0x420:0x4E0] = bytes(0xC0)
    for at, mask in ((0x420, qdsp._LATER_POLL_RESET), (0x460, qdsp._LATER_POLL_CONFIG), (0x4A0, qdsp._LATER_POLL_MODE),
                     (0x4E0, qdsp._START), (0x520, qdsp._ENTER), (0x550, qdsp._LEAVE), (0x5A0, qdsp._STOP)):
        place(data, at, mask)
    data[0x46C], data[0x4AE] = 1, mode_state
    struct.pack_into('<2H', data, 0x690, 2, stop_code)
    literal(data, 0x5A0, 0x690, 0x5B8)
    for site, target in ((0x422, 0x1C0), (0x462, 0x1C0), (0x4A2, 0x1C0), (0x4E0 + 0x14, 0x240), (0x530, start_target),
                         (0x552, 0x1C0), (0x550 + 0x1C, leave_target), (0x5AA, 0x240)):
        bl(data, site, target)
    return bytes(data)


def shared_reset_fixture(config_state=1, second_reset=False):
    """The later vocstate with one reset for every DSP and the earlier reset and mode polls."""
    data = bytearray(later_fixture())
    data[0x200:0x240] = bytes(0x40)
    data[0x420:0x4E0] = bytes(0xC0)
    for at, mask in ((0x200, qdsp._SHARED_RESET), (0x420, qdsp._POLL_RESET), (0x460, qdsp._LATER_POLL_CONFIG_SPLIT),
                     (0x4A0, qdsp._POLL_MODE)):
        place(data, at, mask)
    if second_reset:
        place(data, 0x700, qdsp._SHARED_RESET)
    data[0x46E], data[0x4AE] = config_state, 3
    for site in (0x422, 0x462, 0x4A2):
        bl(data, site, 0x1C0)
    return bytes(data)


def shifted_fixture(flag=0x325, stop_code=7, config_state=1, leave_target=0x5A0, irq_target=0x100):
    """The later vocstate with a shifted buffer index and copied constant commands."""
    data = bytearray(later_fixture())
    data[0x240:0x2C0] = bytes(0x80)
    data[0x3C0:0x540] = bytes(0x180)
    data[0x5A0:0x5C0] = bytes(0x20)
    for at, mask in ((0x240, qdsp._SHIFTED_SEND), (0x3C0, qdsp._SHIFTED_IDLE), (0x420, qdsp._SHIFTED_POLL_RESET),
                     (0x460, qdsp._SHIFTED_POLL_CONFIG), (0x4A0, qdsp._SHIFTED_POLL_MODE), (0x4E0, qdsp._START),
                     (0x520, qdsp._SHIFTED_ENTER), (0x5A0, qdsp._SHIFTED_STOP)):
        place(data, at, mask)
    data[0x246] = 0x324 >> 2
    data[0x46E], data[0x4AE] = config_state, 3
    for offset in (0x36, 0x5A):
        literal(data, 0x240 + offset, flag, 0x2B4)
    struct.pack_into('<2H', data, 0x690, 2, stop_code)
    literal(data, 0x5A2, 0x690, 0x5BC)
    literal(data, 0x3C2, 0x680, 0x3F4)
    for site, target in ((0x240 + 0x38, 0x140), (0x240 + 0x5C, 0x180), (0x240 + 0x60, irq_target), (0x3C0 + 0x28, 0x240),
                         (0x422, 0x1C0), (0x462, 0x1C0), (0x4A2, 0x1C0), (0x4E0 + 0x14, 0x240), (0x530, 0x4E0),
                         (0x550 + 0x1C, leave_target), (0x5B0, 0x240)):
        bl(data, site, target)
    return bytes(data)


class QdspDetectorTests(unittest.TestCase):
    def test_shifted_index_build_has_the_same_contract(self):
        self.assertEqual(qdsp.qdsp_vocoder_property(shifted_fixture()),
                         'qdsp-vocoder=3078000:1a1f50c:2d2:325:ffff:301=1;100=3;2=ffff;7=1')
        for changes in ({'flag': 0x326}, {'stop_code': 2}, {'config_state': 3}, {'leave_target': 0x3C0}, {'irq_target': 0x200}):
            with self.subTest(changes):
                self.assertIsNone(qdsp.find_qdsp_vocoder(shifted_fixture(**changes)))
        for size in (0x2B0, 0x3F0, 0x5B0, 0x690):
            self.assertIsNone(qdsp.find_qdsp_vocoder(shifted_fixture()[:size]))

    def test_later_layout_uses_its_start_and_stop_commands(self):
        self.assertEqual(qdsp.qdsp_vocoder_property(later_fixture()),
                         'qdsp-vocoder=3078000:1a1f50c:2d2:32a:ffff:301=1;100=3;2=ffff;7=1')
        for image in (later_fixture(stop_code=2), later_fixture(mode_state=1), later_fixture(start_target=0x240),
                      later_fixture(leave_target=0x3C0), later_fixture()[:0x5B0]):
            self.assertIsNone(qdsp.find_qdsp_vocoder(image))

    def test_shared_reset_closes_the_later_layout(self):
        self.assertEqual(qdsp.qdsp_vocoder_property(shared_reset_fixture()),
                         'qdsp-vocoder=3078000:1a1f50c:2d2:32a:ffff:301=1;100=3;2=ffff;7=1')
        for image in (shared_reset_fixture(config_state=3), shared_reset_fixture(second_reset=True), shared_reset_fixture()[:0x4A8]):
            self.assertIsNone(qdsp.find_qdsp_vocoder(image))

    def test_contract_closes_and_relocates(self):
        for shift in (0, 0x44):
            self.assertEqual(qdsp.qdsp_vocoder_property(fixture(shift)),
                             'qdsp-vocoder=3078000:1a1f50c:2d2:32a:ffff:301=1;5=3;2=ffff')

    def test_broken_links_and_constants_reject(self):
        broken_call = bytearray(fixture())
        bl(broken_call, 0x240 + 0x62, 0x200)
        other_accessor = bytearray(fixture())
        literal(other_accessor, 0x140, 0x01A1F600, 0x140 + 0x1C)
        for image in (fixture(config_state=3), fixture(mode_code=2), fixture(idle_code=5), fixture(control=(0x02020000, 0x58000)),
                      fixture(table=0x01A1F600), bytes(broken_call), bytes(other_accessor), fixture()[:0x600]):
            self.assertIsNone(qdsp.find_qdsp_vocoder(image))

    def test_block_adds_machine_option_within_flash(self):
        image = fixture()
        config = SimpleNamespace(flash_size=len(image), detection_notes=[])
        self.assertIn('qdsp-vocoder=3078000:1a1f50c:2d2:32a:ffff:301=1;5=3;2=ffff', block_machine_properties(image, config))
        self.assertTrue(any(note.startswith('QDSP vocoder') for note in config.detection_notes))
        # Code past the NOR image is RAM, not firmware.
        self.assertEqual(block_machine_properties(image, SimpleNamespace(flash_size=0x80, detection_notes=[])), [])

    def test_second_vocoder_is_ambiguous(self):
        self.assertIsNone(qdsp.find_qdsp_vocoder(fixture() + fixture()))


class QdspNativeTests(unittest.TestCase):
    def test_reset_release_and_command_ack(self):
        repo = Path(__file__).resolve().parents[1]
        block = (repo / 'native/qemu/msm5xxx-poc-qdsp.c').read_text()
        source = read_native_source(repo / 'native/qemu/msm5xxx-poc.c') + block

        def function(name):
            match = re.search(r'^static [^\n]*\b' + name + r'\(', source, re.M)
            self.assertIsNotNone(match, name)
            brace = source.index('{', match.end())
            cursor, depth = brace + 1, 1
            while depth:
                depth += (source[cursor] == '{') - (source[cursor] == '}')
                cursor += 1
            return source[match.start():cursor]

        state = block[block.index('typedef struct MSM5xxxPOCQdsp {'):block.index('static bool msm5xxx_poc_qdsp_variable')]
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
#define MEMTXATTRS_UNSPECIFIED 0
static int address_space_memory;
/* Guest RAM holding the variable table, and QDSP data memory. */
static uint8_t ram[0x100], dsp[0x2000];
static uint8_t *at(hwaddr a) {
    if (a >= 0x03061000 && a < 0x03063000) { return &dsp[a - 0x03061000]; }
    assert(a >= 0x01A1F500 && a < 0x01A1F600);
    return &ram[a - 0x01A1F500];
}
static uint32_t address_space_ldl_le(int *as, hwaddr a, int attrs, void *res) {
    (void)as; (void)attrs; (void)res; uint8_t *p = at(a); return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint32_t address_space_lduw_le(int *as, hwaddr a, int attrs, void *res) {
    (void)as; (void)attrs; (void)res; uint8_t *p = at(a); return p[0] | p[1] << 8;
}
static void address_space_stw_le(int *as, hwaddr a, uint32_t v, int attrs, void *res) {
    (void)as; (void)attrs; (void)res; uint8_t *p = at(a); p[0] = v; p[1] = v >> 8;
}
static Error error_value;
static void error_setg(Error **errp, const char *message) { (void)message; *errp = &error_value; }
static int qemu_strtoul(const char *text, const char **end, int base, unsigned long *value) {
    char *stop; *value = strtoul(text, &stop, base); *end = stop; return 0;
}
''' + state + '\n'.join(function(name) for name in (
            'msm5xxx_poc_backing_read', 'msm5xxx_poc_backing_write', 'msm5xxx_poc_qdsp_variable', 'msm5xxx_poc_qdsp_set_state',
            'msm5xxx_poc_qdsp_read', 'msm5xxx_poc_qdsp_write', 'msm5xxx_poc_qdsp_reset', 'msm5xxx_poc_set_qdsp_vocoder')) + r'''
enum { STATE = 0x03061F86, FLAG = 0x03062000 };
static void put32(hwaddr a, uint32_t v) { uint8_t *p = at(a); p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static uint32_t half(hwaddr a) { return address_space_lduw_le(&address_space_memory, a, 0, NULL); }
static void set_half(hwaddr a, uint32_t v) { address_space_stw_le(&address_space_memory, a, v, 0, NULL); }
static MSM5xxxPOCMachineState machine;
static MSM5xxxPOCQdsp *const q = &msm5xxx_poc_qdsp;
static bool parse(const char *text) {
    Error *err = NULL;
    memset(q, 0, sizeof(*q));
    msm5xxx_poc_set_qdsp_vocoder((Object *)&machine, text, &err);
    assert(err ? !q->enabled : q->enabled);
    return !err;
}
int main(void) {
    const char *bad[] = {"", "3078000:1a1f50c:2d2:32a:ffff:", "3078004:1a1f50c:2d2:32a:ffff:301=1",
        "2078000:1a1f50c:2d2:32a:ffff:301=1", "3078000:1a1f50e:2d2:32a:ffff:301=1", "3078000:1a1f50c:2d2:2d2:ffff:301=1",
        "3078000:1a1f50c:2d2:32a:0:301=1", "3078000:1a1f50c:2d2:32a:ffff:301=1;301=3", "3078000:1a1f50c:2d2:32a:ffff:301=1;",
        "3078000:1a1f50c:2d2:32a:ffff:1=1;2=1;3=1;4=1;5=1", "3078000:1a1f50c:2d2:32a:ffff:301=0"};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        assert(!parse(bad[i]));
    }
    /* A second setting and a setting after machine creation are refused. */
    assert(parse("3078000:1a1f50c:0:1:ffff:301=1;5=3;2=ffff"));
    assert(q->command_count == 3 && q->command[1][1] == 3);
    Error *err = NULL;
    msm5xxx_poc_set_qdsp_vocoder((Object *)&machine, "3078000:1a1f50c:0:1:ffff:301=1", &err);
    assert(err && q->command_count == 3);
    machine.cpu = &machine;
    assert(!parse("3078000:1a1f50c:0:1:ffff:301=1"));
    machine.cpu = NULL;
    assert(parse("3078000:1a1f50c:0:1:ffff:301=1;5=3;2=ffff"));
    /* Table at 0x1a1f50c: entries at +0x14, three variables, the last unmapped. */
    put32(0x01A1F510, 0x01A1F520); put32(0x01A1F514, 3);
    put32(0x01A1F520, STATE); put32(0x01A1F524, FLAG); put32(0x01A1F528, 0xFFFFF);
    set_half(STATE, 0x1234);
    /* Only a release from hold starts the DSP. */
    msm5xxx_poc_qdsp_write(q, 0, 0, 2);
    assert(half(STATE) == 0x1234);
    msm5xxx_poc_qdsp_write(q, 0, 1, 2);
    assert(msm5xxx_poc_qdsp_read(q, 0, 2) == 1 && half(STATE) == 0x1234);
    msm5xxx_poc_qdsp_write(q, 0, 0, 2);
    assert(half(STATE) == 0xffff);
    const uint32_t codes[][2] = {{0x301, 1}, {5, 3}, {2, 0xffff}};
    for (unsigned i = 0; i < 3; i++) {
        set_half(FLAG, codes[i][0]);
        msm5xxx_poc_qdsp_write(q, 2, 1, 2);
        assert(half(FLAG) == 0 && half(STATE) == codes[i][1] && msm5xxx_poc_qdsp_read(q, 2, 2) == 0);
    }
    /* An unknown command is taken without a state change; an empty flag does nothing. */
    set_half(FLAG, 0x77);
    msm5xxx_poc_qdsp_write(q, 2, 1, 2);
    assert(half(FLAG) == 0 && half(STATE) == 0xffff);
    msm5xxx_poc_qdsp_write(q, 2, 1, 2);
    assert(half(STATE) == 0xffff);
    /* Unmapped or out-of-table variables leave DSP memory alone. */
    q->state_index = 2;
    set_half(FLAG, 0x301);
    msm5xxx_poc_qdsp_write(q, 2, 1, 2);
    assert(half(STATE) == 0xffff && half(FLAG) == 0);
    q->flag_index = 5;
    set_half(FLAG, 0x301);
    msm5xxx_poc_qdsp_write(q, 2, 1, 2);
    assert(half(FLAG) == 0x301);
    /* Machine reset clears the control halfwords; accesses past them are ignored. */
    msm5xxx_poc_qdsp_write(q, 0, 1, 2);
    msm5xxx_poc_qdsp_reset(&machine);
    assert(msm5xxx_poc_qdsp_read(q, 0, 4) == 0);
    msm5xxx_poc_qdsp_write(q, 7, 0xffff, 2);
    assert(msm5xxx_poc_qdsp_read(q, 7, 2) == 0);
    puts("qdsp mailbox PASS");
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
