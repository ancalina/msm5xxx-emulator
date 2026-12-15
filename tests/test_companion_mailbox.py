"""Synthetic companion-processor driver code and the actual native mailbox C."""
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.input.descriptor import DESCRIPTOR_MMIO_ROLES
from msm5xxx_emulator.detection.registry import block_machine_properties, device_domain
from test_external_devices import _thumb_bl, put16, put32

companion = device_domain('external_bus.companion')

READ, WRITE, GATE = 0x02E40000, 0x02A40000, 0x02840000
EXPECTED = 'companion-mailbox=2840000:2a40000:2e40000:3000720:2000:dfe0:dfe4:dfe8:dff4:effe:e000'
SITES = {name: 0x400 + 0x80 * index for index, name in enumerate(companion._CODE)}
DESCRIPTOR, TABLE, SENDER = 0x200, 0x280, 0x2C0
ROM_READ, ROM_WRITE, COPIED = 0x100, 0x120, 0x03810000
THUNK_READ, THUNK_WRITE = 0x140, 0x150


def arm_orr(base):
    """ORR r0, r0, #base with an 8-bit value and even rotation."""
    for rotate in range(16):
        imm = (base << (2 * rotate) | base >> (32 - 2 * rotate)) & 0xFFFFFFFF
        if imm < 0x100:
            return 0xE3800000 | rotate << 8 | imm
    raise AssertionError(hex(base))


def place(data, at, mask, calls=(), literals=()):
    """Write masked driver code, then resolve its calls and literal loads."""
    code = bytes.fromhex(mask.replace('??', '00'))
    data[at:at + len(code)] = code
    for offset, target in dict(calls).items():
        put16(data, at + offset, *_thumb_bl(at + offset, target))
    pool = at + len(code) + 3 & ~3
    for offset, value in dict(literals).items():
        data[at + offset] = (pool - (at + offset + 4 & ~3)) // 4
        put32(data, pool, value)
        pool += 4


def fixture(shift=0, *, read=READ, write=WRITE, skip=None, **changes):
    data = bytearray(0x1000 + shift)
    site = {name: at + shift for name, at in SITES.items()}
    words = dict(ready=0xDFE0, grant=0xDFE4, state=0xDFE8, panel=0xDFF4, box=0xEFFE, buffer=0xE000,
                 magic=0x1111, pulse=site['pulse'], write_target=COPIED + ROM_WRITE)
    words.update(changes)
    put32(data, ROM_READ + shift, arm_orr(read), 0xE1D000B0, 0xE12FFF1E)
    put32(data, ROM_WRITE + shift, arm_orr(write), 0xE1C010B0, 0xE12FFF1E)
    for thunk, target in ((THUNK_READ, COPIED + ROM_READ), (THUNK_WRITE, words['write_target'])):
        data[thunk + shift:thunk + shift + 8] = companion._THUNK
        put32(data, thunk + shift + 8, target)
    for offset, value in DESCRIPTOR_MMIO_ROLES.items():
        put32(data, DESCRIPTOR + shift + offset, value)
    put32(data, TABLE + shift, words['box'], 0xFFFE, words['buffer'])
    load, store, sender, table = THUNK_READ + shift, THUNK_WRITE + shift, SENDER + shift, TABLE + shift
    links = {
        'pulse': ((), {6: DESCRIPTOR + shift}),
        'boot': ({2: load}, {0: words['ready'], 6: words['magic']}),
        'grant': ({26: store, 30: words['pulse']}, {20: words['grant']}),
        'granted': ({2: load}, ()),
        'sleep': ({14: sender}, ()),
        'asleep': ({14: load}, {10: words['state']}),
        'panel': ({20: store, 32: store, 36: words['pulse']}, {14: words['panel']}),
        'panel_on': ({4: sender}, ()),
        'box_wait': ({8: load}, {2: table}),
        'box_fill': ({10: store}, {0: table}),
        'box_post': ({14: store}, {0: table}),
        'command': ((), ()),
        'ring': ((), ()),
    }
    for name, (calls, literals) in links.items():
        if name != skip:
            place(data, site[name], companion._CODE[name], calls, literals)
    if skip != 'ring':
        data[site['ring'] + 2] = GATE >> 18
    return bytes(data)


class CompanionDetectorTests(unittest.TestCase):
    def test_driver_closes_and_relocates(self):
        for shift in (0, 0x24):
            # The copied accessors move with the image: only their distance must agree.
            self.assertEqual(companion.companion_property(fixture(shift)), EXPECTED)

    def test_block_adds_machine_option_within_flash(self):
        image = fixture()
        config = SimpleNamespace(flash_size=len(image), detection_notes=[])
        self.assertIn(EXPECTED, block_machine_properties(image, config))
        self.assertTrue(any(note.startswith('companion processor') for note in config.detection_notes))
        # Code past the NOR image is RAM, not firmware.
        self.assertEqual(block_machine_properties(image, SimpleNamespace(flash_size=0x400, detection_notes=[])), [])

    def test_every_driver_step_is_required_once(self):
        for name in companion._CODE:
            with self.subTest(missing=name):
                self.assertIsNone(companion.find_companion_link(fixture(skip=name)))
        doubled = fixture() + fixture()[SITES['grant']:SITES['granted']]
        self.assertIsNone(companion.find_companion_link(doubled))

    def test_mismatched_links_reject(self):
        for changes in ({'write': READ}, {'read': 0x03E40000}, {'write': 0x02A80000}, {'magic': 0x2222}, {'grant': 0xDFE0},
                        {'state': 0xDFE9}, {'box': 0x40000}, {'buffer': 0x40000}, {'pulse': SENDER},
                        {'write_target': COPIED + ROM_WRITE + 4}):
            with self.subTest(changes):
                self.assertIsNone(companion.find_companion_link(fixture(**changes)))
        self.assertIsNone(companion.find_companion_link(fixture()[:0x400]))


class CompanionNativeTests(unittest.TestCase):
    def test_parser_and_protocol(self):
        repo = Path(__file__).resolve().parents[1]
        source = (repo / 'native/qemu/msm5xxx-poc-companion.c').read_text()

        def function(name):
            match = re.search(r'^static [^\n;]*\b' + name + r'\(', source, re.M)
            self.assertIsNotNone(match, name)
            brace = source.index('{', match.end())
            cursor, depth = brace + 1, 1
            while depth:
                depth += (source[cursor] == '{') - (source[cursor] == '}')
                cursor += 1
            return source[match.start():cursor]

        state = source[source.index('#define COMPANION_WINDOW'):source.index('static uint16_t *msm5xxx_poc_companion_word')]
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
static void msm5xxx_poc_backing_write(uint8_t *backing, hwaddr offset, uint64_t value, unsigned size) {
    for (unsigned i = 0; i < size; i++) { backing[offset + i] = value >> (i * 8); }
}
''' + state + '\n'.join(function(name) for name in (
            'msm5xxx_poc_companion_word', 'msm5xxx_poc_companion_memory_read', 'msm5xxx_poc_companion_memory_write',
            'msm5xxx_poc_companion_gate_write', 'msm5xxx_poc_companion_pulse', 'msm5xxx_poc_companion_gpio_write',
            'msm5xxx_poc_companion_fields', 'msm5xxx_poc_companion_bus_address', 'msm5xxx_poc_set_companion',
            'msm5xxx_poc_set_companion_lcd', 'msm5xxx_poc_companion_block_reset')) + r'''
static MSM5xxxPOCMachineState machine;
static MSM5xxxPOCCompanion *const c = &msm5xxx_poc_companion;
static uint8_t gpio[1];
static bool parse(const char *text) {
    Error *err = NULL;
    c->enabled = false;
    msm5xxx_poc_set_companion((Object *)&machine, text, &err);
    assert(err ? !c->enabled : c->enabled);
    return !err;
}
static bool ports(const char *text) {
    Error *err = NULL;
    c->lcd[0] = 0;
    msm5xxx_poc_set_companion_lcd((Object *)&machine, text, &err);
    assert(err ? !c->lcd[0] : c->lcd[0] != 0);
    return !err;
}
static unsigned get(unsigned word) { return msm5xxx_poc_companion_memory_read(c, word, 2); }
static void put(unsigned word, unsigned value) { msm5xxx_poc_companion_memory_write(c, word, value, 2); }
static void gate(unsigned value) { msm5xxx_poc_companion_gate_write(c, 0, value, 2); }
static void pulse(void) {
    msm5xxx_poc_companion_gpio_write(c, 0, 0, 1);
    msm5xxx_poc_companion_gpio_write(c, 0, 0x20, 1);
}
static void command(unsigned code) { put(0xe004, code); put(0xeffe, 0); gate(2); }
int main(void) {
    const char *good = "2840000:2a40000:2e40000:3000720:2000:dfe0:dfe4:dfe8:dff4:effe:e000";
    const char *bad[] = {"", "2840000", "2840000:2a40000:2e40000:3000720:2000:dfe0:dfe4:dfe8:dff4:effe",
        "2840000:2a40000:2e40000:3000720:2000:dfe0:dfe4:dfe8:dff4:effe:e000:0",
        "2840000:2a40000:2a40000:3000720:2000:dfe0:dfe4:dfe8:dff4:effe:e000",
        "2840000:2a40000:2e40100:3000720:2000:dfe0:dfe4:dfe8:dff4:effe:e000",
        "2840000:2a40000:2e40000:2000720:2000:dfe0:dfe4:dfe8:dff4:effe:e000",
        "2840000:2a40000:2e40000:3000720:3000:dfe0:dfe4:dfe8:dff4:effe:e000",
        "2840000:2a40000:2e40000:3000720:2000:dfe0:dfe0:dfe8:dff4:effe:e000",
        "2840000:2a40000:2e40000:3000720:2000:dfe1:dfe4:dfe8:dff4:effe:e000",
        "2840000:2a40000:2e40000:3000720:2000:dfe0:dfe4:dfe8:dff4:effe:3fffe"};
    Error *err = NULL;
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        assert(!parse(bad[i]));
    }
    machine.cpu = &machine;
    assert(!parse(good) && !ports("2ac0000:2b40000"));
    machine.cpu = NULL;
    assert(ports("2ac0000:2b40000"));
    assert(!ports("2ac0000:2ac0000") && !ports("2ac0000") && !ports("2ac0002:2b40000") && !ports("2000000:2b40000"));
    assert(parse(good));
    msm5xxx_poc_set_companion((Object *)&machine, good, &err);
    assert(err);
    c->gpio_backing = gpio;
    c->wake_mask = 0x20;

    /* Nothing answers while the program is held. */
    pulse();
    gate(2);
    assert(!get(0xdfe0) && !get(0xdfe4) && !get(0xeffe));
    put(0x10000, 0x7607);
    gate(1);
    assert(get(0x10000) == 0x7607 && get(0xdfe0) == 0x1111 && get(0xdfe8) == 1 && get(0xeffe) == 0x8000);
    /* A second release does not restart a running program. */
    put(0xdfe0, 0x2222);
    gate(1);
    assert(get(0xdfe0) == 0x2222);
    /* The display bus is granted on the falling edge only. */
    put(0xdfe4, 0);
    msm5xxx_poc_companion_gpio_write(c, 0, 0x20, 1);
    assert(!get(0xdfe4) && gpio[0] == 0x20);
    msm5xxx_poc_companion_gpio_write(c, 0, 0x01, 1);
    assert(get(0xdfe4) == 1 && gpio[0] == 0x01);
    put(0xdfe4, 0x10);
    pulse();
    msm5xxx_poc_companion_gpio_write(c, 0, 0, 1);
    assert(get(0xdfe4) == 0x10);
    /* Switching the panel on is answered by a pulse or by its command. */
    put(0xdff4, 0x11);
    pulse();
    msm5xxx_poc_companion_gpio_write(c, 0, 0, 1);
    assert(get(0xdff4) == 0x22);
    put(0xdff4, 0);
    command(0x318);
    assert(get(0xdff4) == 0x22 && get(0xeffe) == 0x8000);
    /* Sleep clears the state word until the next pulse; an empty box is ignored. */
    put(0xdfe8, 2);
    command(0x218);
    assert(get(0xdfe8) == 2);
    command(0x118);
    assert(get(0xdfe8) == 0);
    pulse();
    msm5xxx_poc_companion_gpio_write(c, 0, 0, 1);
    assert(get(0xdfe8) == 1);
    put(0xe004, 0x118);
    gate(2);
    assert(get(0xdfe8) == 1);
    gate(0);
    command(0x118);
    assert(get(0xdfe8) == 1);
    msm5xxx_poc_companion_block_reset(&machine);
    assert(!c->running && !get(0xdfe0) && c->enabled);
    puts("companion mailbox PASS");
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
