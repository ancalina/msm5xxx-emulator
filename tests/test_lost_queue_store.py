"""A queue at a misaligned address loses the store through its rotated tail pointer."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from msm5xxx_emulator.detection.registry import device_domain
from test_legacy_keypad import branch, literal

lost_store = device_domain('memory.lost_store')
INIT, PUT, OWNER, HELPER = 0x100, 0x140, 0x200, 0x300


def fixture(offset=0xC2E, base=0x01002000):
    image = bytearray(0x400)
    image[INIT:INIT + len(lost_store._QUEUE_INIT)] = lost_store._QUEUE_INIT
    for at, code in lost_store._QUEUE_PUT:
        image[PUT + at:PUT + at + len(code) // 2] = bytes.fromhex(code)
    for at in lost_store._QUEUE_PUT_CALLS:
        branch(image, PUT + at, HELPER)
    struct.pack_into('<H', image, HELPER, 0x4770)
    struct.pack_into('<H', image, OWNER, 0xB570)            # push {r4, r5, r6, lr}
    literal(image, OWNER + 2, 6, OWNER + 0x40, base)
    literal(image, OWNER + 4, 3, OWNER + 0x44, offset)
    struct.pack_into('<H', image, OWNER + 6, 0x18F0)        # adds r0, r6, r3
    branch(image, OWNER + 8, INIT)
    branch(image, OWNER + 12, PUT)
    struct.pack_into('<H', image, OWNER + 16, 0xBD70)       # pop {r4, r5, r6, pc}
    return image


class LostQueueStoreTests(unittest.TestCase):
    def find(self, image):
        return lost_store.find_lost_queue_store(bytes(image))

    def test_only_a_misaligned_queue_selects_the_link_store(self):
        self.assertEqual(self.find(fixture()), PUT + 0x1C)
        self.assertEqual(self.find(fixture(offset=0xC2D)), PUT + 0x1C)
        self.assertIsNone(self.find(fixture(offset=0xC2C)))
        self.assertIsNone(self.find(fixture(base=0x01002002)))
        self.assertEqual(device_domain('memory.block').machine_properties(bytes(fixture()), None),
                         ['open-bus-store=on'])

    def test_changed_routines_and_truncation_are_rejected(self):
        for at in (INIT, PUT, PUT + 0x1C, PUT + 0x2E, OWNER + 6):
            image = fixture()
            image[at] ^= 1
            with self.subTest(at=hex(at)):
                self.assertIsNone(self.find(image))
        image = fixture()
        image[OWNER + 12:OWNER + 16] = bytes.fromhex('c046c046')  # the queue is never filled here
        self.assertIsNone(self.find(image))
        image = fixture() + fixture()[INIT:INIT + 14]
        self.assertIsNone(self.find(image))
        for size in (0, INIT + 4, PUT + 0x20, OWNER + 8):
            self.assertIsNone(self.find(fixture()[:size]))

    def test_native_property_and_access_policy(self):
        source = (Path(__file__).resolve().parents[1] / 'native/qemu/msm5xxx-poc-open-bus.c').read_text()
        logic = source[source.index('static struct {'):source.index('static const MemoryRegionOps')]
        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint64_t hwaddr;
typedef int MemoryRegion, MemTxAttrs, MemTxResult, Error;
typedef struct { void *cpu; } Object;
enum { MEMTX_OK, MEMTX_DECODE_ERROR };
#define MSM5XXX_POC_MACHINE(o) (o)
#define error_setg(errp, ...) (failures++)
static int failures;
''' + logic + r'''
int main(void) {
    Object machine = { NULL };
    uint64_t value = 5;
    assert(!open_bus_get_store(&machine, NULL));
    open_bus_set_store(&machine, true, NULL);
    machine.cpu = &machine;
    open_bus_set_store(&machine, false, NULL);
    assert(failures == 1 && open_bus_get_store(&machine, NULL));
    assert(open_bus_read(NULL, 0, &value, 4, 0) == MEMTX_DECODE_ERROR);
    assert(open_bus_write(NULL, 0, 1, 4, 0) == MEMTX_OK);
    assert(open_bus_write(NULL, 0x1234, 1, 1, 0) == MEMTX_OK);
    machine.cpu = NULL;
    assert(!open_bus_get_load(&machine, NULL));
    open_bus_set_store(&machine, false, NULL);
    open_bus_set_load(&machine, true, NULL);
    machine.cpu = &machine;
    open_bus_set_load(&machine, false, NULL);
    assert(failures == 2 && open_bus_get_load(&machine, NULL));
    assert(open_bus_read(NULL, 0, &value, 4, 0) == MEMTX_OK && value == 0);
    assert(open_bus_write(NULL, 0, 1, 4, 0) == MEMTX_DECODE_ERROR);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'test.c').write_text(harness)
            subprocess.run(['cc', '-std=gnu11', str(path / 'test.c'), '-o', str(path / 'test')], check=True)
            subprocess.run([str(path / 'test')], check=True)


class LostMenuStoreTests(unittest.TestCase):
    ENTRY, CALLER = 0x100, 0x200

    def image(self, left=0x010037AC, base=0x01007398):
        image = bytearray(0x300)
        code = bytes.fromhex(
            'f7b5d54501da00f0f8f99cb000240022004b1a70004ef21d1932137a002b01d0041c05e0537a002b02d01e9d2b011c18'
            '0048c31d59335b78004d1b951e9d4d1b1a95004d002b3ad0927a002a37d00020b900c91989006850')
        image[self.ENTRY:self.ENTRY + len(code)] = code
        literal(image, self.ENTRY + 0x42, 5, self.ENTRY + 0x80, base)
        struct.pack_into('<H', image, self.CALLER, 0xB580)      # push {r7, lr}
        literal(image, self.CALLER + 2, 7, self.CALLER + 0x20, left)
        branch(image, self.CALLER + 4, self.ENTRY)
        struct.pack_into('<H', image, self.CALLER + 8, 0xBD80)  # pop {r7, pc}
        return image

    def find(self, image):
        return lost_store.find_lost_menu_store(bytes(image))

    def test_only_a_leftover_pointer_selects_the_store(self):
        self.assertEqual(self.find(self.image()), self.ENTRY + 0x56)
        self.assertIsNone(self.find(self.image(left=3)))  # a real index stays in RAM
        both = self.image()
        queue = fixture()
        self.assertEqual(device_domain('memory.block').machine_properties(bytes(queue + both), None),
                         ['open-bus-store=on'])

    def test_changed_uncalled_repeated_and_truncated_code(self):
        for at in (0, 0x0D, 0x43, 0x4E, 0x50, 0x56):
            image = self.image()
            image[self.ENTRY + at] ^= 1
            with self.subTest(at=hex(at)):
                self.assertIsNone(self.find(image))
        image = self.image()
        image[self.CALLER + 4:self.CALLER + 8] = bytes.fromhex('c046c046')
        self.assertIsNone(self.find(image))
        self.assertIsNone(self.find(self.image() + self.image()))
        for size in (0, self.ENTRY + 0x56, self.ENTRY + 0x82, self.CALLER + 6):
            self.assertIsNone(self.find(self.image()[:size]))


class LostLayoutLoadTests(unittest.TestCase):
    ENTRY, CALLER = 0x100, 0x200

    def image(self, left=0x010037AC, record=0x01007398):
        image = bytearray(0x300)
        code = bytes.fromhex(
            'f0b5000000000049 0880e120 0049 80010818007a002801d1 004e 01e0 004e 1836 0049 800030314518 004a 002108321170 00000000 004c'
            '002801d0a87803e0207a002805d06878 004a 0832117840181070 0048 0049 4018407a002805d0 004a 28780832117840181070 0048 004d'
            'c08b 004b 2035984224d0 0049 09884a00bb00f35a')
        image[self.ENTRY:self.ENTRY + len(code)] = code
        struct.pack_into('<2H', image, self.ENTRY + 2, 0xF000, 0xF800)
        struct.pack_into('<2H', image, self.ENTRY + 0x30, 0xF000, 0xF800)
        literal(image, self.ENTRY + lost_store._LAYOUT_BASE, 6, self.ENTRY + 0xA0, record)
        struct.pack_into('<H', image, self.CALLER, 0xB580)      # push {r7, lr}
        literal(image, self.CALLER + 2, 7, self.CALLER + 0x20, left)
        branch(image, self.CALLER + 4, self.ENTRY)
        struct.pack_into('<H', image, self.CALLER + 8, 0xBD80)  # pop {r7, pc}
        return image

    def find(self, image):
        return lost_store.find_lost_layout_load(bytes(image))

    def test_only_a_leftover_pointer_selects_the_load(self):
        self.assertEqual(self.find(self.image()), self.ENTRY)
        self.assertEqual(device_domain('memory.block').machine_properties(bytes(self.image()), None), ['open-bus-load=on'])
        self.assertIsNone(self.find(self.image(left=3)))  # a real index stays in RAM

    def test_changed_uncalled_repeated_and_truncated_code(self):
        for at in (0, 8, 0x1E, 0x40):
            image = self.image()
            image[self.ENTRY + at] ^= 1
            with self.subTest(at=hex(at)):
                self.assertIsNone(self.find(image))
        image = self.image()
        image[self.CALLER + 4:self.CALLER + 8] = bytes.fromhex('c046c046')
        self.assertIsNone(self.find(image))
        self.assertIsNone(self.find(self.image() + self.image()))
        for size in (0, self.ENTRY + 0x60, self.ENTRY + 0xA2, self.CALLER + 6):
            self.assertIsNone(self.find(self.image()[:size]))


if __name__ == '__main__':
    unittest.main()
