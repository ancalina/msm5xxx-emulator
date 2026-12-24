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
                         [f'open-bus-store={PUT + 0x1C:x}'])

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
        logic = source[source.index('#define OPEN_BUS_STORES'):source.index('static const MemoryRegionOps')]
        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint64_t hwaddr;
typedef int MemoryRegion, MemTxAttrs, MemTxResult, Error;
typedef struct { bool running; struct { bool can_do_io; } neg; uint64_t pc; } CPUState;
typedef struct { uint64_t (*get_pc)(CPUState *); } CPUClass;
typedef struct { CPUState *cpu; } MSM5xxxPOCMachineState;
typedef MSM5xxxPOCMachineState Object;
enum { MEMTX_OK, MEMTX_DECODE_ERROR };
#define MSM5XXX_POC_MACHINE(o) (o)
#define CPU(c) (c)
#define error_setg(errp, ...) (failures++)
static int failures;
static CPUState *current_cpu;
static bool vcpu = true;
static bool qemu_in_vcpu_thread(void) { return vcpu; }
static uint64_t get_pc(CPUState *cpu) { return cpu->pc; }
static CPUClass cpu_class = { get_pc };
static CPUClass *CPU_GET_CLASS(CPUState *cpu) { (void)cpu; return &cpu_class; }
static char *g_strdup(const char *s) { return strdup(s); }
static char *g_strdup_printf(const char *f, unsigned v) { char b[32]; snprintf(b, sizeof(b), f, v); return strdup(b); }
''' + logic + r'''
int main(void) {
    CPUState cpu = { true, { true }, 0x1003ec }, other = cpu;
    MSM5xxxPOCMachineState machine = { NULL };
    uint64_t value = 5;
    const char *bad[] = { "", "0", "1003ed", "1003ec ", " 1003ec", "0x1003ec", "123456789", "-2",
                          "1003ec/", "/200", "200//300", "200/301", "2/4/6/8/a" };
    for (unsigned i = 0; i < 13; i++) {
        open_bus_set_store(&machine, bad[i], NULL);
        assert(failures == (int)i + 1 && !open_bus.count);
    }
    open_bus_set_store(&machine, "1003ec/200", NULL);
    assert(failures == 13 && open_bus.count == 2);
    assert(!strcmp(open_bus_get_store(&machine, NULL), "1003ec/200"));
    machine.cpu = &cpu; open_bus.machine = &machine; current_cpu = &cpu;
    open_bus_set_store(&machine, "400", NULL);
    assert(failures == 14 && open_bus.store[0] == 0x1003ec);
    assert(open_bus_write(NULL, 0x8a140100, 1, 4, 0) == MEMTX_OK);
    assert(open_bus_read(NULL, 0x8a140100, &value, 4, 0) == MEMTX_DECODE_ERROR && !value);
    cpu.pc = 0x200;
    assert(open_bus_write(NULL, 0x1504cd08, 0, 4, 0) == MEMTX_OK);
    cpu.pc = 0x1003ee;
    assert(open_bus_write(NULL, 0x8a140100, 1, 4, 0) == MEMTX_DECODE_ERROR);
    cpu.pc = 0x1003ec; cpu.neg.can_do_io = false;
    assert(open_bus_write(NULL, 0, 1, 4, 0) == MEMTX_DECODE_ERROR);
    cpu.neg.can_do_io = true; current_cpu = &other;
    assert(open_bus_write(NULL, 0, 1, 4, 0) == MEMTX_DECODE_ERROR);
    current_cpu = &cpu; vcpu = false;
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
                         [f'open-bus-store={PUT + 0x1C:x}/{0x400 + self.ENTRY + 0x56:x}'])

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


if __name__ == '__main__':
    unittest.main()
