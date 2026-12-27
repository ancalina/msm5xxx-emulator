"""Synthetic driver that probes for the bank and programs it through unlock bypass."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.storage import fs_bypass_nor as m
from test_legacy_keypad import branch, literal

BIND, PROBE, GETTER, PROGRAM, ERASE = 0x1000, 0x1100, 0x1200, 0x1300, 0x1500
STRING, ENTRY = 0x3000, 0x4000
RAM, RAM_SIZE = 0x01000000, 0x00800000
BANK_GLOBAL, RECORD_GLOBAL = RAM + 0x100, RAM + 0x104


def fixture(count=4, identity=0x227E0004, bank=0x40, sector=0x10000, banks=1, bank_global=BANK_GLOBAL):
    image = bytearray(0x100000)

    def put(at, values):
        struct.pack_into(f'<{len(values)}H', image, at, *values)

    put(BIND, [0xB570])
    literal(image, BIND + 2, 5, BIND + 0x40, bank_global)
    literal(image, BIND + 4, 6, BIND + 0x44, RECORD_GLOBAL)
    put(BIND + 6, [0x2000 | bank, 0x0300, 0x6028])  # bank << 12
    branch(image, BIND + 12, PROBE)
    put(BIND + 16, [0x2800, 0xD102])
    branch(image, BIND + 20, GETTER)
    put(BIND + 24, [0x6030])
    put(PROBE + 2, m._PROBE_STEPS)
    literal(image, PROBE, 0, PROBE + 0x40, bank_global)
    put(GETTER, [0x4800, 0x4770])
    struct.pack_into('<I', image, GETTER + 4, ENTRY)
    for at, size, steps in ((PROGRAM, 0x144, m._PROBED_PROGRAM_STEPS), (ERASE, 0x90, m._PROBED_ERASE_STEPS)):
        literal(image, at, 0, at + size, bank_global)
        literal(image, at + 2, 1, at + size + 4, RECORD_GLOBAL)
        put(at + 4, steps)
    image[STRING:STRING + 11] = b'SAMPLE NOR\0'
    struct.pack_into('<2I', image, ENTRY, STRING, count)
    struct.pack_into(f'<{count}I', image, ENTRY + 8, *[sector] * count)
    struct.pack_into('<12I', image, ENTRY + m._PROBED_RECORD, identity, 0, banks, 0, count * 0x8000,
                     0, 0, PROGRAM | 1, ERASE | 1, 0, 0, 0)
    return image


def find(image):
    return m.find_probed_bypass_nor(bytes(image), len(image), RAM, RAM_SIZE)


class ProbedBypassNorTests(unittest.TestCase):
    def test_first_bank_and_record(self):
        self.assertEqual(find(fixture()), (0x40000, 0x40000, 0x10000, 4, 0x227E))

    def test_rejects_open_evidence(self):
        for options in (dict(identity=0xFFFF0004), dict(bank=0), dict(bank=0xE0), dict(bank=0x41), dict(sector=0x8000),
                        dict(banks=2), dict(bank_global=0x100), dict(bank_global=RECORD_GLOBAL)):
            with self.subTest(options=options):
                self.assertIsNone(find(fixture(**options)))
        for at in (BIND + 19, PROBE + 2, PROBE + 8, GETTER + 2, PROGRAM + 4, ERASE + 4, STRING + 1, ENTRY + 4):
            image = fixture()
            image[at] ^= 0x80
            with self.subTest(at=hex(at)):
                self.assertIsNone(find(image))

    def test_truncated_images(self):
        image = fixture()
        for end in (0, 2, BIND + 12, PROBE + 8, GETTER + 4, PROGRAM + 8, ENTRY + 4, ENTRY + m._PROBED_RECORD + 8):
            with self.subTest(end=end):
                self.assertIsNone(find(image[:end]))
        self.assertIsNone(m.find_probed_bypass_nor(b'', 4, RAM, RAM_SIZE))


if __name__ == '__main__':
    unittest.main()
