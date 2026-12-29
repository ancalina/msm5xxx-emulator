"""Synthetic seven-row scanner reached through a row switch."""
import struct
import unittest
from types import SimpleNamespace
from msm5xxx_emulator.detection.registry import device_domain
find_seven_row_input_profile = device_domain('input.distributed7').find_seven_row_input_profile
from msm5xxx_emulator.qemu.transport import qemu_seven_row_matrix_property

BASE, LID, READER, QUEUE, LOCK, SENSE, CASES, TABLE = 0x03000660, 0x40, 0xC0, 0x100, 0x110, 0x700, 0x300, 0x900
EVENTS = bytes((0, 0, 0, 0x55, 0x54, 0, 0x87)) + b'*741PeZ0852Rdc#963' + bytes((0, 0x66, 0x53))


class Code:
    def __init__(self):
        self.image, self.pool = bytearray(0xA00), 0x980

    def put(self, at, *words):
        struct.pack_into(f'<{len(words)}H', self.image, at, *words)
        return at + 2 * len(words)

    def call(self, at, target):
        delta = target - at - 4
        return self.put(at, 0xF000 | delta >> 12 & 0x7FF, 0xF800 | delta >> 1 & 0x7FF)

    def literal(self, at, register, value, pool):
        struct.pack_into('<I', self.image, pool, value)
        return self.put(at, 0x4800 | register << 8 | (pool - (at + 4 & ~3)) // 4)


def fixture():
    c = Code()
    # Lid scan: the reader returned one -> post 0x5f, else post 0x60.
    at = c.call(c.put(LID, 0xB590), READER)
    at = c.put(at, 0x2100, 0x2301, 0x2801)
    at = c.literal(at, 4, 0x01001000, 0xB8)
    at = c.put(at, 0xD102, 0x2201, 0x7221, 0xE001, 0x2200, 0x7223, 0x2700, 0x2A00)
    at = c.literal(at, 0, 0x01002000, 0xBC)
    branch = at
    at = c.put(c.call(c.put(at + 2, 0x275F, 0x1C38), QUEUE), 0xE004)
    c.put(branch, 0xD000 | (at - branch - 4) // 2)
    c.put(c.call(c.put(at, 0x2760, 0x1C38), QUEUE), 0xBD90)
    # Lid reader: bit 0 set returns one.
    at = c.put(c.literal(READER, 0, BASE, 0xF0), 0xB588, 0x7800, 0x07C0, 0x0FC0)
    at = c.put(c.literal(at, 7, 0x01001040, 0xF4), 0xD002, 0x2000, 0x60B8, 0xE001, 0x2000, 0xBD88, 0x2001, 0xBD88)
    # Scanner: lid, end key, then the switch on row r6.
    at = c.call(c.put(0x120, 0xB5F0), LID)
    at = c.put(c.literal(at, 6, BASE + 0x30, 0x1F0), 0x7930, 0x2210, 0x4002, *[0x46C0] * 7, 0x2A00, 0xD100, 0x2751)
    at = c.put(at, 0x46C0, 0x2E07, 0xD200, 0xA302, 0x199B, 0x5B9B)
    jump = at
    assert jump % 4 == 2
    c.put(jump, 0x18DB, 0x449F, 0xE000 | (SENSE - jump - 8) // 2 & 0x7FF,
          *((CASES + n * 0x80 - jump - 6) // 2 for n in range(7)))
    rows = [[0x64, 6, 0x80], [0x46, 6, 0x80], [0x26, 6, 0x80], [0x66, 4, 0x80], [0x66, 2, 0x80], [0x66, 6, 0], [0x62, 6, 0x80]]
    for n, row in enumerate(rows):
        at = CASES + n * 0x80
        for index, (port, mask, shadow, value) in enumerate(zip((12, 8, 4), (0x66, 6, 0x80), (0x01000004, 0x01000008, 0x0100000C), row)):
            pool = CASES + n * 0x80 + 0x68 + 4 * index
            at = c.put(c.literal(c.call(at, LOCK), 2, shadow, pool), 0x2300 | mask, 0x7811)
            at = c.put(at, 0x4319) if value == mask else c.put(at, 0x4399, *((0x2300 | value, 0x4319) if value else ()))
            at = c.literal(c.put(at, 0x7011, 0x7811), 2, BASE + 0x30, CASES + n * 0x80 + 0x74)
            at = c.call(c.put(at, 0x3A30, 0x7011 | port >> 2 << 8, 0x2800, 0xD100), LOCK + 4)
        assert at <= CASES + n * 0x80 + 0x68
    # Column lookup and the event table before it.
    at = c.put(c.literal(SENSE, 0, BASE + 0x30, 0x7F0), 0x7900, 0x0700, 0x0F00, 0x280F, 0xD006)
    at = c.put(c.literal(at, 1, TABLE + 28, 0x7F4), 0x5C08, 0x00C3, 0x1A18, 0x391C, 0x1840, 0x5D87)
    c.call(c.put(at, 0x1C38), QUEUE)
    lookup = bytearray(16)
    lookup[13], lookup[11], lookup[7] = 1, 2, 3
    c.image[TABLE:TABLE + 44] = EVENTS + lookup
    return c.image, jump, rows


class SwitchedSevenRowTests(unittest.TestCase):
    def setUp(self):
        self.image, self.jump, self.rows = fixture()

    def find(self, at=None, value=b''):
        image = bytearray(self.image)
        if at is not None:
            image[at:at + len(value)] = value
        return find_seven_row_input_profile(bytes(image))[0]

    def test_rows_events_lid_and_wires(self):
        profile = self.find()
        self.assertIsNotNone(profile)
        self.assertEqual((profile['row_values'], bytes(profile['event_codes'])), (self.rows, EVENTS))
        self.assertEqual([profile['lid_input'][key] for key in ('address', 'mask', 'open_value')], [BASE, 1, 1])
        self.assertEqual(profile['sideband_input']['press_event'], 0x51)
        self.assertEqual(qemu_seven_row_matrix_property(bytes(self.image), SimpleNamespace(load_address=0), profile),
                         'matrix-gpio=3000694:300066c:66:3000668:6:3000664:80:10')

    def test_every_link_is_required(self):
        broken = {
            'two rows drive the same lines': (self.jump + 6, bytes(self.image[self.jump + 8:self.jump + 10])),
            'case writes another port': (CASES + 0x74, b'\0\0\0\3'),
            'sense port': (0x7F0, b'\0'),
            'column lookup': (TABLE + 28 + 13, b'\2'),
            'digit twice': (TABLE, b'1'),
            'end key bit': (0x12A, b'\x20'),
            'lid port': (0xF0, b'\x64'),
            'lid events swapped': (self.image.index(b'\x5f\x27'), b'\x60'),
        }
        for name, (at, value) in broken.items():
            with self.subTest(name):
                self.assertIsNone(self.find(at, value))

    def test_truncated_image(self):
        for size in range(0, TABLE + 44, 7):
            self.assertIsNone(find_seven_row_input_profile(bytes(self.image[:size]))[0])


if __name__ == '__main__':
    unittest.main()
