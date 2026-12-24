"""Interrupt controller described only by a table of register rows."""
import struct
import unittest

from msm5xxx_emulator.detection.registry import device_domain
from test_legacy_keypad import literal

block = device_domain('rex.block')
STATUS, TABLE = 0x03000620, 0x80


def fixture(first=9, second=6, move_first=True):
    image = bytearray(0x400)
    rows = [(STATUS, STATUS + 8, 1 << bit, 0x01001000) for bit in range(first)]
    rows += [(STATUS + 4, STATUS + 12, 1 << bit, 0x01001002) for bit in range(second)]
    for index, row in enumerate(rows):
        struct.pack_into('<4I', image, TABLE + 16 * index, *row)
    arm = 0x300
    if move_first:
        struct.pack_into('<H', image, arm, 0x2002)
        literal(image, arm + 2, 1, arm + 0x20, 0x030006E0)
    else:
        literal(image, arm, 1, arm + 0x20, 0x030006E0)
        struct.pack_into('<H', image, arm + 2, 0x2002)
    struct.pack_into('<H', image, arm + 4, 0x7008)
    return image


class DescriptorTableTests(unittest.TestCase):
    def layout(self, image):
        return block.enabled_controller_layout(bytes(image))

    def test_table_and_either_arm_order_select_the_620_layout(self):
        self.assertEqual(self.layout(fixture()), (STATUS, 2))
        self.assertEqual(self.layout(fixture(move_first=False)), (STATUS, 2))
        image = fixture()
        struct.pack_into('<I', image, TABLE + 16 * 3 + 4, STATUS + 0x18)  # one line with its own enable register
        struct.pack_into('<I', image, TABLE + 16 * 3 + 12, 0x01001004)
        self.assertEqual(self.layout(image), (STATUS, 2))

    def test_short_or_inconsistent_tables_are_rejected(self):
        self.assertIsNone(self.layout(fixture(first=7)))
        self.assertIsNone(self.layout(fixture(second=3)))
        for at, value in ((TABLE + 72, 3), (TABLE + 72, 8), (TABLE + 76, 0x03000000), (TABLE + 76, 0x01001008),
                          (TABLE + 16 * 9 + 12, 0x01001000), (0x320, 0x030006E4)):
            image = fixture()
            struct.pack_into('<I', image, at, value)
            with self.subTest(at=hex(at)):
                self.assertIsNone(self.layout(image))
        for at in (0x300, 0x304):  # not two, not a byte store at offset zero
            image = fixture()
            image[at] ^= 0x40
            self.assertIsNone(self.layout(image))
        for size in (0, TABLE + 16 * 9 + 8, 0x302, 0x322):
            self.assertIsNone(self.layout(fixture()[:size]))


if __name__ == '__main__':
    unittest.main()
