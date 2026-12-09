"""Synthetic pair-addressed source and packed RGB444 windows."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.display.packed_pair import find_packed_pair
from msm5xxx_emulator.devices.display.packed_pair import PackedPair


class PackedPairTests(unittest.TestCase):
    def test_source_and_pair_pixels(self):
        image = bytearray(0x200)
        def branch(at, target):
            delta = target - at - 4
            return 0xf000 | ((delta >> 12) & 0x7ff), 0xf800 | ((delta >> 1) & 0x7ff)
        full = [0xb570, 0x2407, 0x06a4, 0x2075, 0x7020, 0x2000, 0x70a0,
                0x204f, 0x70a0, 0x2015, 0x7020, 0x2000, 0x70a0,
                0x202f, 0x70a0, 0x205c, 0x7020, 0x2100, 0x232d, 0x021b,
                0x782e, 0x70a6, 0x3101, 0x4299, 0xd3fa, 0xbd70]
        struct.pack_into('<%dH' % len(full), image, 0x20, *full)
        partial = [0xb510, 0x2407, 0x06a4, 0x2075, 0x7020, 0x0840, 0x0849,
                   0x2290, 0x2015, 0x7020, 0x205c, 0x7020, 0xbd10]
        struct.pack_into('<%dH' % len(partial), image, 0x100, *partial)
        struct.pack_into('<6H', image, 0x180, 0xb500, *branch(0x182, 0x20),
                         *branch(0x186, 0x100), 0xbd00)
        profile = find_packed_pair(bytes(image))
        self.assertEqual((profile['width'], profile['height']), (96, 80))
        struct.pack_into('<H', image, 0x100 + 6 * 2, 0x46c0)
        self.assertIsNone(find_packed_pair(bytes(image)))
        panel = PackedPair(2, 2)
        for command, arguments in ((0x75, (0, 1)), (0x15, (0, 0)), (0x5c, ())):
            panel.write(0x1c000000, 1, command)
            for value in arguments:
                panel.write(0x1c000002, 1, value)
        for value in (0xf0, 0, 0x0f, 0xf0, 0, 0x0f):
            _, frame = panel.write(0x1c000002, 1, value)
        self.assertEqual(frame, bytes.fromhex('ff00000000ffff00000000ff'))
        for command, arguments in ((0x75, (1, 1)), (0x15, (0, 0)), (0x5c, ())):
            panel.write(0x1c000000, 1, command)
            for value in arguments:
                panel.write(0x1c000002, 1, value)
        for value in (0, 0xf0, 0):
            _, frame = panel.write(0x1c000002, 1, value)
        self.assertEqual(frame, bytes.fromhex('ff00000000ff0000ff000000'))
        panel.write(0x1c000000, 1, 0x15)
        panel.write(0x1c000002, 1, 0)
        panel.write(0x1c000002, 1, 1)
        panel.write(0x1c000000, 1, 0x5c)
        self.assertIsNone(panel.write(0x1c000002, 1, 0xff)[1])


if __name__ == '__main__':
    unittest.main()
