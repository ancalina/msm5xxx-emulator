"""Synthetic byte register source proof and pixel streaming."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.display.byte_register import find_byte_register_panel
from msm5xxx_emulator.devices.display.byte_register import ByteRegisterPanel


class ByteRegisterTests(unittest.TestCase):
    def test_window_writer_and_pixels(self):
        image = bytearray(0x200)
        def branch(at, target):
            delta = target - at - 4
            return 0xf000 | ((delta >> 12) & 0x7ff), 0xf800 | ((delta >> 1) & 0x7ff)
        def literal(at, target):
            return 0x4d00 | ((target - ((at + 4) & ~3)) // 4)
        init = [0xb530, 0x2407, 0x06a4, literal(6, 0x1f0),
                0x2044, 0x7020, 0x205f, 0x7028, 0x2000, 0x7028,
                0x2045, 0x7020, 0x204f, 0x7028, 0x2000, 0x7028, 0xbd30]
        struct.pack_into('<%dH' % len(init), image, 0, *init)
        words = [0xb570, literal(0x82, 0x1f0), 0x2400, 0x2000,
                 0x7832, 0x702a, 0x702a, 0x3001, 0x2860, 0xd3f9,
                 0x3401, 0x2c50, 0xd3f5, 0xbd70]
        struct.pack_into('<%dH' % len(words), image, 0x80, *words)
        struct.pack_into('<6H', image, 0x100, 0xb500, *branch(0x102, 0),
                         *branch(0x106, 0x80), 0xbd00)
        struct.pack_into('<I', image, 0x1f0, 0x1c002000)
        result = find_byte_register_panel(bytes(image))
        self.assertEqual((result['width'], result['height']), (96, 80))
        image[0x80 + 8 * 2] ^= 1
        self.assertIsNone(find_byte_register_panel(bytes(image)))
        panel = ByteRegisterPanel(2, 2)
        def register(command, value):
            panel.write(0x1c000000, 1, command)
            panel.write(0x1c000002, 1, value >> 8)
            return panel.write(0x1c000002, 1, value & 255)[1]
        register(0x44, 0x0100)
        register(0x45, 0x0100)
        register(0x21, 0)
        panel.write(0x1c000000, 1, 0x22)
        for word in (0xf800, 0x07e0, 0x001f, 0xffff):
            panel.write(0x1c000002, 1, word >> 8)
            _, frame = panel.write(0x1c000002, 1, word & 255)
        self.assertEqual(frame, bytes.fromhex('ff000000ff000000ffffffff'))


if __name__ == '__main__':
    unittest.main()
