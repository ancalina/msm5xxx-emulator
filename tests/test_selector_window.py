"""Synthetic selector-window geometry and clear-loop regression."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.display.selector_window import (
    find_selector_window_geometry,
)


class SelectorWindowTests(unittest.TestCase):
    def test_window_requires_matching_pixel_loops(self):
        # Thumb: configure a 96 by 80 window, then clear it with nested loops.
        words = [0xb590, 0x2101, 0x0649, 0x2000,
                 0x8008, 0x2044, 0x8088, 0x2001, 0x8008,
                 0x205f, 0x0200, 0x8088, 0x2000, 0x8008,
                 0x2045, 0x8088, 0x2001, 0x8008,
                 0x204f, 0x0200, 0x8088,
                 0x2700, 0x2f50, 0xda0b, 0x2400, 0x2c60, 0xda06,
                 0x201f, 0x2101, 0x0649, 0x8088, 0x3401, 0xe7f7,
                 0x3701, 0xe7f1, 0xbd90]
        image = bytearray(struct.pack('<%dH' % len(words), *words))
        image.extend(bytes(0x108 - len(image)))
        delta = -0x104
        struct.pack_into('<2H', image, 0x100, 0xf000 | ((delta >> 12) & 0x7ff),
                         0xf800 | ((delta >> 1) & 0x7ff))
        self.assertEqual(find_selector_window_geometry(bytes(image)), (96, 80))
        words[25] = 0x2c5f
        struct.pack_into('<H', image, 25 * 2, words[25])
        self.assertIsNone(find_selector_window_geometry(bytes(image)))


if __name__ == '__main__':
    unittest.main()
