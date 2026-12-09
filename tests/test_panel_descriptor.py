"""Synthetic main-panel descriptor and linked raster producer."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.display.panel_descriptor import find_main_panel_descriptor


class PanelDescriptorTests(unittest.TestCase):
    def test_descriptor_requires_matching_raster_producer(self):
        image = bytearray(0x100)
        descriptor = [0xb500, 0x2900, 0xd104, 0x2160, 0xab00, 0x80d9,
                      0x2150, 0x8119, 0x2a01, 0x4669, 0x220a,
                      0, 0, 0xbd00]
        def branch(at, target):
            delta = target - at - 4
            return 0xf000 | ((delta >> 12) & 0x7ff), 0xf800 | ((delta >> 1) & 0x7ff)
        descriptor[11:13] = branch(22, 0x80)
        struct.pack_into('<%dH' % len(descriptor), image, 0, *descriptor)
        struct.pack_into('<H', image, 0x80, 0x4770)
        caller = [0xb590, 0x2450, 0x2100, 0x4668, *branch(0x28, 0),
                  0x2700, 0x2000, 0x8001, 0x3001, 0x2860, 0xdbfb,
                  0x3701, 0x2f05, 0xdbf7, 0xbd90]
        struct.pack_into('<%dH' % len(caller), image, 0x20, *caller)
        self.assertEqual(find_main_panel_descriptor(bytes(image)), (96, 80))
        struct.pack_into('<H', image, 0x20 + 10 * 2, 0x285f)
        self.assertIsNone(find_main_panel_descriptor(bytes(image)))


if __name__ == '__main__':
    unittest.main()
