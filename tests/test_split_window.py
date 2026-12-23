"""Synthetic factory test, outside-panel writers and pixels for the split window panel."""
from __future__ import annotations

import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan
from msm5xxx_emulator.detection.devices.display.split_window_writer import find_split_window
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from msm5xxx_emulator.devices.display.split_window import SplitWindow
from test_external_devices import _thumb_bl, put16

PORT, OUTSIDE = 0x02000000, 0x02800000


def _image(*, width=20, height=8, transfers=2, cursor=0x0600, outside=(16, 8), x0=(3, 3)):
    image = bytearray(0x10000)
    # setter(x0, y0, x1, y1): each register store is (index << 8) | argument
    code = [0x2401, 0x0664]
    for index, register in ((8, 0), (9, 2), (10, 1), (11, 3), (cursor >> 8, 0), (7, 1)):
        code += [0x2700 | index, 0x023f, 0x4307 | register << 3, 0x8027]
    put16(image, 0x200, 0xb490, *code, 0xbc90, 0x4770)
    put16(image, 0x100, 0xb500, 0x2300 | height - 1, 0x2200 | width - 1, 0x2100, 0x2000,
          *_thumb_bl(0x10a, 0x200), 0x2201, 0x0652, 0x2400,
          *[0x8051] * transfers, 0x3401, 0x0424, 0x0c24, 0x2300 | width * height // 32, 0x015b, 0x429c, 0xdbf0, 0xbd00)
    columns, rows = outside
    struct.pack_into('<18I', image, 0x400,
                     0xe3520000 | columns, 0xa3a02000 | columns - 1, 0xe3530000 | rows, 0xe52de004,
                     0xe3a0e02a, 0xe3a0c7a0, 0xe5cce000, 0xa3a03000 | rows - 1,
                     0xe2800000 | x0[0], 0xe5cc0002, 0xe2820000 | x0[1], 0xe5cc0002,
                     0xe3a0002b, 0xe5cc0000, 0xe2810005, 0xe5cc0002, 0xe2830005, 0xe5cc0002)
    struct.pack_into('<10I', image, 0x500, 0xe1d420b2, 0xe1d400b0, 0xe2844004, 0xe3c22cf0, 0xe0820600,
                     0xe1a02820, 0xe5c32002, 0xe1a02420, 0xe5c32002, 0xe5c30002)
    return bytes(image)


def _config(**changes):
    values = dict(image_kind='firmware', load_address=0, image_offset=0, entry=0,
                  missing_overlays=[], ram_bootstrap_profile=None,
                  display_geometry_source='auto-default', width=176, height=220)
    return SimpleNamespace(**{**values, **changes})


def _halves(color):
    return color & 0xf800 | color >> 1 & 0x3ff, color << 1 & 0xffff


class SplitWindowEvidenceTests(unittest.TestCase):
    def test_factory_test_and_writers_select_both_panels(self):
        image = _image()
        profile = find_split_window(image)
        self.assertEqual([profile[key] for key in ('width', 'height', 'secondary', 'origin')],
                         [20, 8, (16, 8), (3, 5)])
        plan = machine_plan(image, image, _config())
        capability, = plan.capabilities
        self.assertEqual(dict(capability.parameters)['split_window'], (20, 8, 16, 8, 3, 5))
        decoder = SimpleNamespace()
        apply_source_plan(decoder, plan)
        self.assertIsInstance(decoder._lcd_b0_source_page, SplitWindow)

    def test_incomplete_evidence_is_rejected(self):
        for changes in ({'transfers': 1}, {'cursor': 0x0500}, {'x0': (3, 4)}, {'outside': (15, 8)}):
            with self.subTest(changes):
                self.assertIsNone(find_split_window(_image(**changes)))
        self.assertIsNone(find_split_window(b''))

    def test_loaded_image_and_explicit_geometry_must_agree(self):
        image = _image()
        self.assertFalse(machine_plan(image, image[:0x404] + b'\xff' + image[0x405:], _config()).capabilities)
        self.assertFalse(machine_plan(image, image, _config(display_geometry_source='manual')).capabilities)


class SplitWindowPanelTests(unittest.TestCase):
    def setUp(self):
        self.model = SplitWindow(4, 3, 4, 2, 3, 5)

    def draw(self, words, bounds=(1, 2, 0, 1)):
        for index, value in enumerate(bounds, 8):
            self.model.write(PORT, 2, index << 8 | value)
        for word in words:
            self.assertEqual(self.model.write(PORT + 2, 2, word), (True, None))
        return self.model.write(PORT, 2, 0x1a45)[1]

    def outside(self, command, *values):
        self.model.write(OUTSIDE, 1, command)
        for value in values:
            self.assertEqual(self.model.write(OUTSIDE + 2, 1, value), (True, None))

    def test_whole_and_halved_pixels_give_the_same_window(self):
        colors = [0xf800, 0x07e0, 0x001f, 0xfce9]
        whole = self.draw(colors)
        self.assertEqual(whole[3:9] + whole[15:21],
                         b'\xff\0\0' b'\0\xff\0' b'\0\0\xff' b'\xff\x9e\x4a')
        self.model.rgb[:] = bytes(36)
        self.assertEqual(self.draw([half for color in colors for half in _halves(color)]), whole)

    def test_incomplete_or_outside_windows_draw_nothing(self):
        self.assertIsNone(self.draw([0xffff] * 3))
        self.assertIsNone(self.draw([0xffff] * 6, bounds=(2, 4, 0, 1)))
        self.model.write(PORT + 2, 2, 0xffff)
        self.model.write(PORT + 2, 1, 0xff)
        self.assertIsNone(self.model.write(PORT, 2, 0)[1])
        self.assertFalse(any(self.model.rgb))
        self.assertEqual(self.model.write(0x02000004, 2, 0), (False, None))

    def test_outside_panel_packs_two_pixels_in_three_bytes(self):
        self.assertFalse(self.model.secondary_snapshot()['qualified'])
        self.outside(0x2a, 4, 5)
        self.outside(0x2b, 5, 6)
        self.outside(0x2c, 0xf0, 0x00, 0xf0, 0x00, 0xff)
        snapshot = self.model.secondary_snapshot()
        self.assertEqual((snapshot['qualified'], snapshot['width'], snapshot['height']), (True, 4, 2))
        self.assertEqual(snapshot['frame'], bytes(3) + b'\xff\0\0' b'\0\xff\0' + bytes(6) + b'\0\0\xff' b'\xff\0\0' + bytes(3))
        self.assertEqual(self.model.secondary_snapshot()['sequence'], 1)
        self.outside(0x2a, 2, 5)
        self.outside(0x2c, 0xff)
        self.assertEqual(self.model.secondary_snapshot()['sequence'], 1)


if __name__ == '__main__':
    unittest.main()
