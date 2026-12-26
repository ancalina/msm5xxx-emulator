"""Synthetic initializer, frame copy and pixels for the memory-mapped linear GRAM panel."""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.linear_gram_writer import find_linear_gram
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan
from msm5xxx_emulator.devices.display.linear_gram import LinearGram
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from test_external_devices import ldr_literal, put16, put32

PORT, SETUP, COPY = 0x02800000, 0x200, 0x400


def _bl(source, target):
    offset = target - source - 4
    return 0xf000 | offset >> 12 & 0x7ff, 0xf800 | offset >> 1 & 0x7ff


def _image(*, width=0x90, height=0xb0, stride=None, pixel=PORT + 0x14, cleared=True):
    """r1 = port + 0x20; registers 1 and 2; window and address = 0; copy()."""
    image = bytearray(0x1000)
    code = [0xb510, 0x2105, 0x05c9, 0x3120,         # push; r1 = 5 << 23; adds r1, #0x20
            0x2001, 0x8088, 0x2000 | width, 0x8108,  # index 1 = width
            0x2302, 0x808b, 0x2000 | height, 0x8108,  # index 2 = height
            0x2000, 0x8188, 0x8208]                  # +0x2c, +0x30
    if cleared:
        code += [0x3920, 0x8188, 0x8208]             # +0x0c, +0x10
    put16(image, SETUP, *code)
    at = SETUP + 2 * len(code)
    put16(image, at, *_bl(at, COPY), 0xbd10)
    # The row loop: the pixel port literal, HEIGHT rows, address += WIDTH.
    put16(image, COPY, ldr_literal(1, COPY, COPY + 0x40), 0xb4f0, 0x1f0c, 0x3c04, 0x2200, 0x8022, 0x2700 | height,
          0x8803, 0x3002, 0x800b, 0x3200 | (width if stride is None else stride), 0x0412, 0x0c12, 0x8022,
          0x3f01, 0xd1f6, 0xbcf0, 0x4770)
    put32(image, COPY + 0x40, pixel)
    return bytes(image)


def _config(**changes):
    values = dict(image_kind='firmware', load_address=0, image_offset=0, entry=0,
                  missing_overlays=[], ram_bootstrap_profile=None,
                  display_geometry_source='auto-default', width=176, height=220)
    return SimpleNamespace(**{**values, **changes})


class LinearGramEvidenceTests(unittest.TestCase):
    def test_initializer_and_frame_copy_select_the_panel(self):
        image = _image()
        profile = find_linear_gram(image)
        self.assertEqual((profile['width'], profile['height'], profile['port']), (144, 176, PORT))
        capability, = machine_plan(image, image, _config()).capabilities
        self.assertEqual(dict(capability.parameters)['linear_gram'], (144, 176, PORT))
        decoder = SimpleNamespace(config=_config(displays=[]))
        apply_source_plan(decoder, machine_plan(image, image, _config()))
        self.assertIsInstance(decoder._lcd_b0_source_page, LinearGram)
        main, = decoder.config.displays
        self.assertEqual((main.controller, main.command_port, main.data_port),
                         ('linear-gram-565', None, PORT + 0x14))

    def test_incomplete_evidence_is_rejected(self):
        for changes in ({'stride': 0x80}, {'pixel': PORT + 0x18}, {'cleared': False}, {'height': 0}):
            with self.subTest(changes):
                self.assertIsNone(find_linear_gram(_image(**changes)))
        image = _image()
        for data in (b'', image[:COPY], image[:SETUP + 0x10], image[:COPY] + bytes(0xc00)):
            self.assertIsNone(find_linear_gram(data))

    def test_loaded_image_and_explicit_geometry_must_agree(self):
        image = _image()
        self.assertFalse(machine_plan(image, image[:SETUP + 8] + b'\xff' + image[SETUP + 9:], _config()).capabilities)
        self.assertFalse(machine_plan(image, image, _config(display_geometry_source='user')).capabilities)


class LinearGramPanelTests(unittest.TestCase):
    def test_rows_are_published_when_the_address_moves(self):
        panel = LinearGram(4, 3, PORT)
        self.assertEqual(panel.write(PORT + 0x10, 2, 0), (True, None))
        self.assertEqual(panel.write(PORT + 0x0c, 2, 5), (True, None))
        for value in (0xf800, 0x07e0, 0x001f):
            self.assertEqual(panel.write(PORT + 0x14, 2, value), (True, None))
        _, frame = panel.write(PORT + 0x0c, 2, 9)
        self.assertEqual(frame[15:24], b'\xff\0\0\0\xff\0\0\0\xff')
        self.assertEqual(sum(frame), 3 * 255)
        self.assertEqual(panel.write(PORT, 2, 0xd), (True, None))

    def test_pixels_outside_the_glass_and_other_accesses_are_ignored(self):
        panel = LinearGram(4, 3, PORT)
        panel.write(PORT + 0x10, 2, 1)
        panel.write(PORT + 0x14, 2, 0xffff)
        panel.write(PORT + 0x10, 2, 0)
        panel.write(PORT + 0x14, 1, 0xff)
        self.assertEqual(panel.write(PORT + 0x0c, 2, 0), (True, None))
        self.assertEqual(panel.write(PORT + 0x40, 2, 0), (False, None))
        for size in ((0, 3), (4, 257), (4.0, 3)):
            with self.assertRaises(ValueError):
                LinearGram(*size, PORT)


if __name__ == '__main__':
    unittest.main()
