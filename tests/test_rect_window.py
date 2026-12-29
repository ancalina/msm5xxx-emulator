"""Synthetic full-frame refresh and pixels for the packed register rectangle panel."""
from __future__ import annotations

import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.rect_window_writer import find_rect_window
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan
from msm5xxx_emulator.devices.display.rect_window import RectWindow
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan

COMMAND, DATA = 0x02000000, 0x02000080
ENTRY = 0x400


def _refresh(*, commands=(0x0200, 0x0300, 0x0477, 0x059f, 0x0e00), data=DATA, count=(75, 8), at=ENTRY):
    """Port constant, push, five commands, then a counted halfword copy to the data port."""
    code = [0x2201, 0x0652, 0xb480]  # movs r2, #1; lsls r2, r2, #25; push {r7}
    literals = []

    def load(register, value):
        literals.append((len(code), value))
        code.append(0x4800 | register << 8)

    for command in commands:
        load(1, command)
        code.append(0x8011)  # strh r1, [r2]
    load(7, data)
    code.append(0x2100)
    loop = len(code)
    code.extend((0x8803, 0x3002, 0x803b, 0x3101, 0x2300 | count[0], 0x001b | count[1] << 6, 0x4299))
    code.append(0xdb00 | (loop - len(code) - 2) & 0xff)
    code.extend((0xbc80, 0x4770))
    code.extend([0] * (len(code) & 1))
    for index, value in literals:
        pool = at + len(code) * 2
        code[index] |= pool - (at + index * 2 + 4 & ~3) >> 2
        code.extend((value & 0xffff, value >> 16))
    return struct.pack(f'<{len(code)}H', *code)


def _image(*blocks):
    image = bytearray(0x4000)
    for at, code in blocks or ((ENTRY, _refresh()),):
        image[at:at + len(code)] = code
    return bytes(image)


def _config(**changes):
    values = dict(image_kind='firmware', load_address=0, image_offset=0, entry=0,
                  missing_overlays=[], ram_bootstrap_profile=None,
                  display_geometry_source='auto-default', width=176, height=220)
    return SimpleNamespace(**{**values, **changes})


class RectWindowEvidenceTests(unittest.TestCase):
    def test_refresh_selects_the_panel(self):
        image = _image()
        plan = machine_plan(image, image, _config())
        capability, = plan.capabilities
        self.assertEqual(dict(capability.parameters)['rect_window'], (120, 160, DATA))
        decoder = SimpleNamespace()
        apply_source_plan(decoder, plan)
        self.assertIsInstance(decoder._lcd_b0_source_page, RectWindow)

    def test_dimensions_come_from_the_code(self):
        image = _image((ENTRY, _refresh(commands=(0x0200, 0x0300, 0x047f, 0x057f, 0x0e00), count=(128, 7))))
        panel = find_rect_window(image)
        self.assertEqual((panel['width'], panel['height']), (128, 128))

    def test_incomplete_evidence_is_rejected(self):
        for changes in ({'commands': (0x0200, 0x0300, 0x0477, 0x059f, 0x0f00)},
                        {'commands': (0x0201, 0x0300, 0x0477, 0x059f, 0x0e00)},
                        {'commands': (0x0300, 0x0200, 0x0477, 0x059f, 0x0e00)},
                        {'commands': (0x0200, 0x0300, 0x0477, 0x0e00)},
                        {'count': (74, 8)}, {'data': 0x02000002}):
            with self.subTest(changes):
                self.assertIsNone(find_rect_window(_image((ENTRY, _refresh(**changes)))))
        image = _image()
        for size in (0, 2, ENTRY, ENTRY + 8, ENTRY + 40):
            self.assertIsNone(find_rect_window(image[:size]))

    def test_two_refreshes_are_ambiguous(self):
        self.assertIsNone(find_rect_window(_image((ENTRY, _refresh()), (0x800, _refresh(at=0x800)))))

    def test_loaded_image_and_explicit_geometry_must_agree(self):
        image = _image()
        changed = image[:ENTRY + 8] + b'\xff' + image[ENTRY + 9:]
        self.assertFalse(machine_plan(image, changed, _config()).capabilities)
        self.assertFalse(machine_plan(image, image, _config(display_geometry_source='manual')).capabilities)


class RectWindowPanelTests(unittest.TestCase):
    def setUp(self):
        self.panel = RectWindow(120, 160, DATA)

    def command(self, *values):
        for value in values:
            self.assertEqual(self.panel.write(COMMAND, 2, value), (True, None))

    def pixel(self, x, y):
        at = 3 * (y * 120 + x)
        return bytes(self.panel.rgb[at:at + 3])

    def test_rectangle_fills_by_rows_and_completes_a_frame(self):
        self.command(0x020a, 0x0314, 0x040b, 0x0515, 0x0e00)
        frames = [self.panel.write(DATA, 2, value)[1] for value in (0xf800, 0x07e0, 0x001f, 0xffff)]
        self.assertEqual([frame is None for frame in frames], [True, True, True, False])
        self.assertEqual([self.pixel(x, y) for y in (20, 21) for x in (10, 11)],
                         [b'\xff\0\0', b'\0\xff\0', b'\0\0\xff', b'\xff\xff\xff'])

    def test_reversed_columns_start_at_the_right_edge(self):
        self.command(0x0040, 0x0200, 0x0300, 0x0401, 0x0500, 0x0e00)
        self.assertIsNone(self.panel.write(DATA, 2, 0xf800)[1])
        self.assertIsNotNone(self.panel.write(DATA, 2, 0x001f)[1])
        self.assertEqual([self.pixel(118, 0), self.pixel(119, 0)], [b'\xff\0\0', b'\0\0\xff'])

    def test_wide_pixels_take_two_transfers(self):
        self.command(0x0d00, 0x0200, 0x0300, 0x0401, 0x0500, 0x0e00)
        frames = [self.panel.write(DATA, 2, value)[1] for value in (3, 0xf000, 0, 0x0fff)]
        self.assertEqual([frame is None for frame in frames], [True, True, True, False])
        self.assertEqual([self.pixel(0, 0), self.pixel(1, 0)], [b'\xff\0\0', b'\0\xff\xff'])
        self.command(0x0d01, 0x0e00)
        self.panel.write(DATA, 2, 0xffff)
        self.assertEqual(self.pixel(0, 0), b'\xff\xff\xff')

    def test_pixels_need_an_open_stream_and_stay_in_the_panel(self):
        self.command(0x0200, 0x0300)
        self.panel.write(DATA, 2, 0xffff)
        self.command(0x0278, 0x0478, 0x0e00)
        self.panel.write(DATA, 2, 0xffff)
        self.assertFalse(any(self.panel.rgb))

    def test_other_accesses_are_left_alone(self):
        for access in ((COMMAND + 2, 2, 0), (DATA, 1, 0), (DATA + 2, 2, 0)):
            self.assertEqual(self.panel.write(*access), (False, None))
        for values in ((0, 160, DATA), (120, 300, DATA), (120, 160, COMMAND)):
            with self.assertRaises(ValueError):
                RectWindow(*values)


if __name__ == '__main__':
    unittest.main()
