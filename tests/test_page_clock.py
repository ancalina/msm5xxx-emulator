"""Synthetic initializer, outside-panel writer and pixels for the page clock panel."""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.page_clock_writer import find_page_clock_panel
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan
from msm5xxx_emulator.devices.display.page_clock import PageClock
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from test_external_devices import put16

MAIN, OUTSIDE = 0x02800000, 0x02000000


def _image(*, window=(4, 23, 0, 7), cursor=None, outside=(8, 2, 16), last=0x1000):
    image = bytearray(0x4000)
    x0, x1, y0, y1 = window
    code = []
    for value in (0xbd, x0, 0xbf, x1, 0xbc, y0, 0xbe, y1, 0xb7, x0 if cursor is None else cursor, 0xb6, y0):
        code += [0x2000 | value, 0x7020]
    put16(image, 0x200, 0xb510, 0x2428, 0x0524, *code, 0xbd10)
    origin, pages, columns = outside
    body = bytes.fromhex(f'{origin:02x}310806000e0511{pages:02x}2c10da{columns:02x}2f0eda' + '00' * 42
                         + '2107090fb0221143012252061170 2907090f102319431170 2907090f11709670')
    image[last:last + len(body)] = body
    return bytes(image)


def _config(**changes):
    values = dict(image_kind='firmware', load_address=0, image_offset=0, entry=0,
                  missing_overlays=[], ram_bootstrap_profile=None,
                  display_geometry_source='auto-default', width=176, height=220)
    return SimpleNamespace(**{**values, **changes})


class PageClockEvidenceTests(unittest.TestCase):
    def test_initializer_and_writer_select_both_panels(self):
        image = _image()
        profile = find_page_clock_panel(image)
        self.assertEqual([profile[key] for key in ('width', 'height', 'origin', 'outside')],
                         [20, 8, (4, 0), (16, 2, 8)])
        plan = machine_plan(image, image, _config())
        capability, = plan.capabilities
        self.assertEqual(dict(capability.parameters)['page_clock'], (20, 8, 4, 0, 16, 2, 8))
        decoder = SimpleNamespace()
        apply_source_plan(decoder, plan)
        self.assertIsInstance(decoder._lcd_b0_source_page, PageClock)

    def test_incomplete_evidence_is_rejected(self):
        for changes in ({'cursor': 5}, {'window': (23, 4, 0, 7)}, {'outside': (8, 9, 16)}, {'outside': (120, 2, 16)}):
            with self.subTest(changes):
                self.assertIsNone(find_page_clock_panel(_image(**changes)))
        image = _image()
        for data in (b'', image[:0x1020], image[:0x200] + bytes(0x200) + image[0x400:], image + image[0x1000:]):
            self.assertIsNone(find_page_clock_panel(data))

    def test_loaded_image_and_explicit_geometry_must_agree(self):
        image = _image()
        self.assertFalse(machine_plan(image, image[:0x208] + b'\xff' + image[0x209:], _config()).capabilities)
        self.assertFalse(machine_plan(image, image, _config(display_geometry_source='manual')).capabilities)


class PageClockPanelTests(unittest.TestCase):
    def setUp(self):
        self.model = PageClock(4, 3, 2, 0, 8, 2, 4)

    def command(self, *values):
        frames = [self.model.write(MAIN, 1, value) for value in values]
        self.assertTrue(all(frame[0] for frame in frames))
        return frames[-1][1]

    def test_window_wraps_inside_its_bounds(self):
        self.command(0xbd, 3, 0xbf, 4, 0xbc, 1, 0xbe, 2, 0xb7, 3, 0xb6, 1)
        frames = [self.model.write(MAIN + 2, 1, value)[1] for value in (0xe0, 0x1c, 0x03, 0xff)]
        self.assertIsNone(frames[0])
        frame = frames[-1]
        self.assertEqual(frame[15:21] + frame[27:33], b'\xff\0\0' b'\0\xff\0' b'\0\0\xff' b'\xff\xff\xff')
        self.assertFalse(any(frame[:15]))
        self.assertEqual((self.model.x, self.model.y), (3, 1))

    def test_operands_are_not_commands_and_bad_accesses_draw_nothing(self):
        self.command(0x80, 0xbd, 0xbf)
        self.assertEqual(self.model.window[0xbd], 2)
        self.assertEqual(self.model.write(MAIN + 2, 2, 0xffff), (True, None))
        self.command(0xb7, 200)
        self.model.write(MAIN + 2, 1, 0xff)
        self.assertFalse(any(self.model.rgb))
        self.assertEqual(self.model.write(MAIN + 1, 1, 0), (False, None))
        for size in ((0, 3), (4, 300)):
            with self.assertRaises(ValueError):
                PageClock(*size, 0, 0, 8, 2, 4)

    def test_outside_panel_is_shown_upright(self):
        self.assertFalse(self.model.secondary_snapshot()['qualified'])
        for value in (0xb1, 0x10, 0x05):
            self.model.write(OUTSIDE, 1, value)
        self.model.write(OUTSIDE + 2, 1, 0x80)
        snapshot = self.model.secondary_snapshot()
        self.assertEqual((snapshot['qualified'], snapshot['width'], snapshot['height']), (True, 16, 8))
        # Page 1, column 1, top bit: left edge of the second line.
        black = [at // 3 for at in range(0, len(snapshot['frame']), 3) if not snapshot['frame'][at]]
        self.assertEqual(black, [16])
        self.assertEqual(self.model.secondary_snapshot()['sequence'], 1)


if __name__ == '__main__':
    unittest.main()
