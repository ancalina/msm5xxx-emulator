"""Synthetic evidence and pixel behavior for two panels on one mode port."""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.mode_window_writer import find_mode_window
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan
from msm5xxx_emulator.devices.display.mode_window import ModeWindow
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from test_external_devices import _thumb_bl, put16

MODE, MAIN, SUB = 0x02000000, 0x02000002, 0x02000004


def _initializer(image, at, offset, width, height, clear_shift=None, y_index=0x0a):
    store = 0x8038 | offset << 5
    code = [0x2100, 0x2701, 0x067f, 0x8039]
    for index, value in ((8, 0), (9, width - 1), (y_index, 0), (0x0b, height - 1),
                         (5, 0), (1, 0), (6, 0), (7, 0)):
        code += [0x2000 | index, 0x0200, 0x3000 | value, store]
    code += [0x2401, 0x803c]
    if clear_shift is not None:
        code += [0x2000, store | 1, 0x3001, 0x2301, 0x001b | clear_shift << 6, 0x4298, 0xdbf9]
    put16(image, at, *code, 0x4770)


def _image(*, clear_shift=9, sub_offset=4, called=True, y_index=0x0a):
    image = bytearray(0x10000)
    _initializer(image, 0x200, 2, 32, 16, clear_shift, y_index)
    _initializer(image, 0x400, sub_offset, 8, 4)
    put16(image, 0x100, 0xb500, *_thumb_bl(0x102, 0x400))
    if called:
        put16(image, 0x106, *_thumb_bl(0x106, 0x200))
    put16(image, 0x10a, 0xbd00)
    return bytes(image)


def _config(**changes):
    values = dict(image_kind='firmware', load_address=0, image_offset=0, entry=0,
                  missing_overlays=[], ram_bootstrap_profile=None,
                  display_geometry_source='auto-default', width=176, height=220)
    return SimpleNamespace(**{**values, **changes})


def _registers(model, port, *words):
    frames = [model.write(MODE, 2, 0)[1]]
    for word in words:
        frames.append(model.write(port, 2, word)[1])
    frames.append(model.write(MODE, 2, 1)[1])
    return [frame for frame in frames if frame is not None]


class ModeWindowEvidenceTests(unittest.TestCase):
    def test_both_initializers_select_the_panel_pair(self):
        image = _image()
        profile = find_mode_window(image)
        self.assertEqual((profile['width'], profile['height'], profile['secondary']), (32, 16, (8, 4)))
        plan = machine_plan(image, image, _config())
        capability, = plan.capabilities
        self.assertEqual(dict(capability.parameters)['mode_window'], (32, 16, 8, 4))
        self.assertEqual([(claim.start, claim.end) for claim in capability.claims], [(MODE, SUB + 2)])
        decoder = SimpleNamespace()
        apply_source_plan(decoder, plan)
        self.assertIsInstance(decoder._lcd_b0_source_page, ModeWindow)

    def test_incomplete_evidence_is_rejected(self):
        for changes in ({'clear_shift': 8}, {'clear_shift': None}, {'sub_offset': 6},
                        {'called': False}, {'y_index': 0x0c}):
            with self.subTest(changes):
                self.assertIsNone(find_mode_window(_image(**changes)))
        self.assertIsNone(find_mode_window(b''))

    def test_loaded_image_and_explicit_geometry_must_agree(self):
        image = _image()
        changed = image[:0x210] + b'\xff' + image[0x211:]
        self.assertFalse(machine_plan(image, changed, _config()).capabilities)
        self.assertFalse(machine_plan(image, image, _config(display_geometry_source='manual')).capabilities)


class ModeWindowPanelTests(unittest.TestCase):
    def test_window_wraps_and_publishes_when_complete(self):
        model = ModeWindow(4, 3, 2, 2)
        _registers(model, MAIN, 0x0801, 0x0902, 0x0a01, 0x0b02, 0x0601, 0x0701)
        for color in (0xf800, 0x07e0, 0x001f):
            self.assertEqual(model.write(MAIN, 2, color), (True, None))
        frame = model.write(MAIN, 2, 0xffff)[1]
        pixels = [frame[at:at + 3] for at in range(0, 36, 3)]
        self.assertEqual(pixels[5:7] + pixels[9:11],
                         [b'\xff\0\0', b'\0\xff\0', b'\0\0\xff', b'\xff\xff\xff'])
        self.assertEqual(sum(map(any, pixels)), 4)
        self.assertEqual((model.main.x, model.main.y), (1, 1))

    def test_partial_run_publishes_at_the_next_mode_write(self):
        model = ModeWindow(4, 3, 2, 2)
        _registers(model, MAIN, 0x0602, 0x0700)
        self.assertIsNone(model.write(MAIN, 2, 0xffff)[1])
        frame, = _registers(model, MAIN)
        self.assertEqual(frame[6:9], b'\xff\xff\xff')
        self.assertEqual(_registers(model, MAIN), [])

    def test_secondary_panel_is_independent(self):
        model = ModeWindow(4, 3, 2, 2)
        self.assertFalse(model.secondary_snapshot()['qualified'])
        _registers(model, SUB, 0x0600, 0x0700)
        for _ in range(4):
            self.assertEqual(model.write(SUB, 2, 0xffff), (True, None))
        snapshot = model.secondary_snapshot()
        self.assertEqual((snapshot['qualified'], snapshot['sequence'], snapshot['frame']),
                         (True, 1, b'\xff' * 12))
        self.assertFalse(any(model.main.rgb))

    def test_unknown_mode_bad_width_and_outside_cursor_draw_nothing(self):
        model = ModeWindow(4, 3, 2, 2)
        model.write(MAIN, 2, 0xffff)
        model.write(MODE, 2, 2)
        model.write(MAIN, 2, 0xffff)
        _registers(model, MAIN)
        model.write(MAIN, 1, 0xff)
        model.write(MAIN, 2, 0xffff)
        _registers(model, MAIN, 0x06c8, 0x07c8)
        model.write(MAIN, 2, 0xffff)
        self.assertFalse(any(model.main.rgb))
        self.assertEqual(model.write(0x02000006, 2, 0), (False, None))


if __name__ == '__main__':
    unittest.main()
