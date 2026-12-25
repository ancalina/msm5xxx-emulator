"""Synthetic rectangle writers and pixels for the byte-indexed window panel and its outside panel."""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.index_window_writer import find_command_window, find_index_window
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan
from msm5xxx_emulator.devices.display.index_window import CommandWindow, IndexWindow
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan

MAIN, OUTSIDE = 0x02000000, 0x02800000


def _image(*, count=5, size=(128, 160), outside=(5, 6, 96), extra=b''):
    image = bytearray(0x4000)
    window = b'\x42\x20\x01\x24\x64\x06\x20\x70\x40\x20\xa0\x70'
    for register, load in ((0x4d, 0x3888), (0x4e, 0x7888), (0x4f, 0xb888), (0x50, 0xf888), (0x40, 0x3888), (0x41, 0x7888)):
        window += bytes((register, 0x20, 0x20, 0x70)) + load.to_bytes(2, 'big') + b'\xa0\x70'
    clear = bytes.fromhex(f'7606b900415871800137{count:02x}231b039f42f7db')
    screen = bytes.fromhex(f'30807080{size[0] - 1:02x}20b080{size[1] - 1:02x}20f080')
    last, pages, columns = outside
    dot = (bytes.fromhex(f'0d11{last:02x}21081a0406240e{pages:02x}2c00db44e0{columns:02x}2f00db41e0') + bytes(30)
           + bytes.fromhex('40200521c90508702007000fb022104308702807000f1022104308703807000f0870'))
    for at, code in ((0x200, window), (0x400, window), (0x600, clear), (0x800, screen), (0xa00, dot), (0xc00, extra)):
        image[at:at + len(code)] = code
    return bytes(image)


def _config(**changes):
    values = dict(image_kind='firmware', load_address=0, image_offset=0, entry=0,
                  missing_overlays=[], ram_bootstrap_profile=None,
                  display_geometry_source='auto-default', width=176, height=220)
    return SimpleNamespace(**{**values, **changes})


class IndexWindowEvidenceTests(unittest.TestCase):
    def test_writers_select_both_panels(self):
        image = _image()
        plan = machine_plan(image, image, _config())
        capability, = plan.capabilities
        self.assertEqual(dict(capability.parameters)['index_window'], (128, 160, 96, 6))
        decoder = SimpleNamespace()
        apply_source_plan(decoder, plan)
        self.assertIsInstance(decoder._lcd_b0_source_page, IndexWindow)

    def test_rectangle_loads_follow_the_pointer_register(self):
        data = bytearray(_image())
        for start in (0x200, 0x400):
            for offset in range(16, 60, 8):
                data[start + offset] ^= 8  # r6 instead of r7
        self.assertIsNotNone(find_index_window(bytes(data)))
        for start in (0x200, 0x400):
            data[start + 16] ^= 8
        self.assertIsNone(find_index_window(bytes(data)))

    def test_incomplete_evidence_is_rejected(self):
        other_screen = bytes.fromhex('30807080 5f20b080 2f20f080')
        for changes in ({'count': 4}, {'size': (120, 160)}, {'outside': (4, 6, 96)}, {'outside': (8, 9, 96)},
                        {'outside': (5, 6, 129)}, {'extra': other_screen}):
            with self.subTest(changes):
                self.assertIsNone(find_index_window(_image(**changes)))
        for size in (0, 0x600, 0x800, 0xa10):
            self.assertIsNone(find_index_window(_image()[:size]))

    def test_loaded_image_and_explicit_geometry_must_agree(self):
        image = _image()
        self.assertFalse(machine_plan(image, image[:0x208] + b'\xff' + image[0x209:], _config()).capabilities)
        self.assertFalse(machine_plan(image, image, _config(display_geometry_source='manual')).capabilities)


class IndexWindowPanelTests(unittest.TestCase):
    def setUp(self):
        self.model = IndexWindow(4, 3, 16, 2)

    def registers(self, *pairs):
        for register, value in zip(pairs[::2], pairs[1::2]):
            self.model.write(MAIN, 1, register)
            self.model.write(MAIN + 2, 1, value)

    def test_window_wraps_and_the_next_command_shows_it(self):
        self.registers(0x42, 0x40, 0x4d, 1, 0x4e, 1, 0x4f, 2, 0x50, 2, 0x40, 1, 0x41, 1)
        for value in (0xf800, 0x07e0, 0x001f, 0xffff):
            self.assertEqual(self.model.write(MAIN + 2, 2, value), (True, None))
        self.assertEqual((self.model.x, self.model.y), (1, 1))
        frame = self.model.write(MAIN, 1, 0x4b)[1]
        self.assertEqual(frame[15:21] + frame[27:33], b'\xff\0\0' b'\0\xff\0' b'\0\0\xff' b'\xff\xff\xff')
        self.assertFalse(any(frame[:15]))
        self.assertEqual(self.model.write(MAIN, 1, 0x4c), (True, None))

    def test_without_a_window_the_whole_panel_is_filled(self):
        self.registers(0x4d, 1, 0x4f, 2, 0x42, 0)
        for _ in range(12):
            self.model.write(MAIN + 2, 2, 0xffff)
        self.assertEqual(self.model.write(MAIN, 1, 0x44)[1], b'\xff' * 36)

    def test_accesses_outside_the_panel_draw_nothing(self):
        self.registers(0x40, 200)
        self.model.write(MAIN + 2, 2, 0xffff)
        self.assertFalse(any(self.model.rgb))
        self.assertEqual(self.model.write(MAIN + 1, 1, 0), (False, None))
        for size in ((0, 3, 16, 2), (4, 300, 16, 2), (4, 3, 129, 2), (4, 3, 16, 9)):
            with self.assertRaises(ValueError):
                IndexWindow(*size)

    def test_outside_panel_is_shown_upright(self):
        self.assertFalse(self.model.secondary_snapshot()['qualified'])
        for value in (0x81, 0xb0, 0xb1, 0x10, 0x05):
            self.model.write(OUTSIDE, 1, value)
        self.model.write(OUTSIDE + 2, 1, 0x40)
        snapshot = self.model.secondary_snapshot()
        self.assertEqual((snapshot['qualified'], snapshot['width'], snapshot['height']), (True, 16, 16))
        # The last page is the top line; its bit 6 is the second dot from the top.
        black = [at // 3 for at in range(0, len(snapshot['frame']), 3) if not snapshot['frame'][at]]
        self.assertEqual(black, [16 + 5])
        self.assertEqual(self.model.secondary_snapshot()['sequence'], 1)


def _command_image(*, shift=7, count=5, pages=(3, 4), columns=96, strobe=0x80):
    image = bytearray(0x4000)
    writer = bytes.fromhex(
        'f0b41f1c0404240c0804000c422301214906049d0b8160230b814d230b811d4b23400b814e260e8108814f260e81a218013a032422431204120c'
        '0a8150240c81c419013c0c81144c0b26b602a419a6792024002e02d0a0260e8100e00c810b810881') + (shift << 6).to_bytes(2, 'little') + bytes.fromhex(
        'c01840004019d31a013300220ae0002503e06e00865b4e8101359d42f9dbff3001300132ba42f2db42230b810c81f0bc7047')
    clear = bytes.fromhex(f'00225000385afff76aff0132{count:02x}231b039a42f6db')
    ports = bytes.fromhex(f'0521c905c88070470521c90588{strobe:02x}7047')
    def call(at, target):
        offset = target - at - 4 >> 1
        return ((0xf000 | offset >> 11 & 0x7ff) | (0xf800 | offset & 0x7ff) << 16).to_bytes(4, 'little')
    outside = bytearray.fromhex(f'0027b024{pages[0]:02x}25e81b20430006000e 00000000 0020 00000000 1020 00000000 00220020 00000000'
                                f'0132{columns:02x}2af9db0137{pages[1]:02x}2fe9db')
    for at, target in ((14, 0x808), (20, 0x808), (26, 0x808), (34, 0x800)):
        outside[at:at + 4] = call(0xa00 + at, target)
    for at, code in ((0x200, writer), (0x600, clear), (0x800, ports), (0xa00, outside)):
        image[at:at + len(code)] = code
    return bytes(image)


class CommandWindowTests(unittest.TestCase):
    def test_writers_select_both_panels(self):
        image = _command_image()
        capability, = machine_plan(image, image, _config()).capabilities
        self.assertEqual(dict(capability.parameters)['command_window'], (128, 160, 96, 4))
        decoder = SimpleNamespace()
        apply_source_plan(decoder, machine_plan(image, image, _config()))
        self.assertIsInstance(decoder._lcd_b0_source_page, CommandWindow)
        self.assertFalse(machine_plan(image, image[:0x208] + b'\xff' + image[0x209:], _config()).capabilities)

    def test_incomplete_evidence_is_rejected(self):
        for changes in ({'shift': 9}, {'shift': 3}, {'count': 0}, {'pages': (4, 4)}, {'columns': 129}, {'strobe': 0x81}):
            with self.subTest(changes):
                self.assertIsNone(find_command_window(_command_image(**changes)))

    def test_values_follow_their_register_on_one_port(self):
        model = CommandWindow(4, 3, 16, 2)
        def command(*values):
            return [model.write(0x02000008, 2, value)[1] for value in values]
        # A value that looks like a register stays a value.
        command(0x55, 0x42, 0x42, 0x60, 0x4d, 1, 0x4e, 1, 0x4f, 2, 0x50, 2, 0x20, 1, 1)
        self.assertEqual((model.registers[0x55], model.registers[0x42], model.x, model.y), (0x42, 0x60, 1, 1))
        # The last pixel of the window shows the picture, and so does a new cursor.
        frame, *rest = [model.write(0x0200000a, 2, value)[1] for value in (0xffff, 0x001f, 0x07e0, 0xf800)][::-1]
        self.assertEqual((len(frame), rest), (36, [None] * 3))
        for value in (0xf800, 0x07e0, 0x001f):
            self.assertEqual(model.write(0x0200000a, 2, value), (True, None))
        model.write(0x0200000a, 2, 0xffff)
        model.write(0x0200000a, 2, 0xf800)
        frame, *rest = command(0xa0, 0, 0)
        self.assertEqual(frame[15:21] + frame[27:33], b'\xff\0\0' b'\0\xff\0' b'\0\0\xff' b'\xff\xff\xff')
        self.assertEqual((rest, model.x, model.y), ([None, None], 0, 0))
        self.assertEqual(model.write(0x02000000, 2, 0), (False, None))
        for value in (0xb1, 0x10, 0x05):
            model.write(0x02800004, 2, value)
        model.write(0x02800006, 2, 0x80)
        self.assertEqual(model.secondary_snapshot()['frame'][15:18], b'\0\0\0')


if __name__ == '__main__':
    unittest.main()
