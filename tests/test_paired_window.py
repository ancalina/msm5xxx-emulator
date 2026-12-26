"""Main and sub RGB565 window panels driven from copied ARM code, synthetic data."""
from __future__ import annotations

import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.paired_window import find_paired_window
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan, machine_properties
from msm5xxx_emulator.devices.display.paired_window import PairedWindow
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from test_external_devices import _thumb_bl, put16, put32

RAM = 0x03800000
SOURCE, SIZE = 0x4000, 0x400
MAIN, START, SUB = SOURCE + 0x40, SOURCE + 0x80, SOURCE + 0xC0
ROW, CLEARS, THUNKS = 0x100, 0x200, 0x300
MAIN_PORT, SUB_PORT = 0x02B00000, 0x02D00000
GEOMETRY = (176, 220, MAIN_PORT, 88, 110, SUB_PORT, 29, 11)


def _arm(image, at, *words):
    for index, word in enumerate(words):
        put32(image, at + 4 * index, word)


def _move(register, port):
    """mov register, #port, as an eight-bit value rotated right by 14."""
    return 0xE3A00700 | register << 12 | port >> 18


def _image(*, main=MAIN_PORT, start=MAIN_PORT, sub=SUB_PORT, clears=((175, 219, 0), (87, 109, 1)), rows=1):
    image = bytearray(b'\xc0\x46' * 0x4000)
    _arm(image, MAIN, 0xE3800F80, _move(12, main), 0xE1CC01B0, 0xE3810FC0, 0xE1CC01B0, 0xE3820E40, 0xE1CC01B0,
         0xE3830E50, 0xE1CC01B0, 0xE12FFF1E)
    _arm(image, START, 0xE3A00EE0, _move(1, start), 0xE1C101B0, 0xE12FFF1E)
    store, mask = 0xE1CC01B0, 0xE20000FF
    _arm(image, SUB, 0xE52DE004, 0xE3A0E043, _move(12, sub), 0xE1CCE1B0, 0xE280001D, mask, store, 0xE282001D, mask,
         store, 0xE3A00042, store, 0xE281000B, mask, store, 0xE283000B, mask, store, 0xE49DE004, 0xE12FFF1E)
    for index in range(rows):
        put32(image, ROW + 0x20 * index, SOURCE - 0x40 * index)
        put32(image, ROW + 0x20 * index + 4, RAM)
        put32(image, ROW + 0x20 * index + 8, SIZE)
    for index, entry in enumerate((MAIN, SUB)):
        image[THUNKS + 16 * index:THUNKS + 16 * index + 8] = bytes.fromhex('7847c04604f01fe5')
        put32(image, THUNKS + 16 * index + 8, RAM + entry - SOURCE)
    for index, (column, row, panel) in enumerate(clears):
        at = CLEARS + 16 * index
        put16(image, at, 0x2300 | row, 0x2200 | column, 0x2100, 0x2000, *_thumb_bl(at + 8, THUNKS + 16 * panel))
    return bytes(image)


def _config(**changes):
    return SimpleNamespace(**{**dict(image_kind='firmware', load_address=0, image_offset=0, entry=0, width=128,
                                     height=160, display_geometry_source='auto-default', flash_size=0x8000,
                                     ram_base=0x1000000, ram_size=0x800000), **changes})


class DetectionTests(unittest.TestCase):
    def test_writers_and_clears_give_both_panels(self):
        self.assertEqual(find_paired_window(_image())['geometry'], GEOMETRY)

    def test_plan_serializes_both_ports_and_decodes(self):
        image = _image()
        plan = machine_plan(image, image, _config())
        self.assertEqual(machine_properties(plan), ',sub-lcd=2b00000+2d00000')
        decoder = SimpleNamespace(config=_config(displays=[]))
        apply_source_plan(decoder, plan)
        self.assertIsInstance(decoder._lcd_b0_source_page, PairedWindow)
        main, outer = decoder.config.displays
        self.assertEqual((main.width, main.height, main.command_port, main.data_port),
                         (176, 220, MAIN_PORT + 0x10, MAIN_PORT + 0x14))
        self.assertEqual((outer.width, outer.height, outer.command_port, outer.data_port),
                         (88, 110, SUB_PORT + 0x10, SUB_PORT + 0x14))
        self.assertEqual((outer.x_origin, outer.y_origin), (29, 11))
        patched = image[:MAIN] + b'\0' + image[MAIN + 1:]
        plan = machine_plan(image, patched, _config())
        self.assertNotIn('sub-lcd', machine_properties(plan))

    def test_incomplete_or_conflicting_evidence_is_rejected(self):
        image = _image()
        rejected = {
            'empty': b'', 'cut in the sub writer': image[:SUB + 0x20], 'cut before the pixel start': image[:START],
            'two writers': image + image, 'no copy row': _image(rows=0), 'two copy rows': _image(rows=2),
            'other start port': _image(start=SUB_PORT), 'shared port': _image(sub=MAIN_PORT),
            'one clear': _image(clears=((175, 219, 0),)),
            'two sizes': _image(clears=((175, 219, 0), (87, 109, 1), (127, 159, 0))),
            'no area': _image(clears=((175, 219, 0), (0, 0, 1)))}
        for name, changed in rejected.items():
            with self.subTest(name):
                self.assertIsNone(find_paired_window(changed))


class DecoderTests(unittest.TestCase):
    def setUp(self):
        self.panel = PairedWindow(4, 3, MAIN_PORT, 2, 2, SUB_PORT, 29, 11)

    def main(self, *commands):
        return [self.panel.write(MAIN_PORT + 0x10, 2, value) for value in commands]

    def sub(self, *commands):
        for value in commands:
            self.assertEqual(self.panel.write(SUB_PORT + 0x10, 2, value), (True, None))

    def test_main_window_publishes_when_full(self):
        self.main(0x201, 0x301, 0x401, 0x502, 0xE00)
        self.assertEqual(self.panel.write(MAIN_PORT + 0x14, 2, 0xF800), (True, None))
        consumed, frame = self.panel.write(MAIN_PORT + 0x14, 2, 0x001F)
        self.assertTrue(consumed)
        self.assertEqual({index: value for index, value in enumerate(frame) if value}, {5 * 3: 255, 9 * 3 + 2: 255})

    def test_partial_main_window_publishes_on_the_next_command(self):
        self.main(0x200, 0x300, 0x403, 0x502, 0xE00)
        self.panel.write(MAIN_PORT + 0x14, 2, 0xFFFF)
        (_, frame), = self.main(0x200)
        self.assertEqual(frame[:6], b'\xff' * 3 + bytes(3))
        self.assertEqual(self.panel.write(MAIN_PORT + 0x14, 2, 0xFFFF), (True, None))
        self.assertEqual(self.main(0x200), [(True, None)])

    def test_sub_window_removes_the_column_and_row_offsets(self):
        self.sub(0x43, 30, 30, 0x42, 11, 12)
        for value in (0xF800, 0x07E0):
            self.panel.write(SUB_PORT + 0x14, 2, value)
        shown = self.panel.secondary_snapshot()
        self.assertEqual((shown['width'], shown['height'], shown['sequence'], shown['qualified']), (2, 2, 1, True))
        self.assertEqual(shown['frame'], bytes(3) + b'\xff\0\0' + bytes(3) + b'\0\xff\0')

    def test_sub_arguments_are_not_taken_as_commands(self):
        self.sub(0x43, 29, 30, 0x42, 11, 12, 0x2A, 0x43, 0x51)
        for _ in range(4):
            self.panel.write(SUB_PORT + 0x14, 2, 0xFFFF)
        self.assertEqual(self.panel.secondary_snapshot()['frame'], b'\xff' * 12)

    def test_outside_windows_other_sizes_and_ports_draw_nothing(self):
        self.main(0x200, 0x300, 0x404, 0x502, 0xE00)
        self.sub(0x43, 0, 5, 0x42, 11, 12)
        for port in (MAIN_PORT, SUB_PORT):
            self.panel.write(port + 0x14, 2, 0xFFFF)
            self.assertEqual(self.panel.write(port + 0x14, 1, 0xFF), (True, None))
            self.assertEqual(self.panel.write(port + 4, 2, 0xFFFF), (False, None))
        self.assertFalse(any(self.panel.main.pixels) or any(self.panel.sub.pixels))


if __name__ == '__main__':
    unittest.main()
