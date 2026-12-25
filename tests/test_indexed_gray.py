"""Synthetic register helpers, initializers and pixels for the indexed gray panel."""
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.indexed_gray_writer import find_indexed_gray_panel
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan
from msm5xxx_emulator.devices.display.indexed_gray import IndexedGray
from msm5xxx_emulator.devices.display.outside_page import OutsidePage
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from test_external_devices import put16

MAIN, OUTSIDE = 0x02000000, 0x02800000


def _bl(image, site, target):
    offset = target - site - 4
    put16(image, site, 0xf000 | offset >> 12 & 0x7ff, 0xf800 | offset >> 1 & 0x7ff)


def _image(*, groups=15, columns=96, pages=4, last=0xaf, address=0x11, writer=True):
    image = bytearray(0x4000)

    def place(at, code):
        data = bytes.fromhex(code)
        image[at:at + len(data)] = data

    # Address, data word and driver helpers: port[0] = 0, register; port[2] = high, low.
    place(0x200, f'0211 5207 520f 0001 0006 000e 0907 090f 0843 0021 0123 5b06 1970 {address:02x}21 1970 9a70 9870 7047')
    place(0x240, '00220121 4906 0a70 1222 0a70 ff220202 0240 120a 8a70 8870 7047')
    place(0x280, '00220123 5b06 1a70 0122 1a70 9870 9970 7047')
    # The cell writer sets the address and sends the word; the initializer sets eight-line groups.
    put16(image, 0x2c0, 0xb500)
    if writer:
        _bl(image, 0x2c2, 0x200)
    _bl(image, 0x2c6, 0x240)
    put16(image, 0x2ca, 0xbd00)
    put16(image, 0x300, 0xb500, 0x2100 | groups, 0x2001)
    _bl(image, 0x306, 0x280)
    put16(image, 0x30a, 0xbd00)
    # Outside cursor, cell writer, and the initializer clearing columns by pages.
    place(0x400, '90b5041c0f1c c046c046 2107090fb0221143 0522 d205 1170 3911 4907490f 1023 1943 1170 3907090f 1170 90bd')
    put16(image, 0x440, 0xb580, 0x1c17)
    _bl(image, 0x444, 0x400)
    put16(image, 0x448, 0x2005, 0x05c0, 0x7087, 0xbd80)
    put16(image, 0x480, 0xb5f0, 0x20a0, 0x0487, 0x7038, 0x20c8, 0x7038, 0x2400, 0x2600, 0x2200, 0x1c31, 0x1c20)
    _bl(image, 0x496, 0x440)
    put16(image, 0x49a, 0x3601, 0x2e00 | columns, 0xdbf7, 0x3401, 0x2c00 | pages, 0xdbf3,
          0x2000 | last, 0x2705, 0x05ff, 0x7038, 0xbdf0)
    return bytes(image)


def _config():
    return SimpleNamespace(image_kind='firmware', load_address=0, image_offset=0, entry=0, missing_overlays=[],
                           ram_bootstrap_profile=None, display_geometry_source='auto-default', width=176, height=220)


class IndexedGrayEvidenceTests(unittest.TestCase):
    def test_writers_and_initializers_select_both_panels(self):
        image = _image()
        panel = find_indexed_gray_panel(image)
        self.assertEqual((panel['width'], panel['height'], panel['outside']), (128, 128, (96, 4)))
        self.assertEqual(find_indexed_gray_panel(_image(groups=9))['height'], 80)
        plan = machine_plan(image, image, _config())
        decoder = SimpleNamespace()
        apply_source_plan(decoder, plan)
        self.assertIsInstance(decoder._lcd_b0_source_page, IndexedGray)
        self.assertFalse(machine_plan(image, image[:0x244] + b'\xff' + image[0x245:], _config()).capabilities)

    def test_incomplete_evidence_is_rejected(self):
        for changes in ({'groups': 16}, {'columns': 140}, {'pages': 9}, {'last': 0xae}, {'address': 0x10}, {'writer': False}):
            with self.subTest(changes):
                self.assertIsNone(find_indexed_gray_panel(_image(**changes)))
        image = _image()
        for data in (b'', image[:0x410], image[:0x240] + bytes(0x40) + image[0x280:], image + image):
            self.assertIsNone(find_indexed_gray_panel(data))


class IndexedGrayPanelTests(unittest.TestCase):
    def setUp(self):
        self.model = IndexedGray(128, 16, 96, 4)

    def register(self, index, word):
        for port, value in ((MAIN, index), (MAIN + 2, word)):
            frame = [self.model.write(port, 1, part)[1] for part in (value >> 8, value & 255)][-1]
        return frame

    def shades(self, row, column):
        at = 3 * (row * 128 + 8 * column)
        return list(self.model.rgb[at:at + 24:3])

    def test_eight_pixels_per_word_with_the_address_advancing(self):
        self.register(0x11, 0x012)
        self.register(0x12, 0b1110010011100100)
        self.assertEqual(self.shades(1, 2), [255, 170, 85, 0] * 2)
        self.assertIsNotNone(self.register(0x12, 0x0003))
        self.assertEqual(self.shades(1, 3), [0] + [255] * 7)

    def test_mirrored_segments(self):
        self.register(1, 0x10f)
        self.register(0x11, 0)
        self.register(0x12, 0x0003)
        self.assertEqual(self.shades(0, 15), [255] * 7 + [0])

    def test_outside_rows_and_bad_accesses_draw_nothing(self):
        self.register(0x11, 0x100)
        self.assertIsNone(self.register(0x12, 0xffff))
        self.assertEqual(self.model.write(MAIN, 2, 0x1234), (True, None))
        self.assertEqual(self.model.write(MAIN + 1, 1, 0), (False, None))
        self.assertEqual(set(self.model.rgb), {255})
        for size in ((120, 16, 96, 4), (128, 12, 96, 4), (128, 136, 96, 4), (128, 16, 0, 4), (128, 16, 96, 9)):
            with self.subTest(size), self.assertRaises(ValueError):
                IndexedGray(*size)

    def test_outside_picture_is_turned_upright(self):
        self.assertFalse(self.model.secondary_snapshot()['qualified'])
        for port, value in ((OUTSIDE, 0xb0), (OUTSIDE, 0x10), (OUTSIDE, 0), (OUTSIDE + 2, 1)):
            self.model.write(port, 1, value)
        snapshot = self.model.secondary_snapshot()
        self.assertEqual((snapshot['width'], snapshot['height'], snapshot['qualified']), (96, 32, True))
        self.assertEqual([at // 3 for at in range(0, len(snapshot['frame']), 3) if not snapshot['frame'][at]], [96 * 32 - 1])

    def test_outside_memory_ignores_hidden_columns(self):
        page = OutsidePage(OUTSIDE, 8, 1, 2)
        for value in (0xff, 0xff, 0x01):
            page.write(OUTSIDE + 2, value)
        self.assertEqual(page.memory, bytes((1, 0, 0, 0, 0, 0, 0, 0)))


if __name__ == '__main__':
    unittest.main()
