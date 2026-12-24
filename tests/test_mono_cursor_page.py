"""128 by 80 monochrome panel positioned by two packed cursor commands."""
import struct
import unittest

from msm5xxx_emulator.detection.registry import device_domain
from msm5xxx_emulator.devices.display.b0_page import CursorMonoPage
from test_legacy_keypad import branch

writer = device_domain('display.mono_cursor_writer')
ROWS, CURSOR, PORTS, FLUSH = 0x100, 0x200, 0x300, 0x400


def fixture():
    image = bytearray(0x600)
    struct.pack_into('<H', image, ROWS, 0xB580)
    struct.pack_into('<2H', image, ROWS + 16, 0x2900 | 10, 0xD21A)
    for row in range(9):
        struct.pack_into('<H', image, ROWS + 38 + 4 * row, 0x2700 | 8 * (9 - row))
    struct.pack_into('<H', image, CURSOR, 0xB580)
    body = CURSOR + 2
    image[body:body + len(writer._CURSOR)] = writer._CURSOR
    branch(image, body + len(writer._CURSOR), PORTS)
    struct.pack_into('<H', image, body + len(writer._CURSOR) + 4, 0x1C38)
    branch(image, body + len(writer._CURSOR) + 6, PORTS)
    struct.pack_into('<H', image, body + len(writer._CURSOR) + 10, 0xBD80)
    image[PORTS:PORTS + 24] = writer._COMMAND + writer._DATA
    struct.pack_into('<3H', image, FLUSH, 0xB5F0, 0x2800 | 10, 0x2800 | 128)
    branch(image, FLUSH + 6, ROWS)
    branch(image, FLUSH + 10, CURSOR)
    branch(image, FLUSH + 14, PORTS + 12)
    struct.pack_into('<H', image, FLUSH + 18, 0xBDF0)
    return image


class CursorWriterTests(unittest.TestCase):
    def test_closed_writer_and_each_missing_link(self):
        self.assertTrue(writer.has_mono_cursor_writer(bytes(fixture())))
        for at in (ROWS + 16, ROWS + 38 + 16, CURSOR + 4, PORTS + 4, PORTS + 20, FLUSH + 2, FLUSH + 4, FLUSH + 16):
            image = fixture()
            image[at] ^= 1
            with self.subTest(at=hex(at)):
                self.assertFalse(writer.has_mono_cursor_writer(bytes(image)))
        for size in (0, ROWS + 20, CURSOR + 0x20, PORTS + 10, FLUSH + 8):
            self.assertFalse(writer.has_mono_cursor_writer(bytes(fixture()[:size])))


class CursorPanelTests(unittest.TestCase):
    def fill(self, panel, value=0):
        frame = None
        for page in range(10):
            for column in range(128):
                if column % 64 == 0:
                    panel.write(0x02000000, 1, 0xA0 | page << 1 | column >> 6)
                    panel.write(0x02000000, 1, 0xC0)
                handled, frame = panel.write(0x02000002, 1, value)
                self.assertTrue(handled)
                if (page, column) != (9, 127):
                    self.assertIsNone(frame)
        return frame

    def test_bottom_page_first_and_top_pixel_in_bit_seven(self):
        panel = CursorMonoPage()
        self.assertEqual(self.fill(panel), b'\xff' * (128 * 80 * 3))
        for command in (0xA0 | 9 << 1 | 1, 0xC0 | 6):  # top row of the glass, column 70
            panel.write(0x02000000, 1, command)
        _, frame = panel.write(0x02000002, 1, 0x81)
        dark = {(at // 3 % 128, at // 3 // 128) for at in range(0, len(frame), 3) if not frame[at]}
        self.assertEqual(dark, {(70, 0), (70, 7)})

    def test_setup_commands_and_overrun_change_nothing(self):
        panel = CursorMonoPage()
        before = self.fill(panel)
        for command in (0x03, 0x13, 0x78, 0x0C):
            self.assertEqual(panel.write(0x02000000, 1, command), (True, None))
        self.assertEqual(panel.write(0x02000002, 1, 0xFF), (True, None))  # column is past the last one
        self.assertEqual(bytes(panel.rgb), before)
        self.assertEqual(panel.write(0x02000004, 1, 0), (False, None))
        self.assertEqual(panel.write(0x02000002, 2, 0), (False, None))


if __name__ == '__main__':
    unittest.main()
