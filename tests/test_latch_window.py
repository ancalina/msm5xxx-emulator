"""Synthetic writers and pixels of the 75/15/5C panel behind a select latch."""
import struct
import unittest

import test_lcd_geometry as fixtures
from msm5xxx_emulator.detection.devices.display.latch_window import find_latch_window
from msm5xxx_emulator.devices.display.latch_window import LatchWindow

PORT = 0x02400000


def fixture(width=100, height=90, origin=3, pixel_format=0x22, picture_width=None, data_port=0x90, shift=0x0492):
    """Helpers at 0x100/0x120, the power-on window at 0x200 and the boot picture at 0x300."""
    image = bytearray(0x1000)

    def half(at, *values):
        struct.pack_into(f'<{len(values)}H', image, at, *values)

    def call(at, value, target):
        delta = target - at - 6
        half(at, 0x2000 | value, 0xF000 | delta >> 12 & 0x7FF, 0xF800 | delta >> 1 & 0x7FF)
        return at + 6

    def window(at):
        for command, first, last in ((0x75, 0, height - 1), (0x15, origin, origin + width - 1)):
            at = call(at, command, 0x100)
            for value in (first & 0xFF, first >> 8, last & 0xFF, last >> 8):
                at = call(at, value, 0x120)
        return at
    half(0x100, 0x2100, 0x2290, shift, 0x8011, 0x8090, 0x2001, 0x8010, 0x4770)
    half(0x120, 0x2100 | data_port, 0x0489, 0x8088, 0x4770)
    call(call(window(0x200), 0xBC, 0x100), pixel_format, 0x120)
    at = call(window(0x300), 0x5C, 0x100)
    half(at, 0x4D10, 0x2400, 0x2200, 0x1C38, 0x3701, 0x0040, 0x5A28)
    call(at + 12, 0x28, 0x120)
    half(at + 12, 0x5A28)
    half(at + 18, 0x3201, 0x2A00 | (picture_width or width), 0xDBF6, 0x3401, 0x2C00 | height, 0xDBF2)
    return bytes(image)


def events(command, *values, port=PORT):
    return [(port, 2, 0), (port + 4, 2, command), (port, 2, 1), *((port + 4, 2, value) for value in values)]


class LatchWindowTests(unittest.TestCase):
    def test_detector(self):
        panel = find_latch_window(fixture())
        self.assertEqual({key: panel[key] for key in ('width', 'height', 'port', 'x_origin')},
                         {'width': 100, 'height': 90, 'port': PORT, 'x_origin': 3})

    def test_unproven_writers_are_rejected(self):
        for name, image in (('format', fixture(pixel_format=0x28)), ('picture', fixture(picture_width=99)),
                            ('data port', fixture(data_port=0x91)), ('register', fixture(shift=0x0493)),
                            ('small', fixture(width=32)), ('cut', fixture()[:0x350]), ('odd', b'\0' + fixture()),
                            ('empty', b''), ('missing', None)):
            self.assertIsNone(find_latch_window(image), name)

    def send(self, panel, command, *values):
        frame = None
        for event in events(command, *values):
            frame = panel.write(*event)[1] or frame
        return frame

    def test_pixels(self):
        panel = LatchWindow(4, 3, PORT, 2)
        window = lambda: (self.send(panel, 0x75, 1, 0, 2, 0), self.send(panel, 0x15, 3, 0, 4, 0))
        # Pixels before a format is selected are dropped.
        window()
        self.assertIsNone(self.send(panel, 0x5C, 1, 2, 3, 4))
        self.send(panel, 0xBC, 0x22)
        frame = self.send(panel, 0x5C, 0xF800, 0x07E0, 0x001F, 0xFFFF)
        row = lambda y: frame[y * 12:y * 12 + 12]
        self.assertEqual(row(0), bytes(12))
        self.assertEqual(row(1), bytes(3) + b'\xff\0\0' + b'\0\xff\0' + bytes(3))
        self.assertEqual(row(2), bytes(3) + b'\0\0\xff' + b'\xff\xff\xff' + bytes(3))
        # A part of a window is published by the next command.
        self.assertIsNone(self.send(panel, 0x5C, 0xFFFF))
        self.assertEqual(self.send(panel, 0x75)[15:18], b'\xff\xff\xff')
        # Outside the panel nothing is stored; foreign addresses are not consumed.
        self.send(panel, 0x75, 0, 0, 3, 0)
        self.assertIsNone(self.send(panel, 0x5C, 1, 2))
        self.assertEqual(panel.write(PORT + 2, 2, 0), (False, None))
        self.assertEqual(panel.write(PORT + 4, 1, 0), (True, None))

    def test_collected_pixels_publish_the_same_frames(self):
        helper = fixtures.LCDGeometryTests()
        pair = [helper._routing_emulator(width=128, height=128) for _ in range(2)]
        for device in pair:
            device._lcd_b0_source_page = LatchWindow(128, 128, PORT, 0)
        fast, slow = pair
        slow._lcd_bind_fast_write = lambda *args: None
        writes, bound = events(0xBC, 0x22), 0
        for y0, y1, words in ((0, 15, 2048), (4, 7, 300), (4, 7, 515), (9, 9, 1)):
            writes += events(0x75, y0, 0, y1, 0) + events(0x15, 0, 0, 127, 0)
            writes += events(0x5C, *(word * 40503 & 0xFFFF for word in range(words)))
        for event in [*writes, (PORT + 4, 1, 5), *events(0x75)]:
            for device in pair:
                device._lcd_write(None, 0, *event, None)
            bound += fast._lcd_fast_write is not None
            for name in ('frame_sequence', 'lcd_writes', 'lcd_port_writes'):
                self.assertEqual(getattr(fast, name), getattr(slow, name), name)
        self.assertGreater(bound, 2000)
        self.assertGreater(fast.frame_sequence, 0)
        self.assertEqual(fast._lcd_b0_source_page.rgb, slow._lcd_b0_source_page.rgb)
        self.assertEqual(fast.display_snapshot(), slow.display_snapshot())


if __name__ == '__main__':
    unittest.main()
