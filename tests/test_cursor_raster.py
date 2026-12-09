"""Synthetic cursor raster source and two pixel formats."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.display.cursor_raster import find_cursor_raster
from msm5xxx_emulator.devices.display.cursor_raster import CursorRaster


class CursorRasterTests(unittest.TestCase):
    def test_packed_two_pixel_rows(self):
        panel = CursorRaster(2, 2)
        for y in (0, 1):
            for address, value in ((0x02000000, 3), (0x02000002, 0),
                                   (0x02000000, 5), (0x02000002, y),
                                   (0x02000000, 0x0b)):
                panel.write(address, 2, value)
            for value in (0xf0, 0x00, 0x0f):
                panel.write(0x02000002, 2, value)
        _, frame = panel.write(0x02000000, 2, 3)
        self.assertEqual(frame, bytes.fromhex('ff00000000ff' * 2))
        for address, value in ((0x02000002, 0), (0x02000000, 5),
                               (0x02000002, 0), (0x02000000, 0x0b)):
            panel.write(address, 2, value)
        for value in (0xf0, 0x00, 0x0f):
            panel.write(0x02000002, 2, value)
        _, frame = panel.write(0x02000000, 2, 3)
        self.assertIsNone(frame)

    def test_source_loops_and_formats(self):
        words = [0xb5f0, 0x2401, 0x0664, 0x2700]
        row = len(words)
        words.extend((0x2003, 0x8020, 0x2000, 0x8060,
                      0x2005, 0x8020, 0x8067, 0x200b, 0x8020, 0x2500))
        col = len(words)
        words.extend((0x7831, 0x2900, 0, 0x220f, 0x8062, 0,
                      0x2200, 0x8062, 0x22f0, 0x8062))
        words[col + 2] = 0xd000 | ((col + 6 - (col + 2) - 2) & 255)
        words[col + 5] = 0xe000 | ((col + 10 - (col + 5) - 2) & 0x7ff)
        words.extend((0x3501, 0x2d60))
        words.append(0xdb00 | ((col - len(words) - 2) & 255))
        words.extend((0x3701, 0x2f50))
        words.append(0xdb00 | ((row - len(words) - 2) & 255))
        words.append(0xbdf0)
        image = bytearray(struct.pack('<%dH' % len(words), *words))
        image.extend(bytes(0x108 - len(image)))
        delta = -0x104
        struct.pack_into('<2H', image, 0x100, 0xf000 | ((delta >> 12) & 0x7ff),
                         0xf800 | ((delta >> 1) & 0x7ff))
        result = find_cursor_raster(bytes(image))
        self.assertEqual((result['width'], result['height']), (96, 80))
        words[col + 9] = 0x46c0
        struct.pack_into('<H', image, (col + 9) * 2, words[col + 9])
        self.assertIsNone(find_cursor_raster(bytes(image)))
        panel = CursorRaster(2, 2)
        def row_write(y, pixels):
            frame = None
            for address, value in ((0x02000000, 3), (0x02000002, 0),
                                   (0x02000000, 5), (0x02000002, y),
                                   (0x02000000, 0x0b)):
                _, result = panel.write(address, 2, value)
                frame = result or frame
            for value in pixels:
                panel.write(0x02000002, 2, value)
            return frame
        row_write(0, (0xf00, 0x00f))
        row_write(1, (0xf00, 0x00f))
        frame = row_write(0, (0, 0xff00, 0, 0x00ff))
        self.assertEqual(frame[:6], bytes.fromhex('ff00000000ff'))
        frame = row_write(1, (0xff, 0, 0, 0x00ff))
        self.assertEqual(frame[:6], bytes.fromhex('00ff000000ff'))


if __name__ == '__main__':
    unittest.main()
