"""Synthetic writers and pixels of the byte-wide 75/15/5C window panel."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.display.format_window import find_format_window
from msm5xxx_emulator.devices.display.format_window import FormatWindow


def bl(at, target):
    offset = target - at - 4 >> 1
    return struct.pack('<2H', 0xF000 | offset >> 11 & 0x7FF, 0xF800 | offset & 0x7FF)


def fixture(width=96, height=120, origin=2, pixel_format=0x28, last_origin=None, port=0x02000002):
    image = bytearray(0x1000)
    window, mode, start, pixels = 0x200, 0x300, 0x400, 0x500
    code = bytes.fromhex('f0b50e1c051c884203dd0320f0bc08bc18479a4201dd0420f8e7')
    code += bytes((origin, 0x32)) + bytes.fromhex('17043f0c') + bytes((origin if last_origin is None else last_origin, 0x33))
    code += bytes.fromhex('1c04240c00f000f80c4b0121d9707521012252061170957096701521117097703912917094702112 9170'.replace(' ', ''))
    image[window:window + len(code)] = code
    code = bytes.fromhex('80b5071c00f000f8084a0121d170bc2101235b0619709f70')
    image[mode:mode + len(code)] = code
    code = bytes.fromhex('00208870') + bytes((width - 1, 0x23, 0, 0x22, height - 1, 0x21))
    code += bl(start + 10, window) + bytes((pixel_format, 0x20)) + bl(start + 16, mode)
    image[start:start + len(code)] = code
    image[pixels - 0x20:pixels - 0x1E] = b'\x10\x4f'
    struct.pack_into('<I', image, (pixels - 0x20 + 4 & ~3) + 0x40, port)
    code = bytes.fromhex('5c203070002061780130398021783980e278e11d15313a80a2783a80')
    image[pixels:pixels + len(code)] = code
    return bytes(image)


class FormatWindowTests(unittest.TestCase):
    def test_detector(self):
        panel = find_format_window(fixture())
        self.assertEqual({key: panel[key] for key in ('width', 'height', 'port', 'x_origin')},
                         {'width': 96, 'height': 120, 'port': 0x02000000, 'x_origin': 2})
        for image in (fixture(pixel_format=0x18), fixture(last_origin=3), fixture(port=0x02000006), fixture(width=32),
                      fixture()[:0x480], b'', None):
            self.assertIsNone(find_format_window(image))

    def test_pixels(self):
        panel = FormatWindow(4, 3, 0x02000000, 2)
        def send(command, *values, size=1):
            frame = panel.write(0x02000000, 1, command)[1]
            for value in values:
                frame = panel.write(0x02000002, size, value)[1] or frame
            return frame
        # Pixels before a format is selected are dropped.
        send(0x75, 1, 2); send(0x15, 3, 0, 4, 0)
        self.assertIsNone(send(0x5C, *range(8)))
        send(0xBC, 0x28)
        frame = send(0x5C, 0xF8, 0x00, 0x07, 0xE0, 0x00, 0x1F, 0xFF, 0xFF, size=2)
        row = lambda y: frame[y * 12:y * 12 + 12]
        self.assertEqual(row(0), bytes(12))
        self.assertEqual(row(1), bytes(3) + b'\xff\0\0' + b'\0\xff\0' + bytes(3))
        self.assertEqual(row(2), bytes(3) + b'\0\0\xff' + b'\xff\xff\xff' + bytes(3))
        # A part of a window is published by the next command.
        self.assertIsNone(send(0x5C, 0xFF, 0xFF))
        self.assertEqual(send(0x75)[15:18], b'\xff\xff\xff')
        # Outside the panel nothing is stored; foreign addresses are not consumed.
        send(0x75, 0, 3); self.assertIsNone(send(0x5C, 1, 2))
        self.assertEqual(panel.write(0x02000004, 1, 0), (False, None))


if __name__ == '__main__':
    unittest.main()
