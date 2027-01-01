"""Synthetic tests of the outside panel that takes RGB565 as byte pairs."""
import unittest

from msm5xxx_emulator.detection.devices.display.bytepair_window import find_bytepair_window
from msm5xxx_emulator.devices.display.bytepair_window import BytePairWindow
from thumb_image import ThumbImage

PORT = 0x02800000


def fixture(commands=(0xF4, 8, 0xF5, 0, 0xF6, 103, 0xF7, 63, 0xF9), data='b970b970', copies=1):
    image = ThumbImage(0x400)
    for copy in range(copies):
        # r7 = 0x02800000; every command byte goes to [r7], pixels to [r7, #2]
        body = ''.join(f'{value:02x}203870' for value in commands)
        image.code(0x100 + copy * 0x100, '80b50527ff05' + body + data + '80bd')
    return bytes(image)


class BytePairWindowTests(unittest.TestCase):
    def test_detects_port_and_window(self):
        for copies in (1, 2):
            self.assertEqual(find_bytepair_window(fixture(copies=copies)), (PORT, 96, 64, 8))

    def test_rejects_open_evidence(self):
        for image in (b'', fixture(commands=(0xF4, 8, 0xF5, 0, 0xF6, 103, 0xF7, 63, 0xFA)), fixture(data='39703970'),
                      fixture(commands=(0xF4, 8, 0xF5, 0, 0xF6, 9, 0xF7, 63, 0xF9)), fixture()[:0x120]):
            self.assertIsNone(find_bytepair_window(image))

    def test_ignores_data_before_the_ram_write_command(self):
        panel = BytePairWindow(PORT, 96, 64, 8)
        # An index-register controller on the same port: index pair, then a value or pixels.
        for index, data in ((0x16, b'\x67\x08'), (0x22, b'\xff' * (96 * 64 * 2))):
            panel.write(PORT, 1, 0)
            panel.write(PORT, 1, index)
            for value in data:
                panel.write(PORT + 2, 1, value)
        panel.flush()
        self.assertEqual((panel.committed, panel.sequence, any(panel.frame)), (False, 0, False))

    def test_pixels_window_and_power(self):
        panel = BytePairWindow(PORT, 96, 64, 8)
        def command(*values):
            for value in values:
                panel.write(PORT, 1, value)
        def pixels(*values):
            for value in values:
                panel.write(PORT + 2, 1, value >> 8)
                panel.write(PORT + 2, 1, value & 0xFF)
        self.assertTrue(panel.owns(PORT) and panel.owns(PORT + 2) and not panel.owns(PORT + 1))
        command(0xAF, 0xF4, 9, 0xF5, 2, 0xF6, 10, 0xF7, 3, 0xF9)
        self.assertTrue(panel.enabled)
        pixels(0xF800, 0x07E0, 0x001F)
        self.assertFalse(panel.committed)
        pixels(0xFFFF)
        self.assertEqual((panel.committed, panel.sequence), (True, 1))
        def pixel(x, y):
            at = (y * 96 + x) * 3
            return panel.frame[at:at + 3]
        self.assertEqual([pixel(1, 2), pixel(2, 2), pixel(1, 3), pixel(2, 3), pixel(3, 2)],
                         [b'\xff\0\0', b'\0\xff\0', b'\0\0\xff', b'\xff' * 3, b'\0' * 3])
        # A partial window is published by the next command; pixels outside the glass are dropped.
        command(0xF4, 0, 0xF9)
        pixels(0xFFFF)
        command(0xF4, 8, 0xF9)
        self.assertEqual(panel.sequence, 1)
        pixels(0xFFFF)
        panel.flush()
        self.assertEqual((pixel(0, 2), panel.sequence), (b'\xff' * 3, 2))
        command(0xAC)
        self.assertFalse(panel.enabled)


if __name__ == '__main__':
    unittest.main()
