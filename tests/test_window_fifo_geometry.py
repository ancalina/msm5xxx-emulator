"""Synthetic initialized-window geometry and FIFO-clear ownership checks."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.window_fifo import find_window_fifo_geometry
from msm5xxx_emulator.detection.devices.display.configuration import bind_geometry


def fixture():
    words = (0xb5b0, 0x2705, 0x05ff, 0x2400,
             0x2040, 0x8038, 0x803c, 0x2042, 0x8038, 0x803c,
             0x257f, 0x803d, 0x2043, 0x8038, 0x803c, 0x207f, 0x8038,
             0x2205, 0x05d2, 0x2000, 0x8094, 0x3001, 0x2301,
             0x039b, 0x4298, 0xd3f9, 0xbdb0)
    return bytes(0x100) + struct.pack('<' + 'H' * len(words), *words)


class WindowFifoGeometryTests(unittest.TestCase):
    def test_bounds_clear_bus_and_existing_geometry(self):
        image = fixture()
        self.assertEqual(find_window_fifo_geometry(image), (128, 128))
        config = SimpleNamespace(load_address=0, image_kind='firmware',
                                 display_geometry_source='auto-default', width=176, height=220)
        bind_geometry(config, image)
        self.assertEqual((config.width, config.height), (128, 128))
        self.assertEqual(config.display_geometry_source, 'source-window-fifo-clear')
        config.display_geometry_source = 'override'
        config.width, config.height = 96, 64
        bind_geometry(config, image)
        self.assertEqual((config.width, config.height), (96, 64))
        for word in (1, 2, 3, 7, 10, 12, 15, 17, 18, 20, 23, 25):
            with self.subTest(word=word):
                bad = bytearray(image)
                bad[0x100 + word * 2] ^= 1
                self.assertIsNone(find_window_fifo_geometry(bytes(bad)))
        self.assertIsNone(find_window_fifo_geometry(image + fixture()))
