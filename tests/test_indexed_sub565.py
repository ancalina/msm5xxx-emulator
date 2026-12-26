"""Synthetic tests of the second RGB565 panel behind an indexed byte port."""
import struct
from threading import RLock
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.display.block import machine_properties
from msm5xxx_emulator.detection.devices.display.indexed_sub565 import find_indexed_sub565_port
from msm5xxx_emulator.devices.display.controller import DisplayControllerMixin
from msm5xxx_emulator.devices.display.indexed_sub565 import IndexedSub565

PORT = 0x02A00000


def writer(port_word=0xE3A0662A, width=96):
    """mov r6,#port; index 0x21; data 0,0; then the pixel loop. r5 is zero."""
    def store(source, offset=0):
        return 0xE5C60000 | source << 12 | offset
    words = [port_word, store(5), 0xE3A01021, store(1), store(5, 0x80), store(5, 0x80),
             0xE3A02022, store(5), store(2), 0xE1A03420, store(3, 0x80), store(0, 0x80),
             0xE3570000 | width, 0xE3580040]
    return struct.pack("<32I", *words, *([0xE1A00000] * (32 - len(words))))


class IndexedSub565Tests(unittest.TestCase):
    def test_detects_one_proven_port(self):
        image = b"\0" * 64 + writer() + b"\0" * 64
        self.assertEqual(find_indexed_sub565_port(image), PORT)
        self.assertEqual(machine_properties(image, None), ["sub-lcd=2a00000"])
        self.assertEqual(find_indexed_sub565_port(image + writer()), PORT)

    def test_rejects_other_shapes(self):
        for image in (b"", writer()[:-4], writer(width=95), writer(0xE3A06630), writer() + writer(0xE3A0662B)):
            with self.subTest(size=len(image)):
                self.assertIsNone(find_indexed_sub565_port(image))
        self.assertEqual(machine_properties(b"", None), [])

    def test_runtime_main_geometry_preserves_the_indexed_secondary(self):
        from test_lcd_geometry import LCDGeometryTests
        from msm5xxx_emulator.devices.display.source_plan import apply_source_plan

        decoder = LCDGeometryTests()._blank_emulator(False)
        decoder.config.displays = []
        decoder._lcd_secondary_panel = IndexedSub565(PORT)
        apply_source_plan(decoder, SimpleNamespace(capabilities=()))
        main, outer = decoder.config.displays
        self.assertEqual((main.width, main.height), (176, 220))
        self.assertEqual((outer.width, outer.height, outer.command_port, outer.data_port),
                         (96, 64, PORT, PORT + 0x80))
        decoder._set_display_geometry(128, 160, source='runtime:gram')
        main, updated = decoder.config.displays
        self.assertEqual((main.width, main.height), (128, 160))
        self.assertIs(updated, outer)

    def test_window_pixels_and_power(self):
        panel = IndexedSub565(PORT)

        def register(index, value):
            for address, byte in ((0, 0), (0, index), (0x80, value >> 8), (0x80, value & 0xFF)):
                panel.write(PORT + address, 1, byte)
        self.assertTrue(panel.owns(PORT) and panel.owns(PORT + 0x80))
        self.assertFalse(panel.owns(PORT + 1))
        register(0x07, 3)
        self.assertTrue(panel.enabled)
        register(0x16, 11 << 8 | 10)
        register(0x17, 21 << 8 | 20)
        register(0x21, 20 << 8 | 10)
        for address, byte in ((0, 0), (0, 0x22)):
            panel.write(PORT + address, 1, byte)
        for value in (0xF800, 0x07E0, 0x001F, 0xFFFF):
            self.assertFalse(panel.committed)
            panel.write(PORT + 0x80, 1, value >> 8)
            panel.write(PORT + 0x80, 1, value & 0xFF)
        self.assertEqual((panel.committed, panel.sequence), (True, 1))
        owner = SimpleNamespace(_lcd_secondary_panel=panel, _display_lock=RLock())
        snapshot = DisplayControllerMixin.secondary_display_snapshot(owner)
        self.assertEqual((snapshot["width"], snapshot["height"], snapshot["enabled"]), (96, 64, True))

        def pixel(x, y):
            at = (y * 96 + x) * 3
            return snapshot["frame"][at:at + 3]
        self.assertEqual([pixel(10, 20), pixel(11, 20), pixel(10, 21), pixel(11, 21), pixel(12, 20)],
                         [b"\xff\0\0", b"\0\xff\0", b"\0\0\xff", b"\xff" * 3, b"\0\0\0"])
        register(0x07, 0)
        self.assertFalse(panel.enabled)
        # A cursor outside the panel must not write.
        register(0x21, 0xFFFF)
        for byte in (0, 0x22):
            panel.write(PORT, 1, byte)
        panel.write(PORT + 0x80, 1, 0xFF)
        panel.write(PORT + 0x80, 1, 0xFF)
        panel.flush()
        self.assertEqual(panel.frame, snapshot["frame"])


if __name__ == "__main__":
    unittest.main()
