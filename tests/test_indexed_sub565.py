"""Synthetic tests of the second RGB565 panel behind an indexed byte port."""
import struct
from threading import RLock
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.display.block import machine_properties
from msm5xxx_emulator.detection.devices.display.indexed_sub565 import find_indexed_sub565, find_indexed_sub565_port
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


def thumb_clear(entry=0, right=0x69, left=0x1A, bottom=0x3B, start=None, cursor=0x21):
    """r2 = 0x2E00000; entry mode, window, cursor at the far corner; then a white pixel loop."""
    def register(index, *data):
        code = [0x7013, 0x2100 | index, 0x7011]  # r3 is zero
        for value in data:
            code += [0x2100 | value, 0x7091]
        return code
    words = [0x4770, 0x2300, 0x2217, 0x0552, 0xB490, *register(0x05, 0, entry), *register(0x16, right, left),
             *register(0x17, bottom, 0), *register(cursor, bottom, right if start is None else start),
             *register(0x22), 0x21FF, 0x7091, 0x7091, 0x3801, 0xD1FB, 0xBC90, 0x4770]
    return struct.pack(f"<{len(words)}H", *words).ljust(256, b"\0")


def halfword_copy(width=0x60, height=0x40, port=0x02000000, data=2):
    """register(r0, r1), index(r0) and pixel(r0) store single bytes as halfwords; then a whole-screen copy."""
    base = [0x2300 | port >> 21, 0x055B]  # r3 = port
    low = 0x8018 | data // 2 << 6
    register = [0x1202, *base, 0x801A, 0x8018, 0x1208, low, 0x0608, 0x0E00, low, 0x4770]
    index = [0x2100, *base, 0x8019, 0x8018, 0x4770]
    pixel = [0x1201, *base, low | 1, 0x0600, 0x0E00, low, 0x4770]
    code = [*register, *index, *pixel]

    def call(target):
        delta = (target - len(code)) * 2 - 4
        code.extend((0xF000 | delta >> 12 & 0x7FF, 0xF800 | delta >> 1 & 0x7FF))
    code += [0xB5F0, 0x2400, 0x0221, 0x2021]
    call(0)
    code.append(0x2022)
    call(len(register))
    code += [0x2700, 0x8828, 0x3502]
    call(len(register) + len(index))
    code += [0x3701, 0x2F00 | width, 0xDBF9, 0x3401, 0x2C00 | height, 0xDBEE, 0xBDF0]
    return struct.pack(f"<{len(code)}H", *code).ljust(256, b"\0")


class IndexedSub565Tests(unittest.TestCase):
    def test_detects_a_copy_through_halfword_stores(self):
        panel = {"port": 0x02000000, "width": 96, "height": 64, "data_offset": 2}
        for image in (halfword_copy(), halfword_copy() * 2):
            self.assertEqual(find_indexed_sub565(image), panel)
            self.assertEqual(machine_properties(image, None), [])
        self.assertEqual(machine_properties(halfword_copy(port=0x02A00000), None), ["sub-lcd=2a00000"])
        for image in (halfword_copy()[:80], halfword_copy(data=4), halfword_copy(port=0x03000000),
                      halfword_copy(width=4), halfword_copy() + halfword_copy(height=0x50)):
            self.assertIsNone(find_indexed_sub565(image))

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
        decoder._lcd_secondary_panel = IndexedSub565(**find_indexed_sub565(thumb_clear()))
        apply_source_plan(decoder, SimpleNamespace(capabilities=()))
        _, outer = decoder.config.displays
        self.assertEqual((outer.width, outer.height, outer.data_port, outer.x_origin),
                         (80, 60, 0x02E00002, 26))

    def test_detects_a_thumb_clear_that_counts_down(self):
        panel = {"port": 0x02E00000, "width": 80, "height": 60, "data_offset": 2, "left": 26, "flipped": True}
        for image in (thumb_clear(), thumb_clear() * 2):
            self.assertEqual(find_indexed_sub565(image), panel)
            self.assertEqual(machine_properties(image, None), ["sub-lcd=2e00000"])
        for image in (thumb_clear(entry=0x30), thumb_clear(start=0x1A), thumb_clear(cursor=0x20), thumb_clear(left=0x69),
                      thumb_clear()[:60], thumb_clear() + thumb_clear(bottom=0x3F)):
            self.assertIsNone(find_indexed_sub565(image))

    def test_flipped_panel_counts_from_the_far_corner(self):
        panel = IndexedSub565(PORT, width=3, height=2, data_offset=2, left=26, flipped=True)

        def register(index, *data):
            for address, byte in ((0, 0), (0, index), *((2, value) for value in data)):
                panel.write(PORT + address, 1, byte)
        register(0x05, 0, 0)
        register(0x16, 28, 26)
        register(0x17, 1, 0)
        register(0x21, 1, 28)
        register(0x22, 0xF8, 0, 0x07, 0xE0, 0, 0x1F, 0, 0, 0, 0, 0xFF, 0xFF)
        self.assertEqual(panel.sequence, 1)
        self.assertEqual(panel.frame, b"\xff\0\0\0\xff\0\0\0\xff" + bytes(6) + b"\xff" * 3)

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
