"""Synthetic tests of the second panel that takes two gray pixels per byte."""
import struct
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.display.block import machine_properties
from msm5xxx_emulator.detection.devices.display.gray_pair_window import find_gray_pair_window
from msm5xxx_emulator.devices.display.gray_pair_window import GrayPairWindow

PORT = 0x02A00000
COMMAND, REGISTER, SEND, VALUE, DELAY = 0x100, 0x120, 0x200, 0x210, 0x220


def driver(pixels=79, columns=39, rows=63, port=0x15, distance=0x10):
    image = bytearray(0x600)

    def put(at, *parts):
        for part in parts:
            if isinstance(part, int):
                delta = part - at - 4
                part = struct.pack("<2H", 0xF000 | delta >> 12 & 0x7FF, 0xF800 | delta >> 1 & 0x7FF)
            image[at:at + len(part)] = part
            at += len(part)

    def load(register, value):
        return bytes((value, 0x20 | register))
    put(COMMAND, b"\x00\xb5", SEND, b"\x08\xbc\x18\x47")
    put(REGISTER, b"\x80\xb5\x0f\x1c", SEND, b"\x7d\x20\xc0\x00", DELAY, b"\x38\x1c", VALUE)
    for at, target in ((SEND, 0x03801215), (VALUE, 0x03801225), (DELAY, 0x03801301)):
        put(at, bytes.fromhex("7847c04600c09fe51cff2fe1"), struct.pack("<I", target))
    put(0x300, load(0, 0x30), COMMAND, load(0, 0), VALUE, load(0, pixels), VALUE,
        load(0, 0x32), COMMAND, load(0, 0), VALUE, load(0, rows), VALUE)
    put(0x400, load(1, 0), load(0, 0x34), REGISTER, load(1, columns), load(0, 0x35), REGISTER,
        load(1, 0), load(0, 0x36), REGISTER, load(1, rows), load(0, 0x37), REGISTER, load(0, 8), COMMAND)
    put(0x500, load(1, port), bytes.fromhex("490508707047"))
    put(0x500 + distance, load(1, port), bytes.fromhex("490548807047"))
    return bytes(image)


class GrayPairWindowTests(unittest.TestCase):
    def test_reads_port_and_size_from_the_driver(self):
        self.assertEqual(find_gray_pair_window(driver()), (PORT, 80, 64))
        self.assertEqual(find_gray_pair_window(driver(95, 47, 47, 0x16)), (0x02C00000, 96, 48))
        self.assertEqual(machine_properties(driver(), None), ["sub-lcd=2a00000"])

    def test_rejects_other_shapes(self):
        image = driver()
        cases = {
            "empty": b"", "truncated": image[:0x505],
            "one pixel per byte": driver(39), "other data store": driver(distance=0x14),
            "port outside the bus": driver(port=0x0F),
            "two ports": image + driver(port=0x16)[0x500:0x540],
        }
        broken = bytearray(image)
        broken[SEND] ^= 1
        cases["no veneer"] = bytes(broken)
        arm = bytearray(image)
        arm[SEND + 12] &= 0xfe
        cases["wrong command state"] = bytes(arm)
        for name, case in cases.items():
            with self.subTest(name):
                self.assertIsNone(find_gray_pair_window(case))

    def test_secondary_port_and_frame_are_independent(self):
        from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
        from test_lcd_geometry import LCDGeometryTests

        decoder = LCDGeometryTests()._routing_emulator()
        decoder.config.displays = []
        decoder._lcd_secondary_panel = GrayPairWindow(*find_gray_pair_window(driver()))
        apply_source_plan(decoder, SimpleNamespace(capabilities=()))
        main, outer = decoder.config.displays
        self.assertEqual((main.width, main.height), (128, 128))
        self.assertEqual((outer.controller, outer.width, outer.height, outer.command_port, outer.data_port),
                         ("gray-pair-window", 80, 64, PORT, PORT + 2))
        before = decoder.display_snapshot()
        decoder._lcd_write(None, 0, outer.command_port, 1, 8, None)
        decoder._lcd_write(None, 0, outer.data_port, 2, 0xF1, None)
        decoder._lcd_write(None, 0, outer.command_port, 1, 2, None)
        self.assertEqual(decoder.secondary_display_snapshot()["frame"][:6], bytes((17,) * 3 + (255,) * 3))
        self.assertEqual(decoder.display_snapshot(), before)

    def test_window_pixels_and_power(self):
        panel = GrayPairWindow(PORT, 80, 64)

        def send(index, *values):
            panel.write(PORT, 1, index)
            for value in values:
                panel.write(PORT + 2, 2, value)
        self.assertTrue(panel.owns(PORT) and panel.owns(PORT + 2))
        self.assertFalse(panel.owns(PORT + 4))
        for index, value in zip(range(0x34, 0x38), (1, 2, 10, 11)):
            send(index, value)
        send(8, 0xF0, 0x21, 0x43)
        self.assertFalse(panel.committed)
        send(8, 0xF0, 0x21, 0x43, 0x65)
        self.assertTrue(panel.committed)

        def levels(x, y):
            at = (y * 80 + x) * 3
            return [panel.frame[at + step * 3] // 17 for step in range(4)]
        self.assertEqual((levels(2, 10), levels(2, 11)), ([0, 15, 1, 2], [3, 4, 5, 6]))
        send(0x02, 1)
        self.assertTrue(panel.enabled)
        send(0x14, 1)
        self.assertFalse(panel.enabled)
        # Bytes outside the panel are dropped.
        frame = panel.frame
        send(0x34, 200)
        send(0x35, 201)
        send(8, 0xFF, 0xFF)
        panel.flush()
        self.assertEqual(panel.frame, frame)


if __name__ == "__main__":
    unittest.main()
