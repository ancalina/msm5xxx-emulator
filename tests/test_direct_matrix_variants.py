"""Compiler variants of the direct low-nibble keypad: shared literal, counter END, fold pin."""
import struct
import unittest

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.devices.input.fold_switch import find_fold_switch
from msm5xxx_emulator.detection.devices.input.matrix import _thumb_reachable
from msm5xxx_emulator.detection.devices.input.matrix.sideband import DIRECT_MATRIX_TAIL, _samsung_sideband_51_counter

SINK = 0x400


def code(size=0x600):
    image = bytearray(size)
    def half(at, *values):
        struct.pack_into(f"<{len(values)}H", image, at, *values)
    def call(at, target):
        offset = target - at - 4
        half(at, 0xF000 | offset >> 12 & 0x7FF, 0xF800 | offset >> 1 & 0x7FF)
    def branch(at, target, opcode):
        half(at, opcode | ((target - at - 4) // 2 & (0x7FF if opcode == 0xE000 else 0xFF)))
    return image, half, call, branch


class TailTest(unittest.TestCase):
    tail = bytes.fromhex("3548" "0079" "0007" "000f" "0f28" "08d0" "3049" "0623")
    end = bytes.fromhex("085c" "1839" "5843" "4018" "845d")

    def test_shared_literal_add_is_optional(self):
        self.assertIsNotNone(DIRECT_MATRIX_TAIL.match(self.tail + self.end))
        self.assertIsNotNone(DIRECT_MATRIX_TAIL.match(self.tail + bytes.fromhex("6d31") + self.end))

    def test_other_instructions_are_not_absorbed(self):
        for extra in ("6d32", "6d31" "6d31", "0000"):
            self.assertIsNone(DIRECT_MATRIX_TAIL.match(self.tail + bytes.fromhex(extra) + self.end), extra)


def counter_fixture(clear=True, press=True, extra_sink=False):
    image, half, call, branch = code()
    # Released: clear the counter.  Pressed: count up to 5.  Then event 0x51.
    half(0x0E0, 0x2100 if clear else 0x2101, 0x7179)
    half(0x100, 0x7979, 0x2905)
    branch(0x104, 0x10A, 0xDA00)
    half(0x106, 0x3101, 0x7179)
    half(0x10A, 0x2451)
    branch(0x10C, 0x200, 0xE000)
    half(0x200, 0x1C20 if press else 0x1C28)
    call(0x202, SINK)
    half(0x206, 0x20FF)
    call(0x208, SINK)
    if extra_sink:
        half(0x20C, 0x2001)
        call(0x20E, SINK)
    half(0x212, 0x4770)
    return bytes(image)


class CounterEndTest(unittest.TestCase):
    def run_counter(self, image):
        active = _thumb_reachable(image, 0x100, 0x10C)
        inactive = _thumb_reachable(image, 0x0E0, 0x0E4)
        return _samsung_sideband_51_counter(image, active, inactive, 0x10A, 0x200, 0x214, SINK, set(), 0x1F0)

    def test_press_and_release_calls(self):
        self.assertEqual(self.run_counter(counter_fixture()), (0x202, 0x208))

    def test_open_dataflow_is_rejected(self):
        self.assertIsNone(self.run_counter(counter_fixture(clear=False)), "release does not clear the counter")
        self.assertIsNone(self.run_counter(counter_fixture(press=False)), "another register reaches the sink")
        self.assertIsNone(self.run_counter(counter_fixture(extra_sink=True)), "unclassified sink call")


def fold_fixture(opened=0x5F, closed=0x60, port=0x03000670, sink=SINK):
    image, half, call, branch = code()
    entry, literal = 0x100, 0x140
    half(entry, 0xB510, 0x4800 | (literal - ((entry + 2 + 4) & ~3)) // 4, 0x7800, 0x0900)
    branch(entry + 8, entry + 0x0E, 0xD300)
    half(entry + 0x0A, 0x2401)
    branch(entry + 0x0C, entry + 0x10, 0xE000)
    half(entry + 0x0E, 0x2400, 0x1C20, 0x2800)
    branch(entry + 0x14, entry + 0x20, 0xD000)
    half(entry + 0x16, 0x2000 | opened)
    call(entry + 0x18, sink)
    half(entry + 0x1C, 0xBD10)
    half(entry + 0x20, 0x2000 | closed)
    call(entry + 0x22, sink)
    half(entry + 0x26, 0xBD10)
    struct.pack_into("<I", image, literal, port)
    return bytes(image)


class FoldSwitchTest(unittest.TestCase):
    def test_level_follows_the_events(self):
        self.assertEqual(find_fold_switch(fold_fixture(), SINK), BoardStatusInput(0x03000670, 8, 8))

    def test_unproven_contacts_are_rejected(self):
        self.assertIsNone(find_fold_switch(fold_fixture(0x60, 0x5F), SINK), "levels swapped")
        self.assertIsNone(find_fold_switch(fold_fixture(closed=0x5F), SINK), "low level also opens")
        self.assertIsNone(find_fold_switch(fold_fixture(port=0x02000670), SINK), "not a GPIO port")
        self.assertIsNone(find_fold_switch(fold_fixture(), SINK + 2), "events go elsewhere")
        self.assertIsNone(find_fold_switch(fold_fixture()[:0x110], SINK), "truncated")


if __name__ == "__main__":
    unittest.main()
