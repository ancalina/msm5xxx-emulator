"""Stacked x8-pair Intel flash after the primary NOR, with its SRAM die."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.storage.stacked_part import find_stacked_intel_part

RECORD, PROGRAM, ERASE, LOOP = 0x1000, 0x2000, 0x3000, 0x4000


def fixture(count=95, usable=0x810000, ids=(0xB0, 0xB6), loop_end=(7, 21), step="movs"):
    image = bytearray(0x8000)
    def half(at, *values):
        struct.pack_into(f"<{len(values)}H", image, at, *values)
    def call(at, target):
        offset = target - at - 4
        half(at, 0xF000 | offset >> 12 & 0x7FF, 0xF800 | offset >> 1 & 0x7FF)
    struct.pack_into(f"<2I{count}I", image, RECORD, 0x100, count, *(0x10000,) * count)
    info = RECORD + 8 + count * 4
    struct.pack_into("<2H4I6I", image, info, *ids, 0, 1, usable, count * 0x10000,
                     0x101, PROGRAM | 1, 0x301, 0x401, 0x501, 0x601)
    half(PROGRAM, 0xB5F0, 0x2140, 0x8031, 0x2770, 0x8037)
    # erase(word): 20h, D0h, 70h at the block, then poll status bit 15.
    half(ERASE, 0xB5F0)
    half(ERASE + 0x1E, 0x2020, 0x8038, 0x20D0, 0x8038, 0x2070, 0x8038, 0x2600, 0x2101, 0x4800, 0xE001, 0x7001, 0x7006, 0x883A, 0x0C12, 0xD3FA)
    # for (a = usable; a < end; a += 64 KiB) erase(a >> 1)
    first = usable >> 16
    if step == "movs":
        half(LOOP, 0x2400 | first, 0x0424, 0x2501, 0x042D, 0x0860)
        call(LOOP + 10, ERASE)
        half(LOOP + 14, 0x1964, 0x2300 | loop_end[0], 0x001B | loop_end[1] << 6, 0x429C, 0xD3F7)
    else:
        half(LOOP, 0x2400 | first, 0x4E00, 0x0424, 0x3601, 0x0860)
        struct.pack_into("<I", image, LOOP + 4, 0xFFFF)
        half(LOOP + 2, 0x4E00 | ((LOOP + 4 - ((LOOP + 2 + 4) & ~3)) // 4))
        struct.pack_into("<I", image, (LOOP + 2 + 4) & ~3, 0xFFFF)
        call(LOOP + 10, ERASE)
        half(LOOP + 14, 0x19A4, 0x2300 | loop_end[0], 0x001B | loop_end[1] << 6, 0x429C, 0xD3F7)
    return image


class StackedPartTest(unittest.TestCase):
    def test_flash_and_sram_split_the_window(self):
        self.assertIsNone(find_stacked_intel_part(bytes(fixture()), 0x8000, 0x1000000), "die must follow the primary NOR")
        image = bytes(fixture())
        self.assertEqual(find_stacked_intel_part(image.ljust(0x800000, b"\xff"), 0x800000, 0x1000000),
                         (0x800000, 0x600000, 0xB0, 0xB6, 0xE00000, 0x200000))

    def test_open_links_are_rejected(self):
        def find(image):
            return find_stacked_intel_part(bytes(image).ljust(0x800000, b"\xff"), 0x800000, 0x1000000)
        self.assertIsNone(find(fixture(loop_end=(7, 20))), "loop ends before the record")
        self.assertIsNone(find(fixture(usable=0x800000)), "no boot area before the usable range")
        self.assertIsNone(find(fixture(count=127, usable=0x810000, loop_end=(1, 24))), "no room for SRAM")
        for name, offset, value in (("not Intel program", PROGRAM + 2, 0x2110), ("erase does not poll bit 15", ERASE + 0x38, 0x0A12),
                                    ("two banks", RECORD + 8 + 95 * 4 + 8, 2), ("odd sector", RECORD + 8, 0x8000)):
            image = fixture()
            struct.pack_into("<H" if offset < RECORD + 8 + 95 * 4 else "<I", image, offset, value)
            self.assertIsNone(find(image), name)
        for size in (0, RECORD + 0x20, ERASE + 0x20, LOOP + 8):
            self.assertIsNone(find(fixture()[:size]), size)


if __name__ == "__main__":
    unittest.main()
