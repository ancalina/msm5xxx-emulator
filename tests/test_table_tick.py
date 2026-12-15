"""The 0xC80 tick route is resolved from rows, dispatcher and wrapper code."""
import struct
import unittest
from types import SimpleNamespace
from unittest import mock

from msm5xxx_emulator.detection.devices.rex import table_tick

RAM, MASKS, COPY = 0x01000000, 0x01000100, 0x8000
DISPATCH, SETUP, CALLBACK, REGISTER, WRAPPER, WALKER, HELPER = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000, 0x7000


def branch(at, target):
    return 0xEA000000 | (target - at - 8) >> 2 & 0xFFFFFF


def fixture(banks=2, index=30, veneer=False):
    image = bytearray(0xA000)
    def half(at, *values):
        struct.pack_into(f"<{len(values)}H", image, at, *values)
    def call(at, target):
        offset = target - at - 4
        half(at, 0xF000 | offset >> 12 & 0x7FF, 0xF800 | offset >> 1 & 0x7FF)
    def literal(at, register, pool, value):
        half(at, 0x4800 | register << 8 | (pool - ((at + 4) & ~3)) // 4)
        struct.pack_into("<I", image, pool, value)
    vector = 0x80 if veneer else RAM
    struct.pack_into("<I", image, 0x18, branch(0x18, vector))
    if veneer:
        struct.pack_into("<I", image, 0x80, branch(0x80, RAM))
    table = MASKS + 4 * (banks + 1)
    row = COPY + table + index * 28 - RAM
    struct.pack_into("<7I", image, row, 0x03000C80, 0x03000C94, 0x200, MASKS, MASKS + 2 * (banks + 1), 0x901, 0)
    struct.pack_into("<I", image, COPY, branch(RAM, WRAPPER))
    half(DISPATCH, 0xB5F0)
    literal(DISPATCH + 2, 2, DISPATCH + 0x40, MASKS)
    literal(DISPATCH + 4, 1, DISPATCH + 0x44, 0x03000C80)
    half(DISPATCH + 6, 0x8008)
    literal(DISPATCH + 8, 1, DISPATCH + 0x44, 0x03000C80)
    half(DISPATCH + 10, 0x8088)
    if banks == 3:
        literal(DISPATCH + 0x0C, 2, DISPATCH + 0x44, 0x03000C80)
        half(DISPATCH + 0x0E, 0x3220, 0x8A12)
    half(DISPATCH + 0x20, 0xBCF0, 0xBC08, 0x4718)
    literal(SETUP, 1, SETUP + 0x20, DISPATCH | 1)
    half(SETUP + 2, 0x2000)
    literal(REGISTER, 1, REGISTER + 0x20, CALLBACK | 1)
    half(REGISTER + 2, 0x2000 | index)
    call(REGISTER + 4, HELPER)
    half(CALLBACK, 0xB580, 0x2005)
    call(CALLBACK + 4, WALKER)
    struct.pack_into("<4I", image, WRAPPER, 0xE24EE004, 0xE92D540F, 0xE14F0000, 0xE92D0001)
    struct.pack_into("<I", image, WRAPPER + 0x28, 0xE59F3010)
    struct.pack_into("<I", image, WRAPPER + 0x40, RAM + 0x2000)
    return image


class TableTickTest(unittest.TestCase):
    def find(self, image, overlays=()):
        copy = SimpleNamespace(source=COPY, target=RAM, source_address=lambda address, size: COPY + address - RAM)
        walker = lambda source, target: target if target == WALKER else None
        with mock.patch.object(table_tick, "reset_linked_copy", return_value=copy), \
                mock.patch("msm5xxx_emulator.detection.devices.rex.rules._legacy_rex_timer_target", walker):
            return table_tick.find_table_tick(bytes(image), ram_base=RAM, ram_size=0x100000, flash_size=0x10000, overlays=overlays)

    def test_two_bank_route(self):
        self.assertEqual(self.find(fixture()), (0x03000C80, 0x03000C94, 0x200, 5_000_000, RAM, WRAPPER, RAM + 0x2000, DISPATCH, 0x26,
                                                MASKS + 12 + 30 * 28 + 0x14, CALLBACK))

    def test_three_banks_behind_a_boot_vector(self):
        route = self.find(fixture(banks=3, index=43, veneer=True))
        self.assertEqual((route[4], route[9], route[11:]), (RAM, MASKS + 16 + 43 * 28 + 0x14, (3,)))

    def test_dispatcher_copy_is_chosen_by_its_code(self):
        image = fixture()
        struct.pack_into("<I", image, SETUP + 0x20, 0x03800101)
        loader = SimpleNamespace(source=0x100, target=0x03800000, size=0x200)
        program = SimpleNamespace(source=DISPATCH - 0x100, target=0x03800000, size=0x400)
        self.assertEqual(self.find(image, (loader, program))[7], 0x03800100)
        self.assertIsNone(self.find(image, (loader,)))

    def test_open_links_are_rejected(self):
        row = COPY + MASKS + 12 + 30 * 28 - RAM
        for name, offset, value in (("enable register", row + 4, 0x03000C98), ("installed callback", row + 24, 1), ("bank count", row + 16, MASKS + 10),
                                    ("no acknowledge", DISPATCH + 4, 0x80104900), ("wrapper", WRAPPER + 4, 0xE92D500F), ("slot", WRAPPER + 0x40, 0x03000000),
                                    ("callback", CALLBACK + 4, 0), ("setup", SETUP + 0x20, 0x1101)):
            image = fixture()
            struct.pack_into("<I", image, offset, value)
            self.assertIsNone(self.find(image), name)
        for length in (0, 0x20, DISPATCH + 0x22, WRAPPER + 0x2C, row + 20):
            self.assertIsNone(self.find(fixture()[:length]), length)


if __name__ == "__main__":
    unittest.main()
