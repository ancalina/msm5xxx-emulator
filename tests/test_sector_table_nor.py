"""Synthetic closure tests for two NOR chips described by one sector table."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.storage.banked_nor import _device_chips
from msm5xxx_emulator.detection.devices.storage.sector_table_nor import find_sector_table_nor

TABLE, ERASER, STORE = 0x1000, 0x8000, 0x9000
CHIP = 0x100000


def half(*values):
    return struct.pack(f"<{len(values)}H", *values)


def sectors(base, size):
    rows = [(base + at, 0x2000, 0) for at in range(0, 0x10000, 0x2000)]
    rows += [(base + at, 0x10000, 0) for at in range(0x10000, size, 0x10000)]
    return b"".join(struct.pack("<3I", *row) for row in rows)


def firmware(*, chips=2, command=0x30, unlock=0xAA0, erased=(0x1A, 0x1C), called=True):
    image = bytearray(b"\xff" * (2 * CHIP))
    table = b"".join(sectors(at * CHIP, CHIP) for at in range(chips))
    image[TABLE:TABLE + len(table)] = table

    def cycles(last):
        # r1 and r2 hold the unlock addresses, r7 the sector.
        return half(0x25AA, 0x814D, 0x2355, 0x8293, 0x2680, 0x814E, 0x814D, 0x8293, 0x2100 | last, 0x8039)

    # PUSH {r4-r7, lr}; LSLS r7, r0, #1; MOVS r3, #1; LSLS r3, r3, #23; CMP; BHS second.
    first = half(0x2100, 0x2200) + cycles(0x30) + half(0xBDF0)
    code = half(0xB5F0, 0x0047, 0x2301, 0x05DB, 0x429F, 0xD200 | len(first) // 2 - 1) + first
    at = ERASER + len(code)
    pool = ERASER + 0x80
    code += half(0x4900 | (pool - (at + 4 & ~3)) // 4, 0x4A00 | (pool + 4 - (at + 6 & ~3)) // 4)
    code += cycles(command) + half(0xBDF0)
    image[ERASER:ERASER + len(code)] = code
    struct.pack_into("<2I", image, pool, CHIP + unlock, CHIP + 0x540)
    # The store code erases fixed sectors: MOVS r0, #n; LSLS r0, r0, #15; BL.
    for index, number in enumerate(erased):
        site = STORE + index * 8
        delta = (ERASER if called else ERASER + 0x100) - (site + 4) - 4
        image[site:site + 8] = half(0x2000 | number, 0x03C0, 0xF000 | delta >> 12 & 0x7FF, 0xF800 | delta >> 1 & 0x7FF)
    return bytes(image)


class SectorTableNorTests(unittest.TestCase):
    def test_second_chip_keeps_code_below_its_lowest_store(self):
        expected = [(CHIP, CHIP, 0xA0000, 0, 0)]
        self.assertEqual([tuple(chip.values()) for chip in find_sector_table_nor(firmware())], expected)
        self.assertEqual([tuple(chip.values()) for chip in _device_chips(firmware())], expected)

    def test_other_or_truncated_evidence_is_rejected(self):
        image = firmware()
        for name, rejected in {
                "empty": b"", "table cut": image[:TABLE + 40], "eraser cut": image[:ERASER + 0x40],
                "one chip dumped": image[:CHIP], "one chip listed": firmware(chips=1),
                "three chips listed": firmware(chips=3), "not an erase": firmware(command=0x10),
                "other unlock address": firmware(unlock=0xAA8), "no fixed store": firmware(erased=()),
                "store in the first chip": firmware(erased=(0x0A,)), "store past the chip": firmware(erased=(0x20,)),
                "eraser not called": firmware(called=False)}.items():
            with self.subTest(name):
                self.assertIsNone(find_sector_table_nor(rejected))


if __name__ == "__main__":
    unittest.main()
