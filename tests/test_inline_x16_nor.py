"""An inline driver record and its program routine own the second NOR chip."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.storage.rules import (
    find_adjacent_fujitsu_x16_nor, find_inline_x16_nor, fujitsu_x16_flash_ids)
from msm5xxx_emulator.detection.registry import device_domain

BASE, RECORD, PROGRAM, MAP = 0x800000, 0x4000, 0x1000, 0x6000


def fixture(size=0x400000, sectors=63, usable=BASE + 0x10000, spare=8, ids=(4, 0x5F), layout="bottom"):
    image = bytearray(0x10000)
    # LDR r3,=base+0xaaa0; LDR r2,=base+0x5540; STRH r1,[r3,#10]; STRH r1,[r2,#20].
    struct.pack_into("<5H", image, PROGRAM, 0xB5F0, 0x4B04, 0x4A04, 0x8159, 0x8291)
    struct.pack_into("<2I", image, PROGRAM + 0x14, BASE + 0xAAA0, BASE + 0x5540)
    struct.pack_into(f"<2I{sectors}I", image, RECORD, 0, sectors, *(0x10000,) * sectors)
    info = RECORD + 8 + (sectors + spare) * 4
    struct.pack_into("<2H4I7I", image, info, *ids, 0, 1, usable, min(sectors * 0x10000, BASE + size - usable),
                     0x101, 0x201, PROGRAM | 1, 0x301, 0x401, 0x501, 0x601)
    if layout == "dual":
        boundaries = [*range(BASE, BASE + 0x10000, 0x2000), *range(BASE + 0x10000, BASE + size - 0x10000, 0x10000),
                      *range(BASE + size - 0x10000, BASE + size, 0x2000), 0x1234]
    else:
        boundaries = [*range(BASE, BASE + 0x10000, 0x2000), *range(BASE + 0x10000, BASE + size, 0x10000), 0x1234]
    struct.pack_into(f"<{len(boundaries)}I", image, MAP, *boundaries)
    return image, info


class InlineRecordTest(unittest.TestCase):
    def test_sizes_and_identifiers_come_from_the_record(self):
        image, _ = fixture()
        self.assertEqual(find_inline_x16_nor(bytes(image)), (BASE, 0x400000, 4, 0x5F, "bottom"))
        larger, _ = fixture(size=0x800000, sectors=96, usable=BASE + 0x100000, spare=4, ids=(0x98, 0x9C), layout="dual")
        self.assertEqual(find_inline_x16_nor(bytes(larger)), (BASE, 0x800000, 0x98, 0x9C, "dual"))
        self.assertEqual(find_adjacent_fujitsu_x16_nor(bytes(larger), BASE), (BASE, 0x800000, 0x98, 0x9C))
        self.assertIsNone(find_adjacent_fujitsu_x16_nor(bytes(larger), BASE * 2))
        self.assertEqual(fujitsu_x16_flash_ids(bytes(larger), None, 0, BASE), (0x98, 0x9C))
        same_ids, _ = fixture(size=0x800000, sectors=96, usable=BASE + 0x100000, spare=4,
                              ids=(4, 0x5F), layout="dual")
        self.assertEqual(find_inline_x16_nor(bytes(same_ids))[-1], "dual")
        out_of_range, _ = fixture()
        struct.pack_into("<2I", out_of_range, PROGRAM + 0x14,
                         0xFFFFAAA0, 0xFFFF5540)
        self.assertIsNone(find_inline_x16_nor(bytes(out_of_range)))

    def test_cmdset_0002_map_on_an_admitted_bus(self):
        layout = device_domain("storage.selection").cmdset_0002_layout
        size = 0x400000
        for kind in ("bottom", "dual"):
            image, _ = fixture(layout=kind)
            # No inline record. The writer or probe has already supplied the window.
            table = bytes(image[MAP:])
            self.assertEqual(layout(table, 0, BASE, size, bulk_writer=False), kind)
            self.assertEqual(layout(table, 0, BASE, size // 2, bulk_writer=False), "bottom")
            self.assertIsNone(layout(table, 0, BASE, size * 2, bulk_writer=False))
            if kind == "dual":
                self.assertIsNone(layout(table, 0, BASE, size, bulk_writer=True))
                self.assertIsNone(layout(table[:72 * 4], 0, BASE, size, bulk_writer=False))
            else:
                terminated = table[:71 * 4] + struct.pack("<I", BASE + size)
                self.assertEqual(layout(terminated, 0, BASE, size, bulk_writer=True), kind)
        self.assertIsNone(layout(terminated + table, 0, BASE, size, bulk_writer=False))

    def test_cmdset_0002_padded_sector_vector_needs_its_eraser(self):
        layout = device_domain("storage.selection").cmdset_0002_layout
        for reserved, count in ((2, 69), (8, 24)):
            image = bytearray(0x8000)
            sectors = [0x2000] * (8 - reserved) + [0x10000] * (count + reserved - 8)
            slots = 71 if reserved == 2 else 39
            info = RECORD + 8 + slots * 4
            struct.pack_into(f"<2I{count}I", image, RECORD, 0x200, count, *sectors)
            struct.pack_into("<11I", image, info, 0x12345678, 0, 1,
                             BASE + reserved * 0x2000, sum(sectors),
                             0x301, 0x401, 0x1001, 0x501, 0x601, 0x701)
            # PUSH {lr}, BL 0x1100, POP {pc}. The helper writes the command
            # sequence at two literal ports and confirms at the sector in r0.
            struct.pack_into("<4H", image, 0x1000, 0xB500, 0xF000, 0xF87D, 0xBD00)
            commands = [0x4907, 0x4A08]
            for value, port in ((0xAA, 1), (0x55, 2), (0x80, 1),
                                (0xAA, 1), (0x55, 2), (0x30, 0)):
                commands.extend((0x2300 | value, 0x8003 | port << 3))
            struct.pack_into("<15H", image, 0x1100, *commands, 0x4770)
            struct.pack_into("<2I", image, 0x1120, BASE + 0xAAA, BASE + 0x554)
            if reserved == 8:
                # No boot entries in the partition. The terminated map and
                # slot count must independently agree on the chip geometry.
                self.assertIsNone(layout(bytes(image), 0, BASE, BASE, bulk_writer=True))
                starts = [*range(BASE, BASE + 0x10000, 0x2000),
                          *range(BASE + 0x10000, BASE + 0x200000, 0x10000)]
                struct.pack_into("<39I", image, MAP, *starts)
            self.assertEqual(layout(bytes(image), 0, BASE, BASE, bulk_writer=True), "bottom")
            for at in (0x1002, 0x1118, 0x1124, RECORD + 8, info - 4, info + 28):
                damaged = image.copy()
                damaged[at] ^= 1
                self.assertIsNone(layout(bytes(damaged), 0, BASE, BASE, bulk_writer=True), hex(at))
            self.assertIsNone(layout(bytes(image[:info + 42]), 0, BASE, BASE, bulk_writer=True))

    def test_open_links_are_rejected(self):
        original, info = fixture()
        changes = {
            "other unlock offset": (PROGRAM + 0x14, BASE + 0xAAA4),
            "banks on different chips": (PROGRAM + 0x18, BASE + 0x405540),
            "sector size": (RECORD + 8, 0x20000),
            "bank count": (info + 8, 2),
            "usable range starts in boot sectors": (info + 12, BASE),
            "ARM callback": (info + 20, 0x100),
            "broken sector map": (MAP + 4, BASE + 0x4000),
        }
        for name, (offset, value) in changes.items():
            image = original.copy()
            struct.pack_into("<I", image, offset, value)
            self.assertIsNone(find_inline_x16_nor(bytes(image)), name)
        for length in (0, PROGRAM + 4, RECORD + 6, info + 0x20, MAP + 0x30):
            self.assertIsNone(find_inline_x16_nor(bytes(original[:length])), length)

    def test_native_property_carries_the_detected_layout(self):
        projection = device_domain("storage.native_projection")
        owner = SimpleNamespace(config=SimpleNamespace(flash_size=BASE))
        fragment = projection.secondary_fragment(
            owner, {}, False, BASE, 0x800000, (0x98, 0x9C), "dual")
        self.assertIn("fujitsu-x16-nor=800000:800000:800000:98:9c:dual", fragment)

        legacy = {"fujitsu-x16-nor": "400000:400000:200000:4:5f:bottom"}
        self.assertEqual(projection.secondary_fragment(
            owner, legacy, True, 0x400000, 0x200000, (4, 0x5F), None),
            ",fujitsu-x16-nor=400000:400000:200000:4:5f:bottom")


if __name__ == "__main__":
    unittest.main()
