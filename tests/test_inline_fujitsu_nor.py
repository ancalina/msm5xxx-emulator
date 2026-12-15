"""An inline driver record and its program routine own the second NOR chip."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.storage.rules import (
    find_adjacent_fujitsu_x16_nor, find_inline_fujitsu_x16_nor, fujitsu_x16_flash_ids)

BASE, NAME, RECORD, PROGRAM, MAP = 0x800000, 0x3000, 0x4000, 0x1000, 0x6000


def fixture(size=0x400000, sectors=63, usable=BASE + 0x10000, spare=8, ids=(4, 0x5F)):
    image = bytearray(0x10000)
    image[0x2000:0x200D] = b"fs_fujitsu.c\0"
    image[NAME:NAME + 20] = b"Fujitsu MB84VD2219X\0"
    # LDR r3,=base+0xaaa0; LDR r2,=base+0x5540; STRH r1,[r3,#10]; STRH r1,[r2,#20].
    struct.pack_into("<5H", image, PROGRAM, 0xB5F0, 0x4B04, 0x4A04, 0x8159, 0x8291)
    struct.pack_into("<2I", image, PROGRAM + 0x14, BASE + 0xAAA0, BASE + 0x5540)
    struct.pack_into(f"<2I{sectors}I", image, RECORD, NAME, sectors, *(0x10000,) * sectors)
    info = RECORD + 8 + (sectors + spare) * 4
    struct.pack_into("<2H4I7I", image, info, *ids, 0, 1, usable, min(sectors * 0x10000, BASE + size - usable),
                     0x101, 0x201, PROGRAM | 1, 0x301, 0x401, 0x501, 0x601)
    boundaries = [*range(BASE, BASE + 0x10000, 0x2000), *range(BASE + 0x10000, BASE + size, 0x10000), 0x1234]
    struct.pack_into(f"<{len(boundaries)}I", image, MAP, *boundaries)
    return image, info


class InlineRecordTest(unittest.TestCase):
    def test_sizes_and_identifiers_come_from_the_record(self):
        image, _ = fixture()
        self.assertEqual(find_inline_fujitsu_x16_nor(bytes(image)), (BASE, 0x400000, 4, 0x5F))
        larger, _ = fixture(size=0x800000, sectors=96, usable=BASE + 0x100000, spare=4, ids=(0x98, 0x9C))
        self.assertEqual(find_inline_fujitsu_x16_nor(bytes(larger)), (BASE, 0x800000, 0x98, 0x9C))
        self.assertEqual(find_adjacent_fujitsu_x16_nor(bytes(larger), BASE), (BASE, 0x800000, 0x98, 0x9C))
        self.assertIsNone(find_adjacent_fujitsu_x16_nor(bytes(larger), BASE * 2))
        self.assertEqual(fujitsu_x16_flash_ids(bytes(larger), None, 0, BASE), (0x98, 0x9C))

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
            self.assertIsNone(find_inline_fujitsu_x16_nor(bytes(image)), name)
        for length in (0, PROGRAM + 4, RECORD + 6, info + 0x20, MAP + 0x30):
            self.assertIsNone(find_inline_fujitsu_x16_nor(bytes(original[:length])), length)


if __name__ == "__main__":
    unittest.main()
