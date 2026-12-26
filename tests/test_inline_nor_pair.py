"""Synthetic driver record and erase loop of a boot-block NOR pair."""
from __future__ import annotations

import struct
from pathlib import Path
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.storage.rules import find_adjacent_amd_x16_nor
from msm5xxx_emulator.detection.registry import device_domain

SIZE = 0x800000


def _image(*, start=0x780000, sectors=16, identity=(0x98, 0x58), base=SIZE):
    image = bytearray(0x4000)
    image[0x140:0x14e] = b"Synthetic test"
    record = struct.pack("<2I", 0x140, sectors) + struct.pack("<I", 0x10000) * sectors
    record += struct.pack("<2H11I", *identity, 0, 1, start, sectors * 0x8000, *[0x201 + 4 * n for n in range(7)])
    image[0x1000:0x1000 + len(record)] = record
    struct.pack_into("<9H", image, 0x300, 0x4808, 0x1828, 0x2301, 0x041b, 0x4298, 0xd202, 0x19ad, 0x1c2c, 0xe7f5)
    struct.pack_into("<I", image, 0x324, -base & 0xffffffff)
    return bytes(image)


class InlineNorPairTests(unittest.TestCase):
    def test_one_record_seen_by_both_finders_is_no_conflict(self):
        from msm5xxx_emulator.detection.devices.storage.rules import find_adjacent_fujitsu_x16_nor
        capture = device_domain("storage.capture").capture_geometry
        image = _image()
        self.assertEqual(find_adjacent_fujitsu_x16_nor(image, SIZE), find_adjacent_amd_x16_nor(image, SIZE))
        for chipset, amd in (("MSM5100", (SIZE, SIZE, 0x98, 0x58)), ("MSM5000", None)):
            layout = SimpleNamespace(compound_fujitsu=None, image=image, primary_image=image, required_flash_extent=SIZE,
                ram_base=2 * SIZE, scan_chipset=chipset, detection_notes=[], path=Path("synthetic.bin"))
            geometry = capture(layout)
            self.assertEqual(geometry[1:4], ((SIZE, SIZE, 0x98, 0x58), amd, SIZE))
            self.assertFalse([note for note in layout.detection_notes if "conflict" in note])

    def test_record_and_erase_loop_name_the_second_chip(self):
        image = _image()
        from msm5xxx_emulator.detection.devices.storage.rules import find_inline_x16_nor
        self.assertEqual(find_inline_x16_nor(image)[4], "bottom")
        self.assertEqual(find_adjacent_amd_x16_nor(image, SIZE), (SIZE, SIZE, 0x98, 0x58))
        config = SimpleNamespace(load_address=0, flash_size=SIZE, secondary_flash_address=SIZE,
            secondary_flash_size=SIZE, ram_base=2 * SIZE, flash_id_value=0x580098, chipset="MSM5100")
        ids = device_domain("storage.transport_projection").adjacent_amd_x16_flash_ids
        self.assertEqual(ids(config, image), (0x98, 0x58))
        config.flash_id_value = 0x580099
        self.assertIsNone(ids(config, image))

    def test_incomplete_evidence_is_rejected(self):
        for changes in ({"start": 0x700000}, {"sectors": 15}, {"base": 0x400000}, {"identity": (0, 1)}):
            with self.subTest(changes):
                self.assertIsNone(find_adjacent_amd_x16_nor(_image(**changes), SIZE))
        self.assertIsNone(find_adjacent_amd_x16_nor(_image(), 0x400000))


if __name__ == "__main__":
    unittest.main()
