"""A complete dump of two 8 MiB AMD NOR chips keeps the second chip separate."""
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from msm5xxx_emulator.detection import detect
from msm5xxx_emulator.detection.devices.storage.rules import find_compound_fujitsu_layout

CHIP, RESET, ROOT = 0x800000, 0x1000, 0x1001C


def fixture():
    image = bytearray(b"\xff" * CHIP * 2)
    struct.pack_into("<8I", image, 0, *(0xEA000000,) * 8)
    # LDR r1,=chip+0xaa0; STRH r4,[r1,#10]; LDR r2,=chip+0x540; STRH r7,[r2,#20].
    struct.pack_into("<4H", image, RESET, 0x4901, 0x814C, 0x4A01, 0x8297)
    struct.pack_into("<2I", image, RESET + 8, CHIP + 0xAA0, CHIP + 0x540)
    image[0x2000:0x200A] = b"fsd_amd.c\0"
    image[0x2010:0x201C] = b"\x0b$USER_DIRS\0"
    image[CHIP + ROOT:CHIP + ROOT + 12] = b"\x0b$USER_DIRS\0"
    image[CHIP + 0x10040:CHIP + 0x10044] = b"nvm/"
    return image


class CompleteAmdPairTest(unittest.TestCase):
    def test_second_chip_is_split_and_seeded_from_the_dump(self):
        image = bytes(fixture())
        self.assertEqual(find_compound_fujitsu_layout(image), (CHIP, CHIP))
        with tempfile.TemporaryDirectory() as directory, patch(
                "msm5xxx_emulator.detection.devices.storage.configuration.DEFAULT_STATE_ROOT", Path(directory)):
            firmware = Path(directory) / "pair.bin"
            firmware.write_bytes(image)
            config = detect(firmware)
        self.assertEqual((config.flash_size, config.secondary_flash_address, config.secondary_flash_size),
                         (CHIP, CHIP, CHIP))
        self.assertEqual(config.secondary_flash_image_offset, CHIP)
        self.assertEqual(config.ram_image_size, 0)

    def test_erased_second_chip_is_accepted(self):
        image = fixture()
        image[CHIP:] = b"\xff" * CHIP
        self.assertEqual(find_compound_fujitsu_layout(bytes(image)), (CHIP, CHIP))

    def test_one_large_chip_and_open_links_are_rejected(self):
        original = fixture()
        changes = {
            "commands go to the first chip": (RESET + 8, struct.pack("<2I", 0xAA0, 0x540)),
            "second unlock goes to the first chip": (RESET + 12, struct.pack("<I", 0x540)),
            "unlock is loaded but not stored": (RESET + 2, b"\0\0"),
            "no AMD driver": (0x2000, b"x"),
            "no file system in the program": (0x2010, b"x"),
            "no file system root in the second chip": (CHIP + ROOT, b"x"),
            "program continues in the second chip": (CHIP, struct.pack("<8I", *(0xEA000000,) * 8)),
        }
        for name, (offset, value) in changes.items():
            image = original.copy()
            image[offset:offset + len(value)] = value
            self.assertIsNone(find_compound_fujitsu_layout(bytes(image)), name)
        self.assertIsNone(find_compound_fujitsu_layout(bytes(original[:-1])))
        self.assertIsNone(find_compound_fujitsu_layout(bytes(original[:CHIP])))


if __name__ == "__main__":
    unittest.main()
