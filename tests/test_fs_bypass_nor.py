import struct
import unittest

from msm5xxx_emulator.detection.devices.storage.fs_bypass_nor import (
    _ERASE_STEPS, _PROGRAM_STEPS, find_fs_bypass_nor_profile)

SIZE = 0x80000
BANK_GLOBAL, RECORD_GLOBAL = 0x01000100, 0x01000200
BIND, GETTER, CALL, PROGRAM, ERASE = 0x1000, 0x1100, 0x1200, 0x1300, 0x1500
RECORD, NAME = 0x2000, 0x2200
SECTORS = (0x10000,) * 3 + (0x4000,) * 4


def halfwords(image, offset, *values):
    struct.pack_into(f"<{len(values)}H", image, offset, *values)


def entry(image, offset, size, steps):
    literal = (offset + size - 0x10) & ~3
    for index, register in enumerate((0, 1)):
        site = offset + index * 2
        halfwords(image, site, 0x4800 | register << 8
                  | (literal + index * 4 - ((site + 4) & ~3)) // 4)
    halfwords(image, offset + 4, *steps)
    struct.pack_into("<2I", image, literal, BANK_GLOBAL, RECORD_GLOBAL)


def fixture(base=0x40000, sectors=SECTORS, identity=0x12340056):
    image = bytearray(b"\xff" * SIZE)
    # push {r3-r7,lr}; ldr r5,=bank global; ldr r6,=record global
    halfwords(image, BIND - 0x10, 0xB5F8, 0x4D0F, 0x4E0F)
    struct.pack_into("<2I", image, BIND + 0x30, BANK_GLOBAL, RECORD_GLOBAL)
    shift = (base & -base).bit_length() - 1
    delta = GETTER - (BIND + 6 + 4)
    halfwords(image, BIND, 0x2000 | base >> shift, shift << 6, 0x6028,
              0xF000 | delta >> 12 & 0x7FF, 0xF800 | delta >> 1 & 0x7FF,
              0x6030, 0x2800)
    halfwords(image, GETTER, 0x4800, 0x4770)
    struct.pack_into("<I", image, GETTER + 4, RECORD)
    halfwords(image, CALL - 0x10, 0xB5F8, 0x4E0B)
    struct.pack_into("<I", image, CALL + 0x20, RECORD_GLOBAL)
    halfwords(image, CALL, 0x6830, 0x1C2A, 0x30C0, 0x6803)
    entry(image, PROGRAM, 0x190, _PROGRAM_STEPS)
    entry(image, ERASE, 0x7A, _ERASE_STEPS)
    struct.pack_into("<2I", image, RECORD, NAME, len(sectors))
    struct.pack_into(f"<{len(sectors)}I", image, RECORD + 8, *sectors)
    struct.pack_into("<5I", image, RECORD + 0xA4, identity, 0, 1, 0, 0x20000)
    struct.pack_into("<2I", image, RECORD + 0xC0, PROGRAM | 1, ERASE | 1)
    image[NAME:NAME + 10] = b"SYNTH PART"
    image[NAME + 10] = 0
    return image


class FsBypassNorTests(unittest.TestCase):
    def find(self, image):
        return find_fs_bypass_nor_profile(bytes(image), SIZE)

    def test_reads_bank_geometry_and_id(self):
        self.assertEqual(self.find(fixture()),
                         (0x40000, 0x40000, ((3, 0x10000), (4, 0x4000)), 0x56, 0x1234))

    def test_reports_the_sector_order_of_the_record(self):
        image = fixture(sectors=SECTORS[::-1])
        self.assertEqual(self.find(image)[2], ((4, 0x4000), (3, 0x10000)))

    def test_rejects_changed_commands(self):
        for start, steps in ((PROGRAM, _PROGRAM_STEPS), (ERASE, _ERASE_STEPS)):
            for index in range(len(steps)):
                with self.subTest(entry=start, step=index):
                    image = fixture()
                    halfwords(image, start + 4 + index * 2, 0x46C0)
                    self.assertIsNone(self.find(image))

    def test_rejects_broken_links(self):
        changes = {
            "bank global in program": (PROGRAM + 0x180, 0x01000300),
            "record global in erase": (ERASE + 0x68 + 4, 0x01000300),
            "record global at call": (CALL + 0x20, 0x01000300),
            "record pointer": (GETTER + 4, SIZE - 8),
            "name pointer": (RECORD, SIZE + 4),
            "sector count": (RECORD + 4, 0x7FFFFFFF),
            "sector sum": (RECORD + 8, 0x20000),
            "blank id": (RECORD + 0xA4, 0xFFFFFFFF),
            "bank count": (RECORD + 0xAC, 2),
            "span": (RECORD + 0xB4, 0x10000),
            "program pointer": (RECORD + 0xC0, SIZE | 1),
            "arm erase pointer": (RECORD + 0xC4, ERASE),
        }
        for name, (offset, value) in changes.items():
            with self.subTest(name):
                image = fixture()
                struct.pack_into("<I", image, offset, value)
                self.assertIsNone(self.find(image))

    def test_rejects_bank_away_from_the_flash_end(self):
        self.assertIsNone(self.find(fixture(base=0x20000)))

    def test_unrelated_and_truncated_images(self):
        self.assertIsNone(self.find(bytes(SIZE)))
        self.assertIsNone(self.find(b"\xff" * SIZE))
        image = bytes(fixture())
        self.assertIsNone(find_fs_bypass_nor_profile(image, SIZE + 1))
        for length in (0, 1, BIND + 8, GETTER + 2, CALL + 4, PROGRAM + 9,
                       ERASE + 3, RECORD + 5, RECORD + 0xC2, NAME + 4):
            with self.subTest(length):
                self.assertIsNone(find_fs_bypass_nor_profile(image[:length], length))


if __name__ == "__main__":
    unittest.main()
