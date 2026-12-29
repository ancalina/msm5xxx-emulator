"""Synthetic x16 writer: a full unlock per word, then one merged halfword for an odd byte."""
import struct
import unittest
from unittest.mock import patch
from msm5xxx_emulator.detection.registry import device_domain
rules = device_domain('storage.rules')
find_fujitsu_x16_bulk_write = rules.find_fujitsu_x16_bulk_write

ENTRY, FIRST, SECOND, POOL = 0x40, 0x40 + 76, 0x40 + 166, 0x140


def writer(base=0x400000):
    image = bytearray(b'\xc0\x46' * 0x100)
    def put(at, *words):
        struct.pack_into(f'<{len(words)}H', image, at, *words)
    put(ENTRY, 0xB5F8)
    for at, store in ((FIRST, (0x802E,)), (SECOND, (0x9900, 0x8031))):
        put(at, 0x4A00 | (POOL - (at + 4 & ~3)) // 4, 0x21AA, 0x8151,
            0x4B00 | (POOL + 4 - (at + 10 & ~3)) // 4, 0x2155, 0x8299, 0x21A0, 0x8151, *store)
    struct.pack_into('<II', image, POOL, base + 0xAAA0, base + 0x5540)
    return image + b'fs_fujitsu.c'.ljust(16, b'\0')


class WordAndByteWriterTests(unittest.TestCase):
    def test_writer_belongs_to_its_unlock_bus(self):
        image = bytes(writer())
        self.assertEqual(find_fujitsu_x16_bulk_write(image, 0x400000), ENTRY)
        self.assertEqual(rules.fujitsu_x16_flash_ids(image, ENTRY, 0, 0x400000), (0x04, 0x5F))
        self.assertIsNone(rules.fujitsu_x16_flash_ids(image, ENTRY, 0, 0x800000))
        self.assertIsNone(find_fujitsu_x16_bulk_write(image, 0x800000))
        self.assertIsNone(find_fujitsu_x16_bulk_write(image + image, 0x400000))

    def test_firmware_identifiers_and_known_writers_come_first(self):
        image = bytes(writer())
        with patch('msm5xxx_emulator.detection.devices.storage.rules.fujitsu.find_inline_x16_nor',
                   return_value=(0x400000, 0x200000, 0x98, 0x9C)):
            self.assertEqual(rules.fujitsu_x16_flash_ids(image, ENTRY, 0, 0x400000), (0x98, 0x9C))
        with patch.object(rules, 'fujitsu_x16_bulk_write_at', side_effect=lambda _, at, base: at == 0x10), \
                patch.object(rules, 'FUJITSU_X16_BULK_WRITE_LEGACY_PREFIX', b'known'):
            known = bytes(0x10) + b'known'.ljust(0x20, b'\0') + image[0x30:]
            self.assertEqual(find_fujitsu_x16_bulk_write(known, 0x400000), 0x10)

    def test_incomplete_unlock_is_not_a_writer(self):
        for name, at, word in (('first unlock value', FIRST + 2, 0x21AB), ('second unlock value', FIRST + 8, 0x2154),
                               ('program command', SECOND + 12, 0x2180), ('no data store', SECOND + 18, 0x46C0),
                               ('unlock address', POOL, 0xAAA2)):
            with self.subTest(name):
                image = writer()
                struct.pack_into('<H', image, at, word)
                self.assertIsNone(find_fujitsu_x16_bulk_write(bytes(image), 0x400000))

    def test_truncated_image(self):
        image = bytes(writer())
        for size in range(0, POOL + 8, 3):
            self.assertIsNone(find_fujitsu_x16_bulk_write(image[:size] + b'fs_fujitsu.c\0', 0x400000))


if __name__ == '__main__':
    unittest.main()
