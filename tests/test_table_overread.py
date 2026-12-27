"""A list release reads through an item number behind the end of its table."""
import struct
import unittest

from msm5xxx_emulator.detection.registry import device_domain
from thumb_image import ThumbImage

CLEAR, RELEASE, OWNER, RECORD = 0x100, 0x180, 0x200, 0x300
SOURCE, SIZE, TABLE, LAST = 0x4000, 0x1000, 0x01000400, 0x1A
POINTER = SOURCE + 0x400 + 0x10


def fixture(item=LAST + 3, pointer=0xC82FC82D):
    image = ThumbImage(0x5000)
    image.code(CLEAR, '004f 0020 4301 db19 1033 06c3 1023 0a33 0130 9842 f6d9 7047')
    image.literal(CLEAR, 0x140, TABLE)
    image.code(RELEASE, '0049 4001 4218 90b5 1069 0028 00d1 58e0 0178 0129 90bd')
    image.literal(RELEASE, 0x1C0, TABLE)
    image.code(OWNER, f'00b5 {item - 5:02x}20 0530')
    image.call(OWNER + 6, RELEASE)
    struct.pack_into('<4I', image, RECORD, SOURCE, 0x01000000, SIZE, 0x01000000 + SIZE)
    struct.pack_into('<I', image, POINTER + item * 32, pointer)
    return image


class TableOverreadTests(unittest.TestCase):
    def find(self, image):
        return device_domain('memory.table_overread').find_table_overread(bytes(image))

    def test_only_an_unreachable_word_behind_the_table_selects_the_load(self):
        self.assertEqual(self.find(fixture()), OWNER + 6)
        self.assertIsNone(self.find(fixture(item=LAST)))
        for pointer in (0, 0x00123456, 0x01001000):
            self.assertIsNone(self.find(fixture(pointer=pointer)))
        self.assertEqual(device_domain('memory.block').machine_properties(bytes(fixture()), None), ['open-bus-load=on'])

    def test_changed_code_and_truncation(self):
        for at in (CLEAR + 4, CLEAR + 0x14, RELEASE + 2, RELEASE + 0x12, 0x141, 0x1C1, OWNER + 3, OWNER + 7, RECORD + 1, RECORD + 12):
            image = fixture()
            image[at] ^= 1
            with self.subTest(at=hex(at)):
                self.assertIsNone(self.find(image))
        for size in (0, CLEAR + 8, RELEASE + 0x12, OWNER + 8, RECORD + 8, POINTER + LAST * 32):
            self.assertIsNone(self.find(fixture()[:size]))
        self.assertIsNone(self.find(fixture() + fixture()[RELEASE:RELEASE + 0x18]))


if __name__ == '__main__':
    unittest.main()
