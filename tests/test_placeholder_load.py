"""A menu redraw draws the table's "none" entry, whose pixel pointer is text."""
import struct
import unittest

from msm5xxx_emulator.detection.registry import device_domain
from thumb_image import ThumbImage

CLEAR, REDRAW, POOL = 0x100, 0x180, 0x1C0
SOURCE, TABLE, NONE, SHOWN = 0x4000, 0x01000010, 5, 0x01000400
ENTRY = SOURCE + 0x10 + NONE * 16


def fixture(pointer=0x20202020):
    image = ThumbImage(0x5000)
    jump = image.code(CLEAR, '2088 004b 004a 9842 03d0 0023 0001 8018 0373 0048 004c 0023 2080'
                             '0048 0049 0370 0048 0068 8000 0b58 0048 811e bb42 00d1')
    struct.pack_into('<H', image, jump, 0xE000 | (REDRAW - jump - 4) >> 1)
    image.code(REDRAW, '004b 004c 9a18 9379 2588 013b 1373')
    for slot, (at, value) in enumerate(((CLEAR + 2, NONE), (CLEAR + 4, TABLE), (CLEAR + 0x12, NONE),
                                        (CLEAR + 0x14, SHOWN), (REDRAW, NONE * 16), (REDRAW + 2, SHOWN))):
        image.literal(at, POOL + slot * 4, value)
    image.startup_copy(0x1000, SOURCE, 0x01000000, 0x200)
    struct.pack_into('<I', image, ENTRY, pointer)
    return image


class PlaceholderLoadTests(unittest.TestCase):
    def find(self, image):
        return device_domain('memory.placeholder_load').find_placeholder_load(bytes(image))

    def test_only_an_unreachable_pointer_selects_the_load(self):
        self.assertEqual(self.find(fixture()), REDRAW)
        for pointer in (0, 0x00D47814, 0x01001000):
            self.assertIsNone(self.find(fixture(pointer)))
        self.assertEqual(device_domain('memory.block').machine_properties(bytes(fixture()), None),
                         ['open-bus-load=on'])

    def test_changed_code_numbers_and_truncation(self):
        for at in (CLEAR, CLEAR + 0x18, CLEAR + 0x2E, CLEAR + 0x30, REDRAW + 4, REDRAW + 12,
                   POOL, POOL + 8, POOL + 16, POOL + 20):
            image = fixture()
            image[at] ^= 1
            with self.subTest(at=hex(at)):
                self.assertIsNone(self.find(image))
        for size in (0, CLEAR + 0x31, REDRAW + 8, POOL + 6, 0x1104, ENTRY + 8):
            self.assertIsNone(self.find(fixture()[:size]))


if __name__ == '__main__':
    unittest.main()
