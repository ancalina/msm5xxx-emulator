"""Synthetic page-program boot flash with a file system window at its end."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.storage.page_primary import find_page_primary_profile

SIZE = 0x40000
SECTORS = (0x10000,) + (0x2000,) * 8


def image(*, manufacturer=0x1c, device=0x1234, sectors=SECTORS, start=0x10000, words=0x10000, program='41233b80'):
    data = bytearray(SIZE)

    def place(at, code):
        data[at:at + len(bytes.fromhex(code))] = bytes.fromhex(code)

    place(0x100, '104890b51149c06a096840004718ff203880')
    place(0x120, 'ff3121310a88498809041143b942')
    place(0x200, '90210180418809040288 1143ff220280')
    place(0x300, program)
    place(0x500, '20210180d0210180')
    struct.pack_into('<I', data, 0x144, 0x900)
    struct.pack_into(f'<I{len(sectors)}I', data, 0x804, len(sectors), *sectors)
    struct.pack_into('<2H', data, 0x920, manufacturer, device)
    struct.pack_into('<5I', data, 0x92c, start, words, 0, 0x301, 0x501)
    return bytes(data)


UPPER = 0x800000


def inline_image(*, manufacturer=0x1c, sectors=SECTORS, start=0x10000, words=0x10000, base='012 0c0053060', program='41210180'):
    data = bytearray(UPPER + SIZE)

    def place(at, code):
        data[at:at + len(bytes.fromhex(code))] = bytes.fromhex(code)

    place(0x80, '014e' + base.replace(' ', ''))
    struct.pack_into('<I', data, 0x88, 0x01000100)
    place(0x100, '104890b51149006909684000 4018ff210180902202800288 43881b041a430180')
    place(0x124, 'ff3041308188c088000408439042')
    struct.pack_into('<2I', data, 0x144, 0x940, 0x01000100)
    # pool of the second load at 0x104 + 4 + 4 * 0x11
    struct.pack_into('<I', data, 0x14c, 0x01000100)
    place(0x300, program)
    place(0x500, '20210180d0210180')
    struct.pack_into(f'<I{len(sectors)}I', data, 0x804, len(sectors), *sectors)
    struct.pack_into('<2H', data, 0x944, manufacturer, 0x2a)
    struct.pack_into('<2I', data, 0x950, start, words)
    struct.pack_into('<2I', data, 0x960, 0x301, 0x501)
    return bytes(data)


class PagePrimaryTests(unittest.TestCase):
    def test_command_set_is_explicit(self):
        from msm5xxx_emulator.detection.devices.storage.native_projection import primary_fragment
        args = (0x20000, 0x20000, 0x10000, 0x1c, 0x1234, ((1, 0x10000), (8, 0x2000)))
        self.assertNotIn("cfi01-page", primary_fragment(*args))
        self.assertEqual(primary_fragment(*args, page=True),
                         ",primary-x16-nor=cfi01-page:20000:20000:10000:1c:1234:1:10000:8:2000")

    def test_part_geometry_comes_from_the_image(self):
        self.assertEqual(find_page_primary_profile(image(), SIZE),
                         (0x20000, 0x20000, ((1, 0x10000), (8, 0x2000)), 0x1c, 0x1234))

    def test_inline_id_build_counts_from_the_upper_chip(self):
        good = inline_image()
        self.assertEqual(find_page_primary_profile(good, len(good)),
                         (UPPER + 0x20000, 0x20000, ((1, 0x10000), (8, 0x2000)), 0x1c, 0x2a))
        for changes in ({'manufacturer': 0x89}, {'sectors': SECTORS[::-1]}, {'start': 0x8000},
                        {'base': '012040053060'}, {'program': '40210180'}):
            with self.subTest(changes):
                self.assertIsNone(find_page_primary_profile(inline_image(**changes), len(good)))
        self.assertIsNone(find_page_primary_profile(good[:-2], len(good)))
        self.assertIsNone(find_page_primary_profile(good, len(good) - 0x10000))

    def test_chip_select_comes_from_the_linked_shift(self):
        chip = 1 << 22
        data = inline_image(base='012080053060')[:chip + SIZE]
        self.assertEqual(find_page_primary_profile(data, len(data))[:2], (chip + 0x20000, 0x20000))

    def test_other_parts_and_truncated_images_are_rejected(self):
        good = image()
        for changes in ({'manufacturer': 0x89}, {'device': 0xffff}, {'sectors': SECTORS[::-1]},
                        {'sectors': SECTORS[:1] + SECTORS}, {'start': 0x8000}, {'program': '40233b80'}):
            with self.subTest(changes):
                self.assertIsNone(find_page_primary_profile(image(**changes), SIZE))
        for data in (b'', good[:0x13f], good[:-2], good[:0x10000] + good[:0x30000]):
            self.assertIsNone(find_page_primary_profile(data, SIZE))


if __name__ == '__main__':
    unittest.main()
