"""Synthetic page-program boot flash with a file system window at its end."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.storage.page_primary import find_page_primary_profile

SIZE = 0x40000
SECTORS = (0x10000,) + (0x2000,) * 8


def image(*, compact=False, manufacturer=0x1c, device=0x1234, sectors=SECTORS, start=0x10000, words=0x10000, program='41233b80'):
    data = bytearray(SIZE)

    def place(at, code):
        data[at:at + len(bytes.fromhex(code))] = bytes.fromhex(code)

    ident = 0xa4 if compact else 0x120
    place(0x100, f"104890b51149{'006b' if compact else 'c06a'}096840004718ff203880")
    place(0x120, 'a0318a88c98809041143b942' if compact else 'ff3121310a88498809041143b942')
    place(0x200, '90210180418809040288 1143ff220280')
    place(0x300, program)
    place(0x500, '20210180d0210180')
    struct.pack_into('<I', data, 0x144, 0x880 if compact else 0x900)
    struct.pack_into(f'<I{len(sectors)}I', data, 0x804, len(sectors), *sectors)
    struct.pack_into('<2H', data, 0x800 + ident, manufacturer, device)
    struct.pack_into('<5I', data, 0x80c + ident, start, words, 0, 0x301, 0x501)
    return bytes(data)


class PagePrimaryTests(unittest.TestCase):
    def test_command_set_is_explicit(self):
        from msm5xxx_emulator.detection.devices.storage.native_projection import primary_fragment
        args = (0x20000, 0x20000, 0x10000, 0x1c, 0x1234, ((1, 0x10000), (8, 0x2000)))
        self.assertNotIn("cfi01-page", primary_fragment(*args))
        self.assertEqual(primary_fragment(*args, page=True),
                         ",primary-x16-nor=cfi01-page:20000:20000:10000:1c:1234:1:10000:8:2000")

    def test_part_geometry_comes_from_the_image(self):
        for compact in (False, True):
            with self.subTest(compact=compact):
                self.assertEqual(find_page_primary_profile(image(compact=compact), SIZE),
                                 (0x20000, 0x20000, ((1, 0x10000), (8, 0x2000)), 0x1c, 0x1234))

    def test_other_parts_and_truncated_images_are_rejected(self):
        good = image()
        for changes in ({'manufacturer': 0x89}, {'device': 0xffff}, {'sectors': SECTORS[::-1]},
                        {'sectors': SECTORS[:1] + SECTORS}, {'start': 0x8000}, {'program': '40233b80'}):
            with self.subTest(changes):
                self.assertIsNone(find_page_primary_profile(image(**changes), SIZE))
                self.assertIsNone(find_page_primary_profile(image(compact=True, **changes), SIZE))
        for data in (b'', good[:0x13f], good[:-2], good[:0x10000] + good[:0x30000]):
            self.assertIsNone(find_page_primary_profile(data, SIZE))


if __name__ == '__main__':
    unittest.main()
