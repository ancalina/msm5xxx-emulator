"""Synthetic fsd_amd driver that picks its chip from a list of parts."""
import struct
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.contracts import _normalized_thumb_sha256
from msm5xxx_emulator.detection.devices.storage.rules import catalog

SIZE, WRITER, ROUTINE, PARTS = 0x10000, 0x400, 0xC00, (0x1000, 0x1100, 0x1200)
FIND = catalog.find_primary_fsd_amd_x16_nor


def _part(image, at, ident, base, sectors, writer, name=b'Maker X16 PART\0'):
    descriptor = at + 0xA4
    struct.pack_into(f'<{2 + len(sectors)}I', image, at, descriptor + 0x30, len(sectors), *sectors)
    struct.pack_into('<12I', image, descriptor, ident, 0, 1, base // 2, sum(sectors) // 2,
                     0x301, 0x321, writer | 1, 0x341, 0x361, 0x381, 0x3A1)
    image[descriptor + 0x30:descriptor + 0x30 + len(name)] = name


def _image(*, parts=PARTS, base=0xC000, sectors=(0x1000,) * 4, writer=WRITER, stray=0, other_base=0x8000):
    image = bytearray(SIZE)
    image[0x80:0x8A] = b'fsd_amd.c\0'
    prefix, size, _ = catalog.PRIMARY_FSD_AMD_X16_INLINE_WRITER
    image[WRITER:WRITER + size] = prefix + bytes(37 * i & 0x3F for i in range(size - len(prefix)))
    _part(image, PARTS[0], 0x222D0001, other_base, (0x1000,) * 2, writer)
    _part(image, PARTS[1], 0x22500001, 0x4000, (0x1000,) * 3 + (0x200,) * 8, writer)
    _part(image, PARTS[2], 0x00580098, base, sectors, writer)
    struct.pack_into('<I', image, PARTS[2] + 0xA0, stray)
    struct.pack_into(f'<{len(parts) + 1}I', image, ROUTINE - 4 - 4 * len(parts), *parts, 0)
    image[ROUTINE:ROUTINE + len(catalog.PRIMARY_FSD_AMD_X16_ID_ROUTINE)] = catalog.PRIMARY_FSD_AMD_X16_ID_ROUTINE
    return bytes(image)


class PartListTests(unittest.TestCase):
    def setUp(self):
        prefix, size, _ = catalog.PRIMARY_FSD_AMD_X16_INLINE_WRITER
        digest, calls = _normalized_thumb_sha256(_image(), WRITER, size)
        self.assertEqual(calls, ())
        patcher = patch.object(catalog, 'PRIMARY_FSD_AMD_X16_INLINE_WRITER', (prefix, size, digest))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_part_that_ends_with_the_chip_is_selected(self):
        for address in (ROUTINE, 0x01001624):  # In place, or copied to RAM.
            self.assertEqual(FIND(_image(), address, SIZE), (0xC000, 0x4000, 0x1000, 0x98, 0x58))

    def test_unlinked_or_ambiguous_parts_are_rejected(self):
        for changes in ({'parts': PARTS[:2]}, {'base': 0xB000}, {'sectors': (0x1000, 0x1000, 0x1800, 0x800)}, {'writer': 0x500},
                        {'stray': 0x1000}, {'other_base': 0xE000}):
            with self.subTest(changes):
                self.assertIsNone(FIND(_image(**changes), ROUTINE, SIZE))

    def test_changed_code_is_rejected(self):
        image = _image()
        for at in (WRITER + 0x40, ROUTINE + 2, ROUTINE - 1, 0x82):
            changed = image[:at] + bytes((image[at] ^ 0x10,)) + image[at + 1:]
            self.assertIsNone(FIND(changed, ROUTINE, SIZE))
        self.assertIsNone(FIND(image[:PARTS[2]], ROUTINE, SIZE))
        self.assertIsNone(FIND(image + catalog.PRIMARY_FSD_AMD_X16_ID_ROUTINE, 0x01001624, SIZE))


if __name__ == '__main__':
    unittest.main()
