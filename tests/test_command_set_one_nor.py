"""Synthetic Intel command-set driver whose part list is copied to RAM at startup."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.storage.command_set_one_nor import _ERASE, _PROGRAM, find_command_set_one_nor
from thumb_fixtures import ThumbImage

OPEN, PROBE, PART, SIZE = 0x200, 0x300, 0x600, 0x400000
OWNER, TABLE = 0x01000100, 0x01000110


def image(*, base=0x200000, count=32, device=0x88C2, erase=_ERASE, owner=OWNER, boot=0xFF):
    picture = ThumbImage(SIZE)
    picture.code(OPEN, '98b5004c002727606760' '00000000' '60600028', calls=((10, PROBE),), literals=((2, owner),))
    picture.code(PROBE, '81b000480049006b09684000401890210180018800ab198041885980ff21018000480be0a0318a8800ab1b889a4204d1'
                 '00aa5288c9888a4203d0043001680029f0d1006801b07047', literals=((2, PART), (4, OWNER), (0x20, TABLE)))
    picture.data[0x500:0x500 + len(erase)] = erase
    picture.data[0x540:0x540 + len(_PROGRAM)] = _PROGRAM
    picture.words(PART + 4, count, *(0x10000,) * count)
    struct.pack_into('<2H4I', picture.data, PART + 0xA4, 0x89, device, 0, 1, base // 2, (count - 1) * 0x8000)
    picture.startup_copy(0x1000, 0x2000, 0x01000000, 0x200)
    picture.words(0x2110, PART, 0)
    picture.data[0x3F0000:] = bytes([boot]) * 0x10000
    return bytes(picture.data)


class CommandSetOneNorTests(unittest.TestCase):
    def test_part_and_boot_sectors(self):
        self.assertEqual(find_command_set_one_nor(image(), SIZE),
                         (0x200000, 0x200000, ((31, 0x10000), (8, 0x2000)), 0x89, 0x88C2))
        self.assertEqual(find_command_set_one_nor(image(base=0x300000, count=16), SIZE),
                         (0x300000, 0x100000, ((15, 0x10000), (8, 0x2000)), 0x89, 0x88C2))

    def test_open_evidence_is_rejected(self):
        for changes in ({'count': 31}, {'device': 0xFFFF}, {'erase': _PROGRAM}, {'owner': OWNER + 4},
                        {'boot': 0}, {'base': 0}, {'base': 0x180000}):
            with self.subTest(changes):
                self.assertIsNone(find_command_set_one_nor(image(**changes), SIZE))
        self.assertIsNone(find_command_set_one_nor(image(), 0x200000))
        for size in (0, PROBE + 0x20, PART + 0xA6, 0x1010, 0x2112, 0x300000):
            with self.subTest(size=size):
                self.assertIsNone(find_command_set_one_nor(image()[:size], SIZE))


if __name__ == '__main__':
    unittest.main()
