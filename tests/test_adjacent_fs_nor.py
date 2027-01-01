"""Synthetic filesystem-driver evidence for a NOR right behind the program NOR."""
import struct
import unittest

from msm5xxx_emulator.detection.registry import device_domain

find = device_domain('storage.adjacent_fs_nor').find_adjacent_fs_nor
FLASH, RAM, SIZE = 0x00800000, 0x01000000, 0x00800000
INIT, READ, PROGRAM, ERASE, PART = 0x100, 0x200, 0x300, 0x500, 0x800
STATE, POINTER = 0x01002000, 0x01003000


def fixture():
    data = bytearray(0x1000)

    def code(at, text):
        raw = bytes.fromhex(text)
        data[at:at + len(raw)] = raw

    def literal(at, slot, value):
        """Point the LDR at ``at`` to ``slot`` and store the value there."""
        data[at] = (slot - (at + 4 & ~3)) // 4
        struct.pack_into('<I', data, slot, value)

    code(INIT, '00490020004a086010600048106000200871 7047')
    literal(INIT, INIT + 0x20, STATE)
    literal(INIT + 4, INIT + 0x24, POINTER)
    literal(INIT + 10, INIT + 0x28, PART)
    code(READ, '90b5004b8f1801241b6864021b195c6b6400a74200d903e0004f3c79012c03d1012090bc08bc1847'
               '1b6b3f685b00db195918')
    literal(READ + 2, READ + 0x40, POINTER)
    literal(READ + 24, READ + 0x44, STATE)
    code(PROGRAM, 'f0b4004c8f18012523686d025b195d6b6d00af4200d955e0004d2f79002f02d0022f00d04ee0'
                  '004d1b6b2f685b00db195c1866087600aa273d015b195f81')
    literal(PROGRAM + 2, PROGRAM + 0x80, POINTER)
    literal(PROGRAM + 24, PROGRAM + 0x84, STATE)
    literal(PROGRAM + 38, PROGRAM + 0x84, STATE)
    code(PROGRAM + 0x60, 'a02323802180')
    code(ERASE, '90b5004c071c207900280bd0012805d0022807d1012090bc08bc184700490048000000000048'
                '0121006849024018006b79084018a060216840004118aa22100108184281552215239b01c918'
                '8a8280234381aa2343818a823021418101202071 0020')
    literal(ERASE + 2, ERASE + 0x80, STATE)
    literal(ERASE + 36, ERASE + 0x84, POINTER)
    sectors = (0x2000,) * 8 + (0x10000,) * 127
    struct.pack_into(f'<I{len(sectors)}I', data, PART + 4, len(sectors), *sectors)
    struct.pack_into('<2H', data, PART + 0x224, 0x0001, 0x225F)
    struct.pack_into('<5I', data, PART + 0x230, FLASH // 2, SIZE // 2, READ | 1, PROGRAM | 1, ERASE | 1)
    return data


class AdjacentFsNorTests(unittest.TestCase):
    def test_geometry_comes_from_driver_record(self):
        self.assertEqual(find(bytes(fixture()), FLASH, RAM, SIZE),
                         {'base': FLASH, 'size': 0x800000, 'id0': 1, 'id1': 0x225F})

    def test_each_missing_link_rejects(self):
        for name, at in {'initializer': INIT + 6, 'pointer literal': INIT + 0x24, 'read bounds': READ + 16,
                         'read pointer': READ + 0x40, 'program state': PROGRAM + 0x84,
                         'program unlock': PROGRAM + 56, 'program command': PROGRAM + 0x60,
                         'erase state': ERASE + 0x80, 'erase unlock address': ERASE + 58,
                         'sector count': PART + 4, 'sector size': PART + 9, 'base': PART + 0x231,
                         'size': PART + 0x235, 'read callback': PART + 0x238}.items():
            changed = fixture()
            changed[at] ^= 4
            with self.subTest(link=name):
                self.assertIsNone(find(bytes(changed), FLASH, RAM, SIZE))

    def test_other_layouts_reject(self):
        data = bytes(fixture())
        self.assertIsNone(find(data, 0x400000, RAM, SIZE))
        self.assertIsNone(find(data, FLASH, 0x00C00000, SIZE))
        self.assertIsNone(find(data + data, FLASH, RAM, SIZE))

    def test_truncated_and_unrelated_images_reject(self):
        data = bytes(fixture())
        for length in (0, 1, INIT + 8, READ + 10, ERASE + 30, PART + 0x230, PART + 0x23A):
            with self.subTest(length=length):
                self.assertIsNone(find(data[:length], FLASH, RAM, SIZE))
        self.assertIsNone(find(bytes(0x1000), FLASH, RAM, SIZE))
        self.assertIsNone(find(b'\xff' * 0x1000, FLASH, RAM, SIZE))


if __name__ == '__main__':
    unittest.main()
