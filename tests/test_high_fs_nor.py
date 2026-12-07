"""Synthetic filesystem-driver evidence for a second NOR right above RAM."""
import struct
import unittest

from msm5xxx_emulator.detection.registry import device_domain

find = device_domain('storage.high_fs_nor').find_high_fs_nor
RAM, SIZE = 0x01000000, 0x00800000


def fixture():
    data = bytearray(0x2000)
    opening, probe, part, table = 0x100, 0x200, 0x400, 0x800

    def bl(at, target):
        delta = target - at - 4
        struct.pack_into('<HH', data, at, 0xF000 | delta >> 12 & 0x7FF,
                         0xF800 | delta >> 1 & 0x7FF)

    # movs r0,#3; lsls r0,r0,#23 (the RAM end); str; bl; cmp; bne; bl probe; str
    struct.pack_into('<3H', data, opening, 0x2003, 0x05C0, 0x6020)
    bl(opening + 6, 0x300)
    struct.pack_into('<2H', data, opening + 10, 0x2800, 0xD102)
    bl(opening + 14, probe)
    struct.pack_into('<H', data, opening + 18, 0x6030)
    struct.pack_into('<4H', data, probe, 0x4803, 0x2101, 0x0249, 0x1840)
    struct.pack_into('<I', data, probe + 16, part)
    sectors = (0x2000,) * 8 + (0x10000,) * 126
    struct.pack_into(f'<I{len(sectors)}I', data, part + 4, len(sectors), *sectors)
    struct.pack_into('<2H', data, part + 0x220, 0x0004, 0x227E)
    end = RAM + SIZE + sum(sectors)
    struct.pack_into('<9I', data, table, *(end + offset for offset in
        (0, 0x2000, 0x4000, 0x6000, 0x8000, 0xA000, 0xC000, 0xE000, 0xF000)))
    return data, opening, part, table


class HighFsNorTests(unittest.TestCase):
    def test_geometry_comes_from_driver_descriptor(self):
        data = fixture()[0]
        self.assertEqual(find(bytes(data), RAM, SIZE), {
            'base': 0x01800000, 'size': 0x800000, 'id0': 4, 'id1': 0x227E,
            'erase_regions': ((8, 0x2000), (126, 0x10000), (8, 0x2000))})

    def test_each_missing_link_rejects(self):
        data, opening, part, table = fixture()
        for at in (opening + 2, part + 4, part + 8, table):
            changed = bytearray(data)
            changed[at] ^= 2
            with self.subTest(offset=at):
                self.assertIsNone(find(bytes(changed), RAM, SIZE))
        self.assertIsNone(find(bytes(data), RAM, SIZE * 2))
        self.assertIsNone(find(bytes(data[:part + 0x100]), RAM, SIZE))


find_intel = device_domain('storage.high_fs_nor').find_high_intel_fs_nor


def intel_fixture():
    data = bytearray(0x2000)
    opening, probe, part = 0x100, 0x200, 0x400

    def bl(at, target):
        delta = target - at - 4
        struct.pack_into('<HH', data, at, 0xF000 | delta >> 12 & 0x7FF,
                         0xF800 | delta >> 1 & 0x7FF)

    struct.pack_into('<7H', data, opening, 0x2003, 0x05C0, 0x4D00, 0x4C00, 0x2600, 0x6028, 0x6026)
    bl(opening + 14, 0x300)
    struct.pack_into('<2H', data, opening + 18, 0x2800, 0xD102)
    bl(opening + 22, probe)
    struct.pack_into('<H', data, opening + 26, 0x6020)
    struct.pack_into('<14H', data, probe, 0x4807, 0x2101, 0x0249, 0x1840, 0x4900, 0xB480,
                     0x6B00, 0x6809, 0x0040, 0x1840, 0x21FF, 0x8001, 0x2290, 0x8002)
    struct.pack_into('<I', data, probe + 32, part)
    struct.pack_into('<2H', data, 0x300 + 8, 0x2341, 0x803B)
    sectors = (0x2000,) * 8 + (0x10000,) * 127
    struct.pack_into(f'<I{len(sectors)}I', data, part + 4, len(sectors), *sectors)
    struct.pack_into('<2H', data, part + 0x224, 0x001C, 0x00B9)
    struct.pack_into('<I', data, part + 0x230, 0)
    return data, opening, part


class HighIntelFsNorTests(unittest.TestCase):
    def test_geometry_and_ids_come_from_driver_descriptor(self):
        data, opening, part = intel_fixture()
        self.assertEqual(find_intel(bytes(data), RAM, SIZE),
                         {'base': RAM + SIZE, 'size': 0x800000, 'id0': 0x1C, 'id1': 0xB9})
        self.assertIsNone(find_intel(bytes(data), RAM, SIZE * 2))
        for offset in (opening + 12, 0x308, part + 8, part + 0x230):
            damaged = bytearray(data)
            damaged[offset] ^= 1
            self.assertIsNone(find_intel(bytes(damaged), RAM, SIZE), hex(offset))


if __name__ == '__main__':
    unittest.main()
