import struct
import unittest

from msm5xxx_emulator.detection.devices.storage.boot_primary import find_boot_primary_profile
from msm5xxx_emulator.detection.devices.storage.native_projection import primary_fragment


class AtmelPrimaryTests(unittest.TestCase):
    def image(self):
        image = bytearray(0x200000)
        image[0xe4:0x1ac] = bytes.fromhex(
            "20429fe5010014e31ce29f151ce29f0514ff2fe178470000"
            "14429fe5010014e310e29f1510e29f0514ff2fe178470000"
            "08429fe5010014e304e29f1504e29f0514ff2fe178470000"
            "000050e31e00001a0aa02ae0d7f021e3b4d19fe5dbf021e3"
            "e4d19fe5d3f021e3e0d19fe5e0419fe5010014e3dce19f15"
            "dce19f0514ff2fe178470000d4a19fe5d4419fe5010014e3"
            "d0e19f15d0e19f0514ff2fe178470000000050e30800001a"
            "c0419fe5010014e3bce19f15bce19f0514ff2fe178470000"
            "000050e30b00001a"
        )
        image[0x2084:0x20ac] = bytes.fromhex(
            "0aa02ae0d2f021e338d09fe5d1f021e30dd02de030d09fe5"
            "d3f021e32ca09fe52c209fe512ff2fe1"
        )
        image[0x8b4:0x94c] = bytes.fromhex(
            "80b4012224490a7000200870234b1f68234e3668be19234f"
            "3d681c68b44206d202e004350434f9e72b682360f9e70a70"
            "08701d4b1f681d4e3668be191c68b44204d201e00434fae7"
            "2060fbe70a700870174b1f68174e3668be19174f3d681c68"
            "b44206d202e004350434f9e72b682360f9e70a700870114b"
            "1f68114e3668be191c68b44204d201e00434fae72060fbe7"
            "0a70087080bcf746"
        )
        image[0x4050:0x40ec] = bytes.fromhex(
            "30402de900c0a0e10130a0e104d04de20d00a0e1f2ffffeb"
            "aa20a0e378009fe5001090e5aa1c81e2ba2ac1e15510a0e3"
            "004090e5554c84e2b415c4e19050a0e3004090e5aa4c84e2"
            "ba5ac4e1004090e5b040d4e1b040cce100c090e5b2c0dce1"
            "b0c0c3e1003090e5aa3c83e2ba2ac3e1002090e5552c82e2"
            "b415c2e1f010a0e3000090e5aa0c80e2ba1ac0e10d00a0e1"
            "c8ffffeb04d08de23080bde8"
        )
        struct.pack_into('<I', image, 0, 0xea000037)
        struct.pack_into('<I', image, 0x1ac, 0xea000000 | ((0x2084 - 0x1ac - 8) >> 2))
        struct.pack_into('<I', image, 0x338, 0x8b5)
        struct.pack_into('<5I', image, 0x20ac, 0x4000, 0x1000000, 0x1000, 0x1001000, 0x100)
        for offset, field in ((0x50, 4), (0x54, 8), (0x5a, 0), (0x76, 12), (0x7a, 16)):
            site = 0x8b4 + offset
            op = struct.unpack_from('<H', image, site)[0]
            pool = ((site + 4) & ~3) + (op & 255) * 4
            struct.pack_into('<I', image, pool, 0x20ac + field)
        struct.pack_into('<I', image, 0x40ec, 0x1000800)
        struct.pack_into('<5I', image, 0x47f8, 0x3000, 0, 0, 0x6001, 0)
        struct.pack_into('<6I', image, 0x3004, 5, *([0x10000] * 5))
        struct.pack_into('<5I', image, 0x301c, 0xc0001f, 0, 2, 0xd8000, 0x28000)
        struct.pack_into('<4I', image, 0x3030, 0x7001, 0x7005, 0x7009, 0x700d)
        image[0x6000:0x6016] = bytes.fromhex('00b5234b18470000000000eb80309fe513ff2fe100bd')
        delta = (0x1000050 - 0x6008 - 8) >> 2
        struct.pack_into('<I', image, 0x6008, 0xeb000000 | delta)
        struct.pack_into('<I', image, 0x6090, 0x6008)
        struct.pack_into('<I', image, 0x6094, 0x6015)
        return image

    def test_application_at_eof_without_copy_table_declines(self):
        image = self.image()
        app = len(image) - 0x28
        image[app:] = image[0x2084:0x20ac]
        struct.pack_into('<I', image, 0x1ac,
                         0xea000000 | ((app - 0x1ac - 8) >> 2))
        for offset, field in ((0x50, 4), (0x54, 8), (0x5a, 0), (0x76, 12), (0x7a, 16)):
            site = 0x8b4 + offset
            op = struct.unpack_from('<H', image, site)[0]
            pool = ((site + 4) & ~3) + (op & 255) * 4
            struct.pack_into('<I', image, pool, app + 0x28 + field)
        self.assertIsNone(find_boot_primary_profile(bytes(image), 0x1000000, 0x800000))

    def test_copied_id_reader_selects_complete_private_flash(self):
        image = self.image()
        profile = find_boot_primary_profile(bytes(image), 0x1000000, 0x800000)
        self.assertEqual(profile, (0, 0x200000, ((8, 0x2000), (2, 0x8000), (30, 0x10000)), 0x1f, 0xc0))
        base, size, regions, id0, id1 = profile
        self.assertTrue(primary_fragment(base, size, regions[0][1], id0, id1, regions).startswith(
            ',experimental-whole-primary-x16-nor=200000:2000:1f:c0:'))
        for offset in (0, 0x150, 0x1ac, 0x2084, 0x20ac, 0x8b4, 0x4050,
                       0x40ec, 0x47f8, 0x301c, 0x3030, 0x6008, 0x6094):
            changed = bytearray(image)
            changed[offset] ^= 1
            self.assertIsNone(find_boot_primary_profile(bytes(changed), 0x1000000, 0x800000), offset)


    def test_intel_command_set_and_probe_chain(self):
        image = self.image()
        struct.pack_into('<5I', image, 0x4804, 0x6001, 0x6201, 0x6401, 0x6601, 0)
        struct.pack_into('<40I', image, 0x3004, 8, *([0x10000] * 8), *([0] * 31))
        struct.pack_into('<5I', image, 0x30a4, 0x88c30089, 0, 2, 0xc0000, 0x40000)
        struct.pack_into('<6I', image, 0x30b8, 0x7001, 0x7005, 0x7009, 0x700d, 0x7011, 0x7015)
        image[0x46ac:0x4710] = bytes.fromhex(
            '10402de900c0a0e10130a0e104d04de20d00a0e1f2ffffebff10a0e340009fe5'
            '002090e5b010c2e19020a0e3004090e5b020c4e1002090e5b020d2e1b020cce1'
            '002090e5b220d2e1b020c3e1000090e5b010c0e10d00a0e1d6ffffeb04d08de2'
            '1080bde8'
        )
        struct.pack_into('<I', image, 0x4710, 0x1000800)
        for wrapper, destination in ((0x6000, 0x340), (0x6200, 0x50), (0x6400, 0x6ac)):
            image[wrapper:wrapper + 0x16] = image[0x6000:0x6016]
            struct.pack_into('<I', image, wrapper + 8, 0xeb000000 | ((0x1000000 + destination - wrapper - 16) >> 2))
            struct.pack_into('<I', image, wrapper + 0x90, wrapper + 8)
            struct.pack_into('<I', image, wrapper + 0x94, wrapper + 0x15)
        image[0x2000:0x2074] = bytes.fromhex(
            '70402de9ff60a0e314501fe5001095e5b060c1e16010a0e3b010c0e1d010a0e3b010c0e1'
            '01c0a0e30344a0e30030a0e37020a0e300c6c4e50036c4e5b020c0e1b010d0e1800011e3'
            'f9ffff0a00c6c4e50036c4e5b020c0e1b010d0e1021001e2010051e3f8ffff0a000095e5'
            'b060c0e17080bde8'
        )
        struct.pack_into('<I', image, 0x1ffc, 0x1000800)
        image[0x6690:0x66a6] = image[0x6000:0x6016]
        struct.pack_into('<I', image, 0x6698, 0xeb000000 | (((0x2000 - 0x6698 - 8) >> 2) & 0xffffff))
        struct.pack_into('<I', image, 0x6720, 0x6698)
        struct.pack_into('<I', image, 0x6724, 0x66a5)
        self.assertEqual(find_boot_primary_profile(bytes(image), 0x1000000, 0x800000),
                         (0, 0x200000, ((8, 0x2000), (31, 0x10000)), 0x89, 0x88c3))
        for offset in (0x30a4, 0x30b8, 0x46ac, 0x4710, 0x480c, 0x6408, 0x2000, 0x6698, 0x6724):
            changed = bytearray(image)
            changed[offset] ^= 1
            self.assertIsNone(find_boot_primary_profile(bytes(changed), 0x1000000, 0x800000), offset)
