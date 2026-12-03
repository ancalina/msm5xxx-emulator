"""Synthetic direct-ROM NAND driver recognition."""
import struct
import unittest

from msm5xxx_emulator.detection.registry import device_domain
find_static_middle_nand_profile = device_domain('storage.static_middle_nand').find_static_middle_nand_profile


def branch(image, site, target):
    delta = target - site - 4
    struct.pack_into('<HH', image, site, 0xf000 | ((delta >> 12) & 0x7ff),
                     0xf800 | ((delta >> 1) & 0x7ff))


class StaticMiddleNandTests(unittest.TestCase):
    def fixture(self):
        image = bytearray(0x24000)
        reset = 0x1000
        fragments = ((0, 'ff200d21490508707047'),
            (-0x58, '0320c0050d21490570220a700478c02c05d0c12c03d0'),
            (0x14, '406a0188490801d2013ffad1'), (0x90, '0320c0050088'),
            (0xb8, '80b501277801'), (0xc2, '013701239b029f42f7db80bc08bc1847'),
            (0x15e, '60200d21490508701920000507700470d0200870'),
            (0x294, '0d204005ff2301339d4201d2002100e05021017080210170051c1921'),
            (0x2c8, 'c00f0322d205002807d103e04100615a11800130b042f9d3'))
        for offset, code in fragments:
            data = bytes.fromhex(code)
            image[reset + offset:reset + offset + len(data)] = data
        for site, target in ((0x6a, 0), (0x8c, 0xa), (0xbe, 0xd2),
                             (0x15a, 0), (0x17a, 0xa), (0x17e, -0x60), (0x290, 0)):
            branch(image, reset + site, reset + target)
        pool = reset + 0x3f0
        struct.pack_into('<H', image, reset + 0x12, 0x4800 | ((pool - ((reset + 0x16) & ~3)) // 4))
        struct.pack_into('<I', image, pool, 0x01001000)
        struct.pack_into('<III', image, 0x100, 0x20000, 0x01000000, 0x2000)
        struct.pack_into('<I', image, 0x21024, 0x03000728)
        return image

    def test_gpio11_driver_geometry_ready_copy_and_mapping(self):
        from types import SimpleNamespace
        from msm5xxx_emulator.qemu.transport import qemu_raw_nand_main_profile
        image = bytearray(0x24000)
        reset = 0x1000
        image[reset:reset+10] = bytes.fromhex('ff200d21490508707047')
        fragments = (
            (-0x30, "00200321c9050d22520580b4702717700b78c02b08d0c12b03d0044b01309842f5d3022080bc70470120fbe7204e0000"),
            (0xa, "0348406a0188090bfcd37047"),
            (0x1c, "f0b5010a07063f0e00220c06240e502500260d2040050570192109050e70381c104308700c70"),
            (0x46, "0320c0050088064b984203d00220f0bc08bc184701321204120c022ae4db0120f5e7"),
            (0x6c, "80b50127780100f008f8013701239b029f42f7db80bc08bc1847"),
            (0x100, "010a0906090e0006000e60220d235b0500b51a701922120510701170d0201870"),
            (0x1a2, "191cff230133994201d2002100e050210d235b051970192381991b051970809919701870"),
            (0x1ca, "f907c90f0320c005002900d03ee08299002900d03ae0002e00d037e02109"),
            (0x370, "ff230133984201d2002000e050200d235b0518708020187019200005057006700270"),
            (0x396, "0322d205002807d103e04300e35a138001308842f9d30ce0"),
            (0x3c8, "10200d235b051870"),
        )
        for offset, raw in fragments:
            data = bytes.fromhex(raw)
            image[reset+offset:reset+offset+len(data)] = data
        for site, target in ((0x42, 0xa), (0x72, 0x86), (0x120, 0xa),
                             (0x124, -0x30), (0x1c6, 0xa), (0x3d0, 0xa), (0x3d4, -0x30)):
            branch(image, reset+site, reset+target)
        struct.pack_into('<I', image, reset+0x18, 0x01001000)
        struct.pack_into('<III', image, 0x100, 0x20000, 0x01000000, 0x2000)
        struct.pack_into('<I', image, 0x21024, 0x03000728)
        profile = find_static_middle_nand_profile(image)
        self.assertEqual((profile['ready_mask'], profile['data_size']), (0x800, 0x1000000))
        config = SimpleNamespace(nand_enabled=True, load_address=0, flash_size=0x1000000,
                                 ram_base=0x01000000, ram_size=0x800000,
                                 upper_flash_address=None)
        result, error = qemu_raw_nand_main_profile(image, config)
        self.assertIsNone(error)
        self.assertEqual(result, (0x1800000, 0x1900000, 0x1a00000, 0x1000000, 512, 32, 2))
        for offset in (reset+0x10, reset+0x7a, reset+0x1c6, 0x21024):
            changed = bytearray(image)
            changed[offset] ^= 1
            self.assertIsNone(find_static_middle_nand_profile(changed))
        config.ram_size = 0x900000
        self.assertEqual(qemu_raw_nand_main_profile(image, config),
                         (None, 'direct-middle-aperture-mapping-conflict'))

    def test_calls_geometry_and_ready_source_must_match(self):
        image = self.fixture()
        profile = find_static_middle_nand_profile(image)
        self.assertEqual(profile['ready_mask'], 1)
        self.assertEqual(profile['bus_width'], 2)
        for offset in (0x1000, 0x1000 + 0x6a, 0x21024):
            altered = bytearray(image)
            altered[offset] ^= 1
            self.assertIsNone(find_static_middle_nand_profile(altered))

    def test_native_aperture_requires_signature_and_disjoint_mapping(self):
        from types import SimpleNamespace
        from msm5xxx_emulator.qemu.transport import qemu_raw_nand_main_profile
        image = self.fixture()
        config = SimpleNamespace(nand_enabled=True, load_address=0, flash_size=0x800000,
                                 ram_base=0x01000000, ram_size=0x800000,
                                 upper_flash_address=None)
        from unittest.mock import patch
        with patch("msm5xxx_emulator.detection.devices.storage.transport_projection.find_table7_matrix", return_value={}):
            result, error = qemu_raw_nand_main_profile(image, config)
        self.assertIsNone(error)
        self.assertEqual(result[:3], (0x01800000, 0x01900000, 0x01a00000))
        config.upper_flash_address = 0x01800000
        with patch("msm5xxx_emulator.detection.devices.storage.transport_projection.find_table7_matrix", return_value={}):
            result, error = qemu_raw_nand_main_profile(image, config)
        self.assertIsNone(result)
        self.assertEqual(error, 'direct-middle-aperture-mapping-conflict')
