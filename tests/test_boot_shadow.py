import struct
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.memory.boot_shadow import (
    boot_shadow_low_ram_reset, has_boot_shadow_ram_reset, has_boot_shadow_reset,
)


class BootShadowTest(unittest.TestCase):
    def test_reset_copies_resolve_bounded_executable_low_ram(self):
        image = bytearray(0x400)
        struct.pack_into('<I', image, 0, 0xea000006)
        refs = (0x300, 0x304, 0x308)
        loads = [0xe59f0000 | (i << 12) | (ref - 0x40 - i * 4 - 8)
                 for i, ref in enumerate(refs)]
        struct.pack_into('<11I', image, 0x40, *loads, 0xe1a08000, 0xe1a09001,
                         0xe1a0a002, 0xe08aa008, 0xe8b800ff, 0xe8a900ff,
                         0xe158000a, 0xbafffffb)
        struct.pack_into('<3I', image, 0x300, 0xffff0100, 0x00fe4000, 32)
        struct.pack_into('<H', image, 0x100, 0xb510)
        struct.pack_into('<10I', image, 0x70, 0xe59f0298, 0xe59f1298,
                         0xe0802001, 0xe3a03000, 0xe5803000, 0xe2800004,
                         0xe1500002, 0xbafffffb, 0xe59f0280, 0xe12fff30)
        struct.pack_into('<3I', image, 0x310, 0x00fe4020, 0x20, 0x00fe4001)
        with patch('msm5xxx_emulator.detection.devices.memory.boot_shadow.has_boot_shadow_reset',
                   return_value=True), patch(
                       'msm5xxx_emulator.detection.devices.memory.boot_shadow.has_boot_shadow_ram_reset',
                       return_value=False):
            self.assertEqual(boot_shadow_low_ram_reset(bytes(image)), (0x00fe4000, 0x1000))
            struct.pack_into('<I', image, 0x318, 0x00fe5001)
            self.assertIsNone(boot_shadow_low_ram_reset(bytes(image)))

    def test_writable_shadow_requires_bounded_reset_clear(self):
        image = bytearray(0x200)
        struct.pack_into('<I', image, 0, 0xea000006)
        struct.pack_into('<8I', image, 0x40, 0xe59f0038, 0xe59f1038,
                         0xe0802001, 0xe3a03000, 0xe5803000, 0xe2800004,
                         0xe1500002, 0xbafffffb)
        struct.pack_into('<2I', image, 0x80, 0xffff1800, 0x300)
        with patch('msm5xxx_emulator.detection.devices.memory.boot_shadow.has_boot_shadow_reset',
                   return_value=True):
            self.assertTrue(has_boot_shadow_ram_reset(bytes(image)))
            struct.pack_into('<I', image, 0x80, 0xffff2f00)
            self.assertFalse(has_boot_shadow_ram_reset(bytes(image)))

    def test_reset_call_resolves_to_control_initializer(self):
        image = bytearray(0x200)
        struct.pack_into('<I', image, 0, 0xea000006)
        struct.pack_into('<2I', image, 0x20, 0xe59f0058, 0xe12fff30)
        struct.pack_into('<I', image, 0x80, 0xffff0101)
        struct.pack_into('<6H', image, 0x100, 0x4a02, 0x2300, 0x6013,
                         0x6093, 0x4770, 0)
        struct.pack_into('<I', image, 0x10c, 0x60000080)
        with patch('msm5xxx_emulator.detection.devices.memory.boot_shadow.has_boot_ebi_config_reset',
                   return_value=True):
            self.assertTrue(has_boot_shadow_reset(bytes(image)))
            struct.pack_into('<H', image, 0x106, 0x6053)
            self.assertFalse(has_boot_shadow_reset(bytes(image)))
            struct.pack_into('<8H', image, 0x100, 0x4a07, 0x2300, 0x3a50,
                             0x6013, 0x6093, 0x2311, 0x6053, 0x4770)
            struct.pack_into('<I', image, 0x120, 0x600000d0)
            self.assertTrue(has_boot_shadow_reset(bytes(image)))
