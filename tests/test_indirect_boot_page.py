import struct
import unittest

from corpus import firmware_path
from msm5xxx_emulator.detection.arm import thumb_bl_target
from msm5xxx_emulator.detection.devices.display.boot_page_indirect import (
    _ports, find_indirect_boot_page_profile,
)


class IndirectBootPageTests(unittest.TestCase):
    def test_primary_selector_must_store_both_ports(self):
        selector = bytearray(36)
        struct.pack_into('<8H', selector, 4, 0x2800, 0xd105, 0x2002, 0x7010, 24 << 6, 0x6008, 0x3002, 0xe005)
        struct.pack_into('<2H', selector, 32, 0x6048, 0x4770)
        self.assertEqual(_ports(selector, 0), (0x02000000, 0x02000002))
        for at in (10, 12, 14, 16, 32):
            bad = selector.copy()
            bad[at] ^= 1
            self.assertIsNone(_ports(bad, 0))

    def test_relocated_reset_and_port_descriptor(self):
        for path in (
            'incoming-20260719-r1/MSM5100/SCH-A310_WJ23_JTAG.bin',
            'incoming-msm5xxx-selected/bulk-msm5xxx-candidates/unpacked/a310_vl17/a310_vl17.bin',
        ):
            with self.subTest(path=path):
                with firmware_path(path).open('rb') as stream:
                    image = stream.read(0x3000)
                profile, reason = find_indirect_boot_page_profile(image)
                self.assertIsNotNone(profile, reason)
                shift = 0x100
                moved = bytearray(shift) + image
                reset = profile['source_pcs']['reset']
                struct.pack_into('<I', moved, 0, 0xea000000 | ((reset + shift - 8) // 4))
                descriptor = profile['port_descriptor']
                for at, _ in profile['literal_intervals']:
                    value, = struct.unpack_from('<I', image, at)
                    if value == descriptor or (at > reset and value < len(image)):
                        struct.pack_into('<I', moved, at + shift, value + shift)
                second, reason = find_indirect_boot_page_profile(bytes(moved))
                self.assertIsNotNone(second, reason)
                self.assertEqual(second['port_descriptor'], descriptor + shift)
                self.assertEqual(second['source_pcs'], {k: v + shift for k, v in profile['source_pcs'].items()})
                owner = second['source_pcs']['owner']
                enable = thumb_bl_target(moved, owner + 0x12)
                raster = thumb_bl_target(moved, owner + 0x1a)
                writer = thumb_bl_target(moved, raster + 0x30)
                for at in (owner + 8, enable + 6, raster + 0x3c, writer + 2, writer + 4):
                    bad = moved.copy()
                    bad[at] ^= 1
                    self.assertIsNone(find_indirect_boot_page_profile(bytes(bad))[0])
