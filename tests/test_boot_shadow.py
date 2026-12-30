import struct
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.memory.boot_shadow import (
    boot_shadow_low_ram_reset, handoff_copy,
    has_boot_shadow_ram_reset, has_boot_shadow_reset,
)

from msm5xxx_emulator.detection.facts import bind_facts, fact_scope
from msm5xxx_emulator.detection.image_view import ImageView
from msm5xxx_emulator.detection.registry import device_domain
from msm5xxx_emulator.qemu.transport import _handoff_signal_memory

context_boot_properties = device_domain("memory.boot_shadow").context_boot_properties
has_high_handoff = device_domain("memory.boot_rules").has_high_handoff


class BootShadowTest(unittest.TestCase):
    def test_copy_ranges_are_only_added_with_stack_evidence(self):
        copy = (0xffff4140, 0xffff7500, 0x24)
        self.assertEqual(_handoff_signal_memory(None, copy),
                         'ffff4000:1000:ffff7000:1000')
        self.assertEqual(_handoff_signal_memory(0xffffd000, copy),
                         'ffffd000:1000:ffff4000:1000:ffff7000:1000')
        self.assertEqual(_handoff_signal_memory(None, None), '')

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

    def test_banked_save_and_high_bus_call_select_only_the_scratch_page(self):
        image = bytearray(0x3000)
        struct.pack_into('<I', image, 0, 0xea000006)
        struct.pack_into('<8I', image, 0x20, 0xe59fc0d8, 0xe8ac67ff, 0xe10fb000,
                         0xe8ac0800, 0xe14fb000, 0xe8ac0800, 0xe10f1000, 0xe3c1201f)
        struct.pack_into('<8I', image, 0x40, 0xe59f00bc, 0xe3a02000, 0xe5802000,
                         0xe59f10b4, 0xe5812000, 0xe59f00b0, 0xe12fff30, 0xeafffffe)
        struct.pack_into('<4I', image, 0x100, 0xffff4780, 0x80001600, 0x600000b0, 0xffff0181)
        struct.pack_into('<5H', image, 0x180, 0x4a02, 0x2300, 0x6013, 0x6093, 0x4770)
        struct.pack_into('<I', image, 0x18c, 0x60000080)
        expected = ['boot-shadow=ram', 'standalone-boot-events=on', 'boot-ebi-config=on']
        self.assertEqual(context_boot_properties(bytes(image)), expected + ['signal-memory=ffff4000:1000'])
        struct.pack_into('<I', image, 0x100, 0xffff2200)
        self.assertEqual(context_boot_properties(bytes(image)), expected)
        for offset, value in ((0x100, 0xffff4ff0), (0x24, 0xe8ac67fe), (0x54, 0xeafffffe),
                              (0x10c, 0xffff0180), (0x18c, 0x60000084)):
            altered = image.copy()
            struct.pack_into('<I', altered, offset, value)
            self.assertFalse(context_boot_properties(bytes(altered)), hex(offset))

    def test_high_stack_needs_a_matching_controller_at_the_called_offset(self):
        image = bytearray(0x3000)
        struct.pack_into('<I', image, 0, 0xea000006)
        struct.pack_into('<12I', image, 0x20, 0xe59f0078, 0xe1a0d000,
                         0xe59f0074, 0xe3a02000, 0xe5802000, 0xe59f006c,
                         0xe5802000, 0xe59f0068, 0xe3a02f40, 0xe5802000,
                         0xe3a02000, 0xe5802000)
        struct.pack_into('<3I', image, 0x50, 0xe59f0058, 0xe12fff30, 0xeafffffe)
        struct.pack_into('<5I', image, 0xa0, 0xffff2000, 0x80000500, 0x80000504,
                         0x8000050c, 0xffff0141)
        struct.pack_into('<12H', image, 0x140, 0x4907, 0x4808, 0xb510, 0x6001,
                         0x2101, 0x6041, 0x22c7, 0x05d2, 0x6011, 0x2300, 0x6093, 0x62c1)
        struct.pack_into('<2I', image, 0x160, 0x20, 0x60000100)
        self.assertEqual(context_boot_properties(bytes(image)),
                         ['boot-shadow=ram', 'standalone-boot-events=on', 'boot-inputs=8'])
        struct.pack_into('<I', image, 0xb0, 0xffff0143)
        self.assertFalse(context_boot_properties(bytes(image)))

        # A reset saving ten registers needs space for the whole descending frame.
        struct.pack_into('<2I', image, 0x20, 0xe321f0d1, 0xe1a08000)
        struct.pack_into('<12I', image, 0x28, *([0xe1a00000] * 12))
        struct.pack_into('<9I', image, 0x58, 0xe59f0040, 0xe1a0d000, 0xe92d1ff8,
                         0xe59f0038, 0xe3a02000, 0xe5802000, 0xe59f0038, 0xe12fff30, 0xeafffffe)
        struct.pack_into('<I', image, 0xb0, 0xffff0141)
        struct.pack_into('<I', image, 0xa0, 0xffff2028)
        self.assertIn('boot-shadow=ram', context_boot_properties(bytes(image)))
        struct.pack_into('<I', image, 0xa0, 0xffff2024)
        self.assertFalse(context_boot_properties(bytes(image)))

    def test_marker_read_needs_the_stack_frame_and_high_clear(self):
        image = bytearray(0x3000)
        struct.pack_into('<I', image, 0, 0xea000006)
        struct.pack_into('<8I', image, 0x20, 0xe59fb0d8, 0xe59ba000, 0xe59fb0d4,
                         0xe15a000b, 0x1a000002, 0xe59fd0cc, 0xe24dd048, 0xe58de044)
        struct.pack_into('<6I', image, 0x40, 0xe59f00c4, 0xe3a02000, 0xe5802000,
                         0xe59f00bc, 0xe12fff30, 0xeafffffe)
        struct.pack_into('<5I', image, 0x100, 0xffff2914, 0x55aa, 0xffff2910,
                         0x80000500, 0xffff01a1)
        struct.pack_into('<4H', image, 0x1a0, 0x4903, 0xb520, 0x2001, 0x63c8)
        struct.pack_into('<I', image, 0x1b0, 0x80001b00)
        self.assertEqual(context_boot_properties(bytes(image)),
                         ['boot-shadow=ram', 'standalone-boot-events=on'])
        for offset, value in ((0x3c, 0xe58de048), (0x100, 0xffff2918), (0x108, 0xffff2000)):
            altered = image.copy()
            struct.pack_into('<I', altered, offset, value)
            self.assertFalse(context_boot_properties(bytes(altered)), hex(offset))

    def test_handoff_word_copy_follows_the_call_and_ordered_table(self):
        image = bytearray(0x5000)
        struct.pack_into('<I', image, 0, 0xea000006)
        struct.pack_into('<3I', image, 0x20, 0xe59f0058, 0xe12fff30, 0xeafffffe)
        struct.pack_into('<I', image, 0x80, 0xffff0200)
        struct.pack_into('<2I', image, 0x200, 0xe92d4008, 0xebffffbd)
        struct.pack_into('<12I', image, 0x100, 0xe59f0038, 0xe59f1038, 0xe5900000,
                         0xe5911000, 0xe0802001, 0xe59f102c, 0xe5911000, 0xe1500002,
                         0x34913004, 0x34803004, 0x3afffffb, 0xe12fff1e)
        struct.pack_into('<3I', image, 0x140, 0xffff0184, 0xffff0188, 0xffff0180)
        row = (0xffff4140, 0xffff7500, 0x24)
        struct.pack_into('<3I', image, 0x180, *row)
        self.assertEqual(handoff_copy(bytes(image)), row)
        self.assertFalse(has_high_handoff(bytes(image)))
        self.assertIsNone(handoff_copy(bytes(image[:0x4160])))
        with fact_scope():
            supplied = bytes(image)
            bind_facts(supplied, ImageView.sparse(((0, supplied[:0x4142]),
                                                   (0x4143, supplied[0x4143:]))))
            self.assertIsNone(handoff_copy(supplied))
        for offset, value in ((0x204, 0xebffffbc), (0x144, 0xffff0184), (0x180, 0xffff4ff0),
                              (0x184, 0xffffd000), (0x184, 0xffff4400), (0x188, 3)):
            altered = image.copy()
            struct.pack_into('<I', altered, offset, value)
            self.assertIsNone(handoff_copy(bytes(altered)), hex(offset))
