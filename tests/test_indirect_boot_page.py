import struct
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.display import boot_page_indirect
from msm5xxx_emulator.detection.devices.display.boot_page_indirect import _ports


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

    def test_linked_reset_and_port_descriptor_are_source_bound(self):
        image = bytearray(0x2000)
        reset = 0x100
        pool_cursor = 0x1000

        def arm_literal(at, register, value, condition=14):
            nonlocal pool_cursor
            pool = pool_cursor
            pool_cursor += 4
            immediate = pool - at - 8
            self.assertTrue(0 <= immediate <= 0xfff)
            opcode = (condition << 28) | 0x059f0000 | (register << 12) | immediate
            struct.pack_into('<I', image, at, opcode)
            struct.pack_into('<I', image, pool, value)

        targets = (0x200, 0x300, 0x320, 0x340, 0x360, 0x401, 0x501)
        for offset, target in zip((0, 0x18, 0x30, 0x48, 0x80, 0x98, 0xd0), targets):
            at = reset + offset
            arm_literal(at, 4, target)
            struct.pack_into('<I', image, at + 4, 0xe3140001)
            arm_literal(at + 8, 14, at + 0x15, 1)
            arm_literal(at + 12, 14, at + 0x18, 0)
            struct.pack_into('<I', image, at + 16, 0xe12fff14)
        for index, offset in enumerate((0x6c, 0x74, 0x7c, 0xc0, 0xcc)):
            arm_literal(reset + offset, 13, 0x01004000 + index * 0x10)

        early, owner = 0x400, 0x500
        selector, init, enable, raster = 0x700, 0x800, 0xa80, 0xb80
        command, data, delay = 0xe00, 0xe20, 0xe40
        calls = {}

        def link(start, offset, target):
            calls[start + offset] = target

        link(early, 0x22, selector)
        link(early, 0x26, init)
        link(early, 0x2c, enable)
        link(owner, 8, selector)
        link(owner, 12, init)
        link(owner, 0x12, enable)
        link(owner, 0x1a, raster)
        for offset in (0x22, 0x2a, 0x32):
            link(owner, offset, raster)
        link(owner, 0x42, targets[1])
        for offset, target in zip((0x3e, 0x46, 0x4a, 0x4e), (0xe80, 0xe90, 0xea0, 0xeb0)):
            link(owner, offset, target)
        link(raster, 0x16, command)
        link(raster, 0x30, data)
        for offset in (0x22, 0x2a, 0x78, 0x86, 0x90, 0xba, 0xc0, 0xc6):
            link(raster, offset, command)
        for offset in (0x36, 0xa4, 0xac, 0xd4, 0xdc):
            link(raster, offset, data)
        primary = init + 0xb6
        for offset in (*range(6, 0x78, 6), 0x7e, 0x8c, *range(0x9a, 0x10a, 6), 0x112, 0x11c, 0x124):
            link(primary, offset, command)
        link(primary, 0x78, delay)
        link(primary, 0x86, delay)
        link(primary, 0x94, delay)
        link(primary, 0x12a, data)
        link(primary, 0x130, data)

        def thumb_literal(at, register, value, pool):
            base = (at + 4) & ~3
            immediate = pool - base
            self.assertTrue(immediate >= 0 and immediate % 4 == 0 and immediate // 4 <= 255)
            struct.pack_into('<H', image, at, 0x4800 | (register << 8) | (immediate // 4))
            struct.pack_into('<I', image, pool, value)

        def words(at, *values):
            struct.pack_into(f'<{len(values)}H', image, at, *values)

        thumb_literal(early + 2, 1, 0x03000720, 0x470)
        thumb_literal(early + 0xc, 0, 0x10, 0x474)
        thumb_literal(early + 0x12, 0, 0x20, 0x478)
        thumb_literal(early + 0x16, 0, 0x30, 0x47c)
        thumb_literal(owner, 1, 0x03000740, 0x560)
        thumb_literal(owner + 0x36, 0, 0x01005000, 0x564)
        thumb_literal(selector, 1, 0x01001000, 0x740)
        thumb_literal(selector + 2, 2, 0x01002000, 0x744)
        thumb_literal(init + 2, 0, 0x01002000, 0xa00)
        thumb_literal(init + 0x10, 5, 0x01001000, 0x9fc)
        thumb_literal(enable, 1, 0x01001000, 0xaa0)
        thumb_literal(raster + 4, 1, 0x01003000, 0xd00)
        thumb_literal(raster + 0x46, 1, 0x01003000, 0xd04)
        thumb_literal(raster + 0x4c, 1, 0x03000700, 0xd08)
        thumb_literal(raster + 0x96, 1, 0, 0xd0c)
        thumb_literal(command, 1, 0x01001000, 0xe40)
        thumb_literal(data, 1, 0x01001000, 0xe44)
        words(early + 8, 0x8188, 0x8008)
        words(early + 0x20, 0x2000)
        words(early + 0x2a, 0x2001)
        words(owner + 2, 0xb500, 0x2000, 0x8008)
        words(owner + 0x10, 0x2001)
        words(enable + 2, 0x2800, 0xd001, 0x20af, 0xe000, 0x20ae, 0x6809, 0x8008, 0x4770)
        words(raster + 8, 0x7808, 0xb085, 0x2800, 0xd11d, 0x2600, 0x1df0, 0x30a9)
        words(raster + 0x2e, 0x2000)
        words(raster + 0x34, 0x2000)
        words(raster + 0x48, 0x2001, 0x7008)
        words(raster + 0x3a, 0x3701, 0x2f80, 0xdbed, 0x3601, 0x2e10, 0xdbe5)
        words(command + 2, 0x6809, 0x8008, 0x4770)
        words(data + 2, 0x6849, 0x8008, 0x4770)
        words(init + 8, 0x7800, 0x2700, 0x2410, 0x2801)
        words(init + 0x12, 0xd001, 0x2800, 0xd14e)
        words(primary, 0x2802, 0xd1fa, 0x20ae)
        words(primary + 0x10a, 0x60ef, 0x1c2f, 0x68f8, 0x30b0)
        words(primary + 0x116, 0x2200)
        words(primary + 0x128, 0x2000)
        words(primary + 0x12e, 0x2000)
        words(primary + 0x134, 0x3201, 0x2a80, 0xdbee)
        words(primary + 0x13a, 0x68f8, 0x3001, 0x60f8, 0x2810, 0xdbe4)

        def detect(candidate):
            with patch.object(boot_page_indirect, 'arm_b_target', return_value=reset), \
                    patch.object(boot_page_indirect, 'thumb_bl_target', side_effect=lambda _image, pc: calls.get(pc)), \
                    patch.object(boot_page_indirect, '_ports', return_value=(0x02000000, 0x02000002)):
                return boot_page_indirect.find_indirect_boot_page_profile(bytes(candidate))

        profile, reason = detect(image)
        self.assertEqual(reason, 'source-indirect-boot-page-candidate')
        self.assertEqual(profile['source_pcs'], {'selector': selector, 'owner': owner, 'reset': reset})
        self.assertEqual((profile['command_port'], profile['data_port']), (0x02000000, 0x02000002))
        changed = bytearray(image)
        changed[early + 0x20] ^= 1
        self.assertEqual(detect(changed), (None, 'indirect-boot-page-body-unverified'))
