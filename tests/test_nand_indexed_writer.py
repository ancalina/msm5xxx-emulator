import struct
import unittest

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.registry import device_domain

nand_indexed44 = device_domain('display.nand_indexed44')


def synthetic_indexed44_stage():
    stage = bytearray(0x400)

    def word(at, value):
        struct.pack_into('<I', stage, at, value & 0xffffffff)

    def arm_ldr(at, register, pool):
        return 0xe59f0000 | (register << 12) | (pool - at - 8)

    def arm_branch(at, target, link=False, condition=14):
        return (condition << 28) | (0x0b000000 if link else 0x0a000000) | \
            (((target - at - 8) // 4) & 0xffffff)

    word(0, 0xea000006)
    boot = ((0x20, arm_ldr(0x20, 4, 0x1b4)), (0x24, 0xe4940004),
            (0x28, 0xe3500000), (0x2c, arm_branch(0x2c, 0x48, condition=0)),
            (0x30, 0xe321f0d2), (0x34, 0xe1a0e004), (0x38, 0xe321f0d3),
            (0x3c, 0xe12fff30), (0x40, 0xe3510000),
            (0x44, arm_branch(0x44, 0x24, condition=1)), (0x48, 0xe12fff1e))
    for at, value in boot:
        word(at, value)

    root = ((0x80, 0xe3a00000), (0x84, 0xe3a01000), (0x88, 0xe3a02000),
            (0x8c, arm_branch(0x8c, 0xc0, True)), (0x90, 0xe3a00000),
            (0x94, 0xe3a01000), (0x98, 0xe3a02c03),
            (0x9c, arm_ldr(0x9c, 3, 0xb0)), (0xa0, 0xe12fff33),
            (0xa4, 0xe12fff1e))
    for at, value in root:
        word(at, value)
    word(0xb0, 0x00000221)

    init = ((0xc0, arm_ldr(0xc0, 4, 0x140)), (0xc4, arm_ldr(0xc4, 5, 0x144)),
            (0xc8, 0xe3a02044), (0xcc, 0xe1c420b0),
            (0xd0, arm_ldr(0xd0, 2, 0x148)), (0xd4, 0xe1c520b0),
            (0xd8, 0xe3a02045), (0xdc, 0xe1c420b0),
            (0xe0, arm_ldr(0xe0, 2, 0x14c)), (0xe4, 0xe1c520b0),
            (0xe8, 0xe3a00000), (0xec, 0xe3a01000),
            (0xf0, 0xe3a02001), (0xf4, 0xe3a03001),
            (0xf8, arm_branch(0xf8, 0x160, True)), (0xfc, 0xe12fff1e))
    for at, value in init:
        word(at, value)
    for at, value in ((0x140, 0x30000000), (0x144, 0x30000080),
                      (0x148, 0x100), (0x14c, 0x100)):
        word(at, value)

    clear = ((0x160, 0xe3a00000), (0x164, 0xe3a01000),
             (0x168, 0xe3a02001), (0x16c, 0xe3a03001),
             (0x170, arm_ldr(0x170, 12, 0x1b0)), (0x174, 0xe12fff3c),
             (0x178, arm_ldr(0x178, 4, 0x1a0)),
             (0x17c, arm_ldr(0x17c, 5, 0x1a4)), (0x180, 0xe3a02022),
             (0x184, 0xe1c420b0), (0x188, 0xe3a02033),
             (0x18c, 0xe1c520b0), (0x190, 0xe3520000),
             (0x194, arm_branch(0x194, 0x18c, condition=1)),
             (0x198, 0xe12fff1e))
    for at, value in clear:
        word(at, value)
    for at, value in ((0x1a0, 0x30000000), (0x1a4, 0x30000080),
                      (0x1b0, 0x000001c1), (0x1b4, 0x100)):
        word(at, value)

    struct.pack_into('<8H2I', stage, 0x1c0, 0x2321, 0x4a03, 0x8013, 0x0209,
                     0x4308, 0x4a02, 0x8010, 0x4770, 0x30000000, 0x30000080)
    struct.pack_into('<13H', stage, 0x220, 0x4b32, 0x4798, 0x4c32, 0x4d33,
                     0x2222, 0x8022, 0x2704, 0x4e32, 0x8833, 0x802b,
                     0x3f01, 0xd1fb, 0x4770)
    for at, value in ((0x2ec, 0x000001c1), (0x2f0, 0x30000000),
                      (0x2f4, 0x30000080), (0x2f8, 0x306),
                      (0x100, 0x80), (0x104, 0)):
        word(at, value)
    struct.pack_into('<HHH4H', stage, 0x300, 2, 2, 4, 1, 2, 3, 4)
    return bytes(stage)


class NandIndexedWriterTests(unittest.TestCase):
    def test_asset_packet_must_fit_exact_dimensions(self):
        stage = bytearray(32)
        struct.pack_into('<HHH', stage, 4, 2, 2, 4)
        self.assertTrue(nand_indexed44._asset(bytes(stage), 4, 2, 2))
        self.assertFalse(nand_indexed44._asset(bytes(stage), 4, 3, 2))
        struct.pack_into('<H', stage, 8, 5)
        self.assertFalse(nand_indexed44._asset(bytes(stage), 4, 2, 2))

    def test_cursor_must_pack_y_above_x_and_write_both_halfwords(self):
        # Synthetic Thumb cursor with two literal-backed screen ports.
        ports = (0x1000, 0x2000)
        code = [0x2321, 0x4a03, 0x8013, 0x0209, 0x4308, 0x4a02, 0x8010, 0x4770]
        def cursor(words):
            facts = facts_for(struct.pack('<8H2I', *words, *ports))
            return nand_indexed44._cursor(facts, CodeAddress(0), ports)
        self.assertTrue(cursor(code))
        for index in (0, 3, 6):
            modified = code.copy()
            modified[index] ^= 1
            self.assertFalse(cursor(modified))

    def test_top_level_writer_follows_callback_and_rejects_a_changed_port(self):
        stage = synthetic_indexed44_stage()
        profile = {'stage_source': 0, 'stage_size': len(stage), 'evidence': []}
        result = nand_indexed44.find_nand_indexed44(stage, profile)
        self.assertEqual((result['protocol'], result['width'], result['height'],
                          result['command_port'], result['data_port']),
                         ('indexed44-rgb565', 2, 2, 0x30000000, 0x30000080))
        changed = bytearray(stage)
        struct.pack_into('<I', changed, 0x144, 0x30000084)
        self.assertIsNone(nand_indexed44.find_nand_indexed44(bytes(changed), profile))
