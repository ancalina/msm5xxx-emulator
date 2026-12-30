"""Synthetic good-block stage selection and boot plan ownership."""

import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.registry import device_domain
from test_nand_indexed_writer import synthetic_indexed44_stage


def linked_driver_image():
    """Build synthetic reset, copied-driver, table-call and raw NAND bytes."""
    high = 0xffff0000
    image = bytearray(4 * 32 * 528)

    def word(at, value):
        struct.pack_into('<I', image, at, value & 0xffffffff)

    def literal(at, register, pool):
        return 0xe59f0000 | (register << 12) | (pool - at - 8)

    def branch(at, target, condition=14):
        return (condition << 28) | 0x0a000000 | (((target - at - 8) // 4) & 0xffffff)

    def copy_loop(at, source, destination, size, pool):
        code = (literal(at, 0, pool), literal(at + 4, 1, pool + 4),
                literal(at + 8, 2, pool + 8), 0xe1a08000, 0xe1a09001,
                0xe1a0a002, 0xe08aa008, 0xe8b800ff, 0xe8a900ff,
                0xe158000a, branch(at + 40, at + 28, 11))
        for offset, value in enumerate(code):
            word(at + offset * 4, value)
        for offset, value in enumerate((source, destination, size)):
            word(pool + offset * 4, value)
        return at + 44

    word(0, literal(0, 0, 0x300))
    word(4, 0xe1a0d000)
    word(8, literal(8, 0, 0x304))
    word(12, 0xe12fff30)
    at = copy_loop(0x10, high + 0x400, 0x01000000, 0x100, 0x308)
    at = copy_loop(at, high + 0x500, 0x01000100, 0x40, 0x314)
    word(at, literal(at, 0, 0x320))
    word(at + 4, 0xe12fff30)
    word(at + 8, 0xe12fff1e)
    for offset, value in ((0x300, 0x64000210), (0x304, 0x64000101),
                          (0x320, 0x01000000), (0x324, 0x64000300),
                          (0x328, 0x80001600)):
        word(offset, value)

    for offset, value in ((0, literal(0, 0, 0x30)), (4, 0xe12fff30),
                          (8, literal(8, 0, 0x34)), (12, 0xe12fff30),
                          (16, 0xe12fff1e), (0x30, 0x01000041),
                          (0x34, 0x01000051)):
        word(0x400 + offset, value)
    struct.pack_into('<4H', image, 0x440, 0x480f, 0x4780, 0x4770, 0)
    struct.pack_into('<H', image, 0x450, 0x4770)
    struct.pack_into('<14H', image, 0x460, 0x4e09, 0x2400, 0x2501, 0x2040,
                     0x4360, 0x1980, 0x6a41, 0x4788, 0x2800, 0xd1ff,
                     0x3401, 0x42ac, 0xdbf3, 0x4770)
    word(0x480, 0x01000061)
    word(0x488, 0x01000100)
    table = [0] * 16
    table[9] = 0x01000051
    struct.pack_into('<16I', image, 0x500, *table)

    struct.pack_into('<5I', image, 16384, 11, 22, 2, 0, 16384)
    stage = synthetic_indexed44_stage()
    image[32768:32768 + len(stage)] = stage
    image[4 * 32 * 512:] = b'\xff' * (len(image) - 4 * 32 * 512)
    return bytes(image)


class RelocatedNandTests(unittest.TestCase):
    def setUp(self):
        self.probe = device_domain('storage.boot_nand_probe')
        self.image = bytearray(4 * 32 * 528)
        self.record = (11, 22, 16384)
        struct.pack_into('<5I', self.image, 16384, 11, 22, 2, 0, 16384)
        self.image[65536:] = b'\xff' * 2048

    def test_header_and_each_first_pair_of_markers_are_required(self):
        profile = self.probe._stage(self.image, 4, self.record)
        self.assertEqual((profile['stage_source'], profile['stage_size']), (32768, 16384))
        for pos in (16384, 16388, 16392, 16396, 16400, 66053, 66069, 66565, 66581):
            changed = self.image.copy()
            changed[pos] ^= 1
            self.assertIsNone(self.probe._stage(changed, 4, self.record))
        self.assertIsNone(self.probe._stage(self.image[:-1], 4, self.record))

    def test_top_level_probe_requires_the_linked_table_call(self):
        image = linked_driver_image()
        self.assertEqual(len(list(self.probe._drivers(image))), 1)
        with patch.object(self.probe, '_part', return_value=(4, 0x12348000)), \
                patch.object(self.probe, '_load_record', return_value=self.record):
            profile = self.probe.find_byte_boot(image)
            self.assertEqual((profile['stage_source'], profile['stage_size'],
                              profile['identity_status']), (32768, 16384, 0x12348000))
            changed = bytearray(image)
            struct.pack_into('<H', changed, 0x46e, 0x4708)  # BX removes the table call.
            self.assertIsNone(self.probe.find_byte_boot(bytes(changed)))

    def test_relocated_driver_and_display_must_agree_on_loaded_bytes(self):
        image = linked_driver_image()
        storage = device_domain('storage.boot_nand')
        cfg = SimpleNamespace(image_kind='firmware', file_size=len(image),
            load_address=0, entry=0, image_offset=0, ram_base=0x01000000,
            flash_size=0x01000000, ram_size=0x00800000)
        with patch.object(self.probe, '_part', return_value=(4, 0x12348000)), \
                patch.object(self.probe, '_load_record', return_value=self.record):
            plan = storage.machine_plan(image, image, cfg)
            binding = device_domain('storage.boot_nand_projection').project(plan)
            self.assertIn('bootstrap-nand-byte-marker=1', binding.machine)
            self.assertEqual(binding.machine.count('bootstrap-nand-id-status='), 1)
            self.assertIn('bootstrap-nand-id-status=305430528', binding.machine)
            self.assertEqual([claim.start for claim in plan.capabilities[0].claims
                              if claim.shared_resource == 'indexed44-stream'],
                             [0x30000000, 0x30000080])
            for pos in (16384, 40000, 66581):
                other = bytearray(image)
                other[pos] ^= 1
                self.assertFalse(storage.machine_plan(image, bytes(other), cfg).capabilities)
            changed = bytearray(image)
            struct.pack_into('<I', changed, 32768 + 0x144, 0x30000084)
            self.assertFalse(storage.machine_plan(bytes(changed), bytes(changed), cfg).capabilities)
