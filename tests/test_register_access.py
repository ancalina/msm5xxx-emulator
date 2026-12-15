"""Synthetic register access discovery."""
import struct
import unittest
from unittest.mock import patch

from capstone import arm as a
from msm5xxx_emulator.detection.facts import CodeAddress, FirmwareFacts, SymbolicValue
from msm5xxx_emulator.detection.register_access import _irq_vector_root, register_access, register_access_report
from msm5xxx_emulator.detection.value_query import register_value


class RegisterAccessTests(unittest.TestCase):
    def test_irq_vector_branch_and_truncated_target(self):
        image = bytearray(0x40)
        struct.pack_into('<I', image, 0x18, 0xea000002)
        self.assertEqual(_irq_vector_root(image), CodeAddress(0x28, 'arm'))
        self.assertIsNone(_irq_vector_root(image[:0x20]))

    def test_nonadjacent_thumb_access(self):
        image = bytearray(16)
        struct.pack_into('<4H', image, 0, 0x4802, 0x46c0, 0x7801, 0x4770)
        struct.pack_into('<I', image, 12, 0x03000a80)
        self.assertTrue(any(x.address == 0x03000a80 and x.pc == 4
                            for x in register_access(bytes(image))))

    def test_thumb_literal_immediate_and_test(self):
        image = bytearray(24)
        struct.pack_into('<6H', image, 0, 0x4804, 0x7901, 0x2208, 0x4211, 0x4770, 0)
        struct.pack_into('<I', image, 20, 0x03000000)
        access, = register_access(bytes(image))
        self.assertEqual((access.address, access.width, access.operation, access.tested_mask),
                         (0x03000004, 1, 'read', 8))

    def test_thumb_and_mask(self):
        image = bytearray(24)
        struct.pack_into('<6H', image, 0, 0x4804, 0x7901, 0x2208, 0x4011, 0x4770, 0)
        struct.pack_into('<I', image, 20, 0x03000000)
        access, = register_access(bytes(image))
        self.assertEqual(access.tested_mask, 8)

    def test_compare_read_with_itself_tests_no_bits(self):
        image = bytearray(24)
        struct.pack_into('<4H', image, 0, 0x4804, 0x7901, 0x4289, 0x4770)
        struct.pack_into('<I', image, 20, 0x03000000)
        access, = register_access(bytes(image))
        self.assertEqual(access.tested_mask, 0)

    def test_test_read_with_itself_tests_all_bits(self):
        image = bytearray(24)
        struct.pack_into('<4H', image, 0, 0x4804, 0x7901, 0x4209, 0x4770)
        struct.pack_into('<I', image, 20, 0x03000000)
        access, = register_access(bytes(image))
        self.assertEqual(access.tested_mask, 0xff)

    def test_arm_constructed_base_index_store_and_compare(self):
        words = (0xe3a00403, 0xe3800c01, 0xe3a01014, 0xe3a02055,
                 0xe18020b1, 0xe7d03001, 0xe3130004, 0xe3530000, 0xe12fff1e)
        image = struct.pack('<9I', *words)
        accesses = register_access(image)
        self.assertEqual([(x.address, x.width, x.operation, x.value, x.tested_mask) for x in accesses],
                         [(0x03000114, 2, 'write', 0x55, 0),
                          (0x03000114, 1, 'read', None, 0xff)])

    def test_thumb_register_offset_and_compare(self):
        image = bytearray(28)
        struct.pack_into('<7H', image, 0, 0x4805, 0x2104, 0x2255, 0x5242,
                         0x5c43, 0x2b00, 0x4770)
        struct.pack_into('<I', image, 24, 0x03000000)
        accesses = register_access(bytes(image))
        self.assertEqual([(x.address, x.operation, x.value, x.tested_mask) for x in accesses],
                         [(0x03000004, 'write', 0x55, 0),
                          (0x03000004, 'read', None, 0xff)])

    def test_arm_literal_immediate(self):
        image = struct.pack('<4I', 0xe59f0004, 0xe5d01004, 0xe12fff1e, 0x03000000)
        access, = register_access(image)
        self.assertEqual((access.pc, access.isa, access.address), (4, 'arm', 0x03000004))

    def test_arm_add_chain(self):
        image = struct.pack('<4I', 0xe3a00403, 0xe2800c01, 0xe5d01014, 0xe12fff1e)
        access, = register_access(image)
        self.assertEqual((access.pc, access.address), (8, 0x03000114))

    def test_store_value_is_limited_to_width(self):
        image = struct.pack('<5I', 0xe3a00403, 0xe3a02c01, 0xe3822055,
                            0xe5c02000, 0xe12fff1e)
        access, = register_access(image)
        self.assertEqual((access.width, access.value), (1, 0x55))

    def test_mmio_read_is_not_folded_from_overlapping_image_bytes(self):
        base = 0x03000000
        image = bytearray(32)
        struct.pack_into('<4H', image, 0, 0x6801, 0x6041, 0x2900, 0x4770)
        struct.pack_into('<I', image, 24, 0x12345678)
        facts = FirmwareFacts(bytes(image), base=base)
        ranges = ((base, base + 0x2000),)
        normal = facts.function(CodeAddress(base), initial_registers={a.ARM_REG_R0: base + 24}, symbolic_registers={})
        normal_write, = (item for item in normal.symbolic_accesses if item.operation == 'write')
        self.assertEqual(normal_write.value, SymbolicValue.const(0x12345678))
        function = facts.function(CodeAddress(base), initial_registers={a.ARM_REG_R0: base + 24},
                                  symbolic_registers={}, _volatile_ranges=ranges)
        write, = (item for item in function.symbolic_accesses if item.operation == 'write')
        self.assertEqual(write.value.kind, 'load')
        use = CodeAddress(base + 4)
        self.assertEqual(register_value(facts, function, use, a.ARM_REG_R1), SymbolicValue.const(0x12345678))
        value = register_value(facts, function, use, a.ARM_REG_R1, _volatile_ranges=ranges)
        self.assertEqual((value.kind, value.site), ('load', CodeAddress(base)))

    def test_atlas_keeps_overlapping_register_reads_volatile(self):
        image = bytearray(40)
        struct.pack_into('<5I', image, 0, 0xe3a00020, 0xe5901000, 0xe5801004,
                         0xe3510000, 0xe12fff1e)
        struct.pack_into('<I', image, 32, 0x12345678)
        module = 'msm5xxx_emulator.detection.register_access.'
        with patch(module + '_RANGES', ((0x20, 0x40),)), patch(module + '_near_range', lambda value: 0x20 <= value < 0x40):
            read, write = register_access(bytes(image))
        self.assertEqual((read.operation, read.tested_mask), ('read', 0xffffffff))
        self.assertEqual((write.operation, write.value), ('write', None))

    def test_literal_pool_overlapping_register_range_is_not_rom(self):
        image = bytearray(40)
        struct.pack_into('<3I', image, 0, 0xe59f0018, 0xe5901000, 0xe12fff1e)
        struct.pack_into('<I', image, 32, 0x20)
        module = 'msm5xxx_emulator.detection.register_access.'
        with patch(module + '_RANGES', ((0x20, 0x40),)), patch(module + '_near_range', lambda value: 0x20 <= value < 0x40):
            self.assertEqual(register_access(bytes(image)), ())

    def test_volatile_literal_pool_does_not_seed_function_values(self):
        image = bytearray(36)
        struct.pack_into('<3H', image, 0, 0x4807, 0x7801, 0x4770)
        struct.pack_into('<I', image, 32, 0x03000000)
        facts = FirmwareFacts(bytes(image))
        self.assertEqual(len(facts.function(CodeAddress(0)).literals), 1)
        function = facts.function(CodeAddress(0), symbolic_registers={}, _volatile_ranges=((0x20, 0x40),))
        self.assertEqual(function.literals, ())

    def test_thumb_immediate_base_and_unknown_offset(self):
        # movs r0, #3; lsls r0, r0, #24; ldrb r1, [r0, #4]
        image = struct.pack('<4H', 0x2003, 0x0600, 0x7901, 0x4770)
        access, = register_access(image)
        self.assertEqual(access.address, 0x03000004)
        # An unknown index cannot be treated as zero.
        image = struct.pack('<4H', 0x2003, 0x0600, 0x5c41, 0x4770)
        self.assertEqual(register_access(image), ())

    def test_thumb_adr_then_pointer_load(self):
        image = struct.pack('<4HI', 0xa001, 0x6800, 0x7901, 0x4770, 0x03000000)
        access, = register_access(image)
        self.assertEqual((access.pc, access.address), (4, 0x03000004))

    def test_index_known_before_literal_base(self):
        image = struct.pack('<4HI', 0x2104, 0x4801, 0x5c42, 0x4770, 0x03000000)
        access, = register_access(image)
        self.assertEqual((access.pc, access.address), (4, 0x03000004))

    def test_adjacent_accesses_survive_root_budget(self):
        image = struct.pack('<HHI', 0x4800, 0x7801, 0x03000000) * 300
        report = register_access_report(image)
        self.assertTrue(report.truncated)
        found = {item.pc for item in report.accesses
                 if item.isa == 'thumb' and item.address == 0x03000000}
        self.assertEqual(found, set(range(2, len(image), 8)))

    def test_truncated_and_unrelated(self):
        self.assertEqual(register_access(b'\x00\x03'), ())
        self.assertEqual(register_access(bytes(128)), ())

    def test_register_range_end_and_access_width(self):
        for last, outside in ((0x03001fff, 0x03002000), (0x048000ff, 0x04800100)):
            with self.subTest(address=last):
                self.assertEqual(len(register_access(struct.pack('<HHI', 0x4800, 0x7801, last))), 1)
                self.assertEqual(register_access(struct.pack('<HHI', 0x4800, 0x8801, last)), ())
                self.assertEqual(register_access(struct.pack('<HHI', 0x4800, 0x7801, outside)), ())

    def test_base_below_second_range_with_immediate_offset(self):
        image = struct.pack('<HHI', 0x4800, 0x6a41, 0x047ffffc)
        access, = register_access(image)
        self.assertEqual((access.address, access.width), (0x04800020, 4))

    def test_report_is_memoized(self):
        image = struct.pack('<HHI', 0x4800, 0x7801, 0x03000000)
        self.assertIs(register_access_report(image), register_access_report(image))

    def test_discovery_limit_is_reported(self):
        image = struct.pack('<2I', 0x03000000, 0x03000000)
        with patch('msm5xxx_emulator.detection.register_access._MAX_POOL_MATCHES', 1):
            report = register_access_report(image)
        self.assertTrue(report.truncated)


if __name__ == '__main__':
    unittest.main()
