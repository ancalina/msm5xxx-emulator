"""Synthetic register access discovery."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from capstone import arm as a
from msm5xxx_emulator.detection.fact_register_access_discovery import _code_evidenced_roots
from msm5xxx_emulator.detection.facts import CodeAddress, FirmwareFacts, SymbolicValue
from msm5xxx_emulator.detection.register_access import (RegisterAccess, _irq_vector_root,
                                                        _near_range, _THUMB_MOV,
                                                        _select_roots,
                                                        _reset_vector_root,
                                                        register_access, register_access_report)
from msm5xxx_emulator.detection.register_access_roots import (direct_needs_cfg,
                                                              root_analysis_mode,
                                                              standalone_probe_read)
from msm5xxx_emulator.detection.value_query import register_value


class RegisterAccessTests(unittest.TestCase):
    def test_select_roots_orders_string_and_numeric_evidence_buckets(self):
        vector, numeric, code = (CodeAddress(0, 'arm'), CodeAddress(4, 'thumb'),
                                 CodeAddress(8, 'thumb'))
        roots = _select_roots((code, numeric, vector),
                              {'code_root': {code}, 0x03000f0c: {numeric},
                               'irq_vec': {vector}})
        self.assertEqual(roots, (vector, numeric, code))

    def test_code_root_evidence_uses_function_prologues_and_direct_calls(self):
        image = bytearray(3008)
        struct.pack_into('<H', image, 0, 0xb510)
        struct.pack_into('<H', image, 1102, 0xb510)
        struct.pack_into('<2H', image, 2500, 0xf000, 0xf8f8)
        roots = {CodeAddress(4, 'thumb'), CodeAddress(1100, 'thumb'),
                 CodeAddress(2200, 'thumb'), CodeAddress(3000, 'thumb')}
        self.assertEqual(_code_evidenced_roots(image, roots),
                         {CodeAddress(4, 'thumb'), CodeAddress(1100, 'thumb'),
                          CodeAddress(3000, 'thumb')})

    def test_code_root_evidence_keeps_near_indirect_thumb_targets(self):
        image = bytearray(0x5000)
        struct.pack_into('<H', image, 0x400, 0x4798)  # BLX r3
        struct.pack_into('<H', image, 0x1400, 0x4720)  # BX r4
        roots = {CodeAddress(0x800, 'thumb'), CodeAddress(0x1800, 'thumb'),
                 CodeAddress(0x3200, 'thumb')}
        self.assertEqual(_code_evidenced_roots(image, roots),
                         {CodeAddress(0x800, 'thumb'), CodeAddress(0x1800, 'thumb')})

    def test_indirectly_called_thumb_root_survives_probe_limit(self):
        image = bytearray(0x140)
        struct.pack_into('<2H', image, 0, 0x4b45, 0x4798)  # Load table entry; BLX r3.
        struct.pack_into('<H', image, 0x20, 0x481f)
        struct.pack_into('<20H', image, 0x22, *([0x46c0] * 20))
        struct.pack_into('<2H', image, 0x4a, 0x6801, 0x4770)
        struct.pack_into('<I', image, 0xa0, 0x03000000)
        struct.pack_into('<I', image, 0x118, 0x21)
        report = register_access_report(bytes(image))
        self.assertTrue(any((access.pc, access.address, access.operation) ==
                            (0x4a, 0x03000000, 'read') for access in report.accesses))

    def test_irq_vector_branch_and_truncated_target(self):
        image = bytearray(0x40)
        struct.pack_into('<I', image, 0x18, 0xea000002)
        self.assertEqual(_irq_vector_root(image), CodeAddress(0x28, 'arm'))
        self.assertIsNone(_irq_vector_root(image[:0x20]))

    def test_reset_vector_branch_and_thumb_literal(self):
        image = bytearray(0x40)
        struct.pack_into('<I', image, 0, 0xea000006)
        self.assertEqual(_reset_vector_root(image), CodeAddress(0x20, 'arm'))
        struct.pack_into('<I', image, 0, 0xe59ff000)
        struct.pack_into('<I', image, 8, 0x21)
        self.assertEqual(_reset_vector_root(image), CodeAddress(0x20, 'thumb'))
        self.assertIsNone(_reset_vector_root(image[:4]))

    def test_reset_vector_root_scans_register_accesses(self):
        image = bytearray(0x40)
        struct.pack_into('<I', image, 0, 0xea000006)
        struct.pack_into('<3I', image, 0x20, 0xe59f0010, 0xe5901000, 0xe12fff1e)
        struct.pack_into('<I', image, 0x38, 0x03000004)
        report = register_access_report(bytes(image))
        self.assertTrue(any((item.pc, item.address, item.operation) == (0x24, 0x03000004, 'read')
                            for item in report.accesses))

    def test_thumb_mov_lsl_pair_is_prefiltered(self):
        image = struct.pack('<4H', 0x2003, 0x0600, 0x7901, 0x4770)
        self.assertEqual([match.start() for match in _THUMB_MOV.finditer(image)], [0])

    def test_nonadjacent_thumb_access(self):
        image = bytearray(16)
        struct.pack_into('<4H', image, 0, 0x4802, 0x46c0, 0x7801, 0x4770)
        struct.pack_into('<I', image, 12, 0x03000a80)
        self.assertTrue(any(x.address == 0x03000a80 and x.pc == 4
                            for x in register_access(bytes(image))))

    def test_straight_line_direct_access_avoids_cfg(self):
        image = struct.pack('<4HI', 0x4801, 0x7801, 0x4770, 0x46c0, 0x03000000)
        with patch.object(FirmwareFacts, 'function', side_effect=AssertionError('unexpected CFG scan')):
            access, = register_access(image)
        self.assertEqual((access.pc, access.address, access.operation), (2, 0x03000000, 'read'))

    def test_thumb_literal_immediate_and_test(self):
        image = bytearray(24)
        struct.pack_into('<6H', image, 0, 0x4804, 0x7901, 0x2208, 0x4211, 0x4770, 0)
        struct.pack_into('<I', image, 20, 0x03000000)
        access, = register_access(bytes(image))
        self.assertEqual((access.address, access.width, access.operation, access.tested_mask),
                         (0x03000004, 1, 'read', 8))

    def test_thumb_literal_at_maximum_reach_is_a_root(self):
        image = bytearray(1028)
        struct.pack_into('<3H', image, 0, 0x48ff, 0x7801, 0x4770)
        struct.pack_into('<I', image, 1024, 0x03000000)
        access, = register_access(bytes(image))
        self.assertEqual((access.pc, access.address), (2, 0x03000000))

    def test_thumb_adr_at_maximum_reach_is_a_root(self):
        image = bytearray(1028)
        struct.pack_into('<4H', image, 0, 0xa0ff, 0x6800, 0x7801, 0x4770)
        struct.pack_into('<I', image, 1024, 0x03000000)
        access, = register_access(bytes(image))
        self.assertEqual((access.pc, access.address), (4, 0x03000000))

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

    def test_thumb_in_place_pointer_adjustment(self):
        for op, offset in ((0x3160, 0x68), (0x3960, -0x58)):
            with self.subTest(op=op):
                image = struct.pack('<4HI', 0x4901, op, 0x7208, 0x4770, 0x03000100)
                access, = register_access(image)
                self.assertEqual((access.pc, access.address, access.width, access.operation),
                                 (4, 0x03000100 + offset, 1, 'write'))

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
        discovery = 'msm5xxx_emulator.detection.fact_register_access_discovery.'
        with patch(module + '_RANGES', ((0x20, 0x40),)), patch(module + '_near_range', lambda value: 0x20 <= value < 0x40), \
             patch(discovery + '_RANGES', ((0x20, 0x40),)), patch(discovery + '_near_range', lambda value: 0x20 <= value < 0x40):
            read, write = register_access(bytes(image))
        self.assertEqual((read.operation, read.tested_mask), ('read', 0xffffffff))
        self.assertEqual((write.operation, write.value), ('write', None))

    def test_literal_pool_overlapping_register_range_is_not_rom(self):
        image = bytearray(40)
        struct.pack_into('<3I', image, 0, 0xe59f0018, 0xe5901000, 0xe12fff1e)
        struct.pack_into('<I', image, 32, 0x20)
        module = 'msm5xxx_emulator.detection.register_access.'
        discovery = 'msm5xxx_emulator.detection.fact_register_access_discovery.'
        with patch(module + '_RANGES', ((0x20, 0x40),)), patch(module + '_near_range', lambda value: 0x20 <= value < 0x40), \
             patch(discovery + '_RANGES', ((0x20, 0x40),)), patch(discovery + '_near_range', lambda value: 0x20 <= value < 0x40):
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
        # The reset vector roots this immediate-only function in executable code.
        image = bytearray(0x50)
        struct.pack_into('<II', image, 0, 0xe51ff004, 0x41)
        struct.pack_into('<4H', image, 0x40, 0x2003, 0x0600, 0x7901, 0x4770)
        access, = register_access(bytes(image))
        self.assertEqual(access.address, 0x03000004)
        # A shift that does not construct a chip-window base is not a root.
        non_chip_sequence = struct.pack('<4H', 0x2003, 0x05c0, 0x7901, 0x4770)
        report = register_access_report(non_chip_sequence)
        self.assertEqual(report.candidate_roots, 0)
        with patch('msm5xxx_emulator.detection.fact_register_access_discovery._MAX_OPCODE_PROBES', 0):
            report = register_access_report(non_chip_sequence)
        self.assertFalse(report.truncated)
        # An immediate-only root in the reset-vector function covers the second window.
        struct.pack_into('<4H', image, 0x40, 0x2009, 0x05c0, 0x7901, 0x4770)
        access, = register_access(bytes(image))
        self.assertEqual(access.address, 0x04800004)
        # An unknown index cannot be treated as zero.
        struct.pack_into('<4H', image, 0x40, 0x2003, 0x0600, 0x5c41, 0x4770)
        self.assertEqual(register_access(bytes(image)), ())

    def test_write_only_root_skips_read_mask_analysis(self):
        image = struct.pack('<4HI', 0x2001, 0x4801, 0x6001, 0x4770, 0x03000660)
        with patch('msm5xxx_emulator.detection.register_access._tests',
                   side_effect=AssertionError('write-only root has no read masks')), \
             patch.object(FirmwareFacts, 'function',
                          side_effect=AssertionError('closed direct write needs no CFG')):
            access, = register_access(image)
        self.assertEqual((access.address, access.operation), (0x03000660, 'write'))

    def test_direct_write_followed_by_cbz_keeps_branch_target_read(self):
        image = struct.pack('<6HI', 0x4802, 0x6001, 0xb102, 0x4770,
                            0x6842, 0x4770, 0x03000660)
        accesses = register_access(image)
        self.assertEqual([(item.address, item.operation) for item in accesses],
                         [(0x03000660, 'write'), (0x03000664, 'read')])

    def test_direct_layout_read_needs_no_cfg(self):
        access = RegisterAccess(2, 'thumb', 0x03000f14, 4, 'read')
        self.assertFalse(direct_needs_cfg(None, CodeAddress(0, 'thumb'), (access,)))

    def test_root_read_without_test_or_branch_skips_cfg(self):
        image = bytearray(12)
        struct.pack_into('<4H', image, 0, 0x4801, 0x46c0, 0x6801, 0x4770)
        struct.pack_into('<I', image, 8, 0x03000620)
        with patch.object(FirmwareFacts, 'function',
                          side_effect=AssertionError('unmasked status read needs no CFG')):
            report = register_access_report(bytes(image))
        access, = report.accesses
        self.assertEqual((access.address, access.operation, access.tested_mask),
                         (0x03000620, 'read', 0))
        self.assertFalse(report.truncated)

    def test_root_read_after_cbz_keeps_alternate_access_path(self):
        image = struct.pack('<6HI', 0x4802, 0xb10a, 0x6801, 0x4770,
                            0x6841, 0x4770, 0x03000620)
        accesses = register_access(image)
        self.assertEqual([(item.address, item.operation) for item in accesses],
                         [(0x03000620, 'read'), (0x03000624, 'read')])

    def test_direct_read_ignores_unrelated_stack_load(self):
        image = struct.pack('<4HI', 0x4801, 0x7801, 0x9900, 0x4770, 0x03000004)
        access = RegisterAccess(2, 'thumb', 0x03000004, 1, 'read')
        self.assertFalse(direct_needs_cfg(FirmwareFacts(image), CodeAddress(0, 'thumb'), (access,)))

    def test_direct_write_ignores_unrelated_flags(self):
        image = struct.pack('<4HI', 0x4801, 0x6001, 0x2201, 0x4770, 0x03000004)
        access = RegisterAccess(2, 'thumb', 0x03000004, 4, 'write')
        self.assertFalse(direct_needs_cfg(FirmwareFacts(image), CodeAddress(0, 'thumb'), (access,)))

    def test_branch_return_without_access_needs_no_cfg(self):
        image = struct.pack('<4HI', 0x4801, 0xd000, 0x4770, 0x4770, 0x03000000)
        mode = root_analysis_mode(FirmwareFacts(image), CodeAddress(0, 'thumb'), _near_range)
        self.assertIsNone(mode)

    def test_conditional_store_paths_finish_without_cfg(self):
        image = bytearray(28)
        struct.pack_into('<3I', image, 0, 0xe59f0010, 0x15801000, 0xe12fff1e)
        struct.pack_into('<I', image, 24, 0x03000660)
        accesses = []
        mode = root_analysis_mode(FirmwareFacts(bytes(image)), CodeAddress(0, 'arm'),
                                  _near_range, access_out=accesses)
        self.assertEqual(mode, 'standalone')
        self.assertEqual([item[3] for item in accesses], ['write'])

    def test_unresolved_root_is_incomplete_without_budget_truncation(self):
        image = bytearray(16)
        struct.pack_into('<3H', image, 0, 0x4802, 0x4700, 0x4770)
        struct.pack_into('<I', image, 12, 0x03000000)
        result = SimpleNamespace(instructions=(CodeAddress(0, 'thumb'),), literals=(),
                                 accesses=(), symbolic_accesses=(), truncated=False,
                                 unresolved=True, complete=False)
        with patch.object(FirmwareFacts, 'function', return_value=result):
            report = register_access_report(bytes(image))
        self.assertEqual(report.incomplete_roots, 1)
        self.assertFalse(report.truncated)

    def test_incomplete_root_does_not_cover_later_literal_seed(self):
        image = bytearray(0x40)
        struct.pack_into('<I', image, 0, 0xea000006)
        struct.pack_into('<3H', image, 0x30, 0x4801, 0x6001, 0x4770)
        struct.pack_into('<I', image, 0x38, 0x03000660)
        vector = CodeAddress(0x20, 'arm')
        seed = CodeAddress(0x30, 'thumb')
        incomplete = SimpleNamespace(entry=vector, instructions=(seed,), calls=(), literals=(),
                                     accesses=(), symbolic_accesses=(), truncated=True,
                                     unresolved=(), complete=False)
        with patch.object(FirmwareFacts, 'function', return_value=incomplete):
            report = register_access_report(bytes(image))
        self.assertIn((0x32, 0x03000660, 'write'),
                      [(item.pc, item.address, item.operation) for item in report.accesses])

    def test_incomplete_root_covers_literal_seed_only_after_matching_access(self):
        image = bytearray(0x30)
        struct.pack_into('<I', image, 0, 0xe59ff000)
        struct.pack_into('<I', image, 8, 0x21)
        struct.pack_into('<4H', image, 0x20, 0x46c0, 0x4801, 0x6801, 0x4770)
        struct.pack_into('<I', image, 0x28, 0x03000b14)
        original = FirmwareFacts.function
        entries = []

        def function(facts, entry, *args, **kwargs):
            entries.append(entry)
            return original(facts, entry, *args, **kwargs)

        with patch.object(FirmwareFacts, 'function', new=function), \
                patch('msm5xxx_emulator.detection.register_access._VECTOR_ROOT_BUDGET', 3):
            report = register_access_report(bytes(image))
        self.assertEqual(entries, [CodeAddress(0x20, 'thumb')])
        self.assertTrue(any((item.pc, item.address, item.operation) ==
                            (0x24, 0x03000b14, 'read')
                            for item in report.accesses))

    def test_branch_to_literal_pool_skips_data(self):
        image = struct.pack('<4HI', 0x4801, 0x6001, 0xd000, 0x4770, 0x03000660)
        accesses = []
        self.assertEqual(root_analysis_mode(FirmwareFacts(image), CodeAddress(0, 'thumb'),
                                            _near_range, access_out=accesses), 'standalone')
        self.assertEqual([item[3] for item in accesses], ['write'])

    def test_branch_write_paths_finish_without_cfg(self):
        image = bytearray(28)
        struct.pack_into('<7H', image, 0, 0x4805, 0xd002, 0x4770, 0x46c0,
                         0x46c0, 0x6001, 0x4770)
        struct.pack_into('<I', image, 24, 0x03000004)
        with patch.object(FirmwareFacts, 'function', side_effect=AssertionError('unexpected CFG scan')):
            access, = register_access(bytes(image))
        self.assertEqual((access.pc, access.address, access.operation), (10, 0x03000004, 'write'))

    def test_long_branch_path_falls_back_to_cfg(self):
        image = bytearray(132)
        struct.pack_into('<H', image, 0, 0x481f)
        struct.pack_into('<H', image, 2, 0xd01f)
        struct.pack_into('<H', image, 4, 0x4770)
        struct.pack_into('<12H', image, 68, *([0x46c0] * 10), 0x6001, 0x4770)
        struct.pack_into('<I', image, 128, 0x03000004)
        access, = register_access(bytes(image))
        self.assertEqual((access.pc, access.address, access.operation), (88, 0x03000004, 'write'))

    def test_live_copy_reaches_distant_access_before_dead_suffix(self):
        image = bytearray(0x2000)
        struct.pack_into('<4H', image, 0, 0x4840, 0x6001, 0x4602, 0x2000)
        struct.pack_into('<80H', image, 8, *([0x46c0] * 80))
        struct.pack_into('<4H', image, 0xa8, 0x6853, 0x2b00, 0x2200, 0x2300)
        struct.pack_into('<I', image, 0x104, 0x03000660)
        report = register_access_report(bytes(image))
        self.assertFalse(report.truncated)
        self.assertEqual([(item.address, item.tested_mask) for item in report.accesses],
                         [(0x03000660, 0), (0x03000664, 0xffffffff)])

    def test_clobbered_branch_still_participates_in_join(self):
        image = struct.pack('<8HI', 0x4803, 0x6001, 0xd002, 0x2000,
                            0x46c0, 0x46c0, 0x6841, 0x4770, 0x03000660)
        self.assertEqual([item.pc for item in register_access(image)], [2])

    def test_pre_seed_branch_selects_symbolic_root_budget(self):
        image = bytearray(28)
        struct.pack_into('<8H', image, 0, 0x2104, 0xe001, 0x46c0, 0x46c0,
                         0x4803, 0x7802, 0x4610, 0x4770)
        struct.pack_into('<I', image, 24, 0x03000000)
        facts = FirmwareFacts(bytes(image))
        self.assertEqual(root_analysis_mode(facts, CodeAddress(0, 'thumb'), _near_range,
                                            state_at=CodeAddress(8, 'thumb')), 'symbolic')
        self.assertEqual(root_analysis_mode(facts, CodeAddress(8, 'thumb'), _near_range), 'concrete')

    def test_root_probe_reports_straightline_register_access(self):
        image = struct.pack('<4HI', 0x4801, 0x7801, 0x4770, 0x46c0, 0x03000f14)
        accesses = []
        mode = root_analysis_mode(FirmwareFacts(image), CodeAddress(0, 'thumb'),
                                  _near_range, access_out=accesses)
        self.assertEqual(mode, 'concrete')
        self.assertEqual(accesses, [(CodeAddress(2, 'thumb'), 0x03000f14, 1, 'read', None)])

    def test_root_probe_reaches_access_after_eight_instructions(self):
        image = bytearray(32)
        struct.pack_into('<H', image, 0, 0x4806)
        for pc in range(2, 20, 2):
            struct.pack_into('<H', image, pc, 0x46c0)
        struct.pack_into('<2H', image, 20, 0x7801, 0x4770)
        struct.pack_into('<I', image, 28, 0x03000f14)
        accesses = []
        mode = root_analysis_mode(FirmwareFacts(bytes(image)), CodeAddress(0, 'thumb'),
                                  _near_range, access_out=accesses)
        self.assertEqual(mode, 'concrete')
        self.assertEqual(accesses, [(CodeAddress(20, 'thumb'), 0x03000f14, 1, 'read', None)])

    def test_revision_status_read_keeps_cfg_mask_analysis(self):
        image = struct.pack('<4HI', 0x4801, 0x7801, 0x4770, 0x46c0, 0x03000fb0)
        accesses = []
        mode = root_analysis_mode(FirmwareFacts(image), CodeAddress(0, 'thumb'),
                                  _near_range, access_out=accesses)
        self.assertEqual(mode, 'concrete')
        self.assertEqual(accesses, [(CodeAddress(2, 'thumb'), 0x03000fb0, 1,
                                     'read', None)])

    def test_straightline_mmio_write_finishes_without_cfg(self):
        image = struct.pack('<4HI', 0x4801, 0x6001, 0x4770, 0x46c0, 0x03000004)
        accesses = []
        instructions = []
        mode = root_analysis_mode(FirmwareFacts(image), CodeAddress(0, 'thumb'),
                                  _near_range, access_out=accesses,
                                  instructions_out=instructions)
        self.assertEqual(mode, 'standalone')
        self.assertEqual(accesses, [(CodeAddress(2, 'thumb'), 0x03000004, 4,
                                     'write', None)])
        self.assertEqual(instructions, [CodeAddress(0, 'thumb'), CodeAddress(2, 'thumb'),
                                        CodeAddress(4, 'thumb')])
        access, = register_access(image)
        self.assertEqual((access.pc, access.address, access.operation),
                         (2, 0x03000004, 'write'))

    def test_root_probe_resolves_constant_index_before_literal_base(self):
        image = struct.pack('<4HI', 0x2104, 0x4801, 0x5c42, 0x4770, 0x03000000)
        accesses = []
        initial = {}
        facts = FirmwareFacts(image)
        mode = root_analysis_mode(facts, CodeAddress(0, 'thumb'),
                                  _near_range, access_out=accesses,
                                  state_at=CodeAddress(2, 'thumb'), state_out=initial)
        self.assertEqual(mode, 'concrete')
        self.assertEqual(initial[a.ARM_REG_R1], 4)
        self.assertEqual(accesses, [(CodeAddress(4, 'thumb'), 0x03000004, 1,
                                     'read', None)])
        self.assertTrue(standalone_probe_read(facts, accesses, CodeAddress(2, 'thumb')))

    def test_scan_uses_preseed_cfg_after_cbz_or_cbnz(self):
        for branch in (0xb10a, 0xb90a):
            with self.subTest(branch=branch):
                image = struct.pack('<10HI', 0x46c0, branch, 0x2104, 0xe000,
                                    0x2104, 0x4802, 0x5c43, 0x4770, 0x46c0,
                                    0x46c0, 0x03000000)
                self.assertTrue(any((item.address, item.operation) ==
                                    (0x03000004, 'read')
                                    for item in register_access(image)))

    def test_root_probe_rejects_incomplete_preseed_state(self):
        image = bytearray(28)
        struct.pack_into('<6H', image, 0, 0x4804, 0x6801, 0x4804,
                         0x7802, 0x4770, 0x46c0)
        struct.pack_into('<II', image, 20, 0x00001000, 0x03000000)
        complete = []
        root_analysis_mode(FirmwareFacts(bytes(image)), CodeAddress(0, 'thumb'),
                           _near_range, state_at=CodeAddress(4, 'thumb'),
                           state_out={}, state_complete_out=complete)
        self.assertEqual(complete, [False])

    def test_read_followed_by_test_and_branch_keeps_mask_analysis(self):
        image = bytearray(28)
        struct.pack_into('<8H', image, 0, 0x4805, 0x7901, 0x2208, 0x4211,
                         0xd000, 0x46c0, 0x4770, 0x46c0)
        struct.pack_into('<I', image, 24, 0x03000000)
        access, = register_access(bytes(image))
        self.assertEqual((access.address, access.tested_mask), (0x03000004, 8))

    def test_standalone_read_test_mask_avoids_cfg(self):
        image = bytearray(28)
        struct.pack_into('<5H', image, 0, 0x4805, 0x7901, 0x2208, 0x4211, 0x4770)
        struct.pack_into('<I', image, 24, 0x03000000)
        with patch.object(FirmwareFacts, 'function',
                          side_effect=AssertionError('closed probe needs no CFG')):
            access, = register_access(bytes(image))
        self.assertEqual((access.address, access.operation, access.tested_mask),
                         (0x03000004, 'read', 8))

    def test_cbz_before_seed_keeps_preseed_cfg_context(self):
        image = bytearray(24)
        struct.pack_into('<10H', image, 0, 0x2104, 0xb103, 0x2108, 0x4803,
                         0x5c42, 0x4770, 0x46c0, 0x46c0, 0x46c0, 0x46c0)
        struct.pack_into('<I', image, 20, 0x03000000)
        instructions = []
        state = {}
        complete = []
        mode = root_analysis_mode(FirmwareFacts(bytes(image)), CodeAddress(0, 'thumb'),
                                  _near_range, instructions_out=instructions,
                                  state_at=CodeAddress(6, 'thumb'), state_out=state,
                                  state_complete_out=complete)
        self.assertEqual(mode, 'symbolic')
        self.assertIn(CodeAddress(6, 'thumb'), instructions)
        self.assertEqual(complete, [False])

    def test_cbz_after_write_keeps_branch_target_access(self):
        image = bytearray(28)
        struct.pack_into('<12H', image, 0, 0x4805, 0x6001, 0xb103, 0x4770,
                         0x7802, 0x4770, 0x46c0, 0x46c0, 0x46c0, 0x46c0,
                         0x46c0, 0x46c0)
        struct.pack_into('<I', image, 24, 0x03000fb0)
        accesses = register_access(bytes(image))
        self.assertTrue(any((item.pc, item.address, item.operation) ==
                            (8, 0x03000fb0, 'read') for item in accesses))

    def test_special_accesses_keep_later_cfg_access(self):
        facts = FirmwareFacts(struct.pack('<4H', 0x6001, 0x6001, 0x6802, 0x4770))
        for access in (RegisterAccess(2, 'thumb', 0x03000b14, 4, 'write'),
                       RegisterAccess(2, 'thumb', 0x03000fb0, 4, 'read')):
            with self.subTest(address=access.address, operation=access.operation):
                self.assertTrue(direct_needs_cfg(facts, CodeAddress(0, 'thumb'), (access,)))

    def test_concrete_use_stays_concrete_after_probe_limit(self):
        image = struct.pack('<2H30HI', 0x480f, 0x6801, *([0x46c0] * 30), 0x03000000)
        facts = FirmwareFacts(image)
        self.assertEqual(root_analysis_mode(facts, CodeAddress(0, 'thumb'), _near_range), 'concrete')

    def test_nonliteral_load_clears_stale_chip_pointer(self):
        image = struct.pack('<6HI', 0x4802, 0x6808, 0x7802, 0x4770, 0x46c0, 0x46c0, 0x03000000)
        facts = FirmwareFacts(image)
        self.assertIsNone(root_analysis_mode(facts, CodeAddress(0, 'thumb'), _near_range))

    def test_empty_root_probe_stops_before_a_later_literal_function(self):
        image = struct.pack('<6HI', 0xbf00, 0xbf00, 0xbf00, 0xbf00, 0x4800,
                            0x6801, 0x03000000)
        instructions = []
        self.assertIsNone(root_analysis_mode(FirmwareFacts(image),
                                             CodeAddress(0, 'thumb'), _near_range,
                                             instructions_out=instructions))
        self.assertEqual([pc.address for pc in instructions], [0, 2, 4, 6])
        self.assertTrue(any((access.address, access.operation) ==
                            (0x03000000, 'read') for access in register_access(image)))

    def test_root_write_check_keeps_a_later_nonadjacent_read(self):
        image = struct.pack('<12HI', 0x4805, 0x6001, 0x46c0, 0x46c0, 0x46c0,
                            0x46c0, 0x46c0, 0x46c0, 0x6802, 0x2a00, 0x4770,
                            0xbf00, 0x03000000)
        probed = []
        reason = []
        self.assertEqual(root_analysis_mode(FirmwareFacts(image),
                                            CodeAddress(0, 'thumb'), _near_range,
                                            access_out=probed, reason_out=reason),
                         'concrete')
        self.assertEqual(reason, [])
        self.assertEqual([item[3] for item in probed], ['write', 'read'])
        record = RegisterAccess(probed[0][0].address, 'thumb', 0x03000000, 4, 'write')
        self.assertTrue(direct_needs_cfg(FirmwareFacts(image),
                                         CodeAddress(0, 'thumb'), (record,)))
        self.assertTrue(any((access.address, access.operation) ==
                            (0x03000000, 'read') for access in register_access(image)))

    def test_thumb_adr_then_pointer_load(self):
        image = struct.pack('<4HI', 0xa001, 0x6800, 0x7901, 0x4770, 0x03000000)
        access, = register_access(image)
        self.assertEqual((access.pc, access.address), (4, 0x03000004))

    def test_index_known_before_literal_base(self):
        image = struct.pack('<4HI', 0x2104, 0x4801, 0x5c42, 0x4770, 0x03000000)
        access, = register_access(image)
        self.assertEqual((access.pc, access.address), (4, 0x03000004))

    def test_adjacent_accesses_survive_root_budget(self):
        image = struct.pack('<4HI', 0x4801, 0x7801, 0x4770, 0, 0x03000000) * 193
        report = register_access_report(image)
        self.assertFalse(report.truncated)
        self.assertGreater(report.candidate_roots, 192)
        found = {item.pc for item in report.accesses
                 if item.isa == 'thumb' and item.address == 0x03000000}
        self.assertEqual(found, set(range(2, len(image), 12)))

    def test_identical_straightline_code_copies_keep_each_access(self):
        page = bytearray(0x1000)
        struct.pack_into('<4HI', page, 0x20, 0x4801, 0x4602, 0x7911,
                         0x4770, 0x03000000)
        image = bytes(page * 5)
        accesses = register_access(image)
        found = {item.pc for item in accesses if item.address == 0x03000004}
        self.assertTrue({0x1024, 0x2024, 0x3024}.issubset(found))

    def test_unreachable_data_like_access_is_skipped(self):
        image = struct.pack('<4HI', 0x4801, 0x4770, 0x7801, 0x4770, 0x03000000)
        report = register_access_report(image)
        self.assertEqual(report.accesses, ())
        self.assertFalse(report.truncated)

    def test_vector_function_literal_pool_decoy_is_skipped(self):
        image = bytearray(0x44)
        struct.pack_into('<I', image, 0, 0xe59ff000)
        struct.pack_into('<I', image, 8, 0x21)
        struct.pack_into('<3H', image, 0x20, 0x4801, 0xe005, 0x4770)
        struct.pack_into('<H', image, 0x28, 0x4804)
        struct.pack_into('<H', image, 0x2a, 0x7801)
        struct.pack_into('<I', image, 0x3c, 0x03000000)
        self.assertEqual(register_access(bytes(image)), ())

    def test_branch_target_inside_literal_pool_remains_code(self):
        image = bytearray(0x44)
        struct.pack_into('<I', image, 0, 0xe59ff000)
        struct.pack_into('<I', image, 8, 0x21)
        struct.pack_into('<3H', image, 0x20, 0x4801, 0xe001, 0x4770)
        struct.pack_into('<3H', image, 0x28, 0x4804, 0x7801, 0x4770)
        struct.pack_into('<I', image, 0x3c, 0x03000000)
        self.assertTrue(any((item.pc, item.address, item.operation) ==
                            (0x2a, 0x03000000, 'read')
                            for item in register_access(bytes(image))))

    def test_branch_gap_can_hold_an_indirect_function_root(self):
        image = bytearray(0x44)
        struct.pack_into('<I', image, 0, 0xe59ff000)
        struct.pack_into('<I', image, 8, 0x21)
        struct.pack_into('<H', image, 0x20, 0xe006)
        struct.pack_into('<3H', image, 0x24, 0x4805, 0x7801, 0x4770)
        struct.pack_into('<H', image, 0x30, 0x4770)
        struct.pack_into('<I', image, 0x3c, 0x03000000)
        self.assertTrue(any(access.address == 0x03000000 and access.pc == 0x26
                            for access in register_access(bytes(image))))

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

    def test_launch_and_atlas_cache_separate_reports_in_either_order(self):
        from msm5xxx_emulator.detection.chip_layout import chip_layout

        for launch_first in (True, False):
            image = bytearray(0x108)
            struct.pack_into('<2H', image, 0, 0x4840, 0x6001)
            struct.pack_into('<80H', image, 4, *([0x46c0] * 80))
            struct.pack_into('<2H', image, 164, 0x6841, 0x4770)
            struct.pack_into('<I', image, 0x104, 0x03000660 + 4 * launch_first)
            image = bytes(image)
            if not launch_first:
                register_access_report(image)
            with patch('msm5xxx_emulator.detection.register_access.register_flow',
                       side_effect=AssertionError('atlas started during launch')):
                chip_layout(image)
                launch = register_access_report(image, launch=True)
            atlas = register_access_report(image)
            self.assertTrue(launch.truncated)
            self.assertFalse(atlas.truncated)
            self.assertEqual([item.pc for item in launch.accesses], [2])
            self.assertEqual([item.pc for item in atlas.accesses], [2, 164])

    def test_report_is_memoized(self):
        image = struct.pack('<HHI', 0x4800, 0x7801, 0x03000000)
        self.assertIs(register_access_report(image), register_access_report(image))

    def test_overlapping_pool_windows_share_discovery_budget(self):
        image = struct.pack('<4H3I', 0x4803, 0x6801, 0x4770, 0x46c0,
                            0x03000000, 0x03000004, 0x03000008)
        with patch('msm5xxx_emulator.detection.fact_register_access_discovery._MAX_POOL_MATCHES', 2):
            report = register_access_report(image)
        self.assertFalse(report.truncated)
        self.assertEqual([item.address for item in report.accesses], [0x03000008])

    def test_indirect_chip_target_is_not_executable_image_data(self):
        image = bytearray(0x80)
        struct.pack_into('<3I', image, 0, 0xe59fc000, 0xe12fff1c, 0x40)
        struct.pack_into('<2I', image, 0x40, 0xe5dc1004, 0xe12fff1e)
        module = 'msm5xxx_emulator.detection.register_access.'
        discovery = 'msm5xxx_emulator.detection.fact_register_access_discovery.'
        with patch(module + '_RANGES', ((0x40, 0x50),)), patch(discovery + '_RANGES', ((0x40, 0x50),)), \
             patch(module + '_near_range', lambda value: 0x40 <= value < 0x50), \
             patch(discovery + '_near_range', lambda value: 0x40 <= value < 0x50):
            self.assertEqual(register_access(bytes(image)), ())

    def test_discovery_limit_is_reported(self):
        image = struct.pack('<2I', 0x03000000, 0x03000000)
        with patch('msm5xxx_emulator.detection.fact_register_access_discovery._MAX_POOL_MATCHES', 1):
            report = register_access_report(image)
        self.assertTrue(report.truncated)


if __name__ == '__main__':
    unittest.main()
