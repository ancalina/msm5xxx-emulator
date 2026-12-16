"""Synthetic sleep routine that waits on the 0x03000740 counter."""
import unittest
from unittest import mock
import struct
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.rex.block import (detect_controller_layout,
    enabled_controller_layout, has_620_timer_counter_reads, machine_properties)
from msm5xxx_emulator.detection.registry import device_domain

from msm5xxx_emulator.detection.devices.rex.sleep_counter import find_sleep_counter_wait


def image(counter=0x03000740, retry='00ab0220185e0028f8d0'):
    reader = bytearray.fromhex('90b5104b071c18780f4c01222270197822701a78')
    reader = reader.ljust(0x44, bytes(1))
    reader[0x44:] = counter.to_bytes(4, 'little')
    # bl back to the reader at offset 0, then the retry test
    caller = bytes.fromhex('fff7daff' + retry)
    return bytes(reader) + caller


class SleepCounterTests(unittest.TestCase):
    def test_needs_the_counter_literal_and_the_zero_retry(self):
        self.assertEqual(find_sleep_counter_wait(image()), 0)
        self.assertIsNone(find_sleep_counter_wait(image(counter=0x03000744)))
        self.assertIsNone(find_sleep_counter_wait(image(retry='00ab0220185e0028f8d1')))

    def test_irq_layout_from_synthetic_register_accesses(self):
        for base in (0x03000620, 0x03000fb0, 0x03000c80):
            with self.subTest(base=base):
                firmware = bytearray(0x300)
                mask = 8 if base == 0x03000620 else 0x14
                words = [0x4f07, 0x8838, 0x88b8, 0x8038, 0x80b8,
                         0x8000 | (mask // 2 << 6) | 0x38,
                         0x8000 | ((mask + 4) // 2 << 6) | 0x38, 0x4770]
                struct.pack_into('<8H', firmware, 0x100, *words)
                struct.pack_into('<I', firmware, 0x120, base)
                self.assertEqual(detect_controller_layout(bytes(firmware)), (base, 2))
                self.assertEqual(enabled_controller_layout(bytes(firmware)),
                                 None if base == 0x03000620 else (base, 2))
                if base == 0x03000c80:
                    for offset, mask_bit in ((0x180, 1), (0x19c, 2)):
                        struct.pack_into('<3I', firmware, offset, 0x03000ccc, 0x03000cc4, mask_bit)
                    self.assertEqual(detect_controller_layout(bytes(firmware)), (base, 3))
                    struct.pack_into('<I', firmware, 0x19c, 0x03000cc8)
                    self.assertEqual(detect_controller_layout(bytes(firmware)), (base, 2))
                struct.pack_into('<H', firmware, 0x108, 0x46c0)
                self.assertIsNone(detect_controller_layout(bytes(firmware)))

    def test_620_irq_layout_requires_the_timer_arm_sequence(self):
        firmware = bytearray(0x300)
        mask = 8
        words = [0x4f07, 0x8838, 0x88b8, 0x8038, 0x80b8,
                 0x8000 | (mask // 2 << 6) | 0x38,
                 0x8000 | ((mask + 4) // 2 << 6) | 0x38, 0x4770]
        struct.pack_into('<8H', firmware, 0x100, *words)
        struct.pack_into('<I', firmware, 0x120, 0x03000620)
        self.assertEqual(detect_controller_layout(bytes(firmware)), (0x03000620, 2))
        self.assertIsNone(enabled_controller_layout(bytes(firmware)))

        # LDR r7, =0x030006e0; MOVS r0, #2; STRB r0, [r7].
        struct.pack_into('<4H', firmware, 0x200, 0x4f07, 0x2002, 0x7038, 0x4770)
        struct.pack_into('<I', firmware, 0x220, 0x030006e0)
        self.assertEqual(enabled_controller_layout(bytes(firmware)), (0x03000620, 2))
        self.assertFalse(has_620_timer_counter_reads(bytes(firmware)))
        self.assertEqual(machine_properties(bytes(firmware), SimpleNamespace()), [])
        config = SimpleNamespace(rex_static_controller_experimental=True)
        self.assertEqual(machine_properties(bytes(firmware), config), [])
        config = SimpleNamespace(
            rex_static_controller_experimental=False, rex_tick_ms=5,
            rex_irq_mask=0x0200, rex_irq_status_address=0x03000620,
            rex_irq_enable_address=0x03000628,
            rex_irq_arm_address=0x030006e0,
        )
        self.assertEqual(machine_properties(bytes(firmware), config), [])

        config = SimpleNamespace(
            rex_irq_status_address=None, rex_irq_enable_address=None,
            rex_irq_arm_address=None, rex_irq_mask=0, rex_tick_ms=None,
            rex_basic_irq_profile=None, detection_notes=[],
            rex_static_controller_experimental=True,
        )
        route = '3000620:3000628:30006e0:200:4c4b40'
        host = SimpleNamespace(
            config=config, rex_w1c_profile=route, rex_c80_profile=None,
            rex_stack_w1c_profile=None, rex_a80_plan=None,
        )
        machine = device_domain('rex.selection').project_controller(
            host, 'test-machine', bytes(firmware))
        self.assertEqual(machine, 'test-machine,rex-irq=' + route)

        # A code-linked repeated byte read uses the physical timer counter.
        struct.pack_into('<4H', firmware, 0x240,
                         0x4b03, 0x7818, 0x7819, 0x4770)
        struct.pack_into('<I', firmware, 0x250, 0x030006e0)
        self.assertTrue(has_620_timer_counter_reads(bytes(firmware)))
        single_read = bytearray(firmware)
        struct.pack_into('<H', single_read, 0x244, 0x7019)
        self.assertFalse(has_620_timer_counter_reads(bytes(single_read)))
        machine = device_domain('rex.selection').project_controller(
            host, 'test-machine', bytes(firmware))
        self.assertEqual(machine, 'test-machine,chip-irq-controller=3000620:2')
        selection = device_domain('rex.selection')
        self.assertTrue(selection.loaded_controller_matches(
            host, bytes(firmware), len(firmware), None))
        changed_loaded = bytearray(firmware)
        struct.pack_into('<H', changed_loaded, 0x244, 0x7019)
        self.assertFalse(selection.loaded_controller_matches(
            host, bytes(changed_loaded), len(changed_loaded), None))

        struct.pack_into('<H', firmware, 0x240, 0x46c0)
        config = SimpleNamespace(
            rex_irq_status_address=None, rex_irq_enable_address=None,
            rex_irq_arm_address=None, rex_irq_mask=0, rex_tick_ms=None,
            rex_basic_irq_profile=None, detection_notes=[],
        )
        host = SimpleNamespace(
            config=config, rex_w1c_profile=None, rex_c80_profile=None,
            rex_stack_w1c_profile=None, rex_a80_plan=None,
        )
        with mock.patch.object(selection, 'a80_machine_plan', return_value=object()), \
                mock.patch.object(selection, 'a80_machine_properties', return_value=''):
            machine = selection.project_controller(
                host, 'test-machine', bytes(firmware))
        self.assertEqual(
            machine, 'test-machine,rex-irq=3000620:3000628:30006e0:200:4c4b40')

        struct.pack_into('<H', firmware, 0x202, 0x2003)
        self.assertIsNone(enabled_controller_layout(bytes(firmware)))

    def test_irq_layout_from_rebased_driver_and_descriptors(self):
        firmware = bytearray(0x300)
        base = 0x03000fb0
        struct.pack_into('<6H', firmware, 0x100, 0x4f07, 0x8a38, 0x8ab8,
                         0x8238, 0x82b8, 0x4770)
        struct.pack_into('<I', firmware, 0x120, base - 0x10)
        for offset, mask_bit in ((0x180, 1), (0x19c, 2)):
            struct.pack_into('<3I', firmware, offset, base, base + 0x14, mask_bit)
        self.assertEqual(detect_controller_layout(bytes(firmware)), (base, 2))
        struct.pack_into('<I', firmware, 0x19c, base + 4)
        self.assertIsNone(detect_controller_layout(bytes(firmware)))

    def test_counter_requires_c80_code_and_unclaimed_address(self):
        firmware = bytearray(image().ljust(0x124, bytes(1)))
        # Synthetic Thumb literal load, two status reads, two ACKs, two masks.
        struct.pack_into('<8H', firmware, 0x100, 0x4f07, 0x8838, 0x88b8,
                         0x8038, 0x80b8, 0x82b8, 0x8338, 0x4770)
        struct.pack_into('<I', firmware, 0x120, 0x03000c80)
        config = SimpleNamespace()
        self.assertEqual(machine_properties(bytes(firmware), config),
                         ['chip-irq-controller=3000c80:2', 'chip-sleep-counter=on'])
        struct.pack_into('<I', firmware, 0x120, 0x03000620)
        self.assertEqual(machine_properties(bytes(firmware), config), [])
        struct.pack_into('<I', firmware, 0x120, 0x03000c80)
        struct.pack_into('<H', firmware, 0x10c, 0x46c0)
        self.assertEqual(machine_properties(bytes(firmware), config), [])
        struct.pack_into('<H', firmware, 0x10c, 0x8338)
        config.board_revision_register = 0x03000740
        self.assertEqual(machine_properties(bytes(firmware), config), ['chip-irq-controller=3000c80:2'])


if __name__ == '__main__':
    unittest.main()
