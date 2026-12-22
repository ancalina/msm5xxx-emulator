"""Synthetic descriptor matrix scanner and projection checks."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.input import transport_projection as projection
from msm5xxx_emulator.detection.devices.input import legacy_descriptor_low5 as scanner
from msm5xxx_emulator.detection.devices.input.matrix import ASCII_KEY_EVENTS
from msm5xxx_emulator.detection.devices.input.transport_projection.matrix import (
    qemu_legacy_descriptor_low5_matrix_property,
)


class LegacyDescriptorMatrixTests(unittest.TestCase):
    def fixture(self):
        image = bytearray(0x1000)
        start, helper, sink = 0x100, 0x500, 0x80
        descriptor, event_table = 0x01001000, 0x0a00
        struct.pack_into('<3H', image, start + 2, 0xb5f0, 0x7910, 0x2800)
        scanner_ops = {
            0x1c: 0x2202, 0x1e: 0x8da1, 0x22: 0x85a1, 0x26: 0x6a22,
            0x28: 0x8011, 0x36: 0x89a1, 0x3e: 0x81a1, 0x42: 0x6822,
            0x4e: 0x6b60, 0x50: 0x8800, 0x52: 0x0940, 0x60: 0x1c20,
            0x82: 0x2400, 0x86: 0x2c04, 0x8e: 0x8db1, 0x90: 0x231e,
            0x94: 0x1c62, 0xee: 0x2c05, 0xf6: 0x8db1, 0x100: 0x6a32,
            0x110: 0x89b1, 0x116: 0x4399, 0x146: 0x8db1, 0x150: 0x6a32,
            0x182: 0x4399, 0x194: 0x6b70, 0x196: 0x8800, 0x198: 0x06c0,
            0x19a: 0x0ec0, 0x19c: 0x281f, 0x1a4: 0x6b71, 0x1a6: 0x8809,
            0x1a8: 0x0949, 0x1b8: 0x2306, 0x1bc: 0x4358, 0x1be: 0x391e,
            0x1c2: 0x5d07, 0x1c6: 0x3401, 0x1cc: 0x2c06, 0x1d0: 0xe759,
        }
        for offset, word in scanner_ops.items():
            struct.pack_into('<H', image, start + offset, word)
        helper_ops = {
            0: 0xb580, 8: 0x231e, 10: 0x8db9, 12: 0x4399, 14: 0x85b9,
            18: 0x6a3a, 0x22: 0x89b9, 0x24: 0x2301, 0x26: 0x029b,
            0x28: 0x4399, 0x2a: 0x81b9, 0x2e: 0x683a, 0x3e: 0x89b9,
            0x40: 0x2301, 0x42: 0x025b, 0x44: 0x4399, 0x46: 0x81b9,
            0x4a: 0x683a,
        }
        for offset, word in helper_ops.items():
            struct.pack_into('<H', image, helper + offset, word)
        calls = {start + 0x5a: helper, start + 0x1d2: helper}
        calls.update({start + offset: sink for offset in (0x80, 0xa0, 0xc0, 0x23e)})

        class Facts:
            def thumb_literal_value(self, at, register):
                return descriptor if (at, register) in ((start + 0x1a, 4), (helper + 6, 7)) else None

            def thumb_call_target(self, at):
                return calls.get(at)

        column_map = [0] * 32
        for column, sense in enumerate((30, 29, 27, 23, 15)):
            column_map[sense] = column
        events = list(ASCII_KEY_EVENTS) + [0] * 18
        functions = (
            patch.object(scanner, 'facts_for', return_value=Facts()),
            patch.object(scanner, '_descriptor_mmio_provenance', return_value={'kind': 'validated-scatter'}),
            patch.object(scanner, '_low5_senses', return_value=[(start + 0x194, 0x1e)]),
            patch.object(scanner, '_table_base', return_value=(0x900, column_map)),
            patch.object(scanner, '_event_table', return_value=(event_table, events)),
        )
        return image, start, descriptor, functions

    def test_scanner_shape_and_descriptor_properties_follow_code(self):
        image, start, descriptor, functions = self.fixture()
        with functions[0], functions[1], functions[2], functions[3], functions[4]:
            profile = scanner.find_legacy_descriptor_low5_matrix_scanner(bytes(image))
        self.assertIsNotNone(profile)
        assert profile is not None
        self.assertEqual(profile['descriptor_pointer'], descriptor)
        self.assertEqual(profile['row_ports'], [0x03000728, 0x03000720])
        self.assertEqual(profile['row_masks'], [0x1e, 0x600])
        self.assertEqual(profile['single_key_column_sense'], [30, 29, 27, 23, 15])
        profile['register'] = 0x0300072c
        profile['event_sink_validation'] = 'validated-raw-enqueue-callsites'
        changed = bytearray(image)
        changed[start + 0x194] ^= 1
        with functions[0], functions[1], functions[2], functions[3], functions[4]:
            self.assertIsNone(scanner.find_legacy_descriptor_low5_matrix_scanner(bytes(changed)))

        route = dict(controller_class='legacy-c80-two-bank-group10-v1', status=0x03000c80,
                     enable=0x03000c94, mask=0x200, outer_callback=0x1800,
                     handler=0x03800000)
        profile.update(timer_bridge=dict(scanner=start, initial=25, reload=25,
                                         outer_callback=0x1800, irq_route=route))
        config = SimpleNamespace(load_address=0, board_status_input=None,
            rex_tick_address=0x1800, rex_irq_handler_address=route['handler'],
            rex_irq_status_address=route['status'], rex_irq_enable_address=route['enable'])
        with (patch.object(projection, '_rex_legacy_irq_route_metadata_valid', return_value=True),
              patch.object(projection, 'find_legacy_descriptor_low5_matrix_scanner', return_value=profile)):
            self.assertEqual(qemu_legacy_descriptor_low5_matrix_property(bytes(image), config, profile),
                'matrix-halfword-five-wires=3000728:1e:3000720:600:453210:68808000,matrix-contact-input=300072c:10:10')
            changed_profile = {**profile, 'descriptor_pointer': descriptor + 4}
            self.assertIsNone(qemu_legacy_descriptor_low5_matrix_property(bytes(image), config, changed_profile))


if __name__ == '__main__':
    unittest.main()
