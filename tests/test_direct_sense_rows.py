"""Electrical geometry survives direct byte reads and copied unlabeled grids."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from test_sparse_rows import _image, _put16, _put32, _branch
from msm5xxx_emulator.detection.devices.input.sparse_rows import sparse_row_property
from msm5xxx_emulator.detection.devices.input.transport_projection.halfword import matrix_input_command
from msm5xxx_emulator.detection.devices.input import sparse_rows
from msm5xxx_emulator.core.config import BoardStatusInput


def fixture():
    image = _image()
    _branch(image, 0x502, 2, 0x5c4)  # every sense path loads its GPIO base
    _put16(image, 0x5ea, 0xbd80)  # POP {r7,pc}: close the original scan CFG
    # Reuse the proven reset copy, but fetch both lookup tables from its RAM
    # destination. The byte input is a direct GPIO read instead of D+34.
    for site in range(0x800, 0x900, 4):
        value = struct.unpack_from('<I', image, site)[0]
        value = {0x03000720: 0x03000660, 0x03000724: 0x03000664,
                 0x1800: 0x01000800, 0x1900: 0x01000900}.get(value, value)
        _put32(image, site, value)
    _put32(image, 0x1134, 0x0300066c)
    _put32(image, 0x7f0, 0x03000660)
    for site in (0x41e, 0x5c6):
        _put16(image, site, 0x4800 | ((0x7f0 - ((site + 4) & ~3)) // 4))
        _put16(image, site + 2, 0x7b00)  # LDRB r0,[r0,#12]
    image[0x1800:0x1818] = bytes(range(0x80, 0x98))
    return image


class DirectSenseRowsTests(unittest.TestCase):
    def test_registered_ram_state_load_before_push_is_part_of_the_entry(self):
        image = fixture()
        _put16(image, 0x3fe, 0x4900 | ((0x7e0 - 0x400) // 4))
        _put32(image, 0x7e0, 0x01000200)
        _put32(image, 0x7e4, 0x3ff)
        for pc, word in ((0x400, 0xb5f0), (0x402, 0x7948), (0x404, 0x2800),
                         (0x410, 0x2700), (0x5ea, 0xbcf0), (0x5ec, 0xbc08), (0x5ee, 0x4718)):
            _put16(image, pc, word)
        _branch(image, 0x406, 0, 0x410)
        from test_sparse_rows import _unconditional
        _unconditional(image, 0x408, 0x5ea)
        config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                 ram_size=0x800000, flash_size=len(image))
        value, profile = sparse_row_property(bytes(image), config)
        self.assertIsNotNone(value)
        self.assertEqual(profile['entry'], 0x3fe)
        self.assertIn((0x7e4, 4), profile['dependencies'])
        _put32(image, 0x7e4, 0x401)
        from msm5xxx_emulator.detection.devices.input.source_flow import literal_state_entry
        self.assertIsNone(literal_state_entry(bytes(image), 0x400, config.ram_base, config.ram_size))

    def test_held_gpio_pointer_comes_from_immutable_descriptor_fields(self):
        image = fixture()
        _put32(image, 0x1104, 0x03000660)
        _put16(image, 0x41e, 0x6866)  # LDR r6,[r4,#4].
        _put16(image, 0x420, 0x7b30)
        _put16(image, 0x5c6, 0x46c0)
        _put16(image, 0x5c8, 0x7b30)
        config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                 ram_size=0x800000, flash_size=len(image))
        value, profile = sparse_row_property(bytes(image), config)
        self.assertIsNotNone(value)
        self.assertEqual(profile['sense_address'], 0x0300066c)
        changed = bytearray(image)
        for pc, register, pool, value in ((0x410, 4, 0x7d0, 0x01000100),
                                         (0x412, 0, 0x7d4, 0x03000664)):
            _put16(changed, pc, 0x4800 | register << 8 | ((pool - ((pc + 4) & ~3)) // 4))
            _put32(changed, pool, value)
        _put16(changed, 0x414, 0x6060)  # Change D+4 before loading the held pointer.
        self.assertEqual(sparse_row_property(bytes(changed), config), (None, None))
        _put32(image, 0x1104, 0x03000664)
        self.assertEqual(sparse_row_property(bytes(image), config), (None, None))

    def test_gpio_base_held_across_rows_is_not_the_sample_destination(self):
        image = fixture()
        config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                 ram_size=0x800000, flash_size=len(image))
        _, original = sparse_row_property(bytes(image), config)
        _put16(image, 0x41e, 0x4e00 | ((0x7f0 - ((0x41e + 4) & ~3)) // 4))
        _put16(image, 0x420, 0x7b30)  # LDRB r0,[r6,#12].
        _put16(image, 0x5c6, 0x46c0)  # Keep the GPIO base from the presence path.
        _put16(image, 0x5c8, 0x7b30)
        value, profile = sparse_row_property(bytes(image), config)
        self.assertIsNotNone(value)
        for key in ('rows', 'columns', 'row_ports', 'row_masks', 'row_wire_order', 'sense_address'):
            self.assertEqual(profile[key], original[key])
        _put32(image, 0x7f0, 0x03000664)
        self.assertEqual(sparse_row_property(bytes(image), config), (None, None))

    def test_optional_auxiliary_owner_does_not_replace_an_existing_input(self):
        image = fixture()
        config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                 ram_size=0x800000, flash_size=len(image), board_status_input=None)
        original, profile = sparse_row_property(image, config)
        self.assertIsNotNone(original)
        profile['auxiliary_status'] = dict(address=0x0300066c, mask=16, level=16,
                                           width=1, active_level=0)
        with patch.object(sparse_rows, 'find_sparse_row_scanners', return_value=[profile]):
            value, _ = sparse_row_property(image, config)
            self.assertEqual(value, original + ',board-status-input=300066c:10:10')
            config.board_status_input = BoardStatusInput(0x03000720, 1, 1)
            value, retained = sparse_row_property(image, config)
            self.assertEqual(value, original)
            self.assertEqual(retained['auxiliary_reject_reason'], 'existing-board-status-owner')

    def test_all_high_scan_slot_is_not_a_sixth_physical_row(self):
        image = fixture()
        clears = [pc for pc in range(0x500, 0x5c4, 2)
                  if struct.unpack_from('<H', image, pc)[0] == 0x4388]
        self.assertEqual(len(clears), 6)
        _put16(image, clears[-1], 0x4308)  # final arm leaves all rows high
        config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                 ram_size=0x800000, flash_size=len(image))
        value, profile = sparse_row_property(image, config)
        self.assertIsNotNone(value)
        self.assertEqual(profile['rows'], 5)
        self.assertEqual(profile['scan_slot_count'], 6)
        self.assertEqual(profile['scan_slot_order'], [0, 1, 2, 3, 4])
        self.assertEqual(profile['inactive_scan_slots'], [5])
        self.assertEqual(profile['row_wire_order'], [2, 0, 4, 1, 3])
        self.assertEqual(profile['event_codes'],
                         [0x80 + column * 6 + row for column in range(4) for row in range(5)])
        self.assertEqual(matrix_input_command(profile, (None, 4, 3), True)[2:], bytes((3, 7)))

    def test_copied_unlabeled_grid_retains_physical_geometry(self):
        config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                 ram_size=0x800000, flash_size=0x5000)
        image = fixture()
        value, profile = sparse_row_property(image, config)
        self.assertIsNotNone(value)
        self.assertEqual((profile['rows'], profile['columns']), (6, 4))
        self.assertEqual(profile['row_ports'], [0x03000660, 0x03000664])
        self.assertEqual(profile['row_masks'], [0x15, 0x2a])
        self.assertEqual(profile['row_wire_order'], [2, 0, 5, 1, 4, 3])
        self.assertFalse(profile['labels_verified'])
        self.assertEqual(profile['event_codes'], list(range(0x80, 0x98)))
        self.assertTrue(any(at == 0x01000800 for at, _ in profile['ram_dependencies']))
        self.assertEqual(matrix_input_command(profile, (None, 0, 0), True)[2:], bytes((2, 14)))
        # A source table outside the proven reset-copy destination is rejected.
        for site in range(0x800, 0x8f0, 4):
            if struct.unpack_from('<I', image, site)[0] == 0x01000900:
                _put32(image, site, 0x01002000)
        self.assertEqual(sparse_row_property(image, config), (None, None))
