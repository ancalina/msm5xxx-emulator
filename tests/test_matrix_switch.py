"""Keep a source-proved switch separate from row wires and key labels."""
import struct
from types import SimpleNamespace
import unittest
from unittest import mock

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.devices.input import matrix_switch
from msm5xxx_emulator.detection.devices.input.released_contact import append_row_contact_properties
from test_table_rows import _bl


def fixture():
    image = bytearray(0x1000)
    def word(at, value):
        struct.pack_into('<H', image, at, value)
    def literal(at, register, pool, value):
        word(at, 0x4800 | register << 8 | (pool - ((at + 4) & ~3)) // 4)
        struct.pack_into('<I', image, pool, value)
    word(0x100, 0xb500)
    _bl(image, 0x102, 0x200)
    literal(0x106, 0, 0x480, 0x0300072c)
    word(0x108, 0x8800)
    _bl(image, 0x10a, 0x300)
    word(0x10e, 0xbc08)
    word(0x110, 0x4718)
    word(0x200, 0x4770)
    word(0x300, 0xb500)
    literal(0x302, 1, 0x500, 0x01000400)
    word(0x304, 0x7a0a)  # Read the switch-controlled acceptance byte.
    literal(0x306, 1, 0x504, 0x01000600)
    word(0x308, 0x7088)  # Store the original r0 event argument.
    word(0x30a, 0xbc08)
    word(0x30c, 0x4718)
    struct.pack_into('<I', image, 0x824, 0x03000728)
    profile = dict(grammar='table-row-halfword-seven-v1', descriptor=0x01000100,
        descriptor_source=0x800, presence_site=0x108,
        row_ports=[0x03000724, 0], row_masks=[0x7f00, 0], sense_address=0x0300072c)
    literals = {offset: 0x01000500 for offset in matrix_switch._LITERALS}
    literals.update({0: profile['descriptor'], 18: 0x01000400})
    proof = dict(literals=literals, calls={106: 0x400, 112: 0x300, 162: 0x300},
                 pools=[(0x700, 0x704)])
    return image, profile, proof


class MatrixSwitchTests(unittest.TestCase):
    def test_rom_record_switch_requires_a_disjoint_pin_and_original_queue(self):
        from test_sparse_rows import _mapped_irq_helper
        image, profile, _ = fixture()
        profile.update(descriptor_size=0x48, wire_registers=[0x03000670, 0x03000670, 0x03000674],
            row_ports=[0x03000660, 0x03000664], row_masks=[0x6600, 0x203], sense_address=0x03000670)
        struct.pack_into('<I', image, 0x814, 0x03000664)
        _mapped_irq_helper(image, 0x400, enable=False)
        _mapped_irq_helper(image, 0x420, enable=True)
        proof = dict(literals={0: profile['descriptor'], 0xc: 0x01000400,
                              0x4c: 0x01000700, 0x6c: 0x01000800},
            calls={0x3c: 0x400, 0x58: 0x300, 0x5e: 0x300, 0x66: 0x420, 0x6e: 0x600},
            pools=[(0x700, 0x710)])
        config = SimpleNamespace(flash_size=len(image), ram_base=0x01000000,
                                 ram_size=0x800000, board_status_input=None)
        with mock.patch.object(matrix_switch, 'match_thumb_contract',
                               side_effect=lambda _image, entry, *_a, **_k: proof if entry == 0x200 else None):
            switch = matrix_switch.matrix_switch_input(bytes(image), profile, config)
            self.assertEqual((switch['address'], switch['mask'], switch['default']), (0x03000664, 4, 0))
            self.assertEqual((switch['high_equal_scans'], switch['low_equal_scans']), (4, 4))
            self.assertEqual(switch['matrix_event_sink_sites'], [0x10a])
            profile.update(auxiliary_status=dict(address=0x03000670, mask=16, level=16),
                switch_input=switch, switch_input_contract={'grammar': switch['source']})
            value = append_row_contact_properties('matrix', profile, config)
            self.assertIn('board-status-input-peer=3000664:4:0', value)
            profile['row_masks'][1] |= 4
            self.assertIsNone(matrix_switch.matrix_switch_input(bytes(image), profile, config))
            profile['row_masks'][1] &= ~4
            image.extend(bytes(0x40))
            _mapped_irq_helper(image, 0xff0, enable=True)
            proof['calls'][0x66] = 0xff0
            # The veneer entry fits in flash; its ARM body extends past it.
            self.assertIsNone(matrix_switch.matrix_switch_input(bytes(image), profile, config))

    def test_literal_contract_still_requires_owned_calls_pins_and_consumer(self):
        image, profile, proof = fixture()
        config = SimpleNamespace(flash_size=len(image), ram_base=0x01000000,
                                 ram_size=0x800000, board_status_input=None)
        slot = 0
        def contract(_image, entry, expected, *_args, **_kwargs):
            return proof if entry == 0x200 and expected['sha256'] == matrix_switch._CONTRACTS[slot][1] else None
        with mock.patch.object(matrix_switch, 'match_thumb_contract', side_effect=contract):
            actual = matrix_switch.matrix_switch_input(bytes(image), profile, config)
            self.assertEqual((actual['address'], actual['mask'], actual['default']), (0x03000728, 2, 2))
            self.assertEqual((actual['high_event'], actual['low_event']), (0x5f, 0x60))
            self.assertEqual((actual['high_equal_scans'], actual['low_equal_scans']), (1, 2))
            self.assertEqual(actual['physical_identity'], 'unverified')
            changed = bytearray(image)
            struct.pack_into('<H', changed, 0x102, 0xd001)
            _bl(changed, 0x104, 0x200)
            self.assertIsNone(matrix_switch.matrix_switch_input(bytes(changed), profile, config))
            changed = bytearray(image)
            struct.pack_into('<H', changed, 0x304, 0x784a)
            self.assertIsNone(matrix_switch.matrix_switch_input(bytes(changed), profile, config))
            self.assertIsNone(matrix_switch.matrix_switch_input(bytes(image),
                dict(profile, row_ports=[0x03000728], row_masks=[2]), config))
            for offset, bad in ((0, 0x01000104), (26, 0x03000700)):
                saved = proof['literals'][offset]
                proof['literals'][offset] = bad
                self.assertIsNone(matrix_switch.matrix_switch_input(bytes(image), profile, config))
                proof['literals'][offset] = saved
            proof['calls'][162] = 0x400
            self.assertIsNone(matrix_switch.matrix_switch_input(bytes(image), profile, config))
            slot = 3
            enabled_image = bytearray(image)
            struct.pack_into('<H', enabled_image, 0x304, 0x7b0a)
            proof['literals'] = {offset: 0x01000500 for offset in matrix_switch._CONTRACTS[slot][3]}
            proof['literals'].update({0: 0x01000400, 16: profile['descriptor']})
            proof['calls'] = {92: 0x400, 104: 0x300, 150: 0x400, 154: 0x450, 160: 0x300}
            enabled = matrix_switch.matrix_switch_input(bytes(enabled_image), profile, config)
            self.assertEqual(enabled['filter_field'], 0x0100040c)
            self.assertEqual(enabled['read_sites'], [0x214])
            proof['literals'][16] += 4
            self.assertIsNone(matrix_switch.matrix_switch_input(bytes(enabled_image), profile, config))
        profile.update(switch_input=actual, switch_input_contract={'grammar': matrix_switch.GRAMMAR},
            auxiliary_status=dict(address=0x0300072c, mask=16, level=16))
        value = append_row_contact_properties('matrix', profile, config)
        self.assertIn(',board-status-input-peer=3000728:2:2', value)
        self.assertTrue(profile['switch_input_native'])
        config.board_status_input = BoardStatusInput(0x03000670, 4, 4)
        self.assertNotIn('board-status-input-peer', append_row_contact_properties('matrix', profile, config))
        self.assertNotIn('switch_input_native', profile)


if __name__ == '__main__':
    unittest.main()
