"""Instruction-built six-row scanner, restore, queue and timer graph."""
import struct
import unittest
from types import SimpleNamespace as NS
from unittest.mock import patch

from msm5xxx_emulator.detection.registry import device_domain
source = device_domain('input.split_port_low5')
from msm5xxx_emulator.detection.devices.input.matrix import ASCII_KEY_EVENTS
from msm5xxx_emulator.detection.devices.input.transport_projection.matrix import (
    qemu_legacy_c80_matrix_irq_compatible,
    qemu_split_port_matrix_property,
)


class NumericScannerSearchTests(unittest.TestCase):
    def test_c80_matrix_irq_owner_must_match_without_conflicts(self):
        route = '3000c80:3000c94:200:4c4b40:1800000:3824:19fb0ec:a47a8:1b6:1949048:c604'
        self.assertTrue(qemu_legacy_c80_matrix_irq_compatible(route, None, None, False))
        relocated = '3000c80:3000c94:200:4c4b40:1000000:1000:1001000:2000:100:1002000:3000'
        self.assertTrue(qemu_legacy_c80_matrix_irq_compatible(relocated, None, None, False))
        self.assertFalse(qemu_legacy_c80_matrix_irq_compatible(route + ':0', None, None, False))
        self.assertFalse(qemu_legacy_c80_matrix_irq_compatible(relocated.replace('3000c94', '3000c98'), None, None, False))
        self.assertFalse(qemu_legacy_c80_matrix_irq_compatible(route, 'other', None, False))
        self.assertFalse(qemu_legacy_c80_matrix_irq_compatible(route, None, None, True))

    def fixture(self, start=0x200, descriptor=0x01002000):
        image = bytearray(0x2400)
        ram, state, timer, restore, sink = 0x01000000, 0x01000080, 0x01001000, 0x800, 0xa00

        def half(at, word):
            struct.pack_into('<H', image, at, word)

        def literal(at, reg, pool, value):
            half(at, 0x4800 | reg << 8 | ((pool - ((at + 4) & ~3)) // 4))
            struct.pack_into('<I', image, pool, value)

        def call(at, target):
            delta = target - at - 4
            struct.pack_into('<2H', image, at, 0xf000 | ((delta >> 12) & 0x7ff),
                             0xf800 | ((delta >> 1) & 0x7ff))

        half(start + 2, 0xb5f0)
        for off, word in source._SCANNER_OPS:
            half(start + off, word)
        for i, (off, reg, value) in enumerate(((0, 2, state), (0x1e, 0, descriptor),
                (0x7e, 4, descriptor), (0x1cc, 1, 0x121e), (0x1da, 1, 0x121e))):
            literal(start + off, reg, start + 0x280 + i * 4, value)
        call(start + 0x8c, restore)
        call(start + 0x23e, sink)
        for off, word in ((0, 0xb580), (8, 0x231e), (0xa, 0x8db9), (0xc, 0x4399),
                (0xe, 0x85b9), (0x10, 0x8db9), (0x12, 0x6a3a), (0x14, 0x8011),
                (0x22, 0x8db9), (0x24, 0x0849), (0x26, 0x0049), (0x28, 0x85b9),
                (0x2a, 0x8db9), (0x2c, 0x6a3a), (0x2e, 0x8011), (0x3c, 0x8bb9),
                (0x3e, 0x2301), (0x40, 0x039b), (0x42, 0x4399), (0x44, 0x83b9),
                (0x46, 0x8bb9), (0x48, 0x693a), (0x4a, 0x8011),
                (0x54, 0xbc80), (0x56, 0xbc08), (0x58, 0x4718)):
            half(restore + off, word)
        literal(restore + 6, 7, restore + 0x60, descriptor)
        for off in (2, 0x1e, 0x38):
            call(restore + off, 0x1800)
        for off in (0x1a, 0x34, 0x50):
            call(restore + off, 0x1c00)
        for veneer, entry, logical in ((0x1800, 0x1900, 0xe38010c0),
                                       (0x1c00, 0x1d00, 0xe3c010c0)):
            struct.pack_into('<2H3I', image, veneer, 0x4778, 0x46c0,
                             0xe59fc000, 0xe12fff1c, entry | 1)
            struct.pack_into('<2H5I', image, entry, 0x4778, 0x46c0,
                             0xe10f0000, logical, 0xe121f001, 0xe20000c0, 0xe12fff1e)
        queue = [0xb580, 0x1c07, 0x28ff] + [0x06c0, 0x0ec0] * 4 + [0x7041] * 3 + [0x7087] * 2 + [0xbd80]
        struct.pack_into('<' + 'H' * len(queue), image, sink, *queue)
        for at, word in ((0xff0, 0x2201), (0xff2, 0x9200), (0xffa, 0x2219),
                         (0xffc, 0x2319), (0xffe, 0x3834)):
            half(at, word)
        literal(0xff8, 0, 0x1044, timer + 0x34)
        literal(0x1000, 1, 0x1040, start | 1)
        call(0x1002, 0x1a00)
        struct.pack_into('<4H', image, 0x10f8, 0x2201, 0x9200, 0x2319, 0x2219)
        literal(0x1100, 1, 0x1140, start | 1)
        literal(0x1102, 0, 0x1144, timer)
        call(0x1104, 0x1a00)
        raw = list(ASCII_KEY_EVENTS) + list(range(0x80, 0x80 + 30 - len(ASCII_KEY_EVENTS)))
        image[0x1200:0x121e] = bytes(raw)
        image[0x121e:0x123e] = bytes([31] * 32)
        for column, sense in enumerate((30, 29, 27, 23, 15)):
            image[0x121e + sense] = column
        literal(0x1700, 1, 0x1740, 0x030007a0)
        literal(0x1706, 1, 0x1744, 0x1601)
        for at, word in ((0x1702, 0x2002), (0x1704, 0x7008), (0x1708, 0x201e)):
            half(at, word)
        call(0x170a, 0x1b00)
        candidate = dict(accepted=True, controller_class='legacy-c80-index1e-delta5-controller-candidate-v1',
                         status=0x03000c80, enable=0x03000c94, mask=0x200,
                         registration_file_offset=0x1708, callback_file_offset=0x1600,
                         registrar_file_offset=0x1b00)
        config = NS(load_address=0, flash_size=len(image), ram_base=ram, ram_size=0x10000,
                    rex_static_controller_candidate=candidate, board_status_input=None)
        return image, config

    def detect(self, image, config):
        with patch.object(source, '_descriptor_mmio_provenance',
                          return_value={'kind': 'validated-scatter'}):
            return source.find_split_port_low5_matrix_scanner(bytes(image), config)

    def test_relocation_and_both_installer_forms_must_agree(self):
        for start, descriptor in ((0x200, 0x01002000), (0x400, 0x01003000)):
            image, config = self.fixture(start, descriptor)
            profile = self.detect(image, config)
            self.assertIsNotNone(profile)
            self.assertEqual((profile['function'], profile['descriptor_pointer']), (start, descriptor))
            self.assertEqual(profile['single_key_column_sense'], [30, 29, 27, 23, 15])
            with patch.object(source, '_descriptor_mmio_provenance', return_value={'kind': 'validated-scatter'}):
                self.assertEqual(qemu_split_port_matrix_property(bytes(image), config, profile),
                    'matrix-halfword-five-wires=3000728:1f:3000724:4000:532104:68808000,matrix-contact-input=300072c:10:10')
            for at in (start + 0x24, start + 0x8c, start + 0x290, 0x806, 0xa04,
                       0x1002, 0x1104, 0x1144, 0x1704, 0x1744):
                changed = bytearray(image)
                changed[at] ^= 1
                self.assertIsNone(self.detect(changed, config), hex(at))
            self.assertIsNone(self.detect(image[:0x1200], config))
            self.assertIsNone(self.detect(bytes(len(image)), config))
