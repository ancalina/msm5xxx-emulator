"""Descriptor relocation preserves bit-four contacts and bit-zero status roles."""
import struct
import unittest
from types import SimpleNamespace as NS
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.input import transport_projection as projection
from msm5xxx_emulator.detection.devices.input.matrix import ASCII_KEY_EVENTS
from msm5xxx_emulator.detection.devices.input.transport_projection.matrix import (
    qemu_descriptor_low5_contact_sites,
    qemu_matching_c80_irq,
    qemu_rotated_low5_contact_sites,
)
from msm5xxx_emulator.detection.devices.input.transport_projection.contacts import qemu_descriptor_status_source


class ContactDescriptorSourceTests(unittest.TestCase):
    def fixture(self, scanner, registration, descriptor, rotated=False):
        image = bytearray(0x2400)
        state, sink, classifier = 0x01004000, 0x1c00, 0x1a00

        def half(at, word):
            struct.pack_into('<H', image, at, word)

        def literal(at, reg, pool, value):
            half(at, 0x4800 | reg << 8 | ((pool - ((at + 4) & ~3)) // 4))
            struct.pack_into('<I', image, pool, value)

        def call(at, target):
            delta = target - at - 4
            struct.pack_into('<2H', image, at, 0xf000 | ((delta >> 12) & 0x7ff),
                             0xf800 | ((delta >> 1) & 0x7ff))

        offsets = (0x3a, 0x60) if rotated else (0x5a, 0x80)
        for i, off in enumerate(offsets):
            literal(scanner + off - 2, 0, scanner + 0xa0 + i * 4, descriptor)
            struct.pack_into('<4H', image, scanner + off, 0x6b40, 0x8800, 0x0940, 0xd200)
        if rotated:
            struct.pack_into('<7H', image, scanner + 0x48,
                             0x220f, 0x8d99, 0x4311, 0x8599, 0x8d99, 0x6a1a, 0x8011)
        else:
            struct.pack_into('<7H', image, scanner + 0x68,
                             0x231f, 0x8d91, 0x4319, 0x8591, 0x8d91, 0x6a12, 0x8011)
            literal(registration - 0x15c, 7, registration + 0x40, descriptor)
            for at in range(registration - 0x15a, registration - 0xc2, 2):
                half(at, 0x46c0)  # NOP preserves the descriptor in r7.
            struct.pack_into('<5H', image, registration - 0xc2,
                             0x6b78, 0x8800, 0x0940, 0xd207, 0x2051)
            reader = registration + 0x86
            reader_pool = (reader + 0x53) & ~3
            literal(reader, 0, reader_pool, descriptor)
            literal(reader + 12, 1, reader_pool + 4, state)
            for off, word in zip((2, 4, 6, 8, 10, 14, 16, 18, 22, 24, 26, 32, 54, 56, 58, 64),
                    (0x6840, 0x8800, 0x07c0, 0x0fc0, 0x227f, 0x0112, 0x1851, 0x2800,
                     0xd10e, 0x7148, 0x2008, 0x20ff, 0x2001, 0x7148, 0x2006, 0x20ff)):
                half(reader + off, word)
            for off in (28, 34, 60, 66):
                call(reader + off, sink)
            call(scanner + 0x326, classifier)
            call(scanner + 0x330, sink)
            literal(classifier + 0xa, 0, classifier + 0x50, state)
            for off, word in zip((6, 8, 12, 14, 16, 20, 22),
                                  (0x227f, 0x7901, 0x0112, 0x1810, 0x2901, 0x7941, 0x2900)):
                half(classifier + off, word)
            for i, value in enumerate(ASCII_KEY_EVENTS):
                half(classifier + 0x1a + i * 2, 0x2f00 | value)
        struct.pack_into('<I', image, 0x204, 0x03000720)
        status, enable = 0x03000c80, 0x03000c94
        route = dict(controller_class='legacy-c80-two-bank-group10-v1',
                     status=status, enable=enable, status_banks=(status, status + 4),
                     clear_banks=(status, status + 4), controller_write_banks=(enable, enable + 4),
                     controller_aperture=(status, enable + 6), status_bank_count=2, group_row_size=10,
                     outer_callback=0x1800, handler=0x03800000)
        profile = dict(descriptor_pointer=descriptor, function=scanner, raw_enqueue=sink,
                       row_order=[4, 0, 1, 2, 3, 5] if rotated else list(range(6)),
                       event_codes=list(ASCII_KEY_EVENTS), timer_bridge=dict(scanner=scanner,
                       registration_callsite=registration, initial=25, reload=25,
                       outer_callback=0x1800, irq_route=route))
        config = NS(load_address=0, board_status_input=None, ram_base=0x01000000, ram_size=0x10000,
                    rex_tick_address=0x1800, rex_irq_handler_address=route['handler'],
                    rex_irq_status_address=status, rex_irq_enable_address=enable)
        return image, config, profile

    def test_contacts_and_status_follow_descriptor_and_code(self):
        for scanner, registration, descriptor in ((0x400, 0x1000, 0x01001000),
                                                   (0x700, 0x1300, 0x01002000)):
            image, config, profile = self.fixture(scanner, registration, descriptor)
            self.assertEqual(qemu_descriptor_low5_contact_sites(bytes(image), config, profile),
                             (scanner + 0x5c, scanner + 0x82, registration - 0xc0))
            with patch.object(projection, '_descriptor_mmio_provenance', return_value={'source': 0x200}):
                self.assertTrue(qemu_descriptor_status_source(bytes(image), config, profile))
                for at in (0x204, scanner + 0x330, registration + 0x86,
                           ((registration + 0x86 + 0x53) & ~3) + 4, 0x1a0a, 0x1a1a):
                    changed = bytearray(image)
                    changed[at] ^= 1
                    self.assertFalse(qemu_descriptor_status_source(bytes(changed), config, profile), hex(at))
            changed = bytearray(image)
            struct.pack_into('<H', changed, registration - 0x15a, 0x1c07)  # MOV r7,r0 breaks the descriptor path.
            self.assertIsNone(qemu_descriptor_low5_contact_sites(bytes(changed), config, profile))
            self.assertIsNone(qemu_descriptor_low5_contact_sites(bytes(image[:scanner + 0x86]), config, profile))

    def test_rotated_contacts_follow_descriptor_and_code(self):
        for scanner, descriptor in ((0x400, 0x01001000), (0x700, 0x01002000)):
            image, config, profile = self.fixture(scanner, 0x1300, descriptor, rotated=True)
            self.assertEqual(qemu_rotated_low5_contact_sites(bytes(image), config, profile),
                             (scanner + 0x3c, scanner + 0x62))
            image[scanner + 0xa0] ^= 1
            self.assertIsNone(qemu_rotated_low5_contact_sites(bytes(image), config, profile))
            self.assertIsNone(qemu_rotated_low5_contact_sites(bytes(image[:scanner + 0x66]), config, profile))

    def test_c80_matrix_irq_match_uses_route_endpoints(self):
        route = '3000c80:3000c94:200:4c4b40:1800000:3824:19fb0ec:a47a8:1b6:1949048:c604'
        longer_handler = '3000c80:3000c94:200:4c4b40:1800000:3824:19fb0ec:a47a8:1b8:1949048:c604'
        self.assertTrue(qemu_matching_c80_irq(route, longer_handler))
        self.assertFalse(qemu_matching_c80_irq(route, longer_handler[:-1] + '0'))
        self.assertFalse(qemu_matching_c80_irq(route, '3000c80:bad'))
