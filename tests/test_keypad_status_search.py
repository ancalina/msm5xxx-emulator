"""Synthetic low-five scanner, GPIO reader and numeric-event admission."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.input import transport_projection as projection
from msm5xxx_emulator.detection.devices.input.transport_projection.matrix import qemu_descriptor_scan_status_source


class KeypadStatusSearchTests(unittest.TestCase):
    def fixture(self, scanner=0x100, sink=0x400, reader=0x800, caller=0xc00):
        image = bytearray(0x2000)
        descriptor, state, queue = 0x01001000, 0x01002000, 0x01003000

        def half(at, word):
            struct.pack_into('<H', image, at, word)

        def literal(at, register, pool, value):
            half(at, 0x4800 | register << 8 | ((pool - ((at + 4) & ~3)) // 4))
            struct.pack_into('<I', image, pool, value)

        def call(at, target):
            delta = target - at - 4
            struct.pack_into('<2H', image, at, 0xf000 | ((delta >> 12) & 0x7ff),
                             0xf800 | ((delta >> 1) & 0x7ff))

        for off, word in zip((0x20, 0x22, 0x24, 0x26, 0x28, 0x2a, 0x32, 0x34,
                              0x3a, 0x3c, 0x42, 0x4e, 0x50, 0x56),
                             (0x6860, 0x8800, 0x07c1, 0x0fc9, 0x2221, 0x0192,
                              0x1810, 0x2900, 0x7247, 0x2006, 0x20ff, 0x7245, 0x2008, 0x20ff)):
            half(scanner + off, word)
        literal(scanner + 0x1e, 4, scanner + 0x80, descriptor)
        literal(scanner + 0x2c, 0, scanner + 0x84, state)
        for off in (0x3e, 0x44, 0x52, 0x58):
            call(scanner + off, sink)
        for off, word in zip((4, 8, 10, 12, 14), (0x2121, 0x0189, 0x1841, 0x7a49, 0x2900)):
            half(sink + off, word)
        literal(sink + 6, 0, sink + 0x80, state)
        for i, value in enumerate(b'1234567890'):
            half(sink + 0x12 + i * 2, 0x2f00 | value)
        for off, word in ((6, 0x2001), (0xa, 0x6849), (0xc, 0x8809), (0xe, 0x0849),
                          (0x10, 0xd200), (0x12, 0x2000), (0x16, 0x6208), (0x1a, 0x69c0),
                          (0x1c, 0x6a09), (0x1e, 0x4288), (0x20, 0xd010), (0x24, 0x6a00),
                          (0x28, 0x61c8), (0x2c, 0x69c0), (0x30, 0x2221), (0x32, 0x0192),
                          (0x34, 0x1889), (0x36, 0x7248)):
            half(reader + off, word)
        for i, (off, reg, value) in enumerate(((8, 1, descriptor), (0x14, 1, queue),
                (0x18, 0, queue), (0x22, 0, queue), (0x26, 1, queue),
                (0x2a, 0, queue), (0x2e, 1, state))):
            literal(reader + off, reg, reader + 0x60 + i * 4, value)
        struct.pack_into('<4H', image, caller, 0x2f1a, 0xd001, 0x2f1b, 0xd1e7)
        call(caller + 8, reader)
        literal(0x40, 1, 0x50, scanner | 1)
        struct.pack_into('<I', image, 0x64, 0x03000720)
        profile = {'descriptor_pointer': descriptor, 'raw_enqueue': sink, 'function': scanner,
                   'timer_bridge': {'callback_literal_file_offset': 0x50}}
        return image, profile

    def detect(self, image, profile):
        with patch.object(projection, '_descriptor_mmio_provenance', return_value={'source': 0x60}):
            return qemu_descriptor_scan_status_source(bytes(image), SimpleNamespace(load_address=0), profile)

    def test_relocation_and_complete_scanner_reader_sink_linkage(self):
        for scanner, sink, reader, caller in ((0x100, 0x400, 0x800, 0xc00),
                                              (0x200, 0x500, 0xa00, 0x1000)):
            image, profile = self.fixture(scanner, sink, reader, caller)
            self.assertTrue(self.detect(image, profile))
            for at in (0x50, 0x64, scanner + 0x20, scanner + 0x3e, sink + 0x12,
                       reader + 0xe, reader + 0x64, caller + 8):
                changed = bytearray(image)
                changed[at] ^= 1
                self.assertFalse(self.detect(changed, profile), hex(at))
            self.assertFalse(self.detect(image[:caller + 10], profile))
            self.assertFalse(self.detect(bytes(len(image)), profile))

    def test_matrix_serializer_uses_the_discovered_descriptor(self):
        from msm5xxx_emulator.detection.devices.input.transport_projection.matrix import (
            qemu_lg_matrix_irq_property,
            qemu_descriptor_global_sense_matrix_property,
            qemu_numeric_matrix_profile,
        )
        for scanner in (0x1400, 0x1600):
            image, profile = self.fixture()
            descriptor = profile['descriptor_pointer']
            operations = {2: 0xb5f0, 4: 0x7908, 6: 0x2800, 0x80: 0x6b60,
                0x82: 0x8800, 0x84: 0x0940, 0x86: 0xd201, 0x88: 0x2751,
                0x90: 0x6b60, 0x92: 0x1c26, 0x94: 0x8800, 0x96: 0x06c0,
                0x98: 0x0ec0, 0x9a: 0x281f, 0x134: 0x6b70, 0x136: 0x8800,
                0x138: 0x06c0, 0x13a: 0x0ec0, 0x13c: 0x281f, 0x144: 0x6b71,
                0x146: 0x8809, 0x148: 0x0949, 0x14a: 0xd201}
            for off, word in operations.items():
                struct.pack_into('<H', image, scanner + off, word)
            literal = scanner + 0x1a
            pool = scanner + 0x180
            struct.pack_into('<H', image, literal, 0x4c00 | ((pool - ((literal + 4) & ~3)) // 4))
            struct.pack_into('<I', image, pool, descriptor)
            status, enable = 0x03000c80, 0x03000c94
            route = dict(controller_class='legacy-c80-two-bank-group10-v1',
                status=status, enable=enable, mask=0x200, status_banks=(status, status + 4),
                clear_banks=(status, status + 4), controller_write_banks=(enable, enable + 4),
                status_bank_count=2, group_row_size=10, controller_aperture=(status, enable + 6),
                outer_callback=0x1800, handler=0x03800000)
            profile.update(grammar='lg-descriptor-low5-6x5-raw-v1',
                event_sink_validation='validated-raw-enqueue-callsites', row_order=list(range(6)),
                descriptor_mmio_provenance='validated-scatter', function=scanner,
                no_key=31, single_key_column_sense=[30, 29, 27, 23, 15],
                timer_bridge=dict(scanner=scanner, initial=25, reload=25, outer_callback=0x1800, irq_route=route))
            from msm5xxx_emulator.detection.devices.input.matrix import ASCII_KEY_EVENTS
            profile['event_codes'] = list(ASCII_KEY_EVENTS)
            config = SimpleNamespace(load_address=0, board_status_input=None, rex_tick_address=0x1800,
                rex_irq_handler_address=route['handler'], rex_irq_status_address=status, rex_irq_enable_address=enable)
            with patch.object(projection, '_descriptor_mmio_provenance',
                              return_value={'source': 0x60, 'kind': 'validated-scatter'}):
                expected = 'matrix-halfword-five-wires=3000728:1f:3000724:4000:543210:68808000,matrix-contact-input=300072c:10:10'
                self.assertEqual(qemu_descriptor_global_sense_matrix_property(bytes(image), config, profile), expected)
                config.model = 'ignored-firmware-label'
                self.assertEqual(qemu_descriptor_global_sense_matrix_property(bytes(image), config, profile), expected)
                numeric = qemu_numeric_matrix_profile(profile)
                self.assertEqual({bit: value['event'] for bit, value in numeric['provisional_mappings'].items()},
                                 dict(zip(range(11, 23), b'123456789*0#')))
                image[pool] ^= 1
                self.assertIsNone(qemu_descriptor_global_sense_matrix_property(bytes(image), config, profile))

    def test_c80_irq_admission_uses_detected_shape_not_descriptor_address(self):
        from msm5xxx_emulator.detection.devices.input.transport_projection.matrix import qemu_lg_matrix_irq_property
        ram = 0x01000000
        route = dict(controller_class='legacy-c80-two-bank-group10-v1',
            status=0x03000c80, enable=0x03000c94, mask=0x200,
            vector_target=ram, wrapper=0x1000, handler_slot=ram + 0x100,
            handler=0x200, handler_runtime_size=0x100,
            callback_slot=ram + 0x200, outer_callback=0x300)
        profile = dict(grammar='lg-descriptor-low5-6x5-raw-v1',
            descriptor_pointer=0x01001000, function=0x400,
            timer_bridge=dict(scanner=0x400, initial=25, reload=25,
                              outer_callback=0x300, irq_route=route))
        config = SimpleNamespace(ram_base=ram, ram_size=0x10000, flash_size=0x10000,
            rex_irq_arm_address=None, rex_tick_ms=5, rex_tick_address=0x300,
            rex_irq_wrapper_address=0x1000, rex_irq_handler_address=0x200,
            rex_irq_handler_slot=ram + 0x100, rex_irq_callback_slot=ram + 0x200,
            rex_irq_status_address=0x03000c80, rex_irq_enable_address=0x03000c94,
            rex_irq_mask=0x200)
        with patch.object(projection, '_rex_legacy_irq_route_metadata_valid', return_value=True):
            self.assertEqual(qemu_lg_matrix_irq_property(config, profile),
                '3000c80:3000c94:200:4c4b40:1000000:1000:1000100:200:100:1000200:300')
