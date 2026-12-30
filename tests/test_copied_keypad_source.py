"""Instruction-built scanner/restore/timer graph and copied vector mapping."""
import struct
import unittest
from types import SimpleNamespace as NS
from unittest.mock import patch

from msm5xxx_emulator.detection.registry import device_domain
source = device_domain('input.byte_armed_keypad')
from msm5xxx_emulator.detection.devices.input.matrix import ASCII_KEY_EVENTS


class CopiedKeypadSourceTests(unittest.TestCase):
    def fixture(self, scanner=0x400, restore=0x200, outer=0x800):
        image = bytearray(0x3000)
        descriptor, ram, wrapper = 0x01001000, 0x01000000, 0x1200

        def half(at, word):
            struct.pack_into('<H', image, at, word)

        def literal(at, reg, pool, value):
            half(at, 0x4800 | reg << 8 | ((pool - ((at + 4) & ~3)) // 4))
            struct.pack_into('<I', image, pool, value)

        def branch(at, pc, target):
            struct.pack_into('<I', image, at, 0xea000000 | (((target - pc - 8) // 4) & 0xffffff))

        delta = restore - scanner - 0x24
        struct.pack_into('<2H', image, scanner + 0x20,
                         0xf000 | ((delta >> 12) & 0x7ff), 0xf800 | ((delta >> 1) & 0x7ff))
        literal(scanner + 0x24, 5, scanner + 0x180, descriptor)
        literal(restore + 6, 7, restore + 0x40, descriptor)
        literal(outer + 0x6c, 1, outer + 0x90, 0x030007a0)
        literal(outer + 0x72, 1, outer + 0x94, outer | 1)
        for off, word in ((0x6e, 0x2002), (0x70, 0x7008), (0x74, 0x202b)):
            half(outer + off, word)
        for off, word in ((0x26, 0x6b68), (0x28, 0x8800), (0x14c, 0x6b68),
                          (0x14e, 0x8800), (0x150, 0x06c0), (0x152, 0x0ec0),
                          (0x168, 0x6b68), (0x16a, 0x8800), (0x16c, 0x0940), (0x16e, 0xd203)):
            half(scanner + off, word)
        for off, word in ((8, 0x8db9), (0xa, 0x0949), (0xc, 0x0149), (0xe, 0x85b9),
                          (0x12, 0x6a3a), (0x22, 0x89b9), (0x24, 0x2310), (0x26, 0x4399),
                          (0x28, 0x81b9), (0x2e, 0x8011)):
            half(restore + off, word)
        # Scanner timer registration: stack flag, timer object, 25/25, callback, BL.
        for at, word in ((0x1510, 0x2201), (0x1512, 0x9200), (0x151a, 0x2219),
                         (0x151c, 0x2319), (0x151e, 0x3834)):
            half(at, word)
        literal(0x1518, 0, 0x1564, ram + 0x2034)
        literal(0x1520, 1, 0x1560, scanner | 1)
        delta = 0x1400 - 0x1522 - 4
        struct.pack_into('<2H', image, 0x1522, 0xf000 | ((delta >> 12) & 0x7ff),
                         0xf800 | ((delta >> 1) & 0x7ff))
        branch(0x18, 0x18, ram)
        branch(0x2000, ram, wrapper)
        struct.pack_into('<4I', image, 0x40, 0x2000, ram, 0x140, ram + 0x140)
        struct.pack_into('<I', image, 0x64, 0x03000720)
        status, enable = 0x03000c80, 0x03000c94
        route = dict(controller_class='legacy-c80-three-bank-group14-v1',
                     status=status, enable=enable, mask=0x200, index=43,
                     status_banks=(status, status + 4, status + 0x30),
                     clear_banks=(status, status + 4, enable + 0x38),
                     controller_write_banks=(enable, enable + 4, enable + 0x30),
                     controller_aperture=(status, enable + 0x3a),
                     status_bank_count=3, group_row_size=14,
                     outer_callback=outer, wrapper=wrapper, handler=0x03800068,
                     handler_file_offset=0x2468, handler_validation_size=0x27c,
                     vector_target=ram, signature='legacy-rex-5ms-irq-route-v1', vector=0x18,
                     handler_slot=ram + 0x3000, callback_slot=ram + 0x4000,
                     wrapper_file_offset=wrapper, wrapper_validation_size=0x34)
        profile = dict(grammar='lg-descriptor-low5-6x5-raw-v1', function=scanner,
                       descriptor_pointer=descriptor, row_order=list(range(6)),
                       prologue=scanner + 2, global_sense_sites=[scanner + 0x26],
                       row_sense_sites=[scanner + 0x14c, scanner + 0x168],
                       rows=6, columns=5, sense_bits=5, no_key=31, register=0x0300072c,
                       single_key_column_sense=[30, 29, 27, 23, 15],
                       event_sink_validation='validated-raw-enqueue-callsites',
                       descriptor_mmio_provenance='validated-scatter', event_codes=list(ASCII_KEY_EVENTS),
                       timer_bridge=dict(scanner=scanner, outer_callback=outer, initial=25, reload=25,
                                         signature='legacy-rex-5ms-scanner-timer-v1', tick_ms=5,
                                         outer_callback_file_offset=outer,
                                         registration_callsite_file_offset=0x1522, callback_literal_file_offset=0x1560,
                                         timer_object=ram + 0x2000, registrar=0x1400, irq_route=route))
        config = NS(flash_size=len(image), load_address=0, board_status_input=None,
                    ram_base=ram, ram_size=0x10000, rex_tick_address=outer, rex_irq_wrapper_address=wrapper,
                    rex_irq_handler_slot=route['handler_slot'], rex_irq_callback_slot=route['callback_slot'],
                    rex_irq_handler_address=route['handler'], rex_irq_status_address=status,
                    rex_irq_enable_address=enable, overlays=[NS(source=0x2400, target=0x03800000, size=0x400)])
        return image, config, profile

    def detect(self, image, config, profile):
        with patch.object(source, '_descriptor_mmio_provenance',
                          return_value={'source': 0x60, 'kind': 'validated-scatter'}):
            return source.byte_armed_keypad_source(bytes(image), config, profile)

    def test_relocation_and_linked_vector_restore_timer_operands(self):
        for scanner, restore, outer in ((0x400, 0x200, 0x800), (0x500, 0x100, 0xa00)):
            image, config, profile = self.fixture(scanner, restore, outer)
            table = 0x40
            if scanner == 0x500:
                table = 0x80
                image[table:table + 16] = image[0x40:0x50]
                image[0x40:0x50] = bytes(16)
            self.assertTrue(self.detect(image, config, profile))
            for at in (0x18, table, table + 12, 0x64, 0x151a, 0x1560, 0x2000, scanner + 0x20,
                       scanner + 0x180, scanner + 0x14e, restore + 0x40, outer + 0x94):
                changed = bytearray(image)
                changed[at] ^= 1
                self.assertFalse(self.detect(changed, config, profile), hex(at))
            self.assertFalse(self.detect(image[:0x2500], config, profile))
            self.assertFalse(self.detect(image[:0x2700], config, profile))
            self.assertFalse(self.detect(bytes(len(image)), config, profile))

    def test_byte_arm_includes_the_pool_referenced_by_the_handler_exit(self):
        from msm5xxx_emulator.detection.devices.input.machine import byte_armed_rex_property
        image, config, profile = self.fixture()
        route = profile['timer_bridge']['irq_route']
        start = route['handler_file_offset']
        route['handler_validation_size'] = 0x20
        struct.pack_into('<H', image, start, 0x480b)  # first pool word at +0x30
        struct.pack_into('<H', image, start + 0x20, 0x4904)  # last at +0x34
        with patch.object(source, '_descriptor_mmio_provenance',
                          return_value={'source': 0x60, 'kind': 'validated-scatter'}):
            prop = byte_armed_rex_property('msm5xxx-poc', None, bytes(image), config, profile)
            self.assertEqual(prop, 'rex-byte-armed-c80=2468:3000c80:3000c94:200:4c4b40:'
                             '1000000:1200:1003000:3800068:38:1004000:800:3')
            config.overlays[0].size = start - config.overlays[0].source + 0x34
            self.assertIsNone(byte_armed_rex_property('msm5xxx-poc', None, bytes(image), config, profile))

    def test_serializers_and_ram_tail_follow_the_discovered_source(self):
        from msm5xxx_emulator.detection.devices.input.transport_projection.matrix import qemu_low5_matrix_property
        from msm5xxx_emulator.detection.devices.input.transport_projection.contacts import qemu_low5_rex_c80_property, qemu_low5_initial_ram_seed
        image, config, profile = self.fixture(scanner=0x500, restore=0x100, outer=0xa00)
        matrix, error = qemu_low5_matrix_property(bytes(image), config, profile)
        self.assertIsNone(error)
        self.assertEqual(matrix, 'matrix-halfword-five-wires=3000728:1f:3000724:4000:543210:68808000')
        # The restore helper's last store names the port of the sixth row.
        struct.pack_into('<2H', image, 0x12a, 0x89b9, 0x683a)
        matrix, error = qemu_low5_matrix_property(bytes(image), config, profile)
        self.assertIsNone(error)
        self.assertEqual(matrix, 'matrix-halfword-five-wires=3000728:1f:3000720:10:543210:68808000')
        self.assertEqual((profile['row_ports'], profile['row_masks']), ([0x03000728, 0x03000720], [0x1f, 0x10]))
        rex, error = qemu_low5_rex_c80_property(config, profile)
        self.assertIsNone(error)
        self.assertIsNotNone(rex)
        config.ram_image_offset = len(image)
        config.ram_image_size = config.ram_size
        config.image_offset = config.entry = 0
        image.extend(bytes(config.ram_size))
        wrapper = profile['timer_bridge']['irq_route']['wrapper']
        delta = (wrapper - config.ram_base - 8) // 4
        struct.pack_into('<I', image, config.ram_image_offset, 0xea000000 | (delta & 0xffffff))
        with patch.object(source, '_descriptor_mmio_provenance',
                          return_value={'source': 0x60, 'kind': 'validated-scatter'}):
            self.assertEqual(qemu_low5_initial_ram_seed(bytes(image), config, profile, rex, enabled=True),
                             (config.flash_size, config.ram_size, config.ram_base))
            image[config.ram_image_offset] ^= 1
            self.assertIsNone(qemu_low5_initial_ram_seed(bytes(image), config, profile, rex, enabled=True))
