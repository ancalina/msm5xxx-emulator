"""Synthetic tests for source-qualified board GPIO status input."""
import shutil
import struct
import tempfile
from pathlib import Path
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.registry import device_domain
from msm5xxx_emulator.qemu.transport import qemu_descriptor_menu_highlight_contact

board_gpio_status_descriptor = device_domain('input.board_gpio_status').board_gpio_status_descriptor
board_gpio_status_event_source = device_domain('input.board_gpio_status').board_gpio_status_event_source
board_gpio_status_irq_source = device_domain('input.board_gpio_status').board_gpio_status_irq_source
board_gpio_status_profile = device_domain('input.board_gpio_status').board_gpio_status_profile


def reader(image, start, pointer=0x01817700):
    """Build the matched Thumb GPIO reader with a caller-selected RAM global."""
    literal = start + 0x80
    ldr = 0x4800 | ((literal - ((start + 4) & ~3)) // 4)
    words = [ldr, 0x6840, 0x8800, 0x07c1, 0x0fc9, 0x227f,
             0x4800, 0x0112, 0x1810, 0x2900, 0x4c00, 0xd100,
             0x7141, 0x2008, 0xf000, 0xf800, 0x20ff, 0xf000, 0xf800]
    struct.pack_into(f"<{len(words)}H", image, start, *words)
    struct.pack_into("<I", image, literal, pointer)


def event_reader(image, start, sink):
    reader(image, start)
    struct.pack_into('<H', image, start + 22, 0xd122)
    for offset, value in ((94, 0x2101), (96, 0x7141), (98, 0x2006),
                          (104, 0x20ff)):
        struct.pack_into('<H', image, start + offset, value)
    for offset in (28, 34, 100, 106):
        displacement = sink - (start + offset + 4)
        struct.pack_into('<2H', image, start + offset,
                         0xf000 | ((displacement >> 12) & 0x7ff),
                         0xf800 | ((displacement >> 1) & 0x7ff))


class BoardGPIOStatusTests(unittest.TestCase):
    def test_reader_derives_descriptor_pointer_from_thumb_literal(self):
        image = bytearray(0x400)
        reader(image, 0x100, pointer=0x01817a20)
        self.assertEqual(board_gpio_status_profile(image), (0x03000720, 1, 1))
        self.assertEqual(board_gpio_status_descriptor(image), 0x01817a20)

        invalid = bytearray(0x400)
        reader(invalid, 0x100, pointer=0x02000000)
        self.assertIsNone(board_gpio_status_profile(invalid))
        self.assertIsNone(board_gpio_status_descriptor(invalid))

    def test_reader_requires_one_matching_source_shape(self):
        image = bytearray(0x400)
        self.assertIsNone(board_gpio_status_profile(image))
        reader(image, 0x100)
        self.assertEqual(board_gpio_status_profile(image), (0x03000720, 1, 1))
        struct.pack_into("<H", image, 0x100 + 22, 0xd000)
        self.assertIsNone(board_gpio_status_profile(image))
        reader(image, 0x100)
        reader(image, 0x200)
        self.assertIsNone(board_gpio_status_profile(image))

    def test_event_source_closes_both_polarities_over_one_sink(self):
        image = bytearray(0x400)
        start, sink = 0x100, 0x300
        reader(image, start)
        struct.pack_into('<H', image, start + 22, 0xd122)
        for offset, value in ((94, 0x2101), (96, 0x7141), (98, 0x2006),
                              (104, 0x20ff)):
            struct.pack_into('<H', image, start + offset, value)
        for offset in (28, 34, 100, 106):
            displacement = sink - (start + offset + 4)
            struct.pack_into('<2H', image, start + offset,
                             0xf000 | ((displacement >> 12) & 0x7ff),
                             0xf800 | ((displacement >> 1) & 0x7ff))
        self.assertTrue(board_gpio_status_event_source(image, sink))
        self.assertFalse(board_gpio_status_event_source(image, sink + 2))
        struct.pack_into('<H', image, start + 98, 0x2008)
        self.assertFalse(board_gpio_status_event_source(image, sink))

    def test_menu_contact_uses_detected_table_and_descriptor(self):
        table_offset = 0x200
        image = bytearray(0x400)
        event_reader(image, 0x100, 0x300)
        events = list(range(30))
        events[17] = 0x8c
        image[table_offset:table_offset + 30] = bytes(events)
        load_address = 0x01000000
        config = SimpleNamespace(load_address=load_address,
                                 flash_size=len(image))
        profile = dict(grammar='lg-descriptor-low5-6x5-raw-v1', rows=6,
                       columns=5, sense_bits=5,
                       event_sink_validation='validated-raw-enqueue-callsites',
                       function=load_address + 0x100,
                       descriptor_pointer=0x01817700,
                       raw_enqueue=load_address + 0x300,
                       event_table=load_address + table_offset,
                       event_codes=events,
                       provisional_mappings={5: {'event': 0x8d},
                                             8: {'event': 0x8c},
                                             11: {'event': 0x31}})
        result = qemu_descriptor_menu_highlight_contact(image, config, profile)
        self.assertEqual(result['provisional_mappings'][5]['event'], 0x8c)
        self.assertEqual(result['provisional_mappings'][11]['event'], 0x31)
        self.assertNotIn(8, result['provisional_mappings'])
        self.assertEqual(profile['provisional_mappings'][5]['event'], 0x8d)
        observed = {**profile['provisional_mappings'],
                    8: {'event': 0x8c, 'semantic_grammar_fingerprint': 'observed'}}
        self.assertIsNone(qemu_descriptor_menu_highlight_contact(
            image, config, dict(profile, provisional_mappings=observed)))
        for field in ('descriptor_pointer', 'raw_enqueue', 'event_table'):
            self.assertIsNone(qemu_descriptor_menu_highlight_contact(
                image, config, dict(profile, **{field: profile[field] + 2})))
        image[table_offset + 17] ^= 1
        self.assertIsNone(qemu_descriptor_menu_highlight_contact(image, config,
                                                                 profile))

    def test_irq_source_rejects_unqualified_route(self):
        image = bytearray(0x400)
        reader(image, 0x100)
        self.assertIsNone(board_gpio_status_irq_source(image, 0x300, {}))

    def test_firmware_signature_is_filename_and_model_independent(self):
        from corpus import FIRMWARE_ROOT, firmware_path
        from msm5xxx_emulator.detection import detect
        from msm5xxx_emulator.qemu.decoder import QemuDecoder

        names = ("SXS1V306_memory.bin", "SXS2V309_memory.bin",
                 "archive-copies/LG_SXS1V308_NOR_00000000_len_01800000.bin")
        for name in names:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                path = (FIRMWARE_ROOT.parent / name if name.startswith("archive-copies/")
                        else firmware_path(name))
                if not path.is_file():
                    self.skipTest(f"private firmware unavailable: {name}")
                copy = Path(directory) / "unrelated-firmware.bin"
                shutil.copyfile(path, copy)
                original = detect(path)
                renamed = detect(copy)
                self.assertEqual(original.board_gpio_status_profile, (0x03000720, 1, 1))
                self.assertEqual(renamed.board_gpio_status_profile, original.board_gpio_status_profile)
                self.assertEqual(renamed.board_status_input, original.board_status_input)
                for config in (original, renamed):
                    config.model = None
                    decoder = QemuDecoder(config)
                    self.assertTrue(decoder._lcd_paired_rgb565_enabled())
                    config.board_gpio_status_profile = None
                    self.assertFalse(decoder._lcd_paired_rgb565_enabled())

    def test_fold_irq_requires_live_source_chain(self):
        from corpus import firmware_path
        from msm5xxx_emulator.detection import detect
        from msm5xxx_emulator.devices.input import InputMixin

        class InputProbe(InputMixin):
            pass

        path = firmware_path('SXS1V306_memory.bin')
        config = detect(path)
        probe = InputProbe()
        probe.image = path.read_bytes()
        probe.config = config
        probe._init_input_state(config)
        profile = probe.direct_input_profile
        self.assertIsNotNone(profile)
        from msm5xxx_emulator.qemu.transport import qemu_lg_matrix_irq_property
        config.model = None
        self.assertIsNone(qemu_lg_matrix_irq_property(config, profile))
        route = profile['timer_bridge']['irq_route']
        sink = profile['raw_enqueue'] - config.load_address
        source = board_gpio_status_irq_source(probe.image, sink, route)
        self.assertIsNotNone(source)
        self.assertEqual(source[3] + 0x54, source[0])
        self.assertIsNone(board_gpio_status_irq_source(
            probe.image, sink, dict(route, callback_slot=route['callback_slot'] + 4)))
        changed = bytearray(probe.image)
        bank = struct.pack('<4I', 0x03000c88, 0x03000ca4, 0x03000cb0, 0x0300074c)
        offset = changed.find(bank)
        self.assertGreaterEqual(offset, 0)
        changed[offset] ^= 1
        self.assertIsNone(board_gpio_status_irq_source(bytes(changed), sink, route))
        changed = bytearray(probe.image)
        struct.pack_into('<H', changed, (source[2] & ~1) + 4, 0x2100)
        self.assertIsNone(board_gpio_status_irq_source(bytes(changed), sink, route))
