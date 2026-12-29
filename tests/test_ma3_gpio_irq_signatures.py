"""Synthetic GPIO registrars: no firmware data or image-specific addresses."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.registry import device_domain

find_route = device_domain('audio.ma3_gpio_irq').find_ma3_gpio_irq_candidate


def fixture(old=False, delta=0):
    image = bytearray(0x2000)
    def half(at, *values):
        struct.pack_into('<' + 'H' * len(values), image, at, *values)
    def word(at, *values):
        struct.pack_into('<' + 'I' * len(values), image, at, *values)
    def call(at, target):
        distance = target - at - 4
        half(at, 0xF000 | ((distance >> 12) & 2047), 0xF800 | ((distance >> 1) & 2047))
    def literal(at, register, value, pool):
        half(at, 0x4800 | register << 8 | (pool - ((at + 4) & ~3)) // 4)
        word(pool, value)
    registrar, callback, bus, dispatch = (p + delta for p in (0x200, 0x400, 0x500, 0x600))
    parent_registrar = 0x700 + delta
    pin, parent, timer = (23, 29, 30) if old else (0, 42, 43)
    table, callbacks, parent_table = 0x1001000, 0x1002000, 0x1003000
    half(registrar, 0xB5F0, 0x1C07, 0x1C0D if old else 0x1C0E, 0x1C14,
         0x2800, 0xDB01, 0x2F2F, 0xDD03, 0x2000, 0xBCF0)
    if old:
        half(registrar + 28, 0x00BA, 0x073B, 0x0F1B, 0x2101, 0x4099, 0x093F, 0x2318, 0x435F)
    else:
        half(registrar + 32, 0x073A, 0x0F12, 0x2001, 0x4090, 0x093A, 0x2318)
        half(registrar + 46, 0x4353)
    if not old:
        literal(registrar + 0x8A, 7, 0x3000CA0, registrar + 0xCC)
        half(registrar + 0x8C, 0x8ACA, 0x89BB, 0x89BC, 0x439A, 0x2301,
             0x02DB, 0x439C, 0x1C23, 0x431A, 0x82CA, 0x8AC9, 0x81B9)
    literal(registrar + 44, 3 if old else 7, table, registrar + 0xC0)
    literal(registrar + (46 if old else 56), 6 if old else 7, callbacks, registrar + 0xC4)
    literal(registrar + 54, 7 if old else 3, dispatch - 3, registrar + 0xC8)
    half(dispatch, 0xB5B0)
    literal(dispatch + 2, 4, 0x3000C80, dispatch + 0xC0)
    half(dispatch + 4, 0x8920)
    literal(dispatch + 6, 1, table, dispatch + 0xC4)
    half(dispatch + 8, 0x8A0A, 0x4002)
    half(0x100, 0x2100, 0x2000 | pin)
    literal(0x104, 2, callback | 1, 0x180)
    call(0x106, registrar)
    literal(0x120, 1, dispatch | 1, 0x184)
    half(0x122, 0x2000 | parent)
    call(0x124, parent_registrar)
    call(callback, bus)
    half(callback + 4, 0x4770)
    half(bus, 0x4770)
    source = 0x1000
    mask_base = parent_table - (12 if old else 16)
    word(source + timer * 28, 0x3000C80, 0x3000C94, 0x200, mask_base, mask_base + 6, 1, 0)
    word(source + parent * 28, 0x3000C84, 0x3000C98, 0x2000, mask_base + 2, mask_base + 8, 1, 0)
    gpio_source = source + (timer + 1) * 28 + (44 if old else 60)
    for bank in range(3):
        word(gpio_source + bank * 24, 0x3000C88 + bank * 4,
             0x3000CA4 + bank * 4, 0x3000CB0 + bank * 4, 0x300074C + bank * 4, 0xFFFF0000, 0)
    controller = {'accepted': True, 'status': 0x3000C80,
        'status_bank_count': 2 if old else 3, 'rom_seed': source + timer * 28,
        'registrar': parent_registrar, 'handler_file_offset': 0x800}
    audio = {'static_status': 'accepted', 'grammar': 'ma3-indexed-v1' if old else 'ma3-readback-v1',
             'sites': {'read_0': [bus]}}
    return image, controller, audio


def copied_fixture(target=0x1000000):
    """Parent table in the reset copy, its registrar in code RAM behind a veneer."""
    image, _, audio = fixture(old=True)
    audio['grammar'] = 'ma3-readback-v1'
    image[0x1000:] = bytes(0x1000)
    source, table, code, body = 0x1100, target + 0x100, 0x3801100, 0x900
    default = code + 0xA1
    def half(at, *values):
        struct.pack_into('<' + 'H' * len(values), image, at, *values)
    def word(at, *values):
        struct.pack_into('<' + 'I' * len(values), image, at, *values)
    word(0x0c00, 0x1000, target, 0x900, target + 0x900, 0x700)
    word(source + 43 * 28, 0x3000C80, 0x3000C94, 0x200, table - 16, table - 8, default, 0)
    word(source + 42 * 28, 0x3000C84, 0x3000C98, 0x2000, table - 14, table - 6, default, 0)
    for bank in range(3):
        word(source + 43 * 28 + 88 + bank * 24, 0x3000C88 + bank * 4,
             0x3000CA4 + bank * 4, 0x3000CB0 + bank * 4, 0x300074C + bank * 4, 0xFFFF0000, 0)
    half(0x122, 0x2000 | 42)
    half(0x700, 0x4778, 0x46C0, 0xC000, 0xE59F, 0xFF1C, 0xE12F)
    word(0x70C, code | 1)
    half(body, 0xB5F0, 0x1C04, 0x1C0F, 0, 0, 0x1C05, 0x2F00, 0x4E1B,
         0xD100, 0x1C37, 0x2C00, 0xDB01, 0x2C2C, 0xDB05)
    half(body + 40, 0x201C, 0x4900 | 21, 0x4360, 0x1840)
    half(body + 54, 0x620F, 0xE000, 0x6147)
    word(body + 0x7C, default)
    word(((body + 46) & ~3) + 21 * 4, table)
    half(body + 0xA2, 0x8848, 0x3001, 0x8048, 0x4770)
    return image, audio


class MA3GPIOSignaturesTests(unittest.TestCase):
    def route(self, image, controller, audio):
        with patch.dict(find_route.__globals__, {'find_ma3_readback_candidate': lambda _: audio}):
            return find_route(bytes(image), controller)

    def test_register_allocations_and_relocated_code(self):
        for old in (False, True):
            for delta in (0, 0x40):
                with self.subTest(old=old, delta=delta):
                    result = self.route(*fixture(old, delta))
                    self.assertEqual(result['status'], 'candidate')
                    self.assertEqual(result['fields'][:2], [23, 29] if old else [0, 42])
                    self.assertEqual(result['fields'][7], 0x401 + delta)

    def test_rejects_broken_registration_dispatcher_parent_and_audio_links(self):
        for offset in (0x102, 0x104, 0x106, 0x120, 0x124, 0x220, 0x604, 0x400, 0x1000 + 42 * 28 + 8):
            with self.subTest(offset=hex(offset)):
                image, controller, audio = fixture()
                image[offset] ^= 0x40
                self.assertEqual(self.route(image, controller, audio)['status'], 'rejected')

    def test_out_of_image_callback_and_call_targets_fail_closed(self):
        image, controller, audio = fixture()
        struct.pack_into('<I', image, 0x180, 0xFFFFFFFF)
        self.assertEqual(self.route(image, controller, audio)['status'], 'rejected')
        image, controller, audio = fixture()
        # A valid Thumb BL encoding whose target precedes the image.
        distance = -0x100 - 0x400 - 4
        struct.pack_into('<HH', image, 0x400,
            0xF000 | ((distance >> 12) & 2047), 0xF800 | ((distance >> 1) & 2047))
        self.assertEqual(self.route(image, controller, audio)['status'], 'rejected')

    def test_projection_retains_ram_base_vector_class(self):
        project = device_domain('audio.transport_projection').qemu_ma3_gpio_irq_property
        image, controller, audio = fixture()
        candidate = self.route(image, controller, audio)
        audio.update(family='ma3', grammar='ma3-readback-v1')
        config = SimpleNamespace(ram_base=0x1000000, ram_size=0x800000)
        candidate['vector_copy'] = [None, config.ram_base, None]
        with patch.dict(project.__globals__, {'find_ma3_gpio_irq_candidate': lambda *args: candidate}):
            self.assertIsNotNone(project(bytes(image), config, audio)[0])
            candidate['vector_copy'][1] += 0x200000
            self.assertEqual(project(bytes(image), config, audio),
                (None, 'ma3-audio-profile-unverified'))
            config.ram_base = 0x1800000
            candidate['vector_copy'][1] = config.ram_base
            # The route's own tables must lie in that RAM too.
            self.assertEqual(project(bytes(image), config, audio), (None, 'ma3-route-mapping-unverified'))
            candidate['fields'] = [value + 0x800000 if 0x1000000 <= value < 0x1800000 else value
                                   for value in candidate['fields']]
            self.assertIsNotNone(project(bytes(image), config, audio)[0])

    def test_unqualified_extended_enable_coordination_stays_unchanged(self):
        image, controller, audio = fixture()
        # A different ancillary GPIO mask is not the validated enable ABI.
        struct.pack_into('<H', image, 0x296, 0x031B)
        self.assertEqual(self.route(image, controller, audio)['status'], 'rejected')

    def test_transport_registrar_pairings(self):
        # The indexed transport is only verified behind the older registrar.
        for old, status in ((False, 'rejected'), (True, 'candidate')):
            with self.subTest(old=old):
                image, controller, audio = fixture(old)
                audio['grammar'] = 'ma3-readback-v1' if old else 'ma3-indexed-v1'
                self.assertEqual(self.route(image, controller, audio)['status'], status)

    def copied_route(self, image, audio, banks=3):
        shared = device_domain('rex.gpio_irq').copied_c80_controller.__globals__
        with patch.dict(shared, {'enabled_controller_layout': lambda _: (0x3000C80, banks)}), \
             patch.dict(find_route.__globals__, {
                 'find_ma3_readback_candidate': lambda _: audio,
                 'find_rex_static_controller_callback_candidate': lambda *a, **k: None}):
            return find_route(bytes(image))

    def test_parent_table_in_reset_copy_with_registrar_in_code_ram(self):
        image, audio = copied_fixture()
        # A second registration of the same pin and callback is one route.
        image[0x1C0:0x1C4] = image[0x100:0x104]
        struct.pack_into('<H', image, 0x1C4, 0x4A00 | (0x1E0 - 0x1C8) // 4)
        struct.pack_into('<I', image, 0x1E0, 0x401)
        distance = 0x200 - 0x1C6 - 4
        struct.pack_into('<HH', image, 0x1C6, 0xF000, 0xF800 | distance >> 1)
        result = self.copied_route(image, audio)
        self.assertEqual(result['status'], 'candidate')
        self.assertEqual(result['fields'], [23, 42, 0x1001000, 0x1002000, 0x1000100,
            0x601, 0, 0x401, 0x2000, 0x3000C84, 0x3000C98])
        self.assertEqual(result['registration_sites'], [0x106, 0x1C6])
        self.assertEqual(result['vector_copy'], [0x1000, 0x1000000, 0x900])

    def test_parent_table_tracks_the_scatter_destination(self):
        image, audio = copied_fixture(0x01004000)
        result = self.copied_route(image, audio)
        self.assertEqual(result['fields'][4], 0x01004100)
        image[0xc04] ^= 4
        self.assertEqual(self.copied_route(image, audio)['status'], 'rejected')

    def test_copy_record_after_a_large_boot_region(self):
        image, audio = copied_fixture()
        record = bytes(image[0xC00:0xC14])
        image[0xC00:0xC14] = bytes(20)
        image.extend(bytes(0x40100 - len(image)))
        for between, loop, status in ((0, 0x43192301, 'candidate'), (12, 0x43192301, 'candidate'),
                                      (8, 0x43192301, 'rejected'), (0, 0x43192302, 'rejected')):
            with self.subTest(between=between, loop=hex(loop)):
                late = image + record + bytes(between) + struct.pack('<3I', loop, 0x43996001, 0x46F7C006)
                self.assertEqual(self.copied_route(late, audio)['status'], status)

    def test_copied_parent_table_rejects_broken_links(self):
        # Registrar body, table literal, default callback, veneer, row and pin table.
        for offset in (0x90C, 0x97C, 0x980, 0x9A2, 0x700, 0x70C,
                       0x1100 + 43 * 28 + 12, 0x1100 + 42 * 28 + 8, 0x1100 + 43 * 28 + 88):
            with self.subTest(offset=hex(offset)):
                image, audio = copied_fixture()
                image[offset] ^= 0x40
                self.assertEqual(self.copied_route(image, audio)['status'], 'rejected')
        image, audio = copied_fixture()
        self.assertEqual(self.copied_route(image, audio, banks=2)['status'], 'rejected')
        self.assertEqual(self.copied_route(image[:0x1500], audio)['status'], 'rejected')
