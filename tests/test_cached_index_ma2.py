"""Synthetic MA2 driver that skips an unchanged register index."""
import struct
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.audio.rules.cached_index_ma2 import SOURCE_CLASS, find_cached_index_ma2, find_unnamed_ma2
from msm5xxx_emulator.detection.devices.audio.rules.transport import find_audio_transport
from msm5xxx_emulator.detection.devices.audio.selection import boot_transport_selection
from msm5xxx_emulator.detection.devices.audio.transport_projection import qemu_audio_aperture
from test_external_devices import _thumb_bl

LOCK, UNLOCK, WRITER, READER, WRITE, READ, PAGE = 0x100, 0x110, 0x200, 0x300, 0x400, 0x420, 0x440


def image(*, select=0x80, reader_select=0x80, second=9, reader_state=0x01000100, unlock=UNLOCK, page=PAGE):
    data = bytearray(0x800)

    def place(at, code, *calls):
        data[at:at + len(bytes.fromhex(code))] = bytes.fromhex(code)
        for offset, target in calls:
            struct.pack_into('<2H', data, at + offset, *_thumb_bl(at + offset, target))

    call = '00000000'
    place(LOCK, '7047')
    place(UNLOCK, '7047')
    place(WRITER, f'f0b5 0f4d 071c 6878 0c1c {select:02x}26 3604 b842 09d1 {call} b470 0028 01d1 {call} f0bc 08bc 1847'
          f'{call} 3770 b470 0028 01d1 {call} 6f70 f2e7',
          (0x12, LOCK), (0x1c, UNLOCK), (0x26, LOCK), (0x32, unlock))
    place(READER, f'b0b5 0f4d 071c 6878 {reader_select:02x}24 2404 b842 07d1 {call} a478 0028 0bd1 {call} 08e0'
          f'{call} 2770 a478 0028 01d1 {call} 6f70 201c b0bc 08bc 1847',
          (0x10, LOCK), (0x1a, UNLOCK), (0x20, LOCK), (0x2c, UNLOCK))
    struct.pack_into('<I', data, WRITER + 0x40, 0x01000100)
    struct.pack_into('<I', data, READER + 0x40, reader_state)
    place(WRITE, f'00b5 {call} 00bd', (2, WRITER))
    place(READ, f'00b5 {call} 00bd', (2, READER))
    place(PAGE, f'80b5 c707 ff0f 391c 0f20 {call} 80bd', (10, WRITE))
    for at, first, last in ((0x480, 8, second), (0x4c0, 11, 12)):
        place(at, f'80b5 0020 {call} {first:02x}20 {call} 071c {last:02x}20 {call} 3902 0843 80bd',
              (4, page), (10, READ), (18, READ))
    return bytes(data)


class CachedIndexMa2Tests(unittest.TestCase):
    def test_port_and_projection(self):
        audio = find_audio_transport(image())
        self.assertEqual((audio['source_class'], audio['family'], audio['base'], audio['data_offset']),
                         (SOURCE_CLASS, 'ma2', 0x800000, 2))
        self.assertEqual(audio['sites'], {'write_0': [WRITER + 0x2a, READER + 0x24],
                                          'write_2': [WRITER + 0x16, WRITER + 0x2c],
                                          'read_2': [READER + 0x14, READER + 0x26]})
        self.assertIsNotNone(qemu_audio_aperture(audio))
        for base in (0x700000, 0x01000000, 0x03000000):
            self.assertIsNone(qemu_audio_aperture({**audio, 'base': base}))

    def test_other_drivers_are_rejected(self):
        for changes in ({'reader_select': 0x81}, {'second': 10}, {'reader_state': 0x01000200},
                        {'unlock': LOCK}, {'page': WRITE}):
            with self.subTest(changes):
                self.assertIsNone(find_cached_index_ma2(image(**changes)))
        self.assertIsNone(find_cached_index_ma2(image()[:READER + 0x20]))


SELECT, HANDLER, POLL, SERVICE, PUMP = 0x240, 0x1c00, 0x500, 0x540, 0x600


def unnamed_image(*, second=9, handler=True, handler_page=SELECT, polls=1, pin=0x03000670, serviced=0x400, compare='0028'):
    """write(index, value), write_block(index, bytes, count) and read(index) with the port formed in code."""
    data, call = bytearray(0x2000), '00000000'

    def place(at, code, *calls):
        code = bytes.fromhex(code)
        data[at:at + len(code)] = code
        for offset, target in calls:
            struct.pack_into('<2H', data, at + offset, *_thumb_bl(at + offset, target))

    place(0x100, '7047')
    place(0x102, f'0006 000e 0522 d205 00b5 1070 034b 5870 9170 {call} 08bc 1847 0000', (0x12, 0x100))
    place(0x120, f'80b5 0527 ff05 3870 084b 5870 {call} 0020 05e0 0b78 0131 bb70 0130 0004 000c 9042 f7db 80bc 08bc 1847',
          (0x0c, 0x100))
    place(0x150, f'0521 c905 00b5 0870 034a 5070 {call} 8878 08bc 1847 0000', (0x0c, 0x100))
    for at in (0x11c, 0x14c, 0x168):
        struct.pack_into('<I', data, at, 0x01000100)
    place(SELECT, f'80b5 c707 ff0f 391c 0f20 {call} 80bd', (10, 0x102))
    for at, first, last in ((0x400, 8, second), (0x440, 11, 12)):
        place(at, f'80b5 0020 {call} {first:02x}20 {call} 071c {last:02x}20 {call} 3902 0843 80bd',
              (4, SELECT), (10, 0x150), (18, 0x150))
    if handler:
        place(HANDLER, f'80b5 064f b878 {call} f878 0521 c905 7870 7878 0870 80bc',
              (6, handler_page))
    for index in range(polls):
        at = POLL + index * 0x20
        place(at, '0048 0078 8008 01d2 0120 7047 0020 7047')
        data[at] = 4 - index
        struct.pack_into('<I', data, at + 0x14 - index * 4, pin)
        place(SERVICE + index * 0x40, f'00b5 {call} {compare} 02d0 {call} 00bd', (2, at), (10, PUMP))
    place(PUMP, f'00b5 {call} 00bd', (2, PUMP + 0x40))
    place(PUMP + 0x40, f'00b5 {call} 00bd', (2, serviced))
    return bytes(data)


class UnnamedMa2Tests(unittest.TestCase):
    def test_registers_identify_the_chip_and_its_request_pin(self):
        audio = find_audio_transport(unnamed_image())
        self.assertEqual((audio['source_class'], audio['family'], audio['base'], audio['data_offset']),
                         ('banked-register-port-v1', 'ma2', 0x02800000, 2))
        self.assertEqual(audio['sites'], {'write_0': [0x10c, 0x126, 0x156, HANDLER + 0x14], 'write_2': [0x112, 0x138],
                                          'read_2': [0x160]})
        self.assertEqual((audio['index_restore_sites'], audio['irq_pin']), ([HANDLER + 0x14], [0x03000670, 2]))
        self.assertIsNotNone(qemu_audio_aperture(audio))
        # A fourth index write that no handler explains stays outside the aperture.
        self.assertIsNone(qemu_audio_aperture({**audio, 'index_restore_sites': []}))
        chosen = boot_transport_selection(b'', audio, SimpleNamespace(load_address=0, flash_size=0x800000, ram_base=0x01000000, ram_size=0x800000), ma3_indexed_ram_profile=False,
                                          upper_nor_present=False, experimental_audio_refill=False)
        self.assertIn('ma2-irq-pin=3000670:2', chosen['properties'])

    def test_restore_and_pin_are_optional(self):
        audio = find_unnamed_ma2(unnamed_image(handler=False, polls=0))
        self.assertEqual((audio['sites']['write_0'], audio['irq_pin']), ([0x10c, 0x126, 0x156], None))
        self.assertIsNotNone(qemu_audio_aperture(audio))
        self.assertEqual(find_unnamed_ma2(unnamed_image(handler_page=0x102))['index_restore_sites'], [])
        for changes in ({'polls': 2}, {'pin': 0x03000100}, {'serviced': 0x440}, {'compare': '0128'}):
            with self.subTest(changes):
                self.assertIsNone(find_unnamed_ma2(unnamed_image(**changes))['irq_pin'])

    def test_other_chips_and_truncation_are_rejected(self):
        self.assertIsNone(find_unnamed_ma2(unnamed_image(second=10)))
        for size in (0, 0x140, 0x158, SELECT + 8, 0x450):
            self.assertIsNone(find_unnamed_ma2(unnamed_image()[:size]))


if __name__ == '__main__':
    unittest.main()
