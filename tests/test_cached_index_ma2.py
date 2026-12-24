"""Synthetic MA2 driver that skips an unchanged register index."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.audio.rules.cached_index_ma2 import SOURCE_CLASS, find_cached_index_ma2
from msm5xxx_emulator.detection.devices.audio.rules.transport import find_audio_transport
from msm5xxx_emulator.detection.devices.audio.transport_projection import qemu_audio_aperture
from test_external_devices import _thumb_bl

LOCK, UNLOCK, WRITER, READER, WRITE, READ, PAGE = 0x100, 0x110, 0x200, 0x300, 0x400, 0x420, 0x440


def image(*, select=0x80, reader_select=0x80, second=9, reader_state=0x01000100, unlock=UNLOCK, page=PAGE, cached=1, stored=None):
    data = bytearray(0x800)

    def place(at, code, *calls):
        data[at:at + len(bytes.fromhex(code))] = bytes.fromhex(code)
        for offset, target in calls:
            struct.pack_into('<2H', data, at + offset, *_thumb_bl(at + offset, target))

    call = '00000000'
    load, store = (struct.pack('<H', word | at << 6).hex()
                   for word, at in ((0x7828, cached), (0x702f, cached if stored is None else stored)))
    place(LOCK, '7047')
    place(UNLOCK, '7047')
    place(WRITER, f'f0b5 0f4d 071c {load} 0c1c {select:02x}26 3604 b842 09d1 {call} b470 0028 01d1 {call} f0bc 08bc 1847'
          f'{call} 3770 b470 0028 01d1 {call} {store} f2e7',
          (0x12, LOCK), (0x1c, UNLOCK), (0x26, LOCK), (0x32, unlock))
    place(READER, f'b0b5 0f4d 071c {load} {reader_select:02x}24 2404 b842 07d1 {call} a478 0028 0bd1 {call} 08e0'
          f'{call} 2770 a478 0028 01d1 {call} {store} 201c b0bc 08bc 1847',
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

    def test_cached_index_position_comes_from_the_driver(self):
        audio = find_cached_index_ma2(image(cached=7))
        self.assertEqual((audio['base'], audio['ram_dependencies']), (0x800000, [[0x01000100, 8]]))

    def test_other_drivers_are_rejected(self):
        for changes in ({'reader_select': 0x81}, {'second': 10}, {'reader_state': 0x01000200},
                        {'unlock': LOCK}, {'page': WRITE}, {'cached': 7, 'stored': 1}):
            with self.subTest(changes):
                self.assertIsNone(find_cached_index_ma2(image(**changes)))
        self.assertIsNone(find_cached_index_ma2(image()[:READER + 0x20]))


if __name__ == '__main__':
    unittest.main()
