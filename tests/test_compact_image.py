"""Synthetic download files that leave out the NOR range before the last segment."""
import struct
import tempfile
import unittest
from pathlib import Path

from msm5xxx_emulator.detection.compact_image import compact_segments, flash_image
from msm5xxx_emulator.detection.firmware_image import load_firmware_image

ROUTINE, STORED = 0x2100, 0x2040
SPLIT, BASE, END = 0x40000, 0x100000, 0x11F000


def movs_shift(register, value):
    shift = next(n for n in range(32) if value >> n <= 0xFF and not value & (1 << n) - 1)
    return struct.pack('<2H', 0x2000 | register << 8 | value >> shift, shift << 6 | register * 9)


def routine():
    service = bytes.fromhex('230401d10a700d70')
    add = bytes.fromhex('23880234db191f04')
    code = bytearray(bytes.fromhex('b0b50027') + movs_shift(4, 0x2000) + bytes.fromhex('00f000f8') + b'\x00\x49\x01\x22\x00\x25')
    for end, start in ((0x20000, 0x30000), (SPLIT, BASE)):
        code += service + add + b'\x3f\x0c' + movs_shift(3, end) + bytes.fromhex('9c42f2d3') + movs_shift(4, start)
    last = len(code) + len(service + add)
    code += service + add + b'\x00\x4b\x3f\x0c' + bytes.fromhex('9c42f3d3')
    word = len(code)
    code += b'\x00\x49' + bytes.fromhex('0988791a0f043f0c') + b'\xc0\x46' * 4
    code += b'\xc0\x46' * ((ROUTINE + len(code)) % 4 // 2)
    for at, value in ((last, END), (word, STORED)):
        code[at] = (len(code) - ((at + 4) & ~3)) // 4
        code += struct.pack('<I', value)
    return bytes(code)


def fixture(header=0x100):
    full = bytearray((index * 7 + (index >> 8)) & 0xFF for index in range(END))
    struct.pack_into('<8I', full, 0, *([0xEA000000] * 8))
    code = routine()
    full[ROUTINE:ROUTINE + len(code)] = code
    full[0x2000:0x2100] = bytes(0x100)
    full[SPLIT:BASE] = b'\xff' * (BASE - SPLIT)
    halves = struct.unpack(f'<{END // 2}H', full)
    total = sum(sum(halves[a // 2:b // 2]) for a, b in ((0x2000, 0x20000), (0x30000, SPLIT), (BASE, END)))
    struct.pack_into('<H', full, STORED, total & 0xFFFF)
    return b'SKD!'.ljust(header, b'\0') + bytes(full[:SPLIT] + full[BASE:]), bytes(full)


class CompactImageTests(unittest.TestCase):
    def test_restores_the_erased_range(self):
        for header in (0, 0x100):
            raw, full = fixture(header)
            segments = compact_segments(raw + b'loader stub')
            self.assertEqual([(base, len(data)) for base, data in segments], [(0, SPLIT), (BASE, END - BASE)])
            image = flash_image(segments)
            self.assertEqual(len(image), 0x120000)
            self.assertEqual(image[:END], full)
            self.assertEqual(set(image[END:]), {0xFF})

    def test_loader_reports_source_identity_and_holes(self):
        raw, full = fixture()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'download.bin')
            path.write_bytes(raw)
            loaded = load_firmware_image(path)
        self.assertEqual((loaded.format, loaded.source_size), ('compact-nor', len(raw)))
        self.assertEqual(loaded.image[:END], full)
        self.assertTrue(loaded.image_view.covers(0, SPLIT))
        self.assertFalse(loaded.image_view.covers(SPLIT, 4))

    def test_directory_bounds_payload_and_confirms_sector_addresses(self):
        _, full = fixture()
        payload = full[:SPLIT] + full[BASE:]
        offset = 0x180
        raw = bytearray(b'SKD File'.ljust(offset, b'\0') + payload + b'auxiliary loader')
        table = len(raw)
        raw.extend(struct.pack('<4I', 0x2000, BASE, BASE + 0x10000, 0xFFFF))
        struct.pack_into('<I12xI', raw, 0x20, offset, len(payload))
        struct.pack_into('<II', raw, 0xA8, table, 4)
        self.assertEqual(compact_segments(raw), ((0, full[:SPLIT]), (BASE, full[BASE:])))
        for field, value in ((0x30, len(payload) - 2), (0xA8, offset), (0xAC, 5),
                             (table + 4, BASE - 0x10000), (table + 12, 0)):
            with self.subTest(field=field):
                broken = bytearray(raw)
                struct.pack_into('<I', broken, field, value)
                self.assertIsNone(compact_segments(broken))

    def test_wrong_sum_full_image_and_truncation_stay_raw(self):
        raw, full = fixture()
        damaged = bytearray(raw)
        damaged[0x100 + 0x5000] ^= 1
        for image in (bytes(damaged), full, raw[:-2], raw[:0x1000], b''):
            self.assertIsNone(compact_segments(image))


if __name__ == '__main__':
    unittest.main()
