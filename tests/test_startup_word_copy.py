"""Unoptimised startup copy loops that reach scatter records past the scanned prefix."""
import struct
import unittest

from msm5xxx_emulator.detection.layout_facts import find_linker_layout
from msm5xxx_emulator.detection.layout_queries.bootstrap import find_overlays
from msm5xxx_emulator.detection.startup_word_copy import thumb_word_copy_rows

LOOP = bytes.fromhex('0048006800490968401806 1c00480068051c00480068041cb44208d204e0281d051c201d041cf7e728682060'.replace(' ', ''))
PLAIN, FED = bytes.fromhex('f7e7'), bytes.fromhex('e003f6d101204049 087000200870f0e7'.replace(' ', ''))


def fixture(records, tail=PLAIN, loops=True):
    image = bytearray(0x60000)
    for index, (row, source, target, size, *rest) in enumerate(records):
        struct.pack_into(f'<{3 + len(rest)}I', image, row, source, target, size, *rest)
        at = 0x1000 + index * 0x100
        if loops:
            image[at:at + len(LOOP + tail)] = LOOP + tail
            for slot, (offset, value) in enumerate(((0, row + 4), (4, row + 8), (12, row), (18, row + 4))):
                pool = at + 0x60 + slot * 4
                image[at + offset] = (pool - (at + offset + 4 & ~3)) // 4
                struct.pack_into('<I', image, pool, value)
    return bytes(image)


CODE = (0x50000, 0x50020, 0x03800000, 0x4000)
DATA = (0x50100, 0x58000, 0x01000000, 0x2000, 0x01002000, 0x8000)


class StartupWordCopyTests(unittest.TestCase):
    def test_both_loop_endings_yield_their_record(self):
        for tail in (PLAIN, FED):
            self.assertEqual(list(thumb_word_copy_rows(fixture([CODE], tail))), [CODE])

    def test_records_past_the_prefix_need_their_loop(self):
        image = fixture([CODE, DATA])
        self.assertEqual([(item.source, item.target, item.size) for item in find_overlays(image)], [CODE[1:]])
        layout = find_linker_layout(image)
        self.assertEqual((layout.table_offset, layout.data_target, layout.bss_size), (0x50100, 0x01000000, 0x8000))
        bare = fixture([CODE, DATA], loops=False)
        self.assertEqual(find_overlays(bare), [])
        self.assertIsNone(find_linker_layout(bare))

    def test_mismatched_fields_and_truncation(self):
        image = bytearray(fixture([CODE]))
        struct.pack_into('<I', image, 0x1060, 0x50008)
        self.assertEqual(list(thumb_word_copy_rows(bytes(image))), [])
        for end in (0x1020, 0x1064, 0x50004):
            self.assertEqual(list(thumb_word_copy_rows(fixture([CODE])[:end])), [])


if __name__ == '__main__':
    unittest.main()
