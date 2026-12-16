"""Synthetic source and queue checks for the offline keypad extractor."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.input.generic_table import extract_key_table
from test_sbi_raw_input import _ThumbImage


def fixture():
    a = _ThumbImage(size=0x500)
    a.at(0x100)
    a.words(0xb5b0)  # push {r4,r5,r7,lr}
    a.ldr(5, 'sense_pointer')
    a.words(0x2400)  # row = 0
    a.label('row')
    sense = a.position
    a.words(0x7828, 0x0700, 0x0f00, 0x280f)  # read and mask four bits
    a.bcond(0, 'increment')
    a.ldr(1, 'decoder_pointer')
    a.words(0x2302, 0x5c08, 0x3908, 0x4358, 0x1840, 0x5d07)
    a.b('deliver')
    a.label('increment')
    a.words(0x3401, 0x2c02)
    a.bcond(11, 'row')
    a.label('deliver')
    a.words(0x1c38)  # event in r7 -> r0
    a.bl('queue')
    a.words(0xbdb0)
    a.at(0x180)
    a.label('queue')
    a.words(0xb510, 0x1c04)  # save event argument in r4
    a.ldr(2, 'queue_pointer')
    a.words(0x7850, 0x7813, 0x1c41, 0x06c9, 0x0ec9, 0x4299)
    a.bcond(0, 'queue_done')
    a.words(0x1880, 0x7084, 0x7850, 0x3001, 0x06c0, 0x0ec0, 0x7050)
    a.label('queue_done')
    a.words(0xbd10)
    a.at(0x200)
    a.pool('decoder_pointer', 0x308)
    a.pool('queue_pointer', 0x01000080)
    a.pool('sense_pointer', 0x03000100)
    a.image[0x300:0x308] = bytes(range(0x10, 0x18))
    decoder = bytearray(16)
    for index, value in enumerate((14, 13, 11, 7)):
        decoder[value] = index
    a.image[0x308:0x318] = decoder
    image = a.finish()
    profile = {'rows': 2, 'columns': 4, 'sense_site': sense,
               'sense_address': 0x03000100,
               'single_key_column_sense': [14, 13, 11, 7]}
    config = SimpleNamespace(load_address=0, flash_size=len(image),
                             ram_base=0x01000000, ram_size=0x1000)
    return image, profile, config, a.labels


class GenericKeyTableTests(unittest.TestCase):
    def test_source_chain_and_rejections(self):
        image, profile, config, labels = fixture()
        result = extract_key_table(image, profile, config)
        self.assertIsNotNone(result)
        self.assertEqual((result.address, result.rows, result.columns, result.width),
                         (0x300, 2, 4, 1))
        self.assertEqual(result.codes, tuple(range(0x10, 0x18)))
        self.assertEqual(result.queue_entry, labels['queue'])
        self.assertIsNone(extract_key_table(image[:0x305], profile, config))
        unrelated = bytearray(image)
        struct.pack_into('<H', unrelated, labels['queue'] + 0x16, 0x46c0)
        self.assertIsNone(extract_key_table(bytes(unrelated), profile, config))
        bad_geometry = dict(profile, rows=3)
        self.assertIsNone(extract_key_table(image, bad_geometry, config))
        unrelated_port = dict(profile, sense_address=0x03000104)
        self.assertIsNone(extract_key_table(image, unrelated_port, config))
        outside = dict(profile, sense_site=len(image) + 2)
        self.assertIsNone(extract_key_table(image, outside, config))
        bad_decoder = bytearray(image)
        bad_decoder[0x308 + 13] = bad_decoder[0x308 + 14]
        self.assertIsNone(extract_key_table(bytes(bad_decoder), profile, config))
        reordered = bytearray(image)
        for sense, column in zip((14, 13, 11, 7), (2, 0, 3, 1)):
            reordered[0x308 + sense] = column
        self.assertEqual(extract_key_table(bytes(reordered), profile, config).codes,
                         (0x14, 0x15, 0x10, 0x11, 0x16, 0x17, 0x12, 0x13))
        duplicate = bytearray(image)
        duplicate[0x301] = duplicate[0x300]
        self.assertEqual(extract_key_table(bytes(duplicate), profile, config).codes[:2],
                         (0x10, 0x10))
        self.assertIsNone(extract_key_table(b'', {}, config))


if __name__ == '__main__':
    unittest.main()
