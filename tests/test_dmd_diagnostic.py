"""Synthetic diagnostic-bearing DMD completion routine."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.dmd.completion import DMD_DOWNLOAD_5500_LITERALS, detect_dmd_download_5500
from thumb_image import ThumbImage

ENTRY = 0x100


def image(label=0x64):
    data = ThumbImage(0x300)
    for offset, text in ((0, 'b0b50020'), (8, '00230028164908d00888032804dc002200211448'), (0x20, '0ce013480288'),
                         (0x27, f'2a0cd00988032905dc01880e48{label:02x}222430'), (0x3C, '0020b0bc08bc18470b481c1c8380'),
                         (0x4E, '0a4f0a4d02e0381c'), (0x5A, 'e889084b9842f8d1ec810120eae7')):
        data.code(ENTRY + offset, text)
    for offset in (4, 0x1C, 0x38, 0x4A, 0x56):
        data.call(ENTRY + offset, 0x240)
    data[ENTRY + 0x70:ENTRY + 0x70 + len(DMD_DOWNLOAD_5500_LITERALS)] = DMD_DOWNLOAD_5500_LITERALS
    return bytes(data)


class DmdDiagnosticTests(unittest.TestCase):
    def test_both_report_labels_name_the_same_protocol(self):
        self.assertEqual(detect_dmd_download_5500(image()), ENTRY)
        self.assertEqual(detect_dmd_download_5500(image(0x6C)), ENTRY)

    def test_other_code_is_rejected(self):
        self.assertIsNone(detect_dmd_download_5500(image(0x65)))
        self.assertIsNone(detect_dmd_download_5500(image()[:ENTRY + 0x80]))
        changed = bytearray(image(0x6C))
        struct.pack_into('<H', changed, ENTRY + 0x5A, 0)
        self.assertIsNone(detect_dmd_download_5500(bytes(changed)))


if __name__ == '__main__':
    unittest.main()
