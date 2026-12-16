"""Synthetic descriptor and callbacks of the unlock-bypass file-system partition."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.storage import bypass_fs_nor as m

ENTRY, STRING = 0x4000, 0x3000
RAM, RAM_SIZE = 0x01000000, 0x00800000


def fixture(count=4, base=0x40000, identity=0x00840098, copy=RAM + 0x1ACC, sector=0x10000):
    image = bytearray(0x100000)
    image[STRING:STRING + 40] = (m._MARKER + b'SAMPLE NOR x16\0').ljust(40, b'\0')
    struct.pack_into('<2I', image, ENTRY, STRING + len(m._MARKER), count)
    struct.pack_into(f'<{count}I', image, ENTRY + 8, *[sector] * count)
    start, reader, status, eraser, writer, suspend, resume = 0x1000, 0x1100, 0x1208, 0x1300, 0x1400, 0x1600, 0x1700
    struct.pack_into('<12I', image, ENTRY + m._RECORD, identity, 0, 1, base // 2, count * sector // 2,
                     *(at | 1 for at in (start, reader, writer, eraser, status, suspend, resume)))
    for at, fragments in ((writer, m._WRITER), (eraser, m._ERASER), (suspend, m._SUSPEND), (resume, m._RESUME)):
        for fragment in fragments:
            code = bytes.fromhex(fragment)
            image[at:at + len(code)] = code
            at += len(code) + 4
    image[status - 8:status] = bytes.fromhex('00487047') + struct.pack('<I', copy)
    return image


def find(image):
    return m.find_bypass_fs_nor(bytes(image), len(image), RAM, RAM_SIZE)


class BypassFileSystemNorTests(unittest.TestCase):
    def test_partition(self):
        self.assertEqual(find(fixture()), (0x40000, 0x40000, 0x10000, 0x98, 0x84))

    def test_rejects_open_evidence(self):
        for options in (dict(identity=0xFFFF0098), dict(base=0), dict(base=0x42000), dict(base=0xE0000), dict(copy=0x100),
                        dict(sector=0x8000)):
            with self.subTest(options=options):
                self.assertIsNone(find(fixture(**options)))
        for at in (0x1400, 0x1300, 0x1600, 0x1700, 0x1200, STRING, ENTRY + 4):
            image = fixture()
            image[at] ^= 0x40
            with self.subTest(at=hex(at)):
                self.assertIsNone(find(image))
        for image in (b'', fixture()[:0x4100], bytes(0x1000)):
            self.assertIsNone(find(image))


if __name__ == '__main__':
    unittest.main()
