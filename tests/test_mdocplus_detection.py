"""DiskOnChip Millennium Plus window from a synthetic TrueFFS probe chain."""
import struct
import unittest

from msm5xxx_emulator.detection.registry import device_domain

mdocplus_profile = device_domain('storage.mdocplus').mdocplus_profile

PROBE = 0x1000
WRAPPER = 0x1400
INIT = 0x1800
POOL = 0x1200


def _bl(image, pc, target):
    delta = target - pc - 4
    struct.pack_into('<HH', image, pc, 0xf000 | ((delta >> 12) & 0x7ff),
                     0xf800 | ((delta >> 1) & 0x7ff))


def _halves(image, address, *values):
    for index, value in enumerate(values):
        struct.pack_into('<H', image, address + index * 2, value)


def _ldr_r1(address):
    return 0x4900 | (POOL - ((address + 4) & ~3)) // 4


def _image(immediate=3, shift=23, callers=1):
    image = bytearray(0x4000)
    struct.pack_into('<I', image, POOL, 0x1006)
    # push {r4-r7,lr}; DOCControl write, CtrlConfirm write, ChipID read and compare.
    _halves(image, PROBE, 0xb5f0, _ldr_r1(PROBE + 2), 0x0000,
            _ldr_r1(PROBE + 6), 0x3170, 0x0000,
            _ldr_r1(PROBE + 12), 0x6ba0, 0x3906, 0x0000,
            0x2840, 0xd001, 0x2841, 0xbdf0)
    _halves(image, WRAPPER, 0xb5f3, 0x1c0d)
    _bl(image, WRAPPER + 4, PROBE)
    _halves(image, WRAPPER + 8, 0xbdf3)
    for index in range(callers):
        site = INIT + index * 0x40
        lsls = 0x0009 | shift << 6
        _halves(image, site, 0x2100 | immediate, lsls, 0x1c08, 0xb500)
        _bl(image, site + 8, WRAPPER)
    return image


class TestMDocPlusDetection(unittest.TestCase):
    def test_window_base_from_call_chain(self):
        self.assertEqual(mdocplus_profile(bytes(_image())), {'base': 0x01800000})

    def test_other_aligned_base(self):
        self.assertEqual(mdocplus_profile(bytes(_image(5, 22)))['base'], 0x01400000)

    def test_rejects_ambiguous_or_missing_chain(self):
        self.assertIsNone(mdocplus_profile(bytes(_image(callers=2))))
        image = _image()
        _halves(image, INIT + 8, 0, 0)
        self.assertIsNone(mdocplus_profile(bytes(image)))

    def test_rejects_unprobed_shape_and_bad_base(self):
        image = _image()
        _halves(image, PROBE + 24, 0x2842)
        self.assertIsNone(mdocplus_profile(bytes(image)))
        self.assertIsNone(mdocplus_profile(bytes(_image(3, 25))))
        self.assertIsNone(mdocplus_profile(bytes(_image(1, 12))))
        self.assertIsNone(mdocplus_profile(b''))
        self.assertIsNone(mdocplus_profile(None))


if __name__ == '__main__':
    unittest.main()
