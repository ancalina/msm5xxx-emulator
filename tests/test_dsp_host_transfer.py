"""Synthetic coverage for the linked DSP image transfer detector."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.audio.dsp_host import (
    dsp_host_transfer_property,
    find_dsp_host_transfer,
)
from msm5xxx_emulator.detection.devices.audio.block import machine_properties


def _branch_link(at, target):
    displacement = target - (at + 4)
    return struct.pack("<HH", 0xF000 | ((displacement >> 12) & 0x7FF),
                       0xF800 | ((displacement >> 1) & 0x7FF))


def _literal_load(register, instruction, literal):
    pc = (instruction + 4) & ~3
    return 0x4800 | register << 8 | ((literal - pc) >> 2)


def _fixture(base=0x03412000):
    image = bytearray(0x900)
    loader = 0x40
    image[0x10:0x14] = _branch_link(0x10, loader)
    halfwords = {
        0x00: 0xB5F0, 0x02: 0x1C0C, 0x04: 0x1C07, 0x06: 0x2040,
        0x50: 0x8108, 0x60: 0x6889, 0x62: 0x2201, 0x64: 0x0312,
        0x66: 0x1A57, 0x68: 0x040A, 0x6A: 0x5831,
        0x7A: 0x8188, 0x7C: 0x3F01, 0x7E: 0x2F00, 0x80: 0xDCFB,
    }
    for offset, value in halfwords.items():
        struct.pack_into("<H", image, loader + offset, value)
    image[loader + 0x4A:loader + 0x4C] = struct.pack(
        "<H", _literal_load(1, loader + 0x4A, loader + 0x220))
    image[loader + 0x6C:loader + 0x6E] = struct.pack(
        "<H", _literal_load(0, loader + 0x6C, loader + 0x224))
    image[loader + 0x70:loader + 0x74] = _branch_link(loader + 0x70, 0x300)
    image[loader + 0x74:loader + 0x76] = struct.pack(
        "<H", _literal_load(0, loader + 0x74, loader + 0x228))
    image[loader + 0x76:loader + 0x78] = struct.pack(
        "<H", _literal_load(1, loader + 0x76, loader + 0x22C))
    struct.pack_into("<IIII", image, loader + 0x220, base, base + 12,
                     0xFFFF, base)
    helper = {
        0x00: 0xB580, 0x02: 0x2300, 0x04: 0xE004, 0x06: 0x1C1F,
        0x08: 0x007F, 0x0A: 0x5BCF, 0x0C: 0x3301, 0x0E: 0x8007,
        0x10: 0x4293, 0x12: 0xDBF8, 0x14: 0xBD80,
    }
    for offset, value in helper.items():
        struct.pack_into("<H", image, 0x300 + offset, value)
    return image


def _demod_fixture():
    image = _fixture()
    entry, helper = 0x400, 0x600
    image[0x20:0x24] = _branch_link(0x20, entry)
    demod_base, status_source, status_base = 0x03302000, 0x03302010, 0x03750000
    readback_base = status_base + 0x10

    def half(offset, value):
        struct.pack_into("<H", image, entry + offset, value)

    def literal(register, offset, pool, value):
        half(offset, _literal_load(register, entry + offset, pool))
        struct.pack_into("<I", image, pool, value)

    for offset, value in ((0, 0xB5F0), (2, 0x2700), (4, 0x2400), (6, 0x2501),
                          (0x18, 0x2000), (0x1A, 0x7308), (0x20, 0x2303),
                          (0x22, 0x035B), (0x30, 0x8000), (0x32, 0x8188),
                          (0x44, 0x4800), (0x52, 0x8202), (0x58, 0x8201),
                          (0x96, 0x200E), (0x98, 0x7238), (0x9A, 0x2000),
                          (0x9C, 0x7338), (0x9E, 0x7A38), (0xBC, 0x893E),
                          (0xC2, 0x42B3), (0xCC, 0xDCF4)):
        half(offset, value)
    literal(1, 0x16, 0x700, status_source)
    literal(1, 0x30, 0x704, demod_base)
    literal(0, 0x44, 0x708, demod_base)
    literal(7, 0x94, 0x70C, readback_base)
    image[entry + 0x1C:entry + 0x20] = _branch_link(entry + 0x1C, helper)
    image[entry + 0xA0:entry + 0xA4] = _branch_link(entry + 0xA0, helper)
    helper_code = ((0, 0xB508), (0x06, 0x7B00), (0x12, 0xBD08))
    for offset, value in helper_code:
        struct.pack_into("<H", image, helper + offset, value)
    struct.pack_into("<H", image, helper + 2,
                     _literal_load(0, helper + 2, 0x710))
    struct.pack_into("<I", image, 0x710, status_base)
    return image


class DspHostTransferTests(unittest.TestCase):
    def test_detects_complete_upload_and_derives_ports(self):
        image = bytes(_fixture())
        self.assertEqual(find_dsp_host_transfer(image),
                         {"audio_base": 0x03412000, "word_count": 0x1000})
        self.assertEqual(dsp_host_transfer_property(image),
                         "dsp-host-transfer=3412000:1000:0:0:0:0")

    def test_links_demod_upload_readback_and_status_response(self):
        profile = find_dsp_host_transfer(bytes(_demod_fixture()))
        self.assertEqual(profile, {
            "audio_base": 0x03412000,
            "word_count": 0x1000,
            "demod_base": 0x03302000,
            "readback_base": 0x03750010,
            "status_address": 0x0375000C,
            "status_value": 0x60,
        })
        image = bytes(_demod_fixture())
        config = type("Config", (), {"flash_size": len(image),
                                      "detection_notes": []})()
        prop = "dsp-host-transfer=3412000:1000:3302000:3750010:375000c:60"
        self.assertIn(prop, machine_properties(image, config))
        self.assertTrue(any("4,096-word image" in note
                            for note in config.detection_notes))

    def test_rejects_incomplete_copy_and_padding_paths(self):
        image = _fixture()
        image[0x40 + 0x80:0x40 + 0x82] = struct.pack("<H", 0xDCFA)
        self.assertIsNone(find_dsp_host_transfer(bytes(image)))
        image = _fixture()
        image[0x40 + 0x6A:0x40 + 0x6C] = struct.pack("<H", 0x5830)
        self.assertIsNone(find_dsp_host_transfer(bytes(image)))

    def test_requires_firmware_call_to_complete_loader(self):
        image = _fixture()
        image[0x10:0x14] = bytes(4)
        self.assertIsNone(find_dsp_host_transfer(bytes(image)))

    def test_rejects_conflicting_host_bases(self):
        image = _fixture()
        duplicate = _fixture(0x03512000)
        image.extend(duplicate)
        self.assertIsNone(find_dsp_host_transfer(bytes(image)))


if __name__ == "__main__":
    unittest.main()
