"""A named sector record whose methods drive a protected x16 array."""
import struct
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.storage.named_protected_nor import SIGNATURE, find_named_protected_nor
from msm5xxx_emulator.detection.devices.storage.protected_nor import find_protected_nor_profile
from msm5xxx_emulator.detection.devices.storage.transport_projection import qemu_protected_nor_properties

RECORD, BASE, SIZE = 0x4000, 0x40000, 0x40000
PROGRAM, ERASE, POLL, SUSPEND, RESUME, PROBE = 0x1000, 0x1200, 0x1300, 0x1400, 0x1500, 0x1600


def mov(register, value):
    return 0x2000 | register << 8 | value


def store(value, base):
    return 0x8000 | base << 3 | value


def grant(base, mask=0x7F):
    """60, the sector number, ac, its complement, 7b: r1 to r3 are scratch."""
    return [mov(1, 0x60), store(1, base), 0x0C01 | base << 3, 0x064A, 0x0E52, store(2, base),
            mov(2, 0xAC), store(2, base), mov(2, mask), 0x43C9, 0x4011, store(1, base), mov(1, 0x7B), store(1, base)]


def commands(base, *values):
    return [op for value in values for op in (mov(3, value), store(3, base))]


def fixture(sectors=(0x10000,) * 3 + (0x4000,) * 4, status_base=0, mask=0x7F, probed=RECORD + 0x140, resume=0xD0):
    image = bytearray(BASE + SIZE)
    def code(at, *ops):
        struct.pack_into(f'<{len(ops)}H', image, at, *ops)
    code(PROGRAM, 0xB5F0, *grant(4), *commands(4, 0x40), store(5, 4), *grant(0), *commands(0, 0x41),
         *commands(status_base, 0x70, 0x50, 0xFF), 0x4770, 0x4770)
    code(ERASE, 0xB590, *grant(0, mask), mov(1, 0x20), store(1, 0), mov(1, 0xD0), store(1, 0), 0x4718, 0x4718)
    code(POLL, *commands(1, 0x70, 0x50, 0xFF), 0x4770, 0x4770)
    code(SUSPEND, *commands(0, 0xB0, 0x50, 0xFF), 0x4770, 0x4770)
    code(RESUME, *commands(1, resume), 0x4770, 0x4770)
    code(PROBE, 0x4807, 0xB590, 0x6900, 0x0040, 0x1C07, mov(0, 0xFF), store(0, 7), 0x888A, 0x88C9, 0x4718)
    struct.pack_into('<I', image, PROBE + 0x20, probed)
    struct.pack_into(f'<2I{len(sectors)}I', image, RECORD, 0x3F00, len(sectors), *sectors)
    struct.pack_into('<2H', image, RECORD + 0x144, 0x1C, 0x2A)
    struct.pack_into('<8I', image, RECORD + 0x150, BASE // 2, SIZE // 2, 0x1801,
                     *(entry | 1 for entry in (PROGRAM, ERASE, POLL, SUSPEND, RESUME)))
    return bytes(image)


class NamedProtectedNorTests(unittest.TestCase):
    def test_bounds_identity_and_property_come_from_the_record(self):
        image = fixture()
        profile = find_named_protected_nor(image)
        self.assertEqual([profile[key] for key in ('signature', 'address', 'size', 'sector', 'tail', 'identity')],
                         [SIGNATURE, BASE, SIZE, 0x10000, 0x4000, 0x2A001C])
        self.assertEqual(find_protected_nor_profile(image, 0x01000000, 0x400000), (profile, 'accepted'))
        config = SimpleNamespace(image_kind='firmware', load_address=0, entry=0, flash_size=len(image))
        self.assertEqual(qemu_protected_nor_properties(image, config, profile), (
            'experimental-protected-nor=40000:40000:10000:f4240,protected-nor-part=2a001c:4000', None))
        self.assertIsNone(qemu_protected_nor_properties(image, config, profile, nor_claimed=True)[0])

    def test_open_evidence_is_rejected(self):
        good = fixture()
        cases = {
            'sum differs': fixture(sectors=(0x10000,) * 3 + (0x4000,) * 3),
            'large sectors only': fixture(sectors=(0x10000,) * 4),
            'status at the word': fixture(status_base=4),
            'six index bits': fixture(mask=0x3F),
            'other record probed': fixture(probed=RECORD),
            'resume command': fixture(resume=0xD1),
        }
        for name, image in cases.items():
            self.assertIsNone(find_named_protected_nor(image), name)
        for length in (0, 1, ERASE + 0x20, RECORD + 0x150, len(good) - 2):
            self.assertIsNone(find_named_protected_nor(good[:length]), length)


if __name__ == '__main__':
    unittest.main()
