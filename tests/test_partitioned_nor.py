"""Synthetic partition setup, unlock loops and descriptor of four Sharp x16 chips."""
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.storage.banked_nor import prepare
from msm5xxx_emulator.detection.devices.storage.partitioned_nor import find_partitioned_nor
from test_external_devices import _thumb_bl

SETUP, UNLOCK, LOCKDOWN, UNLOCK_ONE, CALLER, TABLE = 0x400, 0x800, 0xC00, 0xD00, 0xE00, 0x2000
CHIPS = (0, 0x800000, 0x1000000, 0x2800000)
BLOCKS = {0x800000: 0x2000, 0x1000000: 0x1010000, 0x2800000: 0x2FF0000}


class Code:
    """Thumb halfwords with a literal pool behind the return."""

    def __init__(self, at):
        self.at, self.words, self.pool = at, [0xB5F0], []

    def load(self, register, value):
        self.pool.append((len(self.words), value))
        self.words.append(0x4800 | register << 8)

    def store(self, address, *values):
        self.load(2, address)
        for value in values:
            self.words += (0x2100 | value, 0x8011)  # movs r1, #value; strh r1, [r2]

    def call(self, target):
        self.words += _thumb_bl(self.at + 2 * len(self.words), target)

    def place(self, image):
        words = [*self.words, 0xBDF0]
        words += [0] * (len(words) & 1)
        for index, value in self.pool:
            here = self.at + index * 2 + 4 & ~3
            words[index] |= self.at + len(words) * 2 - here >> 2
            words += (value & 0xFFFF, value >> 16)
        image[self.at:self.at + 2 * len(words)] = struct.pack(f"<{len(words)}H", *words)


def firmware(*, chips=CHIPS, configuration=0x700, command=4, limits=BLOCKS, unlock=0xD0, identity=0x00B100B0,
             callback=0x101, unlocked=True):
    image = bytearray(b"\xff" * 0x3000)
    code = Code(SETUP)
    for base in chips:
        partition = base + 0x200000
        code.store(partition + 0xE00, 0x60, command)
        code.store(partition, 0x70, 0x90)
        code.words.append(0x8990)  # ldrh r0, [r2, #12]
        code.load(3, configuration)
        code.words.append(0x4298)  # cmp r0, r3
        code.store(partition, 0x50, 0xFF)
    code.place(image)
    code = Code(UNLOCK)
    for base, limit in limits.items():
        code.store(base, 0x60, 0x2F, 0x70)
        code.call(UNLOCK_ONE)
        for bound in (limit, base + 0x800000):
            code.load(3, bound)
            code.words.append(0x429C)  # cmp r4, r3
    code.place(image)
    code = Code(UNLOCK_ONE)
    for value in (0x60, unlock, 0x70, 0x50):
        code.words += (0x2100 | value, 0x8001)  # movs r1, #value; strh r1, [r0]
    code.place(image)
    code = Code(CALLER)
    code.call(SETUP)
    code.call(UNLOCK if unlocked else UNLOCK_ONE)
    code.place(image)
    sectors = struct.pack("<97I", 96, *[0x10000] * 96)
    record = struct.pack("<10I", identity, 0, 1, 0x100000, 0x300000, *[callback] * 5)
    image[TABLE:TABLE + len(sectors) + len(record)] = sectors + record
    return bytes(image)


class PartitionedNorTests(unittest.TestCase):
    def test_setup_and_unlock_loops_give_the_chips(self):
        self.assertEqual(find_partitioned_nor(firmware()), tuple(
            (base, 0x800000, 0 if base else 0x200000, 0xB0, 0xB1, blocks) for base, blocks in zip(CHIPS, "uubt")))

    def test_incomplete_evidence_is_rejected(self):
        for changes in ({"chips": CHIPS[1:]}, {"chips": CHIPS[:1]}, {"chips": (0, 0x900000)}, {"configuration": 0x600},
                        {"command": 3}, {"chips": CHIPS[:3]}, {"unlock": 0x01}, {"identity": 0x00B10001},
                        {"callback": 0x100}, {"unlocked": False}, {"limits": {}}):
            with self.subTest(changes):
                self.assertIsNone(find_partitioned_nor(firmware(**changes)))
        image = firmware()
        for end in (0, SETUP + 0x20, UNLOCK + 0x20, UNLOCK_ONE + 8, CALLER + 4, TABLE + 0x100):
            self.assertIsNone(find_partitioned_nor(image[:end]), hex(end))

    def test_blank_chips_are_created_once(self):
        image = firmware()
        config = SimpleNamespace(load_address=0, flash_size=0x800000, ram_base=0x1000000, ram_size=0x800000,
                                 nand_image=None, secondary_flash_address=None, upper_flash_address=None,
                                 detection_notes=[])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(prepare(config, image, image, root, root, 0), ("", (), None))  # RAM lies on a chip
            config.ram_base = 0x1800000
            value, drives, data = prepare(config, image, image, root, root, 0)
            self.assertEqual(value, ",banked-nor=0:800000:200000:b0:b1:u+800000:800000:0:b0:b1:u"
                                    "+1000000:800000:0:b0:b1:b+2800000:800000:0:b0:b1:t")
            self.assertEqual((len(drives), data), (8, 0x200000))
            last = root / "banked-nor-3.raw"
            self.assertEqual(last.read_bytes(), b"\xff" * 0x800000)
            with last.open("r+b") as stream:
                stream.write(b"kept")
            prepare(config, image, image, root, root, 0)
            self.assertEqual(last.read_bytes()[:4], b"kept")


if __name__ == "__main__":
    unittest.main()
