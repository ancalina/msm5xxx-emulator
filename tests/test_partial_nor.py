"""Synthetic missing address ranges and writable NOR command evidence."""
import hashlib
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.core.device_state import DeviceStateMixin
from msm5xxx_emulator.devices.storage.nor import NORFlash
from msm5xxx_emulator.detection.devices.storage.boot_extent import missing_nor_ranges
from msm5xxx_emulator.detection.devices.storage.capture import capture_primary_extent
from msm5xxx_emulator.detection.devices.storage.fs_bypass_nor import partial_bypass_bank
from msm5xxx_emulator.detection.devices.storage.page_primary import find_page_primary_profile
from msm5xxx_emulator.detection.devices.storage.sharp_intel import partial_intel_bank
from msm5xxx_emulator.detection.facts import bind_facts, fact_scope
from msm5xxx_emulator.detection.image_view import ImageView
from test_compact_image import BASE, END, ROUTINE, routine
from test_startup_word_copy import fixture

RAM = 0x01000000


def literal(image, at, register, pool, value):
    struct.pack_into('<H', image, at, 0x4800 | register << 8 | (pool - ((at + 4) & ~3)) // 4)
    struct.pack_into('<I', image, pool, value)


def code(image, at, text):
    data = bytes.fromhex(text)
    image[at:at + len(data)] = data


class PartialNorTests(unittest.TestCase):
    def test_crossing_copy_extends_only_with_the_consumer(self):
        row = (0x51000, 0x1fff00, 0x03800000, 0x200)
        notes = []
        image = fixture([row])
        self.assertEqual(capture_primary_extent(image, 0, None, RAM, notes)[2], 0x400000)
        self.assertIn('startup copy reads missing NOR [0x1FFF00, 0x200100)', notes)
        self.assertEqual(capture_primary_extent(image, 0, 0x200000, RAM, [])[2], 0x200000)
        for other in (fixture([row], loops=False), fixture([(row[0], RAM, *row[2:])])):
            self.assertEqual(list(missing_nor_ranges(other, RAM)), [])

    def test_erased_tail_program_erase_and_source_identity(self):
        source = fixture([(0x51000, 0x220000, 0x03800000, 0x800)])
        capacity = capture_primary_extent(source, 0, None, RAM, [])[2]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'rom')
            path.write_bytes(source)
            config = SimpleNamespace(path=path, file_size=len(source), firmware_sha256=hashlib.sha256(source).hexdigest(),
                                     image_offset=0, secondary_flash_image_offset=None, ram_image_size=0,
                                     ram_image_offset=capacity, ram_size=0x800000, flash_size=capacity, load_address=0)
            loader = DeviceStateMixin.__new__(DeviceStateMixin)
            loader._load_primary_image(config, None)
            self.assertEqual(loader.primary_rom_end, len(source))
            self.assertEqual(loader.image, source.ljust(0x400000, b'\xff'))
            flash = NORFlash(loader.image, Path(directory, 'state'))
            target = 0x220000
            for opcode in (0xa0, 0x80):
                flash.write(0xaaa, 2, 0xaa)
                flash.write(0x554, 2, 0x55)
                flash.write(0xaaa, 2, opcode)
                if opcode == 0xa0:
                    flash.write(target, 2, 0x1234)
                    self.assertEqual(flash.read(target, 2), b'\x34\x12')
                else:
                    flash.write(0xaaa, 2, 0xaa)
                    flash.write(0x554, 2, 0x55)
                    flash.write(target, 2, 0x30)
                    self.assertEqual(flash.read(target, 2), b'\xff\xff')
            self.assertEqual(path.read_bytes(), source)

    def test_sparse_hole_is_distinct_from_supplied_erased_bytes(self):
        image = fixture([(0x50000, 0x52000, RAM, 0x1000)])
        image = image[:0x52400] + b'\xff' * 0x200 + image[0x52600:]
        self.assertEqual(list(missing_nor_ranges(image, RAM)), [])
        with fact_scope():
            bind_facts(image, ImageView.sparse([(0, image[:0x52400]), (0x52600, image[0x52600:])], origin=0))
            self.assertEqual(list(missing_nor_ranges(image, RAM)), [(0x52400, 0x52600, 'startup copy')])

    def test_checked_ranges_and_bounded_unlock_bypass(self):
        image = bytearray(0x38000)
        image[ROUTINE:ROUTINE + len(routine())] = routine()
        self.assertEqual(list(missing_nor_ranges(bytes(image), RAM)),
                         [(len(image), 0x40000, 'checksum'), (BASE, END, 'checksum')])
        # Program lower bound 6 << 16, inclusive upper bound from the pool.
        code(image, 0x100, 'f0b4 0000 8f181b68 ff330133 9c696400 a74200d9')
        literal(image, 0x102, 3, 0x2a0, RAM + 4)
        literal(image, 0x124, 7, 0x2a4, RAM + 8)
        code(image, 0x126, '5b693f685b00df197c18 06231b04 9c4200d230e0 0000 9c4200d92ce0')
        literal(image, 0x13a, 3, 0x2a8, BASE - 1)
        code(image, 0x150, 'aa231d017f197b81 1525ad017f19bb82 55256d017f197b81 '
             'a02323802180 9020208000202080 9020308000203080')
        literal(image, 0x300, 0, 0x380, RAM + 4)
        code(image, 0x302, '0068ff300130406979084018')
        literal(image, 0x312, 1, 0x384, RAM + 8)
        code(image, 0x318, 'aa23180108184381 55221527bf01c9198a82 8027478143818a8230214181')
        self.assertEqual(partial_bypass_bank(bytes(image), RAM)[:3], (0x60000, 0xa0000, 0x10000))
        notes = []
        capture_primary_extent(bytes(image), 0, None, RAM, notes)
        self.assertIn('program and erase reference missing NOR [0x60000, 0x100000)', notes)
        for at in (0x132, 0x13c, 0x150, 0x2a8, 0x318, 0x384, ROUTINE):
            altered = image.copy()
            altered[at] ^= 1
            self.assertIsNone(partial_bypass_bank(bytes(altered), RAM), hex(at))

    def test_relocated_uniform_bank_requires_both_parts_to_agree(self):
        image = bytearray(0x2400)
        struct.pack_into('<5I', image, 0x40, 0x1200, RAM, 0x100, RAM + 0x100, 0)
        struct.pack_into('<3I', image, 0x1200, 0x1400, 0x1600, 0)
        code(image, 0x100, 'b0b5004d 0024004f 2c600020 386000f0 77f83860 0028')
        base, active = RAM + 0x100, RAM + 0x104
        literal(image, 0x102, 5, 0x180, base)
        literal(image, 0x106, 7, 0x184, active)
        literal(image, 0x200, 0, 0x280, 0x1484)
        literal(image, 0x204, 1, 0x284, base)
        code(image, 0x206, '00690968 40004718')
        code(image, 0x216, '90213980 398800ab 19807988 5980ff21 3980')
        literal(image, 0x230, 0, 0x288, RAM)
        code(image, 0x238, '84318b88 9a4204d1 00ab5a88 c9888a42 03d00430 01680029 f0d1')
        for part in (0x1400, 0x1600):
            struct.pack_into('<34I', image, part, part + 0xb4, 32, *([0x10000] * 32))
            struct.pack_into('<11I', image, part + 0x88, part << 16 | 0x89, 0, 1, 0x300000,
                             0x100000, 0x401, 0xb01, 0x601, 0x801, 0xc01, 0xd01)
        for at, a, reg, b, field in ((0x400, 10, 2, 12, 16), (0x600, 2, 6, 56, 58),
                                      (0x800, 48, 0, 64, 52)):
            literal(image, at + a, reg, at + 0x100, active)
            literal(image, at + b, 1, at + 0x104, base)
            code(image, at + field, '84300069')
        code(image, 0x41c, 'd0276024 ff250de0 04800780')
        code(image, 0x660, '40230380 01800688')
        code(image, 0x848, '20210180 d0220280')
        bank = partial_intel_bank(bytes(image), RAM)
        self.assertEqual(bank, (0x600000, 0x200000, 0x10000, 0x89, 0x1400))
        self.assertEqual(capture_primary_extent(bytes(image), 0, None, RAM, [])[2], 0x800000)
        for at in (0x110, 0x218, 0x284, 0x41c, 0x660, 0x848, 0x1208, 0x1608, 0x1694):
            changed = image.copy()
            changed[at] ^= 1
            self.assertIsNone(partial_intel_bank(bytes(changed), RAM), hex(at))

    def test_page_program_requires_the_selected_part_and_erase_callback(self):
        image = bytearray(0x2000)
        code(image, 0x100, 'f0b50026 004d371c 004c0020 2e602060 00f000f8 002802d1 '
             '00f072f8 20602068 0028')
        literal(image, 0x104, 5, 0x180, RAM)
        literal(image, 0x108, 4, 0x184, RAM + 4)
        code(image, 0x200, '004890b5 00490069 09684000 4718ff20 3880')
        literal(image, 0x200, 0, 0x260, 0x900)
        literal(image, 0x204, 1, 0x264, RAM)
        code(image, 0x220, 'ff310131 8a88c988 09041143 b94200d0 04300168 002900d1 0068')
        literal(image, 0x402, 3, 0x480, RAM + 4)
        literal(image, 0x40a, 7, 0x484, RAM)
        code(image, 0x420, '41233b80')
        code(image, 0x600, '20210180d0210180')
        sectors = (0x10000,) * 55 + (0x2000,) * 8
        struct.pack_into('<65I', image, 0x800, 0x930, len(sectors), *sectors)
        struct.pack_into('<8I', image, 0x904, 0x1234001c, 0, 2, 0x40000, 0x1c0000, 0, 0x401, 0x601)
        self.assertEqual(find_page_primary_profile(bytes(image), RAM)[:2], (0x80000, 0x380000))
        for at in (0x118, 0x180, 0x260, 0x420, 0x480, 0x600, 0x804, 0x808, 0x920):
            altered = image.copy()
            altered[at] ^= 1
            self.assertIsNone(find_page_primary_profile(bytes(altered), RAM), hex(at))
