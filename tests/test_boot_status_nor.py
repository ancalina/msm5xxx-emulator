"""Synthetic instruction contracts exercise linking and supplied-media guards."""
import struct
import unittest
from unittest.mock import Mock, patch

from msm5xxx_emulator.detection.contracts import BodySpec
from msm5xxx_emulator.detection.devices.storage import boot_status_nor

from msm5xxx_emulator.detection.devices.storage.boot_status_nor import (
    find_boot_status_nor, loaded_source_matches,
)
from msm5xxx_emulator.detection.facts import bind_facts, fact_scope
from msm5xxx_emulator.detection.image_view import ImageView


BASE, SIZE, RAM = 0x7F0000, 0x10000, 0x14000000


def synthetic_contracts():
    # Hand-encoded Thumb-1 instructions, not extracted function bodies. The
    # production signatures stay unchanged; these small contracts isolate the
    # link, literal, width and media checks in find_boot_status_nor.
    def body(size, instructions, calls=(), literals=()):
        words = [0x46C0] * (size // 2)  # mov r8, r8 (NOP)
        for offset, instruction in instructions.items():
            words[offset // 2] = instruction
        for offset in calls:
            words[offset // 2:offset // 2 + 2] = [0xF000, 0xF800]
        for offset, register in literals:
            words[offset // 2] = 0x4800 | register << 8
        raw = struct.pack('<' + 'H' * len(words), *words)
        return raw, BodySpec.thumb_body(raw, calls=calls, literals=literals)

    def mov(register, immediate):
        return 0x2000 | register << 8 | immediate

    def strh(source, base):
        return 0x8000 | base << 3 | source

    return dict(
        caller=body(44, {0: 0xB500, 4: mov(0, 0x7F), 42: 0x4770},
                    (8, 22, 38), ((14, 5), (30, 0))),
        erase=body(60, {6: mov(1, 0x20), 8: strh(1, 4),
                       12: mov(1, 0xD0), 14: strh(1, 4), 58: 0x4770},
                   (28, 36, 52), ((2, 5), (32, 1), (34, 0))),
        poll=body(18, {2: mov(1, 0x70), 4: strh(1, 0),
                       6: 0x8801, 8: mov(2, 0x50), 10: strh(2, 0),
                       12: mov(2, 0xFF), 14: strh(2, 0), 16: 0x4770},
                  literals=((0, 3),)),
        program=body(132, {14: mov(1, 0x40), 16: strh(1, 2),
                          18: strh(3, 2), 20: mov(1, 0x70), 22: strh(1, 2),
                          24: mov(1, 0x50), 26: strh(1, 2),
                          28: mov(1, 0xFF), 30: strh(1, 2), 130: 0x4770},
                     (54, 124), ((10, 0),)),
        protect=body(10, {0: mov(3, 0xAC), 2: strh(3, 0),
                         4: mov(3, 0x7B), 6: strh(3, 0), 8: 0x4770}),
    )


def image():
    data = bytearray(BASE + SIZE)
    for name, (body, _) in synthetic_contracts().items():
        address = dict(caller=0x100, erase=0x200, poll=0x300,
                       program=0x400, protect=0x600)[name]
        data[address:address + len(body)] = body
    def call(site, target):
        delta = target - site - 4
        struct.pack_into('<HH', data, site, 0xF000 | ((delta >> 12) & 0x7FF),
                         0xF800 | ((delta >> 1) & 0x7FF))
    for site, target in ((0x108, 0x200), (0x116, 0x300), (0x126, 0x400),
                         (0x21C, 0x700), (0x224, 0x702), (0x234, 0x600),
                         (0x436, 0x600), (0x47C, 0x600)):
        call(site, target)
    for site, reg, pool, value in (
        (0x10E, 5, 0x180, 0x030006D0), (0x11E, 0, 0x184, RAM + 0x200),
        (0x202, 5, 0x280, RAM + 0x100), (0x220, 1, 0x284, 0x800),
        (0x222, 0, 0x288, 0x123), (0x300, 3, 0x380, RAM + 0x100),
        (0x40A, 0, 0x500, RAM + 0x100),
    ):
        struct.pack_into('<H', data, site, 0x4800 | reg << 8 | (pool - ((site + 4) & ~3)) // 4)
        struct.pack_into('<I', data, pool, value)
    return bytes(data)


def status_wait_image(base=0x53):
    data = bytearray(0x580000)
    entry, caller, erase = 0x1000, 0x2000, 0x3000
    # Small synthetic contracts isolate relocation, retry and mapping checks.
    for at, ops in ((entry, {0: 0x4a0a, 18: 0xd309, 34: 0xd201, 40: 0x2001}),
                    (erase, {0: 0xb500, 2: 0x4c17, 4: 0x1c07})):
        for offset, op in ops.items():
            struct.pack_into('<H', data, at + offset, op)
    for offset in (entry + 44, erase + 0x60):
        struct.pack_into('<I', data, offset, RAM + 0x180)
    struct.pack_into('<HHH', data, caller, 0x2700 | base, 0x043f, 0x1c38)
    for site, target in ((caller + 6, erase), (caller + 10, entry)):
        delta = target - site - 4
        struct.pack_into('<HH', data, site, 0xf000 | ((delta >> 12) & 0x7ff),
                         0xf800 | ((delta >> 1) & 0x7ff))
    struct.pack_into('<HH', data, caller + 14, 0x2800, 0xd1fb)
    return bytes(data)


class BootStatusNorTests(unittest.TestCase):
    def setUp(self):
        self.production = {name: getattr(boot_status_nor, name) for name in
                           ('_CALLER', '_ERASE', '_POLL', '_PROGRAM', '_PROTECT')}
        self.enterContext(patch.multiple(boot_status_nor, **{
            '_' + name.upper(): spec
            for name, (_, spec) in synthetic_contracts().items()
        }))

    def test_source_linked_status_wait_selects_one_sector(self):
        data = status_wait_image()
        with patch.multiple(boot_status_nor,
                _STATUS_LEAF=BodySpec(44, ((40, 0x2001, 0xffff),), literals=((0, 2),)),
                _SECTOR_ERASE=BodySpec(6, ((4, 0x1c07, 0xffff),), literals=((2, 4),)),
                _unlock=Mock(return_value=(0x3f, [(0x3010, 0x3020)]))):
            profile = find_boot_status_nor(data, RAM, 0x800000, 0x540000)
            self.assertEqual((profile['address'], profile['size'], profile['index_mask']),
                             (0x530000, 0x10000, 0x3f))
            self.assertTrue(loaded_source_matches(profile, data, data))
            self.assertIsNone(find_boot_status_nor(data, RAM, 0x180, 0x540000))
            self.assertIsNone(find_boot_status_nor(data, RAM, 0x800000, 0x53ffff))
            for address in (0x2000, 0x3010, 0x3060):
                changed = bytearray(data)
                changed[address] ^= 1
                self.assertFalse(loaded_source_matches(profile, data, bytes(changed)))
            struct.pack_into('<I', changed, 0x3060, RAM + 0x100)
            self.assertIsNone(find_boot_status_nor(bytes(changed), RAM, 0x800000, 0x540000))

    def test_synthetic_contracts_do_not_match_production_signatures(self):
        with patch.multiple(boot_status_nor, **self.production):
            self.assertIsNone(find_boot_status_nor(image(), RAM, 0x800000))

    def test_complete_relocated_transaction_and_loaded_consumers(self):
        data = image()
        profile = find_boot_status_nor(data, RAM, 0x800000)
        self.assertIsNotNone(profile)
        self.assertEqual((profile['address'], profile['size'], profile['protect']),
                         (BASE, SIZE, 0x600))
        self.assertTrue(loaded_source_matches(profile, data, data))
        changed = bytearray(data); changed[0x306] ^= 1
        self.assertFalse(loaded_source_matches(profile, data, bytes(changed)))
        self.assertFalse(loaded_source_matches(profile, data, data[:-1]))

    def test_width_recovery_unlock_and_shared_state_are_required(self):
        data = image()
        for at, value in ((0x304, 0x7001), (0x308, 0x2251),
                          (0x410, 0x7011), (0x41C, 0x21FE),
                          (0x600, 0x23AD), (0x380, RAM + 0x104)):
            changed = bytearray(data)
            struct.pack_into('<I' if at == 0x380 else '<H', changed, at, value)
            with self.subTest(at=hex(at)):
                self.assertIsNone(find_boot_status_nor(bytes(changed), RAM, 0x800000))
        changed = bytearray(data)
        struct.pack_into('<HH', changed, 0x47C, 0xF000, 0xF800)
        self.assertIsNone(find_boot_status_nor(bytes(changed), RAM, 0x800000))

    def test_missing_media_and_outside_ram_state_are_rejected(self):
        data = image()
        self.assertIsNone(find_boot_status_nor(data[:-1], RAM, 0x800000))
        self.assertIsNone(find_boot_status_nor(data, RAM + 0x1000, 0x800000))
        with fact_scope():
            bind_facts(data, ImageView.sparse(((0, data[:BASE]),)))
            self.assertIsNone(find_boot_status_nor(data, RAM, 0x800000))
