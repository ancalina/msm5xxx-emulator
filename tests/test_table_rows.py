"""Synthetic table-driven halfword keypad scanner evidence."""
from __future__ import annotations

import hashlib
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import msm5xxx_emulator.detection.devices.input.table_rows as table_module

from nor_fixtures import copy_consumer_fixture
from test_startup_entry import reset_entry_fixture
from msm5xxx_emulator.detection.devices.input.event_projection import (
    _matrix_input_position,
)
from msm5xxx_emulator.detection.devices.input.startup_copy import (
    reset_linked_input_copy,
)
from msm5xxx_emulator.detection.devices.input.table_rows import (
    find_table_row_scanners,
    table_row_property,
)
from msm5xxx_emulator.detection.devices.input.transport_projection.halfword import (
    matrix_input_command,
)
from msm5xxx_emulator.detection.registry import device_domain

HOST_INPUT = device_domain("input.transport_projection").HOST_INPUT


def _put16(image: bytearray, address: int, value: int) -> None:
    struct.pack_into("<H", image, address, value)


def _put32(image: bytearray, address: int, value: int) -> None:
    struct.pack_into("<I", image, address, value)


def _bl(image: bytearray, site: int, target: int) -> None:
    delta = target - site - 4
    _put16(image, site, 0xF000 | ((delta >> 12) & 0x7FF))
    _put16(image, site + 2, 0xF800 | ((delta >> 1) & 0x7FF))


def _literal(image: bytearray, site: int, register: int, pool: int,
             value: int) -> None:
    delta = pool - ((site + 4) & ~3)
    assert 0 <= delta < 1024 and delta % 4 == 0
    _put16(image, site, 0x4800 | (register << 8) | (delta // 4))
    _put32(image, pool, value)


def _branch(image: bytearray, site: int, condition: int, target: int) -> None:
    delta = (target - site - 4) // 2
    assert -128 <= delta <= 127
    _put16(image, site, 0xD000 | (condition << 8) | (delta & 0xFF))


def _arm_branch(image: bytearray, site: int, target: int) -> None:
    delta = target - site - 8
    assert delta % 4 == 0 and -(1 << 25) <= delta < (1 << 25)
    _put32(image, site, 0xEA000000 | ((delta >> 2) & 0xFFFFFF))


def _image(row_register: int = 5, ram_base: int = 0x01000000, *,
           sense: int = 0x600, presence: int = 0x580,
           presence_pool: int = 0x914, held_presence: bool = False,
           clear: int = 0xC00, clear_pool: int = 0xC80,
           row_pool: int = 0x900, row_mask: int = 0x7f) -> bytearray:
    image = bytearray(0x5000)
    start = sense - 42
    end = sense + 72
    descriptor = ram_base + 0x100
    preserve = row_mask ^ 0xFFFFFFFF
    table = ram_base + 0x300
    events_at = 0x1800
    lock, unlock = 0xA00, 0xA20

    # The row fixture is reached through a reset vector and a source-proven
    # copy consumer. A separate linker tuple keeps the scanner's source bytes
    # available to its local grammar checks.
    consumer, row = copy_consumer_fixture()
    image[0x100:len(consumer)] = consumer[0x100:]
    _put32(image, 0x80, ram_base + 0x1000)
    struct.pack_into("<5I", image, row.table,
                     0x1000, ram_base, 0x1000, ram_base + 0x1000, 0x40)
    image[:0x100] = reset_entry_fixture()[:0x100]
    _put32(image, 0x80, ram_base + 0x1000)

    # The direct row scan, including reset of its seven-row counter.
    _put16(image, start - 6, 0x2000 | (row_register << 8))
    _bl(image, start - 4, lock)
    words = {
        4: 0x8B91, 6: 0x4019, 12: 0x5A9A, 16: 0x439A,
        18: 0x4311, 22: 0x8391, 24: 0x8B91, 26: 0x6912,
        28: 0x8011, 30: 0x2800,
    }
    for offset, value in words.items():
        _put16(image, start + offset, value)
    _literal(image, start, 2, row_pool, descriptor)
    _literal(image, start + 2, 3, row_pool + 4, preserve)
    _literal(image, start + 8, 3, row_pool + 8, table)
    _put16(image, start + 10, 0x0042 | row_register << 3)
    _literal(image, start + 14, 3, row_pool + 12, preserve)
    _literal(image, start + 20, 2, row_pool + 16, descriptor)
    _branch(image, start + 32, 1, sense - 4)
    _bl(image, start + 34, unlock)
    _literal(image, sense - 4, 0, row_pool + 20, descriptor)
    _put16(image, sense - 2, 0x6B40)
    for offset, value in ((0, 0x8800), (2, 0x0700),
                          (4, 0x0F00), (6, 0x280F)):
        _put16(image, sense + offset, value)

    _put16(image, end, 0x3001 | row_register << 8)
    _put16(image, end + 2, 0x0600 | row_register << 3 | row_register)
    _put16(image, end + 4, 0x0E00 | row_register << 3 | row_register)
    _put16(image, end + 6, 0x2807 | row_register << 8)
    _branch(image, end + 8, 11, start - 4)
    _bl(image, end + 10, clear)

    # Presence/no-key scan and its linkage to the same clear helper.
    if held_presence:
        _put16(image, presence - 12, 0xB510)  # Preserve the held descriptor register.
        _literal(image, presence - 10, 4, presence_pool, descriptor)
        _bl(image, presence - 8, clear)
        pointer_register = 4
    else:
        _bl(image, presence - 8, clear)
        _literal(image, presence - 4, 0, presence_pool, descriptor)
        pointer_register = 0
    for offset, value in ((-2, 0x6B40), (0, 0x8800), (2, 0x0700),
                          (4, 0x0F00), (6, 0x280F)):
        if offset == -2:
            value = 0x6B40 | pointer_register << 3
        _put16(image, presence + offset, value)
    _branch(image, presence + 8, 0, end + 0x20)

    # Literal-derived column lookup and event table append loop.
    decode = sense + 10
    decode_words = {
        0: 0x0702, 2: 0x0F12, 4: 0x9203, 6: 0x2000,
        8: 0x2101, 10: 0x9A03, 12: 0x4081, 14: 0x4391,
        18: 0x00C1, 22: 0x1A09, 26: 0x1889,
        28: 0x5C0B | row_register << 6, 42: 0x548B,
        48: 0x3001, 50: 0x0600, 52: 0x0E00, 54: 0x2804,
    }
    for offset, value in decode_words.items():
        _put16(image, decode + offset, value)
    _branch(image, sense + 8, 0, end)
    _branch(image, decode + 16, 0, decode + 44)
    _literal(image, decode + 20, 2, row_pool + 24, events_at + 0x40)
    _put16(image, decode + 24, 0x3A40)
    _branch(image, decode + 56, 11, decode + 8)

    # Source copy layout translates the descriptor and table into relocated RAM.
    descriptor_rom = 0x1100
    rows_rom = 0x1300
    _put32(image, descriptor_rom + 0x10, 0x03000724)
    _put32(image, descriptor_rom + 0x34, 0x0300072C)
    struct.pack_into("<7H", image, rows_rom,
                     *(row_mask ^ (1 << bit) for bit in range(16) if row_mask & 1 << bit))
    image[events_at:events_at + 28] = bytes(range(1, 17)) + b"123456789*0#"

    # The clear helper shares descriptor, mask and lock ownership with the scan.
    _put16(image, clear, 0xB500)
    _bl(image, clear + 2, lock)
    _literal(image, clear + 6, 1, clear_pool, descriptor)
    _literal(image, clear + 8, 3, clear_pool + 4, preserve)
    for offset, value in ((10, 0x8B8A), (12, 0x401A), (14, 0x838A),
                          (16, 0x8B8A), (18, 0x6909), (20, 0x800A),
                          (22, 0x2800), (30, 0xBC08), (32, 0x4718)):
        _put16(image, clear + offset, value)
    _branch(image, clear + 24, 1, clear + 30)
    _bl(image, clear + 26, unlock)
    return image


class TableRowScannerTests(unittest.TestCase):
    def test_rom_word_pairs_prove_rows_without_key_labels(self):
        image = _image()
        image[0x400:0xa00] = bytes(0x600)
        descriptor = 0x01000100
        _put16(image, 0x400, 0xb5f0)
        _literal(image, 0x402, 6, 0x800, descriptor)
        _bl(image, 0x404, 0xc00)
        for pc, word in ((0x408, 0x6c70), (0x40a, 0x8800),
                         (0x40c, 0x0700), (0x40e, 0x0f00), (0x410, 0x280f)):
            _put16(image, pc, word)
        _branch(image, 0x412, 0, 0x48e)
        _literal(image, 0x414, 7, 0x804, 0x1800)
        _put16(image, 0x416, 0x2400)
        # Each record replaces precisely four bits in bank A and three in B.
        words = (0x89b1, 0x220f, 0x4391, 0x00e5, 0x597b, 0x4013,
                 0x4319, 0x81b1, 0x6832, 0x8011, 0x8bb1, 0x2307,
                 0x4399, 0x19ea, 0x6852, 0x401a, 0x4311, 0x83b1,
                 0x6932, 0x8011)
        for index, word in enumerate(words):
            _put16(image, 0x418 + index * 2, word)
        for pc in range(0x440, 0x470, 2):
            _put16(image, pc, 0x46c0)
        for pc, word in ((0x470, 0x6c70), (0x472, 0x8800), (0x474, 0x0700),
                         (0x476, 0x0f00), (0x478, 0x280f)):
            _put16(image, pc, word)
        _branch(image, 0x47a, 0, 0x480)
        _put16(image, 0x47c, 0x46c0)
        _put16(image, 0x47e, 0x46c0)
        for index, word in enumerate((0x3401, 0x0624, 0x0e24, 0x2c07)):
            _put16(image, 0x480 + index * 2, word)
        _branch(image, 0x488, 3, 0x418)
        _bl(image, 0x48a, 0xc00)
        for pc, word in ((0x48e, 0xbcf0), (0x490, 0xbc08), (0x492, 0x4718)):
            _put16(image, pc, word)
        # A balanced clear helper uses the same descriptor and both shadows.
        for index, word in enumerate((0xb510, 0x4c1f, 0x89a1, 0x220f, 0x4391,
                0x81a1, 0x6822, 0x8011, 0x8ba1, 0x2207, 0x4391, 0x83a1,
                0x6922, 0x8011, 0xbc10, 0xbc08, 0x4718)):
            _put16(image, 0xc00 + index * 2, word)
        _put32(image, 0xc80, descriptor)
        for off, value in ((0, 0x03000660), (8, 0x03000670),
                           (0x10, 0x03000664), (0x18, 0x03000674),
                           (0x44, 0x03000670)):
            _put32(image, 0x1100 + off, value)
        for row in range(7):
            _put32(image, 0x1800 + row * 8, 15 ^ (1 << row) if row < 4 else 15)
            _put32(image, 0x1804 + row * 8, 7 ^ (1 << (row - 4)) if row >= 4 else 7)
        config = SimpleNamespace(load_address=0, flash_size=len(image),
                                 ram_base=0x01000000, ram_size=0x10000)
        value, profile = table_row_property(bytes(image), config)
        self.assertIsNotNone(profile)
        self.assertEqual(profile['row_masks'], [15, 7])
        self.assertEqual(profile['row_wire_order'], list(range(7)))
        self.assertFalse(profile['labels_verified'])
        self.assertIn('matrix-halfword-wire-registers=3000670:3000670:3000674', value)
        # A separate bit-four path writes a candidate byte and skips scanning.
        for pc, word in ((0x3ec, 0xb5f0), (0x3ee, 0x2200), (0x3f0, 0xab00),
                         (0x3f4, 0x701a), (0x3f6, 0x6c70), (0x3f8, 0x8800),
                         (0x3fa, 0x06c0), (0x3fe, 0x205f), (0x400, 0x7018)):
            _put16(image, pc, word)
        _literal(image, 0x3f2, 6, 0x7e0, descriptor)
        _branch(image, 0x3fc, 4, 0x404)
        _put16(image, 0x402, 0xe000 | ((0x48e - 0x406) // 2))
        config.board_status_input = None
        value, profile = table_row_property(bytes(image), config)
        self.assertEqual(profile['auxiliary_status']['candidate_codes'], [0x5f])
        self.assertEqual(profile['auxiliary_status']['read_sites'], [0x3f8])
        self.assertIn('board-status-input=3000670:10:10', value)
        from msm5xxx_emulator.qemu.transport import Transport
        transport = Transport.__new__(Transport)
        transport.matrix_input_profile = profile
        self.assertEqual(transport._auxiliary_input_profile().address, 0x03000670)
        permuted = {**profile, 'row_wire_order': list(reversed(range(7)))}
        self.assertEqual(matrix_input_command(permuted, (0, 1, 2), True),
                         bytes((HOST_INPUT, 1, 5, 11)))
        # Removing the stack-record owner invalidates only the special path.
        _put16(image, 0x3f0, 0x46c0)
        _, profile = table_row_property(bytes(image), config)
        self.assertNotIn('auxiliary_status', profile)
        _put32(image, 0x1118, 0x03000670)
        self.assertEqual(table_row_property(bytes(image), config), (None, None))

    def test_table_scan_with_both_row_registers_and_relocated_ram(self):
        for row_register, ram_base in ((5, 0x01000000), (6, 0x01200000)):
            with self.subTest(row_register=row_register, ram_base=hex(ram_base)):
                image = _image(row_register, ram_base)
                profiles = find_table_row_scanners(image)
                self.assertEqual(len(profiles), 1)
                profile = profiles[0]
                self.assertEqual(profile["row_select_mask"], 0x7F)
                self.assertEqual(profile["row_select_bits"], list(range(7)))
                self.assertEqual(profile["descriptor"], ram_base + 0x100)
                self.assertEqual(profile["event_codes"],
                                 list(bytes(range(1, 17)) + b"123456789*0#"))

    def test_property_requires_all_mandatory_source_bytes_inside_flash(self):
        image = _image()
        config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                 ram_size=0x00800000, flash_size=0x5000)
        prop, profile = table_row_property(image, config)
        self.assertEqual(prop, "matrix-halfword-wires=1000100:580:600:3000724:7f:0:0")
        self.assertIsNotNone(profile)
        config.flash_size = 0x1000
        self.assertEqual(table_row_property(image, config), (None, None))

    def test_sparse_seven_row_tables_use_the_physical_wire_plane(self):
        for mask in (0x3b03, 0x3a83):
            with self.subTest(mask=mask):
                image = _image(row_mask=mask)
                config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                         ram_size=0x00800000, flash_size=len(image))
                prop, profile = table_row_property(image, config)
                self.assertEqual(prop, f"matrix-halfword-wires=1000100:580:600:3000724:{mask:x}:0:0")
                self.assertEqual(profile['row_ports'], [0x03000724, 0])
                self.assertEqual(profile['row_masks'], [mask, 0])
                self.assertEqual(profile['row_active_level'], 0)
                self.assertEqual(profile['row_wire_order'], list(range(7)))
                for row in range(7):
                    for column in range(4):
                        self.assertEqual(matrix_input_command(profile, (0, row, column), True),
                                         bytes((HOST_INPUT, 1, row, 15 ^ (1 << column))))

    def test_status_prefix_keeps_bit_four_separate_and_checks_relocated_objects(self):
        for size, (_, literals, gate) in table_module._STATUS_PREFIXES.items():
            with self.subTest(size=size):
                image = _image()
                profile = find_table_row_scanners(image)[0]
                config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                    ram_size=0x800000, flash_size=len(image), board_status_input=None)
                start = profile['presence_site'] - 8 - size
                values = {'D': profile['descriptor'], 'A': 0x01002000, 'B': 0x01002100}
                for index, (offset, register, role) in enumerate(literals):
                    _literal(image, start + offset, register, 0x800 + index * 4, values[role])
                join = profile['sense_site'] + 0x56
                for offset, event in ((size - 8, 0x51), (size - 4, 0x5e)):
                    _put16(image, start + offset, 0x2700 | event)
                    pc = start + offset + 2
                    _put16(image, pc, 0xe000 | ((join - pc - 4) // 2 & 0x7ff))
                _put32(image, profile['descriptor_source'] + 4, 0x03000720)
                body = bytearray(image[start:start + size])
                for offset, _, _ in literals:
                    body[offset] = 0
                # An independently assembled body exercises relocation and
                # ownership; production uses the complete source-code digest.
                spec = {size: (hashlib.sha256(body).hexdigest(), literals, gate)}
                with patch.object(table_module, '_STATUS_PREFIXES', spec):
                    value, admitted = table_row_property(image, config)
                    self.assertTrue(value.endswith(',board-status-input=300072c:10:10'))
                    aux = admitted['auxiliary_status']
                    self.assertEqual((aux['mask'], aux['level'], aux['width'], aux['active_level']), (16, 16, 2, 0))
                    self.assertEqual(aux['candidate_codes'], [0x51, 0x5e])
                    self.assertEqual(aux['read_sites'], [start + 4])
                    self.assertEqual(aux['hardware_gate'] is None, gate is None)
                    bad = bytearray(image);bad[start + size - 8] ^= 1
                    self.assertIsNone(table_module._status_contact(bad, profile, config))
                    bad = bytearray(image);_put32(bad, 0x804, 0x03000720)
                    self.assertIsNone(table_module._status_contact(bad, profile, config))
                    occupied = SimpleNamespace(**vars(config));occupied.board_status_input = SimpleNamespace(address=0x03000670, mask=16, default=16)
                    value, admitted = table_row_property(image, occupied)
                    self.assertNotIn('board-status-input=', value)
                    self.assertEqual(admitted['auxiliary_reject_reason'], 'existing-board-status-owner')

    def test_property_rejects_orphan_layout_and_incomplete_copy_ranges(self):
        config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                 ram_size=0x00800000, flash_size=0x5000)
        orphan = _image()
        _put32(orphan, 0, 0)
        self.assertEqual(len(find_table_row_scanners(orphan)), 1)
        self.assertEqual(table_row_property(orphan, config), (None, None))

        image = _image()
        config.flash_size = 0x1800
        self.assertEqual(table_row_property(image, config), (None, None))
        config.flash_size = len(image)
        config.ram_size = 0x800
        self.assertEqual(table_row_property(image, config), (None, None))

    def test_reset_linked_copy_follows_secondary_branch_root(self):
        image = _image()
        # The vector enters a short ARM trampoline that branches to the real
        # stack/copy reset root at 0x40.
        _arm_branch(image, 0, 0x20)
        _arm_branch(image, 0x20, 0x28)
        _arm_branch(image, 0x28, 0x40)
        proof = reset_linked_input_copy(
            image, ((0x01000100, 0x38), (0x01000300, 14)),
            ram_base=0x01000000, ram_size=0x00800000,
            flash_size=len(image))
        self.assertIsNotNone(proof)
        self.assertEqual((proof.target, proof.size),
                         (0x01000000, 0x1000))
        self.assertIn((0x20, 4), proof.evidence)
        self.assertIn((0x28, 4), proof.evidence)

    def test_numeric_event_projection_and_release_command(self):
        image = _image()
        profile = find_table_row_scanners(image)[0]
        owner = SimpleNamespace(matrix_input_profile=profile)
        position = _matrix_input_position(owner, 11, None)
        self.assertEqual(position, (ord("1"), 2, 2))
        self.assertEqual(matrix_input_command(profile, position, True),
                         bytes((HOST_INPUT, 1, 2, 11)))
        self.assertEqual(matrix_input_command(profile, None, False),
                         bytes((HOST_INPUT, 0, 0, 0)))

    def test_property_preserves_an_existing_status_descriptor_owner(self):
        image = _image()
        config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                 ram_size=0x00800000, flash_size=len(image))
        self.assertEqual(table_row_property(image, config,
                         status_descriptor_claimed=True), (None, None))

    def test_property_checks_linked_callees_against_flash_extent(self):
        for sites in ((0x5D2, 0xC02), (0x5F8, 0xC1A)):
            with self.subTest(sites=sites):
                image = _image()
                for site in sites:
                    _bl(image, site, 0x4800)
                self.assertEqual(len(find_table_row_scanners(image)), 1)
                config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                         ram_size=0x00800000, flash_size=0x4000)
                self.assertEqual(table_row_property(image, config), (None, None))

    def test_property_bounds_clear_helper_literal_pools(self):
        image = _image(clear=0x3C00, clear_pool=0x4000)
        profiles = find_table_row_scanners(image)
        self.assertEqual(len(profiles), 1)
        self.assertIn((0x4000, 4), profiles[0]["dependencies"])
        self.assertIn((0x4004, 4), profiles[0]["dependencies"])
        config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                 ram_size=0x00800000, flash_size=0x4000)
        self.assertEqual(table_row_property(image, config), (None, None))

    def test_property_bounds_presence_descriptor_literal_pool(self):
        # Move the scan near the flash end so the literal remains in Thumb reach.
        sense, presence, pool = 0x2C00, 0x2B80, 0x2F74
        for held_register in (False, True):
            with self.subTest(held_register=held_register):
                image = _image(sense=sense, presence=presence,
                               presence_pool=pool,
                               held_presence=held_register,
                               row_pool=0x2E00)
                profiles = find_table_row_scanners(image)
                self.assertEqual(len(profiles), 1)
                self.assertIn((pool, 4), profiles[0]["dependencies"])
                config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                         ram_size=0x00800000,
                                         flash_size=pool)
                self.assertEqual(table_row_property(image, config), (None, None))

    def test_missing_or_ambiguous_event_labels_do_not_remove_physical_cells(self):
        mutations = (
            lambda image: image.__setitem__(slice(0x1800, 0x181c), bytes(28)),
            lambda image: image.__setitem__(0x180f, ord('1')),
            lambda image: _put16(image, 0x622, 0x3a41),
            lambda image: _put32(image, 0x918, 0x6040),
        )
        for mutate in mutations:
            image = _image();mutate(image)
            config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                ram_size=0x800000, flash_size=len(image), board_status_input=None)
            value, profile = table_row_property(image, config)
            self.assertTrue(value.startswith('matrix-halfword-wires='))
            self.assertFalse(profile['labels_verified'])
            self.assertEqual(profile['token_cells'], [])
            self.assertIsNone(_matrix_input_position(SimpleNamespace(matrix_input_profile=profile), 11, None))
            self.assertEqual(matrix_input_command(profile, (0, 6, 3), True), bytes((HOST_INPUT, 1, 6, 7)))
        image = _image()
        image[0x3000:0x301c] = image[0x1800:0x181c]
        _put32(image, 0x918, 0x3040)
        config.flash_size = 0x2800
        value, profile = table_row_property(image, config)
        self.assertTrue(value.startswith('matrix-halfword-wires='))
        self.assertFalse(profile['labels_verified'])
        self.assertEqual(profile['event_codes'], [])

    def test_rejects_wiring_descriptor_linkage_and_column_mutations(self):
        mutations = {
            "row wiring": lambda image: _put16(image, 0x1300, 0x7F),
            "descriptor MMIO": lambda image: _put32(image, 0x1110, 0x03000720),
            "BL linkage": lambda image: _put16(image, 0x5D2, 0x2000),
            "column branch": lambda image: _put16(image, 0x608, 0xD000),
            "copy source outside image": lambda image: _put32(
                image, 0x200, 0x3004),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                image = _image()
                mutate(image)
                self.assertEqual(find_table_row_scanners(image), [])


if __name__ == "__main__":
    unittest.main()
