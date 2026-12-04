"""Independent synthetic evidence for byte-wide, active-low keypad rows."""
from __future__ import annotations

import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.input.byte_rows import (
    byte_row_property,
    _status_inputs,
    _presence,
    direct_row_wiring,
    direct_row_wiring_from_profile,
    find_byte_row_scanners,
)
from msm5xxx_emulator.detection.devices.input.event_projection import (
    _matrix_input_position,
)
from msm5xxx_emulator.detection.devices.input.row_execution import _row_outputs


def _put16(image, at, value):
    struct.pack_into("<H", image, at, value)


def _put32(image, at, value):
    struct.pack_into("<I", image, at, value)


def _bl(image, at, target):
    delta = target - at - 4
    _put16(image, at, 0xF000 | ((delta >> 12) & 0x7ff))
    _put16(image, at + 2, 0xF800 | ((delta >> 1) & 0x7ff))


def _branch(image, at, cond, target):
    delta = (target - at - 4) // 2
    assert -128 <= delta <= 127
    _put16(image, at, 0xD000 | cond << 8 | (delta & 255))


def _jump(image, at, target):
    delta = (target - at - 4) // 2
    assert -1024 <= delta <= 1023
    _put16(image, at, 0xE000 | (delta & 0x7ff))


def _irq(image, at, enable):
    """Small, valid interrupt-state helper used by scanner call sites."""
    _put16(image, at, 0x4778)  # Thumb entry returns through LR.
    _put16(image, at + 2, 0)
    words = (0xE10F0000,
             0xE3C010C0 if enable else 0xE38010C0,
             0xE121F001, 0xE20000C0, 0xE12FFF1E)
    for n, word in enumerate(words):
        _put32(image, at + 4 + 4 * n, word)


def _fixture(*, clear=True, masks=None, row_order=None, sense=0x03000694,
             lookup=None, event_base=0x1600, clobber_row=False):
    """Emit a one-port scanner with generated labels and literal references."""
    image = bytearray(0x2400)
    port = 0x03000724
    masks = tuple(masks or (0x3f ^ (1 << row) for row in range(6)))
    row_order = tuple(row_order or range(6))
    col_map = bytearray(16)
    for raw, col in zip((14, 13, 11, 7), range(4)):
        col_map[raw] = col
    if lookup is not None:
        col_map[:] = lookup
    image[0x1500:0x1510] = col_map
    image[event_base:event_base + 24] = bytes(
        (ord("1"), ord("4"), ord("7"), ord("*"), ord("2"), ord("5"),
         ord("8"), ord("0"), ord("3"), ord("6"), ord("9"), ord("#"),
         0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c))

    pool = 0x500
    literals = {}

    def lit(at, reg, value):
        nonlocal pool
        slot = literals.get(value)
        if slot is None:
            slot = pool
            pool += 4
            literals[value] = slot
            _put32(image, slot, value)
        delta = slot - ((at + 4) & ~3)
        assert 0 <= delta <= 1020 and delta % 4 == 0
        _put16(image, at, 0x4800 | reg << 8 | delta // 4)

    # Function starts at 0x200. It initializes row zero, clears all six
    # active-low outputs, then checks the separate byte sense input.
    _put16(image, 0x200, 0xB520)  # PUSH {r5,lr}
    _put16(image, 0x202, 0x2500)  # row counter r5 = 0
    _bl(image, 0x204, 0x1000)     # mask interrupts
    clear_call = 0x208
    _put16(image, 0x208, 0x2000 if clear else 0x203f)
    lit(0x20a, 1, port)
    _put16(image, 0x20c, 0x7008)  # STRB r0,[r1]
    _bl(image, 0x20e, 0x1020)     # restore interrupts
    lit(0x212, 0, sense - 4)
    _put16(image, 0x214, 0x7900)  # LDRB r0,[r0,#4]
    _put16(image, 0x216, 0x0700)
    _put16(image, 0x218, 0x0f00)
    _put16(image, 0x21a, 0x280f)
    _branch(image, 0x21c, 0, 0x230)
    _jump(image, 0x21e, 0x230)

    loop = 0x230
    _put16(image, loop, 0x2d06)    # CMP r5,#6
    _branch(image, loop + 2, 2, 0x2a0)  # BHS to sample
    _bl(image, loop + 4, 0x1000)
    dispatch = loop + 8
    for row in range(6):
        _put16(image, dispatch + 4 * row, 0x2d00 | row)
        # Filled after the six row arms have been placed.
        _put16(image, dispatch + 4 * row + 2, 0xd000)
    arms = 0x260
    for i, row in enumerate(row_order):
        arm = arms + i * 8
        _put16(image, arm, 0x2000 | masks[i])
        lit(arm + 2, 1, port)
        _put16(image, arm + 4, 0x7008)
        _jump(image, arm + 6, 0x290)
        _branch(image, dispatch + 4 * row + 2, 0, arm)
    _bl(image, 0x290, 0x1020)
    if clobber_row:
        _put16(image, 0x294, 0x2500)  # Incorrectly replace row r5 before lookup.
        _jump(image, 0x296, 0x2a0)
    else:
        _jump(image, 0x294, 0x2a0)

    # One-byte sense sample and the column*6+row address into a 24-cell map.
    sense_site = 0x2a0
    lit(sense_site - 2, 0, sense - 4)
    for off, word in enumerate((0x7900, 0x0700, 0x0f00, 0x280f)):
        _put16(image, sense_site + 2 * off, word)
    cursor = sense_site + 10
    lit(cursor, 2, 0x1500); cursor += 2
    _put16(image, cursor, 0x5c10); cursor += 2  # LDRB r0,[r2,r0]
    _put16(image, cursor, 0x2106); cursor += 2  # column stride 6
    _put16(image, cursor, 0x4348); cursor += 2  # MULS r0,r1
    _put16(image, cursor, 0x1940); cursor += 2  # ADDS r0,r0,r5
    lit(cursor, 2, event_base); cursor += 2
    event_load = cursor
    _put16(image, cursor, 0x5c13); cursor += 2  # LDRB r3,[r2,r0]

    # Byte wraparound keeps the row counter in [0,5], including the compiler
    # form that increments through a temporary before narrowing to one byte.
    footer = cursor
    _put16(image, footer, 0x1c6e)  # ADDS r6,r5,#1
    _put16(image, footer + 2, 0x0635)  # LSLS r5,r6,#24
    _put16(image, footer + 4, 0x0e2d)  # LSRS r5,r5,#24
    _put16(image, footer + 6, 0x2d06)  # CMP r5,#6
    _branch(image, footer + 8, 11, loop)  # BLT row loop
    _put16(image, footer + 10, 0x4770)
    _branch(image, sense_site + 8, 0, footer)

    _irq(image, 0x1000, False)
    _irq(image, 0x1020, True)
    return image, {"port": port, "loop": loop, "sense": sense_site,
                   "presence": 0x214, "clear_call": clear_call,
                   "event_load": event_load, "footer": footer,
                   "event_base": event_base}


class ByteRowScannerTests(unittest.TestCase):
    def test_status_inputs_and_debounce_do_not_require_key_table_contents(self):
        from msm5xxx_emulator.detection.devices.input.released_contact import append_row_contact_properties
        from msm5xxx_emulator.detection.devices.input.event_projection import _sideband_input_producer
        from msm5xxx_emulator.core.config import BoardStatusInput
        image = bytearray(0x1000)
        entry, join, candidate, stable, released, idle = 0x100, 0x260, 0x2a0, 0x2c0, 0x280, 0x2de
        epilogue, state = candidate + 10, 0x01001000
        def literal(pc, register, pool, value):
            _put32(image, pool, value)
            _put16(image, pc, 0x4800 | register << 8 | (pool - ((pc + 4) & ~3)) // 4)
        literal(entry, 0, 0x500, state)
        literal(entry + 14, 0, 0x508, 0x01001800)
        literal(entry + 20, 6, 0x504, 0x03000690)
        literal(entry + 34, 4, 0x500, state)
        literal(entry + 42, 0, 0x504, 0x03000690)
        for offset, word in {2:0xb5f0,4:0x7900,6:0x2800,8:0xd000,12:0x2104,
                22:0x2700,24:0x7930,26:0x0940,30:0x2751,36:0x79a0,38:0x2800,
                44:0x3820,46:0x7800,48:0x0940,52:0x2787}.items():
            _put16(image, entry + offset, word)
        _jump(image, entry + 10, epilogue)
        _bl(image, entry + 16, 0x700)
        for offset, condition, target in ((28,2,entry+34),(40,0,entry+56),(50,2,entry+56)):
            _branch(image, entry + offset, condition, target)
        for offset in (32,54):
            _jump(image, entry + offset, join)
        literal(0x180, 0, 0x504, 0x03000690)
        for offset, word in {2:0x7900,4:0x0700,6:0x0f00,8:0x280f,14:0x2306,
                16:0x5c08,18:0x3918,20:0x4358,22:0x1840,24:0x5d07}.items():
            _put16(image, 0x180 + offset, word)
        _branch(image, 0x18a, 0, 0x1c0)
        literal(0x18c, 1, 0x50c, 0x00900000)  # The table is outside this partial image.
        literal(join, 0, 0x500, state)
        for offset, word in {2:0x7882,4:0x2a01,8:0x2100,10:0x2a02,14:0x2a03,18:0x2f00}.items():
            _put16(image, join + offset, word)
        _branch(image, join + 6, 0, candidate)
        _branch(image, join + 12, 0, stable)
        _branch(image, join + 20, 0, released)
        _jump(image, join + 22, epilogue)
        for pc, words in ((candidate,{0:0x70c7,2:0x2f00,6:0x2102,8:0x7081}),
                (stable,{0:0x78c2,2:0x4297,6:0x2103,8:0x7081,10:0x1c38}),
                (released,{0:0x70c1,2:0x2201,4:0x7082,6:0x20ff}),
                (stable+18,{0:0x70c7,2:0x2f00,6:0x2201,8:0x7082,10:0x70c1}),
                (epilogue,{0:0xbcf0,2:0xbc08,4:0x4718})):
            for offset, word in words.items():
                _put16(image, pc + offset, word)
        _branch(image, candidate + 4, 0, idle)
        _branch(image, stable + 4, 1, stable + 18)
        _branch(image, stable + 22, 1, epilogue)
        _bl(image, stable + 12, 0x800)
        _bl(image, released + 8, 0x800)
        _jump(image, stable + 16, epilogue)
        _jump(image, released + 12, idle)
        profile = dict(grammar='byte-row-six-keypad-v1', rows=6, columns=4, no_key=15,
            presence_site=0x150, sense_site=0x182, sense_address=0x03000694)
        config = SimpleNamespace(ram_base=0x01000000, ram_size=0x2000, board_status_input=None)
        found = _status_inputs(bytes(image), profile, config)
        self.assertIsNotNone(found)
        self.assertEqual(found['sideband_input']['register'], 0x03000694)
        self.assertEqual(found['auxiliary_status']['software_gate']['address'], state + 6)
        self.assertEqual((found['debounce']['press_equal_scans'], found['debounce']['release_equal_scans']), (2,1))
        self.assertNotIn('event_codes', found)
        profile.update(found)
        self.assertIn('board-status-input=3000670:10:10', append_row_contact_properties('matrix-gpio=fixture', profile, config))
        config.board_status_input = BoardStatusInput(0x03000694, 4, 4)
        self.assertEqual(append_row_contact_properties('matrix-gpio=fixture', profile, config), 'matrix-gpio=fixture')
        self.assertEqual(profile['auxiliary_reject_reason'], 'existing-board-status-owner')
        owner = SimpleNamespace(matrix_input_profile=profile, matrix_input_sideband_producer=found['sideband_input'])
        self.assertIs(_sideband_input_producer(owner, 7, 0x51), found['sideband_input'])
        self.assertIsNone(_sideband_input_producer(owner, 7, 0x87))
        found['sideband_input']['mask'] = 32
        self.assertIsNone(_sideband_input_producer(owner, 7, 0x51))
        found['sideband_input']['mask'] = 16
        for pc, value in ((entry+26,0x0900),(entry+38,0x2801),(candidate+4,0xd100),(stable+4,0xd000)):
            bad = bytearray(image)
            _put16(bad, pc, value)
            self.assertIsNone(_status_inputs(bytes(bad), profile, config))

    def test_irq_protected_shadow_helper_restores_its_saved_row_register(self):
        from msm5xxx_emulator.detection.devices.input.row_execution import _Bits
        image = bytearray(0x1400)
        _bl(image, 0x100, 0x200)
        _put16(image, 0x200, 0xb580)
        _bl(image, 0x202, 0x1000)
        for offset, word in enumerate((0x490e, 0x780a, 0x233f, 0x439a, 0x700a,
                                        0x7809, 0x4f0c, 0x7039, 0x2800, 0xd101)):
            _put16(image, 0x206 + offset * 2, word)
        _bl(image, 0x21a, 0x1020)
        _put16(image, 0x21e, 0xbd80)
        _put32(image, 0x240, 0x01001000)
        _put32(image, 0x244, 0x03000660)
        _irq(image, 0x1000, False)
        _irq(image, 0x1020, True)
        from capstone import arm as a
        result = _row_outputs(bytes(image), 0x100, 0x104,
                              {a.ARM_REG_R7: _Bits.constant(3)}, -0x10000, 0,
                              byte_memory=((0x01001000, 1),), byte_ports=(0x03000660,),
                              preserved_registers={a.ARM_REG_R7: 3})
        self.assertIsNotNone(result)
        self.assertEqual(result[0][0x03000660].zero & 255, 0x3f)
        _put16(image, 0x21e, 0xbd40)  # A different restore mask cannot preserve r7.
        self.assertIsNone(_row_outputs(bytes(image), 0x100, 0x104, {}, -0x10000, 0,
                                      byte_memory=((0x01001000, 1),), byte_ports=(0x03000660,)))

    def test_leaf_shadow_commit_preserves_unknown_pins_and_rejects_counter_write(self):
        image = bytearray(0x400)
        _bl(image, 0x100, 0x200)
        for offset, word in enumerate((0x4807, 0x233f, 0x7801, 0x4399,
                                        0x7001, 0x7801, 0x4805, 0x7001, 0x4770)):
            _put16(image, 0x200 + offset * 2, word)
        _put32(image, 0x220, 0x01001000)
        _put32(image, 0x224, 0x03000660)
        result = _row_outputs(bytes(image), 0x100, 0x104, {}, -0x10000, 0,
                              byte_memory=((0x01001000, 1),), byte_ports=(0x03000660,))
        self.assertIsNotNone(result)
        pins = result[0][0x03000660]
        self.assertEqual((pins.zero & 255, pins.one & 255), (0x3f, 0))
        _put16(image, 0x202, 0x2500)  # A callee-saved row counter is not a leaf scratch register.
        self.assertIsNone(_row_outputs(bytes(image), 0x100, 0x104, {}, -0x10000, 0,
                                      byte_memory=((0x01001000, 1),), byte_ports=(0x03000660,)))

    def test_direct_wiring_is_independent_of_event_labels(self):
        image, sites = _fixture(row_order=[3, 0, 5, 1, 4, 2])
        wiring = direct_row_wiring(bytes(image), 0x200, sites['loop'], sites['sense'], 5)
        self.assertIsNotNone(wiring)
        self.assertEqual(wiring['row_wire_order'], [1, 3, 5, 0, 4, 2])
        self.assertEqual(wiring['row_active_level'], 0)
        image[sites['event_base']:sites['event_base'] + 24] = bytes(24)
        self.assertEqual(direct_row_wiring(bytes(image), 0x200, sites['loop'], sites['sense'], 5), wiring)

    def setUp(self):
        self.config = SimpleNamespace(load_address=0, ram_base=0x01000000,
                                      ram_size=0x00800000, flash_size=0x2400,
                                      board_status_input=None)

    def test_six_row_byte_scan_maps_numeric_contacts(self):
        image, points = _fixture()
        profiles = find_byte_row_scanners(image, self.config)
        self.assertEqual(len(profiles), 1)
        profile = profiles[0]
        self.assertEqual((profile["rows"], profile["columns"]), (6, 4))
        self.assertEqual(profile["sense_address"], 0x03000694)
        self.assertEqual(profile["row_ports"], [points["port"]])
        self.assertEqual(profile["row_masks"], [0x3f])
        self.assertEqual(profile["row_wire_order"], list(range(6)))
        self.assertEqual(profile["single_key_column_sense"], [14, 13, 11, 7])
        self.assertEqual(profile["event_codes"][:12], list(b"147*2580369#"))
        owner = SimpleNamespace(matrix_input_profile=profile)
        for column in range(4):
            for row in range(6):
                address = points["event_base"] + column * 6 + row
                self.assertEqual(image[address], profile["event_codes"][column * 6 + row])
                event = profile["event_codes"][column * 6 + row]
                if event in b"123456789*0#":
                    self.assertEqual(_matrix_input_position(owner, event, event),
                                     (event, row, column))
        prop, admitted = byte_row_property(image, self.config)
        self.assertTrue(prop.startswith("matrix-gpio="))
        self.assertEqual(admitted, profile)

    def test_direct_profile_requires_the_same_proven_row_loop_and_lookup(self):
        image, points = _fixture(row_order=[3, 0, 5, 1, 4, 2])
        _, source = byte_row_property(image, self.config)
        direct = {key: source[key] for key in
                  ('event_table', 'event_codes', 'rows', 'columns', 'no_key')}
        direct.update(grammar='direct-low-nibble-6-row-v1',
                      sense_site=source['sense_site'] - 2,
                      row_loop_start=source['row_loop'], register=source['sense_address'])
        wiring = direct_row_wiring_from_profile(image, self.config, direct)
        self.assertEqual(wiring['row_wire_order'], source['row_wire_order'])
        for key in ('event_table', 'row_loop_start', 'sense_site', 'register'):
            self.assertIsNone(direct_row_wiring_from_profile(
                image, self.config, dict(direct, **{key: direct[key] + 2})))
        image[points['clear_call']] ^= 1
        self.assertIsNone(direct_row_wiring_from_profile(image, self.config, direct))

    def test_direct_gpio_without_presence_uses_its_proved_row_setup(self):
        from unittest.mock import patch
        image, _ = _fixture(row_order=[3, 0, 5, 1, 4, 2])
        source = find_byte_row_scanners(image, self.config)[0]
        direct = {key: source[key] for key in
                  ('event_table', 'event_codes', 'rows', 'columns', 'no_key',
                   'single_key_column_sense', 'row_ports', 'row_masks',
                   'row_wire_order', 'byte_shadows')}
        direct.update(grammar='direct-low-nibble-6-row-v1', function=0x200,
                      column_table=0x1500, sense_site=source['sense_site'] - 2,
                      row_loop_start=source['row_loop'], row_init=source['row_loop'] - 2,
                      register=source['sense_address'],
                      row_wiring_dependencies=source['dependencies'])
        with patch('msm5xxx_emulator.detection.devices.input.byte_rows._presence', return_value=None), \
             patch('msm5xxx_emulator.detection.devices.input.matrix.find_direct_matrix_scanners', return_value=[direct]):
            prop, profile = byte_row_property(image, self.config)
            self.assertIsNotNone(prop)
            self.assertNotIn('presence_site', profile)
            self.assertEqual(profile['row_setup_site'], direct['row_init'])
            self.assertEqual(profile['row_loop'], direct['row_loop_start'])
            self.assertEqual(profile['sense_site'], direct['sense_site'] + 2)
            wiring = direct_row_wiring_from_profile(image, self.config, direct)
            self.assertEqual(wiring['row_gpio_property'], prop)
            direct['row_init'] = None
            self.assertEqual(byte_row_property(image, self.config), (None, None))

    def test_direct_gpio_keeps_scan_positions_and_encodes_the_physical_wire(self):
        from msm5xxx_emulator.detection.devices.input.transport_projection.halfword import matrix_input_command
        image, _ = _fixture(row_order=[3, 0, 5, 1, 4, 2])
        _, source = byte_row_property(image, self.config)
        direct = {key: source[key] for key in
                  ('event_table', 'event_codes', 'rows', 'columns', 'no_key',
                   'single_key_column_sense')}
        direct.update(grammar='direct-low-nibble-6-row-v1',
                      sense_site=source['sense_site'] - 2,
                      row_loop_start=source['row_loop'], register=source['sense_address'])
        wiring = direct_row_wiring_from_profile(image, self.config, direct)
        self.assertTrue(wiring['row_gpio_property'].startswith('matrix-gpio='))
        wired = dict(direct, **wiring, native_row_coordinate='wire')
        for row in range(6):
            self.assertEqual(matrix_input_command(direct, (0, row, 0), True)[2], row)
            self.assertEqual(matrix_input_command(wired, (0, row, 0), True)[2],
                             source['row_wire_order'][row])
        self.assertIsNotNone(direct_row_wiring_from_profile(image, self.config, wired))
        self.assertIsNone(direct_row_wiring_from_profile(
            image, self.config, dict(wired, row_wire_order=list(range(6)))))
        with self.assertRaises(ValueError):
            matrix_input_command(dict(wired, native_row_coordinate='counter'), (0, 0, 0), True)

    def test_row_output_byte_memory_is_preserved_and_unknown_writes_reject(self):
        code = bytearray(0x80)
        # Store and reload a source-owned shadow byte before driving the GPIO.
        _put16(code, 0, 0x203f)  # MOVS r0,#0x3f
        _put16(code, 2, 0x4903)  # LDR r1, shadow address
        _put16(code, 4, 0x7008)  # STRB r0,[r1]
        _put16(code, 6, 0x7808)  # LDRB r0,[r1]
        _put16(code, 8, 0x4a02)  # LDR r2, GPIO address
        _put16(code, 10, 0x7010) # STRB r0,[r2]
        _put16(code, 12, 0x46c0)
        _put32(code, 16, 0x20000020)
        _put32(code, 20, 0x03000724)
        result = _row_outputs(code, 0, 12, {}, -0x10000, 0,
                              byte_memory=((0x20000020, 1),),
                              byte_ports=(0x03000724,))
        self.assertIsNotNone(result)
        self.assertEqual(result[0][0x03000724].one & 255, 0x3f)
        bad = bytearray(code)
        _put32(bad, 16, 0x20000021)
        self.assertIsNone(_row_outputs(bad, 0, 12, {}, -0x10000, 0,
                                       byte_memory=((0x20000020, 1),),
                                       byte_ports=(0x03000724,)))

    def test_rejects_missing_clear_wrong_row_mask_order_and_byte_sense(self):
        cases = (
            _fixture(clear=False)[0],
            _fixture(masks=(0x3c, 0x3d, 0x3b, 0x37, 0x2f, 0x1f))[0],
            _fixture(row_order=(1, 1, 2, 3, 4, 5))[0],
            _fixture(sense=0x03000690)[0],
        )
        for image in cases:
            with self.subTest(image=image[0x200:0x220]):
                self.assertEqual(find_byte_row_scanners(image, self.config), [])

    def test_rejects_row_counter_clobbered_after_gpio_selection(self):
        image, _ = _fixture(clobber_row=True)
        self.assertEqual(find_byte_row_scanners(image, self.config), [])

    def test_unclosed_column_lookup_keeps_only_electrical_geometry(self):
        bad_lookup = bytearray(16)
        for image, _ in (_fixture(lookup=bad_lookup), _fixture(event_base=0x5000)):
            prop, profile = byte_row_property(image, self.config)
            self.assertTrue(prop.startswith('matrix-gpio='))
            self.assertEqual((profile['rows'], profile['columns']), (6, 4))
            self.assertFalse(profile['labels_verified'])
            self.assertNotIn('event_codes', profile)
            from msm5xxx_emulator.detection.devices.input.transport_projection.halfword import matrix_input_command
            self.assertEqual(matrix_input_command(profile, (None, 5, 3), True)[2:], bytes((5, 7)))
            self.assertEqual(profile['key_table_status'], 'not-source-closed')
            self.assertIsNone(_matrix_input_position(SimpleNamespace(matrix_input_profile=profile), 12, None))
        image, points = _fixture()
        image[points["event_base"] + 1] = ord("1")
        prop, profile = byte_row_property(image, self.config)
        self.assertTrue(prop.startswith('matrix-gpio='))
        self.assertFalse(profile['labels_verified'])
        self.assertEqual(profile['row_active_level'], 0)
        self.assertEqual((profile['rows'], profile['columns']), (6, 4))
        owner = SimpleNamespace(matrix_input_profile=profile)
        self.assertIsNone(_matrix_input_position(owner, 12, None))
        self.assertIsNone(_matrix_input_position(owner, 11, ord('1')))

    def test_reports_permuted_physical_row_order(self):
        image, _ = _fixture(row_order=(3, 0, 1, 2, 4, 5))
        profiles = find_byte_row_scanners(image, self.config)
        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0]["row_wire_order"], [1, 2, 3, 0, 4, 5])

    def test_property_checks_status_conflict_and_source_target_bounds(self):
        image, _ = _fixture()
        self.config.board_status_input = SimpleNamespace(
            address=0x03000724, mask=1, default=1)
        self.assertEqual(byte_row_property(image, self.config), (None, None))
        self.config.board_status_input = None
        self.config.flash_size = 0x100
        self.assertEqual(byte_row_property(image, self.config), (None, None))

    def test_shared_released_status_column_is_owned_by_matrix(self):
        image, _ = _fixture()
        self.config.board_status_input = SimpleNamespace(
            address=0x03000694, mask=4, default=4)
        prop, profile = byte_row_property(image, self.config)
        self.assertTrue(prop.startswith("matrix-gpio="))
        self.assertEqual(profile["shared_released_column"], {
            "address": 0x03000694, "mask": 4, "default": 4})

    def test_rejects_status_column_outside_low_nibble_or_low_default(self):
        image, _ = _fixture()
        for mask, default in ((0x10, 0x10), (4, 0)):
            with self.subTest(mask=mask, default=default):
                self.config.board_status_input = SimpleNamespace(
                    address=0x03000694, mask=mask, default=default)
                self.assertEqual(byte_row_property(image, self.config), (None, None))


class CopiedPresenceRegisterTests(unittest.TestCase):
    def test_guarded_clear_and_copied_nibble_need_the_same_source_and_mask(self):
        image, _ = _fixture()
        _put16(image, 0x1f0, 0xb520)
        _put16(image, 0x1f2, 0x2500)
        _put16(image, 0x1f4, 0x2c00)
        _branch(image, 0x1f6, 1, 0x1d0)
        _jump(image, 0x1f8, 0x204)
        _put16(image, 0x216, 0x0704)  # sensed r0 -> masked r4
        _put16(image, 0x218, 0x0f24)
        _put16(image, 0x21a, 0x2c0f)
        arguments = (0x1f0, 0x230, 0x03000694, [(0x03000724, 0x3f)], ())
        self.assertEqual(_presence(bytes(image), *arguments)[0], 0x214)
        wrong = bytearray(image)
        _put16(wrong, 0x21a, 0x2b0f)  # compare an unrelated register
        self.assertIsNone(_presence(bytes(wrong), *arguments))
        wrong = bytearray(image)
        _put16(wrong, 0x208, 0x203f)  # outputs not cleared
        self.assertIsNone(_presence(bytes(wrong), *arguments))


if __name__ == "__main__":
    unittest.main()
