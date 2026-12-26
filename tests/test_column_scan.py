"""Synthetic halfword column scanner, using unrelated flash and RAM layouts."""
import struct
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.core.config import LinkerLayout
from msm5xxx_emulator.detection.devices.input.block import machine_properties
from msm5xxx_emulator.detection.devices.input.machine import validate_loaded_status
from msm5xxx_emulator.detection.devices.input.status_port_rows import column_scan_property
from msm5xxx_emulator.qemu.transport import Transport

from test_flip_contacts import _descriptor
from test_sparse_rows import _mapped_irq_helper
from thumb_fixture import _ThumbImage


def scanner(*, reverse=False, wrong_drive=False, bad_loop=False, flip=False):
    t = _ThumbImage(0x1400)
    if flip:
        t.image[:0x1000] = _descriptor()
    t.at(0x300)
    t.label('clear')
    t.h(0xb500)
    t.bl('lock')
    t.ldr(2, 'ports')
    t.words(0x8d91, 0x231f, 0x4399, 0x8591)  # clear low bits with BICS
    t.words(0x8d91, 0x6a12, 0x8011, 0x2800)
    t.bcond(1, 'done')
    t.bl('unlock')
    t.label('done')
    t.words(0xbc08, 0x4718)
    t.at(0x380)
    t.h(0xb5f0)
    t.ldr(5, 'ports')
    t.words(0x2700, 0x6968, 0x241f, 0x8800, 0x0a40)
    t.bcond(3, 'presence')
    t.h(0x276f)
    t.b('check')
    t.label('presence')
    t.bl('clear')
    t.words(0x6b68, 0x8800, 0x06c4, 0x0ee4, 0x2c1f)
    t.bcond(0, 'check')
    t.ldr(0, 'state')
    t.h(0x7907)
    t.label('check')
    t.bl('hook')
    t.h(0x2f00)
    t.bcond(1, 'return')
    t.h(0x2c1f)
    t.bcond(0, 'return')
    t.words(0x2400, 0x261f)
    t.label('drive')
    t.bl('lock')
    # Build a pin mask in r3, invert and mask it, merge the other pins.
    t.words(0x2302 if wrong_drive else 0x2301, 0x40a3, 0x43db, 0x4033)
    t.words(0x8da9, 0x43b1, 0x4319, 0x85a9, 0x8da9, 0x6a2a, 0x8011, 0x2800)
    t.bcond(1, 'sense')
    t.bl('unlock')
    t.label('sense')
    t.words(0x6b68, 0x8800, 0x06c0, 0x0ec0, 0x281f)
    t.bcond(0, 'next')
    t.ldr(1, 'decode')
    t.words(0x5c08, 0x0083, 0x1818, 0x3919, 0x1840, 0x5d07)
    t.b('release')
    t.label('next')
    t.words(0x3401, 0x0624, 0x0e24, 0x2c05)
    t.bcond(11, 'sense' if bad_loop else 'drive')
    t.label('release')
    t.bl('clear')
    t.label('return')
    t.h(0xbdf0)
    t.label('hook')
    t.h(0x4770)
    t.pool('ports', 0x01000020)
    t.pool('state', 0x01000400)
    t.pool('decode', 0x919)
    for target, enable in (('lock', False), ('unlock', True)):
        t.label(target)
        _mapped_irq_helper(t.image, t.position, enable=enable)
        t.at(t.position + 24)

    layout = LinkerLayout(0x80, 0xc00, 0x01000000, 0x100, 0x01000100, 0x800)
    struct.pack_into('<5I', t.image, layout.table_offset, layout.data_source,
                     layout.data_target, layout.data_size, layout.bss_target, layout.bss_size)
    for i in range(3):
        port = 0x03000720 + 4 * i
        struct.pack_into('<3I', t.image, 0xc20 + i * 16, port, port, port + 12)
    struct.pack_into('<I', t.image, 0xc54, 0x0300072c)
    for i in range(5):
        t.image[0x919 + (31 ^ (1 << i))] = 4 - i if reverse else i
    t.image[0x900:0x919] = b'123456789*0#P' + bytes(range(0xa0, 0xac))
    config = SimpleNamespace(load_address=0, flash_size=len(t.image), linker=layout,
                             ram_base=layout.data_target, ram_size=0x1000, board_status_input=None)
    return t.finish(), config


class ColumnScanTests(unittest.TestCase):
    def test_contacts_follow_decode_and_end_uses_free_slot(self):
        for flip in (False, True):
            image, config = scanner(reverse=flip, flip=flip)
            value, profile = column_scan_property(image, config)
            suffix = '-peer' if flip else ''
            self.assertEqual(value, 'matrix-halfword-five-wires=3000728:1f:0:0,'
                             f'board-status-input{suffix}=3000725:1:0')
            self.assertEqual(machine_properties(image, config),
                             ['board-status-input=3000720:10:10'] if flip else [])
            t = object.__new__(Transport)
            t.matrix_input_profile, t.matrix_input_sideband_producer = profile, None
            t.matrix_held, t.sideband_held = {}, set()
            t.decoder = SimpleNamespace(input_error='', _direct_sideband_producer=lambda *args: None)
            contact = t._board_peer_profile() if flip else t._board_input_profile()
            self.assertEqual((contact.address, contact.mask, contact.default), (0x03000725, 1, 0))
            packets = []
            t.input_socket = SimpleNamespace(sendall=packets.append)
            for index, key in enumerate([*range(11, 23), 3]):
                self.assertTrue(t.can_set_key(key))
                self.assertTrue(t.set_key(key, True))
                row, column = divmod(index, 5)
                sense = 31 ^ (1 << (4 - row if flip else row))
                self.assertEqual(packets[-1], bytes((0x80, 1, column, sense)))
                self.assertTrue(t.set_key(key, False))
            t.board_status_snapshot = {"level": 0x10} if flip else None
            t.board_status_peer_snapshot = None
            self.assertFalse(t.can_set_key(7))
            self.assertFalse(t.set_key(7, True))
            if flip:
                t.board_status_peer_snapshot = {"level": 0}
            else:
                t.board_status_snapshot = {"level": 0}
            self.assertTrue(t.can_set_key(7))
            for down in (True, False):
                self.assertTrue(t.set_key(7, down))
                self.assertEqual(packets[-1], bytes((0x81, down, flip, 0)))

    def test_loaded_image_must_use_the_same_decode(self):
        image, config = scanner()
        _, profile = column_scan_property(image, config)
        validate_loaded_status(image, None, None, matrix=profile, config=config)
        with self.assertRaisesRegex(ValueError, 'loaded column scanner'):
            validate_loaded_status(scanner(reverse=True)[0], None, None, matrix=profile, config=config)

    def test_rejects_broken_evidence(self):
        for image, config in (scanner(wrong_drive=True), scanner(bad_loop=True)):
            self.assertEqual(column_scan_property(image, config), (None, None))
        image, config = scanner()
        for offset in (0x80, 0xc34, 0xc40, 0xc54, 0x919 + 30, 0x90c):
            with self.subTest(offset=offset):
                changed = bytearray(image)
                changed[offset] ^= 1
                self.assertEqual(column_scan_property(bytes(changed), config), (None, None))
        config.flash_size = 0xc54
        self.assertEqual(column_scan_property(image, config), (None, None))
