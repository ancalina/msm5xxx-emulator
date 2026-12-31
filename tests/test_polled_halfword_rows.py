"""Synthetic polled 4x6 keypad scan, its host profile and the shared fold pin."""
import struct
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.devices.input import event_projection, polled_halfword_rows
from msm5xxx_emulator.detection.devices.input.transport_projection import matrix_input_command, sideband_input_command
from msm5xxx_emulator.qemu.transport import TransportInput
from test_startup_word_copy import LOOP, PLAIN

DESCRIPTOR = 0x01000100
TABLE, INITIALISER, HELPER, SCAN = 0x3000, 0x4000, 0x1800, 0x2000
# firmware code order: four sense rows of six drive lines
CODES = (0x13F, 0x142, 0x12F, 0x130, 0x131, 0x141, 0x13C, 0x13E, 0x134, 0x133, 0x132, 0x13D,
         0x140, 0x13A, 0x137, 0x136, 0x135, 0x158, 0x15C, 0x13D, 0x139, 0x12E, 0x138, 0x162)


def bl(image, at, target):
    offset = target - at - 4 >> 1
    struct.pack_into('<2H', image, at, 0xF000 | offset >> 11 & 0x7FF, 0xF800 | offset & 0x7FF)


def fixture(codes=CODES, rows=(0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 2, 0, 1, 0, 4), sense=polled_halfword_rows.SENSE):
    image = bytearray(0x8000)
    pieces = bytes.fromhex
    fold = pieces('004cff2761692e37098801200909 00d20020'.replace(' ', ''))
    prescan = pieces('606b0088400901d2ff273c3760690088800905d2004eb07a002801d0004f00e0') + bytes(4) + pieces('606b251c00880007000f0f28')
    line = (pieces('00241f26052c20da') + bytes(4) + pieces('a98d490949010122a2401206120ed24332401143a985a98d2a6a1180002801d1') + bytes(8)
            + pieces('a98b012292031143a983a98b2a69118000281ad117e0') + bytes(4) + pieces('a98d3143a985a98d2a6a1180002801d1') + bytes(8)
            + pieces('a98b01239b039943a983a98b2a691180002801d1') + bytes(4))
    lookup = pieces('686b00880007000f0f2808d000490c230856303958434018 6100475a04e0013424062416062caedb'.replace(' ', ''))
    code = fold + bytes(4) + prescan + bytes(2) + line + lookup
    image[SCAN:SCAN + len(code)] = code
    def literal(at, value, pool):
        image[at] = (pool - (at + 4 & ~3)) // 4
        struct.pack_into('<I', image, pool, value)
    literal(SCAN, DESCRIPTOR, SCAN + 0x200)
    literal(SCAN + len(code) - len(lookup) + lookup.index(b'\x00\x49'), TABLE + 0x30, SCAN + 0x204)
    bl(image, SCAN + len(fold) + 4 + prescan.index(bytes(4)), HELPER)
    helper = pieces('80b5004fb98d49094901b985b98d3a6a1180b98b01239b039943b983b98b3a691180')
    image[HELPER:HELPER + len(helper)] = helper
    literal(HELPER + 2, DESCRIPTOR, HELPER + 0x60)
    struct.pack_into('<24H', image, TABLE, *codes)
    struct.pack_into('<16b', image, TABLE + 0x30, *rows)
    for offset, value in ((8, sense), (0x10, polled_halfword_rows.PORT), (0x14, polled_halfword_rows.PORT), (0x20, polled_halfword_rows.LINES), (0x34, polled_halfword_rows.SENSE)):
        struct.pack_into('<I', image, INITIALISER + 0x100 + offset, value)
    struct.pack_into('<3I', image, 0x5000, INITIALISER, 0x01000000, 0x200)
    image[0x1000:0x1000 + len(LOOP + PLAIN)] = LOOP + PLAIN
    for slot, (offset, value) in enumerate(((0, 0x5004), (4, 0x5008), (12, 0x5000), (18, 0x5004))):
        literal(0x1000 + offset, value, 0x1060 + slot * 4)
    return bytes(image)


def shared_port_fixture(codes=b'\xf4369#\x0aR2580\xf5P147*\xf3\xf6TU\xf1\xf2\x09', fold_descriptor=DESCRIPTOR, lines=polled_halfword_rows.LINES):
    """The byte-coded scan with line 5 and the contacts on one port."""
    image, pieces = bytearray(fixture()), bytes.fromhex
    contacts = pieces('004d0027686b0088400901d26f2774e068680188890801d2f7276ee00188c90801d2f82769e00088400901d2f92764e0'
                      '00000000686b00880007000f0f28')
    line = (pieces('00241f26052c1fda00000000a98d490949010122a2401206120ed24332401143a985a98d2a6a1180002801d10000000000000000')
            + pieces('a98920221143a981a9892a681180002819d116e000000000a98d3143a985a98d2a6a1180002801d10000000000000000')
            + pieces('a98920239943a981a9892a681180002801d100000000'))
    lookup = pieces('686b00880007000f0f2807d0004906 23085c18395843401807 5d04e001342406240e062cb1db'.replace(' ', ''))
    image[SCAN:SCAN + 0x300] = bytes(0x300)
    code = contacts + bytes(4) + line + lookup
    image[SCAN:SCAN + len(code)] = code
    fold, jack = SCAN + 0x200, SCAN + 0x240
    for at, body in ((fold, '0049b0b54968012009880909 00d20020'), (jack, '004af0b5526801201288011cd20900d30021')):
        body = pieces(body.replace(' ', ''))
        image[at:at + len(body)] = body
    table = 0x3100
    def literal(at, value, pool):
        image[at] = (pool - (at + 4 & ~3)) // 4
        struct.pack_into('<I', image, pool, value)
    literal(SCAN, DESCRIPTOR, SCAN + 0x280)
    literal(SCAN + len(code) - len(lookup) + 12, table + 0x18, SCAN + 0x284)
    literal(fold, fold_descriptor, SCAN + 0x288)
    literal(jack, DESCRIPTOR, SCAN + 0x28C)
    image[table:table + 0x28] = codes + bytes((0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 2, 0, 1, 0, 4))
    for offset, value in ((0, polled_halfword_rows.OUTPUT), (4, polled_halfword_rows.OUTPUT), (0x20, lines)):
        struct.pack_into('<I', image, INITIALISER + 0x100 + offset, value)
    return bytes(image)


def config(**changes):
    return SimpleNamespace(**{'load_address': 0, 'board_status_input': None, **changes})


class PolledHalfwordKeypadTests(unittest.TestCase):
    def test_property_and_key_positions(self):
        value, profile = polled_halfword_rows.polled_row_property(fixture(), config())
        self.assertEqual(value, 'matrix-halfword-wires=3000728:1f:3000724:4000,matrix-contact-input=300072c:10:10,'
                                'board-status-input=3000724:2c:2c')
        host = SimpleNamespace(matrix_input_profile=profile, matrix_input_sideband_producer=None)
        def packet(bit):
            position = event_projection._matrix_input_position(host, bit, None)
            return tuple(matrix_input_command(profile, position, True)[1:]) if position else None
        self.assertEqual(packet(11), (1, 2, 14))            # '1': line 2, row 0
        self.assertEqual(packet(21), (1, 3, 7))             # '0': line 3, row 3
        self.assertEqual(packet(3), (1, 5, 11))             # send: line 5, row 2
        self.assertEqual([packet(bit) for bit in (1, 9, 5, 2)], [(1, 0, 14), (1, 0, 11), (1, 0, 13), (1, 1, 11)])
        self.assertEqual(packet(0), packet(4))
        self.assertIsNone(packet(8))
        end = event_projection._sideband_input_producer(host, 7, None)
        self.assertEqual(tuple(sideband_input_command(end, True)[1:]), (1, 0xFF, 0x10))

    def test_rejects_open_evidence(self):
        self.assertEqual(polled_halfword_rows.polled_row_property(fixture(), config(load_address=0x1000)), (None, None))
        self.assertEqual(polled_halfword_rows.polled_row_property(fixture(), config(board_status_input=object())), (None, None))
        twice = (0x12F,) + CODES[1:]
        bad_rows = (0,) * 16
        for image in (fixture(codes=twice), fixture(rows=bad_rows), fixture(sense=0x03000734), fixture()[:SCAN + 0x80],
                      fixture()[:0x4F00], b''):
            self.assertIsNone(polled_halfword_rows.find_polled_keypad(image))
        broken = bytearray(fixture())
        broken[HELPER + 8] ^= 1
        self.assertIsNone(polled_halfword_rows.find_polled_keypad(bytes(broken)))

    def test_unknown_codes_stay_unlabelled(self):
        codes = tuple(0x170 if code == 0x13C else code for code in CODES)
        _, profile = polled_halfword_rows.polled_row_property(fixture(codes=codes), config())
        self.assertEqual(profile['handset_key_events'], {})

    def test_scan_whose_sixth_line_shares_the_contact_port(self):
        value, profile = polled_halfword_rows.polled_row_property(shared_port_fixture(), config())
        self.assertEqual(value, 'matrix-halfword-wires=3000728:1f:3000720:20,matrix-contact-input=300072c:10:10,'
                                'board-status-input=3000720:5e:5e')
        host = SimpleNamespace(matrix_input_profile=profile, matrix_input_sideband_producer=None)
        def packet(bit):
            position = event_projection._matrix_input_position(host, bit, None)
            return tuple(matrix_input_command(profile, position, True)[1:]) if position else None
        self.assertEqual([packet(bit) for bit in (11, 21, 3, 0, 23, 5)],
                         [(1, 1, 11), (1, 4, 13), (1, 0, 11), (1, 5, 11), (1, 5, 11), (1, 0, 7)])
        self.assertIsNone(packet(8))
        self.assertIsNotNone(event_projection._sideband_input_producer(host, 7, None))

    def test_rejects_open_shared_port_evidence(self):
        good = shared_port_fixture()
        broken = bytearray(good)
        broken[SCAN + 0x60] ^= 1
        for image in (shared_port_fixture(codes=b'3369#\x0aR2580\xf5P147*\xf3\xf6TU\xf1\xf2\x09\x01'[:24]),
                      shared_port_fixture(fold_descriptor=DESCRIPTOR + 4), shared_port_fixture(lines=0x03000734),
                      bytes(broken), good[:SCAN + 0x120], good[:SCAN + 0x210], good[:0x3110], good[:0x4F00]):
            self.assertIsNone(polled_halfword_rows.find_shared_port_keypad(image))

    def test_fold_keeps_pressed_pin_and_remapped_key_releases_its_cell(self):
        class Host(TransportInput):
            config = SimpleNamespace(board_status_input=BoardStatusInput(0x03000720, 0x5e, 0x5e))
            matrix_input_profile = {'fold_mask': 8, 'status_key_masks': {8: 2}}
            board_status_snapshot = {'level': 0x5c}
            matrix_held = {8: (0x31, 1, 1)}
            def _set_board_input_level(self, level, endpoint=0):
                self.board_status_snapshot = {'level': level}
                return True
            def _set_input_contact(self, bit, pressed, position, sideband):
                return self.matrix_held.pop(bit, None) is not None and not pressed
        host = Host()
        self.assertTrue(host.fold_is_open())
        self.assertTrue(host.set_fold(False))
        self.assertEqual(host.board_status_snapshot["level"], 0x54)
        self.assertFalse(host.fold_is_open())
        self.assertTrue(host.set_key(8, False))
        self.assertFalse(host.matrix_held)
        host.matrix_input_profile = {'end_status_levels': (2, 0x82), 'fold_mask': 2}
        host.board_status_snapshot = {'level': 0x80}
        self.assertTrue(host.set_key(7, True, 0x51))
        self.assertEqual(host.board_status_snapshot["level"], 0)
        self.assertTrue(host.set_key(7, False))
        self.assertEqual(host.board_status_snapshot["level"], 0x80)

    def test_status_keys_keep_the_fold_level(self):
        levels = []
        class Host(TransportInput):
            matrix_input_profile = {'grammar': polled_halfword_rows.GRAMMAR, 'status_key_masks': {8: 2}}
            board_status_snapshot = {'level': 0x56}
            def _set_board_input_level(self, level, endpoint=0):
                levels.append(level)
                return True
        host = Host()
        self.assertTrue(host.can_set_key(8) and host.set_key(8, True))
        host.board_status_snapshot = {'level': 0x54}
        self.assertTrue(host.set_key(8, False))
        self.assertEqual(levels, [0x54, 0x56])
        host.board_status_snapshot = None
        self.assertFalse(host.can_set_key(8) or host.set_key(8, True))

    def test_fold_moves_only_its_own_pin(self):
        levels = []
        pins = BoardStatusInput(polled_halfword_rows.PORT, 0x2C, 0x2C)
        class Host(TransportInput):
            config = SimpleNamespace(board_status_input=pins)
            matrix_input_profile = {'grammar': polled_halfword_rows.GRAMMAR, 'fold_mask': 8}
            board_status_snapshot = {'level': 0x2C}
            def _set_board_input_level(self, level, endpoint=0):
                levels.append(level)
                return True
        host = Host()
        self.assertTrue(host.can_set_fold() and host.set_fold(False) and host.set_fold(True))
        self.assertEqual(levels, [0x24, 0x2C])
        host.matrix_input_profile = {'grammar': polled_halfword_rows.GRAMMAR}
        self.assertFalse(host.can_set_fold())


OUTPUT_CODES = (0x5A, 0x31, 0x32, 0x33, 0x54, 0x52, 0x8A, 0x34, 0x35, 0x36, 0x55, 0x50,
                0x8B, 0x37, 0x38, 0x39, 0x88, 0x53, 0x8C, 0x2A, 0x30, 0x23, 0x89, 0)


def output_fixture(codes=OUTPUT_CODES, rows=(0, 1, 2, 3), output=polled_halfword_rows.OUTPUT):
    """The scan that pulls one pin of port[0] low per line."""
    image = bytearray(0x8000)
    gap = bytes(4)
    code = b''.join((
        bytes.fromhex('004d0027686b008810231840 0126002801d1 0027 00e0'), gap, bytes.fromhex('686b00880407240f0f2c'), bytes(34),
        bytes.fromhex('002400 2c0dd1'), gap, bytes.fromhex('a989004b19403e221143a981a9892a681180002800d100e0'),
        gap, bytes.fromhex('a989004b1940321ca2401206120edb43d2431a401143a981a9892a681180002801d1'),
        gap, bytes.fromhex('686b00880007000f0f2800d0004906 23085c1839584340 18075d00e001342406240e062c')))
    image[SCAN:SCAN + len(code)] = code
    def literal(at, value, pool):
        image[at] = (pool - (at + 4 & ~3)) // 4
        struct.pack_into('<I', image, pool, value)
    literal(SCAN, DESCRIPTOR, SCAN + 0x200)
    for index, offset in enumerate((82, 110)):
        literal(SCAN + offset, 0xFFFFEFC1, SCAN + 0x204 + index * 4)
    literal(SCAN + 158, TABLE + 0x18, SCAN + 0x20C)
    for at, pin in ((0x2800, '004901204969 0988090b00d30020'), (0x2900, '616a01200988890800d30020'),
                    (0x2A00, '00490120496a0988090900d20020')):
        image[at:at + len(bytes.fromhex(pin))] = bytes.fromhex(pin)
        if at != 0x2900:
            literal(at, DESCRIPTOR, at + 0x40)
    image[TABLE:TABLE + 24] = bytes(codes)
    for row, sense in enumerate((14, 13, 11, 7)):
        image[TABLE + 0x18 + sense] = rows[row]
    for offset, value in ((0, output), (8, 0x0300072C), (0x10, 0x03000724), (0x14, 0x03000724), (0x18, 0x03000730),
                          (0x20, 0x03000728), (0x24, 0x03000728), (0x28, 0x03000734), (0x34, 0x0300072C)):
        struct.pack_into('<I', image, INITIALISER + 0x100 + offset, value)
    struct.pack_into('<5I', image, 0x5000, INITIALISER, 0x01000000, 0x200, 0x01000200, 0x1000)
    return bytes(image)


class OutputLineKeypadTests(unittest.TestCase):
    def test_property_and_key_positions(self):
        value, profile = polled_halfword_rows.polled_row_property(output_fixture(), config())
        self.assertEqual(value, 'matrix-halfword-wires=3000720:103e:0:0:54321,matrix-contact-input=300072c:10:10,'
                                'board-status-input=3000728:a:a,board-status-input-peer=3000725:8:8')
        host = SimpleNamespace(matrix_input_profile=profile, matrix_input_sideband_producer=None)
        def packet(bit):
            return tuple(matrix_input_command(profile, event_projection._matrix_input_position(host, bit, None), True)[1:])
        self.assertEqual([packet(bit) for bit in (11, 21, 0, 23, 3)],
                         [(1, 1, 14), (1, 2, 7), (1, 0, 14), (1, 0, 7), (1, 5, 13)])  # 1, 0, menu, spare key, send

    def test_output_masks_and_shadow_stores_are_linked(self):
        data = bytearray(output_fixture())
        data[SCAN + 82] += 1  # same mask in another literal slot
        self.assertIsNotNone(polled_halfword_rows.polled_row_property(bytes(data), config())[0])
        data[SCAN + 96] ^= 1  # STRH now uses a different value register
        self.assertEqual(polled_halfword_rows.polled_row_property(bytes(data), config()), (None, None))

    def test_rejects_open_evidence(self):
        good = output_fixture()
        for image in (output_fixture(codes=(0x31,) + OUTPUT_CODES[1:]), output_fixture(rows=(0, 1, 2, 2)),
                      output_fixture(output=0x03000724), good[:0x2800], good + good[SCAN:SCAN + 0x200]):
            self.assertEqual(polled_halfword_rows.polled_row_property(image, config()), (None, None))


SWITCH_CODES = b'\x5b\xaf\x50147*\x80\x52\x8c2580\x00\x55\x54369#\x63\x53\x65\x64\x66\x00\x00'


def switch_fixture(codes=SWITCH_CODES, rows=(0, 1, 2, 3), lines=(0, 1, 2, 3, 4, 5, 6), output=polled_halfword_rows.OUTPUT,
                   pin_descriptor=DESCRIPTOR):
    """The seven-line scan with one switch case per line."""
    image = bytearray(0x8000)

    def put(at, code):
        code = bytes.fromhex(code)
        image[at:at + len(code)] = code

    def literal(at, value, pool):
        image[at] = (pool - (at + 4 & ~3)) // 4
        struct.pack_into('<I', image, pool, value)

    fold, plug, button, end, switch, base = (SCAN, SCAN + 0x90, SCAN + 0x160, SCAN + 0x200, SCAN + 0x2A0, SCAN + 0x2B6)
    for at, code in ((fold, '00480027406800880421 0140'), (plug, '0048f8b540680025008802231840'), (button, '00484068008840081fd3'),
                     (end, '0048406b0088102202400048004900 4c18d1')):
        put(at, code)
        literal(at, DESCRIPTOR if at == end else pin_descriptor, at + 0x40)
    put(end + 0x20, '531e022b0ad8007b002800d100e0029b187b002801d0012088705127')
    put(switch, '0026 00000000 072e00d300e0 01a39b5d5b009f44')
    for index, line in enumerate(lines):
        case, mask = base + 0x10 + index * 0x30, 0x7F ^ 1 << line
        image[switch + 20 + index] = (case - base) // 2
        put(case, f'00000000004a7f23918b1b029943{mask:02x}231b0219439183918b126911800028')
        literal(case + 4, DESCRIPTOR, SCAN + 0x600 + index * 4)
    lookup = base + 0x160
    put(lookup, '004a506b00880007000f0f2810d00049085cc300181a1c394018875d')
    literal(lookup, DESCRIPTOR, SCAN + 0x620)
    literal(lookup + 14, TABLE + 0x1C, SCAN + 0x624)
    image[TABLE:TABLE + 28] = codes
    for row, sense in zip(rows, (14, 13, 11, 7)):
        image[TABLE + 0x1C + sense] = row
    for offset, value in ((0, output), (4, output), (8, 0x0300072C), (0x10, 0x03000724), (0x14, 0x03000724), (0x18, 0x03000730),
                          (0x20, 0x03000728), (0x24, 0x03000728), (0x28, 0x03000734), (0x34, 0x0300072C)):
        struct.pack_into('<I', image, INITIALISER + 0x100 + offset, value)
    struct.pack_into('<5I', image, 0x5000, INITIALISER, 0x01000000, 0x200, 0x01000200, 0x1000)
    return bytes(image)


class SwitchLineKeypadTests(unittest.TestCase):
    def test_property_and_key_positions(self):
        value, profile = polled_halfword_rows.polled_row_property(switch_fixture(), config())
        self.assertEqual(value, 'matrix-halfword-wires=3000724:7f00:0:0,matrix-contact-input=300072c:10:10,'
                                'board-status-input=3000720:7:7')
        self.assertEqual((profile['rows'], profile['fold_mask'], profile['sideband_input']['event']), (7, 4, 0x51))
        host = SimpleNamespace(matrix_input_profile=profile, matrix_input_sideband_producer=None)
        def packet(bit):
            return tuple(matrix_input_command(profile, event_projection._matrix_input_position(host, bit, None), True)[1:])
        self.assertEqual([packet(bit) for bit in (11, 19, 21, 0, 1, 10, 24)],
                         [(1, 3, 14), (1, 5, 11), (1, 6, 13), (1, 0, 14), (1, 0, 7), (1, 1, 11), (1, 0, 13)])  # 1, 9, 0, menu, up, volume up, camera

    def test_rejects_open_evidence(self):
        good = switch_fixture()
        for name, image in {
                'line driven twice': switch_fixture(lines=(0, 1, 2, 3, 4, 5, 5)), 'other order': switch_fixture(lines=(1, 0, 2, 3, 4, 5, 6)),
                'repeated digit': switch_fixture(codes=b'1' + SWITCH_CODES[1:]), 'repeated row': switch_fixture(rows=(0, 1, 2, 2)),
                'other contact port': switch_fixture(output=0x03000724), 'other pins': switch_fixture(pin_descriptor=DESCRIPTOR + 4),
                'no table': good[:TABLE], 'cut switch': good[:SCAN + 0x2C0]}.items():
            with self.subTest(name):
                self.assertEqual(polled_halfword_rows.polled_row_property(image, config()), (None, None))


if __name__ == '__main__':
    unittest.main()
