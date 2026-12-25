"""Synthetic five-column scanner with end, folder and headset status pins."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.input.event_projection import _evidenced_matrix_position
from msm5xxx_emulator.detection.devices.input.status_port_rows import status_port_row_property

KEYS = bytearray(range(0xc0, 0xde))
for index, value in ((2, ord('1')), (19, 8), (24, 7), (23, 0x58),
                     (18, 0x59), (21, 0x93), (22, 0x94), (20, 0xa0)):
    KEYS[index] = value
KEYS = bytes(KEYS)
CODE = {
    0x100: '204c002760690088000a01d2512700e000000000616b201c0988',
    0x200: '604afc23918999430123ab401b061b0efc25db432b4019439181918912681180002801d100000000004a506b0088',
    0x280: '104a090e515c06231e3a594389180f5d',
    0x300: '0049012049690988490900d29120002f00d19220',
    0x340: '0049012648680088800a00d300267e20002f00d17f20',
}


def image(keys=KEYS, fold=True, status=0x03000724):
    data = bytearray(0x800)
    for at, code in CODE.items():
        data[at:at + len(code) // 2] = bytes.fromhex(code)
    # Synthetic compare/branch dispatcher with independently chosen events.
    def cmp(value):
        return bytes((value, 0x29))
    def branch(op):
        return bytes((0, op))
    dispatch = (bytes.fromhex('011c') + cmp(KEYS[20]) + bytes.fromhex('0048')
                + branch(0xd1) + branch(0xe0) + branch(0xdc) + cmp(0x37)
                + branch(0xd0) + branch(0xdc) + cmp(0x31) + bytes(4)
                + cmp(0x23) + branch(0xd1) + branch(0xe0) + branch(0xdc)
                + cmp(KEYS[19]) + branch(0xd1) + branch(0xe0) + cmp(0x0b)
                + branch(0xd0) + branch(0xe0) + bytes(42)
                + cmp(KEYS[23]) + branch(0xd0) + branch(0xdc) + cmp(0x50)
                + branch(0xd1) + branch(0xe0) + branch(0xdc) + cmp(0x38)
                + branch(0xd0) + cmp(0x39) + branch(0xd0) + branch(0xe0)
                + bytes(20) + cmp(KEYS[22]) + branch(0xd0) + branch(0xdc)
                + cmp(KEYS[18]) + branch(0xd0) + cmp(KEYS[21])
                + branch(0xd0) + branch(0xe0))
    dispatch = bytearray(dispatch.ljust(0x124, b'\0'))
    for offset, value in ((0xd0, 0x24), (0xee, 0x2d)):
        dispatch[offset:offset + 6] = bytes((0, 0x48, value, 0x30, 0x70, 0x47))
    for offset, value in ((0x92, 0x71), (0xd6, 0x38)):
        dispatch[offset:offset + 6] = bytes((0, 0x48, value, 0x38, 0, 0xe0))
    for offset in (0x92, 0xd0, 0xd6, 0xee):
        dispatch[offset] = (0x120 - ((offset + 4) & ~3)) // 4
    struct.pack_into('<I', dispatch, 0x120, 0x2000)
    dispatch[0x116:0x11e] = bytes.fromhex('08180004000c7047')
    def branch_to(offset, target, conditional=True):
        displacement = (target - offset - 4) >> 1
        dispatch[offset] = displacement & 0xff
        if not conditional:
            dispatch[offset + 1] = 0xe0 | (displacement >> 8 & 7)
    for offset, target, conditional in (
            (6, 0x0a, True), (8, 0xd0, False), (0x0a, 0xa4, True),
            (0x0e, 0x6e, True), (0x10, 0x56, True), (0x1a, 0x1e, True),
            (0x1c, 0xe2, False), (0x1e, 0x2e, True), (0x22, 0x26, True),
            (0x24, 0xee, False), (0x28, 0x2c, True), (0x2a, 0xd4, False),
            (0x58, 0xd6, True), (0x5a, 0x82, True), (0x5e, 0x62, True),
            (0x60, 0xfa, False), (0x62, 0x74, True), (0x66, 0x6e, True),
            (0x6a, 0x6e, True), (0x6c, 0xd4, False), (0x84, 0x92, True),
            (0x86, 0x98, True), (0x8a, 0xd6, True), (0x8e, 0x92, True),
            (0x90, 0xd4, False), (0x96, 0x116, False), (0xda, 0x116, False)):
        branch_to(offset, target, conditional)
    data[0x600:0x600 + len(dispatch)] = dispatch
    if not fold:
        data[0x30c] = 0
    # literal pools of the two pc-relative loads
    struct.pack_into('<I', data, 0x184, 0x0171B184)
    struct.pack_into('<I', data, 0x2c4, 0x400 + 0x1e)
    struct.pack_into('<I', data, 0x384, 0x0171B184)
    data[0x420:0x43a] = bytes.fromhex(
        '1748184f03683f68de19174b1d68046801e001cd01c4b442fbd3')
    struct.pack_into('<3I', data, 0x480, 0x24, 0x28, 0x20)
    data[0x400:0x41e] = keys
    struct.pack_into("<5I", data, 0x20, 0x500, 0x0171B184, 0x38, 0x0171B1BC, 4)
    ports = [0] * 14
    ports[:3] = 0x03000720, 0x03000720, 0x0300072c
    ports[4:6] = status, status
    ports[6], ports[8], ports[10] = 0x03000730, 0x03000728, 0x03000734
    ports[13] = 0x0300072c
    struct.pack_into('<14I', data, 0x500, *ports)
    return bytes(data)


def near_fold_image(**changes):
    """The build whose folder pin is bit 1 and whose table address is loaded twice."""
    data = bytearray(image(**changes))
    data[0x280:0x290] = bytes(16)
    data[0x280:0x294] = bytes.fromhex('104b090e595c06235943 0f4b1e3bc9180f5d0000'.replace(' ', ''))
    struct.pack_into('<I', data, 0x2c8, 0x400 + 0x1e)
    data[0x300:0x360] = bytes(0x60)
    data[0x300:0x30e] = bytes.fromhex('204e012170690088800800d20021')
    data[0x320:0x328] = bytes.fromhex('8f20002c00d19020')
    return data


class StatusPortRowTests(unittest.TestCase):
    def test_wiring_and_key_mapping(self):
        value, profile = status_port_row_property(image())
        self.assertTrue(value.startswith(
            'matrix-halfword-five-wires=3000720:fc:0:0:543210:68808000,'))
        owner = SimpleNamespace(matrix_input_profile=profile)
        # Digit 1, from its column * 6 + row table cell.
        self.assertEqual(_evidenced_matrix_position(owner, 11, None), (0x31, 2, 0))
        self.assertEqual(_evidenced_matrix_position(owner, 0, None), (KEYS[19], 1, 3))

    def test_mapping_follows_dispatch_events_in_reordered_table(self):
        _, profile = status_port_row_property(image(keys=KEYS[::-1]))
        self.assertEqual(profile['handset_key_events'][0], KEYS[19])
        owner = SimpleNamespace(matrix_input_profile=profile)
        self.assertEqual(_evidenced_matrix_position(owner, 0, None), (KEYS[19], 4, 1))

    def test_mapping_follows_dispatcher_compared_event(self):
        data = bytearray(image())
        data[0x620] = KEYS[24]
        _, profile = status_port_row_property(bytes(data))
        self.assertEqual(profile['handset_key_events'][0], KEYS[24])
        owner = SimpleNamespace(matrix_input_profile=profile)
        self.assertEqual(_evidenced_matrix_position(owner, 0, None), (KEYS[24], 0, 4))

    def test_dispatcher_branches_must_reach_same_conversion(self):
        data = bytearray(image())
        data[0x68a] ^= 1
        _, profile = status_port_row_property(bytes(data))
        self.assertEqual(profile['handset_key_events'], {})

    def test_unrelated_keycode_converter_is_rejected(self):
        data = bytearray(image())
        data[0x6d2] += 1
        _, profile = status_port_row_property(bytes(data))
        self.assertEqual(profile['handset_key_events'], {})

    def test_missing_dispatcher_does_not_guess_semantics(self):
        data = bytearray(image())
        data[0x600] = 0
        _, profile = status_port_row_property(bytes(data))
        self.assertEqual(profile['handset_key_events'], {})

    def test_truncated_descriptor_is_rejected(self):
        for end in range(0x500, 0x538):
            with self.subTest(end=end):
                self.assertEqual(status_port_row_property(image()[:end]), (None, None))

    def test_unrelated_descriptor_is_rejected(self):
        data = bytearray(image())
        struct.pack_into('<I', data, 0x24, 0x0171b144)
        self.assertEqual(status_port_row_property(bytes(data)), (None, None))

    def test_scatter_must_be_used_by_copy_loop(self):
        data = bytearray(image())
        struct.pack_into('<I', data, 0x488, 0x40)
        self.assertEqual(status_port_row_property(bytes(data)), (None, None))

    def test_row_scanner_must_use_same_descriptor(self):
        data = bytearray(image())
        struct.pack_into('<I', data, 0x384, 0x0171b1c0)
        self.assertEqual(status_port_row_property(bytes(data)), (None, None))

    def test_near_fold_build_puts_end_and_fold_on_one_port(self):
        value, profile = status_port_row_property(bytes(near_fold_image()))
        self.assertTrue(value.endswith(',board-status-input=3000724:82:82'))
        self.assertEqual((profile['end_status_levels'], profile['fold_mask'], profile['board_pins']),
                         ((0x02, 0x82), 0x02, (0x03000724, 0x82, 0x82)))
        for at, value in ((0x320, 0x8e), (0x30a, 0x01), (0x300, 0x21), (0x2c8, 0x40)):
            with self.subTest(at=at):
                changed = near_fold_image()
                changed[at] = value
                self.assertEqual(status_port_row_property(bytes(changed)), (None, None))

    def test_near_fold_build_names_keys_only_for_its_whole_event_set(self):
        keys = (b"0123456789*#PRTU" + bytes((9, 10, 0x83, 0x84, 0x85, 0x88, 0x89, 0x8a, 0xa1, 0xa3))).ljust(30, b'\0')
        _, profile = status_port_row_property(bytes(near_fold_image(keys=keys)))
        self.assertEqual(profile['handset_key_events'], {0: 0x09, 1: 0x54, 4: 0x83, 5: 0x0a, 6: 0x84, 9: 0x55})
        self.assertEqual((profile['register'], profile['register_width']), (0x03000720, 2))
        _, profile = status_port_row_property(bytes(near_fold_image(keys=keys.replace(b'\x0a', b'\x0b'))))
        self.assertEqual(profile['handset_key_events'], {})

    def test_truncated_literal_is_rejected(self):
        data = bytearray(image())
        data[0x280] = 0xff
        self.assertEqual(status_port_row_property(bytes(data)), (None, None))

    def test_needs_every_status_consumer_and_port(self):
        self.assertEqual(status_port_row_property(image(fold=False)), (None, None))
        self.assertEqual(status_port_row_property(image(status=0x03000728)), (None, None))


if __name__ == '__main__':
    unittest.main()
