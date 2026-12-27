"""Synthetic 5x5 scanner with an active-high power key pin and a folder pin."""
import struct
import unittest
from types import SimpleNamespace
from unittest import mock

from msm5xxx_emulator.core.board_inputs import BoardStatusInput
from msm5xxx_emulator.detection.devices.input.event_projection import _evidenced_matrix_position
from msm5xxx_emulator.detection.devices.input.power_pin_rows import power_pin_row_property
from msm5xxx_emulator.qemu.transport import TransportInput

KEYS = b"*0#\xa1\xa2789\xa3\xa4456\xa5\xa6123\xa7\xa8\xb1\xb2\xb3\xb4\xb5"
DESCRIPTOR, SOURCE, DECODE = 0x0171B184, 0x500, 0x419
POWER, LOOP, FOLD, COPY = 0x100, 0x120, 0x200, 0x440
CODE = {
    POWER: "004d68690088400a01d36f27",
    LOOP: "1022e2401206120ed24332401143a985a98d2a6a1180002801d100000000686b0088c006c00e1f2807d0",
    FOLD: "004d0120696809884909" "00d200200506" "4949 2d0e 4079 8542 36d0 474e".replace(" ", "")
          + "757100000000" "0004000c0090" "0620002d00d10820",
}


def literal(data, at, value, pool):
    data[at] = (pool - ((at + 4) & ~3)) // 4
    struct.pack_into("<I", data, pool, value)


def image(keys=KEYS, rows=(4, 3, 2, 1, 0), **ports):
    data = bytearray(0x800)
    for at, code in CODE.items():
        data[at:at + len(code) // 2] = bytes.fromhex(code)
    at = LOOP + len(CODE[LOOP]) // 2
    data[at:at + 24] = bytes.fromhex("0049085c8300181819394018075d04e001342406240e052c")
    literal(data, at, DECODE, 0x180)
    literal(data, POWER, DESCRIPTOR, 0x184)
    literal(data, FOLD, DESCRIPTOR, 0x240)
    data[DECODE - 25:DECODE] = keys
    for sense, row in zip((30, 29, 27, 23, 15), rows):
        data[DECODE + sense] = row
    data[COPY:COPY + 26] = bytes.fromhex("1748184f03683f68de19174b1d68046801e001cd01c4b442fbd3")
    struct.pack_into("<3I", data, COPY + 0x60, 0x24, 0x28, 0x20)
    struct.pack_into("<3I", data, 0x20, SOURCE, DESCRIPTOR, 0x38)
    pins = {4: 0x03000720, 0x14: 0x03000724, 0x20: 0x03000728, 0x34: 0x0300072C}
    pins.update({int(offset[1:], 16): port for offset, port in ports.items()})
    for offset, port in pins.items():
        struct.pack_into("<I", data, SOURCE + offset, port)
    return data


class PowerPinRowTests(unittest.TestCase):
    def test_wiring_pins_and_key_cells(self):
        value, profile = power_pin_row_property(bytes(image()))
        self.assertEqual(value, "matrix-halfword-five-wires=3000728:1f:0:0:1234:68808000,"
                                "board-status-input=3000725:1:0,board-status-input-peer=3000720:10:10")
        owner = SimpleNamespace(matrix_input_profile=profile)
        # Digit 1 is table row 3, line 0; sense bit 1 reads as table row 3.
        self.assertEqual(_evidenced_matrix_position(owner, 11, None), (0x31, 0, 1))
        _, swapped = power_pin_row_property(bytes(image(rows=(0, 1, 2, 3, 4))))
        self.assertEqual(_evidenced_matrix_position(SimpleNamespace(matrix_input_profile=swapped), 11, None), (0x31, 0, 3))

    def test_function_keys_are_named_only_for_the_whole_table(self):
        whole = b"*0#\x87\x0c789\x09\x55456\x0d\x54123\x86\x83\x50\x52\x0a\x85\x84"
        _, profile = power_pin_row_property(bytes(image(keys=whole)))
        owner = SimpleNamespace(matrix_input_profile=profile)
        self.assertEqual(_evidenced_matrix_position(owner, 0, None), (0x09, 3, 3))
        self.assertEqual(_evidenced_matrix_position(owner, 5, None), (0x0D, 3, 2))
        for keys in (KEYS, whole.replace(b"\x0c", b"\x0d")):
            _, profile = power_pin_row_property(bytes(image(keys=keys)))
            self.assertEqual(profile["handset_key_events"], {})

    def test_every_code_byte_and_link_is_required(self):
        for at in (POWER + 2, POWER + 6, LOOP, LOOP + 2, LOOP + 14, LOOP + 34, LOOP + 44, LOOP + 50, FOLD + 8, FOLD + 28, FOLD + 38,
                   COPY + 4):
            with self.subTest(at=hex(at)):
                data = image()
                data[at] ^= 1
                self.assertEqual(power_pin_row_property(bytes(data)), (None, None))
        for offset in ("p4", "p14", "p20", "p34"):
            with self.subTest(offset=offset):
                self.assertEqual(power_pin_row_property(bytes(image(**{offset: 0x03000730}))), (None, None))
        self.assertEqual(power_pin_row_property(bytes(image(rows=(4, 3, 2, 1, 1)))), (None, None))

    def test_folder_must_use_the_same_descriptor(self):
        data = image()
        struct.pack_into("<I", data, 0x240, DESCRIPTOR + 4)
        self.assertEqual(power_pin_row_property(bytes(data)), (None, None))

    def test_duplicate_scanner_is_rejected(self):
        data = image()
        data[0x600:0x642] = data[LOOP:LOOP + 0x42]
        self.assertEqual(power_pin_row_property(bytes(data)), (None, None))

    def test_truncated_images_are_rejected(self):
        data = bytes(image())
        for end in (0, 1, POWER + 5, LOOP + 40, FOLD + 20, DECODE + 10, COPY + 10, SOURCE + 0x20, SOURCE + 0x37):
            with self.subTest(end=end):
                self.assertEqual(power_pin_row_property(data[:end]), (None, None))
        data = image()
        struct.pack_into("<I", data, 0x180, len(data) - 31)
        self.assertEqual(power_pin_row_property(bytes(data)), (None, None))

    def test_end_key_follows_its_pressed_level(self):
        for levels, expected in (((1, 0), (1, 0)), ((0x10, 0x90), (0x10, 0x90))):
            owner = TransportInput()
            owner.matrix_input_profile = {"end_status_levels": levels}
            owner.board_status_snapshot = {"level": levels[1]}
            sent = []
            with mock.patch.object(owner, "_set_board_input_level", side_effect=lambda level: sent.append(level) or True):
                self.assertTrue(owner.set_key(7, True))
                self.assertTrue(owner.set_key(7, False))
            self.assertEqual(tuple(sent), expected)

    def test_power_pin_is_the_first_board_input_beside_the_folder(self):
        owner = TransportInput()
        _, owner.matrix_input_profile = power_pin_row_property(bytes(image()))
        owner.config = SimpleNamespace(board_status_input=BoardStatusInput(*owner.matrix_input_profile["board_pins"]))
        self.assertEqual(owner._board_input_profile(), BoardStatusInput(0x03000725, 1, 0))
        self.assertEqual(owner._board_peer_profile(), BoardStatusInput(0x03000720, 0x10, 0x10))


if __name__ == "__main__":
    unittest.main()
