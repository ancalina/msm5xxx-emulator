"""Synthetic slide-phone keypad scan, its board pins and its host keys."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.devices.input import event_projection, halfword_jump_rows
from msm5xxx_emulator.detection.devices.input.descriptor import DESCRIPTOR_MMIO_ROLES
from msm5xxx_emulator.detection.devices.input.transport_projection import matrix_input_command, sideband_input_command
from msm5xxx_emulator.qemu.transport import TransportInput
from test_external_devices import ldr_literal, put16, put32

DESCRIPTOR = 0x01000100
SCAN, TABLE, SOURCE, RECORD = 0x2000, 0x3000, 0x4000, 0x5000
SCAN_CODE = bytearray.fromhex(
    "004d0027686b0088400901d2512700e000000000686b00880007000f0f28000000000000000000000000000000000000000000241f26052c00da00000000"
    "a98d490949010122a2401206120ed24332401143a985a98d2a6a1180002801d10000000000000000a98920221143a981a9892a681180002800d100e000000000"
    "a98d3143a985a98d2a6a1180002801d10000000000000000a98920239943a981a9892a681180002801d100000000"
    "686b00880007000f0f2800d000490623085c183958434018075d00e001342406240e062c00db")
CHARGER = bytes.fromhex("0049012049680988090900d30020000000000000000000d08620002d00d18720")
HEADSET = bytes.fromhex("0048012140680088400800d300210000000000000000000000d0000000000000000000008220002d00d18320")
SLIDE = bytes.fromhex("004e012170680a1c0588ab0800d200221506")
SLIDE_POST = bytes.fromhex("854200d0f57100000000000000000620002d00d10820")
# four sense rows of six lines
CODES = bytes.fromhex("5f8c54558d09" "50313437 2a5d" "52323538 305e" "60333639 230a")
ROW_OF = bytes((0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 2, 0, 1, 0, 4))
CHARGER_AT, HEADSET_AT, SLIDE_AT, POST_AT = 0x2140, 0x2180, 0x21C0, 0x2200


def fixture(*, codes=CODES, row_of=ROW_OF, line=0x20, slide_shift=0x08AB, slide_descriptor=DESCRIPTOR, port=halfword_jump_rows._SLIDE_PORT):
    image = bytearray(0x8000)
    scan = bytearray(SCAN_CODE)
    lookup = scan.index(bytes.fromhex("00490623"))
    for at in (scan.index(b"\x20\x22\x11\x43"), scan.index(b"\x20\x23\x99\x43")):
        scan[at] = line
    pieces = ((SCAN, scan), (CHARGER_AT, CHARGER), (HEADSET_AT, HEADSET), (SLIDE_AT, SLIDE), (POST_AT, SLIDE_POST),
              (TABLE, codes), (TABLE + 24, row_of))
    for at, code in pieces:
        image[at:at + len(code)] = code
    put16(image, SLIDE_AT + 10, slide_shift)
    for slot, (at, register, value) in enumerate((
            (SCAN, 5, DESCRIPTOR), (SCAN + lookup, 1, TABLE + 24), (CHARGER_AT, 1, DESCRIPTOR),
            (HEADSET_AT, 0, DESCRIPTOR), (SLIDE_AT, 6, slide_descriptor))):
        put16(image, at, ldr_literal(register, at, 0x2280 + 4 * slot))
        put32(image, 0x2280 + 4 * slot, value)
    put32(image, RECORD, SOURCE, 0x01000000, 0x200, 0x01000200, 0x1000)
    for offset, address in {4: port, **DESCRIPTOR_MMIO_ROLES}.items():
        put32(image, SOURCE + 0x100 + offset, address)
    return bytes(image)


class SlideKeypadTests(unittest.TestCase):
    @staticmethod
    def detect(image):
        return halfword_jump_rows._fixed_offset_six_row_property(
            image, SimpleNamespace(board_status_input=None))

    def host(self, image):
        return SimpleNamespace(matrix_input_profile=self.detect(image)[1], matrix_input_sideband_producer=None)

    def test_property_and_keys(self):
        value, _ = self.detect(fixture())
        self.assertEqual(value, "matrix-halfword-wires=3000728:1f:3000720:20:543210:6880,matrix-contact-input=300072c:10:10,"
                                "board-status-input=3000720:b:b")
        host = self.host(fixture())
        def packet(bit):
            return tuple(matrix_input_command(host.matrix_input_profile, event_projection._matrix_input_position(host, bit, None), True)[1:])
        self.assertEqual([packet(bit) for bit in (11, 21, 22)], [(1, 1, 13), (1, 4, 11), (1, 4, 7)])   # 1, 0, #
        self.assertEqual([packet(bit) for bit in (0, 5, 1, 9)], [(1, 5, 14), (1, 5, 7), (1, 5, 13), (1, 5, 11)])
        self.assertEqual([packet(bit) for bit in (4, 6, 3, 2)], [(1, 0, 14), (1, 0, 7), (1, 0, 13), (1, 0, 11)])
        end = event_projection._sideband_input_producer(host, 7, None)
        self.assertEqual(tuple(sideband_input_command(end, True)[1:]), (1, 0xFF, 0x10))
        self.assertIsNone(event_projection._sideband_input_producer(host, 2, None))

    def test_pins_and_codes_come_from_the_code(self):
        value, profile = self.detect(fixture(line=0x80, slide_shift=0x09EB))
        self.assertIn("3000720:80:", value)
        self.assertTrue(value.endswith("board-status-input=3000720:49:49"))
        self.assertEqual(profile["fold_mask"], 0x40)
        host = self.host(fixture(codes=CODES.replace(b"\x5d", b"\x5c")))
        self.assertEqual(host.matrix_input_profile["handset_key_events"], {})
        self.assertIsNone(event_projection._matrix_input_position(host, 1, None))
        self.assertIsNotNone(event_projection._matrix_input_position(host, 11, None))

    def test_rejects_open_evidence(self):
        for image in (fixture(codes=b"\x32" + CODES[1:]), fixture(row_of=bytes(16)), fixture(line=0x60), fixture(slide_shift=0x092B), fixture(line=0x08),
                      fixture(slide_shift=0x1088), fixture(slide_descriptor=DESCRIPTOR + 4), fixture(port=0x03000724),
                      fixture()[:SCAN + 0x90], fixture()[:SOURCE], bytes(0x8000), b""):
            self.assertEqual(self.detect(image), (None, None))
        twice = bytearray(fixture())
        twice[0x6000:0x6000 + len(SCAN_CODE)] = SCAN_CODE
        self.assertIsNone(halfword_jump_rows._fixed_offset_six_row_profile(bytes(twice)))

    def test_slide_moves_only_its_own_pin(self):
        levels = []
        class Host(TransportInput):
            config = SimpleNamespace(board_status_input=BoardStatusInput(halfword_jump_rows._SLIDE_PORT, 0x0B, 0x0B))
            matrix_input_profile = {"fold_mask": 2}
            board_status_snapshot = {"level": 0x0B}
            def _set_board_input_level(self, level, endpoint=0):
                levels.append(level)
                return True
        host = Host()
        self.assertTrue(host.can_set_fold() and host.set_fold(False) and host.set_fold(True))
        self.assertEqual(levels, [0x09, 0x0B])
        host.matrix_input_profile = {}
        self.assertFalse(host.can_set_fold())


if __name__ == "__main__":
    unittest.main()
