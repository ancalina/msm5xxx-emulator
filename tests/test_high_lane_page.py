"""Outside page panel behind the upper half of a halfword bus."""
import unittest

from msm5xxx_emulator.detection.devices.display.high_lane_page import find_high_lane_page
from msm5xxx_emulator.devices.display.high_lane_page import HighLanePage
from thumb_image import ThumbImage

PORT, PORTS = 0x02400000, 0x01000100
START, CLEAR, SELECT, DATA, COMMAND = 0x100, 0x180, 0x200, 0x280, 0x300
BL = '00000000'


def fixture(*, port=PORT, columns=84, last_page=5, data_ports=PORTS + 8, command_ports=PORTS, clear=CLEAR):
    image = ThumbImage(0x400)
    image.code(START, f'0048004900b5086002304860062000 4a0021115401301828fbd3{BL}{BL}'.replace(' ', ''))
    image.literal(START, START + 0x40, port)
    image.literal(START + 2, START + 0x44, PORTS)
    image.call(START + 0x1A, 0x3F0)
    image.call(START + 0x1E, clear)
    image.code(CLEAR, f'b0b500242106090e0d1c0020{BL}00270022291c3806000e{BL}0137{columns:02x}2ff6d30134062cecd3')
    image.call(CLEAR + 0x0C, SELECT)
    image.call(CLEAR + 0x1A, DATA)
    image.code(SELECT, f'90b5071c{last_page:02x}20441af0203840000910210843021c1f210320{BL}3a07120f0f210420{BL}'
               '2007000fb0210843021cbf210220')
    image.call(SELECT + 0x18, COMMAND)
    image.call(SELECT + 0x24, COMMAND)
    image.code(DATA, '5423594300 4bc9180a541002ff231b020049184008394968 08807047'.replace(' ', ''))
    image.literal(DATA + 4, DATA + 0x40, PORTS + 0x20)
    image.literal(DATA + 0x10, DATA + 0x44, data_ports)
    image.code(COMMAND, '0902004aff231b02126819401180')
    image.literal(COMMAND + 2, COMMAND + 0x40, command_ports)
    return bytes(image)


class HighLanePageTests(unittest.TestCase):
    def test_port_and_size_come_from_the_driver(self):
        self.assertEqual(find_high_lane_page(fixture()), (PORT, 84, 6))

    def test_open_evidence_is_rejected(self):
        for changes in ({'port': 0x03000000}, {'port': PORT + 2}, {'columns': 83}, {'last_page': 4},
                        {'data_ports': PORTS + 4}, {'command_ports': PORTS + 4}, {'clear': CLEAR + 2}):
            with self.subTest(changes):
                self.assertIsNone(find_high_lane_page(fixture(**changes)))
        self.assertIsNone(find_high_lane_page(fixture() + fixture()))
        for size in (0, START + 0x20, CLEAR + 0x20, SELECT + 0x30, DATA + 0x10, COMMAND + 8):
            self.assertIsNone(find_high_lane_page(fixture()[:size]))
        self.assertIsNone(find_high_lane_page(None))

    def test_a_full_row_is_shown_without_another_command(self):
        panel = HighLanePage(PORT, 4, 2)
        self.assertTrue(panel.owns(PORT + 2))
        for command in (0xB1, 0x10, 0x02, 0x81, 0xB0, 0xAF):  # B0 is the contrast value
            panel.write(PORT, 2, command << 8)
        self.assertTrue(panel.enabled)
        panel.write(PORT + 2, 2, 0x0100)
        self.assertFalse(panel.committed)
        panel.write(PORT + 2, 1, 0xFF)  # byte access does not reach the panel
        panel.write(PORT + 2, 2, 0x8000)
        self.assertTrue(panel.committed)
        dark = [at // 3 for at in range(0, len(panel.frame), 3) if not panel.frame[at]]
        self.assertEqual(dark, [3, 7 * 4 + 2])  # page 1 is the upper half, bit 0 its lowest line
        panel.write(PORT + 2, 2, 0xFF00)
        panel.flush()
        self.assertEqual(panel.sequence, 1)


if __name__ == '__main__':
    unittest.main()
