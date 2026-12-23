"""Synthetic charger classifier and battery average behind the mux ADC reader."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.sbi.block import machine_properties
from msm5xxx_emulator.detection.devices.sbi.charger_sense import find_charger_sense
from test_mux_battery import call, image as battery_image

GATE = 0x200


def image(charger=4, battery=2, limit=0x62, gate=GATE):
    data = bytearray(battery_image()) + bytes(0x200)
    data[0x100] = 0xff  # this reader also saves its argument registers
    data[0x240:0x260] = bytes(0x20)  # no twice-checked channel
    at = 0x400
    data[at:at + 2] = bytes.fromhex('00b5')
    for index in range(4):
        site = at + 2 + 6 * index
        data[site:site + 6] = bytes((charger, 0x20)) + call(site + 2, gate)
    data[at + 26:at + 48] = bytes.fromhex('f62802dd022008bc1847') + bytes((limit,)) + bytes.fromhex('2801dd0120f9e70320f7e7')
    at = 0x480
    data[at:at + 10] = bytes.fromhex('f8b50820009000250024')
    for site in (at + 10, at + 16, at + 22, at + 34):
        data[site:site + 6] = bytes((battery, 0x20)) + call(site + 2, GATE)
    data[at + 28:at + 34] = bytes.fromhex('002600270ee0')
    data[at + 40:at + 42] = bytes.fromhex('002f')
    return bytes(data)


class ChargerSenseTests(unittest.TestCase):
    def test_value_comes_from_the_limit_and_mux_from_the_table(self):
        self.assertEqual(find_charger_sense(image()), (0x31, 0x13))
        self.assertEqual(find_charger_sense(image(limit=0x40)), (0x20, 0x13))

    def test_needs_distinct_channels_behind_the_same_gate(self):
        self.assertIsNone(find_charger_sense(image(charger=2)))
        self.assertIsNone(find_charger_sense(image(gate=0x210)))
        self.assertIsNone(find_charger_sense(battery_image()))
        self.assertIsNone(find_charger_sense(image()[:0x490]))

    def test_configured_adc_input_is_kept(self):
        config = SimpleNamespace(board_adc_value=0xc2)
        self.assertEqual(machine_properties(image(), config),
                         ['dc0-board-adc-value=49', 'dc0-battery-mux=19'])
        self.assertEqual(machine_properties(image(), SimpleNamespace(board_adc_value=0x80)), [])


if __name__ == '__main__':
    unittest.main()
