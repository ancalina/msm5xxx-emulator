"""Synthetic charger classifier and battery average behind the mux ADC reader."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.core.board_inputs import board_properties
from msm5xxx_emulator.detection.devices.sbi.projection import adc_properties
from msm5xxx_emulator.detection.devices.sbi.charger_sense import find_charger_sense
from test_mux_battery import call, image as battery_image

GATE = 0x200


def image(charger=4, battery=2, limit=0x62, gate=GATE):
    data = bytearray(battery_image()) + bytes(0x200)
    data[0x308] = 0x70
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
        pin, mux = find_charger_sense(image())
        self.assertEqual(board_properties([pin]),
                         ['dc0-board-adc-mux=115', 'dc0-board-adc-value=49'])
        self.assertEqual(mux, 0x13)
        self.assertEqual(find_charger_sense(image(limit=0x40))[0].default, 0x20)

    def test_rejects_alias_stale_table_and_unlinked_average(self):
        for at, change in ((0x308, b'\x10'), (0x334, bytes(4)),
                           (0x21c, bytes(4)), (0x4a4, call(0x4a4, 0x100))):
            with self.subTest(at=at):
                data = bytearray(image())
                data[at:at + len(change)] = change
                self.assertIsNone(find_charger_sense(bytes(data)))
        self.assertIsNone(find_charger_sense(image(limit=0xf6)))
        self.assertIsNone(find_charger_sense(image(charger=8)))

    def test_repeated_tables_must_agree_on_the_charger_beyond_row_four(self):
        data = image()
        copy = bytearray(data[0x300:0x350])
        self.assertEqual(find_charger_sense(data + copy), find_charger_sense(data))
        copy[8] = 0x20
        self.assertIsNone(find_charger_sense(data + copy))

    def test_needs_distinct_channels_behind_the_same_gate(self):
        self.assertIsNone(find_charger_sense(image(charger=2)))
        self.assertIsNone(find_charger_sense(image(gate=0x210)))
        self.assertIsNone(find_charger_sense(battery_image()))
        self.assertIsNone(find_charger_sense(image()[:0x490]))

    def test_configured_adc_input_is_kept(self):
        config = SimpleNamespace(board_adc_value=0xc2, dc0_board_adc_profile=None)
        self.assertEqual(adc_properties(config, image()),
                         'board-adc-value=194,dc0-board-adc-mux=115,dc0-board-adc-value=49,dc0-battery-mux=19')
        config.board_adc_value = 0x80
        self.assertEqual(adc_properties(config, image()), 'board-adc-value=128,dc0-board-adc-value=128')

    def test_calibrated_channel_follows_live_input_instead_of_fixed_full(self):
        config = SimpleNamespace(board_adc_value=0xc2, dc0_board_adc_profile=None)
        self.assertEqual(adc_properties(config, battery_image()),
                         'board-adc-value=194,dc0-board-adc-value=194,dc0-battery-mux=19')
        config.dc0_board_adc_profile = dict(accepted=True, response_raw=255)
        self.assertEqual(adc_properties(config, battery_image()),
                         'board-adc-value=194,dc0-board-adc-value=255,dc0-board-adc-mux=19')


if __name__ == '__main__':
    unittest.main()
