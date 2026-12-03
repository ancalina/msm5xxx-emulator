import threading
import unittest
from unittest.mock import Mock

from corpus import snippet
from msm5xxx_emulator.detection.devices.sbi.battery import find_battery_profile, raw_for_level, validate_level
from msm5xxx_emulator.detection.contracts import loaded_source_matches
from msm5xxx_emulator.qemu.transport import Transport


class BatteryTests(unittest.TestCase):
    def test_firmware_curve_default_endpoints_and_validation(self):
        self.assertEqual([raw_for_level(n, 174, 190, 200, 13) for n in (-1, 0, 50, 100)],
                         [194, 173, 194, 214])
        self.assertEqual(raw_for_level(100, 174, 192, 202, 7), 210)
        for value in (True, None, 1.5, -2, 101):
            with self.assertRaises(ValueError):
                validate_level(value)
        for curve in ((0, 0, 0, 0), (174, 170, 200, 13), (174, 190, 250, 13)):
            with self.assertRaisesRegex(ValueError, 'not ready'):
                raw_for_level(50, *curve)

    def test_source_signature_binds_literals_and_rejects_mutated_policy(self):
        image = bytearray(0x200000)
        image[0x10050:0x100e8] = snippet('test_battery', 'reader')
        image[0x10a550:0x10a638] = snippet('test_battery', 'bars')
        profile = find_battery_profile(bytes(image), 0x1000000, 0x800000)
        self.assertEqual({key: profile[key] for key in ('entry', 'empty', 'bar1', 'bar2', 'margin')},
                         dict(entry=0x10a550, empty=0x11f50f2, bar1=0x11872f7, bar2=0x11872f8, margin=13))
        relocated = bytearray(image)
        relocated[0x10a556] ^= 1
        self.assertFalse(loaded_source_matches(profile, bytes(image), bytes(relocated)))
        self.assertIsNone(find_battery_profile(bytes(image), 0x14000000, 0x800000))
        image[0x10a566] ^= 1
        self.assertIsNone(find_battery_profile(bytes(image), 0x1000000, 0x800000))

    def test_live_update_waits_for_calibration_and_restores_exact_default(self):
        transport = object.__new__(Transport)
        transport._battery_lock = threading.Lock()
        transport._battery_profile = {'empty': 1, 'bar1': 2, 'bar2': 3, 'margin': 13}
        transport._battery_level, transport._battery_raw = -1, 194
        transport._battery_default_raw = 194
        transport._battery_pending, transport._battery_error = False, ''
        transport._network_monitor = Mock()
        transport._network_monitor.battery_curve.side_effect = [(0, 0, 0), (174, 190, 200)]
        self.assertTrue(transport.set_battery_level(100)['pending'])
        transport._network_monitor.set_adc.assert_not_called()
        transport._apply_battery()
        self.assertEqual(transport.battery_state()['raw'], 214)
        self.assertFalse(transport.battery_state()['pending'])
        transport.set_battery_level(-1)
        transport._network_monitor.set_adc.assert_called_with('board-adc-value', 194)
        transport._network_monitor.set_adc.side_effect = RuntimeError('native failure')
        self.assertEqual(transport.set_battery_level(-1)['error'], 'native failure')
        self.assertEqual(transport.battery_state()['raw'], 194)
        transport._network_monitor.set_adc.side_effect = None
        transport._battery_default_raw = 220
        transport.set_battery_level(-1)
        transport._network_monitor.set_adc.assert_called_with('board-adc-value', 220)
