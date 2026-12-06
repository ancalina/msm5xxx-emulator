import threading
import struct

from corpus import firmware_path
from msm5xxx_emulator.detection.devices.sbi.battery import find_battery_profile
from msm5xxx_emulator.detection.contracts import loaded_source_matches, _normalized_thumb_sha256
from msm5xxx_emulator.detection.devices.sbi.battery_cached import _BODIES
import unittest
from unittest.mock import Mock

from msm5xxx_emulator.detection.devices.sbi.battery import cached_raw_for_level
from msm5xxx_emulator.qemu.network_control import MachineMonitor
from msm5xxx_emulator.qemu.transport import Transport


class CachedBatteryTests(unittest.TestCase):
    def test_live_table_inverse_flags_pending_and_exact_default(self):
        table = (183, 182, 179, 179, 167, 185, 182, 179, 179, 167,
                 182, 179, 174, 174, 167, 181, 179, 176, 176, 162,
                 177, 175, 169, 169, 162, 166, 164, 163, 163, 162)
        profile = dict(bus='a00', selector=0, table=0x100, band_cuts=(217, 207))
        keys = ('ready', 'kind', 'channel', 'mode', 'load', 'activity', 'activity_mode',
                'activity_state', 'increment_blocked', 'increment_flags')
        profile.update((key, 0x200 + i * 2) for i, key in enumerate(keys))
        memory = dict(enumerate(table, 0x100))
        memory.update((profile[key], value) for key, value in zip(keys, (1, 0, 0, 4, 194, 0, 0, 0, 0, 0)))
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        def read(name, args):
            self.assertEqual(name, 'human-monitor-command')
            command = args['command-line']
            address = int(command.split()[-1], 16)
            return f'{address:x}: 0x{memory[address]:0{4 if "/1h" in command else 2}x}'
        monitor._command = Mock(side_effect=read)
        self.assertEqual([cached_raw_for_level(n, *monitor.battery_curve(profile)[:-1])
                          for n in (-1, 0, 50, 100)], [194, 178, 181, 183])
        # Every row, band boundary, source of activity and optional +1 bias.
        for load in (0, 206, 207, 216, 217, 255):
            for activity in ((0, 0, 0), (1, 0, 0), (0, 2, 0), (0, 0, 255)):
                for blocked, flags in ((0, 0), (0, 2), (1, 2)):
                    for key, value in zip(('load', 'activity', 'activity_mode', 'activity_state',
                                            'increment_blocked', 'increment_flags'),
                                           (load, *activity, blocked, flags)):
                        memory[profile[key]] = value
                    curve = monitor.battery_curve(profile)
                    row = (5 if any(activity) else 2) - (0 if load >= 217 else 1 if load >= 207 else 2)
                    selected = table[row * 5:row * 5 + 5]
                    for level in (0, 50, 100):
                        raw = cached_raw_for_level(level, *curve[:-1])
                        sample = raw + int(not blocked and bool(flags & 2))
                        column = next((i for i, cut in enumerate(selected) if sample >= cut - 1), 4)
                        self.assertEqual(sample + table[column] - selected[column],
                                         178 + (5 * level + 50) // 100)
        # Original active-row ROM cannot produce quantity179: nearest is178.
        self.assertEqual(cached_raw_for_level(10, table, 1, 217, 1, 0, 0, 0, 0, (217, 207)), 162)
        transport = object.__new__(Transport)
        transport._battery_lock = threading.Lock()
        transport._battery_profile = profile
        transport._battery_level, transport._battery_raw = -1, 194
        transport._battery_default_raw = 194
        transport._battery_pending, transport._battery_error = False, ''
        transport._network_monitor = Mock()
        transport._network_monitor.battery_curve.side_effect = lambda _: monitor.battery_curve(profile)
        self.assertFalse(transport.set_battery_level(50)['pending'])
        transport._network_monitor.set_battery_input.assert_called_with(0x40, transport.battery_state()['raw'], bus='a00')
        memory[profile['ready']] = 0
        transport._apply_battery()
        self.assertTrue(transport.battery_state()['pending'])
        self.assertEqual(transport._network_monitor.set_battery_input.call_count, 1)
        self.assertEqual(transport.set_battery_level(-1)['raw'], 194)
        transport._network_monitor.set_battery_input.assert_called_with(0, None, bus='a00')
        memory[profile['ready']] = 1
        memory[profile['channel']] = 255
        with self.assertRaisesRegex(ValueError, 'channel is not ready'):
            monitor.battery_curve(profile)
        monitor._command.return_value = 'bad reply'
        monitor._command.side_effect = None
        with self.assertRaisesRegex(RuntimeError, 'read failed'):
            monitor.battery_curve(profile)

    def test_cached_profile_closes_adc_filter_policy_and_ram_operands(self):
        paths = (
            ('incoming-msm5xxx-selected', 'bulk-msm5xxx-candidates', 'unpacked',
             'SCP-5400_1.033SP_JTAG', 'SCP-5400_1.033SP_JTAG.bin'),
            ('incoming-msm5xxx-all-manufacturers-20260726', 'Sanyo', 'SCP-5400',
             'SCP-5400_1.034SP_Memory', 'SCP-5400_1.034SP_Memory.bin'))
        witnessed = {role: set() for role in _BODIES}
        for parts in paths:
            image = firmware_path(*parts).read_bytes()
            profile = find_battery_profile(image, 0x14000000, 0x800000)
            self.assertEqual((profile['bus'], profile['table'], profile['band_cuts']),
                             ('a00', 0x14197294, (217, 207)))
            self.assertTrue(loaded_source_matches(profile, image, image))
            for role, (size, shapes) in _BODIES.items():
                for start, end in profile['code_intervals']:
                    if end - start == size and (shape := _normalized_thumb_sha256(image, start, size)) in shapes:
                        witnessed[role].add(shape)
            self.assertIsNone(find_battery_profile(image, 0x1000000, 0x800000))
            for address in (0xd1e5a, 0x1905fe, 0x19083e, 0x25fcc0, 0x1698c, 0xd36c2, 0x5eb0e6):
                changed = bytearray(image)
                changed[address] ^= 1
                self.assertIsNone(find_battery_profile(bytes(changed), 0x14000000, 0x800000))
            # A relocated call must still bind the actual converter, not just a matching body.
            changed = bytearray(image)
            pc, target = 0x1698c + 50, 0xd36c4
            delta = target - pc - 4
            struct.pack_into('<HH', changed, pc, 0xf000 | (delta >> 12 & 0x7ff), 0xf800 | (delta >> 1 & 0x7ff))
            self.assertIsNone(find_battery_profile(bytes(changed), 0x14000000, 0x800000))
            for start, _ in (*profile['code_intervals'], *profile['literal_intervals']):
                changed = bytearray(image)
                changed[start] ^= 1
                self.assertFalse(loaded_source_matches(profile, image, bytes(changed)))
        for role, (_, shapes) in _BODIES.items():
            self.assertEqual(witnessed[role], set(shapes), role)
