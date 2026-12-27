import json
import threading
import unittest
from unittest.mock import Mock, patch

from msm5xxx_emulator.qemu.network_control import MachineMonitor, replace_sync_time
from msm5xxx_emulator.qemu.virtual_cell import host_sync_message_hex, _crc30


class NetworkTimeControlTests(unittest.TestCase):
    def test_peer_readback_is_validated(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        monitor._command = Mock(return_value='3000728:2:2')
        self.assertEqual(monitor.board_status_peer(), (0x03000728, 2, 2))
        monitor._command.return_value = '3000728:2:4'
        with self.assertRaisesRegex(RuntimeError, 'invalid peer input'):
            monitor.board_status_peer()

    def test_virtual_clock_readback(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        monitor._command = Mock(return_value='123456789')
        self.assertEqual(monitor.virtual_time_ns(), 123456789)
        monitor._command.assert_called_once_with(
            'qom-get', {'path': '/machine', 'property': 'virtual-time-ns'})
        for invalid in (None, -1, '-1', '', '1.0', '１２'):
            monitor._command = Mock(return_value=invalid)
            with self.assertRaises(RuntimeError):
                monitor.virtual_time_ns()

    def test_virtual_pause_waits_for_stop_event(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        monitor.events = []
        process = Mock()
        process.poll.return_value = None
        def command(name, args=None):
            if name == 'query-status':
                monitor.events.append('STOP')
                return {'running': False}
            return {}
        monitor._command = Mock(side_effect=command)
        monitor.arm_virtual_pause(123)
        monitor.wait_virtual_pause(process)
        self.assertEqual(monitor.events, [])
        with self.assertRaises(ValueError):
            monitor.arm_virtual_pause(True)

    def test_explicit_timezone_survives_clock_refresh(self):
        message = replace_sync_time(host_sync_message_hex(1037837100), 1700000000, -16)
        value = int(message, 16)
        self.assertEqual((value >> (208 - 158 - 6)) & 63, 48)
        self.assertEqual((value >> (208 - 164 - 1)) & 1, 0)
        self.assertEqual(value & ((1 << 30) - 1), _crc30(value >> 30, 178))

    def test_flag_curve_reads_source_bias_and_rejects_unreachable_margin(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        profile = dict(empty=0x100, bar1=0x101, bar2=0x102,
                       source_bias=(0x200, 0x201, 0x202, 0x203, 0x204, 0x206), margin_address=0x208)
        memory = {0x100: 164, 0x101: 178, 0x102: 187, 0x200: 0, 0x201: 0,
                  0x202: 0, 0x203: 0, 0x204: 0, 0x206: 0, 0x208: 8}
        def read(name, args):
            self.assertEqual(name, 'human-monitor-command')
            command = args['command-line']
            address = int(command.split()[-1], 16)
            width = 4 if '/1h' in command else 2
            return f'{address:x}: 0x{memory[address]:0{width}x}'
        monitor._command = Mock(side_effect=read)
        self.assertEqual(monitor.battery_curve(profile), (164, 178, 187, 8))
        memory.update({0x200: 2, 0x201: 255, 0x202: 255, 0x204: 255, 0x206: 96, 0x208: 13})
        self.assertEqual(monitor.battery_curve(profile), (151, 165, 174, 13))
        memory.update({0x200: 0, 0x201: 0, 0x204: 0})
        for value, correction in ((85, 0), (86, 2), (95, 2), (96, 4)):
            memory[0x206] = value
            self.assertEqual(monitor.battery_curve(profile), (164 - correction, 178 - correction, 187 - correction, 13))
        memory.update({0x201: 1, 0x202: 0, 0x208: 8})
        self.assertEqual(monitor.battery_curve(profile), (160, 174, 183, 8))
        memory[0x203] = 1
        self.assertEqual(monitor.battery_curve(profile), (164, 178, 187, 8))
        memory[0x208] = 0
        self.assertEqual(monitor.battery_curve(profile), (0, 0, 0, 0))
        memory.update({0x102: 250, 0x200: 1, 0x201: 1, 0x202: 1, 0x203: 0,
                       0x204: 1, 0x206: 96, 0x208: 13})
        self.assertEqual(monitor.battery_curve(profile), (0, 0, 0, 0))
        for malformed in (None, (), (0,) * 5):
            with self.assertRaisesRegex(ValueError, 'source bias'):
                monitor.battery_curve(dict(profile, source_bias=malformed))
        monitor._command = Mock(return_value='100: 0xa4')
        with self.assertRaisesRegex(RuntimeError, 'read failed'):
            monitor.battery_curve(profile)

    def test_a00_monitor_reads_physical_descriptor_and_isolates_bus(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        monitor._command = Mock(side_effect=[{}, 'a00:42:ad'])
        monitor.set_battery_input(0x42, 173, bus='a00')
        for selector in (True, -1, 0x41, 0x80):
            with self.assertRaises(ValueError):
                monitor.set_battery_input(selector, 173, bus='a00')
        monitor._command = Mock(side_effect=[{}, ''])
        monitor.set_battery_input(0, None, bus='a00')
        profile = dict(bus='a00', minimum=0x14000000, span=0x14000002,
                       kind=0x14000100, channel=0x14000101, mode=0x14000103)
        values = {'minimum': '0000', 'span': '00ff', 'kind': '00', 'channel': '01', 'mode': '04'}
        def read(name, args):
            self.assertEqual(name, 'human-monitor-command')
            address = int(args['command-line'].split()[-1], 16)
            key = next(key for key in values if profile[key] == address)
            return f'{address:016x}: 0x{values[key]}'
        monitor._command = Mock(side_effect=read)
        self.assertEqual(monitor.battery_curve(profile), (0, 255, 0x42))
        values['kind'] = '02'
        self.assertEqual(monitor.battery_curve(profile), (0, 0, 0))
        values['kind'], values['channel'] = '00', 'ff'
        self.assertEqual(monitor.battery_curve(profile), (0, 0, 0))

    def test_dc0_monitor_calibration_and_typed_native_readback(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        monitor._command = Mock(side_effect=[{}, 255])
        monitor.set_battery_input(2, 255, bus='dc0')
        self.assertEqual(monitor._command.call_args.args,
                         ('qom-get', dict(path='/machine', property='dc0-board-adc-value')))
        monitor._command = Mock(side_effect=[{}, True])
        with self.assertRaisesRegex(RuntimeError, 'readback mismatch'):
            monitor.set_battery_input(2, 1, bus='dc0')
        profile = dict(bus='dc0', minimum=0x1000002, span=0x1000004,
                       enabled=0x100000e, correction_active=0x1000030, correction=0x1000028)
        def read(name, args):
            self.assertEqual(name, 'human-monitor-command')
            address = int(args['command-line'].split()[-1], 16)
            values = {profile['minimum']: '0018', profile['span']: '00dc',
                      profile['enabled']: '01', profile['correction_active']: '01',
                      profile['correction']: '0008'}
            return f'{address:016x}: 0x{values[address]}'
        monitor._command = Mock(side_effect=read)
        self.assertEqual(monitor.battery_curve(profile), (24, 220, 8))
        monitor._command = Mock(return_value='malformed')
        with self.assertRaisesRegex(RuntimeError, 'read failed'):
            monitor.battery_curve(profile)

    def test_live_adc_validates_and_checks_native_readback(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        monitor._command = Mock(side_effect=[{}, "40:c2"])
        monitor.set_battery_input(0x40, 194)
        self.assertEqual(monitor._command.call_args.args,
                         ("qom-get", {"path": "/machine", "property": "sbi-battery-input"}))
        for selector, raw in ((0, 1), (True, 1), (0x40, True), (0x40, -1), (0x40, 256)):
            with self.assertRaises(ValueError):
                monitor.set_battery_input(selector, raw)
        monitor._command = Mock(side_effect=[{}, "40:c1"])
        with self.assertRaisesRegex(RuntimeError, "readback mismatch"):
            monitor.set_battery_input(0x40, 194)

    def test_battery_curve_checks_native_memory_addresses_and_response_shape(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        profile = dict(empty=0x100, bar1=0x200, bar2=0x201)
        monitor._command = Mock(side_effect=['0000000000000100: 0xae\r\n',
                                            '0000000000000200: 0xbe\r\n',
                                            '0000000000000201: 0xc8\r\n'])
        self.assertEqual(monitor.battery_curve(profile), (174, 190, 200))
        profile['bar_adjustment'] = -1
        monitor._command = Mock(side_effect=['0000000000000100: 0xae',
                                            '0000000000000200: 0xbe',
                                            '0000000000000201: 0xc8'])
        self.assertEqual(monitor.battery_curve(profile), (174, 189, 199))
        monitor._command = Mock(return_value='0000000000000101: 0xae')
        with self.assertRaisesRegex(RuntimeError, 'read failed'):
            monitor.battery_curve(profile)

    def test_battery_curve_inverts_the_source_owned_load_correction(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        profile = dict(empty=0x100, bar1=0x200, bar2=0x201,
                       bar_adjustment=-1, correction=0x300, correction_limit=42)
        calibration = ['100: 0x80', '200: 0xa1', '201: 0xb5']
        monitor._command = Mock(side_effect=calibration + ['300: 0x000000aa 0x000000a6'])
        self.assertEqual(monitor.battery_curve(profile), (124, 156, 176))
        self.assertEqual(monitor._command.call_args.args[1], {'command-line': 'xp /2wx 0x300'})
        for corrected, raw in ((0, 0), (255, 250), (100, 194), (237, 194)):
            monitor._command = Mock(side_effect=calibration + [f'300: 0x{corrected:08x} 0x{raw:08x}'])
            self.assertEqual(monitor.battery_curve(profile), (0, 0, 0))
        monitor._command = Mock(side_effect=calibration + ['304: 0x000000aa 0x000000a6'])
        with self.assertRaisesRegex(RuntimeError, 'correction read failed'):
            monitor.battery_curve(profile)
        for maximum in (None, True, -1, 256):
            profile['correction_limit'] = maximum
            monitor._command = Mock(side_effect=calibration)
            with self.assertRaisesRegex(ValueError, 'correction bound'):
                monitor.battery_curve(profile)

    def test_replace_clock_preserves_network_fields_and_crc(self):
        before = int(host_sync_message_hex(1037837100), 16)
        after = int(replace_sync_time(f'{before:052x}', 1700000000), 16)
        mask = (1 << 30) - 1
        for start, width in ((72, 42), (114, 36), (150, 8), (158, 6), (164, 1)):
            mask |= ((1 << width) - 1) << (208 - start - width)
        self.assertEqual(before & ~mask, after & ~mask)
        self.assertNotEqual(before & mask, after & mask)
        self.assertEqual(after & ((1 << 30) - 1), _crc30(after >> 30, 178))

    def test_update_sets_sync_and_restores_service(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        source = '10:20:30:' + host_sync_message_hex(1037837100)
        monitor._command = Mock(side_effect=[source, {}, {}, {}])
        with patch('msm5xxx_emulator.qemu.network_control.time.sleep'):
            monitor.update(1700000000, refresh=True)
        calls = monitor._command.call_args_list
        self.assertEqual([c.args[0] for c in calls], ['qom-get', 'qom-set', 'qom-set', 'qom-set'])
        self.assertTrue(calls[1].args[1]['value'].startswith('10:20:30:'))
        self.assertEqual([c.args[1]['value'] for c in calls[2:]], ['off', 'on'])

    def test_indexed_clock_replaces_epoch_and_preserves_paging(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        sync = host_sync_message_hex(1037837100)
        source = '1:' + sync + ':aa:bb:cc:dd'
        monitor._command = Mock(side_effect=[source, {}, {}, {}])
        with patch('msm5xxx_emulator.qemu.network_control.time.sleep'):
            monitor.update(1700000000, refresh=True, legacy=True)
        calls = monitor._command.call_args_list
        new_sync = replace_sync_time(sync, 1700000000)
        epoch = (int(new_sync, 16) >> 58) & ((1 << 36) - 1)
        self.assertEqual(calls[0].args[1]['property'], 'legacy-decoder')
        self.assertEqual(calls[1].args[1]['value'], f'{epoch:x}:{new_sync}:aa:bb:cc:dd')
        self.assertEqual([c.args[1]['value'] for c in calls[2:]], ['off', 'on'])

    def test_service_restored_when_wait_fails(self):
        monitor = object.__new__(MachineMonitor)
        monitor.lock = threading.Lock()
        monitor._command = Mock(side_effect=['10:20:30:' + host_sync_message_hex(), {}, {}, {}])
        with patch('msm5xxx_emulator.qemu.network_control.time.sleep', side_effect=RuntimeError('interrupted')):
            with self.assertRaisesRegex(RuntimeError, 'interrupted'):
                monitor.update(refresh=True)
        self.assertEqual(monitor._command.call_args.args[1]['value'], 'on')
