"""Exercise virtual-service and sync properties without loading firmware."""
import os
from pathlib import Path
import subprocess
import unittest

from msm5xxx_emulator.qemu.network_control import MachineMonitor
from msm5xxx_emulator.qemu.virtual_cell import host_sync_message_hex


@unittest.skipUnless(os.environ.get('MSM5XXX_TEST_QEMU'), 'native QEMU unavailable')
class SyntheticNetworkControlTests(unittest.TestCase):
    def test_virtual_deadline_stops_guest(self):
        monitor = MachineMonitor()
        process = subprocess.Popen([
            os.environ['MSM5XXX_TEST_QEMU'], '-M', 'msm5xxx-poc,lcd-trace-chardev=lcd', '-cpu', 'ti925t',
            '-S', '-display', 'none', '-serial', 'none', '-monitor', 'none',
            '-chardev', 'null,id=lcd',
            '-device', 'loader,addr=0x1000000,data=0xee070f90,data-len=4',
            '-device', 'loader,addr=0x1000000,cpu-num=0',
            '-icount', 'shift=6,align=off,sleep=off', *monitor.arguments(),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            monitor.connect()
            for deadline in (2_000_000, 4_000_000):
                monitor.arm_virtual_pause(deadline)
                monitor.resume_virtual()
                monitor.wait_virtual_pause(process)
                actual = monitor.virtual_time_ns()
                self.assertGreaterEqual(actual, deadline)
                self.assertLess(actual - deadline, 64)
            with self.assertRaises(RuntimeError):
                monitor.arm_virtual_pause(1)
            monitor._command('quit')
            process.wait(timeout=10)
        finally:
            monitor.close()
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)

    def test_virtual_time_is_read_only_and_stopped(self):
        monitor = MachineMonitor()
        process = subprocess.Popen([
            os.environ['MSM5XXX_TEST_QEMU'], '-M', 'msm5xxx-poc', '-cpu', 'ti925t',
            '-S', '-display', 'none', '-serial', 'none', '-monitor', 'none',
            *monitor.arguments(),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            monitor.connect()
            args = {'path': '/machine', 'property': 'virtual-time-ns'}
            first = monitor.virtual_time_ns()
            self.assertGreaterEqual(first, 0)
            self.assertEqual(monitor.virtual_time_ns(), first)
            with self.assertRaises(RuntimeError):
                monitor._command('qom-set', {**args, 'value': '0'})
            monitor._command('quit')
            process.wait(timeout=10)
        finally:
            monitor.close()
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)

    def test_sync_update_and_service_pulse(self):
        monitor = MachineMonitor()
        process = subprocess.Popen([
            os.environ['MSM5XXX_TEST_QEMU'], '-M', 'msm5xxx-poc', '-cpu', 'ti925t',
            '-S', '-display', 'none', '-serial', 'none', '-monitor', 'none',
            *monitor.arguments(),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            monitor.connect()
            def get(name): return monitor._command('qom-get', {'path': '/machine', 'property': name})
            def put(name, value): return monitor._command('qom-set', {'path': '/machine', 'property': name, 'value': value})
            put('search2-virtual', '2:4:6:8:a:c:e:10:80:f4240:1fc28:fa00')
            source = '2:4:6:' + host_sync_message_hex(1037837100)
            put('decoder-sync-source', source)
            monitor.update(1700000000, refresh=False)
            self.assertNotEqual(get('decoder-sync-source'), source)
            put('virtual-service', 'off')
            self.assertEqual(get('virtual-service'), 'off')
            self.assertEqual(get('legacy-search').split(':')[1], '0')
            put('virtual-service', 'on')
            self.assertEqual(get('virtual-service'), 'on')
            self.assertEqual(get('legacy-search').split(':')[1], 'fa00')
            for raw in (194, 160, 220):
                monitor.set_battery_input(0x40, raw)
                self.assertEqual(get('sbi-battery-input'), f'40:{raw:02x}')
                self.assertEqual(get('board-adc-value'), 256)
            monitor.set_battery_input(0x40, None)
            self.assertEqual(get('sbi-battery-input'), '')
            for raw in (172, 187, 202):
                monitor.set_battery_input(0x42, raw, bus='a00')
                self.assertEqual(get('sbi-battery-input'), f'a00:42:{raw:02x}')
                self.assertEqual(get('board-adc-value'), 256)
            monitor.set_battery_input(0, None, bus='a00')
            self.assertEqual(get('sbi-battery-input'), '')
            monitor._command('quit')
            process.wait(timeout=10)
        finally:
            monitor.close()
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)
