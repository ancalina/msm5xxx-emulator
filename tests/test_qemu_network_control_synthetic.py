"""Exercise virtual-service and sync properties without loading firmware."""
import os
from pathlib import Path
import socket
import subprocess
import threading
import time
import unittest

from msm5xxx_emulator.qemu.network_control import MachineMonitor
from msm5xxx_emulator.qemu.virtual_cell import host_sync_message_hex


@unittest.skipUnless(os.environ.get('MSM5XXX_TEST_QEMU'), 'native QEMU unavailable')
class SyntheticNetworkControlTests(unittest.TestCase):
    def test_virtual_peer_readback_without_host_input(self):
        monitor = MachineMonitor()
        process = subprocess.Popen([
            os.environ['MSM5XXX_TEST_QEMU'], '-M',
            'msm5xxx-poc,board-status-input=300072c:10:10,board-status-input-peer=3000728:2:2',
            '-cpu', 'ti925t', '-S', '-display', 'none', '-serial', 'none',
            '-monitor', 'none', *monitor.arguments(),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            monitor.connect()
            self.assertEqual(monitor.board_status_peer(), (0x03000728, 2, 2))
            monitor._command('quit')
            process.wait(timeout=10)
        finally:
            monitor.close()
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)

    def test_verification_lcd_backpressure_keeps_all_writes(self):
        monitor = MachineMonitor()
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        host, port = listener.getsockname()
        words = (0xe59f0008, 0xe3a01001, 0xe1c010b0, 0xeafffffd, 0x02000000)
        loader = []
        for offset, word in enumerate(words):
            loader.extend(('-device', f'loader,addr={0x1000000 + 4 * offset:#x},data={word:#x},data-len=4'))
        process = subprocess.Popen([
            os.environ['MSM5XXX_TEST_QEMU'], '-M',
            'msm5xxx-poc,lcd-trace-chardev=lcd,verification-lossless=on', '-cpu', 'ti925t',
            '-S', '-display', 'none', '-serial', 'none', '-monitor', 'none',
            '-chardev', f'socket,id=lcd,host={host},port={port},server=off',
            *loader, '-device', 'loader,addr=0x1000000,cpu-num=0',
            '-icount', 'shift=6,align=off,sleep=off', *monitor.arguments(),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        connection = None
        reader = None
        stop = threading.Event()
        data = bytearray()
        try:
            connection, _ = listener.accept()
            connection.settimeout(0.1)
            monitor.connect()
            def drain():
                time.sleep(0.25)
                while not stop.is_set():
                    try:
                        chunk = connection.recv(4096)
                    except TimeoutError:
                        continue
                    if not chunk:
                        break
                    data.extend(chunk)
                    time.sleep(0.001)
            reader = threading.Thread(target=drain)
            reader.start()
            monitor.arm_virtual_pause(40_000_000)
            monitor.resume_virtual()
            monitor.wait_virtual_pause(process)
            while monitor.flush_virtual_lcd():
                pass
            summary = monitor.verification_summary()
            self.assertEqual(summary['stream_drops'], 0)
            self.assertGreater(summary['accesses'][5], 131072)
            monitor._command('quit')
            process.wait(timeout=10)
            reader.join(10)
            self.assertFalse(reader.is_alive())
            self.assertEqual(len(data) % 16, 0)
            self.assertEqual(sum(data[i] == 1 for i in range(0, len(data), 16)),
                             summary['accesses'][5])
            self.assertEqual(sum(data[i] == 2 for i in range(0, len(data), 16)), 2)
        finally:
            stop.set()
            if connection is not None:
                connection.close()
            if reader is not None:
                reader.join(10)
            listener.close()
            monitor.close()
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)

    def test_virtual_deadline_stops_guest(self):
        monitor = MachineMonitor()
        process = subprocess.Popen([
            os.environ['MSM5XXX_TEST_QEMU'], '-M', 'msm5xxx-poc,lcd-trace-chardev=lcd,verification-lossless=on', '-cpu', 'ti925t',
            '-S', '-display', 'none', '-serial', 'none', '-monitor', 'none',
            '-chardev', 'null,id=lcd',
            '-device', 'loader,addr=0x1000000,data=0xee070f90,data-len=4',
            '-device', 'loader,addr=0x1000000,cpu-num=0',
            '-icount', 'shift=6,align=off,sleep=off', *monitor.arguments(),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            monitor.connect()
            self.assertIsNone(monitor.board_status_peer())
            with self.assertRaises(RuntimeError):
                monitor._command('qom-set', {'path': '/machine', 'property': 'lcd-trace', 'value': True})
            for deadline in (2_000_000, 4_000_000):
                monitor.arm_virtual_pause(deadline)
                monitor.resume_virtual()
                monitor.wait_virtual_pause(process)
                actual = monitor.virtual_time_ns()
                self.assertGreaterEqual(actual, deadline)
                self.assertLess(actual - deadline, 64)
                summary = monitor.verification_summary()
                self.assertEqual(summary['stream_drops'], 0)
                self.assertEqual(len(summary['accesses']), 12)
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
            put('searcher-register-inputs', 'f4240:1fc28:fa00:2:4')
            source = '2:4:6:' + host_sync_message_hex(1037837100)
            put('decoder-sync-source', source)
            monitor.update(1700000000, refresh=True)
            self.assertNotEqual(get('decoder-sync-source'), source)
            self.assertEqual(get('virtual-service'), 'on')
            self.assertEqual(get('legacy-search').split(':')[1], 'fa00')
            from test_legacy_decoder_native import packet
            paging = ':'.join(packet(kind, 9).hex() for kind in (1, 2, 14, 4))
            original = '1:' + host_sync_message_hex(1037837100) + ':' + paging
            put('legacy-decoder', original)
            monitor.update(1700000000, legacy=True)
            updated = get('legacy-decoder')
            epoch, sync, unchanged = updated.split(':', 2)
            self.assertEqual(unchanged, paging)
            self.assertEqual(int(epoch, 16), (int(sync, 16) >> 58) & ((1 << 36) - 1))
            self.assertNotEqual(updated, original)
            with self.assertRaisesRegex(RuntimeError, 'only change the clock'):
                put('legacy-decoder', updated.replace(packet(1, 9).hex(), packet(1, 8).hex()))
            self.assertEqual(get('legacy-decoder'), updated)
            for invalid in ('1:0', '0:1', '1:100000000', '1:-1', '1:1:1'):
                with self.assertRaises(RuntimeError):
                    put('tx-init-probe', invalid)
            put('tx-init-probe', 'f4240:1312d00')
            self.assertEqual(get('tx-init-probe'), 'f4240:1312d00')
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
