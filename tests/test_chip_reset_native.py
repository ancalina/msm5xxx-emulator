"""QMP resets clear chip state with and without a memory profile."""
import json
import os
import select
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


@unittest.skipUnless(os.environ.get('MSM5XXX_CHIP_QEMU'), 'native chip QEMU not supplied')
class ChipResetTests(unittest.TestCase):
    def test_repeated_reset_during_serial_initialization(self):
        for profile in ('', ',memory-profile=200000:1000000:17ffffc'):
            for base, banks in ((0x03000620, 2), (0x03000c80, 2),
                                (0x03000fb0, 2), (0x03000c80, 3)):
                with self.subTest(profile=bool(profile), base=base, banks=banks):
                    self.check_reset(profile, base, banks)

    def check_reset(self, profile, base, banks):
        if base == 0x03000620:
            irq = ',rex-irq=3000620:3000628:30006e0:200:4c4b40'
            masks = [base + 8, base + 12, base + 0x18, base + 0x1c]
        else:
            irq = (f',rex-static-c80={base:x}:{base+0x14:x}:200:4c4b40:'
                   f'1000000:100:1000010:200:182:1000014:300:{banks:x}')
            masks = [base + 0x14, base + 0x18]
            if banks == 3:
                masks.append(base + 0x44)
        with tempfile.TemporaryDirectory(prefix='chip-reset-') as directory:
            qmp = Path(directory) / 'qmp'
            with tempfile.TemporaryFile() as errors:
                process = subprocess.Popen([
                    os.environ['MSM5XXX_CHIP_QEMU'], '-M',
                    'msm5xxx-poc,sbi=on,chip-layout-uart=f0c:03000f0c,'
                    'board-adc-value=194,dc0-board-adc-value=49,'
                    'dc0-board-adc-mux=115,dc0-battery-mux=19' + profile + irq,
                    '-icount', 'shift=6,sleep=off',
                    '-device', 'loader,addr=0,data=0xeafffffe,data-len=4,cpu-num=0',
                    '-S', '-display', 'none', '-monitor', 'none', '-serial', 'none',
                    '-qtest', 'stdio', '-qmp', f'unix:{qmp},server=on,wait=off'],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                    text=True, bufsize=1)
                monitor = socket.socket(socket.AF_UNIX)
                monitor.settimeout(10)
                try:
                    deadline = time.monotonic() + 10
                    while True:
                        try:
                            monitor.connect(str(qmp))
                            break
                        except (FileNotFoundError, ConnectionRefusedError):
                            if process.poll() is not None or time.monotonic() > deadline:
                                errors.seek(0)
                                self.fail(errors.read().decode(errors='replace'))
                            time.sleep(.05)
                    channel = monitor.makefile('rwb', buffering=0)
                    json.loads(channel.readline())

                    def qmp_command(command):
                        channel.write((json.dumps({'execute': command}) + '\n').encode())
                        returned = False
                        reset = command != 'system_reset'
                        while not (returned and reset):
                            response = json.loads(channel.readline())
                            self.assertNotIn('error', response)
                            returned |= 'return' in response
                            reset |= response.get('event') == 'RESET'

                    def access(op, address, value=None):
                        request = f'{op} {address:#x}'
                        if value is not None:
                            request += f' {value:#x}'
                        process.stdin.write(request + '\n')
                        process.stdin.flush()
                        self.assertTrue(select.select([process.stdout], [], [], 10)[0], request)
                        response = process.stdout.readline().split()
                        self.assertEqual(response[0], 'OK', response)
                        return int(response[1], 0) if len(response) > 1 else None

                    def adc(mux=None):
                        if mux is not None:
                            access('writew', 0x03000dc4, 0x887e)
                            access('writew', 0x03000dcc, 0x3100 | mux)
                            access('writew', 0x03000dd0, 0)
                            access('writew', 0x03000dd0, 1)
                        access('writew', 0x03000dc4, 0x887e)
                        access('writew', 0x03000dcc, 0xb200)
                        access('writew', 0x03000dd0, 0)
                        access('writew', 0x03000dd0, 1)
                        return access('readw', 0x03000dcc)

                    qmp_command('qmp_capabilities')
                    for phase in ('candidate', 'accepted', 'partial'):
                        for address in masks:
                            access('writew', address, 0xffff)
                        if base == 0x03000620:
                            access('writeb', 0x030006e0, 2)
                        if base == 0x03000c80:
                            access('writew', 0x03000dd0, 0)
                            access('writew', 0x03000dd0, 1)
                            self.assertEqual(access('readw', base + 4), 1)
                        access('writeb', 0x03000100, 0xa5)
                        access('writeb', 0x03000f1c, 4)  # Enable TX on the mapped UART.
                        self.assertEqual(access('readb', 0x03000f14), 0x0c)
                        for op, offset, value in (
                            ('writeb', 0, 0x45), ('writeb', 0, 0xc5),
                            ('writew', 4, 0x085f), ('writew', 12, 0x041f),
                            ('writeb', 16, 0), ('writeb', 16, 1)):
                            access(op, 0x03000780 + offset, value)
                            if phase == 'partial':
                                break
                        if phase == 'accepted':
                            self.assertEqual(access('readw', 0x03000780), 0x5f20)
                            access('writew', 0x0300078c, 0x0900)
                            self.assertEqual(access('readw', 0x03000780), 0x5f20)
                        self.assertEqual(adc(0x13), 0xb2ff)
                        self.assertEqual(adc(0x33), 0xb2c2)
                        self.assertEqual(adc(0x73), 0xb231)
                        resets = access('readl', 0x100000bc)
                        qmp_command('system_reset')
                        self.assertEqual(access('readl', 0x100000bc), resets + 1)
                        state = access('readl', 0x10000014)
                        self.assertEqual(state, 1)
                        for address in (0x10000018, 0x1000001c, 0x10000020):
                            self.assertEqual(access('readl', address), 0)
                        self.assertEqual(access('readb', 0x03000f14), 0x08)
                        for address in masks:
                            self.assertEqual(access('readw', address), 0)
                        for offset in ([0, 4, 0x30] if banks == 3 else [0, 4]):
                            self.assertEqual(access('readw', base + offset), 0)
                        self.assertEqual(access('readb', 0x03000100), 0 if profile else 0xa5)
                        self.assertEqual(adc(), 0xb2c2)
                        if base == 0x03000620:
                            # Run a synthetic ARM branch loop past the cancelled deadline.
                            before = access('readl', 0x10000010)
                            qmp_command('cont')
                            deadline = time.monotonic() + 10
                            while access('readl', 0x10000010) - before < 400000:
                                self.assertLess(time.monotonic(), deadline)
                                time.sleep(.02)
                            qmp_command('stop')
                            self.assertEqual(access('readw', base), 0)
                            self.assertEqual(access('readl', 0x10000050), 0)
                    channel.close()
                finally:
                    monitor.close()
                    process.terminate()
                    process.wait(timeout=10)
                    process.stdin.close()
                    process.stdout.close()
