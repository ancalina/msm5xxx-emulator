"""Optional native MMIO clock/readback checks for all four wiring variants."""
import os
import select
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.environ.get('MSM5XXX_TEST_QEMU'), 'native QEMU not selected')
class PmicControlQemuTests(unittest.TestCase):
    def test_all_wirings(self):
        for variant in range(4):
            halfword = variant in (1, 2)
            with self.subTest(variant=variant), tempfile.TemporaryFile() as errors:
                process = subprocess.Popen([
                    os.environ['MSM5XXX_TEST_QEMU'], '-M',
                    f'msm5xxx-poc,pmic-control={variant}:151803181c1a1818' +
                    (',gpio-ready-bit21=on,experimental-contract-gpio-bit9-low=on'
                     if not halfword else ''),
                    '-S', '-display', 'none', '-serial', 'none', '-monitor', 'none',
                    '-qtest', 'stdio', '-d', 'unimp'], stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=errors, text=True, bufsize=1)
                def command(operation, address, value=None):
                    request = f'{operation} {address:#x}' + ('' if value is None else f' {value:#x}')
                    process.stdin.write(request + '\n')
                    process.stdin.flush()
                    if not select.select([process.stdout], [], [], 10)[0]:
                        errors.seek(0)
                        self.fail(f'{request}: {errors.read().decode()}')
                    reply = process.stdout.readline().split()
                    self.assertTrue(reply and reply[0] == 'OK', reply)
                    return int(reply[1], 0) if len(reply) > 1 else None
                port, input_port, direction = ((0x030006e8, 0x03000720, 0x030006f4)
                                                if not halfword else (0x03000668, 0x03000668, 0x03000678))
                data, clock, cs = ((18, 19, 16) if variant == 3 else
                                   (9, 10, 16) if variant == 0 else (3, 4, variant))
                write, read = ('writew', 'readw') if halfword else ('writel', 'readl')
                lines = 0
                def line(value):
                    nonlocal lines
                    lines = value
                    command(write, port, value)
                def bit(value):
                    line(value << data)
                    line((value << data) | (1 << clock))
                    line(value << data)
                def frame(reg, reading):
                    command(write, direction, (1 << data) | (1 << clock) | (1 << cs))
                    line(1 << cs)
                    line(0)
                    for n in range(6, -1, -1):
                        bit((((reg << 1) | reading) >> n) & 1)
                def receive(reg):
                    frame(reg, 1)
                    command(write, direction, (1 << clock) | (1 << cs))
                    value = 0
                    for _ in range(8):
                        first = command(read, input_port)
                        self.assertEqual(command(read, input_port), first)
                        value = (value << 1) | ((first >> data) & 1)
                        line(1 << clock)
                        line(0)
                    line(1 << cs)
                    return value
                try:
                    self.assertEqual(receive(4), 24)
                    frame(4, 0)
                    for n in range(7, -1, -1):
                        bit((0xa5 >> n) & 1)
                    line(1 << cs)
                    self.assertEqual(receive(4), 0xa5)
                    # Partial writes are discarded by select rising.
                    frame(4, 0)
                    bit(0)
                    line(1 << cs)
                    self.assertEqual(receive(4), 0xa5)
                    if not halfword:
                        # The PMIC drives SDA during reads; the boot strap applies
                        # again after deselect, and ready GPIO21 stays high.
                        idle = command(read, input_port)
                        self.assertEqual(idle & (1 << data), 0)
                        self.assertEqual(idle & (1 << 9), 0)
                        self.assertNotEqual(idle & (1 << 21), 0)
                    errors.flush()
                    errors.seek(0)
                    transactions = [line for line in errors.read().decode().splitlines()
                                    if line.startswith('pmic-serial ')]
                    prefix = f'pmic-serial variant={variant} '
                    self.assertEqual(transactions, [
                        prefix + 'read reg=04 value=18',
                        prefix + 'write reg=04 value=a5',
                        prefix + 'read reg=04 value=a5',
                        prefix + 'read reg=04 value=a5'])
                finally:
                    process.terminate()
                    process.wait(timeout=15)
                    process.stdin.close()
                    process.stdout.close()
