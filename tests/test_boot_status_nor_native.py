"""Real native boot/secondary NOR isolation, completion and private persistence."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest


@unittest.skipUnless(os.environ.get('MSM5XXX_BOOT_STATUS_QEMU'), 'native boot-status QEMU not supplied')
class BootStatusNorNativeTests(unittest.TestCase):
    def test_truncated_private_media_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix='boot-status-invalid-') as directory:
            media = Path(directory) / 'short.raw'
            media.write_bytes(b'\xff' * 127)
            result = subprocess.run([
                'taskset', '-c', os.environ.get('MSM5XXX_TEST_CPU', '6'),
                os.environ['MSM5XXX_BOOT_STATUS_QEMU'], '-S', '-nographic',
                '-M', 'msm5xxx-poc,memory-profile=1000000:14000000:147ffffc,boot-status-nor=on',
                '-m', '8M', '-drive',
                f'file={media},if=none,format=raw,id=msm5xxx-boot-status-nor-state',
            ], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('private writable 64 KiB backend', result.stderr)
            self.assertEqual(media.read_bytes(), b'\xff' * 127)

    def test_overlapping_primary_owner_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix='boot-status-overlap-') as directory:
            root = Path(directory)
            for name in ('primary.raw', 'overlap.raw'):
                (root / name).write_bytes(b'\xff' * 0x10000)
            result = subprocess.run([
                'taskset', '-c', os.environ.get('MSM5XXX_TEST_CPU', '6'),
                os.environ['MSM5XXX_BOOT_STATUS_QEMU'], '-S', '-nographic',
                '-M', 'msm5xxx-poc,memory-profile=1000000:14000000:147ffffc,'
                'boot-status-nor=on,experimental-protected-nor=7f0000:10000:10000:f4240',
                '-m', '8M', '-drive',
                f'file={root / "primary.raw"},if=none,format=raw,id=msm5xxx-boot-status-nor-state',
                '-drive',
                f'file={root / "overlap.raw"},if=none,format=raw,id=msm5xxx-protected-nor-state',
            ], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('supplied ROM aperture', result.stderr)

    def test_transactions_keep_secondary_source_and_reset_independent(self):
        self._transactions(0x7f0000, 0x7f, '')

    def test_six_bit_index_on_a_relocated_sector(self):
        self._transactions(0x530000, 0x3f,
                           'boot-status-nor-base=0x530000,boot-status-nor-six-bit=on,')

    def _transactions(self, base, mask, options):
        with tempfile.TemporaryDirectory(prefix='boot-status-') as directory:
            root = Path(directory)
            seed = b'\x00\x00' + b'\xff' * (0x10000 - 2)
            (root / 'source.raw').write_bytes(seed)
            # The actual CPU probes secondary status; debugger peeks keep its array view.
            (root / 'loop.bin').write_bytes(bytes.fromhex(
                '1204a0e37010a0e3b010c0e1b020d0e11434a0e3002083e5feffffea'))
            (root / 'primary.raw').write_bytes(seed)
            (root / 'secondary.raw').write_bytes(b'\x21\x43' + seed[2:])
            with (root / 'qemu.log').open('w') as log:
                process = subprocess.Popen([
                    'taskset', '-c', os.environ.get('MSM5XXX_TEST_CPU', '6'), os.environ['MSM5XXX_BOOT_STATUS_QEMU'],
                    '-M', 'msm5xxx-poc,memory-profile=1000000:14000000:147ffffc,'
                    f'boot-status-nor=on,{options}experimental-protected-nor=12000000:10000:10000:f4240,'
                    'protected-nor-bank=12000000:0',
                    '-device', f'loader,file={root / "loop.bin"},addr=0,force-raw=on',
                    '-m', '8M', '-nographic', '-S', '-monitor', 'none', '-serial', 'none',
                    '-drive', f'file={root / "primary.raw"},if=none,format=raw,id=msm5xxx-boot-status-nor-state',
                    '-drive', f'file={root / "secondary.raw"},if=none,format=raw,id=msm5xxx-protected-nor-state',
                    '-qtest', f'unix:{root / "qtest"},server=on,wait=off',
                    '-qmp', f'unix:{root / "qmp"},server=on,wait=off',
                ], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
                sockets = []
                def connect(name):
                    for _ in range(200):
                        sock = socket.socket(socket.AF_UNIX)
                        try:
                            sock.connect(str(root / name)); sock.settimeout(15)
                            sockets.append(sock)
                            return sock.makefile('rwb', buffering=0)
                        except OSError:
                            sock.close()
                            if process.poll() is not None:
                                self.fail((root / 'qemu.log').read_text()[-2000:])
                            time.sleep(.05)
                    self.fail('native boot-status socket not created')
                try:
                    channel, monitor = connect('qtest'), connect('qmp')
                    def qmp(command):
                        monitor.write(json.dumps({'execute': command}).encode() + b'\n')
                        while True:
                            reply = json.loads(monitor.readline())
                            if 'event' not in reply:
                                self.assertNotIn('error', reply)
                                return reply
                    monitor.readline(); qmp('qmp_capabilities')
                    def command(text):
                        channel.write(text.encode() + b'\n')
                        reply = channel.readline().decode().split()
                        self.assertEqual(reply[0], 'OK', reply)
                        return int(reply[1], 0) if len(reply) > 1 else None
                    def write(value, address=base):
                        command(f'writew 0x{address:x} 0x{value:x}')
                    def read(address=base):
                        return command(f'readw 0x{address:x}')
                    def prefix():
                        index = (base >> 16) & mask
                        for value in (0x60, index, 0xAC, mask ^ index, 0x7B):
                            write(value)
                    def array():
                        write(0x50); write(0xFF)
                    self.assertEqual(read(), 0)
                    self.assertEqual(read(0x12000000), 0x4321)
                    prefix(); write(0x20); write(0xD0)
                    self.assertEqual(read(), 0)
                    self.assertEqual(command(f'readq {base:#x}'), 0xFFFFFFFFFFFF0000)
                    self.assertEqual(read(base + 2), 0xFFFF)
                    qmp('cont'); time.sleep(.02); qmp('stop')
                    self.assertEqual(read(), 0x80)
                    array(); self.assertEqual(read(), 0xFFFF)
                    self.assertEqual((root / 'primary.raw').read_bytes()[:2], b'\xff\xff')
                    prefix(); write(0x40); write(0x1234)
                    self.assertEqual(read(), 0xFFFF)
                    write(0x70)
                    self.assertEqual(read(), 0x80)
                    self.assertEqual(command('readl 0x14000000'), 0x80)
                    self.assertEqual(read(), 0x80)
                    array(); self.assertEqual(read(), 0x1234)
                    self.assertEqual(read(0x12000000), 0x4321)
                    command(f'writeb {base:#x} 0x60')
                    self.assertEqual(read(), 0x1234)
                    qmp('system_reset')
                    self.assertEqual(read(), 0x1234)
                    self.assertEqual(read(0x12000000), 0x4321)
                    self.assertEqual((root / 'source.raw').read_bytes(), seed)
                    self.assertEqual((root / 'primary.raw').read_bytes()[:2], b'\x34\x12')
                finally:
                    process.terminate(); process.wait(timeout=20)
                    for sock in sockets: sock.close()
