"""The matched load alone reads an unaligned word without ARM7 rotation."""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import unittest


@unittest.skipUnless(os.environ.get('MSM5XXX_UNALIGNED_QEMU'), 'native QEMU not supplied')
class UnalignedWordNativeTests(unittest.TestCase):
    def test_invalid_reader_ranges_are_rejected(self):
        for value in ('3:8', '8:4', '4:408', '4:cjunk'):
            with self.subTest(value=value):
                result = subprocess.run([
                    os.environ['MSM5XXX_UNALIGNED_QEMU'], '-S', '-nographic',
                    '-monitor', 'none', '-serial', 'none', '-m', '8M',
                    '-M', 'msm5xxx-poc,memory-profile=1000000:14000000:147ffffc,'
                          f'ldr-unaligned-range={value}',
                ], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('ldr-unaligned-range must be an aligned increasing', result.stderr)

    def test_reader_range_does_not_change_other_loads(self):
        with tempfile.TemporaryDirectory(prefix='unaligned-word-') as directory:
            root = Path(directory)
            # Two LDRs in the reader range and one outside read the same address.
            words = (0xe59f0020, 0xe5901000, 0xe5902000, 0xe5904000,
                     0xe59f3014, 0xe5831000, 0xe5832004, 0xe5834008,
                     0xeafffffe, 0, 0x14000101, 0x14000200)
            (root / 'code.bin').write_bytes(struct.pack('<12I', *words))
            with (root / 'qemu.log').open('w') as log:
                process = subprocess.Popen([
                    os.environ['MSM5XXX_UNALIGNED_QEMU'], '-S', '-nographic',
                    '-monitor', 'none', '-serial', 'none', '-m', '8M',
                    '-M', 'msm5xxx-poc,memory-profile=1000000:14000000:147ffffc,ldr-unaligned-range=4:c',
                    '-device', f'loader,file={root / "code.bin"},addr=0,force-raw=on',
                    '-qtest', f'unix:{root / "qtest"},server=on,wait=off',
                    '-qmp', f'unix:{root / "qmp"},server=on,wait=off',
                ], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
                sockets = []
                def connect(name):
                    for _ in range(200):
                        sock = socket.socket(socket.AF_UNIX)
                        try:
                            sock.connect(str(root / name))
                            sock.settimeout(15)
                            sockets.append(sock)
                            return sock.makefile('rwb', buffering=0)
                        except OSError:
                            sock.close()
                            if process.poll() is not None:
                                self.fail((root / 'qemu.log').read_text()[-2000:])
                            time.sleep(.05)
                    self.fail('native socket not created')
                try:
                    channel, monitor = connect('qtest'), connect('qmp')
                    monitor.readline()
                    def qmp(name):
                        monitor.write(json.dumps({'execute': name}).encode() + b'\n')
                        while True:
                            reply = json.loads(monitor.readline())
                            if 'event' not in reply:
                                self.assertNotIn('error', reply)
                                return
                    def access(command):
                        channel.write(command.encode() + b'\n')
                        reply = channel.readline().decode().split()
                        self.assertEqual(reply[0], 'OK', reply)
                        return int(reply[1], 0) if len(reply) > 1 else None
                    qmp('qmp_capabilities')
                    access('writel 0x14000100 0x44434241')
                    access('writeb 0x14000104 0x45')
                    qmp('cont')
                    time.sleep(.05)
                    qmp('stop')
                    self.assertEqual(access('readl 0x14000200'), 0x45444342)
                    self.assertEqual(access('readl 0x14000204'), 0x45444342)
                    self.assertEqual(access('readl 0x14000208'), 0x41444342)
                    qmp('quit')
                    process.wait(timeout=20)
                finally:
                    for sock in sockets:
                        sock.close()
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=20)
