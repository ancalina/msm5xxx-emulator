"""Synthetic transactions against the native Intel boot-page NOR."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest


@unittest.skipUnless(os.environ.get('MSM5XXX_BOOT_PAGE_QEMU'), 'native boot-page QEMU not supplied')
class BootPageNorNativeTests(unittest.TestCase):
    def test_program_erase_and_persistence(self):
        with tempfile.TemporaryDirectory(prefix='boot-page-') as directory:
            root = Path(directory)
            media = root / 'nor.raw'
            media.write_bytes(b'\xff' * 0x20000)
            with (root / 'qemu.log').open('w') as log:
                command = [
                    os.environ['MSM5XXX_BOOT_PAGE_QEMU'], '-S', '-nographic',
                    '-monitor', 'none', '-serial', 'none', '-m', '8M',
                    '-M', 'msm5xxx-poc,memory-profile=1000000:1000000:17ffffc,'
                          'intel-x16-nor=1800000:20000:2000:89:1234:boot-page',
                    '-drive', f'file={media},if=pflash,format=raw,unit=0',
                    '-qtest', f'unix:{root / "qtest"},server=on,wait=off',
                    '-qmp', f'unix:{root / "qmp"},server=on,wait=off',
                ]
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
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
                    qmp('qmp_capabilities')
                    def access(command):
                        channel.write(command.encode() + b'\n')
                        reply = channel.readline().decode().split()
                        self.assertEqual(reply[0], 'OK', reply)
                        return int(reply[1], 0) if len(reply) > 1 else None
                    base = 0x01800000
                    def write(offset, value):
                        access(f'writew {base + offset:#x} {value:#x}')
                    def read(offset):
                        return access(f'readw {base + offset:#x}')
                    def array():
                        write(0, 0xff)
                    def page(offset, value):
                        write(offset, 0x41)
                        for i in range(128):
                            write(offset + i * 2, value)
                        array()
                    page(0, 0x1234)
                    page(0, 0xf0ff)
                    self.assertEqual(read(0), 0x1034)
                    self.assertEqual(media.read_bytes()[:2], b'\x34\x10')
                    write(0, 0x20); write(0, 0xff)
                    self.assertEqual(read(0), 0x1034)
                    access(f'writeb {base:#x} 0x41')
                    self.assertEqual(read(0), 0x1034)
                    write(0x2000, 0x41)
                    write(0x2002, 0)
                    self.assertTrue(read(0x2000) & 0x10)
                    write(0, 0x50)
                    array()
                    self.assertEqual(read(0x2000), 0xffff)
                    write(0x2000, 0x41)
                    write(0x3000, 0)
                    self.assertTrue(read(0x2000) & 0x10)
                    write(0, 0x50)
                    array()
                    self.assertEqual(read(0x3000), 0xffff)
                    page(0x2000, 0)
                    page(0x10000, 0)
                    page(0x12000, 0)
                    write(0, 0x20); write(0, 0xd0); array()
                    self.assertEqual(read(0), 0xffff)
                    self.assertEqual(read(0x2000), 0)
                    write(0x10000, 0x20); write(0x10000, 0xd0); array()
                    self.assertEqual(read(0x10000), 0xffff)
                    self.assertEqual(read(0x12000), 0xffff)
                    self.assertEqual(read(0x2000), 0)
                    qmp('system_reset')
                    self.assertEqual(read(0x2000), 0)
                    self.assertEqual(media.read_bytes()[0x2000:0x2002], b'\0\0')
                    qmp('quit')
                    process.wait(timeout=20)
                    for sock in sockets:
                        sock.close()
                    sockets.clear()
                    process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                               stdout=log, stderr=log)
                    channel, monitor = connect('qtest'), connect('qmp')
                    monitor.readline()
                    qmp('qmp_capabilities')
                    self.assertEqual(read(0x2000), 0)
                    self.assertEqual(read(0x10000), 0xffff)
                    qmp('quit')
                    process.wait(timeout=20)
                    for sock in sockets:
                        sock.close()
                    sockets.clear()
                    readonly_command = list(command)
                    drive = readonly_command.index('-drive') + 1
                    readonly_command[drive] += ',readonly=on'
                    process = subprocess.Popen(readonly_command, stdin=subprocess.DEVNULL,
                                               stdout=log, stderr=log)
                    channel, monitor = connect('qtest'), connect('qmp')
                    monitor.readline()
                    qmp('qmp_capabilities')
                    write(0x4000, 0x41)
                    write(0x4000, 0)
                    self.assertTrue(read(0x4000) & 0x10)
                    qmp('quit')
                    process.wait(timeout=20)
                    self.assertEqual(media.read_bytes()[0x4000:0x4002], b'\xff\xff')
                finally:
                    for sock in sockets:
                        sock.close()
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=20)
